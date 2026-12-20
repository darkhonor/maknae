//! The launch helper's test stand-in (#771): `maknae-launch-gate`'s gate behind an in-process
//! socket pair. Each launch's frames cross the pair and are read on the stand-in's own thread;
//! each launcher holds a control pair whose close is the dead-man; a thread cuts each launch at
//! its deadline. The behaviour suite runs against it.
use crate::launch::{LaunchError, LaunchInputs, Launched, Launcher};
use maknae_config::AgentId;
use maknae_io::credential::LaunchCredentials;
pub use maknae_launch_gate::suite::Behaviour;
use maknae_launch_gate::suite::{exit_channel, script, Harness};
pub use maknae_launch_gate::StopRequest;
use maknae_launch_gate::{
    invocation_of, Clock, CutHandle, Gate, GateError, NotDurable, Refusal, Registration,
};
use maknae_proto::launch::{decode_launch_frame, encode_launch_frame, LAUNCH_FRAME_MAX};
use maknae_proto::{
    HelperNotice, InvocationId, LaunchSeq, LauncherId, Notice, StopScope, TaskId, WireObligation,
};
use maknae_vault::TrustBundle;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const WATCH_EVERY: Duration = Duration::from_millis(20);

#[derive(Debug)]
pub enum StandInError {
    Gate(GateError),
}

struct Shared {
    gate: Gate,
    behaviour: Mutex<Behaviour>,
    next_launcher: AtomicU64,
    controls: Mutex<BTreeMap<LauncherId, UnixStream>>,
}

/// The stand-in helper. Dropping it leaves its launchers working until they are dropped.
pub struct StandIn {
    shared: Arc<Shared>,
}

/// One front end's connection to the stand-in; dropping it stops everything it started.
pub struct StandInLauncher {
    shared: Arc<Shared>,
    id: LauncherId,
    seq: u64,
}

type Served = Result<(Option<maknae_launch_gate::LaunchEnd>, CutHandle), ()>;

impl StandIn {
    /// `clock` is unix milliseconds; the gate's state lives in `runtime_dir`.
    pub fn new(
        runtime_dir: &Path,
        trust: Arc<TrustBundle>,
        trust_domain: &str,
        uid: u32,
        agents: BTreeMap<AgentId, u32>,
        behaviour: Behaviour,
        clock: Clock,
    ) -> Result<Self, StandInError> {
        let gate = Gate::open(runtime_dir, trust, trust_domain, uid, agents, clock)
            .map_err(StandInError::Gate)?;
        Ok(Self::over(gate, behaviour))
    }

    pub fn over(gate: Gate, behaviour: Behaviour) -> Self {
        let shared = Arc::new(Shared {
            gate,
            behaviour: Mutex::new(behaviour),
            next_launcher: AtomicU64::new(0),
            controls: Mutex::new(BTreeMap::new()),
        });
        let reaper = Arc::downgrade(&shared);
        std::thread::spawn(move || reap(reaper));
        Self { shared }
    }

    pub fn launcher(&self) -> StandInLauncher {
        let (front, helper) = UnixStream::pair().expect("a control pair");
        let n = self.shared.next_launcher.fetch_add(1, Ordering::SeqCst) + 1;
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        let id = LauncherId(bytes);
        self.shared
            .controls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, front);
        let watched = Arc::downgrade(&self.shared);
        std::thread::spawn(move || watch(watched, id, helper));
        StandInLauncher {
            shared: Arc::clone(&self.shared),
            id,
            seq: 0,
        }
    }

    pub fn gate(&self) -> &Gate {
        &self.shared.gate
    }

    pub fn order(&self, notice: &Notice<HelperNotice>) -> Result<(), NotDurable> {
        self.shared.gate.order(notice)
    }

    /// Stops every launch whose deadline has passed.
    pub fn tick(&self) {
        self.shared.gate.tick();
    }

    pub fn running(&self) -> Vec<(InvocationId, Option<TaskId>)> {
        self.shared.gate.observe().running
    }

    pub fn refusals(&self) -> Vec<Refusal> {
        self.shared.gate.observe().refusals
    }

    /// Every launch that passed its checks and started, in order.
    pub fn launches(&self) -> Vec<WireObligation> {
        self.shared.gate.observe().launches
    }

    /// How each launch the stand-in ended or cut ended, in order.
    pub fn exits(&self) -> Vec<(InvocationId, maknae_launch_gate::LaunchExit)> {
        self.shared.gate.observe().exits
    }

    /// `stop_task` and `stop_all` calls from any launcher; the dead-man is not one.
    pub fn stop_calls(&self) -> usize {
        self.shared.gate.observe().stop_requests.len()
    }

    /// Every later launch writes `stdout` and `stderr`, then exits with `code`.
    pub fn target_prints(&self, stdout: &'static [u8], stderr: &'static [u8], code: i32) {
        *self
            .shared
            .behaviour
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Behaviour::Prints {
            stdout,
            stderr,
            code,
        };
    }

    /// Each `stop_task` and `stop_all` call from any launcher, in order.
    pub fn stop_requests(&self) -> Vec<StopRequest> {
        self.shared.gate.observe().stop_requests
    }

    /// Agent names an order named that `new`'s map does not hold.
    pub fn unresolved_agents(&self) -> Vec<String> {
        self.shared.gate.observe().unresolved_agents
    }

    /// `Release` orders that lifted nothing.
    pub fn unheld_releases(&self) -> Vec<StopScope> {
        self.shared.gate.observe().unheld_releases
    }
}

impl Harness for StandIn {
    type L = StandInLauncher;
    fn launcher(&self) -> StandInLauncher {
        StandIn::launcher(self)
    }
    fn gate(&self) -> &Gate {
        &self.shared.gate
    }
    fn target_exit(&self, code: i32) {
        *self
            .shared
            .behaviour
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Behaviour::Exit(code);
    }
    fn target_runs(&self) {
        *self
            .shared
            .behaviour
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Behaviour::Run;
    }
    fn target_refuses(&self, code: maknae_proto::launch_wire::LaunchRefusalCode) {
        *self
            .shared
            .behaviour
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Behaviour::NotStarted(code);
    }
}

impl Shared {
    fn serve(
        &self,
        mut stream: UnixStream,
        reg: Registration,
        workspace: Option<OwnedFd>,
        inputs: LaunchInputs,
    ) -> Served {
        let Some(signed) = read_frame(&mut stream) else {
            self.gate.refuse(reg, Refusal::Frame);
            return Err(());
        };
        let credentials = match LaunchCredentials::receive_for_test(&mut stream) {
            Ok(credentials) => credentials,
            Err(_) => {
                self.gate.refuse(reg, Refusal::Credentials);
                return Err(());
            }
        };
        let admitted = self
            .gate
            .admit(&reg, &signed, &credentials, &inputs, workspace.as_ref())
            .map_err(|_| ())?;
        let behaviour = *self
            .behaviour
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok((script(&self.gate, &admitted, behaviour), admitted.cut))
    }
}

impl Launcher for StandInLauncher {
    async fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        self.seq += 1;
        let reg = self.shared.gate.register(self.id, LaunchSeq(self.seq));
        let invocation = invocation_of(&signed).unwrap_or(InvocationId([0; 16]));
        let (mut front, helper) = UnixStream::pair().map_err(|_| LaunchError::Refused)?;
        for s in [&front, &helper] {
            s.set_read_timeout(Some(IO_TIMEOUT))
                .and_then(|()| s.set_write_timeout(Some(IO_TIMEOUT)))
                .map_err(|_| LaunchError::Refused)?;
        }
        let (verdict, answered) = tokio::sync::oneshot::channel::<Served>();
        let shared = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            let served = reg
                .map_err(|_| ())
                .and_then(|reg| shared.serve(helper, reg, workspace, inputs));
            let _ = verdict.send(served);
        });
        let frame = encode_launch_frame(&signed);
        let _wrote = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let frame = frame.map_err(|_| std::io::ErrorKind::InvalidData)?;
            front.write_all(&frame)?;
            credentials.send(&mut front)
        })
        .await;
        match answered.await {
            Ok(Ok((ended, cut))) => Ok(Launched::new(invocation, exit_channel(ended, cut))),
            Ok(Err(())) | Err(_) => Err(LaunchError::Refused),
        }
    }

    /// A stop the gate cannot make durable drops this launcher, as the helper's client does.
    async fn stop_task(&mut self, task: TaskId) {
        let gate = &self.shared.gate;
        if gate.stop_task(self.id, task, LaunchSeq(self.seq)).is_err() {
            gate.drop_launcher(self.id);
        }
    }

    async fn stop_all(&mut self) {
        self.shared.gate.stop_all(self.id, LaunchSeq(self.seq));
    }
}

impl Drop for StandInLauncher {
    fn drop(&mut self) {
        let control = self
            .shared
            .controls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
        drop(control);
    }
}

/// The helper's end of a launcher's control pair: its close is the dead-man.
fn watch(shared: Weak<Shared>, launcher: LauncherId, mut helper: UnixStream) {
    if helper.set_read_timeout(Some(WATCH_EVERY)).is_err() {
        return;
    }
    let mut byte = [0u8; 1];
    loop {
        match helper.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if shared.strong_count() == 0 {
                    return;
                }
            }
            Err(_) => break,
        }
    }
    if let Some(shared) = shared.upgrade() {
        shared.gate.drop_launcher(launcher);
    }
}

/// Ends each launch at its deadline, whatever any launcher does, until the stand-in is gone.
fn reap(shared: Weak<Shared>) {
    while let Some(shared) = shared.upgrade() {
        shared.gate.tick();
        drop(shared);
        std::thread::sleep(WATCH_EVERY);
    }
}

fn read_frame(stream: &mut UnixStream) -> Option<WireObligation> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).ok()?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > LAUNCH_FRAME_MAX {
        return None;
    }
    let mut frame = maknae_io::Zeroizing::new(vec![0; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).ok()?;
    decode_launch_frame(&frame).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_launch_gate::suite::Rig;

    /// A restart waits for the stopped stand-in's last holder to let go of the state directory.
    fn start(r: &Rig) -> StandIn {
        let deadline = std::time::Instant::now() + maknae_launch_gate::suite::WAIT;
        loop {
            let started = StandIn::new(
                &r.state_dir(),
                r.trust(),
                r.trust_domain(),
                r.euid(),
                r.agents(),
                Behaviour::Exit(0),
                r.clock(),
            );
            match started {
                Err(StandInError::Gate(GateError::Held(_)))
                    if std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                started => return started.unwrap(),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxied_launch_crosses_the_stand_in_with_its_identity() {
        use maknae_launch_gate::suite;
        use maknae_proto::launch::{NETWORK_VIA, VIA_PROXY};
        let r = suite::rig();
        let h = start(&r);
        let mut ob = r.unsigned(1, None);
        ob.params.insert(
            NETWORK_VIA.into(),
            maknae_proto::WireAttr::Str(VIA_PROXY.into()),
        );
        let ob = r.sign(ob);
        let mut credentials = suite::credentials(invocation_of(&ob).unwrap().0);
        maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(
            b"0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd".to_vec(),
        ))
        .unwrap()
        .into_delivered()
        .deliver_as_proxy_identity(&mut credentials);
        let launched = suite::launch_with(
            &mut h.launcher(),
            ob,
            credentials,
            LaunchInputs::default(),
            None,
        )
        .await;
        assert!(launched.is_ok(), "{:?}", h.refusals());
        assert_eq!(
            suite::exit_of(launched.unwrap()).await,
            maknae_launch_gate::LaunchExit::Code(0)
        );
        assert!(h.refusals().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_printing_launch_ends_with_its_output_and_its_exit() {
        use maknae_launch_gate::suite;
        let r = suite::rig();
        let h = start(&r);
        h.target_prints(b"to-stdout", b"to-stderr", 3);
        let ob = r.sign(r.unsigned(1, None));
        let launched = suite::launch(&mut h.launcher(), ob).await.unwrap();
        let end = suite::end_of(launched).await;
        assert_eq!(end.exit, maknae_launch_gate::LaunchExit::Code(3));
        assert_eq!(end.output.stdout.as_slice(), b"to-stdout");
        assert_eq!(end.output.stderr.as_slice(), b"to-stderr");
        assert!(!end.output.cut);
    }

    macro_rules! cases {
        ($($case:ident),* $(,)?) => {$(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                maknae_launch_gate::suite::$case(&start).await;
            }
        )*};
    }

    cases!(
        a_deadline_that_passes_during_acceptance_refuses_the_launch,
        a_signed_launch_starts_and_exits_with_its_status,
        a_runtime_refusal_ends_not_started,
        an_edited_obligation_is_refused,
        a_launcher_handed_another_directory_is_refused,
        a_mounting_launch_with_no_descriptor_is_refused,
        a_directory_renamed_after_signing_is_launched_on_the_signed_inode,
        a_launch_for_another_uid_is_refused,
        a_credential_frame_for_another_invocation_is_refused,
        a_reused_invocation_id_is_refused,
        a_past_deadline_is_refused,
        a_restarted_helper_refuses_a_replay,
        seen_ids_past_their_deadline_are_pruned,
        a_first_run_creates_the_seen_file,
        a_corrupt_seen_file_refuses_every_launch,
        a_seen_file_removed_after_start_refuses_every_launch,
        a_launch_running_at_its_deadline_is_stopped_with_no_stop_from_the_launcher,
        stop_task_stops_only_that_tasks_work,
        a_stopped_task_launches_again_only_on_obligations_issued_after_the_stop,
        an_obligation_issued_exactly_at_the_stop_is_refused,
        a_restarted_helper_still_refuses_a_pre_stop_obligation,
        a_restarted_helper_still_holds_an_unreleased_scope_stop,
        stop_records_are_pruned_after_the_longest_span,
        a_held_stop_is_never_pruned,
        a_scope_stopped_again_after_its_release_is_held_again,
        a_corrupt_stop_record_file_refuses_every_launch,
        a_stop_record_file_removed_after_start_refuses_every_launch,
        an_obligation_with_no_issued_time_or_over_the_span_is_refused,
        stop_all_stops_everything_this_launcher_started_and_nothing_else,
        a_stop_between_write_and_register_still_stops_the_launch,
        a_task_stop_after_the_launch_future_is_dropped_still_cuts_it,
        a_launcher_dropped_while_a_launch_is_in_flight_cuts_it,
        dropping_the_launcher_stops_what_it_started,
        a_helper_stop_order_stops_by_scope,
        an_agent_stop_in_flight_cuts_the_launch,
        a_user_stop_in_flight_cuts_the_launch,
        a_site_stop_in_flight_cuts_the_launch,
        a_scope_stop_holds_until_its_release,
        a_release_lifts_only_its_own_scope,
        a_release_of_a_scope_not_stopped_is_recorded_and_changes_nothing,
        mismatched_inputs_are_refused,
        files_are_matched_by_their_signed_path_not_their_order,
        a_full_frame_reaches_the_helper,
    );
}
