//! The launch-helper interface (#771): the front end hands the kernel's signed launch to a
//! helper and waits on its exit. The helper verifies the signature; #755 builds it.
use maknae_agent::call::{ConfiguredCall, ConfiguredForm};
use maknae_agent::plane::ConfiguredOutcome;
use maknae_graph::graph::Graph;
use maknae_io::credential::LaunchCredentials;
use maknae_proto::{InvocationId, TaskId, WireAttr, WireObligation};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// How often a call waiting on a launch looks at its session's stop flag.
pub const LAUNCH_STOP_POLL: Duration = Duration::from_millis(100);

/// The call's stdin and file slot contents, which the helper checks against the signed hashes.
/// Each file is keyed by its signed `files.path`, and the helper matches it by that path, never
/// by position.
#[derive(Default)]
pub struct LaunchInputs {
    pub stdin: Option<Zeroizing<Vec<u8>>>,
    pub files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl std::fmt::Debug for LaunchInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchInputs")
            .field(
                "stdin",
                &self.stdin.as_ref().map(|b| format!("<{} bytes>", b.len())),
            )
            .field(
                "files",
                &self
                    .files
                    .iter()
                    .map(|(name, b)| format!("{name}: <{} bytes>", b.len()))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchExit {
    Code(i32),
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchError {
    NoHelper,
    Refused,
    Lost,
}

/// A launch the helper accepted; [`Launched::exit`] waits for how it ended.
#[derive(Debug)]
pub struct Launched {
    pub invocation: InvocationId,
    exit: oneshot::Receiver<LaunchExit>,
}

impl Launched {
    pub fn new(invocation: InvocationId, exit: oneshot::Receiver<LaunchExit>) -> Self {
        Self { invocation, exit }
    }

    /// `Lost` when the helper dropped the launch without saying how it ended.
    pub async fn exit(self) -> Result<LaunchExit, LaunchError> {
        self.exit.await.map_err(|_| LaunchError::Lost)
    }
}

/// Dropping the launcher closes its connection, and the helper then stops everything it started.
///
/// A launch is registered with the helper before its first await, so dropping its future at any
/// await leaves a launch `stop_all` reaches. `stop_task(t)` is helper-wide:
/// it stops `t`'s launches from every launcher, and refuses every obligation for `t` whose signed
/// `issued` is at or before the stop, across a helper restart. `stop_all` stops what this
/// launcher registered at or before it.
///
/// The helper checks `inputs` against the signed `stdin.sha256`, and each file against the
/// `files.sha256` entry beside its own `files.path`, in any order.
///
/// `launch` must return within a bound the implementation sets (#755).
pub trait Launcher: Send {
    fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> impl Future<Output = Result<Launched, LaunchError>> + Send;
    fn stop_task(&mut self, task: TaskId) -> impl Future<Output = ()> + Send;
    fn stop_all(&mut self) -> impl Future<Output = ()> + Send;
}

/// No helper is installed: every launch is refused, and there is nothing to stop.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHelper;

impl Launcher for NoHelper {
    async fn launch(
        &mut self,
        _: WireObligation,
        _: LaunchCredentials,
        _: LaunchInputs,
        _: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        Err(LaunchError::NoHelper)
    }
    async fn stop_task(&mut self, _: TaskId) {}
    async fn stop_all(&mut self) {}
}

/// A permitted call's launch: nothing launches once `stop` is set, and from the launch's start
/// its acknowledgement, then its exit, races `stop`, looked at every [`LAUNCH_STOP_POLL`]. When
/// the stop wins, or the helper fails after the launch may have registered, `stop_all` runs.
pub(crate) async fn run_permitted<L: Launcher>(
    launcher: &mut L,
    signed: WireObligation,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
    stop: &AtomicBool,
    diagnostics: &mut Vec<String>,
) -> ConfiguredOutcome {
    let Some(id) = invocation_of(&signed) else {
        diagnostics.push("the permitted launch carries no valid invocation id".into());
        return ConfiguredOutcome::NotAvailable;
    };
    if stop.load(Ordering::Acquire) {
        return ConfiguredOutcome::Stopped;
    }
    let credentials = LaunchCredentials::new(id.0);
    let acknowledged = tokio::select! {
        biased;
        got = launcher.launch(signed, credentials, inputs, workspace) => Some(got),
        () = stop_requested(stop) => None,
    };
    let launched = match acknowledged {
        Some(Ok(launched)) => launched,
        Some(Err(LaunchError::NoHelper)) => return ConfiguredOutcome::NotAvailable,
        Some(Err(LaunchError::Refused | LaunchError::Lost)) => {
            launcher.stop_all().await;
            return ConfiguredOutcome::NotAvailable;
        }
        None => {
            launcher.stop_all().await;
            return ConfiguredOutcome::Stopped;
        }
    };
    let ended = tokio::select! {
        biased;
        got = launched.exit() => Some(got),
        () = stop_requested(stop) => None,
    };
    match ended {
        None => {
            launcher.stop_all().await;
            ConfiguredOutcome::Stopped
        }
        Some(Ok(LaunchExit::Code(code))) => ConfiguredOutcome::Exited(code),
        Some(Ok(LaunchExit::Stopped)) => ConfiguredOutcome::Stopped,
        Some(Err(LaunchError::NoHelper)) => ConfiguredOutcome::NotAvailable,
        Some(Err(LaunchError::Refused | LaunchError::Lost)) => {
            launcher.stop_all().await;
            ConfiguredOutcome::NotAvailable
        }
    }
}

async fn stop_requested(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(LAUNCH_STOP_POLL).await;
    }
}

fn invocation_of(signed: &WireObligation) -> Option<InvocationId> {
    match signed.params.get("invocation.id")? {
        WireAttr::Str(hex) => InvocationId::parse_hex(hex),
        WireAttr::Int(_) | WireAttr::Bool(_) | WireAttr::Set(_) | WireAttr::List(_) => None,
    }
}

/// The call's stdin and file slot contents, by the catalog's placement of each slot.
pub(crate) fn launch_inputs(catalog: Option<&Graph>, call: &ConfiguredCall) -> LaunchInputs {
    let mut inputs = LaunchInputs::default();
    let (Some(g), ConfiguredForm::Shape { shape, slots, .. }) = (catalog, &call.form) else {
        return inputs;
    };
    let Some(shape) = maknae_graph::catalog::shapes(g, &call.entry, &call.program)
        .into_iter()
        .find(|s| s.name == *shape)
    else {
        return inputs;
    };
    for slot in shape.slots {
        let Some(value) = slots.get(&slot.name) else {
            continue;
        };
        let bytes = || zeroize::Zeroizing::new(value.expose().as_bytes().to_vec());
        match slot.at {
            maknae_graph::catalog::CatalogSlotAt::Stdin => inputs.stdin = Some(bytes()),
            maknae_graph::catalog::CatalogSlotAt::File => inputs
                .files
                .push((maknae_config::slot_file_path(&slot.name), bytes())),
            maknae_graph::catalog::CatalogSlotAt::Token
            | maknae_graph::catalog::CatalogSlotAt::Option => {}
        }
    }
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn signed() -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::new(),
            signature: None,
        }
    }

    #[tokio::test]
    async fn no_helper_answers_no_helper_and_stops_nothing() {
        let mut helper = NoHelper;
        let got = helper
            .launch(
                signed(),
                LaunchCredentials::new([7; 16]),
                LaunchInputs::default(),
                None,
            )
            .await;
        assert_eq!(got.unwrap_err(), LaunchError::NoHelper);
        helper.stop_task(TaskId([1; 16])).await;
        helper.stop_all().await;
    }

    #[tokio::test]
    async fn a_launched_handle_whose_helper_vanished_is_lost() {
        let (tx, rx) = oneshot::channel();
        drop(tx);
        let gone = Launched::new(InvocationId([3; 16]), rx);
        assert_eq!(gone.invocation, InvocationId([3; 16]));
        assert_eq!(gone.exit().await, Err(LaunchError::Lost));
        for exit in [LaunchExit::Code(4), LaunchExit::Stopped] {
            let (tx, rx) = oneshot::channel();
            tx.send(exit).unwrap();
            assert_eq!(
                Launched::new(InvocationId([3; 16]), rx).exit().await,
                Ok(exit)
            );
        }
    }

    const INVOCATION: &str = "07070707070707070707070707070707";

    fn permitted(invocation: &str) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([(
                "invocation.id".to_string(),
                WireAttr::Str(invocation.into()),
            )]),
            signature: None,
        }
    }

    /// `exit: None` never answers, as a launch that runs until it is stopped. `acknowledged`
    /// holds a registered launch's answer back for that long.
    #[derive(Default)]
    struct Fake {
        exit: Option<Result<LaunchExit, LaunchError>>,
        refuse: Option<LaunchError>,
        acknowledged: Option<Duration>,
        after: Option<(Duration, LaunchExit)>,
        held: Vec<oneshot::Sender<LaunchExit>>,
        launched: Vec<InvocationId>,
        stop_alls: usize,
    }

    impl Launcher for Fake {
        async fn launch(
            &mut self,
            _: WireObligation,
            credentials: LaunchCredentials,
            _: LaunchInputs,
            _: Option<OwnedFd>,
        ) -> Result<Launched, LaunchError> {
            let id = InvocationId(credentials.invocation());
            self.launched.push(id);
            if let Some(after) = self.acknowledged {
                tokio::time::sleep(after).await;
            }
            if let Some(refused) = self.refuse {
                return Err(refused);
            }
            let (tx, rx) = oneshot::channel();
            if let Some((after, exit)) = self.after {
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = tx.send(exit);
                });
                return Ok(Launched::new(id, rx));
            }
            match self.exit {
                Some(Ok(exit)) => tx.send(exit).unwrap(),
                Some(Err(_)) => drop(tx),
                None => self.held.push(tx),
            }
            Ok(Launched::new(id, rx))
        }
        async fn stop_task(&mut self, _: TaskId) {}
        async fn stop_all(&mut self) {
            self.stop_alls += 1;
        }
    }

    async fn run(
        fake: &mut Fake,
        signed: WireObligation,
        stop: &AtomicBool,
    ) -> (ConfiguredOutcome, Vec<String>) {
        let mut diagnostics = Vec::new();
        let got = run_permitted(
            fake,
            signed,
            LaunchInputs::default(),
            None,
            stop,
            &mut diagnostics,
        )
        .await;
        (got, diagnostics)
    }

    #[tokio::test]
    async fn a_permitted_launch_maps_its_exit() {
        for (exit, want) in [
            (Ok(LaunchExit::Code(3)), ConfiguredOutcome::Exited(3)),
            (Ok(LaunchExit::Stopped), ConfiguredOutcome::Stopped),
            (Err(LaunchError::Lost), ConfiguredOutcome::NotAvailable),
        ] {
            let stops = usize::from(exit.is_err());
            let mut fake = Fake {
                exit: Some(exit),
                ..Fake::default()
            };
            let stop = AtomicBool::new(false);
            let (got, diagnostics) = run(&mut fake, permitted(INVOCATION), &stop).await;
            assert_eq!(got, want, "{exit:?}");
            assert!(diagnostics.is_empty());
            assert_eq!(fake.launched.len(), 1);
            assert_eq!(fake.launched[0].to_hex(), INVOCATION);
            assert_eq!(
                fake.stop_alls, stops,
                "a lost launch may still run: {exit:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_refused_launch_or_a_bad_invocation_id_is_not_available() {
        let stop = AtomicBool::new(false);
        for (refused, stops) in [
            (LaunchError::Refused, 1),
            (LaunchError::Lost, 1),
            (LaunchError::NoHelper, 0),
        ] {
            let mut fake = Fake {
                refuse: Some(refused),
                ..Fake::default()
            };
            let (got, _) = run(&mut fake, permitted(INVOCATION), &stop).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable, "{refused:?}");
            assert_eq!(fake.launched.len(), 1);
            assert_eq!(
                fake.stop_alls, stops,
                "an error after the registration stops it: {refused:?}"
            );
        }
        let mut fake = Fake::default();
        let mut wrong = permitted(INVOCATION);
        wrong
            .params
            .insert("invocation.id".into(), WireAttr::Int(7));
        for signed in [permitted("not-hex"), wrong] {
            let (got, diagnostics) = run(&mut fake, signed, &stop).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable);
            assert_eq!(
                diagnostics,
                ["the permitted launch carries no valid invocation id"]
            );
        }
        assert!(fake.launched.is_empty());
    }

    #[tokio::test]
    async fn a_stop_set_before_the_launch_launches_nothing() {
        let mut fake = Fake {
            exit: Some(Ok(LaunchExit::Code(0))),
            ..Fake::default()
        };
        let stop = AtomicBool::new(true);
        let (got, _) = run(&mut fake, permitted(INVOCATION), &stop).await;
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert!(fake.launched.is_empty());
        assert_eq!(fake.stop_alls, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_launch_calls_stop_all_within_the_poll_bound() {
        let mut fake = Fake::default();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let started = tokio::time::Instant::now();
        let set = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the stop did not end the launch");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(fake.stop_alls, 1);
        assert!(
            started.elapsed() <= 2 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_the_launch_is_unacknowledged_reaches_stop_all() {
        let mut fake = Fake {
            acknowledged: Some(Duration::from_secs(60)),
            exit: Some(Ok(LaunchExit::Code(0))),
            ..Fake::default()
        };
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let started = tokio::time::Instant::now();
        let set = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the stop did not end the unacknowledged launch");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(fake.launched.len(), 1, "the launch was registered");
        assert_eq!(fake.stop_alls, 1);
        assert!(
            started.elapsed() <= 2 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_acknowledgement_ready_with_the_stop_is_taken_first() {
        let mut fake = Fake {
            acknowledged: Some(LAUNCH_STOP_POLL),
            exit: Some(Ok(LaunchExit::Code(9))),
            ..Fake::default()
        };
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let set = tokio::spawn(async move {
            tokio::time::sleep(LAUNCH_STOP_POLL / 2).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the launch was never answered");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Exited(9));
        assert_eq!(fake.stop_alls, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_left_running_ends_with_its_own_exit_and_no_stop() {
        let mut fake = Fake {
            after: Some((3 * LAUNCH_STOP_POLL, LaunchExit::Code(5))),
            ..Fake::default()
        };
        let stop = AtomicBool::new(false);
        let started = tokio::time::Instant::now();
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the launch's exit was never reported");
        assert_eq!(got, ConfiguredOutcome::Exited(5));
        assert_eq!(fake.stop_alls, 0);
        assert!(
            started.elapsed() >= 3 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn launch_inputs_debug_never_prints_their_bytes() {
        let inputs = LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-stdin".to_vec())),
            files: vec![("body".into(), Zeroizing::new(b"sentinel-771-file".to_vec()))],
        };
        let d = format!("{inputs:?}");
        assert!(!d.contains("sentinel-771"), "{d}");
        assert_eq!(
            d,
            r#"LaunchInputs { stdin: Some("<18 bytes>"), files: ["body: <17 bytes>"] }"#
        );
    }
}
