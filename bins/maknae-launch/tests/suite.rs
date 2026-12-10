#[cfg(target_os = "linux")]
mod linux {
    use maknae_config::LaunchFile;
    use maknae_io::credential::LaunchCredentials;
    use maknae_io::RamLocks;
    use maknae_launch::boot::{boot, BootError, GateInputs, SOCKET};
    use maknae_launch::serve::{peer_uid, serve_for_test, ServeError, Switches};
    use maknae_launch::target::{ScriptedTarget, Target};
    use maknae_launch_gate::suite::{rig, task, Behaviour, Harness, Rig, WAIT};
    use maknae_launch_gate::{
        invocation_of, Gate, GateError, LaunchExit, LaunchInputs, Launcher, StopRequest,
    };
    use maknae_loop::helper::HelperLauncher;
    use maknae_proto::InvocationId;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::task::JoinHandle;

    const LONG: Duration = Duration::from_secs(600);

    struct Helper {
        gate: Arc<Gate>,
        scripted: Arc<ScriptedTarget>,
        socket: PathBuf,
        switches: Switches,
        served: JoinHandle<Result<(), ServeError>>,
        _runtime: tempfile::TempDir,
    }

    impl Drop for Helper {
        fn drop(&mut self) {
            self.served.abort();
        }
    }

    fn start(r: &Rig) -> Helper {
        let runtime = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("a private runtime directory");
        let boot_once = || {
            boot(
                runtime.path(),
                &r.state_dir(),
                &LaunchFile::default(),
                &[],
                true,
                GateInputs {
                    trust: r.trust(),
                    trust_domain: r.trust_domain().into(),
                    uid: r.euid(),
                    is_agent: true,
                    agents: Ok(r.agents()),
                    clock: r.clock(),
                },
            )
        };
        let deadline = Instant::now() + WAIT;
        let booted = loop {
            match boot_once() {
                Err(BootError::Gate(GateError::Held(_))) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                booted => break booted.expect("a boot once the stopped helper lets go"),
            }
        };
        booted.listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(booted.listener).unwrap();
        let scripted = Arc::new(ScriptedTarget::default());
        let switches = Switches::default();
        let gate = Arc::clone(&booted.gate);
        let served = tokio::spawn(serve_for_test(
            listener,
            booted.gate,
            Arc::clone(&scripted) as Arc<dyn Target>,
            Arc::new(RamLocks::process().clone()),
            peer_uid(),
            LONG,
            switches.clone(),
        ));
        Helper {
            gate,
            scripted,
            socket: runtime.path().join(SOCKET),
            switches,
            served,
            _runtime: runtime,
        }
    }

    impl Harness for Helper {
        type L = HelperLauncher;
        fn launcher(&self) -> HelperLauncher {
            let handle = tokio::runtime::Handle::current();
            tokio::task::block_in_place(|| handle.block_on(HelperLauncher::connect(&self.socket)))
                .expect("a launcher the helper said Ready to")
        }
        fn gate(&self) -> &Gate {
            &self.gate
        }
        fn target_exit(&self, code: i32) {
            self.scripted.set(Behaviour::Exit(code));
        }
        fn target_runs(&self) {
            self.scripted.set(Behaviour::Run);
        }
        fn target_refuses(&self, code: maknae_proto::launch_wire::LaunchRefusalCode) {
            self.scripted.set(Behaviour::NotStarted(code));
        }
    }

    async fn until_exit(h: &Helper, id: InvocationId) -> LaunchExit {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some((_, exit)) = h.gate.observe().exits.into_iter().find(|(i, _)| *i == id) {
                return exit;
            }
            assert!(Instant::now() < deadline, "{id:?} never ended");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_launcher_assigns_its_seq_before_the_first_await() {
        RamLocks::process();
        let r = rig();
        let h = start(&r);
        h.target_runs();
        let mut l = h.launcher();
        let pause = h.switches.pause_next_connection();
        let ob = r.signed(1, Some(task(1)));
        let id = invocation_of(&ob).unwrap();
        {
            let launching = l.launch(
                ob,
                maknae_launch_gate::suite::credentials(id.0),
                LaunchInputs::default(),
                None,
            );
            tokio::pin!(launching);
            let reached = pause.reached;
            tokio::select! {
                _ = &mut launching => panic!("the launch answered past the pause"),
                got = tokio::task::spawn_blocking(move || reached.recv_timeout(WAIT)) => {
                    got.unwrap().expect("the helper holds the launch connection");
                }
            }
            let waiting = tokio::time::timeout(Duration::from_millis(300), &mut launching).await;
            assert!(waiting.is_err(), "the launch waits for its reply");
        }
        l.stop_all().await;
        pause.release.send(()).unwrap();
        assert_eq!(until_exit(&h, id).await, LaunchExit::Stopped);
        let seen = h.gate.observe();
        assert_eq!(h.scripted.starts(), 0);
        assert!(seen.running.is_empty(), "{:?}", seen.running);
        assert!(seen.refusals.is_empty(), "{:?}", seen.refusals);
        assert_eq!(seen.stop_requests, [StopRequest::All]);
    }

    macro_rules! cases {
        ($($case:ident),* $(,)?) => {$(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                RamLocks::process();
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
