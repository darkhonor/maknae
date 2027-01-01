#![cfg(test)]
use super::*;
use crate::desired::guard::{Guards, TASK_TICK};
use crate::enrollment::FixedEnrollment;
use crate::task::TaskStore;
use crate::test_fixtures::{offline_client, serve_once};
use maknae_proto::desired::WorkScope;
use maknae_proto::launch_wire::OutputStream;
use maknae_proto::run_order::RunOutput;
use maknae_proto::Bytes;
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

const ID: InvocationId = InvocationId([0x87; 16]);

/// A relay test that hangs fails within this bound instead of outliving the mutation budget.
async fn bounded<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), test)
        .await
        .expect("the test finishes within 10 s")
}

/// The runner's ends of one session: its order connection and its relay.
struct Far {
    order: UnixStream,
    relay: UnixStream,
}

fn session() -> (OrderSession, Far) {
    let (order, far_order) = UnixStream::pair().unwrap();
    let (relay, far_relay) = UnixStream::pair().unwrap();
    let session = OrderSession {
        order: Box::new(order),
        relay: Some(relay),
        invocation: ID,
        ticket: RelayTicket::new([7; RELAY_TICKET_LEN]),
        dial: None,
        answer: None,
    };
    (
        session,
        Far {
            order: far_order,
            relay: far_relay,
        },
    )
}

fn quiet() -> watch::Receiver<bool> {
    watch::channel(false).1
}

fn far_future() -> SystemTime {
    SystemTime::now() + Duration::from_secs(3600)
}

fn free() -> Guard {
    Guards::unstopped().guard(1000, None, None, 0)
}

/// A guard on `cited` over `tasks`, linked to no control store.
fn on_task(tasks: &Arc<TaskStore>, cited: &CitedTask) -> Guard {
    let desired = crate::desired::Desired::in_memory(1).unwrap();
    let hobi = maknae_config::AgentId::parse("hobi").unwrap();
    let view = FixedEnrollment([(hobi.clone(), 2001)].into());
    let guards = Guards::new(desired, Arc::clone(tasks), Arc::new(view));
    guards.guard(2001, Some(&hobi), Some(&TaskStamp::of(cited)), 0)
}

fn unwatched() -> Watch {
    Watch {
        guard: free(),
        deadline: far_future(),
        kernel: quiet(),
        release: Release::Output,
        grace: STOP_GRACE,
        front_within: ORDER_WITHIN,
        deliver_within: DELIVER_WITHIN,
    }
}

/// A watch whose bounds on writing to the front end and on delivering held output are short.
fn stalled() -> Watch {
    Watch {
        front_within: Duration::from_millis(300),
        deliver_within: Duration::from_millis(600),
        ..unwatched()
    }
}

fn chunk(text: &[u8]) -> RunOutput {
    RunOutput::Chunk {
        stream: OutputStream::Stdout,
        bytes: Bytes::new(Zeroizing::new(text.to_vec())),
    }
}

use maknae_io::Zeroizing;

/// Polls `fut` once: `None` when it is waiting on something not yet sent.
async fn once<F: Future>(fut: std::pin::Pin<&mut F>) -> Option<F::Output> {
    let mut fut = fut;
    std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        std::task::Poll::Ready(out) => std::task::Poll::Ready(Some(out)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await
}

/// The next frame the runner reads on its order connection, or `None` at its close.
async fn next_up(far: &mut UnixStream) -> Option<RunUp> {
    tokio::time::timeout(Duration::from_secs(2), read_framed::<RunUp, _>(far))
        .await
        .expect("the kernel writes or closes within the bound")
        .ok()
}

async fn front_frames(front: &mut tokio::io::DuplexStream) -> (Vec<RunOutput>, RunDown) {
    let mut output = Vec::new();
    loop {
        let frame = read_framed::<RunOutput, _>(front).await.unwrap();
        let end = matches!(frame, RunOutput::End { .. });
        output.push(frame);
        if end {
            break;
        }
    }
    (output, read_framed::<RunDown, _>(front).await.unwrap())
}

#[tokio::test]
async fn an_ended_relay_and_a_received_exit_are_delivered() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            let finished =
                relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await;
            (finished, kernel_front)
        });
        write_framed(&mut far.relay, &chunk(b"sentinel-874-out"))
            .await
            .unwrap();
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(3)))
            .await
            .unwrap();
        let (output, exit) = front_frames(&mut front).await;
        assert_eq!(
            output,
            vec![chunk(b"sentinel-874-out"), RunOutput::End { cut: false }]
        );
        assert_eq!(exit, RunDown::Exit(WireExit::Code(3)));
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Delivered));
        assert_eq!(
            relaying.await.unwrap().0,
            Ended {
                finished: Finished::Delivered,
                outcome: Outcome::Exit {
                    code: 3,
                    stop: None
                },
                cut: false,
            }
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_that_ends_early_stops_the_launch_and_delivers_nothing() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        write_framed(&mut far.relay, &chunk(b"partial"))
            .await
            .unwrap();
        drop(far.relay);
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Exit {
                code: 0,
                stop: Some(StopCause::RunnerGone)
            })
        );
        assert_eq!(next_up(&mut far.order).await, None);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_ends_early_waits_its_grace_for_the_stops_answer() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        drop(far.relay);
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        tokio::time::sleep(Duration::from_millis(100)).await;
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Stopped(Some(StopCause::RunnerGone)))
        );
    })
    .await;
}

#[tokio::test]
async fn an_exit_the_front_end_never_received_is_not_delivered() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        let mut front = front;
        assert_eq!(
            read_framed::<RunOutput, _>(&mut front).await.unwrap(),
            RunOutput::End { cut: false }
        );
        drop(front);
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        assert_eq!(relaying.await.unwrap().finished, Finished::Undelivered);
        let mut ups = Vec::new();
        while let Some(up) = next_up(&mut far.order).await {
            ups.push(up);
        }
        assert!(!ups.contains(&RunUp::Delivered), "{ups:?}");
    })
    .await;
}

#[tokio::test]
async fn a_held_launchs_known_exit_is_answered_without_reading_one() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let known = held_exit(WireExit::Code(9), NotStartedStep::Other);
        let relaying = tokio::spawn(async move {
            relay_launch(
                &mut kernel_front,
                &mut session,
                Some(known),
                unwatched(),
                None,
            )
            .await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: true })
            .await
            .unwrap();
        let (_, exit) = front_frames(&mut front).await;
        assert_eq!(exit, RunDown::Exit(WireExit::Code(9)));
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Delivered));
        assert_eq!(relaying.await.unwrap().finished, Finished::Delivered);
    })
    .await;
}

#[test]
fn a_held_launch_that_never_started_answers_not_started() {
    let step = NotStartedStep::Confine;
    let code = LaunchRefusalCode::Image;
    assert_eq!(
        held_exit(WireExit::NotStarted { code }, step),
        RunDown::NotStarted { code, step }
    );
    assert_eq!(
        held_exit(WireExit::Stopped, step),
        RunDown::Exit(WireExit::Stopped)
    );
}

#[tokio::test(start_paused = true)]
async fn a_closed_front_end_stops_the_ordered_launch() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(front);
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Stopped(Some(StopCause::FrontGone)))
        );
        assert_eq!(
            next_up(&mut far.order).await,
            None,
            "one Stop, no Delivered"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_task_stop_stops_the_ordered_launch() {
    bounded(async move {
        let tasks = Arc::new(TaskStore::new());
        let cited = crate::test_fixtures::cited_task_in(&tasks, "hobi", 2001, Vec::new());
        let id = cited.signed.task.task_id;
        let (mut session, far) = session();
        let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let watch = Watch {
            guard: on_task(&tasks, &cited),
            deadline: far_future(),
            kernel: quiet(),
            release: Release::Output,
            grace: STOP_GRACE,
            front_within: ORDER_WITHIN,
            deliver_within: DELIVER_WITHIN,
        };
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, watch, None).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let closed = tasks.publish_report(
            &id,
            maknae_proto::SecretText::new(String::new()),
            Some(maknae_proto::TaskClose::Stopped),
        );
        assert!(closed.is_ok(), "{closed:?}");
        assert_eq!(
            cut_within(Duration::from_millis(500), relaying, far, front).await,
            cut_exit(StopCause::TaskClosed)
        );
    })
    .await;
}

/// What is left once hobi, with a tool running under his working task, is unenrolled at
/// the reconcile site: the cut's owers, the links and the components held.
async fn unenrolled_while_a_tool_runs(
    mode: maknae_config::RuntimeMode,
) -> (
    BTreeSet<crate::desired::Component>,
    BTreeSet<crate::desired::Component>,
    BTreeSet<crate::desired::Component>,
) {
    use crate::desired::link::{Links, Members};
    let desired = crate::desired::Desired::in_memory(1).unwrap();
    let tasks = Arc::new(
        TaskStore::open(
            Box::new(crate::task_store::MemTaskBlobs::default()),
            Arc::new(crate::task_store::SystemClock),
        )
        .unwrap()
        .with_cut_log(Arc::clone(&desired) as Arc<dyn crate::task::CutLog>),
    );
    let hobi = maknae_config::AgentId::parse("hobi").unwrap();
    let view = Arc::new(crate::test_fixtures::Swap::over(FixedEnrollment(
        [(hobi.clone(), 2001)].into(),
    )));
    let launch = maknae_config::LaunchFile {
        mode,
        ..maknae_config::LaunchFile::default()
    };
    let links = Links::new(
        Arc::clone(&desired),
        Arc::clone(&tasks),
        Arc::clone(&view) as Arc<dyn crate::enrollment::EnrollmentView>,
        Arc::new(Members::new(
            (true, true, true),
            Arc::new(std::sync::RwLock::new(Arc::new(launch))),
            None,
            false,
            None,
        )),
        crate::desired::status::Notes::channel().0,
        maknae_vault::Crl::none(),
    );
    links.dial(Arc::new(Unanswered));
    links.follow();
    let cited = crate::test_fixtures::cited_task_in(&tasks, "hobi", 2001, Vec::new());
    let id = cited.signed.task.task_id;
    let (mut session, far) = session();
    let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
    let guards = Guards::new(
        Arc::clone(&desired),
        Arc::clone(&tasks),
        Arc::clone(&view) as Arc<dyn crate::enrollment::EnrollmentView>,
    );
    let watch = Watch {
        guard: guards.guard(2001, Some(&hobi), Some(&TaskStamp::of(&cited)), 0),
        ..unwatched()
    };
    let relaying = tokio::spawn(async move {
        relay_launch(&mut kernel_front, &mut session, None, watch, None).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    view.set(FixedEnrollment(BTreeMap::new()));
    tasks.mark_unenrolled(&*view);
    links.follow();
    assert_eq!(
        cut_within(TASK_TICK * 2, relaying, far, front).await,
        cut_exit(StopCause::TaskClosed)
    );
    (
        desired.owed_of(&id).unwrap_or_default(),
        links.running(),
        desired.held(),
    )
}

/// Every member dialled, and none answers.
struct Unanswered;

impl crate::desired::link::StandingDial for Unanswered {
    fn open(&self) -> BoxFuture<'_, Result<crate::desired::link::StandingIo, String>> {
        Box::pin(std::future::pending())
    }
}

impl crate::desired::link::Dialing for Unanswered {
    fn dial(
        &self,
        _: &crate::desired::Component,
    ) -> Option<Arc<dyn crate::desired::link::StandingDial>> {
        Some(Arc::new(Unanswered))
    }
}

fn of_hobi(c: &crate::desired::Component) -> bool {
    use crate::desired::Component;
    match c {
        Component::Agent { agent, .. } | Component::Helper { agent, .. } => {
            agent.as_str() == "hobi"
        }
        Component::Runner(_)
        | Component::PersonHelper(_)
        | Component::Egress
        | Component::Proxy => false,
    }
}

#[tokio::test(start_paused = true)]
async fn an_unenrolled_agents_running_tool_is_stopped_and_nothing_is_left_for_the_agent() {
    bounded(async move {
        let (owed, running, held) =
            unenrolled_while_a_tool_runs(maknae_config::RuntimeMode::Rootless).await;
        assert!(running.is_empty(), "{running:?}");
        assert!(!held.iter().any(of_hobi), "{held:?}");
        assert!(owed.is_empty(), "{owed:?}");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn in_rootful_mode_the_agents_runner_is_owed_an_unenrolled_agents_cut() {
    use crate::desired::Component;
    use maknae_vault::Audience;
    bounded(async move {
        let (owed, running, held) =
            unenrolled_while_a_tool_runs(maknae_config::RuntimeMode::Rootful).await;
        let runners: BTreeSet<Component> = [
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
        ]
        .into();
        assert_eq!(running, runners);
        assert!(!held.iter().any(of_hobi), "{held:?}");
        assert_eq!(owed, [Component::Runner(Audience::Agents)].into());
    })
    .await;
}

#[tokio::test]
async fn a_launch_past_its_deadline_is_stopped() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let watch = Watch {
            guard: free(),
            deadline: SystemTime::now() + Duration::from_millis(100),
            kernel: quiet(),
            release: Release::Output,
            grace: STOP_GRACE,
            front_within: ORDER_WITHIN,
            deliver_within: DELIVER_WITHIN,
        };
        let _relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, watch, None).await
        });
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stopping_kernel_closes_the_order_connection_without_stop() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let (stop, kernel) = watch::channel(false);
        let watch = Watch {
            guard: free(),
            deadline: far_future(),
            kernel,
            release: Release::Output,
            grace: STOP_GRACE,
            front_within: ORDER_WITHIN,
            deliver_within: DELIVER_WITHIN,
        };
        let relaying = tokio::spawn(async move {
            let finished = relay_launch(&mut kernel_front, &mut session, None, watch, None).await;
            drop(session);
            finished
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send_replace(true);
        assert_eq!(
            relaying.await.unwrap(),
            Ended {
                finished: Finished::KernelStopping,
                outcome: Outcome::KernelStopping,
                cut: false,
            }
        );
        assert_eq!(next_up(&mut far.order).await, None);
    })
    .await;
}

#[tokio::test]
async fn a_dropped_kernel_watch_never_stops_the_relay() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let watch = Watch {
            guard: free(),
            deadline: far_future(),
            kernel: quiet(),
            release: Release::Output,
            grace: STOP_GRACE,
            front_within: ORDER_WITHIN,
            deliver_within: DELIVER_WITHIN,
        };
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, watch, None).await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(1)))
            .await
            .unwrap();
        let (_, exit) = front_frames(&mut front).await;
        assert_eq!(exit, RunDown::Exit(WireExit::Code(1)));
        assert_eq!(relaying.await.unwrap().finished, Finished::Delivered);
    })
    .await;
}

#[tokio::test]
async fn the_relay_holds_its_budget_place_until_it_ends() {
    bounded(async move {
        let budget = RelayBudget::new(1, 1);
        let hold = budget.take(5).unwrap();
        let (mut session, far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let mut relaying = std::pin::pin!(relay_launch(
            &mut kernel_front,
            &mut session,
            None,
            unwatched(),
            Some(hold),
        ));
        assert!(once(relaying.as_mut()).await.is_none());
        assert!(budget.take(6).is_err());
        drop(far.relay);
        drop(far.order);
        relaying.await;
        assert!(budget.take(6).is_ok());
    })
    .await;
}

#[tokio::test]
async fn a_launch_that_did_not_start_is_recorded_with_its_scrubbed_cause() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        let cause = ReportText::scrub(b"sentinel-874-create failed\n");
        write_framed(&mut far.relay, &RunOutput::Diagnostic(cause.clone()))
            .await
            .unwrap();
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        let (code, step) = (
            LaunchRefusalCode::Image,
            NotStartedStep::Runtime(maknae_proto::component::RuntimeStep::Create),
        );
        write_framed(&mut far.order, &RunDown::NotStarted { code, step })
            .await
            .unwrap();
        let (output, _) = front_frames(&mut front).await;
        assert_eq!(output, vec![RunOutput::End { cut: false }]);
        assert_eq!(
            relaying.await.unwrap().outcome,
            Outcome::NotStarted {
                code,
                step,
                cause: Some(cause),
                stop: None
            }
        );
    })
    .await;
}

#[tokio::test]
async fn a_launch_the_member_stopped_is_recorded_as_stopped_by_the_member() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        assert_eq!(relaying.await.unwrap().outcome, Outcome::Stopped(None));
    })
    .await;
}

#[tokio::test]
async fn a_runner_gone_after_its_end_is_recorded_as_gone() {
    bounded(async move {
        let (mut session, far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        let mut relay = far.relay;
        write_framed(&mut relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        drop(far.order);
        assert_eq!(relaying.await.unwrap(), undelivered(Outcome::RunnerGone));
    })
    .await;
}

#[tokio::test]
async fn a_member_that_never_answers_its_stop_is_let_go_after_the_grace() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let watch = Watch {
            deadline: SystemTime::now(),
            grace: Duration::from_millis(200),
            ..unwatched()
        };
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, watch, None).await
        });
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Unanswered(StopCause::Deadline))
        );
        drop(far.relay);
    })
    .await;
}

#[tokio::test]
async fn a_stop_whose_answer_never_comes_ends_at_its_bound() {
    bounded(async move {
        let (mut session, mut far) = session();
        let by = tokio::time::Instant::now() + Duration::from_millis(200);
        let cause = StopCause::Deadline;
        let answer = stop_answered(&mut session, cause, false, &mut quiet(), None, None, by).await;
        assert_eq!(answer, Outcome::Unanswered(cause));
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
    })
    .await;
}

#[tokio::test]
async fn a_stop_that_cannot_be_sent_still_takes_the_answer_already_there() {
    bounded(async move {
        let (mut session, mut far) = session();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(5)))
            .await
            .unwrap();
        drop(far);
        let (cause, mut kernel) = (StopCause::FrontGone, quiet());
        let answer = stop_answered(&mut session, cause, false, &mut kernel, None, None, grace());
        assert_eq!(
            answer.await,
            Outcome::Exit {
                code: 5,
                stop: Some(cause)
            }
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_guard_that_trips_while_a_stop_waits_for_its_answer_cuts_the_launch() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let (relaying, mut far, _front) = relaying_under(c.on(&cited), None);
        drop(far.relay);
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        let cut =
            tokio::time::timeout(TASK_TICK / 4, read_framed::<RunUp, _>(&mut far.order)).await;
        assert!(matches!(cut, Ok(Ok(RunUp::Cut))), "{cut:?}");
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(2)))
            .await
            .unwrap();
        let ended = relaying.await.unwrap();
        assert_eq!(
            ended.outcome,
            Outcome::Exit {
                code: 2,
                stop: Some(StopCause::Control(ResourceKind::Task))
            }
        );
        assert!(ended.cut_by_kernel());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_guard_that_trips_while_the_exit_is_awaited_cuts_the_launch() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let (relaying, mut far, mut front) = relaying_under(c.on(&cited), None);
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        let end = read_framed::<RunOutput, _>(&mut front).await.unwrap();
        assert_eq!(end, RunOutput::End { cut: false });
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        let cut =
            tokio::time::timeout(TASK_TICK / 4, read_framed::<RunUp, _>(&mut far.order)).await;
        assert!(matches!(cut, Ok(Ok(RunUp::Cut))), "{cut:?}");
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(2)))
            .await
            .unwrap();
        let ended = relaying.await.unwrap();
        assert_eq!(
            ended,
            undelivered(Outcome::Exit {
                code: 2,
                stop: Some(StopCause::Control(ResourceKind::Task))
            })
        );
        assert_eq!(nothing_reached(&mut front).await, Vec::<u8>::new());
    })
    .await;
}

#[tokio::test]
async fn a_late_accepted_is_not_taken_as_the_answer_to_a_stop() {
    bounded(async move {
        let (mut session, mut far) = session();
        let by = tokio::time::Instant::now() + Duration::from_secs(5);
        let answering = tokio::spawn(async move {
            let cause = StopCause::OrderFailed;
            let answer =
                stop_answered(&mut session, cause, false, &mut quiet(), None, None, by).await;
            (answer, session)
        });
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        write_framed(&mut far.order, &RunDown::Accepted)
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        let (answer, _session) = answering.await.unwrap();
        assert_eq!(answer, Outcome::Stopped(Some(StopCause::OrderFailed)));
    })
    .await;
}

#[tokio::test]
async fn a_relay_the_member_cut_is_recorded_as_cut() {
    bounded(async move {
        for cut in [true, false] {
            let (mut session, mut far) = session();
            let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
            let watch = Watch {
                release: Release::StatusOnly,
                ..unwatched()
            };
            let relaying = tokio::spawn(async move {
                relay_launch(&mut kernel_front, &mut session, None, watch, None).await
            });
            write_framed(&mut far.relay, &RunOutput::End { cut })
                .await
                .unwrap();
            write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
                .await
                .unwrap();
            let (output, _) = front_frames(&mut front).await;
            assert_eq!(output, vec![RunOutput::End { cut: false }]);
            let ended = relaying.await.unwrap();
            let exit = Outcome::Exit {
                code: 0,
                stop: None,
            };
            assert_eq!((ended.outcome, ended.cut), (exit, cut));
        }
    })
    .await;
}

#[test]
fn the_outcome_record_carries_whether_the_output_was_cut() {
    for cut in [true, false] {
        let exit = Outcome::Exit {
            code: 0,
            stop: None,
        };
        let audit = exit.audit(ID, "runner", 2001, cut);
        assert_eq!(audit.cut, cut);
    }
}

#[test]
fn each_outcome_is_recorded_in_the_launch_reports_shape() {
    let id = InvocationId([0x87; 16]);
    let audit = |o: Outcome| {
        let a = o.audit(id, "runner", 2001, false);
        assert_eq!(
            (a.invocation.as_str(), a.peer.as_str(), a.launch_uid),
            (id.to_hex().as_str(), "runner", Some(2001))
        );
        assert!(a.bound && a.decided);
        (a.cause, a.code, a.step, a.text)
    };
    let own = |s: &str| s.to_owned();
    assert_eq!(
        audit(Outcome::NotStarted {
            code: LaunchRefusalCode::Image,
            step: NotStartedStep::Confine,
            cause: Some(ReportText::scrub(b"sentinel-874")),
            stop: None,
        }),
        (
            own("not-started"),
            own(LaunchRefusalCode::Image.as_str()),
            Some(own("confine")),
            own("sentinel-874")
        )
    );
    assert_eq!(
        audit(Outcome::Exit {
            code: 3,
            stop: None
        }),
        (own("exit"), own("3"), None, own(""))
    );
    assert_eq!(
        audit(Outcome::Exit {
            code: 3,
            stop: Some(StopCause::Control(ResourceKind::Task))
        }),
        (
            own("exit"),
            own("3"),
            Some(own("control-stop-task")),
            own("")
        )
    );
    assert_eq!(
        audit(Outcome::NotStarted {
            code: LaunchRefusalCode::Image,
            step: NotStartedStep::Confine,
            cause: None,
            stop: Some(StopCause::TaskClosed),
        }),
        (
            own("not-started"),
            own(LaunchRefusalCode::Image.as_str()),
            Some(own("task-closed")),
            own("")
        )
    );
    for (by, step) in [
        (None, "member"),
        (Some(StopCause::TaskClosed), "task-closed"),
        (Some(StopCause::Deadline), "deadline"),
        (Some(StopCause::FrontGone), "front-end-gone"),
        (Some(StopCause::OrderFailed), "order-failed"),
        (Some(StopCause::RunnerGone), "runner-gone"),
    ] {
        assert_eq!(
            audit(Outcome::Stopped(by)),
            (own("stopped"), own("stopped"), Some(own(step)), own(""))
        );
    }
    assert_eq!(
        audit(Outcome::Unanswered(StopCause::Deadline)),
        (
            own("unanswered"),
            own("unanswered"),
            Some(own("deadline")),
            own("")
        )
    );
    for (outcome, kind) in [
        (Outcome::RunnerGone, "runner-gone"),
        (Outcome::KernelStopping, "kernel-stopping"),
    ] {
        assert_eq!(audit(outcome), (own(kind), own(kind), None, own("")));
    }
}

#[test]
fn an_exit_frame_names_the_outcome_and_a_stop_its_cause() {
    let stop = Some(StopCause::Deadline);
    let code = LaunchRefusalCode::Image;
    assert_eq!(
        outcome_of(&RunDown::Exit(WireExit::Code(4)), stop, None),
        Outcome::Exit { code: 4, stop }
    );
    assert_eq!(
        outcome_of(&RunDown::Exit(WireExit::Stopped), stop, None),
        Outcome::Stopped(stop)
    );
    assert_eq!(
        outcome_of(&RunDown::Exit(WireExit::NotStarted { code }), stop, None),
        Outcome::NotStarted {
            code,
            step: NotStartedStep::Other,
            cause: None,
            stop
        }
    );
    assert_eq!(
        outcome_of(&RunDown::Unknown, stop, None),
        Outcome::Unanswered(StopCause::Deadline)
    );
    assert_eq!(
        outcome_of(&RunDown::Accepted, None, None),
        Outcome::RunnerGone
    );
}

fn signed(uid: i64) -> WireObligation {
    let mut params = BTreeMap::new();
    params.insert(SUBJECT_UID.to_owned(), WireAttr::Int(uid));
    params.insert(
        key::ENTRY.to_owned(),
        WireAttr::Str("sentinel-874-entry".into()),
    );
    params.insert(key::PROGRAM.to_owned(), WireAttr::Str("cargo".into()));
    params.insert(key::MODE.to_owned(), WireAttr::Str("open".into()));
    params.insert(
        key::ARGV.to_owned(),
        WireAttr::List(vec!["build".into(), "--x".into()]),
    );
    WireObligation {
        id: key::ID.into(),
        params,
        signature: None,
    }
}

#[test]
fn the_reattach_is_bound_to_the_signed_subject() {
    let none = FixedEnrollment(Default::default());
    assert!(bound_to_caller(&signed(1000), 1000, None, &none));
    assert!(!bound_to_caller(&signed(1000), 1001, None, &none));
    assert!(!bound_to_caller(&signed(-1), u32::MAX, None, &none));
    let mut unsigned = signed(1000);
    unsigned.params.remove(SUBJECT_UID);
    assert!(!bound_to_caller(&unsigned, 1000, None, &none));
    let mut text = signed(1000);
    text.params
        .insert(SUBJECT_UID.to_owned(), WireAttr::Str("1000".into()));
    assert!(!bound_to_caller(&text, 1000, None, &none));
}

#[test]
fn an_agents_reattach_needs_that_uids_enrolled_agent() {
    let hobi = AgentId::parse("hobi").unwrap();
    let jin = AgentId::parse("jin").unwrap();
    let view = FixedEnrollment([(hobi.clone(), 2001)].into_iter().collect());
    assert!(bound_to_caller(&signed(2001), 2001, Some(&hobi), &view));
    assert!(!bound_to_caller(&signed(2001), 2001, Some(&jin), &view));
    assert!(!bound_to_caller(&signed(2002), 2002, Some(&hobi), &view));
}

#[test]
fn the_reattach_is_decided_on_the_signed_tool_for_the_caller() {
    let home = std::path::Path::new("/home/sentinel");
    let request = reattach_request(
        &signed(1000),
        1000,
        Some(home),
        &Stamp::Client,
        Lane::Local,
        None,
        (crate::tool_call::Work::Uncited, None),
    )
    .unwrap();
    assert_eq!(request.action.0, "tool.invoke");
    let r = &request.resource.0;
    assert_eq!(
        r.get(RESOURCE_TOOL_ENTRY),
        Some(&AttrValue::Str("sentinel-874-entry".into()))
    );
    assert_eq!(
        r.get(RESOURCE_TOOL_PROGRAM),
        Some(&AttrValue::Str("cargo".into()))
    );
    assert_eq!(
        r.get(RESOURCE_TOOL_MODE),
        Some(&AttrValue::Str("open".into()))
    );
    assert_eq!(
        r.get(RESOURCE_TOOL_ARGV),
        Some(&AttrValue::List(vec!["build".into(), "--x".into()]))
    );
    assert_eq!(r.get(RESOURCE_TOOL_SHAPE), None);
    assert_eq!(
        r.get(RESOURCE_TOOL_LABELS),
        Some(&AttrValue::Set(BTreeSet::new()))
    );
    assert_eq!(
        r.get(maknae_security::RESOURCE_BINDING_KINDS),
        Some(&AttrValue::Set(BTreeSet::new()))
    );
    let want = stamp_subject(1000, Some(home), &Stamp::Client);
    assert_eq!(request.subject, want);
    assert_eq!(request.context.0, lane_context(Lane::Local));
    let mut shaped = signed(1000);
    shaped
        .params
        .insert(key::SHAPE.to_owned(), WireAttr::Str("issue.view".into()));
    shaped.params.remove(key::ARGV);
    let request = reattach_request(
        &shaped,
        1000,
        None,
        &Stamp::Client,
        Lane::Local,
        None,
        (crate::tool_call::Work::Uncited, None),
    )
    .unwrap();
    assert_eq!(
        request.resource.0.get(RESOURCE_TOOL_SHAPE),
        Some(&AttrValue::Str("issue.view".into()))
    );
    assert_eq!(request.resource.0.get(RESOURCE_TOOL_ARGV), None);
}

struct Never;

impl LaunchTarget for Never {
    fn member(&self) -> &'static str {
        "never"
    }

    fn order(
        &self,
        _: RunOrder,
        _: Option<OwnedFd>,
    ) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(async { Err(LaunchError::Unknown) })
    }

    fn reattach(&self, _: InvocationId) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(async { Err(LaunchError::Unknown) })
    }
}

type Asked = Arc<std::sync::Mutex<Vec<(AgentId, u32)>>>;

/// Helpers that record each agent and uid asked for, and build `built` for each.
fn helpers(built: &Arc<dyn LaunchTarget>) -> (HelperTargets, Asked) {
    let asked: Asked = Arc::default();
    let (seen, built) = (Arc::clone(&asked), Arc::clone(built));
    let helpers: HelperTargets = Arc::new(move |agent: &AgentId, uid: u32| {
        seen.lock().unwrap().push((agent.clone(), uid));
        Some(Arc::clone(&built))
    });
    (helpers, asked)
}

#[test]
fn each_launch_goes_to_the_member_its_mode_and_caller_name() {
    let people: Arc<dyn LaunchTarget> = Arc::new(Never);
    let agents: Arc<dyn LaunchTarget> = Arc::new(Never);
    let helper: Arc<dyn LaunchTarget> = Arc::new(Never);
    let (helpers, asked) = self::helpers(&helper);
    let launching = Launching {
        people: Some(Arc::clone(&people)),
        agents: Some(Arc::clone(&agents)),
        helpers: Some(helpers),
        ..Launching::default()
    };
    let is = |got: Option<Arc<dyn LaunchTarget>>, want: &Arc<dyn LaunchTarget>| {
        got.is_some_and(|g| Arc::ptr_eq(&g, want))
    };
    let hobi = AgentId::parse("hobi").unwrap();
    let agent = Some((&hobi, 2001));
    assert!(is(launching.target(None, RuntimeMode::Rootful), &people));
    assert!(is(launching.target(agent, RuntimeMode::Rootful), &agents));
    assert!(asked.lock().unwrap().is_empty(), "rootful asks no helper");
    assert!(launching.target(None, RuntimeMode::Rootless).is_none());
    assert!(is(launching.target(agent, RuntimeMode::Rootless), &helper));
    assert_eq!(*asked.lock().unwrap(), vec![(hobi.clone(), 2001)]);
    assert!(Launching::default()
        .target(None, RuntimeMode::Rootful)
        .is_none());
    assert!(Launching::default()
        .target(agent, RuntimeMode::Rootless)
        .is_none());
}

#[test]
fn each_helper_is_dialled_on_its_uids_production_sockets_as_its_agent() {
    use maknae_vault::test_pki::TestCa;
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (dir, client) = offline_client(&ca);
    let pin = crate::test_fixtures::offline_pin(dir.path());
    let trust = ControlTrust::from_pin(
        &pin,
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let hobi = AgentId::parse("hobi").unwrap();
    let helper = MemberSockets::helper(hobi.clone(), 2001, client, trust);
    assert_eq!(
        helper.order,
        PathBuf::from("/run/maknae-launch-order/2001.sock")
    );
    assert_eq!(
        helper.relay,
        PathBuf::from("/run/maknae-launch-order/2001-relay.sock")
    );
    assert_eq!(
        helper.end,
        maknae_vault::MemberEnd::helper(hobi.clone(), 2001)
    );
    let (dir, client) = offline_client(&ca);
    let pin = crate::test_fixtures::offline_pin(dir.path());
    let built = Launching::member_helper(
        &client,
        &pin,
        &maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    assert!(built(&hobi, 2001).is_some());
}

#[test]
fn each_launch_error_names_its_cause_and_posture() {
    let cases = [
        (
            LaunchError::Dial("x".into()),
            "could not be reached: x",
            Posture::Unavailable,
        ),
        (
            LaunchError::Refused(LaunchRefusalCode::Unhardened),
            "refused the launch: unhardened",
            Posture::Unauthorized,
        ),
        (
            LaunchError::Refused(LaunchRefusalCode::Stopped),
            "refused the launch: stopped",
            Posture::Unauthorized,
        ),
        (
            LaunchError::Refused(LaunchRefusalCode::Busy),
            "refused the launch: busy",
            Posture::Unavailable,
        ),
        (
            LaunchError::Refused(LaunchRefusalCode::Full),
            "refused the launch: full",
            Posture::Unavailable,
        ),
        (
            LaunchError::Io("y".into()),
            "order connection failed: y",
            Posture::Unavailable,
        ),
        (
            LaunchError::Unknown,
            "holds no such launch",
            Posture::Unauthorized,
        ),
        (
            LaunchError::Unlocked,
            "could not be locked in RAM",
            Posture::Unavailable,
        ),
    ];
    for (e, text, posture) in cases {
        assert!(e.audit().contains(text), "{}", e.audit());
        assert_eq!(e.posture(), posture);
    }
}

#[test]
fn the_boot_builds_one_runner_per_audience() {
    let asked = std::sync::Mutex::new(Vec::new());
    let target = |audience| -> Result<Arc<dyn LaunchTarget>, String> {
        asked.lock().unwrap().push(audience);
        Ok(Arc::new(Never))
    };
    let (people, agents) = runners(target).unwrap();
    assert!(people.is_some() && agents.is_some());
    assert_eq!(
        *asked.lock().unwrap(),
        vec![
            maknae_vault::Audience::People,
            maknae_vault::Audience::Agents
        ]
    );
    let refused = runners(|_| Err("sentinel-874-no-end".to_owned()));
    assert_eq!(refused.err().as_deref(), Some("sentinel-874-no-end"));
}

#[test]
fn the_boot_verifier_takes_only_this_deployments_signed_launches() {
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
    maknae_crypto::init().unwrap();
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let kernel = ca.kernel(maknae_crypto::plane_key::PlaneKey::MlDsa87, None);
    let ob = maknae_vault::launch_sig::sign_launch(&kernel, signed(1000)).unwrap();
    assert!(verifier(ca.trust(), TRUST_DOMAIN.into())(&ob));
    assert!(!verifier(ca.trust(), "sentinel-874-other".into())(&ob));
    let other = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    assert!(!verifier(other.trust(), TRUST_DOMAIN.into())(&ob));
    let mut tampered = ob.clone();
    tampered
        .params
        .insert(SUBJECT_UID.to_owned(), WireAttr::Int(1001));
    assert!(!verifier(ca.trust(), TRUST_DOMAIN.into())(&tampered));
}

#[test]
fn the_boot_launching_carries_its_runners_verifier_and_budget() {
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
    maknae_crypto::init().unwrap();
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let kernel = ca.kernel(maknae_crypto::plane_key::PlaneKey::MlDsa87, None);
    let ob = maknae_vault::launch_sig::sign_launch(&kernel, signed(1000)).unwrap();
    let transport = maknae_config::TransportConfig {
        relay_max_launches: 1,
        relay_max_per_uid: 1,
        ..maknae_config::TransportConfig::default()
    };
    let never = |_| -> Result<Arc<dyn LaunchTarget>, String> { Ok(Arc::new(Never)) };
    let helper: Arc<dyn LaunchTarget> = Arc::new(Never);
    let (helpers, asked) = self::helpers(&helper);
    let booted = Launching::at_boot(never, helpers, &ca.trust(), TRUST_DOMAIN, &transport).unwrap();
    assert!(booted.people.is_some() && booted.agents.is_some());
    let hobi = AgentId::parse("hobi").unwrap();
    for agent in [None, Some((&hobi, 2001))] {
        assert!(
            booted.target(agent, RuntimeMode::Rootful).is_some(),
            "a reload into rootful finds the runners a rootless boot built"
        );
    }
    assert!(booted.target(None, RuntimeMode::Rootless).is_none());
    assert!(booted
        .target(Some((&hobi, 2001)), RuntimeMode::Rootless)
        .is_some_and(|got| Arc::ptr_eq(&got, &helper)));
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert!(booted.verify.as_ref().is_some_and(|v| v(&ob)));
    let held = booted.budget.take(5).unwrap();
    assert!(
        booted.budget.take(6).is_err(),
        "relay_max_launches is the transport's"
    );
    drop(held);
    let (helpers, _) = self::helpers(&helper);
    let refused = Launching::at_boot(
        |_| Err("sentinel-874-no-end".to_owned()),
        helpers,
        &ca.trust(),
        TRUST_DOMAIN,
        &transport,
    );
    assert_eq!(refused.err().as_deref(), Some("sentinel-874-no-end"));
}

#[test]
fn each_runner_is_dialled_on_its_audiences_production_sockets() {
    use maknae_vault::test_pki::TestCa;
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (dir, client) = offline_client(&ca);
    let pin = crate::test_fixtures::offline_pin(dir.path());
    let trust = ControlTrust::from_pin(
        &pin,
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let people = MemberSockets::runner(
        maknae_vault::Audience::People,
        Arc::clone(&client),
        Arc::clone(&trust),
    );
    assert_eq!(
        people.order,
        PathBuf::from(maknae_proto::launch::RUNNER_SOCKET)
    );
    assert_eq!(
        people.relay,
        PathBuf::from(maknae_proto::launch::RUNNER_RELAY_SOCKET)
    );
    assert_eq!(
        people.end,
        maknae_vault::MemberEnd::runner(maknae_vault::Audience::People)
    );
    let agents = MemberSockets::runner(maknae_vault::Audience::Agents, client, trust);
    assert_eq!(
        agents.order,
        PathBuf::from(maknae_proto::launch::RUNNER_AGENT_SOCKET)
    );
    assert_eq!(
        agents.relay,
        PathBuf::from(maknae_proto::launch::RUNNER_AGENT_RELAY_SOCKET)
    );
    assert_eq!(
        agents.end,
        maknae_vault::MemberEnd::runner(maknae_vault::Audience::Agents)
    );
}

#[test]
fn the_boot_member_runner_builds_both_rootful_runners() {
    use maknae_vault::test_pki::TestCa;
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (dir, client) = offline_client(&ca);
    let pin = crate::test_fixtures::offline_pin(dir.path());
    let crl = maknae_vault::Crl::none();
    let runner = Launching::member_runner(&client, &pin, &crl, maknae_crypto::Internal::default());
    for audience in [
        maknae_vault::Audience::People,
        maknae_vault::Audience::Agents,
    ] {
        assert!(runner(audience).is_ok(), "{audience:?}");
    }
}

#[test]
fn a_reattached_launch_keeps_its_signed_deadline() {
    let mut ob = signed(1000);
    let ms: i64 = 4_102_444_800_000;
    ob.params
        .insert(key::DEADLINE.to_owned(), WireAttr::Int(ms));
    assert_eq!(
        deadline_of(&ob),
        std::time::UNIX_EPOCH + Duration::from_millis(4_102_444_800_000)
    );
    ob.params
        .insert(key::DEADLINE.to_owned(), WireAttr::Int(-1));
    assert_eq!(deadline_of(&ob), std::time::UNIX_EPOCH);
    ob.params.remove(key::DEADLINE);
    assert_eq!(deadline_of(&ob), std::time::UNIX_EPOCH);
}

#[test]
fn an_agents_reattach_must_cite_a_working_task() {
    let store = Arc::new(TaskStore::new());
    let cited = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
    let mut g = on_task(&store, &cited);
    assert_eq!(untasked(false, None, &mut g), None);
    assert_eq!(untasked(true, Some(&cited), &mut g), None);
    assert_eq!(
        untasked(true, None, &mut g).as_deref(),
        Some(crate::tool_invoke::NO_TASK)
    );
    store
        .stop(&cited.signed.task.task_id, &maknae_proto::Tasker::Uid(1000))
        .unwrap();
    assert_eq!(
        untasked(true, Some(&cited), &mut g).as_deref(),
        Some(crate::tool_invoke::NOT_WORKING)
    );
    assert_eq!(untasked(false, Some(&cited), &mut g), None);
}

#[test]
fn a_memlock_limit_below_the_relay_budgets_pin_is_warned_at_start() {
    assert_eq!(memlock_warning(None, 1000, 32), None, "unlimited");
    assert_eq!(memlock_warning(Some(1000), 1000, 32), None);
    assert_eq!(memlock_warning(Some(2000), 1000, 32), None);
    let warned = memlock_warning(Some(999), 1000, 32).expect("a warning");
    assert!(warned.contains("RLIMIT_MEMLOCK is 999 bytes"), "{warned}");
    assert!(warned.contains("1000 bytes"), "{warned}");
    assert!(warned.contains("relay_max_launches = 32"), "{warned}");
}

#[test]
fn a_reattach_is_bound_to_the_task_the_launch_was_signed_for() {
    let store = TaskStore::new();
    let own = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
    let other = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
    assert_ne!(own.signed.task.task_id, other.signed.task.task_id);
    let mut ob = signed(2001);
    assert!(signed_for_task(&ob, None), "neither names a task");
    assert!(
        !signed_for_task(&ob, Some(&own)),
        "a launch signed for no task"
    );
    ob.params.insert(
        key::TASK.to_owned(),
        WireAttr::Str(own.signed.task.task_id.to_string()),
    );
    assert!(signed_for_task(&ob, Some(&own)));
    assert!(!signed_for_task(&ob, Some(&other)));
    assert!(
        !signed_for_task(&ob, None),
        "a person cannot take a task's launch"
    );

    let entry = |stamp| crate::launch_ledger::Entry {
        uid: 2001,
        conversation: None,
        deadline: far_future(),
        stamp,
        lane: Lane::Local,
        binding: None,
    };
    let agent = AgentId::parse("hobi").unwrap();
    let stamped = crate::proxy_identity::GrantStamp::Agent {
        agent: agent.clone(),
        task: Some(TaskStamp::of(&own)),
    };
    assert_eq!(
        ledger_task(&entry(stamped)),
        Some((own.signed.task.task_id, own.run))
    );
    let untasked = crate::proxy_identity::GrantStamp::Agent { agent, task: None };
    assert_eq!(ledger_task(&entry(untasked)), None);
    assert_eq!(
        ledger_task(&entry(crate::proxy_identity::GrantStamp::Client)),
        None
    );
}

#[tokio::test]
async fn the_kernel_refuses_a_helper_leaf_for_another_agent() {
    use maknae_crypto::rcgen::PKCS_ML_DSA_87;
    use maknae_vault::test_pki::TestCa;
    bounded(async move {
        let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let int = ca.intermediate("maknae-int", &PKCS_ML_DSA_87);
        let trust = ControlTrust::from_pin(
            &int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (_dir, client) = offline_client(&ca);
        let me = maknae_io::effective_uid();
        let hobi = AgentId::parse("hobi").unwrap();
        let rubi = AgentId::parse("rubi").unwrap();
        let helper = MemberSockets::helper(hobi.clone(), me, client, Arc::clone(&trust));
        let expect = helper.end.san_rule("dev-01");
        let (kernel_chain, kernel_key) = int.leaf_der(
            &maknae_vault::Plane::Kernel.uri_san("dev-01"),
            &PKCS_ML_DSA_87,
        );
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let mut dialled = Vec::new();
        for (n, served) in [
            maknae_vault::helper_uri_san("dev-01", &rubi),
            maknae_vault::agent_uri_san("dev-01", &hobi),
            maknae_vault::helper_uri_san("dev-01", &hobi),
        ]
        .into_iter()
        .enumerate()
        {
            let path = sockets.path().join(format!("{n}.sock"));
            let serving = serve_once(&int, &trust, &path, &served);
            let stream = maknae_vault::PlaneConnector::connect_control_as_for_test(
                &path,
                kernel_chain.clone(),
                kernel_key.clone(),
                &trust,
                expect.clone(),
            )
            .await;
            dialled.push(stream.is_ok_and(|s| helper.end.admit(&s).is_ok()));
            serving.abort();
        }
        assert_eq!(
            dialled,
            [false, false, true],
            "only hobi's own helper leaf is admitted"
        );
    })
    .await;
}

/// A member whose order socket refuses every dial and whose relay is whatever the test set.
struct Dials {
    relay: std::sync::Mutex<Option<Result<UnixStream, LaunchError>>>,
}

impl Dials {
    fn relaying(relay: Result<UnixStream, LaunchError>) -> Arc<dyn MemberDial> {
        Arc::new(Self {
            relay: std::sync::Mutex::new(Some(relay)),
        })
    }
}

impl MemberDial for Dials {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>> {
        Box::pin(async { Err(LaunchError::Dial("sentinel-874-down".into())) })
    }

    fn relay(&self) -> BoxFuture<'_, Result<UnixStream, LaunchError>> {
        let relay = self.relay.lock().unwrap().take();
        Box::pin(async move { relay.unwrap_or(Err(LaunchError::Unknown)) })
    }
}

fn inputs() -> LaunchInputsWire {
    LaunchInputsWire {
        stdin: None,
        files: Vec::new(),
    }
}

fn io_failed(r: Result<impl std::fmt::Debug, LaunchError>) -> bool {
    matches!(r, Err(LaunchError::Io(_)))
}

#[tokio::test]
async fn an_order_connection_the_runner_left_is_an_io_failure() {
    bounded(async move {
        let (mut session, far) = session();
        drop(far.order);
        assert!(io_failed(session.up(&RunUp::Stop).await));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_runner_that_never_answers_times_out() {
    let (mut session, _far) = session();
    match session.exit().await {
        Err(LaunchError::Io(why)) => assert_eq!(why, "timed out"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_delivery_needs_its_relay_and_the_runners_accepted() {
    bounded(async move {
        let credentials = LaunchCredentials::new([7; 16]);

        let (mut session, _far) = self::session();
        session.relay = None;
        assert!(matches!(
            session.deliver(&credentials, &inputs()).await,
            Err(LaunchError::Unknown)
        ));

        let (mut session, far) = self::session();
        drop(far.relay);
        assert!(io_failed(session.deliver(&credentials, &inputs()).await));

        let (mut session, mut far) = self::session();
        write_framed(&mut far.order, &RunDown::Unknown)
            .await
            .unwrap();
        assert!(matches!(
            session.deliver(&credentials, &inputs()).await,
            Err(LaunchError::Refused(LaunchRefusalCode::Frame))
        ));

        let (mut session, far) = self::session();
        drop(far.order);
        assert!(io_failed(session.deliver(&credentials, &inputs()).await));
    })
    .await;
}

#[tokio::test]
async fn an_attach_needs_a_dial_and_a_relay_that_takes_its_ticket() {
    bounded(async move {
        let (mut session, _far) = self::session();
        assert!(matches!(session.attach().await, Err(LaunchError::Unknown)));

        let (mut session, _far) = self::session();
        session.dial = Some(Dials::relaying(Err(LaunchError::Dial("relay".into()))));
        assert!(matches!(session.attach().await, Err(LaunchError::Dial(_))));

        let (relay, gone) = UnixStream::pair().unwrap();
        drop(gone);
        let (mut session, _far) = self::session();
        session.dial = Some(Dials::relaying(Ok(relay)));
        assert!(io_failed(session.attach().await));
    })
    .await;
}

#[tokio::test]
async fn an_unreachable_runner_refuses_both_an_order_and_a_reattach() {
    bounded(async move {
        let target = RunnerTarget::new(
            maknae_vault::Audience::People,
            Dials::relaying(Err(LaunchError::Unknown)),
        );
        let order = RunOrder {
            invocation: ID,
            obligation: signed(1000),
            pull: None,
            proxy: None,
            ticket: RelayTicket::new([7; RELAY_TICKET_LEN]),
            scope: WorkScope {
                uid: 1000,
                agent: None,
                task: None,
                since: 0,
            },
        };
        for result in [target.order(order, None).await, target.reattach(ID).await] {
            match result {
                Err(LaunchError::Dial(why)) => assert_eq!(why, "sentinel-874-down"),
                other => panic!("{:?}", other.err()),
            }
        }
    })
    .await;
}

#[test]
fn a_ca_pin_the_control_plane_cannot_trust_builds_no_member() {
    use maknae_vault::test_pki::TestCa;
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (_dir, client) = offline_client(&ca);
    let pin = maknae_vault::CaBundle {
        int_der: vec![0x30],
    };
    assert!(Launching::member_runner(
        &client,
        &pin,
        &maknae_vault::Crl::none(),
        maknae_crypto::Internal::default()
    )(maknae_vault::Audience::People)
    .is_err());
    assert!(Launching::member_helper(
        &client,
        &pin,
        &maknae_vault::Crl::none(),
        maknae_crypto::Internal::default()
    )
    .is_err());
}

#[test]
fn the_members_anchor_under_the_setting_they_are_given() {
    use maknae_vault::test_pki::TestCa;
    let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (_dir, client) = offline_client(&ca);
    let site = TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
    let pin = site.pin();
    let crl = maknae_vault::Crl::none();
    let outside = maknae_crypto::Internal {
        own_ca: false,
        ..maknae_crypto::Internal::default()
    };
    let people = maknae_vault::Audience::People;
    assert!(Launching::member_runner(&client, &pin, &crl, outside)(people).is_ok());
    assert!(Launching::member_helper(&client, &pin, &crl, outside).is_ok());
    let own = maknae_crypto::Internal::default();
    assert!(Launching::member_runner(&client, &pin, &crl, own)(people).is_err());
    assert!(Launching::member_helper(&client, &pin, &crl, own).is_err());
}

#[test]
fn the_runners_are_built_only_when_both_audiences_build() {
    let never: Arc<dyn LaunchTarget> = Arc::new(Never);
    let failing = |bad: maknae_vault::Audience| {
        let never = Arc::clone(&never);
        move |a: maknae_vault::Audience| match a == bad {
            true => Err(format!("sentinel-874-{a:?}")),
            false => Ok(Arc::clone(&never)),
        }
    };
    for bad in [
        maknae_vault::Audience::People,
        maknae_vault::Audience::Agents,
    ] {
        assert_eq!(
            runners(failing(bad)).err(),
            Some(format!("sentinel-874-{bad:?}"))
        );
    }
    let built = runners(|_| Ok(Arc::clone(&never))).unwrap();
    assert!(built.0.is_some() && built.1.is_some());
}

#[test]
fn a_parameter_that_is_not_text_is_absent() {
    let mut ob = signed(1000);
    ob.params.insert(key::TASK.to_owned(), WireAttr::Int(7));
    assert_eq!(str_param(&ob, key::TASK), None);
    ob.params
        .insert(key::TASK.to_owned(), WireAttr::Str("t".into()));
    assert_eq!(str_param(&ob, key::TASK), Some("t"));
}

#[tokio::test]
async fn a_session_without_its_relay_delivers_nothing() {
    bounded(async move {
        let (mut session, mut far) = session();
        session.relay = None;
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 10);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Stopped(Some(StopCause::RunnerGone)))
        );
    })
    .await;
}

#[tokio::test]
async fn an_answer_that_is_not_an_exit_is_not_delivered() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Accepted)
            .await
            .unwrap();
        assert_eq!(relaying.await.unwrap().finished, Finished::Undelivered);
        assert_eq!(next_up(&mut far.order).await, None);
    })
    .await;
}

#[tokio::test]
async fn an_exit_the_runner_cannot_be_told_was_delivered_is_undelivered() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relaying = tokio::spawn(async move {
            relay_launch(&mut kernel_front, &mut session, None, unwatched(), None).await
        });
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        drop(far.order);
        let (_, exit) = front_frames(&mut front).await;
        assert_eq!(exit, RunDown::Exit(WireExit::Code(0)));
        assert_eq!(relaying.await.unwrap().finished, Finished::Undelivered);
    })
    .await;
}

#[tokio::test]
async fn a_front_end_closing_after_the_deadline_stop_sends_no_second_stop() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let past = Watch {
            deadline: SystemTime::now() - Duration::from_secs(1),
            ..unwatched()
        };
        {
            let mut relaying = std::pin::pin!(relay_launch(
                &mut kernel_front,
                &mut session,
                None,
                past,
                None
            ));
            let first = tokio::select! {
                up = next_up(&mut far.order) => up,
                _ = relaying.as_mut() => unreachable!("the relay ended before its stop"),
            };
            assert_eq!(first, Some(RunUp::Stop));
            drop(front);
            assert!(
                once(relaying.as_mut()).await.is_none(),
                "the close is taken"
            );
            drop(far.relay);
            write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
                .await
                .unwrap();
            assert_eq!(
                relaying.await,
                undelivered(Outcome::Stopped(Some(StopCause::Deadline)))
            );
        }
        drop(session);
        assert_eq!(next_up(&mut far.order).await, None, "one stop only");
    })
    .await;
}

#[tokio::test]
async fn a_runner_whose_production_sockets_cannot_be_reached_is_a_dial_failure() {
    use maknae_vault::test_pki::TestCa;
    bounded(async move {
        let ca = TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (dir, client) = offline_client(&ca);
        let pin = crate::test_fixtures::offline_pin(dir.path());
        let trust = ControlTrust::from_pin(
            &pin,
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let people = MemberSockets::runner(maknae_vault::Audience::People, client, trust);
        assert!(matches!(people.order().await, Err(LaunchError::Dial(_))));
        assert!(matches!(people.relay().await, Err(LaunchError::Dial(_))));
    })
    .await;
}

#[tokio::test]
async fn a_stop_keeps_its_relay_hold_until_the_runner_answers() {
    bounded(async move {
        let budget = RelayBudget::new(1, 1);
        let (mut session, mut far) = session();
        let mut kernel = quiet();
        {
            let mut stopping = std::pin::pin!(stop_answered(
                &mut session,
                StopCause::Deadline,
                false,
                &mut kernel,
                None,
                Some(budget.take(5).unwrap()),
                grace(),
            ));
            assert!(
                once(stopping.as_mut()).await.is_none(),
                "it awaits the answer"
            );
            assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
            assert!(budget.take(6).is_err(), "the hold outlives the Stop");
            write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
                .await
                .unwrap();
            stopping.await;
        }
        assert!(budget.take(6).is_ok(), "the answer released the hold");
        drop(session);
        assert_eq!(next_up(&mut far.order).await, None);
    })
    .await;
}

#[tokio::test]
async fn a_stop_already_sent_is_not_sent_again_and_its_answer_is_still_awaited() {
    bounded(async move {
        let budget = RelayBudget::new(1, 1);
        let (mut session, mut far) = session();
        let mut kernel = quiet();
        {
            let mut stopping = std::pin::pin!(stop_answered(
                &mut session,
                StopCause::Deadline,
                true,
                &mut kernel,
                None,
                Some(budget.take(5).unwrap()),
                grace(),
            ));
            assert!(once(stopping.as_mut()).await.is_none());
            assert!(budget.take(6).is_err());
            write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
                .await
                .unwrap();
            stopping.await;
        }
        assert!(budget.take(6).is_ok());
        drop(session);
        assert_eq!(next_up(&mut far.order).await, None, "no second stop");
    })
    .await;
}

#[tokio::test]
async fn held_output_is_never_sent_a_stop_and_ends_at_once_when_the_front_end_is_gone() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (front, mut kernel_front) = tokio::io::duplex(1 << 20);
        drop(front);
        let past = Watch {
            deadline: SystemTime::now() - Duration::from_secs(1),
            ..unwatched()
        };
        let known = Some(RunDown::Exit(WireExit::Code(0)));
        {
            let mut relaying = std::pin::pin!(relay_launch(
                &mut kernel_front,
                &mut session,
                known,
                past,
                None
            ));
            assert!(
                once(relaying.as_mut()).await.is_none(),
                "the close is taken"
            );
            write_framed(&mut far.relay, &chunk(b"sentinel-874-held"))
                .await
                .unwrap();
            assert_eq!(relaying.await.finished, Finished::Undelivered);
        }
        drop(session);
        assert_eq!(next_up(&mut far.order).await, None, "no stop");
    })
    .await;
}

#[tokio::test]
async fn held_output_to_a_front_end_that_stops_reading_ends_undelivered() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (_front, mut kernel_front) = tokio::io::duplex(64);
        let sending = tokio::spawn(async move {
            for _ in 0..8 {
                let big = RunOutput::Chunk {
                    stream: OutputStream::Stdout,
                    bytes: Bytes::new(Zeroizing::new(vec![b'h'; 60 * 1024])),
                };
                if write_framed(&mut far.relay, &big).await.is_err() {
                    break;
                }
            }
            far
        });
        let known = Some(RunDown::Exit(WireExit::Code(0)));
        let ended = relay_launch(&mut kernel_front, &mut session, known, stalled(), None).await;
        let exit = Outcome::Exit {
            code: 0,
            stop: None,
        };
        assert_eq!(ended, undelivered(exit), "sentinel-874-stalled");
        drop(session);
        let mut far = sending.await.unwrap();
        assert_eq!(next_up(&mut far.order).await, None, "no stop, no delivered");
    })
    .await;
}

#[tokio::test]
async fn held_output_a_member_trickles_ends_undelivered_at_its_delivery_bound() {
    bounded(async move {
        let (mut session, mut far) = session();
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        write_framed(&mut far.relay, &chunk(b"sentinel-874-trickle"))
            .await
            .unwrap();
        let known = Some(RunDown::Exit(WireExit::Code(0)));
        let ended = relay_launch(&mut kernel_front, &mut session, known, stalled(), None).await;
        let exit = Outcome::Exit {
            code: 0,
            stop: None,
        };
        assert_eq!(ended, undelivered(exit));
        assert_eq!(
            read_framed::<RunOutput, _>(&mut front).await.unwrap(),
            chunk(b"sentinel-874-trickle")
        );
        drop(session);
        assert_eq!(next_up(&mut far.order).await, None, "no stop, no delivered");
    })
    .await;
}

#[test]
fn only_an_obligation_signed_redacted_releases_output() {
    let signed = |to: Option<WireAttr>| WireObligation {
        id: key::ID.into(),
        params: to
            .map(|to| (key::OUTPUT_TO_MODEL.to_string(), to))
            .into_iter()
            .collect(),
        signature: None,
    };
    assert_eq!(
        release_of(&signed(Some(WireAttr::Str("redacted".into()))), None),
        Release::Output
    );
    for to in [
        Some(WireAttr::Str("status_only".into())),
        Some(WireAttr::Str("sentinel-874-unknown".into())),
        Some(WireAttr::Int(1)),
        None,
    ] {
        assert_eq!(
            release_of(&signed(to.clone()), None),
            Release::StatusOnly,
            "{to:?}"
        );
    }
}

fn forge_credentials(
    token: &[u8],
    slot: maknae_io::credential::CredentialSlot,
) -> LaunchCredentials {
    let mut credentials = LaunchCredentials::new([0; 16]);
    maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(token.to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(&mut credentials, slot)
        .unwrap();
    credentials
}

#[test]
fn a_redacted_launch_with_a_credential_releases_output_only_once_the_kernel_can_screen_it() {
    let mut ob = WireObligation {
        id: key::ID.into(),
        params: [
            (
                key::OUTPUT_TO_MODEL.to_string(),
                WireAttr::Str("redacted".into()),
            ),
            (
                maknae_proto::launch::CREDENTIAL_DELIVERY.to_string(),
                WireAttr::Set(vec!["env:GH_TOKEN".into()]),
            ),
        ]
        .into_iter()
        .collect(),
        signature: None,
    };
    let env = || maknae_io::credential::CredentialSlot::env_var("GH_TOKEN").unwrap();
    let screenable = forge_credentials(b"sentinel-874-own-token", env());
    assert_eq!(release_of(&ob, Some(&screenable)), Release::Output);
    let short = forge_credentials(b"s874", env());
    assert_eq!(release_of(&ob, Some(&short)), Release::StatusOnly);
    let file = forge_credentials(
        b"sentinel-874-own-token",
        maknae_io::credential::CredentialSlot::file("token").unwrap(),
    );
    assert_eq!(release_of(&ob, Some(&file)), Release::StatusOnly);
    assert_eq!(release_of(&ob, None), Release::StatusOnly, "a reattach");
    ob.params.remove(maknae_proto::launch::CREDENTIAL_DELIVERY);
    assert_eq!(release_of(&ob, None), Release::Output);
    assert_eq!(
        release_of(&ob, Some(&LaunchCredentials::new([0; 16]))),
        Release::Output
    );
}

#[test]
fn each_target_names_its_member_for_the_outcome_record() {
    let runner = RunnerTarget::new(
        maknae_vault::Audience::People,
        Dials::relaying(Err(LaunchError::Unknown)),
    );
    let helper = HelperTarget::new(
        AgentId::parse("hobi").unwrap(),
        2001,
        Dials::relaying(Err(LaunchError::Unknown)),
    );
    assert_eq!(runner.member(), "runner");
    assert_eq!(helper.member(), "helper");
}

/// A member that counts each order dial and each relay dial, refusing both.
#[derive(Default)]
struct Counted {
    orders: std::sync::atomic::AtomicUsize,
    relays: std::sync::atomic::AtomicUsize,
}

impl MemberDial for Counted {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>> {
        self.orders
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err(LaunchError::Dial("sentinel-875-order".into())) })
    }

    fn relay(&self) -> BoxFuture<'_, Result<UnixStream, LaunchError>> {
        self.relays
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err(LaunchError::Unknown) })
    }
}

#[tokio::test]
async fn the_standing_session_is_dialed_on_the_order_endpoint_under_the_members_role() {
    use crate::desired::link::{OrderEndpoint, StandingDial};
    let counted = Arc::new(Counted::default());
    let dial: Arc<dyn MemberDial> = Arc::clone(&counted) as Arc<dyn MemberDial>;
    let hobi = AgentId::parse("hobi").unwrap();
    let runner = RunnerTarget::new(maknae_vault::Audience::Agents, Arc::clone(&dial));
    let helper = HelperTarget::new(hobi, 2001, Arc::clone(&dial));
    for target in [&runner as &dyn LaunchTarget, &helper] {
        let got = target.dial().expect("a launch member names its dial");
        assert!(Arc::ptr_eq(&got, &dial), "{}", target.member());
    }
    assert!(Never.dial().is_none());
    let opened = OrderEndpoint(dial).open().await;
    assert!(
        matches!(&opened, Err(e) if e.contains("sentinel-875-order")),
        "{:?}",
        opened.err()
    );
    assert_eq!(counted.orders.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(counted.relays.load(std::sync::atomic::Ordering::SeqCst), 0);
}

const HOBI_UID: u32 = 2001;
const BOB: u32 = 1000;

/// The kernel's control state, its task store and its enrollment view, for guarded relays.
struct Ctl {
    desired: Arc<crate::desired::Desired>,
    tasks: Arc<TaskStore>,
    view: Arc<crate::test_fixtures::Swap>,
    guards: Guards,
}

fn hobi() -> maknae_config::AgentId {
    maknae_config::AgentId::parse("hobi").unwrap()
}

fn enrolled() -> FixedEnrollment {
    FixedEnrollment([(hobi(), HOBI_UID)].into())
}

fn containing(uids: &[u32]) -> crate::enrollment::Containing<FixedEnrollment> {
    crate::enrollment::Containing(enrolled(), uids.iter().copied().collect())
}

fn ctl() -> Ctl {
    let desired = crate::desired::Desired::in_memory(1).unwrap();
    let tasks = Arc::new(TaskStore::new().with_cut_log(desired.clone()));
    let view = Arc::new(crate::test_fixtures::Swap::over(enrolled()));
    let guards = Guards::new(Arc::clone(&desired), Arc::clone(&tasks), view.clone());
    Ctl {
        desired,
        tasks,
        view,
        guards,
    }
}

impl Ctl {
    fn working(&self) -> CitedTask {
        crate::test_fixtures::cited_task_in(&self.tasks, "hobi", HOBI_UID, Vec::new())
    }

    fn on(&self, cited: &CitedTask) -> Guard {
        self.guards
            .guard(HOBI_UID, Some(&hobi()), Some(&TaskStamp::of(cited)), 0)
    }

    fn publish(&self, view: &dyn crate::enrollment::EnrollmentView) {
        self.desired.refresh(&self.tasks, view);
    }
}

/// A launch relaying under `guard`, with the runner's ends and the front end's.
fn relaying_under(
    guard: Guard,
    known: Option<RunDown>,
) -> (tokio::task::JoinHandle<Ended>, Far, tokio::io::DuplexStream) {
    let watch = Watch {
        guard,
        ..unwatched()
    };
    relaying_with(watch, known, 1 << 20)
}

/// As `relaying_under`, under `watch`, with a front end that buffers `front` bytes.
fn relaying_with(
    watch: Watch,
    known: Option<RunDown>,
    front: usize,
) -> (tokio::task::JoinHandle<Ended>, Far, tokio::io::DuplexStream) {
    let (mut session, far) = session();
    let (front, mut kernel_front) = tokio::io::duplex(front);
    let relaying = tokio::spawn(async move {
        relay_launch(&mut kernel_front, &mut session, known, watch, None).await
    });
    (relaying, far, front)
}

/// The runner reads `Cut` within `within`, then sends more output and an ordinary exit: none
/// of it reaches the front end, nothing is delivered, and the outcome is returned.
async fn cut_within(
    within: Duration,
    relaying: tokio::task::JoinHandle<Ended>,
    mut far: Far,
    mut front: tokio::io::DuplexStream,
) -> Outcome {
    let cut = tokio::time::timeout(within, read_framed::<RunUp, _>(&mut far.order)).await;
    assert!(matches!(cut, Ok(Ok(RunUp::Cut))), "{cut:?}");
    let _ = write_framed(&mut far.relay, &chunk(b"sentinel-875-after-cut")).await;
    let _ = write_framed(&mut far.relay, &RunOutput::End { cut: false }).await;
    write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
        .await
        .unwrap();
    let ended = relaying.await.unwrap();
    assert_eq!(ended.finished, Finished::Undelivered);
    assert_eq!(nothing_reached(&mut front).await, Vec::<u8>::new());
    assert_eq!(next_up(&mut far.order).await, None, "no Delivered");
    ended.outcome
}

/// What `cut_within` returns: the member's exit code beside the stop it answered.
fn cut_exit(cause: StopCause) -> Outcome {
    Outcome::Exit {
        code: 0,
        stop: Some(cause),
    }
}

/// What the front end received, read once the kernel's end is gone.
async fn nothing_reached(front: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut seen = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(front, &mut seen)
        .await
        .unwrap();
    seen
}

#[tokio::test(start_paused = true)]
async fn holding_a_task_stops_its_launch_at_once_as_control_stop_task() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let (relaying, far, front) = relaying_under(c.on(&cited), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        let outcome = cut_within(TASK_TICK / 4, relaying, far, front).await;
        assert_eq!(outcome, cut_exit(StopCause::Control(ResourceKind::Task)));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_tasker_stop_still_stops_its_launch_as_task_closed() {
    bounded(async move {
        let c = ctl();
        c.desired
            .reconcile([crate::desired::Component::Egress].into());
        let cited = c.working();
        let (relaying, far, front) = relaying_under(c.on(&cited), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.tasks
            .stop(&cited.signed.task.task_id, &maknae_proto::Tasker::Uid(BOB))
            .unwrap();
        c.publish(&enrolled());
        assert!(
            !c.desired.kernel().borrow().is_empty(),
            "the cut is published"
        );
        let outcome = cut_within(TASK_TICK / 4, relaying, far, front).await;
        assert_eq!(outcome, cut_exit(StopCause::TaskClosed));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn containing_a_person_stops_their_launch_that_cites_no_task() {
    bounded(async move {
        let c = ctl();
        let (relaying, far, front) = relaying_under(c.guards.guard(BOB, None, None, 0), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.view.set(containing(&[BOB]));
        let outcome = cut_within(TASK_TICK * 2, relaying, far, front).await;
        assert_eq!(outcome, cut_exit(StopCause::Control(ResourceKind::User)));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_persons_stop_of_their_work_cuts_their_launch_as_stopped_work() {
    bounded(async move {
        let c = ctl();
        let (relaying, far, front) = relaying_under(c.guards.guard(BOB, None, None, 0), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.desired.stop_person(
            &c.tasks,
            &enrolled(),
            BOB,
            &[],
            Duration::from_secs(60),
            crate::desired::Initiator::Person,
            &crate::desired::wall_ms,
        );
        let outcome = cut_within(TASK_TICK * 2, relaying, far, front).await;
        assert_eq!(outcome, cut_exit(StopCause::WorkStopped));
    })
    .await;
}

#[test]
fn a_stop_of_a_persons_work_names_itself_and_cuts() {
    assert_eq!(StopCause::of(Tripped::StoppedWork), StopCause::WorkStopped);
    assert_eq!(StopCause::WorkStopped.as_str(), "control-stop-user-work");
    assert_eq!(StopCause::WorkStopped.frame(), &RunUp::Cut);
    assert_eq!(
        stopped_reason(Tripped::StoppedWork),
        "tool.invoke: stopped (user-work)"
    );
}

#[tokio::test(start_paused = true)]
async fn a_launch_of_the_resumed_run_is_not_stopped_by_the_cut_of_the_earlier_one() {
    bounded(async move {
        let c = ctl();
        c.desired
            .reconcile([crate::desired::Component::Egress].into());
        let cited = c.working();
        let id = cited.signed.task.task_id;
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        c.publish(&containing(&[BOB]));
        c.tasks.close_all_due();
        c.tasks.release(&id, &enrolled()).unwrap();
        c.tasks.start_for_test(&id);
        let resumed = c.tasks.working(&id, &hobi(), HOBI_UID).unwrap();
        c.publish(&enrolled());
        assert!(
            c.desired
                .kernel()
                .borrow()
                .contains(&maknae_proto::desired::Resource::Task(
                    maknae_proto::desired::TaskRun {
                        task: id,
                        run: cited.run,
                    }
                )),
            "the earlier run's cut is still published"
        );
        let (relaying, mut far, mut front) = relaying_under(c.on(&resumed), None);
        let quiet = tokio::time::timeout(
            TASK_TICK + Duration::from_millis(200),
            read_framed::<RunUp, _>(&mut far.order),
        )
        .await;
        assert!(quiet.is_err(), "{quiet:?}");
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        let (_, exit) = front_frames(&mut front).await;
        assert_eq!(exit, RunDown::Exit(WireExit::Code(0)));
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Delivered));
        let exit = Outcome::Exit {
            code: 0,
            stop: None,
        };
        assert_eq!(relaying.await.unwrap().outcome, exit);
    })
    .await;
}

/// A launch covered by a stop of `kind` once it relays is cut and names the kind.
async fn cuts_a_covered_launch(kind: ResourceKind) {
    let c = ctl();
    let cited = c.working();
    let guard = match kind {
        ResourceKind::User => c.guards.guard(BOB, None, None, 0),
        ResourceKind::Site | ResourceKind::Agent | ResourceKind::Task => c.on(&cited),
    };
    let (relaying, far, front) = relaying_under(guard, None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    match kind {
        ResourceKind::Site => {
            c.desired.inject_site(true);
            c.publish(&enrolled());
        }
        ResourceKind::User => {
            c.view.set(containing(&[BOB]));
            c.publish(&containing(&[BOB]));
        }
        ResourceKind::Agent => {
            c.view.set(containing(&[HOBI_UID]));
            c.publish(&containing(&[HOBI_UID]));
        }
        ResourceKind::Task => {
            c.tasks.mark_unenrolled(&containing(&[BOB]));
            c.publish(&enrolled());
        }
    }
    assert_eq!(
        cut_within(TASK_TICK / 4, relaying, far, front).await,
        cut_exit(StopCause::Control(kind))
    );
}

#[tokio::test(start_paused = true)]
async fn a_task_stop_cuts_a_covered_launch() {
    bounded(cuts_a_covered_launch(ResourceKind::Task)).await;
}

#[tokio::test(start_paused = true)]
async fn an_agent_stop_cuts_a_covered_launch() {
    bounded(cuts_a_covered_launch(ResourceKind::Agent)).await;
}

#[tokio::test(start_paused = true)]
async fn a_user_stop_cuts_a_covered_launch() {
    bounded(cuts_a_covered_launch(ResourceKind::User)).await;
}

#[tokio::test(start_paused = true)]
async fn a_site_stop_cuts_a_covered_launch() {
    bounded(cuts_a_covered_launch(ResourceKind::Site)).await;
}

#[tokio::test(start_paused = true)]
async fn a_launch_in_flight_when_a_reload_removes_its_agent_is_cut_before_the_install() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let (relaying, far, front) = relaying_under(c.on(&cited), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let removing = c
            .desired
            .stop_before_removal(
                &c.tasks,
                &enrolled(),
                [(hobi(), HOBI_UID)].into(),
                Duration::from_secs(2),
            )
            .await;
        let outcome = cut_within(TASK_TICK / 4, relaying, far, front).await;
        assert_eq!(outcome, cut_exit(StopCause::Control(ResourceKind::Agent)));
        drop(removing);
    })
    .await;
}

#[tokio::test]
async fn a_held_exit_is_not_relayed_once_its_guard_has_tripped() {
    bounded(async move {
        for _ in 0..4 {
            let c = ctl();
            let cited = c.working();
            let guard = c.on(&cited);
            c.tasks
                .stop(&cited.signed.task.task_id, &maknae_proto::Tasker::Uid(BOB))
                .unwrap();
            let (mut session, mut far) = session();
            write_framed(&mut far.relay, &chunk(b"sentinel-875-held"))
                .await
                .unwrap();
            write_framed(&mut far.relay, &RunOutput::End { cut: false })
                .await
                .unwrap();
            let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
            let known = held_exit(WireExit::Code(9), NotStartedStep::Other);
            let watch = Watch {
                guard,
                ..unwatched()
            };
            let ended =
                relay_launch(&mut kernel_front, &mut session, Some(known), watch, None).await;
            assert_eq!(
                ended,
                undelivered(Outcome::Exit {
                    code: 9,
                    stop: Some(StopCause::TaskClosed)
                })
            );
            drop((kernel_front, session));
            let mut seen = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut front, &mut seen)
                .await
                .unwrap();
            assert!(seen.is_empty(), "nothing reaches the front end");
            assert_eq!(next_up(&mut far.order).await, None, "no Delivered");
        }
    })
    .await;
}

#[tokio::test]
async fn a_held_exit_whose_guard_trips_while_it_relays_is_not_delivered() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let known = held_exit(WireExit::Code(9), NotStartedStep::Other);
        let (relaying, mut far, mut front) = relaying_under(c.on(&cited), Some(known));
        write_framed(&mut far.relay, &chunk(b"sentinel-875-held"))
            .await
            .unwrap();
        let first = read_framed::<RunOutput, _>(&mut front).await.unwrap();
        assert_eq!(first, chunk(b"sentinel-875-held"));
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Exit {
                code: 9,
                stop: Some(StopCause::Control(ResourceKind::Task))
            })
        );
        assert_eq!(next_up(&mut far.order).await, None, "no Delivered, no Cut");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_containment_after_the_deadline_still_cuts_the_launch_and_releases_nothing() {
    bounded(async move {
        let c = ctl();
        let watch = Watch {
            guard: c.guards.guard(BOB, None, None, 0),
            deadline: SystemTime::now(),
            ..unwatched()
        };
        let (relaying, mut far, front) = relaying_with(watch, None, 1 << 20);
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        c.view.set(containing(&[BOB]));
        assert_eq!(
            cut_within(TASK_TICK * 2, relaying, far, front).await,
            cut_exit(StopCause::Control(ResourceKind::User))
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_containment_after_the_front_end_closed_still_cuts_the_launch() {
    bounded(async move {
        let c = ctl();
        let (relaying, mut far, front) = relaying_under(c.guards.guard(BOB, None, None, 0), None);
        drop(front);
        assert_eq!(next_up(&mut far.order).await, Some(RunUp::Stop));
        c.view.set(containing(&[BOB]));
        let cut =
            tokio::time::timeout(TASK_TICK * 2, read_framed::<RunUp, _>(&mut far.order)).await;
        assert!(matches!(cut, Ok(Ok(RunUp::Cut))), "{cut:?}");
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Exit {
                code: 0,
                stop: Some(StopCause::Control(ResourceKind::User))
            })
        );
        assert_eq!(next_up(&mut far.order).await, None, "no Delivered");
    })
    .await;
}

#[tokio::test]
async fn an_exit_that_lands_just_after_a_stop_is_not_written_to_the_front_end() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let (relaying, mut far, mut front) = relaying_under(c.on(&cited), None);
        write_framed(&mut far.relay, &chunk(b"sentinel-875-before"))
            .await
            .unwrap();
        write_framed(&mut far.relay, &RunOutput::End { cut: false })
            .await
            .unwrap();
        let first = read_framed::<RunOutput, _>(&mut front).await.unwrap();
        assert_eq!(first, chunk(b"sentinel-875-before"));
        let end = read_framed::<RunOutput, _>(&mut front).await.unwrap();
        assert_eq!(end, RunOutput::End { cut: false });
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Exit {
                code: 0,
                stop: Some(StopCause::Control(ResourceKind::Task))
            })
        );
        assert_eq!(nothing_reached(&mut front).await, Vec::<u8>::new());
        let mut ups = Vec::new();
        while let Some(up) = next_up(&mut far.order).await {
            ups.push(up);
        }
        assert!(
            ups.is_empty() || ups == [RunUp::Cut],
            "a Cut if the stop came before the exit, never Delivered: {ups:?}"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_exit_the_front_end_is_slow_to_take_is_not_finished_once_the_guard_trips() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let before = chunk(b"sentinel-875-slow");
        let end = RunOutput::End { cut: false };
        let mut ahead = Vec::new();
        write_framed(&mut ahead, &before).await.unwrap();
        write_framed(&mut ahead, &end).await.unwrap();
        let watch = Watch {
            guard: c.on(&cited),
            ..unwatched()
        };
        let (relaying, mut far, mut front) = relaying_with(watch, None, ahead.len() + 1);
        write_framed(&mut far.relay, &before).await.unwrap();
        write_framed(&mut far.relay, &end).await.unwrap();
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Code(0)))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Exit {
                code: 0,
                stop: Some(StopCause::Control(ResourceKind::Task))
            })
        );
        assert_eq!(next_up(&mut far.order).await, None, "no Cut, no Delivered");
        let seen = nothing_reached(&mut front).await;
        assert_eq!(seen.len(), ahead.len() + 1, "the exit was cut part-way");
        let mut seen = seen.as_slice();
        assert_eq!(
            read_framed::<RunOutput, _>(&mut seen).await.unwrap(),
            before
        );
        assert_eq!(read_framed::<RunOutput, _>(&mut seen).await.unwrap(), end);
        assert!(read_framed::<RunDown, _>(&mut seen).await.is_err());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_in_the_middle_of_a_frame_leaves_no_complete_frame_on_the_front_end() {
    bounded(async move {
        let c = ctl();
        let cited = c.working();
        let watch = Watch {
            guard: c.on(&cited),
            ..unwatched()
        };
        let (relaying, mut far, mut front) = relaying_with(watch, None, 64);
        write_framed(&mut far.relay, &chunk(&[b'x'; 4096]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.tasks.mark_unenrolled(&containing(&[BOB]));
        let cut =
            tokio::time::timeout(TASK_TICK / 4, read_framed::<RunUp, _>(&mut far.order)).await;
        assert!(matches!(cut, Ok(Ok(RunUp::Cut))), "{cut:?}");
        write_framed(&mut far.order, &RunDown::Exit(WireExit::Stopped))
            .await
            .unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            undelivered(Outcome::Stopped(Some(StopCause::Control(
                ResourceKind::Task
            ))))
        );
        let seen = nothing_reached(&mut front).await;
        assert_eq!(seen.len(), 64, "the frame was cut part-way");
        assert!(read_framed::<RunOutput, _>(&mut seen.as_slice())
            .await
            .is_err());
    })
    .await;
}

#[test]
fn a_stopped_launch_keeps_the_members_answer_and_only_a_stop_of_its_run_cuts_the_front_end() {
    let causes = [
        (StopCause::TaskClosed, true),
        (StopCause::Control(ResourceKind::User), true),
        (StopCause::Deadline, false),
        (StopCause::FrontGone, false),
        (StopCause::OrderFailed, false),
        (StopCause::RunnerGone, false),
    ];
    for (cause, cuts) in causes {
        let exit = outcome_of(&RunDown::Exit(WireExit::Code(3)), Some(cause), None);
        assert_eq!(
            exit,
            Outcome::Exit {
                code: 3,
                stop: Some(cause)
            }
        );
        let not_started = RunDown::NotStarted {
            code: LaunchRefusalCode::Image,
            step: NotStartedStep::Confine,
        };
        let not_started = outcome_of(&not_started, Some(cause), None);
        assert_eq!(
            not_started,
            Outcome::NotStarted {
                code: LaunchRefusalCode::Image,
                step: NotStartedStep::Confine,
                cause: None,
                stop: Some(cause),
            }
        );
        for outcome in [
            exit,
            not_started,
            Outcome::Stopped(Some(cause)),
            Outcome::Unanswered(cause),
        ] {
            assert_eq!(undelivered(outcome).cut_by_kernel(), cuts, "{cause:?}");
        }
    }
    for outcome in [
        Outcome::Exit {
            code: 0,
            stop: None,
        },
        Outcome::Stopped(None),
        Outcome::RunnerGone,
        Outcome::KernelStopping,
    ] {
        assert!(!undelivered(outcome).cut_by_kernel());
    }
}

#[test]
fn each_stop_cause_has_its_name() {
    let kinds = [
        ResourceKind::Site,
        ResourceKind::User,
        ResourceKind::Agent,
        ResourceKind::Task,
    ];
    for kind in kinds {
        let cause = StopCause::Control(kind);
        assert_eq!(cause.as_str(), format!("control-stop-{}", kind.as_str()));
        assert_eq!(cause.frame(), &RunUp::Cut);
        assert_eq!(StopCause::of(Tripped::Stopped(kind)), cause);
        assert_eq!(
            stopped_reason(Tripped::Stopped(kind)),
            format!("tool.invoke: stopped ({})", kind.as_str())
        );
    }
    assert_eq!(StopCause::of(Tripped::Closed), StopCause::TaskClosed);
    assert_eq!(
        stopped_reason(Tripped::Closed),
        crate::tool_invoke::NOT_WORKING
    );
    for (cause, name, frame) in [
        (StopCause::TaskClosed, "task-closed", RunUp::Cut),
        (StopCause::Deadline, "deadline", RunUp::Stop),
        (StopCause::FrontGone, "front-end-gone", RunUp::Stop),
        (StopCause::OrderFailed, "order-failed", RunUp::Stop),
        (StopCause::RunnerGone, "runner-gone", RunUp::Stop),
    ] {
        assert_eq!((cause.as_str(), cause.frame()), (name, &frame));
    }
}
