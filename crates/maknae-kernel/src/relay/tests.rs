#![cfg(test)]
use super::*;
use maknae_io::Zeroizing;
use maknae_proto::launch_wire::{OutputStream, OUTPUT_CHUNK_MAX};
use maknae_proto::Bytes;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::UnixStream;

const WITHIN: Duration = Duration::from_secs(5);

/// A relay test that hangs fails within this bound instead of outliving the mutation budget.
async fn bounded<T>(test: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), test)
        .await
        .expect("the test finishes within 10 s")
}

#[test]
fn one_uid_cannot_take_the_whole_relay_budget() {
    let budget = RelayBudget::new(4, 2);
    let a1 = budget.take(1).unwrap();
    let _a2 = budget.take(1).unwrap();
    assert_eq!(budget.take(1).err(), Some(Bound::PerUid));
    let _b1 = budget.take(2).unwrap();
    let _b2 = budget.take(2).unwrap();
    assert_eq!(budget.take(3).err(), Some(Bound::Launches));
    assert_eq!(budget.take(1).err(), Some(Bound::PerUid));
    drop(a1);
    let c1 = budget.take(3).unwrap();
    assert_eq!(budget.take(1).err(), Some(Bound::Launches));
    drop(c1);
    assert!(budget.take(1).is_ok());
    assert!(budget.held().get(&3).is_none());
}

#[test]
fn dropping_one_of_a_uids_holds_leaves_the_other_counted() {
    let budget = RelayBudget::new(8, 2);
    let first = budget.take(1).unwrap();
    let _second = budget.take(1).unwrap();
    drop(first);
    let _third = budget.take(1).unwrap();
    assert_eq!(budget.take(1).err(), Some(Bound::PerUid));
}

#[test]
fn a_refused_take_holds_nothing() {
    let budget = RelayBudget::new(1, 1);
    let held = budget.take(7).unwrap();
    assert_eq!(budget.take(8).err(), Some(Bound::Launches));
    assert!(budget.held().get(&8).is_none());
    drop(held);
    assert!(budget.held().is_empty());
    assert!(budget.take(8).is_ok());
}

#[test]
fn the_budget_follows_the_transport_section() {
    let mut transport = maknae_config::transport_from_section(None).unwrap();
    transport.relay_max_launches = 3;
    transport.relay_max_per_uid = 2;
    let budget = RelayBudget::of(&transport);
    let held: Vec<_> = (0..2).map(|_| budget.take(1).unwrap()).collect();
    assert_eq!(budget.take(1).err(), Some(Bound::PerUid));
    let _third = budget.take(2).unwrap();
    assert_eq!(budget.take(2).err(), Some(Bound::Launches));
    drop(held);
}

#[test]
fn each_bound_names_itself() {
    assert!(Bound::Launches.audit().ends_with("relay_max_launches"));
    assert!(Bound::PerUid.audit().ends_with("relay_max_per_uid"));
}

fn chunk(byte: u8) -> RunOutput {
    RunOutput::Chunk {
        stream: OutputStream::Stdout,
        bytes: Bytes::new(Zeroizing::new(vec![byte; OUTPUT_CHUNK_MAX])),
    }
}

/// The kernel's end of a relay whose runner writes `frames`, then closes.
fn runner_sends(frames: Vec<RunOutput>) -> UnixStream {
    let (kernel_side, mut runner) = UnixStream::pair().unwrap();
    tokio::spawn(async move {
        for frame in &frames {
            if write_framed(&mut runner, frame).await.is_err() {
                return;
            }
        }
    });
    kernel_side
}

async fn read_all(front: &mut tokio::io::DuplexStream) -> Vec<RunOutput> {
    let mut got = Vec::new();
    loop {
        let frame = read_framed::<RunOutput, _>(front).await.unwrap();
        let end = matches!(frame, RunOutput::End { .. });
        got.push(frame);
        if end {
            return got;
        }
    }
}

#[tokio::test]
async fn a_slow_front_end_backpressures_the_runner() {
    bounded(async move {
        const FRAMES: usize = 64;
        let (kernel_side, mut runner) = UnixStream::pair().unwrap();
        let written = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&written);
        let writer = tokio::spawn(async move {
            for i in 0..FRAMES {
                write_framed(&mut runner, &chunk(i as u8)).await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
            }
            write_framed(&mut runner, &RunOutput::End { cut: false })
                .await
                .unwrap();
        });
        let (mut front, mut kernel_front) = tokio::io::duplex(1024);
        let relaying = tokio::spawn(async move {
            relay_output(kernel_side, &mut kernel_front, Release::Output, WITHIN).await
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        let early = written.load(Ordering::SeqCst);
        assert!(early <= 16, "{early} frames left the runner");
        assert!(!writer.is_finished());
        let got = read_all(&mut front).await;
        assert_eq!(got.len(), FRAMES + 1);
        for (i, frame) in got[..FRAMES].iter().enumerate() {
            assert_eq!(*frame, chunk(i as u8));
        }
        writer.await.unwrap();
        assert_eq!(
            relaying.await.unwrap(),
            Relayed::Ended {
                cut: false,
                diagnostic: None
            }
        );
    })
    .await;
}

#[tokio::test]
async fn a_diagnostic_stays_in_the_kernel_and_the_end_carries_the_cut() {
    bounded(async move {
        let text = ReportText::scrub(b"sentinel-874-diagnostic");
        let kernel_side = runner_sends(vec![
            chunk(1),
            RunOutput::Diagnostic(text.clone()),
            RunOutput::End { cut: true },
        ]);
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relayed = relay_output(kernel_side, &mut kernel_front, Release::Output, WITHIN).await;
        assert_eq!(
            relayed,
            Relayed::Ended {
                cut: true,
                diagnostic: Some(text)
            }
        );
        assert_eq!(
            read_all(&mut front).await,
            vec![chunk(1), RunOutput::End { cut: true }]
        );
    })
    .await;
}

#[tokio::test]
async fn a_status_only_run_relays_its_end_and_no_output() {
    bounded(async move {
        let kernel_side = runner_sends(vec![chunk(3), chunk(4), RunOutput::End { cut: true }]);
        let (mut front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let relayed =
            relay_output(kernel_side, &mut kernel_front, Release::StatusOnly, WITHIN).await;
        assert_eq!(
            relayed,
            Relayed::Ended {
                cut: true,
                diagnostic: None
            }
        );
        assert_eq!(
            read_all(&mut front).await,
            vec![RunOutput::End { cut: false }]
        );
    })
    .await;
}

#[tokio::test]
async fn a_runner_gone_before_its_end_is_not_an_end() {
    bounded(async move {
        let kernel_side = runner_sends(vec![chunk(2)]);
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        assert_eq!(
            relay_output(kernel_side, &mut kernel_front, Release::Output, WITHIN).await,
            Relayed::RunnerGone
        );
    })
    .await;
}

#[tokio::test]
async fn a_front_end_gone_ends_the_relay() {
    bounded(async move {
        let kernel_side = runner_sends(vec![chunk(3), RunOutput::End { cut: false }]);
        let (front, mut kernel_front) = tokio::io::duplex(16);
        drop(front);
        assert_eq!(
            relay_output(kernel_side, &mut kernel_front, Release::Output, WITHIN).await,
            Relayed::FrontGone
        );
        let kernel_side = runner_sends(vec![RunOutput::End { cut: false }]);
        let (front, mut kernel_front) = tokio::io::duplex(16);
        drop(front);
        assert_eq!(
            relay_output(kernel_side, &mut kernel_front, Release::Output, WITHIN).await,
            Relayed::FrontGone
        );
    })
    .await;
}

#[tokio::test]
async fn a_cancelled_relay_lets_its_runner_connection_go() {
    bounded(async move {
        use tokio::io::AsyncReadExt;
        let (kernel_side, mut runner) = UnixStream::pair().unwrap();
        let (_front, mut kernel_front) = tokio::io::duplex(1 << 20);
        let mut relaying = Box::pin(relay_output(
            kernel_side,
            &mut kernel_front,
            Release::Output,
            WITHIN,
        ));
        let polled = tokio::time::timeout(Duration::from_millis(50), &mut relaying).await;
        assert!(polled.is_err(), "the relay waits on its runner");
        drop(relaying);
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), runner.read(&mut byte)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "the kernel's end of the relay is closed: {read:?}"
        );
    })
    .await;
}

fn memlock_bytes(unit: &str) -> usize {
    let value = unit
        .lines()
        .find_map(|l| l.strip_prefix("LimitMEMLOCK="))
        .expect("maknaed.service states LimitMEMLOCK=");
    let mib: usize = value.strip_suffix('M').unwrap().parse().unwrap();
    mib << 20
}

#[test]
fn the_unit_locks_enough_ram_for_the_default_relay_budget() {
    use maknae_io::credential::MAX_CREDENTIALS;
    const LARGEST_PAGE: usize = 1 << 16;
    let values = MAX_CREDENTIALS + 2;
    let pages_per_value = maknae_io::MAX_SECRET_BYTES.div_ceil(LARGEST_PAGE) + 1;
    let per_launch = values * pages_per_value * LARGEST_PAGE;
    let unit = include_str!("../../../../packaging/common/maknaed.service");
    let launches = maknae_config::TransportConfig::default().relay_max_launches as usize;
    let needed = launches * per_launch;
    let limit = memlock_bytes(unit);
    assert!(limit >= needed, "{limit} < {needed}");
    assert!(limit < 2 * needed, "{limit} is far past {needed}");
}
