//! The journald socket (ADR-0019 D3, #189) — the I/O half of the appender.
//!
//! T3 by tier: this file is `connect`/`send` and nothing else. The wire format
//! it sends lives in [`crate::journal`] (T1, mutation-proven).
//!
//! **Not `cfg`-gated, deliberately.** `UnixDatagram` is portable and darwin
//! simply has no journald socket to `connect()` to, so absence is STRUCTURAL —
//! identical code everywhere. What darwin lacks is a production CALLER: since
//! #222 `sink.rs` selects the unified-log mirror there instead, so the items
//! below are dead on macOS and only on macOS.
#![cfg_attr(target_os = "macos", allow(dead_code))]
use crate::journal::{encode, PrimaryOutcome};
use crate::record::AuditRecord;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// The systemd native journal submission socket.
///
/// Its only caller is `AuditSink::open` (Task 3); the tests here use temp
pub(crate) const DEFAULT_JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// A best-effort, non-blocking journald mirror.
///
/// **Best-effort means every failure is dropped, never propagated.** Its
/// absence can never mask or convert a primary-sink outcome (ADR-0019 D3).
///
/// **Non-blocking is the whole freeze-proofing.** `O_NONBLOCK` means a full
/// journald buffer returns `EAGAIN` and the record is dropped instead of
/// stalling the audit path. systemd's own client falls back to a sealed `memfd`
/// over `SCM_RIGHTS` for oversize datagrams; we deliberately do not — records
/// are small, and oversize implies a pathological `au3_1`.
///
/// **Absence is structural, not `cfg`-gated.** `connect()` to a missing socket
/// fails, so on darwin (no journald) and on non-systemd Linux the mirror is
/// simply `None` and every append is a no-op — identical code everywhere.
///
/// Known limitation, accepted: the socket is connected once at construction, so
/// a journald restart (e.g. on package upgrade) silences the mirror until the
/// daemon restarts. Acceptable for a sink whose failure is already silent by
/// design; recorded in the PR body rather than worked around here.
pub(crate) struct JournalMirror {
    sock: UnixDatagram,
}

impl JournalMirror {
    /// `None` — a named, greppable absence — when the socket cannot be reached.
    pub(crate) fn open(path: &Path) -> Option<Self> {
        let sock = UnixDatagram::unbound().ok()?;
        sock.set_nonblocking(true).ok()?;
        sock.connect(path).ok()?;
        Some(Self { sock })
    }

    /// Encode and send.
    ///
    /// **`EMSGSIZE` is the ONLY failure worth retrying** (#275). `send` on this
    /// socket also fails with `ECONNREFUSED` when the peer is gone — which after
    /// a journald restart is *every* record, permanently (see the limitation
    /// noted on this type) — and with `EAGAIN` when the receive buffer is full.
    /// Re-encoding smaller cannot help either of those, so retrying them would
    /// add an allocation and a second syscall to the audit path exactly when
    /// journald is dead or saturated, and would drive the AU-5 degraded counter
    /// continuously for a size condition that never occurred.
    ///
    /// Transport failures therefore keep this sink's documented best-effort
    /// silence. Oversize no longer does: it degrades, and it is counted.
    pub(crate) fn mirror(&self, rec: &AuditRecord, primary: PrimaryOutcome) {
        let Ok(bytes) = encode(rec, primary) else {
            return;
        };
        if let Err(e) = self.sock.send(&bytes) {
            if e.raw_os_error() == Some(nix::libc::EMSGSIZE) {
                crate::syslog_fmt::note_degraded_mirror();
                let _ = self
                    .sock
                    .send(&crate::journal::encode_degraded(rec, primary));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::record::{AuditRecord, Integrity, Outcome, Source, Subject, Where};
    use std::os::unix::net::UnixDatagram;

    /// The same literal record `journal.rs`'s tests build. It cannot be shared:
    /// that module is private to its own file.
    fn rec() -> AuditRecord {
        AuditRecord {
            ts: "2026-09-05T00:00:00.000Z".into(),
            event: "request".into(),
            where_: Where {
                host: "maknaed-01".into(),
                component: "kernel".into(),
                socket: "/run/maknae/plane.sock".into(),
            },
            source: Source {
                uid: 1000,
                gid: Some(1000),
                pid: Some(42),
                plane_uri_san: None,
            },
            subject: Subject {
                user: Some("alice".into()),
                role: None,
                plane_uri_san: None,
                agent: None,
                task_id: None,
                parent_task_id: None,
                task_op: None,
                board_op: None,
                control_op: None,
                tasker: None,
                bindings: Vec::new(),
                reach: Vec::new(),
            },
            action: "fs.read".into(),
            object: Some("/home/alice/.ssh/id_rsa".into()),
            object_requested: None,
            mutation: None,
            egress: None,
            board: None,
            connection: None,
            web: None,
            launch: None,
            launch_result: None,
            control: None,
            conversation: None,
            graph: None,
            rule: None,
            mount_rule: None,
            entry: None,
            program: None,
            policy_sha256: None,
            outcome: Outcome {
                result: "deny".into(),
                reason: "policy denied".into(),
                posture: "unauthorized".into(),
            },
            session_id: 7,
            seq: 3,
            au3_1: serde_json::Value::Null,
            integrity: Integrity {
                prev_hash: None,
                sig: None,
            },
        }
    }

    /// A REAL bound receiving socket — not a stub. Works on Linux and macOS
    /// alike, so the round-trip is covered on every CI lane.
    fn receiver(dir: &std::path::Path) -> (UnixDatagram, std::path::PathBuf) {
        let path = dir.join("journal.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        (rx, path)
    }

    #[test]
    fn round_trips_a_record_through_a_real_socket() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let (rx, path) = receiver(dir.path());
        let m = JournalMirror::open(&path).expect("connect to a bound socket must succeed");
        m.mirror(&rec(), PrimaryOutcome::Ok);
        let mut buf = vec![0u8; 64 * 1024];
        let n = rx.recv(&mut buf).expect("datagram must arrive");
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("SYSLOG_IDENTIFIER=maknaed"), "got: {text}");
        assert!(text.contains("MAKNAE_PRIMARY=ok"), "got: {text}");
    }

    #[test]
    fn absent_socket_is_a_named_none_not_an_error() {
        // The darwin case, structurally: /run/systemd/journal/socket does not
        // exist there, so no cfg gate is needed anywhere in this crate.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        assert!(JournalMirror::open(&dir.path().join("does-not-exist.sock")).is_none());
    }

    #[test]
    fn mirroring_after_the_peer_is_gone_drops_without_panicking() {
        // Exercises the `let _ = send(..)` DROP path -- a connected socket whose
        // peer is gone returns ECONNREFUSED. This is the real failure path, not
        // the None branch.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let (rx, path) = receiver(dir.path());
        let m = JournalMirror::open(&path).unwrap();
        drop(rx);
        std::fs::remove_file(&path).ok();
        m.mirror(&rec(), PrimaryOutcome::WriteFailed); // must not panic
        m.mirror(&rec(), PrimaryOutcome::WriteUnconfirmed);
    }

    /// #275: an oversize datagram now DEGRADES rather than vanishing.
    ///
    /// The assertions key on CONTENT, not on `is_err()` or on length: an
    /// AF_UNIX datagram larger than the read buffer is TRUNCATED rather than
    /// errored, so a length check cannot distinguish "the full record arrived
    /// clipped" from "the degraded one arrived". What must be true is that the
    /// payload anchor never appears and the degraded marker does.
    #[test]
    fn an_oversize_datagram_degrades_instead_of_vanishing() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let (rx, path) = receiver(dir.path());
        let m = JournalMirror::open(&path).unwrap();
        let mut r = rec();
        r.au3_1 = serde_json::json!({ "pad": "x".repeat(512 * 1024) });
        m.mirror(&r, PrimaryOutcome::Ok);
        let mut buf = vec![0u8; 8192];
        let n = rx
            .recv(&mut buf)
            .expect("the degraded datagram must arrive");
        let got = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            got.contains("MAKNAE_DEGRADED"),
            "the degraded marker must be present: {got}"
        );
        assert!(
            !got.contains("MAKNAE_RECORD"),
            "a degraded datagram must not carry the payload: {got}"
        );
    }

    /// LINUX-ONLY EVIDENCE. Measured on darwin: a BLOCKING AF_UNIX/SOCK_DGRAM
    /// send to an undrained peer returns ENOBUFS after ~6 sends (BSD `uipc_send`
    /// does not sleep; `net.local.dgram.recvspace` is 4096), so this test would
    /// pass there even with `set_nonblocking(false)` and prove nothing. Linux
    /// `unix_dgram_sendmsg` DOES call `unix_wait_for_peer()`, so the assertion
    /// is real there and only there.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_full_receive_buffer_drops_rather_than_blocking() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let (_rx, path) = receiver(dir.path());
        let m = JournalMirror::open(&path).unwrap();
        let r = rec();
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            m.mirror(&r, PrimaryOutcome::Ok);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "mirror blocked on a full peer buffer — O_NONBLOCK is not in effect"
        );
    }
}
