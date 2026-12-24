//! maknae-audit-append — PRIVILEGED trust-plane capability: audit append path.
//! Kernel-plane only (spec §3 P1). MUST NOT be reachable from bins/maknae.
//!
//! Implements ADR-0019: the AU-3/AU-3(1)-complete record schema
//! ([`record`]), deterministic canonical JSON so ADR-0007 signing bolts on
//! later without a format break, per-boot/per-connection session
//! correlation ids ([`session`]), and the fail-closed append-only JSONL
//! sink ([`sink`]) the run-loop (Task 7) drives through the [`AuditEmit`]
//! trait.
//! `#[used] static` (NOT const): a const inlines to nothing, blinding the P2b symbol scan.
#![forbid(unsafe_code)]

mod blocking_guard;
mod error;
mod journal;
mod journal_io;
mod record;
mod scan;
mod session;
mod sink;
mod syslog_fmt;
mod syslog_io;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use error::AuditError;
pub use record::{
    canonical_json, AuditRecord, BoardAudit, ByteRangeAudit, CategoryAudit, ConnectionAudit,
    ConnectionStatus, ControlAudit, EgressAudit, EgressStatus, GraphAudit, Integrity, LabelAudit,
    LaunchReportAudit, LaunchResultAudit, LineSpanAudit, MutationAudit, MutationEffectKind,
    MutationEffectRecord, MutationOperation, MutationOrigin, MutationPhase, MutationStatus,
    NoticeAudit, Outcome, PageAudit, ProvenanceAudit, RefusedToolCall, RuleAudit, Source, Subject,
    TierAudit, WebAudit, Where, NO_PEER_UID,
};
pub use record::{BindingKind, ReachBasis, ReachWhy, RecordAgentReach, RecordBinding, RecordReach};
pub use scan::ScanResult;
pub use session::{Seq, SessionIds};
pub use sink::{AuditEmit, AuditSink};

#[used]
pub static PRIVILEGED_MARKER: &[u8] = b"PRIVILEGED_MAKNAE_AUDIT_APPEND";
