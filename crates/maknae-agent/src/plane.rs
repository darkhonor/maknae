//! The seam between the brain and the world. The brain calls these; it never
//! opens a socket or a file. The CLI implements it over the plane client; the
//! kernel's tests implement it over the in-process fixture — same brain, both.
use maknae_proto::{ConversationId, ConversationView, PromptReply, Turn};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::AtomicBool;

/// `Refused` is the wire's `Unauthorized` on an ARMED read. `Unavailable` is
/// everything else: a missing frame or a timeout, a `BadRequest`, an UNARMED
/// refusal of any code (`armed: false`: the client could not prepare a
/// descriptor), and a grant that ended without an acknowledged success. The
/// model is told both in the same words (ADR-0034 decision 7); the mapping is
/// made and tested in [`crate::wire::read_outcome`].
///
/// `Content` carries a [`ReadPage`] whose bytes are the CLI's own zeroizing
/// read buffer, moved through, never copied out into a plain `Vec`
/// (`maknae_proto::Bytes::new` states the rule). It is moved on into
/// [`crate::render::ToolOutcome::ReadContent`] and rendered into a
/// `Zeroizing<String>` that [`crate::render::render`] allocates ONCE with
/// headroom for its suffix, so the body is never reallocated. The render is
/// copied into a `maknae_proto::SecretText`, which zeroizes
/// too: copies into zeroizing destinations, not zero-copy. Beyond this crate,
/// the deputy hands the same bytes to `reqwest`'s `.json()`, which serialises
/// into a plain body buffer. The WRITE direction has a known residue: escapes
/// in the model's JSON write content are un-escaped into a scratch allocation
/// serde_json owns — accepted residual, #241, stated at `call.rs`'s
/// `ZeroizingString`.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadPage {
    pub content: zeroize::Zeroizing<Vec<u8>>,
    pub level: String,
    pub lines: Option<(u64, u64)>,
    pub complete_line: bool,
    pub next: Option<(u64, u64)>,
    pub eof: bool,
    pub version: [i64; 7],
    pub changed: bool,
}

impl std::fmt::Debug for ReadPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadPage")
            .field("content", &format_args!("<{} bytes>", self.content.len()))
            .field("level", &self.level)
            .field("lines", &self.lines)
            .field("next", &self.next)
            .field("eof", &self.eof)
            .field("changed", &self.changed)
            .finish()
    }
}

/// Which `sensitive.yaml` list protects an asked path, and the entry: for the user,
/// never for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedBy {
    pub list: String,
    pub entry: String,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    Content(ReadPage),
    Refused,
    Unavailable,
    Protected(ProtectedBy),
}

/// Redacting, by hand — the crate convention (`call.rs`'s `ToolRequest`,
/// `maknae-proto`'s `Bytes` and `SecretText`): a derived `Debug` prints
/// `Content(Zeroizing([83, 69, …]))`, dumping home-file content
/// into any `{:?}`, including a test's `panic!("{other:?}")`. Length
/// only. The other two arms carry nothing but their own names.
impl std::fmt::Debug for ReadOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadOutcome::Content(page) => f
                .debug_tuple("Content")
                .field(&format_args!("<{} bytes>", page.content.len()))
                .finish(),
            ReadOutcome::Refused => f.write_str("Refused"),
            ReadOutcome::Unavailable => f.write_str("Unavailable"),
            ReadOutcome::Protected(by) => f.debug_tuple("Protected").field(by).finish(),
        }
    }
}

/// A listing page, or one answer for every refusal. Only `Protected` reads
/// differently, for the user's terminal; the model text of every other refusal is
/// the same constant (ADR-0034 decision 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListOutcome {
    Page(maknae_proto::ListGrant),
    Unavailable,
    Protected(ProtectedBy),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatView {
    pub size: u64,
    pub mtime_secs: i64,
    pub kind: maknae_proto::StatKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatOutcome {
    Stat(StatView),
    Unavailable,
    Protected(ProtectedBy),
}

/// `Applied` only for a clean client-reported completion, with the written
/// file's version key when the client could read it back. `Stale` and
/// `Unavailable` are certain no-effect outcomes: `Stale` when the client's
/// read-before-write check refused the attempt before any write syscall (#388);
/// `Unavailable` for a refusal in place of the grant, which the kernel sends only
/// before any effect, or a granted attempt the client refused before any write
/// syscall without a releasable stale result (ADR-0034 decision 7). Anything else after the
/// grant is `Unknown`: there the loop cannot tell uncertain from refused and must
/// not manufacture certainty (ADR-0023 d4). `NotSent` is the one LOCAL refusal
/// (the encoded request exceeds the frame bound, judged before a byte leaves the
/// process): nothing is on the trail and the file is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOutcome {
    Applied(Option<[i64; 7]>),
    Stale,
    Unavailable,
    Unknown,
    NotSent,
    Protected(ProtectedBy),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MkdirOutcome {
    Exists,
    Unavailable,
    Unknown,
    Protected(ProtectedBy),
}

impl From<WriteOutcome> for MkdirOutcome {
    fn from(w: WriteOutcome) -> Self {
        match w {
            WriteOutcome::Applied(_) => MkdirOutcome::Exists,
            WriteOutcome::Unavailable | WriteOutcome::NotSent => MkdirOutcome::Unavailable,
            WriteOutcome::Unknown | WriteOutcome::Stale => MkdirOutcome::Unknown,
            WriteOutcome::Protected(by) => MkdirOutcome::Protected(by),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    Unavailable,
    Unknown,
    Protected(ProtectedBy),
}

impl From<WriteOutcome> for DeleteOutcome {
    fn from(w: WriteOutcome) -> Self {
        match w {
            WriteOutcome::Applied(_) => DeleteOutcome::Deleted,
            WriteOutcome::Unavailable | WriteOutcome::NotSent => DeleteOutcome::Unavailable,
            WriteOutcome::Unknown | WriteOutcome::Stale => DeleteOutcome::Unknown,
            WriteOutcome::Protected(by) => DeleteOutcome::Protected(by),
        }
    }
}

/// What the loop knows of a file it is about to replace (#388).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBasis {
    Unread,
    Read([i64; 7]),
}

/// Whether two version keys describe the same content: device, inode, size and
/// mtime (indices 0..=4 of `maknae_io::FileVersion::key`), never ctime.
pub fn same_content(a: &[i64; 7], b: &[i64; 7]) -> bool {
    a[..5] == b[..5]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaneError {
    /// The encoded request would exceed `transport.prompt_max_bytes` (ADR-0023 d7).
    FrameTooLarge,
    Transport(String),
    /// The kernel refused `session.prompt` itself.
    Refused,
    /// The kernel rejected the prompt request's SHAPE (`BadRequest`) — a
    /// pre-gate fault, decided before the exchange was attempted, so the
    /// prompt provably never reached the provider.
    Malformed,
    /// The provider answered and the answer was unusable; nothing was delivered.
    ReplyUnusable(maknae_proto::ReplyDefect),
    /// The exchange was not attempted for lack of capacity; nothing was sent.
    Unavailable,
    Declined {
        code: maknae_proto::ProtoErrCode,
        reason: String,
    },
}

/// What a `task_agent` call came to: one fixed outcome, or the other agent's report,
/// with the path it was stored at when it was.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TaskAgentOutcome {
    Unavailable,
    NotAccepted,
    OutcomeUnknown,
    Closed(maknae_proto::TaskClose),
    OnHold,
    WaitEnded,
    Report {
        agent: String,
        stored: Option<String>,
        text: maknae_proto::SecretText,
    },
}

/// How a configured tool call ended. `NotAvailable` is every refusal and every failed launch.
/// `released` is the shaped output the model reads, present only when `meta` withholds nothing.
#[derive(Clone, PartialEq, Eq)]
pub enum ConfiguredOutcome {
    NotAvailable,
    Exited {
        code: i32,
        released: Option<zeroize::Zeroizing<String>>,
        meta: maknae_proto::LaunchResultMeta,
    },
    Stopped,
    NotStarted(maknae_proto::launch_wire::LaunchRefusalCode),
}

impl std::fmt::Debug for ConfiguredOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfiguredOutcome::NotAvailable => f.write_str("NotAvailable"),
            ConfiguredOutcome::Exited {
                code,
                released,
                meta,
            } => f
                .debug_struct("Exited")
                .field("code", code)
                .field(
                    "released",
                    &released.as_ref().map(|r| format!("<{} bytes>", r.len())),
                )
                .field("meta", meta)
                .finish(),
            ConfiguredOutcome::Stopped => f.write_str("Stopped"),
            ConfiguredOutcome::NotStarted(code) => f.debug_tuple("NotStarted").field(code).finish(),
        }
    }
}

/// A web call's model-bound text, already wrapped as untrusted and masked, or one refusal.
#[derive(Clone, PartialEq, Eq)]
pub enum WebOutcome {
    Text(zeroize::Zeroizing<String>),
    Unavailable,
}

impl std::fmt::Debug for WebOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebOutcome::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            WebOutcome::Unavailable => f.write_str("Unavailable"),
        }
    }
}

/// A `tool_forms` call's answer, or one refusal for every failure to get one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolFormsOutcome {
    Reply(maknae_proto::forms::ToolFormsReply),
    Unavailable,
}

/// What a conversation is opened with.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenScope {
    pub sensitive: Vec<String>,
    pub bindings: Vec<maknae_proto::BindingRequest>,
    pub forges: Vec<maknae_proto::PersonalForge>,
}

/// An opened conversation and the bindings the kernel kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub id: ConversationId,
    pub bindings: Vec<maknae_proto::Binding>,
}

pub trait Plane {
    fn open(
        &mut self,
        cwd: &Path,
        scope: &OpenScope,
    ) -> impl Future<Output = Result<Opened, PlaneError>> + Send;
    fn close(
        &mut self,
        conversation: &ConversationId,
    ) -> impl Future<Output = Result<ConversationView, PlaneError>> + Send;
    fn prompt(
        &mut self,
        conversation: &str,
        turns: &[Turn],
    ) -> impl Future<Output = Result<PromptReply, PlaneError>> + Send;
    fn read(
        &mut self,
        conversation: &str,
        path: &str,
        page: maknae_proto::PageRequest,
    ) -> impl Future<Output = ReadOutcome> + Send;
    fn write(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
        basis: ReadBasis,
    ) -> impl Future<Output = WriteOutcome> + Send;
    fn list(
        &mut self,
        conversation: &str,
        path: &str,
        after: Option<&str>,
    ) -> impl Future<Output = ListOutcome> + Send;
    fn stat(&mut self, conversation: &str, path: &str) -> impl Future<Output = StatOutcome> + Send;
    fn mkdir(
        &mut self,
        conversation: &str,
        path: &str,
    ) -> impl Future<Output = MkdirOutcome> + Send;
    fn delete(
        &mut self,
        conversation: &str,
        path: &str,
        recursive: bool,
    ) -> impl Future<Output = DeleteOutcome> + Send;
    /// Whether `entry` names a tool in the held catalog: a hint for routing, never a decision.
    fn is_configured(&mut self, entry: &str) -> impl Future<Output = bool> + Send;
    /// `cwd` is delegated as the call's workspace. Setting `stop` ends a launch the call waits on.
    fn configured(
        &mut self,
        conversation: &str,
        cwd: Option<&Path>,
        stop: &AtomicBool,
        call: crate::call::ConfiguredCall,
    ) -> impl Future<Output = ConfiguredOutcome> + Send;
    fn tool_forms(
        &mut self,
        conversation: &str,
        entry: Option<&str>,
    ) -> impl Future<Output = ToolFormsOutcome> + Send;
    /// Setting `stop` ends a fetch the call waits on.
    fn web_fetch(
        &mut self,
        conversation: &str,
        url: &str,
        stop: &AtomicBool,
    ) -> impl Future<Output = WebOutcome> + Send;
    fn web_search(
        &mut self,
        conversation: &str,
        query: &str,
        stop: &AtomicBool,
    ) -> impl Future<Output = WebOutcome> + Send;
    /// Lines the plane would have printed during its last call, for the host
    /// to show. Drained after every call, so order is preserved.
    fn take_diagnostics(&mut self) -> Vec<String> {
        vec![]
    }
    fn take_board_unseen(&mut self) -> Option<maknae_proto::BoardUnseen> {
        None
    }
    /// Only the Agent Daemon's plane, inside a task, gives a task to another agent.
    fn task_agent(
        &mut self,
        _conversation: &str,
        _agent: &str,
        _prompt: maknae_proto::SecretText,
    ) -> impl Future<Output = TaskAgentOutcome> + Send {
        std::future::ready(TaskAgentOutcome::Unavailable)
    }
}

/// A plane leaf is minted again this close to its NotAfter.
pub const REMINT_WITHIN_SECS: u64 = 60;

/// What a client does with its plane leaf before a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafStep {
    Fresh,
    LoginExpired,
    /// `valid`: the current leaf still serves the request if the mint fails.
    Remint {
        valid: bool,
    },
}

/// `not_after` is `None` until a leaf has been minted (a minted leaf always has a NotAfter
/// after its NotBefore), so `None` asks for a first mint with no leaf to fall back on.
pub fn leaf_step(not_after: Option<u64>, now: u64, login_expired: bool) -> LeafStep {
    match not_after {
        Some(at) if now.saturating_add(REMINT_WITHIN_SECS) < at => LeafStep::Fresh,
        _ if login_expired => LeafStep::LoginExpired,
        Some(at) => LeafStep::Remint { valid: now < at },
        None => LeafStep::Remint { valid: false },
    }
}

/// The watch's step: unlike a session's, an expired login ends it whatever the leaf.
pub fn watch_leaf_step(not_after: Option<u64>, now: u64, login_expired: bool) -> LeafStep {
    if login_expired {
        LeafStep::LoginExpired
    } else {
        leaf_step(not_after, now, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_web_outcome_prints_its_length_never_its_text() {
        let text = WebOutcome::Text(zeroize::Zeroizing::new("sentinel-566-web".into()));
        assert_eq!(format!("{text:?}"), "Text(<16 bytes>)");
        assert_eq!(format!("{:?}", WebOutcome::Unavailable), "Unavailable");
    }

    #[test]
    fn a_configured_outcome_prints_its_released_length_never_its_text() {
        let mut exited = crate::testutil::status_only_exit(3);
        if let ConfiguredOutcome::Exited { released, .. } = &mut exited {
            *released = Some(zeroize::Zeroizing::new("sentinel-771-out".into()));
        }
        let printed = format!("{exited:?}");
        assert!(printed.starts_with("Exited { code: 3, released: Some(\"<16 bytes>\"), meta: "));
        assert!(!printed.contains("sentinel-771-out"), "{printed}");
        assert_eq!(
            format!("{:?}", ConfiguredOutcome::NotAvailable),
            "NotAvailable"
        );
        assert_eq!(format!("{:?}", ConfiguredOutcome::Stopped), "Stopped");
        assert_eq!(
            format!(
                "{:?}",
                ConfiguredOutcome::NotStarted(
                    maknae_proto::launch_wire::LaunchRefusalCode::Confine
                )
            ),
            "NotStarted(Confine)"
        );
    }

    #[test]
    fn a_watch_ends_on_an_expired_login_whatever_its_leaf() {
        for at in [Some(u64::MAX), Some(1061), Some(1060), Some(900), None] {
            assert_eq!(
                watch_leaf_step(at, 1000, true),
                LeafStep::LoginExpired,
                "{at:?}"
            );
        }
    }

    #[test]
    fn with_a_valid_login_a_watch_steps_as_a_session_does() {
        for at in [
            Some(u64::MAX),
            Some(1061),
            Some(1060),
            Some(1000),
            Some(900),
            None,
        ] {
            assert_eq!(
                watch_leaf_step(at, 1000, false),
                leaf_step(at, 1000, false),
                "{at:?}"
            );
        }
        assert_eq!(watch_leaf_step(Some(1061), 1000, false), LeafStep::Fresh);
    }

    #[test]
    fn a_leaf_far_from_its_not_after_is_fresh_whatever_the_login() {
        for expired in [false, true] {
            assert_eq!(leaf_step(Some(1061), 1000, expired), LeafStep::Fresh);
            assert_eq!(
                leaf_step(Some(u64::MAX), u64::MAX - 61, expired),
                LeafStep::Fresh
            );
        }
    }

    #[test]
    fn a_leaf_near_its_not_after_is_reminted_while_the_login_is_valid() {
        assert_eq!(
            leaf_step(Some(1060), 1000, false),
            LeafStep::Remint { valid: true }
        );
        assert_eq!(
            leaf_step(Some(1001), 1000, false),
            LeafStep::Remint { valid: true }
        );
        assert_eq!(
            leaf_step(Some(1000), 1000, false),
            LeafStep::Remint { valid: false }
        );
        assert_eq!(
            leaf_step(Some(900), 1000, false),
            LeafStep::Remint { valid: false }
        );
        assert_eq!(
            leaf_step(Some(u64::MAX), u64::MAX, false),
            LeafStep::Remint { valid: false }
        );
    }

    #[test]
    fn a_leaf_near_its_not_after_with_the_login_expired_says_so_and_mints_nothing() {
        for at in [Some(1060), Some(1001), Some(1000), Some(900), None] {
            assert_eq!(leaf_step(at, 1000, true), LeafStep::LoginExpired, "{at:?}");
        }
    }

    #[test]
    fn no_leaf_yet_is_a_first_mint_with_nothing_to_fall_back_on() {
        assert_eq!(
            leaf_step(None, 1000, false),
            LeafStep::Remint { valid: false }
        );
        assert_eq!(leaf_step(None, 0, false), LeafStep::Remint { valid: false });
    }
    fn test_page(content: &[u8]) -> ReadPage {
        ReadPage {
            content: zeroize::Zeroizing::new(content.to_vec()),
            level: "UNCLASSIFIED".into(),
            lines: Some((1, 1)),
            complete_line: true,
            next: None,
            eof: true,
            version: [0; 7],
            changed: false,
        }
    }
    #[test]
    fn every_outcome_variant_is_constructible_comparable_and_debuggable() {
        let reads = [
            ReadOutcome::Content(test_page(&[1])),
            ReadOutcome::Refused,
            ReadOutcome::Unavailable,
            ReadOutcome::Protected(ProtectedBy {
                list: "l".into(),
                entry: "e".into(),
            }),
        ];
        for (i, a) in reads.iter().enumerate() {
            assert_eq!(a.clone(), *a);
            assert!(!format!("{a:?}").is_empty());
            for (j, b) in reads.iter().enumerate() {
                assert_eq!(a == b, i == j);
            }
        }
        let writes = [
            WriteOutcome::Applied(None),
            WriteOutcome::Applied(Some([1; 7])),
            WriteOutcome::Stale,
            WriteOutcome::Unavailable,
            WriteOutcome::Unknown,
            WriteOutcome::NotSent,
            WriteOutcome::Protected(ProtectedBy {
                list: "l".into(),
                entry: "e".into(),
            }),
        ];
        for (i, a) in writes.iter().enumerate() {
            assert_eq!(a.clone(), *a);
            for (j, b) in writes.iter().enumerate() {
                assert_eq!(a == b, i == j);
            }
        }
        assert_eq!(
            format!("{writes:?}"),
            "[Applied(None), Applied(Some([1, 1, 1, 1, 1, 1, 1])), Stale, Unavailable, Unknown, NotSent, Protected(ProtectedBy { list: \"l\", entry: \"e\" })]"
        );
        let errs = [
            PlaneError::FrameTooLarge,
            PlaneError::Transport("t".into()),
            PlaneError::Refused,
            PlaneError::Malformed,
            PlaneError::ReplyUnusable(maknae_proto::ReplyDefect::Empty),
            PlaneError::Unavailable,
            PlaneError::Declined {
                code: maknae_proto::ProtoErrCode::TooLarge,
                reason: "r".into(),
            },
        ];
        for (i, a) in errs.iter().enumerate() {
            assert_eq!(a.clone(), *a);
            for (j, b) in errs.iter().enumerate() {
                assert_eq!(a == b, i == j);
            }
        }
        assert!(format!("{:?}", errs[1]).contains("Transport"));
        // `Malformed` is NOT `Refused`: a `BadRequest` on the prompt leg is a
        // shape fault the subject can fix, and the loop must report it as one
        // instead of sending them to look for an
        // egress intent that was never written. The refusal itself IS recorded
        // — the kernel appends a pre-gate deny before answering — so what
        // distinguishes the two is where the subject is pointed, not whether
        // anything was audited.
        assert_ne!(PlaneError::Malformed, PlaneError::Refused);
    }

    /// The served bytes are home-file content, so
    /// `ReadOutcome`'s `Debug` is hand-written and redacting — the crate
    /// convention `call.rs`'s `ToolRequest` already follows.
    #[test]
    fn a_read_outcomes_debug_never_prints_the_served_bytes() {
        let d = format!(
            "{:?}",
            ReadOutcome::Content(test_page(b"SENTINEL-READ-BYTES"))
        );
        assert!(!d.contains("SENTINEL-READ-BYTES"), "{d}");
        // A `#[derive(Debug)]` substitution prints `Zeroizing([83, 69, ...])`, so
        // the ABSENCE line fails on its own — not only the `<19 bytes>` marker.
        assert!(!d.contains("Zeroizing"), "{d}");
        assert!(d.contains("<19 bytes>"), "{d}");
        // The other two arms of the hand-written impl are T1 regions too.
        assert_eq!(format!("{:?}", ReadOutcome::Refused), "Refused");
        assert_eq!(format!("{:?}", ReadOutcome::Unavailable), "Unavailable");
    }
    #[test]
    fn a_mkdir_or_delete_takes_its_outcome_from_the_write_mapping() {
        let by = ProtectedBy {
            list: "l".into(),
            entry: "e".into(),
        };
        let rows = [
            (
                WriteOutcome::Applied(None),
                MkdirOutcome::Exists,
                DeleteOutcome::Deleted,
            ),
            (
                WriteOutcome::Applied(Some([1; 7])),
                MkdirOutcome::Exists,
                DeleteOutcome::Deleted,
            ),
            (
                WriteOutcome::Unavailable,
                MkdirOutcome::Unavailable,
                DeleteOutcome::Unavailable,
            ),
            (
                WriteOutcome::Unknown,
                MkdirOutcome::Unknown,
                DeleteOutcome::Unknown,
            ),
            (
                WriteOutcome::Stale,
                MkdirOutcome::Unknown,
                DeleteOutcome::Unknown,
            ),
            (
                WriteOutcome::Protected(by.clone()),
                MkdirOutcome::Protected(by.clone()),
                DeleteOutcome::Protected(by),
            ),
        ];
        for (w, m, d) in rows {
            assert_eq!(MkdirOutcome::from(w.clone()), m, "{w:?}");
            assert_eq!(DeleteOutcome::from(w.clone()), d, "{w:?}");
        }
    }

    #[test]
    fn a_not_sent_mkdir_or_delete_is_unavailable_never_unknown() {
        assert_eq!(
            MkdirOutcome::from(WriteOutcome::NotSent),
            MkdirOutcome::Unavailable
        );
        assert_eq!(
            DeleteOutcome::from(WriteOutcome::NotSent),
            DeleteOutcome::Unavailable
        );
    }

    #[test]
    fn same_content_compares_every_index_but_ctime() {
        let base = [1, 2, 3, 4, 5, 6, 7];
        assert!(same_content(&base, &base));
        for i in 0..7 {
            let mut other = base;
            other[i] += 1;
            assert_eq!(same_content(&base, &other), i >= 5, "index {i}");
        }
    }
}
