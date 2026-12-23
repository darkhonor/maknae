//! The kernel's orders to a launch member (#874). The order connection is control plane: the
//! kernel sends one `RunUp::Order` (the workspace descriptor rides it) or `RunUp::Reattach`, then
//! `Stop`, `Cut` or `Delivered`, and the member answers `RunDown`; no field on it carries tool
//! input, output or free text. The relay socket is data plane: the kernel sends `RelayAttach`,
//! then the credential frame and `LaunchInputsWire` for a fresh order, and the member sends
//! `RunOutput`. Each frame is a big-endian `u32` length, then exactly that much CBOR.
use crate::component::{NotStartedCause, ReportText, RuntimeStep};
use crate::desired::WorkScope;
use crate::launch::{InvocationId, LAUNCH_FRAME_MAX};
use crate::launch_wire::{Framed, LaunchRefusalCode, OutputStream, WireExit, OUTPUT_CHUNK_MAX};
use crate::{Bytes, ProxyIdentityHex, WireObligation};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

pub const RELAY_TICKET_LEN: usize = 32;
/// `RunUp::Order`'s CBOR around its obligation, with both identities present.
pub const RUN_ORDER_ENVELOPE: usize = 328;
pub const RUN_UP_MAX: usize = LAUNCH_FRAME_MAX + RUN_ORDER_ENVELOPE;
/// `RunDown::Held`'s CBOR around its obligation, with the longest exit and step.
pub const RUN_DOWN_ENVELOPE: usize = 83;
pub const RUN_DOWN_MAX: usize = LAUNCH_FRAME_MAX + RUN_DOWN_ENVELOPE;
pub const RELAY_ATTACH_MAX: usize = 70;
/// `RunOutput::Chunk`'s CBOR around a full chunk.
pub const RUN_OUTPUT_ENVELOPE: usize = 33;
pub const RUN_OUTPUT_MAX: usize = OUTPUT_CHUNK_MAX + RUN_OUTPUT_ENVELOPE;

/// What of a run's output the kernel relays, from the signed `output_to_model`; an absent value
/// releases the exit only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Release {
    Output,
    #[default]
    StatusOnly,
}

/// The front end's own forge credential a `ToolRun`'s signed launch delivers: the server whose
/// login it is, and the slots it fills.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnForge {
    pub server: String,
    pub delivery: std::collections::BTreeSet<String>,
}

/// The bearer a relay attach presents: drawn by the kernel per order, consumed by its first
/// attach, and compared in constant time.
#[derive(Clone)]
pub struct RelayTicket(Zeroizing<[u8; RELAY_TICKET_LEN]>);

impl RelayTicket {
    pub fn new(bytes: [u8; RELAY_TICKET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn matches(&self, other: &RelayTicket) -> bool {
        let differ = self
            .0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        std::hint::black_box(differ) == 0
    }
}

impl PartialEq for RelayTicket {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other)
    }
}

impl Eq for RelayTicket {}

impl std::fmt::Debug for RelayTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayTicket(<redacted>)")
    }
}

impl Serialize for RelayTicket {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0[..])
    }
}

impl<'de> Deserialize<'de> for RelayTicket {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = RelayTicket;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 32-byte relay ticket")
            }
            fn visit_byte_buf<E: de::Error>(self, mut v: Vec<u8>) -> Result<RelayTicket, E> {
                let ticket = <[u8; RELAY_TICKET_LEN]>::try_from(v.as_slice())
                    .map(RelayTicket::new)
                    .map_err(|_| E::invalid_length(v.len(), &self));
                v.zeroize();
                ticket
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunOrder {
    pub invocation: InvocationId,
    pub obligation: WireObligation,
    pub pull: Option<ProxyIdentityHex>,
    pub proxy: Option<ProxyIdentityHex>,
    pub ticket: RelayTicket,
    pub scope: WorkScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(clippy::large_enum_variant)]
pub enum RunUp {
    Order(RunOrder),
    Reattach {
        invocation: InvocationId,
        ticket: RelayTicket,
    },
    Delivered,
    Stop,
    /// The member's standing session, not an order.
    Control,
    /// Ends the launch at once, with no grace, as a stop state's cut does (#875).
    Cut,
}

/// Where a launch that did not start failed, without the runtime's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotStartedStep {
    Runtime(RuntimeStep),
    Confine,
    /// The refusal code alone says where.
    Other,
}

impl NotStartedStep {
    pub fn of(cause: Option<&NotStartedCause>) -> Self {
        match cause {
            Some(NotStartedCause::Runtime { step, .. }) => NotStartedStep::Runtime(*step),
            Some(NotStartedCause::Confine { .. }) => NotStartedStep::Confine,
            None => NotStartedStep::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RunDown {
    Accepted,
    Refused(LaunchRefusalCode),
    NotStarted {
        code: LaunchRefusalCode,
        step: NotStartedStep,
    },
    Exit(WireExit),
    Running {
        obligation: WireObligation,
    },
    Held {
        exit: WireExit,
        step: NotStartedStep,
        obligation: WireObligation,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAttach {
    pub invocation: InvocationId,
    pub ticket: RelayTicket,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RunOutput {
    Chunk {
        stream: OutputStream,
        bytes: Bytes,
    },
    /// A launch that did not start: its scrubbed cause, for the kernel's audit record.
    Diagnostic(ReportText),
    End {
        cut: bool,
    },
}

impl Framed for RunUp {
    const NAME: &'static str = "order";
    const MAX: usize = RUN_UP_MAX;
}

impl Framed for RunDown {
    const NAME: &'static str = "order reply";
    const MAX: usize = RUN_DOWN_MAX;
}

impl Framed for RelayAttach {
    const NAME: &'static str = "relay attach";
    const MAX: usize = RELAY_ATTACH_MAX;
}

impl Framed for RunOutput {
    const NAME: &'static str = "relay output";
    const MAX: usize = RUN_OUTPUT_MAX;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::TaskRun;
    use crate::launch_wire::{decode_frame, encode_frame};
    use crate::WireAttr;
    use ciborium::Value;
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    const IDENT: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0874";

    fn identity() -> ProxyIdentityHex {
        ProxyIdentityHex::new(Zeroizing::new(IDENT.into())).unwrap()
    }

    fn ticket(b: u8) -> RelayTicket {
        RelayTicket::new([b; RELAY_TICKET_LEN])
    }

    fn obligation_of(len: usize) -> WireObligation {
        WireObligation {
            id: String::new(),
            params: BTreeMap::from([("p".to_owned(), WireAttr::Str("x".repeat(len)))]),
            signature: None,
        }
    }

    fn encoded_len<T: Serialize>(v: &T) -> usize {
        crate::task::try_encoded_len(v).unwrap()
    }

    /// An obligation whose own encoding is exactly `LAUNCH_FRAME_MAX` bytes.
    fn largest_obligation() -> WireObligation {
        let probe = 70_000;
        let around = encoded_len(&obligation_of(probe)) - probe;
        let ob = obligation_of(LAUNCH_FRAME_MAX - around);
        assert_eq!(encoded_len(&ob), LAUNCH_FRAME_MAX);
        ob
    }

    /// The widest scope the wire admits: an agent's, for a cited task.
    fn widest_scope() -> WorkScope {
        WorkScope {
            uid: u32::MAX,
            agent: Some("a".repeat(crate::board::AGENT_ID_MAX_BYTES)),
            task: Some(TaskRun {
                task: crate::TaskId([0xff; 16]),
                run: u64::MAX,
            }),
        }
    }

    fn persons_scope() -> WorkScope {
        WorkScope {
            uid: 1000,
            agent: None,
            task: None,
        }
    }

    fn order(obligation: WireObligation) -> RunUp {
        RunUp::Order(RunOrder {
            invocation: InvocationId([0x87; 16]),
            obligation,
            pull: Some(identity()),
            proxy: Some(identity()),
            ticket: ticket(4),
            scope: widest_scope(),
        })
    }

    fn round_trip<T: Framed + PartialEq + std::fmt::Debug>(v: T) {
        let frame = encode_frame(&v).unwrap();
        assert_eq!(decode_frame::<T>(&frame).unwrap(), v);
    }

    fn exits() -> Vec<WireExit> {
        let mut exits = vec![
            WireExit::Code(i32::MIN),
            WireExit::Code(i32::MAX),
            WireExit::Stopped,
        ];
        exits.extend(
            CODES
                .iter()
                .map(|code| WireExit::NotStarted { code: *code }),
        );
        exits
    }

    const CODES: [LaunchRefusalCode; 24] = [
        LaunchRefusalCode::BadSignature,
        LaunchRefusalCode::Replayed,
        LaunchRefusalCode::Expired,
        LaunchRefusalCode::Issued,
        LaunchRefusalCode::Seen,
        LaunchRefusalCode::Frame,
        LaunchRefusalCode::Credentials,
        LaunchRefusalCode::NotMine,
        LaunchRefusalCode::WorkspaceMismatch,
        LaunchRefusalCode::Inputs,
        LaunchRefusalCode::UnknownLauncher,
        LaunchRefusalCode::NoRuntime,
        LaunchRefusalCode::Busy,
        LaunchRefusalCode::Clock,
        LaunchRefusalCode::Full,
        LaunchRefusalCode::Render,
        LaunchRefusalCode::Placement,
        LaunchRefusalCode::Mask,
        LaunchRefusalCode::Image,
        LaunchRefusalCode::Mount,
        LaunchRefusalCode::Runtime,
        LaunchRefusalCode::Confine,
        LaunchRefusalCode::Unhardened,
        LaunchRefusalCode::Stopped,
    ];

    const STEPS: [RuntimeStep; 13] = [
        RuntimeStep::Ruleset,
        RuntimeStep::DropIn,
        RuntimeStep::Configure,
        RuntimeStep::Cgroup,
        RuntimeStep::Proxy,
        RuntimeStep::Network,
        RuntimeStep::Volumes,
        RuntimeStep::Create,
        RuntimeStep::Init,
        RuntimeStep::Relay,
        RuntimeStep::Inspect,
        RuntimeStep::Start,
        RuntimeStep::Runner,
    ];

    fn steps() -> Vec<NotStartedStep> {
        let mut steps: Vec<NotStartedStep> =
            STEPS.iter().map(|s| NotStartedStep::Runtime(*s)).collect();
        steps.extend([NotStartedStep::Confine, NotStartedStep::Other]);
        steps
    }

    fn downs(obligation: &WireObligation) -> Vec<RunDown> {
        let mut downs = vec![
            RunDown::Accepted,
            RunDown::Unknown,
            RunDown::Running {
                obligation: obligation.clone(),
            },
        ];
        downs.extend(CODES.iter().map(|code| RunDown::Refused(*code)));
        downs.extend(steps().into_iter().map(|step| RunDown::NotStarted {
            code: LaunchRefusalCode::WorkspaceMismatch,
            step,
        }));
        for exit in exits() {
            downs.push(RunDown::Exit(exit));
            for step in steps() {
                downs.push(RunDown::Held {
                    exit,
                    step,
                    obligation: obligation.clone(),
                });
            }
        }
        downs
    }

    fn ups(obligation: &WireObligation) -> Vec<RunUp> {
        vec![
            order(obligation.clone()),
            RunUp::Order(RunOrder {
                invocation: InvocationId([1; 16]),
                obligation: obligation.clone(),
                pull: None,
                proxy: None,
                ticket: ticket(9),
                scope: persons_scope(),
            }),
            RunUp::Reattach {
                invocation: InvocationId([2; 16]),
                ticket: ticket(5),
            },
            RunUp::Delivered,
            RunUp::Stop,
            RunUp::Control,
            RunUp::Cut,
        ]
    }

    #[test]
    fn run_order_roundtrips_and_its_caps_are_exact() {
        let small = obligation_of(3);
        for up in ups(&small) {
            round_trip(up);
        }
        for down in downs(&small) {
            round_trip(down);
        }
        round_trip(RelayAttach {
            invocation: InvocationId([3; 16]),
            ticket: ticket(6),
        });
        for out in [
            RunOutput::Chunk {
                stream: OutputStream::Stderr,
                bytes: Bytes::new(Zeroizing::new(b"sentinel-874-out".to_vec())),
            },
            RunOutput::Diagnostic(ReportText::scrub(b"sentinel-874-cause")),
            RunOutput::End { cut: true },
        ] {
            round_trip(out);
        }

        let big = largest_obligation();
        assert_eq!(encoded_len(&order(big.clone())), RUN_UP_MAX);
        assert!(ups(&big).iter().all(|up| encoded_len(up) <= RUN_UP_MAX));
        let longest = downs(&big).iter().map(encoded_len).max().unwrap();
        assert_eq!(longest, RUN_DOWN_MAX);
        let attach = RelayAttach {
            invocation: InvocationId([0xff; 16]),
            ticket: ticket(0xff),
        };
        assert_eq!(encoded_len(&attach), RELAY_ATTACH_MAX);
        let chunk = RunOutput::Chunk {
            stream: OutputStream::Stdout,
            bytes: Bytes::new(Zeroizing::new(vec![0xa5; OUTPUT_CHUNK_MAX])),
        };
        assert_eq!(encoded_len(&chunk), RUN_OUTPUT_MAX);
        let diagnostic = RunOutput::Diagnostic(ReportText::scrub(&[0xff; 4096]));
        assert!(encoded_len(&diagnostic) <= RUN_OUTPUT_MAX);
        round_trip(chunk);

        let over = obligation_of(LAUNCH_FRAME_MAX - (encoded_len(&big) - LAUNCH_FRAME_MAX) + 1);
        let over_frame = encode_frame(&order(big)).unwrap();
        assert!(encode_frame(&order(over)).is_err());
        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&over_frame[..4]);
        assert_eq!(u32::from_be_bytes(prefix) as usize, RUN_UP_MAX);
        let past = ((RUN_UP_MAX + 1) as u32).to_be_bytes();
        assert!(crate::launch_wire::frame_len::<RunUp>(past).is_err());
        let past = ((RUN_DOWN_MAX + 1) as u32).to_be_bytes();
        assert!(crate::launch_wire::frame_len::<RunDown>(past).is_err());
        let past = ((RELAY_ATTACH_MAX + 1) as u32).to_be_bytes();
        assert!(crate::launch_wire::frame_len::<RelayAttach>(past).is_err());
        let past = ((RUN_OUTPUT_MAX + 1) as u32).to_be_bytes();
        assert!(crate::launch_wire::frame_len::<RunOutput>(past).is_err());
    }

    /// Every unit-variant name that may appear as a text value on the order connection.
    fn names() -> Vec<String> {
        let mut names: Vec<String> = [
            "Accepted",
            "Unknown",
            "Delivered",
            "Stop",
            "Stopped",
            "Control",
            "Cut",
        ]
        .map(String::from)
        .to_vec();
        for code in CODES {
            names.push(cbor_text(&code));
        }
        for step in STEPS {
            names.push(cbor_text(&step));
        }
        names.extend(["Confine", "Other", "Stdout", "Stderr"].map(String::from));
        names
    }

    fn cbor_text<T: Serialize>(v: &T) -> String {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        match ciborium::from_reader::<Value, _>(buf.as_slice()).unwrap() {
            Value::Text(t) => t,
            other => panic!("{other:?} is not a unit variant"),
        }
    }

    fn walk(v: &Value, names: &[String], found: &mut Vec<String>) {
        match v {
            Value::Bytes(b) => {
                if ![16, RELAY_TICKET_LEN].contains(&b.len()) {
                    found.push(format!("a {}-byte payload", b.len()));
                }
            }
            Value::Text(t) => {
                if !names.contains(t) && !crate::is_identity_hex(t) {
                    found.push(format!("text {t:?}"));
                }
            }
            Value::Map(entries) => {
                for (k, v) in entries {
                    if k.as_text() == Some("obligation") {
                        continue;
                    }
                    if k.as_text() == Some("scope") {
                        let mut buf = Vec::new();
                        ciborium::into_writer(v, &mut buf).unwrap();
                        if ciborium::from_reader::<WorkScope, _>(buf.as_slice()).is_err() {
                            found.push("an unreadable scope".into());
                        }
                        continue;
                    }
                    walk(v, names, found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, names, found);
                }
            }
            Value::Integer(_) | Value::Bool(_) | Value::Null => {}
            other => found.push(format!("{other:?}")),
        }
    }

    fn payloads<T: Serialize>(v: &T) -> Vec<String> {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        let value: Value = ciborium::from_reader(buf.as_slice()).unwrap();
        let mut found = Vec::new();
        walk(&value, &names(), &mut found);
        found
    }

    /// Each field is named with its type, so a new field fails to compile here until it is judged.
    fn typed_fields(up: RunUp, down: RunDown) {
        match up {
            RunUp::Order(RunOrder {
                invocation,
                obligation,
                pull,
                proxy,
                ticket,
                scope,
            }) => {
                let _: (InvocationId, WireObligation) = (invocation, obligation);
                let _: (Option<ProxyIdentityHex>, Option<ProxyIdentityHex>) = (pull, proxy);
                let _: RelayTicket = ticket;
                let _: WorkScope = scope;
            }
            RunUp::Reattach { invocation, ticket } => {
                let _: (InvocationId, RelayTicket) = (invocation, ticket);
            }
            RunUp::Delivered | RunUp::Stop | RunUp::Control | RunUp::Cut => {}
        }
        match down {
            RunDown::Accepted | RunDown::Unknown => {}
            RunDown::Refused(code) => {
                let _: LaunchRefusalCode = code;
            }
            RunDown::NotStarted { code, step } => {
                let _: (LaunchRefusalCode, NotStartedStep) = (code, step);
            }
            RunDown::Exit(exit) => {
                let _: WireExit = exit;
            }
            RunDown::Running { obligation } => {
                let _: WireObligation = obligation;
            }
            RunDown::Held {
                exit,
                step,
                obligation,
            } => {
                let _: (WireExit, NotStartedStep, WireObligation) = (exit, step, obligation);
            }
        }
    }

    #[test]
    fn no_input_output_or_text_appears_on_the_order_connection() {
        let ob = obligation_of(3);
        for up in ups(&ob) {
            assert_eq!(payloads(&up), Vec::<String>::new(), "{up:?}");
        }
        for down in downs(&ob) {
            assert_eq!(payloads(&down), Vec::<String>::new(), "{down:?}");
        }
        typed_fields(RunUp::Stop, RunDown::Unknown);
        let output = RunOutput::Diagnostic(ReportText::scrub(b"sentinel-874-said"));
        assert_eq!(payloads(&output), ["text \"sentinel-874-said\""]);
        let chunk = RunOutput::Chunk {
            stream: OutputStream::Stdout,
            bytes: Bytes::new(Zeroizing::new(b"sentinel".to_vec())),
        };
        assert_eq!(payloads(&chunk), ["a 8-byte payload"]);
    }

    #[test]
    fn an_order_without_a_scope_does_not_decode() {
        let mut body = Vec::new();
        ciborium::into_writer(&order(obligation_of(3)), &mut body).unwrap();
        let mut v: Value = ciborium::from_reader(body.as_slice()).unwrap();
        let Value::Map(outer) = &mut v else {
            panic!("not a map: {v:?}");
        };
        let Value::Map(fields) = &mut outer[0].1 else {
            panic!("not a map: {outer:?}");
        };
        fields.retain(|(k, _)| k.as_text() != Some("scope"));
        let mut without = Vec::new();
        ciborium::into_writer(&v, &mut without).unwrap();
        let refused = ciborium::from_reader::<RunUp, _>(without.as_slice()).unwrap_err();
        assert!(refused.to_string().contains("scope"), "{refused}");
    }

    #[test]
    fn a_ticket_matches_only_its_own_bytes_and_never_prints() {
        assert!(ticket(1).matches(&ticket(1)));
        assert!(!ticket(1).matches(&ticket(2)));
        let mut last = [7u8; RELAY_TICKET_LEN];
        last[RELAY_TICKET_LEN - 1] = 8;
        assert!(!RelayTicket::new([7; RELAY_TICKET_LEN]).matches(&RelayTicket::new(last)));
        assert_eq!(ticket(1), ticket(1));
        assert_ne!(ticket(1), ticket(2));
        assert_eq!(format!("{:?}", ticket(0x41)), "RelayTicket(<redacted>)");
        let mut short = Vec::new();
        ciborium::into_writer(&Value::Bytes(vec![1; 31]), &mut short).unwrap();
        let refused = ciborium::from_reader::<RelayTicket, _>(short.as_slice()).unwrap_err();
        assert!(
            refused.to_string().contains("a 32-byte relay ticket"),
            "{refused}"
        );
    }

    #[test]
    fn a_not_started_step_keeps_the_cause_kind_and_drops_its_text() {
        assert_eq!(
            NotStartedStep::of(Some(&NotStartedCause::Runtime {
                step: RuntimeStep::Create,
                stderr: ReportText::scrub(b"sentinel-874"),
            })),
            NotStartedStep::Runtime(RuntimeStep::Create)
        );
        assert_eq!(
            NotStartedStep::of(Some(&NotStartedCause::Confine {
                reason: ReportText::scrub(b"sentinel-874"),
            })),
            NotStartedStep::Confine
        );
        assert_eq!(NotStartedStep::of(None), NotStartedStep::Other);
    }
}
