//! The component socket's frames (#772): what a TCB component reports about a launch it ran
//! (#831, #848) and its standing state (#875).
use crate::desired::{self, Ack, State};
use crate::launch_wire::{Framed, LaunchRefusalCode};
use crate::InvocationId;
use serde::{de, Deserialize, Deserializer, Serialize};

pub const REPORT_TEXT_MAX: usize = 512;
pub const COMPONENT_FRAME_MAX: usize = 1024;
/// A person's rootless helper reports here.
pub const COMPONENT_SOCKET: &str = "/run/maknae/component.sock";

/// At most [`REPORT_TEXT_MAX`] bytes with no control character; it renders `{:?}`.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReportText(String);

fn scrubbed(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| match c.is_control() {
            true => char::REPLACEMENT_CHARACTER,
            false => c,
        })
        .collect()
}

impl ReportText {
    /// The head of `bytes`, scrubbed.
    pub fn scrub(bytes: &[u8]) -> Self {
        let mut text = scrubbed(bytes);
        text.truncate(text.floor_char_boundary(REPORT_TEXT_MAX));
        ReportText(text)
    }

    /// The tail of `bytes`, scrubbed before it is cut.
    pub fn from_tail(bytes: &[u8]) -> Self {
        let text = scrubbed(bytes);
        let start = text.ceil_char_boundary(text.len().saturating_sub(REPORT_TEXT_MAX));
        ReportText(text[start..].to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ReportText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::fmt::Display for ReportText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl<'de> Deserialize<'de> for ReportText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let checked = ReportText::scrub(text.as_bytes());
        match checked.0 == text {
            true => Ok(checked),
            false => Err(de::Error::custom("report text is not bounded and scrubbed")),
        }
    }
}

/// The step of a launch at which its runtime failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeStep {
    Ruleset,
    DropIn,
    Configure,
    Cgroup,
    Proxy,
    Network,
    Volumes,
    Create,
    Init,
    Relay,
    Inspect,
    Start,
    Runner,
}

impl RuntimeStep {
    /// The step's stable name, for audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeStep::Ruleset => "ruleset",
            RuntimeStep::DropIn => "drop-in",
            RuntimeStep::Configure => "configure",
            RuntimeStep::Cgroup => "cgroup",
            RuntimeStep::Proxy => "proxy",
            RuntimeStep::Network => "network",
            RuntimeStep::Volumes => "volumes",
            RuntimeStep::Create => "create",
            RuntimeStep::Init => "init",
            RuntimeStep::Relay => "relay",
            RuntimeStep::Inspect => "inspect",
            RuntimeStep::Start => "start",
            RuntimeStep::Runner => "runner",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentReport {
    pub seq: u64,
    pub resource: Resource,
    pub body: ComponentEvent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Resource {
    Launch(InvocationId),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ComponentEvent {
    LaunchNotStarted {
        code: LaunchRefusalCode,
        cause: NotStartedCause,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NotStartedCause {
    Confine {
        reason: ReportText,
    },
    Runtime {
        step: RuntimeStep,
        stderr: ReportText,
    },
}

impl NotStartedCause {
    pub fn kind(&self) -> &'static str {
        match self {
            NotStartedCause::Confine { .. } => "confine",
            NotStartedCause::Runtime { .. } => "runtime",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ComponentReply {
    Received { through: u64 },
    State(State<desired::Resource>),
    Beat { epoch: u64, generation: u64 },
}

/// What a member sends up the component socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ComponentUp {
    Report(ComponentReport),
    Ack(Ack),
}

impl Framed for ComponentReport {
    const NAME: &'static str = "component report";
    const MAX: usize = COMPONENT_FRAME_MAX;
}

impl Framed for ComponentUp {
    const NAME: &'static str = "component up";
    const MAX: usize = COMPONENT_FRAME_MAX;
}

impl Framed for ComponentReply {
    const NAME: &'static str = "component reply";
    const MAX: usize = COMPONENT_FRAME_MAX;
    fn over_bound(&self) -> Option<&'static str> {
        match self {
            ComponentReply::State(state) => state.over_bound(),
            ComponentReply::Received { .. } | ComponentReply::Beat { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::{Applied, ApplyFailure};
    use crate::launch_wire::{decode_frame, encode_frame, frame_len};

    fn widest() -> ComponentReport {
        ComponentReport {
            seq: u64::MAX,
            resource: Resource::Launch(InvocationId([0xff; 16])),
            body: ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::WorkspaceMismatch,
                cause: NotStartedCause::Runtime {
                    step: RuntimeStep::Configure,
                    stderr: ReportText::scrub(&[b'x'; REPORT_TEXT_MAX]),
                },
            },
        }
    }

    #[test]
    fn the_widest_report_fits_its_frame_and_round_trips() {
        assert_eq!(COMPONENT_FRAME_MAX, 1024);
        let report = widest();
        let frame = encode_frame(&report).unwrap();
        assert!(frame.len() - 4 <= COMPONENT_FRAME_MAX, "{}", frame.len());
        assert!(frame.len() - 4 > REPORT_TEXT_MAX);
        assert_eq!(decode_frame::<ComponentReport>(&frame).unwrap(), report);
        let confine = ComponentReport {
            seq: 1,
            resource: Resource::Launch(InvocationId([1; 16])),
            body: ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::Confine,
                cause: NotStartedCause::Confine {
                    reason: ReportText::scrub(b"sentinel-848"),
                },
            },
        };
        let frame = encode_frame(&confine).unwrap();
        assert_eq!(decode_frame::<ComponentReport>(&frame).unwrap(), confine);
        let reply = ComponentReply::Received { through: u64::MAX };
        let frame = encode_frame(&reply).unwrap();
        assert_eq!(decode_frame::<ComponentReply>(&frame).unwrap(), reply);
    }

    #[test]
    fn a_report_and_an_ack_go_up_within_the_component_cap() {
        for up in [
            ComponentUp::Report(widest()),
            ComponentUp::Ack(Ack {
                epoch: u64::MAX,
                received: u64::MAX,
                applied: Applied::Failed {
                    generation: u64::MAX,
                    code: ApplyFailure::StillRunning,
                },
            }),
        ] {
            let frame = encode_frame(&up).unwrap();
            assert!(frame.len() - 4 <= COMPONENT_FRAME_MAX, "{}", frame.len());
            assert_eq!(decode_frame::<ComponentUp>(&frame).unwrap(), up);
        }
        let over = u32::try_from(COMPONENT_FRAME_MAX + 1)
            .unwrap()
            .to_be_bytes();
        assert!(frame_len::<ComponentUp>(over).is_err());
    }

    #[test]
    fn a_persons_whole_state_and_its_beat_fit_the_reply_cap() {
        let state = ComponentReply::State(State {
            epoch: u64::MAX,
            generation: u64::MAX,
            stopped: vec![desired::Resource::User(u32::MAX), desired::Resource::Site],
        });
        let beat = ComponentReply::Beat {
            epoch: u64::MAX,
            generation: u64::MAX,
        };
        for reply in [state, beat] {
            let frame = encode_frame(&reply).unwrap();
            assert_eq!(decode_frame::<ComponentReply>(&frame).unwrap(), reply);
        }
    }

    #[test]
    fn a_frame_over_its_cap_is_refused_before_it_is_read() {
        let over = u32::try_from(COMPONENT_FRAME_MAX + 1)
            .unwrap()
            .to_be_bytes();
        assert!(frame_len::<ComponentReport>(over).is_err());
        assert!(frame_len::<ComponentReply>(over).is_err());
        let at = u32::try_from(COMPONENT_FRAME_MAX).unwrap().to_be_bytes();
        assert_eq!(
            frame_len::<ComponentReport>(at).unwrap(),
            COMPONENT_FRAME_MAX
        );
        assert_eq!(
            frame_len::<ComponentReply>(at).unwrap(),
            COMPONENT_FRAME_MAX
        );
    }

    #[test]
    fn each_runtime_step_has_its_stable_name() {
        use RuntimeStep::*;
        let steps = [
            Ruleset, DropIn, Configure, Cgroup, Proxy, Network, Volumes, Create, Init, Relay,
            Inspect, Start, Runner,
        ];
        assert_eq!(
            steps.map(RuntimeStep::as_str),
            [
                "ruleset",
                "drop-in",
                "configure",
                "cgroup",
                "proxy",
                "network",
                "volumes",
                "create",
                "init",
                "relay",
                "inspect",
                "start",
                "runner",
            ]
        );
    }

    #[test]
    fn a_report_with_unscrubbed_text_is_refused() {
        let mut body = Vec::new();
        ciborium::into_writer(&widest(), &mut body).unwrap();
        let at = body.windows(4).position(|w| w == b"xxxx").unwrap();
        body[at] = b'\n';
        assert!(ciborium::from_reader::<ComponentReport, _>(body.as_slice()).is_err());
    }

    #[test]
    fn a_cause_names_its_kind() {
        let confine = NotStartedCause::Confine {
            reason: ReportText::default(),
        };
        let runtime = NotStartedCause::Runtime {
            step: RuntimeStep::Start,
            stderr: ReportText::default(),
        };
        assert_eq!((confine.kind(), runtime.kind()), ("confine", "runtime"));
    }

    #[test]
    fn report_text_is_capped_and_scrubbed() {
        let text = ReportText::scrub(b"Error: \x1b[31mred\x07\nnext\x7f\xff");
        assert_eq!(
            text.as_str(),
            "Error: \u{fffd}[31mred\u{fffd}\u{fffd}next\u{fffd}\u{fffd}"
        );
        assert_eq!(
            format!("{text:?} {text}"),
            format!("{0:?} {0:?}", text.as_str())
        );
        let long = ReportText::scrub(&[b'h'; 2 * REPORT_TEXT_MAX]);
        assert_eq!(long.as_str(), "h".repeat(REPORT_TEXT_MAX));
        let mut wide = vec![b'h'; REPORT_TEXT_MAX - 1];
        wide.extend_from_slice("é tail".as_bytes());
        let cut = ReportText::scrub(&wide);
        assert_eq!(cut.as_str(), "h".repeat(REPORT_TEXT_MAX - 1));
        let controls = ReportText::scrub(&[0u8; REPORT_TEXT_MAX]);
        assert_eq!(controls.as_str(), "\u{fffd}".repeat(REPORT_TEXT_MAX / 3));
        assert_eq!(ReportText::scrub(b"").as_str(), "");
        assert_eq!(ReportText::default().as_str(), "");
    }

    #[test]
    fn report_text_from_the_tail_scrubs_then_keeps_the_last_512_bytes() {
        let mut bytes = vec![b'a'; 1000];
        bytes.extend_from_slice(b"\x01\x02Error: it failed\n");
        let tail = ReportText::from_tail(&bytes);
        let scrubbed = format!(
            "{}\u{fffd}\u{fffd}Error: it failed\u{fffd}",
            "a".repeat(1000)
        );
        assert_eq!(tail.as_str(), &scrubbed[scrubbed.len() - REPORT_TEXT_MAX..]);
        assert_eq!(tail.as_str().len(), REPORT_TEXT_MAX);
        assert!(tail.as_str().ends_with("Error: it failed\u{fffd}"));
        let mut wide = "é".as_bytes().to_vec();
        wide.extend_from_slice(&[b't'; REPORT_TEXT_MAX - 1]);
        assert_eq!(
            ReportText::from_tail(&wide).as_str(),
            "t".repeat(REPORT_TEXT_MAX - 1)
        );
        assert_eq!(ReportText::from_tail(b"short").as_str(), "short");
    }

    fn decoded(text: &str) -> Result<ReportText, ciborium::de::Error<std::io::Error>> {
        let mut body = Vec::new();
        ciborium::into_writer(&text, &mut body).unwrap();
        ciborium::from_reader(body.as_slice())
    }

    #[test]
    fn only_scrubbed_bounded_text_decodes() {
        let sent = ReportText::from_tail(b"podman: no such image");
        let mut body = Vec::new();
        ciborium::into_writer(&sent, &mut body).unwrap();
        assert_eq!(
            ciborium::from_reader::<ReportText, _>(body.as_slice()).unwrap(),
            sent
        );
        assert_eq!(
            decoded(&"x".repeat(REPORT_TEXT_MAX))
                .unwrap()
                .as_str()
                .len(),
            REPORT_TEXT_MAX
        );
        assert!(decoded(&"x".repeat(REPORT_TEXT_MAX + 1)).is_err());
        assert!(decoded("line\nnext").is_err());
    }

    #[test]
    fn runtime_steps_round_trip() {
        use RuntimeStep::*;
        for step in [
            Ruleset, DropIn, Configure, Cgroup, Proxy, Network, Volumes, Create, Init, Relay,
            Inspect, Start, Runner,
        ] {
            let mut body = Vec::new();
            ciborium::into_writer(&step, &mut body).unwrap();
            assert_eq!(
                ciborium::from_reader::<RuntimeStep, _>(body.as_slice()).unwrap(),
                step
            );
        }
    }
}
