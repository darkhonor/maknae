//! What a TCB component reports about a launch it ran (#831, #848).
use serde::{de, Deserialize, Deserializer, Serialize};

pub const REPORT_TEXT_MAX: usize = 512;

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
        let mut end = text.len().min(REPORT_TEXT_MAX);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        ReportText(text)
    }

    /// The tail of `bytes`, scrubbed before it is cut.
    pub fn from_tail(bytes: &[u8]) -> Self {
        let text = scrubbed(bytes);
        let mut start = text.len().saturating_sub(REPORT_TEXT_MAX);
        while !text.is_char_boundary(start) {
            start += 1;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
