//! How a member or runner binary exits (#874): a stop by signal is clean; a refusal to start and
//! an end of serving after it started are failures, each said as what it is.
use std::io::Write;

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Refused(String),
    Ended(String),
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            End::Refused(why) | End::Ended(why) => f.write_str(why),
        }
    }
}

impl From<String> for End {
    fn from(why: String) -> Self {
        End::Refused(why)
    }
}

impl From<&str> for End {
    fn from(why: &str) -> Self {
        End::Refused(why.to_owned())
    }
}

/// 0 when `ended` is a stop; otherwise 1, with `name`'s refusal or end written to `err`.
pub fn status(name: &str, ended: Result<(), End>, err: &mut impl Write) -> u8 {
    match ended {
        Ok(()) => 0,
        Err(End::Refused(why)) => {
            let _ = writeln!(err, "{name}: refusing to start: {why}");
            1
        }
        Err(End::Ended(why)) => {
            let _ = writeln!(err, "{name}: stopped serving: {why}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_exits_zero_silently_and_a_refusal_or_an_end_exits_one_with_its_line() {
        let mut said = Vec::new();
        assert_eq!(status("sentinel-874", Ok(()), &mut said), 0);
        assert!(said.is_empty());
        assert_eq!(
            status("sentinel-874", Err("why".to_string().into()), &mut said),
            1
        );
        assert_eq!(said, b"sentinel-874: refusing to start: why\n");
        let mut said = Vec::new();
        assert_eq!(
            status("sentinel-874", Err(End::Ended("gone".into())), &mut said),
            1
        );
        assert_eq!(said, b"sentinel-874: stopped serving: gone\n");
        assert_eq!(End::Ended("gone".into()).to_string(), "gone");
        assert_eq!(End::from("why"), End::Refused("why".into()));
        assert_eq!(End::Refused("why".into()).to_string(), "why");
    }
}
