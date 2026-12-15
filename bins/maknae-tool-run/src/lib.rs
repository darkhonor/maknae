//! The rootful tool runner (#845): a root service behind two group-gated sockets that starts each
//! admitted tool container as its caller's uid. Linux only: on macOS the binary refuses to start.
pub mod admit;
pub mod trust;

use std::path::{Path, PathBuf};

pub const STATE_ROOT: &str = "/var/lib/maknae-tool-run";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    People,
    Agents,
}

impl Audience {
    pub fn parse(given: &str) -> Option<Audience> {
        match given {
            "people" => Some(Audience::People),
            "agents" => Some(Audience::Agents),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Audience::People => "people",
            Audience::Agents => "agents",
        }
    }

    pub fn group(self) -> &'static str {
        match self {
            Audience::People => maknae_io::MAKNAE_GROUP,
            Audience::Agents => maknae_io::MAKNAE_AGENTS_GROUP,
        }
    }

    pub fn socket(self) -> &'static str {
        match self {
            Audience::People => maknae_proto::launch::RUNNER_SOCKET,
            Audience::Agents => maknae_proto::launch::RUNNER_AGENT_SOCKET,
        }
    }

    pub fn state_root(self) -> PathBuf {
        Path::new(STATE_ROOT).join(self.name())
    }
}

/// `--audience people|agents`, and nothing else.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Audience, String> {
    let mut args = args.into_iter();
    let audience = match (args.next().as_deref(), args.next()) {
        (Some("--audience"), Some(given)) => Audience::parse(&given)
            .ok_or_else(|| format!("--audience {given:?} is not people or agents"))?,
        _ => return Err("usage: maknae-tool-run --audience people|agents".into()),
    };
    match args.next() {
        None => Ok(audience),
        Some(extra) => Err(format!("unexpected argument {extra:?}")),
    }
}

/// Reads what the runner trusts, then refuses: the runner does not serve yet (#845).
pub fn start(
    args: impl IntoIterator<Item = String>,
    etc: &Path,
) -> Result<std::convert::Infallible, String> {
    let audience = parse_args(args)?;
    let trust = trust::host_trust(etc)?;
    Err(format!(
        "the {} runner, trusting {}, does not serve yet (#845)",
        audience.name(),
        trust.trust_domain
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(given: &[&str]) -> Vec<String> {
        given.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_audience_is_people_or_agents_and_nothing_else() {
        assert_eq!(
            parse_args(args(&["--audience", "people"])),
            Ok(Audience::People)
        );
        assert_eq!(
            parse_args(args(&["--audience", "agents"])),
            Ok(Audience::Agents)
        );
        for bad in [
            &[][..],
            &["--audience"],
            &["--audience", "root"],
            &["--audience", "People"],
            &["--group", "people"],
            &["--audience", "people", "--audience", "agents"],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn each_audience_has_its_own_group_socket_and_tree() {
        assert_eq!(Audience::People.group(), "maknae");
        assert_eq!(Audience::Agents.group(), "maknae-agents");
        assert_eq!(Audience::People.socket(), "/run/maknae-tool/run.sock");
        assert_eq!(Audience::Agents.socket(), "/run/maknae-tool/agent.sock");
        assert_eq!(
            Audience::People.state_root(),
            Path::new("/var/lib/maknae-tool-run/people")
        );
        assert_eq!(
            Audience::Agents.state_root(),
            Path::new("/var/lib/maknae-tool-run/agents")
        );
    }

    #[test]
    fn start_refuses_bad_arguments_and_an_untrusted_configuration() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let Err(usage) = start(args(&["--audience"]), dir.path());
        assert!(usage.starts_with("usage:"), "{usage}");
        let Err(untrusted) = start(args(&["--audience", "agents"]), dir.path());
        assert!(
            untrusted.contains("the host configuration in"),
            "{untrusted}"
        );
    }
}
