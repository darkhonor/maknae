//! The rootful tool runner (#845): a root service behind two group-gated sockets that starts each
//! admitted tool container as its caller's uid. Linux only: on macOS the binary refuses to start.
pub mod admit;
#[cfg(target_os = "linux")]
pub mod run;
#[cfg(target_os = "linux")]
pub mod serve;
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

pub const MODE_FLAG: &str = "--mode";

/// What `maknae-tool-run --mode` prints: the `runtime.mode` the runner's own loader reads from
/// `file`, so the package scripts enable its sockets exactly where it would serve.
pub fn mode(file: &Path) -> Result<&'static str, String> {
    let site = maknae_config::load_launch_file_if_present(file)
        .map_err(|e| format!("{} cannot be read: {e}", file.display()))?;
    Ok(mode_name(site.as_ref()))
}

fn mode_name(site: Option<&maknae_config::LaunchFile>) -> &'static str {
    match site.map(|s| s.mode) {
        Some(maknae_config::RuntimeMode::Rootful) => "rootful",
        Some(maknae_config::RuntimeMode::Rootless) | None => "rootless",
    }
}

#[cfg(test)]
mod tests {
    pub(crate) mod fixture;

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
    fn the_mode_is_what_the_runners_own_loader_reads() {
        for (yaml, want) in [
            ("runtime:\n  mode: rootful\n", "rootful"),
            ("runtime: {mode: rootful}\n", "rootful"),
            ("runtime:  # the runner\n  mode: rootful\n", "rootful"),
            (
                "runtime:\n  oci_runtime: crun\n  mode: \"rootful\"  # on\n",
                "rootful",
            ),
            ("runtime:\n  mode: rootless\n", "rootless"),
            ("runtime: {mode: rootless}\n", "rootless"),
            ("runtime:\n  oci_runtime: crun\n", "rootless"),
            (
                "runtime:\n  oci_runtime: crun\n#  mode: rootful\n",
                "rootless",
            ),
            (
                "images:\n  signature: true\n#runtime:\n#  mode: rootful\n",
                "rootless",
            ),
        ] {
            let site =
                maknae_config::parse_launch_file(&format!("schema_version: 1\n{yaml}")).unwrap();
            assert_eq!(mode_name(Some(&site)), want, "{yaml:?}");
        }
        assert_eq!(mode_name(None), "rootless");
    }

    #[test]
    fn an_absent_file_is_rootless_and_one_the_loader_refuses_is_no_answer() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        assert_eq!(mode(&dir.path().join("launch.yaml")), Ok("rootless"));
        let file = dir.path().join("launch.yaml");
        std::fs::write(&file, "schema_version: 1\nruntime:\n  mode: rootful\n").unwrap();
        let refused = mode(&file).unwrap_err();
        assert!(
            refused.starts_with(&format!("{} cannot be read: ", file.display())),
            "{refused}"
        );
    }
}
