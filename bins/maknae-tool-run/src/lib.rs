//! The rootful tool runner (#845): a root service that takes the kernel's orders (#874) and starts
//! each admitted tool container as its signed subject's uid. Linux only: on macOS the binary
//! refuses to start.
pub mod admit;
#[cfg(target_os = "linux")]
pub mod order;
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

    /// The data-plane socket the kernel attaches a launch's relay on (#874).
    pub fn relay_socket(self) -> &'static str {
        match self {
            Audience::People => maknae_proto::launch::RUNNER_RELAY_SOCKET,
            Audience::Agents => maknae_proto::launch::RUNNER_AGENT_RELAY_SOCKET,
        }
    }

    pub fn member(self) -> maknae_vault::Audience {
        match self {
            Audience::People => maknae_vault::Audience::People,
            Audience::Agents => maknae_vault::Audience::Agents,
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

/// Writes `mode`'s answer for `file` to `out`, or its refusal to `err`; the exit status.
pub fn report_mode(file: &Path, out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> u8 {
    match mode(file) {
        Ok(mode) => writeln!(out, "{mode}").map_or(1, |()| 0),
        Err(why) => {
            let _ = writeln!(err, "maknae-tool-run: {why}");
            1
        }
    }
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
        assert_eq!(
            Audience::Agents.socket(),
            "/run/maknae-tool/run-agents.sock"
        );
        assert_eq!(
            Audience::People.relay_socket(),
            "/run/maknae-tool/relay.sock"
        );
        assert_eq!(
            Audience::Agents.relay_socket(),
            "/run/maknae-tool/relay-agents.sock"
        );
        assert_eq!(Audience::People.member(), maknae_vault::Audience::People);
        assert_eq!(Audience::Agents.member(), maknae_vault::Audience::Agents);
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
    fn the_mode_goes_to_stdout_and_a_refusal_to_stderr_with_its_status() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let file = dir.path().join("launch.yaml");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(report_mode(&file, &mut out, &mut err), 0);
        assert_eq!(
            (out.as_slice(), err.as_slice()),
            (&b"rootless\n"[..], &b""[..])
        );
        std::fs::write(&file, "schema_version: 1\n").unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(report_mode(&file, &mut out, &mut err), 1);
        assert!(out.is_empty());
        let said = String::from_utf8(err).unwrap();
        assert!(
            said.starts_with(&format!(
                "maknae-tool-run: {} cannot be read: ",
                file.display()
            )) && said.ends_with('\n'),
            "{said}"
        );
        assert_eq!(report_mode(&file, &mut Full, &mut Full), 1);
        assert_eq!(
            report_mode(&dir.path().join("absent"), &mut Full, &mut Vec::new()),
            1
        );
    }

    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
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
