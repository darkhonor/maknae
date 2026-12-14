//! `sudo maknae vault-port` (#839): print the TCP port of `vault.addr` and nothing else. The
//! RPM labels that port `maknae_vault_port_t`, so the output is a contract.

use crate::stderr::errln;
use maknae_config::{load_config_root_owned, Document, SectionSpec, Value, DAEMON_SECTIONS};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

const CONFIG_DIR: &str = "/etc/maknae";

fn preflight(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err("maknae vault-port must run as root: run `sudo maknae vault-port`".into())
    }
}

pub(crate) fn port(doc: &Document) -> Result<u16, String> {
    let addr = match doc.section(maknae_vault::VAULT_SECTION) {
        Some(Value::Map(entries)) => entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
            ("addr", Value::Str(s)) => Some(s.as_str()),
            _ => None,
        }),
        _ => None,
    }
    .ok_or("maknae.yaml has no vault.addr")?;
    match maknae_vault::vault_host_port(addr) {
        Ok((_, 0)) => Err("vault.addr: port 0 is not a port".to_string()),
        Ok((_, port)) => Ok(port),
        Err(e) => Err(format!("vault.addr: {e}")),
    }
}

fn load(dir: &Path) -> Result<Document, String> {
    let specs = DAEMON_SECTIONS.map(|n| SectionSpec {
        name: n.into(),
        required: false,
    });
    load_config_root_owned(dir, &specs).map_err(|e| e.to_string())
}

pub(crate) fn run(euid: u32) -> ExitCode {
    let found = preflight(euid)
        .and_then(|()| load(Path::new(CONFIG_DIR)))
        .and_then(|doc| port(&doc));
    let written = found.and_then(|p| {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{p}")
            .and_then(|()| out.flush())
            .map_err(|e| format!("cannot write the port: {e}"))
    });
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            errln!("maknae: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_config::BaselineSections;

    fn doc(sections: &[(&str, &str)]) -> Document {
        let mut s = BaselineSections::new();
        for (name, json) in sections {
            s.insert(name.to_string(), json.to_string());
        }
        Document::from_baseline(&s).unwrap()
    }

    #[test]
    fn the_port_is_vault_addrs_or_443() {
        let at = |addr: &str| port(&doc(&[("vault", &format!(r#"{{"addr":"{addr}"}}"#))]));
        assert_eq!(at("https://vault.example:8201"), Ok(8201));
        assert_eq!(at("https://vault.example"), Ok(443));
        assert!(at("http://vault.example:8200").is_err());
        assert!(at("https://vault.example:0").is_err());
        let err = at("https://u:SENTINEL839@vault.example:8200").unwrap_err();
        assert!(!err.contains("SENTINEL839"), "{err}");
    }

    #[test]
    fn a_missing_maknae_yaml_is_refused() {
        let err = load(Path::new("/nonexistent/maknae-839")).unwrap_err();
        assert!(err.contains("/nonexistent/maknae-839"), "{err}");
    }

    #[test]
    fn the_shipped_skeleton_still_names_its_port() {
        let skeleton = doc(&[
            ("core", r#"{"deployment_id":"REPLACE_ME"}"#),
            (
                "vault",
                r#"{"addr":"https://vault.example.invalid:8200","approle_mount":"maknae-approle"}"#,
            ),
        ]);
        assert_eq!(port(&skeleton), Ok(8200));
    }

    #[test]
    fn no_vault_addr_is_refused() {
        assert_eq!(port(&doc(&[])), Err("maknae.yaml has no vault.addr".into()));
        assert_eq!(
            port(&doc(&[("vault", r#"{"approle_mount":"x"}"#)])),
            Err("maknae.yaml has no vault.addr".into())
        );
    }

    #[test]
    fn only_root_reads_it() {
        assert!(preflight(0).is_ok());
        assert_eq!(
            preflight(1000),
            Err("maknae vault-port must run as root: run `sudo maknae vault-port`".into())
        );
    }
}
