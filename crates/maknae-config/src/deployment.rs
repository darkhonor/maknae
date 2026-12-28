//! The `deployment` section: what kind of host `maknaed` runs on, and which
//! account-state source it consults. Required; boot verifies the mode against
//! the host.

use crate::{ConfigError, Value};
use crate::{Decision, Disclose, Field};

pub const DEPLOYMENT_SECTION: &str = "deployment";

pub(crate) const DEPLOYMENT_KEYS: [&str; 3] = ["mode", "account_source", "directory_canary"];

const MODES: &str = "linux-host, macos-host, container";

const CONTAINER_IGNORES: &str = "container mode ignores it, so it may not be set; omit the key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeploymentMode {
    LinuxHost,
    MacosHost,
    Container,
}

impl DeploymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DeploymentMode::LinuxHost => "linux-host",
            DeploymentMode::MacosHost => "macos-host",
            DeploymentMode::Container => "container",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountSource {
    Userdb,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub mode: DeploymentMode,
    pub account_source: AccountSource,
    pub directory_canary: Option<String>,
}

impl Disclose for Deployment {
    const FIELDS: &'static [Field] = {
        if let Some(Self {
            mode,
            account_source,
            directory_canary,
        }) = None::<&Self>
        {
            let _: &&DeploymentMode = &mode;
            let _: &&AccountSource = &account_source;
            let _: &&Option<String> = &directory_canary;
        }
        &[
            // Which kind of host the daemon runs on (#115); boot verifies it against the host.
            Field::Leaf("mode", Decision::Disclose),
            // Whether this host checks account state (#115); a declared gap the operator must be
            // able to see.
            Field::Leaf("account_source", Decision::Disclose),
            Field::Leaf("directory_canary", Decision::Disclose),
        ]
    };
}

fn invalid_mode(found: &str) -> ConfigError {
    ConfigError::InvalidDeployment(format!(
        "deployment.mode: {found}; it must be one of {MODES}"
    ))
}

fn invalid_source(reason: &str) -> ConfigError {
    ConfigError::InvalidDeployment(format!("deployment.account_source: {reason}"))
}

pub fn deployment_from_section(v: Option<&Value>) -> Result<Deployment, ConfigError> {
    let entries = match v {
        None => return Err(invalid_mode("missing (the deployment section is absent)")),
        Some(Value::Map(entries)) => entries,
        Some(_) => {
            return Err(invalid_mode(
                "missing (the deployment section is not a map)",
            ))
        }
    };
    crate::reject_unknown_keys(DEPLOYMENT_SECTION, entries, &DEPLOYMENT_KEYS)?;
    let field = |key: &str| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let mode = match field("mode") {
        None => return Err(invalid_mode("missing")),
        Some(Value::Str(s)) => match s.as_str() {
            "linux-host" => DeploymentMode::LinuxHost,
            "macos-host" => DeploymentMode::MacosHost,
            "container" => DeploymentMode::Container,
            other => return Err(invalid_mode(&format!("'{other}' is not a mode"))),
        },
        Some(_) => return Err(invalid_mode("not a string")),
    };
    let declared = field("account_source");
    let account_source = match mode {
        DeploymentMode::LinuxHost => declared_source(declared)?.unwrap_or(AccountSource::Userdb),
        DeploymentMode::MacosHost => match declared_source(declared)? {
            None | Some(AccountSource::None) => AccountSource::None,
            Some(AccountSource::Userdb) => {
                return Err(invalid_source(
                    "userdb is not available on macos-host; omit the key or set none",
                ))
            }
        },
        DeploymentMode::Container => match declared {
            None => AccountSource::None,
            Some(_) => return Err(invalid_source(CONTAINER_IGNORES)),
        },
    };
    let directory_canary = match (mode, field("directory_canary")) {
        (_, None) => None,
        (DeploymentMode::Container, Some(_)) => return Err(invalid_canary(CONTAINER_IGNORES)),
        (DeploymentMode::LinuxHost | DeploymentMode::MacosHost, Some(v)) => Some(canary(v)?),
    };
    Ok(Deployment {
        mode,
        account_source,
        directory_canary,
    })
}

fn invalid_canary(reason: &str) -> ConfigError {
    ConfigError::InvalidDeployment(format!("deployment.directory_canary: {reason}"))
}

fn canary(v: &Value) -> Result<String, ConfigError> {
    use crate::bindings::NameFault;
    let Value::Str(name) = v else {
        return Err(invalid_canary("not a string; quote the account name"));
    };
    match crate::bindings::name_fault(name) {
        None => Ok(name.clone()),
        Some(NameFault::Empty) => Err(invalid_canary("an empty account name; omit the key")),
        Some(NameFault::Colon) => Err(invalid_canary("an account name cannot contain ':'")),
        Some(NameFault::Comma) => Err(invalid_canary("an account name cannot contain ','")),
        Some(NameFault::Control) => Err(invalid_canary(
            "an account name cannot contain a control character",
        )),
    }
}

fn declared_source(v: Option<&Value>) -> Result<Option<AccountSource>, ConfigError> {
    match v {
        None => Ok(None),
        Some(Value::Str(s)) => match s.as_str() {
            "userdb" => Ok(Some(AccountSource::Userdb)),
            "none" => Ok(Some(AccountSource::None)),
            other => Err(invalid_source(&format!(
                "'{other}' is not a source; it must be userdb or none"
            ))),
        },
        Some(_) => Err(invalid_source("not a string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(pairs: &[(&str, &str)]) -> Value {
        Value::Map(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
                .collect(),
        )
    }

    fn parse(pairs: &[(&str, &str)]) -> Result<Deployment, ConfigError> {
        deployment_from_section(Some(&section(pairs)))
    }

    fn names_the_key_and_every_mode(e: &ConfigError) {
        let ConfigError::InvalidDeployment(m) = e else {
            panic!("{e:?}");
        };
        assert!(m.contains("deployment.mode"), "{m}");
        for mode in ["linux-host", "macos-host", "container"] {
            assert!(m.contains(mode), "{m}");
        }
    }

    #[test]
    fn each_mode_parses() {
        for (text, mode) in [
            ("linux-host", DeploymentMode::LinuxHost),
            ("macos-host", DeploymentMode::MacosHost),
            ("container", DeploymentMode::Container),
        ] {
            assert_eq!(parse(&[("mode", text)]).unwrap().mode, mode);
            assert_eq!(mode.as_str(), text);
        }
    }

    #[test]
    fn an_absent_section_names_the_key_and_the_modes() {
        names_the_key_and_every_mode(&deployment_from_section(None).unwrap_err());
    }

    #[test]
    fn a_missing_mode_names_the_key_and_the_modes() {
        names_the_key_and_every_mode(&parse(&[]).unwrap_err());
        names_the_key_and_every_mode(&parse(&[("account_source", "userdb")]).unwrap_err());
    }

    #[test]
    fn a_mode_matches_exactly() {
        for bad in ["Linux-Host", "linux_host", "linux", " linux-host", ""] {
            names_the_key_and_every_mode(&parse(&[("mode", bad)]).unwrap_err());
        }
        let not_a_string = Value::Map(vec![("mode".into(), Value::Int(1))]);
        names_the_key_and_every_mode(&deployment_from_section(Some(&not_a_string)).unwrap_err());
    }

    #[test]
    fn a_section_that_is_not_a_map_refuses() {
        for v in [
            Value::Str("linux-host".into()),
            Value::Seq(vec![Value::Str("linux-host".into())]),
            Value::Null,
        ] {
            names_the_key_and_every_mode(&deployment_from_section(Some(&v)).unwrap_err());
        }
    }

    #[test]
    fn an_unknown_key_refuses() {
        assert_eq!(
            parse(&[("mode", "linux-host"), ("mdoe", "x")]),
            Err(ConfigError::UnknownKey {
                section: "deployment".into(),
                key: "mdoe".into(),
            })
        );
    }

    #[test]
    fn linux_host_defaults_to_userdb_and_takes_a_declared_source() {
        assert_eq!(
            parse(&[("mode", "linux-host")]).unwrap().account_source,
            AccountSource::Userdb
        );
        assert_eq!(
            parse(&[("mode", "linux-host"), ("account_source", "userdb")])
                .unwrap()
                .account_source,
            AccountSource::Userdb
        );
        assert_eq!(
            parse(&[("mode", "linux-host"), ("account_source", "none")])
                .unwrap()
                .account_source,
            AccountSource::None
        );
    }

    #[test]
    fn macos_host_has_no_account_source_and_refuses_userdb() {
        assert_eq!(
            parse(&[("mode", "macos-host")]).unwrap().account_source,
            AccountSource::None
        );
        assert_eq!(
            parse(&[("mode", "macos-host"), ("account_source", "none")])
                .unwrap()
                .account_source,
            AccountSource::None
        );
        let e = parse(&[("mode", "macos-host"), ("account_source", "userdb")]).unwrap_err();
        assert!(
            matches!(&e, ConfigError::InvalidDeployment(m) if m.contains("deployment.account_source")),
            "{e:?}"
        );
    }

    #[test]
    fn container_has_no_account_source_and_refuses_any_declared_one() {
        assert_eq!(
            parse(&[("mode", "container")]).unwrap().account_source,
            AccountSource::None
        );
        for source in ["userdb", "none", "nss"] {
            let e = parse(&[("mode", "container"), ("account_source", source)]).unwrap_err();
            assert!(
                matches!(&e, ConfigError::InvalidDeployment(m)
                    if m.contains("deployment.account_source") && m.contains("container mode ignores it")),
                "{source}: {e:?}"
            );
        }
        let not_a_string = Value::Map(vec![
            ("mode".into(), Value::Str("container".into())),
            ("account_source".into(), Value::Bool(true)),
        ]);
        assert!(matches!(
            deployment_from_section(Some(&not_a_string)),
            Err(ConfigError::InvalidDeployment(m)) if m.contains("container mode ignores it")
        ));
    }

    fn with_canary(mode: &str, canary: Value) -> Result<Deployment, ConfigError> {
        deployment_from_section(Some(&Value::Map(vec![
            ("mode".into(), Value::Str(mode.into())),
            ("directory_canary".into(), canary),
        ])))
    }

    #[test]
    fn a_host_takes_a_directory_canary_and_has_none_unless_one_is_named() {
        for mode in ["linux-host", "macos-host"] {
            assert_eq!(
                with_canary(mode, Value::Str("svc-canary@corp.example".into()))
                    .unwrap()
                    .directory_canary
                    .as_deref(),
                Some("svc-canary@corp.example"),
                "{mode}"
            );
            assert_eq!(
                parse(&[("mode", mode)]).unwrap().directory_canary,
                None,
                "{mode}"
            );
        }
        assert_eq!(
            parse(&[("mode", "container")]).unwrap().directory_canary,
            None
        );
    }

    #[test]
    fn a_canary_in_container_mode_or_one_that_is_no_account_name_is_refused_at_load() {
        let e = with_canary("container", Value::Str("svc-canary".into())).unwrap_err();
        assert!(
            matches!(&e, ConfigError::InvalidDeployment(m)
                if m.contains("deployment.directory_canary") && m.contains("container mode ignores it")),
            "{e:?}"
        );
        for bad in [
            Value::Str(String::new()),
            Value::Str("svc:canary".into()),
            Value::Str("svc,canary".into()),
            Value::Str("svc\u{1b}canary".into()),
            Value::Str("svc\0canary".into()),
            Value::Int(1000),
            Value::Bool(true),
            Value::Null,
        ] {
            for mode in ["linux-host", "macos-host"] {
                let e = with_canary(mode, bad.clone()).unwrap_err();
                assert!(
                    matches!(&e, ConfigError::InvalidDeployment(m) if m.contains("deployment.directory_canary")),
                    "{mode} {bad:?}: {e:?}"
                );
            }
        }
    }

    #[test]
    fn any_other_account_source_refuses() {
        for bad in ["Userdb", "nss", ""] {
            let e = parse(&[("mode", "linux-host"), ("account_source", bad)]).unwrap_err();
            assert!(
                matches!(&e, ConfigError::InvalidDeployment(m) if m.contains("deployment.account_source")),
                "{bad}: {e:?}"
            );
        }
        let not_a_string = Value::Map(vec![
            ("mode".into(), Value::Str("linux-host".into())),
            ("account_source".into(), Value::Bool(true)),
        ]);
        assert!(matches!(
            deployment_from_section(Some(&not_a_string)),
            Err(ConfigError::InvalidDeployment(_))
        ));
    }
}
