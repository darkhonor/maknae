//! `/etc/maknae-external/external.yaml`: the admin's setting for every connection to a service
//! outside Maknae, read by each service that opens one, once, at its own start.

use maknae_config::{ConfigError, Value};
use maknae_crypto::{External, ExternalProfile};
use std::path::Path;

pub const HOST_EXTERNAL_PATH: &str = "/etc/maknae-external/external.yaml";

const SECTION: &str = "external";
const PROFILE: &str = "profile";
const REFUSE: &str = "refuse_256_bit_curves";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalError {
    Read(ConfigError),
    UnknownKey(String),
    UnknownProfile(String),
    NotABoolean,
    Shape(&'static str),
}

impl std::fmt::Display for ExternalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(e) => write!(f, "cannot read it: {e}"),
            Self::UnknownKey(key) => write!(f, "unknown key `{key}`"),
            Self::UnknownProfile(name) => write!(
                f,
                "unknown profile `{name}` in {SECTION}.{PROFILE}: it is {} or {}",
                ExternalProfile::Preferred.as_str(),
                ExternalProfile::Fips1403.as_str()
            ),
            Self::NotABoolean => write!(f, "{SECTION}.{REFUSE} must be true or false"),
            Self::Shape(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ExternalError {}

fn unknown_key(
    map: &[(String, Value)],
    allowed: &[&str],
    prefix: &str,
) -> Result<(), ExternalError> {
    match map.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        Some((k, _)) => Err(ExternalError::UnknownKey(format!("{prefix}{k}"))),
        None => Ok(()),
    }
}

pub fn external_from_document(v: &Value) -> Result<External, ExternalError> {
    let top = match v {
        Value::Null => return Ok(External::default()),
        Value::Map(map) => map,
        _ => return Err(ExternalError::Shape("the document must be a mapping")),
    };
    unknown_key(top, &[SECTION], "")?;
    let section = match top.iter().find(|(k, _)| k == SECTION).map(|(_, v)| v) {
        None | Some(Value::Null) => return Ok(External::default()),
        Some(Value::Map(map)) => map,
        Some(_) => return Err(ExternalError::Shape("external must be a mapping")),
    };
    unknown_key(section, &[PROFILE, REFUSE], "external.")?;
    let get = |key: &str| section.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let profile = match get(PROFILE) {
        None => ExternalProfile::default(),
        Some(Value::Str(name)) => ExternalProfile::parse(name)
            .ok_or_else(|| ExternalError::UnknownProfile(name.clone()))?,
        Some(_) => return Err(ExternalError::Shape("external.profile must be a string")),
    };
    let refuse_256_bit_curves = match get(REFUSE) {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(ExternalError::NotABoolean),
    };
    Ok(External {
        profile,
        refuse_256_bit_curves,
    })
}

fn from_loaded(loaded: Result<Value, ConfigError>) -> Result<External, ExternalError> {
    match loaded {
        Ok(doc) => external_from_document(&doc),
        Err(ConfigError::NotFound { .. }) => Ok(External::default()),
        Err(e) => Err(ExternalError::Read(e)),
    }
}

/// The setting in the root-owned file at `path`; the default when there is none.
pub fn load_external(path: &Path) -> Result<External, ExternalError> {
    from_loaded(maknae_config::load_root_file(path))
}

/// [`load_external`], then [`maknae_crypto::init_with`] under what it read.
pub fn init_crypto(path: &Path) -> Result<External, String> {
    let external = load_external(path).map_err(|e| format!("{}: {e}", path.display()))?;
    maknae_crypto::init_with(external).map_err(|e| crate::crypto_refusal_message(&e))?;
    Ok(external)
}

/// `admin.status`'s lines for `e`.
pub fn external_status(e: External) -> Vec<String> {
    vec![
        format!("{PROFILE}={}", e.profile.as_str()),
        format!("{REFUSE}={}", e.refuse_256_bit_curves),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::ExternalProfile;

    const SHIPPED: &str = include_str!("../../../packaging/common/external.yaml");

    fn parsed(text: &str) -> Result<External, ExternalError> {
        external_from_document(&maknae_config::load_str(text).unwrap())
    }

    #[test]
    fn the_documented_section_parses() {
        assert_eq!(
            parsed("external:\n  profile: fips1403\n  refuse_256_bit_curves: true\n"),
            Ok(External {
                profile: ExternalProfile::Fips1403,
                refuse_256_bit_curves: true,
            })
        );
        assert_eq!(
            parsed("external:\n  profile: preferred\n  refuse_256_bit_curves: false\n"),
            Ok(External::default())
        );
    }

    #[test]
    fn absent_keys_take_their_defaults() {
        for text in ["", "external:\n", "external: {}\n"] {
            assert_eq!(parsed(text), Ok(External::default()), "{text:?}");
        }
        assert_eq!(
            parsed("external:\n  refuse_256_bit_curves: true\n"),
            Ok(External {
                profile: ExternalProfile::Preferred,
                refuse_256_bit_curves: true,
            })
        );
        assert_eq!(
            parsed("external:\n  profile: fips1403\n"),
            Ok(External {
                profile: ExternalProfile::Fips1403,
                refuse_256_bit_curves: false,
            })
        );
    }

    #[test]
    fn an_unknown_profile_is_refused_by_name() {
        let e = parsed("external:\n  profile: cnsa2\n").unwrap_err();
        assert_eq!(e, ExternalError::UnknownProfile("cnsa2".into()));
        assert_eq!(
            e.to_string(),
            "unknown profile `cnsa2` in external.profile: it is preferred or fips1403"
        );
        assert_eq!(
            parsed("external:\n  profile: 3\n"),
            Err(ExternalError::Shape("external.profile must be a string"))
        );
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let e = parsed("external:\n  internal: cnsa2\n").unwrap_err();
        assert_eq!(e, ExternalError::UnknownKey("external.internal".into()));
        assert_eq!(e.to_string(), "unknown key `external.internal`");
        assert_eq!(
            parsed("external: {}\nvault: {}\n"),
            Err(ExternalError::UnknownKey("vault".into()))
        );
        assert_eq!(
            parsed("- external\n"),
            Err(ExternalError::Shape("the document must be a mapping"))
        );
        assert_eq!(
            parsed("external: preferred\n"),
            Err(ExternalError::Shape("external must be a mapping"))
        );
    }

    #[test]
    fn a_refusal_flag_that_is_not_a_boolean_is_refused() {
        for value in ["\"yes\"", "1", "yes", "\"true\""] {
            let text = format!("external:\n  refuse_256_bit_curves: {value}\n");
            assert_eq!(parsed(&text), Err(ExternalError::NotABoolean), "{value}");
        }
        assert_eq!(
            ExternalError::NotABoolean.to_string(),
            "external.refuse_256_bit_curves must be true or false"
        );
    }

    #[test]
    fn only_absence_is_the_default() {
        let absent = Err(maknae_config::ConfigError::NotFound {
            path: "external.yaml".into(),
        });
        assert_eq!(from_loaded(absent), Ok(External::default()));
        let refused = maknae_config::ConfigError::Io("sentinel-external-io".into());
        assert_eq!(
            from_loaded(Err(refused.clone())),
            Err(ExternalError::Read(refused.clone()))
        );
        assert_eq!(
            ExternalError::Read(refused.clone()).to_string(),
            format!("cannot read it: {refused}")
        );
        let doc = maknae_config::load_str("external:\n  profile: fips1403\n");
        assert_eq!(from_loaded(doc).unwrap().profile, ExternalProfile::Fips1403);

        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("external.yaml");
        assert_eq!(load_external(&gone), Ok(External::default()));
        std::fs::write(&gone, "external:\n  profile: fips1403\n").unwrap();
        let own = load_external(&gone);
        if nix::unistd::geteuid().is_root() {
            assert_eq!(own.unwrap().profile, ExternalProfile::Fips1403);
        } else {
            assert!(matches!(own, Err(ExternalError::Read(_))), "{own:?}");
        }
    }

    #[test]
    fn init_crypto_installs_the_default_when_there_is_no_file_and_names_one_it_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.yaml");
        assert_eq!(init_crypto(&path), Ok(External::default()));
        std::fs::write(&path, "external:\n  profile: cnsa2\n").unwrap();
        let e = init_crypto(&path).unwrap_err();
        assert!(e.starts_with(&format!("{}: ", path.display())), "{e}");
        if nix::unistd::geteuid().is_root() {
            assert!(
                e.ends_with(
                    "unknown profile `cnsa2` in external.profile: it is preferred or fips1403"
                ),
                "{e}"
            );
        } else {
            assert!(e.contains(": cannot read it: "), "{e}");
        }
    }

    #[test]
    fn the_status_lines_name_both_values() {
        assert_eq!(
            external_status(External::default()),
            ["profile=preferred", "refuse_256_bit_curves=false"]
        );
        assert_eq!(
            external_status(External {
                profile: ExternalProfile::Fips1403,
                refuse_256_bit_curves: true,
            }),
            ["profile=fips1403", "refuse_256_bit_curves=true"]
        );
    }

    #[test]
    fn the_shipped_file_is_the_default() {
        assert_eq!(parsed(SHIPPED), Ok(External::default()));
        assert!(SHIPPED.contains("  profile: preferred"), "{SHIPPED}");
        assert!(
            SHIPPED.contains("  refuse_256_bit_curves: false"),
            "{SHIPPED}"
        );
    }
}
