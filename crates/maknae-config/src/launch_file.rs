//! `launch.yaml`: the site settings of the per-uid launch helper (#806).

use crate::{ConfigError, Value};
use std::path::Path;

pub const LAUNCH_FILE: &str = "launch.yaml";

const TOP_KEYS: [&str; 2] = ["schema_version", "swap"];
const SWAP_KEYS: [&str; 1] = ["allow_unencrypted"];

/// `allow_unencrypted_swap` admits a host whose swap is not encrypted; the default refuses it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaunchFile {
    pub allow_unencrypted_swap: bool,
}

fn err(reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidLaunchFile(reason.into())
}

fn find<'a>(m: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn from_document(v: &Value) -> Result<LaunchFile, ConfigError> {
    let Value::Map(top) = v else {
        return Err(err("expected a mapping at the top level"));
    };
    crate::reject_unknown_keys(LAUNCH_FILE, top, &TOP_KEYS)?;
    match find(top, "schema_version") {
        None => return Err(err("'schema_version' is required")),
        Some(Value::Int(1)) => {}
        Some(Value::Int(n)) => return Err(err(format!("'schema_version' {n} is not 1"))),
        Some(_) => return Err(err("'schema_version' must be an integer")),
    }
    let Some(swap) = find(top, "swap") else {
        return Ok(LaunchFile::default());
    };
    let Value::Map(swap) = swap else {
        return Err(err("'swap' must be a mapping"));
    };
    crate::reject_unknown_keys(&format!("{LAUNCH_FILE}/swap"), swap, &SWAP_KEYS)?;
    match find(swap, "allow_unencrypted") {
        None => Ok(LaunchFile::default()),
        Some(Value::Bool(b)) => Ok(LaunchFile {
            allow_unencrypted_swap: *b,
        }),
        Some(_) => Err(err("'swap.allow_unencrypted' must be a boolean")),
    }
}

pub fn parse_launch_file(text: &str) -> Result<LaunchFile, ConfigError> {
    from_document(&crate::load_str(text)?)
}

/// Read `launch.yaml` through `maknae-io`: root-owned and not group- or other-writable.
/// A missing file is the default.
pub fn load_launch_file(path: &Path) -> Result<LaunchFile, ConfigError> {
    from_loaded(crate::load_root_file(path))
}

fn from_loaded(loaded: Result<Value, ConfigError>) -> Result<LaunchFile, ConfigError> {
    match loaded {
        Ok(doc) => from_document(&doc),
        Err(ConfigError::NotFound { .. }) => Ok(LaunchFile::default()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const SHIPPED: &str = include_str!("../../../packaging/common/launch.yaml");

    fn reason(r: Result<LaunchFile, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidLaunchFile(m)) => m,
            other => panic!("expected InvalidLaunchFile, got {other:?}"),
        }
    }

    fn fixture(tag: &str, mode: u32) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("maknae_launch_{tag}_{}", std::process::id()));
        std::fs::write(&p, "schema_version: 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn is_root(p: &Path) -> bool {
        std::fs::metadata(p).unwrap().uid() == 0
    }

    #[test]
    fn the_default_refuses_unencrypted_swap() {
        assert!(!LaunchFile::default().allow_unencrypted_swap);
        let f = parse_launch_file("schema_version: 1\n").unwrap();
        assert!(!f.allow_unencrypted_swap);
        let f = parse_launch_file("schema_version: 1\nswap: {}\n").unwrap();
        assert!(!f.allow_unencrypted_swap);
    }

    #[test]
    fn the_override_is_read() {
        let on =
            parse_launch_file("schema_version: 1\nswap:\n  allow_unencrypted: true\n").unwrap();
        assert!(on.allow_unencrypted_swap);
        let off =
            parse_launch_file("schema_version: 1\nswap:\n  allow_unencrypted: false\n").unwrap();
        assert!(!off.allow_unencrypted_swap);
    }

    #[test]
    fn an_unknown_key_is_refused() {
        for (text, section, key) in [
            (
                "schema_version: 1\nswap: { allow: true }\n",
                "launch.yaml/swap",
                "allow",
            ),
            ("schema_version: 1\nzzz: 1\n", "launch.yaml", "zzz"),
        ] {
            assert_eq!(
                parse_launch_file(text).unwrap_err(),
                ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                }
            );
        }
    }

    #[test]
    fn another_schema_version_is_refused() {
        assert_eq!(
            reason(parse_launch_file("schema_version: 2\n")),
            "'schema_version' 2 is not 1"
        );
        assert_eq!(
            reason(parse_launch_file("schema_version: \"1\"\n")),
            "'schema_version' must be an integer"
        );
        assert_eq!(
            reason(parse_launch_file("swap: {}\n")),
            "'schema_version' is required"
        );
    }

    #[test]
    fn a_malformed_document_is_refused() {
        assert_eq!(
            reason(parse_launch_file("[]\n")),
            "expected a mapping at the top level"
        );
        assert_eq!(
            reason(parse_launch_file("schema_version: 1\nswap: 3\n")),
            "'swap' must be a mapping"
        );
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nswap: { allow_unencrypted: \"yes\" }\n"
            )),
            "'swap.allow_unencrypted' must be a boolean"
        );
    }

    #[test]
    fn a_missing_file_is_the_default() {
        let p = std::env::temp_dir().join(format!("maknae_launch_absent_{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert_eq!(load_launch_file(&p).unwrap(), LaunchFile::default());
    }

    #[test]
    fn a_loaded_document_is_decided_and_only_absence_is_the_default() {
        let doc = crate::load_str("schema_version: 1\nswap: { allow_unencrypted: true }\n");
        assert!(from_loaded(doc).unwrap().allow_unencrypted_swap);
        let doc = crate::load_str("schema_version: 2\n");
        assert_eq!(reason(from_loaded(doc)), "'schema_version' 2 is not 1");
        let absent = Err(ConfigError::NotFound {
            path: "launch.yaml".into(),
        });
        assert_eq!(from_loaded(absent).unwrap(), LaunchFile::default());
        let refused = Err(ConfigError::Io("sentinel-launch-io".into()));
        assert_eq!(
            from_loaded(refused).unwrap_err(),
            ConfigError::Io("sentinel-launch-io".into())
        );
    }

    #[test]
    fn the_shipped_file_parses_to_the_default() {
        assert_eq!(parse_launch_file(SHIPPED).unwrap(), LaunchFile::default());
    }

    #[test]
    fn a_root_owned_file_is_read_and_a_group_writable_one_is_refused_for_its_mode() {
        let p = fixture("mode", 0o640);
        if !is_root(&p) {
            let _ = std::fs::remove_file(&p);
            return;
        }
        std::fs::write(&p, "schema_version: 1\nswap: { allow_unencrypted: true }\n").unwrap();
        assert!(load_launch_file(&p).unwrap().allow_unencrypted_swap);
        for mode in [0o660, 0o606, 0o666] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let refused = load_launch_file(&p);
            assert!(
                matches!(&refused, Err(ConfigError::InsecurePermissions { .. })),
                "{mode:o}: {refused:?}"
            );
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_file_not_owned_by_root_is_refused_for_its_owner() {
        let p = fixture("owner", 0o640);
        crate::tests::test_owner::hand_to_nobody_when_root(&[&p]);
        let refused = load_launch_file(&p);
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(&refused, Err(ConfigError::Io(m)) if m.contains("require 0")),
            "{refused:?}"
        );
    }
}
