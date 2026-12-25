//! The runner's trust: the host's own `maknaed` configuration, never a path a caller owns.
use maknae_config::{ConfigError, Document};
use std::path::{Path, PathBuf};

pub const ETC: &str = "/etc/maknae";

#[derive(Debug, PartialEq, Eq)]
pub struct HostTrust {
    pub trust_domain: String,
    pub ca_dir: PathBuf,
}

/// The trust domain is `maknaed`'s deployment id, read through the root-owned loader under the
/// daemon's own section registry; the document also names the Vault the runner logs in to.
pub fn host_config(etc: &Path) -> Result<(HostTrust, Document), String> {
    trusted(
        etc,
        maknae_config::load_config_root_owned(etc, &maknae_kernel::boot_specs()),
    )
}

fn trusted(
    etc: &Path,
    document: Result<Document, ConfigError>,
) -> Result<(HostTrust, Document), String> {
    let document = document.map_err(|e| unreadable(etc, e.to_string()))?;
    let trust = trust_in(etc, &document)?;
    Ok((trust, document))
}

fn unreadable(etc: &Path, e: String) -> String {
    format!("the host configuration in {}: {e}", etc.display())
}

fn trust_in(etc: &Path, document: &Document) -> Result<HostTrust, String> {
    let vault = maknae_vault::vault_config_from_document(document)
        .map_err(|e| unreadable(etc, e.to_string()))?;
    Ok(HostTrust {
        trust_domain: vault.deployment_id,
        ca_dir: etc.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn trust_of(etc: &Path, document: Result<Document, ConfigError>) -> Result<HostTrust, String> {
        trusted(etc, document).map(|(trust, _)| trust)
    }

    const HOST: &str =
        "core:\n  deployment_id: sentinel-845-runner\nvault:\n  addr: https://v.example:8200\n";

    fn as_owner(dir: &Path) -> Result<Document, ConfigError> {
        maknae_config::load_config_root_owned_with_requirement(
            dir,
            &maknae_kernel::boot_specs(),
            maknae_io::TargetRequired {
                owner: Some(maknae_io::effective_uid()),
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            },
        )
    }

    fn fixture(mode: u32) -> tempfile::TempDir {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o750))
            .tempdir_in("/tmp")
            .unwrap();
        let file = dir.path().join("maknae.yaml");
        std::fs::write(&file, HOST).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    #[test]
    fn host_trust_reads_maknaed_config_with_the_root_owned_loader() {
        let dir = fixture(0o640);
        let etc = dir.path().canonicalize().unwrap();
        assert_eq!(
            trust_of(&etc, as_owner(&etc)).unwrap(),
            HostTrust {
                trust_domain: "sentinel-845-runner".into(),
                ca_dir: etc.clone(),
            }
        );

        std::fs::set_permissions(
            etc.join("maknae.yaml"),
            std::fs::Permissions::from_mode(0o660),
        )
        .unwrap();
        let writable = trust_of(&etc, as_owner(&etc)).unwrap_err();
        assert!(writable.contains("maknae.yaml"), "{writable}");

        if maknae_io::effective_uid() != 0 {
            std::fs::set_permissions(
                etc.join("maknae.yaml"),
                std::fs::Permissions::from_mode(0o640),
            )
            .unwrap();
            let unowned = host_config(&etc).map(|(trust, _)| trust).unwrap_err();
            assert!(unowned.contains(&etc.display().to_string()), "{unowned}");
        }
    }

    #[test]
    fn a_host_configuration_with_no_vault_section_is_refused() {
        let dir = fixture(0o640);
        let etc = dir.path().canonicalize().unwrap();
        std::fs::write(
            etc.join("maknae.yaml"),
            "core:\n  deployment_id: sentinel-845-runner\n",
        )
        .unwrap();
        let refused = trust_of(&etc, as_owner(&etc)).unwrap_err();
        assert!(refused.contains("vault"), "{refused}");
    }
}
