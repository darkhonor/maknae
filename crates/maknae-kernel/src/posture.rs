//! Boot custody posture of the internal issuer key (spec §5.2) — PURE decision logic, no
//! I/O. `maknaed` emits an AU-3 record at every boot stating whether the issuer key it is about
//! to read is HRoT-sealed, code-bound, or unverifiable.
//! This module owns ONLY the closed `(source, marker) -> posture` map; reading the
//! marker file (`<config_dir>/private/posture.yaml`) and building/emitting the
//! AU-3 record are `run.rs`'s job (T3, I/O).
//!
//! T1 (`coverage-tiers.toml`): a wrong cell in this map would silently claim a
//! STRONGER posture than what actually protects the issuer key — exactly the "emit false
//! assurance" T1 line-drawing rule.

pub use maknae_config::{PostureMarker, MECHANISM_KEYCHAIN, MECHANISM_TPM2};
use maknae_vault::{DaemonSecretSource, IssuerKeySource};
use std::path::{Path, PathBuf};

/// Where the issuer key comes from (named `CredentialSource`, NOT `Source` — `run.rs` already
/// imports `maknae_audit_append::Source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    CredentialsDirectory,
    Keychain,
}

impl From<&IssuerKeySource> for CredentialSource {
    fn from(source: &IssuerKeySource) -> Self {
        match source {
            IssuerKeySource::CredentialsDirectory(_) => CredentialSource::CredentialsDirectory,
            IssuerKeySource::Keychain(_) => CredentialSource::Keychain,
        }
    }
}

impl From<&DaemonSecretSource> for CredentialSource {
    fn from(source: &DaemonSecretSource) -> Self {
        match source {
            DaemonSecretSource::CredentialsDirectory(_) => CredentialSource::CredentialsDirectory,
            DaemonSecretSource::Keychain(_) => CredentialSource::Keychain,
        }
    }
}

impl CredentialSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialSource::CredentialsDirectory => "systemd credential",
            CredentialSource::Keychain => "keychain item",
        }
    }
}

/// The daemon's honestly-stated boot custody posture (spec §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Posture {
    HrotSealed,
    CodeBound,
    Unverified,
}

impl Posture {
    /// The exact snake_case token spec §5.2 names for `AuditRecord.outcome.posture`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Posture::HrotSealed => "hrot_sealed",
            Posture::CodeBound => "code_bound",
            Posture::Unverified => "unverified",
        }
    }
}

/// The boot posture record's reason: the posture is the outcome; the reason names where the
/// issuer key is held and the plane identity's key algorithm (#573).
pub fn boot_reason(plane_key: &str, source: CredentialSource) -> String {
    format!(
        "internal issuer key custody recorded: {}; plane key: {plane_key}",
        source.as_str()
    )
}

/// [`boot_reason`] when Vault is the internal CA: what is held is `maknaed`'s Vault SecretID.
pub fn secret_id_reason(plane_key: &str, source: CredentialSource) -> String {
    format!(
        "Vault SecretID custody recorded: {}; plane key: {plane_key}",
        source.as_str()
    )
}

/// The file a posture marker must name for `source`: the sealed SecretID `maknae enroll` writes,
/// or the keychain pointer.
pub fn expected_secret_id_target(source: &DaemonSecretSource, config_dir: &Path) -> PathBuf {
    match source {
        DaemonSecretSource::CredentialsDirectory(_) => {
            maknae_vault::daemon_sealed_credential(config_dir)
        }
        DaemonSecretSource::Keychain(pointer) => pointer.clone(),
    }
}

/// The file a posture marker must name for `source`: the sealed issuer key first start writes,
/// or the keychain pointer.
pub fn expected_target(source: &IssuerKeySource, config_dir: &Path) -> PathBuf {
    match source {
        IssuerKeySource::CredentialsDirectory(_) => {
            maknae_vault::issuer_sealed_credential(config_dir)
        }
        IssuerKeySource::Keychain(pointer) => pointer.clone(),
    }
}

/// The pure `(source, marker) -> posture` decision (spec §5.2) — a CLOSED map over
/// every combination:
///
/// - A sealed source ([`CredentialSource::CredentialsDirectory`]) with a marker
///   whose `mechanism` matches the sealed kind AND whose `target` matches
///   `expected_target` → [`Posture::HrotSealed`].
/// - The keychain source with a matching marker → [`Posture::CodeBound`] (#76:
///   bound to the signed binary, not to hardware).
/// - Either source with a MISSING marker, one whose `mechanism` does not match, OR one whose
///   `target` does not match `expected_target` → [`Posture::Unverified`] (a missing
///   attestation, a contradicting mechanism, or a stale/foreign target — e.g. a marker copied
///   from another host or left over from a prior config, per spec §5.2).
///
/// **Honest limit, stated (spec §5.2):** the daemon cannot cryptographically
/// prove at runtime that systemd's decryption was TPM-bound — the marker
/// attests provisioning-time posture; a root-privileged actor who swaps the
/// unit to plain `LoadCredential=` *and* forges the marker (mechanism AND
/// target both) defeats the record (§4.6 makes the marker unmodifiable by
/// `_maknae`, not by root). The `target` check strengthens the *accidental*
/// / cross-host / config-drift case; it does not close the same-host,
/// root-forges-both gap; a root-level adversary remains outside this
/// control's threat model.
pub fn determine(
    source: CredentialSource,
    marker: Option<&PostureMarker>,
    expected_target: &str,
) -> Posture {
    match source {
        CredentialSource::CredentialsDirectory => {
            sealed_posture(marker, MECHANISM_TPM2, expected_target, Posture::HrotSealed)
        }
        CredentialSource::Keychain => sealed_posture(
            marker,
            MECHANISM_KEYCHAIN,
            expected_target,
            Posture::CodeBound,
        ),
    }
}

fn sealed_posture(
    marker: Option<&PostureMarker>,
    expected_mechanism: &str,
    expected_target: &str,
    sealed: Posture,
) -> Posture {
    match marker {
        Some(m) if m.mechanism == expected_mechanism && m.target == expected_target => sealed,
        _ => Posture::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_TARGET: &str = "/etc/maknae/private/maknae-internal-issuer-key.cred";

    fn marker(mechanism: &str) -> PostureMarker {
        PostureMarker {
            mechanism: mechanism.to_string(),
            target: EXPECTED_TARGET.to_string(),
            timestamp: "2026-08-12T00:00:00.000Z".to_string(),
        }
    }

    // ---- the full 2 x 3 matrix (spec §10.5): every (source, marker) combination
    // maps to exactly one Posture ----

    #[test]
    fn credentials_directory_with_matching_marker_is_hrot_sealed() {
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                Some(&marker(MECHANISM_TPM2)),
                EXPECTED_TARGET
            ),
            Posture::HrotSealed
        );
    }

    #[test]
    fn credentials_directory_with_missing_marker_is_unverified() {
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                None,
                EXPECTED_TARGET
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn credentials_directory_with_mismatched_marker_is_unverified() {
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                Some(&marker(MECHANISM_KEYCHAIN)),
                EXPECTED_TARGET
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn credentials_directory_with_matching_mechanism_but_wrong_target_is_unverified() {
        // The regression pin for the finding: a marker whose MECHANISM matches
        // (tpm2) but whose TARGET points at a different (stale/foreign) sealed
        // credential must NOT be laundered into HrotSealed.
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                Some(&marker(MECHANISM_TPM2)),
                "/etc/maknae/private/some-other-secret-id.cred"
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn keychain_with_matching_marker_is_code_bound() {
        assert_eq!(
            determine(
                CredentialSource::Keychain,
                Some(&marker(MECHANISM_KEYCHAIN)),
                EXPECTED_TARGET
            ),
            Posture::CodeBound
        );
    }

    #[test]
    fn keychain_with_missing_marker_is_unverified() {
        assert_eq!(
            determine(CredentialSource::Keychain, None, EXPECTED_TARGET),
            Posture::Unverified
        );
    }

    #[test]
    fn keychain_with_a_tpm2_marker_is_unverified() {
        assert_eq!(
            determine(
                CredentialSource::Keychain,
                Some(&marker(MECHANISM_TPM2)),
                EXPECTED_TARGET
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn keychain_with_matching_mechanism_but_wrong_target_is_unverified() {
        assert_eq!(
            determine(
                CredentialSource::Keychain,
                Some(&marker(MECHANISM_KEYCHAIN)),
                "/etc/maknae/private/some-other-secret-id.keychain"
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn the_code_bound_token() {
        assert_eq!(Posture::CodeBound.as_str(), "code_bound");
    }

    fn rendered(mechanism: &str, target: &str) -> Option<PostureMarker> {
        let text = PostureMarker {
            mechanism: mechanism.to_string(),
            target: target.to_string(),
            timestamp: "1786563711".to_string(),
        }
        .render();
        PostureMarker::from_value(&maknae_config::load_str(&text).unwrap())
    }

    #[test]
    fn a_rendered_tpm2_marker_determines_hrot_sealed() {
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                rendered(MECHANISM_TPM2, EXPECTED_TARGET).as_ref(),
                EXPECTED_TARGET
            ),
            Posture::HrotSealed
        );
    }

    #[test]
    fn a_rendered_keychain_marker_determines_code_bound() {
        assert_eq!(
            determine(
                CredentialSource::Keychain,
                rendered(MECHANISM_KEYCHAIN, EXPECTED_TARGET).as_ref(),
                EXPECTED_TARGET
            ),
            Posture::CodeBound
        );
    }

    #[test]
    fn a_rendered_marker_for_another_target_is_unverified() {
        assert_eq!(
            determine(
                CredentialSource::CredentialsDirectory,
                rendered(MECHANISM_TPM2, EXPECTED_TARGET).as_ref(),
                "/etc/maknae/private/some-other-host-secret-id.cred"
            ),
            Posture::Unverified
        );
    }

    #[test]
    fn posture_as_str_matches_spec_tokens() {
        assert_eq!(Posture::HrotSealed.as_str(), "hrot_sealed");
        assert_eq!(Posture::Unverified.as_str(), "unverified");
    }

    #[test]
    fn as_str_values_are_distinct() {
        // A mutant collapsing two match arms to the same literal must fail this.
        let all = [Posture::HrotSealed, Posture::CodeBound, Posture::Unverified];
        let strs: Vec<&str> = all.iter().map(Posture::as_str).collect();
        let mut sorted = strs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), strs.len(), "as_str values must be distinct");
    }

    #[test]
    fn the_boot_reason_names_where_the_issuer_key_is_held_and_the_plane_key() {
        assert_eq!(
            boot_reason("ml-dsa-87", CredentialSource::CredentialsDirectory),
            "internal issuer key custody recorded: systemd credential; plane key: ml-dsa-87"
        );
        assert_eq!(
            boot_reason("ml-dsa-87", CredentialSource::Keychain),
            "internal issuer key custody recorded: keychain item; plane key: ml-dsa-87"
        );
    }

    #[test]
    fn the_target_is_the_sealed_issuer_key_or_the_keychain_pointer() {
        let etc = Path::new("/etc/maknae");
        let sealed =
            maknae_vault::resolve_issuer_key_source(Some(Path::new("/run/c")), etc).unwrap();
        assert_eq!(
            CredentialSource::from(&sealed),
            CredentialSource::CredentialsDirectory
        );
        assert_eq!(expected_target(&sealed, etc), Path::new(EXPECTED_TARGET));
        let keychain =
            maknae_vault::IssuerKeySource::Keychain(maknae_vault::issuer_keychain_pointer(etc));
        assert_eq!(
            CredentialSource::from(&keychain),
            CredentialSource::Keychain
        );
        assert_eq!(
            expected_target(&keychain, etc),
            Path::new("/etc/maknae/private/maknaed-issuer-key.keychain")
        );
        let target = expected_target(&sealed, etc);
        assert_eq!(
            determine(
                CredentialSource::from(&sealed),
                Some(&marker(MECHANISM_TPM2)),
                &target.to_string_lossy()
            ),
            Posture::HrotSealed
        );
    }

    #[test]
    fn with_vault_the_custody_is_maknaeds_secret_id_its_credential_or_its_pointer() {
        let etc = Path::new("/etc/maknae");
        assert_eq!(
            secret_id_reason("ml-dsa-87", CredentialSource::CredentialsDirectory),
            "Vault SecretID custody recorded: systemd credential; plane key: ml-dsa-87"
        );
        assert_eq!(
            secret_id_reason("ml-dsa-87", CredentialSource::Keychain),
            "Vault SecretID custody recorded: keychain item; plane key: ml-dsa-87"
        );
        let sealed =
            maknae_vault::resolve_daemon_secret_source(Some(Path::new("/run/c")), etc).unwrap();
        assert_eq!(
            CredentialSource::from(&sealed),
            CredentialSource::CredentialsDirectory
        );
        assert_eq!(
            expected_secret_id_target(&sealed, etc),
            Path::new("/etc/maknae/private/maknaed-secret-id.cred")
        );
        let keychain =
            maknae_vault::DaemonSecretSource::Keychain(maknae_vault::daemon_keychain_pointer(etc));
        assert_eq!(
            CredentialSource::from(&keychain),
            CredentialSource::Keychain
        );
        assert_eq!(
            expected_secret_id_target(&keychain, etc),
            Path::new("/etc/maknae/private/maknaed-secret-id.keychain")
        );
        let marker = PostureMarker {
            mechanism: MECHANISM_TPM2.into(),
            target: "/etc/maknae/private/maknaed-secret-id.cred".into(),
            timestamp: "2026-08-12T00:00:00.000Z".into(),
        };
        let target = expected_secret_id_target(&sealed, etc);
        assert_eq!(
            determine(
                CredentialSource::from(&sealed),
                Some(&marker),
                &target.to_string_lossy()
            ),
            Posture::HrotSealed
        );
        assert_eq!(
            determine(
                CredentialSource::from(&sealed),
                Some(&marker),
                &expected_target(
                    &maknae_vault::resolve_issuer_key_source(Some(Path::new("/run/c")), etc)
                        .unwrap(),
                    etc
                )
                .to_string_lossy()
            ),
            Posture::Unverified,
            "a marker naming the SecretID does not vouch for the issuer key"
        );
    }
}
