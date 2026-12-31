//! `/etc/maknae-external/external.yaml`: the copy of the `tls` settings that every account can
//! read. Each program reads it once, at its own start.

use crate::tls_config::{
    CaChoice, Table, TlsConfig, EXTERNAL_PROFILES, INTERNAL_PROFILES, TLS_KEYS,
};
use maknae_config::{ConfigError, Value, TLS_SECTION};
use maknae_crypto::{External, ExternalProfile, Internal, InternalProfile};
use std::path::Path;

pub const HOST_EXTERNAL_PATH: &str = "/etc/maknae-external/external.yaml";

pub const REWRITE_THE_COPY: &str =
    "run `sudo maknae first-start`, which writes it again from the tls section of maknae.yaml";

const INTERNAL_KEYS: [&str; 3] = ["ca", "profile", "refuse_256_bit_curves"];
const EXTERNAL_KEYS: [&str; 2] = ["profile", "refuse_256_bit_curves"];

/// What the file holds: each side's setting, as [`maknae_crypto`] takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    pub external: External,
    pub internal: Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalError {
    Absent,
    Read(ConfigError),
    Refused(String),
}

impl std::fmt::Display for ExternalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("it does not exist"),
            Self::Read(e) => write!(f, "cannot read it: {e}"),
            Self::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ExternalError {}

pub fn settings_of(tls: &TlsConfig) -> Settings {
    Settings {
        external: External {
            profile: tls.external.profile,
            refuse_256_bit_curves: tls.external.refuse_256_bit_curves,
        },
        internal: Internal {
            profile: tls.internal.profile,
            refuse_256_bit_curves: tls.internal.refuse_256_bit_curves,
            own_ca: tls.internal.ca == CaChoice::Maknae,
        },
    }
}

/// The text of the file for `tls`.
pub fn render_settings(tls: &TlsConfig) -> String {
    format!(
        "# Written by `maknae first-start` from the `tls` section of maknae.yaml; \
         it replaces a hand edit.\n\
         tls:\n  \
         internal: {{ ca: {}, profile: {}, refuse_256_bit_curves: {} }}\n  \
         external: {{ profile: {}, refuse_256_bit_curves: {} }}\n",
        tls.internal.ca.as_str(),
        tls.internal.profile.as_str(),
        tls.internal.refuse_256_bit_curves,
        tls.external.profile.as_str(),
        tls.external.refuse_256_bit_curves,
    )
}

fn copied(section: &Value) -> Result<TlsConfig, String> {
    let mut tls = TlsConfig::default();
    let top = Table::open(TLS_SECTION.to_string(), section, &TLS_KEYS)?;
    if let Some(side) = top.table("internal", &INTERNAL_KEYS)? {
        let unset = &mut tls.internal;
        unset.ca = side.ca(unset.ca)?;
        unset.profile = side.profile(unset.profile, InternalProfile::parse, INTERNAL_PROFILES)?;
        unset.refuse_256_bit_curves = side.refuse_256_bit_curves(unset.refuse_256_bit_curves)?;
    }
    if let Some(side) = top.table("external", &EXTERNAL_KEYS)? {
        let unset = &mut tls.external;
        unset.profile = side.profile(unset.profile, ExternalProfile::parse, EXTERNAL_PROFILES)?;
        unset.refuse_256_bit_curves = side.refuse_256_bit_curves(unset.refuse_256_bit_curves)?;
    }
    for (name, keys) in [
        ("internal", &INTERNAL_KEYS[..]),
        ("external", &EXTERNAL_KEYS[..]),
    ] {
        let side = top.required(name, top.table(name, keys)?)?;
        for key in keys {
            side.required(key, side.get(key))?;
        }
    }
    Ok(tls)
}

pub fn settings_from_document(v: &Value) -> Result<Settings, ExternalError> {
    let refused = |why: String| Err(ExternalError::Refused(why));
    let top = match v {
        Value::Map(map) => map,
        _ => return refused("the document must be a mapping".to_string()),
    };
    if let Some((key, _)) = top.iter().find(|(k, _)| k != TLS_SECTION) {
        return refused(format!("{key}: unknown key"));
    }
    match top.first() {
        None => refused(format!("{TLS_SECTION}: missing")),
        Some((_, section)) => copied(section)
            .map(|tls| settings_of(&tls))
            .map_err(ExternalError::Refused),
    }
}

/// The settings in a file as a loader returned it; an absent file is refused.
pub fn settings_from_loaded(loaded: Result<Value, ConfigError>) -> Result<Settings, ExternalError> {
    match loaded {
        Ok(doc) => settings_from_document(&doc),
        Err(ConfigError::NotFound { .. }) => Err(ExternalError::Absent),
        Err(e) => Err(ExternalError::Read(e)),
    }
}

/// [`settings_from_loaded`] over the root-owned file at `path`.
pub fn load_settings(path: &Path) -> Result<Settings, ExternalError> {
    settings_from_loaded(maknae_config::load_root_file(path))
}

/// [`init_holding`] over the root-owned copy at `path`.
pub fn init_crypto_holding(path: &Path) -> Result<Result<Settings, String>, String> {
    init_holding(path, load_settings)
}

/// The provider, installed under the copy's external setting, or under the default when the copy
/// is refused; then the copy's settings or why it was refused. `Err` is the provider's refusal.
pub fn init_holding(
    path: &Path,
    load: impl FnOnce(&Path) -> Result<Settings, ExternalError>,
) -> Result<Result<Settings, String>, String> {
    let provider = |e: maknae_crypto::CryptoError| crate::crypto_refusal_message(&e);
    match load(path) {
        Ok(settings) => {
            maknae_crypto::init_with(settings.external).map_err(provider)?;
            Ok(Ok(settings))
        }
        Err(e) => {
            maknae_crypto::init().map_err(provider)?;
            Ok(Err(copy_refused(path, &e)))
        }
    }
}

fn copy_refused(path: &Path, e: &ExternalError) -> String {
    format!("{}: {e}; {REWRITE_THE_COPY}", path.display())
}

/// [`load_settings`], then [`maknae_crypto::init_with`] under its external setting.
pub fn init_crypto(path: &Path) -> Result<Settings, String> {
    let settings = load_settings(path).map_err(|e| copy_refused(path, &e))?;
    maknae_crypto::init_with(settings.external).map_err(|e| crate::crypto_refusal_message(&e))?;
    Ok(settings)
}

/// `admin.status`'s lines for one side.
pub fn side_status(ca: &str, profile: &str, refuse_256_bit_curves: bool) -> Vec<String> {
    vec![
        format!("ca={ca}"),
        format!("profile={profile}"),
        format!("refuse_256_bit_curves={refuse_256_bit_curves}"),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    const SHIPPED: &str = include_str!("../../../packaging/common/external.yaml");

    fn parsed(text: &str) -> Result<Settings, ExternalError> {
        settings_from_document(&maknae_config::load_str(text).unwrap())
    }

    fn refusal(text: &str) -> String {
        match parsed(text) {
            Ok(settings) => panic!("{text:?} was accepted: {settings:?}"),
            Err(e) => e.to_string(),
        }
    }

    fn fips_outside_vault_inside() -> TlsConfig {
        let mut tls = TlsConfig::default();
        tls.internal.ca = CaChoice::Vault;
        tls.internal.profile = InternalProfile::Fips1403;
        tls.internal.refuse_256_bit_curves = false;
        tls.external.profile = ExternalProfile::Fips1403;
        tls.external.refuse_256_bit_curves = true;
        tls
    }

    #[test]
    fn settings_of_takes_each_value_from_its_own_side() {
        assert_eq!(settings_of(&TlsConfig::default()), Settings::default());
        assert_eq!(
            Settings::default(),
            Settings {
                external: External::default(),
                internal: Internal::default(),
            }
        );
        let mut tls = fips_outside_vault_inside();
        tls.external.ca = CaChoice::Maknae;
        assert_eq!(
            settings_of(&tls),
            Settings {
                external: External {
                    profile: ExternalProfile::Fips1403,
                    refuse_256_bit_curves: true,
                },
                internal: Internal {
                    profile: InternalProfile::Fips1403,
                    refuse_256_bit_curves: false,
                    own_ca: false,
                },
            }
        );
        let mut tls = TlsConfig::default();
        tls.external.ca = CaChoice::Vault;
        assert!(settings_of(&tls).internal.own_ca);
    }

    #[test]
    fn what_first_start_renders_loads_back_as_the_same_settings() {
        let internal = [
            InternalProfile::Cnsa2,
            InternalProfile::Preferred,
            InternalProfile::Fips1403,
        ];
        let external = [ExternalProfile::Preferred, ExternalProfile::Fips1403];
        let cas = [CaChoice::Maknae, CaChoice::Vault, CaChoice::CertManager];
        let bools = [false, true];
        for (inside, ca, inside_refuses) in internal
            .into_iter()
            .flat_map(|p| cas.map(|ca| (p, ca)))
            .flat_map(|(p, ca)| bools.map(|b| (p, ca, b)))
        {
            for (outside, outside_refuses) in
                external.into_iter().flat_map(|p| bools.map(|b| (p, b)))
            {
                let mut tls = TlsConfig::default();
                tls.internal.profile = inside;
                tls.internal.ca = ca;
                tls.internal.refuse_256_bit_curves = inside_refuses;
                tls.external.profile = outside;
                tls.external.refuse_256_bit_curves = outside_refuses;
                let text = render_settings(&tls);
                assert_eq!(parsed(&text), Ok(settings_of(&tls)), "{text}");
            }
        }
    }

    #[test]
    fn the_rendered_file_says_who_writes_it_and_names_each_value() {
        let text = render_settings(&fips_outside_vault_inside());
        let (first, shape) = text.split_once('\n').unwrap();
        assert!(
            first.starts_with('#')
                && first.contains("maknae first-start")
                && first.contains("hand edit"),
            "{first}"
        );
        assert_eq!(
            shape,
            "tls:\n  \
             internal: { ca: vault, profile: fips1403, refuse_256_bit_curves: false }\n  \
             external: { profile: fips1403, refuse_256_bit_curves: true }\n"
        );
    }

    #[test]
    fn vault_or_cert_manager_in_the_copy_is_an_outside_ca() {
        for (ca, own) in [("maknae", true), ("vault", false), ("cert_manager", false)] {
            let text = SHIPPED.replacen("ca: maknae", &format!("ca: {ca}"), 1);
            assert_eq!(parsed(&text).map(|s| s.internal.own_ca), Ok(own), "{ca}");
        }
    }

    #[test]
    fn a_file_that_lacks_a_value_is_refused_by_its_name() {
        for (text, why) in [
            ("", "the document must be a mapping"),
            ("{}", "tls: missing"),
            ("tls: {}\n", "tls.internal: missing"),
        ] {
            assert_eq!(refusal(text), why, "{text:?}");
        }
        for (gone, why) in [
            ("ca: maknae, ", "tls.internal.ca: missing"),
            ("profile: cnsa2, ", "tls.internal.profile: missing"),
            (
                ", refuse_256_bit_curves: true",
                "tls.internal.refuse_256_bit_curves: missing",
            ),
            ("profile: preferred, ", "tls.external.profile: missing"),
            (
                ", refuse_256_bit_curves: false",
                "tls.external.refuse_256_bit_curves: missing",
            ),
        ] {
            assert_eq!(SHIPPED.matches(gone).count(), 1, "{gone}");
            assert_eq!(refusal(&SHIPPED.replace(gone, "")), why);
        }
    }

    #[test]
    fn a_file_cut_short_anywhere_never_loads_as_other_settings() {
        let tls = fips_outside_vault_inside();
        let text = render_settings(&tls);
        for end in 0..text.len() {
            let cut = maknae_config::load_str(&text[..end])
                .map_err(ExternalError::Read)
                .and_then(|doc| settings_from_document(&doc));
            assert!(
                cut.is_err() || cut == Ok(settings_of(&tls)),
                "{:?}: {cut:?}",
                &text[..end]
            );
        }
    }

    #[test]
    fn an_unknown_key_or_profile_or_ca_is_refused() {
        for (text, why) in [
            ("vault: {}\n", "vault: unknown key"),
            ("tls: { proxy: {} }\n", "tls.proxy: unknown key"),
            (
                "tls: { internal: { issuing_ca_file: /etc/maknae/a.crt } }\n",
                "tls.internal.issuing_ca_file: unknown key",
            ),
            (
                "tls: { external: { ca: maknae } }\n",
                "tls.external.ca: unknown key",
            ),
            (
                "tls: { external: { profile: cnsa2 } }\n",
                "tls.external.profile: not one of preferred or fips1403",
            ),
            (
                "tls: { internal: { profile: fips1402 } }\n",
                "tls.internal.profile: not one of cnsa2, preferred or fips1403",
            ),
            (
                "tls: { internal: { ca: cert-manager } }\n",
                "tls.internal.ca: not one of maknae, vault or cert_manager",
            ),
            (
                "tls: { internal: { profile: 3 } }\n",
                "tls.internal.profile: not a string",
            ),
            (
                "tls: { internal: { ca: true } }\n",
                "tls.internal.ca: not a string",
            ),
            (
                "tls: { internal: { refuse_256_bit_curves: \"true\" } }\n",
                "tls.internal.refuse_256_bit_curves: must be true or false",
            ),
            (
                "tls: { external: { refuse_256_bit_curves: 1 } }\n",
                "tls.external.refuse_256_bit_curves: must be true or false",
            ),
            ("- tls\n", "the document must be a mapping"),
            ("tls: preferred\n", "tls: not a map"),
            ("tls:\n", "tls: not a map"),
            ("tls: { internal: cnsa2 }\n", "tls.internal: not a map"),
        ] {
            assert_eq!(refusal(text), why, "{text:?}");
        }
    }

    #[test]
    fn the_old_top_level_external_key_is_refused() {
        assert_eq!(
            refusal("external:\n  profile: preferred\n  refuse_256_bit_curves: false\n"),
            "external: unknown key"
        );
    }

    #[test]
    fn an_absent_copy_is_refused_and_not_the_default() {
        let absent = Err(maknae_config::ConfigError::NotFound {
            path: "external.yaml".into(),
        });
        assert_eq!(settings_from_loaded(absent), Err(ExternalError::Absent));
        assert_eq!(ExternalError::Absent.to_string(), "it does not exist");
        let refused = maknae_config::ConfigError::Io("sentinel-external-io".into());
        assert_eq!(
            settings_from_loaded(Err(refused.clone())),
            Err(ExternalError::Read(refused.clone()))
        );
        assert_eq!(
            ExternalError::Read(refused.clone()).to_string(),
            format!("cannot read it: {refused}")
        );
        let file = render_settings(&fips_outside_vault_inside());
        let doc = maknae_config::load_str(&file);
        assert_eq!(
            settings_from_loaded(doc).unwrap().external.profile,
            ExternalProfile::Fips1403
        );

        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("external.yaml");
        assert_eq!(load_settings(&gone), Err(ExternalError::Absent));
        std::fs::write(&gone, &file).unwrap();
        let own = load_settings(&gone);
        if nix::unistd::geteuid().is_root() {
            assert_eq!(own.unwrap().external.profile, ExternalProfile::Fips1403);
        } else {
            assert!(matches!(own, Err(ExternalError::Read(_))), "{own:?}");
        }
    }

    #[test]
    fn init_crypto_refuses_an_absent_copy_and_names_one_it_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.yaml");
        assert_eq!(
            init_crypto(&path),
            Err(format!(
                "{}: it does not exist; {REWRITE_THE_COPY}",
                path.display()
            ))
        );
        assert_eq!(
            init_crypto_holding(&path),
            Ok(Err(format!(
                "{}: it does not exist; {REWRITE_THE_COPY}",
                path.display()
            )))
        );
        std::fs::write(&path, "tls:\n  external:\n    profile: cnsa2\n").unwrap();
        let e = init_crypto(&path).unwrap_err();
        assert!(e.starts_with(&format!("{}: ", path.display())), "{e}");
        if nix::unistd::geteuid().is_root() {
            assert!(
                e.contains("tls.external.profile: not one of preferred or fips1403; "),
                "{e}"
            );
        } else {
            assert!(e.contains(": cannot read it: "), "{e}");
        }
        assert!(
            e.ends_with("; run `sudo maknae first-start`, which writes it again from the tls section of maknae.yaml"),
            "{e}"
        );
    }

    #[test]
    fn a_refused_copy_is_held_once_the_provider_has_passed_its_own_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.yaml");
        std::fs::write(&path, "tls:\n  external:\n    profile: cnsa2\n").unwrap();
        assert!(maknae_crypto::assert_fips_provider().is_err());
        let held = init_crypto_holding(&path).unwrap();
        let why = held.unwrap_err();
        assert!(why.starts_with(&format!("{}: ", path.display())), "{why}");
        assert!(why.ends_with(REWRITE_THE_COPY), "{why}");
        assert_eq!(maknae_crypto::assert_fips_provider(), Ok(()));
    }

    #[test]
    fn a_provider_that_fails_its_own_check_is_not_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.yaml");
        maknae_crypto::init_with(maknae_crypto::External {
            profile: ExternalProfile::Fips1403,
            refuse_256_bit_curves: true,
        })
        .unwrap();
        assert_eq!(
            init_holding(&path, |_| Ok(Settings::default())),
            Err(crate::crypto_refusal_message(
                &maknae_crypto::CryptoError::PolicyDrift
            ))
        );
    }

    #[test]
    fn the_status_lines_name_the_ca_the_profile_and_the_curve_setting() {
        assert_eq!(
            side_status("vault", "fips1403", true),
            ["ca=vault", "profile=fips1403", "refuse_256_bit_curves=true"]
        );
        assert_eq!(
            side_status("maknae", "preferred", false),
            [
                "ca=maknae",
                "profile=preferred",
                "refuse_256_bit_curves=false"
            ]
        );
    }

    #[test]
    fn the_shipped_file_is_the_default() {
        assert_eq!(parsed(SHIPPED), Ok(Settings::default()));
        assert_eq!(SHIPPED, render_settings(&TlsConfig::default()));
    }
}
