//! The fail-closed error type (spec §6). A real error type (not `Result<_, ()>`)
//! so `clippy::result_unit_err` stays quiet under `-D warnings`. `col` is 0-based
//! (yaml-rust2 `Marker::col`), consistent across every variant.

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// File read / invalid UTF-8 / any I/O failure that is not structurally
    /// "the file does not exist" (that case is [`ConfigError::NotFound`]).
    Io(String),
    /// The file (or a path component) does not exist. A DISTINCT variant —
    /// not a rendering of [`ConfigError::Io`] — because callers that treat
    /// absence as benign (the posture marker) must match the error KIND, never
    /// substring-match a diagnostic string that also contains the path (PR
    /// #139 review: a refused file under a path containing "NotFound" was
    /// misclassified as absent).
    NotFound { path: String },
    /// Malformed / rejected YAML (tags, aliases, multi-doc, depth, bad scalar…).
    Parse {
        message: String,
        line: usize,
        col: usize,
    },
    /// A repeated mapping key — never last-wins.
    DuplicateKey {
        key: String,
        line: usize,
        col: usize,
    },
    /// A config path carries world/other permission bits (spec §3). `mode` is
    /// masked to `0o7777` for Display so file-type bits don't leak.
    InsecurePermissions { path: String, mode: u32 },
    /// A config file or the `config.d/` subdir is a symlink (spec §3).
    Symlink { path: String },
    /// Non-Unix target: the permission model is unavailable, refuse to load (spec §3).
    PermissionsUnsupported,
    /// A config file's document root is not a mapping (spec §2/§6).
    NotAMap { source_path: String },
    /// A key inside a section matches nothing that section's parser reads
    /// (#210). THE standard unknown-key error: `authz.yaml`'s grammar checks
    /// and `core.handling`'s hand-rolled `additionalProperties: false` both
    /// raise this one rather than a lookalike of their own, so an operator sees
    /// the same sentence wherever a key is wrong.
    ///
    /// `section` is the DOTTED path to the level that rejected it
    /// (`audit`, `core.handling`, `authz.permissions`), so a nested typo is locatable;
    /// for a file that is not a `maknae.yaml` section the label is the file's own
    /// stem and level (`egress-bounds.yaml`, `egress-bounds.yaml/vault`, `authz`) — one
    /// convention, so nobody invents a fourth spelling;
    /// `key` is the offending token, quoted verbatim in Display. The section
    /// parsers take only the section's value and never the file, so — unlike
    /// [`ConfigError::UnknownSection`] — there is no `source_path` to carry.
    UnknownKey { section: String, key: String },
    /// A top-level key matches no registered section spec (spec §5).
    UnknownSection {
        section: String,
        source_path: String,
    },
    /// The same section is defined in two `config.d/` files (spec §4).
    DuplicateSection { section: String },
    /// A required section has no definition in any source (spec §5).
    MissingSection { section: String },
    /// A `config.d/` file defines the reserved `core` section (spec §4).
    CoreOverride,
    /// A caller registered a reserved section name (spec §5).
    ReservedSection { section: String },
    /// Duplicate section names within the caller's specs (spec §5).
    DuplicateSpec { section: String },
    /// The `core.handling` classification ceiling is present but invalid (spec ②c §4).
    InvalidCeiling { reason: String },
    /// `core.handling.policy` names a classification system that is not compiled
    /// into this build (ADR-0022 decision 4). Fail closed: an enclave that declares a
    /// system this daemon cannot rank must not boot as if it were the default.
    UnknownClassificationPolicy { name: String },
    /// The `providers` section or one of its entries is malformed (an unknown key raises `UnknownKey` instead).
    InvalidProvider(String),
    /// The `forges` section or one of its entries is malformed (an unknown key raises `UnknownKey` instead).
    InvalidForge(String),
    /// `egress-bounds.yaml` was read and refused by its parser (#240b). Its
    /// own variant, so the daemon's boot refusal says "refused", never
    /// "could not be read", and never routes a bounds error through the
    /// `provider` section's message.
    InvalidEgressBounds(String),
    /// `minting.yaml` was read and refused by its parser (#168).
    InvalidMinting(String),
    /// The Egress Daemon's `role-id` was read and is outside its grammar (#168).
    InvalidMintRoleId(&'static str),
    /// The `egress` section (#240): a present field out of range or of the
    /// wrong type, a non-map section, an unknown key.
    InvalidEgress(String),
    /// A `providers` entry carries a key under a spelling that means the API
    /// key itself was pasted into the config. Credentials are delivered via Vault,
    /// never plaintext (ADR-0005 decision 8); refused by the field's name so the
    /// operator hears about THIS before any other defect in the block.
    ProviderPlaintextKey { field: String },
    /// A `maknae.yaml` or `config.d/` source -- or a directory that selects
    /// among them -- is not root-owned or is group/other-writable (#490).
    SourceNotRootOwned { path: String },
    /// The `transport` section is present but a field is malformed or out of
    /// its fail-closed range (Stage-3a task-2).
    InvalidTransport(String),
    /// The `audit` section is present but is not a map (e.g. a bare scalar or
    /// sequence) — a malformed section must not silently bind all production
    /// defaults (Stage-3a codex round-6 P2).
    InvalidAudit(String),
    /// The `principal` section is present but malformed (missing `name`/`uid`,
    /// an empty `name`, or a non-integer or negative/overflowing `uid`) —
    /// PR-J1 Task 5. A present-but-malformed section
    /// must never collapse to "absent" (fail-closed: `uid` is the default-admin
    /// subject, so a silently-dropped malformed section would read as no principal).
    InvalidPrincipal(String),
    /// The `deployment` section is absent, names no valid `mode`, or carries an
    /// `account_source` the mode does not admit.
    InvalidDeployment(String),
    /// The `board` section is not a map, or `board.enabled` is not a boolean.
    InvalidBoard(String),
    /// The `web` section is malformed (#566).
    InvalidWeb(String),
    /// The `proxy` section is not a map, or `proxy.socket_path` is not an absolute path.
    InvalidProxy(String),
    /// `proxy.yaml` was refused by its parser (#566).
    InvalidProxyFile(String),
    /// The proxy's `plane.yaml` was refused by its parser (#875).
    InvalidProxyPlane(String),
    /// `launch.yaml` was refused by its parser (#806).
    InvalidLaunchFile(String),
    /// `~/.maknae/providers.yaml` was refused, or names no entry that can be selected.
    UserProviders(String),
    /// `~/.maknae/ui.yaml` was refused by its parser.
    InvalidUi(String),
    /// A persisted baseline section is not the canonical JSON this crate writes (#490).
    BaselineValue(String),
    /// An `agents/<id>/` enrollment or policy was refused.
    InvalidAgent(String),
    /// A `sensitive.yaml` document or one of its entries was refused (#617).
    InvalidSensitive(String),
    /// `banner.yaml` was refused.
    InvalidBanner(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(m) => write!(f, "config i/o error: {m}"),
            ConfigError::NotFound { path } => write!(f, "config file not found: {path}"),
            ConfigError::Parse { message, line, col } => {
                write!(f, "config parse error at {line}:{col}: {message}")
            }
            ConfigError::DuplicateKey { key, line, col } => {
                write!(f, "duplicate config key '{key}' at {line}:{col}")
            }
            ConfigError::InsecurePermissions { path, mode } => {
                write!(
                    f,
                    "insecure permissions on '{path}': mode {:o} has world/other bits",
                    mode & 0o7777
                )
            }
            ConfigError::Symlink { path } => {
                write!(f, "config path is a symlink (refused): '{path}'")
            }
            ConfigError::PermissionsUnsupported => {
                write!(f, "config permission enforcement is unavailable on this platform; refusing to load")
            }
            ConfigError::NotAMap { source_path } => {
                write!(f, "config root is not a mapping: '{source_path}'")
            }
            ConfigError::UnknownKey { section, key } => {
                write!(f, "unknown key '{key}' in '{section}'")
            }
            ConfigError::UnknownSection {
                section,
                source_path,
            } => {
                write!(
                    f,
                    "unknown config section '{section}' in '{source_path}' (no registered spec)"
                )
            }
            ConfigError::DuplicateSection { section } => {
                write!(
                    f,
                    "section '{section}' defined in more than one config.d file"
                )
            }
            ConfigError::MissingSection { section } => {
                write!(f, "required config section '{section}' is missing")
            }
            ConfigError::CoreOverride => {
                write!(
                    f,
                    "the 'core' section may only be defined in maknae.yaml, not config.d"
                )
            }
            ConfigError::ReservedSection { section } => {
                write!(
                    f,
                    "section name '{section}' is reserved and cannot be registered"
                )
            }
            ConfigError::DuplicateSpec { section } => {
                write!(f, "section '{section}' registered more than once")
            }
            ConfigError::InvalidCeiling { reason } => {
                write!(f, "invalid core classification ceiling: {reason}")
            }
            ConfigError::UnknownClassificationPolicy { name } => {
                write!(f, "core.handling.policy names a classification system this build does not carry: '{name}'")
            }
            ConfigError::InvalidProvider(reason) => {
                write!(f, "invalid provider config: {reason}")
            }
            ConfigError::InvalidForge(reason) => write!(f, "invalid forge config: {reason}"),
            ConfigError::InvalidEgressBounds(reason) => {
                write!(f, "egress-bounds.yaml: {reason}")
            }
            ConfigError::InvalidMinting(reason) => write!(f, "minting.yaml: {reason}"),
            ConfigError::InvalidMintRoleId(reason) => write!(f, "egress role-id: {reason}"),
            ConfigError::InvalidEgress(reason) => write!(f, "invalid egress config: {reason}"),
            ConfigError::ProviderPlaintextKey { field } => {
                write!(f, "provider config carries a plaintext credential under '{field}': each user's key lives in Vault under their own login, never in the config")
            }
            ConfigError::SourceNotRootOwned { path } => {
                write!(f, "{path} must be owned by root and not group- or world-writable, as must every maknae.yaml and config.d source and the directories that hold them")
            }
            ConfigError::InvalidTransport(reason) => {
                write!(f, "invalid transport config: {reason}")
            }
            ConfigError::InvalidAudit(reason) => {
                write!(f, "invalid audit config: {reason}")
            }
            ConfigError::InvalidPrincipal(reason) => {
                write!(f, "invalid principal config: {reason}")
            }
            ConfigError::InvalidDeployment(reason) => {
                write!(f, "invalid deployment config: {reason}")
            }
            ConfigError::InvalidBoard(reason) => {
                write!(f, "invalid board config: {reason}")
            }
            ConfigError::InvalidWeb(reason) => write!(f, "invalid web config: {reason}"),
            ConfigError::InvalidProxy(reason) => write!(f, "invalid proxy config: {reason}"),
            ConfigError::InvalidProxyFile(reason) => write!(f, "proxy.yaml: {reason}"),
            ConfigError::InvalidProxyPlane(reason) => write!(f, "proxy/plane.yaml: {reason}"),
            ConfigError::InvalidLaunchFile(reason) => write!(f, "launch.yaml: {reason}"),
            ConfigError::UserProviders(reason) => {
                write!(f, "providers.yaml: {reason}")
            }
            ConfigError::InvalidUi(reason) => write!(f, "ui.yaml: {reason}"),
            ConfigError::BaselineValue(reason) => {
                write!(f, "baseline value refused: {reason}")
            }
            ConfigError::InvalidAgent(reason) => {
                write!(f, "agent configuration refused: {reason}")
            }
            ConfigError::InvalidSensitive(reason) => write!(f, "sensitive.yaml: {reason}"),
            ConfigError::InvalidBanner(reason) => write!(f, "banner.yaml: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_error_impl() {
        let e = ConfigError::DuplicateKey {
            key: "x".into(),
            line: 3,
            col: 1,
        };
        assert!(format!("{e}").contains('x'));
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn display_covers_io_and_parse() {
        assert!(format!("{}", ConfigError::Io("boom".into())).contains("boom"));
        let p = ConfigError::Parse {
            message: "bad".into(),
            line: 2,
            col: 4,
        };
        assert!(format!("{p}").contains("bad") && format!("{p}").contains("2:4"));
    }

    #[test]
    fn display_covers_invalid_forge() {
        assert_eq!(
            ConfigError::InvalidForge("forges[0]: missing 'host'".into()).to_string(),
            "invalid forge config: forges[0]: missing 'host'"
        );
    }

    #[test]
    fn display_covers_the_provider_variants() {
        let a = format!(
            "{}",
            ConfigError::InvalidProvider("provider: missing 'model'".into())
        );
        assert!(
            a.contains("invalid provider config") && a.contains("missing 'model'"),
            "{a}"
        );
        let b = format!(
            "{}",
            ConfigError::ProviderPlaintextKey {
                field: "api_key".into()
            }
        );
        assert!(
            b.contains("'api_key'") && b.contains("Vault") && b.contains("never"),
            "{b}"
        );
        assert!(!b.contains("key_vault_path"), "{b}");
        assert_eq!(
            ConfigError::SourceNotRootOwned {
                path: "config.d/10.yaml".into()
            }
            .to_string(),
            "config.d/10.yaml must be owned by root and not group- or world-writable, as must every maknae.yaml and config.d source and the directories that hold them"
        );
    }

    #[test]
    fn display_covers_unknown_classification_policy() {
        let s = format!(
            "{}",
            ConfigError::UnknownClassificationPolicy { name: "ROK".into() }
        );
        assert!(
            s.contains("core.handling.policy") && s.contains("'ROK'"),
            "{s}"
        );
    }

    /// #210: the property the standard is SOLD on — that the dotted level makes
    /// a nested typo locatable — lives entirely in this sentence, and a format
    /// string is not a mutation class. Pinned here, per this module's
    /// per-variant Display convention.
    #[test]
    fn display_covers_unknown_key_and_names_its_level() {
        let e = ConfigError::UnknownKey {
            section: "core.handling.ceiling".into(),
            key: "cui_permited".into(),
        };
        let s = format!("{e}");
        assert!(
            s.contains("cui_permited") && s.contains("core.handling.ceiling"),
            "Display must name BOTH the token and the level it was rejected at; was: {s}"
        );
    }

    #[test]
    fn display_covers_invalid_ceiling() {
        let e = ConfigError::InvalidCeiling {
            reason: "classification: unrecognized level 'SEKRET'".into(),
        };
        let s = format!("{e}");
        assert!(
            s.contains("ceiling") && s.contains("SEKRET"),
            "Display was: {s}"
        );
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn display_covers_invalid_transport() {
        let e = ConfigError::InvalidTransport(
            "transport.max_connections: 0 out of range 1..=4096".into(),
        );
        let s = format!("{e}");
        assert!(
            s.contains("transport") && s.contains("max_connections"),
            "Display was: {s}"
        );
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn display_covers_invalid_audit() {
        let e = ConfigError::InvalidAudit("audit section must be a map".into());
        let s = format!("{e}");
        assert!(
            s.contains("audit") && s.contains("must be a map"),
            "Display was: {s}"
        );
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn display_covers_invalid_principal() {
        let e = ConfigError::InvalidPrincipal("principal.uid: must be an integer".into());
        let s = format!("{e}");
        assert!(
            s.contains("principal") && s.contains("uid"),
            "Display was: {s}"
        );
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn display_covers_2a_variants() {
        let cases: Vec<ConfigError> = vec![
            ConfigError::InsecurePermissions {
                path: "/etc/maknae/x.yaml".into(),
                mode: 0o644,
            },
            ConfigError::Symlink {
                path: "/etc/maknae/config.d/a.yaml".into(),
            },
            ConfigError::PermissionsUnsupported,
            ConfigError::NotAMap {
                source_path: "/etc/maknae/maknae.yaml".into(),
            },
            ConfigError::UnknownSection {
                section: "authz".into(),
                source_path: "cfg.yaml".into(),
            },
            ConfigError::DuplicateSection {
                section: "llm".into(),
            },
            ConfigError::MissingSection {
                section: "channels".into(),
            },
            ConfigError::CoreOverride,
            ConfigError::ReservedSection {
                section: "core".into(),
            },
            ConfigError::DuplicateSpec {
                section: "authz".into(),
            },
        ];
        for e in &cases {
            let s = format!("{e}");
            assert!(!s.is_empty(), "empty Display for {e:?}");
            let _: &dyn std::error::Error = e;
        }
        // mode is masked to 0o7777 for Display (no file-type bits leak)
        let ip = ConfigError::InsecurePermissions {
            path: "p".into(),
            mode: 0o100644,
        };
        assert!(
            format!("{ip}").contains("644"),
            "masked mode should render as 644"
        );
        assert!(
            !format!("{ip}").contains("100644"),
            "raw st_mode must not leak"
        );
    }

    #[test]
    fn display_covers_invalid_deployment() {
        assert_eq!(
            ConfigError::InvalidDeployment("deployment.mode: missing".into()).to_string(),
            "invalid deployment config: deployment.mode: missing"
        );
    }

    #[test]
    fn display_covers_invalid_board() {
        assert_eq!(
            ConfigError::InvalidBoard("board.enabled: not a boolean".into()).to_string(),
            "invalid board config: board.enabled: not a boolean"
        );
    }

    #[test]
    fn display_covers_invalid_web() {
        assert_eq!(
            ConfigError::InvalidWeb("web.sites: empty".into()).to_string(),
            "invalid web config: web.sites: empty"
        );
    }

    #[test]
    fn display_covers_invalid_launch_file() {
        assert_eq!(
            ConfigError::InvalidLaunchFile("'swap' must be a mapping".into()).to_string(),
            "launch.yaml: 'swap' must be a mapping"
        );
    }

    #[test]
    fn display_covers_user_providers() {
        let s = format!(
            "{}",
            ConfigError::UserProviders("no model access: no providers are defined".into())
        );
        assert_eq!(
            s,
            "providers.yaml: no model access: no providers are defined"
        );
    }

    #[test]
    fn display_covers_baseline_value() {
        assert_eq!(
            format!(
                "{}",
                ConfigError::BaselineValue("baseline section core: x".into())
            ),
            "baseline value refused: baseline section core: x"
        );
    }

    #[test]
    fn display_covers_invalid_agent() {
        assert_eq!(
            ConfigError::InvalidAgent("agents/hobi/enrollment.yaml: x".into()).to_string(),
            "agent configuration refused: agents/hobi/enrollment.yaml: x"
        );
    }
}
