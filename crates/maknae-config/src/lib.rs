//! maknae-config — Maknae's configuration backbone.
//!
//! Cycle ①: the fail-closed YAML **loading core** — bytes → an owned [`Value`]
//! tree via a restricted, reject-exotic subset (duplicate-key rejection, no
//! aliases/tags/multi-doc/non-string-keys, depth-bounded, panic-boundaried).
//! Spec: `2026-08-09-maknae-config-loading-core.md`.
//!
//! **`panic = "unwind"` is load-bearing:** the parser has internal
//! `assert!`/`unreachable!` paths and the depth ceiling deliberately panics; both
//! are converted to [`ConfigError::Parse`] by the `catch_unwind` boundary in
//! [`load_str`]. The workspace pins `unwind` and `ci/gates/panic-strategy.sh` holds
//! it (#544), but a downstream workspace or ambient `RUSTFLAGS` can still override it.
//! Even then the failure mode is a **process abort (fail-closed)** on a malformed/
//! deep config: no wrong `Value` is ever produced — never a fail-open.
//!
//! Cycle ②a: the **document model + extension registry** — a config *directory*
//! (`maknae.yaml` + `config.d/*.{yaml,yml}`) → a [`Document`] of named sections,
//! permission-gated (`cfg(unix)`; non-Unix refuses), merge/precedence-resolved,
//! with a schema-agnostic registry ([`SectionSpec`]/[`load_config`]). `core` is a
//! reserved, base-only, optional section owned internally.
//!
//! Cycle ②c: the **core-section classification ceiling** — [`ceiling_from_core`]
//! reads `core.handling.ceiling` (the lake's vocabulary, verbatim) into a typed
//! [`Ceiling`] and projects it to the coarse ingest gate ([`Ceiling::ingest_posture`]
//! → [`IngestPosture`]). Absent → Public baseline; present → strictly validated
//! (`lake.schema.json` port); present-but-invalid → [`ConfigError::InvalidCeiling`].
//! The ceiling's level is a [`Level`] of a classification SYSTEM (ADR-0022): the
//! reader validates it through a [`ClassificationPolicy`] the kernel selects by
//! the name `core.handling.policy` gives ([`policy_name_from_core`]); this crate
//! ships the US system ([`BasicPolicy`]) and orders nothing itself.
#![forbid(unsafe_code)]

mod action;
#[cfg(unix)]
mod agent_fence;
#[cfg(unix)]
mod agents;
mod argpattern;
mod audit_cfg;
mod authz;
mod banner;
mod baseline_doc;
mod bindings;
pub mod bindings_sync;
mod board;
mod bounds;
mod bounds_io;
mod builder;
mod ceiling;
mod deployment;
mod disclose;
mod document;
mod egress_cfg;
mod egress_mint;
mod error;
mod forges;
mod grammar;
mod launch_file;
mod loader;
pub mod mirror;
mod policy;
mod posture_marker;
mod principal;
mod providers;
mod proxy_cfg;
mod proxy_file;
mod registries;
mod scalar;
mod sensitive;
pub mod state;
mod tools;
mod transport;
mod ui;
mod user_providers;
mod user_providers_io;
mod value;
mod web;

#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use loader::load_config_root_owned_with_requirement;
#[cfg(unix)]
pub use loader::{config_d_section, CONFIG_ARTIFACT, ROOT_ARTIFACT};
pub use loader::{load_config, load_config_root_owned};

#[cfg(unix)]
pub use agent_fence::{
    expected_listing, normalize_listing, table_name, transaction, unit_drop_in,
    user_manager_drop_in, FenceInputs,
};
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use agents::load_agents_with_requirement;
#[cfg(unix)]
pub use agents::{
    bindings_conflict, load_agent_client, load_agent_enrollment, load_agents, parse_agent_client,
    parse_agent_enrollment, parse_agent_policy, read_persona, service_account_check, tasks_right,
    tasks_right_canonical, AccountRefusal, AgentClientConfig, AgentEnrollment, AgentId,
    AgentPolicy, AgentProvider, AgentRole, AgentsLoad, HostAccounts, InvalidAgentId, PersonaMode,
    SkippedAgentEntry, TaskerRef, AGENTS_DIR, AGENT_CLIENT_FILE, AGENT_ENTITY_PREFIX,
    APPROLE_AUTH_TYPE, ENROLLMENT_FILE, NON_LOGIN_SHELLS, PERSONA_FILE, POLICY_FILE,
    RESERVED_AGENT_IDS, STARTER_POLICY, TASKS_RIGHT_ACTIONS, TASKS_RIGHT_PATHS,
};
pub use argpattern::{first_denied, ArgPattern, ArgPatternError, ArgToken, Bound, DenyArg};
pub use audit_cfg::{
    audit_from_section, resolve_readers, AuditConfig, ReaderAccount, ReaderLookup, AUDIT_SECTION,
    READER_UID_FLOOR, REFUSED_READER_NAMES, REFUSED_READER_UIDS,
};
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use authz::load_authz_with_requirement;
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use bindings::load_bindings_with_requirement;
pub use bindings::{
    check_roles, checked_roles, effective, load_bindings, parse_bindings, subjects_by_uid,
    BindingEntry, Bindings, BindingsError, Effective, HeldBy, RoleRuleError, BINDINGS_FILE,
    BINDING_ROLES,
};
pub use bindings_sync::{
    apply_edit, conflicts_canonical, conflicts_from_canonical, effective_loosenings,
    enroll_section, equivalent, loosenings, merge, unsynced, BoundRole, EditError, Edited,
    EnrollBindings, LiveEdit, MergeEvent, Merged, ResolvedBy, Section, Stored, SyncKind,
};
// Re-exported so downstream seam constructors (maknae-authz-basic's
// HermeticAuthorizer, #77) can NAME the requirement type without a maknae-io
// dependency of their own; unix-gated like the fn whose signature carries it.
pub use action::{Action, Allowed, Disposition, Grant, Limit, Shipped, View};
pub use authz::{
    destination_entry_is_acceptable, load_authz, parse_authz, parse_subject_entry, ActionPattern,
    AgentMatch, AuthzError, AuthzPolicy, EffectiveLists, HomeUnbound, Match3, ModelRef, MountSide,
    PathGlob, Pattern, RawActionGrants, RawDestinations, Request, ShapePattern, Stage,
    SubjectActions, SubjectPermissions, SubjectPolicy, ToolCall, ToolPattern, ToolPermissions,
    ToolTarget,
};
pub use banner::{banner_from_document, load_banner, BANNER_FILE, BANNER_PATH};
pub use baseline_doc::{document_sections, value_from_canonical_json, BaselineSections};
pub use board::{board_from_section, BoardSite, BOARD_SECTION};
pub use bounds::{
    bounds_from_document, key_prefix_is_acceptable, kv_fragment_is_acceptable,
    mount_path_is_acceptable, path_is_within_prefix, plane_from_document, prefixes_overlap,
    vault_path_is_safe, EgressBounds, EgressPlane, DEFAULT_CALL_TIMEOUT_MS, EGRESS_BOUNDS_FILE,
    MAX_KEY_PREFIX_BYTES, PROVIDER_BODY_MAX_BYTES,
};
pub use bounds_io::{load_egress_bounds, load_egress_deputy};
pub use ceiling::{ceiling_from_core, policy_name_from_core, Ceiling, IngestPosture};
pub use deployment::{
    deployment_from_section, AccountSource, Deployment, DeploymentMode, DEPLOYMENT_SECTION,
};
pub use disclose::{Decision, Disclose, Field};
pub use document::{
    baseline_change_lines, effective_view, Document, Override, ResolvedSettings, SectionSpec,
    Source, ABSENT, MASK, NOT_SET, SUPPRESSED_CHANGED,
};
pub use egress_cfg::{
    egress_from_section, task_reach_reply_ms, EgressConfig, CALL_TIMEOUT_MS_MAX,
    DEADLINE_MARGIN_MS, EGRESS_CONTROL_SOCKET, EGRESS_CONTROL_SOCKET_PATH, EGRESS_DEADLINE_MS_MAX,
    EGRESS_SECTION, FORGE_CALL_TIMEOUT_MS, MACOS_EGRESS_CONTROL_SOCKET_PATH,
    MACOS_EGRESS_SOCKET_PATH, REACH_CONCURRENCY_MAX, REACH_DEADLINE_MS_MAX,
    TASK_REACH_REPLY_STAGES, VAULT_CALLS_MS,
};
pub use egress_mint::{
    load_mint_role_id, load_minting, minting_from_document, ApiBase, ForgeApi, GithubAppConfig,
    MintVault, MintingConfig, MintingFile, MAX_APIS, MINTING_FILE, MINT_ROLE_ID_FILE,
};
pub use error::ConfigError;
pub use forges::{
    forges_from_section, personal_forge, personal_forges_from_section, AuthorizedForge, ForgeKind,
    ForgeProvider, ForgeSet, FORGES_SECTION, FORGE_KEYS, MAX_FORGES, MAX_FORGE_NAME_BYTES,
};
#[cfg(feature = "hermetic-test-seam")]
pub use grammar::shipped_grammars;
pub use grammar::SLOT_FILE_DIR;
pub use grammar::{
    check_open_argv, load_grammars, shape_name_ok, slot_file_path, ArgvToken, CallRefusal,
    Constraint, DisabledGrammar, ForgeNeed, Grammar, GrammarError, GrammarLoadError, GrammarName,
    GrammarSet, Rendered, Shape, ShapeClass, Slot, SlotAt, SlotFile, Tested, GRAMMARS_DIR,
    OPEN_TOKENS_MAX, SHAPE_CALL_MAX, VENDOR_GRAMMAR_DIR,
};
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use grammar::{load_grammars_with_requirement, GrammarRequirement};
pub use launch_file::{
    load_launch_file, load_launch_file_if_present, parse_launch_file, ImageChecks, KeyFormat,
    LaunchFile, RuntimeMode, RuntimePaths, SiteKey, LAUNCH_DIR, LAUNCH_FILE, LAUNCH_KEYS_DIR,
    OLD_LAUNCH_FILE,
};
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use maknae_io::TargetRequired;
pub use maknae_security::{ClassificationPolicy, Level};
pub use mirror::{
    base_token, diff_lines, installable, parse_mirror, plan_sync, render_mirror, section_body,
    Mirror, MirrorError, MirrorHeader, SyncPlan, MIRROR_BANNER, MIRROR_MAX_BYTES,
};
pub use policy::{BasicPolicy, LEVELS as US_LEVELS};
pub use posture_marker::{PostureMarker, MECHANISM_KEYCHAIN, MECHANISM_TPM2, POSTURE_MARKER_FILE};
pub use principal::{principal_from_section, principal_keys_known, Principal, PRINCIPAL_SECTION};
pub use providers::{
    agent_key_path, endpoint_is_acceptable, key_field_is_acceptable, key_subpath_is_acceptable,
    model_is_acceptable, provider_name_is_acceptable, providers_from_section,
    reasoning_effort_is_acceptable, refuse_plaintext_keys, user_key_path, AuthorizedProvider,
    ProviderSet, MAX_KEY_FIELD_BYTES, MAX_KEY_SUBPATH_BYTES, MAX_MODELS_PER_PROVIDER,
    MAX_MODEL_BYTES, MAX_PROVIDERS, MAX_PROVIDER_NAME_BYTES, MAX_REASONING_EFFORT_BYTES,
    PROVIDERS_SECTION,
};
pub use proxy_cfg::{
    default_proxy_socket_path, proxy_from_section, ProxyConfig, MACOS_PROXY_CONTROL_SOCKET_PATH,
    MACOS_PROXY_SOCKET_PATH, PROXY_CONTROL_SOCKET, PROXY_CONTROL_SOCKET_PATH, PROXY_SECTION,
};
pub use proxy_file::{
    load_proxy_file, load_proxy_plane, proxy_file_from_document, proxy_plane_from_document,
    ProxyBounds, ProxyCapacity, ProxyFile, ProxyPlane, ProxyUpstream, PROXY_FILE, PROXY_PATH,
    PROXY_PLANE_FILE,
};
pub use registries::{
    image_registry, registries_from_value, validate_image_ref, Endpoint, Registries, RegistryTls,
    Resolution, Scheme,
};
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub use sensitive::load_host_sensitive_with_requirement;
pub use sensitive::{
    fold_path, load_host_sensitive, native_fold, Fold, FoldedPath, Reach, SensitiveList,
    SENSITIVE_FILE,
};
pub use state::{MARKER_FILE, MIRROR_FILE, STATE_DIR, STORE_FILE};
pub use tools::{
    defined_names, duration_ms, grammar_uses, missing_binding, tool_entry_name_ok,
    tool_program_name_ok, ClassLifetime, CommandForm, CredentialClass, CredentialKind,
    CredentialMinting, CredentialNarrowing, CredentialRevokeOn, CredentialSource, Disabled,
    OutputToModel, Site, SiteHost, ToolCommand, ToolEntry, ToolImage, ToolIsolation, ToolNetwork,
    ToolResources, ToolVerify, ToolVolume, ToolVolumeAccess, ToolVolumeScope, ToolWorkspaceAccess,
    ToolsCatalog, ToolsError, DELIVERY_ENV_PREFIX, DELIVERY_GIT_CREDENTIAL_FILE, TOOLS_DROPIN_DIR,
    TOOLS_FILE, VENDOR_TOOLS_DIR,
};
pub use transport::{
    content_write_bound, control_socket_path, transport_from_section, TransportConfig,
    ADMIN_REPLY_MARGIN_MS, ADMISSION_AUDIT_TIMEOUT_MS, AGENT_LIST_REPLY_STAGES,
    BASELINE_ACCEPT_REPLY_STAGES, BLOCKING_STAGE_TIMEOUT_MS, BOARD_UNSEEN_REPLY_STAGES,
    CERT_REVOKE_REPLY_STAGES, CONTAINMENT_REPLY_STAGES, CONTROL_SOCKET_NAME,
    GROUP_LOOKUP_TIMEOUT_MS, HELD_LOOP_STAGES, HELD_REPLY_STAGES, HELD_TASK_STAGES,
    HOME_RESOLVE_TIMEOUT_MS, ISSUE_SOCKET, ISSUE_SOCKET_PATH, MACOS_AGENT_SOCKET_PATH,
    MACOS_DAEMON_SOCKET_PATH, MACOS_ISSUE_SOCKET_PATH, NOTICE_ACKNOWLEDGE_REPLY_STAGES,
    PROMPT_MAX_BYTES_FLOOR, PROMPT_MAX_CEILING, STOP_ALL_REPLY_STAGES, TRANSPORT_SECTION,
    TRANSPORT_TIMEOUT_MS_MAX,
};
pub use ui::{ui_from_document, UiFile, UI_FILE};
pub use user_providers::{
    user_providers_from_document, UserProviderEntry, UserProviders, USER_PROVIDERS_FILE,
};
pub use user_providers_io::{
    load_personal_forges, load_ui, load_user_providers, load_user_sensitive,
};
pub use web::{search_site, web_from_section, SearchBackend, WebConfig, WEB_SECTION};

pub const PERSONAL_FORGES_FILE: &str = "forges.yaml";
pub use value::{canonical_json, Value};

use builder::Builder;

pub const TLS_SECTION: &str = "tls";

/// The sections `maknaed` reads from `maknae.yaml` and `config.d`.
pub const DAEMON_SECTIONS: [&str; 12] = [
    "lake",
    "transport",
    "audit",
    "principal",
    "providers",
    "forges",
    "egress",
    "deployment",
    "board",
    "proxy",
    "web",
    TLS_SECTION,
];

/// Refuse a key the section's parser does not read (#210).
///
/// **The fail-closed half of a section parse.** A parser pulls the fields it
/// knows by name; anything else in the map is invisible to it, so a transposed
/// key silently leaves its field at the DEFAULT and the daemon boots clean. The
/// ignored key silently substitutes the DEFAULT for what the operator wrote.
/// The default can be stricter or looser than what was meant (`max_connections`
/// defaults to 64 against a ceiling of 4096); either way the operator's stated
/// intent is discarded without a word, which is why this refuses rather than
/// warns, matching `authz.yaml`, whose grammar has always been closed.
///
/// `section` is the DOTTED path to the level being checked (`audit`,
/// `core.handling`), so a nested typo is locatable in the message.
///
/// Callers hold their own `allowed` list beside the fields they read, because
/// the parser is the only thing that knows what it reads. Deriving the list
/// from `document.rs`'s disclosure inventory was considered and rejected: that
/// inventory is incomplete by design — it omits `audit.siem` entirely, and
/// names NONE of `core.handling`'s three keys (it carries only the bare prefix
/// `core.handling`) — so deriving from it would refuse a shipped, valid config.
/// A test holds the inventory to be a SUBSET of these lists — one direction
/// only, for that reason, and over the six IN-CRATE sections only: `core`'s
/// list lives in `maknae-kernel` and `vault`'s in `maknae-vault`, each carrying
/// its own guard.
pub fn reject_unknown_keys(
    section: &str,
    map: &[(String, Value)],
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for (key, _) in map {
        if !allowed.contains(&key.as_str()) {
            return Err(ConfigError::UnknownKey {
                section: section.to_string(),
                key: key.clone(),
            });
        }
    }
    Ok(())
}

/// Parse a YAML string into a [`Value`], fail-closed. Strips a single leading BOM.
pub fn load_str(input: &str) -> Result<Value, ConfigError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    // `builder` is constructed here and *borrowed* into the closure, so its
    // recorded first-violation error and the depth marker survive an unwind.
    let mut builder = Builder::new();
    let scan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut parser = yaml_rust2::parser::Parser::new(input.chars());
        parser.load(&mut builder, true) // multi = true → we count DocumentStart ourselves
    }));
    match scan {
        // Caught unwind. Our depth panic is the only panic reached in practice
        // (extensive fuzzing surfaced no yaml-rust2 internal panic), and `depth_loc`
        // holds its location. A hypothetical parser-internal panic would also be
        // caught here and reported as a depth error — fail-closed, if imprecise.
        Err(_) => {
            let (line, col) = builder.depth_loc();
            Err(ConfigError::Parse {
                message: "nesting depth exceeded".into(),
                line,
                col,
            })
        }
        Ok(Err(scan_err)) => Err(ConfigError::Parse {
            message: scan_err.to_string(),
            line: scan_err.marker().line(),
            col: scan_err.marker().col(),
        }),
        // Recorded violation (if any) is preferred over the built tree.
        Ok(Ok(())) => builder.finish(),
    }
}

/// Read a file and parse it. Invalid UTF-8 or an I/O failure → [`ConfigError::Io`].
pub fn load_file(path: &std::path::Path) -> Result<Value, ConfigError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(ConfigError::PermissionsUnsupported)
    }
    #[cfg(unix)]
    {
        let text = loader::read_secure(path)?;
        load_str(&text)
    }
}

/// Read and parse a root-controlled host artifact. The opened file must be regular,
/// root-owned, and not writable by group or other users.
pub fn load_root_file(path: &std::path::Path) -> Result<Value, ConfigError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(ConfigError::PermissionsUnsupported)
    }
    #[cfg(unix)]
    {
        load_required_file(path, loader::ROOT_ARTIFACT)
    }
}

/// [`load_root_file`] with the artifact requirement supplied by the caller rather than
/// fixed at `ROOT_ARTIFACT`.
///
/// It is split out for a testability reason worth stating plainly (issue #138). The
/// public entry point requires `owner: Some(0)`, which an unprivileged test process
/// can never satisfy, so the read-succeeds-then-parse half of this path used to be
/// covered by loading the host's real root-owned `/etc/hosts` — a security control
/// whose result depended on host state. This helper lets a test name a requirement its
/// own fixture genuinely meets (the current euid), so the SAME production code runs
/// against a real inode with a real owner comparison.
///
/// It is deliberately NOT a seam that fakes the check: there is no injected uid and no
/// stand-in. `load_root_file` still hardcodes `ROOT_ARTIFACT`, and nothing outside this
/// crate can choose a weaker requirement.
#[cfg(unix)]
fn load_required_file(
    path: &std::path::Path,
    target: maknae_io::TargetRequired,
) -> Result<Value, ConfigError> {
    let text = loader::read_secure_required(path, target)?;
    load_str(&text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    #[test]
    fn the_daemon_sections_name_this_crates_section_parsers() {
        for name in [
            TRANSPORT_SECTION,
            AUDIT_SECTION,
            PRINCIPAL_SECTION,
            PROVIDERS_SECTION,
            FORGES_SECTION,
            EGRESS_SECTION,
            DEPLOYMENT_SECTION,
            BOARD_SECTION,
            PROXY_SECTION,
            WEB_SECTION,
        ] {
            assert!(DAEMON_SECTIONS.contains(&name), "{name}");
        }
    }

    #[test]
    fn daemon_sections_name_web() {
        assert!(DAEMON_SECTIONS.contains(&"web"));
        assert_eq!(WEB_SECTION, "web");
    }

    #[test]
    fn daemon_sections_name_tls() {
        assert!(DAEMON_SECTIONS.contains(&"tls"));
        assert_eq!(TLS_SECTION, "tls");
        assert_eq!(DAEMON_SECTIONS.len(), 12);
    }

    #[cfg(unix)]
    pub(crate) mod test_owner {
        /// Under root a fresh fixture is root-owned and passes an owner-0 door, so
        /// the refusal under test is exercised by handing the fixture to `nobody`.
        pub(crate) fn hand_to_nobody_when_root(paths: &[&std::path::Path]) {
            use std::os::unix::fs::MetadataExt;
            for p in paths {
                if std::fs::metadata(p).unwrap().uid() == 0 {
                    std::os::unix::fs::chown(p, Some(65534), Some(65534)).unwrap();
                }
            }
        }
    }

    #[test]
    fn dup_key_rejected_not_lastwin() {
        assert!(matches!(
            load_str("a: 1\na: 2\n"),
            Err(ConfigError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn plain_vs_quoted_scalar() {
        assert_eq!(
            load_str("x: 1").unwrap(),
            Value::Map(vec![("x".into(), Value::Int(1))])
        );
        assert_eq!(
            load_str("x: \"1\"").unwrap(),
            Value::Map(vec![("x".into(), Value::Str("1".into()))])
        );
    }

    #[test]
    fn alias_rejected() {
        // anchor &x builds; alias *x rejects (reaches the Alias arm)
        assert!(matches!(
            load_str("a: &x 1\nb: *x\n"),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn lone_anchor_builds() {
        assert_eq!(
            load_str("a: &x 1\n").unwrap(),
            Value::Map(vec![("a".into(), Value::Int(1))])
        );
    }

    #[test]
    fn multi_doc_rejected() {
        assert!(matches!(
            load_str("a: 1\n---\nb: 2\n"),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn empty_is_null() {
        assert_eq!(load_str("").unwrap(), Value::Null);
    }

    #[test]
    fn bom_stripped() {
        assert_eq!(
            load_str("\u{feff}x: 1").unwrap(),
            Value::Map(vec![("x".into(), Value::Int(1))])
        );
    }

    #[test]
    fn deep_129_is_parse_not_panic() {
        let deep = "[".repeat(129) + &"]".repeat(129);
        assert!(matches!(load_str(&deep), Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn boundary_128_accepted() {
        let ok = "[".repeat(128) + &"]".repeat(128);
        assert!(load_str(&ok).is_ok());
    }

    #[test]
    fn wide_shallow_container_siblings_ok() {
        // 200 sibling *containers* (`k{i}: [i]`), each opening+closing a sequence.
        // Depth returns to baseline after every sibling, so this stays well under
        // the 128 ceiling — but ONLY if the decrement works. A dropped `-= 1` would
        // accumulate depth across siblings and falsely panic around the 127th.
        // (cargo-mutants does not mutate `saturating_sub`, so this test is the guard.)
        let mut s = String::new();
        for i in 0..200 {
            s.push_str(&format!("k{i}: [{i}]\n"));
        }
        assert!(load_str(&s).is_ok());
    }

    #[test]
    fn depth_error_carries_real_location() {
        // The 129th `[` sits at col ~128 on line 1. Asserting the message + a
        // large col pins depth_mark()'s real value → kills the constant-return mutants.
        let deep = "[".repeat(129) + &"]".repeat(129);
        match load_str(&deep) {
            Err(ConfigError::Parse { message, col, .. }) => {
                assert!(message.contains("nesting depth exceeded"), "msg: {message}");
                assert!(col >= 100, "col was {col}");
            }
            other => panic!("expected depth Parse, got {other:?}"),
        }
    }

    #[test]
    fn scan_error_is_parse() {
        // unclosed flow sequence → yaml-rust2 ScanError → the Ok(Err) branch → Parse
        assert!(matches!(
            load_str("x: [1, 2\n"),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_file_reads_and_parses() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join("maknae_config_ok.yaml");
        std::fs::write(&path, "x: 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let got = load_file(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap(), Value::Map(vec![("x".into(), Value::Int(1))]));
    }

    #[cfg(unix)]
    #[test]
    fn load_file_missing_is_not_found() {
        let path = std::path::Path::new("/nonexistent/maknae_config_nope.yaml");
        assert!(matches!(load_file(path), Err(ConfigError::NotFound { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn load_file_bad_utf8_is_io() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join("maknae_config_badutf8.yaml");
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let r = load_file(&path);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(r, Err(ConfigError::Io(_))));
    }

    #[cfg(unix)]
    #[test]
    fn load_file_resolves_a_symlinked_parent_once() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = std::env::temp_dir().join("maknae_config_symlink_parent");
        let real = base.join("real");
        let link = base.join("current");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("config.yaml"), "x: 1\n").unwrap();
        std::fs::set_permissions(
            real.join("config.yaml"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        symlink(&real, &link).unwrap();
        let got = load_file(&link.join("config.yaml"));
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(got.unwrap(), Value::Map(vec![("x".into(), Value::Int(1))]));
    }

    #[cfg(not(unix))]
    #[test]
    fn filesystem_loaders_refuse_without_unix_permissions() {
        let path = std::path::Path::new("config.yaml");
        assert_eq!(load_file(path), Err(ConfigError::PermissionsUnsupported));
        assert_eq!(
            load_root_file(path),
            Err(ConfigError::PermissionsUnsupported)
        );
    }

    /// The root-artifact loader's SUCCESS path — read clears every requirement, then
    /// the bytes are parsed (issue #138). Hermetic: the requirement names the current
    /// euid, which the fixture this test just wrote genuinely has, so the real owner
    /// comparison runs against a real inode. The `/etc/hosts` load that used to cover
    /// this asserted on host state and told us nothing about the loader.
    #[cfg(unix)]
    #[test]
    fn root_artifact_loader_parses_when_every_requirement_is_met() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path =
            std::env::temp_dir().join(format!("maknae_config_owned_{}.yaml", std::process::id()));
        std::fs::write(&path, "x: 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let me = std::fs::metadata(&path).unwrap().uid();
        let got = load_required_file(
            &path,
            maknae_io::TargetRequired {
                owner: Some(me),
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            },
        );
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap(), Value::Map(vec![("x".into(), Value::Int(1))]));
    }

    #[cfg(unix)]
    #[test]
    fn load_root_file_refuses_non_root_owned_artifact() {
        use std::os::unix::fs::PermissionsExt;
        let path =
            std::env::temp_dir().join(format!("maknae_config_nonroot_{}.yaml", std::process::id()));
        std::fs::write(&path, "x: 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        crate::tests::test_owner::hand_to_nobody_when_root(&[&path]);
        let got = load_root_file(&path);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(got, Err(ConfigError::Io(message)) if message.contains("require 0")));
    }
}
