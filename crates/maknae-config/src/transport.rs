//! The `transport` section (Stage-3a) — the anti-DoS caps + Unix-socket path
//! consumed by the run-loop (later task). Fail-closed: absent section/field →
//! documented default; present-and-out-of-range → [`ConfigError::InvalidTransport`].

use crate::{ConfigError, Value};
use crate::{Decision, Disclose, Field};
use std::path::PathBuf;

/// The registered section name for `transport` (spec/task-brief §Interfaces).
pub const TRANSPORT_SECTION: &str = "transport";

/// #210: the keys this section's parser reads — the closed vocabulary.
pub(crate) const TRANSPORT_KEYS: [&str; 8] = [
    "socket_path",
    "agent_socket_path",
    "max_connections",
    "prompt_max_bytes",
    "handshake_timeout_ms",
    "read_timeout_ms",
    "relay_max_launches",
    "relay_max_per_uid",
];

const DEFAULT_MAX_CONNECTIONS: u32 = 64;
const DEFAULT_RELAY_MAX_LAUNCHES: u32 = 32;
const DEFAULT_RELAY_MAX_PER_UID: u32 = 4;
const DEFAULT_PROMPT_MAX_BYTES: usize = 1_048_576;
const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 5000;
const DEFAULT_READ_TIMEOUT_MS: u64 = 5000;
const DEFAULT_SOCKET_PATH: &str = "/run/maknae/maknaed.sock";
const DEFAULT_AGENT_SOCKET_PATH: &str = if cfg!(target_os = "macos") {
    MACOS_AGENT_SOCKET_PATH
} else {
    "/run/maknae-agent/maknaed.sock"
};

/// The macOS daemon's socket path.
pub const MACOS_DAEMON_SOCKET_PATH: &str = "/usr/local/var/run/maknae/maknaed.sock";
/// The macOS daemon's agent socket path.
pub const MACOS_AGENT_SOCKET_PATH: &str = "/usr/local/var/run/maknae-agent/maknaed.sock";

/// Where components ask the kernel for their leaves. A constant: no setting moves it.
pub const ISSUE_SOCKET_PATH: &str = "/run/maknae-issue/issue.sock";
pub const MACOS_ISSUE_SOCKET_PATH: &str = "/usr/local/var/run/maknae-issue/issue.sock";
pub const ISSUE_SOCKET: &str = match cfg!(target_os = "macos") {
    true => MACOS_ISSUE_SOCKET_PATH,
    false => ISSUE_SOCKET_PATH,
};

/// The control socket's file name, in the directory of `transport.agent_socket_path`.
pub const CONTROL_SOCKET_NAME: &str = "control.sock";

pub fn control_socket_path(agent_socket: &std::path::Path) -> PathBuf {
    agent_socket.with_file_name(CONTROL_SOCKET_NAME)
}

/// An agent socket so named would be its own control socket.
pub(crate) fn names_the_control_socket(agent_socket: &std::path::Path) -> bool {
    agent_socket.file_name() == Some(std::ffi::OsStr::new(CONTROL_SOCKET_NAME))
}

const MAX_CONNECTIONS_RANGE: std::ops::RangeInclusive<i64> = 1..=4096;
const RELAY_PER_UID_RANGE: std::ops::RangeInclusive<i64> = 1..=4096;

/// The most launches the kernel relays at once for `max_connections`: half the connections, so
/// relays never hold the connections decisions, stops and control polls need.
pub fn relay_launches_ceiling(max_connections: u32) -> u32 {
    (max_connections / 2).max(1)
}
/// The smallest `prompt_max_bytes` an operator can set. Exported because the
/// tool-call argument bound is derived from it (`maknae-kernel` pins the fit).
pub const PROMPT_MAX_BYTES_FLOOR: usize = 65_536;
pub const PROMPT_MAX_CEILING: usize = 16_777_216;
const PROMPT_MAX_BYTES_RANGE: std::ops::RangeInclusive<i64> =
    PROMPT_MAX_BYTES_FLOOR as i64..=PROMPT_MAX_CEILING as i64;
/// The ceiling on both transport timeouts. Named and exported because the
/// shipped units' stop timeouts are derived from it (`maknae-kernel`'s
/// shutdown-chain test evaluates the handler drain at this ceiling too).
pub const TRANSPORT_TIMEOUT_MS_MAX: u64 = 60_000;
const TIMEOUT_MS_RANGE: std::ops::RangeInclusive<i64> = 100..=TRANSPORT_TIMEOUT_MS_MAX as i64;
/// How long the daemon waits for a requester's home to resolve before a
/// filesystem verb. Shared so the CLI's attempt reply wait covers it.
pub const HOME_RESOLVE_TIMEOUT_MS: u64 = 5_000;
/// The daemon's bound on each blocking stage of a request: the decision, an audit
/// append, an account lookup, the reload turn, a binding resolution or a check.
pub const BLOCKING_STAGE_TIMEOUT_MS: u64 = 5_000;
/// The bounded stages `admin.contain` and `admin.release` pass through in sequence.
pub const CONTAINMENT_REPLY_STAGES: u64 = 10;
/// The bounded stages an agent list passes through after the session checks: the
/// page's decisions (at most two decision bounds) and the outcome append.
pub const AGENT_LIST_REPLY_STAGES: u64 = 3;
/// The bounded stages a person's stop of all their work passes through beyond a control
/// frame's: the record of a first decision that did not complete, the second decision, and the
/// wait for the components to apply it (2 s).
pub const STOP_ALL_REPLY_STAGES: u64 = 3;
/// The bounded stage a person's counted reply passes through after its outcome append: the
/// board's unseen count, one decision batch.
pub const BOARD_UNSEEN_REPLY_STAGES: u64 = 1;
/// The bounded stages `admin.notice.acknowledge` passes through beyond a control frame's: the
/// wait for its report's opening to be recorded, and the record that it was not or that nothing
/// was open.
pub const NOTICE_ACKNOWLEDGE_REPLY_STAGES: u64 = 2;
/// The bounded stages `admin.cert.revoke` passes through beyond a control frame's: the save of
/// the revocation, the record of the kernel's new leaf when the serial was its own, its
/// `cert.revoke` record, and the record that a step did not complete.
pub const CERT_REVOKE_REPLY_STAGES: u64 = 4;
/// The bounded stages `admin.baseline.accept` passes through in sequence.
pub const BASELINE_ACCEPT_REPLY_STAGES: u64 = 11;
/// The bounded stages one held task's release passes through: the reload turn, the
/// decision, the record, the store write and the corrective record.
pub const HELD_TASK_STAGES: u64 = 5;
/// The stage budget a held-task page's loop starts tasks within.
pub const HELD_LOOP_STAGES: u64 = 10;
/// The bounded stages a held-task list or release passes through: the account lookup and the loop.
pub const HELD_REPLY_STAGES: u64 = 11;
/// An admin live edit's unbounded work beyond its stages: the persist and the mirror render.
pub const ADMIN_REPLY_MARGIN_MS: u64 = 10_000;
/// How long the daemon waits for the peer's `maknae`-group lookup (NSS,
/// possibly SSSD/LDAP) before failing closed. Shared so the client's
/// request-write bound can cover it.
pub const GROUP_LOOKUP_TIMEOUT_MS: u64 = 5_000;
/// How long the daemon waits for the admission audit append before failing
/// closed (#421). A design bound, not a measurement. Shared for the same reason.
pub const ADMISSION_AUDIT_TIMEOUT_MS: u64 = 5_000;

/// The transport-layer configuration: connection/frame caps + timeouts + the
/// Unix-domain socket path. `Clone` — the run-loop clones this per accepted
/// connection.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    pub socket_path: PathBuf,
    pub agent_socket_path: PathBuf,
    pub max_connections: u32,
    pub prompt_max_bytes: usize,
    pub handshake_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub relay_max_launches: u32,
    pub relay_max_per_uid: u32,
}

impl Disclose for TransportConfig {
    const FIELDS: &'static [Field] = {
        if let Some(Self {
            socket_path,
            agent_socket_path,
            max_connections,
            prompt_max_bytes,
            handshake_timeout_ms,
            read_timeout_ms,
            relay_max_launches,
            relay_max_per_uid,
        }) = None::<&Self>
        {
            let _: &&PathBuf = &socket_path;
            let _: &&PathBuf = &agent_socket_path;
            let _: &&u32 = &max_connections;
            let _: &&usize = &prompt_max_bytes;
            let _: &&u64 = &handshake_timeout_ms;
            let _: &&u64 = &read_timeout_ms;
            let _: &&u32 = &relay_max_launches;
            let _: &&u32 = &relay_max_per_uid;
        }
        &[
            // The socket the daemon is listening on.
            Field::Leaf("socket_path", Decision::Disclose),
            // The socket the daemon accepts agents on.
            Field::Leaf("agent_socket_path", Decision::Disclose),
            // Transport shape.
            Field::Leaf("max_connections", Decision::Disclose),
            Field::Leaf("prompt_max_bytes", Decision::Disclose),
            Field::Leaf("handshake_timeout_ms", Decision::Disclose),
            Field::Leaf("read_timeout_ms", Decision::Disclose),
            Field::Leaf("relay_max_launches", Decision::Disclose),
            Field::Leaf("relay_max_per_uid", Decision::Disclose),
        ]
    };
}

impl Default for TransportConfig {
    fn default() -> Self {
        TransportConfig {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            agent_socket_path: PathBuf::from(DEFAULT_AGENT_SOCKET_PATH),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            prompt_max_bytes: DEFAULT_PROMPT_MAX_BYTES,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            read_timeout_ms: DEFAULT_READ_TIMEOUT_MS,
            relay_max_launches: DEFAULT_RELAY_MAX_LAUNCHES
                .min(relay_launches_ceiling(DEFAULT_MAX_CONNECTIONS)),
            relay_max_per_uid: DEFAULT_RELAY_MAX_PER_UID,
        }
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Int(n) => Some(*n),
        _ => None,
    }
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn err(field: &str, reason: impl std::fmt::Display) -> ConfigError {
    ConfigError::InvalidTransport(format!("transport.{field}: {reason}"))
}

/// Parse a bounded `u32` field: absent → `default`; present → must be an
/// integer within `range`, else `Err(InvalidTransport)`.
fn bounded_u32(
    section: &Value,
    field: &str,
    range: std::ops::RangeInclusive<i64>,
    default: u32,
) -> Result<u32, ConfigError> {
    match get(section, field) {
        None => Ok(default),
        Some(v) => {
            let n = as_i64(v).ok_or_else(|| err(field, "must be an integer"))?;
            if range.contains(&n) {
                Ok(n as u32)
            } else {
                Err(err(
                    field,
                    format!("{n} out of range {}..={}", range.start(), range.end()),
                ))
            }
        }
    }
}

/// Parse a bounded `usize` field: absent → `default`; present → must be an
/// integer within `range`, else `Err(InvalidTransport)`.
fn bounded_usize(
    section: &Value,
    field: &str,
    range: std::ops::RangeInclusive<i64>,
    default: usize,
) -> Result<usize, ConfigError> {
    match get(section, field) {
        None => Ok(default),
        Some(v) => {
            let n = as_i64(v).ok_or_else(|| err(field, "must be an integer"))?;
            if range.contains(&n) {
                Ok(n as usize)
            } else {
                Err(err(
                    field,
                    format!("{n} out of range {}..={}", range.start(), range.end()),
                ))
            }
        }
    }
}

/// Parse a bounded `u64` field: absent → `default`; present → must be an
/// integer within `range`, else `Err(InvalidTransport)`.
fn bounded_u64(
    section: &Value,
    field: &str,
    range: std::ops::RangeInclusive<i64>,
    default: u64,
) -> Result<u64, ConfigError> {
    match get(section, field) {
        None => Ok(default),
        Some(v) => {
            let n = as_i64(v).ok_or_else(|| err(field, "must be an integer"))?;
            if range.contains(&n) {
                Ok(n as u64)
            } else {
                Err(err(
                    field,
                    format!("{n} out of range {}..={}", range.start(), range.end()),
                ))
            }
        }
    }
}

/// An absolute path with no `..` component, so the directory comparison is on components.
fn socket_path_of(section: &Value, field: &str, default: &str) -> Result<PathBuf, ConfigError> {
    let path = match get(section, field) {
        None => return Ok(PathBuf::from(default)),
        Some(v) => PathBuf::from(as_str(v).ok_or_else(|| err(field, "must be a string"))?),
    };
    if !path.is_absolute() {
        return Err(err(field, format!("{} is not absolute", path.display())));
    }
    if path
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(err(field, format!("{} contains `..`", path.display())));
    }
    Ok(path)
}

/// Read the `transport` section (spec/task-brief §Interfaces). `None` (the
/// section is absent) → all-default [`TransportConfig`]. Each field is
/// independently range-validated when present; absent-field default fills in
/// otherwise. Fail-closed: any present-and-out-of-range field is
/// `Err(InvalidTransport)`.
pub fn transport_from_section(v: Option<&Value>) -> Result<TransportConfig, ConfigError> {
    let section = match v {
        None => return Ok(TransportConfig::default()),
        Some(section) => section,
    };
    // A present-but-non-map section (e.g. `transport: disabled`) must NOT silently
    // fall through to all-defaults: `get()` returns `None` for every field against a
    // non-`Map` value, which would otherwise bind the production default socket/limits
    // to a malformed section (codex round-6 P2). Fail closed instead.
    // #210: closed vocabulary — every key below is one this function reads.
    if let Value::Map(entries) = section {
        crate::reject_unknown_keys(TRANSPORT_SECTION, entries, &TRANSPORT_KEYS)?;
    }
    if !matches!(section, Value::Map(_)) {
        return Err(ConfigError::InvalidTransport(
            "transport section must be a map".into(),
        ));
    }

    let socket_path = socket_path_of(section, "socket_path", DEFAULT_SOCKET_PATH)?;
    let agent_socket_path =
        socket_path_of(section, "agent_socket_path", DEFAULT_AGENT_SOCKET_PATH)?;
    for (field, path) in [
        ("socket_path", &socket_path),
        ("agent_socket_path", &agent_socket_path),
    ] {
        if path.as_path() == std::path::Path::new(maknae_proto::component::COMPONENT_SOCKET) {
            return Err(err(
                field,
                format!("{} is a component socket's path", path.display()),
            ));
        }
    }
    if names_the_control_socket(&agent_socket_path) {
        return Err(err(
            "agent_socket_path",
            format!(
                "{} is named {CONTROL_SOCKET_NAME}",
                agent_socket_path.display()
            ),
        ));
    }
    if agent_socket_path.parent() == socket_path.parent() {
        return Err(err(
            "agent_socket_path",
            format!(
                "{} is in the directory of transport.socket_path ({})",
                agent_socket_path.display(),
                socket_path.display()
            ),
        ));
    }
    let max_connections = bounded_u32(
        section,
        "max_connections",
        MAX_CONNECTIONS_RANGE,
        DEFAULT_MAX_CONNECTIONS,
    )?;
    let prompt_max_bytes = bounded_usize(
        section,
        "prompt_max_bytes",
        PROMPT_MAX_BYTES_RANGE,
        DEFAULT_PROMPT_MAX_BYTES,
    )?;
    let handshake_timeout_ms = bounded_u64(
        section,
        "handshake_timeout_ms",
        TIMEOUT_MS_RANGE,
        DEFAULT_HANDSHAKE_TIMEOUT_MS,
    )?;
    let read_timeout_ms = bounded_u64(
        section,
        "read_timeout_ms",
        TIMEOUT_MS_RANGE,
        DEFAULT_READ_TIMEOUT_MS,
    )?;

    let ceiling = relay_launches_ceiling(max_connections);
    let relay_max_launches = bounded_u32(
        section,
        "relay_max_launches",
        1..=i64::from(ceiling),
        DEFAULT_RELAY_MAX_LAUNCHES.min(ceiling),
    )?;
    let relay_max_per_uid = bounded_u32(
        section,
        "relay_max_per_uid",
        RELAY_PER_UID_RANGE,
        DEFAULT_RELAY_MAX_PER_UID,
    )?;

    Ok(TransportConfig {
        socket_path,
        agent_socket_path,
        max_connections,
        prompt_max_bytes,
        handshake_timeout_ms,
        read_timeout_ms,
        relay_max_launches,
        relay_max_per_uid,
    })
}

/// The client's bound on writing an attempt or prompt frame (#421). Such a
/// frame can exceed the socket buffer and so finishes only once `maknaed`
/// reads, which it does after its group lookup and admission audit append.
/// The server's client-certificate check may still be running too; it is
/// short and not a term. Control frames keep `read_timeout_ms`.
pub fn content_write_bound(transport: &TransportConfig) -> std::time::Duration {
    std::time::Duration::from_millis(
        transport.read_timeout_ms + GROUP_LOOKUP_TIMEOUT_MS + ADMISSION_AUDIT_TIMEOUT_MS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_issue_socket_is_a_fixed_path_outside_the_command_sockets_directory() {
        let parent = |p: &str| {
            std::path::Path::new(p)
                .parent()
                .map(std::path::Path::to_path_buf)
        };
        for (issue, command) in [
            (ISSUE_SOCKET_PATH, DEFAULT_SOCKET_PATH),
            (MACOS_ISSUE_SOCKET_PATH, MACOS_DAEMON_SOCKET_PATH),
        ] {
            assert!(std::path::Path::new(issue).is_absolute(), "{issue}");
            assert_ne!(parent(issue), parent(command), "{issue} beside {command}");
        }
        assert_eq!(ISSUE_SOCKET_PATH, "/run/maknae-issue/issue.sock");
        assert_eq!(
            MACOS_ISSUE_SOCKET_PATH,
            "/usr/local/var/run/maknae-issue/issue.sock"
        );
        let this_platform = if cfg!(target_os = "macos") {
            MACOS_ISSUE_SOCKET_PATH
        } else {
            ISSUE_SOCKET_PATH
        };
        assert_eq!(ISSUE_SOCKET, this_platform);
    }

    #[test]
    fn defaults_when_absent() {
        let c = transport_from_section(None).unwrap();
        assert_eq!(c.max_connections, 64);
        assert_eq!(c.prompt_max_bytes, 1_048_576);
        assert_eq!(c.handshake_timeout_ms, 5000);
        assert_eq!(c.read_timeout_ms, 5000);
        assert_eq!(
            c.socket_path,
            std::path::PathBuf::from("/run/maknae/maknaed.sock")
        );
    }

    #[test]
    fn defaults_when_section_present_but_empty() {
        let v = crate::Value::Map(vec![]);
        let c = transport_from_section(Some(&v)).unwrap();
        assert_eq!(c.max_connections, 64);
        assert_eq!(c.prompt_max_bytes, 1_048_576);
        assert_eq!(c.handshake_timeout_ms, 5000);
        assert_eq!(c.read_timeout_ms, 5000);
        assert_eq!(
            c.socket_path,
            std::path::PathBuf::from("/run/maknae/maknaed.sock")
        );
    }

    #[test]
    fn accepts_all_fields_within_range() {
        let v = crate::Value::Map(vec![
            (
                "socket_path".into(),
                crate::Value::Str("/tmp/x.sock".into()),
            ),
            ("max_connections".into(), crate::Value::Int(1)),
            ("prompt_max_bytes".into(), crate::Value::Int(1_048_576)),
            ("handshake_timeout_ms".into(), crate::Value::Int(100)),
            ("read_timeout_ms".into(), crate::Value::Int(60_000)),
        ]);
        let c = transport_from_section(Some(&v)).unwrap();
        assert_eq!(c.socket_path, std::path::PathBuf::from("/tmp/x.sock"));
        assert_eq!(c.max_connections, 1);
        assert_eq!(c.prompt_max_bytes, 1_048_576);
        assert_eq!(c.handshake_timeout_ms, 100);
        assert_eq!(c.read_timeout_ms, 60_000);
    }

    #[test]
    fn accepts_upper_boundary_max_connections() {
        let v = crate::Value::Map(vec![("max_connections".into(), crate::Value::Int(4096))]);
        assert_eq!(
            transport_from_section(Some(&v)).unwrap().max_connections,
            4096
        );
    }

    #[test]
    fn rejects_zero_max_connections() {
        let v = crate::Value::Map(vec![("max_connections".into(), crate::Value::Int(0))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_max_connections_above_ceiling() {
        let v = crate::Value::Map(vec![("max_connections".into(), crate::Value::Int(4097))]);
        assert!(transport_from_section(Some(&v)).is_err());
    }

    #[test]
    fn prompt_max_bytes_defaults_to_1_mib_and_is_bounded() {
        assert_eq!(TransportConfig::default().prompt_max_bytes, 1_048_576);
        for ok in [65_536, 1_048_576, 16_777_216] {
            let v = crate::Value::Map(vec![("prompt_max_bytes".into(), crate::Value::Int(ok))]);
            assert_eq!(
                transport_from_section(Some(&v)).unwrap().prompt_max_bytes,
                ok as usize
            );
        }
        for bad in [65_535, 16_777_217] {
            let v = crate::Value::Map(vec![("prompt_max_bytes".into(), crate::Value::Int(bad))]);
            assert!(matches!(
                transport_from_section(Some(&v)),
                Err(ConfigError::InvalidTransport(_))
            ));
        }
    }

    #[test]
    fn frame_max_bytes_is_now_an_unknown_key() {
        let v = crate::Value::Map(vec![("frame_max_bytes".into(), crate::Value::Int(65_536))]);
        match transport_from_section(Some(&v)) {
            Err(ConfigError::UnknownKey { section, key }) => {
                assert_eq!(
                    (section.as_str(), key.as_str()),
                    ("transport", "frame_max_bytes")
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejects_oversize_frame_cap() {
        let v = crate::Value::Map(vec![(
            "prompt_max_bytes".into(),
            crate::Value::Int(32 * 1024 * 1024),
        )]);
        assert!(transport_from_section(Some(&v)).is_err());
    }

    #[test]
    fn rejects_zero_frame_cap() {
        let v = crate::Value::Map(vec![("prompt_max_bytes".into(), crate::Value::Int(0))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn accepts_prompt_max_bytes_floor() {
        let v = crate::Value::Map(vec![("prompt_max_bytes".into(), crate::Value::Int(65_536))]);
        assert_eq!(
            transport_from_section(Some(&v)).unwrap().prompt_max_bytes,
            65_536
        );
    }

    #[test]
    fn rejects_prompt_max_bytes_above_ceiling() {
        let v = crate::Value::Map(vec![(
            "prompt_max_bytes".into(),
            crate::Value::Int(16_777_217),
        )]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_handshake_timeout_below_floor() {
        let v = crate::Value::Map(vec![("handshake_timeout_ms".into(), crate::Value::Int(99))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_handshake_timeout_above_ceiling() {
        let v = crate::Value::Map(vec![(
            "handshake_timeout_ms".into(),
            crate::Value::Int(60_001),
        )]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_read_timeout_below_floor() {
        let v = crate::Value::Map(vec![("read_timeout_ms".into(), crate::Value::Int(99))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_read_timeout_above_ceiling() {
        let v = crate::Value::Map(vec![("read_timeout_ms".into(), crate::Value::Int(60_001))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_wrong_type_integer_field() {
        let v = crate::Value::Map(vec![(
            "max_connections".into(),
            crate::Value::Str("64".into()),
        )]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_wrong_type_socket_path() {
        let v = crate::Value::Map(vec![("socket_path".into(), crate::Value::Int(1))]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_non_map_scalar_section() {
        let v = crate::Value::Str("disabled".into());
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn rejects_non_map_seq_section() {
        let v = crate::Value::Seq(vec![crate::Value::Str("a".into())]);
        assert!(matches!(
            transport_from_section(Some(&v)),
            Err(ConfigError::InvalidTransport(_))
        ));
    }

    #[test]
    fn the_pre_read_bounds_are_five_seconds_and_nonzero() {
        assert_eq!(GROUP_LOOKUP_TIMEOUT_MS, 5_000);
        assert_eq!(ADMISSION_AUDIT_TIMEOUT_MS, 5_000);
        assert_ne!(GROUP_LOOKUP_TIMEOUT_MS, 0);
        assert_ne!(ADMISSION_AUDIT_TIMEOUT_MS, 0);
    }

    #[test]
    fn socket_path_override_respected() {
        let v = crate::Value::Map(vec![(
            "socket_path".into(),
            crate::Value::Str("/var/run/other.sock".into()),
        )]);
        let c = transport_from_section(Some(&v)).unwrap();
        assert_eq!(
            c.socket_path,
            std::path::PathBuf::from("/var/run/other.sock")
        );
    }
    /// #210: a key this parser does not read must REFUSE, not leave its field
    /// at the default. An ignored key silently substitutes the DEFAULT for what
    /// the operator wrote — sometimes weaker, sometimes STRICTER (a raised
    /// `max_connections` falls back to 64 from a ceiling of 4096) — and either
    /// way their stated intent is discarded without a word.
    #[test]
    fn a_key_this_parser_does_not_read_refuses() {
        let v = Value::Map(vec![("sockt_path".into(), Value::Str("x".into()))]);
        match transport_from_section(Some(&v)) {
            Err(ConfigError::UnknownKey { section, key }) => {
                assert_eq!(section, TRANSPORT_SECTION);
                assert_eq!(key, "sockt_path");
            }
            other => panic!("expected Err(UnknownKey), got {other:?}"),
        }
    }

    /// Companion: every key the parser DOES read still loads, so closing the
    /// vocabulary cannot silently reject a valid config.
    #[test]
    fn every_key_the_parser_reads_is_accepted() {
        let v = Value::Map(vec![
            ("socket_path".into(), Value::Null),
            ("agent_socket_path".into(), Value::Null),
            ("max_connections".into(), Value::Null),
            ("prompt_max_bytes".into(), Value::Null),
            ("handshake_timeout_ms".into(), Value::Null),
            ("read_timeout_ms".into(), Value::Null),
            ("relay_max_launches".into(), Value::Null),
            ("relay_max_per_uid".into(), Value::Null),
        ]);
        let e = transport_from_section(Some(&v));
        assert!(
            !matches!(e, Err(ConfigError::UnknownKey { .. })),
            "a key the parser reads was rejected: {e:?}"
        );
    }

    #[test]
    fn agent_socket_path_defaults_per_platform() {
        let want = if cfg!(target_os = "macos") {
            MACOS_AGENT_SOCKET_PATH
        } else {
            "/run/maknae-agent/maknaed.sock"
        };
        assert_eq!(
            TransportConfig::default().agent_socket_path,
            PathBuf::from(want)
        );
        assert_eq!(
            transport_from_section(None).unwrap().agent_socket_path,
            PathBuf::from(want)
        );
        let v = Value::Map(vec![("max_connections".into(), Value::Int(8))]);
        assert_eq!(
            transport_from_section(Some(&v)).unwrap().agent_socket_path,
            PathBuf::from(want)
        );
        let v = Value::Map(vec![(
            "agent_socket_path".into(),
            Value::Str("/run/elsewhere/agents.sock".into()),
        )]);
        assert_eq!(
            transport_from_section(Some(&v)).unwrap().agent_socket_path,
            PathBuf::from("/run/elsewhere/agents.sock")
        );
    }

    #[test]
    fn agent_socket_in_the_client_socket_directory_refuses() {
        for (client, agent) in [
            (None, "/run/maknae/agent.sock"),
            (None, "/run/maknae/maknaed.sock"),
            (
                Some("/run/maknae-agent/client.sock"),
                "/run/maknae-agent/maknaed.sock",
            ),
            (Some("/srv/m/client.sock"), "/srv/m/agent.sock"),
        ] {
            let mut entries = vec![("agent_socket_path".to_string(), Value::Str(agent.into()))];
            if let Some(c) = client {
                entries.push(("socket_path".into(), Value::Str(c.into())));
            }
            match transport_from_section(Some(&Value::Map(entries))) {
                Err(ConfigError::InvalidTransport(why)) => {
                    assert!(why.contains("transport.agent_socket_path"), "{why}");
                }
                other => panic!("{client:?} {agent}: expected InvalidTransport, got {other:?}"),
            }
        }
        let v = Value::Map(vec![(
            "socket_path".into(),
            Value::Str("/run/maknae-agent/client.sock".into()),
        )]);
        if !cfg!(target_os = "macos") {
            assert!(matches!(
                transport_from_section(Some(&v)),
                Err(ConfigError::InvalidTransport(_))
            ));
        }
        for bad in [Value::Int(1), Value::Str(String::new())] {
            let v = Value::Map(vec![("agent_socket_path".into(), bad)]);
            assert!(matches!(
                transport_from_section(Some(&v)),
                Err(ConfigError::InvalidTransport(_))
            ));
        }
    }

    #[test]
    fn the_control_socket_is_control_sock_beside_the_agent_socket() {
        for (agent, control) in [
            (
                "/run/maknae-agent/maknaed.sock",
                "/run/maknae-agent/control.sock",
            ),
            (
                MACOS_AGENT_SOCKET_PATH,
                "/usr/local/var/run/maknae-agent/control.sock",
            ),
            ("/srv/a/x.sock", "/srv/a/control.sock"),
        ] {
            assert_eq!(
                control_socket_path(std::path::Path::new(agent)),
                PathBuf::from(control)
            );
        }
        assert_eq!(CONTROL_SOCKET_NAME, "control.sock");
    }

    #[test]
    fn an_agent_socket_named_control_sock_is_refused() {
        let v = Value::Map(vec![(
            "agent_socket_path".into(),
            Value::Str("/run/maknae-agent/control.sock".into()),
        )]);
        match transport_from_section(Some(&v)) {
            Err(ConfigError::InvalidTransport(why)) => {
                assert!(why.contains("transport.agent_socket_path"), "{why}");
            }
            other => panic!("expected InvalidTransport, got {other:?}"),
        }
    }

    #[test]
    fn the_component_socket_paths_are_not_keys() {
        for key in ["component_socket_path", "agent_component_socket_path"] {
            let v = Value::Map(vec![(key.into(), Value::Str("/srv/m/c.sock".into()))]);
            match transport_from_section(Some(&v)) {
                Err(ConfigError::UnknownKey { section, key: got }) => {
                    assert_eq!((section.as_str(), got.as_str()), ("transport", key));
                }
                other => panic!("{key}: expected UnknownKey, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_socket_on_a_component_sockets_path_is_refused() {
        for (field, path) in [
            ("socket_path", maknae_proto::component::COMPONENT_SOCKET),
            (
                "agent_socket_path",
                maknae_proto::component::COMPONENT_SOCKET,
            ),
        ] {
            let v = Value::Map(vec![(field.to_string(), Value::Str(path.into()))]);
            match transport_from_section(Some(&v)) {
                Err(ConfigError::InvalidTransport(why)) => {
                    assert!(why.contains(&format!("transport.{field}")), "{why}");
                    assert!(why.contains("is a component socket's path"), "{why}");
                }
                other => panic!("{field}={path}: expected InvalidTransport, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_socket_path_that_is_relative_or_climbs_refuses() {
        for field in ["socket_path", "agent_socket_path"] {
            for bad in [
                "maknae-agent/maknaed.sock",
                "./maknaed.sock",
                "/run/maknae-agent/../maknae/maknaed.sock",
                "/run/../run/maknae-x/maknaed.sock",
            ] {
                let v = Value::Map(vec![(field.to_string(), Value::Str(bad.into()))]);
                match transport_from_section(Some(&v)) {
                    Err(ConfigError::InvalidTransport(why)) => {
                        assert!(why.contains(&format!("transport.{field}")), "{why}");
                    }
                    other => panic!("{field}={bad}: expected InvalidTransport, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn the_content_write_bound_is_the_read_timeout_plus_the_daemons_pre_read_bounds() {
        let t = TransportConfig {
            read_timeout_ms: 7_000,
            ..TransportConfig::default()
        };
        assert_eq!(
            content_write_bound(&t),
            std::time::Duration::from_millis(
                7_000 + GROUP_LOOKUP_TIMEOUT_MS + ADMISSION_AUDIT_TIMEOUT_MS
            )
        );
        assert_eq!(
            content_write_bound(&t),
            std::time::Duration::from_millis(17_000)
        );
    }

    fn relay_section(entries: &[(&str, i64)]) -> crate::Value {
        crate::Value::Map(
            entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), crate::Value::Int(*v)))
                .collect(),
        )
    }

    #[test]
    fn the_default_relay_max_follows_a_small_max_connections() {
        let of = |max: i64| {
            let c =
                transport_from_section(Some(&relay_section(&[("max_connections", max)]))).unwrap();
            (c.relay_max_launches, c.relay_max_per_uid)
        };
        assert_eq!(of(32), (16, 4));
        assert_eq!(of(1), (1, 4));
        assert_eq!(of(2), (1, 4));
        assert_eq!(of(3), (1, 4));
        assert_eq!(of(64), (32, 4));
        assert_eq!(of(4096), (32, 4));
        let absent = transport_from_section(None).unwrap();
        assert_eq!(
            (absent.relay_max_launches, absent.relay_max_per_uid),
            (32, 4)
        );
        assert_eq!(relay_launches_ceiling(0), 1);
        assert_eq!(relay_launches_ceiling(65), 32);
    }

    #[test]
    fn an_explicit_relay_max_above_half_max_connections_refuses_to_load() {
        let at = |max: i64, relay: i64| {
            transport_from_section(Some(&relay_section(&[
                ("max_connections", max),
                ("relay_max_launches", relay),
            ])))
        };
        assert_eq!(at(64, 32).unwrap().relay_max_launches, 32);
        assert_eq!(at(4096, 2048).unwrap().relay_max_launches, 2048);
        assert_eq!(at(1, 1).unwrap().relay_max_launches, 1);
        for (max, relay) in [(64, 33), (4096, 2049), (1, 2), (3, 2), (64, 0)] {
            let refused = at(max, relay).unwrap_err().to_string();
            assert!(
                refused.contains("transport.relay_max_launches"),
                "{refused}"
            );
        }
        let per_uid =
            |n: i64| transport_from_section(Some(&relay_section(&[("relay_max_per_uid", n)])));
        assert_eq!(per_uid(1).unwrap().relay_max_per_uid, 1);
        assert_eq!(per_uid(4096).unwrap().relay_max_per_uid, 4096);
        assert!(per_uid(0).is_err());
        assert!(per_uid(4097).is_err());
    }
}
