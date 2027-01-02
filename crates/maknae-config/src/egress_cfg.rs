//! The `egress` section (#240) — where `maknaed` finds the deputy, and the
//! outer bound on a provider call.
//!
//! Three keys, all optional, all defaulted to what the packaging ships:
//! `socket_path` (the deputy's activation socket, `maknae-egress.socket`),
//! `deadline_ms`, the kernel's outer bound on one `session.prompt` send — the
//! egress-specific deadline #172 handed to #240 by name. Before this section
//! the outer bound was `transport.read_timeout_ms`, five seconds by default,
//! which was never a provider deadline. The default EXCEEDS the deputy's own
//! worst-case budget for one request (its Vault login and read before the
//! provider call) by a margin, because at "equal" the kernel expires first
//! and records delivery-unknown for a call the deputy would have answered;
//! an operator with a slower provider raises the deputy's bound and this one
//! with it. `reach_deadline_ms` bounds one reach exchange (#168). Fail-closed
//! like `transport`: a present field is range-checked, a present-but-non-map section is refused, an unknown key is
//! refused by name.

use crate::{ConfigError, Value};
use crate::{Decision, Disclose, Field};
use std::path::PathBuf;

/// The registered section name.
pub const EGRESS_SECTION: &str = "egress";

/// #210: the keys this section's parser reads — the closed vocabulary.
pub(crate) const EGRESS_KEYS: [&str; 3] = ["socket_path", "deadline_ms", "reach_deadline_ms"];

const DEFAULT_SOCKET_PATH: &str = "/run/maknae-egress/egress.sock";
/// The macOS deputy's socket path.
pub const MACOS_EGRESS_SOCKET_PATH: &str = "/usr/local/var/run/maknae-egress/egress.sock";
/// The Egress Daemon's control-plane endpoint (#874), where the kernel sends its orders.
pub const EGRESS_CONTROL_SOCKET_PATH: &str = "/run/maknae-egress/control.sock";
pub const MACOS_EGRESS_CONTROL_SOCKET_PATH: &str = "/usr/local/var/run/maknae-egress/control.sock";
/// This platform's control socket: the daemon binds it and the kernel dials it.
pub const EGRESS_CONTROL_SOCKET: &str = match cfg!(target_os = "macos") {
    true => MACOS_EGRESS_CONTROL_SOCKET_PATH,
    false => EGRESS_CONTROL_SOCKET_PATH,
};
/// Headroom between the deputy's worst case and `egress.deadline_ms`; its wait for a policy graph
/// comes out of this.
pub const DEADLINE_MARGIN_MS: u64 = 100_000;
/// The deputy's two Vault calls at `maknae_vault::VAULT_API_TIMEOUT` each.
pub const VAULT_CALLS_MS: u64 = 60_000;
/// The largest `call_timeout_ms` any `deadline_ms` can hold.
pub const CALL_TIMEOUT_MS_MAX: u64 = EGRESS_DEADLINE_MS_MAX - VAULT_CALLS_MS - DEADLINE_MARGIN_MS;
/// Two Vault calls (`maknae_vault::VAULT_API_TIMEOUT`), the default provider call
/// (`DEFAULT_CALL_TIMEOUT_MS`) and `DEADLINE_MARGIN_MS`. The kernel boot gate holds
/// any configured `call_timeout_ms` to the same sum.
const DEFAULT_DEADLINE_MS: u64 = 280_000;
/// The ceiling on `deadline_ms`. Named and exported because the shipped units'
/// stop timeouts are derived from it (`maknae-kernel`'s shutdown-chain test
/// holds `TimeoutStopSec=` / `ExitTimeOut` to the chain at this ceiling).
pub const EGRESS_DEADLINE_MS_MAX: u64 = 600_000;
const DEADLINE_MS_RANGE: std::ops::RangeInclusive<i64> = 1_000..=EGRESS_DEADLINE_MS_MAX as i64;
const DEFAULT_REACH_DEADLINE_MS: u64 = 20_000;
/// The ceiling on `reach_deadline_ms`, which the kernel's drain bound, the client's
/// reply wait and the units' stop timeouts are derived from.
pub const REACH_DEADLINE_MS_MAX: u64 = 300_000;
/// How many reach exchanges run at once, on each side of the egress socket.
pub const REACH_CONCURRENCY_MAX: usize = 4;
/// The most one forge call made by the Egress Daemon may take, the bound on its exit revokes.
pub const FORGE_CALL_TIMEOUT_MS: u64 = 20_000;
/// The bounded stages a submission passes through around its reach: three decision bounds
/// and five audit appends.
pub const TASK_REACH_REPLY_STAGES: u64 = 8;

/// The daemon's bound on a submission past its frame read, given its `reach_deadline_ms`.
pub const fn task_reach_reply_ms(reach_deadline_ms: u64) -> u64 {
    reach_deadline_ms
        .saturating_add(FORGE_CALL_TIMEOUT_MS)
        .saturating_add(DEADLINE_MARGIN_MS)
        .saturating_add(TASK_REACH_REPLY_STAGES * crate::transport::BLOCKING_STAGE_TIMEOUT_MS)
}
const REACH_DEADLINE_MS_RANGE: std::ops::RangeInclusive<i64> = 1_000..=REACH_DEADLINE_MS_MAX as i64;

/// Where the deputy is, and how long one send may take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressConfig {
    pub socket_path: PathBuf,
    pub deadline_ms: u64,
    pub reach_deadline_ms: u64,
}

impl Disclose for EgressConfig {
    const FIELDS: &'static [Field] = {
        if let Some(Self {
            socket_path,
            deadline_ms,
            reach_deadline_ms,
        }) = None::<&Self>
        {
            let _: &&PathBuf = &socket_path;
            let _: &&u64 = &deadline_ms;
            let _: &&u64 = &reach_deadline_ms;
        }
        &[
            // The socket the daemon connects to for egress (#240).
            Field::Leaf("socket_path", Decision::Disclose),
            // The outer bound on one provider call; deployment shape (#240).
            Field::Leaf("deadline_ms", Decision::Disclose),
            // The bound on one reach exchange; deployment shape (#168).
            Field::Leaf("reach_deadline_ms", Decision::Disclose),
        ]
    };
}

impl Default for EgressConfig {
    fn default() -> Self {
        EgressConfig {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            deadline_ms: DEFAULT_DEADLINE_MS,
            reach_deadline_ms: DEFAULT_REACH_DEADLINE_MS,
        }
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn err(field: &str, reason: impl std::fmt::Display) -> ConfigError {
    ConfigError::InvalidEgress(format!("egress.{field}: {reason}"))
}

/// Read the `egress` section. `None` → all defaults.
pub fn egress_from_section(v: Option<&Value>) -> Result<EgressConfig, ConfigError> {
    let section = match v {
        None => return Ok(EgressConfig::default()),
        Some(section) => section,
    };
    let Value::Map(entries) = section else {
        return Err(ConfigError::InvalidEgress(
            "egress section must be a map".into(),
        ));
    };
    // #210: this section was ALREADY closed; what changed is the error. It
    // raised a stringly `InvalidEgress("unknown key …")` of its own, which is
    // the duplication the standard exists to end — one sentence for a wrong
    // key, wherever it appears.
    crate::reject_unknown_keys(EGRESS_SECTION, entries, &EGRESS_KEYS)?;
    let socket_path = match get(section, "socket_path") {
        None => PathBuf::from(DEFAULT_SOCKET_PATH),
        Some(Value::Str(s)) if !s.is_empty() => PathBuf::from(s),
        Some(Value::Str(_)) => return Err(err("socket_path", "must not be empty")),
        Some(_) => return Err(err("socket_path", "must be a string")),
    };
    Ok(EgressConfig {
        socket_path,
        deadline_ms: bounded_ms(
            section,
            "deadline_ms",
            DEFAULT_DEADLINE_MS,
            DEADLINE_MS_RANGE,
        )?,
        reach_deadline_ms: bounded_ms(
            section,
            "reach_deadline_ms",
            DEFAULT_REACH_DEADLINE_MS,
            REACH_DEADLINE_MS_RANGE,
        )?,
    })
}

fn bounded_ms(
    section: &Value,
    key: &str,
    default: u64,
    range: std::ops::RangeInclusive<i64>,
) -> Result<u64, ConfigError> {
    match get(section, key) {
        None => Ok(default),
        Some(Value::Int(n)) if range.contains(n) => Ok(*n as u64),
        Some(Value::Int(n)) => Err(err(
            key,
            format!("{n} out of range {}..={}", range.start(), range.end()),
        )),
        Some(_) => Err(err(key, "must be an integer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Value;

    fn sec(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn the_control_socket_is_this_platforms() {
        let want = match cfg!(target_os = "macos") {
            true => "/usr/local/var/run/maknae-egress/control.sock",
            false => "/run/maknae-egress/control.sock",
        };
        assert_eq!(EGRESS_CONTROL_SOCKET, want);
    }

    /// Absent section → the packaged defaults: the unit's socket path and a
    /// deadline that matches the deputy's own provider timeout.
    #[test]
    fn an_absent_section_is_the_packaged_defaults() {
        let c = egress_from_section(None).unwrap();
        assert_eq!(
            c.socket_path,
            PathBuf::from("/run/maknae-egress/egress.sock")
        );
        assert_eq!(c.deadline_ms, 280_000);
        assert_eq!(c, EgressConfig::default());
    }

    #[test]
    fn both_keys_are_honoured() {
        let c = egress_from_section(Some(&sec(vec![
            ("socket_path", Value::Str(MACOS_EGRESS_SOCKET_PATH.into())),
            ("deadline_ms", Value::Int(30_000)),
        ])))
        .unwrap();
        assert_eq!(c.socket_path, PathBuf::from(MACOS_EGRESS_SOCKET_PATH));
        assert_eq!(c.deadline_ms, 30_000);
    }

    /// The deadline is bounded at BOTH ends, and at the bound is accepted —
    /// the measured-gap shape the transport tests record.
    #[test]
    fn the_deadline_is_bounded_and_the_bounds_are_inclusive() {
        for ok in [1_000, 600_000] {
            assert_eq!(
                egress_from_section(Some(&sec(vec![("deadline_ms", Value::Int(ok))])))
                    .unwrap()
                    .deadline_ms as i64,
                ok
            );
        }
        for bad in [999, 600_001, 0, -1] {
            let e = egress_from_section(Some(&sec(vec![("deadline_ms", Value::Int(bad))])))
                .unwrap_err()
                .to_string();
            assert!(e.contains("egress.deadline_ms"), "{bad}: {e}");
        }
    }

    /// Fail closed on every malformed shape, naming the key.
    #[test]
    fn malformed_shapes_are_refused_by_name() {
        assert!(egress_from_section(Some(&Value::Str("disabled".into()))).is_err());
        let e = egress_from_section(Some(&sec(vec![("socket_path", Value::Int(1))])))
            .unwrap_err()
            .to_string();
        assert!(e.contains("egress.socket_path"), "{e}");
        let e = egress_from_section(Some(&sec(vec![("socket_path", Value::Str("".into()))])))
            .unwrap_err()
            .to_string();
        assert!(e.contains("egress.socket_path"), "{e}");
        let e = egress_from_section(Some(&sec(vec![("deadline_ms", Value::Str("5s".into()))])))
            .unwrap_err()
            .to_string();
        assert!(e.contains("egress.deadline_ms"), "{e}");
        let e = egress_from_section(Some(&sec(vec![("mystery", Value::Bool(true))])))
            .unwrap_err()
            .to_string();
        assert!(e.contains("'mystery'"), "{e}");
    }
    /// #210: a key this parser does not read must REFUSE, not leave its field
    /// at the default. An ignored key silently substitutes the DEFAULT for what
    /// the operator wrote — sometimes weaker, sometimes STRICTER (a raised
    /// `max_connections` falls back to 64 from a ceiling of 4096) — and either
    /// way their stated intent is discarded without a word.
    #[test]
    fn a_key_this_parser_does_not_read_refuses() {
        let v = Value::Map(vec![("deadline_msec".into(), Value::Str("x".into()))]);
        match egress_from_section(Some(&v)) {
            Err(ConfigError::UnknownKey { section, key }) => {
                assert_eq!(section, EGRESS_SECTION);
                assert_eq!(key, "deadline_msec");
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
            ("deadline_ms".into(), Value::Null),
            ("reach_deadline_ms".into(), Value::Null),
        ]);
        let e = egress_from_section(Some(&v));
        assert!(
            !matches!(e, Err(ConfigError::UnknownKey { .. })),
            "a key the parser reads was rejected: {e:?}"
        );
    }

    #[test]
    fn the_task_reach_reply_bound_sums_the_reach_its_revoke_margin_and_stages() {
        assert_eq!(task_reach_reply_ms(20_000), 180_000);
        assert_eq!(task_reach_reply_ms(REACH_DEADLINE_MS_MAX), 460_000);
        assert_eq!(task_reach_reply_ms(u64::MAX), u64::MAX);
    }
}
