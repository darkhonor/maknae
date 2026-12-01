//! The `proxy` section (#566): where `maknaed` binds the socket `maknae-proxy` asks.
//! One key, optional; an unknown key, a non-map section or a relative path is refused.

use crate::{ConfigError, Value};
use std::path::PathBuf;

pub const PROXY_SECTION: &str = "proxy";

pub(crate) const PROXY_KEYS: [&str; 1] = ["socket_path"];

/// The macOS daemon's proxy socket path.
pub const MACOS_PROXY_SOCKET_PATH: &str = "/usr/local/var/run/maknae-proxy/proxy.sock";
const DEFAULT_SOCKET_PATH: &str = if cfg!(target_os = "macos") {
    MACOS_PROXY_SOCKET_PATH
} else {
    "/run/maknae/proxy.sock"
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyConfig {
    pub socket_path: PathBuf,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
        }
    }
}

fn invalid(reason: &str) -> ConfigError {
    ConfigError::InvalidProxy(reason.to_string())
}

pub fn proxy_from_section(v: Option<&Value>) -> Result<ProxyConfig, ConfigError> {
    let entries = match v {
        None => return Ok(ProxyConfig::default()),
        Some(Value::Map(entries)) => entries,
        Some(_) => return Err(invalid("proxy: not a map")),
    };
    crate::reject_unknown_keys(PROXY_SECTION, entries, &PROXY_KEYS)?;
    let socket_path = match entries.iter().find(|(k, _)| k == "socket_path") {
        None => PathBuf::from(DEFAULT_SOCKET_PATH),
        Some((_, Value::Str(s))) if s.starts_with('/') => PathBuf::from(s),
        Some((_, Value::Str(_))) => return Err(invalid("proxy.socket_path: not absolute")),
        Some(_) => return Err(invalid("proxy.socket_path: not a string")),
    };
    Ok(ProxyConfig { socket_path })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn refusal(r: Result<ProxyConfig, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidProxy(m)) => m,
            other => panic!("expected InvalidProxy, got {other:?}"),
        }
    }

    #[test]
    fn an_absent_section_or_key_is_the_packaged_path() {
        let packaged = if cfg!(target_os = "macos") {
            "/usr/local/var/run/maknae-proxy/proxy.sock"
        } else {
            "/run/maknae/proxy.sock"
        };
        for v in [None, Some(Value::Map(vec![]))] {
            assert_eq!(
                proxy_from_section(v.as_ref()).unwrap().socket_path,
                PathBuf::from(packaged)
            );
        }
        assert_eq!(ProxyConfig::default().socket_path, PathBuf::from(packaged));
    }

    #[test]
    fn an_absolute_path_is_carried() {
        let c = proxy_from_section(Some(&map(vec![(
            "socket_path",
            Value::Str("/run/maknae/other.sock".into()),
        )])))
        .unwrap();
        assert_eq!(c.socket_path, PathBuf::from("/run/maknae/other.sock"));
    }

    #[test]
    fn every_malformed_shape_is_refused_by_name() {
        assert_eq!(
            refusal(proxy_from_section(Some(&Value::Str("on".into())))),
            "proxy: not a map"
        );
        assert_eq!(
            refusal(proxy_from_section(Some(&map(vec![(
                "socket_path",
                Value::Str("run/proxy.sock".into())
            )])))),
            "proxy.socket_path: not absolute"
        );
        assert_eq!(
            refusal(proxy_from_section(Some(&map(vec![(
                "socket_path",
                Value::Str(String::new())
            )])))),
            "proxy.socket_path: not absolute"
        );
        assert_eq!(
            refusal(proxy_from_section(Some(&map(vec![(
                "socket_path",
                Value::Int(1)
            )])))),
            "proxy.socket_path: not a string"
        );
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let v = map(vec![("socket", Value::Str("/x".into()))]);
        assert_eq!(
            proxy_from_section(Some(&v)),
            Err(ConfigError::UnknownKey {
                section: PROXY_SECTION.into(),
                key: "socket".into(),
            })
        );
    }

    #[test]
    fn the_refusal_reads_as_the_proxy_section() {
        assert_eq!(
            invalid("proxy: not a map").to_string(),
            "invalid proxy config: proxy: not a map"
        );
    }
}
