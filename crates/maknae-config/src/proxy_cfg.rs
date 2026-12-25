//! The `proxy` section (#566): where `maknaed` binds the socket `maknae-proxy` asks, and the
//! bounds on the proxy identity map (#784), and the address a launch's pulls reach the proxy at
//! (#808). Required; an unknown key, a non-map section, a relative path, a missing or
//! non-positive bound, or an address other than `127.0.0.1:<port>` is refused.

use crate::{ConfigError, Value};
use crate::{Decision, Disclose, Field};
use std::net::SocketAddr;
use std::path::PathBuf;

pub const PROXY_SECTION: &str = "proxy";

pub(crate) const PROXY_KEYS: [&str; 4] = [
    "socket_path",
    "address",
    "max_identities",
    "max_identities_per_subject",
];

/// The macOS daemon's proxy socket path.
pub const MACOS_PROXY_SOCKET_PATH: &str = "/usr/local/var/run/maknae-proxy/proxy.sock";
const DEFAULT_SOCKET_PATH: &str = if cfg!(target_os = "macos") {
    MACOS_PROXY_SOCKET_PATH
} else {
    "/run/maknae/proxy.sock"
};

/// The proxy's control-plane endpoint (#875), where the kernel sends its stop state.
pub const PROXY_CONTROL_SOCKET_PATH: &str = "/run/maknae-proxy/control.sock";
/// The proxy binds it itself, so its directory is the proxy's, not the one `maknaed` binds in.
pub const MACOS_PROXY_CONTROL_SOCKET_PATH: &str =
    "/usr/local/var/run/maknae-proxy-control/control.sock";
/// This platform's control socket: the proxy binds it and the kernel dials it.
pub const PROXY_CONTROL_SOCKET: &str = match cfg!(target_os = "macos") {
    true => MACOS_PROXY_CONTROL_SOCKET_PATH,
    false => PROXY_CONTROL_SOCKET_PATH,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyConfig {
    pub socket_path: PathBuf,
    pub address: Option<SocketAddr>,
    pub max_identities: usize,
    pub max_identities_per_subject: usize,
}

impl Disclose for ProxyConfig {
    const FIELDS: &'static [Field] = {
        let _ = |Self {
                     socket_path,
                     address,
                     max_identities,
                     max_identities_per_subject,
                 }: &Self| {
            let _: &&PathBuf = &socket_path;
            let _: &&Option<SocketAddr> = &address;
            let _: &&usize = &max_identities;
            let _: &&usize = &max_identities_per_subject;
        };
        &[
            // The socket the daemon binds for maknae-proxy's decisions; deployment shape, never a
            // credential (#566).
            Field::Leaf("socket_path", Decision::Disclose),
            // The loopback listener the launch helper sends pulls through, signed into every local
            // launch; deployment shape, never a credential (#808).
            Field::Leaf("address", Decision::Disclose),
            // The bound on the proxy identity map; deployment shape, never a credential (#784).
            Field::Leaf("max_identities", Decision::Disclose),
            // The bound on one subject's proxy identities; deployment shape, never a credential (#784).
            Field::Leaf("max_identities_per_subject", Decision::Disclose),
        ]
    };
}

/// The platform's packaged proxy socket path, used when `proxy.socket_path` is absent.
pub fn default_proxy_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn invalid(reason: &str) -> ConfigError {
    ConfigError::InvalidProxy(reason.to_string())
}

pub(crate) fn loopback_proxy_addr(
    v: &Value,
    key: &str,
    ipv4_only: bool,
    refuse: fn(String) -> ConfigError,
) -> Result<SocketAddr, ConfigError> {
    let Value::Str(text) = v else {
        return Err(refuse(format!("{key}: not a string")));
    };
    let addr: SocketAddr = text
        .parse()
        .map_err(|_| refuse(format!("{key}: not an ip:port")))?;
    if ipv4_only && !addr.is_ipv4() {
        return Err(refuse(format!("{key}: not an IPv4 address")));
    }
    if !addr.ip().is_loopback() {
        return Err(refuse(format!("{key}: not a loopback address")));
    }
    if addr.port() == 0 {
        return Err(refuse(format!("{key}: port is zero")));
    }
    Ok(addr)
}

fn address(entries: &[(String, Value)]) -> Result<Option<SocketAddr>, ConfigError> {
    let Some((_, v)) = entries.iter().find(|(k, _)| k == "address") else {
        return Ok(None);
    };
    let addr = loopback_proxy_addr(v, "proxy.address", true, ConfigError::InvalidProxy)?;
    if addr.ip() != std::net::Ipv4Addr::LOCALHOST {
        return Err(invalid("proxy.address: not 127.0.0.1"));
    }
    Ok(Some(addr))
}

fn cap(entries: &[(String, Value)], key: &str) -> Result<usize, ConfigError> {
    match entries.iter().find(|(k, _)| k == key) {
        None => Err(invalid(&format!("proxy.{key}: required"))),
        Some((_, Value::Int(n))) => usize::try_from(*n)
            .ok()
            .filter(|n| *n >= 1)
            .ok_or_else(|| invalid(&format!("proxy.{key}: must be at least 1"))),
        Some(_) => Err(invalid(&format!("proxy.{key}: not an integer"))),
    }
}

pub fn proxy_from_section(v: Option<&Value>) -> Result<ProxyConfig, ConfigError> {
    let entries = match v {
        None => {
            return Err(ConfigError::MissingSection {
                section: PROXY_SECTION.into(),
            })
        }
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
    Ok(ProxyConfig {
        socket_path,
        address: address(entries)?,
        max_identities: cap(entries, "max_identities")?,
        max_identities_per_subject: cap(entries, "max_identities_per_subject")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[test]
    fn the_control_socket_is_this_platforms() {
        let want = match cfg!(target_os = "macos") {
            true => "/usr/local/var/run/maknae-proxy-control/control.sock",
            false => "/run/maknae-proxy/control.sock",
        };
        assert_eq!(PROXY_CONTROL_SOCKET, want);
        assert_eq!(PROXY_CONTROL_SOCKET_PATH, "/run/maknae-proxy/control.sock");
        assert_eq!(
            MACOS_PROXY_CONTROL_SOCKET_PATH,
            "/usr/local/var/run/maknae-proxy-control/control.sock"
        );
    }

    #[test]
    fn the_kernels_and_the_proxys_macos_sockets_do_not_share_a_directory() {
        let dir = |p: &str| {
            std::path::Path::new(p)
                .parent()
                .map(std::path::Path::to_path_buf)
        };
        assert_eq!(
            dir(MACOS_PROXY_CONTROL_SOCKET_PATH),
            Some(PathBuf::from("/usr/local/var/run/maknae-proxy-control"))
        );
        assert_ne!(
            dir(MACOS_PROXY_CONTROL_SOCKET_PATH),
            dir(MACOS_PROXY_SOCKET_PATH)
        );
    }

    fn with_caps(mut pairs: Vec<(&str, Value)>) -> Value {
        pairs.push(("max_identities", Value::Int(8)));
        pairs.push(("max_identities_per_subject", Value::Int(2)));
        map(pairs)
    }

    fn refusal(r: Result<ProxyConfig, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidProxy(m)) => m,
            other => panic!("expected InvalidProxy, got {other:?}"),
        }
    }

    #[test]
    fn an_absent_socket_path_is_the_packaged_path() {
        let packaged = if cfg!(target_os = "macos") {
            "/usr/local/var/run/maknae-proxy/proxy.sock"
        } else {
            "/run/maknae/proxy.sock"
        };
        assert_eq!(
            proxy_from_section(Some(&with_caps(vec![]))),
            Ok(ProxyConfig {
                socket_path: PathBuf::from(packaged),
                address: None,
                max_identities: 8,
                max_identities_per_subject: 2,
            })
        );
        assert_eq!(default_proxy_socket_path(), PathBuf::from(packaged));
    }

    #[test]
    fn the_proxy_section_and_its_caps_are_required_and_at_least_one() {
        assert_eq!(
            proxy_from_section(None),
            Err(ConfigError::MissingSection {
                section: PROXY_SECTION.into()
            })
        );
        for key in ["max_identities", "max_identities_per_subject"] {
            let other = if key == "max_identities" {
                "max_identities_per_subject"
            } else {
                "max_identities"
            };
            let only_other = map(vec![(other, Value::Int(1))]);
            assert_eq!(
                refusal(proxy_from_section(Some(&only_other))),
                format!("proxy.{key}: required")
            );
            for bad in [0, -1] {
                let v = map(vec![(key, Value::Int(bad)), (other, Value::Int(1))]);
                assert_eq!(
                    refusal(proxy_from_section(Some(&v))),
                    format!("proxy.{key}: must be at least 1")
                );
            }
            let v = map(vec![(key, Value::Str("8".into())), (other, Value::Int(1))]);
            assert_eq!(
                refusal(proxy_from_section(Some(&v))),
                format!("proxy.{key}: not an integer")
            );
        }
        let ones = proxy_from_section(Some(&map(vec![
            ("max_identities", Value::Int(1)),
            ("max_identities_per_subject", Value::Int(1)),
        ])))
        .unwrap();
        assert_eq!(
            (ones.max_identities, ones.max_identities_per_subject),
            (1, 1)
        );
    }

    #[test]
    fn an_absolute_path_is_carried() {
        let c = proxy_from_section(Some(&with_caps(vec![(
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
    fn proxy_address_requires_127_0_0_1() {
        let with_address = |v: Value| with_caps(vec![("address", v)]);
        let got = proxy_from_section(Some(&with_address(Value::Str("127.0.0.1:3128".into()))));
        assert_eq!(
            got.unwrap().address,
            Some("127.0.0.1:3128".parse().unwrap())
        );
        assert_eq!(
            proxy_from_section(Some(&with_caps(vec![])))
                .unwrap()
                .address,
            None
        );
        for (bad, why) in [
            ("[::1]:3128", "proxy.address: not an IPv4 address"),
            ("127.0.0.2:3128", "proxy.address: not 127.0.0.1"),
            ("10.0.0.5:3128", "proxy.address: not a loopback address"),
            ("0.0.0.0:3128", "proxy.address: not a loopback address"),
            ("127.0.0.1:0", "proxy.address: port is zero"),
            ("127.0.0.1", "proxy.address: not an ip:port"),
            ("localhost:3128", "proxy.address: not an ip:port"),
        ] {
            assert_eq!(
                refusal(proxy_from_section(Some(&with_address(Value::Str(
                    bad.into()
                ))))),
                why,
                "{bad}"
            );
        }
        assert_eq!(
            refusal(proxy_from_section(Some(&with_address(Value::Int(3128))))),
            "proxy.address: not a string"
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
