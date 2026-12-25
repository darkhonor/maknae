//! `proxy.yaml`: the operating configuration of the `maknae-proxy` daemon (#566).
//! Every bound, capacity and the `/proc` read cap is required and has no default.
//! The optional `upstream:` names one plain-HTTP proxy that every admitted request is chained
//! through, with no credential, and the header that carries the attribution on that leg.

use crate::{ConfigError, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const PROXY_FILE: &str = "proxy.yaml";
pub const PROXY_PATH: &str = "/etc/maknae/proxy.yaml";
/// The proxy's plane facts, which `maknae enroll` writes into the proxy's own directory.
pub const PROXY_PLANE_FILE: &str = "plane.yaml";

const TOP_KEYS: [&str; 6] = [
    "listen",
    "kernel_socket",
    "bounds",
    "capacity",
    "proc_net_max_bytes",
    "upstream",
];
const BOUNDS_KEYS: [&str; 16] = [
    "head_read_ms",
    "head_max_bytes",
    "head_max_count",
    "decide_ms",
    "challenges",
    "resolve_ms",
    "connect_ms",
    "chain_ms",
    "upstream_head_ms",
    "idle_ms",
    "stall_ms",
    "lifetime_ms",
    "drain_ms",
    "copy_buffer",
    "linger_ms",
    "lingering",
];
const CAPACITY_KEYS: [&str; 4] = ["peer_total", "per_peer_ip", "total", "per_subject"];
const UPSTREAM_KEYS: [&str; 3] = ["host", "port", "attribution_header"];

/// One field per engine `Bounds` field; durations in milliseconds, sizes in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyBounds {
    pub head_read_ms: u64,
    pub head_max_bytes: usize,
    pub head_max_count: usize,
    pub decide_ms: u64,
    pub challenges: u32,
    pub resolve_ms: u64,
    pub connect_ms: u64,
    pub chain_ms: u64,
    pub upstream_head_ms: u64,
    pub idle_ms: u64,
    pub stall_ms: u64,
    pub lifetime_ms: u64,
    pub drain_ms: u64,
    pub copy_buffer: usize,
    pub linger_ms: u64,
    pub lingering: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyCapacity {
    pub peer_total: usize,
    pub per_peer_ip: usize,
    pub total: usize,
    pub per_subject: usize,
}

/// The one upstream proxy every admitted request is chained through, over plain HTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyUpstream {
    pub host: String,
    pub port: u16,
    pub attribution_header: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyFile {
    pub listen: Vec<SocketAddr>,
    pub kernel_socket: PathBuf,
    pub bounds: ProxyBounds,
    pub capacity: ProxyCapacity,
    pub proc_net_max_bytes: usize,
    pub upstream: Option<ProxyUpstream>,
}

fn err(reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidProxyFile(reason.into())
}

fn find<'a>(m: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn count(m: &[(String, Value)], at: &str, name: &str, zero_ok: bool) -> Result<u64, ConfigError> {
    let path = format!("{at}{name}");
    match find(m, name) {
        None => Err(err(format!("'{path}' is required"))),
        Some(Value::Int(0)) if !zero_ok => Err(err(format!("'{path}' must not be zero"))),
        Some(Value::Int(n)) => {
            u64::try_from(*n).map_err(|_| err(format!("'{path}' must not be negative")))
        }
        Some(_) => Err(err(format!("'{path}' must be an integer"))),
    }
}

fn size(m: &[(String, Value)], at: &str, name: &str) -> Result<usize, ConfigError> {
    usize::try_from(count(m, at, name, false)?)
        .map_err(|_| err(format!("'{at}{name}' is too large")))
}

fn section<'a>(
    top: &'a [(String, Value)],
    name: &str,
    keys: &[&str],
) -> Result<&'a [(String, Value)], ConfigError> {
    match find(top, name) {
        None => Err(err(format!("'{name}' is required"))),
        Some(Value::Map(m)) => {
            crate::reject_unknown_keys(&format!("{PROXY_FILE}/{name}"), m, keys)?;
            Ok(m)
        }
        Some(_) => Err(err(format!("'{name}' must be a mapping"))),
    }
}

fn listen(v: Option<&Value>) -> Result<Vec<SocketAddr>, ConfigError> {
    let Some(v) = v else {
        return Err(err("'listen' is required"));
    };
    let Value::Seq(items) = v else {
        return Err(err("'listen' must be a list of 'address:port' strings"));
    };
    if items.is_empty() {
        return Err(err("'listen' must name at least one address"));
    }
    let mut out: Vec<SocketAddr> = Vec::with_capacity(items.len());
    for item in items {
        let Value::Str(s) = item else {
            return Err(err("'listen' entries must be strings"));
        };
        let addr: SocketAddr = s
            .parse()
            .map_err(|_| err(format!("'listen' entry '{s}' is not 'address:port'")))?;
        let loopback = match addr.ip() {
            IpAddr::V4(a) => a == Ipv4Addr::LOCALHOST,
            IpAddr::V6(a) => a == Ipv6Addr::LOCALHOST,
        };
        if !loopback {
            return Err(err(format!(
                "'listen' entry '{s}' is not loopback; only 127.0.0.1 and ::1 are admitted"
            )));
        }
        if addr.port() == 0 {
            return Err(err(format!("'listen' entry '{s}' has port 0")));
        }
        if out.contains(&addr) {
            return Err(err(format!("'listen' entry '{s}' is repeated")));
        }
        out.push(addr);
    }
    Ok(out)
}

fn upstream(v: Option<&Value>) -> Result<Option<ProxyUpstream>, ConfigError> {
    let Some(v) = v else {
        return Ok(None);
    };
    let Value::Map(m) = v else {
        return Err(err("'upstream' must be a mapping"));
    };
    crate::reject_unknown_keys(&format!("{PROXY_FILE}/upstream"), m, &UPSTREAM_KEYS)?;
    let host = match find(m, "host") {
        None => return Err(err("'upstream.host' is required")),
        Some(Value::Str(s)) => s,
        Some(_) => return Err(err("'upstream.host' must be a string")),
    };
    if host.is_empty() {
        return Err(err("'upstream.host' must not be empty"));
    }
    if host.starts_with('[') {
        return Err(err(format!(
            "'upstream.host' '{host}' is bracketed; write an IPv6 address without brackets"
        )));
    }
    let name = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !name && host.parse::<IpAddr>().is_err() {
        return Err(err(format!(
            "'upstream.host' '{host}' is not a host name or an address"
        )));
    }
    let port = u16::try_from(count(m, "upstream.", "port", false)?)
        .map_err(|_| err("'upstream.port' is above 65535"))?;
    let attribution_header = match find(m, "attribution_header") {
        None => None,
        Some(Value::Str(s)) if s.is_empty() => {
            return Err(err("'upstream.attribution_header' must not be empty"))
        }
        Some(Value::Str(s)) => Some(s.clone()),
        Some(_) => return Err(err("'upstream.attribution_header' must be a string")),
    };
    Ok(Some(ProxyUpstream {
        host: host.clone(),
        port,
        attribution_header,
    }))
}

pub fn proxy_file_from_document(v: &Value) -> Result<ProxyFile, ConfigError> {
    let Value::Map(top) = v else {
        return Err(err("expected a mapping at the top level"));
    };
    crate::reject_unknown_keys(PROXY_FILE, top, &TOP_KEYS)?;
    let listen = listen(find(top, "listen"))?;
    let kernel_socket = match find(top, "kernel_socket") {
        None => crate::default_proxy_socket_path(),
        Some(Value::Str(s)) if s.starts_with('/') => PathBuf::from(s),
        Some(Value::Str(_)) => return Err(err("'kernel_socket' is not absolute")),
        Some(_) => return Err(err("'kernel_socket' must be a string")),
    };
    let b = section(top, "bounds", &BOUNDS_KEYS)?;
    let ms = |name| count(b, "bounds.", name, false);
    let sz = |name| size(b, "bounds.", name);
    let bounds = ProxyBounds {
        head_read_ms: ms("head_read_ms")?,
        head_max_bytes: sz("head_max_bytes")?,
        head_max_count: sz("head_max_count")?,
        decide_ms: ms("decide_ms")?,
        challenges: u32::try_from(count(b, "bounds.", "challenges", true)?)
            .map_err(|_| err("'bounds.challenges' is too large"))?,
        resolve_ms: ms("resolve_ms")?,
        connect_ms: ms("connect_ms")?,
        chain_ms: ms("chain_ms")?,
        upstream_head_ms: ms("upstream_head_ms")?,
        idle_ms: ms("idle_ms")?,
        stall_ms: ms("stall_ms")?,
        lifetime_ms: ms("lifetime_ms")?,
        drain_ms: ms("drain_ms")?,
        copy_buffer: sz("copy_buffer")?,
        linger_ms: ms("linger_ms")?,
        lingering: sz("lingering")?,
    };
    let c = section(top, "capacity", &CAPACITY_KEYS)?;
    let cap = |name| size(c, "capacity.", name);
    let capacity = ProxyCapacity {
        peer_total: cap("peer_total")?,
        per_peer_ip: cap("per_peer_ip")?,
        total: cap("total")?,
        per_subject: cap("per_subject")?,
    };
    let proc_net_max_bytes = size(top, "", "proc_net_max_bytes")?;
    Ok(ProxyFile {
        listen,
        kernel_socket,
        bounds,
        capacity,
        proc_net_max_bytes,
        upstream: upstream(find(top, "upstream"))?,
    })
}

/// Read `proxy.yaml` through `maknae-io`: root-owned and not group- or other-writable.
pub fn load_proxy_file(path: &Path) -> Result<ProxyFile, ConfigError> {
    proxy_file_from_document(&crate::load_root_file(path)?)
}

/// Where the proxy logs in for its plane leaf (#875), and the facts of that leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPlane {
    pub vault_addr: String,
    pub plane: crate::EgressPlane,
}

pub fn proxy_plane_from_document(v: &Value) -> Result<ProxyPlane, ConfigError> {
    let refuse = ConfigError::InvalidProxyPlane;
    let Value::Map(m) = v else {
        return Err(refuse("expected a mapping at the top level".into()));
    };
    let section = format!("proxy/{PROXY_PLANE_FILE}");
    crate::reject_unknown_keys(&section, m, &["vault"])?;
    let Some((_, Value::Map(vm))) = m.iter().find(|(k, _)| k == "vault") else {
        return Err(refuse("'vault' is required and must be a mapping".into()));
    };
    crate::reject_unknown_keys(&format!("{section}/vault"), vm, &crate::bounds::VAULT_KEYS)?;
    Ok(ProxyPlane {
        vault_addr: crate::bounds::vault_addr_in(vm, refuse)?,
        plane: crate::bounds::plane_in(vm, refuse)?,
    })
}

/// Read `plane.yaml` through `maknae-io`: root-owned and not group- or other-writable.
pub fn load_proxy_plane(path: &Path) -> Result<ProxyPlane, ConfigError> {
    proxy_plane_from_document(&crate::load_root_file(path)?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    const BOUNDS: [(&str, u64); 16] = [
        ("head_read_ms", 11),
        ("head_max_bytes", 12),
        ("head_max_count", 13),
        ("decide_ms", 14),
        ("challenges", 15),
        ("resolve_ms", 16),
        ("connect_ms", 17),
        ("chain_ms", 18),
        ("upstream_head_ms", 19),
        ("idle_ms", 20),
        ("stall_ms", 21),
        ("lifetime_ms", 22),
        ("drain_ms", 23),
        ("copy_buffer", 24),
        ("linger_ms", 25),
        ("lingering", 26),
    ];

    fn yaml(listen: &str, bounds: &[(&str, u64)], extra: &str) -> String {
        let mut s = format!("listen: {listen}\nkernel_socket: /run/x/proxy.sock\nbounds:\n");
        for (k, v) in bounds {
            s.push_str(&format!("  {k}: {v}\n"));
        }
        s.push_str(
            "capacity:\n  peer_total: 31\n  per_peer_ip: 32\n  total: 33\n  per_subject: 34\n",
        );
        s.push_str("proc_net_max_bytes: 35\n");
        s.push_str(extra);
        s
    }

    fn good() -> String {
        yaml("[\"127.0.0.1:3128\", \"[::1]:3128\"]", &BOUNDS, "")
    }

    fn parse(text: &str) -> Result<ProxyFile, ConfigError> {
        proxy_file_from_document(&crate::load_str(text).unwrap())
    }

    fn reason(r: Result<ProxyFile, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidProxyFile(m)) => m,
            other => panic!("expected InvalidProxyFile, got {other:?}"),
        }
    }

    #[test]
    fn proxy_path_is_absolute_and_under_etc_maknae() {
        assert_eq!(
            Path::new(PROXY_PATH),
            Path::new("/etc/maknae").join(PROXY_FILE)
        );
    }

    #[test]
    fn a_complete_file_parses_every_value_to_its_own_field() {
        let f = parse(&good()).unwrap();
        assert_eq!(
            f.listen,
            vec![
                "127.0.0.1:3128".parse::<SocketAddr>().unwrap(),
                "[::1]:3128".parse().unwrap()
            ]
        );
        assert_eq!(f.kernel_socket, PathBuf::from("/run/x/proxy.sock"));
        assert_eq!(
            f.bounds,
            ProxyBounds {
                head_read_ms: 11,
                head_max_bytes: 12,
                head_max_count: 13,
                decide_ms: 14,
                challenges: 15,
                resolve_ms: 16,
                connect_ms: 17,
                chain_ms: 18,
                upstream_head_ms: 19,
                idle_ms: 20,
                stall_ms: 21,
                lifetime_ms: 22,
                drain_ms: 23,
                copy_buffer: 24,
                linger_ms: 25,
                lingering: 26,
            }
        );
        assert_eq!(
            f.capacity,
            ProxyCapacity {
                peer_total: 31,
                per_peer_ip: 32,
                total: 33,
                per_subject: 34
            }
        );
        assert_eq!(f.proc_net_max_bytes, 35);
        assert_eq!(f.upstream, None);
    }

    #[test]
    fn each_bound_missing_is_refused_by_name() {
        for (name, _) in BOUNDS {
            let rest: Vec<_> = BOUNDS.iter().copied().filter(|(k, _)| *k != name).collect();
            let m = reason(parse(&yaml("[\"127.0.0.1:1\"]", &rest, "")));
            assert_eq!(m, format!("'bounds.{name}' is required"));
        }
    }

    #[test]
    fn each_capacity_and_the_proc_cap_missing_is_refused_by_name() {
        let base = good();
        for name in ["peer_total", "per_peer_ip", "total", "per_subject"] {
            let text: String = base
                .lines()
                .filter(|l| !l.trim_start().starts_with(&format!("{name}:")))
                .map(|l| format!("{l}\n"))
                .collect();
            assert_eq!(
                reason(parse(&text)),
                format!("'capacity.{name}' is required")
            );
        }
        let text: String = base
            .lines()
            .filter(|l| !l.starts_with("proc_net_max_bytes"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(reason(parse(&text)), "'proc_net_max_bytes' is required");
        for gone in ["bounds", "capacity"] {
            let mut skipping = false;
            let text: String = base
                .lines()
                .filter(|l| {
                    if *l == format!("{gone}:") {
                        skipping = true;
                        return false;
                    }
                    if skipping && l.starts_with(' ') {
                        return false;
                    }
                    skipping = false;
                    true
                })
                .map(|l| format!("{l}\n"))
                .collect();
            assert!(!text.contains(&format!("{gone}:")), "{gone}");
            assert_eq!(reason(parse(&text)), format!("'{gone}' is required"));
        }
        let no_listen: String = base.lines().skip(1).map(|l| format!("{l}\n")).collect();
        assert_eq!(reason(parse(&no_listen)), "'listen' is required");
    }

    #[test]
    fn a_zero_is_refused_everywhere_but_challenges() {
        for (name, _) in BOUNDS {
            let set: Vec<_> = BOUNDS
                .iter()
                .map(|&(k, v)| (k, if k == name { 0 } else { v }))
                .collect();
            let r = parse(&yaml("[\"127.0.0.1:1\"]", &set, ""));
            if name == "challenges" {
                assert_eq!(r.unwrap().bounds.challenges, 0);
            } else {
                assert_eq!(reason(r), format!("'bounds.{name}' must not be zero"));
            }
        }
        for (key, path) in [
            ("peer_total: 31", "capacity.peer_total"),
            ("per_peer_ip: 32", "capacity.per_peer_ip"),
            ("total: 33", "capacity.total"),
            ("per_subject: 34", "capacity.per_subject"),
            ("proc_net_max_bytes: 35", "proc_net_max_bytes"),
        ] {
            let zero = key.split(':').next().unwrap().to_string() + ": 0";
            let m = reason(parse(&good().replace(key, &zero)));
            assert_eq!(m, format!("'{path}' must not be zero"));
        }
    }

    #[test]
    fn a_negative_or_non_integer_count_is_refused() {
        let m = reason(parse(&good().replace("idle_ms: 20", "idle_ms: -1")));
        assert_eq!(m, "'bounds.idle_ms' must not be negative");
        for bad in ["\"20\"", "2.5", "true"] {
            let m = reason(parse(
                &good().replace("idle_ms: 20", &format!("idle_ms: {bad}")),
            ));
            assert_eq!(m, "'bounds.idle_ms' must be an integer");
        }
        let m = reason(parse(
            &good().replace("challenges: 15", "challenges: 4294967296"),
        ));
        assert_eq!(m, "'bounds.challenges' is too large");
    }

    #[test]
    fn listen_admits_only_the_two_loopback_addresses_with_a_port() {
        for ok in ["[\"127.0.0.1:8080\"]", "[\"[::1]:8080\"]"] {
            assert_eq!(parse(&yaml(ok, &BOUNDS, "")).unwrap().listen.len(), 1);
        }
        let not_loopback = "is not loopback; only 127.0.0.1 and ::1 are admitted";
        for (bad, expected) in [
            (
                "[\"0.0.0.0:8080\"]",
                format!("'listen' entry '0.0.0.0:8080' {not_loopback}"),
            ),
            (
                "[\"[::]:8080\"]",
                format!("'listen' entry '[::]:8080' {not_loopback}"),
            ),
            (
                "[\"10.0.0.1:8080\"]",
                format!("'listen' entry '10.0.0.1:8080' {not_loopback}"),
            ),
            (
                "[\"127.0.0.2:8080\"]",
                format!("'listen' entry '127.0.0.2:8080' {not_loopback}"),
            ),
            (
                "[\"[::ffff:127.0.0.1]:8080\"]",
                format!("'listen' entry '[::ffff:127.0.0.1]:8080' {not_loopback}"),
            ),
            (
                "[\"localhost:8080\"]",
                "'listen' entry 'localhost:8080' is not 'address:port'".into(),
            ),
            (
                "[\"127.0.0.1\"]",
                "'listen' entry '127.0.0.1' is not 'address:port'".into(),
            ),
            (
                "[\"127.0.0.1:0\"]",
                "'listen' entry '127.0.0.1:0' has port 0".into(),
            ),
            (
                "[\"[::1]:0\"]",
                "'listen' entry '[::1]:0' has port 0".into(),
            ),
            (
                "[\"127.0.0.1:1\", \"127.0.0.1:1\"]",
                "'listen' entry '127.0.0.1:1' is repeated".into(),
            ),
            (
                "[\"127.0.0.1:1\", \"10.0.0.1:1\"]",
                format!("'listen' entry '10.0.0.1:1' {not_loopback}"),
            ),
            ("[]", "'listen' must name at least one address".into()),
            (
                "\"127.0.0.1:8080\"",
                "'listen' must be a list of 'address:port' strings".into(),
            ),
            ("[8080]", "'listen' entries must be strings".into()),
        ] {
            assert_eq!(reason(parse(&yaml(bad, &BOUNDS, ""))), expected, "{bad}");
        }
    }

    #[test]
    fn an_unknown_key_at_any_level_is_refused() {
        for text in [
            good() + "attribution: x\n",
            good().replace("  idle_ms: 20\n", "  idle_ms: 20\n  zzz: 1\n"),
            good().replace("  total: 33\n", "  total: 33\n  zzz: 1\n"),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(matches!(e, ConfigError::UnknownKey { .. }), "{e:?}");
        }
    }

    #[test]
    fn no_upstream_key_means_none() {
        assert_eq!(parse(&good()).unwrap().upstream, None);
    }

    #[test]
    fn an_upstream_parses_with_and_without_an_attribution_header() {
        let with = parse(&(good()
            + "upstream:\n  host: proxy.corp.example\n  port: 3128\n  attribution_header: X-Maknae-Attribution\n"))
        .unwrap();
        assert_eq!(
            with.upstream,
            Some(ProxyUpstream {
                host: "proxy.corp.example".into(),
                port: 3128,
                attribution_header: Some("X-Maknae-Attribution".into()),
            })
        );
        for (host, port) in [("10.1.2.3", 8080), ("2001:db8::3", 65535)] {
            let f = parse(&(good() + &format!("upstream: {{ host: \"{host}\", port: {port} }}\n")))
                .unwrap();
            assert_eq!(
                f.upstream,
                Some(ProxyUpstream {
                    host: host.into(),
                    port,
                    attribution_header: None,
                })
            );
        }
    }

    #[test]
    fn an_upstream_refuses_an_unknown_key_a_zero_port_an_empty_host_and_a_bracketed_address() {
        let e = parse(&(good() + "upstream: { host: up, port: 1, basic: x }\n")).unwrap_err();
        assert_eq!(
            e,
            ConfigError::UnknownKey {
                section: "proxy.yaml/upstream".into(),
                key: "basic".into()
            }
        );
        for (upstream, expected) in [
            ("{ host: up, port: 0 }", "'upstream.port' must not be zero"),
            ("{ host: up, port: 65536 }", "'upstream.port' is above 65535"),
            ("{ host: up, port: -1 }", "'upstream.port' must not be negative"),
            ("{ host: up }", "'upstream.port' is required"),
            ("{ port: 1 }", "'upstream.host' is required"),
            ("{ host: \"\", port: 1 }", "'upstream.host' must not be empty"),
            ("{ host: 7, port: 1 }", "'upstream.host' must be a string"),
            (
                "{ host: \"[2001:db8::3]\", port: 1 }",
                "'upstream.host' '[2001:db8::3]' is bracketed; write an IPv6 address without brackets",
            ),
            (
                "{ host: \"up:3128\", port: 1 }",
                "'upstream.host' 'up:3128' is not a host name or an address",
            ),
            (
                "{ host: \"up proxy\", port: 1 }",
                "'upstream.host' 'up proxy' is not a host name or an address",
            ),
            (
                "{ host: up, port: 1, attribution_header: \"\" }",
                "'upstream.attribution_header' must not be empty",
            ),
            (
                "{ host: up, port: 1, attribution_header: 7 }",
                "'upstream.attribution_header' must be a string",
            ),
            ("[]", "'upstream' must be a mapping"),
        ] {
            let text = good() + &format!("upstream: {upstream}\n");
            assert_eq!(reason(parse(&text)), expected, "{upstream}");
        }
    }

    #[test]
    fn the_document_and_its_sections_must_be_mappings() {
        let e = proxy_file_from_document(&Value::Seq(vec![])).unwrap_err();
        assert_eq!(e, err("expected a mapping at the top level"));
        for key in ["bounds", "capacity"] {
            let Value::Map(mut top) = crate::load_str(&good()).unwrap() else {
                unreachable!()
            };
            top.iter_mut().find(|(k, _)| k == key).unwrap().1 = Value::Int(1);
            let m = reason(proxy_file_from_document(&Value::Map(top)));
            assert_eq!(m, format!("'{key}' must be a mapping"));
        }
    }

    #[test]
    fn kernel_socket_defaults_to_the_proxy_section_default_and_must_be_absolute() {
        let without = good().replace("kernel_socket: /run/x/proxy.sock\n", "");
        assert_eq!(
            parse(&without).unwrap().kernel_socket,
            crate::default_proxy_socket_path()
        );
        let rel = good().replace("/run/x/proxy.sock", "proxy.sock");
        assert_eq!(reason(parse(&rel)), "'kernel_socket' is not absolute");
        let num = good().replace("/run/x/proxy.sock", "7");
        assert_eq!(reason(parse(&num)), "'kernel_socket' must be a string");
    }

    #[test]
    fn the_file_is_loaded_through_the_root_owned_reader() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("maknae_proxy_file_{}", std::process::id()));
        std::fs::write(&p, good()).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let root = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&p).unwrap().uid() == 0
        };
        if root {
            assert_eq!(load_proxy_file(&p).unwrap(), parse(&good()).unwrap());
        }
        crate::tests::test_owner::hand_to_nobody_when_root(&[&p]);
        let refused = load_proxy_file(&p);
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(&refused, Err(ConfigError::Io(m)) if m.contains("require 0")),
            "{refused:?}"
        );
    }

    const PLANE: &str = "vault:\n  addr: https://vault.example:8200\n  trust_domain: dev-01\n  pki_int_mount: pki-int\n  plane_key: ml-dsa-87\n  approle_mount: maknae-proxy-approle\n";

    fn plane(text: &str) -> Result<ProxyPlane, ConfigError> {
        proxy_plane_from_document(&crate::load_str(text).unwrap())
    }

    fn plane_reason(r: Result<ProxyPlane, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidProxyPlane(m)) => m,
            other => panic!("expected InvalidProxyPlane, got {other:?}"),
        }
    }

    #[test]
    fn the_plane_file_requires_every_fact() {
        assert_eq!(
            plane(PLANE).unwrap(),
            ProxyPlane {
                vault_addr: "https://vault.example:8200".into(),
                plane: crate::EgressPlane {
                    trust_domain: "dev-01".into(),
                    pki_int_mount: "pki-int".into(),
                    plane_key: "ml-dsa-87".into(),
                    approle_mount: "maknae-proxy-approle".into(),
                },
            }
        );
        for fact in [
            "addr",
            "trust_domain",
            "pki_int_mount",
            "plane_key",
            "approle_mount",
        ] {
            let without: String = PLANE
                .lines()
                .filter(|l| !l.trim_start().starts_with(&format!("{fact}:")))
                .map(|l| format!("{l}\n"))
                .collect();
            let why = plane_reason(plane(&without));
            assert!(
                why.starts_with(&format!("'vault.{fact}' is required")),
                "{fact}: {why}"
            );
        }
        for (bad, key) in [
            (
                "addr: https://vault.example:8200",
                "addr: \"https://v :8200\"",
            ),
            ("trust_domain: dev-01", "trust_domain: \"dev 01\""),
            ("pki_int_mount: pki-int", "pki_int_mount: \"/pki\""),
        ] {
            let why = plane_reason(plane(&PLANE.replace(bad, key)));
            assert!(why.starts_with("'vault."), "{key}: {why}");
        }
        assert_eq!(
            plane_reason(plane("{}\n")),
            "'vault' is required and must be a mapping"
        );
        assert_eq!(
            plane_reason(plane("vault: https://vault.example:8200\n")),
            "'vault' is required and must be a mapping"
        );
        assert_eq!(
            plane_reason(plane("- vault\n")),
            "expected a mapping at the top level"
        );
        assert_eq!(
            ConfigError::InvalidProxyPlane("x".into()).to_string(),
            "proxy/plane.yaml: x"
        );
    }

    #[test]
    fn an_unknown_key_in_the_plane_file_is_refused() {
        for (text, section, key) in [
            (
                format!("{PLANE}secret_id: s\n"),
                "proxy/plane.yaml",
                "secret_id",
            ),
            (
                format!("{PLANE}  token: t\n"),
                "proxy/plane.yaml/vault",
                "token",
            ),
        ] {
            assert_eq!(
                plane(&text),
                Err(ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into(),
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn the_plane_file_is_loaded_through_the_root_owned_reader() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("maknae_proxy_plane_{}", std::process::id()));
        std::fs::write(&p, PLANE).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let root = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&p).unwrap().uid() == 0
        };
        if root {
            assert_eq!(load_proxy_plane(&p).unwrap(), plane(PLANE).unwrap());
        }
        crate::tests::test_owner::hand_to_nobody_when_root(&[&p]);
        let refused = load_proxy_plane(&p);
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(&refused, Err(ConfigError::Io(m)) if m.contains("require 0")),
            "{refused:?}"
        );
    }
}
