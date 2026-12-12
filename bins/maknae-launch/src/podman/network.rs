//! The per-launch internal network a proxied tool joins, and the relay on its gateway that
//! forwards to maknae-proxy (#808).
use crate::relay;
use maknae_io::program::Program;
use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

pub const RELAY_PORT: u16 = 9798;
pub const HOST_LOOPBACK_GUEST: Ipv4Addr = Ipv4Addr::new(169, 254, 1, 3);
pub const RELAY_CGROUP: &str = "relay";
pub const PASTA_CGROUP: &str = "pasta";
/// Below the launch's run root.
pub const PASTA_PID: &str = "networks/rootless-netns/rootless-netns-conn.pid";
pub const PASTA_COMMS: [&str; 2] = ["pasta", "pasta.avx2"];
pub const READY_WITHIN: Duration = Duration::from_secs(5);
pub const SUBNET: &str = "{{(index .Subnets 0).Subnet}}";
pub const GATEWAY: &str = "{{(index .Subnets 0).Gateway}}";

const PREFIX: &str = "maknae-";

pub fn network_name(invocation_hex: &str) -> String {
    format!("{PREFIX}{invocation_hex}")
}

pub fn is_network_name(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|hex| {
        !hex.is_empty() && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocated {
    pub subnet: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

/// Podman gives an internal network a gateway only when the subnet is named, so the first
/// create has Podman choose a free subnet and the second names its first host as the gateway.
pub fn create_args(name: &str, allocated: Option<&Allocated>) -> Vec<String> {
    let mut args: Vec<String> = [
        "network",
        "create",
        "--internal",
        "--disable-dns",
        "--ipv6=false",
    ]
    .map(String::from)
    .into();
    if let Some(a) = allocated {
        args.push(format!("--subnet={}/{}", a.subnet, a.prefix));
        args.push(format!("--gateway={}", a.gateway));
    }
    args.push(name.to_owned());
    args
}

pub fn inspect_args(name: &str, format: &str) -> Vec<String> {
    ["network", "inspect", "--format", format, name]
        .map(String::from)
        .into()
}

pub fn remove_args(name: &str) -> Vec<String> {
    ["network", "rm", "--force", name].map(String::from).into()
}

fn line(stdout: &[u8]) -> Option<&str> {
    std::str::from_utf8(stdout).ok()?.strip_suffix('\n')
}

/// The subnet Podman chose, which must be an IPv4 network with room for a gateway and a
/// container.
pub fn allocated(stdout: &[u8]) -> Option<Allocated> {
    let text = line(stdout)?;
    let (subnet, prefix) = text.split_once('/')?;
    let subnet: Ipv4Addr = subnet.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if !(8..=30).contains(&prefix) {
        return None;
    }
    let canonical = format!("{subnet}/{prefix}") == text;
    let network = u32::from(subnet) & (u32::MAX >> prefix) == 0;
    if !canonical || !network {
        return None;
    }
    Some(Allocated {
        subnet,
        prefix,
        gateway: Ipv4Addr::from(u32::from(subnet) + 1),
    })
}

pub fn gateway_is(stdout: &[u8], gateway: Ipv4Addr) -> bool {
    line(stdout) == Some(gateway.to_string().as_str())
}

/// `podman unshare --rootless-netns` puts the relay in the namespace the network's bridge is
/// in; it moves itself into `cgroup` before it binds.
pub fn relay_args(gateway: Ipv4Addr, proxy_port: u16, cgroup: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "unshare".into(),
        "--rootless-netns".into(),
        Program::MaknaeLaunch.path().into(),
        relay::SUBCOMMAND.into(),
    ];
    for (flag, value) in [
        (
            relay::LISTEN,
            SocketAddrV4::new(gateway, RELAY_PORT).to_string(),
        ),
        (
            relay::UPSTREAM,
            SocketAddrV4::new(HOST_LOOPBACK_GUEST, proxy_port).to_string(),
        ),
        (relay::CGROUP, cgroup.to_owned()),
    ] {
        args.push(flag.into());
        args.push(value.into());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_listens_on_9798() {
        assert_eq!(RELAY_PORT, 9798);
    }

    #[test]
    fn the_network_is_named_for_the_invocation() {
        assert_eq!(
            network_name("00112233445566778899aabbccddeeff"),
            "maknae-00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn only_a_launch_network_name_is_one() {
        assert!(is_network_name(&network_name("00ff")));
        for bad in [
            "maknae-",
            "maknae-0G",
            "maknae-00FF",
            "host",
            "none",
            "pasta",
            "maknae-00/x",
            "xmaknae-00",
        ] {
            assert!(!is_network_name(bad), "{bad}");
        }
    }

    #[test]
    fn the_network_is_internal_without_dns_or_ipv6() {
        assert_eq!(
            create_args("maknae-01", None),
            [
                "network",
                "create",
                "--internal",
                "--disable-dns",
                "--ipv6=false",
                "maknae-01"
            ]
        );
        let a = allocated(b"10.89.3.0/24\n").unwrap();
        assert_eq!(
            create_args("maknae-01", Some(&a)),
            [
                "network",
                "create",
                "--internal",
                "--disable-dns",
                "--ipv6=false",
                "--subnet=10.89.3.0/24",
                "--gateway=10.89.3.1",
                "maknae-01"
            ]
        );
        assert_eq!(
            inspect_args("maknae-01", GATEWAY),
            [
                "network",
                "inspect",
                "--format",
                "{{(index .Subnets 0).Gateway}}",
                "maknae-01"
            ]
        );
        assert_eq!(
            remove_args("maknae-01"),
            ["network", "rm", "--force", "maknae-01"]
        );
    }

    #[test]
    fn the_gateway_is_the_first_host_of_the_chosen_subnet() {
        assert_eq!(
            allocated(b"10.89.0.0/24\n"),
            Some(Allocated {
                subnet: Ipv4Addr::new(10, 89, 0, 0),
                prefix: 24,
                gateway: Ipv4Addr::new(10, 89, 0, 1),
            })
        );
        assert_eq!(
            allocated(b"172.16.4.0/30\n").map(|a| a.gateway),
            Some(Ipv4Addr::new(172, 16, 4, 1))
        );
        for bad in [
            &b""[..],
            b"<nil>\n",
            b"10.89.0.0/24",
            b"10.89.0.1/24\n",
            b"10.89.0.0/31\n",
            b"10.89.0.0/32\n",
            b"10.89.0.0/33\n",
            b"0.0.0.0/32\n",
            b"0.0.0.0/33\n",
            b"0.0.0.0/255\n",
            b"10.0.0.0/7\n",
            b"10.89.0.0/024\n",
            b"010.89.0.0/24\n",
            b"fd00::/64\n",
            b"10.89.0.0\n",
            b"10.89.0.0/24\n10.89.1.0/24\n",
            b" 10.89.0.0/24\n",
        ] {
            assert_eq!(allocated(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(gateway_is(b"10.89.0.1\n", Ipv4Addr::new(10, 89, 0, 1)));
        for bad in [&b"<nil>\n"[..], b"10.89.0.2\n", b"10.89.0.1", b""] {
            assert!(!gateway_is(bad, Ipv4Addr::new(10, 89, 0, 1)));
        }
    }

    #[test]
    fn the_relay_listens_on_the_gateway_and_reaches_the_proxy_through_pasta() {
        let args = relay_args(
            Ipv4Addr::new(10, 89, 0, 1),
            9797,
            "/user.slice/maknae-l-01/relay",
        );
        assert_eq!(
            args,
            [
                "unshare",
                "--rootless-netns",
                "/usr/bin/maknae-launch",
                "relay",
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/user.slice/maknae-l-01/relay"
            ]
        );
        let parsed =
            relay::parse_args(args[4..].iter().map(|a| a.to_str().unwrap().to_owned())).unwrap();
        assert_eq!(
            parsed.upstream,
            SocketAddrV4::new(HOST_LOOPBACK_GUEST, 9797)
        );
    }
}
