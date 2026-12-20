//! The signed address of maknae-proxy, the check that its listener is `_maknae-proxy`'s before
//! a launch's identities are sent there, and the proxy URL a pull carries (#808).
use crate::target::TargetError;
use maknae_io::credential::PROXY_USER;
use maknae_io::Zeroizing;
use maknae_proto::component::RuntimeStep;
use maknae_proto::{WireAttr, WireObligation};
use maknae_security::tool_launch;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

pub fn signed_proxy(signed: &WireObligation) -> Result<SocketAddrV4, TargetError> {
    let Some(WireAttr::Str(text)) = signed.params.get(tool_launch::PROXY_ADDRESS) else {
        return Err(TargetError::Render);
    };
    let addr: SocketAddrV4 = text.parse().map_err(|_| TargetError::Render)?;
    let canonical = addr.to_string() == *text;
    match *addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0 && canonical {
        true => Ok(addr),
        false => Err(TargetError::Render),
    }
}

pub fn check_listener(
    addr: SocketAddrV4,
    owner: fn(SocketAddr) -> io::Result<u32>,
    proxy_uid: u32,
) -> Result<(), TargetError> {
    match owner(SocketAddr::V4(addr)) {
        Ok(uid) if uid == proxy_uid => Ok(()),
        _ => Err(TargetError::runtime(RuntimeStep::Proxy)),
    }
}

pub fn proxy_url(proxy: SocketAddrV4, identity: &[u8]) -> Result<Zeroizing<String>, TargetError> {
    if identity.is_empty() || !identity.iter().all(u8::is_ascii_hexdigit) {
        return Err(TargetError::Placement);
    }
    let host = proxy.to_string();
    const SCHEME: &str = "http://";
    let mut url = Zeroizing::new(String::with_capacity(
        SCHEME.len() + PROXY_USER.len() + 1 + identity.len() + 1 + host.len(),
    ));
    url.push_str(SCHEME);
    url.push_str(PROXY_USER);
    url.push(':');
    url.extend(identity.iter().copied().map(char::from));
    url.push('@');
    url.push_str(&host);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    const IDENTITY: &[u8] = b"0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd08080002";

    fn signed(address: Option<WireAttr>) -> WireObligation {
        let mut params = BTreeMap::new();
        if let Some(a) = address {
            params.insert(tool_launch::PROXY_ADDRESS.to_owned(), a);
        }
        WireObligation {
            id: tool_launch::ID.into(),
            params,
            signature: None,
        }
    }

    fn at(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[test]
    fn the_signed_proxy_is_ipv4_loopback_with_a_port() {
        let s = |t: &str| signed(Some(WireAttr::Str(t.into())));
        assert_eq!(signed_proxy(&s("127.0.0.1:9797")), Ok(at(9797)));
        for bad in [
            "127.0.0.1:0",
            "127.0.0.2:9797",
            "0.0.0.0:9797",
            "10.0.0.1:9797",
            "[::1]:9797",
            "localhost:9797",
            "127.0.0.1",
            "127.0.0.1:09797",
            " 127.0.0.1:9797",
            "",
        ] {
            assert_eq!(signed_proxy(&s(bad)), Err(TargetError::Render), "{bad}");
        }
        assert_eq!(signed_proxy(&signed(None)), Err(TargetError::Render));
        assert_eq!(
            signed_proxy(&signed(Some(WireAttr::Int(9797)))),
            Err(TargetError::Render)
        );
    }

    #[test]
    fn a_launch_whose_proxy_listener_is_not_maknae_proxys_is_refused_before_the_pull() {
        assert_eq!(check_listener(at(9797), |_| Ok(977), 977), Ok(()));
        assert_eq!(
            check_listener(at(9797), |_| Ok(1000), 977),
            Err(TargetError::runtime(RuntimeStep::Proxy))
        );
        assert_eq!(
            check_listener(at(9797), |_| Ok(0), 977),
            Err(TargetError::runtime(RuntimeStep::Proxy))
        );
    }

    #[test]
    fn the_listener_asked_about_is_the_signed_one() {
        fn only_9797(addr: SocketAddr) -> io::Result<u32> {
            match addr == SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9797)) {
                true => Ok(977),
                false => Ok(1),
            }
        }
        assert_eq!(check_listener(at(9797), only_9797, 977), Ok(()));
        assert_eq!(
            check_listener(at(9798), only_9797, 977),
            Err(TargetError::runtime(RuntimeStep::Proxy))
        );
    }

    #[test]
    fn a_listener_lookup_error_refuses() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let owner: fn(SocketAddr) -> io::Result<u32> = match kind {
                io::ErrorKind::NotFound => |_| Err(io::ErrorKind::NotFound.into()),
                _ => |_| Err(io::ErrorKind::PermissionDenied.into()),
            };
            assert_eq!(
                check_listener(at(9797), owner, 977),
                Err(TargetError::runtime(RuntimeStep::Proxy))
            );
        }
    }

    #[test]
    fn the_proxy_url_carries_the_identity_and_never_grows() {
        let url = proxy_url(at(9797), IDENTITY).unwrap();
        assert_eq!(
            url.as_str(),
            format!(
                "http://maknae:{}@127.0.0.1:9797",
                std::str::from_utf8(IDENTITY).unwrap()
            )
        );
        assert_eq!(url.capacity(), url.len());
        for bad in [&b""[..], b"0808:abcd", b"0808@abcd", b"zz", b"08 08"] {
            assert_eq!(
                proxy_url(at(9797), bad).map(|u| u.to_string()),
                Err(TargetError::Placement),
                "{bad:?}"
            );
        }
    }
}
