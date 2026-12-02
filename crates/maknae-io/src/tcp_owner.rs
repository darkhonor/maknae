//! Which uid owns the client end of a loopback TCP connection, from the kernel's socket tables.
use crate::{IoError, TargetRequired};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use zeroize::Zeroizing;

const TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

/// The uid of the row whose local address is `client` and whose remote address is `server`.
/// A row that does not parse is skipped, never matched.
pub fn owner_from_table(table: &str, client: SocketAddr, server: SocketAddr) -> Option<u32> {
    let (client, server) = (canonical(client), canonical(server));
    table.lines().find_map(|line| {
        let mut f = line.split_whitespace();
        let (local, remote) = (f.nth(1)?, f.next()?);
        if parse_endpoint(local)? != client || parse_endpoint(remote)? != server {
            return None;
        }
        f.nth(4)?.parse().ok()
    })
}

/// The uid owning the client end of the connection `client` -> `server`, read from
/// `/proc/net/tcp` then `/proc/net/tcp6`. Linux only; elsewhere `Unsupported`.
pub fn tcp_owner_uid(client: SocketAddr, server: SocketAddr, max_bytes: usize) -> io::Result<u32> {
    lookup_on(
        cfg!(target_os = "linux"),
        read_table,
        client,
        server,
        max_bytes,
    )
}

fn read_table(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>, IoError> {
    crate::read_kernel_attribute(path, TargetRequired::OS_DAC_REGULAR, cap)
}

fn lookup_on(
    linux: bool,
    read: impl Fn(&Path, usize) -> Result<Zeroizing<Vec<u8>>, IoError>,
    client: SocketAddr,
    server: SocketAddr,
    max_bytes: usize,
) -> io::Result<u32> {
    if !linux {
        return Err(io::ErrorKind::Unsupported.into());
    }
    lookup_with(read, client, server, max_bytes)
}

fn lookup_with(
    read: impl Fn(&Path, usize) -> Result<Zeroizing<Vec<u8>>, IoError>,
    client: SocketAddr,
    server: SocketAddr,
    max_bytes: usize,
) -> io::Result<u32> {
    for table in TABLES {
        let bytes = read(Path::new(table), max_bytes).map_err(|e| match e {
            IoError::TargetTooLarge { .. } => io::Error::other(format!(
                "{table} exceeds the {max_bytes}-byte read cap (proxy.yaml)"
            )),
            other => io::Error::other(other.to_string()),
        })?;
        let text = String::from_utf8_lossy(&bytes);
        if let Some(uid) = owner_from_table(&text, client, server) {
            return Ok(uid);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no socket-table row for the connection",
    ))
}

fn canonical(a: SocketAddr) -> (IpAddr, u16) {
    (a.ip().to_canonical(), a.port())
}

/// `HEXADDR:HEXPORT`; the address words are the kernel's native-endian dump of the in-memory bytes.
fn parse_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let w = |i: usize| word(addr.get(i * 8..i * 8 + 8)?);
            let [a, b, c, d] = [w(0)?, w(1)?, w(2)?, w(3)?];
            let mut octets = [0u8; 16];
            octets[..4].copy_from_slice(&a);
            octets[4..8].copy_from_slice(&b);
            octets[8..12].copy_from_slice(&c);
            octets[12..].copy_from_slice(&d);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some((ip.to_canonical(), port))
}

fn word(hex: &str) -> Option<[u8; 4]> {
    Some(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn row(local: &str, remote: &str, uid: u32) -> String {
        format!(
            "   0: {local} {remote} 01 00000000:00000000 00:00000000 00000000  {uid:>4}        0 12345 1 0000000000000000 20 4 30 10 -1\n"
        )
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    const CLIENT_PORT_HEX: &str = "9C40";
    const SERVER_PORT_HEX: &str = "0C38";

    fn v4_table() -> String {
        let lo = "0100007F";
        format!(
            "{HEADER}{}{}{}",
            row(&format!("{lo}:{SERVER_PORT_HEX}"), "00000000:0000", 996),
            row(
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                &format!("{lo}:{SERVER_PORT_HEX}"),
                1001
            ),
            row(
                &format!("{lo}:{SERVER_PORT_HEX}"),
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                996
            ),
        )
    }

    #[test]
    fn the_client_row_wins_over_the_servers_accepted_row_v4() {
        let got = owner_from_table(&v4_table(), sa("127.0.0.1:40000"), sa("127.0.0.1:3128"));
        assert_eq!(got, Some(1001));
    }

    #[test]
    fn the_server_row_is_not_the_client_row() {
        let got = owner_from_table(&v4_table(), sa("127.0.0.1:3128"), sa("127.0.0.1:40000"));
        assert_eq!(got, Some(996));
    }

    #[test]
    fn the_client_row_wins_over_the_servers_accepted_row_v6() {
        let lo = "00000000000000000000000001000000";
        let table = format!(
            "{HEADER}{}{}",
            row(
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                &format!("{lo}:{SERVER_PORT_HEX}"),
                1001
            ),
            row(
                &format!("{lo}:{SERVER_PORT_HEX}"),
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                996
            ),
        );
        let got = owner_from_table(&table, sa("[::1]:40000"), sa("[::1]:3128"));
        assert_eq!(got, Some(1001));
    }

    #[test]
    fn a_v4_connection_on_a_dual_stack_socket_is_found_in_the_v6_table() {
        let lo = "0000000000000000FFFF00000100007F";
        let table = format!(
            "{HEADER}{}{}",
            row(
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                &format!("{lo}:{SERVER_PORT_HEX}"),
                1001
            ),
            row(
                &format!("{lo}:{SERVER_PORT_HEX}"),
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                996
            ),
        );
        let got = owner_from_table(&table, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"));
        assert_eq!(got, Some(1001));
        let mapped = owner_from_table(
            &v4_table(),
            sa("[::ffff:127.0.0.1]:40000"),
            sa("[::ffff:127.0.0.1]:3128"),
        );
        assert_eq!(mapped, Some(1001));
    }

    #[test]
    fn a_tuple_that_differs_in_one_field_is_absent() {
        let t = v4_table();
        assert_eq!(
            owner_from_table(&t, sa("127.0.0.1:40001"), sa("127.0.0.1:3128")),
            None
        );
        assert_eq!(
            owner_from_table(&t, sa("127.0.0.1:40000"), sa("127.0.0.1:3129")),
            None
        );
        assert_eq!(
            owner_from_table(&t, sa("127.0.0.2:40000"), sa("127.0.0.1:3128")),
            None
        );
        assert_eq!(
            owner_from_table(&t, sa("127.0.0.1:40000"), sa("127.0.0.2:3128")),
            None
        );
        assert_eq!(
            owner_from_table("", sa("127.0.0.1:40000"), sa("127.0.0.1:3128")),
            None
        );
    }

    #[test]
    fn every_malformed_endpoint_shape_is_skipped() {
        let c = sa("127.0.0.1:40000");
        let s = sa("127.0.0.1:3128");
        for bad in [
            "0100007F9C40",
            "0100007F:ZZZZ",
            "0100007F:1FFFFF",
            "0100007:9C40",
            "0100007G:9C40",
            "000000000000000000000000G1000000:9C40",
            "0000000000000000000000000100000:9C40",
            "00000000000000000000000001000000000:9C40",
        ] {
            let ok = "0100007F:0C38";
            for line in [
                format!("0: {bad} {ok} 01 a b c d 1001"),
                format!("0: {ok} {bad} 01 a b c d 1001"),
            ] {
                assert_eq!(owner_from_table(&line, c, s), None, "{line}");
            }
        }
        assert_eq!(owner_from_table("0:", c, s), None);
        assert_eq!(owner_from_table("0: 0100007F:9C40", c, s), None);
        let short = "0: 0100007F:9C40 0100007F:0C38 01 a b";
        assert_eq!(owner_from_table(short, c, s), None);
    }

    #[test]
    fn a_read_failure_other_than_the_cap_is_an_error_that_is_not_not_found() {
        let read = |p: &Path, _: usize| {
            Err(IoError::Io {
                path: p.to_path_buf(),
                kind: crate::IoKind::PermissionDenied,
            })
        };
        let e = lookup_with(read, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 4096).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains("PermissionDenied"), "{e}");
    }

    #[test]
    fn a_malformed_row_is_skipped_not_matched() {
        let t = format!(
            "{HEADER}   0: 0100007F:9C40 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  notauid 0 1\n   1: ZZ:9C40 0100007F:0C38 01\n   2: 0100007F:9C40\n"
        );
        assert_eq!(
            owner_from_table(&t, sa("127.0.0.1:40000"), sa("127.0.0.1:3128")),
            None
        );
    }

    fn reader<'a>(
        tcp: &'a str,
        tcp6: Option<&'a str>,
    ) -> impl Fn(&Path, usize) -> Result<Zeroizing<Vec<u8>>, IoError> + 'a {
        move |p, _| match (p.to_str().unwrap(), tcp6) {
            ("/proc/net/tcp", _) => Ok(Zeroizing::new(tcp.as_bytes().to_vec())),
            ("/proc/net/tcp6", Some(t)) => Ok(Zeroizing::new(t.as_bytes().to_vec())),
            _ => Err(IoError::TargetTooLarge {
                path: p.to_path_buf(),
                limit: 7,
                actual: 9,
            }),
        }
    }

    #[test]
    fn the_lookup_returns_the_clients_uid_from_the_first_table_that_has_it() {
        let got = lookup_with(
            reader(&v4_table(), None),
            sa("127.0.0.1:40000"),
            sa("127.0.0.1:3128"),
            4096,
        );
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn the_lookup_falls_through_to_the_v6_table() {
        let lo = "00000000000000000000000001000000";
        let t6 = format!(
            "{HEADER}{}",
            row(
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                &format!("{lo}:{SERVER_PORT_HEX}"),
                1001
            )
        );
        let got = lookup_with(
            reader(HEADER, Some(&t6)),
            sa("[::1]:40000"),
            sa("[::1]:3128"),
            4096,
        );
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn no_row_in_either_table_is_not_found() {
        let e = lookup_with(
            reader(HEADER, Some(HEADER)),
            sa("127.0.0.1:40000"),
            sa("127.0.0.1:3128"),
            4096,
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_table_over_the_cap_is_an_error_naming_the_cap() {
        let e = lookup_with(
            reader(&v4_table(), None),
            sa("[::1]:40000"),
            sa("[::1]:3128"),
            4096,
        )
        .unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains("4096"), "{e}");
    }

    #[test]
    fn the_reader_is_asked_for_each_table_with_the_cap() {
        let seen = std::cell::RefCell::new(Vec::new());
        let read = |p: &Path, cap: usize| {
            seen.borrow_mut().push((p.to_path_buf(), cap));
            Ok(Zeroizing::new(HEADER.as_bytes().to_vec()))
        };
        let _ = lookup_with(read, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 77);
        assert_eq!(
            *seen.borrow(),
            vec![
                (Path::new("/proc/net/tcp").to_path_buf(), 77),
                (Path::new("/proc/net/tcp6").to_path_buf(), 77)
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_loopback_connection_is_attributed_to_its_owner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(server).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let me = nix::unistd::getuid().as_raw();
        let got = tcp_owner_uid(client.local_addr().unwrap(), server, 1 << 20).unwrap();
        assert_eq!(got, me);
        let absent = tcp_owner_uid(sa("127.0.0.1:1"), server, 1 << 20).unwrap_err();
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        let capped = tcp_owner_uid(client.local_addr().unwrap(), server, 1).unwrap_err();
        assert!(capped.to_string().contains("1-byte"), "{capped}");
    }

    /// A socket's owner is the fsuid of the thread that created it; glibc applies `setfsuid`
    /// to the calling thread only.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root: run with --ignored on a Linux host"]
    fn a_connection_from_another_uid_is_attributed_to_the_client() {
        use nix::unistd::{getuid, setfsuid, Uid};
        assert!(getuid().is_root(), "run as root");
        let nobody = 65534;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            setfsuid(Uid::from_raw(nobody));
            std::net::TcpStream::connect(server).unwrap()
        })
        .join()
        .unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let got = tcp_owner_uid(client.local_addr().unwrap(), server, 1 << 20).unwrap();
        assert_eq!(got, nobody);
        let server_side = tcp_owner_uid(server, accepted.peer_addr().unwrap(), 1 << 20);
        assert_eq!(server_side.unwrap(), 0);
    }

    #[test]
    fn only_linux_reads_a_socket_table() {
        let hits = std::cell::Cell::new(0);
        let read = |_: &Path, _: usize| {
            hits.set(hits.get() + 1);
            Ok(Zeroizing::new(v4_table().into_bytes()))
        };
        let (c, s) = (sa("127.0.0.1:40000"), sa("127.0.0.1:3128"));
        let off = lookup_on(false, read, c, s, 4096).unwrap_err();
        assert_eq!(off.kind(), io::ErrorKind::Unsupported);
        assert_eq!(hits.get(), 0);
        assert_eq!(lookup_on(true, read, c, s, 4096).unwrap(), 1001);
        assert_eq!(hits.get(), 1);
    }

    #[test]
    fn the_table_reader_refuses_a_file_that_is_not_there() {
        let e = read_table(Path::new("/nonexistent/maknae/tcp"), 4096).unwrap_err();
        assert!(matches!(e, IoError::Io { .. }), "{e:?}");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_lookup_is_unsupported() {
        let e = tcp_owner_uid(sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 4096).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }
}
