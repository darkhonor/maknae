//! Which uid owns the client end of a loopback TCP connection, from the kernel's socket tables.
use crate::anchor::{open_kernel_attribute, KernelAttribute};
use crate::{IoError, IoKind, TargetRequired};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use zeroize::Zeroizing;

const TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];
const LISTEN: &str = "0A";
const ROW_BUFFER_BYTES: usize = 4096;
pub const LISTENER_TABLE_MAX_BYTES: usize = 8 << 20;

type Endpoint = (IpAddr, u16);

/// The uid of the row whose local address is `client` and whose remote address is `server`.
/// A row that does not parse is skipped, never matched.
pub fn owner_from_table(table: &str, client: SocketAddr, server: SocketAddr) -> Option<u32> {
    let (client, server) = (canonical(client), canonical(server));
    table
        .lines()
        .find_map(|line| owner_row(line, client, server))
}

fn owner_row(line: &str, client: Endpoint, server: Endpoint) -> Option<u32> {
    let mut f = line.split_whitespace();
    let (local, remote) = (f.nth(1)?, f.next()?);
    if parse_endpoint(local)? != client || parse_endpoint(remote)? != server {
        return None;
    }
    f.nth(4)?.parse().ok()
}

/// The uid of every LISTEN row a connection to `addr` could reach: the exact address, `::` (which
/// may be dual-stack), or `0.0.0.0` for an IPv4 `addr`, on its port. No row, or rows of more than one uid, is `None`.
pub fn listener_from_table(table: &str, addr: SocketAddr) -> Option<u32> {
    table
        .lines()
        .filter_map(|line| listener_row(line, addr))
        .fold(None, one_owner)?
        .ok()
}

fn one_owner(seen: Option<Result<u32, ()>>, uid: u32) -> Option<Result<u32, ()>> {
    Some(match seen {
        None => Ok(uid),
        Some(Ok(prior)) if prior == uid => Ok(uid),
        _ => Err(()),
    })
}

fn listener_row(line: &str, addr: SocketAddr) -> Option<u32> {
    let (ip, port) = canonical(addr);
    let mut f = line.split_whitespace();
    let (local, state) = (parse_endpoint(f.nth(1)?)?, f.nth(1)?);
    let wildcard = local.0.is_unspecified() && (local.0.is_ipv6() || ip.is_ipv4());
    let reaches = local.1 == port && (local.0 == ip || wildcard);
    if !reaches || state != LISTEN {
        return None;
    }
    f.nth(3)?.parse().ok()
}

enum Scan<T> {
    Found(T),
    End,
    Capped,
}

/// Feeds each complete row of `src` to `row` until it returns `Some`, the table ends, or
/// `max_bytes` have been read. A row longer than the fixed buffer is skipped.
fn scan<T>(
    src: &mut impl Read,
    max_bytes: usize,
    mut row: impl FnMut(&str) -> Option<T>,
) -> io::Result<Scan<T>> {
    let mut buf = Zeroizing::new(vec![0u8; ROW_BUFFER_BYTES]);
    let (mut start, mut end, mut total, mut overlong) = (0, 0, 0, false);
    loop {
        buf.copy_within(start..end, 0);
        (end, start) = (end - start, 0);
        if end == buf.len() {
            (end, overlong) = (0, true);
        }
        let room = (buf.len() - end).min(max_bytes - total);
        let eof = if room == 0 {
            if read_some(src, &mut buf[end..=end])? > 0 {
                return Ok(Scan::Capped);
            }
            true
        } else {
            let k = read_some(src, &mut buf[end..end + room])?;
            (end, total) = (end + k, total + k);
            k == 0
        };
        let complete = buf[start..end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(start, |nl| start + nl + 1);
        for line in buf[start..complete].split_inclusive(|&b| b == b'\n') {
            if std::mem::take(&mut overlong) {
                continue;
            }
            if let Some(t) = row(&String::from_utf8_lossy(&line[..line.len() - 1])) {
                return Ok(Scan::Found(t));
            }
        }
        start = complete;
        if eof {
            let tail = (!overlong && start < end)
                .then(|| row(&String::from_utf8_lossy(&buf[start..end])))
                .flatten();
            return Ok(tail.map_or(Scan::End, Scan::Found));
        }
    }
}

fn read_some(src: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match src.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

/// The uid owning the listener a connection to `addr` reaches, from `/proc/net/tcp6` and, for an
/// IPv4 `addr`, `/proc/net/tcp`; an absent `tcp6` is empty for IPv4. Linux only; elsewhere `Unsupported`. Rows of two uids are an error.
pub fn listener_owner_uid(addr: SocketAddr) -> io::Result<u32> {
    listener_on(cfg!(target_os = "linux"), open_table, addr)
}

fn listener_on<R: Read>(
    linux: bool,
    open: impl Fn(&Path) -> Result<R, IoError>,
    addr: SocketAddr,
) -> io::Result<u32> {
    if !linux {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let v4 = addr.ip().to_canonical().is_ipv4();
    let mut seen = None;
    for table in TABLES {
        if table == TABLES[0] && !v4 {
            continue;
        }
        let mut src = match open(Path::new(table)) {
            Err(IoError::Io {
                kind: IoKind::NotFound,
                ..
            }) if v4 && table == TABLES[1] => continue,
            r => r.map_err(|e| io::Error::other(format!("{table}: {e}")))?,
        };
        let scanned = scan(&mut src, LISTENER_TABLE_MAX_BYTES, |line| {
            if let Some(uid) = listener_row(line, addr) {
                seen = one_owner(seen, uid);
            }
            None::<()>
        })
        .map_err(|e| io::Error::other(format!("{table}: {e}")))?;
        if let Scan::Capped = scanned {
            return Err(io::Error::other(format!(
                "{table} exceeds the {LISTENER_TABLE_MAX_BYTES}-byte read cap"
            )));
        }
    }
    match seen {
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no listening socket-table row for the address",
        )),
        Some(Err(())) => Err(io::Error::other(
            "listening rows for the address belong to more than one uid",
        )),
        Some(Ok(uid)) => Ok(uid),
    }
}

/// The uid owning the client end of the connection `client` -> `server`, read from
/// `/proc/net/tcp` then `/proc/net/tcp6`; each table is read until the first matching row, at
/// most `max_bytes`, and a capped table does not stop the next. Linux only; elsewhere `Unsupported`.
pub fn tcp_owner_uid(client: SocketAddr, server: SocketAddr, max_bytes: usize) -> io::Result<u32> {
    lookup_on(
        cfg!(target_os = "linux"),
        open_table,
        client,
        server,
        max_bytes,
    )
}

fn open_table(path: &Path) -> Result<KernelAttribute, IoError> {
    open_kernel_attribute(path, TargetRequired::OS_DAC_REGULAR)
}

fn lookup_on<R: Read>(
    linux: bool,
    open: impl Fn(&Path) -> Result<R, IoError>,
    client: SocketAddr,
    server: SocketAddr,
    max_bytes: usize,
) -> io::Result<u32> {
    if !linux {
        return Err(io::ErrorKind::Unsupported.into());
    }
    lookup_with(open, client, server, max_bytes)
}

fn lookup_with<R: Read>(
    open: impl Fn(&Path) -> Result<R, IoError>,
    client: SocketAddr,
    server: SocketAddr,
    max_bytes: usize,
) -> io::Result<u32> {
    let (client, server) = (canonical(client), canonical(server));
    let mut capped = Vec::new();
    for table in TABLES {
        let mut src = open(Path::new(table)).map_err(|e| io::Error::other(e.to_string()))?;
        match scan(&mut src, max_bytes, |line| owner_row(line, client, server))
            .map_err(|e| io::Error::other(format!("{table}: {e}")))?
        {
            Scan::Found(uid) => return Ok(uid),
            Scan::Capped => capped.push(table),
            Scan::End => {}
        }
    }
    if !capped.is_empty() {
        return Err(io::Error::other(format!(
            "{} reached the {max_bytes}-byte read cap (proxy.yaml) with no row for the connection",
            capped.join(" and ")
        )));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no socket-table row for the connection",
    ))
}

fn canonical(a: SocketAddr) -> Endpoint {
    (a.ip().to_canonical(), a.port())
}

/// `HEXADDR:HEXPORT`; the address words are the kernel's native-endian dump of the in-memory bytes.
fn parse_endpoint(s: &str) -> Option<Endpoint> {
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
        let read = |p: &Path| {
            Err::<&[u8], _>(IoError::Io {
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
    ) -> impl Fn(&Path) -> Result<&'a [u8], IoError> + 'a {
        move |p| match (p.to_str().unwrap(), tcp6) {
            ("/proc/net/tcp", _) => Ok(tcp.as_bytes()),
            ("/proc/net/tcp6", Some(t)) => Ok(t.as_bytes()),
            _ => Err(IoError::Io {
                path: p.to_path_buf(),
                kind: crate::IoKind::NotFound,
            }),
        }
    }

    fn filler(rows: usize) -> String {
        row("0100007F:0001", "0100007F:0002", 7).repeat(rows)
    }

    #[test]
    fn a_match_before_the_cap_is_found_even_when_the_table_is_larger_than_the_cap() {
        let table = format!("{}{}", v4_table(), filler(1000));
        let cap = 4096;
        assert!(table.len() > cap);
        let got = lookup_with(
            reader(&table, None),
            sa("127.0.0.1:40000"),
            sa("127.0.0.1:3128"),
            cap,
        );
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn no_match_within_the_cap_refuses() {
        let lo = "0100007F";
        let late = row(
            &format!("{lo}:{CLIENT_PORT_HEX}"),
            &format!("{lo}:{SERVER_PORT_HEX}"),
            1001,
        );
        let table = format!("{HEADER}{}{late}", filler(100));
        let cap = table.len() - late.len();
        let ask = |t6: &str| {
            lookup_with(
                reader(&table, Some(t6)),
                sa("127.0.0.1:40000"),
                sa("127.0.0.1:3128"),
                cap,
            )
            .unwrap_err()
        };
        let e = ask(HEADER);
        assert_ne!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains(&format!("{cap}-byte")), "{e}");
        assert!(e.to_string().contains("/proc/net/tcp "), "{e}");
        assert!(!e.to_string().contains("/proc/net/tcp6"), "{e}");
        let both = ask(&table);
        assert_ne!(both.kind(), io::ErrorKind::NotFound);
        assert!(both.to_string().contains("/proc/net/tcp "), "{both}");
        assert!(both.to_string().contains("/proc/net/tcp6"), "{both}");
        let whole = lookup_with(
            reader(&table, None),
            sa("127.0.0.1:40000"),
            sa("127.0.0.1:3128"),
            table.len(),
        );
        assert_eq!(whole.unwrap(), 1001);
    }

    #[test]
    fn a_capped_tcp_table_does_not_hide_a_tcp6_owner() {
        let lo6 = "00000000000000000000000001000000";
        let t4 = format!("{HEADER}{}", filler(100));
        let t6 = format!(
            "{HEADER}{}",
            row(
                &format!("{lo6}:{CLIENT_PORT_HEX}"),
                &format!("{lo6}:{SERVER_PORT_HEX}"),
                1001
            )
        );
        let got = lookup_with(
            reader(&t4, Some(&t6)),
            sa("[::1]:40000"),
            sa("[::1]:3128"),
            t6.len(),
        );
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn the_cap_applies_to_each_table_separately() {
        let lo = "00000000000000000000000001000000";
        let t4 = format!("{HEADER}{}", filler(20));
        let t6 = format!(
            "{t4}{}",
            row(
                &format!("{lo}:{CLIENT_PORT_HEX}"),
                &format!("{lo}:{SERVER_PORT_HEX}"),
                1001
            )
        );
        let got = lookup_with(
            reader(&t4, Some(&t6)),
            sa("[::1]:40000"),
            sa("[::1]:3128"),
            t6.len(),
        );
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn the_scan_stops_at_the_first_match() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("read past the match"))
            }
        }
        let table = v4_table();
        let open = |_: &Path| Ok(table.as_bytes().chain(Broken));
        let got = lookup_with(open, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 1 << 20);
        assert_eq!(got.unwrap(), 1001);
        let e =
            lookup_with(open, sa("127.0.0.1:40001"), sa("127.0.0.1:3128"), 1 << 20).unwrap_err();
        assert!(e.to_string().contains("read past the match"), "{e}");
    }

    struct Flaky<'a> {
        first: Option<io::ErrorKind>,
        rest: &'a [u8],
    }

    impl Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(kind) = self.first.take() {
                return Err(io::Error::new(kind, "flaky read"));
            }
            self.rest.read(buf)
        }
    }

    #[test]
    fn an_interrupted_read_is_retried_and_any_other_read_error_is_returned() {
        let table = v4_table();
        let ask = |kind| {
            lookup_with(
                |_: &Path| {
                    Ok(Flaky {
                        first: Some(kind),
                        rest: table.as_bytes(),
                    })
                },
                sa("127.0.0.1:40000"),
                sa("127.0.0.1:3128"),
                1 << 20,
            )
        };
        assert_eq!(ask(io::ErrorKind::Interrupted).unwrap(), 1001);
        let e = ask(io::ErrorKind::Other).unwrap_err();
        assert!(e.to_string().contains("flaky read"), "{e}");
        assert!(e.to_string().contains("/proc/net/tcp"), "{e}");
    }

    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.len().min(buf.len()).min(61);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn a_row_split_across_reads_is_matched() {
        let table = format!("{}{}", filler(30), v4_table());
        let open = |_: &Path| Ok(Trickle(table.as_bytes()));
        let got = lookup_with(open, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 1 << 20);
        assert_eq!(got.unwrap(), 1001);
    }

    #[test]
    fn a_row_longer_than_the_buffer_is_skipped_and_the_next_row_is_read() {
        let lo = "0100007F";
        let (c, s) = (
            format!("{lo}:{CLIENT_PORT_HEX}"),
            format!("{lo}:{SERVER_PORT_HEX}"),
        );
        let long = row(&c, &s, 1001).replace('\n', &" ".repeat(ROW_BUFFER_BYTES)) + "\n";
        let one = |t: String| {
            lookup_with(
                move |_: &Path| Ok(io::Cursor::new(t.clone().into_bytes())),
                sa("127.0.0.1:40000"),
                sa("127.0.0.1:3128"),
                1 << 20,
            )
        };
        let e = one(format!("{HEADER}{long}")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let tail = format!("{} {c} {s}", "x".repeat(ROW_BUFFER_BYTES + 10));
        let tail = row(&c, &s, 1001).replacen(&format!("0: {c} {s}"), &tail, 1);
        let e = one(format!("{HEADER}{tail}")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            one(format!("{HEADER}{long}{}", row(&c, &s, 1002))).unwrap(),
            1002
        );
        let fits = row(&c, &s, 1003).replace('\n', &" ".repeat(ROW_BUFFER_BYTES / 2)) + "\n";
        assert_eq!(one(format!("{}{fits}", filler(25))).unwrap(), 1003);
    }

    #[test]
    fn a_table_that_ends_at_the_cap_is_read_whole_and_its_last_row_counts() {
        let t = format!("{HEADER}{}", filler(3));
        let rows = |src: &mut &[u8], cap| {
            let mut n = 0;
            let r = scan(src, cap, |_| {
                n += 1;
                None::<()>
            });
            (r.unwrap(), n)
        };
        assert!(matches!(rows(&mut t.as_bytes(), t.len()), (Scan::End, 4)));
        assert!(matches!(
            rows(&mut t.as_bytes(), t.len() - 1),
            (Scan::Capped, 3)
        ));
        assert!(matches!(rows(&mut "".as_bytes(), 0), (Scan::End, 0)));
        assert!(matches!(rows(&mut "x".as_bytes(), 0), (Scan::Capped, 0)));
        let unterminated = t.trim_end_matches('\n');
        assert!(matches!(
            rows(&mut unterminated.as_bytes(), unterminated.len()),
            (Scan::End, 4)
        ));
        let mut last = None;
        let r = scan(&mut unterminated.as_bytes(), unterminated.len(), |l| {
            last = Some(l.to_owned());
            None::<()>
        });
        assert!(matches!(r.unwrap(), Scan::End));
        assert_eq!(last.as_deref(), unterminated.lines().last());
    }

    #[test]
    fn a_listener_table_over_its_cap_is_an_error() {
        let open = |_: &Path| {
            Ok(HEADER
                .as_bytes()
                .chain(io::repeat(b' ').take(LISTENER_TABLE_MAX_BYTES as u64)))
        };
        let e = listener_on(true, open, sa("[::1]:3128")).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::NotFound);
        assert!(
            e.to_string()
                .contains(&format!("{LISTENER_TABLE_MAX_BYTES}-byte")),
            "{e}"
        );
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
    fn each_table_is_opened_in_order() {
        let seen = std::cell::RefCell::new(Vec::new());
        let read = |p: &Path| {
            seen.borrow_mut().push(p.to_path_buf());
            Ok(HEADER.as_bytes())
        };
        let _ = lookup_with(read, sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 4096);
        assert_eq!(
            *seen.borrow(),
            vec![
                Path::new("/proc/net/tcp").to_path_buf(),
                Path::new("/proc/net/tcp6").to_path_buf()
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

    fn listen(local: &str, uid: u32) -> String {
        row(local, "00000000:0000", uid).replacen(" 01 ", " 0A ", 1)
    }

    #[test]
    fn listener_owner_uid_reads_the_listen_row() {
        let lo = "0100007F";
        let table = format!(
            "{HEADER}{}{}{}",
            row(&format!("{lo}:{SERVER_PORT_HEX}"), "0100007F:9C40", 1001),
            listen(&format!("{lo}:0C39"), 1002),
            listen(&format!("{lo}:{SERVER_PORT_HEX}"), 996),
        );
        assert_eq!(listener_from_table(&table, sa("127.0.0.1:3128")), Some(996));
        assert_eq!(
            listener_from_table(&table, sa("127.0.0.1:3129")),
            Some(1002)
        );
        assert_eq!(listener_from_table(&table, sa("127.0.0.1:3130")), None);
        assert_eq!(listener_from_table(&table, sa("127.0.0.2:3128")), None);
        let established = format!(
            "{HEADER}{}",
            row(&format!("{lo}:{SERVER_PORT_HEX}"), "00000000:0000", 7)
        );
        assert_eq!(
            listener_from_table(&established, sa("127.0.0.1:3128")),
            None
        );
        let short = format!("0: {lo}:{SERVER_PORT_HEX} 00000000:0000 0A a b c");
        assert_eq!(listener_from_table(&short, sa("127.0.0.1:3128")), None);
        let bad_uid = listen(&format!("{lo}:{SERVER_PORT_HEX}"), 5).replace("    5 ", " x5 ");
        assert_eq!(listener_from_table(&bad_uid, sa("127.0.0.1:3128")), None);
    }

    #[test]
    fn a_wildcard_listener_on_the_port_counts_and_two_owners_are_none() {
        let wild4 = listen(&format!("00000000:{SERVER_PORT_HEX}"), 1003);
        let wild6 = listen(
            &format!("00000000000000000000000000000000:{SERVER_PORT_HEX}"),
            1004,
        );
        let exact = listen(&format!("0100007F:{SERVER_PORT_HEX}"), 996);
        let a = sa("127.0.0.1:3128");
        assert_eq!(listener_from_table(&wild4, a), Some(1003));
        assert_eq!(listener_from_table(&wild6, a), Some(1004));
        assert_eq!(
            listener_from_table(&format!("{exact}{exact}"), a),
            Some(996)
        );
        assert_eq!(listener_from_table(&format!("{exact}{wild4}"), a), None);
        assert_eq!(listener_from_table(&format!("{wild6}{exact}"), a), None);
        assert_eq!(
            listener_from_table(&format!("{exact}{wild4}{exact}"), a),
            None
        );
        let exact6 = listen(
            &format!("00000000000000000000000001000000:{SERVER_PORT_HEX}"),
            996,
        );
        let a6 = sa("[::1]:3128");
        assert_eq!(listener_from_table(&wild4, a6), None);
        assert_eq!(
            listener_from_table(&format!("{wild4}{exact6}"), a6),
            Some(996)
        );
        assert_eq!(listener_from_table(&format!("{wild6}{exact6}"), a6), None);
    }

    #[test]
    fn the_listener_lookup_reads_both_tables_and_names_its_failures() {
        let lo6 = "00000000000000000000000001000000";
        let t6 = listen(&format!("{lo6}:{SERVER_PORT_HEX}"), 996);
        let seen = std::cell::RefCell::new(Vec::new());
        let read = |p: &Path| {
            seen.borrow_mut().push(p.to_path_buf());
            match p.to_str().unwrap() {
                "/proc/net/tcp" => Ok(HEADER.as_bytes()),
                _ => Ok(t6.as_bytes()),
            }
        };
        assert_eq!(listener_on(true, read, sa("[::1]:3128")).unwrap(), 996);
        assert_eq!(
            *seen.borrow(),
            vec![Path::new("/proc/net/tcp6").to_path_buf()]
        );
        seen.borrow_mut().clear();
        assert!(listener_on(true, read, sa("127.0.0.1:3128")).is_err());
        assert_eq!(
            *seen.borrow(),
            vec![
                Path::new("/proc/net/tcp").to_path_buf(),
                Path::new("/proc/net/tcp6").to_path_buf()
            ]
        );
        let absent = listener_on(true, read, sa("[::1]:3129")).unwrap_err();
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        let split = |p: &Path| match p.to_str().unwrap() {
            "/proc/net/tcp" => Ok(io::Cursor::new(HEADER.as_bytes().to_vec())),
            _ => Ok(io::Cursor::new(
                format!(
                    "{t6}{}",
                    listen(
                        &format!("00000000000000000000000000000000:{SERVER_PORT_HEX}"),
                        1
                    )
                )
                .into_bytes(),
            )),
        };
        let two = listener_on(true, split, sa("[::1]:3128")).unwrap_err();
        assert_ne!(two.kind(), io::ErrorKind::NotFound);
        assert!(two.to_string().contains("more than one uid"), "{two}");
        let failing = |p: &Path| {
            Err::<&[u8], _>(IoError::Io {
                path: p.to_path_buf(),
                kind: crate::IoKind::PermissionDenied,
            })
        };
        let e = listener_on(true, failing, sa("[::1]:3128")).unwrap_err();
        assert!(e.to_string().contains("/proc/net/tcp"), "{e}");
        assert_ne!(e.kind(), io::ErrorKind::NotFound);
        let no_v6 = |p: &Path| match p.to_str().unwrap() {
            "/proc/net/tcp" => Ok(io::Cursor::new(
                listen(&format!("0100007F:{SERVER_PORT_HEX}"), 996).into_bytes(),
            )),
            _ => Err(IoError::Io {
                path: p.to_path_buf(),
                kind: crate::IoKind::NotFound,
            }),
        };
        assert_eq!(listener_on(true, no_v6, sa("127.0.0.1:3128")).unwrap(), 996);
        let gone = listener_on(true, no_v6, sa("[::1]:3128")).unwrap_err();
        assert_ne!(gone.kind(), io::ErrorKind::NotFound);
        let v6_denied = |p: &Path| match p.to_str().unwrap() {
            "/proc/net/tcp" => Ok(io::Cursor::new(
                listen(&format!("0100007F:{SERVER_PORT_HEX}"), 996).into_bytes(),
            )),
            _ => Err(IoError::Io {
                path: p.to_path_buf(),
                kind: crate::IoKind::PermissionDenied,
            }),
        };
        assert!(listener_on(true, v6_denied, sa("127.0.0.1:3128")).is_err());
        let off = listener_on(false, read, sa("[::1]:3128")).unwrap_err();
        assert_eq!(off.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_listener_is_attributed_to_its_owner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let me = nix::unistd::getuid().as_raw();
        assert_eq!(
            listener_owner_uid(listener.local_addr().unwrap()).unwrap(),
            me
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_listener_lookup_is_unsupported() {
        let e = listener_owner_uid(sa("127.0.0.1:3128")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn only_linux_reads_a_socket_table() {
        let hits = std::cell::Cell::new(0);
        let read = |_: &Path| {
            hits.set(hits.get() + 1);
            Ok(io::Cursor::new(v4_table().into_bytes()))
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
        let e = open_table(Path::new("/nonexistent/maknae/tcp"))
            .err()
            .unwrap();
        assert!(matches!(e, IoError::Io { .. }), "{e:?}");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_lookup_is_unsupported() {
        let e = tcp_owner_uid(sa("127.0.0.1:40000"), sa("127.0.0.1:3128"), 4096).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }
}
