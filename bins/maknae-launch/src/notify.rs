//! The readiness notice to systemd for the helper's `Type=notify` unit (#809).
use std::ffi::OsString;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

pub fn ready(notify_socket: Option<OsString>) -> io::Result<bool> {
    let Some(at) = notify_socket else {
        return Ok(false);
    };
    let addr = match at.as_bytes() {
        [b'@', name @ ..] => SocketAddr::from_abstract_name(name)?,
        [b'/', ..] => SocketAddr::from_pathname(&at)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET is neither an absolute path nor an abstract name",
            ))
        }
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &addr)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(socket: &UnixDatagram) -> Vec<u8> {
        socket.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 64];
        let n = socket.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn ready_writes_ready_1_to_the_notify_socket() {
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let path = t.path().join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        assert!(ready(Some(path.clone().into_os_string())).unwrap());
        assert_eq!(received(&socket), b"READY=1");
        assert!(!ready(None).unwrap());
    }

    #[test]
    fn a_leading_at_names_an_abstract_socket() {
        let name = format!("maknae-809-notify-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let socket = UnixDatagram::bind_addr(&addr).unwrap();
        assert!(ready(Some(format!("@{name}").into())).unwrap());
        assert_eq!(received(&socket), b"READY=1");
    }

    #[test]
    fn a_socket_that_is_neither_absolute_nor_abstract_is_refused() {
        for at in ["", "notify", "./notify"] {
            let e = ready(Some(at.into())).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{at}");
        }
        let t = tempfile::tempdir().unwrap();
        assert!(ready(Some(t.path().join("absent").into_os_string())).is_err());
        let long = "n".repeat(200);
        for at in [format!("@{long}"), format!("/{long}")] {
            let e = ready(Some(at.clone().into())).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{at}");
        }
    }
}
