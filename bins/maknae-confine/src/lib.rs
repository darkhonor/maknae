//! The ruleset `maknae-confine` reads and the plan it applies (#811). The plan is also run
//! host-side, so a launch the container would refuse is refused before it starts. The rootful
//! proxy forwarder (#845) copies between a loopback port and the mounted proxy socket.
use maknae_proto::launch::confine::{
    Forward, LandlockMode, RulesetSpec, CONFINE_MISSING, CONFINE_SPEC,
};
use std::ffi::{CString, OsString};
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::time::Duration;

#[cfg(all(target_os = "linux", feature = "apply"))]
mod apply;
#[cfg(all(target_os = "linux", feature = "apply"))]
pub use apply::{confine, rules, run, run_with, start, start_with, Forwarder};

pub const REFUSED: u8 = maknae_proto::launch_wire::CONFINE_REFUSED_EXIT;
pub const MAX_RULESET_BYTES: usize = 64 * 1024;
pub const FORWARD_ONLY: &str = "--forward-only";
pub const READY: &[u8] = b"ready\n";
pub const READY_WAIT: Duration = Duration::from_secs(2);
pub const MAX_FORWARDS: usize = 256;
pub const FORWARDER_READ: &str = "/.maknae";
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
const FORWARD_STACK: usize = 65_536;

pub(crate) const LANDLOCK: (&str, u32) = ("landlock", 1);
pub(crate) const REFER: (&str, u32) = ("refer", 2);
pub(crate) const TRUNCATE: (&str, u32) = ("truncate", 3);
pub(crate) const TCP: (&str, u32) = ("tcp", 4);
pub(crate) const IOCTL_DEV: (&str, u32) = ("ioctl_dev", 5);
pub(crate) const SCOPING: (&str, u32) = ("scoping", 6);
const FEATURES: [(&str, u32); 6] = [LANDLOCK, REFER, TRUNCATE, TCP, IOCTL_DEV, SCOPING];

/// What a kernel at a given ABI applies: everything, or everything it has with one feature
/// (and those after it) left out under `recorded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Full,
    Recorded { missing: &'static str, abi: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfineRefusal {
    Spec(String),
    Missing { feature: &'static str, abi: u32 },
}

impl fmt::Display for ConfineRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(why) => f.write_str(why),
            Self::Missing { feature, abi } => write!(
                f,
                "this kernel's Landlock ABI {abi} lacks {feature}, which the ruleset requires"
            ),
        }
    }
}

impl ConfineRefusal {
    /// The byte `maknae-confine` writes to its status pipe for this refusal.
    pub fn class(&self) -> u8 {
        match self {
            Self::Spec(_) => CONFINE_SPEC,
            Self::Missing { .. } => CONFINE_MISSING,
        }
    }
}

pub(crate) fn spec_err(why: impl Into<String>) -> ConfineRefusal {
    ConfineRefusal::Spec(why.into())
}

/// Decides whether `spec` can be applied on a kernel with Landlock ABI `abi`.
pub fn plan(spec: &RulesetSpec, abi: u32) -> Result<Applied, ConfineRefusal> {
    check(spec)?;
    if abi < spec.abi_floor {
        return Err(spec_err(format!(
            "this kernel's Landlock ABI {abi} is below {}, the ABI the helper planned the launch on",
            spec.abi_floor
        )));
    }
    let Some((feature, _)) = FEATURES.iter().find(|(_, need)| abi < *need) else {
        return Ok(Applied::Full);
    };
    match spec.landlock {
        LandlockMode::Required => Err(ConfineRefusal::Missing { feature, abi }),
        LandlockMode::Recorded => Ok(Applied::Recorded {
            missing: feature,
            abi,
        }),
    }
}

fn check(spec: &RulesetSpec) -> Result<(), ConfineRefusal> {
    if let Some(forward) = &spec.forward {
        check_forward(forward)?;
    }
    let lists = [&spec.read_exec, &spec.write, &spec.read, &spec.devices];
    lists
        .iter()
        .flat_map(|l| l.iter())
        .try_for_each(|p| check_path(p))
}

fn check_path(p: &Path) -> Result<(), ConfineRefusal> {
    if !p.is_absolute() {
        return Err(spec_err(format!("the ruleset path {p:?} is not absolute")));
    }
    if p.as_os_str()
        .as_bytes()
        .split(|b| *b == b'/')
        .any(|c| c == b"." || c == b"..")
    {
        return Err(spec_err(format!(
            "the ruleset path {p:?} has a `.` or `..` component"
        )));
    }
    Ok(())
}

fn check_forward(forward: &Forward) -> Result<(), ConfineRefusal> {
    if forward.listen_port == 0 {
        return Err(spec_err("the proxy forwarder's port is 0"));
    }
    check_path(&forward.socket)
}

/// The ruleset the forwarder confines itself to (Ruling 14): no write, no exec, no TCP connect,
/// and read only beneath [`FORWARDER_READ`]. The tool's own ruleset was planned first, so the
/// forwarder applies what this kernel has.
pub fn forwarder_ruleset() -> RulesetSpec {
    RulesetSpec {
        read_exec: Vec::new(),
        write: Vec::new(),
        read: vec![FORWARDER_READ.into()],
        devices: Vec::new(),
        tcp_connect: Vec::new(),
        landlock: LandlockMode::Recorded,
        forward: None,
        abi_floor: 0,
    }
}

/// The CBOR form of `spec`, refused unless [`decode`] reads it back as `spec`.
pub fn encode(spec: &RulesetSpec) -> Result<Vec<u8>, ConfineRefusal> {
    let mut bytes = Vec::new();
    ciborium::into_writer(spec, &mut bytes)
        .map_err(|e| spec_err(format!("the ruleset cannot be encoded: {e}")))?;
    if decode(&bytes)? != *spec {
        return Err(spec_err("the ruleset does not decode to itself"));
    }
    Ok(bytes)
}

/// Decodes one CBOR ruleset of at most [`MAX_RULESET_BYTES`], with nothing after it.
pub fn decode(bytes: &[u8]) -> Result<RulesetSpec, ConfineRefusal> {
    if bytes.len() > MAX_RULESET_BYTES {
        return Err(spec_err(format!(
            "the ruleset is {} bytes; the most is {MAX_RULESET_BYTES}",
            bytes.len()
        )));
    }
    let mut rest = bytes;
    let spec = ciborium::from_reader(&mut rest)
        .map_err(|e| spec_err(format!("the ruleset is not a confine ruleset: {e}")))?;
    if !rest.is_empty() {
        return Err(spec_err(format!(
            "the ruleset has {} trailing bytes",
            rest.len()
        )));
    }
    Ok(spec)
}

/// Reads and decodes the ruleset at `path`: a regular file no one may write.
pub fn read_spec(path: &Path) -> Result<RulesetSpec, ConfineRefusal> {
    let target = maknae_io::TargetRequired {
        owner: None,
        mode_mask: Some(0o222),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: Some(MAX_RULESET_BYTES as u64),
    };
    let read = maknae_io::read_absolute(path, target, maknae_io::StrategyPref::Auto)
        .map_err(|e| spec_err(format!("cannot read the ruleset {path:?}: {e}")))?;
    decode(&read.value)
}

pub enum Invocation {
    Tool(Vec<CString>),
    Forward(Forward),
}

const USAGE: &str = "usage: maknae-confine -- <argv...> | --forward-only <port> <socket>";

/// `-- <argv...>`, the tool's argv, or `--forward-only <port> <socket>`, the forwarder's.
pub fn invocation(args: impl IntoIterator<Item = OsString>) -> Result<Invocation, ConfineRefusal> {
    let mut args = args.into_iter();
    match args.next() {
        Some(a) if a == "--" => tool_argv(args).map(Invocation::Tool),
        Some(a) if a == FORWARD_ONLY => forward_args(args).map(Invocation::Forward),
        _ => Err(spec_err(USAGE)),
    }
}

fn tool_argv(args: impl Iterator<Item = OsString>) -> Result<Vec<CString>, ConfineRefusal> {
    let argv = args
        .map(|a| CString::new(a.into_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| spec_err("a tool argument holds a NUL byte"))?;
    if argv.is_empty() {
        return Err(spec_err("no tool argv follows --"));
    }
    Ok(argv)
}

fn forward_args(args: impl Iterator<Item = OsString>) -> Result<Forward, ConfineRefusal> {
    let args: Vec<OsString> = args.collect();
    let [port, socket] = args.as_slice() else {
        return Err(spec_err(USAGE));
    };
    let listen_port = port
        .to_str()
        .and_then(|p| p.parse::<u16>().ok())
        .ok_or_else(|| spec_err(format!("{FORWARD_ONLY}: {port:?} is not a port")))?;
    let forward = Forward {
        listen_port,
        socket: PathBuf::from(socket),
    };
    check_forward(&forward)?;
    Ok(forward)
}

struct Permit(SyncSender<()>);

impl Drop for Permit {
    fn drop(&mut self) {
        let _ = self.0.try_send(());
    }
}

fn forward_thread() -> std::thread::Builder {
    std::thread::Builder::new().stack_size(FORWARD_STACK)
}

/// Copies between each connection `listener` accepts and a new connection to `socket`, with at
/// most `cap` at once. It returns when `socket` is gone or refuses; any other failure to
/// connect drops that one connection.
pub fn forward(listener: &TcpListener, socket: &Path, cap: usize) -> io::Error {
    let (give_back, permits) = sync_channel::<()>(cap);
    for _ in 0..cap {
        let _ = give_back.try_send(());
    }
    while permits.recv().is_ok() {
        let permit = Permit(give_back.clone());
        let Ok((tcp, _)) = listener.accept() else {
            std::thread::sleep(ACCEPT_BACKOFF);
            continue;
        };
        let unix = match UnixStream::connect(socket) {
            Ok(unix) => unix,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                return e
            }
            Err(_) => {
                drop(tcp);
                std::thread::sleep(ACCEPT_BACKOFF);
                continue;
            }
        };
        let _ = forward_thread().spawn(move || {
            let _permit = permit;
            pipe(tcp, unix);
        });
    }
    io::Error::other("the forwarder's permits are gone")
}

fn pipe(tcp: TcpStream, unix: UnixStream) {
    let (Ok(tcp_in), Ok(unix_out)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    let Ok(up) = forward_thread().spawn(move || {
        let _ = io::copy(&mut &tcp_in, &mut &unix_out);
        let _ = unix_out.shutdown(Shutdown::Write);
    }) else {
        return;
    };
    let _ = io::copy(&mut &unix, &mut &tcp);
    let _ = tcp.shutdown(Shutdown::Write);
    let _ = up.join();
}
