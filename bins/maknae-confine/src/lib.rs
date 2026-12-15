//! The ruleset `maknae-confine` reads and the plan it applies (#811). The plan is also run
//! host-side, so a launch the container would refuse is refused before it starts.
use maknae_proto::launch::confine::{LandlockMode, RulesetSpec};
use std::ffi::{CString, OsString};
use std::fmt;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

#[cfg(all(target_os = "linux", feature = "apply"))]
mod apply;
#[cfg(all(target_os = "linux", feature = "apply"))]
pub use apply::{confine, rules, run, run_with};

pub const REFUSED: u8 = 122;
pub const MAX_RULESET_BYTES: usize = 64 * 1024;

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
    if spec.forward.is_some() {
        return Err(spec_err(
            "the ruleset asks for the proxy forwarder, which is not built yet (#845)",
        ));
    }
    let lists = [&spec.read_exec, &spec.write, &spec.read, &spec.devices];
    for p in lists.iter().flat_map(|l| l.iter()) {
        if !p.is_absolute() {
            return Err(spec_err(format!(
                "the ruleset path {} is not absolute",
                p.display()
            )));
        }
        if p.as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .any(|c| c == b"." || c == b"..")
        {
            return Err(spec_err(format!(
                "the ruleset path {} has a `.` or `..` component",
                p.display()
            )));
        }
    }
    Ok(())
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
        .map_err(|e| spec_err(format!("cannot read the ruleset {}: {e}", path.display())))?;
    decode(&read.value)
}

/// The tool's argv: every argument after a leading `--`.
pub fn tool_argv(args: impl IntoIterator<Item = OsString>) -> Result<Vec<CString>, ConfineRefusal> {
    let mut args = args.into_iter();
    match args.next() {
        Some(a) if a == "--" => {}
        Some(a) if a == "--forward-only" => {
            return Err(spec_err(
                "--forward-only: the proxy forwarder is not built yet (#845)",
            ))
        }
        _ => {
            return Err(spec_err(
                "usage: maknae-confine -- <argv...> | --forward-only <port> <socket>",
            ))
        }
    }
    let argv = args
        .map(|a| CString::new(a.into_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| spec_err("a tool argument holds a NUL byte"))?;
    if argv.is_empty() {
        return Err(spec_err("no tool argv follows --"));
    }
    Ok(argv)
}
