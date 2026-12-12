//! Error surface. PR B maps these to `ConfigError`, so the variant set and the
//! payloads are contract, not an implementation detail.

use std::path::PathBuf;

/// Errno collapsed to the discriminants consumers actually need. Owned rather than
/// `nix::errno::Errno`: re-exporting nix's type would make nix semver-public API of
/// this crate, and `maknae-config` has no nix dependency. Mutation callers also need
/// typed collision and nonempty-directory outcomes; no caller should branch on
/// numeric errno diagnostics. A symlink is mapped to `Symlink` before `IoKind`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoKind {
    NotFound,
    NotADirectory,
    PermissionDenied,
    /// Exclusive creation or mkdir collided with an existing entry.
    AlreadyExists,
    /// Nonrecursive directory removal refused because children remain.
    DirectoryNotEmpty,
    /// The platform errno as i32. **Diagnostics only — never match on it**: ELOOP is
    /// 40 on Linux and 62 on macOS, so a numeric match would be wrong on the dev host.
    Other {
        raw: i32,
    },
}

/// # Path payload convention
///
/// Every variant carrying a `path` reports it **anchor-absolute** — except the three
/// below, which structurally cannot:
///
/// - `EscapesAnchor` is constructed in `normalize`, a free function with no anchor in
///   scope, so it carries the caller's relative input verbatim;
/// - `RelativeAnchor` carries the caller's anchor argument, which is non-absolute *by
///   construction* — that is the error being reported;
/// - `Io` raised by the anchor's own parent open carries **the parent**, one level
///   ABOVE the anchor. Deliberate: when `/etc/maknae/sub/cfg` fails because
///   `/etc/maknae/sub` is missing, naming the component that is actually absent is the
///   useful diagnostic. It is the only site in the crate whose path lies **above** the
///   anchor.
///
/// Anchor-absolute does NOT mean `anchor.join(rel)`. The portable walk names the
/// offending *component* — `Symlink { path: anchor/link }` for a `read("link/x.yaml")`
/// — which is a prefix of `anchor.join(rel)` and still anchor-absolute. `lib.rs`
/// documents that the payload differs by lane, and
/// `both_lanes_refuse_a_symlinked_component` pins both.
///
/// `NoDescendantForRequirement` names its field `rel` rather than `path` for the same
/// reason: it is the caller's input, not a resolved location.
///
/// Stated once here rather than per-variant because the convention drifted repeatedly
/// while this crate was written, and a per-variant claim is what let it: one variant
/// said "like every other path payload this crate returns", which was false for
/// `EscapesAnchor` and `RelativeAnchor`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoError {
    /// The cooperative namespace deadline elapsed before starting the syscall.
    DeadlineElapsed {
        path: PathBuf,
    },
    /// A mutation path is malformed, nonabsolute or exceeds its bounded encoding.
    InvalidMutationPath {
        path: PathBuf,
    },
    /// The held descriptor no longer has the path on which authorization was based.
    MutationPathChanged {
        path: PathBuf,
    },
    /// The file is not the version the caller based its write on, or the
    /// caller has not read it (#388).
    StaleBase {
        path: PathBuf,
    },
    /// A recursive descent encountered a different filesystem device.
    DifferentFilesystem {
        path: PathBuf,
    },
    Symlink {
        path: PathBuf,
    },
    NotRegularFile {
        path: PathBuf,
    },
    InsecurePermissions {
        path: PathBuf,
        mode: u32,
    },
    NotOwned {
        path: PathBuf,
        uid: u32,
        want: u32,
    },
    NotOwnedByRootOr {
        path: PathBuf,
        uid: u32,
        want: u32,
    },
    MultiplyLinked {
        path: PathBuf,
        nlink: u64,
    },
    /// The target's size exceeds the caller's named `max_bytes` requirement —
    /// refused before any allocation (a read grant's byte limit).
    TargetTooLarge {
        path: PathBuf,
        limit: u64,
        actual: u64,
    },
    /// The file's length changed between the `fstat` that sized the buffer and the
    /// read that filled it. Returned rather than silently delivering the bytes we
    /// happened to get: on a policy file, a rule appended in that window would
    /// otherwise vanish with an `Ok`, which is a deny becoming a permit.
    SizeChanged {
        path: PathBuf,
        expected: usize,
        got: usize,
    },
    RelativeAnchor {
        path: PathBuf,
    },
    /// A path component is not valid UTF-8. `path` is anchor-absolute.
    ///
    /// Its own variant because the previous behaviour was to fold these into
    /// `AnchorEndsInDotDot` / `EmptyRemainder` / `EscapesAnchor` -- all fail closed,
    /// but all three say something FALSE about the path, and PR B renders these
    /// strings for operators. A `MAKNAE_CONFIG_DIR` whose final component is not UTF-8
    /// would have been reported as ending in `..`.
    NonUtf8Component {
        path: PathBuf,
    },
    RootAnchor,
    /// `/etc/maknae/..` and `/..`: `parent()` is `Some` while `file_name()` is `None`,
    /// so the `RootAnchor` guard does not fire. Absoluteness is tested first, so a
    /// bare `..` is `RelativeAnchor`, never this. A trailing `.` needs no arm —
    /// `Path::components` absorbs it.
    AnchorEndsInDotDot {
        path: PathBuf,
    },
    EscapesAnchor {
        path: PathBuf,
    },
    EmptyRemainder,
    /// Payload is the caller's PRE-collapse `rel`, so the collapsed case stays diagnosable.
    NoDescendantForRequirement {
        rel: PathBuf,
    },
    Io {
        path: PathBuf,
        kind: IoKind,
    },
    /// An enabled member is neither a regular file nor a symlink.
    NotRegularOrLink {
        path: PathBuf,
    },
    /// An enabled member is a symlink whose target text is not the vendor path of
    /// the same name. `target` is the link's text, verbatim.
    LinkTargetMismatch {
        path: PathBuf,
        target: PathBuf,
    },
    /// An enabled member's name is not a single plain path component.
    NotAMemberName {
        name: String,
    },
    /// The kernel could not be asked where a delegated descriptor points: the
    /// `/proc/self/fd` lane is unavailable (a namespace without `/proc`), or the
    /// platform has no lane yet.
    ///
    /// **Deliberately carries NO path.** There is no path to name — that is the
    /// whole condition — and naming `/proc/self/fd` would report the failure as
    /// being at a directory the caller never asked about. Saying something FALSE
    /// about a path is the defect `NonUtf8Component` exists to prevent.
    ///
    /// Per ADR-0009 decision 8 this is the UNKNOWN answer, and unknown denies.
    FdPathUnavailable {
        kind: IoKind,
    },
    AccessBearingDescriptor {
        path: PathBuf,
    },
    /// Another open of this directory holds its exclusive lock.
    Locked {
        path: PathBuf,
    },
    /// The publish renamed the new bytes into place, then the directory sync failed:
    /// the file holds the new bytes, which may not survive a crash.
    PublishedNotDurable {
        path: PathBuf,
        kind: IoKind,
    },
    /// The unlink happened, then the directory sync failed: the name may return after a crash.
    RemovedNotDurable {
        path: PathBuf,
        kind: IoKind,
    },
    /// Resolving the path would follow more than `limit` symlinks.
    TooManyLinks {
        path: PathBuf,
        limit: usize,
    },
    /// A line of a host table that names the caller's account cannot be used.
    Unusable {
        path: PathBuf,
        line: usize,
    },
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeadlineElapsed { path } => {
                write!(f, "mutation deadline elapsed: {}", path.display())
            }
            Self::InvalidMutationPath { path } => {
                write!(f, "invalid mutation path: {}", path.display())
            }
            Self::MutationPathChanged { path } => {
                write!(f, "mutation path changed: {}", path.display())
            }
            Self::StaleBase { path } => {
                write!(
                    f,
                    "not the version the write was based on: {}",
                    path.display()
                )
            }
            Self::DifferentFilesystem { path } => {
                write!(f, "different filesystem refused: {}", path.display())
            }
            Self::Symlink { path } => write!(f, "symlink refused: {}", path.display()),
            Self::NotRegularFile { path } => write!(f, "not a regular file: {}", path.display()),
            Self::InsecurePermissions { path, mode } => {
                write!(f, "insecure permissions {mode:o}: {}", path.display())
            }
            Self::NotOwned { path, uid, want } => {
                write!(f, "owned by {uid}, require {want}: {}", path.display())
            }
            Self::NotOwnedByRootOr { path, uid, want } => {
                write!(
                    f,
                    "owned by {uid}, require root or {want}: {}",
                    path.display()
                )
            }
            Self::MultiplyLinked { path, nlink } => {
                write!(f, "hard-linked (nlink={nlink}): {}", path.display())
            }
            Self::TargetTooLarge {
                path,
                limit,
                actual,
            } => {
                write!(
                    f,
                    "too large ({actual} bytes, limit {limit}): {}",
                    path.display()
                )
            }
            Self::SizeChanged {
                path,
                expected,
                got,
            } => write!(
                f,
                "size changed under the read (expected {expected} bytes, got {got}): {}",
                path.display()
            ),
            Self::RelativeAnchor { path } => write!(f, "anchor is relative: {}", path.display()),
            Self::NonUtf8Component { path } => {
                write!(f, "path component is not valid UTF-8: {}", path.display())
            }
            Self::RootAnchor => write!(f, "anchor is the filesystem root"),
            Self::AnchorEndsInDotDot { path } => {
                write!(f, "anchor's final component is `..`: {}", path.display())
            }
            Self::EscapesAnchor { path } => write!(f, "escapes the anchor: {}", path.display()),
            Self::EmptyRemainder => write!(f, "empty relative remainder"),
            Self::NoDescendantForRequirement { rel } => {
                write!(
                    f,
                    "descendant requirement names no directory: {}",
                    rel.display()
                )
            }
            Self::Io { path, kind } => write!(f, "io error {kind:?}: {}", path.display()),
            Self::NotRegularOrLink { path } => {
                write!(f, "not a regular file or a symlink: {}", path.display())
            }
            Self::LinkTargetMismatch { path, target } => write!(
                f,
                "symlink target {} is not the vendor path: {}",
                target.display(),
                path.display()
            ),
            Self::NotAMemberName { name } => {
                write!(f, "not a single path component: {name:?}")
            }
            Self::FdPathUnavailable { kind } => {
                write!(
                    f,
                    "cannot determine the delegated descriptor's path: {kind:?}"
                )
            }
            Self::AccessBearingDescriptor { path } => {
                write!(
                    f,
                    "descriptor confers access beyond location: {}",
                    path.display()
                )
            }
            Self::Locked { path } => write!(f, "locked by another holder: {}", path.display()),
            Self::PublishedNotDurable { path, kind } => write!(
                f,
                "published, but the directory sync failed ({kind:?}): {}",
                path.display()
            ),
            Self::RemovedNotDurable { path, kind } => write!(
                f,
                "removed, but the directory sync failed ({kind:?}): {}",
                path.display()
            ),
            Self::TooManyLinks { path, limit } => {
                write!(
                    f,
                    "more than {limit} symlinks to follow: {}",
                    path.display()
                )
            }
            Self::Unusable { path, line } => {
                write!(f, "unusable entry at line {line}: {}", path.display())
            }
        }
    }
}

impl std::error::Error for IoError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The crate argues a correctness property IN TERMS OF the rendered text — the row-0
    /// mapper exists because `Symlink`'s Display reads "symlink refused", which would
    /// state the opposite of the documented policy for a symlink LOOP in the anchor's
    /// parent. That argument had nothing holding it: no test asserted any Display
    /// string, and `<impl Display>::fmt -> Ok(Default::default())` is the one uncaught
    /// mutant in this file.
    ///
    /// These are also the strings PR B renders for operators, which is why the payloads
    /// are contract.
    #[test]
    fn display_strings_the_crate_reasons_about() {
        let p = PathBuf::from("/etc/maknae/cfg");
        assert_eq!(
            IoError::DeadlineElapsed { path: p.clone() }.to_string(),
            "mutation deadline elapsed: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::Symlink { path: p.clone() }.to_string(),
            "symlink refused: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::NotRegularOrLink { path: p.clone() }.to_string(),
            "not a regular file or a symlink: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::LinkTargetMismatch {
                path: p.clone(),
                target: PathBuf::from("../x"),
            }
            .to_string(),
            "symlink target ../x is not the vendor path: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::NotAMemberName {
                name: "a/b".to_owned()
            }
            .to_string(),
            "not a single path component: \"a/b\""
        );
        assert_eq!(
            IoError::PublishedNotDurable {
                path: p.clone(),
                kind: IoKind::Other { raw: 5 },
            }
            .to_string(),
            "published, but the directory sync failed (Other { raw: 5 }): /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::RemovedNotDurable {
                path: p.clone(),
                kind: IoKind::Other { raw: 5 },
            }
            .to_string(),
            "removed, but the directory sync failed (Other { raw: 5 }): /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::Unusable {
                path: p.clone(),
                line: 3,
            }
            .to_string(),
            "unusable entry at line 3: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::SizeChanged {
                path: p.clone(),
                expected: 4096,
                got: 4,
            }
            .to_string(),
            "size changed under the read (expected 4096 bytes, got 4): /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::NonUtf8Component { path: p.clone() }.to_string(),
            "path component is not valid UTF-8: /etc/maknae/cfg"
        );
        // The three the payload-convention paragraph calls out as saying something
        // FALSE about a non-UTF-8 path — the reason NonUtf8Component exists at all.
        assert_eq!(
            IoError::AnchorEndsInDotDot {
                path: PathBuf::from("/etc/maknae/..")
            }
            .to_string(),
            "anchor's final component is `..`: /etc/maknae/.."
        );
        assert_eq!(
            IoError::EmptyRemainder.to_string(),
            "empty relative remainder"
        );
        // ADR-0009: when the kernel cannot be asked where a delegated descriptor
        // points, the answer is UNKNOWN and unknown denies. The message must name
        // the CONDITION and no path — an earlier draft rendered "/proc/self/fd",
        // which is not where the failure is and is exactly the falsehood
        // NonUtf8Component exists to prevent.
        let msg = IoError::FdPathUnavailable {
            kind: IoKind::NotFound,
        }
        .to_string();
        assert_eq!(
            msg,
            "cannot determine the delegated descriptor's path: NotFound"
        );
        assert!(
            !msg.contains("/proc"),
            "the message must not name a path the failure is not at: {msg}"
        );
        assert_eq!(
            IoError::AccessBearingDescriptor { path: p.clone() }.to_string(),
            "descriptor confers access beyond location: /etc/maknae/cfg"
        );
        assert_eq!(
            IoError::EscapesAnchor {
                path: PathBuf::from("../x")
            }
            .to_string(),
            "escapes the anchor: ../x"
        );
        assert_eq!(
            IoError::Locked { path: p.clone() }.to_string(),
            "locked by another holder: /etc/maknae/cfg"
        );
        // Mode renders OCTAL — a decimal here would misreport permissions to an operator.
        assert_eq!(
            IoError::InsecurePermissions {
                path: p,
                mode: 0o666,
            }
            .to_string(),
            "insecure permissions 666: /etc/maknae/cfg"
        );
    }
}
