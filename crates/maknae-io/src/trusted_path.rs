//! A host path another program will run, search or connect to, followed through its symlinks
//! and held to its owners from the root down (#809).

use crate::anchor::Kind;
use crate::dir::kind_of_mode;
use crate::error::{IoError, IoKind};
use crate::syscall::{self, mode_bits};
use nix::sys::stat::FileStat;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

pub const MAX_LINKS: usize = 8;
const WRITABLE_BY_OTHERS: u32 = 0o022;
const WRITABLE_BY_OTHER: u32 = 0o002;

enum Part {
    Up,
    Name(OsString),
}

/// [`root_owned_target_from`] walked from `/`.
pub fn root_owned_target(path: &Path, owner: u32, kind: Kind) -> Result<PathBuf, IoError> {
    root_owned_target_from(Path::new("/"), path, owner, kind)
}

/// A link's own mode is never read, because Linux lstat reports `0777` for every symlink.
/// `..` at `from` stays at `from`.
pub fn root_owned_target_from(
    from: &Path,
    path: &Path,
    owner: u32,
    kind: Kind,
) -> Result<PathBuf, IoError> {
    let (at, found) = walk(from, path, &[owner], WRITABLE_BY_OTHERS)?;
    match (kind, found) {
        (want, got) if want == got => Ok(at),
        (Kind::Dir, _) => Err(IoError::Io {
            path: at,
            kind: IoKind::NotADirectory,
        }),
        _ => Err(IoError::NotRegularFile { path: at }),
    }
}

/// [`owned_socket_from`] walked from `/`.
pub fn owned_socket(path: &Path, uid: u32) -> Result<(), IoError> {
    owned_socket_from(Path::new("/"), path, uid)
}

/// [`owned_socket_target_from`] without the resolved path.
pub fn owned_socket_from(from: &Path, path: &Path, uid: u32) -> Result<(), IoError> {
    owned_socket_target_from(from, path, uid).map(drop)
}

/// Every directory and link from `from` down belongs to root or `uid` and no directory is group-
/// or other-writable. The socket itself belongs to `uid` and is not other-writable: group write on
/// a socket admits connections, while replacing it needs a write on its directory. Returns the
/// socket's path with every link followed, so a caller connects to what was judged.
pub fn owned_socket_target_from(from: &Path, path: &Path, uid: u32) -> Result<PathBuf, IoError> {
    let (at, _) = walk(from, path, &owners(uid), WRITABLE_BY_OTHER)?;
    let st = stat(&at)?;
    let fmt = mode_bits(st.st_mode) & mode_bits(nix::libc::S_IFMT);
    if fmt != mode_bits(nix::libc::S_IFSOCK) {
        return Err(IoError::Io {
            path: at,
            kind: IoKind::Other {
                raw: nix::libc::ENOTSOCK,
            },
        });
    }
    owned(&at, &st, &[uid])?;
    Ok(at)
}

fn owners(uid: u32) -> [u32; 2] {
    [0, uid]
}

fn owned_by(uid: u32, owners: &[u32]) -> bool {
    owners.contains(&uid)
}

/// `leaf` is the write mask refused on the last component the walk reaches; every earlier one is
/// held to [`WRITABLE_BY_OTHERS`].
fn walk(from: &Path, path: &Path, owners: &[u32], leaf: u32) -> Result<(PathBuf, Kind), IoError> {
    let mut rest = beneath(from, path)?;
    let mut at = from.to_path_buf();
    let mut found = trusted(&at, &stat(&at)?, owners, WRITABLE_BY_OTHERS)?;
    let mut links = 0;
    while let Some(part) = rest.pop_front() {
        let name = match part {
            Part::Up => {
                if at != from {
                    at.pop();
                }
                found = Kind::Dir;
                continue;
            }
            Part::Name(name) => name,
        };
        if found != Kind::Dir {
            return Err(IoError::Io {
                path: at,
                kind: IoKind::NotADirectory,
            });
        }
        let next = at.join(&name);
        let st = stat(&next)?;
        if kind_of_mode(mode_bits(st.st_mode)) != Kind::Symlink {
            let refused = match rest.is_empty() {
                true => leaf,
                false => WRITABLE_BY_OTHERS,
            };
            found = trusted(&next, &st, owners, refused)?;
            at = next;
            continue;
        }
        owned(&next, &st, owners)?;
        links += 1;
        if links > MAX_LINKS {
            return Err(IoError::TooManyLinks {
                path: path.to_path_buf(),
                limit: MAX_LINKS,
            });
        }
        let target = PathBuf::from(
            syscall::open_parent_by_path(&at)
                .and_then(|parent| syscall::readlinkat_bounded(&parent, name.as_os_str()))
                .map_err(|e| syscall::map_open_errno(e, &next))?,
        );
        let parts = match target.is_absolute() {
            true => {
                at = from.to_path_buf();
                found = Kind::Dir;
                beneath(from, &target)?
            }
            false => parts(&target),
        };
        for part in parts.into_iter().rev() {
            rest.push_front(part);
        }
    }
    Ok((at, found))
}

fn beneath(from: &Path, path: &Path) -> Result<VecDeque<Part>, IoError> {
    if !path.is_absolute() {
        return Err(IoError::RelativeAnchor {
            path: path.to_path_buf(),
        });
    }
    let below = path
        .strip_prefix(from)
        .map_err(|_| IoError::EscapesAnchor {
            path: path.to_path_buf(),
        })?;
    Ok(parts(below))
}

fn parts(path: &Path) -> VecDeque<Part> {
    path.components()
        .filter_map(|c| match c {
            Component::ParentDir => Some(Part::Up),
            Component::Normal(name) => Some(Part::Name(name.to_owned())),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
        })
        .collect()
}

fn stat(path: &Path) -> Result<FileStat, IoError> {
    syscall::lstat_path(path).map_err(|e| syscall::map_open_errno(e, path))
}

fn trusted(path: &Path, st: &FileStat, owners: &[u32], refused: u32) -> Result<Kind, IoError> {
    let mode = mode_bits(st.st_mode);
    if mode & refused != 0 {
        return Err(IoError::InsecurePermissions {
            path: path.to_path_buf(),
            mode: mode & 0o7777,
        });
    }
    owned(path, st, owners)?;
    Ok(kind_of_mode(mode))
}

fn owned(path: &Path, st: &FileStat, owners: &[u32]) -> Result<(), IoError> {
    let (path, uid) = (path.to_path_buf(), st.st_uid);
    match (owned_by(uid, owners), owners) {
        (true, _) => Ok(()),
        (false, &[0, want]) => Err(IoError::NotOwnedByRootOr { path, uid, want }),
        (false, _) => Err(IoError::NotOwned {
            path,
            uid,
            want: owners.last().copied().unwrap_or_default(),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn me() -> u32 {
        crate::effective_uid()
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn root() -> (tempfile::TempDir, PathBuf) {
        root_in(tempfile::tempdir().expect("tempdir"))
    }

    fn root_in(t: tempfile::TempDir) -> (tempfile::TempDir, PathBuf) {
        let root = t.path().to_path_buf();
        chmod(&root, 0o755);
        (t, root)
    }

    fn file(path: &Path, mode: u32) -> PathBuf {
        std::fs::write(path, b"#!/bin/true\n").expect("write");
        chmod(path, mode);
        path.to_path_buf()
    }

    fn dir(path: &Path, mode: u32) -> PathBuf {
        std::fs::create_dir(path).expect("mkdir");
        chmod(path, mode);
        path.to_path_buf()
    }

    fn resolve(from: &Path, path: &Path, kind: Kind) -> Result<PathBuf, IoError> {
        root_owned_target_from(from, path, me(), kind)
    }

    #[test]
    fn a_root_owned_symlink_chain_is_followed_and_a_foreign_one_is_named() {
        let (_t, r) = root();
        let bin = dir(&r.join("bin"), 0o755);
        let crun = file(&bin.join("crun"), 0o755);
        let link = r.join("link");
        symlink(&crun, &link).expect("symlink");
        assert_eq!(resolve(&r, &link, Kind::File), Ok(crun.clone()));
        assert_eq!(resolve(&r, &crun, Kind::File), Ok(crun.clone()));

        let loose = file(&bin.join("loose"), 0o775);
        let to_loose = r.join("to-loose");
        symlink(&loose, &to_loose).expect("symlink");
        assert_eq!(
            resolve(&r, &to_loose, Kind::File),
            Err(IoError::InsecurePermissions {
                path: loose.clone(),
                mode: 0o775
            })
        );

        let open = dir(&r.join("open"), 0o775);
        let held = file(&open.join("held"), 0o755);
        let in_open = open.join("link");
        symlink(&crun, &in_open).expect("symlink");
        let open_refused = Err(IoError::InsecurePermissions {
            path: open.clone(),
            mode: 0o775,
        });
        assert_eq!(resolve(&r, &in_open, Kind::File), open_refused);
        let to_held = r.join("to-held");
        symlink(&held, &to_held).expect("symlink");
        assert_eq!(resolve(&r, &to_held, Kind::File), open_refused);

        let other = file(&r.join("other"), 0o002);
        assert_eq!(
            resolve(&r, &other, Kind::File),
            Err(IoError::InsecurePermissions {
                path: other,
                mode: 0o002
            })
        );
    }

    #[test]
    fn a_relative_target_resolves_against_the_links_directory() {
        let (_t, r) = root();
        let lib = dir(&r.join("lib"), 0o755);
        let podman = dir(&lib.join("podman"), 0o755);
        let conmon = file(&podman.join("conmon"), 0o755);
        let bin = dir(&r.join("bin"), 0o755);
        let link = bin.join("conmon");
        symlink("../lib/podman/conmon", &link).expect("symlink");
        assert_eq!(resolve(&r, &link, Kind::File), Ok(conmon.clone()));

        let dotted = bin.join("dotted");
        symlink("./../lib/./podman/conmon", &dotted).expect("symlink");
        assert_eq!(resolve(&r, &dotted, Kind::File), Ok(conmon.clone()));

        let above = r.join("above");
        symlink("../../lib/podman/conmon", &above).expect("symlink");
        assert_eq!(resolve(&r, &above, Kind::File), Ok(conmon.clone()));

        let through = bin.join("through");
        symlink("conmon", &through).expect("symlink");
        assert_eq!(resolve(&r, &through, Kind::File), Ok(conmon.clone()));
        assert_eq!(
            resolve(&r, &bin.join("../lib/podman/conmon"), Kind::File),
            Ok(conmon)
        );
    }

    #[test]
    fn a_symlinked_directory_resolves_for_a_directory_and_a_file_beneath_it() {
        let (_t, r) = root();
        let usr = dir(&r.join("usr"), 0o755);
        let helpers = dir(&usr.join("podman"), 0o755);
        let catatonit = file(&helpers.join("catatonit"), 0o755);
        let libexec = r.join("libexec");
        symlink("usr", &libexec).expect("symlink");
        assert_eq!(
            resolve(&r, &libexec.join("podman"), Kind::Dir),
            Ok(helpers.clone())
        );
        assert_eq!(
            resolve(&r, &libexec.join("podman/catatonit"), Kind::File),
            Ok(catatonit)
        );
        let link = r.join("helpers");
        symlink(&helpers, &link).expect("symlink");
        assert_eq!(resolve(&r, &link, Kind::Dir), Ok(helpers));
    }

    #[test]
    fn more_than_eight_links_are_refused() {
        let (_t, r) = root();
        let target = file(&r.join("target"), 0o755);
        let mut last = target.clone();
        for hop in 1..=9 {
            let link = r.join(format!("hop{hop}"));
            symlink(&last, &link).expect("symlink");
            last = link;
        }
        assert_eq!(MAX_LINKS, 8);
        assert_eq!(resolve(&r, &r.join("hop8"), Kind::File), Ok(target.clone()));
        assert_eq!(
            resolve(&r, &r.join("hop9"), Kind::File),
            Err(IoError::TooManyLinks {
                path: r.join("hop9"),
                limit: MAX_LINKS
            })
        );
        let looped = r.join("loop");
        symlink("loop", &looped).expect("symlink");
        assert_eq!(
            resolve(&r, &looped, Kind::File),
            Err(IoError::TooManyLinks {
                path: looped.clone(),
                limit: MAX_LINKS
            })
        );
        assert_eq!(
            IoError::TooManyLinks {
                path: looped.clone(),
                limit: 8
            }
            .to_string(),
            format!("more than 8 symlinks to follow: {looped:?}")
        );
    }

    #[test]
    fn the_final_target_must_exist_and_be_of_the_kind_asked_for() {
        let (_t, r) = root();
        let missing = r.join("missing");
        assert_eq!(
            resolve(&r, &missing, Kind::File),
            Err(IoError::Io {
                path: missing.clone(),
                kind: IoKind::NotFound
            })
        );
        let dangling = r.join("dangling");
        symlink(&missing, &dangling).expect("symlink");
        assert_eq!(
            resolve(&r, &dangling, Kind::File),
            Err(IoError::Io {
                path: missing,
                kind: IoKind::NotFound
            })
        );
        let d = dir(&r.join("d"), 0o755);
        assert_eq!(
            resolve(&r, &d, Kind::File),
            Err(IoError::NotRegularFile { path: d.clone() })
        );
        let f = file(&r.join("f"), 0o755);
        assert_eq!(
            resolve(&r, &f, Kind::Dir),
            Err(IoError::Io {
                path: f.clone(),
                kind: IoKind::NotADirectory
            })
        );
        assert_eq!(
            resolve(&r, &f.join("below"), Kind::File),
            Err(IoError::Io {
                path: f,
                kind: IoKind::NotADirectory
            })
        );
        assert_eq!(resolve(&r, &r, Kind::Dir), Ok(r.clone()));
    }

    #[test]
    fn the_walk_stays_beneath_its_root_and_starts_with_it() {
        let (_t, r) = root();
        let f = file(&r.join("f"), 0o755);
        let outside = tempfile::tempdir().expect("tempdir");
        let away = file(&outside.path().join("away"), 0o755);
        assert_eq!(
            resolve(&r, &away, Kind::File),
            Err(IoError::EscapesAnchor { path: away.clone() })
        );
        let link = r.join("out");
        symlink(&away, &link).expect("symlink");
        assert_eq!(
            resolve(&r, &link, Kind::File),
            Err(IoError::EscapesAnchor { path: away })
        );
        assert_eq!(
            resolve(&r, Path::new("f"), Kind::File),
            Err(IoError::RelativeAnchor {
                path: PathBuf::from("f")
            })
        );
        assert_eq!(
            root_owned_target_from(&r, &f, me().wrapping_add(1), Kind::File),
            Err(IoError::NotOwned {
                path: r.clone(),
                uid: me(),
                want: me().wrapping_add(1)
            })
        );
        chmod(&r, 0o775);
        assert_eq!(
            resolve(&r, &f, Kind::File),
            Err(IoError::InsecurePermissions {
                path: r.clone(),
                mode: 0o775
            })
        );
    }

    fn socket(path: &Path) -> std::os::unix::net::UnixListener {
        let held = std::os::unix::net::UnixListener::bind(path).expect("bind");
        chmod(path, 0o600);
        held
    }

    #[test]
    fn a_helper_socket_needs_its_own_owner_and_directories_of_root_or_that_owner() {
        let (_t, r) = root_in(tempfile::tempdir_in("/tmp").expect("tempdir"));
        let run = dir(&r.join("run"), 0o755);
        let mine = dir(&run.join("mine"), 0o700);
        let sock = mine.join("launch.sock");
        let _held = socket(&sock);
        assert_eq!(owned_socket_from(&r, &sock, me()), Ok(()));
        assert_eq!(
            owned_socket_from(&r, &sock, me().wrapping_add(1)),
            Err(IoError::NotOwnedByRootOr {
                path: r.clone(),
                uid: me(),
                want: me().wrapping_add(1)
            })
        );
        assert_eq!(
            IoError::NotOwnedByRootOr {
                path: r.clone(),
                uid: 7,
                want: 8
            }
            .to_string(),
            format!("owned by 7, require root or 8: {r:?}")
        );
        chmod(&mine, 0o770);
        assert_eq!(
            owned_socket_from(&r, &sock, me()),
            Err(IoError::InsecurePermissions {
                path: mine.clone(),
                mode: 0o770
            })
        );
        chmod(&mine, 0o700);
        chmod(&sock, 0o622);
        assert_eq!(
            owned_socket_from(&r, &sock, me()),
            Err(IoError::InsecurePermissions {
                path: sock.clone(),
                mode: 0o622
            })
        );
        chmod(&sock, 0o600);
        let plain = file(&mine.join("plain"), 0o600);
        assert_eq!(
            owned_socket_from(&r, &plain, me()),
            Err(IoError::Io {
                path: plain,
                kind: IoKind::Other {
                    raw: nix::libc::ENOTSOCK
                }
            })
        );
        assert_eq!(
            owned_socket_from(&r, &mine.join("gone.sock"), me()),
            Err(IoError::Io {
                path: mine.join("gone.sock"),
                kind: IoKind::NotFound
            })
        );
        let link = run.join("link.sock");
        symlink(&sock, &link).expect("symlink");
        assert_eq!(owned_socket_from(&r, &link, me()), Ok(()));
        assert_eq!(owned_socket_target_from(&r, &link, me()), Ok(sock.clone()));
        assert_eq!(owned_socket_target_from(&r, &sock, me()), Ok(sock));
    }

    #[test]
    fn a_group_writable_socket_is_admitted_and_an_other_writable_one_or_its_directory_is_not() {
        let (_t, r) = root_in(tempfile::tempdir_in("/tmp").expect("tempdir"));
        let run = dir(&r.join("run"), 0o755);
        let sock = run.join("order.sock");
        let _held = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        chmod(&sock, 0o660);
        assert_eq!(owned_socket_target_from(&r, &sock, me()), Ok(sock.clone()));
        let link = r.join("link.sock");
        symlink(&sock, &link).expect("symlink");
        assert_eq!(owned_socket_target_from(&r, &link, me()), Ok(sock.clone()));
        chmod(&sock, 0o662);
        assert_eq!(
            owned_socket_from(&r, &sock, me()),
            Err(IoError::InsecurePermissions {
                path: sock.clone(),
                mode: 0o662
            })
        );
        chmod(&sock, 0o660);
        chmod(&run, 0o775);
        assert_eq!(
            owned_socket_from(&r, &sock, me()),
            Err(IoError::InsecurePermissions {
                path: run.clone(),
                mode: 0o775
            })
        );
        chmod(&run, 0o755);
        let loose = dir(&r.join("loose"), 0o775);
        assert_eq!(
            root_owned_target_from(&r, &loose, me(), Kind::Dir),
            Err(IoError::InsecurePermissions {
                path: loose,
                mode: 0o775
            })
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_owned_socket_is_not_the_callers() {
        let pid1 = Path::new("/run/systemd/private");
        if me() == 0 || !pid1.exists() {
            return;
        }
        assert_eq!(
            owned_socket(pid1, me()),
            Err(IoError::NotOwned {
                path: pid1.to_path_buf(),
                uid: 0,
                want: me()
            })
        );
    }

    #[test]
    fn a_socket_directory_may_be_roots_while_the_socket_is_the_callers() {
        assert_eq!(owners(7), [0, 7]);
        assert!(owned_by(0, &owners(7)));
        assert!(owned_by(7, &owners(7)));
        assert!(!owned_by(8, &owners(7)));
    }

    #[test]
    fn a_missing_root_is_named() {
        let (_t, r) = root();
        let gone = r.join("gone");
        assert_eq!(
            resolve(&gone, &gone.join("f"), Kind::File),
            Err(IoError::Io {
                path: gone,
                kind: IoKind::NotFound
            })
        );
    }

    #[test]
    fn a_link_whose_directory_cannot_be_read_is_refused_naming_the_link() {
        crate::testutil::unprivileged(
            "trusted_path::tests::a_link_whose_directory_cannot_be_read_is_refused_naming_the_link",
            || {
                let (_t, r) = root();
                let target = file(&r.join("target"), 0o755);
                let search_only = dir(&r.join("search-only"), 0o755);
                let link = search_only.join("link");
                symlink(&target, &link).expect("symlink");
                chmod(&search_only, 0o311);
                let got = resolve(&r, &link, Kind::File);
                chmod(&search_only, 0o755);
                assert_eq!(
                    got,
                    Err(IoError::Io {
                        path: link,
                        kind: IoKind::PermissionDenied
                    })
                );
            },
        );
    }

    #[test]
    fn the_production_walk_starts_at_the_filesystem_root() {
        assert_eq!(
            root_owned_target(Path::new("/"), 0, Kind::Dir),
            Ok(PathBuf::from("/"))
        );
        if me() != 0 {
            assert_eq!(
                root_owned_target(Path::new("/"), me(), Kind::Dir),
                Err(IoError::NotOwned {
                    path: PathBuf::from("/"),
                    uid: 0,
                    want: me()
                })
            );
        }
    }
}
