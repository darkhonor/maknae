//! A host path another program will run or search, followed through its symlinks and held to
//! one owner from the root down (#809).

use crate::anchor::Kind;
use crate::dir::kind_of_mode;
use crate::error::{IoError, IoKind};
use crate::syscall::{self, mode_bits};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

pub const MAX_LINKS: usize = 8;
const WRITABLE_BY_OTHERS: u32 = 0o022;

enum Part {
    Up,
    Name(OsString),
}

/// [`root_owned_target_from`] walked from `/`.
pub fn root_owned_target(path: &Path, owner: u32, kind: Kind) -> Result<PathBuf, IoError> {
    root_owned_target_from(Path::new("/"), path, owner, kind)
}

/// The path `path` reaches beneath `from`, following at most [`MAX_LINKS`] symlinks. Every
/// directory from `from` down to each link and to the target, and the target itself, is owned
/// by `owner` and writable by no group or other user; each link is owned by `owner`, its own
/// mode unread because Linux reports `0777` for every symlink. The target is of `kind`.
/// `..` at `from` stays at `from`.
pub fn root_owned_target_from(
    from: &Path,
    path: &Path,
    owner: u32,
    kind: Kind,
) -> Result<PathBuf, IoError> {
    let mut rest = beneath(from, path)?;
    let mut at = from.to_path_buf();
    let mut found = trusted(&at, owner)?;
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
        let st = syscall::lstat_path(&next).map_err(|e| syscall::map_open_errno(e, &next))?;
        if kind_of_mode(mode_bits(st.st_mode)) != Kind::Symlink {
            found = trusted(&next, owner)?;
            at = next;
            continue;
        }
        if st.st_uid != owner {
            return Err(IoError::NotOwned {
                path: next,
                uid: st.st_uid,
                want: owner,
            });
        }
        links += 1;
        if links > MAX_LINKS {
            return Err(IoError::TooManyLinks {
                path: path.to_path_buf(),
                limit: MAX_LINKS,
            });
        }
        let parent =
            syscall::open_parent_by_path(&at).map_err(|e| syscall::map_open_errno(e, &at))?;
        let target = PathBuf::from(
            syscall::readlinkat_bounded(&parent, name.as_os_str())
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
    match (kind, found) {
        (want, got) if want == got => Ok(at),
        (Kind::Dir, _) => Err(IoError::Io {
            path: at,
            kind: IoKind::NotADirectory,
        }),
        _ => Err(IoError::NotRegularFile { path: at }),
    }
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

fn trusted(path: &Path, owner: u32) -> Result<Kind, IoError> {
    let st = syscall::lstat_path(path).map_err(|e| syscall::map_open_errno(e, path))?;
    let mode = mode_bits(st.st_mode);
    if mode & WRITABLE_BY_OTHERS != 0 {
        return Err(IoError::InsecurePermissions {
            path: path.to_path_buf(),
            mode: mode & 0o7777,
        });
    }
    if st.st_uid != owner {
        return Err(IoError::NotOwned {
            path: path.to_path_buf(),
            uid: st.st_uid,
            want: owner,
        });
    }
    Ok(kind_of_mode(mode))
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
        let t = tempfile::tempdir().expect("tempdir");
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
            format!("more than 8 symlinks to follow: {}", looped.display())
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
