//! The workspace paths a launch hides from its tool, found relative to the workspace descriptor
//! without following a link (#807).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::anchor::Kind;
use crate::error::IoError;

pub const MAX_WALK_ENTRIES: usize = 1_000_000;

/// Paths relative to the walked root, each list sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskSet {
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub specials: Vec<PathBuf>,
    /// The identity each directory above a masked path had when it was walked.
    pub ancestors: Vec<(PathBuf, (u64, u64))>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WalkError {
    TooLarge,
    /// A link whose own path a pattern names; the runtime would mount over its target.
    MaskedSymlink(PathBuf),
    Io(IoError),
}

impl From<IoError> for WalkError {
    fn from(e: IoError) -> Self {
        Self::Io(e)
    }
}

type FileId = (u64, u64);

#[derive(Default)]
struct Walk {
    set: MaskSet,
    matched: HashSet<FileId>,
    linked: Vec<(FileId, PathBuf)>,
    seen: usize,
}

/// A directory that `matches` is masked whole and walked only for the identities of its
/// multiply linked files; a matching regular file, and every other regular file with the
/// `(dev, ino)` of a masked one, is masked; a socket, FIFO or device is masked.
pub fn walk(
    ws: &OwnedFd,
    matches: &dyn Fn(&Path) -> bool,
    max_entries: usize,
) -> Result<MaskSet, WalkError> {
    let mut walk = Walk::default();
    let parent = nix::fcntl::openat(ws, "..", dir_flags(), nix::sys::stat::Mode::empty())
        .map_err(errno_at(Path::new("..")))?;
    let mut visited = HashSet::from([
        dir_id(&parent, Path::new(".."))?,
        dir_id(ws, Path::new(""))?,
    ]);
    let mut ids = HashMap::new();
    let mut pending = vec![(PathBuf::new(), false)];
    while let Some((rel, masked)) = pending.pop() {
        if rel.as_os_str().is_empty() {
            walk.directory(ws, &rel, masked, matches, max_entries, &mut pending)?;
        } else {
            let dir = crate::walk::walk_dirs(ws, Path::new(""), &rel, None)?;
            let id = dir_id(&dir, &rel)?;
            if !visited.insert(id) {
                return Err(WalkError::Io(IoError::EscapesAnchor { path: rel }));
            }
            if !masked {
                ids.insert(rel.clone(), id);
            }
            walk.directory(&dir, &rel, masked, matches, max_entries, &mut pending)?;
        }
    }
    let Walk {
        mut set,
        matched,
        linked,
        ..
    } = walk;
    set.files.extend(
        linked
            .into_iter()
            .filter(|(id, _)| matched.contains(id))
            .map(|(_, path)| path),
    );
    set.dirs.sort();
    set.files.sort();
    set.specials.sort();
    let mut ancestors = BTreeSet::new();
    for path in set.dirs.iter().chain(&set.files).chain(&set.specials) {
        for up in path.ancestors().skip(1) {
            if up.as_os_str().is_empty() {
                continue;
            }
            let id = ids.get(up).ok_or_else(|| IoError::EscapesAnchor {
                path: up.to_path_buf(),
            })?;
            ancestors.insert((up.to_path_buf(), *id));
        }
    }
    set.ancestors = ancestors.into_iter().collect();
    Ok(set)
}

impl Walk {
    fn directory<F: AsFd>(
        &mut self,
        dir: &F,
        rel: &Path,
        masked: bool,
        matches: &dyn Fn(&Path) -> bool,
        max_entries: usize,
        pending: &mut Vec<(PathBuf, bool)>,
    ) -> Result<(), WalkError> {
        for entry in crate::dir::enumerate_fd(dir, rel)? {
            if entry.name == OsStr::new(".") || entry.name == OsStr::new("..") {
                continue;
            }
            self.seen += 1;
            if self.seen > max_entries {
                return Err(WalkError::TooLarge);
            }
            let path = rel.join(&entry.name);
            match entry.kind {
                Kind::Dir if masked => pending.push((path, true)),
                Kind::File if masked => {
                    let (id, linked) = identity(dir, &entry.name, &path)?;
                    if linked {
                        self.matched.insert(id);
                    }
                }
                Kind::Symlink | Kind::Other if masked => {}
                Kind::Dir if matches(&path) => {
                    self.set.dirs.push(path.clone());
                    pending.push((path, true));
                }
                Kind::Dir => pending.push((path, false)),
                Kind::File => {
                    let (id, linked) = identity(dir, &entry.name, &path)?;
                    if matches(&path) {
                        self.matched.insert(id);
                        self.set.files.push(path);
                    } else if linked {
                        self.linked.push((id, path));
                    }
                }
                Kind::Symlink if matches(&path) => return Err(WalkError::MaskedSymlink(path)),
                Kind::Symlink => {}
                Kind::Other => self.set.specials.push(path),
            }
        }
        Ok(())
    }
}

fn dir_flags() -> nix::fcntl::OFlag {
    use nix::fcntl::OFlag;
    OFlag::O_RDONLY
        .union(OFlag::O_DIRECTORY)
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_CLOEXEC)
}

fn errno_at(path: &Path) -> impl FnOnce(nix::errno::Errno) -> IoError + '_ {
    move |e| crate::checks::map_errno_no_disambiguation(e, path)
}

fn dir_id<F: AsFd>(dir: &F, path: &Path) -> Result<FileId, IoError> {
    let st = crate::syscall::fstat(dir).map_err(errno_at(path))?;
    Ok(crate::syscall::file_id(&st))
}

fn identity<F: AsFd>(dir: &F, name: &OsStr, path: &Path) -> Result<(FileId, bool), IoError> {
    let st = crate::syscall::fstatat_nofollow(dir, name).map_err(errno_at(path))?;
    Ok((
        crate::syscall::file_id(&st),
        crate::syscall::nlink_count(st.st_nlink) >= 2,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn ws() -> (tempfile::TempDir, OwnedFd) {
        ws_in(tempfile::tempdir().unwrap())
    }

    fn ws_in(t: tempfile::TempDir) -> (tempfile::TempDir, OwnedFd) {
        let fd = nix::fcntl::open(
            t.path(),
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
            nix::sys::stat::Mode::empty(),
        )
        .unwrap();
        (t, fd)
    }

    fn named(names: &'static [&'static str]) -> impl Fn(&Path) -> bool {
        move |p: &Path| {
            p.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|n| names.contains(&n))
        }
    }

    fn id_of(p: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    fn paths(v: &[&str]) -> Vec<PathBuf> {
        v.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn a_matching_directory_is_masked_whole() {
        let (t, fd) = ws();
        let root = t.path();
        std::fs::create_dir_all(root.join("src/secrets/inner")).unwrap();
        std::fs::write(root.join("src/secrets/inner/.env"), b"x").unwrap();
        std::fs::write(root.join("src/secrets/key"), b"x").unwrap();
        std::fs::write(root.join("src/.env"), b"x").unwrap();
        std::fs::write(root.join("src/main.rs"), b"x").unwrap();
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::write(root.join("a/b/c/.env"), b"x").unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let matcher = named(&["secrets", ".env"]);
        let set = walk(
            &fd,
            &|p: &Path| {
                asked.borrow_mut().push(p.to_path_buf());
                matcher(p)
            },
            MAX_WALK_ENTRIES,
        )
        .unwrap();
        assert_eq!(
            set,
            MaskSet {
                dirs: paths(&["src/secrets"]),
                files: paths(&["a/b/c/.env", "src/.env"]),
                specials: vec![],
                ancestors: ["a", "a/b", "a/b/c", "src"]
                    .iter()
                    .map(|d| (PathBuf::from(d), id_of(&root.join(d))))
                    .collect(),
            }
        );
        assert!(asked
            .borrow()
            .iter()
            .all(|p| p == Path::new("src/secrets") || !p.starts_with("src/secrets")));
    }

    #[test]
    fn a_hard_link_alias_of_a_match_is_masked() {
        let (t, fd) = ws();
        let root = t.path();
        std::fs::create_dir(root.join("d")).unwrap();
        std::fs::write(root.join(".env"), b"secret").unwrap();
        std::fs::hard_link(root.join(".env"), root.join("d/alias")).unwrap();
        std::fs::hard_link(root.join(".env"), root.join("z-alias")).unwrap();
        std::fs::write(root.join("plain"), b"x").unwrap();
        std::fs::write(root.join("linked"), b"x").unwrap();
        std::fs::hard_link(root.join("linked"), root.join("linked2")).unwrap();
        let set = walk(&fd, &named(&[".env"]), MAX_WALK_ENTRIES).unwrap();
        assert_eq!(set.files, paths(&[".env", "d/alias", "z-alias"]));
        assert!(set.dirs.is_empty() && set.specials.is_empty());
    }

    #[test]
    fn a_socket_and_a_fifo_are_masked() {
        let (t, fd) = ws_in(tempfile::tempdir_in("/tmp").unwrap());
        let root = t.path();
        std::fs::create_dir(root.join("run")).unwrap();
        let _l = std::os::unix::net::UnixListener::bind(root.join("run/agent.sock")).unwrap();
        nix::unistd::mkfifo(&root.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let set = walk(&fd, &named(&[]), MAX_WALK_ENTRIES).unwrap();
        assert_eq!(set.specials, paths(&["pipe", "run/agent.sock"]));
        assert!(set.dirs.is_empty() && set.files.is_empty());
    }

    #[test]
    fn a_symlink_is_never_followed() {
        let (t, fd) = ws();
        let root = t.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("secrets")).unwrap();
        std::fs::write(outside.path().join(".env"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("out")).unwrap();
        std::os::unix::fs::symlink(outside.path().join(".env"), root.join("link")).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("real/.env"), b"x").unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let matcher = named(&["secrets", ".env"]);
        let set = walk(
            &fd,
            &|p: &Path| {
                asked.borrow_mut().push(p.to_path_buf());
                matcher(p)
            },
            MAX_WALK_ENTRIES,
        )
        .unwrap();
        assert_eq!(set.files, paths(&["real/.env"]));
        assert!(set.dirs.is_empty() && set.specials.is_empty());
        assert!(asked
            .borrow()
            .iter()
            .all(|p| p == Path::new("out") || !p.starts_with("out")));
    }

    #[test]
    fn a_directory_swapped_for_a_link_mid_walk_is_refused() {
        let (t, fd) = ws();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = t.path().to_path_buf();
        let swapped = std::cell::Cell::new(false);
        let r = walk(
            &fd,
            &|p: &Path| {
                if p == Path::new("a") && !swapped.replace(true) {
                    std::fs::rename(root.join("a"), root.join("moved")).unwrap();
                    std::os::unix::fs::symlink(outside.path(), root.join("a")).unwrap();
                }
                false
            },
            MAX_WALK_ENTRIES,
        );
        assert!(
            matches!(r, Err(WalkError::Io(IoError::Symlink { .. }))),
            "{r:?}"
        );
    }

    #[test]
    fn a_hard_link_alias_of_a_file_in_a_masked_directory_is_masked() {
        for alias in ["a-alias", "z-alias", "m/inner-alias"] {
            let (t, fd) = ws();
            let root = t.path();
            std::fs::create_dir_all(root.join("m/secrets/deep")).unwrap();
            std::fs::write(root.join("m/secrets/deep/key"), b"secret").unwrap();
            std::fs::write(root.join("m/secrets/single"), b"x").unwrap();
            nix::unistd::mkfifo(&root.join("m/secrets/pipe"), nix::sys::stat::Mode::S_IRWXU)
                .unwrap();
            std::os::unix::fs::symlink(root.join("plain"), root.join("m/secrets/link")).unwrap();
            std::fs::hard_link(root.join("m/secrets/deep/key"), root.join(alias)).unwrap();
            std::fs::write(root.join("plain"), b"x").unwrap();
            let set = walk(&fd, &named(&["secrets"]), MAX_WALK_ENTRIES).unwrap();
            assert_eq!(
                set,
                MaskSet {
                    dirs: paths(&["m/secrets"]),
                    files: paths(&[alias]),
                    specials: vec![],
                    ancestors: vec![(PathBuf::from("m"), id_of(&root.join("m")))],
                },
                "{alias}"
            );
        }
    }

    #[test]
    fn each_directory_above_a_masked_path_is_recorded_at_its_identity() {
        let (t, fd) = ws();
        let root = t.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::create_dir(root.join("other")).unwrap();
        std::fs::write(root.join("a/b/.env"), b"x").unwrap();
        std::fs::write(root.join("other/plain"), b"x").unwrap();
        let before = id_of(&root.join("a"));
        let set = walk(&fd, &named(&[".env"]), MAX_WALK_ENTRIES).unwrap();
        assert_eq!(
            set.ancestors,
            [
                (PathBuf::from("a"), before),
                (PathBuf::from("a/b"), id_of(&root.join("a/b"))),
            ]
        );
    }

    #[test]
    fn entries_under_a_masked_directory_count_toward_the_cap() {
        let (t, fd) = ws();
        std::fs::create_dir_all(t.path().join("secrets/d")).unwrap();
        for n in ["secrets/1", "secrets/d/2"] {
            std::fs::write(t.path().join(n), b"x").unwrap();
        }
        assert_eq!(walk(&fd, &named(&["secrets"]), 3), Err(WalkError::TooLarge));
        assert_eq!(
            walk(&fd, &named(&["secrets"]), 4).unwrap().dirs,
            paths(&["secrets"])
        );
    }

    #[test]
    fn a_symlink_whose_name_matches_a_mask_pattern_refuses_the_walk() {
        let (t, fd) = ws();
        let root = t.path();
        std::fs::create_dir(root.join("cfg")).unwrap();
        std::fs::write(root.join("cfg/prod"), b"secret").unwrap();
        std::os::unix::fs::symlink("prod", root.join("cfg/.env")).unwrap();
        assert_eq!(
            walk(&fd, &named(&[".env"]), MAX_WALK_ENTRIES),
            Err(WalkError::MaskedSymlink(PathBuf::from("cfg/.env")))
        );
    }

    #[test]
    fn a_matching_symlink_under_a_masked_directory_does_not_refuse() {
        let (t, fd) = ws();
        let root = t.path();
        std::fs::create_dir(root.join("secrets")).unwrap();
        std::fs::write(root.join("secrets/prod"), b"secret").unwrap();
        std::os::unix::fs::symlink("prod", root.join("secrets/.env")).unwrap();
        let set = walk(&fd, &named(&["secrets", ".env"]), MAX_WALK_ENTRIES).unwrap();
        assert_eq!(set.dirs, paths(&["secrets"]));
        assert!(set.files.is_empty() && set.specials.is_empty());
    }

    #[test]
    fn a_walk_over_the_cap_refuses() {
        let (t, fd) = ws();
        std::fs::create_dir(t.path().join("d")).unwrap();
        for n in ["d/1", "d/2", "3", "4"] {
            std::fs::write(t.path().join(n), b"x").unwrap();
        }
        assert_eq!(walk(&fd, &named(&[]), 4), Err(WalkError::TooLarge));
        assert_eq!(walk(&fd, &named(&[]), 5), Ok(MaskSet::default()));
        std::fs::remove_dir_all(t.path().join("d")).unwrap();
        assert_eq!(walk(&fd, &named(&[]), 1), Err(WalkError::TooLarge));
        assert_eq!(
            walk(&fd, &named(&["4"]), 2),
            Ok(MaskSet {
                files: paths(&["4"]),
                ..MaskSet::default()
            })
        );
    }

    #[test]
    fn a_workspace_whose_parent_cannot_be_opened_refuses() {
        use std::os::unix::fs::PermissionsExt;
        if crate::effective_uid() == 0 {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let parent = t.path().join("parent");
        std::fs::create_dir_all(parent.join("ws")).unwrap();
        let fd = nix::fcntl::open(
            &parent.join("ws"),
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
            nix::sys::stat::Mode::empty(),
        )
        .unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o311)).unwrap();
        let r = walk(&fd, &named(&[]), MAX_WALK_ENTRIES);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(&r, Err(WalkError::Io(e)) if e.to_string().contains("..")),
            "{r:?}"
        );
    }

    #[test]
    fn a_file_removed_mid_walk_refuses() {
        let (t, fd) = ws();
        let root = t.path().to_path_buf();
        for n in ["one", "two"] {
            std::fs::write(root.join(n), b"x").unwrap();
        }
        let removed = std::cell::Cell::new(false);
        let r = walk(
            &fd,
            &|p: &Path| {
                if !removed.replace(true) {
                    let other = if p == Path::new("one") { "two" } else { "one" };
                    std::fs::remove_file(root.join(other)).unwrap();
                }
                false
            },
            MAX_WALK_ENTRIES,
        );
        assert!(
            matches!(
                &r,
                Err(WalkError::Io(IoError::Io {
                    kind: crate::IoKind::NotFound,
                    ..
                }))
            ),
            "{r:?}"
        );
    }

    #[test]
    fn a_directory_moved_onto_a_sibling_mid_walk_is_refused() {
        let (t, fd) = ws();
        let root = t.path().to_path_buf();
        for d in ["a", "b"] {
            std::fs::create_dir(root.join(d)).unwrap();
            std::fs::write(root.join(d).join("f"), b"x").unwrap();
        }
        let moved = std::cell::Cell::new(false);
        let r = walk(
            &fd,
            &|p: &Path| {
                let mut parts = p.components();
                if let (Some(first), Some(_)) = (parts.next(), parts.next()) {
                    if !moved.replace(true) {
                        let here = first.as_os_str();
                        let other = if here == "a" { "b" } else { "a" };
                        std::fs::rename(root.join(other), root.join("old")).unwrap();
                        std::fs::rename(root.join(here), root.join(other)).unwrap();
                    }
                }
                false
            },
            MAX_WALK_ENTRIES,
        );
        assert!(
            matches!(&r, Err(WalkError::Io(IoError::EscapesAnchor { .. }))),
            "{r:?}"
        );
    }
}
