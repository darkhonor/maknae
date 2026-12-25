//! Host network facts: the subordinate uid ranges of an account and the host's DNS resolvers.

use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::Path;

use crate::anchor::{parent_anchor, read_absolute};
use crate::checks::TargetRequired;
use crate::error::{IoError, IoKind};
use crate::StrategyPref;

const SUBUID: &str = "/etc/subuid";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLVER_ACCOUNT: &str = "systemd-resolve";
const MAX_TABLE_BYTES: u64 = 1 << 20;

pub fn subordinate_uids(account: &str, uid: u32) -> Result<Vec<RangeInclusive<u32>>, IoError> {
    subordinate_uids_at(Path::new(SUBUID), account, uid)
}

pub fn host_resolvers() -> Result<Vec<IpAddr>, IoError> {
    resolvers_at(Path::new(RESOLV_CONF), RESOLVER_ACCOUNT)
}

fn subordinate_uids_at(
    path: &Path,
    account: &str,
    uid: u32,
) -> Result<Vec<RangeInclusive<u32>>, IoError> {
    let required = TargetRequired {
        owner: Some(0),
        mode_mask: Some(0o022),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MAX_TABLE_BYTES),
    };
    match read_absolute(path, required, StrategyPref::Auto) {
        Ok(out) => parse_subordinate_uids(&String::from_utf8_lossy(&out.value), account, uid, path),
        Err(e) if is_absent(&e) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn resolvers_at(path: &Path, resolver_account: &str) -> Result<Vec<IpAddr>, IoError> {
    match read_resolv_conf(path, resolver_account) {
        Ok(text) => Ok(parse_resolvers(&text)),
        Err(e) if is_absent(&e) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn is_absent(e: &IoError) -> bool {
    matches!(
        e,
        IoError::Io {
            kind: IoKind::NotFound,
            ..
        }
    )
}

fn read_resolv_conf(path: &Path, resolver_account: &str) -> Result<String, IoError> {
    let (anchor, name) = parent_anchor(path, StrategyPref::Auto)?;
    let name = name.to_str().ok_or_else(|| IoError::NonUtf8Component {
        path: path.to_path_buf(),
    })?;
    let real = match anchor.link_target(name)? {
        Some(link) => path.parent().unwrap_or(Path::new("/")).join(link),
        None => path.to_path_buf(),
    };
    let mut required = TargetRequired {
        owner: Some(0),
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: Some(MAX_TABLE_BYTES),
    };
    let out = match read_absolute(&real, required.clone(), StrategyPref::Auto) {
        Err(IoError::NotOwned { uid, path, want }) => match crate::user_by_name(resolver_account) {
            Ok(Some(user)) if user.uid.as_raw() == uid => {
                required.owner = Some(uid);
                read_absolute(&real, required, StrategyPref::Auto)?
            }
            _ => return Err(IoError::NotOwned { uid, path, want }),
        },
        other => other?,
    };
    Ok(String::from_utf8_lossy(&out.value).into_owned())
}

pub(crate) fn parse_subordinate_uids(
    text: &str,
    account: &str,
    uid: u32,
    path: &Path,
) -> Result<Vec<RangeInclusive<u32>>, IoError> {
    let uid = uid.to_string();
    let mut ranges = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let fields: Vec<&str> = line.trim().split(':').collect();
        if fields[0] != account && fields[0] != uid {
            continue;
        }
        let unusable = || IoError::Unusable {
            path: path.to_path_buf(),
            line: index + 1,
        };
        let [_, start, count] = fields[..] else {
            return Err(unusable());
        };
        let start: u32 = start.parse().map_err(|_| unusable())?;
        let count: u32 = count.parse().map_err(|_| unusable())?;
        let last = count
            .checked_sub(1)
            .and_then(|extra| start.checked_add(extra))
            .ok_or_else(unusable)?;
        ranges.push(start..=last);
    }
    Ok(ranges)
}

pub(crate) fn parse_resolvers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("nameserver"), Some(address)) => address.parse().ok(),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    fn one(first: u32, last: u32) -> Vec<RangeInclusive<u32>> {
        std::iter::once(first..=last).collect()
    }

    fn parse(text: &str) -> Result<Vec<RangeInclusive<u32>>, IoError> {
        parse_subordinate_uids(text, "hobi", 1001, Path::new("/etc/subuid"))
    }

    #[test]
    fn subuid_line_by_name_and_by_uid_both_match() {
        assert_eq!(parse("hobi:100000:65536\n"), Ok(one(100000, 165535)));
        assert_eq!(parse("1001:200000:10\n"), Ok(one(200000, 200009)));
    }

    #[test]
    fn two_lines_give_two_ranges() {
        assert_eq!(
            parse("hobi:100000:10\n1001:300000:5\n"),
            Ok(vec![100000..=100009, 300000..=300004])
        );
    }

    #[test]
    fn no_line_gives_no_ranges() {
        assert_eq!(parse(""), Ok(vec![]));
    }

    #[test]
    fn an_absent_subuid_file_gives_no_ranges() {
        let d = scratch();
        assert_eq!(
            subordinate_uids_at(&d.path().join("subuid"), "hobi", 1001),
            Ok(vec![])
        );
    }

    #[test]
    fn count_zero_is_refused() {
        assert!(matches!(
            parse("hobi:100000:0\n"),
            Err(IoError::Unusable { line: 1, .. })
        ));
    }

    #[test]
    fn range_past_u32_max_is_refused() {
        assert!(matches!(
            parse("# c\nhobi:4294967295:2\n"),
            Err(IoError::Unusable { line: 2, .. })
        ));
        assert_eq!(parse("hobi:4294967295:1\n"), Ok(one(u32::MAX, u32::MAX)));
    }

    #[test]
    fn a_malformed_line_for_the_account_is_refused() {
        for bad in ["hobi:1\n", "hobi:x:5\n", "hobi:1:y\n", "hobi:1:2:3\n"] {
            assert!(matches!(parse(bad), Err(IoError::Unusable { .. })), "{bad}");
        }
    }

    #[test]
    fn other_accounts_lines_are_ignored() {
        assert_eq!(
            parse("jimin:100000:65536\n10010:5:5\nhobi2:7:7\ngarbage\n"),
            Ok(vec![])
        );
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        assert_eq!(parse("# hobi:1:1\n\n   \nhobi:5:2\n"), Ok(one(5, 6)));
    }

    #[test]
    fn nameserver_lines_parse_v4_and_v6() {
        assert_eq!(
            parse_resolvers("nameserver 10.0.0.2\nnameserver 2001:db8::1\n"),
            vec![
                "10.0.0.2".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap()
            ]
        );
    }

    #[test]
    fn zone_qualified_nameserver_is_skipped() {
        assert_eq!(
            parse_resolvers("nameserver fe80::1%eth0\nnameserver 10.0.0.2\n"),
            vec!["10.0.0.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn options_and_search_lines_are_ignored() {
        assert_eq!(
            parse_resolvers(
                "# nameserver 1.1.1.1\nsearch lab.local\noptions edns0\nnameserver\nnameserver nonsense\n"
            ),
            Vec::<IpAddr>::new()
        );
    }

    fn scratch() -> tempfile::TempDir {
        let d = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn me() -> String {
        crate::user_by_uid(nix::unistd::geteuid().as_raw())
            .unwrap()
            .expect("the test user has an account")
            .name
    }

    fn make_owned_by_someone_else(path: &Path) {
        if nix::unistd::geteuid().is_root() {
            std::os::unix::fs::chown(path, Some(65534), Some(65534)).unwrap();
        }
    }

    fn resolv_target(d: &tempfile::TempDir, mode: u32) -> (PathBuf, PathBuf) {
        let target = d.path().join("stub-resolv.conf");
        std::fs::write(&target, "nameserver 10.1.2.3\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).unwrap();
        let link = d.path().join("resolv.conf");
        symlink("stub-resolv.conf", &link).unwrap();
        (link, target)
    }

    fn expect_read(path: &Path, account: &str) -> Vec<IpAddr> {
        resolvers_at(path, account).expect("read")
    }

    #[test]
    fn a_symlinked_resolv_conf_is_read_through_its_target() {
        let d = scratch();
        let (link, target) = resolv_target(&d, 0o644);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let account = if nix::unistd::geteuid().is_root() {
            "root".to_string()
        } else {
            me()
        };
        assert_eq!(
            expect_read(&link, &account),
            vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn a_group_writable_resolv_conf_target_is_refused() {
        let d = scratch();
        let (link, _) = resolv_target(&d, 0o664);
        let account = me();
        assert!(matches!(
            resolvers_at(&link, &account),
            Err(IoError::InsecurePermissions { .. })
        ));
    }

    #[test]
    fn a_target_owned_by_systemd_resolve_is_read() {
        let d = scratch();
        let (link, target) = resolv_target(&d, 0o644);
        let owner = if nix::unistd::geteuid().is_root() {
            make_owned_by_someone_else(&target);
            crate::user_by_uid(65534)
                .unwrap()
                .expect("uid 65534 has an account")
                .name
        } else {
            me()
        };
        assert_eq!(
            expect_read(&link, &owner),
            vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn the_resolver_account_is_systemd_resolve() {
        assert_eq!(RESOLVER_ACCOUNT, "systemd-resolve");
    }

    #[test]
    fn a_target_owned_by_another_account_is_refused() {
        let d = scratch();
        let (link, target) = resolv_target(&d, 0o644);
        make_owned_by_someone_else(&target);
        for account in ["no-such-account-maknae-566", "root"] {
            assert!(
                matches!(resolvers_at(&link, account), Err(IoError::NotOwned { .. })),
                "{account}"
            );
        }
    }

    #[test]
    fn a_dangling_or_absent_resolv_conf_gives_no_resolvers() {
        let d = scratch();
        let link = d.path().join("resolv.conf");
        assert_eq!(resolvers_at(&link, "root"), Ok(vec![]));
        symlink("nowhere", &link).unwrap();
        assert_eq!(resolvers_at(&link, "root"), Ok(vec![]));
    }

    #[test]
    fn a_plain_resolv_conf_is_read_directly() {
        let d = scratch();
        let f = d.path().join("resolv.conf");
        std::fs::write(&f, "nameserver 10.9.9.9\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let account = me();
        assert_eq!(
            resolvers_at(&f, &account),
            Ok(vec!["10.9.9.9".parse::<IpAddr>().unwrap()])
        );
    }

    #[test]
    fn a_chained_link_is_refused() {
        let d = scratch();
        let (link, target) = resolv_target(&d, 0o644);
        std::fs::remove_file(&target).unwrap();
        std::fs::write(d.path().join("real"), "nameserver 10.0.0.1\n").unwrap();
        symlink("real", &target).unwrap();
        assert!(resolvers_at(&link, &me()).is_err());
    }

    #[test]
    fn a_subuid_file_not_owned_by_root_is_refused() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let d = scratch();
        let f = d.path().join("subuid");
        std::fs::write(&f, "hobi:100000:10\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            subordinate_uids_at(&f, "hobi", 1001),
            Err(IoError::NotOwned { .. })
        ));
    }

    #[test]
    fn a_root_owned_table_is_parsed() {
        assert_eq!(
            subordinate_uids_at(
                Path::new("/etc/hosts"),
                "no-such-account-maknae-566",
                u32::MAX
            ),
            Ok(vec![])
        );
    }

    #[test]
    fn a_resolv_conf_in_a_missing_directory_gives_no_resolvers() {
        let d = scratch();
        assert_eq!(
            resolvers_at(&d.path().join("absent/resolv.conf"), "root"),
            Ok(vec![])
        );
    }

    #[test]
    fn a_non_utf8_resolv_conf_name_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let d = scratch();
        let path = d
            .path()
            .join(std::ffi::OsStr::from_bytes(b"resolv\xff.conf"));
        assert!(matches!(
            resolvers_at(&path, "root"),
            Err(IoError::NonUtf8Component { .. })
        ));
    }

    #[test]
    fn an_oversized_target_owned_by_the_resolver_account_is_refused() {
        let d = scratch();
        let f = d.path().join("resolv.conf");
        std::fs::write(&f, vec![b'#'; MAX_TABLE_BYTES as usize + 1]).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let owner = if nix::unistd::geteuid().is_root() {
            make_owned_by_someone_else(&f);
            crate::user_by_uid(65534)
                .unwrap()
                .expect("uid 65534 has an account")
                .name
        } else {
            me()
        };
        let refused = resolvers_at(&f, &owner);
        assert!(
            refused.is_err() && !matches!(refused, Err(IoError::NotOwned { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn the_public_readers_read_the_host_files() {
        assert_eq!(
            host_resolvers(),
            resolvers_at(Path::new(RESOLV_CONF), RESOLVER_ACCOUNT)
        );
        let account = me();
        let uid = nix::unistd::geteuid().as_raw();
        assert_eq!(
            subordinate_uids(&account, uid),
            subordinate_uids_at(Path::new(SUBUID), &account, uid)
        );
    }
}
