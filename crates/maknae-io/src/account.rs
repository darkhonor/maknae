//! Host account and group facts: the one place a uid becomes an account and its groups.
use crate::account_facts::{
    account_of, named_group_db, AccountLookupError, DaemonFacts, HostAccount, Passwd,
    MAKNAE_AGENTS_GROUP, MAKNAE_DAEMON_ACCOUNTS, MAKNAE_GROUP,
};
use nix::errno::Errno;
use nix::unistd::{Gid, Group, Uid, User};

/// The passwd and group lookups report "not found" as `Ok(None)`, `ENOENT`, `ESRCH`,
/// `EBADF` or `EPERM`; every other errno, `ERANGE` and errno 0 included, is a failure.
pub fn not_found_is_none<T>(r: Result<Option<T>, Errno>) -> Result<Option<T>, Errno> {
    match r {
        Ok(found) => Ok(found),
        Err(Errno::ENOENT | Errno::ESRCH | Errno::EBADF | Errno::EPERM) => Ok(None),
        Err(e) => Err(e),
    }
}

// nix reads errno on a non-zero return; macOS getpw*_r returns ERANGE without setting
// it, so a stale not-found errno must not survive to the classification.
fn getpwuid(uid: u32) -> Result<Option<User>, Errno> {
    Errno::clear();
    User::from_uid(Uid::from_raw(uid))
}

pub fn user_by_uid(uid: u32) -> Result<Option<User>, Errno> {
    not_found_is_none(getpwuid(uid))
}

pub fn user_by_name(name: &str) -> Result<Option<User>, Errno> {
    Errno::clear();
    not_found_is_none(User::from_name(name))
}

pub fn group_by_name(name: &str) -> Result<Option<Group>, Errno> {
    Errno::clear();
    not_found_is_none(Group::from_name(name))
}

pub fn group_by_gid(gid: u32) -> Result<Option<Group>, Errno> {
    Errno::clear();
    not_found_is_none(Group::from_gid(Gid::from_raw(gid)))
}

impl From<User> for Passwd {
    fn from(u: User) -> Self {
        Passwd {
            uid: u.uid.as_raw(),
            name: u.name,
            gid: u.gid.as_raw(),
            shell: u.shell.to_string_lossy().into_owned(),
            dir: u.dir,
        }
    }
}

#[cfg(target_os = "linux")]
fn supplementary_groups(name: &str, gid: Gid) -> Result<Vec<Gid>, String> {
    let cname = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
    nix::unistd::getgrouplist(&cname, gid).map_err(|e| e.to_string())
}

// nix cfg-gates getgrouplist out on Apple targets; gr_mem carries membership there.
#[cfg(not(target_os = "linux"))]
fn supplementary_groups(_name: &str, _gid: Gid) -> Result<Vec<Gid>, String> {
    Ok(Vec::new())
}

fn maknae_groups(daemon_gids: &[u32]) -> Result<Vec<Group>, String> {
    let named = [MAKNAE_GROUP, MAKNAE_AGENTS_GROUP]
        .into_iter()
        .map(|n| group_by_name(n).map_err(|e| e.to_string()));
    let daemon = daemon_gids
        .iter()
        .map(|g| group_by_gid(*g).map_err(|e| e.to_string()));
    let mut found = Vec::new();
    for group in named.chain(daemon) {
        found.extend(group?);
    }
    Ok(found)
}

pub fn host_account(uid: u32) -> Result<Option<HostAccount>, AccountLookupError> {
    account_with(uid, getpwuid)
}

fn account_with(
    uid: u32,
    lookup: fn(u32) -> Result<Option<User>, Errno>,
) -> Result<Option<HostAccount>, AccountLookupError> {
    let Some(user) =
        not_found_is_none(lookup(uid)).map_err(|e| AccountLookupError::Resolve(e.to_string()))?
    else {
        return Ok(None);
    };
    let groups_db = named_group_db(&user.name, daemon_facts(), maknae_groups)?;
    account_of(user.into(), Ok(groups_db), supplementary_groups).map(Some)
}

/// Whether `uid` is in `group` now: as its primary group, a `gr_mem` entry or a group the NSS
/// supplementary lookup lists. An unknown uid or group is in no group; a lookup that fails is an
/// error.
pub fn in_group(uid: u32, group: &str) -> std::io::Result<bool> {
    in_group_with(uid, group, getpwuid, group_by_name)
}

type UserLookup = fn(u32) -> Result<Option<User>, Errno>;
type GroupLookup = fn(&str) -> Result<Option<Group>, Errno>;

fn in_group_with(
    uid: u32,
    group: &str,
    user: UserLookup,
    named: GroupLookup,
) -> std::io::Result<bool> {
    let Some(user) = not_found_is_none(user(uid))? else {
        return Ok(false);
    };
    let Some(group) = named(group)? else {
        return Ok(false);
    };
    let gid = group.gid.as_raw();
    let account = account_of(user.into(), Ok(vec![group]), supplementary_groups)
        .map_err(std::io::Error::other)?;
    Ok(account.named_groups.contains(&gid))
}

/// The primary gid of `uid`'s account; a uid with no account is `NotFound`.
pub fn primary_gid(uid: u32) -> std::io::Result<u32> {
    primary_gid_with(uid, getpwuid)
}

fn primary_gid_with(uid: u32, user: UserLookup) -> std::io::Result<u32> {
    not_found_is_none(user(uid))?
        .map(|u| u.gid.as_raw())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("uid {uid} has no account"),
            )
        })
}

pub fn group_gid(name: &str) -> Result<Option<u32>, AccountLookupError> {
    Ok(group_by_name(name)
        .map_err(|e| AccountLookupError::Resolve(e.to_string()))?
        .map(|g| g.gid.as_raw()))
}

pub fn maknae_agents_gid() -> Result<Option<u32>, AccountLookupError> {
    group_gid(MAKNAE_AGENTS_GROUP)
}

/// Whether the directory holds `uid`'s account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    Unknown(String),
}

/// `Absent` only when `uid` has no entry, then `canary` resolves, then `uid` has no entry
/// again; every other answer is `Present` or `Unknown`.
pub fn presence(uid: u32, canary: Option<&str>) -> Presence {
    presence_with(uid, canary, &getpwuid, &|name| {
        Errno::clear();
        User::from_name(name)
    })
}

fn presence_with(
    uid: u32,
    canary: Option<&str>,
    user: &dyn Fn(u32) -> Result<Option<User>, Errno>,
    named: &dyn Fn(&str) -> Result<Option<User>, Errno>,
) -> Presence {
    let entry = || match not_found_is_none(user(uid)) {
        Ok(Some(_)) => Some(Presence::Present),
        Ok(None) => None,
        Err(e) => Some(Presence::Unknown(format!(
            "the lookup of uid {uid} failed: {e}"
        ))),
    };
    if let Some(answer) = entry() {
        return answer;
    }
    let Some(canary) = canary else {
        return Presence::Unknown("no directory canary is configured".into());
    };
    match not_found_is_none(named(canary)) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Presence::Unknown(format!("the directory canary {canary} does not resolve"))
        }
        Err(e) => {
            return Presence::Unknown(format!(
                "the lookup of the directory canary {canary} failed: {e}"
            ))
        }
    }
    entry().unwrap_or(Presence::Absent)
}

pub fn daemon_facts() -> Result<DaemonFacts, AccountLookupError> {
    let resolve = |e: nix::Error| AccountLookupError::Resolve(e.to_string());
    let mut users = Vec::new();
    let mut groups = Vec::new();
    for name in MAKNAE_DAEMON_ACCOUNTS {
        if let Some(user) = user_by_name(name).map_err(resolve)? {
            users.push((user.uid.as_raw(), user.gid.as_raw()));
        }
        if let Some(group) = group_by_name(name).map_err(resolve)? {
            groups.push(group.gid.as_raw());
        }
    }
    Ok(DaemonFacts::assemble(&users, &groups))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_not_found_errno_is_none_and_any_other_errno_is_a_failure() {
        for e in [Errno::ENOENT, Errno::ESRCH, Errno::EBADF, Errno::EPERM] {
            assert_eq!(not_found_is_none::<u32>(Err(e)), Ok(None), "{e}");
        }
        for e in [Errno::ERANGE, Errno::EIO, Errno::UnknownErrno] {
            assert_eq!(not_found_is_none::<u32>(Err(e)), Err(e), "{e}");
        }
        assert_eq!(not_found_is_none(Ok(Some(7))), Ok(Some(7)));
        assert_eq!(not_found_is_none::<u32>(Ok(None)), Ok(None));
    }

    #[test]
    fn a_uid_whose_lookup_says_enoent_has_no_account() {
        assert_eq!(account_with(2001, |_| Err(Errno::ENOENT)), Ok(None));
        assert!(matches!(
            account_with(2001, |_| Err(Errno::EIO)),
            Err(AccountLookupError::Resolve(_))
        ));
    }

    #[test]
    fn an_unknown_uid_is_none() {
        assert_eq!(host_account(4_000_000_000), Ok(None));
    }

    #[test]
    fn the_agents_gid_is_the_agents_group_lookup() {
        assert_eq!(maknae_agents_gid(), group_gid(MAKNAE_AGENTS_GROUP));
    }

    #[test]
    fn an_unknown_group_has_no_gid() {
        assert_eq!(group_gid("no-such-group-maknae-609"), Ok(None));
    }

    fn ann(uid: u32) -> Result<Option<User>, Errno> {
        let mut me = User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .expect("the test's own account");
        me.uid = Uid::from_raw(uid);
        me.name = "sentinel-845-ann".into();
        me.gid = Gid::from_raw(4_100_000_001);
        Ok(Some(me))
    }

    fn primary(_: &str) -> Result<Option<Group>, Errno> {
        Ok(Some(named(4_100_000_001, &[])))
    }

    fn listed(_: &str) -> Result<Option<Group>, Errno> {
        Ok(Some(named(4_100_000_002, &["sentinel-845-ann"])))
    }

    fn other(_: &str) -> Result<Option<Group>, Errno> {
        Ok(Some(named(4_100_000_003, &["sentinel-845-bob"])))
    }

    fn named(gid: u32, mem: &[&str]) -> Group {
        Group {
            name: "sentinel-845-group".into(),
            passwd: std::ffi::CString::new("x").unwrap(),
            gid: Gid::from_raw(gid),
            mem: mem.iter().map(|m| m.to_string()).collect(),
        }
    }

    #[test]
    fn a_member_by_primary_group_or_by_gr_mem_is_in_it_and_no_one_else_is() {
        assert!(in_group_with(7, "g", ann, primary).unwrap());
        assert!(in_group_with(7, "g", ann, listed).unwrap());
        assert!(!in_group_with(7, "g", ann, other).unwrap());
    }

    #[test]
    fn an_unknown_uid_or_group_is_in_no_group() {
        assert!(!in_group_with(7, "g", |_| Ok(None), primary).unwrap());
        assert!(!in_group_with(7, "g", |_| Err(Errno::ENOENT), primary).unwrap());
        assert!(!in_group_with(7, "g", ann, |_| Ok(None)).unwrap());
    }

    #[test]
    fn a_lookup_that_fails_is_an_error_not_an_answer() {
        assert!(in_group_with(7, "g", |_| Err(Errno::EIO), primary).is_err());
        assert!(in_group_with(7, "g", ann, |_| Err(Errno::EIO)).is_err());
        assert!(primary_gid_with(7, |_| Err(Errno::EIO)).is_err());
    }

    #[test]
    fn the_primary_gid_is_the_accounts_and_a_uid_with_none_has_none() {
        assert_eq!(primary_gid_with(7, ann).unwrap(), 4_100_000_001);
        let none = primary_gid_with(7, |_| Ok(None)).unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn the_host_answers_for_the_tests_own_account() {
        let me = nix::unistd::geteuid().as_raw();
        let account = host_account(me).unwrap().expect("the test's own account");
        assert_eq!(primary_gid(me).unwrap(), account.primary_gid);
        let own = group_by_gid(account.primary_gid)
            .unwrap()
            .expect("the primary group");
        assert!(in_group(me, &own.name).unwrap());
        assert!(!in_group(me, "no-such-group-maknae-845").unwrap());
        assert!(!in_group(4_000_000_000, &own.name).unwrap());
        assert_eq!(
            primary_gid(4_000_000_000).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    fn answers(
        script: &[Result<Option<User>, Errno>],
    ) -> impl Fn(u32) -> Result<Option<User>, Errno> + '_ {
        let next = std::cell::Cell::new(0);
        move |uid| {
            let at = next.replace(next.get() + 1);
            let answer = script.get(at).expect("no lookup past the script").clone();
            answer.map(|found| found.and(ann(uid).unwrap()))
        }
    }

    fn found() -> Result<Option<User>, Errno> {
        ann(0)
    }

    fn canary(answer: Result<Option<User>, Errno>) -> impl Fn(&str) -> Result<Option<User>, Errno> {
        move |name| {
            assert_eq!(name, "sentinel-881-canary");
            answer.clone()
        }
    }

    fn unknown(p: Presence) -> bool {
        matches!(p, Presence::Unknown(_))
    }

    #[test]
    fn absence_is_definite_only_while_the_canary_resolves() {
        let c = Some("sentinel-881-canary");
        assert_eq!(
            presence_with(7, c, &answers(&[Ok(None), Ok(None)]), &canary(found())),
            Presence::Absent
        );
        assert!(unknown(presence_with(
            7,
            c,
            &answers(&[Ok(None)]),
            &canary(Ok(None))
        )));
        assert!(unknown(presence_with(
            7,
            c,
            &answers(&[Err(Errno::ENOENT)]),
            &canary(Err(Errno::ENOENT))
        )));
        assert!(unknown(presence_with(
            7,
            None,
            &answers(&[Ok(None)]),
            &|_| panic!("no canary to ask")
        )));
        assert!(unknown(presence_with(
            7,
            c,
            &answers(&[Err(Errno::EIO)]),
            &|_| panic!("the uid's lookup failed")
        )));
        assert!(unknown(presence_with(
            7,
            c,
            &answers(&[Ok(None)]),
            &canary(Err(Errno::EIO))
        )));
        assert!(unknown(presence_with(
            7,
            c,
            &answers(&[Ok(None), Err(Errno::EIO)]),
            &canary(found())
        )));
        assert_eq!(
            presence_with(7, c, &answers(&[found()]), &|_| panic!("the uid resolved")),
            Presence::Present
        );
        assert_eq!(
            presence_with(7, None, &answers(&[found()]), &|_| panic!(
                "the uid resolved"
            )),
            Presence::Present
        );
    }

    #[test]
    fn a_uid_that_resolves_after_the_canary_is_present() {
        assert_eq!(
            presence_with(
                7,
                Some("sentinel-881-canary"),
                &answers(&[Ok(None), found()]),
                &canary(found())
            ),
            Presence::Present
        );
    }

    #[test]
    fn the_host_holds_the_tests_own_account_and_names_its_canary() {
        let me = nix::unistd::geteuid();
        let name = User::from_uid(me)
            .unwrap()
            .expect("the test's own account")
            .name;
        assert_eq!(presence(me.as_raw(), None), Presence::Present);
        assert!(unknown(presence(4_000_000_000, None)));
        assert!(unknown(presence(
            4_000_000_000,
            Some("no-such-account-maknae-881")
        )));
        assert_eq!(presence(4_000_000_000, Some(&name)), Presence::Absent);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_the_supplementary_lookup_cannot_carry_is_undecided() {
        assert!(supplementary_groups("a\0b", Gid::from_raw(0)).is_err());
    }
}
