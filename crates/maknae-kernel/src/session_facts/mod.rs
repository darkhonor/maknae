//! Host facts the kernel re-reads for a bound session (#115): the local
//! account's state.

#[cfg(target_os = "linux")]
mod host_account_linux;
#[cfg(target_os = "macos")]
mod host_account_macos;
#[cfg(target_os = "linux")]
mod userdb;
#[cfg(target_os = "linux")]
mod varlink;

#[cfg(target_os = "linux")]
use host_account_linux::host_account;
#[cfg(target_os = "macos")]
use host_account_macos::host_account;

#[cfg(target_os = "linux")]
pub use userdb::{account_linux, is_local_linux, USERDB_DEADLINE};

pub(crate) const USERDB_MULTIPLEXER: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// The state of a local account as its source reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountState {
    Active,
    Disabled,
    Locked,
    Expired,
    Unknown(String),
}

/// An account state, or the stated reason none was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountFact {
    Checked(AccountState),
    NotChecked(NotCheckedWhy),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCheckedWhy {
    DirectoryAccount,
    Platform,
    Configured,
}

/// The facts as this host's own sources report them.
pub struct HostSessionFacts {
    pub account_source: maknae_config::AccountSource,
    pub directory_canary: Option<String>,
}

impl crate::session::SessionFacts for HostSessionFacts {
    fn membership(
        &self,
        admission: crate::handler::Admission,
        uid: u32,
    ) -> Result<crate::groupres::Membership, crate::groupres::AuthzError> {
        match admission {
            crate::handler::Admission::MaknaeGroupMember
            | crate::handler::Admission::EnrolledAgent => crate::groupres::uid_in_maknae_group(uid),
        }
    }

    fn account(&self, uid: u32) -> AccountFact {
        host_account(self.account_source, uid)
    }

    fn root_presence(&self, uid: u32) -> maknae_io::account::Presence {
        maknae_io::account::presence(uid, self.directory_canary.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SessionFacts;
    use maknae_config::AccountSource;

    fn host(account_source: AccountSource) -> HostSessionFacts {
        HostSessionFacts {
            account_source,
            directory_canary: None,
        }
    }

    #[test]
    fn membership_is_the_hosts_user_database() {
        let me = nix::unistd::geteuid();
        let name = nix::unistd::User::from_uid(me)
            .expect("NSS")
            .expect("the test euid has a passwd entry")
            .name;
        let got = host(AccountSource::None)
            .membership(crate::handler::Admission::MaknaeGroupMember, me.as_raw())
            .expect("the euid resolves");
        assert_eq!(got.user, name);
        assert_eq!(
            host(AccountSource::None)
                .membership(crate::handler::Admission::MaknaeGroupMember, 4_000_000_000),
            Err(crate::groupres::AuthzError::NoUser)
        );
    }

    #[test]
    fn a_hosts_root_presence_asks_its_configured_canary() {
        use maknae_io::account::Presence;
        let me = nix::unistd::geteuid();
        let name = nix::unistd::User::from_uid(me)
            .expect("NSS")
            .expect("the test euid has a passwd entry")
            .name;
        let with = |directory_canary| HostSessionFacts {
            account_source: AccountSource::None,
            directory_canary,
        };
        assert_eq!(
            with(Some(name.clone())).root_presence(4_000_000_000),
            Presence::Absent
        );
        assert!(matches!(
            with(None).root_presence(4_000_000_000),
            Presence::Unknown(_)
        ));
        assert_eq!(
            with(Some(name)).root_presence(me.as_raw()),
            Presence::Present
        );
    }

    #[test]
    fn an_agents_membership_is_the_same_group_read() {
        use crate::handler::Admission;
        let me = nix::unistd::geteuid().as_raw();
        let h = host(AccountSource::None);
        assert_eq!(
            h.membership(Admission::EnrolledAgent, me),
            h.membership(Admission::MaknaeGroupMember, me)
        );
        assert_eq!(
            h.membership(Admission::EnrolledAgent, 4_000_000_000),
            Err(crate::groupres::AuthzError::NoUser)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_host_account_follows_the_declared_source() {
        assert_eq!(
            host(AccountSource::None).account(0),
            AccountFact::NotChecked(NotCheckedWhy::Configured)
        );
        assert_eq!(
            host(AccountSource::Userdb).account(4_000_000_000),
            AccountFact::NotChecked(NotCheckedWhy::DirectoryAccount)
        );
        assert!(matches!(
            host(AccountSource::Userdb).account(0),
            AccountFact::Checked(_)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reads_no_account_state() {
        for source in [AccountSource::None, AccountSource::Userdb] {
            assert_eq!(
                host(source).account(0),
                AccountFact::NotChecked(NotCheckedWhy::Platform)
            );
        }
    }
}
