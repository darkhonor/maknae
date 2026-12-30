//! The action vocabulary (#67, #292): every term, built or not, with its recorded
//! disposition. The lists the kernel and the engine read are derived from it.

use crate::authz::Pattern;

macro_rules! vocabulary {
    ($($variant:ident = $term:literal,)*) => {
        /// A term of the action vocabulary. It crosses the authorization seam as
        /// [`Action::as_str`]; the seam's own `Action` stays a string.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Action {
            $($variant,)*
        }

        impl Action {
            /// Every term, in declaration order, which is the order of every [`View`].
            pub const ALL: &'static [Action] = &[$(Action::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Action::$variant => $term,)*
                }
            }
        }
    };
}

vocabulary! {
    LivenessPing = "liveness.ping",
    AdminWhoami = "admin.whoami",
    AdminStatus = "admin.status",
    AdminConfigShow = "admin.config.show",
    AdminAuditTail = "admin.audit.tail",
    AdminPolicyReload = "admin.policy.reload",
    AdminSubjectList = "admin.subject.list",
    AdminSubjectBind = "admin.subject.bind",
    AdminSubjectUnbind = "admin.subject.unbind",
    AdminBaselineShow = "admin.baseline.show",
    AdminBaselineAccept = "admin.baseline.accept",
    AdminContain = "admin.contain",
    AdminRelease = "admin.release",
    AdminNoticeList = "admin.notice.list",
    AdminNoticeAcknowledge = "admin.notice.acknowledge",
    AdminCertRevoke = "admin.cert.revoke",
    AdminCredentialRotate = "admin.credential.rotate",
    AdminProviderList = "admin.provider.list",
    AdminProviderSet = "admin.provider.set",
    AdminProviderDisable = "admin.provider.disable",
    AdminSessionList = "admin.session.list",
    AdminSessionTerminate = "admin.session.terminate",
    SessionPrompt = "session.prompt",
    SessionNew = "session.new",
    SessionResume = "session.resume",
    SessionClose = "session.close",
    SessionList = "session.list",
    SessionDelete = "session.delete",
    SessionFork = "session.fork",
    SessionCancel = "session.cancel",
    SessionSetConfigOption = "session.set_config_option",
    SessionSetMode = "session.set_mode",
    SessionLoad = "session.load",
    SessionUpdate = "session.update",
    SessionRequestPermission = "session.request_permission",
    SessionElicitCreate = "session.elicit.create",
    SessionElicitComplete = "session.elicit.complete",
    SessionCompact = "session.compact",
    SessionTask = "session.task",
    ToolCatalog = "tool.catalog",
    ToolInvoke = "tool.invoke",
    BoardPost = "board.post",
    BoardRead = "board.read",
    BoardManage = "board.manage",
    WebFetch = "web.fetch",
    WebSearch = "web.search",
    FsRead = "fs.read",
    FsWrite = "fs.write",
    FsDelete = "fs.delete",
    FsMove = "fs.move",
    FsStat = "fs.stat",
    FsList = "fs.list",
    FsMkdir = "fs.mkdir",
    FsLink = "fs.link",
    FsChmod = "fs.chmod",
    FsChown = "fs.chown",
    TerminalCreate = "terminal.create",
    TerminalOutput = "terminal.output",
    TerminalWaitForExit = "terminal.wait_for_exit",
    TerminalKill = "terminal.kill",
    TerminalRelease = "terminal.release",
    TerminalInput = "terminal.input",
    McpConnect = "mcp.connect",
    McpDisconnect = "mcp.disconnect",
    McpMessage = "mcp.message",
    McpToolCall = "mcp.tool.call",
    McpResourceRead = "mcp.resource.read",
    McpPromptGet = "mcp.prompt.get",
    McpSamplingCreate = "mcp.sampling.create",
    KernelContain = "kernel.contain",
    KernelSessionTerminate = "kernel.session.terminate",
    NetConnect = "net.connect",
}

/// A term's recorded decision. It records that a decision was made, never that a
/// grant exists: [`Grant::NotGranted`] is correct for most terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disposition {
    pub grant: Grant,
    pub limit: Limit,
    pub why: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Built; permitted by its own arm or the path grammar, with no `roles:` grant.
    Granted,
    /// Built; permitted only by a `roles:` grant, which an operator MAY write per role.
    Grantable(Shipped),
    /// Enumerated and unbuilt; answers `Unauthorized` like every refusal (#181).
    NotGranted,
    /// Initiated by the kernel; no `Verb`, reachable by no client (#67 D2).
    Kernel,
    /// Decided on a channel of its own, never for a `Verb`.
    Channel,
}

/// Which roles the shipped `authz.yaml` grants a grantable term to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shipped {
    Nobody,
    Admin,
    /// Both roles; these are also the only terms `user` may hold.
    AdminAndUser,
}

/// Whether a `subjects:` or agent `actions` list may name the term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// A list may name and limit it; it never grants (#608).
    Listed,
    /// Decided as `fs.read` wherever an action is limited; no list may name it (#161 M15).
    AsRead,
    Unlisted,
}

const UNBUILT: &str =
    "enumerated, decided, unbuilt (roadmap undisclosed on the wire; #181, wire ruling 2026-09-02)";

impl Action {
    pub const fn disposition(self) -> Disposition {
        use Grant::{Channel, Grantable, Granted, Kernel, NotGranted};
        use Limit::{AsRead, Listed, Unlisted};
        use Shipped::{Admin, AdminAndUser, Nobody};
        let (grant, limit, why) = match self {
            Action::LivenessPing => (
                Granted,
                Unlisted,
                "shipped; permitted to every role but adversary",
            ),
            Action::AdminWhoami => (
                Granted,
                Unlisted,
                "shipped; the ONE admin term the class arm keys on",
            ),
            Action::AdminStatus => (
                Grantable(Admin),
                Listed,
                "BUILT (#162, #490): runtime posture and pending baseline sets; `maknae status`",
            ),
            Action::AdminConfigShow => (
                Grantable(Nobody),
                Listed,
                "BUILT (#162): the boot-redacted ConfigView, values masked; `maknae config-show`",
            ),
            Action::AdminAuditTail => (NotGranted, Unlisted, UNBUILT),
            Action::AdminPolicyReload => (NotGranted, Unlisted, UNBUILT),
            Action::AdminSubjectList => (
                Grantable(Admin),
                Listed,
                "BUILT (#162): role bindings from the current snapshot; `maknae subject-list`",
            ),
            Action::AdminSubjectBind => (NotGranted, Unlisted, UNBUILT),
            Action::AdminSubjectUnbind => (NotGranted, Unlisted, UNBUILT),
            Action::AdminBaselineShow => (
                Grantable(Admin),
                Listed,
                "BUILT (#490): the pending change set and its hash; `maknae baseline-show`",
            ),
            Action::AdminBaselineAccept => (
                Grantable(Admin),
                Listed,
                "BUILT (#490): accept the pending change set by its hash, written ahead",
            ),
            Action::AdminContain => (
                Grantable(Nobody),
                Listed,
                "BUILT (#165): total containment of a subject, written ahead; `maknae contain`",
            ),
            Action::AdminRelease => (
                Grantable(Admin),
                Listed,
                "BUILT (#165, #632): lift a containment and release held tasks; `maknae release`",
            ),
            Action::AdminNoticeList => (
                Grantable(Admin),
                Listed,
                "BUILT (#775): the open containment incidents and stop notices; `maknae status`",
            ),
            Action::AdminNoticeAcknowledge => (
                Grantable(Admin),
                Listed,
                "BUILT (#775): clear an open incident or notice by id; `maknae notice-acknowledge`",
            ),
            Action::AdminCertRevoke => (
                Grantable(Admin),
                Listed,
                "BUILT: list a certificate's serial as revoked; `maknae cert-revoke`",
            ),
            Action::AdminCredentialRotate => (NotGranted, Unlisted, UNBUILT),
            Action::AdminProviderList => (NotGranted, Unlisted, UNBUILT),
            Action::AdminProviderSet => (NotGranted, Unlisted, UNBUILT),
            Action::AdminProviderDisable => (NotGranted, Unlisted, UNBUILT),
            Action::AdminSessionList => (NotGranted, Unlisted, UNBUILT),
            Action::AdminSessionTerminate => (NotGranted, Unlisted, UNBUILT),
            Action::SessionPrompt => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#172): egress; needs an owned conversation and a destinations: entry",
            ),
            Action::SessionNew => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#170): open an owner-scoped conversation; its cwd is not confined (#617)",
            ),
            Action::SessionResume => (NotGranted, Unlisted, UNBUILT),
            Action::SessionClose => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#170): close an active conversation the subject owns",
            ),
            Action::SessionList => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#170): list the subject's own conversations, paged",
            ),
            Action::SessionDelete => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#170): delete a conversation the subject owns, or an archived one",
            ),
            Action::SessionFork => (NotGranted, Unlisted, UNBUILT),
            Action::SessionCancel => (NotGranted, Unlisted, UNBUILT),
            Action::SessionSetConfigOption => (NotGranted, Unlisted, UNBUILT),
            Action::SessionSetMode => (NotGranted, Unlisted, UNBUILT),
            Action::SessionLoad => (NotGranted, Unlisted, UNBUILT),
            Action::SessionUpdate => (NotGranted, Unlisted, UNBUILT),
            Action::SessionRequestPermission => (NotGranted, Unlisted, UNBUILT),
            Action::SessionElicitCreate => (NotGranted, Unlisted, UNBUILT),
            Action::SessionElicitComplete => (NotGranted, Unlisted, UNBUILT),
            Action::SessionCompact => (NotGranted, Unlisted, UNBUILT),
            Action::SessionTask => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#628, #609): the task operations, each decided on its own task_op arm",
            ),
            Action::ToolCatalog => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#674, ADR-0039): the subject's tool catalog; a hint, never authority",
            ),
            Action::ToolInvoke => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#771): a tools.yaml entry's call; a Permit is a single-use tool.launch",
            ),
            Action::BoardPost => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#695, ADR-0040): a post to the cited task's root tasker's board",
            ),
            Action::BoardRead => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#695, #714, #715): a board page; each post released on its own Permit",
            ),
            Action::BoardManage => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#698, ADR-0040): a person's own board settings; never an agent's",
            ),
            Action::WebFetch => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#566): a fetch of a web.sites target through a per-call proxy identity",
            ),
            Action::WebSearch => (
                Grantable(AdminAndUser),
                Listed,
                "BUILT (#566): as web.fetch, on its own grant; the query never decides",
            ),
            Action::FsRead => (
                Granted,
                Listed,
                "shipped; a subject-side attempt on a descriptor the daemon decides (#365)",
            ),
            Action::FsWrite => (
                Granted,
                Listed,
                "shipped; Write path policy, and fs.read on the same path (#608, #617)",
            ),
            Action::FsDelete => (
                Granted,
                Listed,
                "shipped; Write path policy; a recursive delete needs the whole subtree (#158)",
            ),
            Action::FsMove => (NotGranted, Unlisted, UNBUILT),
            Action::FsStat => (
                Granted,
                AsRead,
                "shipped; decided as fs.read on the object, never followed (#161 M13)",
            ),
            Action::FsList => (
                Granted,
                AsRead,
                "shipped; decided as fs.read on the directory and every entry (#161 M12, M14)",
            ),
            Action::FsMkdir => (
                Granted,
                Listed,
                "shipped; Write path policy; every parents prefix decided (#158)",
            ),
            Action::FsLink => (NotGranted, Unlisted, UNBUILT),
            Action::FsChmod => (NotGranted, Unlisted, UNBUILT),
            Action::FsChown => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalCreate => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalOutput => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalWaitForExit => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalKill => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalRelease => (NotGranted, Unlisted, UNBUILT),
            Action::TerminalInput => (NotGranted, Unlisted, UNBUILT),
            Action::McpConnect => (NotGranted, Unlisted, UNBUILT),
            Action::McpDisconnect => (NotGranted, Unlisted, UNBUILT),
            Action::McpMessage => (NotGranted, Unlisted, UNBUILT),
            Action::McpToolCall => (NotGranted, Unlisted, UNBUILT),
            Action::McpResourceRead => (NotGranted, Unlisted, UNBUILT),
            Action::McpPromptGet => (NotGranted, Unlisted, UNBUILT),
            Action::McpSamplingCreate => (NotGranted, Unlisted, UNBUILT),
            Action::KernelContain => (
                Kernel,
                Unlisted,
                "BUILT (#165): Reloader::kernel_contain, for the kernel subject only (#149)",
            ),
            Action::KernelSessionTerminate => (Kernel, Unlisted, "reachable by no client"),
            Action::NetConnect => (
                Channel,
                Listed,
                "BUILT (#566): a maknae-proxy connection, on the grant it was minted for",
            ),
        };
        Disposition { grant, limit, why }
    }
}

/// A list of terms derived from the dispositions, in [`Action::ALL`] order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// The terms a client `Verb` carries.
    Verb,
    Kernel,
    Channel,
    /// The terms a `roles:` list may grant or deny.
    Grantable,
    /// The grantable terms `user` may hold.
    UserGrantable,
    /// The terms an actions list may name.
    Listed,
    AsRead,
}

impl View {
    const fn admits(self, a: Action) -> bool {
        let d = a.disposition();
        match self {
            View::Verb => match d.grant {
                Grant::Granted | Grant::Grantable(_) | Grant::NotGranted => true,
                Grant::Kernel | Grant::Channel => false,
            },
            View::Kernel => matches!(d.grant, Grant::Kernel),
            View::Channel => matches!(d.grant, Grant::Channel),
            View::Grantable => matches!(d.grant, Grant::Grantable(_)),
            View::UserGrantable => matches!(d.grant, Grant::Grantable(Shipped::AdminAndUser)),
            View::Listed => matches!(d.limit, Limit::Listed),
            View::AsRead => matches!(d.limit, Limit::AsRead),
        }
    }

    /// The view's terms. `N` is their count, so a term joining or leaving the view
    /// fails to compile wherever the view is held in a `const`.
    pub const fn names<const N: usize>(self) -> [&'static str; N] {
        let mut out = [""; N];
        let mut n = 0;
        let mut i = 0;
        while i < Action::ALL.len() {
            if self.admits(Action::ALL[i]) {
                assert!(n < N, "the view has more terms than its length");
                out[n] = Action::ALL[i].as_str();
                n += 1;
            }
            i += 1;
        }
        assert!(n == N, "the view has fewer terms than its length");
        out
    }
}

/// Whether the shipped `authz.yaml` allows a grammar capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    Shipped,
    NotShipped,
}

impl Pattern {
    pub fn disposition(&self) -> (Allowed, &'static str) {
        match self {
            Pattern::Read(_) => (
                Allowed::Shipped,
                "shipped Read(~/**) allow; Bash retired by #67",
            ),
            Pattern::Write(_) => (
                Allowed::Shipped,
                "shipped Write(~/projects/**) allow; fs.write also needs Read there (#617)",
            ),
            Pattern::Tool(_) => (
                Allowed::NotShipped,
                "no shipped allow; decides tool.invoke with the role's grant (#771)",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_term_is_distinct_and_parses_as_an_exact_action() {
        let mut seen = std::collections::BTreeSet::new();
        for a in Action::ALL {
            assert!(seen.insert(a.as_str()), "{} is spelt twice", a.as_str());
            assert_eq!(
                crate::ActionPattern::parse(a.as_str()),
                Ok(crate::ActionPattern::Exact(a.as_str().into()))
            );
        }
        assert_eq!(seen.len(), 72);
    }

    #[test]
    fn every_disposition_carries_a_rationale() {
        for a in Action::ALL {
            assert!(!a.disposition().why.is_empty(), "{a:?}");
        }
    }

    #[test]
    fn a_grantable_term_is_listed_and_every_listed_term_is_built() {
        for a in Action::ALL {
            let d = a.disposition();
            if matches!(d.grant, Grant::Grantable(_)) {
                assert_eq!(d.limit, Limit::Listed, "{a:?}");
            }
            if d.limit != Limit::Unlisted {
                assert!(
                    !matches!(d.grant, Grant::NotGranted | Grant::Kernel),
                    "{a:?}"
                );
            }
        }
    }

    #[test]
    fn the_views_read_the_dispositions() {
        assert_eq!(View::Verb.names::<69>().len(), 69);
        assert_eq!(
            View::Kernel.names(),
            ["kernel.contain", "kernel.session.terminate"]
        );
        assert_eq!(View::Channel.names(), ["net.connect"]);
        assert_eq!(View::AsRead.names(), ["fs.stat", "fs.list"]);
        let grantable: [&str; 23] = View::Grantable.names();
        let listed: [&str; 28] = View::Listed.names();
        assert_eq!(listed[..23], grantable);
        assert_eq!(
            listed[23..],
            [
                "fs.read",
                "fs.write",
                "fs.delete",
                "fs.mkdir",
                "net.connect"
            ]
        );
        let user: [&str; 13] = View::UserGrantable.names();
        assert!(user.iter().all(|t| grantable.contains(t)));
        assert!(!user.contains(&"admin.status"));
        assert!(!grantable.contains(&"admin.whoami"));
        let verbs: [&str; 69] = View::Verb.names();
        for t in View::Kernel
            .names::<2>()
            .iter()
            .chain(&View::Channel.names::<1>())
        {
            assert!(!verbs.contains(t), "{t}");
        }
    }

    #[test]
    #[should_panic(expected = "the view has more terms than its length")]
    fn a_view_shorter_than_its_terms_refuses() {
        let _: [&str; 1] = View::Kernel.names();
    }

    #[test]
    #[should_panic(expected = "the view has fewer terms than its length")]
    fn a_view_longer_than_its_terms_refuses() {
        let _: [&str; 3] = View::Kernel.names();
    }

    #[test]
    fn the_capabilities_record_what_the_shipped_file_allows() {
        let shipped = crate::parse_authz(include_str!("../../../packaging/common/authz.yaml"))
            .expect("the shipped authz.yaml parses");
        let allowed: Vec<Allowed> = shipped.allow.iter().map(|p| p.disposition().0).collect();
        assert_eq!(allowed, [Allowed::Shipped, Allowed::Shipped]);
        let tool = crate::parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(a prog run *)\"]\n",
        )
        .expect("a Tool allow parses");
        assert_eq!(tool.allow[0].disposition().0, Allowed::NotShipped);
        for p in shipped.allow.iter().chain(&tool.allow) {
            assert!(!p.disposition().1.is_empty());
        }
    }
}
