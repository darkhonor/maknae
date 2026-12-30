//! Who a control-plane endpoint admits (#874): a member admits only the kernel, and the kernel
//! admits a member's server end only by the role it dialed, the socket's uid and its root-owned path.
use crate::stream::{read_peer_context, PlaneConnector};
use crate::{
    helper_uri_san, AuthenticatedStream, ControlTrust, PeerCreds, Plane, PlaneClient, RejectReason,
    Role, SanRule, VaultError,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const KERNEL_DOMAIN: &str = "maknaed_t";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelOnly {
    uid: u32,
    selinux: bool,
}

impl KernelOnly {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(uid: u32, selinux: bool) -> Self {
        Self { uid, selinux }
    }

    /// The check for this host: the SELinux domain is judged wherever SELinux is present, whether
    /// it enforces or only permits.
    pub fn for_host(uid: u32) -> std::io::Result<Self> {
        Self::judged_by(uid, Path::new(maknae_io::SELINUX_ENFORCE))
    }

    fn judged_by(uid: u32, enforce: &Path) -> std::io::Result<Self> {
        let selinux = maknae_io::presence(enforce)?;
        Ok(Self { uid, selinux })
    }

    pub fn admit(&self, stream: &AuthenticatedStream) -> Result<(), RejectReason> {
        let held = kernel_only_holds(
            Role::of(stream.peer()),
            stream.peer_creds(),
            stream.peer_context(),
            self.uid,
            self.selinux,
        );
        match held {
            true => Ok(()),
            false => Err(RejectReason::NotTheKernel),
        }
    }

    /// The kernel's uid, checked before a handshake is spent on a peer.
    pub fn uid_holds(&self, creds: &PeerCreds) -> bool {
        maknae_io::peer_identity::creds_match_uid(creds, self.uid)
    }

    /// The same uid and domain on a local socket that carries no leaf, such as a relay.
    pub fn admit_local(
        &self,
        creds: &PeerCreds,
        context: Option<&str>,
    ) -> Result<(), RejectReason> {
        match local_holds(creds, context, self.uid, self.selinux) {
            true => Ok(()),
            false => Err(RejectReason::NotTheKernel),
        }
    }
}

fn kernel_only_holds(
    role: Option<Role>,
    creds: &PeerCreds,
    context: Option<&str>,
    uid: u32,
    selinux: bool,
) -> bool {
    role == Some(Role::Kernel) && local_holds(creds, context, uid, selinux)
}

fn local_holds(creds: &PeerCreds, context: Option<&str>, uid: u32, selinux: bool) -> bool {
    maknae_io::peer_identity::creds_match_uid(creds, uid)
        && (!selinux || context.and_then(domain_of) == Some(KERNEL_DOMAIN))
}

fn domain_of(context: &str) -> Option<&str> {
    context.split(':').nth(2)
}

#[derive(Debug)]
pub enum MemberDialError {
    /// `detail` is for the audit record; the refusal on the wire stays uniform.
    Refused {
        reason: RejectReason,
        detail: String,
    },
    Dial(VaultError),
}

/// The kernel's whole dial of a member: the connect, the handshake and the server end's checks.
pub const MEMBER_DIAL_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

fn unanswered() -> MemberDialError {
    MemberDialError::Dial(VaultError::Handshake(format!(
        "the member did not answer within {}s",
        MEMBER_DIAL_WITHIN.as_secs()
    )))
}

impl MemberDialError {
    fn refused(reason: RejectReason, detail: impl Into<String>) -> Self {
        MemberDialError::Refused {
            reason,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Member {
    Runner(crate::Audience),
    Egress,
    Proxy,
    Helper(crate::agent_enroll::AgentId),
}

impl Member {
    fn role(&self) -> Role {
        match self {
            Member::Runner(audience) => Role::Runner(*audience),
            Member::Egress => Role::Egress,
            Member::Proxy => Role::Proxy,
            Member::Helper(agent) => Role::Helper(agent.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberEnd {
    member: Member,
    uid: u32,
    walk_from: PathBuf,
    walk_owner: u32,
}

impl MemberEnd {
    /// `None` for a role that is not a member: the kernel and an agent serve no endpoint.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(role: Role, uid: u32) -> Option<Self> {
        let member = match role {
            Role::Runner(audience) => Member::Runner(audience),
            Role::Egress => Member::Egress,
            Role::Proxy => Member::Proxy,
            Role::Helper(agent) => Member::Helper(agent),
            Role::Kernel | Role::Agent(_) => return None,
        };
        Some(Self::of(member, uid))
    }

    /// A rootful runner, served by root.
    pub fn runner(audience: crate::Audience) -> Self {
        Self::of(Member::Runner(audience), 0)
    }

    /// A rootless agent's helper, served at the agent's uid.
    pub fn helper(agent: crate::agent_enroll::AgentId, uid: u32) -> Self {
        Self::of(Member::Helper(agent), uid)
    }

    /// The Egress Daemon, served at `_maknae-egress`'s uid.
    pub fn egress(uid: u32) -> Self {
        Self::of(Member::Egress, uid)
    }

    /// The proxy, served at `_maknae-proxy`'s uid.
    pub fn proxy(uid: u32) -> Self {
        Self::of(Member::Proxy, uid)
    }

    fn of(member: Member, uid: u32) -> Self {
        let walk_owner = socket_owner(&member, uid, cfg!(target_os = "macos"));
        Self {
            member,
            uid,
            walk_from: PathBuf::from("/"),
            walk_owner,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_walk_for_test(mut self, from: &Path, owner: u32) -> Self {
        self.walk_from = from.to_path_buf();
        self.walk_owner = owner;
        self
    }

    /// The SAN rule for the role this end dials.
    pub fn san_rule(&self, trust_domain: &str) -> SanRule {
        match &self.member {
            Member::Runner(audience) => SanRule::for_plane(Plane::Runner(*audience), trust_domain),
            Member::Egress => SanRule::for_plane(Plane::Egress, trust_domain),
            Member::Proxy => SanRule::for_plane(Plane::Proxy, trust_domain),
            Member::Helper(agent) => SanRule::Exact(helper_uri_san(trust_domain, agent)),
        }
    }

    /// The server's leaf names the role dialed, and its socket was created by the member's uid or
    /// by root, the init system that creates a socket-activated listener on the member's behalf.
    pub fn admit(&self, stream: &AuthenticatedStream) -> Result<(), RejectReason> {
        let held = member_end_holds(
            &self.member.role(),
            self.uid,
            Role::of(stream.peer()),
            stream.peer_creds(),
        );
        match held {
            true => Ok(()),
            false => Err(RejectReason::NotTheMember),
        }
    }

    /// Every directory above the socket belongs to root (or, for a darwin egress or proxy socket,
    /// to that member's account) and none is writable by group or other, so no agent or person can replace
    /// the socket the kernel dials. The socket belongs to the same owner and is not other-writable.
    fn resolve_path(&self, path: &Path) -> Result<PathBuf, maknae_io::IoError> {
        maknae_io::owned_socket_target_from(&self.walk_from, path, self.walk_owner)
    }

    /// Refuse the path, dial under the control plane's trust, then admit the server end.
    pub async fn connect(
        &self,
        path: &Path,
        client: &PlaneClient,
        trust: &Arc<ControlTrust>,
    ) -> Result<AuthenticatedStream, MemberDialError> {
        let expect = self.san_rule(client.deployment_id());
        let cfg = crate::tls::control_client_config(client, trust, expect)
            .map_err(MemberDialError::Dial)?;
        self.connect_with(path, cfg, trust.crl(), client.deployment_id())
            .await
    }

    /// The member's relay socket, by the same path rule; the server end's uid is the member's or
    /// root's. A relay carries no leaf, so its path and uid are all that admit it.
    pub async fn connect_relay(
        &self,
        path: &Path,
    ) -> Result<tokio::net::UnixStream, MemberDialError> {
        let resolved = self
            .resolve_path(path)
            .map_err(|e| MemberDialError::refused(RejectReason::NotTheMember, e.to_string()))?;
        let stream = tokio::time::timeout(MEMBER_DIAL_WITHIN, crate::socket::connect(&resolved))
            .await
            .map_err(|_| unanswered())?
            .map_err(MemberDialError::Dial)?;
        let creds = maknae_io::peercred::capture(&stream)
            .map_err(|e| MemberDialError::refused(RejectReason::PeerCredCapture, e.to_string()))?;
        if !maknae_io::peer_identity::creds_match_listener_uid(&creds, self.uid) {
            return Err(MemberDialError::refused(
                RejectReason::NotTheMember,
                format!("relay served at uid {}", creds.uid),
            ));
        }
        Ok(stream)
    }

    pub(crate) async fn connect_with(
        &self,
        path: &Path,
        cfg: Arc<maknae_crypto::rustls::ClientConfig>,
        crl: Arc<crate::Crl>,
        trust_domain: &str,
    ) -> Result<AuthenticatedStream, MemberDialError> {
        let resolved = self
            .resolve_path(path)
            .map_err(|e| MemberDialError::refused(RejectReason::NotTheMember, e.to_string()))?;
        let expect = self.san_rule(trust_domain);
        let dial = PlaneConnector::connect_over(&resolved, cfg, expect, crl, read_peer_context);
        let stream = tokio::time::timeout(MEMBER_DIAL_WITHIN, dial)
            .await
            .map_err(|_| unanswered())?
            .map_err(MemberDialError::Dial)?;
        self.admit(&stream).map_err(|reason| {
            MemberDialError::refused(
                reason,
                format!(
                    "served by {:?} at uid {}",
                    Role::of(stream.peer()),
                    stream.peer_creds().uid
                ),
            )
        })?;
        Ok(stream)
    }
}

/// Who owns the socket the kernel dials: root, which creates every socket-activated listener, or on
/// darwin the Egress Daemon and the proxy, which bind their own.
fn socket_owner(member: &Member, uid: u32, darwin: bool) -> u32 {
    match member {
        Member::Egress | Member::Proxy if darwin => uid,
        Member::Egress | Member::Proxy | Member::Runner(_) | Member::Helper(_) => 0,
    }
}

fn member_end_holds(role: &Role, uid: u32, served: Option<Role>, creds: &PeerCreds) -> bool {
    served.as_ref() == Some(role) && maknae_io::peer_identity::creds_match_listener_uid(creds, uid)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::agent_enroll::AgentId;
    use crate::Audience;

    fn creds(uid: u32) -> PeerCreds {
        PeerCreds {
            uid,
            gid: None,
            pid: None,
        }
    }

    fn people() -> Role {
        Role::Runner(Audience::People)
    }

    #[test]
    fn member_end_accepts_a_socket_activated_server() {
        assert!(member_end_holds(&people(), 970, Some(people()), &creds(0)));
        assert!(member_end_holds(
            &people(),
            970,
            Some(people()),
            &creds(970)
        ));
    }

    #[test]
    fn member_end_refuses_a_server_at_a_third_uid() {
        assert!(!member_end_holds(
            &people(),
            970,
            Some(people()),
            &creds(971)
        ));
        assert!(!member_end_holds(&people(), 970, Some(people()), &creds(1)));
    }

    #[test]
    fn member_end_refuses_a_server_of_another_role() {
        let hobi = AgentId::parse("hobi").unwrap();
        let rubi = AgentId::parse("rubi").unwrap();
        for served in [
            None,
            Some(Role::Kernel),
            Some(Role::Egress),
            Some(Role::Proxy),
            Some(Role::Runner(Audience::Agents)),
            Some(Role::Helper(hobi.clone())),
        ] {
            assert!(!member_end_holds(&people(), 970, served, &creds(970)));
        }
        for (dialed, served) in [(Role::Proxy, Role::Egress), (Role::Egress, Role::Proxy)] {
            assert!(!member_end_holds(&dialed, 970, Some(served), &creds(970)));
            assert!(member_end_holds(
                &dialed,
                970,
                Some(dialed.clone()),
                &creds(970)
            ));
        }
        assert!(!member_end_holds(
            &Role::Helper(hobi.clone()),
            970,
            Some(Role::Helper(rubi)),
            &creds(970)
        ));
        assert!(member_end_holds(
            &Role::Helper(hobi.clone()),
            970,
            Some(Role::Helper(hobi)),
            &creds(970)
        ));
    }

    #[test]
    fn kernel_only_holds_for_the_kernel_at_its_uid_in_its_domain() {
        let at = Some("system_u:system_r:maknaed_t:s0");
        assert!(kernel_only_holds(
            Some(Role::Kernel),
            &creds(7),
            at,
            7,
            true
        ));
        assert!(kernel_only_holds(
            Some(Role::Kernel),
            &creds(7),
            None,
            7,
            false
        ));
        assert!(kernel_only_holds(
            Some(Role::Kernel),
            &creds(7),
            Some("x:y:other_t:s0"),
            7,
            false
        ));
    }

    #[test]
    fn kernel_only_refuses_each_wrong_fact() {
        let at = Some("system_u:system_r:maknaed_t:s0");
        for (role, uid, context, selinux) in [
            (None, 7, at, true),
            (None, 7, at, false),
            (
                Some(Role::Agent(AgentId::parse("hobi").unwrap())),
                7,
                at,
                true,
            ),
            (Some(Role::Egress), 7, at, false),
            (Some(Role::Proxy), 7, at, false),
            (Some(Role::Runner(Audience::People)), 7, at, true),
            (Some(Role::Runner(Audience::Agents)), 7, at, false),
            (
                Some(Role::Helper(AgentId::parse("hobi").unwrap())),
                7,
                at,
                true,
            ),
            (Some(Role::Kernel), 8, at, true),
            (Some(Role::Kernel), 8, at, false),
            (Some(Role::Kernel), 0, at, true),
            (Some(Role::Kernel), 7, None, true),
            (Some(Role::Kernel), 7, Some("x:y:maknaed_t_x:s0"), true),
            (Some(Role::Kernel), 7, Some("maknaed_t"), true),
        ] {
            assert!(
                !kernel_only_holds(role.clone(), &creds(uid), context, 7, selinux),
                "{role:?} {uid} {context:?} {selinux}"
            );
        }
    }

    #[test]
    fn a_local_peer_is_the_kernel_by_its_uid_and_domain_alone() {
        let at = Some("system_u:system_r:maknaed_t:s0");
        let enforcing = KernelOnly::new(7, true);
        assert_eq!(enforcing.admit_local(&creds(7), at), Ok(()));
        for (uid, context) in [
            (8, at),
            (0, at),
            (7, None),
            (7, Some("system_u:system_r:maknae_agentd_t:s0")),
        ] {
            assert_eq!(
                enforcing.admit_local(&creds(uid), context),
                Err(RejectReason::NotTheKernel),
                "{uid} {context:?}"
            );
        }
        let plain = KernelOnly::new(7, false);
        assert_eq!(plain.admit_local(&creds(7), None), Ok(()));
        assert_eq!(
            plain.admit_local(&creds(8), None),
            Err(RejectReason::NotTheKernel)
        );
    }

    #[test]
    fn the_uid_alone_is_checked_before_a_handshake() {
        let only = KernelOnly::new(7, true);
        assert!(only.uid_holds(&creds(7)));
        for uid in [0, 8] {
            assert!(!only.uid_holds(&creds(uid)), "{uid}");
        }
    }

    #[test]
    fn a_domain_is_the_third_field() {
        assert_eq!(domain_of("u:r:t:s0"), Some("t"));
        assert_eq!(domain_of("u:r:t"), Some("t"));
        assert_eq!(domain_of("u:r"), None);
        assert_eq!(domain_of(""), None);
    }

    #[test]
    fn a_production_member_end_walks_from_the_root_as_root() {
        let end = MemberEnd::new(people(), 970).unwrap();
        assert_eq!(
            end,
            MemberEnd {
                member: Member::Runner(Audience::People),
                uid: 970,
                walk_from: PathBuf::from("/"),
                walk_owner: 0,
            }
        );
    }

    #[test]
    fn the_kernel_check_judges_the_domain_exactly_where_selinux_is_present() {
        let dir = tempfile::tempdir().unwrap();
        let enforce = dir.path().join("enforce");
        assert_eq!(
            KernelOnly::judged_by(4242, &enforce).unwrap(),
            KernelOnly::new(4242, false)
        );
        std::fs::write(&enforce, b"0").unwrap();
        assert_eq!(
            KernelOnly::judged_by(4242, &enforce).unwrap(),
            KernelOnly::new(4242, true)
        );
        assert!(KernelOnly::judged_by(4242, Path::new("enforce")).is_err());
        assert_eq!(KernelOnly::for_host(4242).unwrap().uid, 4242);
    }

    #[test]
    fn a_member_end_keeps_the_role_it_was_built_for() {
        let hobi = AgentId::parse("hobi").unwrap();
        for role in [
            Role::Runner(Audience::People),
            Role::Runner(Audience::Agents),
            Role::Egress,
            Role::Proxy,
            Role::Helper(hobi),
        ] {
            assert_eq!(MemberEnd::new(role.clone(), 1).unwrap().member.role(), role);
        }
    }

    #[test]
    fn a_runner_is_served_by_root_and_a_helper_at_its_agents_uid() {
        let hobi = AgentId::parse("hobi").unwrap();
        for audience in [Audience::People, Audience::Agents] {
            assert_eq!(
                MemberEnd::runner(audience),
                MemberEnd::new(Role::Runner(audience), 0).unwrap()
            );
        }
        assert_eq!(
            MemberEnd::helper(hobi.clone(), 2001),
            MemberEnd::new(Role::Helper(hobi), 2001).unwrap()
        );
    }

    #[test]
    fn the_production_path_rule_refuses_a_socket_the_caller_owns() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("relay.sock");
        let _held = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let end = MemberEnd::new(people(), uid).unwrap();
        assert!(end.resolve_path(&path).is_err());
        assert!(end.resolve_path(Path::new("relay.sock")).is_err());
    }

    #[test]
    fn only_darwins_self_bound_sockets_belong_to_their_member() {
        let hobi = AgentId::parse("hobi").unwrap();
        for member in [Member::Egress, Member::Proxy] {
            assert_eq!(socket_owner(&member, 970, true), 970, "{member:?}");
            assert_eq!(socket_owner(&member, 970, false), 0, "{member:?}");
        }
        for darwin in [false, true] {
            for member in [
                Member::Runner(Audience::People),
                Member::Runner(Audience::Agents),
                Member::Helper(hobi.clone()),
            ] {
                assert_eq!(socket_owner(&member, 970, darwin), 0, "{member:?}");
            }
        }
        assert_eq!(socket_owner(&Member::Egress, 970, false), 0);
        let end = MemberEnd::egress(970);
        assert_eq!(end, MemberEnd::new(Role::Egress, 970).unwrap());
        assert_eq!(end.uid, 970);
        assert_eq!(
            end.walk_owner,
            socket_owner(&Member::Egress, 970, cfg!(target_os = "macos"))
        );
        let end = MemberEnd::proxy(971);
        assert_eq!(end, MemberEnd::new(Role::Proxy, 971).unwrap());
        assert_eq!(end.uid, 971);
        assert_eq!(
            end.walk_owner,
            if cfg!(target_os = "macos") { 971 } else { 0 }
        );
    }

    #[test]
    fn a_self_bound_egress_socket_is_judged_as_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let at = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o750)).unwrap();
        let path = at.join("control.sock");
        let _held = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let me = nix::unistd::getuid().as_raw();
        let end = |member: Member| MemberEnd {
            member: member.clone(),
            uid: me,
            walk_from: at.clone(),
            walk_owner: socket_owner(&member, me, true),
        };
        assert_eq!(end(Member::Egress).resolve_path(&path).unwrap(), path);
        assert_eq!(end(Member::Proxy).resolve_path(&path).unwrap(), path);
        assert!(end(Member::Runner(Audience::People))
            .resolve_path(&path)
            .is_err());
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(end(Member::Egress).resolve_path(&path).is_err());
        assert!(end(Member::Proxy).resolve_path(&path).is_err());
    }

    #[test]
    fn a_proxy_socket_in_a_directory_another_uid_owns_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let at = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o750)).unwrap();
        let path = at.join("control.sock");
        let _held = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let me = nix::unistd::getuid().as_raw();
        let end = |uid: u32| MemberEnd {
            member: Member::Proxy,
            uid,
            walk_from: at.clone(),
            walk_owner: socket_owner(&Member::Proxy, uid, true),
        };
        assert_eq!(end(me).resolve_path(&path).unwrap(), path);
        assert!(end(me.wrapping_add(1)).resolve_path(&path).is_err());
    }

    #[test]
    fn the_san_rule_names_the_role_dialed() {
        let end = |r| MemberEnd::new(r, 1).unwrap();
        assert_eq!(
            end(people()).san_rule("d"),
            SanRule::Exact("spiffe://d/plane/runner/people".into())
        );
        assert_eq!(
            end(Role::Egress).san_rule("d"),
            SanRule::Exact("spiffe://d/plane/egress".into())
        );
        assert_eq!(
            end(Role::Proxy).san_rule("d"),
            SanRule::Exact("spiffe://d/plane/proxy".into())
        );
        assert_eq!(
            end(Role::Helper(AgentId::parse("hobi").unwrap())).san_rule("d"),
            SanRule::Exact("spiffe://d/plane/helper/hobi".into())
        );
    }
}
