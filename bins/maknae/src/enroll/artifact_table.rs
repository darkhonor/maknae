//! The enroll-created filesystem artifact table (spec §4.6) — PURE, no I/O.
//!
//! `artifact_table` enumerates every path `maknae enroll` itself creates: the
//! daemon's `/etc/maknae/*` set and the CLI's `<cli_dir>/*` set; `seal_pub_rows`
//! adds the host-wide `seal.pub`. It does NOT
//! include packaging-created rows (`/var/log/maknae`, `/var/log/maknae/audit.jsonl`,
//! `/run/maknae`, `/usr/local/var/run/maknae`) — those ship with PR-J2's package
//! scriptlets (spec §9.2), never touched here — nor `authz.yaml` (also packaging's:
//! spec §7/§9 ships the default capability-grant policy; §4.1's step list never has
//! enroll write it). `bindings.yaml` is not a row either: enroll merges the enrolling
//! user into it through `policy_sync`, from a fresh read, rather than writing fixed
//! bytes. `config.d/` is likewise excluded: enroll never creates it ("if present").
//!
//! Each row is symbolic on purpose: [`Owner`] names a *class* of owner (resolved to
//! a real uid/gid by `artifact_write.rs` at write time, via passwd/group lookups or
//! the operator identity `mod.rs` already resolved) and [`ContentKind`] names a
//! *class* of content (the literal bytes come from live enroll state — Vault
//! responses, sealed blobs — supplied by the caller at write time). Keeping both
//! symbolic is what makes this function pure and its rows exactly assertable
//! without live Vault/passwd data.
use std::path::{Path, PathBuf};

/// A symbolic file/dir owner — resolved to a real uid/gid by `artifact_write.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// `root:_maknae` — the daemon traverses/reads via group membership; only
    /// root can modify (spec §4.6).
    RootMaknaeGroup,
    /// `root:root` — the sealed `.cred` blob; systemd (running as root) decrypts
    /// it at unit start, the daemon never reads it directly.
    RootRoot,
    /// `root:_maknae-egress` — the deputy's Vault CA copy, readable via its OWN
    /// group so the daemon's group is never on it; only root can modify.
    RootMaknaeEgressGroup,
    /// `root:_maknae-proxy` — the proxy's plane files, readable through its own group.
    RootMaknaeProxyGroup,
    /// The enrolling operator (`$SUDO_UID`'s passwd entry) — every row under
    /// `<cli_dir>`.
    Operator,
}

/// What KIND of content a row holds. `artifact_table` only classifies the row;
/// the literal bytes are supplied by the caller (`mod.rs`/`helper.rs`) at write
/// time from live enroll state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentKind {
    /// A directory; no file content.
    Dir,
    /// The daemon's `maknae.yaml` (`core`+`audit`+`principal`+`deployment`+`proxy`).
    DaemonYaml,
    /// The daemon's `maknae.yaml` on macOS — carries an additional
    /// `transport.socket_path` key (the compiled Linux default cannot exist
    /// there, spec §4.6's `/usr/local/var/run/maknae` row note).
    DaemonYamlWithTransport,
    /// The CLI's `maknae.yaml` (`core`+`vault`; on macOS also `transport.socket_path`).
    CliYaml,
    /// `egress-bounds.yaml`, read by both `maknaed` and the Egress Daemon.
    EgressBounds,
    /// The operator-supplied Vault TLS CA (`--vault-ca`), copied verbatim to `/etc/maknae/tls`,
    /// where each agent reads it through an access entry of its own on the file.
    VaultCaCopy,
    /// The person's own copy of `--vault-ca`, in their CLI directory.
    CliVaultCaCopy,
    /// An Agent Daemon's sealed SecretID (`agent-<id>-secret-id.cred`).
    #[cfg(not(target_os = "macos"))]
    SealedAgentSecret,
    /// A key first start makes: a `systemd-creds` credential on Linux; on macOS, where the key is
    /// a System keychain item, the pointer its reader opens.
    SealedKey(SealedKey),
    /// One of the CA certificates in `/etc/maknae/tls`.
    CaCertificate(Ca),
    /// A CA certificate's world-readable copy beside `seal.pub`.
    PublicCaCertificate(Ca),
    /// A component's identity public key in the registry `maknaed` reads.
    IdentityPublic(Component),
    /// The kernel graph key: a `systemd-creds` credential on Linux, a System
    /// keychain pointer on macOS. Created when absent, never rotated.
    SealedGraphKey,
    /// The host-wide `seal.pub` users seal to.
    SealPub,
    /// The root-owned accessor bookkeeping file of the Egress Daemon's login.
    EnrollState,
    /// The root-owned posture marker (`posture.yaml`) the daemon cross-checks
    /// its boot-time credential source against (spec §5.2).
    Posture,
    /// The Egress Daemon's AppRole role id for minting (`egress/role-id`).
    MintRoleId,
    /// The Egress Daemon's AppRole SecretID, sealed by `systemd-creds`.
    SealedEgressSecretId,
    /// `maknaed`'s AppRole SecretID when Vault is the internal CA: a `systemd-creds` credential
    /// on Linux, a System keychain pointer on macOS.
    SealedDaemonSecretId,
    /// The root-owned record of `maknaed`'s login: its accessors and the Vault that holds them.
    DaemonEnrollState,
    /// An Agent Daemon's public seal key, read by the Egress Daemon.
    AgentSealPub,
    /// An Agent Daemon's private seal key, sealed by `systemd-creds`.
    SealedAgentSealKey,
    /// The deputy's own copy of the Vault TLS CA (`egress/vault-ca.crt`):
    /// `tls/vault-ca.crt` is `root:_maknae` under a `0750` dir the deputy
    /// cannot enter, so it gets its own copy under its own group.
    EgressVaultCaCopy,
    /// The internal issuer's copy for the Egress Daemon, its plane leaf's pin.
    EgressIntCaCopy,
    /// The proxy's plane facts (`proxy/plane.yaml`).
    ProxyPlane,
    /// The internal issuer's copy for the proxy.
    ProxyIntCaCopy,
    /// The internal side's issuing CA in `/etc/maknae/tls`, which each agent reads through an
    /// access entry of its own on the file.
    IntCaCopy,
    /// `external.yaml`, the copy of the `tls` settings every account reads.
    TlsSettings,
}

/// One row of the enroll-created artifact table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub path: PathBuf,
    pub owner: Owner,
    pub mode: u32,
    pub content: ContentKind,
}

fn row(path: PathBuf, owner: Owner, mode: u32, content: ContentKind) -> Artifact {
    Artifact {
        path,
        owner,
        mode,
        content,
    }
}

/// The rows `maknae enroll` writes for the host, for a single enroll run. `cli_dir` is the
/// already-resolved CLI config directory; `macos` selects the graph key's custody and the
/// `transport` section written into both `maknae.yaml`s.
pub fn artifact_table(cli_dir: &Path, macos: bool) -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    let mut rows = vec![
        row(
            etc.to_path_buf(),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("maknae.yaml"),
            Owner::RootMaknaeGroup,
            0o640,
            if macos {
                ContentKind::DaemonYamlWithTransport
            } else {
                ContentKind::DaemonYaml
            },
        ),
        row(
            etc.join(maknae_config::EGRESS_BOUNDS_FILE),
            Owner::RootRoot,
            0o644,
            ContentKind::EgressBounds,
        ),
        row(
            etc.join("tls"),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("tls/vault-ca.crt"),
            Owner::RootMaknaeGroup,
            0o640,
            ContentKind::VaultCaCopy,
        ),
        row(
            etc.join("private"),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("egress"),
            Owner::RootMaknaeEgressGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("egress").join(maknae_vault::EGRESS_VAULT_CA_FILE),
            Owner::RootMaknaeEgressGroup,
            0o640,
            ContentKind::EgressVaultCaCopy,
        ),
    ];
    rows.push(if macos {
        row(
            maknae_vault::graph_keychain_pointer(etc),
            Owner::RootMaknaeGroup,
            0o640,
            ContentKind::SealedGraphKey,
        )
    } else {
        row(
            etc.join("private/maknaed-graph-key.cred"),
            Owner::RootRoot,
            0o400,
            ContentKind::SealedGraphKey,
        )
    });

    rows.push(row(
        cli_dir.to_path_buf(),
        Owner::Operator,
        0o700,
        ContentKind::Dir,
    ));
    rows.push(row(
        cli_dir.join("tls"),
        Owner::Operator,
        0o700,
        ContentKind::Dir,
    ));
    rows.push(row(
        cli_dir.join("maknae.yaml"),
        Owner::Operator,
        0o600,
        ContentKind::CliYaml,
    ));
    rows.push(row(
        cli_dir.join("tls/vault-ca.crt"),
        Owner::Operator,
        0o600,
        ContentKind::CliVaultCaCopy,
    ));

    rows
}

/// One of the three certificates of Maknae's own CA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ca {
    Root,
    Internal,
    Client,
}

impl Ca {
    pub const ALL: [Ca; 3] = [Ca::Root, Ca::Internal, Ca::Client];

    /// The name of the certificate's copies.
    pub fn file(self) -> &'static str {
        match self {
            Ca::Root => maknae_vault::ROOT_CA_FILE,
            Ca::Internal => maknae_vault::INT_CA_FILE,
            Ca::Client => maknae_vault::CLIENT_CA_FILE,
        }
    }

    /// The name of the certificate itself in `/etc/maknae/tls`.
    pub fn own_file(self) -> &'static str {
        match self {
            Ca::Internal => maknae_vault::OWN_ISSUER_FILE,
            Ca::Root | Ca::Client => self.file(),
        }
    }
}

/// A component that proves itself with an identity key: first start makes the host's, enroll an
/// agent's and its helper's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    Runner(maknae_vault::Audience),
    Egress,
    Proxy,
    Agent(maknae_vault::agent_enroll::AgentId),
    Helper(maknae_vault::agent_enroll::AgentId),
}

impl Component {
    /// macOS has no tool runner.
    pub fn on_host(macos: bool) -> Vec<Component> {
        [
            maknae_vault::Audience::People,
            maknae_vault::Audience::Agents,
        ]
        .map(Component::Runner)
        .into_iter()
        .filter(|_| !macos)
        .chain([Component::Egress, Component::Proxy])
        .collect()
    }

    /// macOS runs no helper for an agent.
    pub fn of_agent(agent: &maknae_vault::agent_enroll::AgentId, macos: bool) -> Vec<Component> {
        let mut out = vec![Component::Agent(agent.clone())];
        if !macos {
            out.push(Component::Helper(agent.clone()));
        }
        out
    }

    pub fn subject(&self) -> maknae_vault::PlaneSubject {
        use maknae_vault::{Plane, PlaneSubject};
        match self {
            Component::Runner(audience) => PlaneSubject::Fixed(Plane::Runner(*audience)),
            Component::Egress => PlaneSubject::Fixed(Plane::Egress),
            Component::Proxy => PlaneSubject::Fixed(Plane::Proxy),
            Component::Agent(id) => PlaneSubject::Agent(id.clone()),
            Component::Helper(id) => PlaneSubject::Helper(id.clone()),
        }
    }
}

/// A private key first start or enroll seals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedKey {
    Ca(Ca),
    Identity(Component),
    EgressSeal,
}

impl SealedKey {
    /// The `systemd-creds` name the key is sealed under, and its file's stem.
    pub fn cred_name(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            SealedKey::Ca(Ca::Root) => Cow::Borrowed(maknae_vault::ROOT_CA_KEY_CRED_NAME),
            SealedKey::Ca(Ca::Internal) => Cow::Borrowed(maknae_vault::ISSUER_KEY_CRED_NAME),
            SealedKey::Ca(Ca::Client) => Cow::Borrowed(maknae_vault::CLIENT_ISSUER_KEY_CRED_NAME),
            SealedKey::Identity(c) => maknae_vault::identity_key_credential(&c.subject())
                .expect("every component has an identity key"),
            SealedKey::EgressSeal => Cow::Borrowed(maknae_vault::EGRESS_SEAL_KEY_CRED_NAME),
        }
    }

    /// The System keychain item that holds the key on macOS; there is no runner on macOS, and
    /// an agent's key is the item `agent_identity_keychain_item` names.
    pub fn keychain_plane(&self) -> Option<maknae_vault::KeychainPlane> {
        use maknae_vault::KeychainPlane;
        match self {
            SealedKey::Ca(Ca::Root) => Some(KeychainPlane::RootCa),
            SealedKey::Ca(Ca::Internal) => Some(KeychainPlane::Issuer),
            SealedKey::Ca(Ca::Client) => Some(KeychainPlane::ClientIssuer),
            SealedKey::Identity(Component::Egress) => Some(KeychainPlane::EgressIdentity),
            SealedKey::Identity(Component::Proxy) => Some(KeychainPlane::ProxyIdentity),
            SealedKey::Identity(
                Component::Runner(_) | Component::Agent(_) | Component::Helper(_),
            ) => None,
            SealedKey::EgressSeal => Some(KeychainPlane::Egress),
        }
    }

    /// The sealed credential's path on Linux.
    pub fn credential_path(&self) -> PathBuf {
        let file = match self {
            SealedKey::Identity(Component::Agent(id)) => {
                format!("agent-{}-identity-key.cred", id.as_str())
            }
            SealedKey::Identity(Component::Helper(id)) => {
                format!("helper-{}-identity-key.cred", id.as_str())
            }
            SealedKey::Ca(_)
            | SealedKey::Identity(Component::Runner(_) | Component::Egress | Component::Proxy)
            | SealedKey::EgressSeal => format!("{}.cred", self.cred_name()),
        };
        Path::new("/etc/maknae/private").join(file)
    }

    /// The row of the sealed credential on Linux.
    pub fn credential_row(&self) -> Artifact {
        row(
            self.credential_path(),
            Owner::RootRoot,
            0o400,
            ContentKind::SealedKey(self.clone()),
        )
    }
}

/// The directory of the identity registry `maknaed` reads.
pub fn identity_dir_row() -> Artifact {
    row(
        Path::new("/etc/maknae").join(maknae_vault::IDENTITY_REGISTRY_DIR),
        Owner::RootRoot,
        0o755,
        ContentKind::Dir,
    )
}

/// The component's identity public key in the registry.
pub fn identity_public_row(c: &Component) -> Artifact {
    row(
        maknae_vault::identity_registry_file(Path::new("/etc/maknae"), &c.subject()),
        Owner::RootRoot,
        0o644,
        ContentKind::IdentityPublic(c.clone()),
    )
}

/// The rows of an agent's identity keys and its helper's, at their production paths: on Linux
/// each sealed credential and its registry file; on macOS, where the agent's key is a keychain
/// item, its registry file.
pub fn agent_identity_rows(
    agent: &maknae_vault::agent_enroll::AgentId,
    macos: bool,
) -> Vec<Artifact> {
    let mut rows = Vec::new();
    for c in Component::of_agent(agent, macos) {
        if !macos {
            rows.push(SealedKey::Identity(c.clone()).credential_row());
        }
        rows.push(identity_public_row(&c));
    }
    rows
}

/// The rows `maknae first-start` writes, at their production paths. On macOS the private keys
/// are keychain items and only the two whose readers open a pointer have a row.
pub fn first_start_rows(home: maknae_vault::SealPubHome, macos: bool) -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    let mut rows = vec![
        row(
            etc.to_path_buf(),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("tls"),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("private"),
            Owner::RootMaknaeGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("egress"),
            Owner::RootMaknaeEgressGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            etc.join("proxy"),
            Owner::RootMaknaeProxyGroup,
            0o750,
            ContentKind::Dir,
        ),
        identity_dir_row(),
        row(
            Path::new(maknae_vault::HOST_EXTERNAL_PATH)
                .parent()
                .expect("the settings copy has a directory")
                .to_path_buf(),
            Owner::RootRoot,
            0o755,
            ContentKind::Dir,
        ),
    ];
    rows.extend(
        seal_pub_rows(home)
            .into_iter()
            .filter(|r| r.content == ContentKind::Dir),
    );
    for ca in Ca::ALL {
        rows.push(row(
            etc.join("tls").join(ca.own_file()),
            Owner::RootMaknaeGroup,
            0o640,
            ContentKind::CaCertificate(ca),
        ));
    }
    rows.extend(ca_copy_rows(home));
    let components = Component::on_host(macos);
    if macos {
        rows.push(row(
            maknae_vault::issuer_keychain_pointer(etc),
            Owner::RootMaknaeGroup,
            0o640,
            ContentKind::SealedKey(SealedKey::Ca(Ca::Internal)),
        ));
        rows.push(row(
            etc.join("egress")
                .join(maknae_vault::KeychainPlane::Egress.pointer_file()),
            Owner::RootMaknaeEgressGroup,
            0o640,
            ContentKind::SealedKey(SealedKey::EgressSeal),
        ));
    } else {
        let keys = Ca::ALL
            .map(SealedKey::Ca)
            .into_iter()
            .chain(components.iter().cloned().map(SealedKey::Identity))
            .chain([SealedKey::EgressSeal]);
        for key in keys {
            rows.push(key.credential_row());
        }
    }
    for c in &components {
        rows.push(identity_public_row(c));
    }
    rows.push(row(
        etc.join(maknae_config::POSTURE_MARKER_FILE),
        Owner::RootMaknaeGroup,
        0o640,
        ContentKind::Posture,
    ));
    rows.push(row(
        PathBuf::from(maknae_vault::HOST_EXTERNAL_PATH),
        Owner::RootRoot,
        0o644,
        ContentKind::TlsSettings,
    ));
    rows
}

/// The copies of the CA certificates: the public ones, and the internal side's issuing CA for the
/// Egress Daemon, the proxy and the components that read `/etc/maknae/tls`.
pub fn ca_copy_rows(home: maknae_vault::SealPubHome) -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    let mut rows: Vec<Artifact> = Ca::ALL
        .into_iter()
        .map(|ca| {
            row(
                maknae_vault::public_home_dir(home).join(ca.file()),
                Owner::RootRoot,
                0o644,
                ContentKind::PublicCaCertificate(ca),
            )
        })
        .collect();
    rows.push(row(
        etc.join("egress").join(maknae_vault::INT_CA_FILE),
        Owner::RootMaknaeEgressGroup,
        0o640,
        ContentKind::EgressIntCaCopy,
    ));
    rows.push(row(
        etc.join("proxy").join(maknae_vault::INT_CA_FILE),
        Owner::RootMaknaeProxyGroup,
        0o640,
        ContentKind::ProxyIntCaCopy,
    ));
    rows.push(row(
        etc.join("tls").join(maknae_vault::INT_CA_FILE),
        Owner::RootMaknaeGroup,
        0o640,
        ContentKind::IntCaCopy,
    ));
    rows
}

/// The rows of the host-wide `seal.pub` and the directories enroll creates for it.
pub fn seal_pub_rows(home: maknae_vault::SealPubHome) -> Vec<Artifact> {
    let file = Path::new(maknae_vault::seal_pub_path(home));
    let dir = file.parent().expect("a seal.pub path has a parent");
    let mut rows = Vec::new();
    if matches!(home, maknae_vault::SealPubHome::MacOs) {
        let maknae = dir.parent().expect("the macOS pki dir has a parent");
        rows.push(row(
            maknae.to_path_buf(),
            Owner::RootRoot,
            0o755,
            ContentKind::Dir,
        ));
    }
    rows.push(row(
        dir.to_path_buf(),
        Owner::RootRoot,
        0o755,
        ContentKind::Dir,
    ));
    rows.push(row(
        file.to_path_buf(),
        Owner::RootRoot,
        0o644,
        ContentKind::SealPub,
    ));
    rows
}

/// The rows `maknae enroll` writes for the Egress Daemon's minting login (#168).
pub fn minting_rows() -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    vec![
        row(
            etc.join("egress").join(maknae_config::MINT_ROLE_ID_FILE),
            Owner::RootMaknaeEgressGroup,
            0o640,
            ContentKind::MintRoleId,
        ),
        row(
            etc.join("private/maknae-egress-secret-id.cred"),
            Owner::RootRoot,
            0o400,
            ContentKind::SealedEgressSecretId,
        ),
        row(
            etc.join("private/maknae-egress-enroll-state.yaml"),
            Owner::RootRoot,
            0o600,
            ContentKind::EnrollState,
        ),
    ]
}

/// The rows `maknae enroll` writes for `maknaed`'s login when Vault is the internal CA.
pub fn daemon_login_rows(macos: bool) -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    vec![
        if macos {
            row(
                maknae_vault::daemon_keychain_pointer(etc),
                Owner::RootMaknaeGroup,
                0o640,
                ContentKind::SealedDaemonSecretId,
            )
        } else {
            row(
                maknae_vault::daemon_sealed_credential(etc),
                Owner::RootRoot,
                0o400,
                ContentKind::SealedDaemonSecretId,
            )
        },
        row(
            etc.join("private/maknaed-enroll-state.yaml"),
            Owner::RootRoot,
            0o600,
            ContentKind::DaemonEnrollState,
        ),
    ]
}

/// The proxy's directory and its plane facts.
pub fn proxy_rows() -> Vec<Artifact> {
    let dir = Path::new("/etc/maknae/proxy");
    vec![
        row(
            dir.to_path_buf(),
            Owner::RootMaknaeProxyGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            dir.join(maknae_config::PROXY_PLANE_FILE),
            Owner::RootMaknaeProxyGroup,
            0o640,
            ContentKind::ProxyPlane,
        ),
    ]
}

/// The rows of one Agent Daemon's seal key pair (#168).
pub fn agent_seal_rows(agent: &maknae_vault::agent_enroll::AgentId) -> Vec<Artifact> {
    let etc = Path::new("/etc/maknae");
    let agents = etc.join("egress/agents");
    vec![
        row(
            agents.clone(),
            Owner::RootMaknaeEgressGroup,
            0o750,
            ContentKind::Dir,
        ),
        row(
            agents.join(format!("{}.seal.pub", agent.as_str())),
            Owner::RootMaknaeEgressGroup,
            0o640,
            ContentKind::AgentSealPub,
        ),
        row(
            etc.join(format!("private/agent-{}-seal-key.cred", agent.as_str())),
            Owner::RootRoot,
            0o400,
            ContentKind::SealedAgentSealKey,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    // Oracle honesty (round-1 SF8): this list is typed out independently here,
    // not re-derived from `artifact_table` itself or any shared constant.
    fn expected_linux_paths(cli_dir: &Path) -> Vec<PathBuf> {
        vec![
            PathBuf::from("/etc/maknae"),
            PathBuf::from("/etc/maknae/maknae.yaml"),
            PathBuf::from("/etc/maknae/egress-bounds.yaml"),
            PathBuf::from("/etc/maknae/tls"),
            PathBuf::from("/etc/maknae/tls/vault-ca.crt"),
            PathBuf::from("/etc/maknae/egress"),
            PathBuf::from("/etc/maknae/egress/vault-ca.crt"),
            PathBuf::from("/etc/maknae/private"),
            PathBuf::from("/etc/maknae/private/maknaed-graph-key.cred"),
            cli_dir.to_path_buf(),
            cli_dir.join("tls"),
            cli_dir.join("maknae.yaml"),
            cli_dir.join("tls/vault-ca.crt"),
        ]
    }

    fn expected_macos_paths(cli_dir: &Path) -> Vec<PathBuf> {
        vec![
            PathBuf::from("/etc/maknae"),
            PathBuf::from("/etc/maknae/maknae.yaml"),
            PathBuf::from("/etc/maknae/egress-bounds.yaml"),
            PathBuf::from("/etc/maknae/tls"),
            PathBuf::from("/etc/maknae/tls/vault-ca.crt"),
            PathBuf::from("/etc/maknae/egress"),
            PathBuf::from("/etc/maknae/egress/vault-ca.crt"),
            PathBuf::from("/etc/maknae/private"),
            PathBuf::from("/etc/maknae/private/maknaed-graph-key.keychain"),
            cli_dir.to_path_buf(),
            cli_dir.join("tls"),
            cli_dir.join("maknae.yaml"),
            cli_dir.join("tls/vault-ca.crt"),
        ]
    }

    fn paths_of(artifacts: &[Artifact]) -> Vec<PathBuf> {
        artifacts.iter().map(|a| a.path.clone()).collect()
    }

    #[test]
    fn linux_rows_match_independent_oracle_exactly() {
        let cli_dir = Path::new("/home/op/.maknae");
        let got = artifact_table(cli_dir, false);
        let mut got_paths = paths_of(&got);
        let mut want_paths = expected_linux_paths(cli_dir);
        got_paths.sort();
        want_paths.sort();
        assert_eq!(got_paths, want_paths);
        assert_eq!(got.len(), 13, "row count drifted");
    }

    #[test]
    fn macos_rows_match_independent_oracle_exactly() {
        let cli_dir = Path::new("/Users/op/.maknae");
        let got = artifact_table(cli_dir, true);
        let mut got_paths = paths_of(&got);
        let mut want_paths = expected_macos_paths(cli_dir);
        got_paths.sort();
        want_paths.sort();
        assert_eq!(got_paths, want_paths);
        assert_eq!(got.len(), 13, "row count drifted");
    }

    #[test]
    fn egress_rows_carry_the_deputys_vault_ca_copy_and_no_role_id_or_maknae_ca() {
        for macos in [false, true] {
            let got = artifact_table(Path::new("/home/op/.maknae"), macos);
            let row = |p: &str| got.iter().find(|a| a.path == Path::new(p)).unwrap();
            let d = row("/etc/maknae/egress");
            assert_eq!(
                (d.owner, d.mode, &d.content),
                (Owner::RootMaknaeEgressGroup, 0o750, &ContentKind::Dir)
            );
            let c = row("/etc/maknae/egress/vault-ca.crt");
            assert_eq!(
                (c.owner, c.mode, &c.content),
                (
                    Owner::RootMaknaeEgressGroup,
                    0o640,
                    &ContentKind::EgressVaultCaCopy
                )
            );
            for a in &got {
                let name = a.path.to_string_lossy();
                assert!(
                    !name.contains("approle-id")
                        && !name.contains("secret-id")
                        && !name.ends_with("maknae-root-ca.crt")
                        && !name.ends_with("maknae-int-ca.crt")
                        && !name.ends_with("posture.yaml")
                        && !name.ends_with("enroll-state.yaml"),
                    "macos={macos}: {name}"
                );
            }
            let etc = row("/etc/maknae");
            assert_eq!(
                etc.mode, 0o750,
                "the deputy traverses by ACL, not by a world bit"
            );
        }
    }

    #[test]
    fn egress_bounds_is_a_root_artifact_both_daemons_can_read() {
        for macos in [false, true] {
            let got = artifact_table(Path::new("/home/op/.maknae"), macos);
            let b = got
                .iter()
                .find(|a| a.content == ContentKind::EgressBounds)
                .unwrap();
            assert_eq!(
                (b.path.as_path(), b.owner, b.mode),
                (
                    Path::new("/etc/maknae/egress-bounds.yaml"),
                    Owner::RootRoot,
                    0o644
                )
            );
        }
    }

    #[test]
    fn the_cli_set_carries_no_approle_id_and_no_sealed_secret() {
        for (macos, cli_dir) in [
            (false, Path::new("/home/op/.maknae")),
            (true, Path::new("/Users/op/.maknae")),
        ] {
            let got = artifact_table(cli_dir, macos);
            for a in got.iter().filter(|a| a.path.starts_with(cli_dir)) {
                let name = a.path.to_string_lossy();
                assert!(
                    !name.ends_with("maknae-approle-id")
                        && !name.ends_with("maknae-secret-id.cred"),
                    "{name}"
                );
                assert_eq!(a.owner, Owner::Operator, "{name}");
            }
        }
    }

    #[test]
    fn var_log_maknae_is_absent_linux() {
        // Negative assertion (round-1 SF8): /var/log/maknae is packaging's row,
        // never enroll's.
        let got = artifact_table(Path::new("/home/op/.maknae"), false);
        assert!(!got.iter().any(|a| a.path.starts_with("/var/log/maknae")));
    }

    #[test]
    fn var_log_maknae_is_absent_macos() {
        let got = artifact_table(Path::new("/Users/op/.maknae"), true);
        assert!(!got.iter().any(|a| a.path.starts_with("/var/log/maknae")));
    }

    #[test]
    fn run_maknae_and_socket_dirs_are_absent() {
        // Packaging rows (spec §9.2): /run/maknae, /usr/local/var/run/maknae.
        for macos in [false, true] {
            let got = artifact_table(Path::new("/home/op/.maknae"), macos);
            assert!(!got.iter().any(|a| a.path.starts_with("/run/maknae")));
            assert!(!got
                .iter()
                .any(|a| a.path.starts_with("/usr/local/var/run/maknae")));
        }
    }

    #[test]
    fn authz_yaml_is_absent() {
        // authz.yaml ships with the package default (spec §7/§9), never written
        // by enroll (absent from spec §4.1's step-4 write list).
        let got = artifact_table(Path::new("/home/op/.maknae"), false);
        assert!(!got.iter().any(|a| a.path.ends_with("authz.yaml")));
    }

    #[test]
    fn bindings_yaml_is_absent() {
        for macos in [false, true] {
            let got = artifact_table(Path::new("/home/op/.maknae"), macos);
            assert!(
                !got.iter().any(|a| a.path.ends_with("bindings.yaml")),
                "macos={macos}"
            );
        }
    }

    #[test]
    fn config_d_is_absent() {
        let got = artifact_table(Path::new("/home/op/.maknae"), false);
        assert!(!got.iter().any(|a| a.path.ends_with("config.d")));
    }

    #[test]
    fn the_macos_pointer_rows_are_where_the_readers_look() {
        let f = first_start_rows(maknae_vault::SealPubHome::MacOs, true);
        let find = |k| f.iter().find(|a| a.content == k).unwrap().path.clone();
        assert_eq!(
            find(ContentKind::SealedKey(SealedKey::EgressSeal)),
            Path::new("/etc/maknae/egress")
                .join(maknae_vault::KeychainPlane::Egress.pointer_file())
        );
        assert_eq!(
            find(ContentKind::SealedKey(SealedKey::Ca(Ca::Internal))),
            maknae_vault::issuer_keychain_pointer(Path::new("/etc/maknae"))
        );
        assert_eq!(
            f.iter()
                .filter(|a| matches!(a.content, ContentKind::SealedKey(_)))
                .count(),
            2
        );
    }

    #[test]
    fn daemon_yaml_content_kind_differs_by_platform() {
        let linux = artifact_table(Path::new("/home/op/.maknae"), false);
        let l = linux
            .iter()
            .find(|a| a.path == Path::new("/etc/maknae/maknae.yaml"))
            .unwrap();
        assert_eq!(l.content, ContentKind::DaemonYaml);

        let macos = artifact_table(Path::new("/Users/op/.maknae"), true);
        let m = macos
            .iter()
            .find(|a| a.path == Path::new("/etc/maknae/maknae.yaml"))
            .unwrap();
        assert_eq!(m.content, ContentKind::DaemonYamlWithTransport);
    }

    #[test]
    fn cli_dir_root_and_tls_dir_modes_are_0700() {
        let cli_dir = Path::new("/home/op/.maknae");
        let got = artifact_table(cli_dir, false);
        let root = got.iter().find(|a| a.path == cli_dir).unwrap();
        assert_eq!(root.mode, 0o700);
        assert_eq!(root.owner, Owner::Operator);
        assert_eq!(root.content, ContentKind::Dir);
        let tls = got.iter().find(|a| a.path == cli_dir.join("tls")).unwrap();
        assert_eq!(tls.mode, 0o700);
    }

    #[test]
    fn cli_files_are_mode_0600_operator_owned() {
        let cli_dir = Path::new("/home/op/.maknae");
        let got = artifact_table(cli_dir, false);
        for p in ["maknae.yaml", "tls/vault-ca.crt"] {
            let a = got.iter().find(|a| a.path == cli_dir.join(p)).unwrap();
            assert_eq!(a.mode, 0o600, "{p}");
            assert_eq!(a.owner, Owner::Operator, "{p}");
        }
    }

    #[test]
    fn etc_maknae_root_and_private_dir_modes() {
        let got = artifact_table(Path::new("/home/op/.maknae"), false);
        let etc = got
            .iter()
            .find(|a| a.path == Path::new("/etc/maknae"))
            .unwrap();
        assert_eq!(etc.mode, 0o750);
        assert_eq!(etc.owner, Owner::RootMaknaeGroup);
        let private = got
            .iter()
            .find(|a| a.path == Path::new("/etc/maknae/private"))
            .unwrap();
        assert_eq!(private.mode, 0o750);
        assert_eq!(private.owner, Owner::RootMaknaeGroup);
    }

    #[test]
    fn no_duplicate_paths_in_any_configuration() {
        for macos in [false, true] {
            let got = artifact_table(Path::new("/home/op/.maknae"), macos);
            let mut paths = paths_of(&got);
            let before = paths.len();
            paths.sort();
            paths.dedup();
            assert_eq!(paths.len(), before, "macos={macos}");
        }
    }

    #[test]
    fn the_seal_key_custody_is_root_only_on_linux_and_a_deputy_group_pointer_on_macos() {
        let seal = ContentKind::SealedKey(SealedKey::EgressSeal);
        let linux = first_start_rows(maknae_vault::SealPubHome::RedHat, false);
        let l = linux.iter().find(|a| a.content == seal).unwrap();
        assert_eq!(
            (l.path.as_path(), l.owner, l.mode),
            (
                Path::new("/etc/maknae/private/maknae-egress-seal-key.cred"),
                Owner::RootRoot,
                0o400
            )
        );
        let macos = first_start_rows(maknae_vault::SealPubHome::MacOs, true);
        let m = macos.iter().find(|a| a.content == seal).unwrap();
        assert_eq!(
            (m.path.clone(), m.owner, m.mode),
            (
                Path::new("/etc/maknae/egress")
                    .join(maknae_vault::KeychainPlane::Egress.pointer_file()),
                Owner::RootMaknaeEgressGroup,
                0o640
            )
        );
    }

    #[test]
    fn the_graph_key_custody_is_root_only_on_linux_and_a_daemon_group_pointer_on_macos() {
        let linux = artifact_table(Path::new("/home/op/.maknae"), false);
        let l = linux
            .iter()
            .find(|a| a.content == ContentKind::SealedGraphKey)
            .unwrap();
        assert_eq!(
            (l.path.as_path(), l.owner, l.mode),
            (
                Path::new("/etc/maknae/private/maknaed-graph-key.cred"),
                Owner::RootRoot,
                0o400
            )
        );
        let macos = artifact_table(Path::new("/Users/op/.maknae"), true);
        let m = macos
            .iter()
            .find(|a| a.content == ContentKind::SealedGraphKey)
            .unwrap();
        assert_eq!(
            (m.path.as_path(), m.owner, m.mode),
            (
                Path::new("/etc/maknae/private/maknaed-graph-key.keychain"),
                Owner::RootMaknaeGroup,
                0o640
            )
        );
        for macos in [false, true] {
            let rows = artifact_table(Path::new("/home/op/.maknae"), macos);
            assert_eq!(
                rows.iter()
                    .filter(|a| a.content == ContentKind::SealedGraphKey)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn the_egress_login_is_a_root_only_sealed_credential_and_a_role_id_its_group_reads() {
        let rows = minting_rows();
        let find = |k| rows.iter().find(|a| a.content == k).unwrap().clone();
        let sealed = find(ContentKind::SealedEgressSecretId);
        assert_eq!(
            (sealed.path.as_path(), sealed.owner, sealed.mode),
            (
                Path::new("/etc/maknae/private/maknae-egress-secret-id.cred"),
                Owner::RootRoot,
                0o400
            )
        );
        let role_id = find(ContentKind::MintRoleId);
        assert_eq!(
            (role_id.path.as_path(), role_id.owner, role_id.mode),
            (
                Path::new("/etc/maknae/egress/role-id"),
                Owner::RootMaknaeEgressGroup,
                0o640
            )
        );
        assert_eq!(rows.len(), 3);
    }

    #[test]
    fn maknaeds_login_is_a_root_only_credential_or_a_pointer_its_group_reads() {
        let find = |macos, k| {
            let r: Artifact = daemon_login_rows(macos)
                .into_iter()
                .find(|a| a.content == k)
                .unwrap();
            (r.path.display().to_string(), r.owner, r.mode)
        };
        assert_eq!(
            find(false, ContentKind::SealedDaemonSecretId),
            (
                "/etc/maknae/private/maknaed-secret-id.cred".to_string(),
                Owner::RootRoot,
                0o400
            )
        );
        assert_eq!(
            find(true, ContentKind::SealedDaemonSecretId),
            (
                "/etc/maknae/private/maknaed-secret-id.keychain".to_string(),
                Owner::RootMaknaeGroup,
                0o640
            )
        );
        for macos in [false, true] {
            assert_eq!(
                find(macos, ContentKind::DaemonEnrollState),
                (
                    "/etc/maknae/private/maknaed-enroll-state.yaml".to_string(),
                    Owner::RootRoot,
                    0o600
                )
            );
            assert_eq!(daemon_login_rows(macos).len(), 2);
        }
    }

    #[test]
    fn the_posture_marker_and_the_issuer_copies_are_readable_by_their_one_group() {
        for macos in [false, true] {
            let got: Vec<_> = first_start_rows(maknae_vault::SealPubHome::RedHat, macos)
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.content,
                        ContentKind::Posture
                            | ContentKind::EgressIntCaCopy
                            | ContentKind::ProxyIntCaCopy
                            | ContentKind::IntCaCopy
                            | ContentKind::CaCertificate(Ca::Internal)
                    )
                })
                .map(|r| (r.path.display().to_string(), r.owner, r.mode))
                .collect();
            assert_eq!(
                got,
                [
                    (
                        "/etc/maknae/tls/maknae-internal-issuer.crt".to_string(),
                        Owner::RootMaknaeGroup,
                        0o640
                    ),
                    (
                        "/etc/maknae/egress/maknae-int-ca.crt".to_string(),
                        Owner::RootMaknaeEgressGroup,
                        0o640
                    ),
                    (
                        "/etc/maknae/proxy/maknae-int-ca.crt".to_string(),
                        Owner::RootMaknaeProxyGroup,
                        0o640
                    ),
                    (
                        "/etc/maknae/tls/maknae-int-ca.crt".to_string(),
                        Owner::RootMaknaeGroup,
                        0o640
                    ),
                    (
                        "/etc/maknae/private/posture.yaml".to_string(),
                        Owner::RootMaknaeGroup,
                        0o640
                    ),
                ],
                "macos {macos}"
            );
        }
    }

    #[test]
    fn the_settings_copy_is_roots_and_every_account_reads_it() {
        for macos in [false, true] {
            let rows = first_start_rows(maknae_vault::SealPubHome::Debian, macos);
            let got: Vec<_> = rows
                .iter()
                .filter(|r| r.path.starts_with("/etc/maknae-external"))
                .map(|r| (r.path.display().to_string(), r.owner, r.mode, &r.content))
                .collect();
            assert_eq!(
                got,
                [
                    (
                        "/etc/maknae-external".to_string(),
                        Owner::RootRoot,
                        0o755,
                        &ContentKind::Dir
                    ),
                    (
                        "/etc/maknae-external/external.yaml".to_string(),
                        Owner::RootRoot,
                        0o644,
                        &ContentKind::TlsSettings
                    ),
                ],
                "macos {macos}"
            );
        }
    }

    #[test]
    fn the_proxys_rows_are_its_directory_and_its_plane_facts() {
        let proxy = |p: &str, mode, content| {
            row(PathBuf::from(p), Owner::RootMaknaeProxyGroup, mode, content)
        };
        assert_eq!(
            proxy_rows(),
            vec![
                proxy("/etc/maknae/proxy", 0o750, ContentKind::Dir),
                proxy(
                    "/etc/maknae/proxy/plane.yaml",
                    0o640,
                    ContentKind::ProxyPlane
                ),
            ]
        );
    }

    #[test]
    fn seal_pub_rows_match_independent_oracle_for_each_home() {
        use maknae_vault::SealPubHome;
        let dir = |p: &str| row(PathBuf::from(p), Owner::RootRoot, 0o755, ContentKind::Dir);
        let file = |p: &str| {
            row(
                PathBuf::from(p),
                Owner::RootRoot,
                0o644,
                ContentKind::SealPub,
            )
        };
        assert_eq!(
            seal_pub_rows(SealPubHome::RedHat),
            vec![dir("/etc/pki/maknae"), file("/etc/pki/maknae/seal.pub")]
        );
        assert_eq!(
            seal_pub_rows(SealPubHome::Debian),
            vec![dir("/etc/ssl/maknae"), file("/etc/ssl/maknae/seal.pub")]
        );
        assert_eq!(
            seal_pub_rows(SealPubHome::MacOs),
            vec![
                dir("/Library/Application Support/Maknae"),
                dir("/Library/Application Support/Maknae/pki"),
                file("/Library/Application Support/Maknae/pki/seal.pub")
            ]
        );
    }
}
