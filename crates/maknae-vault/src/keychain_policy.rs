use crate::agent_enroll::{AgentId, AGENT_SIGNING_IDENTIFIER};
use crate::secret_source::{agent_secret_from_trimmed, seal_key_from_halves, SecretSourceError};
use crate::VaultError;
use maknae_config::Value;
use maknae_io::{MaknaeSecret, MaknaeSecretBytes};
use zeroize::Zeroizing;

pub const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
pub const KEYCHAIN_ACCOUNT: &str = "secret-id";
pub const KEYCHAIN_ACCOUNT_REST: &str = "secret-id-2";
/// `maknaed`'s second SecretID item: enroll adds the new SecretID beside the one its pointer
/// names, so a failed add leaves that one in place.
pub const DAEMON_ACCOUNT_ALTERNATE: &str = "secret-id-alternate";

pub const CLI_TOKEN_KEYCHAIN_ITEM: KeychainItem = KeychainItem {
    service: "maknae-cli",
    account: "maknae-vault-token",
};

pub(crate) const ITEM_NOT_FOUND: i32 = -25300;

pub(crate) const TOKEN_DELETE_REMEDY: &str =
    "security delete-generic-password -s maknae-cli -a maknae-vault-token";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeychainDelete {
    Absent,
    Removed,
    StillPresent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeychainPlane {
    Daemon,
    Egress,
    Graph,
    EgressIdentity,
    ProxyIdentity,
    Issuer,
    RootCa,
    ClientIssuer,
}

impl KeychainPlane {
    pub const fn service(self) -> &'static str {
        match self {
            KeychainPlane::Daemon => "io.maknae.maknaed",
            KeychainPlane::Egress => "io.maknae.maknae-egress",
            KeychainPlane::Graph => "io.maknae.maknaed.graph",
            KeychainPlane::EgressIdentity => "io.maknae.maknae-egress.identity-key",
            KeychainPlane::ProxyIdentity => "io.maknae.maknae-proxy.identity-key",
            KeychainPlane::Issuer => "io.maknae.maknaed.issuer",
            KeychainPlane::RootCa => "io.maknae.maknae.root-ca-key",
            KeychainPlane::ClientIssuer => "io.maknae.maknae.client-issuer-key",
        }
    }

    pub const fn account_name(self) -> &'static str {
        match self {
            KeychainPlane::Daemon | KeychainPlane::Graph | KeychainPlane::Issuer => "_maknae",
            KeychainPlane::Egress | KeychainPlane::EgressIdentity => "_maknae-egress",
            KeychainPlane::ProxyIdentity => "_maknae-proxy",
            KeychainPlane::RootCa | KeychainPlane::ClientIssuer => "root",
        }
    }

    /// The accounts of the plane's items under its service: the Egress Daemon's seal key is
    /// too long for one `security -i` line, so its hex is split across two.
    pub const fn accounts(self) -> &'static [&'static str] {
        match self {
            KeychainPlane::Egress => &[KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST],
            KeychainPlane::Daemon
            | KeychainPlane::Graph
            | KeychainPlane::EgressIdentity
            | KeychainPlane::ProxyIdentity
            | KeychainPlane::Issuer
            | KeychainPlane::RootCa
            | KeychainPlane::ClientIssuer => &[KEYCHAIN_ACCOUNT],
        }
    }

    /// The accounts the plane's pointer may name.
    pub const fn pointer_accounts(self) -> &'static [&'static str] {
        match self {
            KeychainPlane::Daemon => &[KEYCHAIN_ACCOUNT, DAEMON_ACCOUNT_ALTERNATE],
            KeychainPlane::Egress
            | KeychainPlane::Graph
            | KeychainPlane::EgressIdentity
            | KeychainPlane::ProxyIdentity
            | KeychainPlane::Issuer
            | KeychainPlane::RootCa
            | KeychainPlane::ClientIssuer => &[KEYCHAIN_ACCOUNT],
        }
    }

    pub const fn pointer_file(self) -> &'static str {
        match self {
            KeychainPlane::Daemon => "maknaed-secret-id.keychain",
            KeychainPlane::Egress => "maknae-egress-secret-id.keychain",
            KeychainPlane::Graph => "maknaed-graph-key.keychain",
            KeychainPlane::EgressIdentity => "maknae-egress-identity-key.keychain",
            KeychainPlane::ProxyIdentity => "maknae-proxy-identity-key.keychain",
            KeychainPlane::Issuer => "maknaed-issuer-key.keychain",
            KeychainPlane::RootCa => "maknae-root-ca-key.keychain",
            KeychainPlane::ClientIssuer => "maknae-client-issuer-key.keychain",
        }
    }
}

/// #76: the one place that names the daemon's keychain pointer directory.
pub fn daemon_keychain_dir(config_dir: &std::path::Path) -> std::path::PathBuf {
    config_dir.join("private")
}

pub fn daemon_keychain_pointer(config_dir: &std::path::Path) -> std::path::PathBuf {
    daemon_keychain_dir(config_dir).join(KeychainPlane::Daemon.pointer_file())
}

pub fn graph_keychain_pointer(config_dir: &std::path::Path) -> std::path::PathBuf {
    daemon_keychain_dir(config_dir).join(KeychainPlane::Graph.pointer_file())
}

pub fn issuer_keychain_pointer(config_dir: &std::path::Path) -> std::path::PathBuf {
    daemon_keychain_dir(config_dir).join(KeychainPlane::Issuer.pointer_file())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeychainItem {
    pub service: &'static str,
    pub account: &'static str,
}

fn field<'a>(doc: &'a Value, key: &str) -> Option<&'a str> {
    match doc {
        Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                Value::Str(s) => Some(s.as_str()),
                _ => None,
            }),
        _ => None,
    }
}

pub fn parse_pointer(doc: &Value, plane: KeychainPlane) -> Result<KeychainItem, VaultError> {
    let expect = |key: &str, want: &str| match field(doc, key) {
        Some(got) if got == want => Ok(()),
        Some(got) => Err(VaultError::KeychainPointer(format!(
            "{key} is {got:?}, expected {want:?}"
        ))),
        None => Err(VaultError::KeychainPointer(format!("{key} is missing"))),
    };
    expect("keychain", SYSTEM_KEYCHAIN)?;
    expect("service", plane.service())?;
    let named = field(doc, "account");
    let Some(account) = plane.pointer_accounts().iter().find(|a| Some(**a) == named) else {
        return Err(VaultError::KeychainPointer(match named {
            Some(got) => format!(
                "account is {got:?}, expected one of {:?}",
                plane.pointer_accounts()
            ),
            None => "account is missing".to_string(),
        }));
    };
    Ok(KeychainItem {
        service: plane.service(),
        account,
    })
}

pub fn pointer_document(plane: KeychainPlane) -> String {
    pointer_document_for(plane, KEYCHAIN_ACCOUNT)
}

pub fn pointer_document_for(plane: KeychainPlane, account: &str) -> String {
    format!(
        "keychain: {SYSTEM_KEYCHAIN}\nservice: {}\naccount: {account}\n",
        plane.service()
    )
}

pub fn gate(euid: u32, expected_uid: Option<u32>, plane: KeychainPlane) -> Result<(), VaultError> {
    match expected_uid {
        Some(uid) if uid == euid => Ok(()),
        _ => Err(VaultError::WrongAccount {
            expected: plane.account_name(),
            euid,
        }),
    }
}

/// The plane's one item; the Egress Daemon's seal key is two, and half of it is no key.
pub fn single_item(plane: KeychainPlane) -> Result<KeychainItem, VaultError> {
    match plane.accounts() {
        [account] => Ok(KeychainItem {
            service: plane.service(),
            account,
        }),
        _ => Err(VaultError::CredentialSource(format!(
            "the {} key is split across keychain items and is read only whole",
            plane.service()
        ))),
    }
}

pub fn read_gated<P, K>(
    plane: KeychainPlane,
    euid: u32,
    expected_uid: Option<u32>,
    read_pointer: P,
    read_item: K,
) -> Result<Zeroizing<String>, VaultError>
where
    P: FnOnce() -> Result<Value, VaultError>,
    K: FnOnce(&KeychainItem) -> Result<Zeroizing<String>, VaultError>,
{
    gate(euid, expected_uid, plane)?;
    single_item(plane)?;
    let item = parse_pointer(&read_pointer()?, plane)?;
    read_item(&item)
}

/// The Egress Daemon's seal key: the pointer's item, then the second item under the same
/// service, joined. A second item that is absent leaves no key.
pub fn read_egress_seal_key_gated<P, K>(
    euid: u32,
    expected_uid: Option<u32>,
    read_pointer: P,
    mut read_item: K,
) -> Result<MaknaeSecretBytes, VaultError>
where
    P: FnOnce() -> Result<Value, VaultError>,
    K: FnMut(&KeychainItem) -> Result<Zeroizing<String>, VaultError>,
{
    let plane = KeychainPlane::Egress;
    gate(euid, expected_uid, plane)?;
    let item = parse_pointer(&read_pointer()?, plane)?;
    let first = read_item(&item)?;
    let rest = match read_item(&KeychainItem {
        account: KEYCHAIN_ACCOUNT_REST,
        ..item
    }) {
        Ok(rest) => Some(rest),
        Err(VaultError::Keychain {
            status: ITEM_NOT_FOUND,
        }) => None,
        Err(e) => return Err(e),
    };
    seal_key_from_halves(&first, rest.as_ref().map(|r| r.as_str()))
}

pub fn agent_keychain_item(id: &AgentId) -> (&'static str, String) {
    (AGENT_SIGNING_IDENTIFIER, id.as_str().to_string())
}

pub const AGENT_IDENTITY_KEYCHAIN_SERVICE: &str = "io.maknae.maknae-agentd.identity-key";

pub fn agent_identity_keychain_item(id: &AgentId) -> (&'static str, String) {
    (AGENT_IDENTITY_KEYCHAIN_SERVICE, id.as_str().to_string())
}

fn enrolled_uid_gate(euid: u32, enrolled_uid: u32) -> Result<(), SecretSourceError> {
    if euid != enrolled_uid {
        return Err(SecretSourceError::WrongUser {
            euid,
            enrolled: enrolled_uid,
        });
    }
    Ok(())
}

pub fn read_agent_gated<K>(
    euid: u32,
    enrolled_uid: u32,
    id: &AgentId,
    read_item: K,
) -> Result<MaknaeSecret, SecretSourceError>
where
    K: FnOnce(&str, &str) -> Result<Zeroizing<String>, VaultError>,
{
    enrolled_uid_gate(euid, enrolled_uid)?;
    let (service, account) = agent_keychain_item(id);
    let secret = read_item(service, &account).map_err(SecretSourceError::Read)?;
    agent_secret_from_trimmed(&secret)
}

/// The agent's identity key item, as hex, read only when this process runs as `enrolled_uid`.
pub fn read_agent_identity_gated<K>(
    euid: u32,
    enrolled_uid: u32,
    id: &AgentId,
    read_item: K,
) -> Result<Zeroizing<String>, VaultError>
where
    K: FnOnce(&str, &str) -> Result<Zeroizing<String>, VaultError>,
{
    enrolled_uid_gate(euid, enrolled_uid)
        .map_err(|e| VaultError::CredentialSource(e.to_string()))?;
    let (service, account) = agent_identity_keychain_item(id);
    read_item(service, &account)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(yaml: &str) -> Value {
        maknae_config::load_str(yaml).unwrap()
    }

    fn good(plane: KeychainPlane) -> Value {
        doc(&format!(
            "keychain: {SYSTEM_KEYCHAIN}\nservice: {}\naccount: {KEYCHAIN_ACCOUNT}\n",
            plane.service()
        ))
    }

    fn never_pointer() -> Result<Value, VaultError> {
        panic!("the pointer must not be read")
    }

    fn never_item(_: &KeychainItem) -> Result<Zeroizing<String>, VaultError> {
        panic!("the keychain must not be touched")
    }

    #[test]
    fn only_the_egress_seal_key_is_two_items() {
        assert_eq!(KEYCHAIN_ACCOUNT_REST, "secret-id-2");
        for plane in [
            KeychainPlane::Egress,
            KeychainPlane::Graph,
            KeychainPlane::EgressIdentity,
            KeychainPlane::ProxyIdentity,
            KeychainPlane::Issuer,
            KeychainPlane::RootCa,
            KeychainPlane::ClientIssuer,
        ] {
            let want: &[&str] = match plane {
                KeychainPlane::Egress => &[KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST],
                _ => &[KEYCHAIN_ACCOUNT],
            };
            assert_eq!(plane.accounts(), want, "{plane:?}");
        }
    }

    #[test]
    fn the_seal_key_is_never_read_as_one_item() {
        let refused = single_item(KeychainPlane::Egress).unwrap_err().to_string();
        assert!(refused.contains("io.maknae.maknae-egress"), "{refused}");
        assert!(refused.contains("split across keychain items"), "{refused}");
        assert_eq!(
            single_item(KeychainPlane::Graph).unwrap(),
            KeychainItem {
                service: "io.maknae.maknaed.graph",
                account: KEYCHAIN_ACCOUNT,
            }
        );
        let gated = read_gated(
            KeychainPlane::Egress,
            991,
            Some(991),
            never_pointer,
            never_item,
        );
        assert!(matches!(gated, Err(VaultError::CredentialSource(_))));
    }

    #[test]
    fn the_seal_key_is_both_items_read_through_the_gate() {
        let hex = "0a".repeat(crate::SEAL_KEY_BYTES);
        let (first, rest) = hex.split_at(crate::SEAL_KEY_BYTES);
        let read = |rest_read: Result<&str, VaultError>| {
            let mut seen = Vec::new();
            let mut rest_read = Some(rest_read);
            let got = read_egress_seal_key_gated(
                7,
                Some(7),
                || Ok(good(KeychainPlane::Egress)),
                |item: &KeychainItem| {
                    seen.push((item.service, item.account));
                    match item.account {
                        KEYCHAIN_ACCOUNT => Ok(Zeroizing::new(first.to_string())),
                        _ => rest_read
                            .take()
                            .unwrap()
                            .map(|r| Zeroizing::new(r.to_string())),
                    }
                },
            );
            (got, seen)
        };
        let (got, seen) = read(Ok(rest));
        assert_eq!(got.unwrap().expose(), vec![0x0a; crate::SEAL_KEY_BYTES]);
        assert_eq!(
            seen,
            [
                ("io.maknae.maknae-egress", "secret-id"),
                ("io.maknae.maknae-egress", "secret-id-2")
            ]
        );
        let (got, _) = read(Err(VaultError::Keychain {
            status: ITEM_NOT_FOUND,
        }));
        assert!(matches!(
            got,
            Err(VaultError::SealKey(
                "one of its two keychain items is missing"
            ))
        ));
        let (got, _) = read(Err(VaultError::Keychain { status: -25293 }));
        assert!(matches!(got, Err(VaultError::Keychain { status: -25293 })));
        assert!(matches!(
            read_egress_seal_key_gated(7, Some(8), never_pointer, never_item),
            Err(VaultError::WrongAccount {
                expected: "_maknae-egress",
                euid: 7
            })
        ));
    }

    #[test]
    fn graph_keychain_pointer_is_under_private() {
        assert_eq!(
            graph_keychain_pointer(std::path::Path::new("/etc/maknae")),
            std::path::PathBuf::from("/etc/maknae/private/maknaed-graph-key.keychain")
        );
    }

    #[test]
    fn plane_constants() {
        assert_eq!(KeychainPlane::Egress.service(), "io.maknae.maknae-egress");
        assert_eq!(KeychainPlane::Egress.account_name(), "_maknae-egress");
        assert_eq!(KeychainPlane::Graph.service(), "io.maknae.maknaed.graph");
        assert_eq!(KeychainPlane::Graph.account_name(), "_maknae");
        assert_eq!(
            KeychainPlane::Graph.pointer_file(),
            "maknaed-graph-key.keychain"
        );
        assert_eq!(
            KeychainPlane::Egress.pointer_file(),
            "maknae-egress-secret-id.keychain"
        );
        assert_eq!(CLI_TOKEN_KEYCHAIN_ITEM.service, "maknae-cli");
        assert_eq!(CLI_TOKEN_KEYCHAIN_ITEM.account, "maknae-vault-token");
        assert_eq!(ITEM_NOT_FOUND, -25300);
        assert_eq!(
            TOKEN_DELETE_REMEDY,
            "security delete-generic-password -s maknae-cli -a maknae-vault-token"
        );
    }

    #[test]
    fn a_valid_pointer_names_its_own_plane_item() {
        for plane in [
            KeychainPlane::Egress,
            KeychainPlane::Graph,
            KeychainPlane::EgressIdentity,
            KeychainPlane::ProxyIdentity,
            KeychainPlane::Issuer,
        ] {
            assert_eq!(
                parse_pointer(&good(plane), plane).unwrap(),
                KeychainItem {
                    service: plane.service(),
                    account: KEYCHAIN_ACCOUNT
                }
            );
        }
    }

    #[test]
    fn a_pointer_cannot_redirect_the_read() {
        let foreign_keychain = doc(
            "keychain: /Users/x/evil.keychain\nservice: io.maknae.maknaed.issuer\naccount: secret-id\n",
        );
        let other_plane = good(KeychainPlane::Egress);
        assert!(matches!(
            parse_pointer(
                &good(KeychainPlane::EgressIdentity),
                KeychainPlane::ProxyIdentity
            ),
            Err(VaultError::KeychainPointer(_))
        ));
        let other_account = doc(&format!(
            "keychain: {SYSTEM_KEYCHAIN}\nservice: io.maknae.maknaed.issuer\naccount: root\n"
        ));
        let missing = doc(&format!(
            "keychain: {SYSTEM_KEYCHAIN}\nservice: io.maknae.maknaed.issuer\n"
        ));
        let not_a_map = doc("- a\n- b\n");
        let not_a_string = doc(&format!(
            "keychain: {SYSTEM_KEYCHAIN}\nservice: 5\naccount: secret-id\n"
        ));
        assert!(matches!(
            parse_pointer(&good(KeychainPlane::Graph), KeychainPlane::Issuer),
            Err(VaultError::KeychainPointer(_))
        ));
        assert!(matches!(
            parse_pointer(&good(KeychainPlane::Issuer), KeychainPlane::Graph),
            Err(VaultError::KeychainPointer(_))
        ));
        for d in [
            foreign_keychain,
            other_plane,
            other_account,
            missing,
            not_a_map,
            not_a_string,
        ] {
            assert!(matches!(
                parse_pointer(&d, KeychainPlane::Issuer),
                Err(VaultError::KeychainPointer(_))
            ));
        }
    }

    #[test]
    fn the_written_pointer_is_the_one_the_reader_accepts() {
        for plane in [
            KeychainPlane::Issuer,
            KeychainPlane::Egress,
            KeychainPlane::ProxyIdentity,
            KeychainPlane::Graph,
        ] {
            let doc = maknae_config::load_str(&pointer_document(plane)).unwrap();
            assert_eq!(
                parse_pointer(&doc, plane).unwrap(),
                KeychainItem {
                    service: plane.service(),
                    account: KEYCHAIN_ACCOUNT
                }
            );
        }
    }

    #[test]
    fn the_gate_admits_only_the_plane_account() {
        assert!(gate(992, Some(992), KeychainPlane::Graph).is_ok());
        assert!(matches!(
            gate(501, Some(992), KeychainPlane::Graph),
            Err(VaultError::WrongAccount {
                expected: "_maknae",
                euid: 501
            })
        ));
        assert!(matches!(
            gate(0, Some(992), KeychainPlane::Graph),
            Err(VaultError::WrongAccount { euid: 0, .. })
        ));
        assert!(matches!(
            gate(991, None, KeychainPlane::Egress),
            Err(VaultError::WrongAccount {
                expected: "_maknae-egress",
                ..
            })
        ));
    }

    #[test]
    fn a_wrong_account_reads_nothing() {
        assert!(matches!(
            read_gated(
                KeychainPlane::Graph,
                501,
                Some(992),
                never_pointer,
                never_item
            ),
            Err(VaultError::WrongAccount { .. })
        ));
        assert!(matches!(
            read_gated(KeychainPlane::Egress, 991, None, never_pointer, never_item),
            Err(VaultError::WrongAccount { .. })
        ));
    }

    #[test]
    fn a_bad_pointer_never_reaches_the_keychain() {
        let bad = || Ok(good(KeychainPlane::Egress));
        assert!(matches!(
            read_gated(KeychainPlane::Graph, 992, Some(992), bad, never_item),
            Err(VaultError::KeychainPointer(_))
        ));
        let unreadable = || Err(VaultError::CredentialSource("pointer unreadable".into()));
        assert!(matches!(
            read_gated(KeychainPlane::Graph, 992, Some(992), unreadable, never_item),
            Err(VaultError::CredentialSource(_))
        ));
    }

    fn never_agent_item(_: &str, _: &str) -> Result<Zeroizing<String>, VaultError> {
        panic!("the keychain must not be touched")
    }

    #[test]
    fn an_agent_secret_over_the_cap_is_refused_from_the_keychain() {
        let id = AgentId::parse("hobi").unwrap();
        let of = |n: usize| move |_: &str, _: &str| Ok(Zeroizing::new("a".repeat(n)));
        assert!(matches!(
            read_agent_gated(990, 990, &id, of(1025)),
            Err(SecretSourceError::TooLarge { max: 1024 })
        ));
        assert_eq!(
            read_agent_gated(990, 990, &id, of(1024))
                .unwrap()
                .expose()
                .len(),
            1024
        );
    }

    #[test]
    fn the_agent_item_is_the_one_enroll_writes() {
        let id = AgentId::parse("hobi").unwrap();
        assert_eq!(
            agent_keychain_item(&id),
            ("io.maknae.maknae-agentd", "hobi".to_string())
        );
    }

    #[test]
    fn an_agent_read_from_another_uid_reads_nothing() {
        let id = AgentId::parse("hobi").unwrap();
        for euid in [0, 501, 991] {
            assert!(matches!(
                read_agent_gated(euid, 990, &id, never_agent_item),
                Err(SecretSourceError::WrongUser { euid: e, enrolled: 990 }) if e == euid
            ));
        }
        let got = read_agent_gated(990, 990, &id, |service, account| {
            assert_eq!(service, "io.maknae.maknae-agentd");
            assert_eq!(account, "hobi");
            Ok(Zeroizing::new("agent-sid".to_string()))
        })
        .unwrap();
        assert_eq!(got.expose(), "agent-sid");
        assert!(matches!(
            read_agent_gated(990, 990, &id, |_, _| Ok(Zeroizing::new(String::new()))),
            Err(SecretSourceError::Empty)
        ));
        assert!(matches!(
            read_agent_gated(990, 990, &id, |_, _| Err(VaultError::Keychain {
                status: -25300
            })),
            Err(SecretSourceError::Read(VaultError::Keychain {
                status: -25300
            }))
        ));
    }

    #[test]
    fn the_issuer_item_is_the_kernels_own_and_its_pointer_is_under_private() {
        let plane = KeychainPlane::Issuer;
        assert_eq!(
            (plane.service(), plane.account_name(), plane.pointer_file()),
            (
                "io.maknae.maknaed.issuer",
                "_maknae",
                "maknaed-issuer-key.keychain"
            )
        );
        assert_eq!(
            issuer_keychain_pointer(std::path::Path::new("/etc/maknae")),
            std::path::PathBuf::from("/etc/maknae/private/maknaed-issuer-key.keychain")
        );
        assert!(parse_pointer(&good(plane), plane).is_ok());
        assert!(parse_pointer(&good(KeychainPlane::Graph), plane).is_err());
    }

    #[test]
    fn maknaeds_pointer_may_name_either_of_its_two_items_and_no_other_plane_has_two() {
        let plane = KeychainPlane::Daemon;
        assert_eq!(
            plane.pointer_accounts(),
            &[KEYCHAIN_ACCOUNT, DAEMON_ACCOUNT_ALTERNATE][..]
        );
        for account in plane.pointer_accounts() {
            let doc = maknae_config::load_str(&pointer_document_for(plane, account)).unwrap();
            assert_eq!(
                parse_pointer(&doc, plane).unwrap(),
                KeychainItem {
                    service: "io.maknae.maknaed",
                    account,
                }
            );
        }
        assert_eq!(
            pointer_document(plane),
            pointer_document_for(plane, KEYCHAIN_ACCOUNT)
        );
        for other in [
            KeychainPlane::Egress,
            KeychainPlane::Graph,
            KeychainPlane::EgressIdentity,
            KeychainPlane::ProxyIdentity,
            KeychainPlane::Issuer,
            KeychainPlane::RootCa,
            KeychainPlane::ClientIssuer,
        ] {
            assert_eq!(
                other.pointer_accounts(),
                &[KEYCHAIN_ACCOUNT][..],
                "{other:?}"
            );
            let alternate = format!(
                "keychain: {SYSTEM_KEYCHAIN}\nservice: {}\naccount: {DAEMON_ACCOUNT_ALTERNATE}\n",
                other.service()
            );
            let doc = maknae_config::load_str(&alternate).unwrap();
            assert!(parse_pointer(&doc, other).is_err(), "{other:?}");
        }
    }

    #[test]
    fn the_daemon_item_is_the_kernels_own_and_its_pointer_is_under_private() {
        let plane = KeychainPlane::Daemon;
        assert_eq!(
            (
                plane.service(),
                plane.account_name(),
                plane.pointer_file(),
                plane.accounts()
            ),
            (
                "io.maknae.maknaed",
                "_maknae",
                "maknaed-secret-id.keychain",
                &[KEYCHAIN_ACCOUNT][..]
            )
        );
        assert_eq!(
            daemon_keychain_pointer(std::path::Path::new("/etc/maknae")),
            std::path::PathBuf::from("/etc/maknae/private/maknaed-secret-id.keychain")
        );
        assert!(parse_pointer(&good(plane), plane).is_ok());
        for other in [KeychainPlane::Graph, KeychainPlane::Issuer] {
            assert!(parse_pointer(&good(other), plane).is_err());
            assert!(parse_pointer(&good(plane), other).is_err());
        }
        assert!(gate(992, Some(992), plane).is_ok());
        assert!(gate(0, Some(992), plane).is_err());
    }

    #[test]
    fn the_root_and_client_issuer_items_are_roots_and_nobody_elses() {
        for (plane, service, pointer) in [
            (
                KeychainPlane::RootCa,
                "io.maknae.maknae.root-ca-key",
                "maknae-root-ca-key.keychain",
            ),
            (
                KeychainPlane::ClientIssuer,
                "io.maknae.maknae.client-issuer-key",
                "maknae-client-issuer-key.keychain",
            ),
        ] {
            assert_eq!(
                (plane.service(), plane.account_name(), plane.pointer_file()),
                (service, "root", pointer)
            );
            assert!(gate(0, Some(0), plane).is_ok());
            assert!(gate(501, Some(0), plane).is_err());
        }
    }

    #[test]
    fn the_identity_items_are_their_components_own() {
        for (plane, service, account, pointer) in [
            (
                KeychainPlane::EgressIdentity,
                "io.maknae.maknae-egress.identity-key",
                "_maknae-egress",
                "maknae-egress-identity-key.keychain",
            ),
            (
                KeychainPlane::ProxyIdentity,
                "io.maknae.maknae-proxy.identity-key",
                "_maknae-proxy",
                "maknae-proxy-identity-key.keychain",
            ),
        ] {
            assert_eq!(plane.service(), service);
            assert_eq!(plane.account_name(), account);
            assert_eq!(plane.pointer_file(), pointer);
        }
        let id = AgentId::parse("hobi").unwrap();
        assert_eq!(
            agent_identity_keychain_item(&id),
            ("io.maknae.maknae-agentd.identity-key", "hobi".to_string())
        );
        assert_ne!(
            agent_identity_keychain_item(&id).0,
            agent_keychain_item(&id).0
        );
    }

    #[test]
    fn an_agents_identity_key_is_read_from_its_own_item_by_its_enrolled_uid_alone() {
        let id = AgentId::parse("hobi").unwrap();
        for euid in [0, 501, 991] {
            assert!(matches!(
                read_agent_identity_gated(euid, 990, &id, never_agent_item),
                Err(VaultError::CredentialSource(m)) if m.contains("enrolled uid 990")
            ));
        }
        let got = read_agent_identity_gated(990, 990, &id, |service, account| {
            assert_eq!(service, "io.maknae.maknae-agentd.identity-key");
            assert_eq!(account, "hobi");
            Ok(Zeroizing::new("00ff".to_string()))
        })
        .unwrap();
        assert_eq!(got.as_str(), "00ff");
    }

    #[test]
    fn the_item_read_gets_the_plane_item() {
        let got = read_gated(
            KeychainPlane::Graph,
            992,
            Some(992),
            || Ok(good(KeychainPlane::Graph)),
            |item| {
                assert_eq!(item.service, "io.maknae.maknaed.graph");
                assert_eq!(item.account, "secret-id");
                Ok(Zeroizing::new("sid".to_string()))
            },
        )
        .unwrap();
        assert_eq!(got.as_str(), "sid");
    }
}
