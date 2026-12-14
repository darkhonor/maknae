//! `OperatorClient` — the token-authenticated Vault surface for `maknae enroll`
//! (PR-J1 Task 3, spec §4.1/§4.5). Distinct from `PlaneClient` (`client.rs`): that
//! client logs ITSELF in via AppRole (a standing raw SecretID). `OperatorClient`
//! instead wraps an ALREADY-AUTHENTICATED operator token — the operator authenticates
//! out-of-band (their own `vault login`) and hands the resulting token to `new()` —
//! and exposes exactly the four operations `enroll` needs against it: read a role's
//! RoleID (non-secret), mint a new SecretID (capturing its accessor so a failed
//! enrollment can be rolled back), destroy a SecretID by accessor, and fetch the
//! maknae PKI intermediate's CA chain (for pinning on the new deployment).
//!
//! Pure I/O adapter (T3, `coverage-tiers.toml`): every op below is a thin
//! pass-through to a verified `vaultrs` 0.7.4 call, EXCEPT `fetch_ca_chain`, which
//! hand-rolls a `rustify::Endpoint` — `vaultrs` 0.7.4 has no `issuer/default/json`
//! operation (verified against the vendored source: no such op in `src/pki.rs`, and
//! no `pub use rustify` in its `lib.rs`, so `rustify`/`rustify_derive` are added here
//! as direct deps — both already transitive via `vaultrs`, so `cargo deny` stays
//! green). The hand-rolled endpoint mirrors the pattern in vaultrs' own
//! `src/api/pki/requests.rs` (`#[derive(Endpoint)]` + `#[endpoint(path = ..., ...)]`).
use crate::agent_enroll::{AgentId, BindCidrs};
use crate::error::secret_error;
use crate::VaultError;
use maknae_config::AGENT_ENTITY_PREFIX;
use maknae_crypto::assert_fips_provider;
use maknae_io::MaknaeSecret;
use serde::Deserialize;
use vaultrs::api::auth::approle::requests::GenerateNewSecretIDRequestBuilder;
use vaultrs::api::identity::entity::responses::ReadEntityByNameResponse;
use vaultrs::client::{VaultClient, VaultClientSettingsBuilder};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityAlias {
    pub mount_path: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityFacts {
    pub id: String,
    pub disabled: bool,
    pub aliases: Vec<EntityAlias>,
}

fn entity_facts(resp: ReadEntityByNameResponse) -> EntityFacts {
    EntityFacts {
        id: resp.id,
        disabled: resp.disabled,
        aliases: resp
            .aliases
            .into_iter()
            .map(|a| EntityAlias {
                mount_path: a.mount_path,
                name: a.name,
            })
            .collect(),
    }
}

fn agent_entity_name(name: &str) -> Result<&str, VaultError> {
    let id = name.strip_prefix(AGENT_ENTITY_PREFIX).unwrap_or_default();
    if AgentId::parse(id).is_ok() {
        Ok(name)
    } else {
        Err(VaultError::Operator(format!(
            "{name:?} is not an agent entity name ({AGENT_ENTITY_PREFIX}<id>)"
        )))
    }
}

pub fn operator_token(secret: Zeroizing<String>) -> Result<MaknaeSecret, VaultError> {
    MaknaeSecret::new(secret).map_err(|e| secret_error("operator token", e))
}

/// A token-authenticated Vault client for the operator-driven `enroll` flow.
///
/// Deliberately does NOT `#[derive(Debug)]`: the wrapped `VaultClient` carries the
/// operator's live token in its settings/middleware, and an auto-derived `Debug`
/// impl would print it verbatim in any `{:?}` log line (`VaultClient` itself has no
/// `Debug` impl upstream either — this just keeps it that way rather than adding
/// one).
pub struct OperatorClient {
    inner: VaultClient,
}

impl OperatorClient {
    /// Build a token-authed client against `addr`, trusting `ca_path` as the Vault
    /// server's TLS CA. Mirrors `PlaneClient::from_document_with_secret`'s builder
    /// use (`client.rs`'s `VaultClientSettingsBuilder` block) minus the AppRole
    /// login step — the caller already holds a valid token (e.g. from their own
    /// `vault login`) and hands it straight in.
    pub fn new(
        addr: &str,
        ca_path: &std::path::Path,
        token: MaknaeSecret,
    ) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        // The same scheme guard as the two plane clients (self-review round 7
        // found this the one constructor without it): a plaintext address is
        // refused by NAME here, before the operator token and three SecretIDs
        // would ride it. vaultrs's `address()` setter unwraps a URL parse.
        crate::config::validate_vault_addr(addr)?;
        // A HARD per-request HTTP timeout on every Vault operation this client makes
        // during `maknae enroll` (role-id read, secret-id mint/destroy, CA-chain
        // fetch) — matches `client.rs`'s `from_document_with_secret` exactly (same
        // 30s value, same rationale): vaultrs defaults `timeout` to None (an
        // UNBOUNDED reqwest client), so a hung Vault (network drop with no RST, a
        // stalled LB) would otherwise wedge enroll indefinitely rather than
        // surfacing as an ordinary retryable/abortable error.
        let settings = VaultClientSettingsBuilder::default()
            .address(addr)
            .ca_certs(vec![ca_path.to_string_lossy().to_string()])
            .token(token.expose())
            // Stated, not defaulted (#240b self-review): vaultrs fills an unset
            // `verify` from VAULT_SKIP_VERIFY and turns verification OFF for
            // any value other than 0/f/false — the empty string included, and
            // `sudo -E maknae enroll` carries the operator's environment.
            .verify(true)
            // #318: stated so all three constructors make the SAME statements —
            // the asymmetry between them was the bug. `token` is already
            // supplied above (the operator's own, from `--token-file` or the
            // no-echo prompt), so only the identity is added here; see
            // `client.rs`'s `plane_settings` for why that one is a statement
            // against a feature change rather than a live control.
            .identity(None)
            .timeout(Some(std::time::Duration::from_secs(30)))
            .build()
            .map_err(|e| {
                VaultError::Operator(format!("vault client settings: {}", crate::error_chain(&e)))
            })?;
        let mut inner = VaultClient::new(settings).map_err(|e| {
            VaultError::Operator(format!("vault client: {}", crate::vault_error_text(&e)))
        })?;
        // #240b (codex review): same downgrade protection as the two planes'
        // clients — no redirects, HTTPS only, no proxy (`http.rs`).
        crate::http::harden(
            &mut inner,
            addr,
            ca_path,
            std::time::Duration::from_secs(30),
        )?;
        Ok(Self { inner })
    }

    /// Read an AppRole's RoleID — a non-secret identifier, safe to write into the
    /// new deployment's config.
    pub async fn read_role_id(&self, mount: &str, role: &str) -> Result<String, VaultError> {
        let resp = vaultrs::auth::approle::role::read_id(&self.inner, mount, role)
            .await
            .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))?;
        Ok(resp.role_id)
    }

    /// The RoleID of `role`; `None` when Vault has no such role.
    pub async fn find_role_id(
        &self,
        mount: &str,
        role: &str,
    ) -> Result<Option<String>, VaultError> {
        match vaultrs::auth::approle::role::read_id(&self.inner, mount, role).await {
            Ok(resp) => Ok(Some(resp.role_id)),
            Err(vaultrs::error::ClientError::APIError { code: 404, .. }) => Ok(None),
            Err(e) => Err(VaultError::Operator(crate::vault_error_text(&e))),
        }
    }

    /// Mint a new SecretID for `role`, returning `(secret, accessor)`. The secret is
    /// held in a `MaknaeSecret` and MUST NOT be cloned into a bare `String` or logged; the
    /// accessor is non-secret and is what `destroy_accessor` needs to roll the
    /// SecretID back if the rest of enrollment fails. A SecretID `MaknaeSecret` refuses
    /// is destroyed by its accessor before the error returns; a failed destroy is logged.
    pub async fn mint_secret_id(
        &self,
        mount: &str,
        role: &str,
    ) -> Result<(MaknaeSecret, String), VaultError> {
        let resp = vaultrs::auth::approle::role::secret::generate(&self.inner, mount, role, None)
            .await
            .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))?;
        hold_minted(
            resp.secret_id,
            resp.secret_id_accessor,
            |acc| async move { self.destroy_accessor(mount, role, &acc).await },
            to_stderr,
        )
        .await
    }

    /// Destroy a previously-minted SecretID by its accessor (rotate/failure
    /// rollback) — never needs the raw secret itself.
    pub async fn destroy_accessor(
        &self,
        mount: &str,
        role: &str,
        accessor: &str,
    ) -> Result<(), VaultError> {
        vaultrs::auth::approle::role::secret::delete_accessor(&self.inner, mount, role, accessor)
            .await
            .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))?;
        Ok(())
    }

    /// Mint a SecretID whose use and whose resulting tokens are both bound to
    /// `cidrs`; same return and error shape as `mint_secret_id`.
    pub async fn mint_bound_secret_id(
        &self,
        mount: &str,
        role: &str,
        cidrs: &BindCidrs,
    ) -> Result<(MaknaeSecret, String), VaultError> {
        let resp = vaultrs::auth::approle::role::secret::generate(
            &self.inner,
            mount,
            role,
            Some(&mut bound_secret_id_request(cidrs)),
        )
        .await
        .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))?;
        hold_minted(
            resp.secret_id,
            resp.secret_id_accessor,
            |acc| async move { self.destroy_accessor(mount, role, &acc).await },
            to_stderr,
        )
        .await
    }

    /// `destroy_accessor` that treats an already-absent accessor as success.
    pub async fn destroy_accessor_if_present(
        &self,
        mount: &str,
        role: &str,
        accessor: &str,
    ) -> Result<(), VaultError> {
        match vaultrs::auth::approle::role::secret::delete_accessor(
            &self.inner,
            mount,
            role,
            accessor,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(vaultrs::error::ClientError::APIError { code, errors })
                if crate::agent_enroll::accessor_already_gone(code, &errors) =>
            {
                Ok(())
            }
            Err(e) => Err(VaultError::Operator(crate::vault_error_text(&e))),
        }
    }

    /// The accessors of every SecretID on `role`; a role with none is an empty list.
    pub async fn list_secret_id_accessors(
        &self,
        mount: &str,
        role: &str,
    ) -> Result<Vec<String>, VaultError> {
        match vaultrs::auth::approle::role::secret::list(&self.inner, mount, role).await {
            Ok(resp) => Ok(resp.keys),
            Err(vaultrs::error::ClientError::APIError { code, errors })
                if crate::agent_enroll::list_is_empty(code, &errors) =>
            {
                Ok(Vec::new())
            }
            Err(e) => Err(VaultError::Operator(crate::vault_error_text(&e))),
        }
    }

    /// The identity entity named `name`; `None` when Vault has none.
    pub async fn entity(&self, name: &str) -> Result<Option<EntityFacts>, VaultError> {
        match vaultrs::identity::entity::read_by_name(&self.inner, name).await {
            Ok(resp) => Ok(Some(entity_facts(resp))),
            Err(vaultrs::error::ClientError::APIError { code: 404, .. }) => Ok(None),
            Err(e) => Err(VaultError::Operator(crate::vault_error_text(&e))),
        }
    }

    /// Set the `disabled` flag of an agent's entity, leaving its policies and metadata as they are.
    pub async fn set_entity_disabled(&self, name: &str, disabled: bool) -> Result<(), VaultError> {
        let name = agent_entity_name(name)?;
        vaultrs::identity::entity::create_or_update_by_name(
            &self.inner,
            name,
            Some(
                vaultrs::api::identity::entity::requests::CreateEntityByNameRequest::builder()
                    .disabled(disabled),
            ),
        )
        .await
        .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))
    }

    /// Fetch the maknae PKI intermediate's default issuer CA chain (PEM), for
    /// pinning on the newly enrolled deployment. `vaultrs` has no op for this
    /// endpoint, so it is executed via the hand-rolled `ReadDefaultIssuerJsonRequest`
    /// below, through the same `vaultrs::api::exec_with_result` driver every
    /// built-in vaultrs call uses.
    pub async fn fetch_ca_chain(&self, pki_int_mount: &str) -> Result<String, VaultError> {
        let endpoint = ReadDefaultIssuerJsonRequest {
            mount: pki_int_mount.to_string(),
        };
        let resp = vaultrs::api::exec_with_result(&self.inner, endpoint)
            .await
            .map_err(|e| VaultError::Operator(crate::vault_error_text(&e)))?;
        join_ca_chain(resp.ca_chain)
    }
}

pub fn bound_secret_id_request(cidrs: &BindCidrs) -> GenerateNewSecretIDRequestBuilder {
    let mut b = GenerateNewSecretIDRequestBuilder::default();
    b.cidr_list(cidrs.as_slice().to_vec())
        .token_bound_cidrs(cidrs.as_slice().to_vec());
    b
}

/// `GET {mount}/issuer/default/json` — absent from `vaultrs` 0.7.4 (verified against
/// the vendored source). Modeled on vaultrs' own PKI endpoints
/// (`src/api/pki/requests.rs`'s `ReadCertificateRequest`): a GET with the mount
/// templated into the path and no body (the only field is `#[endpoint(skip)]`).
#[derive(rustify_derive::Endpoint, Debug)]
#[endpoint(
    path = "{self.mount}/issuer/default/json",
    response = "IssuerJsonResponse"
)]
struct ReadDefaultIssuerJsonRequest {
    #[endpoint(skip)]
    mount: String,
}

/// The fields of Vault's `issuer/default/json` response this crate needs. Extra
/// upstream fields (`issuer_id`, `issuer_name`, `key_id`, `revocation_time`, ...) are
/// ignored by default (no `deny_unknown_fields`).
#[derive(Deserialize, Debug)]
struct IssuerJsonResponse {
    ca_chain: Vec<String>,
}

/// Join Vault's `ca_chain` (one PEM cert per array element) into a single PEM
/// document, newline-separated. Fails closed on an empty chain — Vault should
/// always return at least the issuer's own certificate, so an empty response means
/// something is wrong upstream (e.g. wrong mount) rather than a legitimately empty
/// chain.
fn join_ca_chain(chain: Vec<String>) -> Result<String, VaultError> {
    if chain.is_empty() {
        return Err(VaultError::Operator(
            "issuer/default/json returned an empty ca_chain".to_string(),
        ));
    }
    Ok(chain
        .iter()
        .map(|pem| pem.trim())
        .collect::<Vec<_>>()
        .join("\n"))
}

fn undestroyed_line(accessor: &str, e: &VaultError) -> String {
    format!(
        "maknae-vault: the minted SecretID (accessor {accessor}) could not be destroyed ({e}); \
         it stays valid until its Vault TTL expires, or until it is destroyed by that accessor"
    )
}

fn to_stderr(line: &str) {
    eprintln!("{line}");
}

async fn hold_minted<F, Fut>(
    secret_id: String,
    accessor: String,
    destroy: F,
    log: impl FnOnce(&str),
) -> Result<(MaknaeSecret, String), VaultError>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<(), VaultError>>,
{
    let refused = match MaknaeSecret::new(Zeroizing::new(secret_id)) {
        Ok(secret) => return Ok((secret, accessor)),
        Err(e) => secret_error("SecretID", e),
    };
    if let Err(e) = destroy(accessor.clone()).await {
        log(&undestroyed_line(&accessor, &e));
    }
    Err(refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bound_request_carries_both_cidr_fields() {
        let cidrs = crate::agent_enroll::BindCidrs::parse(&["10.0.0.5".into(), "fd00::/64".into()])
            .unwrap();
        let req = bound_secret_id_request(&cidrs)
            .mount("m")
            .role_name("r")
            .build()
            .unwrap();
        let want = Some(vec!["10.0.0.5/32".to_string(), "fd00::/64".to_string()]);
        assert_eq!(req.cidr_list, want);
        assert_eq!(req.token_bound_cidrs, want);
        assert_eq!(req.metadata, None);
    }

    fn entity_response(disabled: bool, aliases: &[(&str, &str)]) -> ReadEntityByNameResponse {
        let aliases: Vec<_> = aliases
            .iter()
            .map(|(path, name)| {
                serde_json::json!({
                    "id": "a", "canonical_id": "e", "mount_accessor": "auth_approle_1",
                    "name": name, "creation_time": "t", "last_update_time": "t",
                    "local": false, "mount_type": "approle", "mount_path": path,
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "id": "entity-1", "name": "maknae-agent-hobi", "disabled": disabled,
            "policies": [], "last_update_time": "t", "creation_time": "t",
            "aliases": aliases, "direct_group_ids": [], "group_ids": [],
            "inherited_group_ids": [], "namespace_id": "root",
        }))
        .unwrap()
    }

    #[test]
    fn entity_facts_carry_the_id_the_flag_and_every_alias_mount() {
        let facts = entity_facts(entity_response(
            true,
            &[
                ("auth/maknae-agent-approle/", "role-id-1"),
                ("auth/other/", "other-name"),
            ],
        ));
        assert_eq!(
            facts,
            EntityFacts {
                id: "entity-1".into(),
                disabled: true,
                aliases: vec![
                    EntityAlias {
                        mount_path: "auth/maknae-agent-approle/".into(),
                        name: "role-id-1".into()
                    },
                    EntityAlias {
                        mount_path: "auth/other/".into(),
                        name: "other-name".into()
                    },
                ],
            }
        );
        assert!(!entity_facts(entity_response(false, &[])).disabled);
    }

    #[test]
    fn only_agent_entities_can_be_switched() {
        assert_eq!(
            agent_entity_name("maknae-agent-hobi").unwrap(),
            "maknae-agent-hobi"
        );
        for bad in [
            "",
            "hobi",
            "maknae-user-hobi",
            "maknae-agent",
            "maknae-agent-",
            "maknae-agent-a/b",
            "maknae-agent-../x",
            "maknae-agent-HOBI",
            "maknae-agent-data",
        ] {
            assert!(
                matches!(agent_entity_name(bad), Err(VaultError::Operator(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn join_ca_chain_rejects_empty() {
        assert!(matches!(
            join_ca_chain(vec![]),
            Err(VaultError::Operator(_))
        ));
    }

    #[test]
    fn join_ca_chain_joins_and_trims() {
        let chain = vec![
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n".to_string(),
            "  -----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----  ".to_string(),
        ];
        let joined = join_ca_chain(chain).unwrap();
        assert_eq!(
            joined,
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----"
        );
    }

    #[test]
    fn join_ca_chain_single_cert() {
        let chain = vec!["-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----".to_string()];
        assert_eq!(
            join_ca_chain(chain).unwrap(),
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"
        );
    }

    #[tokio::test]
    async fn a_minted_secret_id_the_constructor_refuses_is_destroyed_by_its_accessor() {
        let destroyed = std::cell::RefCell::new(Vec::new());
        let destroy = |acc: String| {
            destroyed.borrow_mut().push(acc);
            async { Ok(()) }
        };
        let got = hold_minted(String::new(), "acc-1".into(), destroy, |_: &str| {}).await;
        assert!(
            matches!(
                got,
                Err(VaultError::InvalidSecret {
                    what: "SecretID",
                    why: "is empty"
                })
            ),
            "{:?}",
            got.err()
        );
        assert_eq!(*destroyed.borrow(), ["acc-1"]);
    }

    #[tokio::test]
    async fn a_held_secret_id_is_not_destroyed() {
        let destroyed = std::cell::RefCell::new(Vec::new());
        let destroy = |acc: String| {
            destroyed.borrow_mut().push(acc);
            async { Ok(()) }
        };
        let (secret, accessor) =
            hold_minted("sid-SENTINEL".into(), "acc-2".into(), destroy, |_: &str| {})
                .await
                .unwrap();
        assert_eq!(
            (secret.expose(), accessor.as_str()),
            ("sid-SENTINEL", "acc-2")
        );
        assert!(destroyed.borrow().is_empty());
    }

    #[tokio::test]
    async fn a_failed_destroy_keeps_the_constructor_error_and_logs_the_accessor() {
        let destroyed = std::cell::RefCell::new(Vec::new());
        let destroy = |acc: String| {
            destroyed.borrow_mut().push(acc);
            async { Err(VaultError::Operator("vault down".into())) }
        };
        let mut logged = Vec::new();
        let got = hold_minted(String::new(), "acc-3".into(), destroy, |l: &str| {
            logged.push(l.to_owned())
        })
        .await;
        assert!(
            matches!(
                got,
                Err(VaultError::InvalidSecret {
                    what: "SecretID",
                    why: "is empty"
                })
            ),
            "{:?}",
            got.err()
        );
        assert_eq!(*destroyed.borrow(), ["acc-3"]);
        assert_eq!(
            logged,
            [
                "maknae-vault: the minted SecretID (accessor acc-3) could not be destroyed \
              (operator Vault operation failed: vault down); it stays valid until its Vault \
              TTL expires, or until it is destroyed by that accessor"
            ]
        );
    }

    #[test]
    fn an_operator_token_is_refused_when_empty_and_redacted_when_held() {
        assert!(matches!(
            operator_token(Zeroizing::new(String::new())),
            Err(VaultError::InvalidSecret {
                what: "operator token",
                why: "is empty"
            })
        ));
        let t = operator_token(Zeroizing::new("hvs.OP-SENTINEL".into())).unwrap();
        assert_eq!(t.expose(), "hvs.OP-SENTINEL");
        assert!(!format!("{t:?}").contains("SENTINEL"));
    }
}
