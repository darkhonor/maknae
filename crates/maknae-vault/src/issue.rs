//! A component's side of the kernel's issue socket: its identity key, the proof that binds a
//! certificate request to one connection, and the source that asks the kernel for a leaf.
use crate::framed::{read_framed, write_framed};
use crate::secret_source::{decode_hex, encode_hex};
use crate::standing::BoxFuture;
use crate::VaultError;
use crate::{Audience, ControlTrust, Plane, PlaneClient, PlaneConnector, PlaneSubject, SanRule};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::signature::KeyPair;
use maknae_proto::issue::{IssueReply, IssueUp};
use maknae_proto::launch_wire::Framed;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const BINDING_LEN: usize = 32;
/// The RFC 8446 exporter label of the channel binding; it takes no context.
pub(crate) const BINDING_LABEL: &[u8] = b"EXPORTER-maknae-issue";
const PROOF_DOMAIN: &[u8] = b"maknae-issue-v1";
const KEY: PlaneKey = PlaneKey::MlDsa87;
const PUBLIC_KEY_BYTES: usize = 2_592;
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const MAX_IDENTITY_KEY_BYTES: usize = 512;
pub const ISSUE_WITHIN: Duration = Duration::from_secs(30);

pub const LEAF_WAIT_FIRST: Duration = Duration::from_secs(1);
pub const LEAF_WAIT_MAX: Duration = Duration::from_secs(60);

pub fn next_leaf_wait(d: Duration) -> Duration {
    d.saturating_mul(2).min(LEAF_WAIT_MAX)
}

/// The ML-DSA-87 key a component proves itself with when it asks for a leaf.
pub struct IdentityKey(KeyPair);

impl IdentityKey {
    pub fn generate() -> Result<Self, VaultError> {
        Ok(Self(KeyPair::generate(
            maknae_crypto::admitted(),
            KEY.into(),
        )?))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, VaultError> {
        Ok(Self(KeyPair::from_pkcs8_der(
            maknae_crypto::admitted(),
            KEY.into(),
            der,
        )?))
    }

    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        Ok(self.0.to_pkcs8_der()?)
    }

    /// The public key in lowercase hex, as the registry holds it.
    pub fn public_hex(&self) -> String {
        encode_hex(self.0.public_key()).as_str().to_owned()
    }

    /// The proof for `name`'s request `csr_der` on the connection whose binding is `binding`.
    pub fn prove(
        &self,
        binding: &[u8; BINDING_LEN],
        name: &str,
        csr_der: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let msg = proof_bytes(binding, name, csr_der).ok_or_else(|| {
            VaultError::Issue("the name is too long for its length prefix".into())
        })?;
        Ok(self.0.sign(&msg)?)
    }
}

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityKey(..)")
    }
}

/// The ML-DSA-87 public key a registry file holds: exactly its lowercase hex.
pub fn identity_public_from_hex(text: &str) -> Result<Vec<u8>, VaultError> {
    const NOT_HEX: &str = "not 5184 lower-case hexadecimal characters";
    if text.len() != 2 * PUBLIC_KEY_BYTES {
        return Err(VaultError::IdentityKey(NOT_HEX));
    }
    let key = decode_hex(text.as_bytes()).map_err(|_| VaultError::IdentityKey(NOT_HEX))?;
    Ok(key.to_vec())
}

/// An identity key's PKCS#8 as a keychain item holds it, in lowercase hex.
pub fn identity_key_from_hex(text: &str) -> Result<IdentityKey, VaultError> {
    const NOT_HEX: &str = "not lower-case hexadecimal";
    if !text.len().is_multiple_of(2) {
        return Err(VaultError::IdentityKey(NOT_HEX));
    }
    let der = decode_hex(text.as_bytes()).map_err(|_| VaultError::IdentityKey(NOT_HEX))?;
    IdentityKey::from_pkcs8(&der)
}

/// `"maknae-issue-v1" ‖ 0x00 ‖ binding ‖ len(name) as u16 BE ‖ name ‖ csr`; `None` for a name
/// too long for its length prefix.
pub fn proof_bytes(binding: &[u8; BINDING_LEN], name: &str, csr_der: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(name.len()).ok()?;
    let mut out =
        Vec::with_capacity(PROOF_DOMAIN.len() + 3 + BINDING_LEN + name.len() + csr_der.len());
    out.extend_from_slice(PROOF_DOMAIN);
    out.push(0);
    out.extend_from_slice(binding);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(csr_der);
    Some(out)
}

/// True when `proof` is `public_key`'s signature over [`proof_bytes`]; a name too long for its
/// length prefix never verifies.
pub fn verify_proof(
    public_key: &[u8],
    binding: &[u8; BINDING_LEN],
    name: &str,
    csr_der: &[u8],
    proof: &[u8],
) -> bool {
    proof_bytes(binding, name, csr_der).is_some_and(|msg| {
        maknae_crypto::signature::verify(
            maknae_crypto::admitted(),
            KEY.into(),
            public_key,
            &msg,
            proof,
        )
        .is_ok()
    })
}

/// Where a `PlaneClient` built by [`PlaneClient::with_source`] gets a leaf for its request.
pub trait LeafSource: Send + Sync {
    fn issue<'a>(&'a self, csr_der: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, VaultError>>;
}

/// Asks the kernel on its issue socket, presenting no certificate and proving the request with
/// the component's identity key.
pub struct SocketIssuer {
    socket: PathBuf,
    subject: PlaneSubject,
    key: IdentityKey,
    trust: Arc<ControlTrust>,
    kernel: SanRule,
}

impl SocketIssuer {
    pub fn new(
        socket: PathBuf,
        subject: PlaneSubject,
        key: IdentityKey,
        trust: Arc<ControlTrust>,
        deployment_id: &str,
    ) -> Self {
        SocketIssuer {
            socket,
            subject,
            key,
            trust,
            kernel: SanRule::for_plane(Plane::Kernel, deployment_id),
        }
    }

    async fn exchange(&self, csr_der: &[u8]) -> Result<Vec<u8>, VaultError> {
        let mut stream =
            PlaneConnector::connect_certless(&self.socket, &self.trust, self.kernel.clone())
                .await?;
        let binding = stream.channel_binding()?;
        let name = self.subject.identity_name();
        let proof = self.key.prove(&binding, &name, csr_der)?;
        let up = IssueUp::Request {
            name: name.into_owned(),
            csr: maknae_proto::Bytes::new(Zeroizing::new(csr_der.to_vec())),
            proof: maknae_proto::Bytes::new(Zeroizing::new(proof)),
        };
        let failed = |what: &str, e: std::io::Error| VaultError::Issue(format!("{what}: {e}"));
        write_framed(&mut stream, &up)
            .await
            .map_err(|e| failed("sending the request", e))?;
        let reply = read_framed::<IssueReply, _>(&mut stream)
            .await
            .map_err(|e| failed("reading the answer", e))?;
        issued_leaf(reply)
    }
}

fn issued_leaf(reply: IssueReply) -> Result<Vec<u8>, VaultError> {
    if let Some(why) = reply.over_bound() {
        return Err(VaultError::Issue(why.into()));
    }
    match reply {
        IssueReply::Issued { mut leaf } => Ok(std::mem::take(&mut *leaf.0)),
        IssueReply::Refused => Err(VaultError::Issue("the kernel refused the request".into())),
    }
}

impl LeafSource for SocketIssuer {
    fn issue<'a>(&'a self, csr_der: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, VaultError>> {
        Box::pin(async move {
            tokio::time::timeout(ISSUE_WITHIN, self.exchange(csr_der))
                .await
                .map_err(|_| {
                    VaultError::Issue(format!(
                        "the kernel did not answer within {}s",
                        ISSUE_WITHIN.as_secs()
                    ))
                })?
        })
    }
}

impl PlaneClient {
    /// Mints until a leaf is held, saying each failure and waiting [`LEAF_WAIT_FIRST`],
    /// doubling to [`LEAF_WAIT_MAX`]. It has no stop of its own: the caller races it.
    pub async fn mint_until_held(&self, say: &(dyn Fn(&str) + Sync)) {
        let mut wait = LEAF_WAIT_FIRST;
        loop {
            match self.mint().await {
                Ok(_) => return,
                Err(e) => say(&format!(
                    "asking for the plane leaf failed ({e}); asking again in {}s",
                    wait.as_secs()
                )),
            }
            tokio::time::sleep(wait).await;
            wait = next_leaf_wait(wait);
        }
    }
}

/// The directory under the configuration directory that holds the identity registry.
pub const IDENTITY_REGISTRY_DIR: &str = "identity";

/// `<config_dir>/identity/<identity name>.pub`: the component's identity public key in lowercase
/// hex, as [`identity_public_from_hex`] reads it.
pub fn identity_registry_file(config_dir: &Path, subject: &PlaneSubject) -> PathBuf {
    config_dir
        .join(IDENTITY_REGISTRY_DIR)
        .join(format!("{}.pub", subject.identity_name()))
}

/// The credential a component's unit loads its identity key under; the kernel has none.
pub fn identity_key_credential(subject: &PlaneSubject) -> Option<Cow<'static, str>> {
    use crate::secret_source::{
        AGENT_IDENTITY_KEY_CRED_NAME, EGRESS_IDENTITY_KEY_CRED_NAME, HELPER_IDENTITY_KEY_CRED_NAME,
        PROXY_IDENTITY_KEY_CRED_NAME,
    };
    match subject {
        PlaneSubject::Fixed(Plane::Kernel) => None,
        PlaneSubject::Fixed(Plane::Runner(audience)) => {
            Some(Cow::Owned(runner_identity_key_credential(*audience)))
        }
        PlaneSubject::Fixed(Plane::Egress) => Some(Cow::Borrowed(EGRESS_IDENTITY_KEY_CRED_NAME)),
        PlaneSubject::Fixed(Plane::Proxy) => Some(Cow::Borrowed(PROXY_IDENTITY_KEY_CRED_NAME)),
        PlaneSubject::Agent(_) => Some(Cow::Borrowed(AGENT_IDENTITY_KEY_CRED_NAME)),
        PlaneSubject::Helper(_) => Some(Cow::Borrowed(HELPER_IDENTITY_KEY_CRED_NAME)),
    }
}

pub fn runner_identity_key_credential(audience: Audience) -> String {
    format!("maknae-tool-run-{}-identity-key", audience.as_str())
}

fn no_identity_key(subject: &PlaneSubject) -> VaultError {
    VaultError::CredentialSource(format!("{} has no identity key", subject.identity_name()))
}

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn identity_key_from_credentials(
    subject: &PlaneSubject,
    credentials_dir: Option<&Path>,
) -> Result<IdentityKey, VaultError> {
    let name = identity_key_credential(subject).ok_or_else(|| no_identity_key(subject))?;
    let dir = match credentials_dir {
        None => {
            return Err(VaultError::CredentialSource(
                "$CREDENTIALS_DIRECTORY is unset; an identity key comes only from its unit's credentials"
                    .to_string(),
            ))
        }
        Some(dir) if dir.as_os_str().is_empty() => {
            return Err(VaultError::CredentialSource(
                "$CREDENTIALS_DIRECTORY is exported but empty — refusing".to_string(),
            ))
        }
        Some(dir) => dir,
    };
    let der = crate::read_storage_within(
        &dir.join(name.as_ref()),
        Some(MAX_IDENTITY_KEY_BYTES as u64),
    )?;
    IdentityKey::from_pkcs8(&der)
}

/// The component's identity key: `$CREDENTIALS_DIRECTORY/<credential>` on Linux; on macOS the
/// Egress Daemon's and the proxy's keychain items (an agent's is [`read_agent_identity_key`]).
pub fn read_identity_key(
    subject: &PlaneSubject,
    credentials_dir: Option<&Path>,
) -> Result<IdentityKey, VaultError> {
    #[cfg(not(target_os = "macos"))]
    {
        identity_key_from_credentials(subject, credentials_dir)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = credentials_dir;
        identity_key_from_hex(&crate::keychain::read_plane_item(identity_keychain_item(
            subject,
        )?)?)
    }
}

/// The keychain item holding `subject`'s identity key on macOS.
#[cfg(any(test, target_os = "macos"))]
fn identity_keychain_item(subject: &PlaneSubject) -> Result<crate::KeychainPlane, VaultError> {
    match subject {
        PlaneSubject::Fixed(Plane::Egress) => Ok(crate::KeychainPlane::EgressIdentity),
        PlaneSubject::Fixed(Plane::Proxy) => Ok(crate::KeychainPlane::ProxyIdentity),
        PlaneSubject::Agent(_) => Err(VaultError::CredentialSource(
            "an agent's identity key is read with its enrolled uid".to_string(),
        )),
        PlaneSubject::Fixed(Plane::Kernel | Plane::Runner(_)) | PlaneSubject::Helper(_) => {
            Err(no_identity_key(subject))
        }
    }
}

/// An agent's identity key on macOS: the keychain item enroll wrote, read only when this
/// process runs as `enrolled_uid`. On Linux it is [`read_identity_key`]'s credential.
pub fn read_agent_identity_key(
    id: &crate::agent_enroll::AgentId,
    enrolled_uid: u32,
) -> Result<IdentityKey, VaultError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = enrolled_uid;
        let dir = crate::secret_source::credentials_directory_env()?;
        identity_key_from_credentials(
            &PlaneSubject::Agent(id.clone()),
            dir.as_deref().map(Path::new),
        )
    }
    #[cfg(target_os = "macos")]
    {
        identity_key_from_hex(&crate::keychain::read_agent_identity(id, enrolled_uid)?)
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_pki::{IssueAnswer, TestCa, TRUST_DOMAIN};
    use crate::{verify_uri_san, Plane, SanRule};
    use maknae_crypto::rustls::pki_types::pem::PemObject;
    use maknae_crypto::rustls::pki_types::CertificateDer;
    use maknae_proto::issue::{IssueReply, IssueUp};
    use std::sync::Mutex;

    fn subject() -> PlaneSubject {
        PlaneSubject::Fixed(Plane::Egress)
    }

    fn ca() -> TestCa {
        TestCa::new(PlaneKey::MlDsa87)
    }

    fn kernel(ca: &TestCa) -> crate::PlaneIdentity {
        ca.kernel(PlaneKey::MlDsa87, None)
    }

    fn socket_dir() -> tempfile::TempDir {
        tempfile::tempdir_in("/tmp").unwrap()
    }

    fn issuer(ca: &TestCa, path: &Path, key: IdentityKey) -> SocketIssuer {
        SocketIssuer::new(path.to_path_buf(), subject(), key, ca.trust(), TRUST_DOMAIN)
    }

    fn client(ca: &TestCa, path: &Path) -> PlaneClient {
        maknae_crypto::init().unwrap();
        let source = issuer(ca, path, IdentityKey::generate().unwrap());
        PlaneClient::with_source(subject(), TRUST_DOMAIN, Arc::new(source)).unwrap()
    }

    fn der(pem: &str) -> Vec<u8> {
        CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .to_vec()
    }

    fn public_key_of(leaf: &[u8]) -> Vec<u8> {
        use x509_parser::prelude::FromDer;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(leaf).unwrap();
        cert.tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .to_vec()
    }

    type Seen = Arc<Mutex<Vec<([u8; BINDING_LEN], String, Vec<u8>, Vec<u8>)>>>;

    fn recording(ca: &TestCa, path: &Path) -> (Seen, tokio::task::JoinHandle<()>) {
        let seen: Seen = Arc::default();
        let into = Arc::clone(&seen);
        let server = ca.serve_issue_with(path, kernel(ca), move |up, binding| {
            let IssueUp::Request { name, csr, proof } = up;
            into.lock()
                .unwrap()
                .push((*binding, name.clone(), csr.0.to_vec(), proof.0.to_vec()));
            IssueReply::Refused
        });
        (seen, server)
    }

    #[tokio::test]
    async fn a_component_is_issued_a_leaf_for_the_key_it_made() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(&path, kernel(&ca), vec![IssueAnswer::Issue]);
        let client = client(&ca, &path);
        let held = client.mint().await.unwrap();
        let leaf = der(held.leaf_pem());
        assert_eq!(
            verify_uri_san(&leaf, &SanRule::for_subject(&subject(), TRUST_DOMAIN)).unwrap(),
            subject().san(TRUST_DOMAIN)
        );
        let key = maknae_crypto::signature::KeyPair::from_pkcs8_der(
            maknae_crypto::admitted(),
            PlaneKey::MlDsa87.into(),
            held.key_der(),
        )
        .unwrap();
        assert_eq!(public_key_of(&leaf), key.public_key());
        assert!(held.chain_pem().is_empty());
        assert_eq!(
            der(client.current_identity().unwrap().leaf_pem()),
            leaf,
            "the client holds the leaf it was issued"
        );
        let not_after = crate::leaf_not_after(&leaf)
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(client.leaf_not_after_secs(), Some(not_after));
    }

    #[tokio::test]
    async fn the_serial_a_client_presents_is_its_leafs_and_none_before_it_holds_one() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(&path, kernel(&ca), vec![IssueAnswer::Issue]);
        let client = client(&ca, &path);
        assert_eq!(client.leaf_serial(), None);
        let held = client.mint().await.unwrap();
        assert_eq!(
            client.leaf_serial(),
            Some(crate::test_pki::serial(&der(held.leaf_pem())))
        );
    }

    #[tokio::test]
    async fn a_proof_made_on_one_connection_does_not_verify_on_another() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let (seen, _kernel) = recording(&ca, &path);
        let key = IdentityKey::generate().unwrap();
        let public = identity_public_from_hex(&key.public_hex()).unwrap();
        let issuer = issuer(&ca, &path, key);
        let csr = b"the same request".to_vec();
        for _ in 0..2 {
            assert!(matches!(
                issuer.issue(&csr).await,
                Err(VaultError::Issue(_))
            ));
        }
        let seen = seen.lock().unwrap();
        let [(first, name, sent, proof), (second, _, _, second_proof)] = &seen[..] else {
            panic!("two requests, one per connection: {}", seen.len());
        };
        assert_eq!(name, "maknae-egress");
        assert_eq!(sent, &csr);
        assert_ne!(first, second, "each connection has its own binding");
        assert!(verify_proof(&public, first, name, &csr, proof));
        assert!(verify_proof(&public, second, name, &csr, second_proof));
        assert!(!verify_proof(&public, second, name, &csr, proof));
        assert!(!verify_proof(&public, first, name, &csr, second_proof));
    }

    #[tokio::test]
    async fn a_proof_for_one_name_does_not_verify_for_another() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let (seen, _kernel) = recording(&ca, &path);
        let key = IdentityKey::generate().unwrap();
        let public = identity_public_from_hex(&key.public_hex()).unwrap();
        let csr = b"a request".to_vec();
        let _ = issuer(&ca, &path, key).issue(&csr).await;
        let seen = seen.lock().unwrap();
        let (binding, name, _, proof) = &seen[0];
        assert!(verify_proof(&public, binding, name, &csr, proof));
        for other in ["maknae-proxy", "maknae-egres", "maknae-egress-", ""] {
            assert!(
                !verify_proof(&public, binding, other, &csr, proof),
                "{other}"
            );
        }
        assert!(!verify_proof(
            &public,
            binding,
            name,
            b"another request",
            proof
        ));
        let stranger = identity_public_from_hex(&IdentityKey::generate().unwrap().public_hex());
        assert!(!verify_proof(
            &stranger.unwrap(),
            binding,
            name,
            &csr,
            proof
        ));
    }

    #[tokio::test]
    async fn a_refused_request_leaves_the_client_without_a_leaf() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(&path, kernel(&ca), vec![IssueAnswer::Refuse]);
        let client = client(&ca, &path);
        assert!(matches!(client.mint().await, Err(VaultError::Issue(_))));
        assert!(client.current_identity().is_none());
        assert_eq!(client.leaf_not_after_secs(), None);
    }

    #[tokio::test]
    async fn a_leaf_for_another_name_or_another_key_is_not_installed() {
        let ca = ca();
        let signer = ca.clone();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let answered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&answered);
        let _kernel = ca.serve_issue_with(&path, kernel(&ca), move |up, _| {
            let IssueUp::Request { csr, .. } = up;
            let asked = maknae_crypto::ca::csr_public_key(&csr.0).unwrap();
            let other = IdentityKey::generate().unwrap();
            let other = identity_public_from_hex(&other.public_hex()).unwrap();
            let ours = subject().san(TRUST_DOMAIN);
            let proxy = PlaneSubject::Fixed(Plane::Proxy).san(TRUST_DOMAIN);
            let leaf = match count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
                0 => signer.leaf_for_key(&asked, &proxy, None),
                1 => signer.leaf_for_key(&other, &ours, None),
                _ => b"not a certificate".to_vec(),
            };
            IssueReply::Issued {
                leaf: maknae_proto::Bytes::new(leaf.into()),
            }
        });
        let client = client(&ca, &path);
        for _ in 0..3 {
            assert!(matches!(client.mint().await, Err(VaultError::Issue(_))));
            assert!(client.current_identity().is_none());
        }
        assert_eq!(answered.load(std::sync::atomic::Ordering::Relaxed), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_component_refused_its_leaf_asks_again_and_holds_the_one_it_is_then_issued() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(
            &path,
            kernel(&ca),
            vec![IssueAnswer::Refuse, IssueAnswer::Issue],
        );
        let client = client(&ca, &path);
        let said = Mutex::new(Vec::<String>::new());
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(3600),
            client.mint_until_held(&|line| said.lock().unwrap().push(line.to_string())),
        )
        .await
        .expect("the second answer issues a leaf");
        assert!(client.current_identity().is_some());
        let said = said.into_inner().unwrap();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("1s"), "{said:?}");
        let waited = started.elapsed();
        assert!(
            (LEAF_WAIT_FIRST..LEAF_WAIT_FIRST * 2).contains(&waited),
            "{waited:?}"
        );
    }

    #[test]
    fn a_components_registry_file_is_its_identity_name_under_the_identity_directory() {
        assert_eq!(
            identity_registry_file(Path::new("/etc/maknae"), &subject()),
            PathBuf::from("/etc/maknae/identity/maknae-egress.pub")
        );
        assert_eq!(
            identity_registry_file(
                Path::new("/x"),
                &PlaneSubject::Fixed(Plane::Runner(Audience::People))
            ),
            PathBuf::from("/x/identity/maknae-tool-run-people.pub")
        );
    }

    #[test]
    fn the_wait_doubles_from_one_second_and_stops_at_sixty() {
        assert_eq!(LEAF_WAIT_FIRST, Duration::from_secs(1));
        assert_eq!(LEAF_WAIT_MAX, Duration::from_secs(60));
        let mut d = LEAF_WAIT_FIRST;
        let mut seen = vec![d.as_secs()];
        for _ in 0..8 {
            d = next_leaf_wait(d);
            seen.push(d.as_secs());
        }
        assert_eq!(seen, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[test]
    fn an_identity_key_round_trips_through_pkcs8_and_its_public_half_through_hex() {
        let key = IdentityKey::generate().unwrap();
        let pkcs8 = key.to_pkcs8().unwrap();
        assert_eq!(pkcs8.len(), 54);
        let again = IdentityKey::from_pkcs8(&pkcs8).unwrap();
        let hex = key.public_hex();
        assert_eq!(again.public_hex(), hex);
        assert_eq!(hex.len(), 2 * 2_592);
        assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let public = identity_public_from_hex(&hex).unwrap();
        let proof = again.prove(&[7; BINDING_LEN], "n", b"c").unwrap();
        assert!(verify_proof(&public, &[7; BINDING_LEN], "n", b"c", &proof));
        assert_ne!(IdentityKey::generate().unwrap().public_hex(), hex);
        assert!(format!("{key:?}").len() < 64, "{key:?}");

        for bad in [
            String::new(),
            hex.to_uppercase(),
            hex[1..].to_string(),
            hex[2..].to_string(),
            format!("{hex}00"),
            format!("{}g", &hex[1..]),
            format!(" {}", &hex[1..]),
        ] {
            assert!(
                matches!(
                    identity_public_from_hex(&bad),
                    Err(VaultError::IdentityKey(_))
                ),
                "{} chars",
                bad.len()
            );
        }
        assert!(IdentityKey::from_pkcs8(&pkcs8[1..]).is_err());
        assert!(IdentityKey::from_pkcs8(b"").is_err());
    }

    #[test]
    fn an_answer_over_its_bound_or_a_refusal_gives_no_leaf() {
        let issued = |n: usize| IssueReply::Issued {
            leaf: maknae_proto::Bytes::new(zeroize::Zeroizing::new(vec![7; n])),
        };
        let max = maknae_proto::issue::ISSUE_LEAF_MAX;
        assert_eq!(issued_leaf(issued(max)).unwrap(), vec![7; max]);
        assert!(matches!(
            issued_leaf(issued(max + 1)),
            Err(VaultError::Issue(_))
        ));
        assert!(matches!(
            issued_leaf(IssueReply::Refused),
            Err(VaultError::Issue(_))
        ));
    }

    #[test]
    fn a_keychain_items_hex_is_the_identity_keys_pkcs8() {
        let key = IdentityKey::generate().unwrap();
        let text = encode_hex(&key.to_pkcs8().unwrap());
        assert_eq!(
            identity_key_from_hex(&text).unwrap().public_hex(),
            key.public_hex()
        );
        for bad in [&text[1..], &text.to_uppercase(), ""] {
            assert!(identity_key_from_hex(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_proof_covers_the_domain_the_binding_and_the_length_prefixed_name_and_request() {
        let binding = [0xb1; BINDING_LEN];
        let mut want = b"maknae-issue-v1\0".to_vec();
        want.extend_from_slice(&binding);
        want.extend_from_slice(&[0x00, 0x03]);
        want.extend_from_slice(b"abc");
        want.extend_from_slice(b"csr");
        assert_eq!(proof_bytes(&binding, "abc", b"csr"), Some(want));
        assert_ne!(
            proof_bytes(&binding, "ab", b"ccsr"),
            proof_bytes(&binding, "abc", b"csr")
        );
        let long = "n".repeat(300);
        assert_eq!(
            &proof_bytes(&binding, &long, b"").unwrap()[48..50],
            &[0x01, 0x2c]
        );
        let widest = "n".repeat(usize::from(u16::MAX));
        assert_eq!(
            &proof_bytes(&binding, &widest, b"").unwrap()[48..50],
            &[0xff, 0xff]
        );
        let over = "n".repeat(usize::from(u16::MAX) + 1);
        assert_eq!(proof_bytes(&binding, &over, b""), None);

        let key = IdentityKey::generate().unwrap();
        let public = identity_public_from_hex(&key.public_hex()).unwrap();
        let proof = key.prove(&binding, "abc", b"csr").unwrap();
        assert!(verify_proof(&public, &binding, "abc", b"csr", &proof));
        assert!(matches!(
            key.prove(&binding, &over, b""),
            Err(VaultError::Issue(_))
        ));
        let mut clamped = b"maknae-issue-v1\0".to_vec();
        clamped.extend_from_slice(&binding);
        clamped.extend_from_slice(&[0xff, 0xff]);
        clamped.extend_from_slice(over.as_bytes());
        let forged = key.0.sign(&clamped).unwrap();
        assert!(!verify_proof(&public, &binding, &over, b"", &forged));
    }

    #[test]
    fn each_components_identity_key_is_its_own_keychain_item() {
        let hobi = crate::agent_enroll::AgentId::parse("hobi").unwrap();
        assert_eq!(
            identity_keychain_item(&PlaneSubject::Fixed(Plane::Egress)).unwrap(),
            crate::KeychainPlane::EgressIdentity
        );
        assert_eq!(
            identity_keychain_item(&PlaneSubject::Fixed(Plane::Proxy)).unwrap(),
            crate::KeychainPlane::ProxyIdentity
        );
        assert!(matches!(
            identity_keychain_item(&PlaneSubject::Agent(hobi.clone())),
            Err(VaultError::CredentialSource(m)) if m.contains("enrolled uid")
        ));
        for subject in [
            PlaneSubject::Fixed(Plane::Kernel),
            PlaneSubject::Fixed(Plane::Runner(crate::Audience::People)),
            PlaneSubject::Fixed(Plane::Runner(crate::Audience::Agents)),
            PlaneSubject::Helper(hobi),
        ] {
            assert!(
                matches!(
                    identity_keychain_item(&subject),
                    Err(VaultError::CredentialSource(ref m)) if m.contains("has no identity key")
                ),
                "{subject:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_kernel_that_never_answers_is_given_up_on_and_asked_again() {
        let ca = ca();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let _silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let client = client(&ca, &path);
        let started = tokio::time::Instant::now();
        let minted = tokio::time::timeout(ISSUE_WITHIN * 2, client.mint())
            .await
            .expect("the request is given up on within its bound");
        assert!(matches!(minted, Err(VaultError::Issue(_))));
        assert_eq!(started.elapsed(), ISSUE_WITHIN);
        assert!(client.current_identity().is_none());

        let said = Mutex::new(Vec::<String>::new());
        let asked = tokio::time::timeout(
            ISSUE_WITHIN * 2 + LEAF_WAIT_FIRST * 2,
            client.mint_until_held(&|line| said.lock().unwrap().push(line.to_string())),
        )
        .await;
        assert!(asked.is_err(), "no leaf is ever issued");
        let said = said.into_inner().unwrap();
        assert_eq!(said.len(), 2, "{said:?}");
        for line in &said {
            assert!(line.contains("did not answer within 30s"), "{line}");
        }
    }

    #[tokio::test]
    async fn a_leaf_with_bytes_after_it_is_not_installed() {
        let ca = ca();
        let signer = ca.clone();
        let dir = socket_dir();
        let path = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue_with(&path, kernel(&ca), move |up, _| {
            let IssueUp::Request { csr, .. } = up;
            let asked = maknae_crypto::ca::csr_public_key(&csr.0).unwrap();
            let mut leaf = signer.leaf_for_key(&asked, &subject().san(TRUST_DOMAIN), None);
            leaf.push(0);
            IssueReply::Issued {
                leaf: maknae_proto::Bytes::new(leaf.into()),
            }
        });
        let client = client(&ca, &path);
        assert!(matches!(client.mint().await, Err(VaultError::Issue(_))));
        assert!(client.current_identity().is_none());
    }

    fn credentials(name: &str, bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), bytes).unwrap();
        dir
    }

    #[test]
    fn each_components_identity_key_is_read_from_its_own_credential() {
        let hobi = crate::agent_enroll::AgentId::parse("hobi").unwrap();
        for (subject, name) in [
            (
                PlaneSubject::Fixed(Plane::Runner(crate::Audience::People)),
                "maknae-tool-run-people-identity-key",
            ),
            (
                PlaneSubject::Fixed(Plane::Runner(crate::Audience::Agents)),
                "maknae-tool-run-agents-identity-key",
            ),
            (
                PlaneSubject::Fixed(Plane::Egress),
                "maknae-egress-identity-key",
            ),
            (
                PlaneSubject::Fixed(Plane::Proxy),
                "maknae-proxy-identity-key",
            ),
            (
                PlaneSubject::Agent(hobi.clone()),
                "maknae-agent-identity-key",
            ),
            (PlaneSubject::Helper(hobi), "maknae-helper-identity-key"),
        ] {
            let key = IdentityKey::generate().unwrap();
            let dir = credentials(name, &key.to_pkcs8().unwrap());
            let read = identity_key_from_credentials(&subject, Some(dir.path())).unwrap();
            assert_eq!(read.public_hex(), key.public_hex(), "{name}");
            let elsewhere = credentials("maknae-identity-key", &key.to_pkcs8().unwrap());
            assert!(
                identity_key_from_credentials(&subject, Some(elsewhere.path())).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn an_identity_key_is_refused_without_its_credential_or_for_a_component_that_has_none() {
        let key = IdentityKey::generate().unwrap();
        let egress = PlaneSubject::Fixed(Plane::Egress);
        assert!(matches!(
            identity_key_from_credentials(&egress, None),
            Err(VaultError::CredentialSource(_))
        ));
        assert!(matches!(
            identity_key_from_credentials(&egress, Some(Path::new(""))),
            Err(VaultError::CredentialSource(_))
        ));
        let malformed = credentials("maknae-egress-identity-key", b"not a key");
        assert!(identity_key_from_credentials(&egress, Some(malformed.path())).is_err());
        let large = credentials(
            "maknae-egress-identity-key",
            &[0; MAX_IDENTITY_KEY_BYTES + 1],
        );
        assert!(matches!(
            identity_key_from_credentials(&egress, Some(large.path())),
            Err(VaultError::Io { .. })
        ));
        let dir = credentials("maknae-kernel-identity-key", &key.to_pkcs8().unwrap());
        let kernel = PlaneSubject::Fixed(Plane::Kernel);
        assert!(matches!(
            identity_key_from_credentials(&kernel, Some(dir.path())),
            Err(VaultError::CredentialSource(_))
        ));
    }
}
