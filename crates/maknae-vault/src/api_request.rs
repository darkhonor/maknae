use crate::api_shape::{url_refusal, VaultOp};
use crate::pki_sign::pki_sign_path;
use crate::transit::{
    approle_credential, approle_login_path, transit_sign_path, TRANSIT_SIGN_INPUT_MAX_BYTES,
};
use crate::user_login::login_path;
use crate::wrap::{
    client_token, field_echo, kv_field_is_acceptable, wrap_ttl_value, KvDataPath, KvMetadataPath,
};
use crate::{UserAuth, VaultError};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use maknae_io::MaknaeSecret;
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use reqwest::{Body, Client, Method, Request, RequestBuilder};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use std::net::IpAddr;
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) const X_VAULT_TOKEN: &str = "X-Vault-Token";
pub(crate) const X_VAULT_WRAP_TTL: &str = "X-Vault-Wrap-TTL";
pub(crate) const X_VAULT_NAMESPACE: &str = "X-Vault-Namespace";
const X_VAULT_REQUEST: &str = "X-Vault-Request";
const JSON: &str = "application/json";
const LOGIN_BODY_OVERHEAD: usize = r#"{"password":""}"#.len();
const LOOKUP_BODY_OVERHEAD: usize = r#"{"token":""}"#.len();
const APPROLE_BODY_OVERHEAD: usize = r#"{"role_id":"","secret_id":""}"#.len();
const SIGN_BODY_OVERHEAD: usize = r#"{"input":"","signature_algorithm":"pkcs1v15"}"#.len();
const KV_WRITE_BODY_OVERHEAD: usize = r#"{"data":{"":""}}"#.len();
const PKI_SIGN_BODY_OVERHEAD: usize = r#"{"csr":"","uri_sans":"","ttl":"","format":"pem"}"#.len();
const PKCS1V15: &str = "pkcs1v15";

fn checked_url(url: &str) -> Result<url::Url, VaultError> {
    let parsed = url::Url::parse(url)
        .map_err(|_| VaultError::InvalidUrl("the Vault address is not a URL".into()))?;
    if let Some(part) = url_refusal(&parsed, url) {
        return Err(VaultError::InvalidUrl(format!(
            "the Vault address must not carry {part}"
        )));
    }
    Ok(parsed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultHost {
    Ip(IpAddr),
    Name(String),
}

pub fn vault_host_port(url: &str) -> Result<(VaultHost, u16), VaultError> {
    let parsed = checked_url(url)?;
    let host = match parsed.host() {
        Some(url::Host::Ipv4(a)) => VaultHost::Ip(IpAddr::V4(a)),
        Some(url::Host::Ipv6(a)) => VaultHost::Ip(IpAddr::V6(a)),
        Some(url::Host::Domain(d)) => VaultHost::Name(d.to_string()),
        None => {
            return Err(VaultError::InvalidUrl(
                "the Vault address has no host".into(),
            ))
        }
    };
    Ok((host, parsed.port().unwrap_or(443)))
}

pub(crate) struct ApiBase(String);

impl ApiBase {
    pub(crate) fn new(url: &str) -> Result<Self, VaultError> {
        let parsed = checked_url(url)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| VaultError::InvalidUrl("the Vault address has no host".into()))?;
        let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(Self(format!("https://{host}{port}/v1/")))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }
}

#[derive(Serialize)]
struct LoginBody<'a> {
    password: &'a str,
}

#[derive(Serialize)]
struct LookupBody<'a> {
    token: &'a str,
}

#[derive(Serialize)]
struct AppRoleBody<'a> {
    role_id: &'a str,
    secret_id: &'a str,
}

#[derive(Serialize)]
struct SignBody<'a> {
    input: &'a str,
    signature_algorithm: &'a str,
}

#[derive(Serialize)]
struct PkiSignBody<'a> {
    csr: &'a str,
    uri_sans: &'a str,
    ttl: &'a str,
    format: &'a str,
}

#[derive(Serialize)]
struct KvWriteBody<'a> {
    data: OneField<'a>,
}

struct OneField<'a> {
    field: &'a str,
    value: &'a str,
}

impl Serialize for OneField<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(1))?;
        map.serialize_entry(self.field, self.value)?;
        map.end()
    }
}

fn escaped_room(s: &str) -> usize {
    if s.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
        s.len()
    } else {
        6 * s.len()
    }
}

struct Presized<'a>(&'a mut Vec<u8>);

impl std::io::Write for Presized<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + buf.len() > self.0.capacity() {
            return Err(std::io::Error::other("body outgrew its presized buffer"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_body<T: Serialize>(capacity: usize, value: &T) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut body = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(Presized(&mut body), value).map_err(|e| {
        if e.is_io() {
            VaultError::InvalidSecret {
                what: "request body",
                why: "a value needs JSON escaping",
            }
        } else {
            VaultError::VaultBody {
                op: "request body",
                why: format!("{:?}", e.classify()),
            }
        }
    })?;
    Ok(body)
}

pub(crate) fn login_body(password: &MaknaeSecret) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let password = password.expose();
    json_body(
        LOGIN_BODY_OVERHEAD + 6 * password.len(),
        &LoginBody { password },
    )
}

pub(crate) fn lookup_body(token: &MaknaeSecret) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let token = token.expose();
    json_body(LOOKUP_BODY_OVERHEAD + token.len(), &LookupBody { token })
}

pub(crate) fn approle_login_body(
    role_id: &str,
    secret_id: &MaknaeSecret,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let secret_id = secret_id.expose();
    approle_credential("AppRole role_id", role_id)?;
    approle_credential("AppRole SecretID", secret_id)?;
    json_body(
        APPROLE_BODY_OVERHEAD + role_id.len() + secret_id.len(),
        &AppRoleBody { role_id, secret_id },
    )
}

pub(crate) fn kv_write_body(
    field: &str,
    secret: &MaknaeSecret,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if !kv_field_is_acceptable(field) {
        return Err(VaultError::KvField {
            field: field_echo(field).to_string(),
            why: "malformed: empty, whitespace, or over 64 bytes",
        });
    }
    let value = secret.expose();
    json_body(
        KV_WRITE_BODY_OVERHEAD + escaped_room(field) + value.len(),
        &KvWriteBody {
            data: OneField { field, value },
        },
    )
}

pub(crate) fn transit_sign_body(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if input.len() > TRANSIT_SIGN_INPUT_MAX_BYTES {
        return Err(VaultError::InvalidSecret {
            what: "Transit sign input",
            why: "over 8192 bytes",
        });
    }
    let input = STANDARD.encode(input);
    json_body(
        SIGN_BODY_OVERHEAD + input.len(),
        &SignBody {
            input: &input,
            signature_algorithm: PKCS1V15,
        },
    )
}

pub(crate) fn pki_ttl(ttl: Duration) -> Result<String, VaultError> {
    match ttl.as_secs() {
        0 => Err(VaultError::InvalidLifetime),
        secs => Ok(format!("{secs}s")),
    }
}

pub(crate) fn pki_sign_body(
    csr_pem: &str,
    uri_san: &str,
    ttl: Duration,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let ttl = pki_ttl(ttl)?;
    json_body(
        PKI_SIGN_BODY_OVERHEAD + escaped_room(csr_pem) + escaped_room(uri_san) + ttl.len(),
        &PkiSignBody {
            csr: csr_pem,
            uri_sans: uri_san,
            ttl: &ttl,
            format: "pem",
        },
    )
}

fn sensitive(value: &str) -> Result<HeaderValue, VaultError> {
    let mut header = HeaderValue::from_str(value).map_err(|_| VaultError::InvalidSecret {
        what: "token header",
        why: "not a valid HTTP header value",
    })?;
    header.set_sensitive(true);
    Ok(header)
}

fn start(http: &Client, method: Method, url: String) -> RequestBuilder {
    http.request(method, url).header(X_VAULT_REQUEST, "true")
}

fn authed(builder: RequestBuilder, token: Option<&str>) -> Result<RequestBuilder, VaultError> {
    match token {
        Some(t) => Ok(builder.header(X_VAULT_TOKEN, sensitive(t)?)),
        None => Ok(builder),
    }
}

fn body_request(builder: RequestBuilder, body: Zeroizing<Vec<u8>>) -> RequestBuilder {
    builder
        .header(CONTENT_TYPE, JSON)
        .body(Body::from(bytes::Bytes::from_owner(body)))
}

fn finish(builder: RequestBuilder) -> Result<Request, VaultError> {
    builder.build().map_err(|e| VaultError::VaultTransport {
        op: "request build",
        detail: crate::error_chain(&e),
    })
}

pub(crate) fn login_request(
    http: &Client,
    base: &ApiBase,
    auth: &UserAuth,
    username: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let path = login_path(auth, username)?;
    let token = client_token(VaultOp::UserpassLogin, None, None, None)?;
    let builder = authed(start(http, Method::POST, base.url(&path)), token)?;
    finish(body_request(builder, body))
}

pub(crate) fn wrapped_read_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
    path: &KvDataPath,
    wrap_ttl: Duration,
) -> Result<Request, VaultError> {
    let ttl = wrap_ttl_value(wrap_ttl)?;
    let token = client_token(VaultOp::WrappedRead, Some(token), None, None)?;
    let builder = authed(start(http, Method::GET, base.url(path.as_str())), token)?;
    finish(builder.header(X_VAULT_WRAP_TTL, ttl))
}

pub(crate) fn wrapped_write_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
    path: &KvDataPath,
    wrap_ttl: Duration,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let ttl = wrap_ttl_value(wrap_ttl)?;
    let token = client_token(VaultOp::WrappedWrite, Some(token), None, None)?;
    let builder = authed(start(http, Method::POST, base.url(path.as_str())), token)?;
    finish(body_request(builder.header(X_VAULT_WRAP_TTL, ttl), body))
}

pub(crate) fn delete_metadata_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
    path: &KvMetadataPath,
) -> Result<Request, VaultError> {
    let token = client_token(VaultOp::DeleteMetadata, Some(token), None, None)?;
    finish(authed(
        start(http, Method::DELETE, base.url(path.as_str())),
        token,
    )?)
}

pub(crate) fn lookup_request(
    http: &Client,
    base: &ApiBase,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let token = client_token(VaultOp::WrapLookup, None, None, None)?;
    let builder = authed(
        start(http, Method::POST, base.url("sys/wrapping/lookup")),
        token,
    )?;
    finish(body_request(builder, body))
}

pub(crate) fn unwrap_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
) -> Result<Request, VaultError> {
    let token = client_token(VaultOp::Unwrap, None, Some(token), None)?;
    finish(authed(
        start(http, Method::POST, base.url("sys/wrapping/unwrap")),
        token,
    )?)
}

pub(crate) fn revoke_self_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
) -> Result<Request, VaultError> {
    let token = client_token(VaultOp::RevokeSelf, Some(token), None, None)?;
    finish(authed(
        start(http, Method::POST, base.url("auth/token/revoke-self")),
        token,
    )?)
}

pub(crate) fn approle_login_request(
    http: &Client,
    base: &ApiBase,
    mount: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let path = approle_login_path(mount)?;
    let token = client_token(VaultOp::AppRoleLogin, None, None, None)?;
    let builder = authed(start(http, Method::POST, base.url(&path)), token)?;
    finish(body_request(builder, body))
}

pub(crate) fn transit_sign_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
    mount: &str,
    key: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let path = transit_sign_path(mount, key)?;
    let token = client_token(VaultOp::TransitSign, None, None, Some(token))?;
    let builder = authed(start(http, Method::POST, base.url(&path)), token)?;
    finish(body_request(builder, body))
}

pub(crate) fn pki_sign_request(
    http: &Client,
    base: &ApiBase,
    token: &MaknaeSecret,
    mount: &str,
    role: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<Request, VaultError> {
    let path = pki_sign_path(mount, role)?;
    let token = client_token(VaultOp::PkiSign, None, None, Some(token))?;
    let builder = authed(start(http, Method::POST, base.url(&path)), token)?;
    finish(body_request(builder, body))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::wrap::{kv_data_path, kv_metadata_path, FORGE_TOKEN_FIELD};
    use crate::{MAX_PASSWORD_BYTES, MAX_TOKEN_BYTES};
    use maknae_crypto::rcgen;

    fn http() -> Client {
        maknae_crypto::init().unwrap();
        let d = std::env::temp_dir().join(format!("mv-api-request-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca = d.join(format!("vault-ca-{:?}.crt", std::thread::current().id()));
        std::fs::write(&ca, params.self_signed(&key).unwrap().pem()).unwrap();
        let client = crate::http::hardened_http_client(&ca, Duration::from_secs(5)).unwrap();
        std::fs::remove_file(&ca).unwrap();
        client
    }

    fn base() -> ApiBase {
        ApiBase::new("https://vault.example:8200/").unwrap()
    }

    fn pw(s: &str) -> MaknaeSecret {
        crate::password(Zeroizing::new(s.to_string())).unwrap()
    }

    fn wrapping() -> MaknaeSecret {
        MaknaeSecret::vault_token(Zeroizing::new("hvs.wrap".into())).unwrap()
    }

    fn body_json(req: &Request) -> serde_json::Value {
        serde_json::from_slice(req.body().and_then(|b| b.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn the_base_address_carries_no_userinfo_query_fragment_or_path() {
        for ok in ["https://vault.example:8200", "https://vault.example:8200/"] {
            assert!(ApiBase::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://u:p@vault.example",
            "http://u:p@vault.example",
            "https://@vault.example",
            "https://:@vault.example",
            "ftp://vault.example",
            "https://vault.example/%2e%2e",
            "https://vault.example/.",
            "https://vault.example/x/..",
            "https://vault.example/?x=1",
            "https://vault.example/#f",
            "https://vault.example/prefix",
        ] {
            assert!(
                matches!(ApiBase::new(bad), Err(VaultError::InvalidUrl(_))),
                "{bad}"
            );
        }
        for leaky in ["https://u:p@vault.example", "http://u:p@vault.example"] {
            let msg = match ApiBase::new(leaky) {
                Err(e) => e.to_string(),
                Ok(_) => unreachable!(),
            };
            assert!(!msg.contains("p@") && !msg.contains("u:p"), "{msg}");
        }
        for (url, base) in [
            (
                "https://vault.example:8200/",
                "https://vault.example:8200/v1/",
            ),
            ("https://[::1]:8200", "https://[::1]:8200/v1/"),
            ("https://vault.example:443", "https://vault.example/v1/"),
            ("HTTPS://vault.example", "https://vault.example/v1/"),
            (
                "https://bücher.example",
                "https://xn--bcher-kva.example/v1/",
            ),
        ] {
            assert_eq!(ApiBase::new(url).unwrap().as_str(), base, "{url}");
        }
    }

    #[test]
    fn the_vault_host_and_port_come_from_the_address() {
        for (url, host, port) in [
            (
                "https://vault.example:8200/",
                VaultHost::Name("vault.example".into()),
                8200,
            ),
            (
                "https://vault.example",
                VaultHost::Name("vault.example".into()),
                443,
            ),
            (
                "https://vault.example:443",
                VaultHost::Name("vault.example".into()),
                443,
            ),
            (
                "https://192.0.2.10:8200",
                VaultHost::Ip("192.0.2.10".parse().unwrap()),
                8200,
            ),
            (
                "https://[2001:db8::1]:8200",
                VaultHost::Ip("2001:db8::1".parse().unwrap()),
                8200,
            ),
            (
                "https://[2001:db8::1]",
                VaultHost::Ip("2001:db8::1".parse().unwrap()),
                443,
            ),
            (
                "https://bücher.example:1",
                VaultHost::Name("xn--bcher-kva.example".into()),
                1,
            ),
        ] {
            assert_eq!(vault_host_port(url).unwrap(), (host, port), "{url}");
        }
    }

    #[test]
    fn the_vault_host_is_refused_where_the_base_address_is() {
        for bad in [
            "not a url",
            "https://u:p@vault.example",
            "http://vault.example:8200",
            "https://vault.example/prefix",
            "https://vault.example/?x=1",
            "https://vault.example/#f",
        ] {
            assert!(
                matches!(vault_host_port(bad), Err(VaultError::InvalidUrl(_))),
                "{bad}"
            );
        }
    }

    fn header<'a>(req: &'a Request, name: &str) -> &'a str {
        req.headers().get(name).unwrap().to_str().unwrap()
    }

    #[test]
    fn a_plaintext_vault_url_is_refused() {
        assert!(matches!(
            ApiBase::new("http://vault.example:8200"),
            Err(VaultError::InvalidUrl(_))
        ));
    }

    #[test]
    fn the_login_posts_the_password_in_the_body_and_sends_no_token() {
        let corp = UserAuth::new(crate::UserAuthMethod::Userpass, "corp-userpass").unwrap();
        let body = login_body(&pw("p\"w")).unwrap();
        let req = login_request(&http(), &base(), &corp, "alice", body).unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/auth/corp-userpass/login/alice"
        );
        assert!(req.headers().get(X_VAULT_TOKEN).is_none());
        assert_eq!(
            req.headers()
                .get(X_VAULT_REQUEST)
                .unwrap()
                .to_str()
                .unwrap(),
            "true"
        );
        assert!(body_json(&req) == serde_json::json!({ "password": "p\"w" }));
    }

    #[test]
    fn a_login_for_a_malformed_username_is_refused_before_any_request() {
        assert!(matches!(
            login_request(
                &http(),
                &base(),
                &UserAuth::userpass_default(),
                "../root",
                login_body(&pw("x")).unwrap()
            ),
            Err(VaultError::InvalidUsername(_))
        ));
    }

    #[test]
    fn the_wrapped_read_carries_the_user_token_and_the_wrap_ttl() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.user".into())).unwrap();
        let path = kv_data_path("maknae-kv", "maknae/users/alice/openai").unwrap();
        let req =
            wrapped_read_request(&http(), &base(), &token, &path, Duration::from_secs(60)).unwrap();
        assert_eq!(*req.method(), Method::GET);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/maknae-kv/data/maknae/users/alice/openai"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.user" && t.is_sensitive());
        assert_eq!(
            req.headers()
                .get(X_VAULT_WRAP_TTL)
                .unwrap()
                .to_str()
                .unwrap(),
            "60s"
        );
        assert!(req.body().is_none());
    }

    #[test]
    fn the_wrapped_write_request_carries_the_wrap_ttl_and_a_zeroizing_body() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.user".into())).unwrap();
        let path = kv_data_path("maknae-kv", "maknae/users/alice/forges/github.com").unwrap();
        let secret = crate::wrap::kv_secret(Zeroizing::new("github_pat_SENTINEL".into())).unwrap();
        let body = kv_write_body(FORGE_TOKEN_FIELD, &secret).unwrap();
        assert_eq!(
            body.capacity(),
            KV_WRITE_BODY_OVERHEAD + FORGE_TOKEN_FIELD.len() + secret.expose().len()
        );
        let passed = (body.as_ptr(), body.len());
        let req = wrapped_write_request(
            &http(),
            &base(),
            &token,
            &path,
            Duration::from_secs(60),
            body,
        )
        .unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/maknae-kv/data/maknae/users/alice/forges/github.com"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.user" && t.is_sensitive());
        assert_eq!(header(&req, X_VAULT_WRAP_TTL), "60s");
        assert!(
            body_json(&req) == serde_json::json!({ "data": { "token": "github_pat_SENTINEL" } })
        );
        assert_eq!(sent(&req), passed);
        let body = kv_write_body(FORGE_TOKEN_FIELD, &secret).unwrap();
        assert!(matches!(
            wrapped_write_request(&http(), &base(), &token, &path, Duration::ZERO, body),
            Err(VaultError::InvalidWrapTtl(_))
        ));
        for field in ["", "a b"] {
            assert!(
                matches!(
                    kv_write_body(field, &secret),
                    Err(VaultError::KvField { .. })
                ),
                "{field:?}"
            );
        }
        let worst = "\u{1}".repeat(maknae_config::MAX_KEY_FIELD_BYTES);
        let body = kv_write_body(&worst, &secret).unwrap();
        assert_eq!(body.len(), body.capacity());
    }

    #[test]
    fn the_delete_targets_the_metadata_path() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.user".into())).unwrap();
        let path = kv_metadata_path("maknae-kv", "maknae/users/alice/forges/github.com").unwrap();
        let req = delete_metadata_request(&http(), &base(), &token, &path).unwrap();
        assert_eq!(*req.method(), Method::DELETE);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/maknae-kv/metadata/maknae/users/alice/forges/github.com"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.user" && t.is_sensitive());
        assert!(req.headers().get(X_VAULT_WRAP_TTL).is_none());
        assert!(req.body().is_none());
    }

    #[test]
    fn a_wrap_ttl_out_of_bounds_is_refused_before_any_request() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.user".into())).unwrap();
        let path = kv_data_path("maknae-kv", "a").unwrap();
        assert!(matches!(
            wrapped_read_request(&http(), &base(), &token, &path, Duration::ZERO),
            Err(VaultError::InvalidWrapTtl(_))
        ));
    }

    #[test]
    fn the_lookup_sends_the_token_in_the_body_and_no_client_token() {
        let body = lookup_body(&wrapping()).unwrap();
        let req = lookup_request(&http(), &base(), body).unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/sys/wrapping/lookup"
        );
        assert!(req.headers().get(X_VAULT_TOKEN).is_none());
        assert!(body_json(&req) == serde_json::json!({ "token": "hvs.wrap" }));
    }

    #[test]
    fn the_unwrap_authenticates_with_the_wrapping_token_and_sends_no_body() {
        let req = unwrap_request(&http(), &base(), &wrapping()).unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/sys/wrapping/unwrap"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.wrap" && t.is_sensitive());
        assert!(req.body().is_none());
    }

    #[test]
    fn revoke_self_authenticates_with_the_user_token_and_sends_no_body() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.user".into())).unwrap();
        let req = revoke_self_request(&http(), &base(), &token).unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/auth/token/revoke-self"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.user" && t.is_sensitive());
        assert!(req.body().is_none());
    }

    fn secret_id() -> MaknaeSecret {
        MaknaeSecret::new(Zeroizing::new(
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
        ))
        .unwrap()
    }

    #[test]
    fn the_approle_login_request_carries_role_and_secret_id_and_no_client_token() {
        let body = approle_login_body("role-1234", &secret_id()).unwrap();
        let req = approle_login_request(&http(), &base(), "maknae-approle", body).unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/auth/maknae-approle/login"
        );
        assert!(req.headers().get(X_VAULT_TOKEN).is_none());
        assert!(
            body_json(&req)
                == serde_json::json!({
                    "role_id": "role-1234",
                    "secret_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
                })
        );
    }

    #[test]
    fn a_malformed_approle_credential_or_mount_is_refused_before_any_request() {
        for (role, secret) in [
            ("", "s"),
            ("r\"", "s"),
            ("r", "s\""),
            ("r", "s\nx"),
            ("r", "s x"),
        ] {
            assert!(
                matches!(
                    approle_login_body(
                        role,
                        &MaknaeSecret::new(Zeroizing::new(secret.into())).unwrap()
                    ),
                    Err(VaultError::InvalidSecret { .. })
                ),
                "{role:?} {secret:?}"
            );
        }
        let e = approle_login_body(
            "r",
            &MaknaeSecret::new(Zeroizing::new("SENTINEL x".into())).unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(!e.contains("SENTINEL"), "{e}");
        let body = approle_login_body("r", &secret_id()).unwrap();
        assert!(matches!(
            approle_login_request(&http(), &base(), "../root", body),
            Err(VaultError::InvalidMount(_))
        ));
    }

    #[test]
    fn the_transit_sign_request_pins_the_hash_in_the_path_and_pkcs1v15_in_the_body() {
        let service = MaknaeSecret::vault_token(Zeroizing::new("hvs.service".into())).unwrap();
        let body = transit_sign_body(b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxIn0").unwrap();
        let req = transit_sign_request(
            &http(),
            &base(),
            &service,
            "maknae-transit",
            "github-app",
            body,
        )
        .unwrap();
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/maknae-transit/sign/github-app/sha2-256"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.service" && t.is_sensitive());
        assert!(
            body_json(&req)
                == serde_json::json!({
                    "input": "ZXlKaGJHY2lPaUpTVXpJMU5pSjkuZXlKcGMzTWlPaUl4SW4w",
                    "signature_algorithm": "pkcs1v15"
                })
        );
        let body = transit_sign_body(&[0xfb, 0xff]).unwrap();
        let req = transit_sign_request(&http(), &base(), &service, "t", "k", body).unwrap();
        assert!(body_json(&req)["input"] == "+/8=");
    }

    const CSR_PEM: &str =
        "-----BEGIN CERTIFICATE REQUEST-----\nAQID\n-----END CERTIFICATE REQUEST-----\n";

    #[test]
    fn the_pki_sign_request_carries_the_csr_name_and_lifetime_and_no_usage() {
        let service = MaknaeSecret::vault_token(Zeroizing::new("hvs.service".into())).unwrap();
        let body = pki_sign_body(
            CSR_PEM,
            "spiffe://d/plane/kernel",
            Duration::from_secs(259_200),
        )
        .unwrap();
        let passed = (body.as_ptr(), body.len());
        let req =
            pki_sign_request(&http(), &base(), &service, "maknae-pki-int", "maknae", body).unwrap();
        assert_eq!(sent(&req), passed);
        assert_eq!(*req.method(), Method::POST);
        assert_eq!(header(&req, "content-type"), JSON);
        assert_eq!(header(&req, X_VAULT_REQUEST), "true");
        assert_eq!(
            req.url().as_str(),
            "https://vault.example:8200/v1/maknae-pki-int/sign/maknae"
        );
        let t = req.headers().get(X_VAULT_TOKEN).unwrap();
        assert!(t.to_str().unwrap() == "hvs.service" && t.is_sensitive());
        assert!(
            body_json(&req)
                == serde_json::json!({
                    "csr": CSR_PEM,
                    "uri_sans": "spiffe://d/plane/kernel",
                    "ttl": "259200s",
                    "format": "pem"
                })
        );
        let body = pki_sign_body(CSR_PEM, "s", Duration::from_secs(3600)).unwrap();
        assert!(matches!(
            pki_sign_request(&http(), &base(), &service, "pki", "a/b", body),
            Err(VaultError::InvalidMount(_))
        ));
    }

    #[test]
    fn a_lifetime_under_one_second_is_refused_before_any_request() {
        for short in [Duration::ZERO, Duration::from_millis(999)] {
            assert!(
                matches!(
                    pki_sign_body(CSR_PEM, "s", short),
                    Err(VaultError::InvalidLifetime)
                ),
                "{short:?}"
            );
        }
        let body = pki_sign_body(CSR_PEM, "s", Duration::from_millis(1999)).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["ttl"], "1s");
    }

    #[test]
    fn the_pki_sign_body_is_sized_once_and_never_grows() {
        let worst = "\u{1}".repeat(300);
        for (csr, san) in [
            (CSR_PEM, "spiffe://d/plane/kernel"),
            (worst.as_str(), worst.as_str()),
        ] {
            let body = pki_sign_body(csr, san, Duration::from_secs(u64::MAX)).unwrap();
            assert!(body.len() <= body.capacity(), "{csr:?}");
            let ttl = format!("{}s", u64::MAX);
            let room = PKI_SIGN_BODY_OVERHEAD + 6 * csr.len() + 6 * san.len() + ttl.len();
            assert!(body.capacity() <= room, "{csr:?}");
        }
    }

    #[test]
    fn the_sign_input_is_capped_before_any_encoding() {
        use crate::transit::TRANSIT_SIGN_INPUT_MAX_BYTES;
        assert_eq!(TRANSIT_SIGN_INPUT_MAX_BYTES, 8192);
        assert!(matches!(
            transit_sign_body(&vec![b'a'; TRANSIT_SIGN_INPUT_MAX_BYTES + 1]),
            Err(VaultError::InvalidSecret {
                what: "Transit sign input",
                ..
            })
        ));
        assert!(transit_sign_body(&vec![b'a'; TRANSIT_SIGN_INPUT_MAX_BYTES]).is_ok());
    }

    #[test]
    fn a_malformed_transit_mount_or_key_is_refused_before_any_request() {
        let service = MaknaeSecret::vault_token(Zeroizing::new("hvs.service".into())).unwrap();
        for (mount, key) in [("../x", "k"), ("t", "a/b"), ("t", "..")] {
            let body = transit_sign_body(b"x").unwrap();
            assert!(
                matches!(
                    transit_sign_request(&http(), &base(), &service, mount, key, body),
                    Err(VaultError::InvalidMount(_))
                ),
                "{mount:?} {key:?}"
            );
        }
    }

    #[test]
    fn the_service_request_bodies_are_sized_once_and_never_grow() {
        let secret = MaknaeSecret::new(Zeroizing::new("s".repeat(MAX_TOKEN_BYTES))).unwrap();
        let body = approle_login_body(&"r".repeat(MAX_TOKEN_BYTES), &secret).unwrap();
        let want = APPROLE_BODY_OVERHEAD + 2 * MAX_TOKEN_BYTES;
        assert_eq!((body.len(), body.capacity()), (want, want));
        for n in [0usize, 1, 2, 3, 4, 300] {
            let body = transit_sign_body(&vec![0xfb; n]).unwrap();
            let want = SIGN_BODY_OVERHEAD + n.div_ceil(3) * 4;
            assert_eq!((body.len(), body.capacity()), (want, want), "{n}");
        }
    }

    #[test]
    fn the_service_requests_send_the_zeroizing_buffer_itself() {
        let body = approle_login_body("r", &secret_id()).unwrap();
        let passed = (body.as_ptr(), body.len());
        let req = approle_login_request(&http(), &base(), "approle", body).unwrap();
        assert_eq!(sent(&req), passed);
        let service = MaknaeSecret::vault_token(Zeroizing::new("hvs.service".into())).unwrap();
        let body = transit_sign_body(b"x.y").unwrap();
        let passed = (body.as_ptr(), body.len());
        let req = transit_sign_request(&http(), &base(), &service, "t", "k", body).unwrap();
        assert_eq!(sent(&req), passed);
    }

    fn sent(req: &Request) -> (*const u8, usize) {
        let bytes = req.body().and_then(|b| b.as_bytes()).unwrap();
        (bytes.as_ptr(), bytes.len())
    }

    #[test]
    fn the_login_request_sends_the_zeroizing_buffer_itself() {
        let body = login_body(&pw("p")).unwrap();
        let passed = (body.as_ptr(), body.len());
        let req = login_request(
            &http(),
            &base(),
            &UserAuth::userpass_default(),
            "alice",
            body,
        )
        .unwrap();
        assert_eq!(sent(&req), passed);
    }

    #[test]
    fn the_lookup_request_sends_the_zeroizing_buffer_itself() {
        let body = lookup_body(&wrapping()).unwrap();
        let passed = (body.as_ptr(), body.len());
        let req = lookup_request(&http(), &base(), body).unwrap();
        assert_eq!(sent(&req), passed);
    }

    #[test]
    fn a_value_that_needs_escaping_is_refused_not_grown_into() {
        let dirty = || MaknaeSecret::new(Zeroizing::new("a\"b\\c\u{1}".into())).unwrap();
        let secret = dirty();
        assert!(matches!(
            kv_write_body(FORGE_TOKEN_FIELD, &secret),
            Err(VaultError::InvalidSecret {
                what: "request body",
                ..
            })
        ));
        assert!(matches!(
            lookup_body(&dirty()),
            Err(VaultError::InvalidSecret {
                what: "request body",
                ..
            })
        ));
    }

    #[test]
    fn a_valid_token_body_is_byte_exact() {
        let token = MaknaeSecret::vault_token(Zeroizing::new("hvs.a-b_C".into())).unwrap();
        assert_eq!(&**lookup_body(&token).unwrap(), br#"{"token":"hvs.a-b_C"}"#);
        let body = kv_write_body("token", &token).unwrap();
        assert_eq!(&**body, br#"{"data":{"token":"hvs.a-b_C"}}"#);
    }

    #[test]
    fn request_bodies_are_sized_once_and_never_grow() {
        let worst = pw(&"\u{1}".repeat(MAX_PASSWORD_BYTES));
        let body = login_body(&worst).unwrap();
        let want = LOGIN_BODY_OVERHEAD + 6 * MAX_PASSWORD_BYTES;
        assert_eq!((body.len(), body.capacity()), (want, want));
        let token = MaknaeSecret::vault_token(Zeroizing::new("a".repeat(MAX_TOKEN_BYTES))).unwrap();
        let body = lookup_body(&token).unwrap();
        let want = LOOKUP_BODY_OVERHEAD + MAX_TOKEN_BYTES;
        assert_eq!((body.len(), body.capacity()), (want, want));
    }
}
