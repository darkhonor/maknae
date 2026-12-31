use crate::VaultError;
use std::fmt;
use zeroize::Zeroizing;

pub const MAX_VAULT_BODY_BYTES: usize = 64 * 1024;
pub use maknae_io::MAX_VAULT_TOKEN_BYTES as MAX_TOKEN_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapMismatch {
    NotWrapped,
    CreationPath,
    CreationTtl { ttl_secs: u64, max_secs: u64 },
    Invalid,
}

impl fmt::Display for WrapMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WrapMismatch::NotWrapped => {
                f.write_str("Vault did not wrap the response; it was refused and not kept")
            }
            WrapMismatch::CreationPath => {
                f.write_str("the token wraps a different path than this request names")
            }
            WrapMismatch::CreationTtl { ttl_secs, max_secs } => {
                write!(f, "the token's TTL {ttl_secs}s is outside 1..={max_secs}s")
            }
            WrapMismatch::Invalid => {
                f.write_str("the token is expired, already used, or not a wrapping token")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultOp {
    UserpassLogin,
    WrappedRead,
    WrapLookup,
    Unwrap,
    RevokeSelf,
    AppRoleLogin,
    TransitSign,
    WrappedWrite,
    DeleteMetadata,
    PkiSign,
}

impl VaultOp {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            VaultOp::UserpassLogin => "userpass login",
            VaultOp::WrappedRead => "wrapped KV read",
            VaultOp::WrapLookup => "wrapping lookup",
            VaultOp::Unwrap => "unwrap",
            VaultOp::RevokeSelf => "token revoke-self",
            VaultOp::AppRoleLogin => "AppRole login",
            VaultOp::TransitSign => "Transit sign",
            VaultOp::WrappedWrite => "wrapped KV write",
            VaultOp::DeleteMetadata => "KV metadata delete",
            VaultOp::PkiSign => "PKI sign",
        }
    }
}

pub(crate) fn url_refusal(parsed: &url::Url, url: &str) -> Option<&'static str> {
    let raw_tail = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find(['/', '?', '#']).map(|i| &rest[i..]))
        .unwrap_or("");
    if url.contains('@') {
        Some("userinfo")
    } else if parsed.scheme() != "https" {
        Some("a scheme other than https")
    } else if parsed.query().is_some() {
        Some("query")
    } else if parsed.fragment().is_some() {
        Some("fragment")
    } else if parsed.path() != "/" || !matches!(raw_tail, "" | "/") {
        Some("path")
    } else {
        None
    }
}

pub(crate) fn oversize(op: VaultOp, cap: usize) -> VaultError {
    VaultError::VaultBody {
        op: op.as_str(),
        why: format!("body over {cap} bytes"),
    }
}

pub(crate) fn admit_response(
    op: VaultOp,
    status: u16,
    content_length: Option<u64>,
    cap: usize,
) -> Result<(), VaultError> {
    if !(200..300).contains(&status) {
        return Err(refuse_status(op, status));
    }
    if content_length.is_some_and(|n| n > cap as u64) {
        return Err(oversize(op, cap));
    }
    Ok(())
}

pub(crate) fn refuse_status(op: VaultOp, status: u16) -> VaultError {
    let hint = match (op, status) {
        (VaultOp::UserpassLogin, 400) => {
            return VaultError::UserpassLogin("wrong username or password")
        }
        (VaultOp::WrapLookup | VaultOp::Unwrap, 400 | 403) => {
            return VaultError::WrapMismatch(WrapMismatch::Invalid)
        }
        (VaultOp::WrappedRead | VaultOp::WrappedWrite | VaultOp::DeleteMetadata, 403) => {
            "the token is expired or revoked (run `maknae login`), or the path is outside your grant"
        }
        (VaultOp::WrappedRead, 404) => "no secret at this path",
        (VaultOp::RevokeSelf, 403) => "no permission to revoke, or the token is already invalid",
        (VaultOp::AppRoleLogin, 400) => "the role_id or SecretID was refused",
        (VaultOp::TransitSign, 403) => {
            "the service token is expired or its policy does not grant Transit sign on this key"
        }
        (VaultOp::PkiSign, 403) => {
            "the token is expired or its policy does not grant sign on this role"
        }
        (VaultOp::PkiSign, 400) => {
            "the role refused the request: its allowed_uri_sans must admit the name, its \
             key_type the ML-DSA-87 key, and require_cn must be false"
        }
        _ => "",
    };
    VaultError::VaultStatus {
        op: op.as_str(),
        status,
        hint,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BodyOverflow;

pub(crate) fn append_bounded(
    buf: &mut Zeroizing<Vec<u8>>,
    chunk: &[u8],
) -> Result<(), BodyOverflow> {
    if chunk.len() > buf.capacity() - buf.len() {
        return Err(BodyOverflow);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

pub(crate) fn url_path_is_safe(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

pub(crate) fn token_is_acceptable(s: &str) -> Result<(), &'static str> {
    maknae_io::check_vault_token(s).map_err(|e| match e {
        maknae_io::SecretError::Empty | maknae_io::SecretError::TooLong => "must be 1..=1024 bytes",
        maknae_io::SecretError::NotAVaultToken => "has a character outside [A-Za-z0-9._-]",
        _ => "is not a Vault token",
    })
}

pub(crate) fn json_refusal(op: VaultOp, e: &serde_json::Error) -> VaultError {
    let (line, column) = (e.line(), e.column());
    VaultError::VaultBody {
        op: op.as_str(),
        why: format!("{:?} error at line {line} column {column}", e.classify()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_bounded_fills_to_capacity_and_never_grows() {
        let mut buf = Zeroizing::new(Vec::with_capacity(8));
        assert_eq!(append_bounded(&mut buf, b"12345"), Ok(()));
        assert_eq!(append_bounded(&mut buf, b"678"), Ok(()));
        assert_eq!(append_bounded(&mut buf, b"9"), Err(BodyOverflow));
        assert_eq!((buf.len(), buf.capacity()), (8, 8));
        let mut fresh = Zeroizing::new(Vec::with_capacity(8));
        assert_eq!(append_bounded(&mut fresh, b"123456789"), Err(BodyOverflow));
        assert!(fresh.is_empty());
    }

    #[test]
    fn url_path_is_safe_admits_only_the_vault_path_alphabet() {
        assert!(url_path_is_safe(
            "maknae-kv/data/maknae/users/alice_1/openai.v2"
        ));
        for bad in ["", "a?b", "a#b", "a%2eb", "a b", "a\\b", "ä", "a;b"] {
            assert!(!url_path_is_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn token_shape_is_bounded_and_header_safe() {
        assert_eq!(token_is_acceptable("hvs.CAESIabc_-9"), Ok(()));
        assert_eq!(token_is_acceptable(&"a".repeat(MAX_TOKEN_BYTES)), Ok(()));
        let length = Err("must be 1..=1024 bytes");
        assert_eq!(token_is_acceptable(""), length);
        assert_eq!(
            token_is_acceptable(&"a".repeat(MAX_TOKEN_BYTES + 1)),
            length
        );
        for bad in ["hvs.a b", "hvs.a\nb", "hvs.\"", "hvs.a/b"] {
            assert_eq!(
                token_is_acceptable(bad),
                Err("has a character outside [A-Za-z0-9._-]"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn op_names_are_stable() {
        assert_eq!(
            [
                VaultOp::UserpassLogin.as_str(),
                VaultOp::WrappedRead.as_str(),
                VaultOp::WrapLookup.as_str(),
                VaultOp::Unwrap.as_str(),
                VaultOp::RevokeSelf.as_str(),
            ],
            [
                "userpass login",
                "wrapped KV read",
                "wrapping lookup",
                "unwrap",
                "token revoke-self"
            ]
        );
    }

    #[test]
    fn the_service_op_names_are_stable() {
        assert_eq!(
            [
                VaultOp::AppRoleLogin.as_str(),
                VaultOp::TransitSign.as_str(),
                VaultOp::WrappedWrite.as_str(),
                VaultOp::DeleteMetadata.as_str()
            ],
            [
                "AppRole login",
                "Transit sign",
                "wrapped KV write",
                "KV metadata delete"
            ]
        );
    }

    #[test]
    fn the_service_ops_name_their_refusals() {
        assert!(matches!(
            refuse_status(VaultOp::AppRoleLogin, 400),
            VaultError::VaultStatus { op: "AppRole login", status: 400, hint } if hint.contains("SecretID")
        ));
        assert!(matches!(
            refuse_status(VaultOp::TransitSign, 403),
            VaultError::VaultStatus { op: "Transit sign", status: 403, hint } if hint.contains("Transit sign")
        ));
        for (op, status) in [(VaultOp::AppRoleLogin, 403), (VaultOp::TransitSign, 400)] {
            assert!(
                matches!(
                    refuse_status(op, status),
                    VaultError::VaultStatus { hint: "", .. }
                ),
                "{op:?} {status}"
            );
        }
    }

    #[test]
    fn the_pki_sign_names_its_refusals() {
        assert_eq!(VaultOp::PkiSign.as_str(), "PKI sign");
        assert!(matches!(
            refuse_status(VaultOp::PkiSign, 403),
            VaultError::VaultStatus { op: "PKI sign", status: 403, hint } if hint.contains("sign on this role")
        ));
        assert!(matches!(
            refuse_status(VaultOp::PkiSign, 400),
            VaultError::VaultStatus { op: "PKI sign", status: 400, hint }
                if ["allowed_uri_sans", "key_type", "require_cn"].iter().all(|k| hint.contains(k))
        ));
        assert!(matches!(
            refuse_status(VaultOp::PkiSign, 500),
            VaultError::VaultStatus { hint: "", .. }
        ));
    }

    #[test]
    fn each_status_maps_to_its_named_refusal() {
        assert!(matches!(
            refuse_status(VaultOp::UserpassLogin, 400),
            VaultError::UserpassLogin("wrong username or password")
        ));
        assert!(matches!(
            refuse_status(VaultOp::WrappedRead, 403),
            VaultError::VaultStatus { status: 403, hint, .. } if hint.contains("maknae login")
        ));
        for op in [VaultOp::WrappedWrite, VaultOp::DeleteMetadata] {
            assert!(
                matches!(
                    refuse_status(op, 403),
                    VaultError::VaultStatus { status: 403, hint, .. } if hint.contains("maknae login")
                ),
                "{op:?}"
            );
        }
        assert!(matches!(
            refuse_status(VaultOp::WrappedRead, 404),
            VaultError::VaultStatus { status: 404, hint, .. } if hint.contains("no secret")
        ));
        for op in [VaultOp::WrapLookup, VaultOp::Unwrap] {
            for status in [400, 403] {
                assert!(
                    matches!(
                        refuse_status(op, status),
                        VaultError::WrapMismatch(WrapMismatch::Invalid)
                    ),
                    "{op:?} {status}"
                );
            }
        }
        assert!(matches!(
            refuse_status(VaultOp::UserpassLogin, 500),
            VaultError::VaultStatus {
                status: 500,
                hint: "",
                ..
            }
        ));
        assert!(matches!(
            refuse_status(VaultOp::WrappedRead, 400),
            VaultError::VaultStatus {
                status: 400,
                hint: "",
                ..
            }
        ));
        assert!(matches!(
            refuse_status(VaultOp::RevokeSelf, 403),
            VaultError::VaultStatus {
                status: 403,
                hint: "no permission to revoke, or the token is already invalid",
                ..
            }
        ));
        assert!(matches!(
            refuse_status(VaultOp::RevokeSelf, 500),
            VaultError::VaultStatus {
                status: 500,
                hint: "",
                ..
            }
        ));
    }

    #[test]
    fn a_response_is_admitted_only_on_success_within_the_body_cap() {
        let cap = MAX_VAULT_BODY_BYTES as u64;
        for (status, len) in [
            (200, None),
            (204, Some(0)),
            (299, Some(cap)),
            (200, Some(cap)),
        ] {
            assert!(
                admit_response(VaultOp::Unwrap, status, len, MAX_VAULT_BODY_BYTES).is_ok(),
                "{status} {len:?}"
            );
        }
        for status in [199, 300, 404, 500] {
            assert!(
                matches!(
                    admit_response(VaultOp::WrappedRead, status, Some(0), MAX_VAULT_BODY_BYTES),
                    Err(VaultError::VaultStatus { status: s, .. }) if s == status
                ),
                "{status}"
            );
        }
        assert!(matches!(
            admit_response(VaultOp::UserpassLogin, 400, None, MAX_VAULT_BODY_BYTES),
            Err(VaultError::UserpassLogin("wrong username or password"))
        ));
        assert!(matches!(
            admit_response(VaultOp::Unwrap, 403, Some(cap + 1), MAX_VAULT_BODY_BYTES),
            Err(VaultError::WrapMismatch(WrapMismatch::Invalid))
        ));
        let over = admit_response(
            VaultOp::WrapLookup,
            200,
            Some(cap + 1),
            MAX_VAULT_BODY_BYTES,
        );
        assert!(
            matches!(
                &over,
                Err(VaultError::VaultBody { op: "wrapping lookup", why }) if why == "body over 65536 bytes"
            ),
            "{over:?}"
        );
    }

    #[test]
    fn oversize_names_the_op_and_the_cap() {
        assert!(matches!(
            oversize(VaultOp::Unwrap, MAX_VAULT_BODY_BYTES),
            VaultError::VaultBody { op: "unwrap", why } if why == "body over 65536 bytes"
        ));
    }

    #[test]
    fn a_vault_url_is_refused_by_the_part_it_must_not_carry() {
        let rows: [(&str, Option<&str>); 23] = [
            ("https://vault.example:8200", None),
            ("https://vault.example:8200/", None),
            ("https://[::1]:8200", None),
            ("https://vault.example:443", None),
            ("HTTPS://vault.example", None),
            ("https://bücher.example", None),
            ("https://u:p@vault.example", Some("userinfo")),
            ("https://u@vault.example", Some("userinfo")),
            ("https://:p@vault.example", Some("userinfo")),
            ("http://u:p@vault.example", Some("userinfo")),
            ("https://@vault.example", Some("userinfo")),
            ("https://:@vault.example", Some("userinfo")),
            ("http://vault.example", Some("a scheme other than https")),
            ("ftp://vault.example", Some("a scheme other than https")),
            ("https://vault.example/?x=1", Some("query")),
            ("https://vault.example?", Some("query")),
            ("https://vault.example/#f", Some("fragment")),
            ("https://vault.example#", Some("fragment")),
            ("https://vault.example/prefix", Some("path")),
            ("https://vault.example/%2e%2e", Some("path")),
            ("https://vault.example/.", Some("path")),
            ("https://vault.example/x/..", Some("path")),
            ("https://vault.example\\prefix", Some("path")),
        ];
        for (url, want) in rows {
            let parsed = url::Url::parse(url).unwrap();
            assert_eq!(url_refusal(&parsed, url), want, "{url}");
        }
    }

    #[test]
    fn a_json_refusal_never_echoes_the_body() {
        let e = serde_json::from_slice::<String>(b"12345678").err().unwrap();
        let msg = json_refusal(VaultOp::Unwrap, &e).to_string();
        assert!(!msg.contains("12345678"), "{msg}");
        assert!(msg.contains("Data error at line 1"), "{msg}");
        assert!(msg.starts_with("Vault unwrap response refused"), "{msg}");
    }

    #[test]
    fn wrap_mismatch_lines_carry_no_path() {
        assert_eq!(
            WrapMismatch::CreationTtl {
                ttl_secs: 600,
                max_secs: 60
            }
            .to_string(),
            "the token's TTL 600s is outside 1..=60s"
        );
        for m in [
            WrapMismatch::NotWrapped,
            WrapMismatch::CreationPath,
            WrapMismatch::Invalid,
        ] {
            let line = m.to_string();
            assert!(!line.is_empty() && !line.contains('/'), "{line}");
        }
    }
}
