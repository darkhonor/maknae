//! The chat-completions call (#240b) — the I/O half of `wire`.
//!
//! Split from `wire.rs` for the reason this crate's siblings split
//! (`secret_io`/`secret_source`): the MAPPING is a decision worth
//! mutation-testing, and this is a network call that no unit test should stand
//! in for. It is exercised by a hermetic OpenAI-compatible stub server, which
//! is what #240's scope specifies.
//!
//! **No `https_only` here, unlike the Vault leg** (`maknae-vault`'s hardened
//! client): `provider.endpoint` admits `http://` to loopback only, for a
//! hermetic stub, and refuses it anywhere else by name (`maknae-config`'s
//! `endpoint_is_acceptable`) — the scheme decision is the kernel's, over
//! root-owned configuration, before the request reaches this client.
//!
//! **TLS provider selection is the process's, never this crate's.** `reqwest`
//! is pinned with `rustls-no-provider` precisely so nothing here installs a
//! default; the deputy's `.fips()`-asserted provider is the one used. Building
//! a client that installed its own would be the failure the pin prevents.

use crate::{take_capped, to_prompt_reply, ChatRequest, Completion, ReplyError};
use maknae_io::MaknaeSecret;
use std::time::Duration;
use zeroize::Zeroizing;

/// Why a call did not produce a usable reply. Distinct from [`ReplyError`]:
/// that is about the CONTENT of an answer, this is about getting one.
pub enum CallError {
    /// The request never completed — connect, TLS, timeout, truncated read.
    Transport(String),
    /// The provider answered with a non-2xx status. The body is untrusted
    /// content: neither `Display` nor `Debug` renders it, and it goes only to
    /// the deputy's journal, with the key redacted, bounded and escaped (#372).
    Status {
        code: u16,
        body: Zeroizing<Vec<u8>>,
        truncated: bool,
    },
    /// The answer arrived and is unusable.
    Reply {
        error: ReplyError,
        usage: Option<maknae_proto::Usage>,
    },
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Transport(m) => write!(f, "provider call failed: {m}"),
            CallError::Status { code, .. } => write!(f, "provider answered {code}"),
            CallError::Reply { error, .. } => {
                write!(f, "provider reply unusable: {}", error.defect().name())
            }
        }
    }
}

impl std::fmt::Debug for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Transport(m) => f.debug_tuple("Transport").field(m).finish(),
            CallError::Status { code, body, .. } => {
                write!(f, "Status {{ {code}, <{} bytes> }}", body.len())
            }
            CallError::Reply { error, usage } => {
                write!(f, "Reply {{ {}, {usage:?} }}", error.defect().name())
            }
        }
    }
}

/// How much of a provider's error body is kept for the journal.
pub const ERROR_BODY_MAX_BYTES: usize = 4096;
/// How long a refusal may wait on its own body before it is reported.
pub const ERROR_BODY_WAIT: Duration = Duration::from_secs(2);

/// One non-streaming chat completion.
///
/// `api_key` is a `MaknaeSecret` and is used only as a bearer header — it is never
/// logged, never rendered by `Debug`, and never returned in an error. A
/// `Status` carries at most [`ERROR_BODY_MAX_BYTES`] of the error body, read
/// for at most [`ERROR_BODY_WAIT`], for the caller to journal.
pub async fn chat_completion(
    endpoint: &str,
    api_key: &MaknaeSecret,
    req: &ChatRequest<'_>,
    offered: &[crate::OfferedTool],
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Completion, CallError> {
    // THE FIPS GATE, and it is not decorative. `rustls-no-provider` means
    // reqwest installs NO crypto provider of its own — building a client with
    // none configured panics, which is exactly the pin's purpose: the process
    // must have installed one deliberately. Asserting `.fips()` here turns
    // "the deputy probably installed the FIPS provider" into a refusal the
    // caller sees, at the only place that matters — immediately before a
    // credential rides a TLS connection.
    maknae_crypto::assert_fips_provider()
        .map_err(|e| CallError::Transport(format!("refusing to call a provider: {e}")))?;

    let client = reqwest::Client::builder()
        .timeout(timeout)
        // No redirect following: a redirect is a new destination, and the
        // destination is what the PDP decided on. Following one silently would
        // move the egress to somewhere the verdict never covered.
        .redirect(reqwest::redirect::Policy::none())
        // No ambient proxy, for the same reason: reqwest honours
        // HTTPS_PROXY/ALL_PROXY by default, and an inherited one would move
        // the egress somewhere the verdict never covered — with the bearer key
        // in cleartext if the endpoint is a loopback `http://` stub. The deputy
        // also scrubs those variables at start; this is the client's own half.
        .no_proxy()
        .build()
        .map_err(|e| CallError::Transport(e.to_string()))?;

    let resp = client
        .post(endpoint)
        .bearer_auth(api_key.expose())
        .json(req)
        .send()
        .await
        .map_err(|e| CallError::Transport(e.to_string()))?;

    let status = resp.status();
    if !status.is_success() {
        let mut resp = resp;
        let mut body = Zeroizing::new(Vec::with_capacity(ERROR_BODY_MAX_BYTES));
        let mut truncated = false;
        let read = async {
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if take_capped(&mut body, &chunk, ERROR_BODY_MAX_BYTES) {
                            truncated = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        truncated = true;
                        break;
                    }
                }
            }
        };
        if tokio::time::timeout(ERROR_BODY_WAIT, read).await.is_err() {
            truncated = true;
        }
        return Err(CallError::Status {
            code: status.as_u16(),
            body,
            truncated,
        });
    }

    // BOUNDED before it is a String. `Content-Length` is the provider's claim,
    // so it is checked first as a cheap refusal, and the accumulated body is
    // checked again as it arrives — a provider that lies about its length, or
    // sends none, must not be able to grow this without limit.
    if let Some(len) = resp.content_length() {
        if len as usize > max_body_bytes {
            return Err(CallError::Reply {
                error: ReplyError::Unacceptable(format!(
                    "provider declared a {len}-byte body over the {max_body_bytes}-byte cap"
                )),
                usage: None,
            });
        }
    }
    let mut resp = resp;
    let mut body = Zeroizing::new(Vec::with_capacity(max_body_bytes));
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CallError::Transport(e.to_string()))?
    {
        if take_capped(&mut body, &chunk, max_body_bytes) {
            return Err(CallError::Reply {
                error: ReplyError::Unacceptable(format!(
                    "provider body exceeded the {max_body_bytes}-byte cap"
                )),
                usage: None,
            });
        }
    }

    let parsed = serde_json::from_slice(&body).map_err(|e| CallError::Reply {
        error: ReplyError::Malformed(e.to_string()),
        usage: None,
    })?;
    let usage = crate::usage_of(&parsed);
    to_prompt_reply(parsed, offered).map_err(|error| CallError::Reply { error, usage })
}
