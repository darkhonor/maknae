//! `maknae -p` — the HANDS of the runtime loop (#241). T3: I/O wiring over
//! the brain in `maknae-agent`. Runs as the subject, holds no key and no
//! policy, and asks the kernel for everything (ADR-0023 d2, d4).
use maknae_agent::budget::{prompt_cap, ContextBudget, Notice};
use maknae_agent::drive::{Budget, LoopEvent, Outcome, StopReason};
use maknae_agent::plane::{Plane, PlaneError};
use maknae_agent::session::{Closed, Ended, Session};
use maknae_config::{UserProviderEntry, UserProviders, Value};
use maknae_io::MaknaeSecret;
use maknae_loop::keys::{
    sealed_choice, sealed_forge_token, ChoiceFault, ForgeTokenTarget, KeySupply, KeyTarget,
};
use maknae_loop::own_credentials::{OwnCredentialError, OwnCredentials};
use maknae_loop::plane::LoopPlane;
use maknae_proto::{ForgeTokens, ProviderChoice};
use maknae_seal::SealPublicKey;
use maknae_vault::{VaultApi, VaultError, WrapExpectation, WrappedSecret};
use std::future::Future;
use std::io::Write;
use std::path::Path;

pub const AGENT_SECTION: &str = "agent";
const AGENT_KEYS: [&str; 2] = ["max_steps", "max_tool_calls_per_step"];

pub struct AgentConfig {
    pub max_steps: u32,
    pub max_tool_calls_per_step: u32,
}

/// Advisory bounds (ADR-0023 d7), from the subject's own config — a file the
/// subject may edit, which is fine precisely because they are advisory.
/// String-errored like the rest of the CLI; the closed vocabulary is
/// maknae-config's public `reject_unknown_keys` (#210).
pub fn agent_from_section(v: Option<&Value>) -> Result<AgentConfig, String> {
    let Some(section) = v else {
        return Ok(AgentConfig {
            max_steps: 8,
            max_tool_calls_per_step: 4,
        });
    };
    let Value::Map(entries) = section else {
        return Err(format!("{AGENT_SECTION}: section must be a map"));
    };
    maknae_config::reject_unknown_keys(AGENT_SECTION, entries, &AGENT_KEYS)
        .map_err(|e| e.to_string())?;
    Ok(AgentConfig {
        max_steps: bounded_u32(entries, "max_steps", 8, 64)?,
        max_tool_calls_per_step: bounded_u32(entries, "max_tool_calls_per_step", 4, 16)?,
    })
}

fn bounded_u32(
    entries: &[(String, Value)],
    key: &str,
    default: u32,
    max: u32,
) -> Result<u32, String> {
    match entries.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
        None => Ok(default),
        Some(Value::Int(n)) if *n >= 1 && *n <= max as i64 => Ok(*n as u32),
        Some(_) => Err(format!(
            "{AGENT_SECTION}.{key}: must be an integer in 1..={max}"
        )),
    }
}

pub fn key_location<'a>(
    kv_mount: Option<&'a str>,
    user_prefix: Option<&'a str>,
) -> Result<(&'a str, &'a str), String> {
    let missing = |key: &str| {
        format!("vault.{key} is not set in your maknae.yaml: `sudo maknae enroll` writes it")
    };
    Ok((
        kv_mount.ok_or_else(|| missing("kv_mount"))?,
        user_prefix.ok_or_else(|| missing("user_prefix"))?,
    ))
}

pub fn choose_entry<'a>(
    providers: &'a UserProviders,
    label: Option<&str>,
    dir: &Path,
) -> Result<&'a UserProviderEntry, String> {
    if providers.is_empty() {
        return Err(format!(
            "no model access: no providers are defined in {}",
            dir.join(maknae_config::USER_PROVIDERS_FILE).display()
        ));
    }
    providers.select(label).map_err(|e| e.to_string())
}

pub const LOGIN_EXPIRED: &str = "your Vault login expired: run `maknae login`";

pub const PROMPT_REFUSED: &str = "the kernel refused the exchange — whether the prompt reached the provider is in the host's audit trail (ask your administrator); if it did not, check that your providers.yaml names a provider and model your administrator has authorized for your role and the key subpath and field of your own Vault secret, that your maknae.yaml vault block matches the host's, and that your login is current (maknae login)";

pub const EGRESS_UNAVAILABLE: &str = "the model service is at capacity or restarting, and nothing was sent to the provider: try again in a moment";

pub fn login_expired(expires_at: u64, now: u64) -> bool {
    now.saturating_add(maknae_vault::TOKEN_EXPIRY_MARGIN.as_secs()) >= expires_at
}

pub fn key_read_failure(label: &str, e: &VaultError) -> String {
    match e {
        VaultError::VaultStatus { status: 403, .. } => format!(
            "Vault refused to read the key for provider entry {label} (HTTP 403): the key is \
             outside your Vault policy, or your login was revoked: run `maknae login`"
        ),
        VaultError::VaultStatus { status: 404, .. } => {
            format!("no key is stored in Vault for provider entry {label}: store it, then retry")
        }
        other => format!("reading the key for provider entry {label} from Vault failed: {other}"),
    }
}

fn seal_key_from(pem: &str) -> Result<SealPublicKey, String> {
    SealPublicKey::from_pem(pem).map_err(|e| {
        format!(
            "the Egress Daemon public key published on this host is not usable ({e}): ask your \
             administrator to run `sudo maknae enroll`"
        )
    })
}

pub(crate) fn token_copy(token: &MaknaeSecret) -> Result<MaknaeSecret, String> {
    let mut copy = zeroize::Zeroizing::new(String::with_capacity(token.expose().len()));
    copy.push_str(token.expose());
    maknae_vault::user_token(copy).map_err(|e| e.to_string())
}

pub fn forge_read_failure(server: &str, e: &VaultError) -> String {
    match e {
        VaultError::VaultStatus { status: 403, .. } => format!(
            "Vault refused to read your forge login for {server} (HTTP 403): it is outside your \
             Vault policy, or your login was revoked: run `maknae login`"
        ),
        VaultError::VaultStatus { status: 404, .. } => format!(
            "no forge login is stored for {server}: run `maknae forge login {server}`, then retry"
        ),
        other => format!("reading your forge login for {server} from Vault failed: {other}"),
    }
}

/// Where a person's forge logins are, and the key their tokens are sealed to.
pub struct ForgeKeyContext<'a> {
    pub kv_mount: &'a str,
    pub user_prefix: &'a str,
    pub username: &'a str,
    pub seal_key: &'a SealPublicKey,
    pub expires_at: u64,
}

/// One wrapped read per server, each sealed to exactly that server; an expired login or
/// any failed read refuses before anything is sent.
pub async fn forge_tokens<F, Fut>(
    key: &ForgeKeyContext<'_>,
    servers: &[&str],
    now: u64,
    mut read: F,
) -> Result<ForgeTokens, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<WrappedSecret, VaultError>>,
{
    if servers.is_empty() {
        return Ok(ForgeTokens::default());
    }
    if login_expired(key.expires_at, now) {
        return Err(LOGIN_EXPIRED.to_string());
    }
    let mut tokens = Vec::with_capacity(servers.len());
    for server in servers {
        let target = ForgeTokenTarget {
            kv_mount: key.kv_mount,
            user_prefix: key.user_prefix,
            username: key.username,
            server,
        };
        let token = sealed_forge_token(&target, key.seal_key, &mut read)
            .await
            .map_err(|f| match f {
                ChoiceFault::Unusable => format!(
                    "{server} has no forge login path: check vault.user_prefix in your maknae.yaml"
                ),
                ChoiceFault::Read(e) => forge_read_failure(server, &e),
                ChoiceFault::Seal(e) => {
                    format!("sealing your forge login for {server} failed: {e}")
                }
            })?;
        tokens.push(token);
    }
    ForgeTokens::new(tokens).map_err(|e| e.to_string())
}

/// Where the session's forge logins are; an unusable place refuses only a task that needs one.
pub struct ForgePlace {
    pub kv_mount: String,
    pub user_prefix: String,
    pub username: String,
    pub seal_key: SealPublicKey,
}

impl ForgePlace {
    pub fn of(document: &maknae_config::Document) -> Result<ForgePlace, String> {
        let vault =
            maknae_vault::vault_config_from_document(document).map_err(|e| e.to_string())?;
        let (kv_mount, user_prefix) =
            key_location(vault.kv_mount.as_deref(), vault.user_prefix.as_deref())?;
        Ok(ForgePlace {
            kv_mount: kv_mount.to_string(),
            user_prefix: user_prefix.to_string(),
            username: crate::login::local_username()?,
            seal_key: seal_key_from(
                &maknae_vault::read_seal_pub_pem().map_err(|e| e.to_string())?,
            )?,
        })
    }
}

/// The session's forge token supply: the person's own wrapped reads under their login.
pub struct ForgeLogins {
    pub api: VaultApi,
    pub token: MaknaeSecret,
    pub expires_at: u64,
    pub place: Result<ForgePlace, String>,
}

impl ForgeLogins {
    pub async fn tokens(&self, servers: &[&str], now: u64) -> Result<ForgeTokens, String> {
        if servers.is_empty() {
            return Ok(ForgeTokens::default());
        }
        let place = self.place.as_ref().map_err(Clone::clone)?;
        let key = ForgeKeyContext {
            kv_mount: &place.kv_mount,
            user_prefix: &place.user_prefix,
            username: &place.username,
            seal_key: &place.seal_key,
            expires_at: self.expires_at,
        };
        let (api, token, kv_mount) = (&self.api, &self.token, place.kv_mount.as_str());
        forge_tokens(&key, servers, now, |path| async move {
            api.read_wrapped(token, kv_mount, &path, maknae_vault::USER_KEY_WRAP_TTL)
                .await
        })
        .await
    }
}

pub struct KeyContext<'a> {
    pub entry: &'a UserProviderEntry,
    pub kv_mount: &'a str,
    pub user_prefix: &'a str,
    pub username: &'a str,
    pub seal_key: &'a SealPublicKey,
    pub expires_at: u64,
}

pub async fn turn_choice<F, Fut>(
    key: &KeyContext<'_>,
    conversation: &str,
    now: u64,
    read: F,
) -> Result<ProviderChoice, String>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<WrappedSecret, VaultError>>,
{
    let entry = key.entry;
    if login_expired(key.expires_at, now) {
        return Err(LOGIN_EXPIRED.to_string());
    }
    let unusable = || {
        format!(
            "provider entry {}: its key's Vault path is not acceptable (check vault.kv_mount, \
             vault.user_prefix and the entry's key subpath)",
            entry.label
        )
    };
    let secret_path =
        maknae_config::user_key_path(key.user_prefix, key.username, &entry.key_subpath)
            .map_err(|_| unusable())?;
    let target = KeyTarget {
        kv_mount: key.kv_mount,
        secret_path: &secret_path,
        provider: &entry.provider,
        model: &entry.model,
        key_subpath: &entry.key_subpath,
        key_field: &entry.key_field,
    };
    sealed_choice(&target, key.seal_key, conversation, read)
        .await
        .map_err(|f| match f {
            ChoiceFault::Unusable => unusable(),
            ChoiceFault::Read(e) => key_read_failure(&entry.label, &e),
            ChoiceFault::Seal(e) => format!(
                "sealing the key for provider entry {} failed: {e}",
                entry.label
            ),
        })
}

/// `Some(parsed)` only when the subject's `transport` section sets the key;
/// a default must not cap the loop below its window.
pub fn explicit_prompt_cap(transport: Option<&Value>, parsed: usize) -> Option<usize> {
    match transport {
        Some(Value::Map(entries)) if entries.iter().any(|(k, _)| k == "prompt_max_bytes") => {
            Some(parsed)
        }
        _ => None,
    }
}

pub fn loop_prompt_cap(context_tokens: u64, explicit: Option<usize>) -> usize {
    let derived = prompt_cap(context_tokens);
    explicit.map_or(derived, |e| derived.min(e))
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn warning_line(n: &Notice) -> String {
    format!(
        "warning: this conversation is at {}% of the declared context budget ({} of {} tokens){}",
        n.percent,
        thousands(n.tokens),
        thousands(n.budget),
        if n.estimated {
            " — estimated from bytes; the provider has not reported usage"
        } else {
            ""
        }
    )
}

/// The user host's key supply: each turn reads the subject's own wrapped key
/// under their login and seals it to exactly that request (ADR-0028).
pub struct UserLoginKeys {
    pub api: VaultApi,
    pub token: MaknaeSecret,
    pub entry: UserProviderEntry,
    pub kv_mount: String,
    pub user_prefix: String,
    pub username: String,
    pub seal_key: SealPublicKey,
    pub expires_at: u64,
}

impl KeySupply for UserLoginKeys {
    async fn choice(&mut self, conversation: &str, now: u64) -> Result<ProviderChoice, String> {
        let key = KeyContext {
            entry: &self.entry,
            kv_mount: &self.kv_mount,
            user_prefix: &self.user_prefix,
            username: &self.username,
            seal_key: &self.seal_key,
            expires_at: self.expires_at,
        };
        let (api, token, kv_mount) = (&self.api, &self.token, self.kv_mount.as_str());
        turn_choice(&key, conversation, now, |path| async move {
            api.read_wrapped(token, kv_mount, &path, maknae_vault::USER_KEY_WRAP_TTL)
                .await
        })
        .await
    }
}

pub struct OwnForgePlace<'a> {
    pub kv_mount: &'a str,
    pub user_prefix: &'a str,
    pub username: &'a str,
}

pub async fn own_forge_token<R, RF, U, UF>(
    place: &OwnForgePlace<'_>,
    server: &str,
    read: R,
    unwrap: U,
) -> Result<MaknaeSecret, OwnCredentialError>
where
    R: FnOnce(String) -> RF,
    RF: Future<Output = Result<WrappedSecret, VaultError>>,
    U: FnOnce(MaknaeSecret, WrapExpectation) -> UF,
    UF: Future<Output = Result<MaknaeSecret, VaultError>>,
{
    let unavailable = || OwnCredentialError::Unavailable {
        server: server.to_owned(),
    };
    let sub = maknae_vault::forge_token_subpath(server).ok_or_else(unavailable)?;
    let path = maknae_config::user_key_path(place.user_prefix, place.username, sub.as_str())
        .map_err(|_| unavailable())?;
    let expect = WrapExpectation::new(
        place.kv_mount,
        &path,
        maknae_vault::FORGE_TOKEN_FIELD,
        maknae_vault::USER_KEY_WRAP_TTL,
    )
    .map_err(|_| unavailable())?;
    let no_login = || OwnCredentialError::NoLogin {
        server: server.to_owned(),
        path: format!("{}/{path}", place.kv_mount),
    };
    let wrapped = read(path.clone()).await.map_err(|e| match e {
        VaultError::VaultStatus { status: 404, .. } => no_login(),
        VaultError::VaultStatus { status: 403, .. } => OwnCredentialError::LoginRejected {
            server: server.to_owned(),
        },
        _ => unavailable(),
    })?;
    unwrap(wrapped.token, expect).await.map_err(|e| match e {
        VaultError::KvField { .. } => no_login(),
        _ => unavailable(),
    })
}

impl OwnCredentials for UserLoginKeys {
    async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
        let place = OwnForgePlace {
            kv_mount: &self.kv_mount,
            user_prefix: &self.user_prefix,
            username: &self.username,
        };
        let (api, token, kv_mount) = (&self.api, &self.token, self.kv_mount.as_str());
        own_forge_token(
            &place,
            server,
            |path| async move {
                api.read_wrapped(token, kv_mount, &path, maknae_vault::USER_KEY_WRAP_TTL)
                    .await
            },
            |wrapping, expect| async move { api.unwrap_kv_field(wrapping, &expect).await },
        )
        .await
    }
}

pub fn reply_unusable_line(d: maknae_proto::ReplyDefect) -> &'static str {
    use maknae_proto::ReplyDefect as D;
    match d {
        D::Malformed => "the provider's reply was not a chat completion: check that this entry's endpoint and model are OpenAI-compatible",
        D::NoChoices => "the provider's reply carried no answer: retry, or choose another model",
        D::Empty => "the provider's reply was empty: retry, or choose another model",
        D::ReasoningOnly => "the model reasoned but gave no final answer: retry, or choose another model",
        D::TokenLimit => "the model reached its reply token limit before answering: raise output_tokens for this entry in your providers.yaml",
        D::UnknownTool => "the model asked for a tool Maknae does not offer: choose another model",
        D::OverBound => "the model's reply exceeded a platform limit: ask for the work in smaller pieces",
        D::ProviderAuth => "the provider refused this key, or its access to this entry's model: check the key stored in your Vault secret for this entry, and the model name",
        D::ProviderRateLimit => "the provider is rate-limiting this key: wait and retry, or check your quota with the provider",
        D::ProviderRejected => "the provider rejected the request: check this entry's model name, and ask your administrator for the provider's reason in the Egress Daemon's journal",
        D::ProviderError => "the provider failed to answer: retry later",
    }
}

pub fn stop_line(r: Option<&StopReason>, budget: &Budget) -> String {
    match r {
        Some(StopReason::StepBudget) => format!(
            "stopped: the step budget ({}) was spent without an answer",
            budget.max_steps
        ),
        Some(StopReason::TooManyToolCalls(n)) => format!(
            "stopped: the model asked for {n} tools in one step (cap {})",
            budget.max_tool_calls_per_step
        ),
        Some(StopReason::FrameBound) => {
            "stopped: the conversation has reached the platform's frame bound".into()
        }
        Some(StopReason::PromptRefused) => format!("stopped: {PROMPT_REFUSED}"),
        // Distinct from the line above, and the distinction is the point: a
        // `BadRequest` on the prompt leg is a pre-gate fault on the request's
        // own shape, decided before any exchange was attempted, so nothing
        // reached the provider.
        //
        // Corrected 2026-09-22 (codex round 1): this said "there is nothing in
        // the trail to go and read", and that is false. The kernel DOES append
        // a record for this case — `emit_request_outcome` with a `deny` and
        // the reason `prompt fails operand pre-gate: …` — before it writes the
        // `BadRequest` back. What is absent is the durable EGRESS INTENT,
        // because no exchange was attempted. So the line names both facts and
        // neither more: no provider contact, and a pre-gate deny that is on
        // the record. The earlier wording risked an operator concluding the
        // refusal went unaudited (#241 CR1 SF2 set the first half of this).
        //
        // The claim is not merely usually true: `run.rs`'s prompt pre-gate
        // writes the `BadRequest` only under `may_respond(appended)`, so a
        // subject that SAW this error is proof the record was appended. That
        // pre-gate is also the only `BadRequest` the prompt leg can produce.
        Some(StopReason::PromptMalformed) => {
            "stopped: the kernel refused the prompt as malformed before any provider contact (the trail records the pre-gate deny)"
                .into()
        }
        Some(StopReason::ReplyUnusable(d)) => format!("stopped: {}", reply_unusable_line(*d)),
        Some(StopReason::EgressUnavailable) => format!("stopped: {EGRESS_UNAVAILABLE}"),
        Some(StopReason::Transport(m)) => format!("stopped: {m}"),
        Some(StopReason::ContextBudget) => "stopped: the conversation has reached the declared context budget; compaction arrives with #171".into(),
        Some(StopReason::Stopped) => "stopped: the loop was asked to stop, and any tool it launched was stopped".into(),
        Some(StopReason::NothingPending) => "stopped: there was no prompt to answer".into(),
        None => "stopped".into(),
    }
}

/// The lines a run prints while it is going: notices and the plane's
/// diagnostics, on stderr. The answer and the stop line are [`print_end`]'s.
pub fn print_event(e: &LoopEvent, err: &mut impl Write) -> std::io::Result<()> {
    match e {
        LoopEvent::Notice(n) => writeln!(err, "{}", warning_line(n)),
        LoopEvent::Diagnostic(d) => writeln!(err, "{d}"),
        LoopEvent::Protected { path, by } => writeln!(
            err,
            "{}",
            crate::cli::protected_line(path, &by.list, &by.entry)
        ),
        _ => Ok(()),
    }
}

pub fn print_end(
    outcome: &Outcome,
    budget: &Budget,
    out: &mut impl Write,
    err: &mut impl Write,
) -> std::io::Result<u8> {
    if let Some(answer) = &outcome.answer {
        writeln!(out, "{}", answer.expose())?;
        return Ok(0);
    }
    crate::stderr::line(
        err,
        format_args!("maknae: {}", stop_line(outcome.stopped.as_ref(), budget)),
    );
    Ok(2)
}

#[cfg(test)]
pub async fn drive_to<P: Plane + Send>(
    session: &mut Session,
    plane: &mut P,
    err: &mut (impl Write + Send),
) -> std::io::Result<Outcome> {
    let never = std::future::pending::<std::convert::Infallible>();
    let deadline = || tokio::time::sleep(CLOSE_WITHIN);
    match converse_to(session, plane, never, deadline, err).await? {
        (Ended::Ran(outcome), _) => Ok(outcome),
        (Ended::Interrupted(never), _) => match never {},
    }
}

/// A failed print stops the session before its next plane call.
pub async fn converse_to<P: Plane + Send, S, D: Future<Output = ()> + Send>(
    session: &mut Session,
    plane: &mut P,
    interrupt: impl Future<Output = S> + Send,
    close_deadline: impl FnOnce() -> D,
    err: &mut (impl Write + Send),
) -> std::io::Result<(Ended<S>, Closed)> {
    let handle = session.handle();
    let mut failed: Option<std::io::Error> = None;
    let result = session
        .converse(plane, interrupt, close_deadline, &mut |e| {
            if failed.is_none() {
                if let Err(e) = print_event(&e, err) {
                    handle.stop();
                    failed = Some(e);
                }
            }
        })
        .await;
    match failed {
        Some(e) => Err(e),
        None => Ok(result),
    }
}

/// `file` as the user knows it: under their home, written from `~`.
pub fn shown(file: &Path, home: Option<&str>) -> String {
    match home.and_then(|h| file.strip_prefix(h).ok()) {
        Some(rest) => format!("~/{}", rest.display()),
        None => file.display().to_string(),
    }
}

/// The personal `sensitive.yaml` entries `session.new` carries: refused, naming the
/// file, when the file is malformed or an entry is longer than a path.
pub fn personal_sensitive(dir: &Path, home: Option<&str>) -> Result<Vec<String>, String> {
    let file = shown(&dir.join(maknae_config::SENSITIVE_FILE), home);
    let list = maknae_config::load_user_sensitive(dir).map_err(|e| match e {
        maknae_config::ConfigError::InvalidSensitive(why) => format!("{file}: {why}"),
        other => format!("{file}: {other}"),
    })?;
    let entries: Vec<String> = list.entries().map(str::to_owned).collect();
    let limit = maknae_proto::MAX_MUTATION_PATH_BYTES;
    if let Some(long) = entries.iter().find(|e| e.len() > limit) {
        return Err(format!(
            "{file}: entry '{}…' is longer than {limit} bytes",
            long.chars().take(32).collect::<String>()
        ));
    }
    Ok(entries)
}

pub const CLOSE_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

pub fn open_failure(e: &PlaneError, cwd: &Path) -> String {
    match e {
        PlaneError::Refused => format!(
            "the kernel refused to open a conversation in {}: your role must hold session.new, and the working directory must be one you can open; the reason is in the host's audit trail (ask your administrator)",
            cwd.display()
        ),
        PlaneError::Declined { reason, .. } => {
            format!("the kernel did not open a conversation: {reason}")
        }
        PlaneError::Transport(m) => format!("could not open a conversation: {m}"),
        other => format!("could not open a conversation: {other:?}"),
    }
}

pub fn close_line(closed: &Closed, conversation: &str) -> Option<String> {
    let why = match closed {
        Closed::Closed(_) | Closed::NotOpened => return None,
        Closed::TimedOut => {
            return Some(format!(
                "maknae: whether conversation {conversation} was closed is unknown (no answer within {} s); if it was not, the kernel closes it at your next session.new or session.list once it has been idle 24 hours",
                CLOSE_WITHIN.as_secs()
            ))
        }
        Closed::Failed(PlaneError::Refused) => "the kernel refused the close".to_string(),
        Closed::Failed(PlaneError::Transport(m) | PlaneError::Declined { reason: m, .. }) => {
            m.clone()
        }
        Closed::Failed(other) => format!("{other:?}"),
    };
    Some(format!(
        "maknae: conversation {conversation} was not closed ({why}); the kernel closes it at your next session.new or session.list once it has been idle 24 hours"
    ))
}

pub fn interrupted_status(signal: i32) -> u8 {
    u8::try_from(128 + signal).unwrap_or(u8::MAX)
}

async fn next_signal(signal: Option<&mut tokio::signal::unix::Signal>) {
    if let Some(s) = signal {
        if s.recv().await.is_some() {
            return;
        }
    }
    std::future::pending().await
}

struct Signals {
    int: Option<tokio::signal::unix::Signal>,
    term: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    fn register() -> Self {
        use tokio::signal::unix::{signal, SignalKind};
        Signals {
            int: signal(SignalKind::interrupt()).ok(),
            term: signal(SignalKind::terminate()).ok(),
        }
    }

    async fn next(&mut self) -> i32 {
        use nix::sys::signal::Signal;
        tokio::select! {
            () = next_signal(self.int.as_mut()) => Signal::SIGINT as i32,
            () = next_signal(self.term.as_mut()) => Signal::SIGTERM as i32,
        }
    }
}

fn exit_on_next_signal(exit: impl FnOnce(u8) + Send + 'static) {
    let mut signals = Signals::register();
    tokio::spawn(async move { exit(interrupted_status(signals.next().await)) });
}

fn armed_deadline(
    exit: impl FnOnce(u8) + Send + 'static,
    wait: std::time::Duration,
) -> impl FnOnce() -> tokio::time::Sleep {
    move || {
        exit_on_next_signal(exit);
        tokio::time::sleep(wait)
    }
}

/// Mirrors `execute()`'s setup (FIPS provider, config, user token, mint).
const HOME_SNAPSHOT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(maknae_config::HOME_RESOLVE_TIMEOUT_MS);

/// A stalled passwd service or home mount leaves the session without `~`,
/// never without a session.
async fn snapshot_home<F>(timeout: std::time::Duration, resolve: F) -> Option<String>
where
    F: FnOnce() -> Option<std::path::PathBuf> + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(resolve)).await {
        Ok(Ok(Some(home))) => home.to_str().map(str::to_string),
        _ => None,
    }
}

pub async fn run(label: Option<String>, prompt: String) -> Result<u8, String> {
    let (dir, document, transport) = crate::cli::cli_config()?;
    let agent = agent_from_section(document.section(AGENT_SECTION))?;
    let vault = maknae_vault::vault_config_from_document(&document).map_err(|e| e.to_string())?;
    let (kv_mount, user_prefix) =
        key_location(vault.kv_mount.as_deref(), vault.user_prefix.as_deref())?;
    let providers = maknae_config::load_user_providers(&dir).map_err(|e| e.to_string())?;
    let entry = choose_entry(&providers, label.as_deref(), &dir)?;
    let context = ContextBudget::new(entry.context_tokens, entry.output_tokens)
        .map_err(|e| format!("provider entry {}: {e}", entry.label))?;
    let username = crate::login::local_username()?;
    let seal_key = seal_key_from(&maknae_vault::read_seal_pub_pem().map_err(|e| e.to_string())?)?;
    let session = crate::login::user_session(&document, &dir)?;
    let explicit = explicit_prompt_cap(
        document.section(maknae_config::TRANSPORT_SECTION),
        transport.prompt_max_bytes,
    );
    let write_max = transport.prompt_max_bytes;
    let mut transport = transport;
    transport.prompt_max_bytes = loop_prompt_cap(context.context_tokens(), explicit);
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot read the working directory: {e}"))?;
    // One snapshot per session: `~` cannot change meaning for this process (#596).
    let home = snapshot_home(HOME_SNAPSHOT_TIMEOUT, maknae_io::session_home).await;
    let sensitive = personal_sensitive(&dir, home.as_deref())?;
    let personal = maknae_config::load_personal_forges(&dir).map_err(|e| {
        format!(
            "{}: {e}",
            shown(
                &dir.join(maknae_config::PERSONAL_FORGES_FILE),
                home.as_deref()
            )
        )
    })?;
    let (client, trust) = crate::cli::minted_plane(&document, &dir, &session.token).await?;
    let keys = UserLoginKeys {
        api: session.api,
        token: session.token,
        entry: entry.clone(),
        kv_mount: kv_mount.to_string(),
        user_prefix: user_prefix.to_string(),
        username,
        seal_key,
        expires_at: session.expires_at,
    };
    let euid = nix::unistd::geteuid().as_raw();
    let mode = crate::login::host_runtime_mode()?;
    let start = crate::login::started_in(mode, crate::login::host_run_start());
    let launcher = crate::login::run_launcher(euid, start);
    let kernel = crate::cli::kernel_rule(&client);
    let mut plane = LoopPlane::new(
        transport,
        trust,
        kernel,
        context.output_tokens(),
        write_max,
        keys,
    )
    .with_launcher(launcher)
    .launching_in(mode);
    let budget = Budget {
        max_steps: agent.max_steps,
        max_tool_calls_per_step: agent.max_tool_calls_per_step,
    };
    let site = plane.site_forges().await;
    let remotes = maknae_loop::workdir::remotes(&cwd, euid);
    let built = match crate::conversation_scope::build(sensitive, remotes, site, &personal, &cwd) {
        Ok(built) => built,
        Err(why) => {
            if let Err(e) = client.shutdown().await {
                crate::stderr::line(&mut std::io::stderr(), format_args!("maknae-vault: {e}"));
            }
            return Err(why);
        }
    };
    for note in &built.notes {
        crate::stderr::line(&mut std::io::stderr(), format_args!("{note}"));
    }
    let opened = Session::open(
        &mut plane,
        &cwd,
        &built.scope,
        &prompt,
        budget,
        context,
        home,
    )
    .await;
    print_diagnostics(&mut plane);
    let mut session = match opened {
        Ok(session) => session,
        Err(e) => {
            if let Err(e) = client.shutdown().await {
                crate::stderr::line(&mut std::io::stderr(), format_args!("maknae-vault: {e}"));
            }
            return Err(open_failure(&e, &cwd));
        }
    };
    for line in crate::conversation_scope::echo(session.bindings()) {
        crate::stderr::line(&mut std::io::stderr(), format_args!("{line}"));
    }
    let mut signals = Signals::register();
    let deadline = armed_deadline(|code| std::process::exit(i32::from(code)), CLOSE_WITHIN);
    let result = converse_to(
        &mut session,
        &mut plane,
        signals.next(),
        deadline,
        &mut std::io::stderr(),
    )
    .await;
    print_diagnostics(&mut plane);
    let unseen = plane.take_board_unseen();
    if let Err(e) = client.shutdown().await {
        crate::stderr::line(&mut std::io::stderr(), format_args!("maknae-vault: {e}"));
    }
    let (ended, closed) = result.map_err(|e| e.to_string())?;
    if let Some(line) = close_line(&closed, session.conversation()) {
        crate::stderr::line(&mut std::io::stderr(), format_args!("{line}"));
    }
    match ended {
        Ended::Ran(outcome) => finish(
            Ok(outcome),
            &budget,
            unseen,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ),
        Ended::Interrupted(signal) => Ok(interrupted_status(signal)),
    }
}

fn print_diagnostics<P: Plane>(plane: &mut P) {
    for line in plane.take_diagnostics() {
        crate::stderr::line(&mut std::io::stderr(), format_args!("{line}"));
    }
}

pub fn finish(
    outcome: std::io::Result<Outcome>,
    budget: &Budget,
    unseen: Option<maknae_proto::BoardUnseen>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<u8, String> {
    let outcome = outcome.map_err(|e| e.to_string())?;
    let code = print_end(&outcome, budget, out, err).map_err(|e| e.to_string())?;
    if let Some(line) = unseen.and_then(crate::tasking::text::board_unseen_line) {
        crate::stderr::line(err, format_args!("{line}"));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    struct Home(std::path::PathBuf);

    impl Home {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let home = std::env::temp_dir().join(format!(
                "maknae-agent-personal-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&home);
            let dir = home.join(".maknae");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Home(home)
        }
        fn dir(&self) -> std::path::PathBuf {
            self.0.join(".maknae")
        }
        fn home(&self) -> Option<&str> {
            self.0.to_str()
        }
        fn write(&self, body: &str) {
            use std::os::unix::fs::PermissionsExt;
            let f = self.dir().join(maknae_config::SENSITIVE_FILE);
            std::fs::write(&f, body).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        fn personal(&self) -> Result<Vec<String>, String> {
            super::personal_sensitive(&self.dir(), self.home())
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_absent_personal_file_is_no_entries() {
        assert_eq!(Home::new().personal(), Ok(vec![]));
    }

    #[test]
    fn a_personal_file_is_sent_as_written() {
        let h = Home::new();
        h.write("schema_version: 1\nsensitive: [\"~/sentinel-617/**\", \"/srv/sentinel-617\"]\n");
        assert_eq!(
            h.personal(),
            Ok(vec!["~/sentinel-617/**".into(), "/srv/sentinel-617".into()])
        );
    }

    #[test]
    fn a_malformed_personal_file_stops_before_open() {
        let h = Home::new();
        h.write("schema_version: 1\nsensitive: [\"~bob/x\"]\n");
        let why = h.personal().unwrap_err();
        assert!(
            why.starts_with("~/.maknae/sensitive.yaml: entry '~bob/x'"),
            "{why}"
        );
        let mut err = Vec::new();
        let code = crate::cli::agent_exit(Err(why), &mut err);
        assert_eq!(code, std::process::ExitCode::from(1));
        assert!(String::from_utf8(err)
            .unwrap()
            .starts_with("maknae: ~/.maknae/sensitive.yaml: entry '~bob/x'"));
    }

    #[test]
    fn a_personal_entry_longer_than_a_path_is_refused() {
        let h = Home::new();
        let long = format!("/{}", "a".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES));
        h.write(&format!("schema_version: 1\nsensitive: [\"{long}\"]\n"));
        let why = h.personal().unwrap_err();
        assert!(
            why.starts_with("~/.maknae/sensitive.yaml: entry '/aaa")
                && why.ends_with("is longer than 4096 bytes"),
            "{why}"
        );
        let exact = format!("/{}", "a".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 1));
        h.write(&format!("schema_version: 1\nsensitive: [\"{exact}\"]\n"));
        assert_eq!(h.personal(), Ok(vec![exact]));
    }

    #[test]
    fn a_personal_file_is_checked_per_entry_and_its_frame_is_checked_with_the_scope() {
        let h = Home::new();
        let entries: Vec<String> = (0..17)
            .map(|n| format!("\"/s{n:02}/{}\"", "a".repeat(4000)))
            .collect();
        h.write(&format!(
            "schema_version: 1\nsensitive: [{}]\n",
            entries.join(", ")
        ));
        assert_eq!(h.personal().map(|e| e.len()), Ok(17));
    }

    #[test]
    fn a_file_outside_the_home_is_named_in_full() {
        assert_eq!(
            super::shown(
                std::path::Path::new("/etc/x/sensitive.yaml"),
                Some("/home/a")
            ),
            "/etc/x/sensitive.yaml"
        );
        assert_eq!(
            super::shown(
                std::path::Path::new("/home/a/.maknae/sensitive.yaml"),
                Some("/home/a")
            ),
            "~/.maknae/sensitive.yaml"
        );
        assert_eq!(
            super::shown(std::path::Path::new("/home/a/.maknae/sensitive.yaml"), None),
            "/home/a/.maknae/sensitive.yaml"
        );
        assert_eq!(
            super::shown(
                std::path::Path::new("/home/ab/sensitive.yaml"),
                Some("/home/a")
            ),
            "/home/ab/sensitive.yaml"
        );
    }

    #[tokio::test]
    async fn a_stalled_home_lookup_snapshots_no_home() {
        let fast = std::time::Duration::from_millis(20);
        let stalled = super::snapshot_home(fast, || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            Some("/home/late".into())
        });
        let started = std::time::Instant::now();
        assert_eq!(stalled.await, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_prompt_home_lookup_is_snapshotted() {
        let patient = std::time::Duration::from_secs(10);
        assert_eq!(
            super::snapshot_home(patient, || Some("/home/b".into())).await,
            Some("/home/b".to_string())
        );
        assert_eq!(super::snapshot_home(patient, || None).await, None);
    }

    use super::*;
    fn yaml(s: &str) -> maknae_config::Value {
        maknae_config::load_str(s).unwrap()
    }
    #[test]
    fn only_a_set_prompt_max_bytes_is_explicit() {
        let set = yaml("prompt_max_bytes: 65536\n");
        assert_eq!(explicit_prompt_cap(Some(&set), 65_536), Some(65_536));
        let other = yaml("read_timeout_ms: 5000\n");
        assert_eq!(explicit_prompt_cap(Some(&other), 1_048_576), None);
        assert_eq!(explicit_prompt_cap(None, 1_048_576), None);
    }
    #[test]
    fn the_loops_cap_is_the_smaller_of_explicit_and_derived() {
        assert_eq!(loop_prompt_cap(128_000, None), 768_000);
        assert_eq!(loop_prompt_cap(128_000, Some(65_536)), 65_536);
        assert_eq!(loop_prompt_cap(1_537, Some(1_048_576)), 65_536);
    }
    #[test]
    fn forge_read_failures_name_the_server_and_the_remedy() {
        let status = |status| VaultError::VaultStatus {
            op: "read",
            status,
            hint: "",
        };
        assert_eq!(
            forge_read_failure("github.com", &status(404)),
            "no forge login is stored for github.com: run `maknae forge login github.com`, then retry"
        );
        assert!(
            forge_read_failure("github.com", &status(403)).contains("for github.com (HTTP 403)")
        );
        assert!(forge_read_failure("github.com", &status(403)).ends_with("run `maknae login`"));
        assert!(forge_read_failure("github.com", &status(500))
            .starts_with("reading your forge login for github.com from Vault failed: "));
    }

    #[tokio::test]
    async fn an_expired_login_reads_no_forge_token() {
        maknae_crypto::init().unwrap();
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let key = ForgeKeyContext {
            kv_mount: "maknae-kv",
            user_prefix: "maknae/users",
            username: "alice",
            seal_key: recipient.public_key(),
            expires_at: 100,
        };
        let never = |_: String| async { panic!("an expired login was read") };
        assert_eq!(
            forge_tokens(&key, &["github.com"], 100, never).await,
            Err(LOGIN_EXPIRED.to_string())
        );
        assert_eq!(
            forge_tokens(&key, &[], 100, never).await,
            Ok(ForgeTokens::default())
        );
    }

    const FORGE_768: &str = "sentinel-768.forge";

    fn own_place() -> OwnForgePlace<'static> {
        OwnForgePlace {
            kv_mount: "maknae-kv",
            user_prefix: "maknae/users",
            username: "alice",
        }
    }

    fn vault_status(status: u16) -> VaultError {
        VaultError::VaultStatus {
            op: "read",
            status,
            hint: "",
        }
    }

    fn secret(s: &str) -> MaknaeSecret {
        MaknaeSecret::new(zeroize::Zeroizing::new(s.into())).unwrap()
    }

    #[tokio::test]
    async fn a_persons_own_forge_token_is_their_wrapped_read_unwrapped() {
        let asked = std::sync::Mutex::new(Vec::new());
        let got = own_forge_token(
            &own_place(),
            FORGE_768,
            |path| {
                asked.lock().unwrap().push(path);
                async { Ok(wrapped("hvs.wrap-sentinel-768")) }
            },
            |wrapping: MaknaeSecret, expect: WrapExpectation| {
                assert_eq!(wrapping.expose(), "hvs.wrap-sentinel-768");
                assert_eq!(
                    expect.creation_path(),
                    "maknae-kv/data/maknae/users/alice/forges/sentinel-768.forge"
                );
                assert_eq!(expect.field(), maknae_vault::FORGE_TOKEN_FIELD);
                assert_eq!(expect.max_ttl(), maknae_vault::USER_KEY_WRAP_TTL);
                async { Ok(secret("sentinel-768-token")) }
            },
        )
        .await
        .unwrap();
        assert_eq!(got.expose(), "sentinel-768-token");
        assert_eq!(
            *asked.lock().unwrap(),
            ["maknae/users/alice/forges/sentinel-768.forge"]
        );
    }

    fn no_unwrap(
        _: MaknaeSecret,
        _: WrapExpectation,
    ) -> std::future::Ready<Result<MaknaeSecret, VaultError>> {
        panic!("a failed read was unwrapped")
    }

    #[tokio::test]
    async fn a_missing_forge_login_names_the_path_to_store_it_at() {
        let no_login = OwnCredentialError::NoLogin {
            server: FORGE_768.into(),
            path: "maknae-kv/maknae/users/alice/forges/sentinel-768.forge".into(),
        };
        let read_404 = |_| async { Err(vault_status(404)) };
        assert_eq!(
            own_forge_token(&own_place(), FORGE_768, read_404, no_unwrap)
                .await
                .unwrap_err(),
            no_login
        );
        let absent = |_, _| async {
            Err(VaultError::KvField {
                field: "token".into(),
                why: "absent",
            })
        };
        let read_ok = |_| async { Ok(wrapped("hvs.wrap-sentinel-768")) };
        assert_eq!(
            own_forge_token(&own_place(), FORGE_768, read_ok, absent)
                .await
                .unwrap_err(),
            no_login
        );
    }

    #[tokio::test]
    async fn a_refused_login_has_a_remedy_and_any_other_failure_is_unavailable() {
        let unavailable = |server: &str| OwnCredentialError::Unavailable {
            server: server.into(),
        };
        let never = |_: String| async { panic!("an unusable server was read") };
        for server in ["[::1]", "[2001:db8::1]:8443", "bad server"] {
            assert_eq!(
                own_forge_token(&own_place(), server, never, no_unwrap)
                    .await
                    .unwrap_err(),
                unavailable(server)
            );
        }
        let read_403 = |_| async { Err(vault_status(403)) };
        assert_eq!(
            own_forge_token(&own_place(), FORGE_768, read_403, no_unwrap)
                .await
                .unwrap_err(),
            OwnCredentialError::LoginRejected {
                server: FORGE_768.into()
            }
        );
        for status in [401, 500] {
            let read = |_| async move { Err(vault_status(status)) };
            assert_eq!(
                own_forge_token(&own_place(), FORGE_768, read, no_unwrap)
                    .await
                    .unwrap_err(),
                unavailable(FORGE_768),
                "{status}"
            );
        }
        let read_ok = |_| async { Ok(wrapped("hvs.wrap-sentinel-768")) };
        let refused = |_, _| async { Err(vault_status(403)) };
        assert_eq!(
            own_forge_token(&own_place(), FORGE_768, read_ok, refused)
                .await
                .unwrap_err(),
            unavailable(FORGE_768)
        );
        let bad_prefix = OwnForgePlace {
            user_prefix: "../x",
            ..own_place()
        };
        assert_eq!(
            own_forge_token(&bad_prefix, FORGE_768, never, no_unwrap)
                .await
                .unwrap_err(),
            unavailable(FORGE_768)
        );
    }

    #[test]
    fn each_own_forge_refusal_prints_exactly_one_line() {
        for (e, line) in [
            (
                OwnCredentialError::NoLogin {
                    server: FORGE_768.into(),
                    path: "maknae-kv/maknae/users/alice/forges/sentinel-768.forge".into(),
                },
                "maknae: no forge login for sentinel-768.forge; store your token at \
                 maknae-kv/maknae/users/alice/forges/sentinel-768.forge (field token)\n",
            ),
            (
                OwnCredentialError::Unavailable {
                    server: "[::1]".into(),
                },
                "maknae: the forge login for [::1] could not be read\n",
            ),
            (
                OwnCredentialError::LoginRejected {
                    server: FORGE_768.into(),
                },
                "maknae: your Vault login was refused reading the forge login for \
                 sentinel-768.forge; run `maknae login`\n",
            ),
        ] {
            let mut err = Vec::new();
            print_event(&LoopEvent::Diagnostic(e.to_string()), &mut err).unwrap();
            assert_eq!(String::from_utf8(err).unwrap(), line);
        }
    }

    const FULL_PATH: &str = "maknae-kv/data/maknae/users/alice/openai/personal";

    fn entry() -> maknae_config::UserProviderEntry {
        maknae_config::UserProviderEntry {
            label: "work".into(),
            provider: "openai".into(),
            model: "gpt-5.6-luna".into(),
            key_subpath: "openai/personal".into(),
            key_field: "api_key".into(),
            context_tokens: 128_000,
            output_tokens: Some(16_000),
            default: true,
        }
    }

    fn key<'a>(
        e: &'a maknae_config::UserProviderEntry,
        seal_key: &'a maknae_seal::SealPublicKey,
        kv_mount: &'a str,
    ) -> KeyContext<'a> {
        KeyContext {
            entry: e,
            kv_mount,
            user_prefix: "maknae/users",
            username: "alice",
            seal_key,
            expires_at: 10_000,
        }
    }

    fn wrapped(token: &str) -> maknae_vault::WrappedSecret {
        maknae_vault::WrappedSecret {
            token: maknae_io::MaknaeSecret::vault_token(zeroize::Zeroizing::new(token.into()))
                .unwrap(),
            ttl: std::time::Duration::from_secs(60),
            creation_path: FULL_PATH.into(),
            creation_time: "2026-10-02T00:00:00Z".into(),
        }
    }

    fn aad(
        conversation: &str,
        provider: &str,
        model: &str,
        path: &str,
        field: &str,
    ) -> maknae_seal::SealAad {
        maknae_seal::SealAad::new(&maknae_seal::SealContext {
            conversation,
            provider,
            model,
            expected_path: path,
            key_field: field,
        })
        .unwrap()
    }

    #[test]
    fn both_vault_key_locations_are_required_and_each_is_named() {
        assert_eq!(
            key_location(Some("maknae-kv"), Some("maknae/users")),
            Ok(("maknae-kv", "maknae/users"))
        );
        let kv = "vault.kv_mount is not set in your maknae.yaml: `sudo maknae enroll` writes it";
        assert_eq!(key_location(None, Some("maknae/users")).unwrap_err(), kv);
        assert_eq!(key_location(None, None).unwrap_err(), kv);
        assert_eq!(
            key_location(Some("maknae-kv"), None).unwrap_err(),
            "vault.user_prefix is not set in your maknae.yaml: `sudo maknae enroll` writes it"
        );
    }

    #[test]
    fn the_entry_is_the_default_or_the_named_label_and_no_entries_means_no_model_access() {
        let dir = std::path::Path::new("/home/alice/.maknae");
        let none = maknae_config::user_providers_from_document(&yaml("providers: []\n")).unwrap();
        let no_access =
            "no model access: no providers are defined in /home/alice/.maknae/providers.yaml";
        assert_eq!(choose_entry(&none, None, dir).unwrap_err(), no_access);
        assert_eq!(
            choose_entry(&none, Some("work"), dir).unwrap_err(),
            no_access
        );
        let two = maknae_config::user_providers_from_document(&yaml(
            "providers:\n\
             \x20 - label: work\n    provider: openai\n    model: gpt-5.6-luna\n\
             \x20   key: { subpath: openai/personal, field: api_key }\n\
             \x20   context_tokens: 128000\n    default: true\n\
             \x20 - label: home\n    provider: openai\n    model: gpt-5.6\n\
             \x20   key: { subpath: openai/home, field: api_key }\n\
             \x20   context_tokens: 128000\n",
        ))
        .unwrap();
        assert_eq!(choose_entry(&two, None, dir).unwrap().label, "work");
        assert_eq!(choose_entry(&two, Some("home"), dir).unwrap().label, "home");
        let unknown = choose_entry(&two, Some("nope"), dir).unwrap_err();
        assert!(unknown.contains("nope"), "{unknown}");
    }

    #[tokio::test]
    async fn a_turn_reads_the_wrapped_key_then_seals_it_to_exactly_this_request() {
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let e = entry();
        let k = key(&e, recipient.public_key(), "maknae-kv");
        let asked = std::sync::Mutex::new(Vec::new());
        let choice = turn_choice(&k, "c-153", 1_000, |path| {
            asked.lock().unwrap().push(path);
            async { Ok(wrapped("hvs.wrap-sentinel-153")) }
        })
        .await
        .unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            ["maknae/users/alice/openai/personal"]
        );
        assert_eq!(
            (
                choice.provider.as_str(),
                choice.model.as_str(),
                choice.key_subpath.as_str(),
                choice.key_field.as_str()
            ),
            ("openai", "gpt-5.6-luna", "openai/personal", "api_key")
        );
        let sealed = choice.sealed_key.as_bytes();
        let opened = maknae_seal::open(
            &recipient,
            &aad("c-153", "openai", "gpt-5.6-luna", FULL_PATH, "api_key"),
            sealed,
        )
        .unwrap();
        assert!(opened.as_slice() == b"hvs.wrap-sentinel-153");
        for (i, other) in [
            aad("c-154", "openai", "gpt-5.6-luna", FULL_PATH, "api_key"),
            aad("c-153", "anthropic", "gpt-5.6-luna", FULL_PATH, "api_key"),
            aad("c-153", "openai", "gpt-5.6", FULL_PATH, "api_key"),
            aad(
                "c-153",
                "openai",
                "gpt-5.6-luna",
                "maknae/users/alice/openai/personal",
                "api_key",
            ),
            aad(
                "c-153",
                "openai",
                "gpt-5.6-luna",
                "maknae-kv/data/maknae/users/bob/openai/personal",
                "api_key",
            ),
            aad("c-153", "openai", "gpt-5.6-luna", FULL_PATH, "org"),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                matches!(
                    maknae_seal::open(&recipient, other, sealed),
                    Err(maknae_seal::SealError::Open)
                ),
                "AAD row {i} opened"
            );
        }
    }

    #[tokio::test]
    async fn an_expired_login_stops_the_turn_before_vault_is_asked() {
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let e = entry();
        let k = key(&e, recipient.public_key(), "maknae-kv");
        let mut asked = 0;
        let got = turn_choice(&k, "c-153", 9_941, |_| {
            asked += 1;
            async { Ok(wrapped("hvs.wrap-sentinel-153")) }
        })
        .await;
        assert_eq!(got.unwrap_err(), LOGIN_EXPIRED);
        assert_eq!(asked, 0);
        assert_eq!(
            LOGIN_EXPIRED,
            "your Vault login expired: run `maknae login`"
        );
        assert_eq!(maknae_vault::TOKEN_EXPIRY_MARGIN.as_secs(), 60);
        assert!(!login_expired(10_000, 9_939));
        assert!(login_expired(10_000, 9_940));
        assert!(login_expired(10_000, 9_941));
        assert!(login_expired(10_000, 10_000));
        assert!(login_expired(10_000, 10_001));
    }

    #[tokio::test]
    async fn an_unformable_key_path_is_refused_before_vault_is_asked() {
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let e = entry();
        let long_mount = "k".repeat(1_000);
        let k = key(&e, recipient.public_key(), &long_mount);
        let mut asked = 0;
        let got = turn_choice(&k, "c-153", 1_000, |_| {
            asked += 1;
            async { Ok(wrapped("hvs.wrap-sentinel-153")) }
        })
        .await;
        assert_eq!(
            got.unwrap_err(),
            "provider entry work: its key's Vault path is not acceptable (check vault.kv_mount, vault.user_prefix and the entry's key subpath)"
        );
        assert_eq!(asked, 0);
    }

    #[tokio::test]
    async fn a_failed_key_read_is_named_and_never_shows_the_path_field_or_token() {
        use maknae_vault::VaultError;
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let e = entry();
        let k = key(&e, recipient.public_key(), "maknae-kv");
        let rows = [
            (
                VaultError::VaultStatus {
                    op: "wrapped KV read",
                    status: 403,
                    hint: "the token is expired or revoked (run `maknae login`), or the path is outside your grant",
                },
                "Vault refused to read the key for provider entry work (HTTP 403): the key is outside your Vault policy, or your login was revoked: run `maknae login`",
            ),
            (
                VaultError::VaultStatus {
                    op: "wrapped KV read",
                    status: 404,
                    hint: "no secret at this path",
                },
                "no key is stored in Vault for provider entry work: store it, then retry",
            ),
            (
                VaultError::VaultTransport {
                    op: "wrapped KV read",
                    detail: "connection refused".into(),
                },
                "reading the key for provider entry work from Vault failed: Vault wrapped KV read failed: connection refused",
            ),
            (
                VaultError::WrapMismatch(maknae_vault::WrapMismatch::CreationPath),
                "reading the key for provider entry work from Vault failed: wrapping token refused: the token wraps a different path than this request names",
            ),
        ];
        for (failure, want) in rows {
            let got = turn_choice(&k, "c-153", 1_000, |_| async move { Err(failure) })
                .await
                .unwrap_err();
            assert_eq!(got, want);
            for secret in [
                "openai/personal",
                "api_key",
                "alice",
                "maknae/users",
                "maknae-kv",
                "hvs.",
            ] {
                assert!(!got.contains(secret), "{secret} in {got}");
            }
        }
    }

    #[test]
    fn the_published_seal_key_must_parse_and_a_token_copy_is_the_same_token() {
        let k = maknae_seal::SealPrivateKey::generate().unwrap();
        assert!(seal_key_from(&k.public_key().to_pem()).unwrap() == *k.public_key());
        assert_eq!(
            seal_key_from("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").unwrap_err(),
            "the Egress Daemon public key published on this host is not usable (the sealing public key is not a canonical P-384 SubjectPublicKeyInfo PEM): ask your administrator to run `sudo maknae enroll`"
        );
        let t = MaknaeSecret::vault_token(zeroize::Zeroizing::new("hvs.copy-153".into())).unwrap();
        assert!(token_copy(&t).unwrap().expose() == "hvs.copy-153");
    }

    #[test]
    fn an_unavailable_egress_says_so_and_that_nothing_was_sent() {
        let b = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 4,
        };
        assert_eq!(
            stop_line(Some(&StopReason::EgressUnavailable), &b),
            "stopped: the model service is at capacity or restarting, and nothing was sent to the provider: try again in a moment"
        );
    }

    #[test]
    fn an_unauthorized_prompt_prints_one_line_that_names_what_to_check_and_nothing_else() {
        assert_eq!(
            PROMPT_REFUSED,
            "the kernel refused the exchange — whether the prompt reached the provider is in the host's audit trail (ask your administrator); if it did not, check that your providers.yaml names a provider and model your administrator has authorized for your role and the key subpath and field of your own Vault secret, that your maknae.yaml vault block matches the host's, and that your login is current (maknae login)"
        );
        let b = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 4,
        };
        assert_eq!(
            stop_line(Some(&StopReason::PromptRefused), &b),
            format!("stopped: {PROMPT_REFUSED}")
        );
    }

    #[tokio::test]
    async fn the_sealed_key_opens_under_the_creation_path_the_egress_daemon_expects() {
        let secret_path =
            maknae_config::user_key_path("maknae/users", "alice", "openai/personal").unwrap();
        let expect = maknae_vault::WrapExpectation::new(
            "maknae-kv",
            &secret_path,
            "api_key",
            maknae_vault::USER_KEY_WRAP_TTL,
        )
        .unwrap();
        assert_eq!(
            maknae_vault::kv_data_path("maknae-kv", &secret_path)
                .unwrap()
                .as_str(),
            expect.creation_path()
        );
        assert_eq!(expect.creation_path(), FULL_PATH);
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let e = entry();
        let k = key(&e, recipient.public_key(), "maknae-kv");
        let choice = turn_choice(&k, "c-153", 1_000, |_| async {
            Ok(wrapped("hvs.wrap-sentinel-153"))
        })
        .await
        .unwrap();
        let p = maknae_vault::aad_parts(&expect, "c-153", "openai", "gpt-5.6-luna");
        let egress = aad(
            p.conversation,
            p.provider,
            p.model,
            p.expected_path,
            p.key_field,
        );
        let opened = maknae_seal::open(&recipient, &egress, choice.sealed_key.as_bytes()).unwrap();
        assert!(opened.as_slice() == b"hvs.wrap-sentinel-153");
    }
    #[test]
    fn the_warning_and_stop_lines_are_exact() {
        assert_eq!(
            warning_line(&Notice {
                percent: 82,
                tokens: 104_960,
                budget: 128_000,
                estimated: false
            }),
            "warning: this conversation is at 82% of the declared context budget (104,960 of 128,000 tokens)"
        );
        assert_eq!(
            warning_line(&Notice {
                percent: 80,
                tokens: 800,
                budget: 1_000,
                estimated: true
            }),
            "warning: this conversation is at 80% of the declared context budget (800 of 1,000 tokens) — estimated from bytes; the provider has not reported usage"
        );
        assert_eq!(thousands(16_777_216), "16,777,216");
        assert_eq!(thousands(999), "999");
        let b = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 4,
        };
        assert_eq!(
            stop_line(Some(&StopReason::ContextBudget), &b),
            "stopped: the conversation has reached the declared context budget; compaction arrives with #171"
        );
        assert_eq!(
            stop_line(Some(&StopReason::StepBudget), &b),
            "stopped: the step budget (8) was spent without an answer"
        );
        assert_eq!(
            stop_line(Some(&StopReason::Stopped), &b),
            "stopped: the loop was asked to stop, and any tool it launched was stopped"
        );
        assert_eq!(
            stop_line(Some(&StopReason::NothingPending), &b),
            "stopped: there was no prompt to answer"
        );
        assert_eq!(
            stop_line(Some(&StopReason::TooManyToolCalls(5)), &b),
            "stopped: the model asked for 5 tools in one step (cap 4)"
        );
        assert_eq!(stop_line(None, &b), "stopped");
    }
    #[test]
    fn agent_section_defaults_and_bounds() {
        let none = agent_from_section(None).unwrap();
        assert_eq!((none.max_steps, none.max_tool_calls_per_step), (8, 4));
        let c =
            agent_from_section(Some(&yaml("max_steps: 3\nmax_tool_calls_per_step: 1\n"))).unwrap();
        assert_eq!((c.max_steps, c.max_tool_calls_per_step), (3, 1));
        // The UPPER bound at its own boundary, both keys: every other row sits
        // strictly inside or far outside it, so without these an `<=` → `<`
        // mutant on either ceiling survives.
        let top = agent_from_section(Some(&yaml("max_steps: 64\nmax_tool_calls_per_step: 16\n")))
            .unwrap();
        assert_eq!((top.max_steps, top.max_tool_calls_per_step), (64, 16));
        assert!(
            agent_from_section(Some(&yaml("max_tool_calls_per_step: 17\n"))).is_err(),
            "one past the tool-call ceiling (16)"
        );
        assert!(
            agent_from_section(Some(&yaml("max_steps: 0\n"))).is_err(),
            "zero steps is not a loop"
        );
        assert!(
            agent_from_section(Some(&yaml("max_steps: 1000\n"))).is_err(),
            "bounded above (64)"
        );
        assert!(
            agent_from_section(Some(&yaml("max_stepz: 3\n"))).is_err(),
            "closed vocabulary (#210)"
        );
        assert!(
            agent_from_section(Some(&yaml("disabled"))).is_err(),
            "a non-map section fails closed"
        );
        // The actual case: a BARE `agent:` key reaches this function as
        // `Some(&Value::Null)` (loader assembles sections as (key, val) pairs
        // from the root map). Loud, not silently defaulted.
        assert!(
            agent_from_section(Some(&maknae_config::Value::Null)).is_err(),
            "a bare `agent:` key fails closed"
        );
    }
    #[test]
    fn every_reply_defect_has_a_distinct_line_that_never_blames_authorization() {
        let b = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 4,
        };
        let mut seen = std::collections::HashSet::new();
        for d in maknae_proto::ReplyDefect::ALL {
            let line = stop_line(Some(&StopReason::ReplyUnusable(d)), &b);
            assert!(line.starts_with("stopped: "), "{line}");
            assert!(!line.contains("authorized"), "{d:?}: {line}");
            assert!(!line.contains(PROMPT_REFUSED), "{d:?}");
            assert!(seen.insert(line), "{d:?} shares its line");
        }
        let line = |d| stop_line(Some(&StopReason::ReplyUnusable(d)), &b);
        assert!(line(maknae_proto::ReplyDefect::TokenLimit).contains("output_tokens"));
        assert!(line(maknae_proto::ReplyDefect::ProviderAuth).contains("Vault secret"));
    }
    mod printer {
        use super::*;
        use maknae_agent::drive::Outcome;
        use maknae_agent::plane::{PlaneError, ReadBasis, ReadOutcome, WriteOutcome};
        use maknae_agent::session::Session;
        use maknae_proto::Turn;
        use maknae_proto::{ContentBlock, PromptReply, ProposedToolCall, SecretText};
        use std::collections::VecDeque;

        const ARMING: &str = "maknae: cannot prepare filesystem operation: x";
        const ATTEMPT: &str = "mutation stopped: OsRefused; 0 effect(s) reported";

        fn reply(text: Option<&str>, calls: &[(&str, &str)]) -> PromptReply {
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: text
                    .map(|t| {
                        vec![ContentBlock::Text {
                            text: SecretText::from(zeroize::Zeroizing::new(t.into())),
                        }]
                    })
                    .unwrap_or_default(),
                tool_calls: calls
                    .iter()
                    .map(|(id, path)| ProposedToolCall {
                        form: None,
                        name: "write_file".into(),
                        call_id: (*id).into(),
                        arguments: SecretText::from(zeroize::Zeroizing::new(format!(
                            r#"{{"path":"{path}","content":"x"}}"#
                        ))),
                        refused: None,
                    })
                    .collect(),
                usage: None,
            }
        }

        struct Fake {
            replies: VecDeque<PromptReply>,
            write_diags: VecDeque<&'static str>,
            queued: Vec<String>,
            prompts: usize,
            writes: usize,
            closes: Vec<String>,
            unseen: Option<maknae_proto::BoardUnseen>,
        }
        const KERNEL_ID: &str = "0123456789abcdef0123456789abcdef";
        impl Plane for Fake {
            async fn tool_forms(
                &mut self,
                _: &str,
                _: Option<&str>,
            ) -> maknae_agent::plane::ToolFormsOutcome {
                maknae_agent::plane::ToolFormsOutcome::Unavailable
            }
            async fn web_fetch(
                &mut self,
                _: &str,
                _: &str,
                _: &std::sync::atomic::AtomicBool,
            ) -> maknae_agent::plane::WebOutcome {
                maknae_agent::plane::WebOutcome::Unavailable
            }
            async fn web_search(
                &mut self,
                _: &str,
                _: &str,
                _: &std::sync::atomic::AtomicBool,
            ) -> maknae_agent::plane::WebOutcome {
                maknae_agent::plane::WebOutcome::Unavailable
            }
            async fn is_configured(&mut self, _: &str) -> bool {
                false
            }
            async fn configured(
                &mut self,
                _: &str,
                _: Option<&std::path::Path>,
                _: &std::sync::atomic::AtomicBool,
                _: maknae_agent::call::ConfiguredCall,
            ) -> maknae_agent::plane::ConfiguredOutcome {
                maknae_agent::plane::ConfiguredOutcome::NotAvailable
            }
            async fn open(
                &mut self,
                _: &std::path::Path,
                _: &maknae_agent::plane::OpenScope,
            ) -> Result<maknae_agent::plane::Opened, PlaneError> {
                Ok(maknae_agent::plane::Opened {
                    id: maknae_proto::ConversationId::parse(KERNEL_ID).unwrap(),
                    bindings: Vec::new(),
                })
            }
            async fn close(
                &mut self,
                c: &maknae_proto::ConversationId,
            ) -> Result<maknae_proto::ConversationView, PlaneError> {
                self.closes.push(c.as_str().into());
                Err(PlaneError::Transport("daemon gone".into()))
            }
            async fn prompt(
                &mut self,
                _c: &str,
                _t: &[Turn],
            ) -> Result<maknae_proto::PromptReply, PlaneError> {
                self.prompts += 1;
                Ok(self.replies.pop_front().expect("script exhausted"))
            }
            async fn read(
                &mut self,
                _c: &str,
                _p: &str,
                _page: maknae_proto::PageRequest,
            ) -> ReadOutcome {
                ReadOutcome::Unavailable
            }
            async fn write(
                &mut self,
                _c: &str,
                _p: &str,
                _b: &[u8],
                _b2: ReadBasis,
            ) -> WriteOutcome {
                self.writes += 1;
                if let Some(d) = self.write_diags.pop_front() {
                    self.queued.push(d.into());
                }
                WriteOutcome::Applied(None)
            }
            async fn list(
                &mut self,
                _c: &str,
                _p: &str,
                _a: Option<&str>,
            ) -> maknae_agent::plane::ListOutcome {
                maknae_agent::plane::ListOutcome::Unavailable
            }
            async fn stat(&mut self, _c: &str, _p: &str) -> maknae_agent::plane::StatOutcome {
                maknae_agent::plane::StatOutcome::Unavailable
            }
            async fn mkdir(&mut self, _c: &str, _p: &str) -> maknae_agent::plane::MkdirOutcome {
                maknae_agent::plane::MkdirOutcome::Unavailable
            }
            async fn delete(
                &mut self,
                _c: &str,
                _p: &str,
                _r: bool,
            ) -> maknae_agent::plane::DeleteOutcome {
                maknae_agent::plane::DeleteOutcome::Unavailable
            }
            fn take_diagnostics(&mut self) -> Vec<String> {
                std::mem::take(&mut self.queued)
            }
            fn take_board_unseen(&mut self) -> Option<maknae_proto::BoardUnseen> {
                self.unseen.take()
            }
        }
        fn fake(replies: Vec<PromptReply>) -> Fake {
            Fake {
                replies: replies.into(),
                write_diags: VecDeque::new(),
                queued: vec![],
                prompts: 0,
                writes: 0,
                closes: vec![],
                unseen: None,
            }
        }
        fn budget() -> Budget {
            Budget {
                max_steps: 8,
                max_tool_calls_per_step: 4,
            }
        }
        fn unmetered() -> ContextBudget {
            ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap()
        }

        async fn host(
            mut session: Session,
            plane: &mut Fake,
        ) -> (Vec<u8>, Vec<u8>, std::io::Result<u8>) {
            let (mut out, mut err) = (vec![], vec![]);
            let code = match drive_to(&mut session, plane, &mut err).await {
                Ok(outcome) => print_end(&outcome, &session.budget(), &mut out, &mut err),
                Err(e) => Err(e),
            };
            (out, err, code)
        }

        #[tokio::test]
        async fn the_agent_printer_is_byte_identical() {
            let (out, err, code) = host(
                Session::new("c", "q", budget(), unmetered(), None),
                &mut fake(vec![reply(Some("ok"), &[])]),
            )
            .await;
            assert_eq!((out, err, code.unwrap()), (b"ok\n".to_vec(), vec![], 0));

            let (out, err, code) = host(
                Session::new(
                    "c",
                    &"q".repeat(2_700),
                    budget(),
                    ContextBudget::new(4_408, None).unwrap(),
                    None,
                ),
                &mut fake(vec![reply(Some("ok"), &[])]),
            )
            .await;
            let notice = Notice {
                percent: 99,
                tokens: 4_387,
                budget: 4_408,
                estimated: true,
            };
            assert_eq!(out, b"ok\n");
            assert_eq!(
                String::from_utf8(err).unwrap(),
                format!("{}\n", warning_line(&notice))
            );
            assert_eq!(code.unwrap(), 0);

            let b = budget();
            let every = [
                StopReason::StepBudget,
                StopReason::TooManyToolCalls(5),
                StopReason::FrameBound,
                StopReason::PromptRefused,
                StopReason::PromptMalformed,
                StopReason::ReplyUnusable(maknae_proto::ReplyDefect::Empty),
                StopReason::EgressUnavailable,
                StopReason::Transport("t".into()),
                StopReason::ContextBudget,
                StopReason::Stopped,
                StopReason::NothingPending,
            ];
            for r in &every {
                match r {
                    StopReason::StepBudget
                    | StopReason::TooManyToolCalls(_)
                    | StopReason::FrameBound
                    | StopReason::PromptRefused
                    | StopReason::PromptMalformed
                    | StopReason::ReplyUnusable(_)
                    | StopReason::EgressUnavailable
                    | StopReason::Transport(_)
                    | StopReason::ContextBudget
                    | StopReason::Stopped
                    | StopReason::NothingPending => {}
                }
                let (mut out, mut err) = (vec![], vec![]);
                let outcome = Outcome {
                    answer: None,
                    stopped: Some(r.clone()),
                    steps_used: 0,
                };
                assert_eq!(print_end(&outcome, &b, &mut out, &mut err).unwrap(), 2);
                assert!(out.is_empty());
                assert_eq!(
                    String::from_utf8(err).unwrap(),
                    format!("maknae: {}\n", stop_line(Some(r), &b))
                );
            }
        }

        #[test]
        fn a_protected_tool_call_prints_the_cli_line_to_the_user() {
            let mut err = vec![];
            print_event(
                &LoopEvent::Protected {
                    path: "/home/u/.ssh/id_rsa".into(),
                    by: maknae_agent::plane::ProtectedBy {
                        list: maknae_proto::HOST_SENSITIVE_LIST.into(),
                        entry: "~/.ssh/**".into(),
                    },
                },
                &mut err,
            )
            .unwrap();
            assert_eq!(
                String::from_utf8(err).unwrap(),
                "maknae: /home/u/.ssh/id_rsa is protected by /etc/maknae/sensitive.yaml (~/.ssh/**). Maknae will not touch it; run this outside Maknae.\n"
            );
        }

        #[test]
        fn the_agent_printer_matches_literal_bytes() {
            let b = budget();
            for (r, want) in [
                (
                    StopReason::StepBudget,
                    "maknae: stopped: the step budget (8) was spent without an answer\n",
                ),
                (
                    StopReason::TooManyToolCalls(5),
                    "maknae: stopped: the model asked for 5 tools in one step (cap 4)\n",
                ),
            ] {
                let (mut out, mut err) = (vec![], vec![]);
                let outcome = Outcome {
                    answer: None,
                    stopped: Some(r),
                    steps_used: 0,
                };
                assert_eq!(print_end(&outcome, &b, &mut out, &mut err).unwrap(), 2);
                assert_eq!(String::from_utf8(err).unwrap(), want);
            }
        }

        #[tokio::test]
        async fn the_agent_printer_interleaves_diagnostics_in_todays_order() {
            let mut p = fake(vec![
                reply(None, &[("c1", "/w/a")]),
                reply(None, &[("c2", "/w/b")]),
                reply(None, &[("c3", "/w/c")]),
            ]);
            p.write_diags = VecDeque::from([ARMING, ATTEMPT]);
            let b = Budget {
                max_steps: 3,
                max_tool_calls_per_step: 4,
            };
            let (out, err, code) = host(
                Session::new(
                    "c",
                    &"q".repeat(1_700),
                    b,
                    ContextBudget::new(4_408, None).unwrap(),
                    None,
                ),
                &mut p,
            )
            .await;
            assert!(out.is_empty());
            assert_eq!(code.unwrap(), 2);
            let err = String::from_utf8(err).unwrap();
            let lines: Vec<&str> = err.lines().collect();
            assert_eq!(lines.len(), 4, "{err}");
            assert!(lines[0].starts_with("warning: "), "{err}");
            assert_eq!(lines[1], ARMING);
            assert_eq!(lines[2], ATTEMPT);
            assert_eq!(
                lines[3],
                format!("maknae: {}", stop_line(Some(&StopReason::StepBudget), &b))
            );
            assert!(err.ends_with('\n'));
        }

        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        #[tokio::test]
        async fn a_closed_stderr_keeps_the_sessions_exit_code() {
            let mut p = fake(vec![reply(None, &[("c1", "/w/a")])]);
            let b = Budget {
                max_steps: 1,
                max_tool_calls_per_step: 4,
            };
            let mut session = Session::new("c", "q", b, unmetered(), None);
            let outcome = drive_to(&mut session, &mut p, &mut Broken).await;
            assert_eq!(
                outcome.as_ref().map(|o| o.stopped.clone()).ok(),
                Some(Some(StopReason::StepBudget))
            );
            let mut out = vec![];
            assert_eq!(finish(outcome, &b, None, &mut out, &mut Broken), Ok(2));
            assert!(out.is_empty());

            let mut p = fake(vec![reply(Some("ok"), &[])]);
            let mut session = Session::new("c", "q", budget(), unmetered(), None);
            let outcome = drive_to(&mut session, &mut p, &mut Broken).await;
            let mut out = vec![];
            assert_eq!(
                finish(outcome, &budget(), None, &mut out, &mut Broken),
                Ok(0)
            );
            assert_eq!(out, b"ok\n");
        }

        #[tokio::test]
        async fn a_one_shot_prints_the_count_on_stderr_after_the_answer() {
            let mut p = fake(vec![reply(Some("the answer"), &[])]);
            p.unseen = Some(maknae_proto::BoardUnseen::Over);
            let mut session = Session::new("c", "q", budget(), unmetered(), None);
            let (mut out, mut err) = (vec![], vec![]);
            let outcome = drive_to(&mut session, &mut p, &mut err).await;
            let unseen = p.take_board_unseen();
            assert_eq!(
                finish(outcome, &budget(), unseen, &mut out, &mut err),
                Ok(0)
            );
            assert_eq!(out, b"the answer\n");
            let err = String::from_utf8(err).unwrap();
            assert!(
                err.ends_with("board: 32+ unseen posts; run maknae board --new\n"),
                "{err:?}"
            );
            assert_eq!(err.matches("unseen").count(), 1, "{err:?}");

            let mut p = fake(vec![reply(Some("the answer"), &[])]);
            let mut session = Session::new("c", "q", budget(), unmetered(), None);
            let (mut out, mut err) = (vec![], vec![]);
            let outcome = drive_to(&mut session, &mut p, &mut err).await;
            let unseen = p.take_board_unseen();
            assert_eq!(
                finish(outcome, &budget(), unseen, &mut out, &mut err),
                Ok(0)
            );
            assert_eq!(out, b"the answer\n");
            assert!(err.is_empty(), "{:?}", String::from_utf8_lossy(&err));
        }

        #[tokio::test]
        async fn a_failed_notice_print_sends_no_prompt() {
            let mut p = fake(vec![reply(None, &[("c1", "/w/a"), ("c2", "/w/b")])]);
            let mut session = Session::new(
                "c",
                &"q".repeat(1_800),
                budget(),
                ContextBudget::new(4_408, None).unwrap(),
                None,
            );
            match drive_to(&mut session, &mut p, &mut Broken).await {
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe),
                Ok(_) => panic!("a failed print must surface as an error"),
            }
            assert_eq!((p.prompts, p.writes), (0, 0));
        }

        #[tokio::test]
        async fn a_stderr_write_error_stops_the_loop() {
            let mut p = fake(vec![
                reply(None, &[("c1", "/w/a")]),
                reply(None, &[("c2", "/w/b")]),
                reply(None, &[("c3", "/w/c")]),
                reply(Some("done"), &[]),
            ]);
            p.write_diags = VecDeque::from([ARMING, ARMING, ARMING]);
            let mut session = Session::new("c", "q", budget(), unmetered(), None);
            match drive_to(&mut session, &mut p, &mut Broken).await {
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe),
                Ok(_) => panic!("a failed print must surface as an error"),
            }
            assert_eq!(
                (p.prompts, p.writes),
                (1, 1),
                "nothing ran after the failed print"
            );
        }

        #[tokio::test]
        async fn an_opened_conversation_is_closed_when_the_print_fails_and_when_it_answers() {
            async fn open(p: &mut Fake) -> Result<Session, PlaneError> {
                Session::open(
                    p,
                    std::path::Path::new("/w"),
                    &maknae_agent::plane::OpenScope::default(),
                    "q",
                    budget(),
                    unmetered(),
                    None,
                )
                .await
            }
            let mut p = fake(vec![
                reply(None, &[("c1", "/w/a")]),
                reply(Some("done"), &[]),
            ]);
            p.write_diags = VecDeque::from([ARMING]);
            let mut session = open(&mut p).await.unwrap();
            let never = std::future::pending::<i32>();
            let ended = converse_to(&mut session, &mut p, never, || async {}, &mut Broken).await;
            assert_eq!(ended.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(p.closes, vec![KERNEL_ID.to_string()]);

            let mut p = fake(vec![reply(Some("done"), &[])]);
            let mut session = open(&mut p).await.unwrap();
            let never = std::future::pending::<i32>();
            let (ended, closed) =
                converse_to(&mut session, &mut p, never, || async {}, &mut Vec::new())
                    .await
                    .unwrap();
            assert_eq!(p.closes, vec![KERNEL_ID.to_string()]);
            assert!(matches!(
                ended,
                Ended::Ran(Outcome {
                    answer: Some(_),
                    ..
                })
            ));
            assert_eq!(
                close_line(&closed, KERNEL_ID).unwrap(),
                format!("maknae: conversation {KERNEL_ID} was not closed (daemon gone); the kernel closes it at your next session.new or session.list once it has been idle 24 hours")
            );
        }
    }

    #[test]
    fn a_conversation_left_open_is_named_with_its_backstop() {
        let id = "0123456789abcdef0123456789abcdef";
        let view = maknae_proto::ConversationView {
            conversation: maknae_proto::ConversationId::parse(id).unwrap(),
            cwd: "/w".into(),
            opened_at: 1,
            last_active: 2,
            turns: 0,
            bytes: 0,
            chain_head: "h".into(),
            bindings: Vec::new(),
        };
        assert_eq!(close_line(&Closed::Closed(view), id), None);
        assert_eq!(close_line(&Closed::NotOpened, id), None);
        let tail = "; the kernel closes it at your next session.new or session.list once it has been idle 24 hours";
        for (closed, why) in [
            (
                Closed::Failed(PlaneError::Refused),
                "the kernel refused the close".to_string(),
            ),
            (
                Closed::Failed(PlaneError::Transport("reset".into())),
                "reset".to_string(),
            ),
            (
                Closed::Failed(PlaneError::Declined {
                    code: maknae_proto::ProtoErrCode::Internal,
                    reason: "store unavailable".into(),
                }),
                "store unavailable".to_string(),
            ),
            (
                Closed::Failed(PlaneError::Unavailable),
                "Unavailable".to_string(),
            ),
        ] {
            assert_eq!(
                close_line(&closed, id),
                Some(format!(
                    "maknae: conversation {id} was not closed ({why}){tail}"
                ))
            );
        }
        assert_eq!(
            close_line(&Closed::TimedOut, id),
            Some(format!(
                "maknae: whether conversation {id} was closed is unknown (no answer within 5 s); if it was not, the kernel closes it at your next session.new or session.list once it has been idle 24 hours"
            ))
        );
    }

    #[test]
    fn a_refused_open_names_the_cwd_and_what_it_needs() {
        let cwd = std::path::Path::new("/home/a/w");
        assert_eq!(
            open_failure(&PlaneError::Refused, cwd),
            "the kernel refused to open a conversation in /home/a/w: your role must hold session.new, and the working directory must be one you can open; the reason is in the host's audit trail (ask your administrator)"
        );
        assert_eq!(
            open_failure(
                &PlaneError::Declined {
                    code: maknae_proto::ProtoErrCode::TooLarge,
                    reason: "too many active conversations".into(),
                },
                cwd
            ),
            "the kernel did not open a conversation: too many active conversations"
        );
        assert_eq!(
            open_failure(&PlaneError::Transport("reset".into()), cwd),
            "could not open a conversation: reset"
        );
        assert_eq!(
            open_failure(&PlaneError::Unavailable, cwd),
            "could not open a conversation: Unavailable"
        );
    }

    #[test]
    fn an_interrupt_exits_with_128_plus_the_signal() {
        assert_eq!(interrupted_status(2), 130);
        assert_eq!(interrupted_status(15), 143);
        assert_eq!(interrupted_status(200), u8::MAX);
    }

    struct Hanging {
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl Plane for Hanging {
        async fn tool_forms(
            &mut self,
            _: &str,
            _: Option<&str>,
        ) -> maknae_agent::plane::ToolFormsOutcome {
            maknae_agent::plane::ToolFormsOutcome::Unavailable
        }
        async fn web_fetch(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> maknae_agent::plane::WebOutcome {
            maknae_agent::plane::WebOutcome::Unavailable
        }
        async fn web_search(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> maknae_agent::plane::WebOutcome {
            maknae_agent::plane::WebOutcome::Unavailable
        }
        async fn is_configured(&mut self, _: &str) -> bool {
            false
        }
        async fn configured(
            &mut self,
            _: &str,
            _: Option<&std::path::Path>,
            _: &std::sync::atomic::AtomicBool,
            _: maknae_agent::call::ConfiguredCall,
        ) -> maknae_agent::plane::ConfiguredOutcome {
            maknae_agent::plane::ConfiguredOutcome::NotAvailable
        }
        async fn open(
            &mut self,
            _: &std::path::Path,
            _: &maknae_agent::plane::OpenScope,
        ) -> Result<maknae_agent::plane::Opened, PlaneError> {
            Ok(maknae_agent::plane::Opened {
                id: maknae_proto::ConversationId::parse(&"b".repeat(32)).unwrap(),
                bindings: Vec::new(),
            })
        }
        async fn close(
            &mut self,
            _: &maknae_proto::ConversationId,
        ) -> Result<maknae_proto::ConversationView, PlaneError> {
            self.closes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        }
        async fn prompt(
            &mut self,
            _: &str,
            _: &[maknae_proto::Turn],
        ) -> Result<maknae_proto::PromptReply, PlaneError> {
            std::future::pending().await
        }
        async fn read(
            &mut self,
            _: &str,
            _: &str,
            _: maknae_proto::PageRequest,
        ) -> maknae_agent::plane::ReadOutcome {
            std::future::pending().await
        }
        async fn write(
            &mut self,
            _: &str,
            _: &str,
            _: &[u8],
            _: maknae_agent::plane::ReadBasis,
        ) -> maknae_agent::plane::WriteOutcome {
            std::future::pending().await
        }
        async fn list(
            &mut self,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> maknae_agent::plane::ListOutcome {
            std::future::pending().await
        }
        async fn stat(&mut self, _: &str, _: &str) -> maknae_agent::plane::StatOutcome {
            std::future::pending().await
        }
        async fn mkdir(&mut self, _: &str, _: &str) -> maknae_agent::plane::MkdirOutcome {
            std::future::pending().await
        }
        async fn delete(
            &mut self,
            _: &str,
            _: &str,
            _: bool,
        ) -> maknae_agent::plane::DeleteOutcome {
            std::future::pending().await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(
        clippy::await_holding_lock,
        reason = "it signals the whole test process, so it runs alone with the screen tests"
    )]
    async fn a_second_signal_during_the_close_exits_at_once_with_its_status() {
        use nix::sys::signal::{kill, Signal};
        use nix::unistd::Pid;
        let _one = crate::screen::testing::one_session();
        let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut plane = Hanging {
            closes: std::sync::Arc::clone(&closes),
        };
        let budget = Budget {
            max_steps: 2,
            max_tool_calls_per_step: 1,
        };
        let context = ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap();
        let mut session = Session::open(
            &mut plane,
            Path::new("/w"),
            &Default::default(),
            "q",
            budget,
            context,
            None,
        )
        .await
        .unwrap();
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<u8>();
        let mut signals = Signals::register();
        let conversing = async move {
            let deadline = armed_deadline(
                move |code| {
                    let _ = exit_tx.send(code);
                },
                std::time::Duration::from_secs(3600),
            );
            converse_to(
                &mut session,
                &mut plane,
                signals.next(),
                deadline,
                &mut Vec::new(),
            )
            .await
        };
        let started = std::sync::Arc::clone(&closes);
        let driver = async {
            tokio::task::yield_now().await;
            kill(Pid::this(), Signal::SIGINT).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while started.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the first signal did not start the close");
            let mut exit_rx = exit_rx;
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    kill(Pid::this(), Signal::SIGTERM).unwrap();
                    tokio::select! {
                        code = &mut exit_rx => return code.unwrap(),
                        () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                }
            })
            .await
            .expect("the second signal did not exit")
        };
        tokio::select! {
            code = driver => assert_eq!(code, 143),
            ended = conversing => panic!("the close cannot finish: {:?}", ended.map(|(_, c)| c)),
        }
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
