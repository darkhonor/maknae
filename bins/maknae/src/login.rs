use crate::stderr::errln;
use crate::tty::{read_password, stdin_is_terminal, PromptError};
use maknae_io::program::Program;
use maknae_io::MaknaeSecret;
use maknae_loop::reconnect::{
    person_helper_socket, CommandStart, ReconnectingLauncher, StartHelper,
};
use maknae_vault::{
    check_vault_addr, custody_for_store, custody_label, erase_user_token, observe_systemd_creds,
    read_user_token, store_user_token, userpass_username_is_acceptable, vault_config_from_document,
    StoredToken, SystemdCreds, UserAuth, VaultApi, VaultConfig, VaultError, MAX_USERNAME_BYTES,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const INTERRUPTED: u8 = 130;

enum Failure {
    Interrupted,
    Refused(String),
}

impl From<String> for Failure {
    fn from(m: String) -> Self {
        Failure::Refused(m)
    }
}

struct Session {
    dir: PathBuf,
    api: VaultApi,
    auth: UserAuth,
}

pub(crate) fn local_username() -> Result<String, String> {
    let uid = nix::unistd::geteuid();
    let user = maknae_io::user_by_uid(uid.as_raw())
        .map_err(|e| format!("cannot look up uid {uid}: {e}"))?
        .ok_or_else(|| format!("uid {uid} has no account name"))?;
    userpass_username_is_acceptable(&user.name).map_err(|why| {
        format!(
            "your account name {:?} {why}; maknae needs 1-{MAX_USERNAME_BYTES} bytes of \
             [a-z0-9._-] starting and ending with [a-z0-9_]",
            user.name
        )
    })?;
    Ok(user.name)
}

fn session() -> Result<Session, String> {
    maknae_crypto::init().map_err(|e| maknae_vault::crypto_refusal_message(&e))?;
    let dir = crate::cli::resolve_config_dir();
    let doc = maknae_config::load_config(&dir, &crate::cli::cli_config_specs())
        .map_err(|e| e.to_string())?;
    let vault = vault_config_from_document(&doc).map_err(|e| e.to_string())?;
    let auth = vault.user_auth.resolve().map_err(|e| e.to_string())?;
    let api = vault_api(&dir, &vault)?;
    Ok(Session { dir, api, auth })
}

fn vault_api(dir: &Path, vault: &VaultConfig) -> Result<VaultApi, String> {
    VaultApi::new(&vault.addr, &dir.join("tls").join("vault-ca.crt")).map_err(|e| e.to_string())
}

pub(crate) struct UserSession {
    pub(crate) api: VaultApi,
    pub(crate) token: MaknaeSecret,
    pub(crate) expires_at: u64,
}

pub(crate) fn usable_token(
    read: Result<StoredToken, VaultError>,
    vault_addr: &str,
    now: u64,
) -> Result<(MaknaeSecret, u64), String> {
    let stored = read.map_err(|e| match e {
        VaultError::TokenStore(_) => format!("{e}: run `maknae login`"),
        other => other.to_string(),
    })?;
    let expires_at = stored.expires_at();
    let token = stored
        .usable_at(vault_addr, now)
        .map_err(|e| e.to_string())?;
    Ok((token, expires_at))
}

pub(crate) fn user_session(
    doc: &maknae_config::Document,
    dir: &Path,
) -> Result<UserSession, String> {
    let vault = vault_config_from_document(doc).map_err(|e| e.to_string())?;
    let api = vault_api(dir, &vault)?;
    let (token, expires_at) = usable_token(
        read_user_token(dir),
        api.vault_addr(),
        maknae_io::now_unix()?,
    )?;
    Ok(UserSession {
        api,
        token,
        expires_at,
    })
}

pub(crate) fn lifetime(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    format!("{}h {}m", secs / 3600, secs % 3600 / 60)
}

#[derive(Debug)]
pub(crate) enum Previous {
    Nothing,
    OtherVault(String),
    SameVault(StoredToken),
}

pub(crate) fn previous_token(
    read: Result<StoredToken, VaultError>,
    vault_addr: &str,
    now: u64,
) -> Previous {
    match read {
        Ok(old) if !old.revocable_at(now) => Previous::Nothing,
        Ok(old) if !old.issued_by(vault_addr) => Previous::OtherVault(old.vault_addr().to_string()),
        Ok(old) => Previous::SameVault(old),
        Err(_) => Previous::Nothing,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoginSteps {
    pub(crate) erase_older: bool,
    pub(crate) revoke_new: bool,
    pub(crate) revoke_previous: bool,
}

pub(crate) fn login_steps(stored: bool, previous: &Previous) -> LoginSteps {
    LoginSteps {
        erase_older: stored,
        revoke_new: !stored,
        revoke_previous: stored && matches!(previous, Previous::SameVault(_)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreviousFate {
    Erased,
    MaybeErased,
}

pub(crate) fn previous_fate(stored: bool, erased: bool) -> PreviousFate {
    if stored && erased {
        PreviousFate::Erased
    } else {
        PreviousFate::MaybeErased
    }
}

const REVOKE_REFUSED: &str = "Vault refused the revoke (no permission or already invalid)";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Revocation {
    Revoked,
    Failed(String),
}

pub(crate) fn revocation(revoked: Result<(), VaultError>) -> Revocation {
    match revoked {
        Ok(()) => Revocation::Revoked,
        Err(VaultError::VaultStatus { status: 403, .. }) => {
            Revocation::Failed(REVOKE_REFUSED.to_string())
        }
        Err(e) => Revocation::Failed(e.to_string()),
    }
}

pub(crate) fn previous_note(
    previous: &Previous,
    fate: PreviousFate,
    revoked: Option<Revocation>,
    now: u64,
) -> Option<String> {
    let maybe = fate == PreviousFate::MaybeErased;
    match (previous, revoked) {
        (Previous::Nothing, _) => None,
        (Previous::OtherVault(addr), _) if maybe => Some(format!(
            "a token from a different Vault ({addr}) may have been erased here and was not revoked"
        )),
        (Previous::OtherVault(addr), _) => Some(format!(
            "a token from a different Vault ({addr}) was erased here, not revoked"
        )),
        (Previous::SameVault(old), None) => Some(format!(
            "the previous token was not revoked{}; it expires on its own within {}",
            if maybe {
                " and may have been erased here"
            } else {
                ""
            },
            lifetime(old.expires_at().saturating_sub(now))
        )),
        (Previous::SameVault(_), Some(Revocation::Revoked)) if maybe => {
            Some("the previous token may have been erased, so it was revoked".into())
        }
        (Previous::SameVault(_), Some(Revocation::Revoked)) => None,
        (Previous::SameVault(old), Some(Revocation::Failed(why))) => Some(format!(
            "the previous token {}could not be revoked: {why}; it expires on its own within {}",
            if maybe {
                "may have been erased and "
            } else {
                ""
            },
            lifetime(old.expires_at().saturating_sub(now))
        )),
    }
}

pub(crate) fn new_token_note(revoked: Revocation, lease_secs: u64) -> String {
    match revoked {
        Revocation::Revoked => "the new token was revoked at Vault".into(),
        Revocation::Failed(why) => format!(
            "the new token could not be revoked ({why}) and may stay valid for up to {}",
            lifetime(lease_secs)
        ),
    }
}

pub(crate) fn root_refusal(euid: u32) -> Result<(), String> {
    if euid == 0 {
        return Err("run `maknae login` as your own user, not root".into());
    }
    Ok(())
}

fn joined(head: String, note: Option<String>) -> String {
    match note {
        Some(note) => format!("{head}; {note}"),
        None => head,
    }
}

/// A person's helper unit, installed by the launch package for every user manager.
pub(crate) const PERSON_UNIT: &str = "/usr/lib/systemd/user/maknae-launch.service";
const PERSON_UNIT_NAME: &str = "maknae-launch.service";

/// Only Linux runs a launch helper under systemd; the start is queued in the person's own user
/// manager, and whether the helper came up is for the next connect to find.
pub(crate) fn helper_start() -> Option<CommandStart> {
    cfg!(target_os = "linux").then(person_start)
}

fn person_start() -> CommandStart {
    CommandStart {
        program: Program::Systemctl,
        args: ["--user", "start", "--no-block", PERSON_UNIT_NAME]
            .map(String::from)
            .to_vec(),
    }
}

/// `systemctl --user` reaches the user manager through `$XDG_RUNTIME_DIR/systemd/private`.
pub(crate) fn user_manager(runtime_dir: Option<&std::ffi::OsStr>) -> Result<(), String> {
    let dir = Path::new(runtime_dir.ok_or("XDG_RUNTIME_DIR is not set")?);
    if !dir.is_absolute() {
        return Err(format!(
            "XDG_RUNTIME_DIR {} is not an absolute path",
            dir.display()
        ));
    }
    let private = dir.join("systemd").join("private");
    match maknae_io::presence(&private) {
        Ok(true) => Ok(()),
        _ => Err(format!("no user manager listens at {}", private.display())),
    }
}

pub(crate) fn session_manager() -> Result<(), String> {
    user_manager(crate::cli::user_runtime_dir().as_deref())
}

fn no_manager_note(why: &str) -> String {
    format!(
        "maknae: tool launches need a login session with a systemd user manager ({why}); log in \
         over SSH or at a console, not through su or sudo"
    )
}

/// A run's helper unit: started on its first tool launch, and read as failed to end the wait.
pub(crate) struct HelperUnit {
    start: CommandStart,
    failed: CommandStart,
    manager: Result<(), String>,
    say: Arc<dyn Fn(&str) + Send + Sync>,
}

impl StartHelper for HelperUnit {
    fn start(&self) -> bool {
        if let Err(why) = &self.manager {
            (self.say)(&no_manager_note(why));
            return false;
        }
        self.start.start()
    }

    fn failed(&self) -> bool {
        maknae_io::program::command(self.failed.program)
            .args(&self.failed.args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .is_some_and(|shown| failed_without_job(&shown))
    }

    fn unanswered(&self) {
        (self.say)(&unanswered_note());
    }
}

/// `systemctl show -p ActiveState -p Job` output: failed with no job queued. Anything else,
/// unparsed output included, keeps the wait going.
fn failed_without_job(shown: &str) -> bool {
    let mut state = None;
    let mut job = None;
    for line in shown.strip_suffix('\n').unwrap_or(shown).split('\n') {
        let slot = match line.split_once('=') {
            Some(("ActiveState", v)) => (&mut state, v),
            Some(("Job", v)) => (&mut job, v),
            _ => return false,
        };
        if slot.0.replace(slot.1).is_some() {
            return false;
        }
    }
    state == Some("failed") && job == Some("")
}

fn installed_only<T>(start: Option<T>, installed: &std::io::Result<bool>) -> Option<T> {
    start.filter(|_| !matches!(installed, Ok(false)))
}

pub(crate) fn run_start(
    installed: &std::io::Result<bool>,
    manager: Result<(), String>,
) -> Option<HelperUnit> {
    let start = installed_only(helper_start(), installed)?;
    Some(HelperUnit {
        start,
        failed: CommandStart {
            program: Program::Systemctl,
            args: [
                "--user",
                "show",
                "-p",
                "ActiveState",
                "-p",
                "Job",
                PERSON_UNIT_NAME,
            ]
            .map(String::from)
            .to_vec(),
        },
        manager,
        say: Arc::new(|line: &str| errln!("{line}")),
    })
}

/// The start a run gets on this host: the person's unit, where it is installed.
pub(crate) fn host_run_start() -> Option<HelperUnit> {
    run_start(
        &maknae_io::presence(Path::new(PERSON_UNIT)),
        session_manager(),
    )
}

/// Rootful, a person's tools run on the host's people runner, so no helper is started.
pub(crate) fn started_in<T>(mode: maknae_config::RuntimeMode, start: Option<T>) -> Option<T> {
    match mode {
        maknae_config::RuntimeMode::Rootful => None,
        maknae_config::RuntimeMode::Rootless => start,
    }
}

pub(crate) fn launch_path() -> PathBuf {
    Path::new(maknae_config::LAUNCH_DIR).join(maknae_config::LAUNCH_FILE)
}

/// The host's `runtime.mode` from `launch.yaml`; a host without the file is rootless.
pub(crate) fn host_runtime_mode() -> Result<maknae_config::RuntimeMode, String> {
    runtime_mode_at(&launch_path())
}

pub(crate) fn runtime_mode_at(path: &Path) -> Result<maknae_config::RuntimeMode, String> {
    maknae_config::load_launch_file_if_present(path)
        .map(|site| runtime_mode(site.as_ref()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn runtime_mode(site: Option<&maknae_config::LaunchFile>) -> maknae_config::RuntimeMode {
    site.map_or_else(Default::default, |s| s.mode)
}

/// A run connects at its first tool launch, so a run that launches nothing never starts or
/// waits for its helper.
pub(crate) fn run_launcher<S: StartHelper>(uid: u32, start: S) -> ReconnectingLauncher<S> {
    ReconnectingLauncher::unconnected(person_helper_socket(uid), start)
}

fn unanswered_note() -> String {
    format!(
        "maknae: the launch helper {PERSON_UNIT_NAME} was started and did not answer; tool \
         launches will try again (if it keeps failing, read journalctl --user -u \
         {PERSON_UNIT_NAME})"
    )
}

pub(crate) fn start_note(started: bool) -> Option<String> {
    (!started).then(|| {
        format!(
            "maknae: the launch helper {PERSON_UNIT_NAME} did not start; tool launches will try \
             again (if it keeps failing, read journalctl --user -u {PERSON_UNIT_NAME}, then run \
             systemctl --user reset-failed {PERSON_UNIT_NAME})"
        )
    })
}

/// A host without the launch package has no helper to start and nothing to say about it.
async fn start_helper<S: StartHelper>(
    start: Option<S>,
    installed: std::io::Result<bool>,
    manager: Result<(), String>,
) -> Option<String> {
    let start = installed_only(start, &installed)?;
    if let Err(why) = manager {
        return Some(no_manager_note(&why));
    }
    let started = tokio::task::spawn_blocking(move || start.start())
        .await
        .unwrap_or(false);
    start_note(started)
}

pub(crate) async fn run_login() -> ExitCode {
    match login().await {
        Ok(line) => {
            println!("{line}");
            let start = match host_runtime_mode() {
                Ok(mode) => started_in(mode, helper_start()),
                Err(why) => {
                    errln!("maknae login: {why}");
                    None
                }
            };
            let installed = maknae_io::presence(Path::new(PERSON_UNIT));
            if let Some(note) = start_helper(start, installed, session_manager()).await {
                errln!("{note}");
            }
            ExitCode::SUCCESS
        }
        Err(Failure::Interrupted) => {
            errln!("maknae login: interrupted");
            ExitCode::from(INTERRUPTED)
        }
        Err(Failure::Refused(m)) => {
            errln!("maknae login: {m}");
            ExitCode::FAILURE
        }
    }
}

async fn login() -> Result<String, Failure> {
    if !stdin_is_terminal() {
        return Err(PromptError::NotATerminal.to_string().into());
    }
    root_refusal(nix::unistd::geteuid().as_raw())?;
    let name = local_username()?;
    let s = session()?;
    check_vault_addr(s.api.vault_addr()).map_err(|e| e.to_string())?;
    let macos = cfg!(target_os = "macos");
    let creds = if macos {
        SystemdCreds::Absent
    } else {
        observe_systemd_creds().map_err(|e| e.to_string())?
    };
    let custody = custody_for_store(&s.dir, macos, creds);
    let password = read_password(&format!("Vault password for {name} (will be hidden): "))
        .map_err(|e| match e {
            PromptError::Interrupted => Failure::Interrupted,
            other => Failure::Refused(other.to_string()),
        })?;
    let previous = read_user_token(&s.dir);
    let issued_before = maknae_io::now_unix()?;
    let login = s
        .api
        .login(&s.auth, &name, &password)
        .await
        .map_err(|e| e.to_string())?;
    drop(password);
    let previous = previous_token(previous, s.api.vault_addr(), issued_before);
    let lease = login.lease.as_secs();
    let stored =
        StoredToken::from_login(login, issued_before, s.api.vault_addr()).map_err(|e| {
            format!(
                "{e}; the new token was not stored and stays valid at Vault for up to {}",
                lifetime(lease)
            )
        })?;
    let store = store_user_token(&custody, &stored);
    let steps = login_steps(store.is_ok(), &previous);
    let erased = if steps.erase_older {
        erase_user_token(&s.dir, Some(&custody)).map(drop)
    } else {
        Ok(())
    };
    let new_revoked = if steps.revoke_new {
        Some(revoke(&s.api, &stored).await)
    } else {
        None
    };
    let previous_revoked = match (&previous, steps.revoke_previous) {
        (Previous::SameVault(old), true) => Some(revoke(&s.api, old).await),
        _ => None,
    };
    let fate = previous_fate(store.is_ok(), erased.is_ok());
    let note = previous_note(&previous, fate, previous_revoked, issued_before);
    if let Err(e) = store {
        let new = new_revoked.map(|r| new_token_note(r, lease));
        return Err(joined(joined(e.to_string(), new), note).into());
    }
    if let Err(e) = erased {
        let head =
            format!("the new token is stored, but erasing an older stored token failed: {e}");
        return Err(joined(head, note).into());
    }
    Ok(joined(
        format!(
            "maknae: logged in to Vault as {name}; the token is held in {} and is valid for {}",
            custody_label(&custody),
            lifetime(lease)
        ),
        note,
    ))
}

async fn revoke(api: &VaultApi, stored: &StoredToken) -> Revocation {
    revocation(api.revoke_self(stored.token()).await)
}

pub(crate) enum LogoutOutcome {
    NothingStored,
    Expired,
    Unreadable(String),
    OtherVault(String),
    Uncontacted { why: String, left_secs: u64 },
    Revoked,
    NotRevoked { why: String, left_secs: u64 },
    LapsedRevokeAttempted(Revocation),
}

pub(crate) fn revoke_outcome(
    revoked: Result<(), VaultError>,
    left_secs: u64,
    lapsed: bool,
) -> LogoutOutcome {
    match (revocation(revoked), lapsed) {
        (attempt, true) => LogoutOutcome::LapsedRevokeAttempted(attempt),
        (Revocation::Revoked, false) => LogoutOutcome::Revoked,
        (Revocation::Failed(why), false) => LogoutOutcome::NotRevoked { why, left_secs },
    }
}

pub(crate) fn logout_erase_failure(outcome: &LogoutOutcome, e: &VaultError) -> String {
    match outcome {
        LogoutOutcome::NothingStored => format!("erasing any stored Vault token failed: {e}"),
        LogoutOutcome::Revoked | LogoutOutcome::LapsedRevokeAttempted(Revocation::Revoked) => {
            format!("the token was revoked at Vault, but erasing it here failed: {e}")
        }
        _ => format!("erasing the stored Vault token failed: {e}"),
    }
}

pub(crate) fn logout_line(outcome: &LogoutOutcome) -> String {
    match outcome {
        LogoutOutcome::NothingStored => "maknae: no Vault token was stored".into(),
        LogoutOutcome::Expired => "maknae: logged out; the stored Vault token had expired locally \
                                   and was erased without a revoke attempt"
            .into(),
        LogoutOutcome::Unreadable(why) => format!(
            "maknae: logged out; the stored Vault token was unreadable ({why}), so it could not \
             be revoked; it was erased here and may stay valid at Vault until it expires"
        ),
        LogoutOutcome::OtherVault(addr) => format!(
            "maknae: logged out; the stored Vault token was issued by a different Vault ({addr}), \
             so it was erased here, not revoked; it may stay valid there until it expires"
        ),
        LogoutOutcome::Uncontacted { why, left_secs } => format!(
            "maknae: logged out; Vault was not contacted to revoke the token ({why}); it was \
             erased here and may stay valid for up to {}",
            lifetime(*left_secs)
        ),
        LogoutOutcome::Revoked => {
            "maknae: logged out; the Vault token was revoked and erased".into()
        }
        LogoutOutcome::NotRevoked { why, left_secs } => format!(
            "maknae: logged out; the token was erased here, but Vault did not confirm its \
             revocation ({why}), so it may stay valid for up to {}",
            lifetime(*left_secs)
        ),
        LogoutOutcome::LapsedRevokeAttempted(Revocation::Revoked) => {
            "maknae: logged out; the stored Vault token had expired locally; revoke attempted: \
             Vault revoked it; it was erased"
                .into()
        }
        LogoutOutcome::LapsedRevokeAttempted(Revocation::Failed(why)) => format!(
            "maknae: logged out; the stored Vault token had expired locally; revoke attempted: \
             not confirmed ({why}); it was erased here"
        ),
    }
}

#[derive(Debug)]
pub(crate) enum LogoutPlan {
    NothingStored,
    Expired,
    Unreadable(String),
    OtherVault(String),
    Uncontacted {
        why: String,
        left_secs: u64,
    },
    Revoke {
        stored: StoredToken,
        left_secs: u64,
        lapsed: bool,
    },
}

pub(crate) fn logout_plan(
    read: Result<StoredToken, VaultError>,
    vault_addr: Result<&str, &str>,
    now: u64,
) -> LogoutPlan {
    match read {
        Err(VaultError::TokenAbsent) => LogoutPlan::NothingStored,
        Err(VaultError::TokenRecord(why)) => LogoutPlan::Unreadable(why.to_string()),
        Err(VaultError::TokenUnreadable(m) | VaultError::TokenStore(m)) => {
            LogoutPlan::Unreadable(m)
        }
        Err(other) => LogoutPlan::Unreadable(other.to_string()),
        Ok(stored) => {
            let lapsed = !stored.revocable_at(now);
            let left_secs = stored.expires_at().saturating_sub(now);
            match vault_addr {
                Ok(addr) if stored.issued_by(addr) => LogoutPlan::Revoke {
                    stored,
                    left_secs,
                    lapsed,
                },
                _ if lapsed => LogoutPlan::Expired,
                Err(why) => LogoutPlan::Uncontacted {
                    why: why.to_string(),
                    left_secs,
                },
                Ok(_) => LogoutPlan::OtherVault(stored.vault_addr().to_string()),
            }
        }
    }
}

async fn logout() -> Result<LogoutOutcome, String> {
    let dir = crate::cli::resolve_config_dir();
    let now = maknae_io::now_unix()?;
    let read = read_user_token(&dir);
    let session = match &read {
        Ok(_) => session(),
        Err(_) => Err(String::new()),
    };
    let vault_addr = session.as_ref().map(|s| s.api.vault_addr());
    let outcome = match logout_plan(read, vault_addr.map_err(String::as_str), now) {
        LogoutPlan::NothingStored => LogoutOutcome::NothingStored,
        LogoutPlan::Expired => LogoutOutcome::Expired,
        LogoutPlan::Unreadable(why) => LogoutOutcome::Unreadable(why),
        LogoutPlan::OtherVault(addr) => LogoutOutcome::OtherVault(addr),
        LogoutPlan::Uncontacted { why, left_secs } => LogoutOutcome::Uncontacted { why, left_secs },
        LogoutPlan::Revoke {
            stored,
            left_secs,
            lapsed,
        } => match &session {
            Ok(s) => revoke_outcome(s.api.revoke_self(stored.token()).await, left_secs, lapsed),
            Err(why) => LogoutOutcome::Uncontacted {
                why: why.clone(),
                left_secs,
            },
        },
    };
    erase_user_token(&dir, None).map_err(|e| logout_erase_failure(&outcome, &e))?;
    Ok(outcome)
}

pub(crate) async fn run_logout() -> ExitCode {
    match logout().await {
        Ok(outcome) => {
            println!("{}", logout_line(&outcome));
            ExitCode::SUCCESS
        }
        Err(m) => {
            errln!("maknae logout: {m}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    #[test]
    fn a_rootful_host_starts_no_person_helper_and_a_rootless_one_keeps_it() {
        assert_eq!(
            started_in(maknae_config::RuntimeMode::Rootful, Some(person_start())),
            None
        );
        assert_eq!(
            started_in(maknae_config::RuntimeMode::Rootless, Some(person_start())),
            Some(person_start())
        );
    }

    #[test]
    fn a_refused_helper_start_does_not_fail_the_login() {
        assert_eq!(start_note(true), None);
        assert_eq!(
            start_note(false).unwrap(),
            "maknae: the launch helper maknae-launch.service did not start; tool launches will \
             try again (if it keeps failing, read journalctl --user -u maknae-launch.service, \
             then run systemctl --user reset-failed maknae-launch.service)"
        );
    }

    #[test]
    fn a_linux_helper_is_started_by_the_persons_own_user_manager_without_blocking() {
        let want = CommandStart {
            program: Program::Systemctl,
            args: ["--user", "start", "--no-block", "maknae-launch.service"]
                .map(String::from)
                .to_vec(),
        };
        assert_eq!(helper_start(), cfg!(target_os = "linux").then_some(want));
    }

    #[test]
    fn a_persons_start_reaches_only_their_own_user_manager_in_the_default_job_mode() {
        let start = person_start();
        assert_eq!(start.program, Program::Systemctl);
        assert_eq!(start.args.first().map(String::as_str), Some("--user"));
        assert_eq!(start.args.iter().filter(|a| *a == "start").count(), 1);
        for a in &start.args {
            assert!(
                !a.starts_with("--job-mode") && !a.starts_with("--system"),
                "{a}"
            );
            assert!(
                !a.starts_with("-M") && !a.starts_with("--machine") && !a.starts_with("-H"),
                "{a}"
            );
            assert!(!a.contains('@'), "{a}");
        }
        assert_eq!(
            start.args.last().map(String::as_str),
            Some("maknae-launch.service")
        );
    }

    struct Answers(bool);

    impl StartHelper for Answers {
        fn start(&self) -> bool {
            self.0
        }
    }

    fn manager() -> Result<(), String> {
        Ok(())
    }

    #[tokio::test]
    async fn a_login_notes_only_a_helper_that_did_not_start() {
        let installed = || Ok(true);
        assert_eq!(
            start_helper(None::<Answers>, installed(), manager()).await,
            None
        );
        assert_eq!(
            start_helper(Some(Answers(true)), installed(), manager()).await,
            None
        );
        assert_eq!(
            start_helper(Some(Answers(false)), installed(), manager()).await,
            start_note(false)
        );
        assert_eq!(
            start_helper(
                Some(Answers(false)),
                Err(std::io::ErrorKind::PermissionDenied.into()),
                manager()
            )
            .await,
            start_note(false)
        );
    }

    #[tokio::test]
    async fn a_login_without_a_user_manager_says_so_in_one_line_and_starts_nothing() {
        let starts = Counted::default();
        let got = start_helper(Some(starts.clone()), Ok(true), Err("why-809".into())).await;
        assert_eq!(got, Some(no_manager_note("why-809")));
        assert_eq!(starts.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            no_manager_note("why-809"),
            "maknae: tool launches need a login session with a systemd user manager (why-809); \
             log in over SSH or at a console, not through su or sudo"
        );
        assert!(!no_manager_note("why-809").contains('\n'));
    }

    #[test]
    fn a_user_manager_is_its_private_socket_under_the_runtime_dir() {
        let dir = std::env::temp_dir().join(format!("maknae-login-manager-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let runtime = dir.as_os_str();
        assert_eq!(user_manager(None), Err("XDG_RUNTIME_DIR is not set".into()));
        assert_eq!(
            user_manager(Some(std::ffi::OsStr::new("run/user/1000"))),
            Err("XDG_RUNTIME_DIR run/user/1000 is not an absolute path".into())
        );
        assert_eq!(
            user_manager(Some(runtime)),
            Err(format!(
                "no user manager listens at {}",
                dir.join("systemd/private").display()
            ))
        );
        std::fs::create_dir(dir.join("systemd")).unwrap();
        std::fs::write(dir.join("systemd/private"), b"").unwrap();
        assert_eq!(user_manager(Some(runtime)), Ok(()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_host_without_the_helper_unit_says_nothing_at_login() {
        assert_eq!(
            start_helper(Some(Answers(false)), Ok(false), manager()).await,
            None
        );
        assert_eq!(
            start_helper(Some(Answers(false)), Ok(false), Err("x".into())).await,
            None
        );
        assert_eq!(PERSON_UNIT, "/usr/lib/systemd/user/maknae-launch.service");
    }

    #[derive(Clone, Default)]
    struct Counted(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl StartHelper for Counted {
        fn start(&self) -> bool {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }
    }

    #[test]
    fn a_run_that_launches_nothing_never_starts_or_waits_for_its_helper() {
        let starts = Counted::default();
        let at = std::time::Instant::now();
        drop(run_launcher(u32::MAX, starts.clone()));
        assert!(at.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(starts.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn a_run_connects_to_the_persons_helper_socket() {
        assert_eq!(
            run_launcher(1001, None::<CommandStart>).socket(),
            Path::new("/run/user/1001/maknae-launch/launch.sock")
        );
    }

    type Shown = (CommandStart, CommandStart, Result<(), String>);

    fn shown(unit: Option<HelperUnit>) -> Option<Shown> {
        unit.map(|u| (u.start, u.failed, u.manager))
    }

    #[test]
    fn a_run_starts_its_helper_only_where_the_unit_is_installed() {
        assert!(run_start(&Ok(false), manager()).is_none());
        let want = |m: Result<(), String>| {
            helper_start().map(|start| {
                let failed = CommandStart {
                    program: Program::Systemctl,
                    args: [
                        "--user",
                        "show",
                        "-p",
                        "ActiveState",
                        "-p",
                        "Job",
                        "maknae-launch.service",
                    ]
                    .map(String::from)
                    .to_vec(),
                };
                (start, failed, m)
            })
        };
        assert_eq!(shown(run_start(&Ok(true), manager())), want(manager()));
        assert_eq!(
            shown(run_start(&Ok(true), Err("y".into()))),
            want(Err("y".into()))
        );
        assert_eq!(
            shown(run_start(
                &Err(std::io::ErrorKind::PermissionDenied.into()),
                manager()
            )),
            want(manager())
        );
        assert_eq!(want(manager()).is_some(), cfg!(target_os = "linux"));
    }

    fn printing(text: &str) -> CommandStart {
        CommandStart {
            program: Program::Env,
            args: vec!["printf".into(), text.into()],
        }
    }

    #[test]
    fn a_helper_unit_starts_reads_failure_and_says_it_went_unanswered_through_its_commands() {
        let ls = |arg: &str| CommandStart {
            program: Program::Ls,
            args: vec![arg.to_string()],
        };
        let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let heard = Arc::clone(&said);
        let unit =
            |start: CommandStart, failed: CommandStart, manager: Result<(), String>| HelperUnit {
                start,
                failed,
                manager,
                say: Arc::new({
                    let heard = Arc::clone(&heard);
                    move |line: &str| heard.lock().unwrap().push(line.to_string())
                }),
            };
        let queued = unit(
            ls("/"),
            printing("ActiveState=failed\\nJob=7\\n"),
            manager(),
        );
        assert!(!queued.failed());
        let up = unit(
            ls("/"),
            printing("ActiveState=activating\\nJob=7\\n"),
            manager(),
        );
        assert!(up.start());
        assert!(!up.failed());
        let down = unit(
            ls("/nonexistent-sentinel-809"),
            printing("ActiveState=failed\\nJob=\\n"),
            manager(),
        );
        assert!(!down.start());
        assert!(down.failed());
        let silent = unit(ls("/"), ls("/nonexistent-sentinel-809"), manager());
        assert!(!silent.failed());
        assert!(said.lock().unwrap().is_empty());
        down.unanswered();
        assert_eq!(*said.lock().unwrap(), [unanswered_note()]);
        let managerless = unit(
            ls("/"),
            printing("ActiveState=failed\\nJob=\\n"),
            Err("z".into()),
        );
        assert!(!managerless.start());
        assert_eq!(
            *said.lock().unwrap(),
            [unanswered_note(), no_manager_note("z")]
        );
    }

    #[test]
    fn a_unit_is_failed_only_when_failed_with_no_job_queued() {
        assert!(failed_without_job("ActiveState=failed\nJob=\n"));
        assert!(failed_without_job("Job=\nActiveState=failed\n"));
        assert!(failed_without_job("ActiveState=failed\nJob="));
        assert!(!failed_without_job("ActiveState=failed\nJob=1127790\n"));
        assert!(!failed_without_job("ActiveState=activating\nJob=\n"));
        assert!(!failed_without_job("ActiveState=inactive\nJob=\n"));
        for unparsed in [
            "",
            "failed\n\n",
            "ActiveState=failed\n",
            "Job=\n",
            "ActiveState=failed\nJob=\nJob=\n",
            "ActiveState=failed\nActiveState=failed\n",
            "ActiveState=failed\nJob=\nSubState=failed\n",
            "ActiveState=failed \nJob=\n",
            "ActiveState=failed\nJob= \n",
            "ActiveState=failed\n\nJob=\n",
            "ActiveState=failed\r\nJob=\r\n",
        ] {
            assert!(!failed_without_job(unparsed), "{unparsed:?}");
        }
    }

    #[test]
    fn a_started_helper_that_never_answered_is_named_with_where_to_look() {
        assert_eq!(
            unanswered_note(),
            "maknae: the launch helper maknae-launch.service was started and did not answer; \
             tool launches will try again (if it keeps failing, read journalctl --user -u \
             maknae-launch.service)"
        );
    }

    #[test]
    fn a_lifetime_reads_sensibly_at_every_scale() {
        assert_eq!(lifetime(28_800), "8h 0m");
        assert_eq!(lifetime(5_399), "1h 29m");
        assert_eq!(lifetime(60), "0h 1m");
        assert_eq!(lifetime(59), "59s");
        assert_eq!(lifetime(0), "0s");
    }

    #[test]
    fn each_logout_outcome_says_what_happened() {
        assert_eq!(
            logout_line(&LogoutOutcome::NothingStored),
            "maknae: no Vault token was stored"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::Expired),
            "maknae: logged out; the stored Vault token had expired locally and was erased \
             without a revoke attempt"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::Revoked),
            "maknae: logged out; the Vault token was revoked and erased"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::NotRevoked {
                why: "Vault token revoke-self failed: x".into(),
                left_secs: 5_399
            }),
            "maknae: logged out; the token was erased here, but Vault did not confirm its \
             revocation (Vault token revoke-self failed: x), so it may stay valid for up to 1h 29m"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::LapsedRevokeAttempted(Revocation::Revoked)),
            "maknae: logged out; the stored Vault token had expired locally; revoke attempted: \
             Vault revoked it; it was erased"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::LapsedRevokeAttempted(Revocation::Failed(
                REVOKE_REFUSED.into()
            ))),
            "maknae: logged out; the stored Vault token had expired locally; revoke attempted: \
             not confirmed (Vault refused the revoke (no permission or already invalid)); it was \
             erased here"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::Unreadable("keychain status -25293".into())),
            "maknae: logged out; the stored Vault token was unreadable (keychain status -25293), \
             so it could not be revoked; it was erased here and may stay valid at Vault until it expires"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::OtherVault(ADDR.into())),
            "maknae: logged out; the stored Vault token was issued by a different Vault \
             (https://vault.example:8200/v1/), so it was erased here, not revoked; it may stay \
             valid there until it expires"
        );
        assert_eq!(
            logout_line(&LogoutOutcome::Uncontacted {
                why: "config error: x".into(),
                left_secs: 5_399
            }),
            "maknae: logged out; Vault was not contacted to revoke the token (config error: x); \
             it was erased here and may stay valid for up to 1h 29m"
        );
    }

    fn stored(expires_at: u64) -> StoredToken {
        let login = maknae_vault::UserLogin {
            token: MaknaeSecret::vault_token(zeroize::Zeroizing::new("hvs.plan".into())).unwrap(),
            lease: std::time::Duration::from_secs(expires_at),
            renewable: true,
        };
        StoredToken::from_login(login, 0, ADDR).unwrap()
    }

    const ADDR: &str = "https://vault.example:8200/v1/";
    const OTHER: &str = "https://vault.other:8200/v1/";

    #[test]
    fn logout_revokes_every_readable_token_and_says_whether_it_had_expired_locally() {
        let here = Ok(ADDR);
        assert!(matches!(
            logout_plan(Err(VaultError::TokenAbsent), here, 1_000),
            LogoutPlan::NothingStored
        ));
        assert!(matches!(
            logout_plan(Err(VaultError::TokenRecord("no expiry")), here, 1_000),
            LogoutPlan::Unreadable(why) if why == "no expiry"
        ));
        assert!(matches!(
            logout_plan(Err(VaultError::TokenUnreadable("keychain status -25293".into())), here, 1_000),
            LogoutPlan::Unreadable(why) if why == "keychain status -25293"
        ));
        assert!(matches!(
            logout_plan(Ok(stored(1_000)), here, 1_000),
            LogoutPlan::Revoke {
                left_secs: 0,
                lapsed: true,
                ..
            }
        ));
        assert!(matches!(
            logout_plan(Ok(stored(1_001)), here, 1_000),
            LogoutPlan::Revoke {
                left_secs: 1,
                lapsed: false,
                ..
            }
        ));
        assert!(matches!(
            logout_plan(Ok(stored(1_030)), here, 1_000),
            LogoutPlan::Revoke {
                left_secs: 30,
                lapsed: false,
                ..
            }
        ));
        assert!(matches!(
            logout_plan(Ok(stored(10_000)), here, 1_000),
            LogoutPlan::Revoke {
                left_secs: 9_000,
                lapsed: false,
                ..
            }
        ));
    }

    #[test]
    fn only_a_successful_revoke_is_confirmed_and_a_lapsed_token_says_it_was_attempted() {
        assert!(matches!(
            revoke_outcome(Ok(()), 9, false),
            LogoutOutcome::Revoked
        ));
        assert!(matches!(
            revoke_outcome(Ok(()), 0, true),
            LogoutOutcome::LapsedRevokeAttempted(Revocation::Revoked)
        ));
        let forbidden = || VaultError::VaultStatus {
            op: "token revoke-self",
            status: 403,
            hint: "no permission to revoke, or the token is already invalid",
        };
        assert!(matches!(
            revoke_outcome(Err(forbidden()), 9, false),
            LogoutOutcome::NotRevoked { why, left_secs: 9 } if why == REVOKE_REFUSED
        ));
        assert!(matches!(
            revoke_outcome(Err(forbidden()), 0, true),
            LogoutOutcome::LapsedRevokeAttempted(Revocation::Failed(why)) if why == REVOKE_REFUSED
        ));
        for e in [
            VaultError::VaultStatus {
                op: "token revoke-self",
                status: 500,
                hint: "",
            },
            VaultError::VaultStatus {
                op: "token revoke-self",
                status: 401,
                hint: "",
            },
            VaultError::VaultTransport {
                op: "token revoke-self",
                detail: "connection refused".into(),
            },
        ] {
            let want = e.to_string();
            assert!(matches!(
                revoke_outcome(Err(e), 9, false),
                LogoutOutcome::NotRevoked { why, left_secs: 9 } if why == want
            ));
        }
    }

    #[test]
    fn a_logout_erase_failure_says_what_was_and_was_not_done() {
        let e = VaultError::TokenStore("erasing the token: x".into());
        assert_eq!(
            logout_erase_failure(&LogoutOutcome::NothingStored, &e),
            "erasing any stored Vault token failed: Vault token storage failed: erasing the token: x"
        );
        for revoked in [
            LogoutOutcome::Revoked,
            LogoutOutcome::LapsedRevokeAttempted(Revocation::Revoked),
        ] {
            assert_eq!(
                logout_erase_failure(&revoked, &e),
                "the token was revoked at Vault, but erasing it here failed: Vault token storage \
                 failed: erasing the token: x"
            );
        }
        for outcome in [
            LogoutOutcome::Expired,
            LogoutOutcome::Unreadable("x".into()),
            LogoutOutcome::OtherVault(ADDR.into()),
            LogoutOutcome::NotRevoked {
                why: "x".into(),
                left_secs: 9,
            },
            LogoutOutcome::LapsedRevokeAttempted(Revocation::Failed("x".into())),
        ] {
            assert_eq!(
                logout_erase_failure(&outcome, &e),
                "erasing the stored Vault token failed: Vault token storage failed: erasing the \
                 token: x"
            );
        }
    }

    #[test]
    fn logout_never_sends_a_token_to_a_vault_that_did_not_issue_it() {
        assert!(matches!(
            logout_plan(Ok(stored(10_000)), Ok(OTHER), 1_000),
            LogoutPlan::OtherVault(addr) if addr == ADDR
        ));
        assert!(matches!(
            logout_plan(Ok(stored(1_000)), Ok(OTHER), 1_000),
            LogoutPlan::Expired
        ));
        assert!(matches!(
            logout_plan(Ok(stored(10_000)), Err("config error: x"), 1_000),
            LogoutPlan::Uncontacted { why, left_secs: 9_000 } if why == "config error: x"
        ));
        assert!(matches!(
            logout_plan(Err(VaultError::TokenAbsent), Err("config error: x"), 1_000),
            LogoutPlan::NothingStored
        ));
    }

    #[test]
    fn login_revokes_only_a_live_previous_token_from_the_same_vault() {
        assert!(matches!(
            previous_token(Ok(stored(10_000)), ADDR, 1_000),
            Previous::SameVault(old) if old.token().expose() == "hvs.plan"
        ));
        assert!(matches!(
            previous_token(Ok(stored(10_000)), OTHER, 1_000),
            Previous::OtherVault(addr) if addr == ADDR
        ));
        assert!(matches!(
            previous_token(Ok(stored(1_000)), ADDR, 1_000),
            Previous::Nothing
        ));
        assert!(matches!(
            previous_token(Ok(stored(1_000)), OTHER, 1_000),
            Previous::Nothing
        ));
        for read in [
            VaultError::TokenAbsent,
            VaultError::TokenRecord("no expiry"),
            VaultError::TokenUnreadable("x".into()),
        ] {
            assert!(matches!(
                previous_token(Err(read), ADDR, 1_000),
                Previous::Nothing
            ));
        }
    }

    #[test]
    fn a_cli_verb_uses_only_a_fresh_token_from_this_vault_and_otherwise_says_run_maknae_login() {
        let (token, expires_at) = usable_token(Ok(stored(10_000)), ADDR, 1_000).unwrap();
        assert!(token.expose() == "hvs.plan" && expires_at == 10_000);
        assert_eq!(
            usable_token(Ok(stored(10_000)), OTHER, 1_000).unwrap_err(),
            VaultError::TokenOtherVault(ADDR.into()).to_string()
        );
        assert_eq!(
            usable_token(Ok(stored(1_030)), ADDR, 1_000).unwrap_err(),
            VaultError::TokenExpired.to_string()
        );
        let rows = [
            (Err(VaultError::TokenAbsent), ADDR),
            (
                Err(VaultError::TokenUnreadable("keychain status -25293".into())),
                ADDR,
            ),
            (Err(VaultError::TokenRecord("no expiry")), ADDR),
            (
                Err(VaultError::TokenStore(
                    "keychain open: status -25300".into(),
                )),
                ADDR,
            ),
            (Ok(stored(1_030)), ADDR),
            (Ok(stored(10_000)), OTHER),
        ];
        assert_eq!(
            usable_token(
                Err(VaultError::TokenStore(
                    "keychain open: status -25300".into()
                )),
                ADDR,
                1_000
            )
            .unwrap_err(),
            "Vault token storage failed: keychain open: status -25300: run `maknae login`"
        );
        for (read, addr) in rows {
            let e = usable_token(read, addr, 1_000).unwrap_err();
            assert!(e.ends_with("run `maknae login`"), "{e}");
            assert!(!e.contains("hvs.plan"), "{e}");
        }
    }

    #[test]
    fn login_stores_then_erases_older_copies_and_revokes_new_on_a_failed_store() {
        let same = Previous::SameVault(stored(10_000));
        let other = Previous::OtherVault(OTHER.into());
        let rows = [
            (true, &same, (true, false, true)),
            (true, &other, (true, false, false)),
            (true, &Previous::Nothing, (true, false, false)),
            (false, &same, (false, true, false)),
            (false, &other, (false, true, false)),
            (false, &Previous::Nothing, (false, true, false)),
        ];
        for (stored_ok, previous, (erase_older, revoke_new, revoke_previous)) in rows {
            assert_eq!(
                login_steps(stored_ok, previous),
                LoginSteps {
                    erase_older,
                    revoke_new,
                    revoke_previous
                },
                "{stored_ok} {previous:?}"
            );
        }
        assert_eq!(previous_fate(true, true), PreviousFate::Erased);
        assert_eq!(previous_fate(true, false), PreviousFate::MaybeErased);
        assert_eq!(previous_fate(false, true), PreviousFate::MaybeErased);
        assert_eq!(previous_fate(false, false), PreviousFate::MaybeErased);
    }

    #[test]
    fn a_failed_store_never_revokes_the_previous_token() {
        let steps = login_steps(false, &Previous::SameVault(stored(10_000)));
        assert!(
            !steps.revoke_previous,
            "a failed store revoked the previous token"
        );
        assert!(steps.revoke_new);
        assert!(login_steps(true, &Previous::SameVault(stored(10_000))).revoke_previous);
    }

    #[test]
    fn a_403_on_revoke_is_reported_as_refused_never_as_already_invalid() {
        let forbidden = VaultError::VaultStatus {
            op: "token revoke-self",
            status: 403,
            hint: "no permission to revoke, or the token is already invalid",
        };
        assert_eq!(
            revocation(Err(forbidden)),
            Revocation::Failed(
                "Vault refused the revoke (no permission or already invalid)".into()
            )
        );
    }

    #[test]
    fn logout_attempts_a_revoke_after_the_local_expiry_but_only_at_the_issuing_vault() {
        for now in [1_000, 2_000] {
            assert!(
                matches!(
                    logout_plan(Ok(stored(1_000)), Ok(ADDR), now),
                    LogoutPlan::Revoke {
                        left_secs: 0,
                        lapsed: true,
                        ..
                    }
                ),
                "a locally expired token was erased without a revoke attempt at {now}"
            );
        }
        assert!(matches!(
            logout_plan(Ok(stored(1_000)), Ok(OTHER), 2_000),
            LogoutPlan::Expired
        ));
        assert!(matches!(
            logout_plan(Ok(stored(1_000)), Err("config error: x"), 2_000),
            LogoutPlan::Expired
        ));
    }

    type NoteRow<'a> = (
        &'a Previous,
        PreviousFate,
        Option<Revocation>,
        Option<&'a str>,
    );

    #[test]
    fn each_login_note_says_what_happened_to_the_previous_and_new_tokens() {
        use PreviousFate::{Erased, MaybeErased};
        let same = Previous::SameVault(stored(6_399));
        let other = Previous::OtherVault(ADDR.into());
        let failed = || {
            Some(Revocation::Failed(
                "Vault revoke-self failed: x".to_string(),
            ))
        };
        let refused = || Some(Revocation::Failed(REVOKE_REFUSED.to_string()));
        let rows: [NoteRow; 11] = [
            (&Previous::Nothing, Erased, None, None),
            (&Previous::Nothing, MaybeErased, None, None),
            (
                &other,
                Erased,
                None,
                Some("a token from a different Vault (https://vault.example:8200/v1/) was erased here, not revoked"),
            ),
            (
                &other,
                MaybeErased,
                None,
                Some("a token from a different Vault (https://vault.example:8200/v1/) may have been erased here and was not revoked"),
            ),
            (&same, Erased, Some(Revocation::Revoked), None),
            (
                &same,
                Erased,
                None,
                Some("the previous token was not revoked; it expires on its own within 1h 29m"),
            ),
            (
                &same,
                MaybeErased,
                None,
                Some("the previous token was not revoked and may have been erased here; it expires on its own within 1h 29m"),
            ),
            (
                &same,
                MaybeErased,
                Some(Revocation::Revoked),
                Some("the previous token may have been erased, so it was revoked"),
            ),
            (
                &same,
                Erased,
                refused(),
                Some("the previous token could not be revoked: Vault refused the revoke (no permission or already invalid); it expires on its own within 1h 29m"),
            ),
            (
                &same,
                Erased,
                failed(),
                Some("the previous token could not be revoked: Vault revoke-self failed: x; it expires on its own within 1h 29m"),
            ),
            (
                &same,
                MaybeErased,
                failed(),
                Some("the previous token may have been erased and could not be revoked: Vault revoke-self failed: x; it expires on its own within 1h 29m"),
            ),
        ];
        for (previous, fate, revoked, want) in rows {
            assert_eq!(
                previous_note(previous, fate, revoked, 1_000).as_deref(),
                want,
                "{previous:?} {fate:?}"
            );
        }
        assert_eq!(
            previous_note(&Previous::SameVault(stored(500)), Erased, failed(), 1_000).as_deref(),
            Some("the previous token could not be revoked: Vault revoke-self failed: x; it expires on its own within 0s")
        );
        assert_eq!(
            new_token_note(Revocation::Revoked, 28_800),
            "the new token was revoked at Vault"
        );
        assert_eq!(
            new_token_note(Revocation::Failed(REVOKE_REFUSED.into()), 28_800),
            "the new token could not be revoked (Vault refused the revoke (no permission or \
             already invalid)) and may stay valid for up to 8h 0m"
        );
        assert_eq!(
            new_token_note(Revocation::Failed("Vault revoke-self failed: x".into()), 28_800),
            "the new token could not be revoked (Vault revoke-self failed: x) and may stay valid for up to 8h 0m"
        );
        assert_eq!(joined("a".into(), None), "a");
        assert_eq!(joined("a".into(), Some("b".into())), "a; b");
    }

    #[test]
    fn root_is_refused_before_anything_else() {
        assert_eq!(
            root_refusal(0).unwrap_err(),
            "run `maknae login` as your own user, not root"
        );
        assert!(root_refusal(1).is_ok());
        assert!(root_refusal(501).is_ok());
    }

    #[test]
    fn the_password_path_in_login_rs_and_tty_rs_reads_no_environment_variable() {
        for src in [include_str!("login.rs"), include_str!("tty.rs")] {
            for needle in [
                concat!("env::", "var"),
                concat!("env", "!("),
                concat!("option_", "env"),
            ] {
                assert!(!src.contains(needle), "{needle}");
            }
        }
    }

    #[test]
    fn local_username_is_the_effective_accounts_passwd_name() {
        let me = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .expect("the test account has a passwd entry");
        match local_username() {
            Ok(name) => assert_eq!(name, me.name),
            Err(e) => assert!(e.contains(&format!("{:?}", me.name)), "{e}"),
        }
    }
}
