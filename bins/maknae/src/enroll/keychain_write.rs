use super::EnrollError;
use maknae_vault::{KeychainPlane, KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST, SYSTEM_KEYCHAIN};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use maknae_io::program::{command, Program};
#[cfg(any(test, target_os = "macos"))]
pub(crate) const DAEMON_BINARY: &str = "/usr/local/bin/maknaed";
pub(crate) const EGRESS_BINARY: &str = "/usr/local/bin/maknae-egress";
pub(crate) const PROXY_BINARY: &str = "/usr/local/bin/maknae-proxy";
const PROXY_SIGNING_IDENTIFIER: &str = "io.maknae.maknae-proxy";
const DAEMON_SIGNING_IDENTIFIER: &str = "io.maknae.maknaed";
pub(crate) const AGENT_BINARY: &str = "/usr/local/bin/maknae-agentd";
#[cfg(any(test, target_os = "macos"))]
pub(crate) const MAKNAE_BINARY: &str = "/usr/local/bin/maknae";
const MAKNAE_SIGNING_IDENTIFIER: &str = "io.maknae.maknae";
const DEVELOPER_ID_CA_OID: &str = "1.2.840.113635.100.6.2.6";
const DEVELOPER_ID_LEAF_OID: &str = "1.2.840.113635.100.6.1.13";
/// The longest line `security -i` reads whole: Apple's `MAX_LINE_LEN` is 4096, its NUL included.
pub(crate) const SECURITY_LINE_MAX: usize = 4095;
const SEAL_KEY_HALF_HEX: usize = maknae_vault::SEAL_KEY_BYTES;

pub(crate) fn validate_secret_id(s: &str) -> Result<(), EnrollError> {
    let b = s.as_bytes();
    let ok = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        });
    if ok {
        Ok(())
    } else {
        Err(EnrollError::SecretIdShape)
    }
}

fn item_shape_error(e: maknae_vault::VaultError, shape: EnrollError) -> EnrollError {
    match e {
        maknae_vault::VaultError::CoreDumps(_) => EnrollError::Vault(e),
        _ => shape,
    }
}

pub(crate) fn validate_item_content(plane: KeychainPlane, s: &str) -> Result<(), EnrollError> {
    match plane {
        KeychainPlane::Daemon => validate_secret_id(s),
        KeychainPlane::Egress => maknae_vault::seal_key_from_hex(s)
            .map(drop)
            .map_err(|e| item_shape_error(e, EnrollError::SealKeyShape)),
        KeychainPlane::Graph => maknae_vault::graph_key_from_hex(s)
            .map(drop)
            .map_err(|e| item_shape_error(e, EnrollError::GraphKeyShape)),
        KeychainPlane::EgressIdentity
        | KeychainPlane::ProxyIdentity
        | KeychainPlane::Issuer
        | KeychainPlane::RootCa
        | KeychainPlane::ClientIssuer => maknae_vault::identity_key_from_hex(s)
            .map(drop)
            .map_err(EnrollError::Vault),
    }
}

/// The signing identifier `verify_release` pins for an item's trusted binary.
pub(crate) fn signing_identifier(item: KeychainPlane) -> &'static str {
    match item {
        KeychainPlane::Daemon | KeychainPlane::Graph | KeychainPlane::Issuer => {
            DAEMON_SIGNING_IDENTIFIER
        }
        KeychainPlane::Egress | KeychainPlane::EgressIdentity => KeychainPlane::Egress.service(),
        KeychainPlane::ProxyIdentity => PROXY_SIGNING_IDENTIFIER,
        KeychainPlane::RootCa | KeychainPlane::ClientIssuer => MAKNAE_SIGNING_IDENTIFIER,
    }
}

/// The installed binary an item's access list trusts: the one whose signing identifier
/// [`signing_identifier`] pins.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn trusted_binary(item: KeychainPlane) -> &'static str {
    match item {
        KeychainPlane::Daemon | KeychainPlane::Graph | KeychainPlane::Issuer => DAEMON_BINARY,
        KeychainPlane::Egress | KeychainPlane::EgressIdentity => EGRESS_BINARY,
        KeychainPlane::ProxyIdentity => PROXY_BINARY,
        KeychainPlane::RootCa | KeychainPlane::ClientIssuer => MAKNAE_BINARY,
    }
}

/// `security find-generic-password` against the System keychain: exit 44 is the
/// only absence; any other failure is an error, never "absent", so a broken
/// lookup cannot lead enroll to create over an existing item.
pub(crate) fn classify_find(code: Option<i32>, stdout: &str) -> Result<bool, String> {
    match code {
        Some(0) => match parse_keychain_line(stdout) {
            Some(k) if k == SYSTEM_KEYCHAIN => Ok(true),
            other => Err(format!(
                "the item was found in {other:?}, not {SYSTEM_KEYCHAIN}"
            )),
        },
        Some(44) => Ok(false),
        other => Err(format!("find-generic-password exited {other:?}")),
    }
}

pub(crate) fn add_command(
    secret: &str,
    service: &str,
    account: &str,
    binary: &str,
) -> Zeroizing<String> {
    let parts = [
        "add-generic-password -a ",
        account,
        " -s ",
        service,
        " -T ",
        binary,
        " -w ",
        secret,
        " ",
        SYSTEM_KEYCHAIN,
        "\n",
    ];
    let mut cmd = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for p in parts {
        cmd.push_str(p);
    }
    cmd
}

/// The add line, refused before any program runs when `security -i` would cut it: the cut-off
/// tail would be read as another command.
pub(crate) fn bounded_add_command(
    secret: &str,
    service: &str,
    account: &str,
    binary: &str,
) -> Result<Zeroizing<String>, EnrollError> {
    let cmd = add_command(secret, service, account, binary);
    if cmd.len() > SECURITY_LINE_MAX {
        return Err(EnrollError::Keychain {
            op: "add",
            detail: format!(
                "the line that adds {service} account {account} is {} bytes, and security reads at most {SECURITY_LINE_MAX}",
                cmd.len()
            ),
        });
    }
    Ok(cmd)
}

/// A failed add names the item and the exit status; its output may echo the secret it carried.
pub(crate) fn add_failure(service: &str, account: &str, out: &std::process::Output) -> EnrollError {
    EnrollError::Keychain {
        op: "add",
        detail: format!(
            "adding {service} account {account}: security {}",
            out.status
        ),
    }
}

/// The two items' contents of the Egress Daemon's seal key hex, already validated.
pub(crate) fn seal_key_halves(hex: &str) -> (&str, &str) {
    hex.split_at(hex.len().min(SEAL_KEY_HALF_HEX))
}

pub(crate) fn delete_args<'a>(service: &'a str, account: &'a str) -> [&'a str; 6] {
    [
        "delete-generic-password",
        "-a",
        account,
        "-s",
        service,
        SYSTEM_KEYCHAIN,
    ]
}

pub(crate) fn find_args<'a>(service: &'a str, account: &'a str) -> [&'a str; 6] {
    [
        "find-generic-password",
        "-a",
        account,
        "-s",
        service,
        SYSTEM_KEYCHAIN,
    ]
}

pub(crate) fn parse_keychain_line(out: &str) -> Option<&str> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("keychain: \"")?.strip_suffix('"'))
}

pub(crate) fn anchor_requirement(team: &str) -> String {
    format!(
        "=anchor apple generic and certificate 1[field.{DEVELOPER_ID_CA_OID}] and certificate leaf[field.{DEVELOPER_ID_LEAF_OID}] and certificate leaf[subject.OU] = \"{team}\""
    )
}

pub(crate) fn requirement(identifier: &str, team: &str) -> String {
    format!(
        "=identifier \"{identifier}\" and {}",
        &anchor_requirement(team)[1..]
    )
}

pub(crate) fn parse_team(details: &str) -> Option<&str> {
    details
        .lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub(crate) fn check_runtime_and_entitlements(
    details: &str,
    entitlements: &str,
) -> Result<(), String> {
    let flags = details
        .lines()
        .filter(|l| l.starts_with("CodeDirectory "))
        .find_map(|l| l.split_whitespace().find_map(|w| w.strip_prefix("flags=")))
        .and_then(|f| f.split_once('('))
        .map(|(_, names)| names.trim_end_matches(')').split(',').collect::<Vec<_>>())
        .ok_or("codesign reported no CodeDirectory flags")?;
    if flags.contains(&"adhoc") || details.lines().any(|l| l.trim() == "Signature=adhoc") {
        return Err("it is ad-hoc signed".to_string());
    }
    if !flags.contains(&"runtime") {
        return Err("it is not signed with Hardened Runtime".to_string());
    }
    if entitlements.contains("<key>") {
        return Err("it carries entitlements; decision 6 requires none".to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) async fn run(
    program: Program,
    args: &[&str],
) -> Result<std::process::Output, EnrollError> {
    tokio::process::Command::from(command(program))
        .args(args)
        .output()
        .await
        .map_err(|e| EnrollError::Command {
            program: program.to_string(),
            detail: e.to_string(),
        })
}

/// A plane's keychain items under its service, by account.
pub(crate) trait PlaneItems {
    async fn present(&self, account: &'static str) -> Result<bool, EnrollError>;
    async fn add(&self, content: &str, account: &'static str) -> Result<(), EnrollError>;
    async fn delete(&self, account: &'static str) -> Result<(), EnrollError>;
}

pub(crate) fn every_item_present(found: &[bool]) -> bool {
    found.iter().all(|f| *f)
}

const ROTATE_SEAL_KEY: &str = "run `sudo maknae enroll --rotate-seal-key`";

/// Adds without deleting: an existing item fails its add.
pub(crate) async fn add_plane_items(
    items: &impl PlaneItems,
    plane: KeychainPlane,
    secret: &str,
) -> Result<(), EnrollError> {
    match plane {
        KeychainPlane::Egress => add_seal_key_items(items, secret).await,
        KeychainPlane::Daemon
        | KeychainPlane::Graph
        | KeychainPlane::EgressIdentity
        | KeychainPlane::ProxyIdentity
        | KeychainPlane::Issuer
        | KeychainPlane::RootCa
        | KeychainPlane::ClientIssuer => items.add(secret, KEYCHAIN_ACCOUNT).await,
    }
}

/// Deletes every item of the plane, stopping at the first delete that fails, then adds.
pub(crate) async fn replace_plane_items(
    items: &impl PlaneItems,
    plane: KeychainPlane,
    secret: &str,
) -> Result<(), EnrollError> {
    for account in plane.accounts() {
        items.delete(account).await?;
    }
    add_plane_items(items, plane, secret).await
}

/// Adds `maknaed`'s SecretID as the item its pointer does not name, publishes a pointer naming
/// it, then deletes the item the pointer named; a failed add or publish leaves that item and its
/// pointer as they were.
pub(crate) async fn swap_daemon_item(
    items: &impl PlaneItems,
    current: Option<&'static str>,
    secret: &str,
    publish: impl FnOnce(&'static str) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    validate_item_content(KeychainPlane::Daemon, secret)?;
    let next = KeychainPlane::Daemon
        .pointer_accounts()
        .iter()
        .copied()
        .find(|a| Some(*a) != current)
        .expect("maknaed's pointer may name two items");
    items.delete(next).await?;
    let added = match items.add(secret, next).await {
        Ok(()) => publish(next),
        Err(e) => Err(e),
    };
    if let Err(e) = added {
        let _ = items.delete(next).await;
        return Err(e);
    }
    if let Some(old) = current {
        // An item left here is deleted by the next swap before it adds.
        let _ = items.delete(old).await;
    }
    Ok(())
}

/// A failed second add deletes both items: that add can create its item and then fail its
/// verify.
async fn add_seal_key_items(items: &impl PlaneItems, hex: &str) -> Result<(), EnrollError> {
    let first_held = items.present(KEYCHAIN_ACCOUNT).await?;
    if first_held != items.present(KEYCHAIN_ACCOUNT_REST).await? {
        return Err(EnrollError::Keychain {
            op: "add",
            detail: format!(
                "the Egress Daemon seal key holds one of its two keychain items: {ROTATE_SEAL_KEY}"
            ),
        });
    }
    let (first, rest) = seal_key_halves(hex);
    items.add(first, KEYCHAIN_ACCOUNT).await?;
    let Err(e) = items.add(rest, KEYCHAIN_ACCOUNT_REST).await else {
        return Ok(());
    };
    let mut left = Vec::new();
    for account in KeychainPlane::Egress.accounts() {
        if let Err(d) = items.delete(account).await {
            left.push(d.to_string());
        }
    }
    if left.is_empty() {
        return Err(e);
    }
    Err(EnrollError::Keychain {
        op: "add",
        detail: format!("{e}; then {}; {ROTATE_SEAL_KEY}", left.join("; ")),
    })
}

#[cfg(target_os = "macos")]
struct Security<'a> {
    service: &'static str,
    binary: &'a str,
    identifier: &'static str,
    team: &'a str,
}

#[cfg(target_os = "macos")]
impl<'a> Security<'a> {
    fn of(plane: KeychainPlane, binary: &'a str, team: &'a str) -> Self {
        Self {
            service: plane.service(),
            binary,
            identifier: signing_identifier(plane),
            team,
        }
    }
}

#[cfg(target_os = "macos")]
impl PlaneItems for Security<'_> {
    async fn present(&self, account: &'static str) -> Result<bool, EnrollError> {
        find_item(self.service, account).await
    }

    async fn add(&self, content: &str, account: &'static str) -> Result<(), EnrollError> {
        add_verified_item(
            content,
            self.service,
            account,
            self.binary,
            self.identifier,
            self.team,
        )
        .await
    }

    async fn delete(&self, account: &'static str) -> Result<(), EnrollError> {
        delete_item(self.service, account).await
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn seal_secret_macos(
    secret: &str,
    plane: KeychainPlane,
    binary: &'static str,
    team: &str,
) -> Result<(), EnrollError> {
    validate_item_content(plane, secret)?;
    replace_plane_items(&Security::of(plane, binary, team), plane, secret).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn seal_daemon_secret_macos(
    secret: &str,
    team: &str,
    current: Option<&'static str>,
    publish: impl FnOnce(&'static str) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    let plane = KeychainPlane::Daemon;
    swap_daemon_item(
        &Security::of(plane, DAEMON_BINARY, team),
        current,
        secret,
        publish,
    )
    .await
}

/// Deletes every item the plane's pointer may name; an absent item is no error.
#[cfg(target_os = "macos")]
pub(crate) async fn delete_plane_items_macos(plane: KeychainPlane) -> Result<(), EnrollError> {
    for account in plane.pointer_accounts() {
        delete_item(plane.service(), account).await?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn find_item(service: &str, account: &str) -> Result<bool, EnrollError> {
    let out = run(Program::Security, &find_args(service, account)).await?;
    classify_find(out.status.code(), &String::from_utf8_lossy(&out.stdout))
        .map_err(|detail| EnrollError::Keychain { op: "find", detail })
}

#[cfg(target_os = "macos")]
async fn delete_item(service: &str, account: &str) -> Result<(), EnrollError> {
    let del = run(Program::Security, &delete_args(service, account)).await?;
    if matches!(del.status.code(), Some(0) | Some(44)) {
        Ok(())
    } else {
        Err(EnrollError::Keychain {
            op: "delete",
            detail: String::from_utf8_lossy(&del.stderr).trim().to_string(),
        })
    }
}

#[cfg(any(target_os = "macos", test))]
use maknae_vault::agent_keychain_item;

#[cfg(target_os = "macos")]
pub(crate) async fn seal_agent_secret_macos(
    secret: &str,
    agent: &maknae_vault::agent_enroll::AgentId,
    team: &str,
) -> Result<(), EnrollError> {
    use maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER;
    validate_secret_id(secret)?;
    check_install_path(std::path::Path::new(AGENT_BINARY))?;
    verify_release(AGENT_BINARY, AGENT_SIGNING_IDENTIFIER, team).await?;
    let (service, account) = agent_keychain_item(agent);
    delete_item(service, &account).await?;
    add_verified_item(
        secret,
        service,
        &account,
        AGENT_BINARY,
        AGENT_SIGNING_IDENTIFIER,
        team,
    )
    .await
}

#[cfg(target_os = "macos")]
pub(crate) async fn delete_agent_secret_macos(
    agent: &maknae_vault::agent_enroll::AgentId,
) -> Result<(), EnrollError> {
    let (service, account) = agent_keychain_item(agent);
    delete_item(service, &account).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn agent_secret_present_macos(
    agent: &maknae_vault::agent_enroll::AgentId,
) -> Result<bool, EnrollError> {
    let (service, account) = agent_keychain_item(agent);
    find_item(service, &account).await
}

/// The agent's identity key, trusted to the Agent Daemon as its SecretID is; `Replace` deletes
/// the item first, `Add` fails on an existing one.
#[cfg(target_os = "macos")]
pub(crate) async fn seal_agent_identity_macos(
    hex: &str,
    agent: &maknae_vault::agent_enroll::AgentId,
    team: &str,
    write: crate::first_start::KeyWrite,
) -> Result<(), EnrollError> {
    use maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER;
    maknae_vault::identity_key_from_hex(hex).map_err(EnrollError::Vault)?;
    let (service, account) = maknae_vault::agent_identity_keychain_item(agent);
    if write == crate::first_start::KeyWrite::Replace {
        check_install_path(std::path::Path::new(AGENT_BINARY))?;
        verify_release(AGENT_BINARY, AGENT_SIGNING_IDENTIFIER, team).await?;
        delete_item(service, &account).await?;
    }
    add_verified_item(
        hex,
        service,
        &account,
        AGENT_BINARY,
        AGENT_SIGNING_IDENTIFIER,
        team,
    )
    .await
}

#[cfg(target_os = "macos")]
pub(crate) async fn delete_agent_identity_macos(
    agent: &maknae_vault::agent_enroll::AgentId,
) -> Result<(), EnrollError> {
    let (service, account) = maknae_vault::agent_identity_keychain_item(agent);
    delete_item(service, &account).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn agent_identity_present_macos(
    agent: &maknae_vault::agent_enroll::AgentId,
) -> Result<bool, EnrollError> {
    let (service, account) = maknae_vault::agent_identity_keychain_item(agent);
    find_item(service, &account).await
}

/// Adds the item without deleting a previous one: `add-generic-password`
/// without `-U` fails on an existing item rather than replacing it.
#[cfg(target_os = "macos")]
pub(crate) async fn add_secret_macos(
    secret: &str,
    plane: KeychainPlane,
    binary: &'static str,
    team: &str,
) -> Result<(), EnrollError> {
    validate_item_content(plane, secret)?;
    add_plane_items(&Security::of(plane, binary, team), plane, secret).await
}

#[cfg(target_os = "macos")]
async fn add_verified_item(
    secret: &str,
    service: &str,
    account: &str,
    binary: &str,
    identifier: &str,
    team: &str,
) -> Result<(), EnrollError> {
    use tokio::io::AsyncWriteExt;
    let stderr = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).trim().to_string();
    let io = |e: std::io::Error| EnrollError::Command {
        program: Program::Security.to_string(),
        detail: e.to_string(),
    };

    let cmd = bounded_add_command(secret, service, account, binary)?;
    check_install_path(std::path::Path::new(binary))?;
    verify_release(binary, identifier, team).await?;
    let mut child = tokio::process::Command::from(command(Program::Security))
        .arg("-i")
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(io)?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| io(std::io::Error::other("no stdin pipe")))?;
        stdin.write_all(cmd.as_bytes()).await.map_err(io)?;
    }
    let add = child.wait_with_output().await.map_err(io)?;
    if !add.status.success() {
        return Err(add_failure(service, account, &add));
    }

    let find = run(Program::Security, &find_args(service, account)).await?;
    if !find.status.success() {
        return Err(EnrollError::Keychain {
            op: "verify",
            detail: stderr(&find),
        });
    }
    match parse_keychain_line(&String::from_utf8_lossy(&find.stdout)) {
        Some(k) if k == SYSTEM_KEYCHAIN => Ok(()),
        other => {
            let _ = run(Program::Security, &delete_args(service, account)).await;
            Err(EnrollError::Keychain {
                op: "verify",
                detail: format!("the item landed in {other:?}, not {SYSTEM_KEYCHAIN}"),
            })
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn item_presence(plane: KeychainPlane) -> Result<bool, EnrollError> {
    let mut found = Vec::with_capacity(plane.accounts().len());
    for account in plane.accounts() {
        found.push(find_item(plane.service(), account).await?);
    }
    Ok(every_item_present(&found))
}

#[cfg(target_os = "macos")]
async fn codesign_verify(path: &str, req: &str) -> Result<Option<String>, EnrollError> {
    let o = run(
        Program::Codesign,
        &["--verify", "--strict", "-R", req, path],
    )
    .await?;
    Ok((!o.status.success()).then(|| {
        format!(
            "codesign --verify exited {:?}: {}",
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).trim()
        )
    }))
}

#[cfg(target_os = "macos")]
struct Display {
    requirement: String,
    details: String,
    entitlements: String,
}

#[cfg(target_os = "macos")]
async fn display(path: &str) -> Result<Display, String> {
    let req = run(Program::Codesign, &["-d", "-r-", path])
        .await
        .map_err(|e| e.to_string())?;
    let dv = run(Program::Codesign, &["-dv", path])
        .await
        .map_err(|e| e.to_string())?;
    let ents = run(
        Program::Codesign,
        &["-d", "--entitlements", "-", "--xml", path],
    )
    .await
    .map_err(|e| e.to_string())?;
    for (what, o) in [("-d -r-", &req), ("-dv", &dv), ("-d --entitlements", &ents)] {
        if !o.status.success() {
            return Err(format!(
                "codesign {what} exited {:?}: {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
    }
    Ok(Display {
        requirement: String::from_utf8_lossy(&req.stdout).into_owned(),
        details: String::from_utf8_lossy(&dv.stderr).into_owned(),
        entitlements: String::from_utf8_lossy(&ents.stdout).into_owned(),
    })
}

#[cfg(target_os = "macos")]
pub(crate) async fn own_team() -> Result<String, EnrollError> {
    let me = std::env::current_exe().map_err(|e| EnrollError::Command {
        program: "current_exe".to_string(),
        detail: e.to_string(),
    })?;
    let me_s = me.to_string_lossy().into_owned();
    let refuse = |reason: String| EnrollError::NotDeveloperIdSigned {
        binary: me_s.clone(),
        reason,
    };
    let d = display(&me_s).await.map_err(refuse)?;
    let team = parse_team(&d.details)
        .ok_or_else(|| refuse("no team identifier".to_string()))?
        .to_string();
    if let Some(why) = codesign_verify(&me_s, &anchor_requirement(&team)).await? {
        return Err(refuse(why));
    }
    let verified = display(&me_s).await.map_err(refuse)?;
    check_runtime_and_entitlements(&verified.details, &verified.entitlements).map_err(refuse)?;
    Ok(team)
}

#[cfg(target_os = "macos")]
pub(crate) async fn verify_release(
    binary: &str,
    identifier: &str,
    team: &str,
) -> Result<(), EnrollError> {
    let refuse = |reason: String| EnrollError::NotDeveloperIdSigned {
        binary: binary.to_string(),
        reason,
    };
    if let Some(why) = codesign_verify(binary, &requirement(identifier, team)).await? {
        return Err(refuse(why));
    }
    let d = display(binary).await.map_err(refuse)?;
    if !embedded_requirement_is_strong(&d.requirement, identifier, team) {
        return Err(refuse("its embedded designated requirement does not pin the Developer ID chain and team; the keychain ACL records that requirement".to_string()));
    }
    check_runtime_and_entitlements(&d.details, &d.entitlements).map_err(refuse)
}

#[cfg(target_os = "macos")]
pub(crate) fn binary_requirement(owner: u32) -> maknae_io::TargetRequired {
    maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: Some(1 << 30),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn check_install_path(bin: &std::path::Path) -> Result<(), EnrollError> {
    use maknae_io::{open_anchor, AnchorRequired, IoError, IoKind, StrategyPref};
    use std::path::Path;
    let refuse = |path: &Path, detail: String| EnrollError::NotRootInstalled {
        path: path.display().to_string(),
        detail,
    };
    let not_found = |path: &Path, e: IoError| {
        if matches!(
            e,
            IoError::Io {
                kind: IoKind::NotFound,
                ..
            }
        ) {
            EnrollError::NotInstalled {
                path: path.display().to_string(),
            }
        } else {
            refuse(path, e.to_string())
        }
    };
    let root_only = AnchorRequired {
        owner: Some(0),
        mode_mask: Some(0o022),
    };
    let dir = bin
        .parent()
        .ok_or_else(|| refuse(bin, "no parent directory".to_string()))?;
    let name = bin
        .file_name()
        .ok_or_else(|| refuse(bin, "no file name".to_string()))?;
    let mut chain: Vec<&Path> = dir.ancestors().filter(|a| a.parent().is_some()).collect();
    chain.reverse();
    let mut last = None;
    for d in chain {
        last = Some(
            open_anchor(d, root_only.clone(), StrategyPref::Auto).map_err(|e| not_found(d, e))?,
        );
    }
    let anchor = last.ok_or_else(|| refuse(dir, "no directory to anchor".to_string()))?;
    anchor
        .read(Path::new(name), None, binary_requirement(0))
        .map_err(|e| not_found(bin, e))?;
    Ok(())
}

pub(crate) fn embedded_requirement_is_strong(display: &str, identifier: &str, team: &str) -> bool {
    let canonical = |t: &str| {
        format!(
            "designated => identifier \"{identifier}\" and anchor apple generic and certificate 1[field.{DEVELOPER_ID_CA_OID}] /* exists */ and certificate leaf[field.{DEVELOPER_ID_LEAF_OID}] /* exists */ and certificate leaf[subject.OU] = {t}"
        )
    };
    let (bare, quoted) = (canonical(team), canonical(&format!("\"{team}\"")));
    display
        .lines()
        .map(str::trim)
        .any(|l| l == bare || l == quoted)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    const UUID: &str = "4f3c2a10-9b7e-4d21-8c55-0a1b2c3d4e5f";
    const DEV_DV: &str = "Identifier=io.maknae.maknaed\nCodeDirectory v=20500 size=317 flags=0x10000(runtime) hashes=4+2 location=embedded\nSignature size=8987\nTeamIdentifier=TEAM123456\n";
    const FORGED_DV: &str = "Identifier=io.maknae.maknaed\nCodeDirectory v=20500 size=306 flags=0x10002(adhoc,runtime) hashes=4+2 location=embedded\nSignature=adhoc\nTeamIdentifier=not set\n";
    const ENTS: &str = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>";

    #[test]
    fn a_secret_id_must_be_a_lowercase_uuid() {
        assert!(validate_secret_id(UUID).is_ok());
        for bad in [
            "",
            "4F3C2A10-9B7E-4D21-8C55-0A1B2C3D4E5F",
            "4f3c2a10 9b7e-4d21-8c55-0a1b2c3d4e5f",
            "4f3c2a10-9b7e-4d21-8c55-0a1b2c3d4e5",
            "4f3c2a10-9b7e-4d21-8c55-0a1b2c3d4e5f\n",
            "4f3c2a109b7e-4d21-8c55-0a1b2c3d4e5f-",
        ] {
            assert!(
                matches!(validate_secret_id(bad), Err(EnrollError::SecretIdShape)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_add_command_is_exact_and_sized_once() {
        let s = Zeroizing::new("30818e020100".to_string());
        let c = add_command(
            &s,
            KeychainPlane::Egress.service(),
            KEYCHAIN_ACCOUNT,
            EGRESS_BINARY,
        );
        assert_eq!(
            c.as_str(),
            "add-generic-password -a secret-id -s io.maknae.maknae-egress -T /usr/local/bin/maknae-egress -w 30818e020100 /Library/Keychains/System.keychain\n"
        );
        assert_eq!(c.capacity(), c.len());
    }

    #[test]
    fn every_add_line_for_the_egress_seal_key_fits_one_security_line() {
        let hex = "0a".repeat(maknae_vault::SEAL_KEY_BYTES);
        assert_eq!(hex.len(), 6336);
        let (first, rest) = seal_key_halves(&hex);
        assert_eq!([first, rest].concat(), hex);
        assert_eq!((first.len(), rest.len()), (3168, 3168));
        let service = KeychainPlane::Egress.service();
        for (account, half) in KeychainPlane::Egress.accounts().iter().zip([first, rest]) {
            let line = bounded_add_command(half, service, account, EGRESS_BINARY).unwrap();
            assert!(line.len() <= SECURITY_LINE_MAX, "{account}: {}", line.len());
            assert_eq!(*line, *add_command(half, service, account, EGRESS_BINARY));
        }
        assert!(add_command(&hex, service, KEYCHAIN_ACCOUNT, EGRESS_BINARY).len() > 6400);
        assert_eq!(SECURITY_LINE_MAX, 4095);
    }

    #[test]
    fn an_add_line_over_one_security_line_is_refused_naming_the_item_not_the_secret() {
        let service = KeychainPlane::Egress.service();
        let at = |n: usize| "s".repeat(n);
        let fixed = add_command("", service, KEYCHAIN_ACCOUNT, EGRESS_BINARY).len();
        let fits = at(SECURITY_LINE_MAX - fixed);
        assert_eq!(
            bounded_add_command(&fits, service, KEYCHAIN_ACCOUNT, EGRESS_BINARY)
                .unwrap()
                .len(),
            SECURITY_LINE_MAX
        );
        let over = at(SECURITY_LINE_MAX - fixed + 1);
        let e = bounded_add_command(&over, service, KEYCHAIN_ACCOUNT, EGRESS_BINARY)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("sss"), "{e}");
        assert!(e.contains(service) && e.contains(KEYCHAIN_ACCOUNT), "{e}");
        assert!(e.contains("4096") && e.contains("4095"), "{e}");
    }

    #[test]
    fn a_failing_add_reports_its_status_and_item_not_its_output() {
        use std::os::unix::process::ExitStatusExt;
        let secret = "sentinel-secret-tail-0123456789abcdef";
        let out = std::process::Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: format!("{secret}\n").into_bytes(),
            stderr: format!("security: unknown command \"{secret}\"\n").into_bytes(),
        };
        let e =
            add_failure(KeychainPlane::Egress.service(), KEYCHAIN_ACCOUNT_REST, &out).to_string();
        assert!(!e.contains("sentinel"), "{e}");
        assert!(e.contains("io.maknae.maknae-egress"), "{e}");
        assert!(e.contains("secret-id-2"), "{e}");
        assert!(e.contains(&out.status.to_string()), "{e}");
    }

    #[derive(Default)]
    struct FakeItems {
        held: std::cell::RefCell<std::collections::BTreeSet<&'static str>>,
        fail_add: Option<&'static str>,
        fail_delete: Option<&'static str>,
        calls: std::cell::RefCell<Vec<String>>,
        added: std::cell::RefCell<String>,
    }

    impl FakeItems {
        fn holding(accounts: &[&'static str]) -> Self {
            let f = Self::default();
            f.held.borrow_mut().extend(accounts);
            f
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn held(&self) -> Vec<&'static str> {
            self.held.borrow().iter().copied().collect()
        }
    }

    fn fake_error(op: &'static str, account: &str) -> EnrollError {
        EnrollError::Keychain {
            op,
            detail: format!("fake {op} of {account} failed"),
        }
    }

    impl PlaneItems for FakeItems {
        async fn present(&self, account: &'static str) -> Result<bool, EnrollError> {
            self.calls.borrow_mut().push(format!("find {account}"));
            Ok(self.held.borrow().contains(account))
        }

        async fn add(&self, content: &str, account: &'static str) -> Result<(), EnrollError> {
            self.calls.borrow_mut().push(format!("add {account}"));
            if self.held.borrow().contains(account) {
                return Err(fake_error("add", account));
            }
            self.held.borrow_mut().insert(account);
            self.added.borrow_mut().push_str(content);
            if self.fail_add == Some(account) {
                return Err(fake_error("add", account));
            }
            Ok(())
        }

        async fn delete(&self, account: &'static str) -> Result<(), EnrollError> {
            self.calls.borrow_mut().push(format!("delete {account}"));
            if self.fail_delete == Some(account) {
                return Err(fake_error("delete", account));
            }
            self.held.borrow_mut().remove(account);
            Ok(())
        }
    }

    fn seal_hex() -> String {
        format!("{}{}", "ab".repeat(1584), "cd".repeat(1584))
    }

    #[test]
    fn a_plane_is_present_only_when_every_item_is() {
        assert!(every_item_present(&[true, true]));
        assert!(every_item_present(&[true]));
        assert!(!every_item_present(&[true, false]));
        assert!(!every_item_present(&[false, true]));
        assert!(!every_item_present(&[false]));
    }

    const SECRET_ID: &str = "0b7e6f2a-1111-4222-8333-444455556666";
    const ALT: &str = maknae_vault::DAEMON_ACCOUNT_ALTERNATE;

    fn published() -> std::cell::RefCell<Vec<&'static str>> {
        std::cell::RefCell::new(Vec::new())
    }

    #[tokio::test]
    async fn maknaeds_new_item_is_added_beside_the_old_and_the_old_goes_after_the_pointer_names_it()
    {
        for (current, next) in [
            (Some(KEYCHAIN_ACCOUNT), ALT),
            (Some(ALT), KEYCHAIN_ACCOUNT),
            (None, KEYCHAIN_ACCOUNT),
        ] {
            let items = FakeItems::holding(current.as_slice());
            let pointer = published();
            swap_daemon_item(&items, current, SECRET_ID, |a| {
                pointer.borrow_mut().push(a);
                Ok(())
            })
            .await
            .unwrap();
            let mut want = vec![format!("delete {next}"), format!("add {next}")];
            want.extend(current.map(|c| format!("delete {c}")));
            assert_eq!(items.calls(), want, "{current:?}");
            assert_eq!(*pointer.borrow(), [next]);
            assert_eq!(items.held(), [next]);
            assert_eq!(*items.added.borrow(), SECRET_ID);
        }
    }

    #[tokio::test]
    async fn a_failed_add_or_pointer_leaves_maknaeds_old_item_and_pointer_as_they_were() {
        let items = FakeItems {
            fail_add: Some(ALT),
            ..FakeItems::holding(&[KEYCHAIN_ACCOUNT])
        };
        let pointer = published();
        let e = swap_daemon_item(&items, Some(KEYCHAIN_ACCOUNT), SECRET_ID, |a| {
            pointer.borrow_mut().push(a);
            Ok(())
        })
        .await;
        assert!(e.is_err());
        assert!(pointer.borrow().is_empty());
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT]);

        let items = FakeItems::holding(&[KEYCHAIN_ACCOUNT]);
        let e = swap_daemon_item(&items, Some(KEYCHAIN_ACCOUNT), SECRET_ID, |_| {
            Err(EnrollError::State("pointer".into()))
        })
        .await;
        assert!(e.is_err());
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT]);

        let items = FakeItems {
            fail_delete: Some(KEYCHAIN_ACCOUNT),
            ..FakeItems::holding(&[KEYCHAIN_ACCOUNT])
        };
        swap_daemon_item(&items, Some(KEYCHAIN_ACCOUNT), SECRET_ID, |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT, ALT]);

        let items = FakeItems::default();
        assert!(
            swap_daemon_item(&items, None, "not-a-secret-id", |_| Ok(()))
                .await
                .is_err()
        );
        assert!(items.calls().is_empty());
    }

    #[tokio::test]
    async fn the_seal_key_is_added_as_its_two_halves() {
        let items = FakeItems::default();
        add_plane_items(&items, KeychainPlane::Egress, &seal_hex())
            .await
            .unwrap();
        assert_eq!(
            items.calls(),
            [
                "find secret-id",
                "find secret-id-2",
                "add secret-id",
                "add secret-id-2"
            ]
        );
        assert_eq!(*items.added.borrow(), seal_hex());
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST]);
    }

    #[tokio::test]
    async fn a_failed_second_add_deletes_both_items_and_returns_its_error() {
        let items = FakeItems {
            fail_add: Some(KEYCHAIN_ACCOUNT_REST),
            ..FakeItems::default()
        };
        let e = add_plane_items(&items, KeychainPlane::Egress, &seal_hex())
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, "keychain add failed: fake add of secret-id-2 failed");
        assert_eq!(
            items.calls(),
            [
                "find secret-id",
                "find secret-id-2",
                "add secret-id",
                "add secret-id-2",
                "delete secret-id",
                "delete secret-id-2"
            ]
        );
        assert!(items.held().is_empty());
    }

    #[tokio::test]
    async fn a_failed_clean_up_still_deletes_the_other_item_and_names_what_is_left() {
        let items = FakeItems {
            fail_add: Some(KEYCHAIN_ACCOUNT_REST),
            fail_delete: Some(KEYCHAIN_ACCOUNT),
            ..FakeItems::default()
        };
        let e = add_plane_items(&items, KeychainPlane::Egress, &seal_hex())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("fake add of secret-id-2 failed"), "{e}");
        assert!(e.contains("fake delete of secret-id failed"), "{e}");
        assert!(e.contains("sudo maknae enroll --rotate-seal-key"), "{e}");
        assert_eq!(
            items.calls()[4..],
            ["delete secret-id", "delete secret-id-2"]
        );
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT]);
    }

    #[tokio::test]
    async fn an_add_meeting_one_leftover_half_names_the_rotate_command_and_touches_nothing() {
        for left in [KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST] {
            let items = FakeItems::holding(&[left]);
            let e = add_plane_items(&items, KeychainPlane::Egress, &seal_hex())
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("sudo maknae enroll --rotate-seal-key"), "{e}");
            assert_eq!(items.calls(), ["find secret-id", "find secret-id-2"]);
            assert_eq!(items.held(), [left]);
        }
    }

    #[tokio::test]
    async fn an_add_meeting_a_whole_key_fails_and_deletes_nothing() {
        let items = FakeItems::holding(&[KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST]);
        let e = add_plane_items(&items, KeychainPlane::Egress, &seal_hex())
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, "keychain add failed: fake add of secret-id failed");
        assert_eq!(
            items.calls(),
            ["find secret-id", "find secret-id-2", "add secret-id"]
        );
        assert_eq!(items.held(), [KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST]);
    }

    #[tokio::test]
    async fn replace_deletes_every_item_before_the_first_add() {
        let items = FakeItems::holding(&[KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST]);
        replace_plane_items(&items, KeychainPlane::Egress, &seal_hex())
            .await
            .unwrap();
        assert_eq!(
            items.calls()[..3],
            ["delete secret-id", "delete secret-id-2", "find secret-id"]
        );
        assert_eq!(*items.added.borrow(), seal_hex());

        let one = FakeItems::holding(&[KEYCHAIN_ACCOUNT]);
        replace_plane_items(&one, KeychainPlane::Graph, "00ff")
            .await
            .unwrap();
        assert_eq!(one.calls(), ["delete secret-id", "add secret-id"]);
    }

    #[tokio::test]
    async fn replace_stops_at_a_failed_delete() {
        for failing in [KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST] {
            let items = FakeItems {
                fail_delete: Some(failing),
                ..FakeItems::holding(&[KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST])
            };
            let e = replace_plane_items(&items, KeychainPlane::Egress, &seal_hex())
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(
                e,
                format!("keychain delete failed: fake delete of {failing} failed")
            );
            assert_eq!(items.calls().last(), Some(&format!("delete {failing}")));
            assert!(items.added.borrow().is_empty());
        }
    }

    #[test]
    fn delete_and_find_carry_no_secret() {
        assert_eq!(
            delete_args(KeychainPlane::Graph.service(), KEYCHAIN_ACCOUNT),
            [
                "delete-generic-password",
                "-a",
                "secret-id",
                "-s",
                "io.maknae.maknaed.graph",
                "/Library/Keychains/System.keychain"
            ]
        );
        assert_eq!(
            find_args(KeychainPlane::Graph.service(), KEYCHAIN_ACCOUNT)[0],
            "find-generic-password"
        );
        assert_eq!(
            &find_args(KeychainPlane::Graph.service(), KEYCHAIN_ACCOUNT)[1..],
            &delete_args(KeychainPlane::Graph.service(), KEYCHAIN_ACCOUNT)[1..]
        );
    }

    #[test]
    fn the_keychain_line_names_where_the_item_landed() {
        let out = "keychain: \"/Library/Keychains/System.keychain\"\nversion: 256\n";
        assert_eq!(
            parse_keychain_line(out),
            Some("/Library/Keychains/System.keychain")
        );
        assert_eq!(
            parse_keychain_line("keychain: \"/Users/op/Library/Keychains/login.keychain-db\"\n"),
            Some("/Users/op/Library/Keychains/login.keychain-db")
        );
        assert_eq!(parse_keychain_line("version: 256\n"), None);
    }

    #[test]
    fn the_requirements_pin_identifier_developer_id_and_team() {
        assert_eq!(
            requirement("io.maknae.maknaed", "TEAM123456"),
            "=identifier \"io.maknae.maknaed\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"TEAM123456\""
        );
        assert_eq!(
            anchor_requirement("TEAM123456"),
            "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"TEAM123456\""
        );
    }

    #[test]
    fn the_team_is_read_only_from_a_real_team_line() {
        assert_eq!(parse_team(DEV_DV), Some("TEAM123456"));
        assert_eq!(parse_team(FORGED_DV), None);
        assert_eq!(parse_team("Identifier=x\n"), None);
        assert_eq!(parse_team("TeamIdentifier=TEAM\"1\n"), None);
    }

    #[test]
    fn an_adhoc_flag_is_refused_even_with_no_signature_adhoc_line() {
        let dv = "Identifier=io.maknae.maknaed\nCodeDirectory v=20500 size=306 flags=0x10002(adhoc,runtime) hashes=4+2 location=embedded\nSignature size=8987\nTeamIdentifier=TEAM123456\n";
        assert!(check_runtime_and_entitlements(dv, "").is_err());
    }

    #[test]
    fn a_secret_id_hex_digit_out_of_range_is_refused() {
        assert!(matches!(
            validate_secret_id("4f3c2a10-9b7e-4d21-8c55-0a1b2c3d4e5g"),
            Err(EnrollError::SecretIdShape)
        ));
    }

    #[test]
    fn runtime_without_adhoc_and_no_entitlements_is_required() {
        assert!(check_runtime_and_entitlements(DEV_DV, "").is_ok());
        assert!(check_runtime_and_entitlements(FORGED_DV, "").is_err());
        assert!(check_runtime_and_entitlements(&format!("{DEV_DV}Signature=adhoc\n"), "").is_err());
        assert!(
            check_runtime_and_entitlements(&DEV_DV.replace("(runtime)", "(none)"), "").is_err()
        );
        assert!(check_runtime_and_entitlements(DEV_DV, ENTS).is_err());
    }

    #[test]
    fn the_embedded_requirement_must_itself_pin_the_chain_and_team() {
        let strong = "designated => identifier \"io.maknae.maknaed\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = TEAM123456";
        assert!(embedded_requirement_is_strong(
            strong,
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(embedded_requirement_is_strong(
            &strong.replace("= TEAM123456", "= \"TEAM123456\""),
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            "designated => identifier \"io.maknae.maknaed\"",
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            strong,
            "io.maknae.maknaed",
            "OTHERTEAM1"
        ));
        assert!(!embedded_requirement_is_strong(
            strong,
            "io.maknae.maknae-egress",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            &strong.replace("anchor apple generic and ", ""),
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            &format!("# {strong}"),
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            &strong.replace(
                "certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and ",
                ""
            ),
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        assert!(!embedded_requirement_is_strong(
            &strong.replace(
                "certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and ",
                ""
            ),
            "io.maknae.maknaed",
            "TEAM123456"
        ));
        let with_or = strong.replace(
            " and certificate leaf[subject.OU] = TEAM123456",
            " or identifier \"io.maknae.maknaed\" and certificate leaf[subject.OU] = TEAM123456",
        );
        assert!(!embedded_requirement_is_strong(
            &with_or,
            "io.maknae.maknaed",
            "TEAM123456"
        ));
    }

    #[test]
    fn a_core_dump_refusal_is_not_read_as_a_shape_failure() {
        let denied = maknae_vault::VaultError::CoreDumps(std::io::Error::other("denied"));
        assert!(matches!(
            item_shape_error(denied, EnrollError::SealKeyShape),
            EnrollError::Vault(maknae_vault::VaultError::CoreDumps(_))
        ));
        assert!(matches!(
            item_shape_error(
                maknae_vault::VaultError::SealKey("x"),
                EnrollError::SealKeyShape
            ),
            EnrollError::SealKeyShape
        ));
    }

    #[test]
    fn each_plane_item_has_its_own_content_shape() {
        let key = maknae_seal::SealPrivateKey::generate()
            .unwrap()
            .to_bytes()
            .unwrap();
        let hex = maknae_vault::seal_key_to_hex(key.expose()).unwrap();
        assert!(validate_item_content(KeychainPlane::Egress, hex.expose()).is_ok());
        for bad in [UUID, "AB", "abc", ""] {
            assert!(
                matches!(
                    validate_item_content(KeychainPlane::Egress, bad),
                    Err(EnrollError::SealKeyShape)
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn uninstall_deletes_every_plane_item_enroll_writes_but_the_graph_key() {
        use maknae_vault::{KeychainPlane, KEYCHAIN_ACCOUNT};
        fn deleted(p: KeychainPlane) -> bool {
            match p {
                KeychainPlane::Daemon
                | KeychainPlane::Egress
                | KeychainPlane::EgressIdentity
                | KeychainPlane::ProxyIdentity
                | KeychainPlane::Issuer
                | KeychainPlane::RootCa
                | KeychainPlane::ClientIssuer => true,
                KeychainPlane::Graph => false,
            }
        }
        let planes = [
            KeychainPlane::Daemon,
            KeychainPlane::Egress,
            KeychainPlane::Graph,
            KeychainPlane::EgressIdentity,
            KeychainPlane::ProxyIdentity,
            KeychainPlane::Issuer,
            KeychainPlane::RootCa,
            KeychainPlane::ClientIssuer,
        ];
        let want: Vec<&str> = planes
            .into_iter()
            .filter(|p| deleted(*p))
            .map(KeychainPlane::service)
            .collect();
        let read = |f: &str| {
            std::fs::read_to_string(format!(
                "{}/../../packaging/macos/{f}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let loops = |text: &str, head: &str| -> Vec<Vec<String>> {
            let lines: Vec<&str> = text.lines().collect();
            lines
                .iter()
                .enumerate()
                .filter(|(i, _)| {
                    lines[i + 1..(i + 4).min(lines.len())]
                        .iter()
                        .any(|l| l.contains("-generic-password"))
                })
                .filter_map(|(_, l)| l.trim_start().strip_prefix(head))
                .filter_map(|l| l.strip_suffix("; do"))
                .map(|l| l.split_whitespace().map(str::to_string).collect())
                .collect()
        };
        let uninstall = read("uninstall.sh");
        assert_eq!(loops(&uninstall, "for s in "), std::slice::from_ref(&want));
        assert!(uninstall.contains(&format!(
            "security delete-generic-password -a {KEYCHAIN_ACCOUNT} -s \"$s\" /Library/Keychains/System.keychain"
        )));
        assert!(uninstall.contains(&format!(
            "the graph key, System-keychain item {}",
            KeychainPlane::Graph.service()
        )));
        let egress = KeychainPlane::Egress.service();
        for account in &KeychainPlane::Egress.accounts()[1..] {
            assert!(
                uninstall.contains(&format!(
                    "security delete-generic-password -a {account} -s {egress} /Library/Keychains/System.keychain"
                )),
                "{account}"
            );
        }
        let id = maknae_vault::agent_enroll::AgentId::parse("hobi").unwrap();
        let agents = vec![
            maknae_vault::agent_keychain_item(&id).0,
            maknae_vault::agent_identity_keychain_item(&id).0,
        ];
        let smoke = read("smoke.sh");
        let daemon = KeychainPlane::Daemon.service();
        for account in &KeychainPlane::Daemon.pointer_accounts()[1..] {
            assert!(
                uninstall.contains(&format!(
                    "security delete-generic-password -a {account} -s {daemon} /Library/Keychains/System.keychain"
                )),
                "{account}"
            );
            for call in ["add-generic-password -U", "find-generic-password"] {
                assert!(
                    smoke.contains(&format!("security {call} -a {account} -s {daemon} ")),
                    "{call} {account}"
                );
            }
        }
        assert_eq!(
            loops(&smoke, "for svc in "),
            [want.clone(), agents.clone(), want, agents]
        );
        for call in ["add-generic-password -U", "find-generic-password"] {
            for account in [KEYCHAIN_ACCOUNT, "smoke-agent"] {
                assert!(
                    smoke.contains(&format!("security {call} -a {account} -s \"$svc\"")),
                    "{call} {account}"
                );
            }
        }
        for call in ["add-generic-password -U", "find-generic-password"] {
            for account in &KeychainPlane::Egress.accounts()[1..] {
                assert!(
                    smoke.contains(&format!("security {call} -a {account} -s {egress} ")),
                    "{call} {account}"
                );
            }
        }
    }
    #[test]
    fn each_ca_item_trusts_the_binary_that_reads_it() {
        for (plane, binary, identifier) in [
            (
                KeychainPlane::RootCa,
                "/usr/local/bin/maknae",
                "io.maknae.maknae",
            ),
            (
                KeychainPlane::ClientIssuer,
                "/usr/local/bin/maknae",
                "io.maknae.maknae",
            ),
            (
                KeychainPlane::Issuer,
                "/usr/local/bin/maknaed",
                "io.maknae.maknaed",
            ),
            (
                KeychainPlane::EgressIdentity,
                "/usr/local/bin/maknae-egress",
                "io.maknae.maknae-egress",
            ),
            (
                KeychainPlane::ProxyIdentity,
                "/usr/local/bin/maknae-proxy",
                "io.maknae.maknae-proxy",
            ),
        ] {
            assert_eq!(
                (trusted_binary(plane), signing_identifier(plane)),
                (binary, identifier),
                "{plane:?}"
            );
        }
        let bundle = include_str!("../../../../packaging/macos/Info.maknae.plist");
        assert!(bundle.contains("<string>io.maknae.maknae</string>"));
        let key = maknae_vault::IdentityKey::generate().unwrap();
        let hex = maknae_vault::seal_key_to_hex(&key.to_pkcs8().unwrap()).unwrap();
        for plane in [
            KeychainPlane::RootCa,
            KeychainPlane::ClientIssuer,
            KeychainPlane::Issuer,
        ] {
            validate_item_content(plane, hex.expose()).unwrap();
            assert!(validate_item_content(plane, "00ff").is_err(), "{plane:?}");
            assert!(
                validate_item_content(plane, &"0".repeat(64)).is_err(),
                "{plane:?}"
            );
        }
    }

    #[tokio::test]
    async fn maknaeds_secret_id_is_one_item_trusted_to_maknaed_alone() {
        let plane = KeychainPlane::Daemon;
        assert_eq!(
            (trusted_binary(plane), signing_identifier(plane)),
            ("/usr/local/bin/maknaed", "io.maknae.maknaed")
        );
        validate_item_content(plane, UUID).unwrap();
        for bad in ["", "abc", "4F3C2A10-9B7E-4D21-8C55-0A1B2C3D4E5F", "00ff"] {
            assert!(
                matches!(
                    validate_item_content(plane, bad),
                    Err(EnrollError::SecretIdShape)
                ),
                "{bad:?}"
            );
        }
        let items = FakeItems::default();
        replace_plane_items(&items, plane, UUID).await.unwrap();
        assert_eq!(items.calls(), ["delete secret-id", "add secret-id"]);
        assert_eq!(*items.added.borrow(), UUID);
    }

    #[test]
    fn each_identity_item_is_verified_as_its_own_members_binary() {
        assert_eq!(
            signing_identifier(KeychainPlane::EgressIdentity),
            "io.maknae.maknae-egress"
        );
        assert_eq!(
            signing_identifier(KeychainPlane::ProxyIdentity),
            "io.maknae.maknae-proxy"
        );
        assert_ne!(
            signing_identifier(KeychainPlane::ProxyIdentity),
            KeychainPlane::ProxyIdentity.service()
        );
        let bundle = include_str!("../../../../packaging/macos/Info.maknae-proxy.plist");
        let id = bundle
            .lines()
            .find(|l| l.contains("<key>CFBundleIdentifier</key>"))
            .expect("the proxy's bundle names its identifier");
        assert!(
            id.contains(&format!(
                "<string>{}</string>",
                signing_identifier(KeychainPlane::ProxyIdentity)
            )),
            "{id}"
        );
        assert_eq!(PROXY_BINARY, "/usr/local/bin/maknae-proxy");
    }

    #[test]
    fn the_graph_item_is_verified_as_maknaed_and_stored_under_its_own_service() {
        assert_eq!(
            signing_identifier(KeychainPlane::Graph),
            "io.maknae.maknaed"
        );
        assert_eq!(
            signing_identifier(KeychainPlane::Issuer),
            "io.maknae.maknaed"
        );
        assert_eq!(
            signing_identifier(KeychainPlane::Egress),
            "io.maknae.maknae-egress"
        );
        let hex = "ab".repeat(32);
        assert_eq!(
            add_command(
                &hex,
                KeychainPlane::Graph.service(),
                KEYCHAIN_ACCOUNT,
                "/usr/local/bin/maknaed"
            ).as_str(),
            format!("add-generic-password -a secret-id -s io.maknae.maknaed.graph -T /usr/local/bin/maknaed -w {hex} /Library/Keychains/System.keychain\n")
        );
        assert_eq!(
            find_args(KeychainPlane::Graph.service(), KEYCHAIN_ACCOUNT),
            [
                "find-generic-password",
                "-a",
                "secret-id",
                "-s",
                "io.maknae.maknaed.graph",
                "/Library/Keychains/System.keychain"
            ]
        );
    }

    #[test]
    fn the_graph_item_holds_64_lower_case_hex_digits() {
        let hex = "0f".repeat(32);
        assert!(validate_item_content(KeychainPlane::Graph, &hex).is_ok());
        let upper = "0F".repeat(32);
        let short = "0f".repeat(31);
        let long = "0f".repeat(33);
        for bad in [UUID, upper.as_str(), short.as_str(), long.as_str(), ""] {
            assert!(
                matches!(
                    validate_item_content(KeychainPlane::Graph, bad),
                    Err(EnrollError::GraphKeyShape)
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            validate_item_content(KeychainPlane::Egress, &hex),
            Err(EnrollError::SealKeyShape)
        ));
    }

    #[test]
    fn only_exit_44_reads_as_an_absent_item() {
        let system = "keychain: \"/Library/Keychains/System.keychain\"\nversion: 256\n";
        assert_eq!(classify_find(Some(0), system), Ok(true));
        assert_eq!(classify_find(Some(44), ""), Ok(false));
        assert!(classify_find(Some(0), "keychain: \"/Users/op/login.keychain-db\"\n").is_err());
        assert!(classify_find(Some(0), "").is_err());
        for code in [Some(1), Some(45), Some(51), None] {
            assert!(classify_find(code, system).is_err(), "{code:?}");
        }
    }

    #[test]
    fn existing_planes_build_the_same_argv_as_before() {
        use maknae_vault::{KeychainPlane, KEYCHAIN_ACCOUNT, SYSTEM_KEYCHAIN};
        for p in [
            KeychainPlane::Issuer,
            KeychainPlane::Egress,
            KeychainPlane::Graph,
        ] {
            assert_eq!(
                find_args(p.service(), KEYCHAIN_ACCOUNT),
                [
                    "find-generic-password",
                    "-a",
                    KEYCHAIN_ACCOUNT,
                    "-s",
                    p.service(),
                    SYSTEM_KEYCHAIN
                ]
            );
            assert_eq!(
                delete_args(p.service(), KEYCHAIN_ACCOUNT),
                [
                    "delete-generic-password",
                    "-a",
                    KEYCHAIN_ACCOUNT,
                    "-s",
                    p.service(),
                    SYSTEM_KEYCHAIN
                ]
            );
        }
    }

    #[test]
    fn seal_and_delete_share_one_agent_item() {
        let id = maknae_vault::agent_enroll::AgentId::parse("hobi").unwrap();
        assert_eq!(
            agent_keychain_item(&id),
            (
                maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER,
                "hobi".to_string()
            )
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_agent_seal_refuses_a_malformed_secret_before_the_keychain() {
        let id = maknae_vault::agent_enroll::AgentId::parse("hobi").unwrap();
        assert!(matches!(
            seal_agent_secret_macos("not-a-secret-id", &id, "TEAM123456").await,
            Err(EnrollError::SecretIdShape)
        ));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_agent_never_sealed_is_absent_from_the_system_keychain() {
        let id = maknae_vault::agent_enroll::AgentId::parse("neversealedprobe").unwrap();
        assert!(!agent_secret_present_macos(&id).await.unwrap());
    }

    #[test]
    fn the_agent_item_is_keyed_by_id_and_trusts_only_the_agent_binary() {
        let id = maknae_vault::agent_enroll::AgentId::parse("hobi").unwrap();
        let s = "0123abcd-0123-abcd-0123-0123456789ab";
        let cmd = add_command(
            s,
            maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER,
            id.as_str(),
            AGENT_BINARY,
        );
        assert_eq!(*cmd, format!("add-generic-password -a hobi -s io.maknae.maknae-agentd -T /usr/local/bin/maknae-agentd -w {s} {}\n", maknae_vault::SYSTEM_KEYCHAIN));
    }

    #[test]
    fn the_agent_requirement_pins_the_agent_identifier() {
        let r = requirement(
            maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER,
            "ABCDE12345",
        );
        assert!(
            r.starts_with("=identifier \"io.maknae.maknae-agentd\" and anchor apple generic"),
            "{r}"
        );
        assert!(
            r.ends_with("certificate leaf[subject.OU] = \"ABCDE12345\""),
            "{r}"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod darwin_tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn a_hard_link_does_not_disqualify_an_installed_binary() {
        let uid = nix::unistd::geteuid().as_raw();
        let req = binary_requirement(uid);

        let dir = std::env::temp_dir().join(format!("maknae-nlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = dir.join("maknaed");
        std::fs::write(&bin, b"binary").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&bin, dir.join("second-name")).unwrap();

        let anchor = maknae_io::open_anchor(
            &dir,
            maknae_io::AnchorRequired::OS_DAC,
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        let read = anchor.read(std::path::Path::new("maknaed"), None, req.clone());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read.is_ok(), "{:?}", read.err());
        assert!(!req.nlink_exactly_one);
        assert!(req.regular_file);
        assert_eq!(req.owner, Some(uid));
        assert_eq!(req.mode_mask, Some(0o022));
    }

    #[tokio::test]
    async fn an_over_long_add_line_is_refused_before_any_program_runs() {
        let over = "s".repeat(SECURITY_LINE_MAX);
        let e = add_verified_item(
            &over,
            "io.maknae.test-over-long",
            KEYCHAIN_ACCOUNT,
            "/nonexistent/maknae-over-long",
            "io.maknae.test-over-long",
            "TEAM123456",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(e, EnrollError::Keychain { op: "add", .. }),
            "{e:?}"
        );
        assert!(!e.to_string().contains("sss"), "{e}");
    }

    #[test]
    fn a_nonexistent_binary_maps_to_not_installed() {
        let path = Path::new("/usr/bin/maknae-76-nonexistent");
        let err = check_install_path(path).expect_err("must refuse a missing binary");
        assert!(matches!(err, EnrollError::NotInstalled { .. }), "{err:?}");
        let text = err.to_string();
        assert!(!text.contains("replaced"), "{text}");
        assert!(text.contains("is not installed"), "{text}");
    }

    #[test]
    fn a_user_owned_binary_maps_to_not_root_installed() {
        let dir = std::env::temp_dir().join(format!("maknae-install-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let bin = dir.join("maknaed");
        std::fs::write(&bin, b"binary").unwrap();

        let err = check_install_path(&bin);
        let _ = std::fs::remove_dir_all(&dir);
        let err = err.expect_err("must refuse a non-root-owned install path");
        assert!(
            matches!(err, EnrollError::NotRootInstalled { .. }),
            "{err:?}"
        );
        assert!(!matches!(err, EnrollError::NotInstalled { .. }), "{err:?}");
    }
}
