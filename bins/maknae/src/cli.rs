//! `maknae` CLI — the untrusted interaction plane (spec §3). Resolves its own
//! config dir, connects to `maknaed` over the server-authenticated TLS/UDS
//! transport with no certificate of its own, and issues one verb per invocation
//! (`ping`/`whoami`) — OR, one-time and elevated, provisions the deployment via
//! `enroll`/`enroll-helper` (`enroll/`, spec §4.1-§4.6, PR-J1 Task 8).
//!
//! **Closed dependency enumeration** (recorded here and in `Cargo.toml`; no gate
//! enforces it): `maknae-proto`, `maknae-vault`, `maknae-config`, `maknae-msgs`,
//! `maknae-io`, `maknae-agent`, `maknae-loop`, `maknae-seal`, `clap`, `tokio`, `nix`, `zeroize`,
//! `yaml-rust2`, and `rpassword` (`bins/maknae/Cargo.toml`).
//! *(Corrected 2026-09-22, #241: `maknae-io` was missing from both this list and
//! the "wire path" sentence below, though it has been a direct dependency and on
//! the wire path since ADR-0009 arming landed.)* The `ping`/`whoami` wire path
//! below uses only `maknae-proto`, `maknae-vault`, `maknae-config`, `maknae-msgs`,
//! `clap` and `maknae-loop` (the wire client and delegation arming, #470); `maknae-agent` and
//! `maknae-seal` are the agent loop's (`agent.rs`) alone; `yaml-rust2` serves `enroll/` and
//! `tools_admin/` (#674), `rpassword` is `enroll/`-only, and `nix`/`zeroize` serve `enroll/`
//! and `login`/`tty`. NO privileged crate
//! (`maknae-kernel`/`-subject-ctx-mint`/`-audit-append`/`-spif-compile`) — spec §3
//! P1 — even for `enroll`: it does its own privileged work via `nix` safe wrappers
//! and process re-exec (`sudo -u`), never by linking the daemon's privileged crates.

use crate::stderr::errln;
use clap::{Args, Parser, Subcommand};
use maknae_config::{
    load_config, transport_from_section, Document, SectionSpec, TransportConfig, TRANSPORT_SECTION,
};
use maknae_loop::outcome::SentOutcome;
use maknae_loop::send::send_verb;
use maknae_proto::Payload;
use maknae_vault::{CaBundle, ControlTrust, SanRule, VaultError, VAULT_SECTION};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

/// The `MAKNAE_CONFIG_DIR` env var name (overrides the `$HOME/.maknae` default).
const CONFIG_DIR_ENV: &str = "MAKNAE_CONFIG_DIR";

/// Resolve the CLI's own config directory: `MAKNAE_CONFIG_DIR` if set, else
/// `$HOME/.maknae`. This is the CLI's OWN Stage-1 config dir (the user's
/// Vault token custody and Vault CA) — distinct from the daemon's
/// `/etc/maknae` (spec §3).
pub fn resolve_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var(CONFIG_DIR_ENV) {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".maknae")
}

/// Where the person's user manager keeps its runtime files. Read here and passed into
/// `login.rs`, which reads no environment so its password path cannot (guarded by
/// `the_password_path_in_login_rs_and_tty_rs_reads_no_environment_variable`).
pub(crate) fn user_runtime_dir() -> Option<std::ffi::OsString> {
    std::env::var_os("XDG_RUNTIME_DIR")
}

/// The section registry the CLI loads its config under: `vault` (required) +
/// `transport` (optional — the daemon's socket path / frame cap; absent →
/// documented defaults) + `agent` (optional — the loop's own advisory bounds,
/// #241). `core` is auto-registered. Loading ONCE with this combined set is what lets a
/// realistic `vault`+`transport` config load without each section's own loader rejecting
/// the other as `UnknownSection` (the P1-B fix).
///
/// One list serves every verb, so `agent` is ACCEPTED — but not validated — for `ping` as
/// much as for `agent`: the combined registry is what the unknown-section check consults,
/// so the section's presence never fails any verb, while its BOUNDS are read only by
/// `agent_from_section`, whose one production caller is `maknae -p`. A documented
/// residual of the single-registry design, not a per-verb grammar: an `[agent]` section
/// with `max_steps: 1000` loads clean under `maknae ping` and is refused by `maknae -p`.
pub(crate) fn cli_config_specs() -> [SectionSpec; 3] {
    [
        SectionSpec {
            name: VAULT_SECTION.to_string(),
            required: false,
        },
        SectionSpec {
            name: TRANSPORT_SECTION.to_string(),
            required: false,
        },
        SectionSpec {
            name: crate::agent::AGENT_SECTION.to_string(),
            required: false,
        },
    ]
}

/// `maknae` — filesystem and management verbs over the TLS plane, plus elevated
/// enrollment.
#[derive(Parser, Debug)]
#[command(
    name = "maknae",
    about = "CLI for maknaed: filesystem operations, daemon queries, and enrollment. On a \
             terminal, `maknae` alone opens a session with every agent you may task",
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true
)]
pub(crate) struct Cli {
    /// Run the agent loop on one prompt (ADR-0023).
    #[arg(short = 'p', long = "prompt", value_name = "PROMPT")]
    prompt: Option<String>,
    /// With -p: the providers.yaml entry to use instead of the default.
    #[arg(long, requires = "prompt")]
    provider: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

/// What one invocation runs.
#[derive(Debug)]
enum Route {
    OneShot {
        provider: Option<String>,
        prompt: String,
    },
    AgentList,
    AgentSession {
        name: String,
        wait: bool,
    },
    Command(Command),
}

fn route(cli: Cli) -> Option<Route> {
    match (cli.prompt, cli.command) {
        (Some(prompt), None) => Some(Route::OneShot {
            provider: cli.provider,
            prompt,
        }),
        (None, Some(Command::Agent(args))) => match (args.sub, args.name) {
            (Some(AgentCommand::List), _) => Some(Route::AgentList),
            (None, Some(name)) => Some(Route::AgentSession {
                name,
                wait: args.wait,
            }),
            (None, None) => None,
        },
        (None, Some(command)) => Some(Route::Command(command)),
        (Some(_), Some(_)) | (None, None) => None,
    }
}

/// `maknae` with no argument, on a terminal: the session over every agent.
fn bare(args: usize, terminals: bool) -> bool {
    args == 1 && terminals
}

#[cfg(test)]
pub(crate) fn is_tools(cli: &Cli) -> bool {
    matches!(
        cli.command,
        Some(Command::Tools(ToolsArgs { action: None }))
    )
}

#[derive(Args, Debug)]
pub(crate) struct ToolsArgs {
    #[command(subcommand)]
    pub(crate) action: Option<ToolsCommand>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum ToolsCommand {
    /// List the packaged tool grammars and whether each is enabled. Requires `sudo`.
    Available,
    /// Enable a packaged grammar and write its tools.d entries from the vendor template. Requires `sudo`.
    Enable {
        /// Packaged grammar to enable, for example gh.
        program: String,
        /// Image to run the tool in, pinned by registry and digest.
        #[arg(long)]
        image: String,
        /// Narrow the entry to these shapes (needs --entry).
        #[arg(long, value_delimiter = ',')]
        shapes: Option<Vec<String>>,
        /// Write only this template entry.
        #[arg(long)]
        entry: Option<String>,
        /// Write the files without reloading maknaed.
        #[arg(long)]
        no_reload: bool,
    },
    /// Remove a tools.d entry, and its grammar's link when nothing else uses it. Requires `sudo`.
    Disable {
        /// The tools.d entry to remove.
        entry: String,
        /// Remove the file without reloading maknaed.
        #[arg(long)]
        no_reload: bool,
    },
}

/// The top-level subcommand surface. `Ping`/`Whoami` route to the existing
/// wire-path `execute()` below (unchanged behavior); `Enroll`/`EnrollHelper`
/// route to `enroll/` (spec §4.1-§4.6, PR-J1 Task 8). `EnrollHelper` is hidden
/// from `--help` — it is `mod.rs`'s own re-exec target, never operator-invoked.
#[derive(Subcommand, Debug)]
enum Command {
    /// Check that the daemon is reachable.
    Ping,
    /// Report the verified peer plane identity (URI-SAN + uid).
    Whoami,
    /// List the tools your role's grants reach, and the forges they bind (a hint, not a grant).
    Tools(ToolsArgs),
    /// Read a file under your home: the daemon decides (the policy in
    /// /etc/maknae/authz.yaml), and the CLI reads under your credentials; raw
    /// bytes to stdout. Paths are sent lexically absolute; `..` is refused by
    /// the daemon's canonical pre-gate.
    Read {
        /// File to read (absolute, or relative to the current directory).
        path: std::path::PathBuf,
        /// Read one page starting at this line (1-based) instead of the whole file.
        #[arg(long)]
        offset: Option<u64>,
        /// Read one page of at most this many lines (default 2000).
        #[arg(long)]
        limit: Option<u32>,
        /// Read one page starting this many bytes into its first line.
        #[arg(long)]
        column: Option<u64>,
    },
    /// Write raw stdin bytes to a file. Replaces existing content, or creates
    /// an absent file exclusively. Requires Write authority and OS permission.
    Write { path: PathBuf },
    /// Remove a file, symlink or empty directory. --recursive removes a tree.
    Delete {
        path: PathBuf,
        #[arg(short = 'r', long)]
        recursive: bool,
    },
    /// Create a directory. --parents creates missing parent directories.
    Mkdir {
        path: PathBuf,
        #[arg(short = 'p', long)]
        parents: bool,
    },
    /// Report daemon runtime posture: version, protocol version, listener,
    /// active authorization backend, and any pending baseline change by count and
    /// class. Open containment incidents, then stop notices, are printed first; their
    /// details need admin.notice.list. The shipped `authz.yaml` grants `admin.status`
    /// and `admin.notice.list` to the `admin` role.
    Status,
    /// Show the effective configuration as the daemon resolved it. Secret
    /// values render `<value set>`; some keys are withheld entirely because
    /// their mere presence is a disclosure. Ungranted by default.
    ConfigShow,
    /// Enumerate role bindings as the daemon resolves them right now.
    /// The shipped `authz.yaml` grants `admin.subject.list` to the `admin` role.
    SubjectList,
    /// Show the pending baseline change set: what changed in maknae.yaml or config.d,
    /// rendered as `maknae config-show` renders it, whether it applies live or by a
    /// restart, and the hash `baseline-accept` needs.
    BaselineShow,
    /// Accept the pending baseline change set named by HASH (from `maknae baseline-show`).
    BaselineAccept { hash: String },
    /// Stop all of your own work, with every agent: what `/stop all` does in an agent
    /// session. Granted by session.task or session.prompt.
    StopAll,
    /// Contain a subject: deny it everything until released. Granted by admin.contain.
    Contain {
        /// The account to contain.
        #[arg(required_unless_present = "uid", conflicts_with = "uid")]
        user: Option<String>,
        /// Contain by uid instead of by name.
        #[arg(long)]
        uid: Option<u32>,
        /// Why; recorded in the audit trail only.
        #[arg(long)]
        reason: String,
    },
    /// Release a contained subject. Granted by admin.release.
    Release {
        /// The account to release.
        #[arg(required_unless_present = "uid", conflicts_with = "uid")]
        user: Option<String>,
        /// Release by uid instead of by name.
        #[arg(long)]
        uid: Option<u32>,
    },
    /// The tasks containment holds, or release them. Granted by admin.release.
    Held(HeldArgs),
    /// Clear a containment incident or a stop notice `maknae status` lists. Granted by
    /// admin.notice.acknowledge.
    NoticeAcknowledge {
        /// The incident's or notice's number.
        id: u64,
    },
    /// List a certificate as revoked, so no component accepts it. Granted by
    /// admin.cert.revoke.
    CertRevoke {
        /// The certificate's serial in hexadecimal, as its `cert.issue` record names it.
        serial: String,
    },
    /// Print the accounts `audit.readers` grants read on the audit trail, validated, one
    /// per line. Run as root; the packages call it after every hold of /var/log/maknae.
    /// With --stopped it refuses unless maknaed is stopped (the runbook's file grant).
    AuditReaders {
        #[arg(long)]
        stopped: bool,
    },
    /// Your kernel-recorded conversations.
    Session {
        #[command(subcommand)]
        action: SessionCommand,
    },
    /// Your agent message board: list its posts, mark them seen, watch for new ones, show or
    /// change its settings, or clear it.
    Board(BoardArgs),
    /// The agents you may task (`maknae agent list`), and the session with every
    /// agent, addressed to one (`maknae agent <NAME>`).
    Agent(AgentArgs),
    /// Log in to Vault as your local account; stores only the token.
    Login,
    /// Revoke and erase your stored Vault token.
    Logout,
    /// Your logins to the forges this host's catalog names, kept in your own Vault space.
    Forge {
        #[command(subcommand)]
        action: ForgeCommand,
    },
    /// One-time elevated provisioning: mint credentials, seal them to the
    /// platform HRoT, write daemon+CLI config (spec §4.1). Requires `sudo`.
    Enroll(Box<crate::enroll::EnrollArgs>),
    /// Authorize maknaed to seed a fresh kernel graph at its next start, keeping a
    /// readable current store aside. Requires `sudo`.
    Reseed,
    /// Root-only bindings maintenance.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Make this host's CA, its public certificates and the components' keys where they are
    /// missing. Run as root by the first-start unit.
    FirstStart,
    /// The host's own certificate authority.
    Ca {
        #[command(subcommand)]
        action: CaCommand,
    },
    /// Hidden operator-context helper `enroll` re-execs via `sudo -u` — not a
    /// user-facing verb.
    #[command(hide = true, name = "enroll-helper")]
    EnrollHelper(crate::enroll::HelperArgs),
}

#[derive(clap::Args, Debug)]
#[command(
    args_conflicts_with_subcommands = true,
    disable_help_subcommand = true,
    subcommand_negates_reqs = true
)]
struct AgentArgs {
    #[command(subcommand)]
    sub: Option<AgentCommand>,
    /// Open the session addressed to NAME; `maknae agent list` names them. Without a
    /// terminal the session keeps to this one agent.
    #[arg(required = true)]
    name: Option<String>,
    /// Without a terminal: after the input ends, keep polling until every task
    /// sent has reported or closed.
    #[arg(long)]
    wait: bool,
}

#[derive(clap::Args, Debug)]
#[command(args_conflicts_with_subcommands = true, disable_help_subcommand = true)]
struct HeldArgs {
    #[command(subcommand)]
    sub: Option<HeldCommand>,
    /// Only the tasks held for this account.
    #[arg(long, conflicts_with_all = ["uid", "agent"])]
    user: Option<String>,
    /// Only the tasks held for this uid.
    #[arg(long, conflicts_with = "agent")]
    uid: Option<u32>,
    /// Only the tasks held for this agent.
    #[arg(long)]
    agent: Option<String>,
}

#[derive(Subcommand, Debug)]
enum HeldCommand {
    /// Release held tasks: one task by its id, or every task held for an account or agent.
    Release {
        /// The task to release, as `maknae held` prints it.
        #[arg(
            required_unless_present_any = ["user", "uid", "agent"],
            conflicts_with_all = ["user", "uid", "agent"]
        )]
        task: Option<String>,
        /// Release the tasks held for this account.
        #[arg(long, conflicts_with_all = ["uid", "agent"])]
        user: Option<String>,
        /// Release the tasks held for this uid.
        #[arg(long, conflicts_with = "agent")]
        uid: Option<u32>,
        /// Release the tasks held for this agent.
        #[arg(long)]
        agent: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum AgentCommand {
    /// The agents you may task, with the reports each holds for you.
    List,
}

#[derive(Subcommand, Debug)]
enum SessionCommand {
    /// List your conversations, every page. --cwd keeps those opened in DIR.
    List {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Close the conversation with this id; its record is kept.
    Close { conversation: String },
}

#[derive(Subcommand, Debug)]
enum ForgeCommand {
    /// Store a token for SERVER, read from a hidden prompt.
    Login {
        /// The forge as the catalog names it, port included (e.g. ghe.example:8443).
        server: String,
    },
    /// Erase the token stored for SERVER.
    Logout {
        /// The forge as the catalog names it, port included.
        server: String,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCommand {
    /// Install maknaed's bindings mirror as /etc/maknae/bindings.yaml. Requires `sudo`.
    Sync {
        /// Print what would change and install nothing.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CaCommand {
    /// Re-sign both issuers with the root for another five years. Requires `sudo`.
    Renew,
    /// Print the host's root certificate, from its public copy.
    Show,
}

#[derive(clap::Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
struct BoardArgs {
    #[command(subcommand)]
    sub: Option<BoardSub>,
    /// List the newest n posts.
    #[arg(
        long,
        value_name = "N",
        conflicts_with_all = ["all", "new"],
        value_parser = clap::value_parser!(u16)
            .range(1..=i64::from(crate::board::BOARD_LIST_LAST_MAX))
    )]
    last: Option<u16>,
    /// List every post on your board.
    #[arg(long)]
    all: bool,
    /// List only the posts you have not marked seen, oldest first; marks nothing.
    #[arg(long, conflicts_with_all = ["all", "last"])]
    new: bool,
    /// Start the listing below post n.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    before: Option<u64>,
    /// Print each attachment's content.
    #[arg(long)]
    attachments: bool,
}

#[derive(Subcommand, Debug)]
enum BoardSub {
    /// Show or change your board settings.
    Settings {
        /// Let the agents on your tasks use your board.
        #[arg(long, value_enum)]
        enabled: Option<OnOff>,
        /// What the board reports to you: nothing, a summary of new posts, or every new post.
        #[arg(long, value_enum)]
        report: Option<ReportArg>,
    },
    /// Remove every post on your board that is not held.
    Clear {
        /// Clear without asking first.
        #[arg(long)]
        yes: bool,
    },
    /// Mark every post on your board seen.
    Seen,
    /// Report new posts as they arrive, by your report setting, and mark them seen.
    Watch {
        /// Seconds between checks.
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = crate::board::BOARD_WATCH_INTERVAL_DEFAULT,
            value_parser = clap::value_parser!(u16)
                .range(1..=i64::from(crate::board::BOARD_WATCH_INTERVAL_MAX))
        )]
        interval: u16,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum OnOff {
    On,
    Off,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ReportArg {
    Off,
    Summary,
    Every,
}

fn on_off(value: OnOff) -> bool {
    match value {
        OnOff::On => true,
        OnOff::Off => false,
    }
}

fn board_report(value: ReportArg) -> maknae_proto::BoardReport {
    match value {
        ReportArg::Off => maknae_proto::BoardReport::Off,
        ReportArg::Summary => maknae_proto::BoardReport::Summary,
        ReportArg::Every => maknae_proto::BoardReport::Every,
    }
}

fn settings_change(
    enabled: Option<OnOff>,
    report: Option<ReportArg>,
) -> crate::board::SettingsChange {
    crate::board::SettingsChange {
        enabled: enabled.map(on_off),
        report: report.map(board_report),
    }
}

/// Prints what a board flow said. A board flow's exit is its own `ok`.
fn print_said(
    said: &crate::board::Said,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> bool {
    for line in &said.out {
        crate::stderr::line(out, format_args!("{line}"));
    }
    for line in &said.err {
        crate::stderr::line(err, format_args!("maknae: {line}"));
    }
    said.ok
}

fn list_want(last: Option<u16>, all: bool, new: bool) -> crate::board::ListWant {
    use crate::board::ListWant;
    match (last, all, new) {
        (_, _, true) => ListWant::New,
        (_, true, false) => ListWant::All,
        (Some(n), false, false) => ListWant::Last(n),
        (None, false, false) => ListWant::Latest,
    }
}

/// The posts, then what follows them; the stop lines are printed even when the posts cannot be.
fn show_listing(
    want: crate::board::ListWant,
    attachments: bool,
    listed: &crate::board::Listed,
    stop: Option<crate::board::Said>,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<bool, String> {
    let said = crate::board::listing_said(want, listed, stop);
    if let Err(e) = crate::board::print_listing(listed, attachments, out) {
        for line in &said.err {
            crate::stderr::line(err, format_args!("maknae: {line}"));
        }
        return Err(format!(
            "cannot print the board: {}",
            terminal_safe(&e.to_string())
        ));
    }
    Ok(print_said(&said, out, err))
}

/// Asks before a clear is sent; `None` means go on and send it.
fn clear_gate(
    yes: bool,
    terminal: bool,
    answer: &mut dyn std::io::BufRead,
    prompt: &mut dyn std::io::Write,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Option<ExitCode> {
    let confirmed = crate::board::confirm(yes, terminal, answer, prompt);
    let said = crate::board::clear_gate(confirmed).err()?;
    Some(if print_said(&said, out, err) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The verbs the wire path can issue (mirrors `maknae_proto::Verb`).
/// `Clone` (no longer `Copy` — `Read` carries its path), no `clap` derive of
/// its own — `Command::*` above own the argument surface; this is purely the
/// internal wire-path type `execute`/`round_trip`/`print_payload_for_verb`
/// were already built around.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verb {
    Ping,
    Whoami,
    ToolCatalog,
    Read {
        path: String,
        page: Option<maknae_proto::PageRequest>,
    },
    Write {
        path: String,
    },
    Delete {
        path: String,
        recursive: bool,
    },
    Mkdir {
        path: String,
        parents: bool,
    },
    AdminStatus,
    AdminConfigShow,
    AdminSubjectList,
    AdminBaselineShow,
    AdminBaselineAccept {
        hash: AcceptHash,
    },
    Contain {
        target: maknae_proto::ContainTarget,
        reason: maknae_proto::ContainReason,
    },
    Release {
        target: maknae_proto::ContainTarget,
    },
    HeldList {
        filter: Option<maknae_proto::HeldFilter>,
    },
    HeldRelease {
        target: maknae_proto::HeldTarget,
    },
    NoticeAcknowledge {
        id: u64,
    },
    CertRevoke {
        serial: Vec<u8>,
    },
    SessionList {
        cwd: Option<PathBuf>,
    },
    SessionClose {
        conversation: maknae_proto::ConversationId,
    },
    BoardSettings {
        change: crate::board::SettingsChange,
    },
    BoardClear,
    BoardSeen,
    BoardWatch {
        interval: u16,
    },
    BoardList {
        want: crate::board::ListWant,
        before: Option<u64>,
        attachments: bool,
    },
}

impl Verb {
    /// The verb's kind, for messages that must not carry its operands.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Verb::Ping => "ping",
            Verb::Whoami => "whoami",
            Verb::ToolCatalog => "tools",
            Verb::Read { .. } => "read",
            Verb::Write { .. } => "write",
            Verb::Delete { .. } => "delete",
            Verb::Mkdir { .. } => "mkdir",
            Verb::AdminStatus => "status",
            Verb::AdminConfigShow => "config show",
            Verb::AdminSubjectList => "subject list",
            Verb::AdminBaselineShow => "baseline show",
            Verb::AdminBaselineAccept { .. } => "baseline accept",
            Verb::Contain { .. } => "contain",
            Verb::Release { .. } => "release",
            Verb::HeldList { .. } => "held list",
            Verb::HeldRelease { .. } => "held release",
            Verb::NoticeAcknowledge { .. } => "notice acknowledge",
            Verb::CertRevoke { .. } => "cert revoke",
            Verb::SessionList { .. } => "session list",
            Verb::SessionClose { .. } => "session close",
            Verb::BoardSettings { .. } => "board settings",
            Verb::BoardClear => "board clear",
            Verb::BoardSeen => "board seen",
            Verb::BoardWatch { .. } => "board watch",
            Verb::BoardList { .. } => "board",
        }
    }

    fn path(&self) -> Option<&str> {
        match self {
            Verb::Read { path, .. }
            | Verb::Write { path }
            | Verb::Delete { path, .. }
            | Verb::Mkdir { path, .. } => Some(path),
            _ => None,
        }
    }
}

pub(crate) fn protected_line(path: &str, list: &str, entry: &str) -> String {
    format!(
        "maknae: {} is protected by {} ({}). Maknae will not touch it; run this outside Maknae.",
        terminal_safe(path),
        terminal_safe(list),
        terminal_safe(entry)
    )
}

fn refusal_line(path: Option<&str>, code: &maknae_proto::ProtoErrCode, message: &str) -> String {
    if *code == maknae_proto::ProtoErrCode::Protected {
        if let (Some(path), Some((list, entry))) = (path, maknae_proto::protected_parts(message)) {
            return protected_line(path, list, entry);
        }
    }
    format!("maknae: daemon refused: {code:?}: {message}")
}

/// A payload's kind, for messages that must not carry its content.
fn payload_kind(p: &Payload) -> &'static str {
    match p {
        Payload::Pong => "pong",
        Payload::Whoami(_) => "whoami",
        Payload::ConfigView(_) => "config view",
        Payload::Status(_) => "status",
        Payload::SubjectList(_) => "subject list",
        Payload::MutationAttempt(_) => "mutation attempt",
        Payload::PromptReply(_) => "prompt reply",
        Payload::Baseline(_) => "baseline view",
        Payload::Containment(_) => "containment",
        Payload::ConversationOpened(_) => "conversation opened",
        Payload::ConversationClosed(_) => "conversation closed",
        Payload::ConversationList(_) => "conversation list",
        Payload::ConversationDeleted { .. } => "conversation deleted",
        Payload::Stat(_) => "stat",
        Payload::ListGrant(_) => "listing",
        Payload::ListContinue => "listing continuation",
        Payload::TaskAccepted(_) => "task accepted",
        Payload::TaskState(_) => "task state",
        Payload::TaskAcknowledged(_) => "task acknowledged",
        Payload::StoppedAll(_) => "stop of all work",
        Payload::TaskList(_) => "task list",
        Payload::TaskReports(_) => "task reports",
        Payload::TaskDelivered(_) => "task delivery",
        Payload::TaskFollowUps(_) => "task follow-ups",
        Payload::TaskIdle => "task idle",
        Payload::Agents(_) => "agent list",
        Payload::HeldTasks(_) => "held task list",
        Payload::HeldReleased(_) => "held task release",
        Payload::Incidents(_) => "incident list",
        Payload::Notices(_) => "notice list",
        Payload::NoticeAcknowledged(_) => "notice acknowledgement",
        Payload::CertRevoked(_) => "cert revocation",
        Payload::ToolCatalog(_) => "tool catalog",
        Payload::ToolForms(_) => "tool forms",
        Payload::BoardPosted(_) => "board post",
        Payload::BoardPage(_) => "board page",
        Payload::BoardSettings(_) => "board settings",
        Payload::BoardCleared(_) => "board cleared",
        Payload::BoardListing(_) => "board listing",
        Payload::BoardSeen => "board seen",
        Payload::ToolPermitted { .. } => "tool permitted",
        Payload::ToolPermittedProxy { .. } => "tool permitted",
        Payload::RunCredentials { .. } => "run credentials",
        Payload::RunStarted { .. } => "run started",
        Payload::WebPermitted { .. } => "web permitted",
    }
}

/// The accept operand; Debug shows only the prefix the trail carries.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AcceptHash(String);

impl AcceptHash {
    fn short(&self) -> &str {
        self.0.get(..12).unwrap_or("")
    }
}

impl From<String> for AcceptHash {
    fn from(hash: String) -> Self {
        Self(hash)
    }
}

impl std::fmt::Debug for AcceptHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sha384:{}", self.short())
    }
}

impl From<Verb> for maknae_proto::Verb {
    fn from(v: Verb) -> Self {
        match v {
            Verb::Ping => maknae_proto::Verb::Ping,
            Verb::Whoami => maknae_proto::Verb::Whoami,
            Verb::ToolCatalog => maknae_proto::Verb::ToolCatalog {},
            Verb::Read { path, page } => maknae_proto::Verb::Read {
                path,
                conversation: None,
                page,
            },
            Verb::Write { path } => maknae_proto::Verb::FsWrite {
                path,
                content_length: 0,
                mode: maknae_proto::WriteMode::Existing,
                conversation: None,
            },
            Verb::Delete { path, recursive } => maknae_proto::Verb::FsDelete {
                path,
                recursive,
                conversation: None,
            },
            Verb::Mkdir { path, parents } => maknae_proto::Verb::FsMkdir {
                path,
                parents,
                components: Vec::new(),
                conversation: None,
            },
            Verb::AdminStatus => maknae_proto::Verb::AdminStatus,
            Verb::AdminConfigShow => maknae_proto::Verb::AdminConfigShow,
            Verb::AdminSubjectList => maknae_proto::Verb::AdminSubjectList,
            Verb::AdminBaselineShow => maknae_proto::Verb::AdminBaselineShow,
            Verb::AdminBaselineAccept { hash } => {
                maknae_proto::Verb::AdminBaselineAccept { hash: hash.0 }
            }
            Verb::Contain { target, reason } => maknae_proto::Verb::AdminContain { target, reason },
            Verb::Release { target } => maknae_proto::Verb::AdminRelease { target },
            Verb::HeldList { filter } => maknae_proto::Verb::AdminHeldList {
                filter,
                after: None,
            },
            Verb::HeldRelease { target } => maknae_proto::Verb::AdminHeldRelease {
                target,
                after: None,
            },
            Verb::NoticeAcknowledge { id } => maknae_proto::Verb::AdminNoticeAcknowledge { id },
            Verb::CertRevoke { serial } => maknae_proto::Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(serial.into()),
            },
            Verb::SessionList { .. } => maknae_proto::Verb::SessionList { cursor: None },
            Verb::SessionClose { conversation } => {
                maknae_proto::Verb::SessionClose { conversation }
            }
            Verb::BoardSettings { .. } => maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings { set: None },
            },
            Verb::BoardClear => maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Clear,
            },
            Verb::BoardSeen => maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Seen { through: u64::MAX },
            },
            Verb::BoardWatch { .. } => maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings { set: None },
            },
            Verb::BoardList { want, before, .. } => maknae_proto::Verb::BoardList {
                before,
                new: want == crate::board::ListWant::New,
            },
        }
    }
}

fn request_from_input(
    verb: Verb,
    content_max: usize,
    input: &mut impl std::io::Read,
) -> Result<(maknae_proto::Verb, Option<maknae_proto::Bytes>), String> {
    let mut request: maknae_proto::Verb = verb.into();
    let maknae_proto::Verb::FsWrite { content_length, .. } = &mut request else {
        return Ok((request, None));
    };
    let cap = content_max.checked_add(1).ok_or("invalid prompt budget")?;
    let mut bytes = zeroize::Zeroizing::new(vec![0; cap]);
    let mut used = 0;
    loop {
        match input.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => {
                used += n;
                if used > content_max {
                    return Err("stdin content exceeds the configured prompt budget".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("reading stdin: {e}")),
        }
    }
    *content_length = used as u64;
    bytes.truncate(used);
    Ok((request, Some(maknae_proto::Bytes::new(bytes))))
}

fn absolute_path(path: PathBuf) -> Result<String, String> {
    std::path::absolute(path)
        .map_err(|e| format!("cannot absolutize path: {e}"))?
        .into_os_string()
        .into_string()
        .map_err(|_| "path is not valid UTF-8".into())
}

/// The CLI's document, then the FIPS provider installed, then the transport section.
pub(crate) fn cli_config() -> Result<(PathBuf, Document, TransportConfig), String> {
    let dir = resolve_config_dir();

    // Loaded once with every section registered, never again under a narrower registry.
    let document = load_config(&dir, &cli_config_specs()).map_err(|e| e.to_string())?;
    maknae_vault::init_crypto(Path::new(maknae_vault::HOST_EXTERNAL_PATH))?;
    let transport =
        transport_from_section(document.section(TRANSPORT_SECTION)).map_err(|e| e.to_string())?;
    Ok((dir, document, transport))
}

/// The host's public issuer as trust, and the kernel's name in the CLI's trust domain.
pub(crate) fn kernel_trust(document: &Document) -> Result<(Arc<ControlTrust>, SanRule), String> {
    let copy = Path::new(maknae_vault::HOST_EXTERNAL_PATH);
    let settings =
        maknae_vault::load_settings(copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    trust_from(
        document,
        maknae_vault::read_public_issuer,
        settings.internal,
    )
}

fn trust_from(
    document: &Document,
    issuer: impl FnOnce() -> Result<CaBundle, VaultError>,
    internal: maknae_crypto::Internal,
) -> Result<(Arc<ControlTrust>, SanRule), String> {
    let deployment_id = maknae_vault::deployment_id_of(document).map_err(|e| e.to_string())?;
    let issuer = issuer().map_err(|e| e.to_string())?;
    let trust = ControlTrust::from_pin(&issuer, maknae_vault::Crl::none(), internal)
        .map_err(|e| e.to_string())?;
    let kernel = SanRule::for_plane(maknae_vault::Plane::Kernel, &deployment_id);
    Ok((trust, kernel))
}

/// The full round trip: resolve config → connect → request/response → print.
/// Returns `Ok(true)` on a successful verb response, `Ok(false)` when the daemon
/// returned a `ProtoError` (already printed to stderr — the caller maps this to a
/// non-zero exit), `Err` for any earlier (config/connect/frame) failure.
async fn execute(verb: Verb) -> Result<bool, String> {
    execute_in(verb, cli_config, kernel_trust).await
}

async fn execute_in(
    verb: Verb,
    config: impl FnOnce() -> Result<(PathBuf, Document, TransportConfig), String>,
    trust: impl FnOnce(&Document) -> Result<(Arc<ControlTrust>, SanRule), String>,
) -> Result<bool, String> {
    let mut ending = match verb {
        Verb::BoardWatch { .. } => {
            Some(crate::screen::run::Ending::register().map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    let (_, document, transport) = config()?;

    let (request, content) = request_from_input(
        verb.clone(),
        transport.prompt_max_bytes,
        &mut std::io::stdin().lock(),
    )?;

    let (trust, kernel) = trust(&document)?;
    let trip = round_trip(verb, request, content, &transport, &trust, &kernel);
    match ending.as_mut() {
        Some(ending) => tokio::select! {
            biased;
            _ = ending.next() => Ok(true),
            outcome = trip => outcome,
        },
        None => trip.await,
    }
}

/// Connect → request → (bounded) response → print. Returns `Ok(true)` on a served
/// verb, `Ok(false)` on a daemon `ProtoError` (already printed), `Err` on any
/// transport/codec/timeout failure.
///
/// On this file's wire path, result printing lives here and in [`print_payload_for_verb`];
/// `maknae -p` prints its own (`agent::print_end`). The sendable core is
/// [`send_verb`], which prints no result, so a caller that sends many verbs is not also
/// a printer. Its arming line (`cannot prepare filesystem operation`) and the attempt's
/// stop line go to the `diag` sink, which this file prints to stderr.
async fn round_trip(
    verb: Verb,
    request_verb: maknae_proto::Verb,
    content: Option<maknae_proto::Bytes>,
    transport: &maknae_config::TransportConfig,
    trust: &Arc<ControlTrust>,
    kernel: &SanRule,
) -> Result<bool, String> {
    if let Verb::SessionList { cwd } = &verb {
        let entries = maknae_agent::conversations::list_all(|v| async move {
            send_verb(
                v,
                None,
                maknae_loop::mutation::WriteCheck::Unchecked,
                transport,
                std::sync::Arc::clone(trust),
                kernel.clone(),
                &mut |l| errln!("{l}"),
            )
            .await
            .map(maknae_agent::wire::WireOutcome::from)
        })
        .await?;
        for v in maknae_agent::conversations::in_cwd(entries, cwd.as_deref()) {
            println!("{}", conversation_line(&v));
        }
        return Ok(true);
    }
    let board_send = |v| async move {
        send_verb(
            v,
            None,
            maknae_loop::mutation::WriteCheck::Unchecked,
            transport,
            std::sync::Arc::clone(trust),
            kernel.clone(),
            &mut |l| errln!("{l}"),
        )
        .await
        .map(maknae_agent::wire::WireOutcome::from)
    };
    if let Verb::BoardSettings { change } = &verb {
        let said = crate::board::settings(*change, board_send).await;
        return Ok(print_said(
            &said,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    if let Verb::BoardClear = &verb {
        let said = crate::board::clear(board_send).await;
        return Ok(print_said(
            &said,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    if let Verb::BoardSeen = &verb {
        let said = crate::board::seen(board_send).await;
        return Ok(print_said(
            &said,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    if let Verb::BoardWatch { interval } = &verb {
        let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
        let said = crate::board::watch(
            std::time::Duration::from_secs(u64::from(*interval)),
            &mut out,
            &mut err,
            board_send,
            tokio::time::sleep,
            std::time::Instant::now,
        )
        .await;
        return Ok(print_said(
            &said,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ));
    }
    if let Verb::BoardList {
        want,
        before,
        attachments,
    } = &verb
    {
        let (listed, stop) = crate::board::list(*want, *before, board_send).await;
        return show_listing(
            *want,
            *attachments,
            &listed,
            stop,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr(),
        );
    }
    if let Verb::Read { path, page: None } = &verb {
        let mut stdout = std::io::stdout().lock();
        return maknae_loop::mutation::stream_pages(
            |p| {
                let v = maknae_proto::Verb::Read {
                    path: path.clone(),
                    conversation: None,
                    page: Some(p),
                };
                async move {
                    match send_verb(
                        v,
                        None,
                        maknae_loop::mutation::WriteCheck::Unchecked,
                        transport,
                        std::sync::Arc::clone(trust),
                        kernel.clone(),
                        &mut |l| errln!("{l}"),
                    )
                    .await?
                    {
                        SentOutcome::ReadDone { read } => Ok(read),
                        SentOutcome::Refused { code, message, .. } => {
                            errln!("{}", refusal_line(Some(path), &code, &message));
                            Ok(None)
                        }
                        _ => Err("protocol error: a read answered with something else".into()),
                    }
                }
            },
            &mut stdout,
        )
        .await;
    }
    if let Verb::AdminStatus = &verb {
        return status_pages(
            |v| async move {
                send_verb(
                    v,
                    None,
                    maknae_loop::mutation::WriteCheck::Unchecked,
                    transport,
                    std::sync::Arc::clone(trust),
                    kernel.clone(),
                    &mut |l| errln!("{l}"),
                )
                .await
            },
            &mut |l| println!("{l}"),
            &mut |l| errln!("{l}"),
        )
        .await;
    }
    if matches!(verb, Verb::HeldList { .. } | Verb::HeldRelease { .. }) {
        return held_pages(
            &verb,
            |v| async move {
                send_verb(
                    v,
                    None,
                    maknae_loop::mutation::WriteCheck::Unchecked,
                    transport,
                    std::sync::Arc::clone(trust),
                    kernel.clone(),
                    &mut |l| errln!("{l}"),
                )
                .await
            },
            &mut |l| println!("{l}"),
        )
        .await;
    }
    match send_verb(
        request_verb,
        content,
        maknae_loop::mutation::WriteCheck::Unchecked,
        transport,
        std::sync::Arc::clone(trust),
        kernel.clone(),
        &mut |l| errln!("{l}"),
    )
    .await?
    {
        SentOutcome::Payload(payload) => {
            // The daemon returned SOME successful payload — but it must be the payload
            // for the verb WE sent. A `Payload::Pong` for a `whoami` (or vice-versa) is
            // a protocol violation, not a result to print; propagate Err so the CLI
            // exits non-zero.
            print_payload_for_verb(verb, payload)?;
            Ok(true)
        }
        SentOutcome::WriteDone { applied, .. } => Ok(applied),
        SentOutcome::NotAttempted { why } => Err(why),
        SentOutcome::ReadDone { read: Some(r) } => {
            // Raw bytes, no trailing newline, no lossy conversion — a
            // non-UTF-8 file is legal content.
            use std::io::Write;
            std::io::stdout()
                .write_all(&r.content)
                .map_err(|e| format!("writing content to stdout: {e}"))?;
            match r.page.next {
                Some((line, column)) => errln!("next: line {line} column {column}"),
                None => errln!("eof"),
            }
            Ok(true)
        }
        SentOutcome::ReadDone { read: None } => Ok(false),
        SentOutcome::Refused { code, message, .. } => {
            errln!("{}", refusal_line(verb.path(), &code, &message));
            Ok(false)
        }
    }
}

fn kernel_graph_line(revision: Option<u64>, anchor: Option<&str>) -> Option<String> {
    match (revision, anchor) {
        (Some(r), Some(a)) => Some(format!("kernel graph: revision {r} ({a})")),
        _ => None,
    }
}

fn status_lines(s: &maknae_proto::StatusView) -> Vec<String> {
    let mut lines = vec![
        format!("version               {}", s.version),
        format!("protocol_version      {}", s.protocol_version),
        format!("listener              {}", s.listener),
        format!("authz_backend         {}", s.authz_backend),
        format!("classification_policy {}", s.classification_policy),
        format!(
            "plane_key             {}",
            s.plane_key
                .as_deref()
                .map_or_else(|| "not reported".to_string(), terminal_safe)
        ),
        format!(
            "external_at_start     {}",
            match s.external.is_empty() {
                true => "not reported".to_string(),
                false => terminal_safe(&s.external.join(" ")),
            }
        ),
        format!(
            "internal_at_start     {}",
            match s.internal.is_empty() {
                true => "not reported".to_string(),
                false => terminal_safe(&s.internal.join(" ")),
            }
        ),
    ];
    lines.extend(kernel_graph_line(
        s.kernel_graph_revision,
        s.kernel_graph_anchor.as_deref(),
    ));
    lines.extend(identity_problems_line(&s.identity_problem_counts));
    lines.extend(s.baseline_pending.iter().map(|l| terminal_safe(l)));
    lines.extend(identity_sync_line(&s.identity_sync));
    lines.extend(containment_status_line(&s.containment));
    lines.extend(control_status_line(&s.control));
    lines.extend(liveness_status_line(&s.liveness));
    lines
}

fn liveness_status_line(entries: &[String]) -> Option<String> {
    entries_line("liveness", entries)
}

fn control_status_line(entries: &[String]) -> Option<String> {
    entries_line("control", entries)
}

fn entries_line(label: &str, entries: &[String]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    Some(format!(
        "{label}: {}",
        entries
            .iter()
            .map(|e| terminal_safe(e))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn containment_status_line(entries: &[String]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let count = |key: &str| {
        entries
            .iter()
            .find_map(|e| e.strip_prefix(key)?.strip_prefix('=')?.parse::<u64>().ok())
    };
    let (Some(subjects), Some(refused)) = (count("subjects"), count("kernel_refused")) else {
        return Some(format!(
            "containment: {}",
            entries
                .iter()
                .map(|e| terminal_safe(e))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    Some(format!(
        "containment: {subjects} contained, {refused} refused kernel containments"
    ))
}

fn target_operand(
    user: Option<String>,
    uid: Option<u32>,
) -> Result<maknae_proto::ContainTarget, String> {
    match (user, uid) {
        (Some(name), None) => Ok(maknae_proto::ContainTarget::Name(name)),
        (None, Some(uid)) => Ok(maknae_proto::ContainTarget::Uid(uid)),
        _ => Err("maknae: name a user or give --uid, not both".into()),
    }
}

fn contain_verb(user: Option<String>, uid: Option<u32>, reason: String) -> Result<Verb, String> {
    let refuse = |e: maknae_proto::OperandError| format!("maknae: {e}");
    let reason = maknae_proto::contain_reason(&reason).map_err(refuse)?;
    let target = maknae_proto::contain_target(&target_operand(user, uid)?).map_err(refuse)?;
    Ok(Verb::Contain {
        target,
        reason: reason.into(),
    })
}

fn release_verb(user: Option<String>, uid: Option<u32>) -> Result<Verb, String> {
    let target = maknae_proto::contain_target(&target_operand(user, uid)?)
        .map_err(|e| format!("maknae: {e}"))?;
    Ok(Verb::Release { target })
}

fn held_verb(args: HeldArgs) -> Result<Verb, String> {
    match args.sub {
        None => Ok(Verb::HeldList {
            filter: held_filter(args.user, args.uid, args.agent)?,
        }),
        Some(HeldCommand::Release {
            task,
            user,
            uid,
            agent,
        }) => Ok(Verb::HeldRelease {
            target: held_target(task, user, uid, agent)?,
        }),
    }
}

fn held_filter(
    user: Option<String>,
    uid: Option<u32>,
    agent: Option<String>,
) -> Result<Option<maknae_proto::HeldFilter>, String> {
    match (user.is_some() || uid.is_some(), agent) {
        (false, None) => Ok(None),
        (true, None) => Ok(Some(maknae_proto::HeldFilter::User(account_target(
            user, uid,
        )?))),
        (false, Some(agent)) => Ok(Some(maknae_proto::HeldFilter::Agent(agent_operand(
            &agent,
        )?))),
        (true, Some(_)) => Err("maknae: name an account or an agent, not both".into()),
    }
}

fn held_target(
    task: Option<String>,
    user: Option<String>,
    uid: Option<u32>,
    agent: Option<String>,
) -> Result<maknae_proto::HeldTarget, String> {
    match (task, held_filter(user, uid, agent)?) {
        (Some(task), None) => maknae_proto::TaskRef::parse(&task)
            .map(maknae_proto::HeldTarget::Task)
            .map_err(|_| {
                "maknae: a task is 32 lowercase hex characters, as `maknae held` prints it".into()
            }),
        (None, Some(maknae_proto::HeldFilter::User(t))) => Ok(maknae_proto::HeldTarget::User(t)),
        (None, Some(maknae_proto::HeldFilter::Agent(a))) => Ok(maknae_proto::HeldTarget::Agent(a)),
        _ => Err("maknae: name one task, one account or one agent".into()),
    }
}

fn account_target(
    user: Option<String>,
    uid: Option<u32>,
) -> Result<maknae_proto::ContainTarget, String> {
    maknae_proto::contain_target(&target_operand(user, uid)?).map_err(|e| format!("maknae: {e}"))
}

fn agent_operand(agent: &str) -> Result<String, String> {
    maknae_config::AgentId::parse(agent)
        .map(|id| id.as_str().to_string())
        .map_err(|_| "maknae: not an agent id; `maknae agent list` names them".into())
}

fn held_line(v: &maknae_proto::HeldView) -> String {
    use maknae_proto::{HeldCause as C, TaskState as S};
    let from = match v.held_from {
        S::Held => "unknown",
        s => crate::tasking::text::state_word(s),
    };
    let cause = match v.held_for {
        Some(C::Tasker) => "tasker contained",
        Some(C::Root) => "root contained",
        Some(C::Agent) => "agent contained",
        None => "unknown",
    };
    let since = v.held_secs.and_then(|s| u64::try_from(s).ok()).map_or_else(
        || "unknown".to_string(),
        |s| maknae_proto::epoch_to_rfc3339(s, 0),
    );
    format!(
        "{}  {}  {}  held from {from}  cause {cause}  held since {since}",
        v.view.task.to_id(),
        terminal_safe(&v.view.agent),
        terminal_safe(&v.tasker),
    )
}

fn release_line(o: &maknae_proto::ReleaseOutcome) -> String {
    use maknae_proto::ReleaseResult as R;
    let task = o.task.to_id();
    let refused = |why: &str| format!("{task} refused: {why}");
    match (o.result, &o.parent, o.state) {
        (R::Released, _, Some(s)) => format!(
            "{task} released, now {}",
            crate::tasking::text::state_word(s)
        ),
        (R::Released, _, None) => format!("{task} released"),
        (R::TaskerContained, ..) => refused("tasker still contained"),
        (R::RootContained, ..) => refused("root still contained"),
        (R::AgentContained, ..) => refused("agent still contained"),
        (R::TaskerUnresolved, ..) => refused("tasker unresolved (its agent is no longer enrolled)"),
        (R::RootUnresolved, ..) => refused("root unresolved (its agent is no longer enrolled)"),
        (R::ParentHeld, Some(p), _) => {
            let p = p.to_id();
            refused(&format!(
                "parent {p} is held; release it first: maknae held release {p}"
            ))
        }
        (R::ParentHeld, None, _) => refused("parent held"),
        (R::NotHeld, ..) => refused("not held"),
        (R::Unknown, ..) => refused("no such task"),
        (R::Unauthorized, ..) => format!("{task} not authorized; check your admin.release grant"),
        (R::NotDone, ..) => format!("{task} not done; try again"),
        (R::OutcomeUnknown, ..) => {
            format!("{task} outcome unknown; run maknae held to see whether it is still held")
        }
    }
}

fn when(secs: u64) -> String {
    maknae_proto::epoch_to_rfc3339(secs, 0)
}

fn reported_by(component: Option<&str>) -> String {
    component.map_or_else(|| "a component".to_string(), terminal_safe)
}

/// The lines every incident and notice ends with.
fn follow_up_lines(agent: &str, audit: String, id: u64) -> impl Iterator<Item = String> {
    let log = maknae_config::AgentId::parse(agent).ok().map(|agent| {
        format!(
            "  process log: {}",
            crate::enroll::agent_process_log(&agent)
        )
    });
    log.into_iter().chain([
        format!("  audit trail: records with {audit}"),
        format!("  acknowledge: maknae notice-acknowledge {id}"),
    ])
}

fn incident_lines(i: &maknae_proto::IncidentView) -> Vec<String> {
    use maknae_proto::NoticeTrigger as T;
    let agent = terminal_safe(&i.agent);
    let mut lines = vec![format!(
        "incident {}  agent {agent}  contained {} since {}  opened {}",
        i.id,
        terminal_safe(&i.contained),
        when(i.since_secs),
        when(i.opened_secs),
    )];
    lines.extend(i.task.map(|t| format!("  task {} run {}", t.task, t.run)));
    let seen = match i.trigger {
        T::Acted => "sent a request after acknowledging it was stopped".to_string(),
        T::Unacknowledged => {
            "still sending requests 30 seconds after the containment, unacknowledged".to_string()
        }
        T::StillRunning => format!(
            "{} reported work still running 30 seconds after the containment",
            reported_by(i.component.as_deref())
        ),
    };
    lines.push(format!("  {seen}; requests refused: {}", i.refused));
    if i.session_down {
        lines.push("  its control session is down; it may not have been told".to_string());
    }
    if i.contained.strip_prefix("agent:") == Some(i.agent.as_str()) {
        lines.push(format!(
            "  Treat all of agent {agent}'s tasks as suspect, not only the one named here."
        ));
    }
    lines.push(
        "  Maknae has nothing stronger than containment. Check the agent's process log and the host."
            .to_string(),
    );
    lines.extend(follow_up_lines(
        &i.agent,
        format!("subject.agent {agent}"),
        i.id,
    ));
    lines
}

fn notice_lines(n: &maknae_proto::NoticeView) -> Vec<String> {
    use maknae_proto::NoticeTrigger as T;
    let mut lines = vec![format!(
        "notice {}  task {} run {}  agent {}  tasker {}  stopped {}  opened {}",
        n.id,
        n.task,
        n.run,
        terminal_safe(&n.agent),
        terminal_safe(&n.tasker),
        when(n.stopped_secs),
        when(n.opened_secs),
    )];
    let seen = match n.trigger {
        T::Acted => "acted after acknowledging the stop".to_string(),
        T::Unacknowledged => "cited the task without acknowledging the stop".to_string(),
        T::StillRunning => format!(
            "{} reported work still running 30 seconds after the stop",
            reported_by(n.component.as_deref())
        ),
    };
    lines.push(format!("  {seen}; requests refused: {}", n.refused));
    lines.push(format!(
        "  other active tasks: {} (people: {})",
        n.other_tasks, n.other_people
    ));
    if n.at_limit {
        lines.push(
            "  this agent is at its limit of open notices; no more open until one is acknowledged"
                .to_string(),
        );
    }
    lines.extend(follow_up_lines(
        &n.agent,
        format!("subject.task_id {}", n.task),
        n.id,
    ));
    lines
}

/// `maknae status`: the open containment incidents, then the open stop notices, then the
/// daemon's posture. A list that fails keeps the rest and the answer is `false`.
async fn status_pages<F, Fut>(
    mut send: F,
    emit: &mut dyn FnMut(String),
    diag: &mut dyn FnMut(String),
) -> Result<bool, String>
where
    F: FnMut(maknae_proto::Verb) -> Fut,
    Fut: std::future::Future<Output = Result<SentOutcome, String>>,
{
    use maknae_proto::NoticeKind as K;
    let status = match send(maknae_proto::Verb::AdminStatus).await? {
        SentOutcome::Payload(Payload::Status(s)) => s,
        SentOutcome::Payload(p) => {
            return Err(format!(
                "protocol error: daemon returned a {} payload for a status request",
                payload_kind(&p)
            ))
        }
        SentOutcome::NotAttempted { why } => return Err(why),
        SentOutcome::Refused { code, message, .. } => {
            diag(refusal_line(None, &code, &message));
            return Ok(false);
        }
        _ => return Err("protocol error: a status request answered with something else".into()),
    };
    let mut complete = true;
    for (kind, open) in [(K::Incident, status.incidents), (K::Stop, status.notices)] {
        if open > 0 {
            complete &= report_pages(kind, open, &mut send, emit, diag).await;
        }
    }
    status_lines(&status).into_iter().for_each(emit);
    Ok(complete)
}

/// One section of the status, every page of it. Without `admin.notice.list` it is the
/// count alone.
async fn report_pages<F, Fut>(
    kind: maknae_proto::NoticeKind,
    open: u64,
    send: &mut F,
    emit: &mut dyn FnMut(String),
    diag: &mut dyn FnMut(String),
) -> bool
where
    F: FnMut(maknae_proto::Verb) -> Fut,
    Fut: std::future::Future<Output = Result<SentOutcome, String>>,
{
    use maknae_proto::NoticeKind as K;
    let (count, heading, list) = match kind {
        K::Incident => (
            format!("containment incidents: {open} open"),
            format!("CONTAINMENT INCIDENT: {open} open. An agent or its work went on after a containment. A compromise is possible, not proven."),
            "an incident list",
        ),
        K::Stop => (
            format!("not stopping: {open} open"),
            format!("not stopping: {open} open"),
            "a notice list",
        ),
    };
    let mut after = None;
    let mut headed = false;
    let why = loop {
        let payload = match send(maknae_proto::Verb::AdminNoticeList { kind, after }).await {
            Ok(SentOutcome::Payload(p)) => p,
            Ok(SentOutcome::Refused {
                code: maknae_proto::ProtoErrCode::Unauthorized,
                ..
            }) if !headed => {
                emit(format!("{count} (admin.notice.list shows them)"));
                return true;
            }
            Ok(SentOutcome::Refused { code, message, .. }) => {
                break refusal_line(None, &code, &message)
            }
            Ok(SentOutcome::NotAttempted { why }) | Err(why) => break format!("maknae: {why}"),
            Ok(_) => {
                break "maknae: protocol error: a list request answered with something else".into()
            }
        };
        let (lines, next): (Vec<String>, _) = match (kind, payload) {
            (K::Incident, Payload::Incidents(page)) => (
                page.entries.iter().flat_map(incident_lines).collect(),
                page.next,
            ),
            (K::Stop, Payload::Notices(page)) => (
                page.entries.iter().flat_map(notice_lines).collect(),
                page.next,
            ),
            (_, p) => {
                break format!(
                    "maknae: protocol error: daemon returned a {} payload for {list} request",
                    payload_kind(&p)
                )
            }
        };
        if !headed {
            emit(heading.clone());
            headed = true;
        }
        lines.into_iter().for_each(&mut *emit);
        match next {
            Some(id) => after = Some(id),
            None => return true,
        }
    };
    if !headed {
        emit(count);
    }
    diag(why);
    false
}

fn cert_revoke_verb(serial: &str) -> Result<Verb, String> {
    let digits = serial.as_bytes();
    let refused = || {
        format!(
            "maknae: a serial is 1 to {} bytes in hexadecimal, two digits to a byte",
            maknae_proto::CERT_SERIAL_MAX_BYTES
        )
    };
    if !digits.len().is_multiple_of(2) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(refused());
    }
    let bytes = digits
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(refused)?;
    let serial = maknae_proto::cert_serial(&bytes).ok_or_else(refused)?;
    Ok(Verb::CertRevoke {
        serial: serial.to_vec(),
    })
}

fn revoked_line(serial: &[u8], until: u64) -> String {
    let hex: String = serial.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "serial {hex} is revoked; its certificate ends by {until} (Unix time), and the serial stays listed until {} hours after that. The kernel replaces its own; any other component stays cut off until it is restarted",
        maknae_proto::CERT_REVOKED_KEPT_SECS / 3_600
    )
}

/// Writes, as PEM, the root certificate read from its public copy in `dir`, once the copy and
/// `dir` are held to `owner`.
fn ca_show(dir: &Path, owner: u32, out: &mut impl std::io::Write) -> Result<(), String> {
    let name = Path::new(maknae_vault::ROOT_CA_FILE);
    let refused = |e: &dyn std::fmt::Display| format!("maknae: {}: {e}", dir.join(name).display());
    let anchor = maknae_io::open_anchor(
        dir,
        maknae_io::AnchorRequired {
            owner: Some(owner),
            mode_mask: Some(0o022),
        },
        maknae_io::StrategyPref::Auto,
    )
    .map_err(|e| refused(&e))?;
    let pem = anchor
        .read(
            name,
            None,
            maknae_io::TargetRequired {
                owner: Some(owner),
                mode_mask: Some(0o022),
                nlink_exactly_one: true,
                regular_file: true,
                max_bytes: Some(maknae_vault::MAX_PUBLIC_ISSUER_BYTES as u64),
            },
        )
        .map_err(|e| refused(&e))?
        .value;
    let der = maknae_vault::certificate_der_from_pem(&pem).map_err(|e| refused(&e))?;
    out.write_all(maknae_vault::certificate_pem(&der).as_bytes())
        .map_err(|e| format!("maknae: {e}"))
}

fn ca_show_exit() -> ExitCode {
    let shown =
        crate::enroll::seal_pub_home(cfg!(target_os = "macos"), crate::enroll::read_os_release)
            .map_err(|e| format!("maknae: {e}"))
            .and_then(|home| {
                ca_show(
                    maknae_vault::public_home_dir(home),
                    0,
                    &mut std::io::stdout(),
                )
            });
    match shown {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            crate::stderr::line(&mut std::io::stderr(), format_args!("{e}"));
            ExitCode::FAILURE
        }
    }
}

fn acknowledged_line(a: &maknae_proto::NoticeAcknowledged) -> Result<String, String> {
    use maknae_proto::NoticeKind as K;
    match a.was {
        Some(K::Incident) => Ok(format!("incident {} acknowledged", a.id)),
        Some(K::Stop) => Ok(format!("notice {} acknowledged", a.id)),
        None => Err(format!("nothing is open under {}", a.id)),
    }
}

async fn held_pages<F, Fut>(
    verb: &Verb,
    mut send: F,
    emit: &mut dyn FnMut(String),
) -> Result<bool, String>
where
    F: FnMut(maknae_proto::Verb) -> Fut,
    Fut: std::future::Future<Output = Result<SentOutcome, String>>,
{
    use maknae_proto::ReleaseResult as R;
    let mut after = None;
    let mut all_released = true;
    loop {
        let wire = match verb {
            Verb::HeldList { filter } => maknae_proto::Verb::AdminHeldList {
                filter: filter.clone(),
                after: after.take(),
            },
            Verb::HeldRelease { target } => maknae_proto::Verb::AdminHeldRelease {
                target: target.clone(),
                after: after.take(),
            },
            other => {
                return Err(format!(
                    "protocol error: a {} request is not a held request",
                    other.kind()
                ))
            }
        };
        let payload = match send(wire).await? {
            SentOutcome::Payload(p) => p,
            SentOutcome::NotAttempted { why } => return Err(why),
            SentOutcome::Refused { code, message, .. } => {
                errln!("{}", refusal_line(None, &code, &message));
                return Ok(false);
            }
            _ => return Err("protocol error: a held request answered with something else".into()),
        };
        let next =
            match (verb, payload) {
                (Verb::HeldList { .. }, Payload::HeldTasks(page)) => {
                    page.entries.iter().for_each(|e| emit(held_line(e)));
                    page.next
                }
                (Verb::HeldRelease { .. }, Payload::HeldReleased(page)) => {
                    page.outcomes.iter().for_each(|o| emit(release_line(o)));
                    all_released &= page.outcomes.iter().all(|o| o.result == R::Released);
                    if page.outcomes.iter().any(|o| {
                        matches!(o.result, R::NotDone | R::OutcomeUnknown | R::Unauthorized)
                    }) {
                        return Ok(false);
                    }
                    if page.posts_released > 0 {
                        emit(format!("{} post hold(s) lifted", page.posts_released));
                    }
                    if page.next.is_none() && page.posts_held > 0 {
                        emit(format!("{} post hold(s) remain", page.posts_held));
                        all_released = false;
                    }
                    page.next
                }
                (v, p) => {
                    print_payload_for_verb(v.clone(), p)?;
                    return Ok(false);
                }
            };
        match next {
            Some(cursor) => after = Some(cursor),
            None => return Ok(all_released),
        }
    }
}

fn containment_line(verb: &Verb, v: &maknae_proto::ContainmentView) -> Result<String, String> {
    use maknae_proto::ContainmentOutcome as O;
    if !matches!(
        verb,
        Verb::Contain { .. }
            | Verb::Release { .. }
            | Verb::HeldList { .. }
            | Verb::HeldRelease { .. }
    ) {
        return Err(format!(
            "protocol error: daemon returned a containment payload for a {} request",
            verb.kind()
        ));
    }
    let landed = |what: &str| match (v.target_uid, v.revision) {
        (Some(uid), Some(rev)) => Ok(format!("{what} uid {uid} (revision {rev})")),
        _ => Err("protocol error: a containment without a uid and revision".to_string()),
    };
    match v.outcome {
        O::Contained => Ok(format!(
            "{}; sudo maknae policy sync writes it into bindings.yaml",
            landed("contained")?
        )),
        O::Released => Ok(format!(
            "{}; writing it into bindings.yaml needs sudo maknae policy sync at a terminal: the automatic sync never installs a release",
            landed("released")?
        )),
        O::AlreadyContained | O::NotContained => Ok(v.outcome.text().to_string()),
        O::LastReleaser
        | O::SelfContainWithoutRelease
        | O::Busy
        | O::Stopping
        | O::NoExplicitBindings
        | O::UnknownAccount
        | O::LookupUnavailable => Err(v.outcome.text().to_string()),
    }
}

fn identity_sync_line(entries: &[String]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let count = |key: &str| {
        entries
            .iter()
            .find_map(|e| e.strip_prefix(key)?.strip_prefix('=')?.parse::<u64>().ok())
    };
    let known = |e: &str| matches!(e, "file=lost" | "mirror=stale");
    let (Some(unsynced), Some(conflicts)) = (count("unsynced"), count("conflict")) else {
        return Some(format!(
            "identity sync: {}",
            entries
                .iter()
                .map(|e| terminal_safe(e))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    let mut parts = vec![
        format!("{unsynced} unsynced"),
        format!("{conflicts} conflicts"),
    ];
    for e in entries.iter().filter(|e| known(e)) {
        parts.push(match e.as_str() {
            "file=lost" => "bindings.yaml lost".into(),
            _ => "mirror stale".into(),
        });
    }
    Some(format!("identity sync: {}", parts.join(", ")))
}

fn baseline_lines(v: &maknae_proto::BaselineView) -> Vec<String> {
    if v.state == "none" {
        return vec!["no baseline change is pending".into()];
    }
    let hash = terminal_safe(&v.hash);
    let apply = if v.apply.is_empty() { "-" } else { &v.apply };
    let mut lines = vec![
        format!("state      {}", terminal_safe(&v.state)),
        format!("source     {}", terminal_safe(&v.source)),
        format!("apply      {}", terminal_safe(apply)),
        format!("hash       {hash}"),
    ];
    lines.extend(v.changes.iter().map(|c| format!("  {}", terminal_safe(c))));
    match v.state.as_str() {
        "pending" => lines.push(format!("accept with: maknae baseline-accept {hash}")),
        "invalid" => lines.push("this change set does not validate and cannot be accepted".into()),
        _ => {}
    }
    lines
}

fn accepted_line(hash: &AcceptHash, v: &maknae_proto::BaselineView) -> Result<String, String> {
    let short = terminal_safe(hash.short());
    match (v.state.as_str(), v.apply.as_str()) {
        ("accepted", "live") => Ok(format!("accepted sha384:{short}; applied live")),
        ("accepted", "restart") => Ok(format!(
            "accepted sha384:{short}; maknaed is restarting to apply it"
        )),
        ("accepted", apply) => Err(format!(
            "protocol error: an accepted baseline with apply {:?}",
            terminal_safe(apply)
        )),
        (state, _) => Err(format!(
            "baseline accept refused: {}; run maknae baseline-show",
            terminal_safe(state)
        )),
    }
}

fn accept_hash(hash: String) -> Result<String, String> {
    if hash.len() == 96 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(hash)
    } else {
        Err(
            "baseline-accept takes the 96-character lowercase hex hash `maknae baseline-show` prints"
                .into(),
        )
    }
}

fn identity_problems_line(counts: &[String]) -> Option<String> {
    let parts: Vec<String> = counts
        .iter()
        .filter_map(|entry| match entry.split_once('=') {
            Some((kind, n)) => match n.parse::<u64>() {
                Ok(0) => None,
                Ok(n) => Some(format!(
                    "{n} {}",
                    kind.replace(['-', '_'], " ").escape_default()
                )),
                Err(_) => Some(entry.escape_default().to_string()),
            },
            None => Some(entry.escape_default().to_string()),
        })
        .collect();
    (!parts.is_empty()).then(|| format!("identity problems: {}", parts.join(", ")))
}

/// Anything but printable ASCII is escaped: the daemon escapes its labels, and a
/// daemon that did not cannot reach the terminal with a control character.
pub(crate) fn terminal_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c.to_string()
            } else {
                c.escape_default().to_string()
            }
        })
        .collect()
}

/// One row per subject, with the role it is bound or listed under (empty for an
/// unbound subject). A daemon that predates #496 sends one entry per role and no
/// label or state; its members stand in for the label.
fn subject_table(entries: &[maknae_proto::RoleBindingView]) -> Vec<String> {
    if entries.is_empty() {
        return Vec::new();
    }
    let header = ["UID", "ROLE", "SUBJECT", "STATE"].map(String::from);
    let rows: Vec<[String; 4]> = entries
        .iter()
        .map(|e| {
            [
                e.uid.map_or_else(|| "-".to_string(), |u| u.to_string()),
                terminal_safe(&e.role),
                terminal_safe(&if e.label.is_empty() {
                    e.members.join(", ")
                } else {
                    e.label.clone()
                }),
                terminal_safe(&match (&e.agent, e.principal) {
                    (Some(a), _) => format!("{} (agent {a})", e.state),
                    (None, true) => format!("{} (principal)", e.state),
                    (None, false) => e.state.clone(),
                }),
            ]
        })
        .collect();
    let w = |i: usize| {
        rows.iter()
            .chain(std::iter::once(&header))
            .map(|r| r[i].chars().count())
            .max()
            .unwrap_or(0)
    };
    let (w0, w1, w2) = (w(0), w(1), w(2));
    std::iter::once(&header)
        .chain(rows.iter())
        .map(|r| {
            format!("{:<w0$}  {:<w1$}  {:<w2$}  {}", r[0], r[1], r[2], r[3])
                .trim_end()
                .to_string()
        })
        .collect()
}

fn conversation_line(v: &maknae_proto::ConversationView) -> String {
    format!(
        "{}  {}  turns {}  bytes {}  opened {}  last active {}",
        v.conversation.as_str(),
        terminal_safe(&v.cwd),
        v.turns,
        v.bytes,
        v.opened_at,
        v.last_active
    )
}

pub fn whoami_line(w: &maknae_proto::WhoamiView) -> String {
    match &w.peer_plane_uri_san {
        Some(san) => format!("{san} uid={}", w.peer_uid),
        None => format!("uid={}", w.peer_uid),
    }
}

/// Print the successful `payload` IFF its variant matches the requested `verb`
/// (`Ping`→`Pong`, `Whoami`→`Whoami(_)`). A mismatched variant means the daemon
/// answered a different question than we asked — a protocol error: return `Err`
/// (the caller exits non-zero).
pub(crate) fn print_payload_for_verb(verb: Verb, payload: Payload) -> Result<(), String> {
    match (verb, payload) {
        (Verb::Ping, Payload::Pong) => {
            println!("pong");
            Ok(())
        }
        (Verb::Whoami, Payload::Whoami(w)) => {
            println!("{}", whoami_line(&w));
            Ok(())
        }
        (Verb::ToolCatalog, Payload::ToolCatalog(reply)) => {
            for line in crate::tools::catalog_lines(&reply)? {
                println!("{line}");
            }
            Ok(())
        }
        (Verb::AdminConfigShow, Payload::ConfigView(v)) => {
            for (section, fields) in &v {
                for (k, val) in fields {
                    println!("{section}.{k} = {val}");
                }
            }
            Ok(())
        }
        (Verb::AdminSubjectList, Payload::SubjectList(bindings)) => {
            for line in subject_table(&bindings) {
                println!("{line}");
            }
            Ok(())
        }
        (Verb::AdminBaselineShow, Payload::Baseline(v)) => {
            for line in baseline_lines(&v) {
                println!("{line}");
            }
            Ok(())
        }
        (Verb::AdminBaselineAccept { hash }, Payload::Baseline(v)) => {
            println!("{}", accepted_line(&hash, &v)?);
            Ok(())
        }
        (
            v @ (Verb::Contain { .. }
            | Verb::Release { .. }
            | Verb::HeldList { .. }
            | Verb::HeldRelease { .. }),
            Payload::Containment(c),
        ) => {
            println!("{}", containment_line(&v, &c)?);
            Ok(())
        }
        (Verb::NoticeAcknowledge { id }, Payload::NoticeAcknowledged(a)) if a.id == id => {
            println!("{}", acknowledged_line(&a)?);
            Ok(())
        }
        (Verb::CertRevoke { serial }, Payload::CertRevoked(r)) => {
            println!("{}", revoked_line(&serial, r.until));
            Ok(())
        }
        (Verb::SessionClose { conversation }, Payload::ConversationClosed(v))
            if v.conversation == conversation =>
        {
            println!("closed {}", conversation_line(&v));
            Ok(())
        }
        // A payload for a DIFFERENT verb than we sent — a protocol error.
        //
        // Written as an explicit list of the wrong-payload cases rather than a
        // `(v, p)` wildcard, deliberately. The wildcard silently absorbed
        // `Payload::ConfigView` when it was added: the client compiled clean
        // with no arm for it, and nothing said an arm was missing. That is the
        // opposite of `dispatch_verb`, which has no wildcard precisely so a new
        // variant is a compile error until someone decides what it does. The
        // producing side forced the decision; the consuming side did not.
        (v, p @ Payload::Pong)
        | (v, p @ Payload::Whoami(_))
        | (v, p @ Payload::ConfigView(_))
        | (v, p @ Payload::Status(_))
        | (v, p @ Payload::MutationAttempt(_))
        | (v, p @ Payload::SubjectList(_))
        | (v, p @ Payload::PromptReply(_))
        | (v, p @ Payload::Baseline(_))
        | (v, p @ Payload::Containment(_))
        | (v, p @ Payload::ConversationOpened(_))
        | (v, p @ Payload::ConversationClosed(_))
        | (v, p @ Payload::ConversationList(_))
        | (v, p @ Payload::ConversationDeleted { .. })
        | (v, p @ Payload::Stat(_))
        | (v, p @ Payload::ListGrant(_))
        | (v, p @ Payload::ListContinue)
        | (v, p @ Payload::TaskAccepted(_))
        | (v, p @ Payload::TaskState(_))
        | (v, p @ Payload::TaskAcknowledged(_))
        | (v, p @ Payload::StoppedAll(_))
        | (v, p @ Payload::TaskList(_))
        | (v, p @ Payload::TaskReports(_))
        | (v, p @ Payload::TaskDelivered(_))
        | (v, p @ Payload::TaskFollowUps(_))
        | (v, p @ Payload::TaskIdle)
        | (v, p @ Payload::Agents(_))
        | (v, p @ Payload::HeldTasks(_))
        | (v, p @ Payload::HeldReleased(_))
        | (v, p @ Payload::Incidents(_))
        | (v, p @ Payload::Notices(_))
        | (v, p @ Payload::NoticeAcknowledged(_))
        | (v, p @ Payload::CertRevoked(_))
        | (v, p @ Payload::ToolCatalog(_))
        | (v, p @ Payload::ToolForms(_))
        | (v, p @ Payload::BoardPosted(_))
        | (v, p @ Payload::BoardPage(_))
        | (v, p @ Payload::BoardSettings(_))
        | (v, p @ Payload::BoardCleared(_))
        | (v, p @ Payload::BoardListing(_))
        | (v, p @ Payload::BoardSeen)
        | (
            v,
            p @ (Payload::ToolPermitted { .. }
            | Payload::ToolPermittedProxy { .. }
            | Payload::WebPermitted { .. }
            | Payload::RunCredentials { .. }
            | Payload::RunStarted { .. }),
        ) => Err(format!(
            "protocol error: daemon returned a {} payload for a {} request",
            payload_kind(&p),
            v.kind()
        )),
    }
}

/// The `maknae` entrypoint: parse args, dispatch to the wire path
/// (`ping`/`whoami`) or `enroll`/`enroll-helper`, map the outcome to an exit
/// code. Fail-closed — any error prints to stderr and exits non-zero.
pub async fn run_cli() -> ExitCode {
    if bare(
        std::env::args_os().len(),
        crate::screen::term::both_terminals(),
    ) {
        return crate::agent_session::run_bare().await;
    }
    let Some(route) = route(Cli::parse()) else {
        errln!("maknae: give -p <PROMPT> or a command; see maknae --help");
        return ExitCode::from(2);
    };
    let command = match route {
        Route::OneShot { provider, prompt } => {
            return agent_exit(
                crate::agent::run(provider, prompt).await,
                &mut std::io::stderr(),
            )
        }
        Route::AgentList => return crate::agent_session::run_list().await,
        Route::AgentSession { name, wait } => {
            return crate::agent_session::run_session(&name, wait).await
        }
        Route::Command(command) => command,
    };
    match command {
        Command::Ping => wire_exit_code(execute(Verb::Ping).await, &mut std::io::stderr()),
        Command::Whoami => wire_exit_code(execute(Verb::Whoami).await, &mut std::io::stderr()),
        Command::Tools(ToolsArgs { action: None }) => {
            wire_exit_code(execute(Verb::ToolCatalog).await, &mut std::io::stderr())
        }
        Command::Tools(ToolsArgs {
            action: Some(action),
        }) => ExitCode::from(crate::tools_admin::run_with(
            nix::unistd::geteuid().as_raw(),
            action,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )),
        Command::Status => wire_exit_code(execute(Verb::AdminStatus).await, &mut std::io::stderr()),
        Command::ConfigShow => {
            wire_exit_code(execute(Verb::AdminConfigShow).await, &mut std::io::stderr())
        }
        Command::SubjectList => wire_exit_code(
            execute(Verb::AdminSubjectList).await,
            &mut std::io::stderr(),
        ),
        Command::BaselineShow => wire_exit_code(
            execute(Verb::AdminBaselineShow).await,
            &mut std::io::stderr(),
        ),
        Command::BaselineAccept { hash } => wire_exit_code(
            match accept_hash(hash) {
                Ok(hash) => execute(Verb::AdminBaselineAccept { hash: hash.into() }).await,
                Err(e) => Err(e),
            },
            &mut std::io::stderr(),
        ),
        Command::Contain { user, uid, reason } => {
            operand_exit(contain_verb(user, uid, reason), &mut std::io::stderr()).await
        }
        Command::Release { user, uid } => {
            operand_exit(release_verb(user, uid), &mut std::io::stderr()).await
        }
        Command::Held(args) => operand_exit(held_verb(args), &mut std::io::stderr()).await,
        Command::NoticeAcknowledge { id } => wire_exit_code(
            execute(Verb::NoticeAcknowledge { id }).await,
            &mut std::io::stderr(),
        ),
        Command::CertRevoke { serial } => {
            operand_exit(cert_revoke_verb(&serial), &mut std::io::stderr()).await
        }
        Command::StopAll => crate::agent_session::run_stop_all().await,
        Command::AuditReaders { stopped } => {
            crate::audit_readers::run(nix::unistd::geteuid().as_raw(), stopped)
        }
        Command::Write { path } => wire_exit_code(
            match absolute_path(path) {
                Ok(path) => execute(Verb::Write { path }).await,
                Err(e) => Err(e),
            },
            &mut std::io::stderr(),
        ),
        Command::Delete { path, recursive } => wire_exit_code(
            match absolute_path(path) {
                Ok(path) => execute(Verb::Delete { path, recursive }).await,
                Err(e) => Err(e),
            },
            &mut std::io::stderr(),
        ),
        Command::Mkdir { path, parents } => wire_exit_code(
            match absolute_path(path) {
                Ok(path) => execute(Verb::Mkdir { path, parents }).await,
                Err(e) => Err(e),
            },
            &mut std::io::stderr(),
        ),
        Command::Read {
            path,
            offset,
            limit,
            column,
        } => {
            let page = single_page(offset, limit, column);
            // Lexically absolutize client-side (std::path::absolute keeps `..`
            // on Unix — the daemon's canonical pre-gate refuses those as
            // BadRequest, a stated consequence); `~` is the shell's business.
            match std::path::absolute(&path) {
                Ok(abs) => match abs.into_os_string().into_string() {
                    Ok(p) => wire_exit_code(
                        execute(Verb::Read { path: p, page }).await,
                        &mut std::io::stderr(),
                    ),
                    Err(_) => {
                        errln!("maknae: path is not valid UTF-8 (recorded v1 limit)");
                        ExitCode::FAILURE
                    }
                },
                Err(e) => {
                    errln!("maknae: cannot absolutize path: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Session { action } => {
            operand_exit(session_verb(action), &mut std::io::stderr()).await
        }
        Command::Board(args) => match args.sub {
            None => wire_exit_code(
                execute(Verb::BoardList {
                    want: list_want(args.last, args.all, args.new),
                    before: args.before,
                    attachments: args.attachments,
                })
                .await,
                &mut std::io::stderr(),
            ),
            Some(BoardSub::Settings { enabled, report }) => wire_exit_code(
                execute(Verb::BoardSettings {
                    change: settings_change(enabled, report),
                })
                .await,
                &mut std::io::stderr(),
            ),
            Some(BoardSub::Clear { yes }) => {
                if let Some(code) = clear_gate(
                    yes,
                    crate::tty::stdin_is_terminal(),
                    &mut std::io::stdin().lock(),
                    &mut std::io::stderr(),
                    &mut std::io::stdout(),
                    &mut std::io::stderr(),
                ) {
                    return code;
                }
                wire_exit_code(execute(Verb::BoardClear).await, &mut std::io::stderr())
            }
            Some(BoardSub::Seen) => {
                wire_exit_code(execute(Verb::BoardSeen).await, &mut std::io::stderr())
            }
            Some(BoardSub::Watch { interval }) => wire_exit_code(
                execute(Verb::BoardWatch { interval }).await,
                &mut std::io::stderr(),
            ),
        },
        Command::Agent(_) => ExitCode::from(2),
        Command::Login => crate::login::run_login().await,
        Command::Logout => crate::login::run_logout().await,
        Command::Forge {
            action: ForgeCommand::Login { server },
        } => crate::forge::run_login(&server).await,
        Command::Forge {
            action: ForgeCommand::Logout { server },
        } => crate::forge::run_logout(&server).await,
        Command::Enroll(args) => crate::enroll::run_enroll(*args).await,
        Command::Reseed => crate::reseed::run_reseed(),
        Command::Policy {
            action: PolicyCommand::Sync { check },
        } => crate::policy_sync::run(nix::unistd::geteuid().as_raw(), check),
        Command::FirstStart => crate::first_start::run_first_start_command().await,
        Command::Ca {
            action: CaCommand::Renew,
        } => crate::first_start::run_ca_renew_command().await,
        Command::Ca {
            action: CaCommand::Show,
        } => ca_show_exit(),
        Command::EnrollHelper(args) => crate::enroll::run_enroll_helper(args).await,
    }
}

fn session_verb(action: SessionCommand) -> Result<Verb, String> {
    match action {
        SessionCommand::List { cwd: None } => Ok(Verb::SessionList { cwd: None }),
        SessionCommand::List { cwd: Some(dir) } => {
            let dir = std::path::absolute(&dir)
                .map_err(|e| format!("maknae: cannot absolutize {}: {e}", dir.display()))?;
            let resolved = maknae_io::resolve_dir(&dir)
                .map_err(|e| format!("maknae: cannot resolve {}: {e}", dir.display()))?;
            Ok(Verb::SessionList {
                cwd: Some(resolved),
            })
        }
        SessionCommand::Close { conversation } => maknae_proto::ConversationId::parse(&conversation)
            .map(|conversation| Verb::SessionClose { conversation })
            .ok_or_else(|| {
                "maknae: a conversation id is 32 lowercase hex characters, as `maknae session list` prints it".to_string()
            }),
    }
}

async fn operand_exit(verb: Result<Verb, String>, err: &mut impl std::io::Write) -> ExitCode {
    match verb {
        Ok(verb) => wire_exit_code(execute(verb).await, err),
        Err(e) => {
            crate::stderr::line(err, format_args!("{e}"));
            ExitCode::FAILURE
        }
    }
}

/// Map the wire path's `execute()` outcome to an exit code — split out of
/// `run_cli` so `Ping`/`Whoami` share one mapping (unchanged from before the
/// `Command`-enum restructure).
/// Best-effort: the error may be that stderr itself is gone, and the exit
/// code must still be 1.
pub(crate) fn agent_exit(result: Result<u8, String>, err: &mut impl std::io::Write) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            crate::stderr::line(err, format_args!("maknae: {e}"));
            ExitCode::from(1)
        }
    }
}

fn wire_exit_code(result: Result<bool, String>, err: &mut impl std::io::Write) -> ExitCode {
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            crate::stderr::line(err, format_args!("maknae: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn single_page(
    offset: Option<u64>,
    limit: Option<u32>,
    column: Option<u64>,
) -> Option<maknae_proto::PageRequest> {
    (offset.is_some() || limit.is_some() || column.is_some()).then(|| maknae_proto::PageRequest {
        offset_line: offset.unwrap_or(1),
        limit_lines: limit.unwrap_or(2000),
        column: column.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::sync::Mutex;

    struct ClosedStderr;
    impl std::io::Write for ClosedStderr {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_agent_exit_is_one_even_when_stderr_is_closed() {
        assert_eq!(
            agent_exit(Err("x".into()), &mut ClosedStderr),
            ExitCode::from(1)
        );
        let mut err = vec![];
        assert_eq!(agent_exit(Err("boom".into()), &mut err), ExitCode::from(1));
        assert_eq!(err, b"maknae: boom\n");
        assert_eq!(agent_exit(Ok(2), &mut ClosedStderr), ExitCode::from(2));
    }

    #[test]
    fn bare_is_only_the_program_name_on_a_terminal() {
        assert!(bare(1, true));
        assert!(!bare(1, false), "off a terminal clap prints the help");
        assert!(!bare(2, true));
        assert!(!bare(0, true));
    }

    #[test]
    fn the_help_says_plain_maknae_on_a_terminal_opens_the_session() {
        let mut cli = <Cli as clap::CommandFactory>::command();
        let help = cli.render_help().to_string();
        assert!(
            help.contains("On a terminal, `maknae` alone opens a session with every agent"),
            "{help}"
        );
        let agent = cli
            .find_subcommand_mut("agent")
            .unwrap()
            .render_help()
            .to_string();
        assert!(agent.contains("addressed to NAME"), "{agent}");
        assert!(agent.contains("keeps to this one agent"), "{agent}");
    }

    fn board_sub(args: &[&str]) -> BoardSub {
        match Cli::try_parse_from(args).expect("parses").command.unwrap() {
            Command::Board(board) => board.sub.expect("a subcommand"),
            other => panic!("{other:?}"),
        }
    }

    fn board_args(args: &[&str]) -> BoardArgs {
        match Cli::try_parse_from(args).expect("parses").command.unwrap() {
            Command::Board(board) => board,
            other => panic!("{other:?}"),
        }
    }

    fn board_change(args: &[&str]) -> crate::board::SettingsChange {
        match board_sub(args) {
            BoardSub::Settings { enabled, report } => settings_change(enabled, report),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn board_settings_without_flags_changes_nothing() {
        assert_eq!(
            board_change(&["maknae", "board", "settings"]),
            crate::board::SettingsChange::default()
        );
    }

    #[test]
    fn each_board_settings_flag_maps_to_its_own_field() {
        use maknae_proto::BoardReport;
        for (value, want) in [("on", true), ("off", false)] {
            assert_eq!(
                board_change(&["maknae", "board", "settings", "--enabled", value]),
                crate::board::SettingsChange {
                    enabled: Some(want),
                    ..Default::default()
                }
            );
        }
        for (value, want) in [
            ("off", BoardReport::Off),
            ("summary", BoardReport::Summary),
            ("every", BoardReport::Every),
        ] {
            assert_eq!(
                board_change(&["maknae", "board", "settings", "--report", value]),
                crate::board::SettingsChange {
                    report: Some(want),
                    ..Default::default()
                }
            );
        }
        assert_eq!(
            board_change(&[
                "maknae",
                "board",
                "settings",
                "--enabled",
                "off",
                "--report",
                "every"
            ]),
            crate::board::SettingsChange {
                enabled: Some(false),
                report: Some(BoardReport::Every),
            }
        );
    }

    #[test]
    fn a_board_settings_value_outside_its_set_is_a_parse_error() {
        for args in [
            ["maknae", "board", "settings", "--enabled", "maybe"],
            ["maknae", "board", "settings", "--report", "on"],
        ] {
            assert_eq!(
                Cli::try_parse_from(args).unwrap_err().kind(),
                clap::error::ErrorKind::InvalidValue,
                "{args:?}"
            );
        }
    }

    #[test]
    fn board_settings_has_no_participate_flag() {
        for value in ["on", "off"] {
            let e = Cli::try_parse_from(["maknae", "board", "settings", "--participate", value])
                .unwrap_err();
            assert_eq!(e.kind(), clap::error::ErrorKind::UnknownArgument, "{e}");
            assert_eq!(e.exit_code(), 2);
        }
    }

    #[test]
    fn board_clear_takes_an_optional_yes() {
        assert!(matches!(
            board_sub(&["maknae", "board", "clear"]),
            BoardSub::Clear { yes: false }
        ));
        assert!(matches!(
            board_sub(&["maknae", "board", "clear", "--yes"]),
            BoardSub::Clear { yes: true }
        ));
    }

    #[test]
    fn bare_board_lists_the_latest_page() {
        use crate::board::ListWant;
        let a = board_args(&["maknae", "board"]);
        assert!(a.sub.is_none());
        assert_eq!(list_want(a.last, a.all, a.new), ListWant::Latest);
        assert!(!a.attachments);
        let a = board_args(&["maknae", "board", "--attachments"]);
        assert!(a.sub.is_none() && a.attachments);
        assert_eq!(list_want(a.last, a.all, a.new), ListWant::Latest);
        let a = board_args(&["maknae", "board", "--all", "--attachments"]);
        assert_eq!(list_want(a.last, a.all, a.new), ListWant::All);
        assert!(a.attachments);
        let a = board_args(&["maknae", "board", "--last", "7"]);
        assert_eq!(list_want(a.last, a.all, a.new), ListWant::Last(7));
    }

    #[test]
    fn board_last_takes_1_to_1024() {
        use crate::board::ListWant;
        for n in ["1", "1024"] {
            let a = board_args(&["maknae", "board", "--last", n]);
            assert_eq!(
                list_want(a.last, a.all, a.new),
                ListWant::Last(n.parse().unwrap())
            );
        }
        for n in ["0", "1025", "-1", "x"] {
            let e = Cli::try_parse_from(["maknae", "board", "--last", n]).unwrap_err();
            assert!(
                matches!(
                    e.kind(),
                    clap::error::ErrorKind::ValueValidation
                        | clap::error::ErrorKind::UnknownArgument
                ),
                "{n}: {e}"
            );
            assert_eq!(e.exit_code(), 2);
        }
        for n in ["0", "1025"] {
            let e = Cli::try_parse_from(["maknae", "board", "--last", n]).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{n}: {e}"
            );
        }
    }

    #[test]
    fn board_last_and_all_conflict() {
        let e = Cli::try_parse_from(["maknae", "board", "--last", "3", "--all"]).unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict, "{e}");
        assert_eq!(e.exit_code(), 2);
    }

    #[test]
    fn board_flags_do_not_combine_with_a_subcommand() {
        use clap::error::ErrorKind::{ArgumentConflict, UnknownArgument};
        for (args, kind) in [
            (
                &["maknae", "board", "--all", "settings"][..],
                ArgumentConflict,
            ),
            (
                &["maknae", "board", "--last", "3", "clear"],
                ArgumentConflict,
            ),
            (
                &["maknae", "board", "--attachments", "settings"],
                ArgumentConflict,
            ),
            (&["maknae", "board", "settings", "--all"], UnknownArgument),
            (&["maknae", "board", "--new", "seen"], ArgumentConflict),
        ] {
            let e = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(e.kind(), kind, "{args:?}: {e}");
            assert_eq!(e.exit_code(), 2, "{args:?}: {e}");
        }
    }

    #[test]
    fn the_board_listing_is_sent_as_board_list_from_the_top() {
        let v = Verb::BoardList {
            want: crate::board::ListWant::All,
            before: None,
            attachments: true,
        };
        assert_eq!(v.kind(), "board");
        assert_eq!(
            maknae_proto::Verb::from(v),
            maknae_proto::Verb::BoardList {
                before: None,
                new: false,
            }
        );
    }

    #[test]
    fn board_new_conflicts_with_all_and_last() {
        use crate::board::ListWant;
        for args in [
            &["maknae", "board", "--new", "--all"][..],
            &["maknae", "board", "--all", "--new"],
            &["maknae", "board", "--new", "--last", "3"],
            &["maknae", "board", "--last", "3", "--new"],
        ] {
            let e = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{args:?}: {e}"
            );
            assert_eq!(e.exit_code(), 2);
        }
        let a = board_args(&["maknae", "board", "--new", "--attachments"]);
        assert_eq!(list_want(a.last, a.all, a.new), ListWant::New);
        assert!(a.attachments && a.sub.is_none() && a.before.is_none());
    }

    #[test]
    fn board_before_takes_1_and_up() {
        for (n, want) in [("1", 1), ("9", 9), ("18446744073709551615", u64::MAX)] {
            assert_eq!(
                board_args(&["maknae", "board", "--before", n]).before,
                Some(want)
            );
        }
        assert_eq!(board_args(&["maknae", "board"]).before, None);
        for n in ["0", "-1", "x", "18446744073709551616"] {
            let e = Cli::try_parse_from(["maknae", "board", "--before", n]).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{n}: {e}");
        }
        let e = Cli::try_parse_from(["maknae", "board", "--before", "0"]).unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::ValueValidation, "{e}");
    }

    #[test]
    fn board_before_combines_with_new_last_and_all() {
        use crate::board::ListWant;
        for (flags, want) in [
            (&["--new"][..], ListWant::New),
            (&["--last", "3"], ListWant::Last(3)),
            (&["--all"], ListWant::All),
            (&["--attachments"], ListWant::Latest),
        ] {
            let mut args = vec!["maknae", "board", "--before", "9"];
            args.extend_from_slice(flags);
            let a = board_args(&args);
            assert_eq!(
                (list_want(a.last, a.all, a.new), a.before),
                (want, Some(9)),
                "{args:?}"
            );
        }
    }

    #[test]
    fn board_seen_and_watch_parse() {
        assert!(matches!(
            board_sub(&["maknae", "board", "seen"]),
            BoardSub::Seen
        ));
        assert!(matches!(
            board_sub(&["maknae", "board", "watch"]),
            BoardSub::Watch { interval: 30 }
        ));
        assert_eq!(crate::board::BOARD_WATCH_INTERVAL_DEFAULT, 30);
        for (n, want) in [("1", 1), ("3600", 3600)] {
            match board_sub(&["maknae", "board", "watch", "--interval", n]) {
                BoardSub::Watch { interval } => assert_eq!(interval, want),
                other => panic!("{other:?}"),
            }
        }
        for n in ["0", "3601"] {
            let e = Cli::try_parse_from(["maknae", "board", "watch", "--interval", n]).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{n}: {e}"
            );
            assert_eq!(e.exit_code(), 2);
        }
    }

    #[test]
    fn the_board_flag_matrix_is_complete() {
        let flags: [&[&str]; 5] = [
            &["--new"],
            &["--before", "3"],
            &["--last", "2"],
            &["--all"],
            &["--attachments"],
        ];
        let conflicting = [("--new", "--all"), ("--new", "--last"), ("--last", "--all")];
        for (i, a) in flags.iter().enumerate() {
            for b in &flags[i + 1..] {
                let mut args = vec!["maknae", "board"];
                args.extend_from_slice(a);
                args.extend_from_slice(b);
                let parsed = Cli::try_parse_from(&args);
                let conflict = conflicting
                    .iter()
                    .any(|(x, y)| (a[0] == *x && b[0] == *y) || (a[0] == *y && b[0] == *x));
                match parsed {
                    Ok(_) => assert!(!conflict, "{args:?} parsed"),
                    Err(e) => {
                        assert!(conflict, "{args:?}: {e}");
                        assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict);
                        assert_eq!(e.exit_code(), 2);
                    }
                }
            }
        }
        let subs: [&[&str]; 4] = [&["seen"], &["watch"], &["settings"], &["clear", "--yes"]];
        for sub in subs {
            for flag in flags {
                let mut before = vec!["maknae", "board"];
                before.extend_from_slice(flag);
                before.extend_from_slice(sub);
                let e = Cli::try_parse_from(&before).unwrap_err();
                assert_eq!(
                    e.kind(),
                    clap::error::ErrorKind::ArgumentConflict,
                    "{before:?}: {e}"
                );
                assert_eq!(e.exit_code(), 2);
                let mut after = vec!["maknae", "board"];
                after.extend_from_slice(sub);
                after.extend_from_slice(flag);
                let e = Cli::try_parse_from(&after).unwrap_err();
                assert_eq!(
                    e.kind(),
                    clap::error::ErrorKind::UnknownArgument,
                    "{after:?}: {e}"
                );
                assert_eq!(e.exit_code(), 2);
            }
            for other in subs {
                let mut args = vec!["maknae", "board"];
                args.extend_from_slice(sub);
                args.extend_from_slice(other);
                let e = Cli::try_parse_from(&args).unwrap_err();
                assert_eq!(e.exit_code(), 2, "{args:?}: {e}");
            }
        }
        for (sub, flag) in [
            ("seen", "--interval"),
            ("settings", "--interval"),
            ("clear", "--interval"),
        ] {
            let e = Cli::try_parse_from(["maknae", "board", sub, flag, "5"]).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{sub}: {e}"
            );
        }
    }

    #[test]
    fn the_board_verbs_map_to_their_first_request() {
        use crate::board::ListWant;
        assert_eq!(Verb::BoardSeen.kind(), "board seen");
        assert_eq!(Verb::BoardWatch { interval: 10 }.kind(), "board watch");
        assert_eq!(
            maknae_proto::Verb::from(Verb::BoardSeen),
            maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Seen { through: u64::MAX }
            }
        );
        assert_eq!(
            maknae_proto::Verb::from(Verb::BoardWatch { interval: 10 }),
            maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings { set: None }
            }
        );
        for (want, before, new) in [
            (ListWant::New, Some(9), true),
            (ListWant::New, None, true),
            (ListWant::Latest, Some(9), false),
            (ListWant::Last(3), None, false),
            (ListWant::All, Some(1), false),
        ] {
            let v = Verb::BoardList {
                want,
                before,
                attachments: false,
            };
            assert_eq!(v.kind(), "board");
            assert_eq!(
                maknae_proto::Verb::from(v),
                maknae_proto::Verb::BoardList { before, new },
                "{want:?}"
            );
        }
    }

    /// A kernel on a certless socket, beside a config dir that holds no Vault login.
    struct StandIn {
        dir: PathBuf,
        ca: maknae_vault::test_pki::TestCa,
        listener: maknae_vault::PlaneListener,
    }

    impl StandIn {
        fn new(name: &str) -> StandIn {
            use maknae_crypto::plane_key::PlaneKey;
            use maknae_vault::{PeerAuth, Plane, PlaneListener, ServerIdentity};
            use std::os::unix::fs::PermissionsExt;
            maknae_crypto::init().unwrap();
            let dir = PathBuf::from(format!("/tmp/maknae-cli-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let socket = dir.join("plane.sock");
            let yaml = dir.join("maknae.yaml");
            std::fs::write(
                &yaml,
                format!(
                    "core:\n  deployment_id: d\nvault:\n  url: https://127.0.0.1:1\ntransport:\n  socket_path: {}\n",
                    socket.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
            let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
            std::fs::create_dir(dir.join("tls")).unwrap();
            std::fs::write(dir.join("tls/vault-ca.crt"), ca.pem()).unwrap();
            let (chain, key) = ca.leaf_der(
                &Plane::Kernel.uri_san("d"),
                PlaneKey::MlDsa87.rcgen_algorithm(),
            );
            let listener = PlaneListener::bind(
                &socket,
                ServerIdentity::from_leaf_for_test(chain, key),
                ca.trust(),
                &PeerAuth::Certless,
                maknae_vault::SocketAccess::Group(None),
            )
            .unwrap();
            StandIn { dir, ca, listener }
        }

        /// Answers `command`'s one request with `reply`, and returns how it ended with
        /// the peer and request seen. A command that ends without dialing fails here.
        async fn answering<T: std::fmt::Debug>(
            &self,
            reply: Payload,
            command: impl std::future::Future<Output = T>,
        ) -> (T, maknae_vault::ChannelPeer, maknae_proto::Verb) {
            tokio::pin!(command);
            let (raw, creds) = tokio::select! {
                biased;
                accepted = self.listener.accept_raw() => accepted.unwrap(),
                ended = &mut command => panic!("the command ended without dialing: {ended:?}"),
            };
            let kernel = async {
                let mut stream = self
                    .listener
                    .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
                    .await
                    .unwrap();
                let request = maknae_proto::read_frame_of_class(
                    &mut stream,
                    maknae_proto::FrameClass::Control,
                    &maknae_proto::FrameCaps::responses(maknae_proto::CONTROL_REQUEST_MAX),
                )
                .await
                .unwrap();
                let reply = maknae_proto::encode_response(&maknae_proto::Response::new(
                    maknae_proto::PROTOCOL_VERSION,
                    maknae_proto::RespResult::Ok(reply),
                    None,
                ))
                .unwrap();
                maknae_proto::write_frame(&mut stream, maknae_proto::FrameClass::Control, &reply)
                    .await
                    .unwrap();
                let verb = maknae_proto::decode_request(&request).unwrap().verb;
                (stream.peer().clone(), verb)
            };
            let ((peer, verb), ended) = tokio::join!(kernel, command);
            (ended, peer, verb)
        }

        fn config(&self) -> Result<(PathBuf, Document, TransportConfig), String> {
            let document =
                load_config(&self.dir, &cli_config_specs()).map_err(|e| e.to_string())?;
            let transport = transport_from_section(document.section(TRANSPORT_SECTION))
                .map_err(|e| e.to_string())?;
            Ok((self.dir.clone(), document, transport))
        }

        fn trust(&self, document: &Document) -> Result<(Arc<ControlTrust>, SanRule), String> {
            trust_from(
                document,
                || Ok(self.ca.pin()),
                maknae_crypto::Internal::default(),
            )
        }
    }

    #[tokio::test]
    async fn the_cli_anchors_under_the_setting_it_is_given() {
        let kernel = StandIn::new("anchor-setting");
        let (_, document, _) = kernel.config().unwrap();
        let anchor =
            maknae_vault::test_pki::TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        assert!(trust_from(&document, || Ok(anchor.pin()), outside).is_ok());
        assert_eq!(
            trust_from(
                &document,
                || Ok(anchor.pin()),
                maknae_crypto::Internal::default()
            )
            .err()
            .unwrap(),
            maknae_vault::VaultError::ControlAnchor("ecdsa-p384-sha384".into()).to_string()
        );
    }

    impl Drop for StandIn {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn a_command_reaches_the_kernel_with_no_vault_login_stored() {
        let kernel = StandIn::new("ping");
        let command = execute_in(Verb::Ping, || kernel.config(), |d| kernel.trust(d));
        let (outcome, peer, verb) = kernel.answering(Payload::Pong, command).await;
        assert_eq!(outcome, Ok(true));
        assert_eq!(peer, maknae_vault::ChannelPeer::Certless);
        assert_eq!(verb, maknae_proto::Verb::Ping);
    }

    #[tokio::test]
    async fn a_command_reaches_the_kernel_with_no_vault_section_and_a_login_still_needs_one() {
        let kernel = StandIn::new("no-vault-section");
        std::fs::write(
            kernel.dir.join("maknae.yaml"),
            format!(
                "core:\n  deployment_id: d\ntransport:\n  socket_path: {}\n",
                kernel.dir.join("plane.sock").display()
            ),
        )
        .unwrap();
        let command = execute_in(Verb::Ping, || kernel.config(), |d| kernel.trust(d));
        let (outcome, _, verb) = kernel.answering(Payload::Pong, command).await;
        assert_eq!(outcome, Ok(true));
        assert_eq!(verb, maknae_proto::Verb::Ping);

        let (_, document, _) = kernel.config().unwrap();
        assert_eq!(
            crate::login::user_session(&document, &kernel.dir).err(),
            Some("required config key absent: vault".to_string())
        );
    }

    #[tokio::test]
    async fn the_agent_list_reaches_the_kernel_with_no_vault_login_stored() {
        let page = maknae_proto::AgentPage {
            entries: vec![],
            next: None,
            undecided: 0,
            banner: None,
        };
        let kernel = StandIn::new("agents");
        let command = crate::agent_session::run_list_in(|| kernel.config(), |d| kernel.trust(d));
        let (code, _, verb) = kernel.answering(Payload::Agents(page), command).await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(verb, maknae_proto::Verb::AgentList { after: None });
    }

    #[tokio::test]
    async fn stop_all_reaches_the_kernel_with_no_vault_login_stored() {
        let stopped = maknae_proto::StoppedAllView {
            stopped: 1,
            dropped: 0,
            aborted: 0,
            applied: true,
        };
        let kernel = StandIn::new("stop-all");
        let command =
            crate::agent_session::run_stop_all_in(|| kernel.config(), |d| kernel.trust(d));
        let (code, _, verb) = kernel
            .answering(Payload::StoppedAll(stopped), command)
            .await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(verb, maknae_proto::Verb::StopAll);
    }

    #[test]
    fn the_board_verbs_are_named_and_sent_as_board_manage() {
        let change = crate::board::SettingsChange::default();
        assert_eq!(Verb::BoardSettings { change }.kind(), "board settings");
        assert_eq!(Verb::BoardClear.kind(), "board clear");
        assert_eq!(
            maknae_proto::Verb::from(Verb::BoardSettings { change }),
            maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings { set: None }
            }
        );
        assert_eq!(
            maknae_proto::Verb::from(Verb::BoardClear),
            maknae_proto::Verb::BoardManage {
                op: maknae_proto::BoardOp::Clear
            }
        );
    }

    fn said(out: &[&str], err: &[&str], ok: bool) -> crate::board::Said {
        crate::board::Said {
            out: out.iter().map(|l| l.to_string()).collect(),
            err: err.iter().map(|l| l.to_string()).collect(),
            ok,
        }
    }

    #[test]
    fn a_board_said_prints_out_to_stdout_and_err_prefixed_to_stderr() {
        let (mut out, mut err) = (vec![], vec![]);
        assert!(!print_said(
            &said(&["cleared 2 posts before stopping"], &["a", "b"], false),
            &mut out,
            &mut err
        ));
        assert_eq!(out, b"cleared 2 posts before stopping\n");
        assert_eq!(err, b"maknae: a\nmaknae: b\n");
        let (mut out, mut err) = (vec![], vec![]);
        assert!(print_said(
            &said(&["enabled      on"], &[], true),
            &mut out,
            &mut err
        ));
        assert_eq!(out, b"enabled      on\n");
        assert!(err.is_empty());
    }

    #[test]
    fn a_board_said_keeps_its_exit_when_the_streams_are_closed() {
        assert!(print_said(
            &said(&["x"], &["y"], true),
            &mut ClosedStderr,
            &mut ClosedStderr
        ));
        assert!(!print_said(
            &said(&["x"], &["y"], false),
            &mut ClosedStderr,
            &mut ClosedStderr
        ));
    }

    fn one_post() -> crate::board::Listed {
        let entry = maknae_proto::BoardEntry {
            seq: 3,
            post: maknae_proto::Post {
                id: maknae_proto::PostId([3; 16]),
                author: maknae_proto::Author::Agent("hobi".into()),
                task: None,
                at_secs: 0,
                labels: maknae_proto::Labels {},
                draft: maknae_proto::PostDraft {
                    kind: maknae_proto::PostKind::Note,
                    to: maknae_proto::Addressee::Board,
                    in_reply_to: None,
                    body: maknae_proto::SecretText::from(zeroize::Zeroizing::new("hi".into())),
                    attachments: vec![],
                },
            },
            held: vec![],
        };
        crate::board::Listed {
            entries: vec![entry],
            older: true,
        }
    }

    #[test]
    fn a_listing_that_cannot_be_printed_still_says_why_the_walk_stopped() {
        use crate::board::ListWant;
        let stop = said(
            &[],
            &["stopped after 64 requests and 1 post; older posts remain"],
            false,
        );
        let mut err = vec![];
        let got = show_listing(
            ListWant::All,
            false,
            &one_post(),
            Some(stop),
            &mut ClosedStderr,
            &mut err,
        );
        assert_eq!(
            got.unwrap_err().split(':').next(),
            Some("cannot print the board")
        );
        assert_eq!(
            err,
            b"maknae: stopped after 64 requests and 1 post; older posts remain\n"
        );
        let (mut out, mut err) = (vec![], vec![]);
        assert_eq!(
            show_listing(
                ListWant::Latest,
                false,
                &one_post(),
                None,
                &mut out,
                &mut err
            ),
            Ok(true)
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "#3  1970-01-01T00:00:00.000Z  hobi  to board  note\n    hi\nolder posts remain; run maknae board --all to see them\n"
        );
        assert!(err.is_empty());
    }

    struct BrokenInput;
    impl std::io::Read for BrokenInput {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("input\u{7}gone"))
        }
    }

    fn gate(
        yes: bool,
        terminal: bool,
        answer: &mut dyn std::io::BufRead,
    ) -> (Option<ExitCode>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let (mut prompt, mut out, mut err) = (vec![], vec![], vec![]);
        let code = clear_gate(yes, terminal, answer, &mut prompt, &mut out, &mut err);
        (code, prompt, out, err)
    }

    #[test]
    fn a_clear_goes_on_only_after_a_yes() {
        let (code, prompt, out, err) = gate(false, true, &mut &b"Yes\n"[..]);
        assert_eq!(code, None);
        assert_eq!(
            prompt,
            b"clear every post on your board that is not held? [y/N] "
        );
        assert!(out.is_empty() && err.is_empty());
        let (code, prompt, ..) = gate(true, false, &mut &b""[..]);
        assert_eq!(code, None);
        assert!(prompt.is_empty());
    }

    #[test]
    fn a_declined_clear_says_so_on_stdout_and_exits_zero() {
        for input in [&b"n\n"[..], &b"\n"[..], &b""[..]] {
            let (code, _, out, err) = gate(false, true, &mut { input });
            assert_eq!(code, Some(ExitCode::SUCCESS));
            assert_eq!(out, b"nothing was cleared\n");
            assert!(err.is_empty());
        }
    }

    #[test]
    fn a_clear_off_a_terminal_without_yes_is_refused() {
        let (code, prompt, out, err) = gate(false, false, &mut &b"y\n"[..]);
        assert_eq!(code, Some(ExitCode::FAILURE));
        assert!(prompt.is_empty() && out.is_empty());
        assert_eq!(
            err,
            b"maknae: board clear needs --yes when not run on a terminal\n"
        );
    }

    #[test]
    fn an_unreadable_answer_is_refused_with_the_sanitised_error() {
        let (code, _, out, err) = gate(false, true, &mut std::io::BufReader::new(BrokenInput));
        assert_eq!(code, Some(ExitCode::FAILURE));
        assert!(out.is_empty());
        assert_eq!(
            err,
            b"maknae: cannot ask for confirmation: input\\u{0007}gone\n"
        );
    }

    #[test]
    fn the_cli_names_the_list_and_entry() {
        use maknae_proto::{protected_message, ProtoErrCode, PERSONAL_SENSITIVE_LIST};
        for verb in [
            Verb::Read {
                path: "/srv/k".into(),
                page: None,
            },
            Verb::Write {
                path: "/srv/k".into(),
            },
            Verb::Delete {
                path: "/srv/k".into(),
                recursive: false,
            },
            Verb::Mkdir {
                path: "/srv/k".into(),
                parents: false,
            },
        ] {
            assert_eq!(
                refusal_line(
                    verb.path(),
                    &ProtoErrCode::Protected,
                    &protected_message(PERSONAL_SENSITIVE_LIST, "/srv/*")
                ),
                "maknae: /srv/k is protected by ~/.maknae/sensitive.yaml (/srv/*). Maknae will not touch it; run this outside Maknae.",
                "{}",
                verb.kind()
            );
        }
        assert_eq!(
            refusal_line(
                Some("/srv/k"),
                &ProtoErrCode::Unauthorized,
                "not authorized"
            ),
            "maknae: daemon refused: Unauthorized: not authorized"
        );
        assert_eq!(
            refusal_line(Some("/srv/k\x1b[2J"), &ProtoErrCode::Protected, "/etc/maknae/sensitive.yaml: /srv/*"),
            "maknae: /srv/k\\u{1b}[2J is protected by /etc/maknae/sensitive.yaml (/srv/*). Maknae will not touch it; run this outside Maknae."
        );
        assert_eq!(Verb::Ping.path(), None);
    }

    #[test]
    fn the_wire_error_exit_is_one_even_when_stderr_is_closed() {
        assert_eq!(
            wire_exit_code(Err("x".into()), &mut ClosedStderr),
            ExitCode::FAILURE
        );
        let mut err = vec![];
        assert_eq!(
            wire_exit_code(Err("boom".into()), &mut err),
            ExitCode::FAILURE
        );
        assert_eq!(err, b"maknae: boom\n");
    }

    #[test]
    fn the_operand_error_exit_is_one_even_when_stderr_is_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        assert_eq!(
            rt.block_on(operand_exit(Err("x".into()), &mut ClosedStderr)),
            ExitCode::FAILURE
        );
        let mut err = vec![];
        assert_eq!(
            rt.block_on(operand_exit(Err("bad operand".into()), &mut err)),
            ExitCode::FAILURE
        );
        assert_eq!(err, b"bad operand\n");
    }

    #[test]
    fn a_refused_wire_result_exits_one() {
        assert_eq!(
            wire_exit_code(Ok(false), &mut ClosedStderr),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_wire_success_exits_zero() {
        assert_eq!(
            wire_exit_code(Ok(true), &mut ClosedStderr),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn the_identity_sync_line_prints_counts_and_the_stale_flag() {
        assert_eq!(identity_sync_line(&[]), None);
        assert_eq!(
            identity_sync_line(&["unsynced=0".into(), "conflict=0".into()]).as_deref(),
            Some("identity sync: 0 unsynced, 0 conflicts")
        );
        assert_eq!(
            identity_sync_line(&[
                "unsynced=2".into(),
                "conflict=1".into(),
                "mirror=stale".into()
            ])
            .as_deref(),
            Some("identity sync: 2 unsynced, 1 conflicts, mirror stale")
        );
        assert_eq!(
            identity_sync_line(&[
                "unsynced=0".into(),
                "conflict=0".into(),
                "file=lost".into(),
                "mirror=stale".into()
            ])
            .as_deref(),
            Some("identity sync: 0 unsynced, 0 conflicts, bindings.yaml lost, mirror stale")
        );
        assert_eq!(
            identity_sync_line(&["unsynced=x\u{1b}".into()]).as_deref(),
            Some("identity sync: unsynced=x\\u{1b}")
        );
    }

    #[test]
    fn mutation_commands_preserve_options() {
        assert!(matches!(
            super::Cli::try_parse_from(["maknae", "write", "a"])
                .unwrap()
                .command
                .unwrap(),
            super::Command::Write { .. }
        ));
        assert!(matches!(
            super::Cli::try_parse_from(["maknae", "delete", "-r", "a"])
                .unwrap()
                .command
                .unwrap(),
            super::Command::Delete {
                recursive: true,
                ..
            }
        ));
        assert!(matches!(
            super::Cli::try_parse_from(["maknae", "mkdir", "-p", "a/b"])
                .unwrap()
                .command
                .unwrap(),
            super::Command::Mkdir { parents: true, .. }
        ));
    }

    #[test]
    fn write_input_keeps_binary_bytes_and_refuses_over_budget() {
        use super::*;
        let verb = Verb::Write {
            path: "/projects/binary".into(),
        };
        let (request, content) =
            request_from_input(verb.clone(), 512, &mut &[0, 255, 7][..]).unwrap();
        assert!(matches!(
            request,
            maknae_proto::Verb::FsWrite {
                content_length: 3,
                ..
            }
        ));
        assert_eq!(content.unwrap().0.as_slice(), &[0, 255, 7]);
        assert!(request_from_input(verb.clone(), 2, &mut &[1, 2, 3][..]).is_err());
        let (_, empty) = request_from_input(verb, 8, &mut &[][..]).unwrap();
        assert!(empty.unwrap().0.is_empty());
    }

    // `cargo test` runs tests in this file on multiple threads by default, and
    // `MAKNAE_CONFIG_DIR` is process-wide — without this lock the two env-var
    // tests below can interleave (one sets it while the other asserts the
    // absent-var default), flaking CI. std-only, no new dependency.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    // ---- resolve_config_dir --------------------------------------------

    #[test]
    fn env_overrides_default() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("MAKNAE_CONFIG_DIR", "/tmp/x");
        assert_eq!(resolve_config_dir(), std::path::PathBuf::from("/tmp/x"));
        std::env::remove_var("MAKNAE_CONFIG_DIR");
    }
    #[test]
    fn default_is_home_maknae() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("MAKNAE_CONFIG_DIR");
        let d = resolve_config_dir();
        assert!(d.ends_with(".maknae"));
    }

    // ---- clap arg parsing -----------------------------------------------

    #[test]
    fn parses_ping() {
        let cli = Cli::try_parse_from(["maknae", "ping"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::Ping));
    }

    #[test]
    fn parses_whoami() {
        let cli = Cli::try_parse_from(["maknae", "whoami"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::Whoami));
    }

    #[test]
    fn forge_login_and_logout_take_one_server_and_no_token() {
        for (verb, login) in [("login", true), ("logout", false)] {
            let cli =
                Cli::try_parse_from(["maknae", "forge", verb, "ghe.example:8443"]).expect("parses");
            match cli.command.unwrap() {
                Command::Forge {
                    action: ForgeCommand::Login { server },
                } if login => assert_eq!(server, "ghe.example:8443"),
                Command::Forge {
                    action: ForgeCommand::Logout { server },
                } if !login => assert_eq!(server, "ghe.example:8443"),
                other => panic!("{verb}: {other:?}"),
            }
            for argv in [
                ["maknae", "forge", verb].as_slice(),
                ["maknae", "forge", verb, "github.com", "ghp_abc"].as_slice(),
                ["maknae", "forge", verb, "github.com", "--token", "ghp_abc"].as_slice(),
            ] {
                assert!(Cli::try_parse_from(argv).is_err(), "{argv:?} parsed");
            }
        }
    }

    #[test]
    fn login_and_logout_parse_and_take_no_arguments() {
        let cli = Cli::try_parse_from(["maknae", "login"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::Login));
        let cli = Cli::try_parse_from(["maknae", "logout"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::Logout));
        for argv in [
            ["maknae", "login", "password=hunter2"].as_slice(),
            ["maknae", "login", "--password", "hunter2"].as_slice(),
            ["maknae", "login", "--password=hunter2"].as_slice(),
            ["maknae", "login", "alice"].as_slice(),
            ["maknae", "logout", "--token", "hvs.x"].as_slice(),
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn dash_p_runs_the_one_shot_loop() {
        let one_shot = |argv: &[&str]| match route(Cli::try_parse_from(argv).unwrap()) {
            Some(Route::OneShot { provider, prompt }) => (provider, prompt),
            other => panic!("expected the one-shot loop, got {other:?}"),
        };
        assert_eq!(
            one_shot(&["maknae", "-p", "hello", "--provider", "home"]),
            (Some("home".into()), "hello".into())
        );
        assert_eq!(
            one_shot(&["maknae", "--provider", "home", "--prompt", "hello"]),
            (Some("home".into()), "hello".into())
        );
        assert_eq!(one_shot(&["maknae", "-p", "hello"]), (None, "hello".into()));
        for argv in [
            ["maknae", "-p"].as_slice(),
            ["maknae", "--provider", "home"].as_slice(),
            ["maknae", "-p", "hello", "ping"].as_slice(),
            ["maknae"].as_slice(),
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?}");
        }
        assert!(matches!(
            route(Cli::try_parse_from(["maknae", "ping"]).unwrap()),
            Some(Route::Command(Command::Ping))
        ));
    }

    #[test]
    fn stop_all_takes_no_argument() {
        assert!(matches!(
            route(Cli::try_parse_from(["maknae", "stop-all"]).unwrap()),
            Some(Route::Command(Command::StopAll))
        ));
        assert!(Cli::try_parse_from(["maknae", "stop-all", "1000"]).is_err());
        assert!(Cli::try_parse_from(["maknae", "stop-all", "--uid", "1000"]).is_err());
    }

    #[test]
    fn agent_list_and_agent_name_route_to_the_session() {
        assert!(matches!(
            route(Cli::try_parse_from(["maknae", "agent", "list"]).unwrap()),
            Some(Route::AgentList)
        ));
        match route(Cli::try_parse_from(["maknae", "agent", "hobi", "--wait"]).unwrap()) {
            Some(Route::AgentSession { name, wait }) => {
                assert_eq!((name.as_str(), wait), ("hobi", true))
            }
            other => panic!("{other:?}"),
        }
        assert!(Cli::try_parse_from(["maknae", "agent"]).is_err());
        assert!(Cli::try_parse_from(["maknae", "agent", "list", "hobi"]).is_err());
        assert!(Cli::try_parse_from(["maknae", "agent", "--provider", "home", "hello"]).is_err());
    }

    #[test]
    fn a_quoted_prompt_given_to_agent_is_a_name_never_a_prompt() {
        match route(Cli::try_parse_from(["maknae", "agent", "summarize my files"]).unwrap()) {
            Some(Route::AgentSession { name, wait: false }) => {
                assert_eq!(name, "summarize my files")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_agent_subcommand_is_a_reserved_agent_id() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        cli.build();
        let agent = cli
            .get_subcommands()
            .find(|c| c.get_name() == "agent")
            .expect("the agent subcommand");
        let names: Vec<&str> = agent
            .get_subcommands()
            .flat_map(|c| std::iter::once(c.get_name()).chain(c.get_all_aliases()))
            .collect();
        assert!(!names.is_empty());
        for name in names {
            assert!(
                maknae_config::RESERVED_AGENT_IDS.contains(&name),
                "`maknae agent {name}` is a subcommand, so {name} must be a reserved agent id"
            );
        }
        match route(Cli::try_parse_from(["maknae", "agent", "help"]).unwrap()) {
            Some(Route::AgentSession { name, .. }) => assert_eq!(name, "help"),
            other => panic!("help must parse as a name: {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_verb() {
        assert!(Cli::try_parse_from(["maknae", "bogus"]).is_err());
    }

    #[test]
    fn rejects_no_verb() {
        assert!(Cli::try_parse_from(["maknae"]).is_err());
    }

    // ---- enroll / enroll-helper clap wiring (Step 3) -----------------------

    const ENROLL_REQUIRED: &[&str] = &[
        "maknae",
        "enroll",
        "--vault-ca",
        "/tmp/ca.crt",
        "--vault-url",
        "https://v.example:8200",
        "--deployment-id",
        "dev-01",
    ];

    #[test]
    fn enroll_parses_with_required_args() {
        let cli = Cli::try_parse_from(ENROLL_REQUIRED).expect("parses");
        match cli.command.unwrap() {
            Command::Enroll(args) => {
                assert_eq!(args.vault_ca, Some(std::path::PathBuf::from("/tmp/ca.crt")));
                assert_eq!(args.vault_url.as_deref(), Some("https://v.example:8200"));
                assert_eq!(args.deployment_id.as_deref(), Some("dev-01"));
                assert_eq!(args.userpass_mount, None);
                assert_eq!(args.kv_mount, None);
                assert_eq!(args.user_prefix, None);
                assert!(!args.rotate);
                assert!(!args.rotate_seal_key);
                assert!(!args.verbose);
            }
            other => panic!("expected Command::Enroll, got {other:?}"),
        }
    }

    #[test]
    fn enroll_agent_takes_rotate_seal_key_with_or_without_refresh_access() {
        use crate::enroll::EnrollSub;
        let agent_of = |v: &[&str]| match Cli::try_parse_from(v.iter().copied())
            .unwrap()
            .command
            .unwrap()
        {
            Command::Enroll(args) => match args.sub {
                Some(EnrollSub::Agent(a)) => a,
                _ => panic!("expected the agent subcommand"),
            },
            other => panic!("expected Command::Enroll, got {other:?}"),
        };
        let refresh = agent_of(&[
            "maknae",
            "enroll",
            "agent",
            "hobi",
            "--refresh-access",
            "--rotate-seal-key",
        ]);
        assert!(refresh.refresh_access && refresh.rotate_seal_key);
        let enroll = agent_of(&[
            "maknae",
            "enroll",
            "agent",
            "hobi",
            "--account",
            "hobi-svc",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000",
            "--rotate",
        ]);
        assert!(!enroll.rotate_seal_key);
    }

    #[test]
    fn enroll_agent_parses_and_plain_enroll_is_unchanged() {
        use crate::enroll::EnrollSub;
        let parse = |v: &[&str]| Cli::try_parse_from(v.iter().copied());
        let c = parse(&[
            "maknae",
            "enroll",
            "agent",
            "hobi",
            "--account",
            "hobi-svc",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000",
            "--bind-cidr",
            "10.0.0.6",
        ])
        .unwrap();
        match c.command.unwrap() {
            Command::Enroll(args) => match &args.sub {
                Some(EnrollSub::Agent(a)) => {
                    assert_eq!(a.id, "hobi");
                    assert_eq!(a.account.as_deref(), Some("hobi-svc"));
                    assert_eq!(a.bind_cidr, ["10.0.0.5", "10.0.0.6"]);
                    assert_eq!(
                        (a.provider.as_deref(), a.context_tokens),
                        (Some("openai"), Some(128_000))
                    );
                    assert!(!a.refresh_access);
                    assert_eq!(a.approle_mount, None);
                    assert!(!a.rotate);
                    assert_eq!(a.token_file, None);
                }
                Some(EnrollSub::RemoveAgent(_)) | None => panic!("expected the agent subcommand"),
            },
            other => panic!("expected Command::Enroll, got {other:?}"),
        }
        assert!(parse(&["maknae", "enroll", "agent", "hobi", "--account", "x"]).is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "agent",
            "--account",
            "x",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000"
        ])
        .is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "agent",
            "hobi",
            "--account",
            "x",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000",
            "--insecure-plaintext-secret"
        ])
        .is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "--approle-mount",
            "other",
            "agent",
            "hobi",
            "--account",
            "x",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000"
        ])
        .is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "--rotate",
            "agent",
            "hobi",
            "--account",
            "x",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000"
        ])
        .is_err());
        let h = parse(&[
            "maknae",
            "enroll",
            "--vault-ca",
            "/x",
            "--vault-url",
            "https://v:8200",
            "--deployment-id",
            "d",
        ])
        .unwrap();
        match h.command.unwrap() {
            Command::Enroll(args) => {
                assert!(args.sub.is_none());
                assert_eq!(args.vault_url.as_deref(), Some("https://v:8200"));
                assert_eq!(args.deployment_id.as_deref(), Some("d"));
            }
            other => panic!("expected Command::Enroll, got {other:?}"),
        }
        assert!(parse(&[
            "maknae",
            "enroll",
            "--vault-url",
            "https://v:8200",
            "--deployment-id",
            "d"
        ])
        .is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "--vault-ca",
            "/x",
            "--deployment-id",
            "d"
        ])
        .is_err());
        assert!(parse(&[
            "maknae",
            "enroll",
            "--vault-ca",
            "/x",
            "--vault-url",
            "https://v:8200"
        ])
        .is_err());
    }

    #[test]
    fn a_removed_flag_is_refused_by_the_parser() {
        for flag in [
            &["--approle-mount", "m"][..],
            &["--runner-approle-mount", "m"],
            &["--proxy-approle-mount", "m"],
            &["--pki-int-mount", "m"],
            &["--plane-key", "ml-dsa-87"],
            &["--ca-dir", "/tmp/cadir"],
            &["--insecure-plaintext-secret"],
        ] {
            let mut argv: Vec<&str> = ENROLL_REQUIRED.to_vec();
            argv.extend(flag);
            let e = Cli::try_parse_from(argv).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{flag:?}"
            );
        }
    }

    #[test]
    fn enroll_without_the_vault_ca_is_refused() {
        assert!(Cli::try_parse_from([
            "maknae",
            "enroll",
            "--vault-url",
            "https://v.example:8200",
            "--deployment-id",
            "dev-01",
        ])
        .is_err());
    }

    #[test]
    fn enroll_missing_vault_url_is_refused() {
        assert!(Cli::try_parse_from([
            "maknae",
            "enroll",
            "--vault-ca",
            "/tmp/ca.crt",
            "--deployment-id",
            "dev-01",
        ])
        .is_err());
    }

    #[test]
    fn enroll_missing_deployment_id_is_refused() {
        assert!(Cli::try_parse_from([
            "maknae",
            "enroll",
            "--vault-ca",
            "/tmp/ca.crt",
            "--vault-url",
            "https://v.example:8200",
        ])
        .is_err());
    }

    #[test]
    fn enroll_overrides_mounts_rotate_and_flags() {
        let mut argv: Vec<&str> = ENROLL_REQUIRED.to_vec();
        argv.extend([
            "--userpass-mount",
            "corp-userpass",
            "--kv-mount",
            "corp-kv",
            "--user-prefix",
            "corp/users",
            "--rotate",
            "--rotate-seal-key",
            "--verbose",
        ]);
        let cli = Cli::try_parse_from(argv).expect("parses");
        match cli.command.unwrap() {
            Command::Enroll(args) => {
                assert_eq!(args.userpass_mount.as_deref(), Some("corp-userpass"));
                assert_eq!(args.kv_mount.as_deref(), Some("corp-kv"));
                assert_eq!(args.user_prefix.as_deref(), Some("corp/users"));
                assert!(args.rotate);
                assert!(args.rotate_seal_key);
                assert!(args.verbose);
            }
            other => panic!("expected Command::Enroll, got {other:?}"),
        }
    }

    #[test]
    fn the_removed_probe_verb_is_refused() {
        assert!(Cli::try_parse_from([
            "maknae",
            "enroll-helper",
            "probe",
            "--euid",
            "1000",
            "--egid",
            "1000",
        ])
        .is_err());
    }

    #[test]
    fn first_start_and_ca_renew_parse_and_take_no_arguments() {
        let cli = Cli::try_parse_from(["maknae", "first-start"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::FirstStart));
        let cli = Cli::try_parse_from(["maknae", "ca", "renew"]).expect("parses");
        assert!(matches!(
            cli.command.unwrap(),
            Command::Ca {
                action: CaCommand::Renew
            }
        ));
        assert!(Cli::try_parse_from(["maknae", "first-start", "--force"]).is_err());
        assert!(Cli::try_parse_from(["maknae", "ca", "renew", "now"]).is_err());
        assert!(Cli::try_parse_from(["maknae", "ca"]).is_err());
    }

    #[test]
    fn reseed_parses_and_takes_no_arguments() {
        let cli = Cli::try_parse_from(["maknae", "reseed"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::Reseed));
        assert!(Cli::try_parse_from(["maknae", "reseed", "--force"]).is_err());
    }

    #[test]
    fn the_status_kernel_graph_line_is_printed_only_when_reported() {
        assert_eq!(kernel_graph_line(None, None), None);
        assert_eq!(kernel_graph_line(Some(12), None), None);
        assert_eq!(kernel_graph_line(None, Some("verified")), None);
        assert_eq!(
            kernel_graph_line(Some(12), Some("verified")).as_deref(),
            Some("kernel graph: revision 12 (verified)")
        );
    }

    #[test]
    fn the_status_lists_each_identity_problem_after_the_kernel_graph_line() {
        let mut s = maknae_proto::StatusView {
            version: "v".into(),
            protocol_version: 1,
            listener: "l".into(),
            authz_backend: "b".into(),
            classification_policy: "US".into(),
            plane_key: None,
            kernel_graph_revision: Some(3),
            kernel_graph_anchor: Some("verified".into()),
            identity_problem_counts: vec![],
            baseline_pending: vec![],
            identity_sync: vec![],
            containment: vec![],
            control: vec![],
            liveness: vec![],
            incidents: 0,
            notices: 0,
            external: vec![],
            internal: vec![],
        };
        let base = status_lines(&s);
        assert_eq!(
            base.last().map(String::as_str),
            Some("kernel graph: revision 3 (verified)")
        );
        assert!(base.contains(&"plane_key             not reported".to_string()));
        let mut reported = s.clone();
        reported.plane_key = Some("ml-dsa-87".into());
        assert!(status_lines(&reported).contains(&"plane_key             ml-dsa-87".to_string()));
        assert!(base.contains(&"external_at_start     not reported".to_string()));
        assert!(base.contains(&"internal_at_start     not reported".to_string()));
        reported.external = vec![
            "ca=maknae".into(),
            "profile=fips1403".into(),
            "refuse_256_bit_curves=true".into(),
        ];
        reported.internal = vec![
            "ca=vault".into(),
            "profile=preferred".into(),
            "refuse_256_bit_curves=true".into(),
            "warning=the internal profile is preferred, weaker than cnsa2\u{1b}[2J".into(),
        ];
        let lines = status_lines(&reported);
        let at = lines
            .iter()
            .position(|l| l.starts_with("plane_key "))
            .unwrap();
        assert_eq!(
            lines[at + 1],
            "external_at_start     ca=maknae profile=fips1403 refuse_256_bit_curves=true"
        );
        assert_eq!(
            lines[at + 2],
            "internal_at_start     ca=vault profile=preferred refuse_256_bit_curves=true \
             warning=the internal profile is preferred, weaker than cnsa2\\u{1b}[2J"
        );
        assert!(!base.iter().any(|l| l.starts_with("identity problem")));
        s.identity_problem_counts = vec!["unbound_conflict=0".into(), "released=0".into()];
        assert_eq!(status_lines(&s), base, "all-zero counts print nothing");
        s.identity_problem_counts = vec![
            "unresolved=1".into(),
            "unbound_conflict=0".into(),
            "carried_forward=1".into(),
            "unresolved_adversary=2".into(),
        ];
        let lines = status_lines(&s);
        assert_eq!(&lines[..base.len()], &base[..]);
        assert_eq!(
            &lines[base.len()..],
            ["identity problems: 1 unresolved, 1 carried forward, 2 unresolved adversary"]
        );
    }

    fn entry(
        role: &str,
        members: &[&str],
        uid: Option<u32>,
        label: &str,
        state: &str,
    ) -> maknae_proto::RoleBindingView {
        maknae_proto::RoleBindingView {
            role: role.into(),
            members: members.iter().map(|m| m.to_string()).collect(),
            uid,
            label: label.into(),
            state: state.into(),
            agent: None,
            principal: false,
        }
    }

    #[test]
    fn the_subject_list_is_a_table_one_row_per_subject() {
        assert_eq!(
            subject_table(&[
                entry("admin", &["uid:0"], Some(0), "root (uid 0)", "bound admin"),
                entry(
                    "adversary",
                    &["uid:666"],
                    Some(666),
                    "uid 666 (mallory)",
                    "contained (carried forward)"
                ),
                entry(
                    "",
                    &[],
                    Some(1002),
                    "uid 1002 (gus, gustav)",
                    "unbound (conflict: guest, user)"
                ),
                entry(
                    "user",
                    &[],
                    None,
                    "ghost (no account)",
                    "unresolved (no account)"
                ),
                entry(
                    "adversary",
                    &[],
                    None,
                    "trudy (no account)",
                    "unresolved adversary (no account, not contained)"
                ),
            ]),
            [
                "UID   ROLE       SUBJECT                 STATE",
                "0     admin      root (uid 0)            bound admin",
                "666   adversary  uid 666 (mallory)       contained (carried forward)",
                "1002             uid 1002 (gus, gustav)  unbound (conflict: guest, user)",
                "-     user       ghost (no account)      unresolved (no account)",
                "-     adversary  trudy (no account)      unresolved adversary (no account, not contained)",
            ]
        );
        assert!(subject_table(&[]).is_empty());
        assert_eq!(
            subject_table(&[entry("user", &["uid:1", "uid:2"], None, "", "")]),
            ["UID  ROLE  SUBJECT       STATE", "-    user  uid:1, uid:2"],
            "an older daemon's per-role entry"
        );
    }

    #[test]
    fn the_principals_row_is_marked() {
        let mut p = entry("admin", &[], Some(501), "uid 501", "bound admin");
        p.principal = true;
        assert_eq!(
            subject_table(&[p])[1],
            "501  admin  uid 501  bound admin (principal)"
        );
    }

    #[test]
    fn an_agents_row_names_its_agent() {
        let mut agent = entry("user", &[], Some(2001), "hobi-svc (uid 2001)", "bound user");
        agent.agent = Some("hobi\u{1b}".into());
        assert_eq!(
            subject_table(&[agent]),
            [
                "UID   ROLE  SUBJECT              STATE",
                "2001  user  hobi-svc (uid 2001)  bound user (agent hobi\\u{1b})",
            ]
        );
    }

    #[test]
    fn a_subject_label_reaches_the_terminal_escaped() {
        let kernel_escaped = entry(
            "user",
            &[],
            Some(7),
            "\\u{e9}\\u{7f}\\,x (uid 7)",
            "bound user",
        );
        assert_eq!(
            subject_table(&[kernel_escaped])[1],
            "7    user  \\u{e9}\\u{7f}\\,x (uid 7)  bound user",
            "an already-escaped label passes unchanged"
        );
        let raw = entry(
            "user\u{1b}[2J",
            &[],
            Some(7),
            "a\u{7}b,\u{202e}c\nd",
            "bound\tx",
        );
        let row = &subject_table(&[raw])[1];
        assert_eq!(
            row,
            "7    user\\u{1b}[2J  a\\u{7}b,\\u{202e}c\\nd  bound\\tx"
        );
        assert!(row.chars().all(|c| c == ' ' || c.is_ascii_graphic()));
    }

    #[test]
    fn a_malformed_count_entry_is_shown_escaped_not_dropped() {
        assert_eq!(
            identity_problems_line(&["bad\u{1b}[2J".into(), "x=y".into(), "u\u{7}=1".into()])
                .as_deref(),
            Some("identity problems: bad\\u{1b}[2J, x=y, 1 u\\u{7}")
        );
    }

    #[test]
    fn enroll_helper_provision_parses() {
        let cli = Cli::try_parse_from([
            "maknae",
            "enroll-helper",
            "provision",
            "--euid",
            "1000",
            "--egid",
            "1000",
        ])
        .expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::EnrollHelper(_)));
    }

    #[test]
    fn enroll_helper_is_hidden_from_help() {
        let help = <Cli as clap::CommandFactory>::command()
            .render_help()
            .to_string();
        assert!(
            !help.contains("enroll-helper"),
            "enroll-helper leaked into --help:\n{help}"
        );
        // Sanity: the visible subcommands ARE present, so this isn't a
        // vacuously-passing empty-help check.
        assert!(help.contains("enroll"));
        assert!(help.contains("ping"));
    }

    #[test]
    fn verb_maps_to_proto_verb() {
        assert_eq!(
            maknae_proto::Verb::from(Verb::Ping),
            maknae_proto::Verb::Ping
        );
        assert_eq!(
            maknae_proto::Verb::from(Verb::Whoami),
            maknae_proto::Verb::Whoami
        );
    }

    // ---- verb/payload matching (P2) -------------------------------------------

    #[test]
    fn ping_accepts_pong_payload() {
        assert!(print_payload_for_verb(Verb::Ping, Payload::Pong).is_ok());
    }

    #[test]
    fn whoami_accepts_whoami_payload() {
        let w = maknae_proto::WhoamiView {
            peer_plane_uri_san: None,
            peer_uid: 1000,
        };
        assert!(print_payload_for_verb(Verb::Whoami, Payload::Whoami(w)).is_ok());
    }

    fn task_view() -> maknae_proto::TaskView {
        maknae_proto::TaskView {
            task: maknae_proto::TaskRef::from_id(&maknae_proto::TaskId([0; 16])),
            agent: "hobi".into(),
            state: maknae_proto::TaskState::Queued,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: maknae_proto::TaskCursor::from_seq(1),
            bindings: vec![],
            reach: vec![],
        }
    }

    #[test]
    fn a_mismatched_payload_error_names_the_kinds_and_never_the_operands() {
        let sentinel = "sentinel-name-6d0f";
        let contain = Verb::Contain {
            target: maknae_proto::ContainTarget::Name(sentinel.into()),
            reason: "sentinel-reason-6d0f".into(),
        };
        let release = Verb::Release {
            target: maknae_proto::ContainTarget::Name(sentinel.into()),
        };
        assert!(!format!("{contain:?}").contains("sentinel-reason"));
        let e = print_payload_for_verb(contain, Payload::Pong).unwrap_err();
        assert_eq!(
            e,
            "protocol error: daemon returned a pong payload for a contain request"
        );
        let e = print_payload_for_verb(
            release,
            Payload::Whoami(maknae_proto::WhoamiView {
                peer_plane_uri_san: None,
                peer_uid: 1000,
            }),
        )
        .unwrap_err();
        assert_eq!(
            e,
            "protocol error: daemon returned a whoami payload for a release request"
        );
        let e = print_payload_for_verb(
            Verb::Ping,
            Payload::Stat(maknae_proto::StatView {
                size: 161,
                mtime_secs: 0,
                kind: maknae_proto::StatKind::File,
            }),
        )
        .unwrap_err();
        assert_eq!(
            e,
            "protocol error: daemon returned a stat payload for a ping request"
        );
        for (payload, kind) in [
            (
                Payload::ListGrant(maknae_proto::ListGrant {
                    entries: Vec::new(),
                    truncated: false,
                }),
                "listing",
            ),
            (Payload::ListContinue, "listing continuation"),
            (Payload::TaskAccepted(task_view()), "task accepted"),
            (Payload::TaskState(task_view()), "task state"),
            (Payload::TaskAcknowledged(task_view()), "task acknowledged"),
            (
                Payload::TaskList(maknae_proto::TaskPage {
                    entries: vec![task_view()],
                    next: None,
                }),
                "task list",
            ),
            (
                Payload::TaskReports(maknae_proto::TaskReportPage {
                    entries: Vec::new(),
                    next: None,
                }),
                "task reports",
            ),
            (
                Payload::TaskDelivered(maknae_proto::TaskDelivery {
                    signed: maknae_proto::Bytes::new(Vec::new().into()),
                    partition: "tasks/users/alex".into(),
                    fresh: true,
                    run: 1,
                }),
                "task delivery",
            ),
            (
                Payload::TaskFollowUps(maknae_proto::TaskFollowUps {
                    task: maknae_proto::TaskRef::from_id(&maknae_proto::TaskId([0; 16])),
                    from: 0,
                    items: Vec::new(),
                    addendum: None,
                }),
                "task follow-ups",
            ),
            (Payload::TaskIdle, "task idle"),
            (
                Payload::BoardSettings(maknae_proto::BoardSettings::default()),
                "board settings",
            ),
            (
                Payload::BoardCleared(maknae_proto::BoardCleared {
                    removed: 3,
                    more: true,
                }),
                "board cleared",
            ),
            (
                Payload::BoardListing(maknae_proto::BoardListing {
                    entries: Vec::new(),
                    older: None,
                }),
                "board listing",
            ),
            (Payload::BoardSeen, "board seen"),
            (Payload::ToolPermitted { pull: None }, "tool permitted"),
            (
                Payload::ToolPermittedProxy {
                    identity: maknae_proto::ProxyIdentityHex::new(maknae_io::Zeroizing::new(
                        "0".repeat(64),
                    ))
                    .unwrap(),
                    pull: maknae_proto::ProxyIdentityHex::new(maknae_io::Zeroizing::new(
                        "1".repeat(64),
                    ))
                    .unwrap(),
                },
                "tool permitted",
            ),
            (
                Payload::WebPermitted {
                    identity: maknae_proto::ProxyIdentityHex::new(maknae_io::Zeroizing::new(
                        "0".repeat(64),
                    ))
                    .unwrap(),
                    proxy: "127.0.0.1:8899".parse().unwrap(),
                    url: maknae_proto::SecretText::new("https://example.com/"),
                    max_bytes: 1,
                    deadline_ms: 1,
                },
                "web permitted",
            ),
        ] {
            assert_eq!(
                print_payload_for_verb(Verb::Ping, payload).unwrap_err(),
                format!("protocol error: daemon returned a {kind} payload for a ping request")
            );
        }
        let e = containment_line(
            &Verb::AdminBaselineAccept {
                hash: "sentinel-hash-6d0f".to_string().into(),
            },
            &maknae_proto::ContainmentView {
                outcome: maknae_proto::ContainmentOutcome::Contained,
                target_uid: Some(1),
                revision: Some(1),
            },
        )
        .unwrap_err();
        assert_eq!(
            e,
            "protocol error: daemon returned a containment payload for a baseline accept request"
        );
    }

    #[test]
    fn whoami_line_with_no_san_is_the_uid_alone() {
        let mut w = maknae_proto::WhoamiView {
            peer_plane_uri_san: None,
            peer_uid: 1000,
        };
        assert_eq!(whoami_line(&w), "uid=1000");
        w.peer_plane_uri_san = Some("spiffe://d/plane/cli".into());
        assert_eq!(whoami_line(&w), "spiffe://d/plane/cli uid=1000");
    }

    #[test]
    fn whoami_rejects_pong_payload() {
        // The daemon answered a `ping` question for our `whoami` — a protocol error.
        assert!(print_payload_for_verb(Verb::Whoami, Payload::Pong).is_err());
    }

    #[test]
    fn ping_rejects_whoami_payload() {
        let w = maknae_proto::WhoamiView {
            peer_plane_uri_san: None,
            peer_uid: 1000,
        };
        assert!(print_payload_for_verb(Verb::Ping, Payload::Whoami(w)).is_err());
    }

    // ---- CLI config-load coherence (P1-B) -------------------------------------

    #[cfg(unix)]
    struct CfgDir(std::path::PathBuf);
    #[cfg(unix)]
    impl Drop for CfgDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[cfg(unix)]
    fn cfg_dir(tag: &str, body: &str) -> CfgDir {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("maknae-cli-cfg-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = p.join("maknae.yaml");
        std::fs::write(&f, body).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        CfgDir(p)
    }

    #[cfg(unix)]
    #[test]
    fn combined_vault_transport_cli_config_loads() {
        let d = cfg_dir(
            "combined",
            "core:\n  deployment_id: dev-01\n\
             vault:\n  url: https://v.example:8200\n\
             transport:\n  socket_path: /run/maknae/maknaed.sock\n",
        );
        let doc = load_config(&d.0, &cli_config_specs()).expect("combined CLI config loads");
        assert!(doc.section("vault").is_some());
        let transport = transport_from_section(doc.section(TRANSPORT_SECTION))
            .expect("transport parses from the shared document");
        assert_eq!(
            transport.socket_path,
            std::path::PathBuf::from("/run/maknae/maknaed.sock")
        );
        let vc = maknae_vault::vault_config_from_document(&doc)
            .expect("vault parses from the shared document");
        assert_eq!(vc.url, "https://v.example:8200");
    }

    #[cfg(unix)]
    #[test]
    fn the_cli_reads_vault_auth_beside_url() {
        let d = cfg_dir(
            "vault-user-auth",
            "core:\n  deployment_id: dev-01\n\
             vault:\n  url: https://v.example:8200\n  auth:\n    type: userpass\n    mount: corp-userpass\n",
        );
        let doc = load_config(&d.0, &cli_config_specs()).expect("loads");
        let vc = maknae_vault::vault_config_from_document(&doc).expect("parses");
        assert_eq!(vc.user_auth.resolve().unwrap().mount(), "corp-userpass");
    }

    // A genuinely-unknown section is still rejected under the CLI registry — fail-closed
    // on unknown preserved.
    #[cfg(unix)]
    #[test]
    fn bogus_section_still_rejected_by_cli_registry() {
        let d = cfg_dir(
            "bogus",
            "core:\n  deployment_id: dev-01\n\
             vault:\n  url: https://v.example:8200\n\
             transport:\n  socket_path: /run/maknae/maknaed.sock\n\
             mystery:\n  a: 1\n",
        );
        assert!(matches!(
            load_config(&d.0, &cli_config_specs()),
            Err(maknae_config::ConfigError::UnknownSection { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_user_provider_section_is_refused_by_name() {
        let d = cfg_dir(
            "user-provider",
            "core:\n  deployment_id: dev-01\n\
             vault:\n  url: https://v.example:8200\n\
             provider:\n  context_tokens: 128000\n",
        );
        match load_config(&d.0, &cli_config_specs()) {
            Err(maknae_config::ConfigError::UnknownSection { section, .. }) => {
                assert_eq!(section, "provider")
            }
            other => panic!(
                "a user provider block must be refused by name, got {:?}",
                other.map(|_| "a document")
            ),
        }
    }

    // ---- read verb surface (#77) ----

    #[test]
    fn any_one_paging_flag_selects_a_single_page() {
        assert_eq!(single_page(None, None, None), None);
        let one = |offset, limit, column| single_page(offset, limit, column).unwrap();
        assert_eq!(
            one(Some(5), None, None),
            maknae_proto::PageRequest {
                offset_line: 5,
                limit_lines: 2000,
                column: 0
            }
        );
        assert_eq!(one(None, Some(7), None).limit_lines, 7);
        assert_eq!(one(None, None, Some(9)).column, 9);
    }

    #[test]
    fn read_parses_with_a_path() {
        let cli = Cli::try_parse_from(["maknae", "read", "/home/op/notes.txt"]).unwrap();
        assert!(matches!(cli.command.unwrap(), Command::Read { .. }));
    }

    #[test]
    fn read_verb_converts_to_proto_with_its_path() {
        let v: maknae_proto::Verb = Verb::Read {
            path: "/a/b".into(),
            page: None,
        }
        .into();
        assert_eq!(
            v,
            maknae_proto::Verb::Read {
                path: "/a/b".into(),
                conversation: None,
                page: None,
            }
        );
    }

    fn bview(state: &str, apply: &str, hash: &str, changes: &[&str]) -> maknae_proto::BaselineView {
        maknae_proto::BaselineView {
            source: if state == "none" { "" } else { "root-file" }.into(),
            hash: hash.into(),
            state: state.into(),
            apply: apply.into(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn baseline_show_prints_the_set_and_the_command_that_accepts_it() {
        let h = "ab".repeat(32);
        let v = bview(
            "pending",
            "restart",
            &h,
            &["vault.url: <value changed>", "principal.uid: 1000 -> 1001"],
        );
        assert_eq!(
            baseline_lines(&v),
            [
                "state      pending".to_string(),
                "source     root-file".into(),
                "apply      restart".into(),
                format!("hash       {h}"),
                "  vault.url: <value changed>".into(),
                "  principal.uid: 1000 -> 1001".into(),
                format!("accept with: maknae baseline-accept {h}"),
            ]
        );
        assert_eq!(
            baseline_lines(&bview("none", "", "", &[])),
            ["no baseline change is pending"]
        );
        assert!(print_payload_for_verb(Verb::AdminBaselineShow, Payload::Baseline(v)).is_ok());
    }

    #[test]
    fn an_invalid_set_is_shown_without_an_accept_command() {
        let h = "cd".repeat(32);
        let lines = baseline_lines(&bview("invalid", "", &h, &["the file does not validate"]));
        assert_eq!(
            lines,
            [
                "state      invalid".to_string(),
                "source     root-file".into(),
                "apply      -".into(),
                format!("hash       {h}"),
                "  the file does not validate".into(),
                "this change set does not validate and cannot be accepted".into(),
            ]
        );
    }

    #[test]
    fn baseline_lines_escape_what_the_daemon_sends() {
        let v = bview("pending\u{7}", "live", "h\u{1b}", &["a\u{1b}[2Jb"]);
        let lines = baseline_lines(&v);
        assert!(
            lines
                .iter()
                .all(|l| !l.contains('\u{1b}') && !l.contains('\u{7}')),
            "{lines:?}"
        );
        assert!(lines.contains(&"  a\\u{1b}[2Jb".to_string()), "{lines:?}");
    }

    #[test]
    fn the_accept_verbs_debug_carries_only_the_hash_prefix() {
        let h = "0123456789ab".to_string() + &"cd".repeat(42);
        let shown = format!(
            "{:?}",
            Verb::AdminBaselineAccept {
                hash: h.clone().into()
            }
        );
        assert!(!shown.contains(&h[..13]), "{shown}");
        assert!(shown.contains("sha384:0123456789ab"), "{shown}");
    }

    #[test]
    fn baseline_accept_reports_how_the_accepted_set_applies() {
        let h = "ef".repeat(48);
        let accept = || Verb::AdminBaselineAccept {
            hash: h.clone().into(),
        };
        assert_eq!(
            accepted_line(
                &h.clone().into(),
                &bview("accepted", "live", "", &[maknae_config::SUPPRESSED_CHANGED])
            ),
            Ok(format!("accepted sha384:{}; applied live", &h[..12]))
        );
        assert_eq!(
            accepted_line(
                &h.clone().into(),
                &bview(
                    "accepted",
                    "restart",
                    "",
                    &["vault.url: https://v:8200 -> https://w:8200"]
                )
            ),
            Ok(format!(
                "accepted sha384:{}; maknaed is restarting to apply it",
                &h[..12]
            ))
        );
        for state in ["stale", "none", "invalid", "pending"] {
            assert_eq!(
                print_payload_for_verb(accept(), Payload::Baseline(bview(state, "", "", &[]))),
                Err(format!(
                    "baseline accept refused: {state}; run maknae baseline-show"
                ))
            );
        }
        assert!(accepted_line(&h.clone().into(), &bview("accepted", "", "", &[])).is_err());
        assert!(print_payload_for_verb(
            accept(),
            Payload::Baseline(bview("accepted", "live", "", &[]))
        )
        .is_ok());
    }

    #[test]
    fn baseline_accept_takes_exactly_a_shown_hash() {
        let h = "0123456789abcdef".repeat(6);
        assert_eq!(accept_hash(h.clone()), Ok(h.clone()));
        for bad in [
            String::new(),
            h[..95].to_string(),
            format!("{h}0"),
            h[..64].to_string(),
            h.to_uppercase(),
            format!("{}g", &h[..95]),
            format!("sha384:{}", &h[..89]),
        ] {
            assert_eq!(
                accept_hash(bad.clone()),
                Err(
                    "baseline-accept takes the 96-character lowercase hex hash `maknae baseline-show` prints"
                        .into()
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_baseline_commands_parse_and_reach_the_wire_verbs() {
        let cli = Cli::try_parse_from(["maknae", "baseline-show"]).expect("parses");
        assert!(matches!(cli.command.unwrap(), Command::BaselineShow));
        let h = "ab".repeat(32);
        let cli = Cli::try_parse_from(["maknae", "baseline-accept", &h]).expect("parses");
        assert!(
            matches!(cli.command.as_ref().unwrap(), Command::BaselineAccept { hash } if *hash == h)
        );
        assert!(Cli::try_parse_from(["maknae", "baseline-accept"]).is_err());
        assert_eq!(
            maknae_proto::Verb::from(Verb::AdminBaselineShow),
            maknae_proto::Verb::AdminBaselineShow
        );
        assert_eq!(
            maknae_proto::Verb::from(Verb::AdminBaselineAccept {
                hash: h.clone().into()
            }),
            maknae_proto::Verb::AdminBaselineAccept { hash: h }
        );
        let cli = Cli::try_parse_from(["maknae", "audit-readers"]).expect("parses");
        assert!(matches!(
            cli.command.unwrap(),
            Command::AuditReaders { stopped: false }
        ));
        let cli = Cli::try_parse_from(["maknae", "audit-readers", "--stopped"]).expect("parses");
        assert!(matches!(
            cli.command.unwrap(),
            Command::AuditReaders { stopped: true }
        ));
    }

    #[test]
    fn bare_tools_still_lists_the_catalog() {
        let cli = Cli::try_parse_from(["maknae", "tools"]).expect("parses");
        assert!(is_tools(&cli));
        assert!(matches!(
            cli.command,
            Some(Command::Tools(ToolsArgs { action: None }))
        ));
    }

    #[test]
    fn tools_enable_parses_its_options() {
        let cli = Cli::try_parse_from([
            "maknae",
            "tools",
            "enable",
            "gh",
            "--image",
            "R",
            "--shapes",
            "pr.view,pr.diff",
            "--entry",
            "github-read",
            "--no-reload",
        ])
        .expect("parses");
        let Some(Command::Tools(ToolsArgs {
            action:
                Some(ToolsCommand::Enable {
                    program,
                    image,
                    shapes,
                    entry,
                    no_reload,
                }),
        })) = cli.command
        else {
            panic!("not tools enable");
        };
        assert_eq!(program, "gh");
        assert_eq!(image, "R");
        assert_eq!(shapes, Some(vec!["pr.view".into(), "pr.diff".into()]));
        assert_eq!(entry.as_deref(), Some("github-read"));
        assert!(no_reload);
        assert!(!is_tools(
            &Cli::try_parse_from(["maknae", "tools", "available"]).unwrap()
        ));
    }

    #[test]
    fn tools_enable_requires_an_image() {
        let e = Cli::try_parse_from(["maknae", "tools", "enable", "gh"]).unwrap_err();
        assert!(e.to_string().contains("--image"), "{e}");
    }

    #[test]
    fn tools_disable_and_available_parse() {
        let cli = Cli::try_parse_from(["maknae", "tools", "available"]).expect("parses");
        assert!(matches!(
            cli.command,
            Some(Command::Tools(ToolsArgs {
                action: Some(ToolsCommand::Available)
            }))
        ));
        let cli = Cli::try_parse_from(["maknae", "tools", "disable", "github-read", "--no-reload"])
            .expect("parses");
        let Some(Command::Tools(ToolsArgs {
            action: Some(ToolsCommand::Disable { entry, no_reload }),
        })) = cli.command
        else {
            panic!("not tools disable");
        };
        assert_eq!(entry, "github-read");
        assert!(no_reload);
        let cli = Cli::try_parse_from(["maknae", "tools", "disable", "x"]).expect("parses");
        assert!(matches!(
            cli.command,
            Some(Command::Tools(ToolsArgs {
                action: Some(ToolsCommand::Disable {
                    no_reload: false,
                    ..
                })
            }))
        ));
    }

    #[test]
    fn policy_sync_parses_with_and_without_check() {
        for (argv, want) in [
            (&["maknae", "policy", "sync"][..], false),
            (&["maknae", "policy", "sync", "--check"][..], true),
        ] {
            let cli = Cli::try_parse_from(argv).expect("parses");
            assert!(
                matches!(cli.command.unwrap(), Command::Policy { action: PolicyCommand::Sync { check } } if check == want),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn the_status_ends_with_the_pending_baseline_lines() {
        let s = maknae_proto::StatusView {
            version: "v".into(),
            protocol_version: 1,
            listener: "l".into(),
            authz_backend: "b".into(),
            classification_policy: "US".into(),
            plane_key: None,
            kernel_graph_revision: Some(3),
            kernel_graph_anchor: Some("verified".into()),
            identity_problem_counts: vec!["unresolved=1".into()],
            baseline_pending: vec!["baseline: 1 pending (live)".into()],
            identity_sync: vec![],
            containment: vec![],
            control: vec![],
            liveness: vec![],
            incidents: 0,
            notices: 0,
            external: vec![],
            internal: vec![],
        };
        let lines = status_lines(&s);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("baseline: 1 pending (live)")
        );
        assert_eq!(lines[lines.len() - 2], "identity problems: 1 unresolved");
    }

    #[test]
    fn a_baseline_payload_for_any_other_verb_is_a_protocol_error() {
        let p = || Payload::Baseline(bview("none", "", "", &[]));
        for verb in [
            Verb::Ping,
            Verb::Whoami,
            Verb::AdminStatus,
            Verb::AdminConfigShow,
            Verb::AdminSubjectList,
            Verb::Read {
                path: "/a".into(),
                page: None,
            },
        ] {
            assert!(print_payload_for_verb(verb, p()).is_err());
        }
        assert!(print_payload_for_verb(Verb::AdminBaselineShow, Payload::Pong).is_err());
        assert!(print_payload_for_verb(
            Verb::AdminBaselineAccept {
                hash: "ab".repeat(32).into()
            },
            Payload::Pong
        )
        .is_err());
    }

    #[test]
    fn a_read_accepts_no_plain_payload() {
        let mismatch = print_payload_for_verb(
            Verb::Read {
                path: "/a".into(),
                page: None,
            },
            Payload::Pong,
        );
        assert!(mismatch.is_err(), "a Pong for a read is a protocol error");
    }

    #[test]
    fn contain_takes_a_user_or_a_uid_and_requires_a_reason() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["maknae", "contain", "mallory", "--reason", "x"]).is_ok());
        assert!(
            Cli::try_parse_from(["maknae", "contain", "--uid", "4242", "--reason", "x"]).is_ok()
        );
        for bad in [
            vec!["maknae", "contain", "mallory"],
            vec!["maknae", "contain", "--reason", "x"],
            vec![
                "maknae", "contain", "mallory", "--uid", "1", "--reason", "x",
            ],
        ] {
            assert!(Cli::try_parse_from(&bad).is_err(), "{bad:?}");
        }
        assert!(Cli::try_parse_from(["maknae", "release", "--uid", "4242"]).is_ok());
        assert!(
            Cli::try_parse_from(["maknae", "release", "mallory", "--reason", "x"]).is_err(),
            "release takes no reason"
        );
    }

    #[test]
    fn the_reason_is_checked_before_connecting_and_never_printed_by_debug() {
        assert!(contain_verb(Some("mallory".into()), None, "a\u{202e}b".into()).is_err());
        let long = contain_verb(
            Some("mallory".into()),
            None,
            "x".repeat(maknae_proto::CONTAIN_REASON_MAX_BYTES + 1),
        )
        .unwrap_err();
        assert_eq!(
            long,
            format!(
                "maknae: {}",
                maknae_proto::OperandError::TooLong(maknae_proto::Operand::Reason)
            )
        );
        let hangul = contain_verb(None, Some(7), "\u{1112}\u{1161}\u{11ab}".into()).unwrap();
        assert_eq!(
            maknae_proto::Verb::from(hangul),
            maknae_proto::Verb::AdminContain {
                target: maknae_proto::ContainTarget::Uid(7),
                reason: "\u{d55c}".into()
            },
            "sent normalised"
        );
        let v = contain_verb(Some("mallory".into()), None, "SENTINEL-CLI".into()).unwrap();
        assert!(!format!("{v:?}").contains("SENTINEL-CLI"));
        assert_eq!(
            maknae_proto::Verb::from(v),
            maknae_proto::Verb::AdminContain {
                target: maknae_proto::ContainTarget::Name("mallory".into()),
                reason: "SENTINEL-CLI".into()
            }
        );
    }

    #[test]
    fn the_cli_and_the_pre_gate_share_the_operand_rule() {
        let src = include_str!("cli.rs");
        let body = |name: &str| {
            let start = src.find(&format!("fn {name}(")).unwrap();
            let end = start + src[start..].find("\n}\n").unwrap();
            &src[start..end]
        };
        let (contain, release, account) = (
            body("contain_verb"),
            body("release_verb"),
            body("account_target"),
        );
        assert!(
            contain.contains("maknae_proto::contain_reason(")
                && contain.contains("maknae_proto::contain_target(")
        );
        assert!(release.contains("maknae_proto::contain_target("));
        assert!(account.contains("maknae_proto::contain_target("));
        for b in [contain, release, account] {
            for own in [
                "is_ascii",
                "is_control",
                "chars()",
                ".len()",
                "CONTAIN_REASON_MAX_BYTES",
                "CONTAIN_NAME_MAX_BYTES",
            ] {
                assert!(
                    !b.contains(own),
                    "the operand path has no rule of its own: {own}"
                );
            }
        }
    }

    #[test]
    fn the_containment_reply_prints_per_outcome_and_a_refusal_exits_non_zero() {
        use maknae_proto::{ContainmentOutcome as O, ContainmentView as V};
        let c = || contain_verb(None, Some(1003), "r".into()).unwrap();
        let r = || Verb::Release {
            target: maknae_proto::ContainTarget::Uid(1003),
        };
        assert_eq!(
            containment_line(
                &c(),
                &V {
                    outcome: O::Contained,
                    target_uid: Some(1003),
                    revision: Some(12)
                }
            ),
            Ok("contained uid 1003 (revision 12); sudo maknae policy sync writes it into bindings.yaml".into())
        );
        assert_eq!(
            containment_line(
                &r(),
                &V {
                    outcome: O::Released,
                    target_uid: Some(1003),
                    revision: Some(13)
                }
            ),
            Ok("released uid 1003 (revision 13); writing it into bindings.yaml needs sudo maknae policy sync at a terminal: the automatic sync never installs a release".into())
        );
        assert_eq!(
            containment_line(
                &c(),
                &V {
                    outcome: O::AlreadyContained,
                    target_uid: Some(1003),
                    revision: None
                }
            ),
            Ok("subject is already contained".into())
        );
        assert_eq!(
            containment_line(
                &r(),
                &V {
                    outcome: O::NotContained,
                    target_uid: Some(1003),
                    revision: None
                }
            ),
            Ok("subject is not contained".into())
        );
        let held = [
            Verb::HeldList { filter: None },
            Verb::HeldRelease {
                target: maknae_proto::HeldTarget::User(maknae_proto::ContainTarget::Uid(1003)),
            },
        ];
        for o in [
            O::LastReleaser,
            O::SelfContainWithoutRelease,
            O::Busy,
            O::Stopping,
            O::NoExplicitBindings,
            O::UnknownAccount,
            O::LookupUnavailable,
        ] {
            for verb in [c(), held[0].clone(), held[1].clone()] {
                assert_eq!(
                    containment_line(
                        &verb,
                        &V {
                            outcome: o,
                            target_uid: None,
                            revision: None
                        }
                    ),
                    Err(o.text().to_string()),
                    "{o:?}"
                );
            }
        }
        assert!(print_payload_for_verb(
            Verb::AdminStatus,
            Payload::Containment(V {
                outcome: O::Contained,
                target_uid: None,
                revision: None
            })
        )
        .is_err());
        assert!(print_payload_for_verb(c(), Payload::Pong).is_err());
    }

    #[test]
    fn the_status_line_counts_contained_subjects_and_refused_kernel_containments() {
        assert_eq!(
            containment_status_line(&["subjects=2".into(), "kernel_refused=1".into()]),
            Some("containment: 2 contained, 1 refused kernel containments".into())
        );
        assert_eq!(containment_status_line(&[]), None);
        assert_eq!(
            containment_status_line(&["subjects=\u{7}".into()]),
            Some("containment: subjects=\\u{7}".into())
        );
    }

    #[test]
    fn the_status_control_line_is_printed() {
        let control: Vec<String> = ["members=3", "lost=1", "kernel_channel=ok"]
            .map(String::from)
            .into();
        assert_eq!(
            control_status_line(&control).as_deref(),
            Some("control: members=3, lost=1, kernel_channel=ok")
        );
        assert_eq!(control_status_line(&[]), None);
        assert_eq!(
            control_status_line(&["members=\u{1b}".into()]).as_deref(),
            Some("control: members=\\u{1b}")
        );
        let mut s = maknae_proto::StatusView {
            version: "v".into(),
            protocol_version: 1,
            listener: "l".into(),
            authz_backend: "b".into(),
            classification_policy: "US".into(),
            plane_key: None,
            kernel_graph_revision: None,
            kernel_graph_anchor: None,
            identity_problem_counts: vec![],
            baseline_pending: vec![],
            identity_sync: vec![],
            containment: vec!["subjects=1".into(), "kernel_refused=0".into()],
            control: vec![],
            liveness: vec![],
            incidents: 0,
            notices: 0,
            external: vec![],
            internal: vec![],
        };
        let base = status_lines(&s);
        s.control = control;
        let lines = status_lines(&s);
        assert_eq!(&lines[..base.len()], &base[..]);
        assert_eq!(
            lines[base.len()..],
            ["control: members=3, lost=1, kernel_channel=ok"]
        );
    }

    #[test]
    fn the_status_liveness_line_follows_the_control_line() {
        let liveness: Vec<String> = [
            "unchanged_state_poll=12",
            "idle_claim=3",
            "lease_renewal=0",
            "seen:hobi=1767000000",
        ]
        .map(String::from)
        .into();
        assert_eq!(liveness_status_line(&[]), None);
        assert_eq!(
            liveness_status_line(&["seen:\u{1b}=1".into()]).as_deref(),
            Some("liveness: seen:\\u{1b}=1")
        );
        let mut s = maknae_proto::StatusView {
            version: "v".into(),
            protocol_version: 1,
            listener: "l".into(),
            authz_backend: "b".into(),
            classification_policy: "US".into(),
            plane_key: None,
            kernel_graph_revision: None,
            kernel_graph_anchor: None,
            identity_problem_counts: vec![],
            baseline_pending: vec![],
            identity_sync: vec![],
            containment: vec![],
            control: vec!["members=0".into()],
            liveness: vec![],
            incidents: 0,
            notices: 0,
            external: vec![],
            internal: vec![],
        };
        let base = status_lines(&s);
        s.liveness = liveness;
        let lines = status_lines(&s);
        assert_eq!(&lines[..base.len()], &base[..]);
        assert_eq!(
            lines[base.len()..],
            ["liveness: unchanged_state_poll=12, idle_claim=3, lease_renewal=0, seen:hobi=1767000000"]
        );
    }

    fn session_action(args: &[&str]) -> SessionCommand {
        match Cli::try_parse_from(args).expect("parses").command.unwrap() {
            Command::Session { action } => action,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn session_close_closes_by_id() {
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let id = maknae_proto::ConversationId::parse(ID).unwrap();
        let verb = session_verb(session_action(&["maknae", "session", "close", ID])).unwrap();
        assert_eq!(
            verb,
            Verb::SessionClose {
                conversation: id.clone()
            }
        );
        assert_eq!(verb.kind(), "session close");
        assert_eq!(
            maknae_proto::Verb::from(verb.clone()),
            maknae_proto::Verb::SessionClose {
                conversation: id.clone()
            }
        );
        let closed = |c: &maknae_proto::ConversationId| maknae_proto::ConversationView {
            conversation: c.clone(),
            cwd: "/home/a/w".into(),
            opened_at: 1,
            last_active: 2,
            turns: 3,
            bytes: 4,
            chain_head: "h".into(),
            bindings: Vec::new(),
        };
        assert_eq!(
            print_payload_for_verb(verb.clone(), Payload::ConversationClosed(closed(&id))),
            Ok(())
        );
        let other = maknae_proto::ConversationId::parse(&"f".repeat(32)).unwrap();
        assert_eq!(
            print_payload_for_verb(verb, Payload::ConversationClosed(closed(&other))),
            Err(
                "protocol error: daemon returned a conversation closed payload for a session close request"
                    .into()
            )
        );
        for bad in [
            "0123",
            &ID.to_uppercase(),
            &format!("{ID}0"),
            "c0123456789abcdef",
        ] {
            assert_eq!(
                session_verb(session_action(&["maknae", "session", "close", bad])),
                Err("maknae: a conversation id is 32 lowercase hex characters, as `maknae session list` prints it".into()),
                "{bad}"
            );
        }
        assert!(Cli::try_parse_from(["maknae", "session", "close"]).is_err());
    }

    #[test]
    fn session_list_sends_one_unfiltered_verb_and_resolves_its_cwd_locally() {
        let verb = session_verb(session_action(&["maknae", "session", "list"])).unwrap();
        assert_eq!(verb, Verb::SessionList { cwd: None });
        assert_eq!(verb.kind(), "session list");
        assert_eq!(
            maknae_proto::Verb::from(verb),
            maknae_proto::Verb::SessionList { cursor: None }
        );

        let dir = std::env::temp_dir().join(format!("maknae-cli-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("w")).unwrap();
        std::os::unix::fs::symlink(dir.join("w"), dir.join("link")).unwrap();
        let resolved = maknae_io::resolve_dir(&dir.join("w")).unwrap();
        let link = dir.join("link");
        let verb = session_verb(session_action(&[
            "maknae",
            "session",
            "list",
            "--cwd",
            link.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(
            verb,
            Verb::SessionList {
                cwd: Some(resolved)
            }
        );
        let missing = dir.join("missing");
        let refused = session_verb(session_action(&[
            "maknae",
            "session",
            "list",
            "--cwd",
            missing.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(refused.starts_with("maknae: cannot resolve "), "{refused}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_conversation_line_is_terminal_safe() {
        let v = maknae_proto::ConversationView {
            conversation: maknae_proto::ConversationId::parse(&"a".repeat(32)).unwrap(),
            cwd: "/home/a/\u{1b}[2Jx".into(),
            opened_at: 10,
            last_active: 20,
            turns: 3,
            bytes: 4,
            chain_head: "h".into(),
            bindings: Vec::new(),
        };
        let line = conversation_line(&v);
        assert!(!line.contains('\u{1b}'), "{line}");
        assert_eq!(
            line,
            format!(
                "{}  /home/a/\\u{{1b}}[2Jx  turns 3  bytes 4  opened 10  last active 20",
                "a".repeat(32)
            )
        );
    }

    const HELD_ID: &str = "0123456789abcdef0123456789abcdef";

    fn held_verb_of(args: &[&str]) -> Result<Verb, String> {
        match Cli::try_parse_from(args).expect("parses").command.unwrap() {
            Command::Held(a) => held_verb(a),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn held_arguments_parse_to_one_filter_or_target() {
        use maknae_proto::{ContainTarget as T, HeldFilter as F, HeldTarget as H};
        let task = maknae_proto::TaskRef::parse(HELD_ID).unwrap();
        for (args, want) in [
            (vec!["held"], Verb::HeldList { filter: None }),
            (
                vec!["held", "--user", "bob"],
                Verb::HeldList {
                    filter: Some(F::User(T::Name("bob".into()))),
                },
            ),
            (
                vec!["held", "--uid", "7"],
                Verb::HeldList {
                    filter: Some(F::User(T::Uid(7))),
                },
            ),
            (
                vec!["held", "--agent", "hobi"],
                Verb::HeldList {
                    filter: Some(F::Agent("hobi".into())),
                },
            ),
            (
                vec!["held", "release", HELD_ID],
                Verb::HeldRelease {
                    target: H::Task(task),
                },
            ),
            (
                vec!["held", "release", "--user", "bob"],
                Verb::HeldRelease {
                    target: H::User(T::Name("bob".into())),
                },
            ),
            (
                vec!["held", "release", "--agent", "hobi"],
                Verb::HeldRelease {
                    target: H::Agent("hobi".into()),
                },
            ),
        ] {
            let mut argv = vec!["maknae"];
            argv.extend(args.iter());
            assert_eq!(held_verb_of(&argv), Ok(want), "{args:?}");
        }
        for bad in [
            vec!["held", "--user", "a", "--agent", "b"],
            vec!["held", "--user", "a", "--uid", "1"],
            vec!["held", "release"],
            vec!["held", "release", HELD_ID, "--user", "bob"],
        ] {
            let mut argv = vec!["maknae"];
            argv.extend(bad.iter());
            assert!(Cli::try_parse_from(&argv).is_err(), "{bad:?}");
        }
        for bad in ["not-hex", "0123", &HELD_ID.to_uppercase()] {
            assert!(
                held_verb_of(&["maknae", "held", "release", bad])
                    .unwrap_err()
                    .starts_with("maknae: a task is 32 lowercase hex"),
                "{bad}"
            );
        }
        assert!(held_verb_of(&["maknae", "held", "--agent", "Not An Id"])
            .unwrap_err()
            .starts_with("maknae: not an agent id"));
        assert_eq!(Verb::HeldList { filter: None }.kind(), "held list");
        assert_eq!(
            held_verb_of(&["maknae", "held", "release", HELD_ID])
                .unwrap()
                .kind(),
            "held release"
        );
    }

    fn held_view(held_from: maknae_proto::TaskState) -> maknae_proto::HeldView {
        let mut view = task_view();
        view.state = maknae_proto::TaskState::Held;
        maknae_proto::HeldView {
            view,
            tasker: "bob".into(),
            held_from,
            held_for: Some(maknae_proto::HeldCause::Tasker),
            held_secs: Some(99),
        }
    }

    #[test]
    fn held_rows_render_every_cause_and_unknown_fields() {
        use maknae_proto::{HeldCause as C, TaskState as S};
        let zero = "0".repeat(32);
        assert_eq!(
            held_line(&held_view(S::Working)),
            format!("{zero}  hobi  bob  held from working  cause tasker contained  held since 1970-01-01T00:01:39.000Z")
        );
        for (cause, word) in [
            (C::Tasker, "tasker contained"),
            (C::Root, "root contained"),
            (C::Agent, "agent contained"),
        ] {
            let mut v = held_view(S::Queued);
            v.held_for = Some(cause);
            assert!(held_line(&v).contains(&format!("cause {word}")), "{word}");
        }
        let mut v = held_view(S::Held);
        v.held_for = None;
        v.held_secs = None;
        assert_eq!(
            held_line(&v),
            format!("{zero}  hobi  bob  held from unknown  cause unknown  held since unknown")
        );
        let mut v = held_view(S::Queued);
        v.held_secs = Some(-1);
        assert!(held_line(&v).ends_with("held since unknown"));
        let mut v = held_view(S::Queued);
        v.tasker = "bo\u{1b}[2Jb".into();
        v.view.agent = "ho\u{7}bi".into();
        let line = held_line(&v);
        assert!(!line.chars().any(char::is_control), "{line}");
        assert!(
            line.contains("bo\\u{1b}[2Jb") && line.contains("ho\\u{7}bi"),
            "{line}"
        );
    }

    fn outcome(
        result: maknae_proto::ReleaseResult,
        state: Option<maknae_proto::TaskState>,
        parent: Option<maknae_proto::TaskRef>,
    ) -> maknae_proto::ReleaseOutcome {
        maknae_proto::ReleaseOutcome {
            task: maknae_proto::TaskRef::parse(HELD_ID).unwrap(),
            result,
            state,
            parent,
        }
    }

    #[test]
    fn every_release_result_has_its_line() {
        use maknae_proto::{ReleaseResult as R, TaskState as S};
        let p = maknae_proto::TaskRef::parse(&"f".repeat(32)).unwrap();
        let f = "f".repeat(32);
        for (o, want) in [
            (
                outcome(R::Released, Some(S::Queued), None),
                format!("{HELD_ID} released, now queued"),
            ),
            (
                outcome(R::Released, None, None),
                format!("{HELD_ID} released"),
            ),
            (
                outcome(R::ParentHeld, None, None),
                format!("{HELD_ID} refused: parent held"),
            ),
            (
                outcome(R::TaskerContained, None, None),
                format!("{HELD_ID} refused: tasker still contained"),
            ),
            (
                outcome(R::RootContained, None, None),
                format!("{HELD_ID} refused: root still contained"),
            ),
            (
                outcome(R::AgentContained, None, None),
                format!("{HELD_ID} refused: agent still contained"),
            ),
            (
                outcome(R::TaskerUnresolved, None, None),
                format!("{HELD_ID} refused: tasker unresolved (its agent is no longer enrolled)"),
            ),
            (
                outcome(R::RootUnresolved, None, None),
                format!("{HELD_ID} refused: root unresolved (its agent is no longer enrolled)"),
            ),
            (
                outcome(R::ParentHeld, None, Some(p)),
                format!("{HELD_ID} refused: parent {f} is held; release it first: maknae held release {f}"),
            ),
            (
                outcome(R::NotHeld, None, None),
                format!("{HELD_ID} refused: not held"),
            ),
            (
                outcome(R::Unknown, None, None),
                format!("{HELD_ID} refused: no such task"),
            ),
            (
                outcome(R::Unauthorized, None, None),
                format!("{HELD_ID} not authorized; check your admin.release grant"),
            ),
            (
                outcome(R::NotDone, None, None),
                format!("{HELD_ID} not done; try again"),
            ),
            (
                outcome(R::OutcomeUnknown, None, None),
                format!("{HELD_ID} outcome unknown; run maknae held to see whether it is still held"),
            ),
        ] {
            assert_eq!(release_line(&o), want, "{:?}", o.result);
        }
    }

    fn page_of(results: &[maknae_proto::ReleaseResult], next: Option<u64>) -> SentOutcome {
        SentOutcome::Payload(Payload::HeldReleased(maknae_proto::ReleasePage {
            outcomes: results.iter().map(|r| outcome(*r, None, None)).collect(),
            next: next.map(maknae_proto::TaskCursor::from_seq),
            posts_released: 0,
            posts_held: 0,
        }))
    }

    fn run_pages(
        verb: &Verb,
        replies: Vec<SentOutcome>,
    ) -> (Result<bool, String>, Vec<String>, Vec<maknae_proto::Verb>) {
        let replies = std::sync::Mutex::new(replies.into_iter());
        let sent = std::sync::Mutex::new(Vec::new());
        let mut lines = Vec::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let result = rt.block_on(held_pages(
            verb,
            |v| {
                sent.lock().unwrap().push(v);
                let r = replies.lock().unwrap().next().expect("a reply is queued");
                async move { Ok(r) }
            },
            &mut |l| lines.push(l),
        ));
        (result, lines, sent.into_inner().unwrap())
    }

    fn release_all() -> Verb {
        Verb::HeldRelease {
            target: maknae_proto::HeldTarget::Agent("hobi".into()),
        }
    }

    #[test]
    fn an_empty_held_list_prints_nothing_and_exits_zero() {
        let page = SentOutcome::Payload(Payload::HeldTasks(maknae_proto::HeldPage {
            entries: vec![],
            next: None,
        }));
        let (result, lines, sent) = run_pages(&Verb::HeldList { filter: None }, vec![page]);
        assert_eq!(result, Ok(true));
        assert!(lines.is_empty());
        assert_eq!(sent.len(), 1);
    }

    #[test]
    fn paging_follows_next_until_none() {
        use maknae_proto::ReleaseResult as R;
        let (result, lines, sent) = run_pages(
            &release_all(),
            vec![
                page_of(&[R::Released, R::NotHeld], Some(5)),
                page_of(&[R::Released], Some(9)),
                page_of(&[R::Released], None),
            ],
        );
        assert_eq!(result, Ok(false));
        assert_eq!(lines.len(), 4);
        let afters: Vec<_> = sent
            .iter()
            .map(|v| match v {
                maknae_proto::Verb::AdminHeldRelease { after, .. } => after.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            afters,
            vec![
                None,
                Some(maknae_proto::TaskCursor::from_seq(5)),
                Some(maknae_proto::TaskCursor::from_seq(9))
            ]
        );

        let list = SentOutcome::Payload(Payload::HeldTasks(maknae_proto::HeldPage {
            entries: vec![held_view(maknae_proto::TaskState::Queued)],
            next: Some(maknae_proto::TaskCursor::from_seq(3)),
        }));
        let last = SentOutcome::Payload(Payload::HeldTasks(maknae_proto::HeldPage {
            entries: vec![held_view(maknae_proto::TaskState::Queued)],
            next: None,
        }));
        let (result, lines, sent) = run_pages(&Verb::HeldList { filter: None }, vec![list, last]);
        assert_eq!((result, lines.len(), sent.len()), (Ok(true), 2, 2));

        let (result, lines, _) = run_pages(&release_all(), vec![page_of(&[R::Released], None)]);
        assert_eq!((result, lines.len()), (Ok(true), 1));
    }

    fn post_page(released: u32, held: u32, next: Option<u64>) -> SentOutcome {
        SentOutcome::Payload(Payload::HeldReleased(maknae_proto::ReleasePage {
            outcomes: Vec::new(),
            next: next.map(maknae_proto::TaskCursor::from_seq),
            posts_released: released,
            posts_held: held,
        }))
    }

    #[test]
    fn paging_prints_post_counts_and_a_post_left_held_fails() {
        use maknae_proto::ReleaseResult as R;
        let (result, lines, sent) = run_pages(
            &release_all(),
            vec![
                page_of(&[R::Released], Some(5)),
                post_page(32, 8, Some(5)),
                post_page(8, 0, None),
            ],
        );
        assert_eq!(result, Ok(true));
        assert_eq!(sent.len(), 3);
        assert_eq!(
            lines[1..],
            ["32 post hold(s) lifted", "8 post hold(s) lifted"]
        );
        let (result, lines, sent) = run_pages(&release_all(), vec![post_page(0, 2, None)]);
        assert_eq!(result, Ok(false));
        assert_eq!(
            (lines, sent.len()),
            (vec!["2 post hold(s) remain".to_string()], 1)
        );
        let (result, lines, _) = run_pages(&release_all(), vec![post_page(3, 1, None)]);
        assert_eq!(result, Ok(false));
        assert_eq!(lines, ["3 post hold(s) lifted", "1 post hold(s) remain"]);
    }

    #[test]
    fn paging_stops_at_a_page_with_a_failed_outcome() {
        use maknae_proto::ReleaseResult as R;
        for stop in [R::NotDone, R::OutcomeUnknown, R::Unauthorized] {
            let (result, lines, sent) =
                run_pages(&release_all(), vec![page_of(&[R::Released, stop], Some(5))]);
            assert_eq!(result, Ok(false), "{stop:?}");
            assert_eq!((lines.len(), sent.len()), (2, 1), "{stop:?}");
        }
        let (result, _, sent) = run_pages(
            &release_all(),
            vec![
                page_of(&[R::NotHeld], Some(5)),
                page_of(&[R::Released], None),
            ],
        );
        assert_eq!((result, sent.len()), (Ok(false), 2));
    }

    #[test]
    fn a_refused_release_exits_non_zero() {
        use maknae_proto::ReleaseResult as R;
        for refused in [
            R::TaskerContained,
            R::RootContained,
            R::AgentContained,
            R::TaskerUnresolved,
            R::RootUnresolved,
            R::ParentHeld,
            R::NotHeld,
            R::Unknown,
        ] {
            let (result, _, _) = run_pages(&release_all(), vec![page_of(&[refused], None)]);
            assert_eq!(result, Ok(false), "{refused:?}");
        }
        let busy = SentOutcome::Payload(Payload::Containment(maknae_proto::ContainmentView {
            outcome: maknae_proto::ContainmentOutcome::Busy,
            target_uid: None,
            revision: None,
        }));
        let (result, lines, _) = run_pages(&release_all(), vec![busy]);
        assert!(result.is_err() && lines.is_empty(), "{result:?}");
    }

    fn status_view(incidents: u64, notices: u64) -> maknae_proto::StatusView {
        maknae_proto::StatusView {
            version: "v".into(),
            protocol_version: 1,
            listener: "l".into(),
            authz_backend: "b".into(),
            classification_policy: "US".into(),
            plane_key: None,
            kernel_graph_revision: Some(3),
            kernel_graph_anchor: Some("verified".into()),
            identity_problem_counts: vec![],
            baseline_pending: vec!["baseline: 1 pending (live)".into()],
            identity_sync: vec![],
            containment: vec![],
            control: vec!["sentinel-control-entry".into()],
            liveness: vec![],
            incidents,
            notices,
            external: vec![],
            internal: vec![],
        }
    }

    const TASK_ID: maknae_proto::TaskId = maknae_proto::TaskId([0xab; 16]);

    fn incident_view(id: u64) -> maknae_proto::IncidentView {
        maknae_proto::IncidentView {
            id,
            agent: "jin".into(),
            contained: "uid:1002".into(),
            since_secs: 99,
            opened_secs: 160,
            trigger: maknae_proto::NoticeTrigger::Unacknowledged,
            component: None,
            task: Some(maknae_proto::desired::TaskRun {
                task: TASK_ID,
                run: 2,
            }),
            refused: 3,
            session_down: true,
        }
    }

    fn notice_view(id: u64) -> maknae_proto::NoticeView {
        maknae_proto::NoticeView {
            id,
            task: TASK_ID,
            run: 5,
            agent: "hobi".into(),
            tasker: "uid:1003".into(),
            stopped_secs: 99,
            opened_secs: 160,
            trigger: maknae_proto::NoticeTrigger::Acted,
            component: None,
            refused: 2,
            other_tasks: 4,
            other_people: 2,
            at_limit: true,
        }
    }

    fn status_reply(incidents: u64, notices: u64) -> SentOutcome {
        SentOutcome::Payload(Payload::Status(status_view(incidents, notices)))
    }

    fn incident_reply(entries: Vec<maknae_proto::IncidentView>, next: Option<u64>) -> SentOutcome {
        SentOutcome::Payload(Payload::Incidents(maknae_proto::IncidentPage {
            entries,
            next,
        }))
    }

    fn notice_reply(entries: Vec<maknae_proto::NoticeView>, next: Option<u64>) -> SentOutcome {
        SentOutcome::Payload(Payload::Notices(maknae_proto::NoticePage { entries, next }))
    }

    fn refused_reply(code: maknae_proto::ProtoErrCode) -> SentOutcome {
        SentOutcome::Refused {
            code,
            message: "sentinel-refusal".into(),
            armed: false,
        }
    }

    struct StatusRun {
        result: Result<bool, String>,
        lines: Vec<String>,
        diag: Vec<String>,
        sent: Vec<maknae_proto::Verb>,
    }

    fn run_status(replies: Vec<Result<SentOutcome, String>>) -> StatusRun {
        let mut replies = replies.into_iter();
        let mut sent = Vec::new();
        let (mut lines, mut diag) = (Vec::new(), Vec::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let result = rt.block_on(status_pages(
            |v| {
                sent.push(v);
                let r = replies.next().expect("a reply is queued");
                async move { r }
            },
            &mut |l| lines.push(l),
            &mut |l| diag.push(l),
        ));
        StatusRun {
            result,
            lines,
            diag,
            sent,
        }
    }

    fn list_of(kind: maknae_proto::NoticeKind, after: Option<u64>) -> maknae_proto::Verb {
        maknae_proto::Verb::AdminNoticeList { kind, after }
    }

    #[test]
    fn status_prints_incidents_then_notices_then_its_present_lines() {
        use maknae_proto::{NoticeKind as K, NoticeTrigger as T};
        let task = "ab".repeat(16);
        let second_incident = maknae_proto::IncidentView {
            contained: "agent:jin".into(),
            trigger: T::Acted,
            task: None,
            refused: 1,
            session_down: false,
            ..incident_view(8)
        };
        let third_incident = maknae_proto::IncidentView {
            contained: "agent:hobi".into(),
            trigger: T::StillRunning,
            component: Some("egress".into()),
            refused: 0,
            session_down: false,
            ..incident_view(9)
        };
        let second_notice = maknae_proto::NoticeView {
            trigger: T::Unacknowledged,
            refused: 1,
            other_tasks: 1,
            other_people: 1,
            at_limit: false,
            ..notice_view(11)
        };
        let third_notice = maknae_proto::NoticeView {
            trigger: T::StillRunning,
            component: Some("proxy".into()),
            refused: 0,
            at_limit: false,
            ..notice_view(12)
        };
        let run = run_status(vec![
            Ok(status_reply(3, 3)),
            Ok(incident_reply(
                vec![incident_view(7), second_incident, third_incident],
                None,
            )),
            Ok(notice_reply(
                vec![notice_view(10), second_notice, third_notice],
                None,
            )),
        ]);
        assert_eq!(run.result, Ok(true));
        assert_eq!(
            run.sent,
            [
                maknae_proto::Verb::AdminStatus,
                list_of(K::Incident, None),
                list_of(K::Stop, None),
            ]
        );
        let log = |agent: &str| {
            if cfg!(target_os = "macos") {
                format!("  process log: /usr/local/var/log/maknae-agent/{agent}/agentd.err")
            } else {
                format!("  process log: journalctl -u maknae-agent@{agent}.service")
            }
        };
        let stronger = "  Maknae has nothing stronger than containment. Check the agent's process log and the host.";
        let other = "  other active tasks: 4 (people: 2)";
        let mut want: Vec<String> = vec![
            "CONTAINMENT INCIDENT: 3 open. An agent or its work went on after a containment. A compromise is possible, not proven.".into(),
            "incident 7  agent jin  contained uid:1002 since 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z".into(),
            format!("  task {task} run 2"),
            "  still sending requests 30 seconds after the containment, unacknowledged; requests refused: 3".into(),
            "  its control session is down; it may not have been told".into(),
            stronger.into(),
            log("jin"),
            "  audit trail: records with subject.agent jin".into(),
            "  acknowledge: maknae notice-acknowledge 7".into(),
            "incident 8  agent jin  contained agent:jin since 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z".into(),
            "  sent a request after acknowledging it was stopped; requests refused: 1".into(),
            "  Treat all of agent jin's tasks as suspect, not only the one named here.".into(),
            stronger.into(),
            log("jin"),
            "  audit trail: records with subject.agent jin".into(),
            "  acknowledge: maknae notice-acknowledge 8".into(),
            "incident 9  agent jin  contained agent:hobi since 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z".into(),
            format!("  task {task} run 2"),
            "  egress reported work still running 30 seconds after the containment; requests refused: 0".into(),
            stronger.into(),
            log("jin"),
            "  audit trail: records with subject.agent jin".into(),
            "  acknowledge: maknae notice-acknowledge 9".into(),
            "not stopping: 3 open".into(),
            format!("notice 10  task {task} run 5  agent hobi  tasker uid:1003  stopped 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z"),
            "  acted after acknowledging the stop; requests refused: 2".into(),
            other.into(),
            "  this agent is at its limit of open notices; no more open until one is acknowledged".into(),
            log("hobi"),
            format!("  audit trail: records with subject.task_id {task}"),
            "  acknowledge: maknae notice-acknowledge 10".into(),
            format!("notice 11  task {task} run 5  agent hobi  tasker uid:1003  stopped 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z"),
            "  cited the task without acknowledging the stop; requests refused: 1".into(),
            "  other active tasks: 1 (people: 1)".into(),
            log("hobi"),
            format!("  audit trail: records with subject.task_id {task}"),
            "  acknowledge: maknae notice-acknowledge 11".into(),
            format!("notice 12  task {task} run 5  agent hobi  tasker uid:1003  stopped 1970-01-01T00:01:39.000Z  opened 1970-01-01T00:02:40.000Z"),
            "  proxy reported work still running 30 seconds after the stop; requests refused: 0".into(),
            other.into(),
            log("hobi"),
            format!("  audit trail: records with subject.task_id {task}"),
            "  acknowledge: maknae notice-acknowledge 12".into(),
        ];
        want.extend(status_lines(&status_view(3, 3)));
        assert_eq!(run.lines, want);
        assert!(run.diag.is_empty(), "{:?}", run.diag);
    }

    #[test]
    fn status_with_nothing_open_asks_for_no_list_and_prints_its_present_lines() {
        let run = run_status(vec![Ok(status_reply(0, 0))]);
        assert_eq!(run.result, Ok(true));
        assert_eq!(run.sent, [maknae_proto::Verb::AdminStatus]);
        assert_eq!(run.lines, status_lines(&status_view(0, 0)));
    }

    #[test]
    fn status_asks_only_for_the_kind_that_is_open() {
        use maknae_proto::NoticeKind as K;
        let run = run_status(vec![
            Ok(status_reply(1, 0)),
            Ok(incident_reply(vec![incident_view(7)], None)),
        ]);
        assert_eq!(
            run.sent,
            [maknae_proto::Verb::AdminStatus, list_of(K::Incident, None)]
        );
        assert!(!run.lines.iter().any(|l| l.starts_with("not stopping")));
        let run = run_status(vec![
            Ok(status_reply(0, 1)),
            Ok(notice_reply(vec![notice_view(10)], None)),
        ]);
        assert_eq!(
            run.sent,
            [maknae_proto::Verb::AdminStatus, list_of(K::Stop, None)]
        );
        assert!(!run.lines.iter().any(|l| l.starts_with("CONTAINMENT")));
    }

    #[test]
    fn a_stop_notice_never_speaks_of_containment() {
        let run = run_status(vec![
            Ok(status_reply(0, 1)),
            Ok(notice_reply(vec![notice_view(10)], None)),
        ]);
        let section = run.lines.len() - status_lines(&status_view(0, 1)).len();
        assert!(section > 1, "{:?}", run.lines);
        for line in &run.lines[..section] {
            let line = line.to_lowercase();
            assert!(
                !line.contains("contain") && !line.contains("compromise"),
                "{line}"
            );
            assert!(!line.contains("stopped by"), "{line}");
        }
    }

    #[test]
    fn status_follows_each_lists_pages_until_none_is_left() {
        use maknae_proto::NoticeKind as K;
        let run = run_status(vec![
            Ok(status_reply(2, 2)),
            Ok(incident_reply(vec![incident_view(7)], Some(7))),
            Ok(incident_reply(vec![incident_view(8)], None)),
            Ok(notice_reply(vec![notice_view(10)], Some(10))),
            Ok(notice_reply(vec![notice_view(11)], None)),
        ]);
        assert_eq!(run.result, Ok(true));
        assert_eq!(
            run.sent,
            [
                maknae_proto::Verb::AdminStatus,
                list_of(K::Incident, None),
                list_of(K::Incident, Some(7)),
                list_of(K::Stop, None),
                list_of(K::Stop, Some(10)),
            ]
        );
        let heads: Vec<&str> = run
            .lines
            .iter()
            .filter(|l| {
                ["CONTAINMENT", "incident ", "not stopping", "notice "]
                    .iter()
                    .any(|h| l.starts_with(h))
            })
            .map(|l| l.split("  ").next().unwrap())
            .collect();
        assert_eq!(
            heads,
            [
                "CONTAINMENT INCIDENT: 2 open. An agent or its work went on after a containment. A compromise is possible, not proven.",
                "incident 7",
                "incident 8",
                "not stopping: 2 open",
                "notice 10",
                "notice 11",
            ]
        );
    }

    #[test]
    fn status_without_the_read_term_prints_the_two_counts_alone() {
        use maknae_proto::{NoticeKind as K, ProtoErrCode as C};
        let run = run_status(vec![
            Ok(status_reply(1, 2)),
            Ok(refused_reply(C::Unauthorized)),
            Ok(refused_reply(C::Unauthorized)),
        ]);
        assert_eq!(run.result, Ok(true));
        assert_eq!(
            run.sent,
            [
                maknae_proto::Verb::AdminStatus,
                list_of(K::Incident, None),
                list_of(K::Stop, None),
            ]
        );
        let mut want: Vec<String> = vec![
            "containment incidents: 1 open (admin.notice.list shows them)".into(),
            "not stopping: 2 open (admin.notice.list shows them)".into(),
        ];
        want.extend(status_lines(&status_view(1, 2)));
        assert_eq!(run.lines, want);
        assert!(run.diag.is_empty(), "{:?}", run.diag);
    }

    #[test]
    fn a_list_that_fails_for_another_reason_keeps_the_rest_of_the_status_and_exits_non_zero() {
        use maknae_proto::ProtoErrCode as C;
        for (reply, said) in [
            (
                Ok(refused_reply(C::Internal)),
                "maknae: daemon refused: Internal: sentinel-refusal",
            ),
            (Err("sentinel-transport".to_string()), "maknae: sentinel-transport"),
            (
                Ok(SentOutcome::NotAttempted {
                    why: "sentinel-unsent".into(),
                }),
                "maknae: sentinel-unsent",
            ),
            (
                Ok(notice_reply(vec![notice_view(10)], None)),
                "maknae: protocol error: daemon returned a notice list payload for an incident list request",
            ),
            (
                Ok(SentOutcome::ReadDone { read: None }),
                "maknae: protocol error: a list request answered with something else",
            ),
        ] {
            let run = run_status(vec![
                Ok(status_reply(1, 1)),
                reply,
                Ok(notice_reply(vec![notice_view(10)], None)),
            ]);
            assert_eq!(run.result, Ok(false), "{said}");
            assert_eq!(run.diag, [said]);
            assert_eq!(run.lines[0], "containment incidents: 1 open", "{said}");
            assert_eq!(run.lines[1], "not stopping: 1 open", "{said}");
            assert!(
                run.lines.ends_with(&status_lines(&status_view(1, 1))),
                "{said}"
            );
        }
    }

    #[test]
    fn a_later_page_that_is_refused_is_said_and_exits_non_zero() {
        use maknae_proto::ProtoErrCode as C;
        let run = run_status(vec![
            Ok(status_reply(2, 0)),
            Ok(incident_reply(vec![incident_view(7)], Some(7))),
            Ok(refused_reply(C::Unauthorized)),
        ]);
        assert_eq!(run.result, Ok(false));
        assert_eq!(
            run.diag,
            ["maknae: daemon refused: Unauthorized: sentinel-refusal"]
        );
        assert!(run.lines[0].starts_with("CONTAINMENT INCIDENT: 2 open."));
        assert!(
            !run.lines
                .iter()
                .any(|l| l.starts_with("containment incidents:")),
            "{:?}",
            run.lines
        );
        assert!(run.lines.ends_with(&status_lines(&status_view(2, 0))));
    }

    #[test]
    fn a_status_that_is_not_answered_with_a_status_prints_nothing() {
        use maknae_proto::ProtoErrCode as C;
        let run = run_status(vec![Ok(refused_reply(C::Unauthorized))]);
        assert_eq!(run.result, Ok(false));
        assert_eq!(
            run.diag,
            ["maknae: daemon refused: Unauthorized: sentinel-refusal"]
        );
        assert!(run.lines.is_empty());
        for (reply, want) in [
            (
                Ok(SentOutcome::Payload(Payload::Pong)),
                "protocol error: daemon returned a pong payload for a status request",
            ),
            (
                Ok(SentOutcome::ReadDone { read: None }),
                "protocol error: a status request answered with something else",
            ),
            (
                Ok(SentOutcome::NotAttempted {
                    why: "sentinel-unsent".into(),
                }),
                "sentinel-unsent",
            ),
            (Err("sentinel-transport".to_string()), "sentinel-transport"),
        ] {
            let run = run_status(vec![reply]);
            assert_eq!(run.result, Err(want.to_string()));
            assert!(run.lines.is_empty() && run.diag.is_empty(), "{want}");
        }
    }

    #[test]
    fn an_incident_or_notice_line_escapes_the_text_the_kernel_sent() {
        let esc = |name: &str| format!("\u{1b}[2J-{name}");
        let incident = maknae_proto::IncidentView {
            agent: esc("agent"),
            contained: esc("contained"),
            trigger: maknae_proto::NoticeTrigger::StillRunning,
            component: Some(esc("component")),
            ..incident_view(7)
        };
        let notice = maknae_proto::NoticeView {
            agent: esc("agent"),
            tasker: esc("tasker"),
            trigger: maknae_proto::NoticeTrigger::StillRunning,
            component: Some(esc("reporter")),
            ..notice_view(10)
        };
        let run = run_status(vec![
            Ok(status_reply(1, 1)),
            Ok(incident_reply(vec![incident], None)),
            Ok(notice_reply(vec![notice], None)),
        ]);
        let all = run.lines.join("\n");
        assert!(!all.contains('\u{1b}'), "{all}");
        for name in ["agent", "contained", "component", "tasker", "reporter"] {
            assert!(
                all.contains(&format!("\\u{{1b}}[2J-{name}")),
                "{name}: {all}"
            );
        }
        assert!(
            !all.contains("process log: "),
            "no log is named for a string that is no agent id: {all}"
        );
    }

    #[test]
    fn notice_acknowledge_sends_the_id_and_says_what_it_cleared() {
        use maknae_proto::{NoticeAcknowledged as A, NoticeKind as K};
        let cli = Cli::try_parse_from(["maknae", "notice-acknowledge", "7"]).expect("parses");
        let id = match cli.command.unwrap() {
            Command::NoticeAcknowledge { id } => id,
            other => panic!("{other:?}"),
        };
        let verb = Verb::NoticeAcknowledge { id };
        assert_eq!(verb.kind(), "notice acknowledge");
        assert_eq!(
            maknae_proto::Verb::from(verb.clone()),
            maknae_proto::Verb::AdminNoticeAcknowledge { id: 7 }
        );
        for bad in [
            vec!["maknae", "notice-acknowledge"],
            vec!["maknae", "notice-acknowledge", "-1"],
            vec!["maknae", "notice-acknowledge", "seven"],
        ] {
            assert!(Cli::try_parse_from(&bad).is_err(), "{bad:?}");
        }
        let said = |was| acknowledged_line(&A { id: 7, was });
        assert_eq!(
            said(Some(K::Incident)),
            Ok("incident 7 acknowledged".into())
        );
        assert_eq!(said(Some(K::Stop)), Ok("notice 7 acknowledged".into()));
        assert_eq!(said(None), Err("nothing is open under 7".into()));
        let answer = |id, was| {
            print_payload_for_verb(verb.clone(), Payload::NoticeAcknowledged(A { id, was }))
        };
        assert_eq!(answer(7, Some(K::Stop)), Ok(()));
        assert_eq!(answer(7, None), Err("nothing is open under 7".into()));
        assert_eq!(
            answer(8, Some(K::Stop)),
            Err("protocol error: daemon returned a notice acknowledgement payload for a notice acknowledge request".into())
        );
    }

    #[tokio::test]
    async fn a_serial_that_is_not_hex_is_refused_before_anything_is_sent() {
        const REFUSED: &str =
            "maknae: a serial is 1 to 20 bytes in hexadecimal, two digits to a byte\n";
        let over = "ab".repeat(21);
        for bad in [
            "",
            "a",
            "abc",
            "zz",
            "+f",
            "0x0f",
            "ab cd",
            "\u{e9}\u{e9}",
            "00",
            "0000",
            over.as_str(),
        ] {
            let mut err = Vec::new();
            let code = operand_exit(cert_revoke_verb(bad), &mut err).await;
            assert_eq!(code, ExitCode::FAILURE, "{bad:?}");
            assert_eq!(String::from_utf8(err).unwrap(), REFUSED, "{bad:?}");
        }
        let cli = Cli::try_parse_from(["maknae", "cert-revoke", "0aFf"]).expect("parses");
        let serial = match cli.command.unwrap() {
            Command::CertRevoke { serial } => serial,
            other => panic!("{other:?}"),
        };
        let verb = cert_revoke_verb(&serial).unwrap();
        assert_eq!(verb.kind(), "cert revoke");
        assert_eq!(
            maknae_proto::Verb::from(verb.clone()),
            maknae_proto::Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(vec![0x0a, 0xff].into())
            }
        );
        assert_eq!(
            cert_revoke_verb("00000aff").map(maknae_proto::Verb::from),
            Ok(maknae_proto::Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(vec![0x0a, 0xff].into())
            })
        );
        let longest = format!("00{}", "0123456789abcdefABCD".repeat(2));
        assert_eq!(
            cert_revoke_verb(&longest).map(maknae_proto::Verb::from),
            Ok(maknae_proto::Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(
                    vec![
                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0x01, 0x23,
                        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xab, 0xcd
                    ]
                    .into()
                )
            })
        );
        let answer = |until| {
            print_payload_for_verb(
                verb.clone(),
                Payload::CertRevoked(maknae_proto::CertRevoked { until }),
            )
        };
        assert_eq!(answer(1_900_000_000), Ok(()));
        assert_eq!(
            revoked_line(&[0x0a, 0xff], 1_900_000_000),
            "serial 0aff is revoked; its certificate ends by 1900000000 (Unix time), and the serial stays listed until 72 hours after that. The kernel replaces its own; any other component stays cut off until it is restarted"
        );
        assert_eq!(
            print_payload_for_verb(verb, Payload::Pong),
            Err("protocol error: daemon returned a pong payload for a cert revoke request".into())
        );
    }

    #[test]
    fn ca_show_prints_the_root_certificate_from_the_public_home() {
        use std::os::unix::fs::PermissionsExt;
        let me = nix::unistd::geteuid().as_raw();
        let home = std::env::temp_dir().join(format!("maknae-cli-ca-show-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir(&home).unwrap();
        let dir = home.as_path();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let file = dir.join(maknae_vault::ROOT_CA_FILE);
        std::fs::write(dir.join(maknae_vault::INT_CA_FILE), "not the root").unwrap();
        let shown = |owner| {
            let mut out = Vec::new();
            ca_show(dir, owner, &mut out).map(|()| out)
        };
        assert!(shown(me).unwrap_err().contains("maknae-root-ca.crt"));
        std::fs::write(&file, root.pem()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(shown(me).unwrap(), root.pem().as_bytes());
        std::fs::write(&file, format!("{}trailing bytes\n", root.pem())).unwrap();
        assert_eq!(
            shown(me).unwrap(),
            root.pem().as_bytes(),
            "the certificate that was checked, not the file's bytes"
        );
        assert!(
            shown(me + 1).is_err(),
            "a file another account owns is refused"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(shown(me).is_err(), "a file its group may write is refused");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(shown(me).is_err(), "a home its group may write is refused");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&file, "-----BEGIN CERTIFICATE-----\nnot one\n").unwrap();
        assert!(
            shown(me).is_err(),
            "a file that is not a certificate is not printed"
        );
        std::fs::remove_dir_all(&home).unwrap();
        let cli = Cli::try_parse_from(["maknae", "ca", "show"]).expect("parses");
        assert!(matches!(
            cli.command,
            Some(Command::Ca {
                action: CaCommand::Show
            })
        ));
    }
}

#[cfg(test)]
mod session_tests {
    #![allow(clippy::disallowed_methods)]
    use crate::login::{host_run_start, session_manager, user_manager};
    use std::path::Path;

    const SESSION_CHILD_ENV: &str = "MAKNAE_TEST_809_SESSION_CHILD";

    fn run_session_child(runtime: Option<&Path>) -> String {
        let name = concat!(
            module_path!(),
            "::the_hosts_session_and_unit_are_read_from_its_environment_and_files"
        );
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(SESSION_CHILD_ENV, "1");
        match runtime {
            Some(dir) => child.env("XDG_RUNTIME_DIR", dir),
            None => child.env_remove("XDG_RUNTIME_DIR"),
        };
        let out = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "child failed: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "the child ran no test: {stdout}"
        );
        stdout
    }

    #[test]
    fn the_hosts_session_and_unit_are_read_from_its_environment_and_files() {
        if std::env::var_os(SESSION_CHILD_ENV).is_some() {
            let runtime = std::env::var_os("XDG_RUNTIME_DIR");
            assert_eq!(super::user_runtime_dir(), runtime);
            assert_eq!(session_manager(), user_manager(runtime.as_deref()));
            let installed =
                maknae_io::presence(Path::new("/usr/lib/systemd/user/maknae-launch.service"));
            assert_eq!(
                host_run_start().is_some(),
                cfg!(target_os = "linux") && !matches!(installed, Ok(false))
            );
            println!(
                "session-child manager={:?} unit={:?}",
                session_manager(),
                installed.as_ref().ok()
            );
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("maknae-cli-host-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("systemd")).unwrap();
        std::fs::write(dir.join("systemd/private"), b"").unwrap();
        let with = run_session_child(Some(&dir));
        assert!(with.contains("session-child manager=Ok(())"), "{with}");
        let without = run_session_child(None);
        assert!(
            without.contains("session-child manager=Err(\"XDG_RUNTIME_DIR is not set\")"),
            "{without}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
