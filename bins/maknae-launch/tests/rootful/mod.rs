//! The rootful runner end to end (#845, #874): every launch is a tool call the installed
//! `maknaed` decides, orders from `maknae-tool-run` and relays, sent by the caller's own front
//! end: a person's plane from their `maknae login`, or an agent's plane from its enrolled
//! credential. Run it only through `installed_live.sh rootful-run`, on a test host.
#![allow(clippy::disallowed_methods)]
use super::{input, make_private_dir, now_ms, type_of, write_private, WAIT};
use maknae_agent::call::{ConfiguredCall, ConfiguredForm};
use maknae_agent::plane::{ConfiguredOutcome, OpenScope, Plane};
use maknae_agent::task::ClaimAnswer;
use maknae_agent::task_driver::TaskPlane;
use maknae_config::AgentId;
use maknae_io::MaknaeSecret;
use maknae_loop::agent::{AgentPlane, PersonaFiles, TaskTrust};
use maknae_loop::keys::{AgentKeys, KeySupply};
use maknae_loop::outcome::SentOutcome;
use maknae_loop::own_credentials::{OwnCredentialError, OwnCredentials};
use maknae_loop::plane::{CommandDial, LoopPlane, PlaneDial};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{BindingRequest, ForgeTokens, GitRef, InvocationId, SecretText, TaskId, Verb};
use maknae_vault::{ControlTrust, PlaneClient, SanRule, VaultApi};
use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const OBSERVE: &str = "/usr/local/libexec/installed-live-845/observe";
const CONFIG_DIR: &str = "/etc/maknae";
const OPEN: &str = "installed-live-845";
const PROXIED: &str = "installed-live-845-proxy";
const ENV_ENTRY: &str = "installed-live-845-env";
const FILE_ENTRY: &str = "installed-live-845-file";
const VOLUME: &str = "installed-live-845-vol";
const EPHEMERAL: &str = "installed-live-845-eph";
const SMALL: &str = "installed-live-845-oom";
const FORGE: &str = "installed-live-845.forge";
const BASE: &str = "t845/x";
const INPUT: &str = "sentinel-845-input";
const HOLD: &str = "touch running; exec sleep 600";

/// The rig's tools drop-in; `@IMAGE@` and `@REGISTRY@` are the signed image and its registry.
pub const TOOLS: &str = r#"schema_version: 1
credential_classes:
  installed-live-845-env:
    kind: github-machine-user
    delivery: [env:GH_TOKEN]
  installed-live-845-file:
    kind: github-machine-user
    delivery: [git-credential-file]
tools:
  installed-live-845:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: none
    workspace: rw
    output_to_model: redacted
    commands:
      sh: { open: true, timeout: 15m }
      sentinel-848-absent: { open: true }
  installed-live-845-proxy:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: { via: maknae-proxy, sites: ["@REGISTRY@"] }
    workspace: rw
    output_to_model: redacted
    commands:
      sh: { subcommands: ["-c *"], timeout: 15m }
  installed-live-845-env:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: { via: maknae-proxy, sites: [installed-live-845.forge] }
    workspace: rw
    credential: installed-live-845-env
    output_to_model: redacted
    binds: { git: { resolver: git } }
    commands:
      sh: { grammar: sh, shapes: [hold.env], timeout: 15m }
  installed-live-845-file:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: { via: maknae-proxy, sites: [installed-live-845.forge] }
    workspace: rw
    credential: installed-live-845-file
    output_to_model: redacted
    binds: { git: { resolver: git } }
    commands:
      sh: { grammar: sh, shapes: [hold.file], timeout: 15m }
  installed-live-845-vol:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: none
    workspace: rw
    volumes:
      installed-live-845-vol: { access: rw, scope: task, path: /vol }
    output_to_model: redacted
    commands:
      sh: { open: true }
  installed-live-845-eph:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: none
    workspace: rw
    ephemeral: [/opt/sentinel-845-eph]
    output_to_model: redacted
    commands:
      sh: { open: true }
  installed-live-845-oom:
    executes_workspace: false
    image: { ref: "@IMAGE@" }
    network: none
    workspace: rw
    resources: { memory: 64Mi }
    output_to_model: redacted
    commands:
      sh: { open: true }
"#;

/// The rig's `sh` grammar: one shape per credential delivery.
pub const GRAMMAR: &str = r#"schema_version: 1
program: sh
tested: { version: "installed-live-845", date: 2026-12-22 }
shapes:
  hold.env:
    description: "Keep the tool's environment credential, then hold."
    class: read
    forge: { base: [read] }
    argv: [-c, "printenv GH_TOKEN > env; touch running; exec sleep 600"]
  hold.file:
    description: "Keep the tool's credential file and its input, then hold."
    class: read
    forge: { base: [read] }
    argv: [-c, "cat /run/maknae/credentials/git-credentials > cred 2> cred.err; cat \"$0\" > body; touch running; exec sleep 600", "{body}"]
    slots:
      body: { at: file, description: "The input." }
"#;

/// The person's forge token for `FORGE`, which the rig mints at `rootful-up`.
fn own_token() -> String {
    input("MAKNAE_845_OWN_TOKEN")
}

/// The `apis:` entry the rig adds to the Egress Daemon's `minting.yaml`, so intake observes the
/// tasker's reach on `FORGE` at the stand-in, `@API@`.
pub const MINTING_API: &str =
    "  installed-live-845.forge:\n    provider: github\n    api: https://@API@\n";

/// The stand-in's answer to `GET /repos/t845/x`: a repository the token may read.
pub const FORGE_REPO: &str = r#"{"id":845,"name":"x","full_name":"t845/x","private":true,"fork":false,"permissions":{"admin":false,"maintain":false,"push":false,"triage":false,"pull":true}}"#;

/// The forge stand-in: `GET /repos/<base>` with the token as its bearer is answered with the
/// reply file, any other bearer 401 and any other request 404. With a cert and key it serves
/// TLS. Arguments: address, port (0 picks one), token file, reply file, base, [cert, key].
pub const FORGE_STAND_IN: &str = r#"import http.server, ssl, sys
addr, port, token_file, reply_file, base = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
with open(token_file) as f:
    token = f.read().strip()
with open(reply_file, "rb") as f:
    reply = f.read()
class Forge(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path != "/repos/" + base:
            return self.answer(404, b'{"message":"Not Found"}')
        if self.headers.get("Authorization") != "Bearer " + token:
            return self.answer(401, b'{"message":"Bad credentials"}')
        self.answer(200, reply)
    def log_message(self, fmt, *args):
        sys.stderr.write("forge: %s %s\n" % (self.command, self.path))
server = http.server.HTTPServer((addr, port), Forge)
if len(sys.argv) == 8:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(sys.argv[6], sys.argv[7])
    server.socket = tls.wrap_socket(server.socket, server_side=True)
print("LISTENING %d" % server.server_address[1], flush=True)
server.serve_forever()
"#;

/// The forge the credentialed entries' conversations are bound to.
pub const FORGES: &str = "forges:\n  - { name: installed-live-845, kind: git, host: installed-live-845.forge, provider: github }\n";

/// The `Tool(...)` grants the person's role and the agent's policy carry.
pub const GRANTS: &[&str] = &[
    "Tool(installed-live-845 sh *)",
    "Tool(installed-live-845 sentinel-848-absent *)",
    "Tool(installed-live-845-proxy sh -c *)",
    "Tool(installed-live-845-env sh:hold.env)",
    "Tool(installed-live-845-file sh:hold.file)",
    "Tool(installed-live-845-vol sh *)",
    "Tool(installed-live-845-eph sh *)",
    "Tool(installed-live-845-oom sh *)",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Audience {
    People,
    Agents,
}

impl Audience {
    fn name(self) -> &'static str {
        match self {
            Audience::People => "people",
            Audience::Agents => "agents",
        }
    }
}

struct Caller {
    aud: Audience,
    account: String,
    uid: u32,
    gid: u32,
    selinux: bool,
    task: Option<(TaskId, PathBuf)>,
}

fn status_field<'a>(status: &'a str, field: &str) -> &'a str {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .map(str::trim)
        .unwrap_or_else(|| panic!("no {field} in {status}"))
}

fn own_gid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status_field(&status, "Gid:")
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn caller() -> &'static Caller {
    static CALLER: OnceLock<Caller> = OnceLock::new();
    CALLER.get_or_init(|| {
        maknae_crypto::init().expect("the crypto profile installs");
        let aud = match input("MAKNAE_845_AUDIENCE").as_str() {
            "people" => Audience::People,
            "agents" => Audience::Agents,
            other => panic!("MAKNAE_845_AUDIENCE is {other:?}"),
        };
        let task = match aud {
            Audience::People => None,
            Audience::Agents => Some(claimed_task()),
        };
        Caller {
            aud,
            account: input("MAKNAE_845_ACCOUNT"),
            uid: maknae_io::effective_uid(),
            gid: own_gid(),
            selinux: Path::new(maknae_io::SELINUX_ENFORCE).exists(),
            task,
        }
    })
}

/// The agent claims the task the person submitted for the run, once per process, on a runtime
/// of its own; the task's partition holds every workspace the agent's launches use.
fn claimed_task() -> (TaskId, PathBuf) {
    let claim = std::thread::spawn(|| {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut plane = agent_plane().await;
            let until = Instant::now() + WAIT;
            loop {
                match plane.claim().await.expect("the claim is answered") {
                    ClaimAnswer::Delivered(delivery) => {
                        let task = plane
                            .verify(&delivery.signed)
                            .expect("the kernel signed the delivered task");
                        let id = task.task.task_id;
                        plane.cite(Some(id));
                        let home = maknae_io::session_home().unwrap();
                        let partition = home.join(&delivery.partition);
                        let made = plane.make_partition_dir(partition.to_str().unwrap()).await;
                        eprintln!("the partition {}: {made:?}", partition.display());
                        return (id, partition);
                    }
                    ClaimAnswer::Idle => {
                        assert!(Instant::now() < until, "no task was delivered to the agent");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    ClaimAnswer::Refused(why) => panic!("the claim was refused: {why:?}"),
                }
            }
        })
    });
    claim.join().expect("the agent claimed its task")
}

fn observe(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/sudo")
        .arg("-n")
        .arg(OBSERVE)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "observe {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn pairs(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn since() -> String {
    maknae_io::now_since_epoch().unwrap().as_secs().to_string()
}

fn runner_unit() -> &'static str {
    match caller().aud {
        Audience::People => "maknae-tool-run.service",
        Audience::Agents => "maknae-tool-run-agent.service",
    }
}

fn journal(unit: &str, from: &str) -> String {
    observe(&["journal", unit, from])
}

/// Where the audit trail ends now, for [`trail`].
fn trail_mark() -> String {
    observe(&["audit-lines"]).trim().to_owned()
}

/// The trail's records after `mark` whose action is `action`.
fn trail(mark: &str, action: &str) -> Vec<serde_json::Value> {
    observe(&["audit", mark])
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["action"] == action)
        .collect()
}

fn by(record: &serde_json::Value, account: &str) -> bool {
    record["subject"]["user"] == account
}

/// The person's own keys: their `maknae login` token and the Vault paths their client file
/// names, read as `maknae` reads their forge token.
struct PersonKeys {
    api: VaultApi,
    token: MaknaeSecret,
    kv_mount: String,
    user_prefix: String,
    username: String,
}

impl PersonKeys {
    fn forge_path(&self, server: &str) -> Option<String> {
        let sub = maknae_vault::forge_token_subpath(server)?;
        maknae_config::user_key_path(&self.user_prefix, &self.username, sub.as_str()).ok()
    }
}

impl KeySupply for PersonKeys {
    async fn choice(
        &mut self,
        _conversation: &str,
        _now: u64,
    ) -> Result<maknae_proto::ProviderChoice, String> {
        Err("the rootful suite sends no prompt".into())
    }
}

impl OwnCredentials for PersonKeys {
    async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
        let unavailable = || OwnCredentialError::Unavailable {
            server: server.to_owned(),
        };
        let path = self.forge_path(server).ok_or_else(unavailable)?;
        let expect = maknae_vault::WrapExpectation::new(
            &self.kv_mount,
            &path,
            maknae_vault::FORGE_TOKEN_FIELD,
            maknae_vault::USER_KEY_WRAP_TTL,
        )
        .map_err(|_| unavailable())?;
        let wrapped = self
            .api
            .read_wrapped(
                &self.token,
                &self.kv_mount,
                &path,
                maknae_vault::USER_KEY_WRAP_TTL,
            )
            .await
            .map_err(|_| unavailable())?;
        self.api
            .unwrap_kv_field(wrapped.token, &expect)
            .await
            .map_err(|_| unavailable())
    }
}

type PersonPlane = LoopPlane<PersonKeys, CommandDial>;
type AgentFront = AgentPlane<AgentKeys, PersonaFiles, PlaneDial>;

struct PersonLogin {
    doc: maknae_config::Document,
    keys: PersonKeys,
}

/// The person's client file, login and Vault paths, read as `maknae` reads them.
fn person_login() -> PersonLogin {
    let dir = maknae_io::session_home().unwrap().join(".maknae");
    let spec = |name: &str, required| maknae_config::SectionSpec {
        name: name.to_string(),
        required,
    };
    let specs = [
        spec(maknae_vault::VAULT_SECTION, true),
        spec(maknae_config::TRANSPORT_SECTION, false),
        spec("agent", false),
    ];
    let doc = maknae_config::load_config(&dir, &specs).expect("the person's maknae.yaml loads");
    let vault = maknae_vault::vault_config_from_document(&doc).unwrap();
    let api = VaultApi::new(&vault.url, &dir.join("tls").join("vault-ca.crt")).unwrap();
    let now = maknae_io::now_unix().unwrap();
    let token = maknae_vault::read_user_token(&dir)
        .and_then(|t| t.usable_at(api.vault_url(), now))
        .expect("the person has run `maknae login`");
    let username = maknae_io::user_by_uid(maknae_io::effective_uid())
        .unwrap()
        .expect("the person has an account")
        .name;
    let keys = PersonKeys {
        api,
        token,
        kv_mount: vault.kv_mount.expect("vault.kv_mount is set"),
        user_prefix: vault.user_prefix.expect("vault.user_prefix is set"),
        username,
    };
    PersonLogin { doc, keys }
}

struct PersonLink {
    transport: maknae_config::TransportConfig,
    trust: Arc<ControlTrust>,
    kernel: SanRule,
}

async fn person_link(login: &PersonLogin) -> PersonLink {
    let transport =
        maknae_config::transport_from_section(login.doc.section(maknae_config::TRANSPORT_SECTION))
            .unwrap();
    let deployment_id = maknae_vault::deployment_id_of(&login.doc).unwrap();
    let ca = maknae_vault::read_public_issuer().unwrap();
    let trust = ControlTrust::from_pin(
        &ca,
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    PersonLink {
        transport,
        trust,
        kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, &deployment_id),
    }
}

async fn person_plane() -> PersonPlane {
    let login = person_login();
    let link = person_link(&login).await;
    let write_max = link.transport.prompt_max_bytes;
    LoopPlane::new(
        link.transport,
        link.trust,
        link.kernel,
        None,
        write_max,
        login.keys,
    )
    .launching_in(maknae_config::RuntimeMode::Rootful)
}

/// The agent's plane, from its enrolled client file and the SecretID systemd hands the unit,
/// as `maknae-agentd` builds it.
async fn agent_plane() -> AgentFront {
    let config_dir = Path::new(CONFIG_DIR);
    let id = AgentId::parse(&input("MAKNAE_845_ACCOUNT")).unwrap();
    let cfg = maknae_config::load_agent_client(config_dir, &id).unwrap();
    let uid = maknae_io::effective_uid();
    let secret = maknae_vault::read_agent_secret(&id, uid).expect("the unit holds the SecretID");
    let login = maknae_vault::AgentLogin::from_client(config_dir, &cfg);
    let login = Arc::new(maknae_vault::SecretsLogin::for_agent(&login, secret).unwrap());
    login.log_in().await.expect("the agent logs in to Vault");
    let ca =
        maknae_vault::load_owned_ca_pin_in(&config_dir.join("tls"), 0, Path::new("/")).unwrap();
    let trust = ControlTrust::from_pin(
        &ca,
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let key =
        maknae_vault::read_agent_identity_key(&id, uid).expect("the unit holds the identity key");
    let subject = maknae_vault::PlaneSubject::Agent(id.clone());
    let issuer = maknae_vault::SocketIssuer::new(
        PathBuf::from(maknae_config::ISSUE_SOCKET),
        subject.clone(),
        key,
        Arc::clone(&trust),
        &cfg.trust_domain,
    );
    let client =
        Arc::new(PlaneClient::with_source(subject, &cfg.trust_domain, Arc::new(issuer)).unwrap());
    client
        .mint()
        .await
        .expect("the kernel issues the agent's leaf");
    let seal_key =
        maknae_seal::SealPublicKey::from_bytes(&maknae_vault::read_seal_pub().unwrap()).unwrap();
    let mut transport = maknae_config::transport_from_section(None).unwrap();
    transport.agent_socket_path = cfg.agent_socket_path.clone();
    transport.prompt_max_bytes = cfg.prompt_max_bytes;
    let keys = AgentKeys::new(
        login,
        cfg.provider.clone(),
        cfg.kv_mount.clone(),
        cfg.agent_prefix.clone(),
        cfg.agent.clone(),
        seal_key,
    );
    let plane = LoopPlane::for_agent(
        transport,
        Arc::clone(&trust),
        None,
        cfg.prompt_max_bytes,
        keys,
        client,
    )
    .unwrap();
    let task_trust = TaskTrust {
        trust,
        trust_domain: cfg.trust_domain.clone(),
        agent: cfg.agent.clone(),
    };
    let personas = PersonaFiles {
        config_dir: config_dir.to_path_buf(),
        agent: cfg.agent.clone(),
        home: maknae_io::session_home().unwrap(),
        owner: uid,
    };
    AgentPlane::new(plane, task_trust, personas, Box::new(|_| {}))
}

fn base_binding() -> BindingRequest {
    BindingRequest::Git(GitRef {
        server: FORGE.into(),
        base: BASE.into(),
        change: None,
    })
}

enum Front {
    People(Box<PersonPlane>),
    Agents(Box<AgentFront>),
}

impl Front {
    async fn new() -> Front {
        let c = caller();
        match c.aud {
            Audience::People => Front::People(Box::new(person_plane().await)),
            Audience::Agents => {
                let mut plane = agent_plane().await;
                plane.cite(c.task.as_ref().map(|(id, _)| *id));
                Front::Agents(Box::new(plane))
            }
        }
    }

    async fn open(&mut self, cwd: &Path, scope: &OpenScope) -> String {
        let opened = match self {
            Front::People(p) => p.open(cwd, scope).await,
            Front::Agents(a) => a.open(cwd, scope).await,
        };
        opened
            .expect("the conversation opens")
            .id
            .as_str()
            .to_owned()
    }

    async fn configured(
        &mut self,
        conversation: &str,
        cwd: &Path,
        stop: &AtomicBool,
        call: ConfiguredCall,
    ) -> ConfiguredOutcome {
        match self {
            Front::People(p) => p.configured(conversation, Some(cwd), stop, call).await,
            Front::Agents(a) => a.configured(conversation, Some(cwd), stop, call).await,
        }
    }
}

/// A person's workspaces are under their home; an agent's under the claimed task's partition.
fn workspaces() -> PathBuf {
    let root = match &caller().task {
        None => maknae_io::session_home().unwrap(),
        Some((_, partition)) => partition.clone(),
    };
    root.join("installed-live-845")
}

fn fresh_workspace() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let base = workspaces();
    make_private_dir(&base).unwrap();
    let ws = base.join(format!(
        "{}-{}-{}",
        now_ms(),
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    make_private_dir(&ws).unwrap();
    ws
}

/// A checkout of `BASE` on `FORGE`, for a conversation bound to it.
fn checkout(ws: &Path) {
    let git = ws.join(".git");
    make_private_dir(&git.join("objects")).unwrap();
    make_private_dir(&git.join("refs")).unwrap();
    write_private(&git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    write_private(
        &git.join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://{FORGE}/{BASE}.git\n"
        )
        .as_bytes(),
    )
    .unwrap();
}

fn argv(script: &str) -> ConfiguredForm {
    ConfiguredForm::Argv(vec![SecretText::new("-c"), SecretText::new(script)])
}

/// One configured call through the caller's own front end, in a fresh workspace and
/// conversation unless it continues another call's.
struct RLaunch {
    entry: &'static str,
    program: &'static str,
    form: ConfiguredForm,
    ws: PathBuf,
    held: Option<(String, Front)>,
    bound: bool,
}

impl RLaunch {
    fn script(entry: &'static str, script: &str) -> RLaunch {
        RLaunch {
            entry,
            program: "sh",
            form: argv(script),
            ws: fresh_workspace(),
            held: None,
            bound: false,
        }
    }

    fn plain(script: &str) -> RLaunch {
        RLaunch::script(OPEN, script)
    }

    fn proxied(script: &str) -> RLaunch {
        RLaunch::script(PROXIED, script)
    }

    /// A shape call in a conversation bound to `BASE` on `FORGE`; an agent's binding is its task's.
    fn shape(entry: &'static str, shape: &str, slots: &[(&str, &str)]) -> RLaunch {
        let ws = fresh_workspace();
        checkout(&ws);
        RLaunch {
            entry,
            program: "sh",
            form: ConfiguredForm::Shape {
                shape: shape.into(),
                slots: slots
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), SecretText::new(*v)))
                    .collect(),
                binding: None,
            },
            ws,
            held: None,
            bound: true,
        }
    }

    fn program(mut self, program: &'static str) -> RLaunch {
        self.program = program;
        self
    }

    /// The next call in `ran`'s conversation and workspace.
    fn after(ran: Ran, entry: &'static str, script: &str) -> RLaunch {
        RLaunch {
            entry,
            program: "sh",
            form: argv(script),
            ws: ran.ws,
            held: ran.held,
            bound: false,
        }
    }

    fn call(&self) -> ConfiguredCall {
        let form = match &self.form {
            ConfiguredForm::Argv(argv) => ConfiguredForm::Argv(argv.clone()),
            ConfiguredForm::Shape {
                shape,
                slots,
                binding,
            } => ConfiguredForm::Shape {
                shape: shape.clone(),
                slots: slots.clone(),
                binding: *binding,
            },
        };
        ConfiguredCall {
            call_id: "installed-live-845".into(),
            entry: self.entry.into(),
            program: self.program.into(),
            form,
        }
    }

    async fn conversation(&mut self) -> (String, Front) {
        if let Some(held) = self.held.take() {
            return held;
        }
        let mut front = Front::new().await;
        let bindings = match (self.bound, &front) {
            (true, Front::People(_)) => vec![base_binding()],
            (true, Front::Agents(_)) | (false, _) => Vec::new(),
        };
        let scope = OpenScope {
            sensitive: Vec::new(),
            bindings,
            forges: Vec::new(),
        };
        let id = front.open(&self.ws, &scope).await;
        (id, front)
    }

    /// Runs the call with `side` beside it; `side` gets the workspace and the call's stop flag.
    async fn during<T, F: Future<Output = T>>(
        mut self,
        side: impl FnOnce(PathBuf, Arc<AtomicBool>) -> F,
    ) -> (ConfiguredOutcome, Ran, T) {
        let (conversation, mut front) = self.conversation().await;
        let stop = Arc::new(AtomicBool::new(false));
        let call = self.call();
        let ws = self.ws.clone();
        let ((outcome, front), got) = tokio::time::timeout(WAIT, async {
            tokio::join!(
                async {
                    let outcome = front.configured(&conversation, &ws, &stop, call).await;
                    (outcome, front)
                },
                side(self.ws.clone(), Arc::clone(&stop))
            )
        })
        .await
        .expect("the call ends within its bound");
        let invocation = match &outcome {
            ConfiguredOutcome::Exited { meta, .. } => Some(meta.invocation.to_hex()),
            ConfiguredOutcome::NotAvailable
            | ConfiguredOutcome::Stopped
            | ConfiguredOutcome::NotStarted(_) => None,
        };
        let ran = Ran {
            ws: self.ws,
            held: Some((conversation, front)),
            invocation,
        };
        (outcome, ran, got)
    }

    async fn run(self) -> (ConfiguredOutcome, Ran) {
        let (outcome, ran, ()) = self.during(|_, _| async {}).await;
        (outcome, ran)
    }

    /// Starts a call whose tool writes `running` and holds, runs `then` on the workspace and
    /// the launch's invocation once it runs, then stops the call through the front end.
    async fn held<T>(self, then: impl FnOnce(&Path, &str) -> T) -> (ConfiguredOutcome, Ran, T) {
        let before = launches();
        let (outcome, mut ran, (hex, got)) = self
            .during(|ws, stop| async move {
                wait_for(&ws, "running").await;
                let hex = running(&before);
                let got = tokio::task::block_in_place(|| then(&ws, &hex));
                stop.store(true, Ordering::Release);
                (hex, got)
            })
            .await;
        ran.invocation = Some(hex);
        (outcome, ran, got)
    }
}

struct Ran {
    ws: PathBuf,
    held: Option<(String, Front)>,
    invocation: Option<String>,
}

impl Ran {
    fn out(&self, name: &str) -> String {
        fs::read_to_string(self.ws.join(name)).unwrap_or_default()
    }

    fn hex(&self) -> &str {
        self.invocation.as_deref().expect("the launch was ordered")
    }

    fn assert_gone(&self) {
        assert_gone(self.hex());
    }
}

async fn wait_for(ws: &Path, name: &str) {
    let until = Instant::now() + WAIT;
    while !ws.join(name).exists() {
        assert!(Instant::now() < until, "{name} never appeared");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The caller's launches in the runner's run tree.
fn launches() -> Vec<String> {
    let c = caller();
    observe(&["launches", c.aud.name(), &c.uid.to_string()])
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The one launch in the run tree that `before` does not name.
fn running(before: &[String]) -> String {
    let until = Instant::now() + WAIT;
    loop {
        let new: Vec<String> = launches()
            .into_iter()
            .filter(|h| !before.contains(h))
            .collect();
        assert!(new.len() < 2, "more than one new launch: {new:?}");
        if let [one] = new.as_slice() {
            return one.clone();
        }
        assert!(Instant::now() < until, "no launch appeared in the run tree");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn state(hex: &str) -> BTreeMap<String, String> {
    let c = caller();
    pairs(&observe(&["state", c.aud.name(), &c.uid.to_string(), hex]))
}

fn assert_gone(hex: &str) {
    let state = state(hex);
    for key in ["run-dir", "launch-root", "cgroup"] {
        assert_eq!(
            state.get(key).map(String::as_str),
            Some("absent"),
            "{key} of {hex}: {state:?}"
        );
    }
    assert_eq!(
        state.get("processes").map(String::as_str),
        Some("none"),
        "{state:?}"
    );
}

fn launch_dir(hex: &str) -> PathBuf {
    let c = caller();
    PathBuf::from(format!(
        "/run/maknae-tool-run/{}/{}/{hex}",
        c.aud.name(),
        c.uid
    ))
}

fn exited(outcome: &ConfiguredOutcome) -> Option<i32> {
    match outcome {
        ConfiguredOutcome::Exited { code, .. } => Some(*code),
        ConfiguredOutcome::NotAvailable
        | ConfiguredOutcome::Stopped
        | ConfiguredOutcome::NotStarted(_) => None,
    }
}

fn assert_exit(outcome: &ConfiguredOutcome, code: i32) {
    assert_eq!(exited(outcome), Some(code), "{outcome:?}");
}

fn assert_stopped(outcome: &ConfiguredOutcome) {
    assert!(matches!(outcome, ConfiguredOutcome::Stopped), "{outcome:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn rootful_tool_runs_as_the_caller() {
    let c = caller();
    let (exit, ran) = RLaunch::plain(
        "id -u > uid; id -g > gid; cat /proc/self/status > status; \
         cat /proc/self/attr/current > ctx 2>/dev/null; exit 5",
    )
    .run()
    .await;
    assert_exit(&exit, 5);
    assert_eq!(ran.out("uid").trim(), c.uid.to_string());
    assert_eq!(ran.out("gid").trim(), c.gid.to_string());
    let status = ran.out("status");
    assert_eq!(status_field(&status, "CapEff:"), "0000000000000000");
    assert_eq!(status_field(&status, "NoNewPrivs:"), "1");
    assert_eq!(status_field(&status, "Seccomp:"), "2");
    if c.selinux {
        let ctx = ran.out("ctx");
        let ctx = ctx.trim_end_matches(['\0', '\n']);
        let tool: Vec<&str> = ctx.splitn(4, ':').collect();
        assert_eq!(type_of(ctx), "maknae_tool_t", "{ctx}");
        let (_, pair) = tool[3].split_once(':').unwrap_or((tool[3], ""));
        let pair: Vec<&str> = pair.split(',').collect();
        assert!(
            pair.len() == 2 && pair[0] != pair[1] && pair.iter().all(|c| c.starts_with('c')),
            "the tool's categories are not a unique pair: {ctx}"
        );
    }
    ran.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn rootful_container_cannot_reach_a_host_listener() {
    let lan = input("MAKNAE_845_LAN");
    let registry = input("MAKNAE_845_REGISTRY");
    let (_, port) = registry.rsplit_once(':').unwrap();
    let mut witness = Command::new("/usr/bin/sudo")
        .args(["-n", OBSERVE, "witness"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(witness.stdout.take().unwrap());
    let mut at = String::new();
    std::io::BufRead::read_line(&mut out, &mut at).unwrap();
    let at = at.trim().to_owned();
    assert!(at.ends_with(":9798"), "the witness said {at:?}");
    for entry in [OPEN, PROXIED] {
        let script = format!(
            "{CONNECTS}command -v curl > /dev/null || exit 9; \
             for t in lan:{lan}:{port} ssh:{lan}:22 proxy:127.0.0.1:9797 witness:{at}; do \
             connects ${{t#*:}} && echo open > ${{t%%:*}}; done; exit 0",
            CONNECTS = super::common::CONNECTS,
        );
        let (exit, ran) = RLaunch::script(entry, &script).run().await;
        assert_exit(&exit, 0);
        for name in ["lan", "ssh", "proxy", "witness"] {
            assert_eq!(
                ran.out(name),
                "",
                "{entry}: {name} is reachable from the container"
            );
        }
    }
    std::io::Write::write_all(witness.stdin.as_mut().unwrap(), b"x").unwrap();
    let mut alive = String::new();
    std::io::BufRead::read_line(&mut out, &mut alive).unwrap();
    assert_eq!(alive.trim(), "alive", "the witness stopped listening");
    drop(witness.stdin.take());
    let _ = witness.wait();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn another_user_cannot_reach_the_callers_relay() {
    let c = caller();
    let registry = input("MAKNAE_845_REGISTRY");
    let uid = c.uid.to_string();
    let (exit, ran, ()) = RLaunch::proxied(HOLD)
        .held(|_, hex| {
            let until = Instant::now() + WAIT;
            let port = loop {
                let found = observe(&["pull-port", &uid]);
                if let Some(port) = found.split_whitespace().next() {
                    break port.to_owned();
                }
                assert!(
                    Instant::now() < until,
                    "no pull relay listened for uid {uid}"
                );
                std::thread::sleep(Duration::from_millis(100));
            };
            let said = observe(&["other-proxy", &port, &registry]);
            assert!(
                said.starts_with("HTTP/1.1 407"),
                "the pull's port, with no identity: {said}"
            );
            let socket = launch_dir(hex).join("proxy.sock");
            let said = observe(&["other-connect", socket.to_str().unwrap()]);
            assert!(
                said.contains("Permission denied") || said.contains("Errno 13"),
                "another account's connect to {}: {said}",
                socket.display()
            );
        })
        .await;
    assert_stopped(&exit);
    ran.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn landlock_refuses_a_write_outside_the_allowed_paths() {
    if !super::common::landlock_or_skip("landlock_refuses_a_write_outside_the_allowed_paths") {
        return;
    }
    let (exit, ran) = RLaunch::plain(
        "stat -c %a:%u /proc/self/comm > comm; { echo sentinel845 > /proc/self/comm; } 2> outside.err; echo $? > outside; \
         { echo x > /tmp/sentinel-845; } 2> scratch.err; echo $? > scratch; \
         echo x > in-workspace; exit 0",
    )
    .run()
    .await;
    assert_exit(&exit, 0);
    assert_eq!(
        ran.out("comm").trim(),
        format!("644:{}", caller().uid),
        "DAC would allow the write"
    );
    assert_ne!(ran.out("outside").trim(), "0");
    assert!(
        ran.out("outside.err").contains("Permission denied"),
        "{}",
        ran.out("outside.err")
    );
    assert_eq!(ran.out("scratch").trim(), "0", "{}", ran.out("scratch.err"));
    assert_eq!(ran.out("in-workspace"), "x\n");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_confine_refusal_ends_the_launch_not_started() {
    let (exit, _) = RLaunch::plain("exit 0")
        .program("sentinel-848-absent")
        .run()
        .await;
    assert!(
        matches!(
            exit,
            ConfiguredOutcome::NotStarted(LaunchRefusalCode::Confine)
        ),
        "{exit:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn an_ordinary_shell_pipeline_runs_under_confine() {
    let (exit, ran) = RLaunch::plain(
        "echo sentinel-845-pipeline | tr a-z A-Z | sed s/PIPELINE/PIPE/ | tee piped | wc -c > count; \
         { echo sentinel845 > /proc/self/comm; } 2> outside.err; echo $? > outside; \
         grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status > status; exit 0",
    )
    .run()
    .await;
    assert_exit(&exit, 0);
    assert_eq!(ran.out("piped"), "SENTINEL-845-PIPE\n");
    assert_eq!(ran.out("count").trim(), "18");
    assert_ne!(
        ran.out("outside").trim(),
        "0",
        "the pipeline wrote outside its ruleset"
    );
    assert!(
        ran.out("outside.err").contains("Permission denied"),
        "{}",
        ran.out("outside.err")
    );
    assert_eq!(ran.out("status"), "NoNewPrivs:\t1\nSeccomp:\t2\n");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_udp_socket_is_refused() {
    let (exit, ran) = RLaunch::proxied(
        "nc -u -w 1 127.0.0.1 53 < /dev/null 2> nc.err; echo $? > nc; \
         nslookup example.com 127.0.0.1 > ns.out 2>&1; echo $? > ns; exit 0",
    )
    .run()
    .await;
    assert_exit(&exit, 0);
    let said = format!("{}{}", ran.out("nc.err"), ran.out("ns.out"));
    assert_ne!(ran.out("nc").trim(), "0", "{said}");
    assert_ne!(ran.out("ns").trim(), "0", "{said}");
    assert!(
        said.contains("Operation not permitted") || said.contains("Permission denied"),
        "{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn stopping_a_launch_removes_the_container() {
    let (exit, ran, running) = RLaunch::plain(HOLD).held(|_, hex| state(hex)).await;
    for key in ["cgroup", "run-dir"] {
        assert_eq!(
            running.get(key).map(String::as_str),
            Some("present"),
            "{running:?}"
        );
    }
    assert_stopped(&exit);
    ran.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_proxied_tool_and_its_pull_reach_maknae_proxy_as_the_caller() {
    let c = caller();
    observe(&["forget-image", c.aud.name(), &c.uid.to_string()]);
    let mark = trail_mark();
    let registry = input("MAKNAE_845_REGISTRY");
    let script = format!(
        "curl -sS -k -i --http1.1 --max-time 30 -x \"$HTTPS_PROXY\" https://{registry}/v2/ > through 2> through.err; \
         echo $? > rc; exit 0"
    );
    let (exit, ran) = RLaunch::proxied(&script).run().await;
    assert_exit(&exit, 0);
    let through = ran.out("through");
    assert_eq!(ran.out("rc"), "0\n", "{through}{}", ran.out("through.err"));
    assert!(
        through.contains("HTTP/1.1 200 OK"),
        "{through}{}",
        ran.out("through.err")
    );
    ran.assert_gone();
    let left = observe(&["relays", &c.uid.to_string()]);
    assert_eq!(
        left.trim(),
        "none",
        "a forwarder or relay outlived its tool: {left}"
    );
    let host = registry.rsplit_once(':').unwrap().0;
    let admitted: Vec<_> = trail(&mark, "proxy.connection.admitted")
        .into_iter()
        .filter(|r| r["connection"]["host"] == host && r["connection"]["uid"] == c.uid)
        .collect();
    for origin in ["pull", "tool"] {
        assert!(
            admitted.iter().any(|r| r["connection"]["origin"] == origin),
            "the proxy admitted no {origin} connection for uid {}: {admitted:?}",
            c.uid
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_caller_removed_from_maknae_is_refused_at_the_next_launch() {
    let c = caller();
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    let group = match c.aud {
        Audience::People => "maknae",
        Audience::Agents => "maknae-agents",
    };
    let mark = trail_mark();
    observe(&["group", "del", &c.account, group]);
    let refused = RLaunch::plain("echo ran > out").run().await;
    observe(&["group", "add", &c.account, group]);
    let (exit, ran) = refused;
    assert_eq!(exited(&exit), None, "{exit:?}");
    assert_eq!(ran.out("out"), "");
    let denied = trail(&mark, "tool.invoke");
    assert!(
        denied
            .iter()
            .any(|r| by(r, &c.account) && r["outcome"]["result"] == "deny"),
        "no refusal of {} is recorded: {denied:?}",
        c.account
    );
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
}

/// The runner's order and relay sockets admit the kernel alone: the caller cannot connect,
/// and a peer that can is refused before its first frame and journalled.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_non_kernel_peer_is_refused_on_the_runners_order_and_relay_sockets() {
    let c = caller();
    let (order, relay) = match c.aud {
        Audience::People => (
            maknae_proto::launch::RUNNER_SOCKET,
            maknae_proto::launch::RUNNER_RELAY_SOCKET,
        ),
        Audience::Agents => (
            maknae_proto::launch::RUNNER_AGENT_SOCKET,
            maknae_proto::launch::RUNNER_AGENT_RELAY_SOCKET,
        ),
    };
    for socket in [order, relay] {
        let refused = std::os::unix::net::UnixStream::connect(socket).unwrap_err();
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{socket}: {refused}"
        );
    }
    let from = since();
    let said = observe(&["non-kernel", c.aud.name()]);
    let peer: u32 = said
        .lines()
        .find_map(|l| l.strip_prefix("uid "))
        .and_then(|u| u.trim().parse().ok())
        .unwrap_or_else(|| panic!("the non-kernel peer named no uid: {said}"));
    for socket in [order, relay] {
        assert!(
            said.contains(&format!("{socket}: closed")),
            "{socket} answered a non-kernel peer: {said}"
        );
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let journal = journal(runner_unit(), &from);
    for what in ["order connections refused", "relay connections refused"] {
        let want = format!("{what} from uid {peer}");
        assert!(
            journal.lines().any(|l| l.contains(&want)),
            "the runner's journal does not name {want}:\n{journal}"
        );
    }
}

/// Where the agents suite leaves its own launch's invocation, for the people suite's reattach
/// as another caller.
fn handoff() -> PathBuf {
    PathBuf::from(input("MAKNAE_845_HANDOFF")).join("agent-invocation")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_launch_for_another_callers_reattach() {
    if caller().aud != Audience::Agents {
        return;
    }
    let (exit, ran) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    fs::write(handoff(), ran.hex()).unwrap();
}

/// The kernel holds a reattach to the launch's own subject and refuses one the runner no
/// longer holds; each refusal is a deny in the trail.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn the_kernel_refuses_a_spent_or_another_callers_reattach() {
    let c = caller();
    if c.aud != Audience::People {
        return;
    }
    let (exit, ran) = RLaunch::plain("echo once >> out").run().await;
    assert_exit(&exit, 0);
    let spent = ran.hex().to_owned();
    let theirs = fs::read_to_string(handoff())
        .expect("the agents suite ran first and left its launch's invocation");
    let login = person_login();
    let link = person_link(&login).await;
    let mark = trail_mark();
    for hex in [spent.as_str(), theirs.trim()] {
        let invocation = InvocationId::parse_hex(hex).unwrap();
        let sent = maknae_loop::send::send_verb(
            Verb::ToolReattach { invocation },
            None,
            maknae_loop::mutation::WriteCheck::Unchecked,
            &link.transport,
            Arc::clone(&link.trust),
            link.kernel.clone(),
            &mut |line| eprintln!("{line}"),
        )
        .await;
        assert!(
            !matches!(
                sent,
                Ok(SentOutcome::Payload(
                    maknae_proto::Payload::RunStarted { .. }
                ))
            ),
            "the reattach to {hex} was answered as a launch"
        );
    }
    assert_eq!(ran.out("out"), "once\n", "the spent launch ran again");
    let records = trail(&mark, "tool.invoke");
    for (hex, reason) in [
        (
            spent.as_str(),
            "tool.invoke: reattach: the runner holds no such launch",
        ),
        (
            theirs.trim(),
            "tool.invoke: reattach: the caller is not the launch's subject",
        ),
    ] {
        assert!(
            records.iter().any(|r| by(r, &c.account)
                && r["outcome"]["result"] == "deny"
                && r["outcome"]["reason"] == reason
                && r.to_string().contains(hex)),
            "no deny of the reattach to {hex} ({reason}): {records:?}"
        );
    }
}

fn unit_facts() -> BTreeMap<String, String> {
    pairs(&observe(&["unit", caller().aud.name()]))
}

fn bounds(launch: Option<&str>) -> BTreeMap<String, String> {
    let c = caller();
    let uid = c.uid.to_string();
    let mut args = vec!["bounds", c.aud.name(), &uid];
    args.extend(launch);
    pairs(&observe(&args))
}

fn uid_events() -> BTreeMap<(String, String), String> {
    observe(&["uid-events"])
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            Some((
                (f.next()?.to_owned(), f.next()?.to_owned()),
                f.next()?.to_owned(),
            ))
        })
        .collect()
}

fn count(events: &BTreeMap<(String, String), String>, cgroup: &str, field: &str) -> u64 {
    events
        .get(&(cgroup.to_owned(), field.to_owned()))
        .map_or(0, |v| v.parse().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn every_podman_and_cosign_the_runner_starts_runs_in_its_cgroup() {
    let c = caller();
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    let before = observe(&["execlog"]).lines().count();
    let (exit, held, ()) = RLaunch::proxied(HOLD).held(|_, _| ()).await;
    assert_stopped(&exit);
    let (exit, ended) = RLaunch::plain("exit 3").run().await;
    assert_exit(&exit, 3);
    let log = observe(&["execlog"]);
    let rows: Vec<(&str, &str)> = log
        .lines()
        .skip(before)
        .map(|l| {
            l.split_once('\t')
                .unwrap_or_else(|| panic!("not a row: {l:?}"))
        })
        .collect();
    eprintln!(
        "the runner's podman and cosign:\n{}",
        log.lines().skip(before).collect::<Vec<_>>().join("\n")
    );
    let (one, two) = (held.hex(), ended.hex());
    let teardown = |cmd: &str| cmd.contains(" rm --force ") || cmd.contains(" {{.State.Status}} ");
    for (h, what) in [
        (one, " rm --force "),
        (two, " rm --force "),
        (two, " {{.State.Status}} "),
        (one, " pull "),
        (one, " start --attach "),
    ] {
        assert!(
            rows.iter()
                .any(|(_, cmd)| cmd.contains(h) && cmd.contains(what)),
            "no podman{what}of launch {h} was logged"
        );
    }
    assert!(
        rows.iter().any(|(_, cmd)| cmd.starts_with("cosign ")),
        "no cosign was logged"
    );
    let uid = format!("/launches/{}/", c.uid);
    for (cg, cmd) in &rows {
        let inv = [one, two].into_iter().find(|h| cmd.contains(h));
        let leaf = inv.and_then(|h| cg.split_once(&format!("{uid}{h}/")).map(|(_, l)| l));
        let want = match (cmd.split(' ').next(), inv) {
            _ if teardown(cmd) => {
                assert!(cg.ends_with("/runner"), "{cmd} runs in {cg}");
                continue;
            }
            (Some("cosign"), _) => {
                assert!(
                    cg.contains(&uid) && cg.ends_with("/pull"),
                    "{cmd} runs in {cg}"
                );
                continue;
            }
            (_, None) => {
                assert!(cg.contains(&uid), "{cmd} runs in {cg}");
                continue;
            }
            _ if cmd.contains(" pull ") => Some("pull"),
            _ if cmd.contains(" start --attach ") => Some("podman"),
            _ => None,
        };
        assert!(leaf.is_some(), "{cmd} runs in {cg}, outside its launch");
        if let Some(want) = want {
            assert_eq!(leaf, Some(want), "{cmd} runs in {cg}");
        }
    }
    held.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn one_uids_concurrent_launches_share_one_bound() {
    let c = caller();
    let own = format!("{}/{}", c.aud.name(), c.uid);
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    let unit_before = unit_facts();
    for f in ["pids.max", "memory.max"] {
        assert_eq!(
            unit_before.get(f).map(String::as_str),
            Some("max"),
            "the runner's unit carries a {f} every uid shares: {unit_before:?}"
        );
    }
    assert_eq!(
        unit_before.get("memory.swap.max").map(String::as_str),
        Some("0"),
        "nothing the runner writes may swap: {unit_before:?}"
    );
    let before = uid_events();
    let hog = "touch running; (dd if=/dev/zero of=/dev/stdout bs=3072M count=1 \
               iflag=fullblock 2>/dev/null; echo $? > rc) | sleep 20";
    let second = RLaunch::plain(hog);
    let (first_exit, one, (second_exit, two, shared)) = RLaunch::plain(hog)
        .during(|ws, _| async move {
            wait_for(&ws, "running").await;
            second
                .during(|ws, _| async move {
                    wait_for(&ws, "running").await;
                    tokio::task::block_in_place(|| bounds(None))
                })
                .await
        })
        .await;
    assert_eq!(
        shared.get("memory.max").map(String::as_str),
        Some("4294967296"),
        "{shared:?}"
    );
    assert_exit(&first_exit, 0);
    assert_exit(&second_exit, 0);
    let rcs = [one.out("rc"), two.out("rc")];
    eprintln!("the two 3 GiB allocations under one 4 GiB bound ended {rcs:?}");
    let after = uid_events();
    eprintln!("uid cgroup events: before {before:?}, after {after:?}");
    assert!(
        count(&after, &own, "local_max") > count(&before, &own, "local_max"),
        "{own}'s own bound was never reached: {after:?}"
    );
    assert_eq!(
        after
            .get(&(own.clone(), "swap_max".to_owned()))
            .map(String::as_str),
        Some("0"),
        "{own} may not swap"
    );
    assert!(
        rcs.iter().any(|rc| rc == "137\n"),
        "neither allocation was killed: {rcs:?}"
    );
    for field in ["local_oom", "oom_kill"] {
        assert!(
            count(&after, &own, field) > count(&before, &own, field),
            "{own}'s {field} did not rise: {after:?}"
        );
    }
    for (key, value) in after
        .iter()
        .filter(|((k, f), _)| *k != own && k != "host" && f != "swap_max")
    {
        assert_eq!(
            Some(value),
            before.get(key).or(Some(&"0".to_owned())),
            "{key:?} saw {own}'s bound"
        );
    }
    let unit_after = unit_facts();
    assert_eq!(
        unit_after.get("active").map(String::as_str),
        Some("active"),
        "{unit_after:?}"
    );
    assert_eq!(
        unit_after.get("pid"),
        unit_before.get("pid"),
        "{unit_after:?}"
    );
    assert_eq!(unit_after.get("restarts"), unit_before.get("restarts"));
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    one.assert_gone();
    two.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_launchs_oom_kill_leaves_the_runner_and_its_other_launches_running() {
    let before = unit_facts();
    let (exit, held, (hog, still)) = RLaunch::plain(HOLD)
        .held(|_, hex| {
            for bounds in [bounds(Some(hex)), bounds(None)] {
                for (file, want) in [
                    ("memory.max", "4294967296"),
                    ("memory.swap.max", "0"),
                    ("cpu.max", "200000 100000"),
                    ("pids.max", "4096"),
                ] {
                    assert_eq!(
                        bounds.get(file).map(String::as_str),
                        Some(want),
                        "{bounds:?}"
                    );
                }
            }
            let hog = tokio::runtime::Handle::current().block_on(
                RLaunch::script(
                    SMALL,
                    "dd if=/dev/zero of=/dev/null bs=256M count=1; echo $? > rc",
                )
                .run(),
            );
            (hog, state(hex))
        })
        .await;
    let (hog_exit, hog) = hog;
    assert_exit(&hog_exit, 0);
    assert_eq!(hog.out("rc"), "137\n", "the hog was not killed");
    let after = unit_facts();
    assert_eq!(
        after.get("active").map(String::as_str),
        Some("active"),
        "{after:?}"
    );
    assert_eq!(
        after.get("pid"),
        before.get("pid"),
        "the runner restarted: {after:?}"
    );
    assert_eq!(after.get("restarts"), before.get("restarts"), "{after:?}");
    let kills = |f: &BTreeMap<String, String>| f["oom_kill"].parse::<u64>().unwrap();
    assert!(
        kills(&after) > kills(&before),
        "the unit saw no OOM kill: {after:?}"
    );
    assert_ne!(
        still.get("processes").map(String::as_str),
        Some("none"),
        "the held launch did not outlive the kill: {still:?}"
    );
    assert_stopped(&exit);
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
    held.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_workspace_swapped_to_another_users_directory_is_refused() {
    let target = input("MAKNAE_845_FOREIGN");
    let from = since();
    let before = launches();
    let c = caller();
    let (exit, ran, ()) = RLaunch::plain("echo ran > out; ls > listed")
        .during(|ws, _| async move {
            tokio::task::block_in_place(|| {
                let hex = running(&before);
                observe(&["await-enabled", c.aud.name(), &c.uid.to_string(), &hex]);
                fs::rename(&ws, ws.with_extension("aside")).unwrap();
                std::os::unix::fs::symlink(&target, &ws).unwrap();
            });
        })
        .await;
    if fs::symlink_metadata(&ran.ws).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::remove_file(&ran.ws).unwrap();
        fs::rename(ran.ws.with_extension("aside"), &ran.ws).unwrap();
    }
    eprintln!("the swapped launch ended {exit:?}");
    let enforcing = matches!(
        fs::read_to_string(maknae_io::SELINUX_ENFORCE).as_deref(),
        Ok("1")
    );
    let refused_by = match enforcing {
        true => LaunchRefusalCode::Runtime,
        false => LaunchRefusalCode::Mount,
    };
    assert!(
        matches!(exit, ConfiguredOutcome::NotStarted(code) if code == refused_by),
        "{exit:?}"
    );
    if enforcing {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let said = journal(runner_unit(), &from);
        let want = format!("cannot stat `{}`: Permission denied", ran.ws.display());
        assert!(
            said.lines().any(|l| l.contains(&want)),
            "the runtime was not refused the planted link {}:\n{said}",
            ran.ws.display()
        );
    }
    assert_eq!(ran.out("out"), "");
    assert_eq!(
        observe(&["foreign"]).trim(),
        "sentinel-845-foreign",
        "the foreign directory changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_rootful_rw_volume_is_writable_by_the_tool() {
    let (exit, ran) = RLaunch::script(
        VOLUME,
        "echo kept > /vol/f 2> err; echo $? > rc; ls -ldn /vol > mode",
    )
    .run()
    .await;
    assert_exit(&exit, 0);
    assert_eq!(ran.out("rc").trim(), "0", "{}", ran.out("err"));
    let (exit, ran) = RLaunch::after(ran, VOLUME, "cat /vol/f > back").run().await;
    assert_exit(&exit, 0);
    assert_eq!(ran.out("back"), "kept\n", "the task's volume was not kept");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn an_ephemeral_path_is_writable_under_confine() {
    if !super::common::landlock_or_skip("an_ephemeral_path_is_writable_under_confine") {
        return;
    }
    let (exit, ran) = RLaunch::script(
        EPHEMERAL,
        "echo eph > /opt/sentinel-845-eph/f 2> err; echo $? > rc; cat /opt/sentinel-845-eph/f > back; \
         echo no > /opt/sentinel-845-not 2> not.err; echo $? > not",
    )
    .run()
    .await;
    assert_exit(&exit, 0);
    assert_eq!(ran.out("rc").trim(), "0", "{}", ran.out("err"));
    assert_eq!(ran.out("back"), "eph\n");
    assert_ne!(ran.out("not").trim(), "0", "{}", ran.out("not.err"));
}

fn sweep_warnings(said: &str) -> Vec<&str> {
    said.lines()
        .filter(|l| l.contains("warning"))
        .filter(|l| {
            ![
                "the image signature check is off",
                "the image sbom check is off",
                "swap.allow_unencrypted",
                "does not report a release version",
            ]
            .iter()
            .any(|site| l.contains(site))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_runner_restart_leaves_no_container_behind() {
    let from = since();
    let before = launches();
    let (exit, mut ran, hex) = RLaunch::plain(HOLD)
        .during(|ws, _| async move {
            wait_for(&ws, "running").await;
            tokio::task::block_in_place(|| {
                let hex = running(&before);
                assert_eq!(
                    state(&hex).get("cgroup").map(String::as_str),
                    Some("present")
                );
                observe(&["restart", caller().aud.name()]);
                hex
            })
        })
        .await;
    eprintln!("the launch across the restart ended {exit:?}");
    ran.invocation = Some(hex);
    ran.assert_gone();
    let said = journal(runner_unit(), &from);
    let warned = sweep_warnings(&said);
    assert!(
        warned.is_empty(),
        "the sweep after the restart warned:\n{said}"
    );
    let (exit, _) = RLaunch::plain("exit 0").run().await;
    assert_exit(&exit, 0);
}

fn holds(needle: &str) -> String {
    let c = caller();
    observe(&["holds", c.aud.name(), &c.uid.to_string(), needle])
}

/// A person's own forge token reaches their tool's slot; an agent's tool gets none, since the
/// kernel signs no credential for an agent.
fn assert_env_credential(ws: &Path) {
    let env = fs::read_to_string(ws.join("env")).unwrap_or_default();
    match caller().aud {
        Audience::People => assert_eq!(env.trim(), own_token(), "the tool has its credential"),
        Audience::Agents => assert_eq!(env.trim(), "", "an agent's tool got a credential"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn an_env_credential_never_reaches_the_persistent_state_tree() {
    let c = caller();
    let (exit, ran, held) = RLaunch::shape(ENV_ENTRY, "hold.env", &[])
        .held(|ws, _| {
            assert_env_credential(ws);
            holds(&own_token())
        })
        .await;
    assert_stopped(&exit);
    let state = format!("/var/lib/maknae-tool-run/{}/{}/", c.aud.name(), c.uid);
    let on_disk: Vec<&str> = held.lines().filter(|l| l.starts_with(&state)).collect();
    if c.aud == Audience::People {
        assert!(
            held.lines().any(|l| l.starts_with("/run/maknae-tool-run/")),
            "the credential is not found even on tmpfs, so the search proves nothing: {held}"
        );
    }
    assert!(
        on_disk.is_empty(),
        "the credential is on persistent disk: {on_disk:?}"
    );
    ran.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn an_env_credential_is_in_no_tree_once_the_restarted_runner_has_swept() {
    let c = caller();
    let before = launches();
    let (exit, mut ran, (hex, held)) = RLaunch::shape(ENV_ENTRY, "hold.env", &[])
        .during(|ws, _| async move {
            wait_for(&ws, "running").await;
            tokio::task::block_in_place(|| {
                let hex = running(&before);
                assert_env_credential(&ws);
                let held = holds(&own_token());
                observe(&["restart", caller().aud.name()]);
                (hex, held)
            })
        })
        .await;
    eprintln!("the launch across the restart ended {exit:?}");
    if c.aud == Audience::People {
        assert!(
            held.lines().any(|l| l.contains("/runroot/")),
            "the runroot holds no record of the credential, so the search proves nothing: {held}"
        );
    }
    ran.invocation = Some(hex);
    ran.assert_gone();
    let left = holds(&own_token());
    assert_eq!(left.trim(), "", "the credential outlived the sweep: {left}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed kernel and runner; run through installed_live.sh rootful-run"]
async fn a_file_credential_and_an_input_are_the_callers_tools_alone() {
    let c = caller();
    let (exit, ran, (dir, listed)) = RLaunch::shape(FILE_ENTRY, "hold.file", &[("body", INPUT)])
        .held(|_, hex| {
            let dir = launch_dir(hex);
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
            let listed = observe(&["ls", dir.to_str().unwrap()]);
            assert_eq!(mode, 0o711, "{listed}");
            assert!(
                fs::read_dir(&dir).is_err(),
                "the caller can list {}",
                dir.display()
            );
            (dir, listed)
        })
        .await;
    assert_stopped(&exit);
    let cred = ran.out("cred");
    match c.aud {
        Audience::People => assert!(cred.contains(&own_token()), "{}", ran.out("cred.err")),
        Audience::Agents => assert!(
            !cred.contains(&own_token()),
            "an agent's tool got a credential"
        ),
    }
    assert_eq!(ran.out("body"), INPUT);
    let mut files = Vec::new();
    let mut under = dir.clone();
    for line in listed.lines() {
        if let Some(header) = line.strip_suffix(':') {
            under = PathBuf::from(header);
        } else if line.starts_with('-') {
            let cols: Vec<&str> = line.split_whitespace().collect();
            files.push((
                cols[0].to_owned(),
                cols[2].to_owned(),
                under.join(cols[cols.len() - 1]),
            ));
        }
    }
    let owned: Vec<_> = files
        .iter()
        .filter(|(_, owner, _)| *owner == c.uid.to_string())
        .collect();
    assert!(
        !owned.is_empty(),
        "no file in {} was the caller's: {listed}",
        dir.display()
    );
    for (mode, _, path) in &owned {
        assert_eq!(
            mode.trim_end_matches(['.', '+']),
            "-r--------",
            "{}: {listed}",
            path.display()
        );
    }
    ran.assert_gone();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "holds MAKNAE_845_HOLD launches open, for timing the runner's start sweep"]
async fn held_launches_for_the_sweep_timing() {
    let Ok(n) = std::env::var("MAKNAE_845_HOLD") else {
        return;
    };
    let n: usize = n.parse().unwrap();
    let held: Vec<_> = (0..n)
        .map(|_| tokio::spawn(RLaunch::proxied("exec sleep 600").run()))
        .collect();
    println!("HELD {}", held.len());
    for h in held {
        let _ = h.await;
    }
}

/// Stores the person's own forge token for `FORGE`, as `maknae forge login` would, so the
/// kernel's ask for it has an answer (`MAKNAE_845_STORE_TOKEN=put`), or removes it (`delete`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by installed_live.sh rootful-up and rootful-down, as the person"]
async fn serve_store_the_persons_forge_token() {
    let Ok(what) = std::env::var("MAKNAE_845_STORE_TOKEN") else {
        return;
    };
    maknae_crypto::init().unwrap();
    let login = person_login();
    let keys = &login.keys;
    let path = keys.forge_path(FORGE).unwrap();
    match what.as_str() {
        "put" => {
            let token = maknae_vault::user_token(maknae_io::Zeroizing::new(own_token())).unwrap();
            keys.api
                .write_wrapped(
                    &keys.token,
                    &keys.kv_mount,
                    &path,
                    maknae_vault::FORGE_TOKEN_FIELD,
                    &token,
                    maknae_vault::USER_KEY_WRAP_TTL,
                )
                .await
                .unwrap();
        }
        "delete" => keys
            .api
            .delete_metadata(&keys.token, &keys.kv_mount, &path)
            .await
            .unwrap(),
        other => panic!("MAKNAE_845_STORE_TOKEN is {other:?}, not put or delete"),
    }
}

/// Submits the agent's task, as the person, for the agents suite to claim.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by installed_live.sh rootful-run, as the person"]
async fn serve_submit_the_agents_task() {
    let Ok(agent) = std::env::var("MAKNAE_845_SUBMIT_FOR") else {
        return;
    };
    maknae_crypto::init().unwrap();
    let login = person_login();
    let keys = &login.keys;
    let seal_key =
        maknae_seal::SealPublicKey::from_bytes(&maknae_vault::read_seal_pub().unwrap()).unwrap();
    let sealed = maknae_loop::keys::sealed_forge_token(
        &maknae_loop::keys::ForgeTokenTarget {
            kv_mount: &keys.kv_mount,
            user_prefix: &keys.user_prefix,
            username: &keys.username,
            server: FORGE,
        },
        &seal_key,
        |path| async move {
            keys.api
                .read_wrapped(
                    &keys.token,
                    &keys.kv_mount,
                    &path,
                    maknae_vault::USER_KEY_WRAP_TTL,
                )
                .await
        },
    )
    .await
    .unwrap_or_else(|e| panic!("the forge token for {FORGE} could not be sealed: {e:?}"));
    let plane = person_plane().await;
    let view = plane
        .tasker()
        .submit(
            &AgentId::parse(&agent).unwrap(),
            SecretText::new("installed-live-845: hold for the rootful suite"),
            vec![base_binding()],
            ForgeTokens::new(vec![sealed]).unwrap(),
        )
        .await
        .unwrap();
    println!("SUBMITTED {:?}", view.task);
}

/// Writes the rig's configuration for `installed_live.sh rootful-up` to install.
#[test]
#[ignore = "run by installed_live.sh rootful-up"]
fn serve_write_the_rig_config() {
    let Some(dir) = std::env::var_os("MAKNAE_845_CONFIG_OUT") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let tools = TOOLS
        .replace("@IMAGE@", &input("MAKNAE_845_IMAGE"))
        .replace("@REGISTRY@", &input("MAKNAE_845_REGISTRY"));
    fs::write(dir.join("tools.yaml"), tools).unwrap();
    fs::write(dir.join("sh.yaml"), GRAMMAR).unwrap();
    fs::write(dir.join("forges.yaml"), FORGES).unwrap();
    fs::write(dir.join("grants"), GRANTS.join("\n") + "\n").unwrap();
    fs::write(
        dir.join("minting-api.yaml"),
        MINTING_API.replace("@API@", &input("MAKNAE_845_FORGE_API")),
    )
    .unwrap();
    fs::write(dir.join("forge-repo.json"), FORGE_REPO).unwrap();
    fs::write(dir.join("forge-stand-in.py"), FORGE_STAND_IN).unwrap();
    fs::write(dir.join("forge-base"), BASE).unwrap();
}

#[test]
fn the_rigs_tools_and_grammar_load_with_every_entry_and_shape_enabled() {
    let grammar = maknae_config::Grammar::parse("sh", GRAMMAR).unwrap();
    assert_eq!(grammar.disabled, Vec::<(String, String)>::new());
    assert_eq!(
        grammar
            .shapes
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["hold.env", "hold.file"]
    );
    let mut set = maknae_config::GrammarSet::empty();
    set.grammars.insert("sh".into(), grammar);
    let tools = TOOLS
        .replace(
            "@IMAGE@",
            "192.0.2.7:5000/t845/curl@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .replace("@REGISTRY@", "192.0.2.7:5000");
    let catalog = maknae_config::ToolsCatalog::parse_with(&tools, &set).unwrap();
    assert_eq!(catalog.disabled(), &[]);
    let mut names: Vec<&str> = catalog.entries().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [OPEN, ENV_ENTRY, EPHEMERAL, FILE_ENTRY, SMALL, PROXIED, VOLUME]
    );
    let doc = maknae_config::load_str(FORGES).unwrap();
    let maknae_config::Value::Map(top) = &doc else {
        panic!("{FORGES}");
    };
    let section = top.iter().find(|(k, _)| k == "forges").map(|(_, v)| v);
    let forges = maknae_config::forges_from_section(section).unwrap();
    assert_eq!(forges.len(), 1);
    for grant in GRANTS {
        let entry = grant
            .strip_prefix("Tool(")
            .and_then(|g| g.split(' ').next())
            .unwrap();
        assert!(catalog.entry(entry).is_some(), "{grant} names no entry");
    }
}

/// Opens the seal the person's client made, as the Egress Daemon does, and answers the token
/// Vault would unwrap to.
struct StandInOpener {
    key: maknae_seal::SealPrivateKey,
    wrapping: &'static str,
    token: String,
}

impl maknae_deputy::unseal::ForgeOpener for StandInOpener {
    async fn open(
        &self,
        sealed: &[u8],
        req: &maknae_deputy::unseal::ForgeOpenRequest<'_>,
    ) -> Result<MaknaeSecret, maknae_deputy::unseal::OpenFailure> {
        let opened = maknae_deputy::unseal::open_forge_seal(&self.key, sealed, req)?;
        assert_eq!(&opened[..], self.wrapping.as_bytes());
        Ok(maknae_vault::user_token(maknae_io::Zeroizing::new(self.token.clone())).unwrap())
    }
}

/// The rig's stand-in, run on loopback without TLS; its port is the one it prints.
fn forge_stand_in(dir: &Path, token: &str) -> (std::process::Child, u16) {
    for (name, body) in [
        ("forge-stand-in.py", FORGE_STAND_IN),
        ("forge-repo.json", FORGE_REPO),
        ("token", token),
    ] {
        fs::write(dir.join(name), body).unwrap();
    }
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(dir.join("forge-stand-in.py"))
        .args(["127.0.0.1", "0"])
        .arg(dir.join("token"))
        .arg(dir.join("forge-repo.json"))
        .arg(BASE)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3 runs the stand-in");
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let port = line
        .trim()
        .strip_prefix("LISTENING ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the stand-in printed {line:?}"));
    (child, port)
}

/// One tasker reach frame for the agent's task, sealed by the person's client code and observed
/// by the Egress Daemon's driver against the stand-in, the opened token being `opened_to`.
async fn intake_reach(port: u16, opened_to: &str) -> maknae_proto::ReachReply {
    let (username, prefix, kv) = ("t845person", "maknae/users", "maknae-kv");
    let wrapping = "hvs.sentinel-845-wrapping";
    let key = maknae_seal::SealPrivateKey::generate().unwrap();
    let sealed = maknae_loop::keys::sealed_forge_token(
        &maknae_loop::keys::ForgeTokenTarget {
            kv_mount: kv,
            user_prefix: prefix,
            username,
            server: FORGE,
        },
        key.public_key(),
        |path| async move {
            Ok(maknae_vault::WrappedSecret {
                token: maknae_vault::user_token(maknae_io::Zeroizing::new(wrapping.into()))
                    .unwrap(),
                ttl: maknae_vault::USER_KEY_WRAP_TTL,
                creation_path: format!("{kv}/data/{path}"),
                creation_time: "2026-12-22T00:00:00Z".into(),
            })
        },
    )
    .await
    .unwrap();
    let (server, nonce, sealed) = sealed.into_parts();
    let sub = maknae_vault::forge_token_subpath(&server).unwrap();
    let req = maknae_proto::ReachRequest::new(
        server,
        "github".into(),
        20_000,
        maknae_proto::ReachSide::Tasker {
            tasker: username.into(),
            expected_path: maknae_config::user_key_path(prefix, username, sub.as_str()).unwrap(),
            key_field: maknae_vault::FORGE_TOKEN_FIELD.into(),
            nonce,
            sealed,
        },
        vec![maknae_proto::RepoAsk {
            base: BASE.into(),
            change: None,
            head: None,
        }],
        maknae_proto::desired::WorkScope {
            uid: maknae_io::effective_uid(),
            agent: None,
            task: None,
            since: 0,
        },
    )
    .unwrap();
    let minting = maknae_config::minting_from_document(
        &maknae_config::load_str(&format!(
            "apis:\n{}",
            MINTING_API.replace("@API@", &format!("127.0.0.1:{port}"))
        ))
        .unwrap(),
    )
    .unwrap();
    let bounds = maknae_config::EgressBounds {
        call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
        kv_mount: kv.into(),
        user_prefix: prefix.into(),
        agent_prefix: None,
        vault_url: "https://vault.example:8200".into(),
    };
    let cfg = maknae_deputy::reach::admit::ReachConfig {
        file: Some(&minting),
        minter_ready: false,
        bounds: &bounds,
    };
    let opener = StandInOpener {
        key,
        wrapping,
        token: opened_to.into(),
    };
    let github = maknae_deputy::mint::github::GithubClient::loopback_for_tests(&format!(
        "http://127.0.0.1:{port}"
    ));
    let mut journal = |_: &str| {};
    let mut deps = maknae_deputy::reach::drive::ReachDeps {
        signer: &maknae_deputy::mint::signer::FakeSigner::signing(b"unused"),
        opener: &opener,
        github: &github,
        gate: &maknae_deputy::reach::drive::ReachGate::new(),
        clock: &|| None,
        journal: &mut journal,
    };
    maknae_deputy::reach::drive::reach(&req, &cfg, &mut deps).await
}

#[tokio::test]
async fn the_rigs_forge_stand_in_answers_intakes_reach_check_for_the_agents_task() {
    maknae_crypto::init().unwrap();
    let doc = maknae_config::load_str(FORGES).unwrap();
    let maknae_config::Value::Map(top) = &doc else {
        panic!("{FORGES}");
    };
    let section = top.iter().find(|(k, _)| k == "forges").map(|(_, v)| v);
    let forges = maknae_config::forges_from_section(section).unwrap();
    let forge = forges
        .iter()
        .find(|f| f.host == FORGE)
        .expect("the rig's forge is FORGE");
    assert!(
        maknae_forge::forge(forge.provider).reach().is_some(),
        "intake observes the tasker's reach on the rig's forge"
    );
    let dir = tempfile::tempdir().unwrap();
    let token = "sentinel-845-0123456789abcdef";
    let (mut stand_in, port) = forge_stand_in(dir.path(), token);
    let reached = intake_reach(port, token).await;
    let refused = intake_reach(port, "sentinel-845-not-the-token").await;
    stand_in.kill().unwrap();
    stand_in.wait().unwrap();
    let maknae_proto::ReachReply::Observed(seen) = &reached else {
        panic!("{reached:?}");
    };
    let [base] = seen.as_slice() else {
        panic!("{seen:?}");
    };
    assert!(
        base.base().contains(maknae_proto::ForgeOp::Read) && base.covered(),
        "{base:?}"
    );
    assert!(
        !matches!(refused, maknae_proto::ReachReply::Observed(_)),
        "another bearer is answered: {refused:?}"
    );
}
