//! #566: maknae-proxy end to end on an enrolled Linux host under enforcing SELinux, with the
//! packaged `maknaed` and `maknae-proxy` units running. Run as root through `sudo` by an
//! operator who has run `maknae login`:
//!
//! `sudo target/debug/deps/e2e_linux-<hash> --ignored --nocapture`
//!
//! The host must carry the `e2e-566-proxy` entry in `/etc/maknae/tools.yaml`, with
//! `network: { via: maknae-proxy, sites: [example.com] }` and command `curl` served by an
//! enabled `curl` grammar whose one shape is `fetch`, and the operator's role must hold
//! `Tool(e2e-566-proxy curl:fetch)`. The identity comes from a real `ToolInvoke` the
//! operator sends `maknaed`; the test re-runs itself as the operator to send it.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use maknae_config::{
    load_config, transport_from_section, SectionSpec, TransportConfig, TRANSPORT_SECTION,
};
use maknae_proto::{
    class_of, decode_response, encode_request_zeroizing, read_frame_of_class, write_frame,
    FrameCaps, FrameClass, Payload, ProxyIdentityHex, Request, RespResult, ToolCall, Verb,
    ATTEMPT_REQUEST_MAX, CONTROL_REQUEST_MAX, PROTOCOL_VERSION,
};
use maknae_vault::{load_ca_pin, PlaneClient, PlaneConnector, TrustBundle, VAULT_SECTION};

const TEST: &str = "a_proxied_invocation_reaches_its_site_and_nothing_else";
const ROLE: &str = "MAKNAE_E2E_ROLE";
const MARK: &str = "MAKNAE_E2E_IDENTITY=";
const ENTRY: &str = "e2e-566-proxy";
const SITE: &str = "example.com";
const OFF_SITE: &str = "example.org";
const TRAIL: &str = "/var/log/maknae/audit.jsonl";
const PROXY_YAML: &str = "/etc/maknae/proxy.yaml";
const NOBODY: &str = "nobody";
const CHILD_STDOUT_MAX: usize = 8192;

#[test]
#[ignore = "needs root on an enrolled Linux host with the packaged units; see the file header"]
fn a_proxied_invocation_reaches_its_site_and_nothing_else() {
    match std::env::var(ROLE).as_deref() {
        Ok("mint") => mint_as_operator(),
        _ => run_as_root(),
    }
}

fn run_as_root() {
    assert!(nix::unistd::geteuid().is_root(), "run through sudo");
    let operator = std::env::var("SUDO_USER").expect("SUDO_USER names the logged-in operator");
    assert_eq!(output("/usr/sbin/getenforce", &[]).trim(), "Enforcing");
    assert_eq!(
        output(
            "/usr/bin/systemctl",
            &["is-active", "maknaed", "maknae-proxy"]
        ),
        "active\nactive\n"
    );
    let port = listen_port();
    let since = (
        output("/usr/bin/date", &["+%x"]).trim().to_owned(),
        output("/usr/bin/date", &["+%H:%M:%S"]).trim().to_owned(),
    );
    let offset = std::fs::metadata(TRAIL).unwrap().len();

    let identity = minted_identity(&operator);

    let permitted = curl(&operator, port, &identity, SITE);
    assert_eq!(permitted, "200 200", "the operator reaches its site");
    let other_uid = curl(NOBODY, port, &identity, SITE);
    assert_eq!(other_uid, "000 403", "another uid is refused");
    let off_site = curl(&operator, port, &identity, OFF_SITE);
    assert_eq!(off_site, "000 403", "a host that is not a site is refused");

    let (trail, records) = trail_after(offset, Duration::from_secs(20));
    let admitted: Vec<_> = records
        .iter()
        .filter(|r| r.action == "proxy.connection.admitted" && r.host == SITE)
        .collect();
    assert_eq!(admitted.len(), 1, "{records:#?}");
    let invocation = admitted[0].invocation.clone().expect("an invocation");
    let decided: Vec<_> = records
        .iter()
        .filter(|r| r.action == "tool.invoke")
        .map(|r| (r.result.as_str(), r.object.as_deref()))
        .collect();
    assert_eq!(
        decided,
        [("permit", Some(invocation.as_str()))],
        "{records:#?}"
    );
    let closed: Vec<_> = records
        .iter()
        .filter(|r| r.action == "proxy.connection.closed")
        .collect();
    assert_eq!(closed.len(), 1, "{records:#?}");
    assert_eq!(closed[0].invocation.as_ref(), Some(&invocation));
    assert!(closed[0].bytes_down > 0, "{records:#?}");
    let refused: Vec<_> = records
        .iter()
        .filter(|r| r.action == "proxy.connection.refused")
        .map(|r| (r.host.as_str(), r.stage.as_deref()))
        .collect();
    assert_eq!(
        refused,
        [(SITE, Some("peer")), (OFF_SITE, Some("site"))],
        "{records:#?}"
    );
    let hex = identity.as_str();
    assert!(!trail.contains(hex), "the trail carries the identity");
    let upper = maknae_io::Zeroizing::new(hex.to_ascii_uppercase());
    assert!(!trail.contains(upper.as_str()));

    no_maknae_avc(&since);
}

/// Fails unless `ausearch` ran cleanly: no match at all, or matches none of which names a
/// maknae type. Any other exit or diagnostic (a bad `-ts`, an unreadable log) fails.
fn no_maknae_avc(since: &(String, String)) {
    let avc = Command::new("/usr/sbin/ausearch")
        .args(["-m", "AVC,USER_AVC", "-ts", &since.0, &since.1])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&avc.stderr);
    match (avc.status.code(), stderr.trim()) {
        (Some(1), "<no matches>") => {}
        (Some(0), "") => {
            let denials = String::from_utf8_lossy(&avc.stdout);
            let ours: Vec<_> = denials.lines().filter(|l| l.contains("maknae")).collect();
            assert!(ours.is_empty(), "AVC denials for maknae types: {ours:#?}");
        }
        (code, stderr) => panic!("ausearch did not run cleanly: exit {code:?}: {stderr}"),
    }
}

/// The first `127.0.0.1:<port>` in the installed `listen` list.
fn listen_port() -> u16 {
    let text = std::fs::read_to_string(PROXY_YAML).unwrap();
    text.lines()
        .find_map(|l| l.split("\"127.0.0.1:").nth(1))
        .and_then(|rest| rest.split('"').next())
        .and_then(|p| p.parse().ok())
        .expect("proxy.yaml listens on 127.0.0.1")
}

fn output(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// This test, re-run as `operator`, prints the identity `maknaed` minted for it.
fn minted_identity(operator: &str) -> ProxyIdentityHex {
    let home = nix::unistd::User::from_name(operator)
        .unwrap()
        .expect("the operator has a passwd entry")
        .dir;
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new("/usr/sbin/runuser")
        .args(["-u", operator, "--", "/usr/bin/env"])
        .arg(format!("{ROLE}=mint"))
        .arg(format!("HOME={}", home.display()))
        .arg(exe)
        .args([TEST, "--exact", "--ignored", "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdout = maknae_io::Zeroizing::new(vec![0u8; CHILD_STDOUT_MAX]);
    let mut pipe = child.stdout.take().unwrap();
    let mut filled = 0;
    loop {
        let n = pipe.read(&mut stdout[filled..]).unwrap();
        if n == 0 {
            break;
        }
        filled += n;
        assert!(
            filled < CHILD_STDOUT_MAX,
            "the child wrote more than expected"
        );
    }
    assert!(
        child.wait().unwrap().success(),
        "the operator's mint failed"
    );
    let text = std::str::from_utf8(&stdout[..filled]).unwrap();
    let hex = text
        .lines()
        .find_map(|l| l.strip_prefix(MARK))
        .expect("the child printed an identity");
    let mut copy = maknae_io::Zeroizing::new(String::with_capacity(hex.len()));
    copy.push_str(hex);
    match ProxyIdentityHex::new(copy) {
        Ok(identity) => identity,
        Err(_) => panic!("the child's identity line is not 64 lowercase hex characters"),
    }
}

/// `http_code http_connect` for one HTTPS GET through the proxy as `user`. The identity goes
/// on curl's stdin, never its argv.
fn curl(user: &str, port: u16, identity: &ProxyIdentityHex, host: &str) -> String {
    let mut child = Command::new("/usr/sbin/runuser")
        .args(["-u", user, "--", "/usr/bin/curl", "-sS", "-o", "/dev/null"])
        .args([
            "--max-time",
            "30",
            "-w",
            "%{http_code} %{http_connect}",
            "-K",
            "-",
        ])
        .arg(format!("https://{host}/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    {
        let head = format!("proxy = \"http://127.0.0.1:{port}\"\nproxy-user = \"maknae:");
        let len = head.len() + identity.as_str().len() + 2;
        let mut config = maknae_io::Zeroizing::new(String::with_capacity(len));
        config.push_str(&head);
        config.push_str(identity.as_str());
        config.push_str("\"\n");
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(config.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout).unwrap()
}

#[derive(Debug)]
struct Record {
    action: String,
    result: String,
    object: Option<String>,
    host: String,
    stage: Option<String>,
    invocation: Option<String>,
    bytes_down: u64,
}

/// One `tool.invoke` permit, the admitted and closed records for `SITE`, and the two refusals.
fn complete(records: &[Record]) -> bool {
    let count = |action: &str| records.iter().filter(|r| r.action == action).count();
    count("tool.invoke") == 1
        && count("proxy.connection.admitted") == 1
        && count("proxy.connection.closed") == 1
        && count("proxy.connection.refused") == 2
}

/// The trail written after `offset` and its tool and connection records, once the expected set
/// is present or `bound` has passed.
fn trail_after(offset: u64, bound: Duration) -> (String, Vec<Record>) {
    let start = Instant::now();
    loop {
        let mut file = std::fs::File::open(TRAIL).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        let records: Vec<Record> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| {
                let action = v["action"].as_str()?.to_owned();
                let wanted = action == "tool.invoke" || action.starts_with("proxy.connection.");
                let c = &v["connection"];
                wanted.then(|| Record {
                    result: v["outcome"]["result"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    object: v["object"].as_str().map(str::to_owned),
                    action,
                    host: c["host"].as_str().unwrap_or_default().to_owned(),
                    stage: c["stage"].as_str().map(str::to_owned),
                    invocation: c["invocation"].as_str().map(str::to_owned),
                    bytes_down: c["bytes_down"].as_u64().unwrap_or(0),
                })
            })
            .collect();
        if complete(&records) || start.elapsed() > bound {
            return (text, records);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn mint_as_operator() {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "the mint runs as the operator"
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let identity = runtime.block_on(mint());
    let mut stdout = std::io::stdout().lock();
    let len = MARK.len() + identity.as_str().len() + 1;
    let mut line = maknae_io::Zeroizing::new(String::with_capacity(len));
    line.push_str(MARK);
    line.push_str(identity.as_str());
    line.push('\n');
    stdout.write_all(line.as_bytes()).unwrap();
    stdout.flush().unwrap();
}

async fn mint() -> ProxyIdentityHex {
    maknae_crypto::init().unwrap();
    let dir = Path::new(&std::env::var("HOME").unwrap()).join(".maknae");
    let specs = [VAULT_SECTION, TRANSPORT_SECTION, "agent"].map(|name| SectionSpec {
        name: name.into(),
        required: name == VAULT_SECTION,
    });
    let doc = load_config(&dir, &specs).unwrap();
    let transport: TransportConfig =
        transport_from_section(doc.section(TRANSPORT_SECTION)).unwrap();
    let vault = maknae_vault::vault_config_from_document(&doc).unwrap();
    let now = maknae_io::now_unix().unwrap();
    let api =
        maknae_vault::VaultApi::new(&vault.addr, &dir.join("tls").join("vault-ca.crt")).unwrap();
    let token = maknae_vault::load_user_token(&dir, api.vault_addr(), now).unwrap();
    let client = PlaneClient::for_user(&doc, &dir, token).unwrap();
    client.mint().await.unwrap();
    let ca = load_ca_pin(&dir).unwrap();
    let trust = TrustBundle::from_pins(&[&ca], maknae_vault::Crl::none()).unwrap();
    let mut stream = PlaneConnector::connect(&transport.socket_path, &client, &trust)
        .await
        .unwrap();
    let verb = Verb::ToolInvoke {
        call: ToolCall {
            entry: ENTRY.into(),
            program: Some("curl".into()),
            shape: "fetch".into(),
            slots: BTreeMap::new(),
        },
        conversation: None,
    };
    let class = class_of(&verb);
    let cap = match class {
        FrameClass::Control => CONTROL_REQUEST_MAX,
        FrameClass::Attempt | FrameClass::Prompt => ATTEMPT_REQUEST_MAX,
        FrameClass::LaunchInput => unreachable!("a request is never a launch input"),
    };
    let body = encode_request_zeroizing(
        &Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb,
        },
        cap,
    )
    .unwrap();
    write_frame(&mut stream, class, &body).await.unwrap();
    let caps = FrameCaps::responses(maknae_proto::prompt_response_cap(
        transport.prompt_max_bytes,
    ));
    let reply = tokio::time::timeout(
        Duration::from_secs(60),
        read_frame_of_class(&mut stream, class, &caps),
    )
    .await
    .unwrap()
    .unwrap();
    let response = decode_response(&reply).unwrap();
    let _ = client.shutdown().await;
    match response.result {
        RespResult::Ok(Payload::ToolPermittedProxy { identity, .. }) => identity,
        other => panic!("the tool call was not permitted through the proxy: {other:?}"),
    }
}
