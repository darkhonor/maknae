//! #566 part 4: `web_fetch` and `web_search` end to end on a Linux host, with `maknaed` running
//! as `_maknae` and `maknae-proxy` as `_maknae-proxy`. Run as root through `sudo` by the
//! enrolled operator:
//!
//! `sudo MAKNAE_E2E_CLIENT_DIR=<dir> MAKNAE_E2E_TRAIL=<audit.jsonl> target/debug/deps/e2e_web_linux-<hash> --ignored --nocapture`
//!
//! `maknaed`'s `maknae.yaml` carries this `web` section, and `maknae-proxy` listens on
//! `127.0.0.1:9797`:
//!
//! ```yaml
//! web:
//!   proxy: "127.0.0.1:9797"
//!   sites: ["127.0.0.1:18568"]
//!   max_bytes: 65536
//!   timeout_ms: 15000
//!   search: { engine: searxng, url: "https://127.0.0.1:18569" }
//! ```
//!
//! The operator holds `web.fetch` and `web.search`. `MAKNAE_E2E_CLIENT_DIR` is the operator's
//! CLI config dir, with the operator's Vault token in its `token` file. The test serves the
//! fixture site on `127.0.0.1:18568` over plain http, so no CA is involved. Nothing listens on
//! the search engine's address: only the identity minted for it is used. The calls run as the
//! operator's uid, not in `maknae_agentd_t`.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use maknae_config::{
    load_config, transport_from_section, SectionSpec, TransportConfig, TRANSPORT_SECTION,
};
use maknae_io::{MaknaeSecret, Zeroizing};
use maknae_loop::web::{self, ListenerCheck, WebKind, WebPermitted};
use maknae_proto::{
    class_of, decode_response, encode_request_zeroizing, read_frame_of_class, write_frame,
    FrameCaps, FrameClass, Payload, ProtoErrCode, Request, RespResult, SecretText, Verb,
    ATTEMPT_REQUEST_MAX, CONTROL_REQUEST_MAX, PROTOCOL_VERSION,
};
use maknae_vault::{load_ca_pin, PlaneClient, PlaneConnector, TrustBundle, VAULT_SECTION};

const TEST: &str = "a_web_call_reaches_its_listed_site_through_the_proxy_and_nothing_else";
const ROLE: &str = "MAKNAE_E2E_ROLE";
const CLIENT_DIR: &str = "MAKNAE_E2E_CLIENT_DIR";
const TRAIL: &str = "MAKNAE_E2E_TRAIL";
const MARK: &str = "MAKNAE_E2E_IDENTITY=";
const PROXY: &str = "127.0.0.1:9797";
const FIXTURE: &str = "127.0.0.1:18568";
const SEARCH: &str = "https://127.0.0.1:18569/search?";
const PAGE: &str = "/sentinel-566p4-page";
const REDIRECT: &str = "/sentinel-566p4-redirect";
const TARGET: &str = "/sentinel-566p4-target";
const BODY: &str = "sentinel-566p4-body";
const QUERY: &str = "sentinel-566p4-query";
const UNLISTED: &str = "https://unlisted-566p4.example/";
const CHILD_STDOUT_MAX: usize = 16384;

#[test]
#[ignore = "needs root on a Linux host running maknaed and maknae-proxy; see the file header"]
fn a_web_call_reaches_its_listed_site_through_the_proxy_and_nothing_else() {
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client_as_operator(),
        _ => run_as_root(),
    }
}

fn run_as_root() {
    assert!(nix::unistd::geteuid().is_root(), "run through sudo");
    let operator = std::env::var("SUDO_USER").expect("SUDO_USER names the operator");
    let trail_path = PathBuf::from(std::env::var(TRAIL).expect("MAKNAE_E2E_TRAIL"));
    let client_dir = std::env::var(CLIENT_DIR).expect("MAKNAE_E2E_CLIENT_DIR");
    let offset = std::fs::metadata(&trail_path).unwrap().len();
    let seen = serve_fixture();

    let identities = run_client(&operator, &client_dir);
    assert_eq!(identities.len(), 4, "one identity per permitted call");

    assert_eq!(
        *seen.lock().unwrap(),
        [
            format!("GET {PAGE} HTTP/1.1"),
            format!("GET {PAGE} HTTP/1.1"),
            format!("GET {REDIRECT} HTTP/1.1"),
        ],
        "the fixture saw the two page fetches and the redirect, not its target"
    );

    let (trail, records) = trail_after(&trail_path, offset, Duration::from_secs(20));
    let web: Vec<_> = records
        .iter()
        .filter(|r| r.action.starts_with("web."))
        .map(|r| (r.action.as_str(), r.result.as_str(), r.stage.as_deref()))
        .collect();
    assert_eq!(
        web,
        [
            ("web.fetch", "permit", None),
            ("web.fetch", "permit", None),
            ("web.fetch", "deny", Some("site")),
            ("web.search", "permit", None),
            ("web.fetch", "permit", None),
        ],
        "{records:#?}"
    );
    let unlisted: Vec<_> = records
        .iter()
        .filter(|r| r.action == "web.fetch" && r.result == "deny")
        .filter_map(|r| r.object.as_deref())
        .collect();
    assert_eq!(unlisted, ["unlisted-566p4.example:443"], "{records:#?}");
    let invocation = |action: &str| -> Vec<String> {
        records
            .iter()
            .filter(|r| r.action == action && r.result == "permit")
            .filter_map(|r| r.invocation.clone())
            .collect()
    };
    let (fetches, searches) = (invocation("web.fetch"), invocation("web.search"));
    assert_eq!((fetches.len(), searches.len()), (3, 1), "{records:#?}");

    let connections = |status: &str| -> Vec<(String, String, Option<String>)> {
        records
            .iter()
            .filter(|r| r.action == format!("proxy.connection.{status}"))
            .map(|r| {
                (
                    r.object.clone().unwrap_or_default(),
                    r.invocation.clone().unwrap_or_default(),
                    r.stage.clone(),
                )
            })
            .collect()
    };
    let expected: Vec<_> = fetches
        .iter()
        .map(|i| (FIXTURE.to_owned(), i.clone(), None))
        .collect();
    assert_eq!(connections("admitted"), expected, "{records:#?}");
    assert_eq!(connections("closed"), expected, "{records:#?}");
    assert_eq!(
        connections("refused"),
        [(
            FIXTURE.to_owned(),
            searches[0].clone(),
            Some("site".to_owned())
        )],
        "the search identity is refused at the fetch site: {records:#?}"
    );

    for id in &identities {
        let upper = Zeroizing::new(id.to_ascii_uppercase());
        assert!(
            !trail.contains(id.as_str()) && !trail.contains(upper.as_str()),
            "the trail carries an identity"
        );
    }
    assert!(
        !trail.contains("sentinel-566p4"),
        "the trail carries a path or query"
    );
}

/// The fixture site: the page, a 302 to a target it never expects to see, and the request line
/// of everything it was asked.
fn serve_fixture() -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind(FIXTURE).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let line = line.trim_end().to_owned();
            let mut header = String::new();
            while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                header.clear();
            }
            let reply = if line == format!("GET {PAGE} HTTP/1.1") {
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
                    BODY.len()
                )
            } else if line == format!("GET {REDIRECT} HTTP/1.1") {
                format!(
                    "HTTP/1.1 302 Found\r\nlocation: http://{FIXTURE}{TARGET}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
            } else {
                "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into()
            };
            log.lock().unwrap().push(line);
            let _ = conn.write_all(reply.as_bytes());
        }
    });
    seen
}

/// This test, re-run as `operator`; its report goes to stdout, and the identities it was
/// minted are returned.
fn run_client(operator: &str, client_dir: &str) -> Vec<Zeroizing<String>> {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new("/usr/sbin/runuser")
        .args(["-u", operator, "--", "/usr/bin/env"])
        .arg(format!("{ROLE}=client"))
        .arg(format!("{CLIENT_DIR}={client_dir}"))
        .arg(exe)
        .args([TEST, "--exact", "--ignored", "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdout = Zeroizing::new(vec![0u8; CHILD_STDOUT_MAX]);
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
    let ok = child.wait().unwrap().success();
    let text = std::str::from_utf8(&stdout[..filled]).unwrap();
    let mut identities = Vec::new();
    for line in text.lines() {
        match line.strip_prefix(MARK) {
            Some(hex) => {
                let mut copy = Zeroizing::new(String::with_capacity(hex.len()));
                copy.push_str(hex);
                identities.push(copy);
            }
            None if line.starts_with("client: ") => println!("{line}"),
            None => {}
        }
    }
    assert!(ok, "the operator's calls failed");
    identities
}

fn client_as_operator() {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "the calls run as the operator"
    );
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(client());
}

async fn client() {
    maknae_crypto::init().unwrap();
    let plane = Plane::open(Path::new(&std::env::var(CLIENT_DIR).unwrap())).await;
    let stop = AtomicBool::new(false);
    let fixture = |path: &str| format!("http://{FIXTURE}{path}");

    let permit = plane
        .web(fetch(&fixture(PAGE)))
        .await
        .expect("a fetch of the listed site is permitted");
    assert_eq!(permit.proxy, PROXY.parse::<SocketAddr>().unwrap());
    assert_eq!(permit.url.expose(), fixture(PAGE));
    let page = web::fetch(&permit, &filter(&permit), &stop).await.unwrap();
    report(&format!(
        "web_fetch {PAGE}: WebPermitted, then {} {} {:?}",
        page.status, page.content_type, page.body
    ));
    assert_eq!(
        (page.status, page.content_type.as_str(), page.body.as_str()),
        (200, "text/plain", BODY)
    );

    let permit = plane.web(fetch(&fixture(PAGE))).await.unwrap();
    let text = web::answer(permit, WebKind::Fetch, &ListenerCheck::HOST, &stop)
        .await
        .unwrap();
    report(&format!(
        "web_fetch {PAGE} through answer and the listener check: {:?}",
        text.as_str()
    ));
    assert_eq!(
        text.as_str(),
        format!("<untrusted-web-content host=\"127.0.0.1\">\n{BODY}\n</untrusted-web-content>")
    );

    let refused = plane.web(fetch(UNLISTED)).await.err();
    report(&format!("web_fetch {UNLISTED}: refused {refused:?}"));
    assert_eq!(refused, Some(ProtoErrCode::Unauthorized));

    let search = plane.web(search(QUERY)).await.unwrap();
    assert!(search.url.expose().starts_with(SEARCH));
    let reused = WebPermitted {
        identity: search.identity,
        proxy: search.proxy,
        url: SecretText::new(fixture(PAGE)),
        max_bytes: search.max_bytes,
        deadline_ms: search.deadline_ms,
    };
    let got = web::fetch(&reused, &filter(&reused), &stop).await;
    report(&format!(
        "web_search's identity sent to {FIXTURE}{PAGE}: {got:?}"
    ));
    assert!(matches!(got, Ok(ref f) if f.status == 403), "{got:?}");

    let permit = plane.web(fetch(&fixture(REDIRECT))).await.unwrap();
    let moved = web::fetch(&permit, &filter(&permit), &stop).await.unwrap();
    report(&format!(
        "web_fetch {REDIRECT}: {} location {:?}",
        moved.status, moved.location
    ));
    assert_eq!(moved.status, 302);
    assert_eq!(moved.location, Some(fixture(TARGET)));

    plane.close().await;
}

fn report(line: &str) {
    println!("client: {line}");
}

fn filter(permit: &WebPermitted) -> maknae_io::ValueFilter {
    web::identity_filter(&permit.identity).unwrap()
}

fn fetch(url: &str) -> Verb {
    Verb::WebFetch {
        url: SecretText::new(url),
        conversation: None,
    }
}

fn search(query: &str) -> Verb {
    Verb::WebSearch {
        query: SecretText::new(query),
        conversation: None,
    }
}

struct Plane {
    client: PlaneClient,
    trust: Arc<TrustBundle>,
    transport: TransportConfig,
}

impl Plane {
    async fn open(dir: &Path) -> Self {
        let specs = [VAULT_SECTION, TRANSPORT_SECTION, "agent"].map(|name| SectionSpec {
            name: name.into(),
            required: name == VAULT_SECTION,
        });
        let doc = load_config(dir, &specs).unwrap();
        let transport = transport_from_section(doc.section(TRANSPORT_SECTION)).unwrap();
        let mut raw = Zeroizing::new(std::fs::read_to_string(dir.join("token")).unwrap());
        let trimmed = Zeroizing::new(raw.trim().to_owned());
        raw.clear();
        let token = MaknaeSecret::vault_token(trimmed).unwrap();
        let client = PlaneClient::for_user(&doc, dir, token).unwrap();
        client.mint().await.unwrap();
        let ca = load_ca_pin(dir).unwrap();
        let trust = TrustBundle::from_pins(&[&ca], maknae_vault::Crl::none()).unwrap();
        Plane {
            client,
            trust,
            transport,
        }
    }

    /// The kernel's answer to one web verb: its grant, or the refusal's code. Each grant's
    /// identity is written to stdout for the parent's trail check.
    async fn web(&self, verb: Verb) -> Result<WebPermitted, ProtoErrCode> {
        let mut stream =
            PlaneConnector::connect(&self.transport.socket_path, &self.client, &self.trust)
                .await
                .unwrap();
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
            self.transport.prompt_max_bytes,
        ));
        let reply = tokio::time::timeout(
            Duration::from_secs(60),
            read_frame_of_class(&mut stream, class, &caps),
        )
        .await
        .unwrap()
        .unwrap();
        match decode_response(&reply).unwrap().result {
            RespResult::Ok(Payload::WebPermitted {
                identity,
                proxy,
                url,
                max_bytes,
                deadline_ms,
            }) => {
                let mut stdout = std::io::stdout().lock();
                let mut line = Zeroizing::new(String::with_capacity(MARK.len() + 65));
                line.push_str(MARK);
                line.push_str(identity.as_str());
                line.push('\n');
                stdout.write_all(line.as_bytes()).unwrap();
                stdout.flush().unwrap();
                Ok(WebPermitted {
                    identity,
                    proxy,
                    url,
                    max_bytes,
                    deadline_ms,
                })
            }
            RespResult::Err(e) => Err(e.code),
            RespResult::Ok(other) => panic!("not a web reply: {other:?}"),
        }
    }

    async fn close(self) {
        let _ = self.client.shutdown().await;
    }
}

#[derive(Debug)]
struct Record {
    action: String,
    result: String,
    object: Option<String>,
    stage: Option<String>,
    invocation: Option<String>,
}

/// Five web records and seven connection records: three admitted, three closed, one refused.
fn complete(records: &[Record]) -> bool {
    let count = |p: &str| records.iter().filter(|r| r.action.starts_with(p)).count();
    count("web.") == 5 && count("proxy.connection.") == 7
}

/// The trail written after `offset` and its web and connection records, once the expected set
/// is present or `bound` has passed.
fn trail_after(path: &Path, offset: u64, bound: Duration) -> (String, Vec<Record>) {
    let start = Instant::now();
    loop {
        let mut file = std::fs::File::open(path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        let records: Vec<Record> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| {
                let action = v["action"].as_str()?.to_owned();
                let web = action.starts_with("web.");
                let block = if web { &v["web"] } else { &v["connection"] };
                (web || action.starts_with("proxy.connection.")).then(|| Record {
                    result: v["outcome"]["result"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    object: v["object"].as_str().map(str::to_owned),
                    stage: block["stage"].as_str().map(str::to_owned),
                    invocation: block["invocation"].as_str().map(str::to_owned),
                    action,
                })
            })
            .collect();
        if complete(&records) || start.elapsed() > bound {
            return (text, records);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
