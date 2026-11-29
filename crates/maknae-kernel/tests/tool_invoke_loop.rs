//! #770: a `ToolInvoke` naming a kernel tool is answered and recorded as that tool's own
//! verb; a malformed one is closed unanswered; a configured entry is refused before the PDP.
mod common;
use common::{Fixture, Records};
use maknae_audit_append::AuditRecord;
use maknae_loop::mutation::{prepare_checked, WriteCheck};
use maknae_loop::plane::LoopPlane;
use maknae_proto::tool::wrap;
use maknae_proto::{
    PageRequest, ProtoErrCode, Request, RespResult, Response, SecretText, SlotValue, ToolCall,
    Verb, WriteMode, PROTOCOL_VERSION,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn body(verb: Verb) -> Vec<u8> {
    maknae_proto::encode_request(&Request {
        task: None,
        protocol_version: PROTOCOL_VERSION,
        verb,
    })
    .unwrap()
}

fn wrapped(verb: &Verb) -> Verb {
    wrap(verb.clone()).unwrap_or_else(|v| panic!("no kernel tool sends {v:?}"))
}

/// `ts` and the connection's session id blanked, and `root` (when given) named `<root>`.
fn normalised(records: &[AuditRecord], root: Option<&Path>) -> Vec<String> {
    records
        .iter()
        .map(|r| {
            let mut r = r.clone();
            r.ts = String::new();
            r.session_id = 0;
            rooted(format!("{r:?}"), root)
        })
        .collect()
}

fn rooted(text: String, root: Option<&Path>) -> String {
    match root {
        Some(root) => text.replace(root.to_str().unwrap(), "<root>"),
        None => text,
    }
}

/// One request as the client prepares it, sent as the verb or as its `ToolInvoke`; the
/// first answer, then the connection dropped.
async fn first_answer(
    fx: &Fixture,
    verb: &Verb,
    as_tool: bool,
) -> (Option<Response>, Vec<AuditRecord>) {
    let prepared = prepare_checked(verb.clone(), None, WriteCheck::Unchecked);
    let (verb, fd) = match &prepared {
        Some(p) => (p.request().clone(), p.descriptor().unwrap()),
        None => (verb.clone(), None),
    };
    let sent = if as_tool {
        wrapped(&verb)
    } else {
        verb.clone()
    };
    let records = Records::new(0);
    let (mut client, task, _) = fx.start(verb, fd, Arc::clone(&records));
    common::write_frame(&mut client, &body(sent)).await.unwrap();
    let first = common::read_frame(&mut client, 1 << 20)
        .await
        .ok()
        .map(|b| maknae_proto::decode_response(&b).unwrap());
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    (first, records.snapshot())
}

struct NoKeys;
impl maknae_loop::keys::KeySupply for NoKeys {
    async fn choice(&mut self, _: &str, _: u64) -> Result<maknae_proto::ProviderChoice, String> {
        Err("no provider key in a file request".into())
    }
}

struct Conn {
    stream: tokio::io::DuplexStream,
    delegated: maknae_io::DelegatedFds,
}

impl tokio::io::AsyncRead for Conn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Conn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl maknae_loop::send::Wire for Conn {
    fn arm(&self, fd: std::os::fd::OwnedFd) -> bool {
        self.delegated.push(fd);
        true
    }
}

/// The loop's own client over the real kernel, its request frame checked to be on
/// `ToolInvoke` exactly when `as_tool`; every frame passes through untouched.
struct RelayDial<'a> {
    fx: &'a Fixture,
    records: Arc<Records>,
    as_tool: bool,
    first: Arc<Mutex<Option<Response>>>,
    served: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

async fn relay(
    mut near: tokio::io::DuplexStream,
    mut kernel: tokio::io::DuplexStream,
    as_tool: bool,
    first: Arc<Mutex<Option<Response>>>,
) {
    let caps = maknae_proto::FrameCaps {
        control: 1 << 20,
        attempt: 1 << 20,
        prompt: 1 << 20,
    };
    let Ok((class, request)) = maknae_proto::read_frame_zeroizing(&mut near, &caps).await else {
        return;
    };
    let decoded = maknae_proto::decode_request(&request).unwrap();
    assert_eq!(
        matches!(decoded.verb, Verb::ToolInvoke { .. }),
        as_tool,
        "{:?}",
        decoded.verb
    );
    assert_eq!(maknae_proto::class_of(&decoded.verb), class);
    maknae_proto::write_frame(&mut kernel, class, &request)
        .await
        .unwrap();
    let Ok((class, answer)) = maknae_proto::read_frame_zeroizing(&mut kernel, &caps).await else {
        return;
    };
    *first.lock().unwrap() = Some(maknae_proto::decode_response(&answer).unwrap());
    maknae_proto::write_frame(&mut near, class, &answer)
        .await
        .unwrap();
    let _ = tokio::io::copy_bidirectional(&mut near, &mut kernel).await;
}

impl maknae_loop::plane::Dial for RelayDial<'_> {
    type Stream = Conn;
    fn dial(
        &self,
    ) -> impl std::future::Future<Output = Result<Conn, maknae_vault::VaultError>> + Send {
        let delegated = maknae_io::DelegatedFds::new(4);
        let (kernel, served) = self.fx.connect_egress(
            delegated.clone(),
            Arc::clone(&self.records),
            None,
            maknae_kernel::unavailable_egress(),
        );
        let (stream, near) = tokio::io::duplex(1 << 20);
        let relayed = tokio::spawn(relay(near, kernel, self.as_tool, Arc::clone(&self.first)));
        self.served.lock().unwrap().extend([served, relayed]);
        std::future::ready(Ok(Conn { stream, delegated }))
    }
}

#[derive(Clone, Copy, Debug)]
enum Mutation {
    Write,
    Mkdir,
    Delete,
}

/// A permitted mutation driven to completion through the loop's client, in its own
/// fixture, as Maknae's own request or, `as_tool`, as the model's tool call: the first
/// answer, the outcome's kind, the trail and the tree it left, each with the fixture's
/// root named `<root>`.
async fn mutate(tag: &str, op: Mutation, as_tool: bool) -> [Vec<String>; 4] {
    let fx = Fixture::with_rules(tag, &["Read", "Write"], &[], "");
    std::fs::write(fx.root.join("doomed.txt"), "doomed").unwrap();
    let records = Records::new(0);
    let first = Arc::<Mutex<Option<Response>>>::default();
    let served = Arc::<Mutex<Vec<tokio::task::JoinHandle<()>>>>::default();
    let mut plane = LoopPlane::with_dial(
        RelayDial {
            fx: &fx,
            records: Arc::clone(&records),
            as_tool,
            first: Arc::clone(&first),
            served: Arc::clone(&served),
        },
        maknae_config::transport_from_section(None).unwrap(),
        None,
        maknae_proto::MAX_TOOL_CALL_ARGS_BYTES,
        NoKeys,
    );
    let root = fx.root.clone();
    let path = |leaf: &str| root.join(leaf).to_str().unwrap().to_owned();
    use maknae_agent::plane::{DeleteOutcome, MkdirOutcome, Plane, ReadBasis};
    let conv = Some(common::CONV);
    let outcome = match (op, as_tool) {
        (Mutation::Write, false) => format!(
            "{:?}",
            plane
                .store(conv, &path("new.txt"), b"new body", ReadBasis::Unread)
                .await
        ),
        (Mutation::Write, true) => format!(
            "{:?}",
            Plane::write(
                &mut plane,
                common::CONV,
                &path("new.txt"),
                b"new body",
                ReadBasis::Unread,
            )
            .await
        ),
        (Mutation::Mkdir, false) => format!(
            "{:?}",
            MkdirOutcome::from(plane.mkdir(&path("made"), true, conv).await)
        ),
        (Mutation::Mkdir, true) => format!(
            "{:?}",
            Plane::mkdir(&mut plane, common::CONV, &path("made")).await
        ),
        (Mutation::Delete, false) => format!(
            "{:?}",
            DeleteOutcome::from(plane.delete(&path("doomed.txt"), false, conv).await)
        ),
        (Mutation::Delete, true) => format!(
            "{:?}",
            Plane::delete(&mut plane, common::CONV, &path("doomed.txt"), false).await
        ),
    };
    drop(plane);
    let handles = std::mem::take(&mut *served.lock().unwrap());
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("the connection finishes")
            .unwrap();
    }
    let first = format!("{:?}", first.lock().unwrap().clone());
    [
        vec![rooted(first, Some(&root))],
        vec![outcome.split('(').next().unwrap().to_owned()],
        normalised(&records.snapshot(), Some(&root)),
        tree(&root),
    ]
}

/// Every entry under `root`, relative, with each file's bytes.
fn tree(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(root).unwrap().display().to_string();
            if path.is_dir() {
                out.push(format!("{rel}/"));
                walk(root, &path, out);
            } else {
                out.push(format!("{rel}: {:?}", std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn page(offset_line: u64) -> Option<PageRequest> {
    Some(PageRequest {
        offset_line,
        limit_lines: 10,
        column: 0,
    })
}

/// Each file tool's verb on `root`, as the client sends it.
fn file_verbs(root: &Path) -> Vec<Verb> {
    let at = |leaf: &str| root.join(leaf).to_str().unwrap().to_owned();
    vec![
        Verb::Read {
            path: at("notes.txt"),
            conversation: None,
            page: page(1),
        },
        Verb::FsList {
            path: at("dir"),
            after: None,
            conversation: None,
        },
        Verb::FsStat {
            path: at("notes.txt"),
            conversation: None,
        },
        Verb::FsWrite {
            path: at("new.txt"),
            content_length: 8,
            mode: WriteMode::Existing,
            conversation: None,
        },
        Verb::FsMkdir {
            path: at("made"),
            parents: false,
            components: Vec::new(),
            conversation: None,
        },
        Verb::FsDelete {
            path: at("doomed.txt"),
            recursive: false,
            conversation: None,
        },
    ]
}

fn seed(root: &Path) {
    std::fs::write(root.join("notes.txt"), "one\ntwo\n").unwrap();
    std::fs::create_dir_all(root.join("dir")).unwrap();
    std::fs::write(root.join("dir/a"), "a").unwrap();
    std::fs::write(root.join("doomed.txt"), "doomed").unwrap();
}

async fn same_in_one_fixture(fx: &Fixture, verb: &Verb) -> Option<Response> {
    let (plain, plain_records) = first_answer(fx, verb, false).await;
    let (tool, tool_records) = first_answer(fx, verb, true).await;
    assert_eq!(plain, tool, "{verb:?}");
    assert!(!plain_records.is_empty(), "{verb:?}");
    assert_eq!(
        normalised(&plain_records, None),
        normalised(&tool_records, None),
        "{verb:?}"
    );
    plain
}

#[tokio::test]
async fn each_kernel_tool_on_tool_invoke_is_answered_and_recorded_as_its_own_verb() {
    let allow = Fixture::with_rules("ti-allow", &["Read", "Write"], &[], "");
    seed(&allow.root);
    for verb in &file_verbs(&allow.root)[..3] {
        let answer = same_in_one_fixture(&allow, verb).await;
        assert!(
            matches!(
                answer,
                Some(Response {
                    result: RespResult::Ok(_),
                    ..
                })
            ),
            "{verb:?}: {answer:?}"
        );
    }
    let deny = Fixture::with_rules("ti-deny", &["Read"], &["Read(~/**)", "Write(~/**)"], "");
    seed(&deny.root);
    for verb in &file_verbs(&deny.root) {
        let answer = same_in_one_fixture(&deny, verb).await;
        assert!(
            matches!(&answer, Some(Response { result: RespResult::Err(e), .. }) if e.code == ProtoErrCode::Unauthorized),
            "{verb:?}: {answer:?}"
        );
    }
    let notes = allow.root.join("notes.txt").to_str().unwrap().to_owned();
    for verb in [
        Verb::Read {
            path: notes.clone(),
            conversation: None,
            page: page(0),
        },
        Verb::FsList {
            path: allow.root.join("dir").to_str().unwrap().to_owned(),
            after: Some("..".into()),
            conversation: None,
        },
        Verb::Read {
            path: "not/absolute".into(),
            conversation: None,
            page: page(1),
        },
        Verb::FsStat {
            path: notes,
            conversation: Some("NOT A CONVERSATION".into()),
        },
    ] {
        let answer = same_in_one_fixture(&allow, &verb).await;
        assert!(
            matches!(&answer, Some(Response { result: RespResult::Err(e), .. }) if e.code == ProtoErrCode::BadRequest),
            "{verb:?}: {answer:?}"
        );
    }
    for op in [Mutation::Write, Mutation::Mkdir, Mutation::Delete] {
        let plain = mutate(&format!("ti-{op:?}-plain"), op, false).await;
        let tool = mutate(&format!("ti-{op:?}-tool"), op, true).await;
        assert!(
            plain[0][0].contains("MutationAttempt"),
            "{op:?}: {:?}",
            plain[0]
        );
        let (action, left) = match op {
            Mutation::Write => ("fs.write", "new.txt: [110"),
            Mutation::Mkdir => ("fs.mkdir", "made/"),
            Mutation::Delete => ("fs.delete", "doomed.txt"),
        };
        let done = match op {
            Mutation::Write => "Applied",
            Mutation::Mkdir => "Exists",
            Mutation::Delete => "Deleted",
        };
        assert_eq!(plain[1], [done], "{op:?}");
        assert!(
            plain[2]
                .iter()
                .any(|r| r.contains(&format!("action: {action:?}"))),
            "{op:?}"
        );
        assert_eq!(
            plain[3].iter().any(|e| e.starts_with(left)),
            !matches!(op, Mutation::Delete),
            "{op:?}: {:?}",
            plain[3]
        );
        assert_eq!(plain, tool, "{op:?}");
    }
}

fn call(entry: &str, slots: Vec<(&str, SlotValue)>) -> ToolCall {
    ToolCall {
        entry: entry.into(),
        program: None,
        shape: maknae_proto::tool::DEFAULT_SHAPE.into(),
        slots: slots
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn text(s: &str) -> SlotValue {
    SlotValue::Text(SecretText::new(s.to_owned()))
}

fn invoke(call: ToolCall, conversation: Option<&str>) -> Verb {
    Verb::ToolInvoke {
        call,
        conversation: conversation.map(str::to_owned),
    }
}

/// A `ToolInvoke` whose first slot appears twice on the wire.
fn duplicate_slot() -> Vec<u8> {
    fn double(v: &mut ciborium::Value) -> bool {
        match v {
            ciborium::Value::Map(entries) => {
                for (k, v) in entries.iter_mut() {
                    if k.as_text() == Some("slots") {
                        if let ciborium::Value::Map(slots) = v {
                            let again = slots[0].clone();
                            slots.push(again);
                            return true;
                        }
                    }
                    if double(v) {
                        return true;
                    }
                }
                false
            }
            ciborium::Value::Array(items) => items.iter_mut().any(double),
            _ => false,
        }
    }
    let good = body(invoke(call("stat_path", vec![("path", text("/s"))]), None));
    let mut value: ciborium::Value = ciborium::from_reader(good.as_slice()).unwrap();
    assert!(double(&mut value));
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

fn request_records(records: &Records) -> Vec<AuditRecord> {
    records
        .snapshot()
        .into_iter()
        .filter(|r| r.event == "request")
        .collect()
}

#[tokio::test]
async fn a_malformed_tool_invoke_is_closed_unanswered_and_recorded_as_malformed() {
    let fx = Fixture::with_rules("ti-malformed", &["Read", "Write"], &[], "");
    let read = |slots: Vec<(&str, SlotValue)>| {
        let mut all = vec![
            ("path", text("/r")),
            ("offset", SlotValue::Integer(1)),
            ("limit", SlotValue::Integer(10)),
            ("column", SlotValue::Integer(0)),
        ];
        all.retain(|(name, _)| slots.iter().all(|(n, _)| n != name));
        all.extend(slots);
        call("read_file", all)
    };
    let mut other_shape = read(vec![]);
    other_shape.shape = "argv".into();
    let mut missing = read(vec![]);
    missing.slots.remove("offset");
    let task = call(
        "task_agent",
        vec![
            ("agent", text("hobi")),
            ("prompt", SlotValue::Secret(SecretText::new("p".to_owned()))),
            ("bindings", SlotValue::Bindings(vec![])),
        ],
    );
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            body(invoke(other_shape, None)),
            "malformed request: tool signature: unknown shape",
        ),
        (
            body(invoke(
                call(
                    "stat_path",
                    vec![("path", text("/s")), ("junk", SlotValue::Bool(true))],
                ),
                None,
            )),
            "malformed request: tool signature: unknown slot",
        ),
        (
            body(invoke(missing, None)),
            "malformed request: tool signature: missing slot",
        ),
        (
            body(invoke(
                call("stat_path", vec![("path", SlotValue::Integer(1))]),
                None,
            )),
            "malformed request: tool signature: wrong type",
        ),
        (
            body(invoke(
                read(vec![("limit", SlotValue::Integer(u64::from(u32::MAX) + 1))]),
                None,
            )),
            "malformed request: tool signature: out of range",
        ),
        (
            body(invoke(task, Some(common::CONV))),
            "malformed request: tool signature: conversation not taken",
        ),
        (duplicate_slot(), "malformed request: decode"),
    ];
    for (raw, reason) in cases {
        let records = Records::new(0);
        let (client, task, _) = fx.start(Verb::Ping, None, Arc::clone(&records));
        assert_eq!(
            Fixture::exchange(client, task, &raw).await,
            None,
            "{reason}"
        );
        let recs = request_records(&records);
        assert_eq!(recs.len(), 1, "{reason}: {recs:?}");
        assert_eq!(
            (
                recs[0].outcome.result.as_str(),
                recs[0].outcome.reason.as_str()
            ),
            ("deny", reason)
        );
    }
}

#[tokio::test]
async fn a_configured_tool_entry_is_refused_before_the_pdp_and_recorded_as_not_available() {
    a_configured_entry_is_refused("ti-configured", call("sentinel-770-configured", vec![])).await;
}

#[tokio::test]
async fn a_configured_tool_entry_with_slots_is_refused_and_recorded_the_same_way() {
    a_configured_entry_is_refused(
        "ti-configured-slots",
        call(
            "sentinel-770-configured",
            vec![("sentinel-770-slot", text("sentinel-770-slot-value"))],
        ),
    )
    .await;
}

async fn a_configured_entry_is_refused(name: &str, configured: ToolCall) {
    let fx = Fixture::with_policy_bound_to(name, "Read", "admin", "");
    common::write_0640(
        &fx.paths().authz,
        "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/**)\"\n    - \"Write(/**)\"\n  deny: []\n",
    );
    let records = Records::new(0);
    let verb = invoke(configured, None);
    let (client, task, raw) = fx.start(verb, None, Arc::clone(&records));
    let answer = Fixture::exchange(client, task, &raw).await;
    assert!(
        matches!(&answer, Some(Response { result: RespResult::Err(e), .. })
            if e.code == ProtoErrCode::Unauthorized && e.message == "not authorized"),
        "{answer:?}"
    );
    let recs = request_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].action.as_str(),
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str()
        ),
        ("tool.invoke", "deny", "tool.invoke: entry not available")
    );
}
