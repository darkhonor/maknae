//! #770: a `ToolInvoke` naming a kernel tool is answered and recorded as that tool's own
//! verb; a malformed one is closed unanswered. #771: a configured entry is decided, and
//! answered with a signed launch or the one uniform refusal.
#![allow(clippy::disallowed_methods)]
mod common;
use common::{Fixture, Records};
use maknae_agent::call::{ConfiguredCall, ConfiguredForm};
use maknae_agent::plane::ConfiguredOutcome;
use maknae_audit_append::AuditRecord;
use maknae_crypto::plane_key::PlaneKey;
use maknae_kernel::{TaskRefusal, TaskSigner};
use maknae_loop::mutation::{prepare_checked, WriteCheck};
use maknae_loop::plane::LoopPlane;
use maknae_loop::stand_in::{Behaviour, StandIn};
use maknae_proto::tool::wrap;
use maknae_proto::{
    PageRequest, Payload, ProtoErrCode, Request, RespResult, Response, SecretText, SlotValue,
    ToolCall, Verb, WireAttr, WireObligation, WriteMode, PROTOCOL_VERSION,
};
use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};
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
    let first = common::read_answer(&mut client, 1 << 20)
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

impl maknae_loop::own_credentials::OwnCredentials for NoKeys {
    async fn forge_token(
        &mut self,
        server: &str,
    ) -> Result<maknae_io::MaknaeSecret, maknae_loop::own_credentials::OwnCredentialError> {
        maknae_loop::own_credentials::NoOwnCredentials
            .forge_token(server)
            .await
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
/// `ToolInvoke` exactly when `as_tool` holds `true`, and on `ToolInvoke` or `ToolCatalog`
/// when it is `None`; every frame passes through untouched.
struct RelayDial<'a> {
    fx: &'a Fixture,
    records: Arc<Records>,
    as_tool: Option<bool>,
    first: Arc<Mutex<Option<Response>>>,
    served: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

async fn relay(
    mut near: tokio::io::DuplexStream,
    mut kernel: tokio::io::DuplexStream,
    as_tool: Option<bool>,
    first: Arc<Mutex<Option<Response>>>,
) {
    let caps = maknae_proto::FrameCaps {
        control: 1 << 20,
        attempt: 1 << 20,
        prompt: 1 << 20,
        launch_input: 0,
    };
    let Ok((class, request)) = maknae_proto::read_frame_zeroizing(&mut near, &caps).await else {
        return;
    };
    let decoded = maknae_proto::decode_request(&request).unwrap();
    match as_tool {
        Some(as_tool) => assert_eq!(
            matches!(decoded.verb, Verb::ToolInvoke { .. }),
            as_tool,
            "{:?}",
            decoded.verb
        ),
        None => assert!(
            matches!(
                decoded.verb,
                Verb::ToolInvoke { .. } | Verb::ToolCatalog { .. } | Verb::ToolRun { .. }
            ),
            "{:?}",
            decoded.verb
        ),
    }
    assert_eq!(maknae_proto::class_of(&decoded.verb), class);
    maknae_proto::write_frame(&mut kernel, class, &request)
        .await
        .unwrap();
    if matches!(decoded.verb, Verb::ToolRun { .. }) {
        let _ = tokio::io::copy_bidirectional(&mut near, &mut kernel).await;
        return;
    }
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
            as_tool: Some(as_tool),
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

/// Signs launches with a kernel leaf of `ca`, as the plane signer does.
struct CaSigner(maknae_vault::PlaneIdentity);

impl TaskSigner for CaSigner {
    fn sign(
        &self,
        _task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, TaskRefusal> {
        Err(TaskRefusal::Unsigned)
    }
    fn sign_addendum(
        &self,
        _addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, TaskRefusal> {
        Err(TaskRefusal::Unsigned)
    }
    fn current_leaf(&self) -> Option<[u8; 32]> {
        None
    }
    fn sign_launch(&self, ob: WireObligation) -> Result<WireObligation, TaskRefusal> {
        maknae_vault::launch_sig::sign_launch(&self.0, ob).map_err(|_| TaskRefusal::Unsigned)
    }
}

/// Takes `TaskSigner::sign_launch`'s default.
struct NoLaunchSigner;

impl TaskSigner for NoLaunchSigner {
    fn sign(
        &self,
        _task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, TaskRefusal> {
        Err(TaskRefusal::Unsigned)
    }
    fn sign_addendum(
        &self,
        _addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, TaskRefusal> {
        Err(TaskRefusal::Unsigned)
    }
    fn current_leaf(&self) -> Option<[u8; 32]> {
        None
    }
}

fn ca_signer() -> (TestCa, Arc<dyn TaskSigner>) {
    let ca = TestCa::new(PlaneKey::MlDsa87);
    let signer = Arc::new(CaSigner(ca.kernel(PlaneKey::MlDsa87, None)));
    (ca, signer)
}

const GRANTS_771: &str = "\"Tool(sentinel-771-issues gh:issue.view)\", \"Tool(sentinel-771-open cargo build *)\", \"Tool(sentinel-771-forever cargo build *)\"";
const SITE_DENY_771: &str = "Tool(sentinel-771-open cargo build --release*)";

/// The user role holds `tool.catalog` and `tool.invoke` when `invoke`, and the 771 grants.
fn tools_fixture(tag: &str, invoke: bool) -> Fixture {
    let actions = match invoke {
        true => "\"tool.catalog\", \"tool.invoke\"",
        false => "\"tool.catalog\"",
    };
    Fixture::with_rules(
        tag,
        &["Read", "Write"],
        &[SITE_DENY_771],
        &format!(
            "roles:\n  user:\n    allow: [{actions}]\n    permissions:\n      allow: [{GRANTS_771}]\n"
        ),
    )
    .with_tools(common::TOOLS_771)
}

fn configured(
    entry: &str,
    program: Option<&str>,
    shape: &str,
    slots: Vec<(&str, SlotValue)>,
) -> Verb {
    invoke(
        ToolCall {
            entry: entry.into(),
            program: program.map(str::to_owned),
            shape: shape.into(),
            slots: slots
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        },
        None,
    )
}

fn argv_call(entry: &str, argv: &[&str]) -> Verb {
    configured(
        entry,
        Some("cargo"),
        maknae_proto::tool::ARGV_SHAPE,
        vec![(
            maknae_proto::tool::ARGV_SLOT,
            SlotValue::Args(argv.iter().map(|a| SecretText::new(*a)).collect()),
        )],
    )
}

fn view_issue(number: &str) -> Verb {
    configured(
        "sentinel-771-issues",
        Some("gh"),
        "issue.view",
        vec![("number", text(number))],
    )
}

/// Every byte the daemon wrote, and the request records, for one request.
async fn raw_answer(fx: &Fixture, verb: Verb) -> (Vec<u8>, Vec<AuditRecord>) {
    let records = Records::new(0);
    let (client, task, raw) = fx.start(verb, None, Arc::clone(&records));
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    (bytes, request_records(&records))
}

async fn decoded(bytes: &[u8]) -> Response {
    let mut cursor = bytes;
    let frame = common::read_answer(&mut cursor, 1 << 22)
        .await
        .expect("one frame");
    maknae_proto::decode_response(&frame).unwrap()
}

fn one_reason(recs: &[AuditRecord]) -> (&str, &str, &str) {
    assert_eq!(recs.len(), 1, "{recs:?}");
    (
        recs[0].action.as_str(),
        recs[0].outcome.result.as_str(),
        recs[0].outcome.reason.as_str(),
    )
}

fn unix_now() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
}

/// The launch a permitted reply carries, after checking the reply and its one record.
fn permitted_launch(answer: &Response, recs: &[AuditRecord]) -> WireObligation {
    let [ob] = answer
        .obligations
        .clone()
        .expect("obligations")
        .try_into()
        .unwrap();
    assert_eq!(ob.id, "tool.launch");
    let via = param_str(&ob, "network.via");
    assert!(
        matches!(
            (&answer.result, via),
            (
                RespResult::Ok(Payload::ToolPermitted { pull: Some(_) }),
                "none"
            ) | (
                RespResult::Ok(Payload::ToolPermittedProxy { .. }),
                "maknae-proxy"
            )
        ),
        "{via}: {answer:?} {recs:?}"
    );
    let Some(WireAttr::Str(id)) = ob.params.get("invocation.id") else {
        panic!("no invocation id: {ob:?}");
    };
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].action.as_str(),
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str(),
            recs[0].object.as_deref(),
        ),
        ("tool.invoke", "permit", "authorized", Some(id.as_str()))
    );
    ob
}

#[tokio::test]
async fn a_granted_configured_call_answers_a_signed_launch_and_is_recorded() {
    let (ca, signer) = ca_signer();
    let fx = tools_fixture("ti771-granted", true).with_signer(signer);
    let before = unix_now().as_millis();
    let (bytes, recs) = raw_answer(
        &fx,
        in_conversation(argv_call("sentinel-771-open", &["build", "--x"])),
    )
    .await;
    let after = unix_now().as_millis();
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    let Some(WireAttr::Int(deadline)) = ob.params.get("deadline") else {
        panic!("no deadline: {ob:?}");
    };
    let deadline = i128::from(*deadline);
    let minute = 60_000;
    assert!(
        (before as i128 + minute..=after as i128 + minute).contains(&deadline),
        "{before} {deadline} {after}"
    );
    assert_eq!(
        ob.params.get("issued"),
        Some(&WireAttr::Int((deadline - minute) as i64)),
        "issued is the decision time the deadline is counted from"
    );
    assert_eq!(
        ob.params.get("argv"),
        Some(&WireAttr::List(vec!["build".into(), "--x".into()]))
    );
    assert_eq!(
        ob.params.get("entry"),
        Some(&WireAttr::Str("sentinel-771-open".into()))
    );
    assert_eq!(
        maknae_vault::launch_sig::verify_launch(&ca.trust(), TRUST_DOMAIN, &ob, unix_now()),
        Ok(())
    );
    assert_eq!(recs[0].subject.role.as_deref(), Some("user"));
    assert!(recs[0].rule.is_some(), "{recs:?}");
    assert_eq!(recs[0].mount_rule, None);
    assert_eq!(recs[0].entry.as_deref(), Some("sentinel-771-open"));
    assert_eq!(recs[0].program.as_deref(), Some("cargo"));
    assert_eq!(recs[0].conversation.as_deref(), Some(common::CONV));
    assert_eq!(
        ob.params.get("conversation"),
        Some(&WireAttr::Str(common::CONV.into()))
    );
    let Some(WireAttr::Str(invocation)) = ob.params.get("invocation.id") else {
        panic!("no invocation: {ob:?}");
    };
    let invocation = maknae_proto::InvocationId::parse_hex(invocation).unwrap();
    let held = fx
        .launches()
        .lookup(&invocation, std::time::SystemTime::now())
        .expect("a signed launch is held for its reports");
    assert_eq!(held.uid, fx.peer_uid);
    assert_eq!(held.conversation.as_deref(), Some(common::CONV));
    assert_eq!(
        held.deadline,
        std::time::UNIX_EPOCH + Duration::from_millis(deadline as u64)
    );
    assert_eq!(held.stamp, maknae_kernel::GrantStamp::Client);
    assert_eq!(held.lane, maknae_security::Lane::Local);
    let (_, recs) = raw_answer(
        &fx,
        in_conversation(argv_call("sentinel-771-nope", &["build"])),
    )
    .await;
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "deny", "tool: unknown or disabled entry")
    );
    assert_eq!(recs[0].conversation.as_deref(), Some(common::CONV));
}

fn in_conversation(verb: Verb) -> Verb {
    let Verb::ToolInvoke { call, .. } = verb else {
        unreachable!("a ToolInvoke")
    };
    Verb::ToolInvoke {
        call,
        conversation: Some(common::CONV.into()),
    }
}

/// The user role holds `tool.invoke`, granted `sentinel-771-rw` (a `workspace: rw` entry).
fn rw_fixture(tag: &str) -> Fixture {
    Fixture::with_rules_in(
        &common::mountable_base(),
        tag,
        &["Read", "Write"],
        &[],
        "roles:\n  user:\n    allow: [\"tool.invoke\"]\n    permissions:\n      allow: [\"Tool(sentinel-771-rw cargo build *)\"]\n",
    )
    .with_tools(common::TOOLS_771)
}

fn held(dir: &Path) -> OwnedFd {
    maknae_io::open_directory_for_delegation(dir).unwrap()
}

/// [`raw_answer`], with `workspace` delegated beside the request.
async fn delegating(
    fx: &Fixture,
    verb: Verb,
    workspace: Option<OwnedFd>,
) -> (Vec<u8>, Vec<AuditRecord>) {
    let records = Records::new(0);
    let (client, task, raw) = fx.start(verb, workspace, Arc::clone(&records));
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    (bytes, request_records(&records))
}

fn rw_build() -> Verb {
    argv_call("sentinel-771-rw", &["build"])
}

fn param_str<'a>(ob: &'a WireObligation, key: &str) -> &'a str {
    match ob.params.get(key) {
        Some(WireAttr::Str(s)) => s,
        other => panic!("{key}: {other:?}"),
    }
}

#[tokio::test]
async fn a_mount_is_decided_on_the_held_descriptor() {
    let fx = rw_fixture("ti771-held");
    let proj = fx.root.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let fd = held(&proj);
    let mine = fd.try_clone().unwrap();
    let (bytes, recs) = delegating(&fx, rw_build(), Some(fd)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    let reported = maknae_io::verify_unconfined_directory(mine.as_fd()).unwrap();
    assert_eq!(reported, proj);
    assert_eq!(param_str(&ob, "workspace.root"), proj.to_str().unwrap());
    let id = maknae_io::directory_identity(mine.as_fd()).unwrap();
    assert_eq!(
        (
            ob.params.get("workspace.dev"),
            ob.params.get("workspace.ino")
        ),
        (
            Some(&WireAttr::Int(i64::try_from(id.dev).unwrap())),
            Some(&WireAttr::Int(i64::try_from(id.ino).unwrap()))
        )
    );
}

/// Run in a conversation whose recorded cwd is `<root>/proj`, the name the swap reuses.
fn swap_fixture(tag: &str) -> (Fixture, std::path::PathBuf, OwnedFd) {
    let mut fx = rw_fixture(tag);
    let proj = fx.root.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    fx.conversations = common::seeded(fx.peer_uid, proj.to_str().unwrap());
    let fd = held(&proj);
    std::fs::rename(&proj, fx.root.join("moved")).unwrap();
    (fx, proj, fd)
}

#[tokio::test]
async fn a_root_renamed_after_the_open_is_decided_on_the_opened_inode() {
    let (fx, proj, fd) = swap_fixture("ti771-renamed");
    std::fs::create_dir(&proj).unwrap();
    let mine = fd.try_clone().unwrap();
    let (bytes, recs) = delegating(&fx, in_conversation(rw_build()), Some(fd)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(
        param_str(&ob, "workspace.root"),
        fx.root.join("moved").to_str().unwrap()
    );
    assert_signed_identity(&ob, &mine, &proj);
}

/// The signed `workspace.dev`/`workspace.ino` are `held`'s, not those of what `swapped` now names.
fn assert_signed_identity(ob: &WireObligation, held: &OwnedFd, swapped: &Path) {
    let signed = (
        ob.params.get("workspace.dev"),
        ob.params.get("workspace.ino"),
    );
    let int = |id: maknae_io::DirectoryIdentity| {
        (
            Some(WireAttr::Int(i64::try_from(id.dev).unwrap())),
            Some(WireAttr::Int(i64::try_from(id.ino).unwrap())),
        )
    };
    let signed = (signed.0.cloned(), signed.1.cloned());
    assert_eq!(
        signed,
        int(maknae_io::directory_identity(held.as_fd()).unwrap())
    );
    let now: OwnedFd = std::fs::File::open(swapped).unwrap().into();
    assert_ne!(
        signed,
        int(maknae_io::directory_identity(now.as_fd()).unwrap())
    );
}

#[tokio::test]
async fn a_root_swapped_for_a_symlink_after_the_open_is_decided_on_the_opened_inode() {
    let (fx, proj, fd) = swap_fixture("ti771-symlinked");
    std::os::unix::fs::symlink("/etc", &proj).unwrap();
    let mine = fd.try_clone().unwrap();
    let (bytes, recs) = delegating(&fx, in_conversation(rw_build()), Some(fd)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    let root = param_str(&ob, "workspace.root");
    assert_eq!(root, fx.root.join("moved").to_str().unwrap());
    assert!(!root.contains("/etc"), "{root}");
    assert_signed_identity(&ob, &mine, &proj);
}

#[tokio::test]
async fn a_configured_call_with_no_descriptor_is_refused() {
    let fx = rw_fixture("ti771-nofd");
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let (bytes, recs) = delegating(&fx, rw_build(), None).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "deny", "workspace: descriptor missing")
    );
    let file = fx.root.join("sentinel-771-file");
    std::fs::write(&file, b"x").unwrap();
    let (bytes, recs) = delegating(
        &fx,
        rw_build(),
        Some(std::fs::File::open(&file).unwrap().into()),
    )
    .await;
    assert_eq!(bytes, unknown);
    let (_, result, reason) = one_reason(&recs);
    assert_eq!(result, "deny");
    assert!(
        reason.starts_with("workspace: cwd evidence refused: "),
        "{reason}"
    );
}

#[tokio::test]
async fn a_mount_on_a_structural_root_is_refused_uniformly() {
    let fx = rw_fixture("ti771-home");
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let (bytes, recs) = delegating(&fx, rw_build(), Some(held(&fx.root))).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "workspace: the home or a folder above it"
        )
    );
}

#[tokio::test]
async fn the_permit_record_carries_the_mount_citation() {
    let fx = rw_fixture("ti771-mount");
    let work = fx.root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let (bytes, recs) = delegating(&fx, rw_build(), Some(held(&work))).await;
    permitted_launch(&decoded(&bytes).await, &recs);
    let rule = recs[0].rule.as_ref().expect("the Tool grant");
    let mount = recs[0].mount_rule.as_ref().expect("the mount's rule");
    assert_ne!(rule.key, mount.key);
}

#[tokio::test]
async fn a_configured_call_with_an_unacceptable_conversation_is_refused_uniformly() {
    let fx = tools_fixture("ti771-conv", true);
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let Verb::ToolInvoke { call, .. } = argv_call("sentinel-771-open", &["build"]) else {
        unreachable!()
    };
    let verb = Verb::ToolInvoke {
        call,
        conversation: Some("c".repeat(4097)),
    };
    let (bytes, recs) = raw_answer(&fx, verb).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: malformed request: conversation id"
        )
    );
    assert_eq!(
        (recs[0].entry.as_deref(), recs[0].program.as_deref()),
        (None, None)
    );
}

#[tokio::test]
async fn a_configured_call_with_no_home_is_refused_with_the_homes_cause() {
    let fx = tools_fixture("ti771-nohome", true);
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let fx = fx.with_requester_home(None);
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["build"])).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "requester home unavailable: unresolvable"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unauthorized");
}

/// The policy decides nothing: it pins no snapshot to decide a configured call on.
#[tokio::test]
async fn a_configured_call_under_an_authorizer_that_pins_no_policy_is_refused_uniformly() {
    let fx = tools_fixture("ti771-unpinned", true);
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let records = Records::new(0);
    let (client, task, raw) = fx.start_with_authorizer(
        Arc::new(common::AlwaysPermit),
        argv_call("sentinel-771-open", &["build"]),
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        None,
        maknae_kernel::unavailable_egress(),
    );
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&request_records(&records)),
        ("tool.invoke", "deny", "tool: the authorizer pins no policy")
    );
}

type Pdp = maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>;

/// The real PDP, whose pinned snapshot is handed over only after the decide bound.
/// The third field holds the wall-clock millisecond at which the pin was asked for.
struct StallsThePin(Arc<Pdp>, Duration, Arc<std::sync::atomic::AtomicI64>);

const PIN_STALL: Duration = Duration::from_millis(2500);

/// The connection bound for a test whose decision stalls, generous for a loaded host.
const STALLED_EXCHANGE: Duration = Duration::from_secs(30);

impl maknae_security::Authorizer for StallsThePin {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.0.decide(req)
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.0.decide_reporting_role(req)
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        self.0.decide_cited(req)
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.0.decide_cited_all(reqs)
    }
}

impl maknae_kernel::SensitiveNow for StallsThePin {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        self.0.sensitive_now()
    }
}

impl maknae_kernel::CatalogNow for StallsThePin {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.0.catalog_now(uid, forges)
    }
    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.0.catalog_stamp(uid, forges)
    }
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.0.forge_credentials(agent_uid)
    }
    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&maknae_kernel::PinnedTools<'_>>)) {
        self.2.store(
            unix_now().as_millis() as i64,
            std::sync::atomic::Ordering::SeqCst,
        );
        std::thread::sleep(self.1);
        self.0.with_pinned_tools(f)
    }
}

/// A configured call whose decision outlives the decide bound is refused uniformly.
#[tokio::test]
async fn a_configured_decision_past_its_bound_is_refused_uniformly() {
    let fx = tools_fixture("ti771-stall", true);
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let records = Records::new(0);
    let own =
        maknae_kernel::SessionRecord::for_test(fx.peer_uid ^ 0x0077_0000, fx.peer_user.clone())
            .with_session_id(771);
    let (client, task, raw) = fx.start_in(
        Arc::new(own),
        Arc::new(StallsThePin(fx.authorizer(), PIN_STALL, Arc::default())),
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        argv_call("sentinel-771-open", &["build"]),
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    let bytes = Fixture::exchange_raw_within(client, task, &raw, STALLED_EXCHANGE).await;
    assert_eq!(bytes, unknown);
    let recs = request_records(&records);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: the decision could not be evaluated"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
}

/// The clock advances while the decision runs; `issued` is the reading taken before it.
#[tokio::test]
async fn a_launch_is_issued_at_the_decision_time_not_the_seal_time() {
    let stall = Duration::from_millis(400);
    let (_ca, signer) = ca_signer();
    let fx = tools_fixture("ti771-issued", true).with_signer(signer);
    let records = Records::new(0);
    let pinned_at: Arc<std::sync::atomic::AtomicI64> = Arc::default();
    let (client, task, raw) = fx.start_with_authorizer(
        Arc::new(StallsThePin(fx.authorizer(), stall, Arc::clone(&pinned_at))),
        in_conversation(argv_call("sentinel-771-open", &["build", "--x"])),
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        None,
        maknae_kernel::unavailable_egress(),
    );
    let bytes = Fixture::exchange_raw_within(client, task, &raw, STALLED_EXCHANGE).await;
    let ob = permitted_launch(&decoded(&bytes).await, &request_records(&records));
    let (Some(WireAttr::Int(issued)), Some(WireAttr::Int(deadline))) =
        (ob.params.get("issued"), ob.params.get("deadline"))
    else {
        panic!("{ob:?}");
    };
    let pinned_at = pinned_at.load(std::sync::atomic::Ordering::SeqCst);
    assert!(pinned_at > 0);
    assert!(
        *issued <= pinned_at,
        "issued {issued} is after the decision began at {pinned_at}, which stalled {stall:?}"
    );
    assert_eq!(*deadline, issued + 60_000);
}

#[tokio::test]
async fn every_configured_refusal_answers_the_same_bytes() {
    let fx = tools_fixture("ti771-same", true);
    let (unknown, recs) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "deny", "tool: unknown or disabled entry")
    );
    let answer = decoded(&unknown).await;
    assert!(
        matches!(&answer.result, RespResult::Err(e)
            if e.code == ProtoErrCode::Unauthorized && e.message == "not authorized"),
        "{answer:?}"
    );
    assert_eq!(answer.obligations, None);
    let no_program = configured(
        "sentinel-771-issues",
        None,
        "issue.view",
        vec![("number", text("7"))],
    );
    let cases: Vec<(Verb, &str)> = vec![
        (
            configured(
                "sentinel-771-issues",
                Some("sentinel-771-prog"),
                "issue.view",
                vec![("number", text("7"))],
            ),
            "tool: program not in the entry",
        ),
        (
            configured(
                "sentinel-771-issues",
                Some("gh"),
                "sentinel-771-shape",
                vec![],
            ),
            "tool: shape not enabled for sentinel-771-issues/gh",
        ),
        (
            configured("sentinel-771-issues", Some("gh"), "issue.view", vec![]),
            "tool: malformed request: slot number: missing",
        ),
        (
            configured(
                "sentinel-771-issues",
                Some("gh"),
                "issue.view",
                vec![("number", SlotValue::Bool(true))],
            ),
            "tool: malformed request: slot kind",
        ),
        (no_program, "tool: malformed request: no program"),
        (
            argv_call(
                "sentinel-771-open",
                &["build"; maknae_proto::tool::TOOL_ARGS_MAX + 1],
            ),
            "tool: malformed request: too many argv tokens",
        ),
        (
            view_issue("7"),
            "tool: malformed request: bound git.base: unresolved",
        ),
        (
            argv_call("sentinel-771-open", &["build", "--release"]),
            "denied by policy entry Tool(sentinel-771-open cargo build --release*)",
        ),
        (
            argv_call("sentinel-771-forever", &["build"]),
            "tool.invoke: no deadline",
        ),
        (
            argv_call("sentinel-771-rw", &["build"]),
            "role user: no capability entry for tool.invoke",
        ),
    ];
    for (verb, reason) in cases {
        let named = match &verb {
            Verb::ToolInvoke { call, .. } => (Some(call.entry.clone()), call.program.clone()),
            other => panic!("{other:?}"),
        };
        let parsed = !matches!(
            reason,
            "tool: malformed request: slot kind"
                | "tool: malformed request: no program"
                | "tool: malformed request: too many argv tokens"
        );
        let (bytes, recs) = raw_answer(&fx, verb).await;
        assert_eq!(bytes, unknown, "{reason}");
        assert_eq!(one_reason(&recs), ("tool.invoke", "deny", reason));
        assert_eq!(recs[0].object, None, "{reason}");
        assert_eq!(recs[0].outcome.posture, "unauthorized", "{reason}");
        let want = if parsed { named } else { (None, None) };
        assert_eq!(
            (recs[0].entry.clone(), recs[0].program.clone()),
            want,
            "{reason}"
        );
    }
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["test"])).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "role user: no capability entry for tool.invoke"
        )
    );
    let unsigned = tools_fixture("ti771-same-unsigned", true).with_signer(Arc::new(NoLaunchSigner));
    let (bytes, recs) = raw_answer(&unsigned, argv_call("sentinel-771-open", &["build"])).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: the obligation could not be signed"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
}

#[tokio::test]
async fn an_ungranted_open_call_is_refused_and_a_granted_one_permitted() {
    let fx = tools_fixture("ti771-open", true);
    let (unknown, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["test"])).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "role user: no capability entry for tool.invoke"
        )
    );
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["build", "--x"])).await;
    permitted_launch(&decoded(&bytes).await, &recs);
}

#[tokio::test]
async fn a_role_without_tool_invoke_is_refused_with_the_tools_configured() {
    let granted = tools_fixture("ti771-role-granted", true);
    let (unknown, _) = raw_answer(&granted, argv_call("sentinel-771-nope", &["build"])).await;
    let (bytes, recs) = raw_answer(&granted, argv_call("sentinel-771-open", &["build"])).await;
    permitted_launch(&decoded(&bytes).await, &recs);
    let fx = tools_fixture("ti771-role", false);
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["build"])).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "deny", "role user: no rule for tool.invoke")
    );
}

fn maxima_call() -> Verb {
    let long = "x".repeat(4096);
    let mut argv = vec!["build"];
    argv.extend(std::iter::repeat_n(
        long.as_str(),
        maknae_proto::tool::TOOL_ARGS_MAX - 1,
    ));
    argv_call("sentinel-771-open", &argv)
}

#[tokio::test]
async fn a_configured_call_at_the_grammar_maxima_is_decided() {
    let fx = tools_fixture("ti771-maxima", true);
    let mut cfg = maknae_config::transport_from_section(None).unwrap();
    cfg.prompt_max_bytes = 1 << 20;
    let records = Records::new(0);
    let (client, task, raw) = fx.start_with_config(maxima_call(), None, Arc::clone(&records), cfg);
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    let mut cursor = &bytes[..];
    let frame = common::read_answer(&mut cursor, maknae_proto::prompt_response_cap(1 << 20))
        .await
        .expect("a reply within the client's cap");
    let answer = maknae_proto::decode_response(&frame).unwrap();
    let ob = permitted_launch(&answer, &request_records(&records));
    let Some(WireAttr::List(argv)) = ob.params.get("argv") else {
        panic!("{ob:?}");
    };
    assert_eq!(argv.len(), maknae_proto::tool::TOOL_ARGS_MAX);
}

/// An open call whose request lies past the site's prompt cap and within its frame cap.
fn over_cap_call(prompt_max: usize) -> Verb {
    let (cap, frame) = (
        maknae_proto::prompt_request_cap(prompt_max),
        maknae_proto::task_request_cap(prompt_max),
    );
    let long = "x".repeat(4096);
    let mut argv = vec!["build".to_string()];
    while body(argv_call(
        "sentinel-771-open",
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
    ))
    .len()
        <= cap
    {
        argv.push(long.clone());
    }
    let verb = argv_call(
        "sentinel-771-open",
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let len = body(verb.clone()).len();
    assert!(cap < len && len <= frame, "{cap} < {len} <= {frame}");
    verb
}

#[tokio::test]
async fn a_configured_call_over_the_sites_prompt_cap_is_closed_and_recorded() {
    let fx = tools_fixture("ti771-overcap", true);
    let mut cfg = maknae_config::transport_from_section(None).unwrap();
    cfg.prompt_max_bytes = maknae_config::PROMPT_MAX_BYTES_FLOOR;
    let records = Records::new(0);
    let call = over_cap_call(cfg.prompt_max_bytes);
    let (mut client, task, raw) = fx.start_with_config(call, None, Arc::clone(&records), cfg);
    let _ = common::write_frame(&mut client, &raw).await;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes),
    )
    .await
    .expect("the daemon closes within 3s")
    .expect("reading until close");
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert!(bytes.is_empty(), "no reply frame");
    let recs = request_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome.result, "deny");
    assert!(
        recs[0]
            .outcome
            .reason
            .starts_with("request over the prompt request cap"),
        "{recs:?}"
    );
}

/// A stand-in helper whose own uid is the fixture's peer, rooted under the fixture.
fn stand_in_for(fx: &Fixture, ca: &TestCa, behaviour: Behaviour) -> StandIn {
    let run = fx.root.join("helper-run");
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    StandIn::new(
        &run,
        ca.trust(),
        TRUST_DOMAIN,
        fx.peer_uid,
        behaviour,
        Arc::new(|| Some(unix_now().as_millis() as u64)),
    )
    .unwrap()
}

/// The person's own loop client over the real kernel, launching through `stand_in`.
fn person_plane<'a>(
    fx: &'a Fixture,
    records: &Arc<Records>,
    stand_in: &StandIn,
) -> LoopPlane<NoKeys, RelayDial<'a>, maknae_loop::stand_in::StandInLauncher> {
    LoopPlane::with_dial(
        RelayDial {
            fx,
            records: Arc::clone(records),
            as_tool: None,
            first: Arc::default(),
            served: Arc::default(),
        },
        maknae_config::transport_from_section(None).unwrap(),
        None,
        maknae_proto::MAX_TOOL_CALL_ARGS_BYTES,
        NoKeys,
    )
    .with_launcher(stand_in.launcher())
}

fn argv_configured(entry: &str, argv: &[&str]) -> ConfiguredCall {
    ConfiguredCall {
        call_id: "c771".into(),
        entry: entry.into(),
        program: "cargo".into(),
        form: ConfiguredForm::Argv(argv.iter().map(|a| SecretText::new(*a)).collect()),
    }
}

fn shape_configured(
    entry: &str,
    program: &str,
    shape: &str,
    slots: &[(&str, &str)],
) -> ConfiguredCall {
    ConfiguredCall {
        call_id: "c771".into(),
        entry: entry.into(),
        program: program.into(),
        form: ConfiguredForm::Shape {
            shape: shape.into(),
            slots: slots
                .iter()
                .map(|(n, v)| ((*n).to_owned(), SecretText::new(*v)))
                .collect(),
            binding: None,
        },
    }
}

async fn run_configured(
    plane: &mut LoopPlane<NoKeys, RelayDial<'_>, maknae_loop::stand_in::StandInLauncher>,
    call: ConfiguredCall,
) -> ConfiguredOutcome {
    let stop = std::sync::atomic::AtomicBool::new(false);
    tokio::time::timeout(
        Duration::from_secs(20),
        maknae_agent::plane::Plane::configured(plane, common::CONV, None, &stop, call),
    )
    .await
    .expect("the configured call answers")
}

fn tool_records(records: &Records) -> Vec<AuditRecord> {
    request_records(records)
        .into_iter()
        .filter(|r| r.action == "tool.invoke")
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persons_granted_configured_call_is_launched_and_the_model_sees_its_exit_status() {
    let (ca, signer) = ca_signer();
    let fx = tools_fixture("ti771-person-launch", true).with_signer(signer);
    let stand_in = stand_in_for(&fx, &ca, Behaviour::Exit(0));
    let records = Records::new(0);
    let mut plane = person_plane(&fx, &records, &stand_in);
    let got = run_configured(
        &mut plane,
        argv_configured("sentinel-771-open", &["build", "x"]),
    )
    .await;
    let launches = stand_in.launches();
    assert_eq!(launches.len(), 1, "{:?}", stand_in.refusals());
    let Some(WireAttr::Str(invocation)) = launches[0].params.get("invocation.id") else {
        panic!("{:?}", launches[0]);
    };
    assert_eq!(
        got,
        ConfiguredOutcome::Exited {
            code: 0,
            released: Some(maknae_io::Zeroizing::new(String::new())),
            meta: maknae_proto::LaunchResultMeta {
                invocation: maknae_proto::InvocationId::parse_hex(invocation).unwrap(),
                exit: maknae_proto::MetaExit::Code(0),
                captured: 0,
                released: 0,
                cut: false,
                withheld: maknae_proto::Withheld::None,
            },
        }
    );
    assert_eq!(
        launches[0].params.get("subject.uid"),
        Some(&WireAttr::Int(i64::from(nix::unistd::geteuid().as_raw())))
    );
    assert_eq!(
        launches[0].params.get("argv"),
        Some(&WireAttr::List(vec!["build".into(), "x".into()]))
    );
    assert!(stand_in.refusals().is_empty());
    assert!(stand_in.running().is_empty());
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str()
        ),
        ("permit", "authorized")
    );
    assert_eq!(
        Some(WireAttr::Str(recs[0].object.clone().unwrap())),
        launches[0].params.get("invocation.id").cloned()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persons_refused_calls_all_read_not_available_and_launch_nothing() {
    let (ca, signer) = ca_signer();
    let fx = tools_fixture("ti771-person-refused", true).with_signer(signer);
    let stand_in = stand_in_for(&fx, &ca, Behaviour::Exit(0));
    let records = Records::new(0);
    let mut plane = person_plane(&fx, &records, &stand_in);
    let wrong_kind = shape_configured(
        "sentinel-771-open",
        "cargo",
        maknae_proto::tool::ARGV_SHAPE,
        &[(maknae_proto::tool::ARGV_SLOT, "build")],
    );
    let calls = [
        argv_configured("sentinel-771-open", &["test"]),
        shape_configured("sentinel-771-issues", "gh", "sentinel-771-shape", &[]),
        argv_configured("sentinel-771-open", &["build", "--release"]),
        wrong_kind,
        argv_configured("sentinel-771-nope", &["build"]),
    ];
    for call in calls {
        let what = format!("{call:?}");
        assert_eq!(
            run_configured(&mut plane, call).await,
            ConfiguredOutcome::NotAvailable,
            "{what}"
        );
    }
    assert!(stand_in.running().is_empty());
    assert!(stand_in.launches().is_empty());
    assert!(stand_in.refusals().is_empty());
    let reasons: Vec<(String, String)> = tool_records(&records)
        .iter()
        .map(|r| (r.outcome.result.clone(), r.outcome.reason.clone()))
        .collect();
    assert_eq!(
        reasons,
        [
            ("deny", "role user: no capability entry for tool.invoke"),
            ("deny", "tool: shape not enabled for sentinel-771-issues/gh"),
            (
                "deny",
                "denied by policy entry Tool(sentinel-771-open cargo build --release*)"
            ),
            ("deny", "tool: malformed request: argv call: slots"),
            ("deny", "tool: unknown or disabled entry"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
}

const FORGE_768: &str = "sentinel-768.forge";
const BASE_768: &str = "alice/sentinel-768";
const TOOLS_768: &str = concat!(
    "  sentinel-874-reattach-pos:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      git: { subcommands: [\"fetch *\"], timeout: 1m }\n",
    "  sentinel-768-pos:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      git: { subcommands: [\"fetch *\"], timeout: 1m }\n",
    "  sentinel-768-change:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      gh: { grammar: gh, shapes: [pr.view], timeout: 2m }\n",
    "  sentinel-768-gh:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: { via: maknae-proxy, sites: [api.github.com, sentinel-768.forge] }\n",
    "    workspace: none\n",
    "    credential: github-read\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      gh: { grammar: gh, shapes: [issue.view], timeout: 2m }\n",
    "  sentinel-874-gh-env:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: { via: maknae-proxy, sites: [sentinel-768.forge] }\n",
    "    workspace: none\n",
    "    credential: github-env\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      gh: { grammar: gh, shapes: [issue.view], timeout: 2m }\n",
    "  sentinel-768-silent:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: { via: maknae-proxy, sites: [sentinel-768.forge] }\n",
    "    workspace: none\n",
    "    credential: github-silent\n",
    "    output_to_model: redacted\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      gh: { grammar: gh, shapes: [issue.view], timeout: 2m }\n",
    "  sentinel-768-nobind:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: { via: maknae-proxy, sites: [sentinel-768.forge] }\n",
    "    workspace: none\n",
    "    credential: github-read\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      gh: { subcommands: [\"api *\"], timeout: 1m }\n",
    "  sentinel-768-vault:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    credential: vault-read\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      vault: { subcommands: [\"read *\"], timeout: 1m }\n",
);
const CLASSES_768: &str = concat!(
    "  github-read:\n",
    "    kind: github-machine-user\n",
    "    delivery: [env:GH_TOKEN, git-credential-file]\n",
    "  github-env:\n",
    "    kind: github-machine-user\n",
    "    delivery: [env:GH_TOKEN]\n",
    "  github-silent:\n",
    "    kind: github-machine-user\n",
    "  vault-read:\n",
    "    kind: vault-child-token\n",
    "    delivery: [env:VAULT_TOKEN]\n",
);
const OTHER_768: &str = "sentinel-768-other.forge";
const GITEA_768: &str = "sentinel-768-gitea.forge";

fn bound_fixture(tag: &str) -> Fixture {
    let grants = format!(
        "{GRANTS_771}, \"Tool(sentinel-768-change gh:pr.view)\", \"Tool(sentinel-768-pos git fetch *)\", \"Tool(sentinel-768-gh gh:issue.view)\", \"Tool(sentinel-874-gh-env gh:issue.view)\", \"Tool(sentinel-768-silent gh:issue.view)\", \"Tool(sentinel-768-nobind gh api *)\", \"Tool(sentinel-768-vault vault read *)\", \"Tool(sentinel-874-reattach-pos git fetch *)\""
    );
    Fixture::with_rules(
        tag,
        &["Read", "Write"],
        &[SITE_DENY_771],
        &format!(
            "roles:\n  user:\n    allow: [\"tool.catalog\", \"tool.invoke\", \"session.new\"]\n    permissions:\n      allow: [{grants}]\n"
        ),
    )
    .with_tools(&format!(
        "{}{TOOLS_768}",
        common::TOOLS_771.replacen("tools:\n", &format!("{CLASSES_768}tools:\n"), 1)
    ))
}

fn pair_768(server: &str, base: &str) -> maknae_proto::BindingRequest {
    maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
        server: server.into(),
        base: base.into(),
        change: None,
    })
}

fn live_768() -> Arc<maknae_kernel::LiveConfig> {
    let site = maknae_config::forges_from_section(Some(
        &maknae_config::load_str(&format!(
            "- {{ name: sentinel-768-site, kind: git, host: {FORGE_768}, provider: github }}\n- {{ name: sentinel-768-other, kind: git, host: {OTHER_768}, provider: github }}\n"
        ))
        .unwrap(),
    ))
    .unwrap();
    Arc::new(maknae_kernel::LiveConfig::with_forges_for_test(
        Default::default(),
        None,
        site,
    ))
}

async fn open_bound(fx: &Fixture, wanted: &[(&str, &str)]) -> String {
    open_scoped(fx, wanted, Vec::new()).await
}

async fn open_scoped(
    fx: &Fixture,
    wanted: &[(&str, &str)],
    forges: Vec<maknae_proto::PersonalForge>,
) -> String {
    let cwd = fx.root.join("work");
    std::fs::create_dir_all(&cwd).unwrap();
    let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
    let records = Records::new(0);
    let (client, task, body) = fx.start_with_live(
        fx.authorizer(),
        live_768(),
        Verb::SessionNew {
            cwd: cwd.to_str().unwrap().into(),
            sensitive: Vec::new(),
            bindings: wanted.iter().map(|(s, b)| pair_768(s, b)).collect(),
            forges,
        },
        Some(fd),
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    match Fixture::exchange(client, task, &body).await.unwrap().result {
        RespResult::Ok(Payload::ConversationOpened(v)) => v.conversation.as_str().to_owned(),
        other => panic!(
            "session.new refused: {other:?} {:?}",
            request_records(&records)
        ),
    }
}

fn citing(verb: Verb, conversation: &str) -> Verb {
    let Verb::ToolInvoke { call, .. } = verb else {
        unreachable!("a ToolInvoke")
    };
    Verb::ToolInvoke {
        call,
        conversation: Some(conversation.into()),
    }
}

fn selecting(mut verb: Verb, index: u64) -> Verb {
    let Verb::ToolInvoke { call, .. } = &mut verb else {
        unreachable!("a ToolInvoke")
    };
    call.slots.insert(
        maknae_proto::tool::BINDING_SLOT.into(),
        SlotValue::Integer(index),
    );
    verb
}

async fn answer_768(fx: &Fixture, verb: Verb) -> (Vec<u8>, Vec<AuditRecord>) {
    let records = Records::new(0);
    let (client, task, raw) = fx.start_with_live(
        fx.authorizer(),
        live_768(),
        verb,
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    (bytes, request_records(&records))
}

fn view_768(entry: &str) -> Verb {
    configured(entry, Some("gh"), "issue.view", vec![("number", text("7"))])
}

fn positional(entry: &str, program: &str, argv: &[&str]) -> Verb {
    configured(
        entry,
        Some(program),
        maknae_proto::tool::ARGV_SHAPE,
        vec![(
            maknae_proto::tool::ARGV_SLOT,
            SlotValue::Args(argv.iter().map(|a| SecretText::new(*a)).collect()),
        )],
    )
}

fn view_change() -> Verb {
    configured("sentinel-768-change", Some("gh"), "pr.view", vec![])
}

fn pos_fetch() -> Verb {
    configured(
        "sentinel-768-pos",
        Some("git"),
        maknae_proto::tool::ARGV_SHAPE,
        vec![(
            maknae_proto::tool::ARGV_SLOT,
            SlotValue::Args(vec![SecretText::new("fetch"), SecretText::new("origin")].into()),
        )],
    )
}

const UNRESOLVED_BASE: (&str, &str, &str) = (
    "tool.invoke",
    "deny",
    "tool: malformed request: bound git.base: unresolved",
);

#[tokio::test]
async fn a_persons_grant_on_a_bound_shape_is_decided_on_its_conversation() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-bound").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(
        ob.params.get("argv"),
        Some(&WireAttr::List(
            ["issue", "view", "7", "-R", BASE_768]
                .map(String::from)
                .into()
        ))
    );
}

#[tokio::test]
async fn a_shape_without_a_cited_conversation_is_refused_at_render() {
    let fx = bound_fixture("ti768-uncited");
    let _conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = raw_answer(&fx, view_issue("7")).await;
    assert_eq!(one_reason(&recs), UNRESOLVED_BASE);
    let (uniform, _) = raw_answer(&fx, argv_call("sentinel-771-nope", &["build"])).await;
    assert_eq!(bytes, uniform);
}

#[tokio::test]
async fn another_persons_conversation_contributes_no_binding() {
    let fx = bound_fixture("ti768-other");
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let mut other = bound_fixture("ti768-other-b");
    other.conversations = Arc::clone(&fx.conversations);
    other.peer_uid += 1;
    let (_, recs) = raw_answer(&other, citing(view_issue("7"), &conv)).await;
    assert_eq!(one_reason(&recs), UNRESOLVED_BASE);
}

#[tokio::test]
async fn a_change_shape_does_not_render_for_a_person() {
    let fx = bound_fixture("ti768-change");
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (_, recs) = raw_answer(&fx, citing(view_change(), &conv)).await;
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: malformed request: bound git.change: unresolved"
        )
    );
}

#[tokio::test]
async fn two_remotes_need_a_selection() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-two").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, "alice/one"), (FORGE_768, "alice/two")]).await;
    let (_, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: malformed request: the work has 2 bindings; the call must select one"
        )
    );
    let (bytes, recs) = answer_768(
        &fx,
        selecting(citing(view_768("sentinel-768-gh"), &conv), 1),
    )
    .await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(
        ob.params.get("argv"),
        Some(&WireAttr::List(
            ["issue", "view", "7", "-R", "alice/two"]
                .map(String::from)
                .into()
        ))
    );
    let invocation = maknae_proto::InvocationId::parse_hex(param_str(&ob, "invocation.id"));
    let held = fx
        .launches()
        .lookup(&invocation.unwrap(), std::time::SystemTime::now())
        .expect("the launch is in the ledger");
    assert_eq!(held.binding, Some(1), "a reattach selects the same binding");
}

#[tokio::test]
async fn a_positional_call_uses_the_conversations_binding() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-pos").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = raw_answer(&fx, citing(pos_fetch(), &conv)).await;
    permitted_launch(&decoded(&bytes).await, &recs);
    let (_, recs) = raw_answer(&fx, pos_fetch()).await;
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: missing binding git for sentinel-768-pos"
        )
    );
    let (_, recs) = raw_answer(&fx, in_conversation(pos_fetch())).await;
    assert_eq!(
        recs[0].outcome.reason,
        "tool: missing binding git for sentinel-768-pos"
    );
}

#[tokio::test]
async fn the_snapshot_decides_the_call() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-snapshot").with_signer(signer);
    let x = open_bound(&fx, &[(FORGE_768, "alice/x")]).await;
    let _y = open_bound(&fx, &[(FORGE_768, "alice/y")]).await;
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &x)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(
        ob.params.get("argv"),
        Some(&WireAttr::List(
            ["issue", "view", "7", "-R", "alice/x"]
                .map(String::from)
                .into()
        ))
    );
}

fn set_of(items: &[&str]) -> WireAttr {
    WireAttr::Set(items.iter().map(|s| s.to_string()).collect())
}

async fn refused_768(fx: &Fixture, verb: Verb, reason: &str) {
    let (bytes, recs) = answer_768(fx, verb).await;
    assert_eq!(one_reason(&recs), ("tool.invoke", "deny", reason));
    let answer = decoded(&bytes).await;
    assert_eq!(answer.obligations, None, "{answer:?}");
    let (uniform, _) = raw_answer(fx, argv_call("sentinel-771-nope", &["build"])).await;
    assert_eq!(bytes, uniform, "{reason}");
}

#[tokio::test]
async fn a_persons_bound_gh_permit_names_its_own_forge_credential() {
    let (ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-own").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    let got = |k: &str| ob.params.get(k).cloned();
    assert_eq!(got("credential"), Some(WireAttr::Str("github-read".into())));
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_SOURCE),
        Some(WireAttr::Str(maknae_proto::launch::OWN_FORGE.into()))
    );
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_SERVER),
        Some(WireAttr::Str(FORGE_768.into()))
    );
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_DELIVERY),
        Some(set_of(&["env:GH_TOKEN", "git-credential-file"]))
    );
    assert_eq!(
        maknae_vault::launch_sig::verify_launch(&ca.trust(), TRUST_DOMAIN, &ob, unix_now()),
        Ok(())
    );
}

#[tokio::test]
async fn a_gitea_binding_never_gets_a_github_class_credential() {
    let fx = bound_fixture("ti768-gitea");
    let gitea = maknae_proto::PersonalForge {
        name: "sentinel-768-gitea".into(),
        kind: "git".into(),
        host: GITEA_768.into(),
        provider: "gitea".into(),
    };
    let conv = open_scoped(
        &fx,
        &[(FORGE_768, BASE_768), (GITEA_768, "alice/upstream")],
        vec![gitea],
    )
    .await;
    refused_768(
        &fx,
        selecting(citing(view_768("sentinel-768-gh"), &conv), 1),
        "tool: sentinel-768-gh's credential is for github, not gitea",
    )
    .await;
}

#[tokio::test]
async fn credential_server_still_must_be_a_site() {
    let fx = bound_fixture("ti768-sites");
    let conv = open_bound(&fx, &[(OTHER_768, BASE_768)]).await;
    refused_768(
        &fx,
        citing(view_768("sentinel-768-gh"), &conv),
        "tool: sentinel-768-other.forge is not a site of sentinel-768-gh",
    )
    .await;
}

#[tokio::test]
async fn a_forge_removed_since_open_is_refused() {
    let fx = bound_fixture("ti768-removed");
    let gone = "sentinel-768-gone.forge";
    let id = maknae_proto::ConversationId::parse(common::CONV).unwrap();
    let fence = fx.conversations.get(&id).unwrap().fence;
    let bindings = vec![maknae_proto::Binding::Git(maknae_proto::GitBinding {
        server: gone.into(),
        base: BASE_768.into(),
        head: None,
        change: None,
    })];
    let forges = vec![
        maknae_proto::PersonalForge {
            name: "sentinel-768-gone".into(),
            kind: "git".into(),
            host: gone.into(),
            provider: "sentinel-768-retired".into(),
        },
        maknae_proto::PersonalForge {
            name: "sentinel-768-moved".into(),
            kind: "git".into(),
            host: "sentinel-768-moved.forge".into(),
            provider: "github".into(),
        },
    ];
    fx.conversations
        .update(&id, fence, &mut |rec| {
            assert_eq!(rec.owner, fx.peer_uid);
            rec.bindings = bindings.clone();
            rec.forges = forges.clone();
        })
        .unwrap();
    refused_768(
        &fx,
        in_conversation(view_768("sentinel-768-gh")),
        "tool: sentinel-768-gone.forge is no longer the host of one forge",
    )
    .await;
    let site = bound_fixture("ti768-removed-site");
    let conv = open_bound(&site, &[(FORGE_768, BASE_768)]).await;
    let (_, recs) = raw_answer(&site, citing(view_768("sentinel-768-gh"), &conv)).await;
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: sentinel-768.forge is no longer the host of one forge"
        )
    );
}

#[tokio::test]
async fn a_forge_class_is_refused_for_a_person_citing_no_conversation() {
    let fx = bound_fixture("ti768-nobind");
    refused_768(
        &fx,
        positional("sentinel-768-nobind", "gh", &["api", "x"]),
        "tool: sentinel-768-nobind needs a binding for its credential",
    )
    .await;
}

#[tokio::test]
async fn a_forge_class_is_refused_for_a_person_whose_conversation_has_no_binding() {
    let fx = bound_fixture("ti768-nobind-conv");
    let conv = open_bound(&fx, &[]).await;
    refused_768(
        &fx,
        citing(
            positional("sentinel-768-nobind", "gh", &["api", "x"]),
            &conv,
        ),
        "tool: sentinel-768-nobind needs a binding for its credential",
    )
    .await;
}

#[tokio::test]
async fn a_forge_class_that_delivers_nothing_is_refused_for_a_person() {
    let fx = bound_fixture("ti768-silent");
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    refused_768(
        &fx,
        citing(view_768("sentinel-768-silent"), &conv),
        "tool: credential class github-silent delivers nothing",
    )
    .await;
}

#[tokio::test]
async fn a_vault_class_is_unchanged_for_a_person() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-vault").with_signer(signer);
    let (bytes, recs) = answer_768(
        &fx,
        positional("sentinel-768-vault", "vault", &["read", "x"]),
    )
    .await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(
        ob.params.get("credential"),
        Some(&WireAttr::Str("vault-read".into()))
    );
    for key in [
        maknae_proto::launch::CREDENTIAL_SOURCE,
        maknae_proto::launch::CREDENTIAL_SERVER,
        maknae_proto::launch::CREDENTIAL_DELIVERY,
    ] {
        assert_eq!(ob.params.get(key), None, "{key}");
    }
}

#[tokio::test]
async fn a_persons_positional_call_with_one_binding_names_its_own_credential() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-pos-one").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = answer_768(
        &fx,
        citing(
            positional("sentinel-768-nobind", "gh", &["api", "x"]),
            &conv,
        ),
    )
    .await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    let got = |k: &str| ob.params.get(k).cloned();
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_SOURCE),
        Some(WireAttr::Str(maknae_proto::launch::OWN_FORGE.into()))
    );
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_SERVER),
        Some(WireAttr::Str(FORGE_768.into()))
    );
    assert_eq!(
        got(maknae_proto::launch::CREDENTIAL_DELIVERY),
        Some(set_of(&["env:GH_TOKEN", "git-credential-file"]))
    );
}

#[tokio::test]
async fn a_persons_positional_call_with_two_bindings_is_refused_for_a_forge_class() {
    let fx = bound_fixture("ti768-pos-two");
    let conv = open_bound(&fx, &[(FORGE_768, "alice/one"), (FORGE_768, "alice/two")]).await;
    refused_768(
        &fx,
        citing(
            positional("sentinel-768-nobind", "gh", &["api", "x"]),
            &conv,
        ),
        "tool: sentinel-768-nobind needs a binding for its credential",
    )
    .await;
}

#[tokio::test]
async fn a_non_credential_positional_call_with_two_bindings_is_unchanged() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti768-pos-plain").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, "alice/one"), (FORGE_768, "alice/two")]).await;
    let (bytes, recs) = answer_768(&fx, citing(pos_fetch(), &conv)).await;
    let ob = permitted_launch(&decoded(&bytes).await, &recs);
    assert_eq!(ob.params.get(maknae_proto::launch::CREDENTIAL_SOURCE), None);
}

fn proxy_identity(answer: &Response) -> Option<maknae_proto::ProxyIdentityHex> {
    match &answer.result {
        RespResult::Ok(Payload::ToolPermittedProxy { identity, .. }) => Some(identity.clone()),
        _ => None,
    }
}

fn pull_identity(answer: &Response) -> Option<maknae_proto::ProxyIdentityHex> {
    match &answer.result {
        RespResult::Ok(Payload::ToolPermittedProxy { pull, .. }) => Some(pull.clone()),
        RespResult::Ok(Payload::ToolPermitted { pull }) => pull.clone(),
        _ => None,
    }
}

#[tokio::test]
async fn a_proxy_entry_is_answered_with_an_identity_that_resolves_to_its_grant() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti566-proxy").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let before = std::time::SystemTime::now();
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let answer = decoded(&bytes).await;
    let ob = permitted_launch(&answer, &recs);
    let identity = proxy_identity(&answer).expect("a proxy identity");
    let grant = fx
        .proxies()
        .resolve(&identity, std::time::SystemTime::now())
        .expect("the identity resolves");
    assert_eq!(grant.invocation.to_hex(), param_str(&ob, "invocation.id"));
    assert_eq!(grant.run_as_uid, fx.peer_uid);
    assert_eq!(grant.role, "user");
    assert_eq!(
        Some(grant.subject.as_str()),
        fx.peer_user
            .as_deref()
            .or(Some(format!("uid:{}", fx.peer_uid).as_str()))
    );
    assert_eq!(grant.stamp, maknae_kernel::GrantStamp::Client);
    assert_eq!(
        grant
            .sites
            .iter()
            .map(|s| s.canonical())
            .collect::<Vec<_>>(),
        ["api.github.com", "sentinel-768.forge"]
    );
    let Some(WireAttr::Int(deadline)) = ob.params.get("deadline") else {
        panic!("{ob:?}");
    };
    let expiry = grant
        .expires_at
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(expiry.as_millis(), u128::try_from(*deadline).unwrap());
    assert!(grant.expires_at > before);
    assert!(fx.proxies().resolve(&identity, grant.expires_at).is_none());
    let spread = format!("{ob:?} {recs:?}");
    assert!(!spread.contains(identity.as_str()));
}

#[tokio::test]
async fn a_full_identity_map_refuses_tool_invoke_unavailable_and_records_the_full_reason_once() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti784-full")
        .with_signer(signer)
        .with_proxy_caps(2, 2);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let answer = decoded(&bytes).await;
    permitted_launch(&answer, &recs);
    assert!(proxy_identity(&answer).is_some());
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let answer = decoded(&bytes).await;
    assert!(
        matches!(answer.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{answer:?}"
    );
    assert_eq!(answer.obligations, None, "{answer:?}");
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: the proxy identity map is full"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
    assert_eq!(fx.proxies().len(), 2);
}

#[tokio::test]
async fn a_none_network_entry_mints_only_its_pull_identity() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti566-none").with_signer(signer);
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["build", "--x"])).await;
    let answer = decoded(&bytes).await;
    permitted_launch(&answer, &recs);
    assert!(proxy_identity(&answer).is_none());
    assert!(pull_identity(&answer).is_some());
    assert_eq!(fx.proxies().len(), 1);
}

#[tokio::test]
async fn every_local_permit_carries_a_pull_identity_for_its_image() {
    let (_ca, signer) = ca_signer();
    let fx = bound_fixture("ti808-pull").with_signer(signer);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let (bytes, recs) = answer_768(&fx, citing(view_768("sentinel-768-gh"), &conv)).await;
    let answer = decoded(&bytes).await;
    let ob = permitted_launch(&answer, &recs);
    assert_eq!(param_str(&ob, "proxy.address"), "127.0.0.1:3128");
    let (tool, pull) = (
        proxy_identity(&answer).expect("a tool identity"),
        pull_identity(&answer).expect("a pull identity"),
    );
    assert_ne!(tool.as_str(), pull.as_str());
    let now = std::time::SystemTime::now();
    let (tool, pull) = (
        fx.proxies().resolve(&tool, now).unwrap(),
        fx.proxies().resolve(&pull, now).unwrap(),
    );
    assert_eq!(
        pull.origin,
        maknae_kernel::GrantOrigin::Pull {
            entry: "sentinel-768-gh".into(),
            image_ref: param_str(&ob, "image.ref").into(),
        }
    );
    assert_eq!(
        pull.sites.iter().map(|s| s.canonical()).collect::<Vec<_>>(),
        ["*"]
    );
    assert_eq!(
        (
            pull.invocation,
            pull.run_as_uid,
            pull.expires_at,
            &pull.subject
        ),
        (
            tool.invocation,
            tool.run_as_uid,
            tool.expires_at,
            &tool.subject
        )
    );
    let spread = format!("{ob:?} {recs:?}");
    assert!(!spread.contains(pull_identity(&answer).unwrap().as_str()));
}

// #874: the kernel orders a ToolRun from the rootful runner and relays its I/O.

mod runner;
use maknae_io::credential::LaunchCredentials;
use maknae_kernel::launch_order::{Launching, RunnerTarget};
use maknae_proto::launch_wire::{LaunchInputsWire, LaunchRefusalCode, OutputStream, WireExit};
use maknae_proto::run_order::{RunDown, RunOutput};
use runner::{Runner, Script, Settled, Up};

const GRANTS_874: &str = "roles:\n  user:\n    allow: [\"tool.invoke\"]\n    permissions:\n      allow: [\"Tool(sentinel-771-open cargo build *)\"]\n";

/// The rootful fixture whose launches the kernel signs with `ca`'s kernel leaf.
fn run_fixture(tag: &str) -> (Fixture, TestCa) {
    let (ca, signer) = ca_signer();
    let fx = Fixture::with_rules(tag, &["Read", "Write"], &[], GRANTS_874)
        .with_tools(common::TOOLS_771)
        .with_signer(signer)
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    (fx, ca)
}

fn launching(runner: &Runner, ca: &TestCa, budget: (u32, u32)) -> Launching {
    let trust = ca.trust();
    Launching {
        people: Some(Arc::new(RunnerTarget::new(
            maknae_vault::Audience::People,
            runner.dial(),
        ))),
        agents: None,
        budget: maknae_kernel::relay::RelayBudget::new(budget.0, budget.1),
        verify: Some(Arc::new(move |ob: &WireObligation| {
            maknae_vault::launch_sig::verify_launch(&trust, TRUST_DOMAIN, ob, unix_now()).is_ok()
        })),
        ..Launching::default()
    }
}

fn run(entry: &str, argv: &[&str]) -> Verb {
    let Verb::ToolInvoke { call, conversation } = argv_call(entry, argv) else {
        unreachable!("a ToolInvoke")
    };
    Verb::ToolRun { call, conversation }
}

fn front_credentials() -> LaunchCredentials {
    let mut credentials = LaunchCredentials::new([0; 16]);
    maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(b"sentinel-874-token".to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(
            &mut credentials,
            maknae_io::credential::CredentialSlot::env_var("SENTINEL_874").unwrap(),
        )
        .unwrap();
    credentials
}

/// A `ToolRun`'s request, unless `body` is empty, then its credential frame and its inputs.
async fn send_run(
    client: &mut tokio::io::DuplexStream,
    body: &[u8],
    credentials: &LaunchCredentials,
    stdin: &[u8],
) {
    if !body.is_empty() {
        common::write_frame(client, body).await.unwrap();
    }
    maknae_launch_gate::credential_frame::write_credentials(client, credentials)
        .await
        .unwrap();
    let inputs = LaunchInputsWire {
        stdin: Some(maknae_proto::Bytes::new(maknae_io::Zeroizing::new(
            stdin.to_vec(),
        ))),
        files: Vec::new(),
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&inputs, &mut cbor).unwrap();
    maknae_proto::write_frame(client, maknae_proto::FrameClass::LaunchInput, &cbor)
        .await
        .unwrap();
}

struct Ran {
    asked: bool,
    answer: Response,
    output: Vec<RunOutput>,
    exit: Option<RunDown>,
    /// What the kernel wrote after its ask for the credentials, if it asked.
    bytes: Vec<u8>,
}

fn started(answer: &Response) -> maknae_proto::InvocationId {
    match &answer.result {
        RespResult::Ok(Payload::RunStarted { invocation, .. }) => *invocation,
        other => panic!("not started: {other:?}"),
    }
}

/// Everything the kernel writes the front end, read until it closes.
async fn read_run(client: &mut tokio::io::DuplexStream) -> Ran {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut bytes))
        .await
        .expect("the kernel closes within the bound")
        .unwrap();
    let mut cursor = &bytes[..];
    let mut frame = common::read_frame(&mut cursor, 1 << 20).await.unwrap();
    let asked = matches!(
        maknae_proto::decode_response(&frame).unwrap().result,
        RespResult::Ok(Payload::RunCredentials { .. })
    );
    let after = cursor;
    if asked {
        frame = common::read_frame(&mut cursor, 1 << 20).await.unwrap();
    }
    let answer = maknae_proto::decode_response(&frame).unwrap();
    let mut output = Vec::new();
    let mut exit = None;
    if matches!(answer.result, RespResult::Ok(Payload::RunStarted { .. })) {
        while let Ok(frame) = runner::read_framed::<RunOutput, _>(&mut cursor).await {
            let end = matches!(frame, RunOutput::End { .. });
            output.push(frame);
            if end {
                exit = runner::read_framed::<RunDown, _>(&mut cursor).await.ok();
                break;
            }
        }
    }
    Ran {
        asked,
        answer,
        output,
        exit,
        bytes: if asked { after.to_vec() } else { bytes },
    }
}

/// The decision records, without the launch outcomes.
fn decisions(recs: Vec<AuditRecord>) -> Vec<AuditRecord> {
    recs.into_iter()
        .filter(|r| r.action != "launch.outcome")
        .collect()
}

/// One `ToolRun` in `session` under `live`, read to the kernel's close.
async fn tool_run_live(
    fx: &Fixture,
    session: maknae_kernel::SessionRecord,
    live: Arc<maknae_kernel::LiveConfig>,
    verb: Verb,
    fd: Option<OwnedFd>,
    credentials: &LaunchCredentials,
) -> (Ran, Vec<AuditRecord>) {
    let (ran, recs) =
        tool_run_recorded(fx, session, live, verb, fd, credentials, Records::new(0)).await;
    (ran, decisions(recs))
}

/// [`tool_run_live`] into `records`, every request record returned.
async fn tool_run_recorded(
    fx: &Fixture,
    session: maknae_kernel::SessionRecord,
    live: Arc<maknae_kernel::LiveConfig>,
    verb: Verb,
    fd: Option<OwnedFd>,
    credentials: &LaunchCredentials,
    records: Arc<Records>,
) -> (Ran, Vec<AuditRecord>) {
    let (mut client, task, body) = fx.start_in(
        Arc::new(session),
        fx.authorizer(),
        live,
        verb,
        fd,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    send_run(&mut client, &body, credentials, b"sentinel-874-stdin").await;
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    (ran, request_records(&records))
}

async fn tool_run_in(
    fx: &Fixture,
    session: maknae_kernel::SessionRecord,
    verb: Verb,
    fd: Option<OwnedFd>,
    credentials: &LaunchCredentials,
) -> (Ran, Vec<AuditRecord>) {
    let live = Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None));
    tool_run_live(fx, session, live, verb, fd, credentials).await
}

async fn tool_run(
    fx: &Fixture,
    verb: Verb,
    credentials: &LaunchCredentials,
) -> (Ran, Vec<AuditRecord>) {
    tool_run_in(fx, fx.session(), verb, None, credentials).await
}

fn out(text: &[u8]) -> RunOutput {
    RunOutput::Chunk {
        stream: OutputStream::Stdout,
        bytes: maknae_proto::Bytes::new(maknae_io::Zeroizing::new(text.to_vec())),
    }
}

fn script(exit: i32) -> Script {
    Script {
        output: vec![out(b"sentinel-874-out")],
        exit: WireExit::Code(exit),
        ..Script::default()
    }
}

/// The person's plane in `mode`, over a kernel whose people runner is `runner`, launching
/// through a stand-in helper when it launches for itself.
async fn person_in(
    tag: &str,
    mode: maknae_config::RuntimeMode,
) -> (ConfiguredOutcome, Runner, StandIn, Vec<AuditRecord>) {
    let (fx, ca) = run_fixture(tag);
    let runner = Runner::start(&ca, script(0));
    let fx = fx
        .with_launching(launching(&runner, &ca, (4, 4)))
        .with_runtime_mode(mode);
    let stand_in = stand_in_for(&fx, &ca, Behaviour::Exit(0));
    let records = Records::new(0);
    let mut plane = person_plane(&fx, &records, &stand_in).launching_in(mode);
    let got = run_configured(
        &mut plane,
        argv_configured("sentinel-771-open", &["build", "x"]),
    )
    .await;
    (got, runner, stand_in, tool_records(&records))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_in_rootful_mode_runs_through_the_kernel() {
    let (got, runner, stand_in, recs) =
        person_in("ti874-person-rootful", maknae_config::RuntimeMode::Rootful).await;
    let orders = runner.seen(|s| s.orders.clone());
    assert_eq!(orders.len(), 1, "{got:?} {recs:?}");
    let ConfiguredOutcome::Exited { code: 0, meta, .. } = &got else {
        panic!("{got:?}");
    };
    assert_eq!(meta.invocation, orders[0].invocation);
    assert_eq!(
        orders[0].obligation.params.get("argv"),
        Some(&WireAttr::List(vec!["build".into(), "x".into()]))
    );
    assert_eq!(
        orders[0].obligation.params.get("subject.uid"),
        Some(&WireAttr::Int(i64::from(nix::unistd::geteuid().as_raw())))
    );
    assert!(stand_in.launches().is_empty());
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome.result, "permit");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persons_order_names_no_agent_and_no_task() {
    let (got, runner, _, recs) =
        person_in("ti875-person-scope", maknae_config::RuntimeMode::Rootful).await;
    let orders = runner.seen(|s| s.orders.clone());
    assert_eq!(orders.len(), 1, "{got:?} {recs:?}");
    assert_eq!(
        orders[0].scope,
        maknae_proto::desired::WorkScope {
            uid: nix::unistd::geteuid().as_raw(),
            agent: None,
            task: None,
            since: 0,
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_in_rootless_mode_keeps_the_helper_path() {
    let (got, runner, stand_in, recs) = person_in(
        "ti874-person-rootless",
        maknae_config::RuntimeMode::Rootless,
    )
    .await;
    assert!(
        matches!(got, ConfiguredOutcome::Exited { code: 0, .. }),
        "{got:?} {recs:?}"
    );
    assert_eq!(stand_in.launches().len(), 1, "{:?}", stand_in.refusals());
    assert!(runner.seen(|s| s.orders.is_empty()));
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome.result, "permit");
}

fn not_authorized(answer: &Response) -> bool {
    matches!(&answer.result, RespResult::Err(e)
        if e.code == ProtoErrCode::Unauthorized && e.message == "not authorized")
}

#[tokio::test]
async fn a_granted_tool_run_is_ordered_and_its_output_relayed() {
    let (fx, ca) = run_fixture("ti874-granted");
    let runner = Runner::start(&ca, script(3));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build", "--x"]),
        &front_credentials(),
    )
    .await;
    let invocation = started(&ran.answer);
    assert_eq!(ran.answer.obligations, None);
    assert_eq!(
        ran.output,
        vec![out(b"sentinel-874-out"), RunOutput::End { cut: false }]
    );
    assert_eq!(ran.exit, Some(RunDown::Exit(WireExit::Code(3))));
    runner
        .until(|s| s.ups.contains(&Up::Delivered(invocation)))
        .await;
    let (order, credentials, stdin) = runner.seen(|s| {
        (
            s.orders.clone(),
            s.credentials
                .iter()
                .map(|c| (c.invocation(), c.slots().count()))
                .collect::<Vec<_>>(),
            s.stdin.clone(),
        )
    });
    let [order] = order.try_into().unwrap();
    assert_eq!(order.invocation, invocation);
    assert_eq!(
        maknae_vault::launch_sig::verify_launch(
            &ca.trust(),
            TRUST_DOMAIN,
            &order.obligation,
            unix_now()
        ),
        Ok(())
    );
    assert_eq!(
        param_str(&order.obligation, "invocation.id"),
        invocation.to_hex()
    );
    assert_eq!(
        order.obligation.params.get("subject.uid"),
        Some(&WireAttr::Int(i64::from(fx.peer_uid)))
    );
    assert_eq!(credentials, vec![(invocation.0, 1)]);
    assert_eq!(stdin, vec![Some(b"sentinel-874-stdin".to_vec())]);
    assert_eq!(one_reason(&recs), ("tool.invoke", "permit", "authorized"));
    assert_eq!(
        recs[0].object.as_deref(),
        Some(invocation.to_hex().as_str())
    );
    assert_eq!(recs[0].entry.as_deref(), Some("sentinel-771-open"));
    assert!(fx
        .launches()
        .lookup(&invocation, std::time::SystemTime::now())
        .is_some());
}

fn as_run(verb: Verb) -> Verb {
    let Verb::ToolInvoke { call, conversation } = verb else {
        unreachable!("a ToolInvoke")
    };
    Verb::ToolRun { call, conversation }
}

#[tokio::test]
async fn the_order_carries_the_identities_and_no_front_end_frame_does() {
    let (ca, signer) = ca_signer();
    let fx = bound_fixture("ti874-identities")
        .with_signer(signer)
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let verb = || as_run(citing(view_768("sentinel-768-gh"), &conv));
    let context = "system_u:system_r:sentinel_874_t:s0";
    let session = fx.session().with_context(context);
    let (ran, recs) =
        tool_run_live(&fx, session, live_768(), verb(), None, &front_credentials()).await;
    assert_eq!(one_reason(&recs).1, "permit", "{recs:?}");
    started(&ran.answer);
    let (order, front_held_identity) = runner.seen(|s| {
        (
            s.orders[0].clone(),
            s.credentials.iter().any(|c| c.carries_identity()),
        )
    });
    let pull = order
        .pull
        .clone()
        .expect("the order carries the pull identity");
    let proxy = order
        .proxy
        .clone()
        .expect("the order carries the tool's proxy identity");
    assert_ne!(pull.as_str(), proxy.as_str());
    let now = std::time::SystemTime::now();
    assert!(fx.proxies().resolve(&proxy, now).is_some());
    assert!(fx.proxies().resolve(&pull, now).is_some());
    assert!(!front_held_identity);
    let wire = String::from_utf8_lossy(&ran.bytes);
    assert!(!wire.contains(pull.as_str()) && !wire.contains(proxy.as_str()));
    assert_eq!(
        order.obligation.params.get("subject.context"),
        Some(&WireAttr::Str(context.into()))
    );
    let (ran, _) = tool_run_live(
        &fx,
        fx.session(),
        live_768(),
        verb(),
        None,
        &front_credentials(),
    )
    .await;
    started(&ran.answer);
    let unstamped = runner.seen(|s| s.orders[1].clone());
    assert_eq!(unstamped.obligation.params.get("subject.context"), None);
}

#[tokio::test]
async fn front_end_credentials_carrying_an_identity_are_refused() {
    let (fx, ca) = run_fixture("ti874-carried");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let identity = || {
        maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(
            b"0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd08740009".to_vec(),
        ))
        .unwrap()
        .into_delivered()
    };
    let mut pulled = front_credentials();
    identity().deliver_as_pull_identity(&mut pulled);
    let mut proxied = front_credentials();
    identity().deliver_as_proxy_identity(&mut proxied);
    for credentials in [pulled, proxied] {
        let (ran, recs) = tool_run(&fx, run("sentinel-771-open", &["build"]), &credentials).await;
        assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
        assert_eq!(
            one_reason(&recs),
            (
                "tool.invoke",
                "deny",
                "tool.invoke: the front end's credentials carry an identity"
            )
        );
    }
    assert!(runner.seen(|s| s.orders.is_empty()));
}

#[tokio::test]
async fn the_workspace_descriptor_reaches_the_runner() {
    let (ca, signer) = ca_signer();
    let fx = rw_fixture("ti874-workspace")
        .with_signer(signer)
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let dir = fx.root.join("work");
    std::fs::create_dir_all(&dir).unwrap();
    let meta = std::fs::metadata(&dir).unwrap();
    use std::os::unix::fs::MetadataExt;
    let (ran, recs) = tool_run_in(
        &fx,
        fx.session(),
        run("sentinel-771-rw", &["build"]),
        Some(held(&dir)),
        &front_credentials(),
    )
    .await;
    started(&ran.answer);
    assert_eq!(one_reason(&recs).1, "permit", "{recs:?}");
    let (workspaces, order) = runner.seen(|s| (s.workspaces.clone(), s.orders[0].clone()));
    assert_eq!(workspaces, vec![Some((meta.dev(), meta.ino()))]);
    assert_eq!(
        order.obligation.params.get("workspace.ino"),
        Some(&WireAttr::Int(meta.ino() as i64))
    );
}

#[tokio::test]
async fn a_person_tool_run_in_rootless_mode_is_refused() {
    let (fx, ca) = run_fixture("ti874-rootless");
    let runner = Runner::start(&ca, script(0));
    let fx = fx
        .with_launching(launching(&runner, &ca, (4, 4)))
        .with_runtime_mode(maknae_config::RuntimeMode::Rootless);
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: no runner takes this launch in this runtime mode"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unauthorized");
    assert!(runner.seen(|s| s.orders.is_empty()));
    let rootful = fx
        .with_launching(Launching::default())
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let (ran, recs) = tool_run(
        &rootful,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        (one_reason(&recs).2, recs[0].outcome.posture.as_str()),
        (
            "tool.invoke: no runner takes this launch in this runtime mode",
            "unavailable"
        ),
        "a rootful kernel without its runner is unavailable"
    );
    let unknown = maknae_proto::InvocationId([0x76; 16]);
    let (ran, recs) = reattach_as(&rootful, rootful.session(), unknown).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(recs[0].outcome.posture, "unavailable", "{recs:?}");
}

type Started = (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<()>,
    maknae_proto::InvocationId,
);

/// A launch that runs until `release` reads `true`, started and left running.
async fn running_launch(fx: &Fixture) -> Started {
    running_launch_of(fx, run("sentinel-771-open", &["build"])).await
}

async fn running_launch_of(fx: &Fixture, verb: Verb) -> Started {
    let records = Records::new(0);
    let (mut client, task, body) = fx.start(verb, None, Arc::clone(&records));
    send_run(&mut client, &body, &front_credentials(), b"").await;
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        common::read_answer(&mut client, 1 << 20),
    )
    .await
    .expect("the run is answered")
    .unwrap();
    let answer = maknae_proto::decode_response(&frame).unwrap();
    assert_eq!(
        one_reason(&request_records(&records)).1,
        "permit",
        "{:?}",
        request_records(&records)
    );
    let invocation = started(&answer);
    (client, task, invocation)
}

#[tokio::test]
async fn with_the_relay_budget_exhausted_decisions_and_rings_are_still_answered() {
    let (fx, ca) = run_fixture("ti874-budget");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(0)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (1, 1)));
    let (_client, running, _) = running_launch(&fx).await;
    let within = Duration::from_secs(1);
    let fx = fx.with_runtime_mode(maknae_config::RuntimeMode::Rootless);
    let decided = tokio::time::timeout(
        within,
        raw_answer(&fx, argv_call("sentinel-771-open", &["build"])),
    )
    .await
    .expect("a decision from the uid filling its cap is answered within 1 s");
    assert_eq!(
        one_reason(&decided.1),
        ("tool.invoke", "permit", "authorized")
    );
    let fx = fx.with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let ring = Verb::TaskStop {
        task: maknae_proto::TaskRef::from_id(&maknae_proto::TaskId([0x87; 16])),
    };
    let (rang, _) = tokio::time::timeout(within, raw_answer(&fx, ring))
        .await
        .expect("a Stop ring is answered within 1 s");
    assert!(!rang.is_empty());
    let (polled, _) = tokio::time::timeout(within, raw_answer(&fx, Verb::Ping))
        .await
        .expect("a control poll is answered within 1 s");
    assert!(matches!(decoded(&polled).await.result, RespResult::Ok(_)));
    let (ran, recs) = tokio::time::timeout(
        within,
        tool_run(
            &fx,
            run("sentinel-771-open", &["build"]),
            &front_credentials(),
        ),
    )
    .await
    .expect("a ToolRun past the budget is answered within 1 s");
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: the relay budget is spent: relay_max_per_uid"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
    let (unknown, _) = tool_run(
        &fx,
        run("sentinel-771-nope", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(ran.bytes, unknown.bytes);
    assert_eq!(runner.seen(|s| s.orders.len()), 1);
    release.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn one_uid_cannot_take_the_whole_relay_budget() {
    let (fx, ca) = run_fixture("ti874-per-uid");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(0)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (3, 2)));
    let first = running_launch(&fx).await;
    let second = running_launch(&fx).await;
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: the relay budget is spent: relay_max_per_uid"
    );
    assert_eq!(runner.seen(|s| s.orders.len()), 2);
    release.send_replace(true);
    for (_client, task, _) in [first, second] {
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// The person's forge login for [`FORGE_768`].
struct OwnLogin;

impl maknae_loop::keys::KeySupply for OwnLogin {
    async fn choice(&mut self, _: &str, _: u64) -> Result<maknae_proto::ProviderChoice, String> {
        Err("no provider key in a tool run".into())
    }
}

impl maknae_loop::own_credentials::OwnCredentials for OwnLogin {
    async fn forge_token(
        &mut self,
        server: &str,
    ) -> Result<maknae_io::MaknaeSecret, maknae_loop::own_credentials::OwnCredentialError> {
        assert_eq!(server, FORGE_768);
        Ok(maknae_io::MaknaeSecret::new(maknae_io::Zeroizing::new(OWN_TOKEN.to_owned())).unwrap())
    }
}

const OWN_TOKEN: &str = "sentinel-874-own-token";

/// The person's client over the real kernel under [`live_768`].
struct LiveDial<'a> {
    fx: &'a Fixture,
    records: Arc<Records>,
    served: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl maknae_loop::plane::Dial for LiveDial<'_> {
    type Stream = Conn;
    fn dial(
        &self,
    ) -> impl std::future::Future<Output = Result<Conn, maknae_vault::VaultError>> + Send {
        let delegated = maknae_io::DelegatedFds::new(4);
        let (stream, served) =
            self.fx
                .connect_live(delegated.clone(), Arc::clone(&self.records), live_768());
        self.served.lock().unwrap().push(served);
        std::future::ready(Ok(Conn { stream, delegated }))
    }
}

/// A rootful person's front end over the real kernel, running `entry`'s `issue.view` once on a
/// runner that prints `printed`.
async fn own_forge_run(
    tag: &str,
    entry: &str,
    printed: &[u8],
) -> (ConfiguredOutcome, Vec<AuditRecord>, Runner) {
    let (ca, signer) = ca_signer();
    let runner = Runner::start(
        &ca,
        Script {
            output: vec![out(printed)],
            ..script(0)
        },
    );
    let fx = bound_fixture(tag)
        .with_signer(signer)
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful)
        .with_launching(launching(&runner, &ca, (4, 4)));
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let records = Records::new(0);
    let mut plane = LoopPlane::with_dial(
        LiveDial {
            fx: &fx,
            records: Arc::clone(&records),
            served: Arc::default(),
        },
        maknae_config::transport_from_section(None).unwrap(),
        None,
        maknae_proto::MAX_TOOL_CALL_ARGS_BYTES,
        OwnLogin,
    )
    .launching_in(maknae_config::RuntimeMode::Rootful);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let got = tokio::time::timeout(
        Duration::from_secs(20),
        maknae_agent::plane::Plane::configured(
            &mut plane,
            &conv,
            None,
            &stop,
            shape_configured(entry, "gh", "issue.view", &[("number", "7")]),
        ),
    )
    .await
    .expect("the configured call answers");
    (got, tool_records(&records), runner)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rootful_persons_own_forge_tool_gets_their_token_and_the_model_never_reads_it() {
    let (got, recs, runner) =
        own_forge_run("ti874-own-forge", "sentinel-768-gh", OWN_TOKEN.as_bytes()).await;
    let ConfiguredOutcome::Exited {
        code: 0,
        released,
        meta,
    } = &got
    else {
        panic!("{got:?} {recs:?}");
    };
    assert_eq!(released, &None);
    assert!(
        matches!(&meta.withheld, maknae_proto::Withheld::Credential(slots) if !slots.is_empty()),
        "{meta:?}"
    );
    let placed = runner.seen(|s| {
        s.credentials
            .iter()
            .map(|c| {
                let mut probe = maknae_io::Zeroizing::new(OWN_TOKEN.as_bytes().to_vec());
                c.value_filter().unwrap().mask_in_place(&mut probe);
                (c.slots().count(), &probe[..] != OWN_TOKEN.as_bytes())
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(placed, [(2, true)], "both slots, holding the token");
    let order = runner.seen(|s| s.orders[0].obligation.clone());
    assert_eq!(
        order.params.get(maknae_proto::launch::CREDENTIAL_SERVER),
        Some(&WireAttr::Str(FORGE_768.into()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_env_only_own_forge_token_in_the_relayed_output_is_withheld_from_the_model() {
    let printed = format!("sentinel-874-before {OWN_TOKEN} sentinel-874-after");
    let (got, recs, runner) =
        own_forge_run("ti874-env-only", "sentinel-874-gh-env", printed.as_bytes()).await;
    let ConfiguredOutcome::Exited {
        code: 0,
        released,
        meta,
    } = &got
    else {
        panic!("{got:?} {recs:?}");
    };
    assert_eq!(
        meta.captured as usize,
        printed.len(),
        "the kernel relayed the output"
    );
    assert_eq!(released, &None);
    assert_eq!(
        meta.withheld,
        maknae_proto::Withheld::Credential(vec!["env".into()])
    );
    let slots = runner.seen(|s| s.credentials[0].slots().count());
    assert_eq!(slots, 1, "the env slot alone");

    let (got, recs, _) = own_forge_run(
        "ti874-env-plain",
        "sentinel-874-gh-env",
        b"sentinel-874-plain",
    )
    .await;
    let ConfiguredOutcome::Exited {
        code: 0,
        released: Some(text),
        meta,
    } = &got
    else {
        panic!("{got:?} {recs:?}");
    };
    assert!(text.contains("sentinel-874-plain"), "{}", text.as_str());
    assert_eq!(meta.withheld, maknae_proto::Withheld::None);
}

#[tokio::test]
async fn every_refused_tool_run_answers_the_same_bytes() {
    let (fx, ca) = run_fixture("ti874-same");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (unknown, recs) = tool_run(
        &fx,
        run("sentinel-771-nope", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(one_reason(&recs).2, "tool: unknown or disabled entry");
    assert!(not_authorized(&unknown.answer));
    assert!(!unknown.asked);
    let mut carried = front_credentials();
    maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(vec![b'a'; 64]))
        .unwrap()
        .into_delivered()
        .deliver_as_pull_identity(&mut carried);
    let (ran, _) = tool_run(&fx, run("sentinel-771-open", &["build"]), &carried).await;
    assert_eq!(ran.bytes, unknown.bytes, "identity");
    assert!(
        ran.asked,
        "a permit asks for the credentials before it reads them"
    );
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["test"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(ran.bytes, unknown.bytes, "{recs:?}");
    runner.script(|s| s.refuse = Some(LaunchRefusalCode::Unhardened));
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(ran.bytes, unknown.bytes);
    assert_eq!(
        recs.iter()
            .map(|r| r.outcome.reason.as_str())
            .collect::<Vec<_>>(),
        [
            "authorized",
            "tool.invoke: the runner refused the launch: unhardened"
        ]
    );
    let rootless = fx.with_runtime_mode(maknae_config::RuntimeMode::Rootless);
    let (ran, _) = tool_run(
        &rootless,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(ran.bytes, unknown.bytes, "rootless");
}

/// A launch started, its kernel then gone with the launch still running, and the launch
/// ended after: the runner holds its outcome.
async fn held_after_restart(tag: &str) -> (Fixture, TestCa, Runner, maknae_proto::InvocationId) {
    let (fx, ca) = run_fixture(tag);
    held_after_restart_of(fx, ca, run("sentinel-771-open", &["build"])).await
}

async fn held_after_restart_of(
    fx: Fixture,
    ca: TestCa,
    verb: Verb,
) -> (Fixture, TestCa, Runner, maknae_proto::InvocationId) {
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(7)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (client, task, invocation) = running_launch_of(&fx, verb).await;
    task.abort();
    let _ = task.await;
    drop(client);
    runner
        .until(|s| s.ups.contains(&Up::Closed(invocation)))
        .await;
    release.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !runner.held().contains(&invocation) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the runner holds the outcome");
    assert!(
        !runner.seen(|s| s.ups.contains(&Up::Stop(invocation))),
        "a gone kernel sends no Stop"
    );
    (fx, ca, runner, invocation)
}

async fn reattach_as(
    fx: &Fixture,
    session: maknae_kernel::SessionRecord,
    invocation: maknae_proto::InvocationId,
) -> (Ran, Vec<AuditRecord>) {
    let (ran, recs) = reattach_recorded(fx, session, invocation).await;
    (ran, decisions(recs))
}

async fn reattach_recorded(
    fx: &Fixture,
    session: maknae_kernel::SessionRecord,
    invocation: maknae_proto::InvocationId,
) -> (Ran, Vec<AuditRecord>) {
    let records = Records::new(0);
    let verb = Verb::ToolReattach { invocation };
    let (mut client, task, body) =
        fx.start_in_session(Arc::new(session), verb, None, Arc::clone(&records));
    common::write_frame(&mut client, &body).await.unwrap();
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    (ran, request_records(&records))
}

#[tokio::test]
async fn after_a_kernel_restart_the_subject_reattaches_to_its_held_output() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach").await;
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert_eq!(started(&ran.answer), invocation);
    assert_eq!(
        ran.output,
        vec![out(b"sentinel-874-out"), RunOutput::End { cut: false }]
    );
    assert_eq!(ran.exit, Some(RunDown::Exit(WireExit::Code(7))));
    runner
        .until(|s| s.ups.contains(&Up::Delivered(invocation)))
        .await;
    assert!(!runner.held().contains(&invocation));
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "permit", "authorized: reattach")
    );
    assert_eq!(
        recs[0].object.as_deref(),
        Some(invocation.to_hex().as_str())
    );
    assert_eq!(recs[0].entry.as_deref(), Some("sentinel-771-open"));
}

#[tokio::test]
async fn a_reattach_on_a_new_connection_gets_nothing_of_a_launch_its_person_stopped() {
    let (ca, signer) = ca_signer();
    let fx = Fixture::with_rules(
        "ti881-reattach-stopped",
        &["Read", "Write"],
        &[SITE_DENY_771],
        &format!(
            "roles:\n  user:\n    allow: [\"tool.catalog\", \"tool.invoke\", \"session.task\"]\n    permissions:\n      allow: [{GRANTS_771}]\n"
        ),
    )
    .with_tools(common::TOOLS_771)
    .with_signer(signer)
    .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let (fx, _ca, runner, invocation) =
        held_after_restart_of(fx, ca, run("sentinel-771-open", &["build"])).await;
    let (bytes, recs) = raw_answer(&fx, Verb::StopAll).await;
    assert!(
        matches!(
            decoded(&bytes).await.result,
            RespResult::Ok(Payload::StoppedAll(_))
        ),
        "{recs:?}"
    );

    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert!(ran.output.is_empty(), "{:?}", ran.output);
    assert_eq!(
        recs.last().unwrap().outcome.reason,
        "tool.invoke: stopped (user-work)",
        "{recs:?}"
    );
    assert!(runner.held().contains(&invocation));
}

#[tokio::test]
async fn a_launch_begun_after_its_persons_stop_is_reattached() {
    let (ca, signer) = ca_signer();
    let fx = Fixture::with_rules(
        "ti881-reattach-later",
        &["Read", "Write"],
        &[SITE_DENY_771],
        &format!(
            "roles:\n  user:\n    allow: [\"tool.catalog\", \"tool.invoke\", \"session.task\"]\n    permissions:\n      allow: [{GRANTS_771}]\n"
        ),
    )
    .with_tools(common::TOOLS_771)
    .with_signer(signer)
    .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let (bytes, recs) = raw_answer(&fx, Verb::StopAll).await;
    assert!(
        matches!(
            decoded(&bytes).await.result,
            RespResult::Ok(Payload::StoppedAll(_))
        ),
        "{recs:?}"
    );
    let (fx, _ca, _runner, invocation) =
        held_after_restart_of(fx, ca, run("sentinel-771-open", &["build"])).await;

    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert_eq!(started(&ran.answer), invocation, "{recs:?}");
    assert_eq!(ran.exit, Some(RunDown::Exit(WireExit::Code(7))));
}

#[tokio::test]
async fn after_a_kernel_restart_a_bound_launch_is_reattached_on_its_conversations_binding() {
    let (ca, signer) = ca_signer();
    let fx = bound_fixture("ti874-reattach-bound")
        .with_signer(signer)
        .with_runtime_mode(maknae_config::RuntimeMode::Rootful);
    let conv = open_bound(&fx, &[(FORGE_768, BASE_768)]).await;
    let fetch = configured(
        "sentinel-874-reattach-pos",
        Some("git"),
        maknae_proto::tool::ARGV_SHAPE,
        vec![(
            maknae_proto::tool::ARGV_SLOT,
            SlotValue::Args(vec![SecretText::new("fetch"), SecretText::new("origin")].into()),
        )],
    );
    let Verb::ToolInvoke { call, .. } = citing(fetch, &conv) else {
        unreachable!("a ToolInvoke")
    };
    let verb = Verb::ToolRun {
        call,
        conversation: Some(conv),
    };
    let (fx, _ca, runner, invocation) = held_after_restart_of(fx, ca, verb).await;
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "permit", "authorized: reattach"),
        "{recs:?}"
    );
    assert_eq!(recs[0].entry.as_deref(), Some("sentinel-874-reattach-pos"));
    assert_eq!(started(&ran.answer), invocation);
    assert_eq!(ran.exit, Some(RunDown::Exit(WireExit::Code(7))));
    runner
        .until(|s| s.ups.contains(&Up::Delivered(invocation)))
        .await;
}

#[tokio::test]
async fn another_subject_cannot_reattach() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-other").await;
    let (uid, user) = (fx.peer_uid + 1, fx.peer_user.clone());
    let other = || maknae_kernel::SessionRecord::for_test(uid, user.clone()).with_session_id(874);
    let (ran, recs) = reattach_as(&fx, other(), invocation).await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: reattach: the caller is not the launch's subject"
    );
    assert!(
        runner.seen(|s| s.reattaches.is_empty()),
        "the ledger refuses before the runner is asked"
    );
    let fx = fx.restarted();
    let (ran, recs) = reattach_as(&fx, other(), invocation).await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert_eq!(runner.seen(|s| s.reattaches.len()), 1);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: reattach: the caller is not the launch's subject"
        )
    );
    assert_eq!(
        recs[0].object.as_deref(),
        Some(invocation.to_hex().as_str())
    );
    assert!(runner.held().contains(&invocation));
    let unknown = maknae_proto::InvocationId([0x75; 16]);
    let (unknown, _) = reattach_as(&fx, fx.session(), unknown).await;
    assert_eq!(ran.bytes, unknown.bytes);
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert_eq!(started(&ran.answer), invocation, "{recs:?}");
}

#[tokio::test]
async fn a_reattach_with_a_forged_obligation_is_refused() {
    let (fx, ca) = run_fixture("ti874-forged");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (ran, _) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    let genuine = started(&ran.answer);
    let mut forged = runner.seen(|s| s.orders[0].obligation.clone());
    let id = maknae_proto::InvocationId([0x74; 16]);
    forged
        .params
        .insert("invocation.id".into(), WireAttr::Str(id.to_hex()));
    runner.hold(id, forged, WireExit::Code(0));
    let (ran, recs) = reattach_as(&fx, fx.session(), id).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: reattach: the launch's signature does not verify"
    );
    let replayed = runner.seen(|s| s.orders[0].obligation.clone());
    runner.hold(id, replayed, WireExit::Code(0));
    let (ran, recs) = reattach_as(&fx, fx.session(), id).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: reattach: the launch's signature does not verify",
        "a genuine launch under another invocation id: {genuine:?}"
    );
    let (ran, recs) = reattach_as(&fx, fx.session(), maknae_proto::InvocationId([0x75; 16])).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: reattach: the runner holds no such launch"
    );
}

#[tokio::test]
async fn a_closed_front_end_stops_the_ordered_launch() {
    let (fx, ca) = run_fixture("ti874-closed");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(0)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (1, 1)));
    let (client, task, invocation) = running_launch(&fx).await;
    drop(client);
    runner
        .until(|s| s.ups.contains(&Up::Stop(invocation)))
        .await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert!(!runner.seen(|s| s.ups.contains(&Up::Delivered(invocation))));
    release.send_replace(true);
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(
        one_reason(&recs).1,
        "permit",
        "the budget place is given back: {recs:?}"
    );
    assert_eq!(
        started(&ran.answer),
        runner.seen(|s| s.orders[1].invocation)
    );
}

#[tokio::test]
async fn a_refused_or_over_budget_tool_run_locks_no_credential_memory() {
    let (fx, ca) = run_fixture("ti874-unlocked");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(0)
        },
    );
    let (locks, trace) = maknae_io::RamLocks::traced(None);
    let fx = fx.with_launching(Launching {
        locks,
        ..launching(&runner, &ca, (1, 1))
    });
    let locked = || {
        trace
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, maknae_io::LockEvent::Lock(_)))
            .count()
    };
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["test"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(one_reason(&recs).1, "deny");
    assert_eq!(locked(), 0, "a denied run locks nothing");
    let (_client, running, _) = running_launch(&fx).await;
    let granted = locked();
    assert!(granted > 0, "a granted run locks its credentials");
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: the relay budget is spent: relay_max_per_uid"
    );
    assert_eq!(locked(), granted, "an over-budget run locks nothing");
    release.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .unwrap()
        .unwrap();
}

fn run_in_conversation(verb: Verb) -> Verb {
    let Verb::ToolRun { call, .. } = verb else {
        unreachable!("a ToolRun")
    };
    Verb::ToolRun {
        call,
        conversation: Some(common::CONV.into()),
    }
}

/// The output and exit the kernel relays a front end that is still reading.
async fn relayed(client: &mut tokio::io::DuplexStream) -> (Vec<RunOutput>, Option<RunDown>) {
    let mut output = Vec::new();
    let read = async {
        while let Ok(frame) = runner::read_framed::<RunOutput, _>(client).await {
            let end = matches!(frame, RunOutput::End { .. });
            output.push(frame);
            if end {
                return runner::read_framed::<RunDown, _>(client).await.ok();
            }
        }
        None
    };
    let exit = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("the relay ends within the bound");
    (output, exit)
}

#[tokio::test]
async fn a_refused_reattach_leaves_the_running_relay_delivering() {
    let (fx, ca) = run_fixture("ti874-survives");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(5)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (2, 2)));
    let verb = run_in_conversation(run("sentinel-771-open", &["build"]));
    let (mut client, task, invocation) = running_launch_of(&fx, verb).await;

    let other = maknae_kernel::SessionRecord::for_test(fx.peer_uid + 1, fx.peer_user.clone())
        .with_session_id(874);
    let (ran, recs) = reattach_as(&fx, other, invocation).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: reattach: the caller is not the launch's subject"
    );
    assert!(runner.seen(|s| s.reattaches.is_empty()));

    let id = maknae_proto::ConversationId::parse(common::CONV).unwrap();
    let fence = fx.conversations.get(&id).unwrap().fence;
    fx.conversations.remove(&id, fence).unwrap();
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs),
        ("tool.invoke", "deny", "conversation not active"),
        "a reattach is decided on its conversation as it is now"
    );
    assert_eq!(runner.seen(|s| s.reattaches.len()), 1);

    release.send_replace(true);
    let (output, exit) = relayed(&mut client).await;
    assert_eq!(
        output,
        vec![out(b"sentinel-874-out"), RunOutput::End { cut: false }]
    );
    assert_eq!(exit, Some(RunDown::Exit(WireExit::Code(5))));
    runner
        .until(|s| s.ups.contains(&Up::Delivered(invocation)))
        .await;
    assert!(!runner.seen(|s| s.ups.contains(&Up::Stop(invocation))));
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_subject_reattaches_to_its_running_launch_after_a_restart() {
    let (fx, ca) = run_fixture("ti874-running");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(6)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (client, task, invocation) = running_launch(&fx).await;
    task.abort();
    let _ = task.await;
    drop(client);
    runner
        .until(|s| s.ups.contains(&Up::Closed(invocation)))
        .await;
    let fx = fx.restarted();
    let records = Records::new(0);
    let verb = Verb::ToolReattach { invocation };
    let (mut client, task, body) =
        fx.start_in_session(Arc::new(fx.session()), verb, None, Arc::clone(&records));
    common::write_frame(&mut client, &body).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        common::read_answer(&mut client, 1 << 20),
    )
    .await
    .expect("the reattach is answered")
    .unwrap();
    let answer = maknae_proto::decode_response(&frame).unwrap();
    assert_eq!(
        started(&answer),
        invocation,
        "{:?}",
        request_records(&records)
    );
    assert_eq!(
        fx.launches()
            .lookup(&invocation, std::time::SystemTime::now())
            .map(|e| e.uid),
        Some(fx.peer_uid),
        "a reattached launch is in the ledger"
    );
    release.send_replace(true);
    let (output, exit) = relayed(&mut client).await;
    assert_eq!(
        output,
        vec![out(b"sentinel-874-out"), RunOutput::End { cut: false }]
    );
    assert_eq!(exit, Some(RunDown::Exit(WireExit::Code(6))));
    runner
        .until(|s| s.ups.contains(&Up::Delivered(invocation)))
        .await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_stopping_kernel_leaves_the_launch_running_for_a_reattach() {
    let (fx, ca) = run_fixture("ti874-drain");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(4)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (1, 1)));
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_until_stopped(
        run("sentinel-771-open", &["build"]),
        Arc::clone(&records),
        stopping,
    );
    send_run(&mut client, &body, &front_credentials(), b"").await;
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        common::read_answer(&mut client, 1 << 20),
    )
    .await
    .expect("the run is answered")
    .unwrap();
    let invocation = started(&maknae_proto::decode_response(&frame).unwrap());
    stop.send_replace(true);
    runner
        .until(|s| s.ups.contains(&Up::Closed(invocation)))
        .await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler ends with the kernel")
        .unwrap();
    assert!(
        !runner.seen(|s| s.ups.contains(&Up::Stop(invocation))),
        "a stopping kernel leaves the launch to its runner"
    );
    release.send_replace(true);
    runner.until(|_| runner.held().contains(&invocation)).await;
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert_eq!(
        one_reason(&recs).1,
        "permit",
        "its budget place is given back"
    );
    assert_eq!(
        started(&ran.answer),
        runner.seen(|s| s.orders[1].invocation)
    );
}

/// A `ToolRun` whose request is followed by `after` instead of its launch frames.
async fn tool_run_then(fx: &Fixture, after: Vec<u8>) -> (Ran, Vec<AuditRecord>) {
    use tokio::io::AsyncWriteExt;
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_in(
        Arc::new(fx.session()),
        fx.authorizer(),
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        run("sentinel-771-open", &["build"]),
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    client.write_all(&after).await.unwrap();
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    (ran, request_records(&records))
}

#[tokio::test]
async fn a_tool_run_whose_launch_frames_cannot_be_read_is_refused() {
    let (fx, ca) = run_fixture("ti874-unreadable");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let credentials = {
        let mut frame = Vec::new();
        maknae_launch_gate::credential_frame::write_credentials(&mut frame, &front_credentials())
            .await
            .unwrap();
        frame
    };
    let framed = |class, body: &[u8]| {
        let mut frame = credentials.clone();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.push(class as u8);
        frame.extend_from_slice(body);
        frame
    };
    let cases = [
        (
            [3u32.to_be_bytes().as_slice(), b"MKL"].concat(),
            "tool.invoke: the credential frame could not be read",
        ),
        (
            framed(maknae_proto::FrameClass::Control, b"\xa0"),
            "tool.invoke: the inputs frame could not be read",
        ),
        (
            framed(maknae_proto::FrameClass::LaunchInput, b"\xff"),
            "tool.invoke: the inputs frame could not be read",
        ),
    ];
    for (after, reason) in cases {
        let (ran, recs) = tool_run_then(&fx, after).await;
        assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
        assert_eq!(one_reason(&recs), ("tool.invoke", "deny", reason));
        assert_eq!(recs[0].outcome.posture, "unauthorized");
    }
    assert!(runner.seen(|s| s.orders.is_empty()));
}

/// A runner that is down: every dial fails.
struct Down;

impl maknae_kernel::launch_order::MemberDial for Down {
    fn order(
        &self,
    ) -> maknae_kernel::launch_order::BoxFuture<
        '_,
        Result<maknae_vault::AuthenticatedStream, maknae_kernel::launch_order::LaunchError>,
    > {
        Box::pin(async {
            Err(maknae_kernel::launch_order::LaunchError::Dial(
                "sentinel-874-down".into(),
            ))
        })
    }

    fn relay(
        &self,
    ) -> maknae_kernel::launch_order::BoxFuture<
        '_,
        Result<tokio::net::UnixStream, maknae_kernel::launch_order::LaunchError>,
    > {
        Box::pin(async {
            Err(maknae_kernel::launch_order::LaunchError::Dial(
                "sentinel-874-down".into(),
            ))
        })
    }
}

#[tokio::test]
async fn a_tool_run_whose_runner_cannot_be_reached_is_unavailable() {
    let (fx, _ca) = run_fixture("ti874-down");
    let fx = fx.with_launching(Launching {
        people: Some(Arc::new(RunnerTarget::new(
            maknae_vault::Audience::People,
            Arc::new(Down),
        ))),
        budget: maknae_kernel::relay::RelayBudget::new(4, 4),
        ..Launching::default()
    });
    let (ran, recs) = tool_run(
        &fx,
        run("sentinel-771-open", &["build"]),
        &front_credentials(),
    )
    .await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    let [permit, refused] = &recs[..] else {
        panic!("{recs:?}")
    };
    assert_eq!(
        (permit.outcome.result.as_str(), permit.object.is_some()),
        ("permit", true),
        "the permit is recorded before the order"
    );
    assert_eq!(
        one_reason(std::slice::from_ref(refused)),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: the runner could not be reached: sentinel-874-down"
        )
    );
    assert_eq!(refused.outcome.posture, "unavailable");
}

fn outcomes(records: &Records) -> Vec<(String, String)> {
    request_records(records)
        .into_iter()
        .map(|r| (r.outcome.reason, r.outcome.posture))
        .collect()
}

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

const UNDELIVERED_START: [(&str, &str); 2] = [
    ("authorized", "authorized"),
    ("delivery failed: response not written", "undelivered"),
];
const STOPPED_GONE: (&str, &str) = ("launch.outcome: stopped", "recorded");

/// A runner whose launches run until stopped and answer a `Stop` only once `answer` is sent.
fn answering_stops(ca: &TestCa) -> (Runner, tokio::sync::watch::Sender<bool>) {
    let (answer, answered) = tokio::sync::watch::channel(false);
    let (_, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        ca,
        Script {
            release: Some(held),
            stop_answer: Some(answered),
            ..script(0)
        },
    );
    (runner, answer)
}

/// The launch is stopped still holding its relay; once the runner answers, the handler ends, the
/// hold is released and the kernel closes the connection without `Delivered`.
async fn stopped_and_released_once_answered(
    fx: &Fixture,
    budget: &Arc<maknae_kernel::relay::RelayBudget>,
    runner: &Runner,
    answer: &tokio::sync::watch::Sender<bool>,
    invocation: maknae_proto::InvocationId,
    task: tokio::task::JoinHandle<()>,
) {
    runner
        .until(|s| s.ups.contains(&Up::Stop(invocation)))
        .await;
    assert_eq!(
        budget.take(fx.peer_uid).err(),
        Some(maknae_kernel::relay::Bound::PerUid),
        "the hold outlives the Stop"
    );
    answer.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes once the stop is answered")
        .unwrap();
    assert!(
        budget.take(fx.peer_uid).is_ok(),
        "the answered stop released the hold"
    );
    assert_eq!(runner.settled(invocation).await, Settled::KernelClosed);
    assert!(runner.seen(|s| !s.ups.contains(&Up::Delivered(invocation))));
}

#[tokio::test]
async fn a_front_end_gone_before_its_credentials_are_asked_for_orders_nothing() {
    let (fx, ca) = run_fixture("ti874-unasked");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let records = Records::new(0);
    let (mut client, task, body) = fx.start(
        run("sentinel-771-open", &["build"]),
        None,
        Arc::clone(&records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert_eq!(
        outcomes(&records),
        owned(&[("delivery failed: response not written", "undelivered")])
    );
    assert!(runner.seen(|s| s.orders.is_empty()));
}

#[tokio::test]
async fn a_launch_whose_front_end_left_before_its_start_is_stopped() {
    let (fx, ca) = run_fixture("ti874-front-gone");
    let (runner, answer) = answering_stops(&ca);
    let launching = launching(&runner, &ca, (4, 1));
    let budget = Arc::clone(&launching.budget);
    let fx = fx.with_launching(launching);
    let records = Records::new(0);
    let (mut client, task, body) = fx.start(
        run("sentinel-771-open", &["build"]),
        None,
        Arc::clone(&records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let asked = common::read_frame(&mut client, 1 << 20).await.unwrap();
    assert!(matches!(
        maknae_proto::decode_response(&asked).unwrap().result,
        RespResult::Ok(Payload::RunCredentials { own_forge: None })
    ));
    send_run(&mut client, &[], &front_credentials(), b"").await;
    drop(client);
    runner.until(|s| !s.orders.is_empty()).await;
    let invocation = runner.seen(|s| s.orders[0].invocation);
    stopped_and_released_once_answered(&fx, &budget, &runner, &answer, invocation, task).await;
    let mut recorded = UNDELIVERED_START.to_vec();
    recorded.push(STOPPED_GONE);
    assert_eq!(outcomes(&records), owned(&recorded));
}

#[tokio::test]
async fn a_launch_whose_front_end_left_while_it_ran_holds_its_relay_until_the_stop_is_answered() {
    let (fx, ca) = run_fixture("ti874-front-gone-running");
    let (runner, answer) = answering_stops(&ca);
    let launching = launching(&runner, &ca, (4, 1));
    let budget = Arc::clone(&launching.budget);
    let fx = fx.with_launching(launching);
    let (client, task, invocation) = running_launch(&fx).await;
    drop(client);
    stopped_and_released_once_answered(&fx, &budget, &runner, &answer, invocation, task).await;
}

#[tokio::test]
async fn a_reattach_to_a_running_launch_whose_front_end_left_before_its_start_stops_it() {
    let (fx, ca) = run_fixture("ti874-reattach-running-gone");
    let (runner, answer) = answering_stops(&ca);
    let launching = launching(&runner, &ca, (4, 1));
    let budget = Arc::clone(&launching.budget);
    let fx = fx.with_launching(launching);
    let (client, task, invocation) = running_launch(&fx).await;
    task.abort();
    let _ = task.await;
    drop(client);
    runner
        .until(|s| s.ups.contains(&Up::Closed(invocation)))
        .await;
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_in_session(
        Arc::new(fx.session()),
        Verb::ToolReattach { invocation },
        None,
        Arc::clone(&records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    drop(client);
    stopped_and_released_once_answered(&fx, &budget, &runner, &answer, invocation, task).await;
    assert_eq!(
        outcomes(&records),
        owned(&[
            ("authorized: reattach", "authorized"),
            UNDELIVERED_START[1],
            STOPPED_GONE
        ])
    );
}

#[tokio::test]
async fn a_reattach_to_held_output_whose_front_end_left_before_its_start_sends_no_stop() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach-gone").await;
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_in_session(
        Arc::new(fx.session()),
        Verb::ToolReattach { invocation },
        None,
        Arc::clone(&records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert_eq!(
        outcomes(&records),
        owned(&[
            ("authorized: reattach", "authorized"),
            UNDELIVERED_START[1],
            ("launch.outcome: exit", "recorded")
        ])
    );
    assert_eq!(
        runner.settled(invocation).await,
        Settled::KernelClosed,
        "the kernel left before the runner's Delivered bound"
    );
    assert!(runner.held().contains(&invocation));
    assert!(runner.seen(|s| !s.ups.contains(&Up::Stop(invocation))));
}

#[tokio::test]
async fn a_reattach_to_held_output_whose_front_end_left_while_relaying_sends_no_stop() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach-gone-relaying").await;
    let (relay_held, held_relay) = tokio::sync::watch::channel(false);
    runner.script(|s| s.held_relay = Some(held_relay));
    let (mut client, task, body) = fx.start_in_session(
        Arc::new(fx.session()),
        Verb::ToolReattach { invocation },
        None,
        Records::new(0),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        common::read_answer(&mut client, 1 << 20),
    )
    .await
    .expect("the reattach is answered")
    .unwrap();
    assert_eq!(
        started(&maknae_proto::decode_response(&frame).unwrap()),
        invocation
    );
    drop(client);
    relay_held.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert_eq!(
        runner.settled(invocation).await,
        Settled::KernelClosed,
        "the kernel left before the runner's Delivered bound"
    );
    assert!(runner.held().contains(&invocation));
    assert!(runner.seen(|s| !s.ups.contains(&Up::Stop(invocation))));
}

#[tokio::test]
async fn a_reattach_the_runner_answers_with_no_launch_is_refused() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach-answer").await;
    runner.script(|s| s.reattach_answer = Some(RunDown::Accepted));
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: reattach: the runner's answer is not a launch"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unauthorized");
}

/// The fixture's PDP, except that a cited decision panics.
struct PanicsDeciding(Arc<Pdp>);

impl maknae_security::Authorizer for PanicsDeciding {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.0.decide(req)
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.0.decide_reporting_role(req)
    }
    fn decide_cited(&self, _: &maknae_security::Request) -> maknae_security::Decided {
        panic!("sentinel-874-panics")
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.0.decide_cited_all(reqs)
    }
}

impl maknae_kernel::SensitiveNow for PanicsDeciding {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        self.0.sensitive_now()
    }
}

impl maknae_kernel::CatalogNow for PanicsDeciding {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.0.catalog_now(uid, forges)
    }
    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.0.catalog_stamp(uid, forges)
    }
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.0.forge_credentials(agent_uid)
    }
    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&maknae_kernel::PinnedTools<'_>>)) {
        self.0.with_pinned_tools(f)
    }
}

#[tokio::test]
async fn a_reattach_whose_decision_cannot_be_evaluated_is_unavailable() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach-panics").await;
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_in(
        Arc::new(fx.session()),
        Arc::new(PanicsDeciding(fx.authorizer())),
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        Verb::ToolReattach { invocation },
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    let recs = request_records(&records);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool: the decision could not be evaluated"
        )
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
    assert!(runner.held().contains(&invocation), "nothing was relayed");
}

/// The launch outcome records in `recs`, as (cause, code, step, peer).
fn launch_outcomes(recs: &[AuditRecord]) -> Vec<(String, String, Option<String>, String)> {
    recs.iter()
        .filter(|r| r.action == "launch.outcome")
        .map(|r| {
            let l = r
                .launch
                .as_ref()
                .expect("an outcome carries its launch block");
            (
                l.cause.clone(),
                l.code.clone(),
                l.step.clone(),
                l.peer.clone(),
            )
        })
        .collect()
}

fn exited(code: &str) -> (String, String, Option<String>, String) {
    ("exit".into(), code.into(), None, "runner".into())
}

#[tokio::test]
async fn a_tool_runs_exit_is_recorded_after_its_permit() {
    let (fx, ca) = run_fixture("ti874-outcome");
    let runner = Runner::start(&ca, script(3));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let live = Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None));
    let records = Records::new(0);
    let verb = run("sentinel-771-open", &["build"]);
    let (ran, recs) = tool_run_recorded(
        &fx,
        fx.session(),
        live,
        verb,
        None,
        &front_credentials(),
        Arc::clone(&records),
    )
    .await;
    let invocation = started(&ran.answer);
    let [permit, outcome] = &recs[..] else {
        panic!("{recs:?}")
    };
    assert_eq!(permit.outcome.result, "permit");
    assert_eq!(launch_outcomes(&recs), [exited("3")]);
    assert_eq!(
        (
            outcome.object.as_deref(),
            outcome.entry.as_deref(),
            outcome.outcome.reason.as_str(),
            outcome.launch.as_ref().unwrap().launch_uid,
        ),
        (
            Some(invocation.to_hex().as_str()),
            Some("sentinel-771-open"),
            "launch.outcome: exit",
            Some(fx.peer_uid),
        )
    );
}

#[tokio::test]
async fn a_reattached_launchs_exit_is_recorded_after_the_reattach() {
    let (fx, _ca, _runner, invocation) = held_after_restart("ti874-reattach-outcome").await;
    let (ran, recs) = reattach_recorded(&fx, fx.session(), invocation).await;
    assert_eq!(started(&ran.answer), invocation);
    assert_eq!(recs[0].outcome.reason, "authorized: reattach");
    assert_eq!(launch_outcomes(&recs[1..]), [exited("7")]);
    assert_eq!(recs.len(), 2, "{recs:?}");
}

#[tokio::test]
async fn a_tool_run_whose_permit_cannot_be_recorded_orders_nothing() {
    let (fx, ca) = run_fixture("ti874-unrecorded");
    let runner = Runner::start(&ca, script(0));
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let probe = Records::new(0);
    let live = || Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None));
    let verb = || run("sentinel-771-open", &["build"]);
    let creds = front_credentials();
    tool_run_recorded(
        &fx,
        fx.session(),
        live(),
        verb(),
        None,
        &creds,
        Arc::clone(&probe),
    )
    .await;
    let permit = probe
        .snapshot()
        .iter()
        .position(|r| r.action == "tool.invoke" && r.outcome.result == "permit")
        .expect("a permit");
    assert_eq!(runner.seen(|s| s.orders.len()), 1);
    let refusing = Records::new(permit + 1);
    let (mut client, task, body) = fx.start_in(
        Arc::new(fx.session()),
        fx.authorizer(),
        live(),
        verb(),
        None,
        Arc::clone(&refusing),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    send_run(&mut client, &body, &creds, b"").await;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes),
    )
    .await
    .expect("the kernel closes")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert_eq!(
        runner.seen(|s| s.orders.len()),
        1,
        "a failed append orders nothing"
    );
    let unrecorded = refusing.snapshot()[permit]
        .object
        .as_deref()
        .and_then(maknae_proto::InvocationId::parse_hex)
        .expect("the unrecorded permit names its invocation");
    assert!(
        fx.launches()
            .lookup(&unrecorded, std::time::SystemTime::now())
            .is_none(),
        "a launch whose permit was not recorded is not in the ledger"
    );
    let mut cursor = &bytes[..];
    let asked = common::read_frame(&mut cursor, 1 << 20).await.unwrap();
    assert!(matches!(
        maknae_proto::decode_response(&asked).unwrap().result,
        RespResult::Ok(Payload::RunCredentials { .. })
    ));
    assert!(cursor.is_empty(), "nothing follows the ask");
}

#[tokio::test]
async fn a_reattach_whose_permit_cannot_be_recorded_attaches_nothing() {
    let (fx, ca) = run_fixture("ti874-reattach-unrecorded");
    let (release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            release: Some(held),
            ..script(6)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let (client, task, invocation) = running_launch(&fx).await;
    task.abort();
    let _ = task.await;
    drop(client);
    runner
        .until(|s| s.ups.contains(&Up::Closed(invocation)))
        .await;
    let fx = fx.restarted();
    let refusing = Records::new(2);
    let verb = Verb::ToolReattach { invocation };
    let (mut client, task, body) =
        fx.start_in_session(Arc::new(fx.session()), verb, None, Arc::clone(&refusing));
    common::write_frame(&mut client, &body).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes),
    )
    .await
    .expect("the kernel closes")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert!(bytes.is_empty(), "nothing answers an unrecorded permit");
    let recs = request_records(&refusing);
    assert_eq!(
        recs.iter()
            .map(|r| (r.action.as_str(), r.outcome.reason.as_str()))
            .collect::<Vec<_>>(),
        [("tool.invoke", "authorized: reattach")],
        "{recs:?}"
    );
    assert!(
        fx.launches()
            .lookup(&invocation, std::time::SystemTime::now())
            .is_none(),
        "an unrecorded reattach is not in the ledger"
    );
    assert!(
        !runner.seen(|s| s.ups.contains(&Up::Stop(invocation))),
        "an unrecorded reattach stops nothing"
    );
    release.send_replace(true);
}

/// The fixture's PDP, except that a cited decision permits with an obligation no PEP honors.
struct ObligesOnReattach(Arc<Pdp>);

impl maknae_security::Authorizer for ObligesOnReattach {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.0.decide(req)
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.0.decide_reporting_role(req)
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        maknae_security::Decided {
            verdict: common::HostileObligation.decide(req),
            role: Some("user"),
            rule: None,
        }
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.0.decide_cited_all(reqs)
    }
}

impl maknae_kernel::SensitiveNow for ObligesOnReattach {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        self.0.sensitive_now()
    }
}

impl maknae_kernel::CatalogNow for ObligesOnReattach {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.0.catalog_now(uid, forges)
    }
    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.0.catalog_stamp(uid, forges)
    }
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.0.forge_credentials(agent_uid)
    }
    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&maknae_kernel::PinnedTools<'_>>)) {
        self.0.with_pinned_tools(f)
    }
}

#[tokio::test]
async fn a_reattach_permit_with_an_obligation_the_kernel_cannot_honor_is_refused() {
    let (fx, _ca, runner, invocation) = held_after_restart("ti874-reattach-obliged").await;
    let records = Records::new(0);
    let (mut client, task, body) = fx.start_in(
        Arc::new(fx.session()),
        Arc::new(ObligesOnReattach(fx.authorizer())),
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        Verb::ToolReattach { invocation },
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    assert_eq!(
        one_reason(&request_records(&records)),
        (
            "tool.invoke",
            "deny",
            "tool: an obligation the call cannot honor: exfil"
        )
    );
    assert!(runner.held().contains(&invocation), "nothing was relayed");
}

#[tokio::test]
async fn a_persons_configured_call_on_a_rootful_host_is_refused_and_mints_nothing() {
    let (fx, _ca) = run_fixture("ti874-rootful-invoke");
    let (bytes, recs) = raw_answer(&fx, argv_call("sentinel-771-open", &["build"])).await;
    let answer = decoded(&bytes).await;
    assert!(not_authorized(&answer), "{answer:?}");
    assert_eq!(answer.obligations, None);
    assert_eq!(
        one_reason(&recs),
        (
            "tool.invoke",
            "deny",
            "tool.invoke: a configured call on a rootful host is a tool run"
        )
    );
    let rootless = fx.with_runtime_mode(maknae_config::RuntimeMode::Rootless);
    let (_, recs) = raw_answer(&rootless, argv_call("sentinel-771-open", &["build"])).await;
    assert_eq!(one_reason(&recs).1, "permit", "{recs:?}");
}

#[tokio::test]
async fn a_launch_whose_acceptance_cannot_be_read_is_stopped_and_recorded() {
    let (fx, ca) = run_fixture("ti874-accept-garbled");
    let (_release, held) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &ca,
        Script {
            accept_frame: Some(vec![0xff; 4]),
            release: Some(held),
            ..script(0)
        },
    );
    let fx = fx.with_launching(launching(&runner, &ca, (4, 4)));
    let live = Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None));
    let (ran, recs) = tool_run_recorded(
        &fx,
        fx.session(),
        live,
        run("sentinel-771-open", &["build"]),
        None,
        &front_credentials(),
        Records::new(0),
    )
    .await;
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    let invocation = runner.seen(|s| s.orders[0].invocation);
    runner
        .until(|s| s.ups.contains(&Up::Stop(invocation)))
        .await;
    assert_eq!(
        launch_outcomes(&recs),
        [(
            "stopped".to_owned(),
            "stopped".to_owned(),
            Some("order-failed".to_owned()),
            "runner".to_owned()
        )]
    );
    assert_eq!(
        decisions(recs).last().map(|r| r.outcome.result.clone()),
        Some("deny".to_owned())
    );
}

#[tokio::test]
async fn a_reattach_past_the_relay_budget_is_refused_before_the_runner_is_asked() {
    let (fx, ca, runner, invocation) = held_after_restart("ti874-reattach-budget").await;
    let fx = fx.with_launching(launching(&runner, &ca, (4, 0)));
    let (ran, recs) = reattach_as(&fx, fx.session(), invocation).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        one_reason(&recs).2,
        "tool.invoke: the relay budget is spent: relay_max_per_uid"
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
    assert!(runner.seen(|s| s.reattaches.is_empty()));
}

#[tokio::test]
async fn a_reattach_whose_runner_cannot_be_reached_is_unavailable() {
    let (fx, _ca) = run_fixture("ti874-reattach-down");
    let fx = fx.with_launching(Launching {
        people: Some(Arc::new(RunnerTarget::new(
            maknae_vault::Audience::People,
            Arc::new(Down),
        ))),
        budget: maknae_kernel::relay::RelayBudget::new(4, 4),
        ..Launching::default()
    });
    let (ran, recs) = reattach_as(&fx, fx.session(), maknae_proto::InvocationId([0x77; 16])).await;
    assert!(not_authorized(&ran.answer));
    assert_eq!(
        (one_reason(&recs).2, recs[0].outcome.posture.as_str()),
        (
            "tool.invoke: the runner could not be reached: sentinel-874-down",
            "unavailable"
        )
    );
}

/// No agent enrolled; the uids it holds are contained.
#[derive(Default)]
struct Contains(std::sync::Mutex<std::collections::BTreeSet<u32>>);

impl Contains {
    fn set(&self, uids: &[u32]) {
        *self.0.lock().unwrap() = uids.iter().copied().collect();
    }
}

impl maknae_kernel::EnrollmentView for Contains {
    fn agent_uid(&self, _: &maknae_config::AgentId) -> Option<u32> {
        None
    }
    fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
        Vec::new()
    }
    fn is_enrolled(&self, _: u32) -> bool {
        false
    }
    fn contained(&self, uid: u32) -> bool {
        self.0.lock().unwrap().contains(&uid)
    }
    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.0.lock().unwrap().clone()
    }
    fn unresolved(&self, _: u32) -> bool {
        false
    }
    fn board(&self, _: &maknae_config::AgentId) -> bool {
        false
    }
}

/// A person's `ToolRun`, its request sent and the kernel's ask for its credentials read.
async fn asked_run(
    fx: &Fixture,
    records: &Arc<Records>,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, task, body) = fx.start(
        run("sentinel-771-open", &["build"]),
        None,
        Arc::clone(records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let ask = tokio::time::timeout(
        Duration::from_secs(10),
        common::read_frame(&mut client, 1 << 20),
    )
    .await
    .expect("asked within the bound")
    .unwrap();
    assert!(
        matches!(
            maknae_proto::decode_response(&ask).unwrap().result,
            RespResult::Ok(Payload::RunCredentials { .. })
        ),
        "{:?}",
        request_records(records)
    );
    (client, task)
}

/// A rootful person's fixture over `view`, launching through `runner`.
fn contained_fixture(tag: &str, view: &Arc<Contains>) -> (Fixture, TestCa, Runner) {
    let (fx, ca) = run_fixture(tag);
    let runner = Runner::start(&ca, script(0));
    let fx = fx
        .with_launching(launching(&runner, &ca, (4, 4)))
        .with_view(Arc::clone(view) as Arc<dyn maknae_kernel::EnrollmentView>);
    (fx, ca, runner)
}

#[tokio::test]
async fn a_contained_persons_delayed_launch_is_not_ordered() {
    let view = Arc::new(Contains::default());
    let (fx, _ca, runner) = contained_fixture("ti875-contained-run", &view);
    let records = Records::new(0);
    let (mut client, task) = asked_run(&fx, &records).await;
    view.set(&[fx.peer_uid]);
    send_run(
        &mut client,
        &[],
        &front_credentials(),
        b"sentinel-875-stdin",
    )
    .await;
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert!(not_authorized(&ran.answer), "{:?}", ran.answer);
    let recs = request_records(&records);
    assert_eq!(
        recs.last().map(|r| r.outcome.reason.as_str()),
        Some("tool.invoke: stopped (user)"),
        "{recs:?}"
    );
    assert!(runner.seen(|s| s.orders.is_empty()));
}

#[tokio::test]
async fn a_person_released_before_their_delayed_launch_starts_is_ordered() {
    let view = Arc::new(Contains::default());
    let (fx, _ca, runner) = contained_fixture("ti875-released-run", &view);
    let records = Records::new(0);
    let (mut client, task) = asked_run(&fx, &records).await;
    view.set(&[fx.peer_uid]);
    view.set(&[]);
    send_run(
        &mut client,
        &[],
        &front_credentials(),
        b"sentinel-875-stdin",
    )
    .await;
    let ran = read_run(&mut client).await;
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    let invocation = started(&ran.answer);
    assert_eq!(runner.seen(|s| s.orders[0].invocation), invocation);
    assert_eq!(ran.exit, Some(RunDown::Exit(WireExit::Code(0))));
}

#[tokio::test]
async fn a_sealed_order_is_not_released_to_a_contained_person() {
    let view = Arc::new(Contains::default());
    let (_ca, signer) = ca_signer();
    let fx = tools_fixture("ti875-contained-invoke", true)
        .with_signer(signer)
        .with_view(Arc::clone(&view) as Arc<dyn maknae_kernel::EnrollmentView>);
    let records = Records::new(0);
    let (uid, seen) = (fx.peer_uid, Arc::clone(&view));
    records.during("authorized", move || seen.set(&[uid]));
    let (client, task, raw) = fx.start(
        argv_call("sentinel-771-open", &["build", "--x"]),
        None,
        Arc::clone(&records),
    );
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    let answer = decoded(&bytes).await;
    assert!(not_authorized(&answer), "{answer:?}");
    assert_eq!(answer.obligations, None, "no order is released");
    let recs = request_records(&records);
    let reasons: Vec<_> = recs.iter().map(|r| r.outcome.reason.as_str()).collect();
    assert_eq!(
        reasons,
        ["authorized", "tool.invoke: stopped (user)"],
        "{recs:?}"
    );
}

fn since_of(ob: &WireObligation) -> u64 {
    match ob.params.get(maknae_proto::launch::SINCE) {
        Some(WireAttr::Int(since)) => u64::try_from(*since).unwrap(),
        other => panic!("no since: {other:?}"),
    }
}

#[tokio::test]
async fn a_new_submission_and_a_new_launch_right_after_the_reply_are_admitted() {
    let (_ca, signer) = ca_signer();
    let fx = Fixture::with_rules(
        "ti881-stop-all",
        &["Read", "Write"],
        &[SITE_DENY_771],
        &format!(
            "roles:\n  user:\n    allow: [\"tool.catalog\", \"tool.invoke\", \"session.task\"]\n    permissions:\n      allow: [{GRANTS_771}]\n"
        ),
    )
    .with_tools(common::TOOLS_771)
    .with_signer(signer);
    let runner = maknae_kernel::desired::Component::Runner(maknae_vault::Audience::People);
    fx.admission().desired.reconcile([runner.clone()].into());
    let launch = || in_conversation(argv_call("sentinel-771-open", &["build"]));
    let (bytes, recs) = raw_answer(&fx, launch()).await;
    let before = since_of(&permitted_launch(&decoded(&bytes).await, &recs));

    let (bytes, _) = raw_answer(&fx, Verb::StopAll).await;
    assert!(
        matches!(
            decoded(&bytes).await.result,
            RespResult::Ok(Payload::StoppedAll(_))
        ),
        "the stop is answered"
    );
    let entry = fx
        .admission()
        .desired
        .member(&runner)
        .unwrap()
        .borrow()
        .stopped
        .iter()
        .find_map(|r| match r {
            maknae_proto::desired::Resource::UserWork { uid, .. } if *uid == fx.peer_uid => {
                Some(r.clone())
            }
            _ => None,
        })
        .expect("the runner still owes the stop");

    let (bytes, recs) = raw_answer(&fx, launch()).await;
    let after = since_of(&permitted_launch(&decoded(&bytes).await, &recs));
    let scope = |since| maknae_proto::desired::WorkScope {
        uid: fx.peer_uid,
        agent: None,
        task: None,
        since,
    };
    assert!(scope(before)
        .covering(std::slice::from_ref(&entry))
        .is_some());
    assert!(
        scope(after)
            .covering(std::slice::from_ref(&entry))
            .is_none(),
        "{before} {after} {entry:?}"
    );
}
