mod common;
use common::{Fixture, Records};
use maknae_kernel::{ConversationRecord, ConversationStore, ConversationStoreError as StoreError};
use maknae_proto::{
    ContentBlock, ConversationId, Payload, PromptReply, ProtoErrCode, RespResult, Response,
    SecretText, Turn, Verb,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GRANTS: &str = "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\", \"session.close\", \"session.list\", \"session.delete\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";
const SHIPPED_POLICY: &str = include_str!("../../../packaging/common/authz.yaml");
const FOREIGN_UID: u32 = 4_170_999;
const FOREIGN_ID: &str = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0";
const MAX_BYTES: u64 = 256 << 20;
const OWNER_MAX: usize = 32;
const SITE_HOST: &str = "git.sentinel-768.example";

fn want(server: &str, base: &str) -> maknae_proto::BindingRequest {
    maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
        server: server.into(),
        base: base.into(),
        change: None,
    })
}

fn kept(server: &str, base: &str) -> maknae_proto::Binding {
    maknae_proto::Binding::Git(maknae_proto::GitBinding {
        server: server.into(),
        base: base.into(),
        head: None,
        change: None,
    })
}

fn opened_view(resp: &Response) -> maknae_proto::ConversationView {
    match &resp.result {
        RespResult::Ok(Payload::ConversationOpened(v)) => v.clone(),
        other => panic!("session.new refused: {other:?}"),
    }
}

fn text(s: &str) -> ContentBlock {
    ContentBlock::Text {
        text: SecretText::from(maknae_io::Zeroizing::new(s.into())),
    }
}
fn user(s: &str) -> Turn {
    Turn::User {
        content: vec![text(s)],
    }
}
fn said(r: &PromptReply) -> Turn {
    Turn::Assistant {
        content: r.blocks.clone(),
        tool_calls: r.tool_calls.clone(),
        reasoning: None,
    }
}
fn reply(s: &str) -> PromptReply {
    PromptReply {
        menu_bytes: 0,
        blocks: vec![text(s)],
        tool_calls: vec![],
        usage: None,
        reasoning: None,
    }
}
fn prompt(id: &str, turns: Vec<Turn>) -> Verb {
    Verb::SessionPrompt {
        conversation: id.into(),
        turns,
        output_tokens: None,
        choice: Some(common::test_choice()),
    }
}
fn id(s: &str) -> ConversationId {
    ConversationId::parse(s).unwrap()
}

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Result<PromptReply, maknae_kernel::EgressFailure>>>,
    sends: AtomicUsize,
    sleep: Option<Duration>,
    menus: Mutex<Vec<maknae_proto::forms::MenuFrame>>,
}
impl Script {
    fn of(
        items: impl IntoIterator<Item = Result<PromptReply, maknae_kernel::EgressFailure>>,
    ) -> Arc<Self> {
        let s = Self::default();
        s.replies.lock().unwrap().extend(items);
        Arc::new(s)
    }
    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }
}
impl maknae_kernel::Egress for Script {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        Duration::from_secs(5)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        req: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        self.menus.lock().unwrap().push(req.menu);
        if let Some(d) = self.sleep {
            std::thread::sleep(d);
        }
        let next = self.replies.lock().unwrap().pop_front();
        next.unwrap_or(Err(maknae_kernel::EgressFailure::Transport(
            "script exhausted".into(),
        )))
        .map(|reply| maknae_kernel::EgressReply { reply })
    }
}

enum Kind {
    Mem,
    Dir,
}

struct Rig {
    fx: Fixture,
    dir: Option<tempfile::TempDir>,
}

fn dir_store(dir: &std::path::Path) -> Arc<dyn ConversationStore> {
    let key = maknae_state::envelope::WrappingKey::new(maknae_io::Zeroizing::new(
        [0x17u8; maknae_state::envelope::KEY_LEN],
    ));
    Arc::new(maknae_kernel::DirStore::open(dir, nix::unistd::geteuid().as_raw(), key).unwrap())
}

impl Rig {
    fn new(tag: &str, kind: Kind) -> Self {
        Self::with_rules(tag, kind, &[], GRANTS)
    }
    fn with_rules(tag: &str, kind: Kind, denies: &[&str], tail: &str) -> Self {
        let mut fx = Fixture::with_rules(&format!("conv-{tag}"), &["Read"], denies, tail);
        let dir = match kind {
            Kind::Mem => {
                fx.conversations = common::conversations();
                None
            }
            Kind::Dir => {
                let dir = tempfile::tempdir().unwrap();
                std::fs::set_permissions(
                    dir.path(),
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                fx.conversations = dir_store(dir.path());
                Some(dir)
            }
        };
        Self { fx, dir }
    }
    fn reopen(&mut self) {
        let dir = self.dir.as_ref().expect("a directory store");
        self.fx.conversations = common::conversations();
        self.fx.conversations = dir_store(dir.path());
    }
    fn under_shipped(self, role: &str) -> Self {
        let paths = self.fx.paths();
        common::write_0640(&paths.authz, SHIPPED_POLICY);
        let name = self.fx.peer_user.clone().unwrap();
        common::write_0640(
            &paths.bindings,
            &format!("schema_version: 1\nbindings:\n  {role}: [\"{name}\"]\n"),
        );
        self
    }
    fn store(&self) -> &dyn ConversationStore {
        &*self.fx.conversations
    }
    fn uid(&self) -> u32 {
        self.fx.peer_uid
    }
    fn cwd(&self) -> std::path::PathBuf {
        let cwd = self.fx.root.join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        cwd
    }
    fn seed(&self, rec: ConversationRecord) {
        self.store().create(rec, usize::MAX).unwrap();
    }
    fn held(&self) -> Vec<ConversationRecord> {
        self.store()
            .list_by_owner(self.uid(), None, usize::MAX)
            .unwrap()
            .value
            .0
    }
    async fn send(
        &self,
        verb: Verb,
        fd: Option<std::os::fd::OwnedFd>,
        records: &Arc<Records>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> Option<Response> {
        let (client, task, body) = self.fx.start_egress(
            verb,
            fd,
            Arc::clone(records),
            maknae_config::transport_from_section(None).unwrap(),
            Some("openai"),
            egress,
        );
        Fixture::exchange(client, task, &body).await
    }
    async fn control(&self, verb: Verb, records: &Arc<Records>) -> Option<Response> {
        self.send(verb, None, records, maknae_kernel::unavailable_egress())
            .await
    }
    async fn new_at(
        &self,
        cwd: &std::path::Path,
        fd: Option<std::os::fd::OwnedFd>,
        records: &Arc<Records>,
    ) -> Option<Response> {
        self.new_listing(cwd, fd, vec![], records).await
    }
    async fn new_listing(
        &self,
        cwd: &std::path::Path,
        fd: Option<std::os::fd::OwnedFd>,
        sensitive: Vec<String>,
        records: &Arc<Records>,
    ) -> Option<Response> {
        self.send(
            Verb::SessionNew {
                cwd: cwd.to_str().unwrap().into(),
                sensitive,
                bindings: Vec::new(),
                forges: Vec::new(),
            },
            fd,
            records,
            maknae_kernel::unavailable_egress(),
        )
        .await
    }
    async fn open_scoped(
        &self,
        bindings: Vec<maknae_proto::BindingRequest>,
        forges: Vec<maknae_proto::PersonalForge>,
        records: &Arc<Records>,
    ) -> Response {
        let cwd = self.cwd();
        let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
        let site = maknae_config::forges_from_section(Some(
            &maknae_config::load_str(&format!(
                "- {{ name: sentinel-768-site, kind: git, host: {SITE_HOST}, provider: github }}\n"
            ))
            .unwrap(),
        ))
        .unwrap();
        let live = Arc::new(maknae_kernel::LiveConfig::with_forges_for_test(
            Default::default(),
            None,
            site,
        ));
        let (client, task, body) = self.fx.start_with_live(
            self.fx.authorizer(),
            live,
            Verb::SessionNew {
                cwd: cwd.to_str().unwrap().into(),
                sensitive: Vec::new(),
                bindings,
                forges,
            },
            Some(fd),
            Arc::clone(records),
            maknae_config::transport_from_section(None).unwrap(),
            maknae_kernel::unavailable_egress(),
            maknae_kernel::AttemptCaps::default(),
        );
        Fixture::exchange(client, task, &body).await.unwrap()
    }
    async fn open(&self) -> String {
        self.open_listing(vec![]).await
    }
    async fn open_listing(&self, sensitive: Vec<String>) -> String {
        let cwd = self.cwd();
        let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
        match self
            .new_listing(&cwd, Some(fd), sensitive, &Records::new(0))
            .await
            .unwrap()
            .result
        {
            RespResult::Ok(Payload::ConversationOpened(v)) => v.conversation.as_str().to_owned(),
            other => panic!("session.new refused: {other:?}"),
        }
    }
    async fn read_runs(
        &self,
        target: &std::path::Path,
        conversation: Option<&str>,
    ) -> Option<maknae_proto::ReportedFinish> {
        let held = maknae_io::open_path_for_delegation(target).unwrap();
        let (mut client, task, body) = self.fx.start(
            Verb::Read {
                path: target.to_str().unwrap().into(),
                conversation: conversation.map(str::to_owned),
                page: None,
            },
            Some(held.try_clone().unwrap()),
            Records::new(0),
        );
        common::write_frame(&mut client, &body).await.unwrap();
        let run = common::read_as_subject(&mut client, Some(&held)).await;
        drop(client);
        task.await.unwrap();
        run.finish
    }
    async fn read_refused(
        &self,
        target: &std::path::Path,
        conversation: &str,
    ) -> (Response, maknae_audit_append::AuditRecord) {
        let (resp, rec) = self.read_answer(target, Some(conversation)).await;
        refused_with(&resp, ProtoErrCode::Unauthorized);
        (resp, rec)
    }
    /// Armed when the subject can open `target`, unarmed otherwise.
    async fn read_answer(
        &self,
        target: &std::path::Path,
        conversation: Option<&str>,
    ) -> (Response, maknae_audit_append::AuditRecord) {
        let records = Records::new(0);
        let fd = maknae_io::open_path_for_delegation(target).ok();
        let resp = self
            .send(
                Verb::Read {
                    path: target.to_str().unwrap().into(),
                    conversation: conversation.map(str::to_owned),
                    page: None,
                },
                fd,
                &records,
                maknae_kernel::unavailable_egress(),
            )
            .await
            .unwrap();
        let rec = last_of(&records, "fs.read");
        assert!(rec.mutation.is_none(), "{rec:?}");
        (resp, rec)
    }
    async fn ask(&self, id: &str, turns: Vec<Turn>, egress: &Arc<Script>) -> Response {
        self.send(prompt(id, turns), None, &Records::new(0), egress.clone())
            .await
            .expect("a prompt frame")
    }
}

fn delivered(resp: &Response) -> PromptReply {
    match &resp.result {
        RespResult::Ok(Payload::PromptReply(r)) => r.clone(),
        other => panic!("expected a reply: {other:?}"),
    }
}
fn refused_with(resp: &Response, code: ProtoErrCode) {
    match &resp.result {
        RespResult::Err(e) => assert_eq!(e.code, code, "{e:?}"),
        other => panic!("expected {code:?}: {other:?}"),
    }
}
fn last_of(records: &Records, action: &str) -> maknae_audit_append::AuditRecord {
    records
        .snapshot()
        .into_iter()
        .rev()
        .find(|r| r.action == action)
        .unwrap_or_else(|| panic!("a {action} record"))
}
fn of_action(records: &Records, action: &str) -> Vec<maknae_audit_append::AuditRecord> {
    records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == action)
        .collect()
}

#[tokio::test]
async fn new_then_prompt_then_close_round_trip() {
    for kind in [Kind::Mem, Kind::Dir] {
        let rig = Rig::new("round-trip", kind);
        let conv = rig.open().await;
        let eg = Script::of([Ok(reply("one")), Ok(reply("two"))]);
        let first = delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
        let second = rig
            .ask(&conv, vec![user("a"), said(&first), user("b")], &eg)
            .await;
        assert_eq!(delivered(&second).blocks.len(), 1);
        let records = Records::new(0);
        let closed = rig
            .control(
                Verb::SessionClose {
                    conversation: id(&conv),
                },
                &records,
            )
            .await
            .unwrap();
        match closed.result {
            RespResult::Ok(Payload::ConversationClosed(v)) => {
                assert_eq!(v.conversation.as_str(), conv);
                assert_eq!(v.turns, 3);
                assert!(v.bytes > 0);
            }
            other => panic!("{other:?}"),
        }
        assert!(rig.held().is_empty());
        assert_eq!(eg.sends(), 2);
    }
}

#[tokio::test]
async fn a_cwd_outside_the_home_opens_and_is_recorded_as_the_kernel_reports_it() {
    let rig = Rig::with_rules("outside-cwd", Kind::Mem, &["Read(~/secret/**)"], GRANTS);
    let outside = tempfile::tempdir().unwrap();
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let outside_kernel = maknae_io::resolve_dir(outside.path()).unwrap();
    assert!(!outside_kernel.starts_with(&rig.fx.root));
    if let Some(home) = home.and_then(|h| maknae_io::resolve_dir(&h).ok()) {
        assert!(!outside_kernel.starts_with(home), "{outside_kernel:?}");
    }
    let secret = rig.fx.root.join("secret/x");
    std::fs::create_dir_all(&secret).unwrap();
    for asked in [outside.path().to_path_buf(), secret] {
        let records = Records::new(0);
        let fd = maknae_io::open_directory_for_delegation(&asked).unwrap();
        let resp = rig.new_at(&asked, Some(fd), &records).await.unwrap();
        let RespResult::Ok(Payload::ConversationOpened(view)) = resp.result else {
            panic!("{asked:?}: {resp:?}")
        };
        let kernel = maknae_io::resolve_dir(&asked).unwrap();
        assert_eq!(view.cwd, kernel.to_str().unwrap());
        assert_eq!(
            rig.store().get(&view.conversation).unwrap().cwd,
            kernel.to_str().unwrap()
        );
        let intent = &of_action(&records, "session.new")[0];
        assert_eq!(intent.outcome.result, "permit");
        assert_eq!(intent.object.as_deref(), kernel.to_str());
    }
    assert_eq!(rig.held().len(), 2);
}

#[tokio::test]
async fn a_non_directory_cwd_descriptor_is_refused() {
    let rig = Rig::new("non-dir-cwd", Kind::Mem);
    let file = rig.fx.root.join("a-file");
    std::fs::write(&file, b"f").unwrap();
    let cases: Vec<(std::path::PathBuf, Option<std::os::fd::OwnedFd>, &str)> = vec![
        (
            file.clone(),
            Some(maknae_io::open_path_for_delegation(&file).unwrap()),
            "cwd evidence refused",
        ),
        (rig.cwd(), None, "cwd descriptor missing"),
    ];
    for (cwd, fd, why) in cases {
        let records = Records::new(0);
        let resp = rig.new_at(&cwd, fd, &records).await.unwrap();
        refused_with(&resp, ProtoErrCode::Unauthorized);
        let rec = last_of(&records, "session.new");
        assert_eq!(rec.outcome.result, "deny");
        assert!(rec.outcome.reason.contains(why), "{why}: {rec:?}");
        assert!(rig.held().is_empty(), "{why}");
    }
}

#[tokio::test]
async fn a_subject_without_the_grant_never_has_its_cwd_verified() {
    let rig = Rig::with_rules(
        "ungranted-cwd",
        Kind::Mem,
        &[],
        "roles:\n  user:\n    allow: [\"session.list\"]\n",
    );
    let file = rig.fx.root.join("a-file");
    std::fs::write(&file, b"f").unwrap();
    let cases: Vec<(std::path::PathBuf, Option<std::os::fd::OwnedFd>)> = vec![
        (
            file.clone(),
            Some(maknae_io::open_path_for_delegation(&file).unwrap()),
        ),
        (rig.cwd(), None),
        (std::path::PathBuf::from("relative"), None),
    ];
    for (cwd, fd) in cases {
        let records = Records::new(0);
        let resp = rig.new_at(&cwd, fd, &records).await.unwrap();
        refused_with(&resp, ProtoErrCode::Unauthorized);
        let rec = last_of(&records, "session.new");
        assert_eq!(rec.outcome.result, "deny");
        assert_eq!(
            rec.outcome.reason, "role user: no rule for session.new",
            "{cwd:?}"
        );
        assert!(rec.object.is_none(), "{rec:?}");
    }
    assert!(rig.held().is_empty());
}

#[tokio::test]
async fn a_symlinked_cwd_is_recorded_as_its_target() {
    let rig = Rig::new("symlink-cwd", Kind::Mem);
    let real = rig.fx.root.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = rig.fx.root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let records = Records::new(0);
    let fd = maknae_io::open_directory_for_delegation(&link).unwrap();
    let resp = rig.new_at(&link, Some(fd), &records).await.unwrap();
    let RespResult::Ok(Payload::ConversationOpened(view)) = resp.result else {
        panic!("{resp:?}")
    };
    assert_eq!(view.cwd, real.to_str().unwrap());
    let intent = &of_action(&records, "session.new")[0];
    assert_eq!(intent.object.as_deref(), real.to_str());
    assert_eq!(intent.object_requested.as_deref(), link.to_str());
    assert_eq!(rig.held()[0].cwd, real.to_str().unwrap());
}

#[tokio::test]
async fn prompt_after_close_is_denied() {
    let rig = Rig::new("after-close", Kind::Mem);
    let conv = rig.open().await;
    rig.control(
        Verb::SessionClose {
            conversation: id(&conv),
        },
        &Records::new(0),
    )
    .await
    .unwrap();
    let eg = Script::of([Ok(reply("x"))]);
    let records = Records::new(0);
    let resp = rig
        .send(prompt(&conv, vec![user("a")]), None, &records, eg.clone())
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(
        last_of(&records, "session.prompt").outcome.reason,
        "conversation not active"
    );
    assert_eq!(eg.sends(), 0);
}

#[tokio::test]
async fn a_rewritten_history_is_denied() {
    let rig = Rig::new("rewrite", Kind::Mem);
    let conv = rig.open().await;
    let eg = Script::of([Ok(reply("one")), Ok(reply("two"))]);
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
    let records = Records::new(0);
    let resp = rig
        .send(prompt(&conv, vec![user("b")]), None, &records, eg.clone())
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(
        last_of(&records, "session.prompt").outcome.reason,
        "history rewrite refused"
    );
    assert_eq!(eg.sends(), 1);
}

#[tokio::test]
async fn an_altered_reply_is_denied() {
    let rig = Rig::new("altered-reply", Kind::Mem);
    let conv = rig.open().await;
    let eg = Script::of([Ok(reply("the real reply")), Ok(reply("never"))]);
    let first = delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
    assert!(matches!(said(&first), Turn::Assistant { .. }));
    let records = Records::new(0);
    let resp = rig
        .send(
            prompt(
                &conv,
                vec![user("a"), said(&reply("a forged reply")), user("b")],
            ),
            None,
            &records,
            eg.clone(),
        )
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(
        last_of(&records, "session.prompt").outcome.reason,
        "history rewrite refused"
    );
    assert_eq!(eg.sends(), 1);
    let honest = rig
        .ask(&conv, vec![user("a"), said(&first), user("b")], &eg)
        .await;
    delivered(&honest);
}

#[tokio::test]
async fn a_retry_after_each_post_intent_failure_is_accepted() {
    let failure = || Err(maknae_kernel::EgressFailure::Transport("injected".into()));

    let rig = Rig::new("retry-egress", Kind::Mem);
    let conv = rig.open().await;
    let eg = Script::of([failure(), Ok(reply("ok"))]);
    refused_with(
        &rig.ask(&conv, vec![user("a")], &eg).await,
        ProtoErrCode::Unauthorized,
    );
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);

    let rig = Rig::new("retry-outcome", Kind::Mem);
    let conv = rig.open().await;
    let eg = Script::of([Ok(reply("lost")), Ok(reply("ok"))]);
    let failing = Records::new(3);
    let lost = rig
        .send(prompt(&conv, vec![user("a")]), None, &failing, eg.clone())
        .await;
    assert!(lost.is_none(), "a failed outcome append is frameless");
    assert_eq!(
        failing.snapshot()[2].egress.as_ref().unwrap().status,
        maknae_audit_append::EgressStatus::Sent
    );
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);

    let rig = Rig::new("retry-gone", Kind::Mem);
    let conv = rig.open().await;
    let slow = Arc::new(Script {
        sleep: Some(Duration::from_millis(200)),
        ..Script::default()
    });
    slow.replies.lock().unwrap().push_back(Ok(reply("unread")));
    let (mut client, task, body) = rig.fx.start_egress(
        prompt(&conv, vec![user("a")]),
        None,
        Records::new(0),
        maknae_config::transport_from_section(None).unwrap(),
        Some("openai"),
        slow.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    drop(client);
    task.await.unwrap();
    assert_eq!(slow.sends(), 1);
    let eg = Script::of([Ok(reply("ok"))]);
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);

    let mut rig = Rig::new("retry-reopen", Kind::Dir);
    let conv = rig.open().await;
    let eg = Script::of([failure(), Ok(reply("ok"))]);
    refused_with(
        &rig.ask(&conv, vec![user("a")], &eg).await,
        ProtoErrCode::Unauthorized,
    );
    rig.reopen();
    assert_eq!(rig.held()[0].turns, 1);
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
}

#[tokio::test]
async fn a_foreign_owner_cannot_prompt_close_or_delete() {
    let rig = Rig::new("foreign", Kind::Mem);
    rig.seed(common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other"));
    let eg = Script::of([Ok(reply("never"))]);
    for (verb, action) in [
        (prompt(FOREIGN_ID, vec![user("a")]), "session.prompt"),
        (
            Verb::SessionClose {
                conversation: id(FOREIGN_ID),
            },
            "session.close",
        ),
        (
            Verb::SessionDelete {
                conversation: id(FOREIGN_ID),
            },
            "session.delete",
        ),
    ] {
        let records = Records::new(0);
        let resp = rig.send(verb, None, &records, eg.clone()).await.unwrap();
        refused_with(&resp, ProtoErrCode::Unauthorized);
        assert_eq!(
            last_of(&records, action).outcome.reason,
            "conversation belongs to another subject"
        );
    }
    assert_eq!(eg.sends(), 0);
    assert!(rig.store().get(&id(FOREIGN_ID)).is_ok());
}

#[tokio::test]
async fn list_shows_only_the_callers_conversations_and_audits_the_count_only() {
    let rig = Rig::new("list", Kind::Mem);
    let mine = rig.open().await;
    rig.seed(common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other"));
    let records = Records::new(0);
    let resp = rig
        .control(Verb::SessionList { cursor: None }, &records)
        .await
        .unwrap();
    let RespResult::Ok(Payload::ConversationList(page)) = resp.result else {
        panic!("{resp:?}")
    };
    assert_eq!(
        page.entries
            .iter()
            .map(|v| v.conversation.as_str())
            .collect::<Vec<_>>(),
        vec![mine.as_str()]
    );
    assert_eq!(page.next, None);
    let rec = last_of(&records, "session.list");
    assert_eq!(rec.outcome.reason, "listed 1 conversations");
    assert_eq!(
        (rec.object.as_deref(), rec.conversation.as_deref()),
        (None, None)
    );
    let trail = serde_json::to_string(&records.snapshot()).unwrap();
    assert!(
        !trail.contains(&mine) && !trail.contains(FOREIGN_ID),
        "{trail}"
    );
}

#[tokio::test]
async fn new_close_and_delete_are_written_ahead() {
    let rig = Rig::new("write-ahead", Kind::Mem);
    let records = Records::new(0);
    let cwd = rig.cwd();
    let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
    let RespResult::Ok(Payload::ConversationOpened(view)) =
        rig.new_at(&cwd, Some(fd), &records).await.unwrap().result
    else {
        panic!()
    };
    let conv = view.conversation.as_str().to_owned();
    let pair = |action: &str, records: &Records| {
        let recs = of_action(records, action);
        assert_eq!(recs.len(), 2, "{recs:?}");
        assert_eq!(
            recs[0].outcome.reason.split(';').next(),
            Some("intent recorded")
        );
        assert!(recs[0].seq < recs[1].seq);
        for r in &recs {
            assert_eq!(r.outcome.result, "permit");
            assert_eq!(r.conversation.as_deref(), Some(conv.as_str()));
        }
        recs
    };
    let opened = pair("session.new", &records);
    assert_eq!(opened[1].outcome.reason, "conversation opened");

    let records = Records::new(0);
    rig.control(
        Verb::SessionClose {
            conversation: id(&conv),
        },
        &records,
    )
    .await
    .unwrap();
    let closed = pair("session.close", &records);
    assert_eq!(
        closed[0].outcome.reason,
        format!(
            "intent recorded; head={} turns=0 bytes=0",
            maknae_kernel::ChainHead::genesis(&id(&conv)).to_hex()
        )
    );
    assert_eq!(closed[1].outcome.reason, "conversation closed");

    let records = Records::new(0);
    let resp = rig
        .control(
            Verb::SessionDelete {
                conversation: id(&conv),
            },
            &records,
        )
        .await
        .unwrap();
    assert!(matches!(
        resp.result,
        RespResult::Ok(Payload::ConversationDeleted { ref conversation }) if conversation.as_str() == conv
    ));
    let deleted = pair("session.delete", &records);
    assert_eq!(deleted[0].source.uid, rig.uid());
    assert_eq!(
        deleted[1].outcome.reason,
        "conversation deleted; the kernel held no record"
    );
}

#[tokio::test]
async fn a_failed_append_changes_nothing() {
    let rig = Rig::new("failed-append", Kind::Mem);
    let cwd = rig.cwd();
    let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
    assert!(rig.new_at(&cwd, Some(fd), &Records::new(2)).await.is_none());
    assert!(rig.held().is_empty(), "no record without its intent");

    let conv = rig.open().await;
    for verb in [
        Verb::SessionClose {
            conversation: id(&conv),
        },
        Verb::SessionDelete {
            conversation: id(&conv),
        },
    ] {
        assert!(rig.control(verb, &Records::new(2)).await.is_none());
        assert!(rig.store().get(&id(&conv)).is_ok(), "the record survives");
    }
}

#[tokio::test]
async fn the_new_record_names_owner_cwd_and_id() {
    for kind in [Kind::Mem, Kind::Dir] {
        let rig = Rig::new("new-record", kind);
        let conv = rig.open().await;
        let rec = rig.store().get(&id(&conv)).unwrap();
        assert_eq!(rec.id.as_str(), conv);
        assert_eq!(rec.owner, rig.uid());
        assert_eq!(rec.cwd, rig.cwd().to_str().unwrap());
        assert_eq!(rec.chain, maknae_kernel::ChainHead::genesis(&rec.id));
        assert_eq!(
            (rec.turns, rec.bytes, rec.fence, rec.full),
            (0, 0, 0, false)
        );
        assert_eq!(rec.last_reply, None);
        assert_eq!(
            rec.provenance,
            maknae_kernel::Provenance::new("UNCLASSIFIED")
        );
    }
}

struct Racing {
    inner: Arc<dyn ConversationStore>,
    lose_at: usize,
    updates: AtomicUsize,
    remove_stall: Duration,
}
impl Racing {
    fn over(inner: &Arc<dyn ConversationStore>, lose_at: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(inner),
            lose_at,
            updates: AtomicUsize::new(0),
            remove_stall: Duration::ZERO,
        })
    }
}
impl ConversationStore for Racing {
    fn create(
        &self,
        rec: ConversationRecord,
        max: usize,
    ) -> Result<maknae_kernel::Scan<()>, StoreError> {
        self.inner.create(rec, max)
    }
    fn get(&self, id: &ConversationId) -> Result<ConversationRecord, StoreError> {
        self.inner.get(id)
    }
    fn update(
        &self,
        id: &ConversationId,
        fence: u64,
        f: &mut dyn FnMut(&mut ConversationRecord),
    ) -> Result<ConversationRecord, StoreError> {
        if self.updates.fetch_add(1, Ordering::SeqCst) + 1 == self.lose_at {
            let winner = self.inner.get(id)?;
            self.inner
                .update(id, winner.fence, &mut |r| r.last_active += 1)?;
        }
        self.inner.update(id, fence, f)
    }
    fn remove(&self, id: &ConversationId, fence: u64) -> Result<ConversationRecord, StoreError> {
        std::thread::sleep(self.remove_stall);
        self.inner.remove(id, fence)
    }
    fn list_by_owner(
        &self,
        owner: u32,
        after: Option<&ConversationId>,
        limit: usize,
    ) -> Result<maknae_kernel::Scan<maknae_kernel::Page>, StoreError> {
        self.inner.list_by_owner(owner, after, limit)
    }
    fn idle_for_owner(
        &self,
        owner: u32,
        older_than: u64,
    ) -> Result<maknae_kernel::Scan<Vec<ConversationRecord>>, StoreError> {
        self.inner.idle_for_owner(owner, older_than)
    }
}

#[tokio::test]
async fn a_racing_second_loop_is_refused_before_egress() {
    let mut rig = Rig::new("race", Kind::Mem);
    let conv = rig.open().await;
    rig.fx.conversations = Racing::over(&rig.fx.conversations, 1);
    let eg = Script::of([Ok(reply("never"))]);
    let records = Records::new(0);
    let resp = rig
        .send(prompt(&conv, vec![user("a")]), None, &records, eg.clone())
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "session.prompt");
    assert_eq!(
        rec.outcome.reason,
        "conversation changed before the send: conversation changed since it was read"
    );
    assert!(rec.egress.is_none(), "no egress intent: {rec:?}");
    assert_eq!(eg.sends(), 0);
}

#[tokio::test]
async fn over_the_byte_cap_and_the_owner_count_are_typed_refusals() {
    let too_large = |resp: &Response, message: &str| match &resp.result {
        RespResult::Err(e) => assert_eq!(
            (e.code.clone(), e.message.as_str()),
            (ProtoErrCode::TooLarge, message)
        ),
        other => panic!("{other:?}"),
    };

    let rig = Rig::new("cap-request", Kind::Mem);
    let mut nearly = common::open_record(common::CONV, rig.uid(), "/w");
    nearly.bytes = MAX_BYTES - 1;
    rig.seed(nearly);
    let eg = Script::of([Ok(reply("never"))]);
    too_large(
        &rig.ask(common::CONV, vec![user("a")], &eg).await,
        "conversation is full",
    );
    assert_eq!(eg.sends(), 0);

    let rig = Rig::new("cap-reply", Kind::Mem);
    let mut nearly = common::open_record(common::CONV, rig.uid(), "/w");
    nearly.bytes = MAX_BYTES - 200;
    rig.seed(nearly);
    let eg = Script::of([Ok(reply(&"r".repeat(1000))), Ok(reply("never"))]);
    let records = Records::new(0);
    let resp = rig
        .send(
            prompt(common::CONV, vec![user("a")]),
            None,
            &records,
            eg.clone(),
        )
        .await
        .unwrap();
    too_large(&resp, "conversation is full");
    let outcome = last_of(&records, "session.prompt");
    assert_eq!(outcome.outcome.reason, "reply refused: conversation full");
    assert_eq!(
        outcome.egress.unwrap().status,
        maknae_audit_append::EgressStatus::LandedUndelivered
    );
    assert!(rig.store().get(&id(common::CONV)).unwrap().full);
    too_large(
        &rig.ask(common::CONV, vec![user("a")], &eg).await,
        "conversation is full",
    );
    assert_eq!(
        eg.sends(),
        1,
        "a retry on a full conversation never re-bills the provider"
    );

    let rig = Rig::new("owner-count", Kind::Mem);
    for n in 0..OWNER_MAX {
        rig.seed(common::open_record(&format!("{n:032x}"), rig.uid(), "/w"));
    }
    let records = Records::new(0);
    let cwd = rig.cwd();
    let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
    too_large(
        &rig.new_at(&cwd, Some(fd), &records).await.unwrap(),
        "too many active conversations",
    );
    let recs = of_action(&records, "session.new");
    assert_eq!(recs.len(), 2, "intent and its corrective outcome: {recs:?}");
    assert_eq!(recs[1].outcome.reason, "too many active conversations");
    assert_eq!(rig.held().len(), OWNER_MAX);
}

#[tokio::test]
async fn an_idle_conversation_is_closed_with_reason_idle_and_frees_the_count() {
    for kind in [Kind::Mem, Kind::Dir] {
        let rig = Rig::new("idle", kind);
        let mut stale = common::open_record(common::CONV, rig.uid(), "/w");
        stale.last_active = common::now() - 24 * 60 * 60 - 1;
        rig.seed(stale);
        for n in 1..OWNER_MAX {
            rig.seed(common::open_record(&format!("{n:032x}"), rig.uid(), "/w"));
        }
        let records = Records::new(0);
        let cwd = rig.cwd();
        let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
        let resp = rig.new_at(&cwd, Some(fd), &records).await.unwrap();
        assert!(
            matches!(resp.result, RespResult::Ok(Payload::ConversationOpened(_))),
            "{resp:?}"
        );
        let idle = of_action(&records, "session.close");
        assert_eq!(idle.len(), 2, "{idle:?}");
        assert!(idle[0].outcome.reason.starts_with("idle; intent recorded"));
        assert_eq!(idle[1].outcome.reason, "idle; conversation closed");
        assert_eq!(idle[0].conversation.as_deref(), Some(common::CONV));
        assert!(rig.store().get(&id(common::CONV)).is_err());
        assert_eq!(rig.held().len(), OWNER_MAX);
    }
}

#[tokio::test]
async fn session_close_does_not_drop_the_connection() {
    let rig = Rig::new("close-keeps", Kind::Mem);
    let conv = rig.open().await;
    let session = Arc::new(rig.fx.session());
    let (client, task, body) = rig.fx.start_in_session(
        Arc::clone(&session),
        Verb::SessionClose {
            conversation: id(&conv),
        },
        None,
        Records::new(0),
    );
    let resp = Fixture::exchange(client, task, &body).await.unwrap();
    assert!(matches!(
        resp.result,
        RespResult::Ok(Payload::ConversationClosed(_))
    ));
    assert_eq!(session.ending(), maknae_kernel::Ending::Disconnect);
}

#[tokio::test]
async fn a_conversation_id_is_not_a_connection_id() {
    let rig = Rig::new("not-a-session", Kind::Mem);
    let conv = rig.open().await;
    let session_id = rig.fx.session().session_id;
    assert_eq!(ConversationId::parse(&session_id.to_string()), None);
    assert_ne!(conv, format!("{session_id:032x}"));
    assert_eq!(
        ConversationId::parse(&conv).map(|c| c.as_str().len()),
        Some(32)
    );
}

#[tokio::test]
async fn an_unknown_verb_still_fails_closed_as_decode() {
    let mut raw = vec![0xa2];
    for (k, v) in [
        ("protocol_version", None),
        ("verb", Some("SessionFrobnicate")),
    ] {
        raw.push(0x60 | k.len() as u8);
        raw.extend_from_slice(k.as_bytes());
        match v {
            None => raw.push(0x01),
            Some(v) => {
                raw.push(0x60 | v.len() as u8);
                raw.extend_from_slice(v.as_bytes());
            }
        }
    }
    assert!(maknae_proto::decode_request(&raw).is_err());
    let rig = Rig::new("unknown-verb", Kind::Mem);
    let records = Records::new(0);
    let resp = rig
        .fx
        .roundtrip_raw(
            &raw,
            Arc::clone(&records),
            Some("openai"),
            maknae_kernel::unavailable_egress(),
        )
        .await;
    assert!(resp.is_none());
    let deny = last_of(&records, "decode");
    assert!(
        deny.outcome.reason.starts_with("malformed request"),
        "{deny:?}"
    );
}

#[tokio::test]
async fn fs_read_citing_a_foreign_conversation_is_denied_end_to_end() {
    let rig = Rig::new("fs-foreign", Kind::Mem);
    rig.seed(common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other"));
    let target = rig.fx.root.join("readable");
    std::fs::write(&target, b"content").unwrap();
    for (cited, want) in [
        (FOREIGN_ID, "conversation belongs to another subject"),
        (
            "ababababababababababababababab00",
            "conversation not active",
        ),
    ] {
        let records = Records::new(0);
        let fd = maknae_io::open_path_for_delegation(&target).unwrap();
        let resp = rig
            .send(
                Verb::Read {
                    path: target.to_str().unwrap().into(),
                    conversation: Some(cited.into()),
                    page: None,
                },
                Some(fd),
                &records,
                maknae_kernel::unavailable_egress(),
            )
            .await
            .unwrap();
        refused_with(&resp, ProtoErrCode::Unauthorized);
        let rec = last_of(&records, "fs.read");
        assert_eq!(rec.outcome.reason, want);
        assert!(rec.mutation.is_none());
    }
}

#[tokio::test]
async fn an_fs_read_citing_the_callers_conversation_touches_it_and_leaves_the_chain() {
    let rig = Rig::new("fs-own", Kind::Mem);
    let conv = rig.open().await;
    let mut before = rig.store().get(&id(&conv)).unwrap();
    rig.store()
        .update(&before.id, before.fence, &mut |r| r.last_active = 7)
        .unwrap();
    before = rig.store().get(&id(&conv)).unwrap();
    let target = rig.fx.root.join("readable");
    std::fs::write(&target, b"content").unwrap();
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let (mut client, task, body) = rig.fx.start(
        Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: Some(conv.clone()),
            page: None,
        },
        Some(held.try_clone().unwrap()),
        Records::new(0),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, Some(&held)).await;
    drop(client);
    task.await.unwrap();
    assert_eq!(
        run.finish,
        Some(maknae_proto::ReportedFinish::Success),
        "the read is granted and runs"
    );
    let after = rig.store().get(&id(&conv)).unwrap();
    assert!(after.last_active > 7);
    assert_eq!(
        (after.chain, after.turns, after.bytes),
        (before.chain, before.turns, before.bytes)
    );
}

#[tokio::test]
async fn a_failed_activity_touch_is_recorded_and_the_read_still_runs() {
    let mut rig = Rig::new("fs-touch-fails", Kind::Mem);
    let conv = rig.open().await;
    rig.fx.conversations = Racing::over(&rig.fx.conversations, 1);
    let target = rig.fx.root.join("readable");
    std::fs::write(&target, b"content").unwrap();
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let records = Records::new(0);
    let (mut client, task, body) = rig.fx.start(
        Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: Some(conv.clone()),
            page: None,
        },
        Some(held.try_clone().unwrap()),
        Arc::clone(&records),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, Some(&held)).await;
    drop(client);
    task.await.unwrap();
    assert_eq!(run.finish, Some(maknae_proto::ReportedFinish::Success));
    let noted: Vec<_> = of_action(&records, "fs.read")
        .into_iter()
        .filter(|r| {
            r.outcome
                .reason
                .starts_with("conversation activity not recorded: ")
        })
        .collect();
    assert_eq!(noted.len(), 1, "{:?}", records.snapshot());
    assert_eq!(noted[0].outcome.result, "permit");
}

#[tokio::test]
async fn an_fs_stat_citing_the_callers_conversation_touches_it_and_a_failed_touch_is_noted() {
    let mut rig = Rig::new("fs-stat-touch", Kind::Mem);
    let conv = rig.open().await;
    let before = rig.store().get(&id(&conv)).unwrap();
    rig.store()
        .update(&before.id, before.fence, &mut |r| r.last_active = 7)
        .unwrap();
    let target = rig.fx.root.join("stat-161");
    std::fs::write(&target, b"content").unwrap();
    let stat = || Verb::FsStat {
        path: target.to_str().unwrap().into(),
        conversation: Some(conv.clone()),
    };
    let records = Records::new(0);
    let resp = rig
        .send(
            stat(),
            Some(maknae_io::open_path_for_stat(&target).unwrap()),
            &records,
            maknae_kernel::unavailable_egress(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            resp.result,
            RespResult::Ok(maknae_proto::Payload::Stat(maknae_proto::StatView {
                size: 7,
                ..
            }))
        ),
        "{resp:?}"
    );
    assert!(rig.store().get(&id(&conv)).unwrap().last_active > 7);
    let rec = last_of(&records, "fs.stat");
    assert_eq!(rec.conversation.as_deref(), Some(conv.as_str()));

    rig.fx.conversations = Racing::over(&rig.fx.conversations, 1);
    let records = Records::new(0);
    let resp = rig
        .send(
            stat(),
            Some(maknae_io::open_path_for_stat(&target).unwrap()),
            &records,
            maknae_kernel::unavailable_egress(),
        )
        .await
        .unwrap();
    assert!(matches!(resp.result, RespResult::Ok(_)), "{resp:?}");
    let noted: Vec<_> = of_action(&records, "fs.stat")
        .into_iter()
        .filter(|r| {
            r.outcome
                .reason
                .starts_with("conversation activity not recorded: ")
        })
        .collect();
    assert_eq!(noted.len(), 1, "{:?}", records.snapshot());
    assert_eq!(noted[0].outcome.result, "permit");
}

#[tokio::test]
async fn a_non_local_lane_session_new_is_denied() {
    let rig = Rig::new("remote-lane", Kind::Mem);
    let mut session = rig.fx.session();
    session.lane = maknae_security::Lane::Remote;
    let records = Records::new(0);
    let cwd = rig.cwd();
    let (client, task, body) = rig.fx.start_in_session(
        Arc::new(session),
        Verb::SessionNew {
            cwd: cwd.to_str().unwrap().into(),
            sensitive: vec![],
            bindings: Vec::new(),
            forges: Vec::new(),
        },
        Some(maknae_io::open_directory_for_delegation(&cwd).unwrap()),
        Arc::clone(&records),
    );
    let resp = Fixture::exchange(client, task, &body).await.unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(
        last_of(&records, "session.new").outcome.reason,
        "session.new requires a local subject"
    );
    assert!(rig.held().is_empty());
}

#[tokio::test]
async fn a_racing_update_after_the_send_withholds_the_reply() {
    let mut rig = Rig::new("race-reply", Kind::Mem);
    let conv = rig.open().await;
    let plain = Arc::clone(&rig.fx.conversations);
    rig.fx.conversations = Racing::over(&plain, 2);
    let eg = Script::of([Ok(reply("withheld"))]);
    let records = Records::new(0);
    let resp = rig
        .send(prompt(&conv, vec![user("a")]), None, &records, eg.clone())
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let outcome = last_of(&records, "session.prompt");
    assert_eq!(
        outcome.outcome.reason,
        "reply refused: conversation changed"
    );
    assert_eq!(
        outcome.egress.unwrap().status,
        maknae_audit_append::EgressStatus::LandedUndelivered
    );
    assert_eq!(eg.sends(), 1);
    let rec = plain.get(&id(&conv)).unwrap();
    assert_eq!((rec.turns, rec.last_reply), (1, None));
}

#[tokio::test]
async fn deleting_an_active_conversation_removes_its_record() {
    let rig = Rig::new("delete-own", Kind::Dir);
    let conv = rig.open().await;
    let records = Records::new(0);
    let resp = rig
        .control(
            Verb::SessionDelete {
                conversation: id(&conv),
            },
            &records,
        )
        .await
        .unwrap();
    assert!(matches!(
        resp.result,
        RespResult::Ok(Payload::ConversationDeleted { ref conversation }) if conversation.as_str() == conv
    ));
    assert_eq!(rig.store().get(&id(&conv)), Err(StoreError::NotFound));
    let recs = of_action(&records, "session.delete");
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(recs[1].outcome.reason, "conversation deleted");
    assert_eq!(recs[1].object.as_deref(), rig.cwd().to_str());
}

async fn shipped_session_lifecycle(role: &str) {
    let rig = Rig::new(&format!("shipped-{role}"), Kind::Mem).under_shipped(role);
    let conv = rig.open().await;
    let list = rig
        .control(Verb::SessionList { cursor: None }, &Records::new(0))
        .await
        .unwrap();
    let RespResult::Ok(Payload::ConversationList(page)) = list.result else {
        panic!("{list:?}")
    };
    assert_eq!(page.entries.len(), 1);

    let eg = Script::of([]);
    let records = Records::new(0);
    let resp = rig
        .send(prompt(&conv, vec![user("a")]), None, &records, eg.clone())
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(eg.sends(), 0);
    let denied = last_of(&records, "session.prompt");
    assert_eq!(denied.outcome.result, "deny");
    assert!(
        denied
            .outcome
            .reason
            .contains("destination not allowlisted"),
        "{denied:?}"
    );

    let closed = rig
        .control(
            Verb::SessionClose {
                conversation: id(&conv),
            },
            &Records::new(0),
        )
        .await
        .unwrap();
    assert!(matches!(
        closed.result,
        RespResult::Ok(Payload::ConversationClosed(_))
    ));
    let other = rig.open().await;
    let deleted = rig
        .control(
            Verb::SessionDelete {
                conversation: id(&other),
            },
            &Records::new(0),
        )
        .await
        .unwrap();
    assert!(matches!(
        deleted.result,
        RespResult::Ok(Payload::ConversationDeleted { .. })
    ));
}

#[tokio::test]
async fn the_shipped_policy_lets_admin_run_the_session_verbs_and_stops_a_prompt_at_the_destination_check(
) {
    shipped_session_lifecycle("admin").await;
}

#[tokio::test]
async fn the_shipped_policy_lets_a_user_run_the_session_verbs_and_stops_a_prompt_at_the_destination_check(
) {
    shipped_session_lifecycle("user").await;
}

struct Unflushed(Arc<dyn ConversationStore>);
impl Unflushed {
    fn unflushed() -> StoreError {
        StoreError::NotDurable("sentinel-170-unflushed".into())
    }
}
impl ConversationStore for Unflushed {
    fn create(
        &self,
        rec: ConversationRecord,
        max: usize,
    ) -> Result<maknae_kernel::Scan<()>, StoreError> {
        self.0.create(rec, max)?;
        Err(Self::unflushed())
    }
    fn get(&self, id: &ConversationId) -> Result<ConversationRecord, StoreError> {
        self.0.get(id)
    }
    fn update(
        &self,
        id: &ConversationId,
        fence: u64,
        f: &mut dyn FnMut(&mut ConversationRecord),
    ) -> Result<ConversationRecord, StoreError> {
        self.0.update(id, fence, f)
    }
    fn remove(&self, id: &ConversationId, fence: u64) -> Result<ConversationRecord, StoreError> {
        self.0.remove(id, fence)?;
        Err(Self::unflushed())
    }
    fn list_by_owner(
        &self,
        owner: u32,
        after: Option<&ConversationId>,
        limit: usize,
    ) -> Result<maknae_kernel::Scan<maknae_kernel::Page>, StoreError> {
        self.0.list_by_owner(owner, after, limit)
    }
    fn idle_for_owner(
        &self,
        owner: u32,
        older_than: u64,
    ) -> Result<maknae_kernel::Scan<Vec<ConversationRecord>>, StoreError> {
        self.0.idle_for_owner(owner, older_than)
    }
}

const UNFLUSHED: &str = "outcome unknown: conversation store not flushed: sentinel-170-unflushed";

#[tokio::test]
async fn a_create_that_was_not_flushed_is_refused_as_outcome_unknown() {
    let mut rig = Rig::new("unflushed-new", Kind::Mem);
    let plain = Arc::clone(&rig.fx.conversations);
    rig.fx.conversations = Arc::new(Unflushed(Arc::clone(&plain)));
    let cwd = rig.cwd();
    let records = Records::new(0);
    let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
    let resp = rig.new_at(&cwd, Some(fd), &records).await.unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "session.new");
    assert_eq!(rec.outcome.reason, UNFLUSHED);
    assert_eq!(rec.outcome.posture, "unavailable");
    assert_eq!(
        plain
            .list_by_owner(rig.uid(), None, usize::MAX)
            .unwrap()
            .value
            .0
            .len(),
        1,
        "the record landed, which is why the trail says unknown"
    );
}

#[tokio::test]
async fn a_close_that_was_not_flushed_is_refused_as_outcome_unknown() {
    let mut rig = Rig::new("unflushed-close", Kind::Mem);
    let conv = rig.open().await;
    let plain = Arc::clone(&rig.fx.conversations);
    rig.fx.conversations = Arc::new(Unflushed(Arc::clone(&plain)));
    let records = Records::new(0);
    let resp = rig
        .control(
            Verb::SessionClose {
                conversation: id(&conv),
            },
            &records,
        )
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "session.close");
    assert_eq!(rec.outcome.reason, UNFLUSHED);
    assert_eq!(rec.outcome.posture, "unavailable");
}

fn kernel_path(p: &std::path::Path) -> String {
    std::fs::canonicalize(p)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn protected_by(resp: &Response, list: &str, entry: &str) {
    refused_with(resp, ProtoErrCode::Protected);
    let RespResult::Err(e) = &resp.result else {
        unreachable!()
    };
    assert_eq!(e.message, maknae_proto::protected_message(list, entry));
}

#[tokio::test]
async fn a_personal_entry_refuses_in_its_conversation() {
    let rig = Rig::new("personal-own", Kind::Mem);
    let a_key = rig.fx.root.join("a-key");
    std::fs::write(&a_key, b"sentinel-617-a").unwrap();
    std::os::unix::fs::symlink(&rig.fx.root, rig.fx.root.join("via")).unwrap();
    let alias = rig.fx.root.join("via/a-key");
    let entry = kernel_path(&a_key);
    let own = rig.open_listing(vec![entry.clone()]).await;
    let plain = rig.open().await;

    let (resp, rec) = rig.read_answer(&a_key, Some(&own)).await;
    protected_by(&resp, maknae_proto::PERSONAL_SENSITIVE_LIST, &entry);
    assert_eq!(rec.outcome.reason, format!("sensitive: personal {entry}"));

    let (resp, rec) = rig.read_refused(&alias, &own).await;
    assert_eq!(rec.outcome.reason, format!("sensitive: personal {entry}"));
    let RespResult::Err(e) = &resp.result else {
        unreachable!()
    };
    assert!(!e.message.contains(&entry), "{e:?}");

    let ran = Some(maknae_proto::ReportedFinish::Success);
    assert_eq!(rig.read_runs(&a_key, Some(&plain)).await, ran);
    assert_eq!(rig.read_runs(&a_key, None).await, ran);
}

#[tokio::test]
async fn a_personal_entry_matching_nothing_on_disk_answers_protected_only_in_its_conversation() {
    let rig = Rig::new("personal-ghost", Kind::Mem);
    let ghost = rig.fx.root.join("ghost-617");
    let entry = format!("{}/ghost-617", kernel_path(&rig.fx.root));
    let own = rig.open_listing(vec![entry.clone()]).await;
    let plain = rig.open().await;
    let mut foreign = common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other");
    foreign.sensitive = vec![entry.clone()];
    rig.seed(foreign);
    assert!(
        !ghost.exists(),
        "premise: the entry matches nothing on disk"
    );

    let (resp, rec) = rig.read_answer(&ghost, Some(&own)).await;
    protected_by(&resp, maknae_proto::PERSONAL_SENSITIVE_LIST, &entry);
    assert_eq!(rec.outcome.reason, format!("sensitive: personal {entry}"));

    for cited in [Some(plain.as_str()), None, Some(FOREIGN_ID)] {
        let (resp, rec) = rig.read_answer(&ghost, cited).await;
        refused_with(&resp, ProtoErrCode::Unauthorized);
        assert!(!rec.outcome.reason.contains("sensitive"), "{rec:?}");
    }
}

#[tokio::test]
async fn a_foreign_conversations_personal_entry_never_answers_protected() {
    let rig = Rig::new("personal-foreign-protected", Kind::Mem);
    let a_key = rig.fx.root.join("a-key");
    std::fs::write(&a_key, b"sentinel-617-a").unwrap();
    let entry = kernel_path(&a_key);
    let mut foreign = common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other");
    foreign.sensitive = vec![entry.clone()];
    rig.seed(foreign);

    let records = Records::new(0);
    let (client, task, body) = rig.fx.start_egress(
        Verb::Read {
            path: a_key.to_str().unwrap().into(),
            conversation: Some(FOREIGN_ID.into()),
            page: None,
        },
        Some(maknae_io::open_path_for_delegation(&a_key).unwrap()),
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        Some("openai"),
        maknae_kernel::unavailable_egress(),
    );
    let received = Fixture::exchange_raw(client, task, &body).await;
    assert!(
        !received.windows(entry.len()).any(|w| w == entry.as_bytes()),
        "A's entry never reaches B's wire"
    );
    let resp = Fixture::decode_received(&received).await.expect("a frame");
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "fs.read");
    assert_eq!(
        rec.outcome.reason,
        "conversation belongs to another subject"
    );
}

#[tokio::test]
async fn another_subjects_personal_entry_never_reaches_the_requester() {
    let rig = Rig::new("personal-foreign", Kind::Mem);
    let b_key = rig.fx.root.join("b-key");
    std::fs::write(&b_key, b"sentinel-617-b").unwrap();
    let entry = kernel_path(&b_key);
    let mut foreign = common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other");
    foreign.sensitive = vec![entry.clone()];
    rig.seed(foreign);
    let own = rig.open().await;

    assert_eq!(
        rig.read_runs(&b_key, Some(&own)).await,
        Some(maknae_proto::ReportedFinish::Success)
    );
    let (resp, rec) = rig.read_refused(&b_key, FOREIGN_ID).await;
    assert_eq!(
        rec.outcome.reason,
        "conversation belongs to another subject"
    );
    let RespResult::Err(e) = &resp.result else {
        unreachable!()
    };
    assert!(!e.message.contains(&entry), "{e:?}");
}

#[tokio::test]
async fn a_malformed_personal_entry_refuses_session_new_unauthorized() {
    let rig = Rig::new("personal-malformed", Kind::Mem);
    let cwd = rig.cwd();
    let records = Records::new(0);
    let resp = rig
        .new_listing(
            &cwd,
            Some(maknae_io::open_directory_for_delegation(&cwd).unwrap()),
            vec!["/srv/sentinel-617".into(), "~bob/x".into()],
            &records,
        )
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "session.new");
    assert_eq!(rec.outcome.result, "deny");
    assert!(rec.outcome.reason.contains("'~bob/x'"), "{rec:?}");
    assert!(rig.held().is_empty());
}

#[tokio::test]
async fn the_personal_list_is_a_snapshot() {
    let mut rig = Rig::new("personal-snapshot", Kind::Dir);
    let entries = vec!["~/sentinel-617/**".to_string(), "/srv/sentinel-617".into()];
    let conv = rig.open_listing(entries.clone()).await;
    rig.reopen();
    assert_eq!(rig.store().get(&id(&conv)).unwrap().sensitive, entries);
}

#[tokio::test]
async fn the_largest_personal_list_one_frame_carries_is_stored_and_read_back() {
    let mut rig = Rig::new("personal-largest", Kind::Dir);
    let cwd = rig.cwd();
    let entry = |n: usize| {
        format!(
            "/s{n:02}/{}",
            "a".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 5)
        )
    };
    let size = |entries: &[String]| {
        maknae_proto::encode_request(&maknae_proto::Request {
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            task: None,
            verb: Verb::SessionNew {
                cwd: cwd.to_str().unwrap().into(),
                sensitive: entries.to_vec(),
                bindings: Vec::new(),
                forges: Vec::new(),
            },
        })
        .unwrap()
        .len()
    };
    let mut entries: Vec<String> = Vec::new();
    while size(&[entries.clone(), vec![entry(entries.len())]].concat())
        <= maknae_proto::ATTEMPT_REQUEST_MAX
    {
        entries.push(entry(entries.len()));
    }
    let room = maknae_proto::ATTEMPT_REQUEST_MAX - size(&entries);
    let pad = room.saturating_sub(16);
    if pad > 8 {
        entries.push(format!("/t/{}", "b".repeat(pad - 3)));
        while size(&entries) > maknae_proto::ATTEMPT_REQUEST_MAX {
            let last = entries.last_mut().unwrap();
            last.pop();
        }
    }
    assert!(
        size(&entries) > maknae_proto::ATTEMPT_REQUEST_MAX - 32,
        "{}",
        size(&entries)
    );
    let conv = rig.open_listing(entries.clone()).await;
    rig.reopen();
    assert_eq!(rig.store().get(&id(&conv)).unwrap().sensitive, entries);
}

const HOMELAB_TOOLS: &str = include_str!("../../../packaging/common/tools-homelab.yaml");
const TRAIL_SENTINEL: &str = "sentinel-674-trail-description";
const IMAGE: &str =
    "registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// The peer bound to `role`, granted `rust-build` and, as `admin` or `user`, `tool.catalog`.
fn catalog_rig(tag: &str, role: &str, tools: &str) -> Rig {
    let rig = Rig::new(tag, Kind::Mem);
    let paths = rig.fx.paths();
    common::write_0640(
        &paths.authz,
        "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Tool(rust-build cargo build *)\"]\n  deny: []\nroles:\n  admin:\n    allow: [\"session.new\", \"session.list\", \"tool.catalog\"]\n  user:\n    allow: [\"session.new\", \"session.list\", \"tool.catalog\"]\n",
    );
    let name = rig.fx.peer_user.clone().unwrap();
    common::write_0640(
        &paths.bindings,
        &format!("schema_version: 1\nbindings:\n  {role}: [\"{name}\"]\n"),
    );
    common::write_shipped_gh_grammar(&paths.config_dir);
    common::write_0640(&paths.config_dir.join(maknae_config::TOOLS_FILE), tools);
    rig
}

fn sentinel_tools() -> String {
    HOMELAB_TOOLS.replace(
        "Build, check, lint and test a workspace with no network.",
        TRAIL_SENTINEL,
    )
}

impl Rig {
    fn catalog(&self) -> Arc<maknae_authz_basic::catalog::SubjectCatalog> {
        self.fx
            .authorizer()
            .catalog_for(
                self.uid(),
                self.fx.principal.uid,
                &maknae_config::ForgeSet::empty(),
            )
            .unwrap()
    }
    async fn new_here(&self, records: &Arc<Records>) -> Response {
        let cwd = self.cwd();
        let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
        self.new_at(&cwd, Some(fd), records).await.unwrap()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn the_session_new_reply_is_stamped() {
    let rig = catalog_rig("stamp-new", "user", &sentinel_tools());
    let want = rig.catalog();
    assert!(
        String::from_utf8_lossy(&want.bytes).contains(TRAIL_SENTINEL),
        "premise: the catalog lists the granted entry"
    );
    let resp = rig.new_here(&Records::new(0)).await;
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::ConversationOpened(_))),
        "{resp:?}"
    );
    assert_eq!(resp.catalog_digest, Some(want.digest));
}

#[tokio::test]
async fn tool_catalog_returns_the_subjects_graph_and_its_digest() {
    let rig = catalog_rig("catalog-verb", "user", &sentinel_tools());
    let want = rig.catalog();
    let resp = rig
        .control(Verb::ToolCatalog {}, &Records::new(0))
        .await
        .unwrap();
    let RespResult::Ok(Payload::ToolCatalog(got)) = resp.result else {
        panic!("{resp:?}")
    };
    assert_eq!(got.digest, want.digest);
    assert_eq!(got.graph.0.as_slice(), want.bytes.as_slice());
    assert_eq!(resp.catalog_digest, None);
}

#[tokio::test]
async fn the_trail_cites_the_digest_never_the_bytes() {
    let rig = catalog_rig("catalog-trail", "user", &sentinel_tools());
    let want = rig.catalog();
    let records = Records::new(0);
    let resp = rig.control(Verb::ToolCatalog {}, &records).await.unwrap();
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::ToolCatalog(_))),
        "{resp:?}"
    );
    let rec = last_of(&records, "tool.catalog");
    assert_eq!(
        (rec.outcome.result.as_str(), rec.object.as_deref()),
        ("permit", Some(hex(&want.digest.0).as_str()))
    );
    for r in records.snapshot() {
        let shown = serde_json::to_string(&r).unwrap();
        assert!(!shown.contains(TRAIL_SENTINEL), "{shown}");
        assert!(!shown.contains("rust-build"), "{shown}");
    }
}

#[tokio::test]
async fn a_too_large_catalog_is_recorded_and_refused() {
    let mut tools = String::from("schema_version: 1\ntools:\n");
    let mut grants = Vec::new();
    for i in 0..80 {
        let description: String = (0..80).map(|j| format!("sentinel-674-{i}-{j} ")).collect();
        tools.push_str(&format!("  sentinel-674-e{i}:\n    description: {description}\n    executes_workspace: false\n    image: {{ ref: \"{IMAGE}\" }}\n    output_to_model: redacted\n    commands:\n      run: {{ subcommands: [\"go *\"] }}\n"));
        grants.push(format!("\"Tool(sentinel-674-e{i} run go *)\""));
    }
    let rig = catalog_rig("catalog-large", "user", &tools);
    common::write_0640(
        &rig.fx.paths().authz,
        &format!(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", {}]\n  deny: []\nroles:\n  user:\n    allow: [\"session.new\", \"tool.catalog\"]\n",
            grants.join(", ")
        ),
    );
    let records = Records::new(0);
    let resp = rig.control(Verb::ToolCatalog {}, &records).await.unwrap();
    let RespResult::Err(e) = &resp.result else {
        panic!("{resp:?}")
    };
    assert_eq!(e.code, ProtoErrCode::TooLarge);
    let trail = of_action(&records, "tool.catalog");
    assert_eq!(
        trail
            .iter()
            .map(|r| (r.outcome.result.as_str(), r.outcome.reason.as_str()))
            .collect::<Vec<_>>(),
        [("deny", "tool catalog too large")]
    );
    let opened = rig.new_here(&Records::new(0)).await;
    assert!(
        matches!(
            opened.result,
            RespResult::Ok(Payload::ConversationOpened(_))
        ),
        "{opened:?}"
    );
    assert_eq!(opened.catalog_digest, None);
}

#[tokio::test]
async fn a_contained_subject_is_refused_tool_catalog_and_session_new() {
    for role in ["adversary", "guest"] {
        let rig = catalog_rig(&format!("catalog-{role}"), role, &sentinel_tools());
        for resp in [
            rig.new_here(&Records::new(0)).await,
            rig.control(Verb::ToolCatalog {}, &Records::new(0))
                .await
                .unwrap(),
        ] {
            assert!(
                matches!(&resp.result, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized),
                "{role}: {resp:?}"
            );
            assert_eq!(resp.catalog_digest, None, "{role}");
        }
    }
}

#[tokio::test]
async fn other_replies_are_unstamped_and_byte_identical() {
    let rig = catalog_rig("catalog-others", "admin", &sentinel_tools());
    let unstamped = |resp: &Response, raw: &[u8], what: &str| {
        assert!(matches!(resp.result, RespResult::Ok(_)), "{what}: {resp:?}");
        assert_eq!(resp.catalog_digest, None, "{what}");
        assert_eq!(maknae_proto::encode_response(resp).unwrap(), raw, "{what}");
        assert!(
            !raw.windows(b"catalog_digest".len())
                .any(|w| w == b"catalog_digest"),
            "{what}"
        );
    };
    for verb in [Verb::Whoami, Verb::SessionList { cursor: None }] {
        let (client, task, body) = rig.fx.start(verb.clone(), None, Records::new(0));
        let raw = Fixture::exchange_raw(client, task, &body).await;
        let mut cursor = &raw[..];
        let frame = common::read_frame(&mut cursor, 65536).await.unwrap();
        let resp = maknae_proto::decode_response(&frame).unwrap();
        unstamped(&resp, &frame, &format!("{verb:?}"));
    }
    let target = rig.fx.root.join("catalog-others-read");
    std::fs::write(&target, b"content").unwrap();
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let (mut client, task, body) = rig.fx.start(
        Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Some(held.try_clone().unwrap()),
        Records::new(0),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, Some(&held)).await;
    drop(client);
    task.await.unwrap();
    let first = run.first.expect("the read's grant frame");
    unstamped(
        &maknae_proto::decode_response(&first).unwrap(),
        &first,
        "fs.read",
    );
}

#[tokio::test]
async fn a_conversation_keeps_its_bindings() {
    let rig = Rig::new("scope-keep", Kind::Mem);
    let personal = maknae_proto::PersonalForge {
        name: "sentinel-768-p".into(),
        kind: "git".into(),
        host: "GIT.PERSONAL-768.EXAMPLE".into(),
        provider: "gitea".into(),
    };
    let resp = rig
        .open_scoped(
            vec![
                want(SITE_HOST, "sentinel-768/alpha"),
                want("git.personal-768.example", "sentinel-768/beta"),
            ],
            vec![personal],
            &Records::new(0),
        )
        .await;
    let view = opened_view(&resp);
    let expected = vec![
        kept(SITE_HOST, "sentinel-768/alpha"),
        kept("git.personal-768.example", "sentinel-768/beta"),
    ];
    assert_eq!(view.bindings, expected);
    let held = rig.held();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].bindings, expected);
    assert_eq!(
        held[0].forges,
        vec![maknae_proto::PersonalForge {
            name: "sentinel-768-p".into(),
            kind: "git".into(),
            host: "git.personal-768.example".into(),
            provider: "gitea".into(),
        }]
    );
}

#[tokio::test]
async fn a_listed_conversation_carries_no_bindings() {
    let rig = Rig::new("scope-list", Kind::Mem);
    let opened = opened_view(
        &rig.open_scoped(
            vec![want(SITE_HOST, "sentinel-768/alpha")],
            vec![],
            &Records::new(0),
        )
        .await,
    );
    assert_eq!(opened.bindings.len(), 1);
    let listed = rig
        .control(Verb::SessionList { cursor: None }, &Records::new(0))
        .await
        .unwrap();
    let RespResult::Ok(Payload::ConversationList(page)) = listed.result else {
        panic!("{listed:?}")
    };
    assert_eq!(page.entries.len(), 1);
    assert!(page.entries[0].bindings.is_empty());
    let closed = rig
        .control(
            Verb::SessionClose {
                conversation: opened.conversation.clone(),
            },
            &Records::new(0),
        )
        .await
        .unwrap();
    let RespResult::Ok(Payload::ConversationClosed(v)) = closed.result else {
        panic!("{closed:?}")
    };
    assert!(v.bindings.is_empty());
}

#[tokio::test]
async fn a_bad_binding_refuses_the_whole_conversation() {
    let rig = Rig::new("scope-bad", Kind::Mem);
    let records = Records::new(0);
    let resp = rig
        .open_scoped(
            vec![
                want(SITE_HOST, "sentinel-768/alpha"),
                want("git.unknown-768.example", "sentinel-768/beta"),
            ],
            vec![],
            &records,
        )
        .await;
    refused_with(&resp, ProtoErrCode::Unauthorized);
    let rec = last_of(&records, "session.new");
    assert_eq!(rec.outcome.result, "deny");
    assert_eq!(
        rec.outcome.reason,
        "session.new: binding 1: server git.unknown-768.example is not the host of a git forge"
    );
    assert!(rig.held().is_empty());
    let listed = rig
        .control(Verb::SessionList { cursor: None }, &Records::new(0))
        .await
        .unwrap();
    let RespResult::Ok(Payload::ConversationList(page)) = listed.result else {
        panic!("{listed:?}")
    };
    assert!(page.entries.is_empty());
}

#[tokio::test]
async fn a_second_open_leaves_the_first_conversations_scope() {
    let rig = Rig::new("scope-snapshot", Kind::Mem);
    let first = opened_view(
        &rig.open_scoped(
            vec![want(SITE_HOST, "sentinel-768/alpha")],
            vec![],
            &Records::new(0),
        )
        .await,
    );
    let second = opened_view(
        &rig.open_scoped(
            vec![want(SITE_HOST, "sentinel-768/beta")],
            vec![],
            &Records::new(0),
        )
        .await,
    );
    let held = rig.held();
    let of = |id: &ConversationId| held.iter().find(|r| r.id == *id).unwrap().bindings.clone();
    assert_eq!(
        of(&first.conversation),
        vec![kept(SITE_HOST, "sentinel-768/alpha")]
    );
    assert_eq!(
        of(&second.conversation),
        vec![kept(SITE_HOST, "sentinel-768/beta")]
    );
}

const FORMS_POLICY: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Tool(rust-build cargo build *)\"]\n  deny: []\nroles:\n  user:\n    allow: [\"session.new\", \"session.prompt\", \"tool.catalog\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";

fn forms_rig(tag: &str) -> Rig {
    let rig = catalog_rig(tag, "user", HOMELAB_TOOLS);
    common::write_0640(&rig.fx.paths().authz, FORMS_POLICY);
    rig
}

fn forms(entry: Option<&str>, conversation: Option<&str>) -> Verb {
    Verb::ToolForms {
        entry: entry.map(str::to_owned),
        conversation: conversation.map(str::to_owned),
    }
}

fn forms_answer(resp: &Response) -> maknae_proto::forms::ToolFormsReply {
    match &resp.result {
        RespResult::Ok(Payload::ToolForms(r)) => r.clone(),
        other => panic!("expected a tool_forms answer: {other:?}"),
    }
}

#[tokio::test]
async fn tool_forms_on_another_subjects_conversation_is_refused() {
    let rig = forms_rig("forms-foreign");
    rig.seed(common::open_record(FOREIGN_ID, FOREIGN_UID, "/home/other"));
    for entry in [Some("rust-build"), None] {
        let records = Records::new(0);
        let resp = rig
            .control(forms(entry, Some(FOREIGN_ID)), &records)
            .await
            .unwrap();
        refused_with(&resp, ProtoErrCode::Unauthorized);
        assert_eq!(
            last_of(&records, "tool.catalog").outcome.reason,
            "conversation belongs to another subject",
            "{entry:?}"
        );
    }
    assert!(rig.store().get(&id(FOREIGN_ID)).unwrap().loaded.is_empty());
    let records = Records::new(0);
    let resp = rig
        .control(forms(Some("rust-build"), Some(&"a".repeat(32))), &records)
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::Unauthorized);
    assert_eq!(
        last_of(&records, "tool.catalog").outcome.reason,
        "conversation not active"
    );
    let records = Records::new(0);
    let resp = rig
        .control(forms(Some("rust-build"), None), &records)
        .await
        .unwrap();
    refused_with(&resp, ProtoErrCode::BadRequest);
    assert_eq!(
        last_of(&records, "tool.catalog").outcome.reason,
        "tool forms fails operand pre-gate: loading needs a conversation"
    );
}

#[tokio::test]
async fn a_loaded_entry_rides_the_next_prompts_frame() {
    use maknae_proto::forms::{IndexLine, ToolFormsAnswer};
    let rig = forms_rig("forms-load");
    let conv = rig.open().await;
    let listed = forms_answer(
        &rig.control(forms(None, Some(&conv)), &Records::new(0))
            .await
            .unwrap(),
    );
    assert_eq!(
        listed.answer,
        ToolFormsAnswer::Listed(vec![
            "rust-build: Build, check, lint and test a workspace with no network. (1 form)".into()
        ])
    );
    let records = Records::new(0);
    let refused = forms_answer(
        &rig.control(forms(Some("sentinel-764-absent"), Some(&conv)), &records)
            .await
            .unwrap(),
    );
    assert_eq!(refused.answer, ToolFormsAnswer::NotGranted);
    let rec = last_of(&records, "tool.catalog");
    assert_eq!(rec.outcome.reason, "tool forms: entry not granted");
    assert_eq!(
        (rec.conversation.as_deref(), rec.entry.as_deref()),
        (Some(conv.as_str()), Some("sentinel-764-absent"))
    );
    let records = Records::new(0);
    let long = "e".repeat(maknae_proto::forms::ENTRY_NAME_MAX + 1);
    let refused = forms_answer(
        &rig.control(forms(Some(&long), Some(&conv)), &records)
            .await
            .unwrap(),
    );
    assert_eq!(refused.answer, ToolFormsAnswer::NotGranted);
    let rec = last_of(&records, "tool.catalog");
    assert_eq!(
        (rec.conversation.as_deref(), rec.entry.as_deref()),
        (Some(conv.as_str()), None),
        "an entry longer than any entry name is not recorded"
    );
    let records = Records::new(0);
    forms_answer(
        &rig.control(forms(None, Some(&conv)), &records)
            .await
            .unwrap(),
    );
    let rec = last_of(&records, "tool.catalog");
    assert_eq!(
        (rec.conversation.as_deref(), rec.entry.as_deref()),
        (Some(conv.as_str()), None)
    );
    let before = rig.store().get(&id(&conv)).unwrap();
    assert!(before.loaded.is_empty());
    let records = Records::new(0);
    let loaded = forms_answer(
        &rig.control(forms(Some("rust-build"), Some(&conv)), &records)
            .await
            .unwrap(),
    );
    assert_eq!(
        loaded.answer,
        ToolFormsAnswer::Loaded(vec!["rust-build__argv".into()])
    );
    assert!(
        loaded.menu_bytes > listed.menu_bytes,
        "{loaded:?} {listed:?}"
    );
    let rec = last_of(&records, "tool.catalog");
    assert_eq!(
        (rec.outcome.result.as_str(), rec.outcome.reason.as_str()),
        ("permit", "authorized")
    );
    assert_eq!(
        (rec.conversation.as_deref(), rec.entry.as_deref()),
        (Some(conv.as_str()), Some("rust-build"))
    );
    let after = rig.store().get(&id(&conv)).unwrap();
    assert_eq!(after.loaded, ["rust-build"]);
    assert_eq!(after.fence, before.fence + 1);
    let eg = Script::of([Ok(reply("ok"))]);
    delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
    let menus = eg.menus.lock().unwrap().clone();
    assert_eq!(menus.len(), 1);
    assert_eq!(menus[0].index, [IndexLine::Entry("rust-build".into())]);
    assert_eq!(
        menus[0]
            .forms
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["rust-build__argv"]
    );
    assert_eq!(
        maknae_proto::forms::menu_encoded_len(&menus[0]),
        loaded.menu_bytes as usize
    );
}

#[tokio::test]
async fn a_bound_entry_is_offered_only_to_a_conversation_carrying_its_binding() {
    use maknae_proto::forms::{IndexLine, ToolFormsAnswer};
    let rig = forms_rig("forms-bound");
    common::write_0640(
        &rig.fx.paths().authz,
        &FORMS_POLICY.replace(
            "\"Tool(rust-build cargo build *)\"",
            "\"Tool(rust-build cargo build *)\", \"Tool(github-read gh:pr.view)\"",
        ),
    );
    let bare = rig.open().await;
    let bound = opened_view(
        &rig.open_scoped(
            vec![want(SITE_HOST, "sentinel-768/alpha")],
            vec![],
            &Records::new(0),
        )
        .await,
    )
    .conversation
    .as_str()
    .to_owned();
    let listed = |conv: &str| {
        let conv = conv.to_owned();
        let rig = &rig;
        async move {
            forms_answer(
                &rig.control(forms(None, Some(&conv)), &Records::new(0))
                    .await
                    .unwrap(),
            )
        }
    };
    let rust_build =
        "rust-build: Build, check, lint and test a workspace with no network. (1 form)".to_owned();
    assert_eq!(
        listed(&bare).await.answer,
        ToolFormsAnswer::Listed(vec![rust_build.clone()])
    );
    let ToolFormsAnswer::Listed(lines) = listed(&bound).await.answer else {
        panic!("a listing")
    };
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("github-read: "), "{lines:?}");
    assert_eq!(lines[1], rust_build);

    let records = Records::new(0);
    let refused = forms_answer(
        &rig.control(forms(Some("github-read"), Some(&bare)), &records)
            .await
            .unwrap(),
    );
    assert_eq!(refused.answer, ToolFormsAnswer::Unbound);
    assert_eq!(
        last_of(&records, "tool.catalog").outcome.reason,
        "tool forms: entry needs a binding the work does not carry"
    );
    assert!(rig.store().get(&id(&bare)).unwrap().loaded.is_empty());
    let loaded = forms_answer(
        &rig.control(forms(Some("github-read"), Some(&bound)), &Records::new(0))
            .await
            .unwrap(),
    );
    let ToolFormsAnswer::Loaded(offered) = &loaded.answer else {
        panic!("github-read loads: {loaded:?}")
    };
    assert!(!offered.is_empty());

    let eg = Script::of([Ok(reply("one")), Ok(reply("two"))]);
    let first = delivered(&rig.ask(&bare, vec![user("a")], &eg).await);
    let second = delivered(&rig.ask(&bound, vec![user("a")], &eg).await);
    let menus = eg.menus.lock().unwrap().clone();
    assert_eq!(menus.len(), 2);
    assert_eq!(menus[0].index, [IndexLine::Entry("rust-build".into())]);
    assert!(menus[0].forms.is_empty(), "{:?}", menus[0]);
    assert_eq!(
        menus[1].index,
        [
            IndexLine::Entry("github-read".into()),
            IndexLine::Entry("rust-build".into())
        ]
    );
    assert_eq!(
        menus[1]
            .forms
            .iter()
            .map(|f| f.name.clone())
            .collect::<Vec<_>>(),
        *offered
    );
    assert_eq!(first.menu_bytes, maknae_proto::forms::menu_bytes(&menus[0]));
    assert_eq!(second.menu_bytes, loaded.menu_bytes);
}

#[tokio::test]
async fn a_prompt_reply_reports_the_size_of_the_menu_its_frame_carried() {
    let rig = forms_rig("forms-meter");
    let conv = rig.open().await;
    let forged = |s: &str| PromptReply {
        menu_bytes: 7_777,
        ..reply(s)
    };
    let eg = Script::of([Ok(forged("one")), Ok(forged("two")), Ok(forged("three"))]);
    let first = delivered(&rig.ask(&conv, vec![user("a")], &eg).await);
    forms_answer(
        &rig.control(forms(Some("rust-build"), Some(&conv)), &Records::new(0))
            .await
            .unwrap(),
    );
    let turns = vec![user("a"), said(&first), user("b")];
    let second = delivered(&rig.ask(&conv, turns.clone(), &eg).await);
    common::write_0640(
        &rig.fx.paths().authz,
        &FORMS_POLICY.replace(", \"Tool(rust-build cargo build *)\"", ""),
    );
    let mut turns = turns;
    turns.extend([said(&second), user("c")]);
    let third = delivered(&rig.ask(&conv, turns, &eg).await);
    let menus = eg.menus.lock().unwrap().clone();
    assert_eq!(menus.len(), 3);
    assert!(
        !menus[0].is_empty() && menus[0].forms.is_empty(),
        "{:?}",
        menus[0]
    );
    assert_eq!(menus[1].forms.len(), 1);
    assert!(menus[2].is_empty(), "{:?}", menus[2]);
    let sizes = [first.menu_bytes, second.menu_bytes, third.menu_bytes];
    for (got, menu) in sizes.iter().zip(&menus) {
        assert_eq!(*got, maknae_proto::forms::menu_bytes(menu));
    }
    assert_eq!(
        sizes[0] as usize,
        maknae_proto::forms::menu_encoded_len(&menus[0])
    );
    assert!(sizes[1] > sizes[0] && sizes[0] > 1, "{sizes:?}");
    assert_eq!(sizes[2], 0);
}
