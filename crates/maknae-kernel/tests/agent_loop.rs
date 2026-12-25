//! #241: the loop's BRAIN driven against the REAL kernel — real `handle()`,
//! real composed PDP, real audit records — with a scripted provider. No socket,
//! no Vault, no certificates. The sequence #241's body names: prompt egress
//! (write-ahead + outcome), the read verdict, the second prompt, the write
//! intent and completion, the final answer — in order, in the trail.
//!
//! Four limits of this file, so its coverage is not read wider than it is.
//! First, the write lane driven here is the REPLACEMENT lane and only that:
//! `FixturePlane::write` sends `WriteMode::Existing`, and replaces the file
//! itself after a `MutationAttempt` grant, and `FixturePlane::read` reads after
//! a `MutationAttempt` grant through `maknae_io::read_held_page`. The CREATE
//! lane — `WriteMode::CreateExclusive`, a `MutationAttempt` grant,
//! `mutation::execute` — is never driven against the brain from here (#241);
//! its coverage lives where the lane lives, in `bins/maknae`'s `mutation`
//! module (`create_reports_effect_then_distinct_completion_and_preserves_bytes`)
//! and in `crates/maknae-kernel/tests/mutation_loop.rs`
//! (`namespace_grant_requires_durable_intent_and_never_creates_as_daemon`).
//! Second, a call to an unoffered tool is NOT audited where it is stubbed and
//! nothing here should be read as proving it is: `maknae-llm`'s
//! `to_prompt_reply` empties it to a `NotOffered` stub inside the deputy, a
//! process with no audit sink at all. Third, the egress backend here is a scripted in-process `Egress`;
//! the full chain — brain to kernel to `maknae-egress` to a provider in one
//! process — is #242's evidence, not this file's. Fourth, and the widest:
//! `FixturePlane` re-implements the CLI's `prompt_outcome` mapping and the
//! post-grant half of `write_outcome` BY HAND (a refused read and a write
//! refused in place of its grant go through the real `maknae_agent::wire`
//! mappers), because the loop's client is unreachable from a kernel
//! integration test. Nothing here can go red if the hand-mapped halves
//! change; their faithfulness to this fixture is by inspection, and the
//! mappers' own discriminating tests live beside them in `maknae_agent::wire`.
//! The hand-built `read_file`, `write_file`, `list_directory` and `stat_path`
//! legs send their verb wrapped in `ToolInvoke`, as the loop's client does (#770).
//! `make_directory` and `delete_path` are the exception: `FixturePlane` runs
//! them through the loop's real `LoopPlane` over one kernel connection per dial.
#![allow(clippy::disallowed_methods)]
mod common;
use common::{Fixture, Records};
use maknae_agent::budget::{ContextBudget, Meter, Notice};
use maknae_agent::drive::{drive, Budget, StopReason};
use maknae_agent::plane::{
    DeleteOutcome, ListOutcome, MkdirOutcome, Plane, PlaneError, ReadOutcome, StatOutcome,
    WriteOutcome,
};
use maknae_agent::transcript::Transcript;
use maknae_io::Zeroizing;
use maknae_loop::plane::LoopPlane;
use maknae_proto::{
    ContentBlock, Payload, PromptReply, ProposedToolCall, RespResult, SecretText, Turn, Verb,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

fn text(s: &str) -> ContentBlock {
    ContentBlock::Text {
        text: SecretText::from(Zeroizing::new(s.into())),
    }
}
fn call(id: &str, name: &str, args: &str) -> ProposedToolCall {
    ProposedToolCall {
        form: None,
        name: name.into(),
        call_id: id.into(),
        arguments: SecretText::from(Zeroizing::new(args.into())),
        refused: None,
    }
}
fn tool_text(t: &Turn) -> String {
    match t {
        Turn::Tool { content, .. } => match &content[0] {
            ContentBlock::Text { text } => text.expose().to_string(),
            _ => panic!(),
        },
        _ => panic!("not a tool turn: {t:?}"),
    }
}

fn role(t: &Turn) -> &'static str {
    match t {
        Turn::User { .. } => "user",
        Turn::Assistant { .. } => "assistant",
        Turn::Tool { .. } => "tool",
    }
}

#[derive(Default)]
struct Scripted {
    replies: Mutex<VecDeque<PromptReply>>,
    seen_roles: Mutex<Vec<Vec<&'static str>>>,
    seen_refused: Mutex<Vec<Vec<Option<maknae_proto::CallRefusal>>>>,
}
impl Scripted {
    /// Replies the loop never asked for.
    fn remaining(&self) -> usize {
        self.replies.lock().unwrap().len()
    }
}
impl maknae_kernel::Egress for Scripted {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    fn send(
        &self,
        _i: &maknae_kernel::DurableEgressIntent,
        r: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        // Roles, not a count: a kernel that dropped the assistant turn and
        // duplicated the user turn would still yield 3.
        self.seen_roles
            .lock()
            .unwrap()
            .push(r.turns.iter().map(role).collect());
        self.seen_refused.lock().unwrap().push(
            r.turns
                .iter()
                .flat_map(|t| match t {
                    Turn::Assistant { tool_calls, .. } => tool_calls.as_slice(),
                    _ => &[],
                })
                .map(|c| c.refused)
                .collect(),
        );
        // Exhaustion is a BACKEND FAILURE, never a panic: a panic here fires
        // inside the spawned kernel task, where it reaches the test only as
        // `verb`'s missing frame and names the wrong cause. As a failure it
        // travels the kernel's own egress-failure path, and each test body
        // asserts what the script had left (`remaining`) — which detects
        // UNDER-consumption. Over-consumption is pinned by `seen_roles`,
        // whose per-prompt role lists the e2e test asserts exactly.
        let Some(reply) = self.replies.lock().unwrap().pop_front() else {
            return Err(maknae_kernel::EgressFailure::Transport(
                "script exhausted".into(),
            ));
        };
        Ok(maknae_kernel::EgressReply { reply })
    }
}

fn tool(verb: Verb) -> Verb {
    maknae_proto::tool::wrap(verb).unwrap_or_else(|v| panic!("no kernel tool sends {v:?}"))
}

struct FixturePlane {
    fx: Fixture,
    records: Arc<Records>,
    egress: Arc<Scripted>,
}
impl FixturePlane {
    async fn verb(&self, verb: Verb, fd: Option<std::os::fd::OwnedFd>) -> maknae_proto::Response {
        let (client, task, body) = self.fx.start_egress(
            verb,
            fd,
            Arc::clone(&self.records),
            maknae_config::transport_from_section(None).unwrap(),
            Some("openai"),
            self.egress.clone(),
        );
        Fixture::exchange(client, task, &body)
            .await
            .expect("a frame")
    }
}
impl Plane for FixturePlane {
    async fn tool_forms(
        &mut self,
        conversation: &str,
        entry: Option<&str>,
    ) -> maknae_agent::plane::ToolFormsOutcome {
        let verb = Verb::ToolForms {
            entry: entry.map(str::to_string),
            conversation: Some(conversation.into()),
        };
        match self.verb(verb, None).await.result {
            RespResult::Ok(Payload::ToolForms(r)) => {
                maknae_agent::plane::ToolFormsOutcome::Reply(r)
            }
            _ => maknae_agent::plane::ToolFormsOutcome::Unavailable,
        }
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
        cwd: &std::path::Path,
        scope: &maknae_agent::plane::OpenScope,
    ) -> Result<maknae_agent::plane::Opened, PlaneError> {
        let fd = maknae_io::open_directory_for_delegation(cwd).ok();
        let verb = Verb::SessionNew {
            cwd: cwd.to_str().unwrap().into(),
            sensitive: scope.sensitive.clone(),
            bindings: scope.bindings.clone(),
            forges: scope.forges.clone(),
        };
        match self.verb(verb, fd).await.result {
            RespResult::Ok(Payload::ConversationOpened(v)) => Ok(maknae_agent::plane::Opened {
                id: v.conversation,
                bindings: v.bindings,
            }),
            RespResult::Err(e) if e.code == maknae_proto::ProtoErrCode::Unauthorized => {
                Err(PlaneError::Refused)
            }
            other => Err(PlaneError::Transport(format!("{other:?}"))),
        }
    }
    async fn close(
        &mut self,
        conversation: &maknae_proto::ConversationId,
    ) -> Result<maknae_proto::ConversationView, PlaneError> {
        let verb = Verb::SessionClose {
            conversation: conversation.clone(),
        };
        match self.verb(verb, None).await.result {
            RespResult::Ok(Payload::ConversationClosed(v)) => Ok(v),
            RespResult::Err(e) if e.code == maknae_proto::ProtoErrCode::Unauthorized => {
                Err(PlaneError::Refused)
            }
            other => Err(PlaneError::Transport(format!("{other:?}"))),
        }
    }
    async fn prompt(
        &mut self,
        conversation: &str,
        turns: &[Turn],
    ) -> Result<PromptReply, PlaneError> {
        match self
            .verb(
                Verb::SessionPrompt {
                    conversation: conversation.into(),
                    turns: turns.to_vec(),
                    output_tokens: None,
                    choice: Some(common::test_choice()),
                },
                None,
            )
            .await
            .result
        {
            RespResult::Ok(Payload::PromptReply(r)) => Ok(r),
            // The same split production's `prompt_outcome` makes (#241 CR1
            // SF2): a `BadRequest` on the prompt leg is a pre-gate shape
            // fault that never reached the provider, and the fixture must not
            // be kinder to the loop than the CLI is.
            RespResult::Err(e) if e.code == maknae_proto::ProtoErrCode::BadRequest => {
                Err(PlaneError::Malformed)
            }
            RespResult::Err(e) => match e.code {
                maknae_proto::ProtoErrCode::ReplyUnusable(d) => Err(PlaneError::ReplyUnusable(d)),
                maknae_proto::ProtoErrCode::EgressUnavailable => Err(PlaneError::Unavailable),
                _ => Err(PlaneError::Refused),
            },
            other => Err(PlaneError::Transport(format!("{other:?}"))),
        }
    }
    async fn read(
        &mut self,
        conversation: &str,
        path: &str,
        page: maknae_proto::PageRequest,
    ) -> ReadOutcome {
        // Mapped exactly as production's `read_outcome` maps `send_verb`'s outcome.
        let held = maknae_io::open_path_for_delegation(std::path::Path::new(path)).ok();
        let (mut client, task, body) = self.fx.start_egress(
            tool(Verb::Read {
                path: path.into(),
                conversation: Some(conversation.into()),
                page: Some(page),
            }),
            held.as_ref().map(|fd| fd.try_clone().unwrap()),
            Arc::clone(&self.records),
            maknae_config::transport_from_section(None).unwrap(),
            Some("openai"),
            self.egress.clone(),
        );
        common::write_frame(&mut client, &body).await.unwrap();
        let run = common::read_page_as_subject(
            &mut client,
            held.as_ref(),
            maknae_io::PageWindow {
                offset_line: page.offset_line,
                limit_lines: page.limit_lines,
                column: page.column,
            },
        )
        .await;
        drop(client);
        task.await.unwrap();
        let first = run
            .first
            .as_deref()
            .and_then(|b| maknae_proto::decode_response(b).ok())
            .map(|r| r.result);
        match (run.content, first, held.is_some()) {
            (Some(b), _, _) => {
                let p = run.page.expect("a released read carries its page");
                ReadOutcome::Content(maknae_agent::plane::ReadPage {
                    content: b,
                    level: run.label.expect("a grant carries its label").level,
                    lines: p.lines,
                    complete_line: p.complete_last,
                    next: p.next.map(|n| (n.line, n.column)),
                    eof: p.eof,
                    version: p.version.key(),
                    changed: false,
                })
            }
            (None, Some(RespResult::Err(e)), armed) => {
                maknae_agent::wire::read_outcome(Ok(maknae_agent::wire::WireOutcome::Refused {
                    code: e.code,
                    message: e.message,
                    armed,
                }))
            }
            _ => ReadOutcome::Unavailable,
        }
    }
    async fn write(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
        _basis: maknae_agent::plane::ReadBasis,
    ) -> WriteOutcome {
        use maknae_proto::{
            EffectEntry, MutationReport, MutationScope, ReportedEffect, ReportedFinish,
        };
        use std::os::fd::AsFd;
        let target = std::path::Path::new(path);
        let (held, mode) = match maknae_io::open_path_for_delegation(target) {
            Ok(fd) => (Some(fd), maknae_proto::WriteMode::Existing),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                maknae_io::open_directory_for_delegation(target.parent().unwrap()).ok(),
                maknae_proto::WriteMode::CreateExclusive,
            ),
            Err(_) => (None, maknae_proto::WriteMode::Existing),
        };
        let verb = tool(Verb::FsWrite {
            conversation: Some(conversation.into()),
            path: path.into(),
            content_length: content.len() as u64,
            mode,
        });
        let (mut client, task, body) = self.fx.start_egress(
            verb,
            held.as_ref().map(|fd| fd.try_clone().unwrap()),
            Arc::clone(&self.records),
            maknae_config::transport_from_section(None).unwrap(),
            Some("openai"),
            self.egress.clone(),
        );
        common::write_frame(&mut client, &body).await.unwrap();
        let response = common::read_frame(&mut client, 65536)
            .await
            .ok()
            .and_then(|b| maknae_proto::decode_response(&b).ok());
        if let Some(RespResult::Err(e)) = response.as_ref().map(|r| &r.result) {
            let refused =
                maknae_agent::wire::write_outcome(Ok(maknae_agent::wire::WireOutcome::Refused {
                    code: e.code.clone(),
                    message: e.message.clone(),
                    armed: held.is_some(),
                }));
            drop(client);
            task.await.unwrap();
            return refused;
        }
        let applied = match (response.map(|r| r.result), held.as_ref()) {
            (Some(RespResult::Ok(Payload::MutationAttempt(grant))), Some(held)) => {
                match &grant.scope {
                    MutationScope::Exact {
                        path,
                        effect: ReportedEffect::ReplacedFile,
                    } => {
                        maknae_io::replace_held_file(
                            held.as_fd(),
                            std::path::Path::new(path),
                            content,
                            maknae_io::WriteBase::Any,
                        )
                        .is_ok()
                            && acked(
                                &mut client,
                                MutationReport::Batch {
                                    id: grant.id,
                                    first_index: 0,
                                    effects: vec![EffectEntry {
                                        path: path.clone(),
                                        effect: ReportedEffect::ReplacedFile,
                                        length: None,
                                        range: None,
                                        lines: None,
                                    }],
                                },
                                1,
                            )
                            .await
                            && acked(
                                &mut client,
                                MutationReport::Finished {
                                    id: grant.id,
                                    next_index: 1,
                                    outcome: ReportedFinish::Success,
                                    stopped_at: None,
                                },
                                1,
                            )
                            .await
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        drop(client);
        task.await.unwrap();
        if applied {
            WriteOutcome::Applied(None)
        } else {
            WriteOutcome::Unknown
        }
    }
    async fn list(&mut self, conversation: &str, path: &str, after: Option<&str>) -> ListOutcome {
        use maknae_agent::wire::{list_outcome, WireOutcome};
        use maknae_proto::{MutationScope, ReportedEffect};
        use std::os::fd::AsFd;
        let held = maknae_io::open_directory_for_delegation(std::path::Path::new(path)).ok();
        let (mut client, task, body) = self.fx.start_egress(
            tool(Verb::FsList {
                path: path.into(),
                after: after.map(str::to_string),
                conversation: Some(conversation.into()),
            }),
            held.as_ref().map(|fd| fd.try_clone().unwrap()),
            Arc::clone(&self.records),
            maknae_config::transport_from_section(None).unwrap(),
            Some("openai"),
            self.egress.clone(),
        );
        common::write_frame(&mut client, &body).await.unwrap();
        let answer = |b: Option<Vec<u8>>| {
            b.and_then(|b| maknae_proto::decode_response(&b).ok())
                .map(|r| r.result)
        };
        let first = answer(common::read_frame(&mut client, 1 << 20).await.ok());
        let out = match (first, held.as_ref()) {
            (Some(RespResult::Err(e)), _) => list_outcome(Ok(WireOutcome::Refused {
                code: e.code,
                message: e.message,
                armed: held.is_some(),
            })),
            (Some(RespResult::Ok(Payload::MutationAttempt(grant))), Some(held)) => {
                let MutationScope::Exact {
                    path: granted,
                    effect: ReportedEffect::ReadFile,
                } = &grant.scope
                else {
                    panic!("a listing is granted Exact ReadFile: {:?}", grant.scope)
                };
                let listed = maknae_io::list_delegated_directory(
                    held.as_fd(),
                    std::path::Path::new(granted),
                    maknae_proto::LIST_RECEIVE_MAX,
                );
                let chunk = match &listed {
                    Ok(l) => maknae_proto::ListChunk {
                        entries: l
                            .entries
                            .iter()
                            .map(|e| maknae_proto::ListEntry {
                                name: e.name.clone(),
                                dir: e.dir,
                            })
                            .collect(),
                        last: true,
                        dropped: l.dropped,
                        unlisted: false,
                        vanished: 0,
                    },
                    Err(_) => maknae_proto::ListChunk {
                        entries: vec![],
                        last: true,
                        dropped: 0,
                        unlisted: true,
                        vanished: 0,
                    },
                };
                common::write_frame(
                    &mut client,
                    &maknae_proto::encode_list_chunk(&chunk).unwrap(),
                )
                .await
                .unwrap();
                let page = answer(common::read_frame(&mut client, 1 << 20).await.ok());
                match (listed, page) {
                    (Err(e), _) => list_outcome(Err(format!("list not performed: {e}"))),
                    (Ok(_), Some(RespResult::Ok(p))) => list_outcome(Ok(WireOutcome::Payload(p))),
                    (Ok(_), Some(RespResult::Err(e))) => list_outcome(Ok(WireOutcome::Refused {
                        code: e.code,
                        message: e.message,
                        armed: true,
                    })),
                    (Ok(_), None) => list_outcome(Err("no page".into())),
                }
            }
            (other, _) => list_outcome(Err(format!("{other:?}"))),
        };
        drop(client);
        task.await.unwrap();
        out
    }
    async fn stat(&mut self, conversation: &str, path: &str) -> StatOutcome {
        use maknae_agent::wire::{stat_outcome, WireOutcome};
        let held = maknae_io::open_path_for_stat(std::path::Path::new(path)).ok();
        let armed = held.is_some();
        let verb = tool(Verb::FsStat {
            path: path.into(),
            conversation: Some(conversation.into()),
        });
        match self.verb(verb, held).await.result {
            RespResult::Ok(p) => stat_outcome(Ok(WireOutcome::Payload(p))),
            RespResult::Err(e) => stat_outcome(Ok(WireOutcome::Refused {
                code: e.code,
                message: e.message,
                armed,
            })),
        }
    }
    async fn mkdir(&mut self, conversation: &str, path: &str) -> MkdirOutcome {
        let served = Served::default();
        let made = Plane::mkdir(&mut self.client(&served), conversation, path).await;
        served.finish().await;
        made
    }
    async fn delete(&mut self, conversation: &str, path: &str, recursive: bool) -> DeleteOutcome {
        let served = Served::default();
        let deleted = Plane::delete(&mut self.client(&served), conversation, path, recursive).await;
        served.finish().await;
        deleted
    }
}

impl FixturePlane {
    fn client<'a>(&'a self, served: &'a Served) -> LoopPlane<NoKeys, FixtureDial<'a>> {
        LoopPlane::with_dial(
            FixtureDial {
                plane: self,
                served,
            },
            maknae_config::transport_from_section(None).unwrap(),
            None,
            maknae_proto::MAX_TOOL_CALL_ARGS_BYTES,
            NoKeys,
        )
    }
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

struct FixtureDial<'a> {
    plane: &'a FixturePlane,
    served: &'a Served,
}

#[derive(Default)]
struct Served(Mutex<Vec<tokio::task::JoinHandle<()>>>);

impl Served {
    async fn finish(&self) {
        let served = std::mem::take(&mut *self.0.lock().unwrap());
        for s in served {
            s.await.unwrap();
        }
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

impl maknae_loop::plane::Dial for FixtureDial<'_> {
    type Stream = Conn;
    fn dial(
        &self,
    ) -> impl std::future::Future<Output = Result<Conn, maknae_vault::VaultError>> + Send {
        let delegated = maknae_io::DelegatedFds::new(4);
        let (stream, served) = self.plane.fx.connect_egress(
            delegated.clone(),
            Arc::clone(&self.plane.records),
            Some("openai"),
            self.plane.egress.clone(),
        );
        self.served.0.lock().unwrap().push(served);
        std::future::ready(Ok(Conn { stream, delegated }))
    }
}

async fn acked(
    client: &mut tokio::io::DuplexStream,
    report: maknae_proto::MutationReport,
    next_index: u32,
) -> bool {
    let Ok(body) = maknae_proto::encode_mutation_report(&report) else {
        return false;
    };
    if common::write_frame(client, &body).await.is_err() {
        return false;
    }
    matches!(
        common::read_frame(client, 65536).await.ok().and_then(|b| maknae_proto::decode_mutation_ack(&b).ok()),
        Some(ack) if ack.next_index == next_index
    )
}

// The roles: + destinations: tail that makes session.prompt decidable for the
// `user` role — identical to prompt_loop.rs:143 and subject_identity.rs:49.
const GRANTED: &str =
    "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";

fn script(egress: &Scripted, replies: impl IntoIterator<Item = PromptReply>) {
    egress.replies.lock().unwrap().extend(replies);
}

#[tokio::test]
async fn read_then_write_then_answer_leaves_the_sequence_the_issue_names_in_the_trail() {
    let fx = Fixture::with_rules("agent-e2e", &["Read", "Write"], &[], GRANTED);
    let target = fx.root.join("notes.txt");
    std::fs::write(&target, "old body").unwrap();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c1",
                    "read_file",
                    &format!(r#"{{"path":"{}"}}"#, target.display()),
                )],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c2",
                    "write_file",
                    &format!(r#"{{"path":"{}","content":"new"}}"#, target.display()),
                )],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("Edited.")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "edit notes.txt");
    let out = drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 5,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;

    assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("Edited."));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        // SHORTER than "old body" on purpose: an overwrite that wrote the
        // right bytes without truncating would leave "new body" and pass.
        "new",
        "exactly the model's bytes, and nothing of the old ones"
    );
    assert_eq!(
        egress.seen_roles.lock().unwrap().as_slice(),
        &[
            vec!["user"],
            vec!["user", "assistant", "tool"],
            vec!["user", "assistant", "tool", "assistant", "tool"],
        ],
        "the kernel passes the client's turns through unmodified"
    );

    let recs = records.snapshot();
    let actions: Vec<&str> = recs.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(
        actions.iter().filter(|a| **a == "session.prompt").count(),
        6,
        "three turns × (intent + outcome); got {actions:?}"
    );
    let first_read = actions
        .iter()
        .position(|a| *a == "fs.read")
        .expect("an fs.read record");
    let first_write = actions
        .iter()
        .position(|a| *a == "fs.write")
        .expect("an fs.write record"); // handler.rs:212: a single fixed label
    assert!(
        first_read < first_write,
        "read decided before write: {actions:?}"
    );
    let reads: Vec<_> = recs.iter().filter(|r| r.action == "fs.read").collect();
    assert_eq!(reads.len(), 3, "intent + progress + completion: {reads:?}");
    assert_eq!(
        reads[1].mutation.as_ref().unwrap().effects[0].effect,
        maknae_audit_append::MutationEffectKind::ReadFile
    );
    assert_eq!(
        reads.last().unwrap().mutation.as_ref().unwrap().status,
        maknae_audit_append::MutationStatus::ReportedSuccess
    );
    assert!(reads
        .iter()
        .all(|r| r.conversation.as_deref() == Some(conv.as_str())));
    assert!(recs
        .iter()
        .filter(|r| r.action == "session.prompt")
        .all(|r| r.egress.as_ref().map(|e| e.conversation.as_str()) == Some(conv.as_str())));
    let writes: Vec<_> = recs.iter().filter(|r| r.action == "fs.write").collect();
    assert_eq!(
        writes.len(),
        3,
        "intent + progress + completion: {writes:?}"
    );
    assert_eq!(writes[0].mutation.as_ref().unwrap().content_length, Some(3));
    let last = writes.last().unwrap().mutation.as_ref().unwrap();
    assert_eq!(
        last.origin,
        maknae_audit_append::MutationOrigin::ClientReported
    );
    assert_eq!(
        last.status,
        maknae_audit_append::MutationStatus::ReportedSuccess
    );
    assert!(writes
        .iter()
        .all(|r| r.conversation.as_deref() == Some(conv.as_str())));
    // The drained count, and it detects UNDER-consumption only:
    // `Scripted::send` answers an empty queue with
    // `EgressFailure::Transport("script exhausted")` rather than panicking, so
    // a loop that asked for MORE than was scripted also leaves
    // `remaining() == 0`. Zero means "nothing went unasked", never "exactly
    // these were asked". The same holds at the other two sites in this file
    // that assert zero. Over-consumption is pinned separately by `seen_roles`,
    // whose per-prompt role lists this test asserts exactly (the assertion
    // above) and whose length the budget test asserts — two of this file's
    // four tests. The denied-read and denied-write tests assert neither, so
    // there the zero is the only bound and it is the weaker one.
    assert_eq!(
        egress.remaining(),
        0,
        "the loop asked for every scripted reply"
    );
}

#[tokio::test]
async fn a_denied_read_reaches_the_model_as_unavailable_and_is_a_deny_in_the_trail() {
    // An authz.yaml deny, written into the fixture policy: the default
    // fixture has an EMPTY deny list, so this must be explicit.
    let fx = Fixture::with_rules("agent-deny", &["Read"], &["Read(~/.ssh/**)"], GRANTED);
    let secret = fx.root.join(".ssh").join("id_rsa");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, "PRIVATE").unwrap();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c1",
                    "read_file",
                    &format!(r#"{{"path":"{}"}}"#, secret.display()),
                )],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("refused")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "read my key");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    // The WHOLE string, literal: `starts_with` would stay green if a refusal
    // reason were appended, and a refusal carries none (ADR-0019, ADR-0023 d4).
    // Pinned as text, not via `maknae_agent::render`'s const, for the reason
    // render.rs's own literal-text test states.
    assert_eq!(
        tool_text(&transcript.turns()[2]),
        "unavailable — do not retry\n\nsteps remaining: 2"
    );
    assert!(
        !tool_text(&transcript.turns()[2]).contains("PRIVATE"),
        "the key bytes never reach the model"
    );
    let read = records
        .snapshot()
        .into_iter()
        .find(|r| r.action == "fs.read")
        .expect("an fs.read record");
    assert_eq!(read.outcome.result, "deny");
    assert_eq!(
        egress.remaining(),
        0,
        "the loop asked for every scripted reply"
    );
}

#[tokio::test]
async fn a_protected_read_renders_the_same_bytes_whether_or_not_the_file_exists() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::with_rules("agent-protected", &["Read"], &[], GRANTED);
    let here = fx.root.join("secret-here");
    let gone = fx.root.join("secret-gone");
    let locked = fx.root.join("secret-locked");
    for f in [&here, &locked] {
        std::fs::write(f, "PRIVATE-617").unwrap();
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    common::write_0640(
        &fx.paths().sensitive,
        "schema_version: 1\nsensitive:\n  - \"~/secret*\"\n",
    );
    let armed: Vec<bool> = [&here, &gone, &locked]
        .iter()
        .map(|p| maknae_io::open_path_for_delegation(p).is_ok())
        .collect();
    assert!(
        armed[0] && !armed[1],
        "premise: one armed, one unarmed: {armed:?}"
    );
    let egress = Arc::new(Scripted::default());
    let read = |id: &str, p: &std::path::Path| {
        call(id, "read_file", &format!(r#"{{"path":"{}"}}"#, p.display()))
    };
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![read("c1", &here), read("c2", &gone), read("c3", &locked)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "read my secrets");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 3,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    let rendered: Vec<String> = transcript.turns()[2..5].iter().map(tool_text).collect();
    assert_eq!(
        rendered,
        vec![format!("{}\n\nsteps remaining: 2", maknae_agent::render::PROTECTED); 3]
    );
    let reads: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == "fs.read")
        .collect();
    assert_eq!(reads.len(), 3, "{reads:?}");
    for r in reads {
        assert_eq!(r.outcome.reason, "sensitive: host ~/secret*");
    }
}

struct Refusals {
    rendered: Vec<(&'static str, String)>,
    trail: Vec<(&'static str, Vec<(String, String)>)>,
}

/// One step of file calls, each refused for a different cause, through the real kernel.
/// The ceiling has no file of its own here: nothing stamps a marking yet (#229), and its
/// deny leaves through the same `refuse` as every PDP deny.
async fn refused_for_every_cause(tag: &str) -> Refusals {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        panic!("{tag}: running as root, which reads a 0000 file and voids the premise; run as an unprivileged user");
    }
    let fx = Fixture::with_rules(
        tag,
        &["Read", "Write"],
        &["Read(~/denied/**)", "Write(~/write-denied/**)"],
        GRANTED,
    );
    let missing = fx.root.join("missing-617");
    let denied = fx.root.join("denied").join("file-617");
    let locked = fx.root.join("locked-617");
    let linked = fx.root.join("linked-617");
    let write_denied = fx.root.join("write-denied").join("file-617");
    for (f, body) in [
        (&denied, "SENTINEL-617-DENIED"),
        (&locked, "SENTINEL-617-LOCKED"),
        (&write_denied, "SENTINEL-617-WRITE"),
    ] {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, body).unwrap();
    }
    std::fs::write(fx.root.join("original-617"), "SENTINEL-617-LINKED").unwrap();
    std::fs::hard_link(fx.root.join("original-617"), &linked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let causes: [(&'static str, &std::path::Path, &str); 5] = [
        ("missing", &missing, "read_file"),
        ("grant-denied", &denied, "read_file"),
        ("os-refused", &locked, "read_file"),
        ("descriptor-refused", &linked, "read_file"),
        ("write-before-effect", &write_denied, "write_file"),
    ];
    let calls = causes
        .iter()
        .enumerate()
        .map(|(i, (_, p, tool))| {
            let args = match *tool {
                "write_file" => format!(r#"{{"path":"{}","content":"evil"}}"#, p.display()),
                _ => format!(r#"{{"path":"{}"}}"#, p.display()),
            };
            call(&format!("c{i}"), tool, &args)
        })
        .collect();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: calls,
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "try every file");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 5,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&write_denied).unwrap(),
        "SENTINEL-617-WRITE"
    );
    assert!(!missing.exists());
    let rendered = causes
        .iter()
        .zip(&transcript.turns()[2..7])
        .map(|((cause, _, _), t)| (*cause, tool_text(t)))
        .collect();
    let all = records.snapshot();
    let trail = causes
        .iter()
        .map(|(cause, p, _)| {
            let p = p.to_str().unwrap();
            let of: Vec<(String, String)> = all
                .iter()
                .filter(|r| r.action.starts_with("fs."))
                .filter(|r| {
                    r.object.as_deref() == Some(p) || r.object_requested.as_deref() == Some(p)
                })
                .map(|r| (r.outcome.result.clone(), r.outcome.reason.clone()))
                .collect();
            assert!(!of.is_empty(), "{cause}: no record");
            (*cause, of)
        })
        .collect();
    Refusals { rendered, trail }
}

struct Unlock(std::path::PathBuf);
impl Drop for Unlock {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

async fn drive_one_step(
    fx: Fixture,
    calls: Vec<ProposedToolCall>,
    unlocks: Vec<Unlock>,
) -> (Vec<String>, Vec<maknae_audit_append::AuditRecord>) {
    let stepped = drive_one_step_in(fx, calls, unlocks, &[]).await;
    (stepped.said, stepped.trail)
}

struct Stepped {
    said: Vec<String>,
    trail: Vec<maknae_audit_append::AuditRecord>,
    conv: String,
    _fx: Fixture,
}

async fn drive_one_step_in(
    fx: Fixture,
    calls: Vec<ProposedToolCall>,
    unlocks: Vec<Unlock>,
    personal: &[String],
) -> Stepped {
    let n = calls.len();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: calls,
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let _unlocks = unlocks;
    let conv = if personal.is_empty() {
        plane.fx.open_conversation().await
    } else {
        let cwd = plane.fx.root.join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        plane
            .open(
                &cwd,
                &maknae_agent::plane::OpenScope {
                    sensitive: personal.to_vec(),
                    ..Default::default()
                },
            )
            .await
            .expect("the kernel opens the conversation")
            .id
            .as_str()
            .to_owned()
    };
    let mut transcript = Transcript::new(conv.as_str(), "look around");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 16,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    assert_eq!(egress.remaining(), 0);
    let said = transcript.turns()[2..2 + n].iter().map(tool_text).collect();
    Stepped {
        said,
        trail: records.snapshot(),
        conv,
        _fx: plane.fx,
    }
}

fn path_call(id: &str, tool: &str, p: &std::path::Path) -> ProposedToolCall {
    call(id, tool, &format!(r#"{{"path":"{}"}}"#, p.display()))
}

fn delete_call(id: &str, p: &std::path::Path, recursive: bool) -> ProposedToolCall {
    call(
        id,
        "delete_path",
        &format!(r#"{{"path":"{}","recursive":{recursive}}}"#, p.display()),
    )
}

const UNAVAILABLE_AT_2: &str = "unavailable — do not retry\n\nsteps remaining: 2";

fn rendered_at_2(text: &str) -> String {
    format!("{text}\n\nsteps remaining: 2")
}

#[tokio::test]
async fn every_mkdir_and_delete_refusal_renders_the_same_bytes() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        panic!("running as root voids the os-refused premise; run as an unprivileged user");
    }
    let fx = Fixture::with_rules(
        "agent-158-uniform",
        &["Read", "Write"],
        &[
            "Write(~/leaf-denied-158)",
            "Write(~/del-denied-158)",
            "Write(~/anc-denied-158)",
            "Read(~/unread-158)",
            "Read(~/unread-file-158)",
            "Read(~/tree-158/inner-158/**)",
        ],
        GRANTED,
    );
    let r = fx.root.clone();
    for d in ["locked-158", "hidden-158", "tree-158/inner-158"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    for f in [
        "locked-158/f",
        "hidden-158/f",
        "del-denied-158",
        "unread-file-158",
        "tree-158/inner-158/f",
    ] {
        std::fs::write(r.join(f), "SENTINEL-158").unwrap();
    }
    std::os::unix::fs::symlink(r.join("hidden-158"), r.join("via-158")).unwrap();
    std::fs::set_permissions(r.join("locked-158"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let unlock = Unlock(r.join("locked-158"));
    common::write_0640(
        &fx.paths().sensitive,
        "schema_version: 1\nsensitive:\n  - \"~/hidden-158\"\n  - \"~/hidden-158/**\"\n",
    );
    let mkdir = |p: &str| ("make_directory", r.join(p), false);
    let delete = |p: &str, recursive| ("delete_path", r.join(p), recursive);
    let uniform: [(&str, (&str, std::path::PathBuf, bool)); 11] = [
        ("mkdir denied leaf", mkdir("leaf-denied-158")),
        (
            "mkdir denied missing ancestor",
            mkdir("anc-denied-158/x-158"),
        ),
        (
            "mkdir host list via symlinked parent",
            mkdir("via-158/x-158"),
        ),
        ("mkdir write without read", mkdir("unread-158")),
        ("delete denied", delete("del-denied-158", false)),
        ("delete os-refused parent", delete("locked-158/f", false)),
        ("delete missing path", delete("missing-158", false)),
        (
            "recursive delete of a missing path",
            delete("missing-158", true),
        ),
        (
            "delete host list via symlinked parent",
            delete("via-158/f", false),
        ),
        (
            "delete write without read",
            delete("unread-file-158", false),
        ),
        (
            "recursive delete over a read deny",
            delete("tree-158", true),
        ),
    ];
    let locked_child = r.join("locked-158/x-158");
    let mut calls: Vec<_> = uniform
        .iter()
        .enumerate()
        .map(|(i, (_, (tool, p, recursive)))| match *tool {
            "delete_path" => delete_call(&format!("c{i}"), p, *recursive),
            _ => path_call(&format!("c{i}"), tool, p),
        })
        .collect();
    calls.push(path_call("os", "make_directory", &locked_child));
    let Stepped {
        said,
        trail,
        _fx: _kept,
        ..
    } = drive_one_step_in(fx, calls, vec![unlock], &[]).await;
    for ((cause, _), s) in uniform.iter().zip(&said) {
        assert_eq!(s, UNAVAILABLE_AT_2, "{cause}");
    }
    assert_eq!(said.len(), uniform.len() + 1);
    let os_mkdir: Vec<&str> = trail
        .iter()
        .filter(|t| t.action == "fs.mkdir" && t.object.as_deref() == locked_child.to_str())
        .map(|t| t.outcome.result.as_str())
        .collect();
    if cfg!(target_os = "linux") {
        assert_eq!(
            said[uniform.len()],
            rendered_at_2(maknae_agent::render::CHANGE_UNKNOWN),
            "Linux delegates the 0000 parent by O_PATH, so the kernel grants and mkdirat is refused after it"
        );
        assert!(os_mkdir.contains(&"permit"), "{os_mkdir:?}");
    } else {
        assert_eq!(
            said[uniform.len()],
            UNAVAILABLE_AT_2,
            "macOS cannot open the 0000 parent, so the request goes unarmed and is refused"
        );
        assert!(!os_mkdir.contains(&"permit"), "{os_mkdir:?}");
    }
    assert!(!locked_child.exists());
    assert_eq!(
        std::fs::read_to_string(r.join("locked-158/f")).unwrap(),
        "SENTINEL-158"
    );
    for gone in [
        "leaf-denied-158",
        "anc-denied-158",
        "unread-158",
        "hidden-158/x-158",
    ] {
        assert!(!r.join(gone).exists(), "{gone} was created");
    }
    for kept in [
        "hidden-158/f",
        "del-denied-158",
        "unread-file-158",
        "tree-158/inner-158/f",
    ] {
        assert_eq!(
            std::fs::read_to_string(r.join(kept)).unwrap(),
            "SENTINEL-158",
            "{kept}"
        );
    }
    let reasons: Vec<&str> = trail
        .iter()
        .filter(|t| t.action == "fs.mkdir" || t.action == "fs.delete")
        .map(|t| t.outcome.reason.as_str())
        .collect();
    for want in [
        "denied by policy entry Write(~/leaf-denied-158)",
        "denied by policy entry Write(~/anc-denied-158)",
        "fs.mkdir needs fs.read: sensitive: host ~/hidden-158",
        "fs.delete needs fs.read: sensitive: host ~/hidden-158",
    ] {
        assert!(reasons.contains(&want), "{want}: {reasons:?}");
    }
    for twin in ["fs.mkdir needs fs.read: ", "fs.delete needs fs.read: "] {
        assert!(
            reasons.iter().any(|r| r.starts_with(twin)),
            "{twin}: {reasons:?}"
        );
    }
}

#[tokio::test]
async fn a_personal_entry_protects_only_the_path_the_model_asks_for() {
    let fx = Fixture::with_rules("agent-158-personal", &["Read", "Write"], &[], GRANTED);
    let r = fx.root.clone();
    std::fs::create_dir_all(r.join("p-158")).unwrap();
    std::fs::write(r.join("mine-file-158"), "SENTINEL-158").unwrap();
    let personal = [
        "~/mine-158".to_string(),
        "~/mine-file-158".to_string(),
        "~/p-158/sentinel-660".to_string(),
    ];
    let calls = vec![
        path_call("c1", "make_directory", &r.join("mine-158")),
        delete_call("c2", &r.join("mine-file-158"), false),
        path_call("c3", "make_directory", &r.join("p-158/sentinel-660/x")),
    ];
    let Stepped {
        said,
        trail,
        _fx: _kept,
        ..
    } = drive_one_step_in(fx, calls, vec![], &personal).await;
    let protected = rendered_at_2(maknae_agent::render::PROTECTED);
    assert_eq!(said[0], protected, "mkdir of a personal entry");
    assert_eq!(said[1], protected, "delete of a personal entry");
    assert_eq!(
        said[2], UNAVAILABLE_AT_2,
        "a personal entry naming a missing intermediate meets only the descriptor's decision"
    );
    assert!(!r.join("mine-158").exists());
    assert!(!r.join("p-158/sentinel-660").exists());
    assert_eq!(
        std::fs::read_to_string(r.join("mine-file-158")).unwrap(),
        "SENTINEL-158"
    );
    let reasons: Vec<&str> = trail
        .iter()
        .filter(|t| t.action == "fs.mkdir" || t.action == "fs.delete")
        .map(|t| t.outcome.reason.as_str())
        .collect();
    assert!(
        reasons.contains(&"sensitive: personal ~/p-158/sentinel-660"),
        "{reasons:?}"
    );
}

#[tokio::test]
async fn the_model_makes_and_deletes_through_the_real_kernel() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::with_rules("agent-158-make", &["Read", "Write"], &[], GRANTED);
    let r = fx.root.clone();
    std::fs::create_dir_all(r.join("exists-158")).unwrap();
    std::fs::write(r.join("gone-158"), "SENTINEL-158").unwrap();
    std::fs::create_dir_all(r.join("tree-158/inner-158")).unwrap();
    std::fs::write(r.join("tree-158/inner-158/f"), "SENTINEL-158").unwrap();
    let calls = vec![
        path_call("c1", "make_directory", &r.join("made-158/a/b")),
        path_call("c2", "make_directory", &r.join("exists-158")),
        delete_call("c3", &r.join("gone-158"), false),
        delete_call("c4", &r.join("tree-158"), true),
        delete_call("c5", &r, true),
        delete_call("c6", &r, false),
    ];
    let Stepped {
        said,
        trail,
        conv,
        _fx: _kept,
    } = drive_one_step_in(fx, calls, vec![], &[]).await;
    let exists = rendered_at_2(maknae_agent::render::MKDIR_EXISTS);
    let deleted = rendered_at_2(maknae_agent::render::DELETED);
    assert_eq!(
        said,
        vec![
            exists.clone(),
            exists,
            deleted.clone(),
            deleted,
            UNAVAILABLE_AT_2.to_string(),
            UNAVAILABLE_AT_2.to_string()
        ]
    );
    assert!(r.join("exists-158").is_dir());
    let home = r.to_str().unwrap();
    let home_deletes: Vec<_> = trail
        .iter()
        .filter(|t| t.action == "fs.delete" && t.object.as_deref() == Some(home))
        .map(|t| (t.outcome.result.as_str(), t.outcome.reason.as_str()))
        .collect();
    assert_eq!(
        home_deletes,
        vec![("deny", "cannot delete the requester's home"); 2],
        "{trail:?}"
    );
    for d in ["made-158", "made-158/a", "made-158/a/b"] {
        let mode = std::fs::metadata(r.join(d)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700, "{d}");
    }
    assert!(!r.join("gone-158").exists());
    assert!(!r.join("tree-158").exists());
    let changed: Vec<_> = trail
        .iter()
        .filter(|t| t.action == "fs.mkdir" || t.action == "fs.delete")
        .collect();
    assert!(
        changed.iter().any(|t| t.action == "fs.mkdir")
            && changed.iter().any(|t| t.action == "fs.delete"),
        "{changed:?}"
    );
    for t in changed {
        assert_eq!(t.conversation.as_deref(), Some(conv.as_str()), "{t:?}");
    }
}

#[tokio::test]
async fn deleting_the_home_under_the_shipped_list_is_refused_as_the_home_not_as_protected() {
    let fx = Fixture::with_rules("agent-158-home", &["Read", "Write"], &[], GRANTED);
    common::write_0640(
        &fx.paths().sensitive,
        include_str!("../../../packaging/common/sensitive.yaml"),
    );
    let r = fx.root.clone();
    let calls = vec![
        delete_call("c1", &r, true),
        delete_call("c2", &r, false),
        delete_call("c3", r.parent().unwrap(), true),
    ];
    let Stepped {
        said,
        trail,
        _fx: _kept,
        ..
    } = drive_one_step_in(fx, calls, vec![], &[]).await;
    assert_eq!(said, vec![UNAVAILABLE_AT_2.to_string(); 3]);
    let reasons: Vec<(&str, &str)> = trail
        .iter()
        .filter(|t| t.action == "fs.delete")
        .map(|t| (t.outcome.result.as_str(), t.outcome.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![("deny", "cannot delete the requester's home"); 3],
        "{trail:?}"
    );
    assert!(r.is_dir());
}

#[tokio::test]
async fn a_read_denied_parent_refuses_alike_whether_or_not_it_exists() {
    let fx = Fixture::with_rules(
        "agent-158-parent",
        &["Read", "Write"],
        &["Read(~/hidden-158)", "Read(~/hidden-missing-158)"],
        GRANTED,
    );
    let r = fx.root.clone();
    std::fs::create_dir_all(r.join("hidden-158")).unwrap();
    std::fs::write(r.join("hidden-158/x"), "SENTINEL-158").unwrap();
    let mut calls = vec![];
    for (i, dir) in ["hidden-158", "hidden-missing-158"].iter().enumerate() {
        let d = r.join(dir);
        calls.push(path_call(
            &format!("m{i}"),
            "make_directory",
            &d.join("child"),
        ));
        calls.push(delete_call(&format!("d{i}"), &d.join("x"), false));
        calls.push(call(
            &format!("w{i}"),
            "write_file",
            &format!(
                r#"{{"path":"{}","content":"new"}}"#,
                d.join("new").display()
            ),
        ));
    }
    let Stepped {
        said, _fx: _kept, ..
    } = drive_one_step_in(fx, calls, vec![], &[]).await;
    assert_eq!(said, vec![UNAVAILABLE_AT_2.to_string(); 6]);
    assert!(!r.join("hidden-158/child").exists());
    assert!(!r.join("hidden-158/new").exists());
    assert_eq!(
        std::fs::read_to_string(r.join("hidden-158/x")).unwrap(),
        "SENTINEL-158"
    );
    assert!(!r.join("hidden-missing-158").exists());
}

#[tokio::test]
async fn a_symlinked_ancestor_refuses_alike_whether_or_not_its_target_exists() {
    let fx = Fixture::with_rules("agent-158-dangling", &["Read", "Write"], &[], GRANTED);
    let r = fx.root.clone();
    common::write_0640(
        &fx.paths().sensitive,
        "schema_version: 1\nsensitive:\n  - \"~/private-158\"\n  - \"~/private-158/**\"\n",
    );
    std::fs::create_dir_all(r.join("projects-158")).unwrap();
    std::fs::create_dir_all(r.join("private-158/target-a")).unwrap();
    std::os::unix::fs::symlink(
        r.join("private-158/target-a"),
        r.join("projects-158/link-a"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        r.join("private-158/target-b"),
        r.join("projects-158/link-b"),
    )
    .unwrap();
    let calls = vec![
        path_call("a", "make_directory", &r.join("projects-158/link-a/child")),
        path_call("b", "make_directory", &r.join("projects-158/link-b/child")),
    ];
    let Stepped {
        said, _fx: _kept, ..
    } = drive_one_step_in(fx, calls, vec![], &[]).await;
    assert_eq!(said, vec![UNAVAILABLE_AT_2.to_string(); 2]);
    assert!(!r.join("private-158/target-a/child").exists());
    assert!(!r.join("private-158/target-b").exists());
    assert!(r.join("projects-158/link-b").is_symlink());
}

#[tokio::test]
async fn a_cited_delete_of_what_the_subject_cannot_read_is_refused_alike() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        panic!("running as root voids the os-refused premise; run as an unprivileged user");
    }
    let fx = Fixture::with_rules("agent-158-unreadable", &["Read", "Write"], &[], GRANTED);
    let r = fx.root.clone();
    std::fs::write(r.join("locked-158"), "SENTINEL-158").unwrap();
    std::fs::create_dir_all(r.join("tree-158/inner")).unwrap();
    std::fs::write(r.join("tree-158/readable"), "SENTINEL-158").unwrap();
    std::fs::write(r.join("tree-158/inner/locked"), "SENTINEL-158").unwrap();
    std::fs::create_dir(r.join("empty-158")).unwrap();
    for p in ["locked-158", "tree-158/inner/locked"] {
        std::fs::set_permissions(r.join(p), std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    std::fs::set_permissions(r.join("empty-158"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let unlocks = vec![
        Unlock(r.join("empty-158")),
        Unlock(r.join("tree-158/inner/locked")),
        Unlock(r.join("locked-158")),
    ];
    let calls = vec![
        delete_call("c1", &r.join("locked-158"), false),
        delete_call("c2", &r.join("missing-158"), false),
        delete_call("c3", &r.join("tree-158"), true),
        delete_call("c4", &r.join("empty-158"), false),
        delete_call("c5", &r.join("empty-158"), true),
    ];
    let Stepped {
        said, _fx: _kept, ..
    } = drive_one_step_in(fx, calls, unlocks, &[]).await;
    assert_eq!(said, vec![UNAVAILABLE_AT_2.to_string(); 5]);
    for kept in ["locked-158", "tree-158/readable", "tree-158/inner/locked"] {
        assert_eq!(
            std::fs::read_to_string(r.join(kept)).unwrap(),
            "SENTINEL-158",
            "{kept}"
        );
    }
    assert!(r.join("empty-158").is_dir());
}

#[tokio::test]
async fn the_model_lists_and_stats_through_the_real_kernel() {
    let fx = Fixture::with_rules(
        "agent-161-look",
        &["Read", "Write"],
        &["Read(~/box-161/denied-161)"],
        GRANTED,
    );
    let dir = fx.root.join("box-161");
    std::fs::create_dir_all(dir.join("sub-161")).unwrap();
    for f in ["seen-161", "denied-161", "hidden-161"] {
        std::fs::write(dir.join(f), "SENTINEL-161").unwrap();
    }
    common::write_0640(
        &fx.paths().sensitive,
        "schema_version: 1\nsensitive:\n  - \"~/box-161/hidden-161\"\n",
    );
    let mtime = std::fs::symlink_metadata(dir.join("seen-161"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (said, trail) = drive_one_step(
        fx,
        vec![
            path_call("c1", "list_directory", &dir),
            path_call("c2", "stat_path", &dir.join("seen-161")),
        ],
        vec![],
    )
    .await;
    assert_eq!(said[0], "\"seen-161\"\n\"sub-161\"/\n\nsteps remaining: 2");
    let stat: serde_json::Value =
        serde_json::from_str(said[1].split_once("\n\n").unwrap().0).unwrap();
    assert_eq!(
        stat,
        serde_json::json!({"kind": "file", "size": 12, "mtime_secs": mtime})
    );
    let listed: Vec<_> = trail.iter().filter(|r| r.action == "fs.list").collect();
    assert!(!listed.is_empty(), "{trail:?}");
    for r in &listed {
        assert!(
            !said[0].contains(r.outcome.reason.as_str()),
            "{}",
            r.outcome.reason
        );
    }
    let reasons: String = listed.iter().map(|r| r.outcome.reason.as_str()).collect();
    assert!(reasons.chars().any(|c| c.is_ascii_digit()), "{reasons}");
    let body = said[0].split_once("\n\n").unwrap().0;
    for word in [
        "denied-161",
        "hidden-161",
        "withheld",
        "released",
        "permitted",
        "2",
        "4",
    ] {
        assert!(!body.contains(word), "{word}");
    }
}

#[tokio::test]
async fn every_listing_and_stat_refusal_renders_the_same_bytes() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        panic!("running as root voids the os-refused premise; run as an unprivileged user");
    }
    let fx = Fixture::with_rules(
        "agent-161-uniform",
        &["Read", "Write"],
        &["Read(~/denied-161)", "Read(~/denied-161/**)"],
        GRANTED,
    );
    let r = fx.root.clone();
    for d in ["denied-161", "locked-161", "hidden-161"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
        std::fs::write(r.join(d).join("f"), "SENTINEL-161").unwrap();
    }
    std::fs::write(r.join("file-161"), "SENTINEL-161").unwrap();
    std::fs::hard_link(r.join("file-161"), r.join("linked-161")).unwrap();
    std::os::unix::fs::symlink(r.join("hidden-161"), r.join("via-161")).unwrap();
    std::fs::set_permissions(r.join("locked-161"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let unlock = Unlock(r.join("locked-161"));
    common::write_0640(
        &fx.paths().sensitive,
        "schema_version: 1\nsensitive:\n  - \"~/hidden-161\"\n  - \"~/hidden-161/**\"\n",
    );
    let uniform: [(&str, &str, std::path::PathBuf); 9] = [
        ("list missing", "list_directory", r.join("missing-161")),
        ("list grant-denied", "list_directory", r.join("denied-161")),
        ("list os-refused", "list_directory", r.join("locked-161")),
        ("list sensitive", "list_directory", r.join("via-161")),
        ("list not a directory", "list_directory", r.join("file-161")),
        ("stat missing", "stat_path", r.join("missing-161")),
        (
            "stat grant-denied",
            "stat_path",
            r.join("denied-161").join("f"),
        ),
        (
            "stat os-refused",
            "stat_path",
            r.join("locked-161").join("f"),
        ),
        ("stat sensitive", "stat_path", r.join("via-161").join("f")),
    ];
    let armed: Vec<bool> = uniform
        .iter()
        .map(|(_, tool, p)| match *tool {
            "list_directory" => maknae_io::open_directory_for_delegation(p).is_ok(),
            _ => maknae_io::open_path_for_stat(p).is_ok(),
        })
        .collect();
    assert!(
        armed.contains(&true) && armed.contains(&false),
        "premise: armed and unarmed refusals both: {armed:?}"
    );
    let mut calls: Vec<_> = uniform
        .iter()
        .enumerate()
        .map(|(i, (_, tool, p))| path_call(&format!("c{i}"), tool, p))
        .collect();
    calls.push(path_call("p1", "stat_path", &r.join("linked-161")));
    calls.push(path_call("p2", "list_directory", &r.join("hidden-161")));
    let (said, trail) = drive_one_step(fx, calls, vec![unlock]).await;
    for ((cause, _, _), s) in uniform.iter().zip(&said) {
        assert_eq!(
            s, "unavailable — do not retry\n\nsteps remaining: 2",
            "{cause}"
        );
    }
    assert_eq!(
        said[9], "unavailable — do not retry\n\nsteps remaining: 2",
        "hard-linked"
    );
    assert_eq!(
        said[10],
        format!("{}\n\nsteps remaining: 2", maknae_agent::render::PROTECTED)
    );
    let reasons: Vec<&str> = trail
        .iter()
        .filter(|r| r.action == "fs.list" || r.action == "fs.stat")
        .map(|r| r.outcome.reason.as_str())
        .collect();
    for want in [
        "sensitive: host ~/hidden-161",
        "sensitive: host ~/hidden-161/**",
        "denied by policy entry Read(~/denied-161)",
    ] {
        assert!(reasons.contains(&want), "{want}: {reasons:?}");
    }
}

#[tokio::test]
async fn every_file_refusal_renders_the_same_bytes() {
    let out = refused_for_every_cause("agent-uniform").await;
    for (cause, said) in &out.rendered {
        assert_eq!(
            said, "unavailable — do not retry\n\nsteps remaining: 2",
            "{cause}"
        );
        assert!(!said.contains("SENTINEL"), "{cause}");
    }
    assert_eq!(out.rendered.len(), 5);
}

#[tokio::test]
async fn the_trail_distinguishes_every_cause() {
    let out = refused_for_every_cause("agent-trail").await;
    let compared: Vec<_> = out
        .trail
        .iter()
        .filter(|(cause, _)| cfg!(target_os = "linux") || *cause != "os-refused")
        .collect();
    for (i, (a, ta)) in compared.iter().enumerate() {
        for (b, tb) in &compared[i + 1..] {
            assert_ne!(ta, tb, "{a} and {b} leave the same trail");
        }
    }
    assert!(compared.len() >= 4);
    let of = |cause: &str| {
        out.trail
            .iter()
            .find(|(c, _)| *c == cause)
            .map(|(_, t)| t.clone())
            .unwrap()
    };
    let deny = |reason: &str| vec![("deny".to_string(), reason.to_string())];
    assert_eq!(of("missing"), deny("read descriptor missing"));
    assert_eq!(
        of("grant-denied"),
        deny("denied by policy entry Read(~/denied/**)")
    );
    assert_eq!(
        of("write-before-effect"),
        deny("denied by policy entry Write(~/write-denied/**)")
    );
    let linked = of("descriptor-refused");
    assert_eq!(linked.len(), 1, "{linked:?}");
    assert_eq!(linked[0].0, "deny");
    assert!(
        linked[0]
            .1
            .starts_with("read evidence refused: hard-linked (nlink=2): "),
        "{linked:?}"
    );
    let locked = of("os-refused");
    if cfg!(target_os = "linux") {
        assert!(
            locked.iter().any(|(result, _)| result == "permit"),
            "Linux arms a 0000 file and the OS refuses the subject's read: {locked:?}"
        );
    } else {
        assert_eq!(locked, deny("read descriptor missing"));
    }
}

#[tokio::test]
async fn a_write_without_read_is_refused_alike_whether_or_not_the_file_exists() {
    let fx = Fixture::with_rules("agent-write-only", &["Write"], &[], GRANTED);
    let here = fx.root.join("write-only-here");
    let gone = fx.root.join("write-only-gone");
    std::fs::write(&here, "SENTINEL-617-HERE").unwrap();
    let egress = Arc::new(Scripted::default());
    let write = |id: &str, p: &std::path::Path| {
        call(
            id,
            "write_file",
            &format!(r#"{{"path":"{}","content":"new"}}"#, p.display()),
        )
    };
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![write("c1", &here), write("c2", &gone)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "write both");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    let rendered: Vec<String> = transcript.turns()[2..4].iter().map(tool_text).collect();
    assert_eq!(
        rendered,
        vec!["unavailable — do not retry\n\nsteps remaining: 2".to_string(); 2]
    );
    assert_eq!(std::fs::read_to_string(&here).unwrap(), "SENTINEL-617-HERE");
    assert!(!gone.exists(), "nothing is created");
    let writes: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == "fs.write")
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    for w in writes {
        assert_eq!(w.outcome.result, "deny", "{w:?}");
    }
}

#[tokio::test]
async fn an_over_bound_write_is_a_tool_error_its_sibling_read_runs_and_the_trail_names_it() {
    let fx = Fixture::with_rules("agent-426", &["Read", "Write"], &[], GRANTED);
    let target = fx.root.join("notes.txt");
    std::fs::write(&target, "SENTINEL-426-body").unwrap();
    let egress = Arc::new(Scripted::default());
    let stub = ProposedToolCall {
        form: None,
        name: "write_file".into(),
        call_id: "c1".into(),
        arguments: SecretText::from(Zeroizing::new(String::new())),
        refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 74_112 }),
    };
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![
                    stub,
                    call(
                        "c2",
                        "read_file",
                        &format!(r#"{{"path":"{}"}}"#, target.display()),
                    ),
                ],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "write a big file");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;

    assert!(
        tool_text(&transcript.turns()[2]).starts_with("tool error: arguments were 74112 bytes"),
        "{}",
        tool_text(&transcript.turns()[2])
    );
    assert!(tool_text(&transcript.turns()[3]).contains("SENTINEL-426-body"));

    let recs = records.snapshot();
    assert!(
        recs.iter().all(|r| r.action != "fs.write"),
        "the stub never reached the write verb"
    );
    let ops: Vec<_> = recs
        .iter()
        .filter_map(|r| r.mutation.as_ref())
        .filter_map(|m| m.operation)
        .collect();
    assert!(
        !ops.is_empty()
            && ops
                .iter()
                .all(|o| *o == maknae_audit_append::MutationOperation::Read)
    );
    assert!(recs
        .iter()
        .any(|r| r.action == "fs.read" && r.outcome.result == "permit"));
    let first_outcome = recs
        .iter()
        .filter(|r| r.action == "session.prompt")
        .filter_map(|r| r.egress.as_ref())
        .find(|e| !e.is_intent())
        .expect("a session.prompt outcome");
    assert_eq!(
        first_outcome.refused_tool_calls,
        vec![maknae_audit_append::RefusedToolCall {
            index: 0,
            name: "write_file".into(),
            arguments_bytes: 74_112,
        }]
    );
    assert_eq!(
        egress.seen_refused.lock().unwrap()[1],
        vec![
            Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 74_112 }),
            None
        ],
        "the next request still carries the stub"
    );
    assert_eq!(
        egress.remaining(),
        0,
        "the loop asked for every scripted reply"
    );
}

#[tokio::test]
async fn a_write_outside_the_allow_is_unavailable_to_the_model_and_a_deny_in_the_trail() {
    let fx = Fixture::with_rules("agent-write-deny", &["Read"], &[], GRANTED); // no Write grant at all
    let target = fx.root.join("notes.txt");
    std::fs::write(&target, "old body").unwrap();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c1",
                    "write_file",
                    &format!(r#"{{"path":"{}","content":"evil"}}"#, target.display()),
                )],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done?")],
                tool_calls: vec![],
                usage: None,
            },
        ],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "overwrite it");
    drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 3,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    assert_eq!(
        tool_text(&transcript.turns()[2]),
        "unavailable — do not retry\n\nsteps remaining: 2",
        "a write refused in place of its grant had no effect"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "old body");
    let w = records
        .snapshot()
        .into_iter()
        .find(|r| r.action == "fs.write")
        .expect("an fs.write record");
    assert_eq!(w.outcome.result, "deny");
    assert_eq!(w.conversation.as_deref(), Some(conv.as_str()));
    assert_eq!(
        egress.remaining(),
        0,
        "the loop asked for every scripted reply"
    );
}

#[tokio::test]
async fn the_step_budget_trips_and_no_further_prompt_reaches_the_kernel() {
    let fx = Fixture::with_rules("agent-budget", &["Read"], &[], GRANTED);
    let egress = Arc::new(Scripted::default());
    let looping = PromptReply {
        menu_bytes: 0,
        reasoning: None,
        blocks: vec![],
        tool_calls: vec![call("c", "read_file", r#"{"path":"/nonexistent"}"#)],
        usage: None,
    };
    script(&egress, [looping.clone(), looping.clone(), looping]);
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let conv = plane.fx.open_conversation().await;
    let mut transcript = Transcript::new(conv.as_str(), "loop forever");
    let out = drive(
        &mut plane,
        &mut transcript,
        &Budget {
            max_steps: 2,
            max_tool_calls_per_step: 2,
        },
        &mut unmetered(),
        &mut |_: &Notice| {},
        None,
    )
    .await;
    assert!(matches!(out.stopped, Some(StopReason::StepBudget)));
    assert_eq!(
        egress.seen_roles.lock().unwrap().len(),
        2,
        "exactly two prompts reached the provider"
    );
    // The drained count, in the TEST body: a third reply is scripted and the
    // bound must leave it untouched. A loop that ran on would consume it and
    // fail HERE, by name, rather than as a missing frame from the panic inside
    // the kernel task that the old `expect` would have raised.
    assert_eq!(egress.remaining(), 1, "the third reply was never asked for");
    let tool_turns: Vec<String> = transcript
        .turns()
        .iter()
        .filter(|t| matches!(t, Turn::Tool { .. }))
        .map(tool_text)
        .collect();
    assert_eq!(
        tool_turns,
        vec!["unavailable — do not retry\n\nsteps remaining: 1".to_string()]
    );
}

fn unmetered() -> Meter {
    Meter::new(ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap())
}

#[tokio::test]
async fn a_session_opens_converses_and_closes_one_kernel_conversation() {
    let granted = "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\", \"session.close\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";
    let fx = Fixture::with_rules("agent-open-close", &["Read"], &[], granted);
    let cwd = fx.root.join("work");
    std::fs::create_dir_all(&cwd).unwrap();
    let egress = Arc::new(Scripted::default());
    script(
        &egress,
        [PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("hello")],
            tool_calls: vec![],
            usage: None,
        }],
    );
    let records = Records::new(0);
    let mut plane = FixturePlane {
        fx,
        records: Arc::clone(&records),
        egress: egress.clone(),
    };
    let mut session = maknae_agent::session::Session::open(
        &mut plane,
        &cwd,
        &maknae_agent::plane::OpenScope::default(),
        "hi",
        Budget {
            max_steps: 2,
            max_tool_calls_per_step: 1,
        },
        ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap(),
        None,
    )
    .await
    .expect("the kernel opens the conversation");
    let conv = session.conversation().to_string();
    assert!(
        maknae_proto::ConversationId::parse(&conv).is_some(),
        "{conv}"
    );
    let (ended, closed) = session
        .converse(
            &mut plane,
            std::future::pending::<()>(),
            std::future::pending::<()>,
            &mut |_| {},
        )
        .await;
    match ended {
        maknae_agent::session::Ended::Ran(o) => {
            assert_eq!(o.answer.as_ref().map(|a| a.expose()), Some("hello"))
        }
        maknae_agent::session::Ended::Interrupted(()) => panic!("not interrupted"),
    }
    match closed {
        maknae_agent::session::Closed::Closed(v) => {
            assert_eq!(v.conversation.as_str(), conv);
            assert_eq!(v.turns, 1);
        }
        other => panic!("{other:?}"),
    }
    let recs = records.snapshot();
    let trail: Vec<(&str, &str)> = recs
        .iter()
        .map(|r| (r.action.as_str(), r.outcome.result.as_str()))
        .collect();
    let new = trail
        .iter()
        .position(|a| *a == ("session.new", "permit"))
        .unwrap_or_else(|| panic!("{trail:?}"));
    let prompt = trail
        .iter()
        .position(|(a, _)| *a == "session.prompt")
        .unwrap_or_else(|| panic!("{trail:?}"));
    let close = trail
        .iter()
        .position(|a| *a == ("session.close", "permit"))
        .unwrap_or_else(|| panic!("{trail:?}"));
    assert!(new < prompt && prompt < close, "{trail:?}");
    assert!(recs
        .iter()
        .filter(|r| r.action == "session.prompt")
        .all(|r| r.egress.as_ref().map(|e| e.conversation.as_str()) == Some(conv.as_str())));
}
