//! The loop. `step` is the pure decision — answer, execute, or stop — and
//! `drive` runs it against a [`Plane`] until an answer or a bound. Bounds are
//! ADVISORY by construction (ADR-0023 d7): a well-behaved loop stops early;
//! nothing here fails closed against a hostile loop, and nothing here claims
//! to. The kernel decides every verb this asks for.
use crate::budget::{Gate, Meter, Notice};
use crate::call::{parse, parse_configured, CallError, ToolRequest};
use crate::plane::{
    same_content, DeleteOutcome, ListOutcome, MkdirOutcome, Plane, PlaneError, ReadBasis,
    ReadOutcome, StatOutcome, WebOutcome, WriteOutcome,
};
use crate::render::{render, ToolOutcome};
use crate::transcript::Transcript;
use maknae_proto::{ContentBlock, PromptReply, ProposedToolCall, SecretText};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub max_steps: u32,
    pub max_tool_calls_per_step: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    StepBudget,
    TooManyToolCalls(usize),
    FrameBound,
    PromptRefused,
    PromptMalformed,
    ReplyUnusable(maknae_proto::ReplyDefect),
    EgressUnavailable,
    Transport(String),
    ContextBudget,
    Stopped,
    NothingPending,
}

#[derive(Debug)]
pub enum Next {
    Answer(SecretText),
    Execute(Vec<ProposedToolCall>),
    Stop(StopReason),
}

/// Zeroizing from allocation, and sized once so it never grows (ADR-0026).
fn text_of(blocks: &[ContentBlock]) -> SecretText {
    let len = blocks
        .iter()
        .map(|b| match b {
            ContentBlock::Text { text } => text.expose().len(),
            _ => 0,
        })
        .sum();
    let mut s = Zeroizing::new(String::with_capacity(len));
    for b in blocks {
        if let ContentBlock::Text { text } = b {
            s.push_str(text.expose());
        }
    }
    SecretText::from(s)
}

pub fn step(reply: &PromptReply, steps_remaining: u32, budget: &Budget) -> Next {
    if reply.tool_calls.is_empty() {
        return Next::Answer(text_of(&reply.blocks));
    }
    if steps_remaining == 0 {
        return Next::Stop(StopReason::StepBudget);
    }
    // Never a subset: answering some call_ids and not others hands the model a
    // half-answered turn, and a retried write is the failure ADR-0019 forbids.
    if reply.tool_calls.len() > budget.max_tool_calls_per_step as usize {
        return Next::Stop(StopReason::TooManyToolCalls(reply.tool_calls.len()));
    }
    Next::Execute(reply.tool_calls.clone())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub answer: Option<SecretText>,
    pub stopped: Option<StopReason>,
    pub steps_used: u32,
}

pub type Seen = std::collections::HashMap<String, [i64; 7]>;

fn forget(seen: &mut Seen, path: &str) {
    seen.retain(|p, _| {
        p != path
            && !p
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
    });
}

/// What a loop reports while it runs. Never carries the model's reply, served
/// content, a provider key or a wrapping token: the reply is in the `Outcome`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopEvent {
    Notice(Notice),
    Diagnostic(String),
    /// A tool call the kernel answered `Protected`: for the user's terminal only.
    Protected {
        path: String,
        by: crate::plane::ProtectedBy,
    },
    /// The text is in the run's `Outcome`; the event carries none of it.
    Answered,
    Stopped(StopReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepControl {
    Continue,
    Stop,
}

/// Called once after every executed tool turn, when each call has its result, and
/// before the next stop and budget check. A turn it appends follows complete tool
/// turns; `Stop` ends the run as [`StopReason::Stopped`].
pub trait StepHook<P> {
    fn after_step(
        &mut self,
        plane: &mut P,
        transcript: &mut Transcript,
    ) -> impl Future<Output = StepControl> + Send;
}

pub struct NoHook;

impl<P> StepHook<P> for NoHook {
    fn after_step(
        &mut self,
        _: &mut P,
        _: &mut Transcript,
    ) -> impl Future<Output = StepControl> + Send {
        std::future::ready(StepControl::Continue)
    }
}

pub async fn drive<P: Plane>(
    plane: &mut P,
    transcript: &mut Transcript,
    budget: &Budget,
    meter: &mut Meter,
    notify: &mut impl FnMut(&Notice),
    cwd: Option<&Path>,
) -> Outcome {
    drive_session(
        plane,
        transcript,
        &mut Seen::new(),
        budget,
        meter,
        &AtomicBool::new(false),
        &mut |e| {
            if let LoopEvent::Notice(n) = e {
                notify(&n)
            }
        },
        None,
        cwd,
        &mut NoHook,
    )
    .await
}

/// `stop` is read before each plane call that has not started: at the top of a
/// step, before the prompt, and before each tool call. A granted read, write or
/// exchange is never cut short, but a launch a configured call waits on is ended
/// by the plane; a skipped call is answered as not run.
#[allow(clippy::too_many_arguments)]
pub async fn drive_session<P: Plane>(
    plane: &mut P,
    transcript: &mut Transcript,
    seen: &mut Seen,
    budget: &Budget,
    meter: &mut Meter,
    stop: &AtomicBool,
    emit: &mut impl FnMut(LoopEvent),
    home: Option<&str>,
    cwd: Option<&Path>,
    hook: &mut impl StepHook<P>,
) -> Outcome {
    let mut steps_used = 0u32;
    loop {
        if stop.load(Ordering::Acquire) {
            return Outcome {
                answer: None,
                stopped: Some(StopReason::Stopped),
                steps_used,
            };
        }
        if steps_used >= budget.max_steps {
            return Outcome {
                answer: None,
                stopped: Some(StopReason::StepBudget),
                steps_used,
            };
        }
        let bytes = transcript.bytes();
        match meter.gate(bytes) {
            Gate::Stop => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::ContextBudget),
                    steps_used,
                }
            }
            Gate::Send(Some(n)) => emit(LoopEvent::Notice(n)),
            Gate::Send(None) => {}
        }
        if stop.load(Ordering::Acquire) {
            return Outcome {
                answer: None,
                stopped: Some(StopReason::Stopped),
                steps_used,
            };
        }
        let sent = loop {
            let sent = plane
                .prompt(transcript.conversation(), transcript.turns())
                .await;
            for d in plane.take_diagnostics() {
                emit(LoopEvent::Diagnostic(d));
            }
            match sent {
                Err(PlaneError::FrameTooLarge) if stop.load(Ordering::Acquire) => {
                    return Outcome {
                        answer: None,
                        stopped: Some(StopReason::Stopped),
                        steps_used,
                    }
                }
                Err(PlaneError::FrameTooLarge) if transcript.shed_oldest_reasoning() => continue,
                other => break other,
            }
        };
        let reply = match sent {
            Ok(r) => {
                meter.menu(r.menu_bytes);
                meter.record(transcript.bytes(), r.usage);
                r
            }
            Err(PlaneError::FrameTooLarge) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::FrameBound),
                    steps_used,
                }
            }
            Err(PlaneError::Refused | PlaneError::Declined { .. }) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::PromptRefused),
                    steps_used,
                }
            }
            Err(PlaneError::Malformed) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::PromptMalformed),
                    steps_used,
                }
            }
            Err(PlaneError::ReplyUnusable(d)) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::ReplyUnusable(d)),
                    steps_used,
                }
            }
            Err(PlaneError::Unavailable) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::EgressUnavailable),
                    steps_used,
                }
            }
            Err(PlaneError::Transport(m)) => {
                return Outcome {
                    answer: None,
                    stopped: Some(StopReason::Transport(m)),
                    steps_used,
                }
            }
        };
        steps_used += 1;
        transcript.push_assistant(&reply);
        let steps_remaining = budget.max_steps - steps_used;
        match step(&reply, steps_remaining, budget) {
            Next::Answer(a) => {
                return Outcome {
                    answer: Some(a),
                    stopped: None,
                    steps_used,
                }
            }
            Next::Stop(why) => {
                return Outcome {
                    answer: None,
                    stopped: Some(why),
                    steps_used,
                }
            }
            Next::Execute(calls) => {
                for call in &calls {
                    if stop.load(Ordering::Acquire) {
                        transcript.push_tool_result(
                            &call.call_id,
                            &render(&ToolOutcome::NotRun, steps_remaining),
                        );
                        continue;
                    }
                    let outcome = match parse(call, home) {
                        Err(CallError::UnknownTool(name)) => {
                            let conversation = transcript.conversation();
                            configured_call(plane, conversation, cwd, stop, call, name, emit).await
                        }
                        Err(e) => call_error(e),
                        Ok(ToolRequest::Read { path, page, .. }) => {
                            let read = plane.read(transcript.conversation(), &path, page).await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match read {
                                ReadOutcome::Content(mut p) => {
                                    p.changed = seen
                                        .insert(path.clone(), p.version)
                                        .is_some_and(|prev| !same_content(&prev, &p.version));
                                    ToolOutcome::ReadContent(p)
                                }
                                ReadOutcome::Refused => ToolOutcome::ReadRefused,
                                ReadOutcome::Unavailable => ToolOutcome::ReadUnavailable,
                                ReadOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected {
                                        path: path.clone(),
                                        by,
                                    });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::Write { path, content, .. }) => {
                            let basis = seen
                                .get(&path)
                                .map_or(ReadBasis::Unread, |v| ReadBasis::Read(*v));
                            let written = plane
                                .write(transcript.conversation(), &path, &content, basis)
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match written {
                                WriteOutcome::Applied(Some(v)) => {
                                    seen.insert(path.clone(), v);
                                    ToolOutcome::WriteApplied
                                }
                                WriteOutcome::Applied(None) => {
                                    seen.remove(&path);
                                    ToolOutcome::WriteApplied
                                }
                                WriteOutcome::Stale => {
                                    seen.remove(&path);
                                    match basis {
                                        ReadBasis::Read(_) => ToolOutcome::WriteStale,
                                        ReadBasis::Unread => ToolOutcome::WriteUnread,
                                    }
                                }
                                WriteOutcome::Unavailable => ToolOutcome::WriteUnavailable,
                                WriteOutcome::Unknown => ToolOutcome::WriteUnknown,
                                WriteOutcome::NotSent => ToolOutcome::WriteNotSent,
                                WriteOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected {
                                        path: path.clone(),
                                        by,
                                    });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::List { path, after, .. }) => {
                            let listed = plane
                                .list(transcript.conversation(), &path, after.as_deref())
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match listed {
                                ListOutcome::Page(page) => ToolOutcome::Listing(page),
                                ListOutcome::Unavailable => ToolOutcome::ListUnavailable,
                                ListOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected { path, by });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::Stat { path, .. }) => {
                            let stat = plane.stat(transcript.conversation(), &path).await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match stat {
                                StatOutcome::Stat(view) => ToolOutcome::Stat(view),
                                StatOutcome::Unavailable => ToolOutcome::StatUnavailable,
                                StatOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected { path, by });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::Mkdir { path, .. }) => {
                            let made = plane.mkdir(transcript.conversation(), &path).await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match made {
                                MkdirOutcome::Exists => ToolOutcome::MkdirExists,
                                MkdirOutcome::Unavailable => ToolOutcome::MkdirUnavailable,
                                MkdirOutcome::Unknown => ToolOutcome::ChangeUnknown,
                                MkdirOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected { path, by });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::Delete {
                            path, recursive, ..
                        }) => {
                            let deleted = plane
                                .delete(transcript.conversation(), &path, recursive)
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            match deleted {
                                DeleteOutcome::Deleted => {
                                    forget(seen, &path);
                                    ToolOutcome::DeleteDeleted
                                }
                                DeleteOutcome::Unavailable => ToolOutcome::DeleteUnavailable,
                                DeleteOutcome::Unknown => {
                                    forget(seen, &path);
                                    ToolOutcome::ChangeUnknown
                                }
                                DeleteOutcome::Protected(by) => {
                                    emit(LoopEvent::Protected { path, by });
                                    ToolOutcome::Protected
                                }
                            }
                        }
                        Ok(ToolRequest::TaskAgent { agent, prompt, .. }) => {
                            let got = plane
                                .task_agent(
                                    transcript.conversation(),
                                    &agent,
                                    SecretText::from(prompt),
                                )
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            ToolOutcome::TaskAgent(got)
                        }
                        Ok(ToolRequest::WebFetch { url, .. }) => {
                            let got = plane.web_fetch(transcript.conversation(), &url, stop).await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            web_outcome(got)
                        }
                        Ok(ToolRequest::WebSearch { query, .. }) => {
                            let got = plane
                                .web_search(transcript.conversation(), &query, stop)
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            web_outcome(got)
                        }
                        Ok(ToolRequest::ToolForms { entry, .. }) => {
                            let got = plane
                                .tool_forms(transcript.conversation(), entry.as_deref())
                                .await;
                            for d in plane.take_diagnostics() {
                                emit(LoopEvent::Diagnostic(d));
                            }
                            if let crate::plane::ToolFormsOutcome::Reply(r) = &got {
                                meter.menu(r.menu_bytes);
                            }
                            ToolOutcome::ToolForms(got)
                        }
                    };
                    let launch = match &outcome {
                        ToolOutcome::Configured(crate::plane::ConfiguredOutcome::Exited {
                            meta,
                            ..
                        }) => Some(meta.clone()),
                        _ => None,
                    };
                    transcript.push_tool_result_with(
                        &call.call_id,
                        &render(&outcome, steps_remaining),
                        launch,
                    );
                }
                if hook.after_step(plane, transcript).await == StepControl::Stop {
                    return Outcome {
                        answer: None,
                        stopped: Some(StopReason::Stopped),
                        steps_used,
                    };
                }
            }
        }
    }
}

pub(crate) fn call_error(e: CallError) -> ToolOutcome {
    match e {
        CallError::UnknownTool(n) => ToolOutcome::BadCall(format!("unknown tool {n}")),
        CallError::NotOffered => ToolOutcome::BadCall(maknae_proto::forms::LOAD_HINT.into()),
        CallError::BadArguments(m) => ToolOutcome::BadCall(m),
        CallError::ArgumentsOverBound(n) => ToolOutcome::BadCall(format!(
            "arguments were {n} bytes, over the {max}-byte limit; nothing was run. A single call cannot carry more than {max} bytes; retrying the same content will be refused again.",
            max = maknae_proto::MAX_TOOL_CALL_ARGS_BYTES
        )),
        CallError::EmptyPath => ToolOutcome::BadCall("empty path".into()),
        CallError::RelativePath => ToolOutcome::BadCall(
            "path must be absolute, or start with ~/ for your home".into(),
        ),
        CallError::HomeUnavailable => ToolOutcome::BadCall(
            "home-relative paths are unavailable in this session; use an absolute path"
                .into(),
        ),
        CallError::MalformedPath => ToolOutcome::BadCall(format!(
            "path must be canonical: no empty, \".\" or \"..\" segments and no trailing \"/\"; at most {} bytes and no NUL byte",
            maknae_proto::MAX_MUTATION_PATH_BYTES
        )),
    }
}

fn web_outcome(got: WebOutcome) -> ToolOutcome {
    match got {
        WebOutcome::Text(text) => ToolOutcome::Web { text },
        WebOutcome::Unavailable => ToolOutcome::WebUnavailable,
    }
}

/// A tool name that is no kernel tool: forwarded when the held catalog names its entry, the
/// form's entry for a form call.
async fn configured_call<P: Plane>(
    plane: &mut P,
    conversation: &str,
    cwd: Option<&Path>,
    stop: &AtomicBool,
    call: &ProposedToolCall,
    name: String,
    emit: &mut impl FnMut(LoopEvent),
) -> ToolOutcome {
    let entry = call
        .form
        .as_ref()
        .map_or(name.as_str(), |f| f.entry.as_str());
    let outcome = match plane.is_configured(entry).await {
        false => call_error(CallError::UnknownTool(name)),
        true => match parse_configured(call) {
            Ok(c) => ToolOutcome::Configured(plane.configured(conversation, cwd, stop, c).await),
            Err(e) => call_error(e),
        },
    };
    for d in plane.take_diagnostics() {
        emit(LoopEvent::Diagnostic(d));
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::ContextBudget;
    use crate::plane::*;
    use maknae_proto::{ContentBlock, PromptReply, ProposedToolCall, SecretText, Turn};
    use std::collections::VecDeque;
    use zeroize::Zeroizing;
    fn text(s: &str) -> ContentBlock {
        ContentBlock::Text {
            text: SecretText::from(Zeroizing::new(s.into())),
        }
    }
    #[test]
    fn an_answer_never_prints_in_a_step_or_an_outcome() {
        let reply = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("sentinel-629-answer")],
            tool_calls: vec![],
            usage: None,
        };
        let budget = Budget {
            max_steps: 1,
            max_tool_calls_per_step: 1,
        };
        let next = step(&reply, 1, &budget);
        assert!(!format!("{next:?}").contains("sentinel-629"), "{next:?}");
        let Next::Answer(answer) = next else {
            panic!("not an answer")
        };
        let outcome = Outcome {
            answer: Some(answer),
            stopped: None,
            steps_used: 1,
        };
        assert!(
            !format!("{outcome:?}").contains("sentinel-629"),
            "{outcome:?}"
        );
    }

    #[test]
    fn the_answer_is_sized_once_and_never_grows() {
        let a = text_of(&[text("12345"), text("678901")]);
        assert_eq!(a.expose(), "12345678901");
        assert_eq!(a.into_inner().capacity(), 11);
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
    async fn drive_unmetered<P: Plane>(p: &mut P, t: &mut Transcript, b: &Budget) -> Outcome {
        let mut m = Meter::new(ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap());
        drive(p, t, b, &mut m, &mut |_: &Notice| {}, None).await
    }
    fn budget() -> Budget {
        Budget {
            max_steps: 4,
            max_tool_calls_per_step: 2,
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
    fn tool_call_id(t: &Turn) -> String {
        match t {
            Turn::Tool { call_id, .. } => call_id.clone(),
            _ => panic!("not a tool turn: {t:?}"),
        }
    }

    #[test]
    fn a_text_only_reply_is_the_answer() {
        assert!(
            matches!(step(&PromptReply { menu_bytes: 0, reasoning: None,  blocks: vec![text("done")], tool_calls: vec![], usage: None, }, 3, &budget()), Next::Answer(s) if s.expose() == "done")
        );
    }
    #[test]
    fn tool_calls_are_executed_when_steps_remain_and_stop_when_none_do() {
        let r = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call("c1", "read_file", "{}")],
            usage: None,
        };
        assert!(matches!(step(&r, 1, &budget()), Next::Execute(c) if c.len() == 1));
        assert!(matches!(
            step(&r, 0, &budget()),
            Next::Stop(StopReason::StepBudget)
        ));
        // The cap ITSELF is acceptable: the predicate is `>`, not `>=`. Every
        // other row sits strictly off the boundary, so without this one the
        // `>` → `>=` mutant survives (measured: 27 mutants, 1 missed).
        let at_cap = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call("c1", "read_file", "{}"), call("c2", "read_file", "{}")],
            usage: None,
        };
        assert!(matches!(step(&at_cap, 3, &budget()), Next::Execute(c) if c.len() == 2));
    }
    #[test]
    fn more_calls_than_the_cap_stop_the_whole_step_never_a_subset() {
        let r = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![
                call("1", "read_file", "{}"),
                call("2", "read_file", "{}"),
                call("3", "read_file", "{}"),
            ],
            usage: None,
        };
        assert!(matches!(
            step(&r, 3, &budget()),
            Next::Stop(StopReason::TooManyToolCalls(3))
        ));
    }

    struct Scripted {
        replies: VecDeque<Result<PromptReply, PlaneError>>,
        reads: Vec<String>,
        writes: Vec<(String, String, Vec<u8>)>,
        bases: Vec<ReadBasis>,
        prompts: usize,
        seen: Vec<Vec<Turn>>,
        read_outcome: ReadOutcome,
        read_versions: VecDeque<[i64; 7]>,
        write_outcome: WriteOutcome,
        lists: Vec<(String, Option<String>)>,
        list_outcomes: VecDeque<ListOutcome>,
        stats: Vec<String>,
        stat_outcomes: VecDeque<StatOutcome>,
        mkdirs: Vec<(String, String)>,
        mkdir_outcomes: VecDeque<MkdirOutcome>,
        deletes: Vec<(String, String, bool)>,
        delete_outcomes: VecDeque<DeleteOutcome>,
        catalog: Vec<&'static str>,
        asked: Vec<String>,
        configured: Vec<String>,
        configured_outcome: ConfiguredOutcome,
        stops: Option<crate::session::LoopHandle>,
        sessions_flag: Vec<bool>,
        webs: Vec<(&'static str, String, String, usize)>,
        web_outcomes: VecDeque<WebOutcome>,
        forms: Vec<(String, Option<String>)>,
        forms_outcomes: VecDeque<crate::plane::ToolFormsOutcome>,
        configured_calls: Vec<String>,
    }
    impl Plane for Scripted {
        async fn tool_forms(
            &mut self,
            c: &str,
            entry: Option<&str>,
        ) -> crate::plane::ToolFormsOutcome {
            self.forms.push((c.into(), entry.map(str::to_string)));
            self.forms_outcomes
                .pop_front()
                .unwrap_or(crate::plane::ToolFormsOutcome::Unavailable)
        }
        async fn web_fetch(&mut self, c: &str, url: &str, stop: &AtomicBool) -> WebOutcome {
            self.webs
                .push(("fetch", c.into(), url.into(), stop as *const _ as usize));
            self.web_outcomes
                .pop_front()
                .unwrap_or(WebOutcome::Unavailable)
        }
        async fn web_search(&mut self, c: &str, query: &str, stop: &AtomicBool) -> WebOutcome {
            self.webs
                .push(("search", c.into(), query.into(), stop as *const _ as usize));
            self.web_outcomes
                .pop_front()
                .unwrap_or(WebOutcome::Unavailable)
        }
        async fn is_configured(&mut self, entry: &str) -> bool {
            self.asked.push(entry.into());
            self.catalog.contains(&entry)
        }
        async fn configured(
            &mut self,
            conversation: &str,
            cwd: Option<&Path>,
            stop: &AtomicBool,
            call: crate::call::ConfiguredCall,
        ) -> ConfiguredOutcome {
            let cwd = cwd.map_or("-".into(), |c| c.display().to_string());
            self.configured.push(format!(
                "{conversation} {} {} {cwd}",
                call.entry, call.program
            ));
            self.configured_calls.push(format!("{call:?}"));
            if let Some(handle) = &self.stops {
                self.sessions_flag.push(std::ptr::eq(stop, handle.flag()));
                handle.stop();
            }
            self.configured_outcome.clone()
        }
        async fn open(
            &mut self,
            _: &std::path::Path,
            _: &crate::plane::OpenScope,
        ) -> Result<crate::plane::Opened, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn close(
            &mut self,
            _: &maknae_proto::ConversationId,
        ) -> Result<maknae_proto::ConversationView, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn prompt(&mut self, _c: &str, t: &[Turn]) -> Result<PromptReply, PlaneError> {
            self.prompts += 1;
            self.seen.push(t.to_vec());
            self.replies.pop_front().expect("script exhausted")
        }
        async fn read(
            &mut self,
            _c: &str,
            p: &str,
            _page: maknae_proto::PageRequest,
        ) -> ReadOutcome {
            self.reads.push(p.into());
            match (self.read_outcome.clone(), self.read_versions.pop_front()) {
                (ReadOutcome::Content(mut page), Some(v)) => {
                    page.version = v;
                    ReadOutcome::Content(page)
                }
                (other, _) => other,
            }
        }
        async fn write(&mut self, conv: &str, p: &str, c: &[u8], basis: ReadBasis) -> WriteOutcome {
            self.writes.push((conv.into(), p.into(), c.to_vec()));
            self.bases.push(basis);
            self.write_outcome.clone()
        }
        async fn list(&mut self, _c: &str, p: &str, after: Option<&str>) -> ListOutcome {
            self.lists.push((p.into(), after.map(str::to_string)));
            self.list_outcomes
                .pop_front()
                .unwrap_or(ListOutcome::Unavailable)
        }
        async fn stat(&mut self, _c: &str, p: &str) -> StatOutcome {
            self.stats.push(p.into());
            self.stat_outcomes
                .pop_front()
                .unwrap_or(StatOutcome::Unavailable)
        }
        async fn mkdir(&mut self, c: &str, p: &str) -> MkdirOutcome {
            self.mkdirs.push((c.into(), p.into()));
            self.mkdir_outcomes
                .pop_front()
                .unwrap_or(MkdirOutcome::Unavailable)
        }
        async fn delete(&mut self, c: &str, p: &str, recursive: bool) -> DeleteOutcome {
            self.deletes.push((c.into(), p.into(), recursive));
            self.delete_outcomes
                .pop_front()
                .unwrap_or(DeleteOutcome::Unavailable)
        }
    }
    fn scripted(replies: Vec<PromptReply>) -> Scripted {
        Scripted {
            replies: replies.into_iter().map(Ok).collect(),
            reads: vec![],
            writes: vec![],
            bases: vec![],
            prompts: 0,
            seen: vec![],
            read_outcome: ReadOutcome::Content(ReadPage {
                content: Zeroizing::new(b"file body".to_vec()),
                level: "UNCLASSIFIED".into(),
                lines: Some((1, 1)),
                complete_line: true,
                next: None,
                eof: true,
                version: [0; 7],
                changed: false,
            }),
            read_versions: VecDeque::new(),
            write_outcome: WriteOutcome::Applied(None),
            lists: vec![],
            list_outcomes: VecDeque::new(),
            stats: vec![],
            stat_outcomes: VecDeque::new(),
            mkdirs: vec![],
            mkdir_outcomes: VecDeque::new(),
            deletes: vec![],
            delete_outcomes: VecDeque::new(),
            catalog: vec![],
            asked: vec![],
            configured: vec![],
            configured_outcome: ConfiguredOutcome::NotAvailable,
            stops: None,
            sessions_flag: vec![],
            webs: vec![],
            web_outcomes: VecDeque::new(),
            forms: vec![],
            forms_outcomes: VecDeque::new(),
            configured_calls: vec![],
        }
    }

    #[tokio::test]
    async fn a_page_from_a_changed_file_is_flagged_and_the_agents_own_write_refreshes_it() {
        let read = |id: &str| PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call(id, "read_file", r#"{"path":"/w/a.txt"}"#)],
            usage: None,
        };
        let mut p = scripted(vec![
            read("c1"),
            read("c2"),
            read("c3"),
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c4",
                    "write_file",
                    r#"{"path":"/w/a.txt","content":"new"}"#,
                )],
                usage: None,
            },
            read("c5"),
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("done")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        p.read_versions = VecDeque::from([[1; 7], [1; 7], [2; 7], [3; 7]]);
        p.write_outcome = WriteOutcome::Applied(Some([3; 7]));
        let mut t = Transcript::new("conv", "go");
        let budget = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 2,
        };
        drive_unmetered(&mut p, &mut t, &budget).await;
        let changed: Vec<bool> = [2, 4, 6, 10]
            .iter()
            .map(|&i| {
                let text = tool_text(&t.turns()[i]);
                let json = text
                    .split_once("\n\nsteps remaining: ")
                    .unwrap()
                    .0
                    .to_string();
                serde_json::from_str::<serde_json::Value>(&json).unwrap()["changed"]
                    .as_bool()
                    .unwrap()
            })
            .collect();
        assert_eq!(changed, vec![false, false, true, false]);
    }

    #[tokio::test]
    async fn a_change_after_the_agents_own_write_is_flagged() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "write_file", WRITE_A),
            one("c3", "read_file", READ_A),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7], [4; 7]]);
        p.write_outcome = WriteOutcome::Applied(Some([3; 7]));
        let t = run(&mut p).await;
        assert!(changed_at(&t, 6));
    }

    fn one(id: &str, name: &str, args: &str) -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call(id, name, args)],
            usage: None,
        }
    }
    fn done() -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("done")],
            tool_calls: vec![],
            usage: None,
        }
    }
    const READ_A: &str = r#"{"path":"/w/a.txt"}"#;
    const WRITE_A: &str = r#"{"path":"/w/a.txt","content":"new"}"#;
    async fn run(p: &mut Scripted) -> Transcript {
        let mut t = Transcript::new("conv", "go");
        let budget = Budget {
            max_steps: 8,
            max_tool_calls_per_step: 2,
        };
        drive_unmetered(p, &mut t, &budget).await;
        t
    }
    fn changed_at(t: &Transcript, i: usize) -> bool {
        let text = tool_text(&t.turns()[i]);
        let json = text
            .split_once("\n\nsteps remaining: ")
            .unwrap()
            .0
            .to_string();
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["changed"]
            .as_bool()
            .unwrap()
    }

    #[tokio::test]
    async fn a_write_after_a_read_sends_the_read_version_and_an_unread_write_sends_unread() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "write_file", WRITE_A),
            one("c3", "write_file", r#"{"path":"/w/b.txt","content":"new"}"#),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7]]);
        p.write_outcome = WriteOutcome::Applied(None);
        run(&mut p).await;
        assert_eq!(p.bases, vec![ReadBasis::Read([1; 7]), ReadBasis::Unread]);
    }

    #[tokio::test]
    async fn a_stale_write_tells_the_model_to_read_again_and_an_unread_one_to_read_first() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "write_file", WRITE_A),
            one("c3", "write_file", r#"{"path":"/w/b.txt","content":"new"}"#),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7]]);
        p.write_outcome = WriteOutcome::Stale;
        let t = run(&mut p).await;
        assert!(
            tool_text(&t.turns()[4]).starts_with(crate::render::NOT_WRITTEN_STALE),
            "{}",
            tool_text(&t.turns()[4])
        );
        assert!(
            tool_text(&t.turns()[6]).starts_with(crate::render::NOT_WRITTEN_UNREAD),
            "{}",
            tool_text(&t.turns()[6])
        );
    }

    #[tokio::test]
    async fn the_agents_own_write_refreshes_its_record_so_a_second_write_passes() {
        let mut p = scripted(vec![
            one("c1", "write_file", WRITE_A),
            one("c2", "write_file", WRITE_A),
            done(),
        ]);
        p.write_outcome = WriteOutcome::Applied(Some([5; 7]));
        run(&mut p).await;
        assert_eq!(p.bases, vec![ReadBasis::Unread, ReadBasis::Read([5; 7])]);
    }

    #[tokio::test]
    async fn a_write_whose_version_is_unknown_forgets_the_record() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "write_file", WRITE_A),
            one("c3", "write_file", WRITE_A),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7]]);
        p.write_outcome = WriteOutcome::Applied(None);
        run(&mut p).await;
        assert_eq!(p.bases, vec![ReadBasis::Read([1; 7]), ReadBasis::Unread]);
    }

    #[tokio::test]
    async fn the_read_after_a_stale_refusal_is_not_flagged_and_bases_the_next_write() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "write_file", WRITE_A),
            one("c3", "read_file", READ_A),
            one("c4", "write_file", WRITE_A),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7], [2; 7]]);
        p.write_outcome = WriteOutcome::Stale;
        let t = run(&mut p).await;
        assert!(!changed_at(&t, 6));
        assert_eq!(
            p.bases,
            vec![ReadBasis::Read([1; 7]), ReadBasis::Read([2; 7])]
        );
    }

    #[tokio::test]
    async fn a_ctime_only_difference_is_not_flagged_changed_and_an_mtime_one_is() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            one("c2", "read_file", READ_A),
            one("c3", "read_file", READ_A),
            done(),
        ]);
        p.read_versions = VecDeque::from([
            [1, 1, 1, 1, 1, 1, 1],
            [1, 1, 1, 1, 1, 9, 9],
            [1, 1, 1, 9, 1, 9, 9],
        ]);
        let t = run(&mut p).await;
        assert_eq!((changed_at(&t, 4), changed_at(&t, 6)), (false, true));
    }

    #[tokio::test]
    async fn a_write_that_was_not_applied_keeps_change_detection() {
        let read = |id: &str| PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call(id, "read_file", r#"{"path":"/w/a.txt"}"#)],
            usage: None,
        };
        for outcome in [WriteOutcome::NotSent, WriteOutcome::Unknown] {
            let mut p = scripted(vec![
                read("c1"),
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![],
                    tool_calls: vec![call(
                        "c2",
                        "write_file",
                        r#"{"path":"/w/a.txt","content":"new"}"#,
                    )],
                    usage: None,
                },
                read("c3"),
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![text("done")],
                    tool_calls: vec![],
                    usage: None,
                },
            ]);
            p.write_outcome = outcome.clone();
            p.read_versions = VecDeque::from([[1; 7], [2; 7]]);
            let mut t = Transcript::new("conv", "go");
            let budget = Budget {
                max_steps: 8,
                max_tool_calls_per_step: 2,
            };
            drive_unmetered(&mut p, &mut t, &budget).await;
            let text = tool_text(&t.turns()[6]);
            let json = text
                .split_once("\n\nsteps remaining: ")
                .unwrap()
                .0
                .to_string();
            let v: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(v["changed"], true, "{outcome:?}");
        }
    }

    #[tokio::test]
    async fn read_then_write_then_answer_drives_to_completion_with_the_right_transcript() {
        // Absolute paths throughout: `parse()` refuses relative ones.
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call("c1", "read_file", r#"{"path":"/w/a.txt"}"#)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call(
                    "c2",
                    "write_file",
                    r#"{"path":"/w/a.txt","content":"new"}"#,
                )],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("all done")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        let mut t = Transcript::new("conv", "edit a.txt");
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("all done"));
        assert!(out.stopped.is_none());
        assert_eq!(out.steps_used, 3);
        assert_eq!(p.reads, vec!["/w/a.txt"]);
        assert_eq!(
            p.writes,
            vec![("conv".to_string(), "/w/a.txt".to_string(), b"new".to_vec())]
        );
        assert_eq!(t.turns().len(), 6, "user, asst, tool, asst, tool, asst");
        assert!(tool_text(&t.turns()[2]).contains("\"content\":\"file body\""));
        assert!(tool_text(&t.turns()[4]).starts_with("applied"));
    }
    #[tokio::test]
    async fn each_tool_result_answers_its_own_call_id_in_call_order() {
        // Two calls in ONE step (cap 2), so the correlation is observable:
        // every other row has a single call, where answering `calls[0]` — or
        // the empty string — is indistinguishable from answering `call`.
        // cargo-mutants does not substitute call arguments, so the 0-missed
        // run does not cover this; only this row does.
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![
                    call("c1", "read_file", r#"{"path":"/w/a"}"#),
                    call("c2", "read_file", r#"{"path":"/w/b"}"#),
                ],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("both read")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        let mut t = Transcript::new("conv", "read both");
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("both read"));
        assert_eq!(p.reads, vec!["/w/a", "/w/b"], "executed in call order");
        assert_eq!(t.turns().len(), 5, "user, asst, tool c1, tool c2, asst");
        assert_eq!(
            [tool_call_id(&t.turns()[2]), tool_call_id(&t.turns()[3])],
            ["c1".to_string(), "c2".to_string()],
            "each tool turn answers ITS OWN call_id, in call order"
        );
        // Both results are rendered with the SAME live count: steps-remaining
        // is per STEP, not per call, and one step spent one step.
        for i in [2, 3] {
            assert!(
                tool_text(&t.turns()[i]).ends_with("steps remaining: 3"),
                "{i}"
            );
        }
    }
    #[tokio::test]
    async fn a_refused_read_reaches_the_model_as_unavailable_and_the_loop_continues() {
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call("c1", "read_file", r#"{"path":"/x/.ssh/id_rsa"}"#)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("I could not read that")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        p.read_outcome = ReadOutcome::Refused;
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(
            out.answer.as_ref().map(|a| a.expose()),
            Some("I could not read that")
        );
        assert!(tool_text(&t.turns()[2]).starts_with("unavailable — do not retry"));
    }
    #[tokio::test]
    async fn a_protected_call_tells_the_user_the_entry_and_the_model_only_that_it_is_protected() {
        let by = ProtectedBy {
            list: maknae_proto::HOST_SENSITIVE_LIST.into(),
            entry: "/x/.ssh/**".into(),
        };
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![
                    call("c1", "read_file", r#"{"path":"/x/.ssh/id_rsa"}"#),
                    call(
                        "c2",
                        "write_file",
                        r#"{"path":"/x/.ssh/config","content":"y"}"#,
                    ),
                ],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("ok")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        p.read_outcome = ReadOutcome::Protected(by.clone());
        p.write_outcome = WriteOutcome::Protected(by.clone());
        let mut t = Transcript::new("conv", "q");
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut t,
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(1_000_000, None).unwrap()),
            &AtomicBool::new(false),
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, LoopEvent::Protected { .. }))
                .cloned()
                .collect::<Vec<_>>(),
            vec![
                LoopEvent::Protected {
                    path: "/x/.ssh/id_rsa".into(),
                    by: by.clone(),
                },
                LoopEvent::Protected {
                    path: "/x/.ssh/config".into(),
                    by,
                },
            ]
        );
        for i in [2, 3] {
            let said = tool_text(&t.turns()[i]);
            assert!(said.starts_with(crate::render::PROTECTED), "{said}");
            assert!(!said.contains(".ssh"), "{said}");
        }
    }
    fn calls_reply(calls: Vec<ProposedToolCall>) -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: calls,
            usage: None,
        }
    }

    async fn drive_wide(p: &mut Scripted, t: &mut Transcript) -> Vec<LoopEvent> {
        let mut events = vec![];
        drive_session(
            p,
            t,
            &mut Seen::new(),
            &Budget {
                max_steps: 4,
                max_tool_calls_per_step: 1_000,
            },
            &mut Meter::new(ContextBudget::new(MAX_CONTEXT_FOR_TESTS, None).unwrap()),
            &AtomicBool::new(false),
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        events
    }

    const MAX_CONTEXT_FOR_TESTS: u64 = 1_000_000;

    #[tokio::test]
    async fn every_listing_and_stat_refusal_renders_the_same_model_text() {
        let for_list = crate::testutil::every_refusal_after_a_list_or_stat();
        let for_stat = crate::testutil::every_refusal_after_a_list_or_stat();
        let n = for_list.len();
        let mut p = scripted(vec![]);
        let mut calls = vec![];
        for (i, (l, st)) in for_list.into_iter().zip(for_stat).enumerate() {
            p.list_outcomes.push_back(crate::wire::list_outcome(l));
            p.stat_outcomes.push_back(crate::wire::stat_outcome(st));
            calls.push(call(
                &format!("l{i}"),
                "list_directory",
                r#"{"path":"/w/d"}"#,
            ));
            calls.push(call(&format!("s{i}"), "stat_path", r#"{"path":"/w/f"}"#));
        }
        p.replies = vec![Ok(calls_reply(calls)), Ok(done())].into();
        let mut t = Transcript::new("conv", "q");
        let events = drive_wide(&mut p, &mut t).await;
        let said: Vec<String> = t.turns()[2..2 + 2 * n].iter().map(tool_text).collect();
        assert_eq!(said.len(), 2 * n);
        for s in &said {
            assert_eq!(s, "unavailable — do not retry\n\nsteps remaining: 3");
        }
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, LoopEvent::Protected { .. })),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_protected_listing_or_stat_tells_the_user_and_the_model_only_that_it_is_protected() {
        let by = ProtectedBy {
            list: maknae_proto::HOST_SENSITIVE_LIST.into(),
            entry: "/x/.ssh".into(),
        };
        let mut p = scripted(vec![
            calls_reply(vec![
                call("c1", "list_directory", r#"{"path":"/x/.ssh"}"#),
                call("c2", "stat_path", r#"{"path":"/x/.ssh"}"#),
            ]),
            done(),
        ]);
        p.list_outcomes
            .push_back(ListOutcome::Protected(by.clone()));
        p.stat_outcomes
            .push_back(StatOutcome::Protected(by.clone()));
        let mut t = Transcript::new("conv", "q");
        let events = drive_wide(&mut p, &mut t).await;
        let protected: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, LoopEvent::Protected { .. }))
            .cloned()
            .collect();
        assert_eq!(
            protected,
            vec![
                LoopEvent::Protected {
                    path: "/x/.ssh".into(),
                    by: by.clone()
                },
                LoopEvent::Protected {
                    path: "/x/.ssh".into(),
                    by
                },
            ]
        );
        for i in [2, 3] {
            assert_eq!(
                tool_text(&t.turns()[i]),
                format!("{}\n\nsteps remaining: 3", crate::render::PROTECTED)
            );
        }
    }

    #[tokio::test]
    async fn a_listings_user_lines_never_reach_the_model() {
        let mut p = Diagnosing {
            inner: scripted(vec![
                calls_reply(vec![call(
                    "c1",
                    "list_directory",
                    r#"{"path":"/w/box-161","after":"a"}"#,
                )]),
                done(),
            ]),
            on_prompt: VecDeque::new(),
            on_write: "unused",
            on_read: "unused",
            on_list: vec![
                "maknae: 3 entries not released",
                "maknae: 1 entry with a non-UTF-8 name not listed",
            ],
            on_web: "unused",
            queued: vec![],
        };
        p.inner
            .list_outcomes
            .push_back(ListOutcome::Page(maknae_proto::ListGrant {
                entries: vec![
                    maknae_proto::ListEntry {
                        name: "seen-161".into(),
                        dir: false,
                    },
                    maknae_proto::ListEntry {
                        name: "sub-161".into(),
                        dir: true,
                    },
                ],
                truncated: false,
            }));
        let mut t = Transcript::new("conv", "q");
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut t,
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(MAX_CONTEXT_FOR_TESTS, None).unwrap()),
            &AtomicBool::new(false),
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert_eq!(
            p.inner.lists,
            vec![("/w/box-161".to_string(), Some("a".to_string()))]
        );
        let said = tool_text(&t.turns()[2]);
        assert_eq!(said, "\"seen-161\"\n\"sub-161\"/\n\nsteps remaining: 3");
        assert_eq!(
            events
                .iter()
                .filter_map(|e| match e {
                    LoopEvent::Diagnostic(d) => Some(d.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [
                "maknae: 3 entries not released",
                "maknae: 1 entry with a non-UTF-8 name not listed"
            ]
        );
        for leak in ["not released", "non-UTF-8", "maknae:", "3", "1 entry"] {
            assert!(
                !said
                    .replace("161", "")
                    .replace("steps remaining: 3", "")
                    .contains(leak),
                "{leak}"
            );
        }
    }

    #[tokio::test]
    async fn a_stat_reaches_the_model_as_kind_size_and_mtime() {
        let mut p = scripted(vec![
            calls_reply(vec![call("c1", "stat_path", r#"{"path":"/w/link"}"#)]),
            done(),
        ]);
        p.stat_outcomes.push_back(StatOutcome::Stat(StatView {
            size: 161,
            mtime_secs: 1_700_000_000,
            kind: maknae_proto::StatKind::Symlink,
        }));
        let mut t = Transcript::new("conv", "q");
        drive_wide(&mut p, &mut t).await;
        assert_eq!(p.stats, vec!["/w/link".to_string()]);
        assert_eq!(
            tool_text(&t.turns()[2]),
            "{\"kind\":\"symlink\",\"size\":161,\"mtime_secs\":1700000000}\n\nsteps remaining: 3"
        );
    }

    #[tokio::test]
    async fn task_agent_is_unavailable_on_a_plane_that_has_no_tasker() {
        let mut p = scripted(vec![
            calls_reply(vec![call(
                "a1",
                "task_agent",
                r#"{"agent":"jin","prompt":"sentinel-609-cli"}"#,
            )]),
            done(),
        ]);
        let mut t = Transcript::new("conv-609", "q");
        drive_wide(&mut p, &mut t).await;
        assert_eq!(
            tool_text(&t.turns()[2]),
            format!("{}\n\nsteps remaining: 3", crate::render::UNAVAILABLE)
        );
    }

    #[tokio::test]
    async fn each_mkdir_outcome_reaches_the_model_as_its_own_text() {
        let mut p = scripted(vec![
            calls_reply(vec![
                call("m1", "make_directory", r#"{"path":"/w/made-158"}"#),
                call("m2", "make_directory", r#"{"path":"/w/denied-158"}"#),
                call("m3", "make_directory", r#"{"path":"/w/lost-158"}"#),
            ]),
            done(),
        ]);
        p.mkdir_outcomes = VecDeque::from([
            MkdirOutcome::Exists,
            MkdirOutcome::Unavailable,
            MkdirOutcome::Unknown,
        ]);
        let mut t = Transcript::new("conv-158", "q");
        let events = drive_wide(&mut p, &mut t).await;
        assert_eq!(
            p.mkdirs,
            [
                ("conv-158", "/w/made-158"),
                ("conv-158", "/w/denied-158"),
                ("conv-158", "/w/lost-158")
            ]
            .map(|(c, x)| (c.to_string(), x.to_string()))
        );
        let said: Vec<String> = t.turns()[2..5].iter().map(tool_text).collect();
        assert_eq!(
            said,
            [
                crate::render::MKDIR_EXISTS,
                crate::render::UNAVAILABLE,
                crate::render::CHANGE_UNKNOWN
            ]
            .map(|s| format!("{s}\n\nsteps remaining: 3"))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, LoopEvent::Protected { .. })),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn each_delete_outcome_reaches_the_model_as_its_own_text() {
        let mut p = scripted(vec![
            calls_reply(vec![
                call("d1", "delete_path", r#"{"path":"/w/gone-158"}"#),
                call(
                    "d2",
                    "delete_path",
                    r#"{"path":"/w/tree-158","recursive":true}"#,
                ),
                call("d3", "delete_path", r#"{"path":"/w/lost-158"}"#),
            ]),
            done(),
        ]);
        p.delete_outcomes = VecDeque::from([
            DeleteOutcome::Deleted,
            DeleteOutcome::Unavailable,
            DeleteOutcome::Unknown,
        ]);
        let mut t = Transcript::new("conv-158", "q");
        let events = drive_wide(&mut p, &mut t).await;
        assert_eq!(
            p.deletes,
            [
                ("conv-158", "/w/gone-158", false),
                ("conv-158", "/w/tree-158", true),
                ("conv-158", "/w/lost-158", false)
            ]
            .map(|(c, x, r)| (c.to_string(), x.to_string(), r))
        );
        let said: Vec<String> = t.turns()[2..5].iter().map(tool_text).collect();
        assert_eq!(
            said,
            [
                crate::render::DELETED,
                crate::render::UNAVAILABLE,
                crate::render::CHANGE_UNKNOWN
            ]
            .map(|s| format!("{s}\n\nsteps remaining: 3"))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, LoopEvent::Protected { .. })),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_protected_mkdir_or_delete_tells_the_user_and_the_model_only_that_it_is_protected() {
        let by = ProtectedBy {
            list: maknae_proto::PERSONAL_SENSITIVE_LIST.into(),
            entry: "/w/mine-158".into(),
        };
        let mut p = scripted(vec![
            calls_reply(vec![
                call("m1", "make_directory", r#"{"path":"/w/mine-158"}"#),
                call("d1", "delete_path", r#"{"path":"/w/mine-158/f"}"#),
            ]),
            done(),
        ]);
        p.mkdir_outcomes
            .push_back(MkdirOutcome::Protected(by.clone()));
        p.delete_outcomes
            .push_back(DeleteOutcome::Protected(by.clone()));
        let mut t = Transcript::new("conv", "q");
        let events = drive_wide(&mut p, &mut t).await;
        let protected: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, LoopEvent::Protected { .. }))
            .cloned()
            .collect();
        assert_eq!(
            protected,
            vec![
                LoopEvent::Protected {
                    path: "/w/mine-158".into(),
                    by: by.clone()
                },
                LoopEvent::Protected {
                    path: "/w/mine-158/f".into(),
                    by
                },
            ]
        );
        for i in [2, 3] {
            assert_eq!(
                tool_text(&t.turns()[i]),
                format!("{}\n\nsteps remaining: 3", crate::render::PROTECTED)
            );
        }
    }

    #[tokio::test]
    async fn a_deleted_or_unknown_path_must_be_read_again_before_it_is_replaced() {
        let read = |id: &str, path: &str| {
            calls_reply(vec![call(
                id,
                "read_file",
                &format!(r#"{{"path":"{path}"}}"#),
            )])
        };
        let write = |id: &str, path: &str| {
            calls_reply(vec![call(
                id,
                "write_file",
                &format!(r#"{{"path":"{path}","content":"x"}}"#),
            )])
        };
        let mut p = scripted(vec![
            read("r1", "/w/a-158"),
            read("r2", "/w/t-158/b"),
            read("r3", "/w/c-158"),
            read("r4", "/w/t-1580"),
            calls_reply(vec![
                call("d1", "delete_path", r#"{"path":"/w/a-158"}"#),
                call(
                    "d2",
                    "delete_path",
                    r#"{"path":"/w/t-158","recursive":true}"#,
                ),
                call("d3", "delete_path", r#"{"path":"/w/c-158"}"#),
            ]),
            write("w1", "/w/a-158"),
            write("w2", "/w/t-158/b"),
            write("w3", "/w/c-158"),
            write("w4", "/w/t-1580"),
            done(),
        ]);
        p.read_versions = VecDeque::from([[1; 7], [2; 7], [3; 7], [4; 7]]);
        p.delete_outcomes = VecDeque::from([
            DeleteOutcome::Deleted,
            DeleteOutcome::Deleted,
            DeleteOutcome::Unknown,
        ]);
        let mut t = Transcript::new("conv", "q");
        let budget = Budget {
            max_steps: 12,
            max_tool_calls_per_step: 3,
        };
        drive_unmetered(&mut p, &mut t, &budget).await;
        assert_eq!(
            p.bases,
            vec![
                ReadBasis::Unread,
                ReadBasis::Unread,
                ReadBasis::Unread,
                ReadBasis::Read([4; 7])
            ]
        );
    }

    #[tokio::test]
    async fn a_protected_write_renders_protected() {
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call("c1", "write_file", r#"{"path":"/w/a","content":"x"}"#)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("ok")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        p.write_outcome = WriteOutcome::Protected(ProtectedBy {
            list: maknae_proto::PERSONAL_SENSITIVE_LIST.into(),
            entry: "/w/a".into(),
        });
        let mut t = Transcript::new("conv", "q");
        drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(
            tool_text(&t.turns()[2]),
            format!("{}\n\nsteps remaining: 3", crate::render::PROTECTED)
        );
    }
    #[tokio::test]
    async fn an_uncertain_write_is_attempted_exactly_once_and_an_unsent_one_is_a_tool_error() {
        for (outcome, want) in [
            (WriteOutcome::Unknown, "outcome unknown"),
            (WriteOutcome::NotSent, "tool error: write not sent"),
            (WriteOutcome::Unavailable, "unavailable — do not retry"),
        ] {
            let mut p = scripted(vec![
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![],
                    tool_calls: vec![call("c1", "write_file", r#"{"path":"/w/a","content":"x"}"#)],
                    usage: None,
                },
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![text("ok")],
                    tool_calls: vec![],
                    usage: None,
                },
            ]);
            p.write_outcome = outcome;
            let mut t = Transcript::new("conv", "q");
            drive_unmetered(&mut p, &mut t, &budget()).await;
            assert_eq!(p.writes.len(), 1, "exactly one attempt, never a retry");
            assert!(tool_text(&t.turns()[2]).starts_with(want), "{want}");
        }
    }
    #[tokio::test]
    async fn the_step_budget_stops_a_model_that_never_answers() {
        // An absolute path, so this exercises a REAL read on every step, not the BadCall arm.
        let looping = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![call("c", "read_file", r#"{"path":"/w/a"}"#)],
            usage: None,
        };
        let mut p = scripted(vec![
            looping.clone(),
            looping.clone(),
            looping.clone(),
            looping,
        ]);
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(
            &mut p,
            &mut t,
            &Budget {
                max_steps: 2,
                max_tool_calls_per_step: 2,
            },
        )
        .await;
        assert!(matches!(out.stopped, Some(StopReason::StepBudget)));
        assert_eq!(
            p.prompts, 2,
            "no third model call after the budget is spent"
        );
        // Trace: call 1 → steps_remaining 1 → Execute → ONE read. Call 2 →
        // steps_remaining 0 → Stop BEFORE executing. The last model call's tool
        // calls are never executed by construction — that is the budget.
        assert_eq!(
            p.reads.len(),
            1,
            "only the step with steps left executed its read"
        );
    }
    const REFUSED_STUB: &str = "<refused stub>";
    fn stub(id: &str) -> ProposedToolCall {
        ProposedToolCall {
            refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 74_112 }),
            ..call(id, "write_file", "")
        }
    }
    #[tokio::test]
    async fn a_refused_call_is_a_tool_error_in_its_slot_and_its_siblings_run() {
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![
                    call("c1", "write_file", r#"{"path":"/w/a","content":"x"}"#),
                    stub("c2"),
                    call("c3", "read_file", r#"{"path":"/w/b"}"#),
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
        ]);
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(
            &mut p,
            &mut t,
            &Budget {
                max_steps: 4,
                max_tool_calls_per_step: 3,
            },
        )
        .await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("done"));
        assert_eq!(p.writes.len(), 1);
        assert_eq!(p.reads, vec!["/w/b"]);
        assert_eq!(
            [2, 3, 4].map(|i| tool_call_id(&t.turns()[i])),
            ["c1".to_string(), "c2".to_string(), "c3".to_string()]
        );
        let max = maknae_proto::MAX_TOOL_CALL_ARGS_BYTES;
        assert!(tool_text(&t.turns()[3]).starts_with(&format!(
            "tool error: arguments were 74112 bytes, over the {max}-byte limit; nothing was run. A single call cannot carry more than {max} bytes; retrying the same content will be refused again."
        )));
    }
    #[tokio::test]
    async fn a_model_repeating_a_refused_call_stops_at_the_step_budget_with_nothing_run() {
        let looping = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![stub("c")],
            usage: None,
        };
        let mut p = scripted(vec![
            looping.clone(),
            looping.clone(),
            looping.clone(),
            looping,
        ]);
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(
            &mut p,
            &mut t,
            &Budget {
                max_steps: 3,
                max_tool_calls_per_step: 2,
            },
        )
        .await;
        assert!(matches!(out.stopped, Some(StopReason::StepBudget)));
        assert!(p.writes.is_empty() && p.reads.is_empty());
        let asked = t
            .turns()
            .iter()
            .filter(|x| matches!(x, Turn::Assistant { .. }))
            .count();
        let answered = t
            .turns()
            .iter()
            .filter(|x| matches!(x, Turn::Tool { .. }))
            .count();
        assert_eq!((asked, answered), (3, 2));
    }
    #[tokio::test]
    async fn a_bad_tool_call_is_answered_as_a_tool_error_with_no_plane_call() {
        // Every CallError arm, by name and by args (each is a render
        // arm in `drive`, and the T1 floor is measured on this module alone).
        for (name, bad) in [
            ("read_file", "not json"),
            ("read_file", r#"{"path":"relative.txt"}"#),
            ("read_file", r#"{"path":""}"#),
            // Non-canonical: the kernel would answer this `BadRequest` before
            // the PDP, which renders as an unappealable `unavailable`.
            // The call parser refuses it as a fixable tool error instead.
            ("read_file", r#"{"path":"/home/u/p/../q/f.txt"}"#),
            ("nope", r#"{"path":"/a"}"#),
            // codex round 1, important 1: serde's derived struct visitor
            // accepts a positional array, so these two USED to reach the
            // plane. Both legs, because the shape check is per-arm.
            ("read_file", r#"["/allowed/file"]"#),
            ("write_file", r#"["/allowed/file","SECRET-POSITIONAL"]"#),
            ("write_file", REFUSED_STUB),
        ] {
            let mut p = scripted(vec![
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![],
                    tool_calls: vec![if bad == REFUSED_STUB {
                        stub("c1")
                    } else {
                        call("c1", name, bad)
                    }],
                    usage: None,
                },
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![text("sorry")],
                    tool_calls: vec![],
                    usage: None,
                },
            ]);
            let mut t = Transcript::new("conv", "q");
            drive_unmetered(&mut p, &mut t, &budget()).await;
            assert!(p.reads.is_empty() && p.writes.is_empty(), "{name} {bad}");
            assert!(
                tool_text(&t.turns()[2]).starts_with("tool error:"),
                "{name} {bad}"
            );
        }
    }
    /// The tool-error TEXT is the whole of what the model is told, so it must
    /// name every rule that actually produces the variant. codex round 1
    /// observed that this line named the segment rules only, while
    /// `MalformedPath` is also how the call parser refuses an over-length path and
    /// a NUL-bearing one — so a model that sent a 5000-byte path was told to
    /// fix its segments. Pinned by value, on all three causes.
    #[tokio::test]
    async fn the_malformed_path_tool_error_names_every_rule_that_produces_it() {
        let over = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES));
        for bad in [
            r#"{"path":"/home/u/p/../q/f.txt"}"#.to_string(),
            r#"{"path":"/home/u/a\u0000.txt"}"#.to_string(),
            format!(r#"{{"path":"{over}"}}"#),
        ] {
            let mut p = scripted(vec![
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![],
                    tool_calls: vec![call("c1", "read_file", &bad)],
                    usage: None,
                },
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![text("sorry")],
                    tool_calls: vec![],
                    usage: None,
                },
            ]);
            let mut t = Transcript::new("conv", "q");
            drive_unmetered(&mut p, &mut t, &budget()).await;
            let got = tool_text(&t.turns()[2]);
            assert!(got.starts_with("tool error: path must be canonical: no empty, \".\" or \"..\" segments and no trailing \"/\"; at most 4096 bytes and no NUL byte"), "{got}");
        }
        // By VALUE, so a mutant substituting another number for the constant
        // is caught here too, not only at the call parser's own boundary table.
        assert_eq!(maknae_proto::MAX_MUTATION_PATH_BYTES, 4096);
    }
    #[test]
    fn a_reply_carrying_a_non_text_block_contributes_no_text_to_the_answer() {
        // `admitted_reply` refuses non-text before it reaches the loop; this
        // pins `text_of`'s behaviour if that ever loosens.
        let r = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![
                ContentBlock::Image {
                    data: "AA==".into(),
                    mime_type: "image/png".into(),
                },
                text("ok"),
            ],
            tool_calls: vec![],
            usage: None,
        };
        assert!(matches!(step(&r, 3, &budget()), Next::Answer(s) if s.expose() == "ok"));
    }
    #[tokio::test]
    async fn a_zero_step_budget_stops_before_any_model_call() {
        // The loop-top guard is structurally unreachable for max_steps >= 1
        // (`step` stops first at steps_remaining == 0); it is what keeps a
        // zero budget safe if `agent_from_section`'s 1..=64 bound were ever
        // loosened. Covered so the guard is a tested property, not dead code.
        let mut p = scripted(vec![PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("never")],
            tool_calls: vec![],
            usage: None,
        }]);
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(
            &mut p,
            &mut t,
            &Budget {
                max_steps: 0,
                max_tool_calls_per_step: 2,
            },
        )
        .await;
        assert!(matches!(out.stopped, Some(StopReason::StepBudget)));
        assert_eq!(p.prompts, 0);
    }
    #[tokio::test]
    async fn an_unavailable_read_is_rendered_as_unavailable() {
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call("c1", "read_file", r#"{"path":"/a"}"#)],
                usage: None,
            },
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![text("ok")],
                tool_calls: vec![],
                usage: None,
            },
        ]);
        p.read_outcome = ReadOutcome::Unavailable;
        let mut t = Transcript::new("conv", "q");
        drive_unmetered(&mut p, &mut t, &budget()).await;
        assert!(tool_text(&t.turns()[2]).starts_with("unavailable — do not retry"));
    }
    #[tokio::test]
    async fn every_prompt_failure_stops_with_its_own_reason() {
        for (err, want) in [
            (PlaneError::FrameTooLarge, StopReason::FrameBound),
            (PlaneError::Refused, StopReason::PromptRefused),
            (
                PlaneError::Declined {
                    code: maknae_proto::ProtoErrCode::TooLarge,
                    reason: "r".into(),
                },
                StopReason::PromptRefused,
            ),
            // Its OWN reason, never folded into `PromptRefused`: the CLI
            // prints a different line for it, because a pre-gate `BadRequest`
            // provably never reached the provider.
            (PlaneError::Malformed, StopReason::PromptMalformed),
            (
                PlaneError::ReplyUnusable(maknae_proto::ReplyDefect::TokenLimit),
                StopReason::ReplyUnusable(maknae_proto::ReplyDefect::TokenLimit),
            ),
            (PlaneError::Unavailable, StopReason::EgressUnavailable),
            (
                PlaneError::Transport("t".into()),
                StopReason::Transport("t".into()),
            ),
        ] {
            let mut p = scripted(vec![]);
            p.replies.push_back(Err(err));
            let mut t = Transcript::new("conv", "q");
            let out = drive_unmetered(&mut p, &mut t, &budget()).await;
            assert_eq!(out.stopped, Some(want));
            assert_eq!(out.steps_used, 0);
        }
    }

    fn answer() -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("done")],
            tool_calls: vec![],
            usage: None,
        }
    }

    #[tokio::test]
    async fn the_loop_stops_before_sending_a_turn_past_the_budget() {
        let mut notices = vec![];
        let mut p = scripted(vec![answer()]);
        let mut m = Meter::new(ContextBudget::new(4_676, None).unwrap());
        let mut t = Transcript::new("c", &"q".repeat(100));
        let out = drive(
            &mut p,
            &mut t,
            &budget(),
            &mut m,
            &mut |n: &Notice| notices.push(*n),
            None,
        )
        .await;
        assert_eq!(
            (out.answer.as_ref().map(|a| a.expose()), p.prompts),
            (Some("done"), 1)
        );

        let mut p = scripted(vec![answer()]);
        let mut m = Meter::new(ContextBudget::new(4_676, None).unwrap());
        let mut t = Transcript::new("c", &"q".repeat(5_000));
        let out = drive(
            &mut p,
            &mut t,
            &budget(),
            &mut m,
            &mut |n: &Notice| notices.push(*n),
            None,
        )
        .await;
        assert_eq!(out.stopped, Some(StopReason::ContextBudget));
        assert_eq!((p.prompts, out.steps_used), (0, 0));
        assert!(notices.is_empty());
    }

    #[tokio::test]
    async fn a_turn_near_the_budget_is_sent_with_a_notice() {
        let mut notices = vec![];
        let mut p = scripted(vec![answer()]);
        let mut m = Meter::new(ContextBudget::new(4_408, None).unwrap());
        let mut t = Transcript::new("c", &"q".repeat(2_700));
        let out = drive(
            &mut p,
            &mut t,
            &budget(),
            &mut m,
            &mut |n: &Notice| notices.push(*n),
            None,
        )
        .await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("done"));
        assert_eq!(
            notices,
            vec![Notice {
                percent: 99,
                tokens: 4_387,
                budget: 4_408,
                estimated: true
            }]
        );
    }

    #[tokio::test]
    async fn the_providers_usage_meters_the_next_turn() {
        let mut p = scripted(vec![
            PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![call("c1", "read_file", r#"{"path":"/w/a.txt"}"#)],
                usage: Some(maknae_proto::Usage {
                    prompt_tokens: 4_014,
                    completion_tokens: None,
                }),
            },
            answer(),
        ]);
        let mut m = Meter::new(ContextBudget::new(4_024, None).unwrap());
        let mut t = Transcript::new("c", "q");
        let out = drive(
            &mut p,
            &mut t,
            &budget(),
            &mut m,
            &mut |_: &Notice| {},
            None,
        )
        .await;
        assert_eq!(out.stopped, Some(StopReason::ContextBudget));
        assert_eq!(p.prompts, 1);
    }

    fn transcript_with_two_reasonings() -> Transcript {
        let reasoned = |id: &str, r: &str| PromptReply {
            menu_bytes: 0,
            blocks: vec![],
            tool_calls: vec![call(id, "read_file", "{}")],
            usage: None,
            reasoning: Some(maknae_proto::SecretText::from(Zeroizing::new(r.into()))),
        };
        let mut t = Transcript::new("conv", "q");
        t.push_assistant(&reasoned("c1", "first"));
        t.push_tool_result("c1", "r1");
        t.push_assistant(&reasoned("c2", "second"));
        t.push_tool_result("c2", "r2");
        t
    }

    fn reasonings(turns: &[Turn]) -> Vec<Option<String>> {
        turns
            .iter()
            .filter_map(|t| match t {
                Turn::Assistant { reasoning, .. } => {
                    Some(reasoning.as_ref().map(|r| r.expose().to_string()))
                }
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_frame_too_large_sheds_the_oldest_reasoning_and_retries() {
        let mut p = scripted(vec![]);
        p.replies.push_back(Err(PlaneError::FrameTooLarge));
        p.replies.push_back(Ok(answer()));
        let mut t = transcript_with_two_reasonings();
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(out.stopped, None);
        assert_eq!(p.prompts, 2);
        assert_eq!(
            reasonings(&p.seen[0]),
            vec![Some("first".into()), Some("second".into())]
        );
        assert_eq!(reasonings(&p.seen[1]), vec![None, Some("second".into())]);
    }

    #[tokio::test]
    async fn a_frame_too_large_with_no_reasoning_left_stops_frame_bound() {
        let mut p = scripted(vec![]);
        for _ in 0..3 {
            p.replies.push_back(Err(PlaneError::FrameTooLarge));
        }
        let mut t = transcript_with_two_reasonings();
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(out.stopped, Some(StopReason::FrameBound));
        assert_eq!(p.prompts, 3);
        assert_eq!(reasonings(&p.seen[2]), vec![None, None]);
    }

    use std::sync::atomic::{AtomicBool, Ordering};

    fn unmetered() -> Meter {
        Meter::new(ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap())
    }

    async fn session_unmetered<P: Plane>(
        p: &mut P,
        t: &mut Transcript,
        seen: &mut Seen,
        stop: &AtomicBool,
    ) -> (Outcome, Vec<LoopEvent>) {
        let mut events = vec![];
        let out = drive_session(
            p,
            t,
            seen,
            &budget(),
            &mut unmetered(),
            stop,
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        (out, events)
    }

    async fn first_tool_text(path: &str, home: Option<&str>) -> String {
        let mut p = scripted(vec![
            one("c1", "read_file", &format!(r#"{{"path":"{path}"}}"#)),
            done(),
        ]);
        let mut t = Transcript::new("c", "q");
        drive_session(
            &mut p,
            &mut t,
            &mut Seen::new(),
            &budget(),
            &mut unmetered(),
            &AtomicBool::new(false),
            &mut |_| {},
            home,
            None,
            &mut NoHook,
        )
        .await;
        tool_text(&t.turns()[2])
    }

    #[tokio::test]
    async fn the_relative_path_tool_error_teaches_the_home_form() {
        assert!(first_tool_text("notes.txt", Some("/home/u"))
            .await
            .starts_with("tool error: path must be absolute, or start with ~/ for your home\n"));
    }

    #[tokio::test]
    async fn a_missing_home_names_the_absolute_fallback() {
        assert!(first_tool_text("~/notes.txt", None).await.starts_with(
            "tool error: home-relative paths are unavailable in this session; use an absolute path\n"
        ));
    }

    #[tokio::test]
    async fn a_home_relative_read_reaches_the_plane_as_its_absolute_path() {
        let mut p = scripted(vec![
            one("c1", "read_file", r#"{"path":"~/notes.txt"}"#),
            done(),
        ]);
        drive_session(
            &mut p,
            &mut Transcript::new("c", "q"),
            &mut Seen::new(),
            &budget(),
            &mut unmetered(),
            &AtomicBool::new(false),
            &mut |_| {},
            Some("/home/u"),
            None,
            &mut NoHook,
        )
        .await;
        assert_eq!(p.reads, vec!["/home/u/notes.txt".to_string()]);
    }

    #[tokio::test]
    async fn a_set_stop_flag_ends_the_loop_before_any_prompt() {
        let mut p = scripted(vec![done()]);
        let mut t = Transcript::new("c", "q");
        let stop = AtomicBool::new(true);
        let (out, events) = session_unmetered(&mut p, &mut t, &mut Seen::new(), &stop).await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!((out.steps_used, p.prompts), (0, 0));
        assert!(events.is_empty(), "{events:?}");
    }

    struct StopOnWrite<'a> {
        inner: Scripted,
        stop: &'a AtomicBool,
    }
    impl Plane for StopOnWrite<'_> {
        async fn tool_forms(&mut self, _: &str, _: Option<&str>) -> crate::plane::ToolFormsOutcome {
            crate::plane::ToolFormsOutcome::Unavailable
        }
        async fn web_fetch(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn web_search(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn is_configured(&mut self, _: &str) -> bool {
            false
        }
        async fn configured(
            &mut self,
            _: &str,
            _: Option<&std::path::Path>,
            _: &std::sync::atomic::AtomicBool,
            _: crate::call::ConfiguredCall,
        ) -> crate::plane::ConfiguredOutcome {
            crate::plane::ConfiguredOutcome::NotAvailable
        }
        async fn open(
            &mut self,
            _: &std::path::Path,
            _: &crate::plane::OpenScope,
        ) -> Result<crate::plane::Opened, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn close(
            &mut self,
            _: &maknae_proto::ConversationId,
        ) -> Result<maknae_proto::ConversationView, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn prompt(&mut self, c: &str, t: &[Turn]) -> Result<PromptReply, PlaneError> {
            self.inner.prompt(c, t).await
        }
        async fn read(&mut self, c: &str, p: &str, page: maknae_proto::PageRequest) -> ReadOutcome {
            self.inner.read(c, p, page).await
        }
        async fn write(&mut self, c: &str, p: &str, b: &[u8], basis: ReadBasis) -> WriteOutcome {
            self.stop.store(true, Ordering::Release);
            self.inner.write(c, p, b, basis).await
        }
        async fn list(&mut self, c: &str, p: &str, after: Option<&str>) -> ListOutcome {
            self.inner.list(c, p, after).await
        }
        async fn stat(&mut self, c: &str, p: &str) -> StatOutcome {
            self.inner.stat(c, p).await
        }
        async fn mkdir(&mut self, c: &str, p: &str) -> MkdirOutcome {
            self.inner.mkdir(c, p).await
        }
        async fn delete(&mut self, c: &str, p: &str, recursive: bool) -> DeleteOutcome {
            self.inner.delete(c, p, recursive).await
        }
    }

    #[tokio::test]
    async fn a_stop_set_during_a_write_takes_effect_before_the_next_plane_call() {
        let stop = AtomicBool::new(false);
        let mut p = StopOnWrite {
            inner: scripted(vec![one("c1", "write_file", WRITE_A), done()]),
            stop: &stop,
        };
        let mut t = Transcript::new("c", "q");
        let (out, _) = session_unmetered(&mut p, &mut t, &mut Seen::new(), &stop).await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!((p.inner.prompts, p.inner.writes.len()), (1, 1));
        assert_eq!(tool_call_id(&t.turns()[2]), "c1");
        assert!(
            tool_text(&t.turns()[2]).contains("applied"),
            "{}",
            tool_text(&t.turns()[2])
        );
    }

    struct StopOnFirstPrompt<'a> {
        inner: Scripted,
        stop: &'a AtomicBool,
    }
    impl Plane for StopOnFirstPrompt<'_> {
        async fn tool_forms(&mut self, _: &str, _: Option<&str>) -> crate::plane::ToolFormsOutcome {
            crate::plane::ToolFormsOutcome::Unavailable
        }
        async fn web_fetch(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn web_search(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn is_configured(&mut self, _: &str) -> bool {
            false
        }
        async fn configured(
            &mut self,
            _: &str,
            _: Option<&std::path::Path>,
            _: &std::sync::atomic::AtomicBool,
            _: crate::call::ConfiguredCall,
        ) -> crate::plane::ConfiguredOutcome {
            crate::plane::ConfiguredOutcome::NotAvailable
        }
        async fn open(
            &mut self,
            _: &std::path::Path,
            _: &crate::plane::OpenScope,
        ) -> Result<crate::plane::Opened, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn close(
            &mut self,
            _: &maknae_proto::ConversationId,
        ) -> Result<maknae_proto::ConversationView, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn prompt(&mut self, c: &str, t: &[Turn]) -> Result<PromptReply, PlaneError> {
            self.stop.store(true, Ordering::Release);
            self.inner.prompt(c, t).await
        }
        async fn read(&mut self, c: &str, p: &str, page: maknae_proto::PageRequest) -> ReadOutcome {
            self.inner.read(c, p, page).await
        }
        async fn write(&mut self, c: &str, p: &str, b: &[u8], basis: ReadBasis) -> WriteOutcome {
            self.inner.write(c, p, b, basis).await
        }
        async fn list(&mut self, c: &str, p: &str, after: Option<&str>) -> ListOutcome {
            self.inner.list(c, p, after).await
        }
        async fn stat(&mut self, c: &str, p: &str) -> StatOutcome {
            self.inner.stat(c, p).await
        }
        async fn mkdir(&mut self, c: &str, p: &str) -> MkdirOutcome {
            self.inner.mkdir(c, p).await
        }
        async fn delete(&mut self, c: &str, p: &str, recursive: bool) -> DeleteOutcome {
            self.inner.delete(c, p, recursive).await
        }
    }

    #[tokio::test]
    async fn a_stop_during_a_too_large_prompt_is_not_retried() {
        let stop = AtomicBool::new(false);
        let mut inner = scripted(vec![done()]);
        inner.replies.push_front(Err(PlaneError::FrameTooLarge));
        let mut p = StopOnFirstPrompt { inner, stop: &stop };
        let mut t = transcript_with_two_reasonings();
        let (out, _) = session_unmetered(&mut p, &mut t, &mut Seen::new(), &stop).await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!(
            p.inner.prompts, 1,
            "the shed-and-retry must not resend after a stop"
        );
    }

    #[tokio::test]
    async fn a_stop_at_the_top_of_a_step_preempts_the_context_gate() {
        let mut p = scripted(vec![answer()]);
        let mut events = vec![];
        let out = drive_session(
            &mut p,
            &mut Transcript::new("c", &"q".repeat(1_800)),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_024, None).unwrap()),
            &AtomicBool::new(true),
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert!(events.is_empty(), "no notice after a stop: {events:?}");
    }

    #[tokio::test]
    async fn a_stop_raised_by_the_notice_sends_no_prompt() {
        let mut p = scripted(vec![answer()]);
        let stop = AtomicBool::new(false);
        let mut events = vec![];
        let out = drive_session(
            &mut p,
            &mut Transcript::new("c", &"q".repeat(1_800)),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_408, None).unwrap()),
            &stop,
            &mut |e| {
                if matches!(e, LoopEvent::Notice(_)) {
                    stop.store(true, Ordering::Release);
                }
                events.push(e)
            },
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!(p.prompts, 0, "nothing is sent after the host asked to stop");
        assert!(matches!(&events[..], [LoopEvent::Notice(_)]), "{events:?}");
    }

    #[tokio::test]
    async fn a_stop_between_calls_runs_no_further_call_and_answers_each_skipped_one() {
        let stop = AtomicBool::new(false);
        let two_writes = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![
                call("c1", "write_file", WRITE_A),
                call("c2", "write_file", r#"{"path":"/w/b.txt","content":"new"}"#),
            ],
            usage: None,
        };
        let mut p = StopOnWrite {
            inner: scripted(vec![two_writes, done()]),
            stop: &stop,
        };
        let mut t = Transcript::new("c", "q");
        let (out, _) = session_unmetered(&mut p, &mut t, &mut Seen::new(), &stop).await;
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!((p.inner.prompts, p.inner.writes.len()), (1, 1));
        assert_eq!(
            (tool_call_id(&t.turns()[2]), tool_call_id(&t.turns()[3])),
            ("c1".to_string(), "c2".to_string()),
            "every call in the step is answered, in order"
        );
        assert!(tool_text(&t.turns()[3]).starts_with("not run: the loop was stopped"));
    }

    #[tokio::test]
    async fn seen_survives_across_calls() {
        let mut p = scripted(vec![
            one("c1", "read_file", READ_A),
            done(),
            one("c2", "write_file", WRITE_A),
            done(),
        ]);
        p.read_versions = VecDeque::from([[7; 7]]);
        let mut seen = Seen::new();
        let stop = AtomicBool::new(false);
        session_unmetered(
            &mut p,
            &mut Transcript::new("c", "read it"),
            &mut seen,
            &stop,
        )
        .await;
        session_unmetered(
            &mut p,
            &mut Transcript::new("c", "write it"),
            &mut seen,
            &stop,
        )
        .await;
        assert_eq!(p.bases, vec![ReadBasis::Read([7; 7])]);
    }

    struct Diagnosing {
        inner: Scripted,
        on_prompt: VecDeque<&'static str>,
        on_write: &'static str,
        on_read: &'static str,
        on_list: Vec<&'static str>,
        on_web: &'static str,
        queued: Vec<String>,
    }
    impl Plane for Diagnosing {
        async fn tool_forms(&mut self, _: &str, _: Option<&str>) -> crate::plane::ToolFormsOutcome {
            crate::plane::ToolFormsOutcome::Unavailable
        }
        async fn web_fetch(&mut self, c: &str, url: &str, stop: &AtomicBool) -> WebOutcome {
            self.queued.push(self.on_web.into());
            self.inner.web_fetch(c, url, stop).await
        }
        async fn web_search(&mut self, c: &str, query: &str, stop: &AtomicBool) -> WebOutcome {
            self.queued.push(self.on_web.into());
            self.inner.web_search(c, query, stop).await
        }
        async fn is_configured(&mut self, _: &str) -> bool {
            false
        }
        async fn configured(
            &mut self,
            _: &str,
            _: Option<&std::path::Path>,
            _: &std::sync::atomic::AtomicBool,
            _: crate::call::ConfiguredCall,
        ) -> crate::plane::ConfiguredOutcome {
            crate::plane::ConfiguredOutcome::NotAvailable
        }
        async fn open(
            &mut self,
            _: &std::path::Path,
            _: &crate::plane::OpenScope,
        ) -> Result<crate::plane::Opened, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn close(
            &mut self,
            _: &maknae_proto::ConversationId,
        ) -> Result<maknae_proto::ConversationView, PlaneError> {
            Err(PlaneError::Unavailable)
        }
        async fn prompt(&mut self, c: &str, t: &[Turn]) -> Result<PromptReply, PlaneError> {
            if let Some(d) = self.on_prompt.pop_front() {
                self.queued.push(d.into());
            }
            self.inner.prompt(c, t).await
        }
        async fn read(&mut self, c: &str, p: &str, page: maknae_proto::PageRequest) -> ReadOutcome {
            self.queued.push(self.on_read.into());
            self.inner.read(c, p, page).await
        }
        async fn write(&mut self, c: &str, p: &str, b: &[u8], basis: ReadBasis) -> WriteOutcome {
            self.queued.push(self.on_write.into());
            self.inner.write(c, p, b, basis).await
        }
        async fn list(&mut self, c: &str, p: &str, after: Option<&str>) -> ListOutcome {
            self.queued
                .extend(self.on_list.iter().map(|l| l.to_string()));
            self.inner.list(c, p, after).await
        }
        async fn stat(&mut self, c: &str, p: &str) -> StatOutcome {
            self.inner.stat(c, p).await
        }
        async fn mkdir(&mut self, c: &str, p: &str) -> MkdirOutcome {
            self.inner.mkdir(c, p).await
        }
        async fn delete(&mut self, c: &str, p: &str, recursive: bool) -> DeleteOutcome {
            self.inner.delete(c, p, recursive).await
        }
        fn take_diagnostics(&mut self) -> Vec<String> {
            std::mem::take(&mut self.queued)
        }
    }

    #[tokio::test]
    async fn drive_renders_web_results_wrapped_untrusted() {
        let wrapped = crate::web::wrap_untrusted("h.example", "sentinel-566-page");
        let mut p = Diagnosing {
            inner: scripted(vec![
                PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![],
                    tool_calls: vec![
                        call("w1", "web_fetch", r#"{"url":"https://h.example/a"}"#),
                        call("w2", "web_search", r#"{"query":"sentinel-566-q"}"#),
                    ],
                    usage: None,
                },
                done(),
            ]),
            on_prompt: VecDeque::new(),
            on_write: "unused",
            on_read: "unused",
            on_list: vec![],
            on_web: "diag-web",
            queued: vec![],
        };
        p.inner.web_outcomes = VecDeque::from([
            WebOutcome::Text(Zeroizing::new(wrapped.clone())),
            WebOutcome::Unavailable,
        ]);
        let stop = AtomicBool::new(false);
        let mut events = vec![];
        let mut t = Transcript::new("c", "q");
        drive_session(
            &mut p,
            &mut t,
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap()),
            &stop,
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        let at = &stop as *const _ as usize;
        assert_eq!(
            p.inner.webs,
            vec![
                (
                    "fetch",
                    "c".to_string(),
                    "https://h.example/a".to_string(),
                    at
                ),
                ("search", "c".to_string(), "sentinel-566-q".to_string(), at),
            ]
        );
        let body = |i: usize| {
            tool_text(&t.turns()[i])
                .split_once("\n\nsteps remaining: ")
                .unwrap()
                .0
                .to_string()
        };
        assert_eq!(body(2), wrapped);
        assert_eq!(tool_call_id(&t.turns()[2]), "w1");
        assert_eq!(body(3), crate::render::UNAVAILABLE);
        assert_eq!(tool_call_id(&t.turns()[3]), "w2");
        let d = LoopEvent::Diagnostic("diag-web".into());
        assert_eq!(events.iter().filter(|e| **e == d).count(), 2, "{events:?}");
    }

    #[tokio::test]
    async fn diagnostics_are_emitted_right_after_the_plane_call_that_made_them() {
        let mut p = Diagnosing {
            inner: scripted(vec![
                one("c1", "read_file", READ_A),
                one("c2", "write_file", WRITE_A),
                done(),
            ]),
            on_prompt: VecDeque::from(["diag-p1", "diag-p2", "diag-p3"]),
            on_write: "diag-w",
            on_read: "diag-r",
            on_list: vec![],
            on_web: "unused",
            queued: vec![],
        };
        // The read's result pushes the meter past 80%, so the notice is
        // emitted between the read and the next prompt: the read's line must
        // come before it, not with the next prompt's.
        if let ReadOutcome::Content(page) = &mut p.inner.read_outcome {
            page.content = Zeroizing::new(vec![b'x'; 400]);
        }
        let stop = AtomicBool::new(false);
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut Transcript::new("c", "q"),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_720, None).unwrap()),
            &stop,
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        let d = |s: &str| LoopEvent::Diagnostic(s.into());
        assert!(
            matches!(&events[..], [a, b, LoopEvent::Notice(_), c, e, f]
                if *a == d("diag-p1") && *b == d("diag-r") && *c == d("diag-p2")
                    && *e == d("diag-w") && *f == d("diag-p3")),
            "{events:?}"
        );

        let big_write = format!(r#"{{"path":"/w/a.txt","content":"{}"}}"#, "x".repeat(400));
        let mut p = Diagnosing {
            inner: scripted(vec![one("c1", "write_file", &big_write), done()]),
            on_prompt: VecDeque::from(["diag-p1", "diag-p2"]),
            on_write: "diag-w",
            on_read: "unused",
            on_list: vec![],
            on_web: "unused",
            queued: vec![],
        };
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut Transcript::new("c", "q"),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_720, None).unwrap()),
            &stop,
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert!(
            matches!(&events[..], [a, b, LoopEvent::Notice(_), c]
                if *a == d("diag-p1") && *b == d("diag-w") && *c == d("diag-p2")),
            "{events:?}"
        );

        let mut p = Diagnosing {
            inner: scripted(vec![answer()]),
            on_prompt: VecDeque::from(["diag-p1"]),
            on_write: "unused",
            on_read: "unused",
            on_list: vec![],
            on_web: "unused",
            queued: vec![],
        };
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut Transcript::new("c", &"q".repeat(1_800)),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_408, None).unwrap()),
            &stop,
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert!(
            matches!(&events[..], [LoopEvent::Notice(_), LoopEvent::Diagnostic(d)] if d == "diag-p1"),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_plane_with_the_default_emits_no_diagnostics() {
        let mut p = scripted(vec![one("c1", "write_file", WRITE_A), answer()]);
        let mut events = vec![];
        drive_session(
            &mut p,
            &mut Transcript::new("c", &"q".repeat(1_700)),
            &mut Seen::new(),
            &budget(),
            &mut Meter::new(ContextBudget::new(4_408, None).unwrap()),
            &AtomicBool::new(false),
            &mut |e| events.push(e),
            None,
            None,
            &mut NoHook,
        )
        .await;
        assert!(matches!(&events[..], [LoopEvent::Notice(_)]), "{events:?}");
    }

    struct Hooked {
        after: Vec<Vec<Turn>>,
        append: Vec<&'static str>,
        stop_at: Option<usize>,
    }
    impl<P: Send> StepHook<P> for Hooked {
        async fn after_step(&mut self, _: &mut P, t: &mut Transcript) -> StepControl {
            self.after.push(t.turns().to_vec());
            if let Some(text) = self.append.pop() {
                t.push_user(text);
            }
            if self.stop_at == Some(self.after.len()) {
                return StepControl::Stop;
            }
            StepControl::Continue
        }
    }
    fn two_calls() -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![
                call("c1", "read_file", r#"{"path":"/w/a"}"#),
                call("c2", "read_file", r#"{"path":"/w/b"}"#),
            ],
            usage: None,
        }
    }
    async fn drive_hooked(p: &mut Scripted, t: &mut Transcript, hook: &mut Hooked) -> Outcome {
        drive_session(
            p,
            t,
            &mut Seen::new(),
            &budget(),
            &mut unmetered(),
            &AtomicBool::new(false),
            &mut |_| {},
            None,
            None,
            hook,
        )
        .await
    }
    fn user_text(t: &Turn) -> String {
        match t {
            Turn::User { content } => match &content[0] {
                ContentBlock::Text { text } => text.expose().to_string(),
                _ => panic!(),
            },
            _ => panic!("not a user turn: {t:?}"),
        }
    }

    #[tokio::test]
    async fn the_hook_runs_after_every_tool_turn_is_answered_and_never_after_an_answer() {
        let mut p = scripted(vec![
            two_calls(),
            one("c3", "read_file", r#"{"path":"/w/c"}"#),
            done(),
        ]);
        let mut t = Transcript::new("conv", "q");
        let mut hook = Hooked {
            after: vec![],
            append: vec![],
            stop_at: None,
        };
        let out = drive_hooked(&mut p, &mut t, &mut hook).await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("done"));
        assert_eq!(
            hook.after.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![4, 6]
        );
        assert_eq!(tool_call_id(&hook.after[0][3]), "c2");
        assert_eq!(tool_call_id(&hook.after[1][5]), "c3");
    }

    #[tokio::test]
    async fn a_follow_up_appended_mid_task_follows_the_tool_turns() {
        let mut p = scripted(vec![two_calls(), done()]);
        let mut t = Transcript::new("conv", "q");
        let mut hook = Hooked {
            after: vec![],
            append: vec!["follow-up-629-sentinel"],
            stop_at: None,
        };
        drive_hooked(&mut p, &mut t, &mut hook).await;
        let sent = &p.seen[1];
        assert_eq!(sent.len(), 5);
        assert_eq!(tool_call_id(&sent[2]), "c1");
        assert_eq!(tool_call_id(&sent[3]), "c2");
        assert_eq!(user_text(&sent[4]), "follow-up-629-sentinel");
    }

    #[tokio::test]
    async fn a_hook_stop_ends_the_run_as_stopped_before_the_next_prompt() {
        let mut p = scripted(vec![two_calls(), done()]);
        let mut t = Transcript::new("conv", "q");
        let mut hook = Hooked {
            after: vec![],
            append: vec![],
            stop_at: Some(1),
        };
        let out = drive_hooked(&mut p, &mut t, &mut hook).await;
        assert_eq!(
            out,
            Outcome {
                answer: None,
                stopped: Some(StopReason::Stopped),
                steps_used: 1
            }
        );
        assert_eq!(p.prompts, 1);
        assert_eq!(t.turns().len(), 4);
    }

    #[tokio::test]
    async fn the_no_op_hook_leaves_the_interactive_loop_as_it_was() {
        let mut p = scripted(vec![two_calls(), done()]);
        let mut t = Transcript::new("conv", "q");
        let out = drive_unmetered(&mut p, &mut t, &budget()).await;
        assert_eq!(
            out,
            Outcome {
                answer: Some(SecretText::from(Zeroizing::new("done".into()))),
                stopped: None,
                steps_used: 2
            }
        );
        assert_eq!(p.seen[1].len(), 4);
    }

    async fn drive_in(p: &mut Scripted, t: &mut Transcript, cwd: Option<&Path>) -> Outcome {
        drive_session(
            p,
            t,
            &mut Seen::new(),
            &budget(),
            &mut unmetered(),
            &AtomicBool::new(false),
            &mut |_| {},
            None,
            cwd,
            &mut NoHook,
        )
        .await
    }

    const GH_CALL: &str = r#"{"program":"gh","shape":"issue.view","slots":{"number":"7"}}"#;

    fn gh_form(shape: &str, argv: bool) -> maknae_proto::forms::FormRef {
        maknae_proto::forms::FormRef {
            entry: "gh".into(),
            program: "gh".into(),
            shape: shape.into(),
            argv,
        }
    }

    fn form_call(
        id: &str,
        name: &str,
        form: maknae_proto::forms::FormRef,
        args: &str,
    ) -> PromptReply {
        PromptReply {
            tool_calls: vec![ProposedToolCall {
                form: Some(form),
                ..call(id, name, args)
            }],
            ..one(id, name, args)
        }
    }

    #[tokio::test]
    async fn an_unoffered_name_returns_the_hint_and_the_turn_continues() {
        let mut p = scripted(vec![
            PromptReply {
                tool_calls: vec![
                    ProposedToolCall {
                        refused: Some(maknae_proto::CallRefusal::NotOffered),
                        ..call("c1", "gh__issue_list", "")
                    },
                    call("c2", "read_file", r#"{"path":"/w/b"}"#),
                ],
                ..one("c1", "x", "")
            },
            done(),
        ]);
        p.catalog = vec!["gh"];
        let mut t = Transcript::new("conv", "q");
        let out = drive_in(&mut p, &mut t, Some(Path::new("/w"))).await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("done"));
        assert_eq!(
            tool_text(&t.turns()[2]),
            format!(
                "tool error: {}\n\nsteps remaining: 3",
                maknae_proto::forms::LOAD_HINT
            )
        );
        assert_eq!(p.reads, vec!["/w/b"]);
        assert!(p.asked.is_empty() && p.configured.is_empty());
    }

    #[tokio::test]
    async fn tool_forms_reaches_the_plane_with_its_entry_and_its_answer_reaches_the_model() {
        use maknae_proto::forms::{ToolFormsAnswer, ToolFormsReply};
        let mut p = scripted(vec![
            one("c1", "tool_forms", r#"{"entry":"gh"}"#),
            one("c2", "tool_forms", "{}"),
            one("c3", "tool_forms", "{}"),
            one("c4", "tool_forms", r#"{"entry":null}"#),
            done(),
        ]);
        p.forms_outcomes = VecDeque::from([
            crate::plane::ToolFormsOutcome::Reply(ToolFormsReply {
                answer: ToolFormsAnswer::Loaded(vec!["gh__issue_list".into()]),
                menu_bytes: 9,
            }),
            crate::plane::ToolFormsOutcome::Reply(ToolFormsReply {
                answer: ToolFormsAnswer::Listed(vec!["gh: GitHub (1 form)".into()]),
                menu_bytes: 9,
            }),
        ]);
        let mut t = Transcript::new("conv", "q");
        let mut b = budget();
        b.max_steps = 6;
        drive_unmetered(&mut p, &mut t, &b).await;
        assert_eq!(
            p.forms,
            vec![
                ("conv".to_string(), Some("gh".to_string())),
                ("conv".to_string(), None),
                ("conv".to_string(), None),
            ]
        );
        assert_eq!(
            [2, 4, 6].map(|i| tool_text(&t.turns()[i])),
            [
                "offered from your next turn: gh__issue_list\n\nsteps remaining: 5".to_string(),
                "gh: GitHub (1 form)\n\nsteps remaining: 4".to_string(),
                format!("{}\n\nsteps remaining: 3", crate::render::UNAVAILABLE),
            ]
        );
        assert!(
            tool_text(&t.turns()[8]).starts_with("tool error: "),
            "{}",
            tool_text(&t.turns()[8])
        );
    }

    #[tokio::test]
    async fn a_form_call_is_routed_by_its_form_ref_and_keeps_its_name() {
        let mut p = scripted(vec![
            form_call(
                "c1",
                "gh__issue_list",
                gh_form("issue.list", false),
                r#"{"state":"open","binding":1}"#,
            ),
            form_call(
                "c2",
                "gh__argv",
                gh_form(maknae_proto::tool::ARGV_SHAPE, true),
                r#"{"argv":["issue","list"]}"#,
            ),
            form_call(
                "c3",
                "gh__argv",
                gh_form(maknae_proto::tool::ARGV_SHAPE, true),
                r#"{"argv":["x"],"binding":1}"#,
            ),
            done(),
        ]);
        p.catalog = vec!["gh"];
        p.configured_outcome = crate::testutil::status_only_exit(0);
        let mut t = Transcript::new("conv", "q");
        let mut b = budget();
        b.max_steps = 5;
        let out = drive_session(
            &mut p,
            &mut t,
            &mut Seen::new(),
            &b,
            &mut unmetered(),
            &AtomicBool::new(false),
            &mut |_| {},
            None,
            Some(Path::new("/w")),
            &mut NoHook,
        )
        .await;
        assert_eq!(out.answer.as_ref().map(|a| a.expose()), Some("done"));
        assert_eq!(p.asked, vec!["gh".to_string(); 3]);
        assert_eq!(
            p.configured_calls,
            vec![
                r#"ConfiguredCall { call_id: "c1", entry: "gh", program: "gh", form: Shape { shape: "issue.list", slots: ["state"], binding: Some(1) } }"#.to_string(),
                r#"ConfiguredCall { call_id: "c2", entry: "gh", program: "gh", form: Argv(<2 tokens>) }"#.to_string(),
            ]
        );
        assert!(
            tool_text(&t.turns()[6]).starts_with("tool error: unknown field `binding`"),
            "{}",
            tool_text(&t.turns()[6])
        );
        let names: Vec<_> = t
            .turns()
            .iter()
            .filter_map(|turn| match turn {
                Turn::Assistant { tool_calls, .. } => tool_calls.first().map(|c| c.name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(names, ["gh__issue_list", "gh__argv", "gh__argv"]);
    }

    #[tokio::test]
    async fn a_form_call_whose_entry_is_not_held_is_todays_bad_call() {
        let mut p = scripted(vec![
            form_call("c1", "gh__issue_list", gh_form("issue.list", false), "{}"),
            done(),
        ]);
        let mut t = Transcript::new("conv", "q");
        drive_in(&mut p, &mut t, Some(Path::new("/w"))).await;
        assert_eq!(p.asked, vec!["gh".to_string()]);
        assert_eq!(
            tool_text(&t.turns()[2]),
            "tool error: unknown tool gh__issue_list\n\nsteps remaining: 3"
        );
    }

    #[tokio::test]
    async fn a_loaded_menu_counts_against_the_window() {
        use maknae_proto::forms::{ToolFormsAnswer, ToolFormsReply};
        let run = |menu_bytes: u32| async move {
            let mut p = scripted(vec![one("c1", "tool_forms", r#"{"entry":"gh"}"#), done()]);
            p.forms_outcomes =
                VecDeque::from([crate::plane::ToolFormsOutcome::Reply(ToolFormsReply {
                    answer: ToolFormsAnswer::Loaded(vec!["gh__issue_list".into()]),
                    menu_bytes,
                })]);
            let mut m = Meter::new(ContextBudget::new(8_000, None).unwrap());
            let mut t = Transcript::new("c", "q");
            let out = drive(
                &mut p,
                &mut t,
                &budget(),
                &mut m,
                &mut |_: &Notice| {},
                None,
            )
            .await;
            (out.stopped, p.prompts)
        };
        assert_eq!(run(3 * 1_000).await, (None, 2));
        assert_eq!(run(3 * 5_000).await, (Some(StopReason::ContextBudget), 1));
    }

    #[tokio::test]
    async fn a_prompt_replys_menu_bytes_counts_against_the_next_turn() {
        let run = |menu_bytes: u32| async move {
            let mut p = scripted(vec![
                PromptReply {
                    menu_bytes,
                    ..one("c1", "read_file", r#"{"path":"/w/a"}"#)
                },
                done(),
            ]);
            let mut m = Meter::new(ContextBudget::new(8_000, None).unwrap());
            let mut t = Transcript::new("c", "q");
            let out = drive(
                &mut p,
                &mut t,
                &budget(),
                &mut m,
                &mut |_: &Notice| {},
                None,
            )
            .await;
            (out.stopped, p.prompts)
        };
        assert_eq!(run(3 * 1_000).await, (None, 2));
        assert_eq!(run(3 * 5_000).await, (Some(StopReason::ContextBudget), 1));
    }

    #[tokio::test]
    async fn an_unknown_tool_not_in_the_catalog_is_todays_bad_call() {
        let mut p = scripted(vec![one("c1", "sentinel-771-nope", GH_CALL), done()]);
        p.catalog = vec!["gh"];
        let mut t = Transcript::new("conv", "q");
        drive_in(&mut p, &mut t, Some(Path::new("/w"))).await;
        assert_eq!(
            tool_text(&t.turns()[2]),
            "tool error: unknown tool sentinel-771-nope\n\nsteps remaining: 3"
        );
        assert_eq!(p.asked, vec!["sentinel-771-nope".to_string()]);
        assert!(p.configured.is_empty(), "{:?}", p.configured);
    }

    #[tokio::test]
    async fn a_catalog_entry_is_forwarded_and_its_exit_status_rendered() {
        let mut p = scripted(vec![
            one("c1", "gh", GH_CALL),
            one("c2", "gh", r#"{"program":"gh"}"#),
            done(),
        ]);
        p.catalog = vec!["gh"];
        p.configured_outcome = crate::testutil::status_only_exit(3);
        let mut t = Transcript::new("conv", "q");
        let out = drive_in(&mut p, &mut t, Some(Path::new("/w"))).await;
        assert_eq!(out.stopped, None);
        assert_eq!(
            tool_text(&t.turns()[2]),
            "exit status 3; the output is withheld\n\nsteps remaining: 3"
        );
        let crate::plane::ConfiguredOutcome::Exited { meta, .. } =
            crate::testutil::status_only_exit(3)
        else {
            unreachable!()
        };
        assert!(
            matches!(&t.turns()[2], Turn::Tool { launch: Some(m), .. } if *m == meta),
            "the launch's meta rides its tool turn"
        );
        assert!(
            matches!(&t.turns()[4], Turn::Tool { launch: None, .. }),
            "a call that never launched carries none"
        );
        assert_eq!(p.configured, vec!["conv gh gh /w".to_string()]);
        assert!(
            tool_text(&t.turns()[4]).starts_with("tool error: give either argv"),
            "{}",
            tool_text(&t.turns()[4])
        );
        let mut p = scripted(vec![one("c1", "gh", GH_CALL), done()]);
        p.catalog = vec!["gh"];
        drive_in(&mut p, &mut Transcript::new("conv", "q"), None).await;
        assert_eq!(p.configured, vec!["conv gh gh -".to_string()]);
    }

    #[tokio::test]
    async fn a_refused_or_failed_launch_reads_unavailable() {
        for (got, said) in [
            (ConfiguredOutcome::NotAvailable, crate::render::UNAVAILABLE),
            (
                ConfiguredOutcome::Stopped,
                "stopped before it exited; the output is withheld",
            ),
        ] {
            let mut p = scripted(vec![one("c1", "gh", GH_CALL), done()]);
            p.catalog = vec!["gh"];
            p.configured_outcome = got.clone();
            let mut t = Transcript::new("conv", "q");
            drive_in(&mut p, &mut t, None).await;
            assert_eq!(
                tool_text(&t.turns()[2]),
                format!("{said}\n\nsteps remaining: 3"),
                "{got:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_configured_call_is_given_the_sessions_stop_flag() {
        let mut session = crate::session::Session::new(
            "conv",
            "q",
            budget(),
            ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap(),
            None,
        );
        let mut p = scripted(vec![
            calls_reply(vec![call("c1", "gh", GH_CALL), call("c2", "gh", GH_CALL)]),
            done(),
        ]);
        p.catalog = vec!["gh"];
        p.configured_outcome = ConfiguredOutcome::Stopped;
        p.stops = Some(session.handle());
        let out = session.run(&mut p, &mut |_| {}).await;
        assert_eq!(p.sessions_flag, vec![true]);
        assert_eq!(out.stopped, Some(StopReason::Stopped));
        assert_eq!((p.prompts, p.configured.len()), (1, 1));
    }
}
