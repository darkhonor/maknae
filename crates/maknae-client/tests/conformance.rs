//! Runs the shared cases in `conformance/`, as `conformance/FORMAT.md` describes, against this crate.
#![allow(clippy::disallowed_methods)]

use maknae_client::{
    Action, Answer, Body, Book, Conversation, EntryId, Escaper, Failure, Flow, Notice, Op, Sent,
    Standing,
};
use maknae_proto::{
    SecretText, TaskClose, TaskCursor, TaskId, TaskPage, TaskRef, TaskReportPage, TaskReportView,
    TaskState, TaskView,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const BLOCK: usize = 64;
const PLENTY: usize = 1 << 20;
const READS_PER_RUN: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    rule: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(deserialize_with = "nullable")]
    room: Option<usize>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    Kernel(KernelNow),
    Run { ms: u64 },
    Act(Act),
    Sends(Request),
    Fails(Fault),
    NextCollectFails(Fault),
    Seen(u32),
    Holds(Vec<Entry>),
    Includes(Vec<Entry>),
    Acknowledged(Option<u64>),
}

impl Step {
    fn checks(&self) -> bool {
        matches!(self, Step::Sends(_) | Step::Acknowledged(_))
            || matches!(self, Step::Holds(e) | Step::Includes(e) if !e.is_empty())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelNow {
    tasks: Vec<KernelTask>,
    reports: Vec<KernelReport>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct KernelTask {
    state: StateName,
    #[serde(deserialize_with = "nullable")]
    close: Option<CloseName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelReport {
    arrival: u64,
    task: u32,
    #[serde(deserialize_with = "nullable")]
    close: Option<CloseName>,
    #[serde(deserialize_with = "text")]
    text: String,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum StateName {
    Queued,
    Working,
    Reported,
    Closed,
    Held,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum CloseName {
    Stopped,
    Dropped,
    AgentGone,
    AgentLost,
    Withdrawn,
    ParentEnded,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Act {
    Submit {
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Add {
        #[serde(deserialize_with = "nullable")]
        task: Option<u32>,
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Stop {
        #[serde(deserialize_with = "nullable")]
        task: Option<u32>,
    },
    Drop {
        #[serde(deserialize_with = "nullable")]
        task: Option<u32>,
    },
    StopAll,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Submit {
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Add {
        task: u32,
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Stop {
        task: u32,
    },
    Drop {
        task: u32,
    },
    StopAll,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Fault {
    RefusedOutcomeUnknown,
    UnreachableMaybeSent,
    Unreadable,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Request {
        #[serde(deserialize_with = "nullable")]
        task: Option<u32>,
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Report {
        task: u32,
        #[serde(deserialize_with = "text")]
        text: String,
    },
    Close {
        task: u32,
        close: CloseName,
    },
    OutcomeUnknown(Said),
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Said {
    Submit,
    Add(u32),
    Stop(u32),
    Drop(u32),
    StopAll,
    Collect,
}

/// A key that may be `null` but may not be left out.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TextForm {
    Plain(String),
    Repeat(Repeat),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Repeat {
    repeat: String,
    times: usize,
}

/// A string, or `{"repeat", "times"}` for that string written `times` times over.
fn text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(match TextForm::deserialize(deserializer)? {
        TextForm::Plain(text) => text,
        TextForm::Repeat(Repeat { repeat, times }) => repeat.repeat(times),
    })
}

fn kernel_task(n: u32) -> TaskRef {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    TaskRef::from_id(&TaskId(id))
}

fn kernel_number(task: &TaskRef) -> u32 {
    let id = task.to_id().0;
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

fn close(name: CloseName) -> TaskClose {
    match name {
        CloseName::Stopped => TaskClose::Stopped,
        CloseName::Dropped => TaskClose::Dropped,
        CloseName::AgentGone => TaskClose::AgentGone,
        CloseName::AgentLost => TaskClose::AgentLost,
        CloseName::Withdrawn => TaskClose::Withdrawn,
        CloseName::ParentEnded => TaskClose::ParentEnded,
    }
}

fn close_name(close: TaskClose) -> CloseName {
    match close {
        TaskClose::Stopped => CloseName::Stopped,
        TaskClose::Dropped => CloseName::Dropped,
        TaskClose::AgentGone => CloseName::AgentGone,
        TaskClose::AgentLost => CloseName::AgentLost,
        TaskClose::Withdrawn => CloseName::Withdrawn,
        TaskClose::ParentEnded => CloseName::ParentEnded,
    }
}

fn failure(fault: Fault) -> Failure {
    match fault {
        Fault::RefusedOutcomeUnknown => Failure::Refused {
            outcome_unknown: true,
        },
        Fault::UnreachableMaybeSent => Failure::Unreachable { maybe_sent: true },
        Fault::Unreadable => Failure::Unreadable,
    }
}

/// What the kernel holds, and what the client has acknowledged to it.
#[derive(Default)]
struct Kernel {
    tasks: Vec<KernelTask>,
    reports: Vec<KernelReport>,
    acknowledged: Option<u64>,
    collect_fails: Option<Fault>,
}

impl Kernel {
    fn view(&self, n: u32, at: &str) -> TaskView {
        let row = usize::try_from(n)
            .ok()
            .and_then(|n| self.tasks.get(n.checked_sub(1)?))
            .unwrap_or_else(|| panic!("{at}: the kernel holds no task {n}"));
        TaskView {
            task: kernel_task(n),
            agent: "agent".into(),
            state: match row.state {
                StateName::Queued => TaskState::Queued,
                StateName::Working => TaskState::Working,
                StateName::Reported => TaskState::Reported,
                StateName::Closed => TaskState::Closed,
                StateName::Held => TaskState::Held,
            },
            close: row.close.map(close),
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(n.into()),
            bindings: Vec::new(),
            reach: Vec::new(),
        }
    }

    fn views(&self, after: Option<u64>, at: &str) -> Vec<TaskView> {
        (1..=u32::try_from(self.tasks.len()).unwrap())
            .filter(|n| after.is_none_or(|after| u64::from(*n) > after))
            .map(|n| self.view(n, at))
            .collect()
    }

    fn collect(&mut self, after: Option<u64>) -> Result<Answer, Failure> {
        if let Some(upto) = after {
            self.acknowledged = self.acknowledged.max(Some(upto));
            self.reports.retain(|r| r.arrival > upto);
        }
        if let Some(fault) = self.collect_fails.take() {
            return Err(failure(fault));
        }
        let entries = self.reports.iter().map(|r| TaskReportView {
            task: kernel_task(r.task),
            agent: "agent".into(),
            close: r.close.map(close),
            text: SecretText::new(r.text.as_str()),
            at_secs: 0,
            cursor: TaskCursor::from_seq(r.arrival),
        });
        Ok(Answer::Reports(TaskReportPage {
            entries: entries.collect(),
            next: None,
        }))
    }

    /// Answers every read the client asks for until it asks for nothing, or
    /// hands out a request, which is returned.
    fn serve(
        &mut self,
        book: &mut Book,
        conv: &mut Conversation,
        now: u64,
        at: &str,
    ) -> Option<Request> {
        for _ in 0..READS_PER_RUN {
            let answer = match book.next_op(now, conv)? {
                Op::Collect { after, task: None } => self.collect(after.map(|c| c.seq())),
                Op::Collect { task: Some(_), .. } => panic!("{at}: a collect that names a task"),
                Op::Poll { after } => Ok(Answer::Page(TaskPage {
                    entries: self.views(after.map(|c| c.seq()), at),
                    next: None,
                })),
                Op::ListAll => Ok(Answer::Tasks(self.views(None, at))),
                Op::Status { task } => Ok(Answer::View(self.view(kernel_number(&task), at))),
                Op::Submit { text } => {
                    let text = text.expose().into();
                    return Some(Request::Submit { text });
                }
                Op::Add { task, text, .. } => {
                    let (task, text) = (kernel_number(&task), text.expose().into());
                    return Some(Request::Add { task, text });
                }
                Op::Stop { task } => {
                    return Some(Request::Stop {
                        task: kernel_number(&task),
                    })
                }
                Op::Drop { task } => {
                    return Some(Request::Drop {
                        task: kernel_number(&task),
                    })
                }
                Op::StopAll => return Some(Request::StopAll),
            };
            book.done(answer, now, conv);
        }
        panic!("{at}: more than {READS_PER_RUN} reads without a pause")
    }
}

fn typed(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.into())
}

fn action(act: &Act) -> Action {
    match act {
        Act::Submit { text } => Action::Submit { text: typed(text) },
        Act::Add { task, text } => Action::Add {
            task: *task,
            text: typed(text),
        },
        Act::Stop { task } => Action::Stop { task: *task },
        Act::Drop { task } => Action::Drop { task: *task },
        Act::StopAll => Action::StopAll,
    }
}

struct Text(String);

impl Escaper for Text {
    fn raw(&mut self, piece: &str) -> Flow {
        self.0.push_str(piece);
        Flow::More
    }
}

fn entry_ids(conv: &Conversation) -> Vec<EntryId> {
    std::iter::successors(conv.first(), |id| conv.next(*id)).collect()
}

/// The entries the format names, oldest first; the client's other lines are not compared.
fn entries(conv: &Conversation) -> Vec<Entry> {
    let text = |id| {
        let mut text = Text(String::new());
        conv.read(id, 0, &mut text);
        text.0
    };
    let said = |sent| match sent {
        Sent::Submit => Said::Submit,
        Sent::Add(n) => Said::Add(n),
        Sent::Stop(n) => Said::Stop(n),
        Sent::Drop(n) => Said::Drop(n),
        Sent::StopAll => Said::StopAll,
        Sent::Collect => Said::Collect,
    };
    let entry = |id| match conv.body(id)? {
        Body::Request { add_to } => Some(Entry::Request {
            task: add_to,
            text: text(id),
        }),
        Body::Report { task, .. } => Some(Entry::Report {
            task,
            text: text(id),
        }),
        Body::Closed { task, close, .. } => Some(Entry::Close {
            task,
            close: close_name(close),
        }),
        Body::Notice(Notice::OutcomeUnknown(sent)) => Some(Entry::OutcomeUnknown(said(sent))),
        Body::Notice(_) | Body::Note => None,
    };
    entry_ids(conv).into_iter().filter_map(entry).collect()
}

fn run(rule: &str, case: &Case) {
    let mut book = Book::new(Standing::Enrolled, false);
    let mut conv = Conversation::new(case.room.unwrap_or(PLENTY), BLOCK);
    let mut kernel = Kernel::default();
    let (mut now, mut flight) = (0, false);
    for (index, step) in case.steps.iter().enumerate() {
        let at = format!("{rule}: {}, step {}", case.name, index + 1);
        assert!(
            !flight || matches!(step, Step::Fails(_)),
            "{at}: a request is in flight"
        );
        match step {
            Step::Kernel(KernelNow { tasks, reports }) => {
                kernel.tasks.clone_from(tasks);
                for r in reports {
                    kernel.reports.push(KernelReport {
                        text: r.text.clone(),
                        ..*r
                    });
                }
            }
            Step::Run { ms } => {
                now += ms;
                book.tick(now, &mut conv);
                if let Some(request) = kernel.serve(&mut book, &mut conv, now, &at) {
                    panic!("{at}: the client sent {request:?} in a run");
                }
            }
            Step::Act(act) => {
                book.act(action(act), now, &mut conv);
            }
            Step::Sends(want) => {
                let got = kernel.serve(&mut book, &mut conv, now, &at);
                assert_eq!(got.as_ref(), Some(want), "{at}");
                flight = true;
            }
            Step::Fails(fault) => {
                assert!(flight, "{at}: no request is in flight");
                book.done(Err(failure(*fault)), now, &mut conv);
                flight = false;
            }
            Step::NextCollectFails(fault) => {
                let pending = kernel.collect_fails.replace(*fault);
                assert!(
                    pending.is_none(),
                    "{at}: the last collect set to fail has not come"
                );
            }
            Step::Seen(n) => {
                let ids: Vec<EntryId> = entry_ids(&conv)
                    .into_iter()
                    .filter(|id| {
                        matches!(conv.body(*id), Some(Body::Report { task, .. } | Body::Closed { task, .. }) if task == *n)
                    })
                    .collect();
                for id in ids {
                    conv.seen(id, id);
                }
            }
            Step::Holds(want) => assert_eq!(&entries(&conv), want, "{at}"),
            Step::Includes(want) => {
                let got = entries(&conv);
                let mut rest = got.iter();
                assert!(
                    want.iter().all(|w| rest.any(|g| g == w)),
                    "{at}: {got:?} does not include {want:?} in order"
                );
            }
            Step::Acknowledged(want) => assert_eq!(&kernel.acknowledged, want, "{at}"),
        }
    }
    let at = format!("{rule}: {}", case.name);
    assert!(!flight, "{at}: a request is still in flight");
    assert!(
        kernel.collect_fails.is_none(),
        "{at}: no collect came to fail"
    );
}

/// Serde reads a struct from an array and a fieldless variant from `{"name": null}`,
/// so only these keys may hold an array or a null.
fn shaped(value: &Value, key: &str) -> bool {
    match value {
        Value::Array(items) => {
            matches!(
                key,
                "cases" | "steps" | "tasks" | "reports" | "holds" | "includes"
            ) && items.iter().all(|item| shaped(item, ""))
        }
        Value::Object(fields) => fields.iter().all(|(k, v)| shaped(v, k)),
        Value::Null => matches!(key, "room" | "task" | "close" | "acknowledged"),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

fn parse(rule: &str, json: &str) -> Result<File, String> {
    let why = |e: serde_json::Error| format!("{rule}: {e}");
    if !shaped(&serde_json::from_str(json).map_err(why)?, "") {
        return Err(format!("{rule}: an array or a null where neither belongs"));
    }
    let file: File = serde_json::from_str(json).map_err(why)?;
    if file.rule != rule {
        return Err(format!("{rule}: the file's rule is {}", file.rule));
    }
    if file.cases.is_empty() {
        return Err(format!("{rule}: no cases"));
    }
    let mut names = BTreeSet::new();
    for case in &file.cases {
        let at = format!("{rule}: {}", case.name);
        if !names.insert(case.name.as_str()) {
            return Err(format!("{at}: a second case of this name"));
        }
        if case.steps.is_empty() {
            return Err(format!("{at}: no steps"));
        }
        if !case.steps.iter().any(Step::checks) {
            return Err(format!("{at}: checks nothing"));
        }
        if case.room.is_some() && case.steps.iter().any(|s| matches!(s, Step::Holds(_))) {
            return Err(format!("{at}: holds in a case with a room"));
        }
        well_formed(case).map_err(|why| format!("{at}: {why}"))?;
    }
    Ok(file)
}

fn well_formed(case: &Case) -> Result<(), &'static str> {
    let (mut arrived, mut pending) = (0, false);
    for step in &case.steps {
        match step {
            Step::Kernel(KernelNow { tasks, reports }) => {
                for r in reports {
                    if r.arrival <= arrived {
                        return Err("an arrival number that is 0 or not new");
                    }
                    arrived = r.arrival;
                    let task = usize::try_from(r.task)
                        .ok()
                        .and_then(|n| tasks.get(n.checked_sub(1)?))
                        .ok_or("a report for a task its kernel step does not hold")?;
                    if r.close.is_some() && r.close != task.close {
                        return Err("a report whose close is not its task's");
                    }
                }
            }
            Step::NextCollectFails(_) if pending => {
                return Err("a second next_collect_fails before a run");
            }
            Step::NextCollectFails(_) => pending = true,
            Step::Run { .. } => pending = false,
            _ => {}
        }
    }
    Ok(())
}

/// Every file in `dir`, which must be exactly `FORMAT.md` and one `<rule>.json` for each of `rules`.
fn load(dir: &Path, rules: &[&str]) -> Result<Vec<File>, String> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(io)? {
        found.push(
            entry
                .map_err(io)?
                .file_name()
                .to_string_lossy()
                .into_owned(),
        );
    }
    found.sort();
    let mut named: Vec<String> = rules.iter().map(|rule| format!("{rule}.json")).collect();
    named.push("FORMAT.md".into());
    named.sort();
    if found != named {
        return Err(format!(
            "the directory holds {found:?}; the tests name {named:?}"
        ));
    }
    rules
        .iter()
        .map(|rule| {
            let json = std::fs::read_to_string(dir.join(format!("{rule}.json"))).map_err(io)?;
            parse(rule, &json)
        })
        .collect()
}

fn run_file(rule: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance");
    let files = load(&dir, RULES).unwrap_or_else(|e| panic!("{e}"));
    let file = files.iter().find(|file| file.rule == rule);
    for case in &file.expect("load returns a file for each rule").cases {
        run(rule, case);
    }
}

macro_rules! rules {
    ($($test:ident: $rule:literal,)*) => {
        const RULES: &[&str] = &[$($rule),*];
        $(
            #[test]
            fn $test() {
                run_file($rule);
            }
        )*
    };
}

rules! {
    unknown_outcome_not_resent: "unknown-outcome-not-resent",
    close_from_the_kernels_field: "close-from-the-kernels-field",
    unread_reports_are_kept: "unread-reports-are-kept",
    hostile_text_stays_untrusted: "hostile-text-stays-untrusted",
}

fn inline(cases: &str) -> String {
    format!(r#"{{"rule":"inline","cases":[{cases}]}}"#)
}

fn case(name: &str, steps: &str) -> String {
    format!(r#"{{"name":"{name}","room":null,"steps":[{steps}]}}"#)
}

#[test]
fn the_runner_refuses_what_it_does_not_know() {
    let check = r#"{"acknowledged":null}"#;
    let good = inline(&case("a", check));
    assert!(parse("inline", &good).is_ok());

    let refused = |json: &str, why: &str| match parse("inline", json) {
        Ok(_) => panic!("accepted {json}"),
        Err(e) => assert!(e.contains(why), "{e}"),
    };
    let with = |steps: &str| inline(&case("a", &format!("{steps},{check}")));
    refused(&with(r#"{"sleep":{"ms":1}}"#), "unknown variant `sleep`");
    refused(
        &with(r#"{"run":{"ms":1,"jitter":2}}"#),
        "unknown field `jitter`",
    );
    refused(
        &good.replace(r#""room""#, r#""block":64,"room""#),
        "unknown field `block`",
    );
    refused(&with(r#"{"run":{}}"#), "missing field `ms`");
    refused(&with(r#"{"act":{"stop":{}}}"#), "missing field `task`");
    refused(&good.replace(r#""room":null,"#, ""), "missing field `room`");
    refused(&with(r#"{"run":{"ms":1,"ms":2}}"#), "duplicate field `ms`");
    refused(
        &good.replace(r#""rule""#, r#""rule":"inline","rule""#),
        "duplicate field `rule`",
    );
    refused(&with(r#"{"run":{"ms":1},"seen":1}"#), "expected value");
    refused(&with(r#"{"run":[1]}"#), "an array or a null");
    refused(
        &with(r#"{"kernel":{"tasks":[["working",null]],"reports":[]}}"#),
        "an array or a null",
    );
    refused(&with(r#"{"act":{"stop_all":null}}"#), "an array or a null");
    refused(
        &with(r#"{"fails":{"unreadable":null}}"#),
        "an array or a null",
    );
    refused(&with(r#"{"seen":null}"#), "an array or a null");
    refused(&inline(""), "no cases");
    refused(&inline(&case("a", "")), "a: no steps");
    refused(
        &inline(&case("a", r#"{"run":{"ms":1}}"#)),
        "a: checks nothing",
    );
    refused(
        &inline(&format!("{},{}", case("a", check), case("a", check))),
        "a: a second case",
    );
    refused(
        &with(r#"{"holds":[]}"#).replace(r#""room":null"#, r#""room":4096"#),
        "a: holds in a case with a room",
    );
    refused(&inline(&case("a", r#"{"holds":[]}"#)), "a: checks nothing");
    refused(
        &inline(&case("a", r#"{"includes":[]}"#)),
        "a: checks nothing",
    );
    refused(
        &with(r#"{"act":{"submit":{"text":{"repeat":"a","times":2,"x":1}}}}"#),
        "did not match any variant",
    );
    let kernel = |reports: &str| {
        with(&format!(
            r#"{{"kernel":{{"tasks":[{{"state":"closed","close":"stopped"}}],"reports":[{reports}]}}}}"#
        ))
    };
    let report = |arrival: u32, task: u32, close: &str| {
        format!(r#"{{"arrival":{arrival},"task":{task},"close":{close},"text":""}}"#)
    };
    assert!(parse("inline", &kernel(&report(1, 1, r#""stopped""#))).is_ok());
    refused(&kernel(&report(0, 1, r#""stopped""#)), "0 or not new");
    let twice = format!("{},{}", report(2, 1, "null"), report(2, 1, "null"));
    refused(&kernel(&twice), "0 or not new");
    refused(
        &kernel(&report(1, 2, "null")),
        "a task its kernel step does not hold",
    );
    refused(
        &kernel(&report(1, 1, r#""dropped""#)),
        "close is not its task's",
    );
    let fails = r#"{"next_collect_fails":"unreadable"}"#;
    assert!(parse(
        "inline",
        &with(&format!(r#"{fails},{{"run":{{"ms":1}}}},{fails}"#))
    )
    .is_ok());
    refused(
        &with(&format!("{fails},{fails}")),
        "a second next_collect_fails",
    );
    refused(
        &good.replace(r#""inline""#, r#""other""#),
        "the file's rule is other",
    );

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-refusals");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let held = |why: &str| match load(&dir, &["inline"]) {
        Ok(_) => panic!("loaded a directory that should fail: {why}"),
        Err(e) => assert!(e.contains(why), "{e}"),
    };
    std::fs::write(dir.join("inline.json"), &good).unwrap();
    held(r#"holds ["inline.json"]"#);
    std::fs::write(dir.join("FORMAT.md"), "").unwrap();
    assert!(load(&dir, &["inline"]).is_ok());
    std::fs::write(dir.join("extra.json"), &good).unwrap();
    held(r#"holds ["FORMAT.md", "extra.json", "inline.json"]"#);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_repeated_text_is_written_out_in_full() {
    let steps = r#"{"act":{"submit":{"text":{"repeat":"ab","times":3}}}},{"acknowledged":null}"#;
    let file = parse("inline", &inline(&case("a", steps))).unwrap();
    let Step::Act(Act::Submit { text }) = &file.cases[0].steps[0] else {
        panic!("not a submit");
    };
    assert_eq!(text, "ababab");
}
