//! Runs the shared cases in `conformance/` against this crate. The session clock starts at 0.
#![allow(clippy::disallowed_methods)]

use maknae_client::{
    Action, Answer, Body, Book, Cause, Conversation, Entered, EntryId, Escaper, Failure, Flow,
    Link, Notice, Op, Sent, Standing,
};
use maknae_proto::{
    SecretText, TaskClose, TaskCursor, TaskId, TaskPage, TaskRef, TaskReportPage, TaskReportView,
    TaskState, TaskView,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    rule: String,
    standing: StandingName,
    announce: bool,
    cap: usize,
    block: usize,
    steps: Vec<Step>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum StandingName {
    Enrolled,
    Contained,
    Withdrawn,
    Removed,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    Act(Act),
    Enter {
        line: String,
        entered: EnteredName,
    },
    Leave {
        entered: EnteredName,
    },
    /// Positions in the entries as they now stand, the oldest held being 1.
    Seen {
        first_entry: usize,
        last_entry: usize,
    },
    Tick {
        ms: u64,
    },
    Op(OpName),
    Answer(Reply),
    Fail(Fault),
    SignedOut,
    Expect(Expected),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Act {
    Submit {
        text: String,
    },
    Add {
        #[serde(deserialize_with = "nullable")]
        task: Option<u32>,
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

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum EnteredName {
    Stay,
    Leave,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum OpName {
    #[serde(rename = "none")]
    Nothing,
    Collect {
        #[serde(deserialize_with = "nullable")]
        after: Option<u64>,
    },
    Poll {
        #[serde(deserialize_with = "nullable")]
        after: Option<u64>,
    },
    ListAll,
    Submit {
        text: String,
    },
    Add {
        kernel_task: u8,
        text: String,
    },
    Stop {
        kernel_task: u8,
    },
    Drop {
        kernel_task: u8,
    },
    StopAll,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Reports {
        entries: Vec<ReportRow>,
        #[serde(deserialize_with = "nullable")]
        next: Option<u64>,
    },
    Page {
        entries: Vec<ViewRow>,
        #[serde(deserialize_with = "nullable")]
        next: Option<u64>,
    },
    Tasks(Vec<ViewRow>),
}

/// A report or a close as the kernel sends it; `cursor` is its arrival order.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRow {
    kernel_task: u8,
    cursor: u64,
    #[serde(deserialize_with = "nullable")]
    close: Option<CloseName>,
    text: String,
}

/// A task as the kernel lists it; `cursor` is its submission order.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewRow {
    kernel_task: u8,
    cursor: u64,
    state: StateName,
    #[serde(deserialize_with = "nullable")]
    close: Option<CloseName>,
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
enum Fault {
    Refused { outcome_unknown: bool },
    Unreachable { maybe_sent: bool },
    Unreadable,
}

/// Every entry the conversation holds, oldest first, and the session's counts.
#[derive(Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Expected {
    entries: Vec<Shown>,
    not_taken: usize,
    unsent: usize,
    unanswered: usize,
    reports_waiting: usize,
    link: LinkName,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Shown {
    body: BodyName,
    text: String,
    seen: bool,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum BodyName {
    Request {
        #[serde(deserialize_with = "nullable")]
        add_to: Option<u32>,
    },
    Report {
        task: u32,
        away: bool,
    },
    Closed {
        task: u32,
        away: bool,
        close: CloseName,
    },
    Notice(NoticeName),
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum NoticeName {
    OutcomeUnknown { sent: SentName },
    NotSent { sent: SentName, cause: CauseName },
    Unanswered { count: u32 },
    SignedOut,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SentName {
    Submit,
    Add { task: u32 },
    Stop { task: u32 },
    Drop { task: u32 },
    StopAll,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum CauseName {
    Unreachable,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum LinkName {
    Connecting,
    Connected,
    Unreachable,
    Unreadable,
    Unauthenticated,
    Clock,
}

/// A key that may be `null` but may not be left out.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

fn kernel_task(n: u8) -> TaskRef {
    TaskRef::from_id(&TaskId([n; 16]))
}

fn kernel_number(task: &TaskRef) -> u8 {
    task.to_id().0[0]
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

fn view(row: &ViewRow) -> TaskView {
    TaskView {
        task: kernel_task(row.kernel_task),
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
        cursor: TaskCursor::from_seq(row.cursor),
        bindings: Vec::new(),
        reach: Vec::new(),
    }
}

fn report(row: &ReportRow) -> TaskReportView {
    TaskReportView {
        task: kernel_task(row.kernel_task),
        agent: "agent".into(),
        close: row.close.map(close),
        text: SecretText::new(row.text.as_str()),
        at_secs: 0,
        cursor: TaskCursor::from_seq(row.cursor),
    }
}

fn answer(reply: &Reply) -> Answer {
    match reply {
        Reply::Reports { entries, next } => Answer::Reports(TaskReportPage {
            entries: entries.iter().map(report).collect(),
            next: next.map(TaskCursor::from_seq),
        }),
        Reply::Page { entries, next } => Answer::Page(TaskPage {
            entries: entries.iter().map(view).collect(),
            next: next.map(TaskCursor::from_seq),
        }),
        Reply::Tasks(entries) => Answer::Tasks(entries.iter().map(view).collect()),
    }
}

fn failure(fault: &Fault) -> Failure {
    match *fault {
        Fault::Refused { outcome_unknown } => Failure::Refused { outcome_unknown },
        Fault::Unreachable { maybe_sent } => Failure::Unreachable { maybe_sent },
        Fault::Unreadable => Failure::Unreadable,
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

fn entered_name(entered: Entered) -> EnteredName {
    match entered {
        Entered::Stay => EnteredName::Stay,
        Entered::Leave => EnteredName::Leave,
    }
}

fn op_name(op: Option<Op>, at: &str) -> OpName {
    let Some(op) = op else {
        return OpName::Nothing;
    };
    match op {
        Op::Collect { after } => OpName::Collect {
            after: after.map(|c| c.seq()),
        },
        Op::Poll { after } => OpName::Poll {
            after: after.map(|c| c.seq()),
        },
        Op::ListAll => OpName::ListAll,
        Op::Submit { text } => OpName::Submit {
            text: text.expose().into(),
        },
        Op::Add { task, text, .. } => OpName::Add {
            kernel_task: kernel_number(&task),
            text: text.expose().into(),
        },
        Op::Stop { task } => OpName::Stop {
            kernel_task: kernel_number(&task),
        },
        Op::Drop { task } => OpName::Drop {
            kernel_task: kernel_number(&task),
        },
        Op::StopAll => OpName::StopAll,
        Op::Status { .. } => panic!("{at}: the format has no name for {op:?}"),
    }
}

fn sent_name(sent: Sent, at: &str) -> SentName {
    match sent {
        Sent::Submit => SentName::Submit,
        Sent::Add(task) => SentName::Add { task },
        Sent::Stop(task) => SentName::Stop { task },
        Sent::Drop(task) => SentName::Drop { task },
        Sent::StopAll => SentName::StopAll,
        Sent::Collect => panic!("{at}: the format has no name for {sent:?}"),
    }
}

fn notice_name(notice: &Notice, at: &str) -> NoticeName {
    match notice {
        Notice::OutcomeUnknown(sent) => NoticeName::OutcomeUnknown {
            sent: sent_name(*sent, at),
        },
        Notice::NotSent {
            sent,
            cause: Cause::Unreachable,
        } => NoticeName::NotSent {
            sent: sent_name(*sent, at),
            cause: CauseName::Unreachable,
        },
        Notice::Unanswered(count) => NoticeName::Unanswered { count: *count },
        Notice::SignedOut => NoticeName::SignedOut,
        other => panic!("{at}: the format has no name for the notice {other:?}"),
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

fn shown(conv: &Conversation, id: EntryId, at: &str) -> Shown {
    let body = match conv.body(id).expect("a listed entry has a body") {
        Body::Request { add_to } => BodyName::Request { add_to },
        Body::Report { task, away } => BodyName::Report { task, away },
        Body::Closed { task, away, close } => BodyName::Closed {
            task,
            away,
            close: close_name(close),
        },
        Body::Notice(notice) => BodyName::Notice(notice_name(&notice, at)),
        Body::Note => panic!("{at}: the core wrote a note, which only a front end does"),
    };
    let mut text = Text(String::new());
    conv.read(id, 0, &mut text);
    Shown {
        body,
        text: text.0,
        seen: conv.is_seen(id) == Some(true),
    }
}

fn observed(book: &Book, conv: &Conversation, at: &str) -> Expected {
    Expected {
        entries: entry_ids(conv)
            .into_iter()
            .map(|id| shown(conv, id, at))
            .collect(),
        not_taken: book.not_taken(),
        unsent: book.unsent(),
        unanswered: book.unanswered(),
        reports_waiting: book.reports_waiting(),
        link: match book.link() {
            Link::Connecting => LinkName::Connecting,
            Link::Connected => LinkName::Connected,
            Link::Unreachable => LinkName::Unreachable,
            Link::Unreadable => LinkName::Unreadable,
            Link::Unauthenticated => LinkName::Unauthenticated,
            Link::Clock => LinkName::Clock,
        },
    }
}

fn run(case: &Case) {
    let standing = match case.standing {
        StandingName::Enrolled => Standing::Enrolled,
        StandingName::Contained => Standing::Contained,
        StandingName::Withdrawn => Standing::Withdrawn,
        StandingName::Removed => Standing::Removed,
    };
    let mut book = Book::new(standing, case.announce);
    let mut conv = Conversation::new(case.cap, case.block);
    let mut now = 0;
    for (index, step) in case.steps.iter().enumerate() {
        let at = format!("{}, step {}", case.rule, index + 1);
        match step {
            Step::Act(act) => {
                let entered = book.act(action(act), now, &mut conv);
                assert_eq!(entered, Entered::Stay, "{at}");
            }
            Step::Enter { line, entered } => {
                let got = book.enter(typed(line), now, &mut conv);
                assert_eq!(entered_name(got), *entered, "{at}");
            }
            Step::Leave { entered } => {
                assert_eq!(entered_name(book.leave(&mut conv)), *entered, "{at}");
            }
            Step::Seen {
                first_entry,
                last_entry,
            } => {
                let ids = entry_ids(&conv);
                assert!(
                    (1..=*last_entry).contains(first_entry) && *last_entry <= ids.len(),
                    "{at}: no entries {first_entry} to {last_entry} among {}",
                    ids.len()
                );
                conv.seen(ids[first_entry - 1], ids[last_entry - 1]);
            }
            Step::Tick { ms } => {
                now += ms;
                book.tick(now, &mut conv);
            }
            Step::Op(want) => {
                let got = op_name(book.next_op(now, &conv), &at);
                assert_eq!(&got, want, "{at}: the next operation");
            }
            Step::Answer(reply) => {
                assert!(book.in_flight(), "{at}: no operation is waiting");
                book.done(Ok(answer(reply)), now, &mut conv);
            }
            Step::Fail(fault) => {
                assert!(book.in_flight(), "{at}: no operation is waiting");
                book.done(Err(failure(fault)), now, &mut conv);
            }
            Step::SignedOut => book.signed_out(&mut conv),
            Step::Expect(want) => assert_eq!(&observed(&book, &conv, &at), want, "{at}"),
        }
    }
}

/// Serde also reads an object's fields from an array in order, so only these keys may hold one.
fn arrays_are_lists(value: &Value, key: &str) -> bool {
    match value {
        Value::Array(items) => {
            matches!(key, "steps" | "entries" | "tasks")
                && items.iter().all(|item| arrays_are_lists(item, ""))
        }
        Value::Object(fields) => fields.iter().all(|(k, v)| arrays_are_lists(v, k)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

fn parse(rule: &str, json: &str) -> Result<Case, String> {
    let why = |e: serde_json::Error| format!("{rule}: {e}");
    if !arrays_are_lists(&serde_json::from_str(json).map_err(why)?, "") {
        return Err(format!("{rule}: an array where an object belongs"));
    }
    let case: Case = serde_json::from_str(json).map_err(why)?;
    if case.rule != rule {
        return Err(format!("{rule}: the file's rule is {}", case.rule));
    }
    if case.steps.is_empty() {
        return Err(format!("{rule}: no steps"));
    }
    Ok(case)
}

/// Every file in `dir`, which must be exactly one `<rule>.json` for each of `rules`.
fn load(dir: &Path, rules: &[&str]) -> Result<Vec<Case>, String> {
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
    let cases = load(&dir, RULES).unwrap_or_else(|e| panic!("{e}"));
    let case = cases.iter().find(|case| case.rule == rule);
    run(case.expect("load returns a case for each rule"));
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

fn inline(steps: &str) -> String {
    format!(
        r#"{{"rule":"inline","standing":"enrolled","announce":false,"cap":1048576,"block":4096,"steps":[{steps}]}}"#
    )
}

const OPENING: &str = r#"
    {"op":{"collect":{"after":null}}},
    {"answer":{"reports":{"entries":[],"next":null}}},
    {"op":"list_all"},
    {"answer":{"tasks":[]}}"#;

#[test]
fn the_runner_refuses_what_it_does_not_know() {
    let tick = r#"{"tick":{"ms":1}}"#;
    assert!(parse("inline", &inline(tick)).is_ok());

    let refused = |json: &str, why: &str| match parse("inline", json) {
        Ok(_) => panic!("accepted {json}"),
        Err(e) => assert!(e.contains(why), "{e}"),
    };
    refused(&inline(r#"{"sleep":{"ms":1}}"#), "unknown variant `sleep`");
    refused(
        &inline(r#"{"tick":{"ms":1,"jitter":2}}"#),
        "unknown field `jitter`",
    );
    refused(
        &inline(tick).replace(r#""announce""#, r#""mode":1,"announce""#),
        "unknown field `mode`",
    );
    refused(&inline(r#"{"op":{"collect":{}}}"#), "missing field `after`");
    refused(&inline(r#"{"act":{"stop":{}}}"#), "missing field `task`");
    refused(
        &inline(tick).replace(r#""announce":false,"#, ""),
        "missing field `announce`",
    );
    refused(&inline(r#"{"tick":{"ms":1},"leave":{}}"#), "expected value");
    refused(
        &inline(r#"{"tick":[1]}"#),
        "an array where an object belongs",
    );
    refused(
        &inline(r#"{"answer":{"tasks":[[71,1,"working",null]]}}"#),
        "an array where an object belongs",
    );
    refused(&inline(""), "no steps");
    refused(
        &inline(tick).replace(r#""inline""#, r#""other""#),
        "the file's rule is other",
    );

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-refusals");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let held = |why: &str| match load(&dir, &["inline"]) {
        Ok(_) => panic!("loaded a directory that should fail: {why}"),
        Err(e) => assert!(e.contains(why), "{e}"),
    };
    held("holds []");
    std::fs::write(dir.join("inline.json"), inline(tick)).unwrap();
    assert!(load(&dir, &["inline"]).is_ok());
    std::fs::write(dir.join("extra.json"), inline(tick)).unwrap();
    held(r#"holds ["extra.json", "inline.json"]"#);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_runner_drives_enter_leave_and_sign_out() {
    let steps = format!(
        r#"{OPENING},
        {{"enter":{{"line":"tidy","entered":"stay"}}}},
        {{"leave":{{"entered":"stay"}}}},
        {{"enter":{{"line":"/bye","entered":"leave"}}}},
        "signed_out",
        {{"op":"none"}},
        {{"expect":{{"entries":[
            {{"body":{{"request":{{"add_to":null}}}},"text":"tidy","seen":false}},
            {{"body":{{"notice":{{"unanswered":{{"count":1}}}}}},"text":"","seen":false}},
            {{"body":{{"notice":"signed_out"}},"text":"","seen":false}}
        ],"not_taken":0,"unsent":1,"unanswered":0,"reports_waiting":0,"link":"connected"}}}}"#
    );
    run(&parse("inline", &inline(&steps)).unwrap());
}

#[test]
#[should_panic(expected = "no operation is waiting")]
fn an_answer_that_no_operation_waits_for_fails_the_case() {
    let steps = format!(r#"{OPENING},{{"answer":{{"tasks":[]}}}}"#);
    run(&parse("inline", &inline(&steps)).unwrap());
}

#[test]
#[should_panic(expected = "no entries 1 to 1 among 0")]
fn seeing_an_entry_that_is_not_there_fails_the_case() {
    let steps = r#"{"seen":{"first_entry":1,"last_entry":1}}"#;
    run(&parse("inline", &inline(steps)).unwrap());
}
