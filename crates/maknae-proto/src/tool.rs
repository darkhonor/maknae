//! The one tool verb (#770): a tool call as an entry, a shape and typed slots.
use crate::frame::FrameClass;
use crate::{
    Ask, BindingRequest, ForgeTokens, Labels, PageRequest, SecretText, TaskSubmission, Verb,
    WriteMode, TASK_SCHEMA, TASK_VERSION,
};
use serde::{de, Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_SHAPE: &str = "default";

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub entry: String,
    pub shape: String,
    #[serde(deserialize_with = "unique_slots")]
    pub slots: BTreeMap<String, SlotValue>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SlotValue {
    Text(String),
    Secret(SecretText),
    Integer(u64),
    Bool(bool),
    Mode(WriteMode),
    Components(Vec<String>),
    Bindings(#[serde(deserialize_with = "crate::task::bounded_requests")] Vec<BindingRequest>),
}

fn unique_slots<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, SlotValue>, D::Error> {
    struct Unique;
    impl<'de> de::Visitor<'de> for Unique {
        type Value = BTreeMap<String, SlotValue>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of slot names to slot values")
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut slots = BTreeMap::new();
            while let Some((name, value)) = map.next_entry::<String, SlotValue>()? {
                if slots.insert(name, value).is_some() {
                    return Err(de::Error::custom("duplicate slot"));
                }
            }
            Ok(slots)
        }
    }
    d.deserialize_map(Unique)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelTool {
    ReadFile,
    WriteFile,
    ListDirectory,
    StatPath,
    MakeDirectory,
    DeletePath,
    TaskAgent,
}

impl KernelTool {
    pub const ALL: [KernelTool; 7] = [
        KernelTool::ReadFile,
        KernelTool::WriteFile,
        KernelTool::ListDirectory,
        KernelTool::StatPath,
        KernelTool::MakeDirectory,
        KernelTool::DeletePath,
        KernelTool::TaskAgent,
    ];

    pub fn from_entry(entry: &str) -> Option<KernelTool> {
        Self::ALL
            .into_iter()
            .find(|tool| tool.signature().entry == entry)
    }

    pub fn signature(self) -> &'static Signature {
        match self {
            KernelTool::ReadFile => &READ_FILE,
            KernelTool::WriteFile => &WRITE_FILE,
            KernelTool::ListDirectory => &LIST_DIRECTORY,
            KernelTool::StatPath => &STAT_PATH,
            KernelTool::MakeDirectory => &MAKE_DIRECTORY,
            KernelTool::DeletePath => &DELETE_PATH,
            KernelTool::TaskAgent => &TASK_AGENT,
        }
    }
}

#[derive(Debug)]
pub struct Signature {
    pub entry: &'static str,
    pub shape: &'static str,
    pub description: &'static str,
    pub slots: &'static [Slot],
    pub model_fields: &'static [&'static str],
    pub class: FrameClass,
    pub takes_conversation: bool,
}

impl Signature {
    fn slot(&self, name: &str) -> Option<&Slot> {
        self.slots.iter().find(|slot| slot.name == name)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub name: &'static str,
    pub kind: SlotKind,
    pub carriage: Carriage,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotKind {
    Path,
    Text,
    Secret,
    Cursor,
    Integer { min: u64, max: u64 },
    Bool,
    Mode,
    Components,
    Bindings,
}

/// Who fills a slot: the model on the wire, the model but kept off the wire, or Maknae.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carriage {
    Model {
        required: bool,
        fallback: Option<Fallback>,
        description: &'static str,
    },
    Local {
        description: &'static str,
    },
    Bound,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fallback {
    Integer(u64),
    Bool(bool),
}

impl Fallback {
    fn value(self) -> SlotValue {
        match self {
            Fallback::Integer(n) => SlotValue::Integer(n),
            Fallback::Bool(b) => SlotValue::Bool(b),
        }
    }
}

const fn required(description: &'static str) -> Carriage {
    Carriage::Model {
        required: true,
        fallback: None,
        description,
    }
}

const fn defaulted(fallback: Fallback, description: &'static str) -> Carriage {
    Carriage::Model {
        required: false,
        fallback: Some(fallback),
        description,
    }
}

const fn slot(name: &'static str, kind: SlotKind, carriage: Carriage) -> Slot {
    Slot {
        name,
        kind,
        carriage,
    }
}

static READ_FILE: Signature = Signature {
    entry: "read_file",
    shape: DEFAULT_SHAPE,
    description: "Returns one page of one existing file as JSON. The page starts at line `offset` (1-based), `column` bytes into that line, and holds up to `limit` lines; a long line continues on the next page. The file's text is in `content` (null for bytes that are not text, with their count in `binary`; a smaller `limit` may isolate them). To continue, call again with `next.line` as `offset` and `next.column` as `column`; `eof` is true at the end of the file, and `changed` is true when the file changed since your last page of it, so read it again from the start. One file per call. No globs, no directories, no recursion. May be refused.",
    slots: &[
        slot("path", SlotKind::Path, required("Absolute path to the file to read.")),
        slot(
            "offset",
            SlotKind::Integer { min: 1, max: u64::MAX },
            defaulted(Fallback::Integer(1), "First line to read, 1-based. Default 1."),
        ),
        slot(
            "limit",
            SlotKind::Integer {
                min: 1,
                max: u32::MAX as u64,
            },
            defaulted(Fallback::Integer(2000), "Most lines to return. Default 2000."),
        ),
        slot(
            "column",
            SlotKind::Integer { min: 0, max: u64::MAX },
            defaulted(
                Fallback::Integer(0),
                "Byte offset into the first line, from a previous page's next.column. Default 0.",
            ),
        ),
    ],
    model_fields: &["path", "offset", "limit", "column"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static WRITE_FILE: Signature = Signature {
    entry: "write_file",
    shape: DEFAULT_SHAPE,
    description: "Replaces the entire contents of path with content. The file's directory must already exist; create it first with make_directory. This is not an edit, patch, or append — whatever was there is gone. Read the file before replacing it, every page until `eof` is true if you need all of its contents. Returns one of: applied; not written — nothing was written because the file exists and you have not read it, or it changed since you read it: read it, then write again; unavailable — do not retry; or outcome unknown — the write may have happened: do not retry it. The call's arguments, as JSON with `content` escaped, may be at most 61440 bytes, and a longer call is not run: you get an error giving its size, and the other calls in the reply still run. A large write, even within that limit, must be the only call in its reply; otherwise the reply may be refused, nothing in it is written, and the task ends.",
    slots: &[
        slot("path", SlotKind::Path, required("Absolute path to the file to replace.")),
        slot(
            "content",
            SlotKind::Secret,
            Carriage::Local {
                description: "The complete new contents of the file.",
            },
        ),
        slot(
            "content_length",
            SlotKind::Integer { min: 0, max: u64::MAX },
            Carriage::Bound,
        ),
        slot("mode", SlotKind::Mode, Carriage::Bound),
    ],
    model_fields: &["path", "content"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static LIST_DIRECTORY: Signature = Signature {
    entry: "list_directory",
    shape: DEFAULT_SHAPE,
    description: "Lists one directory: one name per line, in byte order, each name a JSON string, with `/` after a directory's closing quote. Up to 1024 names per page, fewer when names are long; if there are more, the last line is `truncated — continue with after: \"<name>\"`, and calling again with that name as `after` returns the next page. Entries you may not see are simply absent, exactly as if they did not exist, up to the 65,536-name bound; a larger directory answers unavailable. The result has no count or total of anything. An empty result means there is nothing here you may see. Not recursive. May be refused: unavailable — do not retry.",
    slots: &[
        slot("path", SlotKind::Path, required("Absolute path to the directory to list.")),
        slot(
            "after",
            SlotKind::Cursor,
            Carriage::Model {
                required: false,
                fallback: None,
                description: "Return only names after this one: the name from the previous page's truncated line.",
            },
        ),
    ],
    model_fields: &["path", "after"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static STAT_PATH: Signature = Signature {
    entry: "stat_path",
    shape: DEFAULT_SHAPE,
    description: "Returns what is at one path as JSON: `kind` (file, directory, symlink or other), `size` in bytes, and `mtime_secs`, the last modification in seconds since the Unix epoch. A symlink is reported as itself and is not followed. Nothing else about the path is returned. May be refused: unavailable — do not retry.",
    slots: &[slot("path", SlotKind::Path, required("Absolute path to inspect."))],
    model_fields: &["path"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static MAKE_DIRECTORY: Signature = Signature {
    entry: "make_directory",
    shape: DEFAULT_SHAPE,
    description: "Creates the directory at path, and any missing directories above it. Returns one of: the directory exists — it was created, or was already there; unavailable — do not retry; or outcome unknown: the change may have happened; do not retry it.",
    slots: &[
        slot("path", SlotKind::Path, required("Absolute path to the directory to create.")),
        slot("parents", SlotKind::Bool, Carriage::Bound),
        slot("components", SlotKind::Components, Carriage::Bound),
    ],
    model_fields: &["path"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static DELETE_PATH: Signature = Signature {
    entry: "delete_path",
    shape: DEFAULT_SHAPE,
    description: "Deletes the file or empty directory at path; with recursive true, a directory and everything beneath it. This cannot be undone. Returns one of: deleted; unavailable — do not retry; or outcome unknown: the change may have happened; do not retry it.",
    slots: &[
        slot("path", SlotKind::Path, required("Absolute path to delete.")),
        slot(
            "recursive",
            SlotKind::Bool,
            defaulted(
                Fallback::Bool(false),
                "Delete a directory and everything in it. Default false: only a file or an empty directory.",
            ),
        ),
    ],
    model_fields: &["path", "recursive"],
    class: FrameClass::Attempt,
    takes_conversation: true,
};

static TASK_AGENT: Signature = Signature {
    entry: "task_agent",
    shape: DEFAULT_SHAPE,
    description: "Gives a task to another agent and waits until it reports or its task ends. The other agent cannot see your files and you cannot see its files: put what it needs in the prompt, and ask for what you need in its report. Returns the start of its report and the path of a file holding all of it, or exactly one of: \"not accepted, or its outcome is unknown; do not retry it\"; \"outcome unknown: the other agent may have the task; do not retry it\"; \"stopped\"; \"dropped\"; \"the agent was removed\"; \"the agent stopped responding\"; \"withdrawn\"; \"the task that asked for it ended\"; \"on hold — its agent or tasker was contained\"; \"the wait ended; the other agent's task may still run until it is closed; do not retry it\"; or, outside an agent's own task, \"unavailable — do not retry\".",
    slots: &[
        slot("agent", SlotKind::Text, required("The id of the agent to give the task to.")),
        slot(
            "prompt",
            SlotKind::Secret,
            required("The task, with everything the other agent needs to do it."),
        ),
        slot("bindings", SlotKind::Bindings, Carriage::Bound),
    ],
    model_fields: &["agent", "prompt"],
    class: FrameClass::Prompt,
    takes_conversation: false,
};

/// Today's verb as the `ToolInvoke` its kernel tool sends; a verb no kernel tool sends
/// comes back unchanged.
#[expect(clippy::result_large_err)]
pub fn wrap(verb: Verb) -> Result<Verb, Verb> {
    use SlotValue as V;
    let (tool, slots, conversation): (KernelTool, Vec<(&str, SlotValue)>, _) = match verb {
        Verb::Read {
            path,
            conversation,
            page: Some(page),
        } => (
            KernelTool::ReadFile,
            vec![
                ("path", V::Text(path)),
                ("offset", V::Integer(page.offset_line)),
                ("limit", V::Integer(page.limit_lines.into())),
                ("column", V::Integer(page.column)),
            ],
            conversation,
        ),
        Verb::FsWrite {
            path,
            content_length,
            mode,
            conversation,
        } => (
            KernelTool::WriteFile,
            vec![
                ("path", V::Text(path)),
                ("content_length", V::Integer(content_length)),
                ("mode", V::Mode(mode)),
            ],
            conversation,
        ),
        Verb::FsList {
            path,
            after,
            conversation,
        } => {
            let mut slots = vec![("path", V::Text(path))];
            slots.extend(after.map(|after| ("after", V::Text(after))));
            (KernelTool::ListDirectory, slots, conversation)
        }
        Verb::FsStat { path, conversation } => (
            KernelTool::StatPath,
            vec![("path", V::Text(path))],
            conversation,
        ),
        Verb::FsMkdir {
            path,
            parents,
            components,
            conversation,
        } => (
            KernelTool::MakeDirectory,
            vec![
                ("path", V::Text(path)),
                ("parents", V::Bool(parents)),
                ("components", V::Components(components)),
            ],
            conversation,
        ),
        Verb::FsDelete {
            path,
            recursive,
            conversation,
        } => (
            KernelTool::DeletePath,
            vec![("path", V::Text(path)), ("recursive", V::Bool(recursive))],
            conversation,
        ),
        Verb::TaskSubmit { task, forge_tokens }
            if forge_tokens.is_empty()
                && task.schema == TASK_SCHEMA
                && task.version == TASK_VERSION =>
        {
            let TaskSubmission {
                agent,
                ask: Ask::Prompt { prompt },
                bindings,
                ..
            } = task;
            (
                KernelTool::TaskAgent,
                vec![
                    ("agent", V::Text(agent)),
                    ("prompt", V::Secret(prompt)),
                    ("bindings", V::Bindings(bindings)),
                ],
                None,
            )
        }
        other => return Err(other),
    };
    Ok(Verb::ToolInvoke {
        call: ToolCall {
            entry: tool.signature().entry.into(),
            shape: DEFAULT_SHAPE.into(),
            slots: slots
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        },
        conversation,
    })
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Unwrapped {
    Kernel(Verb),
    NotKernel,
    Malformed(SignatureError),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureError {
    UnknownShape,
    UnknownSlot,
    MissingSlot,
    WrongType,
    OutOfRange,
    ConversationNotTaken,
}

impl SignatureError {
    pub fn category(self) -> &'static str {
        match self {
            SignatureError::UnknownShape => "tool signature: unknown shape",
            SignatureError::UnknownSlot => "tool signature: unknown slot",
            SignatureError::MissingSlot => "tool signature: missing slot",
            SignatureError::WrongType => "tool signature: wrong type",
            SignatureError::OutOfRange => "tool signature: out of range",
            SignatureError::ConversationNotTaken => "tool signature: conversation not taken",
        }
    }
}

/// A kernel tool's call as today's verb. Only the signature is checked here; every
/// value rule stays with the verb's own pregate.
pub fn unwrap_call(call: ToolCall, conversation: Option<String>) -> Unwrapped {
    let Some(tool) = KernelTool::from_entry(&call.entry) else {
        return Unwrapped::NotKernel;
    };
    match checked(tool.signature(), call, conversation.is_some())
        .and_then(|mut slots| tool.verb(&mut slots, conversation))
    {
        Ok(verb) => Unwrapped::Kernel(verb),
        Err(fault) => Unwrapped::Malformed(fault),
    }
}

fn checked(
    sig: &Signature,
    call: ToolCall,
    has_conversation: bool,
) -> Result<BTreeMap<String, SlotValue>, SignatureError> {
    if call.shape != sig.shape {
        return Err(SignatureError::UnknownShape);
    }
    if has_conversation && !sig.takes_conversation {
        return Err(SignatureError::ConversationNotTaken);
    }
    let mut slots = call.slots;
    if slots.keys().any(|name| {
        sig.slot(name)
            .is_none_or(|slot| matches!(slot.carriage, Carriage::Local { .. }))
    }) {
        return Err(SignatureError::UnknownSlot);
    }
    for slot in sig.slots {
        match (slots.get(slot.name), slot.carriage) {
            (Some(value), _) => admits(slot.kind, value)?,
            (None, Carriage::Model { required: true, .. } | Carriage::Bound) => {
                return Err(SignatureError::MissingSlot)
            }
            (
                None,
                Carriage::Model {
                    fallback: Some(fallback),
                    ..
                },
            ) => {
                slots.insert(slot.name.to_owned(), fallback.value());
            }
            (None, Carriage::Model { .. } | Carriage::Local { .. }) => {}
        }
    }
    Ok(slots)
}

fn admits(kind: SlotKind, value: &SlotValue) -> Result<(), SignatureError> {
    match (kind, value) {
        (SlotKind::Integer { max, .. }, SlotValue::Integer(n)) if *n > max => {
            Err(SignatureError::OutOfRange)
        }
        (SlotKind::Path | SlotKind::Text | SlotKind::Cursor, SlotValue::Text(_))
        | (SlotKind::Secret, SlotValue::Secret(_))
        | (SlotKind::Integer { .. }, SlotValue::Integer(_))
        | (SlotKind::Bool, SlotValue::Bool(_))
        | (SlotKind::Mode, SlotValue::Mode(_))
        | (SlotKind::Components, SlotValue::Components(_))
        | (SlotKind::Bindings, SlotValue::Bindings(_)) => Ok(()),
        _ => Err(SignatureError::WrongType),
    }
}

type Slots = BTreeMap<String, SlotValue>;

fn take(slots: &mut Slots, name: &str) -> Result<SlotValue, SignatureError> {
    slots.remove(name).ok_or(SignatureError::MissingSlot)
}

fn text(slots: &mut Slots, name: &str) -> Result<String, SignatureError> {
    match take(slots, name)? {
        SlotValue::Text(text) => Ok(text),
        _ => Err(SignatureError::WrongType),
    }
}

fn integer(slots: &mut Slots, name: &str) -> Result<u64, SignatureError> {
    match take(slots, name)? {
        SlotValue::Integer(n) => Ok(n),
        _ => Err(SignatureError::WrongType),
    }
}

fn boolean(slots: &mut Slots, name: &str) -> Result<bool, SignatureError> {
    match take(slots, name)? {
        SlotValue::Bool(b) => Ok(b),
        _ => Err(SignatureError::WrongType),
    }
}

impl KernelTool {
    fn verb(self, slots: &mut Slots, conversation: Option<String>) -> Result<Verb, SignatureError> {
        Ok(match self {
            KernelTool::ReadFile => Verb::Read {
                path: text(slots, "path")?,
                conversation,
                page: Some(PageRequest {
                    offset_line: integer(slots, "offset")?,
                    limit_lines: u32::try_from(integer(slots, "limit")?)
                        .map_err(|_| SignatureError::OutOfRange)?,
                    column: integer(slots, "column")?,
                }),
            },
            KernelTool::WriteFile => Verb::FsWrite {
                path: text(slots, "path")?,
                content_length: integer(slots, "content_length")?,
                mode: match take(slots, "mode")? {
                    SlotValue::Mode(mode) => mode,
                    _ => return Err(SignatureError::WrongType),
                },
                conversation,
            },
            KernelTool::ListDirectory => Verb::FsList {
                path: text(slots, "path")?,
                after: slots
                    .contains_key("after")
                    .then(|| text(slots, "after"))
                    .transpose()?,
                conversation,
            },
            KernelTool::StatPath => Verb::FsStat {
                path: text(slots, "path")?,
                conversation,
            },
            KernelTool::MakeDirectory => Verb::FsMkdir {
                path: text(slots, "path")?,
                parents: boolean(slots, "parents")?,
                components: match take(slots, "components")? {
                    SlotValue::Components(components) => components,
                    _ => return Err(SignatureError::WrongType),
                },
                conversation,
            },
            KernelTool::DeletePath => Verb::FsDelete {
                path: text(slots, "path")?,
                recursive: boolean(slots, "recursive")?,
                conversation,
            },
            KernelTool::TaskAgent => Verb::TaskSubmit {
                task: TaskSubmission {
                    schema: TASK_SCHEMA.into(),
                    version: TASK_VERSION,
                    agent: text(slots, "agent")?,
                    ask: Ask::Prompt {
                        prompt: match take(slots, "prompt")? {
                            SlotValue::Secret(prompt) => prompt,
                            _ => return Err(SignatureError::WrongType),
                        },
                    },
                    labels: Labels {},
                    bindings: match take(slots, "bindings")? {
                        SlotValue::Bindings(bindings) => bindings,
                        _ => return Err(SignatureError::WrongType),
                    },
                },
                forge_tokens: ForgeTokens::default(),
            },
        })
    }
}

/// The kernel tool a `ToolInvoke` names, if it names one.
pub(crate) fn kernel_tool_of(verb: &Verb) -> Option<KernelTool> {
    match verb {
        Verb::ToolInvoke { call, .. } => KernelTool::from_entry(&call.entry),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        carries_board_unseen, class_of, decode_request, encode_request, takes_task_request_cap,
        Ask, BindingRequest, FrameClass, GitRef, Labels, PageRequest, Request, SecretText,
        TaskSubmission, Verb, WriteMode, PROTOCOL_VERSION, TASK_BINDINGS_MAX, TASK_SCHEMA,
        TASK_VERSION,
    };

    fn git(change: u64) -> BindingRequest {
        BindingRequest::Git(GitRef {
            server: "forge.example".into(),
            base: "o/r".into(),
            change: Some(change),
        })
    }

    fn task_submit(prompt: &str) -> Verb {
        Verb::TaskSubmit {
            task: TaskSubmission {
                schema: TASK_SCHEMA.into(),
                version: TASK_VERSION,
                agent: "hobi".into(),
                ask: Ask::Prompt {
                    prompt: SecretText::new(prompt),
                },
                labels: Labels {},
                bindings: vec![git(1), git(2)],
            },
            forge_tokens: crate::ForgeTokens::default(),
        }
    }

    fn samples() -> Vec<Verb> {
        vec![
            Verb::Read {
                path: "/r".into(),
                conversation: Some("c-1".into()),
                page: Some(PageRequest {
                    offset_line: 3,
                    limit_lines: 40,
                    column: 5,
                }),
            },
            Verb::FsWrite {
                path: "/w".into(),
                content_length: 12,
                mode: WriteMode::Existing,
                conversation: Some("c-1".into()),
            },
            Verb::FsWrite {
                path: "/w".into(),
                content_length: 0,
                mode: WriteMode::CreateExclusive,
                conversation: None,
            },
            Verb::FsList {
                path: "/d".into(),
                after: None,
                conversation: None,
            },
            Verb::FsList {
                path: "/d".into(),
                after: Some("n".into()),
                conversation: Some("c-1".into()),
            },
            Verb::FsStat {
                path: "/s".into(),
                conversation: None,
            },
            Verb::FsMkdir {
                path: "/m".into(),
                parents: true,
                components: vec!["a".into(), "b".into()],
                conversation: Some("c-1".into()),
            },
            Verb::FsDelete {
                path: "/x".into(),
                recursive: true,
                conversation: None,
            },
            Verb::FsDelete {
                path: "/x".into(),
                recursive: false,
                conversation: Some("c-1".into()),
            },
            task_submit("p"),
        ]
    }

    fn through_the_wire(verb: Verb) -> Verb {
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb,
            task: None,
        };
        decode_request(&encode_request(&request).unwrap())
            .unwrap()
            .verb
    }

    fn call(entry: &str, slots: Vec<(&str, SlotValue)>) -> ToolCall {
        ToolCall {
            entry: entry.into(),
            shape: DEFAULT_SHAPE.into(),
            slots: slots
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
        }
    }

    fn text(s: &str) -> SlotValue {
        SlotValue::Text(s.into())
    }

    #[test]
    fn every_kernel_tool_round_trips_through_the_wire_to_the_same_verb() {
        for verb in samples() {
            let Verb::ToolInvoke { call, conversation } =
                through_the_wire(wrap(verb.clone()).unwrap())
            else {
                panic!("{verb:?} did not wrap to a ToolInvoke");
            };
            assert_eq!(unwrap_call(call, conversation), Unwrapped::Kernel(verb));
        }
    }

    #[test]
    fn wrap_refuses_what_no_kernel_tool_sends() {
        let Verb::TaskSubmit { task, .. } = task_submit("p") else {
            unreachable!()
        };
        let mut later = task.clone();
        later.version = TASK_VERSION + 1;
        let refused = vec![
            Verb::Read {
                path: "/r".into(),
                conversation: None,
                page: None,
            },
            Verb::TaskSubmit {
                task: task.clone(),
                forge_tokens: crate::ForgeTokens::new(crate::testutil::widest_forge_tokens(1))
                    .unwrap(),
            },
            Verb::TaskSubmit {
                task: later,
                forge_tokens: crate::ForgeTokens::default(),
            },
            Verb::Ping,
            Verb::TaskStatus {
                task: crate::TaskRef::from_id(&crate::TaskId([3; 16])),
            },
        ];
        for verb in refused {
            assert_eq!(wrap(verb.clone()), Err(verb));
        }
    }

    #[test]
    fn unwrap_refuses_each_signature_fault() {
        use SignatureError::*;
        let mut other_shape = call("read_file", vec![("path", text("/r"))]);
        other_shape.shape = "argv".into();
        let mut other_task_shape = call(
            "task_agent",
            vec![
                ("agent", text("hobi")),
                ("prompt", SlotValue::Secret(SecretText::new("p"))),
                ("bindings", SlotValue::Bindings(vec![])),
            ],
        );
        other_task_shape.shape = String::new();
        let good_task = || {
            call(
                "task_agent",
                vec![
                    ("agent", text("hobi")),
                    ("prompt", SlotValue::Secret(SecretText::new("p"))),
                    ("bindings", SlotValue::Bindings(vec![])),
                ],
            )
        };
        let cases: Vec<(ToolCall, Option<String>, SignatureError)> = vec![
            (other_shape, None, UnknownShape),
            (other_task_shape, None, UnknownShape),
            (
                call(
                    "stat_path",
                    vec![("path", text("/s")), ("junk", SlotValue::Bool(true))],
                ),
                None,
                UnknownSlot,
            ),
            (
                call(
                    "write_file",
                    vec![
                        ("path", text("/w")),
                        ("content", SlotValue::Secret(SecretText::new("c"))),
                        ("content_length", SlotValue::Integer(1)),
                        ("mode", SlotValue::Mode(WriteMode::Existing)),
                    ],
                ),
                None,
                UnknownSlot,
            ),
            (
                call("read_file", vec![("offset", SlotValue::Integer(1))]),
                None,
                MissingSlot,
            ),
            (
                call(
                    "write_file",
                    vec![
                        ("path", text("/w")),
                        ("content_length", SlotValue::Integer(1)),
                    ],
                ),
                None,
                MissingSlot,
            ),
            (
                call(
                    "task_agent",
                    vec![
                        ("agent", text("hobi")),
                        ("bindings", SlotValue::Bindings(vec![])),
                    ],
                ),
                None,
                MissingSlot,
            ),
            (
                call("read_file", vec![("path", SlotValue::Integer(1))]),
                None,
                WrongType,
            ),
            (
                call(
                    "delete_path",
                    vec![("path", text("/x")), ("recursive", text("true"))],
                ),
                None,
                WrongType,
            ),
            (
                call(
                    "task_agent",
                    vec![
                        ("agent", text("hobi")),
                        ("prompt", text("p")),
                        ("bindings", SlotValue::Bindings(vec![])),
                    ],
                ),
                None,
                WrongType,
            ),
            (
                call(
                    "make_directory",
                    vec![
                        ("path", text("/m")),
                        ("parents", SlotValue::Bool(true)),
                        ("components", text("a")),
                    ],
                ),
                None,
                WrongType,
            ),
            (
                call(
                    "read_file",
                    vec![
                        ("path", text("/r")),
                        ("limit", SlotValue::Integer(u64::from(u32::MAX) + 1)),
                    ],
                ),
                None,
                OutOfRange,
            ),
            (good_task(), Some("c-1".into()), ConversationNotTaken),
        ];
        for (call, conversation, fault) in cases {
            assert_eq!(
                unwrap_call(call.clone(), conversation),
                Unwrapped::Malformed(fault),
                "{call:?}"
            );
        }
        let narrow = SlotKind::Integer { min: 1, max: 5 };
        assert_eq!(admits(narrow, &SlotValue::Integer(6)), Err(OutOfRange));
        assert_eq!(admits(narrow, &SlotValue::Integer(5)), Ok(()));
        assert_eq!(admits(narrow, &SlotValue::Integer(0)), Ok(()));
        assert!(matches!(
            unwrap_call(good_task(), None),
            Unwrapped::Kernel(Verb::TaskSubmit { .. })
        ));
        assert_eq!(
            unwrap_call(
                call(
                    "read_file",
                    vec![
                        ("path", text("rel")),
                        ("offset", SlotValue::Integer(0)),
                        ("limit", SlotValue::Integer(u64::from(u32::MAX))),
                    ],
                ),
                None,
            ),
            Unwrapped::Kernel(Verb::Read {
                path: "rel".into(),
                conversation: None,
                page: Some(PageRequest {
                    offset_line: 0,
                    limit_lines: u32::MAX,
                    column: 0,
                }),
            })
        );
    }

    #[test]
    fn a_non_kernel_entry_is_not_kernel_whatever_it_carries() {
        let mut junk = call(
            "sentinel-770-configured",
            vec![
                ("path", SlotValue::Integer(7)),
                ("anything", SlotValue::Secret(SecretText::new("s"))),
            ],
        );
        junk.shape = "no such shape".into();
        assert_eq!(unwrap_call(junk, Some("c-1".into())), Unwrapped::NotKernel);
    }

    #[test]
    fn a_repeated_slot_name_is_refused_at_decode() {
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::ToolInvoke {
                call: call(
                    "stat_path",
                    vec![("path", text("/a")), ("pXth", text("/b"))],
                ),
                conversation: None,
            },
            task: None,
        };
        let mut bytes = encode_request(&request).unwrap();
        let paths = |b: &[u8]| b.windows(4).filter(|w| *w == b"path").count();
        let before = paths(&bytes);
        let at = bytes.windows(4).position(|w| w == b"pXth").unwrap();
        bytes[at + 1] = b'a';
        assert_eq!(paths(&bytes), before + 1);
        let err = decode_request(&bytes).unwrap_err();
        assert!(err.to_string().contains("duplicate slot"), "{err}");
    }

    #[test]
    fn bindings_over_the_bound_are_refused_at_decode() {
        let bindings: Vec<_> = (1..=TASK_BINDINGS_MAX as u64 + 1).map(git).collect();
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::ToolInvoke {
                call: call(
                    "task_agent",
                    vec![
                        ("agent", text("hobi")),
                        ("prompt", SlotValue::Secret(SecretText::new("p"))),
                        ("bindings", SlotValue::Bindings(bindings)),
                    ],
                ),
                conversation: None,
            },
            task: None,
        };
        let err = decode_request(&encode_request(&request).unwrap()).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("more than {TASK_BINDINGS_MAX} bindings")),
            "{err}"
        );
    }

    #[test]
    fn a_tool_invoke_takes_its_entrys_class_and_caps() {
        for verb in samples() {
            let wrapped = wrap(verb.clone()).unwrap();
            assert_eq!(class_of(&wrapped), class_of(&verb), "{verb:?}");
            assert_eq!(
                takes_task_request_cap(&wrapped),
                takes_task_request_cap(&verb),
                "{verb:?}"
            );
            assert_eq!(
                carries_board_unseen(&wrapped),
                carries_board_unseen(&verb),
                "{verb:?}"
            );
        }
        let configured = Verb::ToolInvoke {
            call: call("sentinel-770-configured", vec![]),
            conversation: None,
        };
        assert_eq!(class_of(&configured), FrameClass::Attempt);
        assert!(!takes_task_request_cap(&configured));
        assert!(!carries_board_unseen(&configured));
    }

    #[test]
    fn a_tool_calls_debug_never_prints_the_prompt() {
        let shown = format!("{:?}", wrap(task_submit("sentinel-770-secret")));
        assert!(shown.contains("ToolInvoke"), "{shown}");
        assert!(!shown.contains("sentinel-770-secret"), "{shown}");
    }

    #[test]
    fn the_signatures_are_the_seven_kernel_tools() {
        assert_eq!(
            KernelTool::ALL.map(|tool| tool.signature().entry),
            [
                "read_file",
                "write_file",
                "list_directory",
                "stat_path",
                "make_directory",
                "delete_path",
                "task_agent"
            ]
        );
        assert_eq!(KernelTool::from_entry("sentinel-770-configured"), None);
        for tool in KernelTool::ALL {
            let sig = tool.signature();
            assert_eq!(KernelTool::from_entry(sig.entry), Some(tool));
            let fields: Vec<&str> = sig
                .slots
                .iter()
                .filter(|slot| !matches!(slot.carriage, Carriage::Bound))
                .map(|slot| slot.name)
                .collect();
            assert_eq!(sig.model_fields, fields.as_slice(), "{}", sig.entry);
            assert_eq!(sig.shape, DEFAULT_SHAPE);
        }
    }
}
