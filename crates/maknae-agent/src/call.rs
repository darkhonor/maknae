//! A model's tool call checked against its kernel tool's signature
//! (`maknae_proto::tool`). Never a decision: the kernel decides the verb this produces.
use maknae_proto::tool::{Carriage, Fallback, Signature, Slot, SlotKind};
use maknae_proto::{KernelTool, ProposedToolCall};
use serde::de::{self, DeserializeSeed, MapAccess, Visitor};
use serde::Deserialize;
use zeroize::Zeroizing;

pub enum ToolRequest {
    Read {
        call_id: String,
        path: String,
        page: maknae_proto::PageRequest,
    },
    Write {
        call_id: String,
        path: String,
        content: Zeroizing<Vec<u8>>,
    },
    List {
        call_id: String,
        path: String,
        after: Option<String>,
    },
    Stat {
        call_id: String,
        path: String,
    },
    Mkdir {
        call_id: String,
        path: String,
    },
    Delete {
        call_id: String,
        path: String,
        recursive: bool,
    },
    TaskAgent {
        call_id: String,
        agent: String,
        prompt: Zeroizing<String>,
    },
    WebFetch {
        call_id: String,
        url: Zeroizing<String>,
    },
    WebSearch {
        call_id: String,
        query: Zeroizing<String>,
    },
    ToolForms {
        call_id: String,
        entry: Option<String>,
    },
}

/// Redacting by hand: a derived `Debug` would print the write content and the prompt.
impl std::fmt::Debug for ToolRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolRequest::Read {
                call_id,
                path,
                page,
            } => f
                .debug_struct("Read")
                .field("call_id", call_id)
                .field("path", path)
                .field("page", page)
                .finish(),
            ToolRequest::Write {
                call_id,
                path,
                content,
            } => f
                .debug_struct("Write")
                .field("call_id", call_id)
                .field("path", path)
                .field("content", &format_args!("<{} bytes>", content.len()))
                .finish(),
            ToolRequest::List {
                call_id,
                path,
                after,
            } => f
                .debug_struct("List")
                .field("call_id", call_id)
                .field("path", path)
                .field("after", after)
                .finish(),
            ToolRequest::Stat { call_id, path } => f
                .debug_struct("Stat")
                .field("call_id", call_id)
                .field("path", path)
                .finish(),
            ToolRequest::Mkdir { call_id, path } => f
                .debug_struct("Mkdir")
                .field("call_id", call_id)
                .field("path", path)
                .finish(),
            ToolRequest::Delete {
                call_id,
                path,
                recursive,
            } => f
                .debug_struct("Delete")
                .field("call_id", call_id)
                .field("path", path)
                .field("recursive", recursive)
                .finish(),
            ToolRequest::TaskAgent {
                call_id,
                agent,
                prompt,
            } => f
                .debug_struct("TaskAgent")
                .field("call_id", call_id)
                .field("agent", agent)
                .field("prompt", &format_args!("<{} bytes>", prompt.len()))
                .finish(),
            ToolRequest::WebFetch { call_id, url } => f
                .debug_struct("WebFetch")
                .field("call_id", call_id)
                .field("url", &format_args!("<{} bytes>", url.len()))
                .finish(),
            ToolRequest::WebSearch { call_id, query } => f
                .debug_struct("WebSearch")
                .field("call_id", call_id)
                .field("query", &format_args!("<{} bytes>", query.len()))
                .finish(),
            ToolRequest::ToolForms { call_id, entry } => f
                .debug_struct("ToolForms")
                .field("call_id", call_id)
                .field("entry", entry)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    UnknownTool(String),
    NotOffered,
    BadArguments(String),
    ArgumentsOverBound(u64),
    EmptyPath,
    RelativePath,
    /// An empty (`//`), `.` or `..` segment, a trailing `/`, more than
    /// `maknae_proto::MAX_MUTATION_PATH_BYTES`, or a NUL byte.
    MalformedPath,
    /// A `~` form, in a session that has no home to expand it against.
    HomeUnavailable,
}

/// Zeroizing from the first byte serde hands over, so a call refused after
/// deserialization never dropped the bytes from a plain owner. serde_json's
/// un-escaping scratch buffer is outside this (ADR-0026).
struct ZeroizingString(Zeroizing<String>);

impl std::fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

struct ZeroizingStringVisitor;

impl<'de> Visitor<'de> for ZeroizingStringVisitor {
    type Value = ZeroizingString;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        let mut s = Zeroizing::new(String::with_capacity(v.len()));
        s.push_str(v);
        Ok(ZeroizingString(s))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(ZeroizingString(Zeroizing::new(v)))
    }
}

impl<'de> Deserialize<'de> for ZeroizingString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_string(ZeroizingStringVisitor)
    }
}

#[derive(Debug)]
enum Arg {
    Text(String),
    Secret(ZeroizingString),
    Cursor(Option<String>),
    Integer(u64),
    Bool(bool),
    Absent,
}

/// The model's arguments, one per Model or Local slot, in slot order.
#[derive(Debug)]
struct Args(Vec<(&'static str, Arg)>);

fn mismatch(name: &str) -> CallError {
    CallError::BadArguments(format!(
        "argument {name} does not match its tool's signature"
    ))
}

impl Args {
    fn take(&mut self, name: &str) -> Option<Arg> {
        let i = self.0.iter().position(|(n, _)| *n == name)?;
        Some(self.0.swap_remove(i).1)
    }
    fn text(&mut self, name: &str) -> Result<String, CallError> {
        match self.take(name) {
            Some(Arg::Text(s)) => Ok(s),
            _ => Err(mismatch(name)),
        }
    }
    fn secret(&mut self, name: &str) -> Result<ZeroizingString, CallError> {
        match self.take(name) {
            Some(Arg::Secret(s)) => Ok(s),
            _ => Err(mismatch(name)),
        }
    }
    fn cursor(&mut self, name: &str) -> Result<Option<String>, CallError> {
        match self.take(name) {
            Some(Arg::Cursor(c)) => Ok(c),
            _ => Err(mismatch(name)),
        }
    }
    fn integer(&mut self, name: &str) -> Result<u64, CallError> {
        match self.take(name) {
            Some(Arg::Integer(n)) => Ok(n),
            _ => Err(mismatch(name)),
        }
    }
    fn integer_u32(&mut self, name: &str) -> Result<u32, CallError> {
        u32::try_from(self.integer(name)?).map_err(|_| mismatch(name))
    }
    fn boolean(&mut self, name: &str) -> Result<bool, CallError> {
        match self.take(name) {
            Some(Arg::Bool(b)) => Ok(b),
            _ => Err(mismatch(name)),
        }
    }
    fn optional_text(&mut self, name: &str) -> Result<Option<String>, CallError> {
        match self.take(name) {
            Some(Arg::Text(s)) => Ok(Some(s)),
            Some(Arg::Absent) => Ok(None),
            _ => Err(mismatch(name)),
        }
    }
}

fn model_slots(sig: &Signature) -> Vec<&Slot> {
    sig.slots
        .iter()
        .filter(|s| !matches!(s.carriage, Carriage::Bound))
        .collect()
}

struct FieldSeed<'a> {
    fields: &'a [&'a Slot],
    expected: &'static [&'static str],
}

impl<'de> DeserializeSeed<'de> for FieldSeed<'_> {
    type Value = usize;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<usize, D::Error> {
        d.deserialize_identifier(self)
    }
}

impl<'de> Visitor<'de> for FieldSeed<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("field identifier")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
        self.fields
            .iter()
            .position(|s| s.name == v)
            .ok_or_else(|| E::unknown_field(v, self.expected))
    }
}

struct ArgsSeed(&'static Signature);

impl<'de> DeserializeSeed<'de> for ArgsSeed {
    type Value = Args;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Args, D::Error> {
        d.deserialize_map(self)
    }
}

fn value<'de, A: MapAccess<'de>>(map: &mut A, slot: &Slot) -> Result<Arg, A::Error> {
    Ok(match slot.kind {
        SlotKind::Path | SlotKind::Text => Arg::Text(map.next_value()?),
        SlotKind::Secret => Arg::Secret(map.next_value()?),
        SlotKind::Cursor => Arg::Cursor(map.next_value()?),
        SlotKind::Integer { max, .. } if max == u64::from(u32::MAX) => {
            Arg::Integer(u64::from(map.next_value::<u32>()?))
        }
        SlotKind::Integer { .. } => Arg::Integer(map.next_value()?),
        SlotKind::Bool => Arg::Bool(map.next_value()?),
        SlotKind::Mode | SlotKind::Components | SlotKind::Bindings => {
            return Err(de::Error::custom(format_args!(
                "slot {} is not one the model fills",
                slot.name
            )))
        }
    })
}

fn absent<E: de::Error>(slot: &Slot) -> Result<Arg, E> {
    match (slot.carriage, slot.kind) {
        (
            Carriage::Model {
                fallback: Some(Fallback::Integer(n)),
                ..
            },
            _,
        ) => Ok(Arg::Integer(n)),
        (
            Carriage::Model {
                fallback: Some(Fallback::Bool(b)),
                ..
            },
            _,
        ) => Ok(Arg::Bool(b)),
        (
            Carriage::Model {
                required: false,
                fallback: None,
                ..
            },
            SlotKind::Cursor,
        ) => Ok(Arg::Cursor(None)),
        (
            Carriage::Model {
                required: false,
                fallback: None,
                ..
            },
            SlotKind::Text,
        ) => Ok(Arg::Absent),
        _ => Err(E::missing_field(slot.name)),
    }
}

impl<'de> Visitor<'de> for ArgsSeed {
    type Value = Args;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Args, A::Error> {
        let fields = model_slots(self.0);
        let mut got: Vec<Option<Arg>> = fields.iter().map(|_| None).collect();
        while let Some(i) = map.next_key_seed(FieldSeed {
            fields: &fields,
            expected: self.0.model_fields,
        })? {
            if got[i].is_some() {
                return Err(de::Error::duplicate_field(fields[i].name));
            }
            got[i] = Some(value(&mut map, fields[i])?);
        }
        fields
            .iter()
            .zip(got)
            .map(|(slot, v)| match v {
                Some(v) => Ok((slot.name, v)),
                None => absent(slot).map(|v| (slot.name, v)),
            })
            .collect::<Result<_, _>>()
            .map(Args)
    }
}

fn deserialize_args(sig: &'static Signature, args: &str) -> Result<Args, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_str(args);
    let parsed = ArgsSeed(sig).deserialize(&mut de)?;
    de.end()?;
    Ok(parsed)
}

/// Mirrors the kernel's cursor pre-gate (`maknae-kernel`'s `mutation::normal`).
fn checked_cursor(after: Option<String>) -> Result<Option<String>, CallError> {
    match after {
        Some(a) if a.is_empty() || a == "." || a == ".." || a.contains(['/', '\0']) => Err(
            CallError::BadArguments("after must be one entry name from a previous page".into()),
        ),
        Some(a) if a.len() > maknae_proto::LIST_CURSOR_MAX_BYTES => Err(CallError::BadArguments(
            "after must be at most 1024 bytes; use a name from a previous page".into(),
        )),
        other => Ok(other),
    }
}

/// A character check on the trimmed text, never a `serde_json::Value` round
/// trip, which would copy the model's write bytes into a plain `String`.
fn require_object(args: &str) -> Result<(), CallError> {
    if args.trim_start().starts_with('{') {
        Ok(())
    } else {
        Err(CallError::BadArguments(
            "tool arguments must be a JSON object".into(),
        ))
    }
}

/// `~` and `~/rest` become the session's home and `home/rest`; every other
/// leading `~` is refused. The home is passed in: this crate reads no environment.
fn expand_home(p: String, home: Option<&str>) -> Result<String, CallError> {
    if !p.starts_with('~') {
        return Ok(p);
    }
    let rest = match p.strip_prefix("~/") {
        Some(rest) => Some(rest),
        None if p == "~" => None,
        None => return Err(CallError::RelativePath),
    };
    let home = home.ok_or(CallError::HomeUnavailable)?;
    Ok(match rest {
        Some(rest) => format!("{home}/{rest}"),
        None => home.to_string(),
    })
}

/// Restates, never imports, the kernel's pre-PDP path gates: `lexical_pregate`
/// (`maknae-kernel/src/handler.rs`) and the write gate's `checked`
/// (`maknae-kernel/src/mutation.rs`), with its length and NUL rules applied to reads too.
/// A trailing `/` past the bare-`/` return always splits to an empty segment.
fn checked_path(p: String, home: Option<&str>) -> Result<String, CallError> {
    if p.is_empty() {
        return Err(CallError::EmptyPath);
    }
    let p = expand_home(p, home)?;
    if p.len() > maknae_proto::MAX_MUTATION_PATH_BYTES || p.contains('\0') {
        return Err(CallError::MalformedPath);
    }
    if !p.starts_with('/') {
        return Err(CallError::RelativePath);
    }
    if p == "/" {
        return Ok(p);
    }
    for seg in p[1..].split('/') {
        if matches!(seg, "" | "." | "..") {
            return Err(CallError::MalformedPath);
        }
    }
    Ok(p)
}

fn refusal(call: &ProposedToolCall) -> Result<(), CallError> {
    match call.refused {
        None => Ok(()),
        Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes }) => {
            Err(CallError::ArgumentsOverBound(bytes))
        }
        Some(maknae_proto::CallRefusal::NotOffered) => Err(CallError::NotOffered),
    }
}

pub fn parse(call: &ProposedToolCall, home: Option<&str>) -> Result<ToolRequest, CallError> {
    refusal(call)?;
    let tool = KernelTool::from_entry(&call.name)
        .ok_or_else(|| CallError::UnknownTool(call.name.clone()))?;
    let args: &str = call.arguments.expose();
    require_object(args)?;
    let mut a = deserialize_args(tool.signature(), args)
        .map_err(|e| CallError::BadArguments(e.to_string()))?;
    let call_id = call.call_id.clone();
    match tool {
        KernelTool::ReadFile => {
            let page = maknae_proto::PageRequest {
                offset_line: a.integer("offset")?,
                limit_lines: a.integer_u32("limit")?,
                column: a.integer("column")?,
            };
            if !maknae_proto::page_request_is_acceptable(&page) {
                return Err(CallError::BadArguments(
                    "offset and limit must be at least 1".into(),
                ));
            }
            Ok(ToolRequest::Read {
                call_id,
                path: checked_path(a.text("path")?, home)?,
                page,
            })
        }
        KernelTool::WriteFile => {
            let path = checked_path(a.text("path")?, home)?;
            let mut content = a.secret("content")?;
            // Moves the one allocation into its new zeroizing owner; nothing is copied.
            let content = Zeroizing::new(std::mem::take(&mut *content.0).into_bytes());
            Ok(ToolRequest::Write {
                call_id,
                path,
                content,
            })
        }
        KernelTool::ListDirectory => Ok(ToolRequest::List {
            call_id,
            path: checked_path(a.text("path")?, home)?,
            after: checked_cursor(a.cursor("after")?)?,
        }),
        KernelTool::StatPath => Ok(ToolRequest::Stat {
            call_id,
            path: checked_path(a.text("path")?, home)?,
        }),
        KernelTool::MakeDirectory => Ok(ToolRequest::Mkdir {
            call_id,
            path: checked_path(a.text("path")?, home)?,
        }),
        KernelTool::DeletePath => Ok(ToolRequest::Delete {
            call_id,
            path: checked_path(a.text("path")?, home)?,
            recursive: a.boolean("recursive")?,
        }),
        KernelTool::TaskAgent => {
            let agent = a.text("agent")?;
            let mut prompt = a.secret("prompt")?;
            Ok(ToolRequest::TaskAgent {
                call_id,
                agent,
                prompt: Zeroizing::new(std::mem::take(&mut *prompt.0)),
            })
        }
        KernelTool::WebFetch => Ok(ToolRequest::WebFetch {
            call_id,
            url: Zeroizing::new(a.text("url")?),
        }),
        KernelTool::WebSearch => Ok(ToolRequest::WebSearch {
            call_id,
            query: Zeroizing::new(a.text("query")?),
        }),
        KernelTool::ToolForms => Ok(ToolRequest::ToolForms {
            call_id,
            entry: a.optional_text("entry")?,
        }),
    }
}

/// A configured tool call, named by its form's entry, or by the model's tool name when the
/// call carries no form.
pub struct ConfiguredCall {
    pub call_id: String,
    pub entry: String,
    pub program: String,
    pub form: ConfiguredForm,
}

pub enum ConfiguredForm {
    Shape {
        shape: String,
        slots: std::collections::BTreeMap<String, maknae_proto::SecretText>,
        binding: Option<u64>,
    },
    Argv(Vec<maknae_proto::SecretText>),
}

impl std::fmt::Debug for ConfiguredCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredCall")
            .field("call_id", &self.call_id)
            .field("entry", &self.entry)
            .field("program", &self.program)
            .field("form", &self.form)
            .finish()
    }
}

impl std::fmt::Debug for ConfiguredForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfiguredForm::Shape {
                shape,
                slots,
                binding,
            } => f
                .debug_struct("Shape")
                .field("shape", shape)
                .field("slots", &slots.keys().collect::<Vec<_>>())
                .field("binding", binding)
                .finish(),
            ConfiguredForm::Argv(tokens) => f
                .debug_tuple("Argv")
                .field(&format_args!("<{} tokens>", tokens.len()))
                .finish(),
        }
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum ConfiguredField {
    Program,
    Shape,
    Slots,
    Argv,
    Binding,
}

fn secret(mut s: ZeroizingString) -> maknae_proto::SecretText {
    maknae_proto::SecretText::from(Zeroizing::new(std::mem::take(&mut *s.0)))
}

fn plain(mut s: ZeroizingString) -> String {
    std::mem::take(&mut *s.0)
}

struct Slots(std::collections::BTreeMap<String, maknae_proto::SecretText>);

impl<'de> Deserialize<'de> for Slots {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Slots;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of slot names to strings")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Slots, A::Error> {
                let mut slots = std::collections::BTreeMap::new();
                while let Some(name) = map.next_key::<ZeroizingString>()? {
                    let value = secret(map.next_value::<ZeroizingString>()?);
                    if slots.insert(plain(name), value).is_some() {
                        return Err(de::Error::custom("duplicate slot"));
                    }
                }
                Ok(Slots(slots))
            }
        }
        d.deserialize_map(V)
    }
}

struct Argv(Vec<maknae_proto::SecretText>);

impl<'de> Deserialize<'de> for Argv {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Argv;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a list of at most {} strings",
                    maknae_proto::tool::TOOL_ARGS_MAX
                )
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Argv, A::Error> {
                let mut tokens = Vec::new();
                while let Some(token) = seq.next_element::<ZeroizingString>()? {
                    if tokens.len() == maknae_proto::tool::TOOL_ARGS_MAX {
                        return Err(de::Error::invalid_length(tokens.len() + 1, &self));
                    }
                    tokens.push(secret(token));
                }
                Ok(Argv(tokens))
            }
        }
        d.deserialize_seq(V)
    }
}

struct ConfiguredArgs {
    program: String,
    form: ConfiguredForm,
}

impl<'de> Deserialize<'de> for ConfiguredArgs {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ConfiguredArgs;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ConfiguredArgs, A::Error> {
                let (mut program, mut shape, mut slots, mut argv, mut binding) =
                    (None, None, None, None, None);
                fn once<T, E: de::Error>(
                    held: &mut Option<T>,
                    name: &'static str,
                    value: T,
                ) -> Result<(), E> {
                    match held.replace(value) {
                        Some(_) => Err(E::duplicate_field(name)),
                        None => Ok(()),
                    }
                }
                while let Some(field) = map.next_key::<ConfiguredField>()? {
                    match field {
                        ConfiguredField::Program => {
                            once(&mut program, "program", plain(map.next_value()?))?
                        }
                        ConfiguredField::Shape => {
                            once(&mut shape, "shape", plain(map.next_value()?))?
                        }
                        ConfiguredField::Slots => {
                            once(&mut slots, "slots", map.next_value::<Slots>()?.0)?
                        }
                        ConfiguredField::Argv => {
                            once(&mut argv, "argv", map.next_value::<Argv>()?.0)?
                        }
                        ConfiguredField::Binding => {
                            once(&mut binding, "binding", map.next_value::<u64>()?)?
                        }
                    }
                }
                let program = program.ok_or_else(|| de::Error::missing_field("program"))?;
                let form = match (shape, slots, argv, binding) {
                    (Some(shape), Some(slots), None, binding) => ConfiguredForm::Shape {
                        shape,
                        slots,
                        binding,
                    },
                    (None, None, Some(argv), None) => ConfiguredForm::Argv(argv),
                    _ => {
                        return Err(de::Error::custom(
                            "give either argv, or shape with slots and an optional binding",
                        ))
                    }
                };
                Ok(ConfiguredArgs { program, form })
            }
        }
        d.deserialize_map(V)
    }
}

/// The model's call of a configured tool: `{"program", "argv"}`, or
/// `{"program", "shape", "slots", "binding"?}`. Never a decision: the kernel decides it.
pub fn parse_configured(call: &ProposedToolCall) -> Result<ConfiguredCall, CallError> {
    refusal(call)?;
    if let Some(form) = &call.form {
        return parse_form(call, form);
    }
    let args: &str = call.arguments.expose();
    require_object(args)?;
    let mut de = serde_json::Deserializer::from_str(args);
    let parsed = ConfiguredArgs::deserialize(&mut de)
        .and_then(|parsed| de.end().map(|()| parsed))
        .map_err(|e| CallError::BadArguments(e.to_string()))?;
    Ok(ConfiguredCall {
        call_id: call.call_id.clone(),
        entry: call.name.clone(),
        program: parsed.program,
        form: parsed.form,
    })
}

struct FormArgs {
    argv: Option<Vec<maknae_proto::SecretText>>,
    slots: std::collections::BTreeMap<String, maknae_proto::SecretText>,
    binding: Option<u64>,
}

struct FormArgsSeed(bool);

impl<'de> DeserializeSeed<'de> for FormArgsSeed {
    type Value = FormArgs;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<FormArgs, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FormArgsSeed {
    type Value = FormArgs;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FormArgs, A::Error> {
        let mut got = FormArgs {
            argv: None,
            slots: std::collections::BTreeMap::new(),
            binding: None,
        };
        while let Some(name) = map.next_key::<ZeroizingString>()? {
            let name = plain(name);
            let taken = match (self.0, name.as_str()) {
                (true, maknae_proto::tool::ARGV_SLOT) => {
                    got.argv.replace(map.next_value::<Argv>()?.0).is_some()
                }
                (true, _) => return Err(de::Error::unknown_field(&name, &["argv"])),
                (false, maknae_proto::forms::BINDING_FORM_SLOT) => {
                    got.binding.replace(map.next_value()?).is_some()
                }
                (false, _) => {
                    let value = secret(map.next_value::<ZeroizingString>()?);
                    got.slots.insert(name.clone(), value).is_some()
                }
            };
            if taken {
                return Err(de::Error::custom(format_args!("duplicate field `{name}`")));
            }
        }
        Ok(got)
    }
}

/// A form call (#764): the arguments object is the form's own slots, built back into the
/// configured call its `FormRef` names.
fn parse_form(
    call: &ProposedToolCall,
    form: &maknae_proto::forms::FormRef,
) -> Result<ConfiguredCall, CallError> {
    let args: &str = call.arguments.expose();
    require_object(args)?;
    let mut de = serde_json::Deserializer::from_str(args);
    let parsed = FormArgsSeed(form.argv)
        .deserialize(&mut de)
        .and_then(|parsed| de.end().map(|()| parsed))
        .map_err(|e| CallError::BadArguments(e.to_string()))?;
    let form_call = match (form.argv, parsed.argv) {
        (true, Some(argv)) => ConfiguredForm::Argv(argv),
        (true, None) => return Err(CallError::BadArguments("missing field `argv`".into())),
        (false, _) => ConfiguredForm::Shape {
            shape: form.shape.clone(),
            slots: parsed.slots,
            binding: parsed.binding,
        },
    };
    Ok(ConfiguredCall {
        call_id: call.call_id.clone(),
        entry: form.entry.clone(),
        program: form.program.clone(),
        form: form_call,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{ProposedToolCall, SecretText};
    use zeroize::Zeroizing;
    fn call(name: &str, args: &str) -> ProposedToolCall {
        ProposedToolCall {
            form: None,
            name: name.into(),
            call_id: "c1".into(),
            arguments: SecretText::from(Zeroizing::new(args.into())),
            refused: None,
        }
    }
    #[test]
    fn read_file_routes_to_a_read_of_the_named_path() {
        match parse(&call("read_file", r#"{"path":"/home/u/notes.txt"}"#), None).unwrap() {
            ToolRequest::Read { call_id, path, .. } => {
                assert_eq!(call_id, "c1");
                assert_eq!(path, "/home/u/notes.txt");
            }
            other => panic!("{other:?}"),
        }
    }
    #[test]
    fn read_paging_arguments_default_and_are_checked() {
        let page_of = |args: &str| match parse(&call("read_file", args), None) {
            Ok(ToolRequest::Read { page, .. }) => page,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            page_of(r#"{"path":"/h/f"}"#),
            maknae_proto::PageRequest {
                offset_line: 1,
                limit_lines: 2000,
                column: 0
            }
        );
        assert_eq!(
            page_of(r#"{"path":"/h/f","offset":42,"limit":5,"column":65536}"#),
            maknae_proto::PageRequest {
                offset_line: 42,
                limit_lines: 5,
                column: 65536
            }
        );
        for bad in [
            r#"{"path":"/h/f","offset":0}"#,
            r#"{"path":"/h/f","limit":0}"#,
            r#"{"path":"/h/f","offset":"2"}"#,
            r#"{"path":"/h/f","limit":-1}"#,
        ] {
            assert!(
                matches!(
                    parse(&call("read_file", bad), None),
                    Err(CallError::BadArguments(_))
                ),
                "{bad}"
            );
        }
    }
    #[test]
    fn write_file_routes_to_a_write_carrying_exactly_the_models_bytes() {
        match parse(
            &call(
                "write_file",
                r#"{"path":"/home/u/a.txt","content":"héllo\n"}"#,
            ),
            None,
        )
        .unwrap()
        {
            ToolRequest::Write { path, content, .. } => {
                assert_eq!(path, "/home/u/a.txt");
                assert_eq!(&content[..], "héllo\n".as_bytes());
            }
            other => panic!("{other:?}"),
        }
    }
    #[test]
    fn a_relative_path_is_a_tool_error_never_silently_resolved_against_the_cwd() {
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"notes.txt"}"#), None),
            Err(CallError::RelativePath)
        ));
        assert!(matches!(
            parse(&call("write_file", r#"{"path":"./a","content":"x"}"#), None),
            Err(CallError::RelativePath)
        ));
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"~/foo"}"#), None),
            Err(CallError::HomeUnavailable)
        ));
    }
    #[test]
    fn a_home_relative_write_expands_to_the_session_home() {
        match parse(
            &call(
                "write_file",
                r#"{"path":"~/maknae-470.txt","content":"hello"}"#,
            ),
            Some("/home/u"),
        ) {
            Ok(ToolRequest::Write { path, .. }) => assert_eq!(path, "/home/u/maknae-470.txt"),
            other => panic!("{other:?}"),
        }
    }

    fn read_path(path: &str, home: Option<&str>) -> Result<String, CallError> {
        let args = serde_json::json!({ "path": path }).to_string();
        match parse(&call("read_file", &args), home)? {
            ToolRequest::Read { path, .. } => Ok(path),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tilde_forms_expand_or_are_refused() {
        let home = Some("/home/u");
        let over = format!(
            "~/{}",
            "a".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 2)
        );
        assert_eq!(over.len(), maknae_proto::MAX_MUTATION_PATH_BYTES);
        let rows: Vec<(&str, Option<&str>, Result<String, CallError>)> = vec![
            ("~", home, Ok("/home/u".into())),
            ("~/a/b", home, Ok("/home/u/a/b".into())),
            ("~user/a", home, Err(CallError::RelativePath)),
            ("~~/a", home, Err(CallError::RelativePath)),
            ("~foo", home, Err(CallError::RelativePath)),
            ("~\u{0}x", home, Err(CallError::RelativePath)),
            ("~/../etc", home, Err(CallError::MalformedPath)),
            ("~/a//b", home, Err(CallError::MalformedPath)),
            ("~/./a", home, Err(CallError::MalformedPath)),
            ("~/a/", home, Err(CallError::MalformedPath)),
            (&over, home, Err(CallError::MalformedPath)),
            ("rel\u{0}", home, Err(CallError::MalformedPath)),
            ("/a/~/b", home, Ok("/a/~/b".into())),
            ("~/a", None, Err(CallError::HomeUnavailable)),
            ("~", None, Err(CallError::HomeUnavailable)),
            ("~user/a", None, Err(CallError::RelativePath)),
            ("/abs", None, Ok("/abs".into())),
        ];
        for (path, home, want) in rows {
            assert_eq!(read_path(path, home), want, "{path:?} home={home:?}");
        }
    }

    #[test]
    fn an_unknown_tool_fails_closed_without_guessing() {
        assert!(
            matches!(parse(&call("read", r#"{"path":"x"}"#), None), Err(CallError::UnknownTool(n)) if n == "read")
        );
        assert!(matches!(
            parse(&call("fs.read", r#"{"path":"x"}"#), None),
            Err(CallError::UnknownTool(_))
        ));
    }
    #[test]
    fn a_web_call_carries_its_one_argument() {
        match parse(
            &call("web_fetch", r#"{"url":"https://example.com/sentinel-566"}"#),
            None,
        ) {
            Ok(ToolRequest::WebFetch { call_id, url }) => {
                assert_eq!(call_id, "c1");
                assert_eq!(url.as_str(), "https://example.com/sentinel-566");
            }
            other => panic!("{other:?}"),
        }
        match parse(&call("web_search", r#"{"query":"sentinel-566-q"}"#), None) {
            Ok(ToolRequest::WebSearch { call_id, query }) => {
                assert_eq!(call_id, "c1");
                assert_eq!(query.as_str(), "sentinel-566-q");
            }
            other => panic!("{other:?}"),
        }
        for (name, args) in [
            ("web_fetch", r#"{"url":1}"#),
            ("web_fetch", r#"{}"#),
            ("web_search", r#"{"query":"q","url":"u"}"#),
        ] {
            assert!(
                matches!(
                    parse(&call(name, args), None),
                    Err(CallError::BadArguments(_))
                ),
                "{name} {args}"
            );
        }
        let printed = format!(
            "{:?}",
            parse(&call("web_search", r#"{"query":"sentinel-566-q"}"#), None).unwrap()
        );
        assert!(!printed.contains("sentinel-566"), "{printed}");
        assert!(printed.contains("<14 bytes>"), "{printed}");
        let printed = format!(
            "{:?}",
            parse(
                &call("web_fetch", r#"{"url":"https://u.example/sentinel-566-u"}"#),
                None
            )
            .unwrap()
        );
        assert_eq!(printed, r#"WebFetch { call_id: "c1", url: <32 bytes> }"#);
    }
    #[test]
    fn malformed_or_over_specified_arguments_are_refused_before_any_plane_call() {
        assert!(matches!(
            parse(&call("read_file", "not json"), None),
            Err(CallError::BadArguments(_))
        ));
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"x","extra":1}"#), None),
            Err(CallError::BadArguments(_))
        ));
        assert!(matches!(
            parse(&call("write_file", r#"{"path":"x"}"#), None),
            Err(CallError::BadArguments(_))
        ));
        assert!(matches!(
            parse(&call("read_file", r#"{"path":""}"#), None),
            Err(CallError::EmptyPath)
        ));
        for bad in [
            "/home/u/p/../q/f.txt",
            "/home/u//f.txt",
            "/home/u/./f.txt",
            "/home/u/dir/",
        ] {
            assert!(
                matches!(
                    parse(&call("read_file", &format!(r#"{{"path":"{bad}"}}"#)), None),
                    Err(CallError::MalformedPath)
                ),
                "read {bad}"
            );
            assert!(
                matches!(
                    parse(
                        &call(
                            "write_file",
                            &format!(r#"{{"path":"{bad}","content":"x"}}"#)
                        ),
                        None
                    ),
                    Err(CallError::MalformedPath)
                ),
                "write {bad}"
            );
        }
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"/"}"#), None),
            Ok(ToolRequest::Read { .. })
        ));
        assert!(matches!(
            parse(&call("write_file", r#"{"path":"/","content":"x"}"#), None),
            Ok(ToolRequest::Write { .. })
        ));
        // JSON's `\u0000` decodes to a NUL byte; a raw NUL is a control character serde rejects first.
        assert!(matches!(
            parse(
                &call("read_file", r#"{"path":"/home/u/a\u0000.txt"}"#),
                None
            ),
            Err(CallError::MalformedPath)
        ));
        assert!(matches!(
            parse(
                &call(
                    "write_file",
                    r#"{"path":"/home/u/a\u0000.txt","content":"x"}"#
                ),
                None
            ),
            Err(CallError::MalformedPath)
        ));
        let over = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES));
        let exact = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 1));
        assert_eq!(over.len(), maknae_proto::MAX_MUTATION_PATH_BYTES + 1);
        assert_eq!(exact.len(), maknae_proto::MAX_MUTATION_PATH_BYTES);
        assert!(matches!(
            parse(&call("read_file", &format!(r#"{{"path":"{over}"}}"#)), None),
            Err(CallError::MalformedPath)
        ));
        assert!(matches!(
            parse(
                &call(
                    "write_file",
                    &format!(r#"{{"path":"{over}","content":"x"}}"#)
                ),
                None
            ),
            Err(CallError::MalformedPath)
        ));
        assert!(matches!(
            parse(
                &call("read_file", &format!(r#"{{"path":"{exact}"}}"#)),
                None
            ),
            Ok(ToolRequest::Read { .. })
        ));
        assert!(matches!(
            parse(
                &call(
                    "write_file",
                    &format!(r#"{{"path":"{exact}","content":"x"}}"#)
                ),
                None
            ),
            Ok(ToolRequest::Write { .. })
        ));
    }
    #[test]
    fn list_directory_and_stat_path_route_to_a_listing_and_a_stat() {
        match parse(
            &call("list_directory", r#"{"path":"~/proj","after":"b-161"}"#),
            Some("/home/u"),
        ) {
            Ok(ToolRequest::List {
                call_id,
                path,
                after,
            }) => {
                assert_eq!(call_id, "c1");
                assert_eq!(path, "/home/u/proj");
                assert_eq!(after.as_deref(), Some("b-161"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse(&call("list_directory", r#"{"path":"/"}"#), None),
            Ok(ToolRequest::List { after: None, .. })
        ));
        match parse(&call("stat_path", r#"{"path":"/w/link"}"#), None) {
            Ok(ToolRequest::Stat { call_id, path }) => {
                assert_eq!(call_id, "c1");
                assert_eq!(path, "/w/link");
            }
            other => panic!("{other:?}"),
        }
        let shown = format!(
            "{:?} {:?}",
            parse(
                &call("list_directory", r#"{"path":"/a","after":"z"}"#),
                None
            )
            .unwrap(),
            parse(&call("stat_path", r#"{"path":"/b"}"#), None).unwrap()
        );
        assert!(shown.contains("List") && shown.contains("\"z\""), "{shown}");
        assert!(shown.contains("Stat") && shown.contains("/b"), "{shown}");
    }

    #[test]
    fn make_directory_and_delete_path_route_to_a_mkdir_and_a_delete() {
        match parse(
            &call("make_directory", r#"{"path":"~/proj/src-158"}"#),
            Some("/home/u"),
        ) {
            Ok(ToolRequest::Mkdir { call_id, path }) => {
                assert_eq!(call_id, "c1");
                assert_eq!(path, "/home/u/proj/src-158");
            }
            other => panic!("{other:?}"),
        }
        for (args, want) in [
            (r#"{"path":"/w/gone-158"}"#, false),
            (r#"{"path":"/w/gone-158","recursive":false}"#, false),
            (r#"{"path":"/w/gone-158","recursive":true}"#, true),
        ] {
            match parse(&call("delete_path", args), None) {
                Ok(ToolRequest::Delete {
                    call_id,
                    path,
                    recursive,
                }) => {
                    assert_eq!(call_id, "c1");
                    assert_eq!(path, "/w/gone-158");
                    assert_eq!(recursive, want, "{args}");
                }
                other => panic!("{args}: {other:?}"),
            }
        }
        let shown = format!(
            "{:?} {:?}",
            parse(&call("make_directory", r#"{"path":"/a"}"#), None).unwrap(),
            parse(
                &call("delete_path", r#"{"path":"/b","recursive":true}"#),
                None
            )
            .unwrap()
        );
        assert!(shown.contains("Mkdir") && shown.contains("/a"), "{shown}");
        assert!(
            shown.contains("Delete") && shown.contains("/b") && shown.contains("recursive: true"),
            "{shown}"
        );
    }

    #[test]
    fn a_mkdir_or_delete_call_is_checked_as_a_read_is() {
        for name in ["make_directory", "delete_path"] {
            for (args, want) in [
                (r#"{"path":"rel"}"#, CallError::RelativePath),
                (r#"{"path":""}"#, CallError::EmptyPath),
                (r#"{"path":"/a/../b"}"#, CallError::MalformedPath),
                (r#"{"path":"/a/"}"#, CallError::MalformedPath),
                (r#"{"path":"~/a"}"#, CallError::HomeUnavailable),
                (r#"{"path":"~u/a"}"#, CallError::RelativePath),
            ] {
                assert_eq!(
                    parse(&call(name, args), None).err(),
                    Some(want),
                    "{name} {args}"
                );
            }
            for args in [
                r#"{"path":"/a","extra":1}"#,
                r#"["/a"]"#,
                r#"{}"#,
                r#"{"path":7}"#,
            ] {
                assert!(
                    matches!(
                        parse(&call(name, args), None),
                        Err(CallError::BadArguments(_))
                    ),
                    "{name} {args}"
                );
            }
        }
        for recursive in [r#""yes""#, "1", "null", "[true]"] {
            let args = format!(r#"{{"path":"/a","recursive":{recursive}}}"#);
            assert!(
                matches!(
                    parse(&call("delete_path", &args), None),
                    Err(CallError::BadArguments(_))
                ),
                "{args}"
            );
        }
        assert!(matches!(
            parse(
                &call("make_directory", r#"{"path":"/a","recursive":true}"#),
                None
            ),
            Err(CallError::BadArguments(_))
        ));
    }

    #[test]
    fn a_listing_or_stat_call_is_checked_as_a_read_is() {
        for name in ["list_directory", "stat_path"] {
            for (args, want) in [
                (r#"{"path":"rel"}"#, CallError::RelativePath),
                (r#"{"path":""}"#, CallError::EmptyPath),
                (r#"{"path":"/a/../b"}"#, CallError::MalformedPath),
                (r#"{"path":"/a/"}"#, CallError::MalformedPath),
                (r#"{"path":"~/a"}"#, CallError::HomeUnavailable),
            ] {
                assert_eq!(
                    parse(&call(name, args), None).err(),
                    Some(want),
                    "{name} {args}"
                );
            }
            for args in [
                r#"{"path":"/a","extra":1}"#,
                r#"["/a"]"#,
                r#"{}"#,
                r#"{"path":7}"#,
            ] {
                assert!(
                    matches!(
                        parse(&call(name, args), None),
                        Err(CallError::BadArguments(_))
                    ),
                    "{name} {args}"
                );
            }
        }
        assert!(matches!(
            parse(&call("stat_path", r#"{"path":"/a","after":"b"}"#), None),
            Err(CallError::BadArguments(_))
        ));
    }

    #[test]
    fn a_cursor_is_one_entry_name_as_the_kernel_requires() {
        let after = |a: &str| {
            parse(
                &call(
                    "list_directory",
                    &serde_json::json!({"path": "/w", "after": a}).to_string(),
                ),
                None,
            )
        };
        for bad in ["", ".", "..", "a/b", "/", "a\u{0}b"] {
            assert!(
                matches!(after(bad), Err(CallError::BadArguments(m)) if m == "after must be one entry name from a previous page"),
                "{bad:?}"
            );
        }
        for good in ["a", "...", ".hidden", "name with spaces", "\"q"] {
            assert!(
                matches!(after(good), Ok(ToolRequest::List { .. })),
                "{good:?}"
            );
        }
        let longest = "c".repeat(maknae_proto::LIST_CURSOR_MAX_BYTES);
        assert!(matches!(after(&longest), Ok(ToolRequest::List { .. })));
        assert!(
            matches!(after(&format!("{longest}c")), Err(CallError::BadArguments(m)) if m == "after must be at most 1024 bytes; use a name from a previous page"),
            "an over-long cursor is a fixable tool error"
        );
    }

    #[test]
    fn a_write_requests_debug_never_prints_the_models_bytes() {
        let r = parse(
            &call("write_file", r#"{"path":"/a","content":"SECRET-BYTES"}"#),
            None,
        )
        .unwrap();
        let d = format!("{r:?}");
        assert!(!d.contains("SECRET-BYTES"), "{d}");
        assert!(!d.contains("Zeroizing"), "{d}");
        assert!(d.contains("<12 bytes>"), "{d}");
        let rd = format!(
            "{:?}",
            parse(&call("read_file", r#"{"path":"/a"}"#), None).unwrap()
        );
        assert!(rd.contains("Read") && rd.contains("/a"), "{rd}");
    }
    #[test]
    fn a_write_refused_for_its_path_never_owned_the_content_in_a_plain_string() {
        assert!(matches!(
            parse(
                &call(
                    "write_file",
                    r#"{"path":"relative.txt","content":"SECRET-CONTENT"}"#
                ),
                None
            ),
            Err(CallError::RelativePath)
        ));
        let args = deserialize_args(
            KernelTool::WriteFile.signature(),
            r#"{"path":"relative.txt","content":"SECRET-CONTENT"}"#,
        )
        .unwrap();
        let d = format!("{args:?}");
        assert!(!d.contains("SECRET-CONTENT"), "{d}");
        assert!(!d.contains("Zeroizing"), "{d}");
        assert!(d.contains("<14 bytes>"), "{d}");
    }
    #[test]
    fn the_content_visitor_takes_an_owned_string_by_move_and_a_borrowed_one_by_copy() {
        use serde::de::Visitor;
        let moved = ZeroizingStringVisitor
            .visit_string::<serde_json::Error>("SECRET-MOVED".to_string())
            .unwrap();
        assert_eq!(&*moved.0, "SECRET-MOVED");
        let copied = ZeroizingStringVisitor
            .visit_str::<serde_json::Error>("SECRET-COPIED")
            .unwrap();
        assert_eq!(&*copied.0, "SECRET-COPIED");
        let e = deserialize_args(
            KernelTool::WriteFile.signature(),
            r#"{"path":"/a","content":7}"#,
        )
        .unwrap_err();
        assert!(e.to_string().contains("a JSON string"), "{e}");
    }
    #[test]
    fn task_agent_routes_its_agent_and_prompt_and_never_prints_the_prompt() {
        let got = parse(
            &call(
                "task_agent",
                r#"{"agent":"jin","prompt":"sentinel-609-route"}"#,
            ),
            None,
        )
        .unwrap();
        assert!(
            !format!("{got:?}").contains("sentinel-609-route"),
            "{got:?}"
        );
        let ToolRequest::TaskAgent {
            call_id,
            agent,
            prompt,
        } = got
        else {
            panic!("{got:?}");
        };
        assert_eq!((call_id.as_str(), agent.as_str()), ("c1", "jin"));
        assert_eq!(prompt.as_str(), "sentinel-609-route");
        for args in [
            r#"{"agent":"jin"}"#,
            r#"{"prompt":"p"}"#,
            r#"{"agent":"jin","prompt":"p","path":"/x"}"#,
            r#"["jin","p"]"#,
        ] {
            assert!(
                matches!(
                    parse(&call("task_agent", args), None),
                    Err(CallError::BadArguments(_))
                ),
                "{args}"
            );
        }
    }

    #[test]
    fn a_refused_call_is_refused_by_its_marker_before_any_argument_parse() {
        for name in [
            "write_file",
            "read_file",
            "list_directory",
            "stat_path",
            "make_directory",
            "delete_path",
            "task_agent",
        ] {
            let c = ProposedToolCall {
                refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 70_000 }),
                ..call(name, "")
            };
            assert!(
                matches!(parse(&c, None), Err(CallError::ArgumentsOverBound(70_000))),
                "{name}"
            );
        }
    }
    #[test]
    fn positional_array_arguments_are_refused_never_deserialized_by_position() {
        for (name, args) in [
            ("read_file", r#"["/allowed/file"]"#),
            ("write_file", r#"["/allowed/file","SECRET-POSITIONAL"]"#),
            ("read_file", "  [\"/allowed/file\"]"),
            ("read_file", "null"),
            ("write_file", r#""just a string""#),
        ] {
            assert!(
                matches!(parse(&call(name, args), None), Err(CallError::BadArguments(m)) if m == "tool arguments must be a JSON object"),
                "{name} {args} routed"
            );
        }
        assert!(matches!(
            parse(&call("read_file", "\n\t {\"path\":\"/a\"}"), None),
            Ok(ToolRequest::Read { .. })
        ));
    }

    #[test]
    fn a_key_that_is_not_a_string_is_refused_as_a_field_identifier() {
        let seed = FieldSeed {
            fields: &[],
            expected: &[],
        };
        let key = serde::de::value::U64Deserializer::<serde::de::value::Error>::new(1);
        assert_eq!(
            seed.deserialize(key).unwrap_err().to_string(),
            "invalid type: integer `1`, expected field identifier"
        );
    }

    #[test]
    fn each_argument_fault_is_refused_with_serdes_own_text() {
        for (name, args, want) in [
            (
                "read_file",
                r#"{"path":"/a","path":7}"#,
                "duplicate field `path` at line 1 column 19",
            ),
            (
                "delete_path",
                r#"{"recursive":true,"recursive":false}"#,
                "duplicate field `recursive` at line 1 column 29",
            ),
            (
                "read_file",
                r#"{"extra":1,"path":"/a"}"#,
                "unknown field `extra`, expected one of `path`, `offset`, `limit`, `column` at line 1 column 8",
            ),
            (
                "stat_path",
                r#"{"after":"b"}"#,
                "unknown field `after`, expected `path` at line 1 column 8",
            ),
            (
                "task_agent",
                r#"{}"#,
                "missing field `agent` at line 1 column 2",
            ),
            (
                "write_file",
                r#"{"content":"x"}"#,
                "missing field `path` at line 1 column 15",
            ),
            (
                "read_file",
                r#"{"path":"/a","limit":4294967296}"#,
                "invalid value: integer `4294967296`, expected u32 at line 1 column 31",
            ),
            (
                "read_file",
                r#"{"path":"/a","column":-1}"#,
                "invalid value: integer `-1`, expected u64 at line 1 column 24",
            ),
            (
                "list_directory",
                r#"{"path":"/a","after":7}"#,
                "invalid type: integer `7`, expected a string at line 1 column 22",
            ),
            (
                "read_file",
                r#"{"path":"/a"} x"#,
                "trailing characters at line 1 column 15",
            ),
            (
                "read_file",
                r#"{"path":"rel","offset":0}"#,
                "offset and limit must be at least 1",
            ),
        ] {
            assert_eq!(
                parse(&call(name, args), None).err(),
                Some(CallError::BadArguments(want.into())),
                "{name} {args}"
            );
        }
        assert!(matches!(
            parse(
                &call("list_directory", r#"{"path":"/a","after":null}"#),
                None
            ),
            Ok(ToolRequest::List { after: None, .. })
        ));
    }

    #[test]
    fn the_parsed_fields_are_the_signatures_model_fields() {
        for tool in KernelTool::ALL {
            let sig = tool.signature();
            let names: Vec<&str> = model_slots(sig).iter().map(|s| s.name).collect();
            assert_eq!(names, sig.model_fields, "{tool:?}");
        }
    }

    #[test]
    fn an_argument_its_signature_does_not_type_is_refused() {
        let mut a = Args(vec![
            ("t", Arg::Bool(true)),
            ("s", Arg::Bool(true)),
            ("c", Arg::Bool(true)),
            ("i", Arg::Bool(true)),
            ("u", Arg::Integer(u64::from(u32::MAX) + 1)),
            ("b", Arg::Integer(1)),
        ]);
        assert_eq!(a.text("t"), Err(mismatch("t")));
        assert!(matches!(a.secret("s"), Err(e) if e == mismatch("s")));
        assert_eq!(a.cursor("c"), Err(mismatch("c")));
        assert_eq!(a.integer("i"), Err(mismatch("i")));
        assert_eq!(a.integer_u32("u"), Err(mismatch("u")));
        assert_eq!(a.boolean("b"), Err(mismatch("b")));
        assert_eq!(a.text("t"), Err(mismatch("t")));
        assert_eq!(
            mismatch("t"),
            CallError::BadArguments("argument t does not match its tool's signature".into())
        );

        static BOUND_KIND: Signature = Signature {
            entry: "x",
            shape: maknae_proto::tool::DEFAULT_SHAPE,
            description: "",
            slots: &[Slot {
                name: "mode",
                kind: SlotKind::Mode,
                carriage: Carriage::Local { description: "" },
            }],
            model_fields: &["mode"],
            class: maknae_proto::FrameClass::Attempt,
            takes_conversation: true,
        };
        let e = deserialize_args(&BOUND_KIND, r#"{"mode":1}"#).unwrap_err();
        assert!(
            e.to_string()
                .contains("slot mode is not one the model fills"),
            "{e}"
        );
        let e = deserialize_args(&BOUND_KIND, "[1]").unwrap_err();
        assert!(e.to_string().contains("expected a JSON object"), "{e}");
    }

    #[test]
    fn parse_configured_reads_a_shape_call_and_an_argv_call() {
        let shaped = parse_configured(&call(
            "gh",
            r#"{"program":"gh","shape":"issue.view","slots":{"number":"7","repo":"o/r"},"binding":2}"#,
        ))
        .unwrap();
        assert_eq!(
            (&shaped.call_id[..], &shaped.entry[..], &shaped.program[..]),
            ("c1", "gh", "gh")
        );
        match shaped.form {
            ConfiguredForm::Shape {
                shape,
                slots,
                binding,
            } => {
                assert_eq!(shape, "issue.view");
                let slots: Vec<(&str, &str)> =
                    slots.iter().map(|(k, v)| (&k[..], v.expose())).collect();
                assert_eq!(slots, vec![("number", "7"), ("repo", "o/r")]);
                assert_eq!(binding, Some(2));
            }
            other => panic!("{other:?}"),
        }
        let unbound =
            parse_configured(&call("gh", r#"{"program":"gh","shape":"s","slots":{}}"#)).unwrap();
        assert!(matches!(
            unbound.form,
            ConfiguredForm::Shape { binding: None, ref slots, .. } if slots.is_empty()
        ));
        let argv = parse_configured(&call(
            "rust-scratch",
            r#"{"program":"cargo","argv":["build","--release"]}"#,
        ))
        .unwrap();
        assert_eq!(
            (&argv.entry[..], &argv.program[..]),
            ("rust-scratch", "cargo")
        );
        match argv.form {
            ConfiguredForm::Argv(tokens) => assert_eq!(
                tokens.iter().map(|t| t.expose()).collect::<Vec<_>>(),
                vec!["build", "--release"]
            ),
            other => panic!("{other:?}"),
        }
        let at_bound = serde_json::json!({
            "program": "cargo",
            "argv": vec!["x"; maknae_proto::tool::TOOL_ARGS_MAX],
        })
        .to_string();
        assert!(matches!(
            parse_configured(&call("e", &at_bound)).unwrap().form,
            ConfiguredForm::Argv(t) if t.len() == maknae_proto::tool::TOOL_ARGS_MAX
        ));
    }

    fn form_call(args: &str, shape: &str, argv: bool) -> ProposedToolCall {
        ProposedToolCall {
            form: Some(maknae_proto::forms::FormRef {
                entry: "gh".into(),
                program: "gh-cli".into(),
                shape: shape.into(),
                argv,
            }),
            ..call("gh__whatever", args)
        }
    }

    #[test]
    fn a_form_call_is_built_from_its_form_ref_and_its_own_slots() {
        let shaped = parse_configured(&form_call(
            r#"{"state":"open","repo":"a/b","binding":2}"#,
            "issue.list",
            false,
        ))
        .unwrap();
        assert_eq!(
            (&shaped.call_id[..], &shaped.entry[..], &shaped.program[..]),
            ("c1", "gh", "gh-cli")
        );
        match shaped.form {
            ConfiguredForm::Shape {
                shape,
                slots,
                binding,
            } => {
                assert_eq!((shape.as_str(), binding), ("issue.list", Some(2)));
                assert_eq!(
                    slots
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.expose()))
                        .collect::<Vec<_>>(),
                    [("repo", "a/b"), ("state", "open")]
                );
            }
            other => panic!("{other:?}"),
        }
        let bare = parse_configured(&form_call("{}", "issue.list", false)).unwrap();
        assert!(matches!(
            bare.form,
            ConfiguredForm::Shape { binding: None, ref slots, .. } if slots.is_empty()
        ));
        let argv =
            parse_configured(&form_call(r#"{"argv":["issue","list"]}"#, ":argv", true)).unwrap();
        assert_eq!((&argv.entry[..], &argv.program[..]), ("gh", "gh-cli"));
        match argv.form {
            ConfiguredForm::Argv(tokens) => assert_eq!(
                tokens.iter().map(|t| t.expose()).collect::<Vec<_>>(),
                ["issue", "list"]
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_form_call_refuses_each_malformed_object() {
        let over = serde_json::json!({
            "argv": vec!["x"; maknae_proto::tool::TOOL_ARGS_MAX + 1],
        })
        .to_string();
        let rows: Vec<(&str, bool, String)> = vec![
            (r#"{"argv":["a"],"binding":1}"#, true, "unknown field `binding`, expected `argv` at line 1 column 23".into()),
            ("{}", true, "missing field `argv`".into()),
            (r#"{"argv":["a"],"argv":["b"]}"#, true, "duplicate field `argv` at line 1 column 27".into()),
            (r#"{"argv":"a"}"#, true, "invalid type: string \"a\", expected a list of at most 64 strings at line 1 column 11".into()),
            (&over, true, "invalid length 65, expected a list of at most 64 strings at line 1 column 269".into()),
            (r#"{"state":1}"#, false, "invalid type: integer `1`, expected a JSON string at line 1 column 10".into()),
            (r#"{"state":"a","state":"b"}"#, false, "duplicate field `state` at line 1 column 25".into()),
            (r#"{"binding":1,"binding":2}"#, false, "duplicate field `binding` at line 1 column 25".into()),
            (r#"{"binding":"1"}"#, false, "invalid type: string \"1\", expected u64 at line 1 column 14".into()),
            (r#"{"state":"a"} x"#, false, "trailing characters at line 1 column 15".into()),
            ("[]", false, "tool arguments must be a JSON object".into()),
        ];
        for (args, argv, want) in rows {
            let shape = if argv { ":argv" } else { "issue.list" };
            match parse_configured(&form_call(args, shape, argv)) {
                Err(CallError::BadArguments(got)) => assert_eq!(got, want, "{args}"),
                other => panic!("{args}: {other:?}"),
            }
        }
    }

    #[test]
    fn form_arguments_that_are_not_an_object_name_what_was_expected() {
        for argv in [true, false] {
            let mut de = serde_json::Deserializer::from_str("[1]");
            match FormArgsSeed(argv).deserialize(&mut de) {
                Err(e) => assert!(e.to_string().contains("expected a JSON object"), "{e}"),
                Ok(_) => panic!("an array is not a form's arguments"),
            }
        }
    }

    #[test]
    fn a_not_offered_call_is_refused_by_its_marker_before_any_parse() {
        let stub = ProposedToolCall {
            refused: Some(maknae_proto::CallRefusal::NotOffered),
            ..call("read_file", "")
        };
        assert!(matches!(parse(&stub, None), Err(CallError::NotOffered)));
        assert!(matches!(
            parse_configured(&stub),
            Err(CallError::NotOffered)
        ));
        let formed = ProposedToolCall {
            refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 70_000 }),
            ..form_call("", ":argv", true)
        };
        assert!(matches!(
            parse_configured(&formed),
            Err(CallError::ArgumentsOverBound(70_000))
        ));
    }

    #[test]
    fn tool_forms_takes_an_optional_entry() {
        let entry = |args: &str| match parse(&call("tool_forms", args), None) {
            Ok(ToolRequest::ToolForms { call_id, entry }) => {
                assert_eq!(call_id, "c1");
                Ok(entry)
            }
            Ok(other) => panic!("{other:?}"),
            Err(e) => Err(e),
        };
        assert_eq!(entry(r#"{"entry":"gh"}"#), Ok(Some("gh".into())));
        assert_eq!(entry("{}"), Ok(None));
        assert!(matches!(
            entry(r#"{"entry":null}"#),
            Err(CallError::BadArguments(_))
        ));
        assert!(matches!(
            entry(r#"{"entry":7}"#),
            Err(CallError::BadArguments(_))
        ));
        assert!(matches!(
            entry(r#"{"other":"x"}"#),
            Err(CallError::BadArguments(_))
        ));
        assert_eq!(
            format!(
                "{:?}",
                parse(&call("tool_forms", r#"{"entry":"gh"}"#), None).unwrap()
            ),
            r#"ToolForms { call_id: "c1", entry: Some("gh") }"#
        );
    }

    #[test]
    fn parse_configured_refuses_each_malformed_object() {
        let either = "give either argv, or shape with slots and an optional binding";
        let over = serde_json::json!({
            "program": "cargo",
            "argv": vec!["x"; maknae_proto::tool::TOOL_ARGS_MAX + 1],
        })
        .to_string();
        let rows: Vec<(&str, String)> = vec![
            ("{}", "missing field `program` at line 1 column 2".into()),
            (
                r#"{"argv":["a"]}"#,
                "missing field `program` at line 1 column 14".into(),
            ),
            (
                r#"{"program":"gh","shape":"s","slots":{},"argv":["a"]}"#,
                format!("{either} at line 1 column 52"),
            ),
            (
                r#"{"program":"gh","extra":1}"#,
                "unknown field `extra`, expected one of `program`, `shape`, `slots`, `argv`, `binding` at line 1 column 23".into(),
            ),
            (
                r#"{"program":"gh","program":"git","argv":[]}"#,
                "duplicate field `program` at line 1 column 31".into(),
            ),
            (
                &over,
                "invalid length 65, expected a list of at most 64 strings at line 1 column 269".into(),
            ),
            (
                r#"{"program":"cargo","argv":["a"],"binding":1}"#,
                format!("{either} at line 1 column 44"),
            ),
            (
                r#"{"program":"gh","shape":"s","slots":{},"binding":-1}"#,
                "invalid value: integer `-1`, expected u64 at line 1 column 51".into(),
            ),
            (
                r#"{"program":"cargo","argv":["a"]} x"#,
                "trailing characters at line 1 column 34".into(),
            ),
            (
                r#"{"program":"gh","shape":"s"}"#,
                format!("{either} at line 1 column 28"),
            ),
            (
                r#"{"program":"gh","slots":{}}"#,
                format!("{either} at line 1 column 27"),
            ),
            (
                r#"{"program":"gh","shape":"s","slots":{"a":"1","a":"2"}}"#,
                "duplicate slot at line 1 column 53".into(),
            ),
            (
                r#"{"program":"gh","shape":"s","slots":{"a":1}}"#,
                "invalid type: integer `1`, expected a JSON string at line 1 column 42".into(),
            ),
            (
                r#"{"program":7,"argv":[]}"#,
                "invalid type: integer `7`, expected a JSON string at line 1 column 12".into(),
            ),
            (
                r#"{"program":"gh","argv":"build"}"#,
                "invalid type: string \"build\", expected a list of at most 64 strings at line 1 column 30".into(),
            ),
            (
                r#"{"program":"gh","shape":"s","slots":[]}"#,
                "invalid type: sequence, expected an object of slot names to strings at line 1 column 36".into(),
            ),
        ];
        for (args, want) in rows {
            assert_eq!(
                parse_configured(&call("gh", args)).err(),
                Some(CallError::BadArguments(want)),
                "{args}"
            );
        }
        assert_eq!(
            parse_configured(&call("gh", r#"["gh"]"#)).err(),
            Some(CallError::BadArguments(
                "tool arguments must be a JSON object".into()
            ))
        );
        let e = ConfiguredArgs::deserialize(&mut serde_json::Deserializer::from_str("[1]"))
            .err()
            .unwrap();
        assert_eq!(
            e.to_string(),
            "invalid type: sequence, expected a JSON object at line 1 column 0"
        );
        let refused = ProposedToolCall {
            refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 70_000 }),
            ..call("gh", r#"{"program":"gh","argv":[]}"#)
        };
        assert_eq!(
            parse_configured(&refused).err(),
            Some(CallError::ArgumentsOverBound(70_000))
        );
    }

    #[test]
    fn a_configured_calls_debug_never_prints_a_value() {
        let argv = parse_configured(&call(
            "e",
            r#"{"program":"cargo","argv":["sentinel-771-argv"]}"#,
        ))
        .unwrap();
        let d = format!("{argv:?}");
        assert!(!d.contains("sentinel-771-argv"), "{d}");
        assert!(d.contains("<1 tokens>"), "{d}");
        let shaped = parse_configured(&call(
            "e",
            r#"{"program":"gh","shape":"s","slots":{"title":"sentinel-771-slot"},"binding":3}"#,
        ))
        .unwrap();
        let d = format!("{shaped:?}");
        assert!(!d.contains("sentinel-771-slot"), "{d}");
        assert_eq!(
            d,
            r#"ConfiguredCall { call_id: "c1", entry: "e", program: "gh", form: Shape { shape: "s", slots: ["title"], binding: Some(3) } }"#
        );
    }
}
