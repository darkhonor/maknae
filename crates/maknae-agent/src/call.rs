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
}

/// Redacting, by hand — the crate convention (`maknae-proto/src/bytes.rs:25-32`,
/// and `impl Debug for SecretText` at `wire.rs:44-48`): a derived `Debug` would
/// dump the model's write bytes into any `{:?}`, including a test's
/// `panic!("{other:?}")`.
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    UnknownTool(String),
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

pub fn parse(call: &ProposedToolCall, home: Option<&str>) -> Result<ToolRequest, CallError> {
    if let Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes }) = call.refused {
        return Err(CallError::ArgumentsOverBound(bytes));
    }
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{ProposedToolCall, SecretText};
    use zeroize::Zeroizing;
    fn call(name: &str, args: &str) -> ProposedToolCall {
        ProposedToolCall {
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
        // Resolving against the CLI's CWD would let the launch directory
        // decide what the model's path means, and would make the delegated
        // descriptor's path differ from the wire's — the `object_requested`
        // symlink-probe signal. Refused here, as a tool error the model can fix.
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"notes.txt"}"#), None),
            Err(CallError::RelativePath)
        ));
        assert!(matches!(
            parse(&call("write_file", r#"{"path":"./a","content":"x"}"#), None),
            Err(CallError::RelativePath)
        ));
        // This crate reads no environment: `~` expands only against a home
        // the host hands it (#596), and without one it is refused.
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
        // The kernel's `lexical_pregate` (maknae-kernel/src/handler.rs) refuses
        // these LEXICALLY, before the PDP and before anything is opened; either
        // leg renders as `unavailable — do not retry`, unappealable, for a typo
        // the model could have fixed from a tool error. Mirrored here rule for
        // rule (never imported - the brain links no kernel).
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
        // Bare `/` is what the kernel's pre-gate ACCEPTS - vacuously, it matches
        // no glob downstream, so the kernel answers it with a real DECISION
        // (deny) rather than a shape fault. Mirrored: accepted here too, so the
        // model sees the decision and not a router opinion.
        assert!(matches!(
            parse(&call("read_file", r#"{"path":"/"}"#), None),
            Ok(ToolRequest::Read { .. })
        ));
        assert!(matches!(
            parse(&call("write_file", r#"{"path":"/","content":"x"}"#), None),
            Ok(ToolRequest::Write { .. })
        ));
        // The kernel's WRITE gate adds two rules its READ pre-gate does not
        // state (`maknae-kernel/src/mutation.rs`'s `checked`, run BEFORE
        // `authorize`): a NUL byte, and a path longer than
        // `MAX_MUTATION_PATH_BYTES`. Pre-PDP they answer `Unauthorized`, which
        // the write lane cannot tell from a decision — so a typo rendered as
        // "the write may have happened … do not touch that file again".
        //
        // Applied to READS too, and that is NOT the router being stricter than
        // the kernel: neither shape can ever be SERVED. The read leg states no
        // NUL or length rule, so such a read travels — and then the subject's
        // own `open_path_for_delegation` cannot open it (a NUL byte is not a
        // filename; the constant is 4096, which is the whole of Linux's
        // PATH_MAX and four times macOS's), the request goes UNARMED — and,
        // if the path is otherwise lexically canonical, the kernel denies it
        // for want of a descriptor; if it also carries an empty, `.` or `..`
        // segment, the lexical pre-gate answers `BadRequest` for the shape
        // first. Both render as `unavailable — do not retry`, equally
        // unappealable, which is the point. Refused here, on both legs, as a
        // tool error the model can fix.
        //
        // A NUL rides in as JSON's `\u0000`, which serde decodes to the byte;
        // a raw NUL in the JSON would be a control character serde rejects
        // first, and would prove nothing about this rule.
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
        // Built the way the kernel's own `checked` vector table builds them
        // (mutation.rs): the leading `/` counts toward the length.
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
        // The comparator is the kernel's `>`, not `>=`: a path of EXACTLY
        // `MAX_MUTATION_PATH_BYTES` is accepted, on both legs. Without these
        // two rows a `>` → `>=` mutant survives, and the router would refuse
        // a write the kernel would have taken.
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
        // A `#[derive(Debug)]` substitution prints `Zeroizing([...])`, so the
        // absence assertion fails on its own — not only the `<12 bytes>` marker.
        assert!(!d.contains("Zeroizing"), "{d}");
        assert!(d.contains("<12 bytes>"), "{d}");
        // The Read arm of the hand-written impl is a T1 region too (measured:
        // without this, route.rs sits at 88% against the 95 floor).
        let rd = format!(
            "{:?}",
            parse(&call("read_file", r#"{"path":"/a"}"#), None).unwrap()
        );
        assert!(rd.contains("Read") && rd.contains("/a"), "{rd}");
    }
    /// codex round 1, critical 1 — the REFUSAL path. `checked_path` is
    /// consulted only after the whole argument object has been deserialized,
    /// so on a bad path the model's write bytes are already an owned
    /// allocation that nothing wipes; a deserialization failure occurring
    /// after `content` was read is the same shape. The bytes must sit in a
    /// zeroizing owner from the moment serde hands them over, not from the
    /// success path onward — and the value that exists before `checked_path`
    /// runs must redact, because that is the one a `{:?}` of a parse error
    /// or a debug line would print.
    #[test]
    fn a_write_refused_for_its_path_never_owned_the_content_in_a_plain_string() {
        // The refusal itself, unchanged.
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
        // A `#[derive(Debug)]` substitution on the newtype prints
        // `Zeroizing("SECRET-CONTENT")` (zeroize 1.9 derives `Debug` on
        // `Zeroizing` and names it), so the marker assertion below fails on
        // its own, not only the absence one.
        assert!(!d.contains("Zeroizing"), "{d}");
        assert!(d.contains("<14 bytes>"), "{d}");
    }
    /// The visitor's two arms and its `expecting` text. `visit_string` — the
    /// arm that MOVES an owned `String` instead of copying it — is
    /// unreachable through `serde_json::from_str`, which hands out `&str`
    /// for every input, so it is exercised directly rather than left as an
    /// uncovered region in a T1 file.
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
        // `expecting` reaches the model as the tool error's own text, and a
        // non-string `content` is the input that produces it.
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
    /// codex round 1, important 1: serde's DERIVED struct visitor accepts a
    /// positional ARRAY as well as a map, and `deny_unknown_fields` does not
    /// turn that representation off — `["/allowed/file"]` deserialized into
    /// `ReadArgs` and EXECUTED. The tool schemas the model is handed declare
    /// objects with named properties, so an array is a malformed call, and it
    /// is refused before anything is deserialized: parsing it into a
    /// `serde_json::Value` first to inspect its shape would copy the model's
    /// write bytes into a plain `String`, which is the very thing critical 1
    /// above closes.
    #[test]
    fn positional_array_arguments_are_refused_never_deserialized_by_position() {
        for (name, args) in [
            ("read_file", r#"["/allowed/file"]"#),
            ("write_file", r#"["/allowed/file","SECRET-POSITIONAL"]"#),
            // Leading whitespace is skipped exactly as the parser would skip
            // it, so a padded array is still an array.
            ("read_file", "  [\"/allowed/file\"]"),
            // Every other JSON value meets the same check.
            ("read_file", "null"),
            ("write_file", r#""just a string""#),
        ] {
            assert!(
                matches!(parse(&call(name, args), None), Err(CallError::BadArguments(m)) if m == "tool arguments must be a JSON object"),
                "{name} {args} routed"
            );
        }
        // And a padded OBJECT still routes — the check trims first, so this
        // row is the discriminator against a mutant dropping the trim.
        assert!(matches!(
            parse(&call("read_file", "\n\t {\"path\":\"/a\"}"), None),
            Ok(ToolRequest::Read { .. })
        ));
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

    const PORTED_ARGUMENTS: &[&str] = &[
        r#"{"path":"/home/u/notes.txt"}"#,
        r#"{"path":"/h/f"}"#,
        r#"{"path":"/h/f","offset":42,"limit":5,"column":65536}"#,
        r#"{"path":"/h/f","offset":0}"#,
        r#"{"path":"/h/f","limit":0}"#,
        r#"{"path":"/h/f","offset":"2"}"#,
        r#"{"path":"/h/f","limit":-1}"#,
        r#"{"path":"/home/u/a.txt","content":"héllo\n"}"#,
        r#"{"path":"notes.txt"}"#,
        r#"{"path":"./a","content":"x"}"#,
        r#"{"path":"~/foo"}"#,
        r#"{"path":"~/maknae-470.txt","content":"hello"}"#,
        r#"{"path":"x"}"#,
        r#"{"path":"x","extra":1}"#,
        r#"{"path":""}"#,
        r#"{"path":"/"}"#,
        r#"{"path":"/","content":"x"}"#,
        r#"{"path":"/home/u/a\u0000.txt"}"#,
        r#"{"path":"/home/u/a\u0000.txt","content":"x"}"#,
        r#"{"path":"~/proj","after":"b-161"}"#,
        r#"{"path":"/w/link"}"#,
        r#"{"path":"/a","after":"z"}"#,
        r#"{"path":"/b"}"#,
        r#"{"path":"~/proj/src-158"}"#,
        r#"{"path":"/w/gone-158"}"#,
        r#"{"path":"/w/gone-158","recursive":false}"#,
        r#"{"path":"/w/gone-158","recursive":true}"#,
        r#"{"path":"/a"}"#,
        r#"{"path":"/b","recursive":true}"#,
        r#"{"path":"rel"}"#,
        r#"{"path":"/a/../b"}"#,
        r#"{"path":"/a/"}"#,
        r#"{"path":"~/a"}"#,
        r#"{"path":"~u/a"}"#,
        r#"{"path":"/a","extra":1}"#,
        r#"["/a"]"#,
        r#"{}"#,
        r#"{"path":7}"#,
        r#"{"path":"/a","recursive":"yes"}"#,
        r#"{"path":"/a","recursive":1}"#,
        r#"{"path":"/a","recursive":null}"#,
        r#"{"path":"/a","recursive":[true]}"#,
        r#"{"path":"/a","recursive":true}"#,
        r#"{"path":"/a","after":"b"}"#,
        r#"{"path":"/a","content":"SECRET-BYTES"}"#,
        r#"{"path":"relative.txt","content":"SECRET-CONTENT"}"#,
        r#"{"path":"/a","content":7}"#,
        r#"{"agent":"jin","prompt":"sentinel-609-route"}"#,
        r#"{"agent":"jin"}"#,
        r#"{"prompt":"p"}"#,
        r#"{"agent":"jin","prompt":"p","path":"/x"}"#,
        r#"["jin","p"]"#,
        r#"["/allowed/file"]"#,
        r#"["/allowed/file","SECRET-POSITIONAL"]"#,
        "  [\"/allowed/file\"]",
        "null",
        r#""just a string""#,
        "\n\t {\"path\":\"/a\"}",
        "not json",
    ];

    const TOOLS: &[(&str, &[(&str, &str)])] = &[
        (
            "read_file",
            &[
                ("path", r#""/a""#),
                ("offset", "3"),
                ("limit", "5"),
                ("column", "7"),
            ],
        ),
        ("write_file", &[("path", r#""/a""#), ("content", r#""x""#)]),
        (
            "list_directory",
            &[("path", r#""/a""#), ("after", r#""b""#)],
        ),
        ("stat_path", &[("path", r#""/a""#)]),
        ("make_directory", &[("path", r#""/a""#)]),
        ("delete_path", &[("path", r#""/a""#), ("recursive", "true")]),
        ("task_agent", &[("agent", r#""jin""#), ("prompt", r#""p""#)]),
    ];

    fn object(fields: &[(&str, &str)]) -> String {
        let body: Vec<String> = fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        format!("{{{}}}", body.join(","))
    }

    fn wrong_type(v: &str) -> &'static str {
        if v.starts_with('"') {
            "7"
        } else if v == "true" {
            r#""true""#
        } else {
            r#""7""#
        }
    }

    fn corpus() -> Vec<String> {
        let mut c: Vec<String> = PORTED_ARGUMENTS.iter().map(|s| s.to_string()).collect();
        let over = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES));
        let exact = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 1));
        let tilde_over = format!(
            "~/{}",
            "a".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 2)
        );
        let longest = "c".repeat(maknae_proto::LIST_CURSOR_MAX_BYTES);
        for path in [
            "~",
            "~/a/b",
            "~user/a",
            "~~/a",
            "~foo",
            "~\u{0}x",
            "~/../etc",
            "~/a//b",
            "~/./a",
            "~/a/",
            "/a/~/b",
            "/abs",
            "/home/u/p/../q/f.txt",
            "/home/u//f.txt",
            "/home/u/./f.txt",
            "/home/u/dir/",
            &over,
            &exact,
            &tilde_over,
        ] {
            c.push(serde_json::json!({ "path": path }).to_string());
            c.push(serde_json::json!({ "path": path, "content": "x" }).to_string());
        }
        for after in [
            "",
            ".",
            "..",
            "a/b",
            "/",
            "a\u{0}b",
            "a",
            "...",
            ".hidden",
            "name with spaces",
            "\"q",
            &longest,
            &format!("{longest}c"),
        ] {
            c.push(serde_json::json!({ "path": "/w", "after": after }).to_string());
            c.push(serde_json::json!({ "path": "rel", "after": after }).to_string());
        }
        c.extend(
            [
                r#"{"path":"rel","offset":0}"#,
                r#"{"recursive":true,"recursive":false}"#,
                r#"{"path":"/a","column":-1}"#,
                r#"{"path":"/a","after":null}"#,
                r#"{"after":"b"}"#,
                r#"{"content":"x"}"#,
                r#"{"path":"rel","limit":0}"#,
                r#"{"path":"","limit":0}"#,
                r#"{"path":"/a","offset":0,"limit":0}"#,
                r#"{"path":"rel","after":"a/b"}"#,
                r#"{"path":"rel","content":7}"#,
                r#"{"extra":1,"path":"/a"}"#,
                r#"{"extra":1}"#,
                r#"{"path":"/a"}"#,
                r#"{"path":"/a",}"#,
                r#"{"path":"/a""#,
                r#"{"path":"/a","path":7}"#,
                r#"{"path":7,"path":"/a"}"#,
                r#"{"path":"/a","content":"é\n"}"#,
                r#"{"path":"/a","offset":18446744073709551615}"#,
                r#"{"path":"/a","offset":18446744073709551616}"#,
                r#"{"path":"/a","column":1.5}"#,
                r#"{"path":"/a","limit":4294967295}"#,
                "[]",
                "\"str\"",
                "\u{0b}{\"path\":\"/a\"}",
                "\u{a0}{\"path\":\"/a\"}",
                "",
                "   ",
                "{",
            ]
            .map(String::from),
        );
        for (_, fields) in TOOLS {
            let base = object(fields);
            c.push(base.clone());
            c.push(format!("{base} x"));
            c.push(format!(" \n\t{base}"));
            let mut with_extra = fields.to_vec();
            with_extra.push(("extra", "1"));
            c.push(object(&with_extra));
            for extra in [("limit", "4294967296"), ("offset", "-1")] {
                let mut v = fields.to_vec();
                v.push(extra);
                c.push(object(&v));
            }
            let values: Vec<&str> = fields.iter().map(|(_, v)| *v).collect();
            c.push(format!("[{}]", values.join(",")));
            for i in 0..fields.len() {
                let mut missing = fields.to_vec();
                missing.remove(i);
                c.push(object(&missing));
                let mut dup = fields.to_vec();
                dup.push(fields[i]);
                c.push(object(&dup));
                let mut null = fields.to_vec();
                null[i].1 = "null";
                c.push(object(&null));
                let mut wrong = fields.to_vec();
                wrong[i].1 = wrong_type(fields[i].1);
                c.push(object(&wrong));
            }
        }
        c
    }

    #[test]
    fn parse_answers_every_call_exactly_as_route_did() {
        let mut names: Vec<&str> = TOOLS.iter().map(|(n, _)| *n).collect();
        names.extend(["read", "fs.read", ""]);
        let mut compared = 0;
        for args in corpus() {
            for name in &names {
                for refused in [
                    None,
                    Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 70_000 }),
                ] {
                    let c = ProposedToolCall {
                        refused,
                        ..call(name, &args)
                    };
                    for home in [None, Some("/home/u")] {
                        let got = parse(&c, home);
                        let want = crate::route::route(&c, home);
                        assert_eq!(
                            format!("{got:?}"),
                            format!("{want:?}"),
                            "{name} {args:?} home={home:?}"
                        );
                        match (got, want) {
                            (
                                Ok(ToolRequest::Write { content: a, .. }),
                                Ok(crate::route::ToolRequest::Write { content: b, .. }),
                            ) => assert_eq!(&a[..], &b[..], "{name} {args:?}"),
                            (
                                Ok(ToolRequest::TaskAgent { prompt: a, .. }),
                                Ok(crate::route::ToolRequest::TaskAgent { prompt: b, .. }),
                            ) => assert_eq!(a.as_str(), b.as_str(), "{name} {args:?}"),
                            _ => {}
                        }
                        compared += 1;
                    }
                }
            }
        }
        assert!(compared > 4000, "{compared}");
    }
}
