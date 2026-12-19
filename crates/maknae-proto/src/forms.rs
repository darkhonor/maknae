//! The progressive tool menu (#764): the index `tool_forms` describes, and the forms of the
//! entries a conversation has loaded.
use serde::{Deserialize, Serialize};

pub const ENTRY_NAME_MAX: usize = 32;
pub const INDEX_NAMES_MAX: usize = 32;
pub const INDEX_BYTES_MAX: usize = 1024;
pub const FORMS_LINE_MAX: usize = 160;
pub const FORMS_LINES_MAX: usize = 64;
pub const LOADED_MAX: usize = 8;
pub const MENU_FORMS_MAX: usize = 64;
pub const MENU_BYTES_MAX: usize = 48 * 1024;
pub const FORM_NAME_MAX: usize = 64;
pub const FORM_ARGV_MAX: usize = crate::tool::TOOL_ARGS_MAX;
pub const BINDING_FORM_SLOT: &str = "binding";
pub const FORM_REF_FIELD_MAX: usize = 64;

pub const LOAD_HINT: &str =
    "no granted form matches this call; call `tool_forms` with the entry to load its forms";

pub const NEEDS_BINDING: &str =
    "not loaded: this tool needs a binding, such as a repository, that this task or conversation does not carry";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexLine {
    Entry(String),
    More(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Form {
    pub name: String,
    pub entry: String,
    pub program: Option<String>,
    pub shape: String,
    pub description: String,
    pub slots: Vec<FormSlot>,
    pub credential_provided: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormSlot {
    pub name: String,
    pub kind: FormSlotKind,
    pub required: bool,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormSlotKind {
    Text,
    Enum(Vec<String>),
    Argv,
    Binding,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuFrame {
    pub index: Vec<IndexLine>,
    pub forms: Vec<Form>,
}

impl MenuFrame {
    pub fn is_empty(&self) -> bool {
        self.index.is_empty() && self.forms.is_empty()
    }
}

/// Which form a model's call named: the model's own name and arguments ride beside it
/// unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormRef {
    pub entry: String,
    pub program: String,
    pub shape: String,
    pub argv: bool,
}

impl FormRef {
    pub fn of(form: &Form) -> Option<FormRef> {
        let r = FormRef {
            entry: form.entry.clone(),
            program: form.program.clone()?,
            shape: form.shape.clone(),
            argv: form.shape == crate::tool::ARGV_SHAPE,
        };
        form_ref_is_acceptable(&r).then_some(r)
    }
}

pub fn form_ref_is_acceptable(r: &FormRef) -> bool {
    [&r.entry, &r.program, &r.shape]
        .iter()
        .all(|s| (1..=FORM_REF_FIELD_MAX).contains(&s.len()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unofferable {
    Name,
    KernelTool,
    Field,
    Slot,
}

/// Whether a menu form can be offered and called. The kernel's menu filter and the
/// deputy's catalog both decide by this, so the menu carries only what the deputy offers.
pub fn offerable(form: &Form) -> Result<FormRef, Unofferable> {
    if !form_name_ok(&form.name) {
        return Err(Unofferable::Name);
    }
    if crate::tool::KernelTool::from_entry(&form.name).is_some() {
        return Err(Unofferable::KernelTool);
    }
    let r = FormRef::of(form).ok_or(Unofferable::Field)?;
    match slots_ok(form, r.argv) {
        true => Ok(r),
        false => Err(Unofferable::Slot),
    }
}

/// Each slot name once, read by the deputy as its kind: an argv form's one slot is `argv`, and
/// `binding` is only ever a shape form's binding slot.
fn slots_ok(form: &Form, argv: bool) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    let named = |s: &FormSlot| match (&s.kind, argv) {
        (FormSlotKind::Argv, true) => s.name == crate::tool::ARGV_SLOT,
        (FormSlotKind::Binding, false) => s.name == BINDING_FORM_SLOT,
        (FormSlotKind::Text | FormSlotKind::Enum(_), false) => s.name != BINDING_FORM_SLOT,
        (FormSlotKind::Argv, false)
        | (FormSlotKind::Binding | FormSlotKind::Text | FormSlotKind::Enum(_), true) => false,
    };
    form.slots
        .iter()
        .all(|s| seen.insert(s.name.as_str()) && named(s))
        && (!argv || form.slots.len() == 1)
}

/// `^[a-z0-9_-]{1,64}$`, the function-name rule every provider accepts.
pub fn form_name_ok(name: &str) -> bool {
    (1..=FORM_NAME_MAX).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub const CREDENTIAL_PROVIDED: &str = "A credential is provided when it runs.";

/// The description a provider is given for `form`.
pub fn form_description(form: &Form) -> String {
    match form.credential_provided {
        true => format!("{} {CREDENTIAL_PROVIDED}", form.description),
        false => form.description.clone(),
    }
}

/// What the menu adds to a request as the provider receives it: each form's function definition
/// and its separator, and each index line with its separator in `tool_forms`'s description.
pub fn menu_bytes(menu: &MenuFrame) -> u32 {
    let index: usize = menu
        .index
        .iter()
        .map(|line| match line {
            IndexLine::Entry(name) => escaped_len(name),
            IndexLine::More(n) => format!("and {n} more").len(),
        } + 2)
        .sum();
    let forms: usize = menu.forms.iter().map(|f| form_json_len(f) + 1).sum();
    u32::try_from(index + forms).unwrap_or(u32::MAX)
}

/// The bytes of `form`'s function definition as `serde_json` writes it, compact: an upper bound
/// when slot names repeat, since the rendering keeps one of each.
pub fn form_json_len(form: &Form) -> usize {
    let quoted = |s: &str| escaped_len(s) + 2;
    let slot = |s: &FormSlot| {
        let kind = match &s.kind {
            FormSlotKind::Text => r#""type":"string","#.len(),
            FormSlotKind::Enum(members) => {
                r#""type":"string","enum":[],"#.len()
                    + members.iter().map(|m| quoted(m)).sum::<usize>()
                    + members.len().saturating_sub(1)
            }
            FormSlotKind::Argv => {
                r#""type":"array","items":{"type":"string"},"maxItems":,"#.len()
                    + FORM_ARGV_MAX.to_string().len()
            }
            FormSlotKind::Binding => r#""type":"integer","minimum":0,"#.len(),
        };
        quoted(&s.name) + r#":{"description":}"#.len() + quoted(&s.description) + kind
    };
    let required: Vec<&FormSlot> = form.slots.iter().filter(|s| s.required).collect();
    r#"{"type":"function","function":{"name":,"description":,"parameters":{"type":"object","properties":{},"required":[],"additionalProperties":false}}}"#.len()
        + quoted(&form.name)
        + quoted(&form_description(form))
        + form.slots.iter().map(slot).sum::<usize>()
        + form.slots.len().saturating_sub(1)
        + required.iter().map(|s| quoted(&s.name)).sum::<usize>()
        + required.len().saturating_sub(1)
}

/// A JSON string's body as `serde_json` escapes it.
fn escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\x08' | b'\x0c' | b'\n' | b'\r' | b'\t' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

pub fn menu_encoded_len(menu: &MenuFrame) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    match ciborium::into_writer(menu, &mut counter) {
        Ok(()) => counter.0,
        Err(_) => usize::MAX,
    }
}

pub fn menu_is_acceptable(menu: &MenuFrame) -> bool {
    menu.forms.len() <= MENU_FORMS_MAX
        && menu.index.len() <= INDEX_NAMES_MAX + 1
        && menu.forms.iter().all(|f| form_name_ok(&f.name))
        && menu_encoded_len(menu) <= MENU_BYTES_MAX
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolFormsAnswer {
    Listed(Vec<String>),
    Loaded(Vec<String>),
    NotGranted,
    AtLimit,
    Unbound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFormsReply {
    pub answer: ToolFormsAnswer,
    pub menu_bytes: u32,
}

impl ToolFormsReply {
    pub fn text(&self) -> String {
        match &self.answer {
            ToolFormsAnswer::Listed(lines) if lines.is_empty() => "no tools are granted".into(),
            ToolFormsAnswer::Listed(lines) => lines.join("\n"),
            ToolFormsAnswer::Loaded(forms) if forms.is_empty() => {
                "loaded, but none of its forms can be offered".into()
            }
            ToolFormsAnswer::Loaded(forms) => {
                format!("offered from your next turn: {}", forms.join(", "))
            }
            ToolFormsAnswer::NotGranted => LOAD_HINT.into(),
            ToolFormsAnswer::Unbound => NEEDS_BINDING.into(),
            ToolFormsAnswer::AtLimit => format!(
                "not loaded: a conversation loads at most {LOADED_MAX} tools, and this one has {LOADED_MAX}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(name: &str, description: &str) -> Form {
        Form {
            name: name.into(),
            entry: "gh".into(),
            program: Some("gh".into()),
            shape: "issue_list".into(),
            description: description.into(),
            slots: vec![FormSlot {
                name: "state".into(),
                kind: FormSlotKind::Enum(vec!["open".into(), "closed".into()]),
                required: true,
                description: "Which issues.".into(),
            }],
            credential_provided: true,
        }
    }

    #[test]
    fn the_menu_caps_are_pinned_by_value() {
        assert_eq!(
            (
                ENTRY_NAME_MAX,
                INDEX_NAMES_MAX,
                INDEX_BYTES_MAX,
                FORMS_LINE_MAX,
                FORMS_LINES_MAX,
                LOADED_MAX,
                MENU_FORMS_MAX,
                MENU_BYTES_MAX,
                FORM_NAME_MAX,
                FORM_ARGV_MAX,
                FORM_REF_FIELD_MAX
            ),
            (32, 32, 1024, 160, 64, 8, 64, 49_152, 64, 64, 64)
        );
        assert_eq!(
            LOAD_HINT,
            "no granted form matches this call; call `tool_forms` with the entry to load its forms"
        );
    }

    #[test]
    fn a_form_name_is_lowercase_digits_underscore_or_dash_and_at_most_64() {
        for ok in ["a", "gh__issue_list", "x-1_2", &"a".repeat(64)] {
            assert!(form_name_ok(ok), "{ok}");
        }
        for bad in ["", "Gh", "gh.x", "gh x", "g+", "é", &"a".repeat(65)] {
            assert!(!form_name_ok(bad), "{bad}");
        }
    }

    fn slot(name: &str, kind: FormSlotKind, required: bool) -> FormSlot {
        FormSlot {
            name: name.into(),
            kind,
            required,
            description: "d".into(),
        }
    }

    #[test]
    fn a_forms_rendered_length_is_what_serde_json_writes() {
        let mut list = form("gh__issue_list", "Lists \"issues\" \\ here.\n");
        list.slots = vec![
            slot(
                "state",
                FormSlotKind::Enum(vec!["open".into(), "closed".into()]),
                true,
            ),
            slot("repo", FormSlotKind::Text, true),
            slot(BINDING_FORM_SLOT, FormSlotKind::Binding, false),
        ];
        let rendered = r#"{"type":"function","function":{"name":"gh__issue_list","description":"Lists \"issues\" \\ here.\n A credential is provided when it runs.","parameters":{"type":"object","properties":{"state":{"type":"string","enum":["open","closed"],"description":"d"},"repo":{"type":"string","description":"d"},"binding":{"type":"integer","minimum":0,"description":"d"}},"required":["state","repo"],"additionalProperties":false}}}"#;
        assert_eq!(form_json_len(&list), rendered.len());
        let mut argv = form("gh__argv", "Runs\tgh\u{1}\u{8}\u{c}\r.");
        argv.shape = crate::tool::ARGV_SHAPE.into();
        argv.credential_provided = false;
        argv.slots = vec![slot(crate::tool::ARGV_SLOT, FormSlotKind::Argv, true)];
        let rendered = format!(
            r#"{{"type":"function","function":{{"name":"gh__argv","description":"Runs\tgh\u0001\b\f\r.","parameters":{{"type":"object","properties":{{"argv":{{"type":"array","items":{{"type":"string"}},"maxItems":{FORM_ARGV_MAX},"description":"d"}}}},"required":["argv"],"additionalProperties":false}}}}}}"#
        );
        assert_eq!(form_json_len(&argv), rendered.len());
        let mut bare = form("x__y", "über");
        bare.credential_provided = false;
        bare.slots = vec![];
        let rendered = r#"{"type":"function","function":{"name":"x__y","description":"über","parameters":{"type":"object","properties":{},"required":[],"additionalProperties":false}}}"#;
        assert_eq!(form_json_len(&bare), rendered.len());
        let mut one = bare.clone();
        one.slots = vec![slot("e", FormSlotKind::Enum(vec!["a".into()]), false)];
        let rendered = r#"{"type":"function","function":{"name":"x__y","description":"über","parameters":{"type":"object","properties":{"e":{"type":"string","enum":["a"],"description":"d"}},"required":[],"additionalProperties":false}}}"#;
        assert_eq!(form_json_len(&one), rendered.len());
        one.slots[0].kind = FormSlotKind::Enum(vec![]);
        assert_eq!(form_json_len(&one), rendered.len() - r#""a""#.len());
    }

    #[test]
    fn menu_bytes_is_each_form_and_index_line_with_its_separator() {
        assert_eq!(menu_bytes(&MenuFrame::default()), 0);
        let forms = vec![
            form("gh__issue_list", "Lists issues."),
            form("gh__pr_view", "Views a \"pr\"."),
        ];
        let index = vec![
            IndexLine::Entry("gh".into()),
            IndexLine::Entry("rust-build".into()),
            IndexLine::More(7),
        ];
        let rendered: usize = forms.iter().map(|f| form_json_len(f) + 1).sum();
        assert_eq!(
            menu_bytes(&MenuFrame {
                index: vec![],
                forms: forms.clone(),
            }) as usize,
            rendered
        );
        assert_eq!(
            menu_bytes(&MenuFrame {
                index: index.clone(),
                forms: vec![],
            }) as usize,
            "gh, rust-build, and 7 more, ".len()
        );
        assert_eq!(
            menu_bytes(&MenuFrame { index, forms }) as usize,
            rendered + "gh, rust-build, and 7 more, ".len()
        );
        assert_eq!(
            form_description(&form("a__b", "Does b.")),
            "Does b. A credential is provided when it runs."
        );
    }

    #[test]
    fn a_form_is_offerable_only_by_a_good_free_name_and_bounded_fields() {
        let good = form("gh__issue_list", "");
        assert_eq!(offerable(&good), Ok(FormRef::of(&good).unwrap()));
        let with = |f: &dyn Fn(&mut Form)| {
            let mut form = good.clone();
            f(&mut form);
            offerable(&form).err()
        };
        let long = "p".repeat(FORM_REF_FIELD_MAX + 1);
        let rows: Vec<(&str, Option<Unofferable>)> = vec![
            (
                "at bound",
                with(&|f| f.program = Some("p".repeat(FORM_REF_FIELD_MAX))),
            ),
            ("program over", with(&|f| f.program = Some(long.clone()))),
            ("program empty", with(&|f| f.program = Some(String::new()))),
            ("no program", with(&|f| f.program = None)),
            ("entry over", with(&|f| f.entry = long.clone())),
            ("entry empty", with(&|f| f.entry = String::new())),
            ("shape over", with(&|f| f.shape = long.clone())),
            ("shape empty", with(&|f| f.shape = String::new())),
            ("bad name", with(&|f| f.name = "Gh".into())),
            (
                "long name",
                with(&|f| f.name = "g".repeat(FORM_NAME_MAX + 1)),
            ),
            ("kernel name", with(&|f| f.name = "read_file".into())),
            ("menu tool", with(&|f| f.name = "tool_forms".into())),
            ("web tool", with(&|f| f.name = "web_fetch".into())),
        ];
        let field = Some(Unofferable::Field);
        assert_eq!(
            rows,
            vec![
                ("at bound", None),
                ("program over", field),
                ("program empty", field),
                ("no program", field),
                ("entry over", field),
                ("entry empty", field),
                ("shape over", field),
                ("shape empty", field),
                ("bad name", Some(Unofferable::Name)),
                ("long name", Some(Unofferable::Name)),
                ("kernel name", Some(Unofferable::KernelTool)),
                ("menu tool", Some(Unofferable::KernelTool)),
                ("web tool", Some(Unofferable::KernelTool)),
            ]
        );
    }

    #[test]
    fn a_form_is_offerable_only_when_its_slots_read_as_the_deputy_reads_them() {
        let slot = |name: &str, kind: FormSlotKind| FormSlot {
            name: name.into(),
            kind,
            required: true,
            description: "d".into(),
        };
        let argv = || slot(crate::tool::ARGV_SLOT, FormSlotKind::Argv);
        let binding = || slot(BINDING_FORM_SLOT, FormSlotKind::Binding);
        let text = |name: &str| slot(name, FormSlotKind::Text);
        let of = |shape: &str, slots: Vec<FormSlot>| {
            let mut f = form("gh__x", "");
            f.shape = shape.into();
            f.slots = slots;
            offerable(&f).err()
        };
        let argv_shape = crate::tool::ARGV_SHAPE;
        let rows: Vec<(&str, Option<Unofferable>)> = vec![
            ("shape", of("issue.edit", vec![text("state")])),
            (
                "shape, bound",
                of("issue.edit", vec![text("state"), binding()]),
            ),
            ("argv", of(argv_shape, vec![argv()])),
            (
                "enum named binding",
                of(
                    "issue.edit",
                    vec![slot(
                        BINDING_FORM_SLOT,
                        FormSlotKind::Enum(vec!["a".into()]),
                    )],
                ),
            ),
            (
                "text named binding",
                of("issue.edit", vec![text(BINDING_FORM_SLOT)]),
            ),
            (
                "text named binding, bound",
                of("issue.edit", vec![text(BINDING_FORM_SLOT), binding()]),
            ),
            (
                "repeated",
                of("issue.edit", vec![text("state"), text("state")]),
            ),
            (
                "binding misnamed",
                of("issue.edit", vec![slot("which", FormSlotKind::Binding)]),
            ),
            ("argv in a shape", of("issue.edit", vec![argv()])),
            (
                "argv misnamed",
                of(argv_shape, vec![slot("args", FormSlotKind::Argv)]),
            ),
            ("argv, bound", of(argv_shape, vec![argv(), binding()])),
            (
                "argv with text",
                of(argv_shape, vec![argv(), text("state")]),
            ),
            ("argv without argv", of(argv_shape, vec![])),
        ];
        let refused = Some(Unofferable::Slot);
        assert_eq!(
            rows,
            vec![
                ("shape", None),
                ("shape, bound", None),
                ("argv", None),
                ("enum named binding", refused),
                ("text named binding", refused),
                ("text named binding, bound", refused),
                ("repeated", refused),
                ("binding misnamed", refused),
                ("argv in a shape", refused),
                ("argv misnamed", refused),
                ("argv, bound", refused),
                ("argv with text", refused),
                ("argv without argv", refused),
            ]
        );
    }

    #[test]
    fn a_form_ref_names_its_form_and_each_field_is_bounded() {
        let mut f = form("gh__issue_list", "");
        assert_eq!(
            FormRef::of(&f),
            Some(FormRef {
                entry: "gh".into(),
                program: "gh".into(),
                shape: "issue_list".into(),
                argv: false,
            })
        );
        f.shape = crate::tool::ARGV_SHAPE.into();
        assert!(FormRef::of(&f).unwrap().argv);
        f.program = None;
        assert_eq!(FormRef::of(&f), None);
        let ok = FormRef {
            entry: "e".repeat(FORM_REF_FIELD_MAX),
            program: "p".repeat(FORM_REF_FIELD_MAX),
            shape: "s".repeat(FORM_REF_FIELD_MAX),
            argv: false,
        };
        assert!(form_ref_is_acceptable(&ok));
        for i in 0..3 {
            for bad in [String::new(), "x".repeat(FORM_REF_FIELD_MAX + 1)] {
                let mut r = ok.clone();
                *[&mut r.entry, &mut r.program, &mut r.shape][i] = bad;
                assert!(!form_ref_is_acceptable(&r), "{r:?}");
            }
        }
        let mut long = form("gh__x", "");
        long.shape = "s".repeat(FORM_REF_FIELD_MAX + 1);
        assert_eq!(FormRef::of(&long), None);
    }

    #[test]
    fn a_menu_round_trips_and_an_old_frame_has_none() {
        let menu = MenuFrame {
            index: vec![IndexLine::Entry("gh".into()), IndexLine::More(3)],
            forms: vec![form("gh__issue_list", "Lists issues.")],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&menu, &mut buf).unwrap();
        assert_eq!(menu_encoded_len(&menu), buf.len());
        let back: MenuFrame = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, menu);
        assert!(!menu.is_empty());
        assert!(MenuFrame::default().is_empty());
        assert!(!MenuFrame {
            index: vec![],
            forms: vec![form("a", "")],
        }
        .is_empty());
    }

    #[test]
    fn menu_admission_holds_the_form_count_the_index_names_and_the_bytes() {
        let at = |n: usize, description: &str| MenuFrame {
            index: vec![],
            forms: (0..n)
                .map(|i| form(&format!("f{i}"), description))
                .collect(),
        };
        assert!(menu_is_acceptable(&MenuFrame::default()));
        assert!(menu_is_acceptable(&at(MENU_FORMS_MAX, "")));
        assert!(!menu_is_acceptable(&at(MENU_FORMS_MAX + 1, "")));
        let mut named = at(1, "");
        named.forms[0].name = "Bad".into();
        assert!(!menu_is_acceptable(&named));
        let mut index = MenuFrame {
            index: vec![IndexLine::Entry("e".into()); INDEX_NAMES_MAX + 1],
            forms: vec![],
        };
        assert!(menu_is_acceptable(&index));
        index.index.push(IndexLine::More(1));
        assert!(!menu_is_acceptable(&index));
        let mut big = at(1, "");
        let base = menu_encoded_len(&big);
        big.forms[0].description = "d".repeat(MENU_BYTES_MAX - base);
        let fitted = menu_encoded_len(&big);
        big.forms[0].description = "d".repeat(MENU_BYTES_MAX - base - (fitted - MENU_BYTES_MAX));
        assert_eq!(menu_encoded_len(&big), MENU_BYTES_MAX);
        assert!(menu_is_acceptable(&big));
        big.forms[0].description.push('d');
        assert!(!menu_is_acceptable(&big));
    }

    #[test]
    fn the_widest_listing_fits_a_control_response() {
        let reply = ToolFormsReply {
            answer: ToolFormsAnswer::Listed(vec![
                "é".repeat(FORMS_LINE_MAX / 2);
                FORMS_LINES_MAX + 1
            ]),
            menu_bytes: u32::MAX,
        };
        let bytes = crate::encode_response(&crate::Response::new(
            crate::PROTOCOL_VERSION,
            crate::RespResult::Ok(crate::Payload::ToolForms(reply.clone())),
            None,
        ))
        .unwrap();
        assert!(
            bytes.len() <= crate::frame::CONTROL_RESPONSE_MAX,
            "{}",
            bytes.len()
        );
        let back = crate::decode_response(&bytes).unwrap();
        assert_eq!(
            back.result,
            crate::RespResult::Ok(crate::Payload::ToolForms(reply))
        );
    }

    #[test]
    fn each_answer_reads_as_one_short_text() {
        let reply = |answer| ToolFormsReply {
            answer,
            menu_bytes: 0,
        };
        assert_eq!(
            reply(ToolFormsAnswer::Listed(vec![])).text(),
            "no tools are granted"
        );
        assert_eq!(
            reply(ToolFormsAnswer::Listed(vec![
                "a: x (1 form)".into(),
                "b (2 forms)".into()
            ]))
            .text(),
            "a: x (1 form)\nb (2 forms)"
        );
        assert_eq!(
            reply(ToolFormsAnswer::Loaded(vec![])).text(),
            "loaded, but none of its forms can be offered"
        );
        assert_eq!(
            reply(ToolFormsAnswer::Loaded(vec![
                "gh__a".into(),
                "gh__b".into()
            ]))
            .text(),
            "offered from your next turn: gh__a, gh__b"
        );
        assert_eq!(reply(ToolFormsAnswer::NotGranted).text(), LOAD_HINT);
        assert_eq!(
            reply(ToolFormsAnswer::Unbound).text(),
            "not loaded: this tool needs a binding, such as a repository, that this task or conversation does not carry"
        );
        assert_eq!(
            reply(ToolFormsAnswer::AtLimit).text(),
            "not loaded: a conversation loads at most 8 tools, and this one has 8"
        );
    }
}
