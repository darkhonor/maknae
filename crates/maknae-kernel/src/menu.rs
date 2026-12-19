//! The progressive tool menu (#764): the index of a subject's granted entries, and the
//! forms of the entries a conversation has loaded, both read from the subject's catalog.
use maknae_authz_basic::catalog::SubjectCatalog;
use maknae_graph::catalog::{CatalogEntry, CatalogInput};
use maknae_proto::forms::{
    menu_encoded_len, offerable, Form, FormSlot, FormSlotKind, IndexLine, MenuFrame, Unofferable,
    BINDING_FORM_SLOT, FORMS_LINES_MAX, FORMS_LINE_MAX, FORM_ARGV_MAX, INDEX_BYTES_MAX,
    INDEX_NAMES_MAX, LOADED_MAX, MENU_BYTES_MAX, MENU_FORMS_MAX,
};
use maknae_proto::tool::{ARGV_SHAPE, ARGV_SLOT};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropCause {
    Name,
    Collision,
    Field,
    Slot,
    Cap,
    Binding,
}

impl DropCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Collision => "collision",
            Self::Field => "field",
            Self::Slot => "slot",
            Self::Cap => "cap",
            Self::Binding => "binding",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub form: String,
    pub cause: DropCause,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Menu {
    pub frame: MenuFrame,
    pub dropped: Vec<Dropped>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Load {
    Offered {
        loaded: Vec<String>,
        forms: Vec<String>,
        menu_bytes: u32,
    },
    NotGranted,
    Unbound,
    AtLimit,
}

struct Offered {
    input: CatalogInput,
    unbound: Vec<CatalogEntry>,
}

fn offered(catalog: &SubjectCatalog, kinds: &BTreeSet<String>) -> Offered {
    let mut input = maknae_graph::catalog::decode(&catalog.bytes)
        .ok()
        .and_then(|g| maknae_graph::catalog::input_of(&g))
        .unwrap_or_default();
    let (entries, unbound) = std::mem::take(&mut input.entries)
        .into_iter()
        .partition(|e| maknae_config::missing_binding(&e.binds, kinds).is_none());
    input.entries = entries;
    Offered { input, unbound }
}

fn label_ok(program: &str) -> bool {
    !program.is_empty()
        && program
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn argv_description(entry: &CatalogEntry, program: &str, patterns: &[String]) -> String {
    let mut text = entry
        .description
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| format!("{d} "))
        .unwrap_or_default();
    text.push_str(&format!(
        "Runs `{program}` with the arguments in `{ARGV_SLOT}`."
    ));
    if !patterns.is_empty() {
        let allowed: Vec<String> = patterns
            .iter()
            .map(|p| format!("`{program} {p}`"))
            .collect();
        text.push_str(&format!(" Allowed: {}.", allowed.join(", ")));
    }
    text
}

fn with_binding(mut slots: Vec<FormSlot>, bound: bool) -> Vec<FormSlot> {
    if bound {
        slots.push(FormSlot {
            name: BINDING_FORM_SLOT.into(),
            kind: FormSlotKind::Binding,
            required: false,
            description: "Which of the task's bindings to use, by number. Name one only when the task carries more than one binding.".into(),
        });
    }
    slots
}

fn candidates(entry: &CatalogEntry) -> Vec<Form> {
    let positional = |program: &str| {
        entry
            .programs
            .iter()
            .filter(|(p, patterns)| p == program && !patterns.is_empty())
            .flat_map(|(_, patterns)| patterns.iter().cloned())
            .collect::<Vec<_>>()
    };
    let programs: BTreeSet<&str> = entry
        .programs
        .iter()
        .filter(|(_, patterns)| !patterns.is_empty())
        .map(|(p, _)| p.as_str())
        .chain(entry.open.iter().map(String::as_str))
        .chain(entry.shapes.iter().map(|(p, _)| p.as_str()))
        .collect();
    let bound = !entry.binds.is_empty();
    let form = |name: String, program: &str, shape: &str, description: String, slots| Form {
        name,
        entry: entry.name.clone(),
        program: Some(program.to_owned()),
        shape: shape.to_owned(),
        description,
        slots: with_binding(slots, bound && shape != ARGV_SHAPE),
        credential_provided: bound,
    };
    let mut forms = Vec::new();
    for (i, program) in programs.iter().enumerate() {
        let prefix = match (programs.len() > 1, label_ok(program)) {
            (false, _) => entry.name.clone(),
            (true, true) => format!("{}__{program}", entry.name),
            (true, false) => format!("{}__p{}", entry.name, i + 1),
        };
        let patterns = positional(program);
        if entry.open.iter().any(|p| p == program) || !patterns.is_empty() {
            forms.push(form(
                format!("{prefix}__argv"),
                program,
                ARGV_SHAPE,
                argv_description(entry, program, &patterns),
                vec![FormSlot {
                    name: ARGV_SLOT.into(),
                    kind: FormSlotKind::Argv,
                    required: true,
                    description: format!("The arguments, one per item, at most {FORM_ARGV_MAX}."),
                }],
            ));
        }
        for shape in entry
            .shapes
            .iter()
            .filter(|(p, _)| p == program)
            .flat_map(|(_, shapes)| shapes)
        {
            forms.push(form(
                format!("{prefix}__{}", shape.name.replace('.', "_")),
                program,
                &shape.name,
                shape.description.clone(),
                shape
                    .slots
                    .iter()
                    .map(|slot| FormSlot {
                        name: slot.name.clone(),
                        kind: match slot.members.is_empty() {
                            true => FormSlotKind::Text,
                            false => FormSlotKind::Enum(slot.members.clone()),
                        },
                        required: true,
                        description: slot.description.clone(),
                    })
                    .collect(),
            ));
        }
    }
    forms
}

fn index_of(input: &CatalogInput) -> Vec<IndexLine> {
    let mut index = Vec::new();
    let mut bytes = 0usize;
    for entry in &input.entries {
        let add = entry.name.len() + if index.is_empty() { 0 } else { 2 };
        if index.len() == INDEX_NAMES_MAX || bytes + add > INDEX_BYTES_MAX {
            break;
        }
        bytes += add;
        index.push(IndexLine::Entry(entry.name.clone()));
    }
    let more = input.entries.len() - index.len();
    if more > 0 {
        index.push(IndexLine::More(u32::try_from(more).unwrap_or(u32::MAX)));
    }
    index
}

fn menu_of(input: &CatalogInput, loaded: &[String]) -> Menu {
    let mut dropped = Vec::new();
    let mut forms: Vec<Form> = loaded
        .iter()
        .filter_map(|name| input.entries.iter().find(|e| &e.name == name))
        .flat_map(candidates)
        .collect();
    forms.retain(|f| {
        let cause = match offerable(f) {
            Ok(_) => return true,
            Err(Unofferable::Name) => DropCause::Name,
            Err(Unofferable::KernelTool) => DropCause::Collision,
            Err(Unofferable::Field) => DropCause::Field,
            Err(Unofferable::Slot) => DropCause::Slot,
        };
        dropped.push(Dropped {
            form: f.name.clone(),
            cause,
        });
        false
    });
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for f in &forms {
        *seen.entry(f.name.clone()).or_default() += 1;
    }
    forms.retain(|f| {
        let ok = seen[&f.name] == 1;
        if !ok {
            dropped.push(Dropped {
                form: f.name.clone(),
                cause: DropCause::Collision,
            });
        }
        ok
    });
    let mut frame = MenuFrame {
        index: index_of(input),
        forms: Vec::new(),
    };
    for f in forms {
        let name = f.name.clone();
        if frame.forms.len() < MENU_FORMS_MAX {
            frame.forms.push(f);
            if menu_encoded_len(&frame) <= MENU_BYTES_MAX {
                continue;
            }
            frame.forms.pop();
        }
        dropped.push(Dropped {
            form: name,
            cause: DropCause::Cap,
        });
    }
    Menu { frame, dropped }
}

fn bytes_of(frame: &MenuFrame) -> u32 {
    maknae_proto::forms::menu_bytes(frame)
}

pub fn menu_for(catalog: &SubjectCatalog, loaded: &[String], kinds: &BTreeSet<String>) -> Menu {
    let Offered { input, unbound } = offered(catalog, kinds);
    let mut menu = menu_of(&input, loaded);
    let withheld = unbound
        .iter()
        .filter(|e| loaded.contains(&e.name))
        .flat_map(candidates)
        .map(|f| Dropped {
            form: f.name,
            cause: DropCause::Binding,
        });
    menu.dropped.splice(0..0, withheld);
    menu
}

pub fn menu_bytes(catalog: &SubjectCatalog, loaded: &[String], kinds: &BTreeSet<String>) -> u32 {
    bytes_of(&menu_for(catalog, loaded, kinds).frame)
}

fn line(entry: &CatalogEntry) -> String {
    let n = candidates(entry)
        .iter()
        .filter(|f| offerable(f).is_ok())
        .count();
    let suffix = format!(" ({n} form{})", if n == 1 { "" } else { "s" });
    let head = match entry.description.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => format!("{}: {d}", entry.name),
        None => entry.name.clone(),
    };
    if head.len() + suffix.len() <= FORMS_LINE_MAX {
        return head + &suffix;
    }
    let cut = head.floor_char_boundary(FORMS_LINE_MAX - suffix.len() - '…'.len_utf8());
    format!("{}…{suffix}", &head[..cut])
}

pub fn listing(catalog: &SubjectCatalog, kinds: &BTreeSet<String>) -> Vec<String> {
    let input = offered(catalog, kinds).input;
    let mut lines: Vec<String> = input
        .entries
        .iter()
        .take(FORMS_LINES_MAX)
        .map(line)
        .collect();
    if input.entries.len() > FORMS_LINES_MAX {
        lines.push(format!(
            "… and {} more",
            input.entries.len() - FORMS_LINES_MAX
        ));
    }
    lines
}

pub fn load(
    catalog: &SubjectCatalog,
    loaded: &[String],
    entry: &str,
    kinds: &BTreeSet<String>,
) -> Load {
    let Offered { input, unbound } = offered(catalog, kinds);
    let named = |name: &str, entries: &[CatalogEntry]| entries.iter().any(|e| e.name == name);
    let granted = |name: &str| named(name, &input.entries) || named(name, &unbound);
    if named(entry, &unbound) {
        return Load::Unbound;
    }
    if !granted(entry) {
        return Load::NotGranted;
    }
    let mut live: Vec<String> = loaded.iter().filter(|l| granted(l)).cloned().collect();
    if !live.iter().any(|l| l == entry) {
        if live.len() >= LOADED_MAX {
            return Load::AtLimit;
        }
        live.push(entry.to_owned());
    }
    let menu = menu_of(&input, &live);
    Load::Offered {
        forms: menu
            .frame
            .forms
            .iter()
            .filter(|f| f.entry == entry)
            .map(|f| f.name.clone())
            .collect(),
        menu_bytes: bytes_of(&menu.frame),
        loaded: live,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_graph::catalog::{
        CatalogAccess, CatalogOutput, CatalogShape, CatalogSlot, CatalogSlotAt,
    };
    use maknae_proto::forms::{ToolFormsAnswer, ToolFormsReply, LOAD_HINT};
    use std::sync::Arc;

    fn entry(name: &str) -> CatalogEntry {
        CatalogEntry {
            name: name.into(),
            description: Some(format!("{name} does things.")),
            executes_workspace: false,
            output: CatalogOutput::Redacted,
            binds: Vec::new(),
            programs: Vec::new(),
            open: Vec::new(),
            shapes: Vec::new(),
        }
    }

    fn open(name: &str) -> CatalogEntry {
        CatalogEntry {
            open: vec!["run".into()],
            ..entry(name)
        }
    }

    fn slot(name: &str, members: &[&str]) -> CatalogSlot {
        CatalogSlot {
            name: name.into(),
            at: CatalogSlotAt::Option,
            members: members.iter().map(|m| (*m).into()).collect(),
            description: format!("The {name}."),
        }
    }

    fn shape(name: &str, slots: Vec<CatalogSlot>) -> CatalogShape {
        CatalogShape {
            name: name.into(),
            description: format!("Does {name}."),
            access: CatalogAccess::Read,
            slots,
        }
    }

    fn gh() -> CatalogEntry {
        CatalogEntry {
            shapes: vec![(
                "gh".into(),
                vec![
                    shape("issue.list", vec![slot("state", &["open", "closed"])]),
                    shape("pr.view", vec![]),
                    shape("issue.comment", vec![slot("body", &[])]),
                ],
            )],
            ..entry("gh")
        }
    }

    fn catalog(entries: Vec<CatalogEntry>) -> SubjectCatalog {
        let bytes = maknae_graph::catalog::encode(&CatalogInput {
            entries,
            forges: Vec::new(),
        })
        .unwrap();
        SubjectCatalog {
            bytes: Arc::new(bytes),
            digest: maknae_proto::CatalogDigest([7; 32]),
        }
    }

    fn none() -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn git() -> BTreeSet<String> {
        ["git".to_owned()].into()
    }

    fn names(menu: &Menu) -> Vec<&str> {
        menu.frame.forms.iter().map(|f| f.name.as_str()).collect()
    }

    fn loaded(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn the_index_lists_each_granted_entry_capped() {
        let small: Vec<CatalogEntry> = (0..40).map(|i| open(&format!("e{i:02}"))).collect();
        let menu = menu_for(&catalog(small.clone()), &[], &none());
        let mut want: Vec<IndexLine> = (0..32)
            .map(|i| IndexLine::Entry(format!("e{i:02}")))
            .collect();
        want.push(IndexLine::More(8));
        assert_eq!(menu.frame.index, want);
        assert!(menu.frame.forms.is_empty());
        let exact: Vec<CatalogEntry> = (0..32).map(|i| open(&format!("e{i:02}"))).collect();
        assert_eq!(
            menu_for(&catalog(exact), &[], &none()).frame.index.last(),
            Some(&IndexLine::Entry("e31".into()))
        );
        let long: Vec<CatalogEntry> = (0..40)
            .map(|i| open(&format!("{i:02}{}", "x".repeat(30))))
            .collect();
        let index = menu_for(&catalog(long), &[], &none()).frame.index;
        assert_eq!(
            index.len(),
            31,
            "30 names of 32 bytes fit in 1,024 with separators"
        );
        assert_eq!(index[30], IndexLine::More(10));
        let shown: usize = index[..30]
            .iter()
            .map(|l| match l {
                IndexLine::Entry(n) => n.len(),
                IndexLine::More(_) => unreachable!(),
            })
            .sum::<usize>()
            + 29 * 2;
        assert!(shown <= 1024 && shown + 34 > 1024, "{shown}");
        let exact: Vec<CatalogEntry> = (0..33)
            .map(|i| {
                open(&format!(
                    "{i:02}{}",
                    "x".repeat(if i < 3 { 30 } else { 29 })
                ))
            })
            .collect();
        let index = menu_for(&catalog(exact), &[], &none()).frame.index;
        assert_eq!(
            index.len(),
            32,
            "31 names filling exactly 1,024 bytes with separators all fit"
        );
        assert_eq!(index[31], IndexLine::More(2));
        assert_eq!(
            menu_for(&catalog(vec![]), &[], &none()).frame,
            MenuFrame::default()
        );

        let mut wordy = gh();
        wordy.description = Some("é".repeat(200));
        let mut bare = open("bare");
        bare.description = None;
        let lines = listing(&catalog(vec![bare, wordy, open("one")]), &none());
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "bare (1 form)");
        assert!(lines[1].starts_with("gh: éé"), "{}", lines[1]);
        assert!(lines[1].ends_with("… (3 forms)"), "{}", lines[1]);
        assert_eq!(lines[1].len(), FORMS_LINE_MAX - 1, "{}", lines[1]);
        assert_eq!(lines[2], "one: one does things. (1 form)");
        let many = listing(
            &catalog((0..70).map(|i| open(&format!("e{i:02}"))).collect()),
            &none(),
        );
        assert_eq!(many.len(), 65);
        assert_eq!(many[63], "e63: e63 does things. (1 form)");
        assert_eq!(many[64], "… and 6 more");
        assert_eq!(
            listing(
                &catalog((0..64).map(|i| open(&format!("e{i:02}"))).collect()),
                &none()
            )
            .len(),
            64
        );
    }

    #[test]
    fn each_program_of_an_entry_lists_only_its_own_patterns_under_its_own_label() {
        let mut pair = entry("pair");
        pair.programs = vec![
            ("git2".into(), vec!["log *".into()]),
            ("x_y-z".into(), vec!["run *".into()]),
        ];
        let menu = menu_for(&catalog(vec![pair]), &loaded(&["pair"]), &none());
        assert_eq!(
            menu.frame
                .forms
                .iter()
                .map(|f| (f.name.as_str(), f.description.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    "pair__git2__argv",
                    "pair does things. Runs `git2` with the arguments in `argv`. Allowed: `git2 log *`."
                ),
                (
                    "pair__x_y-z__argv",
                    "pair does things. Runs `x_y-z` with the arguments in `argv`. Allowed: `x_y-z run *`."
                ),
            ]
        );
    }

    #[test]
    fn forms_for_a_loaded_entry_carry_typed_slots_and_no_bound_slot() {
        let mut cargo = entry("cargo");
        cargo.programs = vec![("cargo".into(), vec!["build *".into(), "test *".into()])];
        let mut multi = entry("multi");
        multi.open = vec!["g++".into(), "make".into()];
        multi.shapes = vec![("make".into(), vec![shape("all", vec![])])];
        let cat = catalog(vec![gh(), cargo, multi, open("other")]);
        let menu = menu_for(&cat, &loaded(&["gh", "cargo", "multi"]), &none());
        assert!(menu.dropped.is_empty(), "{:?}", menu.dropped);
        assert_eq!(
            names(&menu),
            [
                "gh__issue_comment",
                "gh__issue_list",
                "gh__pr_view",
                "cargo__argv",
                "multi__p1__argv",
                "multi__make__argv",
                "multi__make__all",
            ]
        );
        let list = &menu.frame.forms[1];
        assert_eq!(
            (
                list.entry.as_str(),
                list.program.as_deref(),
                list.shape.as_str()
            ),
            ("gh", Some("gh"), "issue.list")
        );
        assert_eq!(list.description, "Does issue.list.");
        assert_eq!(
            list.slots,
            [FormSlot {
                name: "state".into(),
                kind: FormSlotKind::Enum(vec!["open".into(), "closed".into()]),
                required: true,
                description: "The state.".into(),
            }]
        );
        assert!(!list.credential_provided);
        assert!(menu.frame.forms[2].slots.is_empty());
        assert_eq!(
            menu.frame.forms[0].slots,
            [FormSlot {
                name: "body".into(),
                kind: FormSlotKind::Text,
                required: true,
                description: "The body.".into(),
            }]
        );
        let argv = &menu.frame.forms[3];
        assert_eq!(
            (argv.program.as_deref(), argv.shape.as_str()),
            (Some("cargo"), ARGV_SHAPE)
        );
        assert_eq!(
            argv.slots,
            [FormSlot {
                name: ARGV_SLOT.into(),
                kind: FormSlotKind::Argv,
                required: true,
                description: "The arguments, one per item, at most 64.".into(),
            }]
        );
        assert_eq!(
            argv.description,
            "cargo does things. Runs `cargo` with the arguments in `argv`. Allowed: `cargo build *`, `cargo test *`."
        );
        assert_eq!(
            menu.frame.forms[4].description,
            "multi does things. Runs `g++` with the arguments in `argv`."
        );
        assert_eq!(menu.frame.forms[4].program.as_deref(), Some("g++"));
        for form in &menu.frame.forms {
            for slot in &form.slots {
                assert!(
                    !slot.name.contains('.') && !slot.name.starts_with(':'),
                    "{}: {}",
                    form.name,
                    slot.name
                );
            }
        }
        assert!(menu.frame.forms.iter().all(|f| f.entry != "other"));
        let mut bare = open("bare");
        bare.description = None;
        assert_eq!(
            menu_for(&catalog(vec![bare]), &loaded(&["bare"]), &none())
                .frame
                .forms[0]
                .description,
            "Runs `run` with the arguments in `argv`."
        );
    }

    #[test]
    fn a_credential_binding_form_says_a_credential_is_provided() {
        let mut bound = gh();
        bound.binds = vec!["git".into()];
        let mut runner = open("runner");
        runner.binds = vec!["git".into()];
        let menu = menu_for(
            &catalog(vec![bound, runner, open("plain")]),
            &loaded(&["gh", "runner", "plain"]),
            &git(),
        );
        let binding = FormSlot {
            name: "binding".into(),
            kind: FormSlotKind::Binding,
            required: false,
            description: "Which of the task's bindings to use, by number. Name one only when the task carries more than one binding.".into(),
        };
        for form in &menu.frame.forms {
            let bound = form.entry != "plain";
            let selects = bound && form.shape != ARGV_SHAPE;
            assert_eq!(form.credential_provided, bound, "{}", form.name);
            assert_eq!(
                form.slots.last() == Some(&binding),
                selects,
                "{}",
                form.name
            );
            assert_eq!(
                form.slots
                    .iter()
                    .filter(|s| s.kind == FormSlotKind::Binding)
                    .count(),
                usize::from(selects),
                "{}",
                form.name
            );
        }
        assert_eq!(
            menu.frame
                .forms
                .iter()
                .filter(|f| f.credential_provided && f.shape == ARGV_SHAPE)
                .count(),
            1,
            "an open call takes the one binding and selects none"
        );
        assert_eq!(menu.frame.forms[0].slots.len(), 2);
        assert_eq!(menu.frame.forms.len(), 5);
    }

    #[test]
    fn a_form_the_deputy_cannot_address_is_dropped_and_never_counted_or_announced() {
        let long = "p".repeat(maknae_proto::forms::FORM_REF_FIELD_MAX + 1);
        let mut far = entry("far");
        far.open = vec![long.clone()];
        let cat = catalog(vec![far, open("near")]);
        let menu = menu_for(&cat, &loaded(&["far", "near"]), &none());
        assert_eq!(names(&menu), ["near__argv"]);
        assert_eq!(
            menu.dropped,
            [Dropped {
                form: "far__argv".into(),
                cause: DropCause::Field,
            }]
        );
        assert_eq!(
            menu_bytes(&cat, &loaded(&["far", "near"]), &none()),
            menu_bytes(&cat, &loaded(&["near"]), &none())
        );
        let Load::Offered {
            forms, menu_bytes, ..
        } = load(&cat, &[], "far", &none())
        else {
            panic!("far is granted")
        };
        assert!(forms.is_empty(), "{forms:?}");
        assert_eq!(menu_bytes, super::menu_bytes(&cat, &[], &none()));
        assert!(
            listing(&cat, &none())
                .iter()
                .any(|l| l == "far: far does things. (0 forms)"),
            "{:?}",
            listing(&cat, &none())
        );
    }

    #[test]
    fn a_shape_slot_named_binding_drops_its_form_bound_or_not() {
        let edit = || {
            shape(
                "issue.edit",
                vec![slot(maknae_proto::forms::BINDING_FORM_SLOT, &[])],
            )
        };
        let mut unbound = entry("plain");
        unbound.shapes = vec![("gh".into(), vec![edit(), shape("pr.view", vec![])])];
        let mut bound = entry("site");
        bound.binds = vec!["git".into()];
        bound.shapes = vec![("gh".into(), vec![edit(), shape("pr.view", vec![])])];
        let cat = catalog(vec![unbound, bound]);
        let menu = menu_for(&cat, &loaded(&["plain", "site"]), &git());
        assert_eq!(names(&menu), ["plain__pr_view", "site__pr_view"]);
        assert_eq!(
            menu.dropped,
            [
                Dropped {
                    form: "plain__issue_edit".into(),
                    cause: DropCause::Slot,
                },
                Dropped {
                    form: "site__issue_edit".into(),
                    cause: DropCause::Slot,
                },
            ]
        );
        assert_eq!(DropCause::Slot.as_str(), "slot");
        let Load::Offered { forms, .. } = load(&cat, &[], "site", &git()) else {
            panic!("site is granted and bound")
        };
        assert_eq!(forms, ["site__pr_view"]);
    }

    #[test]
    fn an_entry_binding_a_kind_the_work_lacks_is_never_offered() {
        let mut bound = gh();
        bound.binds = vec!["git".into()];
        let mut runner = open("sentinel-764-runner");
        runner.binds = vec!["git".into(), "sentinel-764-kind".into()];
        let cat = catalog(vec![bound, open("plain"), runner]);
        let held = loaded(&["gh", "plain", "sentinel-764-runner"]);

        let lacking = menu_for(&cat, &held, &none());
        assert_eq!(names(&lacking), ["plain__argv"]);
        assert_eq!(lacking.frame.index, [IndexLine::Entry("plain".into())]);
        assert_eq!(
            lacking.dropped,
            ["gh__issue_comment", "gh__issue_list", "gh__pr_view"]
                .into_iter()
                .chain(["sentinel-764-runner__argv"])
                .map(|form| Dropped {
                    form: form.into(),
                    cause: DropCause::Binding,
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(DropCause::Binding.as_str(), "binding");
        let plain_only = catalog(vec![open("plain")]);
        assert_eq!(
            menu_bytes(&cat, &held, &none()),
            menu_bytes(&plain_only, &loaded(&["plain"]), &none())
        );
        assert_eq!(
            listing(&cat, &none()),
            ["plain: plain does things. (1 form)"]
        );
        assert_eq!(load(&cat, &[], "gh", &none()), Load::Unbound);
        let Load::Offered {
            loaded: kept,
            menu_bytes: after,
            ..
        } = load(&cat, &held, "plain", &none())
        else {
            panic!("plain binds nothing")
        };
        assert_eq!(kept, held);
        assert_eq!(after, menu_bytes(&cat, &held, &none()));

        let carrying = menu_for(&cat, &held, &git());
        assert_eq!(
            names(&carrying),
            [
                "gh__issue_comment",
                "gh__issue_list",
                "gh__pr_view",
                "plain__argv"
            ]
        );
        assert_eq!(
            carrying.frame.index,
            [
                IndexLine::Entry("gh".into()),
                IndexLine::Entry("plain".into())
            ]
        );
        assert_eq!(
            carrying.dropped,
            [Dropped {
                form: "sentinel-764-runner__argv".into(),
                cause: DropCause::Binding,
            }]
        );
        assert!(menu_bytes(&cat, &held, &git()) > menu_bytes(&cat, &held, &none()));
        assert_eq!(listing(&cat, &git()).len(), 2);
        let Load::Offered { forms, .. } = load(&cat, &[], "gh", &git()) else {
            panic!("gh's binding is carried")
        };
        assert_eq!(
            forms,
            ["gh__issue_comment", "gh__issue_list", "gh__pr_view"]
        );
        assert_eq!(
            load(&cat, &[], "sentinel-764-runner", &git()),
            Load::Unbound
        );
        assert_eq!(
            load(&cat, &[], "sentinel-764-absent", &git()),
            Load::NotGranted
        );
    }

    #[test]
    fn a_load_under_unbound_work_keeps_a_bound_entry_for_later_work() {
        let mut bound = gh();
        bound.binds = vec!["git".into()];
        let cat = catalog(vec![bound, open("plain")]);
        let Load::Offered { loaded: first, .. } = load(&cat, &[], "gh", &git()) else {
            panic!("gh's binding is carried")
        };
        assert_eq!(first, ["gh"]);
        let Load::Offered {
            loaded: second,
            forms,
            menu_bytes,
        } = load(&cat, &first, "plain", &none())
        else {
            panic!("plain binds nothing")
        };
        assert_eq!(second, ["gh", "plain"]);
        assert_eq!(forms, ["plain__argv"]);
        assert_eq!(menu_bytes, super::menu_bytes(&cat, &second, &none()));
        assert_eq!(names(&menu_for(&cat, &second, &none())), ["plain__argv"]);
        assert_eq!(
            names(&menu_for(&cat, &second, &git())),
            [
                "gh__issue_comment",
                "gh__issue_list",
                "gh__pr_view",
                "plain__argv"
            ]
        );
        let eight: Vec<String> = (0..LOADED_MAX).map(|i| format!("e{i}")).collect();
        let mut wide: Vec<CatalogEntry> =
            (0..=LOADED_MAX).map(|i| open(&format!("e{i}"))).collect();
        wide[0].binds = vec!["git".into()];
        assert_eq!(load(&catalog(wide), &eight, "e8", &none()), Load::AtLimit);
    }

    #[test]
    fn a_ninth_load_is_refused_with_the_limit() {
        let all: Vec<CatalogEntry> = (0..10).map(|i| open(&format!("e{i}"))).collect();
        let cat = catalog(all);
        let eight: Vec<String> = (0..LOADED_MAX).map(|i| format!("e{i}")).collect();
        assert_eq!(load(&cat, &eight, "e8", &none()), Load::AtLimit);
        assert_eq!(
            ToolFormsReply {
                answer: ToolFormsAnswer::AtLimit,
                menu_bytes: 0,
            }
            .text(),
            "not loaded: a conversation loads at most 8 tools, and this one has 8"
        );
        let Load::Offered {
            loaded: again,
            forms,
            ..
        } = load(&cat, &eight, "e3", &none())
        else {
            panic!("a loaded entry loads again")
        };
        assert_eq!((again, forms), (eight.clone(), vec!["e3__argv".to_owned()]));
        let seven = &eight[..7];
        let Load::Offered {
            loaded: grown,
            forms,
            menu_bytes,
        } = load(&cat, seven, "e9", &none())
        else {
            panic!("an eighth load is admitted")
        };
        let mut want = seven.to_vec();
        want.push("e9".into());
        assert_eq!(forms, ["e9__argv"]);
        assert_eq!(
            menu_bytes,
            maknae_proto::forms::menu_bytes(&menu_for(&cat, &want, &none()).frame)
        );
        assert_eq!(super::menu_bytes(&cat, &want, &none()), menu_bytes);
        assert!(super::menu_bytes(&cat, &[], &none()) > 1);
        assert_eq!(grown, want);
        let mut stale = eight.clone();
        stale[0] = "gone".into();
        let Load::Offered { loaded: pruned, .. } = load(&cat, &stale, "e9", &none()) else {
            panic!("an entry no longer granted does not count")
        };
        assert_eq!(pruned, [&eight[1..], &["e9".to_owned()]].concat());
    }

    #[test]
    fn tool_forms_for_an_entry_outside_the_catalog_answers_the_hint() {
        let cat = catalog(vec![gh()]);
        for absent in ["nope", "", "GH", "gh__issue_list"] {
            assert_eq!(
                load(&cat, &[], absent, &none()),
                Load::NotGranted,
                "{absent}"
            );
        }
        assert_eq!(
            ToolFormsReply {
                answer: ToolFormsAnswer::NotGranted,
                menu_bytes: 0,
            }
            .text(),
            LOAD_HINT
        );
        let Load::Offered { loaded, forms, .. } = load(&cat, &[], "gh", &none()) else {
            panic!("a granted entry loads")
        };
        assert_eq!(loaded, ["gh"]);
        assert_eq!(
            forms,
            ["gh__issue_comment", "gh__issue_list", "gh__pr_view"]
        );
    }

    #[test]
    fn an_entry_dropped_from_the_catalog_leaves_the_menu() {
        let both = catalog(vec![gh(), open("other")]);
        let held = loaded(&["gh", "other"]);
        assert_eq!(menu_for(&both, &held, &none()).frame.forms.len(), 4);
        let menu = menu_for(&catalog(vec![open("other")]), &held, &none());
        assert_eq!(names(&menu), ["other__argv"]);
        assert_eq!(menu.frame.index, [IndexLine::Entry("other".into())]);
        assert!(menu.dropped.is_empty());
        let undecodable = SubjectCatalog {
            bytes: Arc::new(vec![0xff; 8]),
            digest: maknae_proto::CatalogDigest([0; 32]),
        };
        assert_eq!(menu_for(&undecodable, &held, &none()), Menu::default());
        assert!(listing(&undecodable, &none()).is_empty());
        assert_eq!(load(&undecodable, &[], "gh", &none()), Load::NotGranted);
    }

    #[test]
    fn colliding_or_overlong_names_drop_the_form() {
        let mut ab = entry("a");
        ab.shapes = vec![
            ("b".into(), vec![shape("x", vec![]), shape("y", vec![])]),
            ("c".into(), vec![shape("x", vec![])]),
        ];
        let mut twin = entry("a__b");
        twin.shapes = vec![("p".into(), vec![shape("x", vec![])])];
        let long_entry = "l".repeat(32);
        let mut long = entry(&long_entry);
        long.shapes = vec![
            (
                "p".into(),
                vec![shape(&"s".repeat(30), vec![]), shape("t", vec![])],
            ),
            ("q".into(), vec![shape("u", vec![])]),
        ];
        let mut odd = entry("odd");
        odd.shapes = vec![("p".into(), vec![shape("Up", vec![]), shape("ok", vec![])])];
        let cat = catalog(vec![ab, twin, long, odd]);
        let menu = menu_for(&cat, &loaded(&["a", "a__b", &long_entry, "odd"]), &none());
        assert_eq!(
            names(&menu),
            [
                "a__b__y".to_owned(),
                "a__c__x".to_owned(),
                format!("{long_entry}__p__t"),
                format!("{long_entry}__q__u"),
                "odd__ok".to_owned(),
            ]
        );
        assert_eq!(
            menu.dropped,
            [
                Dropped {
                    form: format!("{long_entry}__p__{}", "s".repeat(30)),
                    cause: DropCause::Name,
                },
                Dropped {
                    form: "odd__Up".into(),
                    cause: DropCause::Name,
                },
                Dropped {
                    form: "a__b__x".into(),
                    cause: DropCause::Collision,
                },
                Dropped {
                    form: "a__b__x".into(),
                    cause: DropCause::Collision,
                },
            ]
        );
        assert_eq!(
            [
                DropCause::Name,
                DropCause::Collision,
                DropCause::Field,
                DropCause::Cap
            ]
            .map(DropCause::as_str),
            ["name", "collision", "field", "cap"]
        );
        let Load::Offered { forms, .. } = load(&cat, &[], "a__b", &none()) else {
            panic!("a granted entry loads")
        };
        assert_eq!(forms, ["a__b__x"], "alone it collides with nothing");
    }

    #[test]
    fn the_menu_holds_at_most_64_forms_and_48_kib() {
        let mut wide = entry("wide");
        wide.shapes = vec![(
            "w".into(),
            (0..MENU_FORMS_MAX + 6)
                .map(|i| CatalogShape {
                    description: format!("{i:03}{}", "d".repeat(100)),
                    ..shape(&format!("s{i:02}"), vec![])
                })
                .collect(),
        )];
        let menu = menu_for(&catalog(vec![wide]), &loaded(&["wide"]), &none());
        assert_eq!(menu.frame.forms.len(), MENU_FORMS_MAX);
        assert_eq!(menu.dropped.len(), 6);
        assert!(menu.dropped.iter().all(|d| d.cause == DropCause::Cap));
        assert_eq!(menu.dropped[0].form, "wide__s64");
        let mut heavy = entry("heavy");
        heavy.shapes = vec![(
            "h".into(),
            (0..12)
                .map(|i| CatalogShape {
                    description: format!("{i:03}{}", "d".repeat(6000)),
                    ..shape(&format!("s{i:02}"), vec![])
                })
                .collect(),
        )];
        let menu = menu_for(&catalog(vec![heavy]), &loaded(&["heavy"]), &none());
        assert_eq!(menu.frame.forms.len(), 8);
        assert!(menu_encoded_len(&menu.frame) <= MENU_BYTES_MAX);
        assert_eq!(menu.dropped.len(), 4);
        assert!(maknae_proto::forms::menu_is_acceptable(&menu.frame));
    }
}
