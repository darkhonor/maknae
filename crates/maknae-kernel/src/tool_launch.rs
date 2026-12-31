//! The `tool.launch` obligation (#674 PR 3a, spec §5.7): the recipe a front end launches a permitted tool call from.

use crate::conversation::scope::{match_forge, Matched};
use crate::handler::Stamp;
use crate::run::lower_hex;
use crate::task_store::RootTasker;
use crate::tool_call::Work;
use maknae_config::{
    canonical_json, personal_forge, ArgvToken, AuthorizedForge, CredentialClass, ForgeSet,
    Rendered, Shape, Site, ToolCommand, ToolEntry, ToolNetwork, ToolWorkspaceAccess, Value,
};
use maknae_forge::CredentialForge;
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_proto::{ForgeOp, ForgeOps, WireAttr, WireObligation};
use maknae_security::{
    tool_launch as key, AttrValue, Attributes, Obligation, TOOL_MODE_OPEN, TOOL_MODE_POSITIONAL,
    TOOL_MODE_SHAPE,
};

/// A call resolved against one snapshot: the command and shape are the ones it was
/// rendered from.
pub(crate) struct Launch<'a> {
    pub(crate) entry: &'a ToolEntry,
    pub(crate) program: &'a str,
    pub(crate) command: &'a ToolCommand,
    pub(crate) call: LaunchCall<'a>,
}

#[derive(Clone)]
pub(crate) enum LaunchCall<'a> {
    Shape {
        name: &'a str,
        shape: &'a Shape,
        grammar_canonical: &'a str,
        rendered: Rendered,
    },
    Open {
        argv: &'a [String],
    },
    Positional {
        argv: &'a [String],
    },
}

pub(crate) struct PerCall<'a> {
    pub(crate) workspace_root: String,
    pub(crate) task: Option<String>,
    pub(crate) subject_uid: u32,
    pub(crate) since: u64,
    pub(crate) stamp: &'a Stamp<'a>,
    pub(crate) work: Work<'a>,
    pub(crate) server: Option<&'a str>,
    pub(crate) site: &'a ForgeSet,
    pub(crate) class: Option<&'a CredentialClass>,
    pub(crate) image_class: Option<&'a CredentialClass>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NoImage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unlaunchable {
    NoImage,
    Refused(String),
}

fn text(v: impl Into<String>) -> AttrValue {
    AttrValue::Str(v.into())
}

fn list<'a>(items: impl Iterator<Item = &'a str>) -> AttrValue {
    AttrValue::List(items.map(str::to_string).collect())
}

pub(crate) fn ops(ops: ForgeOps) -> AttrValue {
    AttrValue::Set(
        ForgeOp::ALL
            .iter()
            .filter(|op| ops.contains(**op))
            .map(|op| op.as_str().to_string())
            .collect(),
    )
}

pub(crate) fn sha384_hex(bytes: &[u8]) -> String {
    lower_hex(&maknae_crypto::sha384(bytes))
}

fn fixed(launch: &Launch) -> Result<Attributes, NoImage> {
    let entry = launch.entry;
    let mut p = Attributes::new();
    p.insert(key::ENTRY, text(&entry.name));
    p.insert(key::PROGRAM, text(launch.program));
    match &launch.call {
        LaunchCall::Shape { name, .. } => {
            p.insert(key::MODE, text(TOOL_MODE_SHAPE));
            p.insert(key::SHAPE, text(*name));
        }
        LaunchCall::Open { .. } => p.insert(key::MODE, text(TOOL_MODE_OPEN)),
        LaunchCall::Positional { .. } => p.insert(key::MODE, text(TOOL_MODE_POSITIONAL)),
    }
    let image = entry.image.as_ref().ok_or(NoImage)?;
    p.insert(key::IMAGE_REF, text(&image.reference));
    for (key, verify) in [
        (key::IMAGE_VERIFY_SIGNATURE, image.signature),
        (key::IMAGE_VERIFY_SBOM, image.sbom),
    ] {
        if let Some(verify) = verify {
            p.insert(key, text(verify.as_str()));
        }
    }
    if let Some(class) = &image.credential {
        let server = maknae_config::image_registry(&image.reference).map_err(|_| NoImage)?;
        p.insert(key::IMAGE_CREDENTIAL, text(class));
        p.insert(key::IMAGE_CREDENTIAL_SERVER, text(server));
    }
    p.insert(key::ISOLATION, text(entry.isolation.as_str()));
    p.insert(
        key::EXECUTES_WORKSPACE,
        AttrValue::Bool(entry.executes_workspace),
    );
    let (via, sites) = match &entry.network {
        ToolNetwork::None => (VIA_NONE, Default::default()),
        ToolNetwork::Proxy { sites } => (VIA_PROXY, sites.iter().map(Site::canonical).collect()),
    };
    p.insert(key::NETWORK_VIA, text(via));
    p.insert(key::NETWORK_SITES, AttrValue::Set(sites));
    if let Some(class) = &entry.credential {
        p.insert(key::CREDENTIAL, text(class));
    }
    p.insert(key::WORKSPACE_MODE, text(entry.workspace.as_str()));
    let resources = entry.resources.as_ref();
    let optional = [
        (key::RESOURCES_CPUS, resources.and_then(|r| r.cpus.as_ref())),
        (
            key::RESOURCES_MEMORY,
            resources.and_then(|r| r.memory.as_ref()),
        ),
        (key::LIFETIME_MAX, entry.lifetime_max.as_ref()),
        (key::TIMEOUT, launch.command.timeout.as_ref()),
        (key::OUTPUT, launch.command.output.as_ref()),
    ];
    for (key, value) in optional {
        if let Some(value) = value {
            p.insert(key, text(value));
        }
    }
    p.insert(key::OUTPUT_TO_MODEL, text(entry.output_to_model.as_str()));
    let volumes = &entry.volumes;
    p.insert(key::VOLUMES_NAME, list(volumes.keys().map(String::as_str)));
    p.insert(
        key::VOLUMES_ACCESS,
        list(volumes.values().map(|v| v.access.as_str())),
    );
    p.insert(
        key::VOLUMES_SCOPE,
        list(volumes.values().map(|v| v.scope.as_str())),
    );
    p.insert(
        key::VOLUMES_PATH,
        list(volumes.values().map(|v| v.path.as_str())),
    );
    if !entry.ephemeral.is_empty() {
        p.insert(
            key::EPHEMERAL_PATH,
            list(entry.ephemeral.iter().map(String::as_str)),
        );
    }
    Ok(p)
}

fn json_value(v: &AttrValue) -> Value {
    let strings = |items: &mut dyn Iterator<Item = &String>| {
        Value::Seq(items.map(|s| Value::Str(s.clone())).collect())
    };
    match v {
        AttrValue::Str(s) => Value::Str(s.clone()),
        AttrValue::Int(n) => Value::Int(*n),
        AttrValue::Bool(b) => Value::Bool(*b),
        AttrValue::Set(items) => strings(&mut items.iter()),
        AttrValue::List(items) => strings(&mut items.iter()),
    }
}

fn template_value(token: &ArgvToken) -> Value {
    let pair = |k: &str, v: String| (k.to_string(), Value::Str(v));
    Value::Map(match token {
        ArgvToken::Literal(text) => vec![pair("literal", text.clone())],
        ArgvToken::Bound { kind, field } => vec![pair("bound", format!("{kind}.{field}"))],
        ArgvToken::Slot(slot) => vec![pair("slot", slot.clone())],
        ArgvToken::OptionSlot { prefix, slot } => {
            vec![pair("option", prefix.clone()), pair("slot", slot.clone())]
        }
    })
}

fn digest(fixed: &Attributes, call: &LaunchCall) -> String {
    let mut doc: Vec<(String, Value)> = fixed
        .iter()
        .map(|(k, v)| (k.to_string(), json_value(v)))
        .collect();
    match call {
        LaunchCall::Shape { shape, .. } => doc.push((
            "argv.template".to_string(),
            Value::Seq(shape.argv.iter().map(template_value).collect()),
        )),
        LaunchCall::Open { .. } | LaunchCall::Positional { .. } => {}
    }
    sha384_hex(canonical_json(&Value::Map(doc)).as_bytes())
}

fn server_in_sites(sites: &[Site], server: &str) -> bool {
    sites.iter().any(|s| s.matches_host(server))
}

fn own_credential(
    entry: &ToolEntry,
    class: Option<&CredentialClass>,
    stamp: &Stamp<'_>,
    work: Work<'_>,
    server: Option<&str>,
    site: &ForgeSet,
) -> Result<Vec<(&'static str, AttrValue)>, String> {
    let name = &entry.name;
    let class = match (stamp, &entry.credential, class) {
        (Stamp::Agent { .. }, _, _) | (Stamp::Client, None, _) => return Ok(Vec::new()),
        (Stamp::Client, Some(named), None) => {
            return Err(format!("tool: credential class {named} is not defined"))
        }
        (Stamp::Client, Some(_), Some(class)) => class,
    };
    let Some(kind) = class.kind.forge() else {
        return Ok(Vec::new());
    };
    let (Work::Conversation(rec), Some(server)) = (work, server) else {
        return Err(format!("tool: {name} needs a binding for its credential"));
    };
    let personal: Vec<AuthorizedForge> = rec
        .forges
        .iter()
        .filter_map(|f| personal_forge(&f.name, &f.kind, &f.host, &f.provider).ok())
        .collect();
    let Matched::One(forge) = match_forge(server, site, &personal) else {
        return Err(format!("tool: {server} is no longer the host of one forge"));
    };
    let wanted = kind.provider();
    if forge.provider != wanted {
        return Err(format!(
            "tool: {name}'s credential is for {}, not {}",
            wanted.as_str(),
            forge.provider.as_str()
        ));
    }
    let sites: &[Site] = match &entry.network {
        ToolNetwork::Proxy { sites } => sites,
        ToolNetwork::None => &[],
    };
    if !server_in_sites(sites, server) {
        return Err(format!("tool: {server} is not a site of {name}"));
    }
    if class.delivery.is_empty() {
        return Err(format!(
            "tool: credential class {} delivers nothing",
            class.name
        ));
    }
    Ok(vec![
        (key::CREDENTIAL_SOURCE, text(key::OWN_FORGE)),
        (key::CREDENTIAL_SERVER, text(server)),
        (
            key::CREDENTIAL_DELIVERY,
            AttrValue::Set(class.delivery.iter().cloned().collect()),
        ),
    ])
}

fn task_partition(per_call: &PerCall) -> Option<String> {
    match (per_call.work, per_call.stamp) {
        (Work::Task(cited), _) => Some(cited.root.partition()),
        (Work::Uncited | Work::Conversation(_), Stamp::Client) => Some(
            RootTasker::Person {
                uid: per_call.subject_uid,
            }
            .partition(),
        ),
        (Work::Uncited | Work::Conversation(_), Stamp::Agent { .. }) => None,
    }
}

pub(crate) fn launch_obligation(
    launch: &Launch,
    per_call: &PerCall,
) -> Result<Obligation, Unlaunchable> {
    let mut p = fixed(launch).map_err(|NoImage| Unlaunchable::NoImage)?;
    p.insert(key::SHAPE_SHA384, text(digest(&p, &launch.call)));
    match &launch.call {
        LaunchCall::Shape {
            shape,
            grammar_canonical,
            rendered,
            ..
        } => {
            p.insert(
                key::GRAMMAR_SHA384,
                text(sha384_hex(grammar_canonical.as_bytes())),
            );
            p.insert(key::ARGV, AttrValue::List(rendered.argv.clone()));
            if let Some(stdin) = &rendered.stdin {
                p.insert(key::STDIN_SHA384, text(sha384_hex(stdin)));
            }
            if !rendered.files.is_empty() {
                p.insert(
                    key::FILES_PATH,
                    list(rendered.files.iter().map(|f| f.path.as_str())),
                );
                p.insert(
                    key::FILES_SHA384,
                    AttrValue::List(
                        rendered
                            .files
                            .iter()
                            .map(|f| sha384_hex(&f.content))
                            .collect(),
                    ),
                );
            }
            p.insert(key::FORGE_BASE, ops(shape.forge.base));
            p.insert(key::FORGE_HEAD, ops(shape.forge.head));
        }
        LaunchCall::Open { argv } | LaunchCall::Positional { argv } => {
            p.insert(key::ARGV, AttrValue::List(argv.to_vec()));
            p.insert(key::FORGE_BASE, ops(ForgeOps::EMPTY));
            p.insert(key::FORGE_HEAD, ops(ForgeOps::EMPTY));
        }
    }
    match launch.entry.workspace {
        ToolWorkspaceAccess::Rw | ToolWorkspaceAccess::Ro => {
            p.insert(key::WORKSPACE_ROOT, text(&per_call.workspace_root));
        }
        ToolWorkspaceAccess::None => {}
    }
    if let Some(task) = &per_call.task {
        p.insert(key::TASK, text(task));
    }
    if let Some(partition) = task_partition(per_call) {
        p.insert(key::TASK_PARTITION, text(partition));
    }
    p.insert(
        key::SUBJECT_UID,
        AttrValue::Int(i64::from(per_call.subject_uid)),
    );
    p.insert(
        key::SINCE,
        AttrValue::Int(i64::try_from(per_call.since).unwrap_or(i64::MAX)),
    );
    match (
        launch
            .entry
            .image
            .as_ref()
            .and_then(|i| i.credential.as_ref()),
        per_call.image_class,
    ) {
        (None, _) => {}
        (Some(name), None) => {
            return Err(Unlaunchable::Refused(format!(
                "tool: image credential class {name} is not defined"
            )))
        }
        (Some(_), Some(class)) => {
            if let Some(source) = class.source {
                p.insert(key::IMAGE_CREDENTIAL_SOURCE, text(source.as_str()));
            }
            p.insert(
                key::IMAGE_CREDENTIAL_DELIVERY,
                AttrValue::Set([key::PULL.to_string()].into()),
            );
        }
    }
    let own = own_credential(
        launch.entry,
        per_call.class,
        per_call.stamp,
        per_call.work,
        per_call.server,
        per_call.site,
    )
    .map_err(Unlaunchable::Refused)?;
    for (k, v) in own {
        p.insert(k, v);
    }
    Ok(Obligation {
        id: key::ID.to_string(),
        params: p,
    })
}

pub(crate) fn wire_obligation(ob: &Obligation) -> WireObligation {
    WireObligation {
        id: ob.id.clone(),
        params: ob
            .params
            .iter()
            .map(|(k, v)| (k.to_string(), wire_attr(v)))
            .collect(),
        signature: None,
    }
}

fn wire_attr(v: &AttrValue) -> WireAttr {
    match v {
        AttrValue::Str(s) => WireAttr::Str(s.clone()),
        AttrValue::Int(n) => WireAttr::Int(*n),
        AttrValue::Bool(b) => WireAttr::Bool(*b),
        AttrValue::Set(items) => WireAttr::Set(items.iter().cloned().collect()),
        AttrValue::List(items) => WireAttr::List(items.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_config::{Bound, Grammar, GrammarSet, ToolsCatalog};
    use maknae_security::Attributes;
    use std::collections::{BTreeMap, BTreeSet};

    const GRAMMAR: &str = include_str!("testdata/tool_launch_grammar.yaml");

    fn shape_sha384(launch: &Launch) -> Result<String, NoImage> {
        Ok(digest(&fixed(launch)?, &launch.call))
    }

    const IMAGE: &str =
        "registry.example/gh@sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const OTHER_IMAGE: &str =
        "registry.example/gh@sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn tools(image: &str) -> String {
        include_str!("testdata/tool_launch_tools.yaml").replace("{image}", image)
    }

    fn grammars(text: &str) -> GrammarSet {
        let mut set = GrammarSet::empty();
        set.grammars
            .insert("gh".to_string(), Grammar::parse("gh", text).unwrap());
        set
    }

    fn catalog_with(image: &str, grammar: &str) -> ToolsCatalog {
        let c = ToolsCatalog::parse_with(&tools(image), &grammars(grammar)).unwrap();
        assert!(c.disabled().is_empty(), "{:?}", c.disabled());
        c
    }

    fn catalog() -> ToolsCatalog {
        catalog_with(IMAGE, GRAMMAR)
    }

    fn bound(change: &str) -> Bound {
        let mut b = Bound::empty();
        b.insert("git.base", "octo/repo");
        b.insert("git.change", change);
        b
    }

    fn slots(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn launch_of<'a>(entry: &'a ToolEntry, program: &'a str, call: LaunchCall<'a>) -> Launch<'a> {
        Launch {
            entry,
            program,
            command: &entry.commands[program],
            call,
        }
    }

    fn on<'a>(launch: &Launch<'a>, entry: &'a ToolEntry) -> Launch<'a> {
        launch_of(entry, launch.program, launch.call.clone())
    }

    fn open_call<'a>(entry: &'a ToolEntry, program: &'a str, argv: &'a [String]) -> Launch<'a> {
        launch_of(entry, program, LaunchCall::Open { argv })
    }

    fn shape_call<'a>(
        c: &'a ToolsCatalog,
        shape: &'a str,
        values: &[(&str, &str)],
        change: &str,
    ) -> Launch<'a> {
        let entry = c.entry("gh-post").unwrap();
        let maknae_config::CommandForm::Grammar {
            shapes,
            grammar_canonical,
            ..
        } = &entry.commands["gh"].form
        else {
            panic!("gh is a grammar command");
        };
        launch_of(
            entry,
            "gh",
            LaunchCall::Shape {
                name: shape,
                shape: &shapes[shape],
                grammar_canonical,
                rendered: shapes[shape]
                    .render(&slots(values), &bound(change))
                    .unwrap(),
            },
        )
    }

    fn comment<'a>(c: &'a ToolsCatalog, body: &str, change: &str) -> Launch<'a> {
        shape_call(c, "pr.comment", &[("body", body)], change)
    }

    static NO_FORGES: std::sync::LazyLock<ForgeSet> = std::sync::LazyLock::new(ForgeSet::empty);
    static HOBI: std::sync::LazyLock<maknae_config::AgentId> =
        std::sync::LazyLock::new(|| maknae_config::AgentId::parse("hobi").unwrap());
    static AGENT: std::sync::LazyLock<Stamp<'static>> = std::sync::LazyLock::new(|| Stamp::Agent {
        agent: &HOBI,
        task: None,
    });

    fn per_call(root: &str, task: Option<&str>, uid: u32) -> PerCall<'static> {
        PerCall {
            workspace_root: root.to_string(),
            task: task.map(str::to_string),
            subject_uid: uid,
            since: 17,
            stamp: &AGENT,
            work: Work::Uncited,
            server: None,
            site: &NO_FORGES,
            class: None,
            image_class: None,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        maknae_crypto::sha384(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn s(v: &[&str]) -> AttrValue {
        AttrValue::List(v.iter().map(|t| (*t).to_string()).collect())
    }

    fn set(v: &[&str]) -> AttrValue {
        AttrValue::Set(v.iter().map(|t| (*t).to_string()).collect())
    }

    fn str_(v: &str) -> AttrValue {
        AttrValue::Str(v.to_string())
    }

    fn keys(p: &Attributes) -> BTreeSet<&str> {
        p.iter().map(|(k, _)| k).collect()
    }

    #[test]
    fn launch_obligation_carries_every_spec_field() {
        let c = catalog();
        let call = comment(&c, "LGTM", "42");
        let ob = launch_obligation(
            &call,
            &per_call("/home/alice/projects/x", Some("t-7"), 1000),
        )
        .unwrap();
        assert_eq!(ob.id, "tool.launch");
        let p = &ob.params;
        let want: [(&str, AttrValue); 31] = [
            (
                "argv",
                s(&["pr", "comment", "42", "-R", "octo/repo", "--body-file", "-"]),
            ),
            ("credential", str_("post")),
            ("entry", str_("gh-post")),
            ("ephemeral.path", s(&["/var/lib/gh", "/root"])),
            ("executes_workspace", AttrValue::Bool(false)),
            ("forge.base", set(&["read", "review"])),
            ("forge.head", set(&["push-head"])),
            (
                "grammar.sha384",
                str_(&hex(c_grammar_canonical(&c).as_bytes())),
            ),
            ("image.ref", str_(IMAGE)),
            ("isolation", str_("vm")),
            ("lifetime.max", str_("10m")),
            ("mode", str_("shape")),
            ("network.sites", set(&["api.github.com", "github.com"])),
            ("network.via", str_("maknae-proxy")),
            ("output", str_("1MiB")),
            ("output_to_model", str_("redacted")),
            ("program", str_("gh")),
            ("resources.cpus", str_("2")),
            ("resources.memory", str_("1Gi")),
            ("shape", str_("pr.comment")),
            ("shape.sha384", str_(&shape_sha384(&call).unwrap())),
            ("since", AttrValue::Int(17)),
            ("stdin.sha384", str_(&hex(b"LGTM"))),
            ("subject.uid", AttrValue::Int(1000)),
            ("task", str_("t-7")),
            ("timeout", str_("2m")),
            ("volumes.access", s(&["rw", "ro"])),
            ("volumes.name", s(&["cache", "tmp"])),
            ("volumes.path", s(&["/var/cache/gh", "/opt/tmp"])),
            ("volumes.scope", s(&["task", "tasker"])),
            ("workspace.mode", str_("ro")),
        ];
        let mut expected = Attributes::new();
        for (k, v) in want.clone() {
            expected.insert(k, v);
        }
        expected.insert("workspace.root", str_("/home/alice/projects/x"));
        assert_eq!(p, &expected);
        assert_eq!(p.str("shape.sha384").unwrap().len(), 96);
        assert!(p
            .str("shape.sha384")
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        let scratch = c.entry("scratch").unwrap();
        let argv = ["build".to_string(), "--release".to_string()];
        let open = open_call(scratch, "cargo", &argv);
        let ob = launch_obligation(&open, &per_call("/w", None, 1001)).unwrap();
        assert_eq!(ob.id, "tool.launch");
        let p = &ob.params;
        let mut expected = Attributes::new();
        for (k, v) in [
            ("argv", s(&["build", "--release"])),
            ("entry", str_("scratch")),
            ("executes_workspace", AttrValue::Bool(true)),
            ("forge.base", set(&[])),
            ("forge.head", set(&[])),
            ("image.ref", str_(IMAGE)),
            ("isolation", str_("container")),
            ("mode", str_("open")),
            ("network.sites", set(&[])),
            ("network.via", str_("none")),
            ("output_to_model", str_("status_only")),
            ("program", str_("cargo")),
            ("shape.sha384", str_(&shape_sha384(&open).unwrap())),
            ("since", AttrValue::Int(17)),
            ("subject.uid", AttrValue::Int(1001)),
            ("volumes.access", s(&[])),
            ("volumes.name", s(&[])),
            ("volumes.path", s(&[])),
            ("volumes.scope", s(&[])),
            ("workspace.mode", str_("none")),
        ] {
            expected.insert(k, v);
        }
        assert_eq!(p, &expected, "{:?}", keys(p));
    }

    fn partition_of(per_call: &PerCall) -> Option<String> {
        let c = catalog();
        let scratch = c.entry("scratch").unwrap();
        let open = open_call(scratch, "cargo", &[]);
        let ob = launch_obligation(&open, per_call).unwrap();
        ob.params.str(key::TASK_PARTITION).map(str::to_string)
    }

    #[test]
    fn a_tasker_scope_partition_is_the_root_taskers() {
        let person = crate::test_fixtures::cited_task(Vec::new());
        assert_eq!(person.root, RootTasker::Person { uid: 1000 });
        let mut agent = person.clone();
        agent.root = RootTasker::Agent {
            agent: "sentinel-807-jin".into(),
        };
        for (cited, want) in [(&person, "users/1000"), (&agent, "agents/sentinel-807-jin")] {
            for stamp in [&*AGENT, &Stamp::Client] {
                let mut pc = per_call("/w", Some("t-1"), 4321);
                pc.stamp = stamp;
                pc.work = Work::Task(cited);
                assert_eq!(partition_of(&pc).as_deref(), Some(want));
            }
        }
    }

    #[test]
    fn an_operators_partition_is_their_own_uid() {
        let mut pc = per_call("/w", None, 4321);
        pc.stamp = &Stamp::Client;
        assert_eq!(partition_of(&pc).as_deref(), Some("users/4321"));
        pc.subject_uid = 0;
        assert_eq!(partition_of(&pc).as_deref(), Some("users/0"));
        let agent = per_call("/w", None, 4321);
        assert_eq!(partition_of(&agent), None);
    }

    #[test]
    fn the_sealed_obligation_signs_volume_paths_ephemeral_paths_and_the_task_partition() {
        use maknae_proto::WireAttr;
        let c = catalog();
        let call = comment(&c, "LGTM", "42");
        let cited = crate::test_fixtures::cited_task(Vec::new());
        let mut pc = per_call("/w", Some("t-7"), 1000);
        pc.work = Work::Task(&cited);
        let ob = launch_obligation(&call, &pc).unwrap();
        let identity = maknae_io::DirectoryIdentity { dev: 7, ino: 11 };
        let sealed = crate::tool_invoke::seal(
            vec![ob],
            None,
            None,
            Some(identity),
            1_000,
            None,
            &crate::task::UnverifiedSigner,
        )
        .unwrap();
        let signed = &sealed.obligation;
        assert!(signed.signature.is_some());
        let list = |v: &[&str]| WireAttr::List(v.iter().map(|t| (*t).to_string()).collect());
        let p = &signed.params;
        assert_eq!(p.get(key::VOLUMES_NAME), Some(&list(&["cache", "tmp"])));
        assert_eq!(
            p.get(key::VOLUMES_PATH),
            Some(&list(&["/var/cache/gh", "/opt/tmp"]))
        );
        assert_eq!(
            p.get(key::EPHEMERAL_PATH),
            Some(&list(&["/var/lib/gh", "/root"]))
        );
        assert_eq!(
            p.get(key::TASK_PARTITION),
            Some(&WireAttr::Str("users/1000".into()))
        );

        let scratch = c.entry("scratch").unwrap();
        let open = open_call(scratch, "cargo", &[]);
        let mut timed = launch_obligation(&open, &per_call("/w", None, 1)).unwrap();
        timed.params.insert(key::TIMEOUT, str_("5m"));
        let sealed = crate::tool_invoke::seal(
            vec![timed],
            None,
            None,
            None,
            0,
            None,
            &crate::task::UnverifiedSigner,
        )
        .unwrap();
        let p = &sealed.obligation.params;
        assert_eq!(p.get(key::VOLUMES_PATH), Some(&list(&[])));
        for absent in [key::EPHEMERAL_PATH, key::TASK_PARTITION] {
            assert_eq!(p.get(absent), None, "{absent}");
        }
    }

    #[test]
    fn a_positional_launch_is_an_open_launch_in_positional_mode() {
        let c = catalog();
        let scratch = c.entry("scratch").unwrap();
        let argv = ["fetch".to_string(), "origin".to_string()];
        let open = open_call(scratch, "cargo", &argv);
        let positional = launch_of(scratch, "cargo", LaunchCall::Positional { argv: &argv });
        let pc = per_call("/w", Some("t-9"), 1001);
        let open_ob = launch_obligation(&open, &pc).unwrap().params;
        let ob = launch_obligation(&positional, &pc).unwrap().params;
        assert_eq!(ob.str("mode"), Some("positional"));
        assert_eq!(ob.get("argv"), Some(&s(&["fetch", "origin"])));
        assert_eq!(ob.get("forge.base"), Some(&set(&[])));
        assert_eq!(ob.get("forge.head"), Some(&set(&[])));
        assert_eq!(ob.get("grammar.sha384"), None);
        assert_eq!(keys(&ob), keys(&open_ob));
        let digest = shape_sha384(&positional).unwrap();
        assert_eq!(ob.str("shape.sha384"), Some(digest.as_str()));
        assert_ne!(Some(digest.as_str()), open_ob.str("shape.sha384"));
        for (k, v) in open_ob.iter() {
            if !matches!(k, "mode" | "shape.sha384") {
                assert_eq!(ob.get(k), Some(v), "{k}");
            }
        }
    }

    fn c_grammar_canonical(c: &ToolsCatalog) -> String {
        let maknae_config::CommandForm::Grammar {
            grammar_canonical, ..
        } = &c.entry("gh-post").unwrap().commands["gh"].form
        else {
            panic!("gh is a grammar command");
        };
        grammar_canonical.to_string()
    }

    #[test]
    fn each_credential_key_is_its_launch_twin() {
        assert_eq!(
            [
                key::CREDENTIAL_SOURCE,
                key::CREDENTIAL_SERVER,
                key::CREDENTIAL_DELIVERY,
                key::OWN_FORGE,
            ],
            [
                maknae_proto::launch::CREDENTIAL_SOURCE,
                maknae_proto::launch::CREDENTIAL_SERVER,
                maknae_proto::launch::CREDENTIAL_DELIVERY,
                maknae_proto::launch::OWN_FORGE,
            ]
        );
    }

    #[test]
    fn a_persons_entry_naming_no_catalog_class_is_refused() {
        let c = catalog();
        let mut entry = c.entry("scratch").unwrap().clone();
        entry.credential = Some("sentinel-768-gone".into());
        let open = open_call(&entry, "cargo", &[]);
        let person = PerCall {
            stamp: &Stamp::Client,
            ..per_call("/w", None, 1)
        };
        assert_eq!(
            launch_obligation(&open, &person).map(|o| o.id),
            Err(Unlaunchable::Refused(
                "tool: credential class sentinel-768-gone is not defined".into()
            ))
        );
        assert!(launch_obligation(&open, &per_call("/w", None, 1)).is_ok());
    }

    #[test]
    fn an_entry_without_an_image_has_no_obligation() {
        let c = catalog();
        let mut imageless = c.entry("scratch").unwrap().clone();
        imageless.image = None;
        let open = open_call(&imageless, "cargo", &[]);
        assert_eq!(
            launch_obligation(&open, &per_call("/w", None, 1)).map(|o| o.id),
            Err(Unlaunchable::NoImage)
        );
        assert_eq!(shape_sha384(&open), Err(NoImage));
    }

    #[test]
    fn shape_digest_is_stable_across_per_call_values() {
        let c = catalog();
        let a = comment(&c, "first body", "1");
        let b = comment(&c, "a different body", "999");
        let digest = shape_sha384(&a).unwrap();
        assert_eq!(shape_sha384(&b).unwrap(), digest);
        let one = launch_obligation(&a, &per_call("/w/a", Some("t-1"), 1000)).unwrap();
        let two = launch_obligation(&b, &per_call("/w/b", None, 2000)).unwrap();
        assert_eq!(one.params.str("shape.sha384"), Some(digest.as_str()));
        assert_eq!(two.params.str("shape.sha384"), Some(digest.as_str()));
        assert_ne!(one.params, two.params);

        let scratch = c.entry("scratch").unwrap();
        let x = ["build".to_string()];
        let y = ["test".to_string(), "--all".to_string()];
        assert_eq!(
            shape_sha384(&open_call(scratch, "cargo", &x)),
            shape_sha384(&open_call(scratch, "cargo", &y))
        );
    }

    #[test]
    fn image_verification_is_in_the_recipe_and_the_digest() {
        use maknae_config::ToolVerify;
        let c = catalog();
        let call = comment(&c, "b", "1");
        let pc = per_call("/w", None, 1);
        let bare = launch_obligation(&call, &pc).unwrap().params;
        assert_eq!(bare.get("image.verify.signature"), None);
        assert_eq!(bare.get("image.verify.sbom"), None);
        let mut seen = vec![bare.str("shape.sha384").unwrap().to_string()];
        for (k, signature, sbom) in [
            ("image.verify.signature", Some(ToolVerify::Required), None),
            ("image.verify.signature", Some(ToolVerify::Optional), None),
            ("image.verify.sbom", None, Some(ToolVerify::Required)),
            ("image.verify.sbom", None, Some(ToolVerify::Optional)),
        ] {
            let mut e = c.entry("gh-post").unwrap().clone();
            let image = e.image.as_mut().unwrap();
            image.signature = signature;
            image.sbom = sbom;
            let p = launch_obligation(&on(&call, &e), &pc).unwrap().params;
            let want = signature.or(sbom).unwrap().as_str();
            assert_eq!(p.str(k), Some(want), "{k}");
            let digest = p.str("shape.sha384").unwrap().to_string();
            assert_eq!(shape_sha384(&on(&call, &e)).unwrap(), digest);
            assert!(!seen.contains(&digest), "{k} {want}");
            seen.push(digest);
        }
    }

    #[test]
    fn fixed_signs_the_image_credential_with_the_refs_registry_as_server() {
        let c = catalog();
        let call = comment(&c, "b", "1");
        let mut class = c.class("post").unwrap().clone();
        class.source = Some(maknae_config::CredentialSource::Stored);
        let mut pc = per_call("/w", None, 1);
        pc.image_class = Some(&class);
        for (reference, server) in [
            (IMAGE.to_string(), "registry.example"),
            (
                IMAGE.replace("registry.example", "harbor.example:5000"),
                "harbor.example:5000",
            ),
        ] {
            let mut e = c.entry("gh-post").unwrap().clone();
            let image = e.image.as_mut().unwrap();
            image.reference = reference;
            image.credential = Some("post".into());
            let p = launch_obligation(&on(&call, &e), &pc).unwrap().params;
            assert_eq!(p.str(key::IMAGE_CREDENTIAL), Some("post"));
            assert_eq!(p.str(key::IMAGE_CREDENTIAL_SOURCE), Some("stored"));
            assert_eq!(p.str(key::IMAGE_CREDENTIAL_SERVER), Some(server));
            assert_eq!(p.get(key::IMAGE_CREDENTIAL_DELIVERY), Some(&set(&["pull"])));
        }
        let mut e = c.entry("gh-post").unwrap().clone();
        let image = e.image.as_mut().unwrap();
        image.reference = IMAGE.replace("registry.example", "registry.example:443");
        image.credential = Some("post".into());
        assert!(launch_obligation(&on(&call, &e), &pc).is_err());
    }

    #[test]
    fn an_image_credential_whose_class_is_missing_refuses_the_launch() {
        let c = catalog();
        let call = comment(&c, "b", "1");
        let mut e = c.entry("gh-post").unwrap().clone();
        e.image.as_mut().unwrap().credential = Some("post".into());
        let pc = per_call("/w", None, 1);
        assert!(matches!(
            launch_obligation(&on(&call, &e), &pc),
            Err(Unlaunchable::Refused(_))
        ));
    }

    #[test]
    fn an_entry_without_one_signs_no_image_credential_keys() {
        let c = catalog();
        let call = comment(&c, "b", "1");
        let p = launch_obligation(&call, &per_call("/w", None, 1))
            .unwrap()
            .params;
        for k in [
            key::IMAGE_CREDENTIAL,
            key::IMAGE_CREDENTIAL_SOURCE,
            key::IMAGE_CREDENTIAL_SERVER,
            key::IMAGE_CREDENTIAL_DELIVERY,
        ] {
            assert_eq!(p.get(k), None, "{k}");
        }
    }

    #[test]
    fn shape_digest_changes_with_image_template_or_shape() {
        let c = catalog();
        let entry = c.entry("gh-post").unwrap();
        let call = comment(&c, "b", "1");
        let base = shape_sha384(&call).unwrap();

        let moved = catalog_with(OTHER_IMAGE, GRAMMAR);
        let other = comment(&moved, "b", "1");
        assert_ne!(shape_sha384(&other).unwrap(), base);

        let edited = GRAMMAR.replace("--body-file, \"-\"]", "--body-file, \"-\", --edit-last]");
        let retemplated = catalog_with(IMAGE, &edited);
        let call2 = comment(&retemplated, "b", "1");
        assert_ne!(shape_sha384(&call2).unwrap(), base);

        let created = shape_call(
            &c,
            "issue.create",
            &[("title", "t"), ("body", "b"), ("notes", "n")],
            "1",
        );
        let created_digest = shape_sha384(&created).unwrap();
        assert_ne!(created_digest, base);

        let scratch = c.entry("scratch").unwrap();
        let open_digest = shape_sha384(&open_call(scratch, "cargo", &[])).unwrap();
        let mut renamed = scratch.clone();
        renamed.name = "scratch-2".into();
        assert_ne!(
            shape_sha384(&open_call(&renamed, "cargo", &[])).unwrap(),
            open_digest
        );
        let mut reprogrammed = scratch.clone();
        let cmd = reprogrammed.commands.remove("cargo").unwrap();
        reprogrammed.commands.insert("rustc".into(), cmd);
        assert_ne!(
            shape_sha384(&open_call(&reprogrammed, "rustc", &[])).unwrap(),
            open_digest
        );

        let mut each = Vec::new();
        let mut variant = |f: &dyn Fn(&mut ToolEntry)| {
            let mut e = entry.clone();
            f(&mut e);
            each.push(shape_sha384(&on(&call, &e)).unwrap());
        };
        variant(&|e| e.isolation = maknae_config::ToolIsolation::Container);
        variant(&|e| e.executes_workspace = true);
        for verify in maknae_config::ToolVerify::ALL {
            variant(&|e| e.image.as_mut().unwrap().signature = Some(verify));
            variant(&|e| e.image.as_mut().unwrap().sbom = Some(verify));
        }
        variant(&|e| e.network = maknae_config::ToolNetwork::None);
        variant(&|e| {
            e.network = maknae_config::ToolNetwork::Proxy {
                sites: vec![maknae_config::Site::parse("github.com").unwrap()],
            }
        });
        variant(&|e| e.credential = None);
        variant(&|e| e.workspace = maknae_config::ToolWorkspaceAccess::Rw);
        variant(&|e| e.workspace = maknae_config::ToolWorkspaceAccess::None);
        variant(&|e| e.output_to_model = maknae_config::OutputToModel::StatusOnly);
        variant(&|e| e.resources = None);
        variant(&|e| e.lifetime_max = None);
        variant(&|e| e.volumes.clear());
        variant(&|e| {
            e.volumes.get_mut("tmp").unwrap().access = maknae_config::ToolVolumeAccess::Rw
        });
        variant(&|e| {
            e.volumes.get_mut("tmp").unwrap().scope = maknae_config::ToolVolumeScope::Task
        });
        variant(&|e| e.volumes.get_mut("tmp").unwrap().path = "/opt/other".into());
        variant(&|e| e.ephemeral.clear());
        variant(&|e| e.ephemeral.reverse());
        variant(&|e| e.commands.get_mut("gh").unwrap().timeout = None);
        variant(&|e| e.commands.get_mut("gh").unwrap().output = None);
        let distinct: BTreeSet<&String> = each.iter().collect();
        assert_eq!(distinct.len(), each.len(), "{each:?}");
        assert!(!distinct.contains(&base));
    }

    #[test]
    fn stdin_and_file_hashes_match_content() {
        let c = catalog();
        let call = shape_call(
            &c,
            "issue.create",
            &[
                ("title", "-t"),
                ("body", "the body"),
                ("notes", "some notes"),
            ],
            "1",
        );
        let ob = launch_obligation(&call, &per_call("/w", None, 1)).unwrap();
        let p = &ob.params;
        assert_eq!(p.get("stdin.sha384"), None);
        assert_eq!(
            p.get("files.path"),
            Some(&s(&["/run/maknae/slots/body", "/run/maknae/slots/notes"]))
        );
        assert_eq!(
            p.get("files.sha384"),
            Some(&s(&[&hex(b"the body"), &hex(b"some notes")]))
        );
        assert_eq!(
            p.get("argv"),
            Some(&s(&[
                "issue",
                "create",
                "--title=-t",
                "--notes",
                "/run/maknae/slots/notes",
                "--body-file",
                "/run/maknae/slots/body",
            ]))
        );
        assert_eq!(p.get("forge.base"), Some(&set(&["issue-write"])));
        assert_eq!(p.get("forge.head"), Some(&set(&[])));

        let ob = launch_obligation(&comment(&c, "héllo\n", "1"), &per_call("/w", None, 1)).unwrap();
        assert_eq!(
            ob.params.str("stdin.sha384"),
            Some(hex("héllo\n".as_bytes()).as_str())
        );
        assert_eq!(ob.params.get("files.path"), None);
        assert_eq!(ob.params.get("files.sha384"), None);
    }

    #[test]
    fn the_hash_spelling_is_lowercase_hex_of_sha384() {
        let c = catalog();
        let ob = launch_obligation(&comment(&c, "abc", "1"), &per_call("/w", None, 1)).unwrap();
        assert_eq!(
            ob.params.str("stdin.sha384"),
            Some("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
        );
    }

    #[test]
    fn wire_obligation_carries_every_param() {
        let mut params = Attributes::new();
        params.insert("a", AttrValue::Str("x".into()));
        params.insert("b", AttrValue::Int(-3));
        params.insert("c", AttrValue::Bool(true));
        params.insert("d", set(&["z", "y"]));
        params.insert("e", s(&["z", "y"]));
        let wire = wire_obligation(&Obligation {
            id: "tool.launch".into(),
            params,
        });
        assert_eq!(wire.id, "tool.launch");
        assert_eq!(
            wire.params,
            BTreeMap::from([
                ("a".to_string(), WireAttr::Str("x".into())),
                ("b".to_string(), WireAttr::Int(-3)),
                ("c".to_string(), WireAttr::Bool(true)),
                ("d".to_string(), WireAttr::Set(vec!["y".into(), "z".into()])),
                (
                    "e".to_string(),
                    WireAttr::List(vec!["z".into(), "y".into()])
                ),
            ])
        );
        assert_eq!(wire_attr(&AttrValue::Bool(false)), WireAttr::Bool(false));
    }

    #[test]
    fn the_launch_carries_executes_workspace() {
        let homelab = ToolsCatalog::parse_with(
            include_str!("../../../packaging/common/tools-homelab.yaml"),
            &grammars(include_str!("../../../packaging/common/grammars/gh.yaml")),
        )
        .unwrap();
        let flag = |entry: &str, shape: &str, values: &[(&str, &str)]| {
            let entry = homelab.entry(entry).unwrap();
            let maknae_config::CommandForm::Grammar {
                shapes,
                grammar_canonical,
                ..
            } = &entry.commands["gh"].form
            else {
                panic!("gh is a grammar command");
            };
            let call = launch_of(
                entry,
                "gh",
                LaunchCall::Shape {
                    name: shape,
                    shape: &shapes[shape],
                    grammar_canonical,
                    rendered: shapes[shape].render(&slots(values), &bound("42")).unwrap(),
                },
            );
            launch_obligation(&call, &per_call("/w", None, 1))
                .unwrap()
                .params
                .get(key::EXECUTES_WORKSPACE)
                .cloned()
        };
        assert_eq!(
            flag("github-read", "pr.view", &[]),
            Some(AttrValue::Bool(true))
        );
        assert_eq!(
            flag("github-post", "pr.comment", &[("body", "LGTM")]),
            Some(AttrValue::Bool(false))
        );

        let c = catalog();
        let call = comment(&c, "b", "1");
        let mut flipped = c.entry("gh-post").unwrap().clone();
        assert!(!flipped.executes_workspace);
        flipped.executes_workspace = true;
        assert_ne!(
            shape_sha384(&on(&call, &flipped)).unwrap(),
            shape_sha384(&call).unwrap()
        );
    }

    #[test]
    fn json_value_keeps_each_attr_kind() {
        assert_eq!(json_value(&AttrValue::Int(-3)), Value::Int(-3));
        assert_eq!(json_value(&AttrValue::Bool(true)), Value::Bool(true));
        assert_eq!(json_value(&str_("x")), Value::Str("x".into()));
        let seq = Value::Seq(vec![Value::Str("a".into()), Value::Str("b".into())]);
        assert_eq!(json_value(&set(&["b", "a"])), seq);
        assert_eq!(json_value(&s(&["a", "b"])), seq);
    }

    #[test]
    fn credential_server_is_matched_by_host_against_ported_or_bare_sites() {
        let sites = |l: &[&str]| {
            l.iter()
                .map(|t| Site::parse(t).unwrap())
                .collect::<Vec<_>>()
        };
        assert!(server_in_sites(
            &sites(&["gitea.local:3000"]),
            "gitea.local:3000"
        ));
        assert!(server_in_sites(
            &sites(&["gitea.local"]),
            "gitea.local:3000"
        ));
        assert!(server_in_sites(
            &sites(&["forge.example:8443"]),
            "forge.example"
        ));
        assert!(server_in_sites(
            &sites(&["a.example", "forge.example"]),
            "forge.example"
        ));
        assert!(!server_in_sites(
            &sites(&["a.example:443"]),
            "forge.example"
        ));
        assert!(!server_in_sites(&[], "forge.example"));
    }
}
