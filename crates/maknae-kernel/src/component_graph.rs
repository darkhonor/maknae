//! Each component's policy graph, built from the policy `maknaed` accepted (#943, ADR-0044
//! decisions 2 and 3).
use crate::baseline::accepted_digest;
use crate::provider_choice::ProviderAuthority;
use maknae_authz_basic::snapshot::Snapshot;
use maknae_config::{
    AgentId, BaselineSections, CommandForm, Site, ToolCommand, ToolEntry, ToolNetwork, ToolsCatalog,
};
use maknae_graph::component::{
    encode, ComponentError, ComponentGraph, Limit, Limits, Program, Provider, Tool,
};
use maknae_graph::identity::hex;
use maknae_proto::component::person_graph_name;
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_security::{tool_launch as key, TOOL_MODE_OPEN, TOOL_MODE_POSITIONAL, TOOL_MODE_SHAPE};
use maknae_vault::{Audience, Plane, PlaneSubject};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

const VERSION_TAG: &str = "maknae.policy.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component<'a> {
    Egress,
    Proxy,
    Runner(Audience),
    Helper(&'a AgentId),
    Person(u32),
}

impl Component<'_> {
    pub fn name(&self) -> Cow<'static, str> {
        let subject = match self {
            Component::Egress => PlaneSubject::Fixed(Plane::Egress),
            Component::Proxy => PlaneSubject::Fixed(Plane::Proxy),
            Component::Runner(audience) => PlaneSubject::Fixed(Plane::Runner(*audience)),
            Component::Helper(agent) => PlaneSubject::Helper((*agent).clone()),
            Component::Person(uid) => return person_graph_name(*uid).into(),
        };
        subject.identity_name()
    }
}

/// The policy in force, read in one live turn. `baseline` is the sections this process runs,
/// never ones accepted for the next start.
pub struct Accepted<'a> {
    pub snapshot: &'a Snapshot,
    pub principal_uid: u32,
    pub baseline: &'a BaselineSections,
    pub providers: Option<&'a ProviderAuthority>,
    pub host: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    Graph(ComponentError),
    NotEnrolled,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(e) => e.fmt(f),
            Self::NotEnrolled => f.write_str("the agent is not enrolled in the accepted policy"),
        }
    }
}

impl std::error::Error for BuildError {}

pub fn policy_version(accepted: &Accepted<'_>) -> [u8; 48] {
    let snap = accepted.snapshot;
    let mut lines = vec![
        VERSION_TAG.to_owned(),
        format!("policy={}", snap.policy_sha384(maknae_crypto::sha384)),
        format!("baseline={}", hex(&accepted_digest(accepted.baseline))),
    ];
    for binding in snap.subjects(accepted.principal_uid).unwrap_or_default() {
        for member in &binding.members {
            lines.push(format!("role={}\t{member}", binding.role));
        }
    }
    for (uid, name) in snap.subject_names() {
        lines.push(format!("subject={uid}\t{name:?}"));
    }
    for (uid, id) in snap.agents() {
        lines.push(format!("agent={uid}\t{id}"));
        for tasker in snap.taskers(&id).flatten().into_iter().flatten() {
            lines.push(format!("tasker={id}\t{tasker}"));
        }
    }
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    maknae_crypto::sha384(text.as_bytes())
}

pub fn build(component: &Component<'_>, accepted: &Accepted<'_>) -> Result<Vec<u8>, BuildError> {
    let (providers, tools) = match component {
        Component::Egress => (providers(accepted.providers), Vec::new()),
        Component::Proxy => (Vec::new(), Vec::new()),
        Component::Runner(Audience::People | Audience::Agents) => {
            (Vec::new(), tools(accepted.snapshot.tools()))
        }
        Component::Helper(agent) => (Vec::new(), helper_tools(agent, accepted)?),
        Component::Person(uid) => (Vec::new(), offered_tools(*uid, accepted)),
    };
    encode(&ComponentGraph {
        component: component.name().into_owned(),
        host: accepted.host.to_owned(),
        policy: policy_version(accepted),
        providers,
        tools,
    })
    .map_err(BuildError::Graph)
}

fn providers(authority: Option<&ProviderAuthority>) -> Vec<Provider> {
    authority.map_or_else(Vec::new, |a| {
        a.set
            .iter()
            .map(|p| Provider {
                name: p.name.clone(),
                endpoint: p.endpoint.clone(),
            })
            .collect()
    })
}

fn tools(catalog: &ToolsCatalog) -> Vec<Tool> {
    catalog
        .entries()
        .map(|entry| Tool {
            name: entry.name.clone(),
            limits: entry_limits(entry),
            programs: entry
                .commands
                .iter()
                .map(|(name, command)| Program {
                    name: name.clone(),
                    limits: program_limits(command),
                })
                .collect(),
        })
        .collect()
}

fn helper_tools(agent: &AgentId, accepted: &Accepted<'_>) -> Result<Vec<Tool>, BuildError> {
    let uid = accepted
        .snapshot
        .agent_uid(agent.as_str())
        .ok_or(BuildError::NotEnrolled)?;
    Ok(offered_tools(uid, accepted))
}

fn offered_tools(uid: u32, accepted: &Accepted<'_>) -> Vec<Tool> {
    let snap = accepted.snapshot;
    let offered = snap.offered(uid, accepted.principal_uid);
    tools(snap.tools())
        .into_iter()
        .filter_map(|mut tool| {
            let programs = offered.get(&tool.name)?;
            tool.programs.retain(|p| programs.contains(&p.name));
            Some(tool)
        })
        .collect()
}

fn text(value: impl Into<String>) -> Limit {
    Limit::Text(value.into())
}

fn each<'a>(items: impl Iterator<Item = &'a str>) -> Limit {
    Limit::Each(items.map(str::to_owned).collect())
}

fn entry_limits(entry: &ToolEntry) -> Limits {
    let mut limits = Limits::new();
    if let Some(image) = &entry.image {
        limits.insert(key::IMAGE_REF.into(), text(&image.reference));
        for (name, verify) in [
            (key::IMAGE_VERIFY_SIGNATURE, image.signature),
            (key::IMAGE_VERIFY_SBOM, image.sbom),
        ] {
            if let Some(verify) = verify {
                limits.insert(name.into(), text(verify.as_str()));
            }
        }
    }
    limits.insert(key::ISOLATION.into(), text(entry.isolation.as_str()));
    limits.insert(
        key::EXECUTES_WORKSPACE.into(),
        Limit::Flag(entry.executes_workspace),
    );
    let (via, sites) = match &entry.network {
        ToolNetwork::None => (VIA_NONE, BTreeSet::new()),
        ToolNetwork::Proxy { sites } => (VIA_PROXY, sites.iter().map(Site::canonical).collect()),
    };
    limits.insert(key::NETWORK_VIA.into(), text(via));
    limits.insert(
        key::NETWORK_SITES.into(),
        Limit::Each(sites.into_iter().collect()),
    );
    limits.insert(key::WORKSPACE_MODE.into(), text(entry.workspace.as_str()));
    let resources = entry.resources.as_ref();
    for (name, value) in [
        (key::RESOURCES_CPUS, resources.and_then(|r| r.cpus.as_ref())),
        (
            key::RESOURCES_MEMORY,
            resources.and_then(|r| r.memory.as_ref()),
        ),
        (key::LIFETIME_MAX, entry.lifetime_max.as_ref()),
    ] {
        if let Some(value) = value {
            limits.insert(name.into(), text(value));
        }
    }
    limits.insert(
        key::OUTPUT_TO_MODEL.into(),
        text(entry.output_to_model.as_str()),
    );
    let volumes = &entry.volumes;
    limits.insert(
        key::VOLUMES_NAME.into(),
        each(volumes.keys().map(String::as_str)),
    );
    limits.insert(
        key::VOLUMES_ACCESS.into(),
        each(volumes.values().map(|v| v.access.as_str())),
    );
    limits.insert(
        key::VOLUMES_SCOPE.into(),
        each(volumes.values().map(|v| v.scope.as_str())),
    );
    limits.insert(
        key::VOLUMES_PATH.into(),
        each(volumes.values().map(|v| v.path.as_str())),
    );
    if !entry.ephemeral.is_empty() {
        limits.insert(
            key::EPHEMERAL_PATH.into(),
            each(entry.ephemeral.iter().map(String::as_str)),
        );
    }
    limits
}

fn program_limits(command: &ToolCommand) -> Limits {
    let mode = match &command.form {
        CommandForm::Positional(_) => TOOL_MODE_POSITIONAL,
        CommandForm::Grammar { .. } => TOOL_MODE_SHAPE,
        CommandForm::Open => TOOL_MODE_OPEN,
    };
    let mut limits = Limits::from([(key::MODE.to_owned(), text(mode))]);
    for (name, value) in [
        (key::TIMEOUT, command.timeout.as_ref()),
        (key::OUTPUT, command.output.as_ref()),
    ] {
        if let Some(value) = value {
            limits.insert(name.into(), text(value));
        }
    }
    limits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline_check::{validate, Mode};
    use crate::composition::Composition;
    use crate::handler::Stamp;
    use crate::test_fixtures::{
        homelab_launch_composition, minimal, write_0640, write_agent, write_agent_policy,
        write_sensitive, write_tools, DirGuard, FakeEnv, LAUNCH_HOBI_POLICY, LAUNCH_SITE_POLICY,
    };
    use crate::tool_call::Work;
    use crate::tool_launch::{launch_obligation, Launch, LaunchCall, PerCall};
    use maknae_authz_basic::{Baseline, HermeticAuthorizer, PolicySource};
    use maknae_config::{CommandForm, Document, ForgeSet, Rendered};
    use maknae_graph::component::{decode, Limit, Limits, Provider, Tool, MAX_BYTES};
    use maknae_security::{tool_launch as key, AttrValue};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::Arc;

    type Pdp = Composition<HermeticAuthorizer>;

    const HOST: &str = "host-943.example";
    const PROVIDERS: &str = r#"[{"endpoint":"https://api.example.test/v1","models":["sentinel-943-model"],"name":"openai"},{"endpoint":"https://api.sentinel-943.example/v1","models":["m"],"name":"anthropic"}]"#;
    const FORGES: &str =
        r#"[{"host":"github.com","kind":"git","name":"github","provider":"github"}]"#;
    const SENTINEL: &str = "sentinel-943-entry";
    const SENTINEL_CLASS: &str = "  sentinel-943-cred:\n    kind: github-machine-user\n";
    const SENTINEL_ENTRY: &str = concat!(
        "  sentinel-943-entry:\n",
        "    description: sentinel-943-description\n",
        "    image: { ref: \"ghcr.io/example/sentinel-943@sha256:0000000000000000000000000000000000000000000000000000000000000000\", credential: sentinel-943-cred }\n",
        "    isolation: vm\n",
        "    executes_workspace: false\n",
        "    network: { via: maknae-proxy, sites: [sentinel-943.example, api.sentinel-943.example] }\n",
        "    workspace: none\n",
        "    credential: sentinel-943-cred\n",
        "    output_to_model: status_only\n",
        "    ephemeral: [/var/lib/sentinel-943, /root]\n",
        "    commands:\n",
        "      tool:\n",
        "        subcommands: [\"sentinel-943-pattern *\"]\n",
        "        deny_args: [\"--sentinel-943-deny-arg\"]\n",
        "        timeout: 1m\n",
        "        output: 1MiB\n",
    );
    const SENSITIVE: &str =
        "schema_version: 1\nsensitive:\n  - \"/srv/sentinel-943-sensitive/**\"\n";
    const PERSON: &str = "sentinel-943-person";
    const LEFT_OUT: [&str; 8] = [
        "sentinel-943-rule",
        "sentinel-943-sensitive",
        "sentinel-943-cred",
        "sentinel-943-pattern",
        "sentinel-943-deny-arg",
        "sentinel-943-person",
        "sentinel-943-model",
        "sentinel-943-description",
    ];

    fn site_policy(rule: &str) -> String {
        let deny = "deny: [\"Read(/**/.env)\"]";
        assert!(LAUNCH_SITE_POLICY.contains(deny));
        LAUNCH_SITE_POLICY.replacen(
            deny,
            &format!("deny: [\"Read(/**/.env)\", \"Read(/**/.{rule})\"]"),
            1,
        )
    }

    fn tools_yaml(entry: &str) -> String {
        let homelab = include_str!("../../../packaging/common/tools-homelab.yaml");
        let classes = "credential_classes:\n";
        assert!(homelab.contains(classes));
        format!(
            "{}{entry}",
            homelab.replacen(classes, &format!("{classes}{SENTINEL_CLASS}"), 1)
        )
    }

    fn euid() -> u32 {
        maknae_io::effective_uid()
    }

    fn reload(pdp: &Pdp) {
        pdp.baseline().reload_from_file().unwrap();
    }

    fn write_bindings(dir: &Path, body: &str) {
        write_0640(
            &dir.join(maknae_config::BINDINGS_FILE),
            &format!("schema_version: 1\nbindings:\n{body}"),
        );
    }

    /// The HomeLab composition with a sentinel entry, a sentinel deny rule and a sentinel
    /// `sensitive.yaml` path.
    fn homelab(tag: &str) -> (DirGuard, Pdp) {
        let (g, pdp) = homelab_launch_composition(&format!("component-graph-{tag}"));
        write_0640(&g.0.join("authz.yaml"), &site_policy("sentinel-943-rule"));
        write_sensitive(&g.0, SENSITIVE);
        write_tools(&g.0, &tools_yaml(SENTINEL_ENTRY));
        reload(&pdp);
        let snap = pdp.baseline().snapshot();
        assert!(
            snap.tools().entry(SENTINEL).is_some(),
            "{:?}",
            snap.tools().disabled()
        );
        (g, pdp)
    }

    struct Config {
        sections: BaselineSections,
        providers: Option<ProviderAuthority>,
        forges: ForgeSet,
    }

    fn config(extra: &[(&str, &str)]) -> Config {
        let mut sections: BTreeMap<String, String> = minimal()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        for (k, v) in extra {
            sections.insert((*k).to_owned(), (*v).to_owned());
        }
        let sections: BaselineSections = sections.into_iter().collect();
        let v = validate(
            Document::from_baseline(&sections).unwrap(),
            Mode::Boot,
            Path::new("/etc/maknae"),
            &FakeEnv::with_bounds(),
        )
        .unwrap();
        Config {
            providers: crate::live::providers_of(&v),
            forges: v.boot.forges().clone(),
            sections,
        }
    }

    fn standard() -> Config {
        config(&[("providers", PROVIDERS), ("forges", FORGES)])
    }

    fn accepted<'a>(snap: &'a Snapshot, pdp: &Pdp, c: &'a Config) -> Accepted<'a> {
        Accepted {
            snapshot: snap,
            principal_uid: pdp.baseline().principal().uid,
            baseline: &c.sections,
            providers: c.providers.as_ref(),
            host: HOST,
        }
    }

    fn agent(id: &str) -> AgentId {
        AgentId::parse(id).unwrap()
    }

    fn built(component: &Component<'_>, a: &Accepted<'_>) -> ComponentGraph {
        decode(&build(component, a).unwrap()).unwrap()
    }

    fn offered(tools: &[Tool]) -> BTreeMap<&str, Vec<&str>> {
        tools
            .iter()
            .map(|t| {
                let programs = t.programs.iter().map(|p| p.name.as_str()).collect();
                (t.name.as_str(), programs)
            })
            .collect()
    }

    fn components<'a>(hobi: &'a AgentId, jin: &'a AgentId) -> [Component<'a>; 6] {
        [
            Component::Egress,
            Component::Proxy,
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
            Component::Helper(hobi),
            Component::Helper(jin),
        ]
    }

    #[test]
    fn each_component_gets_its_own_portion_and_no_other() {
        let (_g, pdp) = homelab("portion");
        let snap = pdp.baseline().snapshot();
        let c = standard();
        let a = accepted(&snap, &pdp, &c);
        let (hobi, jin) = (agent("hobi"), agent("jin"));

        let egress = built(&Component::Egress, &a);
        assert_eq!(
            egress.providers,
            vec![
                Provider {
                    name: "anthropic".into(),
                    endpoint: "https://api.sentinel-943.example/v1".into(),
                },
                Provider {
                    name: "openai".into(),
                    endpoint: "https://api.example.test/v1".into(),
                },
            ]
        );
        assert!(egress.tools.is_empty());
        let no_providers = Accepted {
            providers: None,
            ..accepted(&snap, &pdp, &c)
        };
        assert!(built(&Component::Egress, &no_providers)
            .providers
            .is_empty());

        let every: BTreeMap<&str, Vec<&str>> = snap
            .tools()
            .entries()
            .map(|e| {
                let programs = e.commands.keys().map(String::as_str).collect();
                (e.name.as_str(), programs)
            })
            .collect();
        assert!(every.len() > 2);
        for audience in [Audience::People, Audience::Agents] {
            let runner = built(&Component::Runner(audience), &a);
            assert!(runner.providers.is_empty());
            assert_eq!(offered(&runner.tools), every, "{audience:?}");
        }

        let helper = built(&Component::Helper(&hobi), &a);
        assert!(helper.providers.is_empty());
        assert_eq!(
            offered(&helper.tools),
            BTreeMap::from([
                ("github-issues-write", vec!["gh"]),
                ("github-post", vec!["gh"]),
                ("github-read", vec!["git"]),
                ("rust-scratch", vec!["cargo"]),
            ])
        );
        let jins = built(&Component::Helper(&jin), &a);
        assert!(
            !offered(&jins.tools).contains_key("rust-scratch"),
            "another agent's tool"
        );

        let proxy = built(&Component::Proxy, &a);
        assert!(proxy.providers.is_empty() && proxy.tools.is_empty());

        let names = [
            "maknae-egress",
            "maknae-proxy",
            "maknae-tool-run-people",
            "maknae-tool-run-agents",
            "maknae-helper-hobi",
            "maknae-helper-jin",
        ];
        for (component, name) in components(&hobi, &jin).iter().zip(names) {
            let graph = built(component, &a);
            assert_eq!(graph.component, name);
            assert_eq!(component.name(), name);
            assert_eq!(graph.host, HOST);
            assert_eq!(graph.policy, policy_version(&a));
        }
        assert_eq!(
            build(&Component::Helper(&agent("suga")), &a),
            Err(BuildError::NotEnrolled)
        );
    }

    #[test]
    fn a_contained_agents_helper_holds_no_tool() {
        let (g, pdp) = homelab("contained");
        let c = standard();
        let hobi = agent("hobi");
        let before = pdp.baseline().snapshot();
        assert!(
            !built(&Component::Helper(&hobi), &accepted(&before, &pdp, &c))
                .tools
                .is_empty()
        );
        write_bindings(&g.0, "  adversary: [{uid: 2001}]\n");
        reload(&pdp);
        let snap = pdp.baseline().snapshot();
        assert!(snap.contained(2001, euid()));
        assert_eq!(snap.agent_uid("hobi"), Some(2001));
        let helper = built(&Component::Helper(&hobi), &accepted(&snap, &pdp, &c));
        assert!(helper.tools.is_empty(), "{:?}", offered(&helper.tools));
    }

    const REQUEST_FIXED: [&str; 19] = [
        key::SHAPE,
        key::SHAPE_SHA384,
        key::GRAMMAR_SHA384,
        key::ARGV,
        key::STDIN_SHA384,
        key::FILES_PATH,
        key::FILES_SHA384,
        key::FORGE_BASE,
        key::FORGE_HEAD,
        key::WORKSPACE_ROOT,
        key::TASK,
        key::TASK_PARTITION,
        key::SUBJECT_UID,
        key::SINCE,
        key::IMAGE_CREDENTIAL_SOURCE,
        key::IMAGE_CREDENTIAL_DELIVERY,
        key::CREDENTIAL_SOURCE,
        key::CREDENTIAL_SERVER,
        key::CREDENTIAL_DELIVERY,
    ];

    fn limit_of(v: &AttrValue) -> Limit {
        match v {
            AttrValue::Str(s) => Limit::Text(s.clone()),
            AttrValue::Bool(b) => Limit::Flag(*b),
            AttrValue::Set(items) => Limit::Each(items.iter().cloned().collect()),
            AttrValue::List(items) => Limit::Each(items.clone()),
            AttrValue::Int(n) => panic!("no catalog limit is a number: {n}"),
        }
    }

    #[test]
    fn a_tools_limits_are_the_launchs_own_fixed_parameters() {
        let (_g, pdp) = homelab("limits");
        let snap = pdp.baseline().snapshot();
        let c = standard();
        let graph = built(
            &Component::Runner(Audience::Agents),
            &accepted(&snap, &pdp, &c),
        );
        let tools = snap.tools();
        let hobi = agent("hobi");
        let stamp = Stamp::Agent {
            agent: &hobi,
            task: None,
        };
        let none = Rendered {
            argv: Vec::new(),
            stdin: None,
            files: Vec::new(),
        };
        let mut left_out = BTreeSet::new();
        let mut compared = 0;
        for tool in &graph.tools {
            let entry = tools.entry(&tool.name).unwrap();
            for program in &tool.programs {
                let command = &entry.commands[&program.name];
                let call = match &command.form {
                    CommandForm::Positional(_) => LaunchCall::Positional { argv: &[] },
                    CommandForm::Open => LaunchCall::Open { argv: &[] },
                    CommandForm::Grammar {
                        shapes,
                        grammar_canonical,
                        ..
                    } => {
                        let (name, shape) = shapes.iter().next().unwrap();
                        LaunchCall::Shape {
                            name,
                            shape,
                            grammar_canonical,
                            rendered: none.clone(),
                        }
                    }
                };
                let launch = Launch {
                    entry,
                    program: &program.name,
                    command,
                    call,
                };
                let per_call = PerCall {
                    workspace_root: "/w".into(),
                    task: None,
                    subject_uid: 2001,
                    since: 0,
                    stamp: &stamp,
                    work: Work::Uncited,
                    server: None,
                    site: &c.forges,
                    class: None,
                    image_class: entry
                        .image
                        .as_ref()
                        .and_then(|i| i.credential.as_deref())
                        .and_then(|n| tools.class(n)),
                };
                let params = launch_obligation(&launch, &per_call).unwrap().params;
                let at = format!("{}/{}", tool.name, program.name);
                assert_eq!(params.str(key::ENTRY), Some(tool.name.as_str()), "{at}");
                assert_eq!(
                    params.str(key::PROGRAM),
                    Some(program.name.as_str()),
                    "{at}"
                );
                for k in program.limits.keys() {
                    assert!(
                        [key::MODE, key::TIMEOUT, key::OUTPUT].contains(&k.as_str()),
                        "{at}: {k} is the entry's"
                    );
                    assert!(!tool.limits.contains_key(k), "{at}: {k} is the program's");
                }
                let limits: Limits = tool
                    .limits
                    .iter()
                    .chain(&program.limits)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for k in limits.keys() {
                    assert!(params.get(k).is_some(), "{at}: {k} is no launch parameter");
                }
                for (k, v) in params.iter() {
                    if REQUEST_FIXED.contains(&k) || k == key::ENTRY || k == key::PROGRAM {
                        continue;
                    }
                    match limits.get(k) {
                        Some(limit) => assert_eq!(limit, &limit_of(v), "{at}: {k}"),
                        None => {
                            left_out.insert(k.to_owned());
                        }
                    }
                    compared += 1;
                }
            }
        }
        assert!(compared > 100, "{compared}");
        assert_eq!(
            left_out,
            BTreeSet::from(
                [
                    key::CREDENTIAL,
                    key::IMAGE_CREDENTIAL,
                    key::IMAGE_CREDENTIAL_SERVER
                ]
                .map(String::from)
            )
        );
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    #[test]
    fn a_graph_holds_no_rule_deny_list_credential_or_other_persons_rights() {
        let (g, pdp) = homelab("left-out");
        write_bindings(&g.0, &format!("  user: [{PERSON}]\n"));
        reload(&pdp);
        let snap = pdp.baseline().snapshot();
        let c = standard();
        let a = accepted(&snap, &pdp, &c);
        let (hobi, jin) = (agent("hobi"), agent("jin"));
        let runner = build(&Component::Runner(Audience::People), &a).unwrap();
        assert!(contains(&runner, SENTINEL) && contains(&runner, "sentinel-943.example"));
        let bound = resolved(
            &pdp,
            &format!("schema_version: 1\nbindings:\n  user: [{PERSON}]\n"),
            at_5001,
        );
        let mine = Component::Person(5001);
        let person = build(&mine, &accepted(&bound, &pdp, &c)).unwrap();
        assert!(contains(&person, "github-post"));
        let graphs = components(&hobi, &jin)
            .map(|component| (component.name(), build(&component, &a).unwrap()))
            .into_iter()
            .chain([(mine.name(), person)]);
        for (name, bytes) in graphs {
            for sentinel in LEFT_OUT {
                assert!(!contains(&bytes, sentinel), "{name}: {sentinel}");
            }
        }
    }

    fn at_5001(name: &str) -> Result<Option<u32>, i32> {
        Ok((name == PERSON).then_some(5001))
    }

    fn at_5002(name: &str) -> Result<Option<u32>, i32> {
        Ok((name == PERSON).then_some(5002))
    }

    const OTHER: &str = "sentinel-other-943";

    fn both(name: &str) -> Result<Option<u32>, i32> {
        Ok(match name {
            PERSON => Some(5001),
            OTHER => Some(5002),
            _ => None,
        })
    }

    fn both_swapped(name: &str) -> Result<Option<u32>, i32> {
        Ok(both(name)?.map(|uid| 10_003 - uid))
    }

    fn resolved(
        pdp: &Pdp,
        bindings: &str,
        lookup: fn(&str) -> Result<Option<u32>, i32>,
    ) -> Snapshot {
        let mut source = pdp.baseline().load_source().unwrap();
        source.set_lookup(lookup);
        compiled(
            &source
                .with_bindings(maknae_config::parse_bindings(bindings).unwrap())
                .unwrap(),
        )
    }

    fn compiled(source: &PolicySource) -> Snapshot {
        let label = "UNCLASSIFIED";
        let digests = source.section_digests(maknae_crypto::sha384);
        let set = maknae_graph::kernel::persisted_compiled_set(label);
        let persisted = maknae_graph::identity::build(
            &source.identity_layer(label, digests.get("bindings").copied()),
            None,
            None,
            &maknae_graph::control::ControlLayer::default(),
            &set,
            maknae_crypto::sha384(&set.canonical_bytes().unwrap()),
            1,
            maknae_graph::record::ProvenanceKind::Seed,
        )
        .unwrap();
        maknae_authz_basic::snapshot::compile(
            Arc::new(persisted),
            source,
            &maknae_authz_basic::compiled_set(label),
            &digests,
        )
        .unwrap()
    }

    const PEOPLE_POLICY: &str = concat!(
        "schema_version: 1\n",
        "permissions:\n",
        "  allow: [\"Read(/srv/**)\"]\n",
        "roles:\n",
        "  admin:\n",
        "    allow: [\"session.new\", \"tool.invoke\"]\n",
        "    permissions:\n",
        "      allow: [\"Tool(rust-build cargo build *)\"]\n",
        "  user:\n",
        "    allow: [\"session.new\", \"tool.invoke\"]\n",
        "    permissions:\n",
        "      allow: [\"Tool(github-post gh:pr.comment)\", \"Tool(github-issues-read gh:issue.*)\"]\n",
    );
    const CONTAINED_PERSON: &str = "sentinel-contained-943";

    fn three(name: &str) -> Result<Option<u32>, i32> {
        match name {
            CONTAINED_PERSON => Ok(Some(5004)),
            _ => both(name),
        }
    }

    #[test]
    fn a_persons_graph_holds_only_the_tools_that_persons_grants_reach() {
        let (g, pdp) = homelab("person");
        write_0640(&g.0.join("authz.yaml"), PEOPLE_POLICY);
        reload(&pdp);
        let snap = resolved(
            &pdp,
            &format!(
                "schema_version: 1\nbindings:\n  admin: [{PERSON}, {CONTAINED_PERSON}]\n  user: [{OTHER}]\n  adversary: [{{uid: 5004}}]\n"
            ),
            three,
        );
        let c = standard();
        let a = accepted(&snap, &pdp, &c);
        let hobi = agent("hobi");
        assert_eq!(
            offered(&built(&Component::Helper(&hobi), &a).tools),
            BTreeMap::from([
                ("github-issues-write", vec!["gh"]),
                ("github-post", vec!["gh"]),
                ("github-read", vec!["git"]),
                ("rust-scratch", vec!["cargo"]),
            ])
        );
        assert_eq!(
            offered(&built(&Component::Person(5002), &a).tools),
            BTreeMap::from([
                ("github-issues-read", vec!["gh"]),
                ("github-post", vec!["gh"])
            ])
        );

        let mine = built(&Component::Person(5001), &a);
        assert_eq!(mine.component, "person-5001");
        assert_eq!(Component::Person(5001).name(), "person-5001");
        assert_eq!(mine.host, HOST);
        assert_eq!(mine.policy, policy_version(&a));
        assert!(mine.providers.is_empty());
        assert_eq!(
            offered(&mine.tools),
            BTreeMap::from([("rust-build", vec!["cargo"])])
        );

        assert!(snap.no_role(5003, a.principal_uid));
        assert!(snap.contained(5004, a.principal_uid));
        for uid in [5003, 5004] {
            let graph = built(&Component::Person(uid), &a);
            assert_eq!(graph.component, format!("person-{uid}"));
            assert!(graph.tools.is_empty(), "{uid}: {:?}", offered(&graph.tools));
        }
    }

    #[test]
    fn each_policy_input_changes_the_version() {
        let (g, pdp) = homelab("inputs");
        let c = standard();
        let version = |pdp: &Pdp, c: &Config| {
            let snap = pdp.baseline().snapshot();
            policy_version(&accepted(&snap, pdp, c))
        };
        let mut seen = vec![version(&pdp, &c)];
        let mut changed = |what: &str, now: [u8; 48]| {
            assert!(!seen.contains(&now), "{what} kept a version");
            seen.push(now);
        };

        write_0640(
            &g.0.join("authz.yaml"),
            &site_policy("sentinel-943-other-rule"),
        );
        reload(&pdp);
        changed("an authz.yaml rule", version(&pdp, &c));
        write_tools(
            &g.0,
            &tools_yaml(
                &SENTINEL_ENTRY.replace("[sentinel-943.example,", "[sentinel-943.example.net,"),
            ),
        );
        reload(&pdp);
        changed("a tools.yaml site", version(&pdp, &c));
        write_sensitive(&g.0, &format!("{SENSITIVE}  - \"/srv/other-943/**\"\n"));
        reload(&pdp);
        changed("a sensitive.yaml path", version(&pdp, &c));
        write_agent_policy(
            &g.0,
            "hobi",
            &LAUNCH_HOBI_POLICY.replacen("\"Read(~/**)\"", "\"Read(~/notes/**)\"", 1),
        );
        reload(&pdp);
        changed("an agent's policy.yaml", version(&pdp, &c));
        write_bindings(&g.0, "  user: [root]\n");
        reload(&pdp);
        changed("a role assignment", version(&pdp, &c));
        write_bindings(&g.0, "  adversary: [root]\n");
        reload(&pdp);
        assert!(pdp.baseline().snapshot().contained(0, euid()));
        changed("a containment", version(&pdp, &c));
        let other = config(&[("providers", PROVIDERS)]);
        changed("a baseline section", version(&pdp, &other));

        let named = format!("schema_version: 1\nbindings:\n  user: [{PERSON}]\n");
        let (first, second) = (
            resolved(&pdp, &named, at_5001),
            resolved(&pdp, &named, at_5002),
        );
        assert_eq!(
            first.policy_sha384(maknae_crypto::sha384),
            second.policy_sha384(maknae_crypto::sha384)
        );
        changed(
            "a bound name at one uid",
            policy_version(&accepted(&first, &pdp, &c)),
        );
        changed(
            "the same name at another",
            policy_version(&accepted(&second, &pdp, &c)),
        );

        let before = pdp.baseline().snapshot();
        write_agent(&g.0, "hobi", "jin-svc", 2002, "user");
        write_agent(&g.0, "jin", "hobi-svc", 2001, "user");
        reload(&pdp);
        let after = pdp.baseline().snapshot();
        assert_eq!(after.agent_uid("hobi"), Some(2002));
        assert_eq!(
            before.policy_sha384(maknae_crypto::sha384),
            after.policy_sha384(maknae_crypto::sha384)
        );
        changed("two agents' accounts swapped", version(&pdp, &c));

        write_0640(
            &g.0.join("authz.yaml"),
            &format!(
                "{}subjects:\n  {PERSON}:\n    permissions:\n      deny: [\"Read(/a/**)\"]\n  {OTHER}:\n    permissions:\n      deny: [\"Read(/b/**)\"]\n",
                site_policy("sentinel-943-other-rule")
            ),
        );
        reload(&pdp);
        let bound = format!("schema_version: 1\nbindings:\n  user: [{PERSON}, {OTHER}]\n");
        let (first, second) = (
            resolved(&pdp, &bound, both),
            resolved(&pdp, &bound, both_swapped),
        );
        assert_eq!(
            first.policy_sha384(maknae_crypto::sha384),
            second.policy_sha384(maknae_crypto::sha384)
        );
        changed(
            "two people's own permissions",
            policy_version(&accepted(&first, &pdp, &c)),
        );
        changed(
            "the same permissions with the two uids swapped",
            policy_version(&accepted(&second, &pdp, &c)),
        );

        write_0640(
            &g.0.join("authz.yaml"),
            &site_policy("sentinel-943-other-rule"),
        );
        write_agent_policy(
            &g.0,
            "hobi",
            &format!("{LAUNCH_HOBI_POLICY}taskers: [{PERSON}]\n"),
        );
        reload(&pdp);
        let (first, second) = (
            resolved(&pdp, &bound, both),
            resolved(&pdp, &bound, both_swapped),
        );
        changed(
            "an agent's tasker",
            policy_version(&accepted(&first, &pdp, &c)),
        );
        changed(
            "the same tasker at another uid",
            policy_version(&accepted(&second, &pdp, &c)),
        );
    }

    #[test]
    fn a_stop_and_a_restart_keep_the_version() {
        let (_g, pdp) = homelab("stop");
        let (hobi, jin) = (agent("hobi"), agent("jin"));
        let c = standard();
        let snap = pdp.baseline().snapshot();
        let kept = policy_version(&accepted(&snap, &pdp, &c));

        let mut stored = maknae_graph::identity::extract(snap.persisted()).unwrap();
        stored.control.person_stops.insert(
            4242,
            maknae_graph::control::PersonStop {
                through: 1,
                retire_at: 2,
                owed: BTreeSet::new(),
            },
        );
        let stopped = maknae_graph::identity::build(
            &stored.layer,
            stored.baseline.as_ref(),
            stored.sync.as_ref(),
            &stored.control,
            &maknae_graph::kernel::persisted_compiled_set(&stored.layer.label),
            stored.vocabulary_sha384.unwrap(),
            snap.revision() + 1,
            maknae_graph::record::ProvenanceKind::Kernel,
        )
        .unwrap();
        let source = pdp.baseline().load_source().unwrap();
        let stopped = maknae_authz_basic::snapshot::compile(
            Arc::new(stopped),
            &source,
            &maknae_authz_basic::compiled_set(&stored.layer.label),
            &source.section_digests(maknae_crypto::sha384),
        )
        .unwrap();
        assert_ne!(stopped.revision(), snap.revision());
        assert_eq!(policy_version(&accepted(&stopped, &pdp, &c)), kept);

        let (_h, restarted) = homelab("restart");
        let again = restarted.baseline().snapshot();
        assert_eq!(policy_version(&accepted(&again, &restarted, &c)), kept);
        for component in components(&hobi, &jin) {
            assert_eq!(
                build(&component, &accepted(&snap, &pdp, &c)),
                build(&component, &accepted(&again, &restarted, &c)),
                "{}",
                component.name()
            );
        }
    }

    #[test]
    fn what_maknaed_builds_and_signs_a_component_checks() {
        use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
        let key = maknae_crypto::plane_key::PlaneKey::MlDsa87;
        let ca = TestCa::new(key);
        let (_g, pdp) = homelab("signed");
        let snap = pdp.baseline().snapshot();
        let c = standard();
        let a = Accepted {
            host: TRUST_DOMAIN,
            ..accepted(&snap, &pdp, &c)
        };
        let signed = maknae_vault::graph_sig::sign_graph(
            &ca.kernel(key, None),
            build(&Component::Egress, &a).unwrap(),
        )
        .unwrap();
        let checked = maknae_vault::graph_sig::check_graph(
            &ca.trust(),
            TRUST_DOMAIN,
            "maknae-egress",
            &signed,
            maknae_io::now_since_epoch().unwrap(),
        )
        .unwrap();
        let names: Vec<&str> = checked.providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["anthropic", "openai"]);
        assert_eq!(checked.policy, policy_version(&a));
    }

    #[test]
    fn a_policy_too_large_for_one_graph_is_a_clear_error_when_built() {
        let (_g, pdp) = homelab("too-large");
        let snap = pdp.baseline().snapshot();
        let endpoint = format!("https://api.example.test/{}", "a".repeat(MAX_BYTES));
        assert!(maknae_config::endpoint_is_acceptable(&endpoint));
        let providers = format!(r#"[{{"endpoint":"{endpoint}","models":["m"],"name":"openai"}}]"#);
        let c = config(&[("providers", &providers)]);
        let a = accepted(&snap, &pdp, &c);
        match build(&Component::Egress, &a) {
            Err(BuildError::Graph(ComponentError::TooLarge { bytes })) => {
                assert!(bytes > MAX_BYTES, "{bytes}");
            }
            other => panic!("{:?}", other.map(|b| b.len())),
        }
        let err = build(&Component::Egress, &a).unwrap_err().to_string();
        assert!(err.contains(&MAX_BYTES.to_string()), "{err}");
        assert!(build(&Component::Proxy, &a).is_ok());
    }
}
