//! The tool-call decision (#674 PR 3a, spec §5.6): one pinned snapshot renders the call,
//! decides `tool.invoke`, mounts the workspace and assembles `tool.launch`.

use std::collections::BTreeSet;

use maknae_config::{
    check_open_argv, Bound, CallRefusal, CommandForm, ForgeSet, Rendered, Shape,
    ToolWorkspaceAccess, ToolsCatalog,
};
use maknae_proto::{effective_reach, Binding, BindingReach, GitBinding, SideReach};
use maknae_security::{
    combine, decode_git_bound, encode_git_bound, finalize, Action, AttrValue, Attributes, Context,
    Decision, GitBoundValues, Obligation, Request, Resource, Verdict, RESOURCE_BINDING_KINDS,
    RESOURCE_REACH_GIT_BASE, RESOURCE_REACH_GIT_HEAD, RESOURCE_TOOL_ARGV, RESOURCE_TOOL_BINDING,
    RESOURCE_TOOL_CLASS, RESOURCE_TOOL_ENTRY, RESOURCE_TOOL_FILES_SHA384, RESOURCE_TOOL_FORGE_BASE,
    RESOURCE_TOOL_FORGE_HEAD, RESOURCE_TOOL_LABELS, RESOURCE_TOOL_MODE, RESOURCE_TOOL_PROGRAM,
    RESOURCE_TOOL_SHAPE, RESOURCE_TOOL_STDIN_SHA384, TOOL_MODE_OPEN, TOOL_MODE_POSITIONAL,
    TOOL_MODE_SHAPE,
};

use crate::handler::{
    discharge_for_tool_call, discharge_plan, lane_context, stamp_conversation, stamp_subject,
    stamp_work_bindings, Stamp, TaskStamp, UnhonorableObligation,
};
use crate::reach::WorkBound;
use crate::task::CitedTask;
use crate::tool_invoke::SlotText;
use crate::tool_launch::{
    launch_obligation, ops, sha384_hex, Launch, LaunchCall, PerCall, Unlaunchable,
};
use crate::workspace::{
    Citation, MountDecision, MountMode, PinnedPolicy, SubjectFacts, MASK, PATTERNS,
};
use crate::ConversationRecord;

const ACTION_TOOL_INVOKE: &str = "tool.invoke";

pub(crate) struct ToolCallRequest {
    pub(crate) entry: String,
    pub(crate) program: String,
    pub(crate) binding: Option<usize>,
    pub(crate) call: CallInput,
}

pub(crate) enum CallInput {
    Shape {
        shape: String,
        slots: SlotText,
    },
    Open {
        argv: maknae_io::Zeroizing<Vec<String>>,
    },
}

/// `audit` reaches the trail only; every refusal is answered the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ToolCallDecision {
    Refused {
        audit: String,
        cited: Citation,
    },
    /// `cited` is the rule that permitted `tool.invoke`, `mount_cited` the workspace mount's,
    /// and `audited` whether the permit's `audit` obligation was honoured.
    Permitted {
        obligations: Vec<Obligation>,
        cited: Citation,
        mount_cited: Option<Box<Citation>>,
        audited: bool,
    },
}

pub(crate) const UNEVALUATED: &str = "tool: the decision could not be evaluated";
const UNSTAMPED: &str = "tool: the call's bindings could not be stamped";

fn malformed(why: &str) -> ToolCallDecision {
    denied(
        format!("tool: malformed request: {why}"),
        Citation::default(),
    )
}

fn denied(reason: impl Into<String>, cited: Citation) -> ToolCallDecision {
    ToolCallDecision::Refused {
        audit: reason.into(),
        cited,
    }
}

fn call_refusal(refusal: &CallRefusal) -> ToolCallDecision {
    malformed(&match refusal {
        CallRefusal::MissingSlot(slot) => format!("slot {slot}: missing"),
        CallRefusal::UnexpectedSlot => "a slot the shape does not declare".to_string(),
        CallRefusal::Invariant { slot, rule } => format!("slot {slot}: {rule}"),
        CallRefusal::Constraint { slot } => format!("slot {slot}: constraint"),
        CallRefusal::UnresolvedBound(key) => format!("bound {key}: unresolved"),
        CallRefusal::BadBound(key) => format!("bound {key}: refused"),
        CallRefusal::OpenToken { index, rule } => format!("argv token {index}: {rule}"),
        CallRefusal::OpenTooMany => "argv: too many tokens".to_string(),
    })
}

fn assemble_launch(
    launch: &Launch,
    per_call: &PerCall,
    cited: &Citation,
) -> Result<Obligation, ToolCallDecision> {
    launch_obligation(launch, per_call).map_err(|why| match why {
        Unlaunchable::NoImage => denied(
            "tool: the call cannot be launched: the entry has no image",
            cited.clone(),
        ),
        Unlaunchable::Refused(audit) => denied(audit, cited.clone()),
    })
}

/// The work a call is decided on: nothing, an agent's cited task, or a person's own
/// conversation.
#[derive(Clone, Copy)]
pub(crate) enum Work<'a> {
    Uncited,
    Task(&'a CitedTask),
    Conversation(&'a ConversationRecord),
}

impl<'a> Work<'a> {
    pub(crate) fn of(
        cited: Option<&'a CitedTask>,
        rec: Option<&'a ConversationRecord>,
        uid: u32,
        stamp: &Stamp<'_>,
    ) -> Self {
        match (cited, rec.filter(|rec| rec.owner == uid), stamp) {
            (Some(task), _, _) => Work::Task(task),
            (None, Some(rec), Stamp::Client) => Work::Conversation(rec),
            (None, _, _) => Work::Uncited,
        }
    }

    pub(crate) fn binding_kinds(self) -> BTreeSet<String> {
        crate::handler::binding_kinds(&self.bound())
    }

    fn bound(self) -> WorkBound<'a> {
        match self {
            Work::Uncited => WorkBound {
                bindings: Vec::new(),
                reach: None,
            },
            Work::Task(cited) => cited.bound(),
            Work::Conversation(rec) => WorkBound::of_conversation(rec),
        }
    }

    fn task(self) -> Option<&'a CitedTask> {
        match self {
            Work::Task(cited) => Some(cited),
            Work::Uncited | Work::Conversation(_) => None,
        }
    }
}

/// The stamp's task must be the cited task; a conversation is a person's alone.
fn task_agrees(stamp: &Stamp<'_>, work: Work<'_>) -> bool {
    match (stamp, work) {
        (Stamp::Client, Work::Uncited | Work::Conversation(_))
        | (Stamp::Agent { task: None, .. }, Work::Uncited) => true,
        (
            Stamp::Agent {
                task: Some(task), ..
            },
            Work::Task(cited),
        ) => **task == TaskStamp::of(cited),
        (Stamp::Client, Work::Task(_))
        | (Stamp::Agent { task: None, .. }, Work::Task(_))
        | (Stamp::Agent { task: Some(_), .. }, Work::Uncited)
        | (Stamp::Agent { .. }, Work::Conversation(_)) => false,
    }
}

struct Selected<'a> {
    index: i64,
    git: &'a GitBinding,
    reach: SelectedReach<'a>,
}

enum SelectedReach<'a> {
    NotATask,
    Task(Option<&'a BindingReach>),
}

fn select<'a>(
    bound: &WorkBound<'a>,
    index: Option<usize>,
) -> Result<Option<Selected<'a>>, ToolCallDecision> {
    let count = bound.bindings.len();
    let index = match (index, count) {
        (Some(i), _) if i < count => i,
        (Some(_), _) => return Err(malformed("binding: out of range")),
        (None, 0) => return Ok(None),
        (None, 1) => 0,
        (None, _) => {
            return Err(malformed(&format!(
                "the work has {count} bindings; the call must select one"
            )))
        }
    };
    let Binding::Git(git) = bound.bindings[index];
    Ok(Some(Selected {
        index: i64::try_from(index).map_err(|_| malformed("binding index"))?,
        git,
        reach: match &bound.reach {
            None => SelectedReach::NotATask,
            Some(r) => SelectedReach::Task(r.get(index).copied()),
        },
    }))
}

fn stamp_reach(resource: &mut Attributes, reach: Option<&BindingReach>) {
    let side = reach.map_or(SideReach::EMPTY, effective_reach);
    resource.insert(RESOURCE_REACH_GIT_BASE, ops(side.base()));
    resource.insert(RESOURCE_REACH_GIT_HEAD, ops(side.head()));
}

/// Stamps the work's binding kinds and the selected binding's values alone, and returns the
/// bound values the PDP decodes from it.
fn stamp_selected(
    resource: &mut Attributes,
    work: &WorkBound<'_>,
    selected: Option<&Selected<'_>>,
) -> Result<Bound, ToolCallDecision> {
    let mut bound = Bound::empty();
    if let Some(s) = selected {
        let values = GitBoundValues {
            server: s.git.server.clone(),
            base: s.git.base.clone(),
            head: s.git.head.clone(),
            change: s.git.change,
        };
        for (key, list) in encode_git_bound(std::slice::from_ref(&values)) {
            resource.insert(key, list);
        }
        resource.insert(RESOURCE_TOOL_BINDING, AttrValue::Int(s.index));
        if let SelectedReach::Task(reach) = s.reach {
            stamp_reach(resource, reach);
        }
        let decoded = decode_git_bound(resource).map_err(|_| malformed("binding values"))?;
        for (key, value) in decoded.iter().flatten() {
            bound.insert(key, value);
        }
    }
    resource.insert(
        RESOURCE_BINDING_KINDS,
        AttrValue::Set(crate::handler::binding_kinds(work)),
    );
    Ok(bound)
}

fn stamp_shape(resource: &mut Attributes, name: &str, shape: &Shape, rendered: &Rendered) {
    resource.insert(RESOURCE_TOOL_MODE, AttrValue::Str(TOOL_MODE_SHAPE.into()));
    resource.insert(RESOURCE_TOOL_SHAPE, AttrValue::Str(name.into()));
    resource.insert(
        RESOURCE_TOOL_CLASS,
        AttrValue::Str(shape.class.as_str().into()),
    );
    resource.insert(RESOURCE_TOOL_ARGV, AttrValue::List(rendered.argv.clone()));
    if let Some(stdin) = &rendered.stdin {
        resource.insert(
            RESOURCE_TOOL_STDIN_SHA384,
            AttrValue::Str(sha384_hex(stdin)),
        );
    }
    if !rendered.files.is_empty() {
        resource.insert(
            RESOURCE_TOOL_FILES_SHA384,
            AttrValue::List(
                rendered
                    .files
                    .iter()
                    .map(|f| sha384_hex(&f.content))
                    .collect(),
            ),
        );
    }
    resource.insert(RESOURCE_TOOL_FORGE_BASE, ops(shape.forge.base));
    resource.insert(RESOURCE_TOOL_FORGE_HEAD, ops(shape.forge.head));
}

fn stamp_argv(resource: &mut Attributes, mode: &str, argv: &[String], bound: &WorkBound<'_>) {
    resource.insert(RESOURCE_TOOL_MODE, AttrValue::Str(mode.into()));
    resource.insert(RESOURCE_TOOL_ARGV, AttrValue::List(argv.to_vec()));
    stamp_every_binding(resource, bound);
}

/// Open and positional calls carry every binding, and reach only when a task has exactly one.
fn stamp_every_binding(resource: &mut Attributes, bound: &WorkBound<'_>) {
    stamp_work_bindings(resource, bound);
    if let ([_], Some(reach)) = (bound.bindings.as_slice(), &bound.reach) {
        stamp_reach(resource, reach.first().copied());
    }
}

/// The binding facts a call of `mode` on `work` is decided on, stamped as a fresh call stamps
/// them, a shape call's from the binding it selected; the audit reason when they cannot be.
pub(crate) fn stamp_bindings(
    resource: &mut Attributes,
    stamp: &Stamp<'_>,
    work: Work<'_>,
    mode: &str,
    binding: Option<usize>,
) -> Result<(), String> {
    let refused = |decision: ToolCallDecision| match decision {
        ToolCallDecision::Refused { audit, .. } => audit,
        ToolCallDecision::Permitted { .. } => UNSTAMPED.to_owned(),
    };
    if !task_agrees(stamp, work) {
        return Err(refused(malformed(
            "the cited task is not the subject's task",
        )));
    }
    let bound = work.bound();
    match mode {
        TOOL_MODE_SHAPE => {
            let selected = select(&bound, binding).map_err(refused)?;
            stamp_selected(resource, &bound, selected.as_ref()).map_err(refused)?;
        }
        TOOL_MODE_OPEN | TOOL_MODE_POSITIONAL => stamp_every_binding(resource, &bound),
        _ => return Err(refused(malformed("tool mode"))),
    }
    Ok(())
}

fn only_server<'a>(bound: &WorkBound<'a>) -> Option<&'a str> {
    match bound.bindings.as_slice() {
        [Binding::Git(git)] => Some(git.server.as_str()),
        _ => None,
    }
}

/// Renders or checks the call against the pinned catalog and stamps its resource facts.
fn resolve<'a>(
    tools: &'a ToolsCatalog,
    work: Work<'a>,
    req: &'a ToolCallRequest,
    resource: &mut Attributes,
) -> Result<(Launch<'a>, Option<&'a str>), ToolCallDecision> {
    let (name, program) = (&req.entry, &req.program);
    let entry = tools
        .entry(name)
        .ok_or_else(|| denied("tool: unknown or disabled entry", Citation::default()))?;
    let command = entry
        .commands
        .get(program)
        .ok_or_else(|| denied("tool: program not in the entry", Citation::default()))?;
    let bound = work.bound();
    let wrong = |call: &str| {
        denied(
            format!("tool: {name}/{program} does not take {call}"),
            Citation::default(),
        )
    };
    let (call, server) = match (&command.form, &req.call) {
        (
            CommandForm::Grammar {
                shapes,
                grammar_canonical,
                ..
            },
            CallInput::Shape { shape, slots },
        ) => {
            let template = shapes.get(shape).ok_or_else(|| {
                denied(
                    format!("tool: shape not enabled for {name}/{program}"),
                    Citation::default(),
                )
            })?;
            let selected = select(&bound, req.binding)?;
            let server = selected.as_ref().map(|s| s.git.server.as_str());
            let values = stamp_selected(resource, &bound, selected.as_ref())?;
            let rendered = template
                .render(&slots.0, &values)
                .map_err(|r| call_refusal(&r))?;
            stamp_shape(resource, shape, template, &rendered);
            (
                LaunchCall::Shape {
                    name: shape,
                    shape: template,
                    grammar_canonical,
                    rendered,
                },
                server,
            )
        }
        (CommandForm::Open, CallInput::Open { argv }) => {
            if req.binding.is_some() {
                return Err(malformed("an open call selects no binding"));
            }
            check_open_argv(argv).map_err(|r| call_refusal(&r))?;
            stamp_argv(resource, TOOL_MODE_OPEN, argv, &bound);
            (LaunchCall::Open { argv }, only_server(&bound))
        }
        (CommandForm::Positional(_), CallInput::Open { argv }) => {
            if req.binding.is_some() {
                return Err(malformed("a positional call selects no binding"));
            }
            check_open_argv(argv).map_err(|r| call_refusal(&r))?;
            stamp_argv(resource, TOOL_MODE_POSITIONAL, argv, &bound);
            (LaunchCall::Positional { argv }, only_server(&bound))
        }
        (CommandForm::Grammar { .. }, CallInput::Open { .. }) => return Err(wrong("an open call")),
        (CommandForm::Open | CommandForm::Positional(_), CallInput::Shape { .. }) => {
            return Err(wrong("a shape call"))
        }
    };
    Ok((
        Launch {
            entry,
            program,
            command,
            call,
        },
        server,
    ))
}

fn decide_pinned(
    pinned: &dyn PinnedPolicy,
    subject: &SubjectFacts<'_>,
    work: Work<'_>,
    req: &ToolCallRequest,
    workspace: Result<&str, &str>,
    site: &ForgeSet,
) -> Result<ToolCallDecision, ToolCallDecision> {
    let mut resource = Attributes::new();
    stamp_conversation(&mut resource, subject.conversation);
    resource.insert(RESOURCE_TOOL_ENTRY, AttrValue::Str(req.entry.clone()));
    resource.insert(RESOURCE_TOOL_PROGRAM, AttrValue::Str(req.program.clone()));
    resource.insert(RESOURCE_TOOL_LABELS, AttrValue::Set(BTreeSet::new()));
    let (launch, server) = resolve(pinned.tools(), work, req, &mut resource)?;
    let request = Request {
        subject: stamp_subject(subject.uid, subject.home, subject.stamp),
        resource: Resource(resource),
        action: Action(ACTION_TOOL_INVOKE.into()),
        context: Context(lane_context(subject.lane)),
    };
    let decided = pinned.decide(&request);
    let cited_rule = Citation {
        role: decided.role,
        rule: decided.rule,
    };
    let permit = match decided.verdict {
        Verdict::Indeterminate => return Err(denied(UNEVALUATED, cited_rule)),
        v @ (Verdict::Permit { .. } | Verdict::Deny { .. } | Verdict::NotApplicable { .. }) => {
            match finalize(combine(vec![v])) {
                Decision::Permit { obligations } => obligations,
                Decision::Deny { reason } => return Err(denied(reason, cited_rule)),
            }
        }
    };
    discharge_plan(&permit).map_err(|UnhonorableObligation(id)| {
        denied(
            format!("tool: an obligation the call cannot honor: {id}"),
            cited_rule.clone(),
        )
    })?;
    let mode = match launch.entry.workspace {
        ToolWorkspaceAccess::Rw => Some(MountMode::ReadWrite),
        ToolWorkspaceAccess::Ro => Some(MountMode::ReadOnly),
        ToolWorkspaceAccess::None => None,
    };
    let (workspace_root, mounted) = match mode {
        None => ("", None),
        Some(mode) => {
            let root = workspace.map_err(|why| denied(why, cited_rule.clone()))?;
            (root, Some(pinned.mount(subject, root, mode)))
        }
    };
    let (mask, mount_cited) = match mounted {
        None => (None, None),
        Some(MountDecision::Refused { audit, cited }) => {
            return Err(ToolCallDecision::Refused { audit, cited })
        }
        Some(MountDecision::Permitted { masks, cited }) => {
            let mut params = Attributes::new();
            params.insert(PATTERNS, AttrValue::List(masks));
            (
                Some(Obligation {
                    id: MASK.into(),
                    params,
                }),
                Some(Box::new(cited)),
            )
        }
    };
    let per_call = PerCall {
        workspace_root: workspace_root.to_owned(),
        task: work.task().map(|c| c.signed.task.task_id.to_string()),
        subject_uid: subject.uid,
        since: subject.since,
        stamp: subject.stamp,
        work,
        server,
        site,
        class: launch
            .entry
            .credential
            .as_deref()
            .and_then(|name| pinned.tools().class(name)),
        image_class: launch
            .entry
            .image
            .as_ref()
            .and_then(|i| i.credential.as_deref())
            .and_then(|name| pinned.tools().class(name)),
    };
    let launch = assemble_launch(&launch, &per_call, &cited_rule)?;
    let all: Vec<Obligation> = permit.into_iter().chain(mask).chain([launch]).collect();
    let discharged = discharge_for_tool_call(&all).map_err(|UnhonorableObligation(id)| {
        denied(
            format!("tool: an obligation the call cannot honor: {id}"),
            cited_rule.clone(),
        )
    })?;
    Ok(ToolCallDecision::Permitted {
        obligations: discharged.forward,
        cited: cited_rule,
        mount_cited,
        audited: discharged.audited,
    })
}

/// Lookup, rendering, the `tool.invoke` decision, the mount and `tool.launch`, all on
/// `pinned`; a slot or argv refusal never reaches the PDP. `subject.stamp`'s task must be
/// `work`, or the call is refused as malformed. `workspace` is the mount root, or the
/// audit reason a mounting entry is refused with; an entry that mounts nothing ignores it.
pub(crate) fn decide_tool_call(
    pinned: &dyn PinnedPolicy,
    subject: &SubjectFacts<'_>,
    work: Work<'_>,
    req: &ToolCallRequest,
    workspace: Result<&str, &str>,
    site: &ForgeSet,
) -> ToolCallDecision {
    if !task_agrees(subject.stamp, work) {
        return malformed("the cited task is not the subject's task");
    }
    match decide_pinned(pinned, subject, work, req, workspace, site) {
        Ok(decision) | Err(decision) => decision,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::composition::Composition;
    use crate::handler::{Stamp, TaskStamp};
    use crate::test_fixtures::{
        cited_task, fixture, link_grammar, write_0640, write_grammar, write_sensitive,
        write_tools_dropin, DirGuard, VENDOR_DIR,
    };
    use crate::workspace::{DecidesPinned, MountDecision, MountMode, PinnedPolicy};
    use maknae_authz_basic::snapshot::Snapshot;
    use maknae_authz_basic::HermeticAuthorizer;
    use maknae_proto::{
        AgentReach, Binding, BindingReach, ForgeOp, GitBinding, GitReach, SideReach, TaskerBasis,
    };
    use maknae_security::{AttrValue, Decided, Lane, Request, Verdict};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const HOME: &str = "/home/alice";
    const ROOT: &str = "/srv/work/x";
    const AGENT_UID: u32 = 2001;
    const AGENT_HOME: &str = "/var/lib/maknae-agents/hobi";
    const AGENT_ROOT: &str = "/var/lib/maknae-agents/hobi/tasks/users/1000";
    const IMAGE: &str = "registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000";

    const GRAMMAR: &str = include_str!("testdata/tool_call_grammar.yaml");

    fn tools() -> String {
        let entry = |name: &str, extra: &str, command: &str| {
            format!("  {name}:\n    executes_workspace: false\n    image: {{ ref: \"{IMAGE}\" }}\n    output_to_model: redacted\n{extra}    commands:\n      {command}\n")
        };
        [
            "schema_version: 1\ncredential_classes:\n  forge-read:\n    kind: github-app-installation\n    source: minted-per-task\n    narrowing: provider\n    minting: trust-plane\n    app: sentinel-768-app\n    delivery: [env:GH_TOKEN]\ntools:\n".to_string(),
            entry(
                "forge-gh",
                "    network: { via: maknae-proxy, sites: [github.com] }\n    credential: forge-read\n    binds: { git: { resolver: git } }\n",
                "gh: { grammar: gh, shapes: [issue.list] }",
            ),
            entry(
                "gh",
                "    workspace: ro\n    binds: { git: { resolver: git } }\n",
                "gh: { grammar: gh, shapes: [issue.list, pr.comment, issue.note] }",
            ),
            entry("build", "    workspace: rw\n", "cargo: { open: true }"),
            entry("lint", "", "cargo: { open: true }"),
            entry("pos", "", "cargo: { subcommands: [\"build *\"] }"),
            entry(
                "sentinel-771-git",
                "",
                "git: { subcommands: [\"fetch *\"], timeout: 1m }",
            ),
        ]
        .concat()
    }

    fn policy(deny: &[&str]) -> String {
        let deny: Vec<String> = deny.iter().map(|d| format!("\"{d}\"")).collect();
        format!(
            "schema_version: 1\npermissions:\n  allow: [\"Read(/**)\", \"Write(/**)\", \"Tool(gh gh:*)\", \"Tool(build cargo build *)\", \"Tool(lint cargo build *)\", \"Tool(pos cargo build *)\", \"Tool(sentinel-771-git git fetch *)\", \"Tool(forge-gh gh:*)\"]\n  deny: [{}]\nroles:\n  admin:\n    allow: [\"tool.invoke\"]\n  user:\n    allow: [\"tool.invoke\"]\n",
            deny.join(", ")
        )
    }

    fn catalog() -> maknae_config::ToolsCatalog {
        let mut grammars = maknae_config::GrammarSet::empty();
        grammars.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse("gh", GRAMMAR).unwrap(),
        );
        maknae_config::ToolsCatalog::parse_with(&tools(), &grammars).unwrap()
    }

    const NO_SENSITIVE: &str = "schema_version: 1\nsensitive: []\n";

    fn pdp(deny: &[&str], sensitive: &str) -> (DirGuard, Composition<HermeticAuthorizer>) {
        use std::os::unix::fs::PermissionsExt;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tag = format!("tool-call-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let (g, basic) = fixture(&tag, &policy(deny), None);
        write_sensitive(&g.0, sensitive);
        let vendor = g.0.join(VENDOR_DIR);
        std::fs::create_dir(&vendor).unwrap();
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o755)).unwrap();
        write_0640(&vendor.join("gh.yaml"), GRAMMAR);
        std::fs::set_permissions(
            vendor.join("gh.yaml"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        link_grammar(&g.0, &vendor, "gh.yaml");
        write_tools_dropin(&g.0, "site.yaml", &tools());
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", AGENT_UID, "user");
        crate::test_fixtures::write_agent_policy(
            &g.0,
            "hobi",
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\", \"Tool(gh gh:*)\", \"Tool(build cargo build *)\", \"Tool(lint cargo build *)\", \"Tool(sentinel-771-git git fetch *)\", \"Tool(forge-gh gh:*)\"]\n",
        );
        basic.set_hosts(crate::test_fixtures::HOBI_HOSTS);
        basic.reload_from_file().unwrap();
        (g, Composition::with_us_baseline_ceiling(basic))
    }

    fn operator() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn decide_as<P: DecidesPinned>(
        a: &P,
        stamp: &Stamp<'_>,
        work: Work<'_>,
        req: ToolCallRequest,
        root: &str,
    ) -> ToolCallDecision {
        decide_on(a, stamp, work, req, root, &ForgeSet::empty())
    }

    fn decide_on<P: DecidesPinned>(
        a: &P,
        stamp: &Stamp<'_>,
        work: Work<'_>,
        req: ToolCallRequest,
        root: &str,
        site: &ForgeSet,
    ) -> ToolCallDecision {
        let (uid, home) = match stamp {
            Stamp::Client => (operator(), HOME),
            Stamp::Agent { .. } => (AGENT_UID, AGENT_HOME),
        };
        let subject = SubjectFacts {
            lane: Lane::Local,
            uid,
            since: 0,
            home: Some(Path::new(home)),
            conversation: None,
            personal: None,
            stamp,
        };
        a.with_pinned(|pinned| decide_tool_call(pinned, &subject, work, &req, Ok(root), site))
    }

    /// The operator with no task, or agent hobi stamped with the cited task.
    fn decide<P: DecidesPinned>(
        a: &P,
        cited: Option<&CitedTask>,
        req: ToolCallRequest,
        root: &str,
    ) -> ToolCallDecision {
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let task = cited.map(TaskStamp::of);
        let stamp = match &task {
            Some(task) => Stamp::Agent {
                agent: &hobi,
                task: Some(task),
            },
            None => Stamp::Client,
        };
        decide_as(
            a,
            &stamp,
            cited.map_or(Work::Uncited, Work::Task),
            req,
            root,
        )
    }

    fn shape(name: &str, slots: &[(&str, &str)], binding: Option<usize>) -> ToolCallRequest {
        ToolCallRequest {
            entry: "gh".into(),
            program: "gh".into(),
            binding,
            call: CallInput::Shape {
                shape: name.into(),
                slots: crate::tool_invoke::Wiped(
                    slots
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ),
            },
        }
    }

    fn open(entry: &str, argv: &[&str]) -> ToolCallRequest {
        ToolCallRequest {
            entry: entry.into(),
            program: "cargo".into(),
            binding: None,
            call: CallInput::Open {
                argv: maknae_io::Zeroizing::new(argv.iter().map(|a| a.to_string()).collect()),
            },
        }
    }

    fn git(base: &str, change: Option<u64>) -> Binding {
        Binding::Git(GitBinding {
            server: "github.com".into(),
            base: base.into(),
            head: None,
            change,
        })
    }

    fn observed(base: &[ForgeOp], head: &[ForgeOp]) -> BindingReach {
        let side = SideReach::new(
            base.iter().copied().collect(),
            head.iter().copied().collect(),
        )
        .unwrap();
        BindingReach::Git(GitReach {
            tasker: side,
            basis: TaskerBasis::Token,
            agent: AgentReach::Observed(side),
            why: None,
        })
    }

    fn with_reach(mut cited: CitedTask, reach: Vec<BindingReach>) -> CitedTask {
        let mut signed = (*cited.signed).clone();
        signed.task.reach = reach;
        cited.signed = Arc::new(signed);
        cited
    }

    fn obligations(d: ToolCallDecision) -> Vec<Obligation> {
        match d {
            ToolCallDecision::Permitted { obligations, .. } => obligations,
            ToolCallDecision::Refused { audit, .. } => panic!("refused: {audit}"),
        }
    }

    fn ids(obs: &[Obligation]) -> Vec<&str> {
        obs.iter().map(|o| o.id.as_str()).collect()
    }

    fn launch(obs: &[Obligation]) -> &maknae_security::Attributes {
        &obs.iter().find(|o| o.id == "tool.launch").unwrap().params
    }

    fn list(items: &[&str]) -> AttrValue {
        AttrValue::List(items.iter().map(|s| s.to_string()).collect())
    }

    fn set(items: &[&str]) -> AttrValue {
        AttrValue::Set(items.iter().map(|s| s.to_string()).collect())
    }

    fn mask(patterns: &[&str]) -> Obligation {
        let mut params = maknae_security::Attributes::new();
        params.insert("patterns", list(patterns));
        Obligation {
            id: "workspace.mask".into(),
            params,
        }
    }

    fn malformed(why: &str) -> ToolCallDecision {
        denied(&format!("tool: malformed request: {why}"))
    }

    fn conversation(bindings: Vec<Binding>) -> ConversationRecord {
        let id = maknae_proto::ConversationId::parse(&"c1".repeat(16)).unwrap();
        ConversationRecord {
            bindings,
            ..crate::conversation::record::opened(id, operator(), ROOT.into(), 1, "UNCLASSIFIED")
        }
    }

    fn uncited(d: ToolCallDecision) -> ToolCallDecision {
        match d {
            ToolCallDecision::Refused { audit, .. } => ToolCallDecision::Refused {
                audit,
                cited: Citation::default(),
            },
            permitted @ ToolCallDecision::Permitted { .. } => permitted,
        }
    }

    fn denied(audit: &str) -> ToolCallDecision {
        ToolCallDecision::Refused {
            audit: audit.into(),
            cited: Citation::default(),
        }
    }

    /// Records what reaches the PDP and the mount, and installs `reload` at the first lookup.
    struct Spy<'a> {
        inner: &'a Composition<HermeticAuthorizer>,
        requests: Mutex<Vec<Request>>,
        mounts: AtomicUsize,
        reload: Mutex<Option<Arc<Snapshot>>>,
    }

    impl<'a> Spy<'a> {
        fn on(inner: &'a Composition<HermeticAuthorizer>) -> Self {
            Spy {
                inner,
                requests: Mutex::default(),
                mounts: AtomicUsize::new(0),
                reload: Mutex::default(),
            }
        }

        fn decided(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }
    }

    struct SpyView<'a> {
        spy: &'a Spy<'a>,
        view: &'a dyn PinnedPolicy,
    }

    impl DecidesPinned for Spy<'_> {
        fn decide_all_pinned(
            &self,
            reqs: &[Request],
        ) -> (Vec<Decided>, Arc<maknae_config::SensitiveList>) {
            self.inner.decide_all_pinned(reqs)
        }

        fn with_pinned<R>(&self, f: impl FnOnce(&dyn PinnedPolicy) -> R) -> R {
            self.inner
                .with_pinned(|view| f(&SpyView { spy: self, view }))
        }
    }

    impl PinnedPolicy for SpyView<'_> {
        fn tools(&self) -> &maknae_config::ToolsCatalog {
            use maknae_authz_basic::Baseline;
            if let Some(next) = self.spy.reload.lock().unwrap().take() {
                self.spy.inner.baseline().install(next);
            }
            self.view.tools()
        }

        fn decide(&self, req: &Request) -> Decided {
            self.spy.requests.lock().unwrap().push(req.clone());
            self.view.decide(req)
        }

        fn mount(&self, subject: &SubjectFacts<'_>, root: &str, mode: MountMode) -> MountDecision {
            self.spy.mounts.fetch_add(1, Ordering::SeqCst);
            self.view.mount(subject, root, mode)
        }
    }

    struct Fixed {
        verdict: Verdict,
        tools: maknae_config::ToolsCatalog,
    }

    impl DecidesPinned for Fixed {
        fn decide_all_pinned(
            &self,
            reqs: &[Request],
        ) -> (Vec<Decided>, Arc<maknae_config::SensitiveList>) {
            let decided = Decided {
                verdict: self.verdict.clone(),
                role: Some("sentinel-674-role"),
                rule: None,
            };
            (
                vec![decided; reqs.len()],
                Arc::new(maknae_config::SensitiveList::empty()),
            )
        }

        fn with_pinned<R>(&self, f: impl FnOnce(&dyn PinnedPolicy) -> R) -> R {
            f(&crate::test_fixtures::Unpinned(self, &self.tools))
        }
    }

    fn fixed(verdict: Verdict) -> Fixed {
        Fixed {
            verdict,
            tools: catalog(),
        }
    }

    fn audit_only() -> Obligation {
        Obligation {
            id: "audit".into(),
            params: maknae_security::Attributes::new(),
        }
    }

    #[test]
    fn permitted_shape_call_returns_launch_and_mask() {
        let (_g, c) = pdp(&["Read(/**/.env)"], NO_SENSITIVE);
        let task = cited_task(vec![git("o/r", Some(7))]);
        let obs = obligations(decide(
            &c,
            Some(&task),
            shape("issue.list", &[("state", "open")], None),
            AGENT_ROOT,
        ));
        assert_eq!(ids(&obs), ["workspace.mask", "tool.launch"]);
        assert_eq!(obs[0], mask(&["/**/.env"]));
        let l = launch(&obs);
        assert_eq!(
            l.get("argv"),
            Some(&list(&["issue", "list", "-R", "o/r", "--state=open"]))
        );
        assert_eq!(l.str("mode"), Some("shape"));
        assert_eq!(l.str("shape"), Some("issue.list"));
        assert_eq!(l.str("entry"), Some("gh"));
        assert_eq!(l.str("workspace.root"), Some(AGENT_ROOT));
        assert_eq!(l.str("workspace.mode"), Some("ro"));
        assert_eq!(
            l.str("task"),
            Some(task.signed.task.task_id.to_string().as_str())
        );
        assert_eq!(
            l.get("subject.uid"),
            Some(&AttrValue::Int(i64::from(AGENT_UID)))
        );
    }

    #[test]
    fn a_reattach_is_decided_on_the_binding_its_shape_call_selected() {
        use maknae_security::Authorizer;
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![
            git("o/sentinel-874-first", None),
            git("o/sentinel-874-second", None),
        ]);
        let obs = obligations(decide(
            &c,
            Some(&task),
            shape("issue.list", &[("state", "open")], Some(1)),
            AGENT_ROOT,
        ));
        let signed = obs.iter().find(|o| o.id == "tool.launch").unwrap();
        let ob = crate::tool_launch::wire_obligation(signed);
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let stamped = TaskStamp::of(&task);
        let stamp = Stamp::Agent {
            agent: &hobi,
            task: Some(&stamped),
        };
        let reattach = |work, binding| {
            crate::launch_order::reattach_request(
                &ob,
                AGENT_UID,
                Some(Path::new(AGENT_HOME)),
                &stamp,
                Lane::Local,
                None,
                (work, binding),
            )
        };
        let decided = |binding| {
            let request = reattach(Work::Task(&task), binding).unwrap();
            finalize(combine(vec![c.decide_cited(&request).verdict]))
        };
        assert!(matches!(decided(Some(1)), Decision::Permit { .. }));
        assert!(
            matches!(&decided(Some(0)), Decision::Deny { reason } if reason.contains("template")),
            "{:?}",
            decided(Some(0))
        );
        let unselected = reattach(Work::Task(&task), None).unwrap_err();
        assert!(unselected.contains("must select one"), "{unselected}");
        let other = cited_task(vec![git("o/sentinel-874-first", None)]);
        let foreign = reattach(Work::Task(&other), Some(0)).unwrap_err();
        assert!(foreign.contains("not the subject's task"), "{foreign}");
        let mut modeless = ob.clone();
        modeless.params.remove("mode");
        let refused = crate::launch_order::reattach_request(
            &modeless,
            AGENT_UID,
            None,
            &stamp,
            Lane::Local,
            None,
            (Work::Task(&task), Some(1)),
        )
        .unwrap_err();
        assert!(refused.contains("tool mode"), "{refused}");
    }

    #[test]
    fn permitted_open_call_returns_launch() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let obs = obligations(decide(
            &c,
            None,
            open("build", &["build", "--release"]),
            ROOT,
        ));
        assert_eq!(ids(&obs), ["workspace.mask", "tool.launch"]);
        assert_eq!(obs[0], mask(&[]));
        let l = launch(&obs);
        assert_eq!(l.get("argv"), Some(&list(&["build", "--release"])));
        assert_eq!(l.str("mode"), Some("open"));
        assert_eq!(l.str("workspace.mode"), Some("rw"));
        assert_eq!(l.get("task"), None);
    }

    #[test]
    fn slot_refusal_never_reaches_the_pdp() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![git("o/r", Some(7))]);
        let cases = [
            (
                shape("issue.list", &[("state", "sentinel-674-value")], None),
                "slot state: constraint",
            ),
            (shape("issue.list", &[], None), "slot state: missing"),
            (
                shape(
                    "issue.list",
                    &[("state", "open"), ("sentinel-674-slot", "x")],
                    None,
                ),
                "a slot the shape does not declare",
            ),
            (
                shape("issue.note", &[("number", "-1"), ("body", "b")], None),
                "slot number: leading_dash",
            ),
            (
                open("build", &["build", "sentinel-674\0value"]),
                "argv token 1: nul",
            ),
            (open("build", &["x"; 65]), "argv: too many tokens"),
        ];
        for (req, why) in cases {
            let spy = Spy::on(&c);
            let got = decide(&spy, Some(&task), req, AGENT_ROOT);
            assert_eq!(got, malformed(why));
            assert!(spy.decided().is_empty(), "{why}");
            assert_eq!(spy.mounts.load(Ordering::SeqCst), 0, "{why}");
        }
    }

    #[test]
    fn unresolved_bound_without_cited_task_is_refused() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        assert_eq!(
            decide(
                &spy,
                None,
                shape("issue.list", &[("state", "open")], None),
                ROOT
            ),
            malformed("bound git.base: unresolved")
        );
        let task = cited_task(vec![git("o/r", None)]);
        assert_eq!(
            decide(
                &spy,
                Some(&task),
                shape("pr.comment", &[("body", "b")], None),
                AGENT_ROOT
            ),
            malformed("bound git.change: unresolved")
        );
        assert!(spy.decided().is_empty());
    }

    #[test]
    fn bound_values_come_from_the_cited_task_and_addendum() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let mut task = cited_task(vec![git("o/r", Some(7))]);
        let added = maknae_proto::TaskAddendum::new(
            task.signed.task.task_id,
            1,
            vec![git("o/added", Some(9))],
            vec![observed(&[ForgeOp::Read], &[])],
        )
        .unwrap();
        task.addendum = Some(Arc::new(maknae_proto::SignedAddendum {
            addendum: added,
            signature: task.signed.signature.clone(),
        }));
        for (index, change, base) in [(0, "7", "o/r"), (1, "9", "o/added")] {
            let obs = obligations(decide(
                &c,
                Some(&task),
                shape("pr.comment", &[("body", "b")], Some(index)),
                AGENT_ROOT,
            ));
            assert_eq!(
                launch(&obs).get("argv"),
                Some(&list(&[
                    "pr",
                    "comment",
                    change,
                    "-R",
                    base,
                    "--body-file",
                    "-"
                ]))
            );
        }
    }

    #[test]
    fn refused_mount_refuses_the_call() {
        let (_g, c) = pdp(&["Read(/srv/secret/**)"], NO_SENSITIVE);
        assert_eq!(
            uncited(decide(&c, None, open("build", &["build"]), "/srv/secret/x")),
            denied("denied by policy entry Read(/srv/secret/**)")
        );
    }

    #[test]
    fn entry_without_workspace_skips_the_mount() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let obs = obligations(decide(&spy, None, open("lint", &["build"]), HOME));
        assert_eq!(ids(&obs), ["tool.launch"]);
        assert_eq!(launch(&obs).str("workspace.mode"), Some("none"));
        assert_eq!(launch(&obs).get("workspace.root"), None);
        assert_eq!(spy.mounts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn host_sensitive_entry_under_the_root_is_masked() {
        let (_g, c) = pdp(
            &[],
            "schema_version: 1\nsensitive:\n  - \"/srv/work/x/sentinel-674/**\"\n  - \"/srv/other/**\"\n",
        );
        let obs = obligations(decide(&c, None, open("build", &["build"]), ROOT));
        assert_eq!(obs[0], mask(&["/srv/work/x/sentinel-674/**"]));
    }

    #[test]
    fn rw_mount_with_different_read_and_write_denies_is_permitted_with_one_mask() {
        let (_g, c) = pdp(&["Read(/**/.env)", "Write(/**/Cargo.lock)"], NO_SENSITIVE);
        let obs = obligations(decide(&c, None, open("build", &["build"]), ROOT));
        assert_eq!(ids(&obs), ["workspace.mask", "tool.launch"]);
        assert_eq!(obs[0], mask(&["/**/.env", "/**/Cargo.lock"]));
    }

    #[test]
    fn structural_root_refuses_the_call() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let home = "workspace: the home or a folder above it";
        assert_eq!(
            decide(&c, None, open("build", &["build"]), HOME),
            denied(home)
        );
    }

    #[test]
    fn rendering_and_decision_share_one_snapshot() {
        let (g, c) = pdp(&[], NO_SENSITIVE);
        std::fs::remove_file(g.0.join(maknae_config::GRAMMARS_DIR).join("gh.yaml")).unwrap();
        write_grammar(
            &g.0,
            "gh.yaml",
            &GRAMMAR.replace(
                "[issue, list, -R, \"{git.base}\"",
                "[issue, list, --repo, \"{git.base}\"",
            ),
        );
        let next = c.baseline().compile_from_file().unwrap();
        let task = cited_task(vec![git("o/r", None)]);
        let call = || shape("issue.list", &[("state", "all")], None);
        let spy = Spy::on(&c);
        *spy.reload.lock().unwrap() = Some(next);
        let pinned = obligations(decide(&spy, Some(&task), call(), AGENT_ROOT));
        assert!(spy.reload.lock().unwrap().is_none());
        assert_eq!(
            launch(&pinned).get("argv"),
            Some(&list(&["issue", "list", "-R", "o/r", "--state=all"]))
        );
        let after = obligations(decide(&c, Some(&task), call(), AGENT_ROOT));
        assert_eq!(
            launch(&after).get("argv"),
            Some(&list(&["issue", "list", "--repo", "o/r", "--state=all"]))
        );
    }

    #[test]
    fn single_binding_renders_without_an_index() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![git("o/only", None)]);
        for binding in [None, Some(0)] {
            let obs = obligations(decide(
                &c,
                Some(&task),
                shape("issue.list", &[("state", "open")], binding),
                AGENT_ROOT,
            ));
            assert_eq!(
                launch(&obs).get("argv"),
                Some(&list(&["issue", "list", "-R", "o/only", "--state=open"]))
            );
        }
    }

    #[test]
    fn two_bindings_without_an_index_are_refused() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let two = cited_task(vec![git("o/a", None), git("o/b", None)]);
        let one = cited_task(vec![git("o/a", None)]);
        let cases = [
            (
                Some(&two),
                None,
                "the work has 2 bindings; the call must select one",
            ),
            (Some(&two), Some(2), "binding: out of range"),
            (Some(&one), Some(1), "binding: out of range"),
            (None, Some(0), "binding: out of range"),
        ];
        for (task, index, why) in cases {
            assert_eq!(
                decide(
                    &spy,
                    task,
                    shape("issue.list", &[("state", "open")], index),
                    ROOT
                ),
                malformed(why)
            );
        }
        assert!(spy.decided().is_empty());
    }

    #[test]
    fn index_selects_the_binding() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![git("o/a", None), git("o/b", None)]);
        for (index, base) in [(0, "o/a"), (1, "o/b")] {
            let obs = obligations(decide(
                &c,
                Some(&task),
                shape("issue.list", &[("state", "open")], Some(index)),
                AGENT_ROOT,
            ));
            assert_eq!(
                launch(&obs).get("argv"),
                Some(&list(&["issue", "list", "-R", base, "--state=open"]))
            );
        }
    }

    #[test]
    fn shape_call_stamps_only_the_selected_binding_and_its_reach() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = with_reach(
            cited_task(vec![git("o/a", Some(3)), git("o/b", Some(4))]),
            vec![
                observed(&[ForgeOp::Merge], &[ForgeOp::PushHead]),
                observed(&[ForgeOp::Read, ForgeOp::Review], &[ForgeOp::Read]),
            ],
        );
        let spy = Spy::on(&c);
        obligations(decide(
            &spy,
            Some(&task),
            shape("issue.list", &[("state", "open")], Some(1)),
            AGENT_ROOT,
        ));
        let [req] = spy.decided().try_into().unwrap();
        let r = &req.resource.0;
        assert_eq!(req.action.0, "tool.invoke");
        assert_eq!(r.get("binding.kinds"), Some(&set(&["git"])));
        assert_eq!(r.get("bound.git.server"), Some(&list(&["github.com"])));
        assert_eq!(r.get("bound.git.base"), Some(&list(&["o/b"])));
        assert_eq!(r.get("bound.git.head"), Some(&list(&[""])));
        assert_eq!(r.get("bound.git.change"), Some(&list(&["4"])));
        assert_eq!(r.get("tool.binding"), Some(&AttrValue::Int(1)));
        assert_eq!(r.get("reach.git.base"), Some(&set(&["read", "review"])));
        assert_eq!(r.get("reach.git.head"), Some(&set(&["read"])));
        assert_eq!(r.str("tool.entry"), Some("gh"));
        assert_eq!(r.str("tool.program"), Some("gh"));
        assert_eq!(r.str("tool.mode"), Some("shape"));
        assert_eq!(r.str("tool.shape"), Some("issue.list"));
        assert_eq!(r.str("tool.class"), Some("read"));
        assert_eq!(
            r.get("tool.argv"),
            Some(&list(&["issue", "list", "-R", "o/b", "--state=open"]))
        );
        assert_eq!(r.get("tool.forge.base"), Some(&set(&["read"])));
        assert_eq!(r.get("tool.forge.head"), Some(&set(&[])));
        assert_eq!(r.get("tool.labels"), Some(&set(&[])));
        assert_eq!(r.get("tool.stdin.sha384"), None);
        assert_eq!(r.get("tool.files.sha384"), None);
        assert_eq!(
            req.subject.0.get("uid"),
            Some(&AttrValue::Int(i64::from(AGENT_UID)))
        );
        assert_eq!(
            req.context.0.str(maknae_security::CONTEXT_DAC_LANE),
            Some("local")
        );
    }

    fn hex(bytes: &[u8]) -> String {
        crate::run::lower_hex(&maknae_crypto::sha384(bytes))
    }

    #[test]
    fn shape_call_stamps_content_hashes_and_class() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![git("o/a", Some(3))]);
        let spy = Spy::on(&c);
        obligations(decide(
            &spy,
            Some(&task),
            shape("pr.comment", &[("body", "sentinel-674 body")], None),
            AGENT_ROOT,
        ));
        obligations(decide(
            &spy,
            Some(&task),
            shape("issue.note", &[("number", "12"), ("body", "note")], None),
            AGENT_ROOT,
        ));
        let [comment, note] = spy.decided().try_into().unwrap();
        let comment = &comment.resource.0;
        assert_eq!(comment.str("tool.class"), Some("write"));
        assert_eq!(
            comment.str("tool.stdin.sha384"),
            Some(hex(b"sentinel-674 body").as_str())
        );
        assert_eq!(comment.get("tool.files.sha384"), None);
        assert_eq!(comment.get("tool.forge.base"), Some(&set(&["review"])));
        assert_eq!(comment.get("tool.binding"), Some(&AttrValue::Int(0)));
        assert_eq!(comment.get("reach.git.base"), Some(&set(&[])));
        assert_eq!(comment.get("reach.git.head"), Some(&set(&[])));
        let note = &note.resource.0;
        assert_eq!(note.get("tool.stdin.sha384"), None);
        assert_eq!(note.get("tool.files.sha384"), Some(&list(&[&hex(b"note")])));
        assert_eq!(note.get("tool.forge.base"), Some(&set(&["issue-write"])));
        assert_eq!(note.get("tool.forge.head"), Some(&set(&["read"])));
    }

    #[test]
    fn open_call_stamps_every_binding_and_reach_only_for_one() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let one = with_reach(
            cited_task(vec![git("o/a", Some(3))]),
            vec![observed(&[ForgeOp::Read], &[])],
        );
        let two = cited_task(vec![git("o/a", Some(3)), git("o/b", None)]);
        let spy = Spy::on(&c);
        for task in [None, Some(&one), Some(&two)] {
            obligations(decide(&spy, task, open("lint", &["build", "-q"]), ROOT));
        }
        let [none, one, two] = spy.decided().try_into().unwrap();
        for req in [&none, &one, &two] {
            let r = &req.resource.0;
            assert_eq!(r.str("tool.mode"), Some("open"));
            assert_eq!(r.str("tool.entry"), Some("lint"));
            assert_eq!(r.str("tool.program"), Some("cargo"));
            assert_eq!(r.get("tool.argv"), Some(&list(&["build", "-q"])));
            assert_eq!(r.get("tool.labels"), Some(&set(&[])));
            for absent in [
                "tool.shape",
                "tool.class",
                "tool.binding",
                "tool.forge.base",
                "tool.forge.head",
                "tool.stdin.sha384",
                "tool.files.sha384",
            ] {
                assert_eq!(r.get(absent), None, "{absent}");
            }
        }
        let none = &none.resource.0;
        assert_eq!(none.get("binding.kinds"), Some(&set(&[])));
        assert_eq!(none.get("bound.git.base"), None);
        assert_eq!(none.get("reach.git.base"), None);
        let one = &one.resource.0;
        assert_eq!(one.get("binding.kinds"), Some(&set(&["git"])));
        assert_eq!(one.get("bound.git.base"), Some(&list(&["o/a"])));
        assert_eq!(one.get("reach.git.base"), Some(&set(&["read"])));
        assert_eq!(one.get("reach.git.head"), Some(&set(&[])));
        let two = &two.resource.0;
        assert_eq!(two.get("bound.git.base"), Some(&list(&["o/a", "o/b"])));
        assert_eq!(two.get("reach.git.base"), None);
        assert_eq!(two.get("reach.git.head"), None);
    }

    #[test]
    fn an_open_call_selects_no_binding() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let mut req = open("lint", &["build"]);
        req.binding = Some(0);
        let task = cited_task(vec![git("o/a", None)]);
        assert_eq!(
            decide(&spy, Some(&task), req, AGENT_ROOT),
            malformed("an open call selects no binding")
        );
        assert!(spy.decided().is_empty());
    }

    #[test]
    fn a_call_the_snapshot_cannot_resolve_is_refused_before_the_pdp() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let mut no_program = open("lint", &["build"]);
        no_program.program = "sentinel-674-program".into();
        let cases = [
            (
                open("sentinel-674-entry", &["build"]),
                "tool: unknown or disabled entry",
            ),
            (no_program, "tool: program not in the entry"),
            (
                shape("sentinel-674-shape", &[], None),
                "tool: shape not enabled for gh/gh",
            ),
            (
                ToolCallRequest {
                    program: "gh".into(),
                    ..open("gh", &["issue"])
                },
                "tool: gh/gh does not take an open call",
            ),
            (
                ToolCallRequest {
                    entry: "lint".into(),
                    program: "cargo".into(),
                    ..shape("issue.list", &[], None)
                },
                "tool: lint/cargo does not take a shape call",
            ),
            (
                ToolCallRequest {
                    entry: "pos".into(),
                    program: "cargo".into(),
                    ..shape("issue.list", &[], None)
                },
                "tool: pos/cargo does not take a shape call",
            ),
        ];
        for (req, why) in cases {
            let got = decide(&spy, None, req, ROOT);
            let ToolCallDecision::Refused { audit, .. } = &got else {
                panic!("{got:?}");
            };
            assert!(!audit.contains("sentinel-674"), "{got:?}");
            assert_eq!(got, denied(why));
        }
        assert!(spy.decided().is_empty());
        assert_eq!(spy.mounts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_denied_invoke_refuses_before_the_mount() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let got = uncited(decide(&spy, None, open("build", &["test"]), ROOT));
        assert!(
            matches!(&got, ToolCallDecision::Refused { audit, .. } if !audit.is_empty()),
            "{got:?}"
        );
        assert_eq!(spy.decided().len(), 1);
        assert_eq!(spy.mounts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_permit_carries_only_audit() {
        let launchable = || open("lint", &["build"]);
        assert!(matches!(
            decide(
                &fixed(Verdict::Permit {
                    obligations: vec![audit_only()]
                }),
                None,
                launchable(),
                ROOT
            ),
            ToolCallDecision::Permitted { .. }
        ));
        for foreign in [
            mask(&["/x"]),
            Obligation {
                id: "tool.launch".into(),
                params: maknae_security::Attributes::new(),
            },
        ] {
            let id = foreign.id.clone();
            assert_eq!(
                decide(
                    &fixed(Verdict::Permit {
                        obligations: vec![audit_only(), foreign]
                    }),
                    None,
                    launchable(),
                    ROOT
                ),
                ToolCallDecision::Refused {
                    audit: format!("tool: an obligation the call cannot honor: {id}"),
                    cited: Citation {
                        role: Some("sentinel-674-role"),
                        rule: None
                    },
                }
            );
        }
        assert_eq!(
            decide(&fixed(Verdict::Indeterminate), None, launchable(), ROOT),
            ToolCallDecision::Refused {
                audit: "tool: the decision could not be evaluated".into(),
                cited: Citation {
                    role: Some("sentinel-674-role"),
                    rule: None
                },
            }
        );
    }

    fn forge_list(state: &str) -> ToolCallRequest {
        ToolCallRequest {
            entry: "forge-gh".into(),
            ..shape("issue.list", &[("state", state)], None)
        }
    }

    fn github() -> ForgeSet {
        maknae_config::forges_from_section(Some(
            &maknae_config::load_str(
                "- { name: sentinel-768-github, kind: git, host: github.com, provider: github }\n",
            )
            .unwrap(),
        ))
        .unwrap()
    }

    #[test]
    fn an_agents_permit_names_only_the_class() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = with_reach(
            cited_task(vec![git("o/r", None)]),
            vec![observed(&[ForgeOp::Read], &[])],
        );
        let agent = obligations(decide(&c, Some(&task), forge_list("open"), AGENT_ROOT));
        let agent = launch(&agent);
        assert_eq!(agent.str("credential"), Some("forge-read"));
        for key in [
            maknae_proto::launch::CREDENTIAL_SOURCE,
            maknae_proto::launch::CREDENTIAL_SERVER,
            maknae_proto::launch::CREDENTIAL_DELIVERY,
        ] {
            assert_eq!(agent.get(key), None, "{key}");
        }
        let rec = conversation(vec![git("o/r", None)]);
        let person = obligations(decide_on(
            &c,
            &Stamp::Client,
            Work::Conversation(&rec),
            forge_list("open"),
            ROOT,
            &github(),
        ));
        let person = launch(&person);
        assert_eq!(person.str("credential"), Some("forge-read"));
        assert_eq!(person.str("credential.source"), Some("own-forge"));
        assert_eq!(person.str("credential.server"), Some("github.com"));
        assert_eq!(
            person.get("credential.delivery"),
            Some(&set(&["env:GH_TOKEN"]))
        );
        assert_eq!(
            person.str("shape.sha384"),
            agent.str("shape.sha384"),
            "the digest never covers the per-call credential keys"
        );
    }

    #[test]
    fn a_persons_forge_class_is_decided_on_the_live_site_forges() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let rec = conversation(vec![git("o/r", None)]);
        let on = |site: &ForgeSet| {
            decide_on(
                &c,
                &Stamp::Client,
                Work::Conversation(&rec),
                forge_list("open"),
                ROOT,
                site,
            )
        };
        assert!(matches!(on(&github()), ToolCallDecision::Permitted { .. }));
        assert_eq!(
            uncited(on(&ForgeSet::empty())),
            denied("tool: github.com is no longer the host of one forge")
        );
    }

    #[test]
    fn two_personal_forges_on_one_host_are_ambiguous_once_the_site_drops_it() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let personal = |name: &str| maknae_proto::PersonalForge {
            name: name.into(),
            kind: "git".into(),
            host: "github.com".into(),
            provider: "github".into(),
        };
        let forges = vec![personal("sentinel-768-a"), personal("sentinel-768-b")];
        let asked = [maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
            server: "github.com".into(),
            base: "o/r".into(),
            change: None,
        })];
        assert!(crate::conversation::scope::validate(&asked, &forges, &github()).is_ok());
        let rec = ConversationRecord {
            forges,
            ..conversation(vec![git("o/r", None)])
        };
        assert_eq!(
            uncited(decide_on(
                &c,
                &Stamp::Client,
                Work::Conversation(&rec),
                forge_list("open"),
                ROOT,
                &ForgeSet::empty(),
            )),
            denied("tool: github.com is no longer the host of one forge")
        );
    }

    #[test]
    fn launch_refusal_refuses_the_call() {
        let catalog = catalog();
        let mut imageless = catalog.entry("lint").unwrap().clone();
        imageless.image = None;
        let site = ForgeSet::empty();
        let per_call = PerCall {
            workspace_root: ROOT.into(),
            task: None,
            subject_uid: operator(),
            since: 0,
            stamp: &Stamp::Client,
            work: Work::Uncited,
            server: None,
            site: &site,
            class: None,
            image_class: None,
        };
        let cited = Citation {
            role: Some("sentinel-674-role"),
            rule: None,
        };
        let argv = ["build".to_string()];
        let launch = |entry| Launch {
            entry,
            program: "cargo",
            command: &entry.commands["cargo"],
            call: LaunchCall::Open { argv: &argv },
        };
        assert_eq!(
            assemble_launch(&launch(&imageless), &per_call, &cited),
            Err(ToolCallDecision::Refused {
                audit: "tool: the call cannot be launched: the entry has no image".into(),
                cited: cited.clone(),
            })
        );
        assert!(
            assemble_launch(&launch(catalog.entry("lint").unwrap()), &per_call, &cited).is_ok()
        );
    }

    fn one_binding_of_each_kind() -> Vec<Binding> {
        let each = vec![git("o/k", Some(5))];
        for binding in &each {
            match binding {
                Binding::Git(_) => {}
            }
        }
        each
    }

    #[test]
    fn the_menu_and_every_call_mode_decide_on_the_same_binding_kinds() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let works = [
            Vec::new(),
            vec![git("o/a", Some(3))],
            vec![git("o/a", Some(3)), git("o/b", Some(4))],
            [vec![git("o/a", Some(3))], one_binding_of_each_kind()].concat(),
        ];
        let stamped = |spy: &Spy<'_>| -> Vec<AttrValue> {
            spy.decided()
                .iter()
                .map(|r| r.resource.0.get("binding.kinds").cloned().unwrap())
                .collect()
        };
        for bindings in works {
            let task = cited_task(bindings.clone());
            let kinds = Work::Task(&task).binding_kinds();
            let gh_binds = ["git".to_owned()];
            let offered = maknae_config::missing_binding(&gh_binds, &kinds).is_none();
            assert_eq!(offered, !bindings.is_empty(), "{bindings:?}");
            let last = bindings.len().checked_sub(1).filter(|&i| i > 0);
            let spy = Spy::on(&c);
            let shaped = decide(
                &spy,
                Some(&task),
                shape("issue.list", &[("state", "open")], last),
                AGENT_ROOT,
            );
            assert_eq!(
                matches!(shaped, ToolCallDecision::Permitted { .. }),
                offered,
                "{bindings:?}: {shaped:?}"
            );
            let want = AttrValue::Set(kinds.clone());
            assert_eq!(
                stamped(&spy),
                if offered {
                    vec![want.clone()]
                } else {
                    Vec::new()
                },
                "{bindings:?}"
            );
            let spy = Spy::on(&c);
            decide(&spy, Some(&task), open("lint", &["build"]), AGENT_ROOT);
            assert_eq!(stamped(&spy), [want], "{bindings:?}");
        }
    }

    #[test]
    fn the_work_is_the_cited_task_else_the_owners_own_conversation() {
        let task = cited_task(vec![git("o/r", None)]);
        let unbound = cited_task(Vec::new());
        let rec = conversation(vec![git("o/r", None)]);
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let agent = Stamp::Agent {
            agent: &hobi,
            task: None,
        };
        let client = Stamp::Client;
        let git: BTreeSet<String> = ["git".to_owned()].into();
        let none = BTreeSet::new();
        let kinds = |cited, rec, uid, stamp| Work::of(cited, rec, uid, stamp).binding_kinds();
        assert_eq!(kinds(Some(&task), None, operator(), &agent), git);
        assert_eq!(kinds(Some(&unbound), Some(&rec), operator(), &client), none);
        assert_eq!(kinds(None, Some(&rec), operator(), &client), git);
        assert_eq!(kinds(None, Some(&rec), operator() + 1, &client), none);
        assert_eq!(kinds(None, Some(&rec), operator(), &agent), none);
        assert_eq!(kinds(None, None, operator(), &client), none);
    }

    #[test]
    fn a_stamp_whose_task_is_not_the_cited_task_is_refused() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let task = cited_task(vec![git("o/r", None)]);
        let other = cited_task(vec![git("o/r", None)]);
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let other_stamp = TaskStamp::of(&other);
        let own_stamp = TaskStamp::of(&task);
        let call = || shape("issue.list", &[("state", "open")], None);
        let refused = malformed("the cited task is not the subject's task");
        let rec = conversation(vec![git("o/r", None)]);
        for (stamp, cited) in [
            (Stamp::Client, Work::Task(&task)),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: None,
                },
                Work::Task(&task),
            ),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: Some(&other_stamp),
                },
                Work::Task(&task),
            ),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: Some(&own_stamp),
                },
                Work::Uncited,
            ),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: None,
                },
                Work::Conversation(&rec),
            ),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: Some(&own_stamp),
                },
                Work::Conversation(&rec),
            ),
        ] {
            assert_eq!(decide_as(&spy, &stamp, cited, call(), AGENT_ROOT), refused);
        }
        assert!(spy.decided().is_empty());
        assert_eq!(spy.mounts.load(Ordering::SeqCst), 0);
        let agrees = Stamp::Agent {
            agent: &hobi,
            task: Some(&own_stamp),
        };
        assert!(matches!(
            decide_as(&spy, &agrees, Work::Task(&task), call(), AGENT_ROOT),
            ToolCallDecision::Permitted { .. }
        ));
    }

    #[test]
    fn the_permit_cites_the_permitting_rule_and_the_mount() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let ToolCallDecision::Permitted {
            cited,
            mount_cited,
            audited,
            ..
        } = decide(&c, None, open("build", &["build"]), ROOT)
        else {
            panic!("refused");
        };
        assert_eq!(cited.role, Some("admin"));
        assert_eq!(
            cited.rule.map(|r| r.key),
            Some("rule:permissions:allow:3".to_string())
        );
        let mount = mount_cited.unwrap();
        assert_eq!(mount.role, Some("admin"));
        assert_eq!(
            mount.rule.map(|r| r.key),
            Some("rule:permissions:allow:1".to_string())
        );
        assert!(audited);
        let ToolCallDecision::Permitted { mount_cited, .. } =
            decide(&c, None, open("lint", &["build"]), HOME)
        else {
            panic!("refused");
        };
        assert_eq!(mount_cited, None);
    }

    fn positional(entry: &str, program: &str, argv: &[&str]) -> ToolCallRequest {
        ToolCallRequest {
            program: program.into(),
            ..open(entry, argv)
        }
    }

    #[test]
    fn a_positional_call_is_decided_and_launched_as_positional() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let spy = Spy::on(&c);
        let call = |argv: &[&str]| positional("sentinel-771-git", "git", argv);
        let obs = obligations(decide(&spy, None, call(&["fetch", "origin"]), ROOT));
        assert_eq!(ids(&obs), ["tool.launch"]);
        let l = launch(&obs);
        assert_eq!(l.str("mode"), Some("positional"));
        assert_eq!(l.str("program"), Some("git"));
        assert_eq!(l.get("argv"), Some(&list(&["fetch", "origin"])));
        let [req] = spy.decided().try_into().unwrap();
        assert_eq!(req.resource.0.str("tool.mode"), Some("positional"));
        assert_eq!(
            uncited(decide(&c, None, call(&["push"]), ROOT)),
            denied("tool: arguments outside entry sentinel-771-git's subcommands")
        );
        let mut selecting = call(&["fetch", "origin"]);
        selecting.binding = Some(0);
        let task = cited_task(vec![git("o/a", None)]);
        let spy = Spy::on(&c);
        assert_eq!(
            decide(&spy, Some(&task), selecting, AGENT_ROOT),
            malformed("a positional call selects no binding")
        );
        assert!(spy.decided().is_empty());
        assert_eq!(
            decide(
                &c,
                None,
                positional("sentinel-771-git", "git", &["fetch", "sentinel-771\0x"]),
                ROOT
            ),
            malformed("argv token 1: nul")
        );
    }

    #[test]
    fn a_git_bound_positional_call_on_a_cited_task_is_permitted_end_to_end() {
        let (_g, c) = crate::test_fixtures::homelab_launch_composition("tool-call-git-bound");
        let task = with_reach(
            cited_task(vec![git("o/r", Some(7))]),
            vec![observed(&[ForgeOp::Read], &[])],
        );
        let call = |argv: &[&str]| positional("github-read", "git", argv);
        let spy = Spy::on(&c);
        let obs = obligations(decide(
            &spy,
            Some(&task),
            call(&["fetch", "origin"]),
            AGENT_ROOT,
        ));
        let [req] = spy.decided().try_into().unwrap();
        let r = &req.resource.0;
        assert_eq!(r.get("binding.kinds"), Some(&set(&["git"])));
        assert_eq!(r.get("bound.git.server"), Some(&list(&["github.com"])));
        assert_eq!(r.get("bound.git.base"), Some(&list(&["o/r"])));
        assert_eq!(r.get("bound.git.change"), Some(&list(&["7"])));
        assert_eq!(r.get("reach.git.base"), Some(&set(&["read"])));
        assert_eq!(r.get("reach.git.head"), Some(&set(&[])));
        let l = launch(&obs);
        assert_eq!(l.str("mode"), Some("positional"));
        assert_eq!(
            l.str("task"),
            Some(task.signed.task.task_id.to_string().as_str())
        );
        assert_eq!(
            uncited(decide(
                &c,
                Some(&task),
                call(&["fetch", "--upload-pack=x"]),
                AGENT_ROOT,
            )),
            denied("tool: denied argument 1 for github-read/git")
        );
        assert_eq!(
            uncited(decide(&c, None, call(&["fetch", "origin"]), ROOT)),
            denied("tool: missing binding git for github-read")
        );
    }

    #[test]
    fn a_conversation_binding_stamps_no_reach() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let one = conversation(vec![git("o/a", None)]);
        let two = conversation(vec![git("o/a", None), git("o/b", None)]);
        let spy = Spy::on(&c);
        let client = Stamp::Client;
        for (rec, req) in [
            (&one, shape("issue.list", &[("state", "open")], None)),
            (&one, shape("issue.list", &[("state", "open")], Some(0))),
            (&one, open("lint", &["build", "-q"])),
            (&two, shape("issue.list", &[("state", "open")], Some(1))),
            (&two, open("lint", &["build", "-q"])),
        ] {
            obligations(decide_as(&spy, &client, Work::Conversation(rec), req, ROOT));
        }
        let decided = spy.decided();
        assert_eq!(decided.len(), 5);
        for req in &decided {
            let r = &req.resource.0;
            assert_eq!(r.get("reach.git.base"), None);
            assert_eq!(r.get("reach.git.head"), None);
            assert!(r.get("binding.kinds").is_some());
        }
        assert_eq!(
            decided[1].resource.0.get("bound.git.base"),
            Some(&list(&["o/a"]))
        );
        assert_eq!(
            decided[3].resource.0.get("bound.git.base"),
            Some(&list(&["o/b"]))
        );
        assert_eq!(
            decided[4].resource.0.get("bound.git.base"),
            Some(&list(&["o/a", "o/b"]))
        );
    }

    #[test]
    fn a_person_still_cannot_cite_an_agents_task() {
        let (_g, c) = pdp(&[], NO_SENSITIVE);
        let task = cited_task(vec![git("o/r", None)]);
        let spy = Spy::on(&c);
        assert_eq!(
            decide_as(
                &spy,
                &Stamp::Client,
                Work::Task(&task),
                shape("issue.list", &[("state", "open")], None),
                ROOT
            ),
            malformed("the cited task is not the subject's task")
        );
        assert!(spy.decided().is_empty());
    }
}
