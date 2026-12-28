//! A `tool.launch` obligation built by the kernel's own `launch_obligation` and sealed by the
//! `tool.invoke` seal, for the launch helper's renderer tests (#807).

use crate::handler::{Stamp, TaskStamp};
use crate::task::{CitedTask, TaskObjectForTest, UnverifiedSigner};
use crate::task_store::RootTasker;
use crate::tool_call::Work;
use crate::tool_launch::{launch_obligation, Launch, LaunchCall, PerCall};
use maknae_config::{AgentId, Bound, CommandForm, ForgeSet, ToolsCatalog};
use maknae_io::DirectoryIdentity;
use maknae_proto::{SignedTask, TaskObject, TaskSignature, WireObligation};
use maknae_security::{workspace_mask, AttrValue, Attributes, Obligation};
use std::collections::BTreeMap;
use std::sync::Arc;

pub enum CallForTest<'a> {
    Shape {
        shape: &'a str,
        slots: &'a [(&'a str, &'a str)],
        bound: &'a [(&'a str, &'a str)],
    },
    Open(&'a [&'a str]),
    Positional(&'a [&'a str]),
}

pub enum WorkForTest<'a> {
    Operator { conversation: Option<&'a str> },
    Agent { agent: &'a str, root: RootTasker },
}

pub struct LaunchForTest<'a> {
    pub catalog: &'a ToolsCatalog,
    pub entry: &'a str,
    pub program: &'a str,
    pub call: CallForTest<'a>,
    pub workspace_root: &'a str,
    pub subject_uid: u32,
    pub work: WorkForTest<'a>,
    pub mask: &'a [&'a str],
    pub context: Option<&'a str>,
}

fn cited(agent: &str, root: RootTasker) -> CitedTask {
    CitedTask {
        signed: Arc::new(SignedTask {
            task: TaskObject::for_test(agent, 1000),
            signature: TaskSignature {
                alg: "test".into(),
                leaf: maknae_proto::Bytes::new(vec![1].into()),
                chain: Vec::new(),
                sig: maknae_proto::Bytes::new(vec![2].into()),
            },
        }),
        root,
        start: 0,
        run: 1,
        addendum: None,
    }
}

/// Panics on anything the real builder or seal refuses: a fixture that cannot launch is a
/// broken test, not a case.
pub fn sealed_launch_for_test(l: &LaunchForTest) -> WireObligation {
    let entry = l
        .catalog
        .entry(l.entry)
        .expect("the entry is in the catalog");
    let command = &entry.commands[l.program];
    let owned = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    let argv = match &l.call {
        CallForTest::Open(argv) | CallForTest::Positional(argv) => owned(argv),
        CallForTest::Shape { .. } => Vec::new(),
    };
    let call = match &l.call {
        CallForTest::Shape {
            shape,
            slots,
            bound,
        } => {
            let CommandForm::Grammar {
                shapes,
                grammar_canonical,
                ..
            } = &command.form
            else {
                panic!("{} is not a grammar command", l.program);
            };
            let values: BTreeMap<String, String> = slots
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let mut b = Bound::empty();
            for (k, v) in *bound {
                b.insert(k, v);
            }
            LaunchCall::Shape {
                name: shape,
                shape: &shapes[*shape],
                grammar_canonical,
                rendered: shapes[*shape]
                    .render(&values, &b)
                    .expect("the shape renders"),
            }
        }
        CallForTest::Open(_) => LaunchCall::Open { argv: &argv },
        CallForTest::Positional(_) => LaunchCall::Positional { argv: &argv },
    };
    let launch = Launch {
        entry,
        program: l.program,
        command,
        call,
    };
    let site = ForgeSet::empty();
    let (agent_id, task, conversation) = match &l.work {
        WorkForTest::Operator { conversation } => (None, None, *conversation),
        WorkForTest::Agent { agent, root } => (
            Some(AgentId::parse(agent).expect("an agent id")),
            Some(cited(agent, root.clone())),
            None,
        ),
    };
    let task_stamp = task.as_ref().map(TaskStamp::of);
    let stamp = match &agent_id {
        Some(agent) => Stamp::Agent {
            agent,
            task: task_stamp.as_ref(),
        },
        None => Stamp::Client,
    };
    let per_call = PerCall {
        workspace_root: l.workspace_root.to_string(),
        task: task.as_ref().map(|c| c.signed.task.task_id.to_string()),
        subject_uid: l.subject_uid,
        since: 0,
        stamp: &stamp,
        work: task.as_ref().map_or(Work::Uncited, Work::Task),
        server: None,
        site: &site,
        class: None,
        image_class: l
            .catalog
            .entry(l.entry)
            .and_then(|e| e.image.as_ref())
            .and_then(|i| i.credential.as_deref())
            .and_then(|n| l.catalog.class(n)),
    };
    let ob = launch_obligation(&launch, &per_call).expect("the kernel builds the launch");
    let mut obligations = Vec::new();
    if !l.mask.is_empty() {
        let mut params = Attributes::new();
        params.insert(workspace_mask::PATTERNS, AttrValue::List(owned(l.mask)));
        obligations.push(Obligation {
            id: workspace_mask::ID.into(),
            params,
        });
    }
    obligations.push(ob);
    let site = maknae_config::LaunchFile::default();
    let local = crate::tool_invoke::LocalSite {
        launch: &site,
        proxy: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 3128))),
    };
    crate::tool_invoke::seal(
        obligations,
        conversation,
        l.context,
        Some(DirectoryIdentity { dev: 7, ino: 11 }),
        1_000,
        Some(&local),
        &UnverifiedSigner,
    )
    .expect("the kernel seals the launch")
    .obligation
}
