//! Each held member's policy graph (#944, ADR-0044 decision 4): built when the accepted policy
//! changes, signed when it is sent, named on every beat, and confirmed by the member's report.
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use maknae_authz_basic::snapshot::Snapshot;
use maknae_config::BaselineSections;
use maknae_graph::identity::hex;
use maknae_proto::desired::{CrlPart, GraphReport, GraphVersion};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;

use super::link::{next_part, Listing};
use super::{retry_after, Component};
use crate::component_graph::{self, Accepted, BuildError};
use crate::provider_choice::ProviderAuthority;

/// A signed whole, and the fingerprint of the leaf that signed it.
type Signed = ([u8; 48], Arc<[u8]>);

pub(crate) struct Built {
    pub(crate) version: GraphVersion,
    pub(crate) bytes: Arc<[u8]>,
    signed: Mutex<Option<Signed>>,
}

impl Built {
    pub(crate) fn of(bytes: Vec<u8>) -> Self {
        Self {
            version: maknae_crypto::sha384(&bytes).into(),
            bytes: bytes.into(),
            signed: Mutex::default(),
        }
    }
}

/// The live policy, read in one live turn.
#[derive(Clone)]
pub(crate) struct PolicyRead {
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) principal_uid: u32,
    pub(crate) providers: Arc<Option<ProviderAuthority>>,
}

pub(crate) type HeldIdentity = Arc<dyn Fn() -> Option<maknae_vault::PlaneIdentity> + Send + Sync>;

type Wanted = watch::Receiver<Option<Arc<Built>>>;

fn graph_of(c: &Component) -> Option<component_graph::Component<'_>> {
    match c {
        Component::Agent { .. } => None,
        Component::Helper { agent, .. } => Some(component_graph::Component::Helper(agent)),
        Component::Runner(audience) => Some(component_graph::Component::Runner(*audience)),
        Component::PersonHelper(uid) => Some(component_graph::Component::Person(*uid)),
        Component::Egress => Some(component_graph::Component::Egress),
        Component::Proxy => Some(component_graph::Component::Proxy),
    }
}

fn name_of(c: &Component) -> Option<String> {
    graph_of(c).map(|g| g.name().into_owned())
}

fn short(digest: &[u8]) -> String {
    hex(digest).chars().take(12).collect()
}

struct Entry {
    wanted: watch::Sender<Option<Arc<Built>>>,
    /// The read this member was last built from.
    built: Option<u64>,
    session: Option<(u64, GraphReport)>,
}

impl Entry {
    fn new() -> Self {
        Self {
            wanted: watch::channel(None).0,
            built: None,
            session: None,
        }
    }
}

#[derive(Default)]
struct Held {
    host: Option<Arc<str>>,
    runs: Option<Arc<BaselineSections>>,
    read: Option<Arc<PolicyRead>>,
    reads: u64,
    policy: Option<[u8; 48]>,
    members: BTreeMap<Component, Entry>,
    unbuildable: BTreeMap<String, [u8; 48]>,
    refused: BTreeMap<String, GraphVersion>,
    unsigned: BTreeSet<String>,
    identity: Option<HeldIdentity>,
    sessions: u64,
}

/// The graphs `maknaed` owes its members.
pub(crate) struct Graphs {
    held: Mutex<Held>,
    woken: Notify,
    signing: Arc<Semaphore>,
}

impl Default for Graphs {
    fn default() -> Self {
        Self {
            held: Mutex::default(),
            woken: Notify::new(),
            signing: Arc::new(Semaphore::new(1)),
        }
    }
}

fn accepted_of<'a>(
    read: &'a PolicyRead,
    runs: &'a BaselineSections,
    host: &'a str,
) -> Accepted<'a> {
    Accepted {
        snapshot: &read.snapshot,
        principal_uid: read.principal_uid,
        baseline: runs,
        providers: read.providers.as_ref().as_ref(),
        host,
    }
}

impl Graphs {
    // Every store is replaced whole under the lock, so a poisoned guard still holds them.
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seeds the host and the sections this process runs, then takes the boot read.
    pub(crate) fn serve(&self, host: &str, runs: BaselineSections, read: PolicyRead) {
        {
            let mut held = self.lock();
            held.host = Some(host.into());
            held.runs = Some(Arc::new(runs));
        }
        self.accepted(read, None);
    }

    /// `runs` is `Some` only when an accept replaced the sections this process runs. A changed
    /// policy names no version to any member until its new graph is built.
    pub(crate) fn accepted(&self, read: PolicyRead, runs: Option<BaselineSections>) {
        let (host, runs) = {
            let mut held = self.lock();
            if let Some(runs) = runs {
                held.runs = Some(Arc::new(runs));
            }
            match (held.host.clone(), held.runs.clone()) {
                (Some(host), Some(runs)) => (host, runs),
                _ => return,
            }
        };
        let policy = component_graph::policy_version(&accepted_of(&read, &runs, &host));
        {
            let mut held = self.lock();
            if held.policy == Some(policy) {
                return;
            }
            held.policy = Some(policy);
            held.read = Some(Arc::new(read));
            held.reads += 1;
            for entry in held.members.values() {
                entry.wanted.send_if_modified(|v| v.take().is_some());
            }
        }
        self.woken.notify_one();
    }

    /// Holds a graph for each of `members` but an agent's own session, and drops the rest.
    pub(crate) fn hold(&self, members: &BTreeSet<Component>) {
        let added = {
            let mut held = self.lock();
            held.members.retain(|c, _| members.contains(c));
            let mut added = false;
            for c in members.iter().filter(|c| graph_of(c).is_some()) {
                if !held.members.contains_key(c) {
                    held.members.insert(c.clone(), Entry::new());
                    added = true;
                }
            }
            added
        };
        if added {
            self.woken.notify_one();
        }
    }

    pub(crate) fn sign_with(&self, held: HeldIdentity) {
        self.lock().identity = Some(held);
    }

    pub(crate) fn wanted(&self, c: &Component) -> Option<Wanted> {
        self.lock().members.get(c).map(|e| e.wanted.subscribe())
    }

    /// `built` signed with the identity held now, as one frame; blocking. A graph is signed
    /// again only under another leaf.
    pub(crate) fn signed(&self, built: &Built) -> Result<Arc<[u8]>, String> {
        let held_now = self.lock().identity.clone();
        let identity = held_now
            .and_then(|now| now())
            .ok_or("no certificate is held")?;
        let leaf =
            maknae_vault::task_sig::identity_fingerprint(&identity).map_err(|e| e.to_string())?;
        // Replaced whole, so a poisoned guard still holds a signature and its leaf.
        let mut kept = built.signed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((by, whole)) = kept.as_ref() {
            if *by == leaf {
                return Ok(Arc::clone(whole));
            }
        }
        let whole = maknae_vault::graph_sig::sign_graph(&identity, built.bytes.to_vec())
            .and_then(|signed| signed.to_wire())
            .map_err(|e| e.to_string())?;
        *kept = Some((leaf, Arc::clone(&whole)));
        Ok(whole)
    }

    /// The journal line the first time `c`'s graph cannot be signed since it last was.
    fn unsigned(&self, c: &Component, why: Option<&str>) -> Option<String> {
        let name = name_of(c)?;
        let mut held = self.lock();
        let Some(why) = why else {
            held.unsigned.remove(&name);
            return None;
        };
        held.unsigned
            .insert(name.clone())
            .then(|| format!("maknaed: graph: {name} cannot be signed: {why}"))
    }

    /// One pass over every held member not yet built from the latest read, one at a time off
    /// the async workers. Its journal lines.
    pub(crate) async fn build_pending(&self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let (c, reads, policy, read, runs, host) = {
                let held = self.lock();
                let (Some(read), Some(runs), Some(host), Some(policy)) = (
                    held.read.clone(),
                    held.runs.clone(),
                    held.host.clone(),
                    held.policy,
                ) else {
                    return lines;
                };
                let pending = held
                    .members
                    .iter()
                    .find(|(_, e)| e.built != Some(held.reads))
                    .map(|(c, _)| c.clone());
                let Some(c) = pending else {
                    return lines;
                };
                (c, held.reads, policy, read, runs, host)
            };
            let building = c.clone();
            let built = tokio::task::spawn_blocking(move || {
                let accepted = accepted_of(&read, &runs, &host);
                graph_of(&building).map(|g| component_graph::build(&g, &accepted))
            })
            .await;
            let (value, why) = match built {
                Ok(Some(Ok(bytes))) => (Some(Arc::new(Built::of(bytes))), None),
                Ok(Some(Err(BuildError::Graph(e)))) => (None, Some(e.to_string())),
                Ok(Some(Err(BuildError::NotEnrolled)) | None) => (None, None),
                Err(_) => (None, Some("the build panicked".to_owned())),
            };
            let mut held = self.lock();
            if held.reads != reads {
                continue;
            }
            let Some(entry) = held.members.get_mut(&c) else {
                continue;
            };
            entry.built = Some(reads);
            if let Some(value) = value {
                entry.wanted.send_replace(Some(value));
            }
            if let (Some(why), Some(name)) = (why, name_of(&c)) {
                if held.unbuildable.insert(name.clone(), policy) != Some(policy) {
                    lines.push(format!(
                        "maknaed: graph: {name} cannot be built for policy {}: {why}",
                        short(&policy)
                    ));
                }
            }
        }
    }

    /// Builds each pass it is woken for, and journals its lines.
    pub(crate) async fn build(self: Arc<Self>) {
        loop {
            for line in self.build_pending().await {
                crate::run::journal(line);
            }
            self.woken.notified().await;
        }
    }

    /// `admin.status`'s graph lines: each fixed component by name, agents' and people's helpers
    /// only as counts of those current.
    pub(crate) fn view(&self) -> Vec<String> {
        let held = self.lock();
        let mut lines = Vec::new();
        let (mut agents, mut people) = ((0, 0), (0, 0));
        for (c, entry) in &held.members {
            let wanted = entry.wanted.borrow().as_ref().map(|b| b.version);
            let current = wanted.is_some()
                && entry
                    .session
                    .is_some_and(|(_, report)| report.applied == wanted);
            let tally = match c {
                Component::Agent { .. } => continue,
                Component::Helper { .. } => &mut agents,
                Component::PersonHelper(_) => &mut people,
                Component::Runner(_) | Component::Egress | Component::Proxy => {
                    let word = if current { "current" } else { "behind" };
                    lines.push(format!("graph:{}={word}", c.name()));
                    continue;
                }
            };
            tally.0 += usize::from(current);
            tally.1 += 1;
        }
        for (name, (current, of)) in [("graph_agents", agents), ("graph_people", people)] {
            if of > 0 {
                lines.push(format!("{name}={current}/{of}"));
            }
        }
        lines
    }

    #[cfg(test)]
    pub(crate) fn publish(&self, c: &Component, built: Option<Built>) {
        let mut held = self.lock();
        let entry = held.members.entry(c.clone()).or_insert_with(Entry::new);
        entry.wanted.send_replace(built.map(Arc::new));
    }

    #[cfg(test)]
    pub(crate) fn report(&self, c: &Component) -> Option<GraphReport> {
        self.lock().members.get(c)?.session.map(|(_, r)| r)
    }

    /// `c`'s newest session from now on, by the token that `Sending` closes it with.
    pub(crate) fn opened(&self, c: &Component) -> u64 {
        let mut held = self.lock();
        held.sessions += 1;
        let token = held.sessions;
        if let Some(entry) = held.members.get_mut(c) {
            entry.session = Some((token, GraphReport::default()));
        }
        token
    }

    fn closed(&self, c: &Component, token: u64) {
        if let Some(entry) = self.lock().members.get_mut(c) {
            if entry.session.is_some_and(|(t, _)| t == token) {
                entry.session = None;
            }
        }
    }

    fn reported(&self, c: &Component, token: u64, report: GraphReport) {
        if let Some(entry) = self.lock().members.get_mut(c) {
            if entry.session.is_some_and(|(t, _)| t == token) {
                entry.session = Some((token, report));
            }
        }
    }

    /// The journal line the first time `c` reports `version` received and not applied.
    fn refused(&self, c: &Component, version: GraphVersion) -> Option<String> {
        let name = name_of(c)?;
        let before = self.lock().refused.insert(name.clone(), version);
        (before != Some(version)).then(|| {
            format!(
                "maknaed: graph: {name} received graph {} and did not apply it",
                short(&version.0 .0)
            )
        })
    }
}

/// What a session awaits of the wanted graph: the next value once it changes; pending for ever
/// when there is none to watch.
pub(crate) async fn replaced(wanted: &mut Option<Wanted>) -> Option<Arc<Built>> {
    let Some(rx) = wanted.as_mut() else {
        return std::future::pending().await;
    };
    if rx.changed().await.is_err() {
        return std::future::pending().await;
    }
    rx.borrow_and_update().clone()
}

type Signing = Pin<Box<dyn Future<Output = Option<Arc<[u8]>>> + Send>>;

/// One session's graph: what it names, and the parts it owes.
pub(crate) struct Sending {
    graphs: Arc<Graphs>,
    c: Component,
    token: u64,
    report: GraphReport,
    wanted: Option<Arc<Built>>,
    signing: Option<Signing>,
    going: Option<Listing>,
    retry: Option<Instant>,
    waited: Option<Duration>,
}

impl Sending {
    pub(crate) fn new(graphs: &Arc<Graphs>, c: &Component) -> Self {
        Self::of(graphs, c, graphs.opened(c))
    }

    /// For the session [`Graphs::opened`] gave `token`.
    pub(crate) fn of(graphs: &Arc<Graphs>, c: &Component, token: u64) -> Self {
        Self {
            graphs: Arc::clone(graphs),
            c: c.clone(),
            token,
            report: GraphReport::default(),
            wanted: None,
            signing: None,
            going: None,
            retry: None,
            waited: None,
        }
    }

    /// Names `built` from now on, dropping what was being signed or sent for the one before. A
    /// journal line as [`Sending::reported`] returns it.
    pub(crate) fn want(&mut self, built: Option<Arc<Built>>) -> Option<String> {
        self.wanted = built;
        self.settle();
        self.sign();
        self.judge()
    }

    pub(crate) fn named(&self) -> Option<GraphVersion> {
        self.wanted.as_ref().map(|b| b.version)
    }

    /// Stores the report; a journal line the first time it names the wanted version received
    /// and not applied. One naming it applied ends the sends, and one that no longer does
    /// starts them again after the first wait.
    pub(crate) fn reported(&mut self, report: GraphReport) -> Option<String> {
        self.graphs.reported(&self.c, self.token, report);
        self.report = report;
        self.judge()
    }

    fn judge(&mut self) -> Option<String> {
        let wanted = self.named()?;
        if self.report.applied == Some(wanted) {
            self.settle();
            return None;
        }
        if self.signing.is_none() && self.going.is_none() && self.retry.is_none() {
            self.arm();
        }
        if self.report.received != Some(wanted) {
            return None;
        }
        self.graphs.refused(&self.c, wanted)
    }

    fn settle(&mut self) {
        self.signing = None;
        self.going = None;
        self.retry = None;
        self.waited = None;
    }

    fn sign(&mut self) {
        let Some(built) = self.wanted.clone() else {
            return;
        };
        let (graphs, c) = (Arc::clone(&self.graphs), self.c.clone());
        self.signing = Some(Box::pin(async move {
            let permit = Arc::clone(&graphs.signing).acquire_owned().await.ok()?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let signed = graphs.signed(&built);
                let why = signed.as_ref().err().map(String::as_str);
                if let Some(line) = graphs.unsigned(&c, why) {
                    crate::run::journal(line);
                }
                signed.ok()
            })
            .await
            .ok()
            .flatten()
        }));
    }

    fn arm(&mut self) {
        let wait = retry_after(self.waited);
        self.waited = Some(wait);
        self.retry = Some(Instant::now() + wait);
    }

    /// The next part owed; pending while none is. Cancel-safe: what a dropped call was waiting
    /// on stays here.
    pub(crate) async fn part(&mut self) -> CrlPart {
        loop {
            if self.going.is_some() {
                let part = next_part(&mut self.going);
                if self.going.is_none() {
                    self.arm();
                }
                if let Some(part) = part {
                    return part;
                }
            } else if let Some(signing) = self.signing.as_mut() {
                let whole = signing.await;
                self.signing = None;
                match whole {
                    Some(whole) => self.going = Some(Listing::whole(whole)),
                    None => self.arm(),
                }
            } else if let Some(at) = self.retry {
                tokio::time::sleep_until(at).await;
                self.retry = None;
                self.sign();
            } else {
                std::future::pending::<()>().await;
            }
        }
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        self.graphs.closed(&self.c, self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composition::Composition;
    use crate::test_fixtures::{
        homelab_launch_composition, minimal, write_agent, write_agent_policy, DirGuard, FakeEnv,
        LAUNCH_HOBI_POLICY,
    };
    use maknae_authz_basic::{Baseline, HermeticAuthorizer};
    use maknae_config::{AgentId, Document};
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_graph::component::{decode, ComponentGraph, MAX_BYTES};
    use maknae_vault::graph_sig::{check_graph, SignedGraph};
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
    use maknae_vault::Audience;
    use std::path::Path;

    type Pdp = Composition<HermeticAuthorizer>;

    const PERSON: u32 = 1000;
    const KEY: PlaneKey = PlaneKey::MlDsa87;

    fn agent(id: &str) -> AgentId {
        AgentId::parse(id).unwrap()
    }

    fn helper(id: &str) -> Component {
        Component::helper_named(id)
    }

    fn members() -> BTreeSet<Component> {
        [
            helper("hobi"),
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
            Component::PersonHelper(PERSON),
            Component::Egress,
            Component::Proxy,
            Component::agent_named("hobi"),
        ]
        .into()
    }

    fn config(extra: &[(&str, &str)]) -> (BaselineSections, Arc<Option<ProviderAuthority>>) {
        let mut sections: BTreeMap<String, String> = minimal()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        for (k, v) in extra {
            sections.insert((*k).to_owned(), (*v).to_owned());
        }
        let sections: BaselineSections = sections.into_iter().collect();
        let v = crate::baseline_check::validate(
            Document::from_baseline(&sections).unwrap(),
            crate::baseline_check::Mode::Boot,
            Path::new("/etc/maknae"),
            &FakeEnv::with_bounds(),
        )
        .unwrap();
        (sections, Arc::new(crate::live::providers_of(&v)))
    }

    fn providers(endpoint: &str) -> String {
        format!(r#"[{{"endpoint":"{endpoint}","models":["m"],"name":"openai"}}]"#)
    }

    fn too_large() -> String {
        providers(&format!(
            "https://api.example.test/{}",
            "a".repeat(MAX_BYTES)
        ))
    }

    struct Fx {
        g: DirGuard,
        pdp: Pdp,
        runs: BaselineSections,
        providers: Arc<Option<ProviderAuthority>>,
        graphs: Arc<Graphs>,
    }

    impl Fx {
        fn new(tag: &str) -> Fx {
            Self::with(tag, &[])
        }

        fn with(tag: &str, extra: &[(&str, &str)]) -> Fx {
            let (g, pdp) = homelab_launch_composition(&format!("graphs-{tag}"));
            let (runs, providers) = config(extra);
            let fx = Fx {
                g,
                pdp,
                runs,
                providers,
                graphs: Arc::default(),
            };
            fx.graphs.serve(TRUST_DOMAIN, fx.runs.clone(), fx.read());
            fx
        }

        fn read(&self) -> PolicyRead {
            PolicyRead {
                snapshot: self.pdp.baseline().snapshot(),
                principal_uid: self.pdp.baseline().principal().uid,
                providers: Arc::clone(&self.providers),
            }
        }

        fn enroll(&self, id: &str, uid: u32) {
            write_agent(&self.g.0, id, &format!("{id}-svc"), uid, "user");
            write_agent_policy(&self.g.0, id, LAUNCH_HOBI_POLICY);
            self.pdp.baseline().reload_from_file().unwrap();
        }

        fn policy(&self) -> [u8; 48] {
            component_graph::policy_version(&accepted_of(&self.read(), &self.runs, TRUST_DOMAIN))
        }

        fn built(&self, c: &Component) -> Option<Arc<Built>> {
            self.graphs.wanted(c)?.borrow().clone()
        }

        fn version(&self, c: &Component) -> Option<GraphVersion> {
            self.built(c).map(|b| b.version)
        }

        fn graph(&self, c: &Component) -> Option<ComponentGraph> {
            self.built(c).map(|b| decode(&b.bytes).unwrap())
        }

        fn versions(&self) -> Vec<Option<GraphVersion>> {
            members().iter().map(|c| self.version(c)).collect()
        }

        async fn built_all(&self) -> Vec<String> {
            self.graphs.hold(&members());
            self.graphs.build_pending().await
        }
    }

    fn held(c: &Component) -> bool {
        !matches!(c, Component::Agent { .. })
    }

    #[tokio::test(start_paused = true)]
    async fn each_held_member_but_an_agents_session_is_built_its_own_graph() {
        let fx = Fx::new("each");
        assert_eq!(fx.built_all().await, Vec::<String>::new());
        let names = [
            (helper("hobi"), "maknae-helper-hobi"),
            (
                Component::Runner(Audience::People),
                "maknae-tool-run-people",
            ),
            (
                Component::Runner(Audience::Agents),
                "maknae-tool-run-agents",
            ),
            (Component::PersonHelper(PERSON), "person-1000"),
            (Component::Egress, "maknae-egress"),
            (Component::Proxy, "maknae-proxy"),
        ];
        for (c, name) in &names {
            let built = fx.built(c).unwrap_or_else(|| panic!("{c:?} has no graph"));
            assert_eq!(built.version, maknae_crypto::sha384(&built.bytes).into());
            let graph = decode(&built.bytes).unwrap();
            assert_eq!(
                (graph.component.as_str(), graph.host.as_str()),
                (*name, TRUST_DOMAIN)
            );
            assert_eq!(graph.policy, fx.policy());
        }
        assert!(fx.graphs.wanted(&Component::agent_named("hobi")).is_none());
        assert_eq!(members().iter().filter(|c| held(c)).count(), names.len());
    }

    #[tokio::test(start_paused = true)]
    async fn a_changed_policy_replaces_each_graph_and_the_same_policy_replaces_none() {
        let fx = Fx::new("same");
        fx.built_all().await;
        let before = fx.versions();
        let mut watching: Vec<Wanted> = members()
            .iter()
            .filter_map(|c| fx.graphs.wanted(c))
            .collect();
        fx.graphs.accepted(fx.read(), None);
        assert_eq!(fx.graphs.build_pending().await, Vec::<String>::new());
        for rx in &mut watching {
            assert!(
                !rx.has_changed().unwrap(),
                "the same policy replaced a graph"
            );
        }
        assert_eq!(fx.versions(), before);
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        fx.graphs.build_pending().await;
        for (c, (was, now)) in members().iter().zip(before.iter().zip(fx.versions())) {
            if held(c) {
                assert!(was.is_some() && now.is_some() && *was != now, "{c:?}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sections_accepted_for_the_next_start_never_enter_a_graph() {
        let fx = Fx::new("sections");
        fx.built_all().await;
        let before = fx.version(&Component::Proxy).unwrap();
        let (next, _) = config(&[("providers", &providers("https://api.example.test/v1"))]);
        fx.graphs.accepted(fx.read(), None);
        fx.graphs.build_pending().await;
        assert_eq!(fx.version(&Component::Proxy), Some(before));
        fx.graphs.accepted(fx.read(), Some(next.clone()));
        fx.graphs.build_pending().await;
        let graph = fx.graph(&Component::Proxy).unwrap();
        let runs = Fx { runs: next, ..fx };
        assert_eq!(graph.policy, runs.policy());
        assert_ne!(runs.version(&Component::Proxy), Some(before));
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_latest_read_is_built() {
        let fx = Fx::new("latest");
        fx.graphs.hold(&members());
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        fx.enroll("jimin", 2004);
        fx.graphs.accepted(fx.read(), None);
        fx.graphs.build_pending().await;
        for c in members().iter().filter(|c| held(c)) {
            assert_eq!(fx.graph(c).unwrap().policy, fx.policy(), "{c:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_graph_over_its_size_is_journalled_once_per_policy_version_and_named_no_version() {
        let fx = Fx::with("too-large", &[("providers", &too_large())]);
        let lines = fx.built_all().await;
        let first = format!(
            "maknaed: graph: maknae-egress cannot be built for policy {}: ",
            short(&fx.policy())
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(&first), "{lines:?}");
        assert!(lines[0].contains(&MAX_BYTES.to_string()), "{lines:?}");
        assert_eq!(fx.version(&Component::Egress), None);
        for c in members()
            .iter()
            .filter(|c| held(c) && **c != Component::Egress)
        {
            assert!(fx.version(c).is_some(), "{c:?}");
        }
        assert_eq!(fx.graphs.build_pending().await, Vec::<String>::new());
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        let lines = fx.graphs.build_pending().await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&short(&fx.policy())), "{lines:?}");
        assert_eq!(fx.version(&Component::Egress), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_not_yet_enrolled_has_no_graph_and_no_line() {
        let fx = Fx::new("unenrolled");
        let suga = Component::Helper {
            agent: agent("suga"),
            uid: 2003,
        };
        fx.graphs.hold(&[suga.clone()].into());
        assert_eq!(fx.graphs.build_pending().await, Vec::<String>::new());
        assert!(fx.graphs.wanted(&suga).is_some());
        assert_eq!(fx.version(&suga), None);
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        assert_eq!(fx.graphs.build_pending().await, Vec::<String>::new());
        assert_eq!(fx.graph(&suga).unwrap().component, "maknae-helper-suga");
    }

    #[tokio::test(start_paused = true)]
    async fn a_person_who_connects_is_built_a_graph_without_a_policy_change() {
        let fx = Fx::new("connects");
        let mut base = members();
        base.remove(&Component::PersonHelper(PERSON));
        fx.graphs.hold(&base);
        let _builder = maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&fx.graphs).build());
        let mut proxy = fx.graphs.wanted(&Component::Proxy).unwrap();
        tokio::time::timeout(Duration::from_secs(60), proxy.wait_for(Option::is_some))
            .await
            .expect("the boot read is built")
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let person = Component::PersonHelper(PERSON);
        fx.graphs.hold(&members());
        let mut theirs = fx.graphs.wanted(&person).unwrap();
        tokio::time::timeout(Duration::from_secs(60), theirs.wait_for(Option::is_some))
            .await
            .expect("the person is built a graph")
            .unwrap();
        assert_eq!(fx.graph(&person).unwrap().component, "person-1000");
        assert!(
            !proxy.has_changed().unwrap(),
            "a member held before keeps its graph"
        );
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        let policy = fx.policy();
        tokio::time::timeout(
            Duration::from_secs(60),
            proxy.wait_for(|b| {
                b.as_ref()
                    .is_some_and(|b| decode(&b.bytes).unwrap().policy == policy)
            }),
        )
        .await
        .expect("an accepted change wakes the builder")
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_accepted_change_names_no_version_until_its_graph_is_built() {
        let fx = Fx::new("unnamed");
        fx.built_all().await;
        let before = fx.versions();
        fx.graphs.accepted(fx.read(), None);
        assert_eq!(
            fx.versions(),
            before,
            "an unchanged policy leaves each value"
        );
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        assert!(fx.versions().iter().all(Option::is_none));
        fx.graphs.build_pending().await;
        for c in members().iter().filter(|c| held(c)) {
            assert_eq!(fx.graph(c).unwrap().policy, fx.policy(), "{c:?}");
        }
    }

    fn identity_in(slot: &Arc<Mutex<Option<maknae_vault::PlaneIdentity>>>) -> HeldIdentity {
        let slot = Arc::clone(slot);
        Arc::new(move || slot.lock().unwrap().clone())
    }

    fn checks(ca: &TestCa, whole: &[u8], component: &str) -> SignedGraph {
        let signed = SignedGraph::from_wire(whole).unwrap();
        check_graph(
            &ca.trust(),
            TRUST_DOMAIN,
            component,
            &signed,
            maknae_io::now_since_epoch().unwrap(),
        )
        .unwrap();
        signed
    }

    #[tokio::test(start_paused = true)]
    async fn a_signed_graph_is_kept_until_its_leaf_or_its_graph_changes() {
        let fx = Fx::new("signed");
        fx.built_all().await;
        let ca = TestCa::new(KEY);
        let slot = Arc::new(Mutex::new(Some(ca.kernel(KEY, None))));
        fx.graphs.sign_with(identity_in(&slot));
        let built = fx.built(&Component::Egress).unwrap();
        let first = fx.graphs.signed(&built).unwrap();
        assert_eq!(fx.graphs.signed(&built).unwrap(), first);
        let signed = checks(&ca, &first, "maknae-egress");
        assert_eq!(GraphVersion::from(signed.version()), built.version);
        *slot.lock().unwrap() = Some(ca.kernel(KEY, None));
        let renewed = fx.graphs.signed(&built).unwrap();
        assert_ne!(renewed, first);
        assert_eq!(checks(&ca, &renewed, "maknae-egress").graph, signed.graph);
        fx.enroll("suga", 2003);
        fx.graphs.accepted(fx.read(), None);
        fx.graphs.build_pending().await;
        let newer = fx.built(&Component::Egress).unwrap();
        let next = fx.graphs.signed(&newer).unwrap();
        assert_ne!(checks(&ca, &next, "maknae-egress").graph, signed.graph);
        assert_eq!(fx.graphs.signed(&newer).unwrap(), next);
        *slot.lock().unwrap() = None;
        let none = Err("no certificate is held".to_owned());
        assert_eq!(fx.graphs.signed(&newer), none);
    }

    fn refused(v: GraphVersion) -> GraphReport {
        GraphReport {
            received: Some(v),
            applied: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_reconnects_is_journalled_once_per_version() {
        let fx = Fx::new("reconnects");
        fx.built_all().await;
        let egress = Component::Egress;
        let built = fx.built(&egress).unwrap();
        let mut sending = Sending::new(&fx.graphs, &egress);
        sending.want(Some(Arc::clone(&built)));
        let line = sending.reported(refused(built.version)).unwrap();
        assert_eq!(
            line,
            format!(
                "maknaed: graph: maknae-egress received graph {} and did not apply it",
                &hex(&built.version.0 .0)[..12]
            )
        );
        assert_eq!(sending.reported(refused(built.version)), None);
        drop(sending);
        let mut others = members();
        others.remove(&egress);
        fx.graphs.hold(&others);
        fx.graphs.hold(&members());
        fx.graphs.build_pending().await;
        let again = fx.built(&egress).unwrap();
        assert_eq!(again.version, built.version);
        let mut sending = Sending::new(&fx.graphs, &egress);
        sending.want(Some(again));
        assert_eq!(sending.reported(refused(built.version)), None);

        let fx = Fx::with("reconnects-large", &[("providers", &too_large())]);
        assert_eq!(fx.built_all().await.len(), 1);
        let mut others = members();
        others.remove(&egress);
        fx.graphs.hold(&others);
        assert_eq!(fx.built_all().await, Vec::<String>::new());
        assert!(fx.graphs.wanted(&egress).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn the_running_links_build_a_seated_persons_graph_and_hear_their_newest_session() {
        let fx = Fx::new("running");
        let desired = crate::desired::Desired::in_memory(7).unwrap();
        desired
            .graphs()
            .serve(TRUST_DOMAIN, fx.runs.clone(), fx.read());
        let view = Arc::new(crate::enrollment::FixedEnrollment(Default::default()));
        let tasks = Arc::new(crate::task::TaskStore::new());
        let control =
            crate::desired::control_for_test(tasks, view, Arc::clone(&desired), BTreeMap::new());
        let person = Component::PersonHelper(PERSON);
        control.links.seat(PERSON);
        let mut wanted = desired.graphs().wanted(&person).unwrap();
        tokio::time::timeout(Duration::from_secs(60), wanted.wait_for(Option::is_some))
            .await
            .expect("the links' builder builds it")
            .unwrap();
        let older = control.links.seat(PERSON);
        let newer = control.links.seat(PERSON);
        let mut held = Sending::of(desired.graphs(), &person, newer.graph);
        let displaced = Sending::of(desired.graphs(), &person, older.graph);
        let report = applied(wanted.borrow().as_ref().unwrap().version);
        held.reported(report);
        drop(displaced);
        assert_eq!(desired.graphs().report(&person), Some(report));
    }

    #[test]
    fn a_graph_that_cannot_be_signed_is_journalled_once_until_it_is() {
        let fx = Fx::new("unsigned");
        let line = |why| fx.graphs.unsigned(&Component::Proxy, why);
        let first = "maknaed: graph: maknae-proxy cannot be signed: sentinel-944";
        assert_eq!(line(Some("sentinel-944")).as_deref(), Some(first));
        assert_eq!(line(Some("sentinel-944")), None);
        assert_eq!(line(None), None);
        assert_eq!(line(Some("sentinel-944")).as_deref(), Some(first));
    }

    async fn sends_nothing(sending: &mut Sending, within: Duration) -> bool {
        tokio::time::timeout(within, sending.part()).await.is_err()
    }

    #[tokio::test(start_paused = true)]
    async fn a_report_made_before_its_graph_is_wanted_counts_once_it_is() {
        let fx = Fx::new("early");
        fx.built_all().await;
        let ca = TestCa::new(KEY);
        let slot = Arc::new(Mutex::new(Some(ca.kernel(KEY, None))));
        fx.graphs.sign_with(identity_in(&slot));
        let egress = Component::Egress;
        let built = fx.built(&egress).unwrap();
        let hour = Duration::from_secs(3600);

        let mut holds = Sending::new(&fx.graphs, &egress);
        assert_eq!(holds.want(None), None);
        assert_eq!(holds.reported(applied(built.version)), None);
        assert_eq!(holds.want(Some(Arc::clone(&built))), None);
        assert!(sends_nothing(&mut holds, hour).await);

        assert_eq!(holds.reported(GraphReport::default()), None);
        assert!(sends_nothing(&mut holds, Duration::from_millis(4999)).await);
        assert!(!sends_nothing(&mut holds, Duration::from_secs(1)).await);

        let mut refuses = Sending::new(&fx.graphs, &egress);
        refuses.reported(refused(built.version));
        let line = refuses.want(Some(built)).unwrap();
        assert!(line.ends_with("and did not apply it"), "{line}");
        assert!(!sends_nothing(&mut refuses, hour).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_report_from_a_displaced_session_is_ignored() {
        let fx = Fx::new("displaced");
        fx.built_all().await;
        let c = Component::PersonHelper(PERSON);
        let v = fx.version(&c).unwrap();
        let mut older = Sending::new(&fx.graphs, &c);
        let mut newer = Sending::new(&fx.graphs, &c);
        let applied = GraphReport {
            received: Some(v),
            applied: Some(v),
        };
        newer.reported(applied);
        older.reported(GraphReport::default());
        assert_eq!(fx.graphs.report(&c), Some(applied));
        drop(older);
        assert_eq!(fx.graphs.report(&c), Some(applied));
        drop(newer);
        assert_eq!(
            fx.graphs.report(&c),
            None,
            "a closed session's report is forgotten"
        );
    }

    fn applied(v: GraphVersion) -> GraphReport {
        GraphReport {
            received: Some(v),
            applied: Some(v),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_view_says_which_components_are_current_and_only_counts_agents_and_people() {
        let fx = Fx::new("view");
        assert_eq!(fx.graphs.view(), Vec::<String>::new());
        fx.graphs.hold(&[Component::Egress].into());
        assert_eq!(fx.graphs.view(), ["graph:egress=behind"]);
        let suga = Component::Helper {
            agent: agent("suga"),
            uid: 2003,
        };
        let other = Component::PersonHelper(PERSON + 1);
        let mut all = members();
        all.extend([suga.clone(), other.clone()]);
        fx.graphs.hold(&all);
        assert_eq!(fx.graphs.build_pending().await, Vec::<String>::new());
        let v = |c: &Component| fx.version(c).unwrap();
        let old = v(&Component::Egress);
        let open = |c: &Component, report: Option<GraphReport>| {
            let mut s = Sending::new(&fx.graphs, c);
            s.want(fx.built(c));
            if let Some(r) = report {
                s.reported(r);
            }
            s
        };
        let _sessions = [
            open(&Component::Egress, Some(applied(old))),
            open(&Component::Proxy, Some(refused(v(&Component::Proxy)))),
            open(&Component::Runner(Audience::People), None),
            open(&helper("hobi"), Some(applied(v(&helper("hobi"))))),
            open(&suga, None),
            open(
                &Component::PersonHelper(PERSON),
                Some(applied(v(&Component::PersonHelper(PERSON)))),
            ),
            open(&other, Some(applied(old))),
        ];
        let lines = fx.graphs.view();
        assert_eq!(
            lines,
            [
                "graph:runner-people=behind",
                "graph:runner-agents=behind",
                "graph:egress=current",
                "graph:proxy=behind",
                "graph_agents=1/2",
                "graph_people=1/2",
            ]
        );
        for line in &lines {
            for named in ["hobi", "suga", "1000", "1001", "2001", "2003"] {
                assert!(!line.contains(named), "{line}");
            }
        }
    }
}
