//! A member's policy graph (#944, ADR-0044 decision 4): held only as this host's kernel signed it
//! for this component, and valid only while the last beat named it.
use crate::graph_sig::{check_graph, GraphSignatureError, SignedGraph};
use crate::ControlTrust;
use maknae_graph::component::ComponentGraph;
use maknae_proto::desired::{GraphReport, GraphVersion, GRAPH_VALID_FOR};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// A checked whole, or the version it named, if any, and why it was refused.
pub type Checked = Result<(GraphVersion, ComponentGraph), (Option<GraphVersion>, &'static str)>;

#[derive(Debug)]
pub struct GraphHold {
    trust: Arc<ControlTrust>,
    trust_domain: String,
    component: String,
    held: Mutex<Held>,
    changed: watch::Sender<()>,
}

#[derive(Debug, Default)]
struct Held {
    graph: Option<(GraphVersion, Arc<ComponentGraph>)>,
    received: Option<GraphVersion>,
    named: Option<(GraphVersion, Instant)>,
}

fn refused(e: GraphSignatureError) -> &'static str {
    match e {
        GraphSignatureError::Algorithm => "its signature's algorithm is not the plane's",
        GraphSignatureError::NotKernel => "it is not signed by this host's kernel",
        GraphSignatureError::BadSignature => "its signature does not match it",
        GraphSignatureError::Malformed => "it is not a component graph",
        GraphSignatureError::AnotherComponent => "it is another component's graph",
        GraphSignatureError::AnotherHost => "it is another host's graph",
    }
}

impl GraphHold {
    pub fn new(trust: Arc<ControlTrust>, trust_domain: &str, component: &str) -> Arc<Self> {
        Arc::new(Self {
            trust,
            trust_domain: trust_domain.into(),
            component: component.into(),
            held: Mutex::new(Held::default()),
            changed: watch::Sender::new(()),
        })
    }

    // Every write under the lock replaces a field whole, so a panicking holder leaves it whole.
    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A beat: the version it named, from now, or none.
    pub fn named(&self, version: Option<GraphVersion>) {
        self.held().named = version.map(|v| (v, Instant::now()));
        self.changed.send_replace(());
    }

    /// Checks one gathered whole; blocking, and stores nothing.
    pub fn check(&self, whole: &[u8]) -> Checked {
        let signed = SignedGraph::from_wire(whole).ok_or((None, "it is not a signed graph"))?;
        let version = GraphVersion::from(signed.version());
        let now = maknae_io::now_since_epoch()
            .map_err(|_| (Some(version), "the clock cannot be read"))?;
        check_graph(
            &self.trust,
            &self.trust_domain,
            &self.component,
            &signed,
            now,
        )
        .map(|graph| (version, graph))
        .map_err(|e| (Some(version), refused(e)))
    }

    /// Holds a checked graph; a refusal keeps the graph held, and is returned.
    pub fn take(&self, checked: Checked) -> Option<&'static str> {
        match checked {
            Ok((version, graph)) => {
                {
                    let mut held = self.held();
                    held.graph = Some((version, Arc::new(graph)));
                    held.received = Some(version);
                }
                self.changed.send_replace(());
                None
            }
            Err((version, why)) => {
                if version.is_some() {
                    self.held().received = version;
                }
                Some(why)
            }
        }
    }

    pub fn valid(&self) -> Option<Arc<ComponentGraph>> {
        self.versioned().map(|(_, graph)| graph)
    }

    fn versioned(&self) -> Option<(GraphVersion, Arc<ComponentGraph>)> {
        let held = self.held();
        let (version, graph) = held.graph.as_ref()?;
        let (named, at) = held.named?;
        (named == *version && at.elapsed() < GRAPH_VALID_FOR).then(|| (*version, Arc::clone(graph)))
    }

    /// The valid graph, once one `admits`; at the end of `within`, whatever graph is valid then.
    pub async fn admitting(
        &self,
        within: Duration,
        admits: impl Fn(&ComponentGraph) -> bool,
    ) -> Option<(GraphVersion, Arc<ComponentGraph>)> {
        let mut changed = self.changed.subscribe();
        let until = Instant::now() + within;
        loop {
            match self.versioned() {
                Some(valid) if admits(&valid.1) => return Some(valid),
                _ => {}
            }
            tokio::select! {
                _ = changed.changed() => {}
                () = tokio::time::sleep_until(until) => return self.versioned(),
            }
        }
    }

    /// How many waits are in [`Self::admitting`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn waiting(&self) -> usize {
        self.changed.receiver_count()
    }

    pub fn report(&self) -> GraphReport {
        let held = self.held();
        GraphReport {
            received: held.received,
            applied: held.graph.as_ref().map(|(version, _)| *version),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_enroll::AgentId;
    use crate::graph_sig::sign_graph;
    use crate::task_sig::signature_over;
    use crate::test_pki::{TestCa, TRUST_DOMAIN};
    use crate::PlaneIdentity;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_graph::component::{encode, Provider};
    use maknae_proto::component::{graph_signing_bytes, person_graph_name};
    use std::time::Duration;

    const KEY: PlaneKey = PlaneKey::MlDsa87;
    const EGRESS: &str = "maknae-egress";

    fn graph(component: &str, host: &str, endpoint: &str) -> ComponentGraph {
        ComponentGraph {
            component: component.into(),
            host: host.into(),
            policy: [9; 48],
            providers: vec![Provider {
                name: "anthropic".into(),
                endpoint: endpoint.into(),
            }],
            tools: Vec::new(),
        }
    }

    fn egress(endpoint: &str) -> ComponentGraph {
        graph(EGRESS, TRUST_DOMAIN, endpoint)
    }

    fn signed_by(identity: &PlaneIdentity, g: &ComponentGraph) -> SignedGraph {
        sign_graph(identity, encode(g).unwrap()).unwrap()
    }

    fn wire(s: &SignedGraph) -> Vec<u8> {
        s.to_wire().unwrap().to_vec()
    }

    fn version(s: &SignedGraph) -> GraphVersion {
        GraphVersion::from(s.version())
    }

    /// A holder for `component` holding `g`, and the version it holds.
    fn holding(ca: &TestCa, component: &str, g: &ComponentGraph) -> (Arc<GraphHold>, GraphVersion) {
        let hold = GraphHold::new(ca.trust(), TRUST_DOMAIN, component);
        let s = signed_by(&ca.kernel(KEY, None), g);
        assert_eq!(hold.take(hold.check(&wire(&s))), None);
        (hold, version(&s))
    }

    fn report(received: GraphVersion, applied: GraphVersion) -> GraphReport {
        GraphReport {
            received: Some(received),
            applied: Some(applied),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_graph_is_valid_only_while_the_last_beat_named_it_within_90_seconds() {
        let ca = TestCa::new(KEY);
        let g = egress("https://api.sentinel-944.example/v1");
        let (hold, v) = holding(&ca, EGRESS, &g);
        assert_eq!(hold.report(), report(v, v));
        assert_eq!(hold.valid(), None, "held and never named");
        hold.named(Some(v));
        assert_eq!(hold.valid().as_deref(), Some(&g));
        tokio::time::advance(GRAPH_VALID_FOR - Duration::from_millis(1)).await;
        assert_eq!(hold.valid().as_deref(), Some(&g));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(hold.valid(), None, "90 s after the beat");
        hold.named(Some(v));
        assert_eq!(hold.valid().as_deref(), Some(&g));

        let next = egress("https://api.sentinel-944.example/v2");
        let s = signed_by(&ca.kernel(KEY, None), &next);
        assert_eq!(hold.take(hold.check(&wire(&s))), None);
        assert_eq!(hold.report(), report(version(&s), version(&s)));
        assert_eq!(hold.valid(), None, "the beat named the graph replaced");
        hold.named(Some(version(&s)));
        assert_eq!(hold.valid().as_deref(), Some(&next));
    }

    #[tokio::test(start_paused = true)]
    async fn a_beat_naming_another_version_or_none_ends_validity_and_the_graph_stays_held() {
        let ca = TestCa::new(KEY);
        let (hold, v) = holding(&ca, EGRESS, &egress("https://api.sentinel-944.example/v1"));
        let other = GraphVersion::from([0x44; 48]);
        for named in [Some(other), None] {
            hold.named(Some(v));
            assert!(hold.valid().is_some());
            hold.named(named);
            assert_eq!(hold.valid(), None, "{named:?}");
            assert_eq!(hold.report(), report(v, v), "{named:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_graph_for_another_component_person_host_or_signer_is_refused_and_the_old_one_stays()
    {
        let ca = TestCa::new(KEY);
        let kernel = ca.kernel(KEY, None);
        let endpoint = "https://api.sentinel-944.example/v1";
        let own = egress(endpoint);
        let moved = egress("https://api.sentinel-944.example/v2");
        let suga = ca.agent(&AgentId::parse("suga").unwrap(), KEY);
        let foreign = TestCa::new(KEY).kernel(KEY, None);
        let expired = ca.kernel(KEY, Some((2000, 2001)));
        let mut altered = signed_by(&kernel, &moved);
        let last = altered.graph.len() - 1;
        altered.graph[last] ^= 1;
        let mut algorithm = signed_by(&kernel, &moved);
        algorithm.signature.alg = "ed25519".into();
        let junk = b"sentinel-944-junk".to_vec();
        let junk = SignedGraph {
            signature: signature_over(&kernel, &graph_signing_bytes(&junk)).unwrap(),
            graph: junk,
        };
        let cases = [
            (
                signed_by(&kernel, &graph("maknae-proxy", TRUST_DOMAIN, endpoint)),
                "it is another component's graph",
            ),
            (
                signed_by(&kernel, &graph(EGRESS, "sentinel-944-host", endpoint)),
                "it is another host's graph",
            ),
            (
                signed_by(&suga, &moved),
                "it is not signed by this host's kernel",
            ),
            (
                signed_by(&foreign, &moved),
                "it is not signed by this host's kernel",
            ),
            (
                signed_by(&expired, &moved),
                "it is not signed by this host's kernel",
            ),
            (altered, "its signature does not match it"),
            (algorithm, "its signature's algorithm is not the plane's"),
            (junk, "it is not a component graph"),
        ];
        for (refused, why) in cases {
            let (hold, old) = holding(&ca, EGRESS, &own);
            hold.named(Some(old));
            let checked = hold.check(&wire(&refused));
            assert_eq!(checked, Err((Some(version(&refused)), why)), "{why}");
            assert_eq!(hold.take(checked), Some(why));
            assert_eq!(hold.report(), report(version(&refused), old), "{why}");
            assert_eq!(hold.valid().as_deref(), Some(&own), "{why}");
        }

        let person = |uid| graph(&person_graph_name(uid), TRUST_DOMAIN, endpoint);
        let (hold, old) = holding(&ca, &person_graph_name(1000), &person(1000));
        let theirs = signed_by(&kernel, &person(1001));
        let why = hold.take(hold.check(&wire(&theirs)));
        assert_eq!(why, Some("it is another component's graph"));
        assert_eq!(hold.report(), report(version(&theirs), old));
    }

    const WITHIN: Duration = Duration::from_secs(5);

    fn waiting_for(
        hold: &Arc<GraphHold>,
        admits: fn(&ComponentGraph) -> bool,
    ) -> tokio::task::JoinHandle<Option<(GraphVersion, Arc<ComponentGraph>)>> {
        let hold = Arc::clone(hold);
        tokio::spawn(async move { hold.admitting(WITHIN, admits).await })
    }

    fn lists_v2(g: &ComponentGraph) -> bool {
        g.providers[0].endpoint.ends_with("/v2")
    }

    #[tokio::test(start_paused = true)]
    async fn a_valid_graph_it_admits_is_returned_at_once() {
        let ca = TestCa::new(KEY);
        let g = egress("https://api.sentinel-946.example/v1");
        let (hold, v) = holding(&ca, EGRESS, &g);
        hold.named(Some(v));
        let start = Instant::now();
        assert_eq!(
            hold.admitting(WITHIN, |_| true).await,
            Some((v, Arc::new(g)))
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_graph_is_not_admitted_and_a_later_beat_is() {
        let ca = TestCa::new(KEY);
        let g = egress("https://api.sentinel-946.example/v1");
        let (hold, v) = holding(&ca, EGRESS, &g);
        hold.named(Some(v));
        tokio::time::advance(GRAPH_VALID_FOR).await;
        assert_eq!(hold.admitting(WITHIN, |_| true).await, None, "expired");

        let start = Instant::now();
        let waiting = waiting_for(&hold, |_| true);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        assert_eq!(hold.waiting(), 1);
        hold.named(Some(v));
        assert_eq!(waiting.await.unwrap(), Some((v, Arc::new(g))));
        assert!(start.elapsed() < WITHIN, "the beat woke the wait");
        assert_eq!(hold.waiting(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_wakes_for_a_graph_its_beat_already_named() {
        let ca = TestCa::new(KEY);
        let (hold, v1) = holding(&ca, EGRESS, &egress("https://api.sentinel-946.example/v1"));
        let next = egress("https://api.sentinel-946.example/v2");
        let s = signed_by(&ca.kernel(KEY, None), &next);
        hold.named(Some(version(&s)));
        let start = Instant::now();
        let waiting = waiting_for(&hold, lists_v2);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        assert_eq!(hold.take(hold.check(&wire(&s))), None);
        assert_eq!(waiting.await.unwrap(), Some((version(&s), Arc::new(next))));
        assert!(start.elapsed() < WITHIN, "the graph woke the wait");
        assert_ne!(v1, version(&s));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_rereads_validity_after_a_graph_its_beat_has_not_named() {
        let ca = TestCa::new(KEY);
        let (hold, v1) = holding(&ca, EGRESS, &egress("https://api.sentinel-946.example/v1"));
        hold.named(Some(v1));
        let next = egress("https://api.sentinel-946.example/v2");
        let s = signed_by(&ca.kernel(KEY, None), &next);
        let start = Instant::now();
        let waiting = waiting_for(&hold, lists_v2);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(hold.take(hold.check(&wire(&s))), None);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished(), "held, and no beat named it");
        hold.named(Some(version(&s)));
        assert_eq!(waiting.await.unwrap(), Some((version(&s), Arc::new(next))));
        assert!(start.elapsed() < WITHIN, "the beat woke the wait");
    }

    #[tokio::test(start_paused = true)]
    async fn at_its_bound_a_wait_returns_the_valid_graph_it_did_not_admit_or_none() {
        let ca = TestCa::new(KEY);
        let g = egress("https://api.sentinel-946.example/v1");
        let (hold, v) = holding(&ca, EGRESS, &g);
        let start = Instant::now();
        assert_eq!(hold.admitting(WITHIN, |_| true).await, None, "never named");
        assert_eq!(start.elapsed(), WITHIN);
        hold.named(Some(v));
        let start = Instant::now();
        assert_eq!(
            hold.admitting(WITHIN, lists_v2).await,
            Some((v, Arc::new(g)))
        );
        assert_eq!(start.elapsed(), WITHIN);
        assert_eq!(hold.waiting(), 0);
    }

    #[test]
    fn a_holder_starts_with_none() {
        let ca = TestCa::new(KEY);
        let hold = GraphHold::new(ca.trust(), TRUST_DOMAIN, EGRESS);
        assert_eq!(hold.report(), GraphReport::default());
        hold.named(Some(GraphVersion::from([1; 48])));
        assert_eq!(hold.valid(), None);
        assert_eq!(hold.report(), GraphReport::default());
    }

    #[test]
    fn a_whole_that_is_not_a_signed_graph_is_dropped_and_received_stays() {
        let ca = TestCa::new(KEY);
        let (hold, v) = holding(&ca, EGRESS, &egress("https://api.sentinel-944.example/v1"));
        let whole = wire(&signed_by(
            &ca.kernel(KEY, None),
            &egress("https://api.sentinel-944.example/v2"),
        ));
        for cut in [&whole[..whole.len() - 1], b"sentinel-944"] {
            let checked = hold.check(cut);
            assert_eq!(checked, Err((None, "it is not a signed graph")));
            assert_eq!(hold.take(checked), Some("it is not a signed graph"));
            assert_eq!(hold.report(), report(v, v));
        }
    }
}
