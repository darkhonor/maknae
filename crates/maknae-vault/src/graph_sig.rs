//! The kernel-signed component policy graph (#943, ADR-0044 decision 3): a component holds a
//! graph only as `maknaed` signed it, for that component on that host.
use crate::task_sig::{signature_over, verify_signed, TaskSignatureError};
use crate::{ControlTrust, PlaneIdentity, VaultError};
use maknae_graph::component::{decode, ComponentGraph, MAX_BYTES};
use maknae_proto::component::{graph_signing_bytes, SignedGraphFrame, SIGNED_GRAPH_MAX};
use maknae_proto::launch_wire::{decode_frame, encode_frame};
use maknae_proto::{Bytes, TaskSignature, TASK_SIGNATURE_MAX_BYTES};
use std::sync::Arc;
use std::time::Duration;

const _: () = assert!(SIGNED_GRAPH_MAX == MAX_BYTES + TASK_SIGNATURE_MAX_BYTES + 128);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGraph {
    pub graph: Vec<u8>,
    pub signature: TaskSignature,
}

impl SignedGraph {
    pub fn version(&self) -> [u8; 48] {
        maknae_crypto::sha384(&self.graph)
    }

    /// One length-prefixed [`SignedGraphFrame`].
    pub fn to_wire(&self) -> Result<Arc<[u8]>, VaultError> {
        let frame = SignedGraphFrame {
            graph: Bytes::new(self.graph.clone().into()),
            signature: self.signature.clone(),
        };
        let whole =
            encode_frame(&frame).map_err(|e| VaultError::Crypto(format!("graph frame: {e}")))?;
        Ok(whole.as_slice().into())
    }

    pub fn from_wire(whole: &[u8]) -> Option<Self> {
        let mut frame = decode_frame::<SignedGraphFrame>(whole).ok()?;
        Some(Self {
            graph: std::mem::take(&mut *frame.graph.0),
            signature: frame.signature,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphSignatureError {
    Algorithm,
    NotKernel,
    BadSignature,
    Malformed,
    AnotherComponent,
    AnotherHost,
}

pub fn sign_graph(identity: &PlaneIdentity, graph: Vec<u8>) -> Result<SignedGraph, VaultError> {
    decode(&graph).map_err(|e| VaultError::Crypto(format!("graph signing bytes: {e}")))?;
    let signature = signature_over(identity, &graph_signing_bytes(&graph))?;
    Ok(SignedGraph { graph, signature })
}

pub fn check_graph(
    trust: &ControlTrust,
    trust_domain: &str,
    component: &str,
    signed: &SignedGraph,
    now: Duration,
) -> Result<ComponentGraph, GraphSignatureError> {
    if signed.graph.len() > MAX_BYTES {
        return Err(GraphSignatureError::Malformed);
    }
    let msg = graph_signing_bytes(&signed.graph);
    verify_signed(trust, trust_domain, &signed.signature, &msg, now).map_err(|e| match e {
        TaskSignatureError::Algorithm => GraphSignatureError::Algorithm,
        TaskSignatureError::NotKernel => GraphSignatureError::NotKernel,
        TaskSignatureError::BadSignature => GraphSignatureError::BadSignature,
        TaskSignatureError::Encoding
        | TaskSignatureError::AgentMismatch
        | TaskSignatureError::TaskMismatch => GraphSignatureError::Malformed,
    })?;
    let graph = decode(&signed.graph).map_err(|_| GraphSignatureError::Malformed)?;
    if graph.component != component {
        return Err(GraphSignatureError::AnotherComponent);
    }
    if graph.host != trust_domain {
        return Err(GraphSignatureError::AnotherHost);
    }
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_enroll::AgentId;
    use crate::test_pki::{TestCa, TRUST_DOMAIN};
    use crate::Plane;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_graph::component::{encode, Provider};
    use maknae_proto::launch::LAUNCH_SIGNING_CONTEXT;
    use maknae_proto::{TASK_ADDENDUM_SIGNING_CONTEXT, TASK_SIGNING_CONTEXT};

    const KEY: PlaneKey = PlaneKey::MlDsa87;
    const EGRESS: &str = "maknae-egress";

    fn graph(component: &str, host: &str, endpoint: &str) -> ComponentGraph {
        ComponentGraph {
            component: component.into(),
            host: host.into(),
            policy: [7; 48],
            providers: vec![Provider {
                name: "anthropic".into(),
                endpoint: endpoint.into(),
            }],
            tools: Vec::new(),
        }
    }

    fn egress() -> ComponentGraph {
        graph(EGRESS, TRUST_DOMAIN, "https://api.sentinel-943.example/v1")
    }

    fn now() -> Duration {
        maknae_io::now_since_epoch().unwrap()
    }

    fn check(ca: &TestCa, signed: &SignedGraph) -> Result<ComponentGraph, GraphSignatureError> {
        check_graph(&ca.trust(), TRUST_DOMAIN, EGRESS, signed, now())
    }

    fn signed(ca: &TestCa, g: &ComponentGraph) -> SignedGraph {
        sign_graph(&ca.kernel(KEY, None), encode(g).unwrap()).unwrap()
    }

    fn flipped(bytes: &mut [u8]) {
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
    }

    #[test]
    fn a_signed_graph_checks_and_comes_back_decoded() {
        let ca = TestCa::new(KEY);
        let s = signed(&ca, &egress());
        assert_eq!(s.graph, encode(&egress()).unwrap());
        assert_eq!(s.signature.alg, KEY.as_str());
        assert_eq!(check(&ca, &s), Ok(egress()));
    }

    #[test]
    fn a_signed_graph_survives_its_wire_form_and_still_checks() {
        let ca = TestCa::new(KEY);
        let s = signed(&ca, &egress());
        let whole = s.to_wire().unwrap();
        let read = SignedGraph::from_wire(&whole).unwrap();
        assert_eq!(read, s);
        assert_eq!(check(&ca, &read), Ok(egress()));
        assert_eq!(SignedGraph::from_wire(&whole[..whole.len() - 1]), None);
        assert_eq!(SignedGraph::from_wire(&[&whole[..], &[0]].concat()), None);
        let oversize = SignedGraph {
            graph: vec![0; SIGNED_GRAPH_MAX],
            ..s
        };
        assert!(matches!(oversize.to_wire(), Err(VaultError::Crypto(_))));
    }

    #[test]
    fn one_content_has_one_version_across_two_signings() {
        let ca = TestCa::new(KEY);
        let (first, second) = (signed(&ca, &egress()), signed(&ca, &egress()));
        assert_ne!(first.signature, second.signature);
        assert_eq!(check(&ca, &second), Ok(egress()));
        assert_eq!(first.version(), second.version());
        assert_eq!(first.version(), maknae_crypto::sha384(&first.graph));
        let mut resigned = first.clone();
        flipped(&mut resigned.signature.sig.0);
        assert_eq!(resigned.version(), first.version());
        let moved = graph(EGRESS, TRUST_DOMAIN, "https://api.sentinel-943.example/v2");
        assert_ne!(signed(&ca, &moved).version(), first.version());
    }

    #[test]
    fn an_altered_graph_or_signature_does_not_check() {
        let ca = TestCa::new(KEY);
        let s = signed(&ca, &egress());
        let other = graph(EGRESS, TRUST_DOMAIN, "https://sentinel-943.example.net/v1");
        let mut swapped = s.clone();
        swapped.graph = encode(&other).unwrap();
        let mut graph_byte = s.clone();
        flipped(&mut graph_byte.graph);
        let mut sig_byte = s;
        flipped(&mut sig_byte.signature.sig.0);
        for altered in [swapped, graph_byte, sig_byte] {
            assert_eq!(check(&ca, &altered), Err(GraphSignatureError::BadSignature));
        }
    }

    #[test]
    fn a_graph_signed_by_anything_but_the_kernel_does_not_check() {
        let ca = TestCa::new(KEY);
        let agent = ca.agent(&AgentId::parse("suga").unwrap(), KEY);
        let egress_leaf = ca.leaf(&Plane::Egress.uri_san(TRUST_DOMAIN), KEY, None);
        let foreign = TestCa::new(KEY).kernel(KEY, None);
        for leaf in [agent, egress_leaf, foreign] {
            let s = sign_graph(&leaf, encode(&egress()).unwrap()).unwrap();
            assert_eq!(check(&ca, &s), Err(GraphSignatureError::NotKernel));
        }
    }

    #[test]
    fn a_signature_made_for_a_launch_a_task_or_an_addendum_does_not_check() {
        let ca = TestCa::new(KEY);
        let kernel = ca.kernel(KEY, None);
        let bytes = encode(&egress()).unwrap();
        let other = [
            LAUNCH_SIGNING_CONTEXT,
            TASK_SIGNING_CONTEXT,
            TASK_ADDENDUM_SIGNING_CONTEXT,
            b"",
        ];
        for context in other {
            let signature = signature_over(&kernel, &[context, &bytes].concat()).unwrap();
            let spliced = SignedGraph {
                graph: bytes.clone(),
                signature,
            };
            assert_eq!(
                check(&ca, &spliced),
                Err(GraphSignatureError::BadSignature),
                "{context:?}"
            );
        }
    }

    #[test]
    fn a_graph_for_another_component_or_another_host_does_not_check() {
        let ca = TestCa::new(KEY);
        let endpoint = "https://api.sentinel-943.example/v1";
        let proxy = signed(&ca, &graph("maknae-proxy", TRUST_DOMAIN, endpoint));
        assert_eq!(
            check(&ca, &proxy),
            Err(GraphSignatureError::AnotherComponent)
        );
        let elsewhere = signed(&ca, &graph(EGRESS, "sentinel-943-host", endpoint));
        assert_eq!(
            check(&ca, &elsewhere),
            Err(GraphSignatureError::AnotherHost)
        );
    }

    #[test]
    fn signed_bytes_that_are_no_graph_do_not_check_and_are_never_signed() {
        let ca = TestCa::new(KEY);
        let kernel = ca.kernel(KEY, None);
        let junk = b"sentinel-943-junk".to_vec();
        let signature = signature_over(&kernel, &graph_signing_bytes(&junk)).unwrap();
        let s = SignedGraph {
            graph: junk.clone(),
            signature,
        };
        assert_eq!(check(&ca, &s), Err(GraphSignatureError::Malformed));
        assert!(matches!(
            sign_graph(&kernel, junk),
            Err(VaultError::Crypto(_))
        ));
        let mut unknown = signed(&ca, &egress());
        unknown.signature.alg = "ed25519".into();
        assert_eq!(check(&ca, &unknown), Err(GraphSignatureError::Algorithm));
    }

    #[test]
    fn a_graph_over_the_cap_is_malformed_before_its_signature_is_checked() {
        let ca = TestCa::new(KEY);
        let mut g = egress();
        g.providers[0].endpoint = "e".into();
        let base = encode(&g).unwrap().len();
        g.providers[0].endpoint = "e".repeat(1 + MAX_BYTES - base);
        let at_cap = signed(&ca, &g);
        assert_eq!(at_cap.graph.len(), MAX_BYTES);
        assert_eq!(check(&ca, &at_cap), Ok(g));
        let mut over = at_cap;
        over.graph.push(0);
        assert_eq!(check(&ca, &over), Err(GraphSignatureError::Malformed));
    }
}
