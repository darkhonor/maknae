//! The kernel-signed `tool.launch` obligation (#771): the helper launches only what the kernel
//! signed, so a front end cannot forge or edit a launch.
use crate::task_sig::{signature_over, verify_signed, TaskSignatureError};
use crate::{ControlTrust, PlaneIdentity, VaultError};
use maknae_proto::launch::launch_signing_bytes;
use maknae_proto::WireObligation;
use std::time::Duration;

const LAUNCH_ID: &str = "tool.launch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchSignatureError {
    NotLaunch,
    Unsigned,
    Algorithm,
    NotKernel,
    KeyMismatch,
    BadSignature,
    Encoding,
}

pub fn sign_launch(
    identity: &PlaneIdentity,
    mut ob: WireObligation,
) -> Result<WireObligation, VaultError> {
    let msg = launch_signing_bytes(&ob)
        .map_err(|e| VaultError::Crypto(format!("launch signing bytes: {}", e.category())))?;
    ob.signature = Some(signature_over(identity, &msg)?);
    Ok(ob)
}

pub fn verify_launch(
    trust: &ControlTrust,
    trust_domain: &str,
    ob: &WireObligation,
    now: Duration,
) -> Result<(), LaunchSignatureError> {
    if ob.id != LAUNCH_ID {
        return Err(LaunchSignatureError::NotLaunch);
    }
    let sig = ob
        .signature
        .as_ref()
        .ok_or(LaunchSignatureError::Unsigned)?;
    let msg = launch_signing_bytes(ob).map_err(|_| LaunchSignatureError::Encoding)?;
    verify_signed(trust, trust_domain, sig, &msg, now).map_err(|e| match e {
        TaskSignatureError::Algorithm => LaunchSignatureError::Algorithm,
        TaskSignatureError::NotKernel => LaunchSignatureError::NotKernel,
        TaskSignatureError::KeyMismatch => LaunchSignatureError::KeyMismatch,
        TaskSignatureError::BadSignature => LaunchSignatureError::BadSignature,
        TaskSignatureError::Encoding
        | TaskSignatureError::AgentMismatch
        | TaskSignatureError::TaskMismatch => LaunchSignatureError::Encoding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_enroll::AgentId;
    use crate::test_pki::{TestCa, TRUST_DOMAIN};
    use crate::Plane;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_proto::WireAttr;
    use std::collections::BTreeMap;

    const KEY: PlaneKey = PlaneKey::MlDsa87;

    fn str_(v: &str) -> WireAttr {
        WireAttr::Str(v.to_string())
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    fn launch() -> WireObligation {
        let params: [(&str, WireAttr); 42] = [
            ("entry", str_("github-read")),
            ("program", str_("gh")),
            ("mode", str_("shape")),
            ("shape", str_("pr.view")),
            ("image.ref", str_("registry.example/gh@sha256:00")),
            ("image.verify.signature", str_("required")),
            ("image.verify.sbom", str_("optional")),
            ("isolation", str_("container")),
            ("network.via", str_("maknae-proxy")),
            ("network.sites", WireAttr::Set(list(&["github.com"]))),
            ("credential", str_("read")),
            ("workspace.mode", str_("ro")),
            ("workspace.root", str_("/home/alice/projects/x")),
            ("resources.cpus", str_("2")),
            ("resources.memory", str_("1Gi")),
            ("lifetime.max", str_("10m")),
            ("timeout", str_("2m")),
            ("output", str_("1MiB")),
            ("output_to_model", str_("status_only")),
            ("volumes.name", WireAttr::List(list(&["cache"]))),
            ("volumes.access", WireAttr::List(list(&["rw"]))),
            ("volumes.scope", WireAttr::List(list(&["task"]))),
            ("shape.sha384", str_(&"a".repeat(96))),
            ("grammar.sha384", str_(&"b".repeat(96))),
            ("argv", WireAttr::List(list(&["pr", "view", "7"]))),
            ("stdin.sha384", str_(&"c".repeat(96))),
            (
                "files.path",
                WireAttr::List(list(&["/run/maknae/slots/body"])),
            ),
            ("files.sha384", WireAttr::List(list(&[&"d".repeat(96)]))),
            ("forge.base", WireAttr::Set(list(&["read"]))),
            ("forge.head", WireAttr::Set(vec![])),
            ("task", str_("t-771")),
            ("subject.uid", WireAttr::Int(1000)),
            ("invocation.id", str_(&"ab".repeat(16))),
            ("deadline", WireAttr::Int(1_800_000_000_000)),
            ("issued", WireAttr::Int(1_799_999_000_000)),
            ("conversation", str_("sentinel-771-conv")),
            ("workspace.mask", WireAttr::List(list(&["/w/.env"]))),
            ("workspace.dev", WireAttr::Int(7)),
            ("workspace.ino", WireAttr::Int(11)),
            ("executes_workspace", WireAttr::Bool(false)),
            ("sentinel-771-extra-a", WireAttr::Bool(true)),
            ("sentinel-771-extra-b", WireAttr::Set(vec![])),
        ];
        WireObligation {
            id: LAUNCH_ID.into(),
            params: params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect::<BTreeMap<_, _>>(),
            signature: None,
        }
    }

    fn now() -> Duration {
        maknae_io::now_since_epoch().unwrap()
    }

    fn verify(ca: &TestCa, ob: &WireObligation) -> Result<(), LaunchSignatureError> {
        verify_launch(&ca.trust(), TRUST_DOMAIN, ob, now())
    }

    fn changed(v: &WireAttr) -> WireAttr {
        match v {
            WireAttr::Str(s) => WireAttr::Str(format!("{s}x")),
            WireAttr::Int(n) => WireAttr::Int(n + 1),
            WireAttr::Bool(b) => WireAttr::Bool(!b),
            WireAttr::Set(items) => WireAttr::Set([items.clone(), list(&["x"])].concat()),
            WireAttr::List(items) => WireAttr::List([items.clone(), list(&["x"])].concat()),
        }
    }

    #[test]
    fn a_signed_launch_verifies_under_the_kernel_leaf() {
        for k in PlaneKey::ALL {
            let ca = TestCa::new(k);
            let signed = sign_launch(&ca.kernel(k, None), launch()).unwrap();
            let sig = signed.signature.as_ref().expect("a signature");
            assert_eq!(sig.alg, k.as_str());
            assert_eq!(signed.id, launch().id);
            assert_eq!(signed.params, launch().params);
            assert_eq!(verify(&ca, &signed), Ok(()), "{k:?}");
        }
    }

    #[test]
    fn a_root_read_back_from_its_pem_signs_what_the_original_trusts() {
        let ca = TestCa::new(KEY);
        let back = TestCa::root_from_pem(ca.pem(), &ca.key_pem()).unwrap();
        assert_eq!(back.der(), ca.der());
        let signed = sign_launch(&back.kernel(KEY, None), launch()).unwrap();
        assert_eq!(verify(&ca, &signed), Ok(()));
        let other = TestCa::new(KEY);
        let refused = TestCa::root_from_pem(ca.pem(), &other.key_pem()).err();
        assert_eq!(refused.as_deref(), Some("the key is not the certificate's"));
    }

    #[test]
    fn every_param_of_a_signed_launch_is_covered_by_its_signature() {
        let ca = TestCa::new(KEY);
        let identity = ca.kernel(KEY, None);
        let signed = sign_launch(&identity, launch()).unwrap();
        assert_eq!(verify(&ca, &signed), Ok(()));
        for (key, value) in &launch().params {
            let mut edited = signed.clone();
            edited.params.insert(key.clone(), changed(value));
            assert_eq!(
                verify(&ca, &edited),
                Err(LaunchSignatureError::BadSignature),
                "{key} changed"
            );
            let mut removed = signed.clone();
            removed.params.remove(key);
            assert_eq!(
                verify(&ca, &removed),
                Err(LaunchSignatureError::BadSignature),
                "{key} removed"
            );
        }
        let mut other = launch();
        other.id = "tool.launcX".into();
        let mut relabeled = sign_launch(&identity, other).unwrap();
        relabeled.id = LAUNCH_ID.into();
        assert_eq!(
            verify(&ca, &relabeled),
            Err(LaunchSignatureError::BadSignature),
            "id"
        );
    }

    #[test]
    fn the_launch_obligation_carries_since_and_a_changed_one_does_not_verify() {
        let ca = TestCa::new(KEY);
        let mut ob = launch();
        ob.params
            .insert(maknae_proto::launch::SINCE.into(), WireAttr::Int(41));
        let signed = sign_launch(&ca.kernel(KEY, None), ob).unwrap();
        assert_eq!(verify(&ca, &signed), Ok(()));
        assert_eq!(
            signed.params.get(maknae_proto::launch::SINCE),
            Some(&WireAttr::Int(41))
        );
        let mut later = signed.clone();
        later
            .params
            .insert(maknae_proto::launch::SINCE.into(), WireAttr::Int(42));
        assert_eq!(verify(&ca, &later), Err(LaunchSignatureError::BadSignature));
        let mut dropped = signed;
        dropped.params.remove(maknae_proto::launch::SINCE);
        assert_eq!(
            verify(&ca, &dropped),
            Err(LaunchSignatureError::BadSignature)
        );
    }

    #[test]
    fn adding_a_param_breaks_the_signature() {
        let ca = TestCa::new(KEY);
        let mut signed = sign_launch(&ca.kernel(KEY, None), launch()).unwrap();
        signed.params.insert(
            "network.extra".into(),
            WireAttr::Set(list(&["evil.example"])),
        );
        assert_eq!(
            verify(&ca, &signed),
            Err(LaunchSignatureError::BadSignature)
        );
    }

    #[test]
    fn a_launch_signed_by_a_non_kernel_leaf_is_not_kernel() {
        let ca = TestCa::new(KEY);
        let agent = AgentId::parse("suga").unwrap();
        let egress = ca.leaf(&Plane::Egress.uri_san(TRUST_DOMAIN), KEY, None);
        for leaf in [ca.agent(&agent, KEY), egress] {
            let signed = sign_launch(&leaf, launch()).unwrap();
            assert_eq!(verify(&ca, &signed), Err(LaunchSignatureError::NotKernel));
        }
        let foreign = TestCa::new(KEY);
        let signed = sign_launch(&foreign.kernel(KEY, None), launch()).unwrap();
        assert_eq!(verify(&ca, &signed), Err(LaunchSignatureError::NotKernel));
    }

    #[test]
    fn a_launch_signed_by_the_kernels_leaf_verifies_anchored_on_the_issuer() {
        let root = TestCa::new(KEY);
        let int = root.intermediate("int", KEY.rcgen_algorithm());
        let signed = sign_launch(&int.kernel(KEY, None), launch()).unwrap();
        assert_eq!(verify(&int, &signed), Ok(()));
        let mut leaf_alone = signed;
        leaf_alone.signature.as_mut().unwrap().chain.clear();
        assert_eq!(verify(&int, &leaf_alone), Ok(()));
    }

    #[test]
    fn a_launch_signed_by_a_leaf_of_another_issuer_does_not_verify() {
        let root = TestCa::new(KEY);
        let int = root.intermediate("int", KEY.rcgen_algorithm());
        let other = root.intermediate("other", KEY.rcgen_algorithm());
        let signed = sign_launch(&other.kernel(KEY, None), launch()).unwrap();
        assert_eq!(verify(&other, &signed), Ok(()));
        assert_eq!(verify(&int, &signed), Err(LaunchSignatureError::NotKernel));
    }

    #[test]
    fn a_launch_obligation_signed_by_a_listed_leaf_does_not_verify() {
        let root = TestCa::new(KEY);
        let int = root.intermediate("int", KEY.rcgen_algorithm());
        let crl = crate::Crl::none();
        let trust = ControlTrust::from_pin(&int.pin(), std::sync::Arc::clone(&crl)).unwrap();
        let (listed, unlisted) = (int.kernel(KEY, None), int.kernel(KEY, None));
        let check = |identity: &PlaneIdentity| {
            let signed = sign_launch(identity, launch()).unwrap();
            verify_launch(&trust, TRUST_DOMAIN, &signed, now())
        };
        assert_eq!(check(&listed), Ok(()));
        crl.install(&int.crl(&[&crate::test_pki::identity_serial(&listed)]))
            .unwrap();
        assert_eq!(check(&listed), Err(LaunchSignatureError::NotKernel));
        assert_eq!(check(&unlisted), Ok(()));
    }

    #[test]
    fn an_unsigned_or_foreign_obligation_is_refused() {
        let ca = TestCa::new(KEY);
        assert_eq!(verify(&ca, &launch()), Err(LaunchSignatureError::Unsigned));
        let mut mask = launch();
        mask.id = "workspace.mask".into();
        let signed = sign_launch(&ca.kernel(KEY, None), mask).unwrap();
        assert_eq!(verify(&ca, &signed), Err(LaunchSignatureError::NotLaunch));
    }

    #[test]
    fn each_task_signature_refusal_keeps_its_cause() {
        let ca = TestCa::new(KEY);
        let signed = sign_launch(&ca.kernel(KEY, None), launch()).unwrap();
        let mut unknown = signed.clone();
        unknown.signature.as_mut().unwrap().alg = "ed25519".into();
        assert_eq!(verify(&ca, &unknown), Err(LaunchSignatureError::Algorithm));
        let mut mismatched = signed.clone();
        mismatched.signature.as_mut().unwrap().leaf = maknae_proto::Bytes(
            ca.kernel_leaf_der_with_key(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384)
                .into(),
        );
        assert_eq!(
            verify(&ca, &mismatched),
            Err(LaunchSignatureError::KeyMismatch)
        );
        let mut huge = signed;
        huge.params.insert(
            "argv".into(),
            WireAttr::Str("x".repeat(maknae_proto::launch::LAUNCH_FRAME_MAX)),
        );
        assert_eq!(verify(&ca, &huge), Err(LaunchSignatureError::Encoding));
    }

    #[test]
    fn an_identity_with_a_malformed_leaf_signs_no_launch() {
        let good = TestCa::new(KEY).kernel(KEY, None);
        let bad = PlaneIdentity::from_parts_for_test(
            KEY,
            "not a pem".into(),
            good.chain_pem().to_vec(),
            maknae_io::MaknaeSecretBytes::new(good.key_der().to_vec().into()).unwrap(),
        );
        assert!(sign_launch(&bad, launch()).is_err());
        let mut huge = launch();
        huge.params.insert(
            "argv".into(),
            WireAttr::Str("x".repeat(maknae_proto::launch::LAUNCH_FRAME_MAX)),
        );
        assert!(matches!(
            sign_launch(&good, huge),
            Err(VaultError::Crypto(_))
        ));
    }
}
