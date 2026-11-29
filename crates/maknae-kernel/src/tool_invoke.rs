//! The configured tool call (#771): sealing a permitted launch into one signed obligation.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by the configured tool.invoke dispatch, #771"
    )
)]

use crate::handler::Forwarded;
use crate::task::TaskSigner;
use crate::tool_launch::wire_obligation;
use maknae_proto::{InvocationId, WireObligation};
use maknae_security::{tool_launch as key, workspace_mask, AttrValue, Obligation};

pub(crate) struct Sealed {
    pub(crate) obligation: WireObligation,
    pub(crate) invocation: InvocationId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealRefusal {
    Malformed,
    NoDeadline,
    NoWorkspace,
    Clock,
    Random,
    Unsigned,
}

impl SealRefusal {
    pub(crate) fn audit(self) -> &'static str {
        match self {
            SealRefusal::Malformed => "tool.invoke: the obligations could not be sealed",
            SealRefusal::NoDeadline => "tool.invoke: no deadline",
            SealRefusal::NoWorkspace => "tool.invoke: the workspace was not identified",
            SealRefusal::Clock => "tool.invoke: no clock",
            SealRefusal::Random => "tool.invoke: no invocation id",
            SealRefusal::Unsigned => "tool.invoke: the obligation could not be signed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

pub(crate) fn deadline_ms(
    entry_lifetime: Option<&str>,
    command_timeout: Option<&str>,
    now_ms: u64,
) -> Option<u64> {
    let parse = |text: Option<&str>| text.map(|t| maknae_config::duration_ms(t).ok_or(()));
    let span = match (
        parse(entry_lifetime).transpose().ok()?,
        parse(command_timeout).transpose().ok()?,
    ) {
        (Some(lifetime), Some(timeout)) => lifetime.min(timeout),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => return None,
    };
    now_ms.checked_add(span)
}

fn int(n: u64) -> Option<AttrValue> {
    i64::try_from(n).ok().map(AttrValue::Int)
}

/// `obligations` is what `discharge_for_tool_call` forwards: one `tool.launch` and at most
/// one `workspace.mask`. Anything else cannot be sealed.
pub(crate) fn seal(
    obligations: Vec<Obligation>,
    conversation: Option<&str>,
    workspace: Option<DirIdentity>,
    now_ms: u64,
    signer: &dyn TaskSigner,
) -> Result<Sealed, SealRefusal> {
    let (mut launch, mut mask) = (None, None);
    for ob in obligations {
        let slot = match Forwarded::of(&ob.id) {
            Some(Forwarded::ToolLaunch) => &mut launch,
            Some(Forwarded::WorkspaceMask) => &mut mask,
            None => return Err(SealRefusal::Malformed),
        };
        if slot.replace(ob).is_some() {
            return Err(SealRefusal::Malformed);
        }
    }
    let mut launch: Obligation = launch.ok_or(SealRefusal::Malformed)?;
    let deadline = deadline_ms(
        launch.params.str(key::LIFETIME_MAX),
        launch.params.str(key::TIMEOUT),
        now_ms,
    )
    .and_then(int)
    .ok_or(SealRefusal::NoDeadline)?;
    let mut id = [0u8; 16];
    maknae_crypto::random::fill(&mut id).map_err(|_| SealRefusal::Random)?;
    let invocation = InvocationId(id);
    let patterns = match &mask {
        Some(mask) => mask
            .params
            .list(workspace_mask::PATTERNS)
            .ok_or(SealRefusal::Malformed)?
            .to_vec(),
        None => Vec::new(),
    };
    let p = &mut launch.params;
    p.insert(key::INVOCATION_ID, AttrValue::Str(invocation.to_hex()));
    p.insert(key::DEADLINE, deadline);
    if let Some(conversation) = conversation {
        p.insert(key::CONVERSATION, AttrValue::Str(conversation.to_string()));
    }
    p.insert(key::WORKSPACE_MASK, AttrValue::List(patterns));
    if p.get(key::WORKSPACE_ROOT).is_some() {
        let dir = workspace.ok_or(SealRefusal::NoWorkspace)?;
        let dev = int(dir.dev).ok_or(SealRefusal::NoWorkspace)?;
        let ino = int(dir.ino).ok_or(SealRefusal::NoWorkspace)?;
        p.insert(key::WORKSPACE_DEV, dev);
        p.insert(key::WORKSPACE_INO, ino);
    }
    let obligation = signer
        .sign_launch(wire_obligation(&launch))
        .map_err(|_| SealRefusal::Unsigned)?;
    Ok(Sealed {
        obligation,
        invocation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{TaskRefusal, UnverifiedSigner};
    use maknae_proto::{SignedAddendum, SignedTask, TaskAddendum, TaskObject, WireAttr};
    use maknae_security::Attributes;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recording(Mutex<Vec<WireObligation>>);

    impl TaskSigner for Recording {
        fn sign(&self, _task: TaskObject) -> Result<SignedTask, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn sign_addendum(&self, _a: TaskAddendum) -> Result<SignedAddendum, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn current_leaf(&self) -> Option<[u8; 32]> {
            None
        }
        fn sign_launch(&self, ob: WireObligation) -> Result<WireObligation, TaskRefusal> {
            self.0.lock().unwrap().push(ob.clone());
            UnverifiedSigner.sign_launch(ob)
        }
    }

    struct Defaulted;

    impl TaskSigner for Defaulted {
        fn sign(&self, _task: TaskObject) -> Result<SignedTask, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn sign_addendum(&self, _a: TaskAddendum) -> Result<SignedAddendum, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn current_leaf(&self) -> Option<[u8; 32]> {
            None
        }
    }

    fn launch(fields: &[(&str, &str)]) -> Obligation {
        let mut params = Attributes::new();
        params.insert(key::ENTRY, AttrValue::Str("sentinel-771-entry".into()));
        for (k, v) in fields {
            params.insert(*k, AttrValue::Str((*v).to_string()));
        }
        Obligation {
            id: key::ID.into(),
            params,
        }
    }

    fn mask(patterns: &[&str]) -> Obligation {
        let mut params = Attributes::new();
        params.insert(
            workspace_mask::PATTERNS,
            AttrValue::List(patterns.iter().map(|p| (*p).to_string()).collect()),
        );
        Obligation {
            id: workspace_mask::ID.into(),
            params,
        }
    }

    const ID7: Option<DirIdentity> = Some(DirIdentity { dev: 7, ino: 11 });

    #[test]
    fn the_deadline_is_the_earlier_of_lifetime_and_timeout() {
        assert_eq!(deadline_ms(Some("10m"), Some("5m"), 1_000), Some(301_000));
        assert_eq!(deadline_ms(Some("5m"), Some("10m"), 1_000), Some(301_000));
        assert_eq!(deadline_ms(Some("5m"), None, 0), Some(300_000));
        assert_eq!(deadline_ms(None, Some("2m"), 0), Some(120_000));
        assert_eq!(deadline_ms(None, None, 0), None);
        assert_eq!(deadline_ms(Some("bad"), None, 0), None);
        assert_eq!(deadline_ms(Some("5m"), Some("bad"), 0), None);
        assert_eq!(deadline_ms(Some("1ms"), None, u64::MAX), None);
    }

    #[test]
    fn seal_refuses_an_entry_with_no_deadline() {
        let signer = Recording::default();
        for ob in [launch(&[]), launch(&[(key::TIMEOUT, "soon")])] {
            let got = seal(vec![ob], None, None, 0, &signer);
            assert_eq!(got.err(), Some(SealRefusal::NoDeadline));
        }
        let got = seal(
            vec![launch(&[(key::TIMEOUT, "1ms")])],
            None,
            None,
            i64::MAX as u64,
            &signer,
        );
        assert_eq!(got.err(), Some(SealRefusal::NoDeadline));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_refuses_an_obligation_set_it_cannot_seal() {
        let signer = Recording::default();
        let timed = || launch(&[(key::TIMEOUT, "5m")]);
        let foreign = Obligation {
            id: "audit".into(),
            params: Attributes::new(),
        };
        for set in [
            vec![],
            vec![mask(&[])],
            vec![timed(), timed()],
            vec![timed(), mask(&[]), mask(&[])],
            vec![timed(), foreign],
        ] {
            let got = seal(set, None, None, 0, &signer);
            assert_eq!(got.err(), Some(SealRefusal::Malformed));
        }
        let mut patternless = mask(&[]);
        patternless.params = Attributes::new();
        let got = seal(vec![timed(), patternless], None, None, 0, &signer);
        assert_eq!(got.err(), Some(SealRefusal::Malformed));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_folds_the_mask_and_binds_the_invocation_conversation_and_deadline() {
        let signer = Recording::default();
        let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
        let sealed = seal(
            vec![mask(&["/w/.env"]), ob],
            Some("sentinel-771-conv"),
            ID7,
            1_000,
            &signer,
        )
        .unwrap();
        let recorded = signer.0.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let sent = &recorded[0];
        assert_eq!(sent.id, key::ID);
        assert_eq!(sent.signature, None);
        let p = &sent.params;
        let Some(WireAttr::Str(id)) = p.get(key::INVOCATION_ID) else {
            panic!("no invocation id: {p:?}");
        };
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(*id, sealed.invocation.to_hex());
        assert_eq!(p.get(key::DEADLINE), Some(&WireAttr::Int(301_000)));
        assert_eq!(
            p.get(key::CONVERSATION),
            Some(&WireAttr::Str("sentinel-771-conv".into()))
        );
        assert_eq!(
            p.get(key::WORKSPACE_MASK),
            Some(&WireAttr::List(vec!["/w/.env".into()]))
        );
        assert_eq!(p.get(key::WORKSPACE_DEV), Some(&WireAttr::Int(7)));
        assert_eq!(p.get(key::WORKSPACE_INO), Some(&WireAttr::Int(11)));
        assert_eq!(
            p.get(key::ENTRY),
            Some(&WireAttr::Str("sentinel-771-entry".into()))
        );
        assert_eq!(sealed.obligation.params, sent.params);
        assert_eq!(sealed.obligation.id, key::ID);
        assert!(sealed.obligation.signature.is_some());
    }

    #[test]
    fn seal_without_a_mask_conversation_or_mount_binds_an_empty_mask_only() {
        let signer = Recording::default();
        let sealed = seal(
            vec![launch(&[(key::LIFETIME_MAX, "10m")])],
            None,
            ID7,
            0,
            &signer,
        )
        .unwrap();
        let p = &sealed.obligation.params;
        assert_eq!(p.get(key::WORKSPACE_MASK), Some(&WireAttr::List(vec![])));
        assert_eq!(p.get(key::DEADLINE), Some(&WireAttr::Int(600_000)));
        for absent in [key::CONVERSATION, key::WORKSPACE_DEV, key::WORKSPACE_INO] {
            assert_eq!(p.get(absent), None, "{absent}");
        }
    }

    #[test]
    fn seal_refuses_a_mounting_entry_with_no_workspace_identity() {
        let signer = Recording::default();
        let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
        let got = seal(vec![ob], None, None, 0, &signer);
        assert_eq!(got.err(), Some(SealRefusal::NoWorkspace));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_refuses_an_identity_that_does_not_fit_an_int() {
        let signer = Recording::default();
        for dir in [
            DirIdentity {
                dev: u64::MAX,
                ino: 1,
            },
            DirIdentity {
                dev: 1,
                ino: u64::MAX,
            },
        ] {
            let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
            let got = seal(vec![ob], None, Some(dir), 0, &signer);
            assert_eq!(got.err(), Some(SealRefusal::NoWorkspace), "{dir:?}");
        }
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn two_seals_draw_two_invocation_ids() {
        let signer = Recording::default();
        let one = || {
            seal(
                vec![launch(&[(key::TIMEOUT, "5m")])],
                None,
                None,
                0,
                &signer,
            )
        };
        let (a, b) = (one().unwrap(), one().unwrap());
        assert_ne!(a.invocation, b.invocation);
        assert_ne!(a.obligation.params, b.obligation.params);
    }

    #[test]
    fn an_unsigned_seal_is_refused() {
        let got = seal(
            vec![launch(&[(key::TIMEOUT, "5m")])],
            None,
            None,
            0,
            &Defaulted,
        );
        assert_eq!(got.err(), Some(SealRefusal::Unsigned));
    }

    #[test]
    fn each_refusal_audits_its_reason() {
        for (refusal, text) in [
            (
                SealRefusal::Malformed,
                "tool.invoke: the obligations could not be sealed",
            ),
            (SealRefusal::NoDeadline, "tool.invoke: no deadline"),
            (
                SealRefusal::NoWorkspace,
                "tool.invoke: the workspace was not identified",
            ),
            (SealRefusal::Clock, "tool.invoke: no clock"),
            (SealRefusal::Random, "tool.invoke: no invocation id"),
            (
                SealRefusal::Unsigned,
                "tool.invoke: the obligation could not be signed",
            ),
        ] {
            assert_eq!(refusal.audit(), text);
        }
    }
}
