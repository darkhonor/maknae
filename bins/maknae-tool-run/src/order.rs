//! Whom a kernel order runs as (#874): the signed subject, admitted live by group and class, the
//! label its container takes, and the rootful Podman target that starts it.
use crate::admit::{admit_subject, Bounded, Gates, RunnerRefusal};
use crate::Audience;
use maknae_launch::ordered::{subject_uid, OnTarget};
use maknae_launch::target::Target;
use maknae_launch_gate::ordered::{Orders, Say, Serves, Subject};
use maknae_proto::launch::SUBJECT_CONTEXT;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{WireAttr, WireObligation};
use std::sync::Arc;

/// The uid a launch runs as, and the label its container takes.
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub label: Vec<String>,
}

pub type Targets = Arc<dyn Fn(&Caller) -> Result<Arc<dyn Target>, String> + Send + Sync>;
/// The container label for the signed caller context.
pub type Label = Arc<dyn Fn(Option<&str>) -> Result<Vec<String>, String> + Send + Sync>;

pub fn code_of(why: RunnerRefusal) -> LaunchRefusalCode {
    match why {
        RunnerRefusal::Root
        | RunnerRefusal::NotInGroup(_)
        | RunnerRefusal::WrongClass
        | RunnerRefusal::Service => LaunchRefusalCode::NotMine,
        RunnerRefusal::Lookup => LaunchRefusalCode::Runtime,
        RunnerRefusal::Busy => LaunchRefusalCode::Busy,
    }
}

fn subject_context(signed: &WireObligation) -> Option<&str> {
    match signed.params.get(SUBJECT_CONTEXT)? {
        WireAttr::Str(context) => Some(context),
        _ => None,
    }
}

/// On SELinux the label follows the audience and the signed context; elsewhere the tool takes the
/// runtime's default.
pub fn label(selinux: bool, audience: Audience) -> Label {
    Arc::new(move |context| {
        if !selinux {
            return Ok(Vec::new());
        }
        let mut seed = [0u8; 16];
        maknae_crypto::random::fill(&mut seed)
            .map_err(|_| "the launch's category pair cannot be drawn".to_owned())?;
        maknae_launch::podman::render::launch_label_for(audience.member(), context, seed)
    })
}

pub struct Ordered {
    pub audience: Audience,
    pub identity: Bounded,
    pub gates: Arc<Gates>,
    pub targets: Targets,
    pub label: Label,
    pub say: Say,
}

impl Ordered {
    fn refused(&self, signed: &WireObligation, why: &str) {
        let launch = maknae_launch_gate::invocation_of(signed)
            .map(|id| id.to_hex())
            .unwrap_or_default();
        (self.say)(&format!(
            "{} launch {launch} refused: {why}",
            self.audience.name()
        ));
    }
}

impl Orders for Ordered {
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        let Some(uid) = subject_uid(signed) else {
            self.refused(signed, "it names no subject uid");
            return Err(LaunchRefusalCode::Frame);
        };
        let gid = admit_subject(self.audience, uid, &self.identity).map_err(|why| {
            self.refused(signed, &format!("uid {uid}: {why:?}"));
            code_of(why)
        })?;
        let label = (self.label)(subject_context(signed)).map_err(|why| {
            self.refused(signed, &why);
            LaunchRefusalCode::Runtime
        })?;
        let target = (self.targets)(&Caller { uid, gid, label }).map_err(|why| {
            self.refused(
                signed,
                &format!("uid {uid}'s launch trees cannot be used: {why}"),
            );
            LaunchRefusalCode::Runtime
        })?;
        let gate = self.gates.for_uid(uid).map_err(|e| {
            self.refused(signed, &format!("uid {uid}'s gate cannot be opened: {e:?}"));
            LaunchRefusalCode::Runtime
        })?;
        Ok(Subject {
            uid,
            gate,
            launch: Arc::new(OnTarget(target)),
        })
    }

    fn serves(&self) -> Serves {
        match self.audience {
            Audience::People => Serves::People,
            Audience::Agents => Serves::Agents,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::tests::fixture::{runner, Fake, ANN, BOB};
    use maknae_proto::launch::SUBJECT_UID;
    use std::sync::Mutex;

    type Called = (u32, u32, Vec<String>);

    struct Rec {
        said: Arc<Mutex<Vec<String>>>,
        callers: Arc<Mutex<Vec<Called>>>,
        contexts: Arc<Mutex<Vec<Option<String>>>>,
    }

    fn ordered(
        audience: Audience,
        fake: Fake,
        r: &crate::tests::fixture::Runner,
    ) -> (Ordered, Rec) {
        let rec = Rec {
            said: Arc::default(),
            callers: Arc::default(),
            contexts: Arc::default(),
        };
        let (said, callers, contexts) = (
            Arc::clone(&rec.said),
            Arc::clone(&rec.callers),
            Arc::clone(&rec.contexts),
        );
        let gates = Arc::new(Gates::new(
            &r.root.path().canonicalize().unwrap(),
            r.ca.trust(),
            crate::tests::fixture::DOMAIN,
            r.rig.clock(),
        ));
        let ordered = Ordered {
            audience,
            identity: Bounded::new(Arc::new(fake)),
            gates,
            targets: Arc::new(move |caller: &Caller| {
                callers
                    .lock()
                    .unwrap()
                    .push((caller.uid, caller.gid, caller.label.clone()));
                Err("sentinel-874-no-target".into())
            }),
            label: Arc::new(move |context: Option<&str>| {
                contexts.lock().unwrap().push(context.map(str::to_owned));
                Ok(vec!["sentinel-874-label".into()])
            }),
            say: Arc::new(move |line: &str| said.lock().unwrap().push(line.to_owned())),
        };
        (ordered, rec)
    }

    #[test]
    fn an_order_for_uid_zero_or_a_service_uid_is_refused() {
        let r = runner();
        let mut daemon = Fake::person(ANN);
        daemon.groups.insert((ANN, "_maknae"));
        let (o, rec) = ordered(Audience::People, daemon, &r);
        assert_eq!(
            o.subject(&r.signed(1, ANN)).err(),
            Some(LaunchRefusalCode::NotMine)
        );
        let mut root = Fake::person(0);
        root.groups.insert((0, maknae_io::MAKNAE_GROUP));
        let (o, _) = ordered(Audience::People, root, &r);
        assert_eq!(
            o.subject(&r.signed(2, 0)).err(),
            Some(LaunchRefusalCode::NotMine)
        );
        assert!(rec.callers.lock().unwrap().is_empty());
        assert!(rec.said.lock().unwrap()[0].contains("Service"));
    }

    #[test]
    fn the_subject_is_the_signed_uid_with_its_context_and_its_own_gate() {
        let r = runner();
        let (o, rec) = ordered(Audience::People, Fake::person(ANN), &r);
        let mut ob = r.unsigned(1, ANN);
        ob.params.insert(
            SUBJECT_CONTEXT.into(),
            WireAttr::Str("staff_u:staff_r:staff_t:s0".into()),
        );
        assert_eq!(o.subject(&ob).err(), Some(LaunchRefusalCode::Runtime));
        assert_eq!(
            *rec.callers.lock().unwrap(),
            [(ANN, ANN + 7, vec!["sentinel-874-label".to_owned()])]
        );
        assert_eq!(
            *rec.contexts.lock().unwrap(),
            [Some("staff_u:staff_r:staff_t:s0".to_owned())]
        );
        assert!(rec
            .said
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("sentinel-874-no-target")));
        let (o, rec) = ordered(Audience::Agents, Fake::agent(BOB), &r);
        assert_eq!(
            o.subject(&r.unsigned(2, BOB)).err(),
            Some(LaunchRefusalCode::Runtime)
        );
        assert_eq!(*rec.contexts.lock().unwrap(), [None]);
        let mut unnamed = r.unsigned(3, BOB);
        unnamed.params.remove(SUBJECT_UID);
        assert_eq!(o.subject(&unnamed).err(), Some(LaunchRefusalCode::Frame));
        for bad in [
            WireAttr::Int(-1),
            WireAttr::Int(1 << 40),
            WireAttr::Str("7".into()),
        ] {
            let mut ob = r.unsigned(4, BOB);
            ob.params.insert(SUBJECT_UID.into(), bad);
            assert_eq!(subject_uid(&ob), None);
        }
    }

    #[test]
    fn each_runner_serves_its_own_audience() {
        let r = runner();
        let (people, _) = ordered(Audience::People, Fake::person(ANN), &r);
        assert_eq!(people.serves(), Serves::People);
        let (agents, _) = ordered(Audience::Agents, Fake::agent(BOB), &r);
        assert_eq!(agents.serves(), Serves::Agents);
    }

    #[test]
    fn each_runner_refusal_is_answered_with_its_code() {
        for (why, code) in [
            (RunnerRefusal::Root, LaunchRefusalCode::NotMine),
            (
                RunnerRefusal::NotInGroup("maknae"),
                LaunchRefusalCode::NotMine,
            ),
            (RunnerRefusal::WrongClass, LaunchRefusalCode::NotMine),
            (RunnerRefusal::Service, LaunchRefusalCode::NotMine),
            (RunnerRefusal::Lookup, LaunchRefusalCode::Runtime),
            (RunnerRefusal::Busy, LaunchRefusalCode::Busy),
        ] {
            assert_eq!(code_of(why), code, "{why:?}");
        }
    }

    #[test]
    fn without_selinux_the_tool_takes_no_label() {
        for audience in [Audience::People, Audience::Agents] {
            assert_eq!(
                label(false, audience)(Some("staff_u:staff_r:staff_t:s0")),
                Ok(vec![])
            );
        }
        assert!(label(true, Audience::People)(None).is_err());
        assert_eq!(
            label(true, Audience::Agents)(None),
            Ok(vec![maknae_launch::podman::render::TOOL_LABEL.to_owned()])
        );
    }

    #[test]
    fn a_subject_with_a_label_a_target_and_a_gate_is_admitted_on_its_own_gate() {
        let r = runner();
        let (mut o, rec) = ordered(Audience::People, Fake::person(ANN), &r);
        o.targets = Arc::new(|_: &Caller| {
            Ok(Arc::new(maknae_launch::target::ScriptedTarget::default()) as Arc<dyn Target>)
        });
        let mut ob = r.unsigned(1, ANN);
        ob.params.insert(SUBJECT_CONTEXT.into(), WireAttr::Int(7));
        let subject = o.subject(&ob).unwrap();
        assert_eq!(subject.uid, ANN);
        assert!(Arc::ptr_eq(&subject.gate, &o.gates.for_uid(ANN).unwrap()));
        assert_eq!(*rec.contexts.lock().unwrap(), [None]);
        assert!(rec.said.lock().unwrap().is_empty());
    }

    #[test]
    fn a_label_or_a_gate_that_cannot_be_had_refuses_the_order_as_runtime() {
        let r = runner();
        let (mut o, rec) = ordered(Audience::People, Fake::person(ANN), &r);
        o.label = Arc::new(|_: Option<&str>| Err("sentinel-874-no-label".into()));
        let ob = r.unsigned(1, ANN);
        assert_eq!(o.subject(&ob).err(), Some(LaunchRefusalCode::Runtime));
        assert!(rec.callers.lock().unwrap().is_empty());
        let invocation = maknae_launch_gate::invocation_of(&ob).unwrap().to_hex();
        assert_eq!(
            *rec.said.lock().unwrap(),
            [format!(
                "{} launch {invocation} refused: sentinel-874-no-label",
                Audience::People.name()
            )]
        );

        let mut nameless = r.unsigned(3, ANN);
        nameless.params.remove(SUBJECT_UID);
        nameless.params.remove(maknae_proto::launch::INVOCATION_ID);
        assert_eq!(o.subject(&nameless).err(), Some(LaunchRefusalCode::Frame));
        assert_eq!(
            rec.said.lock().unwrap().last().unwrap(),
            &format!(
                "{} launch  refused: it names no subject uid",
                Audience::People.name()
            )
        );
        let r = runner();
        let (mut o, rec) = ordered(Audience::People, Fake::person(ANN), &r);
        o.targets = Arc::new(|_: &Caller| {
            Ok(Arc::new(maknae_launch::target::ScriptedTarget::default()) as Arc<dyn Target>)
        });
        let root = r.root.path().canonicalize().unwrap();
        std::fs::write(root.join(ANN.to_string()), b"").unwrap();
        assert_eq!(
            o.subject(&r.unsigned(2, ANN)).err(),
            Some(LaunchRefusalCode::Runtime)
        );
        let said = rec.said.lock().unwrap();
        assert_eq!(said.len(), 1);
        assert!(
            said[0].contains(&format!("uid {ANN}'s gate cannot be opened")),
            "{said:?}"
        );
    }
}
