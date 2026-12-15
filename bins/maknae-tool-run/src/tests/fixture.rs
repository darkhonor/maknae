#![cfg(test)]
use crate::admit::{Bounds, Gates, Identity};
use maknae_crypto::plane_key::PlaneKey;
use maknae_launch_gate::suite::{self, Rig};
use maknae_proto::{WireAttr, WireObligation};
use maknae_vault::test_pki::TestCa;
use maknae_vault::{Plane, PlaneIdentity};
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{mpsc, Mutex, PoisonError};

pub(crate) const DOMAIN: &str = "sentinel-845-runner";
pub(crate) const KEY: PlaneKey = PlaneKey::EcdsaP384Sha384;
pub(crate) const ANN: u32 = 4_100_000_101;
pub(crate) const BOB: u32 = 4_100_000_102;

#[derive(Default)]
pub(crate) struct Fake {
    pub(crate) groups: BTreeSet<(u32, &'static str)>,
    pub(crate) agents: BTreeSet<u32>,
    pub(crate) failing: bool,
    pub(crate) hold: Option<Mutex<mpsc::Receiver<()>>>,
}

impl Fake {
    pub(crate) fn person(uid: u32) -> Fake {
        Fake {
            groups: BTreeSet::from([(uid, maknae_io::MAKNAE_GROUP)]),
            ..Fake::default()
        }
    }

    pub(crate) fn agent(uid: u32) -> Fake {
        Fake {
            groups: BTreeSet::from([(uid, maknae_io::MAKNAE_AGENTS_GROUP)]),
            agents: BTreeSet::from([uid]),
            ..Fake::default()
        }
    }

    fn answer<T>(&self, t: T) -> io::Result<T> {
        if let Some(hold) = &self.hold {
            let _ = hold.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
        match self.failing {
            true => Err(io::Error::other("sentinel-845-nss")),
            false => Ok(t),
        }
    }
}

impl Identity for Fake {
    fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
        self.answer(self.groups.iter().any(|(u, g)| *u == uid && *g == group))
    }

    fn primary_gid(&self, uid: u32) -> io::Result<u32> {
        self.answer(uid + 7)
    }

    fn is_agent(&self, uid: u32) -> io::Result<bool> {
        self.answer(self.agents.contains(&uid))
    }
}

pub(crate) struct Runner {
    pub(crate) rig: Rig,
    pub(crate) ca: TestCa,
    pub(crate) kernel: PlaneIdentity,
    pub(crate) root: tempfile::TempDir,
    pub(crate) gates: Gates,
    pub(crate) bounds: Bounds,
}

pub(crate) fn runner() -> Runner {
    let rig = suite::rig_in(Path::new("/tmp"));
    let ca = TestCa::new(KEY);
    let kernel = ca.leaf(&Plane::Kernel.uri_san(DOMAIN), KEY, None);
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o755))
        .tempdir_in("/tmp")
        .unwrap();
    let gates = Gates::new(
        &root.path().canonicalize().unwrap(),
        ca.trust(),
        DOMAIN,
        rig.clock(),
    );
    Runner {
        rig,
        ca,
        kernel,
        root,
        gates,
        bounds: Bounds::default(),
    }
}

impl Runner {
    pub(crate) fn unsigned(&self, id: u8, uid: u32) -> WireObligation {
        let mut ob = self.rig.unsigned(id, None);
        ob.params
            .insert("subject.uid".into(), WireAttr::Int(i64::from(uid)));
        ob
    }

    pub(crate) fn signed(&self, id: u8, uid: u32) -> WireObligation {
        sign(&self.kernel, self.unsigned(id, uid))
    }
}

pub(crate) fn sign(by: &PlaneIdentity, ob: WireObligation) -> WireObligation {
    maknae_vault::launch_sig::sign_launch(by, ob).unwrap()
}
