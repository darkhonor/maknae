//! An Agent Daemon's seal key pair (#168): the private half in `systemd-creds`
//! custody for its unit, the public half where the Egress Daemon reads it.
use super::agent::{io_error, is_not_found, ETC_DIR, PRIVATE_DIR};
use super::artifact_table::{self, Artifact, ContentKind};
use super::artifact_write::{self, OwnerResolver};
use super::{EnrollError, GenerateStep, GENERATE_STEPS};
use maknae_io::{
    AnchorRequired, DescendantRequired, FileOwner, Mode, StrategyPref, TargetRequired,
};
use maknae_vault::agent_enroll::AgentId;
use std::path::{Path, PathBuf};

pub(crate) trait Custody {
    async fn store(&self, der: &[u8], path: &Path, cred_name: &str) -> Result<(), EnrollError>;
}

/// Where one host keeps both halves. `root` owns every artifact; the public half
/// is published as `publisher`.
pub(crate) struct SealPair<'a> {
    pub egress: PathBuf,
    pub private: PathBuf,
    pub root: u32,
    pub publisher: FileOwner,
    pub resolver: &'a dyn OwnerResolver,
}

fn row(agent: &AgentId, kind: ContentKind) -> Artifact {
    artifact_table::agent_seal_rows(agent)
        .into_iter()
        .find(|a| a.content == kind)
        .expect("agent_seal_rows emits one row of each kind")
}

fn leaf(a: &Artifact) -> PathBuf {
    PathBuf::from(a.path.file_name().expect("a row path has a file name"))
}

impl SealPair<'_> {
    pub(crate) fn custody_path(&self, agent: &AgentId) -> PathBuf {
        self.private
            .join(leaf(&row(agent, ContentKind::SealedAgentSealKey)))
    }

    fn agents_dir(&self, agent: &AgentId) -> PathBuf {
        self.egress.join(leaf(&row(agent, ContentKind::Dir)))
    }

    pub(crate) fn pub_path(&self, agent: &AgentId) -> PathBuf {
        self.agents_dir(agent)
            .join(leaf(&row(agent, ContentKind::AgentSealPub)))
    }

    fn rel_pub(&self, agent: &AgentId) -> PathBuf {
        leaf(&row(agent, ContentKind::Dir)).join(leaf(&row(agent, ContentKind::AgentSealPub)))
    }

    fn descendant(&self) -> DescendantRequired {
        DescendantRequired {
            owner: Some(self.root),
            mode_mask: Some(0o022),
        }
    }

    fn egress_anchor(&self) -> Result<Option<maknae_io::Anchor>, EnrollError> {
        let required = AnchorRequired {
            owner: Some(self.root),
            mode_mask: Some(0o022),
        };
        match maknae_io::open_anchor(&self.egress, required, StrategyPref::Auto) {
            Ok(a) => Ok(Some(a)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(io_error(&self.egress, e)),
        }
    }

    fn custody_present(&self, agent: &AgentId, rotate: bool) -> Result<bool, EnrollError> {
        let path = self.custody_path(agent);
        let read = |mode_mask| {
            let target = TargetRequired {
                owner: Some(self.root),
                mode_mask,
                nlink_exactly_one: true,
                regular_file: true,
                max_bytes: Some(super::MAX_SEALED_CRED_BYTES),
            };
            maknae_io::read_absolute(&path, target, StrategyPref::Auto).map(drop)
        };
        let what = super::agent_unit::seal_key_cred_name(agent);
        Ok(super::read_custody(
            &path,
            &what,
            "enroll",
            Some(super::ROTATE_SEAL_KEY),
            rotate,
            0o077,
            read,
        )?
        .is_some())
    }

    /// `Ok(false)` when it is absent or holds no key.
    fn pub_present(&self, agent: &AgentId, rotate: bool) -> Result<bool, EnrollError> {
        let Some(anchor) = self.egress_anchor()? else {
            return Ok(false);
        };
        let read = |mode_mask| {
            let target = TargetRequired {
                owner: Some(self.root),
                mode_mask,
                nlink_exactly_one: true,
                regular_file: true,
                max_bytes: Some(maknae_seal::SEAL_PUB_LEN as u64),
            };
            match anchor.read(&self.rel_pub(agent), Some(self.descendant()), target) {
                Ok(out) => Ok(maknae_seal::SealPublicKey::from_bytes(&out.value).is_ok()),
                Err(maknae_io::IoError::TargetTooLarge { .. }) => Ok(false),
                Err(e) => Err(e),
            }
        };
        let path = self.pub_path(agent);
        Ok(super::read_custody(
            &path,
            "the agent's seal.pub",
            "enroll",
            Some(super::ROTATE_SEAL_KEY),
            rotate,
            0o027,
            read,
        )?
        .unwrap_or(false))
    }

    fn retract_pub(&self, agent: &AgentId) -> Result<(), EnrollError> {
        let Some(anchor) = self.egress_anchor()? else {
            return Ok(());
        };
        match anchor.remove(&self.rel_pub(agent), Some(self.descendant())) {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(io_error(&self.pub_path(agent), e)),
        }
    }

    fn egress_present(&self) -> Result<maknae_io::Anchor, EnrollError> {
        self.egress_anchor()?.ok_or_else(|| {
            EnrollError::HostNotEnrolled(format!(
                "{} does not exist; run maknae enroll first",
                self.egress.display()
            ))
        })
    }

    fn publish_pub(&self, agent: &AgentId, key: &[u8]) -> Result<(), EnrollError> {
        let anchor = self.egress_present()?;
        let dir = row(agent, ContentKind::Dir);
        artifact_write::ensure_dir(
            &Artifact {
                path: self.agents_dir(agent),
                ..dir
            },
            self.resolver,
        )?;
        let file = row(agent, ContentKind::AgentSealPub);
        anchor
            .publish_owned(
                &self.rel_pub(agent),
                Some(self.descendant()),
                key,
                Mode(file.mode),
                self.publisher,
            )
            .map_err(|e| io_error(&self.pub_path(agent), e))?;
        artifact_write::RELABEL.restorecon(&self.pub_path(agent));
        Ok(())
    }

    fn remove_custody(&self, agent: &AgentId) -> Result<(), EnrollError> {
        let required = AnchorRequired {
            owner: Some(self.root),
            mode_mask: Some(0o027),
        };
        let anchor = match maknae_io::open_anchor(&self.private, required, StrategyPref::Auto) {
            Ok(a) => a,
            Err(e) if is_not_found(&e) => return Ok(()),
            Err(e) => return Err(io_error(&self.private, e)),
        };
        let file = leaf(&row(agent, ContentKind::SealedAgentSealKey));
        match anchor.remove(&file, None) {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(io_error(&self.custody_path(agent), e)),
        }
    }
}

/// This host's pair: `/etc/maknae/egress` and `/etc/maknae/private`, owned by root,
/// the public half readable by the `_maknae-egress` group.
pub(crate) fn host_pair(
    resolver: &artifact_write::RealOwnerResolver,
) -> Result<SealPair<'_>, EnrollError> {
    let gid = match resolver.resolve(artifact_table::Owner::RootMaknaeEgressGroup)? {
        (_, Some(gid)) => gid.as_raw(),
        (_, None) => return Err(EnrollError::Owner("no _maknae-egress group".to_string())),
    };
    Ok(SealPair {
        egress: Path::new(ETC_DIR).join("egress"),
        private: PathBuf::from(PRIVATE_DIR),
        root: 0,
        publisher: FileOwner { uid: 0, gid },
        resolver,
    })
}

/// Removal resolves no owner and publishes nothing, so it needs no group.
pub(crate) fn removal_pair(etc: &Path, root: u32) -> SealPair<'static> {
    SealPair {
        egress: etc.join("egress"),
        private: etc.join("private"),
        root,
        publisher: FileOwner {
            uid: root,
            gid: root,
        },
        resolver: &artifact_write::SelfOwnerResolver,
    }
}

pub(crate) struct SystemdCustody {
    pub verbose: bool,
}

impl Custody for SystemdCustody {
    async fn store(&self, der: &[u8], path: &Path, cred_name: &str) -> Result<(), EnrollError> {
        super::seal_linux(der, path, cred_name, self.verbose).await?;
        artifact_write::apply_ownership_and_mode(
            &Artifact {
                path: path.to_path_buf(),
                owner: artifact_table::Owner::RootRoot,
                mode: 0o400,
                content: ContentKind::SealedAgentSealKey,
            },
            &artifact_write::RealOwnerResolver {
                operator_uid: 0,
                operator_gid: 0,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealKeyAction {
    Keep,
    Generate,
}

fn seal_key_action(custody_present: bool, pub_present: bool, rotate: bool) -> SealKeyAction {
    if custody_present && pub_present && !rotate {
        SealKeyAction::Keep
    } else {
        SealKeyAction::Generate
    }
}

/// What [`place`] would do, reading only: a half that fails its custody check is refused,
/// unless `rotate` replaces one that fails only its mode, and so is a host with no Egress
/// directory to publish in.
pub(crate) fn check(
    pair: &SealPair<'_>,
    agent: &AgentId,
    rotate: bool,
) -> Result<SealKeyAction, EnrollError> {
    pair.egress_present()?;
    Ok(seal_key_action(
        pair.custody_present(agent, rotate)?,
        pair.pub_present(agent, rotate)?,
        rotate,
    ))
}

/// Generates a pair when either half is missing or `rotate` is set; otherwise keeps both. A
/// rotation removes the old key first, so the new one is never written into its file.
pub(crate) async fn place(
    pair: &SealPair<'_>,
    custody: &impl Custody,
    agent: &AgentId,
    rotate: bool,
) -> Result<SealKeyAction, EnrollError> {
    let action = check(pair, agent, rotate)?;
    if action == SealKeyAction::Keep {
        return Ok(action);
    }
    let key = maknae_seal::SealPrivateKey::generate()?;
    let private = key.to_bytes()?;
    for step in GENERATE_STEPS {
        match step {
            GenerateStep::RetractPub => pair.retract_pub(agent)?,
            GenerateStep::StoreCustody => {
                if rotate {
                    pair.remove_custody(agent)?;
                }
                custody
                    .store(
                        private.expose(),
                        &pair.custody_path(agent),
                        &super::agent_unit::seal_key_cred_name(agent),
                    )
                    .await?
            }
            GenerateStep::PublishPub => pair.publish_pub(agent, key.public_key().as_bytes())?,
        }
    }
    Ok(action)
}

pub(crate) fn remove(pair: &SealPair<'_>, agent: &AgentId) -> Result<(), EnrollError> {
    pair.retract_pub(agent)?;
    pair.remove_custody(agent)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent::tests::{scratch_anchor, Scratch};
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn the_seal_key_is_generated_only_when_custody_or_seal_pub_is_missing_or_rotation_is_asked() {
        use SealKeyAction::{Generate, Keep};
        for (custody, published, rotate, want) in [
            (true, true, false, Keep),
            (true, true, true, Generate),
            (true, false, false, Generate),
            (true, false, true, Generate),
            (false, true, false, Generate),
            (false, true, true, Generate),
            (false, false, false, Generate),
            (false, false, true, Generate),
        ] {
            assert_eq!(
                seal_key_action(custody, published, rotate),
                want,
                "custody={custody} published={published} rotate={rotate}"
            );
        }
    }

    struct Mine;
    impl OwnerResolver for Mine {
        fn resolve(
            &self,
            _owner: artifact_table::Owner,
        ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError> {
            Ok((None, None))
        }
    }

    #[derive(Default)]
    struct FileCustody {
        stored: RefCell<Vec<(PathBuf, String)>>,
    }

    impl Custody for FileCustody {
        async fn store(&self, private: &[u8], path: &Path, name: &str) -> Result<(), EnrollError> {
            std::fs::write(path, private).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            self.stored
                .borrow_mut()
                .push((path.to_path_buf(), name.to_string()));
            Ok(())
        }
    }

    struct Host {
        _dirs: [Scratch; 2],
        egress: PathBuf,
        private: PathBuf,
    }

    fn host(tag: &str) -> Host {
        static FIPS: std::sync::Once = std::sync::Once::new();
        FIPS.call_once(|| maknae_crypto::init().unwrap());
        let (e, _) = scratch_anchor(&format!("seal-{tag}-egress"));
        let (p, _) = scratch_anchor(&format!("seal-{tag}-private"));
        std::fs::set_permissions(&*e, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::set_permissions(&*p, std::fs::Permissions::from_mode(0o750)).unwrap();
        Host {
            egress: e.to_path_buf(),
            private: p.to_path_buf(),
            _dirs: [e, p],
        }
    }

    fn pair(h: &Host) -> SealPair<'static> {
        SealPair {
            egress: h.egress.clone(),
            private: h.private.clone(),
            root: nix::unistd::geteuid().as_raw(),
            publisher: FileOwner {
                uid: nix::unistd::geteuid().as_raw(),
                gid: nix::unistd::getegid().as_raw(),
            },
            resolver: &Mine,
        }
    }

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn halves(p: &SealPair<'_>) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(p.custody_path(&hobi())).unwrap(),
            std::fs::read(p.pub_path(&hobi())).unwrap(),
        )
    }

    fn snapshot(h: &Host) -> Vec<(PathBuf, Vec<u8>, u32)> {
        let mut out = Vec::new();
        for dir in [&h.egress, &h.egress.join("agents"), &h.private] {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                let m = std::fs::symlink_metadata(&path).unwrap();
                if !m.is_dir() {
                    let bytes = if m.file_type().is_symlink() {
                        std::fs::read_link(&path)
                            .unwrap()
                            .into_os_string()
                            .into_vec()
                    } else {
                        std::fs::read(&path).unwrap()
                    };
                    out.push((path, bytes, m.mode()));
                }
            }
        }
        out.sort();
        out
    }

    fn matched(private: &[u8], public: &[u8]) -> bool {
        maknae_seal::SealPrivateKey::from_bytes(private)
            .unwrap()
            .public_key()
            .as_bytes()
            == public
    }

    #[tokio::test]
    async fn the_agent_seal_pair_is_generated_when_missing_and_kept_when_present() {
        let h = host("keep");
        let p = pair(&h);
        let custody = FileCustody::default();
        assert_eq!(
            place(&p, &custody, &hobi(), false).await.unwrap(),
            SealKeyAction::Generate
        );
        let (private, public) = halves(&p);
        assert!(matched(&private, &public));
        assert_eq!(
            *custody.stored.borrow(),
            [(p.custody_path(&hobi()), "agent-hobi-seal-key".to_string())]
        );
        assert_eq!(
            p.custody_path(&hobi()),
            h.private.join("agent-hobi-seal-key.cred")
        );

        assert_eq!(
            place(&p, &custody, &hobi(), false).await.unwrap(),
            SealKeyAction::Keep
        );
        assert_eq!(halves(&p), (private.clone(), public.clone()));
        assert_eq!(custody.stored.borrow().len(), 1);

        for lost in [p.pub_path(&hobi()), p.custody_path(&hobi())] {
            std::fs::remove_file(&lost).unwrap();
            assert_eq!(
                place(&p, &custody, &hobi(), false).await.unwrap(),
                SealKeyAction::Generate,
                "{}",
                lost.display()
            );
            let (d, k) = halves(&p);
            assert!(matched(&d, &k));
            assert_ne!(k, public);
        }
    }

    #[tokio::test]
    async fn a_half_that_fails_only_its_mode_is_refused_naming_the_flag_and_replaced_under_it() {
        for (why, loosen) in [("the key", 0o640), ("seal.pub", 0o644)] {
            let h = host(&format!("loose-{loosen:o}"));
            let p = pair(&h);
            let custody = FileCustody::default();
            place(&p, &custody, &hobi(), false).await.unwrap();
            let before = halves(&p);
            let file = match why {
                "the key" => p.custody_path(&hobi()),
                _ => p.pub_path(&hobi()),
            };
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(loosen)).unwrap();

            let e = check(&p, &hobi(), false).unwrap_err().to_string();
            for want in [
                file.display().to_string().as_str(),
                "enroll does not replace it",
                "--rotate-seal-key",
                "store again every credential sealed to the old key",
            ] {
                assert!(e.contains(want), "{why}: {want}: {e}");
            }
            let e = place(&p, &custody, &hobi(), false).await.unwrap_err();
            assert!(e.to_string().contains("--rotate-seal-key"), "{why}: {e}");
            assert_eq!(halves(&p), before, "{why}");
            assert_eq!(custody.stored.borrow().len(), 1, "{why}");

            assert_eq!(check(&p, &hobi(), true).unwrap(), SealKeyAction::Generate);
            assert_eq!(halves(&p), before, "{why}: check wrote");
            let old = std::fs::File::open(p.custody_path(&hobi())).unwrap();
            assert_eq!(
                place(&p, &custody, &hobi(), true).await.unwrap(),
                SealKeyAction::Generate
            );
            assert_ne!(
                std::fs::metadata(p.custody_path(&hobi())).unwrap().ino(),
                old.metadata().unwrap().ino(),
                "{why}: written into the old file"
            );
            let (private, public) = halves(&p);
            assert!(matched(&private, &public), "{why}");
            assert_ne!((private, public), before, "{why}");
            assert_eq!(custody.stored.borrow().len(), 2, "{why}");
            assert_eq!(
                place(&p, &custody, &hobi(), false).await.unwrap(),
                SealKeyAction::Keep,
                "{why}"
            );
        }
    }

    #[tokio::test]
    async fn a_linked_seal_key_or_seal_pub_is_refused_even_under_rotation() {
        for (why, hard, of_pub) in [
            ("a hard-linked key", true, false),
            ("a symlinked key", false, false),
            ("a hard-linked seal.pub", true, true),
        ] {
            let h = host(&format!("linked-{hard}-{of_pub}"));
            let p = pair(&h);
            let custody = FileCustody::default();
            place(&p, &custody, &hobi(), false).await.unwrap();
            let file = if of_pub {
                p.pub_path(&hobi())
            } else {
                p.custody_path(&hobi())
            };
            let other = h.private.join("elsewhere");
            if hard {
                std::fs::hard_link(&file, &other).unwrap();
            } else {
                std::fs::rename(&file, &other).unwrap();
                std::os::unix::fs::symlink(&other, &file).unwrap();
            }
            let before = (std::fs::read(&other).unwrap(), snapshot(&h));
            for rotate in [false, true] {
                let e = place(&p, &custody, &hobi(), rotate)
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(e.contains(&file.display().to_string()), "{why}: {e}");
                assert!(e.contains("enroll does not replace it"), "{why}: {e}");
                assert!(!e.contains("--rotate-seal-key"), "{why}: {e}");
                assert_eq!(
                    (std::fs::read(&other).unwrap(), snapshot(&h)),
                    before,
                    "{why} rotate={rotate}"
                );
                assert_eq!(custody.stored.borrow().len(), 1, "{why} rotate={rotate}");
            }
        }
    }

    #[tokio::test]
    async fn a_host_with_no_egress_directory_is_refused_by_the_check_and_writes_nothing() {
        let h = host("no-egress");
        let p = SealPair {
            egress: h.egress.join("absent"),
            ..pair(&h)
        };
        let custody = FileCustody::default();
        for rotate in [false, true] {
            let e = check(&p, &hobi(), rotate).unwrap_err().to_string();
            assert!(e.contains(&p.egress.display().to_string()), "{e}");
            assert!(e.contains("run maknae enroll first"), "{e}");
            place(&p, &custody, &hobi(), rotate).await.unwrap_err();
        }
        assert!(custody.stored.borrow().is_empty());
        assert_eq!(std::fs::read_dir(&h.private).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_seal_pub_one_byte_too_long_holds_no_key() {
        let h = host("long-pub");
        let p = pair(&h);
        let custody = FileCustody::default();
        place(&p, &custody, &hobi(), false).await.unwrap();
        let (_, public) = halves(&p);
        std::fs::write(p.pub_path(&hobi()), [&public[..], b"\n"].concat()).unwrap();
        assert_eq!(check(&p, &hobi(), false).unwrap(), SealKeyAction::Generate);
        assert_eq!(
            place(&p, &custody, &hobi(), false).await.unwrap(),
            SealKeyAction::Generate
        );
        let (private, public2) = halves(&p);
        assert!(matched(&private, &public2));
        assert_eq!(public2.len(), maknae_seal::SEAL_PUB_LEN);
    }

    #[tokio::test]
    async fn rotate_seal_key_replaces_both_halves() {
        let h = host("rotate");
        let p = pair(&h);
        let custody = FileCustody::default();
        place(&p, &custody, &hobi(), false).await.unwrap();
        let (private, public) = halves(&p);
        assert_eq!(
            place(&p, &custody, &hobi(), true).await.unwrap(),
            SealKeyAction::Generate
        );
        let (private2, public2) = halves(&p);
        assert_ne!(private2, private);
        assert_ne!(public2, public);
        assert!(matched(&private2, &public2));
    }

    #[tokio::test]
    async fn the_published_agent_key_has_the_owner_mode_and_path_recipient_key_requires() {
        let rows = artifact_table::agent_seal_rows(&hobi());
        let at = |kind| rows.iter().find(|a| a.content == kind).unwrap().clone();
        assert_eq!(
            at(ContentKind::AgentSealPub),
            Artifact {
                path: PathBuf::from("/etc/maknae/egress/agents/hobi.seal.pub"),
                owner: artifact_table::Owner::RootMaknaeEgressGroup,
                mode: 0o640,
                content: ContentKind::AgentSealPub,
            }
        );
        assert_eq!(
            at(ContentKind::Dir),
            Artifact {
                path: PathBuf::from("/etc/maknae/egress/agents"),
                owner: artifact_table::Owner::RootMaknaeEgressGroup,
                mode: 0o750,
                content: ContentKind::Dir,
            }
        );
        assert_eq!(
            at(ContentKind::SealedAgentSealKey),
            Artifact {
                path: PathBuf::from("/etc/maknae/private/agent-hobi-seal-key.cred"),
                owner: artifact_table::Owner::RootRoot,
                mode: 0o400,
                content: ContentKind::SealedAgentSealKey,
            }
        );
        assert_eq!(rows.len(), 3);

        let h = host("recipient");
        let p = pair(&h);
        place(&p, &FileCustody::default(), &hobi(), false)
            .await
            .unwrap();
        let file = std::fs::symlink_metadata(p.pub_path(&hobi())).unwrap();
        let dir = std::fs::symlink_metadata(h.egress.join("agents")).unwrap();
        assert_eq!(file.mode() & 0o7777, 0o640);
        assert_eq!(dir.mode() & 0o7777, 0o750);
        assert_eq!(file.nlink(), 1);
        assert!(file.file_type().is_file());
        assert_eq!(
            p.pub_path(&hobi()),
            h.egress.join("agents").join("hobi.seal.pub")
        );
        assert_eq!(file.len(), maknae_seal::SEAL_PUB_LEN as u64);
    }

    #[tokio::test]
    async fn remove_agent_removes_both_seal_artifacts() {
        let h = host("remove");
        let p = pair(&h);
        place(&p, &FileCustody::default(), &hobi(), false)
            .await
            .unwrap();
        let other = AgentId::parse("jin").unwrap();
        place(&p, &FileCustody::default(), &other, false)
            .await
            .unwrap();
        let etc = Path::new("/etc/maknae");
        assert_eq!(
            (removal_pair(etc, 0).egress, removal_pair(etc, 0).private),
            (etc.join("egress"), etc.join("private"))
        );
        let removal = SealPair {
            egress: h.egress.clone(),
            private: h.private.clone(),
            ..removal_pair(etc, p.root)
        };
        remove(&removal, &hobi()).unwrap();
        assert!(!p.pub_path(&hobi()).exists());
        assert!(!p.custody_path(&hobi()).exists());
        assert!(p.pub_path(&other).exists());
        assert!(p.custody_path(&other).exists());
        remove(&p, &hobi()).unwrap();
    }
}
