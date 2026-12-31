use crate::seal_pub_store::{
    not_one_public_issuer, not_one_seal_pub, one_present, public_issuer_file_required,
    public_issuer_path, public_issuer_refusal, seal_pub_dir_required, seal_pub_file_required,
    seal_pub_path, seal_pub_refusal, SealPubHome, HOST_HOMES,
};
use crate::{CaBundle, VaultError};
use maknae_io::{IoError, TargetRequired};
use std::path::Path;
use zeroize::Zeroizing;

const ROOT_UID: u32 = 0;

type Required = fn(u32) -> TargetRequired;
type Refusal = fn(IoError, &Path) -> Option<VaultError>;
type NotOne = fn(Option<[SealPubHome; 2]>) -> VaultError;

fn at_host_homes(path: fn(SealPubHome) -> &'static str) -> Vec<(SealPubHome, &'static Path)> {
    HOST_HOMES
        .iter()
        .map(|&home| (home, Path::new(path(home))))
        .collect()
}

pub fn read_seal_pub_pem() -> Result<String, VaultError> {
    read_seal_pub_among(&at_host_homes(seal_pub_path), ROOT_UID)
}

pub(crate) fn read_seal_pub_among(
    candidates: &[(SealPubHome, &Path)],
    owner: u32,
) -> Result<String, VaultError> {
    let (path, bytes) = read_the_one(
        candidates,
        owner,
        seal_pub_file_required,
        seal_pub_refusal,
        not_one_seal_pub,
    )?;
    std::str::from_utf8(&bytes)
        .map(str::to_string)
        .map_err(|_| VaultError::SealPubMalformed {
            path: path.to_path_buf(),
            detail: "not UTF-8".to_string(),
        })
}

/// The internal issuer the host publishes beside `seal.pub`.
pub fn read_public_issuer() -> Result<CaBundle, VaultError> {
    read_public_issuer_among(&at_host_homes(public_issuer_path), ROOT_UID)
}

pub(crate) fn read_public_issuer_among(
    candidates: &[(SealPubHome, &Path)],
    owner: u32,
) -> Result<CaBundle, VaultError> {
    let (path, bytes) = read_the_one(
        candidates,
        owner,
        public_issuer_file_required,
        public_issuer_refusal,
        not_one_public_issuer,
    )?;
    let int_der =
        crate::ca::cert_der_from_pem(&bytes).map_err(|e| VaultError::PublicIssuerMalformed {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    Ok(CaBundle { int_der })
}

/// The bytes of the one candidate that has the file. A refused candidate fails the read
/// even beside a good one.
fn read_the_one<'a>(
    candidates: &[(SealPubHome, &'a Path)],
    owner: u32,
    file: Required,
    refusal: Refusal,
    not_one: NotOne,
) -> Result<(&'a Path, Zeroizing<Vec<u8>>), VaultError> {
    let mut reads = Vec::with_capacity(candidates.len());
    for &(home, path) in candidates {
        reads.push((home, path, read_one(path, owner, file, refusal)?));
    }
    let found: Vec<(SealPubHome, bool)> = reads
        .iter()
        .map(|(home, _, read)| (*home, read.is_some()))
        .collect();
    let chosen = one_present(&found).map_err(not_one)?;
    reads
        .into_iter()
        .find_map(|(home, path, read)| read.filter(|_| home == chosen).map(|b| (path, b)))
        .ok_or_else(|| not_one(None))
}

fn read_one(
    path: &Path,
    owner: u32,
    file: Required,
    refusal: Refusal,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(VaultError::CredentialSource(format!(
            "{}: not a file path",
            path.display()
        )));
    };
    let anchor = match maknae_io::open_anchor(
        dir,
        seal_pub_dir_required(owner),
        maknae_io::StrategyPref::Auto,
    ) {
        Ok(anchor) => anchor,
        Err(e) => return refusal(e, path).map_or(Ok(None), Err),
    };
    match anchor.read(Path::new(name), None, file(owner)) {
        Ok(out) => Ok(Some(out.value)),
        Err(e) => refusal(e, path).map_or(Ok(None), Err),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn euid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn pem() -> String {
        maknae_seal::SealPrivateKey::generate()
            .unwrap()
            .public_key()
            .to_pem()
    }

    fn publish(dir: &Path, text: &str, mode: u32) -> PathBuf {
        publish_as(dir, "seal.pub", text, mode)
    }

    fn publish_as(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        file
    }

    struct Layout {
        _root: tempfile::TempDir,
        redhat: PathBuf,
        debian: PathBuf,
    }

    impl Layout {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let redhat = root.path().join("pki").join("seal.pub");
            let debian = root.path().join("ssl").join("seal.pub");
            Self {
                _root: root,
                redhat,
                debian,
            }
        }

        fn read(&self, owner: u32) -> Result<String, VaultError> {
            read_seal_pub_among(
                &[
                    (SealPubHome::RedHat, self.redhat.as_path()),
                    (SealPubHome::Debian, self.debian.as_path()),
                ],
                owner,
            )
        }
    }

    #[test]
    fn exactly_one_published_key_is_read() {
        let l = Layout::new();
        let text = pem();
        publish(l.redhat.parent().unwrap(), &text, 0o644);
        assert_eq!(l.read(euid()).unwrap(), text);
        assert_eq!(text.len(), crate::MAX_SEAL_PUB_BYTES);
    }

    #[test]
    fn no_published_key_is_absent() {
        let l = Layout::new();
        assert!(matches!(l.read(euid()), Err(VaultError::SealPubAbsent)));
        let dir = l.debian.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(l.read(euid()), Err(VaultError::SealPubAbsent)));
    }

    #[test]
    fn two_published_keys_refuse_naming_both_locations() {
        let l = Layout::new();
        publish(l.redhat.parent().unwrap(), &pem(), 0o644);
        publish(l.debian.parent().unwrap(), &pem(), 0o644);
        assert!(matches!(
            l.read(euid()),
            Err(VaultError::SealPubAmbiguous {
                first: "/etc/pki/maknae/seal.pub",
                second: "/etc/ssl/maknae/seal.pub"
            })
        ));
    }

    #[test]
    fn a_writable_oversized_linked_or_foreign_key_is_refused() {
        let writable = Layout::new();
        publish(writable.redhat.parent().unwrap(), &pem(), 0o664);
        let oversized = Layout::new();
        publish(
            oversized.redhat.parent().unwrap(),
            &format!("{}x", pem()),
            0o644,
        );
        let linked = Layout::new();
        let file = publish(linked.redhat.parent().unwrap(), &pem(), 0o644);
        std::fs::hard_link(&file, file.with_file_name("second")).unwrap();
        let open_dir = Layout::new();
        let dir = open_dir.redhat.parent().unwrap();
        publish(dir, &pem(), 0o644);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        for (label, l, owner) in [
            ("group-writable file", &writable, euid()),
            ("216 bytes", &oversized, euid()),
            ("two links", &linked, euid()),
            ("group-writable directory", &open_dir, euid()),
        ] {
            assert!(
                matches!(l.read(owner), Err(VaultError::SealPubRefused { .. })),
                "{label}"
            );
        }
        let foreign = Layout::new();
        publish(foreign.redhat.parent().unwrap(), &pem(), 0o644);
        assert!(matches!(
            foreign.read(euid() + 1),
            Err(VaultError::SealPubRefused { .. })
        ));
    }

    #[test]
    fn a_refused_location_is_not_skipped_for_a_valid_one() {
        let l = Layout::new();
        publish(l.redhat.parent().unwrap(), &pem(), 0o644);
        publish(l.debian.parent().unwrap(), &pem(), 0o666);
        assert!(matches!(
            l.read(euid()),
            Err(VaultError::SealPubRefused { path, .. }) if path == l.debian
        ));
    }

    #[test]
    fn a_symlinked_file_or_anchor_directory_is_refused() {
        let by_file = Layout::new();
        let dir = by_file.redhat.parent().unwrap();
        let real = publish(&dir.join("real"), &pem(), 0o644);
        std::os::unix::fs::symlink(&real, &by_file.redhat).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let by_dir = Layout::new();
        let target = by_dir.redhat.parent().unwrap().with_file_name("elsewhere");
        publish(&target, &pem(), 0o644);
        std::os::unix::fs::symlink(&target, by_dir.redhat.parent().unwrap()).unwrap();
        for (label, l) in [("file", &by_file), ("directory", &by_dir)] {
            let got = l.read(euid());
            assert!(
                matches!(&got, Err(VaultError::SealPubRefused { detail, .. }) if detail.starts_with("symlink refused")),
                "{label}: {got:?}"
            );
        }
    }

    #[test]
    fn a_key_that_is_not_utf_8_is_malformed_not_a_custody_refusal() {
        let l = Layout::new();
        let file = publish(l.redhat.parent().unwrap(), "", 0o644);
        std::fs::write(&file, [0xff; 215]).unwrap();
        assert!(matches!(
            l.read(euid()),
            Err(VaultError::SealPubMalformed { path, detail }) if path == l.redhat && detail == "not UTF-8"
        ));
    }

    fn issuer() -> (String, Vec<u8>) {
        let ca = crate::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        (ca.pem().to_string(), ca.der().to_vec())
    }

    fn publish_issuer(home: &Path, text: &str, mode: u32) -> PathBuf {
        publish_as(home.parent().unwrap(), crate::INT_CA_FILE, text, mode)
    }

    impl Layout {
        fn read_issuer(&self, owner: u32) -> Result<Vec<u8>, VaultError> {
            let redhat = self.redhat.with_file_name(crate::INT_CA_FILE);
            let debian = self.debian.with_file_name(crate::INT_CA_FILE);
            read_public_issuer_among(
                &[
                    (SealPubHome::RedHat, redhat.as_path()),
                    (SealPubHome::Debian, debian.as_path()),
                ],
                owner,
            )
            .map(|bundle| bundle.int_der)
        }
    }

    #[test]
    fn the_issuer_is_read_from_the_hosts_public_home_and_a_writable_linked_or_foreign_file_is_refused(
    ) {
        let (pem, der) = issuer();
        let none = Layout::new();
        assert!(matches!(
            none.read_issuer(euid()),
            Err(VaultError::PublicIssuerAbsent)
        ));
        for second_family in [false, true] {
            let l = Layout::new();
            let home = if second_family { &l.debian } else { &l.redhat };
            publish_issuer(home, &pem, 0o644);
            assert_eq!(l.read_issuer(euid()).unwrap(), der);
        }

        let both = Layout::new();
        publish_issuer(&both.redhat, &pem, 0o644);
        publish_issuer(&both.debian, &pem, 0o644);
        assert!(matches!(
            both.read_issuer(euid()),
            Err(VaultError::PublicIssuerAmbiguous {
                first: "/etc/pki/maknae/maknae-int-ca.crt",
                second: "/etc/ssl/maknae/maknae-int-ca.crt"
            })
        ));

        let writable = Layout::new();
        publish_issuer(&writable.redhat, &pem, 0o664);
        let linked = Layout::new();
        let file = publish_issuer(&linked.redhat, &pem, 0o644);
        std::fs::hard_link(&file, file.with_file_name("second")).unwrap();
        let symlinked = Layout::new();
        let file = publish_issuer(&symlinked.redhat, &pem, 0o644);
        std::fs::rename(&file, file.with_file_name("real")).unwrap();
        std::os::unix::fs::symlink(file.with_file_name("real"), &file).unwrap();
        let open_dir = Layout::new();
        publish_issuer(&open_dir.redhat, &pem, 0o644);
        std::fs::set_permissions(
            open_dir.redhat.parent().unwrap(),
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        for (label, l) in [
            ("group-writable file", &writable),
            ("two links", &linked),
            ("symbolic link", &symlinked),
            ("group-writable directory", &open_dir),
        ] {
            assert!(
                matches!(
                    l.read_issuer(euid()),
                    Err(VaultError::PublicIssuerRefused { .. })
                ),
                "{label}"
            );
        }
        let foreign = Layout::new();
        publish_issuer(&foreign.redhat, &pem, 0o644);
        assert!(matches!(
            foreign.read_issuer(euid() + 1),
            Err(VaultError::PublicIssuerRefused { .. })
        ));

        let beside_a_bad_one = Layout::new();
        publish_issuer(&beside_a_bad_one.redhat, &pem, 0o644);
        publish_issuer(&beside_a_bad_one.debian, &pem, 0o666);
        assert!(matches!(
            beside_a_bad_one.read_issuer(euid()),
            Err(VaultError::PublicIssuerRefused { path, .. })
                if path == beside_a_bad_one.debian.with_file_name(crate::INT_CA_FILE)
        ));

        let garbage = Layout::new();
        let file = publish_issuer(&garbage.redhat, "not a certificate", 0o644);
        assert!(matches!(
            garbage.read_issuer(euid()),
            Err(VaultError::PublicIssuerMalformed { path, .. }) if path == file
        ));
    }

    #[test]
    fn an_issuer_file_over_its_bound_is_refused() {
        let (pem, der) = issuer();
        let at = |len: usize| {
            let l = Layout::new();
            let padded = format!("{pem}{}", "\n".repeat(len - pem.len()));
            publish_issuer(&l.redhat, &padded, 0o644);
            l.read_issuer(euid())
        };
        assert_eq!(at(16_384).unwrap(), der);
        assert!(matches!(
            at(16_385),
            Err(VaultError::PublicIssuerRefused { .. })
        ));
    }
}
