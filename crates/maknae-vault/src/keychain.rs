use crate::keychain_policy::KeychainPlane;
#[cfg(target_os = "macos")]
use crate::keychain_policy::{read_gated, KeychainItem};
use crate::VaultError;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
pub(crate) fn read_plane_secret(
    pointer: &Path,
    plane: KeychainPlane,
) -> Result<Zeroizing<String>, VaultError> {
    let expected_uid = maknae_io::user_by_name(plane.account_name())
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw());
    read_gated(
        plane,
        nix::unistd::geteuid().as_raw(),
        expected_uid,
        || maknae_config::load_root_file(pointer).map_err(VaultError::from),
        |item| read_item_from(Path::new(crate::SYSTEM_KEYCHAIN), item),
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn read_seal_key_items(
    pointer: &Path,
) -> Result<maknae_io::MaknaeSecretBytes, VaultError> {
    let plane = KeychainPlane::Egress;
    let expected_uid = maknae_io::user_by_name(plane.account_name())
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw());
    crate::keychain_policy::read_egress_seal_key_gated(
        nix::unistd::geteuid().as_raw(),
        expected_uid,
        || maknae_config::load_root_file(pointer).map_err(VaultError::from),
        |item| read_item_from(Path::new(crate::SYSTEM_KEYCHAIN), item),
    )
}

/// A plane's own item, read without a pointer, only when this process runs as its account.
#[cfg(target_os = "macos")]
pub(crate) fn read_plane_item(plane: KeychainPlane) -> Result<Zeroizing<String>, VaultError> {
    let expected_uid = maknae_io::user_by_name(plane.account_name())
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw());
    crate::keychain_policy::gate(nix::unistd::geteuid().as_raw(), expected_uid, plane)?;
    read_item_from(
        Path::new(crate::SYSTEM_KEYCHAIN),
        &KeychainItem {
            service: plane.service(),
            account: crate::KEYCHAIN_ACCOUNT,
        },
    )
}

/// A private key a plane's item holds as lowercase hex, read as [`read_plane_item`] reads it.
#[cfg(target_os = "macos")]
pub fn read_plane_key(plane: KeychainPlane) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let not_hex = || {
        VaultError::CredentialSource(format!(
            "the {} item is not lower-case hexadecimal",
            plane.service()
        ))
    };
    let hex = read_plane_item(plane)?;
    if !hex.len().is_multiple_of(2) {
        return Err(not_hex());
    }
    crate::secret_source::decode_hex(hex.as_bytes()).map_err(|_| not_hex())
}

#[cfg(target_os = "macos")]
pub(crate) fn read_agent_identity(
    id: &crate::agent_enroll::AgentId,
    enrolled_uid: u32,
) -> Result<Zeroizing<String>, VaultError> {
    crate::keychain_policy::read_agent_identity_gated(
        nix::unistd::geteuid().as_raw(),
        enrolled_uid,
        id,
        |service, account| {
            read_generic_in(
                || {
                    security_framework::os::macos::keychain::SecKeychain::open(Path::new(
                        crate::SYSTEM_KEYCHAIN,
                    ))
                },
                service,
                account,
            )
        },
    )
}

// The only permitted toggler of user interaction: its guard re-enables it unconditionally.
#[cfg(target_os = "macos")]
static KEYCHAIN_READ: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "macos")]
fn read_item_from(keychain: &Path, item: &KeychainItem) -> Result<Zeroizing<String>, VaultError> {
    use security_framework::os::macos::keychain::SecKeychain;
    read_item_in(|| SecKeychain::open(keychain), item)
}

#[cfg(target_os = "macos")]
pub(crate) fn read_agent_secret(
    id: &crate::agent_enroll::AgentId,
    enrolled_uid: u32,
) -> Result<maknae_io::MaknaeSecret, crate::SecretSourceError> {
    crate::keychain_policy::read_agent_gated(
        nix::unistd::geteuid().as_raw(),
        enrolled_uid,
        id,
        |service, account| {
            read_generic_in(
                || {
                    security_framework::os::macos::keychain::SecKeychain::open(Path::new(
                        crate::SYSTEM_KEYCHAIN,
                    ))
                },
                service,
                account,
            )
        },
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn read_item_in(
    open: impl FnOnce() -> Result<
        security_framework::os::macos::keychain::SecKeychain,
        security_framework::base::Error,
    >,
    item: &KeychainItem,
) -> Result<Zeroizing<String>, VaultError> {
    read_generic_in(open, item.service, item.account)
}

#[cfg(target_os = "macos")]
fn read_generic_in(
    open: impl FnOnce() -> Result<
        security_framework::os::macos::keychain::SecKeychain,
        security_framework::base::Error,
    >,
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, VaultError> {
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework::os::macos::passwords::find_generic_password;
    let status = |e: security_framework::base::Error| VaultError::Keychain { status: e.code() };
    let _serial = KEYCHAIN_READ.lock().unwrap_or_else(|e| e.into_inner());
    let _no_ui = SecKeychain::disable_user_interaction().map_err(status)?;
    let kc = open().map_err(status)?;
    let (password, _) = find_generic_password(Some(&[kc]), service, account).map_err(status)?;
    let raw = Zeroizing::new(password.to_vec());
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VaultError::CredentialSource("the keychain item is not UTF-8".to_string()))?;
    Ok(Zeroizing::new(text.trim().to_string()))
}

#[cfg(target_os = "macos")]
pub(crate) fn delete_item_in(
    open: impl FnOnce() -> Result<
        security_framework::os::macos::keychain::SecKeychain,
        security_framework::base::Error,
    >,
    item: &KeychainItem,
) -> Result<crate::keychain_policy::KeychainDelete, VaultError> {
    use crate::keychain_policy::KeychainDelete;
    let status = |e: security_framework::base::Error| VaultError::Keychain { status: e.code() };
    let _serial = KEYCHAIN_READ.lock().unwrap_or_else(|e| e.into_inner());
    let kc = open().map_err(status)?;
    let found = item_refs(&kc, item)?;
    if found.is_empty() {
        return Ok(KeychainDelete::Absent);
    }
    for reference in found {
        reference.delete();
    }
    if item_refs(&kc, item)?.is_empty() {
        Ok(KeychainDelete::Removed)
    } else {
        Ok(KeychainDelete::StillPresent)
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn item_refs(
    kc: &security_framework::os::macos::keychain::SecKeychain,
    item: &KeychainItem,
) -> Result<Vec<security_framework::os::macos::keychain_item::SecKeychainItem>, VaultError> {
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
    let searched = ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .keychains(std::slice::from_ref(kc))
        .service(item.service)
        .account(item.account)
        .load_refs(true)
        .limit(Limit::All)
        .search();
    match searched {
        Err(e) if e.code() == crate::keychain_policy::ITEM_NOT_FOUND => Ok(Vec::new()),
        Err(e) => Err(VaultError::Keychain { status: e.code() }),
        Ok(results) => results
            .into_iter()
            .map(|r| match r {
                SearchResult::Ref(Reference::KeychainItem(found)) => Ok(found),
                _ => Err(VaultError::CredentialSource(
                    "the keychain search returned something that is not an item".to_string(),
                )),
            })
            .collect(),
    }
}

#[cfg(target_os = "macos")]
pub(crate) type OpenedKeychain =
    Result<security_framework::os::macos::keychain::SecKeychain, security_framework::base::Error>;

#[cfg(target_os = "macos")]
pub(crate) fn default_keychain() -> OpenedKeychain {
    security_framework::os::macos::keychain::SecKeychain::default()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn read_plane_secret(
    _pointer: &Path,
    _plane: KeychainPlane,
) -> Result<Zeroizing<String>, VaultError> {
    Err(VaultError::CredentialSource(
        "the keychain source exists only on macOS".to_string(),
    ))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn read_seal_key_items(
    _pointer: &Path,
) -> Result<maknae_io::MaknaeSecretBytes, VaultError> {
    Err(VaultError::CredentialSource(
        "the keychain source exists only on macOS".to_string(),
    ))
}

/// #76: `dir` is anchored without following a symlink at it; only `NotFound` is absence.
#[cfg(target_os = "macos")]
pub(crate) fn observe_pointer(
    dir: &Path,
    plane: KeychainPlane,
) -> Result<Option<PathBuf>, VaultError> {
    use maknae_io::{IoError, IoKind};
    let dir = &std::path::absolute(dir)
        .map_err(|e| VaultError::KeychainPointer(format!("{}: {e}", dir.display())))?;
    let refuse = |e: IoError| VaultError::KeychainPointer(format!("{}: {e}", dir.display()));
    let anchor = match maknae_io::open_anchor(
        dir,
        maknae_io::AnchorRequired::OS_DAC,
        maknae_io::StrategyPref::Auto,
    ) {
        Ok(a) => a,
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => return Err(refuse(e)),
    };
    match anchor.read(
        Path::new(plane.pointer_file()),
        None,
        maknae_io::TargetRequired::OS_DAC_REGULAR,
    ) {
        Ok(_) => Ok(Some(dir.join(plane.pointer_file()))),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => Ok(None),
        Err(e) => Err(refuse(e)),
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn observe_pointer(
    _dir: &Path,
    _plane: KeychainPlane,
) -> Result<Option<PathBuf>, VaultError> {
    Ok(None)
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::process::Command;
    use std::sync::Mutex;

    pub(crate) static KEYCHAIN_UI: Mutex<()> = Mutex::new(());

    pub(crate) struct Scratch {
        pub(crate) path: PathBuf,
        _dir: tempfile::TempDir,
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .arg("delete-keychain")
                .arg(&self.path)
                .status();
        }
    }

    fn scratch_with_item_not_trusting_us() -> Scratch {
        let dir = tempfile::tempdir().unwrap();
        let kc = Scratch {
            path: dir.path().join("t76.keychain"),
            _dir: dir,
        };
        let run = |args: &[&str]| {
            let s = Command::new("/usr/bin/security")
                .args(args)
                .status()
                .unwrap();
            assert!(s.success(), "security {args:?}");
        };
        let p = kc.path.to_str().unwrap();
        run(&["create-keychain", "-p", "t76", p]);
        run(&["unlock-keychain", "-p", "t76", p]);
        run(&[
            "add-generic-password",
            "-a",
            "secret-id",
            "-s",
            "io.maknae.maknaed",
            "-T",
            "/usr/bin/true",
            "-w",
            "sentinel-t76",
            p,
        ]);
        kc
    }

    #[test]
    fn an_untrusted_binary_is_refused_by_the_acl() {
        let _serial = KEYCHAIN_UI.lock().unwrap_or_else(|e| e.into_inner());
        let kc = scratch_with_item_not_trusting_us();
        let item = KeychainItem {
            service: "io.maknae.maknaed",
            account: "secret-id",
        };
        match read_item_from(&kc.path, &item) {
            Err(VaultError::Keychain { status: -25293 }) => {}
            other => panic!("expected the ACL refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_absent_item_is_named() {
        let _serial = KEYCHAIN_UI.lock().unwrap_or_else(|e| e.into_inner());
        let kc = scratch_with_item_not_trusting_us();
        let item = KeychainItem {
            service: "io.maknae.absent",
            account: "secret-id",
        };
        assert!(matches!(
            read_item_from(&kc.path, &item),
            Err(VaultError::Keychain { status: -25300 })
        ));
    }

    pub(crate) fn scratch_keychain() -> Scratch {
        let dir = tempfile::tempdir().unwrap();
        let kc = Scratch {
            path: dir.path().join("t76-scratch.keychain"),
            _dir: dir,
        };
        let p = kc.path.to_str().unwrap();
        for args in [
            ["create-keychain", "-p", "t76", p],
            ["unlock-keychain", "-p", "t76", p],
        ] {
            assert!(Command::new("/usr/bin/security")
                .args(args)
                .status()
                .unwrap()
                .success());
        }
        kc
    }

    fn pointer_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join(KeychainPlane::Graph.pointer_file())
    }

    /// #76: a symlinked pointer is refused, not followed.
    #[test]
    fn a_symlinked_pointer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::write(&real, "").unwrap();
        let p = pointer_in(&dir);
        std::os::unix::fs::symlink(&real, &p).unwrap();
        assert!(matches!(
            observe_pointer(dir.path(), KeychainPlane::Graph),
            Err(VaultError::KeychainPointer(_))
        ));
    }

    /// #76: a dangling symlinked pointer is refused, not read as absent.
    #[test]
    fn a_dangling_symlinked_pointer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = pointer_in(&dir);
        std::os::unix::fs::symlink(dir.path().join("gone"), &p).unwrap();
        assert!(matches!(
            observe_pointer(dir.path(), KeychainPlane::Graph),
            Err(VaultError::KeychainPointer(_))
        ));
    }

    /// #76: a directory at the pointer path is refused.
    #[test]
    fn a_directory_pointer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = pointer_in(&dir);
        std::fs::create_dir(&p).unwrap();
        assert!(matches!(
            observe_pointer(dir.path(), KeychainPlane::Graph),
            Err(VaultError::KeychainPointer(_))
        ));
    }

    /// #76: an unopenable pointer is refused, not read as absent.
    #[test]
    fn an_unreadable_pointer_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        assert!(!nix::unistd::geteuid().is_root(), "root opens mode 000");
        let dir = tempfile::tempdir().unwrap();
        let p = pointer_in(&dir);
        std::fs::write(&p, "").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(matches!(
            observe_pointer(dir.path(), KeychainPlane::Graph),
            Err(VaultError::KeychainPointer(_))
        ));
    }

    /// #76: a symlinked pointer directory is refused, dangling or not.
    #[test]
    fn a_symlinked_pointer_directory_is_refused() {
        let real = tempfile::tempdir().unwrap();
        std::fs::write(pointer_in(&real), "").unwrap();
        let holder = tempfile::tempdir().unwrap();
        for target in [real.path().to_path_buf(), holder.path().join("gone")] {
            let link = holder.path().join("private");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(
                matches!(
                    observe_pointer(&link, KeychainPlane::Graph),
                    Err(VaultError::KeychainPointer(_))
                ),
                "{}",
                target.display()
            );
            std::fs::remove_file(&link).unwrap();
        }
    }

    /// #76: only a missing pointer reads as absent.
    #[test]
    fn an_absent_pointer_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            observe_pointer(dir.path(), KeychainPlane::Graph),
            Ok(None)
        ));
    }

    /// #76: a regular pointer file is observed at its own path.
    #[test]
    fn a_regular_pointer_is_observed() {
        let dir = tempfile::tempdir().unwrap();
        let p = pointer_in(&dir);
        std::fs::write(&p, "").unwrap();
        assert_eq!(
            observe_pointer(dir.path(), KeychainPlane::Graph).unwrap(),
            Some(p)
        );
    }

    #[test]
    fn macos_agent_secret_is_refused_when_the_euid_is_not_the_enrolled_uid() {
        let euid = nix::unistd::geteuid().as_raw();
        let other = euid.wrapping_add(1);
        let id = crate::agent_enroll::AgentId::parse("hobi").unwrap();
        assert!(matches!(
            crate::read_agent_secret(&id, other),
            Err(crate::SecretSourceError::WrongUser { euid: e, enrolled }) if e == euid && enrolled == other
        ));
    }

    #[test]
    fn a_test_process_is_not_the_daemon_account() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(KeychainPlane::Graph.pointer_file());
        assert!(matches!(
            read_plane_secret(&p, KeychainPlane::Graph),
            Err(VaultError::WrongAccount { .. })
        ));
    }
}
