//! The peer-credential checks moved to `maknae-io`; the `maknae_vault::` spelling stays for the daemon and the deputy.
#![cfg(unix)]

#[test]
fn the_vault_spelling_decides_over_a_real_socket() {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    let me = nix::unistd::getuid().as_raw();
    assert!(maknae_vault::peer_uid_is(&a, me).unwrap());
    assert!(!maknae_vault::peer_uid_is(&a, me.wrapping_add(1)).unwrap());
    assert!(maknae_vault::listener_uid_is(&a, me).unwrap());
    let creds = maknae_vault::PeerCreds {
        uid: me,
        gid: None,
        pid: None,
    };
    assert!(maknae_vault::creds_match_uid(&creds, me));
    assert!(maknae_vault::creds_match_listener_uid(&creds, me));
}
