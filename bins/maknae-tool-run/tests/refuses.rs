#![allow(clippy::disallowed_methods)]

#[test]
fn the_binary_refuses_to_start() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-tool-run"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(
        said.starts_with("maknae-tool-run: refusing to start: "),
        "{said}"
    );
    #[cfg(not(target_os = "linux"))]
    assert!(said.contains("not built on macOS"), "{said}");
    #[cfg(target_os = "linux")]
    assert!(said.contains("usage:"), "{said}");
}

#[test]
fn the_binary_prints_the_mode_its_loader_reads() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-tool-run"))
        .arg("--mode")
        .output()
        .unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    let why = String::from_utf8(out.stderr).unwrap();
    match std::fs::symlink_metadata("/etc/maknae-launch/launch.yaml") {
        Err(_) => assert_eq!((said.as_str(), out.status.success()), ("rootless\n", true)),
        Ok(_) if out.status.success() => {
            assert!(said == "rootless\n" || said == "rootful\n", "{said:?}");
            assert!(why.is_empty(), "{why}");
        }
        Ok(_) => assert!(
            why.starts_with("maknae-tool-run: /etc/maknae-launch/launch.yaml cannot be read: "),
            "{why}"
        ),
    }
}
