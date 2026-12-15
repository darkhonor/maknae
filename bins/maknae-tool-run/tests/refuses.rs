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
