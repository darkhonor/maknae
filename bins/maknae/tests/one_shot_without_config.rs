#![allow(clippy::disallowed_methods)]
use std::process::{Command, Stdio};

#[test]
fn a_one_shot_without_a_config_fails_and_says_why() {
    let out = Command::new(env!("CARGO_BIN_EXE_maknae"))
        .args(["-p", "sentinel-809-prompt"])
        .env("MAKNAE_CONFIG_DIR", "/nonexistent/maknae-809-one-shot")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("maknae: "), "{err}");
    assert!(err.contains("/nonexistent/maknae-809-one-shot"), "{err}");
    assert!(out.stdout.is_empty());
}
