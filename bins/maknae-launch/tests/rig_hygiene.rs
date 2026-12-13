const LIVE: [(&str, &str); 6] = [
    ("installed_live.rs", include_str!("installed_live.rs")),
    ("live_podman.rs", include_str!("live_podman.rs")),
    ("relay_live.rs", include_str!("relay_live.rs")),
    ("runtime_live.rs", include_str!("runtime_live.rs")),
    ("podman_live.rs", include_str!("podman_live.rs")),
    ("common/mod.rs", include_str!("common/mod.rs")),
];

const NEEDLES: [&str; 8] = [
    concat!("/etc/pki/", "rpm-gpg"),
    concat!("\"/", "tmp"),
    concat!("/usr/bin/", "maknae-launch"),
    concat!("/etc/maknae/", "launch.yaml"),
    concat!("tempdir", "()"),
    concat!("NamedTempFile", "::new("),
    concat!("temp_dir", "()"),
    concat!("rig", "()"),
];

#[cfg(target_os = "linux")]
const WATCH: &str = include_str!("common/watch.sh");

const NO_CGROUPS: &str = concat!("--cgroups", "=disabled");
const CGROUPS_FLAG: &str = concat!("\"--cgroups", "\"");
const DISABLED: &str = concat!("\"disabled", "\"");
const CRUN: &str = concat!("--runtime=", "/usr/bin/crun");

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

fn crun_array_around(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut start = None;
    for i in (0..at).rev() {
        match bytes[i] {
            b']' => depth += 1,
            b'[' if depth == 0 => {
                start = Some(i);
                break;
            }
            b'[' => depth -= 1,
            b';' | b'{' | b'}' if depth == 0 => break,
            _ => {}
        }
    }
    let mut depth = 0usize;
    let mut end = None;
    for (i, b) in bytes.iter().enumerate().skip(at) {
        match b {
            b'[' => depth += 1,
            b']' if depth == 0 => {
                end = Some(i + 1);
                break;
            }
            b']' => depth -= 1,
            b';' | b'{' | b'}' if depth == 0 => break,
            _ => {}
        }
    }
    match (start, end) {
        (Some(start), Some(end)) => text[start..end].contains(CRUN),
        _ => false,
    }
}

fn no_cgroups(text: &str) -> Vec<usize> {
    let mut found: Vec<usize> = text.match_indices(NO_CGROUPS).map(|(at, _)| at).collect();
    for (at, flag) in text.match_indices(CGROUPS_FLAG) {
        let rest =
            text[at + flag.len()..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if rest.starts_with(DISABLED) {
            found.push(at);
        }
    }
    found
}

fn hits(name: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for needle in NEEDLES {
        for (at, _) in text.match_indices(needle) {
            found.push(format!("{name}:{}: {needle}", line_of(text, at)));
        }
    }
    for at in no_cgroups(text) {
        if !crun_array_around(text, at) {
            found.push(format!(
                "{name}:{}: {NO_CGROUPS} without {CRUN}",
                line_of(text, at)
            ));
        }
    }
    found
}

#[test]
fn the_live_suites_name_no_host_specific_path() {
    let found: Vec<String> = LIVE
        .iter()
        .flat_map(|(name, text)| hits(name, text))
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_fixture_cache_is_where_policy_labels_container_storage() {
    let old = concat!(".cache/", "maknae-live");
    for (name, text) in LIVE {
        assert!(!text.contains(old), "{name} names the old fixture cache");
    }
    let common = LIVE.iter().find(|(n, _)| *n == "common/mod.rs").unwrap().1;
    assert!(common.contains(concat!(".local/share/containers/", "maknae-live")));
}

#[test]
fn each_needle_is_caught() {
    for needle in NEEDLES {
        let planted = format!("let x = \"{needle}\";\n");
        assert_eq!(hits("planted", &planted).len(), 1, "{needle}");
    }
    let bare = format!("args(&[\"run\", \"{NO_CGROUPS}\", \"x\"]);");
    assert_eq!(hits("planted", &bare).len(), 1);
    let paired = format!("args(&[\"run\", \"{CRUN}\", \"{NO_CGROUPS}\", \"x\"]);");
    assert!(hits("planted", &paired).is_empty());
    let apart = format!("args(&[\"{CRUN}\"]);\nargs(&[\"run\", \"{NO_CGROUPS}\", &x[..], \"y\"]);");
    assert_eq!(hits("planted", &apart).len(), 1);
    for planted in [
        format!("cmd.arg(\"{CRUN}\").arg(\"{NO_CGROUPS}\");"),
        format!("args.push(\"{CRUN}\");\nargs.push(\"{NO_CGROUPS}\");"),
        "args(&[\"run\", \"--cgroups\", \"disabled\", \"x\"]);".to_owned(),
        "args(&[\"run\",\n    \"--cgroups\",\n    \"disabled\"]);".to_owned(),
    ] {
        assert_eq!(hits("planted", &planted).len(), 1, "{planted}");
    }
    let split = format!("args(&[\"{CRUN}\", \"--cgroups\", \"disabled\"]);");
    assert!(hits("planted", &split).is_empty(), "{split}");
    for planted in [
        concat!("let d = tempfile::", "tempdir", "().unwrap();"),
        concat!("let d = Builder::new().", "tempdir", "().unwrap();"),
        concat!("let f = tempfile::", "NamedTempFile", "::new().unwrap();"),
        concat!("let d = std::env::", "temp_dir", "();"),
        concat!("let r = suite::", "rig", "();"),
    ] {
        assert_eq!(hits("planted", planted).len(), 1, "{planted}");
    }
}

#[test]
fn a_hit_names_its_own_line() {
    let needle = NEEDLES[0];
    let planted = format!("let a = 1;\n{needle}\n");
    assert_eq!(hits("planted", &planted), [format!("planted:2: {needle}")]);
    let planted = format!("let a = 1;\nlet b = \"{needle}\";\n");
    assert_eq!(hits("planted", &planted), [format!("planted:2: {needle}")]);
}

#[test]
fn every_live_suite_is_scanned() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut live: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with("_live.rs") || n.starts_with("live_"))
        .collect();
    live.sort();
    assert!(live.len() >= 4, "{live:?}");
    for name in &live {
        assert!(LIVE.iter().any(|(n, _)| n == name), "{name} is not scanned");
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::disallowed_methods)]
fn watched(base: &std::path::Path, pause: u32) {
    let pid_file = base.join("xdg/libpod/tmp/pause.pid");
    std::fs::create_dir_all(pid_file.parent().unwrap()).unwrap();
    std::fs::write(&pid_file, pause.to_string()).unwrap();
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", WATCH, "watch", "/usr/bin/true"])
        .arg(base)
        .arg("0")
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!base.exists());
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::disallowed_methods)]
fn the_watcher_ends_only_a_catatonit() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("watch-{}", std::process::id()));
    let mut other = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    watched(&scratch.join("base"), other.id());
    let left = other.try_wait().unwrap().is_none();
    let _ = other.kill();
    let _ = other.wait();
    assert!(left, "a pause.pid naming another process is not killed");

    {
        std::fs::create_dir_all(&scratch).unwrap();
        let named = scratch.join("catatonit");
        std::fs::write(&named, "#!/bin/sh\nread _\n").unwrap();
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut pause = std::process::Command::new(&named)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            pause.try_wait().unwrap().is_none(),
            "the stand-in catatonit runs until it is signalled"
        );
        watched(&scratch.join("base"), pause.id());
        let status = pause.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(15),
            "the catatonit is ended by SIGTERM: {status:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&scratch);
}
