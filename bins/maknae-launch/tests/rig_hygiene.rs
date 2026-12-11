const LIVE: [(&str, &str); 4] = [
    ("live_podman.rs", include_str!("live_podman.rs")),
    ("relay_live.rs", include_str!("relay_live.rs")),
    ("runtime_live.rs", include_str!("runtime_live.rs")),
    ("podman_live.rs", include_str!("podman_live.rs")),
];

const NEEDLES: [&str; 4] = [
    concat!("/etc/pki/", "rpm-gpg"),
    concat!("\"/", "tmp"),
    concat!("/usr/bin/", "maknae-launch"),
    concat!("/etc/maknae/", "launch.yaml"),
];

const NO_CGROUPS: &str = concat!("--cgroups", "=disabled");
const CRUN: &str = concat!("--runtime=", "/usr/bin/crun");

fn line_of(text: &str, at: usize) -> usize {
    text[..at].lines().count().max(1)
}

fn array_around(text: &str, at: usize) -> &str {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut start = 0;
    for i in (0..at).rev() {
        match bytes[i] {
            b']' => depth += 1,
            b'[' if depth == 0 => {
                start = i;
                break;
            }
            b'[' => depth -= 1,
            _ => {}
        }
    }
    let mut depth = 0usize;
    let mut end = text.len();
    for (i, b) in bytes.iter().enumerate().skip(at) {
        match b {
            b'[' => depth += 1,
            b']' if depth == 0 => {
                end = i + 1;
                break;
            }
            b']' => depth -= 1,
            _ => {}
        }
    }
    &text[start..end]
}

fn hits(name: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for needle in NEEDLES {
        for (at, _) in text.match_indices(needle) {
            found.push(format!("{name}:{}: {needle}", line_of(text, at)));
        }
    }
    for (at, _) in text.match_indices(NO_CGROUPS) {
        if !array_around(text, at).contains(CRUN) {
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
}
