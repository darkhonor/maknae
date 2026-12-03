#!/usr/bin/env python3
"""The independent oracle for darwin-cross-check.sh's counts (#198, #788).

  darwin-cross-oracle.py [--host <triple>] <root>             print "<checked> <feature passes>"
  darwin-cross-oracle.py [--host <triple>] <root> <gate-log>  require the gate's ok line to match

--host replaces the host triple `rustc -vV` reports, so the walk can be
exercised from any host.

The gate lets cargo decide per member. The oracle is a metadata walk: from each
member follow its own normal+dev edges, then normal edges only, over
`--filter-platform aarch64-apple-darwin`; a member reaching an SDK crate is
expected blocked unless the host is darwin. Every failure to derive or to read
is a FAIL, never a guess.

cargo and rustc run as darwin-cross-check.sh runs them: under `env -i` with the
gate's allowlist, RUSTUP_TOOLCHAIN set to the root's pin, from an empty cwd
outside the root with `--manifest-path`, so the root's `.cargo/config.toml` and
the caller's environment never reach the metadata view.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

TARGET = "aarch64-apple-darwin"
PASS_ENV = ("CARGO_HOME", "RUSTUP_HOME", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR", "CARGO_BUILD_JOBS")
CHANNEL = re.compile(r'^\s*channel\s*=\s*"([^"]*)"', re.M)
SDK = {"aws-lc-sys", "aws-lc-fips-sys", "ring"}
OK_LINE = re.compile(
    r"^darwin-cross-check: ok \(cross-checked (\d+) crates for "
    + re.escape(TARGET)
    + r" \+ (\d+) feature pass\(es\),",
    re.M,
)


def fail(msg):
    print(f"darwin-cross-oracle: FAIL: {msg}")
    sys.exit(1)


def hermetic(root):
    try:
        with open(os.path.join(root, "rust-toolchain.toml"), encoding="utf-8") as f:
            m = CHANNEL.search(f.read())
    except OSError as e:
        fail(f"cannot read the root's rust-toolchain.toml — refusing to guess: {e}")
    if not m:
        fail("the root's rust-toolchain.toml pins no channel — refusing to guess")
    channel = m.group(1)
    caller_tc = os.environ.get("RUSTUP_TOOLCHAIN")
    if caller_tc and caller_tc != channel:
        fail(f"RUSTUP_TOOLCHAIN={caller_tc} overrides the pin '{channel}' — unset it and re-run")
    home = os.environ.get("HOME", "")
    if not home:
        fail("HOME is unset; the hermetic cwd lives under it")
    base = os.path.join(home, ".cache", "maknae-gates")
    os.makedirs(base, exist_ok=True)
    cwd = os.path.realpath(tempfile.mkdtemp(prefix="darwin-cross-oracle.", dir=base))
    root_real = os.path.realpath(root)
    if (cwd + "/").startswith(root_real + "/"):
        shutil.rmtree(cwd, ignore_errors=True)
        fail(f"the oracle cwd '{cwd}' lies under the root '{root_real}'; refusing to run")
    home_real, anc = os.path.realpath(home), cwd
    while anc != "/":
        anc = os.path.dirname(anc)
        if anc != home_real:
            for cfg in (os.path.join(anc, ".cargo", "config.toml"), os.path.join(anc, ".cargo", "config")):
                if os.path.exists(cfg):
                    shutil.rmtree(cwd, ignore_errors=True)
                    fail(f"'{cfg}' sits on the oracle cwd's ancestor chain and cargo would read it")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "RUSTUP_TOOLCHAIN": channel}
    env.update({v: os.environ[v] for v in PASS_ENV if os.environ.get(v)})
    return root_real, cwd, env


def run(cwd, env, *cmd):
    try:
        out = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    except OSError as e:
        fail(f"cannot run {cmd[0]}: {e}")
    if out.returncode != 0:
        fail(f"`{' '.join(cmd)}` failed — refusing to guess: {out.stderr.strip()[-500:]}")
    return out.stdout


def host_only(p):
    kinds = {k for t in p["targets"] for k in t["kind"]}
    return bool(kinds) and kinds <= {"proc-macro", "custom-build"}


def expected(meta, host):
    members = set(meta["workspace_members"])
    ws = [p["id"] for p in meta["packages"] if p["id"] in members and not host_only(p)]
    name = {p["id"]: p["name"] for p in meta["packages"]}
    edges = {}
    for n in meta["resolve"]["nodes"]:
        for d in n["deps"]:
            kinds = {(k.get("kind") or "normal") for k in d["dep_kinds"]}
            edges.setdefault(n["id"], []).append((d["pkg"], kinds))

    def reaches_sdk(start):
        seen, frontier = set(), [(start, True)]
        while frontier:
            node, is_root = frontier.pop()
            if node in seen:
                continue
            seen.add(node)
            if name[node] in SDK:
                return True
            for dep, kinds in edges.get(node, []):
                if "normal" in kinds or (is_root and "dev" in kinds):
                    frontier.append((dep, False))
        return False

    checked = [pid for pid in ws if host == TARGET or not reaches_sdk(pid)]
    feats = {p["id"]: [f for f in p.get("features", {}) if f != "default"] for p in meta["packages"]}
    return len(checked), sum(len(feats[pid]) for pid in checked)


def main(argv):
    host = None
    if len(argv) > 2 and argv[1] == "--host":
        host, argv = argv[2], argv[:1] + argv[3:]
    if len(argv) not in (2, 3) or argv[1].startswith("-"):
        fail("usage: darwin-cross-oracle.py [--host <triple>] <root> [<gate-log>]")
    root, cwd, env = hermetic(argv[1])
    try:
        raw = run(cwd, env, "cargo", "metadata", "--manifest-path", os.path.join(root, "Cargo.toml"),
                  "--format-version", "1", "--locked", "--filter-platform", TARGET)
        if host is None:
            host = next((ln[6:] for ln in run(cwd, env, "rustc", "-vV").splitlines() if ln.startswith("host: ")), "")
    finally:
        shutil.rmtree(cwd, ignore_errors=True)
    if not host:
        fail("rustc -vV reported no host triple — refusing to guess")
    try:
        want = expected(json.loads(raw), host)
    except (ValueError, KeyError, TypeError) as e:
        fail(f"the oracle walk failed — refusing to guess: {e!r}")
    if len(argv) == 2:
        print(f"{want[0]} {want[1]}")
        return
    try:
        with open(argv[2], encoding="utf-8", errors="replace") as f:
            log = f.read()
    except OSError as e:
        fail(f"cannot read the gate log: {e}")
    oks = OK_LINE.findall(log)
    if len(oks) != 1:
        fail(f"the gate log has {len(oks)} ok lines, not exactly one — the gate did not pass, or its report changed shape")
    got = (int(oks[0][0]), int(oks[0][1]))
    if got != want:
        fail(
            f"gate reports {got[0]} checked + {got[1]} feature passes but the oracle derives "
            f"{want[0]} + {want[1]} — the gate is walking a different set than it should"
        )
    print(f"darwin-cross-oracle: ok (gate reports {got[0]} checked + {got[1]} feature passes; independently derived: {want[0]} + {want[1]})")


if __name__ == "__main__":
    main(sys.argv)
