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
"""

import json
import re
import subprocess
import sys

TARGET = "aarch64-apple-darwin"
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


def run(root, *cmd):
    try:
        out = subprocess.run(cmd, cwd=root, capture_output=True, text=True, check=False)
    except OSError as e:
        fail(f"cannot run {cmd[0]}: {e}")
    if out.returncode != 0:
        fail(f"`{' '.join(cmd)}` failed in '{root}' — refusing to guess: {out.stderr.strip()[-500:]}")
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
    root = argv[1]
    raw = run(root, "cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET)
    if host is None:
        host = next((ln[6:] for ln in run(root, "rustc", "-vV").splitlines() if ln.startswith("host: ")), "")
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
