#!/usr/bin/env python3
"""Generate the derived architecture diagrams for `design/diagrams/` (issue #196).

Emits SVG directly. No Mermaid, no Graphviz, no npm, no `xtask` — Python 3 and
nothing else, matching this repo's existing tooling idiom (`ci/gates/*.py`).

WHAT THIS DERIVES, AND FROM WHAT. Every fact rendered comes from something that
ENFORCES it, never from something that merely describes it:

  TCB membership   ci/gates/lib.sh   — the list P1 actually polices
  bin dependencies cargo metadata    — the resolved closure per bin, from source
  members/bins     cargo metadata    — the workspace itself

`packaging/isolation-contract.md` is deliberately NOT a source: it mirrors
lib.sh, and a diagram generated from a mirror can agree with the mirror while
both drift from the gate.

NOTATION. UML 2.5.1 (OMG formal/2017-12-05). Where Maknae needs something UML
does not model — "this edge is refused by a CI gate" — it is expressed as a UML
STEREOTYPE («gate:P1»), which is UML's own extension mechanism, rather than as a
private colour or glyph. Colour is styling only and carries no meaning; a reader
who knows UML needs no key from us.
"""

import hashlib
import json
import tomllib
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "design" / "diagrams"

# Externals worth a box. Cargo.lock holds ~260 crates; rendering them is a
# hairball. Curated for SECURITY or ARCHITECTURAL weight, not usage count —
# edit this list, not the logic below.
KEY_EXTERNALS = {
    "tokio": "async runtime",
    "rustls": "TLS 1.3",
    "tokio-rustls": "TLS over the UDS",
    "aws-lc-fips-sys": "FIPS 140-3 module",
    "aws-lc-rs": "FIPS provider",
    "rustix": "safe SCM_RIGHTS (owned descriptors)",
    "nix": "syscall surface",
    "zeroize": "secret hygiene",
    "vaultrs": "Vault client",
    "rcgen": "plane identity CSR",
    "yaml-rust2": "config parser (untrusted input)",
}

# --- house styling. NOT notation: UML specifies shape/line/arrowhead, not palette.
FONT = "Helvetica, Arial, sans-serif"
INK, MUTED = "#2C2C2A", "#5F5E5A"
TRUST_FILL, TRUST_INK, TRUST_LINE = "#EEEDFE", "#26215C", "#534AB7"
PLAIN_FILL, PLAIN_LINE = "#F1EFE8", "#5F5E5A"
OK_FILL, OK_LINE = "#E1F5EE", "#0F6E56"
WARN = "#B3452F"


def sh(*args: str) -> str:
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=True).stdout


LIB_SH = "ci/gates/lib.sh"
LIB_SH_ARRAYS = ("PRIVILEGED_CRATES", "UNTRUSTED_BINS", "LOOP_CRATES", "TRUSTED_ROOTS",
                 "TRUST_CONSUMER_ALLOW", "SYS_CONSUMER_ALLOW")
LIB_SH_SCALARS = ("SYS_CRATE",)
_LIB_TOKEN = re.compile(r'"?(?:[a-z0-9-]+(?:=[a-z0-9-]+(?:,[a-z0-9-]+)*)?|\$\{([A-Z_]+)\[@\]\})"?')


def lib_sh_lists(src: str) -> dict:
    """The lists the diagrams read from lib.sh, refusing every form it does not parse."""
    names = LIB_SH_ARRAYS + LIB_SH_SCALARS

    def refuse(name, why):
        sys.exit(f"{LIB_SH}: {name}: {why}; the diagram generator parses only a single-line "
                 f"NAME=(...) array or NAME=\"...\" scalar, assigned once")

    defs = {}
    for n, line in enumerate(src.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for name in names:
            for m in re.finditer(rf"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])", line):
                if re.search(r"\$\{#?$|\$$", line[:m.start()]):
                    continue
                if m.start() != 0 or line[m.end():m.end() + 1] != "=":
                    refuse(name, f"line {n} uses a form other than NAME=")
                if name in defs:
                    refuse(name, f"line {n} assigns it a second time")
                defs[name] = (n, line[m.end() + 1:])
    out = {}
    for name in LIB_SH_SCALARS:
        if name not in defs:
            refuse(name, "it is not assigned")
        n, rhs = defs[name]
        m = re.fullmatch(r'"([A-Za-z0-9_-]+)"\s*', rhs)
        if not m:
            refuse(name, f"line {n} is not a plain quoted word")
        out[name] = m.group(1)
    raw = {}
    for name in LIB_SH_ARRAYS:
        if name not in defs:
            refuse(name, "it is not assigned")
        n, rhs = defs[name]
        m = re.fullmatch(r"\(([^()#\\'`]*)\)\s*", rhs)
        if not m:
            refuse(name, f"line {n} is not a single-line array with no comment or continuation")
        for tok in m.group(1).split():
            t = _LIB_TOKEN.fullmatch(tok)
            if not t or tok.count('"') not in (0, 2) or (tok.startswith('"') != tok.endswith('"')):
                refuse(name, f"line {n} holds a token it does not parse: {tok}")
            if t.group(1) and t.group(1) not in LIB_SH_ARRAYS:
                refuse(name, f"line {n} expands an array it does not read: {t.group(1)}")
        raw[name] = m.group(1).split()

    def arr(name, seen=()):
        if name in seen:
            refuse(name, "it expands itself")
        res = []
        for tok in raw[name]:
            tok = tok.strip('"')
            ref = re.fullmatch(r"\$\{([A-Z_]+)\[@\]\}", tok)
            res += arr(ref.group(1), seen + (name,)) if ref else [tok]
        return res

    out.update({name: arr(name) for name in LIB_SH_ARRAYS})
    return out


def gate_facts(src: str = None) -> dict:
    """PRIVILEGED_CRATES / UNTRUSTED_BINS / TRUST_CONSUMER_ALLOW, parsed from the gate."""
    lists = tcb_lists(src if src is not None else (ROOT / LIB_SH).read_text())
    allow = [(b, c) for b, cs in lists["allow"].items() for c in cs]
    return {"privileged": sorted(lists["privileged"]), "untrusted_bins": lists["untrusted"],
            "allow": sorted(allow)}


def workspace() -> dict:
    meta = json.loads(sh("cargo", "metadata", "--no-deps", "--format-version", "1"))
    members, bins = [], []
    for p in meta["packages"]:
        if any(t["kind"] == ["bin"] for t in p["targets"]):
            bins.append(p["name"])
        if any(t["kind"] in (["lib"], ["rlib"]) for t in p["targets"]):
            members.append(p["name"])
    return {"crates": sorted(members), "bins": sorted(bins)}


SUPPORTED_TARGETS = ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")


def dep_closure(binaries: list[str], triples=SUPPORTED_TARGETS) -> dict:
    """{triple: {bin: (closure, direct)}} over normal-kind edges of cargo's
    resolve graph, one `--filter-platform` per supported target.

    Read from source, never from a compiled binary (#314). dev- and
    build-dependencies are in no shipped artifact, so they are excluded.
    """
    out = {}
    for t in triples:
        try:
            meta = json.loads(sh("cargo", "metadata", "--format-version", "1",
                                 "--filter-platform", t))
        except (subprocess.CalledProcessError, json.JSONDecodeError) as e:
            sys.exit(f"cargo metadata --filter-platform {t} failed: {e}")
        by_id = {p["id"]: p["name"] for p in meta["packages"]}
        roots = {p["name"]: p["id"] for p in meta["packages"]
                 if p["id"] in set(meta["workspace_members"])}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

        def normal(n):
            for d in nodes[n]["deps"]:
                kinds = {k.get("kind") for k in d.get("dep_kinds", [])}
                if not kinds or kinds & {None, "null"}:
                    yield d["pkg"]

        per = {}
        for b in binaries:
            if b not in roots:
                sys.exit(f"{b} is not a workspace member -- cargo metadata knows nothing of it")
            seen, stack = {roots[b]}, [roots[b]]
            while stack:
                for d in normal(stack.pop()):
                    if d not in seen:
                        seen.add(d)
                        stack.append(d)
            per[b] = ({by_id[i] for i in seen}, {by_id[i] for i in normal(roots[b])})
        out[t] = per
    return out


def target_tag(reached, triples) -> str:
    """'' when reached on every target, else the OS stereotype of the targets it is reached on."""
    def os_of(t):
        return "macos" if t.endswith("apple-darwin") else t.split("-")[2]

    reached = set(reached)
    if reached == set(triples):
        return ""
    oses = sorted({os_of(t) for t in reached})
    whole = all({u for u in triples if os_of(u) == o} <= reached for o in oses)
    return "«" + ", ".join(oses if whole else sorted(reached)) + "»"


def provenance() -> str:
    """The state of the INPUTS these diagrams were derived from.

    Deliberately NOT `HEAD`. A HEAD-based stamp can never be correct for a
    committed diagram: the commit that *carries* an SVG is necessarily one later
    than the commit whose sources produced it, so the stamp chases itself and
    "regenerate, then diff" can never come back clean. That is not a cosmetic
    problem — it makes the artifact unverifiable, which is the one thing the
    stamp exists to prevent. (Found by review on #202, after a first version
    stamped HEAD and shipped a stale, dirty-worktree hash.)

    So the stamp names the last commit that touched an actual INPUT — `lib.sh`
    and the manifests. Unrelated commits do not move it, regeneration is
    idempotent, and a reviewer can check the claim by regenerating and getting
    byte-identical files back.
    """
    inputs = ["ci/gates/lib.sh", "Cargo.toml"] + sorted(
        str(p.relative_to(ROOT)) for p in ROOT.glob("*/*/Cargo.toml")
    )
    sha = sh("git", "log", "-1", "--format=%H", "--", *inputs).strip()[:8] or "unknown"
    date = sh("git", "log", "-1", "--format=%cs", "--", *inputs).strip() or "unknown"
    dirty = ""
    if sh("git", "status", "--porcelain", "--", *inputs).strip():
        # Loud on purpose: an input was edited but not committed, so these
        # diagrams came from a state that exists nowhere in history.
        dirty = " +UNCOMMITTED-INPUTS"
    return f"inputs at {sha}{dirty} · {date}"


def content_stamp(rel: str) -> str:
    """Provenance for a CURATED input, as a hash of its bytes.

    A commit sha cannot work here. `standards-profile.toml` and the SVG it
    produces necessarily travel in the SAME commit, so a sha computed at
    generation time is always the PREVIOUS commit's -- the identical chasing
    failure that made the first HEAD-based stamp unverifiable (#202). Review of
    #204 then found the mirror-image bug: excluding the curated file entirely
    let a claim change -- a status flipping `adopted` to `enforced` -- regenerate
    the diagram under an UNCHANGED stamp.

    A content hash escapes both. It is knowable before the commit exists, so
    regeneration stays idempotent; it moves whenever any claim moves; and a
    reviewer checks it with `sha256sum`, needing no git history at all.

    The generator itself is deliberately NOT hashed. Its effect is already
    carried by the SVG bytes -- a renderer change that alters output changes the
    file, and one that does not is not a fact about the artifact. Hashing it
    would rewrite every footer on every unrelated generator edit.
    """
    h = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()[:10]
    # The hash identifies the input exactly; it does not say how OLD the image
    # is, and #196 requires a date for a specific reason -- "a stale image on a
    # documentation site is read as current by people with no way to check."
    # So the repo-state anchor rides along. It is deliberately NOT labelled as
    # this diagram's inputs (the #204 finding): the hash names those. This says
    # which repo state rendered it, which is the staleness question a reader of
    # a published image actually has.
    return f"{rel}@{h} · maknae {_repo_anchor()}"


def _repo_anchor() -> str:
    inputs = ["ci/gates/lib.sh", "Cargo.toml"] + sorted(
        str(p.relative_to(ROOT)) for p in ROOT.glob("*/*/Cargo.toml")
    )
    sha = sh("git", "log", "-1", "--format=%H", "--", *inputs).strip()[:8] or "unknown"
    date = sh("git", "log", "-1", "--format=%cs", "--", *inputs).strip() or "unknown"
    return f"{sha} · {date}"


# --- evidence resolution --------------------------------------------------

_ADR = re.compile(r"\bADR-(\d{4})\b")
_PATH = re.compile(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+|\b[A-Za-z0-9_\-]+\.(?:toml|md)\b")


def check_evidence(rows: list, field: str, where: str) -> None:
    """Every evidence citation must name something a reader can open.

    Hard-fails generation. The rule was stated in the README from the start and
    enforced only by an ad-hoc script whose regex required a file EXTENSION --
    so `design/references/oauth-compliance` (real file: `.md`) was never a
    candidate to check, and shipped dead. Found by review on #204. An
    unenforced rule is a wish, so this now runs on every generation.
    """
    bad = []
    for r in rows:
        ev = r.get(field, "")
        for adr in _ADR.findall(ev):
            if not list(ROOT.glob(f"design/adr/ADR-{adr}-*.md")):
                bad.append((r, f"ADR-{adr}"))
        for tok in _PATH.findall(ev):
            tok = tok.split(":")[0].rstrip(".,;")
            # A slash alone does not make a path: "TLS 1.2/1.3", "SC-10/AC-12"
            # and RFC lists all contain one. A repo path starts at a directory
            # that actually exists at the root, which none of those do.
            head = tok.split("/")[0]
            if "/" in tok and not (ROOT / head).is_dir():
                continue
            if (ROOT / tok).exists():
                continue
            near = sorted(p.name for p in ROOT.glob(tok + ".*"))
            bad.append((r, tok + (f"  (did you mean {near[0]}?)" if near else "")))
    if bad:
        lines = "\n".join(f"    {r.get('name', r.get('label', '?'))}: {t}" for r, t in bad)
        sys.exit(f"{where}: evidence cites paths that do not resolve:\n{lines}")


_TEST = re.compile(r"([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)::([A-Za-z_][A-Za-z0-9_]*)")


_RAW_STR = re.compile(r'b?r(#*)"')
_CHAR_LIT = re.compile(r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.)|[^\\'\n])'")


def _rust_code_only(src: str) -> str:
    """Blank Rust comments (`//` lines, nested `/* */` blocks) and string and
    char literals (plain, byte, raw) to spaces, keeping newlines, so a test
    attribute or fn named only inside one never resolves a citation."""
    out, i, n = [], 0, len(src)

    def blank(a: int, b: int) -> None:
        out.append("".join(c if c == "\n" else " " for c in src[a:b]))

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j); i = j
        elif src.startswith("/*", i):
            j, depth = i + 2, 1
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1; j += 2
                elif src.startswith("*/", j):
                    depth -= 1; j += 2
                else:
                    j += 1
            blank(i, j); i = j
        elif (m := _RAW_STR.match(src, i)) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            j = n if j < 0 else j + len(close)
            blank(i, j); i = j
        elif c == '"' or (c == "b" and src.startswith('b"', i) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))):
            j = i + (2 if c == "b" else 1)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            blank(i, j); i = j
        elif c == "'" and (m := _CHAR_LIT.match(src, i)):
            blank(i, m.end()); i = m.end()
        else:
            out.append(c); i += 1
    return "".join(out)


_TEST_ATTR = r"#\[\s*(?:tokio\s*::\s*)?test\s*(?:\([^\]]*\))?\s*\]"


def check_tests(rows: list, field: str, where: str) -> None:
    """Every `path::test_fn` citation must name a #[test] fn that exists in that
    file, in code: a comment or string literal naming one does not count, and
    only `#[test]`, `#[tokio::test]` and `#[tokio::test(...)]` mark a test."""
    bad = []
    for r in rows:
        raw = r.get(field, "")
        for item in (i.strip() for i in raw.split("·")) if raw.strip() else ():
            m = _TEST.fullmatch(item)
            if not m:
                bad.append((r, f"{item!r} (not <repo/path>::<test_fn>)"))
                continue
            path, fn = m.groups()
            f = ROOT / path
            if not f.is_file():
                bad.append((r, f"{path} (no such file)"))
            elif not re.search(rf"{_TEST_ATTR}\s*(?:#\[[^\]]*\]\s*)*(?:async\s+)?fn\s+{fn}\s*\(",
                               _rust_code_only(f.read_text())):
                bad.append((r, f"{path}::{fn} (no such #[test] fn)"))
    if bad:
        lines = "\n".join(f"    {r.get('name', r.get('label', '?'))}: {t}" for r, t in bad)
        sys.exit(f"{where}: test citations do not resolve:\n{lines}")


STATUS_LEGEND = ("«live» built, reachable in production · «unreachable» built, no production "
                 "caller · «decided» in an ADR, not built · «#N» planned in that issue")
_ISSUE = re.compile(r"#\d+")


def check_status(rows: list, where: str) -> None:
    """A sequence that marks build status marks every step, and each mark cites its proof:
    `live` and `unreachable` a source path or a test, `decided` an ADR, `#N` that issue."""
    if not any("status" in r for r in rows):
        return
    bad = []
    for r in rows:
        st, ev = r.get("status"), f'{r.get("evidence", "")} {r.get("test", "")}'
        if st is None:
            bad.append((r, "no status"))
        elif not isinstance(st, str):
            bad.append((r, f"status {st!r} is not a string"))
        elif st in ("live", "unreachable"):
            src = [t.split(":")[0] for t in _PATH.findall(ev) if t.startswith(("crates/", "bins/"))]
            if not (r.get("test", "").strip() or any((ROOT / t).is_file() for t in src)):
                bad.append((r, f"{st} cites no source path or test"))
        elif st == "decided":
            if not _ADR.search(ev):
                bad.append((r, "decided cites no ADR"))
        elif _ISSUE.fullmatch(st):
            if not re.search(rf"{re.escape(st)}\b", ev):
                bad.append((r, f"{st} is not in its evidence"))
        else:
            bad.append((r, f"unknown status {st!r}"))
    if bad:
        lines = "\n".join(f"    {r.get('label', '?')}: {t}" for r, t in bad)
        sys.exit(f"{where}: status marks do not resolve:\n{lines}")


# --- facts: the internal crate graph and each crate's direct externals -----

def crate_graph() -> dict:
    """Direct, normal-kind dependencies among workspace members, plus each
    member's direct externals. dev- and build-dependencies are excluded: they
    are not in any shipped artifact, so they are not part of what this diagram
    claims."""
    meta = json.loads(sh("cargo", "metadata", "--format-version", "1"))
    members = {p["name"] for p in meta["packages"] if p["id"] in meta["workspace_members"]}
    internal, external = {}, {}
    for p in meta["packages"]:
        if p["name"] not in members:
            continue
        ins, exs = set(), set()
        for d in p["dependencies"]:
            if d["kind"] not in (None, "null"):
                continue
            (ins if d["name"] in members else exs).add(d["name"])
        internal[p["name"]] = sorted(ins)
        external[p["name"]] = sorted(exs)
    return {"members": sorted(members), "deps": internal, "ext": external}


def layer_of(deps: dict) -> dict:
    """Longest-path layering. The graph is a DAG (cargo enforces it), so the
    recursion terminates; the `seen` guard is belt-and-braces, not a cycle
    handler."""
    lvl = {}

    def L(n, seen=()):
        if n in lvl:
            return lvl[n]
        if n in seen:
            return 0
        lvl[n] = 1 + max([L(d, seen + (n,)) for d in deps.get(n, [])], default=-1)
        return lvl[n]

    for n in deps:
        L(n)
    return lvl


def order_rows(rows: dict, deps: dict, sweeps: int = 12) -> dict:
    """Barycentre ordering, swept both ways, to cut edge crossings.

    Without it the bands are alphabetical and the kernel's twelve edges cross
    nearly everything. This is the standard Sugiyama heuristic, not an exact
    minimum -- it does not need to be, it needs to be readable."""
    pos = {n: i for r in rows.values() for i, n in enumerate(r)}
    up = {n: [d for d in deps.get(n, [])] for n in pos}
    down = {}
    for n, ds in up.items():
        for d in ds:
            down.setdefault(d, []).append(n)
    for s in range(sweeps):
        use = up if s % 2 == 0 else down
        for lv in (sorted(rows) if s % 2 == 0 else sorted(rows, reverse=True)):
            r = rows[lv]
            key = {}
            for n in r:
                nb = [pos[x] for x in use.get(n, []) if x in pos]
                key[n] = sum(nb) / len(nb) if nb else pos[n]
            rows[lv] = sorted(r, key=lambda n: (key[n], n))
            for i, n in enumerate(rows[lv]):
                pos[n] = i
    return rows




# --- SVG primitives -------------------------------------------------------

_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def load_toml(name: str) -> dict:
    try:
        return tomllib.loads((OUT / name).read_text())
    except tomllib.TOMLDecodeError as e:
        sys.exit(f"{name}: is not valid TOML: {e}")


def esc(s: str) -> str:
    if _XML_BAD.search(s):
        sys.exit(f"text holds a character XML cannot carry: {s!r}")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, s, size=12, weight="400", fill=INK, anchor="start", mono=False,
         halo=None):
    fam = "ui-monospace, SFMono-Regular, Menlo, monospace" if mono else FONT
    h = (f' stroke="{halo}" stroke-width="3.5" paint-order="stroke" '
         'stroke-linejoin="round"') if halo else ""
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="{fam}" '
            f'font-size="{size}" font-weight="{weight}" fill="{fill}"{h}>{esc(s)}</text>')


def box(x, y, w, h, fill, stroke, rx=8, dash=None, sw="0.75"):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}"{d}/>')


def svg(w, h, body, title, desc):
    return (f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'xmlns="http://www.w3.org/2000/svg" role="img">\n'
            f'  <title>{esc(title)}</title>\n  <desc>{esc(desc)}</desc>\n'
            f'  <rect x="0" y="0" width="{w}" height="{h}" fill="#FFFFFF"/>\n'
            + body + "\n</svg>\n")


def footer(w, h, note):
    return (text(24, h - 16, note, 10, fill=MUTED)
            + text(w - 24, h - 16, "UML 2.5.1 (OMG formal/2017-12-05)", 10,
                   fill=MUTED, anchor="end"))


# --- D2: crate x binary dependency matrix ---------------------------------

def matrix_cells(bins: list, closures: dict) -> dict:
    """{(crate, bin): target tag} for every crate a bin reaches on some target."""
    triples = list(closures)
    hit = {}
    for t in triples:
        for b in bins:
            for c in closures[t][b][0]:
                hit.setdefault((c, b), set()).add(t)
    return {k: target_tag(ts, triples) for k, ts in hit.items()}


def d2_matrix(gates, ws, links, prov) -> str:
    """Which crates each artifact can REACH through its dependency graph, and
    which cells a gate refuses.

    Source-level reachability, NOT linker-retained content -- see the caption
    and `dep_closure`. Renamed from "linkage" on #314 review: the old wording
    claimed artifact inspection this no longer performs.

    A matrix, not a graph — no layout engine needed. Shaped after DoDAF SV-6's
    resource-flow matrix; the cells carry UML stereotypes.
    """
    bins = ws["bins"]
    lists = tcb_lists((ROOT / LIB_SH).read_text())
    triples = list(links)
    cells = matrix_cells(bins, links)
    linked = sorted({c for (c, _) in cells} & set(ws["crates"]))
    ext = sorted({c for (c, _) in cells} & set(KEY_EXTERNALS))

    allowed = lists["allow"]
    rowh, x0, colw = 22, 250, 124
    top = 152
    h = top + (len(linked) + len(ext) + 3) * rowh + 96
    w = x0 + colw * len(bins) + 40

    p = [box(24, 24, w - 48, h - 64, "#FFFFFF", MUTED, rx=16),
         text(44, 52, "Crate × binary dependency reachability, and what the gates refuse", 15, "600"),
         text(44, 72, "Source-level reachability from cargo's resolve graph (normal-kind edges, "
                      f"each of {', '.join(triples)}) — NOT proof the linker retained the crate.",
              11, fill=MUTED),
         text(44, 88, "«» denotes a UML stereotype. A refused cell is refused by gate P1's "
                      "per-consumer allowlist, not merely absent today.", 11, fill=MUTED)]

    # column heads
    for i, b in enumerate(bins):
        cx = x0 + i * colw + colw / 2
        if b in lists["trusted_roots"]:
            fill, line, ink, dash, stereo = TRUST_FILL, TRUST_LINE, TRUST_INK, None, "«trusted»"
        elif b in lists["untrusted"]:
            fill, line, ink, dash, stereo = PLAIN_FILL, PLAIN_LINE, INK, "4 3", "«untrusted»"
        else:
            fill, line, ink, dash, stereo = "#FFFFFF", WARN, INK, "2 3", "«unclassified»"
        p.append(box(x0 + i * colw + 6, top - 44, colw - 12, 34, fill, line, dash=dash))
        p.append(text(cx, top - 29, b, 12 if len(b) < 15 else 11, "600", anchor="middle",
                      fill=ink, mono=True))
        p.append(text(cx, top - 16, stereo, 9, anchor="middle", fill=line))

    def rows(items, label, y):
        p.append(text(44, y - 6, label, 11, "600", fill=MUTED))
        for j, c in enumerate(items):
            ry = y + j * rowh
            priv = c in lists["privileged"]
            if j % 2 == 0:
                p.append(box(40, ry, w - 80, rowh, "#FAFAF8", "none", rx=3, sw="0"))
            p.append(text(48, ry + 14, c, 11, "600" if priv else "400",
                          fill=TRUST_INK if priv else INK, mono=True))
            if priv:
                p.append(text(48 + 8.2 * len(c) + 8, ry + 14, "«privileged»", 9,
                              fill=TRUST_LINE))
            for i, b in enumerate(bins):
                cx = x0 + i * colw + colw / 2
                if (c, b) in cells:
                    tag = cells[(c, b)]
                    fill = TRUST_LINE if priv else OK_LINE
                    p.append(text(cx - (14 if tag else 0), ry + 15, "●", 13, anchor="middle",
                                  fill=fill))
                    if tag:
                        p.append(text(cx - 4, ry + 15, tag, 8, fill=fill))
                elif priv and c not in allowed.get(b, set()):
                    # Not merely absent: P1 refuses it, and P2 proves the artifact agrees.
                    # Beside the mark, not beneath it: at 8pt below a 22px row the
                    # label printed over the next crate's name.
                    p.append(text(cx - 6, ry + 15, "✕", 12, anchor="middle", fill=WARN))
                    p.append(text(cx + 4, ry + 15, "«gate:P1»", 8, fill=WARN))
                else:
                    p.append(text(cx, ry + 15, "·", 12, anchor="middle", fill="#C9C7C0"))
        return y + len(items) * rowh

    y = rows(linked, "workspace crates", top)
    y = rows(ext, "key external dependencies", y + 30)

    # legend
    ly = y + 26
    p.append(text(44, ly, "● reachable", 10, fill=OK_LINE))
    p.append(text(130, ly, "● reachable (privileged)", 10, fill=TRUST_LINE))
    p.append(text(285, ly, "✕ refused by gate", 10, fill=WARN))
    p.append(text(410, ly, "· not reachable", 10, fill=MUTED))
    p.append(text(510, ly, "● «linux» reachable on those targets only", 10, fill=OK_LINE))
    p.append(text(44, ly + 16, "«unclassified»: in neither TRUSTED_ROOTS nor UNTRUSTED_BINS "
                               "of ci/gates/lib.sh", 10, fill=WARN))
    p.append(footer(w, h, f"generated from ci/gates/lib.sh + cargo metadata · {prov}"))
    return svg(w, h, "\n  ".join(p),
               "Maknae crate to binary dependency matrix",
               "Which workspace crates and key external dependencies each Maknae binary "
               "can reach through its resolved dependency graph, with the cells a CI gate "
               "refuses marked as UML stereotypes. Source-level reachability, not linker "
               "retention.")


# --- D1: TCB boundary, UML component diagram ------------------------------

def tcb_lists(src: str) -> dict:
    """The trust lists of ci/gates/lib.sh, with `${NAME[@]}` expanded."""
    raw = lib_sh_lists(src)
    allow = {}
    for entry in raw["TRUST_CONSUMER_ALLOW"]:
        k, _, v = entry.partition("=")
        allow.setdefault(k, set()).update(v.split(","))
    return {"privileged": raw["PRIVILEGED_CRATES"], "untrusted": raw["UNTRUSTED_BINS"],
            "loop": raw["LOOP_CRATES"], "trusted_roots": raw["TRUSTED_ROOTS"],
            "allow": allow, "sys_crate": raw["SYS_CRATE"],
            "sys_allow": raw["SYS_CONSUMER_ALLOW"]}


def tcb_partition(lists: dict, bins: list, crates: list, closures: dict) -> dict:
    """Where every workspace binary and crate sits, from lib.sh and the closures."""
    priv, members = set(lists["privileged"]), set(crates)
    roots = [b for b in lists["trusted_roots"] if b in bins]
    untrusted = [b for b in lists["untrusted"] if b in bins]
    unclassified = sorted(b for b in bins if b not in roots and b not in untrusted)
    triples = list(closures)

    def reach(b):
        return (set().union(*(closures[t][b][0] for t in triples)) & members) - {b}

    def side(bs):
        return set().union(*(reach(b) for b in bs)) if bs else set()

    t_side, u_side = side(roots), side(untrusted)
    hit = {}
    for t in triples:
        for b in bins:
            for c in (closures[t][b][0] & members) - {b}:
                hit.setdefault(c, set()).add(t)
    uses = {b: sorted(set().union(*(closures[t][b][1] for t in triples)) & priv)
            for b in bins}
    linked_by = {b: sorted(r for r in roots if b in reach(r))
                 for b in unclassified}
    return {
        "roots": roots, "untrusted": untrusted, "unclassified": unclassified,
        "tcb": sorted(priv & members),
        "reached_by": {c: sorted(r for r in roots if c in reach(r)) for c in priv & members},
        "supporting": sorted(t_side - u_side - priv),
        "shared": sorted((t_side & u_side) - priv),
        "untrusted_only": sorted(u_side - t_side - priv),
        "neither": sorted(members - t_side - u_side - priv - set(bins)),
        "uses": uses, "linked_by": linked_by,
        "tags": {c: target_tag(ts, triples) for c, ts in hit.items() if target_tag(ts, triples)},
    }


def d1_tcb(gates, ws, links, prov) -> str:
    """What is in the TCB and where the boundary runs.

    UML 2.5.1 component diagram: components in packages, «stereotypes» for the
    trust classification. The boundary is a package, not a colour — colour here
    is styling and carries nothing a reader must decode.
    """
    lists = tcb_lists((ROOT / LIB_SH).read_text())
    part = tcb_partition(lists, ws["bins"], ws["crates"], links)

    colw, cellh, cardh, per = 176, 26, 40, 4
    w = 24 + colw * per + 80
    p = []

    def cell(c):
        return f"{c} {part['tags'][c]}" if c in part["tags"] else c

    def card(b):
        u = part["uses"][b]
        return b, ("«use» " + ", ".join(u)) if u else "«use» no privileged crate"

    def block(title, stereo, x, y, fill, line, ink, cards=(), items=(), dash=None,
              caption=(), warn=False):
        """One UML package. Height is COMPUTED from its contents and caption."""
        crows = (len(cards) + per - 1) // per
        irows = (len(items) + per - 1) // per
        bh = 40 + crows * (cardh + 6) + irows * cellh + (16 * len(caption) + 8 if caption else 6)
        out = [box(x, y, colw * per + 24, bh, fill, line, rx=16, dash=dash),
               text(x + 16, y + 24, title, 13, "600", fill=ink),
               text(x + 16 + 7.6 * len(title) + 10, y + 24, stereo, 10, fill=line)]
        cy0 = y + 36
        for k, (name, sub) in enumerate(cards):
            cx, cy = x + 14 + (k % per) * colw, cy0 + (k // per) * (cardh + 6)
            out.append(box(cx, cy, colw - 12, cardh, "#FFFFFF", line, rx=6, sw="1.25"))
            out.append(text(cx + 9, cy + 15, name, 11, "600", fill=ink, mono=True))
            out.append(text(cx + 9, cy + 31, sub, 9, fill=line, mono=True))
        iy0 = cy0 + crows * (cardh + 6)
        for k, c in enumerate(items):
            cx, cy = x + 14 + (k % per) * colw, iy0 + (k // per) * cellh
            out.append(box(cx, cy, colw - 12, cellh - 7, "#FFFFFF", line, rx=6))
            out.append(text(cx + 9, cy + 13, cell(c), 10, "500", fill=ink, mono=True))
        for k, s in enumerate(caption):
            out.append(text(x + 16, y + bh - 11 - 16 * (len(caption) - 1 - k), s, 10,
                            fill=WARN if warn else line))
        return out, bh

    def wrap(s):
        return _wrap_words(s, 124)

    def names(xs):
        return ", ".join(xs) if xs else "none"

    p += [text(40, 44, "Trusted computing base — component view", 16, "600"),
          text(40, 64, "Membership from the lists in ci/gates/lib.sh that the P1/P2 gates police. "
                       "Reach from cargo metadata's resolve graph, normal edges, unioned", 11,
               fill=MUTED),
          text(40, 80, f"over the supported targets ({', '.join(links)}). "
                       "«linux»: reached on Linux only.", 11, fill=MUTED)]

    groups = {}
    for c in part["tcb"]:
        groups.setdefault(tuple(part["reached_by"][c]), []).append(c)
    reached = "; ".join(f"{', '.join(cs)} by {names(list(rs))}"
                        for rs, cs in sorted(groups.items(), key=lambda g: g[1]))

    y = 100
    sections = [
        (f"Trusted roots · TRUSTED_ROOTS", "«trusted»",
         TRUST_FILL, TRUST_LINE, TRUST_INK,
         dict(cards=[card(b) for b in part["roots"]],
              caption=wrap("the binaries P2-loop keeps off every LOOP_CRATES member; «use» is each "
                           "one's direct privileged dependency, the only kind TRUST_CONSUMER_ALLOW "
                           "admits («gate:P1»)"))),
        ("TCB · PRIVILEGED_CRATES", "«trusted»", TRUST_FILL, TRUST_LINE, TRUST_INK,
         dict(items=part["tcb"],
              caption=wrap(f"the TCB, refused to every untrusted binary. Reached: {reached}"))),
        ("Trust plane · supporting", "«component»", OK_FILL, OK_LINE, "#04342C",
         dict(items=part["supporting"],
              caption=wrap("reachable from a trusted root and from no untrusted binary — not "
                           "privileged, so not in the TCB"))),
        ("Shared, non-privileged", "«component»", "#FFFFFF", MUTED, INK,
         dict(items=part["shared"],
              caption=wrap(f"reachable from BOTH planes — in the TCB of neither. Only "
                           f"{names(lists['sys_allow'])} may depend on {lists['sys_crate']} "
                           f"directly (SYS_CONSUMER_ALLOW, «gate:unsafe-confinement»)"))),
        (f"Untrusted plane · UNTRUSTED_BINS", "«untrusted»", PLAIN_FILL, PLAIN_LINE, INK,
         dict(cards=[card(b) for b in part["untrusted"]], items=part["untrusted_only"],
              dash="5 4", warn=True,
              caption=wrap("link NO privileged crate — refused by «gate:P1» in the manifests, "
                           "by «gate:P2» in the resolve tree and the built artifact. "
                           f"LOOP_CRATES ({names(lists['loop'])}) are unreachable from every "
                           "trusted root («gate:P2-loop»)"))),
    ]
    if part["unclassified"]:
        linked = "; ".join(f"{cell(b)} by {names(part['linked_by'][b])}"
                          for b in part["unclassified"])
        sections.append(
            ("Not classified by lib.sh", "«unclassified»", "#FFFFFF", WARN, INK,
             dict(cards=[card(b) for b in part["unclassified"]], items=part["neither"],
                  dash="2 3", warn=True,
                  caption=wrap("in neither TRUSTED_ROOTS nor UNTRUSTED_BINS, so no P2 gate "
                               "checks what these binaries reach; P1 still refuses them a direct "
                               f"privileged dependency. Linked as libraries: {linked}"))))

    for title, stereo, fill, line, ink, kw in sections:
        b, bh = block(title, stereo, 40, y, fill, line, ink, **kw)
        p += b
        y += bh + 20

    h = y + 40
    p.append(footer(w, h, f"generated from ci/gates/lib.sh + cargo metadata · {prov}"))
    return svg(w, h, "\n  ".join(p),
               "Maknae trusted computing base",
               "UML component view of Maknae's TCB: the trusted-root binaries and the "
               "privileged crates each uses, the untrusted binaries, the binaries lib.sh does "
               "not classify, and the non-privileged crates each side reaches.")


# --- D-StdV1: DoDAF 2.02 Standards Profile ---------------------------------

STATUS_STYLE = {
    "enforced": (OK_LINE, "enforced", "implemented, and CI or the runtime refuses a violation"),
    "adopted": (TRUST_LINE, "adopted", "implemented and relied upon; not mechanically checked"),
    "emerging": ("#8A6D1F", "emerging", "applies to a surface not yet built"),
    "excluded": (MUTED, "excluded", "deliberately out of scope, decision recorded"),
}
STATUS_ORDER = ["enforced", "adopted", "emerging", "excluded"]


def stdv1(prov: str) -> str:
    """DoDAF 2.02 StdV-1 — the standards this system claims, and what enforces each.

    A tabular product by nature; StdV-1 is a profile, not a picture. The
    `status` split is the point: DoDAF separates mandated/current from emerging,
    and a profile that blurs them is a wish list. The `evidence` column is the
    part most StdV-1s lack — every row names a file, gate or ADR a reader can open.
    """
    rows = load_toml("standards-profile.toml")["standard"]
    check_evidence(rows, "evidence", "standards-profile.toml")
    rows.sort(key=lambda r: (STATUS_ORDER.index(r["status"]), r["name"].lower()))

    w, lh = 1220, 19
    x = {"name": 44, "ver": 296, "cat": 500, "app": 660, "ev": 660}
    # +112: the status-group headings and the closing note both sit below the
    # last row. An earlier version sized only for rows and clipped the note.
    h = 150 + sum(2 * lh + 10 for _ in rows) + 16 * len(STATUS_ORDER) + 112

    def fit(sv: str, avail_px: float, size: float) -> str:
        """Truncate to the column. A value that overruns prints over its
        neighbour, which is worse than losing its tail."""
        n = int(avail_px / (size * 0.56))
        return sv if len(sv) <= n else sv[: n - 1].rstrip() + "\u2026"

    p = [text(40, 46, "Standards profile — DoDAF StdV-1", 17, "600"),
         text(40, 68, "The technical standards Maknae claims, the elements they apply to, and what "
                      "enforces each. Status separates what is mechanically", 11, fill=MUTED),
         text(40, 83, "checked from what is merely implemented — a profile that blurs the two is a "
                      "wish list.", 11, fill=MUTED)]

    hy = 112
    for label, cx in [("Standard", x["name"]), ("Version / profile", x["ver"]),
                      ("Category", x["cat"]), ("Applies to  ·  Evidence", x["app"])]:
        p.append(text(cx, hy, label, 10, "600", fill=MUTED))
    p.append(f'<line x1="40" y1="{hy + 8}" x2="{w - 40}" y2="{hy + 8}" '
             f'stroke="{MUTED}" stroke-width="0.75"/>')

    y = hy + 26
    seen = set()
    for r in rows:
        colour, badge, _ = STATUS_STYLE[r["status"]]
        if r["status"] not in seen:
            seen.add(r["status"])
            p.append(text(44, y + 2, STATUS_STYLE[r["status"]][2], 9, "600", fill=colour))
            y += 16
        p.append(box(40, y - 12, w - 80, 2 * lh + 6, "#FCFCFB", "none", rx=4, sw="0"))
        p.append(text(x["name"], y + 2, fit(r["name"], x["ver"] - x["name"] - 12, 11), 11, "600"))
        p.append(box(x["name"] - 4, y + 8, 62, 13, "#FFFFFF", colour, rx=6))
        p.append(text(x["name"] + 27, y + 18, badge, 8, "600", fill=colour, anchor="middle"))
        p.append(text(x["ver"], y + 2, fit(r["version"], x["cat"] - x["ver"] - 12, 10), 10,
                      fill=INK, mono=True))
        p.append(text(x["cat"], y + 2, fit(r["category"], x["app"] - x["cat"] - 12, 10), 10, fill=MUTED))
        p.append(text(x["app"], y + 2, fit(r["applies_to"], w - x["app"] - 44, 10), 10, fill=INK))
        p.append(text(x["ev"], y + 17, fit(r["evidence"], w - x["ev"] - 44, 9), 9,
                      fill=MUTED, mono=True))
        y += 2 * lh + 10

    p.append(text(40, y + 26, "Every row names evidence a reader can open. A claim with no evidence "
                              "does not belong in this profile.", 10, fill=MUTED))
    p.append(text(40, h - 26, f"source: {content_stamp('design/diagrams/standards-profile.toml')}",
                  10, fill=MUTED))
    p.append(text(w - 40, h - 26, "DoDAF 2.02 Change 1 · StdV-1", 10, fill=MUTED, anchor="end"))
    return svg(w, h, "\n  ".join(p),
               "Maknae standards profile (DoDAF StdV-1)",
               "The technical standards Maknae conforms to, the elements each applies to, "
               "whether the claim is mechanically enforced, and the evidence for it.")


# --- D4: workspace packages, UML 2.5.1 package diagram --------------------

def d4_packages(gates, cg, prov) -> str:
    """How the crates fit together and what they pull in.

    UML 2.5.1 package diagram: folder-shaped packages, «stereotype» for the
    trust classification, dependencies as dashed lines with an open arrowhead
    pointing at the SUPPLIER (the thing depended upon), per UML 7.8.4.
    """
    deps, ext = cg["deps"], cg["ext"]
    priv = set(gates["privileged"])
    bins = {"maknaed", *gates["untrusted_bins"]}
    lvl = layer_of(deps)
    rows = {}
    for n, l in lvl.items():
        rows.setdefault(l, []).append(n)
    for l in rows:
        rows[l].sort()
    rows = order_rows(rows, deps)

    BW, GAP, PAD, TOP, PERROW, GUT = 150, 18, 44, 112, 8, 84
    widest = min(PERROW, max(len(r) for r in rows.values()))
    W = PAD * 2 + GUT + widest * BW + (widest - 1) * GAP

    def wrap(items, cols=27):
        out, cur = [], ""
        for it in items:
            add = it if not cur else cur + ", " + it
            if len(add) > cols and cur:
                out.append(cur + ",")
                cur = it
            else:
                cur = add
        if cur:
            out.append(cur)
        return out

    # geometry first: every box's height depends on its external list
    geo, y, bands = {}, TOP, []
    for l in sorted(rows, reverse=True):
        band = rows[l]
        ytop = y
        for s0 in range(0, len(band), PERROW):
            sub = band[s0:s0 + PERROW]
            span = len(sub) * BW + (len(sub) - 1) * GAP
            hmax = 0
            for i, c in enumerate(sub):
                x0 = GUT + (W - GUT - span) / 2
                lines = wrap(ext.get(c, []))
                stereo = 11 if (c in priv or c in bins) else 0
                h = 37 + stereo + (len(lines) * 11 + 6 if lines else 0)
                geo[c] = {"x": x0 + i * (BW + GAP), "y": y, "h": h,
                          "lines": lines, "st": stereo}
                hmax = max(hmax, h)
            y += hmax + 44
        bands.append((l, ytop, y - 44))
    H = y + 74

    # layer bands, behind everything. The band is what makes a WRAPPED layer
    # legible: layer 0 spills onto a second row, and without the band that row
    # reads as a deeper layer when those packages are in fact leaves.
    p = []
    for l, ytop, ybot in bands:
        shade = "#FBFAF7" if l % 2 == 0 else "#FFFFFF"
        p.append(f'<rect x="0" y="{ytop-14:.0f}" width="{W}" '
                 f'height="{ybot-ytop+28:.0f}" fill="{shade}"/>')
        p.append(text(24, ytop + 4, f"layer {l}", 10, "600", fill=MUTED))
        if l == 0:
            p.append(text(24, ytop + 17, "no deps", 9, fill=MUTED))
    p += ['<defs><marker id="dep" viewBox="0 0 10 10" refX="9" refY="5" '
         'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
         f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{MUTED}" '
         'stroke-width="1.2"/></marker></defs>']

    # edges BEHIND the packages: a supplier several layers down would otherwise
    # have its line clipped by whatever sits between, and the crossing matters
    # less than the box being readable.
    for c, ds in deps.items():
        for d in ds:
            if d not in geo:
                continue
            a, b = geo[c], geo[d]
            x1, y1 = a["x"] + BW / 2, a["y"] + a["h"]
            x2, y2 = b["x"] + BW / 2, b["y"]
            my = (y1 + y2) / 2
            hot = c in priv or c in bins
            p.append(f'<path d="M {x1:.0f} {y1:.0f} C {x1:.0f} {my:.0f} '
                     f'{x2:.0f} {my:.0f} {x2:.0f} {y2:.0f}" fill="none" '
                     f'stroke="{TRUST_LINE if hot else MUTED}" stroke-width="0.8" '
                     f'stroke-dasharray="4 3" opacity="{0.55 if hot else 0.3}" '
                     'marker-end="url(#dep)"/>')

    for c, g in geo.items():
        trusted, is_bin = c in priv, c in bins
        fill, line, ink = PLAIN_FILL, PLAIN_LINE, INK
        if trusted:
            fill, line, ink = TRUST_FILL, TRUST_LINE, TRUST_INK
        elif is_bin:
            fill, line, ink = OK_FILL, OK_LINE, "#04342C"
        x, yy, h = g["x"], g["y"], g["h"]
        # UML package: the tab, then the body.
        p.append(f'<path d="M {x} {yy+9} h 46 l 5 -9 h 0 v 9" fill="{fill}" '
                 f'stroke="{line}" stroke-width="0.75"/>')
        p.append(box(x, yy + 9, BW, h - 9, fill, line, rx=3))
        short = c.replace("maknae-", "") if c != "maknae" else "maknae"
        p.append(text(x + 9, yy + 26, short, 11, "600", fill=ink, mono=True))
        st = "«trusted»" if trusted else ("«artifact»" if is_bin else "")
        if st:
            p.append(text(x + 9, yy + 36, st, 8.5, fill=line))
        for k, ln in enumerate(g["lines"]):
            p.append(text(x + 9, yy + 37 + g["st"] + k * 11, ln, 8,
                          fill=MUTED, mono=True))

    # Derived, not asserted: the external surface a TRUSTED package can reach.
    reach, stack = set(), [c for c in deps if c in priv]
    while stack:
        n = stack.pop()
        if n in reach:
            continue
        reach.add(n)
        stack += deps.get(n, [])
    tcb_ext = {e for c in reach for e in ext.get(c, [])}
    all_ext = {e for c in deps for e in ext.get(c, [])}
    top = max(reach, key=lambda c: len(ext.get(c, [])))
    p.append(text(PAD, H - 56,
                  f"The dependency closure of a «trusted» package covers {len(reach)} of the "
                  f"{len(deps)} workspace packages and {len(tcb_ext)} of the {len(all_ext)} "
                  f"direct external crates — {len(ext[top])} through {top} alone.",
                  11, "600", fill=WARN))
    p.append(text(PAD, H - 41,
                  "Closure is not TCB membership (see the component view) — but it is the code "
                  "a privileged package can reach, so it is the surface that matters.",
                  10, fill=MUTED))
    p.append(footer(W, H, f"source: cargo metadata (normal deps) · {prov}"))

    p = [text(PAD, 44, "Workspace packages and their dependencies", 16, "600"),
         text(PAD, 64, "Every package in the workspace, layered by what it depends on. "
                       "Grey text inside a package is its DIRECT external crates.", 11, fill=MUTED),
         text(PAD, 80, "Normal dependencies only — dev- and build-dependencies are excluded, "
                       "since they reach no shipped artifact. An edge is a DECLARED dependency: "
                       "a manifest entry with no use site still draws one.", 11, fill=MUTED)] + p
    return svg(W, H, "\n".join(p),
               "Maknae workspace package diagram",
               "UML package diagram of the Maknae workspace, layered by dependency.")


# --- D5: the fs.read path, UML 2.5.1 sequence diagram (~ DoDAF SV-10c) ----

def d5_readpath(prov: str) -> str:
    """Where a read crosses a trust boundary, and by what mechanism."""
    return sequence("read-path.toml")


SEQ_STYLE = {"actor":    (PLAIN_FILL, PLAIN_LINE, INK),
             "untrusted": ("#FDEEE9", WARN, "#7A2415"),
             "os":       (OK_FILL, OK_LINE, "#04342C"),
             "trusted":  (TRUST_FILL, TRUST_LINE, TRUST_INK),
             "external": (PLAIN_FILL, MUTED, INK)}
SEQ_KINDS = ("call", "reply", "self", "ref")
_STEP_ID = re.compile(r"[a-z][a-z0-9-]*")
FRAG_HEAD, FRAG_PAD, FRAG_GAP, FRAG_INSET = 32, 10, 16, 8
REF_MARGIN = 60
PRODUCT_NAMES = (
    "generated-tcb-components.svg",
    "generated-crate-binary-matrix.svg",
    "generated-standards-profile.svg",
    "generated-workspace-packages.svg",
    "generated-read-path.svg",
    "generated-credential-path.svg",
    "generated-tool-credentials.svg",
    "generated-tool-invocation.svg",
    "generated-task-tool-lifecycle.svg",
    "generated-isolation-matrix.svg",
    "generated-decision-cycle.svg",
    "generated-data-model.svg",
    "generated-system-interfaces.svg",
    "generated-operational-concept.svg",
    "generated-service-architecture.svg",
    "generated-agentic-patterns.svg",
    "generated-control-plane-access.svg",
    "generated-control-plane-messages.svg",
)
FRAG_KEYS = ("operator", "guard", "first", "last")
LOOP_FILL = "#FAEFD2"


def sequence(name: str) -> str:
    """A UML 2.5.1 sequence diagram drawn from one curated TOML.

    Lifelines with execution occurrences, filled arrowhead for a synchronous
    call (17.4.4), open arrowhead on a dashed line for a reply. Steps are
    numbered so the notes can key to them -- eight UML note symbols on one
    diagram would cost more legibility than they buy.

    One renderer for every sequence, because the read path was hard-coded to
    one trust boundary and its own title, and the per-turn credential path
    (#153) needs three boundaries and a line saying what each hop can SEE. A
    copy would have let the two drift.
    Geometry fails closed: overlapping boxes, a boundary on an unknown or first
    participant, an unknown kind and a fourth subtitle line all exit.
    """
    doc = load_toml(name)
    parts, steps = doc["participant"], doc["step"]
    sid_index = {}
    for n, s in enumerate(steps, 1):
        k = s.get("kind")
        if not (isinstance(k, str) and k in SEQ_KINDS):
            sys.exit(f"{name}: step {n}: unknown kind {k!r}")
        if k == "ref":
            if "target" not in s:
                sys.exit(f"{name}: step {n}: ref step has no target")
            for key in ("target", "from", "to"):
                if not isinstance(s.get(key), str):
                    sys.exit(f"{name}: step {n}: {key} must be a str")
            if s["target"] not in PRODUCT_NAMES:
                sys.exit(f"{name}: step {n}: ref target {s['target']!r} is not a generated product")
            for key in ("sees", "decide"):
                if key in s:
                    sys.exit(f"{name}: step {n}: a ref step takes no {key}")
        for key in ("label", "from", "to"):
            if not isinstance(s.get(key), str):
                sys.exit(f"{name}: step {n}: {key} must be a str")
        for key in ("from", "to"):
            if s[key] not in {pa["id"] for pa in parts}:
                sys.exit(f"{name}: step {n}: spans unknown participant {s[key]!r}")
        if "id" in s:
            sid = s["id"]
            if not (isinstance(sid, str) and _STEP_ID.fullmatch(sid)):
                sys.exit(f"{name}: step {n}: id {sid!r} must match {_STEP_ID.pattern}")
            if sid in sid_index:
                sys.exit(f"{name}: duplicate step id {sid!r}")
            sid_index[sid] = n - 1
    pre = doc.get("precondition")
    if pre is not None and not isinstance(pre, str):
        sys.exit(f"{name}: precondition must be a str")
    check_evidence(steps, "evidence", name)
    check_tests(steps, "test", name)
    check_status(steps, name)
    marked = any("status" in s for s in steps)
    frags = doc.get("fragment", [])
    if not (isinstance(frags, list) and all(isinstance(f, dict) for f in frags)):
        sys.exit(f"{name}: fragment must be an array of tables")
    if not marked and any("status" in f for f in frags):
        sys.exit(f"{name}: a fragment status needs the steps marked")
    spans = []
    for k, f in enumerate(frags, 1):
        for key in f:
            if key not in FRAG_KEYS + ("status", "evidence"):
                sys.exit(f"{name}: fragment {k}: unknown key {key!r}")
        for key in FRAG_KEYS:
            if not isinstance(f.get(key), str):
                sys.exit(f"{name}: fragment {k}: {key} is missing or not a string")
        for key in ("status", "evidence"):
            if key in f and not isinstance(f[key], str):
                sys.exit(f"{name}: fragment {k}: {key} must be a str")
        if f["operator"] not in ("loop", "opt"):
            sys.exit(f"{name}: fragment {k}: operator {f['operator']!r} is not loop or opt")
        if not f["guard"].strip():
            sys.exit(f"{name}: fragment {k}: guard must be a non-empty string")
        for end in ("first", "last"):
            if f[end] not in sid_index:
                sys.exit(f"{name}: fragment {k}: {end} {f[end]!r} names no step")
        i0, i1 = sid_index[f["first"]], sid_index[f["last"]]
        if i0 > i1:
            sys.exit(f"{name}: fragment {k}: first {f['first']!r} comes after last {f['last']!r}")
        spans.append((i0, i1))
        row = {"label": f"[{f['guard']}]"} | {key: f[key] for key in ("status", "evidence") if key in f}
        if "evidence" in f:
            check_evidence([row], "evidence", name)
        if "status" in f:
            check_status([row], name)
    for j, (a0, a1) in enumerate(spans):
        for k in range(j + 1, len(spans)):
            b0, b1 = spans[k]
            if (a0, a1) == (b0, b1):
                sys.exit(f"{name}: fragments {j + 1} and {k + 1} cover the same steps; "
                         f"merge them or nest one inside a wider range")
            if a1 < b0 or b1 < a0 or (a0 <= b0 and b1 <= a1) or (b0 <= a0 and a1 <= b1):
                continue
            sys.exit(f"{name}: fragments {j + 1} and {k + 1} overlap without nesting")
    depth = [sum(o != sp and o[0] <= sp[0] and sp[1] <= o[1] for o in spans) for sp in spans]
    decisions, dtag = [], {}
    for n, s in enumerate(steps):
        qs = s.get("decide", [])
        if not (isinstance(qs, list) and all(isinstance(q, str) and q.strip() for q in qs)):
            sys.exit(f"{name}: step {n + 1}: decide must be a list of non-empty strings")
        for q in qs:
            decisions.append((len(decisions) + 1, n + 1, q))
            dtag.setdefault(n, []).append(f"D{len(decisions)}")
    check_evidence([{"label": f"D{d}", "decide": q} for d, _, q in decisions], "decide", name)
    idx = {p["id"]: i for i, p in enumerate(parts)}
    for pa in parts:
        if pa["kind"] not in SEQ_STYLE:
            sys.exit(f"{name}: participant {pa['id']}: unknown kind {pa['kind']}")
    subtitle = doc["subtitle"]
    if len(subtitle) > 3:
        sys.exit(f"{name}: subtitle has {len(subtitle)} lines; at most 3 fit above the boundary labels")
    wrap = doc.get("wrap_cols")

    LEFT, PITCH, HEAD, ROW = 92, doc.get("pitch", 170), 150, 44
    xs = [LEFT + i * PITCH for i in range(len(parts))]
    bws = [max(150, int(len(pa["label"]) * 6.2) + 16) for pa in parts]
    for i in range(len(parts) - 1):
        if xs[i + 1] - xs[i] < (bws[i] + bws[i + 1]) / 2 + 8:
            sys.exit(f"{name}: participants {parts[i]['id']} and {parts[i + 1]['id']} "
                     f"overlap; raise pitch")
    W = xs[-1] + 100

    lines, ys, cur = [], [], HEAD + 34
    shown = [f'«{s["status"]}» {s["label"]}' if marked else s["label"] for s in steps]
    heads, fbot = {}, {}
    for i, (s, label) in enumerate(zip(steps, shown)):
        for k in sorted((k for k, sp in enumerate(spans) if sp[0] == i), key=lambda k: depth[k]):
            heads[k] = cur
            cur += FRAG_HEAD
        lab = (_wrap_words(label, wrap)
               if wrap and s["kind"] != "self" and len(label) > wrap else [label])
        lines.append(lab)
        up = len(lab) - 1
        ys.append(cur + 12 * up)
        cur += ROW + 12 * (up + bool(s.get("sees")) + bool(s.get("test")) + bool(s.get("decide"))
                           + (s["kind"] == "ref"))
        closing = sorted((k for k, sp in enumerate(spans) if sp[1] == i), key=lambda k: -depth[k])
        for k in closing:
            cur += FRAG_PAD
            fbot[k] = cur
        cur += FRAG_GAP if closing else 0
    body_h = cur - 34 + 26
    def ref_edges(i):
        a, b = sorted((xs[idx[steps[i]["from"]]], xs[idx[steps[i]["to"]]]))
        return (a - REF_MARGIN, b + REF_MARGIN) if steps[i]["kind"] == "ref" else (a, b)

    def tag_w(n):
        return len("open decision " + ", ".join(dtag[n])) * 4.8 if n in dtag else 0

    def place(n):
        s, lab = steps[n], lines[n]
        a, b = xs[idx[s["from"]]], xs[idx[s["to"]]]
        if s["kind"] == "ref":
            r0, r1 = ref_edges(n)
            need = max(len(f'{n+1}. {lab[0]}') * 5.6, max(len(ln) for ln in lab) * 5.6,
                       len(s.get("evidence", "")) * 4.6, len(s["target"]) * 4.6,
                       len(f'test: {s["test"]}') * 4.6 if s.get("test") else 0)
            if need > r1 - r0 - 12:
                sys.exit(f"{name}: step {n + 1}: ref text does not fit its box; raise pitch or shorten it")
            return (r0 + r1) / 2, "middle", r0, r1
        if s["kind"] == "self":
            # A self-message on a right-hand lifeline can run its evidence off
            # the canvas -- fully-qualified paths are long. Flip it to the left
            # of the lifeline when it will not fit to the right.
            need = max(len(f'{n+1}. {shown[n]}') * 5.6,
                       len(s.get("evidence", "")) * 4.6,
                       len(f'sees: {s["sees"]}') * 4.8 if s.get("sees") else 0,
                       len(f'test: {s["test"]}') * 4.6 if s.get("test") else 0)
            wide = max(need, tag_w(n))
            if a + 40 + need > W - 24:
                return a - 40, "end", a - 40 - wide, a
            return a + 40, "start", a, a + 40 + wide
        half = max(max(len(ln) for ln in lab) * 5.6,
                   len(s.get("evidence", "")) * 4.6,
                   len(f'sees: {s["sees"]}') * 4.8 if s.get("sees") else 0,
                   len(f'test: {s["test"]}') * 4.6 if s.get("test") else 0) / 2
        lx = W / 2 if 2 * half > W - 24 else min(max((a + b) / 2, half + 12), W - 12 - half)
        drawn = max(half, len(f'{n+1}. {lab[0]}') * 5.6 / 2, tag_w(n) / 2)
        return lx, "middle", min(lx - drawn, a, b), max(lx + drawn, a, b)

    maxdepth, fx = max(depth, default=0), []
    for k, ((i0, i1), f) in enumerate(zip(spans, frags), 1):
        lx = [e for i in range(i0, i1 + 1) for e in ref_edges(i)]
        tx = [place(i)[2:] for i in range(i0, i1 + 1)]
        X0 = max(8, min(min(lx) - 70, min(t[0] for t in tx) - 6) - FRAG_INSET * maxdepth)
        X1 = min(W - 8, max(max(lx) + 70, max(t[1] for t in tx) + 6) + FRAG_INSET * maxdepth)
        x0, x1 = X0 + FRAG_INSET * depth[k - 1], X1 - FRAG_INSET * depth[k - 1]
        for i, (t0, t1) in zip(range(i0, i1 + 1), tx):
            if t0 < x0 or t1 > x1:
                sys.exit(f"{name}: fragment {k}: step {i + 1}'s text runs past the box; "
                         f"raise pitch or shorten it")
        drawn = f"«{f['status']}» [{f['guard']}]" if "status" in f else f"[{f['guard']}]"
        if (len(f["operator"]) * 6 + 14) + len(drawn) * 5.4 + 16 > x1 - x0:
            sys.exit(f"{name}: fragment {k}: guard does not fit its box; shorten it")
        fx.append((x0, x1, drawn))
    notes = [(i + 1, s["note"]) for i, s in enumerate(steps) if s.get("note")]
    DCOLS = int((W - 2 * (LEFT - 52)) / 5.6)
    dlines = [_wrap_words(f"D{d} (step {st}). {q}", DCOLS) for d, st, q in decisions]
    PRE_LABEL = "Before step 1."
    pre_x = LEFT - 52 + len(PRE_LABEL) * 5.6 + 8
    if pre is not None and pre_x + len(pre) * 5.3 > W - 12:
        sys.exit(f"{name}: precondition does not fit the canvas; shorten it")
    H = (body_h + 34 + (len(notes) + (pre is not None)) * 27 + 58 + (22 if marked else 0)
         + ((40 + sum(18 + 14 * (len(ls) - 1) for ls in dlines)) if decisions else 0))

    p = ['<defs>'
         f'<marker id="call" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" '
         f'markerHeight="8" orient="auto-start-reverse">'
         f'<path d="M 0 1 L 9 5 L 0 9 z" fill="{INK}"/></marker>'
         f'<marker id="rep" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" '
         f'markerHeight="8" orient="auto-start-reverse">'
         f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{MUTED}" '
         f'stroke-width="1.1"/></marker></defs>']

    for k, f in enumerate(frags):
        if f["operator"] == "loop":
            x0, x1, _ = fx[k]
            p.append(f'<rect data-frag-fill="{k + 1}" x="{x0}" y="{heads[k] + 2}" width="{x1 - x0}" '
                     f'height="{fbot[k] - heads[k] - 2}" fill="{LOOP_FILL}" fill-opacity="0.6"/>')

    # the trust boundaries, behind the lifelines
    bounds = doc.get("boundary", [])
    bxs = []
    for bd in bounds:
        for key in ("before", "left", "right"):
            if key not in bd:
                sys.exit(f"{name}: a [[boundary]] is missing `{key}`")
        i = idx.get(bd["before"])
        if not i:
            sys.exit(f"{name}: boundary before {bd['before']!r}: "
                     f"{'first participant' if i == 0 else 'unknown participant'}")
        bxs.append((xs[i] + xs[i - 1]) / 2)
    for k, (bd, bx) in enumerate(zip(bounds, bxs)):
        if bd.get("shade", True):
            end = bxs[k + 1] if k + 1 < len(bxs) else W
            p.append(f'<rect x="{bx}" y="{HEAD-34}" width="{end-bx}" height="{body_h-HEAD+46}" '
                     f'fill="{TRUST_FILL}" opacity="0.35"/>')
        p.append(f'<line x1="{bx}" y1="{HEAD-34}" x2="{bx}" y2="{body_h+12}" '
                 f'stroke="{WARN}" stroke-width="1.2" stroke-dasharray="7 4"/>')
        if bd["left"]:
            p.append(text(bx - 8, HEAD - 40, bd["left"], 10, "600", fill=WARN, anchor="end"))
        p.append(text(bx + 8, HEAD - 40, bd["right"], 10, "600", fill=WARN))

    # lifelines
    for i, pa in enumerate(parts):
        fill, line, ink = SEQ_STYLE[pa["kind"]]
        x, bw = xs[i], bws[i]
        p.append(box(x - bw / 2, HEAD - 28, bw, 34, fill, line, rx=4))
        p.append(text(x, HEAD - 14, pa["label"], 10.5, "600", fill=ink, anchor="middle"))
        p.append(text(x, HEAD - 3, pa["stereo"], 8, fill=line, anchor="middle"))
        p.append(f'<line x1="{x}" y1="{HEAD+6}" x2="{x}" y2="{body_h}" stroke="{MUTED}" '
                 f'stroke-width="0.7" stroke-dasharray="3 4"/>')

    for k, f in enumerate(frags):
        (x0, x1, drawn), top, op = fx[k], heads[k] + 2, f["operator"]
        tw = len(op) * 6 + 14
        p.append(f'<rect data-frag="{k + 1}" x="{x0}" y="{top}" width="{x1 - x0}" '
                 f'height="{fbot[k] - top}" fill="none" stroke="{INK}" stroke-width="0.9"/>')
        p.append(f'<path d="M {x0} {top} h {tw} v 9 l -5 5 h {5 - tw} z" fill="#FFFFFF" '
                 f'stroke="{INK}" stroke-width="0.9"/>')
        p.append(text(x0 + 6, top + 10.5, op, 9, "600"))
        p.append(text(x0 + tw + 8, top + 10.5, drawn, 9, halo="#FFFFFF"))

    # messages
    for n, s in enumerate(steps):
        y, lab = ys[n], lines[n]
        a, b = xs[idx[s["from"]]], xs[idx[s["to"]]]
        if s["kind"] == "ref":
            place(n)
            r0, r1 = ref_edges(n)
            top = y - 14 - 12 * (len(lab) - 1)
            bottom = y + 15 + 12 * (bool(s.get("test")) + 1) + 6
            p.append(f'<rect data-ref="{n + 1}" x="{r0}" y="{top}" width="{r1 - r0}" '
                     f'height="{bottom - top}" fill="#FFFFFF" stroke="{INK}" stroke-width="0.9"/>')
            p.append(f'<path d="M {r0} {top} h 32 v 9 l -5 5 h -27 z" fill="#FFFFFF" '
                     f'stroke="{INK}" stroke-width="0.9"/>')
            p.append(text(r0 + 6, top + 10.5, "ref", 9, "600"))
            cx = (r0 + r1) / 2
            for k, ln in enumerate(lab):
                p.append(text(cx, y - 2 - 12 * (len(lab) - 1 - k), f'{n+1}. {ln}' if k == 0 else ln,
                              10, "600", anchor="middle"))
            last = y + 15
            if s.get("evidence"):
                p.append(text(cx, last, s["evidence"], 7.5, fill=MUTED, anchor="middle", mono=True))
            if s.get("test"):
                last += 12
                p.append(text(cx, last, f'test: {s["test"]}', 7.5, fill=MUTED, anchor="middle",
                              mono=True))
            p.append(text(cx, last + 12, s["target"], 7.5, fill=TRUST_INK, anchor="middle", mono=True))
            continue
        rep = s["kind"] == "reply"
        stroke, dash = (MUTED, ' stroke-dasharray="5 3"') if rep else (INK, "")
        mark = "rep" if rep else "call"
        if s["kind"] == "self":
            p.append(f'<path d="M {a} {y-6} h 30 v 20 h -30" fill="none" stroke="{stroke}" '
                     f'stroke-width="1"{dash} marker-end="url(#{mark})"/>')
        else:
            p.append(f'<line x1="{a}" y1="{y+4}" x2="{b}" y2="{y+4}" stroke="{stroke}" '
                     f'stroke-width="1"{dash} marker-end="url(#{mark})"/>')
        lx, anc, _, _ = place(n)
        for k, ln in enumerate(lab):
            up = len(lab) - 1 - k
            p.append(text(lx, y - 2 - 12 * up, f'{n+1}. {ln}' if k == 0 else ln, 10,
                          "600" if not rep else "400", fill=INK if not rep else MUTED,
                          anchor=anc, halo="#FFFFFF"))
        last = y - 2
        if s.get("evidence"):
            p.append(text(lx, y + 15, s["evidence"], 7.5, fill=MUTED, anchor=anc,
                          mono=True, halo="#FFFFFF"))
            last = y + 15
        if s.get("sees"):
            last += 12
            p.append(text(lx, last, f'sees: {s["sees"]}', 8.5, fill=TRUST_INK, anchor=anc,
                          halo="#FFFFFF"))
        if s.get("test"):
            last += 12
            p.append(text(lx, last, f'test: {s["test"]}', 7.5, fill=MUTED, anchor=anc,
                          mono=True, halo="#FFFFFF"))
        if n in dtag:
            last += 12
            p.append(text(lx, last, "open decision " + ", ".join(dtag[n]), 8.5, "600",
                          fill=WARN, anchor=anc, halo="#FFFFFF"))

    y = body_h + 44
    if marked:
        p.append(text(LEFT - 52, y, STATUS_LEGEND, 9.5, fill=MUTED))
        y += 22
    p.append(text(LEFT - 52, y, "Notes", 12, "600"))
    if pre is not None:
        y += 27
        p.append(text(LEFT - 52, y, PRE_LABEL, 9.5, "600", fill=WARN))
        p.append(text(pre_x, y, pre, 9.5, fill=INK))
    for num, nt in notes:
        y += 27
        p.append(text(LEFT - 52, y, f"{num}.", 9.5, "600", fill=WARN))
        p.append(text(LEFT - 32, y, nt, 9.5, fill=INK))
    if decisions:
        y += 40
        p.append(text(LEFT - 52, y, "Open decisions, each with a recommendation for the maintainer's ruling", 12, "600", fill=WARN))
        for (d, _, _), ls in zip(decisions, dlines):
            y += 18
            for k, ln in enumerate(ls):
                p.append(text(LEFT - 52 + (0 if k == 0 else 22), y + 14 * k, ln, 9.5,
                              "600" if k == 0 else "400", fill=INK))
            y += 14 * (len(ls) - 1)

    p = ([text(LEFT - 52, 44, doc["title"], 16, "600")]
         + [text(LEFT - 52, 64 + 15 * k, ln, 11, fill=MUTED) for k, ln in enumerate(subtitle)]
         + p)
    p.append(footer(W, H, f"source: {content_stamp(f'design/diagrams/{name}')}"))
    return svg(W, H, "\n".join(p), doc["svg_title"], doc["svg_desc"])


# --- the per-user isolation matrix (Lampson) ------------------------------

def matrix(name: str) -> str:
    """A Lampson access-control matrix drawn from one curated TOML (#153).

    Subjects are rows, objects are columns, and each cell holds one right and
    a footnote number; the footnotes carry the control, evidence and test, which
    no 128 px cell can. Not UML, so it writes its own footer, as `stdv1` does.

    Fails closed on a pair with no cell or two cells: a blank cell reads as
    "no access", which is exactly the claim a gap must never make silently.
    """
    doc = load_toml(name)
    subs, objs, rights, cells = doc["subject"], doc["object"], doc["right"], doc["cell"]
    for kind, rows in (("subject", subs), ("object", objs), ("right", rights)):
        ids = [r["id"] for r in rows]
        for i in sorted({i for i in ids if ids.count(i) > 1}):
            sys.exit(f"{name}: duplicate {kind} id {i}")
    sid, oid = {s["id"] for s in subs}, {o["id"] for o in objs}
    glyph = {r["id"]: r["glyph"] for r in rights}
    grid = {}
    for n, c in enumerate(cells, 1):
        for field in ("subject", "object", "right"):
            if not isinstance(c.get(field), str):
                sys.exit(f"{name}: cell {n} ({c.get('subject', '?')} × {c.get('object', '?')}): "
                         f"no {field}")
        c["name"] = f"{c['subject']} × {c['object']}"
        if c["subject"] not in sid:
            sys.exit(f"{name}: cell {c['name']}: unknown subject {c['subject']}")
        if c["object"] not in oid:
            sys.exit(f"{name}: cell {c['name']}: unknown object {c['object']}")
        if c["right"] not in glyph:
            sys.exit(f"{name}: cell {c['name']}: unknown right {c['right']}")
        for field in ("control", "evidence"):
            if not c.get(field, "").strip():
                sys.exit(f"{name}: cell {c['name']}: no {field}")
        if (c["subject"], c["object"]) in grid:
            sys.exit(f"{name}: duplicate cell {c['name']}")
        grid[(c["subject"], c["object"])] = c
    for s in subs:
        for o in objs:
            if (s["id"], o["id"]) not in grid:
                sys.exit(f"{name}: missing cell {s['id']} × {o['id']}")
    check_evidence(cells, "evidence", name)
    check_tests(cells, "test", name)
    num = {(c["subject"], c["object"]): n + 1 for n, c in enumerate(cells)}

    rowh, x0, colw = 26, 230, 128
    W = x0 + colw * len(objs) + 44
    subtitle = doc["subtitle"]
    p = [text(44, 44, doc["title"], 16, "600")]
    p += [text(44, 64 + 15 * k, ln, 11, fill=MUTED) for k, ln in enumerate(subtitle)]
    sy = 64 + 15 * len(subtitle)
    p.append(text(44, sy, doc["scope"], 11, "600"))

    hy = sy + 20
    p.append(text(44, hy + 24, "subject \\ object", 9, fill=MUTED))
    for i, o in enumerate(objs):
        cx = x0 + i * colw + colw / 2
        p.append(box(x0 + i * colw + 6, hy, colw - 12, 40, PLAIN_FILL, PLAIN_LINE, rx=4))
        lab = o["label"]
        lab = ([lab.split(" (", 1)[0], "(" + lab.split(" (", 1)[1]]
               if len(lab) > 19 and " (" in lab else _wrap_words(lab, 19))
        if len(lab) > 2:
            sys.exit(f"{name}: object {o['id']}: label needs {len(lab)} lines; at most 2 fit")
        for k, ln in enumerate(lab):
            p.append(text(cx, hy + (24 if len(lab) == 1 else 17 + 13 * k), ln, 10.5, "600",
                          anchor="middle"))

    top = hy + 50
    for j, s in enumerate(subs):
        ry = top + j * rowh
        if j % 2 == 0:
            p.append(box(40, ry, W - 80, rowh, "#FAFAF8", "none", rx=3, sw="0"))
        lab = _wrap_words(s["label"], 29) if len(s["label"]) * 6.2 > x0 - 56 else [s["label"]]
        if len(lab) == 1:
            p.append(text(48, ry + 17, lab[0], 11, "600"))
        else:
            for k, ln in enumerate(lab[:2]):
                p.append(text(48, ry + 11 + 11 * k, ln, 10, "600"))
        for i, o in enumerate(objs):
            cx = x0 + i * colw + colw / 2
            key = (s["id"], o["id"])
            p.append(text(cx - 4, ry + 18, glyph[grid[key]["right"]], 14, "600",
                          anchor="middle", mono=True))
            p.append(text(cx + 7, ry + 11, str(num[key]), 8, fill=MUTED))
    bottom = top + len(subs) * rowh
    for i in range(len(objs) + 1):
        gx = x0 + i * colw
        p.append(f'<line x1="{gx}" y1="{top}" x2="{gx}" y2="{bottom}" stroke="#D3D1C7" '
                 f'stroke-width="0.6"/>')

    y = bottom + 30
    p.append(text(44, y, "Rights", 11, "600"))
    for r in rights:
        y += 15
        p.append(text(52, y, r["glyph"], 11, "600", mono=True))
        p.append(text(72, y, r["meaning"], 10, fill=INK))

    y += 30
    p.append(text(44, y, "Controls, evidence and tests", 11, "600"))
    y += 4
    for c in cells:
        line = (f"{num[(c['subject'], c['object'])]}. {c['name']}: {c['control']} — "
                f"{c['evidence']}" + (f" · test: {c['test']}" if c.get("test") else ""))
        for ln in _wrap_words(line, 150):
            y += 12
            p.append(text(44, y, ln, 9, fill=INK))
        y += 4

    H = y + 56
    p.append(text(40, H - 26, f"source: {content_stamp(f'design/diagrams/{name}')}",
                  10, fill=MUTED))
    p.append(text(W - 40, H - 26, 'Access-control matrix — B. W. Lampson, "Protection", 1971 '
                  "(ACM SIGOPS OSR 8(1), 1974)", 10, fill=MUTED, anchor="end"))
    return svg(W, H, "\n  ".join(p), doc["svg_title"], doc["svg_desc"])


# --- D6: how maknae-authz-* backends layer into one decision --------------

def d6_decision(prov: str) -> str:
    """The operand vector and the precedence ladder that folds it.

    Two panels because there are two questions and they have different shapes:
    how a backend gets ADDED (a vector, ADR-0004) and how the results are
    RECONCILED (an ordered ladder, ADR-0008). UML 2.5.1 activity semantics for
    the ladder -- a decision node per rung, first match wins.
    """
    doc = load_toml("decision-cycle.toml")
    ops, rungs = doc["operand"], doc["rung"]
    check_evidence(ops, "evidence", "decision-cycle.toml")
    check_evidence(rungs, "evidence", "decision-cycle.toml")

    W, LEFT, COLW = 1320, 44, 560
    RX = LEFT + COLW + 56

    def wrap(s, cols):
        out, cur = [], ""
        for w in s.split():
            t = w if not cur else cur + " " + w
            if len(t) > cols and cur:
                out.append(cur); cur = w
            else:
                cur = t
        if cur:
            out.append(cur)
        return out

    p, y = [], 132
    p.append(text(LEFT, y - 26, "1 · How a backend is added", 13, "600", fill=TRUST_INK))
    p.append(text(LEFT, y - 10, "maknaed's PDP is Composition (maknae-kernel), whose four floors "
                  "are named fields: baseline, ceiling,", 10, fill=MUTED))
    p.append(text(LEFT, y + 3, "sensitive, partition. An extension joins beside them, never "
                  "editing a peer; none ships yet (ADR-0008).", 10, fill=MUTED))
    y += 22

    fills = {"in-repo": (TRUST_FILL, TRUST_LINE, TRUST_INK),
             "external": (OK_FILL, OK_LINE, "#04342C"),
             "future": (PLAIN_FILL, PLAIN_LINE, MUTED)}
    for o in ops:
        fill, line, ink = fills[o["status"]]
        ml = wrap(o["model"], 62)
        h = 40 + len(ml) * 12
        dash = "5 4" if o["status"] != "in-repo" else None
        p.append(box(LEFT, y, COLW, h, fill, line, rx=6, dash=dash))
        p.append(text(LEFT + 12, y + 18, o["name"], 11, "600", fill=ink, mono=True))
        p.append(text(LEFT + 12, y + 31, o["stereo"], 8.5, fill=line))
        for k, ln in enumerate(ml):
            p.append(text(LEFT + 12, y + 45 + k * 12, ln, 9, fill=INK))
        p.append(text(LEFT + COLW - 12, y + 18, "guarded_decide()", 8.5,
                      fill=WARN, anchor="end", mono=True))
        y += h + 12

    p.append(text(LEFT, y + 16, "guarded_decide() wraps EVERY operand in a panic boundary: a "
                  "backend that panics becomes", 9.5, fill=WARN))
    p.append(text(LEFT, y + 29, "Indeterminate, which rung 2 turns into Deny. A hostile operand "
                  "cannot crash the daemon,", 9.5, fill=WARN))
    p.append(text(LEFT, y + 42, "and cannot fail open either.  (compose.rs, guarded_decide)", 9.5, fill=WARN))
    left_bottom = y + 52

    p.append(f'<path d="M {LEFT+COLW+10} {320} h 28" stroke="{MUTED}" '
             f'stroke-width="1" marker-end="url(#dep2)"/>')
    p.append('<defs><marker id="dep2" viewBox="0 0 10 10" refX="9" refY="5" '
             'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{MUTED}" '
             'stroke-width="1.2"/></marker></defs>')
    p.append(text(LEFT + COLW + 24, 312, "combine()", 8.5, "600", fill=MUTED,
                  anchor="middle", mono=True))

    y = 132
    p.append(text(RX, y - 26, "2 · How the results are reconciled", 13, "600", fill=TRUST_INK))
    p.append(text(RX, y - 10, "combine() folds the operands' verdicts. Rungs are tried IN ORDER; "
                  "the first match wins.", 10, fill=MUTED))
    p.append(text(RX, y + 3, "Three of the four exits are a Deny.", 10, fill=MUTED))
    y += 22
    RW = W - RX - LEFT
    for r in rungs:
        wl = wrap(r["why"], 78)
        dl = wrap(r["detail"], 74)
        h = 34 + len(dl) * 12 + len(wl) * 12 + 8
        deny = "Deny" in r["result"]
        fill, line = ("#FDEEE9", WARN) if deny else (OK_FILL, OK_LINE)
        p.append(box(RX, y, RW, h, fill, line, rx=6))
        p.append(text(RX + 12, y + 19, f'{r["n"]}.  {r["test"]}', 10.5, "600"))
        p.append(text(RX + RW - 12, y + 19, r["result"], 11, "700",
                      fill=WARN if deny else "#0F6E56", anchor="end", mono=True))
        yy = y + 33
        for ln in dl:
            p.append(text(RX + 26, yy, ln, 9, fill=INK, mono=True)); yy += 12
        for ln in wl:
            p.append(text(RX + 26, yy, ln, 9, fill=MUTED)); yy += 12
        y += h + 10
        if r is not rungs[-1]:
            p.append(f'<line x1="{RX+16}" y1="{y-9}" x2="{RX+16}" y2="{y-1}" '
                     f'stroke="{MUTED}" stroke-width="1"/>')

    p.append(text(RX, y + 18, "finalize() then maps the folded Verdict to a Decision at the "
                  "boundary. NotApplicable becomes Deny:", 9.5, fill=WARN))
    p.append(text(RX, y + 31, "an empty operand vector can never become a grant. "
                  "(verdict.rs, finalize)", 9.5, fill=WARN))

    H = max(left_bottom, y + 31) + 56
    p = [text(LEFT, 44, "The authorization decision cycle — how backends layer", 16, "600"),
         text(LEFT, 66, "maknaed is the PDP. These are the operands it folds, and the order it "
              "folds them in. No operand can waive another's Deny —", 11, fill=MUTED),
         text(LEFT, 82, "not an extension, not the baseline, not the kernel.", 11, fill=MUTED)] + p
    p.append(footer(W, H, f"source: {content_stamp('design/diagrams/decision-cycle.toml')}"))
    return svg(W, H, "\n".join(p), "Maknae authorization decision cycle",
               "How maknae-authz-* backends compose into one authorization decision.")


# --- D7: the data models Maknae records and enforces, in IDEF1X ------------

def d7_datamodel(prov: str) -> str:
    """What the recorded and enforced data actually looks like.

    IDEF1X (ISO/IEC/IEEE 31320-2:2012): square corners for an independent
    entity, rounded for a dependent one whose identity inherits from its
    parent; a solid line for an identifying relationship with a filled circle
    at the child end; primary key above the rule inside the box.

    The nested Rust structs are serialized as ONE JSON document, so treating
    them as separate entities is a normalization judgement, not a transcription
    -- which is why every entity cites the type it was drawn from.
    """
    doc = load_toml("data-model.toml")
    secs, ents, rels = doc["section"], doc["entity"], doc["rel"]
    check_evidence(ents, "evidence", "data-model.toml")
    by_id = {e["id"]: e for e in ents}

    BW, GAP, PAD = 208, 18, 44
    per = max(len([e for e in ents if e["section"] == s["id"]]) - 1 for s in secs)
    W = PAD * 2 + per * BW + (per - 1) * GAP

    def ebox(e, x, y):
        pk, at = e["pk"], e.get("attrs", [])
        nt = e.get("note")
        h = 26 + len(pk) * 12 + 6 + len(at) * 12 + (13 if nt else 0) + 10
        dep = e["kind"] == "dependent"
        out = [box(x, y, BW, h, "#FFFFFF", TRUST_LINE if not dep else PLAIN_LINE,
                   rx=10 if dep else 0, sw="1" if not dep else "0.75"),
               text(x + 10, y + 17, e["name"], 10, "700",
                    fill=TRUST_INK if not dep else INK, mono=True)]
        yy = y + 30
        for a in pk:
            out.append(text(x + 10, yy, a, 8.5, "600", fill=INK, mono=True)); yy += 12
        out.append(f'<line x1="{x}" y1="{yy-8}" x2="{x+BW}" y2="{yy-8}" '
                   f'stroke="{MUTED}" stroke-width="0.75"/>')
        yy += 3
        for a in at:
            out.append(text(x + 10, yy, a, 8.5, fill=MUTED, mono=True)); yy += 12
        if nt:
            out.append(text(x + 10, yy + 1, nt, 8, fill=WARN, mono=True))
        return out, h

    p, y = [], 116
    geo = {}
    for s in secs:
        mine = [e for e in ents if e["section"] == s["id"]]
        parent = next(e for e in mine if e["kind"] == "independent")
        kids = [e for e in mine if e is not parent]
        p.append(text(PAD, y, s["title"], 13, "600", fill=TRUST_INK))
        for k, ln in enumerate(_wrap_words(s["note"], 150)):
            p.append(text(PAD, y + 16 + k * 13, ln, 9.5, fill=MUTED))
        y += 16 + len(_wrap_words(s["note"], 150)) * 13 + 12

        b, ph = ebox(parent, PAD, y)
        p += b
        geo[parent["id"]] = (PAD + BW / 2, y, ph)
        y += ph + 34
        kh = 0
        for i, e in enumerate(kids):
            x = PAD + i * (BW + GAP)
            b, h = ebox(e, x, y)
            p += b
            geo[e["id"]] = (x + BW / 2, y, h)
            kh = max(kh, h)
        y += kh + 40

    # relationships, drawn last so a line never sits on top of a box
    for r in rels:
        px, py, ph = geo[r["parent"]]
        cx, cy, _ = geo[r["child"]]
        mid = py + ph + 16
        p.append(f'<path d="M {px} {py+ph} V {mid} H {cx} V {cy}" fill="none" '
                 f'stroke="{TRUST_LINE}" stroke-width="1"/>')
        p.append(f'<circle cx="{cx}" cy="{cy}" r="3.5" fill="{TRUST_LINE}"/>')
        if r.get("card"):
            p.append(text(cx + 8, cy - 5, r["card"], 8.5, "700", fill=TRUST_LINE))

    H = y + 44
    p = [text(PAD, 44, "Data model — what Maknae records and enforces", 16, "600"),
         text(PAD, 66, "IDEF1X. Square corners are independent entities; rounded corners "
              "inherit their identity from a parent. A filled circle marks the child end;", 11,
              fill=MUTED),
         text(PAD, 82, "P is one-or-more, Z is zero-or-one, 1 is exactly one, blank is "
              "zero-or-more. Attributes above the rule are the primary key.", 11, fill=MUTED)] + p
    p.append(footer(W, H, f"source: {content_stamp('design/diagrams/data-model.toml')}"))
    out = svg(W, H, "\n".join(p), "Maknae data model",
              "IDEF1X data model of the Maknae audit trail, authorization request and policy.")
    return out.replace("UML 2.5.1 (OMG formal/2017-12-05)",
                       "IDEF1X (ISO/IEC/IEEE 31320-2:2012)")


def _wrap_words(s, cols):
    out, cur = [], ""
    for w in s.split():
        t = w if not cur else cur + " " + w
        if len(t) > cols and cur:
            out.append(cur); cur = w
        else:
            cur = t
    if cur:
        out.append(cur)
    return out


# --- D8: DoDAF SV-1 — Systems Interface Description ------------------------

def d8_interfaces(prov: str) -> str:
    """What talks to what, across which interfaces, and which of them EXIST.

    A node-and-edge view over an interface register. The status column is the
    load-bearing part: an SV-1 that mixes shipped interfaces with designed ones
    sends an assessor to test surfaces that are not there, and lets the ones
    that ARE there pass without notice.
    """
    doc = load_toml("system-interfaces.toml")
    nodes, ifaces, negs = doc["node"], doc["iface"], doc["negative"]
    check_evidence(ifaces, "evidence", "system-interfaces.toml")
    check_evidence(negs, "evidence", "system-interfaces.toml")
    by = {n["id"]: n for n in nodes}

    NW, NH, CX, CY, PAD, TOP = 176, 46, 232, 92, 44, 148
    for n in nodes:
        n["x"] = PAD + n["col"] * CX
        n["y"] = TOP + n["row"] * CY
    W = PAD * 2 + 3 * CX + NW
    graph_h = TOP + max(n["row"] for n in nodes) * CY + NH + 34

    style = {"actor": (PLAIN_FILL, PLAIN_LINE, INK),
             "untrusted": ("#FDEEE9", WARN, "#7A2415"),
             "trusted": (TRUST_FILL, TRUST_LINE, TRUST_INK),
             "external": (OK_FILL, OK_LINE, "#04342C"),
             "unbuilt": ("#FFFFFF", MUTED, MUTED),
             "stub": ("#FFFFFF", MUTED, MUTED),
             "platform": ("#FFF6E6", "#8A5B00", "#5A3D00")}
    line_for = {"built": (TRUST_LINE, None, "1.4"),
                "ratified-unbuilt": (MUTED, "6 4", "1"),
                "stub": (MUTED, "2 4", "1")}

    p = ['<defs><marker id="if" viewBox="0 0 10 10" refX="9" refY="5" '
         f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
         f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{MUTED}" '
         'stroke-width="1.3"/></marker></defs>']

    for i in ifaces:
        a, b = by[i["from"]], by[i["to"]]
        col, dash, sw = line_for[i["status"]]
        if i.get("class") == "platform":
            col, dash, sw = "#8A5B00", "1 3", "1.6"
        if a["row"] == b["row"] and a["col"] > b["col"]:
            x1, y1 = a["x"], a["y"] + NH / 2
            x2, y2 = b["x"] + NW, b["y"] + NH / 2
        elif a["row"] == b["row"]:
            x1, y1 = a["x"] + NW, a["y"] + NH / 2
            x2, y2 = b["x"], b["y"] + NH / 2
        else:
            x1, y1 = a["x"] + NW / 2, a["y"] + NH
            x2, y2 = b["x"] + NW / 2, b["y"]
            if a["col"] < b["col"]:
                x1, y1 = a["x"] + NW, a["y"] + NH / 2
                x2, y2 = b["x"], b["y"] + NH / 2
            elif a["col"] > b["col"]:
                # Leftward (maknaed dialling the Egress Daemon): leave by the
                # left edge and arrive at the right edge, below the point the
                # target's own outbound edges leave from, so the arrowhead is
                # not drawn on top of their start.
                x1, y1 = a["x"], a["y"] + NH / 2
                x2, y2 = b["x"] + NW, b["y"] + NH * 3 / 4
        d = f' stroke-dasharray="{dash}"' if dash else ""
        r = i.get("route")
        if r:
            # An edge from a lower row to a node far above it runs in the gap
            # between columns rather than as one long curve through the boxes.
            x1, y1 = a["x"] + NW, a["y"] + NH * r["leave"]
            vx = x1 + r["via"]
            x2, y2 = b["x"], b["y"] + NH * r["arrive"]
            p.append(f'<path d="M {x1:.0f} {y1:.0f} L {vx:.0f} {y1:.0f} L {vx:.0f} {y2:.0f} '
                     f'L {x2:.0f} {y2:.0f}" fill="none" stroke="{col}" '
                     f'stroke-width="{sw}" stroke-linejoin="round"{d} marker-end="url(#if)"/>')
            p.append(text(vx, y1 - r.get("label_up", 24), i["n"], 9, "700", fill=col,
                          anchor="middle", halo="#FFFFFF"))
            continue
        my = (y1 + y2) / 2
        p.append(f'<path d="M {x1:.0f} {y1:.0f} C {(x1+x2)/2:.0f} {y1:.0f} '
                 f'{(x1+x2)/2:.0f} {y2:.0f} {x2:.0f} {y2:.0f}" fill="none" '
                 f'stroke="{col}" stroke-width="{sw}"{d} marker-end="url(#if)"/>')
        p.append(text((x1 + x2) / 2, my - 5, i["n"], 9, "700", fill=col,
                      anchor="middle", halo="#FFFFFF"))

    for n in nodes:
        fill, line, ink = style[n["kind"]]
        dash = "5 4" if n["kind"] in ("unbuilt", "stub") else None
        p.append(box(n["x"], n["y"], NW, NH, fill, line, rx=6, dash=dash))
        p.append(text(n["x"] + 12, n["y"] + 20, n["label"], 11, "600", fill=ink))
        p.append(text(n["x"] + 12, n["y"] + 34, n["sub"], 8.5, fill=line))

    y = graph_h + 16
    p.append(text(PAD, y, "Interface register", 13, "600", fill=TRUST_INK))
    y += 20
    tag = {"built": ("#0F6E56", "built"),
           "platform": ("#8A5B00", "host control"),
           "ratified-unbuilt": (WARN, "ratified · NOT built"),
           "stub": (MUTED, "stub — no interface")}
    for i in ifaces:
        col, lab = tag["platform" if i.get("class") == "platform" else i["status"]]
        ml = _wrap_words(i["mechanism"], 118)
        h = 28 + len(ml) * 12 + 12
        p.append(f'<line x1="{PAD}" y1="{y-8}" x2="{W-PAD}" y2="{y-8}" '
                 f'stroke="#E8E6DF" stroke-width="1"/>')
        p.append(text(PAD, y + 8, i["n"], 10, "700", fill=TRUST_INK, mono=True))
        p.append(text(PAD + 34, y + 8,
                      f'{by[i["from"]]["label"]}  →  {by[i["to"]]["label"]}', 10, "600"))
        p.append(text(W - PAD, y + 8, lab, 9, "700", fill=col, anchor="end"))
        yy = y + 22
        for ln in ml:
            p.append(text(PAD + 34, yy, ln, 9, fill=INK)); yy += 12
        p.append(text(PAD + 34, yy, f'identity: {i["identity"]}', 9, fill=MUTED)); yy += 12
        p.append(text(PAD + 34, yy, i["evidence"], 7.5, fill=MUTED, mono=True))
        y += h + 14

    y += 12
    p.append(text(PAD, y, "Stated negatives — surfaces that do not exist", 13, "600",
                  fill=TRUST_INK))
    p.append(text(PAD, y + 17, "Read this document for attack surface and an absent one looks "
                  "like an oversight. These are absent on purpose.", 9.5, fill=MUTED))
    y += 36
    for ng in negs:
        cl = _wrap_words(ng["claim"], 118)
        cq = _wrap_words(ng["consequence"], 118)
        h = 16 + (len(cl) + len(cq)) * 13 + 16
        p.append(box(PAD, y, W - PAD * 2, h, "#F6FBF9", OK_LINE, rx=6))
        yy = y + 20
        for ln in cl:
            p.append(text(PAD + 14, yy, ln, 9.5, "600", fill="#04342C")); yy += 13
        for ln in cq:
            p.append(text(PAD + 14, yy, ln, 9.5, fill=INK)); yy += 13
        p.append(text(PAD + 14, yy + 1, ng["evidence"], 7.5, fill=MUTED, mono=True))
        y += h + 12

    H = y + 40
    # counts DERIVED — an earlier version hardcoded "five exist", which went
    # stale the moment the host-platform band was added.
    nb = sum(1 for i in ifaces if i.get("class") != "platform" and i["status"] == "built")
    npl = sum(1 for i in ifaces if i.get("class") == "platform")
    nr = sum(1 for i in ifaces if i["status"] == "ratified-unbuilt")
    ns = sum(1 for i in ifaces if i["status"] == "stub")
    p = [text(PAD, 44, "System interfaces — DoDAF SV-1", 16, "600"),
         text(PAD, 66, f"Every interface carries a status. {nb} peer interfaces exist and "
              f"{npl} host-platform controls enforce on Maknae's processes and accounts. {nr} are ratified by "
              "ADR-0006 and", 11, fill=MUTED),
         text(PAD, 82, f"NOT implemented — that ADR carries its own banner saying so. {ns} "
              f"{'is a one-line marker crate' if ns == 1 else 'are one-line marker crates'} "
              "with no interface at all.", 11, fill=MUTED),
         text(PAD, 98, "Solid violet is a built peer interface; dashed grey is not built; "
              "dotted gold is a mandatory host control, which enforces rather than exchanges.",
              10, fill=MUTED)] + p
    p.append(footer(W, H, f"source: {content_stamp('design/diagrams/system-interfaces.toml')}"))
    return svg(W, H, "\n".join(p), "Maknae system interfaces",
               "DoDAF SV-1 systems interface description for Maknae.").replace(
        "UML 2.5.1 (OMG formal/2017-12-05)", "DoDAF 2.02 Change 1 · SV-1")


# --- D9: DoDAF OV-1 — High-Level Operational Concept Graphic ---------------

def d9_opconcept(prov: str) -> str:
    """What Maknae is for.

    The only product here whose subject is largely unbuilt, so status is drawn
    rather than footnoted: a solid step exists, a dashed one is the concept.
    An OV-1 that omits that reads as a description of a working system, and
    this catalog's whole discipline is saying which is which.
    """
    d = load_toml("operational-concept.toml")
    steps, envs = d["step"], d["env"]
    check_evidence([d["delta"], d["spectrum"], d["delivery"]], "evidence",
                   "operational-concept.toml")

    W, PAD = 1280, 44
    p = []

    # --- why it exists
    y = 118
    dl = d["delta"]
    p.append(box(PAD, y, W - PAD * 2, 104, "#FDEEE9", WARN, rx=8))
    p.append(text(PAD + 16, y + 22, "Why it exists", 11, "700", fill="#7A2415"))
    yy = y + 40
    for ln in _wrap_words(dl["observed"], 152):
        p.append(text(PAD + 16, yy, ln, 10, fill=INK)); yy += 14
    for ln in _wrap_words(dl["evidence_line"], 152):
        p.append(text(PAD + 16, yy, ln, 10, fill=MUTED)); yy += 14
    for ln in _wrap_words(dl["conclusion"], 152):
        p.append(text(PAD + 16, yy, ln, 10, "700", fill="#7A2415")); yy += 14
    y += 118

    # --- what it DOES, before what it governs
    cap, surfaces = d["capability"], d["surface"]
    p.append(text(PAD, y, "What it does", 13, "600", fill=TRUST_INK))
    for k, ln in enumerate(_wrap_words(cap["headline"], 150)):
        p.append(text(PAD, y + 17 + k * 13, ln, 9.5, fill=INK))
    y += 17 + len(_wrap_words(cap["headline"], 150)) * 13
    for k, ln in enumerate(_wrap_words(cap["closed_set"], 150)):
        p.append(text(PAD, y + k * 13, ln, 9.5, "600", fill=WARN))
    y += len(_wrap_words(cap["closed_set"], 150)) * 13 + 12

    ns = len(surfaces)
    CW = (W - PAD * 2 - (ns - 1) * 12) / ns
    ch = 0
    for i, sf in enumerate(surfaces):
        x = PAD + i * (CW + 12)
        dl3 = _wrap_words(sf["detail"], 34)
        h = 54 + len(dl3) * 12
        ch = max(ch, h)
        part = sf["status"] == "partial"
        fill, line = ((TRUST_FILL, TRUST_LINE) if part else ("#FFFFFF", MUTED))
        p.append(box(x, y, CW, h, fill, line, rx=7, dash=None if part else "5 4"))
        p.append(text(x + 10, y + 19, sf["name"], 10.5, "700",
                      fill=TRUST_INK if part else INK))
        p.append(text(x + 10, y + 33, sf["terms"], 8.5, fill=line, mono=True))
        yy = y + 48
        for ln in dl3:
            p.append(text(x + 10, yy, ln, 8.5, fill=INK)); yy += 12
    y += ch + 26

    # --- the loop
    p.append(text(PAD, y, "The governed learning loop — the agent fills its own knowledge base",
                  13, "600", fill=TRUST_INK))
    p.append(text(PAD, y + 17, "The differentiator: the agent may fill its own knowledge base, "
                  "because acquired knowledge informs without authorizing.", 9.5, fill=MUTED))
    y += 34

    n = len(steps)
    SW = (W - PAD * 2 - (n - 1) * 14) / n
    top = y
    hmax = 0
    for i, s in enumerate(steps):
        built = s["status"] == "built"
        fill, line, ink = ((TRUST_FILL, TRUST_LINE, TRUST_INK) if built
                           else ("#FFFFFF", MUTED, INK))
        dl2 = _wrap_words(s["detail"], 30)
        nt = _wrap_words(s.get("note", ""), 30) if s.get("note") else []
        h = 52 + len(dl2) * 12 + (len(nt) * 11 + 6 if nt else 0)
        hmax = max(hmax, h)
        x = PAD + i * (SW + 14)
        p.append(box(x, y, SW, h, fill, line, rx=7, dash=None if built else "5 4"))
        p.append(text(x + 10, y + 18, s["n"] + ".", 9.5, "700", fill=line))
        p.append(text(x + 26, y + 18, s["label"], 10.5, "700", fill=ink))
        p.append(text(x + 10, y + 32, s["who"], 8.5, fill=line))
        yy = y + 47
        for ln in dl2:
            p.append(text(x + 10, yy, ln, 8.5, fill=INK)); yy += 12
        for ln in nt:
            p.append(text(x + 10, yy + 4, ln, 8, fill=WARN)); yy += 11
        if i < n - 1:
            p.append(f'<path d="M {x+SW+2} {y+26} h 9" stroke="{MUTED}" '
                     f'stroke-width="1.2" marker-end="url(#ov)"/>')
    p.insert(0, '<defs><marker id="ov" viewBox="0 0 10 10" refX="9" refY="5" '
             'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{MUTED}" '
             'stroke-width="1.4"/></marker></defs>')
    y += hmax + 10
    # the return edge: promoted knowledge informs the next task
    p.append(f'<path d="M {W-PAD-SW/2} {y} V {y+18} H {PAD+SW/2} V {top+hmax}" '
             f'fill="none" stroke="{MUTED}" stroke-width="1.2" '
             f'stroke-dasharray="5 4" marker-end="url(#ov)"/>')
    p.append(text(W / 2, y + 14, "…and the next task starts better informed than the last",
                  9.5, fill=MUTED, anchor="middle", halo="#FFFFFF"))
    y += 34

    routes = d.get("route", [])
    if routes:
        p.append(text(PAD, y, "Other ways knowledge enters", 11, "600", fill=TRUST_INK))
        y += 14
        RW = (W - PAD * 2 - (len(routes) - 1) * 14) / len(routes)
        rh = 0
        for i, r in enumerate(routes):
            dl4 = _wrap_words(r["detail"], 58)
            h = 46 + len(dl4) * 12
            rh = max(rh, h)
            x = PAD + i * (RW + 14)
            built = r["status"] == "built"
            fill, line, ink = ((TRUST_FILL, TRUST_LINE, TRUST_INK) if built
                               else ("#FFFFFF", MUTED, INK))
            p.append(box(x, y, RW, h, fill, line, rx=7, dash=None if built else "5 4"))
            p.append(text(x + 10, y + 18, r["label"], 10.5, "700", fill=ink))
            p.append(text(x + 10, y + 32, r["who"], 8.5, fill=line))
            yy = y + 46
            for ln in dl4:
                p.append(text(x + 10, yy, ln, 8.5, fill=INK)); yy += 12
        y += rh + 20

    t0 = d["tier0"]
    p.append(box(PAD, y, W - PAD * 2, 42, "#FFFFFF", MUTED, rx=7, dash="5 4"))
    p.append(text(PAD + 14, y + 18, t0["label"], 10.5, "700", fill=INK))
    p.append(text(PAD + 14, y + 33, t0["detail"], 9, fill=MUTED))
    y += 62

    # --- environments
    p.append(text(PAD, y, "One kernel, three environments", 13, "600", fill=TRUST_INK))
    p.append(text(PAD, y + 17, d["spectrum"]["claim"], 9.5, fill=MUTED))
    y += 34
    EW = (W - PAD * 2 - 2 * 14) / 3
    for i, e in enumerate(envs):
        x = PAD + i * (EW + 14)
        nl = _wrap_words(e["note"], 52)
        h = 46 + len(nl) * 12
        p.append(box(x, y, EW, h, OK_FILL, OK_LINE, rx=7))
        p.append(text(x + 12, y + 20, e["name"], 10.5, "700", fill="#04342C"))
        p.append(text(x + 12, y + 34, e["lattice"], 8.5, fill=OK_LINE))
        yy = y + 48
        for ln in nl:
            p.append(text(x + 12, yy, ln, 8.5, fill=INK)); yy += 12
        if i < 2:
            p.append(f'<path d="M {x+EW+2} {y+24} h 9" stroke="{OK_LINE}" '
                     f'stroke-width="1.2" marker-end="url(#ov)"/>')
    y += 46 + max(len(_wrap_words(e["note"], 52)) for e in envs) * 12 + 26

    # --- what is real
    dv = d["delivery"]
    dvh = 70 + (max(1, len(_wrap_words(dv["built"], 138)))
                + max(1, len(_wrap_words(dv["unbuilt"], 138)))) * 13
    p.append(box(PAD, y, W - PAD * 2, dvh, "#FBFAF7", PLAIN_LINE, rx=8))
    p.append(text(PAD + 16, y + 22, "What is actually built, as of this rendering",
                  11, "700", fill=INK))
    yy = y + 40
    p.append(text(PAD + 16, yy, "BUILT", 9, "700", fill="#0F6E56"))
    for k, ln in enumerate(_wrap_words(dv["built"], 138)):
        p.append(text(PAD + 66, yy + k * 13, ln, 9.5, fill=INK))
    yy += max(1, len(_wrap_words(dv["built"], 138))) * 13 + 4
    p.append(text(PAD + 16, yy, "NOT YET", 9, "700", fill=WARN))
    for k, ln in enumerate(_wrap_words(dv["unbuilt"], 138)):
        p.append(text(PAD + 66, yy + k * 13, ln, 9.5, fill=INK))
    yy += max(1, len(_wrap_words(dv["unbuilt"], 138))) * 13 + 4
    p.append(text(PAD + 16, yy, dv["honest"], 9.5, "700", fill=WARN))
    y += dvh + 16

    H = y + 44
    p = [text(PAD, 44, "What Maknae is for — DoDAF OV-1", 16, "600"),
         text(PAD, 68, d["mission"], 12, fill=INK),
         text(PAD, 88, "High-level operational concept. Reader: stakeholder or newcomer. "
              "This states INTENT, and marks how much of it exists.", 10, fill=MUTED)] + p
    p.append(footer(W, H, f"source: {content_stamp('design/diagrams/operational-concept.toml')}"))
    return svg(W, H, "\n".join(p), "Maknae operational concept",
               "DoDAF OV-1 high-level operational concept graphic for Maknae.").replace(
        "UML 2.5.1 (OMG formal/2017-12-05)", "DoDAF 2.02 Change 1 · OV-1")


# --- Service Architecture, UML 2.5.1 deployment view ----------------------

def service_architecture(prov: str) -> str:
    """What runs on the host, under which account, in which trust plane, and
    what may talk to what.

    UML deployment notation: each service is a node carrying its account and
    its service manager, each config or data location an «artifact», each flow
    a communication path. Every element carries a status and its line style is
    that status, so nothing unbuilt is drawn as built.
    """
    d = load_toml("service-architecture.toml")
    sc, planes, arts, flows = d["scope"], d["plane"], d["artifact"], d["flow"]
    check_evidence([sc, d["built"]], "evidence", "service-architecture.toml")

    W, PAD, LBL, CW, GAP = 1400, 44, 214, 254, 24
    dash = {"built": None, "proposed": "6 4", "post-mvp": "6 4", "vision": "2 3"}
    style = {"trusted": (TRUST_FILL, TRUST_LINE, TRUST_INK),
             "security-relevant": (OK_FILL, OK_LINE, "#04342C"),
             "untrusted": ("#FDEEE9", WARN, "#7A2415"),
             "vendor": (PLAIN_FILL, PLAIN_LINE, MUTED),
             "actor": ("#FFFFFF", PLAIN_LINE, INK)}

    def colx(c):
        return PAD + LBL + c * (CW + GAP)

    rows = [{"label": "Actors", "note": "Outside the planes.", "items":
             [dict(a, trust="actor", kind="actor") for a in d["actor"]], "plane": False}]
    for pl in planes:
        rows.append({"label": pl["label"], "note": pl["note"], "plane": True,
                     "items": [dict(n, kind="node") for n in d["node"] if n["plane"] == pl["id"]]})
    row_of = {it["id"]: r for r, row in enumerate(rows) for it in row["items"]}
    items = {it["id"]: it for row in rows for it in row["items"]}

    same = [f for f in flows if row_of[f["from"]] == row_of[f["to"]]]
    cross = [f for f in flows if row_of[f["from"]] != row_of[f["to"]]]

    sides = {}
    for f in flows:
        a, b = items[f["from"]], items[f["to"]]
        if f in same:
            sides.setdefault((f["from"], "bottom"), []).append((b["col"], f["to"], f))
            sides.setdefault((f["to"], "bottom"), []).append((a["col"], f["from"], f))
        else:
            up, lo = (a, b) if row_of[f["from"]] < row_of[f["to"]] else (b, a)
            sides.setdefault((up["id"], "bottom"), []).append((lo["col"], lo["id"], f))
            sides.setdefault((lo["id"], "top"), []).append((up["col"], up["id"], f))
    anchor = {}
    for (nid, side), ends in sides.items():
        ends.sort(key=lambda e: e[0])
        for k, (_, _, f) in enumerate(ends):
            anchor[(nid, id(f))] = colx(items[nid]["col"]) + CW * (k + 1) / (len(ends) + 1)

    lane, used = {}, {}
    for f in sorted(same, key=lambda f: abs(anchor[(f["from"], id(f))] - anchor[(f["to"], id(f))])):
        x1, x2 = anchor[(f["from"], id(f))], anchor[(f["to"], id(f))]
        half = len(f["label"]) * 2.4
        span = (min(x1, x2, (x1 + x2) / 2 - half) - 8, max(x1, x2, (x1 + x2) / 2 + half) + 8)
        taken = used.setdefault(row_of[f["from"]], [])
        k = 0
        while any(k == tk and span[0] < b and a < span[1] for tk, a, b in taken):
            k += 1
        taken.append((k, *span))
        lane[id(f)] = k

    p = []
    legend = _wrap_words(sc["legend"], 225)
    y = 104
    p.append(box(PAD, y, W - PAD * 2, 34 + len(legend) * 13, "#FFFFFF", PLAIN_LINE, rx=6))
    lx = PAD + 14
    for st, word in (("built", "built"), ("proposed", "proposed · post-mvp"), ("vision", "vision")):
        dd = f' stroke-dasharray="{dash[st]}"' if dash[st] else ""
        p.append(f'<line x1="{lx}" y1="{y + 16}" x2="{lx + 34}" y2="{y + 16}" '
                 f'stroke="{TRUST_LINE}" stroke-width="1.4"{dd}/>')
        p.append(text(lx + 40, y + 19, word, 9, "700", fill=TRUST_INK))
        lx += 150
    for k, ln in enumerate(legend):
        p.append(text(PAD + 14, y + 36 + k * 13, ln, 9.5, "700" if k == 0 else "400", fill=INK))
    y += 34 + len(legend) * 13 + 18

    pos, chan, gap_top = {}, {}, {}
    for r, row in enumerate(rows):
        mine = row["items"]
        lines = max(len(_wrap_words(it["detail"], 44)) for it in mine)
        ch = (44 + lines * 11) if not row["plane"] else (72 + lines * 11)
        nchan = 1 + max((k for k, _, _ in used.get(r, [])), default=-1)
        bh = 12 + ch + 12 + nchan * 28 + (8 if nchan else 0)
        if row["plane"]:
            p.append(box(PAD, y, W - PAD * 2, bh, "#FBFAF7", "#E2DFD6", rx=10))
        p.append(text(PAD + 14, y + 20, row["label"], 11.5, "700", fill=TRUST_INK))
        for k, ln in enumerate(_wrap_words(row["note"], 38)):
            p.append(text(PAD + 14, y + 34 + k * 12, ln, 9, fill=MUTED))
        for it in mine:
            fill, line, ink = style[it["trust"]]
            x, top = colx(it["col"]), y + 12
            p.append(box(x, top, CW, ch, fill, line, rx=7, dash=dash[it["status"]]))
            p.append(text(x + 11, top + 18, it["name"], 11, "700", fill=ink, mono=True))
            stereo = "actor" if it["kind"] == "actor" else it["trust"]
            p.append(text(x + 11, top + 31, f"«{stereo}» · {it['status']}", 8, fill=line))
            ty = top + 44
            if it["kind"] == "node":
                p.append(text(x + 11, top + 44, it["account"], 8.5, "700", fill=INK, mono=True))
                p.append(text(x + 11, top + 56, it["unit"], 8, fill=MUTED))
                ty = top + 70
            for k, ln in enumerate(_wrap_words(it["detail"], 44)):
                p.append(text(x + 11, ty + k * 11, ln, 8, fill=INK))
            pos[it["id"]] = (top, top + ch)
        chan[r] = y + 12 + ch + 12
        y += bh
        n = len([f for f in cross if min(row_of[f["from"]], row_of[f["to"]]) == r])
        gap_top[r] = y
        y += max(28, 18 + n * 15)

    def stroke(f, path):
        dd = f' stroke-dasharray="{dash[f["status"]]}"' if dash[f["status"]] else ""
        return (f'<path d="{path}" fill="none" stroke="{TRUST_LINE}" stroke-width="1.1"'
                f'{dd} marker-end="url(#sa)"/>')

    for r in chan:
        mine = [f for f in same if row_of[f["from"]] == r]
        for f in mine:
            x1, x2 = anchor[(f["from"], id(f))], anchor[(f["to"], id(f))]
            y1, y2 = pos[f["from"]][1], pos[f["to"]][1]
            cy = chan[r] + lane[id(f)] * 28
            p.append(stroke(f, f"M {x1:.0f} {y1} L {x1:.0f} {cy} L {x2:.0f} {cy} L {x2:.0f} {y2}"))
            p.append(text((x1 + x2) / 2, cy + 12, f["label"], 8.5, fill=MUTED, anchor="middle",
                          halo="#FBFAF7"))

    for r in gap_top:
        mine = [f for f in cross if min(row_of[f["from"]], row_of[f["to"]]) == r]
        geo = []
        for f in mine:
            down = row_of[f["from"]] < row_of[f["to"]]
            x1, x2 = anchor[(f["from"], id(f))], anchor[(f["to"], id(f))]
            y1 = pos[f["from"]][1] if down else pos[f["from"]][0]
            y2 = pos[f["to"]][0] if down else pos[f["to"]][1]
            geo.append((min(x1, x2) + max(x1, x2), f, x1, y1, x2, y2))
        geo.sort(key=lambda g: g[0])
        for k, (_, f, x1, y1, x2, y2) in enumerate(geo):
            ym = (y1 + y2) / 2
            p.append(stroke(f, f"M {x1:.0f} {y1} C {x1:.0f} {ym:.0f} {x2:.0f} {ym:.0f} "
                               f"{x2:.0f} {y2}"))
            ly = gap_top[r] + 14 + k * 15
            lo, hi = 0.0, 1.0
            for _ in range(40):
                t = (lo + hi) / 2
                yt = y1 + (y2 - y1) * (1.5 * t - 1.5 * t * t + t ** 3)
                if (yt < ly) == (y2 > y1):
                    lo = t
                else:
                    hi = t
            lx = x1 + (x2 - x1) * (3 * t * t - 2 * t ** 3)
            p.append(text(lx, ly + 3, f["label"], 8.5, fill=MUTED, anchor="middle",
                          halo="#FFFFFF"))

    p.insert(0, '<defs><marker id="sa" viewBox="0 0 10 10" refX="9" refY="5" '
             'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             f'<path d="M 0 1 L 9 5 L 0 9" fill="none" stroke="{TRUST_LINE}" '
             'stroke-width="1.3"/></marker></defs>')

    p.append(text(PAD, y + 4, "Artifacts on the host", 12, "700", fill=TRUST_INK))
    y += 16
    VW = (W - PAD * 2 - 4 * 12) / 5
    for i, a in enumerate(arts):
        x = PAD + i * (VW + 12)
        p.append(box(x, y, VW, 66, "#FFFFFF", PLAIN_LINE, rx=6, dash=dash[a["status"]]))
        p.append(text(x + 11, y + 18, a["name"], 10, "700", fill=INK, mono=True))
        p.append(text(x + VW - 11, y + 18, f"«artifact» · {a['status']}", 8, fill=MUTED,
                      anchor="end"))
        p.append(text(x + 11, y + 32, a["note"], 8, fill=MUTED))
        p.append(text(x + 11, y + 52, " · ".join(a["users"]), 8.5, fill=INK, mono=True))
    y += 66 + 20

    sl = _wrap_words(sc["baseline"], 225)
    p.append(box(PAD, y, W - PAD * 2, 26 + len(sl) * 14, TRUST_FILL, TRUST_LINE, rx=8))
    for k, ln in enumerate(sl):
        p.append(text(PAD + 14, y + 22 + k * 14, ln, 9.5, "600" if k == 0 else "400",
                      fill=TRUST_INK if k == 0 else INK))
    y += 40 + len(sl) * 14
    bl = _wrap_words(d["built"]["claim"], 235)
    for k, ln in enumerate(bl):
        p.append(text(PAD, y + k * 13, ln, 9.5, fill=WARN))
    y += len(bl) * 13 + 10

    H = y + 44
    p = [text(PAD, 44, sc["title"], 16, "600"),
         text(PAD, 66, f'{sc["notation"]} · {sc["question"]}', 11, fill=INK),
         text(PAD, 86, f'Readers: {sc["readers"]}.', 10, fill=MUTED)] + p
    p.append(footer(W, H, f"source: {content_stamp('design/diagrams/service-architecture.toml')}"))
    return svg(W, H, "\n".join(p), "Maknae service architecture",
               "UML 2.5.1 deployment view of Maknae installed on a host as system services: "
               "each service's account and trust plane, and which flows are built, "
               "proposed or vision.")


def check_catalog(written: list) -> None:
    """The catalog's own description must not drift from the catalog.

    Both findings on #205 were this: `standards-profile.toml` still called SV-1,
    OV-1 and the data model "planned" in the same commit that shipped them, and
    the README still said "Two products are curated" above a list of six. The
    catalog is the thing that makes this a practice rather than a pile of
    scripts, so a catalog that misdescribes itself is the one drift that costs
    the most -- and it is exactly the class the diagrams exist to prevent.

    Enumerable, so checked rather than remembered: every generated SVG must be
    named in the README, and every generated filename the README names must
    exist. A new product cannot land uncatalogued, and a deleted one cannot
    leave a dangling row.
    """
    readme = (OUT / "README.md").read_text()
    missing = [n for n in written if n not in readme]
    if missing:
        sys.exit("README.md does not list: " + ", ".join(sorted(missing)))
    named = set(re.findall(r"generated-[a-z0-9-]+\.svg", readme))
    ghost = sorted(n for n in named if not (OUT / n).exists())
    if ghost:
        sys.exit("README.md names files that do not exist: " + ", ".join(ghost))


def d11_patterns(prov: str) -> str:
    """Each published agentic pattern, with what the trust boundary inserts.

    One card per pattern, in the layout the field's own explainers use: a
    numbered badge, a title, the flow in one line, then a captioned node graph
    with labelled edges. What differs is inside the graph rather than beside it.

    Node origin is the whole device. A node the field publishes is drawn plain;
    a node that exists ONLY because the runtime is untrusted is drawn filled and
    accented. So a reader sees the published pattern and, in the same picture,
    exactly what Maknae inserts into it.

    UML 2.5.1 activity partitions (15.6) supply the lanes: a partition denotes
    WHO performs an action, which is precisely the trust question, so nothing is
    invented. The deny edge is the element the published diagrams have nowhere
    to put -- and a picture of a deny-by-default system in which nothing is
    denied depicts a different system.

    The crossing count is a cost model: each is a PDP evaluation, an audit
    append and a socket round trip.
    """
    doc = load_toml("agentic-patterns.toml")
    pats = doc["pattern"]
    check_evidence(pats, "evidence", "agentic-patterns.toml")

    W, PAD = 1180, 28
    CARD, CGAP = 356, 18
    NW, NH = 176, 46
    H = 128 + len(pats) * (CARD + CGAP) + 40
    o = []

    o.append(text(PAD, 42, "Agentic patterns under an untrusted runtime", 22, "600"))
    o.append(text(PAD, 64, "The pattern as the field publishes it, and what the trust "
                           "boundary inserts into it.", 12, fill=MUTED))
    o.append(box(PAD, 78, W - 2 * PAD, 36, "#FFF6E5", WARN, rx=6))
    o.append(text(PAD + 12, 94, "NOT AUTHORITATIVE — design/intent/. States intent, "
                                "never what is built.", 11, "600", fill=WARN))
    o.append(text(PAD + 12, 108, "Plain node = published pattern.   Filled node = inserted "
                                 "because the runtime is untrusted.   Dashed red = the deny "
                                 "path published diagrams omit.", 10, fill=MUTED))

    for i, p in enumerate(pats):
        top = 128 + i * (CARD + CGAP)
        gap = p["crossings"] < 0
        accent = WARN if gap else TRUST_LINE
        o.append(box(PAD, top, W - 2 * PAD, CARD, "#FCFBF7", PLAIN_LINE, rx=10))

        badge = f'AGENTIC PATTERN  {i + 1:02d} / {len(pats):02d}'
        o.append(box(PAD + 18, top + 16, 178, 20, TRUST_FILL, accent, rx=10))
        o.append(text(PAD + 107, top + 30, badge, 9, "600", fill=TRUST_INK, anchor="middle"))
        o.append(text(PAD + 18, top + 66, p["name"], 24, "600"))
        o.append(text(PAD + 18, top + 86, p["flow"], 12, fill=MUTED))
        o.append(text(PAD + 18, top + 102, p["source"], 9, fill=MUTED))
        o.append(text(W - PAD - 18, top + 30,
                      "crossings: n/a" if gap
                      else f'{p["crossings"]} decided crossing(s) · {p["records"]} record(s)',
                      10, "600", fill=accent, anchor="end"))
        o.append(text(W - PAD - 18, top + 46, p["status"], 9, fill=MUTED, anchor="end"))

        LANE_L, LANE_P = top + 138, top + 222
        DENY_Y = top + 296
        o.append(text(PAD + 18, LANE_L - 18, "UNTRUSTED RUNTIME", 8, "600", fill=WARN))
        o.append(text(PAD + 18, LANE_P - 18, "TRUST PLANE  ·  maknaed decides", 8, "600",
                      fill=TRUST_INK))
        o.append(f'<line x1="{PAD + 210}" y1="{LANE_P - 30}" x2="{W - PAD - 14}" '
                 f'y2="{LANE_P - 30}" stroke="{TRUST_LINE}" stroke-width="1" '
                 f'stroke-dasharray="5 4"/>')

        used = sorted({n["col"] for n in p["nodes"]})
        slot = {c: k for k, c in enumerate(used)}
        span = W - 2 * PAD - 36
        step = (span - NW) / max(1, len(used) - 1)
        nd = {n["id"]: n for n in p["nodes"]}
        pos = {}
        for n in p["nodes"]:
            x = PAD + 18 + slot[n["col"]] * step
            y = LANE_L if n["lane"] == "loop" else LANE_P
            pos[n["id"]] = (x, y)
            ins = n["origin"] == "maknae"
            fill = (TRUST_FILL if ins else PLAIN_FILL)
            line = (accent if ins else PLAIN_LINE)
            o.append(box(x, y, NW, NH, fill, line, rx=7, sw="1.1" if ins else "0.75"))
            o.append(f'<rect x="{x}" y="{y}" width="3.5" height="{NH}" fill="{line}"/>')
            o.append(text(x + 12, y + 20, n["title"], 12, "600",
                          fill=TRUST_INK if ins else INK))
            o.append(text(x + 12, y + 35, n["caption"], 9, fill=MUTED))

        for e in p["edges"]:
            if e["kind"] == "deny":
                if e["from"] not in pos:
                    continue
                fx, fy = pos[e["from"]]
                x0 = fx + NW / 2
                yb = DENY_Y
                o.append(f'<line x1="{x0}" y1="{fy + NH}" x2="{x0}" y2="{yb}" '
                         f'stroke="{WARN}" stroke-width="1.1" stroke-dasharray="4 3" '
                         f'marker-end="url(#dn)"/>')
                o.append(text(x0 + 10, yb - 2, e["label"], 9, "600", fill=WARN))
                continue
            if e["from"] not in pos or e["to"] not in pos:
                continue
            fx, fy = pos[e["from"]]
            tx, ty = pos[e["to"]]
            col = accent if e["kind"] == "cross" else PLAIN_LINE
            dash = ' stroke-dasharray="4 3"' if e["kind"] == "cross" else ""
            if fy == ty:
                x0, x1 = fx + NW, tx
                o.append(f'<line x1="{x0}" y1="{fy + NH / 2}" x2="{x1}" y2="{ty + NH / 2}" '
                         f'stroke="{col}" stroke-width="1"{dash} marker-end="url(#ar)"/>')
                far = abs(slot[nd[e["to"]]["col"]] - slot[nd[e["from"]]["col"]]) > 1
                lx = (x0 + (x1 - x0) * 0.82) if far else (x0 + x1) / 2
                o.append(text(lx, fy + NH / 2 - 9, e["label"], 9,
                              fill=col, anchor="middle", halo="#FCFBF7"))
            else:
                x0 = fx + NW / 2
                x1 = tx + NW / 2
                ya = fy + NH if ty > fy else fy
                yb = ty if ty > fy else ty + NH
                o.append(f'<path d="M{x0},{ya} L{x0},{(ya + yb) / 2} L{x1},{(ya + yb) / 2} '
                         f'L{x1},{yb}" fill="none" stroke="{col}" stroke-width="1"{dash} '
                         f'marker-end="url(#ar)"/>')
                o.append(text((x0 + x1) / 2, (ya + yb) / 2 - 6, e["label"], 9,
                              fill=col, anchor="middle", halo="#FCFBF7"))

        dy = top + CARD - 40
        for k, ln in enumerate(_wrap_words(p["delta"], 128)):
            o.append(text(PAD + 18, dy + k * 13, ln, 10,
                          "600" if k == 0 else "400", fill=WARN if gap else INK))

    defs = (f'<defs><marker id="ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" '
            f'markerHeight="7" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="{TRUST_LINE}"/>'
            f'</marker><marker id="dn" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" '
            f'markerHeight="6" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="{WARN}"/>'
            f'</marker></defs>')
    o.append(footer(W, H, prov))
    return svg(W, H, defs + "\n".join(o),
               "Agentic patterns under an untrusted runtime",
               "One card per published agentic pattern. Plain nodes are the pattern as "
               "the field publishes it; filled nodes exist only because the runtime is "
               "untrusted. Lanes are UML activity partitions. The dashed red edge is the "
               "deny path the published diagrams have nowhere to show.")


def main(argv: list) -> None:
    """Generate every catalogued diagram, or only the ones named on argv."""
    gates, ws = gate_facts(), workspace()
    cg = crate_graph()
    prov = provenance()

    cached: list = []

    def links():
        if not cached:
            cached.append(dep_closure(ws["bins"]))
        return cached[0]

    products = [
        ("generated-tcb-components.svg", lambda: d1_tcb(gates, ws, links(), prov)),
        ("generated-crate-binary-matrix.svg", lambda: d2_matrix(gates, ws, links(), prov)),
        ("generated-standards-profile.svg", lambda: stdv1(prov)),
        ("generated-workspace-packages.svg", lambda: d4_packages(gates, cg, prov)),
        ("generated-read-path.svg", lambda: d5_readpath(prov)),
        ("generated-credential-path.svg", lambda: sequence("credential-path.toml")),
        ("generated-tool-credentials.svg", lambda: sequence("tool-credentials.toml")),
        ("generated-tool-invocation.svg", lambda: sequence("tool-invocation.toml")),
        ("generated-task-tool-lifecycle.svg", lambda: sequence("task-tool-lifecycle.toml")),
        ("generated-isolation-matrix.svg", lambda: matrix("isolation-matrix.toml")),
        ("generated-decision-cycle.svg", lambda: d6_decision(prov)),
        ("generated-data-model.svg", lambda: d7_datamodel(prov)),
        ("generated-system-interfaces.svg", lambda: d8_interfaces(prov)),
        ("generated-operational-concept.svg", lambda: d9_opconcept(prov)),
        ("generated-service-architecture.svg", lambda: service_architecture(prov)),
        ("generated-agentic-patterns.svg", lambda: d11_patterns(prov)),
        ("generated-control-plane-access.svg", lambda: matrix("control-plane-access.toml")),
        ("generated-control-plane-messages.svg", lambda: sequence("control-plane-messages.toml")),
    ]
    names = [n for n, _ in products]
    if names != list(PRODUCT_NAMES):
        sys.exit("PRODUCT_NAMES does not match main()'s products")

    want = set(argv) if argv else set(names)
    unknown = sorted(want - set(names))
    if unknown:
        sys.exit("unknown diagram(s): " + ", ".join(unknown)
                 + "\nknown: " + "\n       ".join(names))

    for name, build in products:
        if name in want:
            (OUT / name).write_text(build())
            print(f"  wrote design/diagrams/{name}")

    # Always the FULL catalogue, never just this run's subset: a partial
    # regeneration must not be able to skip the drift check.
    check_catalog(names)
    print(f"  provenance: {prov}")


if __name__ == "__main__":
    main(sys.argv[1:])
