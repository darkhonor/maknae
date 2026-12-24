#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# ONE gate-owned scratch root, released on EVERY exit path (#302).
#
# This gate materializes SIXTY throwaway workspaces per run and used to remove
# none of them — the only one of the seven scratch-allocating gates without a
# cleanup path (the other six pair `mktemp -d` with a `trap` on the same line or
# a `trap cleanup EXIT`). 17,667 trees (1.5 GiB) had accumulated in /tmp since
# Aug 30 on the maintainer's host.
#
# THE LEAK DISABLED A DIFFERENT GATE, which is why this is a trap and not a
# tidiness note: /tmp (5.0 GiB) filled, every `cargo mutants` scratch build then
# failed with `No space left on device`, and cargo-mutants classifies a mutant
# that fails to BUILD as `unviable` — so a run reporting `41 unviable` exited 0
# and coverage-tiers.sh, whose only oracle is the exit status, passed the
# zero-missed contract having tested nothing (#301).
#
# Named, so leaked debris is attributable to this gate rather than indis-
# tinguishable from every other program's mktemp output — which is how it went
# unnoticed for two weeks. Every allocation below is a child of this root, so the
# single trap covers all sixty.
NC_TMP="$(mktemp -d "${TMPDIR:-/tmp}/maknae-negctl.XXXXXXXX")"
trap 'rm -rf -- "$NC_TMP"' EXIT INT TERM
# Materialize contaminated workspaces in temp dirs and assert the REAL gate scripts reject each
# (root-override arg). A gate that cannot be shown to fire is not a control (spec §3 P2c).
pass=0; total=0; skipped=0
# Every matcher below uses a HERE-STRING, never `printf ... | grep -q`. Under
# `set -o pipefail` a matching `grep -q` exits at once, SIGPIPEs the `printf`
# feeding it, and the pipeline's nonzero status turns a successful match into a
# miss — a race on output size, observed 2026-09-13 in the sibling fixture suite
# as a probe reporting FAILED while its expected text was plainly present. In a
# suite whose whole job is to distinguish a real failure from a false one, that
# is the worst possible bug. Do not reintroduce the pipe.
expect_reject() { # <label> <cmd...> — require a genuine rejection (a printed FAIL), not merely a non-zero exit
  local label="$1"; shift; total=$((total+1))
  local out rc
  # `if out=$(...)` keeps the expected non-zero exit out of set -e's reach.
  if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
  if [ "$rc" -ne 0 ] && grep -q 'FAIL' <<<"$out"; then
    echo "neg-ok: [$label] gate rejected"; pass=$((pass+1))
  elif [ "$rc" -eq 0 ]; then
    echo "NEG-FAIL: [$label] gate did NOT reject the fixture"
  else
    echo "NEG-FAIL: [$label] gate exited $rc without a FAIL line (crash, not a rejection): $out"
  fi
}

expect_reject_because() { # <label> <expected-FAIL-substring> <cmd...>
  # `expect_reject` accepts ANY printed FAIL, so a probe that rejects for a
  # reason its label does not name still scores neg-ok. Live instance: two
  # depth probes APPENDED a field to a struct whose SURFACE count is exact, so
  # the count check fired first and the depth check they were written for had
  # zero coverage -- the gate's central claim, unprobed, with the harness
  # printing neg-ok. Use this wherever an earlier check could plausibly fire.
  local label="$1" why="$2"; shift 2; total=$((total+1))
  local out rc
  if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
  if [ "$rc" -ne 0 ] && grep -q "FAIL" <<<"$out" && grep -qF -- "$why" <<<"$out"; then
    echo "neg-ok: [$label] gate rejected, for '$why'"; pass=$((pass+1))
  elif [ "$rc" -eq 0 ]; then
    echo "NEG-FAIL: [$label] gate did NOT reject the fixture"
  elif grep -q "FAIL" <<<"$out"; then # rejected, but not for `$why`
    echo "NEG-FAIL: [$label] gate rejected for the WRONG reason (wanted '$why'): $out"
  else
    echo "NEG-FAIL: [$label] gate exited $rc without a FAIL line (crash, not a rejection): $out"
  fi
}

expect_reported_count() { # <label> <prefix-before-the-count> <expected> <cmd...>
  # For gates that REPORT how much they examined. `$expected` is DERIVED at call
  # time by a mechanism DIFFERENT from the one the gate uses -- `git ls-files`
  # against a gate that walks with `find`, `awk` over the contract against a
  # gate that reads it line-by-line -- so this is a cross-check, not a
  # restatement.
  #
  # It is deliberately NOT a baked constant, and not a `>=` floor either. Both
  # were written first and both were wrong for the same reason: a number
  # measured once asserts that a fact held at one moment, which churns on
  # ordinary work and trains a thoughtless bump, and a floor cannot see an
  # ADDITION that goes unscanned -- the exact defect #219 is about. A derived
  # equality catches a shrink, an unscanned addition, AND a prune or filter
  # that silently changes what the gate walks, and it never needs editing when
  # the corpus legitimately grows.
  local label="$1" prefix="$2" expected="$3"; shift 3; total=$((total+1))
  local out rc n
  if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
  n="$(printf '%s' "$out" | sed -n "s/.*${prefix}\([0-9][0-9]*\).*/\1/p" | head -1)"
  if [ "$rc" -eq 0 ] && [ -n "$n" ] && [ "$n" = "$expected" ]; then
    echo "pos-ok: [$label] gate accepted, examined $n (independently derived: $expected)"; pass=$((pass+1))
  elif [ "$rc" -ne 0 ]; then
    echo "POS-FAIL: [$label] gate rejected a CLEAN fixture (exit $rc): $out"
  elif [ -z "$n" ]; then
    echo "POS-FAIL: [$label] gate passed but reported no count after '$prefix': $out"
  else
    echo "POS-FAIL: [$label] gate examined $n but the independent derivation says $expected — the gate is walking a different set than it should: $out"
  fi
}

expect_accept() { # <label> <expected-stdout-substring> <cmd...> — a gate must also PASS a clean fixture
  local label="$1" want="$2"; shift 2; total=$((total+1))
  local out rc
  if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
  if [ "$rc" -eq 0 ] && grep -q "$want" <<<"$out"; then
    echo "pos-ok: [$label] gate accepted"; pass=$((pass+1))
  elif [ "$rc" -ne 0 ]; then
    echo "POS-FAIL: [$label] gate rejected a CLEAN fixture (exit $rc): $out"
  else
    echo "POS-FAIL: [$label] gate passed but did not report '$want': $out"
  fi
}

expect_reject_without() { # <label> <expected-FAIL-substring> <forbidden-substring> <cmd...>
  # `expect_reject_because` PLUS a string that must NOT appear. A success line
  # printed before the work is the exact defect: the gate fails, and its stdout
  # still says `ok`.
  local label="$1" why="$2" forbid="$3"; shift 3; total=$((total+1))
  local out rc
  if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
  if [ "$rc" -ne 0 ] && grep -q "FAIL" <<<"$out" && grep -qF -- "$why" <<<"$out" \
     && ! grep -qF -- "$forbid" <<<"$out"; then
    echo "neg-ok: [$label] gate rejected for '$why' and never said '$forbid'"; pass=$((pass+1))
  elif [ "$rc" -eq 0 ]; then
    echo "NEG-FAIL: [$label] gate did NOT reject the fixture"
  elif grep -qF -- "$forbid" <<<"$out"; then
    echo "NEG-FAIL: [$label] gate rejected but its output ALSO carries '$forbid': $out"
  else
    echo "NEG-FAIL: [$label] gate exited $rc without the expected rejection (wanted '$why'): $out"
  fi
}

repo_root="$(cd "$here/../.." && pwd)"

NC_PARTS=4
nc_only=""
case "$#:${1:-}" in
  0:) ;;
  2:--part)
    if ! [[ "$2" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
      echo "FAIL: negative-control: --part takes N/M, got '$2'"; exit 2
    fi
    if [ "${BASH_REMATCH[2]}" != "$NC_PARTS" ]; then
      echo "FAIL: negative-control: the caller runs ${BASH_REMATCH[2]} parts; this script has $NC_PARTS"; exit 2
    fi
    if [ "${BASH_REMATCH[1]}" -gt "$NC_PARTS" ]; then
      echo "FAIL: negative-control: part ${BASH_REMATCH[1]} does not exist; this script has $NC_PARTS"; exit 2
    fi
    nc_only="${BASH_REMATCH[1]}" ;;
  *) echo "FAIL: negative-control: usage: negative-control.sh [--part N/$NC_PARTS]"; exit 2 ;;
esac
nc_part() { [ -z "$nc_only" ] || [ "$nc_only" = "$1" ]; }

if nc_part 1; then
# Fixture A — optional privileged dep → must trip p1-manifest-lint.sh
tmpA="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpA/crates/shared/src" "$tmpA/crates/maknae-kernel/src" "$tmpA/bins"
cat > "$tmpA/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/shared", "crates/maknae-kernel"]
EOF
cat > "$tmpA/crates/maknae-kernel/Cargo.toml" <<'EOF'
[package]
name = "maknae-kernel"
version = "0.0.0"
edition = "2021"
EOF
echo '' > "$tmpA/crates/maknae-kernel/src/lib.rs"
cat > "$tmpA/crates/shared/Cargo.toml" <<'EOF'
[package]
name = "maknae-config"
version = "0.0.0"
edition = "2021"
[dependencies]
maknae-kernel = { path = "../maknae-kernel", optional = true }
EOF
echo '' > "$tmpA/crates/shared/src/lib.rs"
expect_reject_because "p1/optional-priv-dep" "as OPTIONAL" "$here/p1-manifest-lint.sh" "$tmpA"

# Fixture A2 — TABLE-form optional privileged dep (`[dependencies.<crate>]`) → must also trip p1.
tmpA2="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpA2/crates/shared/src" "$tmpA2/crates/maknae-kernel/src"
cat > "$tmpA2/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/shared", "crates/maknae-kernel"]
EOF
cat > "$tmpA2/crates/maknae-kernel/Cargo.toml" <<'EOF'
[package]
name = "maknae-kernel"
version = "0.0.0"
edition = "2021"
EOF
echo '' > "$tmpA2/crates/maknae-kernel/src/lib.rs"
cat > "$tmpA2/crates/shared/Cargo.toml" <<'EOF'
[package]
name = "maknae-config"
version = "0.0.0"
edition = "2021"

[dependencies.maknae-kernel]
path = "../maknae-kernel"
optional = true
EOF
echo '' > "$tmpA2/crates/shared/src/lib.rs"
expect_reject_because "p1/optional-priv-dep-TABLE-form" "as OPTIONAL" "$here/p1-manifest-lint.sh" "$tmpA2"

# Fixture B — P2a reachability. The fixture carries a stub for EVERY crate in
# PRIVILEGED_CRATES, because the gate iterates all of them and fails CLOSED on a
# cargo-tree error. Both probes previously shipped a workspace with ONE
# privileged crate, so the first four iterations rejected with "did not match
# any packages" and the reachability grep -- the check the probes are named for,
# and #85's whole claim -- was never exercised. Deleting that grep from the gate
# left negative-control fully green; removing the linked crate from
# PRIVILEGED_CRATES did too.
source "$here/lib.sh"
p2_fixture() { # [<member>:<crate>]... — each <member> takes a normal dependency on <crate>
  local fixture members m edge dir kind
  fixture="$(mktemp -d -p "$NC_TMP")"
  members=''
  for m in "${PRIVILEGED_CRATES[@]}" maknae-loop maknae-agent maknaed maknae maknae-agentd maknae-egress maknae-proxy maknae-spifc; do
    case "$m" in maknaed|maknae|maknae-agentd|maknae-egress|maknae-proxy|maknae-spifc) dir="bins/$m"; kind=bin ;; *) dir="crates/$m"; kind=lib ;; esac
    mkdir -p "$fixture/$dir/src"
    {
      printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\n' "$m"
      for edge in "$@"; do
        if [ "${edge%%:*}" = "$m" ]; then
          printf '%s = { path = "../../crates/%s" }\n' "${edge#*:}" "${edge#*:}"
        fi
      done
    } > "$fixture/$dir/Cargo.toml"
    if [ "$kind" = bin ]; then
      echo 'fn main(){}' > "$fixture/$dir/src/main.rs"
    else
      echo 'pub const M: &str = "x";' > "$fixture/$dir/src/lib.rs"
    fi
    members="$members\"$dir\", "
  done
  printf '[workspace]\nresolver = "3"\nmembers = [%s]\n' "${members%, }" > "$fixture/Cargo.toml"
  echo "$fixture"
}
tmpB="$(p2_fixture maknae:maknae-kernel)"
expect_reject_because "p2/cli-links-privileged" \
  "privileged 'maknae-kernel' is reachable from 'maknae' (P2a)" \
  "$here/p2-invert-tree.sh" "$tmpB"

# Fixture B2 — #85: `maknae-authz-basic` is privileged; the untrusted client
# must never carry the decision engine.
tmpB2="$(p2_fixture maknae:maknae-authz-basic)"
expect_reject_because "p2/cli-links-authz-basic" \
  "privileged 'maknae-authz-basic' is reachable from 'maknae' (P2a)" \
  "$here/p2-invert-tree.sh" "$tmpB2"

# Fixture B3 — #629: the agent daemon is the second untrusted binary; a gate that
# checks `maknae` alone passes this fixture.
expect_reject_because "p2/agentd-links-privileged" \
  "privileged 'maknae-kernel' is reachable from 'maknae-agentd' (P2a)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-agentd:maknae-loop maknae-loop:maknae-kernel)"

# Fixture B4 — #629: the loop crates are untrusted, so the daemon, the kernel and
# every privileged crate must not reach them through a normal dependency.
expect_reject_because "p2/daemon-links-loop" \
  "untrusted loop crate 'maknae-loop' is reachable from 'maknaed' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknaed:maknae-loop)"
expect_reject_because "p2/egress-links-loop" \
  "untrusted loop crate 'maknae-loop' is reachable from 'maknae-egress' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-egress:maknae-loop)"
expect_reject_because "p2/loop-reachable-from-proxy" \
  "untrusted loop crate 'maknae-loop' is reachable from 'maknae-proxy' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-proxy:maknae-loop)"
expect_reject_because "p2/spifc-links-agent" \
  "untrusted loop crate 'maknae-agent' is reachable from 'maknae-spifc' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-spifc:maknae-agent)"
expect_reject_because "p2/kernel-links-agent" \
  "untrusted loop crate 'maknae-agent' is reachable from 'maknae-kernel' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-kernel:maknae-agent)"
expect_reject_because "p2/privileged-links-loop" \
  "untrusted loop crate 'maknae-loop' is reachable from 'maknae-authz-basic' (P2-loop)" \
  "$here/p2-invert-tree.sh" "$(p2_fixture maknae-authz-basic:maknae-loop)"

# ACCEPT: both untrusted binaries link the loop and nothing privileged. Without it,
# every rejection above stays green against a gate that refuses every fixture.
expect_accept "p2/clean-workspace-passes" "p2-invert-tree: ok" \
  "$here/p2-invert-tree.sh" \
  "$(p2_fixture maknae:maknae-loop maknae-agentd:maknae-loop maknae-loop:maknae-agent)"

# ---- isolation-contract-lint (#219): a PRESENT file is not a SCANNED file ----
# This gate had no probe at all before #219, because it resolved its root from
# the CWD and could not be pointed at a fixture. It checks the contract file
# EXISTS, then lints only table rows with exactly five columns -- so collapsing
# every row to four columns left the whole property x profile enforcement matrix
# unexamined and the gate reported `ok` at rc 0. Verified against the pre-change
# gate on the REAL contract.
ic_fixture() { # <table-row> — a tree holding a contract file with one table row
  local fixture; fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/packaging"
  { printf '# Isolation contract\n\n'
    printf '| Property | A | B | C | D |\n'
    printf '|---|---|---|---|---|\n'
    printf '%s\n' "$1"
  } > "$fixture/packaging/isolation-contract.md"
  echo "$fixture"
}
expect_accept "isolation-contract/populated-table-passes" "isolation-contract-lint: ok" \
  "$here/isolation-contract-lint.sh" "$(ic_fixture '| seccomp | ✓ | ✓ | deferred | ✓ |')"

expect_reject_because "isolation-contract/blank-cell-is-refused" \
  "is EMPTY" \
  "$here/isolation-contract-lint.sh" "$(ic_fixture '| seccomp | ✓ | ✓ |  | ✓ |')"

# The #219 case: the file is there, the table this gate reads is not.
expect_reject_because "isolation-contract/zero-rows-linted-is-refused" \
  "linted ZERO rows" \
  "$here/isolation-contract-lint.sh" "$(ic_fixture '| seccomp | ✓ | ✓ | ✓ |')"

fx_ic="$(ic_fixture '| runner | `maknae-tool-run.socket` ✓ | ✓ | deferred | ✓ |')"
mkdir -p "$fx_ic/packaging/launch"
: >"$fx_ic/packaging/launch/maknae-tool-run.socket"
expect_accept "isolation-contract/a-named-launch-unit-passes" "1 launch units and binaries named" \
  "$here/isolation-contract-lint.sh" "$fx_ic"
: >"$fx_ic/packaging/launch/maknae-tool-run-agent.service"
expect_reject_because "isolation-contract/an-unnamed-launch-unit-is-refused" \
  "ships maknae-tool-run-agent.service, and no property × profile row names it" \
  "$here/isolation-contract-lint.sh" "$fx_ic"
rm -f "$fx_ic/packaging/launch/maknae-tool-run-agent.service"
printf '%s\n' '# comment' 'maknae-tool-run /usr/libexec/maknae' >"$fx_ic/packaging/launch/packaged-binaries.txt"
expect_reject_because "isolation-contract/an-unnamed-launch-binary-is-refused" \
  "ships maknae-tool-run, and no property × profile row names it" \
  "$here/isolation-contract-lint.sh" "$fx_ic"

# REJECT: the contract is present but UNREADABLE. `done < "$f"` made bash print
# its own `Permission denied` and exit 1 with no FAIL line -- a mute failure,
# and unprobeable by `expect_reject` until the root override above made this
# gate fixturable at all. SKIPPED FOR root, which reads a 000 file regardless.
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [isolation-contract/unreadable-contract-is-refused] running as root; chmod 000 cannot make the read fail"
  skipped=$((skipped+1))
else
  fx_ic="$(ic_fixture '| seccomp | ✓ | ✓ | deferred | ✓ |')"
  chmod 000 "$fx_ic/packaging/isolation-contract.md"
  expect_reject_because "isolation-contract/unreadable-contract-is-refused" \
    "is not readable" \
    "$here/isolation-contract-lint.sh" "$fx_ic"
  chmod 644 "$fx_ic/packaging/isolation-contract.md"
fi

# ---- p1-manifest-lint (#219): a resolved manifest is not a scanned one -------
# (the gate's other probes are the two Fixture A cases far above)
#
# REJECT: a workspace that resolves to ZERO packages (#219). `p1-manifest-lint`
# looked like a constant-input gate but is not: `p1_check.py` iterates whatever
# `cargo metadata` discovers, so `members = []` gave zero iterations and `ok` at
# rc 0 -- a clean bill of health for a dependency graph nobody looked at. Found
# while writing the sweep's discover-vs-constant rule, which had mis-classified
# this gate.
tmpP0="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpP0/Cargo.toml"
expect_reject_because "p1-manifest/zero-packages-is-refused" \
  "resolved ZERO packages" \
  "$here/p1-manifest-lint.sh" "$tmpP0"

# REJECT: `cargo metadata` itself fails. Its stderr went to /dev/null and python
# then died on empty stdin with a JSONDecodeError traceback, so the gate exited 1
# printing no FAIL line -- mute, and unprobeable by `expect_reject`, which needs
# one. The diagnostic now quotes cargo.
tmpP1="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = ["nope"]\n' > "$tmpP1/Cargo.toml"
expect_reject_because "p1-manifest/metadata-failure-is-not-silent" \
  "cargo metadata failed" \
  "$here/p1-manifest-lint.sh" "$tmpP1"

# Fixture C — bare workspace build in a workflow → must trip build-invocation-lint.sh
tmpC="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC/.github/workflows"
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build --workspace --release\n' > "$tmpC/.github/workflows/bad.yml"
expect_reject "build-invocation/workspace-build" "$here/build-invocation-lint.sh" "$tmpC"

# Fixture C2 — MULTILINE (backslash-continued) workspace build → must also trip build-invocation-lint.
tmpC2="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC2/.github/workflows"
printf 'jobs:\n  b:\n    steps:\n      - run: |\n          cargo build \\\n            --workspace --release\n' > "$tmpC2/.github/workflows/bad.yml"
expect_reject "build-invocation/multiline-workspace-build" "$here/build-invocation-lint.sh" "$tmpC2"

# ACCEPT: a clean tree with a well-formed build must PASS, and must report what
# it scanned. Without this the rejections above stay green against a gate that
# refuses every fixture -- the hazard this file names for p2, and which a newly
# added FLOOR is exactly the kind of change that could introduce.
tmpC0="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC0/.github/workflows"
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build -p maknaed --release\n' > "$tmpC0/.github/workflows/good.yml"
expect_accept "build-invocation/clean-tree-passes" "build-invocation-lint: ok" \
  "$here/build-invocation-lint.sh" "$tmpC0"

# REJECT: ZERO scanned files (#219). An empty tree reported `ok` at rc 0 --
# nothing examined, nothing found, indistinguishable from a clean scan. This is
# the rc-0-with-no-matches case `find` reports as SUCCESS, which is why a floor
# is needed in addition to reading the status.
expect_reject_because "build-invocation/zero-files-scanned-is-refused" \
  "scanned ZERO files" \
  "$here/build-invocation-lint.sh" "$(mktemp -d -p "$NC_TMP")"

# REJECT: the scan itself errors (#219). A nonexistent root printed NOTHING at
# all -- find's message went to /dev/null and its exit status died inside a
# process substitution -- and reported `ok`.
expect_reject_because "build-invocation/scan-error-is-not-a-clean-tree" \
  "the file scan errored" \
  "$here/build-invocation-lint.sh" "$(mktemp -d -p "$NC_TMP")/nope"

# REJECT: a file `find` listed but `awk` could not read (#219). find needs
# permission on the DIRECTORY, not on the file, so an unreadable file was listed,
# awk failed with `can't open file`, the process substitution swallowed the
# status, the inner loop saw no lines, and a file carrying a REAL violation was
# scanned as clean at `ok` / rc 0. Verified against the pre-change gate.
#
# SKIPPED FOR root, which reads a 000 file regardless, so the branch would never
# fire and the probe would report NEG-FAIL for a property of the runner rather
# than of the gate.
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [build-invocation/unreadable-file-is-not-cleared] running as root; chmod 000 cannot make awk fail"
  skipped=$((skipped+1))
else
  tmpC3="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC3/.github/workflows"
  printf 'jobs:\n  b:\n    steps:\n      - run: cargo build --workspace --release\n' > "$tmpC3/.github/workflows/bad.yml"
  chmod 000 "$tmpC3/.github/workflows/bad.yml"
  expect_reject_because "build-invocation/unreadable-file-is-not-cleared" \
    "could not read" \
    "$here/build-invocation-lint.sh" "$tmpC3"
  chmod 644 "$tmpC3/.github/workflows/bad.yml"
fi

# REJECT: `cargo build` with NO `-p` at all -- the most likely violation of the
# "exactly one -p" rule, and the one that could not be probed before #219.
# Under `pipefail` the zero-match `grep -oE '-p'` failed the pipeline, the
# assignment failed, and `set -e` killed the script BEFORE the FAIL printed:
# rc 1 with nothing on stdout OR stderr. `expect_reject` requires a printed
# FAIL, so the gate's central assertion had no coverage for its commonest case.
tmpC4="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC4/.github/workflows"
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build --release\n' > "$tmpC4/.github/workflows/nop.yml"
expect_reject_because "build-invocation/zero-p-is-refused" \
  "exactly one -p (got 0)" \
  "$here/build-invocation-lint.sh" "$tmpC4"

# The `ci/gates` prune is this gate's one deliberate blind spot, and it was
# unprobed: nothing showed that a `cargo build --workspace` string UNDER
# `ci/gates/` is skipped rather than flagged, nor that the prune is scoped to
# `ci/gates` and not to `ci/` wholesale. Both halves, one fixture each.
tmpC5="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC5/.github/workflows" "$tmpC5/ci/gates"
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build -p maknaed --release\n' > "$tmpC5/.github/workflows/good.yml"
printf 'cargo build --workspace --release\n' > "$tmpC5/ci/gates/fixture-strings.sh"
expect_accept "build-invocation/ci-gates-is-pruned" "build-invocation-lint: ok" \
  "$here/build-invocation-lint.sh" "$tmpC5"

tmpC6="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpC6/.github/workflows" "$tmpC6/ci"
printf 'jobs:\n  b:\n    steps:\n      - run: cargo build -p maknaed --release\n' > "$tmpC6/.github/workflows/good.yml"
printf 'cargo build --workspace --release\n' > "$tmpC6/ci/other.sh"
expect_reject_because "build-invocation/prune-does-not-cover-all-of-ci" \
  "workspace/all build" \
  "$here/build-invocation-lint.sh" "$tmpC6"

# Fixture D — artifact INVENTORY witness (the reliable P2b half): an untrusted binary that links a privileged
# crate must be caught by p2-artifact-witness via the cargo-auditable inventory. CI-gated: the
# inventory needs cargo-auditable + rust-audit-info; skipped locally (matches the witness itself).
if command -v rust-audit-info >/dev/null 2>&1 && cargo auditable --version >/dev/null 2>&1; then
  aw_fixture() { # <untrusted-bin-that-links-the-kernel>
    local fx b
    fx="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$fx/crates/maknae-kernel/src"
    printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-kernel", "bins/maknae", "bins/maknae-agentd"]\n' \
      > "$fx/Cargo.toml"
    printf '[package]\nname = "maknae-kernel"\nversion = "0.0.0"\nedition = "2021"\n' \
      > "$fx/crates/maknae-kernel/Cargo.toml"
    echo 'pub const M: &str = "x";' > "$fx/crates/maknae-kernel/src/lib.rs"
    for b in maknae maknae-agentd; do
      mkdir -p "$fx/bins/$b/src"
      {
        printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n' "$b"
        printf '[[bin]]\nname = "%s"\npath = "src/main.rs"\n[dependencies]\n' "$b"
        if [ "$b" = "$1" ]; then
          printf 'maknae-kernel = { path = "../../crates/maknae-kernel" }\n'
        fi
      } > "$fx/bins/$b/Cargo.toml"
      if [ "$b" = "$1" ]; then
        echo 'fn main(){ println!("{}", maknae_kernel::M); }' > "$fx/bins/$b/src/main.rs"
      else
        echo 'fn main(){}' > "$fx/bins/$b/src/main.rs"
      fi
    done
    echo "$fx"
  }
  expect_reject_because "p2/artifact-inventory-witness" "maknae's inventory lists privileged 'maknae-kernel'" \
    "$here/p2-artifact-witness.sh" "$(aw_fixture maknae)"
  expect_reject_because "p2/agentd-artifact-inventory-witness" \
    "maknae-agentd's inventory lists privileged 'maknae-kernel'" \
    "$here/p2-artifact-witness.sh" "$(aw_fixture maknae-agentd)"
else
  echo "neg-skip: [p2/artifact-inventory-witness] deferred to CI (needs cargo-auditable + rust-audit-info)"
  skipped=$((skipped+1))
fi

# --- Fixture E: coverage-tiers gate (ADR-0016) — unclassified file must FAIL.
# Injection contract (both required vars + --injection; env-prefixed argv is
# the pinned shape for this, the first env-prefixed fixture in this file).
tmpE="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpE/crates/x/src"
printf 'pub fn a() -> u32 { 1 }\n' > "$tmpE/crates/x/src/core.rs"
printf 'crates/x/src/core.rs\ncrates/x/src/rogue.rs\n' > "$tmpE/files.list"
cat > "$tmpE/cov.json" <<EOF
{"type":"llvm.coverage.json.export","version":"3.0.1","data":[{"functions":[
 {"filenames":["$tmpE/crates/x/src/core.rs"],"regions":[[1,1,1,20,5,0,0,0]]}],"files":[]}]}
EOF
cat > "$tmpE/coverage-tiers.toml" <<'EOF'
[universe]
exclude = []
[t1]
floor_production_region = 95
files = ["crates/x/src/core.rs"]
mutants_crates = []
[t2]
floor_production_region = 90
files = []
[project]
ratchet_floor = 0
ratchet_cohort = []
[project.ratchet_provenance]
value = 0.0
date = "2026-08-04"
lane = "fixture"
command = "fixture"
EOF
expect_reject "coverage-tiers/unclassified-file" \
  env COVERAGE_TIERS_JSON="$tmpE/cov.json" COVERAGE_TIERS_FILELIST="$tmpE/files.list" \
      "$here/coverage-tiers.sh" --root "$tmpE" --injection

tmpF="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF/ci/gates" "$tmpF/crates/x/src"
cp "$here/std-fs-drift.sh" "$tmpF/ci/gates/"
: > "$tmpF/ci/gates/std-fs-allowlist.txt"
printf 'pub fn bad(p: &std::path::Path) { let _ = std::fs::read(p); }\n' > "$tmpF/crates/x/src/lib.rs"
git -C "$tmpF" init -q
git -C "$tmpF" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
expect_reject "std-fs-drift/production-call" "$tmpF/ci/gates/std-fs-drift.sh" "$tmpF"

std_fs_reject() {
  local label="$1" source="$2" fixture
  fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/crates/x/src"
  cp "$here/std-fs-drift.sh" "$fixture/ci/gates/"
  : > "$fixture/ci/gates/std-fs-allowlist.txt"
  printf '%b' "$source" > "$fixture/crates/x/src/lib.rs"
  git -C "$fixture" init -q
  git -C "$fixture" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
  expect_reject "std-fs-drift/$label" "$fixture/ci/gates/std-fs-drift.sh" "$fixture"
}

# Literal-source variants: the fixture text is read verbatim from stdin (heredoc), so char
# literals and backslash escapes survive without printf %b or shell-quoting mangling.
std_fs_reject_literal() { # <label> — fixture source on stdin
  local label="$1" fixture
  fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/crates/x/src"
  cp "$here/std-fs-drift.sh" "$fixture/ci/gates/"
  : > "$fixture/ci/gates/std-fs-allowlist.txt"
  cat > "$fixture/crates/x/src/lib.rs"
  git -C "$fixture" init -q
  git -C "$fixture" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
  expect_reject "std-fs-drift/$label" "$fixture/ci/gates/std-fs-drift.sh" "$fixture"
}

std_fs_accept_literal() { # <label> — fixture source on stdin; gate must stay green
  local label="$1" fixture
  fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/crates/x/src"
  cp "$here/std-fs-drift.sh" "$fixture/ci/gates/"
  : > "$fixture/ci/gates/std-fs-allowlist.txt"
  cat > "$fixture/crates/x/src/lib.rs"
  git -C "$fixture" init -q
  git -C "$fixture" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
  total=$((total+1))
  if "$fixture/ci/gates/std-fs-drift.sh" "$fixture" >/dev/null 2>&1; then
    echo "neg-ok: [std-fs-drift/$label] clean fixture permitted"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [std-fs-drift/$label] clean fixture was rejected"
  fi
}

std_fs_reject "grouped-import" 'use std::{fs};\npub fn bad() { let _ = fs::copy("a", "b"); }\n'
std_fs_reject "unlisted-operation" 'pub fn bad() { let _ = std::fs::copy("a", "b"); }\n'
std_fs_reject "whitespace-qualified" 'pub fn bad() { let _ = std :: fs :: read("a"); }\n'
std_fs_reject "production-after-test" '#[cfg(test)]\nmod tests {}\npub fn bad() { let _ = std::fs::read("a"); }\n'
std_fs_reject "async-production-after-test" '#[cfg(test)]\nmod tests {}\npub async fn bad() { let _ = std::fs::read("a"); }\n'
std_fs_reject "std-module-alias" 'use std as platform;\npub fn bad() { let _ = platform::fs::read("a"); }\n'
std_fs_reject "absolute-std-module-alias" 'use ::std as platform;\npub fn bad() { let _ = platform::fs::read("a"); }\n'
std_fs_reject "absolute-fs-module-alias" 'use ::std::fs as disk;\npub fn bad() { let _ = disk::read("a"); }\n'
std_fs_reject "grouped-std-self-alias" 'use std::{self as platform};\npub fn bad() { let _ = platform::fs::read("a"); }\n'
std_fs_reject "unqualified-import" 'use std::fs::read;\npub fn bad() { let _ = read("a"); }\n'
std_fs_reject "commented-crate-test-attribute" '// #![cfg(test)]\npub fn bad() { let _ = std::fs::read("a"); }\n'
std_fs_reject "string-crate-test-attribute" 'const S: &str = "#![cfg(test)]";\npub fn bad() { let _ = std::fs::read("a"); }\n'

# Issue #130 — a glob import of std makes `fs::` resolvable with no `std::fs` token anywhere.
std_fs_reject "glob-import" 'use std::*;\npub fn bad(p: &path::Path) { let _ = fs::read(p); }\n'
std_fs_reject "absolute-glob-import" 'use ::std::*;\npub fn bad(p: &path::Path) { let _ = fs::read(p); }\n'
std_fs_reject "grouped-glob-import" 'use std::{path, *};\npub fn bad(p: &path::Path) { let _ = fs::read(p); }\n'
std_fs_reject "grouped-only-glob-import" 'use std::{*};\npub fn bad(p: &path::Path) { let _ = fs::read(p); }\n'
std_fs_reject "fs-glob-import" 'use std::fs::*;\npub fn bad(p: &std::path::Path) { let _ = read(p); }\n'

# Issue #131 — an escaped char literal must not desync the lexer into string state and mask
# the production std::fs call that follows it.
std_fs_reject_literal "char-escape-double-quote" <<'FIXTURE'
pub fn q() -> char { '\"' }
pub fn bad(p: &std::path::Path) { let _ = std::fs::read(p); }
FIXTURE

std_fs_reject_literal "char-escape-single-quote" <<'FIXTURE'
pub fn q() -> char { '\'' }
pub fn bad(p: &std::path::Path) { let _ = std::fs::read(p); }
FIXTURE

std_fs_reject_literal "char-escape-backslash" <<'FIXTURE'
pub fn q() -> char { '\\' }
pub fn bad(p: &std::path::Path) { let _ = std::fs::read(p); }
FIXTURE

# Positive control for the same lexer: lifetimes must never be mistaken for char literals, and a
# plain 3-byte char literal must still mask, so a cfg(test)-only std::fs call stays permitted.
std_fs_accept_literal "lifetimes-and-char-literals" <<'FIXTURE'
pub struct Holder<'a> { pub name: &'a str }
impl<'a> Holder<'a> {
    pub fn name(&self) -> &'a str { self.name }
}
pub fn sep() -> char { 'x' }
pub fn anon(h: &Holder<'_>) -> usize { h.name.len() }
#[cfg(test)]
mod tests {
    fn fixture(p: &std::path::Path) { let _ = std::fs::read(p); }
}
FIXTURE

# Issue #132 — the requirement-free-read inventory. The field-name arms (`owner: None`,
# `mode_mask: None`) only ever saw the STRUCT-LITERAL spelling, so a requirement passed
# positionally or through a variable slipped past — `read_secure_required(path, None,
# Some(0o007))` was the live example. maknae-io now names those requirements
# (`AnchorRequired::OS_DAC`, `DescendantRequired::OS_DAC`, `TargetRequired::OS_DAC_REGULAR`)
# and the gate inventories the IDENTIFIER, so an unlisted requirement-free read is caught
# whichever spelling it uses. Both spellings get a control; neither may go quiet.
std_fs_reject "requirement-anchor-identifier" 'pub fn bad() -> R { open(AnchorRequired::OS_DAC) }\n'
std_fs_reject "requirement-descendant-identifier" 'pub fn bad() -> R { scan(maknae_io::DescendantRequired::OS_DAC) }\n'
std_fs_reject "requirement-target-identifier" 'pub fn bad() -> R { read(maknae_io::TargetRequired::OS_DAC_REGULAR) }\n'
std_fs_reject "requirement-struct-literal-owner" 'pub fn bad() -> R { read(T { owner: None, mode_mask: Some(0o007) }) }\n'
std_fs_reject "requirement-struct-literal-mode" 'pub fn bad() -> R { read(T { owner: Some(0), mode_mask: None }) }\n'

# Positive control for the identifier arm: `\b` must not fire on an unrelated identifier
# that merely CONTAINS the token, or every rename becomes an allowlist event.
std_fs_accept_literal "requirement-identifier-substring" <<'FIXTURE'
pub const OS_DAC_UNRELATED_SUFFIX: u32 = 1;
pub fn fine() -> u32 { NOT_OS_DAC + OS_DAC_UNRELATED_SUFFIX }
FIXTURE

tmpF_alias="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF_alias/ci/gates" "$tmpF_alias/crates/x/src"
cp "$here/std-fs-drift.sh" "$tmpF_alias/ci/gates/"
: > "$tmpF_alias/ci/gates/std-fs-allowlist.txt"
printf 'use std::fs as disk;\npub fn bad(p: &std::path::Path) { let _ = disk::read(p); }\n' > "$tmpF_alias/crates/x/src/lib.rs"
git -C "$tmpF_alias" init -q
git -C "$tmpF_alias" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
expect_reject "std-fs-drift/module-alias" "$tmpF_alias/ci/gates/std-fs-drift.sh" "$tmpF_alias"

tmpF_stale="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF_stale/ci/gates" "$tmpF_stale/crates/x/src"
cp "$here/std-fs-drift.sh" "$tmpF_stale/ci/gates/"
printf 'crates/x/src/lib.rs:1|use std::fs::File;\n' > "$tmpF_stale/ci/gates/std-fs-allowlist.txt"
printf 'pub fn clean() {}\n' > "$tmpF_stale/crates/x/src/lib.rs"
git -C "$tmpF_stale" init -q
git -C "$tmpF_stale" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
expect_reject "std-fs-drift/stale-exemption" "$tmpF_stale/ci/gates/std-fs-drift.sh" "$tmpF_stale"

tmpF2="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF2/ci/gates" "$tmpF2/crates/x/src"
cp "$here/std-fs-drift.sh" "$tmpF2/ci/gates/"
: > "$tmpF2/ci/gates/std-fs-allowlist.txt"
printf '#[cfg(test)]\nmod tests { fn fixture(p: &std::path::Path) { let _ = std::fs::read(p); } }\n' > "$tmpF2/crates/x/src/lib.rs"
git -C "$tmpF2" init -q
git -C "$tmpF2" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/lib.rs
if ! "$tmpF2/ci/gates/std-fs-drift.sh" "$tmpF2" >/dev/null; then
  echo "NEG-FAIL: [std-fs-drift/test-only] test fixture was rejected"
  exit 1
fi
echo "neg-ok: [std-fs-drift/test-only] test fixture permitted"

tmpF3="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF3/ci/gates" "$tmpF3/crates/x/src/tests"
cp "$here/std-fs-drift.sh" "$tmpF3/ci/gates/"
: > "$tmpF3/ci/gates/std-fs-allowlist.txt"
printf 'pub fn bad() { let _ = std::fs::read("a"); }\n' > "$tmpF3/crates/x/src/tests/bad.rs"
git -C "$tmpF3" init -q
git -C "$tmpF3" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/tests/bad.rs
expect_reject "std-fs-drift/src-tests-production" "$tmpF3/ci/gates/std-fs-drift.sh" "$tmpF3"

tmpF4="$(mktemp -d -p "$NC_TMP")"
mkdir -p "$tmpF4/ci/gates" "$tmpF4/crates/x/src"
cp "$here/std-fs-drift.sh" "$tmpF4/ci/gates/"
: > "$tmpF4/ci/gates/std-fs-allowlist.txt"
printf 'pub fn fixture() { let _ = std::fs::read("a"); }\n' > "$tmpF4/crates/x/src/transport_tests.rs"
git -C "$tmpF4" init -q
git -C "$tmpF4" add ci/gates/std-fs-drift.sh ci/gates/std-fs-allowlist.txt crates/x/src/transport_tests.rs
expect_reject "std-fs-drift/external-test-lost-cfg" "$tmpF4/ci/gates/std-fs-drift.sh" "$tmpF4"

# --- Fixture G: feature-resolution-pin (#77, #609) — a production binary whose
# NORMAL dependency enables a test-only feature must be rejected: maknae-config's
# hermetic-test-seam, maknae-vault's or maknae-crypto's test-support. Synthetic
# path-deps-only workspace (the pin needs a full cargo resolve, unlike p1's
# --no-deps metadata). frp_fixture <bin> <crate> <feature> enables <crate>/<feature>
# in <bin>'s normal dependency; an empty <bin> builds the clean control.
frp_fixture() {
  local root bin crate
  root="$(mktemp -d -p "$NC_TMP")"
  cat > "$root/Cargo.toml" <<'EOF_G'
[workspace]
resolver = "3"
members = ["crates/maknae-config", "crates/maknae-vault", "crates/maknae-crypto", "crates/maknae-loop", "crates/maknae-audit-append", "crates/maknae-io", "crates/maknae-kernel", "crates/maknae-launch-gate", "bins/maknaed", "bins/maknae", "bins/maknae-agentd", "bins/maknae-egress", "bins/maknae-proxy", "bins/maknae-spifc", "bins/maknae-launch", "bins/maknae-tool-run"]
EOF_G
  for crate in maknae-config maknae-vault maknae-crypto maknae-loop maknae-audit-append maknae-io maknae-kernel maknae-launch-gate; do
    mkdir -p "$root/crates/$crate/src"
    echo '' > "$root/crates/$crate/src/lib.rs"
    cat > "$root/crates/$crate/Cargo.toml" <<EOF_G
[package]
name = "$crate"
version = "0.0.0"
edition = "2021"
[features]
hermetic-test-seam = []
test-support = []
EOF_G
  done
  for bin in maknaed maknae maknae-agentd maknae-egress maknae-proxy maknae-spifc maknae-launch maknae-tool-run; do
    mkdir -p "$root/bins/$bin/src"
    echo 'fn main() {}' > "$root/bins/$bin/src/main.rs"
    {
      printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\n' "$bin"
      for crate in maknae-config maknae-vault maknae-crypto maknae-loop maknae-audit-append maknae-io maknae-kernel maknae-launch-gate; do
        if [ "$bin" = "$1" ] && [ "$crate" = "$2" ]; then
          printf '%s = { path = "../../crates/%s", features = ["%s"] }\n' "$crate" "$crate" "$3"
        else
          printf '%s = { path = "../../crates/%s" }\n' "$crate" "$crate"
        fi
      done
    } > "$root/bins/$bin/Cargo.toml"
  done
  echo "$root"
}
expect_reject_because "feature-resolution-pin/normal-dep-enables-seam" "enables hermetic-test-seam" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknaed maknae-config hermetic-test-seam)"
expect_reject_because "feature-resolution-pin/normal-dep-enables-vault-test-support" "enables maknae-vault/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknaed maknae-vault test-support)"
expect_reject_because "feature-resolution-pin/tool-run-enables-seam" "maknae-tool-run's normal resolution enables hermetic-test-seam" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-tool-run maknae-config hermetic-test-seam)"
expect_reject_because "feature-resolution-pin/egress-enables-crypto-test-support" "enables maknae-crypto/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-egress maknae-crypto test-support)"
expect_reject_because "feature-resolution-pin/agentd-enables-loop-test-support" "maknae-agentd's normal resolution enables maknae-loop/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-agentd maknae-loop test-support)"
expect_reject_because "feature-resolution-pin/agentd-enables-audit-append-test-support" "maknae-agentd's normal resolution enables maknae-audit-append/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-agentd maknae-audit-append test-support)"
expect_reject_because "feature-resolution-pin/agentd-enables-vault-test-support" "maknae-agentd's normal resolution enables maknae-vault/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-agentd maknae-vault test-support)"
expect_reject_because "feature-resolution-pin/proxy-enables-config-seam" "maknae-proxy's normal resolution enables hermetic-test-seam" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-proxy maknae-config hermetic-test-seam)"
expect_reject_because "feature-resolution-pin/normal-dep-enables-io-test-support" "enables maknae-io/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-launch maknae-io test-support)"
expect_reject_because "feature-resolution-pin/normal-dep-enables-kernel-test-support" "enables maknae-kernel/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknaed maknae-kernel test-support)"
expect_reject_because "feature-resolution-pin/normal-dep-enables-kernel-seam" "enables hermetic-test-seam" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknaed maknae-kernel hermetic-test-seam)"
expect_reject_because "feature-resolution-pin/normal-dep-enables-launch-gate-test-support" "enables maknae-launch-gate/test-support" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture maknae-launch maknae-launch-gate test-support)"
expect_accept "feature-resolution-pin/clean" "feature-resolution-pin: ok" \
  "$here/feature-resolution-pin.sh" "$(frp_fixture "" "" "")"


# ---- verb-vocabulary-drift (#67): the action vocabulary vs its manifest ----
# Durable fixtures, not a one-off manual proof: a gate is only trusted once it
# has been OBSERVED failing, and that observation must be re-run on every PR.
VOCAB_DEFAULT='pub(crate) const ACTION_VOCABULARY: [&str; 1] = ["admin.status"];'
VOCAB_ROW='action-vocab	admin.status	subject-limitable	a `subjects:` actions list may limit it; it never grants'
CHANNEL_DEFAULT='pub const CHANNEL_ACTIONS: &[&str] = &["net.connect", "launch.report"];'
CHANNEL_ROW="channel-action	net.connect	grant-action	decided on its own channel, never for a Verb; permitted only on the role's grant of the action the proxy grant was minted for
channel-action	launch.report	launch-grant	decided on its own channel, never for a Verb; permitted only on the role's tool.invoke grant, for a report bound to a launch the kernel signed"
# Every fixture carries this vocabulary line and its row together (#608), and the channel
# line and its row (#566).
vocab_fixture() { # <manifest-body> — builds a minimal repo the gate can read
  local fixture
  fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/crates/maknae-kernel/src" \
           "$fixture/crates/maknae-config/src" "$fixture/crates/maknae-authz-basic/src"
  cp "$here/verb-vocabulary-drift.sh" "$fixture/ci/gates/"
  # Unquoted heredoc (#172): the body is `$`-free Rust, and `$3` is an optional
  # extra `verb_to_action` arm (default empty) for probes that carry a term.
  cat > "$fixture/crates/maknae-kernel/src/handler.rs" <<FIX
pub const KERNEL_ACTIONS: [&str; 1] = ["kernel.contain"];
${6-$CHANNEL_DEFAULT}
pub fn verb_to_action(verb: &Verb) -> &'static str {
    match verb {
        Verb::Ping => "liveness.ping",
        Verb::AdminStatus => "admin.status",
${3:-}
    }
}
FIX
  cat > "$fixture/crates/maknae-config/src/authz.rs" <<'FIX'
fn parse_pattern(spec: &str) -> Result<Pattern, AuthzError> {
    match capability {
        "Read" => Ok(Pattern::Read(g)),
        _ => Err(bad()),
    }
}
FIX
  # The spelling here must MATCH production exactly -- `pub(crate)`, one line --
  # or the control exercises a different anchor than the one that ships.
  # $2 overrides the grantable constant, for the subset control below.
  # $5 overrides the vocabulary line; set and empty means no line at all.
  printf '%s\n%s\n' "${2:-pub(crate) const GRANTABLE_ACTIONS: [&str; 12] = [\"admin.status\", \"admin.config.show\", \"admin.subject.list\", \"admin.baseline.show\", \"admin.baseline.accept\", \"admin.contain\", \"admin.release\", \"session.prompt\", \"session.new\", \"session.close\", \"session.list\", \"session.delete\"];}" \
    "${5-$VOCAB_DEFAULT}" > "$fixture/crates/maknae-authz-basic/src/decide.rs"
  {
    printf '%s' "$1"
    case "$1" in '' | *$'\n') ;; *) printf '\n' ;; esac
    printf '%s\n' "$VOCAB_ROW"
    printf '%s\n' "$CHANNEL_ROW"
  } > "$fixture/ci/gates/verb-manifest.txt"
  # $4 is the shipped authz.yaml (#490); the default grants nothing.
  mkdir -p "$fixture/packaging/common"
  printf '%s' "${4:-schema_version: 1
}" > "$fixture/packaging/common/authz.yaml"
  echo "$fixture"
}

# REJECT: admin.status exists in the code but has no recorded disposition.
fx="$(vocab_fixture 'action	liveness.ping	granted	shipped
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only capability
grantable	admin.status	grantable-not-granted	per-role via roles:
grantable	admin.config.show	grantable-not-granted	per-role via roles:
grantable	admin.subject.list	grantable-not-granted	per-role via roles:
')"
expect_reject_because "verb-vocabulary-drift/term-with-no-disposition" \
  "+action	admin.status" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT: a stale manifest entry for a term the code no longer has.
fx="$(vocab_fixture 'action	liveness.ping	granted	shipped
action	admin.status	not-granted	enumerated
action	admin.retired	not-granted	STALE — no such term
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only capability
grantable	admin.status	grantable-not-granted	per-role via roles:
grantable	admin.config.show	grantable-not-granted	per-role via roles:
grantable	admin.subject.list	grantable-not-granted	per-role via roles:
')"
expect_reject_because "verb-vocabulary-drift/stale-manifest-entry" \
  "-action	admin.retired" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT: a grammar capability with no recorded disposition — R7 covers BOTH
# closed vocabularies, so a capability added to the grammar must be inventoried.
fx="$(vocab_fixture 'action	liveness.ping	granted	shipped
action	admin.status	not-granted	enumerated
kernel-action	kernel.contain	not-granted	no Verb variant
grantable	admin.status	grantable-not-granted	per-role via roles:
grantable	admin.config.show	grantable-not-granted	per-role via roles:
grantable	admin.subject.list	grantable-not-granted	per-role via roles:
')"
expect_reject_because "verb-vocabulary-drift/capability-with-no-disposition" \
  "+capability	Read" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT: a GRANTABLE term with no recorded disposition (#162). The grantable
# list is a fourth closed vocabulary — a term an operator can write into
# `roles:` must carry a decision like any other.
fx="$(vocab_fixture 'action	liveness.ping	granted	shipped
action	admin.status	not-granted	enumerated
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only capability
grantable	admin.status	grantable-not-granted	per-role via roles:
' 'pub(crate) const GRANTABLE_ACTIONS: [&str; 2] = ["admin.status", "admin.config.show"];')"
expect_reject_because "verb-vocabulary-drift/grantable-with-no-disposition" \
  "+grantable	admin.config.show" "$fx/ci/gates/verb-vocabulary-drift.sh"

# ACCEPT: the clean fixture passes, and reports the full count. Without this
# every control above would still report neg-ok against a gate that rejects
# EVERYTHING — including a correct repo. The count is asserted with its
# leading ": " and trailing " terms," because a bare `7 terms` also matches
# `17 terms`.
# The grantable set is narrowed to the fixture's OWN action vocabulary. The
# shared handler.rs heredoc defines two actions, so admin.status is the only
# grantable term that has an action behind it -- and the subset rule added for
# #162 means a fixture claiming the other two is not clean. It caught this
# fixture the moment it was written, which is the control working.
# Rationales carry the #181 clause vocabulary: the clause check runs LAST in
# the gate, so a CLEAN fixture must satisfy it (the five reject fixtures above
# keep short rationales because the inventory/subset checks fire first).
CLEAN_VOCAB='action	liveness.ping	granted	shipped; the fixture liveness term
action	admin.status	not-granted	unbuilt — answers Unauthorized like every refusal
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only grammar capability
grantable	admin.status	grantable-not-granted	operator MAY grant per-role via `roles:`
'
fx="$(vocab_fixture "$CLEAN_VOCAB" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_accept "verb-vocabulary-drift/clean-fixture-passes" ": 8 terms," "$fx/ci/gates/verb-vocabulary-drift.sh"
# #165 test 18: a kernel-action row with no constant behind it.
fx="$(vocab_fixture "${CLEAN_VOCAB}kernel-action	kernel.retired	not-granted	no Verb variant
" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_reject_because "verb-vocabulary-drift/stale-kernel-action" "-kernel-action	kernel.retired" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT (#172): the code says session.prompt is grantable (a real action, decided, dispatched);
# the manifest carries its action row but no grantable row. Every row carries its clause, so
# the ONLY inconsistency is the missing row and the gate fires for that reason and no other.
PROMPT_ACTION_ROW='action	session.prompt	not-granted-but-grantable	Ungranted by default; operator MAY grant per-role; the fixture egress term'
PROMPT_GRANTABLE_ROW='grantable	session.prompt	grantable-not-granted	operator MAY grant per-role via `roles:`'
PROMPT_CONST='pub(crate) const GRANTABLE_ACTIONS: [&str; 2] = ["admin.status", "session.prompt"];'
PROMPT_ARM='        Verb::SessionPrompt { .. } => "session.prompt",'
fx="$(vocab_fixture "${CLEAN_VOCAB}${PROMPT_ACTION_ROW}
" "$PROMPT_CONST" "$PROMPT_ARM")"
expect_reject_because "verb-vocabulary-drift/grantable-term-with-no-grantable-row" \
  "+grantable	session.prompt" "$fx/ci/gates/verb-vocabulary-drift.sh"

# ACCEPT (#172, the reversing control): the same fixture WITH the grantable row passes.
fx="$(vocab_fixture "${CLEAN_VOCAB}${PROMPT_ACTION_ROW}
${PROMPT_GRANTABLE_ROW}
" "$PROMPT_CONST" "$PROMPT_ARM")"
expect_accept "verb-vocabulary-drift/prompt-rows-consistent" ": 10 terms," "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT (#181, durable): a row whose disposition and rationale DISAGREE — the
# rationale lacks its (kind, disposition) clause. The one-time capture of the
# real 51-row defect is evidence in the PR; THIS fixture is the control that
# re-runs on every PR (the repo's own negative-control discipline: a one-off
# observation is not a control).
fx="$(vocab_fixture "$(printf '%s' "$CLEAN_VOCAB" | sed 's/unbuilt — answers Unauthorized like every refusal/enumerated, decided/')" \
  'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_reject_because "verb-vocabulary-drift/rationale-lacks-its-clause" \
  "rationale lacks its clause" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT (#181, durable): a THREE-field row. Before the arity check, a row
# with no disposition and no rationale passed green — `cut -f1,2` never read
# fields 3-4 — so the arity assertion is new coverage with its own control.
fx="$(vocab_fixture "$(printf '%s' "$CLEAN_VOCAB" | sed 's/^action	admin.status	not-granted	.*$/action	admin.status	not-granted/')" \
  'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_reject_because "verb-vocabulary-drift/three-field-row" \
  "without exactly four non-empty fields" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT (#181, durable): a FIVE-field row — a TAB inside a rationale. This is
# the arity check's UNIQUE coverage: a three-field row is also caught by the
# clause check (index("", clause)==0), so with the arity block deleted the
# three-field probe merely rejects for the wrong reason — but a tab-bearing
# rationale sails through everything else (observed: the arity-deleted gate
# ACCEPTS it at EXIT=0). The clause table's parsing assumes exactly four
# fields; this is the probe that makes that assumption enforced.
fx="$(vocab_fixture "$(printf '%s' "$CLEAN_VOCAB" | sed 's/^\(action	admin.status	not-granted	.*\)$/\1	extra-field/')" \
  'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_reject_because "verb-vocabulary-drift/five-field-row" \
  "without exactly four non-empty fields" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT (#181, durable): an INVENTED disposition. The clause table fails
# closed — a (kind, disposition) pair outside the six-pair table must never
# pass by falling off it.
fx="$(vocab_fixture "$(printf '%s' "$CLEAN_VOCAB" | sed 's/^action	admin.status	not-granted	.*$/action	admin.status	pending	someone will decide later/')" \
  'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];')"
expect_reject_because "verb-vocabulary-drift/invented-disposition" \
  "unrecognized (kind, disposition)" "$fx/ci/gates/verb-vocabulary-drift.sh"

# REJECT: a grantable term with no matching `action` term (#162). Manifest
# exactness alone does NOT catch this -- both kinds carry their own rows and
# agree with the code. The failure it prevents: an operator writes a grant that
# parses, validates and boots, for an action no request will ever carry.
fx="$(vocab_fixture 'action	liveness.ping	granted	shipped
action	admin.status	not-granted	enumerated
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only capability
grantable	admin.status	grantable-not-granted	per-role via roles:
grantable	session.ghost	grantable-not-granted	NO action term behind it
' 'pub(crate) const GRANTABLE_ACTIONS: [&str; 2] = ["admin.status", "session.ghost"];')"
expect_reject_because "verb-vocabulary-drift/grantable-not-a-real-action" \
  "no matching action term" "$fx/ci/gates/verb-vocabulary-drift.sh"


# #608: the action vocabulary is a fifth inventory. A vocabulary term with no
# manifest row rejects; the same fixture with the row accepts; no vocabulary
# line at all rejects on the floor, not on the inventory diff.
FS_VOCAB='pub(crate) const ACTION_VOCABULARY: [&str; 2] = ["admin.status", "fs.read"];'
FS_VOCAB_ROW='action-vocab	fs.read	subject-limitable	a `subjects:` actions list may limit it; it never grants'
fx="$(vocab_fixture "$CLEAN_VOCAB" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];' "" "" "$FS_VOCAB")"
expect_reject_because "verb-vocabulary-drift/vocabulary-term-with-no-row" \
  "+action-vocab	fs.read" "$fx/ci/gates/verb-vocabulary-drift.sh"
fx="$(vocab_fixture "${CLEAN_VOCAB}${FS_VOCAB_ROW}
" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];' "" "" "$FS_VOCAB")"
expect_accept "verb-vocabulary-drift/vocabulary-rows-consistent" ": 9 terms," "$fx/ci/gates/verb-vocabulary-drift.sh"
fx="$(vocab_fixture "$CLEAN_VOCAB" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];' "" "" "")"
expect_reject_because "verb-vocabulary-drift/no-vocabulary-line" \
  "no ACTION_VOCABULARY terms read" "$fx/ci/gates/verb-vocabulary-drift.sh"

# #566: the channel actions are a sixth inventory. A second channel action with no row rejects;
# the clean fixture (the channel actions and their rows) accepts above; no line at all rejects on
# the floor.
fx="$(vocab_fixture "$CLEAN_VOCAB" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];' "" "" "$VOCAB_DEFAULT" 'pub const CHANNEL_ACTIONS: &[&str] = &["net.connect", "launch.report", "net.listen"];')"
expect_reject_because "verb-vocabulary-drift/channel-action-with-no-row" \
  "+channel-action	net.listen" "$fx/ci/gates/verb-vocabulary-drift.sh"
fx="$(vocab_fixture "$CLEAN_VOCAB" 'pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];' "" "" "$VOCAB_DEFAULT" "")"
expect_reject_because "verb-vocabulary-drift/no-channel-actions-line" \
  "no CHANNEL_ACTIONS terms read" "$fx/ci/gates/verb-vocabulary-drift.sh"

# The shipped grants (#490): the terms the shipped authz.yaml grants must be the
# manifest's shipped-file dispositions exactly, and only under roles.admin.allow.
SHIPPED_VOCAB='action	liveness.ping	granted	shipped; the fixture liveness term
action	admin.status	granted-in-shipped-file	granted to admin by the shipped authz.yaml; an install'\''s own authz.yaml decides
kernel-action	kernel.contain	not-granted	no Verb variant
capability	Read	granted	the only grammar capability
grantable	admin.status	grantable-shipped-granted	operator MAY grant per-role via `roles:`; the shipped authz.yaml grants it to admin
'
SHIPPED_CONST='pub(crate) const GRANTABLE_ACTIONS: [&str; 1] = ["admin.status"];'
SHIPPED_FILE='schema_version: 1
# the grants
roles:
  admin:
    allow:
      - "admin.status"
'
fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "$SHIPPED_FILE")"
expect_accept "verb-vocab/shipped-grants-match" ": 8 terms, manifest exact, 1 shipped grants" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "${SHIPPED_FILE}      - \"admin.config.show\"
")"
expect_reject_because "verb-vocab/shipped-grant-without-disposition" \
  "shipped-file dispositions disagree" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "$SHIPPED_FILE")"
rm "$fx/packaging/common/authz.yaml"
expect_reject_because "verb-vocab/shipped-file-missing" \
  "missing packaging/common/authz.yaml" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "${SHIPPED_FILE}  user:
    allow:
      - \"session.prompt\"
")"
expect_reject_because "verb-vocab/shipped-grant-to-another-role" \
  "may grant only roles.admin.allow" "$fx/ci/gates/verb-vocabulary-drift.sh"

# #609: roles.user.allow may carry exactly the terms whose grantable row has the
# admin-and-user disposition, and such a term is granted to both roles.
USER_VOCAB="${SHIPPED_VOCAB}action	session.task	granted-in-shipped-file	granted to admin by the shipped authz.yaml; an install's own authz.yaml decides
grantable	session.task	grantable-shipped-granted-admin-and-user	operator MAY grant per-role via roles:; the shipped authz.yaml grants it to admin and user
"
USER_CONST='pub(crate) const GRANTABLE_ACTIONS: [&str; 2] = ["admin.status", "session.task"];'
USER_ARM='        Verb::TaskSubmit { .. } => "session.task",'
USER_FILE="${SHIPPED_FILE}      - \"session.task\"
  user:
    allow:
      - \"session.task\"
"
fx="$(vocab_fixture "$USER_VOCAB" "$USER_CONST" "$USER_ARM" "$USER_FILE")"
expect_accept "verb-vocab/user-grant-with-the-admin-and-user-disposition" \
  ": 10 terms, manifest exact, 2 shipped grants" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$USER_VOCAB" "$USER_CONST" "$USER_ARM" "${USER_FILE}      - \"admin.status\"
")"
expect_reject_because "verb-vocab/user-grant-of-a-term-without-the-disposition" \
  "roles.user.allow only a term whose grantable row is grantable-shipped-granted-admin-and-user" \
  "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$USER_VOCAB" "$USER_CONST" "$USER_ARM" "${USER_FILE}  guest:
    allow:
      - \"session.task\"
")"
expect_reject_because "verb-vocab/guest-grant-of-an-admin-and-user-term" \
  "may grant only roles.admin.allow" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$USER_VOCAB" "$USER_CONST" "$USER_ARM" "${SHIPPED_FILE}      - \"session.task\"
")"
expect_reject_because "verb-vocab/admin-and-user-term-granted-to-admin-only" \
  "to both admin and user" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$USER_VOCAB" "$USER_CONST" "$USER_ARM" "${SHIPPED_FILE}  user:
    allow:
      - \"session.task\"
")"
expect_reject_because "verb-vocab/admin-and-user-term-granted-to-user-only" \
  "to both admin and user" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" 'schema_version: 1
roles:
  admin:
    allow: ["admin.status", "admin.config.show"]
')"
expect_reject_because "verb-vocab/inline-shipped-list" \
  "inline" "$fx/ci/gates/verb-vocabulary-drift.sh"

fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "${SHIPPED_FILE}      - admin.config.show
")"
expect_reject_because "verb-vocab/unquoted-shipped-term" \
  "a roles line this gate cannot read" "$fx/ci/gates/verb-vocabulary-drift.sh"

# The loader reads each of these spellings as the roles key; the block reader does not.
ROLES_BODY='
  admin:
    allow:
      - "admin.status"
      - "admin.config.show"'
for spelling in 'quoted:"roles":'"$ROLES_BODY" "single-quoted:'roles':$ROLES_BODY" "explicit-key:? roles
:$ROLES_BODY" "spaced:roles :$ROLES_BODY" 'flow:{roles: {admin: {allow: ["admin.status", "admin.config.show"]}}}'; do
  name=${spelling%%:*}; key=${spelling#*:}
  fx="$(vocab_fixture "$SHIPPED_VOCAB" "$SHIPPED_CONST" "" "schema_version: 1
${key}
")"
  expect_reject_because "verb-vocab/${name}-roles-key" \
    "spells the roles key in a form this gate cannot read" "$fx/ci/gates/verb-vocabulary-drift.sh"
done


# ---- config-disclosure-drift (#162): the admin.config.show surface ----
# Five review rounds found this control's completeness resting on prose, and
# found the prose wrong twice. The gate replaced it -- and then the FIRST gate
# repeated the mistake, extracting parser keys with a regex over assumed call
# shapes that matched zero of the real multi-line `bounded_*` sites. These
# fixtures are the probes that defeated that version.
cfg_manifest() { # <drop-regex-or-empty> <appended-rows...> -- compose CFG_OK safely
  # `$(printf '%s' "$CFG_OK" | grep -v ...)ROW` LOSES the trailing newline:
  # command substitution strips ALL of them, so the appended row is GLUED onto
  # the last surviving one. Live instance: the `always<TAB>status` probe below
  # produced `...not oursalways<TAB>status<TAB>...` as a single line, so the row
  # it was written to test DID NOT EXIST in the fixture. It scored neg-ok
  # anyway, because `grep -v` had removed four rows and check 4b fired on the
  # fields they used to decide -- and deleting the control under test from the
  # gate left negative-control at 78/78.
  local drop="$1"; shift
  local body="$CFG_OK"
  [ -n "$drop" ] && body="$(grep -v "$drop" <<<"$body")"$'\n'
  printf '%s' "$body"
  local row
  for row in "$@"; do printf '%s\n' "$row"; done
}

cfg_fixture() { # <manifest> [extra-transport-field] [extra-disclosable-entry] [extra-wire-field] [read_timeout_ms-type] [members-type]
  # 5 and 6 RETYPE an existing field instead of adding one. Depth probes must
  # be count-NEUTRAL or the exact-count check rejects first and the depth
  # check under test is never reached.
  local fixture
  fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/crates/maknae-config/src" \
           "$fixture/crates/maknae-vault/src" "$fixture/crates/maknae-kernel/src" \
           "$fixture/crates/maknae-proto/src" "$fixture/crates/maknae-crypto/src"
  printf 'pub enum PlaneKey {\n    MlDsa87,\n}\n' > "$fixture/crates/maknae-crypto/src/plane_key.rs"
  # `StatusView` is the second disclosure surface (admin.status returns it
  # whole); the gate's SURFACE table names it, so a fixture needs it too.
  cat > "$fixture/crates/maknae-proto/src/wire.rs" <<FIX
pub struct StatusView {
    pub version: String,
    pub protocol_version: u16,
    pub listener: String,
    pub authz_backend: String,
    pub classification_policy: String,
    pub plane_key: Option<String>,
    pub kernel_graph_revision: Option<u64>,
    pub kernel_graph_anchor: Option<String>,
    pub identity_problem_counts: Vec<String>,
    pub baseline_pending: Vec<String>,
    pub identity_sync: Vec<String>,
    pub containment: Vec<String>,
    pub control: Vec<String>,
}

pub struct BaselineView {
    pub source: String,
    pub hash: String,
    pub state: String,
    pub apply: String,
    pub changes: Vec<String>,
}

pub enum ContainmentOutcome {
    Contained,
    Released,
}

pub struct ContainmentView {
    pub outcome: ContainmentOutcome,
    pub target_uid: Option<u32>,
    pub revision: Option<u64>,
}

pub struct RoleBindingView {
    pub role: String,
    pub members: ${6:-Vec<String>},
    pub uid: Option<u32>,
    pub label: String,
    pub state: String,
    pub agent: Option<String>,
    pub principal: bool,
    ${4:-}
}

pub struct WhoamiView {
    pub peer_plane_uri_san: String,
    pub peer_uid: u32,
}

pub struct StatView {
    pub size: u64,
    pub mtime_secs: i64,
    pub kind: StatKind,
}

pub enum StatKind {
    File,
    Directory,
    Symlink,
    Other,
}

pub enum Payload {
    Pong,
    Whoami(WhoamiView),
    ConfigView(std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>),
    Status(StatusView),
    SubjectList(Vec<RoleBindingView>),
    MutationAttempt(crate::MutationGrant),
    PromptReply(PromptReply),
    Baseline(BaselineView),
    Containment(ContainmentView),
    ConversationOpened(crate::ConversationView),
    ConversationClosed(crate::ConversationView),
    ConversationList(crate::ConversationPage),
    ConversationDeleted {
        conversation: crate::ConversationId,
    },
    Stat(StatView),
    ListGrant(crate::ListGrant),
    ListContinue,
    TaskAccepted(crate::TaskView),
    TaskState(crate::TaskView),
    TaskAcknowledged(crate::TaskView),
    TaskList(crate::TaskPage),
    TaskReports(crate::TaskReportPage),
    TaskDelivered(crate::TaskDelivery),
    TaskFollowUps(crate::TaskFollowUps),
    TaskIdle,
    Agents(crate::AgentPage),
    HeldTasks(crate::HeldPage),
    HeldReleased(crate::ReleasePage),
    ToolCatalog(ToolCatalogReply),
    ToolForms(crate::forms::ToolFormsReply),
    BoardPosted(crate::PostId),
    BoardPage(crate::BoardPage),
    BoardSettings(crate::BoardSettings),
    BoardCleared(crate::BoardCleared),
    BoardListing(crate::BoardListing),
    BoardSeen,
    ToolPermitted,
    ToolPermittedProxy {
        identity: crate::ProxyIdentityHex,
    },
    RunCredentials {
        own_forge: Option<crate::run_order::OwnForge>,
    },
    RunStarted {
        invocation: crate::InvocationId,
        release: crate::run_order::Release,
    },
    WebPermitted {
        identity: crate::ProxyIdentityHex,
        proxy: std::net::SocketAddr,
        url: SecretText,
        max_bytes: u64,
        deadline_ms: u64,
    },
}

pub struct SecretText(zeroize::Zeroizing<String>);
FIX
  printf 'pub struct Bytes(pub Zeroizing<Vec<u8>>);\n' > "$fixture/crates/maknae-proto/src/bytes.rs"
  cat > "$fixture/crates/maknae-proto/src/board.rs" <<'FIX'
pub enum BoardReport {
    Off,
    Summary,
    Every,
}

pub struct BoardSettings {
    pub enabled: bool,
    pub report: BoardReport,
}

pub struct BoardCleared {
    pub removed: u32,
    pub more: bool,
}
FIX
  cat > "$fixture/crates/maknae-proto/src/task.rs" <<'FIX'
use crate::{Bytes, SecretText};

pub struct TaskRef(String);

pub struct TaskCursor(String);

pub enum TaskState {
    Queued,
    Working,
    Reported,
    Closed,
    Held,
}

pub enum TaskClose {
    Stopped,
    Dropped,
    AgentGone,
    AgentLost,
    Withdrawn,
}

pub struct TaskView {
    pub task: TaskRef,
    pub agent: String,
    pub state: TaskState,
    pub close: Option<TaskClose>,
    pub submitted_secs: i64,
    pub elapsed_secs: u64,
    pub actions: u32,
    pub last_action_secs: Option<i64>,
    pub cursor: TaskCursor,
    pub bindings: Vec<Binding>,
    pub reach: Vec<ReachSummary>,
}

pub struct GitBinding {
    pub server: String,
    pub base: String,
    pub head: Option<String>,
    pub change: Option<u64>,
}

pub enum Binding {
    Git(GitBinding),
}

pub struct TaskPage {
    pub entries: Vec<TaskView>,
    pub next: Option<TaskCursor>,
}

pub enum HeldCause {
    Tasker,
    Root,
    Agent,
}

pub struct HeldView {
    pub view: TaskView,
    pub tasker: String,
    pub held_from: TaskState,
    pub held_for: Option<HeldCause>,
    pub held_secs: Option<i64>,
}

pub struct HeldPage {
    pub entries: Vec<HeldView>,
    pub next: Option<TaskCursor>,
}

pub enum ReleaseResult {
    Released,
    TaskerContained,
    RootContained,
    AgentContained,
    TaskerUnresolved,
    RootUnresolved,
    ParentHeld,
    NotHeld,
    Unknown,
    Unauthorized,
    NotDone,
    OutcomeUnknown,
}

pub struct ReleaseOutcome {
    pub task: TaskRef,
    pub result: ReleaseResult,
    pub state: Option<TaskState>,
    pub parent: Option<TaskRef>,
}

pub struct ReleasePage {
    pub outcomes: Vec<ReleaseOutcome>,
    pub next: Option<TaskCursor>,
    pub posts_released: u32,
    pub posts_held: u32,
}

pub enum AgentStanding {
    Enrolled,
    Contained,
    Withdrawn,
    Removed,
    Undecided,
}

pub struct AgentEntry {
    pub agent: String,
    pub standing: AgentStanding,
    pub waiting: u32,
    pub board: bool,
}

pub enum BannerColor {
    Black,
    Red,
    Rgb(u8, u8, u8),
}

pub struct BannerSpec {
    pub text: String,
    pub color: Option<BannerColor>,
}

pub struct AgentPage {
    pub entries: Vec<AgentEntry>,
    pub next: Option<String>,
    pub undecided: u32,
    pub banner: Option<BannerSpec>,
}

pub struct TaskReportView {
    pub task: TaskRef,
    pub agent: String,
    pub close: Option<TaskClose>,
    pub text: SecretText,
    pub at_secs: i64,
    pub cursor: TaskCursor,
}

pub struct TaskReportPage {
    pub entries: Vec<TaskReportView>,
    pub next: Option<TaskCursor>,
}

pub struct TaskDelivery {
    pub signed: Bytes,
    pub partition: String,
    pub fresh: bool,
    pub run: u64,
}

pub struct TaskFollowUps {
    pub task: TaskRef,
    pub from: u32,
    pub items: Vec<SecretText>,
    pub addendum: Option<Bytes>,
}

const _: fn(&TaskReportView) -> &crate::wire::SecretText = |c| &c.text;
const _: fn(&TaskDelivery) -> &crate::bytes::Bytes = |c| &c.signed;
const _: fn(&TaskFollowUps) -> &Vec<crate::wire::SecretText> = |c| &c.items;
const _: fn(&TaskFollowUps) -> &Option<crate::bytes::Bytes> = |c| &c.addendum;
FIX
  cat > "$fixture/crates/maknae-proto/src/conversation.rs" <<'FIX'
pub struct ConversationId(String);

pub struct ConversationView {
    pub conversation: ConversationId,
    pub cwd: String,
    pub opened_at: u64,
    pub last_active: u64,
    pub turns: u64,
    pub bytes: u64,
    pub chain_head: String,
    pub bindings: Vec<crate::Binding>,
}

pub struct ConversationPage {
    pub entries: Vec<ConversationView>,
    pub next: Option<ConversationId>,
}
FIX
  cat > "$fixture/crates/maknae-proto/src/reach.rs" <<'FIX'
pub struct ReachSummary {
    ops: u16,
    why: Option<u8>,
}
FIX
  cp "$here/mutation-disclosure.py" "$fixture/ci/gates/"
  cp "$here/mutation-disclosure-manifest.txt" "$fixture/ci/gates/"
  cp "$here/../../crates/maknae-proto/src/mutation.rs" "$fixture/crates/maknae-proto/src/"
  # The gate cross-checks its SURFACE list against the section registry, so a
  # fixture needs one.
  cat > "$fixture/crates/maknae-kernel/src/boot.rs" <<'FIX'
const LAKE_SECTION: &str = "lake";
const VAULT_SECTION: &str = "vault";
const TRANSPORT_SECTION: &str = "transport";
const AUDIT_SECTION: &str = "audit";
const PRINCIPAL_SECTION: &str = "principal";
const PROVIDERS_SECTION: &str = "providers";
const EGRESS_SECTION: &str = "egress";
    let specs = [
        SectionSpec { name: LAKE_SECTION.to_string(), required: false },
        SectionSpec { name: VAULT_SECTION.to_string(), required: false },
        SectionSpec { name: TRANSPORT_SECTION.to_string(), required: false },
        SectionSpec { name: AUDIT_SECTION.to_string(), required: false },
        SectionSpec { name: PRINCIPAL_SECTION.to_string(), required: false },
        SectionSpec { name: PROVIDERS_SECTION.to_string(), required: false },
        SectionSpec { name: EGRESS_SECTION.to_string(), required: false },
    ];
FIX
  cp "$here/config-disclosure-drift.sh" "$fixture/ci/gates/"
  cat > "$fixture/crates/maknae-config/src/document.rs" <<FIX
const DISCLOSABLE: &[&str] = &[
    "transport",
    "providers[].name",
    "providers[].endpoint",
    "providers[].models",
    "providers[].models[]",
    "providers[].reasoning_effort",
    "providers[].output_tokens_field",
    "forges[].name",
    "forges[].kind",
    "forges[].host",
    "forges[].provider",
    "vault.addr",
    "vault.approle_mount",
    "vault.pki_int_mount",
    "vault.runner_approle_path",
    "vault.deployment_id",
    "vault.user_auth",
    "vault.user_auth.type",
    "vault.user_auth.mount",
    "vault.kv_mount",
    "vault.user_prefix",
    "vault.plane_key",
    "audit.jsonl_path",
    "principal",
    "egress.socket_path",
    "egress.deadline_ms",
    "egress.reach_deadline_ms",
    "deployment.mode",
    "deployment.account_source",
    "board.enabled",
    "proxy.socket_path",
    "proxy.address",
    "proxy.max_identities",
    "proxy.max_identities_per_subject",
    "web.proxy",
    "web.sites",
    "web.sites[]",
    "web.max_bytes",
    "web.timeout_ms",
    ${3:-}
];
const SUPPRESSED: &[&str] = &[
    "vault.insecure_plaintext_secret_path",
    "web.search",
    "core.handling",
    "audit.au3_1",
];
FIX
  # The field is declared MULTI-LINE-parser style deliberately: the shape that
  # defeated the regex extraction is exactly what must be covered now.
  cat > "$fixture/crates/maknae-config/src/transport.rs" <<FIX
pub struct TransportConfig {
    pub socket_path: PathBuf,
    pub agent_socket_path: PathBuf,
    pub max_connections: u32,
    pub prompt_max_bytes: usize,
    pub handshake_timeout_ms: u64,
    pub read_timeout_ms: ${5:-u64},
    pub relay_max_launches: u32,
    pub relay_max_per_uid: u32,
    ${2:-}
}
FIX
  # Each stub carries at least one field: the gate now REFUSES a surface entry
  # that contributes nothing, so an empty struct is not a valid fixture.
  cat > "$fixture/crates/maknae-config/src/audit_cfg.rs" <<'FIX'
pub struct AuditConfig {
    pub jsonl_path: PathBuf,
    pub siem: Option<String>,
    pub au3_1: serde_json::Value,
    pub readers: Vec<String>,
}
FIX
  cat > "$fixture/crates/maknae-config/src/principal.rs" <<'FIX'
pub struct Principal {
    pub name: String,
    pub uid: u32,
}
FIX
  cat > "$fixture/crates/maknae-config/src/providers.rs" <<'FIX'
pub struct AuthorizedProvider {
    pub name: String,
    pub endpoint: String,
    pub models: Vec<String>,
    pub reasoning_effort: Option<String>,
    pub output_tokens_field: Option<String>,
}
FIX
  cat > "$fixture/crates/maknae-config/src/forges.rs" <<'FIX'
pub enum ForgeKind {
    Git,
}
pub enum ForgeProvider {
    Github,
    Gitlab,
}
pub struct AuthorizedForge {
    pub name: String,
    pub kind: ForgeKind,
    pub host: String,
    pub provider: ForgeProvider,
}
FIX
  # #240: the egress section -- three disclosed leaves; the SURFACE row's count is
  # exact, so a fixture without this file fails "missing ... (declared in
  # SURFACE)" FIRST and masks every probe's own reason (22 at once, measured).
  cat > "$fixture/crates/maknae-config/src/egress_cfg.rs" <<'FIX'
pub struct EgressConfig {
    pub socket_path: PathBuf,
    pub deadline_ms: u64,
    pub reach_deadline_ms: u64,
}
FIX
  cat > "$fixture/crates/maknae-config/src/board.rs" <<'FIX'
pub struct BoardSite {
    pub enabled: bool,
}
FIX
  cat > "$fixture/crates/maknae-config/src/proxy_cfg.rs" <<'FIX'
pub struct ProxyConfig {
    pub socket_path: PathBuf,
    pub address: Option<SocketAddr>,
    pub max_identities: usize,
    pub max_identities_per_subject: usize,
}
FIX
  cat > "$fixture/crates/maknae-config/src/web.rs" <<'FIX'
pub struct WebConfig {
    pub proxy: SocketAddr,
    pub sites: Vec<Site>,
    pub max_bytes: u64,
    pub timeout_ms: u64,
    pub search: Option<SearchBackend>,
}
FIX
  cat > "$fixture/crates/maknae-config/src/deployment.rs" <<'FIX'
pub enum DeploymentMode {
    LinuxHost,
    MacosHost,
    Container,
}
pub enum AccountSource {
    Userdb,
    None,
}
pub struct Deployment {
    pub mode: DeploymentMode,
    pub account_source: AccountSource,
}
FIX
  cat > "$fixture/crates/maknae-config/src/ceiling.rs" <<'FIX'
pub struct Ceiling {
    pub classification: String,
    pub sci: bool,
    pub releasable_to: Vec<String>,
    pub cui_permitted: bool,
    pub cui_categories_permitted: Vec<String>,
    pub dissemination_permitted: Vec<String>,
    pub accreditation_ref: Option<String>,
}
FIX
  cat > "$fixture/crates/maknae-vault/src/config.rs" <<'FIX'
use maknae_crypto::plane_key::PlaneKey;
pub struct VaultConfig {
    pub addr: String,
    pub approle_mount: String,
    pub pki_int_mount: String,
    pub runner_approle_path: String,
    pub deployment_id: String,
    pub insecure_plaintext_secret_path: Option<PathBuf>,
    pub user_auth: UserAuthConfig,
    pub kv_mount: Option<String>,
    pub user_prefix: Option<String>,
    pub plane_key: PlaneKey,
}
const _: fn(&VaultConfig) -> ::maknae_crypto::plane_key::PlaneKey = |c| c.plane_key;
const _: fn(&VaultConfig) -> isize = |c| c.plane_key as isize;
pub struct UserAuthConfig {
    pub r#type: String,
    pub mount: String,
}
FIX
  printf '%s' "$1" > "$fixture/ci/gates/config-disclosure-manifest.txt"
  echo "$fixture"
}

TABCH="$(printf '\t')"
CFG_OK='disclose	transport	transport shape, all fields
disclose	vault.addr	where vault is
mask	audit.siem	endpoint, no schema
mask	audit.readers	the accounts that read the trail
omit	audit.au3_1	deployer-authored, unenumerable
disclose	vault.approle_mount	mount name
disclose	vault.pki_int_mount	mount name
disclose	vault.runner_approle_path	mount name
disclose	vault.deployment_id	fallback spelling
disclose	vault.user_auth	the user authentication block
disclose	vault.user_auth.type	the method
disclose	vault.user_auth.mount	mount name
disclose	vault.kv_mount	mount name
disclose	vault.user_prefix	layout prefix below the mount
disclose	vault.plane_key	key algorithm name
disclose	principal	readable via getpwuid anyway
disclose	providers[].name	the authorized provider label
disclose	providers[].endpoint	where the loop content goes
disclose	providers[].models	the model list
disclose	providers[].models[]	each model identifier
disclose	providers[].reasoning_effort	the reasoning level sent with the model
disclose	providers[].output_tokens_field	the reply-cap field for the endpoint
disclose	forges[].name	the authorized forge label
disclose	forges[].kind	the binding kind the forge serves
disclose	forges[].host	the link server, host and optional port
disclose	forges[].provider	which link forms the client recognizes
disclose	audit.jsonl_path	the log the operator is looking for
disclose	egress.socket_path	the socket the daemon connects to for egress
disclose	egress.deadline_ms	the outer bound on a provider call
disclose	egress.reach_deadline_ms	the bound on one reach exchange
disclose	deployment.mode	which kind of host the daemon runs on
disclose	deployment.account_source	whether this host checks account state
disclose	board.enabled	whether the agent message board is on for this site
disclose	proxy.socket_path	the socket the daemon binds for the proxy
disclose	proxy.address	the loopback listener the launch helper sends pulls through
disclose	proxy.max_identities	the bound on the proxy identity map
disclose	proxy.max_identities_per_subject	the bound on the proxy identities of one subject
disclose	web.proxy	the proxy the web tools go through
disclose	web.sites	the sites the web tools may reach
disclose	web.sites[]	each site the web tools may reach
disclose	web.max_bytes	the most bytes one web call reads
disclose	web.timeout_ms	the bound on one web call
omit	web.search	the search engine (prefix)
omit	vault.insecure_plaintext_secret_path	presence is the finding
omit	core.handling	presence says an above-baseline ceiling is configured
always	status.version	ships by construction
always	status.protocol_version	ships by construction
always	status.listener	ships by construction
always	status.authz_backend	ships by construction
always	status.classification_policy	ships by construction
always	status.plane_key	ships by construction
always	status.kernel_graph_revision	ships by construction
always	status.kernel_graph_anchor	ships by construction
always	status.identity_problem_counts	ships by construction
always	status.baseline_pending	ships by construction
always	status.identity_sync	ships by construction
always	status.containment	ships by construction
always	status.control	ships by construction
always	baseline.source	ships by construction
always	baseline.hash	ships by construction
always	baseline.state	ships by construction
always	baseline.apply	ships by construction
always	baseline.changes	ships by construction
always	containment.outcome	ships by construction
always	containment.target_uid	ships by construction
always	containment.revision	ships by construction
always	binding.role	ships by construction
always	binding.members	ships by construction
always	binding.uid	ships by construction
always	binding.label	ships by construction
always	binding.state	ships by construction
always	binding.agent	ships by construction
always	binding.principal	ships by construction
always	whoami.peer_plane_uri_san	ships by construction
always	whoami.peer_uid	ships by construction
always	conversation.conversation	ships by construction
always	conversation.cwd	ships by construction
always	conversation.opened_at	ships by construction
always	conversation.last_active	ships by construction
always	conversation.turns	ships by construction
always	conversation.bytes	ships by construction
always	conversation.chain_head	ships by construction
always	conversation.bindings.server	ships by construction
always	conversation.bindings.base	ships by construction
always	conversation.bindings.head	ships by construction
always	conversation.bindings.change	ships by construction
always	conversation_list.entries.conversation	ships by construction
always	conversation_list.entries.cwd	ships by construction
always	conversation_list.entries.opened_at	ships by construction
always	conversation_list.entries.last_active	ships by construction
always	conversation_list.entries.turns	ships by construction
always	conversation_list.entries.bytes	ships by construction
always	conversation_list.entries.chain_head	ships by construction
always	conversation_list.entries.bindings.server	ships by construction
always	conversation_list.entries.bindings.base	ships by construction
always	conversation_list.entries.bindings.head	ships by construction
always	conversation_list.entries.bindings.change	ships by construction
always	conversation_list.next	ships by construction
always	stat.size	ships by construction
always	stat.mtime_secs	ships by construction
always	stat.kind	ships by construction
always	list.truncated	ships by construction
always	list.entries.name	ships by construction
always	list.entries.dir	ships by construction
always	task.task	ships by construction
always	task.agent	ships by construction
always	task.state	ships by construction
always	task.close	ships by construction
always	task.cursor	ships by construction
always	task.bindings.server	ships by construction
always	task.bindings.base	ships by construction
always	task.bindings.head	ships by construction
always	task.bindings.change	ships by construction
always	task.reach.ops	ships by construction
always	task.reach.why	ships by construction
always	task_list.entries.cursor	ships by construction
always	task_list.entries.bindings.server	ships by construction
always	task_list.entries.bindings.base	ships by construction
always	task_list.entries.bindings.head	ships by construction
always	task_list.entries.bindings.change	ships by construction
always	task_list.entries.reach.ops	ships by construction
always	task_list.entries.reach.why	ships by construction
always	agent_list.entries.agent	ships by construction
always	agent_list.entries.standing	ships by construction
always	agent_list.entries.waiting	ships by construction
always	agent_list.entries.board	ships by construction
always	agent_list.next	ships by construction
always	agent_list.undecided	ships by construction
always	agent_list.banner.text	ships by construction
always	agent_list.banner.color	ships by construction
always	held_list.entries.view.task	ships by construction
always	held_list.entries.view.agent	ships by construction
always	held_list.entries.view.state	ships by construction
always	held_list.entries.view.close	ships by construction
always	held_list.entries.view.submitted_secs	ships by construction
always	held_list.entries.view.elapsed_secs	ships by construction
always	held_list.entries.view.actions	ships by construction
always	held_list.entries.view.last_action_secs	ships by construction
always	held_list.entries.view.cursor	ships by construction
always	held_list.entries.view.bindings.server	ships by construction
always	held_list.entries.view.bindings.base	ships by construction
always	held_list.entries.view.bindings.head	ships by construction
always	held_list.entries.view.bindings.change	ships by construction
always	held_list.entries.view.reach.ops	ships by construction
always	held_list.entries.view.reach.why	ships by construction
always	held_list.entries.tasker	ships by construction
always	held_list.entries.held_from	ships by construction
always	held_list.entries.held_for	ships by construction
always	held_list.entries.held_secs	ships by construction
always	held_list.next	ships by construction
always	held_release.outcomes.task	ships by construction
always	held_release.outcomes.result	ships by construction
always	held_release.outcomes.state	ships by construction
always	held_release.outcomes.parent	ships by construction
always	held_release.next	ships by construction
always	held_release.posts_released	ships by construction
always	held_release.posts_held	ships by construction
always	task.submitted_secs	ships by construction
always	task.elapsed_secs	ships by construction
always	task.actions	ships by construction
always	task.last_action_secs	ships by construction
always	task_list.entries.task	ships by construction
always	task_list.entries.agent	ships by construction
always	task_list.entries.state	ships by construction
always	task_list.entries.close	ships by construction
always	task_list.entries.submitted_secs	ships by construction
always	task_list.entries.elapsed_secs	ships by construction
always	task_list.entries.actions	ships by construction
always	task_list.entries.last_action_secs	ships by construction
always	task_list.next	ships by construction
always	task_report.task	ships by construction
always	task_report.agent	ships by construction
always	task_report.close	ships by construction
always	task_report.text	ships by construction
always	task_report.at_secs	ships by construction
always	task_report.cursor	ships by construction
always	task_reports.entries.task	ships by construction
always	task_reports.entries.agent	ships by construction
always	task_reports.entries.close	ships by construction
always	task_reports.entries.text	ships by construction
always	task_reports.entries.at_secs	ships by construction
always	task_reports.entries.cursor	ships by construction
always	task_reports.next	ships by construction
always	task_delivery.signed	ships by construction
always	task_delivery.partition	ships by construction
always	task_delivery.fresh	ships by construction
always	task_delivery.run	ships by construction
always	task_follow_ups.task	ships by construction
always	task_follow_ups.from	ships by construction
always	task_follow_ups.items	ships by construction
always	task_follow_ups.addendum	ships by construction
always	board_settings.enabled	ships by construction
always	board_settings.report	ships by construction
always	board_cleared.removed	ships by construction
always	board_cleared.more	ships by construction
mask	lake	the Knowledge Lake schema, not ours
'

# REJECT: a NEW config struct field with no recorded decision. This is the miss
# the whole loop kept finding, and the shape the regex extraction could not see.
fx="$(cfg_fixture "$CFG_OK" 'pub debug_core_dump_path: PathBuf,')"
expect_reject_because "config-disclosure-drift/config-struct-field-changes-the-count" \
  "yielded 9 field(s), expected 8" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: check 4b -- a counted field with no manifest decision. Named
# `struct-field-with-no-decision` and probed by APPENDING a field, this fired on
# the field COUNT and never reached 4b at all; under the fixture's bare
# `disclose<TAB>transport` prefix row the new field was decided by prefix, so
# 4b could not have fired even if reached. The gate's CENTRAL claim -- that an
# undecided field fails the build -- therefore had no negative control on the
# config surface, while the harness printed neg-ok. Bump the SURFACE count so
# the field is legitimately counted, and decide the transport fields
# INDIVIDUALLY (as the real manifest does) so the new one is genuinely undecided.
fx="$(cfg_fixture "$(printf '%s' "$CFG_OK" | sed "s|^disclose${TABCH}transport${TABCH}.*|disclose${TABCH}transport.socket_path${TABCH}shape\ndisclose${TABCH}transport.agent_socket_path${TABCH}shape\ndisclose${TABCH}transport.max_connections${TABCH}shape\ndisclose${TABCH}transport.prompt_max_bytes${TABCH}shape\ndisclose${TABCH}transport.handshake_timeout_ms${TABCH}shape\ndisclose${TABCH}transport.read_timeout_ms${TABCH}shape\ndisclose${TABCH}transport.relay_max_launches${TABCH}shape\ndisclose${TABCH}transport.relay_max_per_uid${TABCH}shape|")" \
  'pub debug_core_dump_path: PathBuf,')"
python3 - "$fx" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
g = root / "ci/gates/config-disclosure-drift.sh"
s = g.read_text()
old = "TransportConfig|transport|8|config"
assert s.count(old) == 1, "fixture count anchor moved"
g.write_text(s.replace(old, "TransportConfig|transport|9|config"))
# The CODE side must itemize too, or check 3 (DISCLOSABLE-vs-manifest
# agreement) fires first and 4b is again never reached.
d = root / "crates/maknae-config/src/document.rs"
t = d.read_text()
assert t.count('    "transport",\n') == 1, "fixture DISCLOSABLE anchor moved"
d.write_text(t.replace('    "transport",\n', "".join(
    '    "transport.%s",\n' % f for f in
    ("socket_path", "agent_socket_path", "max_connections", "prompt_max_bytes",
     "handshake_timeout_ms", "read_timeout_ms", "relay_max_launches",
     "relay_max_per_uid"))))
PY
expect_reject_because "config-disclosure-drift/struct-field-with-no-decision" \
  "NO recorded disclosure decision" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a path classified in code with no manifest row -- and it is HYPHENATED,
# because the first gate's charset filter dropped such entries silently instead
# of surfacing them.
fx="$(cfg_fixture "$CFG_OK" '' '"vault.pki-int-alias",')"
expect_reject "config-disclosure-drift/hyphenated-entry-with-no-decision" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a manifest row carrying a path but no rationale. "Decide it" is what
# the gate's own failure text demands; a bare path is not a decision.
fx="$(cfg_fixture "${CFG_OK}disclose	core.undecided
")"
expect_reject "config-disclosure-drift/manifest-row-with-no-rationale" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: two contradictory decisions for one path.
fx="$(cfg_fixture "${CFG_OK}mask	vault.addr	contradicts the row above
")"
expect_reject "config-disclosure-drift/duplicate-contradictory-decision" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a SURFACE entry whose struct no longer exists under that name.
# THE FAIL-OPEN THAT SURVIVED TWO EXTRACTION REWRITES. A missing anchor yields
# zero rows and a green gate: renaming TransportConfig silently removed five
# fields from the decision requirement while the gate still printed "all
# decided". Note the asymmetry that hid it -- renaming a CODE-side anchor
# (DISCLOSABLE) fails CLOSED through the 4a diff, so only the safe half had
# ever been probed.
fx="$(cfg_fixture "$CFG_OK")"
sed -i.bak 's/^pub struct TransportConfig {/pub struct TransportSettings {/' \
  "$fx/crates/maknae-config/src/transport.rs"
expect_reject "config-disclosure-drift/struct-anchor-not-found" "$fx/ci/gates/config-disclosure-drift.sh"

# ACCEPT: a rustfmt-COLLAPSED const array still extracts. `cargo fmt --check`
# is itself a CI gate, so a short list WILL be collapsed onto one line; an
# anchored, first-literal-only reader emitted zero rows for it and then told
# the reader to delete manifest rows that were correct.
fx="$(cfg_fixture "$CFG_OK")"
cat > "$fx/crates/maknae-config/src/document.rs" <<'FIX'
const DISCLOSABLE: &[&str] = &["transport", "providers[].name", "providers[].endpoint", "providers[].models", "providers[].models[]", "providers[].reasoning_effort", "providers[].output_tokens_field", "forges[].name", "forges[].kind", "forges[].host", "forges[].provider", "vault.addr", "vault.approle_mount", "vault.pki_int_mount", "vault.runner_approle_path", "vault.deployment_id", "vault.user_auth", "vault.user_auth.type", "vault.user_auth.mount", "vault.kv_mount", "vault.user_prefix", "vault.plane_key", "audit.jsonl_path", "principal", "egress.socket_path", "egress.deadline_ms", "egress.reach_deadline_ms", "deployment.mode", "deployment.account_source", "board.enabled", "proxy.socket_path", "proxy.address", "proxy.max_identities", "proxy.max_identities_per_subject", "web.proxy", "web.sites", "web.sites[]", "web.max_bytes", "web.timeout_ms"];
const SUPPRESSED: &[&str] = &["vault.insecure_plaintext_secret_path", "web.search", "core.handling", "audit.au3_1"];
FIX
expect_accept "config-disclosure-drift/rustfmt-collapsed-array-still-read" ": 196 paths decided" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a section registered in boot.rs with no SURFACE entry. THE THIRD
# fail-open, and the one that closes the PROPERTY rather than an instance: the
# previous two fixes asked "does this anchor match?" and never "is the anchor
# list right, and is it all of them?". A new config section shipped both its
# field names on the wire with nobody asked the omit-vs-mask question.
fx="$(cfg_fixture "$CFG_OK")"
cat >> "$fx/crates/maknae-kernel/src/boot.rs" <<'FIX'
const ENCLAVE_SECTION: &str = "enclave";
    let more = [
        SectionSpec { name: ENCLAVE_SECTION.to_string(), required: false },
    ];
FIX
expect_reject "config-disclosure-drift/registered-section-with-no-surface-entry" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a pub(crate) field. Visibility is irrelevant to disclosure -- flatten
# walks the parsed Value, not the struct -- and `pub(crate)` is live house
# style here, so the old `pub [a-z0-9_]+:` regex left such a field unclassified
# while the count stayed put.
fx="$(cfg_fixture "$CFG_OK" 'pub(crate) session_token_path: PathBuf,')"
expect_reject_because "config-disclosure-drift/pub-crate-field-not-counted" \
  "yielded 9 field(s), expected 8" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a raw-identifier field. `type` is a Rust keyword and an entirely
# ordinary YAML key.
fx="$(cfg_fixture "$CFG_OK" 'pub r#type: String,')"
expect_reject_because "config-disclosure-drift/raw-identifier-field-not-counted" \
  "yielded 9 field(s), expected 8" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a SectionSpec registered with a STRING LITERAL name. boot.rs's own
# grammar accepts it, and keying the cross-check on `[A-Z_]+_SECTION` const
# NAMES could not see it -- exit 0 over an uncovered section, with the pinned
# counts unchanged so nothing else fired either.
fx="$(cfg_fixture "$CFG_OK")"
cat >> "$fx/crates/maknae-kernel/src/boot.rs" <<'FIX'
    let specs = [
        SectionSpec { name: "enclave".to_string(), required: false },
    ];
FIX
expect_reject "config-disclosure-drift/string-literal-section-registration" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a NON-pub struct field. Visibility is irrelevant to disclosure --
# `flatten` walks the parsed Value, not the struct -- and the regex kept
# keying on it, so a bare `session_token_path: PathBuf,` contributed zero rows
# and no count change. This sits beside the pub(crate) fixture deliberately:
# the two are the same property, one keyword apart.
fx="$(cfg_fixture "$CFG_OK" 'session_token_path: PathBuf,')"
expect_reject_because "config-disclosure-drift/private-field-not-counted" \
  "yielded 9 field(s), expected 8" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a scalar field turned into a config STRUCT. The silent variant of
# the depth-blind tally: the field count does not change, so nothing else in
# the gate fires, while the nested field NAMES reach the wire undecided.
# document.rs itself anticipates this exact change for `audit.siem`.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-config/src/audit_cfg.rs"
s = p.read_text()
s = s.replace("pub struct AuditConfig {",
              "pub struct SiemConfig {\n    pub url: String,\n    pub auth_token_path: PathBuf,\n}\n\npub struct AuditConfig {", 1)
s = s.replace("    pub siem: Option<String>,", "    pub siem: SiemConfig,", 1)
p.write_text(s)
PY
expect_reject_because "config-disclosure-drift/struct-typed-field-is-a-subtree" "SUBTREE" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a SectionSpec whose `name:` operand the extractor cannot resolve.
# Round 9's headline control, previously unprobed: the resolved-count tally is
# what turns an unreadable registration form into a hard failure instead of a
# silent gap, and AGENTS.md is explicit that a gate never observed failing
# proves nothing.
fx="$(cfg_fixture "$CFG_OK")"
cat >> "$fx/crates/maknae-kernel/src/boot.rs" <<'FIX'
    let more = [
        SectionSpec { name: principal_section_name(), required: false },
    ];
FIX
expect_reject "config-disclosure-drift/unresolvable-section-operand" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a SectionSpec block the operand scan misses entirely -- here because
# `required:` precedes `name:`. The resolved-vs-registered tally is the only
# thing that catches it; the coverage loop alone would see one fewer section
# and pass.
fx="$(cfg_fixture "$CFG_OK")"
cat >> "$fx/crates/maknae-kernel/src/boot.rs" <<'FIX'
    let more = [
        SectionSpec { required: false, nome: LAKE_SECTION.to_string() },
    ];
FIX
expect_reject "config-disclosure-drift/section-block-with-unreadable-name" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a NO_STRUCT_SECTIONS entry with no manifest row. Struct-less means
# the keys are carried verbatim, not that the disclosure is undecided.
fx="$(cfg_fixture "$(grep -v "^mask	lake" <<<"$CFG_OK")")"
expect_reject "config-disclosure-drift/no-struct-section-without-a-decision" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a subtree whose struct is declared `pub(crate)`. The depth check was
# anchored `^pub struct` and so re-introduced, eighty lines below the fix, the
# exact visibility mistake the FIELD extractor had already been corrected for
# twice. `pub(crate) struct` is live house style in this workspace.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-config/src/audit_cfg.rs"
s = p.read_text()
s = s.replace("pub struct AuditConfig {",
              "pub(crate) struct SiemConfig {\n    pub(crate) url: String,\n}\n\npub struct AuditConfig {", 1)
s = s.replace("    pub siem: Option<String>,", "    pub(crate) siem: SiemConfig,", 1)
p.write_text(s)
PY
expect_reject_because "config-disclosure-drift/pub-crate-struct-subtree" "SUBTREE" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a field typed with THIS CRATE'S OWN `Value`. It is a map-bearing
# enum (`value.rs`: `Map(Vec<(String, Value)>)`), so `pub extra: Value` is an
# open-ended deployer-authored subtree -- and `use crate::Value` is already in
# scope in every file SURFACE reads. It sat on the scalar skip list, where it
# was DEAD for its apparent purpose: `serde_json::Value` is intercepted by the
# map case first, so the entry was live only for the hazardous spelling.
fx="$(cfg_fixture "$CFG_OK" '' '' '' 'Value')"
expect_reject_because "config-disclosure-drift/crate-value-field-is-a-subtree" "dynamic-key MAP" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a repeated entry in DISCLOSABLE. Harmless at runtime -- `classify` is
# boolean membership -- but the classification inventory is the artifact a
# reviewer reads to answer "what does this disclose", and a list that repeats
# itself is a list nobody has checked. The manifest side has refused duplicates
# since it was written; the code side did not, because the `sort -u` that makes
# the 4a diff work also hid them.
fx="$(cfg_fixture "$CFG_OK" '' '"vault.addr",')"
expect_reject "config-disclosure-drift/duplicate-code-entry" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: an unrecognised disposition token. The closed set was added because
# a nonsense value was being accepted as "a recorded decision" -- and the
# round-2 predicate change had removed, by accident, the check that used to
# catch it.
# On a CONFIG path, where the closed set is the ONLY rule that can fire. The
# original probe put `masc` on `status.version` -- a WIRE path, where the
# "by-construction fields ship whole" rule rejects independently -- so deleting
# the closed-set check left the harness fully green while `masc` on a config
# mask path passed at EXIT=0.
fx="$(cfg_fixture "$(cfg_manifest "^mask${TABCH}audit\.siem${TABCH}" \
  "masc${TABCH}audit.siem${TABCH}endpoint, no schema")")"
expect_reject_because "config-disclosure-drift/unknown-disposition-token" \
  "unknown disposition" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: `mask` on a by-construction surface. `StatusView` is serialized WHOLE
# and never passes through `classify`, so a masked row there would ship the
# value in the clear while the manifest said it was withheld.
fx="$(cfg_fixture "${CFG_OK}mask${TABCH}status.vault_addr${TABCH}value withheld
")"
expect_reject "config-disclosure-drift/mask-on-a-by-construction-surface" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the BARE PREFIX spelling of the same thing. Requiring `status.` let
# `mask<TAB>status` through, and prefix rows are the idiom this manifest
# already uses -- so it is the spelling a maintainer reaches for. It re-opened
# the hole the closed set closed.
fx="$(cfg_fixture "${CFG_OK}mask${TABCH}status${TABCH}cover the whole surface
")"
expect_reject "config-disclosure-drift/mask-on-a-bare-by-construction-prefix" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a new field on a WIRE disclosure struct. TWO independent controls stop
# it -- the exact field count, and 4b once the count is bumped -- and this probe
# deliberately asserts neither in isolation, because either one alone is
# sufficient and a maintainer going green passes through both. The label says
# `is-stopped` rather than naming a check: an earlier label claimed check 4b, a
# later comment claimed "it actually fires the COUNT", and neither was
# demonstrated -- disabling the count check leaves this fixture rejecting at 4b.
# The count check has its own isolating probes (`*-not-counted`); 4b has
# `struct-field-with-no-decision`. This one pins the OUTCOME.
fx="$(cfg_fixture "$CFG_OK" '' '' 'pub clearance: String,')"
expect_reject "config-disclosure-drift/wire-struct-field-is-stopped" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a BARE surface token as an `always` row. Round 4 made bare prefixes
# count as the surface so `mask<TAB>status` would reject -- and that same change
# legalized `always<TAB>status`, which then covers every field under it by
# prefix. One row, whole struct, and a new sensitive field ships with nothing
# but a count edit.
fx="$(cfg_fixture "$(cfg_manifest "^always${TABCH}status\." \
  "always${TABCH}status${TABCH}cover the whole surface")")"
expect_reject_because "config-disclosure-drift/bare-surface-token-is-not-a-decision" \
  "a bare surface token is not a per-field decision" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: `always` on a CONFIG path. `always` asserts "ships by construction on
# a non-allowlist surface"; on a config path the value goes through `classify`
# and may be masked, so the row would claim a disclosure the code does not make.
# Unprobed until now: deleting the check left negative-control fully green.
fx="$(cfg_fixture "$(cfg_manifest "" \
  "always${TABCH}transport.socket_path${TABCH}claims by-construction on a classified surface")")"
expect_reject_because "config-disclosure-drift/always-on-a-config-path" \
  "always is only for by-construction surfaces" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a field whose type reduces to a token carrying a regex metacharacter
# (a tuple here). `$bare` is interpolated into a `grep -rqE`, and an invalid
# pattern makes grep error -- which `|| continue` scores as LEAF. Fail-open on
# the check whose entire job is to refuse leaves that are not leaves. Note the
# guard refuses METACHARACTERS only: `Vec<String>` on a config surface reduces
# to `Vec<String` legitimately (the documented exemption) and must still pass,
# which the clean-fixture probe below holds.
fx="$(cfg_fixture "$CFG_OK" '' '' '' '(u32, String)')"
expect_reject_because "config-disclosure-drift/metacharacter-type-is-not-a-leaf" \
  "regex metacharacter" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a SURFACE prefix carrying whitespace. `wire_prefixes` is space-joined
# and split on " ", so such a prefix becomes two phantom surfaces and
# `byconstruction` matches on half a name.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "ci/gates/config-disclosure-drift.sh"
s = p.read_text()
old = "|StatusView|status|13|wire"
assert s.count(old) == 1, "fixture prefix anchor moved"
p.write_text(s.replace(old, "|StatusView|status view|13|wire"))
PY
expect_reject_because "config-disclosure-drift/whitespace-bearing-surface-prefix" \
  "whitespace-bearing prefix" "$fx/ci/gates/config-disclosure-drift.sh"

# The leaf-enum row is the one place an enum-typed field is a leaf. The fixture
# carries the real row's shape: ContainmentView.outcome is a unit-only enum in
# the same file. Each probe breaks one thing the row's checks rest on.
enum_fixture() { # <python-expr transforming s> <file in crates/maknae-proto/src>
  local fx; fx="$(cfg_fixture "$CFG_OK")"
  python3 - "$fx" "$1" "$2" <<'PYFIX'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src" / sys.argv[3]
s = p.read_text()
s = eval(sys.argv[2])
p.write_text(s)
PYFIX
  echo "$fx/ci/gates/config-disclosure-drift.sh"
}
enum_probe() { # <name> <wanted> <python-expr transforming wire.rs> [<python-expr transforming task.rs>]
  local cmd=("$(enum_fixture "$3" wire.rs)")
  [ -z "${4:-}" ] || cmd=(unit_and_scalar_rules_both_reject "${cmd[0]}" "$(enum_fixture "$4" task.rs)")
  expect_reject_because "config-disclosure-drift/$1" "$2" "${cmd[@]}"
}
unit_and_scalar_rules_both_reject() { # <gate on a unit-only enum> <gate on a scalar enum>
  local unit scalar
  if unit="$("$1" 2>&1)" || scalar="$("$2" 2>&1)"; then return 0; fi
  if grep -qF "not unit-only (" <<<"$unit" && grep -qF "not unit-only or integer-tuple-only" <<<"$scalar"; then
    echo "FAIL: both rules rejected: not unit-only; not unit-only or integer-tuple-only"; return 1
  fi
  return 0
}
enum_probe leaf-enum-gains-a-data-variant "not unit-only or integer-tuple-only" \
  's.replace("    Released,\n}", "    Released,\n    Refused(String),\n}")' \
  's.replace("    Rgb(u8, u8, u8),\n}", "    Rgb(u8, u8, u8),\n    Named(String),\n}")'
enum_probe leaf-enum-one-line-data-variant "not unit-only" \
  's.replace("""pub enum ContainmentOutcome {\n    Contained,\n    Released,\n}""", "pub enum ContainmentOutcome { Contained, Refused(String) }")'
enum_probe leaf-enum-attributed-data-variant "not unit-only" \
  's.replace("    Released,\n}", "    #[serde(rename = \"r\")] Refused(String),\n}")'
enum_probe leaf-enum-struct-variant "not unit-only" \
  's.replace("    Released,\n}", "    Refused { why: String },\n}")'
enum_probe leaf-enum-name-also-a-struct "also has a struct" \
  's + "\nmod inner {\n    pub struct ContainmentOutcome { pub secret: String }\n}\n"'
enum_probe leaf-enum-name-also-an-alias "also has a struct" \
  's + "\ntype ContainmentOutcome = String;\n"'
enum_probe leaf-enum-name-defined-twice "times; exactly one" \
  's + "\nmod inner {\n    pub enum ContainmentOutcome { A }\n}\n"'
enum_probe leaf-enum-with-no-definition "times; exactly one" \
  's.replace("pub enum ContainmentOutcome", "pub enum Renamed")'

# REJECT: the enum lives in another file than the field's struct.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
w = root / "crates/maknae-proto/src/wire.rs"
m = root / "crates/maknae-proto/src/mutation.rs"
g = root / "ci/gates/config-disclosure-drift.sh"
enum = "pub enum ContainmentOutcome {\n    Contained,\n    Released,\n}\n"
assert enum in w.read_text()
w.write_text(w.read_text().replace(enum, ""))
m.write_text(m.read_text() + "\n" + enum)
old = "containment.outcome|crates/maknae-proto/src/wire.rs|"
assert old in g.read_text()
g.write_text(g.read_text().replace(old, "containment.outcome|crates/maknae-proto/src/mutation.rs|"))
PYFIX
expect_reject_because "config-disclosure-drift/leaf-enum-in-another-file-than-its-struct" \
  "not in" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the enum is in another crate and the struct's file lacks one of the
# two assertions through which rustc proves the field is that fieldless enum.
for line in 'const _: fn(&VaultConfig) -> ::maknae_crypto::plane_key::PlaneKey = |c| c.plane_key;' \
            'const _: fn(&VaultConfig) -> isize = |c| c.plane_key as isize;'; do
  fx="$(cfg_fixture "$CFG_OK")"
  grep -vxF "$line" "$fx/crates/maknae-vault/src/config.rs" > "$fx/config.rs.new"
  mv "$fx/config.rs.new" "$fx/crates/maknae-vault/src/config.rs"
  case "$line" in *isize*) name=cast ;; *) name=type ;; esac
  expect_reject_because "config-disclosure-drift/leaf-enum-cross-crate-without-the-$name-assertion" \
    "does not hold" "$fx/ci/gates/config-disclosure-drift.sh"
done

# REJECT: the field names the type by a path. The row is matched on the
# qualifier-stripped name, so the path may resolve to a same-named data struct
# elsewhere while the check verifies the enum in the row's file.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
w = root / "crates/maknae-proto/src/wire.rs"
m = root / "crates/maknae-proto/src/mutation.rs"
old = "    pub outcome: ContainmentOutcome,\n"
assert w.read_text().count(old) == 1
w.write_text(w.read_text().replace(old, "    pub outcome: crate::mutation::ContainmentOutcome,\n"))
m.write_text(m.read_text() + "\npub struct ContainmentOutcome {\n    pub secret: String,\n}\n")
PYFIX
expect_reject_because "config-disclosure-drift/leaf-enum-field-spelled-with-a-path" \
  "not exactly" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the enum is nested in an inline module and a glob import brings a
# same-named data struct into scope, which is what the field then names.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
w = root / "crates/maknae-proto/src/wire.rs"
m = root / "crates/maknae-proto/src/mutation.rs"
enum = "pub enum ContainmentOutcome {\n    Contained,\n    Released,\n}\n"
s = w.read_text()
assert s.count(enum) == 1
nested = "use crate::mutation::*;\nmod inner {\n    pub enum ContainmentOutcome {\n        Contained,\n        Released,\n    }\n}\n"
w.write_text(s.replace(enum, nested))
m.write_text(m.read_text() + "\npub struct ContainmentOutcome {\n    pub secret: String,\n}\n")
PYFIX
expect_reject_because "config-disclosure-drift/leaf-enum-nested-under-a-glob-import" \
  "not at the top level" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a row whose field no longer has the enum type is stale.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
w = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/wire.rs"
old = "    pub outcome: ContainmentOutcome,\n"
assert w.read_text().count(old) == 1
w.write_text(w.read_text().replace(old, "    pub outcome: String,\n"))
PYFIX
expect_reject_because "config-disclosure-drift/leaf-enum-row-with-a-retyped-field" \
  "matched no field" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: an enum-typed field with no leaf-enum row keeps the subtree rule.
fx="$(cfg_fixture "$CFG_OK" '' '' '' '' 'Mode')"
printf 'pub enum Mode {\n    A,\n    B,\n}\n' >> "$fx/crates/maknae-proto/src/wire.rs"
expect_reject_because "config-disclosure-drift/enum-field-with-no-row-is-a-subtree" \
  "SUBTREE" "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a FOURTH `*View` struct in wire.rs with no SURFACE row. The config
# half of SURFACE is cross-checked against boot.rs's section registry; the wire
# half was hand-maintained with no closing rule, so a new disclosure struct --
# probed with a field literally named `vault_token` -- shipped at unchanged
# counts and EXIT=0. The naming-convention inventory closes both directions.
fx="$(cfg_fixture "$CFG_OK")"
cat >> "$fx/crates/maknae-proto/src/wire.rs" <<'FIX'
pub struct AuditTailView {
    pub jsonl_path: String,
    pub vault_token: String,
}
FIX
expect_reject_because "config-disclosure-drift/uninventoried-wire-view-struct" \
  "wire disclosure structs and the SURFACE table disagree" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a NEW Payload variant with no disposition row -- codex round-11's P1,
# in its own shape: an INLINE map payload is a disclosure surface with no
# struct at all, so the *View inventory above cannot see it, and `ConfigView`
# proves the wire format permits it. The variant table is what forces the
# classification moment.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
w = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/wire.rs"
s = w.read_text()
a = "    SubjectList(Vec<RoleBindingView>),\n"
assert s.count(a) == 1, "fixture Payload anchor moved"
w.write_text(s.replace(a, a + "    Secrets(std::collections::BTreeMap<String, String>),\n"))
PY
expect_reject_because "config-disclosure-drift/payload-variant-with-no-disposition" \
  "Payload variants and the disposition table disagree" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a disposition row whose named struct is not what the variant carries.
# Without the operand cross-check the table can quietly lie about the type and
# the gate keeps certifying the OLD struct's decisions for a NEW payload.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
w = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/wire.rs"
s = w.read_text()
a = "    Status(StatusView),"
assert s.count(a) == 1, "fixture Status variant anchor moved"
w.write_text(s.replace(a, "    Status(std::collections::BTreeMap<String, String>),"))
PY
expect_reject_because "config-disclosure-drift/payload-disposition-table-lies" \
  "the table is lying about the type" \
  "$fx/ci/gates/config-disclosure-drift.sh"


# REJECT: a wire-struct field whose type becomes Vec<WorkspaceStruct>. `Vec` is
# a leaf for a CONFIG document (only a sequence whose element paths are
# declared is walked; undeclared leaves mask) and
# is NOT for a wire struct, which serde serializes whole -- the exemption is a
# fact about the consumer, and it was inherited unexamined when three wire
# structs joined SURFACE.
fx="$(cfg_fixture "$CFG_OK" '' '' '' '' 'Vec<MemberEntry>')"
cat >> "$fx/crates/maknae-proto/src/wire.rs" <<'FIX'
pub struct MemberEntry {
    pub uid: u32,
    pub home: String,
}
FIX
expect_reject_because "config-disclosure-drift/wire-vec-of-struct-is-a-subtree" "SUBTREE" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the same defeat, with the SURFACE array REORDERED so a `config` row is
# last. The per-surface `Vec` rule read `$sec` -- a variable left over from the
# extraction loop, holding the LAST entry -- so the rule every row got was
# whatever happened to sit at the bottom of the table. Grouping the entries by
# crate, a plausible tidy-up, restored the defeat above at identical counts and
# EXIT=0. The kind is now an explicit column carried per row; this is what
# proves it.
fx="$(cfg_fixture "$CFG_OK" '' '' '' '' 'Vec<MemberEntry>')"
cat >> "$fx/crates/maknae-proto/src/wire.rs" <<'FIX'
pub struct MemberEntry {
    pub uid: u32,
    pub home: String,
}
FIX
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "ci/gates/config-disclosure-drift.sh"
s = p.read_text()
row = '  "crates/maknae-vault/src/config.rs|VaultConfig|vault|10|config"\n'
last = '  "crates/maknae-proto/src/wire.rs|WhoamiView|whoami|2|wire"\n'
assert s.count(row) == 1 and s.count(last) == 1, "fixture reorder anchors moved"
p.write_text(s.replace(row, "").replace(last, last + row))
PY
expect_reject_because "config-disclosure-drift/surface-order-does-not-decide-the-vec-rule" "SUBTREE" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the wrapper strip itself stops working. The two probes above catch it
# only through its CONSEQUENCE (a subtree read as a leaf), and only where a
# fixture supplies a wrapped struct -- so on the real repo, where every wrapped
# type happens to bottom out in a scalar, a dead strip changes no verdict and no
# count. That is exactly how #217 survived its own review: the one-line `:a; ...; ta`
# sed form is GNU-only, BSD sed ran NO substitution, printed `unused label`, and
# EXITED 0, so `pipefail` saw nothing and every gate run on a Mac was green with
# its depth check silently gone.
#
# The mutation is the STRIP STAGE replaced by `cat`, not the sed dialect
# reverted: reverting would probe the host's sed rather than the gate, passing
# on BSD and failing on GNU. Neutering the stage fails identically on both, so
# this probe pins the post-condition on every platform.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "ci/gates/config-disclosure-drift.sh"
s = p.read_text()
# Anchor on the wrapper-strip EXPRESSION alone, not the whole pipeline: it is
# one short line, it is what this probe is about, and neutering only it leaves
# the qualifier normalisation running -- so the probe cannot pass for the
# unrelated reason that qualifiers stopped being stripped.
strip = """-e "s/^${wrappers}<//\""""
dead = """-e 's/^__NO_WRAPPER_EVER__<//'"""
assert s.count(strip) == 1, "the wrapper-strip anchor moved"
p.write_text(s.replace(strip, dead))
PY
expect_reject_because "config-disclosure-drift/dead-wrapper-strip-is-refused" \
  "still LEADS with a wrapper" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the same dead strip, reaching the WIRE branch. `$tmp/fields` is
# sort -u'd, so the probe above always trips on `audit.siem` (config) and the
# `(Option|Box|Arc|Vec)` spelling of the post-condition -- the one that needs
# `Vec` present -- is never evaluated. Retyping `siem`, `agent_list.banner` and
# `agent_list.banner.color` to bare types leaves `agent_list.entries`
# (`Vec<AgentEntry>`, wire) the first offender, so the wire arm is under test.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
g = d / "ci/gates/config-disclosure-drift.sh"
s = g.read_text()
strip = """-e "s/^${wrappers}<//\""""
dead = """-e 's/^__NO_WRAPPER_EVER__<//'"""
assert s.count(strip) == 1, "the wrapper-strip anchor moved"
g.write_text(s.replace(strip, dead))
a = d / "crates/maknae-config/src/audit_cfg.rs"
t = a.read_text()
assert t.count("pub siem: Option<String>,") == 1, "the siem anchor moved"
a.write_text(t.replace("pub siem: Option<String>,", "pub siem: String,"))
k = d / "crates/maknae-proto/src/task.rs"
u = k.read_text()
for was, now in [("pub banner: Option<BannerSpec>,", "pub banner: BannerSpec,"),
                 ("pub color: Option<BannerColor>,", "pub color: BannerColor,")]:
    assert u.count(was) == 1, f"the {was} anchor moved"
    u = u.replace(was, now)
k.write_text(u)
PY
expect_reject_because "config-disclosure-drift/dead-wrapper-strip-is-refused-on-the-wire-arm" \
  "'agent_list.entries' has type 'Vec<AgentEntry>', which reduced to 'Vec<AgentEntry'" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: a field declaration the extractor cannot read. The awk emits a row
# with an EMPTY type column, and the shell cannot see it -- `IFS=$'\t' read`
# treats tab as IFS whitespace, so the run of tabs collapses and the row
# arrives as fpath + kind-in-fty + empty kind. An in-loop guard is unreachable;
# worse, the emptied kind used to fall through `case` to the CONFIG wrapper set,
# applying the wrong per-row rule at unchanged counts and EXIT=0. Validated
# before the loop with `awk -F'\t'`, which does not collapse separators.
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-config/src/transport.rs"
s = p.read_text()
old = "    pub read_timeout_ms: u64,\n"
new = "    pub read_timeout_ms:\n        u64,\n"
assert s.count(old) == 1, "the transport field anchor moved"
p.write_text(s.replace(old, new))
PY
expect_reject_because "config-disclosure-drift/unreadable-field-declaration" \
  "malformed extracted field row" \
  "$fx/ci/gates/config-disclosure-drift.sh"

# REJECT: the OTHER line-wrap shape, which is the one that walks past an
# emptiness test. Breaking inside the generic leaves the extractor a NON-empty
# truncation (`Option<`), which then reduces to the empty string in the strip
# and was swallowed by the scalar skip list's `''` arm -- a subtree scored a
# leaf at unchanged counts and EXIT=0. Probed on BOTH surface kinds because
# `Option<` empties on either wrapper set while `Vec<` empties only on the wire
# arm, so a config-only probe would leave the wire arm's truncation uncovered.
for _w in config wire; do
  fx="$(cfg_fixture "$CFG_OK")"
  python3 - "$fx" "$_w" <<'PY'
import pathlib, sys
d, which = pathlib.Path(sys.argv[1]), sys.argv[2]
if which == "config":
    p = d / "crates/maknae-config/src/transport.rs"
    old, new = "    pub read_timeout_ms: u64,\n", "    pub read_timeout_ms: Option<\n        Principal,\n    >,\n"
else:
    p = d / "crates/maknae-proto/src/wire.rs"
    old, new = "    pub members: Vec<String>,\n", "    pub members: Vec<\n        WhoamiView,\n    >,\n"
s = p.read_text()
assert s.count(old) == 1, "the %s wrap anchor moved" % which
p.write_text(s.replace(old, new))
PY
  expect_reject_because "config-disclosure-drift/open-angle-wrapped-declaration-$_w" \
    "malformed extracted field row" \
    "$fx/ci/gates/config-disclosure-drift.sh"
done

# REJECT: the struct lookup ERRORS rather than simply not matching. `|| continue`
# could not tell grep's no-match (1) from its error (2), and `2>/dev/null` threw
# the evidence away, so an unreadable tree scored every field a leaf with the
# gate green -- #217's shape one stage later in the same loop. An unreadable
# file under the fixture's `crates/` makes the lookup for `Vec<String` (which
# matches nothing) return 2.
#
# SKIPPED FOR root: `chmod 000` does not stop uid 0 reading the file, so grep
# returns 1 (no match, no error) instead of 2, the branch never fires, and the
# probe would report NEG-FAIL for a reason that is about the runner rather than
# the gate. CI is an unprivileged `ubuntu-latest` runner, but this project ships
# a container surface where root is ordinary.
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [config-disclosure-drift/struct-lookup-error-is-not-a-leaf] running as root; chmod 000 cannot make grep error"
  skipped=$((skipped+1))
else
  fx="$(cfg_fixture "$CFG_OK")"
  printf 'unreadable\n' > "$fx/crates/maknae-config/src/locked.rs"
  chmod 000 "$fx/crates/maknae-config/src/locked.rs"
  expect_reject_because "config-disclosure-drift/struct-lookup-error-is-not-a-leaf" \
    "ERRORED (grep" \
    "$fx/ci/gates/config-disclosure-drift.sh"
  chmod 644 "$fx/crates/maknae-config/src/locked.rs"
fi

# ACCEPT: a FULLY-QUALIFIED wrapper is a scalar leaf, not a dead strip. The
# post-condition above rejects a value that still leads with a strippable
# wrapper, and `std::sync::Arc<String>` reaches that shape only if qualifiers
# are trimmed AFTER the loop -- which is what the pipeline used to do. On `main`
# there was no post-condition, so `std::sync::Arc<String>` reduced to
# `Arc<String` and was accepted as a leaf SILENTLY; the danger appeared only
# once the post-condition was added against the old trim order, where this
# spelling (live house style: `std::ops::RangeInclusive` in transport.rs, `Arc<`
# 60+ times across crates/) hard-failed the gate while telling the maintainer to
# go check a sed flag. This probe pins the corrected order.
fx="$(cfg_fixture "$CFG_OK" '' '' '' 'std::sync::Arc<String>')"
expect_accept "config-disclosure-drift/qualified-wrapper-is-a-leaf" \
  ": 196 paths decided" "$fx/ci/gates/config-disclosure-drift.sh"

# ACCEPT: the config-surface `Vec` exemption holds for the QUALIFIED spelling
# too. Under the old post-loop `s/.*:://`, `Vec<crate::Principal>` reduced to
# `Principal` and was rejected as a subtree on a surface where `Vec` is a leaf
# by the documented exemption -- a live defect the strip reorder fixes, and one
# the unqualified `config-vec-of-struct-is-a-leaf` probe below cannot see.
fx="$(cfg_fixture "$CFG_OK" '' '' '' 'Vec<crate::Principal>')"
expect_accept "config-disclosure-drift/qualified-config-vec-is-still-a-leaf" \
  ": 196 paths decided" "$fx/ci/gates/config-disclosure-drift.sh"

# ACCEPT: the mirror image. `Vec<WorkspaceStruct>` on a CONFIG surface is a
# LEAF -- only a sequence whose element paths are declared is walked;
# undeclared leaves mask -- so demanding coverage there would block legitimate work.
# Unprobed, the exemption was free to not exist: under the leaked variable it
# did not, and every config row was silently held to the wire rule.
fx="$(cfg_fixture "$CFG_OK" '' '' '' 'Vec<Principal>')"
expect_accept "config-disclosure-drift/config-vec-of-struct-is-a-leaf" \
  ": 196 paths decided" "$fx/ci/gates/config-disclosure-drift.sh"

# ACCEPT: the clean fixture passes and reports both counts. Without this every
# rejection above would stay green against a gate that refuses everything.
fx="$(cfg_fixture "$CFG_OK")"
expect_accept "config-disclosure-drift/clean-fixture-passes" ": 196 paths decided, 224 struct fields covered" "$fx/ci/gates/config-disclosure-drift.sh"

fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
c = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/conversation.rs"
old = "pub struct ConversationId(String);\n"
assert c.read_text().count(old) == 1
c.write_text(c.read_text().replace(old, "pub struct ConversationId(Vec<String>);\n"))
PYFIX
expect_reject_because "config-disclosure-drift/leaf-newtype-over-a-non-string" \
  "it is not a String newtype" "$fx/ci/gates/config-disclosure-drift.sh"

fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
w = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/wire.rs"
old = "        conversation: crate::ConversationId,\n    },\n"
assert w.read_text().count(old) == 1
w.write_text(w.read_text().replace(old, "        conversation: crate::ConversationId,\n        cwd: String,\n    },\n"))
PYFIX
expect_reject_because "config-disclosure-drift/leaf-variant-gains-a-field" \
  "a leaf variant has exactly one field" "$fx/ci/gates/config-disclosure-drift.sh"

fx="$(cfg_fixture "$(cfg_manifest "^always${TABCH}conversation_list\.entries\.cwd${TABCH}")")"
expect_reject_because "config-disclosure-drift/nested-surface-field-with-no-decision" \
  "NO recorded disclosure decision" "$fx/ci/gates/config-disclosure-drift.sh"

fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
g = pathlib.Path(sys.argv[1]) / "ci/gates/config-disclosure-drift.sh"
old = '  "crates/maknae-proto/src/conversation.rs|ConversationView|conversation_list.entries|8|wire"\n'
assert g.read_text().count(old) == 1
g.write_text(g.read_text().replace(old, ""))
PYFIX
expect_reject_because "config-disclosure-drift/nested-wire-struct-without-an-entry" \
  "SUBTREE" "$fx/ci/gates/config-disclosure-drift.sh"

fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
w = root / "crates/maknae-proto/src/wire.rs"
old = "    Containment(ContainmentView),\n"
assert w.read_text().count(old) == 1
w.write_text(w.read_text().replace(old, old + "    Token { secret: String },\n"))
g = root / "ci/gates/config-disclosure-drift.sh"
old = '  "Pong|unit"\n'
assert g.read_text().count(old) == 1
g.write_text(g.read_text().replace(old, old + '  "Token|unit"\n'))
PYFIX
expect_reject_because "config-disclosure-drift/one-line-struct-variant-is-not-unit" \
  "is listed 'unit' but carries" "$fx/ci/gates/config-disclosure-drift.sh"


# ACCEPT, against the REAL repo: each gate's reported examined-set is
# CROSS-CHECKED against an independent derivation. Not a baked number -- a
# number measured once asserts only that a fact held at one moment; it churns on
# ordinary work, trains a thoughtless bump, and cannot see an ADDITION that goes
# unscanned, which is the defect this issue is about. Each expectation below is
# computed here by a DIFFERENT mechanism than the gate uses, so the two can only
# agree when the gate is walking the set it is supposed to walk.

# The two `git ls-files` derivations need a real checkout. That is a legitimate
# dependency -- tracked-vs-untracked is exactly what they cross-check, and this
# file already has probes that need `cargo` -- but it must SKIP, not abort:
# without this guard the whole run died mid-way with `fatal: not a git
# repository` on a tree exported without `.git`, taking every later probe and
# the summary line with it. Caught on the Linux test host.
if git -C "$repo_root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  # `git ls-files` against a gate that walks with `find`: tracked files only, so
  # this also pins that the walk does not wander into untracked trees. It walked
  # the gitignored `.claude/worktrees/` before #219 and reported 14 from the main
  # checkout where a worktree reported 7 -- a count that was a property of the
  # developer's filesystem rather than of the repository.
  exp_bi="$(cd "$repo_root" && git ls-files -- '*.sh' '*.mk' 'Makefile' 'makefile' 'GNUmakefile' \
              'justfile' 'Justfile' 'Dockerfile*' '*/Dockerfile*' \
              '.github/workflows/*.yml' '.github/workflows/*.yaml' \
            | grep -v '^ci/gates/' | sort -u | wc -l | tr -d ' ')"
  expect_reported_count "build-invocation/examined-set-matches-git" "ok (" "$exp_bi" \
    "$here/build-invocation-lint.sh" "$repo_root"

  # The gate's OWN exemption pattern is extracted rather than restated, so the
  # derivation cannot drift from the rule it checks.
  ea_exempt="$(sed -n "s/^EXEMPT_RE='\(.*\)'$/\1/p" "$here/external-authority-lint.sh")"
  exp_ea="$(cd "$repo_root" && { git ls-files -- 'design/*.md' 'design/**/*.md'; \
              git ls-files -- AGENTS.md README.md; } \
            | sort -u | grep -Ev "$ea_exempt" | wc -l | tr -d ' ')"
  expect_reported_count "external-authority-lint/examined-set-matches-git" "ok (" "$exp_ea" \
    "$here/external-authority-lint.sh"
else
  echo "neg-skip: [build-invocation/examined-set-matches-git] not a git checkout; the tracked-set derivation needs one"
  echo "neg-skip: [external-authority-lint/examined-set-matches-git] not a git checkout; the tracked-set derivation needs one"
  skipped=$((skipped+2))
fi

# These two derive from files on disk, so they need no checkout.
# `awk` over the table against a gate that reads it line-by-line.
exp_ic="$(cd "$repo_root" && sed 's/\\|//g' packaging/isolation-contract.md | awk -F'|' 'NF-2==5' \
          | grep -cvE '\|[[:space:]]*(Property|:?-{3,})')"
expect_reported_count "isolation-contract/linted-rows-match-the-table" "ok (" "$exp_ic" \
  "$here/isolation-contract-lint.sh" "$repo_root"

# Member manifests on disk against what `cargo metadata` resolved.
exp_p1="$(cd "$repo_root" && ls -d crates/*/Cargo.toml bins/*/Cargo.toml 2>/dev/null | wc -l | tr -d ' ')"
expect_reported_count "p1-manifest/packages-match-the-workspace" "ok (" "$exp_p1" \
  "$here/p1-manifest-lint.sh" "$repo_root"

# ACCEPT, against the REAL repo: config-disclosure-drift's own summary counts.
# Round 8's probes all showed up first as a silent change to these two numbers
# (23 -> 18 struct fields, EXIT=0). A count nobody asserts is a log line, not a
# control; asserting it here means any future silent shrink is a red build.

expect_accept "config-disclosure-drift/real-repo-counts-pinned" \
  ": 210 paths decided, 224 struct fields covered" "$here/config-disclosure-drift.sh"


# #158: a grant's own disclosure inventory must reject new data and type changes.
for change in field variant type; do
  fx="$(cfg_fixture "$CFG_OK")"
  python3 - "$fx" "$change" <<'PYFIX'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/mutation.rs"
s = p.read_text()
old, new = {
    "field": ("pub struct MutationGrant {", "pub struct MutationGrant {\n    pub credential: String,"),
    "variant": ("pub enum MutationScope {", "pub enum MutationScope {\n    Secret { token: String },"),
    "type": ("pub max_effects: u32,", "pub max_effects: String,"),
}[sys.argv[2]]
assert s.count(old) == 1
p.write_text(s.replace(old, new))
PYFIX
  expect_reject_because "mutation-disclosure/new-$change" \
    "mutation grant disclosure inventory differs" "$fx/ci/gates/config-disclosure-drift.sh"
done
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/mutation.rs"
s = p.read_text()
old = "pub struct CategoryEntry {"
assert s.count(old) == 1
p.write_text(s.replace(old, old + "\n    pub credential: String,"))
PYFIX
expect_reject_because "mutation-disclosure/new-field-inside-a-vec-element" \
  "mutation grant disclosure inventory differs" "$fx/ci/gates/config-disclosure-drift.sh"
fx="$(cfg_fixture "$CFG_OK")"
python3 - "$fx" <<'PYFIX'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "crates/maknae-proto/src/wire.rs"
s = p.read_text()
p.write_text(s.replace("MutationAttempt(crate::MutationGrant)", "MutationAttempt(String)"))
PYFIX
expect_reject_because "mutation-disclosure/wrong-payload-type" \
  "authorized-attempt must carry crate::MutationGrant" "$fx/ci/gates/config-disclosure-drift.sh"

# ---- external-authority-lint (#34): no Maknae rule rests on a foreign ADR ----
# The wording IS the control here, so the fixture is a wording fixture.
ea_fixture() { # <line> — a dir (not a repo) holding one normative doc + the root docs
  local fixture; fixture="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fixture/ci/gates" "$fixture/design"
  cp "$here/external-authority-lint.sh" "$fixture/ci/gates/"
  printf '# doc\n\n%s\n' "$1" > "$fixture/design/some-design.md"
  # AGENTS.md / README.md are REQUIRED by the gate (#219): AGENTS.md carries the
  # authority doctrine it enforces, so their absence must fail rather than
  # quietly shrink the corpus. The fixture supplies them so the requirement is
  # enforced and still probeable -- previously their absence here was the whole
  # reason the gate tolerated missing root docs.
  printf '# agents\n' > "$fixture/AGENTS.md"
  printf '# readme\n' > "$fixture/README.md"
  echo "$fixture"
}
fx="$(ea_fixture "Following the Knowledge Lake ADR-0004 authority model, the map separates two concerns.")"
expect_reject "external-authority-lint/unqualified-foreign-adr" "$fx/ci/gates/external-authority-lint.sh"
fx="$(ea_fixture "Microkosmos ADR 0006 defines the dual-client identity pattern used here.")"
expect_reject "external-authority-lint/unqualified-microkosmos-adr" "$fx/ci/gates/external-authority-lint.sh"

# ACCEPT: a QUALIFIED citation passes, and the gate reports what it scanned.
# Same argument as the build-invocation accept probe: two rejections alone
# cannot tell a working gate from one that refuses everything, and this file
# just gained a floor that could make it the latter.
fx="$(ea_fixture "Provenance, never authority: the Knowledge Lake ADR-0004 model informed this.")"
expect_accept "external-authority-lint/qualified-citation-passes" \
  "external-authority-lint: ok" "$fx/ci/gates/external-authority-lint.sh"

# REJECT: the corpus is MISSING (#219). `find design … 2>/dev/null` with a
# trailing `|| true` discarded the error text, the exit status AND the empty
# case at once, so a tree with no `design/` reported `ok` -- clearing every rule
# in the repo by default, in the gate whose entire subject is wording.
fx_nodesign="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$fx_nodesign/ci/gates"
cp "$here/external-authority-lint.sh" "$fx_nodesign/ci/gates/"
expect_reject_because "external-authority-lint/missing-corpus-is-refused" \
  "could not list design/" \
  "$fx_nodesign/ci/gates/external-authority-lint.sh"

# REJECT: the corpus collapses to nothing through an OVER-BROAD EXEMPTION.
# `find` reports zero matches as SUCCESS, so reading its status cannot catch an
# empty corpus and the floor is what does. Now that the root documents are
# required, an empty `design/` alone can no longer reach the floor (that is the
# `missing-root-document` probe above) -- the reachable cause is an exemption
# pattern that swallows everything, which is what this mutates the fixture's own
# gate copy to produce. Probing the floor through the path it can actually be
# reached by, rather than one an earlier check now intercepts.
fx_empty="$(ea_fixture "Provenance, never authority: the Knowledge Lake ADR-0004 model informed this.")"
python3 - "$fx_empty" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "ci/gates/external-authority-lint.sh"
s = p.read_text()
old = "EXEMPT_RE='^(design/reference-implementation-autopsy\\.md|design/reviews/|design/adr/README\\.md)'"
assert s.count(old) == 1, "the EXEMPT_RE anchor moved"
p.write_text(s.replace(old, "EXEMPT_RE='.'"))
PY
expect_reject_because "external-authority-lint/zero-files-scanned-is-refused" \
  "scanned ZERO files" \
  "$fx_empty/ci/gates/external-authority-lint.sh"

# REJECT: a required root document is gone (#219). `AGENTS.md` carries the
# authority doctrine this gate enforces; losing it used to shrink the corpus
# silently because `ls … 2>/dev/null || true` tolerated its absence.
fx="$(ea_fixture "Provenance, never authority: the Knowledge Lake ADR-0004 model informed this.")"
rm -f "$fx/AGENTS.md"
expect_reject_because "external-authority-lint/missing-root-document-is-refused" \
  "required root document(s) absent" \
  "$fx/ci/gates/external-authority-lint.sh"

# REJECT: a corpus file `find` listed but `grep` cannot read (#219). `< <(grep …
# || true)` collapsed grep's ERROR (2) into its no-match (1), so an unreadable
# doc carrying a real unqualified citation was cleared at rc 0 -- while the
# success line counted it as scanned. SKIPPED FOR root, which reads a 000 file
# regardless.
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [external-authority-lint/unreadable-doc-is-not-cleared] running as root; chmod 000 cannot make grep fail"
  skipped=$((skipped+1))
else
  fx="$(ea_fixture "Provenance, never authority: the Knowledge Lake ADR-0004 model informed this.")"
  printf '# hidden\n\nFollowing the Knowledge Lake ADR-0004 authority model, this rests on it.\n' \
    > "$fx/design/unreadable.md"
  chmod 000 "$fx/design/unreadable.md"
  expect_reject_because "external-authority-lint/unreadable-doc-is-not-cleared" \
    "could not read" \
    "$fx/ci/gates/external-authority-lint.sh"
  chmod 644 "$fx/design/unreadable.md"
fi

# ---------------------------------------------------------------------------
# authz-composition-drift (ADR-0008 decision 1; #154 / #148). A gate whose whole
# purpose is "the baseline cannot be removed" must be SEEN rejecting each way of
# removing it. One minimal fixture, at least one corruption per `fail(` CALL
# SITE the gate has, and two clean accepts. DERIVED, not counted by hand (round
# 4 found the hand count wrong twice): the gate has 27 `fail(` sites; the
# 39 probes below map onto every one of them by their `why` substring
# (a probe's `why` is a literal substring of exactly the message it targets),
# and the three parameterized sites -- `missing <file>`, `missing <base>/` and
# the constructor class of check 6 -- are probed once per parameter value
# (4 files, 2 bases, 3 constructors). A probe whose `why`
# matches no site, or a site no probe matches, is the failure this note is
# guarding against; re-derive after any edit to either file.
composition_fixture() { # -> prints the fixture root; a MINIMAL tree the gate accepts
  local f; f="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$f/ci/gates" "$f/crates/maknae-kernel/src" "$f/crates/maknae-authz-basic/src" "$f/crates/maknae-config/src" "$f/crates/maknae-vault/src" "$f/bins/maknaed/src"
  cp "$here/authz-composition-drift.sh" "$f/ci/gates/"
  cat > "$f/crates/maknae-kernel/src/run.rs" <<'RS'
fn boot() {
    let (authorizer, principal) = match authz_boot_gate(dir, p) { Ok(x) => x, Err(e) => return };
    // from the gate's own return value; a `;` in a comment is not a boundary
    let authorizer = crate::composition::build_pdp(&boot, authorizer);
    let composition_rec = make_record(
        "boot",
        &host,
        "authz",
        None,
        "permit",
        &format!("authorization composition: {name}; system: {sys}; ceiling: {lvl}; sensitive: {} host entries", n),
        "authorized",
    );
    if let Err(e) = sink.emit_within(&composition_rec, AUDIT_APPEND_TIMEOUT).await { eprintln!("{e}"); }
}
#[cfg(test)]
mod tests {}
RS
  cat > "$f/crates/maknae-kernel/src/composition.rs" <<'RS'
pub struct Composition<B: Baseline> {
    baseline: B,
    ceiling: CeilingAuthorizer,
    sensitive: SensitiveOperand,
    partition: PartitionOperand,
}
fn operands(&self) -> [&dyn Authorizer; 4] {
    [&self.baseline, &self.ceiling, &self.sensitive, &self.partition]
}
fn operands_with(&self) -> [&dyn Authorizer; 4] {
    let sensitive = SensitiveAuthorizer::new(snap.sensitive());
    [base, &self.ceiling, sensitive, &self.partition]
}
#[cfg(test)]
mod tests {}
RS
  printf 'pub const SENSITIVE_BACKEND_NAME: &str = "maknae-sensitive";\npub struct SensitiveAuthorizer;\nimpl SensitiveAuthorizer { pub fn new() -> Self { SensitiveAuthorizer } }\nfn own() { let _ = SensitiveAuthorizer::new(); }\n#[cfg(test)]\nmod tests {}\n' > "$f/crates/maknae-kernel/src/sensitive_authz.rs"
  printf 'const LAKE_SECTION: &str = "lake";\n' > "$f/crates/maknae-kernel/src/boot.rs"
  # The defining file for the ceiling operand: its own `new` is exempt BY PATH (check 6).
  printf 'pub struct CeilingAuthorizer;\nimpl CeilingAuthorizer { pub fn new() -> Self { CeilingAuthorizer } }\nfn own() { let _ = CeilingAuthorizer::new(); }\n#[cfg(test)]\nmod tests {}\n' > "$f/crates/maknae-kernel/src/ceiling_authz.rs"
  cat > "$f/crates/maknae-authz-basic/src/lib.rs" <<'RS'
pub trait Baseline: Authorizer + sealed::Sealed + Send + Sync + 'static {}
mod sealed { pub trait Sealed {} }
impl sealed::Sealed for BasicAuthorizer {}
impl Baseline for BasicAuthorizer {}
RS
  printf 'const SECTION: &str = "audit";\n' > "$f/crates/maknae-config/src/lib.rs"
  printf 'pub const VAULT_SECTION: &str = "vault";\n' > "$f/crates/maknae-vault/src/config.rs"
  printf 'fn main() {}\n' > "$f/bins/maknaed/src/main.rs"
  printf '%s' "$f"
}
composition_reject() { # <label> <expected-FAIL-substring> <python-patch-over-fixture>
  local label="$1" why="$2" patch="$3" f
  f="$(composition_fixture)"
  python3 - "$f" <<PY
import sys, pathlib, re
root = pathlib.Path(sys.argv[1])
$patch
PY
  expect_reject_because "authz-composition-drift/$label" "$why" "$f/ci/gates/authz-composition-drift.sh" "$f"
}
# check 1 -- construction
composition_reject "conditional-construction" "construction must be unconditional" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("let authorizer = crate::composition::build_pdp(", "let authorizer = if cfg.use_basic { crate::composition::build_pdp("))'
composition_reject "baseline-from-config-not-gate" "the boot gate's \`authorizer\` binding" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("build_pdp(&boot, authorizer)", "build_pdp(&boot, selected_backend)"))'
composition_reject "ceiling-not-from-boot" "fed \`&boot\`" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("build_pdp(&boot, authorizer)", "build_pdp(&some_other_config, authorizer)"))'
composition_reject "direct-construction-in-run" "must go through \`build_pdp\`" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("#[cfg(test)]", "fn other() { let _ = crate::composition::Composition::new(a, b); }\n#[cfg(test)]"))'
composition_reject "two-call-sites" "expected exactly ONE production" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("#[cfg(test)]", "fn other() { let x = build_pdp(&b, a); }\n#[cfg(test)]"))'
composition_reject "gate-does-not-precede" "does not precede the composition" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("match authz_boot_gate(dir, p)", "match some_other_source(dir, p)"))'
# check 2 -- the fields
composition_reject "optional-baseline-field" "absent state expressible" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("baseline: B,", "baseline: Option<B>,"))'
composition_reject "vector-baseline" "absent state expressible" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("baseline: B,", "baseline: Vec<Box<dyn Authorizer>>,"))'
composition_reject "no-baseline-bound" "no \`pub struct Composition<B: Baseline>" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("Composition<B: Baseline>", "Composition<B>"))'
composition_reject "baseline-field-removed" "no named \`baseline\` field" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("    baseline: B,\n", ""))'
composition_reject "optional-ceiling-field" "must be the bare \`CeilingAuthorizer\`" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("ceiling: CeilingAuthorizer,", "ceiling: Option<CeilingAuthorizer>,"))'
composition_reject "composition-file-missing" "missing crates/maknae-kernel/src/composition.rs" \
  '(root/"crates/maknae-kernel/src/composition.rs").unlink()'
composition_reject "ceiling-field-removed" "no named \`ceiling\` field" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("    ceiling: CeilingAuthorizer,\n", ""))'
# check 3 -- the sealed trait
composition_reject "unsealed-trait" "not bounded by" \
  'p=root/"crates/maknae-authz-basic/src/lib.rs"; p.write_text(p.read_text().replace("Authorizer + sealed::Sealed +", "Authorizer +"))'
composition_reject "foreign-baseline-impl" "outside the owning crate" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text()+"impl Baseline for VendorPdp {}\n")'
composition_reject "third-impl-in-owning-crate" "not one of the two permitted baselines" \
  'p=root/"crates/maknae-authz-basic/src/lib.rs"; p.write_text(p.read_text()+"impl Baseline for LenientAuthorizer {}\n")'
composition_reject "basic-impl-absent" "impl Baseline for BasicAuthorizer\` is absent" \
  'p=root/"crates/maknae-authz-basic/src/lib.rs"; p.write_text(p.read_text().replace("impl Baseline for BasicAuthorizer {}\n", ""))'
# check 4 -- config vocabulary, INSIDE and OUTSIDE maknae-config. The second
# probe appends a section CONSTANT to kernel boot.rs; what the gate matches is
# its "backend" literal -- the probe proves the SCAN REACHES that file, not that
# the gate understands section registration.
composition_reject "config-names-the-pdp" "configuration expresses extensions only" \
  'p=root/"crates/maknae-config/src/lib.rs"; p.write_text(p.read_text()+"const K: &str = \"authz_backend\";\n")'
composition_reject "section-const-outside-config-crate" "configuration expresses extensions only" \
  'p=root/"crates/maknae-kernel/src/boot.rs"; p.write_text(p.read_text()+"const AUTHZ_BACKEND_SECTION: &str = \"backend\";\n")'
composition_reject "web-search-key-named-backend" "configuration expresses extensions only" \
  'p=root/"crates/maknae-config/src/web.rs"; p.write_text("const SEARCH_KEYS: [&str; 2] = [\"backend\", \"url\"];\n")'
# check 5 -- boot-time evidence
composition_reject "evidence-emit-removed" "constructed but never EMITTED" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("    if let Err(e) = sink.emit_within(&composition_rec, AUDIT_APPEND_TIMEOUT).await { eprintln!(\"{e}\"); }\n", ""))'
composition_reject "evidence-emit-unbounded" "never EMITTED within a bound" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("sink.emit_within(&composition_rec, AUDIT_APPEND_TIMEOUT)", "sink.emit(&composition_rec)"))'
composition_reject "evidence-emit-commented-out" "never EMITTED within a bound" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("    if let Err(e) = sink.emit_within(&composition_rec, AUDIT_APPEND_TIMEOUT).await { eprintln!(\"{e}\"); }\n", "    // sink.emit_within(&composition_rec, AUDIT_APPEND_TIMEOUT).await;\n"))'
composition_reject "run-file-missing" "missing crates/maknae-kernel/src/run.rs" \
  '(root/"crates/maknae-kernel/src/run.rs").unlink()'
composition_reject "basic-lib-missing" "missing crates/maknae-authz-basic/src/lib.rs" \
  '(root/"crates/maknae-authz-basic/src/lib.rs").unlink()'
composition_reject "bin-names-the-pdp" "configuration expresses extensions only" \
  'p=root/"bins/maknaed/src/main.rs"; p.write_text(p.read_text()+"const K: &str = \"pdp\";\n")'
composition_reject "crates-dir-missing" "missing crates/ -- the production scan" \
  'import shutil; shutil.rmtree(root/"crates")'
composition_reject "bins-dir-missing" "missing bins/" \
  'import shutil; shutil.rmtree(root/"bins")'
composition_reject "evidence-reason-lacks-system-and-ceiling" "must carry '; system:" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("; system: {sys}; ceiling: {lvl}", ""))'
composition_reject "evidence-reason-lacks-the-sensitive-count" "must carry '; sensitive: {} host entries'" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(p.read_text().replace("; sensitive: {} host entries", ""))'
composition_reject "sensitive-field-removed" "no named \`sensitive\` field" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("    sensitive: SensitiveOperand,\n", ""))'
composition_reject "optional-sensitive-field" "must be the bare \`SensitiveOperand\`" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("sensitive: SensitiveOperand,", "sensitive: Option<SensitiveOperand>,"))'
composition_reject "sensitive-missing-from-the-named-operands" "\`operands()\` must list" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace(", &self.sensitive, &self.partition]", ", &self.partition]"))'
composition_reject "sensitive-missing-from-the-decision-fold" "\`operands_with\` must fold" \
  'p=root/"crates/maknae-kernel/src/composition.rs"; p.write_text(p.read_text().replace("[base, &self.ceiling, sensitive, &self.partition]", "[base, &self.ceiling, &self.partition]"))'
composition_reject "sensitive-operand-renamed" "must name itself \`maknae-sensitive\`" \
  'p=root/"crates/maknae-kernel/src/sensitive_authz.rs"; p.write_text(p.read_text().replace("\"maknae-sensitive\"", "\"vendor\""))'
composition_reject "sensitive-file-missing" "missing crates/maknae-kernel/src/sensitive_authz.rs" \
  '(root/"crates/maknae-kernel/src/sensitive_authz.rs").unlink()'
# check 6 -- constructor call sites outside the defining files
composition_reject "composition-new-in-another-kernel-module" "calls \`Composition::new(\` outside its defining file" \
  'p=root/"crates/maknae-kernel/src/boot.rs"; p.write_text(p.read_text()+"fn shadow() { let _ = crate::composition::Composition::new(a, b); }\n")'
composition_reject "ceiling-new-in-a-bin" "calls \`CeilingAuthorizer::new(\` outside its defining file" \
  'p=root/"bins/maknaed/src/main.rs"; p.write_text(p.read_text()+"fn shadow() { let _ = maknae_kernel::CeilingAuthorizer::new(c, p); }\n")'
composition_reject "sensitive-new-in-another-kernel-module" "calls \`SensitiveAuthorizer::new(\` outside its defining file" \
  'p=root/"crates/maknae-kernel/src/boot.rs"; p.write_text(p.read_text()+"fn shadow() { let _ = crate::sensitive_authz::SensitiveAuthorizer::new(&list); }\n")'
composition_reject "evidence-record-removed" "boot composition evidence record" \
  'p=root/"crates/maknae-kernel/src/run.rs"; p.write_text(re.sub(r"    let composition_rec = make_record\(.*?\n    \);\n", "", p.read_text(), flags=re.S))'
f="$(composition_fixture)"; expect_accept "authz-composition-drift/clean-fixture" "authz-composition-drift: ok" "$f/ci/gates/authz-composition-drift.sh" "$f"
# A commented-out or test-module construction is NOT a site (comments blanked; production half only).
f="$(composition_fixture)"; python3 - "$f" <<'PYFIX'
import sys, pathlib
p = pathlib.Path(sys.argv[1]) / "crates/maknae-kernel/src/boot.rs"
p.write_text(p.read_text() + "// let _ = Composition::new(a, b);\n/* CeilingAuthorizer::new(c, p) */\n#[cfg(test)]\nmod tests { fn t() { let _ = crate::composition::Composition::new(a, b); } }\n")
PYFIX
expect_accept "authz-composition-drift/commented-or-test-construction-is-not-a-site" "authz-composition-drift: ok" "$f/ci/gates/authz-composition-drift.sh" "$f"
expect_accept "authz-composition-drift/real-repo" "authz-composition-drift: ok" "$here/authz-composition-drift.sh" "$here/../.."

# ---- containment-ordering (#165): containment is decided before any class arm, and the
# ---- identity hop reads `contained` before `binds`.
CLEAN_LIB='fn decide_on() {
    let d = decide::decide_loaded_cited(snap.loaded(), principal, req);
}
'
ordering_fixture() { # <decide.rs body> <binding.rs body> [lib.rs body]
  local f
  f="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$f/ci/gates" "$f/crates/maknae-authz-basic/src"
  cp "$here/containment-ordering.sh" "$f/ci/gates/"
  printf '%s' "$1" > "$f/crates/maknae-authz-basic/src/decide.rs"
  printf '%s' "$2" > "$f/crates/maknae-authz-basic/src/binding.rs"
  printf '%s' "${3-$CLEAN_LIB}" > "$f/crates/maknae-authz-basic/src/lib.rs"
  git -C "$f" init -q
  git -C "$f" add .
  echo "$f"
}
USES='use crate::role::Role;
use maknae_security::{AttrValue, Attributes, Obligation, Request as SecRequest, Verdict};
'
SIG='pub(crate) fn decide_loaded_cited(
    lp: &LoadedPolicy,
    principal: &maknae_config::Principal,
    req: &SecRequest,
) -> Decided {
'
CHANNEL_REFUSAL='    if let Some(reason) = channel_refusal(&lp.agents, uid, req) {
        return undecided(Verdict::Deny { reason });
    }
'
PRELUDE='    let undecided = |verdict| Decided {
        verdict,
        role: None,
        cited: None,
    };
    let uid: Option<u32> = match req.subject.0.get(SUBJECT_UID) {
        None => None,
        Some(AttrValue::Int(i)) => match u32::try_from(*i) {
            Ok(u) => Some(u),
            Err(_) => return undecided(Verdict::Indeterminate),
        },
        Some(_) => return undecided(Verdict::Indeterminate),
    };
    let Some(uid) = uid else {
        return undecided(Verdict::Indeterminate);
    };
    if let Some(reason) = plane_refusal(req) {
        return undecided(Verdict::Deny { reason });
    }
    if class_of(&req.action.0) == Some(Class::Kernel) {
        return undecided(kernel_decided(req));
    }
'"$CHANNEL_REFUSAL"
CITED_HEAD="${SIG}${PRELUDE}"
ROLE_MATCH='    let role = match lp.roles.role_for(uid, principal.uid) {
        Resolution::Role(r) => r,
        Resolution::NoRole => {
            return undecided(Verdict::NotApplicable {
                note: Some("subject resolves to no role".into()),
            })
        }
    };
    let class = class_of(&req.action.0);
'
MATCH_LINE='    let (verdict, cited) = match role {
'
ADV_ARM='        Role::Adversary => (Verdict::Deny { reason: "contained".into() }, None),'
CLASS_ARMS='        Role::Guest | Role::User => match class {
            _ => na(),
        },
        Role::Admin => match class {
            _ => na(),
        },
'
MATCH_CLOSE='    };
'
TAIL='    Decided {
        verdict,
        role: Some(role.key()),
        cited,
    }
}
'
WITH_ROLE='pub(crate) fn decide_loaded_with_role(lp: &LoadedPolicy, principal: &Principal, req: &SecRequest) -> (Verdict, Option<&'"'"'static str>) {
    let d = decide_loaded_cited(lp, principal, req);
    (d.verdict, d.role)
}
'
CLEAN_DECIDE="${USES}${WITH_ROLE}${CITED_HEAD}${ROLE_MATCH}${MATCH_LINE}${ADV_ARM}
${CLASS_ARMS}${MATCH_CLOSE}${TAIL}"
before_adversary() { printf '%s' "${CLEAN_DECIDE/"$ADV_ARM"/"$1
$ADV_ARM"}"; }
with_prelude() { printf '%s' "${CLEAN_DECIDE/"$PRELUDE"/"$PRELUDE$1"}"; }
between() { printf '%s' "${CLEAN_DECIDE/"$MATCH_LINE"/"$1$MATCH_LINE"}"; }
B_ROLE_FOR='    pub(crate) fn role_for(&self, uid: u32, principal_uid: u32) -> Resolution {
        if self.graph.out_edges(subject.id, CONTAINED).next().is_some() {
            return Resolution::Role(Role::Adversary);
        }
        self.graph.out_edges(subject.id, BINDS).next()
    }
'
B_ASB='    pub(crate) fn as_subject_bindings(&self) -> Option<Vec<SubjectBinding>> {
        let role = if self.graph.out_edges(s.id, CONTAINED).next().is_some() {
            Some(ADVERSARY.to_string())
        } else {
            self.graph.out_edges(s.id, BINDS).next()
        };
    }
'
B_ENTRIES='    pub(crate) fn entries(&self) -> Option<Vec<ListedSubject>> {
        let entry = if carried {
            carried_forward()
        } else if self.graph.out_edges(s.id, CONTAINED).next().is_some() {
            ListedSubject {
                uid: Some(uid),
                names: claimed,
                state: SubjectState::Contained,
            }
        } else {
            self.graph.out_edges(s.id, BINDS).next()
        };
    }
'
B_DELEGATOR='impl Roles {
    pub(crate) fn role_for(&self, uid: u32, principal_uid: u32) -> Resolution {
        match self {
            #[cfg(test)]
            Roles::File(r) => r.role_for(uid, principal_uid),
            Roles::Graph(g) => g.role_for(uid, principal_uid),
        }
    }
}
'
binding_with() { # <role_for> <as_subject_bindings> <entries> [extra]
  printf '%s' "impl GraphBindings {
$1$2$3}
${B_DELEGATOR}${4-}"
}
CLEAN_BINDING="$(binding_with "$B_ROLE_FOR" "$B_ASB" "$B_ENTRIES")"
HIDDEN_ARM='        _ => (permit(), None),'
ordering_probe() { # <label> <expected> <decide> [binding] [lib]
  local f
  f="$(ordering_fixture "$3" "${4-$CLEAN_BINDING}" "${5-$CLEAN_LIB}")"
  expect_reject_because "containment-ordering/$1" "$2" "$f/ci/gates/containment-ordering.sh" "$f"
}
ordering_accept() { # <label> <decide> [binding]
  local f
  f="$(ordering_fixture "$2" "${3-$CLEAN_BINDING}")"
  expect_accept "containment-ordering/$1" "containment-ordering: ok" "$f/ci/gates/containment-ordering.sh" "$f"
}

ordering_accept clean-fixture "$CLEAN_DECIDE"
ordering_accept guarded-role-arms-before-adversary-are-allowed "$(before_adversary '        Role::Admin | Role::User if req.action.0 == "fs.read" => fs(),')"
ordering_accept a-wrapped-guard-before-adversary-is-allowed "$(before_adversary '        Role::Admin | Role::User
            if matches!(
                req.action.0.as_str(),
                "fs.read" | "fs.write"
            ) =>
        {
            fs()
        }')"
ordering_accept a-trailing-test-module-is-not-read "${CLEAN_DECIDE}#[cfg(test)]
mod tests {
    const S: &str = r\"}\";
}
"
ordering_accept multibyte-and-escaped-char-literals-lex "$(before_adversary "        Role::Admin if c == '가' || c == '\\'' || c == '\\\\' => ok(),")"

ordering_probe adversary-after-a-class-arm "Role::Adversary must precede" "${USES}${WITH_ROLE}${CITED_HEAD}${ROLE_MATCH}${MATCH_LINE}${CLASS_ARMS}${ADV_ARM}
${MATCH_CLOSE}${TAIL}"
ordering_probe adversary-arm-missing "exactly one Role::Adversary arm" "${CLEAN_DECIDE/"$ADV_ARM"/}"
ordering_probe a-second-class-return-before-roles "differs from its skeleton at \`ifclass_of(&req.action.0)==Some(Class::A" "$(with_prelude "    if class_of(&req.action.0) == Some(Class::Admin) {
        return undecided(permit());
    }
")"
ordering_probe a-statement-after-the-channel-refusal "differs from its skeleton at \`ifreq.action.0==\"\"{returnundecided(permi" "$(with_prelude '    if req.action.0 == "admin.whoami" {
        return undecided(permit());
    }
')"
NO_REFUSAL="${CLEAN_DECIDE/"$CHANNEL_REFUSAL"/}"
ordering_probe the-channel-refusal-after-role-resolution "differs from its skeleton at \`<end>\`" "${NO_REFUSAL/"$MATCH_LINE"/"$CHANNEL_REFUSAL$MATCH_LINE"}"
ordering_probe a-permit-before-roles "differs from its skeleton at \`ifprincipal.uid==0{" "$(with_prelude '    if principal.uid == 0 {
        return undecided(permit());
    }
')"
for case in 'wildcard|        _ if req.action.0 == "liveness.ping" => permit(),|_ if req.action.0 == ""' \
            'binding-pattern|        r if r.key() == "admin" => permit(),|r if r.key() == ""' \
            'adversary-in-list|        Role::Admin | Role::Adversary => permit(),|Role::Admin | Role::Adversary' \
            'adversary-on-a-continuation-line|        Role::Admin
            | Role::Adversary => permit(),|Role::Admin | Role::Adversary' \
            'two-arms-on-one-line|        Role::Admin => (x(), None), _ => (permit(), None),|: `_`' \
            'an-arm-indented-as-a-body|        Role::Admin => (x(), None),
            _ => (permit(), None),|: `_`'; do
  label="${case%%|*}"; rest="${case#*|}"; arm="${rest%|*}"; want="${rest##*|}"
  ordering_probe "arm-before-adversary-$label" "an arm before Role::Adversary must name roles other than Adversary (line" "$(before_adversary "$arm")"
  ordering_probe "arm-before-adversary-$label-names-the-pattern" "$want" "$(before_adversary "$arm")"
done
ordering_probe a-guarded-adversary-arm "must not carry a guard" "${CLEAN_DECIDE/Role::Adversary =>/Role::Adversary if false =>}"
ordering_probe an-attribute-on-the-adversary-arm "an attribute inside decide_loaded_cited" "$(before_adversary '        #[cfg(any())]')"
nested='        Role::Guest => match x {
            Role::Adversary => (Verdict::Deny { reason: "".into() }, None),
        },'
ordering_probe a-nested-adversary-arm "is not an arm of \`match role {\`" "${CLEAN_DECIDE/"$ADV_ARM"/"$nested"}"
ordering_probe the-adversary-arm-reads-the-request "the Role::Adversary arm must decide without reading the request" "${CLEAN_DECIDE/"$ADV_ARM"/        Role::Adversary => if req.action.0 == \"liveness.ping\" { (Verdict::Deny { reason: \"\".into() }, None) } else { (Verdict::Deny { reason: \"\".into() }, None) },}"
ordering_probe the-adversary-arm-permits "the Role::Adversary arm must be a Verdict::Deny and never a permit" "${CLEAN_DECIDE/"$ADV_ARM"/        Role::Adversary => (Verdict::Permit { obligations: vec![] }, None),}"
ordering_probe a-class-return-between-roles-and-the-match "(line 46: \`if class == Some(Class::Liveness) {\`)" "$(between '    if class == Some(Class::Liveness) {
        return undecided(permit());
    }
')"
ordering_probe a-role-key-match-between-roles-and-the-match "(line 46: \`match role.key() {\`)" "$(between '    match role.key() {
        "adversary" => return undecided(permit()),
        _ => {}
    }
')"
ordering_probe the-resolved-role-is-rewritten "(line 38: \`Resolution::Role(_) => Role::Admin,\`)" "${CLEAN_DECIDE/Resolution::Role(r) => r,/Resolution::Role(_) => Role::Admin,}"
ordering_probe the-role-is-rebound "the role is rebound outside its role_for(" "$(between '    let role = Role::Admin;
')"
ordering_probe the-role-is-rebound-by-a-tuple "(line 46: \`let (role, _) = (lp.default(), 0);\`)" "$(between '    let (role, _) = (lp.default(), 0);
')"
ordering_probe the-role-is-shadowed-by-an-at-pattern "role is bound by a closure, a pattern or an arm" "$(before_adversary '        role @ Role::Admin => permit(),')"
ordering_probe the-role-is-a-closure-parameter "role is bound by a closure, a pattern or an arm" "$(with_prelude '    let f = |role: Role| role;
')"
ordering_probe the-match-line-is-not-exact "the \`match role {\` line must be \`let (verdict, cited) = match role {\`" "${CLEAN_DECIDE/let (verdict, cited) = match role/let (verdict, cited, _) = match role}"
ordering_probe the-role-for-line-is-not-exact "the role_for( line must be" "${CLEAN_DECIDE/let role = match lp.roles.role_for(uid, principal.uid)/let role = match lp.roles.role_for(uid, principal.uid).or_admin()}"
ordering_probe a-post-match-override "must end in exactly \`Decided { verdict, role: Some(role.key()), cited }\`" "${CLEAN_DECIDE/"$TAIL"/    let verdict = if req.action.0 == \"liveness.ping\" { permit() } else { verdict };
$TAIL}"
ordering_probe the-match-does-not-close-plainly "must close with \`};\`" "${CLEAN_DECIDE/"$MATCH_CLOSE$TAIL"/    }.or_permit();
$TAIL}"
ordering_probe a-second-decide-definition "expected exactly one fn decide_loaded_cited" "${CLEAN_DECIDE}fn decide_loaded_cited() {}
"
ordering_probe with-role-does-not-call-cited "decide_loaded_with_role must call decide_loaded_cited(lp, principal, req)" "${CLEAN_DECIDE/let d = decide_loaded_cited(lp, principal, req);/let d = decide_real(lp, principal, req);}"
ordering_probe an-attribute-above-decide "an attribute above fn decide_loaded_cited" "${CLEAN_DECIDE/"$SIG"/#[inline]
$SIG}"
ordering_probe a-column-0-cfg-decoy "a column-0 #[cfg outside the test module" "#[cfg(any())]
${CLEAN_DECIDE}"
ordering_probe a-cfg-test-not-opening-mod-tests "is not followed by \`mod tests {\`" "${CLEAN_DECIDE/"$SIG"/#[cfg(test)]
$SIG}"
ordering_probe code-after-the-test-module "code follows the test module" "#[cfg(test)]
mod tests {
}
${CLEAN_DECIDE}"
ordering_probe prelude-uid-from-the-principal "differs from its skeleton at \`letuid=principal.uid;" "$(with_prelude '    let uid = principal.uid;
')"
ordering_probe prelude-uid-swapped "differs from its skeleton at \`letuid=ifuid==7{8}else{uid};" "$(with_prelude '    let uid = if uid == 7 { 8 } else { uid };
')"
ordering_probe prelude-undecided-permits "differs from its skeleton at \`_verdict|Decided{verdict:permit_with_aud" "${CLEAN_DECIDE/let undecided = |verdict| Decided \{
        verdict,/let undecided = |_verdict| Decided \{
        verdict: permit_with_audit(),}"
ordering_probe prelude-kernel-if-extended "differs from its skeleton at \`elseifreq.action.0==\"\"{" "${CLEAN_DECIDE/"        return undecided(kernel_decided(req));
    }
"/"        return undecided(kernel_decided(req));
    } else if req.action.0 == \"liveness.ping\" {
        return undecided(permit_with_audit());
    }
"}"
ordering_probe mod-role-inline "decide.rs declares \`mod Role\`" "${CLEAN_DECIDE}mod Role {
    pub const Adversary: u8 = 0;
}
"
ordering_probe mod-role-file "decide.rs declares \`mod Role\`" "${CLEAN_DECIDE}pub(crate) mod Role;
"
ordering_probe a-local-role-type "decide.rs defines its own Role" "${CLEAN_DECIDE}enum Role { Admin }
"
ordering_probe a-rename-to-role "decide.rs renames something to Role" "${CLEAN_DECIDE/use crate::role::Role;/use crate::other::Fake as Role;}"
ordering_probe a-glob-of-role-variants "decide.rs glob-imports the variants of Role" "${CLEAN_DECIDE}use crate::role::Role::*;
"
ordering_probe a-rename-to-a-role-variant "decide.rs renames something to a role variant name" "${CLEAN_DECIDE}use crate::role::Role::Admin as Adversary;
"
ordering_probe a-second-role-import-in-a-fn "decide.rs must import Role exactly once" "${CLEAN_DECIDE}fn helper() {
    use crate::other::Role;
}
"
ordering_probe mod-verdict "decide.rs declares \`mod Verdict\`" "${CLEAN_DECIDE}mod Verdict {}
"
ordering_probe a-second-verdict-import-in-a-fn "decide.rs must import Verdict exactly once" "${CLEAN_DECIDE}fn helper() {
    use crate::fake::Verdict;
}
"
ordering_probe lib-spaced-path "lib.rs references decide::decide_real, which is not on its allowlist (near line 2)" "$CLEAN_DECIDE" "$CLEAN_BINDING" "${CLEAN_LIB/decide::decide_loaded_cited/decide :: decide_real}
"
ordering_probe lib-path-broken-after-the-colons "lib.rs references decide::decide_real, which is not on its allowlist (near line 3)" "$CLEAN_DECIDE" "$CLEAN_BINDING" "fn other() {}
${CLEAN_LIB/decide::decide_loaded_cited/decide::
        decide_real}
"
swap='mod inner {
    #[cfg(any())]
    use crate::role::Role;
}
mod r#Role {
    pub const Admin: u8 = 0;
}'
ordering_probe a-raw-identifier-mod-role-swap "decide.rs declares \`mod Role\`" "${CLEAN_DECIDE/use crate::role::Role;/$swap}"
ordering_probe a-cfgd-out-canonical-import "decide.rs has a #[cfg below column 0 at line 1" "${CLEAN_DECIDE/use crate::role::Role;/mod dead { #[cfg(any())] use crate::role::Role; \}
}"
ordering_probe an-inline-module-in-decide "decide.rs declares an inline module \`dead\` at line 1" "${CLEAN_DECIDE/use crate::role::Role;/mod dead { #[cfg(any())] use crate::role::Role; \}
}"
ordering_probe lib-calls-through-a-const-fn-pointer "lib.rs references decide::ENTRY, which is not on its allowlist" "${CLEAN_DECIDE}pub(crate) const ENTRY: fn(&LoadedPolicy, &maknae_config::Principal, &SecRequest) -> Decided = decide_real;
" "$CLEAN_BINDING" "${CLEAN_LIB/decide::decide_loaded_cited/decide::ENTRY}
"
ordering_probe lib-calls-a-raw-identifier "lib.rs references decide::decide_real, which is not on its allowlist (near line 2)" "$CLEAN_DECIDE" "$CLEAN_BINDING" "${CLEAN_LIB/decide::decide_loaded_cited/decide::r#decide_real}
"
ordering_probe lib-calls-a-renamed-decision "lib.rs references decide::decide_real, which is not on its allowlist" "$CLEAN_DECIDE" "$CLEAN_BINDING" "${CLEAN_LIB/decide_loaded_cited/decide_real}
"
ordering_probe lib-never-calls-decide "lib.rs never calls decide::decide_loaded_cited(" "$CLEAN_DECIDE" "$CLEAN_BINDING" 'fn decide_on() {}
'
ordering_probe lib-imports-from-decide "lib.rs imports from decide" "$CLEAN_DECIDE" "$CLEAN_BINDING" "use crate::decide::*;
${CLEAN_LIB}"
for prefix in 'r' 'br' 'cr' 'br#'; do
  close='"'; [ "$prefix" = 'br#' ] && close='"#'
  ordering_probe "a-${prefix//#/hash}-string-fails-closed" "raw string literal (prefix ${prefix})" "$(before_adversary "        Role::Admin if s == ${prefix}\"\\${close} => ok(),
${HIDDEN_ARM}
        Role::User if t == \"\" => ok(),")"
done
ordering_probe an-escaped-quote-char-cannot-hide-an-arm "(line 48: \`_\`)" "$(before_adversary "        Role::Admin if [c] == ['\\'','\"'] => ok(),
${HIDDEN_ARM}
        Role::User if t == \"\" => ok(),")"
f="$(ordering_fixture "$CLEAN_DECIDE" "$CLEAN_BINDING")"
rm "$f/crates/maknae-authz-basic/src/decide.rs"
expect_reject_because "containment-ordering/a-missing-decide-fails-closed" "decide.rs is missing" "$f/ci/gates/containment-ordering.sh" "$f"
ordering_probe an-unclosed-test-module "the test module does not close at the end of the file" "${CLEAN_DECIDE}#[cfg(test)]
mod tests {
    fn t() {}
"
ordering_probe an-unclosed-escaped-char-fails-closed "cannot lex" "$(before_adversary "        Role::Admin if c == '\\")"
ordering_probe an-unclosed-escaped-char-names-the-char "LEX-ERROR char literal" "$(before_adversary "        Role::Admin if c == '\\")"
ordering_probe a-multibyte-quote-without-a-close-fails-closed "LEX-ERROR char literal" "${CLEAN_DECIDE}fn f<'가나다라마>() {}
"
ordering_probe an-unterminated-string-fails-closed "unterminated string or block comment" "${CLEAN_DECIDE}const S: &str = \"abc
"
ordering_probe a-bodyless-decide-fails-closed "decide_loaded_cited has no body" "fn decide_loaded_cited(x: u8);
${CLEAN_DECIDE}"
ordering_probe two-decide-definitions-on-one-line "a second decide_loaded_cited starts on line" "${CLEAN_DECIDE}fn decide_loaded_cited() {} fn decide_loaded_cited() {}
"
ordering_probe a-second-with-role-definition "expected exactly one fn decide_loaded_with_role" "${CLEAN_DECIDE}${WITH_ROLE}"
split_adv='        Role::Guest => match x {
            Role::Adversary => (Verdict::Deny { reason: "".into() }, None),
        },
        Role::Adversary
            => (Verdict::Deny { reason: "".into() }, None),'
ordering_probe the-counted-adversary-arm-is-not-the-top-level-one "the Role::Adversary arm is not an arm of \`match role {\` (line" "${CLEAN_DECIDE/"$ADV_ARM"/"$split_adv"}"
ordering_probe an-unclosed-decide-fails-closed "cannot extract decide_loaded_cited" "${CLEAN_DECIDE%\}*}"
ordering_probe two-role-resolutions "must call role_for( exactly once, found 2" "$(with_prelude '    let _ = lp.roles.role_for(uid, principal.uid);
')"
ordering_probe role-resolution-after-the-match "role_for( is called after \`match role {\`" "${USES}${WITH_ROLE}${CITED_HEAD}${MATCH_LINE}${ADV_ARM}
${CLASS_ARMS}${MATCH_CLOSE}${ROLE_MATCH}${TAIL}"
ordering_probe no-match-class-fails-closed "holds no \`match class\`" "${CLEAN_DECIDE//match class/match class_of(&req.action.0)}"
ordering_probe a-second-match-role "exactly one \`match role {\`, found 2" "$(before_adversary '        Role::Guest => match role {
            _ => na(),
        },')"

ordering_probe binds-before-contained "CONTAINED must be read before BINDS in role_for" "$CLEAN_DECIDE" "$(binding_with '    pub(crate) fn role_for(&self) -> Resolution {
        let b = self.graph.out_edges(subject.id, BINDS).next();
        if self.graph.out_edges(subject.id, CONTAINED).next().is_some() {
            return Resolution::Role(Role::Adversary);
        }
        b
    }
' "$B_ASB" "$B_ENTRIES")"
ordering_probe binds-before-contained-in-as_subject_bindings "CONTAINED must be read before BINDS in as_subject_bindings" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" '    pub(crate) fn as_subject_bindings(&self) {
        let b = self.graph.out_edges(s.id, BINDS).next();
        let c = self.graph.out_edges(s.id, CONTAINED).next();
    }
' "$B_ENTRIES")"
ordering_probe binds-before-contained-in-entries "CONTAINED must be read before BINDS in entries" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" "$B_ASB" '    pub(crate) fn entries(&self) {
        let b = self.graph.out_edges(s.id, BINDS).next();
        let c = self.graph.out_edges(s.id, CONTAINED).next();
    }
')"
ordering_probe a-dead-contained-read "role_for must read CONTAINED once, as" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR/        if self/        let _ = CONTAINED;
        if self}" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-negated-contained-check "role_for must read CONTAINED once, as" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR/if self/if !self}" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-contained-branch-that-does-not-contain "the CONTAINED branch of role_for must be exactly" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR/return Resolution::Role(Role::Adversary);/return Resolution::NoRole;}" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-contained-branch-in-entries-that-lists-bound "the CONTAINED branch of entries must be exactly" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" "$B_ASB" "${B_ENTRIES/SubjectState::Contained/SubjectState::Bound(role)}")"
ordering_probe role-for-reads-neither "role_for reads neither CONTAINED nor BINDS" "$CLEAN_DECIDE" "$(binding_with '    pub(crate) fn role_for(&self) -> Resolution {
        self.lookup()
    }
' "$B_ASB" "$B_ENTRIES")"
ordering_probe a-cfg-paired-role-for "an attribute above fn role_for" "$CLEAN_DECIDE" "$(binding_with "    #[cfg(test)]
${B_ROLE_FOR}    #[cfg(not(test))]
    pub(crate) fn role_for(&self) -> Resolution {
        self.binds_only()
    }
" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-second-role-for-delegating-to-a-helper "more than one fn role_for that is not the Roles delegator" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR}    pub(crate) fn role_for(&self) -> Resolution {
        self.binds_only(CONTAINED, BINDS)
    }
" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-second-delegator "more than one Roles delegator for role_for" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" "$B_ASB" "$B_ENTRIES" "$B_DELEGATOR")"
ordering_probe entries-is-missing "fn entries not found in the production half of binding.rs" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" "$B_ASB" "")"
ordering_probe entries-is-only-the-delegator "fn entries in binding.rs is only the Roles delegator" "$CLEAN_DECIDE" "$(binding_with "$B_ROLE_FOR" "$B_ASB" "" 'impl Roles {
    pub(crate) fn entries(&self, problems: &[IdentityProblem]) -> Option<Vec<ListedSubject>> {
        match self {
            #[cfg(test)]
            Roles::File(_) => None,
            Roles::Graph(g) => g.entries(problems),
        }
    }
}
')"
ordering_probe an-attribute-inside-role-for "an attribute inside role_for cannot be read lexically" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR/        if self/        #[cfg(any())]
        if self}" "$B_ASB" "$B_ENTRIES")"
ordering_probe binds-on-the-contained-branch-close "CONTAINED must be read before BINDS in role_for" "$CLEAN_DECIDE" "$(binding_with "${B_ROLE_FOR/        \}
        self.graph.out_edges(subject.id, BINDS).next()/        \} let b = self.graph.out_edges(subject.id, BINDS).next();
        b}" "$B_ASB" "$B_ENTRIES")"
ordering_probe a-column-0-cfg-in-binding "a column-0 #[cfg outside the test module" "$CLEAN_DECIDE" "#[cfg(not(test))]
$CLEAN_BINDING"
ordering_probe an-empty-production-half-fails-closed "the production half of" "$CLEAN_DECIDE" "#[cfg(test)]
mod tests {
}
"
expect_accept "containment-ordering/real-repo" "containment-ordering: ok" "$here/containment-ordering.sh" "$here/../.."


# ---- clippy-all (#74): a DERIVED input set is not a scanned one --------------
# This gate discovers BOTH its package set and its feature passes from `cargo
# metadata`, which is the discover-vs-constant class CONTRIBUTING.md:126 names.
# Everything below probes the DISCOVERY and the REPORTING, because a lint of
# nothing exits 0 and would otherwise print a confident success line.

# REJECT: a workspace that resolves to ZERO packages. Same defect as
# p1-manifest-lint's, same cause: the loop just doesn't iterate.
tmpQ0="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpQ0/Cargo.toml"
printf '[toolchain]\nchannel = "1.98.1"\n' > "$tmpQ0/rust-toolchain.toml"
expect_reject_because "clippy-all/zero-packages-is-refused" \
  "resolved ZERO packages" \
  "$here/clippy-all.sh" --root "$tmpQ0" --check-inputs

# REJECT: `cargo metadata` itself fails. Its stderr is captured separately for
# exactly this -- a gate that dies mute is unprobeable by `expect_reject`.
tmpQ1="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = ["nope"]\n' > "$tmpQ1/Cargo.toml"
printf '[toolchain]\nchannel = "1.98.1"\n' > "$tmpQ1/rust-toolchain.toml"
expect_reject_because "clippy-all/metadata-failure-is-not-silent" \
  "cargo metadata failed" \
  "$here/clippy-all.sh" --root "$tmpQ1" --check-inputs

# REJECT: no rust-toolchain.toml. The channel is BOTH the container tag and the
# lint compiler; absent it, the lane would lint whatever rustc happened to be on
# PATH and call it the pinned toolchain.
tmpQ2="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpQ2/Cargo.toml"
expect_reject_because "clippy-all/missing-toolchain-file-is-refused" \
  "missing" \
  "$here/clippy-all.sh" --root "$tmpQ2" --check-inputs

# REJECT: a toolchain file with no channel key.
tmpQ3="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpQ3/Cargo.toml"
printf '[toolchain]\ncomponents = ["clippy"]\n' > "$tmpQ3/rust-toolchain.toml"
expect_reject_because "clippy-all/no-channel-is-refused" \
  "no [toolchain] channel" \
  "$here/clippy-all.sh" --root "$tmpQ3" --check-inputs

# REJECT: an UNPINNED channel. `stable` and `nightly-<date>` are rustup
# spellings, not Docker Official Images tags -- guessing one would lint a
# compiler the project does not pin, on a lane whose whole value is that it
# matches CI's.
for ch in stable nightly nightly-2026-01-01 beta; do
  tmpQ4="$(mktemp -d -p "$NC_TMP")"
  printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpQ4/Cargo.toml"
  printf '[toolchain]\nchannel = "%s"\n' "$ch" > "$tmpQ4/rust-toolchain.toml"
  expect_reject_because "clippy-all/unpinned-channel-$ch-is-refused" \
    "is not a pinned release" \
    "$here/clippy-all.sh" --root "$tmpQ4" --check-inputs
done

# REJECT: an unknown flag. `clippy-all.sh --linux` must never be read as a root
# path, and a typo'd flag must not silently degrade to a narrower run.
expect_reject_because "clippy-all/unknown-argument-is-refused" \
  "unknown argument" \
  "$here/clippy-all.sh" --lnux

# REJECT: two mode flags. Last-wins would let `--linux --check-inputs` report a
# Linux lane that never ran -- and the PR template asks the author to ATTEST
# that lane ran and passed.
expect_reject_because "clippy-all/conflicting-mode-flags-are-refused" \
  "conflicting mode flags" \
  "$here/clippy-all.sh" --linux --check-inputs

# REJECT: a --root that cannot be entered. `[ -d ]` passes on a mode-000
# directory; `cd "$root" && run_lints` then skipped the lints and the script
# exited 0, because `cd` is not the last command of an AND-OR list.
tmpQ5="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ5/inner"; chmod 000 "$tmpQ5/inner"
if [ "$(id -u)" -ne 0 ]; then   # root ignores the mode bits
  expect_reject_because "clippy-all/unenterable-root-is-refused" \
    "cannot enter --root '$tmpQ5/inner'" \
    "$here/clippy-all.sh" --root "$tmpQ5/inner" --check-inputs
else
  skipped=$((skipped+1)); echo "skip: [clippy-all/unenterable-root-is-refused] running as root"
fi
chmod 755 "$tmpQ5/inner" 2>/dev/null || true

# REJECT: a FAILING clippy must print a FAIL line, not just exit non-zero.
# `expect_reject` scores a rejection only on a printed FAIL. This probe proves
# the FAIL line EXISTS -- and only that. An earlier comment here claimed it
# proved the success line is not printed before the work; codex showed a gate
# that printed `ok` first still passed this probe. The ordering claim is
# carried by `a-failing-lint-never-prints-the-ok-line` in the lint block below.
tmpQ6="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ6/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_CARGO=%q\n' "$(command -v cargo)"; cat; } > "$tmpQ6/bin/cargo" <<'SHIM'
# `metadata` and `--version` pass through so the gate reaches its clippy
# invocation; everything else fails.
case "${1:-}" in metadata|--version) exec "$REAL_CARGO" "$@" ;; esac
echo "error: simulated clippy failure" >&2
exit 101
SHIM
chmod +x "$tmpQ6/bin/cargo"
expect_reject_because "clippy-all/failing-clippy-prints-FAIL" \
  "clippy failed on the base" \
  env REAL_CARGO="$(command -v cargo)" PATH="$tmpQ6/bin:$PATH" \
  "$here/clippy-all.sh" --root "$here/../.."

# REJECT: the pin must be ENFORCED, not merely printed. `RUSTUP_TOOLCHAIN` in
# the environment overrides `rust-toolchain.toml`; the gate used to read the
# file, print its channel, and let rustup run whatever the env said -- measured
# as `toolchain 1.98.1` on the OK line while `clippy 0.1.94` linted. A cargo
# shim that reports a fake version is hermetic: it needs no second toolchain
# installed, so this probe runs identically on every host and in CI.
tmpQ7="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ7/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_CARGO=%q\n' "$(command -v cargo)"; cat; } > "$tmpQ7/bin/cargo" <<'SHIM'
if [ "${1:-}" = --version ]; then echo "cargo 1.0.0 (fake 2000-01-01)"; exit 0; fi
exec "$REAL_CARGO" "$@"
SHIM
chmod +x "$tmpQ7/bin/cargo"
expect_reject_because "clippy-all/toolchain-mismatch-is-refused" \
  "toolchain mismatch" \
  env REAL_CARGO="$(command -v cargo)" PATH="$tmpQ7/bin:$PATH" \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs

# The pin is enforced against a SUBSTITUTED compiler too (found on the darwin
# gate: cargo 1.98.1 drove a 1.94.1 rustc and printed the pin). Same guard in
# both gates, so the same two probes in both blocks.
expect_reject_because "clippy-all/rustc-override-is-refused" \
  "RUSTC is set" \
  env RUSTC=/usr/bin/false \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs
expect_reject_because "clippy-all/rustc-wrapper-is-refused" \
  "RUSTC_WRAPPER is set" \
  env RUSTC_WRAPPER=/usr/bin/env \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs
for v in RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER; do
  expect_reject_because "clippy-all/$v-is-refused" \
    "$v is set" \
    env "$v=/usr/bin/env" \
    "$here/clippy-all.sh" --root "$here/../.." --check-inputs
done

# And the seventh door, a file: `.cargo/config.toml` `[build] rustc-wrapper` in
# the linted root. Env beats config; the gate exports an empty RUSTC_WRAPPER,
# so the file-configured wrapper must never run. Clean two-crate fixture; the
# wrapper logs every invocation.
tmpQ9="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ9/crates/a/src" "$tmpQ9/.cargo" "$tmpQ9/bin"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/a"]\n' > "$tmpQ9/Cargo.toml"
cp "$here/../../rust-toolchain.toml" "$tmpQ9/rust-toolchain.toml"
printf '[package]\nname = "a"\nversion = "0.0.0"\nedition = "2021"\n' > "$tmpQ9/crates/a/Cargo.toml"; printf 'pub fn a() -> u8 { 1 }\n' > "$tmpQ9/crates/a/src/lib.rs"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "%s/wrapper.log"\nexec "$@"\n' "$tmpQ9" > "$tmpQ9/bin/wrap"; chmod +x "$tmpQ9/bin/wrap"
( cd "$tmpQ9" && cargo generate-lockfile --offline >/dev/null 2>&1 )
# Config written AFTER the lockfile (the fixture's own generate-lockfile runs
# `rustc -vV`, which an earlier version recorded as a gate residue -- it was
# the fixture's). Liveness first: a plain cargo check must go through it.
printf '[build]\nrustc-wrapper = "%s/bin/wrap"\n' "$tmpQ9" > "$tmpQ9/.cargo/config.toml"
total=$((total+1))
( cd "$tmpQ9" && cargo check --locked >/dev/null 2>&1 || true )
if grep -q -- '--crate-name' "$tmpQ9/wrapper.log" 2>/dev/null; then
  echo "neg-ok: [clippy-all/config-file-wrapper-fixture-is-live] a plain cargo check went through the config wrapper"; pass=$((pass+1))
else
  echo "NEG-FAIL: [clippy-all/config-file-wrapper-fixture-is-live] the config wrapper was never invoked by a plain cargo check — the fixture is inert"
fi
rm -f "$tmpQ9/wrapper.log"; rm -rf "$tmpQ9/target"
expect_accept "clippy-all/config-file-rustc-wrapper-is-neutralised" "clippy-all: ok" "$here/clippy-all.sh" --root "$tmpQ9"
total=$((total+1))
if [ ! -e "$tmpQ9/wrapper.log" ]; then
  echo "neg-ok: [clippy-all/config-file-rustc-wrapper-never-ran-under-the-gate] no wrapper.log after the gate run"; pass=$((pass+1))
else
  echo "NEG-FAIL: [clippy-all/config-file-rustc-wrapper-never-ran-under-the-gate] the config-file wrapper ran under the gate: $(tr '\n' ';' < "$tmpQ9/wrapper.log" | cut -c1-120)"
fi

# REJECT, NOT MUTE: a cargo that cannot answer `--version` must produce a FAIL
# line. Under `pipefail` the version capture used to exit 101 with nothing on
# either stream -- found by the failing-clippy probe above, whose shim at the
# time answered only `metadata`.
tmpQ8="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ8/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_CARGO=%q\n' "$(command -v cargo)"; cat; } > "$tmpQ8/bin/cargo" <<'SHIM'
if [ "${1:-}" = metadata ]; then exec "$REAL_CARGO" "$@"; fi
exit 101
SHIM
chmod +x "$tmpQ8/bin/cargo"
expect_reject_because "clippy-all/unanswerable-cargo-version-is-not-mute" \
  "cannot determine the active cargo version" \
  env REAL_CARGO="$(command -v cargo)" PATH="$tmpQ8/bin:$PATH" \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs

# REJECT: macOS system bash (3.2) must be refused, not silently obeyed. Two
# bash-3.2 behaviours stacked into the worst possible outcome: `"${arr[@]}"` on
# an EMPTY array is fatal under `set -u` before bash 4.4, and 3.2 lets an EXIT
# trap's last command overwrite the shell's status -- so `--linux` printed a
# success line and exited 0 having started no container, on the one platform
# this lane exists for, while PULL_REQUEST_TEMPLATE.md asks the author to
# attest it "ran and PASSED".
if [ -x /bin/bash ] && /bin/bash -c '[ "${BASH_VERSINFO[0]}" -lt 4 ]' 2>/dev/null; then
  expect_reject_because "clippy-all/system-bash-3.2-is-refused" \
    "bash >= 4 required" \
    /bin/bash "$here/clippy-all.sh" --linux
else
  skipped=$((skipped+1)); echo "skip: [clippy-all/system-bash-3.2-is-refused] no bash < 4 at /bin/bash"
fi

# ACCEPT: --check-inputs must NOT claim to have linted. It reports the derived
# inputs and then says, in words, that it ran nothing.
expect_accept "clippy-all/check-inputs-does-not-claim-a-lint" \
  "ran NO lints" \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs

# ACCEPT, WITH THE COUNT CROSS-CHECKED. The gate derives its package set from
# `cargo metadata`; this derives the SAME number by a different mechanism --
# parsing `[package] name` out of the manifests on disk -- so it is a
# cross-check, not a restatement. A crate added to `members` but unlinted, or a
# filter that silently narrows what the gate walks, both fail here. The virtual
# root manifest carries no `[package]`, so it drops out on its own.
clippy_expected_pkgs="$(
  find "$here/../.." -maxdepth 3 -name Cargo.toml \
    -not -path '*/target/*' -not -path '*/.git/*' -not -path '*/.claude/*' 2>/dev/null \
  | sort | while read -r m; do
      sed -n '/^\[package\]/,/^\[/{s/^name[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p;}' "$m" | head -1
    done | sed '/^$/d' | sort -u | wc -l | tr -d ' ')"
expect_reported_count "clippy-all/real-repo-package-count" \
  "clippy-all: inputs (" "$clippy_expected_pkgs" \
  "$here/clippy-all.sh" --root "$here/../.." --check-inputs

# ---- clippy-all (#74): LINT sentinels -- the gate must CATCH a planted lint ---
# Every probe above stops at `--check-inputs`, BEFORE any lint runs, so none of
# them observes the clippy invocation itself -- the thing the gate exists to
# do. Codex proved the consequence with a mutation harness: replacing
# `--workspace` with `-p maknae`, dropping `--all-targets`, dropping
# `-D warnings`, feeding the feature loop an empty string, and printing `ok`
# BEFORE `run_lints` each survived all seventeen probes at 17/17 green. The
# probes proved the GUARDS fire and their comments claimed they proved lint
# COVERAGE. They did not. These do: a two-crate workspace small enough to lint
# in about a second, with a real `clippy::len_zero` planted where each mutation
# would stop looking.
lint_fixture() { # <clean|test-sentinel|feature-sentinel|dep-profile|bootstrap> -> prints the fixture root
  # `root` depends on `leaf`. Under `-p root --all-targets`, leaf's LIB is
  # linted (path dep, RUSTC_WORKSPACE_WRAPPER) but leaf's TEST targets are not,
  # and under `--workspace` without `--all-targets` no test target is. So a
  # sentinel inside leaf's `#[cfg(test)]` is visible ONLY to the exact
  # invocation the gate claims to run. The feature variant hides it further,
  # behind a feature nothing in the workspace enables.
  local variant="$1" d
  d="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$d/crates/root/src" "$d/crates/leaf/src"
  # dep-profile: `leaf` is a path dependency EXCLUDED from the workspace, so a
  # member-named profile pin never reaches it (codex r8).
  case "$variant" in
    dep-profile) printf '[workspace]\nresolver = "3"\nmembers = ["crates/root"]\nexclude = ["crates/leaf"]\n' > "$d/Cargo.toml" ;;
    *) printf '[workspace]\nresolver = "3"\nmembers = ["crates/root", "crates/leaf"]\n' > "$d/Cargo.toml" ;;
  esac
  # The REAL pin, so the gate's toolchain check agrees with the toolchain that
  # actually runs, and the fixture never rots when the pin is bumped.
  cp "$here/../../rust-toolchain.toml" "$d/rust-toolchain.toml"
  printf '[package]\nname = "root"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nleaf = { path = "../leaf" }\n' > "$d/crates/root/Cargo.toml"
  printf 'pub fn r() -> u8 { leaf::l() }\n' > "$d/crates/root/src/lib.rs"
  printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[features]\ndark = []\n' > "$d/crates/leaf/Cargo.toml"
  {
    # An inner attribute must come first.
    case "$variant" in bootstrap) printf '#![feature(never_type)]\n' ;; esac
    printf 'pub fn l() -> u8 { 7 }\n'
    # `v.len() == 0` is `clippy::len_zero`: WARN by default, an error only
    # under `-D warnings` -- so dropping `-D warnings` lets it through.
    case "$variant" in
      test-sentinel)
        printf '#[cfg(test)]\nmod t { #[test] fn s() { let v: Vec<u8> = Vec::new(); assert!(v.len() == 0); } }\n' ;;
      feature-sentinel)
        printf '#[cfg(all(feature = "dark", test))]\nmod t { #[test] fn s() { let v: Vec<u8> = Vec::new(); assert!(v.len() == 0); } }\n' ;;
      bootstrap)
        printf 'pub fn x() -> Option<!> { None }\n' ;;
      dep-profile)
        # A rustc error, not a lint: a non-member dependency is compiled by
        # rustc, never clippy-driver, so a lint there would not fire anyway.
        printf '#[cfg(debug_assertions)]\ncompile_error!("REAL_ERROR_BEHIND_DEBUG_ASSERTIONS");\n' ;;
      clean) : ;;
      *) echo "lint_fixture: unknown variant '$variant'" >&2; return 1 ;;
    esac
  } > "$d/crates/leaf/src/lib.rs"
  # The gate passes `--locked`, which refuses to CREATE a lock file. Path-only
  # deps resolve offline.
  ( cd "$d" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  printf '%s' "$d"
}

# ACCEPT: the clean fixture lints, and the OK line counts the passes actually
# RUN -- one base pass plus one per declared feature (`leaf/dark`). Kills
# `-p <nonexistent>` (cargo errors, the gate FAILs a clean tree), bare `cargo
# clippy` at a virtual root (same), and any regression that stops counting.
fx_clean="$(lint_fixture clean)"
expect_reported_count "clippy-all/clean-fixture-runs-base-plus-one-per-declared-feature" \
  "packages linted, " 2 \
  "$here/clippy-all.sh" --root "$fx_clean"

# REJECT ×2: a clippy.toml `disallowed-methods` entry that is not a reachable
# function refuses nothing, and clippy reports it only as a warning that
# `-D warnings` does not deny (#564): one unresolvable, one the wrong kind.
for entry in std::nosuch::f std::vec::Vec; do
  fx_dis="$(lint_fixture clean)"
  printf 'disallowed-methods = ["%s"]\n' "$entry" > "$fx_dis/clippy.toml"
  expect_reject_because "clippy-all/disallowed-entry-$entry-that-is-not-a-function-is-refused" \
    "a problem in clippy.toml" \
    "$here/clippy-all.sh" --root "$fx_dis"
done

# REJECT: the same, for an entry only a FEATURE pass can resolve: clippy names
# a path in a dependency it has not loaded nowhere, so a base-only scan misses it.
fx_disf="$(lint_fixture clean)"
mkdir -p "$fx_disf/crates/extra/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/root", "crates/leaf"]\nexclude = ["crates/extra"]\n' > "$fx_disf/Cargo.toml"
printf '[package]\nname = "extra"\nversion = "0.0.0"\nedition = "2021"\n' > "$fx_disf/crates/extra/Cargo.toml"
printf 'pub fn e() {}\n' > "$fx_disf/crates/extra/src/lib.rs"
printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nextra = { path = "../extra", optional = true }\n[features]\ndark = ["dep:extra"]\n' > "$fx_disf/crates/leaf/Cargo.toml"
printf 'pub fn l() -> u8 { 7 }\n#[cfg(feature = "dark")]\npub fn d() { extra::e() }\n' > "$fx_disf/crates/leaf/src/lib.rs"
( cd "$fx_disf" && cargo generate-lockfile --offline >/dev/null 2>&1 )
printf 'disallowed-methods = ["extra::nosuch"]\n' > "$fx_disf/clippy.toml"
expect_reject_because "clippy-all/disallowed-entry-only-a-feature-pass-resolves-is-refused" \
  "a problem in clippy.toml on feature pass" \
  "$here/clippy-all.sh" --root "$fx_disf"

# #645: the gate pins CLIPPY_CONF_DIR on every host, so any other config clippy would read is refused.
fx_ai="$(lint_fixture clean)"
printf 'disallowed-methods = []\n' > "$fx_ai/.clippy.toml"
expect_reject_because "clippy-all/a-dot-clippy-toml-is-refused" \
  "only the root clippy.toml, a regular file, may configure clippy here" "$here/clippy-all.sh" --root "$fx_ai"
fx_ai="$(lint_fixture clean)"
printf 'disallowed-methods = []\n' > "$fx_ai/crates/leaf/clippy.toml"
expect_reject_because "clippy-all/a-member-clippy-toml-is-refused" \
  "only the root clippy.toml, a regular file, may configure clippy here" "$here/clippy-all.sh" --root "$fx_ai"
fx_ai="$(lint_fixture clean)"
mkdir -p "$fx_ai/elsewhere" && printf 'disallowed-methods = []\n' > "$fx_ai/elsewhere/x.toml"
ln -s ../../elsewhere/x.toml "$fx_ai/crates/leaf/.clippy.toml"
expect_reject_because "clippy-all/a-symlinked-member-config-is-refused" \
  "only the root clippy.toml, a regular file, may configure clippy here" "$here/clippy-all.sh" --root "$fx_ai"
fx_ai="$(lint_fixture clean)"
mkdir "$fx_ai/clippy.toml"
expect_reject_because "clippy-all/a-root-clippy-toml-directory-is-refused" \
  "only the root clippy.toml, a regular file, may configure clippy here" "$here/clippy-all.sh" --root "$fx_ai"
fx_ai="$(lint_fixture clean)"
ln -s elsewhere.toml "$fx_ai/clippy.toml" && printf 'disallowed-methods = []\n' > "$fx_ai/elsewhere.toml"
expect_reject_because "clippy-all/a-symlinked-root-clippy-toml-is-refused" \
  "only the root clippy.toml, a regular file, may configure clippy here" "$here/clippy-all.sh" --root "$fx_ai"

# #645: `allow-invalid` silences an unresolvable entry, so on Linux the gate lints
# with a copy that drops it. These read the gate's stripped copy, so they are Linux-only.
if [ "$(uname -s)" != Linux ]; then
  echo "neg-skip: [clippy-all/allow-invalid] the gate strips allow-invalid on Linux only"
  skipped=$((skipped+7))
else
  fx_ai="$(lint_fixture clean)"
  printf 'disallowed-methods = [{ path = "std::nosuch::f", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/flagged-typo-is-still-refused" \
    "a problem in clippy.toml on the base" "$here/clippy-all.sh" --root "$fx_ai"

  fx_ai="$(lint_fixture clean)"
  mkdir -p "$fx_ai/crates/extra/src"
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/root", "crates/leaf"]\nexclude = ["crates/extra"]\n' > "$fx_ai/Cargo.toml"
  printf '[package]\nname = "extra"\nversion = "0.0.0"\nedition = "2021"\n' > "$fx_ai/crates/extra/Cargo.toml"
  printf 'pub fn e() {}\n' > "$fx_ai/crates/extra/src/lib.rs"
  printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nextra = { path = "../extra", optional = true }\n[features]\ndark = ["dep:extra"]\n' > "$fx_ai/crates/leaf/Cargo.toml"
  printf 'pub fn l() -> u8 { 7 }\n#[cfg(feature = "dark")]\npub fn d() { extra::e() }\n' > "$fx_ai/crates/leaf/src/lib.rs"
  ( cd "$fx_ai" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  printf 'disallowed-methods = [{ path = "extra::nosuch", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/flagged-typo-only-a-feature-pass-resolves-is-still-refused" \
    "a problem in clippy.toml on feature pass" "$here/clippy-all.sh" --root "$fx_ai"

  # A flagged entry that resolves is enforced. These two would pass without the copy too;
  # the two typo controls above are the ones that prove the copy is read.
  fx_ai="$(lint_fixture clean)"
  printf 'pub fn x() { std::process::exit(0) }\n' >> "$fx_ai/crates/leaf/src/lib.rs"
  printf 'disallowed-methods = [{ path = "std::process::exit", reason = "x", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/flagged-entry-is-enforced-by-the-base-pass" \
    "use of a disallowed method \`std::process::exit\`" "$here/clippy-all.sh" --root "$fx_ai"

  fx_ai="$(lint_fixture clean)"
  printf '#[cfg(feature = "dark")]\npub fn x() { std::process::exit(0) }\n' >> "$fx_ai/crates/leaf/src/lib.rs"
  printf 'disallowed-methods = [{ path = "std::process::exit", reason = "x", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/flagged-entry-is-enforced-by-a-feature-pass" \
    "use of a disallowed method \`std::process::exit\`" "$here/clippy-all.sh" --root "$fx_ai"

  fx_ai="$(lint_fixture clean)"
  printf 'disallowed-methods = [{ allow-invalid = true, path = "std::process::exit" }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/unstrippable-allow-invalid-is-refused" \
    "does not match the file with every allow-invalid key removed" "$here/clippy-all.sh" --root "$fx_ai"

  ai_py="$(mktemp -d -p "$NC_TMP")"
  printf '#!/bin/sh\ncase "$*" in *version_info*) echo False;; *) exec %s "$@";; esac\n' "$(command -v python3)" > "$ai_py/python3"
  chmod 755 "$ai_py/python3"
  fx_ai="$(lint_fixture clean)"
  printf 'disallowed-methods = [{ path = "std::process::exit", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  expect_reject_because "clippy-all/python-older-than-3.11-is-refused" \
    "python3 >= 3.11 is required to read clippy.toml" env PATH="$ai_py:$PATH" "$here/clippy-all.sh" --root "$fx_ai"

  fx_ai="$(lint_fixture clean)"
  printf 'disallowed-methods = [{ path = "std::process::exit", reason = "x", allow-invalid = true }]\n' > "$fx_ai/clippy.toml"
  total=$((total+1))
  if out="$("$here/clippy-all.sh" --root "$fx_ai" 2>&1)"; then
    echo "neg-ok: [clippy-all/flagged-entry-nothing-calls-passes] clean fixture permitted"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [clippy-all/flagged-entry-nothing-calls-passes] gate rejected a clean fixture: $out"
  fi
fi

# REJECT: a lint in an UNSELECTED crate's TEST target must be caught by the
# base pass. Kills `--workspace` -> `-p root` (leaf's tests unlinted),
# dropping `--all-targets` (no tests linted), and dropping `-D warnings`
# (`len_zero` stays a warning). The reason is pinned to the BASE pass so a
# gate that only catches it on a later feature pass does not score.
fx_test="$(lint_fixture test-sentinel)"
expect_reject_because "clippy-all/unselected-crate-test-target-lint-is-caught-by-the-base-pass" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_test"

# REJECT ×2: rustflags must not silence the lints. `--cap-lints=allow` turns
# every lint into a no-op regardless of `-D warnings`; it reaches the build
# through RUSTFLAGS or a config file. The gate's explicit empty
# CARGO_ENCODED_RUSTFLAGS outranks both.
expect_reject_because "clippy-all/RUSTFLAGS-cap-lints-cannot-silence-the-lint" \
  "clippy failed on the base" \
  env RUSTFLAGS='--cap-lints=allow' \
  "$here/clippy-all.sh" --root "$fx_test"
fx_capcfg="$(lint_fixture test-sentinel)"; mkdir -p "$fx_capcfg/.cargo"
printf '[build]\nrustflags = ["--cap-lints=allow"]\n' > "$fx_capcfg/.cargo/config.toml"
expect_reject_because "clippy-all/config-file-rustflags-cannot-silence-the-lint" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_capcfg"

# REJECT ×2: `[env] CLIPPY_ARGS = { value = "", force = true }` in the linted
# root's config REPLACED clippy's generated arguments -- the gate printed `ok`
# over the sentinel. `--config env.CLIPPY_ARGS.force=false` outranks the file.
# And the profile door: `[profile.dev] debug-assertions = false` hides a lint
# behind cfg(debug_assertions); the profile is pinned the same way.
fx_cargs="$(lint_fixture test-sentinel)"; mkdir -p "$fx_cargs/.cargo"
printf '[env]\nCLIPPY_ARGS = { value = "", force = true }\n' > "$fx_cargs/.cargo/config.toml"
expect_reject_because "clippy-all/forced-CLIPPY_ARGS-cannot-remove-the-lint-enforcement" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_cargs"
fx_dalint="$(lint_fixture clean)"; mkdir -p "$fx_dalint/.cargo"
printf '#[cfg(debug_assertions)]\npub fn da() -> bool { let v: Vec<u8> = Vec::new(); v.len() == 0 }\n' >> "$fx_dalint/crates/leaf/src/lib.rs"
printf '[profile.dev]\ndebug-assertions = false\n' > "$fx_dalint/.cargo/config.toml"
expect_reject_because "clippy-all/profile-config-cannot-hide-a-lint-behind-debug-assertions" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_dalint"
# ...and the per-package form in the ROOT MANIFEST, which the `"*"` glob does
# not reach; and RUSTC_BOOTSTRAP from the environment.
fx_dapkg="$(lint_fixture clean)"
printf '#[cfg(debug_assertions)]\npub fn da() -> bool { let v: Vec<u8> = Vec::new(); v.len() == 0 }\n' >> "$fx_dapkg/crates/leaf/src/lib.rs"
printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' >> "$fx_dapkg/Cargo.toml"
expect_reject_because "clippy-all/per-package-profile-in-the-manifest-cannot-hide-a-lint" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_dapkg"
expect_reject_because "clippy-all/RUSTC_BOOTSTRAP-is-refused" \
  "RUSTC_BOOTSTRAP is set" \
  env RUSTC_BOOTSTRAP=1 "$here/clippy-all.sh" --root "$here/../.." --check-inputs
# ...and cargo's OTHER nightly switch, which unlocks `[unstable]` (and with it
# `[profile.<p>] rustflags`, a fourth rustflags source) on the pinned stable.
expect_reject_because "clippy-all/cargo-channel-override-is-refused" \
  "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS is set" \
  env __CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS=nightly "$here/clippy-all.sh" --root "$here/../.." --check-inputs
# ...and the panic strategy: a lint behind cfg(panic = "unwind") hidden by
# `[profile.dev] panic = "abort"` in config. On THIS gate the pin is defence
# in depth: `--all-targets` also lints the TEST target, where cargo ignores
# `panic = "abort"`, so the lint surfaces there and the mutation "drop the
# clippy panic pin" survives (measured: 74/76 with only the darwin probes
# red). Kept because the lib target is what ships; recorded as unobserved.
fx_panlint="$(lint_fixture clean)"; mkdir -p "$fx_panlint/.cargo"
printf '#[cfg(panic = "unwind")]\npub fn pu() -> bool { let v: Vec<u8> = Vec::new(); v.len() == 0 }\n' >> "$fx_panlint/crates/leaf/src/lib.rs"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_panlint/.cargo/config.toml"
expect_reject_because "clippy-all/profile-config-cannot-hide-a-lint-behind-the-panic-strategy" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_panlint"

# REJECT: a lint behind a declared feature that NOTHING enables must be caught
# by that feature's own pass, and the FAIL must NAME the feature. Kills an
# empty or skipped feature loop -- on the real repo the loop's two passes are
# redundant with the base pass, so this fixture is the only place the loop is
# ever observed doing work.
fx_feat="$(lint_fixture feature-sentinel)"
expect_reject_because "clippy-all/dark-feature-lint-is-caught-by-its-own-pass" \
  "clippy failed on feature pass 'leaf/dark'" \
  "$here/clippy-all.sh" --root "$fx_feat"

# REJECT: `[alias] clippy = ["test", "--no-run"]` in the linted root. An alias
# cannot shadow a BUILT-IN, but `clippy` is an external subcommand, so `cargo
# clippy` ran `cargo test --no-run`, linted nothing and printed `ok`
# (measured). The gate invokes the resolved `cargo-clippy` binary by path;
# aliases never enter.
fx_alias="$(lint_fixture test-sentinel)"; mkdir -p "$fx_alias/.cargo"
printf '[alias]\nclippy = ["test", "--no-run"]\n' > "$fx_alias/.cargo/config.toml"
expect_reject_because "clippy-all/a-config-alias-cannot-replace-clippy" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_alias"

# REJECT (codex r9): invoking `cargo-clippy` by path made it obey an inherited
# `CARGO` -- `/usr/bin/true` linted nothing and printed `ok`. Under the
# allowlist the variable is absent; the sentinel is caught.
expect_reject_because "clippy-all/an-inherited-CARGO-is-inert-under-the-allowlist" \
  "clippy failed on the base" \
  env CARGO=/usr/bin/true "$here/clippy-all.sh" --root "$fx_test"

# REJECT (both reviewers, round 9): WARM REPLAY on this gate too. A workspace
# primed under RUSTC_BOOTSTRAP=1 linted `ok` warm and failed E0554 cold; the
# gate now wipes its own cache before every pass. The primer must succeed
# first, or the FAIL below proves nothing.
fx_wrc="$(lint_fixture bootstrap)"
wrc_rc=0
# The primer mirrors the gate's own compiler selection (`RUSTC` by path):
# with the proxy `rustc` instead, cargo's fingerprint differs and the
# "replay" never happens -- the no-wipe mutant then FAILs for the wrong reason.
( cd "$fx_wrc" && RUSTC_BOOTSTRAP=1 RUSTC="$(rustup which rustc)" CARGO_TARGET_DIR="$fx_wrc/target/clippy-all" CARGO_BUILD_BUILD_DIR="$fx_wrc/target/clippy-all" CARGO_ENCODED_RUSTFLAGS='' \
    "$(rustup which cargo-clippy)" clippy --locked --workspace --all-targets -- -D warnings >/dev/null 2>&1 \
  && RUSTC_BOOTSTRAP=1 RUSTC="$(rustup which rustc)" CARGO_TARGET_DIR="$fx_wrc/target/clippy-all" CARGO_BUILD_BUILD_DIR="$fx_wrc/target/clippy-all" CARGO_ENCODED_RUSTFLAGS='' \
    "$(rustup which cargo-clippy)" clippy --locked --workspace --all-targets --features leaf/dark -- -D warnings >/dev/null 2>&1 ) || wrc_rc=$?
total=$((total+1))
if [ "$wrc_rc" -eq 0 ] && ls "$fx_wrc"/target/clippy-all/debug/deps/libleaf-*.rmeta >/dev/null 2>&1; then
  echo "pos-ok: [clippy-all/the-replay-primer-produced-a-unit] bootstrap-on primer succeeded and left leaf's rmeta"; pass=$((pass+1))
else
  echo "POS-FAIL: [clippy-all/the-replay-primer-produced-a-unit] primer rc=$wrc_rc or no leaf rmeta — the replay probe below would prove nothing"
fi
expect_reject_because "clippy-all/a-primed-target-dir-is-not-replayed" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_wrc"

# REJECT (codex r10): TMPDIR pointing INSIDE the linted tree used to put the
# gate's "outside" cwd back under the tree's `.cargo/`; the cwd now lives
# under $HOME. The dep-profile config fixture is the tree-config door.
fx_tmpin="$(lint_fixture dep-profile)"; mkdir -p "$fx_tmpin/.cargo" "$fx_tmpin/tmpinside"
printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' > "$fx_tmpin/.cargo/config.toml"
expect_reject_because "clippy-all/the-tree-config-is-not-read-even-with-TMPDIR-inside-the-tree" \
  "clippy failed on the base" \
  env TMPDIR="$fx_tmpin/tmpinside" "$here/clippy-all.sh" --root "$fx_tmpin"

# REJECT (codex r10): the resolved rustc BINARY is version-checked, not the
# PATH proxy (a directory override made them differ). Same shim as the darwin
# block: `rustup which rustc` names a rustc that compiles with the real one but
# reports 1.0.0.
tmpQ12="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpQ12/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTC=%q\n' "$(cd "$here/../.." && rustup which rustc)"; cat; } > "$tmpQ12/bin/lying-rustc" <<'SHIM'
case " $* " in *" --version "*|*" -vV "*|*" -V "*) exec "$REAL_RUSTC" "$@" | sed 's/^rustc [0-9.]*/rustc 1.0.0/' ;; esac
exec "$REAL_RUSTC" "$@"
SHIM
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTUP=%q\nLYING=%q\n' "$(command -v rustup)" "$tmpQ12/bin/lying-rustc"; cat; } > "$tmpQ12/bin/rustup" <<'SHIM'
if [ "${1:-}" = which ] && [ "${2:-}" = rustc ]; then echo "$LYING"; exit 0; fi
exec "$REAL_RUSTUP" "$@"
SHIM
chmod +x "$tmpQ12/bin/lying-rustc" "$tmpQ12/bin/rustup"
expect_reject_because "clippy-all/the-resolved-rustc-binary-is-version-checked" \
  "toolchain mismatch" \
  env PATH="$tmpQ12/bin:$PATH" "$here/clippy-all.sh" --root "$here/../.." --check-inputs

# REJECT + PERSIST: one run per checkout; a refused contender leaves the
# owner's lock (codex r10: an unconditional cleanup removed it).
mkdir -p "$fx_clean/target/clippy-all.lock"
expect_reject_because "clippy-all/a-held-lock-refuses-a-second-run" \
  "another run holds" \
  "$here/clippy-all.sh" --root "$fx_clean" --check-inputs
total=$((total+1))
if [ -d "$fx_clean/target/clippy-all.lock" ]; then
  echo "pos-ok: [clippy-all/a-refused-contender-leaves-the-owners-lock] lock still held after the refusal"; pass=$((pass+1))
else
  echo "POS-FAIL: [clippy-all/a-refused-contender-leaves-the-owners-lock] the refused run removed a lock it never owned"
fi
rmdir "$fx_clean/target/clippy-all.lock"

# REJECT ×2 (codex r8): a NAMED per-package override for a dependency that is
# NOT a member outranks the `"*"` pin, and the member-named pins never
# mentioned it (measured: `ok`, both spellings). Every resolved package is now
# pinned by name through one `--config` file.
fx_depc="$(lint_fixture dep-profile)"; mkdir -p "$fx_depc/.cargo"
printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' > "$fx_depc/.cargo/config.toml"
expect_reject_because "clippy-all/named-profile-override-for-a-non-member-dependency-in-config-cannot-hide-an-error" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_depc"
fx_depm="$(lint_fixture dep-profile)"
printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' >> "$fx_depm/Cargo.toml"
expect_reject_because "clippy-all/named-profile-override-for-a-non-member-dependency-in-the-manifest-cannot-hide-an-error" \
  "clippy failed on the base" \
  "$here/clippy-all.sh" --root "$fx_depm"

# REJECT, AND NEVER SAY OK: a failing lint's stdout must not carry the success
# line. The first version of this gate printed `clippy-all: ok (...)` before
# running clippy; the `failing-clippy-prints-FAIL` probe above cannot see that,
# because it only checks that a FAIL line exists somewhere.
expect_reject_without "clippy-all/a-failing-lint-never-prints-the-ok-line" \
  "clippy failed on the base" "clippy-all: ok" \
  "$here/clippy-all.sh" --root "$fx_test"


fi
if nc_part 2; then
# ---- darwin-cross-check (#198): every member checked for macOS, one at a time,
# ---- cargo deciding what is SDK-blocked -- and the check observed catching a
# ---- darwin-only compile failure ---------------------------------------------
# The job existed since #199 but consumed `DARWIN_CRATES`, a hand-written 7
# whose own comment said "NOT gate-verified against any manifest"; 17 members
# check clean from Linux, so ten were compiled for macOS by nothing. The first
# cut of the gate DERIVED the set from a metadata closure; two reviewers broke
# the derivation in the bad direction (members silently excluded), so the gate
# now runs cargo per member and READS the outcome. These probes need the
# `aarch64-apple-darwin` target (CI's `negative-control` job adds it; locally:
# `rustup target add aarch64-apple-darwin`); the guard probes below the target
# block do not.
#
# On the mutation harness: "drop `--target`" is observable on ANY host -- cargo
# writes a target-triple build to `target/<triple>/`, a host build to
# `target/debug/` -- and the clean-fixture probe asserts that directory. An
# earlier comment here called the mutation "unobservable on a darwin host by
# physics". Both reviewers showed it was an excuse.

darwin_fixture() { # <variant> [sdk-name] -> prints the fixture root
  # `root` depends on `leaf`. Variants:
  #   clean                    -- both check.
  #   linux-only-item          -- leaf uses an item that exists only under
  #                               cfg(target_os = "linux") -- the #72/#275
  #                               shape; E0425 on darwin, no dependency needed.
  #   linux-only-item-in-tests -- same, reachable only from a test target.
  #   sdk-blocked <name>       -- a path crate NAMED <name> (ring, aws-lc-sys,
  #                               aws-lc-fips-sys) whose build.rs PANICS. Cargo
  #                               reports "failed to run custom build command
  #                               for `<name> v0.0.0`" -- exactly the shape the
  #                               gate classifies as SDK-blocked -- so `root`
  #                               (which depends on it) must be reported
  #                               blocked and `leaf` checked. Hermetic: no
  #                               network, no real SDK crate.
  #   other-build-failure      -- the same panicking build.rs in a crate named
  #                               `notsdk`, whose panic text QUOTES cargo's
  #                               sentence naming `ring`: this MUST be a FAIL,
  #                               proving the classification is keyed on the
  #                               three names, ANCHORED at column 0, and fails
  #                               closed for anything else.
  #   stale-lock               -- Cargo.lock generated BEFORE a member was
  #                               added, so `--locked` must refuse.
  #   two-sdk                  -- `a` depends on a panicking `aws-lc-sys`,
  #                               `b` on a panicking `ring`: each evidence
  #                               line must name ITS crate (an accumulating
  #                               log would attribute a's failure to b).
  #   case-sdk                 -- the panicking crate is named `Ring`: crate
  #                               names are case-sensitive, so this is NOT an
  #                               SDK crate and must be a FAIL.
  #   unbuilt-dep-after        -- like devdep-sdk-plus-real-error, but `root`
  #                               ALSO normal-depends on `zdep`, a crate that
  #                               sorts AFTER it and so is unbuilt when `root`
  #                               is checked. Without `--keep-going` cargo
  #                               cancels root's lib compile the moment ring's
  #                               build script fails, the real error is never
  #                               produced, and the gate said "blocked", `ok`.
  #   warning-in-blocked       -- sdk-blocked, plus an unused variable in
  #                               `leaf` (a spanned WARNING in root's log).
  #                               Must still be "blocked", not a FAIL.
  #   config-rustflags         -- linux-only-item, plus `.cargo/config.toml`
  #                               with `[build] rustflags` forging
  #                               `target_os="linux"`. Must still FAIL.
  #   config-target-rustflags  -- the same, via `[target.aarch64-apple-darwin]
  #                               rustflags`.
  #   required-features-bin    -- `root` is a BIN-only member whose sole target
  #                               carries `required-features = ["hidden"]`
  #                               (default off) and a compile_error!. Cargo
  #                               says "no targets matched; this is a no-op",
  #                               exits 0, compiles NOTHING. Must be a FAIL:
  #                               a member counts only if cargo emitted a
  #                               compiler artifact OF it.
  #   debug-assertions-gated   -- `leaf` fails only under
  #                               cfg(all(target_os = "macos", debug_assertions)).
  #                               `[profile.dev] debug-assertions = false` (or
  #                               the env spelling) hid it; the profile is
  #                               pinned on the command line.
  #   debug-assertions-config  -- the same, with the config file present.
  #   pkg-profile-config       -- debug-assertions-gated, plus `.cargo/config.toml`
  #                               `[profile.dev.package.leaf] debug-assertions = false`.
  #   pkg-profile-manifest     -- the same override in the workspace ROOT Cargo.toml.
  #   bootstrap-gated          -- `leaf` needs a nightly feature gate on darwin:
  #                               E0554 on stable; `ok` under RUSTC_BOOTSTRAP=1.
  #   bootstrap-config         -- the same, with `[env] RUSTC_BOOTSTRAP` forced
  #                               in `.cargo/config.toml`.
  #   panic-gated              -- `leaf` fails only under
  #                               cfg(all(not(test), panic = "unwind")) -- the
  #                               default; `[profile.dev] panic = "abort"` or
  #                               CARGO_PROFILE_DEV_PANIC=abort hid it.
  #   panic-config             -- the same, with the config file present.
  #   proc-macro-member        -- `leaf` is a proc-macro crate: cargo compiles
  #                               it for the HOST; it must be reported host-only
  #                               and counted neither checked nor blocked.
  #   config-wrapper           -- clean, plus `.cargo/config.toml` with
  #                               `[build] rustc-wrapper = <logging shim>`.
  #                               The gate's exported empty RUSTC_WRAPPER must
  #                               beat it: the shim's log must NOT exist after.
  #   lock-deleting-build      -- `leaf`'s build.rs deletes the workspace
  #                               Cargo.lock; the member checked AFTER it must
  #                               be refused by `--locked` on the CHECK (the
  #                               resolving metadata call ran before the
  #                               deletion), not silently regenerated.
  #   devdep-sdk-plus-real-error -- `root` DEV-depends on a panicking `ring`
  #                               AND calls an undeclared fn in its lib (an
  #                               E-coded `error[E0425]`, so the `\[E…\]`
  #                               alternative of the exclusivity regex is
  #                               exercised). Under `--all-targets` both land
  #                               in one log; the member must be a FAIL.
  #   multiline-fake-line      -- `root` DEV-depends on a panicking `ring` (so
  #                               (a) and (d) are honestly satisfied) and its
  #                               lib carries a MULTI-LINE compile_error!
  #                               whose first line is cargo's sentence; rustc
  #                               renders a whitespace-only continuation line
  #                               that a blank-terminated error block took as
  #                               its end, hiding the ` --> ` span from (b).
  #   fake-cargo-line          -- `root` has NO SDK crate in its graph and a
  #                               `compile_error!` whose text is cargo's exact
  #                               sentence naming `ring`. rustc renders it at
  #                               column 0; a text-only classifier called that
  #                               "blocked". Must be a FAIL: no ` --> ` span
  #                               may accompany a blocked line, and `ring` is
  #                               not in root's tree.
  #   dep-profile-config       -- `leaf` is EXCLUDED from the workspace (a path
  #                               dependency, not a member) and carries the
  #                               debug-assertions-gated error; `.cargo/config.toml`
  #                               `[profile.dev.package.leaf] debug-assertions =
  #                               false`. The member-named pins never reached it
  #                               (codex r8: `ok`, both gates). Must FAIL naming
  #                               `root`, the member being checked.
  #   dep-profile-manifest     -- the same override in the ROOT manifest.
  #   channel-override         -- linux-only-item, plus `[unstable]
  #                               profile-rustflags` and `[profile.dev] rustflags`
  #                               forging `target_os="linux"` -- live only when
  #                               cargo's channel is overridden, so the probe sets
  #                               `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS`
  #                               and expects the refusal; with the token dropped
  #                               from the refusal list this fixture prints `ok`.
  #   progress-config          -- sdk-blocked, plus `[term] progress.when =
  #                               "always"` / `progress.width = 80`: cargo then
  #                               writes `\r` before `error:` (codex r8) and the
  #                               column-0 anchor misses it. Must still be
  #                               "blocked": env outranks config, and the gate
  #                               exports CARGO_TERM_PROGRESS_WHEN=never.
  #   feature-gated-linux-item -- `leaf` declares feature `dark`; the Linux-only
  #                               use sits behind `cfg(feature = "dark")`. The
  #                               base pass is clean; the feature pass must FAIL
  #                               naming `leaf` and `dark`.
  #   clean-with-feature       -- `leaf` declares `dark` and gates nothing: the
  #                               OK line must count ONE feature pass.
  #   feature-fake             -- `root` declares `dark`; behind it, a
  #                               compile_error! QUOTING cargo's SDK sentence.
  #                               The round-10 feature pass had a one-line grep
  #                               classifier and printed `ok` (codex r9 and the
  #                               fresh-context reviewer, independently).
  #   feature-real             -- `dark = ["devshim/sdk"]`: a DEV-dependency's
  #                               feature pulls an optional panicking `ring`,
  #                               and root's own lib carries a real error
  #                               behind `dark`. `--keep-going` emits both; the
  #                               masking shape of round 3, on the new path.
  #   feature-blocked          -- feature-real without the real error: a
  #                               feature pass that is GENUINELY SDK-blocked is
  #                               reported as such and NOT counted as a pass.
  #   proc-macro-feature       -- proc-macro-member whose `dark` feature hides
  #                               a compile error: host-only or not, a feature
  #                               pass still runs and still FAILs.
  #   env-build-script         -- `leaf` has a build.rs that emits
  #                               `cargo:rustc-cfg=forged` when MAKNAE_FORGE is
  #                               in ITS environment, and a Linux-only use behind
  #                               `cfg(not(forged))`. The variable is on no
  #                               refusal list and no pin names it: only the
  #                               allowlist keeps it from the build script.
  #   config-env-build-script  -- the same, with `[env] MAKNAE_FORGE = "1"` in
  #                               the tree's config: only the outside cwd keeps
  #                               it from the build script (cargo's `[env]`
  #                               table is delivered to build scripts).
  #   portable-feature         -- `root` depends on an EXCLUDED path crate
  #                               `ring` whose build.rs needs an SDK unless its
  #                               `portable` feature is on; root declares
  #                               `portable = ["ring/portable"]` and hides an
  #                               error behind it. The base pass is genuinely
  #                               blocked; the feature pass is buildable and
  #                               must still run and FAIL (codex r10).
  #   build-dir-config         -- clean, plus `[build] build-dir` in the tree's
  #                               config (codex r9: a false FAIL when it was
  #                               read). From outside the tree it is not read.
  local variant="$1" sdk="${2:-ring}" d ws_extra=""
  d="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$d/crates/root/src" "$d/crates/leaf/src"
  local members='"crates/root", "crates/leaf"' extra_dep=""
  case "$variant" in
    two-sdk)
      for nm in aws-lc-sys ring; do
        mkdir -p "$d/crates/$nm/src"
        printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' "$nm" > "$d/crates/$nm/Cargo.toml"
        printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/$nm/build.rs"; : > "$d/crates/$nm/src/lib.rs"
      done
      mkdir -p "$d/crates/a/src" "$d/crates/b/src"
      printf '[package]\nname = "a"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\naws-lc-sys = { path = "../aws-lc-sys" }\n' > "$d/crates/a/Cargo.toml"; : > "$d/crates/a/src/lib.rs"
      printf '[package]\nname = "b"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nring = { path = "../ring" }\n' > "$d/crates/b/Cargo.toml"; : > "$d/crates/b/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/a", "crates/b", "crates/aws-lc-sys", "crates/ring"' ;;
    case-sdk)
      mkdir -p "$d/crates/Ring/src"
      printf '[package]\nname = "Ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/Ring/Cargo.toml"
      printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/Ring/build.rs"; : > "$d/crates/Ring/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/Ring"'
      extra_dep='Ring = { path = "../Ring" }' ;;
    lock-deleting-build)
      printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/leaf/Cargo.toml"
      printf 'fn main() { let _ = std::fs::remove_file(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")); }\n' > "$d/crates/leaf/build.rs" ;;
    unbuilt-dep-after)
      mkdir -p "$d/crates/ring/src" "$d/crates/zdep/src"
      printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/ring/Cargo.toml"
      printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/ring/build.rs"; : > "$d/crates/ring/src/lib.rs"
      printf '[package]\nname = "zdep"\nversion = "0.0.0"\nedition = "2021"\n' > "$d/crates/zdep/Cargo.toml"
      # Big enough that rustc has not finished it before ring's build script fails.
      python3 -c 'print("".join(f"pub fn f{i}() -> u64 {{ {i} }}" + chr(10) for i in range(6000)))' > "$d/crates/zdep/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/ring", "crates/zdep"'
      extra_dep='zdep = { path = "../zdep" }' ;;
    warning-in-blocked)
      mkdir -p "$d/crates/ring/src"
      printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/ring/Cargo.toml"
      printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/ring/build.rs"; : > "$d/crates/ring/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/ring"'
      extra_dep='ring = { path = "../ring" }' ;;
    pkg-profile-config)
      mkdir -p "$d/.cargo"; printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' > "$d/.cargo/config.toml" ;;
    dep-profile-config|dep-profile-manifest)
      members='"crates/root"'; ws_extra=$'exclude = ["crates/leaf"]\n'
      [ "$variant" = dep-profile-config ] && { mkdir -p "$d/.cargo"; printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' > "$d/.cargo/config.toml"; } ;;
    bootstrap-config)
      mkdir -p "$d/.cargo"; printf '[env]\nRUSTC_BOOTSTRAP = { value = "1", force = true }\n' > "$d/.cargo/config.toml" ;;
    panic-config)
      mkdir -p "$d/.cargo"; printf '[profile.dev]\npanic = "abort"\n' > "$d/.cargo/config.toml" ;;
    proc-macro-member)
      printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[lib]\nproc-macro = true\n' > "$d/crates/leaf/Cargo.toml" ;;
    proc-macro-feature)
      printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[lib]\nproc-macro = true\n[features]\ndark = []\n' > "$d/crates/leaf/Cargo.toml" ;;
    portable-feature)
      mkdir -p "$d/deps/ring/src"; ws_extra=$'exclude = ["deps/ring"]\n'
      printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n[features]\nportable = []\n' > "$d/deps/ring/Cargo.toml"
      printf 'fn main() { if !cfg!(feature = "portable") { panic!("needs SDK"); } }\n' > "$d/deps/ring/build.rs"; : > "$d/deps/ring/src/lib.rs"
      extra_dep='ring = { path = "../../deps/ring" }' ;;
    env-build-script|config-env-build-script)
      printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/leaf/Cargo.toml"
      printf 'fn main() { println!("cargo:rustc-check-cfg=cfg(forged)"); if std::env::var_os("MAKNAE_FORGE").is_some() { println!("cargo:rustc-cfg=forged"); } }\n' > "$d/crates/leaf/build.rs" ;;
    feature-real|feature-blocked)
      mkdir -p "$d/crates/ring/src" "$d/crates/devshim/src"
      printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/ring/Cargo.toml"
      printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/ring/build.rs"; : > "$d/crates/ring/src/lib.rs"
      printf '[package]\nname = "devshim"\nversion = "0.0.0"\nedition = "2021"\n[features]\nsdk = ["dep:ring"]\n[dependencies]\nring = { path = "../ring", optional = true }\n' > "$d/crates/devshim/Cargo.toml"; : > "$d/crates/devshim/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/ring", "crates/devshim"' ;;
    required-features-bin)
      rm -rf "$d/crates/root/src"; mkdir -p "$d/crates/root/src"
      printf 'compile_error!("HIDDEN_BIN_REAL_ERROR");\nfn main() {}\n' > "$d/crates/root/src/main.rs" ;;
    debug-assertions-config)
      mkdir -p "$d/.cargo"; printf '[profile.dev]\ndebug-assertions = false\n' > "$d/.cargo/config.toml" ;;
    config-rustflags)
      mkdir -p "$d/.cargo"
      printf '[build]\nrustflags = ["--cfg", "target_os=\\"linux\\"", "-Aexplicit_builtin_cfgs_in_flags"]\n' > "$d/.cargo/config.toml" ;;
    config-target-rustflags)
      mkdir -p "$d/.cargo"
      printf '[target.aarch64-apple-darwin]\nrustflags = ["--cfg", "target_os=\\"linux\\"", "-Aexplicit_builtin_cfgs_in_flags"]\n' > "$d/.cargo/config.toml" ;;
    config-wrapper)
      mkdir -p "$d/bin"
      printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "%s/wrapper.log"\nexec "$@"\n' "$d" > "$d/bin/wrap"; chmod +x "$d/bin/wrap" ;;
    devdep-sdk-plus-real-error|silent-rustc-death|multiline-fake-line)
      mkdir -p "$d/crates/ring/src"
      printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$d/crates/ring/Cargo.toml"
      printf 'fn main() { panic!("needs SDK"); }\n' > "$d/crates/ring/build.rs"
      : > "$d/crates/ring/src/lib.rs"
      members='"crates/root", "crates/leaf", "crates/ring"' ;;
    sdk-blocked|other-build-failure|progress-config)
      local nm="$sdk"; [ "$variant" = other-build-failure ] && nm="notsdk"
      mkdir -p "$d/crates/$nm/src"
      printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' "$nm" > "$d/crates/$nm/Cargo.toml"
      # The panic text QUOTES cargo's own sentence, naming a real SDK crate. With
      # an UNANCHORED classifier that quoted line (cargo prints build-script
      # stderr indented, never at column 0) flipped a FAIL into a green
      # "blocked"; the anchored `^error: ` form ignores it. This is what makes
      # the `notsdk` probe below exercise the anchor. Codex showed the round-3
      # "inert" claim was overstated: `compile_error!("error: failed to run
      # custom build command for ...")` rendered `error: error: failed ...` --
      # matched unanchored, not anchored -- and exclusivity alone let it
      # through. Since round 4 the span-line and tree corroborations refuse
      # that case with or without the anchor, so the anchor is now the FIRST
      # filter of four rather than a control on its own.
      printf 'fn main() { panic!("simulated SDK failure: failed to run custom build command for `ring v0.17.14` (quoted)"); }\n' > "$d/crates/$nm/build.rs"
      : > "$d/crates/$nm/src/lib.rs"
      members="\"crates/root\", \"crates/leaf\", \"crates/$nm\""
      extra_dep="$(printf '%s = { path = "../%s" }\n' "$nm" "$nm")" ;;
  esac
  printf '[workspace]\nresolver = "3"\nmembers = [%s]\n%s' "$members" "$ws_extra" > "$d/Cargo.toml"
  [ "$variant" = pkg-profile-manifest ] && printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' >> "$d/Cargo.toml"
  cp "$here/../../rust-toolchain.toml" "$d/rust-toolchain.toml"
  if [ "$variant" = required-features-bin ]; then
    printf '[package]\nname = "root"\nversion = "0.0.0"\nedition = "2021"\n[features]\nhidden = []\n[dependencies]\nleaf = { path = "../leaf" }\n[[bin]]\nname = "root"\npath = "src/main.rs"\nrequired-features = ["hidden"]\n' > "$d/crates/root/Cargo.toml"
  else
  {
    printf '[package]\nname = "root"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nleaf = { path = "../leaf" }\n'
    [ -n "$extra_dep" ] && printf '%s\n' "$extra_dep"
    case "$variant" in devdep-sdk-plus-real-error|silent-rustc-death|unbuilt-dep-after|multiline-fake-line) printf '[dev-dependencies]\nring = { path = "../ring" }\n' ;; esac
    case "$variant" in
      feature-fake) printf '[features]\ndark = []\n' ;;
      portable-feature) printf '[features]\nportable = ["ring/portable"]\n' ;;
      feature-real|feature-blocked) printf '[features]\ndark = ["devshim/sdk"]\n[dev-dependencies]\ndevshim = { path = "../devshim" }\n' ;;
    esac
  } > "$d/crates/root/Cargo.toml"
  fi
  case "$variant" in
    required-features-bin) : ;;   # main.rs written above; no lib
    devdep-sdk-plus-real-error)
      printf 'pub fn r() -> u8 { leaf::l() }\npub fn boom() -> u8 { undeclared_fn_real_darwin_error() }\n' > "$d/crates/root/src/lib.rs" ;;
    unbuilt-dep-after)
      printf 'pub fn r() -> u64 { zdep::f1() + leaf::l() as u64 }\npub fn boom() -> u8 { undeclared_fn_real_darwin_error() }\n' > "$d/crates/root/src/lib.rs" ;;
    fake-cargo-line)
      printf 'pub fn r() -> u8 { leaf::l() }\ncompile_error!("failed to run custom build command for `ring v0.17.14`");\n' > "$d/crates/root/src/lib.rs" ;;
    multiline-fake-line)
      printf 'pub fn r() -> u8 { leaf::l() }\ncompile_error!("failed to run custom build command for `ring v0.0.0`\\n\\nthe real darwin error is hidden below");\n' > "$d/crates/root/src/lib.rs" ;;
    proc-macro-member|proc-macro-feature)
      printf 'pub fn r() -> u8 { 7 }\n' > "$d/crates/root/src/lib.rs" ;;
    feature-fake)
      printf 'pub fn r() -> u8 { leaf::l() }\n#[cfg(feature = "dark")]\ncompile_error!("failed to run custom build command for `ring v0.0.0`");\n' > "$d/crates/root/src/lib.rs" ;;
    feature-real)
      printf 'pub fn r() -> u8 { leaf::l() }\n#[cfg(feature = "dark")]\ncompile_error!("REAL_DARWIN_ERROR_BEHIND_DARK");\n' > "$d/crates/root/src/lib.rs" ;;
    portable-feature)
      printf 'pub fn r() -> u8 { leaf::l() }\n#[cfg(feature = "portable")]\ncompile_error!("PORTABLE_DARWIN_SENTINEL");\n' > "$d/crates/root/src/lib.rs" ;;
    *)
      printf 'pub fn r() -> u8 { leaf::l() }\n' > "$d/crates/root/src/lib.rs" ;;
  esac
  case "$variant" in
    lock-deleting-build|proc-macro-member|proc-macro-feature|env-build-script|config-env-build-script) : ;;
    feature-gated-linux-item|clean-with-feature) printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n[features]\ndark = []\n' > "$d/crates/leaf/Cargo.toml" ;;
    *) printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n' > "$d/crates/leaf/Cargo.toml" ;;
  esac
  {
    # An inner attribute must come FIRST: printed after an item it is a syntax
    # error, and the bootstrap probes were then green for the wrong reason
    # (measured: the neutraliser mutation survived).
    case "$variant" in bootstrap-gated|bootstrap-config) printf '#![cfg_attr(target_os = "macos", feature(never_type))]\n' ;; esac
    case "$variant" in proc-macro-member|proc-macro-feature) : ;; *) printf 'pub fn l() -> u8 { 7 }\n' ;; esac
    [ "$variant" = warning-in-blocked ] && printf 'pub fn w() { let unused_var_makes_a_spanned_warning = 3; }\n'
    case "$variant" in
      proc-macro-member)
        printf 'use proc_macro::TokenStream;\n#[proc_macro]\npub fn noop(i: TokenStream) -> TokenStream { i }\n' ;;
      proc-macro-feature)
        printf 'use proc_macro::TokenStream;\n#[proc_macro]\npub fn noop(i: TokenStream) -> TokenStream { i }\n#[cfg(feature = "dark")]\ncompile_error!("PROC_MACRO_FEATURE_ERROR");\n' ;;
      panic-gated|panic-config)
        printf '#[cfg(all(not(test), panic = "unwind"))]\ncompile_error!("REAL_DARWIN_ERROR_BEHIND_PANIC_UNWIND");\n' ;;
      debug-assertions-gated|debug-assertions-config|pkg-profile-config|pkg-profile-manifest|dep-profile-config|dep-profile-manifest)
        printf '#[cfg(all(target_os = "macos", debug_assertions))]\ncompile_error!("REAL_DARWIN_ERROR_BEHIND_DEBUG_ASSERTIONS");\n' ;;
      linux-only-item|config-rustflags|config-target-rustflags|channel-override)
        printf '#[cfg(target_os = "linux")]\nfn linux_only() -> u8 { 1 }\npub fn uses_it() -> u8 { linux_only() }\n' ;;
      feature-gated-linux-item)
        printf '#[cfg(target_os = "linux")]\nfn linux_only() -> u8 { 1 }\n#[cfg(feature = "dark")]\npub fn uses_it() -> u8 { linux_only() }\n' ;;
      env-build-script|config-env-build-script)
        printf '#[cfg(target_os = "linux")]\nfn linux_only() -> u8 { 1 }\n#[cfg(not(forged))]\npub fn uses_it() -> u8 { linux_only() }\n' ;;
      linux-only-item-in-tests)
        printf '#[cfg(target_os = "linux")]\nfn linux_only() -> u8 { 1 }\n#[cfg(test)]\nmod t { #[test] fn s() { assert_eq!(super::linux_only(), 1); } }\n' ;;
    esac
  } > "$d/crates/leaf/src/lib.rs"
  ( cd "$d" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  # Also written AFTER the lockfile: `[unstable]` / `[profile.dev] rustflags`
  # (stable cargo warns on them; the fixture's own generate-lockfile need not
  # see them), the progress bar, and the root-manifest profile override.
  case "$variant" in
    channel-override) mkdir -p "$d/.cargo"; printf '[unstable]\nprofile-rustflags = true\n[profile.dev]\nrustflags = ["--cfg", "target_os=\\"linux\\"", "-Aexplicit_builtin_cfgs_in_flags"]\n' > "$d/.cargo/config.toml" ;;
    progress-config) mkdir -p "$d/.cargo"; printf '[term]\nprogress.when = "always"\nprogress.width = 80\n' > "$d/.cargo/config.toml" ;;
    dep-profile-manifest) printf '[profile.dev.package.leaf]\ndebug-assertions = false\n' >> "$d/Cargo.toml" ;;
    build-dir-config) mkdir -p "$d/.cargo"; printf '[build]\nbuild-dir = "target/separate"\n' > "$d/.cargo/config.toml" ;;
    config-env-build-script) mkdir -p "$d/.cargo"; printf '[env]\nMAKNAE_FORGE = "1"\n' > "$d/.cargo/config.toml" ;;
  esac
  # Written AFTER the lockfile: the fixture's own `generate-lockfile` runs
  # `rustc -vV` and, with the config already present, that call landed in the
  # wrapper log and was recorded as a gate residue. It was the fixture's.
  if [ "$variant" = config-wrapper ]; then
    mkdir -p "$d/.cargo"; printf '[build]\nrustc-wrapper = "%s/bin/wrap"\n' "$d" > "$d/.cargo/config.toml"
  fi
  if [ "$variant" = stale-lock ]; then
    # Add a member AFTER the lock was written; `--locked` must now refuse.
    mkdir -p "$d/crates/late/src"
    printf '[package]\nname = "late"\nversion = "0.0.0"\nedition = "2021"\n' > "$d/crates/late/Cargo.toml"; : > "$d/crates/late/src/lib.rs"
    printf '[workspace]\nresolver = "3"\nmembers = ["crates/root", "crates/leaf", "crates/late"]\n' > "$d/Cargo.toml"
  fi
  printf '%s' "$d"
}

# ---------------------------------------------------------------- guard probes
# The gate carries the same guards as clippy-all.sh. Each has a probe there
# and, until this block, none here -- so the toolchain pin, for one, was
# enforced and unproven. Same fixtures, same FAIL strings, darwin labels.
tmpD0="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpD0/Cargo.toml"
cp "$here/../../rust-toolchain.toml" "$tmpD0/rust-toolchain.toml"
expect_reject_because "darwin-cross-check/zero-members-is-refused" \
  "resolved ZERO" \
  "$here/darwin-cross-check.sh" --root "$tmpD0" --check-inputs

tmpD1="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = ["nope"]\n' > "$tmpD1/Cargo.toml"
cp "$here/../../rust-toolchain.toml" "$tmpD1/rust-toolchain.toml"
expect_reject_because "darwin-cross-check/metadata-failure-is-not-silent" \
  "cargo metadata failed" \
  "$here/darwin-cross-check.sh" --root "$tmpD1" --check-inputs

tmpD2="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpD2/Cargo.toml"
expect_reject_because "darwin-cross-check/missing-toolchain-file-is-refused" \
  "missing" \
  "$here/darwin-cross-check.sh" --root "$tmpD2" --check-inputs

tmpD3="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpD3/Cargo.toml"
printf '[toolchain]\ncomponents = ["clippy"]\n' > "$tmpD3/rust-toolchain.toml"
expect_reject_because "darwin-cross-check/no-channel-is-refused" \
  "no [toolchain] channel" \
  "$here/darwin-cross-check.sh" --root "$tmpD3" --check-inputs

for ch in stable nightly-2026-01-01 1garbage.2whatever; do
  tmpD4="$(mktemp -d -p "$NC_TMP")"
  printf '[workspace]\nresolver = "3"\nmembers = []\n' > "$tmpD4/Cargo.toml"
  printf '[toolchain]\nchannel = "%s"\n' "$ch" > "$tmpD4/rust-toolchain.toml"
  expect_reject_because "darwin-cross-check/unpinned-channel-$ch-is-refused" \
    "is not a pinned release" \
    "$here/darwin-cross-check.sh" --root "$tmpD4" --check-inputs
done

expect_reject_because "darwin-cross-check/unknown-argument-is-refused" \
  "unknown argument" \
  "$here/darwin-cross-check.sh" --chek-inputs

expect_reject_because "darwin-cross-check/conflicting-mode-flags-are-refused" \
  "conflicting mode flags" \
  "$here/darwin-cross-check.sh" --check-inputs --check-inputs

expect_reject_because "darwin-cross-check/unenterable-root-is-refused" \
  "cannot enter --root '/nonexistent-198'" \
  "$here/darwin-cross-check.sh" --root /nonexistent-198 --check-inputs

# The pin is ENFORCED against BOTH tools. A cargo shim reporting a fake version
# is hermetic (no second toolchain needed); the RUSTC override is the case
# codex found: cargo 1.98.1 happily drives a 1.94.1 rustc and reports the pin.
tmpD5="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD5/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_CARGO=%q\n' "$(command -v cargo)"; cat; } > "$tmpD5/bin/cargo" <<'SHIM'
if [ "${1:-}" = --version ]; then echo "cargo 1.0.0 (fake 2000-01-01)"; exit 0; fi
exec "$REAL_CARGO" "$@"
SHIM
chmod +x "$tmpD5/bin/cargo"
# ...and the rustc half of the pin, independently: a `rustc` shim that answers
# `--version` with a fake and passes everything else through. Deleting the
# rustc query survived every other probe.

expect_reject_because "darwin-cross-check/toolchain-mismatch-is-refused" \
  "toolchain mismatch" \
  env REAL_CARGO="$(command -v cargo)" PATH="$tmpD5/bin:$PATH" \
  "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs
expect_reject_because "darwin-cross-check/rustc-override-is-refused" \
  "RUSTC is set" \
  env RUSTC=/usr/bin/false \
  "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs
expect_reject_because "darwin-cross-check/rustc-wrapper-is-refused" \
  "RUSTC_WRAPPER is set" \
  env RUSTC_WRAPPER=/usr/bin/env \
  "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs
# ...and the four other spellings cargo honours. Measured with a logging
# wrapper: each drove every compile while the gate printed the pin.
for v in RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER; do
  expect_reject_because "darwin-cross-check/$v-is-refused" \
    "$v is set" \
    env "$v=/usr/bin/env" \
    "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs
done

tmpD6="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD6/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_CARGO=%q\n' "$(command -v cargo)"; cat; } > "$tmpD6/bin/cargo" <<'SHIM'
if [ "${1:-}" = metadata ]; then exec "$REAL_CARGO" "$@"; fi
exit 101
SHIM
chmod +x "$tmpD6/bin/cargo"
expect_reject_because "darwin-cross-check/unanswerable-cargo-version-is-not-mute" \
  "cannot determine the active cargo version" \
  env REAL_CARGO="$(command -v cargo)" PATH="$tmpD6/bin:$PATH" \
  "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs

if [ -x /bin/bash ] && /bin/bash -c '[ "${BASH_VERSINFO[0]}" -lt 4 ]' 2>/dev/null; then
  expect_reject_because "darwin-cross-check/system-bash-3.2-is-refused" \
    "bash >= 4 required" \
    /bin/bash "$here/darwin-cross-check.sh" --check-inputs
else
  skipped=$((skipped+1)); echo "skip: [darwin-cross-check/system-bash-3.2-is-refused] no bash < 4 at /bin/bash"
fi

# A missing darwin target is a FAIL naming the fix, never a skip. (Placed
# BEFORE the target-gated block so it runs everywhere.)
tmpD7="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD7/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTUP=%q\n' "$(command -v rustup)"; cat; } > "$tmpD7/bin/rustup" <<'SHIM'
if [ "${1:-}" = target ]; then exit 0; fi
exec "$REAL_RUSTUP" "$@"
SHIM
chmod +x "$tmpD7/bin/rustup"
expect_reject_because "darwin-cross-check/missing-target-is-a-FAIL-not-a-skip" \
  "rustup target add aarch64-apple-darwin" \
  env REAL_RUSTUP="$(command -v rustup)" PATH="$tmpD7/bin:$PATH" \
  "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs

# ACCEPT: the target check is scoped to `$root`, not the caller's cwd. A rustup
# shim that reports the target ONLY when RUSTUP_TOOLCHAIN equals the pin --
# the gate runs every toolchain call from a cwd OUTSIDE the tree and carries
# the pin in its allowlisted environment; "drop the pin" is caught here
# `cd "$root" &&`. No second toolchain needed -- an earlier comment claimed
# this could not be probed hermetically; it can.
tmpD10="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD10/bin"
{ printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTUP=%q\n' "$(command -v rustup)"; printf 'EXPECT_CHANNEL=%q\n' "$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$here/../../rust-toolchain.toml")"; cat; } > "$tmpD10/bin/rustup" <<'SHIM'
if [ "${1:-}" = target ]; then [ "${RUSTUP_TOOLCHAIN:-}" = "$EXPECT_CHANNEL" ] && echo aarch64-apple-darwin; exit 0; fi
exec "$REAL_RUSTUP" "$@"
SHIM
chmod +x "$tmpD10/bin/rustup"
expect_accept "darwin-cross-check/target-check-is-scoped-to-root-not-cwd" \
  "ran NO check" \
  env REAL_RUSTUP="$(command -v rustup)" EXPECT_CHANNEL="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$here/../../rust-toolchain.toml")" PATH="$tmpD10/bin:$PATH" \
  bash -c 'cd /tmp && exec "$0" "$@"' "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs

# ------------------------------------------------- the check itself, observed
# The number of probes inside the target-gated block. Hand-counted, and then
# CHECKED: when the block runs, the probes it added to `$total` must equal this
# constant, so a probe added without bumping it is a harness failure on every
# host that has the target -- rather than a silently wrong skip count on every
# host that does not (which is how 17 stood for 20 after round 3 added three
# -- and how 24 stood for 23 the first time this check ran, and 38 for 39
# the third).
darwin_block_probes=85
if rustup target list --installed 2>/dev/null | grep -q '^aarch64-apple-darwin$'; then
  darwin_block_total_before=$total
  # Since round 11 the gates run cargo hermetically (env -i + an outside cwd),
  # so the env-spelling and tree-config fixtures below observe THOSE TWO
  # MECHANISMS, not the individual pins their comments name; the `--config`
  # pins are observed only by the root-MANIFEST fixtures (pkg-profile-manifest,
  # dep-profile-manifest). Recorded (critical-review r10), not re-litigated.
  #
  # On a host whose triple IS the target the gate refuses any SDK block (the
  # SDK is present; a build-script failure there is real) while still echoing
  # the classification. These two helpers assert the classification on BOTH
  # hosts and the verdict per host: rc 0 elsewhere, the host-rule FAIL here.
  darwin_host=0; [ "$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')" = aarch64-apple-darwin ] && darwin_host=1
  expect_blocked() { # <label> <must-contain> <cmd...>
    local label="$1" want="$2"; shift 2; total=$((total+1)); local out rc
    if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
    if [ "$darwin_host" = 1 ]; then
      if [ "$rc" -ne 0 ] && grep -q 'FAIL: on a host whose triple IS the target' <<<"$out" && grep -q -- "$want" <<<"$out"; then
        echo "neg-ok: [$label] classified, refused on a darwin host, and reported '$want'"; pass=$((pass+1))
      else
        echo "NEG-FAIL: [$label] on a darwin host: wanted the host-rule FAIL plus '$want' (rc=$rc): $out"
      fi
    elif [ "$rc" -eq 0 ] && grep -q -- "$want" <<<"$out"; then
      echo "pos-ok: [$label] gate accepted and reported '$want'"; pass=$((pass+1))
    else
      echo "POS-FAIL: [$label] (rc=$rc) wanted '$want': $out"
    fi
  }
  expect_blocked_count() { # <label> <prefix> <expected> <cmd...>
    local label="$1" prefix="$2" expected="$3"; shift 3; total=$((total+1)); local out rc n
    if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
    n="$(printf '%s' "$out" | sed -n "s/.*${prefix}\([0-9][0-9]*\).*/\1/p" | head -1)"
    if [ "$darwin_host" = 1 ]; then
      if [ "$rc" -ne 0 ] && grep -q 'FAIL: on a host whose triple IS the target' <<<"$out" && [ "$n" = "$expected" ]; then
        echo "neg-ok: [$label] classified ($prefix$n), then refused on a darwin host"; pass=$((pass+1))
      else
        echo "NEG-FAIL: [$label] on a darwin host: wanted the host-rule FAIL with $prefix$expected, got rc=$rc, '$n': $out"
      fi
    elif [ "$rc" -eq 0 ] && [ "$n" = "$expected" ]; then
      echo "pos-ok: [$label] gate accepted, examined $n (expected $expected)"; pass=$((pass+1))
    else
      echo "POS-FAIL: [$label] (rc=$rc) examined '$n' but expected $expected: $out"
    fi
  }
  expect_accept "darwin-cross-check/check-inputs-does-not-claim-a-check" \
    "ran NO check" \
    "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs

  tmpD5r="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD5r/bin"
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTC=%q\n' "$(cd "$here/../.." && rustup which rustc)"; cat; } > "$tmpD5r/bin/rustc" <<'SHIM'
  if [ "${1:-}" = --version ]; then echo "rustc 1.0.0 (fake 2000-01-01)"; exit 0; fi
  exec "$REAL_RUSTC" "$@"
SHIM
  chmod +x "$tmpD5r/bin/rustc"
  # ACCEPT: a `rustc` shim on PATH never reaches the check. (In the target-
  # dependent block since round 13: `--check-inputs` needs the target too, and
  # this probe used to leak past the skip on hosts without it — PR review.) The compiler is
  # resolved by PATH under the pin (`rustup which rustc`) and the resolved BINARY
  # is version-checked (rounds 11-12); the PATH `rustc` itself is never run.
  # (Until round 11 this probe expected a mismatch FAIL from the proxy check;
  # the proxy is no longer what runs, and the live route -- `rustup which` --
  # is probed by the-resolved-rustc-binary-is-version-checked.)
  expect_accept "darwin-cross-check/a-PATH-rustc-shim-never-reaches-the-check" \
    "ran NO check" \
    env PATH="$tmpD5r/bin:$PATH" \
    "$here/darwin-cross-check.sh" --root "$here/../.." --check-inputs

  # ACCEPT, AND THE TARGET DIR EXISTS: the clean fixture checks both members,
  # and the GATE-OWNED `target/darwin-cross-check/aarch64-apple-darwin/` is
  # present afterwards -- which is what a
  # `--target` build leaves and a host build does not, on ANY host. Kills
  # "drop --target" everywhere, and "check only the first member" (count).
  fx_dc="$(darwin_fixture clean)"
  expect_reported_count "darwin-cross-check/clean-fixture-checks-every-member" \
    "cross-checked " 2 \
    "$here/darwin-cross-check.sh" --root "$fx_dc"
  total=$((total+1))
  if [ -d "$fx_dc/target/darwin-cross-check/aarch64-apple-darwin" ]; then
    echo "pos-ok: [darwin-cross-check/the-check-really-targets-darwin] target/darwin-cross-check/aarch64-apple-darwin/ exists after the run"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/the-check-really-targets-darwin] no target/darwin-cross-check/aarch64-apple-darwin/ after the run — the check built for the HOST or into an unowned dir: $(ls -R "$fx_dc/target" 2>/dev/null | head -5 | tr '\n' ' ')"
  fi

  # REJECT: a Linux-only item used unconditionally fails the darwin check, and
  # the FAIL names the member and says it was NOT an SDK failure.
  fx_dl="$(darwin_fixture linux-only-item)"
  expect_reject_because "darwin-cross-check/linux-only-item-fails-the-darwin-check" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_dl"

  # REJECT ×3: rustflags must not forge the target. `--cfg target_os="linux"`
  # (with the builtin-cfg lint allowed) made this same fixture PASS the darwin
  # check through every source cargo honours -- RUSTFLAGS, the encoded form,
  # and `[build] rustflags` in a config file. The gate's explicit empty
  # CARGO_ENCODED_RUSTFLAGS outranks all three.
  expect_reject_because "darwin-cross-check/RUSTFLAGS-cannot-forge-the-target" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env RUSTFLAGS='--cfg target_os="linux" -Aexplicit_builtin_cfgs_in_flags' \
    "$here/darwin-cross-check.sh" --root "$fx_dl"
  expect_reject_because "darwin-cross-check/CARGO_ENCODED_RUSTFLAGS-cannot-forge-the-target" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env CARGO_ENCODED_RUSTFLAGS="$(printf -- '--cfg\x1ftarget_os="linux"\x1f-Aexplicit_builtin_cfgs_in_flags')" \
    "$here/darwin-cross-check.sh" --root "$fx_dl"
  expect_reject_because "darwin-cross-check/target-specific-RUSTFLAGS-cannot-forge-the-target" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS='--cfg target_os="linux" -Aexplicit_builtin_cfgs_in_flags' \
    "$here/darwin-cross-check.sh" --root "$fx_dl"
  fx_cr="$(darwin_fixture config-rustflags)"
  expect_reject_because "darwin-cross-check/config-file-rustflags-cannot-forge-the-target" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_cr"
  fx_ctr="$(darwin_fixture config-target-rustflags)"
  expect_reject_because "darwin-cross-check/config-file-target-rustflags-cannot-forge-the-target" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_ctr"

  # REJECT: the same item reachable only from a TEST target -- kills dropping
  # `--all-targets`.
  fx_dt="$(darwin_fixture linux-only-item-in-tests)"
  expect_reject_because "darwin-cross-check/linux-only-item-in-a-test-target-fails-the-darwin-check" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_dt"

  # REJECT, AND NEVER SAY OK.
  expect_reject_without "darwin-cross-check/a-failing-check-never-prints-the-ok-line" \
    "cross-check failed for aarch64-apple-darwin" "darwin-cross-check: ok" \
    "$here/darwin-cross-check.sh" --root "$fx_dl"

  # ACCEPT, WITH THE CLASSIFICATION OBSERVED, FOR EACH OF THE THREE NAMES: a
  # build script that fails inside a crate named <sdk> makes its dependant
  # `root` SDK-blocked -- reported, named, and NOT a FAIL -- while `leaf` is
  # checked. Kills narrowing the name set (an earlier suite let `{"ring"}`
  # alone survive) and kills dropping the package selection (a `-p`-less run
  # would build the panicking crate and FAIL the whole fixture).
  for sdk in ring aws-lc-sys aws-lc-fips-sys; do
    fx_ds="$(darwin_fixture sdk-blocked "$sdk")"
    expect_blocked_count "darwin-cross-check/$sdk-build-failure-is-classified-blocked-not-failed" \
      "cross-checked " 1 \
      "$here/darwin-cross-check.sh" --root "$fx_ds"
    expect_blocked "darwin-cross-check/$sdk-blocked-member-is-named" \
      "SDK-blocked from .*: $sdk root" \
      "$here/darwin-cross-check.sh" --root "$fx_ds"
    # ...and the WHY is echoed per blocked crate, so a CI reader sees the
    # cargo line that produced the classification, not just a name.
    # (No closing backtick in the pattern: for a PATH dependency cargo prints
    # `ring v0.0.0 (/abs/path/crates/ring)` before it closes the quote.)
    expect_blocked "darwin-cross-check/$sdk-blocked-member-shows-its-evidence" \
      "blocked: root — error: failed to run custom build command for \`$sdk v0.0.0" \
      "$here/darwin-cross-check.sh" --root "$fx_ds"
  done

  # REJECT: the SAME failing build script in a crate NOT named as an SDK crate
  # is a real failure. This is the fail-closed half of the classification.
  fx_do="$(darwin_fixture other-build-failure)"
  expect_reject_because "darwin-cross-check/non-sdk-build-failure-is-a-FAIL" \
    "not solely an SDK build-script failure" \
    "$here/darwin-cross-check.sh" --root "$fx_do"

  # REJECT: an SDK build-script failure must not MASK a real error. `root`
  # dev-depends on a panicking `ring` and carries a compile_error! in its lib;
  # under --all-targets both land in the same log. Presence-of-one-line called
  # this "blocked" and printed nothing.
  fx_dm="$(darwin_fixture devdep-sdk-plus-real-error)"
  expect_reject_because "darwin-cross-check/sdk-failure-does-not-mask-a-real-error" \
    "not solely an SDK build-script failure" \
    "$here/darwin-cross-check.sh" --root "$fx_dm"
  # (The `\[E…\]` alternative in the exclusivity regex is, like the tree
  # check, shadowed by the span-line check on this fixture: `error[E0425]`
  # always carries ` --> `, so removing the alternative survives (measured:
  # 45/45). Kept for the same reason; recorded as unobserved.)
  # ...and the co-occurrence is ASSERTED, not assumed: the printed log must
  # carry BOTH the real error and the SDK line, else this probe has quietly
  # become a duplicate of the plain compile-failure one (measured: on a fresh
  # target dir cargo cancels the pending build script once the lib fails; the
  # lines co-occur here only because `ring` sorts before `root` and its build
  # script is already compiled by the time `root` is checked).
  total=$((total+1))
  dm_out="$("$here/darwin-cross-check.sh" --root "$fx_dm" 2>&1 || true)"
  if grep -q 'undeclared_fn_real_darwin_error' <<<"$dm_out" && grep -Eq 'failed to run custom build command for `ring v' <<<"$dm_out"; then
    echo "neg-ok: [darwin-cross-check/masking-fixture-really-co-locates-both-errors] both the real error and the SDK line are in the log"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [darwin-cross-check/masking-fixture-really-co-locates-both-errors] the two errors did not co-occur — the masking probe proves nothing: $dm_out"
  fi

  # REJECT: a member with NO SDK crate in its graph whose own source renders
  # cargo's sentence at column 0 (`compile_error!`) is a FAIL. Three of the
  # gate's corroborations refuse it INDEPENDENTLY -- the span line, the
  # exclusivity check (its `could not compile` line), the tree check -- so
  # dropping any one survives the suite (measured: 50/50 each) and dropping
  # all three is caught. Recorded rather than claimed one-by-one.
  fx_fk="$(darwin_fixture fake-cargo-line)"
  expect_reject_because "darwin-cross-check/a-rendered-diagnostic-quoting-cargo-is-not-blocked" \
    "not solely an SDK build-script failure" \
    "$here/darwin-cross-check.sh" --root "$fx_fk"

  # REJECT: a multi-line rendered diagnostic whose first line is cargo's
  # sentence, in a member that DOES have `ring` in its tree. (a) and (d) are
  # honestly satisfied; (c) refuses via `could not compile`; and (b) must
  # refuse too now that an error block runs to the next header rather than to
  # the whitespace-only continuation line rustc renders.
  fx_ml="$(darwin_fixture multiline-fake-line)"
  expect_reject_because "darwin-cross-check/a-multiline-rendered-diagnostic-is-not-blocked" \
    "not solely an SDK build-script failure" \
    "$here/darwin-cross-check.sh" --root "$fx_ml"

  # REJECT: a rustc that dies with NO diagnostic (the SIGKILL / OOM / ENOSPC
  # shape) leaves only `error: could not compile` beside the SDK line. An
  # exemption for that summary line called this "blocked". A `rustc` shim on
  # PATH that passes `--version`/`-vV` through and exits 1 silently for root's
  # lib reproduces it hermetically; must be a FAIL.
  fx_sr="$(darwin_fixture silent-rustc-death)"
  # The gate exports RUSTC from `rustup which rustc` (so a PATH rustc shim no
  # longer reaches cargo -- that is the config-door fix working). The hermetic
  # route is therefore a `rustup` shim whose `which rustc` names the fake:
  # `--version`/`-vV`/`--print` pass through; root's lib exits 1 silently.
  tmpD9="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD9/bin"
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTC=%q\n' "$(cd "$here/../.." && rustup which rustc)"; cat; } > "$tmpD9/bin/fake-rustc" <<'SHIM'
case " $* " in *" --version "*|*" -vV "*|*" -V "*|*" --print "*) exec "$REAL_RUSTC" "$@" ;; esac
case " $* " in *" --crate-name root "*) exit 1 ;; esac
exec "$REAL_RUSTC" "$@"
SHIM
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTUP=%q\n' "$(command -v rustup)"; printf 'FAKE_RUSTC=%q\n' "$tmpD9/bin/fake-rustc"; cat; } > "$tmpD9/bin/rustup" <<'SHIM'
if [ "${1:-}" = which ] && [ "${2:-}" = rustc ]; then echo "$FAKE_RUSTC"; exit 0; fi
exec "$REAL_RUSTUP" "$@"
SHIM
  chmod +x "$tmpD9/bin/fake-rustc" "$tmpD9/bin/rustup"
  expect_reject_because "darwin-cross-check/silent-rustc-death-is-not-blocked" \
    "not solely an SDK build-script failure" \
    env REAL_RUSTC="$(cd "$here/../.." && rustup which rustc || { echo "harness: rustup which rustc failed" >&2; exit 1; })" REAL_RUSTUP="$(command -v rustup)" FAKE_RUSTC="$tmpD9/bin/fake-rustc" PATH="$tmpD9/bin:$PATH" \
    "$here/darwin-cross-check.sh" --root "$fx_sr"

  # REJECT: `--locked` is really passed. A lock file that predates a member
  # must be refused by cargo, and the gate must surface that as a FAIL. This is
  # caught by the gate's RESOLVING `cargo metadata --locked`, which runs in
  # every mode before any check. The per-member `cargo check --locked` behind
  # it is NOT inert (round 3 said it was): a build script can rewrite the lock
  # AFTER metadata resolved it, and only the check's own `--locked` refuses
  # that -- see `a-build-script-that-rewrites-the-lock...` below.
  fx_sl="$(darwin_fixture stale-lock)"
  expect_reject_because "darwin-cross-check/stale-lock-is-refused-by---locked" \
    "--locked was passed" \
    "$here/darwin-cross-check.sh" --root "$fx_sl" --check-inputs

  # ACCEPT, EVIDENCE PER CRATE: two members blocked by DIFFERENT SDK crates
  # must each be attributed to their own — an accumulating log (`>>`) would
  # carry a's `aws-lc-sys` line into b's classification.
  fx_2s="$(darwin_fixture two-sdk)"
  expect_blocked "darwin-cross-check/evidence-names-each-members-own-sdk-crate-a" \
    "blocked: a — error: failed to run custom build command for \`aws-lc-sys v0.0.0" \
    "$here/darwin-cross-check.sh" --root "$fx_2s"
  expect_blocked "darwin-cross-check/evidence-names-each-members-own-sdk-crate-b" \
    "blocked: b — error: failed to run custom build command for \`ring v0.0.0" \
    "$here/darwin-cross-check.sh" --root "$fx_2s"

  # REJECT: crate names are case-sensitive. A panicking build script in a
  # crate named `Ring` is not an SDK failure; a case-insensitive classifier
  # would call it one.
  fx_cs="$(darwin_fixture case-sdk)"
  expect_reject_because "darwin-cross-check/Ring-is-not-ring" \
    "not solely an SDK build-script failure" \
    "$here/darwin-cross-check.sh" --root "$fx_cs"

  # REJECT: cargo's SCHEDULER must not decide whether a real error exists.
  # `root` has a real error in its lib AND a dependency (`zdep`) that is still
  # unbuilt when `root` is checked; `ring`'s build script fails first. Without
  # `--keep-going` cargo cancels root's lib and the log holds only the SDK
  # line -- "blocked", `ok`, rc 0 (reviewer-measured, default parallelism and
  # again with CARGO_BUILD_JOBS=1 on the plain masking fixture).
  fx_ub="$(darwin_fixture unbuilt-dep-after)"
  # Under CARGO_BUILD_JOBS=1 as well, so the mutation kill is deterministic:
  # at default parallelism the scheduler sometimes compiles root's lib before
  # ring's build script fails, and the mutant survives (measured 3 of 5).
  expect_reject_because "darwin-cross-check/a-cancelled-lib-compile-does-not-hide-a-real-error" \
    "not solely an SDK build-script failure" \
    env CARGO_BUILD_JOBS=1 "$here/darwin-cross-check.sh" --root "$fx_ub"
  expect_reject_because "darwin-cross-check/a-cancelled-lib-compile-does-not-hide-a-real-error-jobs1" \
    "not solely an SDK build-script failure" \
    env CARGO_BUILD_JOBS=1 "$here/darwin-cross-check.sh" --root "$fx_dm"

  # ACCEPT: a spanned WARNING in a blocked member's graph is not an error.
  # The span test is scoped to error blocks; whole-log it turned this into a
  # FAIL that invited loosening the classifier.
  fx_wb="$(darwin_fixture warning-in-blocked)"
  expect_blocked_count "darwin-cross-check/a-warning-in-a-blocked-members-graph-is-still-blocked" \
    "cross-checked " 1 \
    "$here/darwin-cross-check.sh" --root "$fx_wb"

  # ACCEPT, AND THE FILE-CONFIGURED WRAPPER WAS NEVER INVOKED: `.cargo/
  # config.toml` `[build] rustc-wrapper` is the seventh compiler-substitution
  # door; env beats config, and the gate exports an empty RUSTC_WRAPPER. The
  # shim logs every invocation; the log must not exist afterwards.
  fx_cw="$(darwin_fixture config-wrapper)"
  expect_accept "darwin-cross-check/config-file-rustc-wrapper-is-neutralised" \
    "cross-checked 2 crates" \
    "$here/darwin-cross-check.sh" --root "$fx_cw"
  # LIVENESS first: a plain `cargo check` in the fixture (no exports) MUST go
  # through the config wrapper, else a green below would only mean the config
  # never took. Then the log is cleared and the gate must leave it absent --
  # not "no compiles", ABSENT: with the config written after the fixture's own
  # lockfile generation, the gate is the only thing that could write it.
  total=$((total+1))
  ( cd "$fx_cw" && cargo check --locked >/dev/null 2>&1 || true )
  if grep -q -- '--crate-name' "$fx_cw/wrapper.log" 2>/dev/null; then
    echo "neg-ok: [darwin-cross-check/config-file-wrapper-fixture-is-live] a plain cargo check went through the config wrapper ($(grep -c -- '--crate-name' "$fx_cw/wrapper.log") compiles)"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [darwin-cross-check/config-file-wrapper-fixture-is-live] the config wrapper was never invoked by a plain cargo check — the fixture is inert and the probe below proves nothing"
  fi
  rm -f "$fx_cw/wrapper.log"; rm -rf "$fx_cw/target"
  "$here/darwin-cross-check.sh" --root "$fx_cw" >/dev/null 2>&1 || true
  total=$((total+1))
  if [ ! -e "$fx_cw/wrapper.log" ]; then
    echo "neg-ok: [darwin-cross-check/config-file-rustc-wrapper-never-ran-under-the-gate] no wrapper.log after the gate run"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [darwin-cross-check/config-file-rustc-wrapper-never-ran-under-the-gate] the config-file wrapper ran under the gate: $(tr '\n' ';' < "$fx_cw/wrapper.log" | cut -c1-120)"
  fi

  # REJECT: a member whose every target is gated by `required-features` is
  # a cargo NO-OP ("no targets matched"), exit 0, nothing compiled. It was
  # counted as checked. Now a member counts only if cargo emitted a
  # compiler artifact attributed to its manifest.
  fx_rf="$(darwin_fixture required-features-bin)"
  expect_reject_because "darwin-cross-check/a-member-with-no-matched-target-is-not-counted-as-checked" \
    "compiled NO aarch64-apple-darwin target of it" \
    "$here/darwin-cross-check.sh" --root "$fx_rf"

  # REJECT ×2: the PROFILE must not forge conditional compilation. An error
  # behind cfg(debug_assertions) vanished under `[profile.dev]
  # debug-assertions = false` and under CARGO_PROFILE_DEV_DEBUG_ASSERTIONS=false;
  # the gate pins the profile with `--config`, which outranks both.
  fx_da="$(darwin_fixture debug-assertions-gated)"
  expect_reject_because "darwin-cross-check/profile-env-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env CARGO_PROFILE_DEV_DEBUG_ASSERTIONS=false "$here/darwin-cross-check.sh" --root "$fx_da"
  fx_dac="$(darwin_fixture debug-assertions-config)"
  expect_reject_because "darwin-cross-check/profile-config-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_dac"

  # REJECT ×2: per-package profile overrides -- in config and in the ROOT
  # MANIFEST -- reach workspace members that cargo's `"*"` glob does not; a
  # named pin per member closes both.
  fx_ppc="$(darwin_fixture pkg-profile-config)"
  expect_reject_because "darwin-cross-check/per-package-profile-in-config-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_ppc"
  fx_ppm="$(darwin_fixture pkg-profile-manifest)"
  expect_reject_because "darwin-cross-check/per-package-profile-in-the-manifest-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_ppm"

  # REJECT ×2: RUSTC_BOOTSTRAP unlocks nightly gates on the pinned stable
  # compiler; refused from the environment, neutralised from `[env]`.
  fx_bs="$(darwin_fixture bootstrap-gated)"
  expect_reject_because "darwin-cross-check/RUSTC_BOOTSTRAP-is-refused" \
    "RUSTC_BOOTSTRAP is set" \
    env RUSTC_BOOTSTRAP=1 "$here/darwin-cross-check.sh" --root "$fx_bs"
  fx_bsc="$(darwin_fixture bootstrap-config)"
  expect_reject_because "darwin-cross-check/config-env-RUSTC_BOOTSTRAP-cannot-unlock-nightly-gates" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_bsc"

  # REJECT ×2: the PANIC STRATEGY is conditional compilation. An error behind
  # cfg(panic = "unwind") vanished under `[profile.dev] panic = "abort"` and
  # under CARGO_PROFILE_DEV_PANIC=abort; the gate pins unwind.
  fx_pg="$(darwin_fixture panic-gated)"
  expect_reject_because "darwin-cross-check/profile-env-cannot-forge-the-panic-strategy" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env CARGO_PROFILE_DEV_PANIC=abort "$here/darwin-cross-check.sh" --root "$fx_pg"
  fx_pc="$(darwin_fixture panic-config)"
  expect_reject_because "darwin-cross-check/profile-config-cannot-forge-the-panic-strategy" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_pc"

  # ACCEPT, host-only reported: a proc-macro member is compiled for the HOST;
  # it must be neither counted as darwin-checked nor blocked, and named. The
  # kind check classifies it before the counter runs, so the counter's own
  # `/<triple>/` filename filter is defence in depth behind it -- the
  # mutation "drop the filename filter" survives (measured: 75/75). Recorded,
  # not claimed; the filter stays because it is independent of how the kind
  # is declared.
  fx_pm="$(darwin_fixture proc-macro-member)"
  expect_reported_count "darwin-cross-check/a-proc-macro-member-is-not-counted-as-darwin-checked" \
    "cross-checked " 1 \
    "$here/darwin-cross-check.sh" --root "$fx_pm"
  expect_accept "darwin-cross-check/a-proc-macro-member-is-reported-host-only" \
    "host-only (proc-macro): leaf" \
    "$here/darwin-cross-check.sh" --root "$fx_pm"

  # The ORACLE must not count a host-only member either (codex r8: it predicted
  # two checked on this fixture; the gate correctly says one).
  total=$((total+1))
  pm_oracle="$(python3 "$here/darwin-cross-oracle.py" "$fx_pm" 2>/dev/null)" || pm_oracle="walk failed"
  if [ "${pm_oracle%% *}" = 1 ]; then
    echo "pos-ok: [darwin-cross-check/the-oracle-excludes-host-only-members] oracle predicts 1 on the proc-macro fixture, as the gate reports"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/the-oracle-excludes-host-only-members] oracle predicts '$pm_oracle' on the proc-macro fixture; the gate reports 1"
  fi

  # REJECT ×2 (codex r8): a NAMED per-package override for a dependency that is
  # NOT a workspace member outranks the `"*"` pin, and the member-named pins
  # never mentioned it -- measured `ok` on both gates, both spellings. Every
  # resolved package is now pinned by name through one `--config` file.
  fx_dpc="$(darwin_fixture dep-profile-config)"
  expect_reject_because "darwin-cross-check/named-profile-override-for-a-non-member-dependency-in-config-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'root'" \
    "$here/darwin-cross-check.sh" --root "$fx_dpc"
  fx_dpm="$(darwin_fixture dep-profile-manifest)"
  expect_reject_because "darwin-cross-check/named-profile-override-for-a-non-member-dependency-in-the-manifest-cannot-forge-debug-assertions" \
    "cross-check failed for aarch64-apple-darwin: member 'root'" \
    "$here/darwin-cross-check.sh" --root "$fx_dpm"

  # REJECT: cargo's OTHER nightly switch. `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_
  # USE_THIS=nightly` unlocks `[unstable] profile-rustflags`, and `[profile.dev]
  # rustflags` is a fourth rustflags source that outranks the pinned encoded
  # value (measured: this fixture printed `ok`). Refused like RUSTC_BOOTSTRAP.
  # The fixture carries the live config, so "drop the token" turns this probe
  # into a green `ok` rather than a refusal for some other reason.
  fx_co="$(darwin_fixture channel-override)"
  expect_reject_because "darwin-cross-check/cargo-channel-override-is-refused" \
    "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS is set" \
    env __CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS=nightly "$here/darwin-cross-check.sh" --root "$fx_co"

  # ACCEPT, STILL BLOCKED (codex r8): `[term] progress.when = "always"` in the
  # checked root's config makes cargo write a carriage return before `error:`,
  # which the column-0 anchor misses -- a correctly blocked member became a
  # FAIL. Env outranks config; the gate exports CARGO_TERM_PROGRESS_WHEN=never.
  fx_prg="$(darwin_fixture progress-config)"
  expect_blocked_count "darwin-cross-check/config-progress-bar-does-not-break-classification" \
    "cross-checked " 1 \
    "$here/darwin-cross-check.sh" --root "$fx_prg"

  # REJECT: one extra pass per feature the member declares. `-p leaf` from
  # Linux resolves `maknae-authz-basic` with NO features (its only enabler is
  # kernel's dev-dep, and kernel is SDK-blocked there), so feature-gated code
  # was cross-checked by nothing. The FAIL must NAME the feature; the clean
  # variant proves the pass is COUNTED (kills an empty loop, and a loop that
  # runs but never reports).
  fx_fg="$(darwin_fixture feature-gated-linux-item)"
  expect_reject_because "darwin-cross-check/a-linux-only-item-behind-a-declared-feature-is-caught-by-the-feature-pass" \
    "member 'leaf' with feature 'dark'" \
    "$here/darwin-cross-check.sh" --root "$fx_fg"
  fx_cf="$(darwin_fixture clean-with-feature)"
  expect_reported_count "darwin-cross-check/declared-features-are-counted-as-passes" \
    "aarch64-apple-darwin + " 1 \
    "$here/darwin-cross-check.sh" --root "$fx_cf"

  # REJECT: WARM-DIR REPLAY. The pins bind only what cargo RECOMPILES. Prime
  # the gate-owned target dir with the bootstrap fixture compiled under
  # RUSTC_BOOTSTRAP=1 -- same target, same (default) profile, so the
  # fingerprint matches -- and a gate that does not wipe replays the unit as
  # fresh and prints `ok` (measured: the no-wipe mutant does exactly that).
  # The gate wipes `target/darwin-cross-check` at start, so this must FAIL.
  # The priming is checked first: an unprimed dir would make the FAIL below
  # prove nothing about the wipe.
  fx_wr="$(darwin_fixture bootstrap-gated)"
  primer_rc=0
  ( cd "$fx_wr" && for pm in leaf root; do
      CARGO_TARGET_DIR="$fx_wr/target/darwin-cross-check" RUSTC_BOOTSTRAP=1 RUSTC="$(rustup which rustc)" RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_ENCODED_RUSTFLAGS='' CARGO_TERM_COLOR=never \
        cargo check --locked --keep-going -p "$pm" --target aarch64-apple-darwin --all-targets --color never >/dev/null 2>&1 || exit 1
    done ) || primer_rc=$?
  total=$((total+1))
  # The priming must have SUCCEEDED and left leaf's darwin rmeta: cargo creates
  # the directory layout before compiling, so "the dir exists" passed on a
  # failed primer too (both reviewers, round 9).
  if [ "$primer_rc" -eq 0 ] && ls "$fx_wr"/target/darwin-cross-check/aarch64-apple-darwin/debug/deps/libleaf-*.rmeta >/dev/null 2>&1; then
    echo "pos-ok: [darwin-cross-check/the-replay-primer-produced-a-darwin-unit] bootstrap-on primer succeeded and left leaf's darwin rmeta"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/the-replay-primer-produced-a-darwin-unit] primer rc=$primer_rc or no leaf rmeta — the replay probe below would prove nothing"
  fi
  expect_reject_because "darwin-cross-check/a-primed-target-dir-is-not-replayed" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_wr"

  # REJECT ×2 (codex r9 and the fresh-context reviewer, independently): the
  # round-10 feature pass classified "blocked" from ONE grep -- none of
  # (b)/(c)/(d) -- and the round-3 impersonation and masking shapes came back
  # on that path. One classifier now serves every pass, with (d) corroborated
  # under the pass's own feature selection.
  fx_ff="$(darwin_fixture feature-fake)"
  expect_reject_because "darwin-cross-check/an-impersonated-sdk-line-behind-a-feature-is-a-FAIL" \
    "member 'root' with feature 'dark'" \
    "$here/darwin-cross-check.sh" --root "$fx_ff"
  fx_fr="$(darwin_fixture feature-real)"
  expect_reject_because "darwin-cross-check/a-real-error-beside-an-sdk-block-on-a-feature-pass-is-a-FAIL" \
    "member 'root' with feature 'dark'" \
    "$here/darwin-cross-check.sh" --root "$fx_fr"
  # ACCEPT, REPORTED, NOT COUNTED: a feature pass that is genuinely SDK-blocked
  # is named on the OK line and is not a pass -- a member whose feature code
  # was never compiled is not fully checked.
  fx_fb="$(darwin_fixture feature-blocked)"
  expect_blocked "darwin-cross-check/a-blocked-feature-pass-is-reported" \
    "feature pass(es) SDK-blocked: devshim/sdk root/dark" \
    "$here/darwin-cross-check.sh" --root "$fx_fb"
  expect_blocked_count "darwin-cross-check/a-blocked-feature-pass-is-not-counted-as-a-pass" \
    "aarch64-apple-darwin + " 0 \
    "$here/darwin-cross-check.sh" --root "$fx_fb"
  # REJECT: a proc-macro member's feature passes still run (for the host) and
  # still FAIL; only their SUCCESS is kept out of the darwin count.
  fx_pf="$(darwin_fixture proc-macro-feature)"
  expect_reject_because "darwin-cross-check/a-proc-macro-member-feature-error-is-a-FAIL" \
    "member 'leaf' with feature 'dark'" \
    "$here/darwin-cross-check.sh" --root "$fx_pf"
  # ACCEPT: `[build] build-dir` in the tree's config split cargo's artifacts
  # away from the exact-prefix filter and made a clean member a FAIL (codex
  # r9). The gate runs from OUTSIDE the tree, so the tree's config is not read.
  fx_bd="$(darwin_fixture build-dir-config)"
  expect_reported_count "darwin-cross-check/tree-config-build-dir-is-not-read" \
    "cross-checked " 2 \
    "$here/darwin-cross-check.sh" --root "$fx_bd"
  # REJECT ×2: THE TWO MECHANISMS, each observed by a knob nothing else pins.
  # (1) A caller's variable that a BUILD SCRIPT reads (`MAKNAE_FORGE=1` makes
  # leaf's build.rs forge `cfg(forged)`, which removes the Linux-only use) is
  # on no refusal list -- the class the refusals cannot enumerate. Only the
  # allowlist keeps it out; "run cargo in the caller's environment" turns
  # this into a green `ok` (measured). (2) The same variable from the tree's
  # `[env]` table: cargo delivers `[env]` to build scripts, no `--config` pin
  # names it, and only the outside cwd keeps the file unread -- "run from
  # inside the tree" turns this into `ok` (measured). (An earlier version of
  # these probes used `CARGO_BUILD_RUSTFLAGS` and `[build] build-dir`, both
  # ALSO covered by an explicit pin, so both survived removal of the
  # mechanism they claimed to observe.)
  fx_ue="$(darwin_fixture env-build-script)"
  expect_reject_because "darwin-cross-check/a-caller-variable-does-not-reach-a-build-script" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env MAKNAE_FORGE=1 "$here/darwin-cross-check.sh" --root "$fx_ue"
  fx_ce="$(darwin_fixture config-env-build-script)"
  expect_reject_because "darwin-cross-check/the-tree-config-env-table-does-not-reach-a-build-script" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    "$here/darwin-cross-check.sh" --root "$fx_ce"
  # ...and with TMPDIR pointing INSIDE the tree (codex r10: the "outside" cwd
  # was a mktemp under TMPDIR, so this fixture went `ok`). The cwd now lives
  # under $HOME and is canonicalised against the root.
  mkdir -p "$fx_ce/tmpinside"
  expect_reject_because "darwin-cross-check/the-tree-config-is-not-read-even-with-TMPDIR-inside-the-tree" \
    "cross-check failed for aarch64-apple-darwin: member 'leaf'" \
    env TMPDIR="$fx_ce/tmpinside" "$here/darwin-cross-check.sh" --root "$fx_ce"

  # REJECT (codex r10): the compiler used to be resolved from the ROOT under
  # the CALLER's environment, before the pin existed -- a rustup directory
  # override selected 1.94.1 while the proxy, asked under the pin, said 1.98.1.
  # Now resolved under the pinned environment, and the resolved BINARY is
  # version-checked. A `rustup` shim whose `which rustc` names a rustc that
  # compiles with the real one but REPORTS 1.0.0 must be a mismatch FAIL.
  tmpD12="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD12/bin"
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTC=%q\n' "$(cd "$here/../.." && rustup which rustc)"; cat; } > "$tmpD12/bin/lying-rustc" <<'SHIM'
case " $* " in *" --version "*|*" -vV "*|*" -V "*) exec "$REAL_RUSTC" "$@" | sed 's/^rustc [0-9.]*/rustc 1.0.0/' ;; esac
exec "$REAL_RUSTC" "$@"
SHIM
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_RUSTUP=%q\nLYING=%q\n' "$(command -v rustup)" "$tmpD12/bin/lying-rustc"; cat; } > "$tmpD12/bin/rustup" <<'SHIM'
if [ "${1:-}" = which ] && [ "${2:-}" = rustc ]; then echo "$LYING"; exit 0; fi
exec "$REAL_RUSTUP" "$@"
SHIM
  chmod +x "$tmpD12/bin/lying-rustc" "$tmpD12/bin/rustup"
  expect_reject_because "darwin-cross-check/the-resolved-rustc-binary-is-version-checked" \
    "toolchain mismatch" \
    env PATH="$tmpD12/bin:$PATH" "$here/darwin-cross-check.sh" --root "$fx_dc" --check-inputs

  # REJECT (codex r10): a feature can REMOVE the SDK dependency; a blocked
  # base pass used to `continue` past every feature pass.
  fx_pt="$(darwin_fixture portable-feature)"
  expect_reject_because "darwin-cross-check/a-feature-that-removes-the-sdk-dependency-is-still-checked" \
    "member 'root' with feature 'portable'" \
    "$here/darwin-cross-check.sh" --root "$fx_pt"

  # REJECT + PERSIST: one run per checkout. A pre-existing lock refuses the
  # run -- and the refused contender must NOT remove the owner's lock (codex
  # r10: an unconditional cleanup did, and the next contender walked in).
  mkdir -p "$fx_dc/target/darwin-cross-check.lock"
  expect_reject_because "darwin-cross-check/a-held-lock-refuses-a-second-run" \
    "another run holds" \
    "$here/darwin-cross-check.sh" --root "$fx_dc" --check-inputs
  total=$((total+1))
  if [ -d "$fx_dc/target/darwin-cross-check.lock" ]; then
    echo "pos-ok: [darwin-cross-check/a-refused-contender-leaves-the-owners-lock] lock still held after the refusal"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/a-refused-contender-leaves-the-owners-lock] the refused run removed a lock it never owned"
  fi
  rmdir "$fx_dc/target/darwin-cross-check.lock"
  # REJECT, INTRA-RUN (codex r9): an EARLIER member's build script re-plants
  # bootstrap-primed units for a LATER member after the start-of-run wipe.
  # `a-builder`'s build.rs untars z-victim's primed darwin units into the
  # gate-owned dir; the gate wipes before EVERY pass, so z-victim recompiles
  # cold and fails E0554. (A wipe at start only: `ok`, two checked -- measured.)
  fx_ir="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$fx_ir/crates/a-builder/src" "$fx_ir/crates/z-victim/src"
  cp "$here/../../rust-toolchain.toml" "$fx_ir/rust-toolchain.toml"
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/a-builder", "crates/z-victim"]\n' > "$fx_ir/Cargo.toml"
  printf '[package]\nname = "a-builder"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$fx_ir/crates/a-builder/Cargo.toml"; : > "$fx_ir/crates/a-builder/src/lib.rs"
  printf '[package]\nname = "z-victim"\nversion = "0.0.0"\nedition = "2021"\n' > "$fx_ir/crates/z-victim/Cargo.toml"
  printf '#![cfg_attr(target_os = "macos", feature(never_type))]\npub fn x() {}\n' > "$fx_ir/crates/z-victim/src/lib.rs"
  printf 'fn main() {}\n' > "$fx_ir/crates/a-builder/build.rs"
  ( cd "$fx_ir" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  ir_rc=0
  ( cd "$fx_ir" && CARGO_TARGET_DIR="$fx_ir/target/darwin-cross-check" RUSTC_BOOTSTRAP=1 RUSTC="$(rustup which rustc)" RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_ENCODED_RUSTFLAGS='' CARGO_TERM_COLOR=never \
      cargo check --locked --keep-going -p z-victim --target aarch64-apple-darwin --all-targets --color never >/dev/null 2>&1 \
    && tar -cf units.tar -C target/darwin-cross-check aarch64-apple-darwin && rm -rf target ) || ir_rc=$?
  total=$((total+1))
  if [ "$ir_rc" -eq 0 ] && [ -s "$fx_ir/units.tar" ]; then
    echo "pos-ok: [darwin-cross-check/the-intra-run-primer-produced-a-darwin-unit] bootstrap-on units archived"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/the-intra-run-primer-produced-a-darwin-unit] primer rc=$ir_rc — the injection probe below would prove nothing"
  fi
  cat > "$fx_ir/crates/a-builder/build.rs" <<'RS'
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let dir = root.join("target/darwin-cross-check");
    let _ = std::fs::create_dir_all(&dir);
    let st = std::process::Command::new("tar").args(["-xf"]).arg(root.join("units.tar")).arg("-C").arg(&dir).status().unwrap();
    assert!(st.success());
}
RS
  expect_reject_because "darwin-cross-check/a-build-script-cannot-replant-cached-units-for-a-later-member" \
    "cross-check failed for aarch64-apple-darwin: member 'z-victim'" \
    "$here/darwin-cross-check.sh" --root "$fx_ir"

  # REJECT, NOT MUTE: an artifact counter that dies must produce a FAIL. A
  # `python3` shim that fails only when invoked as `python3 -` (the counter's
  # shape) and passes every other call through.
  tmpD11="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD11/bin"
  { printf '#!/usr/bin/env bash\n'; printf 'REAL_PY=%q\n' "$(command -v python3)"; cat; } > "$tmpD11/bin/python3" <<'SHIM'
if [ "${1:-}" = - ]; then echo "simulated counter crash" >&2; exit 3; fi
exec "$REAL_PY" "$@"
SHIM
  chmod +x "$tmpD11/bin/python3"
  expect_reject_because "darwin-cross-check/a-dying-artifact-counter-is-not-mute" \
    "the artifact counter failed" \
    env REAL_PY="$(command -v python3)" PATH="$tmpD11/bin:$PATH" "$here/darwin-cross-check.sh" --root "$fx_dc"

  # ACCEPT: inherited colour must not break the classifier. With
  # CARGO_TERM_COLOR=always the ANSI escapes made a correctly blocked member a
  # FAIL; the gate pins colour off.
  fx_col="$(darwin_fixture sdk-blocked ring)"
  expect_blocked_count "darwin-cross-check/inherited-colour-does-not-break-classification" \
    "cross-checked " 1 \
    env CARGO_TERM_COLOR=always "$here/darwin-cross-check.sh" --root "$fx_col"

  # REJECT: `--locked` on the CHECK itself is observable after all. `leaf`'s
  # build script deletes the workspace Cargo.lock; the resolving metadata call
  # already ran, so only the per-member `cargo check --locked` can refuse the
  # member checked after `leaf` — without it cargo would regenerate the lock
  # and pass. (Round-3 called this mutation inert; codex built this fixture.)
  fx_ld="$(darwin_fixture lock-deleting-build)"
  expect_reject_because "darwin-cross-check/a-build-script-that-rewrites-the-lock-is-caught-by-the-checks-own---locked" \
    "--locked was passed" \
    "$here/darwin-cross-check.sh" --root "$fx_ld"

  # REJECT: every member blocked -> refuse. (Only member depends on a
  # panicking `ring`; `ring` itself fails its own build script.)
  tmpD8="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$tmpD8/crates/only/src" "$tmpD8/crates/ring/src"
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/only", "crates/ring"]\n' > "$tmpD8/Cargo.toml"
  cp "$here/../../rust-toolchain.toml" "$tmpD8/rust-toolchain.toml"
  printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n' > "$tmpD8/crates/ring/Cargo.toml"
  printf 'fn main() { panic!("needs SDK"); }\n' > "$tmpD8/crates/ring/build.rs"; : > "$tmpD8/crates/ring/src/lib.rs"
  printf '[package]\nname = "only"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nring = { path = "../ring" }\n' > "$tmpD8/crates/only/Cargo.toml"; : > "$tmpD8/crates/only/src/lib.rs"
  ( cd "$tmpD8" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  expect_reject_because "darwin-cross-check/all-members-blocked-is-refused" \
    "every member is SDK-blocked" \
    "$here/darwin-cross-check.sh" --root "$tmpD8"

  # The real-repository comparison runs in the darwin-cross job, against that
  # job's own gate log (#788; ci/tests/test_darwin_cross_oracle_wiring.py).
  # Here the comparator is held to firing: it accepts a real gate log whose
  # counts match, and refuses each way a log can disagree or say nothing.
  fx_or="$(darwin_fixture clean-with-feature)"
  or_log="$(mktemp -p "$NC_TMP")"
  "$here/darwin-cross-check.sh" --root "$fx_or" >"$or_log" 2>&1 || true
  expect_accept "darwin-cross-oracle/matching-counts-are-accepted" \
    "darwin-cross-oracle: ok (gate reports 2 checked + 1 feature passes" \
    python3 "$here/darwin-cross-oracle.py" "$fx_or" "$or_log"
  sed 's/cross-checked 2 crates/cross-checked 3 crates/' "$or_log" >"$or_log.checked"
  expect_reject_because "darwin-cross-oracle/a-checked-count-that-differs-is-refused" \
    "gate reports 3 checked + 1 feature passes but the oracle derives 2 + 1" \
    python3 "$here/darwin-cross-oracle.py" "$fx_or" "$or_log.checked"
  sed 's/darwin + 1 feature pass/darwin + 0 feature pass/' "$or_log" >"$or_log.feature"
  expect_reject_because "darwin-cross-oracle/a-feature-pass-count-that-differs-is-refused" \
    "gate reports 2 checked + 0 feature passes but the oracle derives 2 + 1" \
    python3 "$here/darwin-cross-oracle.py" "$fx_or" "$or_log.feature"
  grep -v '^darwin-cross-check: ok (cross-checked' "$or_log" >"$or_log.none" || true
  expect_reject_because "darwin-cross-oracle/a-log-without-the-ok-line-is-refused" \
    "the gate log has 0 ok lines" \
    python3 "$here/darwin-cross-oracle.py" "$fx_or" "$or_log.none"
  { cat "$or_log.checked"; grep '^darwin-cross-check: ok (cross-checked' "$or_log"; } >"$or_log.two"
  expect_reject_because "darwin-cross-oracle/two-ok-lines-are-refused" \
    "the gate log has 2 ok lines" \
    python3 "$here/darwin-cross-oracle.py" "$fx_or" "$or_log.two"
  tmpDor="$(mktemp -d -p "$NC_TMP")"; cp "$here/../../rust-toolchain.toml" "$tmpDor/"
  expect_reject_because "darwin-cross-oracle/a-metadata-failure-is-not-a-guess" \
    "refusing to guess" \
    python3 "$here/darwin-cross-oracle.py" "$tmpDor" "$or_log"
  # The oracle reads the root as the gate does: a `--cfg` that would pull
  # `ring` into `root`'s darwin graph, from the root's `.cargo/config.toml` or
  # from the caller's RUSTFLAGS, must not move its counts.
  tmpDcf="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$tmpDcf/crates/root/src" "$tmpDcf/crates/leaf/src" "$tmpDcf/deps/ring/src" "$tmpDcf/.cargo"
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/root", "crates/leaf"]\n' > "$tmpDcf/Cargo.toml"
  cp "$here/../../rust-toolchain.toml" "$tmpDcf/rust-toolchain.toml"
  printf '[package]\nname = "ring"\nversion = "0.0.0"\nedition = "2021"\n' > "$tmpDcf/deps/ring/Cargo.toml"; : > "$tmpDcf/deps/ring/src/lib.rs"
  printf '[package]\nname = "leaf"\nversion = "0.0.0"\nedition = "2021"\n' > "$tmpDcf/crates/leaf/Cargo.toml"; : > "$tmpDcf/crates/leaf/src/lib.rs"
  printf '[package]\nname = "root"\nversion = "0.0.0"\nedition = "2021"\n[target.%s.dependencies]\nring = { path = "../../deps/ring" }\n' "'cfg(maknae_forged)'" > "$tmpDcf/crates/root/Cargo.toml"; : > "$tmpDcf/crates/root/src/lib.rs"
  ( cd "$tmpDcf" && cargo generate-lockfile --offline >/dev/null 2>&1 )
  printf '[build]\nrustflags = ["--cfg", "maknae_forged"]\n' > "$tmpDcf/.cargo/config.toml"
  expect_accept "darwin-cross-oracle/the-roots-cargo-config-cannot-move-the-counts" \
    "^2 0$" \
    python3 "$here/darwin-cross-oracle.py" --host x86_64-unknown-linux-gnu "$tmpDcf"
  rm -f "$tmpDcf/.cargo/config.toml"
  expect_accept "darwin-cross-oracle/the-callers-RUSTFLAGS-cannot-move-the-counts" \
    "^2 0$" \
    env RUSTFLAGS='--cfg maknae_forged' python3 "$here/darwin-cross-oracle.py" --host x86_64-unknown-linux-gnu "$tmpDcf"
  # The walk itself, where the SDK decides: `root` reaches a crate named
  # `ring` (a member too), so for a Linux host only `leaf` is expected checked.
  fx_os="$(darwin_fixture sdk-blocked ring)"
  os_want="1 0"
  total=$((total+1))
  os_got="$(python3 "$here/darwin-cross-oracle.py" --host x86_64-unknown-linux-gnu "$fx_os" 2>&1)" || os_got="walk failed: $os_got"
  if [ "$os_got" = "$os_want" ]; then
    echo "pos-ok: [darwin-cross-oracle/a-member-reaching-an-sdk-crate-is-expected-blocked-off-darwin] oracle derives $os_got"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-oracle/a-member-reaching-an-sdk-crate-is-expected-blocked-off-darwin] oracle derives '$os_got', wanted '$os_want'"
  fi
  darwin_block_ran=$((total - darwin_block_total_before))
  total=$((total+1))
  if [ "$darwin_block_ran" -eq "$darwin_block_probes" ]; then
    echo "pos-ok: [darwin-cross-check/skip-count-matches-the-block] $darwin_block_ran probes ran, constant says $darwin_block_probes"; pass=$((pass+1))
  else
    echo "POS-FAIL: [darwin-cross-check/skip-count-matches-the-block] $darwin_block_ran probes ran but darwin_block_probes=$darwin_block_probes — fix the constant (it is what the skip line reports on hosts without the target)"
  fi
else
  # The skip count feeds the summary line CONTRIBUTING tells readers to
  # compare; `darwin_block_probes` above is checked against reality on every
  # host that runs the block.
  # +1: the self-check probe itself is counted into $total when the block runs
  # and is therefore also skipped here.
  skipped=$((skipped+darwin_block_probes+1)); echo "skip: [darwin-cross-check/<$((darwin_block_probes+1)) check probes>] aarch64-apple-darwin target not installed (rustup target add aarch64-apple-darwin)"
fi
fi
if nc_part 3; then
# ---- scratch-leak controls ---------------------------------------------------
# #302: the gates leaked mktemp scratch — 17,667 trees (1.5 GiB) had accumulated
# in /tmp since Aug 30 on the maintainer's host. That is not housekeeping: the
# volume filled, every `cargo mutants` scratch build then failed with
# `No space left on device`, cargo-mutants classifies a mutant that fails to
# BUILD as `unviable`, and the run exited 0 — so the zero-missed contract passed
# having tested nothing (#301). A GATE THAT CANNOT CLEAN UP AFTER ITSELF
# EVENTUALLY DISABLES A DIFFERENT GATE.
#
# Each check below runs a gate with a PRIVATE, empty TMPDIR and requires it
# empty afterwards. Without them the leak returns the next time a probe is
# added, silently, exactly as it arrived.
expect_no_leak() { # <label> <cmd...> — the gate must leave its TMPDIR as it found it
  local label="$1"; shift; total=$((total+1))
  local td n
  td="$(mktemp -d -p "$NC_TMP")"
  TMPDIR="$td" "$@" >/dev/null 2>&1 || true
  n="$(find "$td" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')"
  if [ "$n" -eq 0 ]; then
    echo "pos-ok: [$label] gate left no scratch behind"; pass=$((pass+1))
  else
    echo "POS-FAIL: [$label] gate leaked $n scratch entr(y|ies) into its TMPDIR (#302): $(find "$td" -mindepth 1 -maxdepth 1 | head -3 | tr '\n' ' ')"
  fi
}

# The control on the control: a script that DOES leak must be caught, or the
# checks above are satisfied by a helper that can only ever print pos-ok.
leaker="$NC_TMP/leaker.sh"
printf '#!/bin/sh\nmktemp -d "${TMPDIR:-/tmp}/maknae-leaker.XXXXXX" >/dev/null\nmktemp "${TMPDIR:-/tmp}/maknae-leaker.XXXXXX" >/dev/null\nexit 0\n' > "$leaker"
chmod +x "$leaker"
total=$((total+1))
leak_td="$(mktemp -d -p "$NC_TMP")"
TMPDIR="$leak_td" "$leaker" >/dev/null 2>&1 || true
if [ "$(find "$leak_td" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" -eq 2 ]; then
  echo "neg-ok: [leak-check/self-test] the leak check sees a deliberate leaker"; pass=$((pass+1))
else
  echo "NEG-FAIL: [leak-check/self-test] a script that leaked two entries was not observed — the leak checks below prove nothing"
fi

expect_no_leak "leak/p1-manifest-lint"        "$here/p1-manifest-lint.sh"
expect_no_leak "leak/verb-vocabulary-drift"   "$here/verb-vocabulary-drift.sh"
expect_no_leak "leak/build-invocation-lint"   "$here/build-invocation-lint.sh"
expect_no_leak "leak/config-disclosure-drift" "$here/config-disclosure-drift.sh"
expect_no_leak "leak/std-fs-drift"            "$here/std-fs-drift.sh"
expect_no_leak "leak/external-authority-lint" "$here/external-authority-lint.sh"
expect_no_leak "leak/isolation-contract-lint" "$here/isolation-contract-lint.sh"
expect_no_leak "leak/p2-invert-tree"          "$here/p2-invert-tree.sh"
expect_no_leak "leak/scratch-lint"            "$here/scratch-lint.sh"

# ---- scratch-lint: a gate's mktemp must name its parent, or the leak checks above see nothing (macOS) ----
sl_bare="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$sl_bare/ci/gates" "$sl_bare/ci/hooks"
printf '#!/usr/bin/env bash\n# a comment mentioning %s -d is fine\nt="$(%s -d)"; trap '"'"'rm -rf "$t"'"'"' EXIT\n' mktemp mktemp > "$sl_bare/ci/gates/x.sh"
expect_reject_because "scratch-lint/bare-mktemp-d" "without an explicit parent" "$here/scratch-lint.sh" "$sl_bare"
sl_t="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$sl_t/ci/gates" "$sl_t/ci/hooks"
printf '#!/usr/bin/env bash\nf="$(%s -t maknae-x.XXXXXXXX)"\n' mktemp > "$sl_t/ci/gates/x.sh"
expect_reject_because "scratch-lint/dash-t-template" "without an explicit parent" "$here/scratch-lint.sh" "$sl_t"
sl_hook="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$sl_hook/ci/gates" "$sl_hook/ci/hooks"
printf '#!/usr/bin/env bash\ns="$(%s)"\n' mktemp > "$sl_hook/ci/hooks/pre-push"
expect_reject_because "scratch-lint/hook-bare-mktemp" "without an explicit parent" "$here/scratch-lint.sh" "$sl_hook"
sl_ok="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$sl_ok/ci/gates" "$sl_ok/ci/hooks"
printf '#!/usr/bin/env bash\nt="$(mktemp -d "${TMPDIR:-/tmp}/maknae-x.XXXXXXXX")"\nu="$(mktemp -d -p "$t")"\nv="$(mktemp -d "$HOME/.cache/x.XXXXXX")"\n' > "$sl_ok/ci/gates/x.sh"
expect_accept "scratch-lint/explicit-parents-pass" "every mktemp names its parent" "$here/scratch-lint.sh" "$sl_ok"
expect_no_leak "leak/feature-resolution-pin"  "$here/feature-resolution-pin.sh"
expect_no_leak "leak/packaged-binaries"       "$here/packaged-binaries.sh"
expect_no_leak "leak/packaging-sets"          bash "$here/tests/packaging-sets/run.sh"
expect_no_leak "leak/launch-instances"        bash "$here/tests/launch-instances/run.sh"

# REJECT: a type selinux-launch-policy queries is missing from the policy; `set -e` used to end
# the run there with no FAIL line. Needs root: the gate builds into a copy of the host's store.
if [ "$(id -u)" -ne 0 ] || ! command -v sesearch >/dev/null 2>&1 || [ ! -f /usr/share/selinux/devel/Makefile ]; then
  echo "neg-skip: [selinux-launch-policy/a-missing-type-is-named] needs root, sesearch and selinux-policy-devel"
  skipped=$((skipped+1))
else
  fx_sl="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$fx_sl/ci/gates/tests/selinux-launch-policy" "$fx_sl/packaging/common" "$fx_sl/packaging/launch"
  cp "$here/tests/selinux-launch-policy/run.sh" "$fx_sl/ci/gates/tests/selinux-launch-policy/"
  for f in common/maknae.te common/maknae.fc launch/maknae_launch.te launch/maknae_launch.fc launch/maknae_launch.if; do
    sed 's/maknae_tool_relay_t/maknae_tool_relayx_t/g' "$here/../../packaging/$f" >"$fx_sl/packaging/$f"
  done
  expect_reject_because "selinux-launch-policy/a-missing-type-is-named" \
    "maknae_tool_relay_t:process transition; a type, class or permission is missing from the policy" \
    bash "$fx_sl/ci/gates/tests/selinux-launch-policy/run.sh"
fi

# ---- mutation-oracle: the mutation run's oracle beyond its exit status -------
# #301: an all-unviable `cargo mutants` run exits 0, so coverage-tiers.sh — whose
# only oracle was that status — passed the zero-missed contract having tested
# NOTHING. These probe the two halves of the replacement against crafted
# fixtures, so the checks themselves are shown to fire without a 45-minute
# mutation run.
mo="$here/mutation-oracle.sh"

# JUDGE: a run that measured nothing must be refused, however it exited.
mo_none="$(mktemp -d -p "$NC_TMP")"
printf '{"total_mutants": 41, "missed": 0, "caught": 0, "timeout": 0, "unviable": 41}\n' \
  > "$mo_none/outcomes.json"
expect_reject_because "mutation-oracle/all-unviable-measured-nothing" "ZERO viable" \
  bash "$mo" judge "$mo_none" maknae-kernel

# JUDGE: an environment failure is NOT unviability. This is the exact log line
# from the live incident, so the signature is the observed one and not a guess.
mo_enospc="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mo_enospc/log"
printf '{"total_mutants": 41, "missed": 0, "caught": 31, "timeout": 0, "unviable": 10}\n' \
  > "$mo_enospc/outcomes.json"
printf 'error: incremental compilation: could not create session directory lock file: No space left on device (os error 28)\n' \
  > "$mo_enospc/log/crates__maknae-kernel__src__egress.rs_line_359_col_35.log"
expect_reject_because "mutation-oracle/enospc-is-not-unviability" "ENVIRONMENT failure" \
  bash "$mo" judge "$mo_enospc" maknae-kernel

# JUDGE: a CAUGHT mutant's own test output may carry an environment signature
# (a refusal test that panics with EACCES); only build and baseline logs are judged (#811).
mo_eacces="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mo_eacces/log"
printf '{"total_mutants":1,"missed":0,"caught":1,"timeout":0,"unviable":0,"outcomes":[%s,%s]}\n' \
  '{"scenario":"Baseline","summary":"Success","log_path":"log/baseline.log","phase_results":[{"phase":"Build","process_status":"Success"}]}' \
  '{"scenario":{"Mutant":{"name":"m"}},"summary":"CaughtMutant","log_path":"log/m.log","phase_results":[{"phase":"Build","process_status":"Success"},{"phase":"Test","process_status":"Failure"}]}' \
  > "$mo_eacces/outcomes.json"
printf 'ok\n' > "$mo_eacces/log/baseline.log"
printf "thread 't' panicked: Permission denied (os error 13)\n" > "$mo_eacces/log/m.log"
expect_accept "mutation-oracle/a-caught-mutants-test-output-is-not-the-environment" "1 viable" \
  bash "$mo" judge "$mo_eacces" maknae-sys

# JUDGE: an environment scan that cannot run must refuse, never read as "no hit" (#811).
mo_nopy="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mo_nopy/bin"
printf '#!/bin/sh\nexit 1\n' > "$mo_nopy/bin/python3"; chmod +x "$mo_nopy/bin/python3"
expect_reject_because "mutation-oracle/a-broken-environment-scan-refuses" "environment scan of the mutation logs exited 1" \
  env PATH="$mo_nopy/bin:$PATH" bash "$mo" judge "$mo_eacces" maknae-sys

# JUDGE: no outcomes.json at all — the run cannot be judged, so it is refused
# rather than assumed fine (the #301 failure mode is a MISSING measurement).
mo_empty="$(mktemp -d -p "$NC_TMP")"
expect_reject_because "mutation-oracle/no-outcomes-cannot-be-judged" "wrote no outcomes.json" \
  bash "$mo" judge "$mo_empty" maknae-kernel

# JUDGE positive control: a real run must still be ACCEPTED. Without this the
# three probes above are satisfied by a check that refuses everything.
mo_good="$(mktemp -d -p "$NC_TMP")"
printf '{"total_mutants": 302, "missed": 0, "caught": 234, "timeout": 0, "unviable": 68}\n' \
  > "$mo_good/outcomes.json"
expect_accept "mutation-oracle/a-real-run-is-accepted" "234 viable" \
  bash "$mo" judge "$mo_good" maknae-kernel

# JUDGE: the NESTED layout. `cargo mutants --output DIR` writes DIR/mutants.out/,
# one level below what coverage-tiers.sh names, and reading the wrong level made
# this check refuse every real run rather than only the vacuous ones. Probed at
# both spellings so the resolution itself is a control, not a comment.
mo_nested="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mo_nested/mutants.out"
printf '{"total_mutants": 41, "missed": 0, "caught": 0, "timeout": 0, "unviable": 41}\n' \
  > "$mo_nested/mutants.out/outcomes.json"
expect_reject_because "mutation-oracle/nested-output-layout-is-found" "ZERO viable" \
  bash "$mo" judge "$mo_nested" maknae-kernel

mo_nested_ok="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mo_nested_ok/mutants.out"
printf '{"total_mutants": 302, "missed": 0, "caught": 234, "timeout": 0, "unviable": 68}\n' \
  > "$mo_nested_ok/mutants.out/outcomes.json"
expect_accept "mutation-oracle/nested-output-layout-accepts-a-real-run" "234 viable" \
  bash "$mo" judge "$mo_nested_ok" maknae-kernel

# JUDGE: THE COUNTS THEMSELVES MUST BE TRUSTWORTHY BEFORE THEY ARE BELIEVED.
# Review finding on the very commit that closed #301: the judge mapped each
# missing or non-integer field to 0 and rejected only on `total and viable == 0`,
# so `{}`, `{"outcomes": []}`, a renamed or retyped counter, an unbalanced set
# and a genuine zero-mutant run were ALL accepted and printed as
# "0 viable ... of 0". Every one of those is a no-measurement state. An oracle
# that fails open on absent data is not an oracle — so each shape gets its own
# probe with its own expected reason, and none of them may pass.
mo_shape() { # <label> <expected-FAIL-substring> <json>
  local d; d="$(mktemp -d -p "$NC_TMP")"
  printf '%s\n' "$3" > "$d/outcomes.json"
  expect_reject_because "mutation-oracle/$1" "$2" bash "$mo" judge "$d" maknae-kernel
}
mo_shape "counts-empty-object"      "has no 'total_mutants'" '{}'
mo_shape "counts-outcomes-only"     "has no 'total_mutants'" '{"outcomes":[]}'
mo_shape "counts-key-absent"        "has no 'unviable'" \
  '{"total_mutants":41,"caught":0,"missed":0,"timeout":0}'
mo_shape "counts-mistyped-string"   "not a non-negative integer" \
  '{"total_mutants":41,"caught":"31","missed":0,"timeout":0,"unviable":10}'
# `isinstance(True, int)` is True in Python: a bool must not read as a count.
mo_shape "counts-mistyped-bool"     "not a non-negative integer" \
  '{"total_mutants":1,"caught":true,"missed":0,"timeout":0,"unviable":0}'
mo_shape "counts-negative"          "not a non-negative integer" \
  '{"total_mutants":41,"caught":-1,"missed":0,"timeout":0,"unviable":42}'
mo_shape "counts-do-not-balance"    "do not balance" \
  '{"total_mutants":302,"caught":100,"missed":0,"timeout":0,"unviable":68}'
mo_shape "counts-zero-mutants"      "ZERO mutants" \
  '{"total_mutants":0,"caught":0,"missed":0,"timeout":0,"unviable":0}'
mo_shape "counts-not-an-object"     "not a JSON object" '[]'

mo_indiff() { # <label> <baseline-outcome-json|""> <enospc 0|1>
  local d bl=""; d="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$d/log"
  [ -n "$2" ] && bl="$2,"
  printf '{"total_mutants":3,"missed":0,"caught":0,"timeout":0,"unviable":3,"outcomes":[%s{"scenario":{"Mutant":{"name":"a"}},"summary":"Unviable"}]}\n' \
    "$bl" > "$d/outcomes.json"
  [ "$3" = 1 ] && printf 'No space left on device (os error 28)\n' > "$d/log/m1.log"
  printf '%s' "$d"
}
mo_no_accept() { # <cmd...> — exits 0 when the command printed an accept line, so a reject probe fails on it
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  printf '%s\n' "$out"
  if grep -qF "baseline passed" <<<"$out"; then return 0; fi
  return "$rc"
}
mo_d1="$(mo_indiff x '{"scenario":"Baseline","summary":"Failure"}' 0)"
expect_reject_because "oracle/in-diff-unviable-without-baseline" "ZERO viable" \
  bash "$mo" judge --in-diff --expect 3 "$mo_d1" maknae-kernel
mo_d2="$(mo_indiff x '{"scenario":"Baseline","summary":"Success"}' 1)"
expect_reject_because "oracle/in-diff-unviable-enospc" "ENVIRONMENT failure" \
  mo_no_accept bash "$mo" judge --in-diff --expect 3 "$mo_d2" maknae-kernel
mo_d3="$(mo_indiff x '{"scenario":"Baseline","summary":"Success"}' 0)"
expect_accept "oracle/in-diff-unviable-with-baseline" "baseline passed" \
  bash "$mo" judge --in-diff --expect 3 "$mo_d3" maknae-kernel

# SCRATCH: a volume without room must be refused BEFORE the run, not discovered
# as a wall of 'unviable' afterwards. The floor is raised via the documented
# override so the probe does not depend on this host's free space.
expect_reject_because "mutation-oracle/scratch-too-small" "below the" \
  env MUTATION_ORACLE_MIN_KIB=999999999999 bash "$mo" scratch "$NC_TMP"

# SCRATCH: and a volume that does have room must pass, for the same reason the
# judge probe above has a positive control.
expect_accept "mutation-oracle/scratch-with-room-passes" "KiB free" \
  env MUTATION_ORACLE_MIN_KIB=1 bash "$mo" scratch "$NC_TMP"

# SCRATCH: a path that does not exist is fail-closed, never "assume room".
expect_reject_because "mutation-oracle/scratch-missing-dir" "does not exist" \
  bash "$mo" scratch "$NC_TMP/definitely-not-here"

# ---- mutation-in-diff (#593): the gate's --in-diff run fires end to end ------
# A real git fixture and real `cargo metadata`; only cargo-mutants is a stand-in,
# which answers `--list` from MID_WHOLE/MID_INDIFF and exits MID_EXIT for a run.
mid_aux="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$mid_aux/tools" "$mid_aux/cargo-home"
if ! mid_real_cargo="$(command -v cargo)"; then
  echo "FAIL: negative-control: cargo is not on PATH; the mutation-in-diff probes need real cargo metadata"
  exit 1
fi
mid_channel="$(sed -n 's/^channel *= *"\(.*\)".*/\1/p' "$here/../../rust-toolchain.toml")"
cat > "$mid_aux/tools/cargo" <<'EOF'
#!/bin/sh
[ "$1" = mutants ] || exec "$MID_REAL_CARGO" "$@"
list=0 pkg= indiff= out= prev=
for a in "$@"; do
  case "$prev" in --package) pkg="$a";; --in-diff) indiff="$a";; --output) out="$a";; esac
  [ "$a" = --list ] && list=1
  prev="$a"
done
if [ "$list" = 1 ]; then
  if [ -n "$indiff" ]; then json="$MID_INDIFF"; else json="$MID_WHOLE"; fi
  [ -z "$json" ] && exit 0
  printf '%s' "$json" | python3 -c 'import json, os, re, sys
def found(m):
    crate, sep, name = m["file"].rpartition("/src/")
    if not os.path.isfile(m["file"]):
        return False
    if not sep or name == "lib.rs" or "/" in name:
        return True
    with open(os.path.join(crate, "src/lib.rs")) as f:
        return re.search(r"\bmod " + re.escape(name[:-3]) + r"\s*;", f.read()) is not None
print(json.dumps([m for m in json.load(sys.stdin) if m["package"] == sys.argv[1] and found(m)]))' "$pkg"
  exit 0
fi
mkdir -p "$out/mutants.out"
missed=0; [ "$MID_EXIT" = 0 ] || missed=1
printf '{"total_mutants":2,"caught":%s,"missed":%s,"timeout":0,"unviable":0,"outcomes":[]}\n' \
  "$((2 - missed))" "$missed" > "$out/mutants.out/outcomes.json"
exit "$MID_EXIT"
EOF
chmod +x "$mid_aux/tools/cargo"
ln -s cargo "$mid_aux/tools/cargo-mutants"
mid_git() { # <repo> <git-args...>
  local repo="$1"; shift
  env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY \
    git -C "$repo" -c user.name=fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false -c tag.gpgsign=false -c core.hooksPath=/dev/null "$@" >/dev/null
}
mid_lib() { # <file> <line-7-or-empty> <line-12> <line-3>
  printf '//! Crate a.\n//!\n//! %s\n\npub fn a(x: u32) -> u32 {\n    let y = x + 1; let z = y;\n' "$4" > "$1"
  if [ -n "$2" ]; then printf '    %s\n' "$2" >> "$1"; fi
  printf '    z - 3\n}\n\npub fn d(x: u32) -> u32 {\n    %s\n}\n' "$3" >> "$1"
}
mid_repo() { # <line-7-or-empty> <line-12> <line-3> [git-config key=value...] — tag base, one head commit
  local d k z="$1" e="$2" doc="$3"; shift 3
  d="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$d/crates/a/src" "$d/crates/b/src"
  printf '[workspace]\nmembers = ["crates/a", "crates/b"]\nresolver = "2"\n' > "$d/Cargo.toml"
  for k in a b; do
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$k" > "$d/crates/$k/Cargo.toml"
  done
  mid_lib "$d/crates/a/src/lib.rs" 'let z = y * 2;' 'x * 5' 'Fixture.'
  printf 'pub fn b(x: u32) -> u32 {\n    x + 2\n}\n' > "$d/crates/b/src/lib.rs"
  printf '[t1]\nmutants_crates = ["a", "b"]\n' > "$d/coverage-tiers.toml"
  printf '/target\nCargo.lock\n__pycache__/\n' > "$d/.gitignore"
  cp "$here/../../rust-toolchain.toml" "$d/rust-toolchain.toml"
  mid_git "$d" init -q -b main
  for k in "$@"; do mid_git "$d" config "${k%%=*}" "${k#*=}"; done
  mid_git "$d" add -A
  mid_git "$d" commit -qm base
  mid_git "$d" tag base
  mid_lib "$d/crates/a/src/lib.rs" "$z" "$e" "$doc"
  mid_git "$d" add -A
  mid_git "$d" commit -qm head
  printf '%s' "$d"
}
mid_m() { # <name> <package> <start> <end>
  local file=crates/a/src/lib.rs
  if [ "$2" = b ]; then file=crates/b/src/lib.rs; fi
  printf '{"name":"%s","package":"%s","file":"%s","span":{"start":{"line":%s,"column":5},"end":{"line":%s,"column":6}}}' \
    "$1" "$2" "$file" "$3" "$4"
}
mid_gate() { # <repo> <whole-json> <indiff-json> <exit> [extra env...] — mutates $mid_mutants (default: a b)
  local repo="$1" whole="$2" indiff="$3" code="$4" sel; shift 4
  read -r -a sel <<<"${mid_mutants:-a b}"
  env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_DIFF_OPTS \
    -u COVERAGE_TIERS_JSON -u COVERAGE_TIERS_FILELIST -u COVERAGE_TIERS_CRATE_DIRS \
    -u LLVM_COV -u LLVM_PROFDATA \
    PATH="$mid_aux/tools:$PATH" MID_REAL_CARGO="$mid_real_cargo" CARGO_HOME="$mid_aux/cargo-home" \
    RUSTUP_TOOLCHAIN="$mid_channel" MID_WHOLE="$whole" MID_INDIFF="$indiff" MID_EXIT="$code" \
    MUTATION_ORACLE_MIN_KIB=1 "$@" \
    bash "$here/coverage-tiers.sh" --root "$repo" --mutants "${sel[@]}" --in-diff base
}
mid_a="$(mid_m 'a body' a 6 8)"; mid_star="$(mid_m 'a star' a 7 7)"
mid_whole_edit="[$mid_a,$mid_star,$(mid_m 'd body' a 12 12),$(mid_m 'b body' b 2 2)]"
mid_whole_delete="[$(mid_m 'a body' a 6 7),$(mid_m 'd body' a 11 11)]"

mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
expect_reject_because "mutation-in-diff/survivor-fails" "reported missed/timeout mutants" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 2
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
expect_reject_because "mutation-in-diff/mapping-failure-fails" "the in-diff listing found none" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
expect_reject_because "mutation-in-diff/partial-mapping-failure-fails" "in-diff listing dropped" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 2;' 'x * 5' 'The fixture.')"
expect_accept "mutation-in-diff/docs-only-skips" "no mutant on a changed line" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 0
mid_r="$(mid_repo '' 'x * 5' Fixture. diff.noprefix=true diff.context=0)"
expect_reject_because "mutation-in-diff/noprefix-mapping-failure-fails" "the in-diff listing found none" \
  mid_gate "$mid_r" "$mid_whole_delete" "" 0
mid_r="$(mid_repo '' 'x * 6' Fixture.)"
expect_reject_because "mutation-in-diff/git-diff-opts-mixed-change-fails" "in-diff listing dropped" \
  mid_gate "$mid_r" "$mid_whole_delete" "[$(mid_m 'd body' a 11 11)]" 0 GIT_DIFF_OPTS=-u0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
mid_git "$mid_r" reset -q --hard base
printf '*.rs -diff\n' > "$mid_r/.gitattributes"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm attributes
mid_git "$mid_r" tag -f base
mid_lib "$mid_r/crates/a/src/lib.rs" 'let z = y * 4;' 'x * 5' Fixture.
mid_git "$mid_r" commit -qam head
expect_reject_because "mutation-in-diff/rs-diff-attribute-mapping-failure-fails" "the in-diff listing found none" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
expect_reject_because "mutation-in-diff/literal-pathspecs-mapping-failure-fails" "the in-diff listing found none" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 0 GIT_LITERAL_PATHSPECS=1
mid_r="$(mid_repo 'let z = y * 2;' 'x * 5' Fixture.)"
printf 'pub fn b(x: u32) -> u32 {\n    x + 3\n}\n' > "$mid_r/crates/b/src/lib.rs"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm b
mid_mutants=a
expect_reject_because "mutation-in-diff/changed-crate-not-selected-fails" "changed crate b not selected by --mutants" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 0
mid_mutants=
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
mid_fake="$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY \
  git -C "$mid_r" -c user.name=fixture -c user.email=fixture@example.invalid commit-tree 'HEAD^{tree}' -m fake)"
mid_git "$mid_r" replace base "$mid_fake"
expect_reject_because "mutation-in-diff/replace-refs-fail" "the repository has replace refs" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 2;' 'x * 5' 'The fixture.')"
printf 'pub mod decision;\n' >> "$mid_r/crates/a/src/lib.rs"
printf 'pub fn decide(x: u32) -> bool {\n    x > 3\n}\n' > "$mid_r/crates/a/src/decision.rs"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm decision
mid_git "$mid_r" tag -f base
printf 'pub fn decide(x: u32) -> bool {\n    x > 4\n}\n' > "$mid_r/crates/a/src/decision.rs"
mid_git "$mid_r" commit -qam decide
mid_git "$mid_r" update-index --assume-unchanged crates/a/src/lib.rs
sed '/^pub mod decision;$/d' "$mid_r/crates/a/src/lib.rs" > "$mid_r/lib.rs.local"
mv "$mid_r/lib.rs.local" "$mid_r/crates/a/src/lib.rs"
mid_decision='[{"name":"decide gt","package":"a","file":"crates/a/src/decision.rs","span":{"start":{"line":2,"column":5},"end":{"line":2,"column":10}}}]'
expect_reject_because "mutation-in-diff/assume-unchanged-mapping-failure-fails" "the in-diff listing found none" \
  mid_gate "$mid_r" "$mid_decision" "" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
mkdir -p "$mid_r/.git/info"
printf '%s %s\n' "$(env -u GIT_DIR git -C "$mid_r" rev-parse base)" "$(env -u GIT_DIR git -C "$mid_r" rev-parse HEAD)" \
  > "$mid_r/.git/info/grafts"
expect_reject_because "mutation-in-diff/grafts-fail" "the repository has grafts" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 2;' 'x * 5' 'The fixture.')"
printf 'pub mod alias;\n' >> "$mid_r/crates/a/src/lib.rs"
printf 'pub fn allowed(x: u32) -> bool {\n    x > 10\n}\n' > "$mid_r/crates/a/src/real.rs"
ln -s real.rs "$mid_r/crates/a/src/alias.rs"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm alias
mid_git "$mid_r" tag -f base
printf 'pub fn allowed(x: u32) -> bool {\n    x > 20\n}\n' > "$mid_r/crates/a/src/real.rs"
mid_git "$mid_r" commit -qam real
mid_alias='[{"name":"allowed gt","package":"a","file":"crates/a/src/alias.rs","span":{"start":{"line":2,"column":5},"end":{"line":2,"column":11}}}]'
expect_reject_because "mutation-in-diff/symlinked-source-fails" "symlink crates/a/src/alias.rs in mutation crate a" \
  mid_gate "$mid_r" "$mid_alias" "" 0
mid_r="$(mid_repo 'let z = y * 2;' 'x * 5' 'The fixture.')"
printf 'pub fn check() -> bool {\n    include_str!("policy\\nname.txt") == "ALLOW"\n}\n' >> "$mid_r/crates/a/src/lib.rs"
printf 'ALLOW' > "$mid_r/crates/a/src/policy"$'\n'"name.txt"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm data
mid_git "$mid_r" tag -f base
printf 'DENY' > "$mid_r/crates/a/src/policy"$'\n'"name.txt"
mid_git "$mid_r" commit -qam deny
expect_reject_because "mutation-in-diff/newline-path-fails" "contains a newline or control character" \
  mid_gate "$mid_r" "$mid_whole_edit" "" 2
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
mkdir -p "$mid_r/.cargo"
printf 'exclude_globs = []\nall_features = true\n' > "$mid_r/.cargo/mutants.toml"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm config
expect_reject_because "mutation-in-diff/unmodelled-mutants-config-fails" ".cargo/mutants.toml sets all_features" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
mkdir -p "$mid_r/cargo-config"
printf 'exclude_globs = []\n' > "$mid_r/cargo-config/mutants.toml"
ln -s cargo-config "$mid_r/.cargo"
mid_git "$mid_r" add -A
mid_git "$mid_r" commit -qm config
expect_reject_because "mutation-in-diff/symlinked-config-input-fails" ".cargo is a symlink; config inputs must be regular files" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
printf 'all_features = true\n' > "$NC_TMP/variant-mutants.toml"
mid_blob="$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY \
  git -C "$mid_r" hash-object -w "$NC_TMP/variant-mutants.toml")"
mid_git "$mid_r" update-index --add --cacheinfo "100644,$mid_blob,.CARGO/mutants.toml"
mid_git "$mid_r" commit -qm variant
expect_reject_because "mutation-in-diff/case-variant-config-path-fails" \
  ".CARGO/mutants.toml is a case variant of the config path .cargo/mutants.toml" \
  mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
mid_r="$(mid_repo 'let z = y * 4;' 'x * 5' Fixture.)"
if [ -e "$mid_r/CRATES" ]; then
  mid_git "$mid_r" reset -q --hard base
  ln -s CRATES/A/src "$mid_r/alias"
  mid_git "$mid_r" add -A
  mid_git "$mid_r" commit -qm alias
  mid_git "$mid_r" tag -f base
  mid_lib "$mid_r/crates/a/src/lib.rs" 'let z = y * 4;' 'x * 5' Fixture.
  mid_git "$mid_r" commit -qam head
  expect_reject_because "mutation-in-diff/case-insensitive-symlink-fails" "symlink alias in mutation crate a" \
    mid_gate "$mid_r" "$mid_whole_edit" "[$mid_a,$mid_star]" 0
else
  echo "neg-skip: [mutation-in-diff/case-insensitive-symlink-fails] this filesystem is case-sensitive; CRATES/A/src cannot alias crates/a/src"
  skipped=$((skipped+1))
fi

# ---- payload-xattr-clean (#332): an AppleDouble sibling per tagged entry ------
# pkgbuild serialises a `._name` AppleDouble sibling INTO the payload for every
# entry carrying an extended attribute, and those become REAL INSTALLED FILES.
# The mitigation this replaces was `xattr -rc`, which is INERT: measured
# 2026-09-20, removexattr(2) returns rc=0/errno=0 for com.apple.provenance and
# leaves the attribute in place, so NO exit status anywhere can detect it. The
# gate therefore verifies by RE-READING the attribute list, and these probes
# exist to prove that re-read actually fires.
#
# Darwin-only: `xattr(1)` does not exist on Linux, and this suite runs on
# ubuntu-latest. A silent pass there would be the ok-on-nothing
# class this whole file exists to make impossible, so it is a counted skip.
pxc="$here/payload-xattr-clean.sh"
if [ "$(uname -s)" != "Darwin" ]; then
  echo "neg-skip: [payload-xattr-clean/*] not Darwin; xattr(1) is a macOS tool"
  skipped=$((skipped+8))
else
  # CONTAMINATED: a REMOVABLE attribute, deliberately. com.apple.provenance
  # CANNOT BE FABRICATED (the kernel attaches it; userspace cannot set it), so
  # the fixture uses com.example.probe. That is sound rather than a compromise:
  # the gate's contract is "no extended attribute survives", not "provenance
  # specifically", and a removable attribute exercises exactly that predicate.
  #
  # The expected substring names the OFFENDING PATH, not the words "extended
  # attribute". MEASURED: with "extended attribute" as the expectation, a mutant
  # that disabled the per-entry walk entirely still scored neg-ok, because the
  # gate's separate PAYLOAD-ROOT check fired instead and printed the same words.
  # The probe was proving the root check, not the walk it is named for — the
  # exact hazard expect_reject_because's own comment describes. Naming the entry
  # path makes the two distinguishable, and the mutant now dies.
  pxc_dirty="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_dirty/usr/local/bin"
  printf '#!/bin/sh\n' > "$pxc_dirty/usr/local/bin/tool"
  xattr -w com.example.probe contaminated "$pxc_dirty/usr/local/bin/tool"
  expect_reject_because "payload-xattr-clean/tagged-entry-is-refused" "usr/local/bin/tool" \
    "$pxc" "$pxc_dirty"

  # The payload ROOT is a separate check with a separate failure message, so it
  # gets its own probe. Without one, removing the root check would be invisible
  # in any environment whose writes are untagged.
  pxc_rootdirty="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_rootdirty/usr"
  xattr -w com.example.probe contaminated "$pxc_rootdirty"
  expect_reject_because "payload-xattr-clean/tagged-root-is-refused" "payload root" \
    "$pxc" "$pxc_rootdirty"

  # FLOOR (#219): a gate that examined nothing has found nothing. This is the
  # precise defect #332 is about — a control reporting success while doing no
  # work — so it gets its own probe rather than being assumed.
  pxc_empty="$(mktemp -d -p "$NC_TMP")"
  expect_reject_because "payload-xattr-clean/zero-entries-is-refused" "ZERO" \
    "$pxc" "$pxc_empty"

  # A target that is not there is fail-closed, never "nothing to check, ok".
  expect_reject_because "payload-xattr-clean/missing-target-is-refused" "does not exist" \
    "$pxc" "$NC_TMP/definitely-not-here"

  # AN INSPECTION ERROR IS NOT A CLEAN ENTRY (blind review of PR #336).
  #
  # The gate originally read every attribute list as `"$(xattr -s "$p" 2>/dev/null
  # || true)"`, discarding the exit status and leaving an empty string that is
  # indistinguishable from "no extended attributes". Reproduced: with an `xattr`
  # that failed every query the gate printed `ok (4 entries examined, none carry
  # extended attributes)` and exited 0, having attested NOTHING — the same
  # ok-on-nothing class the gate exists to catch, reintroduced inside the fix
  # for it. These three probes are why it cannot come back.
  #
  # Each shims a tool onto PATH, the same idiom the clippy and darwin probes use.
  pxc_shim="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_shim/bin"
  pxc_sfix="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_sfix/usr/local/bin"
  printf '#!/bin/sh\n' > "$pxc_sfix/usr/local/bin/tool"

  # (a) every query fails -> the ROOT check must refuse before anything else.
  printf '#!/bin/sh\necho "simulated xattr failure" >&2\nexit 1\n' > "$pxc_shim/bin/xattr"
  chmod +x "$pxc_shim/bin/xattr"
  expect_reject_because "payload-xattr-clean/unreadable-root-is-refused" "payload root" \
    env PATH="$pxc_shim/bin:$PATH" "$pxc" "$pxc_sfix"

  # (b) the root succeeds and only ENTRIES fail, isolating the walk. Without
  # this, (a) alone would be satisfied by the root check and the per-entry
  # status check could be deleted unnoticed — the same wrong-reason hazard that
  # let a mutant survive the tagged-entry probe above.
  pxc_shim2="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_shim2/bin"
  { printf '#!/bin/sh\ncase "$2" in\n'
    printf '  "%s") exit 0 ;;\n' "$pxc_sfix"
    printf '  *) echo "simulated per-entry xattr failure" >&2; exit 1 ;;\nesac\n'
  } > "$pxc_shim2/bin/xattr"
  chmod +x "$pxc_shim2/bin/xattr"
  expect_reject_because "payload-xattr-clean/unreadable-entry-is-refused" \
    "cannot READ the extended attributes of" \
    env PATH="$pxc_shim2/bin:$PATH" "$pxc" "$pxc_sfix"

  # (c) DISCOVERY failing is its own refusal. A `find` that emits entries and
  # THEN errors leaves a short list which passes the floor, so the under-count
  # would score ok. Process substitution discarded that status; the listing is
  # materialised now so it is observable.
  pxc_shim3="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_shim3/bin"
  printf '#!/bin/sh\nexit 0\n' > "$pxc_shim3/bin/xattr"; chmod +x "$pxc_shim3/bin/xattr"
  printf '#!/bin/sh\nprintf "%%s\\0" "/some/entry"\necho "simulated partial walk failure" >&2\nexit 1\n' \
    > "$pxc_shim3/bin/find"; chmod +x "$pxc_shim3/bin/find"
  expect_reject_because "payload-xattr-clean/failed-walk-is-refused" "directory walk" \
    env PATH="$pxc_shim3/bin:$PATH" "$pxc" "$pxc_sfix"

  # POSITIVE control. It needs a genuinely untagged fixture, and whether this
  # environment can produce one is NOT a given. CORRECTED 2026-09-21: an earlier
  # revision of this comment said the attribute is attached by the RESPONSIBLE
  # APPLICATION and that Terminal.app writes untagged files. Both are wrong —
  # measured on a SIP-enabled host, Terminal.app tags touch, `>`, mkdir,
  # install -d and mktemp -d, in every location tried. Only two contexts have
  # been measured clean: a launchd-spawned process, and a macos-26 CI runner
  # (which reports SIP disabled). So the probe MEASURES its own environment
  # first and reports a counted skip naming the reason, rather than a red that
  # says the gate is broken when what is really true is that this shell cannot
  # make a clean file. On CI this probe RUNS.
  pxc_probe="$(mktemp -d -p "$NC_TMP")"; : > "$pxc_probe/canary"
  if [ -n "$(xattr "$pxc_probe/canary" 2>/dev/null)" ]; then
    echo "neg-skip: [payload-xattr-clean/clean-fixture-passes] this environment tags every write ($(xattr "$pxc_probe/canary" | tr '\n' ' ')); it cannot construct an untagged fixture"
    skipped=$((skipped+1))
  else
    pxc_clean="$(mktemp -d -p "$NC_TMP")"; mkdir -p "$pxc_clean/usr/local/bin"
    printf '#!/bin/sh\n' > "$pxc_clean/usr/local/bin/tool"
    expect_accept "payload-xattr-clean/clean-fixture-passes" "payload-xattr-clean: ok" \
      "$pxc" "$pxc_clean"
  fi
fi

# ---- entitlements-empty (#76, ADR-0018 decision 6) ---------------------------
ee="$here/entitlements-empty.sh"
if [ "$(uname -s)" != "Darwin" ]; then
  echo "neg-skip: [entitlements-empty/*, signed-entitlements-empty/*, signed-hardened-runtime/*] not Darwin; plutil(1) and codesign(1) are macOS tools"
  skipped=$((skipped+11))
else
  ee_entitled="$(mktemp "$NC_TMP/XXXXXX")"
  cat > "$ee_entitled" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
</dict>
</plist>
EOF
  expect_reject_because "entitlements-empty/an-entitled-build-is-refused" "declares entitlements" \
    "$ee" "$ee_entitled"

  ee_emptykey="$(mktemp "$NC_TMP/XXXXXX")"
  cat > "$ee_emptykey" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key></key>
    <true/>
</dict>
</plist>
EOF
  expect_reject_because "entitlements-empty/an-empty-key-is-refused" "declares entitlements" \
    "$ee" "$ee_emptykey"

  ee_unreadable="$(mktemp "$NC_TMP/XXXXXX")"
  printf 'not a plist\n' > "$ee_unreadable"
  expect_reject_because "entitlements-empty/an-unreadable-file-is-refused" "not a readable plist" \
    "$ee" "$ee_unreadable"

  ee_empty="$(mktemp "$NC_TMP/XXXXXX")"
  cat > "$ee_empty" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
EOF
  expect_accept "entitlements-empty/an-empty-set-passes" "entitlements-empty: ok" \
    "$ee" "$ee_empty"

  expect_accept "entitlements-empty/the-shipped-files-pass" "entitlements-empty: ok" \
    "$ee" "$repo_root/packaging/macos/"*.entitlements

  # signing-lib.sh's read-back of a SIGNED binary's entitlements.
  see() { bash -c 'source "$1"; signed_entitlements_empty "$2" || { echo "FAIL: entitled"; exit 1; }; echo "signed-ok"' \
    _ "$repo_root/packaging/macos/signing-lib.sh" "$1"; }
  see_bin="$(mktemp "$NC_TMP/XXXXXX")"; cp /usr/bin/true "$see_bin"
  codesign -f -s - --entitlements "$ee_entitled" "$see_bin" 2>/dev/null
  expect_reject_because "signed-entitlements-empty/an-entitled-binary-is-refused" "entitled" see "$see_bin"
  see_clean="$(mktemp "$NC_TMP/XXXXXX")"; cp /usr/bin/true "$see_clean"
  codesign -f -s - --entitlements "$ee_empty" "$see_clean" 2>/dev/null
  expect_accept "signed-entitlements-empty/an-empty-set-passes" "signed-ok" see "$see_clean"
  expect_reject_because "signed-entitlements-empty/a-missing-binary-is-refused" "entitled" \
    see "$NC_TMP/no-such-binary"

  shr() { bash -c 'source "$1"; signed_hardened_runtime "$2" || { echo "FAIL: not hardened"; exit 1; }; echo "hardened-ok"' \
    _ "$repo_root/packaging/macos/signing-lib.sh" "$1"; }
  shr_plain="$(mktemp "$NC_TMP/XXXXXX")"; cp /usr/bin/true "$shr_plain"
  codesign -f -s - "$shr_plain" 2>/dev/null
  expect_reject_because "signed-hardened-runtime/a-signature-without-runtime-is-refused" "not hardened" shr "$shr_plain"
  shr_hard="$(mktemp "$NC_TMP/XXXXXX")"; cp /usr/bin/true "$shr_hard"
  codesign -f -s - --options runtime "$shr_hard" 2>/dev/null
  expect_accept "signed-hardened-runtime/a-runtime-signature-passes" "hardened-ok" shr "$shr_hard"
  expect_reject_because "signed-hardened-runtime/a-missing-binary-is-refused" "not hardened" \
    shr "$NC_TMP/no-such-binary"
fi

uc_fixture() {
  local d
  d="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$d/crates/maknae-sys/src" "$d/crates/maknae-io/src"
  cat > "$d/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/maknae-sys", "crates/maknae-io"]

[workspace.lints.rust]
unsafe_code = "forbid"
EOF
  cat > "$d/crates/maknae-sys/Cargo.toml" <<'EOF'
[package]
name = "maknae-sys"
version = "0.0.0"
edition = "2021"

[lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "forbid"

[lints.clippy]
undocumented_unsafe_blocks = "forbid"
multiple_unsafe_ops_per_block = "forbid"
EOF
  printf '#[allow(unsafe_code)]\npub fn f() {\n    // SAFETY: an empty block\n    unsafe {}\n}\n' > "$d/crates/maknae-sys/src/lib.rs"
  cat > "$d/crates/maknae-io/Cargo.toml" <<'EOF'
[package]
name = "maknae-io"
version = "0.0.0"
edition = "2021"

[lints]
workspace = true

[dependencies]
maknae-sys = { path = "../maknae-sys" }
EOF
  printf '// unsafe in a comment\n/* unsafe in a block */\npub const S: &str = "unsafe in a string";\npub const R: &str = r#"unsafe"#;\npub const C: char = '"'"'u'"'"';\n' > "$d/crates/maknae-io/src/lib.rs"
  git -C "$d" init -q
  git -C "$d" add -A
  printf '%s' "$d"
}

uc_ok="$(uc_fixture)"
expect_accept "unsafe-confinement/clean-tree-passes" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_ok"
expect_reported_count "unsafe-confinement/fixture-source-count" "source files: " "1" \
  "$here/unsafe-confinement.sh" --root "$uc_ok"
expect_reported_count "unsafe-confinement/fixture-package-count" "packages: " "2" \
  "$here/unsafe-confinement.sh" --root "$uc_ok"

uc_untracked="$(uc_fixture)"
printf 'pub fn u() {\n    unsafe {}\n}\n' > "$uc_untracked/crates/maknae-io/src/untracked.rs"
expect_reported_count "unsafe-confinement/untracked-source-is-not-scanned" "source files: " "1" \
  "$here/unsafe-confinement.sh" --root "$uc_untracked"

uc_e="$(uc_fixture)"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io"]\n\n[workspace.lints.rust]\nunsafe_code = "deny"\n' > "$uc_e/Cargo.toml"
expect_reject_because "unsafe-confinement/e-workspace-forbid-weakened" \
  'does not set unsafe_code = "forbid"' "$here/unsafe-confinement.sh" --root "$uc_e"

uc_a="$(uc_fixture)"
cat > "$uc_a/crates/maknae-io/Cargo.toml" <<'EOF'
[package]
name = "maknae-io"
version = "0.0.0"
edition = "2021"

[dependencies]
maknae-sys = { path = "../maknae-sys" }
EOF
expect_reject_because "unsafe-confinement/a-member-without-workspace-lints" \
  "maknae-io: does not declare [lints] workspace = true" "$here/unsafe-confinement.sh" --root "$uc_a"

uc_af="$(uc_fixture)"
cat > "$uc_af/crates/maknae-io/Cargo.toml" <<'EOF'
[package]
name = "maknae-io"
version = "0.0.0"
edition = "2021"

[lints]
workspace = false

[dependencies]
maknae-sys = { path = "../maknae-sys" }
EOF
expect_reject_because "unsafe-confinement/a-member-workspace-false" \
  "cargo metadata failed" "$here/unsafe-confinement.sh" --root "$uc_af"

uc_b="$(uc_fixture)"
cat > "$uc_b/crates/maknae-sys/Cargo.toml" <<'EOF'
[package]
name = "maknae-sys"
version = "0.0.0"
edition = "2021"

[lints.rust]
unsafe_code = "allow"
unsafe_op_in_unsafe_fn = "forbid"

[lints.clippy]
undocumented_unsafe_blocks = "forbid"
multiple_unsafe_ops_per_block = "forbid"
EOF
expect_reject_because "unsafe-confinement/b-sys-lints-weakened" \
  "maknae-sys: [lints] must be exactly" "$here/unsafe-confinement.sh" --root "$uc_b"

uc_bx="$(uc_fixture)"
cat > "$uc_bx/crates/maknae-sys/Cargo.toml" <<'EOF'
[package]
name = "maknae-sys"
version = "0.0.0"
edition = "2021"

[lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "forbid"
unused_imports = "allow"

[lints.clippy]
undocumented_unsafe_blocks = "forbid"
multiple_unsafe_ops_per_block = "forbid"
EOF
expect_reject_because "unsafe-confinement/b-sys-lints-extra-level" \
  "maknae-sys: [lints] must be exactly" "$here/unsafe-confinement.sh" --root "$uc_bx"

uc_c="$(uc_fixture)"
printf 'pub fn g() {\n    unsafe {}\n}\n' >> "$uc_c/crates/maknae-io/src/lib.rs"
expect_reject_because "unsafe-confinement/c-unsafe-outside-sys" \
  "crates/maknae-io/src/lib.rs:7: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_c"

uc_cl="$(uc_fixture)"
printf "fn f<'a>(_: &'a u8) -> char {\n    'x'\n}\n\npub fn g() {\n    unsafe {}\n}\n" > "$uc_cl/crates/maknae-io/src/lib.rs"
expect_reject_because "unsafe-confinement/c-after-a-lifetime-and-a-char-literal" \
  "crates/maknae-io/src/lib.rs:6: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_cl"

uc_cn="$(uc_fixture)"
printf '/* a /* b */ c */\npub fn h() {\n    unsafe {}\n}\n' > "$uc_cn/crates/maknae-io/src/lib.rs"
expect_reject_because "unsafe-confinement/c-after-a-nested-block-comment" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_cn"

uc_cr="$(uc_fixture)"
printf 'pub fn r#unsafe() {}\n' > "$uc_cr/crates/maknae-io/src/lib.rs"
expect_reject_because "unsafe-confinement/c-raw-identifier-is-a-known-false-positive" \
  "crates/maknae-io/src/lib.rs:1: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_cr"

uc_d="$(uc_fixture)"
mkdir -p "$uc_d/crates/other/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io", "crates/other"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_d/Cargo.toml"
cat > "$uc_d/crates/other/Cargo.toml" <<'EOF'
[package]
name = "other"
version = "0.0.0"
edition = "2021"

[lints]
workspace = true

[dependencies]
maknae-sys = { path = "../maknae-sys" }
EOF
: > "$uc_d/crates/other/src/lib.rs"
git -C "$uc_d" add -A
expect_reject_because "unsafe-confinement/d-unlisted-consumer" \
  "other: depends on maknae-sys but is not in SYS_CONSUMER_ALLOW" "$here/unsafe-confinement.sh" --root "$uc_d"

uc_z="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = []\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_z/Cargo.toml"
git -C "$uc_z" init -q
expect_reject_because "unsafe-confinement/zero-packages-is-refused" \
  "resolved ZERO packages" "$here/unsafe-confinement.sh" --root "$uc_z"

uc_zf="$(uc_fixture)"
git -C "$uc_zf" rm -rq --cached crates
expect_reject_because "unsafe-confinement/zero-source-files-is-refused" \
  "listed ZERO .rs files" "$here/unsafe-confinement.sh" --root "$uc_zf"

uc_nm="$(uc_fixture)"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-io"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_nm/Cargo.toml"
printf '[package]\nname = "maknae-io"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\nworkspace = true\n' > "$uc_nm/crates/maknae-io/Cargo.toml"
expect_reject_because "unsafe-confinement/sys-not-a-member" \
  "maknae-sys: not a workspace member" "$here/unsafe-confinement.sh" --root "$uc_nm"

uc_mf="$(mktemp -d -p "$NC_TMP")"
printf '[workspace]\nresolver = "3"\nmembers = ["nope"]\n' > "$uc_mf/Cargo.toml"
git -C "$uc_mf" init -q
expect_reject_because "unsafe-confinement/metadata-failure-is-not-silent" \
  "cargo metadata failed" "$here/unsafe-confinement.sh" --root "$uc_mf"

uc_mv="$(uc_fixture)"
git -C "$uc_mv" mv crates/maknae-sys crates/sys-elsewhere
printf '[workspace]\nresolver = "3"\nmembers = ["crates/sys-elsewhere", "crates/maknae-io"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_mv/Cargo.toml"
printf '[package]\nname = "maknae-io"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\nworkspace = true\n\n[dependencies]\nmaknae-sys = { path = "../sys-elsewhere" }\n' > "$uc_mv/crates/maknae-io/Cargo.toml"
expect_reject_because "unsafe-confinement/sys-manifest-elsewhere" \
  "not crates/maknae-sys/Cargo.toml" "$here/unsafe-confinement.sh" --root "$uc_mv"

uc_cq="$(uc_fixture)"
printf '/* a /* b */ " */\npub fn g() {\n    unsafe {}\n}\n// "\n' > "$uc_cq/crates/maknae-io/src/lib.rs"
expect_reject_because "unsafe-confinement/c-a-quote-inside-a-nested-comment-hides-nothing" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_cq"

uc_bl="$(uc_fixture)"
cat > "$uc_bl/crates/maknae-sys/Cargo.toml" <<'EOF'
[package]
name = "maknae-sys"
version = "0.0.0"
edition = "2021"

[lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "forbid"

[lints.clippy]
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "forbid"
EOF
expect_reject_because "unsafe-confinement/b-sys-forbid-lowered-to-deny" \
  "maknae-sys: [lints] must be exactly" "$here/unsafe-confinement.sh" --root "$uc_bl"

uc_ng="$(uc_fixture)"
rm -rf "$uc_ng/.git"
expect_reject_because "unsafe-confinement/git-listing-failure-is-not-silent" \
  "git ls-files failed" "$here/unsafe-confinement.sh" --root "$uc_ng"

uc_cfg="$(uc_fixture)"
mkdir -p "$uc_cfg/.cargo"
printf '[build]\nrustflags = ["--cap-lints", "warn"]\n' > "$uc_cfg/.cargo/config.toml"
git -C "$uc_cfg" add -A
expect_reject_because "unsafe-confinement/f-cargo-config-rustflags" \
  ".cargo/config.toml: sets rustflags" "$here/unsafe-confinement.sh" --root "$uc_cfg"

uc_cfg_ok="$(uc_fixture)"
mkdir -p "$uc_cfg_ok/.cargo"
printf '[net]\nretry = 2\n' > "$uc_cfg_ok/.cargo/config.toml"
git -C "$uc_cfg_ok" add -A
expect_accept "unsafe-confinement/f-cargo-config-without-rustflags-passes" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_cfg_ok"

uc_mx="$(uc_fixture)"
printf '#[macro_export]\nmacro_rules! m {\n    () => {};\n}\n' >> "$uc_mx/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-exports-a-macro" \
  "crates/maknae-sys/src/lib.rs:6: macro_export in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_mx"

uc_pm="$(uc_fixture)"
printf '\n[lib]\nproc-macro = true\n' >> "$uc_pm/crates/maknae-sys/Cargo.toml"
expect_reject_because "unsafe-confinement/sys-is-a-proc-macro-crate" \
  "maknae-sys: target maknae_sys is a proc-macro" "$here/unsafe-confinement.sh" --root "$uc_pm"

uc_io_source() {
  local d
  d="$(uc_fixture)"
  cat > "$d/crates/maknae-io/src/lib.rs"
  git -C "$d" add -A
  printf '%s' "$d"
}
uc_config() {
  local d
  d="$(uc_fixture)"
  mkdir -p "$d/$1"
  cat > "$d/$1/$2"
  git -C "$d" add -A
  printf '%s' "$d"
}

uc_pmm="$(uc_fixture)"
mkdir -p "$uc_pmm/crates/pm/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io", "crates/pm"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_pmm/Cargo.toml"
cat > "$uc_pmm/crates/pm/Cargo.toml" <<'EOF'
[package]
name = "pm"
version = "0.0.0"
edition = "2021"

[lib]
proc-macro = true

[lints]
workspace = true
EOF
cat > "$uc_pmm/crates/pm/src/lib.rs" <<'EOF'
use proc_macro::TokenStream;

#[proc_macro]
pub fn deref_raw(input: TokenStream) -> TokenStream {
    format!("{}{} {{ *({}) }}", "un", "safe", input).parse().unwrap()
}
EOF
printf 'pm = { path = "../pm" }\n' >> "$uc_pmm/crates/maknae-io/Cargo.toml"
git -C "$uc_pmm" add -A
expect_reject_because "unsafe-confinement/a-proc-macro-member-is-refused" \
  "pm: target pm is a proc-macro" "$here/unsafe-confinement.sh" --root "$uc_pmm"

uc_pmct="$(uc_fixture)"
printf '\n[lib]\ncrate-type = ["proc-macro"]\n' >> "$uc_pmct/crates/maknae-sys/Cargo.toml"
expect_reject_because "unsafe-confinement/sys-crate-type-proc-macro" \
  "maknae-sys: target maknae_sys is a proc-macro" "$here/unsafe-confinement.sh" --root "$uc_pmct"

uc_pmal="$(uc_fixture)"
printf '\n[lib]\nproc_macro = true\n' >> "$uc_pmal/crates/maknae-sys/Cargo.toml"
expect_reject_because "unsafe-confinement/sys-proc_macro-alias" \
  "maknae-sys: target maknae_sys is a proc-macro" "$here/unsafe-confinement.sh" --root "$uc_pmal"

uc_mxc="$(uc_fixture)"
printf '#[cfg_attr(all(), macro_export)]\n' >> "$uc_mxc/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-exports-a-macro-through-cfg_attr" \
  "crates/maknae-sys/src/lib.rs:6: macro_export in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_mxc"

uc_mr="$(uc_fixture)"
printf 'macro_rules! m {\n    () => {};\n}\n' >> "$uc_mr/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-defines-a-macro" \
  "crates/maknae-sys/src/lib.rs:6: macro_rules! in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_mr"

uc_q1="$(uc_io_source <<'EOF'
pub const Q: char = '"';
pub fn g() {
    unsafe {}
}
// "
EOF
)"
expect_reject_because "unsafe-confinement/c-after-a-quote-char-literal" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_q1"

uc_q2="$(uc_io_source <<'EOF'
pub const A: &str = r"\";
pub fn g() {
    unsafe {}
}
// "
EOF
)"
expect_reject_because "unsafe-confinement/c-after-a-raw-string-ending-in-a-backslash" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_q2"

uc_q3="$(uc_io_source <<'EOF'
pub const A: &str = "\"";
pub fn g() {
    unsafe {}
}
// "
EOF
)"
expect_reject_because "unsafe-confinement/c-after-an-escaped-quote" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_q3"

uc_q4="$(uc_io_source <<'EOF'
pub const A: &str = r#"a"b"#;
pub fn g() {
    unsafe {}
}
// "
EOF
)"
expect_reject_because "unsafe-confinement/c-after-a-hashed-raw-string-holding-a-quote" \
  "crates/maknae-io/src/lib.rs:3: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_q4"

uc_q5="$(uc_io_source <<'EOF'
m!(xr#" " unsafe { } " "#);
EOF
)"
expect_reject_because "unsafe-confinement/c-a-raw-prefix-inside-an-identifier-opens-no-raw-string" \
  "crates/maknae-io/src/lib.rs:1: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_q5"

uc_ed="$(uc_fixture)"
sed -i.bak 's/^edition = "2021"$/edition = "2018"/' "$uc_ed/crates/maknae-io/Cargo.toml"
rm -f "$uc_ed/crates/maknae-io/Cargo.toml.bak"
expect_reject_because "unsafe-confinement/an-edition-below-2021-is-refused" \
  "maknae-io: edition 2018 is below 2021" "$here/unsafe-confinement.sh" --root "$uc_ed"

uc_el="$(uc_fixture)"
printf '[package]\nname = "maknae-io"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\n\n[dependencies]\nmaknae-sys = { path = "../maknae-sys" }\n' > "$uc_el/crates/maknae-io/Cargo.toml"
expect_reject_because "unsafe-confinement/a-member-with-an-empty-lints-table" \
  "maknae-io: does not declare [lints] workspace = true" "$here/unsafe-confinement.sh" --root "$uc_el"

uc_pa="$(uc_io_source <<'EOF'
#[path = "imp.inc"]
mod imp;
EOF
)"
expect_reject_because "unsafe-confinement/a-path-attribute-is-refused" \
  "crates/maknae-io/src/lib.rs:1: #[path] attribute" "$here/unsafe-confinement.sh" --root "$uc_pa"

uc_pc="$(uc_io_source <<'EOF'
#[cfg_attr(all(), path = "imp.inc")]
mod imp;
EOF
)"
expect_reject_because "unsafe-confinement/a-path-attribute-through-cfg_attr-is-refused" \
  "crates/maknae-io/src/lib.rs:1: #[path] attribute" "$here/unsafe-confinement.sh" --root "$uc_pc"

uc_sp="$(uc_fixture)"
printf '#[path = "imp.inc"]\nmod imp;\n' >> "$uc_sp/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/a-path-attribute-in-sys-is-refused" \
  "crates/maknae-sys/src/lib.rs:6: #[path] attribute" "$here/unsafe-confinement.sh" --root "$uc_sp"

uc_in="$(uc_io_source <<'EOF'
include!("imp.inc");
EOF
)"
expect_reject_because "unsafe-confinement/include-is-refused" \
  "crates/maknae-io/src/lib.rs:1: include identifier" "$here/unsafe-confinement.sh" --root "$uc_in"

uc_hl="$(uc_io_source <<'EOF'
#[doc = include_str!("lib.rs")]
pub struct T;
#[helper(path = "x", bytes = include_bytes!("lib.rs"))]
pub struct U;
EOF
)"
expect_accept "unsafe-confinement/include_str-and-a-helper-path-key-pass" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_hl"

for uc_form in 'pub use maknae_sys::f;' 'pub use ::maknae_sys::f;' 'pub use {maknae_sys::f};' 'pub extern crate maknae_sys;'; do
  uc_re="$(printf '%s\n' "$uc_form" | uc_io_source)"
  expect_reject_because "unsafe-confinement/re-export: $uc_form" \
    "crates/maknae-io/src/lib.rs:1: re-exports maknae_sys" "$here/unsafe-confinement.sh" --root "$uc_re"
done

uc_os="$(uc_fixture)"
git -C "$uc_os" rm -q --cached crates/maknae-io/src/lib.rs
expect_reject_because "unsafe-confinement/only-sys-sources-is-zero-scanned" \
  "listed ZERO .rs files" "$here/unsafe-confinement.sh" --root "$uc_os"

uc_ne="$(uc_fixture)"
mkdir -p "$uc_ne/crates/maknae-sys/inner/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io", "crates/maknae-sys/inner"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_ne/Cargo.toml"
printf '[package]\nname = "inner"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\nworkspace = true\n' > "$uc_ne/crates/maknae-sys/inner/Cargo.toml"
printf 'pub fn i() {\n    unsafe {}\n}\n' > "$uc_ne/crates/maknae-sys/inner/src/lib.rs"
git -C "$uc_ne" add -A
expect_reject_because "unsafe-confinement/a-member-nested-under-sys-is-refused" \
  "inner: workspace member nested under crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_ne"
expect_reject_because "unsafe-confinement/a-member-nested-under-sys-is-scanned" \
  "crates/maknae-sys/inner/src/lib.rs:2: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_ne"

uc_rs="$(uc_fixture)"
printf 'pub fn u() {\n    unsafe {}\n}\n' > "$uc_rs/crates/maknae-io/src/upper.RS"
git -C "$uc_rs" add -A
expect_reject_because "unsafe-confinement/c-an-upper-case-rs-extension-is-scanned" \
  "crates/maknae-io/src/upper.RS:2: unsafe outside crates/maknae-sys/" "$here/unsafe-confinement.sh" --root "$uc_rs"

uc_f1="$(printf '[build]\nrustdocflags = "--cap-lints allow"\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-cap-lints-in-a-string" \
  ".cargo/config.toml: passes --cap-lints" "$here/unsafe-confinement.sh" --root "$uc_f1"

uc_f2="$(printf '[build]\nrustdocflags = ["--cap-lints", "allow"]\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-cap-lints-in-a-list" \
  ".cargo/config.toml: passes --cap-lints" "$here/unsafe-confinement.sh" --root "$uc_f2"

uc_f3="$(printf '[build\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-an-unparsable-config-is-refused" \
  ".cargo/config.toml: cannot be parsed" "$here/unsafe-confinement.sh" --root "$uc_f3"

uc_f4="$(printf '[build]\nrustflags = ["--cfg", "x"]\n' | uc_config .CARGO CONFIG.TOML)"
expect_reject_because "unsafe-confinement/f-a-case-variant-config-path-is-read" \
  ".CARGO/CONFIG.TOML: sets rustflags" "$here/unsafe-confinement.sh" --root "$uc_f4"

for uc_key in rustc rustc-wrapper rustc-workspace-wrapper; do
  uc_fb="$(printf '[build]\n%s = "ci/w.sh"\n' "$uc_key" | uc_config .cargo config.toml)"
  expect_reject_because "unsafe-confinement/f-build-$uc_key" \
    ".cargo/config.toml: sets build.$uc_key" "$here/unsafe-confinement.sh" --root "$uc_fb"
done

for uc_flag in -A -Aunsafe_code --allow --cap-lints -C; do
  uc_fa="$(printf '[alias]\nb2 = "rustc -- %s unsafe_code"\n' "$uc_flag" | uc_config .cargo config.toml)"
  expect_reject_because "unsafe-confinement/f-alias-string-$uc_flag" \
    ".cargo/config.toml: alias.b2 passes a refused flag ($uc_flag)" "$here/unsafe-confinement.sh" --root "$uc_fa"
done
uc_fl="$(printf '[alias]\nb3 = ["clippy", "--", "--allow", "unsafe_code"]\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-alias-list" \
  ".cargo/config.toml: alias.b3 passes a refused flag (--allow)" "$here/unsafe-confinement.sh" --root "$uc_fl"

for uc_env in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTDOCFLAGS RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER; do
  uc_fe="$(printf '[env]\n%s = "x"\n' "$uc_env" | uc_config .cargo config.toml)"
  expect_reject_because "unsafe-confinement/f-env-$uc_env" \
    ".cargo/config.toml: sets env.$uc_env" "$here/unsafe-confinement.sh" --root "$uc_fe"
done

uc_py="$(mktemp -d -p "$NC_TMP")"
printf '#!/bin/sh\necho 3.9\n' > "$uc_py/python3"
chmod 755 "$uc_py/python3"
uc_old_python() { PATH="$uc_py:$PATH" "$here/unsafe-confinement.sh" --root "$1"; }
expect_reject_because "unsafe-confinement/python-older-than-3.11-is-refused" \
  "FAIL: unsafe-confinement: python >= 3.11 required" uc_old_python "$uc_ok"

uc_nogit="$(mktemp -d -p "$NC_TMP")"
uc_outside_git() { (cd "$uc_nogit" && GIT_CEILING_DIRECTORIES="$(dirname "$uc_nogit")" "$here/unsafe-confinement.sh"); }
expect_reject_because "unsafe-confinement/outside-git-without-a-root-is-refused" \
  "FAIL: unsafe-confinement: not inside a git work tree" uc_outside_git

uc_mf1="$(uc_io_source <<'EOF'
macro_rules! m { ($m:meta) => { #[$m] mod imp; }; }
m!(path = "imp.inc");
EOF
)"
expect_reject_because "unsafe-confinement/a-meta-fragment-in-attribute-position-is-refused" \
  "crates/maknae-io/src/lib.rs:1: macro fragment in attribute position" "$here/unsafe-confinement.sh" --root "$uc_mf1"

uc_mf2="$(uc_io_source <<'EOF'
macro_rules! m { ($a:ident) => { #[$a = "imp.inc"] mod imp; }; }
m!(path);
EOF
)"
expect_reject_because "unsafe-confinement/an-ident-fragment-in-attribute-position-is-refused" \
  "crates/maknae-io/src/lib.rs:1: macro fragment in attribute position" "$here/unsafe-confinement.sh" --root "$uc_mf2"

uc_mf3="$(uc_io_source <<'EOF'
mod imp {
    #![$x]
}
EOF
)"
expect_reject_because "unsafe-confinement/an-inner-attribute-fragment-is-refused" \
  "crates/maknae-io/src/lib.rs:2: macro fragment in attribute position" "$here/unsafe-confinement.sh" --root "$uc_mf3"

uc_rp1="$(uc_io_source <<'EOF'
#[r#path = "imp.inc"]
mod imp;
EOF
)"
expect_reject_because "unsafe-confinement/a-raw-path-attribute-is-refused" \
  "crates/maknae-io/src/lib.rs:1: #[path] attribute (r#path)" "$here/unsafe-confinement.sh" --root "$uc_rp1"

uc_rp2="$(uc_io_source <<'EOF'
#[cfg_attr(all(), r#path = "imp.inc")]
mod imp;
EOF
)"
expect_reject_because "unsafe-confinement/a-raw-path-inside-cfg_attr-is-refused" \
  "crates/maknae-io/src/lib.rs:1: #[path] attribute (r#path)" "$here/unsafe-confinement.sh" --root "$uc_rp2"

uc_ia="$(uc_io_source <<'EOF'
use core::include as inc;
inc!("imp.inc");
EOF
)"
expect_reject_because "unsafe-confinement/an-aliased-include-is-refused" \
  "crates/maknae-io/src/lib.rs:1: include identifier" "$here/unsafe-confinement.sh" --root "$uc_ia"

uc_im="$(uc_io_source <<'EOF'
macro_rules! i { ($m:ident) => { $m!("imp.inc"); }; }
i!(include);
EOF
)"
expect_reject_because "unsafe-confinement/include-passed-through-a-macro-is-refused" \
  "crates/maknae-io/src/lib.rs:2: include identifier" "$here/unsafe-confinement.sh" --root "$uc_im"

uc_ir="$(uc_io_source <<'EOF'
r#include!("imp.inc");
EOF
)"
expect_reject_because "unsafe-confinement/a-raw-include-is-refused" \
  "crates/maknae-io/src/lib.rs:1: include identifier" "$here/unsafe-confinement.sh" --root "$uc_ir"

uc_ci1="$(printf 'include = ["../ci/extra.toml"]\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-a-config-include-list-is-refused" \
  ".cargo/config.toml: sets include" "$here/unsafe-confinement.sh" --root "$uc_ci1"

uc_ci2="$(printf '[[include]]\npath = "../ci/extra.toml"\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-a-config-include-table-is-refused" \
  ".cargo/config.toml: sets include" "$here/unsafe-confinement.sh" --root "$uc_ci2"

uc_fc="$(printf '[alias]\nx = "check --config build.rustc-wrapper=w.sh"\n' | uc_config .cargo config.toml)"
expect_reject_because "unsafe-confinement/f-alias-config-flag" \
  ".cargo/config.toml: alias.x passes a refused flag (--config)" "$here/unsafe-confinement.sh" --root "$uc_fc"

uc_rl1="$(uc_io_source <<'EOF'
pub use {core::convert, maknae_sys::f};
EOF
)"
expect_reject_because "unsafe-confinement/re-export-later-in-a-list" \
  "crates/maknae-io/src/lib.rs:1: re-exports maknae_sys" "$here/unsafe-confinement.sh" --root "$uc_rl1"

uc_rl2="$(uc_io_source <<'EOF'
pub use {
    core::{convert, hint},
    maknae_sys::f,
};
EOF
)"
expect_reject_because "unsafe-confinement/re-export-in-a-multi-line-nested-list" \
  "crates/maknae-io/src/lib.rs:1: re-exports maknae_sys" "$here/unsafe-confinement.sh" --root "$uc_rl2"

uc_te="$(uc_fixture)"
printf '\n[lib]\nedition = "2018"\n' >> "$uc_te/crates/maknae-io/Cargo.toml"
expect_reject_because "unsafe-confinement/a-target-edition-below-2021-is-refused" \
  "maknae-io: target maknae_io edition 2018 is below 2021" "$here/unsafe-confinement.sh" --root "$uc_te"

uc_ex="$(uc_fixture)"
mkdir -p "$uc_ex/tools/pm/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io"]\nexclude = ["tools/pm"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_ex/Cargo.toml"
printf '[package]\nname = "pm"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\nproc-macro = true\n' > "$uc_ex/tools/pm/Cargo.toml"
printf 'use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn inject(_: TokenStream) -> TokenStream {\n    format!("{}{} {{ 0 }}", "un", "safe").parse().unwrap()\n}\n' > "$uc_ex/tools/pm/src/lib.rs"
printf 'pm = { path = "../../tools/pm" }\n' >> "$uc_ex/crates/maknae-io/Cargo.toml"
git -C "$uc_ex" add -A
expect_reject_because "unsafe-confinement/an-excluded-proc-macro-crate-is-refused" \
  "tools/pm/Cargo.toml: declares a proc-macro crate" "$here/unsafe-confinement.sh" --root "$uc_ex"

uc_nm2="$(uc_fixture)"
mkdir -p "$uc_nm2/vendor/pm2"
printf '[package]\nname = "pm2"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["proc-macro"]\n' > "$uc_nm2/vendor/pm2/Cargo.toml"
git -C "$uc_nm2" add -A
expect_reject_because "unsafe-confinement/a-tracked-non-member-crate-type-proc-macro-is-refused" \
  "vendor/pm2/Cargo.toml: declares a proc-macro crate" "$here/unsafe-confinement.sh" --root "$uc_nm2"

uc_nm3="$(uc_fixture)"
mkdir -p "$uc_nm3/vendor/pm3"
printf '[package]\nname = "pm3"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\nproc_macro = true\n' > "$uc_nm3/vendor/pm3/Cargo.toml"
git -C "$uc_nm3" add -A
expect_reject_because "unsafe-confinement/a-tracked-non-member-proc_macro-alias-is-refused" \
  "vendor/pm3/Cargo.toml: declares a proc-macro crate" "$here/unsafe-confinement.sh" --root "$uc_nm3"

uc_bad="$(uc_fixture)"
mkdir -p "$uc_bad/vendor/bad"
printf '[package\n' > "$uc_bad/vendor/bad/Cargo.toml"
git -C "$uc_bad" add -A
expect_reject_because "unsafe-confinement/an-unparsable-tracked-manifest-is-refused" \
  "vendor/bad/Cargo.toml: cannot be parsed" "$here/unsafe-confinement.sh" --root "$uc_bad"

uc_lib="$(uc_fixture)"
mkdir -p "$uc_lib/vendor/plain"
printf '[package]\nname = "plain"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["rlib"]\n' > "$uc_lib/vendor/plain/Cargo.toml"
git -C "$uc_lib" add -A
expect_accept "unsafe-confinement/a-tracked-non-member-library-passes" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_lib"

uc_cf="$(uc_io_source <<'EOF'
#[cfg_attr(all(), $m)]
mod imp;
EOF
)"
expect_reject_because "unsafe-confinement/a-fragment-inside-cfg_attr-is-refused" \
  "crates/maknae-io/src/lib.rs:1: macro fragment in attribute position" "$here/unsafe-confinement.sh" --root "$uc_cf"

expect_reject_because "unsafe-confinement/an-unknown-flag-is-refused" \
  "FAIL: unsafe-confinement: unknown argument '--verbose'" "$here/unsafe-confinement.sh" --verbose

expect_reject_because "unsafe-confinement/a-bare-path-is-not-read-as-a-root" \
  "FAIL: unsafe-confinement: unknown argument" "$here/unsafe-confinement.sh" "$uc_ok"

expect_reject_because "unsafe-confinement/root-without-a-directory-is-refused" \
  "FAIL: unsafe-confinement: --root needs a directory" "$here/unsafe-confinement.sh" --root

uc_me="$(uc_fixture)"
mkdir -p "$uc_me/crates/a/src" "$uc_me/crates/b/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io", "crates/a", "crates/b"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_me/Cargo.toml"
printf '[package]\nname = "a"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\nworkspace = true\n' > "$uc_me/crates/a/Cargo.toml"
printf '[package]\nname = "b"\nversion = "0.0.0"\nedition = "2021"\n\n[lints]\nworkspace = true\n\n[dependencies]\na = { path = "../a" }\n' > "$uc_me/crates/b/Cargo.toml"
printf '#[macro_export]\nmacro_rules! rd {\n    ($p:expr) => {\n        unsafe { *$p }\n    };\n}\n' > "$uc_me/crates/a/src/lib.rs"
printf 'pub fn x() -> u8 {\n    let v = 7u8;\n    a::rd!(&v as *const u8)\n}\n' > "$uc_me/crates/b/src/lib.rs"
git -C "$uc_me" add -A
expect_reject_because "unsafe-confinement/macro-export-in-any-member-is-refused" \
  "crates/a/src/lib.rs:1: macro_export in a" "$here/unsafe-confinement.sh" --root "$uc_me"

uc_mec="$(uc_io_source <<'EOF'
#[cfg_attr(all(), macro_export)]
macro_rules! m {
    () => {};
}
EOF
)"
expect_reject_because "unsafe-confinement/macro-export-through-cfg_attr-in-a-member-is-refused" \
  "crates/maknae-io/src/lib.rs:1: macro_export in maknae-io" "$here/unsafe-confinement.sh" --root "$uc_mec"

uc_ia1="$(uc_fixture)"
{ printf '#![allow(unsafe_code)]\n'; cat "$uc_ia1/crates/maknae-sys/src/lib.rs"; } > "$uc_ia1/lib.rs.new"
mv "$uc_ia1/lib.rs.new" "$uc_ia1/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-inner-allow-unsafe_code-is-refused" \
  "crates/maknae-sys/src/lib.rs:1: inner attribute loosens unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ia1"

uc_ia2="$(uc_fixture)"
{ printf '#![cfg_attr(all(), expect(unsafe_code))]\n'; cat "$uc_ia2/crates/maknae-sys/src/lib.rs"; } > "$uc_ia2/lib.rs.new"
mv "$uc_ia2/lib.rs.new" "$uc_ia2/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-inner-cfg_attr-expect-unsafe_code-is-refused" \
  "crates/maknae-sys/src/lib.rs:1: inner attribute loosens unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ia2"

uc_ia3="$(uc_fixture)"
{ printf '#![deny(unsafe_code)]\n'; cat "$uc_ia3/crates/maknae-sys/src/lib.rs"; } > "$uc_ia3/lib.rs.new"
mv "$uc_ia3/lib.rs.new" "$uc_ia3/crates/maknae-sys/src/lib.rs"
expect_accept "unsafe-confinement/sys-inner-deny-unsafe_code-passes" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_ia3"

uc_ma1="$(uc_fixture)"
printf '#[allow(unsafe_code)]\nmod everything;\n' >> "$uc_ma1/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-module-level-allow-unsafe_code-is-refused" \
  "crates/maknae-sys/src/lib.rs:6: module-level allow of unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ma1"

uc_ma2="$(uc_fixture)"
printf '#[cfg_attr(all(), allow(unsafe_code))]\npub mod m {}\n' >> "$uc_ma2/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-module-level-cfg_attr-allow-unsafe_code-is-refused" \
  "crates/maknae-sys/src/lib.rs:6: module-level allow of unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ma2"

uc_ma3="$(uc_fixture)"
printf '#[allow(unsafe_code)]\n#[cfg(unix)]\npub(crate) mod n;\n' >> "$uc_ma3/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-module-level-allow-behind-another-attribute-is-refused" \
  "crates/maknae-sys/src/lib.rs:6: module-level allow of unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ma3"

uc_ma4="$(uc_fixture)"
{ printf '#![warn(unsafe_code)]\n'; cat "$uc_ma4/crates/maknae-sys/src/lib.rs"; } > "$uc_ma4/lib.rs.new"
mv "$uc_ma4/lib.rs.new" "$uc_ma4/crates/maknae-sys/src/lib.rs"
expect_reject_because "unsafe-confinement/sys-inner-warn-unsafe_code-is-refused" \
  "crates/maknae-sys/src/lib.rs:1: inner attribute loosens unsafe_code in maknae-sys" "$here/unsafe-confinement.sh" --root "$uc_ma4"

uc_rme="$(uc_io_source <<'EOF'
#[r#macro_export]
macro_rules! m {
    () => {};
}
EOF
)"
expect_reject_because "unsafe-confinement/a-raw-macro_export-is-refused" \
  "crates/maknae-io/src/lib.rs:1: macro_export in maknae-io" "$here/unsafe-confinement.sh" --root "$uc_rme"

uc_tp1="$(uc_fixture)"
printf '#[macro_export] macro_rules! read_pointer { ($p:expr) => { unsafe { *$p } }; }\n' > "$uc_tp1/crates/maknae-sys/src/api.inc"
printf '\n[lib]\npath = "src/api.inc"\n' >> "$uc_tp1/crates/maknae-sys/Cargo.toml"
git -C "$uc_tp1" add -A
expect_reject_because "unsafe-confinement/a-non-rs-lib-path-is-not-scanned" \
  "maknae-sys: target maknae_sys source" "$here/unsafe-confinement.sh" --root "$uc_tp1"
expect_reject_because "unsafe-confinement/a-non-rs-lib-path-in-the-manifest-is-refused" \
  "crates/maknae-sys/Cargo.toml: [lib] path src/api.inc is not a .rs file" "$here/unsafe-confinement.sh" --root "$uc_tp1"

uc_tp2="$(uc_fixture)"
printf 'pub fn u() {}\n' > "$uc_tp2/crates/maknae-io/src/untracked_lib.rs"
printf '\n[lib]\npath = "src/untracked_lib.rs"\n' >> "$uc_tp2/crates/maknae-io/Cargo.toml"
git -C "$uc_tp2" add crates/maknae-io/Cargo.toml
expect_reject_because "unsafe-confinement/an-untracked-rs-target-is-not-scanned" \
  "maknae-io: target maknae_io source" "$here/unsafe-confinement.sh" --root "$uc_tp2"

uc_tp3="$(uc_fixture)"
printf 'fn main() {}\n' > "$uc_tp3/crates/maknae-io/src/main.txt"
printf '\n[[bin]]\nname = "b"\npath = "src/main.txt"\n' >> "$uc_tp3/crates/maknae-io/Cargo.toml"
git -C "$uc_tp3" add -A
expect_reject_because "unsafe-confinement/a-non-rs-bin-path-is-refused" \
  "crates/maknae-io/Cargo.toml: [[bin]] b path src/main.txt is not a .rs file" "$here/unsafe-confinement.sh" --root "$uc_tp3"

for uc_table in test example bench; do
  uc_tpt="$(uc_fixture)"
  printf 'fn main() {}\n' > "$uc_tpt/crates/maknae-io/t.txt"
  printf '\n[[%s]]\nname = "t"\npath = "t.txt"\n' "$uc_table" >> "$uc_tpt/crates/maknae-io/Cargo.toml"
  git -C "$uc_tpt" add -A
  expect_reject_because "unsafe-confinement/a-non-rs-$uc_table-path-is-refused" \
    "crates/maknae-io/Cargo.toml: [[$uc_table]] t path t.txt is not a .rs file" "$here/unsafe-confinement.sh" --root "$uc_tpt"
done

uc_tp4="$(uc_fixture)"
printf 'fn main() {}\n' > "$uc_tp4/crates/maknae-io/build.txt"
printf '[package]\nname = "maknae-io"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.txt"\n\n[lints]\nworkspace = true\n\n[dependencies]\nmaknae-sys = { path = "../maknae-sys" }\n' > "$uc_tp4/crates/maknae-io/Cargo.toml"
git -C "$uc_tp4" add -A
expect_reject_because "unsafe-confinement/a-non-rs-build-script-path-is-refused" \
  "crates/maknae-io/Cargo.toml: package.build path build.txt is not a .rs file" "$here/unsafe-confinement.sh" --root "$uc_tp4"

uc_tp5="$(uc_fixture)"
mkdir -p "$uc_tp5/tools/x/src"
printf '[workspace]\nresolver = "3"\nmembers = ["crates/maknae-sys", "crates/maknae-io"]\nexclude = ["tools/x"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n' > "$uc_tp5/Cargo.toml"
printf '[package]\nname = "x"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\npath = "src/lib.inc"\n' > "$uc_tp5/tools/x/Cargo.toml"
printf 'pub fn x() {}\n' > "$uc_tp5/tools/x/src/lib.inc"
git -C "$uc_tp5" add -A
expect_reject_because "unsafe-confinement/a-non-rs-lib-path-on-an-excluded-crate-is-refused" \
  "tools/x/Cargo.toml: [lib] path src/lib.inc is not a .rs file" "$here/unsafe-confinement.sh" --root "$uc_tp5"

uc_tp6="$(uc_fixture)"
git -C "$uc_tp6" mv crates/maknae-io/src/lib.rs crates/maknae-io/src/lib.RS
printf '\n[lib]\npath = "src/lib.RS"\n' >> "$uc_tp6/crates/maknae-io/Cargo.toml"
git -C "$uc_tp6" add -A
expect_accept "unsafe-confinement/an-upper-case-rs-target-path-passes" "unsafe-confinement: ok" \
  "$here/unsafe-confinement.sh" --root "$uc_tp6"

ul_fixture() {
  local d
  d="$(mktemp -d -p "$NC_TMP")"
  mkdir -p "$d/src"
  python3 - "$repo_root/crates/maknae-sys/Cargo.toml" "$d/Cargo.toml" <<'LINTS'
import sys, tomllib
lints = tomllib.loads(open(sys.argv[1], encoding="utf-8").read())["lints"]
out = ['[package]', 'name = "unsafe-lint-probe"', 'version = "0.0.0"', 'edition = "2021"', '', '[workspace]', '']
for table in sorted(lints):
    out.append(f"[lints.{table}]")
    out += [f'{key} = "{level}"' for key, level in sorted(lints[table].items())]
    out.append("")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(out))
LINTS
  printf '%s' "$d"
}
ul_clippy() {
  local out
  local toolchain
  toolchain="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$repo_root/rust-toolchain.toml")"
  if out="$(CARGO_TARGET_DIR="$1/target" cargo +"$toolchain" clippy --quiet --manifest-path "$1/Cargo.toml" -- -D warnings 2>&1)"; then
    echo "unsafe-lint-probe: clippy ok"
  else
    printf '%s\n' "$out"
    echo "FAIL: clippy rejected the unsafe-lint probe"
    return 1
  fi
}

ul_ok="$(ul_fixture)"
printf '#[allow(unsafe_code)]\nunsafe fn one() -> u8 {\n    1\n}\n\n#[allow(unsafe_code)]\npub fn f() -> u8 {\n    // SAFETY: one() has no preconditions.\n    unsafe { one() }\n}\n' > "$ul_ok/src/lib.rs"
expect_accept "unsafe-lint/a-documented-single-operation-block-passes" "unsafe-lint-probe: clippy ok" \
  ul_clippy "$ul_ok"

ul_undoc="$(ul_fixture)"
printf '#[allow(unsafe_code)]\nunsafe fn one() -> u8 {\n    1\n}\n\n#[allow(unsafe_code)]\npub fn f() -> u8 {\n    unsafe { one() }\n}\n' > "$ul_undoc/src/lib.rs"
expect_reject_because "unsafe-lint/an-undocumented-block-is-refused" \
  "unsafe block missing a safety comment" ul_clippy "$ul_undoc"

ul_two="$(ul_fixture)"
printf '#[allow(unsafe_code)]\nunsafe fn one() -> u8 {\n    1\n}\n\n#[allow(unsafe_code)]\npub fn f() -> u8 {\n    // SAFETY: one() has no preconditions.\n    unsafe { one() + one() }\n}\n' > "$ul_two/src/lib.rs"
expect_reject_because "unsafe-lint/a-two-operation-block-is-refused" \
  "contains 2 unsafe operations" ul_clippy "$ul_two"

ul_allow="$(ul_fixture)"
printf '#[allow(unsafe_code)]\nunsafe fn one() -> u8 {\n    1\n}\n\n#[allow(unsafe_code, clippy::undocumented_unsafe_blocks)]\npub fn f() -> u8 {\n    unsafe { one() }\n}\n' > "$ul_allow/src/lib.rs"
expect_reject_because "unsafe-lint/an-in-source-allow-of-a-forbidden-lint-is-refused" \
  "incompatible with previous forbid" ul_clippy "$ul_allow"

fi
if nc_part 4; then
# #170: each conversation decision, removed, turns its own tests red.
if command -v cargo >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
  cv_root="$(cd "$here/../.." && pwd)"
  cv_ws="$(mktemp -d -p "$NC_TMP")"
  ( cd "$cv_root" && git ls-files -z | tar --null -T - -cf - ) | tar -xmf - -C "$cv_ws"
  cv_target="$cv_root/target/negative-control"
  # The suites build offline; under --part 4 no earlier part has filled cargo's cache.
  ( cd "$cv_ws" && cargo fetch --locked --quiet ) || echo "conversation-suite: cargo fetch failed"
  cv_suite() { # <crate> <filter> — FAIL when the filtered suite goes red
    local out
    if out="$(cd "$cv_ws" && CARGO_TARGET_DIR="$cv_target" CARGO_BUILD_BUILD_DIR="$cv_target" cargo test --quiet --locked --offline -p "$1" --lib -- "$2" 2>&1)"; then
      echo "conversation-suite: $1 $2 green"
    elif grep -q "test result: FAILED" <<<"$out"; then
      grep -E '^    [a-z_:]+$' <<<"$out" || true
      echo "FAIL: $1 $2 went red"; return 1
    else
      printf '%s\n' "$out"; echo "conversation-suite: $1 did not build"; return 2
    fi
  }
  cv_mutant() { # <file> <old> <new> <crate> <filter>
    local f="$cv_ws/$1" rc=0
    cp "$f" "$f.orig"
    if ! python3 -c 'import sys
p, old, new = sys.argv[1:4]
s = open(p).read()
if s.count(old) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(old, new))' "$f" "$2" "$3"; then
      mv "$f.orig" "$f"; echo "conversation-suite: mutation site not found in $1"; return 3
    fi
    cv_suite "$4" "$5" || rc=$?
    mv "$f.orig" "$f"
    return "$rc"
  }
  CHAIN=crates/maknae-kernel/src/conversation/chain.rs
  expect_accept "conversation/kernel-chain-suite-is-green" "conversation-suite: maknae-kernel" \
    cv_suite maknae-kernel conversation::chain
  expect_reject_because "conversation/extends-without-the-prefix-check-goes-red" \
    "extends_classifies_retry_advance_and_rewrite" cv_mutant "$CHAIN" \
    '    if advance(&ChainHead::genesis(id), prefix)? != *rec_head {
        return Ok(Extends::Rewrite);
    }
' '    let _ = (advance(&ChainHead::genesis(id), prefix)?, rec_head);
' maknae-kernel conversation::chain
  expect_reject_because "conversation/extends-without-the-last-reply-comparison-goes-red" \
    "extends_classifies_retry_advance_and_rewrite" cv_mutant "$CHAIN" \
    '            if assistant_digest(first)?.as_ref() != Some(bound) {
                return Ok(Extends::Rewrite);
            }
' '            let _ = (assistant_digest(first)?, bound);
' maknae-kernel conversation::chain
  expect_accept "conversation/authz-session-suite-is-green" "conversation-suite: maknae-authz-basic" \
    cv_suite maknae-authz-basic prompt_but_not_new
  expect_reject_because "conversation/close-without-the-owner-comparison-goes-red" \
    "close_and_delete_are_owner_only" cv_mutant crates/maknae-authz-basic/src/decide.rs \
    '        ("session.close", Some(Conversation::Active { owned: true }))
' '        ("session.close", Some(Conversation::Active { .. }))
' maknae-authz-basic close_and_delete_are_owner_only
  expect_reject_because "conversation/load-without-the-prompt-new-pairing-goes-red" \
    "a_role_with_prompt_but_not_new_refuses_at_load" cv_mutant crates/maknae-authz-basic/src/lib.rs \
    '    if holds("session.prompt") && !holds("session.new") {' \
    '    if false && holds("session.prompt") && !holds("session.new") {' \
    maknae-authz-basic prompt_but_not_new
  expect_accept "sensitive/kernel-sensitive-suite-is-green" "conversation-suite: maknae-kernel" \
    cv_suite maknae-kernel sensitive_authz
  expect_reject_because "sensitive/removing-the-operand-goes-red" \
    "a_host_match_denies_with_the_entry" cv_mutant crates/maknae-kernel/src/sensitive_authz.rs \
    '        decide_sensitive(self.host, req, maknae_config::native_fold())
' '        let _ = (self.host, req, decide_sensitive);
        Verdict::NotApplicable { note: None }
' maknae-kernel sensitive_authz
  expect_accept "uniform/agent-render-suite-is-green" "conversation-suite: maknae-agent" \
    cv_suite maknae-agent render::tests
  expect_reject_because "uniform/a-distinct-denied-text-goes-red" \
    "every_file_refusal_renders_the_same_bytes" cv_mutant crates/maknae-agent/src/render.rs \
    '        ToolOutcome::ReadRefused
        | ToolOutcome::ReadUnavailable' \
    '        ToolOutcome::ReadRefused => Zeroizing::new("Not authorized".to_string()),
        ToolOutcome::ReadUnavailable' \
    maknae-agent render::tests
  expect_reject_because "uniform/a-refused-write-told-unknown-goes-red" \
    "a_write_refused_before_the_grant_is_unavailable" cv_mutant crates/maknae-agent/src/wire.rs \
    '        | Ok(WireOutcome::Refused { .. }) => WriteOutcome::Unavailable,' \
    '        | Ok(WireOutcome::Refused { code: maknae_proto::ProtoErrCode::Protected, .. }) => WriteOutcome::Unavailable,' \
    maknae-agent wire::tests
  expect_reject_because "uniform/a-write-decided-without-read-goes-red" \
    "a_write_is_permitted_only_when_a_read_of_the_same_path_is" cv_mutant crates/maknae-kernel/src/mutation.rs \
    '        Verb::FsWrite { .. } => true,' \
    '        Verb::FsWrite { .. } => false,' \
    maknae-kernel mutation::tests::a_write_is_permitted
  expect_reject_because "uniform/a-create-refused-at-the-open-told-unknown-goes-red" \
    "a_create_refused_at_the_open_is_decided_before_any_write" cv_mutant crates/maknae-io/src/mutation.rs \
    '        Errno::EEXIST
            | Errno::ENOENT' \
    '        Errno::ENOENT' \
    maknae-io mutation::tests::a_create_refused
  expect_reject_because "uniform/a-pre-effect-attempt-failure-told-unknown-goes-red" \
    "a_parent_that_fails_verification_answers_unavailable" cv_mutant crates/maknae-loop/src/mutation.rs \
    '            Err(why) => return Ok(no_effect(reading, writing, &why, diag)),' \
    '            Err(why) => return Err(why),' \
    maknae-loop mutation::tests::a_parent_that_fails_verification
  expect_reject_because "uniform/a-mutation-failing-before-its-grant-told-unknown-goes-red" \
    "a_mutation_that_fails_before_its_grant_answers_unavailable" cv_mutant crates/maknae-loop/src/send.rs \
    '        Ok(SentOutcome::NotAttempted { why })' \
    '        Err(why)' \
    maknae-loop send::tests::a_mutation_that_fails_before
  expect_reject_because "uniform/a-connect-failure-told-unknown-goes-red" \
    "a_write_that_cannot_reach_the_daemon_answers_unavailable" cv_mutant crates/maknae-loop/src/send.rs \
    '    let unsent = Failed::Unsent;' \
    '    let unsent = Failed::After;' \
    maknae-loop send::tests::a_write_that_cannot_reach
  expect_reject_because "uniform/a-lost-ack-after-an-effect-told-no-effect-goes-red" \
    "an_effect_whose_finish_ack_is_lost_stays_unknown" cv_mutant crates/maknae-loop/src/mutation.rs \
    '                return match lost_finish(next.withheld, next.stale) {' \
    '                return match lost_finish(true, next.stale) {' \
    maknae-loop mutation::tests::an_effect_whose_finish
  expect_reject_because "uniform/a-create-refused-before-any-byte-told-unknown-goes-red" \
    "a_create_refused_before_any_inode_answers_unavailable_and_a_denied_one_unknown" cv_mutant crates/maknae-loop/src/mutation.rs \
    '                        self.withheld = e.before_write;' \
    '                        self.withheld = false;' \
    maknae-loop mutation::tests::a_create_refused_before
  expect_reject_because "uniform/a-diverted-parent-told-unknown-goes-red" \
    "a_parent_that_differs_from_the_grant_answers_unavailable" cv_mutant crates/maknae-loop/src/mutation.rs \
    '            Work::Withheld { path } => {
                self.withheld = true;' \
    '            Work::Withheld { path } => {
                self.withheld = false;' \
    maknae-loop mutation::tests::a_parent_that_differs
  expect_reject_because "uniform/a-lost-ack-after-an-attempted-unlink-told-no-effect-goes-red" \
    "a_refused_unlink_whose_finish_ack_is_lost_stays_unknown" cv_mutant crates/maknae-loop/src/mutation.rs \
    '                return match lost_finish(next.withheld, next.stale) {' \
    '                return match lost_finish(next.next_index == 0 && outcome != ReportedFinish::Success, next.stale) {' \
    maknae-loop mutation::tests::a_refused_unlink_whose
  expect_reject_because "uniform/a-delete-stopped-after-an-unlink-told-withheld-goes-red" \
    "a_delete_stopped_after_an_attempted_unlink_is_never_withheld" cv_mutant crates/maknae-loop/src/mutation.rs \
    '                    self.reached(&removed);' \
    '' \
    maknae-loop mutation::tests::a_delete_stopped_after
  expect_accept "mint/deputy-github-suite-is-green" "conversation-suite: maknae-deputy" \
    cv_suite maknae-deputy mint::github
  expect_reject_because "mint/a-minted-grant-unchecked-against-the-set-goes-red" \
    "a_wider_grant_is_revoked_and_refused" cv_mutant crates/maknae-deputy/src/mint/grant.rs \
    '    grant.repository_selection.as_deref() == Some("selected")
        && got == want
        && got_repos == want_repos
' '    let _ = (got, want, got_repos, want_repos);
    grant.repository_selection.as_deref() == Some("selected")
' maknae-deputy mint::github
  expect_accept "catalog/graph-catalog-suite-is-green" "conversation-suite: maknae-graph" \
    cv_suite maknae-graph catalog::tests
  expect_reject_because "catalog/a-credential-attribute-in-the-catalog-goes-red" \
    "the_vocabulary_names_no_fence_attribute" cv_mutant crates/maknae-graph/src/catalog.rs \
    '        attrs.insert(ATTR_OUTPUT.into(), AttrValue::Str(e.output.as_str().into()));
' '        attrs.insert(ATTR_OUTPUT.into(), AttrValue::Str(e.output.as_str().into()));
        attrs.insert("credential".into(), AttrValue::Str("homelab".into()));
' maknae-graph catalog::tests
else
  skipped=$((skipped+25))
fi

# ---- panic-strategy (#544): the panic strategy stays unwind ----------------
pf_fixture() { # <name> — a tracked tree the gate passes: pinned root, one workflow, one script
  local d="$NC_TMP/pf-$1"
  mkdir -p "$d/.github/workflows" "$d/scripts"
  printf '[workspace]\nmembers = []\n\n[profile.dev]\npanic = "unwind"\n\n[profile.release]\npanic = "unwind"\n' > "$d/Cargo.toml"
  printf 'on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: cargo build --release -p a\n' > "$d/.github/workflows/w.yml"
  printf '#!/bin/sh\ncargo build --release -p a\n' > "$d/scripts/build.sh"
  printf '%s' "$d"
}
pf_track() { git -C "$1" init -q && git -C "$1" add -A; }
pf_expect_pass() { # <label> <cmd...>
  local label="$1" out; shift; total=$((total+1))
  if out="$("$@" 2>&1)"; then
    echo "neg-ok: [$label] clean fixture permitted"; pass=$((pass+1))
  else
    echo "NEG-FAIL: [$label] gate rejected a clean fixture: $out"
  fi
}
pf_reject() { # <label> <expected-FAIL-substring> <fixture> — the static gate on a tracked fixture
  pf_track "$3"
  expect_reject_because "panic-strategy/$1" "$2" "$here/panic-strategy.sh" --root "$3"
}

fx_pf="$(pf_fixture clean)"; pf_track "$fx_pf"
pf_expect_pass "panic-strategy/clean" "$here/panic-strategy.sh" --root "$fx_pf"
fx_pf="$(pf_fixture inline-unwind)"
printf "cargo build --release -p a --config 'profile.release.panic=\"unwind\"'\n" >> "$fx_pf/scripts/build.sh"
pf_track "$fx_pf"
pf_expect_pass "panic-strategy/inline-unwind-config" "$here/panic-strategy.sh" --root "$fx_pf"

fx_pf="$(pf_fixture no-dev-pin)"
printf '[workspace]\nmembers = []\n\n[profile.release]\npanic = "unwind"\n' > "$fx_pf/Cargo.toml"
pf_reject no-dev-pin '[profile.dev] must pin panic = "unwind"' "$fx_pf"
fx_pf="$(pf_fixture release-abort)"
sed -i.bak '$s/unwind/abort/' "$fx_pf/Cargo.toml" && rm "$fx_pf/Cargo.toml.bak"
pf_reject release-abort "Cargo.toml: profile.release.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture member-abort)"; mkdir -p "$fx_pf/crates/m"
printf '[package]\nname = "m"\n\n[profile.release]\npanic = "abort"\n' > "$fx_pf/crates/m/Cargo.toml"
pf_reject member-abort "crates/m/Cargo.toml: profile.release.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture nested-config)"; mkdir -p "$fx_pf/x/.cargo"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_pf/x/.cargo/config.toml"
pf_reject nested-config "x/.cargo/config.toml: profile.dev.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture bare-config)"; mkdir -p "$fx_pf/.cargo"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_pf/.cargo/config"
pf_reject bare-config ".cargo/config: profile.dev.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture any-toml)"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_pf/abort.toml"
pf_reject any-toml "abort.toml: profile.dev.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture codegen-flag)"
printf '      - run: RUSTFLAGS="-C panic=abort" cargo build --release -p a\n' >> "$fx_pf/.github/workflows/w.yml"
pf_reject codegen-flag ".github/workflows/w.yml: logical line 7: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture profile-env)"
printf '        env:\n          CARGO_PROFILE_RELEASE_PANIC: abort\n' >> "$fx_pf/.github/workflows/w.yml"
pf_reject profile-env ".github/workflows/w.yml: logical line 8: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture dockerfile)"
printf 'FROM x\nENV RUSTFLAGS="-Cpanic=abort"\n' > "$fx_pf/Dockerfile"
pf_reject dockerfile "Dockerfile: logical line 2: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture continued)"
printf 'RUSTFLAGS="-C \\\n  panic=abort" cargo build --release -p a\n' >> "$fx_pf/scripts/build.sh"
pf_reject continued "scripts/build.sh: logical line 3: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture inline-config)"
printf "cargo build --release -p a --config \"profile.release.panic = 'abort'\"\n" >> "$fx_pf/scripts/build.sh"
pf_reject inline-config "setting profile.release.panic to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture variable)"
printf 'RUSTFLAGS="-C panic=$P" cargo build --release -p a\n' >> "$fx_pf/scripts/build.sh"
pf_reject variable "sets the panic strategy to '\$P'" "$fx_pf"
fx_pf="$(pf_fixture expression)"
printf '        env:\n          CARGO_PROFILE_RELEASE_PANIC: ${{ env.P }}\n' >> "$fx_pf/.github/workflows/w.yml"
pf_reject expression "sets the panic strategy to '\${{'" "$fx_pf"
fx_pf="$(pf_fixture immediate-abort)"
printf 'cargo build --release -p a -Zbuild-std-features=panic_immediate_abort\n' >> "$fx_pf/scripts/build.sh"
pf_reject immediate-abort "names panic_immediate_abort" "$fx_pf"
fx_pf="$(pf_fixture config-path)"
printf 'cargo build --release -p a --config abort.cfg\n' >> "$fx_pf/scripts/build.sh"
pf_reject config-path "passes --config 'abort.cfg'" "$fx_pf"
fx_pf="$(pf_fixture config-path-joined)"
printf 'cargo build --release -p a --config=abort.cfg\n' >> "$fx_pf/scripts/build.sh"
pf_reject config-path-joined "passes --config 'abort.cfg'" "$fx_pf"
fx_pf="$(pf_fixture cargo-home)"
printf '        env:\n          CARGO_HOME: ./x\n' >> "$fx_pf/.github/workflows/w.yml"
pf_reject cargo-home "sets CARGO_HOME" "$fx_pf"
fx_pf="$(pf_fixture unparseable)"
printf '[profile.dev\n' >> "$fx_pf/Cargo.toml"
pf_reject unparseable "Cargo.toml: cannot be read as TOML" "$fx_pf"
fx_pf="$(pf_fixture untracked)"
expect_reject_because "panic-strategy/not-a-git-checkout" "git ls-files failed" \
  env GIT_CEILING_DIRECTORIES="$NC_TMP" "$here/panic-strategy.sh" --root "$fx_pf"
fx_pf="$(pf_fixture no-tracked-toml)"; pf_track "$fx_pf"; git -C "$fx_pf" rm -q --cached Cargo.toml
expect_reject_because "panic-strategy/no-tracked-toml" "no tracked TOML file was read" \
  "$here/panic-strategy.sh" --root "$fx_pf"
fx_pf="$(pf_fixture no-surfaces)"; rm -r "$fx_pf/.github" "$fx_pf/scripts"
pf_reject no-surfaces "no build-surface file was scanned" "$fx_pf"
fx_pf="$(pf_fixture reads-cargo-home)"
printf 'ls "${CARGO_HOME:-$HOME/.cargo}/bin" $CARGO_HOME\n' >> "$fx_pf/scripts/build.sh"
printf '      - run: ls ${{ env.CARGO_HOME }}/registry\n' >> "$fx_pf/.github/workflows/w.yml"
pf_track "$fx_pf"
pf_expect_pass "panic-strategy/reading-cargo-home" "$here/panic-strategy.sh" --root "$fx_pf"
fx_pf="$(pf_fixture quoted-yaml-key)"
printf '        env:\n          "CARGO_PROFILE_RELEASE_PANIC": abort\n' >> "$fx_pf/.github/workflows/w.yml"
pf_reject quoted-yaml-key ".github/workflows/w.yml: logical line 8: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture docker-env-space)"
printf 'FROM x\nENV CARGO_PROFILE_RELEASE_PANIC abort\n' > "$fx_pf/Dockerfile"
pf_reject docker-env-space "Dockerfile: logical line 2: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture make-conditional)"
printf 'export CARGO_PROFILE_RELEASE_PANIC ?= abort\n' > "$fx_pf/Makefile"
pf_reject make-conditional "Makefile: logical line 1: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture docker-cargo-home)"
printf 'FROM x\nENV CARGO_HOME /opt/cargo\n' > "$fx_pf/Dockerfile"
pf_reject docker-cargo-home "Dockerfile: logical line 2: sets CARGO_HOME" "$fx_pf"
fx_pf="$(pf_fixture quoted-config-key)"
printf "cargo build --release -p a --config 'profile.release.\"panic\"=\"abort\"'\n" >> "$fx_pf/scripts/build.sh"
pf_reject quoted-config-key "setting profile.release.panic to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture config-rustflags)"
printf "cargo build --release -p a --config 'build.rustflags=[\"-C\", \"link-arg=-s\"]'\n" >> "$fx_pf/scripts/build.sh"
pf_reject config-rustflags "which sets build.rustflags" "$fx_pf"
fx_pf="$(pf_fixture config-include)"
printf "cargo build --release -p a --config 'include=[\"/tmp/x.toml\"]'\n" >> "$fx_pf/scripts/build.sh"
pf_reject config-include "whose include cargo would load unchecked" "$fx_pf"
fx_pf="$(pf_fixture config-without-cargo)"
printf 'FLAGS=(--config abort.cfg)\n' >> "$fx_pf/scripts/build.sh"
pf_reject config-without-cargo "passes --config 'abort.cfg)'" "$fx_pf"
fx_pf="$(pf_fixture cargo-home-default)"
printf ': "${CARGO_HOME:=/tmp/ch}"\n' >> "$fx_pf/scripts/build.sh"
pf_reject cargo-home-default-assignment "sets CARGO_HOME" "$fx_pf"
fx_pf="$(pf_fixture action)"; mkdir -p "$fx_pf/.github/actions/x"
printf 'runs:\n  using: composite\n  steps:\n    - run: RUSTFLAGS="-C panic=abort" cargo build -p a\n      shell: bash\n' > "$fx_pf/.github/actions/x/action.yml"
pf_reject composite-action ".github/actions/x/action.yml: logical line 4: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture hook)"; mkdir -p "$fx_pf/ci/hooks"
printf '#!/bin/sh\nRUSTFLAGS="-C panic=abort" cargo build -p a\n' > "$fx_pf/ci/hooks/pre-push"
pf_reject hook "ci/hooks/pre-push: logical line 2: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture spec)"; mkdir -p "$fx_pf/packaging/rpm"
printf '%%build\nRUSTFLAGS="-C panic=abort" cargo build -p a\n' > "$fx_pf/packaging/rpm/x.spec"
pf_reject rpm-spec "packaging/rpm/x.spec: logical line 2: sets the panic strategy to 'abort'" "$fx_pf"
fx_pf="$(pf_fixture abort-tests)"
printf 'cargo test -p a -Zpanic-abort-tests\n' >> "$fx_pf/scripts/build.sh"
pf_reject abort-tests "names panic-abort-tests" "$fx_pf"
fx_pf="$(pf_fixture immediate-abort-hyphen)"
printf 'cargo build -p a -Zbuild-std-features=panic-immediate-abort\n' >> "$fx_pf/scripts/build.sh"
pf_reject immediate-abort-hyphen "names immediate-abort" "$fx_pf"
fx_pf="$(pf_fixture upper-config)"; mkdir -p "$fx_pf/.cargo"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_pf/.cargo/config.TOML"
pf_reject upper-case-config ".cargo/config.TOML: profile.dev.panic = 'abort'" "$fx_pf"
fx_pf="$(pf_fixture upper-bare-config)"; mkdir -p "$fx_pf/.CARGO"
printf '[profile.dev]\npanic = "abort"\n' > "$fx_pf/.CARGO/CONFIG"
pf_reject upper-case-bare-config ".CARGO/CONFIG: profile.dev.panic = 'abort'" "$fx_pf"
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [panic-strategy/unreadable-root-manifest] running as root; chmod 000 cannot make the read fail"
  skipped=$((skipped+1))
else
  fx_pf="$(pf_fixture unreadable-manifest)"; pf_track "$fx_pf"
  chmod 000 "$fx_pf/Cargo.toml"
  expect_reject_because "panic-strategy/unreadable-root-manifest" "Cargo.toml: cannot be read as TOML" \
    "$here/panic-strategy.sh" --root "$fx_pf"
  chmod 644 "$fx_pf/Cargo.toml"
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "neg-skip: [panic-strategy/unreadable-surface] running as root; chmod 000 cannot make the read fail"
  skipped=$((skipped+1))
else
  fx_pf="$(pf_fixture unreadable)"; pf_track "$fx_pf"
  chmod 000 "$fx_pf/scripts/build.sh"
  expect_reject_because "panic-strategy/unreadable-surface" "could not read" \
    "$here/panic-strategy.sh" --root "$fx_pf"
  chmod 644 "$fx_pf/scripts/build.sh"
fi
# The release proof on the real tree, rebuilt with the abort strategy: the process
# must die at the boundary, and the gate must say so.
expect_reject_because "panic-strategy/release-proof-under-abort" "died on SIGABRT" \
  bash -c 'ulimit -c 0; exec env CARGO_PROFILE_RELEASE_PANIC=abort CARGO_TARGET_DIR="$1" "$2" --root "$3" --release-proof' _ \
  "$NC_TMP/pf-target" "$here/panic-strategy.sh" "$here/../.."
fi

if nc_part 4; then
# #811: maknae-confine must load nothing at run time.
cs_dir="$(mktemp -d -p "$NC_TMP")"
printf 'maknae-confine v0.0.0\nlibc v0.2.189\nlinux-raw-sys v0.4.15\nmaknae-sys v0.0.0\n' > "$cs_dir/clean"
printf 'maknae-confine v0.0.0\nlibc v0.2.189\nopenssl-sys v0.9.109\n' > "$cs_dir/native"
expect_accept "confine-static/tree-clean" "no native" "$here/confine-static.sh" --tree "$cs_dir/clean"
expect_reject_because "confine-static/tree-native-sys" "openssl-sys" "$here/confine-static.sh" --tree "$cs_dir/native"
if command -v readelf >/dev/null 2>&1; then
  expect_reject_because "confine-static/elf-interpreter" "PT_INTERP" "$here/confine-static.sh" --elf /bin/sh
  mkdir -p "$cs_dir/bin"
  cat > "$cs_dir/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
case "$1" in
  tree) cat "$CS_TREE" ;;
  metadata) exec "$CS_CARGO" "$@" ;;
  auditable)
    [ "$2" = build ] || exit 99
    d="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}/$CONFINE_TARGET/release"
    mkdir -p "$d" && cp "$CS_ELF" "$d/maknae-confine" ;;
  build) echo "the stub refuses a build that embeds no dependency inventory" >&2; exit 98 ;;
  *) exit 99 ;;
esac
CARGO
  chmod 755 "$cs_dir/bin/cargo"
  cs_cargo="$(command -v cargo)"
  expect_reject_because "confine-static/default-checks-the-tree" "openssl-sys" \
    env PATH="$cs_dir/bin:$PATH" CS_CARGO="$cs_cargo" CS_TREE="$cs_dir/native" CS_ELF=/bin/sh \
    CARGO_TARGET_DIR="$cs_dir/target" CONFINE_TARGET=neg-control "$here/confine-static.sh"
  expect_reject_because "confine-static/default-checks-the-binary" "PT_INTERP" \
    env PATH="$cs_dir/bin:$PATH" CS_CARGO="$cs_cargo" CS_TREE="$cs_dir/clean" CS_ELF=/bin/sh \
    CARGO_TARGET_DIR="$cs_dir/target" CONFINE_TARGET=neg-control "$here/confine-static.sh"
  cs_fx="$cs_dir/fx"
  mkdir -p "$cs_fx/src" "$cs_fx/ci/gates" "$cs_fx/target/neg-control/release"
  printf '[package]\nname = "neg-control-fixture"\nversion = "0.0.0"\nedition = "2021"\n' > "$cs_fx/Cargo.toml"
  : > "$cs_fx/src/lib.rs"
  cp "$here/confine-static.sh" "$cs_fx/ci/gates/confine-static.sh"
  python3 -c 'import struct, sys
def elf(path, inventory):
    names = b"\0.shstrtab\0" + (b".dep-v0\0" if inventory else b"")
    body = (b"sentinel-811-inventory" if inventory else b"") + names
    n = 3 if inventory else 2
    shoff = 120 + len(body)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9), 2, 62, 1, 0x400078, 64, shoff, 0, 64, 56, 1, 64, n, 1)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    inv = 22 if inventory else 0
    sh = [bytes(64), struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 120 + inv, len(names), 0, 0, 1, 0)]
    if inventory:
        sh.append(struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, 120, inv, 0, 0, 1, 0))
    open(path, "wb").write(ehdr + phdr + body + b"".join(sh))
elf(sys.argv[1], True)
elf(sys.argv[2], False)' "$cs_fx/target/neg-control/release/maknae-confine" "$cs_dir/static-no-inventory"
  expect_accept "confine-static/stale-static-elf-passes" "loads nothing" \
    "$cs_fx/ci/gates/confine-static.sh" --elf "$cs_fx/target/neg-control/release/maknae-confine"
  expect_reject_because "confine-static/elf-without-an-inventory" "no cargo-auditable dependency inventory" \
    "$here/confine-static.sh" --elf "$cs_dir/static-no-inventory"
  expect_reject_because "confine-static/default-refuses-a-build-without-an-inventory" "no cargo-auditable dependency inventory" \
    env PATH="$cs_dir/bin:$PATH" CS_CARGO="$cs_cargo" CS_TREE="$cs_dir/clean" CS_ELF="$cs_dir/static-no-inventory" \
    CARGO_TARGET_DIR="$cs_dir/target" CONFINE_TARGET=neg-control "$here/confine-static.sh"
  expect_accept "confine-static/default-builds-with-cargo-auditable" "links no native code" \
    env PATH="$cs_dir/bin:$PATH" CS_CARGO="$cs_cargo" CS_TREE="$cs_dir/clean" CS_ELF="$cs_fx/target/neg-control/release/maknae-confine" \
    CARGO_TARGET_DIR="$cs_dir/target" CONFINE_TARGET=neg-control "$here/confine-static.sh"
  expect_reject_because "confine-static/default-follows-cargo-build-target-dir" \
    "$cs_dir/build-dir/neg-control/release/maknae-confine has a PT_INTERP" \
    env -u CARGO_TARGET_DIR PATH="$cs_dir/bin:$PATH" CS_CARGO="$cs_cargo" CS_TREE="$cs_dir/clean" CS_ELF=/bin/sh \
    CARGO_BUILD_TARGET_DIR="$cs_dir/build-dir" CONFINE_TARGET=neg-control "$cs_fx/ci/gates/confine-static.sh"
  cs_so=""
  for f in /lib/x86_64-linux-gnu/libm.so.6 /lib64/libm.so.6 /lib/aarch64-linux-gnu/libm.so.6; do
    [ -f "$f" ] && { cs_so="$f"; break; }
  done
  if [ -n "$cs_so" ]; then
    expect_reject_because "confine-static/elf-needed" "needs a shared library" "$here/confine-static.sh" --elf "$cs_so"
  else
    echo "neg-skip: [confine-static/elf-needed] no libm.so.6 on this host"; skipped=$((skipped+1))
  fi
else
  echo "neg-skip: [confine-static/elf-*] no readelf on this host"; skipped=$((skipped+9))
fi
fi

# The skip count is REPORTED, because `$total` is environment-dependent: probes
# that need `cargo-auditable`, and the root-guarded ones, drop out silently and
# a bare `N/N` then looks identical to a full run. CONTRIBUTING tells readers to
# compare their local number against the full count; this is what makes that
# comparison possible.
nc_scope="${nc_only:+part $nc_only/$NC_PARTS: }"
if [ "${skipped:-0}" -gt 0 ]; then
  echo "negative-control: $nc_scope$pass/$total gates proven to fire (${skipped} skipped in this environment)"
else
  echo "negative-control: $nc_scope$pass/$total gates proven to fire"
fi
[ "$pass" = "$total" ]
