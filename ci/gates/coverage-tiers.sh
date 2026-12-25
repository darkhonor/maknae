#!/usr/bin/env bash
# Risk-tiered coverage gate (ADR-0016, issue #24). Spec authority:
# 2026-08-04-coverage-tiers-design.md (out-of-repo design spec) (v18).
#
# Usage: coverage-tiers.sh [--root <path>] [--readiness-check]
set -euo pipefail
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR GIT_ALTERNATE_OBJECT_DIRECTORIES \
  GIT_LITERAL_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_GLOB_PATHSPECS GIT_ICASE_PATHSPECS GIT_GRAFT_FILE
export GIT_NO_REPLACE_OBJECTS=1

here="$(cd "$(dirname "$0")" && pwd)"

fail_n=0
fail() { printf 'FAIL: %s\n' "$1"; fail_n=$((fail_n + 1)); }

# ---- argv ------------------------------------------------------------------
root=""
readiness_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --root)
      shift
      if [ $# -eq 0 ] || [ -z "${1:-}" ]; then fail "--root needs a path"; exit 1; fi
      root="$1";;
    --readiness-check) readiness_only=1;;
    *) fail "unknown argument: $1"; exit 1;;
  esac
  shift
done

# ---- root resolution --------------------------------------------------------
if [ -z "$root" ]; then
  if ! root="$(env -u GIT_DIR -u GIT_WORK_TREE git rev-parse --show-toplevel 2>/dev/null)"; then
    fail "cannot resolve --root (not in a git repo and no --root given)"; exit 1
  fi
fi

# ---- readiness (presence/version only; verify-then-run) ---------------------
readiness_fail=0
r_fail() { fail "readiness: $1"; readiness_fail=1; }

check_python() {
  if ! command -v python3 >/dev/null 2>&1; then
    r_fail "python3 missing — install python3 >= 3.11"; return
  fi
  if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)' 2>/dev/null; then
    r_fail "python3 < 3.11 (stdlib tomllib needed) — install python3 >= 3.11"
  fi
}

if ! command -v git >/dev/null 2>&1; then
  r_fail "git missing — install git"
fi
if [ ! -f "$root/rust-toolchain.toml" ]; then
  r_fail "no $root/rust-toolchain.toml (pinned toolchain probe) — add a rust-toolchain.toml pinning the channel"
else
  want="$(grep -E '^channel' "$root/rust-toolchain.toml" | sed 's/.*"\(.*\)".*/\1/' || true)"
  if [ -z "$want" ]; then
    r_fail "cannot parse channel from $root/rust-toolchain.toml (an empty want would match ANY toolchain — fail closed)"
    want="__UNPARSEABLE__"
  fi
  active="$(cd "$root" && RUSTUP_AUTO_INSTALL=0 rustup show active-toolchain 2>/dev/null || true)"
  case "$active" in
    "$want"*) :;;
    *) r_fail "active toolchain '$active' != pinned '$want' — rustup toolchain install $want";;
  esac
  if ! (cd "$root" && rustup component list 2>/dev/null | grep -Eq '^llvm-tools.*\(installed\)'); then
    r_fail "llvm-tools component missing — rustup component add llvm-tools"
  fi
fi
if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  r_fail "cargo-llvm-cov missing — cargo install cargo-llvm-cov --locked --version 0.9.1"
fi
if ! command -v cargo >/dev/null 2>&1; then
  r_fail "cargo missing — install rustup/cargo"
fi
check_python
if [ "$readiness_fail" -eq 1 ]; then exit 1; fi
if [ "$readiness_only" -eq 1 ]; then echo "PASS: readiness"; exit 0; fi

toml="$root/coverage-tiers.toml"
if [ ! -f "$toml" ]; then fail "missing contract: $toml"; exit 1; fi

# ---- env_bound lane resolution (spec §5: rustc -vV host triple, mapped) -----
# Runs ONLY when the contract has env_bound users.
has_env_bound=0
if grep -q 'env_bound' "$toml"; then has_env_bound=1; fi
export COVERAGE_LANE_OS=""
if [ "$has_env_bound" -eq 1 ]; then
  if ! command -v rustc >/dev/null 2>&1; then
    fail "env_bound entries present but rustc missing (lane resolution) — install rustup"
  else
    host_line="$(rustc -vV 2>/dev/null | grep '^host:' || true)"
    if [ -z "$host_line" ]; then
      fail "cannot read host triple from rustc -vV (lane resolution)"
    else
      case "$host_line" in
        *-apple-darwin*)            COVERAGE_LANE_OS="macos";;
        *-linux-gnu*|*-linux-musl*) COVERAGE_LANE_OS="linux";;
        *-windows-*)                COVERAGE_LANE_OS="windows";;
        *) fail "unmapped host triple for env_bound lane resolution: ${host_line#host: } (a floor-bearing env_bound file must never become silently never-enforced)";;
      esac
    fi
  fi
  [ "$fail_n" -gt 0 ] && { printf '%d violation(s).\n' "$fail_n"; exit 1; }
fi

# ---- coverage ----------------------------------------------------------------
universe_file="$(mktemp "${TMPDIR:-/tmp}/maknae-covtiers.XXXXXXXX")"
trap 'rm -f -- "$universe_file"' EXIT INT TERM
if ! env -u GIT_DIR -u GIT_WORK_TREE git -C "$root" ls-files '*.rs' >"$universe_file"; then
  fail "git ls-files failed enumerating the universe"; exit 1
fi
if [ ! -s "$universe_file" ]; then fail "empty universe file-list"; exit 1; fi

cov_json="$root/target/coverage.json"
rm -f "$cov_json"
if (cd "$root" && cargo llvm-cov --locked --workspace --all-features --json --output-path target/coverage.json); then
  if ! python3 "$here/coverage_check.py" "$toml" "$cov_json" "$root" <"$universe_file"; then
    fail "coverage tier evaluation failed (see FAIL lines above)"
  fi
else
  fail "coverage run failed"
fi

if [ "$fail_n" -gt 0 ]; then
  printf '%d violation(s).\n' "$fail_n"
  exit 1
fi
echo "PASS: coverage-tiers gate"
