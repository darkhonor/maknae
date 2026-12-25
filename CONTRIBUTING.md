# Contributing to Maknae

Thanks for your interest in contributing to Maknae — a security-hardened personal AI agent platform built around a deny-by-default trust plane. This is the **human contributor guide**: onboarding, the development workflow, and the conventions this repository follows. AI agents and tools working in this repo read [`AGENTS.md`](AGENTS.md) instead (`CLAUDE.md` is a symlink to it) — its **core principles apply to your work too**, so read it once before you start; this file is the human process around them.

Maknae is pre-MVP and its posture is DoD DevSecOps (deny-by-default, fail-closed, RMF/STIG/FIPS-aware). Contributions are held to that bar — the discipline is the point, not an afterthought.

## Code of Conduct

This project follows the [Contributor Covenant 2.1](CODE_OF_CONDUCT.md). By participating you agree to uphold it. Report conduct concerns to `conduct@maknae.io`. There is no place here for harassment or hate in any form.

## Where the guidance lives

- [`AGENTS.md`](AGENTS.md) — the **core principles and conventions** (deny-by-default, nothing self-promotes, fail-closed testing, the access-control vocabulary). They bind human and AI work alike.
- [`design/knowledge-lifecycle-contract.md`](design/knowledge-lifecycle-contract.md) — the governance spec (KLC). Its invariants are acceptance criteria: violating one is a wrong answer even if the code works.
- [`design/adr/`](design/adr/) — architecture decision records. A choice that constrains future work is recorded as an ADR (see the registry and the measured style in `AGENTS.md`).
- [`design/references/`](design/references/) — assessments of comparable platforms we've surveyed.

## Asking for help vs. filing an issue

- **Design or usage questions** — start with the KLC contract and the ADRs; if they don't answer it, file an issue framed as a docs gap.
- **Bug** (something behaves differently from what the spec/ADR says) — file a bug (see below).
- **Security vulnerability** — do **not** open a public issue; see [Reporting a security vulnerability](#reporting-a-security-vulnerability).

## Reporting a bug

A bug report's most useful contents are the ones that let a maintainer *reproduce* it: what you did, what happened, what the spec/ADR led you to expect, and the smallest input that triggers it.

**Reported bugs start with a failing test.** Before a fix, the first deliverable is a test that fails *for the reporter's reason* — then the fix makes that same test pass. Assert at the altitude the reporter is looking at it: a file on disk, an audit line, or a policy verdict can each be correct while the surface is wrong. Confirm you have *seen the test fail* before trusting it, and after fixing, revert the fix once to watch it go red again — an assertion never observed failing is not evidence. Prefer the reporter's real configuration over a convenient stand-in: a stub proves the plumbing and hides everything else; where a stand-in is unavoidable, say so in the test and name what it stands in for. (This is the `reproduce-first` discipline; `AGENTS.md` carries it as a core principle.)

## Reporting a security vulnerability

**Do not file a public issue for a vulnerability.** Use this repository's **private vulnerability reporting** — GitHub → the repo's **Security** tab → **Report a vulnerability** (private Security Advisories) — so the conversation stays private until a fix ships. See [`SECURITY.md`](SECURITY.md) for the full policy, scope, and what counts as high-priority. Given Maknae's threat model — the agent runtime is untrusted by design and the trust plane is the control — a report that a mediated action can escape the reference monitor, that a mandatory constraint can be bypassed, or that a label/authority can be forged is high-priority; include the smallest reproducing case you can.

## Suggesting an enhancement

File an issue with a summary, the use case, and a proposed approach. Call out any STIG / NIST 800-53 or KLC-invariant implications — Maknae's whole value is that security is structural, so an enhancement's effect on the trust plane is first-class context, not a footnote.

## Development setup

### Prerequisites

Maknae is a Rust workspace. The toolchain version is pinned via [`rust-toolchain.toml`](rust-toolchain.toml) and installed automatically by [`rustup`](https://rustup.rs/) on first build (`cargo`, `rustc`, `clippy`, `rustfmt` come with it).

The pre-push gates need a few cargo subcommands and helpers beyond rustup. **Derive the authoritative list from [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and, for the coverage and mutation tools, [`.github/workflows/coverage.yml`](.github/workflows/coverage.yml) and [`.github/workflows/mutation.yml`](.github/workflows/mutation.yml)** — they install exactly what the gates run, so it stays current as the gate evolves. As of this writing that is `cargo-deny` (supply-chain policy, against [`deny.toml`](deny.toml)), `cargo-llvm-cov` + the `llvm-tools` component (coverage), `cargo-mutants` (the mutation gate), `cargo-nextest` (`maknae-io`'s mutation test runner), and `python3` (with PyYAML, which `ci/tests/test_workflows.py` reads the workflows with) / `bash` for the `ci/gates/*` scripts. Install the cargo subcommands with `cargo install <name>` using the versions in CI; for reproducible mutation results use `cargo install cargo-mutants --version 27.1.0 --locked` and `cargo install cargo-nextest --version 0.9.152 --locked` (CI installs the checksum-pinned release binary of the version [`.config/nextest.toml`](.config/nextest.toml) requires, and the mutation gate refuses any other).

On Linux the test suite also needs the **`acl`** package (`setfacl`, `getfacl`): enroll's home-ACL revoke test drives them against a scratch directory and fails without them. CI does not install it; the `ubuntu-latest` runner image ships it.

### Cloning on Windows — turn symlinks on *first*

This repository tracks `CLAUDE.md` as a **symlink** to `AGENTS.md`. Git materializes it as a real link only when `core.symlinks` is on — on Windows that means **Developer Mode is enabled** (Settings → System → For developers) or git ran elevated. Otherwise git writes `CLAUDE.md` as a plain ~9-byte text file containing the string `AGENTS.md`, silently, and any tool that reads `CLAUDE.md` for the project's conventions gets *no guidance at all*.

So enable Developer Mode (or `git config --global core.symlinks true`) **before** cloning, and confirm on a fresh clone:

```bash
readlink CLAUDE.md   # must print: AGENTS.md
```

If it prints nothing and `CLAUDE.md` is a tiny text file, the clone came out wrong — re-clone with symlinks enabled.

### Clone and build

```bash
git clone https://github.com/darkhonor/maknae.git   # or your fork
cd maknae
cargo build --workspace
```

On macOS a debug binary links the FIPS dylib by `@rpath` with no `LC_RPATH`, so run it with `cargo run` (or through `cargo test`), not as `./target/debug/<bin>`; packaged binaries pin the dylib by absolute path.

## The pre-push gate

CI (`.github/workflows/ci.yml`) classifies every PR and main push with `ci/affected.py`. Source changes run the complete `build-and-gate` job. Coverage runs nightly in its own workflow, [`.github/workflows/coverage.yml`](.github/workflows/coverage.yml), and does not block a merge. The opt-in mutation job lives in its own workflow, [`.github/workflows/mutation.yml`](.github/workflows/mutation.yml), the only one that runs when a label is added: a `ci.yml` run on a label would skip the required jobs, and a skipped job reports success under its required name (#408). It runs in-diff over every `[t1].mutants_crates` crate, and runs whole crates (`--mutants-all`) only when `MUTATION_IN_CI=true` asks, while both Darwin jobs run against the whole workspace (#198). Explicitly allowlisted documentation-only changes skip Rust builds, mutation, and Darwin runners. The lightweight job always runs external-authority and isolation-contract lint, including on documentation-only updates. The allowlist covers the existing packaging READMEs and isolation contract, deployment README, and hook README as well as root/design/docs prose; unknown Markdown fixtures and packaging configuration are still build inputs. Unknown inputs or missing history select all; unreadable selection authority fails. **Run the applicable checks locally before you push.** *"CI will run it"* is not a substitute: a CI failure is something you should have caught before pushing, and the gates are cheap warm.

For Rust changes, before committing:

Every dependency-resolving Cargo command below carries `--locked`, exactly as CI runs it: a manifest that drifts from `Cargo.lock` fails here the same way it fails in `build-and-gate`, instead of resolving a different graph and going green locally. **The clippy package set is no longer written down anywhere** — `ci/gates/clippy-all.sh` derives it from `cargo metadata` and CI runs the same script (#74), so a new crate is linted automatically and there is no list to keep in step. **Neither is the macOS cross-check set** — `ci/gates/darwin-cross-check.sh` checks every member for `aarch64-apple-darwin` one at a time and lets cargo say which ones this host cannot build (a build-script failure inside `aws-lc-sys`/`aws-lc-fips-sys`/`ring`, and only that), naming them on every run (#198). It replaced `DARWIN_CRATES`, a hand-written seven; seventeen check clean from Linux. *(That count is a #198-era measurement and is stale — re-measured 2026-09-19 (#320): 22 members, 16 cross-checked, 6 SDK-blocked. It is left as written because the gate derives the set from cargo on every run and no list is kept in step, which is the point the sentence is making; the same historical figure appears in `.github/workflows/ci.yml` and the two gate scripts.)* It does not *derive* the set from metadata — two reviewers showed such a derivation silently excludes members (build-deps compile for the host; a dependency's dev-deps are not inherited; a sibling can enable a feature) — so cargo, not a model of cargo, decides. The gate refuses to run without the darwin target installed and tells you the command — it never skips. `darwin-native` in CI tests the **whole** workspace on `macos-26`, SDK crates included; standard hosted runners are free on public repositories. Both `clippy-all.sh` and `darwin-cross-check.sh` attest the *pinned* compiler, and treat the checked tree's `.cargo/config.toml`, its manifests and your environment as untrusted inputs: they **refuse to run** when `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, their `CARGO_BUILD_*` spellings, `RUSTC_BOOTSTRAP` or cargo's channel override (`__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS`) is set — unset it and re-run — and beyond those names they run every cargo call **hermetically**: under `env -i` with a short allowlist — `PATH`, `HOME`, `CARGO_HOME`, `RUSTUP_HOME` are the *trusted roots*: they define which machine is attesting, and a gate cannot bootstrap trust from nothing — (so any other variable — `RUSTFLAGS`, `CARGO`, `CARGO_BUILD_*`, `CARGO_PROFILE_*`, the terminal settings — is simply absent), from a cwd *outside* the tree with `--manifest-path` (so the tree's `.cargo/config.toml` — `[alias]`, `[env]`, `[build]`, `[term]`, `[profile]`, `[unstable]` — is never read; the darwin gate's built-in subcommands are alias-immune regardless), and into a gate-owned target dir wiped before every pass (one run per checkout at a time — the gate holds a lock and names a stale one). What the mechanisms cannot reach — the root manifest's `[profile]` — is pinned by name for every resolved package; what nothing here closes (a build script's arbitrary host code, `$CARGO_HOME/config.toml`, `[patch]`/`[source]`, `[lints]`) is named in the header of `ci/gates/darwin-cross-check.sh`. Each mechanism has a probe that was observed red with it removed.

```bash
cargo fmt --all --check
bash ci/gates/clippy-all.sh          # every workspace crate + every declared feature
dcc_log="$(mktemp)"
bash -o pipefail -c 'bash ci/gates/darwin-cross-check.sh 2>&1 | tee "$1"' _ "$dcc_log"  # cross-check every member for aarch64-apple-darwin; names what this host cannot build (needs: rustup target add aarch64-apple-darwin)
python3 ci/gates/darwin-cross-oracle.py . "$dcc_log"  # its counts match an independent metadata walk, as the darwin-cross job checks
cargo test --locked --workspace
```

### The Linux lane — required for `cfg(target_os = …)` changes

**Clippy on your dev OS cannot validate a different OS's `-D warnings` gate.** That is not a gap in diligence; it is structural. [#72](https://github.com/darkhonor/maknae/issues/72) failed CI on a Linux-only `dead_code`, and [#275](https://github.com/darkhonor/maknae/issues/275) shipped a `#[cfg(target_os = "macos")]` helper that landed between the attribute and the function it guarded — macOS built clean, Linux failed to compile.

```bash
bash ci/gates/clippy-all.sh --linux  # same script, inside the pinned rust:<channel> container
```

**This needs bash ≥ 4, so on macOS install one** (`brew install bash`) — the system `/bin/bash` is 3.2 and the gate refuses to run under it. That refusal is deliberate and it is recent: under 3.2 the `--linux` path printed a success line and exited **0 having started no container**, because an empty array expansion is fatal under `set -u` before bash 4.4 and 3.2 lets an `EXIT` trap overwrite the shell's status. The PR checklist asks you to attest this lane ran and passed, so a silent green here is a false attestation.

Requirements and limits, so the lane is not trusted for more than it does:

- Needs a reachable **podman or docker**. Without one it prints a **SKIP naming itself a lane gap, not a pass**; set `MAKNAE_REQUIRE_LINUX_CLIPPY=1` to make that a hard failure.
- Needs **outbound network on a cold container** — rustup installs the `rust-toolchain.toml` components (the official image ships neither clippy nor rustfmt), and `cmake`/`go` are installed for `aws-lc-fips-sys`. Warm runs reuse named volumes for `CARGO_HOME`, `RUSTUP_HOME` and the target dir. *(Corrected 2026-09-11: `RUSTUP_HOME` was not among them, so the components were re-downloaded on **every** run, not only a cold one.)*
- **Architecture matters.** On an Apple-Silicon host the container is `linux/arm64`; CI is `linux/amd64`. `nlink_t` is `u64` on x86_64-linux and `u32` on aarch64-linux (locked libc 0.2.189) — so this lane is **not** equivalent to CI for cast-family lints. *(Corrected 2026-09-11: this cited `crates/maknae-io/src/syscall.rs:27-38` as recording the split. It does not — that block is `mode_bits`/`mode_t`, which is `u32` on all Linux and therefore arch-invariant. `nlink_count` at `:41-47` is the arch-dependent one, and its doc records only the Linux-vs-darwin difference, not the Linux-arch split.)* `MAKNAE_LINUX_CLIPPY_PLATFORM=linux/amd64` runs it under emulation.
- **A native x86_64 Linux host is stronger evidence** than the container, because it is CI's actual architecture. Run `bash ci/gates/clippy-all.sh` there directly.
- The repo is mounted **read-only** and, under podman, with the **shared** SELinux relabel `:ro,z` — never `:ro,Z`. `Z` applies a container-*private* label (an MCS category pair) recursively to your checkout, which on an SELinux-enforcing host locks other containers, and potentially host services, out of your own working tree. Be aware that `z` still relabels: measured on Rocky 9 after a run, the checkout is `system_u:object_r:container_file_t:s0` — the shared container type, **no** MCS categories. That is the intended outcome and it is reversible with `restorecon -R`, but it is a change to your tree, not a no-op.
- To run it as part of your push rather than by hand: `MAKNAE_PRE_PUSH_LINUX_CLIPPY=1 git push`. That sets `MAKNAE_REQUIRE_LINUX_CLIPPY=1`, so an unreachable engine fails the push instead of printing `SKIP`.

For documentation-only changes, run these checks without compiling Rust:

```bash
bash ci/gates/external-authority-lint.sh
bash ci/gates/isolation-contract-lint.sh
```

For source changes, run the applicable heavier gates before pushing (derive the current, authoritative set from `ci.yml`, and the mutation gate from `mutation.yml`):

```bash
cargo deny --locked check
ci/gates/p1-manifest-lint.sh
ci/gates/unsafe-confinement.sh
ci/gates/panic-strategy.sh                          # and --release-proof (#544)
ci/gates/p2-invert-tree.sh
ci/gates/p2-artifact-witness.sh
ci/gates/build-invocation-lint.sh
ci/gates/isolation-contract-lint.sh
ci/gates/negative-control.sh                        # or one part: --part N/4; CI runs the four in parallel
bash ci/gates/coverage-tiers.sh --root .            # risk-tiered coverage (ADR-0016); reported nightly, not a merge check
```

Enable the local hook with `git config core.hooksPath ci/hooks`. It reads the incoming pre-push ref updates (remote old SHA to local new SHA), so it works with any remote name and checks merge pushes correctly. It runs the workspace tests for source changes. Mutations are opt-in with `MAKNAE_PRE_PUSH_MUTANTS=1 git push`; a push of a ref other than the current checkout is refused because local gates cannot attest to that ref's contents.

CI also caches the cargo-deny, cargo-auditable, rust-audit-info, and cargo-llvm-cov executables using exact version pins from the shared tool release baseline (#640), keyed by OS, architecture, and Rust toolchain. Each tool version has one owner: `ci.yml`'s top-level `env` for the first three, `coverage.yml`'s for cargo-llvm-cov, `CARGO_MUTANTS_VERSION` on `mutation.yml`'s mutation job, and `.config/nextest.toml` for cargo-nextest. Update a version at its owner, which also invalidates its cache, and then every copy: `ci/tests/test_tool_pins.py` fails while a copy in any tracked file disagrees with its owner: a workflow or composite-action `env` entry, an assignment of one of those names (`KEY=value`, or a Dockerfile `ENV KEY value`), or the version in a cargo install command for one of these tools. An install of one of these tools must carry a version the test can read; outside a workflow it may name the owner's variable only where the same file assigns it, and in a workflow only in a step whose environment sets it. A tool's cache key must name its own owner variable (#641). An exact cache miss compiles the pinned tool with `--locked`; the LLVM component is installed independently of cache hits. Coverage and mutation results are always regenerated. The #235 merge run spent 191 seconds installing the three build-gate tools and 70 seconds on coverage tooling, so a warm cache can avoid most of that 261-second cost, less cache transfer overhead. Cold runs still pay the installation cost; hosted savings must be confirmed from subsequent warm runs.

Inspect the same selection before running expensive work (Python 3.11 or newer):

```bash
python3 ci/affected.py --event pull_request --base=main --head=HEAD
# Use actual endpoint SHAs and --event push to inspect a merge/push update.
# Mutation evidence is in-diff, through the hook, over every [t1].mutants_crates crate:
MAKNAE_PRE_PUSH_MUTANTS=1 git push
```

Mutation testing is in-diff by default and always: `coverage-tiers.sh --mutants <pkg>...` needs `--in-diff <rev>`, and without one it FAILs, naming `--in-diff <rev>` and `--mutants-all`; it never guesses a base. A mutation run is passed every `[t1].mutants_crates` crate, mutates only the diff, and the gate decides which crates run. Whole crates run only on an explicit `--mutants-all` (locally) or `MUTATION_IN_CI=true` (in CI, where it passes `--mutants-all`); neither is a default or a remedy for a refusal, and mutation runs are never hand-sharded. The package selection above decides whether a change needs the Rust gates and, under `MUTATION_IN_CI=true`, whether the mutation job runs. All dependency kinds, including target-specific dev/build dependencies, participate in reverse closure. Manifest, lockfile, toolchain, CI/gate, mutation configuration, unknown path, and uncertain dependency changes widen the package selection to all packages. Empty diffs also widen rather than claiming assurance over nothing. Coverage is always a complete report, run nightly: the per-file floors and cohort ratchet cannot safely consume partial reports.

In-diff mode (`--mutants <pkg>... --in-diff <rev>`) diffs `HEAD` against the merge base with `<rev>` and decides each package from the mutants cargo-mutants lists for it. A package with no mutant on a changed line prints `SKIP: <pkg>: no mutant on a changed line` and runs nothing. A package with one runs `cargo mutants --in-diff` over the diff, with zero missed and TIMEOUT = investigate as ever. If a mutant sits on a changed line but cargo-mutants' own in-diff list omits it, the gate FAILs: a green run that mutated nothing is the failure it exists to stop. An empty diff never reaches the mutating run. The diff is limited to `*.rs` files. A deletion counts as a change: every removed run marks the new-side line before it, and a pure deletion also marks the line after (unless it ends a hunk at end of file). The check is per mutant: every whole-package mutant whose span overlaps a changed line must appear by name in the in-diff list, or the run FAILs. The gate pins the diff (`GIT_DIFF_OPTS` and git's pathspec and repository variables cleared, replacement objects disabled, `--unified=3`, `--text` so a `diff` attribute cannot turn a `.rs` file binary, explicit prefixes, no external diff or textconv), so your git config cannot change it. The files the diff names must equal `git diff --name-only` for the same range, a binary diff FAILs, and a crate whose Rust files the diff changes FAILs when `--mutants` omits it, always. The gate also refuses a bad rev, no merge base, a dirty or untracked tree, or a `--root` that is not the git toplevel; `--root .` is made absolute first. It refuses history that can be substituted (grafts, a shallow repository, any ref under `refs/replace/`) before anything else, and so do `ci/affected.py` whenever it computes a merge base and the pre-push hook before its first selection when `MAKNAE_PRE_PUSH_MUTANTS=1`; CI fetches full history, so this never trips there. `ci/gates/tests/mutation-diff/conformance.py` pins the parser against the real cargo-mutants that `CARGO_MUTANTS_VERSION` names. Hosted CI does not run it, because CI runs mutation tooling only on opt-in, so run it locally whenever you change `ci/gates/mutation-diff.py` or the cargo-mutants pin.

Both listings and every run mutate a snapshot of `HEAD`, never your working tree. The gate writes `HEAD`'s tree from the object store into its scratch directory (raw blobs, so no git attribute or filter applies) and runs cargo-mutants there, with `--output` still under `target/mutants-<crate>`; cargo reads `HEAD`'s `Cargo.lock`, `.cargo/` and toolchain file. An `--assume-unchanged` or `--skip-worktree` entry, or an untracked or ignored file, cannot change what is listed or mutated. The dirty-tree check still fails early with a readable message, and `coverage-tiers.toml` and the gate's own files must equal `HEAD`'s.

An in-diff run mutates the mutants on the changed `.rs` lines and nothing else (maintainer rulings, 2026-11-05 and 2026-11-10). Scope files, crate and workspace manifests, build scripts and their helpers, `include_str!`/`include_bytes!` targets (direct, indirect or aliased), compiled files cargo-mutants does not walk, and walked sources without `.rs` get no mutation in a PR run; tests and goldens cover data-only behaviour. Whole crates run only on an explicit request: `--mutants-all`, or `MUTATION_IN_CI=true` in CI. When `--mutants` names every `[t1].mutants_crates` crate, as CI and the hook always do, nothing can be unselected and the gate builds nothing to find owners. On a narrower run, to find unselected crates that own changed `.rs` files, the gate runs `cargo check --package <c> --lib --bins --tests` with the crate's `mutants_features` on the snapshot, under a profile inheriting `test`, and reads the dep-info (`.d`) of its non-test library and binary units. A crate owns a changed `.rs` file that its production dep-info lists and that lies under its own directory; a file another crate only embeds is owned by no one. A failed check or a dep-info entry that does not resolve to a file FAILs.

In-diff mode refuses a tracked path containing a newline or another control character (printed in escaped form; dep-info cannot name it), a symlink whose target is absolute or leaves the repository, a symlink inside, resolving into or aliasing a mutation crate (compared by device and inode, so a case-only alias on APFS counts), a build script outside the repository, a case variant of a config path (`.CARGO/mutants.toml`, `Cargo.TOML`: rename it), a symlink at a config input, both checked before anything reads one and also run on their own by `coverage-tiers.sh --root . --in-diff-preflight`, which the opted-in hook and CI call before reading config (`.cargo` or anything under it, any `Cargo.toml`, `coverage-tiers.toml`, `rust-toolchain(.toml)`), and a `.cargo/mutants.toml` that does not parse or sets any key other than `exclude_globs` and `exclude_re` (`all_features`, `features` and the like change what cargo-mutants builds, which the in-diff checks do not model); fix the input to clear one of those: rename the file, remove the symlink, move the build script into its crate, or remove the key from `.cargo/mutants.toml`. It also refuses a `[lib]`, `[[bin]]` or `[[test]]` `path` in a mutation crate that does not end in `.rs`, and a tracked path in a mutation crate that ends in a case variant of `.rs` (`foo.RS`), naming the file and asking you to rename it to `.rs`, because the `*.rs` diff cannot map it; `#[path]` is refused everywhere by the unsafe-confinement gate. A mutation crate's targets must live inside its directory: a `[lib]` or `[[bin]]` `path` that resolves outside it is refused, naming the target and the path. A crate whose whole listing names a file that is not a byte-exact tracked path at `HEAD` (a case-variant stem such as `src/Foo.rs` for `mod foo` on APFS, or a differently normalised Unicode name) FAILs before its in-diff listing is judged. `CLAUDE.md -> AGENTS.md` passes. **The cost:** no build at all for CI's and the hook's full selection; a per-crate `cargo check` of each mutation crate only for a narrower `--mutants` run when a `.rs` file changes; no include-site scan of the workspace and no whole-crate run. Mutation is opt-in, so you pay it only when you ask for a run.

Five residuals are named. A change with no changed `.rs` line gets no mutation. A test-only change (an inline or out-of-line `#[cfg(test)]` module, an integration test, a bench or an example) touches no production input, so every package SKIPs; the T1 95% and T2 90% production-region floors, the cohort ratchet and TDD are its control. A change inside a crate outside `mutants_crates` selects nothing, though a mutation crate may depend on it; the full test suite still runs on it. A dependency or lockfile change (`Cargo.lock`, a manifest edit) with no `.rs` change SKIPs every package, while the full test suite still runs on it. A PR that adds its own changed file to `.cargo/mutants.toml` `exclude_globs` SKIPs those mutants; a human reviews that edit.

CI pins cargo-mutants (`CARGO_MUTANTS_VERSION` in `mutation.yml`) and caches only its executable by OS, architecture, toolchain and version; mutation results are freshly measured each run. Native macOS mutation debugging remains local; CI adds no hosted macOS mutation job. The mutation job's ceiling is 45 minutes, and per-mutant timeouts are unchanged. Native syscall mutation runs and individual flag-removal experiments belong on the development hosts before pushing, so repeated debugging does not consume hosted minutes.

Commands:

```bash
MAKNAE_PRE_PUSH_MUTANTS=1 git push                                             # the default: in-diff, every mutation crate
MAKNAE_PRE_PUSH_MUTANTS=1 MAKNAE_PRE_PUSH_MUTANTS_BASE=origin/main git push   # new branch with no remote HEAD
bash ci/gates/coverage-tiers.sh --root . --mutants maknae-io maknae-config --in-diff origin/main   # by hand, still in-diff
bash ci/gates/coverage-tiers.sh --root . --mutants-all                         # explicit whole-crate run only
```

The hook diffs an existing ref against its remote oid and a new ref against `<remote>/HEAD`; `MAKNAE_PRE_PUSH_MUTANTS_BASE=<rev>` overrides the base for every ref in the push. For every pushed ref with a base, documentation-only or not, it passes every mutation crate to the gate, which decides which run. On a PR, the `run-mutants` label runs the same in-diff mode in CI against the merge commit's first parent (`HEAD^1`), also over every mutation crate, and runs even when `affected.py` selects no mutation package. Whole crates run only on an explicit request: the repository variable `MUTATION_IN_CI=true` makes CI pass `--mutants-all`, and `--mutants-all` does the same locally. Neither is a default, and neither is the remedy for an in-diff refusal.

Two gates deserve a note:

- **`negative-control.sh`** exists to prove a passing gate actually *fails when it should*. A green run that was never observed failing proves nothing — respect it, and never weaken it to make a run go green.
  **It is also the closest thing to a check that the gates work on YOUR machine.** CI runs the **gate scripts** on Linux only (there is a `macos-26` job, but it runs `cargo test`, not a single `ci/gates/*.sh` — that gap is [#200](https://github.com/darkhonor/maknae/issues/200)). The gates *intend* to run on BSD userland (macOS) too: the external utilities they call (`sed`, `grep`, `awk`) are held to the **common BSD/GNU subset**, which is not the same as literal POSIX — `grep -r`, `grep -o` and `\b` in an ERE are extensions both userlands happen to share, and the gates use them freely. The shell is not POSIX either; `coverage-tiers.sh` deliberately requires bash ≥ 4.

  **Nothing enforces the intent**, so `negative-control.sh`'s own count is the signal — but only where a probe covers the affected control. A dialect difference is invisible wherever it isn't probed, which is exactly how #217 survived: the count dropped to 87/89 only because two fixtures happened to exercise the *consequence*, and the remediation had to add a probe for the cause. So: if your local run reports fewer than the full count while CI is green, treat it as a portability defect in a gate **until you have ruled out an environment gap** — several probes shell out to `cargo` (a host with no rustup default produces a sub-total count) and **four are skipped under `root`**, which can read a `chmod 000` file and so cannot make the tool fail; when the `aarch64-apple-darwin` target is not installed the `darwin-cross-check/` probes that run the real check are skipped and the skip line says how many (a number self-checked against the block on every host that *does* run it) — `rustup target add aarch64-apple-darwin` restores them. The summary line reports how many were skipped. Investigate rather than trusting CI; and a *full* count is not proof of portability, only the absence of a covered failure.

  The worked example is [#217](https://github.com/darkhonor/maknae/issues/217): a `sed` label loop written `":a; s/…//; ta"` is GNU-only (POSIX reads the whole line as one label), so BSD `sed` ran no substitution and **still exited 0**, which `set -euo pipefail` cannot see. It was not quiet about it — it printed `unused label` once per row, 31 times a run — but the diagnostics went to stderr, which no harness and no reader was looking at, so a fail-closed check stopped checking on every Mac and the gate stayed green. Hence: prefer `-e ':a' -e '…' -e 'ta'`, keep `sed -i.bak`'s suffix, **never let a check's correctness depend on a human noticing stderr**, and give any check that rests on a tool's output a post-condition that fails loudly when the tool does nothing. *(Corrected 2026-09-04, [#219](https://github.com/darkhonor/maknae/issues/219): this said two gates did not hold the rule yet and named #219 as open. They hold it now, and the sweep found two more. `build-invocation-lint.sh` and `external-authority-lint.sh` read every scanner's exit status and no longer discard its stderr; `p1-manifest-lint.sh` reads `cargo metadata`'s status and no longer swallows its stderr — it used to die on a Python traceback with no `FAIL` line at all; `isolation-contract-lint.sh` has no scanner but had the same zero-input hole. A reshaped table and a `members = []` workspace each reported `ok` having examined nothing. All four now refuse a scan that examined nothing and report the count they did examine, and `negative-control` cross-checks each reported count against a set derived by a **different** mechanism — `git ls-files` against a gate that walks with `find`, `awk` over the contract against a gate that reads it line by line. That catches a shrink, an addition that goes unscanned, and a prune or filter that quietly changes what the gate walks; a baked number would catch none of the last two and would churn on ordinary work. The sharper statement of the rule: **a present file is not a scanned file**. The distinction that decides which gates need it: a gate that DISCOVERS its input set needs a floor — including when the discovery is `cargo metadata` rather than `find`, which is how `p1-manifest-lint` was mis-classified as safe on the first pass — while one handed a code constant has no zero-input case.)*
- **`coverage-tiers.sh`** is the **fail-closed** coverage contract ([ADR-0016](design/adr/ADR-0016-risk-tiered-test-coverage.md), [`coverage-tiers.toml`](coverage-tiers.toml)): every tracked `.rs` file resolves to exactly one tier, and unclassified / stale / (non-T3) uncovered code fails the nightly `coverage` run. It does not block a merge. Write a test because it proves correctness or security, never to reach a percentage. If you add a source file, classify it.

## Testing discipline

- **TDD** — write the failing test first, then the implementation. Because much of the code is AI-implemented, the suite doubles as **mutation-proofing** (`cargo-mutants` runs in CI): prove each assertion can go red.
- **Test the real decision path**, not a mock — a genuine policy verdict with a uniquely-named fixture, not a stubbed authorizer. A stand-in proves the plumbing and hides everything else.
- **Reproduce-first for bugs** — see [Reporting a bug](#reporting-a-bug).

## Commit conventions

This repo uses [Conventional Commits](https://www.conventionalcommits.org/). The type (and optional scope) feeds `git log` scanning and future changelog tooling. Real examples from this repo:

```
fix(selinux): el9 socket bind — grant maknaed_t var_run_t dir/sock_file ops
docs(adr): add ADR-0020 access-control model & vocabulary
fix(apparmor): maknaed crashes on fresh AppArmor install
docs(readme): agent-guidance labeling + name all four surveys
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`. Reference issues with `Refs #NN` / `Closes #NN`.

**AI-assisted commits carry a co-author trailer** for provenance, naming the actual model used:

```
Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
```

## Pull requests

`main` is protected: every change lands through a pull request that a maintainer reviews.

1. **Branch from `main`** — `git checkout -b <type>/<short-name>` (e.g. `fix/enroll-rotate`). Do not commit to `main` directly.
2. **Make the change with tests**, run the pre-push gate locally, and keep commits Conventional-Commit-formatted.
3. **Open the PR** and reference related issues in the description. Say what changed and why; note any trust-plane, protocol, or ADR impact.
4. **Wait for review.** `hobibot` reviews PRs; address every finding — fix it, or say why not. A green CI check is not the review; read the review comments before expecting a merge.
5. **The project owner merges.** Merging (like tag pushes and any direct write to `main`) is an operator-driven action, not delegated — do not merge your own PR.

## Licensing of contributions

Maknae is licensed under the [Apache License, Version 2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms, inbound equals outbound, including the patent license in section 3 of the Apache License. There is no contributor license agreement to sign.

Every commit must carry a [Developer Certificate of Origin](https://developercertificate.org/) sign-off, which is your statement that you have the right to submit the work under this license:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it. A commit without a sign-off is not merged. The DCO is the same mechanism the Linux kernel uses; it records provenance without transferring copyright.

## Decisions become ADRs

A choice that constrains future work — an interface, a security property, a vocabulary — is recorded as an ADR under [`design/adr/`](design/adr/), allocated in the registry, and written in the measured, self-correcting style described in `AGENTS.md` (state the decision, the failure that motivated it, and date any later correction). External ADRs (from other projects) are provenance, never authority — if a decision matters here, we make it here.

## Code style

- **The style baseline**, for anything the points below don't cover:
  - [Google's Rust style guide](https://google.github.io/styleguide/rustguide.html);
  - the [Rust Style Guide](https://doc.rust-lang.org/nightly/style-guide/);
  - the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/).

  The precedence order, and the deliberate exceptions (poisoned-lock recovery, the panic boundaries, exhaustive security enums), are in `AGENTS.md`. Where the guides and the points below disagree, the points below win.
- **`cargo fmt`** — strict; the CI gate rejects unformatted code.
- **`cargo clippy --all-targets -- -D warnings`** — clippy lints are errors. If you must silence one, do it inline with `#[allow(...)]` and a comment saying why.
- **Small, focused files** — if a file grows past a couple hundred lines, that's usually a signal to split by responsibility.
- **Doc comments on public items**, and reference the STIG ID or NIST control inline where code implements a specific control — the code is its own evidence.

## What not to do

- **No specs or plans in the repo** — development-process artifacts live outside it (see the rule in `AGENTS.md`); ask the operator for the location if you don't have one.
- **Nothing self-promotes** — no content, skill, or config gains authority without transiting the promotion pipeline.
- **No permissive or bypass modes** — deny-by-default applies to designs too; absence of an explicit permission is a denial.

### Filesystem mutation checks across credentials

Issue #158 includes an opt-in test using two existing non-root development accounts. Build `cargo test -p maknae-io --test subject_mutations --no-run`, then run the emitted test binary as root with `MAKNAE_TEST_SUBJECT` and `MAKNAE_TEST_SERVICE` set, selecting `--ignored --exact distinct_credentials_preserve_os_authority --nocapture`. On a packaged host these are an ordinary login account and the `_maknae` service account. The test creates and removes only its unique temporary fixture; child processes run via `sudo -u` with each account's actual groups. The ownership tests also run as root on the Linux test hosts: `sudo cargo test -p maknae-config --features hermetic-test-seam` and `sudo cargo test -p maknae-kernel run::boot_gate_tests`.

It transfers real descriptors between the subject and service, checks that the delegated no-access descriptor confers no write on the service and that the subject's own re-open replaces the file, and verifies that the directory descriptor confers no namespace permission on the service. The subject then creates, deletes, and makes a directory in a write/search-only project directory. This developmental test is excluded from ordinary CI account provisioning; run it on both approved Rocky hosts before pushing changes to this boundary. The ordinary composed-policy, audit, report, and filesystem suites remain in CI.

### Launch helper live tests

The launch helper's Podman target is exercised end to end by ignored tests in `bins/maknae-launch/tests/` (`live_podman.rs`, `podman_live.rs`, `runtime_live.rs`). They run only on a Linux host with rootless Podman `5.4.0` or later, `crun`, `runc` (for the `runc` run), `catatonit`, `cosign` 2.5 or later at `/usr/bin/cosign`, passwordless `sudo` for `nsenter` (`a_system_oci_hook_never_runs` plants a hook in `/usr/share/containers/oci/hooks.d` and removes it), and access to `quay.io`, Docker Hub and `registry.access.redhat.com`. The Red Hat and Rocky GPG keys they verify with are fixtures in `tests/fixtures/`. On an SELinux host they label their own test directories `container_file_t` with `chcon`; on a host without SELinux they label nothing. The helper itself never relabels. The cases that run the relay (`live_podman`'s proxied case and `relay_live.rs`) label their runtime directory `user_tmp_t` instead, which pasta can search, and the tool container (`container_t` on the rig) must then open the ruleset placed there; the suite loads the rig-only module `tests/fixtures/maknae_live_rig.cil`, which allows exactly that `open`, with `sudo -n semodule -i` when it is not loaded. The packaged policy never grants it. Remove it with `sudo semodule -r maknae_live_rig` when you are done with the host.

The rig reads two variables:

- `MAKNAE_LIVE_RUNTIME`: the OCI runtime under test, `crun` (the default, `/usr/bin/crun`) or `runc` (the first of `/usr/bin/runc` and `/usr/sbin/runc`). Podman's helper-binaries directory is whichever of `/usr/libexec/podman` and `/usr/lib/podman` holds `netavark`. The fixture registry always runs under `crun`.
- `MAKNAE_LIVE_SCRATCH`: where every test directory is made, `$XDG_RUNTIME_DIR/maknae-live` by default. Nothing is made under `/tmp`.

Fixture images (the tool image `quay.io/curl/curl:8.24.0`, the `alpine` build base, `alpine/git` and the `registry` server) are pulled once per digest into `~/.local/share/containers/maknae-live/store` and kept. Podman labels the store's layers as container content when it creates them there, but the policy's own file contexts cover only `~/.local/share/containers/storage`, so a `restorecon` puts the layers back to `data_home_t`, from which no container can run. On an SELinux host, map the store onto that path once, as root: `semanage fcontext -a -e ~<account>/.local/share/containers/storage ~<account>/.local/share/containers/maknae-live/store`, then `restorecon -R` the store. On an enforcing host each suite checks the label after it pulls an image into the store, and names this command when the label is wrong. Remove `~/.local/share/containers/maknae-live` with `podman unshare rm -rf` when you are done with the host, and remove an older run's `~/.cache/maknae-live` the same way: the suite no longer uses it.

Each test binary keeps one shared fixture directory, `fixture-*` in the scratch directory, with its registry running; a watcher process removes both once the binary exits. Everything else a case makes, its pause processes and the hostile configuration included, is removed when the case ends, whether it passes or panics, so the scratch directory is empty after a run.

Run them as an unprivileged test account in a transient unit with `Delegate=yes`, because the helper divides its unit's cgroup and needs the `cpu`, `memory` and `pids` controllers. A user unit (`systemd-run --user --collect -p Delegate=yes`) gets them only where `user@.service` delegates `cpu`, as the `maknae-launch` package's `user-delegate.conf` does; el9's default user manager delegates only `memory` and `pids`, and the suite then stops naming what its cgroup lacks. Otherwise use a system unit, which gets no `XDG_RUNTIME_DIR` of its own, so pass it, and start the test binary through `/usr/bin/sh -c`, because on an SELinux host systemd refuses to execute it directly from a home directory: `sudo systemd-run --wait --pipe --collect -p Delegate=yes -p User=<account> -E XDG_RUNTIME_DIR=/run/user/<uid> /usr/bin/sh -c '<test binary> …'`. `/run/user/<uid>` exists only while the account is logged in or lingering (`loginctl enable-linger <account>`). Send `--pipe` output to a pipe, not to a file in a home directory, which systemd cannot write. In either kind of unit, pass `--ignored --test-threads=1 --nocapture`, once for each runtime:

```bash
cargo test -p maknae-launch --features test-support --test live_podman --test podman_live --test runtime_live -- --ignored --test-threads=1 --nocapture
MAKNAE_LIVE_RUNTIME=runc cargo test -p maknae-launch --features test-support --test live_podman --test podman_live --test runtime_live -- --ignored --test-threads=1 --nocapture
```

`--nocapture` is required: the sentinel case reads the helper's standard error from the process's own file descriptor, which libtest's capture would hide, and it fails by design without the flag. `the_subjects_container_config_changes_nothing` also needs `HOME`, `XDG_CONFIG_HOME` and `DOCKER_CONFIG` set to paths under the scratch directory that do not exist yet, and `CONTAINER_HOST` set to any value; it plants hostile configuration there, removes it when it ends, and panics with the variable names when they are missing. Since `HOME` moves, set `CARGO_HOME` and `RUSTUP_HOME` too, or run the built test binaries directly.

`relay_live.rs` runs the relay and the pulls against the real kernel and proxy: a real `tool.invoke` to `maknaed` mints the signed launch and both identities, and `maknae-proxy` carries every connection. The relay runs from this tree's build of `maknae-launch`. Besides the prerequisites above, the host needs:

- the branch's package installed (`maknaed`, `maknae-proxy`, the `_maknae-proxy` account) and enrolled (`sudo maknae enroll ...`), with `maknaed` and `maknae-proxy` running, `proxy.address` and `proxy.yaml`'s `listen` both `127.0.0.1:9797`, and the test account logged in (`maknae login`; `maknae ping` answers);
- the test's catalog installed: `TOOLS_YAML` as `/etc/maknae/tools.yaml` (`root:_maknae 0640`), `GRAMMAR_YAML` as `/etc/maknae/grammars/sh.yaml`, `LAUNCH_YAML` as `/etc/maknae-launch/launch.yaml` (`root:root 0644`), each with `@LAN@` replaced by the host's LAN IPv4 address (the source address of its default route, which the test finds the same way), and `Tool(relay-live-proxied, sh)`, `Tool(relay-live-public, sh)`, `Tool(relay-live-private, sh)` and `Tool(relay-live-login, sh)` granted to the account's role in `authz.yaml`, then a `maknaed` reload;
- ports 5443 and 5444 free on that address (the test runs its own TLS registries there, under a CA it makes), and `openssl`, `curl` and `/usr/bin/python3` with `bcrypt` or `crypt`;
- passwordless `sudo -n` for reading `/var/log/maknae/audit.jsonl`, for running `curl` as `nobody` (the peer-uid case), and for `nsenter`: the cases that pull over TLS put the run's CA in the host trust store (`update-ca-certificates` or `update-ca-trust`) and take it out again when they end;
- access to `quay.io` and `example.com` through the proxy.

```bash
cargo test -p maknae-launch --features test-support --test relay_live -- --ignored --test-threads=1 --nocapture
```

Run it in the same kind of transient unit. The test copies the curl image into its registries by digest, its blobs cached in `~/.local/share/containers/maknae-live/blobs`, and signs it there with a key it generates; the anonymous public registry case expects the checked pull to be refused `Image` after going through the proxy, because the public image carries no signature by that key.

`installed_live.rs` drives the installed helper instead of this tree's: each case runs as a person, in a login of their own over SSH to `127.0.0.1`, so a confined person runs in their own SELinux domain, and launches through the packaged user unit's socket, so the helper runs in `maknae_launch_user_t` (a person's helper domain; an agent's and the system helper run in `maknae_launch_t`) and the `maknae_launch` module is what is measured. It runs only on a test host, as root, through its runner, `bins/maknae-launch/tests/installed_live.sh`. The host needs the branch's `maknae` and `maknae-launch` packages installed (not enrolled), SELinux enforcing, `cosign` 2.5 or later at `/usr/bin/cosign` (trusted by fapolicyd where it runs), `openssl`, `setools-console`, `audit`, `sshd` accepting key logins on `127.0.0.1`, port 5443 free on the LAN address, and access to `quay.io` and Docker Hub. It works on a host with `/home`, `/tmp` and `/var/tmp` mounted `noexec` and fapolicyd enforcing: run the runner with `bash`, and keep the test binary outside those mounts. The runner:

- `up <test binary>`: stops `maknaed`, makes the accounts `t828u` (`unconfined_u`), `t828user` (`user_u`) and `t828staff` (`staff_u`) with a login key of its own (ECDSA P-384, which a FIPS-mode host accepts), runs a TLS registry as the rootless account `t828reg` under a CA it adds to the host trust store, pushes the curl image signed by a cosign key it makes and again unsigned, installs that key and a site `launch.yaml` that requires signatures (and admits unencrypted swap, which test hosts often have), and starts the packaged `maknae-proxy` against a stand-in kernel (the test binary's `serve_the_stand_in_kernel`, run as `_maknae` in `maknaed_t`) that admits every connection to the registry;
- `run [account...]`: turns dontaudit off, runs the suite as each account with its store emptied first, and fails on any denial naming a `maknae` type that the policy does not itself silence for exactly that access; denials of the stand-in (`maknaed_t`) are listed apart, and so is the refusal of the case that tries a direct connection from a tool (`maknae_tool_t`'s own TCP `bind` or `name_connect`); it also fails if the stand-in saw no tool connection through `maknae-proxy`; dontaudit is restored on exit;
- `down`: removes all of it and restores what `up` changed; `selftest` checks the denial filter.

```bash
cargo test -p maknae-launch --features test-support --test installed_live --no-run
sudo bins/maknae-launch/tests/installed_live.sh up target/debug/deps/installed_live-<hash>
sudo bins/maknae-launch/tests/installed_live.sh run
sudo bins/maknae-launch/tests/installed_live.sh down
```

The `maknae_launch` SELinux module has its own policy test, `ci/gates/tests/selinux-launch-policy/run.sh`. It is not in CI. It needs root on an SELinux Enterprise Linux host with `selinux-policy-devel`, `setools-console` and `policycoreutils` installed. It builds `maknae.pp` and `maknae_launch.pp` and installs them into a scratch copy of the host's policy store (`semodule -p`), never the live one. It then checks the module's types, file contexts, allow rules and neverallows over the whole policy, and proves that each neverallow trips on a violating rule. Run it on both approved Rocky hosts before pushing a change to `packaging/launch/maknae_launch.*`:

```bash
sudo bash ci/gates/tests/selinux-launch-policy/run.sh
```
