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

Beyond rustup, you need:

- `cargo-deny`, which the push hook and CI run against [`deny.toml`](deny.toml);
- `cargo-nextest`, at the version [`.config/nextest.toml`](.config/nextest.toml) requires, which CI runs the tests with;
- `cargo-llvm-cov` and the `llvm-tools` component, for coverage;
- `cargo-mutants`, for mutation testing;
- `cargo-auditable` and `rust-audit-info`, for packaging and the artifact witness;
- `python3` 3.11 or newer and `bash` for the `ci/gates/*` scripts.

The versions CI uses are in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/nightly.yml`](.github/workflows/nightly.yml). Install a cargo subcommand with `cargo install <name> --version <version> --locked`.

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

A pull request runs one job per check, in parallel, under one required check, `build-and-gate` ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

- `fmt`, `clippy` and `deny` (`cargo deny`: bans, licenses, sources);
- `gate (<name>)`, one job for each script: unsafe confinement, the panic strategy, the P1/P2 manifest and tree witnesses, the feature-resolution pin, and single-package packaging builds;
- `test (1 of 4)` to `test (4 of 4)`: `cargo nextest`, split into four parts;
- `doctests` and `confine` (the `maknae-confine` sandbox tests, and the wiping allocator's test in an optimized build).

A documentation-only change skips them all. The macOS tests (job `macos`), the release builds and the package script tests (job `release`) run after a merge to `main`, so CI first builds macOS-only code after the merge. Coverage and security advisories run nightly ([`.github/workflows/nightly.yml`](.github/workflows/nightly.yml)), as does a check that the client core, `maknae-client`, compiles for Windows, iOS and Android ([`.github/workflows/client-portability.yml`](.github/workflows/client-portability.yml)); none of these blocks a merge.

For Rust changes, before committing:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
cargo test --locked --workspace --doc
cargo test --locked -p maknae-confine --test confine
cargo test --locked --release -p maknae-sys --test wipe
```

Every dependency-resolving Cargo command carries `--locked`, as in CI: a manifest that drifts from `Cargo.lock` fails rather than resolving a different graph.

### The push hook

Enable it with `git config core.hooksPath ci/hooks` ([`ci/hooks/README.md`](ci/hooks/README.md)). Before a push, run `ci/hooks/check` on the committed work: it runs `cargo deny --locked check`, advisories included, then `ci/gates/unsafe-confinement.sh`, then `cargo test --locked --workspace`, then the allocator's optimized test (`cargo test --locked --release -p maknae-sys --test wipe`), and records the commit it passed on. The hook runs nothing itself; it refuses a push of a commit the check has not passed. A documentation-only push to an existing remote branch needs no check.

### Mutation testing

Mutation testing is a developer tool for security decision code. CI does not run it. Run it over the lines you changed and committed:

```bash
git diff origin/main... -- '*.rs' > target/task.diff
cargo mutants --all-features --in-diff target/task.diff
```

`MAKNAE_PRE_PUSH_MUTANTS=1 ci/hooks/check` runs the same after the tests, over the `.rs` changes since the base. The base is `MAKNAE_PRE_PUSH_MUTANTS_BASE` if set, else the upstream branch, else `origin/HEAD`. Exclusions are in [`.cargo/mutants.toml`](.cargo/mutants.toml). Run it on the operating system that compiles the changed code: a survivor in code gated to another OS means nothing. A surviving mutant means: improve the test that should have caught it.

### Coverage

[`coverage-tiers.toml`](coverage-tiers.toml) puts every tracked `.rs` file in exactly one tier ([ADR-0016](design/adr/ADR-0016-risk-tiered-test-coverage.md)): T1 files target 95% production-region coverage, T2 files 90%, and T3 files are report-only. The nightly run fails when a file is below target, unclassified or stale; it blocks no merge. If you add a source file, classify it. Write a test because it proves correctness or security, never to reach a percentage. To run it locally:

```bash
bash ci/gates/coverage-tiers.sh --root .
```

## Testing discipline

- **TDD** — write the failing test first, then the implementation. Because much of the code is AI-implemented, the suite doubles as **mutation-proofing** (see [Mutation testing](#mutation-testing)): prove each assertion can go red.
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
- **`cargo clippy --all-targets -- -D warnings`** — clippy lints are errors. If you must silence one, do it inline on the one statement with `#[expect(..., reason = "...")]`.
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
