# Opt-in local checks (ADR-0016)

Enable the hook per clone (one time):

```sh
git config core.hooksPath ci/hooks
```

**Warning:** `core.hooksPath` repoints ALL git hooks for this clone to this
directory — any hooks you had under `.git/hooks` stop firing. A pull request's CI
does not check security advisories, so the check below is what catches them before a push.

## `check`

Run it before you push, on committed work:

```sh
ci/hooks/check
```

It runs, in order:

```sh
cargo deny --locked check
bash ci/gates/unsafe-confinement.sh
cargo test --locked --workspace
cargo test --locked --release -p maknae-sys --test wipe
```

The first needs `cargo-deny` (`cargo install cargo-deny --version 0.20.2 --locked`). It refuses to start with uncommitted changes to tracked files, and on success records the commit it passed on in the clone's git directory.

## `pre-push`

The hook runs nothing itself, so the connection to the remote is open only for a moment. It refuses to push a commit that `check` has not passed.

A documentation-only push needs no check: every changed file is `*.md` outside `crates/` and `bins/` (other than `docs/requirements.md`), or is under `design/` or `docs/`. A new remote branch has no old tip to compare with, so it is never treated as documentation-only. Ref deletions need none.

## Mutation testing

With `MAKNAE_PRE_PUSH_MUTANTS=1`, `check` also runs `cargo mutants --all-features --in-diff` over the `.rs` changes between `HEAD` and its merge base with the base. It needs `cargo-mutants`, and a surviving mutant fails the check. Run it on the operating system that compiles the changed code: a survivor in code gated to another OS means nothing.

The base is `MAKNAE_PRE_PUSH_MUTANTS_BASE` if set; else the branch's upstream; else `origin/HEAD`. If none is set (`git remote set-head origin --auto` sets the last), the check fails and names `MAKNAE_PRE_PUSH_MUTANTS_BASE`.

## Coverage

Coverage is reported nightly and is not part of the hook. To run it locally (it needs `python3` 3.11 or newer; the pinned version is in `.github/workflows/nightly.yml`):

```sh
cargo install cargo-llvm-cov --locked --version 0.9.1
rustup component add llvm-tools
bash ci/gates/coverage-tiers.sh --root .
```
