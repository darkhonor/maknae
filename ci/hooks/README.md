# Opt-in local hooks (ADR-0016)

Enable per-clone (one time):

```sh
git config core.hooksPath ci/hooks
```

**Warning:** `core.hooksPath` repoints ALL git hooks for this clone to this
directory — any hooks you had under `.git/hooks` stop firing. This is the
deliberate opt-in shape ("you can lead a horse to water"). A pull request's CI
does not check security advisories, so this hook is what checks them before a push.

## `pre-push`

A documentation-only push runs nothing: every changed file is `*.md` outside `crates/` and `bins/`, or is under `design/` or `docs/`. A new remote branch has no old tip to compare with, so it is never treated as documentation-only. Ref deletions run nothing.

Any other push runs, in order:

```sh
cargo deny --locked check
bash ci/gates/unsafe-confinement.sh
cargo test --locked --workspace
```

The first needs `cargo-deny` (`cargo install cargo-deny --version 0.20.2 --locked`). The hook refuses to push a ref other than the current checkout.

## Mutation testing

With `MAKNAE_PRE_PUSH_MUTANTS=1`, the hook also runs `cargo mutants --all-features --in-diff` over the `.rs` changes between `HEAD` and its merge base with the base ref. It needs `cargo-mutants`, and a surviving mutant fails the push. Push from the operating system that compiles the changed code: a survivor in code gated to another OS means nothing.

The base is `MAKNAE_PRE_PUSH_MUTANTS_BASE` if set, for every ref in the push; else the remote branch's old tip; else, for a new branch, `<remote>/HEAD`. If that is not set (`git remote set-head origin --auto` sets it), the push fails and names `MAKNAE_PRE_PUSH_MUTANTS_BASE`.

## Coverage

Coverage is reported nightly and is not part of the hook. To run it locally (it needs `python3` 3.11 or newer; the pinned version is in `.github/workflows/nightly.yml`):

```sh
cargo install cargo-llvm-cov --locked --version 0.9.1
rustup component add llvm-tools
bash ci/gates/coverage-tiers.sh --root .
```
