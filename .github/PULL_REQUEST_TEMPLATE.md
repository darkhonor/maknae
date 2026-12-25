## What and why

Closes #

## Trust-plane, protocol, or ADR impact

None / describe.

## Evidence

- [ ] tests before implementation; a reported defect has a failing test first
- [ ] `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` clean, `cargo test --locked --workspace` passes, the scripts in the CI gate matrix pass locally
- [ ] if this changes security decision code: `cargo mutants --all-features --in-diff` over the changed lines, with the caught, missed, unviable and timeout counts stated
- [ ] every commit carries a `Signed-off-by` (DCO)
