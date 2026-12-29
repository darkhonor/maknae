# ADR-0008: Authorization composition contract — a non-removable baseline, extensions that decide by their own model, and no operand that fails open

- **Status:** Accepted (operator-ratified 2026-08-29)
- **Date:** 2026-08-29
- **Deciders:** Alex Ackerman (operator)

## Context

[ADR-0004](ADR-0004-modular-authorization-architecture.md) established modular authorization: a stable, versioned contract (`maknae-security`) with swappable `maknae-authz-*` implementations behind it. [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md) established the access-control vocabulary and deny-overrides composition. PR #146 wired the per-request PDP: `crates/maknae-kernel/src/run.rs` composes `combine(vec![guarded_decide(&*a, &sec_req)])` and finalizes.

Three things were true and unrecorded:

1. **The composition has exactly one operand, and the baseline's presence is a property of the code path rather than a guarantee.** `boot_gate.rs` returns a concrete `BasicAuthorizer`; `run.rs` takes `Arc<P>` monomorphized at the call site; no configuration selects a backend. Issue [#154](https://github.com/darkhonor/maknae/issues/154) recorded the observation. Nothing is exploitable today — there is no mechanism to substitute a backend — but the guard must exist *before* one is added, not after.

2. **What an extension is permitted to do was never decided**, only implied by `combine`'s fold rules.

3. **What any operand must do with input it cannot evaluate was never decided**, only emergent: `class_of()` returns `None` for an unrecognized action, `decide_loaded` maps it to `NotApplicable`, and `finalize` converts that to `Deny { "no applicable authorizer (fail-closed)" }`. The outcome is correct; it is reached by abstention rather than by an explicit refusal, and its audit reason cannot distinguish *"this term does not exist"* from *"you lack the role."* *(No longer current — closed by the 2026-09-02 amendment below, #181: absences now carry audit-only testimony and the trail distinguishes all four refusal classes. Kept as the context that motivated decision 5.)*

**The failure that motivates this ADR.** In the design discussion that produced it, the agent twice derived *"extensions may only ever add denials"* from ADR-0020's *"a mandatory Deny is never waivable by a discretionary Permit."* **That reading is wrong.** ADR-0020 constrains what an extension can **undo**, not what it can **do**. Issue #154's own body carries the same error in its phrasing (*"it may only ever add denials"*), which is where the agent took it from.

The operator's correction, verbatim (2026-08-29):

> Your understanding of DCS is flawed. It ABSOLUTELY can specify a grant based on attributes. It's never a deny only additions. If an extension adds a capability basic doesn't know about (aka N/A) and the extension authorizes it based on conditions it should be permitted. **To think `-basic` will have all knowing knowledge of the entire universe is flawed.**

> Extensions can grant on whatever they are designed to grant for. Could be attributes, could be whatever. They cannot override a `-basic` Deny. But they can grant or deny based on whatever their extension models. Combine handles the composition where 1 deny is a deny no matter what the other resulting conditions are.

A deny-only extension model would have deleted the extensibility ADR-0004 exists for. The error is easy to repeat from a partial reading of ADR-0020, which is why the contract is recorded here rather than left implicit in a doc comment.

## Decision

### 1. `maknae-authz-basic` is always an operand — non-removable by construction, not by configuration

The baseline is **structurally** present. Four layers, in order of strength:

- **Type-level.** The composition holds the baseline as a **named field**, not as an element of the operand vector:

  ```rust
  pub struct Composition {
      baseline: BasicAuthorizer,            // a named field — not a vec element
      extensions: Vec<Box<dyn Authorizer>>,
  }
  ```

  *(Shape as SHIPPED 2026-09-06, #148/#154 — see the amendment below: `baseline: B` where `B: Baseline`, a trait SEALED in `maknae-authz-basic`; a second named field `ceiling: CeilingAuthorizer`; and NO `extensions` vector yet.)* *(Amended 2026-11-09, #617: a third named field, `sensitive: SensitiveOperand`, the `sensitive.yaml` operand. See the amendment of that date and [ADR-0034](ADR-0034-the-models-file-boundary.md) decision 5.)* *(Amended 2026-11-11, #628: a fourth named field, `partition: PartitionOperand`. See the amendment of that date.)*

  A `Composition` **cannot be constructed without a baseline.** This is stronger than a defaulted configuration value, which can be omitted; here the absent state is not expressible. It matches the `maknae-io` idiom already in the tree: callers name what they require, and `None` is a named, greppable value rather than a silent absence.

- **Configuration vocabulary.** There is **no config key that names the baseline.** Configuration expresses *extensions*; it has no way to refer to, replace, or omit `maknae-authz-basic`. **Adding such a key in future is the regression this ADR exists to prevent.**

- **A drift gate** over the composition root, in the family of the exact-inventory drift gates, asserting the baseline is constructed unconditionally — so the refactor that introduces a selection key fails CI rather than shipping. *(Corrected 2026-12-25, #245: this named `std-fs-drift` as the family; that gate is deleted, replaced by clippy's `disallowed-methods`.)* *(Corrected 2026-12-25: this drift gate, `authz-composition-drift`, is deleted too. Nothing now asserts that `run.rs` builds the baseline unconditionally, or refuses a selection key by its spelling; clippy's `disallowed-methods` refuses a second call of `Composition::new`, `CeilingAuthorizer::new` or `SensitiveAuthorizer::new` in production code, and review holds the rest.)*

- **Boot-time evidence.** The daemon records in the audit trail that its composition included the baseline, and which extensions were loaded. The property becomes auditable **at runtime**, not only at build time.

### 2. Every operand decides by its own model, and may grant — including mandatory operands

An extension is **not** restricted to denials, and **not** restricted to attributes. It grants or denies according to whatever it models. **Extensions add to the authorized vocabulary.**

`-basic` is not expected to model the universe. A capability `-basic` does not know about is one `-basic` abstains on (`NotApplicable`), and an extension that does model it and authorizes it under its own conditions **is permitted to grant it**.

**This includes mandatory (MAC) operands, and it amends [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md) §3.** That ADR required a mandatory operand to be *constraint-only* — `Deny` or `NotApplicable`, **never `Permit`** — on the reasoning that "granting is the discretionary layer's job."

**That reasoning assumed permit-by-default with mandatory controls subtracting. Maknae is deny-by-default: grants authorize, and denials carve out for cause** (lost clearance, invalid account, biometric failure, revocation). Operator ruling, 2026-08-29:

> I hadn't realized as written 20 assumes you are permitted by default and only removed otherwise. Which is backwards. We deny by default and only authorize with grants. We can carve denials out as well for use cases.

**The worked case that breaks constraint-only.** An Australian national with SECRET clearance requesting a `SECRET//REL USA, FVEY` object. Releasability is not expressible in the capability grammar, so `maknae-authz-basic` returns `NotApplicable`. A constraint-only mandatory operand also returns `NotApplicable` — the clearance is sufficient, so there is nothing to deny. `combine` folds to `NotApplicable`, `finalize` returns **`Deny`**, and **an entitled subject is refused with no configuration able to fix it.** The only operand competent to evaluate `AUS ∈ FVEY ∧ clearance ≥ SECRET` was forbidden from ever saying yes.

Constraint-only could be made to "work" only by having `-basic` grant broadly over objects whose releasability it cannot evaluate — that is, by making the **discretionary** layer fail open, which decision 4 below forbids. It also contradicted ADR-0020 §2's own claim that `maknae-authz-dcs` "provides full ABAC": a decision model that can only deny is not a decision model.

**The corrected rule — a mandatory operand may `Permit` only on a COMPLETE evaluation of its own predicate.** Clearance **and** releasability **and** compartments **and** need-to-know, as its model defines. It returns `NotApplicable` when it cannot fully evaluate, and `Deny` when the predicate fails. **Clearance alone is never a grant.**

**What ADR-0020 keeps, unchanged:** mandatory operands are **always composed** (never silently absent — this was always the separate, load-bearing half of §3); they **fail closed**; and **deny-overrides** means no operand's `Permit` can override a peer's `Deny`. **ADR-0020 decision 4 — no clearance bypass for any subject, admin or kernel — is unaffected**, because it rests on `Deny` winning, not on `Permit` being forbidden.

ADR-0020 §3's original worry — *"a mandatory `Permit` could turn a default-deny `NotApplicable` into `Permit`"* — was correct; the remedy was too blunt. It is now carried by **decision 4 below**: an operand that cannot fully evaluate returns `NotApplicable`, never `Permit`.

### 2a. Grants authorize; carved denials revoke for cause — both halves are structural

Maknae is **deny-by-default**. Two mechanisms move a subject off that default, and they are not symmetric in kind:

- **A grant authorizes.** Any operand may grant, per decision 2, within whatever it models.
- **A carved denial revokes for cause** — lost clearance, invalid account, biometric failure, revocation, operator judgment. Operator ruling 2026-08-29: *"We deny by default and only authorize with grants. We can carve denials out as well for use cases … This is why the `.contain` verbs are key. They implement the carved denials."*

**Containment is therefore part of the access model, not an incident-response convenience.** It is implemented by the `admin.contain` / `admin.release` / `kernel.contain` terms ([#165](https://github.com/darkhonor/maknae/issues/165)), and it has **exactly one sanctioned spelling** — `admin.subject.bind`/`.unbind` refuse the `adversary` role precisely so the carve mechanism stays the single auditable path. A second route into containment makes "denied for cause" unreconstructable.

*(Amended 2026-11-15, #632: lifting a containment releases none of the tasks it held ([ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) decision 9). An administrator releases them with `admin.release` (`maknae held release`). A release is refused while the task's tasker, the root of its chain, or, for a task that was open when held, its agent is still contained, decided on the task as it would be after release, and while its parent is held. The containment is lifted first, then the work it held.)* *(Amended 2026-11-16, #632 codex review: a release is also refused while the task's tasker or the root of its chain is an agent the installed enrollment no longer resolves (`tasker unresolved`, `root unresolved`), because its containment cannot then be decided; the check fails closed. It applies to release only; the hold path and the open task's own agent are unchanged.)* *(Amended 2026-11-16, #632, maintainer: a task released from `working` starts again from nothing. A hand-out carries `fresh` on `TaskDelivery`, a field added without a protocol version change, from the task's start from `queued` until a request resolved against that start cites the task; a request resolved against an earlier start, before a hold, does not count. The start is stored on the task record (`unseen`) and its clearing is stored with the action counters, so a hand-out whose reply is lost, or a kernel restart, still delivers the task fresh; a restart can only err toward fresh. On a fresh delivery the Agent Daemon resumes no conversation it kept from before the hold and does not report the task `stopped: agent restarted`. A re-hand after the agent has cited the task is not fresh, and is resumed or reported restarted as before. *Failure it prevents:* a model that resumed after a release would carry the context it held before the containment, and that context may be what led to it.)*

**A carve is scoped.** A bare carve is **total** (the `adversary` role, deny-all); a scoped carve is a **subject-scoped deny list** reusing the policy's own deny vocabulary. Total containment is the degenerate case where the scope is everything. Because a carve is expressed in the deny grammar, **the whole-vocabulary deny requirement in Consequences below is what makes scoped carves possible at all.**

**A carve is never waivable, only liftable.** No `Permit` from any operand composes past it — including a **mandatory operand's `Permit`**, now that decision 2 allows one. `combine` rule 1 gives this for free; #165 asserts it rather than assuming it.

**Distinguish a carve from a per-request predicate denial.** A mandatory operand that denies on its own predicate every request — insufficient releasability, clearance absent at decision time — needs no carve; that is the normal decision path. **Carves are for persistent, cause-attributed state** that survives across requests and remains visible whether or not the attribute engine is loaded.

### 3. No operand may waive a Deny — `combine` as ratified is the whole composition contract

`crates/maknae-security/src/compose.rs::combine`, unchanged:

1. any `Deny` → `Deny`
2. else any `Indeterminate` → `Deny` (never masked by a peer `Permit`)
3. else any `Permit` → `Permit` with the union of Permit obligations; a `(id, params)` conflict → `Deny`
4. else (all `NotApplicable`, or empty) → `NotApplicable` → `Deny` at `finalize` *(amended 2026-09-02, #181: the surviving absence carries the FIRST annotated operand's note — the kernel passes the baseline first, so baseline testimony outranks. Notes are audit-only; the classification here is untouched)*

One `Deny` is a Deny regardless of what any peer concluded. That single rule *is* the non-waivability guarantee; no additional mechanism is required, and **`combine` is not to be modified to implement this ADR.** *(Amended 2026-09-02, #181: `combine` WAS modified once, for rule 4's note-carry only — testimony selection, not classification. No fold rule changed; the classification-invariance rows in `golden.rs` pin that a note can never alter which branch fires.)* `guarded_decide`'s panic boundary already converts a hostile or buggy operand into `Indeterminate`, and rule 2 converts that to `Deny`.

### 4. No operand may fail open

For input an operand cannot evaluate, it returns **`Deny` or `Indeterminate`** — never `Permit`, and never a silent pass-through. **`NotApplicable` is reserved for a term the operand recognizes but has no rule for**, and is the correct signal for "not mine — let the owner decide."

This is the operand-internal contract and applies to `maknae-authz-basic` and to every extension equally.

### 5. Unknown vocabulary denies, evaluated at the composition layer over the composed union

The authorized vocabulary is **core terms ∪ terms declared by loaded extensions**.

- A request whose action is **outside that union** is **Denied** — explicitly, with its own audit reason, before any operand is consulted.
- A request **inside the union** that a given operand does not own produces `NotApplicable` from that operand, so the owning operand decides.

**The check is hoisted to `Composition`, not duplicated per operand.** One uniform refusal, and no operand needs to know the others' terms.

**The alternative was considered and rejected:** if each operand denied every term outside *its own* vocabulary, deny-overrides would mean `-basic` blocks every extension-contributed term on every request — extensions could never grant anything, contradicting decision 2.

**An extension declares the terms it contributes**, and that declaration is what extends the union.

### 6. The guarantee's scope is this binary

A fork that rewrites the composition root is a different product, and this ADR makes no claim about it. **The guarantee is "this binary," not "any binary"** — which means it rests on artifact integrity, not on authorization design. See [#96](https://github.com/darkhonor/maknae/issues/96) (artifacts ship unsigned) and [#88](https://github.com/darkhonor/maknae/issues/88) (persistent vTPM prerequisite). Stating the scope is part of the decision: an assessor asking *"what if someone modifies it"* is answered by supply-chain and measured-boot controls, not by this contract.

## Consequences

- **`combine` is unchanged** in its classification semantics. *(Corrected 2026-09-02, #181: rule 4 now selects which absence NOTE survives — see the amendment. Every Permit/Deny/Indeterminate outcome is byte-identical.)* The composition semantics were already correct; what was missing was the record of why, and the structural guarantee that the baseline is present to exercise them.

- **The `Composition` type is the implementation.** `ConjunctionAuthorizer` already exists in `compose.rs` (a `Vec<Box<dyn Authorizer>>` folding through `combine`) and is unused at the real call site; it is the starting point, but it **does not** satisfy decision 1 as written, because its operands are homogeneous — the baseline must become a named field.

- **The deny grammar must span the whole action vocabulary — this is the operator's veto and it is currently absent.** If extensions grant into `NotApplicable` space, then `-basic` must be able to deny a term it does not itself implement, or there is no floor under exactly the space extensions operate in. Today the deny grammar is `Read(...)` only: `deny Write(~/.ssh/**)` is not expressible, and `deny terminal.create` is not expressible at all. Tracked with the `Read`→`Write` deny-pairing gate in [#158](https://github.com/darkhonor/maknae/issues/158).

- **The audit record must name the deciding operand.** `Verdict::Permit { obligations }` carries no operand identity, so *"which authorizer granted this?"* is unanswerable from the trail. With one operand that is moot; with two it is the first question asked about a decision an extension made on a model `-basic` cannot see. An ADR-0019 obligation.

- **Extension identity and integrity are TCB facts.** A loaded extension decides authorization. Which extension, what version, and how it was verified are recorded at boot and carried in the trail.

- **The vocabulary is no longer a compile-time closed set.** #67's drift gate asserts a closed 59-term vocabulary. Under decision 5 the **core** vocabulary stays closed and gate-checked; the **composed** vocabulary is core plus declared extension terms and resolves at boot. The gate covers the core set and the declaration mechanism — not the union. *(Corrected 2026-12-25, #292: the drift gate is deleted. The core vocabulary is the `maknae_config::Action` enum, closed by the compiler: a new term does not compile until its disposition is decided.)*

- **Unknown-vocabulary denial needs its own audit reason.** *(LANDED 2026-09-02 via #181 — the reason-enrichment mechanism shipped once, complete: see the amendment below. The reason string for THIS case is pinned there; its membership check awaits ~~the first second-operand integration~~ **the first TERM-DECLARING extension** — corrected 2026-09-06, #148/#154, in place, same as item 5 below.)*

- **The whole-vocabulary deny grammar is load-bearing twice over.** It is the operator's floor under attribute-native grants (below), **and** it is what a scoped carve's scope is written in (decision 2a). Until it exists, a carve can only be total. Tracked in [#158](https://github.com/darkhonor/maknae/issues/158); [#165](https://github.com/darkhonor/maknae/issues/165) depends on it for scoped carves and can land total containment without it.

- **The capability deny list is not the complete statement of what is reachable.** Under decision 2, a subject can reach an attribute-native object with **no `-basic` grant at all**. That is ABAC working as ADR-0020 §2 already says it should, but it means the operator's real floor over such objects is the **whole-vocabulary deny grammar** (#158), not the capability `allow`/`deny` lists. Intend this; do not discover it.

- **#154's framing is superseded.** Its body states an extension *"may only ever add denials."* That is corrected by decision 2; the issue's remaining substance — structural non-removability, defining the baseline precisely, and a negative test observed failing — stands.

- **Decision logic implementing this ADR is T1** (95% region floor, zero missed mutants) per [ADR-0016](ADR-0016-risk-tiered-test-coverage.md), and the `negative-control` gate must be **observed failing** with the baseline removed. *(Corrected 2026-12-25, maintainer: the `negative-control` gate is deleted; behaviour tests are the control.)*

## References

- [ADR-0004](ADR-0004-modular-authorization-architecture.md) — modular authorization; the seam this contract governs
- [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md) — deny-overrides and the access-control vocabulary. **Decision 2 above corrects a misreading of its "never waivable" clause AND amends its §3 constraint-only rule** (mandatory operands may now `Permit` on a complete predicate); ADR-0020 carries the reciprocal correction in place, dated
- [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) — sole PDP, TCB boundary
- [ADR-0019](ADR-0019-audit-record-model.md) — audit record model; operand attribution is an obligation against it
- `crates/maknae-security/src/compose.rs` — `combine`, `guarded_decide`, `ConjunctionAuthorizer`
- `crates/maknae-kernel/src/run.rs` (composition call site), `boot_gate.rs` (baseline construction)
- [#154](https://github.com/darkhonor/maknae/issues/154), [#158](https://github.com/darkhonor/maknae/issues/158), [#164](https://github.com/darkhonor/maknae/issues/164), [#181](https://github.com/darkhonor/maknae/issues/181), [#182](https://github.com/darkhonor/maknae/issues/182)
- Operator rulings, 2026-08-29 — quoted verbatim in Context

## Amendment 2026-09-02 (#181): absences carry testimony; the record is true

**What changed and why.** #181 found the vocabulary's recorded contract asserting behaviour that does not occur (54 rows at #181's filing — the issue body's own count — 51 after #162 reclassified three; `NoBehaviour` documented as reachable with no operand able to permit it) and four operationally distinct refusals collapsing to one audit string. Three operator rulings (2026-09-01/02) resolved it; this amendment records the contract they produced.

1. **`Verdict::NotApplicable` carries an optional, audit-only note** — testimony the abstaining operand may volunteer about WHY. `None` composes and renders exactly as the historical bare variant (the fallback string is byte-pinned). The note is never an input: no note may influence which branch `combine` takes (pinned by the classification-invariance rows in `golden.rs`), and no note reaches the wire — the wire answer for every refusal stays the static `Unauthorized`.
2. **Ruling R1 — unscoped by operator ruling, 2026-09-02 (same day, superseding this item's first form):** *"unauthorized is all that is published to the wire."* EVERY unbuilt-term refusal — unpermitted **and** permitted-by-extension — answers the generic `Unauthorized`; build state is never a wire disclosure. This supersedes the #67 NOOP contract's **wire half** (its audit half stands: a permitted unbuilt term still records `permit` / posture `not-implemented` before the refusal — the trail keeps the truth). An extension that wants to expose implementation state to its callers does so through its own channel — that is the extension's decision and its surface, never Maknae's wire. `ProtoErrCode::NotImplemented` is thereby emitted nowhere, dead, kept additive. *(This item's first form scoped R1 to the unpermitted path and kept the NOOP wire answer; the operator ruled the same day and the scoping is gone — recorded in place, dated, per AGENTS.md.)*
   **(2026-10-18, #524: R1 governs refusals by the PDP and build state. `ReplyUnusable(ReplyDefect)` is not a refusal of the subject: it follows a `Permit` and names a provider-side fact, never a kernel decision. The no-oracle property holds: a deny still answers `Unauthorized`.)**
3. **The absence-survivor rule:** when all operands abstain, the first annotated absence's note survives; the kernel (the only production composer) passes the baseline's verdict first, so baseline testimony outranks an extension's. When ADR-0008 D1's named-field `Composition` lands, the baseline's note is selected by its field position.
4. **The four annotations `-basic` produces** (across seven abstain sites; the spec's case 4, unknown-vocabulary, is a composition-layer `Deny`, never a note — see item 5) (role/term tokens only, never paths): `subject resolves to no role`; `role {role}: no rule for {term}` (role-reach, which outranks build-state for non-admin roles); `term enumerated, not implemented: {term}` (admin-visible build-state); `role {role}: no capability entry for {term}` (a grammar absence, distinct from "no rule" — a rule for the term exists, no entry matched).
5. **The unknown-vocabulary reason is pinned here, and the check is deferred with a named owner:** `unknown to the composed vocabulary: {term}`, an explicit **`Deny` at the composition layer, before any operand is consulted** (decision 5 — never a note). It has no carrier ~~while `-basic` is the sole operand~~ while the composed vocabulary is exactly the core set *(corrected 2026-09-06: `-basic` is no longer the sole operand — the ceiling operand is composed too — but it declares no terms)* (an unknown term cannot decode into `Verb`; ADR-0010 load-refuses unknown grant names). ~~**The first second-operand integration owns building it**~~ **The first TERM-DECLARING extension owns building it** *(corrected 2026-09-06, #148/#154: the first second operand turned out to be the in-repo ceiling operand, which declares NO terms — the composed vocabulary is still exactly the core set, so the check still has no carrier)*, referencing this amendment.

## Amendment 2026-09-06 (#148/#154): decision 1 is implemented — a sealed `Baseline`, two named floors, and the first second operand never permits

Dated as-built amendment; rides the #148/#154 PR. Six statements:

*(Amended 2026-11-09, #617: "two named floors" is now three. A third non-removable mandatory operand, `sensitive`, sits beside `baseline` and `ceiling`; see the amendment of that date. Statements 1 and 2 and the Consequences below describe the composition as it stood on 2026-09-06.)* *(Corrected 2026-11-11, #628: "now three" is now four. A fourth non-removable mandatory operand, `partition`, sits beside the other three; see the amendment of that date.)*

1. **Decision 1's type-level layer is a sealed trait, not the literal `baseline: BasicAuthorizer` field.** The literal field cannot be constructed off-root — a real `BasicAuthorizer` requires a root-owned policy file — which would have left every kernel composition test unwritable on every CI lane and the dev host. `Composition<B: Baseline>` (`crates/maknae-kernel/src/composition.rs`) requires a `B: Baseline`; `Baseline` is **sealed** in `maknae-authz-basic` and implemented for exactly two types: `BasicAuthorizer`, and `HermeticAuthorizer` — a real `-basic` with only the loader's ownership requirement parameterized — under the `hermetic-test-seam` feature, which `ci/gates/feature-resolution-pin.sh` pins out of production. The property this decision names, *the absent state is not expressible*, holds identically; the sealed bound adds *no non-`-basic` baseline is expressible either*. The other three layers are as decided: no configuration key names the PDP ~~(gate-checked across every crate and bin)~~; ~~`ci/gates/authz-composition-drift.sh` (content-keyed, per #224, with its every `FAIL` branch observed firing in `negative-control.sh`)~~; and a `boot`/`authz`/`permit` record — `authorization composition: maknae-authz-basic+maknae-ceiling` *(2026-11-09, #617: now `maknae-authz-basic+maknae-ceiling+maknae-sensitive`, and the reason also names the host list's entry count)* *(2026-11-11, #628: now `maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition`)* — emitted at construction, ~~its existence gate-pinned and~~ its value asserted on the real root boot path. *(Corrected 2026-12-25, maintainer: `negative-control.sh` is deleted; ~~the drift gate remains~~.)* *(Corrected 2026-12-25, maintainer: `ci/gates/authz-composition-drift.sh` is deleted too, and this paragraph's gate claims with it. Nothing now checks that no configuration key names the PDP: the gate's check for keys spelled `backend` or `pdp` is dropped with no replacement. Each operand is a private named field that `Composition::new` sets, and `Baseline` is sealed, so the compiler refuses a composition without a baseline and a baseline type from outside `maknae-authz-basic`. A composition built anywhere but `build_pdp` fails clippy: `clippy.toml`'s `disallowed-methods` lists `Composition::new`, `CeilingAuthorizer::new` and `SensitiveAuthorizer::new`, and in production code only `build_pdp`'s call and the per-batch sensitive operand in `composition.rs` carry an `#[expect]` for it. The record's value is asserted by the root-only boot test `valid_authz_and_principal_reaches_posture_record`; on an unprivileged run that test proves only the authz gate's refusal.)*

2. **The root has a SECOND named field, `ceiling: CeilingAuthorizer`.** ADR-0020 §3 makes mandatory operands *always composed*; a named field is the strongest form of "always". The in-repo ceiling operand (`crates/maknae-kernel/src/ceiling_authz.rs`) evaluates the booted `core.handling.ceiling` on every content request — **content at or below the declared level flows; content marked above it is refused**, over the declared system's level order (ADR-0022; US = the four-level EO 13526 order, AUS = the six-rung PSPF ladder) — the operand holds the boot-selected `ClassificationPolicy` and ranks the marking's first token through it (vocabulary, not the scalpel's lattice); compartments, releasability and need-to-know remain the external DCS library's — and abstains on control-plane terms (`liveness.*`, `admin.*`, `kernel.*`), which carry no classified data (operator ruling 2026-09-06). It lives in the kernel rather than a crate because nobody would ever *replace* it: the scalpel *joins* it (ADR-0004: modularize on a real substitution axis only).

   *(Noted 2026-10-09, #490: the ceiling **level** is read per decision from a holder that an accepted baseline replaces, in one step with the principal and the providers list and never under a decision in flight; a level the booted system does not rank is refused and nothing is installed. The classification **system** stays fixed for the life of the process, and a change to it applies by restart. The operand's predicate and its place in the composition are unchanged.)* *(Noted 2026-10-09, #490: the note above no longer holds. The maintainer ruled that the ceiling is restart class: adding `core.handling` or changing any of it, the level included, waits for an accept and then applies by the supervised restart, a restart without an accept never changes it, and a start compares the accepted ceiling with the one the graph records rather than re-reading it. The operand again holds the booted ceiling for the life of the process, with no holder an accept replaces.)*

3. **No `extensions` vector yet.** The struct in decision 1 shows one. The property decision 1 names holds with or without it, and an always-empty vector plus a constructor nothing calls is a tested thing that decides nothing — the defect #148 is about. It arrives with the first extension, which also owns decision 5's composed-vocabulary check (item 5 of the 2026-09-02 amendment, corrected in place above: the first second operand — this one — declares no terms).

4. **The ceiling operand NEVER `Permit`s, and this is why decision 2 says "may", not "must".** Being at or below the ceiling is a *constraint* (the content may exist on this system), not an *entitlement* (this subject may have it). Had it permitted, a request the baseline abstains on — an unbuilt term, a role with no rule — would fold to `Permit` under `combine` rule 3: fail-open on exactly the requests `-basic` declined. Satisfied → `NotApplicable` (identity, no note — so no existing baseline audit reason changes); violated → `Deny`. The identity property is asserted: at baseline the composed verdict equals the baseline's, note and all; and a read the baseline is first proven to `Permit` alone is still denied by the composed fold when the ceiling refuses — ADR-0020 decision 4, asserted rather than assumed.

5. **How this operand applies decision 4 — and ADR-0020 §3's "`NotApplicable` when it cannot fully evaluate".** For a term the mandatory operand OWNS, an input it cannot evaluate is a `Deny` (decision 4: never a silent pass-through); `NotApplicable` is for a term it does not own. **An UNMARKED request is not unevaluable — unmarked content is the system's lowest level, `policy.unmarked()` (US `UNCLASSIFIED`, AUS `UNOFFICIAL`; operator ruling 2026-09-06: under the US system unmarked data is unclassified and, as a rule, publicly releasable; vendor and lake content is governed by license, not classification), so it evaluates to the default level and flows.** What the operand cannot evaluate is a *malformed* marking — present but unrecognized, or not a string — and that is `Deny { reason }` rather than `Indeterminate` because `finalize` renders `Indeterminate` as a fixed string that loses the operand's identity, which the attribution consequence below forbids. **This is recorded as how the in-repo operand reads decision 4, not as a new rule binding every future mandatory operand — that is an operator ruling not yet made.** ADR-0020 carries the same clarification, dated, at each restatement.

6. **Operand attribution for `Permit` remains open.** This operand attributes every refusal by a reason string that names it (`ceiling: …`) and never permits, so the ADR-0019 obligation in Consequences — *"the audit record must name the deciding operand"* — is discharged for refusals and untouched for grants. The first *granting* extension owns it.

**Consequences.** `admin.status` reports `maknae-authz-basic+maknae-ceiling` *(2026-11-09, #617: `maknae-authz-basic+maknae-ceiling+maknae-sensitive`)* *(2026-11-11, #628: `maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition`)*; the boot trail records the composition AND the booted level. **All three deployment tiers function with `-basic` and this operand alone** — a HomeLab (no `handling` block, UNCLASSIFIED), a small business that tunes moderately (the first tier where content has meaning), and a compliance-driven enterprise — because unmarked content flows at every ceiling; a labeler (#229) only makes higher markings expressible. **`accreditation_ref` has no bearing on authorization** — an ATO is a US-government artifact two of the three tiers will never have — and neither does `ingest_posture()`, whose consumer is the future memory-system ingest path, not this operand (so #148's literal "`ingest_posture()` has zero consumers" finding is answered by the ingest path, not here; the operand consumes `ceiling.classification`). `Unclassified` and `UNCLASSIFIED` are the same level (a stated divergence from the lake's case-sensitive `_ceiling.py`). What remains the scalpel's: compartments, releasability, need-to-know, and labeling above the system's lowest level. **One composed consequence to own, stated now** *(corrected 2026-09-06 at PR B, critical-review round 1 — the earlier text said the seam key's contract was a BARE level token and that a banner such as `SECRET//NOFORN` was a `Deny`; that was the prototype's enum design, not what shipped)*: the seam key `RESOURCE_CLASSIFICATION` carries a MARKING; the operand ranks its FIRST token through the boot-selected system (`SECRET//NOFORN` ranks as SECRET) and everything after `//` is opaque to the kernel; a first token the selected system does not carry is a `Deny` — naming the compiled-in system that does carry it when one does — and under deny-overrides no peer `Permit` lifts it. So when the DCS operand lands, the reconciliation it owes is reading the CAVEATS (compartments, releasability) off the same key, not re-deriving the level. **The first classification extension owns that reconciliation**; until then nothing populates the key (#229 is the writer) and the question is inert.

## Amendment 2026-11-09 (#617): a third named floor, the `sensitive.yaml` operand

Dated as-built amendment; rides the #617 PR. Five statements:

1. **`Composition` has a third named, non-removable field, `sensitive: SensitiveOperand`**, beside `baseline` and `ceiling`. `Composition::new` sets it, so no constructor can omit it. ~~`ci/gates/authz-composition-drift.sh` pins that the field is the bare `SensitiveOperand` type, and that `SensitiveAuthorizer::new(` is called only in `composition.rs` and `sensitive_authz.rs`.~~ *(Corrected 2026-12-25, maintainer: the gate is deleted. `operands()` takes the field as `&dyn Authorizer`, so an `Option` field does not compile, and its name, `maknae-sensitive`, is held by `the_composition_names_four_operands`. A call to `SensitiveAuthorizer::new` fails clippy (`clippy.toml`, `disallowed-methods`) except in test code and on the two per-batch `let` statements in `composition.rs` that `#[expect]` the lint.)*
2. **It is a mandatory (MAC-type) operand, in [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md)'s vocabulary, and it never `Permit`s**, like the ceiling (statement 4 of the 2026-09-06 amendment). Decision 2's "may" is unchanged. What it decides and why is [ADR-0034](ADR-0034-the-models-file-boundary.md) decision 5.
3. **The field is a marker; every decision is made over one snapshot.** The marker names the operand (`maknae-sensitive`) and contributes no subjects; decided directly, it answers `Indeterminate`. A decision builds a `SensitiveAuthorizer` over the host list of the same snapshot the baseline decides on. The live path loads the installed snapshot once per batch and decides the baseline on it through the sealed `Baseline::decide_cited_all_on`. The reload's candidate path uses the candidate snapshot's list. A reload therefore cannot pair one snapshot's grants with another snapshot's list.
4. **Fold order is baseline, ceiling, sensitive.** The baseline is still first, so its absence testimony still outranks (#181). *(Corrected 2026-11-11, #628: the fold order is now baseline, ceiling, sensitive, partition.)*
5. **Evidence.** `admin.status` reports `maknae-authz-basic+maknae-ceiling+maknae-sensitive`, and the boot record's reason adds `; sensitive: <n> host entries`. *(Corrected 2026-11-11, #628: `admin.status` now reports `maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition`.)*

## Amendment 2026-11-11 (#628): a fourth named floor, the partition operand

Dated as-built amendment; rides the #628 PR. Seven statements:

1. **`Composition` has a fourth named, non-removable field, `partition: PartitionOperand`**, beside `baseline`, `ceiling` and `sensitive`. `Composition::new` sets it, so no constructor can omit it. ~~`ci/gates/authz-composition-drift.sh` pins~~ `the_composition_names_four_operands` holds that both operand arrays, the one that names the composition and the one every decision folds, list the four fields in order. *(Corrected 2026-12-25, maintainer: the gate this named is deleted; the order is held by that test, and by `the_composed_name_lists_the_four_operands_in_order` for the composed name.)* The arrays hold `&dyn Authorizer`, so the compiler refuses an optional field, and the operand's name, `maknae-partition`, is held by the composition's tests.
2. **It is a mandatory (MAC-type) operand, in [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md)'s vocabulary, and it never `Permit`s**, like the ceiling and the `sensitive.yaml` operand. Decision 2's "may" is unchanged.
3. **What it keeps apart.** An agent works for more than one tasker, and each chain of tasks works in one directory under the agent's home: `<home>/tasks/users/<uid>` for a chain a person started, `<home>/tasks/agents/<id>` for one an agent started. A sub-task works in the partition of the tasker at the root of its chain. The key comes from one function, `RootTasker::partition()`, read from the stored task record and stamped by the kernel on every agent request that cites a task, as the subject attribute `root_tasker`. Only the agent's own `Working` task is citable, so a request that cites a queued, reported or closed task is refused before any decision.
4. **What it decides.** It abstains (`NotApplicable`) for every subject that is not on the agent channel, and for every non-file action. For an agent:
   - `fs.move`, `fs.link`, `fs.chmod`, `fs.chown` and any other `fs.*` action it does not decide get `Indeterminate`, as in [ADR-0034](ADR-0034-the-models-file-boundary.md) decision 5.
   - `fs.read`, `fs.write`, `fs.delete`, `fs.mkdir`, `fs.stat` and `fs.list` are decided on the kernel-reported path:
     - inside the caller's own partition, and anywhere outside `<home>/tasks`, it abstains;
     - the parent directories `<home>/tasks`, `<home>/tasks/users` and `<home>/tasks/agents` may be listed, statted and made, and nothing else;
     - an `fs.delete` whose subtree holds `<home>/tasks` is denied, so a partition cannot be removed by removing a directory above it;
     - anything else under `<home>/tasks` is denied. That is another tasker's partition, or any partition at all when the request cites no task.
   - A listing of a parent directory decides each entry (#161), so it shows the caller's own partition and no other tasker's.
   - A file request it cannot evaluate is `Indeterminate`: no channel stamp, no home, a home or path that is not a canonical string, a `root_tasker` that is not a partition key, or an `fs_operation` that names no known operation.
5. **One path fold for both mandatory file operands.** The partition operand and the `sensitive.yaml` operand compare paths through one function, `maknae_config::fold_path`, so the two cannot disagree about a macOS spelling (case, NFC against NFD, the `/System/Volumes/Data` prefix, `/private/{etc,tmp,var}`).
6. **A partition denial is the model's uniform refusal** ([ADR-0034](ADR-0034-the-models-file-boundary.md) decision 7), never `Protected`. The audit reason names the operand: `partition: …`.
7. **Fold order is baseline, ceiling, sensitive, partition, and the evidence follows it.** `admin.status` and the boot record report `maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition`. The field holds no state and reads no snapshot, so unlike `sensitive` the field itself decides.

**Named residuals.**

- **The operand bounds what the kernel releases to the model, not the agent runtime's own uid.** The runtime's account owns its whole home, every partition included, and can read or write any of it without asking the kernel. Bounding the runtime process is the confinement work in #629.
- **Hard links.** A file in one partition that is also linked into another is one object with two paths. The operand decides the kernel-reported path, and relies on [ADR-0034](ADR-0034-the-models-file-boundary.md) decision 2's single-link check to refuse a multiply-linked file.

## Amendment 2026-11-19 (#474): the ceiling's inputs widen

Recorded by [ADR-0037](ADR-0037-task-bindings-labels-and-tool-authorization.md) decision 8. Besides the object's own `classification` key, the ceiling claims the client-supplied labels `task.classification` and `binding.classification`, and refuses when either ranks above the declared level or cannot be ranked. Those labels can only add refusals: no label writes `classification`, and the ceiling still never permits. Owed, not built.

## Amendment 2026-11-20 (#674): how the operands decide a workspace mount

Recorded by [ADR-0036](ADR-0036-the-tool-model.md) decision 5. Six statements:

1. **A mount is an `fs.read` request, and for a read-write mount an `fs.write` request as well, each with the `mount` operation (`FsOperation::Mount`) on the workspace root.** Both must Permit. The action vocabulary does not change.
2. **`maknae-authz-basic`** decides the denies on the root as a point, so a deny beneath the root does not refuse the mount, and requires the allow to cover the whole subtree. On a Permit it attaches a `workspace.mask` obligation whose `patterns` list holds the deny patterns of the side the request decides that may intersect the subtree, with a leading `~` expanded to the subject's home. The lists that decided supply them. When an agent's built-in tasks right decides the root, that is the site `permissions.deny` floor only, because the right outranks the agent's own denies and never the floor. Otherwise it is the site floor and the subject's own denies.
3. **The `sensitive` operand** decides a mount on the root as a point: a root matched by a listed pattern is refused, whatever any role grants. Listed entries beneath the root do not refuse the mount. The kernel adds them to the mask set.
4. **The partition operand** decides a mount for an agent: the root must lie inside the cited task's partition, otherwise `partition: the mount lies outside the task's partition`, and a mount that cites no task is refused with `partition: the request cites no task`. Off the agent channel it abstains. Neither mandatory operand grants.
5. **`workspace.mask` is honored only by a mount's discharge.** It and `audit` are the only obligations the mount's discharge accepts. Every other verb's discharge still refuses `workspace.mask`, so an obligation attached to any other request denies. Two engines that attach different `workspace.mask` params conflict under `merge_obligations` and deny; that is accepted until a second engine exists.
6. **`maknae-authz-basic` matches its `Read` and `Write` denies through the path fold the mandatory operands use** (`maknae_config::fold_path`: on macOS, case and normalization folding, the `/System/Volumes/Data` firmlink and the `/private/{etc,tmp,var}` forms), with the same mechanism as `sensitive.yaml`: the pattern as written against the path as given, then the folded and mapped spellings. This holds for every file verb, the mount's deny on the root and its mask set included. Allows match as written: folding a deny only refuses more, while folding an allow could grant a second file on a case-sensitive volume.

## Amendment 2026-11-22 (#694): the partition operand decides board requests

Recorded by [ADR-0040](ADR-0040-the-agent-message-board.md) decision 5. On the agent channel the partition operand decides `board.post` and `board.read`: the kernel-stamped board key must equal the cited task's `root_tasker`, otherwise `partition: the board is outside the task's partition`, and a request that cites no task is refused with `partition: the request cites no task`. Off the agent channel, and on `board.manage`, it abstains. Both values are stamped by the kernel from one task record, so the check is defence in depth over that stamping. It still never permits. Owed, not built ([#695](https://github.com/darkhonor/maknae/issues/695)).

**Amended 2026-11-22 ([#695](https://github.com/darkhonor/maknae/issues/695)):** built, in `maknae-kernel`'s partition operand (`decide_board`). It decides `board.post` and `board.read` on the agent channel. The cited task's root tasker and the stamped board key must both be partition keys, and the board key must be a person's (`users/<uid>`); a board key that is not, a missing board key and a request with no channel attribute are `Indeterminate`, which denies. A request that cites no task is refused `partition: the request cites no task`; a board other than the root's is refused `partition: the board is outside the task's partition`; the same board abstains. A board request on the client channel abstains, as does every other non-file action. `board.manage` is not a term yet, so nothing decides it ([#698](https://github.com/darkhonor/maknae/issues/698)). The kernel also decides each post a read would return as its own `board.read` request through the whole composition, with the post's labels in the resource bag, so this operand sees every post's board key as well; no mandatory operand grants.

## Amendment 2026-11-30 (#771): an explicit `Tool(...)` deny is a `Deny` for a role without `tool.invoke`

Recorded by [ADR-0036](ADR-0036-the-tool-model.md)'s amendment of 2026-11-30, statement 10. `maknae-authz-basic` decides `tool.invoke` in this order: containment, the `tools.yaml` ceiling, then a role-level deny of the term, which stays first with its own citation. For a role with no `tool.invoke` entry, `-basic` then evaluates the subject's `Tool(...)` entries before it answers: a matching deny is a `Deny`, and one it cannot evaluate is `Indeterminate`; otherwise the answer is `NotApplicable`, as before. `guest` goes through the same pass. So an explicit deny is a `Deny` that deny-overrides keeps over any peer operand's `Permit`, where before it was an absence a peer could outvote ([#674](https://github.com/darkhonor/maknae/issues/674)'s residual 2). A role with `tool.invoke` is decided as before, denies first.

## Amendment 2026-12-23 (#874): `launch.report` is not used on the kernel-ordered path

Dated as-built amendment ([ADR-0041](ADR-0041-control-plane-transport-and-identity.md), amendment 2026-12-23, statement 12). `launch.report` is the channel action a launch helper's report is decided as, through the whole composition, on the subject of the launch it reports (#872; `maknae-authz-basic` permits it for an `admin` or `user` subject whose role holds `tool.invoke`). Since #874 only a person's rootless helper reports, on `/run/maknae/component.sock`. A kernel-ordered launch, which is every launch in `runtime.mode: rootful` and an agent's launch in `rootless`, has no `launch.report`: the runner or the agent's helper returns the outcome on the order connection the kernel opened, and the agents' component socket is removed. Such a launch is decided as `tool.invoke` when it is ordered, and decided again as `tool.invoke` when its subject reattaches after a kernel restart, where the permit's obligations are discharged as on the fresh path. Its outcome is recorded as `launch.outcome`, which is not decided ([ADR-0019](ADR-0019-audit-record-model.md), amendment 2026-11-30, corrected 2026-12-23). No operand's model changes.

*(Corrected 2026-12-28, [#881](https://github.com/darkhonor/maknae/issues/881), [ADR-0041](ADR-0041-control-plane-transport-and-identity.md), amendment 2026-12-28: `launch.report` is removed. No launch helper reports to the kernel, `maknae-authz-basic` has no rule for the term and no `launch` action class, and a policy file that names it is refused at load as an unknown term.)*
