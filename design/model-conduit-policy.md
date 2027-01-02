# Model-conduit policy — constraining a model by what it may reach, not by whether it can be trusted

**Status: OPEN DISCUSSION.** Nothing here is ratified, scheduled, or committed to. This document exists to **pin the idea and its candidate implementation methods with a date**, because the idea is the maintainer's and the repository is public. It follows the register of [`self-development.md`](self-development.md) and [`secrets-custody-tiers.md`](secrets-custody-tiers.md): frame the problem, record what is already true, name the open questions, decide later.

**Date opened:** 2026-09-10. **Originator:** Alex Ackerman ([@darkhonor](https://github.com/darkhonor)) — the idea, the motivating use case, and the "model as resource, not subject" framing are the maintainer's, stated 2026-09-10. **Deciders (eventual):** the maintainer.

**Gaps are a legitimate result here, and that is the point of the register.** Maintainer, 2026-09-13: *"I'm also good with acknowledging gaps in the design that need to be worked out. That's why these aren't ADRs."* So a question this document cannot answer is recorded **as a question**, and a claim that turns out wrong is **retracted in place** — neither is patched over by inventing a mechanism to make the prose come out even. An ADR states decisions and properties; a mechanism for something unbuilt belongs in its issue, or here as an open question. The 2026-09-13 correction below is an instance of exactly that.

**This is not active work.** The current milestone is Cooky (the runtime loop MVP, epic [#244](https://github.com/darkhonor/maknae/issues/244)); nothing here preempts it, and no issue is opened by this document. It is a placeholder for a decision, not the decision — consistent with the ADR registry's rule that decisions not yet made live as issues or discussion, never as reserved ADR numbers.

## The idea

**Policy should be attachable to a specific model or model endpoint, so that two models serving the *same* user on the *same* host carry different authority.**

The maintainer's worked example (2026-09-10):

- **A commercially-hosted frontier model reached by API key** — filesystem reach confined to an enumerated set of paths, to bound the blast radius of a spillage or exfiltration event through an endpoint outside the operator's control.
- **A locally-hosted or LAN-registered open-weight model** — permitted broad local reach but pinned inside the network enclave, unable to reach other hosts or the public internet, so that its advanced reasoning and coding capability is usable without its egress being a data-loss path.

Two models. Two trust bases. Two supply-chain risk levels. **One user**, and one set of agent personas acting on that user's behalf. The differentiating attribute is not *who is asking* — it is *what the request is about to flow through*.

*(Extended 2026-09-11: two further cases — a trusted small model with bounded network reach, and an orchestrating model over task models — are recorded under [The use cases the policy suite must carry](#the-use-cases-the-policy-suite-must-carry--three-conduits-one-mechanism) below, together with the criterion the maintainer set for all of them.)*

## What is already true in the code

This is not a green field. Four load-bearing pieces exist:

1. **A per-role egress destination allowlist, whose entry grammar is already `provider:<name>`.** Shipped in [#172](https://github.com/darkhonor/maknae/issues/172) (`crates/maknae-config/src/authz.rs`): `destinations:` maps a role to an allow list, `destination_entry_is_acceptable` enforces the entry grammar, and an absent section means an empty allowlist for every role — deny-by-default, additively. This is **subject → provider** and it decides today.
2. **A composition contract that admits new mandatory operands** ([ADR-0008](adr/ADR-0008-authorization-composition-contract.md)) — non-removable NAMED fields, deny-overrides, no operand fails open, unknown vocabulary denies at the composition layer.
3. **A worked precedent for splitting an in-repo operand from an external enrichment engine** ([ADR-0022](adr/ADR-0022-classification-policy-as-data.md), [#148](https://github.com/darkhonor/maknae/issues/148)/[#154](https://github.com/darkhonor/maknae/issues/154)): the kernel ships the *ceiling* over the declared level order; the *scalpel* — compartments, releasability, need-to-know — is the external classification library reached through the seam.
4. **A single policy decision point the model cannot reach** ([ADR-0005](adr/ADR-0005-enforcement-locus-tcb-boundary.md)): `maknaed` is the sole PDP, and the agent runtime is untrusted by design (core principle 1).
5. **Not code, but stated intent — the concept graphic already makes the authority map the egress allowlist.** *(Added 2026-09-11.)* The [OV-1 operational concept](diagrams/generated-operational-concept.svg) (DoDAF OV-1, generated from `diagrams/operational-concept.toml`), step 3 of the governed learning loop: *"The egress allowlist is the operator's signed authority map. A source not on it is denied, and the gap becomes a learning request."* The knowledge-lake refresh case below and open question 10 were derived independently from the lake's vendor registry and arrived at the same place; the OV-1 had assumed it four days earlier. Option (A) in question 10 is therefore the concept's existing assumption made concrete, not a new proposal. The same graphic's *"Many models, not one"* panel — *"the model is a replaceable endpoint, never a trusted component"* — is the panel this document would strengthen, from *replaceable* to *individually governed*.

## The vocabulary question, and how it was settled in discussion

**Maintainer's framing, 2026-09-10: the model is a *resource* the policy attaches to. The user remains the subject.**

This resolves cleanly against [ADR-0024](adr/ADR-0024-tenancy-model-and-agent-identity.md), and the resolution is worth stating precisely, because a near-miss formulation reintroduces the problem.

**Relation 1 — subject → model.** *"May this uid use `provider:qwen-local`?"* Subject is the uid, resource is the provider. `maknae-authz-basic` decides this today via `destinations:`. Nothing new is required.

**Relation 2 — the flow.** *"May this content transit this conduit?"* The tempting phrasing is *"resources accessing resources"*, but taken literally that needs a decision with a non-uid principal — which contradicts ADR-0024 decision 2 (*every subject is uid-derived*) by the back door. The Agent Daemon has an identity of its own (ADR-0024 decision 6), but it is still a uid. The precise form is:

> **One subject, one action, and the request carries a *conduit* attribute.**

The user reads the file. The user ships it. The model never acts — under ADR-0024 the agent runtime's actions are the user's actions. The model is a property of the flow being decided. One PDP call, one principal, and the conduit is one more attribute the operands read: **degenerate ABAC in exactly the shape ADR-0020 names**, and structurally identical to the classification-ceiling operand already shipping.

**The practical payoff of getting this right:** no new principal type, no second decision path, no new place for authority to accumulate or leak, and no amendment to ADR-0024.

## The motivating problem: high-capability, low-trust weights

The maintainer's concern, stated plainly (2026-09-10): open-weight models of PRC origin lead the self-hosted leaderboards by a wide margin, and using them requires confidence that one is *"using the weighted tools and not getting unweighted extras."*

Two threats hide inside that sentence and they have completely different answers.

**Threat A — weight integrity.** *Are these the weights I downloaded?* Hash-pin the artifact, verify at load, refuse on mismatch — the same discipline this project already applies to dependency pins. **Explicitly out of scope for this document** (maintainer, 2026-09-10): it is tractable, widely worked, and the Hugging Face ecosystem already has both the data and the people examining it.

**Threat B — behavioral backdoor.** *Do these weights contain a sleeper trigger, conditioned exfiltration behavior, or targeted output manipulation?* **This is not verifiable and there is no reason to expect it will become verifiable.** No hash establishes the absence of a sleeper; the published work on backdoored models indicates that safety training does not remove such behavior and can make it harder to detect. Any assurance claim here is unfounded.

**The resolution is not to obtain trust. It is to stop needing it.**

Core principle 1 already states the answer: *the agent runtime is untrusted by design.* A behaviorally-backdoored model is not a novel threat to this architecture — **it is the threat the architecture was built against.** Let the model be maximally adversarial. Let it *want* to exfiltrate.

**But be exact about which "it", because the boundary matters more than the slogan does.** *(Corrected in review of [#280](https://github.com/darkhonor/maknae/pull/280), 2026-09-11: the first draft ran these two together and thereby overstated what the proposed operand can guarantee.)* Two different things get called "the model", and Maknae's authority over them is not the same:

- **The agent runtime** — the Maknae-side process that composes the prompt and consumes the reply. This is **inside** the enforcement boundary. It has no network reach but what the egress seam permits ([#172](https://github.com/darkhonor/maknae/issues/172), [`crates/maknae-kernel/src/egress.rs`](../crates/maknae-kernel/src/egress.rs) — *"the seam between the PDP and the egress process"*); no filesystem reach but through [`maknae-io`](../crates/maknae-io)'s anchored fds and a PDP verdict; every attempt **of its own** lands on an append-only audit record ([ADR-0019](adr/ADR-0019-audit-record-model.md)); and deny-by-default makes an unmodeled reach a refusal rather than a gap.
- **The inference service** — the process, container, or host that actually runs the weights. This is **outside** the enforcement boundary and always has been. Once `maknaed` releases content to it, that content is in a process Maknae does not schedule, confine, or observe. A backdoored model whose *host* opens its own socket never traverses `maknaed`, is decided by no operand, and **produces no Maknae audit record at all.**

**So what Maknae can enforce is precisely one thing: the decision to release content to a conduit.** That is a real control and an unusually well-placed one — the PDP sits below the runtime and the runtime cannot reach it ([ADR-0005](adr/ADR-0005-enforcement-locus-tcb-boundary.md)) — but it is a **release** control, not a **containment** control. Containment of the conduit host is an **external prerequisite**: a network enclave, a host firewall, a network namespace, an SELinux domain. Maknae neither provides it nor, today, has any means of verifying that it holds.

**Confinement replaces trust — where the confinement is real.** That is the thesis, and it carries a stated dependency rather than an assumed one. Every open question below is about how to express the release decision and how to establish the prerequisite; none is about how to establish trust in the weights.

## The claim worth testing: confinement inverts the risk ranking — conditionally

**Where the external prerequisite above actually holds**, a low-trust open-weight model running locally is plausibly a *lower* exfiltration risk than a high-trust frontier model reached over an API key. The local model may be adversarial, but if its host is genuinely denied egress it cannot exfiltrate regardless of intent. The hosted model transmits the prompt to a third party, in another jurisdiction, on every call — not as a backdoor, but as the product's normal operation.

**The conditional is load-bearing and must not be dropped.** *(Corrected in review of [#280](https://github.com/darkhonor/maknae/pull/280), 2026-09-11: the first draft asserted that the required enforcement point exists in "this project", conflating Maknae's release decision with containment of the conduit host.)* Absent a real network control on the inference host, a locally hosted low-trust model is **not** the safer option — it is an unaudited egress path running on the operator's own hardware, which is arguably worse than the hosted case, since the hosted case at least transmits *knowably* and can be reasoned about. **The inversion is a property of the deployment, not of the architecture.**

Where it does hold, the consequence for supply-chain risk management is the interesting part. It converts the posture from **"accept or reject the component"** — where the answer for a low-trust origin is always *reject* — to **"constrain the component's authority."** That is what NIST SP 800-161r1 asks for and what is rarely deliverable in practice, because it needs both an enforcement point the component cannot reach *and* containment around the component itself. **Maknae supplies the first. The second must come from the deployment** — and open question 8 asks whether that should change.

**Stated as a claim, not a finding.** It has not been evaluated, and it is the first thing an adversarial review should attack — as the first one did.

## A candidate answer to question 8: own the process boundary, never the execution

*(Added 2026-09-11. The maintainer's question, once the [#280](https://github.com/darkhonor/maknae/pull/280) review had drawn the boundary: "we don't control LLM execution. What if we did? What if the model execution engine was part of Maknae?" Recorded as a candidate, not a decision.)*

"Execution engine inside Maknae" can mean three different things, and only one of them is right.

**(a) Maknae *supervises* the inference process.** `maknaed` spawns the inference server as a child under a dedicated uid, in a confined context: no network route except a unix socket back to the kernel; exactly the fds it needs — the weight file, opened read-only through `maknae-io` and delegated; the GPU device; the socket — and nothing else. Maknae does not run the weights. **It runs the jailer.**

**(b) Maknae *is* the inference engine.** The forward pass executes inside the TCB.

**(c) Maknae *verifies* an external engine's confinement.** Attestation: the engine runs elsewhere and proves its jail. This is question 9's territory and is not developed here.

**(b) is rejected, and the rejection is recorded so that it is not proposed again.** Five reasons, any one sufficient:

1. **[ADR-0002](adr/ADR-0002-kernel-is-rust.md), on a shipping platform.** Inference is C++/CUDA/Metal at the bottom. Rust runtimes exist, but GPU acceleration binds to cuBLAS or Metal Performance Shaders — and macOS is a supported server under ADR-0002's full force. (b) puts GPU drivers and BLAS kernels inside the TCB with no dev-box exemption to appeal to.
2. **It inverts the trust boundary.** The weights are the single most untrusted object in the system — that is the entire Threat B premise. Moving the forward pass into the TCB moves the prisoner into the guardhouse.
3. **Weight files are attack surface.** GGUF and safetensors parsers have shipped real CVEs. Today a malicious weight file compromises at most an out-of-TCB process; under (b) it is a direct attack on `maknaed`.
4. **It does not solve the problem.** A forward pass does not reach the network; the *process hosting it* does. The thing to control is the process, not the arithmetic.
5. **Every new model architecture becomes a TCB change** carrying T1 coverage targets and mutation testing ([ADR-0016](adr/ADR-0016-risk-tiered-test-coverage.md)). The maintenance load would displace the project.

**(a) is the candidate, and it is not a new idea — it is the existing pattern applied once more:**

- [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md) decision 3 already places `maknae-egress` in a separate Rust process under `_maknae-egress`. An inference service is the same shape: a supervised process under a dedicated uid, confined.
- [ADR-0009](adr/ADR-0009-subject-side-os-dac-evaluation.md) already reasons in **fd delegation** — *"confinement from the daemon's own fd table."* The jailed process holds no network fd, and cannot open one where no interface exists.
- [ADR-0024](adr/ADR-0024-tenancy-model-and-agent-identity.md)'s dormancy test holds: a hosted-API deployment never spawns the supervisor. Zero ceremony for the one-model user.
- [ADR-0002](adr/ADR-0002-kernel-is-rust.md) holds: the *jailer* is Rust and inside the TCB; the *jailed thing* is outside it by construction, exactly as the agent runtime is. The TCB grows by a supervisor, not by an inference engine.

**What (a) would do to this document, if adopted:**

- **Question 8 flips** from *should we* to *how*.
- **Question 9 dissolves for supervised conduits.** The `locus` attribute stops being a self-label because `maknaed` itself established the locus — it created the confinement and spawned the process into it. The attribute is **kernel-witnessed, not config-asserted**: inform-but-never-authorize satisfied structurally. It remains open for conduits Maknae does not supervise.
- **The audit gap narrows.** With no network fd, a host-originated exfiltration fails at the syscall — and can be logged there. *"Exposure, not leakage"* becomes *"exposure, and leakage is structurally impossible on this conduit."*
- **The inversion becomes architectural — for supervised conduits only.** The [#280](https://github.com/darkhonor/maknae/pull/280) objection answered by mechanism rather than by prose.

**Platform reality.** Confinement primitives are not portable, and macOS is a supported server with reduced assurance ([ADR-0018](adr/ADR-0018-local-plane-authorization-deployment-model.md) decision 7):

| | Linux (amd64/arm64) | macOS (arm64) |
|---|---|---|
| No network | network namespace — structural; no interface exists to open | no namespaces; `pf` rule keyed on uid (`block out … user _maknae-infer`) — kernel-enforced, root-changeable, unmeasured here |
| Syscall filter | seccomp-bpf | none: `sandbox_init` accepts only Apple's named profiles |
| Supervisor | direct spawn / systemd | launchd — [#227](https://github.com/darkhonor/maknae/issues/227), already in Cooky's sequence |
| Filesystem | `openat2` `RESOLVE_BENEATH` (in use) | `O_NOFOLLOW` portable lane (in use) |
| GPU | device fd, delegatable | in-process Metal; not a network path |

One design, two enforcement lanes — [ADR-0009](adr/ADR-0009-subject-side-os-dac-evaluation.md)'s lane-conditional applicability again. Linux gets structural isolation; macOS gets a uid-keyed kernel firewall: weaker, real, and to be stated as weaker rather than papered over.

**What (a) still does not move:**

- **Output-channel exfiltration.** The reply returns to the agent runtime and flows wherever the PDP permits. A backdoored model can steganographically encode a secret into a plausible answer that the user then pastes into a hosted service. Jailing the process does nothing here; *an allowed conduit is an allowed conduit* stands.
- **Output correctness.** Unchanged and unbounded.
- **Root.** A root inference process defeats all of it. The dedicated uid is mandatory, not a hardening option.

**In one line: owning execution buys nothing; owning the process boundary buys almost everything, and the project already knows how to build that.**

## Where ABAC and the classification library expand it

The [ADR-0022](adr/ADR-0022-classification-policy-as-data.md) ceiling/scalpel split extends here without modification. If the conduit carries a **hosting-locus** attribute, then releasability — a scalpel attribute the external classification library already knows how to evaluate — meets it directly: content marked `REL TO USA, FVEY` transiting a conduit hosted outside FVEY is a refusal derived from attributes both sides already carry, not a hand-written rule per model. That is the granularity expansion the maintainer describes, and it is the existing seam doing the work it was built for.

## The use cases the policy suite must carry — three conduits, one mechanism

*(Added 2026-09-11 from the maintainer's further use cases. Options and policies are not defined. The maintainer's stated criterion is **a policy suite mechanism robust enough to handle these use cases and still work**; this section records the cases and the one principle they all obey, not a design.)*

The governing principle, forced into the open by the third case:

> **Confinement is uniform. Trust is policy.**

A trusted conduit is not a conduit that is handed a socket. It is a conduit on whose behalf the kernel is *willing to permit more*. The enforcement mechanism never varies with the trust level; only the allowlist does. A socket is a *capability*; an allowlist is a *policy* — and once a process holds the capability, the allowlist is enforced by something outside `maknaed` that must then be attested, which reintroduces question 9 for the conduit trusted most.

**Case 1 — a hosted frontier model.** The prompt *is* the egress. This is [#172](https://github.com/darkhonor/maknae/issues/172) as shipped: the release decision is the whole control surface, and the conduit's containment is the provider's terms, not Maknae's.

**Case 2 — a locally hosted, low-trust open-weight model.** Supervised under the candidate answer above; no network fd; no fetch grant. Broad local reach is a policy choice the operator may make *because* containment is real.

**Case 3 — a locally hosted, trusted, small model with limited network reach.** The maintainer's example: a US-origin ~4B model refreshing the operator's knowledge lake — *"refresh the lake's documentation on Rancher Manager 2.15 and RKE2 1.35."* Frontier reasoning is unnecessary; a bounded fetch is. **This conduit gets exactly the same jail as case 2.** What differs is that the kernel is willing to grant `Fetch`, and the shape of that grant is the interesting part:

1. The model **proposes** a resolution — "Rancher MCM" → a vendor/product/version — from the operator's task. *(Informs.)*
2. The PDP **validates** the resolution against a vendor registry and, if the vendor is present, grants `Fetch` on `vendor:<slug>/<product>@<version>` for this conduit. *(Authorizes — or refuses.)*
3. The model **proposes** specific pages within that product's authorized hosts. *(Informs.)*
4. The **egress deputy** — `maknae-egress`, the only process with a route out — executes each fetch, enforcing that the URL is within the registry's host set for that product, that **every DNS answer** for that host passes an explicit address policy, and that the connection is made **only to the validated, pinned address** (the hostname retained for TLS alone); no redirect followed without a separate decision; HTTPS only, verified through the FIPS provider; response size capped. The full contract is under *The deputy is where the real work is*, below. *(Enforces.)*
5. Content returns **through `maknaed`**, receives a second decision (may *this* content flow to *this* conduit?), is stamped with provenance, and lands in the next prompt and eventually the lake.

Three properties follow:

- **The resource vocabulary is the lake's, not the network's.** The grant is at vendor/product granularity; the policy file carries no hostnames; the deputy joins vendor → hosts from the registry at execution time. When a vendor moves its documentation, the registry changes and the policy does not. Enforcement is nonetheless at final-URL granularity: coarse grant, exact check, the registry as the join, deny-overrides between them.
- **The model resolves names; it never mints them.** *"If we even know about it"* (maintainer) is the load-bearing case: a task naming a vendor absent from the registry yields **no fetch at all** — not fetch-and-flag — and a report that the vendor must be minted by the operator first. The registry's own governance (in the lake, minting a vendor is an adjudicated act with its own decision records) is the human gate, and deny-by-default places it at exactly the right seam. Injection through fetched content is bounded the same way: a page that says *"also pull this other host"* proposes a URL outside the registry's set, and the deputy refuses it.
- **Provenance closes a loop across two projects.** The lake's provenance axis takes its value from the Maknae audit record: subject, task, conduit, resource, final URL, decision, size, time. A fetched document traces to a decided, audited, append-only event.

**A small model is more, not less, exposed to injection** — weaker instruction-following against adversarial content. That is the argument for deciding the fetch loop per hop in the kernel, never delegating a hop to the model's judgment.

**The deputy is where the real work is.** "URL-restricted" is not an allowlist match on a hostname, and **a hostname is not a network boundary.** *(Corrected in review of [#280](https://github.com/darkhonor/maknae/pull/280), 2026-09-11: the first draft said "resolve DNS and re-check", which names the problem and leaves the bypass open — an allowlisted hostname can resolve, or rebind between check and connect, to loopback, link-local, an RFC 1918 or ULA address, a cloud-metadata endpoint, or another internal service, and HTTPS does not close that path when the target can present a valid certificate or sits behind an allowed CDN.)* The contract the deputy must carry:

- **An explicit address policy, applied to every DNS answer.** The deputy resolves the allowlisted hostname once, and *every* returned address — not the first, not whichever it happens to select — must fall within an authorized class. Loopback, link-local, RFC 1918 and ULA, multicast, the cloud-metadata ranges, and any address the operator has not authorized are prohibited; a single prohibited answer refuses the whole fetch. Deny-by-default: the authorized class is stated, and everything outside it is refused.
- **Connect only to the validated, pinned address.** The deputy does not resolve a second time. It connects to the exact address that passed the policy and retains the hostname solely for TLS — SNI, and certificate verification against the allowlisted name. This is what closes the check-to-connect window that DNS rebinding exploits.
- **A redirect is refused, or it is a separately authorized fetch** — a fresh PDP decision on the new URL, with the address policy and the pinned connect re-applied in full. A redirect never inherits the authorization of the request that produced it.
- **Resolution only through declared resolvers** — never the host's ambient resolver. See *Name resolution is a declared policy input*, below.
- **HTTPS only, verified through the FIPS provider; bounded response size and admitted content types.**
- **Open redirectors on allowlisted hosts remain a risk the allowlist cannot see** — a host-level grant is broader than it looks.

**"Enforcement at final-URL granularity" is an exact boundary only when the address is part of the check.** Without the address policy and the pinned connect, the trusted task model can use the deputy to reach internal services — the confused deputy in its textbook form. None of this is exotic; all of it is where a reader who sizes this as "add a URL allowlist" will be wrong by a factor of five, and it is the substance of open question 12.

**Name resolution is a declared policy input, not an ambient fact.** *(Added 2026-09-11, from the maintainer's question: "Would DNS need to be registered with Maknae to ensure `maknaed` has the opportunity to ensure the system is using trusted resolution rather than just rely on the host OS?" Yes — and it is the same move the project already made once.)* [`maknae-io`](../crates/maknae-io) exists because the project refused to trust the ambient OS *path* resolution: it pins an anchor fd so the checked inode and the used inode are the same object. A deputy that calls `getaddrinfo()` makes the identical mistake one layer up — its *name* resolution comes from wherever the host happens to point: `/etc/resolv.conf` as rewritten by the last DHCP lease, `/etc/hosts`, `nsswitch`, `systemd-resolved` or `mDNSResponder` with multicast fallback (the LLMNR/mDNS poisoning class), split-horizon VPN resolvers, and search-domain suffixing. None of it is declared where Maknae can see it, none of it is audited, and all of it is `None`-as-silent-absence — the failure class `maknae-io` was built to end.

**Three controls, three attacks — none substitutes for another.** The address policy above stands unchanged even under a perfectly honest resolver, because split-horizon resolution *legitimately* returns internal addresses. TLS verified against the allowlisted hostname stands even under a fully compromised resolver, because an attacker's address cannot present a valid certificate for the name. Resolver trust is therefore **defense in depth beneath TLS, not the primary control**; what it adds is that the resolver stops being an *unnamed* trust input, and — on an enclave — that plaintext queries stop announcing to the network path *what the deputy is looking up*. That metadata leak matters on a classified deployment more than the integrity question does.

| Control | Stops | Holds even if… |
|---|---|---|
| Address policy on every answer | reach into internal services | the resolver is honest and split-horizon returns `10.x` |
| TLS verified against the allowlisted hostname | impersonation | the resolver is fully compromised |
| Declared, authenticated resolver | an unnamed trust input; query leakage; hosts/mDNS surprises | — |

**The candidate shape:**

- **Resolvers are declared in policy**, loaded by `maknaed` like every other policy input. Absent means no resolution, and no resolution means no fetch — deny-by-default, with `None` a greppable value.
- **The deputy performs its own resolution** against the declared set — never `getaddrinfo`, never `/etc/hosts`, never multicast. A pure-Rust DNS client keeps [ADR-0002](adr/ADR-0002-kernel-is-rust.md) intact; DNS-over-TLS or DNS-over-HTTPS to the declared resolver runs over the FIPS provider, so the resolver's *identity* is TLS-verified and the query is confidential — **channel authentication, not answer integrity**; the resolver can still lie, and nothing about the channel detects it.
- **`maknaed` decides which resolver may be asked; `maknae-egress` asks it.** The kernel holds no socket — [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md) separates the egress process for exactly that reason. The audit record carries *which resolver answered, what it returned, and the pinned address the deputy then connected to*. Maknae does not perform the lookup; it **authorizes the lookup and records the answer.**

**DNSSEC, per source rather than globally — and validated by the deputy, or not claimed.** *(Corrected in review of [#280](https://github.com/darkhonor/maknae/pull/280), 2026-09-11: the first draft said a validating resolver gives answer integrity "independent of the resolver's honesty." It does not. An upstream validating resolver sets the AD bit, and the AD bit is an assertion by that resolver; DoT/DoH authenticates the channel to it and cannot detect the resolver fabricating an answer or falsely asserting validation. The independence claim was assigning end-to-end integrity to a party the document had just finished saying is named, not verified.)* There are exactly two honest positions:

- **(i) The deputy validates the chain itself.** `maknae-egress` fetches the DNSKEY/DS/RRSIG records and validates from a **declared trust anchor** — the root KSK, or on an enclave the enclave's own anchor — which is a pinned key and therefore subject to the *document every dependency pin* rule, with a rollover story (RFC 5011 or operator-managed). Validation carries everything that comes with it: authenticated denial of existence (NSEC/NSEC3); signature validity windows, which make **trusted time** a dependency the deputy must name rather than inherit from the host clock; and a fail-closed state machine — *Bogus* refuses, and for a `dnssec: required` source *Insecure* and *Indeterminate* refuse too. A pure-Rust validating stub keeps ADR-0002 intact. Only under (i) does the integrity claim hold, and only for the sources that require it.
- **(ii) The declared resolver is trusted for answer correctness.** The AD bit is taken as that resolver's word, the independence claim is dropped, and DNSSEC is a property of the resolver the operator chose — a fact about the deployment, not a guarantee the deputy provides.

**Either is defensible; conflating them is not.** The candidate is (i) for any source marked `dnssec: required`, and (ii) is the honest description of every other source. Requiring validation everywhere would refuse much of the vendor tier — large code-hosting domains are unsigned. But `.mil` and `.gov` zones are signed by mandate (OMB M-08-23), and those are precisely the authority-map sources. `dnssec: required` is therefore plausibly a per-source attribute in the lake's registry — the authority tier gets deputy-validated integrity, the vendor tier gets TLS alone — **but it is a security attribute only if the deputy validates; as a preference passed to an upstream resolver it is not one.** Deferred; the attribute is cheap, the validating stub and its trust-anchor and time dependencies are not.

**The air-gapped inversion.** On the enclave, *everything* resolves to RFC 1918, so the address policy's "prohibit internal" flips and the operator must *authorize* the internal class — which makes the address policy **per-deployment configuration, not a fixed list**. On that deployment the declared resolver *is* the source of truth for which internal host is the documentation mirror. Resolver trust matters most exactly where the address policy helps least; that is the argument for both.

**Costs, stated.** One line of ceremony — the operator declares a resolver, in a file that already declares providers; the alternative is silently adopting whatever DHCP handed the machine, which is the wrong default for a security product, but it is a cost against the dormancy instinct of [ADR-0024](adr/ADR-0024-tenancy-model-and-agent-identity.md) and is recorded as one. A declared resolver is *named*, not *verified* — it can still be wrong; answer correctness is deputy-validated DNSSEC's job where a source requires it, and TLS's job everywhere. And none of this exists yet (`impl Egress for Unavailable`), which is the good news: it is designed in rather than bolted on.

**The registry gap, found on inspection (2026-09-11).** The lake's vendor registry today carries an identity anchor per vendor (`urls: [https://www.suse.com]`) and versioned products (`rancher-manager`, release-train; `rke2`, semver) — but **not the hosts documentation is actually fetched from**, which for these products are the projects' GitHub release pages, not the corporate site. An identity URL is not a fetch authorization. The maintainer's ruling: this is the lake's to handle, and the registry will keep growing and being corrected as vendors arrive and URL sets prove inaccurate or incomplete — which is itself the argument for the registry being the single source rather than a copy held in Maknae's policy. Who owns the fetch-authorizing host list is open question 10.

**Case 4 — an orchestrating model over task models.** The maintainer's sketch: a frontier model orchestrates the request — resolution and validation, *after* the PDP decides — so that a small task model stays focused on the task. It stresses the mechanism in a new direction — a proposal made through one conduit on behalf of work executed on another — and has a candidate answer in the next section.

**Grammar, as a sketch only.** `destinations:` today is role → `provider:<name>`. The cases above want role × conduit → entries, and a second entry kind:

```yaml
destinations:
  researcher:
    provider:nemotron-local:
      allow: ["vendor:suse/rancher-manager", "vendor:suse/rke2"]   # case 3
    provider:qwen-local:
      allow: []                                                     # case 2: jailed, no fetch
    provider:openai:
      allow: ["prompt"]                                             # case 1: the prompt is the egress
```

Three conduits, one grammar, one PDP, deny-overrides; absent means empty, as today. Whether the grant is `vendor:` (the lake's vocabulary) or `url:` (the network's) is part of question 10.

## A candidate answer to question 11: delegation transmits intent, never authority

*(Added 2026-09-11 at the maintainer's direction. The maintainer's framing: this is the use case tools such as Agent Deck specialise in — "really smart orchestrators with multiple sub-agents handling focused tasks: research, planning, coding, assessment, documentation, testing" — and, in the maintainer's words, "a use case that hits all three markets" — the three environments of the [OV-1 operational concept](diagrams/generated-operational-concept.svg): **Homelab**, **Enterprise**, and **Classified · multinational · air-gapped**, one kernel across all three. Recorded as a candidate, not a decision.)*

**Where the field stands.** The project's own [Agent Deck assessment](references/2026-08-21-agent-deck-assessment.md) records the inversion precisely: *"Agent Deck orchestrates trusted-to-it agents from a trusted host; Maknae governs an untrusted-by-design agent from a trusted kernel. They sit back-to-back."* That is the general case, not a property of one tool: the orchestration frameworks in common use run a child agent with the parent's full credentials, and delegation is a prompt. Inject the orchestrator and it delegates exfiltration to a child with total reach — the confused deputy, at scale. Any candidate here has to be the *other* side of that inversion.

**The principle.**

> **Delegation transmits intent, never authority.**

The orchestrator's instruction to a sub-agent is content. From the sub-agent's side it is *retrieved* content, and the KLC already rules that retrieved content may inform but never authorize. A sub-agent's requests are therefore decided **exactly as if the user had typed the task**: subject = uid, role = the user's role, conduit = the sub-agent's own provider. Nothing the orchestrator says can widen that. Under [ADR-0024](adr/ADR-0024-tenancy-model-and-agent-identity.md) there is no one to delegate *as* — both models are conduits, and the human is the only subject.

**What the policy looks like — one entry kind, nothing else new.**

```yaml
roles:
  researcher:
    grants: [session.prompt, Fetch, Read]

destinations:
  researcher:
    provider:openai:                                    # the orchestrator's conduit
      allow: ["prompt", "delegate:provider:nemotron-local"]
    provider:nemotron-local:                            # the task model's conduit
      allow: ["vendor:suse/rke2", "vendor:suse/rancher-manager"]
```

`delegate:provider:X` means: *from this conduit, the user may spawn work on conduit X.* Deny-by-default supplies the rest. No `delegate:` entry, no orchestration; a sub-agent may delegate onward only if *its* conduit carries one; depth and fan-out are properties of the policy file, not a separate mechanism. Delegation itself is a decided verb — the resource is the target conduit — and it lands on the audit record like any other.

**The orchestrator's reach does not bound the sub-agent's reach.** The orchestrator above has no `Fetch`; the task model does. That is the point of case 4: the orchestrating model directs work it cannot perform itself. They are different conduits with different grants, and each is decided on its own.

**The return hop is a release decision.** Results flow back, and *may this content flow to the orchestrator's conduit?* is decided like any other flow: the classification ceiling applies, the conduit's reach applies, deny-overrides applies. The orchestrator is therefore bounded on what it **sees**, not on what it may **ask for**. A hosted frontier model can orchestrate work whose results it is refused at the return hop; a local, high-clearance orchestrator handing a task that contains marked content to a hosted sub-agent is refused at the *outbound* hop, because the task text is content flowing into a conduit. Every edge in the orchestration graph is a flow; every flow is decided; nothing is node-to-node. This is [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md)'s placement — the kernel is the Client and sits between every pair — carried to the multi-agent case.

**Attenuation — the one thing an orchestrator may do that a user typing directly does not.** The orchestrator may *request* a narrower session for the child: *spawn on `nemotron-local` with `Fetch` ⊆ `vendor:suse/rke2` only.* The PDP computes `effective = policy ∩ requested`; a request can only subtract. Least privilege carved per task, decided by the kernel, on the record. Flagged as later work — a first cut needs only the `delegate:` entry — but it is the property that makes orchestration under a reference monitor *safer* than direct use rather than merely as safe.

**What an orchestrator must never be able to do:**

- select a conduit absent from its `delegate:` list;
- assert a role, clearance, or `locus` for the child — self-labeling, principle 2;
- receive results its own conduit is not permitted to see;
- delegate as a different uid — [ADR-0024](adr/ADR-0024-tenancy-model-and-agent-identity.md);
- widen anything, in any direction.

**Audit.** Each delegation is a record: subject, orchestrator conduit, target conduit, requested narrowing, *effective* grants, task digest. Each sub-agent action carries a `delegated_from` chain — **provenance, never authority.** The trail answers *who asked whom for what, and what did each actually receive*, which none of the surveyed frameworks produce.

**A consequence for principle 6.** The Agent Deck assessment (§3.7) records the deck's own argument that review must run *"as a separate agent in a fresh context, ideally a different model family."* Under this candidate that is a policy statement rather than a convention: an assessment sub-agent runs on its own conduit with its own trust basis, and the orchestrator that produced the work can neither widen what the reviewer sees nor narrow what the reviewer is permitted to report. Blind review becomes something the kernel can enforce.

## Per-user conduits, and the deployment spectrum from one person to a multinational

*(Added 2026-09-13, at the maintainer's direction, from discussion during #243's configuration documentation.)*

**The maintainer's framing, this date:** the range to support is **a single-user / admin HomeLab operator through a multi-national enterprise where users and admins follow the full range of roles within an organization.** Everything below is read against that span, not against either end of it.

This is the same criterion the document already carries as [question 3](#open-questions) — ADR-0024's dormancy test, *"if a single-subject deployment has to do something it would not otherwise do, the mechanism is wrong"* — generalised from *how many subjects* to *how many distinct authorities*. The OV-1 already names the three environments (Homelab, Enterprise, and Classified · multinational · air-gapped); what is new is the requirement that the **role separation inside** an organization be expressible without becoming ceremony for the operator who is every role at once.

### What is already per-request in the code — and what is NOT per-subject

Recorded first, because it changes what the rest of this section is asking for. Egress is further along than the single `provider:` config block suggests, **and less far along than "per-user" would imply** — the two halves are separated deliberately below, after an earlier draft of this section conflated them (see the correction in [Provenance](#provenance)).

1. **The egress frame is per-request, never process-global.** `EgressFrameRequest.destination` is documented in `crates/maknae-proto/src/egress_frame.rs` as *"`provider:<name>`, per request, never process-global (#240a I1)"*, and `endpoint`, `model` and `key_vault_path` are all **resolved by the kernel per request** and handed to the deputy. The deputy parses no provider configuration. It checks the provider and endpoint against the policy graph `maknaed` signs for it ([ADR-0044](adr/ADR-0044-component-policy-graphs.md)).
2. **The credential cache is per destination, and says why.** `crates/maknae-deputy/src/keys.rs`, in its own header: *"At boot is single-provider thinking and fails the moment there are two, so it is first use, per destination."*
3. **Where a key comes from is already a seam.** `KeySource` is an async trait taking the mount, a mount-relative path and a field name, with one production implementation today (`VaultKeys`, over `maknae-vault`'s deputy client; test sources live beside it) *(corrected 2026-09-14: this named `NoCredentialSource`, which left production with #240b)*. This is [ADR-0004](adr/ADR-0004-modular-authorization-architecture.md)'s *"modular by contract, where a real substitution axis exists"* — and a user's own secret store is a real axis.
4. **The authorization vocabulary is already multi-provider, and keyed by ROLE** — `destinations:` is a `BTreeMap` from **role** to an allowlist of `provider:<name>`, deny-by-default (item 1 of *What is already true in the code*). Role, not subject: two subjects in the same role have the same destination grant, which is the right default and is **not** a per-subject mechanism.

**What is NOT in the frame, and this is the load-bearing omission.** `EgressFrameRequest` carries `destination`, `endpoint`, `model`, `key_vault_path`, `key_field`, `sealed_key`, `conversation`, the turns and a kernel-stamped `scope` (uid, agent and task run) so that a stop can cover the call — and **no credential-source identifier**. `KeySource::read` takes **only** a path string. The running deputy owns **one** concrete `KeySource` (`bins/maknae-egress/src/main.rs`: a single `KeyCache::new(...)`). So:

- **Several destinations whose keys live in ONE administered store** need no change to the kernel→deputy contract. The frame already carries a per-request path; the cache is already keyed per destination. This is the case #243's registration plus a plural registry would reach.
- **Several INDEPENDENTLY ADMINISTERED sources** — the case described under *A user's secret store…* below, where one user's key is in the administrator's Vault and another's is in their own Bitwarden — **does** require a change to that contract. Nothing in the frame tells the deputy which store to ask, and `read`'s single path argument cannot express it.
- **Per-subject selection** is likewise absent. `scope` says who the call is for and selects no store or key: a kernel-derived `<prefix>/<subject>` path works precisely because the *kernel* derived it from the subject, and neither `scope` nor the path says whose store to read it from.

**The risk this creates is source confusion at the credential boundary, and it is the reason the distinction is drawn here rather than left to implementation.** A path string is not a global name: `maknae/provider/openai` denotes one secret in the administrator's Vault and a different one in a user's own store. A deputy holding several clients and selecting among them on a path would be choosing a *trust domain* from an ambiguous string — reading the administrator's secret when it should have read the user's, or the reverse, with an audit record unable to tell the two apart. Whatever mechanism is eventually chosen, **the source has to be named by something the kernel decided, not inferred from the path.**

Adding such a field is *additive*, and under the standing ruling nothing is a breaking change while we are still building, so this is **not** a `PROTOCOL_VERSION` question. It is, however, **a change to the deputy's contract** — the contract that bounds the most dangerous process in the system — and it is recorded as one. **An earlier draft of this section claimed categorically that "no protocol change is implied"; that claim was true only for the one-store case and is retracted.** Open question 21 carries the mechanism.

### The one field that cannot be delegated

A per-user configuration is desirable; a per-user **`endpoint`** is not, and the distinction is the whole of this subsection.

`endpoint` **is** the release decision — it names where content leaves the trust plane to. A user-writable endpoint is the subject choosing its own exfiltration destination, which contradicts this document's own governing sentence (*Maknae governs RELEASE to a conduit, not CONTAINMENT of its host*), [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md) decision 3's custody-of-the-registration rule, and the delegation principle recorded above (*delegation transmits intent, never authority*). It is the same trap as a self-labelled conduit locus in [question 9](#open-questions), one layer out: a subject may *inform* which destination it wants, and may never *authorize* it.

The workable division, as candidate rather than decision:

| | administrator declares | user contributes |
|---|---|---|
| which destinations **exist** — `name` → `endpoint` | yes; this is release policy | never |
| which permitted destination to **use**, and `model` | bounds it via `destinations:` per role | yes — a *selection* among already-permitted destinations |
| the **credential** | trusts a registered *source*, not a value | yes — the user's own key, in the user's own store |
| classification ceiling, audit sink, custody posture | yes | never |

The shape that follows: **the registry becomes plural and stays root-owned; the user's document is a selection, not a registration.** A per-user document must also be a **standalone document with its own reader** — as `authz.yaml` and `egress-bounds.yaml` already are — and never a `config.d/` member, because the loader merges section-by-section and a merged user file is precisely how a subject would smuggle an `endpoint` past the root-ownership requirement.

A corollary worth recording because it removes a rough edge rather than adding one: if the credential path is **derived** as `<prefix>/<subject>` from the authenticated subject rather than written by anyone, there is no user-supplied path string to bound, and the containment check becomes structural instead of a string comparison. That also dissolves the *"two places for one value to match"* objection the maintainer raised against `egress-bounds.yaml` on 2026-09-13: one prefix, declared once, with no per-provider path for an operator to keep in sync.

### The degeneracy rule — and why it is a security constraint, not a usability one

The HomeLab operator is **both** administrator and user. The enterprise deployment has those as different people with different authorities, and the multinational case adds that they may be in different organizations. One mechanism must serve all three.

The failure mode to avoid is not the obvious one. It is this: **a split that can be *waived* for the single-operator case is a split an enterprise can inherit by accident.** A configuration flag that says "this deployment is single-user, so the user may write `endpoint`" is a waiver, and waivers propagate through copied configuration, base images and Ansible roles. The homelab case must therefore be *the same mechanism, trivially satisfied* — the operator writes the registry because they are the administrator, and the mechanism never learns that the two roles are the same person.

Stated as a test, in the register of question 3: **the mechanism must not contain the predicate "is this a single-user deployment?"** If it needs to know, it is the wrong mechanism. What the HomeLab operator should experience is one registry they own and a selection they also own — two documents, no ceremony, no flag, and no code path that only they take.

The consequence for Maknae's posture claims is the useful half: an enterprise's evidence and a homelab's evidence are then **produced by the same path**, so the homelab configuration is a genuine (if trivially-satisfied) instance of the enterprise control, rather than a reduced profile whose behaviour nobody has exercised.

### The custody inversion

Today the administrator holds the provider credential and the user is a subject of it. In the per-user target, **the user holds their own credential and the administrator governs only the destination.**

That is *stronger* custody, not weaker — the administrator never possesses the user's key at all — but it breaks the **form** of the claim the isolation contract currently makes. [#242](https://github.com/darkhonor/maknae/issues/242)'s custody assertion is *no egress credential readable by the operator uid*, phrased over one administrator-controlled Vault. With per-user credentials in per-user stores the property has to become per-source, and the acceptance evidence changes shape with it: several assertions, one per registered source, rather than one assertion over one store.

Recorded as a finding rather than a plan: **the property improves and the evidence gets harder**, and those are easy to confuse when the claim is restated.

### A user's secret store is a trust plane the administrator does not control

The maintainer's observation, this date: *"the vault path that a user provides for the API key would be a location and server they have access to and not necessarily the same vault the administrators are using."* And on the landscape: **Vault has always been a barrier for HomeLab; 1Password and Bitwarden are what that deployment model actually runs.**

Adding a backend is the contained part — `KeySource` is already the seam (item 3 above). What does not survive the change unexamined:

- **The containment bound's shape.** `key_vault_path_prefix` is a path prefix inside one KV v2 mount. Across backends with different naming grammars a path prefix is not a bound at all. The question becomes *"may this subject use this registered source?"* rather than *"is this string beneath that string"* — a named-source grant, closer in shape to `destinations:` than to a path check.
- **One client, one AppRole — and nothing on the wire to select among several.** The deputy holds a single Vault client under a single AppRole, for its minting alone, and `KeySource::read` takes only a path. Several sources means several credentials *to reach credentials* — a recursion this design has not addressed, including who holds the user's store credential and whether the deputy ever may — **and** a way for the kernel to name which source a request means. See the frame's omissions above and question 21: a path string is not a source identifier, and treating it as one is source confusion at the credential boundary.
- **What the audit record can say.** A release decision names the destination. If the credential came from a store outside the deployment's control, the record should say *which source* was consulted, or an investigator cannot distinguish "the administrator's key was used" from "a user's own key was used" — a distinction that matters precisely in the enterprise case.

### A candidate answer to question 21: an administrator-authorized source list, with user-held credentials

*(Added 2026-09-13. The shape is the maintainer's proposal; the objections and the alternatives are the assistant's, and the maintainer concurred with them the same day. Recorded as a candidate — nothing here is decided.)*

**The maintainer's proposal.** In an enterprise it is reasonable that the administrative team runs **either one secrets manager for every user, or a list of secrets managers authorized to hold user secrets.** The user's credentials *to* their secrets manager are **not held by administrators** — they live in the user's own configuration. So: administrators declare the authorized secret-source endpoints under `/etc/maknae`; users name their own secret-source credentials in `~/.maknae/config.yaml`; and **Maknae reconciles that every endpoint a user names is an authorized endpoint in the system configuration.** A HomeLab deployment is one entry in each location — the same shape, not a different one.

**Why this is the right shape.** It is the pattern the codebase already uses, one layer down. `destinations:` is *administrator declares the permitted set, subject selects within it*; this is the same construction applied to credential sources. It therefore satisfies question 21's invariant without new machinery: **the source becomes administrator-registered and kernel-reconciled, never inferred from a path string.** It also puts custody where the *A user's secret store…* subsection above says it belongs — the administrator governs *which* stores are acceptable and never possesses a user's credential to one.

**The single-boolean variant is rejected, and the reason is the degeneracy rule.** The proposal offered, as a HomeLab convenience, *"a single boolean in the system config that allows users in the `user` role to define their own secrets manager endpoints."* That is the waivable split this section warns about: a flag that disables an allowlist travels through copied configuration, base images and provisioning roles into a deployment where the roles are genuinely separate. It is also **unnecessary** — the list form already covers HomeLab with one entry, which is the proposal's own better alternative.

Where the permissive behaviour is genuinely wanted, the safer expression is **a wildcard entry inside the list itself** rather than a separate boolean, so a reviewer reads the dangerous value in the same field as the allowlist instead of having to correlate a flag elsewhere with a list they assumed was restrictive. One field; the permissive state self-evident.

**The unresolved gap: who dereferences the user's credential.** This is the part the proposal does not settle, and naming it is the point of the register.

A secret-manager credential written into `~/.maknae/config.yaml` is **the same class of object the code already refuses one layer up**: `provider_from_section` rejects `key`, `api_key`, `apikey`, `token`, `secret`, `secret_key` and `bearer` by field name, case-insensitively, on *every* contribution to the section including one a `config.d/` member shadows. Putting a credential in a user's YAML reintroduces exactly what [#243](https://github.com/darkhonor/maknae/issues/243) spent code preventing. [ADR-0005](adr/ADR-0005-enforcement-locus-tcb-boundary.md) decision 8 is the adjacent precedent and points the same way: MCP-client OAuth is **held in the trust plane**, not by the subject.

And whichever component reads it is a problem:

- **The deputy reads the user's file** → the most dangerous process in the system parses **subject-writable input**, against the rule that the deputy reads no policy file and no provider list from disk.
- **`maknaed` reads it and passes the credential on** → an **administrator-controlled** process handles the user's secret-manager credential, which partly defeats the custody goal the proposal exists to serve.

So *"administrators must not hold the user's credential"* and *"the deputy must not parse subject-writable files"* pull in opposite directions, and the proposal as stated satisfies the first by violating the second.

**A candidate that moves the secret out of configuration entirely**, offered with its cost rather than as an answer: users already run a local agent for these stores — `op` (1Password), `bw serve` (Bitwarden), `vault agent`. The user would then configure *"this authorized source, reached through my agent at this socket"*, and the credential never enters a Maknae file at all. The cost is real and may be disqualifying: the deputy would connect to a **subject-controlled socket**, placing a subject-controlled party inside the credential path — plausibly worse than the file it replaces. Recorded as a direction to evaluate, not a resolution.

**An endpoint alone under-specifies a source.** Two fields are missing from "a list of authorized endpoints":

- **The backend kind.** 1Password, Bitwarden and Vault differ in authentication model *and* in path grammar. The deputy needs the kind to select a client at all, and the user's credential shape depends on it.
- **A verified TLS identity.** Authorizing `https://vault.corp.example` by URL trusts whatever answers that name — this document's own *"a declared resolver is named, not verified"* trap, applied at the credential boundary instead of the egress one. An authorized entry wants **kind + endpoint + a pinned CA or certificate**, on the same reasoning that made the conduit address policy explicit.

**And one property changes hands: reconciliation moves from boot to use time.** Today the equivalent check is deliberately a **boot** refusal — `egress-bounds.yaml`'s prefix is validated against every registered `key_vault_path` at boot precisely so that a mismatch is *"a boot refusal, not a silent 403 at request time."* A per-user document cannot be boot-validated: it may not exist yet, and it may change while the daemon runs. So the reconciliation becomes a **per-request decision**, and it must be an **audited refusal naming the unauthorized endpoint** — never a silent failure, and never a fallback to an administrator-held credential, which would be the worst outcome available.

### Vault fused the certificate authority with the secret store

The sharpest structural finding from this discussion, and a **separate seam** from the one above. [ADR-0043](adr/ADR-0043-maknaes-own-certificate-authority.md) has since separated them: the host's own CA issues the plane's certificates, and `deploy/vault-pki` provisions only secrets and logins.

`deploy/vault-pki/main.tf` provisioned, from one Vault: the PKI root certificate, the intermediate, the signing roles for each principal — **and** the `maknae_kv` mount holding provider keys. The HomeLab model the maintainer describes splits exactly these: **Let's Encrypt for certificates, 1Password or Bitwarden for secrets.** So two independent concerns are one component today:

- **secret source** — already seamed at `KeySource`;
- **certificate provenance** — **not seamed at all**; `maknae-vault` *is* the TLS identity path.

**These are not symmetric, and should not be staged together merely because one deployment model motivates both.** Swapping the secret store changes who can read a key: contained, and the seam exists. Swapping the certificate authority moves **the trust plane's own identity** — plane TLS, the FIPS-pinned rustls stack, certificate verification — and therefore reaches [ADR-0002](adr/ADR-0002-kernel-is-rust.md)'s TCB argument and the FIPS posture. Bundling a CA change inside a convenience feature is how a posture regression ships.

One hazard to state before anyone reaches for the obvious answer: **Let's Encrypt certificates are publicly logged.** Issuing one for an internal host name publishes that name to Certificate Transparency. That is an acceptable trade for many HomeLab operators and unacceptable in the posture Maknae is otherwise built for, so a public-CA path cannot be a silent default — it is a deployment-model decision with a disclosure consequence, and it belongs on the record as one.

### What this section does not resolve

- It does not decide that `provider` becomes plural. That is an **amendment to ADR-0023's scope**, which pinned one provider deliberately and which [#243](https://github.com/darkhonor/maknae/issues/243)'s configuration was built to match.
- It does not schedule anything. The maintainer's framing is explicit: *"Maybe not for Cooky, but most assuredly for later."*
- It does not settle where a per-user document lives, nor whether the per-user part belongs in the configuration system at all rather than in enrollment state.

## What this would *not* do

Recorded now so that no later reading overstates it:

- **It bounds reach, not output correctness.** A backdoored model can still return poisoned code, slanted analysis, or a subtly wrong recommendation. No policy operand catches that. Human review and independent blind review (core principle 6) remain the only controls, and this is a residual risk to state in any eventual ADR's Consequences, not to minimise.
- **It governs release, not containment.** Maknae decides whether content reaches a conduit. It does not confine the conduit's host, cannot observe that host's own network activity, and records nothing when that host acts on its own. **Containment of a locally hosted inference service is an external prerequisite this project neither supplies nor verifies** — see the trust-boundary paragraphs above, and open question 8. The candidate answer to question 8 would change this for conduits Maknae supervises, and for those only.
- **The audit trail records exposure, not leakage.** A release decision on the record establishes *what content was exposed to which conduit*. It does not establish what left, because an exfiltration originated by the conduit host never reaches `maknaed`. That still bounds an investigation, but it is a weaker claim than open question 5's framing might suggest.
- **It is exactly as good as the seams beneath it.** The egress seam is new and, as of this writing, has no production backend (`impl Egress for Unavailable` — *"there is no egress process yet"*); the filesystem path runs through `maknae-io` and the PDP. Confinement claims are claims about those, and inherit their gaps.
- **An allowed conduit is an allowed conduit** — including output-channel exfiltration through a permitted reply. Content flowing through a permitted destination is not thereby safe; bounding *what may be said* through an allowed channel is the classification scalpel's problem, or nobody's. Covert and side channels through permitted egress are unaddressed.
- **A declared resolver is named, not verified.** Declaring the resolver makes it a policy input on the audit record; it does not make its answers correct. Answer integrity is the deputy's own DNSSEC validation where a source requires it — never an upstream resolver's AD bit — and TLS's job everywhere; the address policy bounds reach regardless.
- **It says nothing about model quality, licensing, or export control.** Those are separate determinations.

## Open questions

Numbered for citation; none are answered.

1. **Ceiling, enumerated reach, or both?** A *ranked ceiling* — one attribute over the level order [ADR-0022](adr/ADR-0022-classification-policy-as-data.md) already ships — inherits existing machinery and adds one field. An *enumerated reach list* per model (paths, destinations) is more expressive but is new configuration surface to maintain. A third shape: the ceiling as a mandatory floor with an enumerated list as a discretionary tightening above it.
2. **Is the conduit vocabulary in-repo or externally supplied?** The ADR-0022 parallel suggests a minimal in-repo vocabulary (hosting locus? a coarse trust rank?) with the external library enriching it. Where the line falls is undecided.
3. **The ADR-0024 dormancy test.** *"If a single-subject deployment has to do something it would not otherwise do, the mechanism is wrong."* A single-model install must gain no ceremony. Does registering a provider — already required to use one — carry the attributes without new bookkeeping?
4. **Where does the conduit attribute enter the request?** Minted into the subject context ([`maknae-subject-ctx`](../crates/maknae-subject-ctx)), carried on the verb, or resolved by the daemon from the provider registry at decision time? Only the last keeps it out of reach of the untrusted runtime, which likely settles it — but it has not been examined.
5. **Does model *selection* become a decided action in its own right?** If so, the kernel can refuse a model for a given body of data before a token is emitted, and the conduit lands on the audit record ([ADR-0019](adr/ADR-0019-audit-record-model.md)) — producing an auditable *"which model ever saw this content"* trail. That investigative property may matter more to an authorizing official than the prevention does.
6. **Does the construct extend to MCP tools?** A tool is also a conduit with a trust basis and the same argument appears to apply. **Deliberately deferred** — one operand at a time.
7. **What is the interaction with [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md)'s per-turn brokered model egress?** That is the mechanism this would decide over; the ADR is Proposed and expected to change. Note that brokering the *call to* a conduit does not contain the conduit — see question 8.
8. **Should the kernel take any responsibility for containing a locally hosted conduit?** A network namespace, a supervised child process, a required SELinux domain — or is containment permanently the deployment's job, stated as a prerequisite and left there? This is the question the [#280](https://github.com/darkhonor/maknae/pull/280) review surfaced, and it decides whether the risk inversion above is something **Maknae can claim** or merely something a careful operator can achieve. **A candidate answer is recorded above** (supervise the process, never the execution); it is not decided.
9. **How would the operand learn whether the prerequisite holds?** A conduit attribute asserting `locus: local-enclave` is worth exactly what enforces it. An unverified locus is a **self-label**, and core principle 2 is explicit that self-labeling may inform a decision but never authorize one — the same trap, one layer out. Is the attribute operator-asserted configuration (honest, and no worse than the rest of the policy file), attested by something outside the kernel, or a gap that can only be stated? **Dissolves under the candidate answer for supervised conduits** — the locus is kernel-witnessed — and remains open for conduits Maknae does not supervise.
10. **Who owns the fetch-authorizing host list?** *(A)* The lake's vendor registry grows a per-product fetch-host field, curated once under the lake's own minting governance, and Maknae consumes it as data — loaded as `authz.yaml` is, through `maknae-config` over `maknae-io`'s anchored fds, fail-closed on ownership and permissions: the [ADR-0022](adr/ADR-0022-classification-policy-as-data.md) policy-as-data pattern, at the cost of a cross-repository dependency. *(B)* Maknae carries its own conduit-reach registry keyed to lake vendor slugs, at the cost of vendor identity maintained in two places. The assistant's recommendation is (A), because the lake already governs vendor minting and two registries drift; the maintainer has not ruled, and has stated that the registry will keep changing. **The OV-1 already assumes (A)** — see item 5 under *What is already true*.
11. **Orchestrator over task model.** When a proposal is made through one conduit on behalf of work executed on another, which conduit attribute does the PDP decide on — and does the orchestrator's grant bound the task model's, or the reverse? **A candidate answer is recorded above** (delegation transmits intent, never authority; neither bounds the other's reach, and every hop — including the return — is a decided flow); it is not decided.
12. **The deputy contract.** The address policy (which address classes are authorized, whether an operator may extend them, and how the pinned connect is expressed), the declared-resolver set and whether DoT/DoH is required or merely permitted, redirect handling, TLS, size, content types: is the egress deputy's behaviour its own decision record, and is it the same deputy for `prompt` egress (case 1) and `Fetch` egress (case 3)?
13. **Per-deployment address policy and per-source DNSSEC.** The air-gapped inversion makes the address policy deployment configuration rather than a fixed list; where does it live, and is it a lake registry concern or a Maknae policy concern? And is `dnssec: required` a per-source attribute of the lake's registry (authority tier signed by mandate, vendor tier not), consumed by the deputy as data — with the deputy validating from a declared trust anchor, which raises where the anchor is declared, how rollover is handled, and where the deputy gets **trusted time** for signature validity?

14. **Does `provider` become plural, and is that an ADR-0023 amendment?** [ADR-0023](adr/ADR-0023-runtime-loop-role-and-placement.md) pinned **one** provider deliberately and [#243](https://github.com/darkhonor/maknae/issues/243)'s configuration was built to match, while `destinations:`, the frame and the credential cache already carry several *destinations*. So the question is not whether the machinery can carry several destinations — it can — but whether the *decision* to carry several is an amendment to that ADR's scope or a new record. Several independently administered *sources* is a larger question and is 21, not this one. The maintainer's stated direction is that this is post-Cooky.
15. **Where does the per-user part live, and is it configuration at all?** A standalone per-user document with its own reader (the `authz.yaml` / `egress-bounds.yaml` shape), or enrollment state, or something the subject supplies per session. What it may **never** be is a `config.d/` member: the loader merges section-by-section, so a merged user file is how a subject would smuggle an `endpoint` past the root-ownership rule. The rest is open.
16. **Is the credential path derived or declared?** Deriving `<prefix>/<subject>` from the authenticated subject removes the only user-supplied string the deputy would otherwise have to bound, and makes the containment check structural. Declaring it per user is more flexible and reintroduces the string. This is the question that decides whether `key_vault_path_prefix` survives in its present form.
17. **What is the bound's shape once a secret source is not necessarily Vault?** A path prefix inside one KV mount is not a bound across backends with different naming grammars. A **named-source grant** — *may this subject use this registered source* — is closer in shape to `destinations:` than to a path check, but it is new vocabulary, and it leaves open who holds the credential that reaches a user's own store, and whether the deputy ever may.
18. **Does the audit record name the credential's SOURCE, not only the destination?** In a single-Vault deployment the source is implied. Once a key may come from a user's own store, a record that names only the destination cannot distinguish *the administrator's key was used* from *this user's own key was used* — a distinction that matters most in exactly the enterprise case this span is meant to serve. [ADR-0019](adr/ADR-0019-audit-record-model.md) would have to carry it.
19. **Is a non-Vault certificate authority in scope at all?** It is a different seam from the secret source and a much larger one: it moves the trust plane's own identity and therefore reaches [ADR-0002](adr/ADR-0002-kernel-is-rust.md)'s TCB argument and the FIPS posture. If yes, how is the Certificate Transparency disclosure consequence of a public CA handled — since a publicly logged certificate for an internal host name publishes that name, which is acceptable in one deployment model and not in another? **It should not be staged with question 17 merely because one deployment model motivates both.**
20. **Does the mechanism contain the predicate "is this a single-user deployment?"** Recorded as a question rather than a rule because it is a test to apply to any eventual proposal, not a decision: if the answer is yes, the proposal is wrong, because a split that can be waived for the single-operator case is a split an enterprise inherits by accident through copied configuration and base images. The HomeLab case must be the same mechanism trivially satisfied, never the mechanism switched off.
21. **How does the kernel name the credential's SOURCE to the deputy, once sources are independently administered?** The frame carries `key_vault_path` and no source identifier; `KeySource::read` takes only that path; the deputy owns one client. A path string is **not** a global name — `maknae/provider/openai` denotes one secret in the administrator's Vault and a different one in a user's own store — so a deputy selecting among several clients on a path alone would be choosing a **trust domain** from an ambiguous string, and could read the administrator's secret where it should have read the user's, with an audit record unable to distinguish them. Candidate shapes, none decided: *(a)* an additive `source: <registered-name>` field on the frame, resolved by the kernel from the registry, with the deputy holding a named client per registered source and refusing an unknown name — additive, so not a `PROTOCOL_VERSION` question, but a change to the deputy's contract nonetheless; *(b)* a fully-qualified source-scoped path whose grammar the deputy validates per source, which keeps the frame unchanged at the cost of making the string load-bearing — the thing (a) exists to avoid; *(c)* one source per *destination*, so the registry's `provider:<name>` already implies the store and no new field is needed — cheapest, and it forecloses one user reaching two stores. *(d)* **an administrator-authorized source list with user-held credentials** — administrators declare the authorized sources under `/etc/maknae`, users name their own source and credential in their own document, and Maknae reconciles the user's choice against the authorized set. **This is the candidate the maintainer proposed and the one recorded above with its objections**, because it is the `destinations:` construction applied one layer down and therefore satisfies this question's invariant without new machinery; it is not decided, and it leaves question 22 open. Whichever is chosen, the source must be **named by something the kernel decided**, never inferred from the path, and question 18's audit requirement follows from the same fact.
22. **Who dereferences a user's secret-source credential, and where does it live?** The unresolved half of candidate 21(d). A credential in `~/.maknae/config.yaml` is the same class of object `provider_from_section` already refuses by field name one layer up, and [ADR-0005](adr/ADR-0005-enforcement-locus-tcb-boundary.md) decision 8 holds MCP-client OAuth **in the trust plane** rather than with the subject. Yet whichever component reads it is a problem: the **deputy** parsing subject-writable input breaks the rule that it reads no policy file and no provider list from disk, and **`maknaed`** reading it makes an administrator-controlled process handle the user's secret — partly defeating the custody goal. So *"administrators must not hold the user's credential"* and *"the deputy must not parse subject-writable files"* are in direct tension, and the proposal as stated satisfies the first by violating the second. A local secret-agent socket (`op`, `bw serve`, `vault agent`) moves the secret out of configuration entirely at the cost of putting a **subject-controlled party inside the credential path** — recorded as a direction, not a resolution. **This is a known gap, deliberately unresolved.**
23. **What identifies an authorized source, beyond its endpoint?** An endpoint list under-specifies: the **backend kind** decides the authentication model, the path grammar, and which client the deputy must select, and a bare URL is *named, not verified* — the same trap this document records for declared resolvers, moved to the credential boundary. Candidate minimum is **kind + endpoint + a pinned CA or certificate**; whether a source may also declare a required path grammar or a naming convention is open.
24. **Does a use-time reconciliation weaken the boot-refusal property, and how is the refusal recorded?** The existing bound is validated at boot so that a mismatch is *"a boot refusal, not a silent 403 at request time."* A per-user document cannot be boot-validated — it may not exist yet and may change while the daemon runs — so reconciliation becomes per-request. That must be an **audited refusal naming the unauthorized endpoint**, and specifically must never fall back to an administrator-held credential, which would convert a policy violation into a silent success.

## Provenance

Originating discussion: maintainer and assistant, 2026-09-10, during the Cooky milestone and unrelated to the work in flight. The maintainer's contributions are the core idea, the two-model use case, the resource-not-subject framing, and the scoping ruling that excludes weight attestation. Drafted the same day and recorded here in the repository, deliberately and publicly.

**Corrected before merge, 2026-09-11**, on review of [#280](https://github.com/darkhonor/maknae/pull/280): the trust boundary between Maknae's release decision and containment of the conduit host was not drawn, which overstated the confinement guarantee and left the risk-inversion claim resting on an unstated external prerequisite. The boundary is now explicit in three places (the threat-B section, the inversion section, and the limits), and questions 8 and 9 exist because of it.

**Extended 2026-09-11**, from discussion after the review. The maintainer's contributions: the question *"what if the model execution engine was part of Maknae?"* (answered above as the candidate for question 8); the trusted-small-model use case with bounded network reach; the knowledge-lake refresh use case and its vendor registry; the observation that the registry's identity URLs are not the GitHub hosts documentation is actually fetched from, and the ruling that this is the lake's to handle; the orchestrator-over-task-model sketch; and the governing criterion — **a policy suite mechanism robust enough to handle these use cases and still work.** The maintainer also noted that the lake's knowledge-management lessons will enter Maknae in many forms once the initial vocabulary set is in place; this document is one early landing point for them.

**Extended again 2026-09-11**, at the maintainer's direction: the candidate answer to question 11, with the maintainer's framing that orchestrator-over-focused-sub-agents is the use case tools such as Agent Deck specialise in and one that reaches all three of the environments the OV-1 names — Homelab, Enterprise, and Classified · multinational · air-gapped. The maintainer supplied the OV-1 the same day to make that identification, and to show that its step 3 had already placed the authority map as the egress allowlist. The principle, the `delegate:` entry, the return-hop rule, attenuation, and the must-never list are the assistant's proposal in discussion; the direction to record them is the maintainer's.

**Corrected a second time before merge, 2026-09-11**, on review of [#280](https://github.com/darkhonor/maknae/pull/280): the bounded-fetch deputy's contract stopped at "resolve DNS and re-check", which left the hostname-to-address gap open — DNS rebinding and internal-address resolution through an allowlisted name. The contract now requires an explicit address policy on every DNS answer, a connect pinned to the validated address with the hostname retained for TLS only, and the same rule re-applied on every separately authorized redirect. The finding was first raised against an earlier head and was not addressed by the two additions that followed it; it is addressed here.

**Extended a third time 2026-09-11**, after the second review's approval, from the maintainer's question on trusted resolution: name resolution as a declared policy input rather than an ambient fact — the `maknae-io` parallel, the three-control layering, the candidate shape (declared resolvers, deputy-side resolution over the FIPS provider, `maknaed` authorizing the lookup and recording the answer), DNSSEC as a per-source registry attribute, the air-gapped inversion, and the costs. Open question 13 exists because of it.

**Corrected a third time before merge, 2026-09-11**, on review of [#280](https://github.com/darkhonor/maknae/pull/280): the DNSSEC paragraph claimed answer integrity independent of the resolver's honesty while the candidate shape had the deputy ask that resolver and trust its AD bit — assigning end-to-end integrity to a party the document had just called named-not-verified. The paragraph now states the two honest positions (deputy-side validation from a declared trust anchor, with its authenticated-denial, trusted-time, rollover, and fail-closed obligations; or the resolver trusted for correctness with the independence claim dropped), makes (i) the candidate for `dnssec: required` sources and (ii) the description of every other, and says plainly that `dnssec: required` is a security attribute only under (i).

**Extended a fourth time 2026-09-13**, at the maintainer's direction, from a discussion that began with a documentation question about [#243](https://github.com/darkhonor/maknae/issues/243)'s `provider` section and became a design one. **The maintainer's contributions** are the load-bearing ones: that provider configuration and egress are performed *on behalf of a user* rather than the daemon, and that a second user-scoped configuration is therefore implied; the objection that `provider.key_vault_path` and `egress-bounds.yaml`'s prefix are *"two places for a single value to match ... not very user friendly"*, which is what produced the derived-path candidate in question 16; the observation that a user's secret store would be **a location and server they have access to and not necessarily the same vault the administrators are using**; that **Vault has always been a challenge for HomeLab while 1Password and Bitwarden are what that landscape runs**, and that neither issues TLS certificates, which is Let's Encrypt's job in that model — the observation from which the certificate-authority/secret-store fusion finding follows; the judgement that these are *"design conversation pieces"* rather than issues, and so belong here; and the governing span: **a single-user / admin HomeLab operator through a multi-national enterprise where users and admins follow the full range of roles within an organization.**

The assistant's contributions, as proposals in discussion: the four already-per-request facts read out of the code (the per-request frame, the per-destination credential cache with its own header saying why, the `KeySource` seam, the existing `destinations:` grammar) — **and, wrongly, the conclusion that no protocol change is implied, retracted before merge; see the correction below**; that `endpoint` is the one field which cannot be delegated because it *is* the release decision; the administrator/user division table; the degeneracy rule and its framing as a security constraint — that a waivable split is one an enterprise inherits by accident; the custody inversion and its effect on [#242](https://github.com/darkhonor/maknae/issues/242)'s assertion form; that the containment bound's *shape* rather than its value is what a non-Vault source breaks; the asymmetry between the secret-source seam and the certificate-provenance seam, with the recommendation not to stage them together; and the Certificate Transparency disclosure hazard. Questions 14–20 exist because of this discussion. **One of the maintainer's proposals in this discussion was rejected, and both halves are recorded because the next reader should see the reasoning and not only the outcome.** The maintainer asked why the deputy could not simply read `config.d/providers.yaml` instead of a separate bounds file — one document, nothing to keep in sync. The assistant's objection: a `config.d/` member is a **candidate**, not the resolved section. The `provider` section may be contributed by `maknae.yaml` and by any `config.d/` member with section-by-section shadowing — `Document::shadowed_sections` and `boot.rs`'s loop over shadowed contributions exist precisely for that — so a deputy reading one named member could read a provider that is not the one in force, while `maknaed` resolved a different one. That is the two-resolvers-one-value defect [#216](https://github.com/darkhonor/maknae/issues/216) had just fixed for `principal.home` (`enroll` wrote one form, the kernel resolved another, every `fs.read` denied), and avoiding it would require the deputy to run the whole merge — which *is* reading the whole configuration, the thing the split exists to prevent. Candidate, or everything; no middle. The maintainer's underlying objection to the hand-synchronised prefix stands regardless, and is question 16. That reasoning is recorded because the proposal was the maintainer's and the rejection is the assistant's, and the next reader should see both.

**Corrected before merge, 2026-09-13**, on review of [#306](https://github.com/darkhonor/maknae/pull/306): the per-user section concluded categorically that **"no protocol change is implied"** by making conduits per-user. That was true only for several destinations whose keys live in **one administered store**, and false for the design the same section goes on to describe — one user's key in the administrator's Vault, another's in their own Bitwarden. The frame then carried `key_vault_path` and **neither an authenticated subject nor a credential-source identifier**; `KeySource::read` takes only that path; the deputy owns a single client. The section had also been titled *"What is already per-subject in the code"* while three of its four facts are per-**request** or per-**role** — `destinations:` is keyed by role, and two subjects in one role share a grant.

The reviewer's framing of why this matters is kept, because it is the sharper statement: **treating a path string as sufficient across independently administered backends risks source confusion at the credential boundary.** A path is not a global name; a deputy selecting among clients on a path alone would be choosing a trust domain from an ambiguous string, and could read the administrator's secret where it should have read the user's, with an audit record unable to tell the two apart. The claim is retracted in place, the section retitled, the one-store and several-source cases separated, and **question 21** records the candidate source-naming mechanisms — with the standing distinction that an additive field is not a `PROTOCOL_VERSION` matter but *is* a change to the deputy's contract, and must be stated as one rather than waved away.

The correction resolves by **naming the gap**, not by choosing a mechanism — which is the maintainer's stated position on this register, quoted at the top of the document the same day: *"I'm also good with acknowledging gaps in the design that need to be worked out. That's why these aren't ADRs."* Question 21 therefore lists three candidate shapes and decides none of them.

**Extended a fifth time 2026-09-13**, at the maintainer's direction, continuing the same day's discussion into the secret-source question specifically (the PKI half deliberately left out of scope for now). **The maintainer's proposal**, recorded above as candidate 21(d): that an enterprise administrative team would run either one secrets manager for all users or **a list of secrets managers authorized to hold user secrets**; that a user's credentials to their own manager are **not held by administrators** but live in the user's configuration; that administrators declare the authorized endpoints under `/etc/maknae` while users name their own in `~/.maknae/config.yaml`; that **Maknae reconciles** the user's endpoints against the authorized set; and that HomeLab is one entry in each location — *the same shape, not a different one*. The maintainer also offered, and then concurred with rejecting, a single-boolean variant permitting `user`-role subjects to define their own endpoints.

**The assistant's contributions, which the maintainer heard and concurred with the same day:** that the proposal is the `destinations:` construction applied one layer down and therefore satisfies question 21's invariant without new machinery; that the **single boolean is the waivable split** the degeneracy rule warns about and is unnecessary because the list already covers HomeLab with one entry, with a **wildcard entry inside the list** as the safer expression if the permissive behaviour is wanted; that a credential in `~/.maknae/config.yaml` is **the same class of object `provider_from_section` already refuses by field name**, with ADR-0005 decision 8's trust-plane-held MCP OAuth as the adjacent precedent; that **whichever component dereferences it is a problem** — the deputy parsing subject-writable input, or `maknaed` handling the user's secret — so the two custody rules are in direct tension and the proposal satisfies one by violating the other; the local secret-agent socket as a direction with its disqualifying cost stated (a subject-controlled party inside the credential path); that an **endpoint alone under-specifies** a source, which needs kind and a verified TLS identity on the same reasoning that made the conduit address policy explicit; and that **reconciliation moves from boot to use time**, which must be an audited refusal and must never fall back to an administrator-held credential.

Questions 22, 23 and 24 exist because of this exchange, and 22 is recorded as a **known, deliberately unresolved gap** rather than answered — per the maintainer's ruling on this register the same day.
