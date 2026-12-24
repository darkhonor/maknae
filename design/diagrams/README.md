# Maknae architecture diagrams

The visual catalog. Every diagram here answers **one named question, for one named
reader, in a notation with a citable specification** — so a reader can check the claim
rather than take our word for the notation.

The diagrams show Maknae's processes and communication flows: who takes part, the messages
they exchange, what each party sees and the decisions they make. They cite no tests. A test
is not a design fact, and a citation to one drifts whenever it is renamed. The test evidence
for the isolation claims lives in [`packaging/isolation-contract.md`](../../packaging/isolation-contract.md).

Issue [#196](https://github.com/darkhonor/maknae/issues/196) carries the requirement.

## Regenerate

```bash
python3 design/diagrams/generate.py                                  # all of them
python3 design/diagrams/generate.py generated-agentic-patterns.svg   # just one
```

> **Corrected 2026-09-14 (#314), and this is the correction that matters.** This block used
> to begin with `cargo auditable build … --release` for four binaries, because `dep_closure()`
> — then named `linkage()`, renamed on the second review because the old name asserted an
> artifact read it no longer performs — read `rust-audit-info` off `target/release/<bin>` and
> `sys.exit`ed when one was absent.
> That made **every** diagram — including ones whose only inputs are a TOML file and a git
> sha — require a release build of the whole shipping set. On this project that is a **FIPS
> cryptographic module build**, and on a host whose gcc the module's delocate step cannot
> handle it is not merely slow, it is impossible.
>
> **The code does not require a binary to map.** These diagrams map what the crates deliver
> and where; that question is answered by `cargo metadata`'s resolve graph, from source.
> `dep_closure()` walks `resolve.nodes` from each bin over normal-kind edges only, filtered to
> each supported target (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`,
> `aarch64-unknown-linux-gnu`), so the output does not depend on the host. No compilation, no artifacts. **A diagram is not mission-critical code and
> must never inherit its build.**
>
> **This is not the same closure the artifact read produced, and the wording that said so has
> been struck (2026-09-14, second review).** A per-target resolve is not the per-build
> resolution of a specific release artifact — features, target and profile can differ. It is the
> *intended* source graph, which is what a diagram should show; it is not a substitute for
> per-artifact evidence. See the note under the source-of-truth table for where that evidence
> lives.
>
> The proof this was real rather than theoretical: `maknae-egress` landed in #288 and had
> **never** appeared in the crate×binary matrix, because it had never been compiled on the
> box that last regenerated. Deriving from source put it there immediately.

Python 3 and nothing else — no Mermaid, no Graphviz, no npm, no `xtask`, **and no build**.
`cargo metadata` reads the manifests and the lockfile; it compiles nothing.

Generated diagrams are refreshed **on demand** and **at release, alongside the
documentation site**, so a published image is current as of the release it ships with.
Between releases, the `inputs at <sha>` stamp rendered on each generated diagram tells
you what state it was derived from.

> **The stamp names the INPUTS, not `HEAD`.** `inputs at <sha>` is the last commit that
> touched `ci/gates/lib.sh` or a manifest — the things these diagrams actually read.
> Unrelated commits do not move it, **regeneration is idempotent**, and a reviewer can
> verify by regenerating and getting byte-identical files back.
>
> A `HEAD`-based stamp cannot work here: the commit that *carries* an SVG is always one
> later than the one that produced it, so the stamp chases itself and "regenerate, then
> diff" never comes back clean. `+UNCOMMITTED-INPUTS` means an input was edited but not
> committed — the artifact then came from a state that exists nowhere in history, and
> must not be committed.

## Conformance

| Standard | Version | Release |
|---|---|---|
| UML | 2.5.1 (formal/2017-12-05) | https://www.omg.org/spec/UML/2.5.1/ |
| DoDAF | 2.02 Change 1 | https://dodcio.defense.gov/library/dod-architecture-framework/ |
| IDEF1X | ISO/IEC/IEEE 31320-2:2012 | originally FIPS PUB 184 (withdrawn) |
| Access-control matrix | B. W. Lampson, "Protection" (1971; ACM SIGOPS OSR 8(1), 1974) | https://doi.org/10.1145/775265.775268 |

**Colour is styling, never notation.** UML specifies shapes, line styles and
arrowheads; it says nothing about palette. Nothing in these diagrams requires a
project-private key to read.

**Where Maknae needs something UML does not model, it uses UML's own extension
mechanism.** `«gate:P1»` on a relationship means *a CI gate refuses this*, which is a
different fact from *this does not happen today* — and the gate name greps straight back
to `ci/gates/`. A stereotype is readable by anyone who knows UML; a bespoke glyph is not.

## The catalog

| File | Notation | Question it answers | Reader | Kind |
|---|---|---|---|---|
| `generated-tcb-components.svg` | UML component (per supported target, `«linux»` for target-specific reach) | *What is in the TCB and where does the boundary run?* | security assessor | generated |
| `generated-crate-binary-matrix.svg` | UML deployment / DoDAF SV-6 matrix | *What can each shipped artifact reach through its dependency graph, and what do the gates refuse?* | security assessor, release reviewer | generated |
| `generated-standards-profile.svg` | DoDAF StdV-1 | *Which technical standards does this claim, and what enforces each?* | security assessor, accreditor | generated |
| `generated-workspace-packages.svg` | UML package | *How do the crates fit together, and what does each pull in?* | contributor, security assessor | generated |
| `generated-read-path.svg` | UML sequence (≈ DoDAF SV-10c) | *Where does a read cross a trust boundary, and by what mechanism?* | security assessor, contributor | generated |
| `generated-credential-path.svg` | UML sequence (≈ DoDAF SV-10c) | *What can each hop see of a user's model key on one turn, and what enforces it?* | security assessor, accreditor | generated |
| `generated-tool-credentials.svg` | UML sequence (≈ DoDAF SV-10c) | *Who mints, stores or ever holds a tool's credential, by custody, and what crosses to the model?* Minted by egress or the front end, stored in the subject's own Vault tree, or brokered; placed by the launch helper or, rootful, the root runner; each hop marked with what it sees | security assessor, accreditor | generated |
| `generated-tool-invocation.svg` | UML sequence (≈ DoDAF SV-10c) | *Who decides one tool call, who launches it, what does its network reach, what does the model see, and what is reported back to maknaed?* Any tool, the same steps for `maknae` and `maknae-agentd`, rootless or through the root runner; its credential is `generated-tool-credentials.svg`. Each step marked `«live»`, `«unreachable»` or `«#N»`; `«#772»` marks a control-plane trust gap or the status file's hardening item | security assessor, contributor | generated |
| `generated-task-tool-lifecycle.svg` | UML sequence (≈ DoDAF SV-10c) | *How does an agent's task start, run and end: bindings and reach, the pull hand-off, the agentic loop and its optional exchanges, the outcome and the revoke?* Each step marked as above | security assessor, contributor | generated |
| `generated-isolation-matrix.svg` | access-control matrix (Lampson 1974) | *Which subject can read, carry or unwrap which user's credential, and by what control?* | security assessor, accreditor | generated |
| `generated-decision-cycle.svg` | UML activity (decision nodes) | *How does each `maknae-authz-*` backend layer into one decision, and in what order?* | security assessor, contributor | generated |
| `generated-data-model.svg` | IDEF1X | *What is the shape of the data we record and enforce?* | security assessor, contributor | generated |
| `generated-system-interfaces.svg` | DoDAF SV-1 | *What talks to what, across which interfaces — and which of them actually exist?* | security assessor, accreditor | generated |
| `generated-operational-concept.svg` | DoDAF OV-1 | *What is this system for?* | stakeholder, newcomer | generated |
| `generated-service-architecture.svg` | UML 2.5.1 deployment view | *What runs on the host, under which account, in which trust plane, and what may talk to what?* | contributor, security assessor | generated — solid is built, dashed is proposed or post-MVP, dotted is **vision: no ADR, no code** (see [below](#the-service-architecture-built-and-vision)) |
| `generated-agentic-patterns.svg` | UML activity partitions | *For each published agentic pattern, what does the trust boundary insert — and where is the deny path the field's diagrams omit?* | contributor, reviewer new to the project | generated — **intent, NOT authoritative** (see [`../intent/`](../intent/)) |
| `generated-control-plane-access.svg` | access-control matrix (Lampson 1974) | *On the control plane, who can read or write each channel and object, and what would #772 still change? Which cells are the trust gaps and the hardening item, and what control decides each one?* | security assessor, maintainer | generated — built state, with `PROPOSED` marking **what is not authoritative** |
| `generated-control-plane-messages.svg` | UML 2.5.1 sequence (≈ DoDAF SV-10c) | *Which messages cross the control plane, in which direction, carrying what, and what is still to decide?* | maintainer, security assessor, contributor | generated — `«live»` steps are built; steps marked with an issue and the D entries are **proposals, not authoritative** |
| `plane-architecture.svg` | UML component | *How do the three planes relate?* | onboarding, reviewer | authored — solid is built, dashed is proposed (KLC target shape) |
| `knowledge-lifecycle.svg` | conceptual | *By which route does knowledge enter, and where is it refused or held?* | onboarding | authored |
| `knowledge-position-cards.svg` | bespoke, self-describing | *For a given document and subject: can the agent use it, who must follow it, how much should we believe it — and so what is it good for?* | maintainer, reviewer | authored — **exploratory, not a decision** |
| `egress-and-tool-execution.svg` | UML component | *Under the egress design concept, which process would decide, enforce or carry each hop from a subject's tool, and which hops are built?* | security assessor, contributor | authored, a design concept and not authoritative: solid is built (tool execution on Linux; macOS is #478), dashed is proposed ([`../egress-and-tool-execution.md`](../egress-and-tool-execution.md)); «#772» marks the control-plane trust gaps on the launch reports and the confine status file's hardening item; the regions are partitions, and dashing marks status, not UML's dependency, as in the service architecture |
| `tier-state-machine.svg` | UML state machine | *How does an object enter, move between tiers and review hold, and leave?* | reviewer | authored |
| `task-lifecycle.svg` | UML 2.5.1 state machine | *What states does an agent task pass through, from submission to collection, and what moves it between them, including hold and release?* | contributor, security assessor | authored |
| `task-containment-holds.svg` | access-control matrix (Lampson 1974) | *When a person or an agent is contained, which of the tasks around them are held, and in which states?* | administrator, security assessor | authored |
| `action-vocabulary-map.svg` | bespoke, self-describing | *Which verbs are built, which are planned, and what blocks each planned one?* | contributor, reviewer | authored |

### The Service Architecture: built and vision

`generated-service-architecture.svg` draws Maknae as it installs: host packages (rpm, deb and the macOS .pkg) running as system services under dedicated accounts, `maknaed` as `_maknae` and `maknae-egress` as `_maknae-egress`, under systemd on Linux and launchd on macOS. The only containers in it are tool invocations. A containerized deployment (Compose or Kubernetes) is a possible future option, designed in [`../container-architecture.md`](../container-architecture.md); this view is the baseline it would build from.

Every node, artifact and flow carries a status, and its line style is that status:

- **Solid, built:** the `maknae` CLI, `maknaed`, `maknae-egress`, `maknae-proxy`, the Agent Daemon (`maknae-agentd`, #629; ADR-0024 decision 6, ADR-0033) with its edges to `maknaed` and to Vault, Vault, `/etc/maknae` and the `/var/log/maknae` audit trail. Also built, on Linux, is tool execution ([ADR-0036](../adr/ADR-0036-the-tool-model.md)):
  - **The launch helper** (`maknae-launch`, #755). There is one per uid, confined by `maknae_launch_t` (an agent's) or `maknae_launch_user_t` (a person's) on SELinux hosts. An agent's helper runs under systemd `maknae-launch@<uid>`; a person's runs as the user service `maknae-launch.service`. It starts a tool only from a kernel-signed obligation.
  - **Two runtime modes.** With `runtime.mode: rootless` (the default in `/etc/maknae-launch/launch.yaml`), the helper starts each tool as a rootless Podman container. An agent's helper takes each launch as an order from `maknaed`, and a person's serves the person's `launch.sock`. With `rootful`, for a host without user namespaces (#845), no helper runs: `maknaed` orders each launch to the root runner `maknae-tool-run`, socket-activated on its order and relay sockets under its own domain (`maknae_tool_run_people_t` or `maknae_tool_run_agents_t`), which admits only the kernel, checks the kernel's signature for the subject uid and starts the container as that uid. `maknae-agentd`, and a person's `maknae` on a rootful host, send each configured call to `maknaed` as a tool run and read the output `maknaed` relays.
  - **The tool container.** Either way the tool runs as `maknae_tool_t` (unconfined on AppArmor hosts), with `maknae-confine` (#811: Landlock and seccomp) as its entrypoint. Its only route out is a relay to `maknae-proxy`, and every image pull goes through the proxy.
  - **The component control channel.** A launch `maknaed` orders, from a root runner or an agent's helper, returns its outcome on the order connection, which admits only the kernel, and `maknaed` records it as `launch.outcome` (#874). A person's rootless helper reports a launch that did not start (a confine or Podman cause) to `maknaed` on `/run/maknae/component.sock`; `maknaed` binds each report to a launch it signed, decides it as `launch.report`, and records it. Nothing acts on a report. Agents have no component socket; a kernel-ordered launch reports on its order connection.
  - **The CLI is drawn «untrusted».** The same binary runs the MVP agent loop, `maknae -p`, and the agent session, `maknae agent <name>`, which tasks an enrolled agent through `maknaed`'s task verbs and collects its reports. It runs under the operator's uid, who must be in the `maknae` group to reach the `0660` socket.
  - **Vault identities.** `maknaed` logs in to Vault with its AppRole for its plane certificate. Each user's CLI logs in with userpass (`maknae login`) and mints its cli leaf with the user's token (not requested by `maknaed`; removed by #116). The Egress Daemon logs in with its own AppRole for its plane leaf, and its token also signs with Transit when `/etc/maknae/egress/minting.yaml` configures minting. Each root runner logs in with its own AppRole, and each agent's rootless helper with its agent's, for their plane leaves (#874).
  - **The prompt relay.** Shipped code still relays prompt content through `maknaed`, which forwards each `session.prompt` turn to `maknae-egress`.
- **Built, with recorded gaps:** the component control channel is not yet a trusted path. The diagram marks the people's channel and the confine status file «#772»: two gaps, one item that is out of scope, and one hardening item. A gap counts only where the model, or something it drives, can reach the channel; a person's own processes are out of scope (ADR-0036 amendment 2026-12-11, ruling 14):
  - only a person's own processes could report in their helper's place on the people's socket, which is out of scope; agents have no component socket, so `maknae-agentd` has none to report on (#874);
  - report text comes from untrusted sources (Podman's stderr, the tool's refusal), scrubbed and cut to 512 bytes;
  - a report that matches no launch is recorded unbound, not refused;
  - hardening, not a gap the model can exploit: no process the model drives can write the confine status file `/.maknae/status`. Landlock holds the tool off at ABI 3 or later, and the file is not placed below it; `ProtectSystem=strict` (RPM) or AppArmor (Debian) holds `maknae-agentd` off; `sensitive.yaml` refuses a model's file request. Its integrity rests on those controls rather than on the channel's construction.

  Separately, the front end screens each tool's output before it reaches the model, and ADR-0036 records that this assumes an intact front end. That is a recorded residual, not a #772 item.
- **Dashed, proposed or post-MVP:** designed in an ADR, `design/container-architecture.md` or an issue, with no code: the gateway and remote tasker (#117), the lake, the dreamer, and the skills and lake-data artifacts. The web UI is post-MVP. The OCI Dockerfiles in `packaging/oci` are a deferred stub (#81), not a deployment.
- **Dotted, vision:** **no ADR and no code.** These elements are unratified: a direction for future capability, not a design that exists. They are a direct-model interactive TUI, direct delivery of prompt content to the Egress Daemon, and shared and dedicated modes. ADR-0023 (Proposed) decides that the loop is untrusted and is `maknae -p`, and that a separate Rust egress process under `_maknae-egress` makes the model call at the kernel's direction. None of its decisions ratifies the vision elements; tool containers are decided by ADR-0036. Per-tasker workspaces are not drawn: a task's work lies in its tasker's partition of the agent's home (ADR-0008's partition operand, ADR-0033).

### Planned

| Product | Notation | Question |
|---|---|---|

## Three kinds, and the rule for each

**Generated** — derived from a source of truth, regenerable, conforms to a cited
notation. Never edit by hand; your edit is lost on the next run.

**Authored, standard-conforming** — hand-drawn because it encodes *intent*, which no
manifest holds. That a descriptor crosses `SCM_RIGHTS` carrying **authority but not
identity** is a design decision, not a derivable fact.

**Bespoke, self-describing** — permitted **only when the diagram carries its own legend
and its subject is enumerable rather than structural**. The test: *can a reader who has
never seen this project understand it without leaving the image?*
`action-vocabulary-map.svg` passes — it names every verb, groups them by the issue
that builds them, and shows their dependencies. A trust-boundary diagram with private colour
semantics would fail, which is why the TCB view is UML and this one need not be.

## What the generated diagrams derive from

Every rendered fact comes from something that **enforces** it, never from something that
merely describes it:

| Content | Source | Deliberately not |
|---|---|---|
| TCB membership | `ci/gates/lib.sh` — the list P1 polices | `packaging/isolation-contract.md`, a mirror that can agree with itself while both drift |
| Binary dependency reachability | `cargo metadata`'s resolve graph — normal-kind edges, per supported target, transitive | a hand-kept list, and `cargo depgraph`'s *declared* (non-transitive) edges |
| Members, binaries | `cargo metadata` | a hardcoded list |
| Standards claims | `standards-profile.toml` — curated, reviewable, every row citing evidence | prose scattered across ADRs |

> **What the matrix claims, and what it does not — narrowed 2026-09-14 on #314 review.** The
> cells are **source-level dependency reachability**: the crate is in that binary's resolved
> dependency closure. They are **not** evidence that the linker retained it. Dead-code
> elimination and features that resolve on but contribute nothing mean a reachable crate may
> put no bytes in the shipped artifact. The stronger claim — what a specific built binary
> actually links — requires `rust-audit-info` on that artifact, and this generator
> deliberately no longer makes it, because no diagram may require a FIPS cryptographic module
> build to draw.
>
> **This costs the assessor nothing, because the matrix was never the enforcement surface.**
> The refused cells come from `TRUST_CONSUMER_ALLOW` in [`ci/gates/lib.sh`](../../ci/gates/lib.sh),
> and that allowlist is policed by [`p1-manifest-lint.sh`](../../ci/gates/p1-manifest-lint.sh) —
> the sole consumer of it — on every run. The adjacent isolation claim, that no
> `PRIVILEGED_CRATES` member is reachable from any `UNTRUSTED_BINS` member, is decided by
> [`p2-invert-tree.sh`](../../ci/gates/p2-invert-tree.sh).
>
> **Worth noting, because it settles the question rather than conceding it:** `p2-invert-tree.sh`
> reaches its verdict with `cargo tree -i -e normal,build` — *source-level reachability*, failing
> closed on any cargo error. The gate that actually enforces privileged-crate isolation already
> reasons exactly the way this matrix now does. Deriving the picture from the resolve graph brings
> it into agreement with its own enforcement surface; the artifact read was the odd one out.
> **What none of these decide, stated plainly because the earlier wording of this note got it
> wrong (2026-09-14, second review):** neither P1 nor `p2-invert-tree.sh` decides what the linker
> retained. P1 polices manifest membership; P2 runs `cargo tree`. Both are source-level, like this
> matrix. Sending a reader to them "for the linker-level fact" was wrong, and it quietly
> reintroduced the equivalence the rest of this note disclaims.
>
> **Per-artifact evidence has its own path:** [`p2-artifact-witness.sh`](../../ci/gates/p2-artifact-witness.sh),
> run in CI right after the auditable builds. It builds each `UNTRUSTED_BINS` member with
> `CARGO_PROFILE_RELEASE_STRIP=false`, requires a non-empty `rust-audit-info` inventory
> (fail-closed if absent), and asserts the inventory names no `PRIVILEGED_CRATES` member — plus a
> symbol scan its own comment marks **best-effort and not load-bearing**, because release
> optimization can strip a symbol.
>
> **And even that is resolver metadata**, as the gate's own comment says — embedded at build time
> and optimization-proof *because* it is not a symbol table. So nothing in this repository asserts
> linker retention as such. What `p2-artifact-witness.sh` adds over this matrix is that its
> inventory belongs to **one specific built artifact**, with that build's features and target,
> rather than a per-target resolve. That is the real difference, and it is the reason the
> per-artifact gate exists alongside the source-level ones. The earlier row in this table asserted
> the opposite and
> was wrong the moment the implementation changed; a source-of-truth table that disagrees with
> its generator is the precise drift this catalog exists to prevent.

### Generation is a manual step, by standing operator decision

Nothing in CI runs `generate.py`, and nothing should. These are built **on demand** —
before a release, or when an input changes — not on every pipeline run. The consequence
is understood and accepted: `check_evidence` and byte-stable regeneration fire for
whoever regenerates, so a stale diagram can be committed and no gate will object.
Regenerate with the command above and commit the result; that is the whole contract.

### Fifteen products are curated, not derived

`standards-profile.toml`, `read-path.toml`, `credential-path.toml`, `isolation-matrix.toml`, `decision-cycle.toml`, `data-model.toml`,
`system-interfaces.toml`, `operational-concept.toml`, `service-architecture.toml`, `agentic-patterns.toml`, `tool-credentials.toml`, `tool-invocation.toml`, `task-tool-lifecycle.toml`, `control-plane-access.toml` and `control-plane-messages.toml` are hand-maintained inputs.
A conformance claim, a call sequence, an access-control matrix, a precedence ladder, a normalization judgement,
an interface register, a statement of intent and a deployment inventory are none of them readable out of a
manifest, so all fifteen are kept as reviewable data files in which **every row names
something a reader can check**.

None of the fifteen is part of the provenance stamp, deliberately. The stamp names the last
commit to touch an *enforcing* input (`ci/gates/lib.sh`, the manifests); a curated file
travels in the same commit as the SVG it produces, so including it would make the stamp
chase itself and break `regenerate → diff` — the failure [#202](https://github.com/darkhonor/maknae/pull/202)
fixed. The footer of each diagram names its own source file and content hash instead.

### The standards profile is curated, not derived

`generated-standards-profile.svg` renders `standards-profile.toml`. Conformance is a
**claim**, not a fact a manifest holds — no file states that Maknae targets NIST SP
800-53 Rev. 5. Keeping the claims in one reviewable data file, rendered consistently,
beats both prose scattered across sixteen ADRs and a picture nobody can check.

Two rules the file enforces on itself:

- **`status` separates what is mechanically checked from what is merely implemented.**
  `enforced` means CI or the runtime refuses a violation; `adopted` means implemented
  and relied upon but unchecked; `emerging` means the surface is not built yet;
  `excluded` means deliberately out of scope with the decision recorded. **A profile
  that blurs those is a wish list.**
- **`evidence` must name a file, gate or ADR a reader can open.** A claim with no
  evidence does not belong in the profile.

### Sequence steps carry their build state

A sequence TOML may give each `[[step]]` a `status`, drawn as a UML stereotype ahead of
the step's label: `live` (built and reachable in production), `unreachable` (built, with
no production caller), `decided` (in an ADR, not built) or `#N` (planned in that issue).
`check_status` fails generation when one step is marked and another is not, and when a
mark lacks its citation: `live` and `unreachable` cite a source path under `crates/` or
`bins/`, `decided` an ADR, `#N` that issue. It checks that the citation exists,
not that the mark is true; that is the reviewer's job. `tool-credentials.toml`, `tool-invocation.toml`, `task-tool-lifecycle.toml` and `control-plane-messages.toml` use it, so
the four pictures show what the code does today beside what the ADRs and issues still owe.

A step may also carry `decide`, a list of open decisions in context: a question, or a
place where an ADR no longer matches the code, each with a recommendation. They are
numbered D1, D2, … in step order, flagged under their step, and listed in full under
"Open decisions". The ADR and path citations in them must resolve, as evidence does; issue
numbers are not checked, since generation makes no network call. A ruling is
then recorded in the ADR, and its `decide` entry removed.

A step may carry an `id` (lowercase letters, digits and hyphens, unique in the file). Ids
are not drawn; fragments name steps by them. A top-level `precondition` string is drawn
as the first line of Notes, labeled `Before step 1.`; it must fit on one line.

UML 2.5.1 combined fragments (17.6) and interaction uses (17.7) are drawn from:

- `[[fragment]]` with `operator` (`loop` or `opt`), `guard`, and `first` and `last` step
  ids. A `loop` box is shaded so the repeated process stands out; an `opt` box is outline
  only. Two fragments are either disjoint or one contains the other; partial overlap
  and two fragments on exactly the same steps both fail generation. A fragment may carry
  `status` and `evidence`, checked by the step rules, and drawn as `«status» [guard]`; a
  fragment status needs the steps marked. A box widens to hold its steps' text, and
  generation fails when the canvas cannot hold it (raise `pitch`) or when the guard does
  not fit.
- A step with `kind = "ref"` names another generated diagram in `target` and spans the
  lifelines `from` to `to`. It draws a box, not an arrow, and takes no `sees` or `decide`.

The renderer's checks are pinned by `test_generate.py`, stdlib only and not yet run in CI:

```bash
python3 -I -m unittest discover -s design/diagrams -p test_generate.py -v
```

## Adding a diagram

1. Decide which of the three kinds it is, and be honest — "bespoke" needs to pass the
   test above, not merely be easier.
2. If generated: derive it from an enforcing source, and add it to `generate.py`.
3. Add a catalog row: file, notation **and version**, question, reader, kind.
4. Keep the filename stable. These become URLs on the documentation site; renaming one
   breaks published links, so the catalog row — not the filename — is where a changing
   description belongs.
