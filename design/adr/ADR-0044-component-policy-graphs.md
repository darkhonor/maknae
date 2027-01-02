# ADR-0044: Component policy graphs — each enforcement point holds its own portion of the policy as a signed graph, confirmed by `maknaed` on every beat; an outage carries approved work through and decides nothing new

- **Status:** Accepted (maintainer-ruled 2027-01-02; the details on the merge of this ADR). **Built in part.** The sub-issues of [#876](https://github.com/darkhonor/maknae/issues/876) build it. *(Corrected 2027-01-02, [#943](https://github.com/darkhonor/maknae/issues/943): this said "Nothing here is built yet". The vocabulary (`maknae_graph::component`), the signature and its check (`maknae_vault::graph_sig`), and the policy version and the builder (`maknae_kernel::component_graph`) are built. Nothing delivers, confirms or enforces a graph yet; the other sub-issues of #876 build that.)*
- **Date:** 2027-01-02
- **Deciders:** Alex Ackerman (maintainer)
- **Raised by:** [#942](https://github.com/darkhonor/maknae/issues/942), part of [#876](https://github.com/darkhonor/maknae/issues/876) and [#772](https://github.com/darkhonor/maknae/issues/772)
- **Amends:** [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) (what a component outside `maknaed` holds); [ADR-0035](ADR-0035-policy-enforcement-points-placement-and-trust-tiers.md) decision 5 (the proxy may repeat an admitted connection during an outage); [ADR-0041](ADR-0041-control-plane-transport-and-identity.md) (the beat names the graph's version); [ADR-0042](ADR-0042-ui-neutral-client-core.md) decision 9 (how the policy portion arrives, and that the person's graph is saved)
- **Builds on:** [ADR-0029](ADR-0029-kernel-enforcement-state-graph.md) (`maknae-graph`, format v1, the sealed store); [ADR-0039](ADR-0039-the-per-subject-tool-catalog-and-forges.md) (a graph that shows one subject its own portion); [ADR-0043](ADR-0043-maknaes-own-certificate-authority.md) (a component's leaf comes from `maknaed`)

## Context

`maknaed` is the only policy decision point. When it stops for a restart or an upgrade, the components around it behave differently:

- **The tool runners and launch helpers** keep running what they were ordered to run.
- **The proxy** asks `maknaed` about every connection, so each new one is answered `503`. `maknaed` keeps the proxy identities of running tools in memory only. After its restart it knows none of them, and the proxy then closes the tunnels those tools hold.
- **The Egress Daemon** serves only `maknaed`. It checks a request's shape, deadline and credential path, and has no list of approved providers to check the endpoint against.
- **A person's client** holds the look of its interface and no policy.

So a launched tool outlives a restart, but its network does not. And the Egress Daemon has nothing of its own to check an endpoint against.

The model is NextLabs CloudAz: each enforcer holds one policy bundle, replaced whole, holding only what that enforcer needs, and refreshed on a heartbeat. Two things are not taken from it. A CloudAz enforcer has a decision point of its own and decides while disconnected; a Maknae component does not. CloudAz documents no end to a cut-off enforcer's policy; here it ends.

## Decision

1. **`maknaed` stays the only decision point, and a component holds what it needs to enforce.** During an outage, work `maknaed` already approved continues, and anything that needs a new decision waits. No component runs the composition.
   - *Failure it prevents:* a second decision point that can disagree with the first, or that decides without the operands only `maknaed` has.

2. **One vocabulary in `maknae-graph`, and one graph per component.** The component policy graph has a schema of its own, common to every component and to a person's client, apart from the kernel graph, the tool catalog and the interface graph. `maknaed` builds each component's graph and always replaces it whole.

   | Component | What its graph holds | What it does with it |
   |---|---|---|
   | Egress Daemon | the approved providers and their addresses | refuses a call to an endpoint that is not one of them |
   | Tool runner, launch helper | the tool images and limits a launch must stay within | refuses a signed launch that exceeds them |
   | Proxy | the version of the accepted policy, and no list of tools or sites | forgets every admitted connection when the policy changes (decision 5) |
   | A person's client | that person's own rights and limits | hides or refuses early what cannot succeed (decision 7) |

   - **A graph narrows and never authorizes.** A launch still needs its signed order, and a model call still comes from `maknaed`.
   - **It never holds** the rules, the deny lists, a credential, or another person's rights.
   - **`/etc/maknae/egress-bounds.yaml` stays.** The Egress Daemon reads it itself, from a file `maknaed` cannot write, so it bounds a mistake in the graph as well. Both must allow a call.
   - **A refusal is reported.** A component that refuses from its graph tells `maknaed`, which records it with the graph's version.

3. **A graph is signed for one component on one host.** It names the component, the host and the version of the accepted policy it was built from. That version is a digest of the policy's content, never the kernel graph's store revision, which also advances with every stop. `maknaed` signs it with its plane key under a signing context of its own, so a signature over a launch, a task or an addendum never verifies as one over a graph. A component refuses a graph that is altered, is signed by anything but `maknaed`, or names another component or another host. How a host is named is [#933](https://github.com/darkhonor/maknae/issues/933); until then the name is the deployment's trust domain.
   - *Built 2027-01-02, [#943](https://github.com/darkhonor/maknae/issues/943):*
     - **The policy version** is the SHA-384 of lines naming: the digest of each policy section the decision snapshot was compiled from (`authz.yaml`'s sections, the bindings, `sensitive.yaml`, `tools.yaml` with `tools.d` and the grammars its entries name, and each agent's `policy.yaml` and tasks right); the digest of the baseline `maknaed` is running (`maknae.yaml` and `config.d` as accepted, without a change that waits for a restart); and every name the policy resolves to a uid, as it resolved: role members, people and agents with permissions of their own, each enrolled agent, and the taskers an agent lists. A stop, a tool starting or ending, and a restart over the same files leave it unchanged.
     - **A containment or a release changes it.** Either one rewrites the bindings and moves a uid to or from `adversary`. So every component's graph is replaced, and once the proxy repeats connections (decision 5) it forgets every admitted connection, not only the contained subject's.
     - **An agent's launch helper holds only the tools that agent's grants reach**, and a contained agent's helper holds none. The helper runs as the agent's uid, which cannot read `tools.yaml`.
     - **A person's launch helper is still owed a graph.** It has no name a graph can be signed for, and [#944](https://github.com/darkhonor/maknae/issues/944) decides one.
     - **Residual: rules compiled into `maknaed` are not in the version**, such as the reserved kernel tool names and a site's default ports. A new binary that changes one over unchanged files keeps the version. A proxy that was not restarted with it could then repeat a connection the new binary would refuse, in a later outage and for at most 90 seconds.

4. **A component's graph is confirmed by the beat, and by nothing else.**
   - **The version is the SHA-384 of the graph's own bytes, without the signature,** one per component. Format v1 has one encoding for one content, so an unchanged policy keeps its version when `maknaed` restarts and signs again. It is not a counter, which could repeat after a reseed, and it is not the stop state's generation, which changes with every stopped task. Nothing in a graph changes because a tool starts or ends.
   - **The control connection's beat, every 5 seconds, names the version the component should hold.** The same version confirms the graph. A different one means the component takes no new work under the old graph until it has applied the new one. The proxy's ordinary connections are the exception: `maknaed` decides each of them, so they never wait for a graph.
   - **Startup is the same sequence.** A component starts with no graph, and takes no work until it has received one and the beat has named it. A component that holds a leaf cannot start without `maknaed` in any case, because its leaf comes from there. A person's launch helper holds none and can start, and then has no signed order to carry out.
   - **A person's client has no control connection, so the beat rules are not for it.** `maknaed` names the client's version in its replies on the client socket, and the client fetches a new graph when it differs. It needs no 90-second limit, because its graph allows nothing (decision 7).
   - **A graph nobody has confirmed for 90 seconds allows nothing new.** The time is counted on a monotonic clock from the last beat that named it, so a changed wall clock cannot stretch it. Running work is not cut: it keeps its own deadline, as today.
   - **A graph never delays a stop.** It is sent in parts after the state and the beat, as the revocation list is.
   - *Failure it prevents:* an old graph, correctly signed, passing for the current policy.

5. **During an outage the proxy may repeat a connection `maknaed` already admitted, and no other.**
   - **An outage is both of these at once:** the control connection is down or silent, and `maknaed` cannot be reached for the decision. Any answer from `maknaed` stands, a refusal because it cannot write its audit record included. A reply that is only slow is not an outage while the control connection is beating.
   - **What may be repeated** is the same tool identity, connecting uid, host, port and method that `maknaed` admitted under the policy version now held. The proxy remembers these from `maknaed`'s own answers, in memory. A destination the tool has not reached before waits, even when it is one of the tool's sites. The proxy still screens the address it connects to.
   - **Only an admission `maknaed` marks repeatable.** A permit can carry obligations, and each connection must discharge them afresh ([ADR-0004](ADR-0004-modular-authorization-architecture.md)). `maknaed` marks an admission repeatable only when the permit carries no obligation, or only an `audit` with no parameters, which the durable record below discharges for each repeat. Any other obligation, one added later included, leaves the admission unmarked. The proxy repeats nothing unmarked, and never interprets an obligation itself.
   - **Each admitted connection is held with its whole work scope:** the uid, the agent, the task and its run, and the stamp a stop of a person's own work is compared with. A stop the proxy has received refuses it, as it does today.
   - **It ends at the first of** 90 seconds after the last confirming beat, the tool's own expiry, a stop that covers it, or a change of policy version. The same ends close a repeated connection that is already open. Once `maknaed` has returned and accepted its record, the 90 seconds no longer apply to it, and the other ends still do. A connection `maknaed` admitted itself is not closed by an outage, as today.
   - **It is recorded durably first.** The proxy appends a record with an id of its own to a file of its own, and synchronizes the file to disk before it opens the connection. When it creates the file, it synchronizes the directory too. If any of these steps fails, the connection is refused, and so is every later repeat until the file is sound again. The file is bounded, and a full one refuses.
   - **A crash loses no record of a connection that was opened.** A last record cut short was never synchronized, so its connection was never opened: the proxy reports it and drops it when it next starts. Damage anywhere else refuses repeats and is reported, and the file is kept for the administrator.
   - **The records go to `maknaed`'s trail.** When `maknaed` returns, the proxy sends the records on its decision socket, never the control connection. `maknaed` checks each against the tools it remembers and the stop state, records it as reported by the proxy with the proxy's time, and acknowledges it once its own record is on disk. Only then does the proxy remove its copy, and it synchronizes the removal. A record sent again after a crash keeps its id, so `maknaed` acknowledges one it already holds without recording it twice. A record that matches no remembered tool is recorded as unmatched and acknowledged too, so it cannot fill the file. Where the tool is unknown or stopped, the proxy closes the connection.
   - *Why this and not the tool's whole site list:* a list decides new targets outside `maknaed`. It would match the shipped engine and no engine that decides on the target or the method, which the `Authorizer` contract allows ([ADR-0004](ADR-0004-modular-authorization-architecture.md)). A repeat asks for nothing `maknaed` has not already permitted, and a policy change ends it. It does reuse an answer: an engine whose answer depends on something other than the request and the policy, such as the time of day, could have answered differently by then. The 90 seconds bound that.

6. **`maknaed` remembers the running tools across its own restart.** It keeps each open tool's identity digest, scope, sites and expiry in its state directory, sealed with the graph key, and apart from the kernel graph. A launch then does not rewrite that graph. The identity itself is never stored. The grants of `maknaed`'s own web requests are not stored, because those requests end with it.

7. **Component graphs are held in memory; only the person's graph is saved.**
   - **For a component, a saved graph would gain nothing.** It waits for `maknaed` at every start, and loading a graph takes about 2 ms (below). A file would give the Egress Daemon its first writable directory in exchange.
   - **The person's graph is the one their interface already reads** ([ADR-0042](ADR-0042-ui-neutral-client-core.md) decision 9): their preferences and their own policy, in one graph. In that graph the policy records are kinds of their own in `maknae_graph::ui`. They come only from `maknaed`, and no settings file can supply one.
   - **One graph, two sources.** `maknaed` signs the policy graph of decision 2. The client checks it and compiles it with the preferences into the one graph its interface reads. The saved file also keeps the signed bytes as they arrived, so the client can check them again when it opens the file.
   - **It is saved in the person's home, readable by them alone,** in the same binary form as the kernel graph and sealed with AES-256-GCM. Their client receives the key from `maknaed` at login, holds it in memory and never writes it. Without the key the client compiles the look again from `ui.yaml`, so a person who has not logged in still has their interface.
   - **Nothing in it is hidden from its owner.** It shows only that person's own policy. The seal protects a copied file, not the policy from the person.
   - **A saved graph is never permission.** The client marks its policy as unconfirmed until `maknaed` has named the version, and `maknaed` still decides every request and accepts no graph from a client. Sign-out drops the policy and the key.

## Consequences

- **A tool's network survives a short restart,** for destinations it already used. A planned stop has a gap. `maknaed` closes its decision socket before its control connections, and while the beat continues it is not an outage, so connections are refused until `maknaed` has exited.
- **The proxy can miss a change for up to 90 seconds.** If `maknaed` accepts a stop, or a policy that removes a role or a site, after the last beat the proxy heard, and then fails, the proxy can repeat that tool's admitted connections until 90 seconds after that beat. They are then closed. Today the same connections are refused, because `maknaed` refuses them or is not there to answer. If the stop reached the runner that holds the tool, the runner cuts the tool itself. A tunnel `maknaed` admitted before the outage can carry data until the tool expires, as today.
- **The proxy gains its first writable directory,** for the records in decision 5 alone. The Egress Daemon gains none.
- **Cost, measured 2027-01-02** on an Apple Silicon Mac in a release build, with a 72 KB tool catalog standing in for a graph (medians): build, sign and seal about 1.5 ms; open, verify and load about 2 ms; a durable write about 4 ms. The signature and its certificates add about 20 KB to each graph. A 717 KB graph loads in 8 to 9 ms.
- **The sub-issues of #876 change.** The composition does not move to a crate of its own ([#948](https://github.com/darkhonor/maknae/issues/948)), because no component decides. Saving a graph ([#945](https://github.com/darkhonor/maknae/issues/945)) is the person's graph only.

## Alternatives rejected

- **A decision point beside each enforcer, as CloudAz has.** It keeps deciding through a long outage. On one host it adds a second copy of the policy and of every operand for the length of a restart.
- **Giving the proxy each tool's site list to decide from.** Decision 5 says why.
- **A sealed file per component.** Decision 7 says why.
- **Five minutes of validity.** It was proposed first. The time is also how long a missed stop could go unenforced, and a restart takes far less.

## Related

- [ADR-0026](ADR-0026-memory-hygiene-boundary.md) (the storage key in a client is secret-class); [ADR-0036](ADR-0036-the-tool-model.md) (the tool model and the proxy); [ADR-0019](ADR-0019-audit-record-model.md) (audit records)
- [#876](https://github.com/darkhonor/maknae/issues/876), [#913](https://github.com/darkhonor/maknae/issues/913), [#933](https://github.com/darkhonor/maknae/issues/933), [#941](https://github.com/darkhonor/maknae/issues/941)
- `crates/maknae-kernel/src/proxy_identity.rs`; `crates/maknae-proto/src/desired.rs`; `bins/maknae-proxy/src/tickets.rs`; `crates/maknae-graph/src/ui.rs`
