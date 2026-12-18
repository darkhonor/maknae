# ADR-0041: The component control interface — a launch helper or the root runner reports why a launch it accepted did not start, on its own socket, bound to a launch the kernel signed and decided as `launch.report`; the report is recorded, and nothing acts on it

- **Status:** Accepted (maintainer-ruled 2026-12-18: the design in the tool round-trip plan's section C and the plan-review rulings; control-plane trust is the next piece of work, [#772](https://github.com/darkhonor/maknae/issues/772))
- **Date:** 2026-12-18
- **Deciders:** Alex Ackerman (maintainer)
- **Raised by:** [#848](https://github.com/darkhonor/maknae/issues/848), [#831](https://github.com/darkhonor/maknae/issues/831)
- **Extended by:** [#772](https://github.com/darkhonor/maknae/issues/772), the control-plane design this interface is the first slice of
- **Amends:** [ADR-0008](ADR-0008-authorization-composition-contract.md) (a new channel action, `launch.report`, decided by `maknae-authz-basic`; the mandatory operands abstain); [ADR-0019](ADR-0019-audit-record-model.md) (the `launch` block of a `launch.report` record)
- **Builds on:** [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) (the agent control channel, [#746](https://github.com/darkhonor/maknae/issues/746)); [ADR-0036](ADR-0036-the-tool-model.md) (the launch helper, the runner, `NotStarted` and its codes); [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) (`maknaed` is the sole PDP)

## Context

A launch the helper accepted can end `NotStarted(code)` for two reasons the helper cannot see past the code: `maknae-confine` refused (#848) or a Podman step failed (#831). The cause, a confine reason line or Podman's standard error, existed only in the helper's process. The front end learned the code, the model learned that the tool did not start, and no operator record said why. The helper's own journal was the only place the cause could have gone, and it is the journal of an untrusted user-session process.

`maknaed` already hears from one class of component outside the data plane: the agent daemons, on the agent control channel (#746, [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) amendment 2026-11-28). A launch helper is not an agent and holds no plane identity, and the root runner is not a person. Neither belongs on that channel or on the data plane.

## Decision

1. **The endpoint is its own socket, one per audience.** `maknaed` binds `/run/maknae/component.sock` (`_maknae:maknae 0660`) for people's helpers and the runner, and `/run/maknae-agent/component.sock` (`_maknae:maknae-agents 0660`) for agents' helpers. The agent socket is bound only where the agent listener is (host mode). Both are under the existing `RuntimeDirectory=` and are baseline configuration keys beside the other socket paths: `transport.component_socket_path` and `transport.agent_component_socket_path`, each refused when it names another socket's path. They are separate from `maknaed.sock`, the agent socket, `control.sock` and the launch helpers' own sockets. The kernel binds them only on Linux, where the helpers run.

   It is the same projection model as the agent control channel: a separate endpoint for one class of caller, with its own admission and its own closed envelope, decided by the same PDP and recorded in the same trail. It is a separate endpoint because its callers are TCB components (the helper and the runner) and not agents.

2. **Admission.** `SO_PEERCRED` gives the peer's uid. A uid-0 peer is the runner; any other uid is a helper running as that uid. Where SELinux is on (`/sys/fs/selinux/enforce` exists), `SO_PEERSEC` must also name the runner's domain, `maknae_tool_run_t`, for the runner, and `maknae_launch_t` or `maknae_launch_user_t` for a helper; a context that cannot be read refuses the peer. A refused peer's connection is closed unread, and refusals are counted and journaled at each power of two. The SELinux policy gives exactly those three domains `connectto` on `maknaed_t` and `write` on the component sockets' own type, `maknae_component_sock_t`, which `maknaed_t` names at creation; `maknae_tool_t` is held off both by a `neverallow`.

3. **The envelope** is `maknae_proto::component`, in #772's shape: `ComponentReport { seq, resource, body }`, `Resource::Launch(InvocationId)`, `ComponentEvent::LaunchNotStarted { code, cause }`, and `NotStartedCause::{Confine { reason }, Runtime { step, stderr }}`. Text is a `ReportText`: at most 512 bytes, control characters replaced, built only by its scrubbing constructors, and refused on decode when it is not scrubbed. A frame is at most 1 KiB. The enums are closed, matched with no `_` arm, and grow additively without a `PROTOCOL_VERSION` change. The envelope has no uid field.

4. **Binding.** The kernel keeps, in memory, each launch it signed: the uid, the conversation, the deadline, and the stamp and lane of the `tool.invoke` decision. An entry is inserted when the launch is sealed and kept until ten minutes past its deadline; a uid holds at most 4,096, and past that the oldest goes, an expired one first. The ledger never refuses a permit and is not persisted.
   - A helper's report binds when its launch's uid is the helper's uid. A report about another uid's launch is refused and recorded `deny`.
   - The runner's report binds to any held launch, under that launch's uid.
   - A report about an invocation the ledger does not hold (after a restart, or past its keep) is recorded `bound: false, decided: false`, and nothing acts on it.

5. **The decision.** A bound report is decided through the whole composition as the channel action `launch.report`, on the subject, stamp and lane its launch was decided on, never on anything the peer says of itself, as `net.connect` is decided on its grant's. `launch.report` is a TCB channel action: no `subjects:` list or agent `actions:` list may name or limit it (a list that names it is refused, like a `kernel` or `liveness` term), and no role grants it. `maknae-authz-basic` permits it for an `admin` or `user` role whose `tool.invoke` grant would permit the launch, and otherwise answers as that grant does; `guest` has no rule for it. The mandatory operands abstain, as on every non-file action. A `Deny` still records the cause. The request carries no plane, so the data plane admits it.

6. **One record per cause.** Each report is recorded as a `launch.report` request record whose object is the invocation, with a `launch` block: the invocation, the seq, the peer (`helper` or `runner`), the code, the cause, the step, the scrubbed text, `bound`, `decided`, and the launch's uid. The record carries the launch's conversation. A bound or unbound report is recorded once per (invocation, cause kind); a repeat is dropped and counted. A refused report never marks its pair seen, so a forged report cannot suppress the real one, and a record that was not appended marks nothing.

7. **The acknowledgement is a stand-in for #772 decision 1.** The kernel answers each report `Received { through }`, the highest seq it has recorded on that connection, only once the record is appended (or the report was a repeat or refused); a failed append closes the connection unanswered. The component's reporter numbers its reports, holds at most 64 unacknowledged ones, and resends them on its next connection; past 64 it drops the oldest and journals it locally with its text, so no cause is lost silently. Sending never waits: a launch ends exactly as it would with the socket absent. The reporter connects when it has something to send, backs off from 100 ms to 5 s, and lets the connection go once nothing is held; the kernel closes a connection idle for 60 s. #772 replaces this acknowledgement with its own.

8. **Who reports what.** The runner reports the causes of the Podman steps it ran. A helper reports only the steps it ran itself, and a lost runner (`Runtime`, step `Runner`); a runner's own `NotStarted` reaches the helper as a code and is not reported again. Only a `Confine` or `Runtime` cause is reported; every other code sends nothing. The kernel's one-record-per-cause rule covers any overlap.

9. **What is releasable.** Nothing new. The front end still learns only `NotStarted(code)` on the launch socket, and the model learns that the tool did not start, with its code. The cause and its text go to the audit record and nowhere else. The launch metadata a report carries is asserted by an untrusted front end's helper, bounded by the kernel's checks: the binding to a launch the kernel signed (decision 4), the peer's admission (decision 2) and the scrubbed, bounded text (decision 3). Widening what is released is a later kernel decision.

## Residuals

These are the work #772 extends; none is fixed here.

1. **Admission is uid-only on a host without an enforcing MAC domain.** Where SELinux is off, any process running as a person's uid can connect as that person's helper and report about that person's own launches. It cannot bind a report to anyone else's launch (decision 4), and the report informs only the audit.
2. **Reports carry free text from Podman and the tool.** It is scrubbed and at most 512 bytes, and it reaches only the audit record, but it is text a tool can influence: a confine reason line or a Podman error that names something the tool chose.
3. **Unbound reports are recorded, not refused.** After a restart, every earlier launch is unknown, and a report about it is recorded `bound: false, decided: false`. The record says so; nothing acts on it.
4. **The confine status file is a channel the tool's domain can append to before exec.** `maknae-confine` opens it first and closes it on `exec`; Landlock at ABI 3 and above, which never grants the path, is what keeps the tool off it afterwards. Below ABI 3 the channel is off, and a confine refusal reads as its exit status only.

## Consequences

- An operator reading the audit trail sees why each launch that did not start did not start, attributed to the component that said so and to the launch the kernel signed.
- The verb manifest gains one channel action, `launch.report`, and `maknae-authz-basic` one class, `launch`, that no list may name.
- The launch helper and the runner gain one outbound connection each, to a socket the policy lets them reach and nothing else of `maknaed`'s.
