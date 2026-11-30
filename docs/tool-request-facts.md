# Tool request facts

A `tool.invoke` request carries a fixed set of resource facts. They are the contract between the trust plane, which stamps them, and any authorization engine that decides the request. `maknae-authz-basic` is one such engine; an engine with richer selection (for example one backed by a data-classification product) decides on the same facts. The constants live in `crates/maknae-security/src/request.rs`.

Every fact is stamped by the kernel from its own rendering of the call and from the cited task's sealed record. None is copied from a client-supplied field. A client names an entry, a program, a shape and slot values; the kernel resolves and renders them, then stamps what it rendered.

## Resource facts

| Fact | Type | Present when | Filled from | Read by `-basic` |
|---|---|---|---|---|
| `tool.entry` | `Str` | always | the `tools.yaml` entry the call names | yes |
| `tool.program` | `Str` | always | the program within that entry | yes |
| `tool.mode` | `Str`: `shape`, `open` or `positional` | always | `shape` when the call names a shape; otherwise `open` or `positional` from the command's form (`open: true` or `subcommands`) | yes |
| `tool.shape` | `Str` | shape mode only; never on an open or positional call | the shape name the call selected | yes |
| `tool.class` | `Str`: `read` or `write` | shape mode | the shape's declared class | no |
| `tool.argv` | `List` (ordered) | always | the final argv: rendered from the shape template in shape mode, as given in open and positional mode | yes |
| `tool.stdin.sha256` | `Str` | shape mode, when the shape has a `stdin` slot | lowercase hex of `maknae_crypto::sha256` over the stdin bytes | no |
| `tool.files.sha256` | `List` | shape mode, when the shape has `file` slots | lowercase hex of `maknae_crypto::sha256` over each file slot's content, in slot-name order | no |
| `tool.forge.base` | `Set` of forge operations | shape mode | the shape's declared `forge.base` operations | no |
| `tool.forge.head` | `Set` of forge operations | shape mode | the shape's declared `forge.head` operations | no |
| `tool.binding` | `Int` | shape mode, when the work has a git binding | the index of the selected binding in the work's bindings | no |
| `binding.kinds` | `Set` | stamped by the kernel on every call, empty with no cited work or no binding; an engine treats an absent fact as the empty set | the kinds of the work's bindings | yes |
| `bound.git.server`, `bound.git.base`, `bound.git.head`, `bound.git.change` | `List` each, index-aligned | the work has a git binding | the bindings' values, sealed for a task and snapshotted for a conversation; `""` marks an absent `head` or `change` | yes |
| `reach.git.base` | `Set` of forge operations | exactly one binding is selected (see below), and the work is a task | that binding's sealed effective reach on the base repository | no |
| `reach.git.head` | `Set` of forge operations | exactly one binding is selected (see below), and the work is a task | that binding's sealed effective reach on the head repository | no |
| `tool.labels` | `Set` | always | empty; reserved for a labeling engine | no |

Forge operations are spelled as on the wire: `read`, `review`, `issue-write`, `push-head`, `merge`.

A shape call is rendered against exactly one binding: the work's only git binding, or the one the call selects by index. For a shape call, `binding.kinds`, `bound.git.*` and `reach.git.*` describe that binding alone. Open and positional calls carry every binding of the work in `binding.kinds` and `bound.git.*`.

`reach.git.base` and `reach.git.head` are single sets, so they describe one binding only. They are present exactly when one binding is selected: on a shape call, or on an open or positional call whose task has exactly one git binding. Otherwise they are absent. They are never a union over several bindings.

The work is a task (an agent's, with sealed bindings and reach) or a person's own conversation (its snapshot of the bindings, repository-only, with no reach). A conversation's call carries no `reach.git.*`.

The launch obligation's `files.path` and `files.sha256` lists use the same slot-name order and the same hash spelling as `tool.files.sha256`.

`tool.labels` is stamped as an empty set. A labeling engine fills it later; an engine that reads it today sees no labels, never an absent fact.

The subject facts are the ones every request carries: `uid`, `home`, the channel, the agent, `task` and the tasker. The role is resolved by the engine from the subject.

## What `-basic` decides on

`-basic` reads `tool.entry`, `tool.program`, `tool.mode`, `tool.shape`, `tool.argv`, `binding.kinds` and `bound.git.*`. The other facts are for other engines.

Its ceiling, in order:

1. `tool.entry`, `tool.program`, `tool.argv` and `tool.mode` must be present with their types, or the request is Indeterminate. A `tool.mode` outside the three values is Indeterminate. `binding.kinds`, when present, must be a set, and `bound.git.*` must be well formed and agree with it, or the request is Indeterminate. A `tool.shape` on an open or positional call is Indeterminate. The subject's `task`, when present, must be a string.
2. The conversation the request runs in, if any, must be active and owned by the subject.
3. The entry must be enabled in `tools.yaml` and must hold the program.
4. `tool.mode` must match the command's form, or the request is denied.
5. By mode:
   - **shape:** `tool.shape` must be present (Indeterminate otherwise) and enabled for the command. The call may carry at most one git binding. `tool.argv` must be exactly what the shape's template produces for that binding: equal literals, bound tokens equal to the bound values, slot tokens passing their constraints. A template changed by a reload no longer matches an argv rendered from the old one.
   - **positional:** `tool.argv` must match one of the command's `subcommands` patterns.
   - **open:** `tool.argv` must pass the open-mode lexical checks (token count, token length, no NUL or control characters).
6. No `deny_args` pattern may match any argument of `tool.argv`, in every mode.
7. Every binding kind the entry requires must be in `binding.kinds`.
8. On a task's call, an entry holding a credential must name a credential class that has a reach check.

Past the ceiling, grants decide: `Tool(<entry> <program>:<shape pattern>)` matches shape calls only, and `Tool(<entry> <program> <argv pattern>)` matches open and positional calls only.

## Changing the contract

Adding a fact is additive: engines that do not read it are unaffected. Renaming or removing a fact, or changing its type or its values, is a contract change under ADR-0004 and needs the same review as a change to the `Authorizer` interface.
