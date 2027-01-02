# ADR-0042: A UI-neutral client core — one standard interface between a person's session and any front end, whatever library draws it

- **Status:** Accepted (maintainer-ruled: the UI-neutral core 2026-12-23, [#882](https://github.com/darkhonor/maknae/issues/882); no lock-in to a UI library 2026-12-25; the details on the merge of this ADR)
- **Date:** 2026-12-25
- **Amended:** 2026-12-28 by maintainer ruling ([#885](https://github.com/darkhonor/maknae/issues/885)): the core depends on `maknae-proto` and not on `maknae-agent`, so it runs on every client platform; an iPhone client in Swift may re-implement the core, held to shared test cases. Decision 2 is corrected and decision 8 is added.
- **Amended:** 2026-12-28 by maintainer ruling ([#913](https://github.com/darkhonor/maknae/issues/913)): the core compiles one graph that the interface reads, from the person's settings and their own portion of the policy. Decision 2 also allows `maknae-graph`, and decision 9 is added.
- **Amended:** 2026-12-31 ([#887](https://github.com/darkhonor/maknae/issues/887)): the core also holds a session over several agents, one `Book` per agent under a `Desk`, and under it every collect that acknowledges names one task. Decisions 1 and 8 are noted.
- **Deciders:** Alex Ackerman (maintainer)
- **Raised by:** [#883](https://github.com/darkhonor/maknae/issues/883), part of [#882](https://github.com/darkhonor/maknae/issues/882)
- **Builds on:** [ADR-0006](ADR-0006-client-authentication-model.md) (how a local and a remote person authenticate); [ADR-0026](ADR-0026-memory-hygiene-boundary.md) (secret-class buffers and the residual list); [ADR-0035](ADR-0035-policy-enforcement-points-placement-and-trust-tiers.md) (`maknaed` the sole PDP; a front end is outside the TCB); [ADR-0036](ADR-0036-the-tool-model.md) (the same programs enforce toward the model's tool calls; this record is about what a person sees and does, and changes none of that)

This record chooses an interface, not a UI library. `crates/maknae-client` is the client core, the full-screen session and line mode in `bins/maknae` are its front ends, and the test cases a re-implementation must pass are in `crates/maknae-client/conformance/`. *(Corrected 2026-12-30, #885: this said no code implements it yet. The interface graph of decision 9 is still not built. Corrected 2027-01-01, #913: its settings half is built; the policy half waits for #876.)*

## Context

A person works with an agent through `maknae agent <name>` ([#630](https://github.com/darkhonor/maknae/issues/630)). It has two front ends: a full-screen session, and line mode when stdin or stdout is not a terminal.

**The session logic is tied to the screen.** *(Noted 2026-12-30, #885: this describes the code before the core existed. `Book` is now in `crates/maknae-client/src/book.rs` and `Conversation` in `crates/maknae-client/src/store.rs`; it stores text unescaped, and the front end tells it what was seen.)*

- `Book` (`crates/maknae-agent/src/tasking/book.rs`) decides what to send and what the person is told. It writes into the screen's `Conversation` and returns the screen's `HeaderLine`.
- `Conversation` (`screen/blocks.rs`) stores text already escaped for a terminal, and decides that a report was seen from the rows drawn at a width.

So any other front end would have to imitate a terminal, or copy the logic. That logic holds guarantees a copy would drift from: an unknown outcome is never resent, a close is shown from the kernel's field, and a report is acknowledged only after it was shown.

**The screen is hand-built, and will be replaced.** Panels, tables, popups and themes would each have to be written on `screen/frame.rs`. A library should draw them. *(Noted 2026-12-31, [#887](https://github.com/darkhonor/maknae/issues/887): `screen/frame.rs` is gone. The session is drawn by the view, `bins/maknae/src/screen/tui/view/`, through `tui/screen.rs`, and wrapping and placing share one measure, `tui/measure.rs`.)* Which one is a choice that ages: libraries are abandoned, forked and overtaken, and a terminal library is no help to a web, desktop or mobile interface. The maintainer wants to be able to choose, and change the choice, without touching the session.

This is the reasoning of AGENTS.md's core principle 7, modular by contract where a real substitution axis exists, applied to the person's side.

## Decision

1. **The session's behaviour lives in one client core with no user interface in it.**
   - **Actions go in:** what the person or the front end did, such as submit, add, stop, drop, leave, or "this report was seen".
   - **State comes out as data:** connection, tasks, entries, notices, and requests not yet sent or answered. Where the state has a meaning, such as a task's state or why a task closed, it is a typed value, and the front end chooses how it looks.
   - **The kernel connection is a stream of operations and answers.** The core hands out the next operation, such as "submit this text" or "collect after this cursor", and is given its answer later, as `Book::next_op` and `Book::done` work today. It performs no I/O. What turns an operation into a kernel verb (`Tasker`, the plane leaf, the forge tokens and the choice of bindings) stays behind that line, in today's local client, until a second program needs it. *(Corrected 2026-12-31, [ADR-0043](ADR-0043-maknaes-own-certificate-authority.md): the local client holds no plane leaf. It checks the kernel's leaf against the internal issuer and presents none.)* *(Noted 2026-12-31, [#887](https://github.com/darkhonor/maknae/issues/887): a session over several agents gets them from `Desk::next_op` and `Desk::done`, which serve one `Book` per agent, typed requests first. Every collect that acknowledges names one task as well as a cursor, so it removes at the kernel only that task's reports, whose entries were seen; a collect that names no task carries no cursor.)*
   - **The core's API names no row, column, colour, key, escape sequence or UI library type.**
   - *Failure it prevents:* a second front end re-implementing the acknowledgement and unknown-outcome rules, and getting one wrong.

2. **The core is a new crate, `maknae-client`, and no UI library is reachable from it.**
   - `maknae-agent` is not the place: `maknae-agentd` links it and has no user interface. `maknae-agent` never depends on `maknae-client`.
   - **`maknae-client` depends on `maknae-proto` and `maknae-graph`, and on no other Maknae crate.** *(Widened 2026-12-28, maintainer, #913: this allowed `maknae-proto` alone. `maknae-graph` has no dependencies and makes no operating-system call, so decision 8 still holds.)* Small platform-neutral utility crates, such as `zeroize`, are allowed. *(Corrected 2026-12-28, maintainer: this said `maknae-client` may depend on `maknae-agent`. That crate reaches `maknae-forge`, `maknae-config`, `maknae-io` and `nix`, so the core could not have compiled for Windows, and the whole chain served three small types for a repository that could not be bound.)* Matching a repository to a forge stays in the local client, which gives the core the result as plain data.
   - **What is about a terminal goes to `bins/maknae`:** the frame composer, the key decoder, the editor, row wrapping, and the record of which rows were drawn. So do printing, prompting and terminal escaping, wherever they sit today, `board.rs` and `tasking/text.rs` included. *(Corrected 2026-12-31, [#887](https://github.com/darkhonor/maknae/issues/887): the frame composer is replaced by the Ratatui view, `screen/tui/view/`, drawn through `screen/tui/screen.rs`; the rest of this list is unchanged.)*
   - **What is about the session goes to `maknae-client`:** the logic in `tasking/` and the store of entries, which is split from the row code it shares `screen/blocks.rs` with.
   - A type both sides need that is not about a terminal, such as `FixedText`, goes to `maknae-client`, and the front end uses it from there. *(Corrected 2026-12-28: this said it stays in `maknae-agent`, which the core no longer depends on. The agent loop does not use it.)*
   - `maknae-client` is untrusted code. It joins `LOOP_CRATES` in `ci/gates/lib.sh`, so the gate fails if a member of `TRUSTED_ROOTS` reaches it.
   - **The change that adopts a UI library confines it in `deny.toml`** to the front end that uses it, as the cryptographic libraries are confined (ADR-0030). It bans every crate whose types the library exposes, not only the library's own name, and shows the ban red once. A ban on the main crate alone does not hold: a library split into crates can be reached through its core crate (measured with cargo-deny on one candidate, 2026-12-25; #886).
   - *Failure it prevents:* library types returning to the core one convenient import at a time, until replacing the library means rewriting the session.

3. **A UI library is an implementation detail of one front end.**
   - Adopting, replacing or dropping one changes that front end only. It needs no change to the core, to another front end or to this record.
   - Inside the front end, the library's types stay in the code that draws. The input editor, the escaping and the wiring to the core do not use them.
   - A front end may use no library at all, as line mode does.

4. **Any front end meets the same bar, whatever draws it.** A library that cannot meet it is not adopted.
   - **It decides nothing about access.** Every request is decided by `maknaed` for the person's own principal, whichever front end sent it (ADR-0006, ADR-0035). A front end or the core may refuse early what cannot succeed, to tell the person sooner. Neither treats a request as permitted.
   - **It escapes untrusted text for its own medium** (decision 5).
   - **It says "seen" only for what was shown, whole.** A report was seen when all of its text reached the person's display. Handing text to a library does not prove that: one may shorten or drop text without saying so, or return before anything is written. So the front end checks that the library placed all of the text, and that the output was written. A cut is visible or it does not count. *(Noted 2026-12-30, [#886](https://github.com/darkhonor/maknae/issues/886): terminals do not agree on how wide some characters are, so on a terminal "shown" has a limit. The Ratatui screen leaves the room that glibc, tmux and Vim give each character, and sends the whole frame again when it holds text they may draw differently, so such a character never hides the text after it. What remains: a terminal can lose a combining mark itself where it gives the mark a column that was not left for it. Vim's `:terminal` does this to Korean stored as separate letters, and shows only the first consonant of each syllable. A terminal set to draw ambiguous-width characters two columns wide is not supported.)*
   - **It bounds what hostile text can cost,** in bytes and in work, and it never lets an agent's text imitate the operator's banner or Maknae's own lines.
   - **It keeps ADR-0026.** Every buffer Maknae owns that holds a prompt or a report is zeroizing from allocation and never grows. If a library keeps its own copy of that text, the change that adopts it adds the row to ADR-0026 decision 2 and gets the maintainer's ruling on it.
   - **It can be used without sight of colour or motion.** No meaning is carried by colour alone, and line mode stays available as the accessible path for a terminal.
   - **On a terminal, one owner holds the terminal's modes,** and it keeps what `bins/maknae/src/screen/term.rs` gives today: a stalled terminal never blocks the session, the terminal is restored after a panic or a signal, a stop is refused where nothing could resume it, and the conversation is not left in the scrollback.

5. **Text that Maknae did not write is typed as untrusted, stored unescaped, and escaped by each front end for its own medium.**
   - Reports, summaries, names and refusal text reach a front end in a type of their own. It has no `Display` and no accessor that returns the bare `&str`; a caller reads it only through an escaper it names, and `Debug` prints a length only. `SecretText` does not serve, because its `expose` returns the text itself.
   - A terminal front end shows the characters `maknae_proto::is_display_unsafe` refuses as visible escapes, as today, before the text reaches any library. A library that drops them silently is safe for the terminal, but the person would not know they were there.
   - A front end that formats the text, such as Markdown, escapes **after** parsing. A parser that decodes character references can turn harmless source text into a live control character.
   - *(Added 2027-01-01, [#888](https://github.com/darkhonor/maknae/issues/888).)* The terminal session is such a front end: it shows a report's text formatted as Markdown, escaped after the parse, and Ctrl-R switches every report between formatted and as sent. The formatting lives in `bins/maknae`; the core holds no Markdown, rows or styles. The parse is bounded in nesting, events and the bytes it shows against the source, and the columns aligned tables take are bounded the same way: a table past that bound is shown as sent. A report past any other bound, or over 64 KiB (the parser's first pass over the whole text cannot otherwise be bounded, and the kernel allows a report of up to 16 MiB), is shown as sent, whole. Line mode prints reports as sent.
   - *Failure it prevents:* escaping for one medium being taken as safe in another. Text escaped for a terminal is not safe in HTML.

6. **Credentials never enter the core's state.** Vault tokens, plane keys and forge tokens stay with the connection's implementation. *(Corrected 2026-12-31, [ADR-0043](ADR-0043-maknaes-own-certificate-authority.md): the local client holds no plane key; its credentials are the person's Vault token and forge tokens.)* The state may say that a login expired; it never carries the login.

7. **No local front end serves its interface on a network port.** A local front end links the core and reaches `maknaed` over the client socket, where the kernel attests the person's uid (ADR-0006 decision 4). An HTTP listener on loopback would put its own uid in place of the person's, and would be reachable by every account on the host and by web pages in the person's browser. A remote front end goes through the gateway ([#117](https://github.com/darkhonor/maknae/issues/117)), never through a listener of its own.

8. **The core runs wherever a client can** *(added 2026-12-28, maintainer)*. The server runs on Linux or macOS. Clients are meant for macOS, Linux and Windows desktops, iPhone and Android.
   - **The core makes no operating-system call and compiles for Windows, iOS and Android.** Its public interface is owned, plain data, with no lifetimes and no generic parameters, so that another language can call it.
   - **`maknae-io` is not made portable.** Its guarantees rest on Unix descriptors, owners and modes, and a version for every platform would have to weaken them or pretend to them. It stays below the programs that run on a Maknae host. Each client brings its own connection, credential storage and screen for its platform.
   - **An iPhone client is written in Swift, to use Apple's own libraries and feel native, and may re-implement the core instead of linking it.** Access control does not depend on the choice, because `maknaed` decides every request and trusts no client. Drift does: a second implementation can resend an unknown outcome, or call a report seen too early. So a re-implementation passes the same test cases as the Rust core, kept as data that both can run. *(Noted 2026-12-31, [#887](https://github.com/darkhonor/maknae/issues/887): the cases in `crates/maknae-client/conformance/` describe one agent's `Book`; none describes the `Desk` over several agents.)* Whether the iPhone client links the core or re-implements it is chosen with the gateway ([#117](https://github.com/darkhonor/maknae/issues/117)), whose design settles how much of the session a phone holds.
   - *Failure it prevents:* a host-only dependency entering the core and closing a platform nobody was building for that day.

9. **The interface reads one compiled graph** *(added 2026-12-28, maintainer; [#913](https://github.com/darkhonor/maknae/issues/913))*. *(Corrected 2027-01-01, #913: this said nothing builds it yet. `maknae_client::ui::compile` builds the part that comes from the person's settings; the policy portion is not built.)*
   - **It has two sources.** How the interface looks and is laid out comes from the person's configuration files in `~/.maknae`. What the person may do comes from `maknaed` after they log in, and is dropped at sign-out. A client on a platform with no `~/.maknae` passes in the settings it keeps itself.
   - **It is compiled, not a record of what the person typed.** The files are the source. The graph holds no conversation, prompt, report or credential.
   - **It is a `maknae-graph` graph in its own vocabulary,** as the tool catalog is ([ADR-0039](ADR-0039-the-per-subject-tool-catalog-and-forges.md) decision 3). A platform adds record kinds for its own features. The front end reads the files and the core compiles, so the core still performs no I/O.
   - **A client is a policy enforcement point, and `maknaed` stays the only decision point** ([ADR-0035](ADR-0035-policy-enforcement-points-placement-and-trust-tiers.md) decisions 1 and 2). It enforces toward the model's tool calls, not toward its own user, who controls the program. It uses the policy in the graph to refuse early or to hide what cannot succeed. Nothing in the graph is permission, and decision 4 stands: every request is still decided by `maknaed`, which accepts no graph from a client.
   - **The policy portion is that person's own rights and limits,** never the rules, the deny lists or another person's rights. No settings file can supply or change it. How it is delivered is decided with [#876](https://github.com/darkhonor/maknae/issues/876).
   - **The vocabulary is `maknae_graph::ui`, and the settings file is `~/.maknae/ui.yaml`** *(added 2027-01-01, #913)*. Two records so far: the interface, and the palette it wears. Kinds 1 to 99 are common to every client and 100 and up belong to one platform. The policy portion gets kinds of its own with #876; until then a graph that holds any other kind is refused.
   - **A person picks a palette by name and sets no single colour** *(added 2027-01-01, maintainer)*. The palettes are in the core, so every client that links it shows the same colours, and a test holds each to WCAG 2.0 AA contrast before it ships. *(Noted 2027-01-01, [#889](https://github.com/darkhonor/maknae/issues/889): a palette holds either its fixed colours or one of two words, `system` for the colours the person's own system gives a program and `plain` for none. A test can hold only the fixed ones to a contrast. `/theme` switches for the session and writes no file. A person's request for no colour, such as `NO_COLOR`, chooses the default and never overrides a palette they name.)*
   - *Failure it prevents:* two parts of an interface disagreeing about what the person may do, or a settings file passing for policy.

## Alternatives considered

- **Name the terminal library in this record.** Rejected by the maintainer, 2026-12-25: the interface should outlive the library.
- **An abstract widget layer over every UI library,** so that one description of the screen draws anywhere. Rejected: it is a UI library of our own, limited to what all of them share. The seam is the session's state, not the screen's contents.
- **Put the core in `maknae-agent`.** No new crate. Rejected by decision 2: the Agent Daemon would carry a person's session logic.
- **A cross-platform abstraction over `maknae-io` and `nix`,** so that the core could keep depending on `maknae-agent`. Rejected by decision 8 (2026-12-28): the core needs none of what it would abstract.
- **A second binary format for the interface's state.** Rejected by decision 9 (2026-12-28): `maknae-graph` already has a versioned, bounds-checked one, shared with the kernel.
- **A local HTTP API that every interface calls.** One API for all of them. Rejected by decision 7.

## Consequences

- **Two front ends use the core from the start:** the full-screen session and line mode. They differ enough to show that the core is neutral, and nothing is built for an interface nobody has asked for yet.
- **A web, desktop or mobile front end becomes possible, not free.** A local one links the core. A remote one still needs the gateway, and its own decision about where the core runs.
- **Choosing a library is an issue, not an ADR,** unless it cannot meet decision 4 without changing it. #886 carries the first choice for the terminal and its evidence.
- **Accepted cost:** each front end does its own escaping, layout and proof of "seen". The core cannot do them, because they depend on the medium.
- **The other `maknae` commands** move onto the core when they are next touched. This record does not require it.

## Not decided here

- Which library draws the terminal session (#886), its layout (#884) and ~~its themes (#889)~~ *(decided 2027-01-01, decision 9)*.
- ~~The record kinds of the interface graph and the name of its settings file (#913).~~ *(Decided 2027-01-01, decision 9.)*
- Any web, desktop or mobile interface, its toolkit or its language, except that an iPhone client is written in Swift (decision 8).
