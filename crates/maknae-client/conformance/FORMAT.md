# Client conformance cases

A client of `maknaed`, in any language, should pass these cases. They test four rules from ADR-0042, one file per rule:

- `unknown-outcome-not-resent.json`: a request whose outcome is unknown is shown once, its outcome is said once, and it is never sent again.
- `close-from-the-kernels-field.json`: a task's close is the value in the kernel's `close` field, never something read from the agent's text.
- `unread-reports-are-kept.json`: a report or close the person has not seen is never acknowledged and never pushed out.
- `hostile-text-stays-untrusted.json`: an agent's text comes out as a report with exactly its characters, and nothing in it acts.

The runner plays the kernel and the person. It drives the client and checks what the client holds and sends.

## A file

`{"rule": "<the file name without .json>", "cases": [{"name", "room", "steps"}]}`. Every case begins a new session: the person is enrolled with the agent, the clock is at 0, the kernel holds nothing and nothing is acknowledged. `room` is the number of bytes of text the conversation may hold, or `null` for plenty. A runner chooses the client's own storage settings itself. The Rust runner stores text in 64-byte blocks, so ordinary texts span blocks.

## Numbers

- **Time** is in milliseconds, counted from 0.
- **Task number:** tasks are numbered from 1 in the order the client first hears of them. In `kernel` a task's number is its place in the task list, which is also its submission order. Cases are written so that a client which lists tasks first and one which collects reports first number the tasks alike. So a task has one number in every step.
- **Arrival number:** the order in which the kernel received the reports. It rises through the case. A collect acknowledges up to an arrival number.

## Steps

Each step is an object with one key.

- `{"kernel": {"tasks": [...], "reports": [...]}}`: what the kernel now holds. `tasks` is every task it has, in submission order, each `{"state", "close"}`, and replaces the list before it. `state` is `queued`, `working`, `reported`, `closed` or `held`. `close` is `null` or one of `stopped`, `dropped`, `agent_gone`, `agent_lost`, `withdrawn`, `parent_ended`. `reports` are the reports that have just arrived, each `{"arrival", "task", "close", "text"}`. Each arrival number is higher than any before it. They join the reports the kernel already holds. A report with a `close` closes the task, and its text is the agent's.
- `{"run": {"ms": N}}`: the clock moves N forward at once and the client is ticked. Then every read the client asks for is answered from what the kernel holds, until it asks for nothing. A read is a collect of reports, a list of tasks (all of them, or one page of those after a submission order) or one task's status. A collect that acknowledges up to N removes the reports up to N. It then returns all the rest in arrival order, including those it delivered before. Every answer fits on one page. If the client hands out anything that is not a read, the case fails, because that is a request sent again. More than 64 reads in one run also fail the case.
- `{"act": ...}`: the person asks for something. It is one of `{"submit": {"text"}}`, `{"add": {"task", "text"}}`, `{"stop": {"task"}}`, `{"drop": {"task"}}` or `"stop_all"`. A `null` task means the newest open one.
- `{"sends": ...}`: reads are answered as in `run`, without moving the clock, until the client hands out a request. That request must be this one, which has the same shape as in `act` but never a `null` task. It stays in flight, and the next step must be `fails`.
- `{"fails": ...}`: the request in flight ended in one of three ways: `"refused_outcome_unknown"`, `"unreachable_maybe_sent"` or `"unreadable"`. In each, the client cannot know whether the kernel acted. The kernel holds what the case says it holds.
- `{"next_collect_fails": ...}`: the next collect the client sends ends in the same three ways. The kernel acts on that collect's acknowledgement, and the answer is lost. The case fails if no collect comes.
- `{"seen": N}`: the person has now seen task N's report or close, whole, in every entry that shows it. The case fails if no entry shows it.
- `{"holds": [entries]}`: the conversation holds exactly these entries, in this order. This step appears only where `room` is `null`.
- `{"includes": [entries]}`: the conversation holds at least these entries, in this order, and possibly others between them.
- `{"acknowledged": N}`: the highest arrival number any collect has acknowledged so far, failed collects included, or `null`.

An entry is one of the following.

- `{"request": {"task", "text"}}`: what the person submitted (`null` task) or added to task N.
- `{"report": {"task", "text"}}`: a task's report.
- `{"close": {"task", "close"}}`: a task's close, with the kernel's value.
- `{"outcome_unknown": ...}`: the notice that a request's outcome is unknown. It names the request as `"submit"`, `{"add": N}`, `{"stop": N}`, `{"drop": N}`, `"stop_all"` or `"collect"`.

Nothing else a client writes is compared: that a task started, that a request was refused, help, the connection's state. Whether an entry is marked seen is not compared either.

## Text

Text is compared character by character, as the exact sequence of Unicode code points. Some languages' string equality does not do this. Swift's `==` on `String` treats canonically equivalent sequences as equal, such as `e` followed by U+0301 and the single `é`. Compare the code points or the UTF-8 bytes instead.

## What a runner refuses

A runner refuses any file it does not fully understand. It refuses an unknown key, a missing key and a repeated key. A key that may be `null` must still be written. It refuses an array where an object belongs, and a `null` anywhere except `room`, `task`, `close` and `acknowledged`. A value without fields is written as its bare name: `"stop_all"`, never `{"stop_all": null}`. It also refuses:

- a `rule` that is not the file's name;
- an empty `cases` or `steps`;
- a repeated case name in one file;
- a case with no `sends`, `holds`, `includes` or `acknowledged`;
- `holds` in a case with a room;
- a directory that does not hold exactly this page and one file for each rule.

## Left open on purpose

- **Timing:** when and how often a client reads. Each run in these cases is a minute long, and a client is expected to collect at least once in a minute.
- **The order of reads:** for example, listing before collecting.
- **Memory accounting:** how much room an entry costs, and what a small room keeps besides the entries named. Small rooms leave a wide margin, and their cases use `includes`.
- **Wording:** every line besides the entries above.
- **After a collect of unknown outcome:** whether reports already shown are shown again.
