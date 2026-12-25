# ADR-0009: Subject-side OS DAC evaluation — fd delegation on the local lane, confinement from the daemon's own fd table, and lane-conditional applicability

- **Status:** Accepted (operator-ratified 2026-08-30)
- **Date:** 2026-08-30
- **Deciders:** Alex Ackerman (operator)

## Context

[ADR-0020](ADR-0020-access-control-model-and-vocabulary.md) §5 makes `maknae-authz-basic` the **DAC layer** of the access model. Operator ruling 2026-08-29: *"`-basic` should leverage OS DAC controls on whichever supported OS it's running on."* A DAC decision that ignores the operating system's own discretionary controls is not a complete DAC decision, and [#186](https://github.com/darkhonor/maknae/issues/186) filed the gap.

**This is a violation of a ratified trust assumption, not merely an incomplete feature.** [ADR-0006](ADR-0006-client-authentication-model.md) trust assumption 8 (2026-08-22) states: *"No Maknae component performs an action on a client's behalf that exceeds that client's own authority on the host or in the policy model … Any design change that would have the trust plane act with its own privileges **for** a client is a security decision requiring an ADR, not a convenience."* The shipped `fs.read` path does exactly that — it resolves a client-supplied name with `_maknae`'s credentials. **This ADR is the discharge of that clause**, and decision 1 *restores* the assumption rather than carving an exception into it.

**Amended 2026-10-04 (#435):** the bullets below describe the state when this ADR was written. `read_pep` no longer exists; reads go through `crates/maknae-kernel/src/mutation.rs`, and the owner and confinement root are the requester's, as the amendment after decision 4's macOS bullet records.

**What is true today.** The `fs.read` path enforces DAC by **confinement at the anchor**, not by evaluating the subject's access to the target:

- `crates/maknae-kernel/src/run.rs::read_pep(home, owner_uid, path, budget)` is called with `owner_uid = principal.uid` — the *enrolled principal*, never `peer_uid`.
- `crates/maknae-kernel/src/handler.rs::read_plan` names `TargetRequired { owner: None, mode_mask: None, .. }`.
- `crates/maknae-kernel/src/handler.rs::build_authz_request(verb, peer_uid)` stamps `subject.uid` and `resource.path` — the only two uses of `peer_uid` in the decision.

Nothing anywhere calls `access(2)`, `faccessat(2)`, `seteuid`, or `setfsuid`. **The subject's identity never reaches the filesystem access decision.** The daemon resolves a name supplied by the client and opens it with its own credentials — the confused-deputy shape, general to `fs.read` rather than specific to `admin.config.show` ([#162](https://github.com/darkhonor/maknae/issues/162)).

### The failure that motivates this ADR: the privilege gradient was recorded backwards

#186's worked example reads: *"root writes `/home/alex/.hidden` mode `0600` owned by `root` … the daemon opens it **with its own privilege** and returns the content."* It prescribes the remedy accordingly — *"`faccessat2` with `AT_EACCESS` against the subject's credentials."*

**Both halves are wrong, and the measured deployment is why.** `packaging/common/maknaed.service`:

```
User=_maknae
SupplementaryGroups=maknae
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectHome=read-only
```

1. **The daemon is not more privileged than the subject — it is differently privileged, and mostly less.** `_maknae` gets `EACCES` on a root-owned `0600` file exactly as `alex` does. **The issue's own worked example does not reproduce.** The real asymmetry is credential *difference* (`_maknae` + group `maknae` versus `alex` + `alex`'s groups), and the residual divergence is narrow: a root-planted file grouped to `_maknae` and unreadable by the subject.

2. **The prescribed mechanism cannot be built.** `access(2)` and its relatives answer for the *calling* process; there is no syscall that asks "could uid X read this inode." Answering for another subject requires assuming that subject's credentials — `setfsuid`/`setfsgid`/`setgroups` — which needs `CAP_SETUID`/`CAP_SETGID`. The unit file drops **all** capabilities and sets `NoNewPrivileges=yes`. This is not difficult; it is **structurally foreclosed, deliberately**, by the daemon's best hardening.

The remaining option the issue itself forbids: *"Do **not** put `owner`, `mode`, and `gid` on the request and have `-basic` recompute the mode algebra. ACLs, supplementary groups, and — on the shipped platforms — SELinux and AppArmor mean a hand-rolled calculation is **not** equivalent to what the kernel decides."* That prohibition stands and this ADR does not weaken it.

### A second measured fact: the daemon cannot traverse a STIG'd home at all

`crates/maknae-io/src/syscall.rs::open_parent_by_path` opens the anchor with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` — **read**, not search. [ADR-0021](ADR-0021-fail-closed-storage-io-tightenings.md) decision 3 states this deliberately: *"A plain `open(2)` of the file needed only search (`x`) permission on the directory; the anchor open needs read (`r`)."*

A STIG'd home is `0700`, owned by the subject. `_maknae` therefore fails `open_anchor_resolved("/home/alex", …)` with `EACCES` → `ReadRefusal::Unavailable`. **`fs.read` is already non-functional against a STIG'd home**, today, before any change in this ADR. The anchor *requirement* (`mode_mask: Some(0o022)`) happily admits `0700`; the anchor *open* cannot. That contradiction is shipped, and it is filed as [#194](https://github.com/darkhonor/maknae/issues/194).

Any design in which the daemon resolves a name beneath the subject's home inherits this. A passed directory fd does not help: `openat`/`fstatat` still check `MAY_EXEC` on each component **against the caller's credentials** — a dirfd anchors where a walk starts, it confers no traversal rights.

### The remote lane has no uid at all

[ADR-0006](ADR-0006-client-authentication-model.md) decision 5: *"the remote client **never reaches `maknaed`** — its session is `client↔gateway`."* The gateway validates OIDC and asserts the principal over a separate internal mutual-mTLS machine channel. *(Amended 2026-11-05, [ADR-0006](ADR-0006-client-authentication-model.md) decision 11: the gateway forwards the IdP's signed token over that channel, and `maknaed` verifies it on every request; the gateway no longer asserts the principal.)* Decision 7: locally the principal is the `SO_PEERCRED` uid; remotely it is *"the validated OIDC principal (and its claims → subject attributes)."*

A remote subject therefore has no process, no uid, and no file descriptors on the Maknae host. **OS DAC is a local-lane control.** Any design that treats it as universal either fabricates an answer remotely or — under [ADR-0008](ADR-0008-authorization-composition-contract.md) decision 4's *unknown → Deny* — denies every remote read the day the gateway lands.

## Decision

### Mutation extension (2026-09-07, #158) — subject-side namespace attempts

The operator confirmed that namespace mutations must work within the OS's actual permission-check timing. An existing parent-directory descriptor identifies a location; it does **not** pre-authorize creation, unlink, or mkdir by another process. For these operations Maknae may authorize a **subject-side attempt** after the composed PDP permits its intended paths and the primary audit sink durably records intent. The supported CLI then performs the operation under the subject's own credentials, where the OS accepts or refuses it. Completion is explicitly **client-reported**; neither an attempt authorization nor a client report is evidence that the daemon performed or independently verified the effect. A disconnect leaves an incomplete operation, never an implied rollback or permission to replay.

**Amended 2026-09-26 (#365):** this paragraph.

This extends the existing-object proof below. Every read and write is a subject-side attempt: the daemon decides it against the object's location and label and records it, and the supported CLI performs it under the subject's own credentials, with the outcome client-reported. The daemon accepts as evidence only no-access descriptors (`O_PATH`; on macOS a read-only descriptor until #368), to verify the location it authorizes, and never reads any descriptor it is handed; it never reads or writes a subject's file content. Namespace preparation verifies an existing directory descriptor and constructs intended paths from its kernel-reported location and validated child components. Directory verification has its own type requirement; the regular-file `nlink_exactly_one` rule is not applicable to directories. A parent descriptor must never produce `os_accessible=true` for the intended mutation. Users and admins have identical filesystem authority, bounded by universal path policy, mandatory composition, and actual subject OS permissions.

The shipped policy permits `Write(~/projects/**)` independently of `Read(~/**)` and pairs the sensitive Read denies with Write denies. Replacement and single-entry deletion decide the verified object or parent-plus-leaf; recursive deletion requires a provable whole-subtree Write grant with no potentially intersecting deny. `mkdir --parents` decides every prospective prefix. Root deletion, malformed components, unexpected descriptor kinds, and unsupported remote execution refuse. Namespace directory acquisition uses Linux `O_PATH` or macOS `O_SEARCH`, so a directory that the user may write/search need not be listable. Enumeration still requires read permission. Symlink entries can be deleted without following their targets, and recursive descent refuses symlinks and detected cross-filesystem transitions.

The guarantee for namespace operations is authorization issuance and attributed reporting. An altered CLI can ignore authorization or falsify a report; the daemon does not enforce every filesystem effect of a process that already possesses the user's OS authority. This extension does not introduce a privileged subject executor or resolve the separately parked execution-isolation work.

### 1. The subject's OS access is established by the subject's own `open(2)`. The daemon never assumes credentials.

**Amended 2026-09-26 (#365):** this decision's body.

On the local lane the client process **is** the subject — that is where `SO_PEERCRED` gets its uid. The client opens the object with no access (`O_PATH` on Linux; `O_RDONLY` on macOS pending [#368](https://github.com/darkhonor/maknae/issues/368)) and delegates that descriptor over `SCM_RIGHTS` on the existing UDS, so the daemon can verify where the object is.

After the grant, the client re-opens the object for the granted operation under its own credentials — through `/proc/self/fd/N` on Linux, by path with `O_NOFOLLOW` and a device and inode comparison on macOS — and performs it. The permission check happens at that re-open, and the kernel evaluates the whole stack for that subject — DAC bits, POSIX ACLs, supplementary groups, SELinux/AppArmor labels, mount flags. Nothing is reimplemented, nothing is approximated, and no capability is required of the daemon.

**The OS's answer reaches the daemon as the client's report**, recorded `ClientReported`. **`TargetRequired { owner, mode_mask }` are NOT populated on this path**: evaluating them daemon-side is precisely the mode-algebra reimplementation the operator forbade.

### 2. A `Read` that arrives with no delegated fd is a `Deny`, not a client-side error

**Amended 2026-09-26 (#365):** this decision's body.

The client that cannot open the object **still sends the request**, without a descriptor. The daemon refuses it before the PDP and records the refusal (`read descriptor missing`), which keeps the denial in the AU-3 trail ([ADR-0019](ADR-0019-audit-record-model.md)). A client that silently failed locally would leave the refusal unrecorded.

The daemon cannot distinguish *"the client could not open it"* from *"the client chose to send no descriptor."* **It does not need to: both are refused**, and a client that refuses itself is not a threat. A client the OS refuses at its re-open reports it, and the completion is `ReportedOsRefused`.

### 3. Access and confinement are separate proofs. Both are required.

**Amended 2026-11-09 (#617, [ADR-0034](ADR-0034-the-models-file-boundary.md)): this decision was wrong to make the home a boundary.** The table's first row ("beneath the requester's home") and the sentence "a subject reading its own world-readable file outside the home is still refused" no longer hold. The descriptor proves where the object is, and the PDP decides on that path; there is no home root. A path outside the home is decided by the grants, so a subject reading its own world-readable file outside the home is permitted when a grant covers it and refused by the PDP when none does. The two proofs below stay separate and both required; what "where" licenses is now the grants, the ceiling and `sensitive.yaml`, not a prefix of the home.

**Amended 2026-09-26 (#365):** the table and the sentence following it. **Amended 2026-10-04 (#435):** the table's first row says the requester's home, not the enrolled one.

| Proof | Established by | Guarantees |
|---|---|---|
| the delegated no-access descriptor | the daemon, on its own fd table | where the object is: the kernel-reported path the PDP decides on, beneath the requester's home |
| the client's re-open | the subject's own `open(2)` | the subject has OS access to this object for this operation |

Neither substitutes for the other. The re-open says nothing about *where*; the descriptor's location says nothing about *who*. Confinement remains a **Maknae** control — the `~/**` grant — independent of what OS DAC permits, so a subject reading its own world-readable file outside the home is still refused.

### 4. Confinement is established from the daemon's own fd table, never by daemon-side path resolution

**Amended 2026-11-09 (#617, [ADR-0034](ADR-0034-the-models-file-boundary.md)):** the kernel-reported path from the daemon's own fd table stays the path every decision is made on, but it is no longer prefix-checked against a confinement root. Read "the confinement root" below as gone, and "the confinement prefix-check" and `strip_prefix` as no longer performed; `EscapesAnchor` is not produced for a delegated descriptor. The requester's canonical home remains the PDP's `~` through `SUBJECT_HOME`, and an unresolvable home still refuses every filesystem verb before the PDP. The sentence "it is the only reason a `0700` home is servable" was about the confinement root; the `0700` property survives because matching never opens the home.

The daemon asks the kernel where the received fd points, using its **own** `/proc` entry:

- **Linux:** `readlink("/proc/self/fd/N")`

**Amended 2026-09-26 (#365):** the macOS bullet below — its consumer list and its sentence on enroll.

- **macOS:** `fcntl(fd, F_GETPATH)` — **VERIFIED 2026-08-30** on a `macos-26` runner, the full delegated suite (18 tests) green. `F_GETPATH` and not `F_GETPATH_NOFIRMLINK`: on APFS `/Users` is a firmlink to `/System/Volumes/Data/Users` and the two calls return the two forms; the user-visible form is what an operator writes in `principal.home` and what `realpath` reports, so it is what the confinement prefix-check compares against. *(Corrected 2026-09-04, #216: `principal.home` is not operator-written — `maknae enroll` takes it verbatim from `getpwuid` and re-derives it on every run, with no canonicalization at enroll or load. The `F_GETPATH` choice stands on the form `getpwuid` actually returns on macOS — `/Users/alex`, the firmlink-side name — being the form `F_GETPATH` reports; `realpath` agrees but is nowhere on the path. Where the passwd form and the kernel-reported form differ, every read denies fail-closed, which #216 tracked.)* *(**Resolved 2026-09-12, #216.** The daemon no longer compares two forms. `authz_boot_gate` canonicalizes `principal.home` ONCE, at or above `Principal`, through `maknae_io::resolve_dir` — which is the SAME `F_GETPATH` / `/proc/self/fd` resolver `verify_delegated` names a delegated descriptor with, so the confinement root and the kernel-reported path agree by CONSTRUCTION rather than by assertion. Every consumer reads that one value: the confinement root at both call sites and the `~` expansion every allow/deny glob is parsed against. An unresolvable home refuses boot (`AuthzBootRefusal::UnresolvableHome`) instead of falling back to the configured string. Maintainer ruling: **boot** canonicalizes, not enroll — `bins/maknae` is untrusted by design, so the trust plane must not depend on the CLI having written a canonical value; enroll canonicalizes only for its own work on the home. Operators keep writing `~`, which is the point: nobody should need to know whether their home is NFS-mounted to express policy.)* *(Amended 2026-09-28, #400, [ADR-0027](ADR-0027-unsafe-code-is-confined-to-maknae-sys.md): on macOS, `resolve_dir` no longer opens the home. The `O_SEARCH` open it used needs search permission on the directory itself; measured with a `000` directory the caller owns, the kernel refused it with `EACCES`. The `_maknae`-and-`0750`-home case is pending the macOS acceptance run (#76). *(Measured 2026-09-28, #76: on a notarized install, `maknaed` running as `_maknae` resolved the operator's default `0750` home with `getattrlist` and booted.)* It now calls `maknae_sys::full_path`, which uses `getattrlist(ATTR_CMN_FULLPATH)` and needs search permission on the ancestors only. That is a different call from `F_GETPATH`, so on macOS the two forms no longer agree by construction; `full_path_agrees_with_f_getpath_byte_for_byte` holds the agreement on the `darwin-native` CI lane, which runs whenever Rust changes. Linux still uses the one `/proc/self/fd` resolver.)* *(Corrected 2026-12-25, maintainer: the job is now `macos`, which runs on `main` after a merge, not on pull requests.)* If that is wrong the failure is **fail-closed** — a form mismatch makes `strip_prefix` fail, which denies — never a bypass.

**Amended 2026-10-04 (#435), superseding the "Resolved 2026-09-12, #216" note above where it says boot canonicalizes `principal.home` and `~` expands from it:**

- The confinement root and the anchor owner are the **requester's** canonical home and uid, not the enrolled principal's. The raw home comes from the same `getpwuid` record as the membership answer, taken once per request in the admission lookup. It is canonicalized through the same `maknae_io::resolve_dir` only after the request frame is decoded, and only for a filesystem verb (`fs.read`, `fs.write`, `fs.delete`, `fs.mkdir`); other verbs never resolve it and never wait on it. The step has its own timeout (`maknae_config::HOME_RESOLVE_TIMEOUT_MS`, which the CLI adds to its reply wait for a filesystem verb) and a global capacity of 16 slots, each held by its blocking worker until the worker finishes. Inside that capacity each uid may hold one resolution in flight. The mutation-worker capacity (also 16) carries the same per-uid limit, but only for its blocking worker (preparation and the policy decision): the uid's claim is released when that worker returns, while the global permit is held through the client exchange as before. A home that cannot be used is refused with its cause before any mutation slot is taken. Each uid can therefore have at most one resolution and one mutation worker running: a stalled home (hung NFS, autofs or FUSE) delays only that uid's filesystem verbs, and other users are affected only when 16 distinct uids are stalled at once. The step does not feed the group-lookup circuit breaker. A stall or a full capacity is logged when the state changes, at most once a minute, not per request. The per-uid record is concurrency accounting only; no home value is cached.
- That one value is both the PEP's confinement root and the PDP's `~`. `~` stays symbolic in the compiled policy and binds at decide time through the kernel-stamped `SUBJECT_HOME` attribute; no request field reaches it. There is no second lookup and no cache.
- Boot no longer canonicalizes `principal.home`, and `AuthzBootRefusal::UnresolvableHome` is gone. `principal.home` has no consumer; the field stays in the config shape until #440. A grant written before its folder exists permits once the folder is created, with no restart.
- With no usable home, the connection is still admitted: every filesystem verb is refused, while conversation turns, `whoami`, liveness and admin verbs proceed. The client receives only `not authorized`; the audit record's reason is `requester home unavailable: <cause>`. The causes are `unresolvable` (no home, relative, missing, not a directory, exactly `/`, or not UTF-8), `timed out` (no answer within the timeout), `at capacity for this requester` (the uid already has a resolution in flight) and `at capacity` (all 16 slots are busy). A filesystem verb from a uid whose mutation worker is still running is refused with `mutation worker budget exhausted for this requester`.
- Named residuals. uid 0, or the daemon's own uid, as requester: no new rule; the owner proof and bindings govern them as for anyone. Shared home (two uids, one directory): the owner proof refuses the uid that does not own it. Nested homes (one user's home inside another's): OS DAC decides, because the client opens files as the subject. Home change mid-request (`usermod -d` after admission): the request uses the raw home read at admission, resolved after decode for a filesystem verb; that one resolved value feeds both PDP and PEP, and the next request sees the change. Hard-mounted NFS: a worker that timed out can stay in uninterruptible sleep and keep its uid's slot until the mount recovers or the daemon restarts; once 16 distinct uids are stuck that way, every member's file actions are refused until then. Autofs indirect map: whether a hung automount for one uid delays path lookups in the parent directory for other uids is not measured.

**Amended 2026-10-04 (#440), superseding the #435 bullet's clause "the field stays in the config shape until #440":** `principal.home` is removed from the config shape. `maknae enroll` no longer writes it, and a `maknae.yaml` or `config.d/` member that still carries it is refused at boot with `unknown key 'home' in 'principal'`.

**Amended 2026-09-26 (#365):** this paragraph's check.

Neither touches the subject's directories, so **no permission on the home is required at any level and STIG `0700` homes work unchanged.** Containment then reduces to the component-wise prefix check `delegated_plan` performs (never `str::strip_prefix` — `/home/opx` is a string-prefix of `/home/op`).

This decision is what removes `open_anchor_resolved` from the read path, and it is the only reason a `0700` home is servable.

### 5. `nlink_exactly_one` is load-bearing for confinement and may not be relaxed without superseding this ADR

**Amended 2026-11-09 (#617, [ADR-0034](ADR-0034-the-models-file-boundary.md)):** item 2 below is superseded. With no confinement root there is no prefix check for a single link to make sound; `nlink_exactly_one` now makes path *matching* sound: with one link the kernel reports *the* path, so a grant, a deny and a `sensitive.yaml` entry see every name the object has. That keeps the requirement load-bearing, and it still may not be relaxed without superseding ADR-0034. Items 1 and 3 are unchanged.

The existing requirement now does **triple duty**:

1. it refuses hard-link aliases (its original purpose);
2. it guarantees the kernel reports *the* path rather than *a* path — with exactly one link, `d_path` is unambiguous, which is what makes prefix-checking a sound containment proof;
3. it detects deletion for free — an unlinked file has `nlink == 0` and fails the requirement, on both platforms, with no special handling of Linux's `" (deleted)"` suffix or macOS's silent stale path.

**Measured 2026-08-30 (RHEL 10.2):** an unlinked-but-open descriptor reports `nlink = 0` *and* a `" (deleted)"` suffix on `d_path` — so the `nlink` requirement catches it first and the suffix never needs parsing. A hard-linked object reports `nlink = 2`, so a second name inside or outside the home is refused before confinement is even consulted. *(Corrected 2026-09-04, found by the #216 review: that ordering is not the one `verify_delegated` has. It checks confinement — root soundness, then `strip_prefix` — BEFORE `check_target`, where `nlink_exactly_one` is evaluated. So a descriptor whose kernel-reported name is OUTSIDE the home is refused by confinement, and one whose reported name is INSIDE it passes confinement and is then refused by `nlink` — which branch fires depends on the name the kernel reports for the fd, and with `nlink != 1` item 2 concedes that is *a* name, not *the* name. On the local lane both branches deny, on the same descriptor, before any `Permit`, so item 2's soundness argument holds; the sentence as first written described the design's intent, not the code's order. Tests that assert only an `os dac`-attributed refusal cannot tell the two branches apart — the `a_hardlink_alias_of_a_denied_file_is_refused` case was passing vacuously on darwin until #216, refused at confinement because the fixture's confinement ROOT was in a non-canonical form, never reaching nlink; it was never vacuous on Linux.)*

Without it, an object could be linked both inside and outside the home and containment would prove nothing. **A future change relaxing `nlink` for an unrelated good reason would silently delete this proof.** That is why the coupling is recorded here rather than left in a doc comment.

### 6. The PDP decides on the kernel-reported path, not the client-supplied string

`resource.path` is stamped from the **kernel's answer** for the delegated fd. The client-supplied string is recorded in the trail as *what was asked*, and is not the basis of the decision.

**This is a strict improvement in the deny list's reach.** Today the shipped deny list matches a string the client chose. Under this decision it matches ground truth: a symlink `~/innocent → ~/.ssh/id_rsa` is denied because the deny list evaluates `.ssh/id_rsa`, the path the object actually has.

**Measured 2026-08-30 (RHEL 10.2), because the decision rests on it:** opening `home/innocent` (a symlink to `.ssh/id_rsa`) yields `d_path = …/home/.ssh/id_rsa` — the kernel reports the **resolved** path, not the link. Opening `home/current → versions/v3` likewise reports `…/home/versions/v3`. The deny list therefore sees the object, not the alias.

**Consequent behavior change, stated for the removed-behavior audit ([ADR-0021](ADR-0021-fail-closed-storage-io-tightenings.md)).** Today the read path refuses **every** symlink via `O_NOFOLLOW`. Under this decision symlinks resolve and the policy decides on the resolved path. A legitimate in-home symlink (`~/current → ~/versions/v3`) begins to work where it previously failed. **This is a deliberate loosening**, and it applies the operator's standing correction on `fs.move`/`fs.link` — *"Moving and linking are valid actions in the proper context"* — rather than refusing a valid filesystem feature. The malicious case is not weakened: it is denied by the deny list, on the true path, which is strictly better than a blanket refusal that never consulted policy at all.

The existing suite's `a_symlink_alias_of_a_denied_file_is_refused` stays green, for a better reason.

### 7. The home's owner and mode requirement is retained — enforced by `stat`, not by opening

**Amended 2026-11-09 (#617, [ADR-0034](ADR-0034-the-models-file-boundary.md)): the requirement this decision retained is removed.** With no confinement root there is nothing for it to check, and a group-writable home no longer refuses a request. What it guarded is covered by decision 6 (a planted symlink is decided on its target's path) and by `nlink_exactly_one` (a planted hard link is refused); the rename residual in Consequences is unchanged. ADR-0034 decision 3 says why nothing replaces it one-for-one.

**Amended 2026-09-26 (#365):** this decision's first paragraph, its last sentence. **Amended 2026-10-04 (#435):** the anchor owner is the requester's uid, not `principal.uid`.

Dropping the anchor **open** does not drop the anchor **requirement**. `AnchorRequired { owner: Some(requester_uid), mode_mask: Some(0o022) }` — *"THE alias-planting boundary"*, refusing a home any non-owner can write — is preserved by a plain `stat` of the home path, which requires only search (`x`) on `/home` (universally `0755`) and **no permission on the home itself**. Under SELinux the `stat` also needs `getattr` on the home's type (`user_home_dir_t`), which the shipped policy grants and nothing more.

For each thing the anchor open enforced: inode pinning is replaced by the delegated fd (a stronger pin — an open file description cannot change identity); owner and mode are re-established by `stat` as above; symlink refusal at intermediate components is superseded by decision 6, deliberately.

**Amended 2026-09-26 (#365):** decision 8 — heading, body, and table.

### 8. Filesystem attempts are local-lane only, and the lane is derived from the accepting listener

Every request carries `context.dac_lane` — `AttrValue::Str("local" | "remote")`, always stamped, derived from **which listener accepted the connection** (#114's per-listener split) — and every filesystem attempt carries `context.fs_operation`, stamped by the kernel's preparation.

`maknae-authz-basic` decides `fs.read`, `fs.write`, `fs.delete`, and `fs.mkdir` only on the `local` lane with a preparation matching the action; any other lane, an absent or mismatched preparation, or any `resource.os_accessible` attribute is a **`Deny`**. This is **code-defined and unconfigurable** — in the same class as `Role::Adversary`'s deny-all, and **no `authz.yaml` key enables, disables, or overrides it**. No PEP stamps `os_accessible`: the OS answers when the client performs the operation (decision 1). A remote subject has no process or descriptor on this host, so it has no subject-side attempt; its filesystem access is [#195](https://github.com/darkhonor/maknae/issues/195)'s owed design.

The lane must be un-spoofable: **it is derived from the accepting listener and never from a request field, header, session claim, or anything else a client can influence.** Anything that lets a remote request present as local admits it to a decision that assumes a subject on this host — this is the single most important control in this ADR.

### 9. The composed decision is never more permissive on the remote lane than on the local lane for the same object

Recorded now, before the gateway exists to violate it. Without it, a subject with access to both lanes has an escalation path consisting of choosing the more permissive door.

### 10. The gateway is not granted `CAP_SETUID` to map OIDC principals onto local uids

The tempting way to give the remote lane an OS DAC story is to have the gateway open files as a local uid per enrolled subject. **This is foreclosed.** [ADR-0006](ADR-0006-client-authentication-model.md) assumption 5 bounds gateway compromise to *"impersonation of enrolled remote subjects + the gateway's own scoped machine credential"* and explicitly *"never local principals."* `CAP_SETUID` on a network-facing component extends that blast radius to arbitrary local uid impersonation.

Choosing that route requires **amending ADR-0006**, not merely implementing #117. Whether the gateway uses a single service uid (no OS-level subject separation — policy carries the whole weight, and that must be stated rather than implied) or some other model is [#117](https://github.com/darkhonor/maknae/issues/117)'s decision, not this one.

### 11. The remote lane's DAC-equivalent is unsolved and out of scope

**Amended 2026-09-26 (#365):** this paragraph's first sentence.

Naming the gap is part of the decision, so that nobody reads decision 8's remote-lane refusal as *"handled elsewhere."* It is not handled anywhere yet. Tracked as [#195](https://github.com/darkhonor/maknae/issues/195), a sub-issue of [#117](https://github.com/darkhonor/maknae/issues/117), which is unbuilt — so there is no live hole, only an owed design.

## Consequences

- **[ADR-0021](ADR-0021-fail-closed-storage-io-tightenings.md) decision 3 narrows; it is not overturned.** Parent-directory *readability* remains the contract precondition for anchored I/O over **daemon-owned artifacts** — config, vault CA pins, credentials, the audit sink. It no longer governs **subject-owned homes**, because `fs.read` leaves the anchored path entirely. ADR-0021 carries the reciprocal note in place, dated.

- **`peer_uid` acquires a third use.** Today it is stamped as `subject.uid` and used to build the anchor requirement. It now also authenticates the *sender of the fd*: [ADR-0006](ADR-0006-client-authentication-model.md) decision 4 already specifies `SO_PASSCRED` with per-message `SCM_CREDENTIALS` matching the session's bound uid, to close T13. **That control, already designed and not yet built, is exactly what makes fd delegation safe** — a connection fd handed to another uid does not let that uid present its own fds as the session subject's authority.

- **macOS carries a documented weaker attribution.** It has no per-message sender-credential facility (`LOCAL_PEERCRED`/`LOCAL_PEERTOKEN` are connection-scoped). ADR-0006 already books this as a T4-class voluntary-credential-sharing residual bounded by the visit clock. Fd delegation sharpens it from *"someone else can drive your session"* to *"someone else's fd can be presented as your authority"* — the same class, restated here because the consequence is now about object access rather than session control.

- **MEASURED 2026-08-30 (RHEL 10.2, systemd 257, `systemd-run --user`): `d_path` is unaffected by `ProtectHome=`, in every mode.** The concern was that `d_path` is computed against the reading process's mount namespace, so a masked `/home` might render a received descriptor unreachable. It does not. An fd opened outside the sandbox and inherited into a unit resolved to `/home/operator/dpath-probe.txt` and read its bytes correctly under `read-only`, under `yes` (where `ls /home` is `Permission denied`), and under `tmpfs` (where `/home` is replaced outright). The reason is that `ProtectHome` **overmounts** `/home`; it does not detach the mount the descriptor was opened on, and `d_path` walks that mount.

  **The macOS condition, and how it was DISCHARGED (corrected 2026-08-30, same day it was written).** macOS is a **deployment target**, not a dev convenience — `packaging/isolation-contract.md` said otherwise and was corrected in place after that framing was used, on this very ADR, to argue an unverified lane was acceptable.

  The condition as first written said verification could happen on **Wrathion** (the operator's Apple Silicon host) *and nowhere else*, because CI was `ubuntu-latest` only and all three standing test hosts are Linux. **That is no longer true and the condition is met.** A `macos-26` CI job now runs the delegated suite on every PR touching the covered crates, and **Wrathion runs macOS 26 on Apple Silicon — so the runner has both OS-version and architecture parity with it.** CI verification here is equivalent to a Wrathion run, not a weaker stand-in, and it repeats on every change rather than once. *(Corrected 2026-12-25, maintainer: the macOS job runs on `main` after a merge, not on pull requests.)*

  **What parity does NOT extend to:** `maknae-vault` and above *(2026-10-27, ADR-0030: `maknae-crypto` and every crate that depends on it, which includes `maknae-seal`, `maknae-state` and `maknae-vault`)*. `aws-lc-fips-sys` and `ring` need a macOS SDK their build scripts cannot get on a hosted runner, so the FIPS surface is still unbuilt there and **Wrathion remains the only lane for it**. Whether `aws-lc-fips` is FIPS-140-3 *validated* on macOS arm64 — as opposed to merely compiling — remains open. *(Sharpened 2026-09-12, #227: the question is now precisely stated. macOS necessarily runs the **dynamic** module — upstream refuses a static FIPS build outside Linux (`aws-lc/CMakeLists.txt:842`) — so the applicable validation line there is **#5298**, not the #5314 this repository cited. What remains open is the **operational-environment** question and that alone: macOS on Apple Silicon appears on neither certificate's tested-environment table. **MAINTAINER RULING 2026-09-13 (restated; first given 2026-09-12): ANY 3.x implementation is approved.** The AWS-LC-FIPS **3.x line** is what CMVP validated and what an assessor evaluates; that the certificate was issued at 3.1.0 while the pinned crate vendors 3.6.0 is **not a finding** and is not tracked. Prose treating it as an unresolved 'version mapping' is struck and must not be reintroduced. Separately, and a packaging obligation rather than a compliance one: the module is a **dylib** that must be shipped and pinned by absolute install name, or an unresolved `@rpath` can bind **some other `libcrypto` entirely** (corrected 2026-09-19, #320: this said *non-validated*; the hazard was never about the CMVP list, and Maknae's own module is no longer on that list — [ADR-0025](ADR-0025-fips-validation-is-a-goal-not-a-constraint.md)) — see `packaging/macos/README.md`.)* *(Corrected 2026-09-11, #198: this was true while `darwin-native` inherited the Linux cross-check's SDK-free crate list. The `macos-26` hosted runner HAS the SDK; the native lane now runs `cargo test --locked --workspace`, FIPS crates included, on every Rust change, and is CI evidence for the FIPS surface. What remains true: those crates cannot be **cross-checked from Linux**, and whether `aws-lc-fips` is FIPS-140-3 **validated** on macOS arm64 is a separate, open question. Wrathion is no longer the only lane once that first hosted run is green; until then the sentence above describes the state before #198.)* *(Resolved 2026-09-11, #200: that hosted run is green, and the validation question is answered — macOS arm64 is NOT a tested operational environment of CMVP certificate #5314 — the module line is ported there, not validated. **The module's VERSION is not at issue: any AWS-LC-FIPS 3.x implementation is approved (maintainer ruling 2026-09-13), so the 3.1.0-vs-3.6.0 distinction is not a finding and the clause that said otherwise is struck here.** The remaining limitation is the operational environment alone. Maintainer ruling and the certificate's OE table are recorded in `packaging/isolation-contract.md`.)* *(Corrected 2026-09-19, #320: the premise of every clause above — that Maknae pins the **3.x** line — no longer holds. `maknae-vault` now takes `aws-lc-rs >=1.18` / the AWS-LC-FIPS **4.x** module, so that RUSTSEC-2026-0285 could be fixed; upstream lists v4.0 static and dynamic as **Modules In Process**, not validated. The macOS **dynamic** / Linux **static** split survives — v4.0 was submitted as the same two modules — but the answer to "is the module Maknae ships validated?" is now **no on both platforms**, by maintainer ruling that FIPS validation is a design goal rather than a constraint in force. Nothing in this ADR's own subject — subject-side OS DAC evaluation, the `F_GETPATH` lane, the darwin CI lanes — is affected; the FIPS posture text is. The decision of record is [ADR-0025](ADR-0025-fips-validation-is-a-goal-not-a-constraint.md); `packaging/isolation-contract.md` carries the normative platform statement. Also measured the same day: **`ring` is no longer in the graph at all** — `cargo tree -i ring --target all` prints no tree — so the sentence above naming it beside `aws-lc-fips-sys` as SDK-blocked now overstates the set by one crate; the blocked crates are `aws-lc-sys` and `aws-lc-fips-sys`.)*

  **Both layers earned their place on their first runs.** The cross-compile check caught `RecvFlags::CMSG_CLOEXEC` not existing on darwin, which meant `recv_delegated` did not compile there at all. `MSG_CMSG_CLOEXEC` is a Linux extension, so off Linux a received descriptor arrives **without close-on-exec** and `FD_CLOEXEC` is set explicitly instead — leaving a real window between the `recvmsg` and the `fcntl`. That is a **security-relevant platform delta**, and a Linux-only CI would never have surfaced it.

  **Consequence — this is available hardening, not a constraint.** Once fd delegation lands the daemon never traverses a home at all, so `ProtectHome=` may be tightened from `read-only` to `yes` or `tmpfs` without breaking the read path. Not done in this ADR (it belongs with the implementation and its own removed-behavior note), but the door the earlier draft nailed shut is open. *Residual, stated: measured on the user manager; a system unit applies the same namespace directives through the same mechanism.*

  **ACCEPTANCE, 2026-08-30 — the owed confirmation, done better than promised.** Rather than a `ProtectHome` re-measurement, the whole premise was proven end to end on the Rocky 10.2 acceptance host (Rocky 10.2, el10 kernel 6.12, **SELinux enforcing**, fapolicyd active, STIG'd) across a **real privilege boundary between two real users** — the case no unit test can express, because a test process cannot be two uids at once:

  ```
  daemon euid=991 | home 0o700 owner=1006
  daemon opens by NAME: EACCES   |   traverses the home: EACCES
  subject delegated its descriptor
  kernel-reported path: /home/maksubj/notes
  fstat: nlink=1 size=43 owner=1006 regular=True
  bytes read THROUGH the descriptor: b'SUBJECT-SECRET: only maksubj may read this\n'
  RESULT: PASS
  ```

  A service-account daemon that can neither open the object by name **nor list the directory containing it** learns the object's path from its own descriptor table and reads the bytes. That is decision 4 and [#194](https://github.com/darkhonor/maknae/issues/194) demonstrated in the target environment, not inferred from a `0000`-directory unit test. Test users and their homes were removed afterwards.

  **Cross-host suite runs, same day:** Rocky 9.8 (el9, kernel 5.14, SELinux enforcing) — full `--all-features` FIPS workspace, **48 suites, 0 failures**. Debian 13 (kernel 6.12) — pure-Rust crates, **0 failures**. Together with RHEL 10 locally that is three kernels and three distributions.

- **New syscalls go through [`maknae-io`](../../crates/maknae-io).** `readlink`/`F_GETPATH`, `fstat` on a delegated fd, `fcntl(F_GETFL)`, and the `stat` of decision 7 are security-critical and belong behind a named requirement. `clippy.toml` refuses direct production `std::fs` calls. *(Corrected 2026-12-25, #245: this named the exact-inventory `std-fs-drift` gate, deleted in favour of the clippy lint.)*

- **MEASURED 2026-08-30 (RHEL 10.2): the local channel is TLS 1.3 over the UDS, so a delegated descriptor must be collected BENEATH the TLS layer or it is silently destroyed.** `maknae_vault::AuthenticatedStream` wraps a `TlsStream` over `tokio::net::UnixStream` ([ADR-0006](ADR-0006-client-authentication-model.md) decision 4). `SCM_RIGHTS` is ancillary data on the raw socket and is not part of any byte stream, so rustls never sees it — and tokio's `UnixStream::poll_read` uses `read(2)`, which **discards attached ancillary data with no error at all**. Measured: a `recv()` of 5 bytes destroyed the descriptor outright; the following `recvmsg` returned the remaining frame bytes with **zero** ancillary fds, and the process fd count was unchanged because the kernel had closed it.

  **The failure mode of getting this wrong is fail-closed, not a bypass.** A destroyed descriptor is an absent descriptor, and decision 2 makes an absent descriptor a `Deny`. A naive implementation denies every read; it cannot permit anything it should not.

  **The mechanism therefore splits along the seam AGENTS.md already draws, and the split is not cosmetic.** *(Corrected 2026-08-30 by operator ruling: an earlier draft of this bullet placed the whole collector in `maknae-vault` and cited [#66](https://github.com/darkhonor/maknae/issues/66) as its eventual home. Both were wrong. #66 is the **Vault-credential-custody vs. mTLS-channel** split triggered by the gateway — it is about remote comms, not descriptor I/O — and putting the collector there would have left the security-relevant syscall outside the crate that exists to audit exactly this.)*

  - **`maknae-io` owns the syscall**, because *"file and directory I/O goes through `maknae-io`"* and a delegated **file descriptor** is a file handle. `recv_delegated` performs the `recvmsg`, sets `CMSG_CLOEXEC`, bounds descriptors per message, and returns them as **owned** handles — so it sits beside `verify_delegated` as one mechanism rather than one split across two crates, and no lint covers that syscall *(corrected 2026-12-25, #245: this said the exact-inventory `std-fs-drift` gate keeps covering it; the gate is deleted, and the clippy file-I/O lint does not see `recvmsg`)*.
  - **The async adapter gets its own crate, `maknae-plane`** (operator ruling, 2026-08-30). It cannot live in `maknae-io`, which is deliberately synchronous with a minimal dependency surface — its manifest moved a single `nix` *feature* to dev-dependencies rather than compile unused surface into *"the crate AGENTS.md holds up as the minimal-TCB I/O primitive"*, and `tokio` with `net` + `io-util` is a far larger expansion than the one that comment refused. *(Amended 2026-11-04, #596: that `nix` feature, `user`, is now a production feature of `maknae-io`, for `session_home`'s passwd lookup, under the maintainer's ruling that host identity facts come from `maknae-io`. The crate stays synchronous; the reasoning that keeps the async adapter out is unchanged.)* It cannot live in `maknae-kernel`: `RawPlaneConn` deliberately keeps `tokio::net` out of that crate. And it does not belong in `maknae-vault`, which **is about talking to the Vault server** — piling client-plane transport there deepens exactly the coupling [#66](https://github.com/darkhonor/maknae/issues/66) exists to unwind. `maknae-plane` is therefore the home that transport is growing into, and #66's migration of `PlaneListener` / `PlaneConnector` / `AuthenticatedStream` lands in it.

    *Named `plane` and deliberately **not** `channel`: this codebase already uses "channel" for the interaction-plane chat adapters (Discord/Slack/Telegram/email — `design/reference-implementation-autopsy.md`, and the plane-architecture diagram's "Channels, chat, API"), so a `maknae-channel` crate would have read as a chat integration. "Plane" is the existing vocabulary — `plane/kernel` URI-SANs, `PlaneListener`, `RawPlaneConn`, "local plane".*

    The adapter carries **no security decision** — it calls the primitive inside tokio's readiness machinery and queues what comes back — which is why it is **T2**, not T1: if it silently breaks, descriptors are *lost*, and an absent descriptor is a `Deny` (decision 2). It cannot yield a `Permit` for an access policy denies. The queue is per-connection, so a mis-ordered take stays within one subject, and the PDP decides on the path of whichever descriptor is actually used (decision 6) — the verdict follows the object rather than diverging from it. What is at stake there is availability and descriptor exhaustion.

  **`unsafe_code = "forbid"` is workspace-wide and shaped this.** `nix`'s `ControlMessageOwned::ScmRights` yields bare `RawFd`s whose conversion to `OwnedFd`/`BorrowedFd` is `unsafe` in every form std offers, and `forbid` cannot be locally overridden. The alternatives were introducing the workspace's **first** `unsafe` block into the minimal-TCB I/O crate, or holding bare `RawFd`s with hand-rolled close-on-drop — the exact leak-on-the-refusal-path hazard this ADR names. `rustix`'s `RecvAncillaryMessage::ScmRights(AncillaryIter<'_, OwnedFd>)` yields owned descriptors safely, so **the workspace still contains zero `unsafe`**. *(Amended 2026-09-28, #400, [ADR-0027](ADR-0027-unsafe-code-is-confined-to-maknae-sys.md): that held until #400. The workspace now contains `unsafe` in exactly one crate, `maknae-sys`, and in none of the crates this decision names; `maknae-io` reaches it only through the safe `full_path`. `maknae-io` and `maknae-plane` remain under `forbid`, and the `rustix` choice stands.)* It was already resolved at 1.1.4 in `Cargo.lock` via `tempfile`, so this promotes a vetted edge rather than widening the graph; the pin carries the reasoning in `Cargo.toml`, per the standing dependency rule.

- **Correlation is FIFO. Sound on Linux, measured — and NOT the same on macOS.**

  **Linux (measured 2026-08-30):** the kernel does not merge ancillary data across `sendmsg` boundaries. With two pipelined requests each carrying a descriptor, a 4096-byte `recvmsg` returned only the first message's 8 bytes and its single fd; the second read returned the second. Descriptors arrive in the order of the frames they accompanied, so taking the oldest unconsumed descriptor per fd-bearing request is correct **even under pipelining**.

  **macOS (measured 2026-08-30 on a `macos-26` runner, and it corrects the above):** an earlier revision of this bullet stated the non-merging property as though it were general. It is not. macOS **coalesced two writes into one stream segment** — the first `recvmsg` consumed both frames' bytes together with the single descriptor, and the second returned `EAGAIN`. The test that caught it had been green on three Linux distributions.

  **What that does and does not mean.** For a **single** fd-bearing request per connection — today's CLI, which is per-invocation — nothing changes: the descriptor still arrives with or before the bytes of the frame it accompanied, never after, so the FIFO take is correct. What is **not** characterised is what macOS does with a *second* message's ancillary data when it coalesces the first message's payload past its boundary. Until that is measured, **pipelined fd-bearing requests are not proven safe on macOS**, and the plausible failure is a silently dropped descriptor — a spurious `Deny`, which is fail-closed, not a bypass.

  ADR-0006 decision 4 explicitly designs for long-lived clients, so this becomes live the moment one exists. **Owed: characterise macOS ancillary delivery under pipelining before any client holds a connection across requests.** A client that attaches descriptors out of order only denies itself, on either platform.

- **Delegated fds are a resource the daemon must bound.** Received descriptors count against `RLIMIT_NOFILE`. A per-message cap, `MSG_CMSG_CLOEXEC`, `MSG_CTRUNC` handling, and close-on-drop **on every error path** are requirements, not hygiene — the classic failure is leaking fds on the refusal path, which is the path an attacker controls.

**Amended 2026-09-26 (#365):** this bullet.

- **A delegated descriptor must be a single-link regular file and, on Linux, `O_PATH`** (`fstat`; `fcntl(F_GETFL)`, `refuse_access_bearing`). On macOS the interim `O_RDONLY` descriptor is admitted and never read through ([#368](https://github.com/darkhonor/maknae/issues/368)). The client's re-open binds to the same object (device, inode, `nlink == 1`, kernel-reported path) before it reads or writes.

**Amended 2026-09-26 (#365):** this bullet.

- **Authority is checked at the client's re-open.** The delegated descriptor carries no access, so the OS evaluates the subject's current permissions when the client re-opens the object for the granted operation; a `chmod` that removes the subject's access between preparation and the attempt is refused there and reported. An altered client can skip the re-open, but it already holds the subject's OS authority, so that is not an escalation.

- **[#162](https://github.com/darkhonor/maknae/issues/162) is not solved by this ADR.** Fd delegation works only where the client can open the object; a client cannot open `/etc/maknae/maknae.yaml`, which is the whole point of that issue. Stated so that no one reads this decision as covering it.

**Amended 2026-09-26 (#365):** this bullet.

- **Reads and replacements delegate a no-access descriptor of the object; namespace operations delegate one of the parent directory.** The client performs every attempt, so `ProtectHome=` does not constrain it. Operations with no descriptor at all (`fs.chmod`/`fs.chown`) are **not** decided here.

- **The audit reason must distinguish denied-by-OS-DAC from denied-by-policy**, and both from unknown-lane and confinement failure. Same reason-enrichment work already owed by [#84](https://github.com/darkhonor/maknae/issues/84), [#181](https://github.com/darkhonor/maknae/issues/181), and ADR-0008 decision 5 — **land it once.**

- **The trail records both paths, and the divergence is itself a signal.** `object` carries the path the decision was made on; `object_requested` carries the client's string **only when the two differ**, so its presence — not its value — is what a reviewer or a future detection rule keys on. Emitting it always would dilute exactly that property. Decision 6 makes divergence legitimate and expected, so a trail carrying only one of them is unreconstructable.

- **Resolving the name defeats ALIASES, not RENAMES — and decision 6 must not be over-read.** The deny list evaluates the object a descriptor actually points at, which closes symlink aliasing. It does **not** close renaming: a subject owns its home, so it can `open("~/.ssh/id_rsa")`, `rename` it to `~/notes`, and send the descriptor; `d_path` then reports `~/notes` and the deny glob misses.

  **This is not a regression** — the previous design matched policy against the client-supplied string, so the identical rename defeated it identically — and it is inherent to *path-glob policy over a tree the subject can mutate*. The real closures are inode-keyed policy or a protected subtree the subject cannot rename within; neither is in scope here. Stated so that "the deny list evaluates ground truth" is read as *ground truth about which object this descriptor is*, never as *ground truth about what that object was a moment ago*.
- **Pre-release, so no compatibility event.** The `Read` verb's CBOR shape is unchanged and the fd rides as out-of-band ancillary data, but a `Read` without an fd now denies. **No client is deployed, so nothing is required here** — and no `PROTOCOL_VERSION` bump is proposed; that remains operator-only under the standing rule.

  > **Updated 2026-08-31.** This bullet previously cited AGENTS.md's *protocol/daemon-contract discipline* as "the exact class AGENTS.md flags" and spoke of a break-note. **That section no longer exists**: by operator ruling, nothing is a breaking change while Maknae is still building, break-notes are not written here, and the two that had been written are deleted. The operator is sole governance on protocol and wire semantics. The citation is removed rather than repointed.

- **Decision logic implementing this ADR is T1** (95% region floor, zero missed mutants) per [ADR-0016](ADR-0016-risk-tiered-test-coverage.md), and the `negative-control` gate must be extended and **observed failing**. *(Corrected 2026-12-25, maintainer: the `negative-control` gate is deleted; behaviour tests are the control.)*

## References

- [#186](https://github.com/darkhonor/maknae/issues/186) — the filing issue. **Its threat model and prescribed mechanism are corrected by this ADR**, in its body, dated
- [ADR-0020](ADR-0020-access-control-model-and-vocabulary.md) §5 — `-basic` is the DAC layer
- [ADR-0008](ADR-0008-authorization-composition-contract.md) — decision 4 (no operand fails open) is what makes *unknown → Deny*; decision 5's compose-layer refusal is the pattern decision 8 follows
- [ADR-0006](ADR-0006-client-authentication-model.md) — decision 4 (`SO_PASSCRED`/T13, the control that secures fd delegation; the macOS residual), decision 5 and 7 (the remote lane has no uid), assumption 5 / T10 (the gateway blast-radius bound decision 10 preserves), **assumption 8 (Maknae is never the privilege-escalation vector — the invariant this ADR restores)**
- [ADR-0021](ADR-0021-fail-closed-storage-io-tightenings.md) — decision 3 narrows per Consequences; its removed-behavior obligation governs decision 6
- [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) — `maknaed` is the sole PDP
- [ADR-0019](ADR-0019-audit-record-model.md) — the trail obligations above
- `packaging/common/maknaed.service` — the measured capability posture that forecloses credential switching
- `crates/maknae-io/src/syscall.rs::open_parent_by_path` (`O_RDONLY|O_DIRECTORY` — read, not search), `crates/maknae-io/src/anchor.rs::open_anchor_resolved`
- **Amended 2026-09-26 (#365):** this reference. `crates/maknae-kernel/src/handler.rs::delegated_plan`, `::build_authz_request`; `crates/maknae-kernel/src/mutation.rs::prepare`; `crates/maknae-io/src/mutation.rs::read_held_file`
- [#195](https://github.com/darkhonor/maknae/issues/195) — the remote-lane DAC gap (decisions 8, 9, 10, 11), a sub-issue of [#117](https://github.com/darkhonor/maknae/issues/117), the gateway epic
- [#194](https://github.com/darkhonor/maknae/issues/194) — `fs.read` cannot serve a STIG'd `0700` home; fixed as a consequence of decision 4
- [#114](https://github.com/darkhonor/maknae/issues/114) — the per-listener split decision 8's lane derivation rests on
- Operator rulings, 2026-08-29 and 2026-08-30
