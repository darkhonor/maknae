# Upgrading Maknae

Each release that needs an action from you lists it here, newest first. Read every entry between your installed version and the new one, and do what each says.

---

## Stop notices and containment incidents (#775)

`maknaed` now reports a task run that is still active after it was ordered stopped (a stop notice), and an agent or its work that goes on after a containment (a containment incident). `maknae status` lists what is open before its other lines ([runbook](runbook.md#stop-notices-and-containment-incidents)). On Debian and the Red Hat family, a host whose `authz.yaml` you never edited needs nothing.

**The shipped `authz.yaml` now also grants `admin` the terms `admin.notice.list` and `admin.notice.acknowledge`.** What happens to an existing file depends on the package format:

- **Debian:** an unedited conffile is replaced with the new default without asking, and the grants apply. If you edited it, dpkg asks; keep yours and add the lines below.
- **Red Hat family:** `%config(noreplace)` replaces an unedited file and keeps an edited one, writing the new default beside it as `authz.yaml.rpmnew`.
- **macOS:** the installer never replaces an existing `authz.yaml`.

An `authz.yaml` you edited keeps its grants. Add these under `roles.admin.allow`, then reload `maknaed`. Without them `maknae status` shows only how many of each are open.

```yaml
      - "admin.notice.list"
      - "admin.notice.acknowledge"
```

A task stopped or held before the upgrade opens nothing by itself: `maknaed` did not yet store who had tasked it or who was contained. A contained agent that goes on sending requests opens an incident all the same.

**Downgrading is not supported.** A `maknaed` older than this version refuses to start on a store that holds what this one adds.

---

## Task reach and forge logins (#168)

A task bound to a GitHub forge is now checked against GitHub at submission, as its tasker and as its agent ([configuration §6.6](configuration.md#66-the-forges-section)). Before you upgrade a host whose `maknae.yaml` lists a `github` forge:

- **Give every App a `host`, and list the forge in `apis:`.** In `/etc/maknae/egress/minting.yaml` each `github_apps` entry now requires `host`, naming an `apis:` entry with the same `api`; a file without them no longer loads, and minting is unavailable until it does. A host with a `github` forge and no `minting.yaml` refuses every task bound to that forge: write a file with at least that forge's `apis:` entry, which needs no `vault` ([configuration §6.1.4](configuration.md#614-mintingyaml)).
- **Keep `egress-bounds.yaml`**, even on a host with no provider: its `vault.user_prefix` locates each tasker's forge login, and without the file every person's task bound to the forge is refused (`no user key prefix is configured`) ([configuration §6.1.3](configuration.md#613-egress-boundsyaml)).
- **Grant the App Issues: Read-only** beside Contents, Pull requests and Metadata, or its tasks get no read reach ([runbook](runbook.md#mint-github-app-tokens), step 1).
- **Each tasker runs `maknae forge login <host>` once** ([runbook](runbook.md#store-your-forge-login)). Without it, a task bound to the forge is refused before it is sent.

---

## Session checks and the `deployment` section (#115)

`maknaed` now re-checks every connection and every request against the host: `maknae`-group membership, and on Linux the local account's state and the sender of every message ([runbook](runbook.md#session-checks)). No login session is required: a `tmux` session, a desktop terminal, a cron job or a user service under an enrolled uid is decided by the same checks.

**Add a `deployment` section to `/etc/maknae/maknae.yaml` immediately before you upgrade.** The new daemon refuses to start without one (exit 1), and its journal names `deployment.mode` and the three values it accepts. The daemon you are replacing refuses the section as unknown (`UnknownSection`), so add it only when nothing will restart or reload `maknaed` before the upgrade does. On Debian, `maknae.yaml` is a conffile: when dpkg asks about it during the upgrade, keep your version. The section follows the file at start ([configuration §6.5](configuration.md#65-the-deployment-section)), so no `maknae baseline-accept` is needed. Add, as root, at the top level of the file:

- **Linux with `systemd-userdbd`** (Rocky 10, Debian 13; the Debian package now depends on `systemd-userdbd`):

  ```yaml
  deployment:
    mode: linux-host
    account_source: userdb
  ```

- **Linux without `systemd-userdbd`** (Rocky 9, whose systemd 252 ships none). Locked and expired local accounts are then not refused:

  ```yaml
  deployment:
    mode: linux-host
    account_source: none
  ```

- **macOS:**

  ```yaml
  deployment:
    mode: macos-host
  ```

Re-enrolling with `sudo maknae enroll` keeps a section you added, and writes one only where a key is missing: `mode`, and on `linux-host` `account_source`, which it chooses as `userdb` or `none` by whether the `systemd-userdbd.socket` unit is installed. On macOS it always sets `mode: macos-host`. On SELinux and AppArmor hosts the upgrade's policy and profile grant the new reads (`/etc/passwd` and the userdbd socket).

---

## Containment verbs (#165)

`maknae contain` and `maknae release` contain and release a subject over the wire ([runbook](runbook.md#contain-a-subject-over-the-wire)).

**Re-enroll to get a working `maknae contain`.** Enroll now writes `/etc/maknae/bindings.yaml` with the enrolling user under `admin`. Run `sudo maknae enroll` once more, with the same arguments ([runbook Chapter 4 step 3](runbook.md#3-enroll)), then reload `maknaed`. It needs no Vault token unless the Egress Daemon mints GitHub App tokens. Until then the host has no explicit bindings: a contain answers `no-explicit-bindings`, and the enrolled principal stays `admin` by the keyless fallback. Enroll refuses, before it changes anything, when your uid already holds another role or is contained, or when `maknaed` enforces explicit bindings and `bindings.yaml` is missing; the runbook lists each case. A re-enroll that changes `bindings.yaml` rewrites it in canonical form, which drops any comment root wrote in it.

**The shipped `authz.yaml` now also grants `admin` the term `admin.release`.** `admin.contain` is not granted by default. What happens to an existing file depends on the package format:

- **Debian:** an unedited conffile is replaced with the new default without asking, and the grant applies. If you edited it, dpkg asks; keep yours and add the line below.
- **Red Hat family:** `%config(noreplace)` replaces an unedited file and keeps an edited one, writing the new default beside it as `authz.yaml.rpmnew`.
- **macOS:** the installer never replaces an existing `authz.yaml`.

An `authz.yaml` you edited keeps its grants. To get the release grant add `- "admin.release"` under `roles.admin.allow`, and add `- "admin.contain"` too if this host's operators should be able to contain. Then reload `maknaed`.

---

## Sync back (#491)

`maknaed` now keeps, beside the bindings it enforces, the `bindings:` section of the last `bindings.yaml` it loaded, merges every later `bindings.yaml` with them entry by entry, and publishes a mirror that `sudo maknae policy sync` installs as `bindings.yaml` ([runbook](runbook.md#sync-live-identity-changes-back-to-bindingsyaml)). Nothing is required of you, except on the first start in the case below.

**The first start of this version** adds that merge state to the store. It records a `graph.sync` record, reason `sync base created from bindings.yaml (the store had none)`, then a `graph.transition` (`kernel`) and a `graph.checkpoint` (`transitioned`) at the next store revision; when `bindings.yaml` was also edited since the last load, the transition is `root-file`. Over a store that holds explicit bindings, that start refuses (exit 3) when `bindings.yaml` is missing (`bindings.yaml is missing but the store holds explicit bindings; restore it, or run sudo maknae reseed to return to principal-as-admin`) or has no `bindings:` key (`bindings.yaml has no bindings: key but the store holds explicit bindings; restore the bindings: block, or run sudo maknae reseed to return to principal-as-admin`). Restore the file before you upgrade.

**Deleting is no longer resetting.** Removing the `bindings:` key from `bindings.yaml` no longer releases every containment or makes the enrolled principal admin, and a missing `bindings.yaml` no longer refuses once the store holds the merge state. Both now change nothing: the enforced bindings stand, the loss is recorded (`graph.sync`, `lost: …`), `maknae status` shows `bindings.yaml lost`, and `sudo maknae policy sync` restores the file. To return to principal-as-admin, run `sudo maknae reseed` over a `bindings.yaml` with no `bindings:` key and restart ([runbook](runbook.md#reseed)).

**`maknae status` prints a new line,** `identity sync: <n> unsynced, <m> conflicts`. The automatic sync units ship installed and disabled on every package; nothing is enabled by the upgrade ([runbook](runbook.md#sync-automatically-opt-in)).

**Downgrading is not supported.** A `maknaed` older than this version refuses to start on a store that holds the merge state.

---

## Baseline layer (#490)

`maknae.yaml` and `config.d/` are now the **baseline**: `maknaed` keeps the accepted copy in its kernel graph store and runs it, and an edit to the files applies only when an administrator accepts it with `maknae baseline-show` and `maknae baseline-accept <hash>`. A restart no longer applies an edit, except to `vault` and `audit` other than `audit.readers`, which follow the files at every start ([configuration §3.2](configuration.md#32-the-baseline); [runbook](runbook.md#change-the-configuration)).

**Check ownership before you upgrade.** `maknae.yaml`, every `config.d/` member and both directories must be owned by root and not group- or world-writable, whatever section they carry; earlier releases required this only of the file carrying `providers`. This prints nothing on a host that is ready:

```bash
sudo find /etc/maknae/maknae.yaml /etc/maknae/config.d -maxdepth 1 \( ! -user root -o -perm -g+w -o -perm -o+w \) -print
sudo find /etc/maknae -maxdepth 0 \( ! -user root -o -perm -g+w -o -perm -o+w \) -print
```

A file or directory it prints refuses to start, naming the path: `<path> must be owned by root and not group- or world-writable, as must every maknae.yaml and config.d source and the directories that hold them`. Fix it with `sudo chown root:_maknae <path>` and `sudo chmod 0640` for a file or `0750` for a directory.

**The first start takes the files as the accepted baseline,** with no accept. It records a `graph.baseline` record, reason `baseline seeded from maknae.yaml and config.d (no accepted baseline yet)`, then a `graph.transition` (`root-file`) and a `graph.checkpoint` (`transitioned`) at the next store revision. A file that does not validate refuses that start, as before. From then on an edit is pending until accepted, and `maknae status` reports it as `baseline: 1 pending (<class>)`.

**The shipped `authz.yaml` now grants the `admin` role four terms:** `admin.status`, `admin.subject.list`, `admin.baseline.show` and `admin.baseline.accept`. On a fresh install the enrolled administrator holds them. On an upgrade, what happens depends on the package format:

- **Debian:** `authz.yaml` is a conffile. If you never edited it, dpkg replaces it with the new default without asking (`maknae enroll` never writes `authz.yaml`, so this is the usual case on an enrolled host), and the grants apply. That suits a single-user host; remove the lines if you do not want them. If you edited it, dpkg asks; keep yours and add the block below if you want the grants.
- **Red Hat family:** `%config(noreplace)` replaces an unedited file and keeps an edited one, writing the new default beside it as `authz.yaml.rpmnew`.
- **macOS:** the installer never replaces an existing `authz.yaml`.

The block, as shipped. Merge `admin:` into an existing `roles:` key rather than adding a second one, which refuses the whole file:

```yaml
roles:
  admin:
    allow:
      - "admin.status"
      - "admin.subject.list"
      - "admin.baseline.show"
      - "admin.baseline.accept"
```

Without `admin.baseline.show` and `admin.baseline.accept` nobody can accept a change to `maknae.yaml`; root can still replace the accepted baseline from the files with `sudo maknae reseed` ([runbook](runbook.md#the-accepted-baseline-cannot-start)).

**A deleted `authz.yaml` is not restored by a plain reinstall** on Debian or the Red Hat family, and without it `maknaed` refuses to start with exit 3. On Debian, reinstall with `sudo apt install --reinstall -o Dpkg::Options::=--force-confmiss ./maknae_<version>_<arch>.deb`; on the Red Hat family, `sudo rpm -Uvh --replacepkgs maknae-<version>.rpm` reinstalls a missing `%config` file. The macOS installer installs `authz.yaml` whenever it is absent.

**`audit.readers` replaces the hand-run read grant.** Declare your log agent's account in `maknae.yaml` ([configuration §6.3](configuration.md#63-the-audit-section)); the package restores its directory entry on every upgrade, and the runbook's [Grant the declared readers](runbook.md#grant-the-declared-readers) grants the file entry. The grant follows `/etc/maknae/maknae.yaml`: the package and the runbook block read the file, so a reader added there is granted by the next package hold or the block before any accept. The accepted `audit.readers` is separate: an upgrade, like any restart, never changes it, and a change to it waits for `maknae baseline-accept`, which records the list and resolves each account.

**`maknaed` no longer creates the audit trail once a baseline is accepted.** A missing `/var/log/maknae/audit.jsonl` refuses to start; the package recreates it on every upgrade. A trail moves only to a file root prepared ([runbook](runbook.md#move-the-audit-trail)). On Debian the AppArmor profile now grants `rwk` on `/var/log/maknae/*.jsonl` instead of `audit.jsonl` alone.

**Downgrading is not supported.** An older `maknaed` refuses to start on a store that carries the accepted baseline.

---

## Bindings move to `bindings.yaml` (#496)

Who holds which role, and who is contained, now lives in its own file, `/etc/maknae/bindings.yaml` ([configuration §2.3](configuration.md#23-bindingsyaml)). `authz.yaml` keeps the grants, the denies and the roles, and no longer accepts a `bindings:` key. The deb installs `/etc/maknae/bindings.yaml`, `root:_maknae 0640`, holding `schema_version: 1` and commented examples only. The RPM and the macOS package install that file only on a host with no kernel graph store yet, so **an upgrade of a host that has a store leaves `/etc/maknae/bindings.yaml` absent on RPM and macOS**. Create it before you restart or reload (`/etc/maknae` is root-owned, so nothing else needs holding while you do):

```bash
# RHEL / Rocky
sudo install -m 0640 -o root -g _maknae /usr/share/maknae/bindings.yaml /etc/maknae/bindings.yaml
sudo restorecon /etc/maknae/bindings.yaml
# macOS
sudo install -m 0640 -o root -g _maknae /usr/local/share/maknae/defaults/bindings.yaml /etc/maknae/bindings.yaml
```

While it is absent and the store holds bindings from `authz.yaml`, the daemon refuses to start (exit 3) with `the store holds explicit bindings from authz.yaml; paste the bindings: block into /etc/maknae/bindings.yaml`, once `authz.yaml` no longer carries the block. With no explicit bindings in the store, an absent file is bindings absent and the daemon starts.

**If your `authz.yaml` has no `bindings:` block,** there is nothing to do. The first start records one `graph.transition` (`root-file`) and a `graph.checkpoint` (`transitioned`) at the next store revision, because the store now names `bindings.yaml` as the source of its bindings. Every host writes this pair once.

**If your `authz.yaml` has a `bindings:` block, move it right after upgrading.** The package restarts `maknaed` (RPM `%systemd_postun_with_restart`, the deb's `postinst` `try-restart`, `launchctl kickstart -k` on macOS), and while the block is still in `authz.yaml` the new daemon refuses to start with exit 3:

```text
maknaed: refusing to start: the authorization policy could not be loaded: authz policy load refused: authz.yaml no longer carries `bindings:`; move the block unchanged to bindings.yaml in the same directory (docs/upgrading.md)
```

systemd and launchd retry every 5 seconds, and each attempt writes a denied `authz` record to the audit trail, until you move the block. A reload of a daemon that is already running the new release refuses with the same cause, and the running policy stands. To move it:

1. On RPM and macOS, create `/etc/maknae/bindings.yaml` with the commands above if it is absent. Open both files: `sudoedit /etc/maknae/authz.yaml /etc/maknae/bindings.yaml`.
2. Cut the whole `bindings:` block from `authz.yaml` and paste it, unchanged, under `schema_version: 1` in `bindings.yaml`. Save both.
3. Restart: `sudo systemctl restart maknaed` (Linux) or `sudo launchctl kickstart -k system/io.maknae.maknaed` (macOS).

The first start then records one `graph.transition` (`root-file`) and a `graph.checkpoint` (`transitioned`) at the next store revision. Every containment stays, and nothing is released. `policy_sha384` is unchanged, because the block's canonical form is the same in either file.

**Do not delete the block without pasting it.** If you remove it from `authz.yaml` and `bindings.yaml` still has no `bindings:` key, the new daemon refuses to start (exit 3) rather than release every containment and make the enrolled principal admin:

```text
maknaed: refusing to start: the authorization policy could not be loaded: the store holds explicit bindings from authz.yaml; paste the bindings: block into /etc/maknae/bindings.yaml
```

Paste the block and start again. Once the store's bindings come from `bindings.yaml`, a `bindings.yaml` without a `bindings:` key, or a missing one, changes nothing; see [Sync back (#491)](#sync-back-491) and [configuration §2.3](configuration.md#23-bindingsyaml).

**Do not remove the block from `authz.yaml` and reload the old daemon before upgrading.** To the old daemon that means no bindings: the enrolled principal becomes admin and every containment is released.

**A `bindings.yaml` you created before this release is kept.** dpkg asks whether to keep it, and keeping it is the default; RPM and macOS keep it without asking. Check that it has `schema_version: 1` and is `root:_maknae 0640`.

**Keep your `bindings.yaml` when dpkg asks, on this and every later upgrade.** Answering "install the package maintainer's version" replaces your file with the shipped one, which has no `bindings:` key, and the package then restarts `maknaed`. The enforced bindings stand and the start records the file as lost ([Sync back (#491)](#sync-back-491)); restore your file from dpkg's `bindings.yaml.dpkg-old`, or run `sudo maknae policy sync`, and reload. That holds after the first start of this version; on that start a missing or keyless file over explicit bindings refuses.

**A `bindings.yaml` you delete stays deleted across upgrades.** dpkg does not reinstall a conffile you removed, and the RPM and macOS packages create the file only on a host with no kernel graph store. Over explicit bindings the daemon keeps enforcing them and reports the file lost until you restore it with `sudo maknae policy sync` ([configuration §2.3](configuration.md#23-bindingsyaml)).

**`/etc/maknae` itself is now checked.** Both policy files are read through their directory, which must be owned by root and not group- or other-writable. The packages create it `root:_maknae 0750`, and earlier releases did not check it. A directory changed since then refuses to start (exit 3), naming the directory:

```text
maknaed: refusing to start: the authorization policy could not be loaded: authz policy load refused: the directory /etc/maknae holding authz.yaml must be owned by root (uid 0) and not group- or other-writable
```

Restore it with `sudo chown root:_maknae /etc/maknae && sudo chmod 0750 /etc/maknae`, then start again.

**What changes in behaviour.** Three cases that refused the whole policy now affect only one subject. Each is recorded as a `graph.identity` record, counted in `maknae status` and listed in `maknae subject-list`, and the rest of the policy loads:

- a name with no account on the host holds no role (under `adversary`, the name contains nothing);
- a subject listed under a role and under `adversary` is contained;
- one uid under two names in two roles holds no role, unless one of them is `adversary`, when it is contained.

A failed account lookup, as distinct from one that finds no such user, still refuses the whole load. `adversary:` also accepts a numeric id, `- uid: <n>`, which contains that id whether or not an account has it. A reload now reads `authz.yaml` and `bindings.yaml` together, and an invalid `bindings.yaml` refuses the whole reload, including an `authz.yaml` edit made with it. On Linux `maknaed` now starts after `nss-user-lookup.target`.

**Downgrading** to a release before this one: that release reads `bindings:` only from `authz.yaml`. Move the block back into `authz.yaml` before you downgrade, or the downgraded daemon starts with no bindings, makes the enrolled principal admin and releases every containment. That release also refuses the whole policy (exit 3) on what this one decides per subject, so before moving the block back remove every `- uid: <n>` entry, every name with no account on the host, every name listed under a role and under `adversary`, and every uid reached by names in two roles.

---

## Policy edits apply at reload (#489)

Edits to the policy no longer take effect on the next request. `maknaed` now decides from a snapshot of `/etc/maknae/authz.yaml` and `/etc/maknae/bindings.yaml` compiled when it starts, and an edit applies when you reload or restart it:

```bash
sudo systemctl reload maknaed                          # Linux
sudo launchctl kill SIGHUP system/io.maknae.maknaed    # macOS
```

A reload re-reads `authz.yaml` and `bindings.yaml`, and resolves every username in `bindings.yaml`, so adding a user needs no restart. A reload of a file that does not validate is refused, and the running policy stands; the journal and the audit trail name the cause. An invalid policy file at start refuses to start, with exit 3. The [runbook](runbook.md#reload-the-policy) has the details.

The first start after this upgrade migrates the kernel graph store, with no action from you. The trail shows a `graph.migrate` record, the store at its revision + 1, and a `graph.checkpoint`. If you have a `bindings:` block (in `bindings.yaml` since #496), a second transition follows: a `graph.transition` record that seeds those bindings into the store, at revision + 2, and another `graph.checkpoint` ([upgrades migrate the store](runbook.md#upgrades-migrate-the-store)).

---

## Kernel graph store (#488)

`maknaed` now keeps its enforcement state in an encrypted store, and will not start without the key that encrypts it.

**After upgrading, run `sudo maknae enroll` once**, with the same arguments you enrolled with ([runbook Chapter 4 step 3](runbook.md#3-enroll)). It creates the kernel graph key, and only when no key is present: it never rotates an existing one, because a new key cannot read the existing store. Then restart the daemon:

```bash
sudo systemctl restart maknaed                          # Linux
sudo launchctl kickstart -k system/io.maknae.maknaed    # macOS
```

Until you enroll, the daemon does not start, and each platform says so differently.

- **Linux.** systemd refuses the unit before `maknaed` runs, because the unit loads a credential that does not exist yet. `systemctl status maknaed` shows `status=243/CREDENTIALS`, and the journal (`journalctl -u maknaed`) says:

  ```text
  Failed to set up credentials: Protocol error
  Failed at step CREDENTIALS spawning /usr/bin/maknaed
  ```

  Neither line names the file. The missing credential is `/etc/maknae/private/maknaed-graph-key.cred`.
- **macOS.** `maknaed` exits with code 5, and `/usr/local/var/log/maknae/maknaed.err` holds:

  ```text
  maknaed: refusing to start: kernel graph key: no kernel graph key ($CREDENTIALS_DIRECTORY is unset and no keychain pointer is enrolled): run `sudo maknae enroll`
  maknaed: run `sudo maknae enroll` to create the kernel graph key
  ```

**Where the key and the store live:**

| | Linux | macOS |
|---|---|---|
| Key | `/etc/maknae/private/maknaed-graph-key.cred`, a systemd encrypted credential sealed to the TPM2 | System-keychain item `io.maknae.maknaed.graph`, readable only by `/usr/local/bin/maknaed` |
| Store | `/var/lib/maknae/kernel.graph` | `/usr/local/var/db/maknae/state/kernel.graph` |

The first start after enrolling seeds the store from the bindings in `/etc/maknae/bindings.yaml` and records it on the audit trail. If the daemon refuses to start for any other graph-store reason, see [the kernel graph store refuses to start](runbook.md#the-kernel-graph-store-refuses-to-start).

Uninstalling on macOS keeps the store and its keychain item, as it keeps `/etc/maknae` and the audit trail. A Debian purge removes `/var/lib/maknae`.

---

## `principal.home` is no longer accepted

A host enrolled before #440 may still carry a `home:` line under `principal:` in `/etc/maknae/maknae.yaml`. Current `maknaed` refuses to start while any configuration file carries it, `maknae.yaml` or a `config.d/` member, and exits with code 3. The journal holds:

```text
maknaed: refusing to start: the authorization policy could not be loaded: unknown key 'home' in 'principal'
```

Delete the `home:` line from the file that carries it, then restart `maknaed`. The [runbook](runbook.md#3b-upgrading-a-host-whose-principal-carries-home) has the details.
