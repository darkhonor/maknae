# Debian package (`.deb`)

Native `dpkg-deb` packaging for `maknae` on Debian 13 (Trixie) and compatible
derivatives. Ships the `maknaed` daemon + `maknae` CLI, the hardened systemd
unit, an **AppArmor** confinement profile, the two-group `sysusers.d`, and the
shipped `/etc/maknae` defaults.

This is the Debian analog of `packaging/rpm/`. The security-critical install
lifecycle (sysusers, §4.6 ownership convergence, audit-sink pre-creation +
`chattr +a`, AppArmor load, conffile-ownership fix) lives in the hand-written
maintainer scripts (`postinst`/`prerm`/`postrm`).

## Contents

| Payload path | Source | Mode / owner |
|---|---|---|
| `/usr/bin/maknaed`, `/usr/bin/maknae`, `/usr/bin/maknae-egress`, `/usr/bin/maknae-agentd` | built binaries | `0755 root:root` |
| `/usr/lib/systemd/system/maknaed.service` | `common/maknaed.service` | `0644` |
| `/usr/lib/systemd/system/maknae-agent@.service` | `common/maknae-agent@.service` | `0644`; no instance enabled |
| `/usr/lib/systemd/system/maknae-proxy.service`, `/usr/lib/systemd/system/maknae-proxy-control.socket` | `common/` | `0644`; neither enabled nor started; `postinst` restarts them on upgrade only if they are running |
| `/usr/lib/systemd/system/maknae-policy-sync.path`, `/usr/lib/systemd/system/maknae-policy-sync.service` | `common/` | `0644`, never enabled |
| `/usr/lib/systemd/system-preset/80-maknae.preset` | `common/80-maknae.preset` | `0644` |
| `/usr/lib/sysusers.d/maknae.conf` | `common/maknae.sysusers` | `0644` |
| `/etc/apparmor.d/usr.bin.maknaed` | `deb/apparmor/usr.bin.maknaed` | `0644` |
| `/etc/apparmor.d/usr.bin.maknae-agentd` | `deb/apparmor/usr.bin.maknae-agentd` | `0644` (conffile) |
| `/etc/apparmor.d/tunables/maknae-agents` | `deb/apparmor/tunables.maknae-agents` | `0644` (conffile) |
| `/etc/apparmor.d/tunables/maknae-agents.d/` | directory; `maknae enroll agent` writes one file per agent | `0755 root:root` |
| `/usr/libexec/maknae/maknae-selinux-ports.sh` | `common/maknae-selinux-ports.sh` | `0750` |
| `/etc/maknae/authz.yaml`, `/etc/maknae/bindings.yaml`, `/etc/maknae/maknae.yaml`, `/etc/maknae/sensitive.yaml` | `common/` (conffiles) | `root:_maknae 0640` (set in postinst) |
| `/etc/maknae-external/external.yaml` | `common/external.yaml` (conffile) | `root:root 0644`; the TLS settings every program reads (the profile and curve refusal of Maknae's own outgoing connections, and the internal CA, profile and curve refusal) |
| `/etc/maknae-external/` | directory | `root:root 0755` |
| `/usr/share/maknae/tools-homelab.yaml` | `common/tools-homelab.yaml` | `root:root 0644`; the inactive HomeLab tools baseline, never read by `maknaed` and copied by no maintainer script |
| `/usr/share/maknae/grammars/gh.yaml` | `common/grammars/gh.yaml` | `root:root 0644`; the vendor grammar `maknae tools enable` links to; `maknaed` reads it through that link (AppArmor `r` rule) |
| `/usr/share/maknae/tools.d/gh.yaml` | `common/tools.d/gh.yaml` | `root:root 0644`; the entry template `maknae tools enable` renders; never read by `maknaed` |
| `/var/log/maknae/audit.jsonl` | created in postinst, not payload | `_maknae:_maknae 0640`, `chattr +a` |

Directories created by `postinst` at their §4.6 modes: `/etc/maknae`
(`root:_maknae 0750`), `/etc/maknae/private`, `/etc/maknae/grammars` and `/etc/maknae/tools.d` (each `root:_maknae 0750`, never emptied by an upgrade),
`/var/log/maknae` (`_maknae:_maknae 0700`), and `/var/lib/maknae-agents`
(`root:root 0755`), the recommended root for agent homes.

`prerm` stops every running `maknae-agent@<id>` instance on removal, before
`maknaed`; on upgrade `postinst` restarts each running instance onto the new binary.

### AppArmor, not SELinux

Debian confinement is **AppArmor** (`Depends: apparmor, apparmor-utils`), not
SELinux. The rpm's SELinux `.pp` and fapolicyd trust fragment are **not** shipped
in the deb — both are SELinux-N/A here. The path-attached profile
(`apparmor/usr.bin.maknaed`) mirrors the `.te`: read-only `/etc/maknae/**`,
`rwk` on every `/var/log/maknae/*.jsonl` trail, `rw` on the
`/run/maknae` and `/run/maknae-agent` UDS directories and on the deputy's
`/run/maknae-egress/egress.sock` and the members' control sockets `/run/maknae-egress/control.sock`
and `/run/maknae-proxy/control.sock`, read of the systemd-decrypted credential under
`/run/credentials/maknaed.service/`, TCP for Vault egress, and the account facts
read per request (`/etc/passwd` and the `systemd-userdbd` Multiplexer socket). A
discrete
`maknae_tool` profile is declared (structure-now, near-empty) as the `px`
transition target for the future tool-exec increment; it is inert today (the
daemon spawns no subprocess).

The Agent Daemon's profile (`apparmor/usr.bin.maknae-agentd`) is one profile for every
enrolled agent. It reads its own configuration files under `/etc/maknae/agents/*/`, the
internal issuer and the Vault CA in `/etc/maknae/tls/`, `/etc/ssl/maknae/seal.pub` and its decrypted
credentials, connects to `/run/maknae-agent/maknaed.sock`, to the issue socket `/run/maknae-issue/issue.sock` and over TCP to Vault, and writes
only in the enrolled agents' homes, through `owner` rules. The homes come from
`/etc/apparmor.d/tunables/maknae-agents`, whose placeholder names no directory, so the profile
loads with no agent enrolled; `maknae enroll agent` writes the agent's home to
`tunables/maknae-agents.d/<id>.home` and reloads the profile (it refuses to enroll when the
kernel does not enforce AppArmor), and `remove-agent` removes that file and reloads. It denies
`/var/mail` and `/var/spool/mail`; writes to `/dev/tty*`, `/dev/pts/*`, `/dev/log` and the
journal's sockets; executing `wall` and `write`; and abstract unix sockets. Its Unix-socket rules,
the `/dev/log` and journal-socket denials included, bind only on a kernel with AppArmor
Unix-socket mediation, which Debian 13's 6.12 kernel lacks (see the isolation contract, #860, #861). It names no port or host for TCP, nor for the UDP the `nameservice` abstraction allows, so the agent's network egress is not bounded to Vault (see the isolation contract).

The audit trail is append-only by the inode's append-only attribute (`chattr +a`),
not by AppArmor. AppArmor revalidates every `write()` on an `O_APPEND`
descriptor as `w`, so an `a` grant denies every append, and `a` and `w` cannot be
combined in one rule (measured on Debian 13, kernel 6.12). With the attribute
set, writes only append, and truncation, unlink and opens for writing without
`O_APPEND` are refused, for root as well; only `CAP_LINUX_IMMUTABLE` clears it, and the unit
grants `maknaed` no capabilities. `postinst` sets it on every configure and fails
the configure, naming the filesystem type, if the file system does not support it.

The Vault-port helper (`maknae-selinux-ports.sh`) is shipped for layout parity
with the rpm but is a **SELinux-only no-op on Debian/AppArmor hosts** — AppArmor
does not label ports, so no port step is required before enabling the unit here.

## The `maknae-launch` package

`build-deb.sh` also builds `dist/maknae-launch_<ver>-1_amd64.deb`, the per-uid launch helper that starts tool containers (`Depends: maknae (= <ver>-1), podman (>= 5.4.0), crun, catatonit, passt, netavark, aardvark-dns, uidmap`; `Recommends: cosign (>= 2.5.0)`). Its `postinst` try-restarts every running `maknae-launch@*` instance and each person's running `maknae-launch.service` on upgrade; its `prerm` masks `maknae-launch@.service` and, in every user manager, `maknae-launch.service` until reboot on removal, so no helper unit can start while the package goes, aborts unless the template's load state then reads `masked` (a copy in `/etc/systemd/system` outranks the mask) and each running user manager reads the person's unit `masked` (a copy in that person's `~/.config/systemd/user` outranks it), then stops each person's helper in each running user manager and every `maknae-launch@*` and `maknae-launch-runtime@*` instance and aborts while one still runs, lifting both masks again; its `postrm` lifts both masks on removal and removes `/var/lib/maknae-launch` and an empty `/run/maknae-launch` on purge, and its `postinst abort-remove` lifts both masks.

| Payload path | Source | Mode / owner |
|---|---|---|
| `/usr/bin/maknae-launch` | built binary | `0755 root:root` |
| `/usr/lib/systemd/system/maknae-launch@.service` | `launch/maknae-launch@.service` | `0644`; agents' helpers; no instance started |
| `/usr/lib/systemd/user/maknae-launch.service` | `launch/user/maknae-launch.service` | `0644`; a person's helper, in their own user manager |
| `/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf` | `launch/user-delegate.conf` | `0644` |
| `/usr/lib/systemd/system/maknae-launch@.service.d/maknae-launch-runtime.conf` | `launch/deb/maknae-launch-runtime.conf` | `0644` |
| `/usr/lib/systemd/system/maknae-launch-runtime@.service` | `launch/deb/maknae-launch-runtime@.service` | `0644` |
| `/etc/maknae-launch/launch.yaml` | `launch/deb/launch.yaml` (conffile) | `root:root 0644`; `runtime.helper_binaries: /usr/lib/podman` |
| `/etc/maknae-launch/`, `/etc/maknae-launch/keys/` | directories | `root:root 0755` |

**Podman's runtime folder lives under `/run/user/<uid>`.** Debian's AppArmor profile for `pasta` lets it write only under `/run/user/<uid>/`, `/tmp` and the home, so with Podman's runtime under `/run/maknae-launch/<uid>` every networked launch fails (`Couldn't open PID file …/rootless-netns-conn.pid: Permission denied`, with no AppArmor denial logged). The drop-in `maknae-launch-runtime.conf` gives an agent's helper `/run/user/<uid>/maknae-launch` as its runtime directory and requires `maknae-launch-runtime@<uid>.service`, which requires `user-runtime-dir@<uid>.service` and, running as the agent, removes that folder through `podman unshare` once the helper has fully stopped. A person's helper is a user service whose runtime directory is `/run/user/<uid>/maknae-launch` already. The package ships no change to the `pasta` profile. An agent's helper binds no `launch.sock`: it serves `maknaed`'s orders on the two sockets its unit passes it, and the `maknae-agentd` profile grants agentd no connect to the helper. Debian 13's 6.12 kernel does not mediate a Unix-socket connect by path or address, so there the agent may connect to any Unix socket its uid can reach (#860, #861). A person's helper runs in their user manager, so it stops when the person's last login session ends, and the next front-end use starts it again.

**No MAC on the helper or its tools.** No AppArmor profile confines `maknae-launch`, Podman or the tool containers: rootless Podman starts each container as `crun (unconfined)`, and the declared `maknae_tool` profile is not attached to containers. A tool's containment on Debian is the user namespace, the mount namespace, the relay as its only route and, for an agent, the agent's nftables fence. The helper has no tamper resistance against a process of its own uid; on an RPM host the SELinux domain `maknae_launch_t` gives it.

`prerm` stops every `maknae-launch@*` instance on removal and aborts the removal, naming them, when one does not stop. Removal leaves `/var/lib/maknae-launch/<uid>/` (the image store, volumes and state) and an empty `/run/maknae-launch`. After installing or removing it, run `sudo maknae enroll agent <id> --refresh-access` for each agent. See [runbook chapter 6](../../docs/runbook.md#chapter-6--install-the-launch-helper-806-to-809).

## Build

```bash
# from the repo root, with maknaed + maknae already built into target/release/
bash packaging/deb/build-deb.sh 0.1.0            # -> dist/maknae_0.1.0-1_amd64.deb
bash packaging/deb/build-deb.sh 0.1.0 path/to/bins   # optional explicit bindir
```

`build-deb.sh` fails loudly if either binary is missing. Static verification
(no Debian target host needed):

```bash
lintian dist/maknae_0.1.0-1_amd64.deb
apparmor_parser -Q packaging/deb/apparmor/usr.bin.maknaed   # -Q = parse only
```

`-Q` parse-checks the profile without loading it into the kernel; the load +
enforce-clean run is owed on the Debian 13 host (spec §9).

## Install → enroll → start (in that order)

A fresh install is **not runnable**, so `postinst` neither enables nor starts the
unit — it only runs `systemctl daemon-reload` (and, on upgrade, `try-restart`s a
daemon the operator had already started). **You** enable and start it in the
`systemctl enable --now` step below, *after* `maknae enroll`: the boot
gate requires the `principal` section (#77 — a daemon that can authorize no one
refuses to start) until enroll writes it. The order is load-bearing:

```bash
sudo apt install -y ./dist/maknae_0.1.0-1_amd64.deb   # pulls apparmor, apparmor-utils
sudo maknae enroll --deployment-id <id>               # daemon cred, seal key, seal.pub, principal
# re-login so the operator picks up the `maknae` group membership
sudo systemctl enable --now maknaed.service
# with providers authorized (`providers:` in maknae.yaml), the deputy's socket
# unit too — it is preset-disabled, and without it every permitted prompt is
# refused as not ready
sudo systemctl enable --now maknae-egress.socket
maknae login    # your Vault userpass password, prompted with echo off
maknae ping     # -> pong
maknae whoami   # -> uid=<n>
```

The packaged `authz.yaml` grants the `admin` role `admin.status`,
`admin.subject.list`, `admin.baseline.show`, `admin.baseline.accept`,
`admin.release`, `admin.notice.list`, `admin.notice.acknowledge` and `admin.cert.revoke`, so the
enrolled administrator can run `maknae status`, `maknae subject-list`,
`maknae baseline-show`, `maknae baseline-accept`, `maknae release`,
`maknae notice-acknowledge` and `maknae cert-revoke`. `maknae config-show` and `maknae contain` ship **ungranted**
and return `not authorized` until a site grants them (ADR-0010).

On **upgrade**, re-run `maknae enroll` before restarting the daemon if the
shipped `maknae.yaml`/`authz.yaml` changed — the same install→enroll→(re)start
rule applies, because the daemon refuses to start until enrollment writes `principal`.

## Sync back (opt-in)

`maknae-policy-sync.path` and `maknae-policy-sync.service` are installed and never
enabled; `80-maknae.preset` disables both. Opt in with
`sudo systemctl enable --now maknae-policy-sync.path`. See
[Sync back](../README.md#sync-back-opt-in).

## Removal

`prerm` stops and disables the units, the sync-back units included, then unloads the AppArmor profiles. `remove`
keeps the audit trail with its append-only attribute. `postrm purge` takes
`/var/log/maknae` to `root:root 0700` with no ACL entry, verified, clears `+a` on every regular, single-link file
in it, unless the hold cannot be verified (for example, `acl` was removed before the purge) or a process still runs as `_maknae` (it then warns and leaves the directory root-held), and removes it with `/etc/maknae`. A file that keeps `+a` is reported by name and does not stop the purge. The accumulated audit trail is
preserved across upgrades (the file is created only when absent and never
shipped as payload).
