# RPM packaging

Native `rpmbuild` package (`maknae.spec` + `build-rpm.sh`) for RHEL / Rocky. It
installs the `maknaed` daemon, the `maknae` CLI, the `maknae-egress` deputy and the
`maknae-agentd` Agent Daemon, the hardened `maknaed.service` system unit, `maknae-proxy.service` with the kernel-only
`maknae-proxy-control.socket` it requires (neither enabled nor started by `%post`), the template
`maknae-agent@.service` (no instance enabled; `%preun` stops every running instance on erase, aborting the erase when one does not stop, then disables each and removes its drop-in directory and `multi-user.target.wants` link
and `%postun` restarts each running one on upgrade, warning of each that does not restart), `/var/lib/maknae-agents` (`root:root 0755`,
labelled `maknae_agent_homes_root_t`; each home in it is `maknae_agent_home_t`, the only type in which the `maknae_agentd_t` domain may write files), the sysusers.d definition (`_maknae` service account + `maknae`
operator group), the shipped default YAMLs (`authz.yaml` / `maknae.yaml` / `sensitive.yaml`; `bindings.yaml` ships as
`/usr/share/maknae/bindings.yaml`, and `%post` copies it to `/etc/maknae` only
when neither that file nor `/var/lib/maknae/kernel.graph` exists), the inactive HomeLab tools baseline `/usr/share/maknae/tools-homelab.yaml` (`0644`; no scriptlet copies it), the vendor grammar `/usr/share/maknae/grammars/gh.yaml` and entry template `/usr/share/maknae/tools.d/gh.yaml` (`0644`; staged as `grammar-gh.yaml` and `tools.d-gh.yaml` because `build-rpm.sh` stages Sources flat by basename; labelled `maknae_vendor_grammar_t` for the grammar), the `%dir`s `/etc/maknae/grammars` and `/etc/maknae/tools.d` (`root:_maknae 0750`), `/etc/maknae-external/external.yaml` (`root:root 0644` in a `root:root 0755` directory, `%config(noreplace)`, labelled `maknae_external_t`; the TLS settings every program reads: the profile and curve refusal of Maknae's own outgoing connections, and the internal CA, profile and curve refusal), the
SELinux module (compiled at build time, shipped as `/usr/share/selinux/packages/targeted/maknae.pp.bz2`, and installed and removed at priority 200 by the `selinux-policy` RPM macros), the fapolicyd trust
fragment, the Vault-port label helper, and the opt-in sync-back units
(`maknae-policy-sync.path`, `maknae-policy-sync.service`) with
`/usr/lib/systemd/system-preset/80-maknae.preset`, which disables them; `%post`
never enables them. Opt in with `sudo systemctl enable --now maknae-policy-sync.path`
(see [Sync back](../README.md#sync-back-opt-in)). The `%post` sets `chattr +a` on the
audit **file** only (`/var/log/maknae/audit.jsonl`) — not the directory, which
would block rpm from managing `/var/log/maknae` on upgrade — beside SELinux's
append-only rule, and fails if the file system does not support the attribute.

The same spec builds the subpackage `maknae-launch` (`Requires: maknae = %{version}-%{release}`): `/usr/bin/maknae-launch`, the template `maknae-launch@.service` for agents (no instance started), the user unit `/usr/lib/systemd/user/maknae-launch.service` for people, the drop-in `/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf` (`Delegate=cpu memory pids`), `/etc/maknae-launch/launch.yaml` (`%config(noreplace)`, `root:root 0644`) and `keys/` (`root:root 0755`), the fapolicyd trust file `/etc/fapolicyd/trust.d/maknae-launch`, and its own SELinux module, `maknae_launch.pp.bz2`, installed at priority 200. Its `%post` labels `tcp/9798` `maknae_relay_port_t` and relabels the helper's paths; its `%preun` masks `maknae-launch@.service` and, in every user manager, `maknae-launch.service` until reboot (`systemctl mask --runtime`, `systemctl --global mask --runtime`) on erase, so no helper unit can start while the package goes, aborts unless the template's load state then reads `masked` (a copy in `/etc/systemd/system` outranks the mask) and each running user manager reads the person's unit `masked` (a copy in that person's `~/.config/systemd/user` outranks it), then stops each person's helper in each running user manager and every `maknae-launch@*` instance and aborts the erase, lifting both masks again, when one does not stop; its `%postun` try-restarts every running `maknae-launch@*` instance and each person's running helper onto the new binary on upgrade, and on erase deletes each `maknae_relay_port_t` label before the module is removed and then lifts both masks. The erase keeps `/var/lib/maknae-launch`. See [runbook chapter 6](../../docs/runbook.md#chapter-6--install-the-launch-helper-806-to-809).

> There is **no CLI user unit** — the `maknae` CLI is operator-invoked, not a
> systemd service. (Supersedes the earlier scaffold note; Jackrabbit §9.7.)

## Build

```bash
# From the repo root, with the maknaed/maknae binaries already built into place.
packaging/rpm/build-rpm.sh <version>        # e.g. 0.1.0
```

Output lands in `dist/` (e.g. `dist/maknae-0.1.0-1.el10.x86_64.rpm`). Build **on
the target OS**: the SELinux `.pp` is compiled against the host's refpolicy, so
build the el10 rpm on Rocky 10 and the el9 rpm on Rocky 9 (each compiles its own
policy-matched module). Requires `rpm-build`, `checkpolicy`,
`selinux-policy-devel`, and `systemd-rpm-macros`.

Checksum / sign the artifact with `packaging/sign.sh` (see `packaging/README.md`).

## Install

```bash
sudo dnf install ./maknae-<ver>-1.el10.x86_64.rpm
sudo dnf install ./maknae-launch-<ver>-1.el10.x86_64.rpm   # for tool launches
```

## Install → enroll → start rule

The package installs the software fail-closed; it does not start the daemon. The
boot gate requires the `principal` section (#77: a daemon that can authorize no
one refuses to start), so the daemon refuses to serve until `enroll` writes it. Run, **in order**:

```bash
# SELinux hosts: enroll labels Vault's port maknae_vault_port_t before it contacts Vault.
sudo maknae enroll --deployment-id <id>
# re-login so your shell joins the `maknae` group
sudo systemctl enable --now maknaed
# with providers authorized (`providers:` in maknae.yaml), the deputy's socket
# unit too — it is preset-disabled, and without it every permitted prompt is
# refused as not ready
sudo systemctl enable --now maknae-egress.socket
# each user, before any maknae command
maknae login
```

**Upgrades follow the same order** — enroll (if not already) before restarting the
daemon; a restarted daemon also refuses to start without the `principal` section. The
append-only `/var/log/maknae/audit.jsonl` trail is preserved across upgrades.

**RHEL 9:** installs; enroll is expected to complete now that the `systemd-creds --user`
step is gone (#73), but it has not yet been run live there, nor has enroll → serve. `maknae login` keeps the
token in the `0600` residual file on el9. Full flow proven on RHEL 10.

See `packaging/README.md` for the full install guide, GPG verification, and the
SELinux `bin_t` tool-domain honest limit.

## Removal

`rpm -e` / `dnf remove` stops and disables the units, deletes every local `maknae_vault_port_t` port label (a label of the module's type blocks its removal, #584), unloads the SELinux module,
and keeps the audit trail: `/var/log/maknae/audit.jsonl` is created by `%post`,
not owned by the package, so erase leaves it in place with its append-only
attribute. Upgrading from a package that predates #498, which owned the trail as a `%ghost` file that never carried `+a`, has a residual: if the new `%post` refuses, rpm still deletes the old package's `%ghost` entry, and that trail is lost. Keep a copy before such an upgrade. To remove a kept trail, see
[Remove a kept trail](../../docs/runbook.md#remove-a-kept-trail): with `maknaed`
gone, hold the directory as root (`root:root 0700`, no ACL entry, verified), clear `+a` on its regular single-link files
(`chattr -a`), then `rm -rf /var/log/maknae`.
