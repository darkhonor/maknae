# Requirements

What a host needs before Maknae is installed on it. Each requirement says where it applies: the platform (Linux, macOS) and, for tool launches, the runtime mode (`runtime.mode: rootless` or `rootful` in `/etc/maknae-launch/launch.yaml`). Each also names what enforces it, so you can tell a checked requirement from advice. The [runbook](runbook.md) chapters keep only the prerequisites of their own procedure and point here for the rest.

## Prerequisites

- **Root on the host.** The packages install system services under dedicated accounts (`_maknae`, `_maknae-egress`, `_maknae-proxy`), and `sudo maknae enroll` writes root-owned configuration and seals credentials. Both need root.
- **A Vault the host can reach**, holding Maknae's objects (see [External services](#external-services)). Nothing in Maknae creates them.
- **A local account for each person**, in the `maknae` group, and a Vault userpass user of the same name with a password set ([first-provider step 1](first-provider.md#1-create-the-user-in-vault)).

## Architecture

| Platform | Architectures | What runs | Enforced by |
|---|---|---|---|
| Linux | amd64 (`x86_64`), arm64 (`aarch64`) | everything: `maknaed`, the CLI, the Egress Daemon, `maknae-proxy`, `maknae-agentd` and tool launches | the build targets in CI |
| macOS | Apple Silicon (arm64) only; there are no x86 macOS builds | `maknaed`, the CLI, the Egress Daemon, `maknae-proxy` and `maknae-agentd`, under launchd. **Tool launches are Linux-only**: on macOS the launch helper refuses to start with `tool execution is not built on macOS (#478)`, and every tool launch is refused | `bins/maknae-launch/src/main.rs` |

**Linux gives full assurance; a macOS server gives reduced assurance.** macOS does not offer the daemon confinement, system call filter or mandatory access control that Maknae uses on Linux, so less stands in the way of a daemon or agent process that is compromised. A macOS server suits one trusted person on their own machine. Use Linux for several users, or for autonomous agents doing sensitive work ([ADR-0018](../design/adr/ADR-0018-local-plane-authorization-deployment-model.md) decision 7). The differences from Linux are listed in [`packaging/macos/README.md`](../packaging/macos/README.md) and the [isolation contract](../packaging/isolation-contract.md).

## Operating systems

### Linux

| Distribution | Packages | Mandatory access control | Status |
|---|---|---|---|
| RHEL 10, Rocky Linux 10 | RPM, built on the target OS (`packaging/rpm/README.md`) | SELinux, **enforcing**, with the package's own module | the recommended production host; the full flow, enroll to a conversation and tool launches in both modes, is run on Rocky 10.3 |
| RHEL 9, Rocky Linux 9 | RPM, built on Rocky 9 | SELinux, enforcing | installs and runs tool launches in both modes (Rocky 9.8); enroll → serve has not been run live on el9 |
| Debian 13 (trixie) | DEB (`packaging/deb/README.md`) | AppArmor, with the package's profiles | installs and runs tool launches in both modes |

- **Build the RPM on the OS it targets.** Its SELinux module is compiled against that host's policy, so an el10 RPM is built on el10 and an el9 RPM on el9.
- **SELinux enforcing (EL).** The packages work under enforcing and are tested only under it.
- **AppArmor (Debian).** The package loads its profiles (`maknaed`, `maknae-egress`, `maknae-proxy`, `maknae-agentd`, and with `maknae-launch` the runner's and the relay's). Debian 13's 6.12 kernel does not mediate Unix sockets, so those profiles do not bound which Unix socket a process connects to (isolation contract, #860, #861).
- **DISA STIG.** A STIG'd EL host is supported. The STIG sets `user.max_user_namespaces` to `0`, which rules out rootless Podman: set `runtime.mode: rootful` there ([Kernel and host settings](#kernel-and-host-settings)). `/home`, `/tmp` and `/var/tmp` mounted `noexec` do not affect an installed host; they matter only for building it there.
- **fapolicyd (EL).** The RPMs depend on fapolicyd and ship trust fragments for their own binaries (`maknae.fapolicyd.trust`, `maknae-launch.fapolicyd.trust`); Podman, crun and the other runtime programs are trusted through the rpm database. fapolicyd does not mediate what a tool runs inside its container.
- **FIPS.** Maknae's cryptography is built on the AWS-LC-FIPS 4.x module line, submitted and under CMVP review ([ADR-0025](../design/adr/ADR-0025-fips-validation-is-a-goal-not-a-constraint.md)). Maknae's services start their cryptographic provider before they read any configuration and refuse to start if the FIPS provider is not active (`maknae_crypto::init`). A host in FIPS mode (`fips-mode-setup --enable` on EL) is supported; it is not required.

### macOS

macOS on Apple Silicon, installed from the `.pkg` (`packaging/macos/README.md`). The bootstrap credentials are System-keychain items readable only by the Developer ID-signed daemon, in place of a TPM.

## Hardware

### Every Linux host

- **A TPM 2.0, or a vTPM on a VM.** `maknae first-start` and `maknae enroll` seal Maknae's keys to it with `systemd-creds --with-key=tpm2`: the certificate authority's keys, the Egress Daemon's sealing key, each component's identity key, the kernel graph key and each agent's SecretID. Enroll refuses, with nothing written, when a round-trip through the TPM fails. A host with no TPM, such as a Raspberry Pi, is not a host-package target. macOS uses the System keychain instead.

### Tool launches (Linux)

Each uid's tool launches are bounded together. These are **ceilings, not reservations**: a person or agent whose launches are idle or light uses a fraction of them, and the host is not asked to set the memory aside.

| Bound, per uid | Value | Rootless: the helper's unit | Rootful: the runner's `launches/<uid>` cgroup |
|---|---|---|---|
| Memory | 4 GiB | `MemoryMax=4G` | `memory.max` 4294967296 |
| Swap | none | `MemorySwapMax=0` | `memory.swap.max` 0 |
| CPU | two CPUs' worth | `CPUQuota=200%` | `cpu.max` `200000 100000` |
| Tasks | 4096 processes and threads | `TasksMax=4096` | `pids.max` 4096 |
| Launches at once | 16 | `MAX_CONCURRENT_LAUNCHES` (16) | `MAX_CONCURRENT_LAUNCHES` (16), and at most 64 connections per runner socket |

- In rootless mode the bound covers the helper, its Podman and every tool of that uid; in rootful mode it covers every process the runner starts for one of the uid's launches while its tool runs (pulls, Podman's commands, conmon, the relay and the tool), and each launch's own cgroup carries the same bound again. Once a tool has ended, the `inspect` that reads its exit and the `podman rm` run in the runner's own cgroup, outside the uid's bound. The runner's units set `TasksMax=infinity` and `MemoryMax=infinity`, so no unit-wide cap (systemd's `DefaultTasksMax` included) is shared by every uid.
- **Enforced by:** the helper units (`packaging/launch/maknae-launch@.service`, `packaging/launch/user/maknae-launch.service`), `LAUNCH_LIMITS` (`bins/maknae-launch/src/podman/layout.rs`), which the test `the_rootful_launch_bound_is_the_helper_units` ties to both units' keys, and `MAX_CONCURRENT_LAUNCHES` (`crates/maknae-launch-gate/src/lib.rs`). The `packaging-sets` gate checks that this table states the units' values. In rootless mode the runbook's [chapter 6, step 4](runbook.md#4-resource-bounds-and-the-units-hardening) shows how to change them; in rootful mode they are fixed in the runner by `LAUNCH_LIMITS`, and a helper-unit drop-in does not change them.
- **Disk.** Each helper keeps its own image store (rootless: the helper's state directory; rootful: `/var/lib/maknae-tool-run/<audience>/<uid>/images`), so each image is stored once per uid that runs it, plus room for one pull's compressed layers.

**Capacity planning is not covered here.** Measured guidance, the base footprint of the services, the cost per user by workload, concurrency on reference hosts and a minimum host specification, is tracked in [#866](https://github.com/darkhonor/maknae/issues/866). Until it lands, size a host from its own workload: the bounds above say what one uid can take at most, not what it will. In rootful mode each launch's own Podman processes, conmon and relay count against its uid's bound (measured on Debian 13 with Podman 5.4: about 13 MiB and 14 tasks per running launch); what that costs a tool's share is part of #866.

## Kernel and host settings

Linux only. Each row says which mode needs it; "both" means rootless and rootful.

| Setting | Needed for | Requirement | Enforced by |
|---|---|---|---|
| cgroup v2, with `cpu`, `memory` and `pids` delegated | tool launches, both modes | the unified hierarchy; the helper units set `Delegate=yes`, and the `maknae-launch` package's `user@.service` drop-in delegates `cpu memory pids` to each user manager (EL 9 delegates only `memory` and `pids` by default) | the helper refuses to start on cgroup v1 or without delegation; the runner refuses an order whose uid cgroup cannot be bounded |
| swap accounting (`memory.swap.max` present) | tool launches, both modes | `MemorySwapMax=0` is applied to the helper and runner units, and every rootful launch cgroup takes `memory.swap.max` 0 | a rootless helper, and the rootful runner, refuse to start unless their unit's `memory.swap.max` reads `0`; a rootful launch whose cgroup has no `memory.swap.max` is refused |
| swap encrypted, zram, or none | tool launches, both modes | the helper refuses to start while any active swap device is unencrypted; `swap.allow_unencrypted: true` in `launch.yaml` admits one and warns at every start. This decides only whether the helper starts: tool launches never swap, in either mode | the helper's start-up check of `/proc/swaps` (runbook chapter 6, step 5) |
| `/run` on tmpfs | rootful | the runner's tree `/run/maknae-tool-run/<audience>` holds each launch's placed credentials, so it must be on tmpfs, as `/run` is on every systemd host | the runner refuses to start when it is not (`fstatfs`) |
| hibernation off | tool launches, both modes | a hibernation image writes RAM, locked credential pages included, to disk; mask the hibernate targets and remove the resume device | **not checked**: a control the host provides (runbook chapter 6, step 6) |
| `user.max_user_namespaces` | rootless | greater than `0`, with subordinate id ranges for each helper's account in `/etc/subuid` and `/etc/subgid` | the helper refuses to start with `user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful` |
| `user.max_user_namespaces` | rootful | any value, `0` included (the STIG's) | not checked: rootful Podman needs no user namespace |
| `runtime.mode` | tool launches | `rootless` (the default) or `rootful`, in `/etc/maknae-launch/launch.yaml`. The `maknae-launch` package enables the runner sockets only when it reads `rootful` (`/usr/libexec/maknae/maknae-tool-run --mode`), and disables them otherwise | the package scripts; the runner refuses to start unless the mode is `rootful` |
| Landlock ABI 6 (Linux 6.12, or a distribution kernel reporting ABI 6, as Rocky 9's 5.14 does), with `landlock` in `/sys/kernel/security/lsm` | tool launches, both modes | with `runtime.landlock: required`, the default, a launch on a kernel that lacks a feature of ABI 6 is refused; `recorded` runs without it and journals what is missing | `maknae-confine` and the helper's plan (configuration reference §2.11) |
| `RLIMIT_MEMLOCK` | tool launches, both modes | at least 19,584 KiB for each helper's uid with 4 KiB pages (36,864 KiB with 64 KiB pages), or a launch whose credentials cannot be locked is refused | runbook chapter 6, step 8 |

## Software

| Software | Version | Where | Why |
|---|---|---|---|
| systemd | as the distribution ships (EL 9: 252; EL 10 and Debian 13: 257) | Linux | every service is a systemd unit; `systemd-creds` seals to the TPM |
| `tpm2-tss` | as the distribution ships | Linux | `systemd-creds --with-key=tpm2` |
| nftables | as the distribution ships | Linux, with agents | each enrolled agent's network fence is an nftables table |
| `acl`, `procps`/`procps-ng`, `e2fsprogs` | as the distribution ships | Linux | the package scripts and `maknae enroll` |
| `policycoreutils-python-utils` (`semanage`) | as the distribution ships | EL | port labels (`maknae_vault_port_t`, `maknae_proxy_port_t`, `maknae_relay_port_t`) |
| `jq` | any | Linux, runbook chapter 4 | the runbook's checks read JSON with it |
| Podman | `5.4.0` or later, at `/usr/bin/podman`; Docker and containerd are not supported | tool launches, both modes | measured: 5.8.2 (Rocky 9.8), 6.1.4 (Rocky 10.3), 5.4.2 (Debian 13). The packages depend on `podman >= 5.4.0`; the rootless helper checks it at start |
| crun | as the distribution ships | tool launches, both modes | the default OCI runtime. Measured: 1.27 (Rocky 9.8), 1.30.1 (Rocky 10.3), 1.21 (Debian 13); `runc` also works (`launch.yaml` `runtime.oci_runtime`) |
| catatonit, passt, netavark, aardvark-dns | as the distribution ships | tool launches | package dependencies; rootless Podman runs catatonit as each launch's pause process, and the helper refuses to start without it |
| `uidmap` (Debian) or `shadow-utils` (EL) | as the distribution ships | rootless | `newuidmap` and `newgidmap` |
| `setpriv` (util-linux), at `/usr/bin/setpriv` | as the distribution ships | rootful | the runner starts each relay as the caller's uid with it |
| cosign | `2.5.0` or later, major version 2 or 3, at `/usr/bin/cosign` | tool launches, while the SBOM check is on (the default) | measured: 3.1.6 (Rocky 9.8), Debian's 2.5.0 (reports `devel`, which starts with a warning). EL has no cosign package; install the upstream release |
| `container-selinux` | as the distribution ships | EL, tool launches | the RPM depends on it |

## External services

- **Vault** ([runbook chapter 4](runbook.md#chapter-4--it-acts-packaged-agent-conversation-242)), holding:
  - the KV v2 mount `maknae-kv`, under which each user's keys live at `maknae-kv/data/<user_prefix>/<user>/…` (default `user_prefix` `maknae/users`), readable and writable only by that user's login;
  - the userpass mount `maknae-userpass`, one userpass user per local user, an identity entity `maknae-<user>` for each, and the group `maknae-users` that grants them the `maknae-user` policy;
  - for each agent, the AppRole mount `maknae-agent-approle` with its role `agent-<id>`, policy and entity;
  - when the Egress Daemon mints GitHub App tokens, the Transit mount and the AppRole `maknae-egress` on its own mount;
  - the Vault CA, as a PEM file on the host.

  Vault issues no certificate unless the site chooses it as the internal CA (`tls.internal.ca: vault`, [configuration, 6.10](configuration.md#610-the-tls-section)): by default each host's own certificate authority, made by `maknae first-start`, signs every component's certificate ([runbook chapter 1](runbook.md#chapter-1--the-hosts-certificate-authority-maknae-first-start)). `deploy/vault-pki` is one way to create these; a deployment that manages Vault its own way creates the same objects. `maknae enroll` creates none of them.
- **An operator Vault token carrying the `maknae-enroll` policy** (`vault token create -policy=maknae-enroll`) for a `maknae enroll` that places or takes back the Egress Daemon's minting login, and one carrying `maknae-enroll-agent` for `maknae enroll agent`. An enroll that does neither needs no token.
- **A model provider's API key**, stored by each user in Vault ([runbook chapter 4, step 6](runbook.md#6-store-your-key-and-choose-your-provider)). It never goes in a file on the host.
- **A container registry** for tool images, reached only through `maknae-proxy`, and at least one site key in `/etc/maknae-launch/keys/` for the image checks ([runbook chapter 6, step 9](runbook.md#9-the-container-runtime)).

## Networking

### Ports

| Port | Protocol | Listener | Who connects | SELinux label (EL) | Notes |
|---|---|---|---|---|---|
| the Vault port in `--vault-url` (for example 8200) | TCP | Vault | the Egress Daemon, each `maknae-agentd`, each user's `maknae` CLI | `maknae_vault_port_t` | `maknae enroll` labels it before it contacts Vault; the package labels none. **Vault cannot listen on 443**, which base policy labels `http_port_t` and the ports helper never relabels |
| 443 | TCP | the model provider | the Egress Daemon | `http_port_t` | outbound only; which endpoint is reached is decided by the kernel over root-owned configuration |
| 9797 on `127.0.0.1` and `[::1]` (`proxy.yaml` `listen`) | TCP | `maknae-proxy` | tool pulls, proxied tools through their relay, the web tools, agents | `maknae_proxy_port_t` | loopback only; the RPM labels 9797; a changed `listen` needs its own label and, for each agent, `maknae enroll agent <id> --refresh-access` |
| 9798 | TCP | a rootless launch's relay, on the launch's own Podman network gateway | the tool | `maknae_relay_port_t` | the RPM labels it. Rootful launches have `--network=none` and reach the proxy through a Unix socket instead |
| an ephemeral port on `127.0.0.1`, one per pull | TCP | a rootful pull's relay; root binds the port (`127.0.0.1:0`) before the relay starts, and only while the uid's pull lock is held | the runner's `podman pull` and `cosign` for that pull | `ephemeral_port_t` (the kernel assigns it; nothing to label) | loopback only, for the life of one pull. Any local user can reach it; the relay forwards as the caller's uid with no proxy identity, and `maknae-proxy` refuses such a connection (ADR-0036, the #845 amendment, statements 6 and 19) |
| 53 | UDP, TCP | the resolvers in `/etc/resolv.conf` | Maknae's services and agents | `dns_port_t` | name resolution |

No Maknae service listens on a host network address. `maknae-proxy` listens on loopback; a rootless launch's relay listens only on the gateway of that launch's own internal Podman network; a rootful pull's relay listens on an ephemeral loopback port for the life of that pull; `maknaed`, the Egress Daemon and the rootful runner itself listen only on Unix sockets, gated by group (`maknae`, `maknae-agents`). No inbound rule is needed.

### Outbound from `maknae-proxy`

`maknae-proxy` connects to the sites a tool entry's `network.sites`, the web tools' `web:` section, or a pull's registry names, each decided by `maknaed` per connection. A firewall between the host and those sites must allow them.

### Agents' network fence

On Linux, `maknae enroll agent` fences each agent's account with an nftables table, `inet maknae_agent_<uid>`: the account's uid and its subordinate ids reach only `maknae-proxy`'s `listen` addresses, Vault's addresses on the Vault port, and port 53 at the `nameserver`s in `/etc/resolv.conf`; everything else is dropped. The table sits beside firewalld's, which reloads and restarts leave in place. After changing `listen`, Vault's address or the resolvers, run `sudo maknae enroll agent <id> --refresh-access` so the fence matches ([Enroll an Agent Daemon](runbook.md#enroll-an-agent-daemon)).
