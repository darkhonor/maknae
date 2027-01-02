# Maknae runbook

Operator-facing procedures for standing up and evaluating Maknae capabilities. Grown
per implementation stage.

What a host needs first, platforms, operating systems, hardware, kernel settings, software, Vault and ports, is in [Requirements](requirements.md). Each chapter's Prerequisites lists only what its own procedure adds.

---

## Chapter 1 — The host's certificate authority (`maknae first-start`)

Every Maknae component proves who it is with a certificate from the host's own certificate authority. By default Vault issues none. With `tls.internal.ca: vault`, `maknaed` has Vault sign each component's certificate, its own included, with the AppRole login enroll gives it ([Vault as the internal CA](#vault-as-the-internal-ca)). `maknae first-start` makes that authority, and the keys each component asks for its certificate with, before anything else runs.

A component's certificate lives 72 hours; an agent's and its helper's, 1 hour. Each component asks for a new one at two thirds of that, and checks its certificate's age at least once a minute, so a host that was suspended renews shortly after it wakes.

### What first start makes

- **The CA.** One root, `Maknae Root CA`, valid 10 years, and two issuers under it, `Maknae Internal Issuer` and `Maknae Client Issuer`, valid 5 years each. Every key is ML-DSA-87. The internal issuer signs every component's certificate; the client issuer is made and not yet used. `maknaed` keeps the revocation list itself, and no CA signs it.
- **The identity keys** of the people's tool runner, the agents' tool runner, the Egress Daemon and the proxy (on macOS, the Egress Daemon and the proxy). Each component signs its certificate request with its own key. An agent's key and its helper's are made by `maknae enroll agent`.
- **The Egress Daemon's sealing key pair**, and its public half, `seal.pub`.
- **The posture marker**, `/etc/maknae/private/posture.yaml`, which names where the issuer key is kept, or, with Vault as the internal CA, where `maknaed`'s SecretID is kept.
- **The TLS settings and the anchor every component reads.** First start reads the `tls` section of the configuration `maknaed` reads (`/etc/maknae/maknae.yaml` with `config.d/`, root's and writable by no one else; a `maknae.yaml` with no `tls` section is the defaults, and a missing `maknae.yaml` is a configuration that cannot be read), and writes from it the copy every account reads, `/etc/maknae-external/external.yaml` ([configuration, 2.12](configuration.md#212-externalyaml)), and the internal side's issuing CA wherever a component reads it: `/etc/maknae/tls/maknae-int-ca.crt`, the Egress Daemon's and the proxy's copies, and the public copy. With Maknae's own CA that is the internal issuer's certificate. With another CA it is the internal side's `issuing_ca_file`, which must hold one certificate and be root's, with every directory above it, and writable by no one else. First start makes Maknae's own root and both issuers whichever CA is chosen.

It makes only what is missing, and writes a file only when it holds anything else, so running it again changes nothing on a host that has everything. It writes a line for each thing it made or wrote, or `first start: everything is in place`.

The copy of the settings is written whole. First start compares it with what it would write and never parses it: one that is missing, cut short, of an old shape or edited by hand is replaced, so first start is what repairs it. A copy of the settings or of the anchor that holds the right bytes but has another mode, owner or group is written again too, and so is a posture marker in that state. So is each copy of the anchor outside `/etc/maknae/tls`, by a new file renamed over the old one, so a program starting at that moment reads the old file or the new one. `/etc/maknae/tls/maknae-int-ca.crt` is written in place instead, because each agent reads it through an access entry on the file itself, which a new file would not carry; a program that reads it while it is written finds a certificate cut short, which does not parse, and stops; restarting it reads the whole file. If that file is a link, has a second name, or is not root's or is writable by others, first start refuses, naming it, before it writes any copy; a copy outside `/etc/maknae/tls` that fails the same check is replaced.

| What | Linux | macOS |
|---|---|---|
| Root, internal issuer and client issuer keys | `/etc/maknae/private/maknae-root-ca-key.cred`, `maknae-internal-issuer-key.cred`, `maknae-client-issuer-key.cred`, `root:root 0400`, sealed to the TPM2 | System-keychain items `io.maknae.maknae.root-ca-key`, `io.maknae.maknaed.issuer` and `io.maknae.maknae.client-issuer-key` |
| Component identity keys | `/etc/maknae/private/maknae-tool-run-people-identity-key.cred`, `maknae-tool-run-agents-identity-key.cred`, `maknae-egress-identity-key.cred`, `maknae-proxy-identity-key.cred` | items `io.maknae.maknae-egress.identity-key` and `io.maknae.maknae-proxy.identity-key` |
| Their registered public halves | `/etc/maknae/identity/<name>.pub`, `root 0644`, in a `root 0755` directory | the same |
| Certificates | `/etc/maknae/tls/maknae-root-ca.crt`, `maknae-internal-issuer.crt`, `maknae-client-ca.crt`, `root:_maknae 0640` | the same |
| Public copies of the certificates | `maknae-root-ca.crt`, `maknae-int-ca.crt` (the internal side's issuing CA) and `maknae-client-ca.crt` in `/etc/pki/maknae/` (Red Hat family) or `/etc/ssl/maknae/` (Debian family), beside `seal.pub`, `root:root 0644` | `/Library/Application Support/Maknae/pki/` |
| The internal side's issuing CA for the components | `/etc/maknae/tls/maknae-int-ca.crt` (`root:_maknae 0640`), `/etc/maknae/egress/maknae-int-ca.crt` and `/etc/maknae/proxy/maknae-int-ca.crt` | the same |
| The TLS settings | `/etc/maknae-external/external.yaml`, `root:root 0644` in a `root:root 0755` directory | the same, `root:wheel` |
| Sealing key | `/etc/maknae/private/maknae-egress-seal-key.cred` | item `io.maknae.maknae-egress` |

On macOS each item is readable only by the one signed binary that uses it: the root and client issuer keys by `maknae`, the issuer key by `maknaed`, each identity key by its daemon. `/etc/maknae/private/maknaed-issuer-key.keychain` names the issuer's item for `maknaed`.

The root key is read only by `maknae first-start` and `maknae ca renew`. `maknaed` holds the internal issuer, never the root.

### When it runs

- **Linux.** The package installs and enables `maknae-first-start.service`, a one-shot unit that runs `/usr/bin/maknae first-start` at boot, after `tpm2.target`. Each unit that uses what it makes requires it and starts after it (`maknaed`, `maknae-egress`, `maknae-proxy`, each `maknae-agent@`, an agent's helper `maknae-launch@` and the two tool runners), so starting any of them runs it first.
- **macOS.** The package's postinstall loads the LaunchDaemon `io.maknae.first-start`, which runs `maknae first-start` at once and at every boot. It logs to `/Library/Logs/maknae-first-start.log`.

You can also run it yourself, which `maknae enroll` asks for on a host where it has not run:

```bash
sudo maknae first-start
```

It refuses a caller that is not root (``maknae first-start must run as root: run `sudo maknae first-start` ``), and refuses to run beside another first start, a `ca renew` or an `enroll --rotate-seal-key` (`another maknae first-start, maknae ca renew or maknae enroll --rotate-seal-key is running; first-start changed nothing`). If a CA key is present but its certificate is missing, it refuses and writes nothing.

It reads the configuration only once it holds the lock. It also refuses, and writes nothing, when the `tls` section is refused (`the tls section of /etc/maknae/maknae.yaml was refused: tls.internal.vault.url: missing; nothing was written`, naming the key and, when a `config.d` member supplied the section, that file in place of `maknae.yaml`), when a side chooses `ca: cert_manager` (`tls.internal.ca: cert_manager is not supported yet; nothing was written`), when either side's `issuing_ca_file` is not one certificate it may trust, checked from `/` down as `maknaed` checks it (`tls.internal.issuing_ca_file <path>: <cause>; nothing was written`, or `tls.external…`), when either side's `issuing_ca_file` is, with its directories' links followed, a file first start writes itself (`tls.internal.issuing_ca_file <path>: <file> is a file first start writes; nothing was written`), and when the two sides' issuing CAs hold one public key (`tls.internal and tls.external have one issuing CA: their certificates hold the same public key; each side needs its own issuing CA; nothing was written`). That last is checked where both are known: a side's `issuing_ca_file`, or Maknae's own issuer already made; an issuer first start makes has a key of its own. At boot on Linux that fails `maknae-first-start.service`, and with it every unit that requires it, until the file is corrected; then run `sudo maknae first-start`, or reboot.

When the configuration cannot be read or parsed, or `maknae.yaml` is missing, first start keeps the settings it last applied: it leaves the copy of the settings, every copy of the internal side's issuing CA and the posture marker as they are, does everything else, and ends with exit status 10 and

```text
maknae: /etc/maknae/maknae.yaml and its config.d cannot be read: <cause>; the TLS settings and the internal side's issuing CA last applied stay as they are; correct the file, then run `sudo maknae first-start`
```

`maknae-first-start.service` counts 10 as success (`SuccessExitStatus=10`), so the boot goes on, and `maknaed` starts on the sections it last accepted ([Change the configuration](#change-the-configuration)); the line is in `journalctl -u maknae-first-start.service`. On macOS nothing waits on `io.maknae.first-start`; launchd shows the status as its `last exit code` (`sudo launchctl print system/io.maknae.first-start`) and the line is in its log. It keeps them only if all three are in place: when `/etc/maknae-external/external.yaml`, `/etc/maknae/tls/maknae-int-ca.crt` or `/etc/maknae/private/posture.yaml` is missing, it refuses and writes nothing (`… cannot be read: <cause>; <path> is missing, and first start writes it only from the tls section; nothing was written`),, because it has no settings to write them from: a host with nothing made yet is refused the same way. Every package installs `maknae.yaml`, so a missing one was removed. It also refuses, and writes nothing, when it would make a new root or a new internal issuer, because their key is missing (`<key> is missing, so first start would make a new <CA>; /etc/maknae/maknae.yaml and its config.d cannot be read: <cause>; it must be readable before a new one is made, because the copies of the internal side's issuing CA are kept; nothing was written`): the kept copies would name the issuer that is gone, and every component would refuse `maknaed`. A missing component key or client issuer is still made. `maknae ca renew` refuses whenever the configuration cannot be read or `maknae.yaml` is missing (`… cannot be read: <cause>; nothing was written`).

If a run stops partway, for a key store that fails or a disk that fills, what it wrote stays and the next run completes it: it makes only what is still missing, and the copies and the settings are written last, settings after anchor, so a host left between the two has its new anchor beside its old settings until it runs again.

### Show the root certificate

```bash
maknae ca show
```

prints the root certificate as PEM, from its public copy. Any account may run it. It refuses unless the copy and its directory are owned by root and not writable by group or other. Use it to compare hosts, or to give the root to a tool outside Maknae; no Maknae component anchors on it.

### Renew the issuers

The issuers last 5 years. Renew them before they end:

```bash
sudo maknae ca renew
```

It signs both issuers' present keys again with the root, for another 5 years, rewrites their certificates in place and writes their copies again as first start does. With another CA on the internal side, the copies of the anchor go on holding its `issuing_ca_file`. `ca renew` reads the `tls` section as first start does, and refuses as it does. It ends with `renewed the internal and client issuers until <date>; maknaed reads its issuer at start, so restart it: sudo systemctl restart maknaed.service` (on macOS, `sudo launchctl kickstart -k system/io.maknae.maknaed`). Restart `maknaed` as it says. Nothing else restarts: the keys are unchanged, so every certificate already issued keeps verifying.

An issuer signs no leaf that would outlive it, so in its last 72 hours the kernel and the fixed components get no new leaf, and in its last hour no agent does. An issuer renewed after the root's fifth year ends after the root does.

### Build an image after first start

A host image must not carry another host's CA. On Linux, capture it before the first boot, or remove what first start made before you capture it:

```bash
sudo rm -f /etc/maknae/private/maknae-root-ca-key.cred /etc/maknae/private/maknae-internal-issuer-key.cred \
  /etc/maknae/private/maknae-client-issuer-key.cred /etc/maknae/private/maknae-tool-run-people-identity-key.cred \
  /etc/maknae/private/maknae-tool-run-agents-identity-key.cred /etc/maknae/private/maknae-egress-identity-key.cred \
  /etc/maknae/private/maknae-proxy-identity-key.cred /etc/maknae/private/maknae-egress-seal-key.cred \
  /etc/maknae/private/posture.yaml /etc/maknae/tls/maknae-root-ca.crt /etc/maknae/tls/maknae-internal-issuer.crt \
  /etc/maknae/tls/maknae-int-ca.crt /etc/maknae/tls/maknae-client-ca.crt /etc/maknae/egress/maknae-int-ca.crt \
  /etc/maknae/proxy/maknae-int-ca.crt
sudo rm -f /etc/maknae/identity/*.pub
sudo rm -f /etc/pki/maknae/maknae-*-ca.crt /etc/pki/maknae/seal.pub   # Debian family: /etc/ssl/maknae/
```

The next boot then makes a new CA and new keys. On macOS first start runs when the package is installed, so build the image before installing it.

### Replace a compromised issuer

If the internal issuer's key may have been copied, as root:

1. Stop every Maknae unit (`maknaed`, `maknae-egress`, `maknae-proxy`, the tool runners, the agents and their helpers).
2. Remove the issuer's key, and leave its certificate and `/etc/maknae/tls/maknae-int-ca.crt` where they are, because that file carries each agent's read access:
   - Linux: `sudo rm /etc/maknae/private/maknae-internal-issuer-key.cred`
   - macOS: `sudo security delete-generic-password -a secret-id -s io.maknae.maknaed.issuer /Library/Keychains/System.keychain`
3. Run `sudo maknae first-start`. It makes a new issuer under the existing root, writes its certificate over the old one and writes it again to each copy of the anchor.
4. Start the units again.

What follows:

- Every component reads the new issuer at start and asks for a new leaf.
- Every leaf under the old issuer stops verifying, with no revocation needed.
- Stored tasks are signed again by the kernel's new leaf. A tool launch in flight when you stopped is void.
- The root and the identity keys are untouched, so nothing is enrolled again.

The old issuer's certificate stays valid under the root until its end. Nothing anchors on the root, so nothing trusts it.

**A compromised root, or private files that may have been copied.** Do the same, but in step 2 remove the root's key (`maknae-root-ca-key.cred`, or the item `io.maknae.maknae.root-ca-key`), every identity key (`/etc/maknae/private/*-identity-key.cred`, or the identity items) and every registry file (`/etc/maknae/identity/*.pub`). First start then makes a new root, both issuers and the fixed components' identity keys. Before starting the agents, give each its keys again with `sudo maknae enroll agent <id> --refresh-access`. If the sealing key may have been copied too, replace it with `sudo maknae enroll --rotate-seal-key` (with the arguments you enrolled with), then store again every credential sealed to the old key.

### Change the TLS settings or the internal CA

Every component reads the copy of `tls`, `/etc/maknae-external/external.yaml`, and its anchor at its own start, so an edit to `tls` in `/etc/maknae/maknae.yaml` ([configuration, 6.10](configuration.md#610-the-tls-section)) takes `maknae first-start` and a restart of every unit. Nothing changes while they run. As root:

1. Stop every Maknae unit (`maknaed`, `maknae-egress`, `maknae-proxy`, the tool runners, the agents and their helpers).
2. Edit `tls` in `/etc/maknae/maknae.yaml`. For another CA, put its issuing CA certificate where `issuing_ca_file` names, under `/etc/maknae`.
3. Run `sudo maknae first-start`. It writes the copy and the anchor; on a refusal it names the key and changes nothing.
4. When `tls.internal.ca` is `vault`, or was before the edit, run enroll again with the flags of [Chapter 4 §3](#3-enroll), which places or takes back `maknaed`'s Vault login ([Vault as the internal CA](#vault-as-the-internal-ca)):

   ```bash
   sudo maknae enroll \
     --deployment-id <id> \
     --vault-url https://<vault-host>:8200 \
     --vault-ca /path/to/vault-ca.pem
   ```
5. Start the units: `maknaed` first, since every component asks it for its certificate, then the others.

On Linux each unit requires `maknae-first-start.service`, so a reboot also runs first start before any of them. On macOS nothing orders `io.maknae.first-start` before the daemons, so a boot alone does not apply an edit: take the steps above.

What is refused in between:

- A component reads the copy and the anchor at its start, and one left running keeps what it read. After a change of CA its handshakes with a component started under the new anchor fail, because neither end's certificate verifies under the other's anchor; after a change of profile, a handshake between two ends on different profiles may fail. Restart each.
- A copy that a program cannot accept stops it at its start; its refusal names the file and `sudo maknae first-start`.
- `maknaed` follows `tls` in the file at each start, with no `maknae baseline-accept`, and does not start while the copy or the anchor copy differs from it; its refusal names `sudo maknae first-start`. A `tls` section it refuses stops it too, even over an accepted baseline.
- The Egress Daemon and the proxy read their own copy of the anchor, `/etc/maknae/egress/maknae-int-ca.crt` and `/etc/maknae/proxy/maknae-int-ca.crt`, beside `/etc/maknae/tls`. `maknaed` checks only its own, so it starts while one of these is stale, left from before a change of CA, and that component then refuses `maknaed`. `sudo maknae first-start` writes each copy again; then restart the component.

After a change of the internal CA:

- Identity keys are unchanged, so no agent is enrolled again; each component asks for a new leaf at its start.
- Stored tasks are signed again by the kernel's new leaf when they are next delivered. A tool launch in flight when you stopped is void.
- A revocation stays listed until the end of the leaf it names, at most 72 hours, and matches no leaf under the new CA.

### When the issue socket is not bound

When `maknaed` cannot bind the issue socket it starts all the same, serves everything else, and journals:

```
maknaed: the issue socket /run/maknae-issue/issue.sock is not bound: <error>; no component can be issued a leaf
```

The CLI holds no certificate and keeps working. No component can get a leaf: one that starts journals `asking for the plane leaf failed (…); asking again in <n>s` and serves nothing, and one already running keeps its leaf until the leaf ends, then restarts and waits the same way. The `<error>` names the cause:

- `refusing UDS dir <dir>: owned by uid <n> not us`, or `refusing UDS dir <dir>: mode <mode> is group/other-writable`: the directory must be `_maknae`'s and writable by no one else. On Linux the unit creates `/run/maknae-issue` (`RuntimeDirectory=`, mode `0751`); on macOS the package's preinstall creates `/usr/local/var/run/maknae-issue`, `_maknae` `0751`. Restore its owner and mode.
- `UDS bind failed: <path> is already served by a live listener`: another process holds the socket. Stop it.

Then restart `maknaed` (`sudo systemctl restart maknaed`; on macOS, `sudo launchctl kickstart -k system/io.maknae.maknaed`).

---

## Chapter 2 — The client channel

The `maknae` CLI talks to `maknaed` over a local Unix domain socket, with TLS 1.3. The CLI checks the daemon's certificate; the daemon asks for none. The CLI holds no certificate, no key and no Vault login to reach the daemon: the daemon identifies the person by the uid the kernel reports for the connection, and decides every request on it.

### 1. Socket dir + the `maknae` group (defense-in-depth outer fence)

The listener binds a pathname socket in a directory the daemon owns and only it can write.
The socket is group-gated `0660`; the operator account joins the `maknae` group so the CLI
can `connect()`. Group membership is admission, not the whole check — the peer uid the kernel
attests is the principal, and the daemon decides every request on it.

- **Linux (Debian/RHEL)** — systemd provisions the dir: `RuntimeDirectory=maknae`
  (`/run/maknae`, `_maknae:maknae`, `0750`); add the operator to `maknae`
  (`usermod -aG maknae <you>`).
- **macOS (arm64)** — launchd (or `mkdir`) creates e.g. `/usr/local/var/run/maknae`
  owned by the service account, `0750`; add the operator to `maknae` via `dscl`.

The client library **verifies the parent dir's ownership + mode before binding** and
refuses (fail-closed) if it is group/other-writable — so this step is checked, not assumed.

### 2. What the CLI checks

- **The daemon's certificate.** It must carry exactly the SAN `spiffe://<deployment_id>/plane/kernel` and chain to the host's internal issuer, which the CLI reads from its public copy beside `seal.pub`. A certificate that names another component, has expired, is listed as revoked or comes from another issuer fails the handshake.
- **No client certificate.** The daemon asks for none, and a client that presents one is refused.
- **Peer credentials.** The daemon reads the connecting uid and pid from the kernel (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` and `LOCAL_PEERPID` on macOS). Chapter 3 shows the daemon deciding on them.

### TLS key exchange

Every socket between Maknae's own processes uses, on both ends, the profile `tls.internal` sets ([configuration, 6.10](configuration.md#610-the-tls-section)), the `Cnsa2` profile of `crypto-profile` unless it says otherwise: TLS 1.3, `TLS_AES_256_GCM_SHA384` only, key exchange ML-KEM-1024 only, ML-DSA-87 signatures, and with Maknae's own CA every certificate in the peer's chain ML-DSA-87 up to the issuing CA it trusts. Under every profile each component's own certificate is ML-DSA-87. Each end trusts the internal side's issuing CA (`maknae-int-ca.crt`) alone, never the root above it, and resumes no session. A peer that offers anything else fails the handshake. That covers the command socket, the agent socket, the agents' control socket, the issue socket and every component's control and order socket.

The connections to services outside Maknae (Vault, model providers, GitHub and the web) use the profile an administrator sets in `external.yaml` ([configuration, 2.12](configuration.md#212-externalyaml)), `preferred` unless it says otherwise. Under `preferred` with the 256-bit curves allowed, they offer `MLKEM1024`,
`SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1` and `SECP256R1`,
in that order, TLS 1.3 only; a server that speaks only TLS 1.2 is refused. They offer AES-256-GCM then AES-128-GCM. ML-KEM-1024
(CNSSP 15) is offered first, not enforced. These clients send a key share for
`MLKEM1024` and for `SECP384R1MLKEM1024` on first contact. A server that takes neither answers with one
HelloRetryRequest, and the connection lands on a hybrid or a classical group, whichever
the server chooses. `X25519MLKEM768` is there for broad interoperability (every measured
model provider accepts it); `SECP256R1MLKEM768` is the hybrid BSI TR-02102-2 (2026-01)
intends to recommend. Pure `X25519` is not offered (FIPS mode). Vault was measured in
October 2026 against an earlier offer that still allowed TLS 1.2 and did not include
`SECP384R1MLKEM1024`: Vault Community and Vault Enterprise negotiated post-quantum
groups, and Vault Enterprise FIPS builds stayed on classical groups.

Maknae's own side refuses the 256-bit elliptic curves (P-256, X25519 and Ed25519): its sealing and signing always, and every socket between its processes and the issuers of the certificate behind a kernel signature unless `tls.internal.refuse_256_bit_curves` is `false`. The connections to outside services keep them unless `external.yaml` refuses them, because many public certificates are P-256: in December 2026 OpenAI, Anthropic, OpenRouter, Mistral, GitHub, npm and Docker's login server each refused a client that offered none of these signatures. AES-256 is unaffected.

On these outside connections CNSA 2.0 is not met: key exchange is not restricted to ML-KEM-1024,
the cipher suites include AES-128, and a peer certificate of another algorithm is not
refused (#574).

---

## Chapter 3 — It responds (`maknaed` run-loop + `maknae` CLI, Stage 3a)

Prove the daemon actually serves a request end-to-end: `maknaed` boots, binds the
group-gated plane socket, and a real `ssh`-in operator session running `maknae ping`
and `maknae whoami` gets a real answer — authorized by the kernel-attested peer uid +
`maknae`-group membership AND, since #77, a per-request PDP verdict (the enrolled principal
resolves `admin` via the policy defaults; a non-enrolled in-group peer is DENIED
per request — see the deny record below), with every request landing an AU-3
line in the audit log. Chapters 1 and 2 describe the certificate authority and the
transport; this chapter proves the whole daemon.

### Prerequisites

The host meets [Requirements](requirements.md). This chapter runs the packaged daemon: the `maknaed` unit on Linux, the `io.maknae.maknaed` LaunchDaemon on macOS. It also needs:

- The package installed ([Chapter 4 §1](#1-install); on macOS, [`packaging/macos/README.md`](../packaging/macos/README.md)).
- First start has run on this host (Chapter 1), so the internal issuer's certificate and key exist.
- `sudo maknae enroll` has run ([Chapter 4 §3](#3-enroll)). It writes `/etc/maknae/maknae.yaml`, the kernel graph key the daemon's unit loads and your CLI configuration in `~/.maknae`, and adds you to the `maknae` group.
- A host you can `ssh` into as the operator who enrolled. This chapter is written as a two-terminal exercise: one terminal starts `maknaed` and follows its journal, the other `ssh`-es in fresh and runs `maknae`.

### 1. The `maknae` group

The package creates the group, and enroll adds you to it. Log out and back in (or `newgrp maknae`) so your shell carries it.

> Group membership is the **outer fence only** (`authorize_connection`, `maknae-kernel/src/authz.rs`)
> — a peer uid outside `maknae` is denied before a request is even read. Since #77 a
> in-group peer is then decided PER REQUEST by the PDP: with the shipped
> (bindings-absent) policy the ENROLLED principal's uid resolves `admin` and is served;
> every other in-group uid has no role and is denied everything, including `ping` —
> deny-by-default made operational. It is not a substitute for the per-request decision.

### 2. The daemon's issuer

With Maknae's own CA inside (the default), `maknaed` signs its own certificate with the host's internal issuer. It reads the certificate from `/etc/maknae/tls/maknae-internal-issuer.crt`, which it refuses unless the file and every directory above it are root's and writable by no one else. It reads the key from its unit's credential `maknae-internal-issuer-key` (`LoadCredentialEncrypted=maknae-internal-issuer-key:/etc/maknae/private/maknae-internal-issuer-key.cred` in `maknaed.service`), and on macOS from the System-keychain item that `/etc/maknae/private/maknaed-issuer-key.keychain` names, which opens only for the signed `maknaed`. It refuses to start without both, or when the key is not the certificate's. It reads nothing from Vault. First start made both (Chapter 1).

With Vault inside (`tls.internal.ca: vault`), it has its certificate signed by that Vault instead, with the login enroll placed ([Vault as the internal CA](#vault-as-the-internal-ca)), and checks it under the site's issuing CA before it serves anything. It does not start without that Vault.

Before either, it checks what it can on the host: that `/etc/maknae-external/external.yaml` holds the `tls` it runs, that the anchor copy `/etc/maknae/tls/maknae-int-ca.crt` is the internal side's issuing CA, and that the two sides' issuing CAs are not one. Each refusal names `sudo maknae first-start` or the key to fix ([configuration, 6.10](configuration.md#610-the-tls-section)).

### 3. The socket directories

`maknaed` binds a pathname UDS at `transport.socket_path` (`maknae-config/src/transport.rs`; `/run/maknae/maknaed.sock` on Linux, `/usr/local/var/run/maknae/maknaed.sock` on macOS). The **parent directory** must be the daemon's own and not group- or other-writable: `maknae-vault`'s `verify_parent_dir` (Chapter 2 §1) refuses to bind otherwise. On Linux the unit creates `/run/maknae`, `/run/maknae-agent` and `/run/maknae-issue` (`RuntimeDirectory=`, mode `0751`).

On a host mode `maknaed` also binds the agent socket, `transport.agent_socket_path`, and the agents' control socket, `control.sock` in the same directory, both group-owned by `maknae-agents`, which the package creates. It refuses to start when that group does not exist or when either socket cannot be bound.

### 4. Start `maknaed`

In terminal 1:

```bash
# Linux
sudo systemctl start maknaed
journalctl -u maknaed -f

# macOS
sudo launchctl enable system/io.maknae.maknaed
sudo launchctl bootstrap system /Library/LaunchDaemons/io.maknae.maknaed.plist
sudo tail -f /usr/local/var/log/maknae/maknaed.err
```

`maknaed` runs its full boot sequence in order (spec §6.1/§6): install + assert the
aws-lc-rs FIPS provider → boot Maknae's own config (`/etc/maknae/maknae.yaml`, which must
carry a `deployment` and a `proxy` section and no `vault` section) → open the fail-closed
JSONL audit sink (AU-5: an unopenable sink is a boot failure, not a silent no-op) → load
the internal issuer and sign the kernel's own leaf → bind the group-gated socket → serve.
Any failure at any of these steps exits non-zero with a `maknaed: refusing to start: ...`
line in the journal — there is no "start anyway, serve degraded" path. The issue socket is
the exception: when it cannot be bound, `maknaed` journals `maknaed: the issue socket <path>
is not bound: <error>; no component can be issued a leaf` and serves everything else
([When the issue socket is not bound](#when-the-issue-socket-is-not-bound)).

A quiescent, successfully-bound daemon prints nothing further; it responds to
`SIGTERM`/`SIGINT` with a graceful drain (finishes in-flight handlers, then exits).

### 5. `ssh` in and run the acceptance verbs

In terminal 2, a **fresh** session proves that the CLI connects from a cold start, with nothing carried over from a warm terminal. The CLI holds no certificate and needs no Vault login for these verbs. It reads `~/.maknae`, which enroll wrote (`MAKNAE_CONFIG_DIR` names another directory), and it verifies the daemon against the public copy of the internal issuer that first start wrote (Chapter 2 §2):

```bash
ssh <operator>@<host>
maknae ping
maknae whoami
```

Expected output:

```
$ maknae ping
pong

$ maknae whoami
uid=<your uid>
```

The `admin.*` subcommands are reachable from the same CLI —
`maknae status` (daemon version, protocol version, listener, deciding backend,
and any pending baseline change by class),
`maknae config-show` (the effective configuration, secrets rendered
`<value set>`), `maknae subject-list` (one row per subject `bindings.yaml`
names: its uid, a label and its state, from the snapshot the PDP decides from
now, as of the last applied reload), and `maknae baseline-show` and
`maknae baseline-accept` ([Change the configuration](#change-the-configuration)), and
`maknae contain` and `maknae release` ([Bind a user, contain a subject](#bind-a-user-contain-a-subject)),
and `maknae notice-acknowledge` ([Stop notices and containment incidents](#stop-notices-and-containment-incidents)).
The packaged `authz.yaml` grants the `admin` role `admin.status`,
`admin.subject.list`, `admin.baseline.show`, `admin.baseline.accept`, `admin.release`,
`admin.notice.list`, `admin.notice.acknowledge` and `admin.cert.revoke`;
`admin.config.show` and `admin.contain` ship **ungranted** and answer `not authorized` until a site
adds it to a `roles:` grant. A refusal of an ungranted term is the default
posture, not a fault to debug — check the grant before the daemon.

A verb that reads your own Vault space (a turn that sends your provider key, your forge logins, tasking an agent) needs a stored login; without one the CLI prints
``maknae: no Vault token is stored: run `maknae login` `` and exits non-zero. The verbs here need none.

Exit code `0` on both **when run as the enrolled principal**. A non-`maknae`-group
uid, an in-group-but-NOT-enrolled uid (per-request deny since #77 — the CLI prints
`maknae: daemon refused: Unauthorized: not authorized`), a daemon whose server certificate is expired or names the wrong plane,
or the daemon not running each produce a non-zero exit with a `maknae: <reason>` line
on stderr instead — the CLI never prints a placeholder or partial answer on failure (`bins/maknae/src/cli.rs`
`execute`'s single `Result<bool, String>` return: `Ok(true)` on a real verb response,
`Err` for everything else). A streamed `maknae read` is the one exception: it writes each
page to stdout as that page is released, so a failure on page N leaves pages 1 to N−1 on
stdout and a non-zero exit.

### 6. Read the audit trail

In terminal 1, at `audit.jsonl_path`, which enroll sets to `/var/log/maknae/audit.jsonl`:

```bash
sudo tail -f /var/log/maknae/audit.jsonl
```

Each `ping`/`whoami` call lands (at least) one line — audit-then-respond ordering
(`may_respond`, `maknae-kernel/src/handler.rs`) means the CLI's response was released
**only because** this record durably landed first:

**Reading `subject` and `role` (#275).** `subject.user` is the peer's OS
username, resolved from the peer uid; `subject.role` is the role the PDP
actually decided on. Two sentinels are deliberately distinct in the rendered
summary: `subject=unknown` means the record carried no username — every
fail-closed connection arm is like this, because resolving a name there would
put a blocking NSS lookup back on the async worker — while `role=none` means the
PDP resolved no role, or the record carries no decision at all (a connection is
not a decision). Do not read one as the other.

**Reading `rule` (#489).** A decision made by a rule in `authz.yaml` carries a
`rule` block: `{"key":"<key>","node":<n>,"section":"<path>#<section>"}`, for example
`{"key":"rule:permissions:allow:3","node":95,"section":"/etc/maknae/authz.yaml#permissions"}`
for the fourth `allow` entry of `permissions:`, or a `rule:roles.admin:allow:0` key in
section `/etc/maknae/authz.yaml#roles.admin` for a role grant. The `key` names the
entry by section, effect and position. `node` is the rule's node in the compiled
policy; node numbers shift on any recompile that adds a node, and two daemons running
the same `authz.yaml` over different store histories can number the same rule
differently. Identify a rule by `policy_sha384` and `key` together, never by `node`:
`policy_sha384` names the policy in force, and the boot `authz` record and each
`graph.reload` outcome carry it (see "What the trail shows" under the reload section).
A record of what a permitted action then did keeps the rule that permitted it,
whatever the result, because authorization is separate from effect: every egress
outcome (sent, send failed, send deadline expired, send outcome unknown, or a
refused reply), every mutation completion including an incomplete one, and the
corrective record that follows a permitted response which could not be delivered (an
`admin.subject.list` whose bindings could not be enumerated, a response over the
frame limit, or one that could not be encoded). A query on `rule.key` therefore finds
the outcome that says whether content may have left, not only the decision. A record
has no `rule` block when no rule in the file decided: a structural role decision
(such as liveness) or deny-by-default. Nor does a refusal made before the PDP decided:
a request that could not be read or decoded, a path or operand pre-gate, a refused
provider choice, an open decision breaker, an exhausted decision worker budget, a
decision task that failed, a decision timeout, or a mutation that could not be
prepared. Nor does a deny written in place of a permit that was never
acted on: an unhonorable obligation, a mutation whose object label could not be
resolved, a `session.prompt` refused because the egress backend was not ready, and
two defence-in-depth denies that no request should reach (a mutation dispatch
without prepared evidence, and a `session.prompt` without an admitted provider
choice). Connection, boot, reload and shutdown records carry no decision and no
`rule`. An `fs.mkdir` with `parents` decides every directory it creates from one
policy, and its record cites the rule for the last directory decided: on a permit,
the requested directory; on a deny, the one refused.

**A `tool.invoke` record (#771).** A permit names its `Tool(...)` grant in `rule` and the rule that permitted the workspace mount in `mount_rule`, which no other record carries. Its `object` is the invocation id (32 lowercase hex), the id the signed launch carries and its `launch.outcome` record carries. Every `tool.invoke` record carries the call's `conversation` when it names one, and its `entry` and `program` unless the call could not be parsed. A refusal's `reason` is the precise cause (for example `tool.invoke: no deadline`); the caller is answered `not authorized` whatever it is. Its `posture` is `unavailable` when the kernel could not decide or seal the call (a decision past its bound, a busy worker pool or home lookup, a full proxy identity map, or a clock, random or signing failure; for `tool.invoke: the proxy identity map is full`, raise `proxy.max_identities` or `proxy.max_identities_per_subject` in `maknae.yaml`, then accept and restart), and `unauthorized` otherwise.

**A `launch.outcome` record (#874).** Each launch `maknaed` orders from a runner or an agent's helper ends in one `launch.outcome` record after its `tool.invoke` permit, `result` and `posture` `recorded`, `reason` `launch.outcome: <kind>`, `object` the invocation id, with the signed launch's `entry`, `program` and `conversation`. Its `launch` block names the member in `peer`, the launch's uid in `launch_uid` and the kind in `cause`: `not-started` (with the member's `code`, its scrubbed cause in `text`, and in `step` the step it did not start at, or `maknaed`'s stop when that is what it answered), `exit` (the exit code in `code`; `step` names `maknaed`'s stop when the launch ended by itself as one landed), `stopped` (the member says it stopped the launch; `step` names why: `task-closed`, `control-stop-<kind>`, `deadline`, `front-end-gone`, `order-failed` or `runner-gone` when `maknaed` asked for it, `member` when the member stopped it first), `unanswered` (the member did not answer `maknaed`'s stop within 30 seconds; `step` names the stop), `runner-gone` (the member's connections ended with no exit) or `kernel-stopping` (`maknaed` stopped and left the launch running; the front end can collect its output after the restart). The block carries `cut: true` when the member cut the launch's output. The permit is appended before the order, so a launch whose permit could not be recorded was never ordered, and a reattach's before `maknaed` attaches to the launch. A person's rootless launch has no `launch.outcome` record: its front end reports the result with the conversation's next `session.prompt`, and for a launch that did not start the person's helper journals the cause and returns the code to its caller.

**macOS: a `DEGRADED` mirror line means "read the JSONL" (#275/#273).** The
unified log delivers one line and drops anything past 1015 bytes. With identity
on the record every `session.prompt` send outcome and refusal exceeds that at the
widest bounds (a contained subject's deny is the exception), so **on macOS those
records mirror as a degraded marker as a matter of course, not as an exception**.
Every `session.task` record of the verbs the width tests build (submit, add,
status, list, stop, drop and collect, and an agent's claim and report; not
`agents`) degrades at the widest bounds too; the widest, a submission's `task gone before the answer` with 8 maximal bindings and their reach,
is about 3.5 KB from a person and 4.4 KB from an agent (estimated for a 64-byte host
and a 255-byte trust domain; the host and trust-domain lengths move it). The marker carries `MAKNAE_SESSION`,
`MAKNAE_SEQ` and `MAKNAE_PRIMARY`; use the session and seq to find the complete
record in the append-only JSONL, which has no size cap on either platform. `MAKNAE_PRIMARY=ok`
means the record is durable in the JSONL. `write-unconfirmed` means the write
may have landed, so check the JSONL (the marker's hint is `primary-unconfirmed`).
`refused-breaker-open` and `refused-at-capacity` mean the primary never attempted
the write, so nothing was written and there is nothing to go read. `write-failed`
means the write or its durability sync failed: the record, or partial bytes of it,
may be present in the JSONL but is not confirmed durable (the marker's hint is
`primary-write-failed`). Each of these is an AU-5 condition, and the
count of degraded emissions is the signal your enclave should alert on.

```json
{"action":"liveness.ping","au3_1":{},"event":"request","integrity":{"prev_hash":null,"sig":null},"outcome":{"posture":"authorized","reason":"authorized","result":"permit"},"seq":2,"session_id":...,"source":{"gid":null,"pid":null,"plane_uri_san":null,"uid":<your uid>},"subject":{"plane_uri_san":null,"role":"user","user":"<your login>"},"ts":"...","where":{"component":"kernel","host":"maknaed","socket":"/run/maknae/maknaed.sock"}}
```

A **deny** record (a non-enrolled in-group uid running any verb, or a read of a
path in `sensitive.yaml`) looks like this. The REASON lives only here. A request for
a listed path is answered `Protected`, and the list and entry reach the client, which
shows them to you and never to the model; any other refusal is the generic
`not authorized`:

```json
{"action":"fs.read","au3_1":{},"event":"request","object":"/home/<user>/.ssh/id_rsa","outcome":{"posture":"unauthorized","reason":"sensitive: host ~/.ssh/**","result":"deny"},...}
```

(seq 1 is the connection-admission record emitted by `handle` on cert-verified
accept; seq 2+ are the per-request records above. Exact key order is
canonical-sorted — `maknae-audit-append/src/record.rs` — not declaration order.)

### 7. Grants, destinations and subjects (`authz.yaml`)

Three additive keys govern what a role, and with `subjects:` an individual account, may DO beyond the built-in rules. The packaged
`authz.yaml` grants `admin` eight administrative terms, and both `admin` and `user` the five conversation terms, `session.task`, `tool.catalog`, `board.post`, `board.read`, `board.manage` and `tool.invoke`; it allowlists nothing: no prompt is permitted
until you write a `destinations:` entry.

```yaml
roles:                       # #162: per-role action grants; deny beats allow inside a role
  admin:
    allow: ["admin.status", "admin.subject.list", "admin.baseline.show", "admin.baseline.accept", "admin.release", "session.prompt", "session.new", "session.close", "session.list", "session.delete", "session.task", "tool.catalog", "board.post", "board.read", "board.manage", "tool.invoke", "admin.notice.list", "admin.notice.acknowledge", "admin.cert.revoke"]   # as packaged
  user:
    allow: ["session.prompt", "session.new", "session.close", "session.list", "session.delete", "session.task", "tool.catalog", "board.post", "board.read", "board.manage", "tool.invoke"]   # as packaged
destinations:                # #172: per-role egress allowlist for session.prompt
  user:
    allow: ["provider:openai"]   # provider:<name>, an authorized provider's name (configuration §6.1)
```

- **Which terms a role may hold.** `admin`: `admin.status`, `admin.config.show`,
  `admin.subject.list`, `admin.baseline.show`, `admin.baseline.accept`,
  `admin.contain`, `admin.release`, `admin.notice.list`, `admin.notice.acknowledge`, `admin.cert.revoke`, `session.prompt`, `session.new`, `session.close`,
  `session.list`, `session.delete`, `session.task`, `tool.catalog`, `board.post`, `board.read`, `board.manage` and `tool.invoke`. `user`: the six `session.*` terms, `tool.catalog`, `board.post`, `board.read`, `board.manage` and `tool.invoke` — writing an `admin.*` term under `user` refuses at boot, naming both the role and
  the term. `guest` and `adversary` are structural and take no grants; a `roles:` or
  `destinations:` key naming them refuses at boot too.
- **`destinations:` grammar.** Allow-only (a `deny:` key refuses at load, so it cannot be
  silently ignored); each entry is `provider:<name>` with `<name>` at most 32 bytes and
  matching the `name` of an entry in the authorized `providers` list. URL patterns are a later grammar and are
  refused now. An absent or empty allowlist refuses every prompt: the second condition of
  `session.prompt` is the destination, and it never defaults open.
- **Action patterns.** Wherever policy names actions, an entry is an exact term
  (`fs.read`, `session.prompt`) or a family wildcard `<family>.*` (`fs.*`, `admin.*`):
  lowercase `[a-z0-9_]` segments separated by `.`, with `*` only as the whole last
  segment. Anything else (`*`, `fs*`, `fs.*.x`, `FS.*`) refuses at load. Role `allow` and
  `deny` lists take the same syntax.
- **`subjects:` (#608).** Maps an account name to up to three optional keys:
  `permissions: {allow, deny}` (the `permissions:` path grammar), `actions: {allow, deny}`
  (action patterns) and `models: {allow}` (`<provider>/<model>`, split on the first `/`).
  Unknown keys at any level refuse. When a subject has `permissions`, its `allow`
  replaces the site `allow` for that subject; the site `deny` always applies as a floor
  and the subject's own `deny` adds to it. Absent, the site set applies. An entry for an
  account that does not resolve is inert, as for `bindings.yaml`; a `models:` entry that
  names an unlisted provider or model is inert too. An `actions:` list limits
  `net.connect` too, the action decided for each connection opened through
  `maknae-proxy`: a subject or agent whose tools are routed through the proxy must list
  `net.connect` (or `net.*`) beside `tool.invoke`, and one that uses the web tools beside
  `web.fetch` or `web.search`, or each connection is refused at stage `policy`.
- **Deny beats allow, whatever the specificity.** Patterns expand at load, then a deny
  removes its terms from the allow list; there is no most-specific-wins rule. Two worked
  examples: `allow: [admin.*]` with `deny: [admin.contain]` is every admin action but
  `contain`; `deny: [admin.*]` with `allow: [admin.status]` is no admin action. The same
  holds in `roles:` lists and in a subject's `actions:` (`allow: [fs.*]`, `deny: [fs.delete]`
  reads "everything in fs except delete"). A wildcard also covers members a later release
  adds to its family; list exact terms to avoid that growth. `kernel`, `liveness` and
  `admin.whoami` cannot be named or limited.
- **`fs.stat` and `fs.list` follow `fs.read`.** They are decided by the `Read` grant and
  limited by an `actions:` list's `fs.read` entry; a `subjects:` or agent `policy.yaml`
  list that names either refuses at load (``authz: `fs.stat` is decided as `fs.read` (#161
  M15) and no list may name it; name `fs.read` ``).
- **Separation of duties (recommended).** Bind the loop's account to `user`. An
  admin-bound loop also holds the disclosure verbs, and a loop that has been injected can
  quote `admin.config.show` into its next prompt; a `user`-bound loop cannot ask. The
  single-account HomeLab shape collapses both roles into one person, and the trail still
  names every destination, every intent and every outcome.
- **What a prompt carries.** Text-only content blocks (any other kind is refused before
  the decision, `BadRequest` on the wire) and a conversation id of exactly 32 lowercase
  hex characters, minted by the kernel at `session.new`. The trail records the text's length and a 32-hex digest, never the text.
- **Egress deputy and a Vault outage (#240b, #874).** The deputy's control-plane leaf comes from `maknaed`, not Vault, so it starts during an outage. It logs in to Vault only when `minting.yaml` configures a GitHub App ([Mint GitHub App tokens](#mint-github-app-tokens)). Per turn it reaches Vault to look up and unwrap the user's wrapping token. During an outage the user's own CLI cannot make its wrapped read of the key, so the turn fails before it reaches the kernel. If Vault becomes unreachable after the CLI's read, the deputy's lookup or unwrap fails, it answers refused-before-send, and `maknaed` records the turn's outcome `egress.status:"Failed"`; the deputy's journal shows `OpenFailed(Vault)`. Nothing has to be restarted when Vault returns.
- **A permitted prompt, and where it goes (#240).** With providers authorized, a
  permitted `session.prompt` is handed to the egress deputy over `egress.socket_path`
  (§6.2 of the configuration reference) under `egress.deadline_ms`; the trail carries the
  intent before the send and the outcome after it. With no providers authorized, the
  kernel refuses the prompt at admission, reason
  `no model access: no providers are authorized on this host`. Before the deputy's
  socket exists, the prompt is refused with posture `unavailable` and reason
  `egress backend not ready`. Either way the wire says `Unauthorized` like every
  refusal — build state is never disclosed there. **The deputy's socket unit is
  preset-disabled and nothing enables it for you:** `sudo systemctl enable --now
  maknae-egress.socket`, or every permitted prompt is refused as not ready (enroll's
  closing hint says so). The deputy keeps no key cache: each turn's key is read fresh
  under the user's own login, so rotating a key in Vault needs no restart.
- **Boot refuses when providers are authorized but the deputy cannot be found.**
  `maknaed: refusing to start: providers are authorized but the egress deputy's account
  '_maknae-egress' does not exist on this host` — the package creates the account; on a
  source-built host create it (`packaging/common/maknae.sysusers`) before authorizing a
  provider.
- **When an edit applies.** `maknaed` decides from a snapshot of `authz.yaml` compiled at
  start; an edit applies at the next [reload](#reload-the-policy) or restart.

Two worked `subjects:` entries. `actions` and `models` only narrow what the account's role
holds, and neither entry grants an action its role lacks. `permissions.allow` replaces the
site `allow` for that account, so it may reach paths the site `allow` does not cover; the
site `deny` list still applies, and so do the account's own uid and gid. A HomeLab entry,
written with family wildcards:

```yaml
subjects:
  notes-agent:                   # an account bound to user in bindings.yaml
    permissions:
      allow:
        - "Read(~/notes/**)"
        - "Write(~/notes/**)"
    actions:
      allow:
        - "fs.*"
        - "session.*"
      deny:
        - "fs.delete"
    models:
      allow:
        - "local/llama"
```

`notes-agent` reads and writes `~/notes` only, may create directories there but never
delete, and prompts only `local/llama`, and only if its role is granted `session.prompt`
and `provider:local` is in its role's `destinations:`. The site `deny` list still applies
under its own `allow`, so `~/.ssh` and the other credential paths stay out of reach. `fs.*` and
`session.*` also cover any action a later release adds to those families.

An enterprise entry, written with exact terms so a new release adds nothing:

```yaml
subjects:
  build-svc:
    permissions:
      allow:
        - "Read(~/src/**)"
      deny:
        - "Read(~/src/secrets/**)"
    actions:
      allow:
        - "fs.read"
        - "session.prompt"
        - "session.new"
    models:
      allow:
        - "openai/gpt-5.6"
```

`build-svc` reads `~/src` except `~/src/secrets`, writes nothing, and prompts only
`openai/gpt-5.6`, and only if its role is granted `session.prompt` and `provider:openai`
is in its role's `destinations:`. An `actions:` entry is a complete list: an action in a
limited family that its `allow` does not name is refused, so an entry with only `deny`
refuses every limited action.

An enrolled Agent Daemon's limits never go here: they live in its own
`/etc/maknae/agents/<id>/policy.yaml`, in the same grammar, and a `subjects:` entry naming an
enrolled agent's account refuses the reload ([Enroll an Agent Daemon](#enroll-an-agent-daemon)).

### What it proves

- **Server-authenticated TLS** — the daemon's `spiffe://<deployment_id>/plane/kernel`
  leaf, signed by the host's internal issuer, completed a real TLS 1.3 handshake and the CLI
  verified its URI-SAN; the daemon requested no client certificate (Chapter 2 §2). The record's `plane_uri_san` is `null`
  because the client channel is certless; its `where.socket` names the client socket.
- **Peer-creds** — the daemon captured your real connecting uid off the kernel
  (`SO_PEERCRED`/`LOCAL_PEERCRED`) and it is exactly what `maknae whoami` echoes back —
  proof the kernel-verified fact, not a client-asserted one, is what's in the response.
- **Group ADMISSION** — you are in `maknae` (step 1); `authorize_connection` permits the
  connection on `(channel_authenticated=true, admitted=true)`, where `admitted` is the
  client class's admission rule: `maknae`-group membership and the account's state
  ([Session checks](#session-checks)). The daemon re-reads the
  group at every connect and every request, so removing yourself from it refuses the
  next command without a new login: a `connect` record with `deny` and reason
  `not-member`, no response, non-zero CLI exit. Admission is the TRANSPORT half.
- **Per-request AUTHORIZATION (#77)** — the DECISION half: every admitted request is
  decided by the PDP — the `Composition` of `maknae-authz-basic` and the
  classification-ceiling operand, behind the `maknae-security` seam (#148/#154) —
  from a snapshot of `authz.yaml` compiled at start and at each reload (#489).
  `maknae read ~/some-file` returns bytes under `Read(~/**)`
  (the kernel decides; the CLI reads under your credentials);
  `maknae read ~/.ssh/id_rsa` is refused by the shipped `sensitive.yaml` — the CLI
  says the path is protected by `/etc/maknae/sensitive.yaml (~/.ssh/**)`, and the trail
  records `sensitive: host ~/.ssh/**` and the object. A policy edit — re-roling or
  removing an identity, or adding a new username — applies at the next
  [reload](#reload-the-policy) or restart, never on the next request. A reload resolves
  every username on the host the way a start does, and refuses (keeping the running
  policy) when one has no account; no lookup happens per request (#85 §3).
- **AU-3 audit lines** — every connection and every request produces a durable,
  canonically-ordered JSONL record (§6 above) BEFORE the daemon released a response —
  the fail-closed audit-then-respond ordering is not just a code comment, it's
  observable: kill the daemon's write access to `audit.jsonl_path` mid-run and the next
  `maknae ping` fails within about 5 s with either `frame truncated` (the daemon
  closed the connection without replying) or `no response from daemon within {N}ms; it
  may be slow admitting the connection or re-checking the session (the session-fact
  lookups at connect and at the request, or the admission audit)`. The daemon
  never returns a `pong` without a durable admission record.

### A note on what this chapter validates that automated tests don't

`transport.handshake_timeout_ms` (default 5000ms, spec/`maknae-config/src/transport.rs`)
bounds how long `PlaneListener::accept` will wait for a peer to complete the TLS
handshake before giving up and auditing a `HandshakeTimeout` rejection
(`RejectReason::HandshakeTimeout`, `maknae-kernel/src/run.rs`'s `reject_reason_str`). This
is enforced by a real wall-clock timeout racing a real network handshake — there is no
unit or integration test that fakes time here (Stage 3a scope), so the only proof it
actually fires is live: open a raw TCP-adjacent connection to the socket (e.g.
`nc -U /run/maknae/maknaed.sock` and then just sit there without speaking TLS) and
confirm the daemon closes it and emits a `handshake timeout` / `deny` audit record within
`handshake_timeout_ms` rather than holding the connection (and its semaphore permit)
open indefinitely.

### Teardown

Stop `maknaed` for a graceful drain (`sudo systemctl stop maknaed`; on macOS, `sudo launchctl bootout system/io.maknae.maknaed`); the
socket file and the memory-only kernel leaf are gone when it exits. The CLI holds nothing
between invocations: each `maknae` run connects, asks and exits.

---

## Chapter 4 — It acts (packaged agent conversation, #242)

Prove Maknae works as an agent on a **packaged** Linux install. An operator enrolls and authorizes an OpenAI-compatible provider; the operator, as a user, stores their own API key in Vault under their own login, and holds a short conversation in which the model reads one file and writes another through the kernel. Every leg is decided and audited: the prompt goes out through the egress deputy (`maknae-egress`), and the read and the write are decided by `maknaed`. The audit lines you quote at the end are the evidence.

**Model.** Runs on the maintainer's key use `model: gpt-5.6-luna` (ruling 2026-09-13, recorded on #242). If you test on your own key, the model is your choice.

### Prerequisites

The host meets [Requirements](requirements.md): its operating system, the TPM2 that enroll seals to, SELinux enforcing, `jq` and `semanage` (`sudo dnf install -y jq policycoreutils-python-utils`), and Vault holding Maknae's objects ([External services](requirements.md#external-services)). This chapter is written for RHEL or Rocky 10; on RHEL 9, enroll is expected to work but has not been run live there, nor has enroll → serve. It also needs:

- **You are a Vault user with a password set** ([first-provider step 1](first-provider.md#1-create-the-user-in-vault)): the operator who enrolls is also the user who holds the conversation.
- **The Vault CA** as a PEM file on the host, and, only when the Egress Daemon will mint GitHub App tokens, **an operator Vault token carrying the `maknae-enroll` policy** ([External services](requirements.md#external-services)).
- **`deploy/vault-pki` applied** before `sudo maknae enroll` (`deploy/vault-pki/README.md`): the userpass mount, the KV mount and your Vault user. The module requires `egress_bind_cidrs`: give it this host's address, from which alone the Egress Daemon's minting login works when it mints GitHub App tokens ([Mint GitHub App tokens](#mint-github-app-tokens)). Vault issues no certificate unless `tls.internal.ca` is `vault` ([Vault as the internal CA](#vault-as-the-internal-ca)): by default first start makes the host's own certificate authority (Chapter 1).
- **The RPM, built on the target OS** (`packaging/rpm/README.md`), so its SELinux module is compiled against that host's policy.
- **#365 PR 1 landed** (writes are subject-side attempts, and the SELinux policy lets `maknaed` receive no-access home descriptors). Before it, the shipped SELinux policy refuses every write on an enforcing host (`denied { ioctl }` for `maknaed_t` on `user_home_t` `dir`), and the trail records `fs.write` `deny`, reason `mutation descriptor missing`.
- **#365 PR 2 landed** (reads are subject-side attempts).
- **A provider API key**, which you will put into Vault in step 6. It never goes in a file on this host.

### 1. Install

```bash
sudo dnf install ./maknae-<ver>-1.el10.x86_64.rpm
id _maknae; id _maknae-egress; getenforce
```

A locally built package is unsigned. On a host that enforces GPG checks for local packages, either sign it (`packaging/sign.sh`) or pass `--nogpgcheck` for that one transaction.

### 2. The Vault port (SELinux)

Nothing to run. Under SELinux, the Egress Daemon and each Agent Daemon may connect to Vault only on a port labeled `maknae_vault_port_t`: the Egress Daemon to unwrap the user's key on each turn and for its minting login, each Agent Daemon for its own login, and `maknaed` for its login when `tls.internal.ca` is `vault`. A `maknaed` whose internal CA is not Vault, or that enroll has not given a login, holds no SecretID and opens no connection. The runners and the launch helpers do not connect to Vault. The proxy holds no Vault login, and its domain may connect to every port. `maknae enroll` labels the port of `--vault-url`, and that of `tls.internal.vault.url` when Vault is the internal CA, before it contacts Vault, and refuses, with nothing written, if it cannot. Vault cannot listen on `443` (`http_port_t`). A changed port leaves the old label; `sudo /usr/libexec/maknae/maknae-selinux-ports.sh remove <port>` removes it.

### 3. Enroll

First start must have run (Chapter 1): enroll refuses a host without the public internal issuer, with ``<path> does not exist: first start has not made this host's certificate authority; run `sudo maknae first-start`, then enroll again``. On a host booted since the install, the first-start unit has already run it; otherwise start the unit.

```bash
sudo systemctl start maknae-first-start
sudo maknae enroll \
  --deployment-id <id> \
  --vault-url https://<vault-host>:8200 \
  --vault-ca /path/to/vault-ca.pem
```

- **`--vault-url`** must be `https://` and carry an explicit port.
- **`--vault-ca`** is the Vault server's TLS trust anchor, one PEM file. It must hold every certificate needed to anchor Vault's server certificate, and each certificate in it is a trust anchor: if Vault serves only its leaf, include the issuing intermediate as well as the root. A file with no certificate is refused before anything is written.
- **`--deployment-id`** is the trust domain of every certificate on this host: 1 to 255 bytes of `[a-z0-9._-]`, at least one of them in `[a-z0-9]`.
- **No Vault token, unless a login is placed or taken back.** Enroll asks for an operator token only when `/etc/maknae/egress/minting.yaml` configures a GitHub App ([Mint GitHub App tokens](#mint-github-app-tokens)), when `tls.internal.ca` is `vault` ([Vault as the internal CA](#vault-as-the-internal-ca)), or to take back a login an earlier enroll placed once neither holds. Then you are prompted for it; `--token-file <path>` reads it from a file instead. `VAULT_TOKEN` is scrubbed from the environment and ignored.
- **Run it through `sudo`.** Bare root is refused, because enroll takes the operator's identity from `SUDO_UID`/`SUDO_USER`.
- **Run it from an unconfined session.** On SELinux, `sudo su -l <operator>` from an account mapped to `staff_u` lands in `sysadm_r:sysadm_t`, which is denied `/dev/tpmrm0`, and enroll's seal check fails with `no hardware root of trust available`. Run enroll from a session whose `id -Z` shows `unconfined_u`, such as a direct login as an operator on the default `unconfined_u` mapping. An operator mapped to a confined SELinux user is not supported for enrollment.
- **The Vault layout flags.** `--userpass-mount`, `--kv-mount` and `--user-prefix` must equal your Vault's userpass mount, KV mount and user prefix (with `deploy/vault-pki`: `userpass_mount`, `kv_mount_path` and `user_prefix`) (step 4). A flag you give wins. Without it enroll keeps what the file already holds (`vault.auth` in your `~/.maknae/maknae.yaml`, `vault.kv_mount` and `vault.user_prefix` in `/etc/maknae/egress-bounds.yaml`), and where the file has none it uses the default: `maknae-userpass`, `maknae-kv` and `maknae/users`.
- **What enroll does:**
  - Labels the Vault port (step 2) and checks that Vault answers on it.
  - Writes `/etc/maknae/maknae.yaml` and keeps every setting already in it. It sets `core.deployment_id` from `--deployment-id` and the whole `principal` section. It fills only a missing `audit.jsonl_path`, `deployment.mode` (`linux-host`; on macOS it always sets `macos-host`, and removes `deployment.account_source: userdb`, which only Linux has), `deployment.account_source` when the mode is `linux-host`, the three `proxy` keys and, on macOS, `egress.socket_path` and, unless a `config.d/` member supplies the `transport` section, `transport.socket_path`. A section with nothing under it, such as `proxy:` with every key commented out, is an empty section. Everything else stays as you set it, `core.handling` (the classification policy and ceiling) and `tls` among them. The file has no `vault` section.
  - Writes `/etc/maknae/egress-bounds.yaml` (step 4): it sets `vault.url` from `--vault-url` and `deployment_id` from `--deployment-id`, takes `vault.kv_mount` and `vault.user_prefix` as above, and keeps `call_timeout_ms` and `vault.agent_prefix`. It writes the proxy's `/etc/maknae/proxy/plane.yaml` (its trust domain), and the Vault CA as `/etc/maknae/tls/vault-ca.crt` and `/etc/maknae/egress/vault-ca.crt`.
  - Creates the kernel graph key when none is in place, sealed to the TPM2 at `/etc/maknae/private/maknaed-graph-key.cred` (on macOS, the System-keychain item `io.maknae.maknaed.graph`). It never rotates an existing one, because a new key cannot read the existing store ([the kernel graph store refuses to start](#the-kernel-graph-store-refuses-to-start)).
  - Keeps the Egress Daemon's sealing key, which first start made. With `--rotate-seal-key` it replaces the pair and prints `` Generated the Egress Daemon's sealing key and published its public key at {path}. An Egress Daemon that is already running still holds the previous key: restart it with `sudo {restart}` ``, with `{restart}` = `systemctl try-restart maknae-egress.service`.
  - Writes your CLI configuration, `~/.maknae/maknae.yaml`, and `~/.maknae/tls/vault-ca.crt`. In `maknae.yaml` it sets `core.deployment_id`, `vault.url`, `vault.kv_mount` and `vault.user_prefix` as the host has them, and `transport.socket_path` when the `transport` section `maknaed` reads has one (a `config.d/` member's, when one supplies it, otherwise `maknae.yaml`'s); it fills `vault.auth` when it is missing or `--userpass-mount` is given, and keeps everything else. It writes no token and no certificate: you log in yourself (step 9), and the CLI reads the host's public issuer.
  - Adds you to the `maknae` group.
  - Writes `/etc/maknae/bindings.yaml` with you under `admin` (`bindings: { admin: [<you>] }`), so the host has explicit bindings and `maknae contain` works. A re-enroll adds you to `admin` only if you are not already there and never removes an entry; when it changes the file it rewrites it in canonical form, which drops root's comments and puts one header line first, `# written by sudo maknae enroll: <you> holds admin` (an unchanged file is left alone). It prints `Wrote <you> to bindings.yaml as admin`, or `<you> already holds admin in bindings.yaml; bindings.yaml was not changed`, and the reload command to run if `maknaed` is running.
  - Where `minting.yaml` configures a GitHub App (Linux only), places the Egress Daemon's minting login. Where it no longer does, removes that login and destroys its SecretIDs in Vault. Neither happens on a host that never minted.
  - Where `tls.internal.ca` is `vault`, places `maknaed`'s Vault login ([Vault as the internal CA](#vault-as-the-internal-ca)). Where it no longer is, takes that login back. Enroll reads `tls` from `maknae.yaml` and `config.d/` and never writes it.
  - **Refuses before it changes anything**, so a refused enroll changes nothing, when:
    - first start has not run.
    - `/etc/maknae/maknae.yaml`, `/etc/maknae/egress-bounds.yaml` or your `~/.maknae/maknae.yaml` does not parse, or a section enroll writes into is not a mapping. It names the file, and the section.
    - `/etc/maknae/maknae.yaml` or `/etc/maknae/egress-bounds.yaml` is not a regular file owned by root that neither group nor others can write, or is larger than 1 MiB. Your `~/.maknae/maknae.yaml` is held to what the CLI itself accepts: a regular file that others cannot read or write.
    - a value in one of the three files would not read back as written, for example a quoted string such as `"0o17"` that the rewritten file would read as a number. It names the file.
    - `/etc/maknae/config.d/`, or a member of it, is one `maknaed` would refuse: not owned by root, or writable by group or others. Two members that supply the `transport` or `deployment` section, or a member that is unreadable or not a mapping, are refused too.
    - your `~/.maknae` (or `--cli-dir`), or its `tls` directory, exists and is not a directory you own. A symlink to one, and a relative `--cli-dir`, are accepted.
    - `egress-bounds.yaml`, with enroll's values in it, would be refused by the daemons that read it. It names the file and the key.
    - `maknaed` enforces explicit bindings but `bindings.yaml` is missing or has no `bindings:` key: run `sudo maknae policy sync` at a terminal first, then enroll again. Without that, writing `admin: [<you>]` would read as root deleting every other entry. With no mirror present (a failed render removed it), enroll cannot see the lost file.
    - your uid already holds another role in `bindings.yaml` (it names the role), or is contained, in the file or live and not yet synced. Enroll matches by uid, not by name, and never replaces a role or lifts a containment. Fix `bindings.yaml` as root and enroll again.
    - an account named in the bindings cannot be looked up (an error other than "no such user").
    - `maknaed` reads its configuration from a directory other than `/etc/maknae`.
    - a minting login is recorded for another Vault than `--vault-url` names, or on another AppRole mount than `minting.yaml` names ([Mint GitHub App tokens](#mint-github-app-tokens)).
    - the `tls` section `maknaed` would read is one it would refuse, or, with Vault as the internal CA, the role `maknaed`'s RoleID is not `tls.internal.vault.auth.role_id`, `maknaed`'s login is recorded in another Vault or on another AppRole mount, `tls.internal.vault.ca_file` cannot be read or is not root's, with every directory above it, and writable by no one else, or that Vault needs its own token and enroll is not at a terminal ([Vault as the internal CA](#vault-as-the-internal-ca)).
- **A re-enroll keeps your settings, but not your comments.** Enroll writes each of the three files again from what it read, so a YAML comment in them is lost. It reads each file again just before it writes it, so an edit made while enroll waits for a token is kept, and it replaces each file whole, by renaming a complete new file over it, so an interrupted enroll leaves the old file as it was. It merges into `/etc/maknae/maknae.yaml` alone and does not touch `config.d/`; it reads `config.d/` only for the `transport`, `deployment` and `tls` sections, held to what `maknaed` requires of it.
- **A host enrolled before #365 should re-enroll** to remove the `_maknae` ACL entry from your home and enroll's AppArmor include. The daemon needs neither; enroll keeps an include file it did not write. Afterwards `ls -ld ~` may still show `+`: an empty `mask::---` entry remains and grants nothing. Enroll touches only the home it is enrolling; on a home enrolled earlier by another operator, run `sudo setfacl -x u:_maknae <that home>`.

It closes with `` Log out and back in (or run `newgrp maknae`), then run `maknae login` before using the CLI ``. Log out and back in (or `newgrp maknae`) so your shell carries the group; you log in to Vault in step 9.

### Vault as the internal CA

When `tls.internal.ca` is `vault` ([configuration, 6.10](configuration.md#610-the-tls-section)), `maknaed` logs in to the Vault at `tls.internal.vault.url` with the AppRole role `maknaed` (`deploy/vault-ca`) and has its leaf signed there. Enroll gives it that login:

- On a host with Maknae's SELinux policy it labels the port of `tls.internal.vault.url` (step 2). Port 443, which a URL with no port is, is `http_port_t` and cannot be labeled, so there enroll refuses it, naming `tls.internal.vault.url`, before it asks for a token or changes anything. Then it reads the role's RoleID and refuses, with no file written and no SecretID minted, unless it is `tls.internal.vault.auth.role_id`.
- It mints a SecretID on the role, seals it to the TPM2 and replaces `/etc/maknae/private/maknaed-secret-id.cred` (`root:root 0400`) whole; on macOS it adds a System-keychain item of `io.maknae.maknaed`, trusted to `maknaed` alone, beside the one in use, points `/etc/maknae/private/maknaed-secret-id.keychain` at it, and only then deletes the old item. It records its accessor and the Vault that holds it in `/etc/maknae/private/maknaed-enroll-state.yaml`. Nothing else on the host can use the SecretID.
- On Linux it writes `/etc/systemd/system/maknaed.service.d/50-vault-ca.conf`, which loads the credential and starts `maknaed` after `network-online.target`, and restarts `maknaed` if it runs. On macOS restart it yourself: `sudo launchctl kickstart -k system/io.maknae.maknaed`.
- It then destroys every earlier SecretID of the role, so a SecretID is replaced at each enroll, never renewed. On macOS nothing restarts `maknaed`, so the earlier SecretIDs stay valid, and recorded, until the next enroll, and enroll says how many.
- **One host per `maknaed` login.** Because enroll destroys every SecretID of the role `maknaed` on the mount `tls.internal.vault.auth.mount` names, two hosts that share a mount destroy each other's login at each enroll, and the other host's next login to Vault fails. Give each host its own AppRole mount, with its own role `maknaed` bound to that host's addresses, as each minting host has its own egress AppRole ([Mint GitHub App tokens](#mint-github-app-tokens)) and each agent id is enrolled on one host. `deploy/vault-ca` makes the login of one host; its README says what a second host needs.

**Which token it asks for.** Enroll trusts the CA Vault with `tls.internal.vault.ca_file`, held to the owner rule `maknaed` holds it to, and with the bytes it read; when that is `/etc/maknae/tls/vault-ca.crt`, the copy enroll writes, it uses `--vault-ca`. The CA Vault is `--vault-url`'s Vault when the two URLs are the same (a trailing `/` aside) and `tls.internal.vault` names no namespace: then one token, from the prompt or `--token-file`, serves both. Otherwise enroll asks at the terminal for a token for the Vault at that URL and namespace, and never sends it `--token-file`; the first prompt then names `--vault-url`'s Vault. With no terminal a placement is refused before anything changes, naming that Vault. A URL with no port is the same as one naming 443. The token needs `deploy/vault-ca`'s `maknae-enroll-ca` policy.

**Taking it back.** When `tls.internal.ca` is no longer `vault`, enroll removes the drop-in and the credential (on macOS the keychain item, then its pointer), restarts `maknaed` if it runs, destroys every SecretID of the role in the Vault the record names, with a token for that Vault, and removes the record last. The drop-in and the credential go before Vault is reached, so `maknaed` starts without the login whatever happens next. When enroll cannot reach that Vault (its CA file is gone, does not parse, or is not root's with every directory above it and writable by no one else, it needs a token that enroll has no terminal to ask for, or the answer to the prompt is empty), it still removes the login from the host and finishes the rest of the enrollment, the Egress Daemon's minting step included, then fails naming the record, whose SecretIDs stay valid in that Vault. On macOS it still prints the restart line, because a running `maknaed` holds the login until it restarts. Enroll again at a terminal to finish, or, if that Vault is gone, destroy each SecretID the record lists by its accessor and remove the record:

```bash
sudo cat /etc/maknae/private/maknaed-enroll-state.yaml
vault write auth/<mount>/role/maknaed/secret-id-accessor/destroy secret_id_accessor=<accessor>
sudo rm /etc/maknae/private/maknaed-enroll-state.yaml
```

To move the login to another Vault or AppRole mount, take it back first: set `tls.internal.ca` to `maknae` and enroll, then set it to `vault` and enroll again. Enroll refuses a placement whose record names another Vault or mount, naming the record and the same way out.

**When Vault is away at start.** `maknaed` logs in once at each start and waits at most 30 seconds for Vault to answer, then has its own certificate signed and waits at most 30 seconds more for that. When the login fails it does not start, and journals:

```
maknaed: refusing to start: the internal side's CA, Vault at <url>, did not log maknaed in: <cause>; maknaed does not start without it: check that this Vault is reachable and unsealed and that `sudo maknae enroll` placed maknaed's login, then start maknaed
```

It exits 1. systemd starts it again 5 seconds later (`Restart=on-failure`, `RestartSec=5s`), and keeps trying while Vault stays away: with 5 seconds between starts it never reaches systemd's default limit of 5 starts in 10 seconds. launchd starts it again after a non-zero exit (`KeepAlive` with `SuccessfulExit` false), at most once every 5 seconds (`ThrottleInterval`). Every other component waits for `maknaed`: each journals `asking for the plane leaf failed (…); asking again in <n>s`. A `maknaed` already running keeps serving on the certificate it holds while Vault is away, and asks Vault again at two thirds of that certificate's 72 hours. Meanwhile it refuses each component's request for a certificate, because Vault signs those too: a component journals the same line and asks again, and one already running keeps its certificate until it ends.

These stop the start before Vault is reached, so no restart has Vault sign a certificate:

- A missing SecretID: `<path> does not exist: maknaed has no Vault login; run sudo maknae enroll`. On macOS a missing pointer, or a keychain item the pointer names that is not there, says the same, naming the pointer.
- A missing `maknae` or `maknae-agents` group (``resolving `maknae` group for the socket: …``), or a listener's directory that cannot take a socket (`<socket path>: refusing UDS dir …`).
- A `tls.internal.vault.ca_file` that cannot be read, or is not root's, with every directory above it, and writable by no one else: `tls.internal.vault.ca_file <path>: <cause>`. It is checked before the SecretID is read, and `maknaed` builds its Vault client from the bytes it checked.
- Settings that cannot reach Vault, such as a `tls.internal.vault.ca_file` that does not parse: `maknaed cannot reach the internal side's CA, Vault at <url>, from its settings: <cause>; correct tls.internal.vault, then start maknaed`.

**Before you remove the package.** A Debian purge removes `/etc/maknae`, and with it `/etc/maknae/private/maknaed-enroll-state.yaml`, the record of `maknaed`'s SecretIDs. They stay valid in Vault. Take the login back first (set `tls.internal.ca` to `maknae` and enroll), or destroy each SecretID the record lists by its accessor, as above.

**A drop-in with no login.** A package purge (deb) or erase (rpm) removes the drop-in, but a drop-in or credential can still outlive its record, as when the record was removed by hand. `maknaed` does not start while its drop-in names a credential that is gone. When `tls.internal.ca` is not `vault`, enroll removes a drop-in or credential that no record names, and says so.

**When enroll is interrupted.** A SecretID is recorded as pending before it is sealed. If the seal fails, enroll destroys it; if that fails too, it names the accessor, and the next enroll destroys it. A SecretID that could not be retired stays recorded and the next enroll retires it. A first placement that fails leaves no record. Enroll checks the CA Vault with `tls.internal.vault.ca_file` even when it is `--vault-url`'s Vault.

A mint whose answer is lost (the connection drops after Vault created the SecretID) leaves a SecretID that is in no record and held by nobody. `deploy/vault-ca` sets `secret_id_ttl = 0`, so it never expires; the next placement destroys every SecretID it lists for the role. To remove it sooner, list the role's accessors and destroy each one the record does not name:

```bash
vault list auth/<mount>/role/maknaed/secret-id
vault write auth/<mount>/role/maknaed/secret-id-accessor/destroy secret_id_accessor=<accessor>
```

### 3b. Upgrading a host whose principal carries `home`

A host enrolled before #440 has a `home:` line under `principal:` in `/etc/maknae/maknae.yaml`. The package upgrade restarts `maknaed`, and the daemon then refuses to start with:

```text
maknaed: refusing to start: the authorization policy could not be loaded: unknown key 'home' in 'principal'
```

It refuses while any file carries the key, whether `maknae.yaml` or a `config.d/` member. Delete the `home:` line from whichever file carries it. Re-enrolling with step 3's command also removes it, but only from `/etc/maknae/maknae.yaml`. Then restart `maknaed`: `sudo systemctl restart maknaed`; on macOS, `sudo launchctl kickstart -k system/io.maknae.maknaed`.

### 3d. More than one user

Enroll writes `~/.maknae` only for the account that ran it. To give another local account the agent, follow [first-provider step 4a](first-provider.md#4a-add-another-local-user): it adds the account to the `maknae` group, copies your CLI configuration to it, binds it in `bindings.yaml` and creates its Vault user. The consequence for you: once `bindings.yaml` has a `bindings:` block, only the names it lists have a role, so the enrolled administrator must be listed under `admin` too, and step 7's grant then belongs under each bound role; [reload](#reload-the-policy) `maknaed` after adding a name. A second user's `~` is their own home, resolved per request.

### 4. Check the deputy's bounds

Enroll wrote `/etc/maknae/egress-bounds.yaml` in step 3; this step only checks it. Its owner must be root and it must not be group- or world-writable. It is `0644` because `_maknae-egress` is in neither `root` nor `_maknae`.

```bash
sudo stat -c '%U:%G %a %n' /etc/maknae/egress-bounds.yaml   # root:root 644
sudo cat /etc/maknae/egress-bounds.yaml
```

The file is `0644`, but `/etc/maknae` is `root:_maknae 0750`, enroll adds you to `maknae`, not `_maknae`, and the directory's ACL lets only `_maknae-egress` traverse it. So you read it with `sudo`.

It holds `vault.url`, `vault.kv_mount`, `vault.user_prefix` and `deployment_id`, and optionally `call_timeout_ms` and `vault.agent_prefix` (`docs/configuration.md` §6.1.3). Every enroll sets `vault.url` and `deployment_id` from its flags; it keeps the rest unless `--kv-mount` or `--user-prefix` is given.

**What must match.** Each Vault layout flag of step 3 must **equal** what your Vault holds: `--userpass-mount` the userpass mount, `--kv-mount` the KV v2 mount, `--user-prefix` the prefix of the users' key paths (with `deploy/vault-pki`: `userpass_mount`, `kv_mount_path`, `user_prefix`, `deploy/vault-pki/variables.tf`). Enroll checks the flags' grammar, not that they equal your Vault's layout. Enroll writes the same `kv_mount` and `user_prefix` into this file and into your `~/.maknae/maknae.yaml`, and a user whose copy differs from this file seals a key the Egress Daemon cannot open (`docs/configuration.md` §6.1.2).

### 5. Authorize the provider

The package does not create `config.d/`. The directory and the file must be root-owned and not group- or world-writable; `660`/`770` are refused (`docs/configuration.md` §9.3).

```bash
sudo install -d -m 0750 -o root -g _maknae /etc/maknae/config.d
sudo tee /etc/maknae/config.d/10-provider.yaml >/dev/null <<'EOF'
providers:
  - name: openai
    endpoint: https://api.openai.com/v1/chat/completions
    models: [gpt-5.6-luna]
    reasoning_effort: none
EOF
sudo chown root:_maknae /etc/maknae/config.d/10-provider.yaml
sudo chmod 0640 /etc/maknae/config.d/10-provider.yaml
sudo restorecon -Rv /etc/maknae
```

- **`endpoint` is POSTed exactly as written.** Give the full chat-completions URL, not the API base (`crates/maknae-llm/src/client.rs`).
- **`models`** lists the models users may ask this provider for; the kernel refuses any other at admission.
- **`reasoning_effort: none` is required for `gpt-5.6-luna`.** Without it the model refuses the loop's tools on chat completions: every turn is recorded `LandedUndelivered`, reason `reply unusable: provider-rejected`, with `provider answered 400` in the deputy's journal and `the provider rejected the request` at the user's terminal. The journal line carries up to 4 KiB of the provider's error body with the key masked, and that body can quote the rejected request — prompt and file content included — so treat the deputy's journal as holding conversation content (`docs/configuration.md` §6.2).
- **`gpt-6.1-sol` cannot be used.** On chat completions it refuses the loop's tools unless `reasoning_effort` is `none`, and it refuses `none`; it takes tools only on the Responses API, which Maknae does not speak (`crates/maknae-llm/src/wire.rs`). Each turn is recorded `reply unusable: provider-rejected` either way.
- **No key goes in this file.** A field named like a key (`key`, `api_key`, `token`, `secret` and others) refuses boot. Each entry may hold only the keys `name`, `endpoint`, `models`, `reasoning_effort` and `output_tokens_field`; the last two are optional (`docs/configuration.md` §6.1).
- **The daemon's prompt cap.** `transport.prompt_max_bytes` in `/etc/maknae/maknae.yaml` defaults to 1 MiB, enough for a context window of about 174,000 tokens. For a larger window raise it to `context_tokens × 6`, at most 16 MiB, or the daemon refuses the loop's larger frames.

### 6. Store your key and choose your provider

As yourself, not root, store your own API key in Vault under your own login: [first-provider step U2](first-provider.md#u2-store-your-credentials-in-vault). Then write `~/.maknae/providers.yaml`, naming the provider and model from step 5, the key's `subpath` and `field`, and the model's `context_tokens`: [first-provider step U3](first-provider.md#u3-choose-your-provider).

- **The key never goes in a file on this host,** and never in `providers.yaml`, which names only where it is in Vault.
- **Use the model's documented window** for `context_tokens`. `output_tokens` is optional; it rides on every prompt, and the intent record carries it (`docs/configuration.md` §6.1.1).
- **Rotating the key needs no restart.** Each turn reads it fresh under your login; nothing caches it.

### 7. Grant the prompt

Edit `/etc/maknae/authz.yaml` in place. The packaged file already has a `roles:` key granting `admin` and `user` their terms, and a second `roles:` key refuses the whole file, so append a `destinations:` key; the packaged lists already hold `session.prompt`, the four conversation terms beside it, `session.task`, `tool.catalog`, `board.post`, `board.read`, `board.manage` and `tool.invoke`. `sudoedit` and `tee -a` keep the file's owner, mode and label. Step 9's restart applies it; a daemon that is already serving applies it at the next reload, `sudo systemctl reload maknaed` ([Reload the policy](#reload-the-policy)):

```bash
sudo tee -a /etc/maknae/authz.yaml >/dev/null <<'EOF'
destinations:
  admin:
    allow: ["provider:openai"]
EOF
sudo stat -c '%U:%G %a %C %n' /etc/maknae/authz.yaml   # root:_maknae 640
```

The file then ends:

```yaml
roles:
  admin:
    allow:
      - "admin.status"
      - "admin.subject.list"
      - "admin.baseline.show"
      - "admin.baseline.accept"
      - "admin.release"
      - "session.prompt"
      - "session.new"
      - "session.close"
      - "session.list"
      - "session.delete"
      - "session.task"
      - "tool.catalog"
      - "board.post"
      - "board.read"
      - "board.manage"
      - "tool.invoke"
      - "admin.notice.list"
      - "admin.notice.acknowledge"
      - "admin.cert.revoke"
  user:
    allow:
      - "session.prompt"
      - "session.new"
      - "session.close"
      - "session.list"
      - "session.delete"
      - "session.task"
      - "tool.catalog"
      - "board.post"
      - "board.read"
      - "board.manage"
      - "tool.invoke"
destinations:
  admin:
    allow: ["provider:openai"]
```

An `authz.yaml` kept from before #490 has no `roles:` key ([upgrading](upgrading.md#baseline-layer-490)); write the whole `roles:` block above into it.

**Grant `admin`, not `user`.** Enroll writes `bindings.yaml` with a `bindings:` key that lists you under **`admin`** (step 3), so the grants belong under `admin`. Only a keyless host that has not been re-enrolled falls back to resolving the enrolled principal to `admin` (`crates/maknae-authz-basic/src/binding.rs`); if you edit `bindings:` there, that fallback stops applying and the grants belong under whichever role you bind ([Bind a user, contain a subject](#bind-a-user-contain-a-subject)).

The shipped path rules already allow `Read(~/**)` and `Write(~/projects/**)`, so the write target must be under `~/projects/`. A write needs `Read` on its path as well as `Write`: a `Write(...)` rule with no `Read(...)` rule covering the same path permits no write, from the agent or from `maknae write`.

### 8. Prepare the files

```bash
mkdir -p ~/projects/maknae-242
printf 'Maknae is a security kernel for AI agents.\n' > ~/projects/maknae-242/input.txt
rm -f ~/projects/maknae-242/output.txt
```

**Do not create `output.txt`.** The kernel decides the write and records its intent; the CLI creates the file under your own permissions and reports the outcome. The kernel does not read or write your files (ADR-0009, #365).

Before any re-run of step 10, repeat `rm -f ~/projects/maknae-242/output.txt`. A second write to the same file takes the replace lane (`mutation.operation:"WriteExisting"`), and since #388 the agent may replace only a file it has read (§12b): a re-run without the `rm` meets an `output.txt` this conversation never read, so the trail shows a first `fs.write` ending `ReportedPathChanged` with no effect, then an `fs.read` of `output.txt`, then the write that lands.

### 9. Start

```bash
sudo systemctl enable --now maknae-egress.socket
sudo systemctl enable maknaed && sudo systemctl restart maknaed
systemctl is-active maknaed maknae-egress.socket
maknae login                                 # see first-provider step U1
maknae ping                                  # expect: pong
```

`maknae login` asks for your Vault password and stores a token. A turn needs it to read your provider key, and without one fails with `` maknae: no Vault token is stored: run `maknae login` ``; `maknae ping` needs none.

If `maknaed` had already started on this host before step 5, the restart does not apply the provider file: it is a pending baseline change. Run `maknae baseline-show`, then `maknae baseline-accept <hash>`; the daemon restarts itself to apply it ([Change the configuration](#change-the-configuration)). What it prints, where it keeps the token and how long it lasts are in [first-provider step U1](first-provider.md#u1-log-in).

**Restart, don't just enable.** The authorized provider set is read at boot, and `enable --now` does nothing to a daemon that is already running. A daemon that booted with no providers refuses every prompt: the user sees `maknae: stopped: ` and the CLI's generic refusal text, and the administrator's `jq` over the trail (step 11) shows the reason `no model access: no providers are authorized on this host`.

- **The deputy is socket-activated.** It starts on the first prompt. At start-up it reads its sealing key and identity key, then asks `maknaed`'s issue socket for its control-plane leaf, signing the request with its identity key. Until `maknaed` answers it journals `maknae-egress: asking for the plane leaf failed (<why>); asking again in <n>s`, waiting 1 s, doubling to 60 s, and serves nothing. A missing key or issuer certificate refuses the start (`refusing to start: egress seal key: …`, `the identity key: …` or `the plane issuer pin: …`). Per turn it reaches Vault to unwrap the user's key.
- **`maknaed` cannot start before enroll.** Its unit loads the kernel graph key, which enroll makes; without it systemd journals `Failed to set up credentials: Protocol error` and the unit fails with status 243.
- **Neither daemon prints a "ready" line.** A failure prints `refusing to start: …` to the journal (`journalctl -u maknaed -u maknae-egress`).
- **On a Linux host not yet enrolled, `maknae-egress.service` refuses to start**, whether a connection or a package upgrade starts it: it reads `/etc/maknae/egress-bounds.yaml`, which `sudo maknae enroll` (step 3) writes. Its sealing and identity keys come from first start, which its unit requires. Once enroll has run, it starts on the next prompt.
- **Without the socket unit, every permitted prompt is refused** with the reason `egress backend not ready`.

### 10. Hold the conversation

```bash
START=$(date -u +%Y-%m-%dT%H:%M:%S)
maknae -p "Read $HOME/projects/maknae-242/input.txt, write a one-sentence summary of it to $HOME/projects/maknae-242/output.txt, then tell me what you wrote."
cat ~/projects/maknae-242/output.txt
```

- **Paths must be absolute.** The loop refuses relative paths.
- **Exit codes:** the model's answer on stdout with exit `0`; a stop is `maknae: stopped: …` with exit `2`.
- **Record what happened.** An exit `2` or an error is a finding. Capture it together with the audit lines from step 11.

### 11. Quote the audit trail

The trail is `/var/log/maknae/audit.jsonl`. Its directory is `0700 _maknae`, so reading it needs `sudo`.

```bash
: "${START:?run step 10 in this shell}"
sudo jq -c --arg t "$START" 'select(.ts >= $t) | select(.action=="session.prompt" or .action=="fs.read" or .action=="fs.write" or .action=="fs.list" or .action=="fs.stat") | {seq, ts, action, object, result: .outcome.result, reason: .outcome.reason, posture: .outcome.posture, egress, mutation, conversation}' /var/log/maknae/audit.jsonl
sudo jq -c 'select(.event=="boot" and .action=="authz") | {ts, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 1
```

`ts` is UTC, which is why `START` is taken with `date -u`.

What to find:

| Record | Shape |
|---|---|
| Boot composition evidence | `event:"boot"`, `action:"authz"`, reason `authorization composition: …; system: …; ceiling: …`, and `policy_sha384`, the digest of the policy the daemon starts with. Written at every boot, before serving |
| `session.prompt` intent | `object:"provider:openai"`, reason `intent recorded`, `egress.status:"IntentOnly"` with `content_length`, `content_digest`, `conversation` and `model` (the admitted model), and `output_tokens` when the user set a reply cap |
| `session.prompt` outcome | the same identity, `model` included, at a later `seq`: `egress.status:"Sent"` with `reply_length`, or a named failure (`Failed`, `DeadlineExpired`, `OutcomeUnknown`, `LandedUndelivered`). `prompt_tokens` and `completion_tokens` appear when the provider reported usage; they are the provider's claim, informational. `refused_tool_calls` lists, in reply order, each tool call in the delivered reply that the Egress Daemon refused for exceeding the argument bound (position, tool name, original size). A refused call is never run; the agent answers it with a tool error on its next turn, if it takes one. |
| `session.prompt` refused before send | the intent, then an outcome with `egress.status:"Failed"`: the deputy refused before any provider I/O, for example a seal it cannot open or a wrapping token whose lookup fails. The deputy's journal names the cause (`OpenFailed(…)`). The user sees the generic refusal |
| `session.prompt` refused from the Egress Daemon's policy graph | the intent, then an outcome with `egress.status:"Failed"` and nothing sent. Reason `egress: the provider and address are not in its policy graph sha384:<12 hex>`, posture `unauthorized`: `maknaed` allowed the call and the Egress Daemon's own list of approved providers does not have that name and address. The user sees the generic refusal. Reason `egress: no confirmed policy graph (held …)`, posture `unavailable`: the Egress Daemon has had no current list from `maknaed` for the 5 seconds it waits. The user is told the model service is unavailable and can try again. Each waiting call holds one of the Egress Daemon's connection slots, so a burst during such an outage can also be refused at capacity. `maknae status` shows `graph:egress=behind` while it has not applied its current graph ([ADR-0044](../design/adr/ADR-0044-component-policy-graphs.md)) |
| `session.prompt` egress unavailable | the intent, then an outcome with `egress.status:"Failed"`: nothing was sent because every Egress Daemon connection slot was in use (deputy journal `at capacity; answered a connection AtCapacity`, daemon journal `maknaed: egress deputy at capacity`), the daemon's own egress budget was spent or its egress breaker was open (daemon journal), or the Egress Daemon was down or restarting. The user is told the model service is at capacity or restarting and that nothing was sent. If every refusal slot was in use too, the deputy logs `closed a connection unanswered` and the outcome is `OutcomeUnknown` (on macOS it can be `Failed`), although nothing was sent |
| `session.prompt` whose deputy connection panicked | that prompt only: `Failed` if the provider call had not begun (the deputy answers it refused before send), otherwise `OutcomeUnknown`, since the provider may have been called. The deputy logs `a connection panicked; only that connection was affected` and keeps serving; other prompts in flight are unaffected |
| `session.prompt` refused at admission | a single record, no `object` and no `egress` block: `result:"deny"`, posture `unauthorized`, reason `no model access: no providers are authorized on this host`, `provider not in the authorized set`, `model not on the authorized provider's list`, `local account has no name usable as a key path segment`, `key subpath malformed`, `key field malformed` or `session.prompt carries no provider choice` (`crates/maknae-kernel/src/provider_choice.rs`) |
| `session.prompt` refused by policy | a single record: `result:"deny"`, reason `role <r>: no rule for session.prompt` (no action grant) or `destination not allowlisted for role <r>: provider:<name>` (no destination) (`crates/maknae-authz-basic/src/decide.rs`) |
| `session.prompt` refused before intent | a single record: `result:"deny"`, reason `egress backend not ready`, `egress.status:"BackendUnavailable"`, with no intent ahead of it |
| `fs.read` intent | `object` = the canonical path, `mutation.phase:"Intent"`, `mutation.operation:"Read"`, `mutation.label:{"level":"UNCLASSIFIED","categories":[]}`, `mutation.requested_page` for a paged read, `origin:"KernelObserved"`, `status:"IntentOnly"`, no `content_length` |
| `fs.read` progress | `mutation.phase:"Progress"`, `origin:"ClientReported"`, `status:"ReportedProgress"`, `effects:[{…,"effect":"ReadFile","length":N,"range":{"start":S,"end":S+N},"lines":{"first":F,"last":L,"complete_last":…}}]` |
| `fs.read` completion | `mutation.phase:"Completion"`, `origin:"ClientReported"`, `status:"ReportedSuccess"` (or another `Reported*` status), `intent_seq` pointing at the intent |
| `fs.read` refused | `result:"deny"` with the reason, and no `mutation` block (e.g. `read descriptor missing` or `read evidence refused: …`) |
| `fs.list` intent | the directory's canonical path in `object`, `mutation.phase:"Intent"`, `mutation.operation:"Read"`, `mutation.label`, `mutation.requested_after` (the cursor, at most 1,024 bytes) when the request carried one, `origin:"KernelObserved"`, `status:"IntentOnly"`; the request is decided as `fs.read` of the directory |
| `fs.list` page decided | before the page is written, `mutation.phase:"Progress"`, `origin:"ClientReported"`, `status:"ReportedProgress"`, `intent_seq` pointing at the intent, reason `listing: N received, S skipped by the cursor, I invalid, W withheld, P permitted, R in the page; the subject reports D non-UTF-8 names dropped and V vanished (unverified)`. Nothing is written unless this record lands |
| `fs.list` completion | exactly one per intent, `mutation.phase:"Completion"`, `origin:"KernelObserved"`, `intent_seq` pointing at the intent. Delivered: `result:"permit"`, `status:"Applied"`, reason `listing: … P permitted, R released; …`. Not delivered (the write failed, or the deadline passed while the progress record was appended): `status:"Incomplete"`, posture `unavailable`, reason `listing: … P permitted, R in the page, delivery unknown; …`. A write that lands in the socket buffer after the client stopped reading is not detectable. Each received name was decided as `fs.read` of that entry. `I` counts names the kernel withholds unread: empty, `.`, `..`, containing `/` or NUL, longer than 1,024 bytes, or whose child path is refused. `P` counts every entry decided `Permit`, including the one that closed the page at 1024 entries or at the response's byte bound; `R` counts the entries in the page, so `P` exceeds `R` exactly when the page is truncated, and a page never sent records `0 released`. `D` and `V` are the subject's claims. The counts are here and never in what the model sees |
| `fs.list` refused after the grant | the completion with `result:"deny"`, `status:"Incomplete"`, reason `<why>; listing: … P permitted, 0 released; …`, where `<why>` is `listing order violated`, `listing bound reached before a full page was permitted` (65,536 names received without a full page), `listing chunk empty before the last` or `the subject reports it could not list the directory (unverified)`, the last when the subject could not open, enumerate or keep the directory (a stale handle: every entry that needed a stat to classify vanished). A page decided but not sendable: `listing: … 0 released; …; deadline passed before the answer was recorded`, `…; answer exceeds the response frame`, or `…; answer could not be encoded` |
| `fs.list` incomplete | the completion with `status:"Incomplete"`, reason `listing grant not delivered`, `listing chunk missing or malformed; nothing released`, `listing decision timed out/failed; nothing released`, `listing continuation not delivered; nothing released`, or the `0 released` tally when the page's progress record did not land |
| `fs.stat` intent | `result:"permit"`, reason `authorized; intent alone does not establish execution`, `mutation.phase:"Intent"`, `mutation.operation:"Read"`, `mutation.label`, `origin:"KernelObserved"`, `status:"IntentOnly"`, the path the kernel reports for the unfollowed object in `object`; decided as `fs.read` of that path |
| `fs.stat` completion | exactly one per intent, `mutation.phase:"Completion"`, `origin:"KernelObserved"`, `intent_seq` pointing at the intent: `status:"Applied"`, reason `metadata released`; or, not delivered, `status:"Incomplete"`, posture `unavailable`, reason `metadata: delivery unknown`; or, decided after its deadline or not sendable, `result:"deny"`, `status:"Incomplete"`, reason `metadata withheld; deadline passed before the answer was recorded` (or `…; answer exceeds the response frame`, `…; answer could not be encoded`) |
| `fs.stat` refused | `result:"deny"` with the reason, e.g. `stat descriptor missing`, `stat evidence refused: …` (a second hard link, an unlinked object), `denied by policy entry Read(…)` or `sensitive: host <entry>`. |
| `fs.write` intent | reason `authorized; intent alone does not establish execution`, `mutation.phase:"Intent"`, `mutation.label`, `mutation.operation:"WriteCreate"` (`"WriteExisting"` when replacing), `origin:"KernelObserved"`, `status:"IntentOnly"`, `content_length` (the length the request declared; the kernel never sees the bytes) |
| `fs.write` progress | `mutation.phase:"Progress"`, `origin:"ClientReported"`, `status:"ReportedProgress"`, with the created (`CreatedFile`) or replaced (`ReplacedFile`) file in `effects` |
| `fs.write` completion | `mutation.phase:"Completion"`, `origin:"ClientReported"`, `status:"ReportedSuccess"` (or another `Reported*` status), `intent_seq` pointing at the intent |
| `fs.write` refused | `result:"deny"` with the reason, and no `mutation` block (e.g. `mutation descriptor missing`, what an enforcing host without #365 PR 1 records) |
| `fs.write` descriptor refused | `result:"deny"`, reason `replacement evidence refused: descriptor confers access beyond location: …` (a descriptor that could read or write was delegated) |
| `fs.write` incomplete | `mutation.phase:"Completion"`, `status:"Incomplete"`, `intent_seq` pointing at the intent; the reason names what was lost (`attempt grant not delivered; no effect authorized`, `mutation acknowledgment not delivered; effects unknown`, or a missing report) |

There is **one `session.prompt` intent-and-outcome pair per model turn that is sent**, so a read-then-write conversation has several.

Every refusal reaches the user the same way: `maknae: stopped: ` followed by the CLI's generic refusal text (`docs/configuration.md` §6.1.1), exit `2`. The reasons in the table are what the administrator's `jq` shows; they never reach the user's terminal.

**Correlation:**
- `session_id` is per connection and each turn is a connection, so it does **not** group the conversation.
- `conversation` does. It is in `egress.conversation` on prompt records and top-level on `fs.write`, `fs.read`, `fs.list` and `fs.stat`.

### 12. The refused turns

- **An oversize read** is no longer refused: reads are paged (§12a).
- **At the context budget.** Set `context_tokens: 4096` (and no `output_tokens`) in your entry in `~/.maknae/providers.yaml`. Create two files, each inside one page: `for n in 1 2; do head -c 6000 /dev/urandom | base64 > ~/projects/maknae-242/half$n.txt; done` (about 8 KB each). Ask the agent to read both. As the transcript grows, the loop prints `warning: this conversation is at …% of the declared context budget (… of 4,096 tokens)` once it passes 80% and again past 95%; one large read can jump straight past both, so a warning line is not guaranteed. Before a turn would exceed the budget, it stops: `maknae: stopped: the conversation has reached the declared context budget; compaction arrives with #171`, exit `2`. The trail has no intent for the stopped turn, because nothing was sent. Restore `context_tokens` afterwards.

### 12a. Paged reads

Every read is paged: each page is its own decided, recorded `fs.read` attempt of at most 64 KiB (`READ_PAGE_MAX_BYTES`).

- **Stream a whole file.** `head -c 70000 /dev/urandom | base64 > ~/projects/maknae-242/big.txt`, then `set -o pipefail; maknae read ~/projects/maknae-242/big.txt | cmp - ~/projects/maknae-242/big.txt; echo $?` prints `0`. Each page is its own intent (with `requested_page` and `label`), progress (with the page's `range` and `lines`) and completion.
- **Binary content streams byte-exactly too.** `head -c 70000 /dev/urandom > ~/projects/maknae-242/big.bin; set -o pipefail; maknae read ~/projects/maknae-242/big.bin | cmp - ~/projects/maknae-242/big.bin; echo $?` prints `0`.
- **One page.** `maknae read --offset 2 --limit 1 <file>` prints that page and names the next position on stderr (`next: line L column C`, or `eof`). `--column` continues a long line.
- **A file that changes.** Maknae does not lock the file: Unix locks are advisory and a held lock would hang your own tools. A file written while a page is read refuses that page (`PathChanged`, nothing released). A file that changes between pages, edited in place or replaced, stops `maknae read` with `file changed during the read`, and the agent sees `"changed": true` and reads again. Detection rests on size and timestamps, so a same-size edit within one timestamp tick is not seen.
- **Practical ceiling.** Each page rescans the file from the start, and each page is its own connection with about four audit records, so a very large file is slow; past roughly 6 GB, one page exceeds the default 5 s `read_timeout_ms`.
- **The agent.** `read_file` takes `offset`, `limit` (default 2000 lines) and `column`, and returns the page as JSON with the file's text only in `content`. `list_directory` returns at most 1024 names a page, and its `after` argument continues from the last name of the page before; `stat_path` returns a path's kind, size and modification time. `make_directory` creates a directory and any missing directories above it, and answers `the directory exists` whether it made it or found it; `delete_path` deletes a file or an empty directory, or with `recursive` a directory and everything in it. Both are decided like `write_file`, and the model's need `Read` as well as `Write` ([configuration](configuration.md)). The loop's prompt cap follows `provider.context_tokens` (about 768 KB for a 128,000-token window), so a full 64 KiB page fits alongside the rest of the conversation.

### 12b. Read before write

Since #388 the agent replaces an existing file only if it has read that file in this conversation and the file has not changed since — Claude Code's rule. A new file needs no read.

- **What the model is told.** `not written — the file exists and you have not read it; read it first, then write`, or `not written — the file changed since you read it; read it again, then write`. Nothing was written in either case; the model reads, then writes again. Either answer is given only when the agent's own read-open of the file succeeds; a file it cannot read (mode `0200`) answers `unavailable — do not retry`. A path the policy refuses answers `unavailable — do not retry` too, never "read it first": the kernel refuses in place of the grant, before the check runs.
- **What changes count.** The device, inode, size and modification time. A change to permissions or extended attributes alone (`chmod`, `restorecon`) does not refuse a write. A same-size edit within one timestamp tick is not seen, as for paged reads (§12a).
- **The agent's own writes.** An applied write records the written file's version, so the agent may write the same file again without reading it.
- **The trail.** A refused replacement has its `fs.write` intent, as every write does, and a completion with `ReportedPathChanged` and no effect. Since #388 that completion can mean "the agent had not read the file, or it changed since", not only a race. The agent's user sees it only in the model's answer and the trail; nothing is printed to the terminal.
- **Try it.** `printf 'keep me\n' > ~/projects/maknae-242/existing.txt`, then `maknae -p "Replace $HOME/projects/maknae-242/existing.txt with the word hello."` It exits `0` either way, and what the trail shows depends on the model. A model that follows the `write_file` description reads first: an `fs.read`, then one applied `fs.write`. A model that writes blind is refused: an `fs.write` ending `ReportedPathChanged`, then the `fs.read`, then the applied `fs.write`. To see the refusal regardless of the model, edit the file between the agent's read and its write (the "changed since you read it" case).
- **`maknae write` is not checked.** A human may replace a file without reading it, as before.
- **Write-only paths and unreadable files.** A policy that grants `Write` on a path without `Read` permits no write there, from the agent or from `maknae write`. A file the OS will not let the agent read (mode `0200`) or open for writing (mode `0000`, `0400`) answers `unavailable — do not retry`, as a missing or refused file does, and nothing is written; the agent's terminal shows `write not performed: …; nothing was written`, or `mutation not performed: …; nothing was changed` when the directory the agent holds is not the one the daemon granted. The same answer and line follow any write the agent stopped before attempting it, including one that could not reach the daemon. A write whose finish was not acknowledged after the agent had attempted it still answers `outcome unknown`, and so does a new file the OS refuses for any reason other than a name that exists, a missing or non-directory parent, a symlink loop, an overlong name or a read-only filesystem (a directory the agent cannot write, for example): Linux can create the file before such a refusal.
- **A refused write still opens the file for writing.** The check runs after the ordinary refusals, which need the file opened for writing, so a tool watching for write-closes (an IDE, a build watcher) sees one, although the bytes, size and modification time are unchanged.

### 13. Custody check (manual)

The custody assertion is **not built** (ADR-0023, ADR-0026). Check it by hand.

**On Linux:**

```bash
id                                                   # the operator: in maknae, not _maknae or _maknae-egress
sudo stat -c '%U:%G %a %n' /etc/maknae /etc/maknae/private /etc/maknae/egress \
  /etc/maknae/private/maknae-egress-seal-key.cred
sudo getfacl -p /etc/maknae
sudo test -e /run/credentials/maknae-egress.service/maknae-egress-seal-key && echo "runtime credential present"
for f in /etc/maknae/private/maknae-egress-seal-key.cred \
         /run/credentials/maknae-egress.service/maknae-egress-seal-key; do
  test -r "$f" && echo "READABLE: $f" || echo "not readable: $f"
done
sudo -u _maknae test -r /etc/maknae/private/maknae-egress-seal-key.cred && echo "READABLE by _maknae" || echo "not readable by _maknae"
```

- **Expected owners and modes:** `/etc/maknae` `root:_maknae 750`, with an ACL entry for `_maknae-egress` only; `private/` `root:_maknae 750`; `egress/` `root:_maknae-egress 750`; the sealed seal key `root:root 400`.
- **Expected reads:** every `test -r` says `not readable`, for the operator and for `_maknae`.
  - The operator's `not readable` proves only that `/etc/maknae` (`root:_maknae 750`) cannot be traversed. Judge the file modes from the `stat` output. The same holds for `_maknae`, which can traverse `private/` but not read a `root:root 400` file.
  - The runtime credential exists only once the deputy has started. Run `maknae -p "<prompt>"` once, and confirm `runtime credential present` before reading its `test -r` line.
- **What this check does not cover:** your own processes can read your key. Your Vault login reads it, so any process running as you can make its own wrapped read, unwrap it and call the provider without `maknaed` — the agent loop included (ADR-0028). Each such read is in Vault's audit log under your identity. That lies outside the file-custody claim; state it alongside the result.

**On macOS**, run this from a console session:

```bash
id                                                   # the operator: in maknae, not _maknae or _maknae-egress
sudo stat -f '%Su:%Sg %Lp %N' /etc/maknae /etc/maknae/private /etc/maknae/egress \
  /etc/maknae/private/maknaed-issuer-key.keychain /etc/maknae/egress/maknae-egress-secret-id.keychain
ls -led /etc/maknae
sudo -u _maknae security find-generic-password -s io.maknae.maknae-egress -a secret-id -w /Library/Keychains/System.keychain >/dev/null; echo "exit $?"
sudo -u _maknae security find-generic-password -s io.maknae.maknae-egress -a secret-id-2 -w /Library/Keychains/System.keychain >/dev/null; echo "exit $?"
security find-generic-password -s io.maknae.maknaed.issuer -a secret-id -w /Library/Keychains/System.keychain >/dev/null; echo "exit $?"
```

- **Expected owners and modes:** `/etc/maknae` and `private/` `root:_maknae 750`; `egress/` `root:_maknae-egress 750`; `maknaed-issuer-key.keychain` `root:_maknae 640`; `maknae-egress-secret-id.keychain` `root:_maknae-egress 640`; `ls -led` shows two ACL entries, `user:_maknae-egress allow list,search` and `user:_maknae-proxy allow list,search`.
- **What the items hold.** The `io.maknae.maknaed.issuer` item holds the host's internal issuer key, with which `maknaed` signs every component's certificate. The two `io.maknae.maknae-egress` items, accounts `secret-id` and `secret-id-2`, hold the two halves of the Egress Daemon's **sealing private key** (ADR-0028 §6), and the pointer keeps the name `maknae-egress-secret-id.keychain`. The root and client issuer keys (`io.maknae.maknae.root-ca-key`, `io.maknae.maknae.client-issuer-key`) and the Egress Daemon's and the proxy's identity keys (`io.maknae.maknae-egress.identity-key`, `io.maknae.maknae-proxy.identity-key`) are items too, with no pointer file. No item holds a Vault SecretID unless the Egress Daemon mints, which macOS does not.
- **Expected reads:** each `security` read raises an administrator-approval dialog; deny it, and the command exits 128 (`errSecUserCanceled`, -128). **Deny every dialog:** `>/dev/null` keeps the value off the terminal, but an administrator who approves one has read it.
  - **If the issuer dialog was approved,** the issuer key is exposed: replace it as in [Replace a compromised issuer](#replace-a-compromised-issuer).
  - **If the egress dialog was approved,** the sealing private key is exposed. Run step 3's full `sudo maknae enroll` invocation again with `--rotate-seal-key` added. Then restart the deputy, as the enroll output says: `sudo launchctl kickstart -k system/io.maknae.maknae-egress`. Until that restart, the running deputy holds the old key and every turn is recorded `Failed`.
- The same "does not cover" note applies.

### 14. SELinux

```bash
sudo grep -h 'type=AVC' /var/log/audit/audit.log* | grep -E 'maknaed_t|maknae_egress_t'
sudo grep -h 'type=FANOTIFY' /var/log/audit/audit.log* | grep -i maknae    # fapolicyd denials
```

Search with `grep`: on a STIG'd Rocky 10 host `ausearch -m AVC` was measured missing AVC records that the log holds. The log rotates quickly, so run this soon after step 10.

**Expected:** no denials. A denial is a finding: quote it. This chapter is the first run of the location-only read descriptor under an enforcing policy.

### What it proves

- **A packaged Maknae acts as an agent against a real provider:** one conversation, one read, one write, and every leg decided by `maknaed` and audited before its delivery or effect.
- **The write is performed by the client under your own permissions**; the kernel only decides it and records it.
- **The provider key lives only in Vault, under your own login.** Each turn the CLI makes a wrapped read of it and seals the wrapping token to the Egress Daemon's `seal.pub`; the kernel admits the turn on the provider, the model and your account name and never sees the key; the deputy, which reads no key with a Vault identity of its own (where minting is configured, its AppRole may only sign with Transit), opens the seal and unwraps the key once. Your own processes can read the key too (step 13).
- **The trail shows each decision and its outcome in order**, with the boot composition record ahead of them.

### Teardown

```bash
sudo systemctl disable --now maknae-egress.socket maknae-egress.service
sudo rm /etc/maknae/config.d/10-provider.yaml
sudoedit /etc/maknae/authz.yaml                 # remove step 7's destinations: block
sudo systemctl reload maknaed                   # applies the authz.yaml edit
maknae baseline-show                            # the providers removal, apply restart
maknae baseline-accept <hash>                   # maknaed restarts into it
sudo /usr/libexec/maknae/maknae-selinux-ports.sh remove 8200
rm -r ~/projects/maknae-242
rm ~/.maknae/providers.yaml
maknae logout                                   # revokes your Vault token and erases it
```

`/etc/maknae/egress-bounds.yaml` is enroll's; with no providers authorized it is not read, so it can stay.

**Retiring your key.** You delete it yourself, with your own login: the `maknae-user` policy grants `delete` on your own `metadata/` path (`deploy/vault-pki/main.tf`), and deleting the metadata removes every version. Get a token as in [first-provider step U2](first-provider.md#u2-store-your-credentials-in-vault), with the same `VAULT_ADDR` and `VAULT_CACERT`, then paste it at the prompt. This form is not yet measured:

```bash
read -rsp "Maknae user token: " VT && echo && VAULT_TOKEN="$VT" vault delete <kv_mount>/metadata/<user_prefix>/<username>/<subpath>; unset VT
```

With enroll's defaults and the subpath `openai`, the path is `maknae-kv/metadata/maknae/users/<username>/openai`. Use `vault delete`, not `vault kv metadata delete`: `vault kv` first queries `sys/internal/ui/mounts`, which your user token (it has no `default` policy) may not be allowed.

---

## Chapter 5 — The forward proxy (`maknae-proxy`, #566)

`maknae-proxy` is the one path for web access from tools: a tool whose `tools.yaml` entry sets `network: { via: maknae-proxy, sites: [...] }` reaches exactly those sites, and the model's `web_fetch` and `web_search` reach the sites in `maknae.yaml`'s `web:` section, each connection decided by `maknaed`, recorded, and bounded. It listens on loopback only. A launched tool reaches it through its launch helper's relay ([chapter 6](#chapter-6--install-the-launch-helper-806-to-809)), and the web tools reach it directly ([Enable the web tools](#enable-the-web-tools)). This chapter installs it and checks that it is up and refusing what it should. Its configuration is `proxy.yaml` (configuration reference §2.10) and the `proxy` section of `maknae.yaml` (§6.8).

### 1. Install and start

The package installs `maknae-proxy`, the account `_maknae-proxy`, `/etc/maknae/proxy.yaml` (`0640 root:_maknae-proxy`), the unit and `maknae-proxy-control.socket`, the socket `maknaed` reaches the proxy on (`/run/maknae-proxy/control.sock`). The unit is not started by the install, and neither is the socket: `enable --now maknae-proxy.service` brings the socket up with it. `maknaed` must be running first: the proxy refuses every connection `503` while it cannot reach `/run/maknae/proxy.sock`.

The proxy asks `maknaed`'s issue socket for its control-plane leaf, signing the request with its identity key, which first start made (`/etc/maknae/private/maknae-proxy-identity-key.cred`, loaded by the unit as `maknae-proxy-identity-key`; on macOS the System-keychain item `io.maknae.maknae-proxy.identity-key`). It holds no Vault login. `sudo maknae enroll` (chapter 4) writes its one plane file, `/etc/maknae/proxy/plane.yaml` (`root:_maknae-proxy 0640`, in `/etc/maknae/proxy/`, `root:_maknae-proxy 0750`), which names the trust domain. The proxy refuses to start without it.

```bash
id _maknae-proxy
sudo systemctl enable --now maknae-proxy.service
systemctl is-active maknaed maknae-proxy
journalctl -u maknae-proxy -n 20
```

A failure to start prints `maknae-proxy: refusing to start: …` to the journal and names the `proxy.yaml` key at fault. Edit `proxy.yaml`, then `sudo systemctl restart maknae-proxy`; it is read at start only. On Linux, after a change to `listen:`, run `sudo maknae enroll agent <id> --refresh-access` for each enrolled agent, so its network fence admits the new address ([Enroll an Agent Daemon](#enroll-an-agent-daemon)). On macOS the job is `io.maknae.maknae-proxy` (`sudo launchctl kickstart -k system/io.maknae.maknae-proxy`), and its socket is `/usr/local/var/run/maknae-proxy/proxy.sock`.

### 2. Label the listen port (SELinux)

The RPM's `%post` labels `tcp/9797`, the shipped listen port, `maknae_proxy_port_t`. Check it, and label any other port you put in `listen`:

```bash
sudo semanage port -l | grep maknae_proxy_port_t
sudo /usr/libexec/maknae/maknae-selinux-ports.sh add 9797 proxy
```

The script refuses a port another policy already labels (exit 3) and never reassigns it. Without the label the proxy cannot bind and the journal shows an `AVC` for `maknae_proxy_t` (`sudo grep -h 'type=AVC' /var/log/audit/audit.log* | grep maknae_proxy_t`). On Debian and Ubuntu the AppArmor profile `maknae-proxy` is loaded by the package.

### 3. Descriptor limit

A connection holds up to about four descriptors once it is a tunnel, and the default soft limit of 1,024 fails about the 256th tunnel with `502`. Every connection, tunnel or not, holds one of `capacity.peer_total`'s slots, so that value bounds the descriptors. The unit sets `LimitNOFILE=65536`. If you raise `capacity.peer_total` in `proxy.yaml`, keep `LimitNOFILE` above four times it (`sudo systemctl edit maknae-proxy`).

The proxy counts a connection against `capacity.per_peer_ip` before it reads the identity. On loopback every local process shares one address, so that limit is host-wide: any local user can hold all of those slots and refuse the proxy to everyone else until `bounds.head_read_ms` releases each. The shipped value equals `capacity.peer_total`.

### 4. Check that it refuses

Every connection needs an invocation's identity as the password of `Proxy-Authorization: Basic`, user name `maknae`. With none, the answer is `407`:

```bash
curl -sS -o /dev/null -w '%{http_connect}\n' -x http://127.0.0.1:9797 https://example.com/   # 407
curl -sSv -o /dev/null -x http://127.0.0.1:9797 https://example.com/ 2>&1 | grep -i proxy-authenticate   # Basic realm="maknae"
```

### 5. What the answers mean

| Status | Meaning | Where to look |
|---|---|---|
| `407 Proxy Authentication Required`, `Proxy-Authenticate: Basic realm="maknae"` | No credential, an identity `maknaed` does not know, or one that has expired (an invocation's deadline passed, or `maknaed` restarted: grants live in memory). | Nothing is recorded per attempt. `maknaed` counts unresolved identities for each tool uid and journals each uid's count at each power of two (`maknaed: proxy: N unresolved identities challenged from uid <uid>`; past 64 uids, the rest share one count, journalled as `from uids past the first 64 (uid <uid>)`, so a later uid's first challenge can fall on an unjournalled count). |
| `403 Forbidden` | `maknaed` decided and refused: stage `peer` (the connecting uid is not the invocation's), `grant` (the role lacks the action the identity was minted for, `tool.invoke`, `web.fetch` or `web.search`, or the account has no role), `site` (the host and port are not one of the invocation's sites that the entry installed now still names: a site or entry removed from `tools.yaml` since the call refuses here; for a web call, the one site its call was decided for) or `policy` (an `actions:` limit without `net.connect`, a contained account, or another refusal of the policy), or the address screen refused the resolved address (`refused: screen`; a literal-address site reaches only that address, a named host never loopback or link-local). For a refusal `maknaed` decided the client is told only `not permitted`. | The trail: `proxy.connection.refused` with the `connection.stage` and `connection.reason`. |
| `503 Service Unavailable` | The proxy could not get a decision: `maknaed` is down, the proxy socket is absent or the account is wrong, the answer took longer than `bounds.decide_ms`, the connecting process could not be identified (`/proc/net/tcp` unreadable, or no row for the connection within the first `proc_net_max_bytes` of either `/proc/net/tcp` or `/proc/net/tcp6`), `maknaed` could not record the connection (audit write failed), or `maknaed`'s proxy decision circuit breaker is open. The breaker is one for the whole host: after three consecutive decisions that each take longer than 5 seconds it opens, and for 30 seconds every proxy decision, for every user, is refused `503` without being decided; `maknaed` journals `maknaed: proxy decision circuit breaker tripped …` when it opens. The proxy reads each table only until it finds the connection's row, so a table larger than `proc_net_max_bytes` refuses only a client whose row lies past that bound. Any local user can add rows ahead of a client's row (for example with sockets left in `TIME_WAIT`) and so push it past the bound; this is a named residual (ADR-0036 amendment 2026-12-07, statement D). Check the table's size with `wc -c /proc/net/tcp /proc/net/tcp6`; if it is near or over the bound, raise `proc_net_max_bytes`. | `journalctl -u maknae-proxy` (`maknae-proxy: maknaed unavailable: …`), then `journalctl -u maknaed` (`maknaed: proxy decision circuit breaker tripped …`). |
| `400` | The proxy itself refuses a request kind it does not handle (`unsupported request kind`); or `maknaed` refuses a malformed frame or a `Closed` for a ticket it does not hold. | The trail: `proxy.connection.refused`, stage `frame`. |
| `502` | The connect failed (to the target, or with `upstream` set to the upstream proxy: `refused: connect`), or the proxy ran out of descriptors (step 3). | `journalctl -u maknae-proxy`. |
| `502`, stage `chain` | With `upstream` set in `proxy.yaml`: the upstream proxy answered `407` (the proxy sends it no credential, so it must admit the proxy's host without one), or answered a tunnel with anything other than `2xx`, or closed. A tunnel the upstream does not answer within `bounds.chain_ms` is `504`. | The trail: `proxy.connection.closed` with `connection.reason` `refused: chain`; then the upstream proxy's own log. |

### 6. Where decisions are recorded

`maknaed` writes the trail; the proxy writes none. Each decided connection is a `proxy.connection.refused` or `proxy.connection.admitted` record, and each admitted one a `proxy.connection.closed` record with the reason, the bytes each way and the duration; the admit and its close carry the same `connection.ticket`. `connection.uid` is the uid the invocation runs as, and `subject.role` and `rule` are the role and rule `maknaed` decided on; `source.uid` and `subject.user` are the proxy's account. A tunnel closed by its invocation's deadline is closed with the reason `expired`. A ticket still held when `maknaed` stops is recorded as `proxy.connection.unobserved` with the reason `outcome not observed: maknaed stopped`: the proxy keeps relaying it, and its close, reported to the restarted `maknaed`, is refused at stage `frame` with the same ticket. The `connection` block never carries the identity or any content.

```bash
sudo jq -c 'select(.action | startswith("proxy.connection")) | {ts, action, role: .subject.role, c: .connection}' /var/log/maknae/audit.jsonl | tail
```

A close that arrives after its ticket expired is recorded once as `expired, not reported` with no byte counts, and a ticket the proxy's engine never reported is closed as `abandoned`. The proxy sends a close at most three times, within `bounds.drain_ms`, while `maknaed` cannot be reached or answers `503`, and journals `maknae-proxy: the outcome of ticket <ticket> was not recorded: <cause>` when it gives up. A resend answered `no such ticket` stops the resends: an earlier send may have been recorded, or `maknaed` already closed the ticket as `expired, not reported` or at stop. The proxy then journals `maknae-proxy: the outcome of ticket <ticket> may not be recorded: a resend was answered no such ticket; reason <reason>, <n> bytes up, <n> bytes down, <n> ms`, which keeps the outcome it observed; compare it with the ticket's records in the trail. A record `maknaed` could not confirm within its 5-second bound may still land: its ticket is set aside, not recorded again, and `maknaed` journals `maknaed: AUDIT WRITE UNCONFIRMED on the proxy connection record of ticket <ticket>: set aside, not recorded again (<n> set aside)`; look for the ticket in the trail.

### Enable the web tools

`web_fetch` and `web_search` (#566) are tools the model calls; the loop runs them as the person or the agent, through `maknae-proxy`. `maknaed` decides each call as `web.fetch` or `web.search`, mints a proxy identity for that call alone, which expires at `web.timeout_ms`, and decides each of its connections as `net.connect`. Install and label the proxy first ([1. Install and start](#1-install-and-start) and [2. Label the listen port (SELinux)](#2-label-the-listen-port-selinux)).

1. Add a `web:` section to `/etc/maknae/maknae.yaml` (configuration reference §6.9). **`web.proxy` must equal one of `proxy.yaml`'s `listen:` addresses**; the shipped one is `127.0.0.1:9797`. `maknaed` does not read `proxy.yaml`, so nothing checks that the two agree: on Linux a call whose `web.proxy` names a listener that is not the `_maknae-proxy` account's is refused by the tool, and on macOS it would send that call's identity and URL to whatever holds the port.

   ```yaml
   web:
     proxy: "127.0.0.1:9797"
     sites: [docs.rs, "example.com:80"]
     max_bytes: 262144
     timeout_ms: 15000
     search:
       engine: duckduckgo
   ```

2. Apply it. `web` is a baseline section, so it applies by accept and restart, never by reload:

   ```bash
   maknae baseline-show
   maknae baseline-accept <hash>
   ```

3. Check the grants. The shipped `authz.yaml` grants `web.fetch` and `web.search` to `admin` and `user`. A `subjects:` entry or an agent's `policy.yaml` with an `actions:` allow list must also list `net.connect` (or `net.*`) beside the web action, or the call is permitted and its connection refused at stage `policy`. Neither web action is in an agent's tasks right. After an edit, `sudo systemctl reload maknaed`.
4. On SELinux, the proxy's listen port must be labeled `maknae_proxy_port_t` ([2. Label the listen port (SELinux)](#2-label-the-listen-port-selinux)): the agent's domain may connect over TCP to that type and to Vault's port, and reaches port 53 for name resolution (`sysnet_dns_name_resolve`), and no other port. An enrolled agent's fence admits the proxy's `listen:` addresses; after changing them, run `sudo maknae enroll agent <id> --refresh-access`.
5. Ask for a page and read the trail:

   ```bash
   sudo jq -c 'select(.action == "web.fetch" or .action == "web.search") | {ts, action, result: .outcome.result, reason: .outcome.reason, object, web}' /var/log/maknae/audit.jsonl | tail
   ```

Each call is one record, `web.fetch` or `web.search`. Its `object` is the `host:port` it was decided for, and its `web` block carries the `invocation` of a permitted call, the `stage` of a refused one and, for a search, `query_bytes`, the query's length. It never carries the identity, the URL's path or query, or the query's text. Each connection the call opens is a `proxy.connection.*` record with the same invocation (above). Every refusal answers the loop `Unauthorized`, and the model is told only `unavailable — do not retry`; the reason is in the trail, and its stage says why:

| Stage | Why |
|---|---|
| `request` | The request is malformed (its conversation id). |
| `config` | No `web:` section, or a search with no `search:` engine. |
| `lane` | The call did not arrive on the local lane. |
| `task` | An agent's call cites no task, or its task stopped working before the identity was minted. |
| `url` | The URL is not an absolute `https` or `http` URL with a host, or carries a user name or password. |
| `site` | The host and port are not in `web.sites` (for a search, not the engine's site). |
| `grant` | The role does not hold `web.fetch` (or `web.search`), or the account has no role. |
| `policy` | An `actions:` limit, a contained account, or another refusal of the policy. |
| `unavailable` | The decision could not be made, or no identity could be minted (`web: the proxy identity map is full`: raise `proxy.max_identities` or `proxy.max_identities_per_subject` in `maknae.yaml`, then accept and restart). |

A permitted call can still fail in the tool. The model is told the same `unavailable — do not retry`; the reason goes to the person, or to the agent's journal, as a line `maknae: web call failed: <why>`, where `<why>` is one of: `the proxy listener at <address> is uid <n>'s, not _maknae-proxy's` (`web.proxy` names another listener), `the proxy listener at <address> could not be attributed: <why>` (nothing listens there, so check that `maknae-proxy` is running; or the socket table could not be read, which on an SELinux or AppArmor host means a policy module or profile that does not let the caller read `/proc/net/tcp`), a content type it does not accept, or the proxy's `403` or `503` ([5. What the answers mean](#5-what-the-answers-mean)).

### Teardown

```bash
sudo systemctl disable --now maknae-proxy.service
sudo /usr/libexec/maknae/maknae-selinux-ports.sh remove 9797 proxy
```

---

## Chapter 6 — Install the launch helper (#806 to #809)

The launch helper, `maknae-launch`, is the per-uid process that starts tool containers, as rootless Podman containers: a person's for their `maknae`, over its launch socket, and an agent's for `maknaed`, which orders each of the agent's launches. One helper runs for each person and each agent, as that account's own uid: an agent's under the system unit `maknae-launch@<uid>.service`, a person's under their user unit `maknae-launch.service`. It holds the credentials a tool needs in memory only, and at every start it refuses to run on a host that could write them to disk or that cannot run its containers. On a rootless host every tool launch goes through it: a host without the helper's package, or a helper that cannot be started, refuses every tool launch, and the model is told the tool is not available. Every launch's pull, and every request of a tool whose entry routes through `maknae-proxy`, goes through `maknae-proxy` (chapter 5), so the host needs it running, with the `_maknae-proxy` account the main package creates. On macOS the helper refuses to start (`tool execution is not built on macOS (#478)`). Its site settings are `/etc/maknae-launch/launch.yaml` (configuration reference §2.11).

### Prerequisites

The host meets [Requirements](requirements.md), including its rows for tool launches: cgroup v2 with delegation and swap accounting, Podman, crun, cosign, Landlock, and for the mode you choose either `user.max_user_namespaces` above `0` with subordinate ids (rootless) or, for rootful on a kernel before 6.5, SELinux enforcing. This chapter also needs:

- `maknae` installed and enrolled (chapter 4), with `maknae-proxy` running (chapter 5).
- A site key for the image checks (step 9) and the registry your tools' images come from.

### 1. Install the package

The helper ships in its own package, `maknae-launch`, built beside `maknae` (an RPM subpackage of the same spec, and a second `.deb` from `build-deb.sh`). It requires `maknae` of the same version, so install both together:

```bash
sudo dnf install ./maknae-<ver>-1.el10.x86_64.rpm ./maknae-launch-<ver>-1.el10.x86_64.rpm   # RHEL, Rocky
sudo apt install ./maknae_<ver>-1_amd64.deb ./maknae-launch_<ver>-1_amd64.deb               # Debian
```

It depends on Podman `5.4.0` or later, `crun`, `passt` (which provides `pasta`), `netavark`, `aardvark-dns`, `catatonit`, on Debian also `uidmap`, and on Enterprise Linux `container-selinux`. It recommends cosign `2.5.0` or later, which the SBOM check needs (step 9); a host that does not install weak dependencies (`install_weak_deps=False` in `dnf.conf`, `--no-install-recommends` with apt) must install cosign itself.

| Path | Owner and mode | What it is |
|---|---|---|
| `/usr/bin/maknae-launch` | `root:root 0755` | the helper |
| `/usr/libexec/maknae/maknae-confine` | `root:root 0755` | every tool's entrypoint, a static binary that applies the launch's Landlock ruleset and seccomp filter (step 7); `maknae_confine_exec_t` under SELinux |
| `/usr/lib/systemd/system/maknae-launch@.service` | `root:root 0644` | the unit template for agents' helpers; the package starts no instance |
| `/usr/lib/systemd/system/maknae-launch-order@.socket`, `maknae-launch-relay@.socket` | `root:root 0644` | an agent's helper's order and relay sockets, `/run/maknae-launch-order/<uid>.sock` and `<uid>-relay.sock`, `root:_maknae 0660`, on which only the kernel orders it; they start with the helper |
| `/usr/libexec/maknae/maknae-tool-run` | `root:root 0755` | the root runner for `runtime.mode: rootful` (step 13); `maknae_tool_run_exec_t` under SELinux |
| `/usr/lib/systemd/system/maknae-tool-run.socket`, `maknae-tool-run-relay.socket`, `maknae-tool-run.service` | `root:root 0644` | the people's runner, which the kernel orders on `/run/maknae-tool/run.sock` and `relay.sock` (step 13) |
| `/usr/lib/systemd/system/maknae-tool-run-agent.socket`, `maknae-tool-run-agent-relay.socket`, `maknae-tool-run-agent.service` | `root:root 0644` | the agents' runner, which the kernel orders on `/run/maknae-tool/run-agents.sock` and `relay-agents.sock` (step 13) |
| `/usr/lib/systemd/user/maknae-launch.service` | `root:root 0644` | a person's helper, run by the person's own user manager (step 2) |
| `/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf` | `root:root 0644` | delegates the `cpu`, `memory` and `pids` controllers to every user manager, so a person's helper's bounds apply (step 4) |
| `/etc/maknae-launch/` | `root:root 0755` | the site launch settings, readable by every account that launches |
| `/etc/maknae-launch/launch.yaml` | `root:root 0644` | the site settings, kept on upgrade (`%config(noreplace)`, a Debian conffile) |
| `/etc/maknae-launch/keys/` | `root:root 0755` | the public image keys (step 9) |
| `/usr/share/selinux/packages/targeted/maknae_launch.pp.bz2` | RPM only | the SELinux module `maknae_launch`, installed at priority 200 |
| `/etc/fapolicyd/trust.d/maknae-launch` | RPM only | fapolicyd trusts `/usr/bin/maknae-launch`, `maknae-confine` and `maknae-tool-run` through the rpm database |
| `/usr/lib/systemd/system/maknae-launch@.service.d/maknae-launch-runtime.conf` | DEB only | moves Podman's runtime folder under `/run/user/<uid>` (step 3) |
| `/usr/lib/systemd/system/maknae-launch-runtime@.service` | DEB only | removes that folder once the helper has stopped (step 3) |
| `/etc/apparmor.d/usr.libexec.maknae.maknae-tool-run` | DEB only | the runner's AppArmor profile, loaded by `postinst` (step 13) |
| `/etc/apparmor.d/maknae-tool-relay` | DEB only | the rootful relay's AppArmor profile, loaded by `postinst` (step 13) |

An agent's helper unit creates `/run/maknae-launch/<uid>/` (`RuntimeDirectory=`, `0700`) and `/var/lib/maknae-launch/<uid>/` (`StateDirectory=`, `0700`) when it starts. A person's helper unit creates `/run/user/<uid>/maknae-launch/` and `~/.local/state/maknae-launch/` (both `0700`). The main package's `sensitive.yaml` lists `/run/maknae-launch`, `/var/lib/maknae-launch`, `/run/user/*/**` and `~/.local/state/maknae-launch`, so no file verb reaches them, whatever a role grants. A workspace mount masks every `sensitive.yaml` entry beneath its root, so a mount of `~/.local` masks the helper's image store from the tool.

**People logged in during the first install (Enterprise Linux).** A user manager that was already running when the package installed the `user@.service` drop-in does not enable the `cpu` controller, so that person's helper refuses to start (`the helper's cgroup cannot be set up`) until every session of theirs has ended and they log in again. The package does not re-execute running user managers: measured on Rocky 9, a re-executed user manager of a person mapped to `staff_u` or `user_u` fails to execute its own binary (`Failed to execute our own binary /usr/lib/systemd/systemd: Permission denied`) and ends, taking every user service of that person with it. An unconfined person may run `systemctl --user daemon-reexec` instead of logging in again. Debian delegates `cpu` to user managers already. On an RPM host `%post` loads the module, labels `tcp/9798`, the relay port, `maknae_relay_port_t`, and relabels the helper's paths. Check them:

```bash
sudo semodule -l | grep -x maknae_launch
sudo semanage port -l | grep -E 'maknae_(relay|proxy)_port_t'
ls -Zd /etc/maknae-launch /usr/bin/maknae-launch
```

Then, for each enrolled agent, run `sudo maknae enroll agent <id> --refresh-access`. Enrollment binds an agent's helper to the agent only on a host where `/usr/lib/systemd/system/maknae-launch@.service` exists and `runtime.mode` is `rootless`, and otherwise removes the binding and stops the helper ([Enroll an Agent Daemon](#enroll-an-agent-daemon)), so run it again after installing or removing `maknae-launch`.

**Upgrade.** Upgrading `maknae-launch` try-restarts both runners (`maknae-tool-run.service`, `maknae-tool-run-agent.service`) and leaves their sockets enabled or disabled as the site set them. It restarts every running helper onto the new binary, which ends every launch they run: agents' helpers with `systemctl try-restart 'maknae-launch@*.service'`, and each person's helper in each running user manager with `systemctl --user -M <uid>@ daemon-reload` and `try-restart maknae-launch.service`. A helper that is not running stays stopped. A helper that fails to restart, or user managers that cannot be listed, are named in one line, and the upgrade completes.

**Removal.** Removing `maknae-launch` (`dnf remove`, `apt remove`) first masks both helper units until reboot, so no helper unit can start while the package goes (a person who runs `/usr/bin/maknae-launch` by hand, or under another unit name, is not stopped by the mask, and that helper outlives the removal): the agents' template (`systemctl mask --runtime maknae-launch@.service`) and a person's unit in every user manager (`systemctl --global mask --runtime maknae-launch.service`). It refuses to continue unless `systemctl show -P LoadState maknae-launch@0.service` then reads `masked`: a full copy of the template in `/etc/systemd/system/maknae-launch@.service` outranks a runtime mask, so with one present the removal lifts both masks, aborts before it stops anything and says so. It then reloads each running user manager and refuses to continue unless each reads the person's unit `masked` (`systemctl --user -M <uid>@ show -P LoadState maknae-launch.service`): a copy of the unit in that person's `~/.config/systemd/user` outranks the mask, so with one present the removal lifts both masks, reloads each manager, aborts before it stops anything and names the uid. It then stops the person's helper in each manager (`systemctl --user -M <uid>@ stop maknae-launch.service`) and reads it back stopped, stops every `maknae-launch@*` instance, and on a Debian host every `maknae-launch-runtime@*` instance. Each stop ends every launch that helper runs. It aborts, naming the helpers, when a stop, a listing or a read fails or a helper still runs; an aborted removal lifts both masks again and reloads each user manager. On an RPM host it then deletes each `maknae_relay_port_t` label and removes the module. Once the package's files are gone it lifts both masks, so a reinstall in the same boot can start helpers; if that fails it says so, and `sudo systemctl unmask --runtime maknae-launch@.service` and `sudo systemctl --global unmask --runtime maknae-launch.service` lift them. Once every helper has stopped, and not before, it stops and disables both runners and their sockets (`systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket maknae-tool-run.service maknae-tool-run-agent.service`) and removes `/var/lib/maknae-tool-run/sockets-enabled`; an aborted removal leaves the runners as they were. When that disable fails, the removal re-enables the sockets if the package had enabled them, lifts both masks, keeps the record and aborts. It leaves `/var/lib/maknae-tool-run/` (the runners' image stores, volumes and gates), `/var/lib/maknae-launch/<uid>/` (each agent helper's image store, volumes and state), an empty `/run/maknae-launch`, and each person's `~/.local/state/maknae-launch/` and `/run/user/<uid>/maknae-launch/` (the second goes when the person's last session ends). `apt purge maknae-launch` removes the first three; on an RPM host remove them by hand when no helper will run again, and a person removes their own. Removal also leaves each enrolled agent's launch drop-ins in `/etc/systemd/system` (`maknae-agent@<id>.service.d/maknae-launch.conf` and `maknae-launch@<uid>.service.d/maknae-agent.conf`), so the agent still wants a helper that no longer exists: run `sudo maknae enroll agent <id> --refresh-access` for each agent, which removes both drop-ins on a host without the template or in `runtime.mode: rootful`.

**A `launch.yaml` under `/etc/maknae`.** The launch settings were read from `/etc/maknae/launch.yaml` before this package. No package installed that file, so an upgrade leaves one a site created where it was, and `maknaed` refuses to start while it exists, naming `/etc/maknae-launch/launch.yaml`. Move its settings there (a registry `tls` section names no file now, step 10), then delete the old file.

### 2. Who starts a helper, and when

- **An agent's helper** is started by systemd, never by the agent, and only on a `runtime.mode: rootless` host. Enrollment writes two drop-ins: `maknae-agent@<id>.service.d/maknae-launch.conf` makes the agent want `maknae-launch@<uid>.service` and its two sockets and start after the helper, and `maknae-launch@<uid>.service.d/maknae-agent.conf` binds the helper to the agent (`BindsTo=`), starts it after the agent's network fence, lets it write the agent's home, loads the helper's own identity key, with which it asks `maknaed` for its leaf (`LoadCredentialEncrypted=maknae-helper-identity-key:/etc/maknae/private/helper-<id>-identity-key.cred`), and keeps it running and names its agent (`MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent <id>`, `Restart=always` after 10 s, at most five starts in ten minutes). The helper takes its orders only from the kernel, on `/run/maknae-launch-order/<uid>.sock` and `<uid>-relay.sock` (`root:_maknae 0660`), which systemd binds for it. On a `rootful` host enrollment writes neither drop-in, removes both and stops the helper. So the helper starts at enrollment and whenever the agent starts, and stopping the agent stops its helper with it. A helper that fails costs the agent its tool launches, not the agent. [Enroll an Agent Daemon](#enroll-an-agent-daemon) step 3 has the details, among them how to clear the start limit.
- **A person's helper** is a systemd user service, `maknae-launch.service`, run by the person's own user manager as the person, never by the system manager and never as root. It is started at `maknae login`, which runs `systemctl --user start --no-block maknae-launch.service` after storing the token, in the default job mode. A start that is refused prints one line, `maknae: the launch helper maknae-launch.service did not start; …`, and the login still succeeds. A person's front end connects to its helper at its first tool launch, never earlier, so a run that launches no tool neither starts nor waits for one. If no helper is listening then, it starts it the same way and waits up to 10 seconds for it to listen, ending the wait early once `systemctl --user show` reads the unit `failed` with no start job still queued; when nothing answered it prints one line, `maknae: the launch helper maknae-launch.service was started and did not answer; …`, and the launch is refused. It does not try again for 60 seconds after a start that was refused or never answered. A host without `/usr/lib/systemd/user/maknae-launch.service` is not asked, and says nothing.
- **A user manager is required.** `systemctl --user` reaches the user manager through `$XDG_RUNTIME_DIR/systemd/private`. A login over SSH or at a console has one; a shell from `su` or `sudo` has no `XDG_RUNTIME_DIR`, and there the front end starts nothing and prints one line: `maknae: tool launches need a login session with a systemd user manager (…); log in over SSH or at a console, not through su or sudo`. A user manager, and so a person's helper with every launch it runs, stops when the person's last session ends, unless the account lingers (`loginctl enable-linger`).
- **Only the person's own helper.** Before it connects, the front end checks the socket path from `/` down: every directory on the way must be owned by root or the person and writable by no one else, and the socket must be the person's own; anything else is refused and nothing is started. After it connects, it reads the peer's uid (`SO_PEERCRED`) on the control connection and on every launch connection, and refuses a helper that runs as anyone else. The helper checks the connecting uid the same way.
- **A person controls their own helper, by design.** A person may override their helper with a drop-in in `~/.config/systemd/user/maknae-launch.service.d/`, or replace it with a unit of the same name in `~/.config/systemd/user/`: change `ExecStart=` or `Environment=`, raise its limits, or mask it. The front end trusts whatever process of the person's own uid holds the socket. This gives the person nothing their account does not already have: they could run the same tool as any installed application. The helper's controls (its SELinux domain, the relay, the image signature and SBOM checks, the swap and memory-lock refusals) bound what the model and a tool Maknae launches for it can do, not the person. A person cannot reach another person's helper or an agent's, and an agent's helper is a system unit the agent cannot change.
- **Idle exit.** A person's front end holds a connection to its helper while it runs. A person's helper exits 5 minutes after the last connection closes with no launch running, and the next front end that launches starts it again.
- **Restarts.** A helper that exits with a failure is restarted by systemd (`Restart=on-failure`; an agent's, `Restart=always`). A launch running in a helper that dies ends with it, and the front end reconnects at its next launch.

**Checking a person's helper.** As the person, in a login session:

```bash
systemctl --user start maknae-launch.service
systemctl --user status maknae-launch.service
ps -eZ | grep maknae-launch        # on an SELinux host: <user>:<role>:maknae_launch_user_t
```

A person may stop or restart only their own helper, as with any of their user services; no one else's user manager is reachable to them. Measured on Rocky 9 for an unconfined person, a person mapped to `staff_u` and one mapped to `user_u`, and on Debian 13 for an unconfined person: the helper starts in the person's user manager and launches run, plain and through the relay. On Rocky 9 a second person's front end pointed at the first person's socket is refused: `NoHelper` through the `0700` runtime directory, and `Refused` by the peer-uid check once root had opened the directories to it.

**Subordinate ids.** Rootless Podman maps each container's users through the account's ranges in `/etc/subuid` and `/etc/subgid`. Give every person and agent account that launches a range in both files (step 9); `useradd` gives one to a regular account on most distributions, and not to a system account.

### 3. The runtime directory on tmpfs

The helper is started as `maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]`. A person's helper binds its socket, `launch.sock`, in the socket directory, which is the runtime directory when `--socket-dir` is not given, and exits after five minutes with no connection and no running launch; `--no-idle-exit` keeps it up. An agent's helper binds no socket, and refuses to start when it is given `--socket-dir`: it serves the kernel's orders on the two sockets its unit passes it, named `order` and `relay`, and admits only `maknaed` on them. Give every directory as a canonical absolute path with no symbolic link, `.`, `..` or repeated `/` on the way: the helper compares each with the path the kernel reports for the directory it opened, and refuses to start when they differ, naming the real path to give instead. The runtime directory must be on tmpfs, owned by the helper's uid, with no group or other permission (`0700`), and the socket directory needs the same owner and mode.

An agent's unit runs `/usr/bin/maknae-launch --runtime-dir ${MAKNAE_LAUNCH_RUNTIME_DIR} --state-dir /var/lib/maknae-launch/%i $MAKNAE_LAUNCH_FLAGS`, so an agent's helper keeps its runtime files in `/run/maknae-launch/<uid>/` (on Debian, `/run/user/<uid>/maknae-launch`) and binds no socket. Do not override `ExecStart`; to change the flags, set `MAKNAE_LAUNCH_FLAGS`, as enrollment does for an agent. A person's unit runs `/usr/bin/maknae-launch --runtime-dir %t/maknae-launch --state-dir %S/maknae-launch`, so a person's socket is `/run/user/<uid>/maknae-launch/launch.sock`, where `maknae` looks for it, and their state directory is `~/.local/state/maknae-launch/`. The person's unit keeps its runtime directory when the helper stops (`RuntimeDirectoryPreserve=yes`): Podman leaves files there owned by the person's subordinate ids, which the user manager cannot remove, and `/run/user/<uid>` goes when the person's last session ends.

- **RPM host:** an agent's runtime directory is `/run/maknae-launch/<uid>/` too.
- **Debian host:** the package's drop-in `maknae-launch@.service.d/maknae-launch-runtime.conf` sets an agent's runtime directory to `/run/user/<uid>/maknae-launch/`, because Debian's AppArmor profile for `pasta` lets it write only under `/run/user/<uid>/`, `/tmp` and the home: with the runtime directory under `/run/maknae-launch`, every networked launch fails with `pasta failed with exit code 1: Couldn't open PID file …/rootless-netns-conn.pid: Permission denied`, and AppArmor logs no denial. The drop-in makes the helper require `maknae-launch-runtime@<uid>.service`, which requires `user-runtime-dir@<uid>.service`. That unit runs as the agent (`User=%i`) and removes `/run/user/<uid>/maknae-launch/` through `podman unshare`, since Podman leaves files there owned by the agent's subordinate ids, once the helper is neither running nor waiting to restart and every process it started has exited, whether it was stopped, failed or was killed. An agent's `/run/user/<uid>` lasts until reboot, so without that removal a uid reused later would find the last owner's launch folders there.

On a systemd host `/run` and `/run/user/<uid>` are tmpfs:

```bash
findmnt -no FSTYPE -T /run      # tmpfs
findmnt -no FSTYPE -T /run/user/$(id -u)      # tmpfs, on Debian
```

The state directory (`/var/lib/maknae-launch/<uid>/` for an agent, `~/.local/state/maknae-launch/` for a person) has the same owner and mode rule, but belongs on persistent storage. It holds the invocation ids already used, which must survive a reboot, the image store and the volumes, and never a credential.

### 4. Resource bounds and the unit's hardening

Every launch runs in a child cgroup of its helper's unit (`Delegate=yes`), so the unit's limits bound every tool, an entry with no `resources` included. A person's unit and the agents' template ship the same limits, per helper, so per person or agent. A person's limits are applied by their user manager, which can apply `CPUQuota=` only because the package's `user@.service` drop-in delegates the `cpu` controller to it (Enterprise Linux 9 delegates only `memory` and `pids` by default):

| Setting | Shipped | What it bounds |
|---|---|---|
| `MemoryMax=` | `4G` | the helper, Podman and every running tool of that uid together |
| `MemorySwapMax=` | `0` | no swap for any of them: a rootless helper whose unit's `memory.swap.max` does not read `0` refuses to start. In rootful mode the helper runs no tool; both runner units set `MemorySwapMax=0` too, the runner refuses to start unless its unit's `memory.swap.max` reads `0`, and it writes `memory.swap.max` 0 to each uid's and each launch's cgroup and refuses the launch if it cannot |
| `CPUQuota=` | `200%` | two CPUs' worth |
| `TasksMax=` | `4096` | processes and threads; each container also has `--pids-limit=1024` |

`OOMPolicy=continue` keeps the helper running when the kernel kills a process in it: measured on Rocky 9, six concurrent 1 GB allocations in one tool were cut by the kernel's memory-cgroup OOM killer inside that launch's cgroup, the helper kept its process and restart count, and a second tool running beside it completed. The same allocations in a person's helper (`staff_u`) were cut with `oom_memcg=/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/maknae-launch.service`, and four busy loops in one tool used 2.0 CPUs on a 4-CPU host, throttled. An entry's own `resources` narrow a launch further and never widen it.

To change an agent's limits, write a drop-in for the template, or a per-uid one for a single agent (`/etc/systemd/system/maknae-launch@<uid>.service.d/`). For every person's helper, write it for the user unit in `/etc/systemd/user/maknae-launch.service.d/`; it applies at each helper's next start, after `systemctl --user daemon-reload` in a running session. A person may also write their own in `~/.config/systemd/user/maknae-launch.service.d/`, and the user manager applies it: the limits bound the person's own resources, not a boundary between people. For agents:

```bash
sudo install -d -m 0755 /etc/systemd/system/maknae-launch@.service.d
sudo tee /etc/systemd/system/maknae-launch@.service.d/50-bounds.conf >/dev/null <<'EOF'
[Service]
MemoryMax=8G
CPUQuota=400%
TasksMax=8192
EOF
sudo systemctl daemon-reload
systemctl show -p MemoryMax,CPUQuotaPerSecUSec,TasksMax maknae-launch@<uid>.service
```

These drop-ins bound rootless launches only. A rootful launch's bounds are fixed in the runner (`LAUNCH_LIMITS`), and a drop-in for a helper unit does not change them.

A helper takes the new limits when it next starts; restarting a running one (`sudo systemctl restart maknae-launch@<uid>.service`) ends its running launches.

An agent's unit also sets `LimitCORE=0`, `ProtectSystem=strict` (the system is read-only to the helper apart from its own directories, `/home`, and for an agent the agent's home) and `PrivateTmp=yes`. It does not set `NoNewPrivileges=`, and must not: rootless Podman runs the setuid `newuidmap` and `newgidmap`, which lose their privilege under it, and on an SELinux host the transition into the helper's domain is refused under it. For the same reason it sets none of `SystemCallArchitectures=`, `LockPersonality=`, `RestrictRealtime=`, `ProtectClock=` and `ProtectKernelModules=`: measured on Rocky 9, each of them alone makes systemd apply `NoNewPrivileges`, the helper then runs in `init_t`, and it refuses to start (`… ~/.maknae cannot be read`). Do not add them in a drop-in on an SELinux host. `ProtectKernelTunables=` and `ProtectHostname=` keep the helper from starting on Rocky 9 and break every launch on Debian 13, and `ProtectKernelLogs=` breaks every launch on Debian 13.

A person's unit sets `LimitCORE=0`, `UMask=0077` and `KeyringMode=private`. A user manager runs without privilege, so measured on Rocky 9 (systemd 252) in a `staff_u` person's user manager: `ProtectSystem=strict`, `ProtectSystem=full` and `ProtectHome=read-only` are accepted and not applied (the helper's root stays read-write); `PrivateTmp=yes` fails the start (`Failed to run 'start' task: Permission denied`); `PrivateUsers=yes` maps the helper's view of root-owned files to `nobody` and it refuses to start (`owned by 65534, require 0: /etc/maknae-launch/launch.yaml`); and `NoNewPrivileges=yes`, `LockPersonality=`, `RestrictRealtime=`, `SystemCallArchitectures=`, `RestrictSUIDSGID=`, `ProtectKernelTunables=` and `PrivateDevices=` each keep the helper out of its SELinux domain, and it refuses to start (`the state directory cannot be opened`). So the person's unit carries none of them; its containment is its SELinux domain, its uid and its bounds.

**SELinux (RPM hosts).** An agent's helper runs as `maknae_launch_t`, entered from `init_t`; a person's runs as `maknae_launch_user_t`, entered from their user manager's domain, which is their login domain, so it runs as `<user>:<role>:maknae_launch_user_t` (for example `user_u:user_r:maknae_launch_user_t`). Podman, conmon, crun, pasta, cosign and the relay run in the helper's domain with it. A helper refuses to start in the other one's domain, and neither domain may transition into the other. A person is `user_u:user_r:user_t` by default, and that is all the helper needs: no role beyond `user_r` is required. `staff_t` is the domain for administrators and people with `sudo`, and `unconfined_t` where a site leaves people unconfined; both work, with the same rules. The user manager creates the person's runtime and state directories as `maknae_launch_user_runtime_t` and `maknae_launch_user_state_t`, which the person may write and remove; an agent's helper directories and socket are other types, which a person's login domain cannot search or write. The person may signal their own helper, never `ptrace` it. An agent's containers run as `system_u:system_r:maknae_tool_t`; a person's keep the person's SELinux user and role (for example `staff_u:staff_r:maknae_tool_t`), each with its own MCS pair inside the person's range, or at `s0` for a person cleared to `s0` only. Podman creates a container's files with its `system_u` mount label, which is why a person's helper domain is exempt from the user-identity constraint for objects (`can_change_object_identity`); an agent's helper, whose own user is `system_u`, is not. Either may still transition only to `maknae_tool_t`. Its TCP connections may reach only ports labelled `maknae_proxy_port_t`; an agent's helper may also reach `auth_port_t`, which the base policy's `daemons_use_tcp_wrapper` boolean grants every system daemon. So a registry that names a loopback auth realm or redirect is refused at connect, with an AVC, and no request reaches the loopback listener. A tool may use the workspace's own type (`user_home_t` for a person, `maknae_agent_home_t` for an agent), the launch's tmpfs and image files, and the relay port, and nothing else of the home; nothing is relabelled. `maknae_agentd_t` may not reach the helper's socket, signal, ptrace or replace the helper, or write its files. Any login domain may connect to a person's launch socket: the `0700` runtime directory and both ends' check of the peer's uid keep each person to their own helper. Measured on Rocky 9 and Rocky 10 for an unconfined person and for people mapped to `staff_u` and `user_u`, through the installed packages: the helper runs in `maknae_launch_user_t`, a signed image is pulled and verified and an unsigned one refused, launches run as the person's `maknae_tool_t`, the workspace is written, a proxied launch reaches its registry through `maknae-proxy`, a direct connection from the tool is refused, and a stop removes the launch, with no AVC other than those the policy silences and the tool's refused direct connection. The package's erase and upgrade reach a confined person's user manager with `systemctl --user -M <uid>@` as `rpm_script_t`, which the base policy allows; the same command typed in an unconfined administrator's shell gets `Transport endpoint is not connected` from a `staff_u` or `user_u` person's manager.

**AppArmor (Debian hosts).** No AppArmor profile confines the helper or its containers: the helper runs unconfined, and rootless Podman starts each container as `crun (unconfined)`. A tool's containment there is the user namespace, the mount namespace, the relay as its only route and, for an agent, the agent's nftables fence. Nothing on a Debian host keeps a process of the helper's own uid from tampering with the helper.

### 5. Swap: none, zram, or encrypted

At every start the helper reads `/proc/swaps`. It refuses to start while any active swap device is unencrypted, unless `launch.yaml` admits it (step 7). It checks swap only at start: a `swapon` after start is not seen until the next start. A device counts as encrypted only when `/proc/swaps` lists it as a `partition` and it is one of these:

- **zram with no writeback device.** Its pages stay in RAM. A zram device can be given a writeback device (`backing_dev`, or zram-generator's `writeback-device=`), and the kernel then writes idle or incompressible pages to that block device in clear text. So zram counts only when `/sys/block/zram<n>/backing_dev` reads `none`, or is absent because the kernel was built without writeback support. A writeback device, or an attribute the helper cannot read, makes it unencrypted.
- **dm-crypt.** A device-mapper device whose uuid (`/sys/block/dm-<n>/dm/uuid`) starts with `CRYPT-LUKS1-`, `CRYPT-LUKS2-`, `CRYPT-PLAIN-`, `CRYPT-TCRYPT-`, `CRYPT-BITLK-` or `CRYPT-LOOPAES-`.
- **A device-mapper device whose underlying devices all count.** The helper checks them to a depth of eight. So a swap logical volume in an LVM volume group on LUKS (LVM on LUKS) counts as encrypted.

Everything else is unencrypted:

- a plain partition;
- a dm-integrity or dm-verity device;
- a volume group with any leg that is not encrypted;
- **any swap file**, even on an encrypted file system, because `/proc/swaps` does not say what lies beneath a file. Ubuntu's subiquity-based encrypted installs (Server, and Desktop from 23.10) use `/swap.img`, so they are refused until you change it. Older desktop installs used an LVM-on-LUKS swap volume, which passes.

Check what is active, and what lies beneath each device:

```bash
cat /proc/swaps                         # Type column: partition or file
cat /sys/block/zram0/backing_dev        # none (or no such file) for a RAM-only zram device
lsblk -s -o NAME,TYPE /dev/dm-0         # the stack beneath a device-mapper swap device
cat /sys/block/dm-0/dm/uuid             # CRYPT-LUKS2-… is encrypted; CRYPT-INTEGRITY-… is not
```

On a GPT disk, `systemd-gpt-auto-generator` activates a partition of the Linux swap type even when `/etc/fstab` does not name it. It acts only on the disk that holds the root partition, and only when the boot loader reports that disk. After removing or replacing a swap partition, check `cat /proc/swaps` after the next boot. If such a partition still appears, change its partition type, or add `systemd.gpt_auto=0` to the kernel command line, which turns the generator off. `systemd.swap=0` and `sudo systemctl mask swap.target` disable every swap unit, the `/etc/fstab` dm-crypt swap below included, so use them only for a host with no swap.

To meet the rule, do one of these:

- **No swap.** Run `sudo swapoff -a`, then remove the swap lines from `/etc/fstab`, and for a swap file delete the file. Before rebooting, do the boot cleanup below.
- **zram with no writeback device.** Use systemd's zram generator (packaged as `zram-generator` on Fedora and `systemd-zram-generator` on Debian and Ubuntu) without a `writeback-device=` line, and remove any disk swap as above.
- **dm-crypt swap with a new random key at every boot.** Add a line to `/etc/crypttab`, naming the partition by a stable identifier. The `swap` option re-creates the swap area on every boot, so check that the identifier names the partition you mean:

  ```
  cryptswap  /dev/disk/by-partuuid/<partuuid>  /dev/urandom  swap,cipher=aes-xts-plain64,size=512
  ```

  Then point `/etc/fstab` at the mapped device:

  ```
  /dev/mapper/cryptswap  none  swap  defaults  0  0
  ```

  The mapped device's uuid starts `CRYPT-PLAIN-`. Its key is new at every boot, so nothing can resume from it: do the boot cleanup below before rebooting.
- **LVM on LUKS.** A swap logical volume in a volume group on LUKS already counts.

**Boot cleanup, before you reboot.** The initramfs and the kernel command line may still name the old swap device: as the hibernation resume device (`resume=`), or, for a swap logical volume, as a volume to activate at boot (`rd.lvm.lv=<vg>/<swap lv>` on EL). A boot that waits for a device that is gone, or can no longer be opened, can hang. Remove those references, then rebuild the initramfs:

- **EL (Rocky, RHEL, Fedora).** Remove the arguments with `sudo grubby --update-kernel=ALL --remove-args="resume rd.lvm.lv=<vg>/<swap lv>"`, and remove any `resume=` from `/etc/dracut.conf.d/*.conf`. Check `/etc/default/grub` too: `GRUB_CMDLINE_LINUX` is applied to kernels installed later. On EL9 and later, also remove them from `/etc/kernel/cmdline` if it is present. Then `sudo dracut -f --regenerate-all`.
- **Debian and Ubuntu.** Remove `resume=` from `GRUB_CMDLINE_LINUX` and `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` and in any `/etc/default/grub.d/*.cfg`, then run `sudo update-grub`. Set `RESUME=none` in `/etc/initramfs-tools/conf.d/resume`, then run `sudo update-initramfs -u -k all`. Prefer this to deleting the file, above all on a host with random-key dm-crypt swap: without it, initramfs-tools may choose a resume device by itself.

Check with `cat /proc/cmdline` after the reboot.

### 6. Hibernation off

A hibernation image writes RAM to disk, the locked pages that hold credentials included. The helper does not check this: it is a control the host provides. Turn hibernation off:

```bash
sudo systemctl mask hibernate.target hybrid-sleep.target suspend-then-hibernate.target
systemctl is-enabled hibernate.target      # masked
```

Then remove the resume device as in step 5's boot cleanup: `resume=` on the kernel command line, `/etc/initramfs-tools/conf.d/resume` or the dracut configuration, and rebuild the initramfs. A resume device that is left there points the initramfs at a swap device the host no longer uses for hibernation.

### 7. `launch.yaml`

The package installs `/etc/maknae-launch/launch.yaml`, `root:root 0644`. It holds no secret, and every account that launches reads it; the helper refuses to start on a file that is not owned by root or is writable by group or other. `maknaed` reads the same file at start and at each reload (configuration reference §2.11). The shipped file:

```yaml
schema_version: 1
swap:
  allow_unencrypted: false
images:
  signature: true
  sbom: true
  keys: []
  lookaside: {}
runtime:
  mode: rootless
  landlock: required
  oci_runtime: crun
  oci_runtime_path: /usr/bin/crun
  conmon: /usr/bin/conmon
  helper_binaries: /usr/libexec/podman
```

On a Debian host `helper_binaries` is `/usr/lib/podman`, where Debian's Podman keeps its helper programs. With the file missing, the helper takes these values with `/usr/libexec/podman`.

- **Image checks are on by default.** Both `images.signature` and `images.sbom` are `true`, and `keys` is empty, so every launch is refused (`Image`) until step 9 gives the helper a key. To turn a check off for the site, set it to `false`; the helper then warns at every start, for example `maknae-launch: warning: the image sbom check is off in /etc/maknae-launch/launch.yaml images.sbom; images run unchecked`. An entry's own `image.verify` can still require a check the site turned off, and can never turn off one the site requires.
- **The runtime section** names the OCI runtime (`oci_runtime`, a name, and `oci_runtime_path`), `conmon` and Podman's helper-binaries directory. They are the paths the helper writes into Podman's generated `containers.conf`; Podman and cosign themselves are always `/usr/bin/podman` and `/usr/bin/cosign`. Each path, every link on the way to it and every directory above them must be owned by root and not writable by group or other, or the helper refuses to start. To use `runc`, set `oci_runtime: runc` and `oci_runtime_path: /usr/bin/runc`; the live suite runs under both.
- **Landlock.** Every container's entrypoint is `/usr/libexec/maknae/maknae-confine`, bound read-only at `/.maknae/maknae-confine`, with the launch's ruleset (in the launch's placed files: `0400` and the caller's in rootless mode, `root:<caller's group> 0440` in rootful mode) at `/.maknae/confine`. It applies a Landlock ruleset (read and execute everywhere, write only to `/tmp`, `/home/maknae`, `/dev/shm`, the workspace and volumes the entry mounts read-write and its ephemeral paths, TCP connect only to the relay for a proxied entry, and no other) and a seccomp filter that refuses every socket but Unix and TCP ones, and io_uring (a UDP socket fails with `Operation not permitted`), then runs the tool. With `runtime.landlock: required`, the default, a launch on a kernel older than Landlock ABI 6 (Linux 6.12) is refused before anything runs: `maknae-launch: launch <id> refused: this kernel's Landlock ABI <n> lacks <feature>, which the ruleset requires`. Set `recorded` only when you accept running on such a kernel without the features it lacks; each launch then journals `maknae-launch: launch <id>: runtime.landlock is recorded: this kernel's Landlock ABI <n> lacks <feature>, so the tool runs without it and what follows it`. Under `required`, `cat /sys/kernel/security/lsm` must list `landlock`; under `recorded` a kernel without it runs tools under seccomp alone. Rocky 9's kernel reports ABI 6 and Debian 13's 6.12 kernel does too. The ruleset records the ABI the helper planned on, and `maknae-confine` refuses, in either mode, a kernel that reports a lower one. A ruleset larger than 64 KiB is refused before anything runs (`maknae-launch: launch <id> refused: the ruleset is <n> bytes; the most is 65536`). `maknae-confine` reports a refusal on a pipe. The helper (the runner in rootful mode) creates it before `podman init` and runs `init` with `LISTEN_FDS=1` and the pipe's write end as descriptor 3, which Podman passes to the container's first process, `maknae-confine`. After `init` and before `start`, the helper checks that descriptor 3 of that process is the launch's pipe; when it is not, or cannot be read, it journals `maknae-launch: launch <id> refused: descriptor 3 of its first process <why>` and the launch does not start, at the runtime step `init`. `maknae-confine` takes descriptor 3 first; when it is closed or not a pipe, it prints `maknae-confine: descriptor 3 is not a status pipe: <why>` on the tool's standard error and exits `122` without running the tool, and the launch ends as code `122`. It closes the descriptor on exec and removes `LISTEN_FDS`, `LISTEN_FDNAMES` and `LISTEN_PID` from the environment, so neither the tool nor the proxy forwarder holds it. When `maknae-confine` refuses inside the container, it prints its reason on the tool's standard error, writes one byte naming the class of the refusal to the pipe (`spec`, or `missing` for a Landlock feature the kernel lacks) and exits `122`, a code Podman does not use (`125`, `126` and `127` are Podman's). The launch then ends not started with the code `confine`. Because the tool never ran, its standard error is `maknae-confine`'s own reason, and the helper (or runner) journals it: `maknae-launch: launch <id>: maknae-confine refused to start the tool (<class>): maknae-confine: <reason>`, with the launch's credential values redacted from the whole text before its last 512 bytes are kept. A person's helper then journals `maknae-launch: launch <id> not started: confine: "<class>"`, and for a launch the kernel orders the class is in its `launch.outcome` record. After every exit the helper reads one byte from the pipe without waiting, whatever the exit code or the error reading it. Only `maknae-confine` holds the pipe's write end, so any byte is a refusal: a byte that names no class ends the launch not started with the code `confine` and the class `unknown`. A tool that itself exits `122` leaves the pipe empty, so its launch ends as the tool's exit with code `122`, of which the model is given only the status, and the helper journals `maknae-launch: launch <id> exited 122 with no confine refusal class on its status pipe`. Under SELinux the tool may use the inherited descriptor but may not open a helper's or runner's pipe.
- **The runtime mode.** With `runtime.mode: rootless`, the default, each tool runs under the helper's own rootless Podman, which needs user namespaces: on a host whose `user.max_user_namespaces` is `0`, as the STIG sets it, the helper refuses to start with `user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful in /etc/maknae-launch/launch.yaml`. With `runtime.mode: rootful`, no launch helper runs: it refuses to start, and the kernel orders each launch from `maknae-tool-run`, which starts the container as root, with the tool as the caller's uid (step 13). Turned-off checks warn at every start in both modes. The helper never runs as root, in either mode.
- **The swap override.** Set `swap.allow_unencrypted: true` only when you accept that a credential can reach the swap device in clear text. The helper then starts, and at every start prints one line on standard error for each unencrypted device:

  ```
  maknae-launch: warning: swap /dev/sda3 is not encrypted; /etc/maknae-launch/launch.yaml swap.allow_unencrypted admits it
  ```

  The override decides only whether the helper starts. Tool launches never swap, in either mode: both helper units set `MemorySwapMax=0`, a rootless helper refuses to start with `the helper's unit lets its launches swap (memory.swap.max is "<value>"); its unit sets MemorySwapMax=0, which this host's systemd or kernel did not apply` if its unit's `memory.swap.max` is not `0`, and in rootful mode both runner units set `MemorySwapMax=0`, the runner refuses to start with `the runner's unit lets what it writes swap (memory.swap.max is "<value>"); its unit sets MemorySwapMax=0, which this host's systemd or kernel did not apply` if its unit's is not `0`, and it gives every rootful uid and launch cgroup `memory.swap.max` 0. A launch that reaches its memory bound is OOM-killed (exit `137`) instead of being pushed into swap.

`registries`, `images` and `runtime.landlock` apply from the next launch; `swap` and the rest of `runtime` only when the helper restarts.

### 8. Locked memory

Each launch locks the memory pages that hold the credentials it received. The copies made from them while it runs are not locked: among them are the forms (as they are, and in hex, percent and base64) that are kept until the launch ends, to redact the values from what Podman and `maknae-confine` say. The units that keep them set `MemorySwapMax=0` (step 7). A launch whose credentials cannot be locked under the helper uid's `RLIMIT_MEMLOCK` is refused, and nothing is launched. The worst case comes from three constants: `MAX_CONCURRENT_LAUNCHES` (16 launches at once), `MAX_CREDENTIALS` (16 slots, plus the proxy identity and the pull identity, so 18 values) and `MAX_SECRET_BYTES` (65,536 bytes a value). That is 16 × 18 × 65,536 = 18,874,368 bytes (18 MiB). A value that does not start on a page boundary spans one more page: with 4 KiB pages, 17 pages (69,632 bytes) each, so 16 × 18 × 69,632 = 20,054,016 bytes (19,584 KiB). Set the limit to at least 19,584 KiB (`ulimit -l` reports KiB; in the unit, `LimitMEMLOCK=` in a drop-in as in step 4). With 64 KiB pages a value spans up to two pages, so allow 36 MiB (36,864 KiB). Real credentials are far smaller, and the limit only needs to cover what is in flight at once.

`maknaed` locks the credentials of each run it relays to a runner or an agent's helper as well, up to `transport.relay_max_launches` runs at once ([configuration reference](configuration.md), `transport`). `maknaed.service` sets `LimitMEMLOCK=80M`, enough for the default of 32. If the limit is lower than `relay_max_launches` can pin, `maknaed` journals `maknaed: warning: RLIMIT_MEMLOCK is <limit> bytes, below the <needed> bytes that relay_max_launches = <n> can pin; launches past it are refused` at start, keeps serving, and refuses each run whose credentials cannot be locked. Raise `LimitMEMLOCK=` to at least `<needed>` in a drop-in for `maknaed.service` (`sudo systemctl edit maknaed`), or lower `relay_max_launches`.

### 9. The container runtime

At every start the helper runs `podman version`, `podman info` and, when the SBOM check is on or a site key is in `cosign` format, `cosign version`, each for at most 30 seconds, and refuses to start unless the host meets all of these.

- **Rootless Podman `5.4.0` or later**, at `/usr/bin/podman`. Docker and containerd are not supported. Older than `5.4.0`, or a pre-release of `5.4.0`, refuses; every later release, pre-releases included, starts. `podman info` must report `rootless: true`. The OCI runtime, `conmon` and the helper-binaries directory are those `launch.yaml`'s `runtime` section names (step 7).
- **catatonit**, at `/usr/libexec/podman/catatonit` or `/usr/bin/catatonit` (the `catatonit` package on Enterprise Linux, Debian and Ubuntu). Rootless Podman runs it as each launch's pause process, and the helper ends that process by its name when the launch ends; Podman's own fallback pause process has another name, so without catatonit start is refused. Podman looks for it at these two paths only, compiled into its rootless startup code: neither `launch.yaml` nor Podman's `helper_binaries_dir` (launch.yaml `helper_binaries`) changes where it is looked for. The one Podman will run must be a file the helper's uid may execute, and it, each link on the way to it (Rocky 10 ships `/usr/libexec/podman/catatonit` as a link) and every directory above them must be owned by root and not writable by group or other.
- **Subordinate ids for the helper's uid.** Rootless Podman maps the container's users through ranges in `/etc/subuid` and `/etc/subgid`, using the setuid `newuidmap` and `newgidmap` (the `shadow-utils` package on Enterprise Linux, `uidmap` on Debian and Ubuntu). Give the helper's account a range in both files, for example `sudo usermod --add-subuids 165536-231071 --add-subgids 165536-231071 <account>`, and check that `podman info` as that account lists more than one id under `idMappings`. Without them start is refused.
- **cgroup v2 with a delegated subtree.** The packaged unit sets `Delegate=yes`. At start the helper moves itself into a `helper` leaf of its unit's cgroup and enables the `cpu`, `memory` and `pids` controllers on the unit's cgroup, and each launch gets its own `launch-<id>` cgroup beneath it. A host on cgroup v1, or a unit without delegation, refuses start.
- **cosign `2.5.0` or later, in major version 2 or 3, at `/usr/bin/cosign`**, while the SBOM check is on (`images.sbom: true`, the default). Install your distribution's package (Debian 13 ships 2.5.0) or the upstream release, verifying it as cosign's own release documentation describes. With the SBOM check off, a tool entry with `image.verify.sbom: required` still turns it on for its own launches, so the helper also probes `cosign` whenever `images.keys` holds a `cosign` key: a cosign older than `2.5.0` or of another major version refuses start, and with none installed such an entry's launches are refused `Image`. A cosign that reports no release version (Debian's 2.5.0 reports `devel`) starts with a warning at every start. The same check runs again at the first launch whose `launch.yaml` needs cosign, and the version it finds is kept for the helper's lifetime. With the SBOM check off and no `cosign` key, `cosign` is never run.
- **No registry configuration of its own.** The helper's Podman reads `/etc/containers/registries.conf.d`, so a drop-in there can redirect a registry. The helper admits only a drop-in that holds an `[aliases]` table, as the stock `000-shortnames.conf` does. It must be in a root-owned file and directory that no group or other user can write, and it must be plain TOML: blank lines, comments, an `[aliases]` header, and key/value pairs whose values are plain double-quoted strings. Anything else refuses start and names the file and what it holds. A drop-in added after start is caught at the next launch.
- **Keys for the image checks.** Both image checks are on by default, so put at least one key in `/etc/maknae-launch/keys/` and name it in `images.keys` (configuration reference §2.11):
  - a `cosign` public key checks signatures and SBOM attestations;
  - a `gpg` public keyring, binary or armored, checks signatures only, and reads them from the `images.lookaside` URL named for the image's registry. For Red Hat's images, copy `/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release` into `keys/`; the lookaside is `https://access.redhat.com/webassets/docker/content/sigstore`.
  - Each key is a file directly in `/etc/maknae-launch/keys/`: a path anywhere else refuses the file. The file must be owned by root and not writable by group or other, with no symbolic link on the path. A private key is refused. With the SBOM check on and no `cosign` key, every launch is refused.

```bash
sudo install -o root -g root -m 0644 site.pub /etc/maknae-launch/keys/site.pub
```

Images must be signed in the format Podman reads, which cosign 3 does not write by default. Sign them as configuration reference §2.11 shows, with `--use-signing-config=false --tlog-upload=false --new-bundle-format=false`.

The helper's image store is under its state directory (`storage/`), and so is `pull-tmp/`, where a pull stages each layer before it is stored: give the state directory room for the largest image's compressed layers, beside the store. A pull goes through `maknae-proxy` at `proxy.address` (configuration reference §6.8), which must equal one of `proxy.yaml`'s `listen` entries; the shipped value of both is `127.0.0.1:9797`. A launch whose listener there is not owned by `_maknae-proxy` is refused `Runtime` before anything is pulled. Each pull `CONNECT` is a `proxy.connection.*` record with `origin: pull` in the audit trail. A launch that Podman refuses ends `NotStarted(Runtime)` or `NotStarted(Image)`, and neither the model nor the front end is shown what Podman wrote. A person's helper journals a `Runtime` refusal as `maknae-launch: launch <id> not started: runtime at <step>: "<Podman's error output>"`, its last 512 bytes with control characters replaced; for a launch the kernel orders, that text is in its `launch.outcome` record.

**fapolicyd.** On a host running fapolicyd, the RPM's trust file admits `/usr/bin/maknae-launch`, and Podman, crun and the other runtime programs are trusted through the rpm database. fapolicyd does not mediate the programs a tool runs inside its container (measured on Rocky 10): the image's signature and SBOM checks are the only gate on what a container runs.

### 10. Registry mirrors and TLS

A site that serves its images from its own registry sets `registries` in `launch.yaml` (configuration reference §2.11). For example, to serve every `docker.io` image from a Harbor on the LAN and never reach Docker Hub:

```yaml
registries:
  disable_default_endpoint: true
  mirrors:
    docker.io:
      endpoint: ["https://harbor.lab.example:5000"]
      rewrite:
        "^library/(.*)": "dockerhub/library/$1"
```

- **The mirror's port is reached through `maknae-proxy`.** `maknaed` adds `host:port` of each endpoint on a port other than 443 or 80 to the pull identity's sites, so no `proxy.yaml` change is needed. A registry on loopback is refused (`launch.yaml` refuses it by name), because Podman and cosign would reach it without the proxy.
- **Copy the attachments, not only the image.** The signature and SBOM checks read `sha256-<digest>.sig` and `sha256-<digest>.att` from the endpoint that serves the image. A pull-through cache that does not fetch them fails both checks: replicate them, for example with `cosign copy`, or sign the mirror's copy with the upstream name (`cosign sign --sign-container-identity docker.io/library/alpine ...`), because the signature policy stays keyed to the ref's own name.
- **Keep the default disabled when the mirror is the only source you trust.** With `disable_default_endpoint: true`, a pull whose mirrors all fail is refused; it never falls back to Docker Hub.
- **A login is sent to the ref's own registry only.** An entry's `image.credential` is never sent to a mirror, so a mirror that requires a login cannot be used until #765.
- **A private registry's CA goes in the host's system trust store**, the way every other host client trusts it: `/etc/pki/ca-trust/source/anchors/` and `sudo update-ca-trust` on Enterprise Linux, `/usr/local/share/ca-certificates/` (a `.crt` file) and `sudo update-ca-certificates` on Debian. Podman verifies the registry end to end through `maknae-proxy`'s tunnel against that store. `launch.yaml` names no TLS file: `ca_file`, `cert_file` and `key_file` are refused with `... is not a site setting`, and the helper writes no `certs.d`. Measured on Rocky 9: with the CA absent the pull is refused at the TLS handshake and no request reaches the registry; with it in the trust store, the same launch's pull reaches the registry.
- **A registry client certificate is the person's or agent's own credential** (#765), fetched with their own identity and never a site file. Until #765 delivers it, a registry that requires a client certificate cannot be pulled from.
- **Insecure endpoints are warned at each start and each launch.** An `http://` endpoint starts the helper, and each launch, with `maknae-launch: warning: /etc/maknae-launch/launch.yaml registries: <entry> is pulled from without TLS verification`. Prefer installing the registry's CA in the host trust store. `insecure_skip_verify: true` is refused for an entry that applies to an `https://` endpoint (a registry's own default included), because Podman would also fall back to plaintext HTTP there; unlike RKE2, it cannot skip verification of an `https://` registry.
- **A `registries` or `images` edit applies from the next launch.** The helper reads `launch.yaml` again at each launch; `swap` and `runtime` take effect only when the helper restarts. A file the helper refuses, or one deleted after the helper started, refuses each launch until it is fixed. An edit that adds an endpoint on a port other than 443 or 80 also needs `sudo systemctl reload maknaed`, because `maknaed` mints the pull identity's sites from its own read of the file.
- **Write each `image.ref` in the registry's canonical form.** `quay.io:443/a/b` is refused with `write 'quay.io'`, because Podman matches the mirror configuration by the registry's literal spelling.
- Host trust in `/etc/containers/certs.d` and `/etc/docker/certs.d` still applies to the helper's Podman.

To check, launch a tool whose image is mirrored and read the trail: the pull's records carry `origin: pull` and name the mirror's host and port, and no record names the registry the mirror stands in for.

### 11. What a refusal says

Each refusal is one line on standard error, which the journal keeps (an agent's in `journalctl -u maknae-launch@<uid>`, a person's in their own `journalctl --user -u maknae-launch.service`), `maknae-launch: refusing to start: <reason>`, and the exit status is 1. The table lists the refusals the helper words itself. An I/O error while reading a host fact (`/proc/swaps`, the runtime directory's file system, the account database) is printed as the operating system gives it:

| Reason | Fix |
|---|---|
| `unknown argument '<flag>'; usage: maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]` | Start the helper with `--runtime-dir`, `--state-dir` and optionally `--socket-dir`, `--no-idle-exit` and, for an agent, `--agent` only (step 3). |
| `<flag> needs a value` | Give the flag its directory. |
| `--socket-dir is a person's; an agent's helper binds no launch socket; usage: …` | An agent's helper serves the sockets its unit passes it; remove `--socket-dir` from `MAKNAE_LAUNCH_FLAGS` or the agent's drop-in. |
| `usage: maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]` | The runtime and state directories are required. |
| `<dir> is not on tmpfs; credentials may only be held in memory, so mount the runtime directory as tmpfs` | Step 3. |
| `swap <devices> is not encrypted; use zram or dm-crypt swap, or set swap.allow_unencrypted in /etc/maknae-launch/launch.yaml` | Step 5, or the override in step 7. |
| `launch.yaml: <reason>`, or an owner, mode or read error for `/etc/maknae-launch/launch.yaml` | Step 7 and configuration reference §2.11. |
| `the socket directory cannot be used (…); it must be owned by this uid and private to it`, or an owner or mode error for the socket directory | Make the socket directory the helper uid's own, mode `0700`. |
| `the --runtime-dir directory cannot be used (…); …`, or the same for `--socket-dir` or `--state-dir` | Make the directory the helper uid's own, mode `0700`. |
| `--runtime-dir <dir> is not the directory's real path; give <path>`, or the same for `--socket-dir` or `--state-dir` | Step 3: give the path it names. |
| `the state directory cannot be opened (…); it must be owned by this uid and private to it` | The same, for the state directory and the files in it. A state file that cannot be read is never reset: once the helper has started, a removed or replaced file refuses every launch until you investigate. |
| `<path> is held by a running helper; stop it before starting another` | One helper per uid. |
| `the state directory <dir> is held by a running helper; stop it before starting another` | One helper per state directory. |
| `uid <n> is in maknae-agents but no enrolled agent runs as it; …` | Enroll the agent, or remove the account from `maknae-agents`. |
| `the agent's client file cannot be read (…); re-enroll the agent` | An agent's helper reads the agent's client file and the CA pin under `/etc/maknae`, as `maknae-agentd` does. |
| `<home>/.maknae cannot be read (…); it must hold the configuration the maknae CLI uses` | A person's helper reads `~/.maknae` under the home in the passwd record, as `maknae enroll` writes it, and its CA pin in `~/.maknae/tls/`. It does not read `MAKNAE_CONFIG_DIR` or `$HOME`. On an SELinux host, the same refusal from a helper running in `init_t` means a drop-in added `NoNewPrivileges` or a directive that implies it (step 4). |
| `uid <n> has no usable home in its passwd record, …` | Give the account a home. |
| `this uid is in maknae-agents but its enrollment cannot be read: …` | An agent's helper reads its own `/etc/maknae/agents/<id>/enrollment.yaml`, through the ACL enroll grants the agent's account. Re-run `sudo maknae enroll agent <id> --refresh-access`, or check the file's ACL. |
| `uid <n> is in maknae-agents but no --agent was given; run sudo maknae enroll agent <id> --refresh-access` | The helper's drop-in predates `--agent`: run the refresh it names. |
| `--agent is only for an agent's helper` | A person's helper takes no `--agent`; remove it from the person's unit. |
| `--agent '<x>' is not an agent id` | Give the agent's id as enrollment names it. |
| `uid <n> has no account` | The helper's uid has no passwd record. Run the helper only as an account that exists. |
| an error naming `maknae-int-ca.crt` | The issuer pin: `/etc/maknae/tls/maknae-int-ca.crt` for an agent's helper, the public copy beside `seal.pub` (`/etc/pki/maknae/` or `/etc/ssl/maknae/`) for a person's. Both are first start's; run `sudo maknae first-start`, which rewrites a missing or changed copy. `the CA pin <path> cannot be trusted: …` means the file, or a directory above it, is not root-owned or is writable by group or others. |
| `the FIPS cryptographic provider is not active: …`, `the TLS provider does not match the crypto policy: …`, or another cryptography start-up error | The helper starts Maknae's cryptographic provider before it reads any configuration, as the other Maknae binaries do. The binary or its cryptographic library is not the one Maknae was built with: reinstall it. |
| `Podman <version> is older than 5.4.0; install Podman 5.4.0`, or `/usr/bin/podman is not installed; install rootless Podman; Docker and containerd are not supported` | Step 9. |
| `the helper runs as root or its Podman reports rootful; run the helper as its own uid, and to run tools under rootful Podman set runtime.mode: rootful in /etc/maknae-launch/launch.yaml` | Run the helper as the account's own uid. For rootful Podman, set `runtime.mode: rootful` (step 7). |
| `user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful in /etc/maknae-launch/launch.yaml` | Set `runtime.mode: rootful` (step 7), or allow user namespaces on the host. |
| `runtime.mode is rootful in /etc/maknae-launch/launch.yaml; maknae-tool-run starts every launch there, so no launch helper runs` | Nothing to fix on a rootful host: disable the helper units, or set `runtime.mode: rootless`. |
| `the host uses cgroup v1; boot it with the unified cgroup v2 hierarchy`, or `the helper's cgroup cannot be set up (…); run it as a systemd service with Delegate=yes on a cgroup v2 host` | Step 9. |
| `the registry drop-in <file> cannot be admitted (…); …` | Step 9. |
| `rootless Podman maps no subordinate ids for this uid; give it ranges in /etc/subuid and /etc/subgid, and install newuidmap and newgidmap` | Step 9. |
| `rootless Podman's pause process needs catatonit at /usr/libexec/podman/catatonit or /usr/bin/catatonit, …; install catatonit`, or `the catatonit Podman runs, <path>, cannot be trusted (…); …` | Step 9. |
| `the runtime path <path> cannot be trusted (…); …` | A path in `launch.yaml`'s `runtime` section, a link on the way to it or a directory above them is not root-owned, or is writable by group or other (step 7). Fix its owner or mode, or name another. |
| `the SBOM check is on but /usr/bin/cosign is not installed; install cosign 2.5.0 or later in major 2 or 3, or set images.sbom: false in /etc/maknae-launch/launch.yaml`, or `the SBOM check, which images.sbom or a cosign key in images.keys turns on, needs cosign 2.5.0 or later in major 2 or 3 but /usr/bin/cosign is <version>; …` | Step 9. |
| `the image key <file> cannot be used (…); it must be a public key in a root-owned file and directory that no group or other user can write` | Step 9. |
| `the container runtime could not be probed: …` | A `podman` or `cosign` run failed, printed more than 1 MiB, or took more than 30 seconds. Run `podman version --format json` as the helper's uid. |
| `core dumps cannot be denied: …` | The helper makes itself non-dumpable before anything else. Check that no policy forbids `prctl(PR_SET_DUMPABLE)` or lowering `RLIMIT_CORE`. |
| `cannot listen on launch.sock: …` | A person's helper could not create its socket in the socket directory: check free space and the directory's owner. |
| `the account _maknae-proxy does not exist; every launch pulls through maknae-proxy` | Install the `maknae` package, which creates the account, and start `maknae-proxy`. |
| `tool execution is not built on macOS (#478)` | The helper runs on Linux only. |
| `maknae-tool-run: refusing to start: …` in `journalctl -u maknae-tool-run.service` or `maknae-tool-run-agent.service` | The runner refuses to start unless it runs as root under its socket unit, `launch.yaml` sets `runtime.mode: rootful`, `/etc/maknae` passes the root-owned loader, the CA pin `/etc/maknae/tls/maknae-int-ca.crt` is root's all the way down, its identity key was loaded by the unit, its own trees under `/var/lib/maknae-tool-run` and `/run/maknae-tool-run` are root's and writable by no one else, `/run/maknae-tool-run/<audience>` is on tmpfs (`… is not on tmpfs, so what is placed there could reach disk`), and its unit's `memory.swap.max` reads `0` (`the runner's unit lets what it writes swap …`). The message names the path or check. |
| `maknae-tool-run: stopped by SIGTERM or SIGINT`, or the same line from `maknae-launch` for an agent's helper | `systemctl stop`, a restart or an upgrade stopped it. It exits 0, so the unit ends inactive rather than failed. Its leaf lived only in memory and ends with it. |
| `maknae-tool-run: stopped serving: …`, or the same line from `maknae-launch` for an agent's helper | It had started and was serving, and then ended on the failure that follows, for example its leaf lapsing (`the member's leaf lapsed: …`) or a socket failing; it exits 1 and its unit restarts it. A start-up failure says `refusing to start` instead. |
| `maknae-tool-run: <audience> launch <id> refused: <why>`, or `maknae-launch: launch <id> refused: <code>` from an agent's helper | The runner or the helper refused the kernel's order; the launch ends not started with that code. The obligation named no subject uid or another uid than the helper's, the uid is root, a service account or not in the audience's group or class, or the obligation was replayed, unsigned, expired or for another deployment, or its frames were malformed. |
| `<n> order connections refused from uid <uid>; the latest: <reason>` or `<n> relay connections refused from uid <uid>; the latest: <reason>`, from `maknae-tool-run` or an agent's helper | Something other than `maknaed` connected to the order or relay socket. The connection is closed before its first frame is read. Refusals are counted for each socket and uid, and journalled at that uid's 1st, 2nd, 4th, 8th and each later power of two, so every uid's first refusal is journalled; past 64 uids, the rest share one count, journalled as `from uids past the first 64 (uid <uid>)`. The 64 slots are never freed, so once 64 uids have been refused, a later uid's first refusal falls into the shared count and is journalled only if it lands on a power of two. |

`launch.yaml` refusals name the key. Among them: `'images.keys' path '<path>' is not a file directly under /etc/maknae-launch/keys/`, and `'registries.configs' tls for '<host>': <key> is not a site setting; install a registry CA in the host trust store, and a client certificate is the person's or agent's own credential (#765)`.

### 12. Check a launch

As a person in `maknae`, with the helper started (`maknae login`):

```bash
systemctl --user status maknae-launch.service             # active (running)
ls -l /run/user/$(id -u)/maknae-launch/launch.sock        # a socket owned by you
journalctl --user -u maknae-launch.service -n 20          # warnings and refusals
systemctl --user show -p MemoryMax,TasksMax maknae-launch.service
```

For an agent's helper, which binds no socket and takes the kernel's orders, as root:

```bash
systemctl status maknae-launch@<uid>.service              # active (running)
journalctl -u maknae-launch@<uid>.service -n 20           # warnings, refused orders and connections
systemctl show -p MemoryMax,TasksMax maknae-launch@<uid>.service
```

A tool call the kernel permits then runs in a container under that unit; on an SELinux host, `ps -eZ | grep maknae_tool_t` shows it while it runs.

What the model reads back from the launch is set by the entry's `output_to_model` (configuration reference, `tools.yaml`). A person's helper sends the tool's stdout and stderr, at most 1 MiB in all, to the front end, which screens them for every credential value delivered to the launch before it releases any of them. An agent's helper, and the runner, screen the output themselves, for every credential value delivered to the launch and the order's proxy identity, before they send any of it to the kernel over the launch's relay.

**What the trail shows.** The front end reports each launch's result with the conversation's next `session.prompt`, and `maknaed` writes it as a `session.prompt` record with a `launch_result` block: `invocation`, the exit `code`, the `captured` and `released` byte counts, `cut`, `withheld` (`none`, `credential` with the matched slot kinds in `labels`, such as `env` or `netrc`, `file-credential` or `status-only`), and `bound`. The block is the front end's account, checked only against the launches `maknaed` signed. A launch `maknaed` holds for the subject is recorded with the reason `launch: the result is recorded`, `bound` true and `launch_uid`; one it does not hold, such as one signed before a restart, is recorded with `launch: the launch is not held; the result is recorded unbound`. A result naming another uid's launch, or another conversation's, refuses the prompt with `launch: the invocation is another uid's` or `launch: the invocation is another conversation's`, answered `not authorized`. A launch that was stopped, or never started, has no result block.

### 13. Rootful tool runs

With `runtime.mode: rootful` (step 7) no launch helper runs: the kernel orders every launch from a root runner, `maknae-tool-run`, one per channel. Use it on a host where rootless Podman cannot run, such as a STIG'd host with `user.max_user_namespaces` set to `0`. The tool still runs as the caller's uid, never as root: what runs as root is the runner, Podman and the image pulls.

| Unit | Socket | Who may connect | Trees |
|---|---|---|---|
| `maknae-tool-run.socket`, `maknae-tool-run-relay.socket`, `maknae-tool-run.service` | `/run/maknae-tool/run.sock` and `relay.sock`, `root:_maknae 0660` | `maknaed`, ordering a person's launch | `/var/lib/maknae-tool-run/people/<uid>/`, `/run/maknae-tool-run/people/<uid>/` |
| `maknae-tool-run-agent.socket`, `maknae-tool-run-agent-relay.socket`, `maknae-tool-run-agent.service` | `/run/maknae-tool/run-agents.sock` and `relay-agents.sock`, `root:_maknae 0660` | `maknaed`, ordering an agent's launch | `/var/lib/maknae-tool-run/agents/<uid>/`, `/run/maknae-tool-run/agents/<uid>/` |

The runner serves only a host set to rootful: it refuses to start, and journals `maknae-tool-run: refusing to start: runtime.mode in /etc/maknae-launch/launch.yaml is rootless; the runner serves only a host set to rootful`, unless `launch.yaml` sets `runtime.mode: rootful`. The package follows the same setting each time it is configured, by asking the runner: `sudo /usr/libexec/maknae/maknae-tool-run --mode` prints the mode the runner reads, with the same loader it starts with. A `launch.yaml` the runner cannot load counts as not rootful, and the reason is printed. With `rootful`, it enables the four sockets if it has no record that it enabled them (a first install, an upgrade from a version without the runner, a reinstall after a removal, or a switch from rootless), and records that in `/var/lib/maknae-tool-run/sockets-enabled`; later upgrades leave them as you set them, except that a runner's relay socket is enabled beside its order socket when the order socket is enabled and the relay socket is not. With any other mode it disables and stops the six runner units and removes the record. Each socket starts its runner at the first connection. To turn the rootful path on, set `runtime.mode: rootful` in `/etc/maknae-launch/launch.yaml`, then:

```bash
sudo systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket
systemctl status maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket
journalctl -u maknae-tool-run.service -u maknae-tool-run-agent.service -n 20
```

A helper in rootful mode refuses to start, and enrollment binds no agent's helper (`sudo maknae enroll agent <id> --refresh-access` unbinds and stops one bound before the switch).

Each runner asks `maknaed`'s issue socket for its control-plane leaf, signing the request with its identity key, which first start made: systemd loads it (`LoadCredentialEncrypted=`, from `/etc/maknae/private/maknae-tool-run-<audience>-identity-key.cred`). The runner holds no Vault login and reaches no Vault port.

- **Who is admitted.** The runner serves the kernel alone. Its order socket speaks the control plane's mutual TLS and admits a connection only when the client's leaf is the kernel's (`spiffe://<trust domain>/plane/kernel`), its uid (`SO_PEERCRED`) is `_maknae`'s and, on a host with SELinux, enforcing or permissive, its context type is `maknaed_t`. Its relay socket admits the same uid and domain, and only an attach that presents the ticket the kernel set in an order. Anything else, a person's shell, an agent's `maknae-agentd` or a root process without the kernel's leaf, is closed before its first frame is read and counted for each uid, and journalled at each power of that uid's count as `maknae-tool-run: <n> order connections refused from uid <uid>; the latest: <reason>` or `maknae-tool-run: <n> relay connections refused from uid <uid>; the latest: <reason>`. The launch's uid is the one the kernel's signed obligation names, never the connection's; the runner refuses uid 0, a service account, and a uid outside the audience's group or class, checking the groups and the agent map for every order. On a host whose groups come from SSSD, a person removed from `maknae` keeps being admitted until SSSD's cached entry expires (`entry_cache_timeout`); the runner does not bypass the cache. Run `sudo sss_cache -u <user>` to drop the entry at once.
- **A launch outlives a kernel restart.** A close of the order connection is not a stop: when `maknaed` stops or restarts, the launch runs on, and a finished launch's undelivered output is held in `/var/lib/maknae-tool-run/<audience>/held/`, at most 8 launches per uid (the uid's oldest goes first) and 64 per audience, each until its deadline plus 5 minutes; each eviction is journalled. A new record is written before anything is evicted. When the audience is full, the uid's own oldest record goes first, and a uid that holds none evicts the audience's oldest record, which is another uid's. The front end that ran it asks for it again once `maknaed` is back, and `maknaed` releases it only to the launch's own subject, after deciding the call again. `maknaed` stops a launch when its front end goes away and at its deadline, each with 10 seconds after `SIGTERM`, and kills it at once when its task is closed or held or a containment covers it ([What a stop does](#what-a-stop-does)). A launch whose work was stopped while `maknaed` was down is killed when `maknaed` is back.
- **It launches only hardened.** It refuses to start when Podman reports seccomp off or its profile `unconfined` (`Podman runs containers without seccomp, or with its profile unconfined; …`), or neither SELinux nor AppArmor enabled (`Podman reports neither SELinux nor AppArmor enabled; …`). It refuses an order, code `unhardened`, whose rendered command lacks a non-root `--user`, `--cap-drop=all`, `no-new-privileges` or `--read-only`, or carries `seccomp=unconfined`, `label=disable` or `apparmor=unconfined`.
- **How many connections it serves.** Each socket serves 64 connections at once; one past that is closed unanswered. Each uid runs at most 16 launches at once, counted from the order's admission until the launch ends, so a launch whose order connection closed still counts; the 17th is refused `busy` while another uid's orders are still admitted, and `maknaed` records that refusal with posture `unavailable`, as it does a `full` seen-id store. `maknaed` bounds the launches it relays too (`transport.relay_max_launches` and `relay_max_per_uid`). A TLS handshake must finish within 10 seconds, and each frame of an order within 10 seconds.
- **What it checks.** The runner verifies the signed obligation itself, against `/etc/maknae`'s trust anchors, and spends it once in the uid's own gate, so a uid cannot run another uid's obligation or replay one. Image pulls and their signature and SBOM checks run in the runner, against the uid's own image store, through `maknae-proxy` as the caller's uid; the site key and registry settings are step 9's.
- **Resource bounds.** Each uid's rootful launches run under one cgroup of its runner's unit, `launches/<uid>`, which the runner bounds as the helper's unit bounds one uid's rootless launches: 4 GiB of memory, no swap, two CPUs and 4096 tasks, for all of that uid's launches together. These are caps, not reservations: a uid uses only what its launches use. Each launch runs in `launches/<uid>/<invocation>`, which carries the same bound, and every process the runner starts for it while its tool runs begins inside it, before it runs: the image pull and its checks in `pull`, each Podman command in `podman`, the relay in `relay`, and Podman's monitor in `conmon`. Once the tool has ended, the runner reads its exit and removes the container from its own cgroup, outside the uid's bound, so the uid's other launches cannot starve that cleanup. A removal that still fails is journalled as `maknae-launch: launch <id>: the container was not removed: podman rm <why>; its store is kept for the runner's next start`. The files placed for the tool (its environment, credentials, `.netrc`, standard input and input files) and the pull's registry logins are zeroed and removed, but the launch's Podman store under `/var/lib/maknae-tool-run/<audience>/<uid>/launches/<invocation>` and `/run/maknae-tool-run/<audience>/<uid>/<invocation>` is kept, and so are the container and its overlay mount, until the runner next starts, and the runner stops only on an upgrade, a crash, a reboot, a mode switch, its socket being stopped, or a manual restart. The kept runroot under `/run` holds the container's records, which include the tool's environment and so any credential delivered as an environment variable; it is root's, on tmpfs and never swapped, and it is zeroed when the sweep removes it. To clear it sooner, run `sudo systemctl restart maknae-tool-run.service` (`maknae-tool-run-agent.service` for an agent's) when no launch of that audience is running: a restart ends every running launch of the audience, and the start-up sweep then runs `podman rm` against each kept store and removes it. A store whose removal fails again is kept and journalled, `podman rm for <dir>/<invocation> <why>; its store is kept for the next start`, for the start after. An entry's own `resources` narrow the container inside it. An order whose uid cgroup cannot be bounded is refused, and a launch whose own cgroup cannot be bounded is refused before it pulls. A uid's cgroup stays while the runner runs and is removed by the runner's start-up sweep. Both runner units set `TasksMax=infinity` and `MemoryMax=infinity`, so neither inherits systemd's `DefaultTasksMax`, because a unit-wide cap would let one uid's bounded launches starve another's. Both also set `MemorySwapMax=0`, because the files the runner places for a launch are charged to its own cgroup. To check: `systemctl show -p TasksMax,MemoryMax,MemorySwapMax maknae-tool-run.service maknae-tool-run-agent.service` reads `infinity`, `infinity` and `0` for each. Both runner units set `OOMPolicy=continue`, so a tool killed for memory ends with exit code `137` and the runner and its other launches keep running; neither sets `TimeoutStopSec`, so systemd's default bounds a stop. To see a uid's bounds and its OOM kills: `sudo cat /sys/fs/cgroup/system.slice/maknae-tool-run.service/launches/<uid>/{memory.max,memory.swap.max,cpu.max,pids.max,memory.events}` (`maknae-tool-run-agent.service` for an agent's), and add `/<invocation>` for one launch's.
- **Volumes and images are per mode.** A rootful launch uses `/var/lib/maknae-tool-run/<audience>/<uid>/volumes` and `images`. The rootless helper's volumes and image store are not shared with it, so a tool whose volume held data in rootless mode starts with an empty one in rootful mode, and each image is pulled again.
- **Switching modes.** Each mode sweeps only its own leftovers at start. A switch from rootless to rootful leaves unswept any rootless launch the helper had not cleaned up when it stopped (its containers and directories under the helper's `launches/`): restart the helper once more in `rootless` mode, whose start-up sweep removes them, then switch; or remove them by hand as the helper's uid. A switch back to rootless leaves the runner's trees in place; `sudo systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket` stops the runners (the next package configure does so too), and the trees under `/var/lib/maknae-tool-run` can then be removed.
- **Confinement.** On an SELinux host the people's runner is `maknae_tool_run_people_t`, the agents' runner `maknae_tool_run_agents_t`, and their tools `maknae_tool_t`, each with the caller's SELinux user and role; `ps -eZ | grep maknae_tool` shows them. Each launch runs at the low level of the caller's SELinux range plus two categories drawn at random from within that range, so launches of people whose range has categories (`staff_u`'s `s0-s0:c0.c1023`) are kept apart by MCS as well, except when two concurrent launches happen to draw the same pair (about 1 in 523,776 for each pair of launches under `s0-s0:c0.c1023`). A range with fewer than two categories, as the STIG's `user_u` at `s0`, gives no pair: every such person's tools run at `s0`, and what keeps them apart is the `maknae_tool_t` type, each tool running as its own uid, and the per-uid cgroups. To give people categories, map them to a range that has some with `semanage login`. On a Debian host the runner's AppArmor profile is unconfined by design, so Podman's own profiles apply, and the tool runs in `containers-default`; each launch's relay runs in the `maknae-tool-relay` profile, which may not write or execute anything and may open only TCP streams; Debian 13's kernel mediates sockets only by family and type, not by address or path, so the profile does not limit which Unix socket, abstract or pathname, the relay connects to (#860, #861), and the agent daemon's profile does not keep it off the runners' sockets; their `root:_maknae 0660` mode and the runner's admission of the kernel alone do. Neither runner unit sets `RestrictSUIDSGID`: under it Podman cannot unpack an image that holds a setgid directory or a setuid file, and crun on Debian 13 cannot start; the tool's `NoNewPrivileges` keeps a setuid file in its image from raising it.

```bash
sudo semodule -l | grep -x maknae_launch                         # RPM hosts
ls -Z /run/maknae-tool/*.sock                                     # maknae_tool_run_{people,agents}_sock_t
sudo aa-status | grep -E "maknae-tool-(run|relay)"               # DEB hosts
```

## Reload the policy

`maknaed` decides every request from a snapshot of `/etc/maknae/authz.yaml`, `/etc/maknae/bindings.yaml`, `/etc/maknae/sensitive.yaml`, `/etc/maknae/tools.yaml` and `/etc/maknae/agents/` compiled when it starts. An edit to any of them changes nothing until you reload the daemon or restart it:

```bash
sudo systemctl reload maknaed                          # Linux
sudo launchctl kill SIGHUP system/io.maknae.maknaed    # macOS
```

Both send `SIGHUP`, as does `kill -HUP <pid>` for a daemon started by hand. The command returns before the reload finishes, so read the result in the trail.

- **What a reload reads.** `authz.yaml`, `bindings.yaml`, `sensitive.yaml`, `tools.yaml` and each enrolled agent's `agents/<id>/enrollment.yaml` and `policy.yaml`, together, as one policy ([Enroll an Agent Daemon](#enroll-an-agent-daemon)). It also reads `maknae.yaml` and `config.d/`, only to refresh the pending baseline change that `maknae status` reports; a reload never applies a baseline change, and a `maknae.yaml` that does not validate never refuses a reload. A baseline change applies only through `maknae baseline-accept` ([Change the configuration](#change-the-configuration)).
- **The bindings are merged, not replaced.** A reload merges `bindings.yaml` with the bindings `maknaed` enforces, entry by entry, against the file it last loaded ([How bindings.yaml and live state merge](#how-bindingsyaml-and-live-state-merge)). An entry root changed takes the file's value; an entry only a live edit changed keeps the live value; an entry both changed fails closed and is counted as a conflict. A file that now holds what `maknaed` already enforces, as after `sudo maknae policy sync`, is adopted with no root edit recorded. A `bindings.yaml` that is missing, or has lost its `bindings:` key, changes nothing once the store holds explicit bindings: the reload is applied, every binding stands, and the loss is recorded.
- **All or nothing.** A reload loads and validates all of them and resolves every username in `bindings.yaml` on the host, as a start does, so a new username needs only a reload. If any file fails (it does not parse or validate, `sensitive.yaml` is missing, `tools.yaml` has a `schema_version` other than `1` or an unknown top-level key, `authz.yaml` still carries `bindings:`, an agent's `enrollment.yaml` or `policy.yaml` does not parse, `bindings.yaml` binds an agent's service account under `admin`, or an account lookup fails rather than finding no such user), the reload is refused before it touches the store, and the running policy stands; an `authz.yaml` edit made at the same time as a refused `bindings.yaml` edit does not apply either. A name with no account on the host does not refuse the reload: that name alone is affected, and a `graph.identity` record reports it ([Bind a user, contain a subject](#bind-a-user-contain-a-subject); configuration §2.3 lists what refuses the whole file and what is decided per subject). A reload refused while writing the store also keeps the running policy; see the first case under "Records that look out of order" below. The journal (`journalctl -u maknaed`; on macOS `/usr/local/var/log/maknae/maknaed.err`) says `maknaed: reload refused: <cause>; the previous policy stands`. An invalid `authz.yaml`, `bindings.yaml`, `sensitive.yaml` or `tools.yaml`, or a missing `sensitive.yaml`, at start refuses to start, with exit 3. A missing `tools.yaml` is an empty catalog, so no tool is callable; a `tools.yaml` entry that fails its own checks is disabled alone, and a `graph.identity` record names it and why (configuration §2.8).
- **One at a time.** Reloads run in turn. Signals that arrive while one runs produce one more reload, and a `SIGHUP` sent while the daemon is starting is applied once it serves. One that lands in the first milliseconds of the process, before its handler exists, ends it; systemd (`RestartForceExitStatus=SIGHUP`) and launchd (`KeepAlive`) start it again, after `RestartSec` (5 seconds) on Linux.
- **Restarting into an accepted baseline.** Once an accept that applies by restart has begun, a reload is refused (`reload refused: shutdown`).
- **Stopping.** A graceful stop abandons a reload that is still loading the file, recorded as `reload refused: shutdown`. It waits up to 5 seconds for a reload that already holds its turn (writing the store or its audit records), then stops without it, so the stop record and the token revoke never wait on a reload for longer than that.

**What the trail shows.** Each reload is its own session, and its records carry `event:"reload"`, so a query that selects `event=="boot"` does not see them. In order:

| Record | Shape |
|---|---|
| Intent | `action:"graph.reload"`, `result:"permit"`, reason `intent recorded (SIGHUP)`, `graph.anchor:"reloading"` |
| Release (only when a containment ends) | `action:"graph.identity"`, `result:"permit"`, posture `authorized`, `graph.anchor:"releasing"`, reason `uid <n> ('<name>') is no longer contained: <cause>` (`uid <n> is no longer contained: <cause>` for a `uid:` entry), one per containment the new bindings end, at the next store revision and written ahead of the store transition. The cause is `bindings.yaml no longer lists it under adversary`, `its name now resolves to uid <m>`, `it is now listed under <role>` or `bindings.yaml now binds nobody` (its `bindings:` key lists no entry). A live edit's release records `an operator released it over the wire`, or `the kernel released it`. A release counts only when a `graph.checkpoint` with reason `transitioned` follows at the same revision. |
| Merge (only when the merge has something to record) | `action:"graph.sync"`, `result:"permit"`, posture `authorized`, `graph.anchor:"syncing"`, one per event: the file adopted, a conflict, a conflict resolved ([The `graph.sync` records](#the-graphsync-records)). At the next store revision, after any releases and ahead of the store transition; like a release, it counts only when a `transitioned` checkpoint follows at the same revision. |
| Store transition (only when the bindings or the merge state changed) | `action:"graph.transition"`, reason `intent recorded (root-file)`, or `intent recorded (kernel)` when the only change is an adoption, at the next store revision; then `action:"graph.checkpoint"`, reason `transitioned`, with that revision and the new store's `ciphertext_sha384` |
| Outcome, applied | `action:"graph.reload"`, `result:"permit"`, posture `authorized`, reason `reload applied: revision <n>; identity persisted` (or `identity unchanged`), followed by `; store not durable: <cause>` and `; checkpoint append failed: <cause>` when those happened, `graph.anchor:"reloaded"`, and `policy_sha384` of the policy now in force |
| Outcome, refused | `action:"graph.reload"`, `result:"deny"`, posture `unavailable`, reason `reload refused: <cause>`, where the cause starts `policy load:`, `compile:` or `persist:`, or is `shutdown`; `graph.anchor:"reload-refused"`, and `policy_sha384` of the policy that stands |
| Identity problem (applied reloads only) | `action:"graph.identity"`, `result:"deny"`, posture `unauthorized`, or `unavailable` for a name under `adversary` that has no account; reason as in [Bind a user, contain a subject](#bind-a-user-contain-a-subject); after the applied outcome, one per problem the previous load did not have, so an unchanged reload writes none. A refused reload writes none |
| Baseline change (applied reloads only, when the pending set changed) | `action:"graph.baseline"`, `result:"deny"`, posture `unauthorized` with reason `baseline change pending acceptance: root-file sha384:<12 hex> (apply: live\|restart; sections: <names>)`, or posture `unavailable` with reason `baseline change refused: invalid (cause in the journal)`; after the identity records. A set that has not changed since the last record writes none ([Change the configuration](#change-the-configuration)) |
| Mirror not published (applied reloads only) | `action:"graph.sync"`, `result:"deny"`, posture `unavailable`, reason `mirror render failed: <cause>; the transition at revision <n> stands; the stale mirror was removed` (or `; the stale mirror could not be removed: <cause>`), no `graph.anchor`. A reload that changed the store writes it right after the store's `graph.checkpoint`, ahead of the outcome; a reload that changed nothing tries again only while the mirror is stale or the file is newly lost, and writes it here. The reload stands; `maknae status` shows `mirror stale` |
| Bindings lost (applied reloads only, when the loss is new) | `action:"graph.sync"`, `result:"deny"`, posture `unavailable`, reason `lost: bindings.yaml is missing; …` or `lost: bindings.yaml has no bindings: key; …`, no `graph.anchor`, once when `bindings.yaml` goes missing or loses its key over explicit bindings; a later reload that finds it still lost writes none |

`policy_sha384` is the SHA-384 of one `<section>=<sha384 of the section's canonical JSON>` line per top-level section of `authz.yaml`, plus a `bindings=` line for the `bindings:` section `maknaed` enforces when there is one, a `sensitive=` line for `sensitive.yaml` and a `tools=` line for `tools.yaml` (the authored document, disabled entries included; an absent `tools.yaml` digests as `{}`), in section-name order. The enforced section is the merged one: it is `bindings.yaml`'s own when nothing is unsynced, and includes the live edits when something is, so the same file over different live state carries a different value. Moving a `bindings:` block unchanged from `authz.yaml` to `bindings.yaml` keeps the value. Two loads of the same policy carry the same value, and a reload that changed only `permissions:`, which leaves the store as it was, still carries a new one. It covers the policy text only, not the uids its names resolve to: a reload after only a bound account's uid changed carries the same `policy_sha384` and a new `graph.revision`, which tells the two apart.

```bash
sudo jq -c 'select(.action=="graph.reload") | {ts, session_id, result: .outcome.result, reason: .outcome.reason, policy: .policy_sha384}' /var/log/maknae/audit.jsonl | tail -n 2
```

If the intent itself cannot be appended, nothing is loaded and no outcome is written; the journal says `reload refused: audit append failed: <cause>`. Each reload audit record is given 5 seconds. An intent or store record that cannot be appended in that time refuses the reload, the running policy stands, and the next `SIGHUP` runs; an outcome or identity record that cannot is reported in the journal, the reload it describes stands, and no identity record after it is attempted. A record that timed out is unconfirmed, not discarded: it may still land in the trail later, so an intent can appear with no outcome after it. The journal's `reload refused` line is authoritative.

**At boot** the trail carries the same `graph.identity` and `graph.sync` records: each release and each merge record ahead of the store transition that makes them, as above, and each identity problem after the `authz` composition record. A boot over a store that holds no merge state yet records `sync base created from bindings.yaml (the store had none)` first ([upgrading](upgrading.md#sync-back-491)). A boot also records a lost `bindings.yaml` and a mirror that could not be published, as the two `graph.sync` rows above do; a boot records the loss every time it finds it. A problem record that cannot be appended at boot refuses the start, like every boot record.

**`maknae status`** prints `kernel graph: revision <n> (<state>)`. The revision follows every reload that changed the bindings. The state is the result of this start's rollback check (`seeded`, `reseeded`, `verified`, `advanced` or `rollback-anchor-unavailable`) and stays the same until the next restart. It prints `identity sync: <n> unsynced, <m> conflicts`, followed by `, bindings.yaml lost` and `, mirror stale` when they apply ([Sync live identity changes back to bindings.yaml](#sync-live-identity-changes-back-to-bindingsyaml)). When the last applied load had identity problems it also prints their counts by kind, such as `identity problems: 1 unresolved, 1 carried forward`; the kinds are `unresolved`, `unresolved adversary`, `contained`, `unbound conflict`, `carried forward`, `released` and `principal admin`, and a release or a principal admin is counted until the next applied load. The problem list and the subject list are published just after the new snapshot is installed, so for an instant `maknae status` and `maknae subject-list` can still describe the previous load.

**Records that look out of order.** Eight cases leave the trail looking unusual. In each, the store and the trail agree once the next start has checked them, or that start refuses.

- **A `graph.transition` with no `graph.checkpoint` after it, then `reload refused: persist: …`.** The store write failed after its intent was recorded, and the running policy is the previous one. Nothing reached disk: sealing the store failed, or writing or renaming its temporary file failed (a full or failing disk). Any later reload that changes the bindings rewrites that revision and checkpoints it. Otherwise the next start loads the store and applies `authz.yaml` as a new transition if the file differs from it.
- **`reload applied: …; store not durable: <cause>`.** The new store was renamed into place, then the directory `fsync` failed. The new policy is in force and the store holds it, with its checkpoint, but a crash before the file system flushes the directory can bring back the previous store, and the next start then refuses it as rolled back against that checkpoint ([The kernel graph store refuses to start](#the-kernel-graph-store-refuses-to-start)). Check the file system. At start, the same failure on a seed, migration or transition is not a refusal: `maknaed` starts and the journal says `kernel graph store revision <n> is in place but may not survive a crash: <cause>`.
- **`reload applied: …; checkpoint append failed: <cause>`.** The new policy is in force and the store holds it, but the trail has no checkpoint for it; the next start reports `advanced`.
- **Reload records after the stop record.** A reload in flight can append its records after the stop record, `reload refused: shutdown` included, in two cases: when `maknaed` exits because its credential supervisor stopped, and when a graceful stop gives up its 5-second wait for a reload that is writing the store. They carry their own session id and match the store.
- **A reload intent with no outcome record.** The daemon exited while a reload was still writing; a `graph.transition` may follow the intent with no checkpoint. The next start checks the store as above and reports what it found.
- **A `graph.identity` release record or a `graph.sync` merge record (`graph.anchor:"releasing"` or `"syncing"`) with no `transitioned` checkpoint at its revision.** These records are written ahead of the store write, at boot, at reload and for a live edit. A failure after they are appended (the transition intent, the store write, an abort) leaves them with nothing after them, and what they name did not happen: the store and the running policy still hold the containment, the bindings and the merge state they held before. Only a record followed by a `transitioned` checkpoint at the same revision happened.
- **An applied reload with no `graph.identity` record for a problem it reports.** An identity problem record that cannot be appended after an applied reload goes to the journal only (`maknaed: AUDIT WRITE FAILED on an identity record (<reason>): <cause>`) and is not retried; the policy is applied, and `maknae status` and `maknae subject-list` show the problem.
- **A `shutdown` record between an accept's `graph.transition` and its outcome.** An accept that applies by restart starts the drain once the store holds the accepted baseline, before its `graph.checkpoint` is appended, and the listener then writes the stop record while the accept is still writing its own. The trail shows the `graph.transition`, then the `shutdown` record and the `graph.checkpoint` in either order, then the `graph.baseline` outcome. A live change that could not be installed and restarts instead has the same shape after its checkpoint: the `shutdown` record can precede the outcome. The accept stands in each case; the next start reports what it found.

### Edit and reload the host sensitive list

`/etc/maknae/sensitive.yaml` names the paths no file verb reaches, for any role and whatever `authz.yaml` grants ([configuration §2.5](configuration.md#25-sensitiveyaml-617)). The packages ship it with the defaults; add a path the host keeps a secret in, or remove one a workflow needs.

1. **Edit as root**, keeping the owner and mode: `sudoedit /etc/maknae/sensitive.yaml`. The file must stay `root:_maknae 0640` in a root-owned `/etc/maknae` no group or other can write.
2. **Reload**, as above: `sudo systemctl reload maknaed`, or on macOS `sudo launchctl kill SIGHUP system/io.maknae.maknaed`.
3. **Read the result.** An applied reload is `reload applied: …` in the trail, and the new list holds from the next request. A refused one is `reload refused: policy load: …`, naming `sensitive.yaml` and the cause (for example ``sensitive.yaml: `sensitive` is required (write `sensitive: []` for none)``); the list in force before the edit stands, and so does every `authz.yaml` or `bindings.yaml` edit made with it.
4. **Check it.** `maknae read <path>` for a path you added prints `maknae: <path> is protected by /etc/maknae/sensitive.yaml (<entry>). Maknae will not touch it; run this outside Maknae.`, whether or not the file exists, and the trail records `sensitive: host <entry>`.

A deleted file is not an empty list: a reload is refused while `sensitive.yaml` is missing, and a start refuses (exit 3). To protect nothing, which is not recommended, write `schema_version: 1` and `sensitive: []`. Never write `/**`, or on macOS `/System/Volumes/Data/**`: either refuses every file request.

A user's own entries go in `~/.maknae/sensitive.yaml`, which needs no reload: it is read when a conversation opens, and an edit takes effect in the next conversation.

---

## Revoke a certificate

To withdraw trust from a component's certificate before it ends, revoke its serial with the CLI. The request needs `admin.cert.revoke`, which the `admin` role holds.

```bash
maknae cert-revoke <serial>
```

- **Finding the serial.** Every certificate `maknaed` signs is recorded as a `cert.issue` permit, whose reason reads `issued: serial <hex>, not after <unix>, by <CA>`, the CA `maknae` or, with Vault inside, `vault <url>/<pki_mount>`; the record's `object` names the component, such as `maknae-egress` or `maknae-agent-<id>`. The serial is 1 to 20 bytes in hexadecimal, two digits to a byte; anything else is refused with `maknae: a serial is 1 to 20 bytes in hexadecimal, two digits to a byte`.

  ```bash
  sudo jq -c 'select(.action == "cert.issue" and .outcome.result == "permit") | {ts, object, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail
  ```

- **The answer.** On success the CLI prints `serial <hex> is revoked; its certificate ends by <until> (Unix time), and the serial stays listed until 72 hours after that. The kernel replaces its own; any other component stays cut off until it is restarted`. A serial `maknaed` never issued is accepted and listed too, for 72 hours from now, and the command exits 0. When a step did not complete, the CLI prints `maknae: daemon refused: Internal: …` and names it:
  - `the revocation is in force; its record is not on the trail yet`: the `cert.revoke` record could not be written. `maknaed` keeps it, journals `maknaed: AUDIT WRITE FAILED on a cert.revoke record, kept for the next try (<reason>): <error>`, and tries again after the next policy reload or live change and when it stops.
  - `the serial is listed now, but its save is not confirmed`: a restart may forget the revocation. Run the command again.
  - `the revocation is saved, but this command could not install a list naming the serial`, or `the revocation's save is not confirmed, and this command could not install a list naming the serial`: run it again.
  - `…; it was the kernel's own leaf and no new one could be made, so components refuse the kernel until it has one`: restart `maknaed` (`sudo systemctl restart maknaed` on Linux, `sudo launchctl kickstart -k system/io.maknae.maknaed` on macOS).
- **The record.** Each revocation is a `cert.revoke` record, `revoked: serial <hex>, until <unix>; by admin uid <uid>; it is listed`, or naming what did not complete. Unenrolling an agent revokes its leaves and its helper's the same way, `…; by unenroll of agent <id>`. Removing an agent and enrolling it again revokes the earlier enrollment's leaves too, `…; its identity key was replaced`, or `…; its identity key was removed` when the removal did not finish.
- **Revoking the kernel's own leaf.** `maknaed` signs itself a new leaf at once and presents it from then on. It journals `maknaed: crl: the revocation list names the kernel's own leaf; it is installed and sent, and members and agents refuse the kernel until it presents a new leaf`.
- **When the list is published.** `maknaed` builds a new revocation list of every stored serial at boot, after each revocation and after each unenroll, and journals `maknaed: crl: a new revocation list is installed: <n> entries`. The revocations, and the serials issued to agents and their helpers, are kept in the kernel graph store, so a restart keeps them.
- **The list is not a CRL.** It is the revoked serials and nothing else: no CA signs it, and it is the same whichever CA signed the certificates. A component takes it only from a `maknaed` it has authenticated: a member, an Agent Daemon and an agent's helper on their mutual TLS session with the kernel, and a person's helper on `/run/maknae/component.sock`, which it refuses unless the socket's listener is `_maknae` or root. A serial is compared without its leading zero bytes, so the hex the `cert.issue` record prints is the one to give.
- **What the list does.** The kernel sends it to every member, to each Agent Daemon and to each person's helper. Each one refuses a listed leaf at its next handshake and in each signature check. An open session whose peer is listed ends, and an agent's ends with the termination reason `leaf-revoked`. A member that cannot install a list it is sent keeps the one it holds and writes one line to standard error. The `maknae` CLI is not sent the list.
- **Vault does not know.** When Vault signs the certificates (`tls.internal.ca: vault`), `maknaed` revokes nothing in Vault, so Vault may show a revoked certificate as valid until it ends.
- **A revoked component stays cut off until it is restarted.** Restart it (`sudo systemctl restart <its unit>`; on macOS, `sudo launchctl kickstart -k system/<its label>`), and it asks the issue socket for a new leaf with the same identity key. To stop it for good, stop the component, or, for an agent, unenroll it. If its identity key may have been copied, replace the key as in [Replace a compromised issuer](#replace-a-compromised-issuer).
- **The list's size.** Each serial stays listed until 72 hours after its certificate ends, then drops off. The kernel refuses a list over 5 MiB.
- **What it does not do.** A component restarted while `maknaed` is down holds no list until `maknaed` reaches it again. A list closes only the sessions whose peer it names.

---

## Change the configuration

`/etc/maknae/maknae.yaml` and `config.d/` are the **baseline** ([configuration §3.2](configuration.md#32-the-baseline)). `maknaed` runs the baseline it last accepted, and an edit to the files changes nothing until an administrator accepts it. A restart does not accept it. Every file and both directories must stay owned by root and not group- or world-writable.

1. **Edit as root**, for example `sudoedit /etc/maknae/maknae.yaml`.
2. **Reload**, so that `maknae status` reports the change. `maknae baseline-show` reads the files itself, so this step only refreshes the status line and writes the trail record:

   ```bash
   sudo systemctl reload maknaed                          # Linux
   sudo launchctl kill SIGHUP system/io.maknae.maknaed    # macOS
   ```

   `maknae status` then prints `baseline: 1 pending (live)`, `(restart)` or `(invalid)`, the journal says `maknaed: baseline: baseline change pending acceptance: root-file (apply: <class>)`, and the trail carries a `graph.baseline` record with the set's first 12 hex digits and the names of the changed sections.
3. **Show the change set:**

   ```text
   $ maknae baseline-show
   state      pending
   source     root-file
   apply      restart
   hash       <96 hex digits>
     a suppressed setting changed (not disclosed)
   accept with: maknae baseline-accept <96 hex digits>
   ```

   Each changed setting is one line, rendered as `maknae config-show` renders it; a withheld setting appears only as `a suppressed setting changed (not disclosed)`. A set that does not validate shows `state invalid` and `this change set does not validate and cannot be accepted`; its cause is in the journal only.
4. **Accept it** by the hash it showed: `maknae baseline-accept <hash>`. If the files changed in between, or another accept ran, the hash is refused (`baseline accept refused: stale; run maknae baseline-show`) and nothing changes; show it again.

**A live change** (`principal`, `audit.readers`, or a `providers` list that stays non-empty) prints `accepted sha384:<12 hex>; applied live` (the first 12 hex digits of the hash, as the trail carries them); the next decision uses the new principal or provider list. No decision runs between the persist and the install: the accept waits up to 5 seconds for the decisions in flight to finish, then holds new ones until the new values are in place. If they do not finish in time, the accept is refused (`baseline accept refused: busy; decisions in flight held the live turn`) and nothing is persisted. While an accept holds the live turn, decisions wait; one that waits past the 5-second decision timeout is denied and counts toward the decision breaker. A live change whose store write is not durable, or whose checkpoint or outcome record cannot be appended, is applied by restart instead, and the reply says so. `maknaed` reads nothing from `audit.readers`. The grant follows the file: the package and the [Grant the declared readers](#grant-the-declared-readers) block read the list in `maknae.yaml`, so a reader added to the file can be granted access before any accept; the accept records the list in the accepted baseline and checks each account. **The ceiling applies by restart.** Adding a `core.handling` block or changing anything in it, the ceiling level included, is a restart change; the next start runs the accepted ceiling, and the start's `authz` record names it. A restart without an accept never changes the ceiling: the start runs the accepted one and the edit stays pending. **Any other change** prints `accepted sha384:<12 hex>; maknaed is restarting to apply it`: the daemon persists the accepted baseline, stops admitting connections, lets the requests in flight finish, and exits 6. systemd shows `code=exited, status=6/NOTCONFIGURED` (its generic name for exit code 6; expected here, not a configuration error) and starts it again after `RestartSec` (5 seconds); launchd (`KeepAlive`, `ThrottleInterval` 5) does the same. A new connection made while it drains is closed unserved, and recorded as `connect` denied `draining to apply an accepted baseline`.

**What the trail shows,** in this order, except the stop record of a restart (below); the records after the request carry `event:"accept"`:

| Record | Shape |
|---|---|
| Request | `action:"admin.baseline.accept"`, `result:"permit"`: the decision on the request. A refused accept adds a second `admin.baseline.accept` record, `result:"deny"`, reason `baseline accept refused: <why>`, and none of the records below. `<why>` is `the named change set is not the pending one; show it again` for a stale hash (the CLI prints `baseline accept refused: stale; run maknae baseline-show`), `nothing is pending` when nothing is, `the pending change set does not validate` for a set that was already invalid when shown, and `invalid (cause in the journal)` when the accept's own check of the set fails (the journal line is `maknaed: baseline accept refused: root-file <cause>`) |
| Accept intent | `action:"graph.baseline"`, `result:"permit"`, `graph.anchor:"baselining"`, reason `accept intent recorded (operator): sha384:<12 hex>; apply: live\|restart; sections: <names>` |
| Store transition | `action:"graph.transition"`, reason `intent recorded (operator)`, at the next store revision; then `action:"graph.checkpoint"`, reason `transitioned` |
| Outcome | `action:"graph.baseline"`, `result:"permit"`, reason `accepted sha384:<12 hex> at revision <n>; applied live` or `…; restarting to apply`; or `result:"deny"`, posture `unavailable`, reason `accepted sha384:<12 hex> at revision <n>; not installed live: <cause>; restarting to apply` when a live change could not be installed, or its checkpoint was not appended (`the checkpoint was not recorded: <cause>`), and is applied by restart instead |
| Stop (restart only) | `action:"shutdown"`, reason `shutdown: restarting to apply an accepted baseline`. It is written by the listener as soon as the store holds the accepted baseline, so it can land before the `graph.checkpoint` and before the outcome; see the eighth case under "Records that look out of order" |

The next start then records its usual records under the accepted baseline; when the accepted change moved the audit trail, the move records come first ([Move the audit trail](#move-the-audit-trail)).

- **Written ahead.** If the accept intent cannot be appended within 5 seconds, the accept is refused and nothing is persisted. If the persist fails after admission stopped, the daemon exits 1 on the unchanged baseline (`shutdown: an accepted baseline was not applied`), the supervisor starts it again, and the set is still pending.
- **The checkpoint after an accept** is appended before the outcome record and the reply. A restart's drain begins before that append is awaited, so a checkpoint append that does not finish cannot hold the restart. If that append fails, the journal says `maknaed: baseline accept at revision <n>: <cause>` and the accept stands; the next start then reports the store as `advanced` rather than `verified`, which clears at the next checkpoint. A live change in that case, or one whose outcome record cannot be appended, is not reported as applied live: the daemon drains and exits 6 as for a restart, and the start applies the accepted baseline.
- **One at a time.** An accept takes the same turn as a reload, and waits up to 5 seconds for it (`baseline accept refused: busy; a reload holds the turn`). Reading the files for a show or an accept is given 5 seconds (`the baseline check did not finish within 5s`). An accept is refused while the daemon is stopping or restarting into an earlier accept.
- **`audit` and `deployment` need no accept, except `audit.readers`.** They follow the files at every start, so `sudo systemctl restart maknaed` (macOS: `sudo launchctl kickstart -k system/io.maknae.maknaed`) applies them, recorded as `audit follows maknae.yaml at start` or `deployment follows maknae.yaml at start`. Accepting them also works, and applies them by the same restart. `audit.readers` keeps its accepted value at every start, a package upgrade's included: a change to it stays pending (`live`) until an accept, which resolves each account and refuses the list naming any refused one.

### The `graph.baseline` records

Every baseline event is an audit record with `action:"graph.baseline"`. A full change-set hash never appears in the trail or the journal; `sha384:<12 hex>` is its first 12 hex digits, enough to match a record with what `maknae baseline-show` printed. A validator's cause appears only in the journal, because it can quote a suppressed value.

| When | Result | Reason |
|---|---|---|
| A start with no accepted baseline yet | `permit` | `baseline seeded from maknae.yaml and config.d (no accepted baseline yet)` |
| A start after `sudo maknae reseed` over an accepted baseline | `permit` | `baseline replaced by an authorized reseed from maknae.yaml and config.d; the accepted baseline sha384:<12 hex> is set aside` |
| A start that applies the files' `audit` or `deployment` | `permit` | `audit follows maknae.yaml at start`, `deployment follows maknae.yaml at start` |
| A start that moves the trail | `permit` | `audit trail moves to <new> at start` (the old trail's last record), `audit trail continues from <old>; last checkpoint revision <n>` (the new trail's first, with `; the previous trail could not be opened: <cause>` when it could not), and `audit trail moved from <old> to <new>` with the store transition |
| A start, or an applied reload whose pending set changed | `deny`, posture `unauthorized` | `baseline change pending acceptance: root-file sha384:<12 hex> (apply: live\|restart; sections: <names>)` |
| The same, when the files do not validate | `deny`, posture `unavailable` | `baseline change refused: invalid (cause in the journal)` |
| An accept | `permit`, then `permit` or `deny` | the accept intent and outcome above |

The records a start or an accept writes ahead of a store transition carry `graph.anchor:"baselining"` and the revision they lead to; like the other intents, they happened only if a `graph.checkpoint` follows at that revision.

### The accepted baseline cannot start

An accepted baseline validates when it is accepted, but the host can change under it (an account removed, a socket directory changed, `egress-bounds.yaml` edited), or a socket can turn out not to be usable under the unit's confinement. The start then refuses with `accepted baseline cannot start: <cause>` in the journal (the trail's start record reads `accepted baseline cannot start (cause in the journal)`), and a supervised restart refuses the same way each time. Root replaces the accepted baseline with the files:

1. Fix `maknae.yaml` or `config.d/`.
2. `sudo maknae reseed`, then restart ([Reseed](#reseed)).

The reseed makes the start take the files as the accepted baseline, recorded as a `graph.seed` record and a `graph.baseline` record `baseline replaced by an authorized reseed from maknae.yaml and config.d; the accepted baseline sha384:<12 hex> is set aside`. Like every reseed it drops live state that was never synced back to the files. A trail path root changed at the same time moves as any move does, and must name a prepared sibling ([Move the audit trail](#move-the-audit-trail)); if the store cannot be read either, the start opens the files' trail only if it exists, and never creates it.

---

## Bind a user, contain a subject

Who holds which role on this host, and who is contained, is `/etc/maknae/bindings.yaml` (configuration §2.3). `authz.yaml` holds what each role may do. An operator contains or releases a subject over the wire; root edits the file.

### Contain a subject over the wire

```bash
maknae contain mallory --reason "credential found in a public paste"
maknae contain --uid 4242 --reason "exfiltration attempt on the build host"
maknae release mallory
maknae release --uid 4242
```

- **Who may.** `admin.contain` and `admin.release` are separate grants under `roles.admin.allow` in `authz.yaml`, grantable to `admin` only (a grant of either to `user`, `guest` or `adversary` refuses at load). The shipped file grants `admin.release` and does **not** grant `admin.contain`: add `- "admin.contain"` deliberately, then reload ([Reload the policy](#reload-the-policy)). Holding `admin` grants neither.
- **What it does.** The subject is bound to `adversary`, and its next decision is denied, liveness included. Its running work is stopped at once ([What a stop does](#what-a-stop-does)). Nothing tells Maknae that an identity provider has dropped a person, so contain them.
- **The target** is a username or `--uid`. A name is looked up at that moment, and an unknown name is refused rather than recording a containment of nobody. The containment is recorded as `uid: N`, so a later directory outage releases nothing.
- **The reason is required**: 1 to 384 bytes of UTF-8 in any script (about 128 Hangul syllables or 384 Latin characters). Control characters, invisible or bidirectional formatting characters (including the direction overrides), line and paragraph separators and private-use characters are refused, and the text is normalised to NFC. A user name follows the same character rule, up to 256 bytes, and is refused with leading or trailing whitespace. The reason and any name operand go in the audit trail only: never in a reply, the mirror or `/etc/maknae`. The target uid is not secret: it is in the reply and, after a sync, in `bindings.yaml` as `- uid: <n>`.
- **Self-contain** is allowed only if you hold `admin.release`, meaning the PDP permits it for you on the current snapshot (an explicit deny counts). A contain that would leave nobody uncontained holding `admin.release` is refused, so every operator contain is refused when the policy grants `admin.release` to nobody. The kernel's own containment (`kernel.contain`, compiled in, with no wire form; its triggers are #149) is exempt from that last check. Root can always recover outside the daemon: edit `bindings.yaml` and reload, or `sudo maknae reseed`.
- **Release** removes every `adversary` entry that claims the uid: the live `uid: N` entry, live names, and a name root listed in the file. It consults nothing the contained subject holds. Removing a name root listed is a live edit, and root's next edit of that name may conflict with it ([How bindings.yaml and live state merge](#how-bindingsyaml-and-live-state-merge)). The release record lists the claimants it removed, `release uid:4242 (uid:4242, "mallory")`, and is just `release uid:4242` when it removed only the `uid: N` entry. A contain and its release correlate by target uid and revision.
- **A keyless host** (not re-enrolled, so `bindings.yaml` has no `bindings:` key) refuses with `no-explicit-bindings`: re-enroll with `sudo maknae enroll` ([upgrading](upgrading.md#containment-verbs-165)).

A policy denial is the generic `Unauthorized`. A caller who holds the grant and is refused gets a fixed code:

| Code | Meaning | What to do |
|---|---|---|
| `contained`, `released` | The edit landed; the reply names the uid and the revision. | A release is not in `bindings.yaml` until `sudo maknae policy sync` is run at a terminal; the automatic sync never installs a release. |
| `already-contained`, `not-contained` | Recorded no-ops: nothing changed, and a conflict listing is not cleared. | Nothing. |
| `last-releaser` | The contain would leave no uncontained subject holding `admin.release`. | Release or bind another holder first, or have root edit `bindings.yaml`. |
| `self-contain-without-release` | You do not hold `admin.release`. | Have root grant you `admin.release`, or contain through another operator. |
| `busy` | Another reload or live edit held the daemon's turn too long, or the safety-check breaker is open or at capacity. | Try again. |
| `stopping` | The daemon is stopping. | Retry after the restart. |
| `no-explicit-bindings` | The host has no `bindings:` key. | Re-enroll. |
| `unknown-account` | No account has that name. | Check the spelling, or contain by `--uid`. |
| `lookup-unavailable` | The directory lookup failed or timed out, or the edit touches a name bound in live state that the last applied load never looked up. | For a directory failure, contain by `--uid` or retry when the directory is back. For the unlooked-up name, reload (or restart) `maknaed`, then retry. |

`maknae status` shows `containment: <n> contained, <m> refused kernel containments`; the second count is the kernel containments that were refused, which the kernel has nobody to be told about.

Read the trail:

```bash
sudo jq -c 'select(.action=="graph.sync" and (.outcome.reason|startswith("live (")))' /var/log/maknae/audit.jsonl | tail -n 20
sudo jq -c 'select(.action=="kernel.contain" or .action=="admin.contain" or .action=="admin.release")' /var/log/maknae/audit.jsonl | tail -n 20
```

The live-edit record reads `live (operator): contain uid:4242; requested by uid 501 in session 7; reason "…"` (`live (kernel)` for the kernel, without a requester). A refused or unchanged request writes a corrective record such as `contain refused: last-releaser: …` or `release unchanged: uid 4242 is not contained`. A name and the reason in these records are double-quoted, with `\`, `"` and control characters escaped and other text, Hangul included, as written; a uid is `uid:<n>`.

### What a stop does

A task that is stopped, held or closed by the kernel, and a containment, stop work that is already running. A stop is ordinary work: a person stops a pull request review because they have more to add, then gives the task again. A containment is the `adversary` role in action. `maknaed` tells each component what is stopped over that component's own control connection, and keeps telling it until the component reports it applied. The stop is stored, so a restart of `maknaed` loses none.

| Component | What it does |
|---|---|
| `maknae-agentd` | cuts the step it is working; while the agent itself is contained it claims nothing |
| a launch helper or a tool runner | kills the launch at once, with no `SIGTERM` grace, refuses a new one and withholds held output |
| the Egress Daemon | ends the provider call, mint or reach check and refuses new ones |
| `maknae-proxy` | closes the tunnels and refuses new connections with `403` |

`maknaed` does not wait for them: it checks again before it releases a launch, a file, a reply or a credential. A contained person's waiting `maknae` session is closed, and their new connections are refused. Unenrolling an agent stops it on every component, waits at most 2 seconds for those connected, then removes it ([configuration §6.4](configuration.md#64-enrolling-an-agent-daemon)). Releasing a containment admits the work again; held tasks wait for an administrator ([Release held tasks](#release-held-tasks)).

The record of a request that `maknaed` cut reads `stopped (<name>)`, where `<name>` is `task-closed`, `control-stop-task`, `control-stop-agent`, `control-stop-user`, `control-stop-user-work` (the person stopped all of their own work: [Stop all of your work](#stop-all-of-your-work)) or `control-stop-site`, or `egress` when the Egress Daemon stopped it first. A launch it stopped is recorded `launch.outcome: stopped`, with the name in `launch.step`, or `member` there when the helper or runner stopped it first. A launch that had already ended by itself keeps its own outcome, with the stop named in `launch.step`; its output is not delivered.

Some things can still happen after a stop:

- A prompt cut while it is being uploaded stops, but what the operating system already holds still goes to the provider.
- One file change that was already granted can finish.
- A request already sent to a forge runs to its own deadline.

`maknae status` shows `control: members=<n>, lost=<n>, kernel_channel=<ok|lost>`. A member is an agent's daemon, an agent's launch helper, a tool runner, the Egress Daemon or the proxy. A member with no exchange for 30 seconds is `lost`; when all are, the kernel's channel is `lost`. A lost member keeps what it was last told, and is sent everything when it returns. A person's launch helper is not counted. The journal names the member, as `maknaed: control: <name> lost` or `recovered`:

| Name | Member |
|---|---|
| `agent-<id>-<uid>` | that agent's `maknae-agentd` |
| `helper-<id>-<uid>` | that agent's `maknae-launch` helper |
| `runner-people`, `runner-agents` | the tool runner of a rootful host |
| `egress` | the Egress Daemon |
| `proxy` | `maknae-proxy` |

The same line then says which components hold the policy graph `maknaed` sent them for the accepted policy ([ADR-0044](../design/adr/ADR-0044-component-policy-graphs.md)): `graph:<name>=<current|behind>` for each of `egress`, `proxy`, `runner-people` and `runner-agents` the host runs, then `graph_agents=<current>/<held>` for agents' launch helpers and `graph_people=<current>/<held>` for people's, each only when there is one. For example, `control: members=4, lost=0, kernel_channel=ok, graph:egress=current, graph:proxy=behind, graph_agents=1/1` on a rootless host with one agent. A component is `current` when it reported holding the graph `maknaed` wants it to hold; anything else is `behind`, including the time between an accepted change and the new graph arriving. An agent or a person is never named. A person's launch helper is counted in `graph_people` while it is connected, and is still not a member. No component refuses work from its graph yet. The journal says why one is behind:

| Line | Meaning |
|---|---|
| `maknaed: graph: <name> cannot be built for policy <12 hex>: <error>` | the graph cannot be built, for example because it is over 1 MiB; `maknaed` names no version to that component until the next accepted change |
| `maknaed: graph: <name> cannot be signed: <why>` | `maknaed` holds no certificate yet, or signing failed; it tries again, waiting up to 300 seconds |
| `maknaed: graph: <name> received graph <12 hex> and did not apply it` | the component refused the graph; its own journal says why, as `maknae-vault: the kernel's policy graph was dropped (<why>); the graph held stays` |

Here `<name>` is `maknae-egress`, `maknae-proxy`, `maknae-tool-run-people`, `maknae-tool-run-agents`, `maknae-helper-<id>` or `person-<uid>`. A line is not repeated while its cause stays the same.

```bash
sudo jq -c 'select(.event=="control") | {ts, action, reason: .outcome.reason, control}' /var/log/maknae/audit.jsonl | tail -n 20
```

| Record | Reason | What to do |
|---|---|---|
| `control.state` | `<component> generation <n>`: what the component must hold stopped changed; `control.added` and `control.removed` name it. An entry in both came and went, or went and came back, since the last record. | Nothing. |
| `control.channel` | `lost` | Check that member's unit and its journal. |
| `control.channel` | `recovered` | Nothing. |
| `control.apply` | `failed: still-running` | Work was still running 30 seconds after the stop. Check the member's journal; restart its unit if the work does not end. When the member names a task run, this can open a stop notice or a containment incident. |
| `control.apply` | `failed: undecodable` | The member could not read what it was sent, so it stopped everything it does. Check that every Maknae package on the host is the same version. An agent reports this in its `agent.control` poll records instead, on every poll until it reads its next state. |
| `control.apply` | `late: applied <n>s after received` | The member applied the stop slowly. Check its load if it repeats. |
| `control.apply` | `failed: generation` | The member reports a state `maknaed` never sent. Restart its unit. |
| `control.notice` | `notice <id> opened: <trigger>` | A stop notice is open ([Stop notices](#stop-notices)). Records that name the same id, agent and task are one notice. |
| `control.incident` | `incident <id> opened: <trigger>; contained <who>` | A containment incident is open ([Containment incidents](#containment-incidents)). Records that name the same id, agent and contained subject are one incident. |

A `control.violation` record means an agent sent a request under a stop it had reported applying. The request is refused. Under a task stop it opens a stop notice, and for a contained agent, or a task held because of a containment, it opens a containment incident instead ([Stop notices and containment incidents](#stop-notices-and-containment-incidents)). Under a stop of the whole agent or the site, with no containment, it opens neither: check the agent's process log.

### Stop notices and containment incidents

`maknaed` refuses work under a stop or a containment, and it tells an administrator when work went on anyway. The two are reported apart:

| Report | Opened when | How to take it |
|---|---|---|
| Stop notice (`not stopping`) | a task run ordered stopped is still active | Ask for a look at the agent. It does not call for containing it. |
| Containment incident | an agent or its work went on after a containment | A compromise is possible, not proven. |

Neither takes any action by itself, and each stays open until an administrator acknowledges it.

#### Read and acknowledge them

`maknae status` shows them before its other lines, incidents first:

```text
CONTAINMENT INCIDENT: 1 open. An agent or its work went on after a containment. A compromise is possible, not proven.
incident 7  agent hobi  contained agent:hobi since 2026-12-29T09:00:00.000Z  opened 2026-12-29T09:00:31.000Z
  sent a request after acknowledging it was stopped; requests refused: 1
  Treat all of agent hobi's tasks as suspect, not only the one named here.
  Maknae has nothing stronger than containment. Check the agent's process log and the host.
  process log: journalctl -u maknae-agent@hobi.service
  audit trail: records with subject.agent hobi
  acknowledge: maknae notice-acknowledge 7
not stopping: 1 open
notice 8  task 0f1e2d3c4b5a69788796a5b4c3d2e1f0 run 1  agent jin  tasker uid:1003  stopped 2026-12-29T09:10:00.000Z  opened 2026-12-29T09:10:31.000Z
  cited the task without acknowledging the stop; requests refused: 1
  other active tasks: 2 (people: 1)
  process log: journalctl -u maknae-agent@jin.service
  audit trail: records with subject.task_id 0f1e2d3c4b5a69788796a5b4c3d2e1f0
  acknowledge: maknae notice-acknowledge 8
```

On macOS the process log line names `/usr/local/var/log/maknae-agent/<id>/agentd.err`. An incident that cites a task has a `task <id> run <n>` line. `requests refused` counts the agent's refused requests the report has seen; a restart of `maknaed` can lose the latest counts.

Once you have looked into one, clear it by its id:

```bash
maknae notice-acknowledge 7
```

It answers `incident 7 acknowledged` or `notice 8 acknowledged`, or `nothing is open under <id>` with a failing exit status. A report is cleared only once the audit trail holds the record of its opening. While that record is not yet appended, `maknaed` waits up to 5 seconds for it, then clears nothing, records `the opening of <id> is not recorded yet; nothing cleared`, and closes the connection with no answer, so the command fails. The trail is refusing records or is slow to take them; the journal's `AUDIT WRITE FAILED` lines say which it refused. Acknowledge it again once the trail takes records; after a write error, such as a full disk, that needs a restart of `maknaed`. Notices and incidents share one id space. An id that was shown and not yet stored when `maknaed` died can be given again, so check the kind in the answer. The agent acting again opens a new one. A component that already named a run does not open another for it until the agent is contained anew or `maknaed` restarts, so nothing coming back is not proof that the work ended: check the host.

- **Who may.** The list is `admin.notice.list` and the acknowledgement is `admin.notice.acknowledge`, both grantable to `admin` only, and both in the shipped `authz.yaml`. With `admin.status` alone, `maknae status` shows only the counts, as `containment incidents: <n> open (admin.notice.list shows them)` and `not stopping: <n> open (admin.notice.list shows them)`, and each run records a refused list request for each kind that is open.
- **An edited `authz.yaml`** does not gain the two terms from a package upgrade. Add them under `roles.admin.allow`, then reload ([Reload the policy](#reload-the-policy)):

  ```yaml
      - "admin.notice.list"
      - "admin.notice.acknowledge"
  ```

The reports are kept across a restart. Some things open neither; [ADR-0041](../design/adr/ADR-0041-control-plane-transport-and-identity.md) lists them, under its amendment 2026-12-29 (#775).

#### Containment incidents

An incident opens when:

- a contained agent sends a request after acknowledging it was stopped;
- a contained agent is still sending requests 30 seconds after the containment and has not acknowledged it (the incident says when its control session was down, so it may not have been told);
- a component reports a contained agent's work still running 30 seconds after it was told of the containment;
- an agent that is not contained goes on with a task held because its tasker, or whoever started its chain, is contained: it acts on it after acknowledging the stop, cites it 30 seconds or more after without acknowledging, or a component reports it still running.

There is one incident for an agent and a contained subject; later requests are counted on it. A contained agent that obeys opens none. Releasing the containment does not clear it: only an acknowledgement does.

A compromise is possible, not proven. Check:

1. **The process log**, which the incident names. The agent writes it, so a compromised agent can lie in it.
2. **The audit trail.** The agent cannot write it. Its requests carry `subject.agent`:

   ```bash
   sudo jq -c 'select(.subject.agent=="hobi") | {ts, action, task: .subject.task_id, object, result: .outcome.result, reason: .outcome.reason}' /var/log/maknae/audit.jsonl
   ```

   A network connection a tool made is recorded as `proxy.connection.*` under the proxy's account. Its `connection.invocation` is the `object` of the agent's launch record, or the `web.invocation` of its web call.
3. **The host:** what runs as the agent's account. The account need not be named after the agent, so read its uid first:

   ```bash
   sudo grep uid /etc/maknae/agents/hobi/enrollment.yaml
   ps -u <uid> -o pid,lstart,command
   ```

   On Linux some of a tool's processes run under other accounts, which `ps -u <uid>` does not list. List them by unit. `sudo /usr/libexec/maknae/maknae-tool-run --mode` prints the runtime mode:

   ```bash
   systemd-cgls -u maknae-agent@hobi.service
   systemd-cgls -u maknae-launch@<uid>.service       # rootless: the agent's own helper
   systemd-cgls -u maknae-tool-run-agent.service     # rootful: its launches are under launches/<uid>
   ```
4. **Stop the agent's service**, and keep it down over a reboot:

   ```bash
   sudo systemctl disable --now maknae-agent@hobi.service      # Linux
   sudo launchctl disable system/io.maknae.maknae-agentd.hobi  # macOS
   sudo launchctl bootout system/io.maknae.maknae-agentd.hobi  # macOS
   ```

   In rootless mode this stops the agent's helper and its tools too. In rootful mode it does not: `maknaed` orders a contained agent's launches killed, and if one is still listed, stop the agents' runner, which ends the launches of every agent on the host. Start its two sockets again when you are done:

   ```bash
   sudo systemctl stop maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket maknae-tool-run-agent.service
   ```

**Once an agent is contained, treat all of its tasks as suspect**, not only the one an incident names, and whether or not an incident is open: containment is the `adversary` role in action. An incident about the agent's own containment says so. To find them:

- **Held tasks:** `maknae held --agent hobi` lists the held tasks it was given, gave, or that sit in a chain it started. A containment holds its queued and working tasks, and every task it gave or started a chain of.
- **Everything it did, reported work included:** the audit trail's records for the agent, as above. A report it had already made on a task a person gave it is not held, and the tasker can still collect it.

This is about a contained agent. It does not follow from a stop notice, nor for an agent that is not contained and only worked a task held because somebody else was contained.

#### Stop notices

A run is ordered stopped when its task is stopped or dropped, by itself or with all of a person's work, or, for a sub-task, when its parent stops working (stopped, reported, lapsed or removed). A notice opens when its agent, or a component working for it, goes on anyway:

- the agent sends a request under the task stop after acknowledging it;
- the agent cites the task 30 seconds or more after the stop, without acknowledging it;
- a component reports the run still running 30 seconds after the stop.

A task held because of a containment opens an incident, not a notice.

A stop notice asks for a look at the agent. It does not call for containing it. Read the process log and the records for the task. `tasker` is who gave the task, not who stopped it; the task's `session.task` records say who stopped it. `other active tasks` is how many other tasks the agent has queued or working, and for how many people, so you know whose work you would touch.

At most 8 notices are open for one agent. When 8 are, the list says so, and no more open for that agent until one is acknowledged. The limit does not hold back a containment incident.

### Release held tasks

Containment holds the tasks around the contained subject ([Tasks](#tasks)) and the posts on the board that subject wrote or owns ([The board](#the-board)), and lifting the containment releases none of them. Once the containment is lifted, list the held tasks and release them, and the held posts with them:

```bash
maknae held
maknae held --user mallory
maknae held --agent hobi
maknae held release 0f1e2d3c4b5a69788796a5b4c3d2e1f0
maknae held release --user mallory
maknae held release --uid 4242
maknae held release --agent hobi
```

- **Who may.** Both commands are decided as `admin.release`, the grant that lifts a containment. An agent is never permitted it: an agent is never bound `admin`, and the PDP refuses an agent every `admin.*` term but `admin.whoami`, whatever any policy grants.
- **What a filter selects.** `--user` or `--uid` selects every held task whose tasker is that person, whose chain that person started, or that was given to an agent running as that uid. `--agent` selects every held task that agent gave, every task in a chain it started, and every task given to it. These are the tasks containing that subject could have held. Without a filter, `maknae held` lists every held task; `maknae held release` needs one task, one account or one agent. A name is resolved as `maknae release` resolves it, so a contained person whose account was deleted is still found by name; an unknown name is refused `unknown-account`, and the other refusals are the codes in [Contain a subject over the wire](#contain-a-subject-over-the-wire).
- **What the list shows.** One line per held task, in store order, every page:

  ```text
  0f1e2d3c4b5a69788796a5b4c3d2e1f0  hobi  mallory (uid 4242)  held from working  cause tasker contained  held since 2026-11-15T09:12:44.000Z
  ```

  The columns are the task, the agent it was given to, the tasker, the state it was held from, whose containment holds it (`tasker contained`, `root contained` or `agent contained`) and when the hold was written, in UTC. The tasker is the name and uid from the last applied load, `uid <n>` when the load has no name for it or the name and uid together are longer than 256 bytes, `agent <id>`, or `remote <id>` (`remote` when that is longer than 256 bytes). A field the store did not record prints `unknown`. The list never shows the task's text, its follow-ups or its report.
- **What a release does.** Each task is released or refused on its own, one line each:

  ```text
  0f1e2d3c4b5a69788796a5b4c3d2e1f0 released, now queued
  a0b1c2d3e4f5061728394a5b6c7d8e9f refused: parent 0f1e2d3c4b5a69788796a5b4c3d2e1f0 is held; release it first: maknae held release 0f1e2d3c4b5a69788796a5b4c3d2e1f0
  ```

  A task held while `queued` or `working` is released `queued` and handed out again. The Agent Daemon runs it afresh: it does not resume a conversation it kept from before the hold, and it does not report it `stopped: agent restarted` even if it restarted while the task was held. Any partial work from before the hold stays in the tasker's partition. A task held while `reported` or `closed` is released as it was, and its tasker collects it as a new report or close; it is kept for 30 days from the release.
- **Refusals.** A release is refused while any cause of the hold is still contained: `tasker still contained`, `root still contained` (the person or agent who started the chain), or `agent still contained` (for a task that was open when held). Lift that containment first. `tasker unresolved` or `root unresolved` (its agent is no longer enrolled) refuses a task whose tasker, or the agent that started its chain, has had its enrollment removed: Maknae can no longer tell whether that agent is contained, so it does not release the task. `parent <task> is held` refuses a sub-task until its parent is released; a release by account or agent reaches a parent before its sub-tasks, so a sub-task is refused this way only when its parent stayed held. `not held` (already released) and `no such task` change nothing.
- **When a release stops.** `<task> not done; try again` means nothing was written and the task is still held. `<task> outcome unknown; run maknae held to see whether it is still held` means the write was started and not confirmed. `<task> not authorized; check your admin.release grant` means the policy, decided again for that task, no longer grants you `admin.release`. On any of these the command stops at that task. A repeat of a single-task release retries that task; a repeat with `--user`, `--uid` or `--agent` selects from the start again, so it also reports again every earlier task that is still held and refused. A repeat is safe after either of the first two: a task whose release landed answers `not held`.
- **Held posts.** A release by `--user`, `--uid` or `--agent` also releases the posts held for that person or agent's account, after the tasks: a post is held for the account that wrote it and for the person whose board it is on, and each is a hold of its own. The command continues past the last task page and prints, per page that released posts, `<n> post hold(s) lifted`, and at the end `<n> post hold(s) remain` when any are still held. A page releases at most 32 holds; the command asks for the next page until one releases none. A subject who is still contained has none released, and neither does a release of one task by id, or of an agent that is no longer enrolled: release the posts of a de-enrolled agent by naming its account with `--user` or `--uid`. Each hold is recorded before it is lifted ([The board](#the-board)). A hold counts as lifted only if it stayed lifted: when the subject is found contained again right after the write, the hold is written back, the trail records `post not released: contained again`, the hold is not counted and the page stops. A read walks the board in order: a post that is held when a later post is sent to an agent may be passed by that later post's acknowledgement, and is then not delivered to that agent when it is released.
- **Exit status.** `maknae held` exits 0 once every page is listed. `maknae held release` exits 0 only when every task it reached was released and no post hold remains, and 1 when any was refused, when it stopped early, when posts remain held, or when the whole request was refused.

Read the trail. Each task a release reaches has its own `admin.release` record, `object: task:<id>`, whose reason ends `; requested by uid <n> in session <s>`: `task released: held from <state>, now <state>`, `task release refused: <why>`, `task release not done: <why>` or `task release outcome unknown: <why>` ([ADR-0019](../design/adr/ADR-0019-audit-record-model.md), amendment 2026-11-15). A list writes only the request's own record.

```bash
sudo jq -c 'select(.action=="admin.release") | {ts, uid: .source.uid, task: .subject.task_id, result: .outcome.result, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 20
```

### Contain a subject by editing bindings.yaml

Edit `bindings.yaml` in place, then reload:

```bash
sudoedit /etc/maknae/bindings.yaml
sudo systemctl reload maknaed                          # Linux
sudo launchctl kill SIGHUP system/io.maknae.maknaed    # macOS
```

```yaml
schema_version: 1
bindings:
  admin: ["alice"]
  user: ["bob"]
  adversary:
    - "mallory"
    - uid: 4242
```

- **Once a `bindings:` key exists, only the entries it lists hold a role.** Enroll lists the enrolling user under `admin`; keep yourself there. Only a keyless file, as shipped and not yet re-enrolled, leaves the enrolled principal as `admin` by fallback.
- **Deleting is not resetting.** Once `maknaed` enforces a `bindings:` key, deleting `bindings.yaml` or removing its `bindings:` key changes nothing: every binding and containment stands, the loss is recorded (`graph.sync`, `lost: …`) and `maknae status` shows `bindings.yaml lost`. `sudo maknae policy sync` puts the file back; the automatic sync restores only a missing file, and a removed `bindings:` key is restored by running the sync on a terminal. Returning to the shipped default, the enrolled principal as the only `admin`, takes `sudo maknae reseed` with a `bindings.yaml` that has no `bindings:` key ([Reseed](#reseed)).
- **Contain a subject** by listing its username under `adversary`, or its id as `- uid: <n>`. A `uid:` entry contains the id whether or not an account has it, and does not depend on the user directory.
- **Containment wins.** A uid listed under `adversary` and under another role is contained, and a `graph.identity` record says so: `uid 1003 (mallory) is under adversary, user; containment wins and it is contained`.
- **One uid under two other roles holds no role**, whether by one name or two: `uid 1002 (gus, gustav) is under guest, user; it holds no role`. Keep one of them.
- **A name with no account holds no role**, and the rest of the file loads: `'bob' under user has no account on this host; it holds no role`. Under `adversary`, the name contains nothing: `'trudy' under adversary has no account on this host, so the name contains nothing; a "- uid: <n>" entry contains an id whether or not it has an account`.
- **Release a containment** by deleting its entry and reloading, or over the wire with `maknae release` (above). The reload records one release per containment it ends, ahead of the store write: `uid 1003 ('mallory') is no longer contained: bindings.yaml no longer lists it under adversary`; `maknae release` records `… is no longer contained: an operator released it over the wire`. A typo in a contained name (`malory` for `mallory`) also ends that containment, and the release record shows it.

Read the result:

```bash
maknae subject-list
maknae status
sudo jq -c 'select(.action=="graph.identity") | {ts, event, result: .outcome.result, posture: .outcome.posture, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 20
```

`maknae subject-list` prints one row per subject the file names, with its uid, the role it is listed under, a label and its state. The labels come from the last applied load, never from a live account lookup:

```text
UID   ROLE       SUBJECT                 STATE
0     admin      root (uid 0)            bound admin
666   adversary  uid 666 (mallory)       contained (carried forward)
1002             uid 1002 (gus, gustav)  unbound (conflict: guest, user)
-     user       ghost (no account)      unresolved (no account)
-     adversary  trudy (no account)      unresolved adversary (no account, not contained)
```

A contained subject is one row, labelled with every name under `adversary` that claims it; the `containment wins` record names any other role it is also listed under. A carried-forward row also lists the names whose bindings it overrides.

`maknae status` prints only the counts by kind, with no names or uids. Each is a separate grant: `admin.subject.list` discloses who holds what, and `admin.status` does not.

A subject that holds no role is decided like any uid the file does not list, which denies in the default build. A contained subject is denied by a mandatory decision that nothing overrides.

**When the user directory is down.** sssd or LDAP being unavailable usually reads as "no such user", the same as a deleted account, and on macOS a failed lookup cannot be told from a missing account at all. A contained name that stops resolving stays contained under its stored uid (carried forward) until you remove it from `adversary:`. The record says `'mallory' under adversary no longer resolves; uid 666 stays contained (carried forward)`, followed by `; this overrides <name> (<role>)` if another name in the file now has that uid. A name that never resolved is not contained, and a role binding to a directory name holds no role until the directory is back. After an outage at a reload or at boot, reload once the directory is back. On Linux the unit's ordering after `nss-user-lookup.target` waits only for the local lookup services (such as sssd) to start, not for the directory server; launchd has no such ordering. A lookup that fails with an error other than "no such user" refuses the whole load (`looking up '<name>' failed (errno <n>); nothing was changed`). On macOS that includes an account whose passwd record is larger than 4 KiB, which refuses every load while the file names it (#501).

---

## Sync live identity changes back to bindings.yaml

`maknaed` keeps the bindings it enforces in its kernel graph store. Root changes them by editing `bindings.yaml` and reloading. A live edit, made by `maknae contain`, `maknae release` or the kernel's own containment, changes them in the store directly. A live edit is not in `bindings.yaml` until it is synced back, so until then a reseed drops it and a reader of `/etc/maknae` does not see it. Sync back writes the enforced bindings into `bindings.yaml`. The daemon never writes `/etc/maknae`: it publishes a mirror, and root installs it. A release needs `sudo maknae policy sync` at a terminal; the opt-in automatic sync installs a containment, never a release.

### The mirror

After every change to the bindings it enforces (a start, a reload or an accept that changed them, an adoption, a live edit), `maknaed` writes the mirror: `/var/lib/maknae/bindings.mirror.yaml` on Linux, `/usr/local/var/db/maknae/state/bindings.mirror.yaml` on macOS, `_maknae`, mode `0600`. It holds usernames, roles and the contained list, never a reason. Do not edit it. The journal says `maknaed: sync: mirror revision <n> published (sha384:<12 hex>)`. The daemon removes the old mirror before it stores a change and writes the new one after, so a crash between the two leaves no mirror, never an older one, until the next start publishes it. If the old mirror cannot be removed, the change is refused: `the previous bindings mirror could not be removed before the commit: <cause>; nothing was applied`. A change refused for any reason marks the mirror stale (`maknae status` shows `mirror stale`), and the next reload publishes it again.

```yaml
# maknae bindings mirror v1: install it with sudo maknae policy sync; do not edit
# revision: 7
# config: "/etc/maknae"
# base: sha384:<96 hex digits>
# conflicts: 1
# conflict: "eve"
schema_version: 1
bindings:
  admin:
    - "root"
  adversary:
    - "eve"
    - uid: 4242
```

`revision` is the store revision it was rendered at, `config` the configuration directory the daemon reads, `base` the hash of the `bindings:` section of the last `bindings.yaml` the daemon loaded (`absent` or `missing` when there was none), and each `conflict` line one entry the merge failed closed.

**A mirror that cannot be published.** If the render or the write fails, the change it describes stands; the daemon removes the old mirror, records `graph.sync` `mirror render failed: <cause>; the transition at revision <n> stands; the stale mirror was removed`, and `maknae status` shows `mirror stale` until a later reload publishes it. Do not sync while `maknae status` shows `mirror stale`. If removing the mirror also failed, the record ends `the stale mirror could not be removed: <cause>`. Fix the cause the record names, reload, and sync once `mirror stale` is gone.

### How bindings.yaml and live state merge

The store keeps three values: the **base**, the `bindings:` section of the last `bindings.yaml` `maknaed` loaded; the **live** section, the base with every live edit applied, which is what `maknaed` enforces; and the **conflicts**. At every start and reload, `maknaed` compares `bindings.yaml` with them entry by entry. An entry is a username, or a `uid: <n>` under `adversary`, and its value is the roles that list it.

**A live edit needs explicit bindings.** While no `bindings:` key is enforced, a live edit is refused with `bindings.yaml has no bindings: key; a live identity edit needs explicit bindings`, and nothing changes; a daemon whose running graph holds no merge state refuses one with `the running graph carries no sync base`.

| The entry | Result |
|---|---|
| is unchanged in `bindings.yaml` since the base | The live value stands, live edits included. |
| was changed by root and by no live edit | `bindings.yaml`'s value. |
| was changed by root to the value a live edit gave it | That value. This is how a synced file is recognised: a load whose only changes are such entries records `adopted`, with no root edit. |
| was changed by root and, differently, by a live edit | A **conflict**. The entry fails closed: contained if either side contains it, and otherwise listed under no role, which denies. It is recorded, and counted in `maknae status`, until it clears. If `bindings.yaml` already holds the fail-closed value, there is no conflict. |

A conflict clears when root edits that entry again, and root's new value wins, when `bindings.yaml` comes to hold the fail-closed value, which a sync does, or when a live edit changes that entry. After a live edit clears it, root's next edit of the entry is merged against the new live value like any other, so an edit made without seeing that live edit is a new conflict, not an override. After the merge the base is `bindings.yaml`'s section and the live section is the merged one. An entry is **unsynced** while its live value differs from the base.

**Deleting is not resetting.** Once the base holds a `bindings:` key, a `bindings.yaml` that goes missing, or loses its `bindings:` key, is not a root edit. Nothing changes: no binding ends, no containment is released, the loss is recorded (`graph.sync`, `lost: bindings.yaml is missing; …` or `lost: bindings.yaml has no bindings: key; …`), and `maknae status` shows `bindings.yaml lost`. `sudo maknae policy sync` restores the file with no prompt. With no terminal, as the automatic sync runs, it restores only a missing file; a removed `bindings:` key is restored by a manual sync on a terminal. Returning to principal-as-admin, where the enrolled principal is the only `admin`, takes `sudo maknae reseed` over a `bindings.yaml` with no `bindings:` key ([Reseed](#reseed)).

**The first start of this version** finds a store with no merge state, takes `bindings.yaml` as both base and live, and records `sync base created from bindings.yaml (the store had none)` with a `kernel` transition. If the store holds explicit bindings and `bindings.yaml` is missing or has no `bindings:` key at that start, the start refuses (exit 3; [The kernel graph store refuses to start](#the-kernel-graph-store-refuses-to-start)).

### Install the mirror: `sudo maknae policy sync`

```bash
sudo maknae policy sync --check                        # show what it would change
sudo maknae policy sync
sudo systemctl reload maknaed                          # Linux
sudo launchctl kill SIGHUP system/io.maknae.maknaed    # macOS
```

`maknae policy sync` runs as root. It reads the mirror (owned by `_maknae`, no group or other access, a regular file with one link, at most 1 MiB) and validates it with the daemon's own grammar and role rules. It reads `/etc/maknae/bindings.yaml` through its root-owned directory, and refuses if the file's `bindings:` section is not the mirror's base, because then root has edited it since `maknaed` loaded it. It prints the difference one entry per line, such as `adversary: +uid:4242` or `user: -bob` (and `bindings: absent -> present` when the key appears), then installs `/etc/maknae/bindings.yaml` atomically, `root:_maknae 0640`, and prints `installed /etc/maknae/bindings.yaml from the mirror at revision <n>; reload maknaed to adopt it: sudo systemctl reload maknaed` (`sudo launchctl kill SIGHUP system/io.maknae.maknaed` on macOS). It writes no other path, never signals `maknaed` and never writes the audit trail. The reload adopts the file and records `adopted: bindings.yaml holds the live section (<n> unsynced entries)` with a `kernel` transition. `--check` stops after printing the difference.

- **Conflicts.** When the mirror lists conflicts, it prints `the mirror fails these entries closed (contained, or unbound when neither side contained them):` and `  conflict: <entry>` for each, then asks `install bindings.yaml with these entries as the mirror holds them? [y/N] `. Only `y` or `yes` installs; any other answer is `not installed: the conflicts were not accepted`. With no terminal it refuses with `the mirror lists <n> conflicts; run sudo maknae policy sync on a terminal to review them`, so the automatic sync never installs a conflict over a present `bindings.yaml`. Restoring a lost file is the exception: it installs the mirror as `maknaed` enforces it, entries on the conflict list included (next item).
- **Grants and releases need a terminal.** With no terminal, `policy sync` installs only a tightening: every entry whose roles change must lose a role binding or gain `adversary`. When an entry gains `admin`, `user` or `guest`, or leaves `adversary`, it prints the difference, installs nothing, writes `maknae: an unattended sync installs only tightenings; these entries gain a role or leave adversary: <entries>; nothing was installed; run sudo maknae policy sync on a terminal to review the change` and exits 5. Roles are independent, so moving an entry from `admin` to `user` is a grant of `user` and needs a terminal too. The sync also looks each name up on the host and judges every account the way `maknaed` resolves it: an account listed in two roles holds neither, so removing one of them is a grant of the other, and two names for one account count as one. A change to an account is installed unattended only when it ends contained, unchanged, unbound, or unlisted from a role it held; any other change refuses with exit 5, naming every entry for that account. A name with no account is its own subject, judged by the same rule over its own roles, so removing one of two roles from a name not yet created is refused too. One case cannot be decided at sync time: two names with no account yet that later turn out to be the same account. The sync judges them as two subjects, so a change that is a tightening for each can bind that account once both names resolve. A lookup that fails, rather than finding no account, refuses with `cannot look up '<name>': <cause>; nothing was installed` (exit 2). `_maknae` writes the mirror, so the automatic sync never installs a grant it proposes. Run `sudo maknae policy sync` on a terminal to review the difference and install it. `--check` with no terminal prints the same line, without the last two clauses, after the difference. Restoring a missing file is the exception: it installs the bindings `maknaed` already enforces (next item). In every mode, terminal or not, a mirror with no `bindings:` key never replaces a `bindings.yaml` that has one: the sync refuses with `the mirror has no bindings: key; it cannot replace bindings.yaml's bindings; nothing was installed` (exit 2).
- **A lost file.** When `bindings.yaml` is missing or has no `bindings:` key, it prints `restoring bindings.yaml, which is missing or has no bindings: key, from the bindings maknaed enforces`, lists any conflict as `  conflict (installed as maknaed enforces it): <entry>`, restores the file with no prompt, and prints `restored /etc/maknae/bindings.yaml from the mirror at revision <n>; …`. With no terminal it restores only a missing file. A file that is present with no `bindings:` key, the shipped file included, is not restored: the sync writes `maknae: bindings.yaml has no bindings: key; restoring it needs an administrator: run sudo maknae policy sync at a terminal`, installs nothing and exits 5, and `--check` prints `an unattended sync would refuse: …` after the difference. If such a file appears while an unattended restore runs, the sync refuses with `bindings.yaml changed during the sync; …`.
- **Nothing to do.** When `bindings.yaml` already holds the mirror's section it prints `bindings.yaml already holds the mirror; nothing to install`. Comments and layout do not count.
- **The installed file** starts with one line, `# installed by sudo maknae policy sync from maknaed's mirror at revision <n>`, followed by the bindings in the mirror's layout. It replaces any comment root wrote in `bindings.yaml`; keep notes elsewhere.
- **One writer at a time.** `policy sync` checks `bindings.yaml` again just before it renames the new file over it, after any prompt, and refuses with `bindings.yaml changed during the sync; …` if root changed it in the meantime. A root edit that lands between that last check and the rename is still overwritten. Edit `bindings.yaml` or run the sync, not both at once. With the automatic sync enabled, that window opens at every mirror change.

| Exit | Meaning |
|---|---|
| 0 | Installed or restored. |
| 1 | `--check` found something to install or restore. |
| 2 | Refused; the cause is on standard error as `maknae: <cause>`. Nothing was installed. |
| 3 | Nothing to install. |
| 4 | No mirror to install: `maknae: maknaed has published no mirror (…)` on standard error. Nothing was installed. Without a terminal the sync first waits up to 2 seconds for the mirror to appear, because `maknaed` removes the old mirror before each change and publishes the new one after it. |
| 5 | Needs an administrator: with no terminal, the mirror grants a role or releases an entry from `adversary` (the entries are named on standard error), or `bindings.yaml` is present with no `bindings:` key and would be restored. Nothing was installed. |

| Refusal | What to do |
|---|---|
| ``maknae policy sync must run as root: run `sudo maknae policy sync` `` | Run it with `sudo`. |
| `bindings.yaml changed since maknaed last loaded it; reload maknaed so it merges, then sync again`, `bindings.yaml changed during the sync; nothing was installed; reload maknaed so it merges, then sync again` | Reload `maknaed`, check `maknae status` for conflicts, then sync again. |
| `the mirror changed during the sync; nothing was installed; run sudo maknae policy sync again` | The mirror was replaced or its content changed while the sync ran, even at the same revision. Run it again. If it repeats, check `maknae status` and the trail. |
| `the mirror has no bindings: key; it cannot replace bindings.yaml's bindings; nothing was installed` | `maknaed` never publishes a keyless mirror over explicit bindings. Do not install it: check `maknae status` and the trail, then reload so the daemon writes the mirror again. |
| Exit 4, `maknaed has published no mirror (it replaces the mirror after each change; if this persists, see maknae status); nothing was installed` | Usually a change is being published: run it again. If it persists and `maknae status` shows `mirror stale`, read the `mirror render failed` record, fix its cause and reload. |
| `the mirror lists <n> conflicts; run sudo maknae policy sync on a terminal to review them`, `not installed: the conflicts were not accepted` | Run it on a terminal, review the conflicts and answer `y`, or edit those entries in `bindings.yaml` and reload. |
| Exit 5, `an unattended sync installs only tightenings; these entries gain a role or leave adversary: <entries>; …` | Review the change: run `sudo maknae policy sync` on a terminal. If a grant or release is not one an administrator made, do not install it; check `maknae status` and the trail for who changed the bindings. |
| Exit 5, `bindings.yaml has no bindings: key; restoring it needs an administrator: run sudo maknae policy sync at a terminal` | Run `sudo maknae policy sync` on a terminal and review the bindings it restores. |
| `maknaed reads its configuration from <dir>, not /etc/maknae; policy sync installs only /etc/maknae/bindings.yaml` | The daemon runs with another configuration directory. Copy the entries into its `bindings.yaml` by hand. |
| `the mirror is not valid: <cause>`, `cannot read the mirror <path>: <cause>`, `cannot use the state directory <dir>: <cause>` | Do not edit the mirror. Check the state directory's owner and mode, then reload so the daemon writes the mirror again. |
| `bindings.yaml is not valid: <cause>`, `cannot read /etc/maknae/bindings.yaml: <cause>`, `cannot use /etc/maknae: <cause>` | Fix the file or the directory (configuration §2.3), then reload. |
| `cannot install /etc/maknae/bindings.yaml: <cause>` | Check the directory and its file system. |
| `no such group: _maknae; is maknae installed?` | Install the package. |

### Sync automatically (opt-in)

The packages install a watcher that runs `maknae policy sync` as root each time the mirror changes, and ship it disabled. When the sync installs, the watcher reloads `maknaed` so the daemon adopts the file. That reload, like any `SIGHUP`, also applies an `authz.yaml` edit not yet reloaded. The watcher installs only tightenings: a removed role binding or an added containment. A grant (an entry gaining `admin`, `user` or `guest`) or a release (an entry leaving `adversary`) needs `sudo maknae policy sync` on a terminal. The watcher restores `bindings.yaml` only when the file is missing; a file with its `bindings:` key removed, such as the shipped file put back, needs a manual sync on a terminal (exit 5). A sync with nothing to install or no mirror to install (exit 3 or 4) reloads nothing and succeeds. A refused sync (exit 2, a conflict included) and a grant or release (exit 5) fail the run and reload nothing; run the sync by hand on a terminal to see why.

On Linux, opt in, check and opt out with:

```bash
sudo systemctl enable --now maknae-policy-sync.path
systemctl status maknae-policy-sync.service; journalctl -u maknae-policy-sync.service
sudo systemctl disable --now maknae-policy-sync.path
```

The packages ship `/usr/lib/systemd/system-preset/80-maknae.preset`, which disables both units, so `systemctl preset-all` or `systemctl preset maknae-policy-sync.path` turns an opt-in back off. To keep it, add a preset of your own that sorts earlier, for example `/etc/systemd/system-preset/50-maknae-local.preset` holding `enable maknae-policy-sync.path`.

On macOS, opt in and out with:

```bash
sudo launchctl enable system/io.maknae.policy-sync
sudo launchctl bootstrap system /Library/LaunchDaemons/io.maknae.policy-sync.plist
sudo launchctl bootout system/io.maknae.policy-sync
sudo launchctl disable system/io.maknae.policy-sync
```

The job writes to `/Library/Logs/maknae-policy-sync.log`. It runs `/usr/local/bin/maknae`; if the CLI is not installed, each run exits 127 and installs nothing.

**Debian conffile.** `bindings.yaml` is a conffile, and a synced one is locally modified, so an upgrade whose package ships a changed default asks whether to keep it. Keep yours, which is the default.

### The `graph.sync` records

Every merge and sync event is an audit record with `action:"graph.sync"`. An entry is shown as its username, escaped and in double quotes, or as `uid:<n>`.

| When | Result | `graph.anchor` | Reason |
|---|---|---|---|
| The first start over a store with no merge state | `permit` | `syncing` | `sync base created from bindings.yaml (the store had none)` |
| A load that adopts a file holding the live section | `permit` | `syncing` | `adopted: bindings.yaml holds the live section (<n> unsynced entries)` |
| A load that finds a conflict | `permit` | `syncing` | `conflict: <entry> changed in bindings.yaml and by an unsynced live transition; failed closed: contained` (or `unbound`) |
| A load that clears a conflict | `permit` | `syncing` | `conflict resolved: <entry>: bindings.yaml changed it again`, or `…: bindings.yaml holds the fail-closed value` |
| A live edit that clears a conflict, written ahead after the live edit's own record | `permit` | `syncing` | `conflict resolved: <entry>: a live edit changed it` |
| A live edit, written ahead | `permit` | `syncing` | `live (<operator\|kernel>): contain <entry>`, `release uid:<n> (uid:<n>, "<name>", …)` listing every claimant it removed, `bind <role> <name>` or `unbind <name>`; a name is in double quotes, with `\`, `"` and control characters escaped, like an entry. An operator's record continues `; requested by uid <n> in session <s>` and, for a contain, `; reason "…"` |
| A live edit, applied | `permit` | `live-applied` | `live applied: revision <n>`, followed by `; store not durable: <cause>` and `; checkpoint append failed: <cause>` when those happened; the record carries `policy_sha384` |
| `bindings.yaml` lost | `deny`, posture `unavailable` | none | `lost: bindings.yaml is missing; the enforced bindings stand; restore them with sudo maknae policy sync, or run sudo maknae reseed to return to principal-as-admin` (or `has no bindings: key` for `is missing`) |
| The mirror not published | `deny`, posture `unavailable` | none | `mirror render failed: <cause>; the transition at revision <n> stands; the stale mirror was removed` (or `; the stale mirror could not be removed: <cause>`) |

The `syncing` records are written ahead of the store transition at their revision, which is `intent recorded (kernel)` for a first sync base or an adoption alone, `intent recorded (root-file)` when root's edits changed the bindings, and `intent recorded (operator)` or `(kernel)` for a live edit. Like a release, each happened only if a `graph.checkpoint` with reason `transitioned` follows at that revision. A start records a lost file every time it finds it, and a reload only when the loss is new.

**`maknae status`** prints `identity sync: <n> unsynced, <m> conflicts`, followed by `, bindings.yaml lost` and `, mirror stale` when they apply. It never prints a name, a uid or a hash.

---

## Enroll an Agent Daemon

An Agent Daemon runs under its own service account, one per agent, and reaches `maknaed` only on the agent socket and its control socket, `control.sock`. Its configuration is the directory `/etc/maknae/agents/<id>/`: `enrollment.yaml` and `agent.yaml`, which `maknae enroll agent` writes, and `policy.yaml`, a commented starter that enroll writes when none exists and you edit, and optionally `persona.md`, which you write ([configuration §6.4](configuration.md#64-enrolling-an-agent-daemon) has every rule and refusal). The steps below use the agent id `hobi`. They are not yet measured on a live host.

1. **Create the agent's account.** Enroll never creates it; it checks it, and refuses an account that fails any of these:

   - it exists, has its own uid (no other account name resolves to that uid), and is not root, the principal's account, `_maknae` or `_maknae-egress`;
   - it is a member of `maknae-agents`, and not of `maknae`, `_maknae` or `_maknae-egress`;
   - its shell is `/usr/sbin/nologin`, `/sbin/nologin`, `/usr/bin/nologin`, `/bin/false` or `/usr/bin/false`;
   - no other agent is enrolled with its uid, and `bindings.yaml` does not name it under `admin`, `user` or `guest` (naming it under `adversary` contains it);
   - its home is an absolute, existing directory, written exactly as the system resolves it (no symbolic link, `.`, `..`, repeated or trailing `/`), with no whitespace, control character, `%`, `"`, `'` or `\`, and on Linux only `A-Z`, `a-z`, `0-9`, `.`, `_`, `-` and `/`;
   - on an SELinux host, its home is labelled `maknae_agent_home_t`;
   - on a host with the AppArmor profile installed, the kernel enforces AppArmor.

   The daemon also reads a persona from the home only when the account owns it and neither group nor others can write it, so create the home `0750` (or `0700`), owned by the account. Give the account its own primary group. No person belongs in `maknae-agents`: the agent socket and the control socket are group-owned by it.

   **RHEL family (EL9, EL10).** Agent homes go in `/var/lib/maknae-agents`, which the package creates; the SELinux domain writes nowhere else.

   ```bash
   sudo useradd --system --user-group --groups maknae-agents \
     --home-dir /var/lib/maknae-agents/hobi --no-create-home \
     --shell /usr/sbin/nologin --comment "Maknae agent hobi" hobi
   sudo install -d -m 0750 -o hobi -g hobi /var/lib/maknae-agents/hobi
   sudo restorecon -RF /var/lib/maknae-agents/hobi
   ls -Zd /var/lib/maknae-agents/hobi    # ... maknae_agent_home_t ...
   id hobi                               # groups include maknae-agents and nothing Maknae else
   ```

   **Debian 13.** The same layout; the package creates `/var/lib/maknae-agents`.

   ```bash
   sudo useradd --system --user-group --groups maknae-agents \
     --home-dir /var/lib/maknae-agents/hobi --no-create-home \
     --shell /usr/sbin/nologin --comment "Maknae agent hobi" hobi
   sudo install -d -m 0750 -o hobi -g hobi /var/lib/maknae-agents/hobi
   id hobi
   ```

   **macOS (Apple Silicon).** Choose an id below 500 that no user or group holds, so the account stays off the login window, and put the home under `/usr/local/var/maknae-agents` (`/var` is a symbolic link on macOS, so a home under it is refused).

   ```bash
   id=$(for i in $(seq 450 499); do
          dscl . -search /Users UniqueID "$i" | grep -q . && continue
          dscl . -search /Groups PrimaryGroupID "$i" | grep -q . && continue
          echo "$i"; break
        done)
   [ -n "$id" ] || { echo "no free id in 450-499; choose one by hand" >&2; exit 1; }
   sudo dseditgroup -o create -i "$id" -r "Maknae agent hobi" hobi
   sudo dscl . -create /Users/hobi
   sudo dscl . -create /Users/hobi UniqueID "$id"
   sudo dscl . -create /Users/hobi PrimaryGroupID "$id"
   sudo dscl . -create /Users/hobi UserShell /usr/bin/false
   sudo dscl . -create /Users/hobi NFSHomeDirectory /usr/local/var/maknae-agents/hobi
   sudo dscl . -create /Users/hobi RealName "Maknae agent hobi"
   sudo dscl . -create /Users/hobi Password '*'
   sudo dscl . -create /Users/hobi IsHidden 1
   sudo dseditgroup -o edit -a hobi -t user maknae-agents
   sudo install -d -m 0755 -o root -g wheel /usr/local/var/maknae-agents
   sudo install -d -m 0750 -o hobi -g hobi /usr/local/var/maknae-agents/hobi
   id hobi
   ```

   Do not name the account in `bindings.yaml`, except under `adversary` to contain it.

2. **Create the agent's Vault objects.** On the agent AppRole mount (default `maknae-agent-approle`, never `maknaed`'s): the role `agent-hobi` with the policy `maknae-agent-hobi`, and the entity `maknae-agent-hobi` with an alias on the agent mount named by the role's RoleID. Configuration §6.4 lists what each must allow. `deploy/vault-pki` is one way to create them (`maknae_agents = { hobi = {} }`); manage them however you manage Vault. The operator token you enroll with needs the `maknae-enroll-agent` policy.

3. **Enroll it.**

   `/etc/maknae/egress-bounds.yaml` must set `vault.agent_prefix` (for example `agent_prefix: maknae/agents` in its `vault` block); enroll refuses without it. Load the agent's API key in Vault at `<kv_mount>/data/<agent_prefix>/hobi/<subpath>`. The provider you name must be authorized on the host ([Chapter 4 step 5](#5-authorize-the-provider)), and `user`, the role the agent is bound to, must hold it in `destinations:` ([step 7](#7-grant-the-prompt)); otherwise every task stops `prompt-refused`, and the trail's `session.prompt` record gives the reason. To give the agent an admin-written persona, install `/etc/maknae/agents/hobi/persona.md` as `root:_maknae 0640` before this step.

   ```bash
   sudo maknae enroll agent hobi --account hobi --bind-cidr <this host's address>/32 \
     --provider openai --model <model> --key-subpath openai --key-field api_key --context-tokens <n>
   ```

   `--bind-cidr` is the address Vault sees, after any NAT, proxy or tunnel between this host and Vault ([configuration §6.4](configuration.md#64-enrolling-an-agent-daemon)). A SecretID bound to any other address fails every login: the agent's journal repeats `maknae-agentd: the Vault login could not be obtained (AppRole login failed: … (status code 400)); retrying in <n>s`, and no task is ever claimed. Vault's audit log shows the address it saw as `request.remote_address`; enroll again with that address and `--rotate`. A re-enroll needs the provider flags again, and keeps the `persona`, `provider.output_tokens` and `vault.auth.mount` that `agent.yaml` holds unless you give `--persona`, `--output-tokens` or `--approle-mount`; an `agent.yaml` that does not load stops it before anything changes, naming the file. So does a kept `output_tokens` that the new `--context-tokens` cannot hold; give `--output-tokens`, or remove `provider.output_tokens` from `agent.yaml` to clear it.

   Every agent is bound to `user`; enroll also writes a commented starter `/etc/maknae/agents/hobi/policy.yaml` when none exists and never replaces one. `--persona self` lets the agent keep its own persona instead of `persona.md`; a `persona.md` in the agent's home is outside its tasks right, so its `policy.yaml` must grant `Read(~/persona.md)` for the daemon to read it. Enroll seals the SecretID on this host, writes `/etc/maknae/agents/hobi/enrollment.yaml` and `agent.yaml`, and gives the `hobi` account read access to those files, `persona.md`, the directories above them and two certificates in `/etc/maknae/tls`, `maknae-int-ca.crt` and `vault-ca.crt`, and to nothing else. If enroll reports that it could not grant an entry, the agent is enrolled but cannot read its configuration: fix the cause and run `sudo maknae enroll agent hobi --refresh-access`. On Linux enroll also gives the agent a seal key pair when either half is missing: the private key is sealed with `systemd-creds` to `/etc/maknae/private/agent-hobi-seal-key.cred`, which the instance's drop-in loads as `agent-hobi-seal-key`, and the public key goes to `/etc/maknae/egress/agents/hobi.seal.pub` (`root:_maknae-egress 0640`, in a `root:_maknae-egress 0750` directory), where the Egress Daemon reads it to seal each GitHub App token it mints for the agent ([Mint GitHub App tokens](#mint-github-app-tokens)). `--rotate-seal-key` replaces both halves, also with `--refresh-access`. Enroll and `--refresh-access` also give the agent an identity key when it has none, and on Linux one for its helper: sealed with `systemd-creds` to `/etc/maknae/private/agent-hobi-identity-key.cred` and `helper-hobi-identity-key.cred` (on macOS the System-keychain item `io.maknae.maknae-agentd.identity-key`, account `hobi`), with their public keys registered as `/etc/maknae/identity/maknae-agent-hobi.pub` and `maknae-helper-hobi.pub`. A key in place is kept. With them the agent and its helper ask `maknaed`'s issue socket for their leaves. On Linux enroll then starts the agent as `maknae-agent@hobi.service`, after naming its home to the AppArmor profile and reloading it on a Debian host; on macOS as the launchd job `io.maknae.maknae-agentd.hobi`, whose stderr is `/usr/local/var/log/maknae-agent/hobi/agentd.err`. Run `--refresh-access` too after replacing `persona.md` or changing the account's home; it touches no Vault, and on Linux it rewrites the instance's drop-in and restarts it. On a host with the launch package (`/usr/lib/systemd/system/maknae-launch@.service` present), enroll also binds the agent's launch helper to it: the drop-in `maknae-agent@hobi.service.d/maknae-launch.conf` makes the agent want and start after `maknae-launch@<uid>.service`, and `maknae-launch@<uid>.service.d/maknae-agent.conf` binds the helper to the agent, starts it after the agent's fence, lets it write the agent's home (the helper's unit makes the rest of the system read-only), keeps it running and names its agent (`MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent hobi`, `Restart=always`), and refuses a sixth start within ten minutes. Every start counts toward that limit, those the agent's own restarts pull in included, not only failed ones. A helper that fails costs the agent its tool launches, not the agent. Enroll and `--refresh-access` clear the helper's start limit along with the agent's; to clear it by hand, run `sudo systemctl reset-failed maknae-launch@<uid>.service` and restart the agent. An earlier helper drop-in that binds the same agent under another uid (the account recreated with a new uid before a `--rotate` re-enroll) is removed, and that helper is stopped. Such a re-enroll also removes what the old uid still holds. Every start removes the agent's fence drop-in from `user@<old uid>.service`. Once the agent runs under the new uid, enroll removes the old uid's read grants on the agent's own directory and files, its read grants on the shared files (`/etc/maknae`, `tls`, the two certificates, `agents`) unless another enrolled agent now has that uid, and its network fence table `inet maknae_agent_<old uid>` unless an enrolled agent or a live account now has that uid. Enroll prints one line for each thing it leaves to the uid's new holder, and does not retry those. Until the rest is gone, the old uid stays in the agent's state file, and `--refresh-access`, the next enroll or `remove-agent` retries it. On a host without the launch package enroll removes both drop-ins. The helper reads only the named agent's `enrollment.yaml`, and refuses to start without `--agent` (`uid <n> is in maknae-agents but no --agent was given; run sudo maknae enroll agent <id> --refresh-access`) or when the enrollment's uid is not its own. Enrollment is idempotent: after installing, upgrading or removing the launch package, run `sudo maknae enroll agent <id> --refresh-access` for each agent to bring it into line. An upgrade restarts each agent's helper, and one whose drop-in predates `--agent` refuses until that refresh.

   On Linux enroll also fences the agent's account, before it starts the agent: an nftables table, `inet maknae_agent_<uid>`, lets the account's uid and its `/etc/subuid` ranges reach only `maknae-proxy`'s `listen:` addresses, the addresses the agent's Vault name resolves to on the Vault port, and port 53 at the `nameserver`s in `/etc/resolv.conf`, and drops the rest ([configuration §6.4](configuration.md#64-enrolling-an-agent-daemon), Network fence). Enroll reads those inputs before it mints anything, so it refuses, with nothing minted, while `/etc/maknae/proxy.yaml` is missing or invalid or the Vault name does not resolve. Each input is read at enroll only: run `sudo maknae enroll agent hobi --refresh-access` after the Vault name moves to another address, after the resolvers in `resolv.conf` change (DHCP or NetworkManager can rewrite it), and after `proxy.yaml`'s `listen:` changes. Until you do, the agent cannot reach that destination. A host whose `resolv.conf` names no `nameserver` gives the agent no DNS (glibc's fallback to `127.0.0.1` is not admitted), so its Vault address must then be a literal address or a name in `/etc/hosts`.

4. **Grant more than the agent's tasks.** Every agent already holds the built-in tasks right, whatever its `policy.yaml` says or whether it has one:

   - **Files:** `Read(~/tasks/**)`, `Write(~/tasks)` and `Write(~/tasks/**)`, which let it create each task's partition, `~/tasks/users/<uid>` or `~/tasks/agents/<id>`, and work in it ([Tasks](#tasks)). A request the right decides is decided after the site's deny list and before the agent's own `permissions:`, and the trail cites it as `agents.hobi.tasks-right`. The partition operand still confines each request to the partition of the task it cites.
   - **Actions:** `session.new`, `session.prompt` and `session.close`, the conversation each task runs in, `tool.catalog`, the list of tools the agent may call, and `board.post` and `board.read`, the posts to and reads of its task's board ([The board](#the-board)). They are added to an `actions.allow` the agent writes, so a list need not repeat them, and its `actions:` limit never refuses a file request the right decides. The role decides the rest: the packaged `user` role holds all six.
   - **The state poll:** `agent.control`, on the control socket ([Poll cadence and trail volume](#poll-cadence-and-trail-volume)), comes with enrollment and is decided before `policy.yaml`. No file grants or denies it; naming it in an `actions:` list refuses the reload. Containing the agent records its polls `deny`, and they are still answered, with a state that stops the whole agent.

   Edit the `policy.yaml` that enroll wrote to grant more, then keep it `root:_maknae 0640`: `sudo install -o root -g _maknae -m 0640 policy.yaml /etc/maknae/agents/hobi/policy.yaml`. Enroll never replaces it.

   ```yaml
   schema_version: 1
   permissions:
     allow:
       - "Read(~/notes/**)"
       - "Write(~/notes/**)"
   ```

   A `permissions.deny` whose path is `~/tasks` or begins `~/tasks/` is refused at load, and so is an `actions.deny` that covers `session.new`, `session.prompt`, `session.close`, `tool.catalog`, `board.post` or `board.read` (`session.*`, `tool.*` and `board.*` included). Any other deny, such as `Write(~/**)`, loads and is outranked inside `~/tasks`: it still denies the rest of the agent's home. A host enrollment whose `enrollment.yaml` still says `role: guest` refuses the reload; edit `role:` to `user`.

   Add `taskers:` to say who may task it, for example `taskers: ["alice", "agent:jin"]`; another agent may task it only when listed here. `maknaed` decides and serves tasking; people task an agent with `maknae agent <name>` ([Task an agent](#task-an-agent)), and the agent process that works the task is `maknae-agentd` (#629, [Tasks](#tasks)).

5. **Reload `maknaed`** ([Reload the policy](#reload-the-policy)), then confirm:

   ```bash
   sudo jq -c 'select(.action=="graph.identity") | {ts, result: .outcome.result, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 5
   maknae subject-list
   ```

   An accepted agent reads `agent 'hobi' (uid <n>) is enrolled`, and `maknae subject-list` shows it with its agent id. `agent 'hobi' (uid <n>) is not enrolled: <why>` means the account failed a check: the account keeps its ordinary standing and the agent is not admitted until you fix the cause and reload. A reload refused with ``the service account hobi of agent `hobi` is bound to admin`` means `bindings.yaml` binds the account under `admin`; remove that binding.

   Then confirm the Agent Daemon runs, confined:

   ```bash
   systemctl status maknae-agent@hobi                 # Linux: active (running)
   journalctl -u maknae-agent@hobi -n 20              # Linux: its messages
   ps -eZ | grep maknae-agentd                        # RHEL family: ...:maknae_agentd_t:...
   sudo aa-status | grep maknae-agentd                # Debian: the profile, in enforce mode
   sudo ausearch -m AVC -ts recent -c maknae-agentd   # RHEL family: no denials
   sudo journalctl -k -g 'apparmor="DENIED".*maknae-agentd' -n 20   # Debian: no denials
   sudo launchctl print system/io.maknae.maknae-agentd.hobi | grep -E 'state|pid'   # macOS
   sudo tail /usr/local/var/log/maknae-agent/hobi/agentd.err                         # macOS
   ```

   On Linux, confirm the network fence too:

   ```bash
   systemctl is-active maknae-agent-fence@hobi                  # active
   sudo nft list table inet maknae_agent_$(id -u hobi)          # the reply accept for root's loopback connections, the proxy, Vault and port 53 accepts, then counter drop
   ```

   **Keeping the fence loaded.** The fence is its own nftables table, beside firewalld's: firewalld reloads and restarts leave it in place, and it changes nothing firewalld or the STIG's firewall checks read, so leave firewalld as it is. Where `nftables.service` runs instead, its restart and reload load the table again by themselves, but `sudo systemctl stop nftables` flushes it and stops the fence and every agent with it, and a later `sudo systemctl start nftables` loads the table without starting the agents: start each one with `sudo systemctl start maknae-agent@hobi`. The account's user manager, `user@<uid>.service`, requires the fence too (its `maknae-fence-hobi.conf` drop-in), so if one runs for the account, a restart of the fence restarts it and a stop of the fence, or of `nftables.service`, stops it. Anything else that flushes the ruleset (`nft flush ruleset`, an `nftables.conf` that begins with `flush ruleset` loaded by hand, configuration management) removes the table while the fence unit still reads `active`, and nothing notices: the agent then reaches the network unfenced. After such a flush, run `sudo systemctl restart maknae-agent-fence@hobi`, which restarts the agent too, and check the table as above.

   **Agents enrolled before the fence.** An upgrade to a package with the fence leaves each agent enrolled before it stopped, because its fence has no rules to load, and prints `maknae enroll agent <id> --refresh-access` for it. For each such agent the upgrade also writes `/etc/systemd/system/user@<uid>.service.d/maknae-fence-<id>.conf`, taking the uid from the `User=` line of the instance's `account.conf`, reloads systemd and stops `user@<uid>.service`, so the account's user manager and its services cannot run until the fence loads; it prints that it did. When `account.conf` has no numeric `User=` it prints a warning instead and changes nothing for that account. On a deb a user manager that does not stop fails the upgrade; on an rpm the upgrade prints the `systemctl stop` command to run. Run `--refresh-access` for each agent named; it writes the fence, loads it and starts the agent.

   **What the fence does not cover** (`packaging/isolation-contract.md`, row "Agent Daemon network fence"):

   - a session as the agent's uid outside its user manager (`sudo -u hobi`, `su`, `ssh`) is not stopped by the fence unit's state, though the table applies to its sockets;
   - an out-of-band flush, or a failed reload of the fence when `nftables.service` reloads, leaves the fence unit active with no table, and nothing detects it (above);
   - an `nftables.service` reload leaves a window of milliseconds between its flush and the fence's re-add;
   - a Vault address on a shared load-balancer IP admits every host behind that address and port, and with Vault HA and client redirection the agent reaches only the nodes its name resolved to at enroll;
   - subordinate ids from SSSD or IPA are not read: only `/etc/subuid`;
   - DNS: the configured resolvers are admitted, and a local resolver (systemd-resolved, `nscd`, `sssd`) connects for the agent under its own account, so data can still leave in DNS queries.

6. **Remove it.**

   ```bash
   sudo maknae enroll remove-agent hobi
   ```

   On Linux it first stops `maknae-agent@hobi.service` and, when the launch package is installed, the agent's helper `maknae-launch@<uid>.service`, in one call, then disables the agent and removes its drop-ins, the helper's `maknae-agent.conf` among them (found by its contents when the account is gone), and, on a Debian host, the home it named to the AppArmor profile; the fence stays enabled and loaded; on macOS it boots out `io.maknae.maknae-agentd.hobi`, removes its plist and `/usr/local/var/log/maknae-agent/hobi`, and runs `launchctl enable` on the label so no `launchctl disable` outlives the agent. It then removes the account's read access, then the agent's and its helper's registry entries in `/etc/maknae/identity` and their sealed identity keys (on macOS the agent's identity item), then `agent.yaml` and `enrollment.yaml` and, on Linux, both halves of the agent's seal key, disables the Vault entity, destroys the SecretIDs and removes the sealed SecretID, and on Linux tears the fence down last: it stops and disables `maknae-agent-fence@hobi.service`, removes its `rules.conf` drop-in and the `user@<uid>.service.d/maknae-fence-hobi.conf` drop-in, runs `systemctl daemon-reload`, stops `user@<uid>.service`, and deletes the table only when `pgrep -u <uid>` finds no process still running as the account. A process it finds (a `sudo -u hobi`, `su` or `ssh` session, say), or a `pgrep` that cannot answer, keeps the table, because deleting it would give that process an unfenced network: the command names the processes' ids; stop them, then run `nft delete table inet maknae_agent_<uid>`. Processes under the account's subordinate ids are not checked. A run that fails earlier leaves the fence unit enabled, so the account stays fenced, across a reboot too. If the teardown itself fails, it says the agent was removed except for its network fence and names each step to finish by hand. Before it changes anything it writes the account's uid into the agent's state file if that file lacks it, so a run after a failed one still deletes the table; when no uid is recorded anywhere it deletes no table, exits non-zero and says how to find and delete the table by hand. Then reload: until a reload succeeds, the agent stays admitted. After it, the agent's next request is refused, each of its open tasks is closed `agent-gone` for its tasker to collect, and the account is an ordinary account again. `policy.yaml`, `persona.md` and the directory stay; delete them by hand if you will not re-enroll. On macOS, if the `hobi` account was deleted first, it warns that the account's ACEs stay on `/etc/maknae` and its files and continues; remove them by hand with `chmod -h -a`. When the command fails, run it again before deleting the directory; it still completes once the directory is gone. A login token the agent already holds stays valid until `agent_token_max_ttl`, refused only while the entity stays disabled. When the role and the entity were both already absent, nothing is disabled, and a held token lives until `agent_token_max_ttl`. Re-enrolling re-enables the entity, and such a token works again until `agent_token_max_ttl`.

## Mint GitHub App tokens

The Egress Daemon can mint short-lived GitHub App installation tokens for an agent's task and seal each one to that agent's public seal key, so `maknaed` relays a token it cannot read ([ADR-0038](../design/adr/ADR-0038-the-egress-daemon-mints-trust-plane-credentials.md)). The App's private key lives only in Vault Transit, which signs for the Egress Daemon and never returns the key. Minting is off until `/etc/maknae/egress/minting.yaml` configures it, and it is Linux-only: on macOS enroll refuses a host whose `minting.yaml` configures minting. The same file's `apis:` map is what a GitHub forge's reach check needs, App or not ([configuration §6.1.4](configuration.md#614-mintingyaml)). The steps below use the App name `acme`, the Transit mount `maknae-transit` and the Transit key `gh-acme`. They are not yet measured on a live host.

1. **Create the GitHub App.** Give it the least it needs: repository permissions **Contents: Read-only**, **Pull requests: Read-only**, **Issues: Read-only** and **Metadata: Read-only**, and nothing else. A task's reach check counts the App as able to read a repository only when it holds all four at read or above; an App without Issues gets no read reach on any repository. Write on Pull requests adds review, write on Issues adds issue writes, write on Contents and Pull requests together adds merge, and write on Contents on a pull request's head repository adds pushing to it. Turn the webhook off (clear **Active**). An agent's token can never hold more than the App holds.

2. **Generate a private key** for the App. GitHub downloads it once, as a PEM file.

3. **Install the App on selected repositories only**, never on all repositories: the installation is the outer bound on every token minted from it.

4. **Note the App ID** (the App's settings page) **and the installation ID** (the number at the end of the installation's settings URL).

5. **Convert the key** to the base64 PKCS #8 DER that Transit imports, in a shell whose files only you can read:

   ```bash
   umask 077
   openssl pkcs8 -topk8 -nocrypt -in <app-key.pem> -outform DER | base64 | tr -d '\n' > /tmp/app-key.b64
   ```

6. **Create the Vault objects.** In `deploy/vault-pki`, set `github_apps = { acme = { transit_key = "gh-acme" } }` and `egress_bind_cidrs` to the address Vault sees for this host, then apply: that creates the Transit mount, the `maknae-egress` AppRole on its own mount (default `maknae-egress-approle`) and a policy that may only sign with `gh-acme`. The private key never enters Terraform, because a key resource would put it in Terraform state; you import it in the next step.

7. **Import the key** into Transit, with a token allowed to import:

   ```bash
   vault transit import maknae-transit/keys/gh-acme @/tmp/app-key.b64 type=rsa-2048
   ```

8. **Delete the intermediate file:** `shred -u /tmp/app-key.b64` (or `rm -P` on macOS).

9. **Check it cannot leave Transit.** `vault read maknae-transit/keys/gh-acme` must show `exportable false` and `allow_plaintext_backup false`. If either is `true`, delete the key and import it again without that option, before you lock it.

10. **Lock the key** against deletion:

    ```bash
    vault write maknae-transit/keys/gh-acme/config deletion_allowed=false
    ```

    `deletion_allowed=false` stops a key deletion, not an unmount. Terraform destroys the Transit mount, and with it every App key imported into it, when you remove the last App from `github_apps` or change `transit_mount_path`. The only recovery is to generate a new private key in GitHub and import it again (steps 2, 5 and 7 to 11).

11. **Delete the PEM** GitHub gave you. Transit now holds the only copy; a lost key is replaced by generating a new one in GitHub and importing it under a new Transit key name.

12. **Write `minting.yaml`** as `root:_maknae-egress 0640`. `vault.auth.mount` is the Egress Daemon's own AppRole mount (step 6), never `maknaed`'s or an agent's; enroll refuses either:

    `host` is the forge's `host` from `maknae.yaml` `forges:`, and it must have an `apis` entry with the same `api`:

    ```yaml
    apis:
      github.com:
        provider: github
        api: https://api.github.com
    vault:
      auth:
        type: approle
        mount: maknae-egress-approle
    github_apps:
      acme:
        app_id: <app id>
        installation_id: <installation id>
        host: github.com
        api: https://api.github.com
        transit_mount: maknae-transit
        transit_key: gh-acme
    ```

    ```bash
    sudo install -o root -g _maknae-egress -m 0640 minting.yaml /etc/maknae/egress/minting.yaml
    ```

13. **Run `maknae enroll`** as for [Chapter 4 step 3](#3-enroll), with an operator token. Enroll reads `minting.yaml` first and stops, naming the file and its requirement, when it does not parse or is not `root:_maknae-egress` with mode `0640`. Then it places the Egress Daemon's minting login, its only Vault login: it writes the role id to `/etc/maknae/egress/role-id` (`root:_maknae-egress 0640`), mints a SecretID on the `minting.yaml` mount and seals it with `systemd-creds` to `/etc/maknae/private/maknae-egress-secret-id.cred`, writes the drop-in `/etc/systemd/system/maknae-egress.service.d/50-minting.conf`, which loads it as `maknae-egress-secret-id`, runs `systemctl daemon-reload` and `systemctl try-restart maknae-egress.service`, and only then destroys the SecretIDs it replaced. It prints `Sealed the SecretID of {member} for AppRole mount {mount} and destroyed {count} earlier one(s)`. It records the SecretIDs in `/etc/maknae/private/maknae-egress-enroll-state.yaml`; one it could not destroy stays recorded, and the next `maknae enroll` retries it. Enroll never writes `minting.yaml`. Each agent that receives tokens needs its seal key pair ([Enroll an Agent Daemon](#enroll-an-agent-daemon) step 3). On macOS enroll refuses a `minting.yaml` that configures an App.

    Every `maknae enroll` run while `minting.yaml` configures an App does this again: it mints a new egress SecretID and restarts `maknae-egress`. The restart drops every provider call and mint in flight. A user's turn in flight fails, and a token minted for a request in flight is not revoked: it stays live at GitHub until it expires, within an hour. Run `maknae enroll` when no turn or task is in flight.

**Turning minting off.** Remove `github_apps` from `/etc/maknae/egress/minting.yaml` (or the file), run `maknae enroll` with an operator token, and then remove the App from `github_apps` in Terraform. Enroll removes the drop-in, the role id and the sealed SecretID, restarts `maknae-egress`, destroys every SecretID of the role that the state file records or Vault lists, removes the state file last, and prints `minting.yaml configures no GitHub App: removed the Egress Daemon's minting login, and none of its {count} SecretID(s) remains in Vault`. The Egress Daemon then holds no Vault login. Removing the last App from `github_apps` destroys the Transit mount and every App key imported into it, whatever `deletion_allowed` says; turning minting on again means generating a new private key in GitHub and importing it again.

**One minting host per egress AppRole.** Each `maknae enroll` retires every SecretID on the `maknae-egress` role it logs in to, so two hosts that share one `egress_approle_path` destroy each other's SecretIDs. Give each minting host its own `egress_approle_path` (and so its own role and mount), as each agent id is enrolled on one host only.

## Store your forge login

Your own forge token is read from your own Vault subtree, never from `gh`, in two places. A task bound to a GitHub forge is checked against GitHub as you, at submission: what you may do on each bound repository, intersected with what the agent may do, is sealed into the task as its reach ([Task an agent](#task-an-agent)). And a tool call of your own conversation that names a forge-kind credential class (a `gh` entry, say) runs with your token for the bound server, not the agent identity the class names ([Bind a conversation to its checkout](#bind-a-conversation-to-its-checkout)). Store it once per forge, after `maknae login`. First-time setup stores it with your provider key: [first-provider U2](first-provider.md#u2-store-your-credentials-in-vault). Or:

```bash
maknae forge login github.com
```

`<SERVER>` is the forge's host as `maknae tools` lists it, port included (`maknae forge login ghe.example:8443`). The command asks `Token for <server> (will be hidden): ` on stderr and reads the token only from that hidden prompt, never from an argument, the environment or a pipe. It writes it, response-wrapped, with your own Vault login to `<user_prefix>/<you>/forges/<host>` (a `:` in the host is written `_`), and prints `maknae: your forge login for <server> is stored in Vault`. Run it again to replace the token. `maknae forge logout <server>` erases it: `maknae: your forge login for <server> is erased from Vault`.

**Which token.** A fine-grained personal access token whose repository access covers every repository you will task an agent on, including the private fork a pull request's head lives in, with **Metadata** (granted to every fine-grained token) and **Pull requests: Read-only** for change bindings, and nothing else. The check calls `GET /repos/{owner}/{repo}` and, for a pull request, `GET /repos/{owner}/{repo}/pulls/{n}` and the head repository's `GET /repos`. What it reads is your role on the repository (measured 2026-10-22: the `permissions` GitHub returns are your role, not the token's own permissions), so the token's write permissions add nothing; keep it read-only. A token that does not cover a private repository gets a 404, and the task is refused: scope the token to the repository, or store an OAuth token such as `gh auth token` prints. The token is a secret-class value: it holds only `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, at most 1024 bytes.

**Refusals**, on stderr, prefixed `maknae forge login: ` (or `logout: `), exit `1`:

| Line | Meaning |
|---|---|
| `<server> is not a forge this host configures; its forges are: a, b` (or `…: it configures no forges`) | spell the host as `maknae tools` lists it |
| `<server> is a gitlab forge, which maknae does not check reach on, so it takes no forge login` (likewise for `gitea` and `forgejo`) | only GitHub forges are checked, so the command stores no login for the others; store one for your own tool calls at the raw Vault path below |
| `<server> has no forge login path: maknae stores none for an IPv6 literal or an over-long host` | the host cannot be a Vault path segment |
| `Vault refused to store your forge login for <server> (HTTP 403): it is outside your Vault policy, or your login was revoked: run `maknae login`` (or `erase`) | your Vault token cannot write there |
| `Vault could not store your forge login for <server>: <why>` (or `erase`) | any other Vault failure |
| `no terminal on standard input: run it interactively; the token is read only from a hidden prompt, never from arguments, the environment or a pipe` | run it in a terminal |
| `no token was entered` | an empty entry |
| `the token is longer than 1024 bytes` | the entry is refused, never grown |
| `a forge token holds only A-Z, a-z, 0-9, '.', '_' and '-'` | a stray byte, such as an arrow key or a pasted escape sequence |

**A Gitea or Forgejo login.** `maknae forge login` refuses these. Store the token at the same path with the first-time setup's raw Vault write ([first-provider: Your forge token](first-provider.md#your-forge-token)): `<kv_mount>/data/<user_prefix>/<you>/forges/<host>`, field `token`, with a `:` in the host written `_`.

An expired Vault login prints `your Vault login expired: run `maknae login``. Ctrl-C at the prompt exits `1`. Logout resolves the server against the forges the host configures now, so a token stored for a forge since removed from `forges:` cannot be erased with it; delete `forges/<host>` under your subtree with your own `vault kv metadata delete` instead.


## Bind a conversation to its checkout

A `maknae` conversation opened in a git checkout is scoped to that checkout's remotes, and a tool call of yours can then use the bound repository. Nothing here is a setting: the CLI does it when it opens the conversation, and the kernel decides every call.

**What is bound.** The CLI reads the checkout's remotes (`remote.<name>.url` in `.git/config`, with the ownership and link rules a tasker's checkout read follows) and binds each one whose hostname is the host of a `git` forge, from the site's `forges:` (`maknae tools` lists them) or from your own `~/.maknae/forges.yaml` ([configuration §6.6.1](configuration.md#661-the-personal-forgesyaml)). It sends them with `session.new`. A binding is the server and the repository only: it names no pull request. At open it prints, on stderr, from the kernel's reply, one line per kept binding and one per remote it left out:

```
bound: github.com/o/r
not bound: evil.example: unknown server
```

`not bound` reasons are `unknown server` and `ambiguous forge` (a hostname that two forges share). `no forge list` is printed once when the site's forge list could not be fetched; only your personal forges are then offered. A checkout that cannot be read (not yours, unreadable or malformed) is said once and binds nothing. The model is offered a tool entry that binds `git` only in a conversation that keeps a binding: elsewhere `tool_forms` does not list it, refuses to load it with `not loaded: this tool needs a binding, such as a repository, that this task or conversation does not carry`, and a call to it is refused.

**Refusals at open.** The kernel validates every binding and every personal forge and refuses the whole `session.new` on one failure, naming the entry: for example `session.new: binding 0: server <host> is not the host of a git forge`, `session.new: personal forge name '<name>' is listed more than once`, or `session.new: binding 0: <base> is not a repository on <provider>`. An agent's `session.new` that carries a binding or a personal forge is refused: an agent's bindings come from its task.

**A snapshot.** The bindings and your personal forges are read once, when the conversation opens. A later edit to `.git/config` or `forges.yaml` applies to the next conversation. They are never read back: the kernel releases the bindings only in the reply to `session.new`.

**What a call can use.** A tool call that cites your conversation is decided on its bindings: `gh issue view {number} -R {git.base}` renders against the bound repository, and a positional call with exactly one binding uses it as its credential server. Only shapes that need no pull request render: a shape whose template uses `{git.change}` (every shipped `gh pr.*` shape) is refused as `tool: malformed request: bound git.change: unresolved`, and so is any bound shape from a conversation that has no binding. Your grants decide which shapes run, as for any call.

**Your own token.** When the entry's credential class is a forge kind, the call runs with your forge login for the bound server, in place of the class's agent identity ([Store your forge login](#store-your-forge-login)). The kernel permits it only when the server matches exactly one forge, that forge's provider is the class's provider, the server is in the entry's `network.sites`, and the class names a delivery. The CLI reads `<kv_mount>/<user_prefix>/<you>/forges/<server>` (a `:` in the server written `_`) with your own Vault login, and places the token for the launch; the kernel never sees it. A call with no binding selected for such a class is refused.

| Line, on stderr | Meaning |
|---|---|
| `maknae: no forge login for <server>; store your token at <path> (field token)` | store it as above; the model is told the tool is not available |
| `maknae: your Vault login was refused reading the forge login for <server>; run `maknae login`` | your Vault token is expired, revoked or outside policy |
| `maknae: the forge login for <server> could not be read` | any other Vault failure |

## Task an agent

A person tasks an enrolled agent from the `maknae` CLI. The person needs `session.task` from their role (the shipped `authz.yaml` grants it to `admin` and `user`), and the agent's `taskers:` must admit them ([Enroll an Agent Daemon](#enroll-an-agent-daemon), step 4). Everything the CLI does here is a task verb to `maknaed`, which decides each one; the CLI is untrusted, and the agent's own process never talks to it.

**List the agents you may task.**

```bash
maknae agent list
```

It prints one line per agent: the name, then `  board on` when the agent's own message-board switch is on, then by standing `  (removed)`, `  (on hold: contained)`, `  (you can no longer task this agent)` or `  (could not be checked right now)`, then `  1 report waiting` or `  <n> reports waiting` when the agent holds reports for you. An empty list prints `no agents can be tasked by you`. When the kernel could not decide every agent, a last line says `the list may be incomplete; try again`; the exit status is still `0`. A refusal prints `maknae: the kernel refused the agent list` and an unreachable kernel `maknae: the kernel could not be reached: <why>`, on stderr.

**Open a session.**

```bash
maknae
maknae agent hobi
```

On a terminal (stdin and stdout both), plain `maknae` opens one session over every agent you may task, with nobody addressed: a line you type goes to the agent you name with `@`. `maknae agent hobi` opens the same session addressed to `hobi`, a shortcut for `maknae` and then `@hobi`. Without a terminal, plain `maknae` prints its help on stderr and exits `2`. When the agent list cannot be read, either form prints the same line as `maknae agent list` on stderr and exits `1`. When plain `maknae` cannot open its session (no configuration, no Vault login, the agent list unreadable or the banner invalid), the reason is followed by `maknae: no session was opened; maknae --help lists the other commands`.

The name given to `maknae agent` must be on the list. Anything else is refused on stderr, exit `1`, and is never run as a prompt: `maknae: <name> is not an agent you can task; see maknae agent list`. When the kernel could not decide the name, `maknae: the kernel could not decide whether you can task <name>; try again`; when the name is missing and some agents could not be checked, `maknae: could not check every agent right now; try again`. On a terminal the name must also be among the first 1024 agents a session lists: `maknae: a session lists the first 1024 agents and <name> is not among them; without a terminal, maknae agent <name> tasks it`. The refusal never says whether the agent exists. `maknae agent` alone is an error, and `list` and `data` are reserved, so no agent can be enrolled under either name.

The session takes the whole screen. The header, beside the Maknae logo, says three things. The connection: `● connected` from the start, since the session opens on an agent list the kernel has just answered, or one of `kernel unreachable, retrying`, `kernel answer unreadable, retrying`, `the system clock reads before 1970; set the clock` (nothing is sent until it is set) and `login expired`, with `▲` in place of `●` while nothing can be sent: the kernel unreachable or its answer unreadable, the clock, or the login expired. An agent's own standing is not in the header: the addressed agent's is in the bottom row and every agent's is in `/agents`. The counts, over every agent: the agents you may task, once the kernel has decided every agent's standing (while any is undecided the header leaves the agents out), then your open tasks with all of them once every agent's tasks have been read, `3 agents │ 2 tasks`, with `1 held` when tasks are on hold and `(last known)` while the connection is down or the last agent list failed; after the login ends, only the agents. The news: `nothing waiting` only when a complete, current agent list shows nothing waiting for you anywhere, or what waits: reports at the kernel that this session has not read, ` 3 new ` then `hobi 1 report · jin 2 reports` and `/inbox` (`reports from 2 agents` in place of the names when they do not fit, then the tag and `/inbox` alone), `2 reports waiting for room: scroll down to read on`, `a notice is waiting: scroll down to read on` and `2 tasks on hold`, joined by ` · `. The operator's banner ([configuration §2.7](configuration.md#27-banneryaml-630)) is the top and bottom row when one is set, and an invalid banner refuses to open the session: `maknae: the kernel's banner is not valid (<why>); the session was not opened`.

A request you type becomes a task (`#n submitted`, or `started a new task #n (use /add <n> to add to a running one)` while that agent has another open), and the report of a task this session gave, added to or stopped appears by itself as `<agent> #n` followed by its text. Every other report waits at the kernel, a report from another session or one that arrived while you were away: the header counts it, and `/inbox` reads every report waiting for you, each marked `<agent> #n · while you were away`. `/inbox` answers at once from the last agent list: `1 report for you is at the kernel; if it is not here yet, it follows` (or `<n> reports for you are at the kernel; those not here yet follow as you read`), `no reports are waiting` when a complete list shows none, and `could not check every agent for reports; enter /inbox again` when the list was incomplete, with the count line too when some agent has reports. An agent whose reports cannot be read says `could not read <agent>'s reports: <why>`. A report is acknowledged, by its own task, only once every row of it has been on screen, scrolled through without a gap at one width of the conversation (a resize that changes that width starts it over), and a row counts only once the screen that drew it was written to the terminal at the size it was drawn for; one you leave before then stays at the kernel and waits behind `/inbox` in your next session. A close is written from the kernel's field, never from the agent's text: `stopped at your request`, `dropped`, `the agent was removed`, `the agent stopped responding` or `your authority to task this agent was withdrawn`. A held task reads `on hold: its tasker or the agent was contained; an administrator can release it with maknae held release`. A task stopped by an unusable provider reply reports `stopped: reply-unusable: <reason>: <what to do>`, with the `<name>` values of the table under "The provider's reply was unusable" in [first-provider](first-provider.md); its Fix column is for the entry's owner.

When unread reports would not fit the conversation, the session stops reading reports, so nothing unread is dropped: the header's news reads `<n> reports waiting for room: scroll down to read on` and a request is refused with `unread reports fill the conversation: scroll down to read them, then send this again`. A notice with no room waits, and the header says `a notice is waiting: scroll down to read on`.

**Whom a line goes to.** Only an `@` as a line's first character addresses. The name runs to the first space or line break and must be a name on your list. `@name <text>` gives that agent one task and leaves the address where it was; `@name` alone addresses it, `addressing jin: plain text is now a task for jin`, also when the agent cannot be tasked now (a request to it is then refused as the agent's standing says). Plain text with nobody addressed is not sent: `not sent: nobody is addressed; begin with @name, or enter @name alone to address an agent`. A name not on your list sends nothing: `not sent: no agent of that name; /agents lists yours. To send text that begins with @, put a space before it`. While the list is incomplete the answer is `not sent: could not check every agent right now; try again`, and for an agent the kernel could not decide, `not sent: the kernel could not decide whether you can task jin; try again`. A lone `@` says `usage: @name [text]`. When the addressed agent leaves your list, the session says `jin is no longer on your agent list; nobody is addressed`.

**The screen.** The conversation runs from the rule under the header to the input box. Your request has a ` you ` row above it, with `→ jin` after it (`→ jin #4` for an add), and `┃` beside it; a report has `│` beside every row, its first row, `<agent> #n`, in bold; a note or notice has `·`, and one that needs you (a held task, a refusal, a request not sent, an expired login) has `!`. A blank row stands between entries, but not between two notes or notices in a row. Text wraps at the conversation's width, and rows break between words: a row ends after its last space, one space that falls past a row's end is left out, and only a word longer than a row breaks inside it. A report is shown formatted as Markdown: headings and strong text in bold, emphasis in italics, lists with their bullets and numbers, quotes behind a bar of their own, rules as a line, tables in aligned columns with the header in bold, code on the palette's surface colour with a diff block's `+` and `-` lines in colours of their own, and a link's text underlined with its real address after it, `<https://…>`. A table too wide for the window, or one that would be nearly all padding, is shown as sent, wrapped, never cut. Text Maknae cannot account for is never hidden: a link's title and a code block's info string are shown, HTML, comments and link definitions show as typed, and a report it cannot account for in full is shown as sent. A very large or very deeply nested report is always shown as sent, such as one over 64 KiB or one with a line that opens more than 16 lists and quotes or puts a marker past column 64. Where the terminal cannot show a style (a console, or a palette without colour or without a surface), its marks stay as typed. Ctrl-R switches every report between formatted and as sent for the rest of the session; if the line you scrolled to is still on screen, the view stays on it, and a view at the newest output that you have not scrolled stays there; switching marks nothing read: a report counts as read once all of it has been shown in one view. The conversation and the input box use the window's whole width and follow it when you resize it. Its colours are the palette you name in `~/.maknae/ui.yaml`, or with `/theme` for this session, or none under `NO_COLOR` ([configuration §2.13](configuration.md#213-uiyaml-913-889)). When the conversation holds more than one entry and is longer than its region, a column at its right edge shows where the top entry stands among them all. Scrolled up, the view stays where you put it: new entries below are counted in a tag, `↓ 2 new · End to jump`, and End returns to the newest. The input box (`❯`) breaks rows the same way, across its whole width, and grows to three rows, and `/` opens a menu of every command above it; when the window is too short to list them all, its bottom border says how many more there are, ` 2 more `. Tab completes the command after `/`, or the agent's name after a first `@`, while the cursor is at the end of the input and no space has been typed; the menu's frame says ` Tab completes ` when it fits. The bottom row names where Enter sends the line, read from it as you type by the same rule Enter uses. ` TASK → hobi ` names the agent: the addressed agent for a request, and for `/add`, `/stop`, `/drop` and `/list` without a number; the named agent for `@name`; and the agent whose task it is for a numbered `/add`, `/stop`, `/drop` or `/status`. It reads ` TASK → hobi · on hold ` when that agent cannot be tasked now, with `· removed`, `· no longer yours to task` or `· not checked` in place of `· on hold` by its standing. It reads ` nobody addressed ` when the line needs an addressed agent and none is; ` TASK → ? ` when the line names no agent on your list, or a task number no agent has; ` TASK → all agents ` for `/stop all`; and ` command ` for a line that gives no agent anything: `/tasks`, `/inbox`, `/agents`, `/theme`, `/status` without a number, `/help`, `/bye`, and an unknown or malformed command. The input box takes the agents' colour only while the line goes to an agent that takes tasks. Then, from 100 columns, it names the directory you started in, your home shown as `~`, and the repository a request sent now would bind, `binds o/r` (`+2` when it would bind two more), and on the right the keys: `Enter send`, `Ctrl-J new line`, `@ agent`, `/ commands`, and `Esc closes` while a list is open. Before anything is said, the conversation shows how to start.

**The lists.** `/tasks`, `/agents` and `/theme` open a list in the menu's place. `/tasks` shows your open tasks with every agent, held first, then the newest, one row each, in columns: the task number (`#12`), the agent, the state and the time elapsed as `/status` gives them (`3:12`), with a turning indicator beside a working task. Its title is ` Tasks · 13 open `, or ` Tasks ` while some agent's tasks have not been read, and each such agent has a row of its own, `jin: tasks not read yet`. With no open task it reads `no open tasks`, and a list longer than its 12 rows ends `<n> more: /status lists every one`. `/agents` shows the agents you may task, titled ` Agents · 3 ` (or ` Agents ` while the list is incomplete), with the words of `maknae agent list` and `2 open` after the name when the agent has open tasks. A name longer than 18 columns is cut and ends in `…`. `/theme` shows every palette with a few words on its look, and ` · in use` after the one this session wears. Esc closes a list, and so does the first key that changes the input. A window with no row to spare for a list says ` the window is too short for the list ` in the bottom row.

The smallest window is 40 columns by 10 rows, 12 with a banner: the logo, the rule, three rows of conversation, the input box and the bottom row. A smaller window, or one less than two columns wider than the banner's text, shows only `terminal too small`, and keeps the banner on its top and bottom rows when it has three rows and the banner fits its width. Every other row comes from what is left over, and as the window gets shorter they go in this order: the menu or list, the new-entries tag, the input box's second and third rows, the news, and a header line that needs a row of its own. When no row is left for the news, what waits is named in the bottom row in place of the keys, ` 2 reports waiting `, or ` 3 reports: /inbox ` for reports at the kernel.

**What a task is bound to.** A task can be bound to up to 8 git repositories or changes on the forges the site lists ([configuration §6.6](configuration.md#66-the-forges-section)); the bindings are sealed into the task and recorded in the audit trail. The session proposes them from two places, and the kernel checks each one again:

- **Links in your request.** A link to a forge binds: `https://github.com/o/r/pull/12` binds `o/r` change 12, a link to a GitLab merge request binds that merge request, and any other link into a repository binds the repository. With one forge, `o/r#12` binds too (on GitLab `o/r!12` is the merge request and `o/r#12`, an issue, binds the repository), and so does `` `o/r` `` in backticks. A bare `o/r` without backticks, or a bare `#12`, binds nothing. A link with a user name or token before the host (`https://token@github.com/o/r`) is neither bound nor listed.
- **The checkout you started in.** When you run `maknae` or `maknae agent <name>` inside a git checkout, the remotes in its `.git/config` that point at a forge are bound to every task the session submits, and a bare `o/r` in a request that names one of them binds as well. The checkout is read once, when the session opens. The checkout directory, its `.git`, its `config` and any `gitdir:` or `commondir` it points to must be yours and not world-writable; group-writable is fine. A checkout that cannot be read is said once, on stderr, and binds nothing: `maknae: this directory's git checkout could not be read (not owned by you, unreadable or malformed): its repository is not bound`. Outside a checkout nothing is said.

After `#n submitted` the session lists what the kernel sealed, one line each, with the binding's reach (below), `bound: github.com/o/r change 12; reach: read, review, write issues; head: push`, then each candidate it left out and why, `not bound: <what>: <why>`. The reasons are `unknown server` (not a forge), `not https`, `ambiguous shorthand: more than one forge is known`, `ambiguous forge: the host matches more than one forge`, `ambiguous GitLab path`, `over the bound of 8 bindings or 976 bytes` and `no forge list` (the session could not get its tool catalog, so nothing is bound). A candidate left out does not stop the task: it is submitted without it. A binding the kernel refuses refuses the task, and the trail names why (`task not bound: …`). `/status <n>` lists a task's bindings.

**Reach.** For each binding on a GitHub forge the kernel asks GitHub, at submission, what you may do on the repository with your stored token ([Store your forge login](#store-your-forge-login)) and what the agent's GitHub App may do, and seals the lower of the two into the task. The `reach:` part of a `bound:` line is that result: the operations on the base repository, from `read`, `review`, `write issues` and `merge`, or `none`, then `; head: push` when the task may push to the pull request's head repository. When the reach is empty for a reason, the line ends with it: `(the change's head repository is gone)`, `(the agent's credential does not cover it)`, `(no forge credential observed it)` (the agent has no App on that forge, or one Maknae does not check) or `(this forge has no reach check)` (a GitLab forge). **Nothing enforces reach yet:** it is shown, listed and recorded, and the agent's tool calls and tokens are not yet bounded by it (#479).

Your session sends one sealed token per GitHub server the task binds. Without a stored login it refuses before sending: `no forge login is stored for <server>: run `maknae forge login <server>`, then retry; your request was not sent` (for `/add`, `; nothing was sent`). **The kernel refuses the task when GitHub does not answer with success** for any binding, as you or as the agent: a repository that does not exist or that your token does not cover (404, including a pull request number that names an issue), an expired or revoked token (401), a rate limit (403 or 429), or no answer within the host's reach deadline. A working-directory remote counts too, so **a stale remote refuses every task from that checkout** until you fix or remove it. The session shows such a refusal as `your request was refused or its outcome is unknown`; the trail records `task not reached: …` with the class.

| Command | Effect |
|---|---|
| `<text>` | a task for the addressed agent |
| `@name <text>` | give name one task; the address stays |
| `@name` | address name: plain text is then a task for that agent |
| `/tasks` | your open tasks with every agent, held first |
| `/inbox` | read the reports that are waiting |
| `/agents` | the agents you can task |
| `/add [n] <text>` | add to task n, or the addressed agent's newest open task; links in the text bind to the task while it is working (8 bindings at most in all), and when anything bound the session echoes `added to #n` and the task's bindings |
| `/stop [n]` | stop task n, or the addressed agent's newest open task |
| `/stop all` | stop all of your own work, with every agent ([Stop all of your work](#stop-all-of-your-work)) |
| `/drop [n]` | drop task n, or the addressed agent's newest open task |
| `/status [n]` | one task in full (`#n <state> · m:ss elapsed · <k> action(s)`, then ` · bound: <binding>, …` when it has bindings), or every open task with every agent |
| `/list` | every task you have with the addressed agent |
| `/theme [name]` | list the palettes, or switch this session to one; it works after the login has ended too |
| `/bye` | leave; tasks keep running and their reports wait for your next session |
| `/help` | the commands and keys |

A number names one agent's task, so `/add`, `/stop` and `/drop` with a number go to that task's agent, whoever is addressed. Without one they, and `/list`, go to the addressed agent, and with nobody addressed they are refused: `nobody is addressed: enter @name first, or give a task number` (for `/list`, `nobody is addressed: enter @name first`). While your last request has no task number yet, `/add`, `/stop` and `/drop` with no number are refused, in line mode too: `not done: your last request has no task number yet; try again, or give a number`.

An unknown `/word` is refused (`unknown command; /help lists them`) and never sent as a task.

**Board posts you have not seen.** When your board `report` setting is `summary` or `every` ([Managing your board](#managing-your-board)), the kernel's answer to a request you type, `/add`, `/status <n>`, `/stop` or `/drop` carries how many posts on your board above your seen mark you may read, and the session says it after the command's own lines:

```text
#1 submitted
#1 working · 0:00 elapsed · 0 actions
board: 2 unseen posts; run maknae board --new
```

Here you typed `tidy my downloads`, then `/status 1`, and the count followed the status line.

The line reads `board: 1 unseen post; run maknae board --new` for one, and `board: 32+ unseen posts; run maknae board --new` when more than 32 posts are above your mark (the kernel looks at no more than 32, and then does not say how many of them you may read). Nothing is said when the count is zero, when `report` is `off`, or when the kernel could not count them. The count is made after your request is decided, done and recorded, so it can never fail or change the command; when a post is slow to decide it can delay the reply by up to one decision bound (5 seconds), until the count's own breaker trips and the kernel stops counting for a while. `/status` alone, `/list` and the session's own background checks carry no count; `/inbox` says the last count again, after the reports are asked for. The line is the same for `summary` and `every`. Listing the posts does not reset it; `maknae board seen` or a watch does.

| Key | Effect |
|---|---|
| Enter, Ctrl-J | send; start a new line |
| Up, Down, the mouse wheel; PgUp, PgDn; Home, End | scroll a line; a page; to the top and the bottom |
| Ctrl-A, Ctrl-E, Ctrl-B, Ctrl-F, Alt-B, Alt-F | move |
| Ctrl-U, Ctrl-K, Ctrl-W | kill to the start, to the end, a word |
| Ctrl-P, Ctrl-N | recall this session's earlier requests |
| Ctrl-C | clear the line; twice on an empty line leaves |
| Ctrl-D | leave, on an empty line |
| Ctrl-R | show reports formatted or as sent |
| Ctrl-Z | suspend |

**Leaving with requests still out.** `/bye`, Ctrl-D and a second Ctrl-C leave at once when nothing you typed is waiting. While a request, `/add`, `/stop`, `/stop all`, `/drop`, `/status <n>`, `/list` or `/inbox` is still queued or unanswered, the first one is held instead (a pending `/status <n>`, `/list` or `/inbox` is a read of the kernel, and leaving without it loses nothing) and the session says `1 request is not yet sent or answered: /bye or Ctrl-D again leaves without it` (or `<n> requests are not yet sent or answered: /bye or Ctrl-D again leaves without them`); the next one leaves.

The wheel scrolls through the terminal's alternate scroll mode, so the left button still selects text. Ctrl-Z suspends only when `maknae` was started from a job-control shell; otherwise the session says `Ctrl-Z is not available here: nothing could resume a stopped session`. A terminal that stops taking output (a stalled SSH connection, for example) never holds up the session: screen updates wait, Ctrl-Z waits for the update being written, and a signal still ends the session. On leaving, the terminal's settings are put back at once; the screen is cleared and its modes are reset only if the terminal takes output within 100 ms, so after a stall you may need `reset`. The conversation is held in memory only and is wiped when the session ends.

**Refused or outcome unknown.** Every refusal on the wire reaches the CLI as one uniform `not authorized`, and a request can also be lost after it was sent. For a request, `/add`, `/stop`, `/drop` and a collect, the session therefore says the request `was refused or its outcome is unknown`, for example `your request was refused or its outcome is unknown; it was not sent again, and the kernel is asked what it holds`. It never sends it again on its own; it asks the kernel what it holds and shows only what the kernel says. In line mode a collect says `collecting reports was refused or its outcome is unknown; reports already shown may be shown again`, because the acknowledgement may not have landed; the full screen sends a lost or refused acknowledgement again on its own and says nothing. When nothing could be sent, the line says so instead: `the kernel could not be reached; your request was not sent`, `the kernel could not be reached; nothing was sent`, or `the kernel refused it`.

**What an ending leaves behind.** However a session ends (`/bye`, Ctrl-D, a hang-up, an expired login, or SIGTERM, SIGHUP, SIGINT or SIGQUIT), stderr then names what it did not finish: `maknae: a request was still being sent when the session ended; its outcome is unknown` for one that was sent and not answered (look in `maknae agent list` and the audit trail), and `maknae: 1 request was not sent; it was not given to an agent` (or `<n> requests were not sent; they were not given to an agent`; line mode names its agent in place of `an agent`) for a request, `/add`, `/stop`, `/stop all` or `/drop` that was never sent; a pending `/status <n>`, `/list` or `/inbox` is not counted. A request, `/add`, `/stop`, `/stop all` or `/drop` the session refused itself (nobody was addressed, no agent of that name is on your list, the list could not be checked in full, the kernel could not decide whether you may task the agent, your last request has no task number yet, there is no such task or no open task, the agent was removed or contained, you can no longer task it, the conversation is full, or the login had expired) or the kernel answered as not sent (unreachable), refused, or of unknown outcome was not confirmed as handed over either, and is named as `maknae: 1 request was refused, not sent, or of unknown outcome` (or `<n> requests were…`). A session with any of these exits `1`, or `128` plus the signal number when a signal ended it, in a terminal and without one.

**Your login ends.** The session stops tasking and says `your Vault login expired: run `maknae login``; a stopped session refuses everything except `/bye`, `/help` and `/theme` with `not sent: your Vault login expired`. After a full-screen session ends this way the line is printed again on stderr as `maknae: your Vault login expired: run `maknae login``, exit `1`.

**Without a terminal.** When stdin or stdout is not a terminal, `maknae agent <name>` reads lines instead, and keeps that one agent: a line beginning with `@` is a request to it, and `/tasks`, `/inbox`, `/agents` and `/theme` are unknown commands. Each line is a request or a command, state changes print as `#n <state>`, and reports print as they arrive, with no banner, spinner or clock: the reports that arrived while you were away first, then every other report the agent holds for you, from this session or another. It reads the next input line only once everything typed before it has been answered, so `/drop` after a request finds its task. Without `--wait` it ends at the end of input once nothing it sent is unanswered and the reports already printed are acknowledged (or the kernel is unreachable); the reports of anything still running wait for a later session. On stderr it says, once each time, when the connection changes (`maknae: <agent> · kernel unreachable, retrying` or `kernel answer unreadable, retrying`, then `maknae: <agent> · connected` when it is back) and when a task is put on hold (`maknae: <agent> #n on hold: …`, on stderr only). SIGTERM, SIGHUP, SIGINT and SIGQUIT end it as they end the full screen, with the lines above and exit `128` plus the signal number.

```bash
printf 'summarize the notes directory\n' | maknae agent hobi --wait
```

`--wait` keeps polling after the input ends until every task the session submitted has been reported and collected, or closed (a successful `/drop` counts as closed), so a script receives its reports. It has no time limit: a held task keeps it waiting until an administrator releases the task or a signal ends the session. The exit status is `0` on leaving, `1` on a failure, an expired login, or a request, `/add`, `/stop` or `/drop` that was left unsent or unanswered, or that the session refused or the kernel did not take (above), and `128` plus the signal number after a signal, including one that arrives while the session is closing its plane client.

**One-shot, with no agent.** `maknae -p "<prompt>"` (and `--provider <label>`) runs the direct-model loop of [Hold the conversation](#10-hold-the-conversation). `--provider` without `-p`, and `-p` with a subcommand, are refused. The prompt is argv, so other local users can read it (#436); a request typed in a session is not. When your board `report` is `summary` or `every` and posts above your seen mark that you may read were there when the run opened its session, the unseen-post line (above, under "Board posts you have not seen") is printed on stderr after the answer; it is not printed when a signal ended the run.

**Cadence and cost.** One verb is in flight at a time, and what you type goes first, in the order typed. The full screen reads the agent list about every 5 seconds, and at once after `/agents` or a session task's report; while the kernel is unreachable it reads only the agent list, about once a second. It lists the tasks of each agent with an open task about once a second, no more than one list every 200 ms over all agents, and reads a session task's report once a list shows it reported. In line mode the session lists tasks about once a second while anything is shown and collects about every 2 seconds; with nothing shown it collects about every 5 seconds, and a collect that is due goes before a poll, so a slow kernel delays reports but never withholds them. Each interval counts from the previous answer, and each poll is one trail record. The agent list is a query of the kernel's graph and policy and never of the agents.

## Tasks

A person or another agent gives an enrolled agent a task with `session.task`; `maknaed` decides it, signs it, stores it and hands it to the agent when the agent claims. Tasks are kept on disk, sealed, in `STATE_DIR/tasks` ([configuration §2.6](configuration.md#26-tasks-628)), so a restart keeps every queued, working and reported task. People task an agent with `maknae agent <name>` ([Task an agent](#task-an-agent)); the agent process that claims and works tasks is `maknae-agentd`; an agent tasks another with its model's `task_agent` tool ([Agents task agents](#agents-task-agents)).

A task is `queued` until the agent claims it, then `working`. The agent's report makes it `reported`; a stop, or a close by the kernel, makes it `closed`. The tasker collects reports and closes, and a collected one is removed. A report or close nobody collects expires after 30 days.

**A tasker who loses the authority to task an agent.** Before a queued task is handed out, the kernel decides its tasker's submission again under the policy in force: the role's `session.task` grant, the agent's `taskers:` and its enrollment. If the tasker no longer qualifies, the agent's claim is answered `idle` and recorded `idle: the tasker's authority was withdrawn: <reason>`, the task is never handed out, and within a minute it is closed `withdrawn` (`closed:withdrawn`). A tasker who was only removed from that agent's `taskers:` still holds the role's grant and collects the close like any other. A tasker whose role lost `session.task`, or who now has no role, cannot collect, list or ask the status of any task, this one included: the `withdrawn` close they were owed waits 30 days and then expires, unless the grant returns first. A task already running is not decided again: it finishes and reports. A decision that could not be reached withdraws nothing; the task waits for the next claim. That includes a tasker with no role in a load that could not resolve every name it binds (a directory or SSSD outage): the uid may belong to an unresolved name, so the claim is recorded `idle: the tasker's standing could not be decided: the tasker's identity could not be resolved` and the task is delivered once the name resolves at a later reload. An undecided task at the head of an agent's queue holds back that agent's whole queue: the tasks other people gave it wait behind it, and the tasker concerned, having no role, cannot drop it. Correct the binding, or restore the directory, and reload. A claim that finds the agent itself contained, or the policy replaced while it was deciding, is recorded the same way with its own cause and withdraws nothing; a contained agent's tasks are held.

**A contained subject's tasks are held.** When a person is contained, every task they gave, and every sub-task under one, becomes `held`, whatever state it was in. When an agent is contained, every open task it holds becomes `held`, and so does every task it gave and every task in a chain it started. A contained agent is given no new task: a submission that names it is refused, `session.task: agent <id> is contained`. A submission caught by a containment while it is being stored is either refused (`the tasker, the root of its chain or the agent is contained`) or, if its `task stored` record was already written, recorded `task held: …` and stored `held`. A sub-task is refused (`the cited task is not held by the submitting agent`) once its parent is held, due a hold or due a close. A held task is never handed out, reported on, added to, stopped, dropped, collected, expired or closed, and its lease no longer runs: it stays exactly as it was, with the state it was held from recorded, as possible evidence. The agent learns of the hold from the state it is sent on its control channel ([What a stop does](#what-a-stop-does)) and from its next heartbeat, which answers `held`. It cuts the step in flight, closes the task's conversation and leaves the partition untouched. When the agent itself is contained, its state stops everything it does: it cuts the step, claims nothing and closes no conversation, so a conversation open at that moment stays until the kernel's 24-hour idle close. Releasing the subject from containment does not release its tasks; an administrator releases them once no cause is contained ([Release held tasks](#release-held-tasks)). The posts the subject wrote, or that sit on its board, are held and released the same way ([The board](#the-board)). Treat a contained agent's other tasks as suspect too ([Containment incidents](#containment-incidents)).

The kernel closes a task itself in these cases, and keeps the closed record for the tasker:

- **`agent-gone`:** the agent was de-enrolled, or its account's uid changed. The tasks are marked at the reload that installs the change, so the agent is refused them from then on, and are closed by the reload's own pass or the next sweep.
- **`agent-lost`:** a working task's lease lapsed. The lease is 15 minutes, renewed by each request that cites the task, permitted or denied, and by each heartbeat. At start every working task's lease begins again.
- **`withdrawn`:** a queued task's tasker may no longer task the agent, found when the task was about to be handed out.
- **`parent-ended`:** a sub-task whose parent stopped working: the parent was stopped, reported, lapsed, removed, or released to start again. Nothing waits for it any more, so the kernel closes it and keeps no record for anyone to collect (`closed:parent-ended` in the trail), and removes a sub-task that had already reported or closed (`removed:parent-ended`). It is never handed out, and its agent's next request citing it is refused.

### Stop all of your work

`/stop all`, typed in any agent session, or `maknae stop-all` from a shell, stops everything you have running or waiting, with every agent. Each working task you gave, or that an agent took on under one of yours, is closed `stopped`. Each queued task is closed `dropped`. A task the kernel was already closing for another reason, such as `the agent was removed`, keeps that close. A submission still being stored is withdrawn. Reported and closed tasks are left as they are, and so is a held task, or one about to be held, whatever it was held from: a held task does not run, and if an administrator releases it, it goes on from where it was held. A task an agent started on its own is not stopped. Your prompts, launches, tool runs, web calls and proxy tunnels are ended on every component, and their records read `stopped (control-stop-user-work)`. It acts on your own uid only and takes no argument. The kernel decides it as `session.task` and, when that is refused, as `session.prompt`, so a role granted either may use it. An agent session needs `session.task`, so a person who may only prompt, or whose session is stuck, runs `maknae stop-all`: it takes no argument and names no agent, sends the same request, and prints the same two lines. It exits non-zero, saying `maknae: stopping all of your work was refused or its outcome is unknown`, when the stop is refused or its outcome is unknown. An agent cannot call it.

The session says what it did:

```text
stopped all of your work: 2 working tasks stopped, 1 queued task dropped, 0 submissions withdrawn
every connected component confirmed the stop
```

The kernel waits at most 2 seconds for the components that are connected. When one has not confirmed by then, the second line reads `some connected components have not yet confirmed the stop; the kernel keeps sending it until they do`. Work you start after the answer is admitted at once: the stop covers only what was running or waiting when it was made.

**When the stop cannot be stored.** When the graph store cannot commit the stop, every component has still been told to stop your work, but your working tasks stay `working`. Your queued tasks are already closed `dropped`, and a submission still being stored is withdrawn, so none of them starts later. A queued task whose close could not be written is the exception: it is not handed out while the kernel runs, and the sweep closes it, but if the kernel stops first it is still queued after the restart and can start. Its outcome was reported as unknown; run `/stop all` again once the disk writes. The session says `stopping all of your work was refused or its outcome is unknown; your tasks are read again`, and the trail's outcome reads `outcome unknown: the stop is not stored: <why>`. Until the store writes, your new requests are refused as stopped work (`stopped (control-stop-user-work)`), and the journal repeats `maknaed: control state not committed, retried with backoff: <why>`. Free or repair the store's disk; once a commit lands, the next sweep closes the tasks, within a minute, and your new requests are accepted again. When a task's own record cannot be written, the outcome reads `outcome unknown: <n> of the person's tasks are left to a later store write`, and the sweep closes them once the disk writes.

### A person removed from the directory

When you remove a person from your user directory, their tasks keep running until an agent next acts on one of them, and until the host's cache drops them: SSSD (`entry_cache_timeout`) and nscd may keep answering for a removed person ([Session checks](#session-checks)); `sss_cache -u <user>` makes it immediate. Each request an agent makes citing a task whose chain a person started looks that person up, on the same bounded path as the session checks ([Session checks](#session-checks)), with `deployment.directory_canary` ([configuration](configuration.md) §6.5): the person's uid, then the canary, then the uid again. When the uid is missing both times and the canary resolves, the person is taken as removed. The agent's request is refused with a `deny` record, reason `the task's root tasker has no account`, naming the task, its tasker and the removed person (`object: uid:<uid>`). Once that record is written, and only then, the kernel stops all of that person's work, exactly as their own `/stop all` would: working tasks are closed `stopped`, queued ones `dropped`, a submission still being stored is withdrawn, and held tasks and tasks about to be held are left as they are. The control state records the kernel, not the person, as the one who stopped it. A second record, the same `deny` with `object: uid:<uid>`, then gives the outcome: `stopped <n>, dropped <n>, withdrew <n>`, or `not done: …` or `outcome unknown: …` when the stop did not complete, and only then is the agent answered. When the deny record cannot be written, nothing is stopped and the agent gets no answer; the task stays working and the next cited request tries again, as it does after a stop that did not complete. Nothing is deleted: reports, task records and the files in the agents' partitions stay where they are.

Anything less certain stops nothing and the request goes on: a lookup that fails or does not answer within its bound, a canary that does not resolve, and a host with no canary configured. So agents keep working through a directory outage, and on a host without `directory_canary` a removed person's work is never stopped this way, on Linux or macOS. There, contain the person (`adversary:`). A task started by an agent, not a person, is never looked up. At start, a configured canary that does not resolve is journaled, `maknaed: deployment.directory_canary '<name>' does not resolve; a removed person's work is not stopped until it resolves` (or `could not be looked up (<why>)`), and the daemon starts anyway, since the directory may only be down.

What this does not cover:

- **Work no agent acts on.** Only an agent's request citing a task asks the directory, so a removed person's tasks that no agent cites, such as reports waiting to be collected, are never found, and stay. Before the first cited request finds the person gone, a queued task can still be handed to an agent, and a working task's lease renewed.
- **A reused uid.** A new account given the removed person's uid resolves, so the old person's tasks go on.
- **What the canary shows.** It vouches only for the source it lives in, so name an account in the same source as your people (a local account on a host whose people are local), and one nothing else on the host looks up. The host's resolver may answer it from cache without asking the directory, online as well as offline (SSSD keeps an offline cache during an outage; [Session checks](#session-checks)), so a cached canary beside a person the cache does not hold reads as removed, and their work is stopped. The second lookup of the uid helps only where the resolver does not cache the first "no such user". Nothing is deleted; a person stopped this way can submit again once the directory answers for them.

### Agents task agents

An agent gives another enrolled agent a task with its model's `task_agent` tool, while it works a task of its own. The target's `taskers:` must list it (`agent:<id>`), its role must grant `session.task`, as for a person, and its own `policy.yaml` must allow `session.task` when it has an `actions:` list; otherwise every call answers the uniform refusal and the trail reads `session.task is not in agents.<id>.policy.actions allow`.

- **The sub-task.** It is submitted citing the working task, works in the root's partition of the target's home, and its first turn says which agent gave it (`Task from agent <id>:`). The two agents' files stay apart: the target cannot read the tasking agent's home or the other way round, so what the target needs goes in the prompt and what comes back is the report (#661 tracks passing files).
- **Waiting.** The tool waits until the sub-task reports or ends, with no time limit. A sub-task whose agent stops responding is closed `agent-lost` when its lease lapses; stopping the tasking agent's own task ends the wait and closes the sub-task `parent-ended`. While it waits, follow-ups to the tasking agent's task are held until the tool returns.
- **The report.** The whole report is written to `reports/<sub-task>.md` in the tasking agent's partition and its start is shown to the model, with the path; the model reads the rest with `read_file`. A refused write leaves only the start, and says so.
- **Refusals.** Every refused submission reads `not accepted, or its outcome is unknown; do not retry it`, so the model never learns whether the target exists or why. A submission whose target is, through the tasks it is waiting on, already waiting on the tasking agent is refused, so two or more agents can never wait on each other (`task chain already waits on agent <id>` in the trail).
- **What an agent can reach.** An agent's status, add, stop, drop, list and collect, citing its working task, reach only the sub-tasks of that task.

### What the trail shows

Every task verb is `action: session.task`, except a `stop_all` that only `session.prompt` permitted or that both refused, whose records are `action: session.prompt`. A request record names its operation in `subject.task_op` and its tasker in `subject.tasker`; an agent's also carries `subject.agent`, and a record about one task carries `subject.task_id` and `object: task:<hex>`.

| Operation | Records | Reasons |
|---|---|---|
| `submit` | `task stored` (the decision, `object: agent:<id>`), then `task queued` (`object: task:<hex>`). When the tasker, the root of the chain or the agent was contained while the task was being stored: `task stored`, then `task held: …` (`deny`, written by the submission as `event: request`), then `task held` | a refusal names its cause, for example `the tasker holds 32 live tasks with agent hobi` |
| `add`, `stop`, `drop` | `intent recorded`, then `done` or the refusal | |
| `stop_all` | `intent recorded`, then the outcome, or the refusal. A `session.task` decision that did not complete (indeterminate, timed out or unavailable) is recorded first as its own `deny`, and the `session.prompt` decision follows it. An agent's call is one record, `not a person` | `stopped <n>, dropped <n>, withdrew <n>, applied by every connected component`, or `not yet applied by every connected component` in place of the last clause; `outcome unknown: the stop is not stored: <why>` |
| `status`, `list` | one | `listed <n> tasks` for a list |
| `collect` | with a cursor, `acknowledge through <n>; intent recorded`, then `acknowledged <n>: <ids>; collected <n> reports: <ids>`; without one, `collected <n> reports: <ids>`. Each list names at most 32 task ids, then `and <n> more` | |
| `claim` with nothing to hand out | none: it is answered `idle` and counted ([Poll cadence and trail volume](#poll-cadence-and-trail-volume)) | |
| `claim` whose queued task is not handed out | one | `idle: the tasker's authority was withdrawn: <reason>`, or `idle: the tasker's standing could not be decided: <cause>` (posture `unavailable`; the task stays queued and the next claim decides again). Both name the task and its tasker |
| `claim` that hands out a task | `intent recorded`, then `delivered` | |
| heartbeat (`claim` with `seen_follow_ups`) | one, except a heartbeat that only renews a live lease with an unchanged `seen`, or finds no working task, which is answered and counted with none ([Poll cadence and trail volume](#poll-cadence-and-trail-volume)) | `heartbeat: <n> follow-ups after <m>`, `heartbeat: the task is closed` or `heartbeat: the task is held` |
| `report` | `intent recorded`, then `done` or the refusal | `the task holds follow-ups the report has not seen` when a follow-up was added after the agent's last heartbeat; the task stays working and the agent folds it in |

A refused store step after a permit keeps `result: permit`, the decision, and carries the cause with posture `unavailable` or `unauthorized`. The client is told only `not authorized`.

An agent's state poll is `action: agent.control` with `subject.control_op: state_poll`, written on `control.sock` (`where.socket`), and cites no task. The agent sends its polls on one held session, so a session's records share one `session_id`: a `connect`, then a poll record for the session's first poll and for each poll after it that changes something, then a `terminate`. A poll that changes nothing is answered and counted with no record ([Poll cadence and trail volume](#poll-cadence-and-trail-volume)). The agent reports the epoch it last read, the highest generation it has received and what it has applied, and the kernel answers with the agent's state: the tasks it must stop, and `agent` or `site` when the whole agent or the whole site is stopped. The record carries a `control` block, `{component, generation, received, applied, failed, failure, stale}`, where `component` is `agent-<id>-<uid>`, the agent and the uid it is enrolled at, `generation` the generation of the state the reply delivers, and the rest what the agent reported. `received` is the highest generation it has received. `applied` is the generation it says it has applied through, present only when it reports one. `failed` and `failure` are present only when it reports that it could not apply a generation: `failed` is that generation and `failure` why, `undecodable` or `still-running`, which means work is still running under a stop. An acknowledgement retires the stops in a state only when it names the kernel's current epoch and `applied` equals that state's generation. One that names another epoch, as an agent does after a kernel restart, or reports a lower generation received than the state's, is not taken; when it claims to have applied or failed a generation, its record carries `stale: true`, which is absent otherwise. A contained agent's state poll reads `deny`, `subject contained: role=adversary`, and is still answered, with a state holding `agent`; its session stays open. A state poll that reports a generation more than 4294967296 beyond the kernel's reads `deny`, `state poll refused: generation <n> is beyond the kernel's <m> by more than 4294967296`, with `control.code: generation`, and the session ends. A state reply that is not written, or is withheld at the session's expiry, is followed by a second record with posture `undelivered`. A poll the kernel could not decide (`authorization decision timed out`, `the live baseline changed between admission and decision` and the like) reads `deny` with posture `unavailable`. A poll whose decision finished after the session's visit lifetime or certificate ended reads `deny`, `lifetime` or `leaf-expired`, and one whose record was written after it, or whose reply was about to be written after it, is followed by a second record, `permit`, `delivery withheld: lifetime` or `delivery withheld: leaf-expired`, posture `undelivered`. Neither releases a state.

A request on the agent channel, other than a poll, that the agent makes under a stop it has acknowledged applying and that is still in force is refused and recorded with `event: control.violation`, `deny`, `acted under an acknowledged stop (<stop>)`, posture `unauthorized`, where `<stop>` is `task <id> run <n>`, `agent` or `site`; for a task, `subject.task_id` names it too. The connection it came on ends. A stop the agent has not yet acknowledged produces the ordinary refusal instead, as does a request on a connection opened before the acknowledgement was taken, and a request citing a later run of an acknowledged task is not a violation. The kernel stores the last 256 task runs each agent acknowledged, so a restart keeps them: a request citing an older run is refused as any request citing a task that is not working. An acknowledged stop of the whole agent or the site is not stored.

```bash
sudo jq -c 'select(.action=="agent.control") | {ts, agent: .subject.agent, op: .subject.control_op, result: .outcome.result, reason: .outcome.reason, posture: .outcome.posture, control}' /var/log/maknae/audit.jsonl | tail -n 20
sudo jq -c 'select(.event=="control.violation") | {ts, agent: .subject.agent, task: .subject.task_id, action, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 20
```

A control session's `terminate` record names why it ended:

| Reason | `result` | Meaning | What to do |
|---|---|---|---|
| `quiet` | `permit` | The agent kept the session open but sent no poll for `max(3 × transport.read_timeout_ms, 15 s)`. | Check the agent process if no new session follows: it may be stalled. |
| `displaced` | `permit` | A newer session of the same agent took its place, as after an agent restart. | Nothing. If it repeats every few seconds, two copies of the agent are running: stop one. |
| `shutdown` | `permit` | `maknaed` stopped or drained, with or without a poll in flight. | Nothing. |
| `disconnect` | `permit` | The agent closed the session, or `maknaed` closed it after refusing a poll or failing to read a frame; that poll's own record, just before, names why. | Nothing, unless the record before it is a `deny`. |
| `stalled mid-frame` | `deny` | The agent sent part of a frame and then nothing for the idle window. | Check the agent process; a healthy agent never stops mid-frame. |
| `revisit` | `permit` | The session reached its absolute lifetime ([Session checks](#session-checks)), so the agent reconnects on a fresh handshake. A held session normally ends this way, every few minutes. If a poll was in flight when the lifetime passed, it released nothing: its record is a `lifetime` deny, or its `permit` is followed by `delivery withheld: lifetime`. The agent's next poll on the new session gets its state. | Nothing. |
| `lifetime` | `deny` | A connection that never held the agent's session reached its absolute lifetime. | Check the agent's enrollment. |
| `leaf-expired` | `deny` | The agent's certificate expired. | Nothing, if a new session follows; otherwise check the agent's journal, and the `cert.issue` records for its name. |
| `idle` | `deny` | A connection whose uid no longer maps to its agent sent nothing for `transport.read_timeout_ms`. It is never given the agent's session. | Check the agent's enrollment. |
| `not-enrolled` | `deny` | The agent was unenrolled, or enrolled again under another uid. It ends this way when the change reaches the session between polls, or when a poll arrives after the change and the PDP still permits it: that poll is refused `agent <id> is no longer enrolled on uid <uid>` and releases no state. If the PDP itself denies the poll, the poll's record carries the PDP's reason and the session ends `disconnect`. | Nothing, if that was intended. |

The kernel's own records are `event: task`, written by the boot, a reload or the sweeper, which runs at start, every 60 seconds and once more at stop:

| Reason | `result` | Meaning | What to do |
|---|---|---|---|
| `closed:agent-gone` | `deny` | The task is about to be closed because its agent is gone. | Nothing; the tasker collects the close. |
| `closed:agent-lost` | `deny` | The task is about to be closed because its lease lapsed. | Check the agent process; it stopped claiming or citing. `maknae-agentd` also stops on its own when the kernel's replies to its claims, heartbeats or reports go missing for a whole lease: it logs `task <id> ended: Unsendable` and sends nothing for about 16 minutes, so the lease lapses here. |
| `closed:withdrawn` | `deny` | A queued task is about to be closed because its tasker may no longer task the agent. | Nothing, if the change of role or `taskers:` was intended. The claim record just before it carries the reason. |
| `task held: tasker contained`, `task held: root contained`, `task held: agent <id> contained`, `task held: contained` | `deny` | The task is about to be put on hold because the tasker who gave it, the person or agent at the root of its chain, or the agent holding it is contained. `task held: contained` names no cause: the submission was withdrawn before it was stored (a `not stored` record follows, and nothing is held), or its agent id could not be read. | Treat the task, its report and the agent's partition as evidence; leave them as they are. Once the containment is lifted, an administrator releases them ([Release held tasks](#release-held-tasks)). |
| `expired` | `deny` | A report or close nobody collected in 30 days is about to be removed. | Nothing. |
| `store: owed to a later store write: <why>` | `deny` | The disk did not prove a removal, rewrite or close. Every later store write retries it. | See below. |
| `store: the owed write landed` | `permit` | That retry succeeded. | Nothing. |
| `store: an unconfirmed record stays on disk until the next start: <why>` | `deny` | An unconfirmed record could not be unlinked. The next start discards it. | Nothing, unless the disk is failing. |
| `task stored after the submission was answered`, `not stored after the submission was answered: <why>` | `permit`, `deny` | A submission that timed out was settled later. The tasker was told "not authorized"; this says what happened. | Tell the tasker, if they asked. |
| `store: <n> task closes or holds remain due: <why>` | `deny` | A pass ran out of time or the disk refused; the next sweep carries on. | See below. |
| `store: <n> task closes or holds remain for the sweep; no agent is handed those tasks: <why>` | `deny` | Boot's bounded pass did not finish its closes and holds. Start goes on; the sweep finishes them. | Nothing, unless it repeats. |
| `store: the action counters were not stored: <why>` | `deny` | The sweep could not store the per-task action counts; a crash loses at most a minute of them. | See below. |
| `store: the final task sweep was aborted at shutdown` | `deny` | The last sweep did not finish within 3 seconds. | Nothing; the next start sweeps. |

A close or an expiry is recorded before it happens. After a crash between the two, the next start records it again, so a task can have two close records. A task whose lease was renewed, or which its tasker stopped, between the record and the close keeps its record and stays open. Boot's own findings are `event: boot`: `task discarded at boot: its submission was never audited` for a submission that was never confirmed, `task record discarded at boot: its removal was left unfinished` for a dropped, acknowledged, expired or withdrawn record whose file outlived its removal, and `task record quarantined at boot: <why>`. A quarantined record is left in `STATE_DIR/tasks` as `<id>.task.quarantine`; it is never read again.

```bash
sudo jq -c 'select(.action=="session.task") | {ts, event, op: .subject.task_op, tasker: .subject.tasker, agent: .subject.agent, task: .subject.task_id, result: .outcome.result, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 20
```

### Poll cadence and trail volume

An agent's `maknae-agentd` talks to `maknaed` on two sockets. On the agent socket it opens one connection per request: it claims with `TaskClaim` every 5 seconds while it has nothing to do, and sends a heartbeat every 5 minutes (a third of the lease) while it works (#629). While it holds no live Vault login it claims no task, and asks again every 5 seconds. On the control socket, `control.sock`, it holds one session open and polls for its stopped state on it every 5 seconds in every state. When that state changes, the kernel rings the agent on the session, and the agent polls at once, so a stop cuts the step it is working without waiting for the next poll. Once it has applied the state, or has stopped the step it cut, it polls again at once to say so, so the kernel learns the stop is applied within moments, not at the next 5-second poll.

The kernel ends a held session that sends no poll for `max(3 × transport.read_timeout_ms, 15 s)`, so a short read timeout does not make agents reconnect between polls. After a session ends, the agent reconnects after 100 ms, doubling up to 5 seconds while sessions keep ending in under 5 seconds; after a refused poll, which means the agent is no longer enrolled, it waits 5 seconds.

Each agent-socket connection writes `connect` and `terminate`, and the request's own records between them. The control session writes `connect` once, a record for each poll that changes or reports a state, and `terminate` when it ends.

A reply that changes nothing writes no record of its own and moves a counter instead. Exactly three are exempt:

- a state poll that is not its session's first, whose acknowledgement (the epoch, the generation received, and what was applied or failed) and answer (the state or a contained agent's state, at the same generation) equal those of the last poll that session recorded;
- a claim that finds no task to hand out, and a heartbeat that finds no working task: both are answered `idle`;
- a heartbeat that hands no follow-up and no addendum, which renews a lease that had not lapsed, and whose `seen` (the follow-ups the agent says it has read) equals that of the last heartbeat recorded for the task since it was claimed, 0 before the first. A `seen` that moved, up or down, is recorded `heartbeat: 0 follow-ups after <seen>`; after a restart, or a heartbeat whose record failed, the next one is recorded.

Everything else is recorded as before: a session's first poll, a poll whose acknowledgement moved or whose answer changed (a contained agent's first poll after its containment, and the `applied` or `still-running` it sends after), a claim that hands out a task, a heartbeat that hands follow-ups or an addendum, whose `seen` moved, that arrives after its task's lease lapsed (the lease is renewed once that record is appended and the reply written; until then the sweep may still close the task), or that reports a close or a hold, a lapse (`closed:agent-lost`), every stop and every deadline. A reply that cannot be written is recorded `delivery failed: response not written`, exempt or not. `maknae status` prints the counters over every agent, then, for each of the 256 agents answered most recently, the time it was last answered and its own three counts, then how many agents it left out: `liveness: unchanged_state_poll=<n>, idle_claim=<n>, lease_renewal=<n>, seen:<agent>=<unix seconds> unchanged_state_poll=<n> idle_claim=<n> lease_renewal=<n>, ..., agents_left_out=<n>`. A contained agent that keeps polling shows here under its own name. They are kept in memory only, and start at zero when `maknaed` starts. `maknae status` shows them to any role granted `admin.status`, which the shipped `authz.yaml` grants to `admin` alone. The lines name agents, so a custom role granted `admin.status` sees every agent's name. A held session normally ends at its absolute lifetime ([Session checks](#session-checks)), so with a provider configured, at the default `egress.deadline_ms`, it ends and reconnects every 341 seconds, 253 times a day: at the widths below, about 0.62 MB of `connect` and `terminate` records. Every record carries the agent's certificate name, `spiffe://<trust_domain>/plane/agent/<id>`, twice (`source.plane_uri_san` and `subject.plane_uri_san`), and the host name once. The figures below are estimates for the widest identifiers: a 255-byte trust domain (the longest allowed), a 32-byte agent id and account name, a 20-digit session id, a 64-byte host and `audit.au3_1` at its default `{}`. Each JSONL line, with its newline, is roughly:

| Record | JSONL line | macOS degraded marker |
|---|---|---|
| `connect` | about 1,240 bytes | about 200 bytes |
| state poll | about 1,400 | about 205 |
| heartbeat, at its widest | about 1,430 | about 205 |
| `terminate` | about 1,200 | about 200 |

A day is 86,400 / 5 = 17,280 intervals of 5 seconds, and a working agent heartbeats 288 times a day.

| Agent | Per 5 seconds | Records a day | JSONL a day |
|---|---|---|---|
| idle | an `idle` claim connection: 2 records, about 2.4 KB | about 35,000 | about 43 MB |
| working | nothing; and every 5 minutes a heartbeat connection of 2 records, about 2.4 KB | about 1,400 | about 1.7 MB |

Both figures include the control session's daily `connect` and `terminate` records and the first poll of each session. An unchanged poll writes nothing, so the idle figure is the claim connection's `connect` and `terminate`. A heartbeat that hands a follow-up adds one record of up to 1,430 bytes, and a poll that changes something one of about 1,400. A host with no provider has a 236-second lifetime, which adds about 0.27 MB a day. A working agent also writes the records of the requests it makes. A task costs two records to submit, two to hand out, two to report and one or two to collect, each with its connection's `connect` and `terminate`.

What moves these figures:

- **Trust-domain length.** Each byte by which the trust domain is shorter than 255 saves 2 bytes on every record. With a 14-byte trust domain such as `maknae.example`, an idle agent writes about 1.5 KB per interval, about 26 MB a day.
- **Host length.** The host name has no length limit: each byte beyond 64 adds 1 byte to every record, and a shorter host saves the same.
- **Stops.** A change to what a component must hold stopped writes one `control.state` record for each component it changes; the figures above do not include them.
- **`audit.au3_1`.** A value the deployer sets adds its JSON width beyond `{}`'s 2 bytes to every record.

Size the trail's rotation ([Rotate, restore or recreate the trail](#rotate-restore-or-recreate-the-trail)) for the number of agents you enroll.

On macOS the unified-log mirror carries a record in full only up to 1,015 bytes; at these widths every one of these records is longer, so each is mirrored as its degraded marker and the JSONL trail holds the whole record. That is one marker per record: about 7 MB a day for an idle agent and 0.3 MB for a working one. A shorter host, trust domain or name can bring a record under the line, and then it mirrors in full.

### When the store refuses a hand-out

When the store refuses the write that hands a task out, or cannot prove it, the agent is told "not authorized" and the task stays queued. That task is then held back from the agent's claims for 1 second, doubling at each further failure to 60 seconds; meanwhile the agent's claims are answered `idle`, with no signature and no write, and the next queued task is not handed out in its place. A hand-out that succeeds ends the hold. The same hold applies when the kernel cannot sign the task because it has no current signing leaf; that refusal is recorded `the task could not be signed`, posture `unavailable`.

### When the disk misbehaves

The kernel gives a definite answer only when the disk durably agrees. When a write lands but its sync fails, or a removal cannot be proven, the request is answered `not authorized` and recorded `outcome unknown: <cause>`: the change may stand or not. The store keeps the step owed and retries it before every later store write, recording `store: owed…` when it is left and `store: the owed write landed` when it settles. A `not done: <cause>` record means nothing was written. A tasker who sees a refusal should check `status` or `list` before submitting again, because an "outcome unknown" submission may have been stored.

If owed records accumulate, check the state directory's filesystem (space, read-only remount, I/O errors in the kernel log). They settle on their own once writes succeed. A restart while records are owed can bring back a record whose removal was owed: a dropped task, or a report already collected, which the tasker then sees again.

## The board

Every agent working a task for a person is on that person's message board, and on no one else's. An agent posts a note, question, answer or intent to one or more agents or to everyone on the board, and reads what others posted. The board is for the agents: the person does not post to it, and an agent answers the person through its task report. The person reads it with `maknae board` ([Managing your board](#managing-your-board)). A post is data for the model that reads it: it never grants anything or starts a task. The board is stored in `STATE_DIR/board` ([configuration §2.9](configuration.md#29-the-board-695)), so posts survive a restart.

**The board is off.** A board request proceeds only when the site, the agent and the person who gave the task have each switched the board on, and each is off until someone turns it on ([Turning the board on (and off)](#turning-the-board-on-and-off)). With any one off, a `board.post` or `board.read` from an agent working a person's task is refused and recorded `board off: site`, `board off: agent` or `board off: tasker`, in that order. The grants are in place: `authz.yaml` gives `admin` and `user` both actions, and every agent holds them in its tasks right, so an agent's `policy.yaml` cannot deny them ([Enroll an Agent Daemon](#enroll-an-agent-daemon), step 4). Removing a grant from `user` in `authz.yaml` refuses agents too.

### Turning the board on (and off)

Three parties each hold one switch, all off by default. The board serves an agent only when all three are on.

1. **The site (root).** Add `board: { enabled: true }` to `/etc/maknae/maknae.yaml` ([configuration §6.7](configuration.md#67-the-board-section)), then run `maknae baseline-show` and `maknae baseline-accept <hash>`; the daemon restarts itself to apply it ([Change the configuration](#change-the-configuration)). A `SIGHUP` never applies it. The value must be a YAML boolean; anything else refuses the load.
2. **Each agent (root).** The agent must already be enrolled ([Enroll an Agent Daemon](#enroll-an-agent-daemon)). Add `board: true` to `/etc/maknae/agents/<id>/policy.yaml` and reload (`sudo systemctl reload maknaed`). Only `true`, `True`, `TRUE`, `false`, `False` and `FALSE` are accepted; any other value refuses the reload. `maknae agent list` shows `  board on` after the name of an agent whose own switch is on. It shows nothing about the site switch or the person's setting.
3. **Each person.** The person runs `maknae board settings --enabled on` ([Managing your board](#managing-your-board)). It sets only the caller's own board, takes effect on the next request and needs no reload. Until then agents stay refused `board off: tasker`. `report`, set by the same command, decides what the board reports to the person ([Managing your board](#managing-your-board)); it changes nothing for agents.

A malformed value is caught at start, which refuses to start. On a reload it refuses the whole reload and the policy installed before stands, so a switch that was on stays on. To turn it off, write a YAML boolean (`board: false`); `off`, `no` or a quoted value refuses the reload and changes nothing. After a reload, check that the trail does not hold `reload refused: <why>`.

To turn it off quickly, from the fastest: the person runs `maknae board settings --enabled off` (immediate, for that person's board); root sets `board: false` in one agent's `policy.yaml` and reloads (that agent only); root sets `board: { enabled: false }`, accepts the baseline and restarts (every board at once). Turning a switch off keeps the posts, which stay until they are 7 days old or the person clears the board.

A person's listing (`maknae board`) and `board.manage` are served while any switch is off, so they can read their board, read and change their settings, mark it seen, watch it and clear it at any time; the unseen count on their task replies depends on `report` alone. Clearing removes at most 32 posts per request and never a held post; the client repeats while the reply says `more`.

**What the trail shows.** A board request is `event: request` with `action: board.post` or `board.read` and `object: board:users/<uid>`, the person whose board it is. A post writes `intent recorded`, then `done`; a read writes `intent recorded`, then `done`. An agent's place moves only when it acknowledges a post it was sent; a read writes nothing else, so an agent behind posts withheld from it decides them again on every read. The `cursor` in a read's `done` record is the place the reply was built from. One read decides at most the posts on the board when it began, in batches of 32. The `board` block never holds a post's text or an attachment: for a post it holds the kind, the addressees (`board` or `agents:<a>,<b>`), the reply link, the attachment count, the byte sizes and the SHA-384 of the content, and at `done` the post's id and its sequence; for a read it holds the cursor, the first and last sequence returned, the number returned and the number withheld from that reader. A refused request is recorded with its reason:

| Reason | Meaning |
|---|---|
| `board off: site`, `board off: agent`, `board off: tasker` | The switch named is off. The first off, in that order, is the one named. |
| `board off: the chain has no tasker` | The cited task was started by an agent, not a person, so no board is its own. |
| `board: not served on the client channel` | A person's client sent a post or an agent's read. A person's listing (`maknae board`) is served. |
| `board: not served on the agent channel` | An agent sent a person's listing request. Recorded with no object. |
| `partition: the request cites no task` | An agent sent it without citing its task. |
| `partition: the board is outside the task's partition` | The board is not the board of the cited task's root. |
| `board.post fails operand pre-gate: addressee not an agent id` | A post named an addressee that is not an agent id. |
| `in_reply_to names no post on the board` | A reply's target does not exist, or the author may not read it. |
| `board full`, `author at cap` | The board already has 1024 posts that are not held, or the author already has 128 posts on it. |
| `board: the policy changed during the request` | A policy reload was installed between the switch check and the decision, or while a reply's target or a read's page was being decided. Nothing was stored and no place moved; the agent can retry (`try again`). An accepted configuration baseline applied live (a new principal included) between the request's decision and its reply is refused the same way. For a person's listing: a new policy was installed, by a reload, a live edit such as `maknae contain`, or an accepted baseline applied live, between the listing's own decision and its reply; the person is told to try again. |
| `board: the decision did not complete` | A read stalled before it had any post to return: a post's decision did not complete, a permit carried an obligation the kernel cannot discharge, or the reader's own request was not confirmed permitted during the read (it was contained or lost its grant). Any answer other than this one requires that confirmation. The agent is told to try again and its cursor does not move. For a person's listing: the listing's own request was not confirmed permitted, its batch of decisions did not complete (it timed out, the decision breaker refused it, or an accepted configuration baseline was applied live while it was decided), or the newest post it could list is larger than a page; the person is told to try again. |
| `store: <why>`, `outcome unknown: <why>` | The disk refused, or did not confirm, the write ([When the disk misbehaves](#when-the-disk-misbehaves) applies). |
| `store: removals are owed` | 32 removals are outstanding: earlier posts whose writes were not confirmed and that the disk will not unlink, or removals already done whose trail records have not been written yet. No post is taken until they are cleared. |

**What the poster is told.** A refusal by policy, a switch or a partition reaches the agent as the uniform `not authorized`. A refusal after the request was permitted is named: `try again` (the request was not completed; the store was busy or the disk refused it), `outcome unknown` (the write may or may not have landed; a retry can leave a duplicate post), `board full`, `author at cap`, and `no such post` (a reply target that does not exist or is withheld from the author).

**A person's listing.** Each request `maknae board` sends writes one record, `event: request`, `action: board.read`, `object: board:users/<uid>` and `subject.board_op` `list`, and no intent record, because a listing writes nothing. A listing that answers is `permit` with the reason `done`, or `done; older posts remain`; its `board` block holds the first and last sequence returned, the number returned and the number withheld, and never a post's text, id or label. The number withheld counts the posts of that request's window of up to 32 that were not released to the person, denied or undecided. It is per request: whenever older posts remain, a withheld post below the page's lowest listed post is counted again by the next request, so add the counts of a walk with care. A refused listing carries the reason from the table above, or the composition's (`subject contained: role=adversary`, `role <role>: no rule for board.read`, `unhonorable obligation: <id>`).

**The kernel's own records.** The sweeper (at start, every 60 seconds, once at stop, and after each reload or live containment edit) writes `event: board`, `action: board.manage` records, each before the change it records, with `subject.board_op` set:

| `board_op` | Reason | Meaning |
|---|---|---|
| `expire` | `expired` | A post written 7 days ago is about to be removed. The record is written before the act, so a post can have more than one: if it is contained when its removal returns it is kept, and if the containment is then lifted before the hold is written it is due to expire again. The settled or hold record that follows tells which took effect. |
| `expire` | `cursor removed: agent gone` | An agent's reading place is about to be removed because it is no longer enrolled. `subject.agent` names it. |
| `expire` | `settled: an unknown post was removed` | A post whose write was never confirmed was removed (`permit`). This also follows a clear whose removal was not confirmed durable; that clear's own records name the post. |
| `hold` | `post held: contained (author)`, `post held: contained (person)` | A post is about to be held because its author's account, or the person whose board it is, is contained. |
| (none) | `quarantined: <why>` | At start, a record could not be read and was moved aside as `.board.quarantine`. |
| (none) | `store: <why>`, where `<why>` is a disk cause, `<n> board expiries, holds or cursor removals remain due: <cause>` or `the trail refused a board store record` | The disk refused, or the pass ran out of time. The next sweep carries on. |

A person's `board.manage` is `event: request`, `action: board.manage`, `object: board:users/<uid>` and `subject.board_op` `settings`, `clear` or `seen`, and a person's listing is `action: board.read` with `subject.board_op` `list`, so the `board_op` query below separates them from the kernel's records above and from an agent's reads. A change of settings writes `intent recorded` with `settings_after` as asked, then, when it succeeds, an outcome with `settings_before` and `settings_after` as the store holds them; a refused write's outcome carries `settings_after` only. A read of the settings writes one `done` record with `settings_before`. A clear that finds nothing to remove writes one `done` record with an empty `removed` and no intent record; otherwise it writes `intent recorded` naming the post ids it will remove (`removed`, a list of ids, at most 32), then an outcome naming those it did remove (on a failure, those removed before it stopped; none when the store timed out). The settings text is `enabled=<bool> report=<off|summary|every>`. After a settings write that was not confirmed durable, `settings_after` is the value the kernel acts on, which can be one the person never sent. If the store times out and the work finishes late, `settings_after` can be stale and no record names what a clear removed. A `seen` (from `maknae board seen` or a watch) writes `intent recorded` with `board.cursor` holding your seen mark before it, then `done` with `cursor` holding the mark after it; a `seen` that does not move the mark records both with the same `cursor`, and a refusal after the intent carries the mark the kernel then holds. A listing above the mark (`--new`, and a watch's) is recorded as any listing, `board_op` `list`, and does not say it was above the mark. The unseen count on a person's task replies is not recorded, and the task request's record is the same with or without it. A running `maknae board watch` writes one `list` record per page of each check, a `settings` read record when it reads the setting, and the `seen` pair when a check printed posts: by default, every 30 seconds one `list` record per page walked (normally one; posts withheld from you above the newest one printed are never passed by the mark, so a check can walk more), one `settings` record every minute, and the `seen` records.

`maknae agent list` records the marker for the first eight entries of a page: each is named in the record's reason as `<agent>:<standing>`, with `:board` when it showed the `board on` marker, and the rest are counted (`and <n> more`). A withdrawn or removed agent never shows the marker. A settings write records and replies with the value that write stored.

A release is not one of these: it is an administrator's request, `event: request`, `action: admin.release`, `board_op: release`, with the post's id and sequence in the `board` block, and the reason `post released (author)` or `post released (person)` ending `; requested by uid <n> in session <s>`; a hold that could not be lifted is `post not released: <why>`. An expiry, hold or cursor removal is recorded before it happens, so after a crash between the two the next start records it again, and a record can appear twice. A hold the sweeper recorded can also be skipped when the containment is lifted before it is written.

A contained subject's posts are held at once: from the moment the containment is installed, a reader is no longer given them, before the hold is recorded or written. A post written after the containment is installed is held the same way, though its author is told it was posted. A read in progress when the containment lands leaves those posts out of its page, unless the containment lands in the instant after the read's last check and before its reply is written. A post whose `expired` record was written but whose author or person is contained before the store removes it is held instead; the `expired` record stays. A post whose author or person is contained while the store is removing it at expiry is kept and held the same way, and its `post held` record follows the `expired` one. A post is not returned after 7 days, whether or not the sweep has removed it; the sweep removes it from disk within its next pass.

```bash
sudo jq -c 'select(.action=="board.post" or .action=="board.read" or .subject.board_op != null) | {ts, event, action, op: .subject.board_op, board: .object, agent: .subject.agent, post: .board.post_id, seq: .board.seq, result: .outcome.result, reason: .outcome.reason}' /var/log/maknae/audit.jsonl | tail -n 20
```

On macOS the widest board request records exceed the syslog line cap and the mirror carries the degraded marker; the JSONL has the whole record. A person's `board.manage` records, for the widest identity, are 1092 to 2263 bytes when the request is permitted, including a refusal after the permit, and mirror as the marker; a request the composition refuses (contained, no rule for `board.manage`, no role) is 953 to 994 bytes and mirrors in full. For an ordinary identity a clear naming 4 posts fits the line, 5 does not, and a clear naming 32 is 1977 bytes. A person's listing records, for the widest identity, are 1088 to 1200 bytes when the listing answers or is refused after its permit, and the agent-channel refusal is about 1750 (estimated for a 255-byte trust domain); these mirror as the marker. A listing the composition refuses (contained, no rule for `board.read`, no role) is 945 to 980 bytes and mirrors in full. A `seen` record is 1107 to 1159 bytes when the request is permitted, and an agent's refused `seen` is 1820 (for a 255-byte trust domain); these mirror as the marker. A `seen` the composition refuses is 951 to 986 bytes and mirrors in full.

**Memory.** The kernel keeps the board in memory: at most 128 posts for each distinct author that has ever posted on a board (4 MiB at the maximum post size), held posts included. The 1024 cap applies when a post is admitted; releasing held posts, or a containment lifted before its holds are written, can leave a board above 1024 live posts. A held post is kept until released, including the posts of agents since de-enrolled.

### Managing your board

A person reads and manages their own board with `maknae board`, and no one else's. `maknae board` lists the posts and needs `board.read` from the person's role; `maknae board settings`, `maknae board clear` and `maknae board seen` send `board.manage` and need it; `maknae board watch` needs both; the unseen count on your task replies needs `board.read`. The shipped `authz.yaml` grants both to `admin` and `user`. All of them work while any switch is off. A person does not post to the board.

**Reporting.** Your `report` setting decides what the board reports to you: `off` (the default) reports nothing; `summary` and `every` add a count of unseen posts after your task commands ([Task an agent](#task-an-agent)) and turn on `maknae board watch`, which prints, for `summary`, one line of counts per poll and, for `every`, each new post. "Unseen" means above your seen mark: a place on your board that only `maknae board seen` and `maknae board watch` move, forward only. Listing, `--new` and `--before` never move it, and nothing you do moves an agent's place.

**List the posts.**

```bash
maknae board
maknae board --last 100
maknae board --all
maknae board --attachments
maknae board --new
maknae board --before 120
```

Bare `maknae board` prints the newest page of your board that holds a post, up to 32 posts, oldest to newest, on stdout, exit `0`. `--last <n>` (1 to 1024) prints the newest `n` posts, and `--all` every post, back to the start. `--new` prints only the posts above your seen mark, all of them, oldest to newest. `--before <n>` (1 and up) starts the listing below post `n`, and goes with any of the others. `--new` cannot be combined with `--last` or `--all`, `--last` cannot be combined with `--all`, and none of the flags goes with a subcommand (`settings`, `clear`, `seen`, `watch`): the CLI refuses it and exits `2`. Listing is read-only: it moves no agent's place, does not move your seen mark and changes nothing on the board.

With `--attachments`, a board prints like this:

```text
#5  2026-11-26T01:02:03.000Z  hobi  to board  note
    post 5
#6  2026-11-26T01:02:03.000Z  jin  to agents: hobi  answer  task abababababababababababababababab  reply to #5
    yes
    see the diff
  attachment fix.diff  text/x-diff  5 bytes
      -a
      +b
#7  2026-11-26T01:02:03.000Z  suga  to board  question  reply to 02020202020202020202020202020202  HELD (author contained)  HELD (you were contained)
    post 7
```

- **The header** is the post's sequence on your board, the time it was written (UTC), the agent that wrote it, whom it is addressed to (`board` or `agents: <a>, <b>`) and its kind (`note`, `question`, `answer` or `intent`). Then `task <id>` when the post cites the agent's task, and `reply to #<seq>` when it replies to a post printed above or below, or `reply to <id>` when that post is not among those printed.
- **The marks.** `HELD (author contained)`: the post's author was contained, and the post is held as evidence until an administrator releases it ([Release held tasks](#release-held-tasks)). `HELD (you were contained)`: the post is held for you, because you were contained. While you are contained you cannot list your board, so you see this mark only after your containment was lifted and before the hold is released. Agents are never given a held post.
- **The body** follows, indented four spaces, one line per line. Each attachment is one line, its label, type and size; with `--attachments` its content follows, indented six spaces.
- **Escaping.** A post is written by an agent's model, so it is printed as data: a character that could control your terminal (an escape, a carriage return, a tab, NUL, a bidirectional override, a zero-width character, a line or paragraph separator) prints as `\u{…}`, and a header field never starts a new line.

What you are shown: every post on your board that the site's policy lets you read, held posts included, whatever their age, until an administrator releases them. A post being removed at expiry is not listed, nor is a post past its 7 days that is not held. A post withheld from you, or whose own decision was undecided at that moment, is left out with no mark, and a reply to it prints no `reply to`. When the decisions of the page as a whole do not complete in time, nothing is left out: the listing is refused and you are told to try again. Gaps in the sequence numbers are posts that expired, were cleared, could not be read at start, or are left out.

After the posts:

| Output | Meaning |
|---|---|
| `no posts` | No post on your board is listed to you. |
| `older posts remain; run maknae board --all to see them` | Older posts remain below those printed and `--all` was not given. It can also print when the only older posts are ones left out for you. |

A walk that stops prints the posts it collected, then the reason on stderr with the prefix `maknae: `, exit `1`, and no `--all` hint:

| Sentence | Meaning |
|---|---|
| `stopped after 64 requests and <n> posts; older posts remain` (`1 post` for one) | A walk sends at most 64 requests. At the smallest `transport.prompt_max_bytes` one large post fills a page, so a run reaches at least 64 posts, fewer only when pages hold nothing but posts left out for you. To list further back, run it again with `--before <n>`, `n` the lowest post printed. |
| `protocol error: the kernel's listing did not move back` | A page was out of order, not below the one before it, or named a next page above its own lowest post. That page is not printed. |
| `you may not read your board: not authorized` | The kernel refused the listing. The trail's record of the request holds the reason: your role does not grant `board.read` (`role <role>: no rule for board.read`), you have no role (`subject resolves to no role`), you are contained (`subject contained: role=adversary`), the policy attached a condition the kernel cannot meet (`unhonorable obligation: <id>`), or the kernel refused this session. |
| `the board could not be read; try again` | The kernel could not complete the listing: `board: the decision did not complete` or `board: the policy changed during the request` in the trail (see the table above). Nothing changed; run it again. |
| `cannot print the board: <why>` | Standard output failed. The reason the walk stopped, if it did, is still printed on stderr. |

The other refusals, and a lost connection, print as in the refusal table below.


**Show or change the settings.**

```bash
maknae board settings
maknae board settings --enabled on --report summary
```

Each flag is optional: `--enabled` takes `on` or `off`, and `--report` takes `off`, `summary` or `every`. With no flag it shows the settings; with any flag it sets those and shows the settings the kernel's reply holds. Either way it prints two lines on stdout, exit `0`:

```text
enabled      on
report       summary
```

Naming one setting is a read followed by a write, so the setting you did not name keeps the value the read returned, and the last of two concurrent changes wins. Naming both sends one request. When the reply to a change holds settings other than the ones asked for, it prints the two lines the kernel holds, then `maknae: the kernel holds settings other than the ones asked for` on stderr, exit `1`.

**Clear the board.**

```bash
maknae board clear
maknae board clear --yes
```

It removes the posts that can be cleared, at most 32 per request, for at most 64 requests; a board with more is cleared by running it again. A post that is held, marked for a hold, in its expiry delete or past its 7 days is not removed. On a terminal it first asks `clear every post on your board that is not held? [y/N] ` on standard error, then waits for an answer, so with standard error redirected it waits without showing the question; use `--yes` in scripts. The answer must end with Enter. Only `y` or `yes`, in any case and ignoring surrounding whitespace, goes ahead; anything else, an empty line, an answer of 64 bytes or more before the Enter, bytes that are not valid text, or end of input (even after `y`) declines, prints `nothing was cleared` and exits `0`, and nothing is sent. `--yes` skips the question. Off a terminal without `--yes` it refuses on stderr, exit `1`, and sends nothing: `maknae: board clear needs --yes when not run on a terminal`. If the question cannot be asked, `maknae: cannot ask for confirmation: <why>`, exit `1`. The question comes before the CLI logs in.

The kernel removes at most 32 posts per request, so the CLI sends another request while the reply says `more`. It stops when a reply says no more remain, when a request removed no post, or after 64 requests, and prints the total the kernel confirmed on stdout. When the last reply still says `more`, which can only be after the second or the third, the output says more remain:

| Output | Meaning |
|---|---|
| `the board has no posts to clear` | The kernel found no post it could clear. The board can still hold posts it may not clear. |
| `cleared 1 post`, `cleared <n> posts` | Done. |
| `cleared <n> posts; more remain, run maknae board clear again` (or `cleared no posts; more remain, ...`) | The kernel says more remain, and a request removed nothing or 64 requests were sent: run it again. |
| `cleared <n> posts before stopping`, then the reason on stderr | A later request stopped: a refusal, a lost connection or a protocol error, each of the last two followed by the outcome-unknown line. A stopped request's own removals are not counted. |

**Mark the posts seen.**

```bash
maknae board seen
```

It moves your seen mark to the newest post on your board and prints `every post on your board is marked seen`, exit `0`. The posts stay: the agents still read them until they expire or are cleared, and `maknae board` still lists them. Afterwards `maknae board --new` prints `no posts` and the next unseen count is zero, until a new post arrives. The mark goes to the newest post the board has, including posts left out for you and posts that arrived since you last looked, so a post left out for you now and released to you later is listed by `maknae board`, but not by `--new`, the count or a watch. It never moves backwards.

**Watch the board.**

```bash
maknae board watch
maknae board watch --interval 60
```

It checks your board every `--interval` seconds (1 to 3600, default 30), on a fixed schedule from when it started, until you press Ctrl-C. It reads your `report` setting at the first check, and again at a check when the next check would come more than a minute after the last read; otherwise it uses the value it last read. So no check acts on a setting read more than a minute earlier, and a change to `report` applies to every check a minute or more after you make it. At the default the setting is read every second check (once a minute), at `--interval 5` every twelfth, and at 31 seconds or more every check. A check that finds no post above your mark prints nothing. Otherwise it prints, for `summary`, one line on stdout:

```text
board: 3 new posts; by author: hobi 2, jin 1; by kind: note 2, question 1
board: 1 new post; by author: hobi 1; by kind: note 1
```

Authors are in order of their ids and kinds in the order note, question, answer, intent; a kind with no post is left out. For `every` it prints each new post as `maknae board` does:

```text
#4  2026-11-26T01:02:03.000Z  hobi  to board  note
    post 4
#5  2026-11-26T01:02:03.000Z  hobi  to board  note
    post 5
```

After it prints, it moves your seen mark to the newest post it printed, so a post it printed is not reported again by the next check or counted after your next task command. A check that cannot be completed (`try again` from the kernel) prints nothing and the watch carries on. Ctrl-C (or SIGTERM, SIGHUP, SIGQUIT) ends it, exit `0`. Every other ending prints its reason on stderr with the prefix `maknae: `, exit `1`:

| Sentence | Meaning |
|---|---|
| `board reporting is off; turn it on with maknae board settings --report summary or --report every` | `report` is `off`, when the watch starts or when it reads the setting again. |
| `too many posts are unseen to watch from here; run maknae board --new to read them or maknae board seen to skip them` | More posts are above your mark than one check's 64 requests reach. Nothing of that check is printed. |
| `you may not manage a board: not authorized`, `you may not read your board: not authorized` | The kernel refused reading the settings or listing the posts; the trail holds the reason. |
| `cannot print the board: <why>` | Standard output failed. The mark was not moved. |

When reading the setting gets `try again` or an unknown outcome, that check prints nothing and the next check reads it again, so while those reads stay busy the watch keeps running and prints nothing. The watch's clock does not count time the machine is suspended (on Linux and macOS), so the first check after a resume can use a setting read before the suspend. A lost connection or a protocol error ends it with the error. When moving the mark gets `try again` or an unknown outcome, the watch prints `maknae: the mark may not have moved; the same posts may print again` on stderr and carries on; if it keeps failing, the same posts print at every check. When a lost connection or an expired login ends the watch just after it printed, that sentence follows the reason. Posts printed just before Ctrl-C may print again on the next watch: a watch prints each post at least once. A post whose decision takes too long makes every check print nothing (the listing would say `the board could not be read; try again`), so posts can pile up above your mark meanwhile.

**Refusals** go to stderr with the prefix `maknae: `, exit `1`:

| Sentence | Meaning |
|---|---|
| `the board store did not do it; try again` | A settings change, or `maknae board seen`, was not made. |
| `the clear stopped; run maknae board clear again` | A clear request stopped; run it again. |
| `the outcome is unknown; run maknae board settings to see what is in force` | A settings change may or may not have been made. |
| `the outcome is unknown; run maknae board clear again` | A clear may or may not have run. |
| `the outcome is unknown; run maknae board seen again` | The mark may or may not have moved. |
| `you may not manage a board: not authorized` | The kernel refused the request. The trail's record of the request holds the reason: your role does not grant `board.manage`, you are contained, or the kernel refused this session. |
| `the kernel refused: <message>` | A board refusal that managing or listing does not normally produce. |
| `the kernel refused the request: <message>` | Any other refusal. |
| `the kernel holds settings other than the ones asked for` | A settings change was answered with other values; the two lines on stdout are what the kernel holds. |
| `protocol error: the kernel's answer was not a board reply` | The answer was not a board reply. |

When the connection fails, or the answer is not a board reply, after a change, a clear or a `seen` was asked for, the CLI prints the error and then the matching `the outcome is unknown` sentence: a lost connection may come before or after the request left, and the CLI cannot tell the two apart, and an answer that is not a board reply does not say whether the request ran. Run `maknae board settings` to see what is in force, or run `maknae board clear` or `maknae board seen` again. Either failure while reading the settings, or while listing, prints the error alone.

### When the board store refuses to start

`maknaed` refuses to start when a person's board record is missing, or is behind the sequence of a post or a reading place stored on that board. The journal (`journalctl -u maknaed`; on macOS `/usr/local/var/log/maknae/maknaed.err`) names the person's uid:

```text
board store /var/lib/maknae/board cannot be opened: task counters of board <uid> are missing or behind a stored post or cursor
```

A board record written by an earlier build, which stored a third board setting, does not decode:

- when that board has no post and no reading place, the record is recorded `quarantined: the record does not decode` and moved aside as `board.<uid>.board.quarantine`, and the start goes on. The person's settings read as off, and the board's sequence starts again at 1. The person sets them again with `maknae board settings`;
- when that board has a post that decodes or a reading place, the start is refused as above and nothing is moved aside. A board every one of whose posts fails to decode, but which still has a reading place, is refused the same way.

A stored post from such a build that is addressed to the person (`tasker`), or written by the person, is quarantined at start the same way, held or not, and the start goes on, unless that board's own record is missing or does not decode, which refuses the start as above.

A build older than the one that added the seen mark cannot decode the record of a board whose person has marked posts seen, with the same two outcomes as a record with a third setting.

To recover, set `board_uid` to the uid the refusal names, list that board's records, remove them, then start `maknaed`. This removes every post on that board, a held post included, the agents' reading places, and the settings, which the person sets again; quarantined files are left for review. A held post is evidence: if the board holds one, copy the `post.<uid>.*.board` files somewhere safe first. The start names one board at a time, so if it then names another uid, repeat for it. On macOS the directory is `/usr/local/var/db/maknae/state/board`, and `maknaed` is started with `sudo launchctl kickstart -k system/io.maknae.maknaed`.

```bash
board_uid=1000   # the uid the refusal names
sudo find /var/lib/maknae/board -maxdepth 1 \( -name "board.$board_uid.board" -o -name "post.$board_uid.*.board" -o -name "cursor.$board_uid.*.board" \) -print
sudo find /var/lib/maknae/board -maxdepth 1 \( -name "board.$board_uid.board" -o -name "post.$board_uid.*.board" -o -name "cursor.$board_uid.*.board" \) -delete
sudo systemctl start maknaed
```

## Session checks

`maknaed` decides every client connection, and every request on it, on facts it reads from the host at that moment; it caches none of them. Each check runs at connect and again before each request's policy decision:

- **Membership.** The peer uid is in the `maknae` group, resolved from the host's user database.
- **Account state** (Linux, `deployment.account_source: userdb`). `systemd-userdbd` reports the local account neither locked, expired nor not yet valid. A directory-backed account (SSSD, LDAP, AD), every macOS account and a host set to `account_source: none` are not checked; the admission record says which (`not-checked:directory`, `not-checked:platform`, `not-checked:configured`).
- **The sender** (Linux). Every read on the connection comes from the process that connected, by its kernel-attested pid and uid.

The two host lookups share one 5-second bound and a circuit breaker. An agent's request that cites a task also looks up the person who started its chain ([A person removed from the directory](#a-person-removed-from-the-directory)), under the same bound and a breaker of its own, so a stalled directory makes that answer unknown and never refuses a session. The connection also ends after `transport.read_timeout_ms` without a request (`idle`), and the daemon refuses a request on a connection older than its absolute lifetime (`lifetime`). That lifetime is the handler drain bound: 241 s at the defaults, 341 s when a provider is configured at the default `egress.deadline_ms`, and 826 s at every ceiling.

No login session is required. A process of your own uid outside one, such as a persistent `tmux` session, a desktop terminal, a cron or at job, a `systemd --user` service or a lingering user's unit, is decided by the same checks as one started from a console or SSH login. Code running as your uid already holds everything your uid holds, so a login check would not separate it from you. To revoke a user, remove them from `maknae`; it takes effect at the next request, on every platform, including on an open connection. On Linux, for a local account with `account_source: userdb`, an expiry (`chage -E 0` or a past date, or `usermod -e 1`) is also refused at the next request. `usermod -L` and `passwd -l` are not detected (see Not detected, below), and a host with `account_source: none` checks no account state. On macOS only membership is checked per request, with the visit clock: account state is not read, and there is no sender check.

### What the trail shows

A session's records share its `session_id`. This table is the client channel's; the agents' control sessions end with their own reasons, listed under the agent control poll's records.

| Record | `event` / `action` | `result` | `reason` |
|---|---|---|---|
| admitted | `connection` / `connect` | `permit` | `admitted (account: <state>)`: `active`, or one of the `not-checked:` labels above |
| refused at connect | `connection` / `connect` | `deny` | one of the reasons below; the client gets no answer |
| refused at a request | `request` / the verb | `deny` | one of the reasons below; the client prints `maknae: daemon refused: Unauthorized: not authorized` |
| session ended | `session` / `terminate` | `permit` for `disconnect`, otherwise `deny` | `disconnect`, `idle`, `lifetime`, or the reason that refused it |

A termination that reads `disconnect` with `permit` means the session itself was not refused. A request the PDP denied on a session that was not refused is recorded on its own `request` record; the termination after it still reads `disconnect`.

| Reason | Posture | Meaning | What to do |
|---|---|---|---|
| `not-member` | `unauthorized` | The uid is not in `maknae`, or no account has it any more. An NSS stack that answers "no such user" during a directory outage also lands here. | Nothing, if the user was de-enrolled. Otherwise `id <user>`; on a domain-joined host, check the directory. |
| `account-locked`, `account-expired`, `account-disabled` | `unauthorized` | `systemd-userdbd` reports the account locked, past its expiry, or not valid until a later date. | `userdbctl user <name> --output=json` shows the record (`locked`, `notAfterUSec`, `notBeforeUSec`). Correct the account, for example `chage -E -1 <name>` for an expiry. |
| `sender-mismatch` | `unauthorized` | Bytes arrived from a process other than the one that connected: the connection was handed to another process, or the client runs with a real uid different from its effective uid. | Treat it as an attribution event: find the process. Run `maknae` directly, not through a setuid wrapper. |
| `infrastructure:<source>` | `unavailable` | A source did not answer, so the daemon denied. `<source>` is `group`, `account`, `session-map`, `session-facts` (the lookup as a whole did not answer in time) or `audit` (the admission record could not be appended). The journal names it too: `maknaed: the <source> source could not answer for uid=<uid> session_id=<id> — denied`. | See below. |
| `idle` | `stopped` | No request arrived within `transport.read_timeout_ms`; the request record reads `read timeout`. | Nothing. |
| `lifetime` | `stopped` | The connection outlived its absolute lifetime. | Nothing; the client reconnects. |
| `disconnect` | `stopped` | The session ended normally. | Nothing. |

**An `infrastructure` denial, by source.**

- `infrastructure:group`: the user database did not answer (NSS, SSSD). Check `getent group maknae`.
- `infrastructure:account`: `/etc/passwd` could not be read, `systemd-userdbd` did not answer in 2 seconds, its socket is absent, or its record has no password-aging fields (an account with no shadow entry). Check `systemctl status systemd-userdbd.socket` and `userdbctl user <name>`. When the socket is absent at start, `maknaed` says so in the journal: `deployment.account_source is userdb but /run/systemd/userdb/io.systemd.Multiplexer is not present`. On a host without `systemd-userdbd`, set `deployment.account_source: none` (configuration §6.5) and restart.
- `infrastructure:session-facts`: the lookups as a whole (group and account together) did not answer within the 5-second bound, or were refused before they ran. Which of the two was slow is not known; the journal says `session fact lookup for uid=<uid> stalled past 5000ms`, `session fact lookup circuit breaker open`, `... tripped` (lookups kept timing out, and connections are denied without a lookup while it is open) or `blocking worker budget exhausted`. Check both: `getent group maknae` and `userdbctl user <name>`, and look for a slow directory (SSSD) or a stalled `systemd-userdbd`.
- `infrastructure:session-map`: the uid on the request was not the uid the session was bound to. It is a defensive check that should never fire; report it.
- `infrastructure:audit`: the admission record could not be appended, so the session was not served. See [The audit trail](#the-audit-trail).

**The host's own caches still apply.** Maknae asks the host every time, but SSSD (`entry_cache_timeout`, and its offline cache during a directory outage) and nscd may answer from cache. A user removed from `maknae` in the directory is refused once the host's cache says so; to make it immediate, clear the entry (`sss_cache -u <user>`, `nscd -i group`). Maknae requires no setting for these caches.

**Not detected.** `usermod -L` and `passwd -l` lock only the password; Maknae does not refuse the account for them. On macOS no account state is checked.

---

## The audit trail

The trail is `/var/log/maknae/audit.jsonl`, `_maknae:_maknae 0640` in a `0700 _maknae` directory. On Linux the file carries the append-only attribute (`chattr +a`), set by the package on every install and upgrade: writes only append, and truncating, unlinking or opening the file for writing without `O_APPEND` is refused, root included. On Debian the attribute is the trail's only append-only control, because AppArmor cannot express append; on the Red Hat family SELinux enforces it as well. Check it with `lsattr /var/log/maknae/audit.jsonl`, which shows `a`. On macOS the file carries `uappnd` (`ls -lO`).

**Time bounds.** Every record `maknaed` writes is given 5 seconds. A record that is not appended in that time is unconfirmed: it may still land in the trail later, and it is handled as a failed append. A request whose record fails this way gets no answer, a mutation or prompt whose intent record fails is refused before it acts, and a start whose boot record fails is refused (exit 1). While one write has held the trail for more than 5 seconds, every other append is refused at once, without waiting, until that write completes. The cause names which: `primary audit sink write failed: audit append unconfirmed within 5000ms; the record may still land (failing closed)`, or `… audit writer busy for more than 5000ms …`. At start the refusal reads `the boot <record> record was not durably appended: <cause>`, for example `graph`, `baseline pending` or `audit move`, and the start exits 1. At start, the scan back through the trail to the latest `graph.checkpoint` is given 30 seconds ([The kernel graph store refuses to start](#the-kernel-graph-store-refuses-to-start)).

### Rotate, restore or recreate the trail

While the attribute is clear, nothing else keeps the trail append-only on Debian, so stop the daemon first: it holds the file open. Root then holds the directory: it takes it to root, removes every ACL entry, sets `0700` and checks all three before it acts, so the daemon account cannot swap `audit.jsonl` for a link to another file while root acts on it. Owning the directory is not enough on its own, because an ACL entry or a group or other write bit left by `_maknae` would still let it change the directory's entries. The archived copy stays in `/var/log/maknae`, owned by root and append-only, so neither the daemon account nor a rotation can rewrite or remove it.

On Linux:

```bash
sudo systemctl stop maknaed.service
sudo bash -eu <<'ROTATE'
d=/var/log/maknae f=/var/log/maknae/audit.jsonl
[ -d "$d" ] && [ ! -h "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown root:root "$d"
setfacl -P -b "$d"
chmod 0700 "$d"
acl="$(getfacl -P -s -p "$d")"
[ "$(stat -c '%u %g %a' "$d")" = "0 0 700" ] && [ -z "$acl" ] || { echo "$d is not root:root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
if [ -h "$f" ] || [ ! -f "$f" ] || [ "$(stat -c %h "$f")" != 1 ]; then
    echo "$f is not a regular, single-link file; $d is left root-owned" >&2; exit 1
fi
a="$f.$(date -u +%Y%m%dT%H%M%SZ)"
chattr -a "$f"
mv "$f" "$a"
chown root:root "$a"
chattr +a "$a"
install -m 0640 -o _maknae -g _maknae /dev/null "$f"
if command -v restorecon >/dev/null; then restorecon "$a" "$f"; fi
chattr +a "$f"
for x in "$a" "$f"; do
    lsattr -d "$x" | cut -c6 | grep -qx a || { echo "$x is not append-only; $d is left root-owned" >&2; exit 1; }
done
chown -h _maknae:_maknae "$d"
ROTATE
sudo systemctl start maknaed.service
```

On macOS:

```bash
sudo launchctl bootout system/io.maknae.maknaed
sudo bash -eu <<'ROTATE'
d=/var/log/maknae f=/var/log/maknae/audit.jsonl
[ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown 0:0 "$d"
chmod -N "$d"
chmod 0700 "$d"
[ "$(stat -f '%u %g %Lp' "$d")" = "0 0 700" ] && [ "$(ls -led "$d" | wc -l)" -eq 1 ] || { echo "$d is not root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
if [ -L "$f" ] || [ ! -f "$f" ] || [ "$(stat -f %l "$f")" != 1 ]; then
    echo "$f is not a regular, single-link file; $d is left root-owned" >&2; exit 1
fi
a="$f.$(date -u +%Y%m%dT%H%M%SZ)"
chflags nouappnd "$f"
mv "$f" "$a"
chown 0:0 "$a"
chflags uappnd "$a"
install -m 0640 -o _maknae -g _maknae /dev/null "$f"
chflags uappnd "$f"
for x in "$a" "$f"; do
    stat -f %Sf "$x" | grep -q uappnd || { echo "$x is not flagged uappnd; $d is left root-owned" >&2; exit 1; }
done
chown -h _maknae:_maknae "$d"
ROTATE
sudo launchctl bootstrap system /Library/LaunchDaemons/io.maknae.maknaed.plist
```

The blocks rotate `audit.jsonl`. When `audit.jsonl_path` names another file, set `f` to it, and on macOS use `sappnd` in place of `uappnd` throughout, because a moved trail carries the root-only flag. The block refuses unless both files carry `a` (Linux) or the flag (macOS). On macOS, `_maknae` owns the live file and can clear `uappnd` on it; it cannot clear the flag on the root-owned archive. To restore a copy instead of starting an empty trail, give the copy's path in place of `/dev/null`. If the block refuses or stops with an error, leave the daemon stopped and work through [The package refuses the audit trail](#the-package-refuses-the-audit-trail). A recreated file carries no reader's read entry; run [Grant the declared readers](#grant-the-declared-readers) after the block. A trail without a `graph.checkpoint` record starts with [`rollback-anchor-unavailable`](#rollback-anchor-unavailable).

### Move the audit trail

`maknaed` appends to the file `audit.jsonl_path` names ([configuration §6.3](configuration.md#63-the-audit-section)). It moves to a new file only at a start, and only to a file root has prepared: in the same directory, named `*.jsonl` (the Debian AppArmor profile grants `rwk` on `/var/log/maknae/*.jsonl` and nothing else there), a regular single-link file owned by `_maknae`, not group-writable and with no world access, carrying the append-only flag only root can clear. `maknaed` never creates a trail once it has an accepted baseline, so a missing trail refuses to start with `the audit trail <path> is missing; prepare it as the runbook's "Move the audit trail" step does, then start`.

Prepare the file inside the hold, as the other blocks in this section do. `maknaed` can keep running: it appends through the descriptor it already holds. Set `n` to the new file's name.

On Linux:

```bash
sudo bash -eu <<'PREPARE'
d=/var/log/maknae n=/var/log/maknae/audit-2.jsonl
[ -d "$d" ] && [ ! -h "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown root:root "$d"
setfacl -P -b "$d"
chmod 0700 "$d"
acl="$(getfacl -P -s -p "$d")"
[ "$(stat -c '%u %g %a' "$d")" = "0 0 700" ] && [ -z "$acl" ] || { echo "$d is not root:root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
[ ! -e "$n" ] && [ ! -h "$n" ] || { echo "$n already exists; $d is left root-owned" >&2; exit 1; }
install -m 0640 -o _maknae -g _maknae /dev/null "$n"
if command -v restorecon >/dev/null; then restorecon "$n"; fi
chattr +a "$n"
lsattr -d "$n" | cut -c6 | grep -qx a || { echo "$n is not append-only; $d is left root-owned" >&2; exit 1; }
chown -h _maknae:_maknae "$d"
PREPARE
```

On macOS the flag is `sappnd`, which only root can set or clear; `uappnd`, which the default `audit.jsonl` carries (#414), is refused for a move target:

```bash
sudo bash -eu <<'PREPARE'
d=/var/log/maknae n=/var/log/maknae/audit-2.jsonl
[ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown 0:0 "$d"
chmod -N "$d"
chmod 0700 "$d"
[ "$(stat -f '%u %g %Lp' "$d")" = "0 0 700" ] && [ "$(ls -led "$d" | wc -l)" -eq 1 ] || { echo "$d is not root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
[ ! -e "$n" ] && [ ! -L "$n" ] || { echo "$n already exists; $d is left root-owned" >&2; exit 1; }
install -m 0640 -o _maknae -g _maknae /dev/null "$n"
chflags sappnd "$n"
stat -f %Sf "$n" | grep -q sappnd || { echo "$n is not flagged sappnd; $d is left root-owned" >&2; exit 1; }
chown -h _maknae:_maknae "$d"
PREPARE
```

Each block re-grants nothing: the hold removed the readers' directory entries, which the next package upgrade or [Grant the declared readers](#grant-the-declared-readers) restores.

Then set `audit.jsonl_path` to the new file in `maknae.yaml` and either restart `maknaed` (`audit` follows the file at start) or reload and accept the change ([Change the configuration](#change-the-configuration)), whose restart performs the move. Either way the start appends `audit trail moves to <new> at start` as the old trail's last record, opens the new trail with `audit trail continues from <old>; last checkpoint revision <n>`, checks the store against the newer checkpoint of the two trails, and writes its `graph.baseline` record `audit trail moved from <old> to <new>` and its `graph.checkpoint` into the new trail. If the old trail cannot be opened, the back-link names why and the move goes ahead. A target that is not prepared, or not in the same directory, makes the files an invalid change, which `maknae baseline-show` shows as `state invalid` and an accept refuses; a start leaves the current trail in use. A target removed after its accept refuses the restart that would move to it (exit 1), recorded in the old trail; prepare it again and start. Finally run [Grant the declared readers](#grant-the-declared-readers) so each reader can read the new file.

To move back to `audit.jsonl` on macOS, first give it the root-only flag inside the hold (`chflags sappnd /var/log/maknae/audit.jsonl`), because a move target must carry it.

### Grant the declared readers

The accounts `audit.readers` names in `maknae.yaml` ([configuration §6.3](configuration.md#63-the-audit-section)) may read the trail. Each needs two ACL entries: `x` on `/var/log/maknae` and `r` on each trail file. The packages restore the directory entry on every install, configure and upgrade ([Granting the agent read access](../packaging/README.md#granting-the-agent-read-access)). The file entry is this block, run with `maknaed` stopped: a trail file is append-only, an ACL change on an append-only file is refused, and lifting the flag while a running daemon holds the file open would let the daemon truncate the trail. `sudo maknae audit-readers --stopped` refuses while `maknaed` runs (`` maknaed is running: stop it first, then run `sudo maknae audit-readers --stopped` ``), and the block holds the directory as the rotate block does, so `maknaed` cannot start and open a trail until the block hands the directory back. It grants every declared reader read access to every regular, single-link `*.jsonl` in the directory, a moved trail included. The list it grants is the one in `maknae.yaml`, not the accepted baseline, so it grants a reader you have just added before any `maknae baseline-accept`. Run it after you add a reader, and after you rotate, restore, recreate or move a trail.

On Linux:

```bash
sudo systemctl stop maknaed.service
sudo bash -eu <<'GRANT'
d=/var/log/maknae
[ -d "$d" ] && [ ! -h "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown root:root "$d"
setfacl -P -b "$d"
chmod 0700 "$d"
acl="$(getfacl -P -s -p "$d")"
[ "$(stat -c '%u %g %a' "$d")" = "0 0 700" ] && [ -z "$acl" ] || { echo "$d is not root:root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
readers="$(/usr/bin/maknae audit-readers --stopped)" || { echo "audit.readers not applied; $d is left root-owned" >&2; exit 1; }
for f in "$d"/*.jsonl; do
    [ -f "$f" ] && [ ! -h "$f" ] && [ "$(stat -c %h "$f")" = 1 ] || continue
    chattr -a "$f"
    for r in $readers; do setfacl -P -n -m "u:$r:r" "$f" || { chattr +a "$f"; exit 1; }; done
    chattr +a "$f"
    lsattr -d "$f" | cut -c6 | grep -qx a || { echo "$f is not append-only; $d is left root-owned" >&2; exit 1; }
done
for r in $readers; do setfacl -P -n -m "u:$r:x" "$d"; done
chown -h _maknae:_maknae "$d"
GRANT
sudo systemctl start maknaed.service
```

On macOS the block clears and restores the flag each trail carries: `sappnd` on a moved trail, `uappnd` on the default `audit.jsonl` (#414):

```bash
sudo launchctl bootout system/io.maknae.maknaed
sudo bash -eu <<'GRANT'
d=/var/log/maknae
[ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown 0:0 "$d"
chmod -N "$d"
chmod 0700 "$d"
[ "$(stat -f '%u %g %Lp' "$d")" = "0 0 700" ] && [ "$(ls -led "$d" | wc -l)" -eq 1 ] || { echo "$d is not root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
readers="$(/usr/local/bin/maknae audit-readers --stopped)" || { echo "audit.readers not applied; $d is left root-owned" >&2; exit 1; }
for f in "$d"/*.jsonl; do
    [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -f %l "$f")" = 1 ] || continue
    case "$(stat -f %Sf "$f")" in
        *sappnd*) flag=sappnd ;;
        *uappnd*) flag=uappnd ;;
        *) echo "$f is not append-only; $d is left root-owned" >&2; exit 1 ;;
    esac
    chflags "no$flag" "$f"
    for r in $readers; do chmod -h +a "user:$r allow read" "$f" || { chflags "$flag" "$f"; exit 1; }; done
    chflags "$flag" "$f"
    stat -f %Sf "$f" | grep -q "$flag" || { echo "$f is not flagged $flag; $d is left root-owned" >&2; exit 1; }
done
for r in $readers; do chmod -h +a "user:$r allow search" "$d"; done
chown -h _maknae:_maknae "$d"
GRANT
sudo launchctl bootstrap system /Library/LaunchDaemons/io.maknae.maknaed.plist
```

If the block refuses, the directory stays root-owned and `maknaed` cannot open its trail; do not start it until you have worked through [The package refuses the audit trail](#the-package-refuses-the-audit-trail). Check the result as the reader: `sudo -u <reader> test -r /var/log/maknae/audit.jsonl && echo readable`.

### The package refuses the audit trail

The Debian `postinst`, the RPM `%post` and the macOS `postinstall` act on `/var/log/maknae/audit.jsonl` as root. Before they act, they take the directory to root (`0:0`), remove every ACL entry on it, set it `0700` and check the result, and they refuse an entry that is not what the package created:

```
maknae: cannot hold /var/log/maknae as root:root 0700 with no ACL; it is left root-owned
maknae: /var/log/maknae/audit.jsonl is not a regular, single-link _maknae:_maknae file; /var/log/maknae is left root-owned
maknae: cannot set the append-only attribute on /var/log/maknae/audit.jsonl (filesystem: <type>); /var/log/maknae is left root-owned
```

(macOS prints `as root 0700` and `is not a regular, single-link file`.) The first message means the directory could not be taken to root `0700` with no ACL entry; on Linux, check that `setfacl` and `getfacl` are installed (the `acl` package) and that the file system accepts them. The second means the entry is a symbolic link, a directory or other non-regular file, a file with a second hard link, or a file owned by another account. A symbolic link or a second link is what a compromised daemon account would plant to make root act on another file, so treat it as a possible compromise until you know otherwise. The third means the file system cannot hold the attribute. In every case the directory stays root-owned, so `maknaed` cannot open the trail and the next start fails. On Debian the package stays half-configured. On the Red Hat family, rpm reports the scriptlet failure but keeps the install. On macOS, the installer fails. While the directory is root-held, `rpm -V maknae` reports `UG` on `/var/log/maknae`.

A refused upgrade does not stop the old daemon: it keeps running on the descriptor it already holds. Stop it before you touch the trail, so nothing writes to the file while its protection is lifted:

```bash
sudo systemctl stop maknaed                          # Linux
sudo launchctl bootout system/io.maknae.maknaed      # macOS
```

Inspect the entry without following it:

```bash
sudo ls -la /var/log/maknae
sudo stat /var/log/maknae/audit.jsonl                               # stat does not follow a symlink
sudo find / -xdev -samefile /var/log/maknae/audit.jsonl 2>/dev/null # every name of a multiply-linked file
```

To recover, first hold the directory completely, because a refused hold can leave an ACL entry or a write bit in place. On Linux:

```bash
sudo bash -eu <<'HOLD'
d=/var/log/maknae
[ -d "$d" ] && [ ! -h "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown root:root "$d"
setfacl -P -b "$d"
chmod 0700 "$d"
acl="$(getfacl -P -s -p "$d")"
[ "$(stat -c '%u %g %a' "$d")" = "0 0 700" ] && [ -z "$acl" ] || { echo "$d is not root:root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
HOLD
```

On macOS:

```bash
sudo bash -eu <<'HOLD'
d=/var/log/maknae
[ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown 0:0 "$d"
chmod -N "$d"
chmod 0700 "$d"
[ "$(stat -f '%u %g %Lp' "$d")" = "0 0 700" ] && [ "$(ls -led "$d" | wc -l)" -eq 1 ] || { echo "$d is not root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
HOLD
```

If the block refuses, do not go on: find out what keeps the directory from being held. Then:

1. Preserve what is there: `sudo cp -a /var/log/maknae /root/maknae-audit-evidence.$(date -u +%Y%m%dT%H%M%SZ)` (`cp -a` copies a link as a link).
2. Move the entry aside. `mv` moves a link itself, never its target: `sudo mv /var/log/maknae/audit.jsonl /root/`. If the entry is your own trail with the wrong owner (for example a copy restored as root), and `stat` shows a regular file with one link, re-own it instead: `sudo chattr -a` (macOS: `chflags nouappnd`), then `sudo chown -h _maknae:_maknae`, on that path (with the daemon stopped, as above).
3. For the attribute failure, put `/var/log/maknae` on a file system that supports `chattr +a` (ext4, xfs and btrfs do).
4. Re-run the package's configuration: `sudo dpkg --configure maknae`, `sudo dnf reinstall maknae`, or the macOS installer again. It creates the file when it is absent, sets the attribute, verifies it and hands the directory back. Then run [Grant the declared readers](#grant-the-declared-readers), which starts `maknaed` again. A package recreates only `audit.jsonl`; once an accepted baseline exists, a missing trail at any other path refuses to start until you [prepare it](#move-the-audit-trail).

### Remove a kept trail

Removing the package keeps the trail, except a Debian `purge`. On Linux the files keep `+a`, so `rm` is refused until it is cleared. Remove them with the daemon gone and the directory root-held. On Linux:

```bash
sudo bash -eu <<'REMOVE'
d=/var/log/maknae
[ -d "$d" ] && [ ! -h "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown root:root "$d"
setfacl -P -b "$d"
chmod 0700 "$d"
acl="$(getfacl -P -s -p "$d")"
[ "$(stat -c '%u %g %a' "$d")" = "0 0 700" ] && [ -z "$acl" ] || { echo "$d is not root:root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
find "$d" -xdev -mindepth 1 -maxdepth 1 -type f -links 1 -exec chattr -a {} +
rm -rf "$d"
REMOVE
```

On macOS:

```bash
sudo bash -eu <<'REMOVE'
d=/var/log/maknae
[ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
chown 0:0 "$d"
chmod -N "$d"
chmod 0700 "$d"
[ "$(stat -f '%u %g %Lp' "$d")" = "0 0 700" ] && [ "$(ls -led "$d" | wc -l)" -eq 1 ] || { echo "$d is not root 0700 with no ACL; it is left root-owned" >&2; exit 1; }
find "$d" -xdev -mindepth 1 -maxdepth 1 -type f -links 1 -exec chflags nouappnd {} +
rm -rf "$d"
REMOVE
```

## The kernel graph store refuses to start

`maknaed` keeps its enforcement state in an encrypted store, `kernel.graph`, in its state directory: `/var/lib/maknae` on Linux, `/usr/local/var/db/maknae/state` on macOS. Each start checks the store against the latest `graph.checkpoint` record in the audit trail, and refuses to start when the store cannot be trusted. The refusal goes to the journal (`journalctl -u maknaed`) on Linux or to `/usr/local/var/log/maknae/maknaed.err` on macOS, as a first line naming the cause and, for every graph refusal, a second line naming the next step:

```text
maknaed: refusing to start: kernel graph store: graph store revision 3 is older than the audited checkpoint 7: rolled back
maknaed: if this is expected, run `sudo maknae reseed` and restart; a readable current kernel.graph is kept for forensics
```

**Exit codes:** a boot record that cannot be appended to the audit trail within 5 seconds exits 1, graph records included; every other graph refusal exits 5.

`maknae status` prints the store's state once the daemon runs, as `kernel graph: revision <n> (<state>)`.

On an RPM host the package runs `restorecon -R` over `/var/lib/maknae`, which would relabel a foreign file hard-linked into the directory. It relies on `fs.protected_hardlinks=1`, the RHEL and Debian default; keep it set. `/var/log/maknae` has carried the same residual since before the graph store.

### The causes

In the table, `<dir>` is the state directory. Each first line starts `maknaed: refusing to start: `, and each second line starts `maknaed: `; both prefixes are left out.

| Cause | First line | Second line | Exit | What to do |
|---|---|---|---|---|
| Rolled back | `kernel graph store: graph store revision <n> is older than the audited checkpoint <m>: rolled back` | `` if this is expected, run `sudo maknae reseed` and restart; a readable current kernel.graph is kept for forensics `` | 5 | An older copy of the store, from a backup or snapshot, was put back. If you restored it yourself, reseed; otherwise investigate first. |
| Substituted | `kernel graph store: graph store at revision <n> differs from the audited checkpoint: substituted` | as for rolled back | 5 | The store is not the one the trail recorded at that revision. Investigate, then reseed. |
| Missing | `kernel graph store: graph store is missing but the audit trail holds checkpoint <n>` | as for rolled back | 5 | The store was deleted. Reseed. |
| Revision exhausted | `kernel graph store: graph store revision is exhausted; reseed cannot advance it` | `no automatic remedy; keep <dir> as it is and investigate` | 5 | The revision counter is at its maximum, which no real history reaches. Leave the directory as it is and investigate. |
| Does not decrypt | `kernel graph store: the graph store does not decrypt: tampered or truncated` | as for rolled back | 5 | The file is damaged. Reseed. The same second line follows the other envelope and decoding errors, such as `graph store is truncated` or `graph store does not decode: …`. |
| Key does not unwrap | `kernel graph store: the graph store key does not unwrap: wrong key or tampered header` | as for rolled back | 5 | The store was written under a different key, or its header was altered. If the key was replaced, reseed; otherwise investigate first. |
| Written by a newer version | `kernel graph store: the graph store was written by a newer maknaed: <detail>`, where `<detail>` is, for example, `unsupported graph store envelope version 2`, `unknown graph store cipher 2`, `unknown graph store key wrap 2`, `unsupported store format version 2` or `store schema version 2 differs from the binary's 1` | `this store was written by a newer maknaed; reinstall that version (do not reseed: that replaces a valid store)` | 5 | **Reinstall the newer version. Do not reseed:** the store is valid. |
| Store file refused | `kernel graph store: graph store file kernel.graph refused: <cause>` | `fix the ownership and mode of <dir>/kernel.graph (it must be _maknae, 0600, one link, ≤64 MiB), then restart; do not reseed — the store may be valid` | 5 | Fix the file and restart. A pending reseed does not replace a file that cannot be read: the start refuses, the marker stays, and the reseed completes at the first start after the file is fixed. |
| Rejected-copy name in use | `kernel graph store: the rejected-copy name <name> is in use and does not hold this store (<cause>); move it aside, then restart` | `move <dir>/<name> aside (the current store is intact), then restart; the authorized reseed will complete` | 5 | A reseed found its rejected-copy name held by something other than a copy of the current store. Nothing was written and the marker stays. Move that name out of the state directory and restart. See [Reseed](#reseed). |
| State directory refused | `kernel graph store: graph state directory refused: <cause>` | `check the ownership and mode of <dir>: it must be owned by the maknaed user, mode 0700` | 5 | Fix the directory: owner `_maknae`, mode `0700`. |
| Another maknaed running | `kernel graph store: another maknaed holds the kernel graph state directory` | `another maknaed is already running against <dir>; stop it before starting this one` | 5 | A second `maknaed` was started while one already holds the state directory. Stop the other instance, or leave it running and do not start this one. Do not reseed: the store is not at fault. |
| I/O failure while seeding | `kernel graph store: graph store I/O failed: <cause>` | as for the state directory | 5 | Writing the new store, its rejected copy or removing the marker failed. Check the directory and its file system. |
| Audit trail unreadable | `kernel graph store: graph store audit failed: <cause>` | `the audit trail anchors the graph store; check that the audit file is readable` | 5 | Check `/var/log/maknae/audit.jsonl`. |
| Audit trail scan timed out | `kernel graph store: rollback anchor scan did not complete within 30000ms` | `` the trail after its last graph.checkpoint did not scan within 30s; rotate it as the runbook's "Rotate, restore or recreate the trail" says, then restart `` | 5 | The trail written since the latest checkpoint is too long, or its file system too slow, to read back in 30 seconds. [Rotate the trail](#rotate-restore-or-recreate-the-trail) and restart; the start then reports [`rollback-anchor-unavailable`](#rollback-anchor-unavailable). |
| Audit append failure | `the boot graph record was not durably appended: <cause>`, or the same with `graph reseed` or `graph rejected-store` for `graph` | none | 1 | A boot record could not be written to the audit trail. Check the audit file and its file system. |
| No key | `` kernel graph key: no kernel graph key (<detail>): run `sudo maknae enroll` `` | `` run `sudo maknae enroll` to create the kernel graph key `` | 5 | Run `sudo maknae enroll` ([upgrading](upgrading.md#kernel-graph-store-488)), then restart. On Linux systemd refuses the unit first, with `status=243/CREDENTIALS`. |
| Forged vocabulary | `kernel graph store: graph store vocabulary refused: <cause>`, where `<cause>` is, for example, `compiled nodes differ from the digest they claim` or `the stored digest does not cover the stored compiled nodes` | as for rolled back | 5 | The store's role vocabulary does not match the digest it records, which an upgrade never produces. Investigate, then reseed. A store from an older binary is [migrated](#upgrades-migrate-the-store), not refused. |
| Accepted baseline inconsistent | `kernel graph store: <cause>`, where `<cause>` is `the accepted baseline's recorded digest does not match its sections`, `the accepted baseline's sections do not assemble: …` or `the accepted baseline records <system>:<level> but its sections declare <system>:<level>; it does not match its own record` | `no automatic remedy; keep <dir> as it is and investigate` | 5 | The stored baseline does not match its own record, which no write by `maknaed` produces. Investigate; a [reseed](#reseed) replaces it from the files. |
| Accepted baseline cannot start | `accepted baseline cannot start: <cause>` | none | 1, 3 or 4, as the failing check | The host changed under the accepted baseline. See [The accepted baseline cannot start](#the-accepted-baseline-cannot-start). |
| Audit trail missing | `the audit trail <path> is missing; prepare it as the runbook's "Move the audit trail" step does, then start` | none | 1 | Once an accepted baseline exists, `maknaed` never creates a trail. Restore the file, or [prepare](#move-the-audit-trail) it. |
| Merge state does not parse | `kernel graph store: the store's sync base does not parse: <cause>` | `no automatic remedy; keep <dir> as it is and investigate` | 5 | The store's merge state ([How bindings.yaml and live state merge](#how-bindingsyaml-and-live-state-merge)) does not parse, which no write by `maknaed` produces. Investigate; a [reseed](#reseed) replaces it from `bindings.yaml` and drops live edits not synced back. |
| Identity layer does not build | `kernel graph store: the kernel identity layer does not build: <cause>` | `the identity layer is built from bindings.yaml in the configuration directory (/etc/maknae/bindings.yaml by default); correct it, then restart; do not reseed` | 5 | Correct `bindings:` in `bindings.yaml` and restart. |
| Malformed key | `kernel graph key: the kernel graph key is malformed (<why>)` | `` replace the key as the runbook's "Replace a malformed key" says: remove it, run `sudo maknae enroll`, then `sudo maknae reseed` `` | 5 | [Replace the key](#replace-a-malformed-key). |
| Key unreadable | `kernel graph key: <cause>` | `` the kernel graph key could not be read; check the credential `sudo maknae enroll` created (enroll never replaces an existing key) `` | 5 | Check the credential's ownership and mode, or the keychain item. |

Three refusals about the bindings come from the store check but are not graph-store refusals. They happen only at the first start of this version, over a store that holds explicit bindings and no merge state yet; once that start has created the merge state, a missing or keyless `bindings.yaml` is recorded as lost instead ([How bindings.yaml and live state merge](#how-bindingsyaml-and-live-state-merge)). Each exits 3, has no second line, and is recorded as a denied boot `authz` record with the same reason; nothing is written to the store:

- `the store holds explicit bindings from authz.yaml; paste the bindings: block into /etc/maknae/bindings.yaml`: the store's bindings were seeded from `authz.yaml` by an earlier release, and `bindings.yaml` has no `bindings:` key. Move the block ([upgrading](upgrading.md#bindings-move-to-bindingsyaml-496)) and restart.
- `bindings.yaml is missing but the store holds explicit bindings; restore it, or run sudo maknae reseed to return to principal-as-admin`: put the file back and restart, or run `sudo maknae reseed` over a `bindings.yaml` with no `bindings:` key and restart ([Reseed](#reseed)).
- `bindings.yaml has no bindings: key but the store holds explicit bindings; restore the bindings: block, or run sudo maknae reseed to return to principal-as-admin`: put the block back and restart, or reseed as above.

### Upgrades migrate the store

The store records a digest of the role vocabulary it was written with. A start that finds a store whose digest is consistent with its own contents but differs from the binary's migrates the store in place. That happens on the first start after an upgrade that changes the vocabulary (including the first start over a store written before #489) and after a change of classification system (`core.handling.policy`), since the compiled roles carry that system's lowest level. After the start's usual `graph.checkpoint`, the trail shows:

- a `graph.migrate` record, reason `intent recorded (vocabulary <old digest, or none> -> <new digest>; unbound: [<uids>])`, at the next revision. `unbound` lists the uids of bindings to a role the new binary no longer has; those bindings are dropped;
- a `graph.checkpoint`, reason `migrated`, at that revision;
- if `bindings.yaml`'s bindings differ from the migrated store, a `graph.transition` (`root-file`) and a `graph.checkpoint` (`transitioned`) at the revision after.

No action is needed. `maknae status` reports the new revision.

### Reseed

A reseed replaces the store with a fresh one, seeded from `/etc/maknae/bindings.yaml`, and takes `maknae.yaml` and `config.d/` as the accepted baseline, setting aside the one the store held ([The accepted baseline cannot start](#the-accepted-baseline-cannot-start)). Every containment comes from `bindings.yaml` today, so the reseed restores it, except a carried-forward containment whose name no longer resolves: a reseed has no stored uid to carry, so list such an id as `- uid: <n>` before you reseed. A reseed is recorded by its own `graph.seed` records, not as releases, and a reseed over a formerly explicit store with a keyless `bindings.yaml` writes no principal-admin record. A reseed is also the way back to principal-as-admin: over a `bindings.yaml` with no `bindings:` key it seeds absent bindings, where deleting the file or the key alone changes nothing ([How bindings.yaml and live state merge](#how-bindingsyaml-and-live-state-merge)). **A reseed drops every live edit not yet synced back**, containment included, because it seeds base and live from `bindings.yaml` alone. If `maknae status` shows any `unsynced` entry, run `sudo maknae policy sync` first.

```bash
sudo maknae reseed
sudo systemctl restart maknaed                          # Linux
sudo launchctl kickstart -k system/io.maknae.maknaed    # macOS
```

`sudo maknae reseed` reads and decrypts nothing. It writes a root-owned authorization marker, `reseed.authorized`, into the state directory, prints `reseed authorized; restart maknaed to seed a fresh kernel graph …`, and exits. At its next start `maknaed` finds the marker and seeds the store:

- **A readable current store is kept** as `kernel.graph.rejected.<unix-seconds>.<16 hex digits>` in the state directory. The hex digits are the start of the store's ciphertext SHA-384. A rejected copy is never replaced. If that name already holds a byte-identical copy of the store, the copy counts as kept. If it holds anything else (other bytes, an empty file, a directory, or a file that cannot be read), the start refuses with `kernel graph store: the rejected-copy name <name> is in use and does not hold this store (<cause>); move it aside, then restart` and the hint `move <dir>/<name> aside (the current store is intact), then restart; the authorized reseed will complete`. The store and the marker stay, and nothing is written. Move that name out of the state directory and restart.
- **Rejected copies are never pruned.** Each can be up to 64 MiB. Remove old `kernel.graph.rejected.*` files by hand once you no longer need them.
- **A store that cannot be read** (wrong owner or mode, more than one link, too large) is never overwritten. The start refuses with `graph store file kernel.graph refused`, and the marker stays; fix the file and restart.
- **The trail records the reseed:** a `graph.seed` record, a `graph.baseline` record (the accepted baseline seeded or replaced from the files), a `graph.checkpoint` record and, when there was a store to keep, a `graph.rejected` record naming the kept copy. `maknae status` then reports `reseeded`, and `verified` from the next restart on.

Run `sudo maknae reseed` from an unconfined session, as for enroll. On an SELinux host where administrators are confined users (`sysadm_t`), the marker write into the state directory (`maknae_state_t`) may be denied.

**A marker that root did not write authorizes nothing.** The daemon starts or refuses as if no marker were there; when it starts, it writes `` maknaed: reseed marker ignored: <cause>; only a root-owned reseed.authorized in <directory> written by `sudo maknae reseed` authorizes a reseed ``, and the trail records a denied `graph.reseed`. `sudo maknae reseed` refuses while that file is there (`an unexpected file is at …; investigate before reseeding`). Find out who wrote it, remove it, and run the reseed again.

### Replace a malformed key

The store cannot be read without its key, so a new key needs a reseed. `sudo maknae enroll` never replaces an existing key, so remove it first.

1. Remove the key. Linux: `sudo rm /etc/maknae/private/maknaed-graph-key.cred`. macOS: `sudo security delete-generic-password -a secret-id -s io.maknae.maknaed.graph /Library/Keychains/System.keychain`.
2. Run `sudo maknae enroll` with your enrollment arguments. It creates a new key, and warns `a kernel graph store already exists and cannot be opened with the new key; run sudo maknae reseed`.
3. Run `sudo maknae reseed`, then restart `maknaed`, as above.

**The same holds whenever enroll creates a key while a store exists,** for example after the key was deleted by hand: enroll prints the same warning, the store no longer decrypts, and without a reseed the daemon refuses with `the graph store key does not unwrap: wrong key or tampered header`. Reseed.

### `rollback-anchor-unavailable`

When the audit trail holds no `graph.checkpoint` record, for example after you rotate or restore the audit file by hand, the daemon cannot tell whether the store was rolled back. It starts anyway and records `rollback-anchor-unavailable`, and `maknae status` reports it until the next restart. That start also writes a new checkpoint, so from the next restart on the store is checked against it and `maknae status` reports `verified`. A store rolled back before that start is not detected, and the new checkpoint anchors it: rotate the audit file only while you trust the state directory.
