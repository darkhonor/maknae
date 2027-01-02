# Maknae Configuration Reference

This is the reference for Maknae's configuration language: where the config lives,
the file/directory layout, the accepted YAML subset, and every section and key that
is defined today. It is **fail-closed** by design — when a control cannot be applied
or a value cannot be validated, Maknae refuses to load rather than run with a guessed
or weakened configuration.

> **Status.** The configuration backbone is built in cycles. This document covers what exists today: the **loading core**, the **document/registry model**, the **`core` section's classification ceiling**, the **`providers` section** that authorizes model providers (§6.1), each user's **`providers.yaml`** (§6.1.1) and the **egress bounds** (§6.1.3). Sections owned by subsystems not yet built (`authz`, `channels`, `dcs`) are marked **Forthcoming**, and `llm` and `provider` (singular) are **Withdrawn**. **Writing any of them refuses boot** — an unregistered section is `ConfigError::UnknownSection`, not a warning — so treat every Forthcoming row as "do not write this yet", never as "ignored until it lands". This reference is updated by every cycle that changes the configuration language.

---

## 1. Where the configuration lives

Maknae's configuration is a **directory** of YAML files, not a single file and not
environment variables (ADR-0005, decision 8: *"Configuration is YAML files, never ENV
values"*).

- In a deployment it is the **`authority-config` volume** (see
  `design/container-architecture.md` §4), mounted **read-only** into the kernel
  container. It is **Tier-0 signed-git**: changes arrive as **signed commits, never
  in-place writes**.
- The path is passed to the loader **explicitly** — there is **no environment-variable
  lookup and no magic discovery**. The kernel (the caller) hands the mounted directory
  to the loader. The concrete mount path is pinned when the kernel is wired; the
  intended convention is a read-only `/etc/maknae/`.

Because the location is caller-supplied, this reference describes the **contents and
rules** of the directory, independent of where a given deployment mounts it.

### 1.1 How Maknae reads it at boot

The trust-plane daemon (`maknaed`) resolves the config directory — a positional
argument, defaulting to **`/etc/maknae`** — loads it, selects the classification
system `core.handling.policy` names from the ones compiled into the build (§4.1; an
unknown name is `UnknownClassificationPolicy`), reads `core.handling.ceiling` through
that system into the runtime **ingest posture**, and **refuses to start (exit 1)** on
any config error. After the config is read the
daemon loads `authz.yaml`, `bindings.yaml` (§2.3), `sensitive.yaml` (§2.5), `tools.yaml` (§2.8) and `agents/` (§6.4), boots its kernel graph store
from `bindings.yaml`'s identity layer, builds its
authorization composition — the RBAC baseline, compiled from the store and
`authz.yaml` into a snapshot, and the classification ceiling, both non-removable
(ADR-0008 decision 1; §4.1) — records the composition, the selected system and the
ceiling level in the audit trail, mints its plane credential, binds the client socket
and **serves**: every request is decided through that composition until a shutdown
signal, and the process exits with the outcome the accept loop stopped on. A `SIGHUP`
re-reads those files together and recompiles the snapshot
(runbook, "Reload the policy"). A boot that fails any of those
steps exits non-zero, and a step after the credential mint retires the credential on
the way out.

What a start runs is the **accepted baseline** (§3.2), not the files as they stand.
`maknaed` reads `maknae.yaml` and `config.d/`, then the accepted baseline from its
kernel graph store, and runs the accepted baseline with the files' `vault`, `audit`
and `deployment` sections in place of its own. Any other difference between the files and
the accepted baseline is a pending change that waits for `maknae baseline-accept`;
a restart never applies it. The first start of this version, and the first start of
a fresh install, takes the files as the accepted baseline with no accept.

- A `core`-less `maknae.yaml` boots at the **Public baseline** (§4.1). An empty one
  refuses to start (exit 1), because the `deployment` section is required (§6.5).
- An **absent config directory or a missing `maknae.yaml`** **fails closed** (exit 1)
  when there is no accepted baseline yet — a fresh install with no `/etc/maknae` does
  not come up. Over an accepted baseline, the start keeps the accepted baseline and
  records the files as an invalid change (§3.2).
- **Migration note:** the ceiling is read **only** from `core.handling.ceiling`. A
  `handling` block placed under `lake` (as one might do migrating from an older
  external-lake model) is **ignored** — the instance boots at Public. Put the ceiling
  under `core`.

### 1.2 What the binaries read from the environment — and what they refuse to

**Read this as a snapshot, not a contract.** The tables below were **measured on
2026-09-19** against `main` at `35897fe` (#318); the `CREDENTIALS_DIRECTORY` and
`XDG_RUNTIME_DIR` rows were re-read against the code for #153 (2026-10-02). Nothing
scans the tree to keep them true: a new environment read added later will not appear here by itself, and **no gate
requires a pull request to re-verify them**. That is a deliberate trade — the
alternative is re-auditing every change — so treat this as a map of the terrain rather
than a guarantee about it. The two mechanisms that *are* enforced are named at the end.

ADR-0005 decision 8 stands and this does not qualify it: **configuration is YAML files,
never ENV values.** Nothing in either table configures Maknae. The first table is what
Maknae *removes* from its own environment; the second is the small set of variables that
are the mechanism by which a shipped feature works.

**Refused — removed in-process before any client exists, on all five binaries**
(`maknaed`, `maknae-egress`, `maknae-proxy`, `maknae-agentd` and `maknae`;
`maknae_vault::SCRUBBED_ENV`). `maknaed.service`, `maknae-egress.service` and
`maknae-agent@.service` carry the same list as `UnsetEnvironment=`, and
`maknae-proxy.service` unsets the proxy family and `HOSTALIASES`, `RES_OPTIONS` and
`LOCALDOMAIN`:

| family | names | what an inherited value would do |
|---|---|---|
| proxy | `HTTP_PROXY` `HTTPS_PROXY` `ALL_PROXY` `NO_PROXY` and the four lowercase spellings | reqwest honours these by default, which would move a connection somewhere the decision never covered. Exactly the same shape as the root-store row below: the client vaultrs builds **does** resolve them at construction, and the client that actually **sends** states `no_proxy()` and is not the one that read them. The scrub is the second line here, not the only one |
| Vault settings | `VAULT_ADDR` `VAULT_TOKEN` `VAULT_SKIP_VERIFY` `VAULT_CACERT` `VAULT_CAPATH` `VAULT_CLIENT_CERT` `VAULT_CLIENT_KEY` `VAULT_NAMESPACE` | `vaultrs` fills unset settings from these. `VAULT_TOKEN` is the one that was reachable: it became the client token and rode on an AppRole login |
| root store | `SSL_CERT_FILE` `SSL_CERT_DIR` | these **replace** the trust store the platform verifier builds, so setting either changes who Maknae will trust. On Linux each binary reads them when it constructs a Vault client; nothing is exposed on that leg, because the CA-pinned client replaces the constructed one before any request. Live and unmediated on the deputy's provider leg. The exact chain, and why the scrub still earns its place, is stated once in `maknae_vault::env`'s module documentation rather than repeated here |

**You do not configure any of these.** The Vault address comes from `vault.url` in
`egress-bounds.yaml` (the deputy), `vault.url` in the CLI's `maknae.yaml` (each user),
`vault.url` in each agent's `agent.yaml` (the agent), or `--vault-url` (`maknae enroll`,
which writes the first two) — each **required**, none defaulted, and `tls.internal.vault.url`
when Vault is the internal CA (§6.10). The tool runners and the launch helpers do not connect
to Vault, and every component's certificate comes from `maknaed`'s issue socket. `maknaed`
connects to Vault only when `tls.internal.ca` is `vault`. The proxy holds no Vault login; it carries a subject's own Vault
client to Vault as it carries any permitted site. Who authenticates to Vault, and how:

- **Each user authenticates with userpass through `maknae login`** (`bins/maknae/src/login.rs`), which prompts for the password without echo, logs in as the local account name on the `vault.auth.mount` mount (§6.1.2), and stores only the returned token (§2).
- **The Egress Daemon logs in only to mint.** When `/etc/maknae/egress/minting.yaml` configures a GitHub App (Linux only), it logs in with its own AppRole, `maknae-egress`, on that file's `vault.auth.mount`, to sign with Transit and only to sign (ADR-0028 decision 6, ADR-0038), with the RoleID in `/etc/maknae/egress/role-id` and the SecretID `maknae enroll` sealed, which the drop-in `maknae-egress.service.d/50-minting.conf` loads as the systemd credential `maknae-egress-secret-id`. It logs in when it first signs and again when its token is refused. For model calls it uses only `sys/wrapping/lookup` (unauthenticated, with the wrapping token in the request body) and `sys/wrapping/unwrap` (authenticated by that single-use wrapping token, which a user sealed to it) (`bins/maknae-egress/src/main.rs`, `opener.rs`, `minting.rs`; `crates/maknae-vault/src/wrap.rs`, `api_request.rs`).
- **An agent's daemon logs in with that agent's AppRole**, on the mount `agent.yaml` names.
- **`maknaed` logs in with its own AppRole only when Vault is the internal CA** (`tls.internal.ca: vault`), on `tls.internal.vault.auth.mount` with the RoleID `role_id` names and the SecretID `sudo maknae enroll` sealed, which enroll's drop-in for `maknaed.service`, `50-vault-ca.conf`, loads as the systemd credential `maknaed-secret-id` (macOS: the System-keychain item `/etc/maknae/private/maknaed-secret-id.keychain` names). It logs in at start and signs every component's certificate, its own included, at `<pki_mount>/sign/<pki_role>`.
- The operator's own token appears only during `maknae enroll` when it places or takes back the Egress Daemon's minting login, and during `maknae enroll agent` and `remove-agent`, supplied by `--token-file` or a no-echo prompt.

An exported `VAULT_ADDR` or `VAULT_TOKEN` is for **your** `vault` CLI, as `docs/runbook.md` uses it; it never reaches ours.

**Relied on — never scrubbed** (`maknae_vault::NEVER_SCRUB_ENV`). The scope is *every variable any workspace code `maknaed`, `maknae-egress`, `maknae-proxy` and `maknae` link reads, plus those their child processes need* — `LC_MESSAGES`/`LANG` are read in `maknae-msgs` and `HOSTNAME` in `maknae-kernel`, not in the binaries' own source, so the narrower phrasing would have let a future crate-level read look out of scope — `XDG_RUNTIME_DIR` is on the list for the second reason, not the first. Another binary, `maknae-spifc`, is a scaffold stub that reads nothing and is not covered here:


| variable | who reads it | why removing it would break something |
|---|---|---|
| `CREDENTIALS_DIRECTORY` | `maknaed`, `maknae-egress`, `maknae-proxy` | the directory systemd decrypts sealed credentials into: `maknaed`'s internal issuer key `maknae-internal-issuer-key` and graph key, the deputy's seal key `maknae-egress-seal-key`, identity key `maknae-egress-identity-key` and, when it mints, SecretID `maknae-egress-secret-id`, and the proxy's identity key `maknae-proxy-identity-key`. Without it, on macOS, `maknaed` opens the item `private/maknaed-issuer-key.keychain` names and the deputy the item `egress/maknae-egress-secret-id.keychain` names (its seal key), and the deputy and the proxy read their identity keys from their keychain items; off macOS a missing directory refuses the start |
| `LISTEN_FDS` `LISTEN_PID` `LISTEN_FDNAMES` | `maknae-egress`, `maknae-proxy` | socket activation — the listening fds themselves (the proxy's is its control socket, the one named `control`), read *after* the scrub runs. On macOS nothing passes them: the proxy binds its control socket itself |
| `MAKNAE_CONFIG_DIR` | `maknae` | relocates the CLI's config directory; documented operator workflow |
| `XDG_RUNTIME_DIR` | `maknae login`'s token store; `maknae enroll`'s helper | `systemd-creds --user` locates the user runtime directory through it. `maknae login`'s token store runs it from a `maknae` process that has run the scrub; for enroll's helper, the parent *constructs* the variable for the child (`sudo -u <operator> env XDG_RUNTIME_DIR=/run/user/<uid>`) rather than passing its own through |
| `HOME` | `maknae` | the config-directory fallback. Note it degrades to `.` when unset |
| `SUDO_UID` `SUDO_USER` | `maknae enroll` | the operator identity enroll provisions **for**, cross-checked against `passwd` and refused on mismatch. Without them every enroll fails preflight |
| `LC_MESSAGES` `LANG` | `maknae`, `maknaed` | message locale (en-US / ko-KR) |
| `PATH` | the helpers `maknae` and `maknae enroll` spawn | selects no program Maknae runs: each one is named by absolute path (`maknae_io::program`). It is kept because the helpers inherit it |
| `HOSTNAME` | `maknaed` | the AU-3c host label, which is correlation only and falls back to `maknaed`. Listed so inheriting it is a decision rather than an oversight |
| `KUBERNETES_SERVICE_HOST` `container` | `maknaed` | corroborating container markers for the boot check of `deployment.mode` (§6.5). They can let `container` start; they never refuse `linux-host` |

**The two things that are enforced,** as opposed to documented here:

- the two lists are held **disjoint** by a test, so a name cannot be added to the scrub
  list if a binary depends on it; and
- both shipped systemd units are held **equal** to the scrub list by a test, so adding a
  name in one place and forgetting the other is a red build.

**macOS carries a real delta.** `UnsetEnvironment=` is a systemd directive with no
launchd equivalent, and launchd offers no way to *remove* inherited variables at all. On
macOS the in-process scrub is therefore the **whole** control; `io.maknae.maknaed.plist`
records that in place.

---

## 2. Directory layout

The host side, `<config-dir>` (`/etc/maknae` when packaged):

```
<config-dir>/
├── maknae.yaml           # the base file (required)
├── authz.yaml            # the authorization policy — a SEPARATE document, not a section
├── bindings.yaml         # who holds which role, and who is contained — a SEPARATE document (§2.3)
├── sensitive.yaml        # paths no file verb may reach, whatever is granted — a SEPARATE document (§2.5)
├── tools.yaml            # the tool catalog, the ceiling every tool call is held to — a SEPARATE document (§2.8)
├── grammars/             # 0750 root:_maknae, created by the package: the enabled grammars, each a link to the vendor file or a local file (§2.8)
├── tools.d/              # 0750 root:_maknae, created by the package: tool drop-ins, read after tools.yaml (§2.8)
├── banner.yaml           # the operator's banner for the agent session — a SEPARATE document (§2.7)
├── proxy.yaml            # maknae-proxy's own bounds and listen addresses — a SEPARATE document read by the proxy alone (§2.10); 0640 root:_maknae-proxy
├── egress-bounds.yaml    # required WHEN any provider is authorized, read when a GitHub forge is configured (§6.1.3); written by `maknae enroll`, 0644 root:root
├── tls/                  # 0750 root:_maknae, written by `maknae first-start`
│   ├── maknae-root-ca.crt maknae-internal-issuer.crt maknae-client-ca.crt   # the host's CA certificates, 0640 root:_maknae
│   ├── maknae-int-ca.crt # the internal side's issuing CA, which the components anchor on, 0640 root:_maknae, written by `maknae first-start`
│   └── vault-ca.crt      # the Vault TLS anchor, written by `maknae enroll`
├── identity/             # 0755 root:root, written by `maknae first-start` and `maknae enroll agent`
│   └── <name>.pub        # each component's registered identity public key, 0644 root:root
├── egress/               # 0750 root:_maknae-egress, created by the package; files written by `maknae enroll`
│   ├── vault-ca.crt      # 0640 root:_maknae-egress — the deputy's Vault TLS anchor
│   ├── maknae-int-ca.crt # 0640 root:_maknae-egress — the internal side's issuing CA, written by `maknae first-start`
│   ├── minting.yaml      # operator-written, never regenerated; 0640 root:_maknae-egress; needed for minting and for any GitHub forge (§6.1.4)
│   ├── role-id           # Linux, only while minting: the deputy's AppRole role id, 0640 root:_maknae-egress
│   ├── agents/           # Linux: 0750 root:_maknae-egress, created by `maknae enroll agent`
│   │   └── <id>.seal.pub # an Agent Daemon's public seal key, 0640 root:_maknae-egress
│   └── maknae-egress-secret-id.keychain   # macOS only: points at the first of the two System-keychain items holding the deputy's seal key
├── proxy/                # 0750 root:_maknae-proxy, created by `maknae first-start`
│   ├── plane.yaml        # the trust domain, written by `maknae enroll`, 0640 root:_maknae-proxy
│   └── maknae-int-ca.crt # the internal side's issuing CA, written by `maknae first-start`, 0640 root:_maknae-proxy
├── private/              # 0750 root:_maknae
│   ├── maknae-root-ca-key.cred maknae-internal-issuer-key.cred maknae-client-issuer-key.cred   # Linux: the CA keys, sealed by systemd-creds, 0400 root:root
│   ├── <component>-identity-key.cred      # Linux: each fixed component's identity key (the two tool runners, the deputy, the proxy), 0400 root:root
│   ├── agent-<id>-identity-key.cred helper-<id>-identity-key.cred   # Linux: an agent's identity key and its helper's, 0400 root:root
│   ├── maknaed-issuer-key.keychain        # macOS only: points at the System-keychain item holding the internal issuer key, 0640 root:_maknae
│   ├── posture.yaml                       # where the internal issuer key, or with Vault as the internal CA maknaed's SecretID, is kept, 0640 root:_maknae
│   ├── maknae-egress-seal-key.cred        # Linux only: the deputy's seal key, sealed by systemd-creds, 0400 root:root
│   ├── maknae-egress-secret-id.cred       # Linux, only while minting: the deputy's AppRole SecretID, 0400 root:root
│   ├── maknae-egress-enroll-state.yaml    # Linux: the minting SecretIDs enroll has issued and not yet destroyed, 0600 root:root
│   ├── maknaed-secret-id.cred             # Linux, only while tls.internal.ca is vault: maknaed's AppRole SecretID, sealed by systemd-creds, 0400 root:root
│   ├── maknaed-secret-id.keychain         # macOS, only while tls.internal.ca is vault: points at the System-keychain item holding maknaed's SecretID, 0640 root:_maknae
│   ├── maknaed-enroll-state.yaml          # maknaed's SecretIDs enroll has issued and not yet destroyed, and the Vault that holds them, 0600 root:root
│   └── agent-<id>-seal-key.cred           # Linux: an Agent Daemon's private seal key, 0400 root:root
└── config.d/             # optional overlay directory of SECTION files
    ├── 10-provider.yaml  # the `providers` section (§6.1, worked example in §9.3)
    └── …
```

The tree shows the files this reference covers; `private/` also holds `maknaed`'s graph key, and [the runbook's Chapter 1](runbook.md#chapter-1--the-hosts-certificate-authority-maknae-first-start) lists first start's files.

The launch helper's site settings are not in `<config-dir>`. The `maknae-launch` package installs them in `/etc/maknae-launch/` (`root:root 0755`), which every account that launches can read: `launch.yaml` (`root:root 0644`, §2.11) and `keys/` (`root:root 0755`), the public image keys `launch.yaml` names.

The TLS settings every program reads are not in `<config-dir>` either, because an ordinary user cannot open `/etc/maknae`. The base packages install `/etc/maknae-external/external.yaml` (`root:root 0644` in a `root:root 0755` directory, §2.12), which every account can read, and `maknae first-start` writes it from the `tls` section.

The macOS pointer is named `maknae-egress-secret-id.keychain` although it now names the seal key, not a SecretID; the name is a named residual (`KeychainPlane::Egress.pointer_file()`).

On macOS the deputy's seal key is two System-keychain items under the service `io.maknae.maknae-egress`, because its 6336 hex characters do not fit one line of `security -i`: the first 3168 characters under the account `secret-id`, the rest under `secret-id-2`. The key is present only when both items are, and the deputy refuses to start with one alone. `maknae first-start` and `maknae enroll --rotate-seal-key` write both, and delete both when the second cannot be written. First start refuses to add the key while one item is there alone, and names `sudo maknae enroll --rotate-seal-key`, which deletes both before it writes either. Uninstall deletes both.

The host-wide **`seal.pub`** — the Egress Daemon's public key, which each user's client seals to — is written by `maknae first-start`, beside the public copies of the host's three CA certificates, root-owned, file `0644` in a `0755` directory, at one of three paths (`crates/maknae-vault/src/seal_pub_store.rs`):

| Host | Path |
|---|---|
| Red Hat family | `/etc/pki/maknae/seal.pub` |
| Debian family | `/etc/ssl/maknae/seal.pub` |
| macOS | `/Library/Application Support/Maknae/pki/seal.pub` |

The user side, `~/.maknae` (or `$MAKNAE_CONFIG_DIR`):

```
~/.maknae/
├── maknae.yaml                 # written by `maknae enroll`, which keeps your other keys: core.deployment_id, the user `vault` block (§6.1.2), and transport.socket_path when the transport section maknaed reads (config.d's, else maknae.yaml's) has one
├── tls/vault-ca.crt            # written by `maknae enroll`: the Vault TLS anchor `maknae login` and the CLI trust
├── providers.yaml              # written by the user: the providers they use (§6.1.1)
├── sensitive.yaml              # optional, written by the user: paths of their own to protect (§2.5)
├── forges.yaml                 # optional, written by the user: git servers of their own to bind (§6.6.1)
├── ui.yaml                     # optional, written by the user: the colours of their sessions (§2.13)
├── maknae-vault-token.cred     # Linux, systemd 256 or later: the `maknae login` token, a `systemd-creds --user` file
└── maknae-vault-token          # Linux, older systemd: the same token in a 0600 file
```

On macOS `maknae login` keeps the token in the default keychain instead (service `maknae-cli`, account `maknae-vault-token`), and neither token file exists (`crates/maknae-vault/src/token_record.rs`, `keychain_policy.rs`).

**Sections versus standalone documents.** `maknae.yaml` and `config.d/*.yaml` contribute **registered sections** and are merged section-by-section by this loader. `authz.yaml`, `bindings.yaml`, `sensitive.yaml`, `tools.yaml`, `banner.yaml` and `egress-bounds.yaml` are **standalone documents with their own readers**: each is opened by path (`<config-dir>/authz.yaml`, `<config-dir>/bindings.yaml`, `<config-dir>/sensitive.yaml`, `<config-dir>/tools.yaml`, `<config-dir>/banner.yaml`, `<config-dir>/egress-bounds.yaml`), never merged, never shadowed, and putting any of them inside `config.d/` does not work. `providers.yaml`, the personal `sensitive.yaml`, the personal `forges.yaml` and `ui.yaml` are likewise standalone documents, read by the CLI from its own directory.

- **`maknae.yaml`** — the **base** file. Required: it is the deployment's anchor, the
  one file that must exist even if empty. A missing base is an error. An empty base is
  valid (you may put everything in `config.d/`).
- **`config.d/`** — an **optional** overlay directory of additional section files.
  Absent `config.d/` is fine (base only).

### 2.1 `config.d/` rules

- **Non-recursive.** Only the *immediate* entries of `config.d/` are read.
- **Extensions `*.yaml` and `*.yml`** (case-insensitive) are loaded. Any other regular
  file (e.g. `README.md`) is **ignored**.
- **Dotfiles are skipped** (a name beginning with `.`). Editor lock/temp files such as
  `.#10-provider.yaml` or `.10-provider.yaml.swp` do not trip an error.
- A `config.d/` entry that is a **subdirectory or a symlink** is an **error**, not
  ignored. `config.d/` itself must be a real directory, not a symlink.
- Files are read in **lexical order** by filename.

### 2.2 File and directory permissions (Unix)

The configuration can carry policy, so it must not be world-accessible. On Unix, every
path involved is checked: **no world/other permission bits at all** (`mode & 0o007 == 0`
— no world read, write, *or* execute).

**`maknaed` holds every source to more.** `maknae.yaml`, every `config.d/` member (a shadowed one included), and `<config-dir>` and `config.d/` themselves must be **root-owned** and **not writable by group or other** (`mode & 0o022 == 0`, on top of the no-world-bits rule), so **`660` and `770` are refused** — `loader.rs`'s `ROOT_ARTIFACT`. Valid examples: `640`, `600`, `440` for a file, `750`, `700` for a directory. The refusal is `SourceNotRootOwned`, naming the path that failed: `<path> must be owned by root and not group- or world-writable, as must every maknae.yaml and config.d source and the directories that hold them`. See §9.3 for the worked example and the full table.

| Path | Recommended modes | Rejected |
|---|---|---|
| `maknae.yaml`, `config.d/*.yaml` | `640`, `600`, root-owned | not owned by root, or group- or other-writable (e.g. `660`), or any world/other bit (e.g. `644`) |
| `~/.maknae/providers.yaml`, `~/.maknae/sensitive.yaml`, `~/.maknae/forges.yaml`, `~/.maknae/ui.yaml` | `600`, `640`, the user's own | anything with a world/other bit — **`egress-bounds.yaml` is a root artifact that is `0644` by design (§6.1.3)** |
| `<config-dir>` | `750`, owned by root (`root:_maknae 0750` as packaged) | not owned by root, or group- or other-writable (e.g. `770`, `775`) |
| `config.d/` | `750`, `700`, owned by root | not owned by root, or group- or other-writable (e.g. `770`, `775`) |

Additional file rules:

- **Symlinks inside the config tree are refused** — the base file `maknae.yaml`, the
  `config.d/` directory, and every loaded `config.d/` entry must be real, not symlinks.
  The **top-level `<config-dir>` itself may be a symlink**: it is canonicalized first,
  then its (real) target is permission-checked. Symlink rejection applies to the
  *contents* (the injection surface), not to the operator-chosen root path.
- A config file that is **not a regular file** (FIFO, socket, device, directory) is
  refused *before* it is opened.
- The group may **read** the config tree; it may not write it, and *world* access is
  refused. **Not covered by this rule at all:** `egress-bounds.yaml`
  is read through the root-artifact requirement (root-owned, not group- or other-
  writable — no world-read rule), is read by two accounts, and is `0644` by design —
  see §6.1.3 before "fixing" its mode.
- **Non-Unix platforms** refuse to load (the permission model is unavailable there;
  Maknae fails closed rather than run unchecked).

> **Honest limits.** POSIX ACLs are invisible to the mode bits, and the integrity of
> the *ancestor* directories (e.g. `/etc`) is an assumed-trusted precondition. Keep the
> config tree free of world ACLs and on a trusted path.

### 2.3 `bindings.yaml`

`<config-dir>/bindings.yaml` says who holds which role on this host and who is contained (#496). `authz.yaml` holds the grants, the denies and the roles, and refuses a `bindings:` key with ``authz.yaml no longer carries `bindings:`; move the block unchanged to bindings.yaml in the same directory`` (exit 3 at start, a refused reload; see [upgrading](upgrading.md#bindings-move-to-bindingsyaml-496)). The package installs `bindings.yaml` `root:_maknae 0640`, holding `schema_version: 1` and commented examples only.

```yaml
schema_version: 1
bindings:
  admin: ["alice"]
  user: ["bob"]
  guest: []
  adversary:
    - "mallory"     # an account on this host
    - uid: 4242     # an id, contained even before an account has it
```

- **Keys.** The top level holds `schema_version`, which must be `1`, and `bindings`, and nothing else. `bindings:` maps the roles `admin`, `user`, `guest` and `adversary` to lists. An entry is a username; quote it, because an unquoted number is refused. Under `adversary` only, an entry may also be `uid: <n>`, with `n` from 0 to 4294967294, which contains that id whether or not an account has it.
- **Absent versus empty.** `sudo maknae enroll` writes this file with a `bindings:` key listing the enrolling user under `admin` (a re-enroll adds the user if absent and removes nothing). With no `bindings:` key, as in the file the package ships and on a host not yet re-enrolled, bindings are absent: the enrolled principal holds `admin` and nobody else holds a role, and `maknae contain` is refused with `no-explicit-bindings`. A missing `bindings.yaml` means the same, unless the store holds explicit bindings (below). Once a `bindings:` key exists, only the entries it lists hold a role, so list yourself under `admin`. `bindings: {}` binds nobody, the enrolled principal included.
- **Ownership and mode.** As for `authz.yaml`: a regular file, not a symlink, owned by root, with `mode & 0o027 == 0` (no world access and no group write; `0640` as shipped). `<config-dir>` itself must be owned by root and not group- or other-writable (the packages create `/etc/maknae` `root:_maknae 0750`), or both policy files are refused, naming the directory: `the directory <config-dir> holding authz.yaml must be owned by root (uid 0) and not group- or other-writable` (`holding bindings.yaml` for the other file). Only a missing file inside such a directory reads as absent; a missing directory, a symlink, the wrong owner or mode, an empty file and a read error each refuse.
- **Deleting is not resetting.** Once the store holds bindings from a `bindings:` key, a `bindings.yaml` that is missing or has no `bindings:` key changes nothing at a start or a reload: every binding and containment stands, the loss is recorded as `graph.sync` `lost: …`, `maknae status` shows `bindings.yaml lost`, and `sudo maknae policy sync` restores the file. Returning to principal-as-admin takes `sudo maknae reseed` over a `bindings.yaml` with no `bindings:` key. The one exception is the first start of this version over a store that has no merge state yet, which refuses (exit 3) instead ([runbook](runbook.md#the-kernel-graph-store-refuses-to-start)). No package upgrade recreates a deleted `bindings.yaml`: dpkg does not reinstall a conffile you removed, and the RPM and macOS packages install the shipped file only when no kernel graph store exists.
- **Merged with live state.** `maknaed` does not take the file as it stands: at each start and reload it merges the file entry by entry with the bindings it enforces, which may hold live edits not yet in the file, and an entry changed differently on both sides fails closed ([runbook](runbook.md#how-bindingsyaml-and-live-state-merge)).
- **Live containment.** `maknae contain` and `maknae release` ([runbook](runbook.md#contain-a-subject-over-the-wire)) change the enforced bindings without touching this file. A live containment appears here as `- uid: <n>` under `adversary` after `sudo maknae policy sync`, and never with its reason. A release removes every `adversary` entry that claims the uid, including a name listed here; its removal reaches this file only through a sync run at a terminal.
- **Grants.** `authz.yaml`'s `roles.admin.allow` holds the administrative terms. The shipped file grants `admin.status`, `admin.subject.list`, `admin.baseline.show`, `admin.baseline.accept`, `admin.release`, `admin.notice.list`, `admin.notice.acknowledge`, `admin.cert.revoke` and the five conversation terms (§2.4). `admin.contain` is grantable but not granted, so add it deliberately. `admin.contain`, `admin.release`, the two `admin.notice` terms and `admin.cert.revoke` are grantable to `admin` only: a grant of any of them to `user`, `guest` or `adversary` refuses at load. The `admin.notice` terms read and acknowledge stop notices and containment incidents ([runbook](runbook.md#stop-notices-and-containment-incidents)).
- **A synced file.** `sudo maknae policy sync` writes this file from the bindings `maknaed` enforces, in the grammar above, `root:_maknae 0640`. The installed file starts with one comment line, `# installed by sudo maknae policy sync from maknaed's mirror at revision <n>`, lists each role's entries one per line, quoted, with `- uid: <n>` for an id, and keeps no other comment ([runbook](runbook.md#sync-live-identity-changes-back-to-bindingsyaml)).

**What refuses the whole file.** A defect in the file itself refuses the whole load: the start refuses with exit 3, and a reload is refused with the running policy left as it was. The defects are: YAML that does not parse or has the wrong shape, a missing or unknown `schema_version`, an unknown top-level key, an unknown role key (`bindings names unknown role '<key>'`), the same entry twice in one list (`identity '<name>' listed twice in one role`), a `uid:` entry outside `adversary`, an unquoted number in a list, a name that is empty or contains `:`, `,` or a control character, and the ownership and mode failures above. An account lookup that fails, as distinct from one that finds no such user, also refuses the whole load: `looking up '<name>' failed (errno <n>); nothing was changed`. On macOS this includes an account whose passwd record is larger than 4 KiB, which refuses every load while it is named in the file (#501).

**What is decided per subject.** The outcome of resolving a name affects only that subject, and the rest of the policy loads:

| The file says | Result |
|---|---|
| A name under `admin`, `user` or `guest` with no account on this host | That name holds no role. |
| A name under `adversary` with no account on this host | The name contains nothing. A `- uid: <n>` entry contains an id whether or not it has an account. |
| One uid under `adversary` and under another role, by the same name, by two names, or by a `uid:` entry | The uid is contained. Containment wins. |
| One uid under two of `admin`, `user` and `guest`, by the same name or by two names | That uid holds no role. |
| A name under `adversary` that the store holds as contained and that no longer resolves | The uid it last resolved to stays contained (carried forward) until you remove the name from `adversary:`. The store keeps every name under `adversary` with its own last uid, so this holds for each of two names for one account, whether or not the other still resolves. If that uid now belongs to another name in the file, it stays contained, and the record says which binding it overrides. A containment ends only when no name still under `adversary` claims its uid. |

Each of these is a `graph.identity` audit record and a journal line, such as `maknaed: identity: 'bob' under user has no account on this host; it holds no role`. A start records every problem; a reload records only the problems the previous load did not have. `maknae status` prints the counts by kind, and `maknae subject-list` lists each subject with its uid, a label and its state ([runbook](runbook.md#bind-a-user-contain-a-subject)). Two names with one uid under the same role are one subject. A subject that holds no role is decided like any uid the file does not list: the RBAC baseline has no rule for it, which denies in the default build (an ABAC operand may still permit on its own predicate, ADR-0008). A contained subject is denied by a mandatory decision that nothing overrides.

**When the user directory is unavailable.** When sssd or LDAP is down, the C library usually reports a directory account as "no such user", which Maknae cannot tell from a deleted account. On macOS a failed lookup cannot be told from a missing account at all. So, during an outage:

- a name already contained stays contained (carried forward, as above, until you remove it from `adversary:`);
- a name that never resolved is not contained;
- a role binding to a directory name holds no role until the directory returns and you reload.

To contain an id independently of the directory, list it as `- uid: <n>`. On Linux `maknaed.service` is ordered after `nss-user-lookup.target`, so it starts after the local lookup services that pull the target in (such as sssd) have started; it does not wait for the directory server to be reachable, and on a host with no such service the ordering does nothing. launchd has no such ordering. So on both platforms carry-forward and `uid:` entries are the controls for an outage, and after an outage at boot or at a reload, reload once the directory is back.

**When an edit applies.** At the next reload or restart (runbook, "Reload the policy"), merged with the live state as above. A reload reads `authz.yaml` and `bindings.yaml` together as one policy: if either is refused, neither edit applies and the running policy stands.

### 2.4 Conversations (#170)

The kernel records each conversation a loop opens: an owner, the working directory it was opened in, a hash chain over the request turns, the digest of the reply last bound to it, and counts of turns and bytes. It never stores turn content. Records live in the `conversations/` directory beside the kernel graph store, sealed under the same key (`/var/lib/maknae/conversations` on Linux, `/usr/local/var/db/maknae/state/conversations` on macOS).

**The five terms.** `authz.yaml` grants a role these by name, never as `session.*`:

| Term | Effect |
|---|---|
| `session.new` | open a conversation |
| `session.prompt` | send turns on an active conversation the subject owns |
| `session.list` | list the subject's own conversations |
| `session.close` | close an active conversation the subject owns |
| `session.delete` | delete an active conversation the subject owns. For an id the kernel does not hold, the kernel names the caller as its owner, so the grant alone permits it; the outcome reads `conversation deleted; the kernel held no record` |

The shipped file grants all five to `admin` and to `user`. It has no `destinations:` key, so a prompt is refused at the destination check until you add one ([first provider](first-provider.md#4-allow-the-prompt)).

**The working directory is recorded, not decided.** `session.new` is decided by the grant alone; only once the grant permits does the kernel check the client's descriptor. It records the directory the descriptor resolves to, as the kernel reports it, and neither decides it as a read nor confines the conversation to it. A symlinked directory is recorded as its target. What bounds each `fs.*` request is the OS's own permissions, the `permissions:` entries of `authz.yaml`, the classification ceiling, and `sensitive.yaml` (the host list and the conversation's personal list); `fs.*` is not confined to the home (ADR-0034).

**The pairing rule.** In `authz.yaml`, a role or a `subjects:` entry whose effective grant (allow minus deny, after family expansion) holds `session.prompt` without `session.new` refuses the whole file at load. An agent's `policy.yaml` is exempt.

**Bounds.**

- A conversation idle for 24 hours is closed, audited with reason `idle`, at its owner's next `session.new` or `session.list`; closing frees its slot. No other request closes it.
- An owner may hold at most 32 active conversations (`OWNER_MAX_ACTIVE`). A `session.new` past that is refused after the grant is permitted.
- A conversation holds at most 256 MiB, counting its request turns and the replies bound to it.
- A `session.list` page holds at most 12 conversations.

**Known limits.**

- A retry after a delivered reply is sent to the provider again, which answers anew.
- Idle expiry reads the wall clock, so a clock change moves it.
- A loop ended by SIGHUP, SIGQUIT or a panic leaves its conversation open until the idle sweep closes it.
- A store write or removal the host does not confirm reached the disk is answered `Unauthorized` and audited `outcome unknown`: the record may hold the change, or lose it after a crash, so an open conversation can hold a slot until the idle sweep closes it.
- A corrupt record is never counted, listed, closed or deleted, and stays so.
- An unreadable record is audited again on each scan that meets it, and a failed idle-sweep scan records nothing.
- Each scan reads the whole store, so its cost grows with every owner's conversations (#616).
- `session.delete` of an id the kernel does not hold is permitted, so it tells the caller whether an id is held; ids are 128 random bits.
- A prompt's chain advance is written before its egress intent, so after a crash the record can cover a request whose only audit record is a deny, or none; the loop's retry is admitted.
- When marking a conversation full fails, or the reply binding never starts within its bound, its owner can be billed again for a reply the kernel then refuses; each attempt is audited.

**Single host.** The store admits one `maknaed` per state directory: the directory is locked exclusively while the daemon runs. Sharing it between hosts is not supported (#616).

**From the CLI.** `maknae session list [--cwd <dir>]` lists the caller's conversations, optionally those opened in one directory. `maknae session close <id>` closes one by its 32-character id. The loop opens a conversation at start and closes it on exit and on Ctrl-C.

### 2.5 `sensitive.yaml` (#617)

`sensitive.yaml` lists paths that no file verb may reach (`fs.read`, `fs.write`, `fs.delete`, `fs.mkdir`, `fs.stat`, `fs.list`). An entry refuses every one of them on that path, for every role, `admin` included, whatever `authz.yaml` grants. It is a mandatory operand of the authorization composition, beside the `authz.yaml` baseline and the classification ceiling (ADR-0034), so no grant can waive it. It never grants anything.

There are two lists, and a request is refused when either one matches.

| | Host list | Personal list |
|---|---|---|
| Path | `/etc/maknae/sensitive.yaml` | `~/.maknae/sensitive.yaml` (`$MAKNAE_CONFIG_DIR/sensitive.yaml` when that is set) |
| Read by | `maknaed`, at start and at each reload | the CLI, when it opens a conversation |
| Ownership and mode | as `authz.yaml`: a regular file owned by root, `mode & 0o027 == 0` (`0640` as shipped, `root:_maknae`), in a root-owned directory no group or other can write | as `providers.yaml`: the user's own, no world bits (`0600` or `0640`) |
| Absent | `maknaed` refuses to start | no personal entries |
| Malformed | `maknaed` refuses to start (exit 3); a reload is refused and the enforced list stands | the CLI refuses to open the conversation, naming the file and the cause |
| Applies to | every file request: the loop's, an agent's, and your own `maknae read`, `write`, `delete` and `mkdir` | only requests that cite a conversation you own (below) |
| Shipped | yes, by every package, with the defaults below | no |

The packages install the host file `root:_maknae 0640`. An upgrade keeps an edited file: it is a deb conffile and an rpm `%config(noreplace)` file, and the macOS package installs it only when it is absent.

```yaml
schema_version: 1
sensitive:
  - "~/.ssh/**"
  - "/etc/shadow*"
  - "/opt/vendor/license.key"
```

**Grammar.**

- The document holds `schema_version`, which must be `1`, and `sensitive`, and nothing else. An unknown key refuses: `sensitive.yaml: unknown key '<key>' in 'sensitive.yaml'`.
- `sensitive:` is required. A file with no `sensitive:` key refuses (`` `sensitive` is required (write `sensitive: []` for none) ``), so an empty list is written `sensitive: []`.
- Each entry is a quoted string (``every `sensitive` entry must be a quoted string``) in the path language of `authz.yaml`'s `permissions:`, without the `Read(...)`/`Write(...)` wrapper: an absolute path or one that starts with `~/`. `*` matches within one path component, `**` matches any number of components, and `X/**` also matches `X` itself. `*` and `**` match names that start with a dot.
- `~` is the requesting user's home, the same home `~` means in a grant. Another account's files are bounded by the OS's permissions, exactly as they are outside Maknae. To cover every account's files, list them by absolute pattern in `/etc/maknae/sensitive.yaml`, for example `/home/*/.ssh/**` on Linux or `/Users/*/.ssh/**` on macOS. `~name` is refused, as are a relative path and a `.` or `..` component: ``entry '<entry>' must be an absolute path or start with `~/`, without `.` or `..` components (`~name` is refused)``.
- **Never write `/**`, and on macOS never write `/System/Volumes/Data/**`.** Matching strips a leading `/System/Volumes/Data` on macOS (below), so that entry becomes `/**`, and either one refuses every file request on the host.

**How a path matches.** An entry is matched against the path the kernel reports for the object the request opened, so a symlink is decided as its target and a file with a second hard link is refused before any match (ADR-0034 decision 2).

- **Linux:** byte for byte, case-sensitively.
- **macOS:** case-insensitively and normalization-insensitively (the entry, the path and the home are each compared decomposed under full Unicode case folding, so a composed `é` and a decomposed `é` match, `Re*` matches `résumé` in any spelling, and so do `ß` and `ss`, `ſ` and `s`, or the Kelvin sign and `k`). A leading `/System/Volumes/Data` is removed, and a leading `/private/etc`, `/private/tmp` or `/private/var` is read as `/etc`, `/tmp` or `/var`, on the path; an entry is read as well for what it matches beneath those prefixes, so `/private/*/shadow` covers `/etc/shadow`. The entry as written is also matched byte for byte, so nothing that matches on Linux stops matching on macOS. Write each entry once, in either spelling.
- **A directory delete** (`fs.delete`, recursive or not) is refused when any entry could match the path or anything beneath it, whether or not the directory is empty, so a protected file cannot be removed by removing its parent and the answer does not say whether a protected child exists.
- An entry for a path the host does not have is harmless.
- **`authz.yaml` and `policy.yaml` denies match the same way.** A `Read(...)` or `Write(...)` deny, in the site `permissions:`, a `subjects:` entry or an agent's `policy.yaml`, matches as above on every file verb, the workspace mount and its mask set included. An allow matches only as written, because on a case-sensitive volume two spellings are two files: on macOS write an allow in the spelling the kernel reports (`/private/tmp/...`, not `/tmp/...`; the case the folder has on disk). Never write a pattern at or above `/System/Volumes/Data` (`/System/**`, `/System/Volumes/**`): a deny there reads as one over `/`.

**What the model and the user are told.**

- **A protected path answers `Protected`.** The kernel matches the path the request asks for against both lists before it opens anything, so the answer is the same whether or not the file exists. The CLI prints `maknae: <path> is protected by <list> (<entry>). Maknae will not touch it; run this outside Maknae.`, where `<list>` is `/etc/maknae/sensitive.yaml` or `~/.maknae/sensitive.yaml`. When the model's tool call is refused this way, `maknae -p` prints the same notice on stderr. The model sees only `protected by policy — ask the user to do this outside Maknae`, which names no list and no entry.
- **Every other refusal of a file verb reads the same to the model:** `unavailable — do not retry`. That covers a missing file, a path no grant covers, a refusal by the OS or the ceiling, a descriptor check (a second hard link, the wrong kind), a request whose asked path is not listed but whose target is (a symlink into `~/.ssh`), and transport and capacity faults. The model cannot tell from the answer whether the file exists. The standing prompt tells it that some files are withheld this way and that it must not infer state from them or ask you to paste a credential.
- **A listing shows only what may be seen.** The model's `list_directory` releases only the entries whose own `Read` is permitted: an entry a list, a grant or the ceiling withholds is absent, exactly as a name that does not exist, and the listing carries no count or total. That holds up to the 65,536-name bound: a call decides at most 65,536 names, so a directory that reaches the bound before a full page is permitted answers `unavailable`, and enough withheld names can turn a page into that answer; entries past the 65,536th name cannot be reached with the cursor. A page holds up to 1024 entries, fewer when names are long. `maknae -p` prints `maknae: <n> entries not released`, `maknae: <n> entries with a non-UTF-8 name not listed` and `maknae: <n> entries changed while being listed and not listed` on stderr for you; the model never sees these lines. `stat_path` returns a path's kind, size and modification time and nothing else.
- **The trail says which.** A refusal by either list is audited with the reason `sensitive: host <entry>` or `sensitive: personal <entry>`; every other cause keeps its own reason.

**The personal list.**

- **A snapshot.** The CLI reads `~/.maknae/sensitive.yaml` when it opens a conversation and sends the entries with `session.new`. The kernel checks each entry with the same parser, refuses the whole `session.new` if one fails, and stores them on the conversation. An edit takes effect in the next conversation, not the open one.
- **It binds only requests that cite the conversation.** The loop's tool calls cite it. Your own direct commands (`maknae read`, `write`, `delete`, `mkdir`) cite none, and get the host list only. It is not a control against a loop that declines to cite: an altered client can leave the citation off, and such a client can already read anything as you. Put a path that must hold against every request in the host list.
- **Owned conversations only.** A request that cites a conversation someone else owns gets nothing from that conversation's list.
- **Refusals.** A malformed file stops the CLI before the conversation opens, naming the file: `maknae: ~/.maknae/sensitive.yaml: <cause>`. So does an entry longer than 4096 bytes, and a list too large to send in one request (`~/.maknae/sensitive.yaml is too large to send (<n> bytes; the limit is 65536)`).
- An entry can only refuse. The worst a wrong entry does is hide one of your own files from your own model.

**Three rules for every file request.**

- **When your home cannot be looked up**, every `fs.*` request is refused before any list is consulted, with the trail reason `requester home unavailable: <cause>`, where the cause is `unresolvable`, `timed out`, `at capacity for this requester` or `at capacity`. A listed path then reads `unavailable — do not retry` to the model, not `Protected`. Other verbs are unaffected.
- **A write needs `Read` as well as `Write`.** Every `fs.write`, creating a file or replacing one, is permitted only when `authz.yaml` permits both `Read` and `Write` on the path, so a `Write`-only grant permits no write, for your own `maknae write` as for the model. The trail reason of a write refused for want of `Read` is `fs.write needs fs.read: <the read's reason>`.
- **The model's directories and deletes need `Read` too.** A `make_directory` or `delete_path` from the model cites its conversation, and is permitted only when `Read` is permitted on every path it creates or deletes and, decided as a listing, on the directory the client opened for it; a recursive delete needs `Read` over everything beneath the directory, so it never removes what a `Read` deny withholds. A file the model creates likewise needs `Read` on the directory it is created in. The trail reasons are `fs.mkdir needs fs.read: <reason>` and `fs.delete needs fs.read: <reason>`. Your own `maknae mkdir` and `maknae rm` are decided on `Write` alone.
- **`fs.stat` and `fs.list` are decided by the `fs.read` grant.** They are not separate grants: the `Read` entry of `authz.yaml`'s `permissions:` that decides a read of a path decides a stat of it and a listing of it, and each listed entry is decided as a read of that entry. An `actions:` limit, in an `authz.yaml` `subjects:` entry or an agent's `policy.yaml`, limits them by its `fs.read` entry. Naming `fs.stat` or `fs.list` in either list is refused at load: ``authz: `fs.stat` is decided as `fs.read` (#161 M15) and no list may name it; name `fs.read` `` (`fs.list` likewise).

**The shipped host list.** The defaults were built from the paths that hold credentials and system secrets on Debian 13, Rocky 9, a STIG'd Rocky 10 and macOS 26. Each group in the file carries a comment saying why it is there:

- accounts and password hashes (`/etc/passwd*`, `/etc/shadow*`, `/etc/group*`, `/etc/gshadow*`, `/etc/security/opasswd`);
- who may become root (`/etc/sudoers`, `/etc/sudoers.d/**`, sudo's own configuration, polkit rules);
- host identity and service secrets (SSH host keys and `sshd_config`, `krb5.keytab`, IPsec, `crypttab`, systemd credentials, NetworkManager and wpa_supplicant connections, sssd, Samba, `/etc/fstab` for CIFS `credentials=`);
- private keys (`/etc/pki/**/private/**`, `/etc/ssl/private/**`);
- defensive configuration: audit, AIDE, fapolicyd, USBGuard, the firewall, cron, the boot loader and `sysctl.d`;
- root's home, cloud-init user-data and the systemd credential key;
- Maknae's own configuration (`/etc/maknae/**`, `~/.maknae/**`);
- process and runtime secrets: `/proc/*/environ`, `cmdline` and `mem` (and their `task/*` and `thread-self` forms), `/run/user/*/**`, `/tmp/krb5cc_*`, `/run/secrets/**`, `/var/run/secrets/**`;
- macOS: `/etc/master.passwd`, `/var/db/dslocal/**`, `/var/db/sudo/**`, `/var/root/**`, `/Library/Keychains/**`;
- each user's credentials: SSH and GnuPG keys, cloud and cluster logins (AWS, Azure, gcloud, kube), registry and package-index tokens (Docker, containers, npm, PyPI, Cargo, RubyGems, Maven, Gradle), `.netrc` and git credentials, the GitHub CLI, Vault and Terraform tokens, database passwords, password stores and keyrings, 1Password and rclone, AI-tool logins (Claude, Codex, Gemini), browser and mail profiles, and shell and editor history;
- each user's credentials on macOS: keychains, cookies, Mail, Messages, the privacy (TCC) database, and Chrome and Firefox profiles.

The shipped `authz.yaml` carries no denies of its own: its `deny:` list is empty, and the credential paths it once denied are in this file. Edit the host file to add or remove entries, then [reload](runbook.md#edit-and-reload-the-host-sensitive-list). Entries that would help every installation are welcome upstream.

### 2.6 Tasks (#628)

The kernel stores each task given to an enrolled agent in the `tasks/` directory beside the kernel graph store, sealed under the same key: `/var/lib/maknae/tasks` on Linux (`StateDirectory=maknae maknae/conversations maknae/tasks maknae/board`), `/usr/local/var/db/maknae/state/tasks` on macOS, both `_maknae 0700`. Each task is one `<id>.task` file, and `counters.task` holds the sequence numbers already issued. A record holds the signed task with its prompt, its follow-ups and its report, so the directory holds task content. Tasks survive a restart.

The kernel keeps what it has stopped, and which components still have to apply it, in the kernel graph store itself, as the graph's control layer: each stop is a transition of that store, recorded in the trail. A stop survives a restart. `maknaed` refuses to start when the control layer cannot be read.

**At start.** A record whose submission was never confirmed is discarded, and an unreadable or oversized one is renamed `<id>.task.quarantine` and never read again; each is recorded first ([runbook: Tasks](runbook.md#tasks)). A missing, unreadable or lagging `counters.task` beside stored tasks refuses the start. Every working task's 15-minute lease begins again, and the tasks of an agent that is no longer enrolled are closed.

**Bounds.**

- An agent holds at most 256 open (queued or working) tasks.
- A tasker holds at most 32 open tasks with one agent, and at most 256 records over every agent, counting open tasks, reports and closes not yet collected.
- A prompt, a follow-up and a report are each at most `transport.prompt_max_bytes`. A task takes at most 32 follow-ups, together at most `prompt_max_bytes`.
- A report or close not collected in 30 days expires and is removed.
- A `list` page holds at most 32 tasks. A `collect` page holds at most 32 reports, as many as fit one frame, and always at least one.

**The frame margin.** `transport.prompt_max_bytes` bounds the text; the frames carry more. A prompt-class request frame may be `prompt_max_bytes + 4096` bytes, so a submission, follow-up or report of the full size fits its envelope. A prompt-class response frame may be 32 KiB more again, so a full task delivered with its kernel signature fits. The daemon bounds its own task answers by the largest `prompt_max_bytes` it may be set to, 16 MiB, not by the current value, so lowering `prompt_max_bytes` never strands a stored report or a queued prompt. A client that reads task answers must accept the same size, whatever its own `prompt_max_bytes`; otherwise one large report would stop it collecting.

**Partitions.** An agent works each task in a directory of its home chosen by the tasker at the root of the task's chain:

| Root tasker | Partition |
|---|---|
| a person, by uid | `<agent home>/tasks/users/<uid>` |
| an agent starting a chain of its own | `<agent home>/tasks/agents/<id>` |

A sub-task, one an agent gives while it works a task (its model's `task_agent` tool, [runbook](runbook.md#agents-task-agents)), works in its root's partition and ends when its parent stops working (`parent-ended`). The kernel names the partition, relative to the agent's home, when it hands the task out; the agent process creates it (#629). The fourth mandatory operand, `maknae-partition`, decides every file request an agent makes, whatever its role and `policy.yaml` grant:

- inside the partition of the task the request cites, and anywhere outside `<agent home>/tasks`, the other operands decide;
- `<agent home>/tasks`, `tasks/users` and `tasks/agents` may be listed, statted and created, and nothing more; a listing of them shows only the cited task's own partition;
- anything else under `tasks/` is refused: another tasker's partition, and every partition when the request cites no task;
- a delete of a directory that holds `tasks/` is refused;
- `fs.move`, `fs.link`, `fs.chmod` and `fs.chown` from an agent are refused.

A refusal is the model's uniform `not authorized`, with the reason `partition: …` in the trail. The operand bounds what the kernel releases to the model, not the agent process, whose account owns its whole home; confining the process is #629. People are not affected: the operand abstains for every request off the agent channel.

**Single host.** Like the conversation store, the task store admits one `maknaed` per state directory.

### 2.7 `banner.yaml` (#630)

`<config-dir>/banner.yaml` holds the operator's banner, the line the agent session shows at the top and bottom of the screen. `maknaed` reads it and serves it to the CLI, which never opens the file (a user cannot traverse `/etc/maknae`, which is `root:_maknae 0750`). The banner is shown verbatim and never interpreted. The file is optional.

```yaml
text: "UNCLASSIFIED//FOR OFFICIAL USE ONLY"
color: "#ffd700"
```

- `text` (required): 1 to 256 bytes, with no control character, line or paragraph separator, or format character (bidirectional overrides included).
- `color` (optional): `black`, `red`, `green`, `yellow`, `blue`, `magenta`, `cyan`, `white`, or `"#rrggbb"`. Quote a `#rrggbb` value, since an unquoted `#` starts a YAML comment. The banner's text is black or white, whichever has the higher contrast against the colour. A bare Linux console may show a `#rrggbb` colour as its nearest own ([2.13](#213-uiyaml-913-889)). Without `color` the banner is shown in reverse video.
- Any other key refuses.
- **Ownership and mode.** A regular file, not a symlink, owned by root and not group- or other-writable. `<config-dir>` must be owned by root and not group- or other-writable, or the file is refused, naming the directory. Only a missing file inside such a directory reads as no banner; a missing directory, a symlink, the wrong owner or mode, an invalid file and a read error each refuse.
- **Invalid file.** An invalid `banner.yaml` refuses `maknaed`'s start, naming `banner.yaml` and the reason. A reload (`SIGHUP`) reads it again: an invalid file refuses the whole reload, as an invalid `authz.yaml` does, so the running policy and banner stay and the refusal is recorded in the trail; a removed file removes the banner.
- **In the CLI.** `maknae agent <name>` checks the banner it receives again, in a terminal and without one, and an invalid banner refuses to open the session: `maknae: the kernel's banner is not valid (<why>); the session was not opened`. On a terminal the session never opens unmarked; without a terminal no banner is shown.

### 2.8 `tools.yaml` (#674)

`<config-dir>/tools.yaml` is the catalog of the tools a subject may be granted, and the ceiling every tool call is held to (ADR-0036 decision 7). Each entry names an image, its isolation, network and volumes, the programs it runs with how each may be called (a grammar's shapes, open mode, or allowed subcommands) and their argument denials, and the credential class it holds. An entry named like one of the kernel's own tools (`read_file`, `write_file`, `list_directory`, `stat_path`, `make_directory`, `delete_path`, `task_agent`, `web_fetch`, `web_search`, `tool_forms`) is disabled at load (`<name> is the name of a kernel tool`), since a call by that name is always the kernel tool's. A configured entry's call is decided as `tool.invoke`. An agent's call, and a person's on a host whose `runtime.mode` is `rootful` (§2.11), is a tool run: on a permit the kernel signs the launch obligation, orders the launch itself, from `maknae-tool-run` in rootful mode or from the agent's own launch helper in rootless mode, and relays the tool's output and exit back to the front end, which never holds the obligation. An agent's call made the other way is refused (`tool.invoke: an agent's configured call is a tool run`). A person's call on a rootless host is answered with the signed obligation, which their `maknae` hands to their own launch helper. Either way the tool starts in a Podman container. What the model is offered and what it reads back are below.

- **Ownership and mode.** `/etc/maknae/tools.yaml`, `root:_maknae 0640`, held to `authz.yaml`'s rule: owned by root, not group- or other-writable, and no world access. `maknaed` runs as `_maknae` and must be able to read it. A missing file is an empty catalog, and every `tool.invoke` is refused.
- **The HomeLab baseline.** The packages install an inactive baseline that `maknaed` never reads: `/usr/share/maknae/tools-homelab.yaml` on Linux, `/usr/local/share/maknae/tools-homelab.yaml` on macOS. Replace its placeholder image digests and its example `app:` names, install it with `sudo install -o root -g _maknae -m 0640 tools-homelab.yaml /etc/maknae/tools.yaml`, and reload. Its header lists the `Tool(...)` grants each entry needs.
- **Whole-file refusals.** A document that does not parse, is not a mapping, has a `schema_version` other than `1`, has a top-level key other than `schema_version`, `credential_classes` and `tools`, or names a credential class `none`, refuses `maknaed`'s start (exit 3) and refuses a reload, so the running policy stands. The cause reads `tools.yaml: <reason>`.
- **Entry refusals.** An entry or credential class that fails its own checks is disabled alone, and the rest load; a `graph.identity` record names it and why, and `maknae status` counts it as `tool_entry_disabled`. For example, an entry is disabled when its name is not lowercase letters, digits, `_` and `-` starting with a letter or digit, or is longer than 32 bytes; a program name holds anything other than letters, digits, `.`, `_`, `+` and `-`; it is enabled and has no `image`; it has no `output_to_model`; `image.ref` is not `<registry>/<name>@sha256:<64 lowercase hex>` in the one grammar `launch.yaml`'s `registries` reads (§2.11): the registry contains `.` or `:`, is written in its canonical form (lower case, no trailing dot, no `:443`, no leading zero in a port; `quay.io:443/a/b` is refused with `write 'quay.io'`, because Podman matches a registry by its literal spelling) and is not loopback (`localhost`, `127.0.0.0/8`), or it names a Docker Hub image other than as Podman looks it up (`docker.io/alpine` must be written `docker.io/library/alpine`, and `index.docker.io/acme/tool` must be written `docker.io/acme/tool`); or it names a credential class that is undefined or disabled. Entry and program names follow the `Tool(...)` grammar below, so every enabled entry can be granted.
- **`image.credential`.** `image: { ref: ..., credential: <class> }` names the credential class the helper logs in to the image's registry with, for the pull and the signature and SBOM checks. An entry whose class is undefined or disabled, or whose ref names no registry, is disabled, as for `credential`. The kernel signs the class as `image.credential`, the class's `source` as `image.credential.source`, the ref's registry as `image.credential.server` and the delivery `{pull}`. The helper writes the login only for that registry, never for a mirror of it, in the launch's own `auth.json` and cosign's `config.json` on tmpfs, and wipes both before the container is created; it never enters the container. No front end supplies the value yet (#765): a launch whose entry names an image credential is refused before it reaches the helper (`maknae: image credential <class> has no value to deliver`). Registry logins are not read from `launch.yaml`.
- **Volumes and ephemeral state.** `volumes:` maps a volume name to `{ access: ro | rw, scope: task | tasker, path: <container path> }`, all three required. A `task` volume is kept per task (per conversation for a person's call with no task); a `tasker` volume is kept per partition of the tasker at the root of the task's chain (`users/<uid>` or `agents/<id>`), and a person's call with no task uses `users/<uid>`. `ephemeral: [<container path>, ...]` lists directories that get an empty, owner-only, `noexec` tmpfs for one launch and nothing after it; the tool's home, `/home/maknae`, always is one. Every `path` and ephemeral path must be absolute, without an empty, `.` or `..` component, a trailing `/`, a control character, `:` or `,`. A path that is `/`, or is at, beneath or above `/proc`, `/sys`, `/dev`, `/tmp`, `/home/maknae`, `/run/maknae`, `/var/run` or `/.maknae` (where the helper binds `maknae-confine` and its ruleset), disables the entry, as does a path at, beneath or above another volume or ephemeral path of the same entry. The workspace root is known only per call, so the launch helper refuses a launch whose volume or ephemeral path overlaps it.
- **What the launch helper does with an entry.** The helper pulls `image.ref` by digest and checks it as `image.verify` and `launch.yaml` require (§2.11), then creates the container with the sandbox baseline: no network, a read-only root, no capabilities, `no-new-privileges`, Podman's default seccomp profile, and `noexec,nosuid,nodev` on `/tmp`, `/home/maknae`, every volume and the workspace, which is mounted without `noexec` only when the entry sets `executes_workspace`. It refuses, and the launch ends not started, an entry with `isolation: vm` (no VM runtime exists). An entry with `network: none` has no network at all. An entry with `network: { via: maknae-proxy, ... }` runs on a Podman network of its own, created for that launch with `--internal --disable-dns` and IPv4 only, so it has no route out and no resolver; its one reachable address is a relay on the network's gateway, port 9798, which copies bytes to `maknae-proxy` and decides nothing. The container gets `HTTPS_PROXY` and `https_proxy` set to `http://maknae:<identity>@<gateway>:9798`, and `maknae-proxy` decides each `CONNECT` against the entry's `sites`. A tool that ignores the proxy variables, or resolves a name before it connects, reaches nothing (#805). Every pull, for every entry, goes through `maknae-proxy` under a second identity of its own (§2.11). A volume is a directory under the helper's state directory, `volumes/<key>/<name>`, created owner-only for the launch, where `<key>` is `task-<task>` (`session-<conversation>` for a person's call with no task) for a `task` volume and `tasker-users-<uid>` or `tasker-agents-<id>` for a `tasker` volume; a key component outside letters, digits, `_` and `-` refuses the launch. The directory does not depend on the access, so a `ro` volume reads what a `rw` volume of the same name and key wrote, and is otherwise empty. The shared tools volume of ADR-0036 decision 12 has no source: #812 decides how build toolchains are provided inside the container tool contract.
- **What the model is offered.** Every turn offers the kernel tools and `tool_forms`, whose description names the subject's granted entries (at most 32 names, then `and <n> more`). `tool_forms` with no `entry` lists each granted entry with its description and its number of forms; with an `entry` it loads that entry for the conversation, and from the next turn the model is offered the entry's forms as functions: each granted shape as `<entry>__<shape>` with its slots, and each open or pattern-granted program as `<entry>__argv`, an argument list whose description shows the granted patterns as written (`<entry>__<program>__…` when the entry runs more than one program). A conversation loads at most 8 entries. `maknaed` builds this menu from the subject's catalog on every turn, so an entry that is disabled or no longer granted drops off it at the next turn. An entry whose `binds:` names a kind the work does not carry (an agent's cited task, or a person's own conversation, which carries `git` when it keeps a binding) is not offered at all: `tool_forms` does not name or list it, and asked to load it answers `not loaded: this tool needs a binding, such as a repository, that this task or conversation does not carry`. An entry the conversation loaded earlier stays loaded and is offered again under work that carries its binding. A form it cannot offer is left off and journalled, `maknaed: tool form <name> left off the menu: <cause>`, where the cause is `name`, `collision`, `field`, `slot`, `cap` or `binding`; `slot` is a shape whose slot names repeat, or a shape slot named `binding`, which only the form's own binding slot may use. A call to a form not offered that turn tells the model `tool error: no granted form matches this call; call `tool_forms` with the entry to load its forms`. The menu is a hint: every call is still decided as above.
- **What the model reads back.** After the tool exits, the model reads by `output_to_model`. With `status_only`, it reads `exit status <n>; the output is withheld`. With `redacted`, it reads `exit status <n>`, then stdout, then `stderr:` and stderr, at most 16 KiB, with `[the output is cut: <shown> of <total> bytes are shown]` when anything is left out; the helper captures at most 1 MiB. On a tool run the kernel orders, the runner or the agent's helper replaces the front end's credentials and the proxy identity with `*` in both streams before it relays them; the pull identity is never in the container, since it lives only in `podman pull`'s environment, whose stderr the helper cleans of it. `maknaed` relays the output to the front end only when the obligation it signed says `redacted` and, for a launch that delivers a credential, only when every credential the front end sent can be screened: none is delivered as a file and none is shorter than 8 bytes. Otherwise it relays nothing but the exit, not even whether the capture was cut, and a reattach to a launch that delivers a credential is always answered that way, since the kernel no longer holds the credentials. Its `RunStarted` answer tells the front end which, so the front end shapes on what the kernel decided, never on its own copy of the catalog. The front end then screens the whole capture, on every launch, for every credential value it delivered, and on a match the model reads `exit status <n>`, then `the output is withheld: it contained a credential`, and nothing from either stream. A `redacted` launch reads only `exit status <n>; the output is withheld` when a delivered credential is shorter than 8 bytes, too short to screen for, or when the tool exits `122`, the code `maknae-confine` refuses with. When the capture was cut at 1 MiB, the last bytes of each stream are dropped before the screen, so a credential's prefix cannot stand at the cut. An entry whose credential is delivered as a file releases only `exit status <n>`, then `the output is withheld: this tool's credential is a file`, whatever `output_to_model` says. A launch that is stopped reads `stopped before it exited; the output is withheld`, and one that was accepted but never started reads `the tool did not start (<code>)`. The trail records each launch's result with the next `session.prompt` (runbook).

**The `Tool(...)` capability.** A grant is `Tool(<entry> <program> <argument pattern>)`, for example `Tool(rust-build cargo test *)`, in `authz.yaml`'s site `permissions:`, in a `subjects:` entry's `permissions:`, or in an agent's `policy.yaml`. A `Tool(...)` grant can also sit in a role's `permissions:` (below); a role's own `allow:` and `deny:` hold action terms only. A `tool.invoke` request is decided in this order:

1. The `tools.yaml` ceiling, for every subject that holds a role (`admin`, `user` or `guest`), before any role grant: a contained subject is refused as contained first, and a subject with no role is not decided by `-basic` at all. The ceiling checks that the entry exists and is enabled, it runs the program, the arguments match one of the program's `subcommands` and none of its `deny_args`, the entry's bindings are present, and in a task its credential class has a reach check. A call outside the ceiling is refused, and no grant or other engine can permit it.
2. The role's grant of `tool.invoke`. The packaged `authz.yaml` grants it to `admin` and `user` as an editable line; remove the line to turn tool calls off for that role. `guest` holds nothing. `tool.*` names both `tool.catalog` and `tool.invoke`. A role without `tool.invoke` is still held to its `Tool(...)` denies: an explicit deny refuses the call, and no other engine's permit outweighs it.
3. The `Tool(...)` entries, deny first, as for `Read(...)` and `Write(...)`.

Every refusal on this path answers the caller the same way, `not authorized`, whatever the reason, and the model sees only that the tool is not available. The trail records the precise reason ([runbook](runbook.md)).

**Granting an open command.** An `open: true` command is permitted only by a matching `Tool(...)` grant, such as `Tool(rust-scratch cargo *)`: for a person, one in their subject or role grants; for an agent, one in its own `policy.yaml`, never a role's. Nothing shipped grants one.

- **Patterns are positional.** The argument pattern is tokens separated by single spaces, each matching the argument at its own position: a literal, `prefix*`, a bound value `{kind.field}`, or a final lone `*` that matches whatever arguments remain, none included. Without a final `*`, a pattern matches an argument list of exactly its length. A bound value the request has not resolved never matches in an allow, and matches any one argument in a deny, so a deny never lapses for want of a binding.
- **A `Tool(...)` deny is not an argument filter.** `Tool(rust-build cargo build --config* *)` refuses `cargo build --config=x --release` but not `cargo build --release --config=x`. To refuse an argument wherever it appears, list it in the program's `deny_args` in `tools.yaml`, which is checked against every argument. `deny_args` matches by literal prefix and does not apply the tool's own option grammar (git accepts abbreviations, and many tools cluster short flags), so where it matters shape `subcommands` as an exact allowlist, as the baseline's `github-post` does.
- **Write patterns in long form.** The model is offered each granted pattern as written, in its program's `argv` form, and never the argument denials ([ADR-0036](../design/adr/ADR-0036-the-tool-model.md) amendment 2026-12-18), so a pattern is the model's instruction for how to call the tool. `pr review {git.change} --request-changes` is followed more reliably than `pr review {git.change} -r`.
- **A workspace mount is decided as a subtree.** The subject needs a covering `Read` grant over the workspace root, and `Write` as well for a read-write mount. A root at or above the subject's own home is refused, as is a root at, beneath or above `/run`, `/tmp`, `/var/tmp`, `/var/run`, `/var/folders`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/var/lib/maknae` or `/var/log/maknae`. An agent's root must lie inside its task's partition. A deny, or a `sensitive.yaml` entry, on the root refuses the mount. One beneath the root does not: it is added to the mask set. The mount is decided on the directory the front end opened and passed with the call, not on a path name, and the signed launch obligation carries the mask set and that directory's identity; the launch helper applies the mask (#755).
- A grant naming an entry that `tools.yaml` lacks or disables, a program its entry does not run, or a shape (`Tool(<entry> <program>:<shape>)`) its entry does not enable, loads and grants nothing; a `graph.identity` record names it (`tool_grant_unknown_entry`, `tool_grant_unknown_program`, `tool_grant_unknown_shape`). An argument pattern (`Tool(<entry> <program> <argv pattern>)`) for a program its entry runs by grammar is recorded as `tool_grant_form_mismatch`: as an allow it grants nothing, and as a deny it refuses every shape call whose rendered arguments it matches, so a positional deny written before a program moved to its grammar keeps refusing. The per-subject catalog does not apply such a deny when it lists granted shapes.

**Grammars.** A grammar is a file of argv shapes for one program (`<program>.yaml`, with `schema_version`, `program`, `tested` and `shapes`). Each shape is an exact argv template: literal tokens, bound values (`{git.base}`), and named slots for the values the model supplies. The model names a shape and fills its slots; it never writes an option. The shipped `gh` grammar (`packaging/common/grammars/gh.yaml`) covers pull request view, diff, checks, review and comment, and issue list, status, view, create, comment, edit (title, body, labels, assignees), close, reopen, lock and unlock. Each shape's argv was checked against `gh <subcommand> --help` for the version in its `tested` key. `issue.transfer` and `issue.delete` are held back from the shipped grammar until reach has an admin-level operation and a destination check, and `issue.develop` (it creates a branch, a contents write) and `issue.pin`/`issue.unpin` (GitHub documents no Issues-only permission for pinning) are held back until reach can express what they need (#679).

- **Layout (the systemd way).** A grammar a package installs sits in `/usr/share/maknae/grammars/<program>.yaml` (macOS `/usr/local/share/maknae/grammars/`), and `maknaed` never reads that directory directly. A grammar is enabled by a member of `/etc/maknae/grammars/` with the same file name: either a symlink whose target is exactly the vendor path of that file (`ln -s /usr/share/maknae/grammars/gh.yaml /etc/maknae/grammars/gh.yaml`), which follows package upgrades, or a regular root-owned file, which is a grammar of your own or a frozen copy that overrides the vendor one. Anything else, such as a symlink to another target, a subdirectory or a file with the wrong owner, disables that grammar and a warning names the file. The packages install the vendor grammars in that directory, and create `/etc/maknae/grammars/` and `/etc/maknae/tools.d/` as `root:_maknae 0750`. They also install entry templates in `/usr/share/maknae/tools.d/` (macOS `/usr/local/share/maknae/tools.d/`), which `maknae tools enable` reads (below).
- **Upgrades are policy changes.** Every enabled grammar's content is in the `tools` section digest, so a package upgrade that changes a linked grammar shows on the trail at the next reload. To freeze a grammar, copy the vendor file to a temporary root-owned file in the same directory, then rename it over the link: `sudo install -o root -g _maknae -m 0640 /usr/share/maknae/grammars/gh.yaml /etc/maknae/grammars/.gh.yaml.new && sudo mv /etc/maknae/grammars/.gh.yaml.new /etc/maknae/grammars/gh.yaml`. The rename replaces the link itself; copying onto the link's path would write through it into the vendor file.
- **Slot positions.** A slot's `at:` says where its value goes, and each position has an invariant the kernel enforces whatever the constraint says. `token`: a whole argv token, 1 to 256 bytes, no leading `-`, no control character. `option`: the `{name}` in `--opt={name}`, up to 4096 bytes, no NUL; it may start with `-` because the `=` form keeps it a value. `stdin`: standard input, at most one per shape, valid UTF-8, up to 65,536 bytes. `file`: a file Maknae writes into the container, at a path Maknae chooses, with the same limits as `stdin`. A bound value that starts with `-`, holds a control character or has no value for the task refuses the call.
- **Slot constraints.** A slot may carry `enum: [...]` (exact members) or `pattern: <regex>` (the whole value must match). A `token` slot needs one of the two; an `option` slot should have one; `stdin` and `file` slots carry free text and take neither. Patterns compile with a size limit, and a shape whose pattern exceeds it is disabled. Prefer explicit ASCII classes: a Unicode class such as `\w` with a large repeat can exceed the limit, which is why the shipped title slot is `[^\x00-\x1f\x7f]{1,128}`, capped at 128 characters.
- **The largest call.** A shape whose worst-case call (every slot at its maximum, plus the argv literals) is over 524,288 bytes is disabled at load. A configured call is a prompt-class request, whose frame may be `transport.prompt_max_bytes` plus 4096 bytes, so at the default `prompt_max_bytes` (1 MiB) every call a loaded grammar can express is decided. A site that sets `prompt_max_bytes` below about 528,384 bytes (the shape bound plus that margin and the call's own envelope) closes its largest calls as oversize before they are decided, for example a shape with several full `stdin` or `file` slots at the 65,536 floor.
- **Disabled shapes.** A shape that breaks a rule (an unknown key, a slot declared and not used, a bad pattern, a credentialed entry's shape with no `forge`) is disabled with a warning that names it, and the rest of the file loads. A grammar whose `program` is not its file name, or that does not parse, is refused whole, and every command naming it is disabled.
- **Quote descriptions.** A `description` that contains `: ` or `, ` must be quoted, or YAML reads it as a mapping or a list and the shape is disabled.

**`tools.d` drop-ins.** `/etc/maknae/tools.d/*.yaml` are read after `tools.yaml` and take the same top-level keys (`schema_version`, `credential_classes`, `tools`). They are regular files owned by root and not group- or other-writable, in a root-owned directory that is not group-writable and has no world access (`0750`), as `grammars/` is; a file whose name starts with `.` is ignored in both, and a symlink or a subdirectory in `tools.d` is refused with a warning. A tool or credential-class name defined in more than one file (`tools.yaml` included) is disabled everywhere, with a warning naming the files, and the other names load. A drop-in that fails the schema disables itself; the tool and credential-class names it defines still count toward the duplicate rule, so a name it shares with another file stays disabled. A drop-in whose YAML does not load contributes no names, because none can be read. The `tools` section digest covers `tools.yaml`, every drop-in and every enabled grammar.

**Enabling a tool.** `maknae tools` manages the grammar link and the `tools.d` drop-ins for a packaged tool. All three commands need root. `enable` and `disable` run one at a time (a lock on `tools.d`); `available` takes no lock, so it may show an `enable` or `disable` that is still in progress.

- `sudo maknae tools available` prints one line per program found in the vendor grammar directory or `/etc/maknae/grammars`: `<program>  <state>  template: yes|no  used by: <files>|none`. The state is `enabled (linked)`, `overridden (local file)`, `local only`, `not enabled`, `refused: link to <target>` or `refused: not a file or link`.
- `sudo maknae tools enable gh --image <registry>/<name>@sha256:<64 hex>` takes the program's entry template and writes `/etc/maknae/tools.d/<entry>.yaml` (`root:_maknae 0640`) for each entry in it, with the image you give, then links `/etc/maknae/grammars/gh.yaml` to the vendor grammar (an existing exact link is kept). The link comes last, so until it exists the new entries load disabled, and a run that stops part way leaves no linked grammar for them. When the grammar was already linked, each drop-in is live from the moment it is written. `--entry <name>` writes only that entry. `--shapes a,b` needs `--entry` and can only narrow that entry's template shapes. The image must be digest-pinned, as in `image.ref` above.
- `enable` refuses, and writes nothing, when an entry or credential-class name it would write is already defined in `tools.yaml` or a drop-in (a disabled one included), when `grammars/<program>.yaml` is a local file or a link elsewhere, when the image is not a digest-pinned reference, or when the change would enable anything besides the entries and classes it writes. It checks the last by loading the catalog as `maknaed` would, before and after the change: for example, a site entry that names `gh` and is disabled only because the grammar is not linked would be enabled by the link, and the refusal names it and its file (`enable would also enable the tool <name> defined in <file>`). A file already at a drop-in name it writes is caught at that write and never replaced. Any failed write makes the run remove the drop-ins, and the link, that this run created, and nothing else. The HomeLab baseline and the `gh` template define the same four entries and credential classes (`github-read`, `github-post`, `github-issues-read`, `github-issues-write`), so a host uses one or the other: with the baseline installed as `tools.yaml`, `enable gh` refuses, and you link the grammar by hand instead (`ln -s /usr/share/maknae/grammars/gh.yaml /etc/maknae/grammars/gh.yaml`).
- `enable` prints what it wrote and linked, the `Tool(...)` grants to add (under `roles.<role>.permissions.allow` in `authz.yaml`, or in an agent's `policy.yaml`; no grant is made for you), and the App each credential class expects the Egress Daemon to define. It then asks `maknaed` to reload (`systemctl reload maknaed`; macOS `launchctl kill SIGHUP system/io.maknae.maknaed`) and says the reload was requested. A request that is sent is not proof the daemon adopted the change: a reload that refuses the new files keeps the previous policy, and `maknae status` does not show it. Confirm in the daemon's log, where a refused reload reads `maknaed: reload refused: <cause>; the previous policy stands` (`sudo journalctl -u maknaed`; on macOS `/usr/local/var/log/maknae/maknaed.err`), or on the trail's `graph.reload` record with `result:"deny"`. With `--no-reload` it prints the reload command instead. If the reload request fails, the command exits 1 with the files in place, names them and prints the reload command to run by hand; any other failure after the files are written (writing to standard output, say) also names what is in place and whether the reload was requested.
- A drop-in is written once from the template. Unlike the linked grammar, it does not follow a package upgrade of the template: to pick up a new template, run `disable` and then `enable` for that entry.
- `sudo maknae tools disable <entry>` removes `/etc/maknae/tools.d/<entry>.yaml`, whoever wrote it. It refuses, and removes nothing, when the removal would enable anything: a tool or credential class defined both in that file and in another one is disabled everywhere, and removing one copy would enable the other, so the refusal names it and the file that still defines it. It also refuses when the drop-in is replaced while it runs; the lock binds only `maknae tools`, so another writer can still replace the file between that check and the removal. After the drop-in it removes the grammar's link when the link is the exact vendor link and neither `tools.yaml` nor another drop-in uses the grammar. A local grammar file is never removed. It requests a reload as `enable` does.
- The drop-in's removal is what revokes the entry, so `disable` requests the reload once the drop-in is gone, whatever happens to the link. When the removal is not yet durable, the link is kept, and the output says so with the command to remove it later (`sudo rm /etc/maknae/grammars/<program>.yaml`); a link it cannot remove is reported the same way. `disable` cannot be run again for that link, because the drop-in is gone.

**The three command forms.** A program under an entry's `commands:` takes exactly one form. A command with none, with two, or with only `deny_args` disables its entry.

- **Grammar:** `grammar: gh` with `shapes: [pr.view, pr.diff]`, each shape named exactly and enabled in the grammar. The call is a shape call and nothing else; the entry's `binds:` must cover every bound kind its shapes use. This is the form for any entry that holds a credential or has network.
- **Open:** `open: true`. The model supplies the argv, checked only lexically (at most 64 tokens, each at most 4096 bytes, no NUL and no control character but tab), and `deny_args` applies as a backstop. Open mode is allowed only on an entry with no `credential` and `network: none`; any other entry that sets it is disabled at load. The trade-off is plain: the model may pass any flag, `deny_args` matches by literal prefix and cannot be complete, and the container is the boundary, with no credential to steal and no route out. A grammar cannot make an interpreter safe either, so an entry that runs workspace code (`cargo`, `rustc`) keeps `executes_workspace: true` in either form. The HomeLab baseline's `rust-scratch` is the example: its `cargo` and `rustc` commands are open, and no packaged `authz.yaml` grants them, so a call is refused until you add a `Tool(rust-scratch cargo *)` or `Tool(rust-scratch rustc *)` grant.
- **Positional:** `subcommands: [...]`, the original form. The model supplies the argv, which must match one of the `subcommands` and none of the `deny_args`, and a permitted call produces a launch recipe with mode `positional`. The HomeLab baseline's `github-read` `git` command is positional, and it holds a credential. `deny_args` matches by literal prefix, which a tool's abbreviated or clustered options can get past (git takes `--upl=` for `--upload-pack`), and matching that applies each tool's own option grammar is not built, though tools now launch on Linux. A credentialed positional command relies on its literal-prefix `deny_args`; the shape form is the control for anything that needs more.

**Grants for shapes and open commands.**

- **The shape form.** `Tool(<entry> <program>:<shape>)`, with the shape exact or a prefix ending in `*` at a segment boundary: `Tool(github-post gh:pr.comment)`, `Tool(github-issues-read gh:issue.*)`, `Tool(github-read gh:*)`. A shape pattern matches only shape calls. Open and positional calls use the positional form, `Tool(rust-scratch cargo *)`.
- **A lone `*` in a grant** matches every argument of a positional or open command, and is bounded by the ceiling: a call the command's `subcommands` or `deny_args` do not admit is refused whatever the grant says. A lone `*` is accepted in a `Tool(...)` pattern in both lists: an allow is bounded by the ceiling, and a deny of it refuses every call to that program of that entry. In `tools.yaml` a `subcommands` pattern stays strict, and a `deny_args` entry is a literal or a literal prefix ending in `*`; a lone `*` there is refused.
- **Per role.** For people, a role holds `Tool(...)` grants under `permissions:` in `authz.yaml`; no other capability is accepted there: one refuses the whole `authz.yaml`, and the refusal names the role. The role's allows join the allow list in force and its denies join the deny list, deny first, so a role's deny beats a site allow.

  ```yaml
  roles:
    user:
      permissions:
        allow:
          - "Tool(github-read gh:pr.*)"
          - "Tool(rust-scratch cargo *)"
        deny:
          - "Tool(github-read gh:pr.checks)"
  ```

  An agent takes tool grants only from its own `/etc/maknae/agents/<id>/policy.yaml` and inherits nothing from a role. An agent's configured call must cite the task it works for; one that cites none is refused (`tool: the agent's request cites no task`). Path grants (`Read(...)`, `Write(...)`) stay role-blind, in the site's `permissions:`. The `tool.invoke` term is a role's own action grant (above); a `Tool(...)` grant decides which calls it reaches.
- **A launch recipe.** A shape, open or positional call that is permitted carries a `tool.launch` obligation, signed by the kernel: the entry, program, mode, rendered argv, the compiled launch shape and the digest of the shape and, for a shape call, of the grammar, the entry's volumes (`volumes.name`, `volumes.access`, `volumes.scope` and `volumes.path`, parallel lists in name order) and its ephemeral paths (`ephemeral.path`, absent when there are none), and per call the workspace with its mask set and directory identity, the task or conversation, the partition a `tasker` volume is kept in (`task.partition`: the cited task's root tasker, or `users/<uid>` for a person's call with no task; absent for an agent's call with no task, so the helper refuses any volume on it), the uid, a single-use invocation id, the decision time (`issued`) and a deadline. The deadline is the earlier of the entry's `lifetime.max` and the command's `timeout`; an entry with neither cannot be launched, and its calls are refused, as are the calls of an entry whose deadline would be more than 24 hours after the decision. Its `shape.sha384` covers the compiled launch shape (the image reference and, when set, its `verify` requirements included) and the argv template but not a slot's constraints, which `grammar.sha384` covers. No proxy identity is in it until #566, and `workspace.root` is absent when the entry's workspace is `none`. The kernel hands it to the runner or the agent's helper on a tool run, and a person's rootless `maknae` hands it to their helper; either verifies the signature, uses each invocation id once and stops the launch at its deadline (#755). A stop of a task, an agent, a user or the site refuses every launch it covers that was decided at or before the stop, across a helper restart; a stopped task's later calls, decided after the stop, launch normally, while a stop of an agent, a user or the site holds every launch it covers until it is released.
- **Request facts.** The facts a `tool.invoke` request carries, which any authorization engine may decide on, are the contract in [tool-request-facts.md](tool-request-facts.md).

**Network sites.** An entry's `network:` is `none` or `{ via: maknae-proxy, sites: [...] }`. A site is one of:

| Written | Reaches |
|---|---|
| `github.com` | that host on ports 443 and 80 |
| `gitea.local:3000` | that host on exactly port 3000 |
| `10.1.2.3`, `10.1.2.3:8443` | that IPv4 address, on 443 and 80, or on the named port |
| `[2001:db8::1]`, `[2001:db8::1]:8443` | that IPv6 address, bracketed, on 443 and 80, or on the named port |
| `"*"`, `"*:8443"` | every host, on 443 and 80, or on the named port |

A port is 1 to 65535, written in decimal digits. Host names are compared without regard to case. In YAML `*` must be quoted (`sites: ["*"]`): unquoted it is an alias, and the file is refused. `*` is the only wildcard: a pattern (`*.github.com`, `github.*`, `a*b`, `**`) is refused. A `*` site reaches what a site that names a host reaches, whether the tool asks for a name or an address: public, private, shared and unique-local addresses, and on a direct route never loopback, link-local (`169.254.169.254` included), unspecified or multicast ones. With `upstream` set in `proxy.yaml` the proxy screens no address, so a `*` or named site reaches whatever the upstream reaches, the upstream host's own loopback and link-local addresses included (§2.10, upstream chaining). When a site other than `*` also allows the target, that site decides how it is screened, whatever the order of the list, so a listed address literal still reaches exactly that address. An entry that holds a credential and has network may not list `*`, because the credential would be released to every server; such an entry is disabled at load (``a credentialed entry may not list the `*` site: its credential would be released to every server``). A `host` with no port means 443 and 80 (80 is new with `maknae-proxy`: a plain `http://` request to the site is forwarded, `ADR-0036` amendment 2026-12-01); name the port when only one is wanted. A site that is an address literal reaches exactly that address; a site that names a host reaches public addresses and, because an administrator named it, private, shared (`100.64.0.0/10`) and unique-local addresses, but never loopback, link-local, unspecified or multicast ones. `maknae-proxy` is the only path: a tool reaches a site only through the proxy and only on a connection `maknaed` decided against the entry's sites (§2.10). Each connection is decided on the entry installed when it opens: removing a site, or disabling or removing the entry, refuses the invocation's next connection to it, though a tunnel already open runs until the invocation's deadline. Sites are compared as written, not by the ports they allow, so narrowing a site's ports (`example.com` to `example.com:443`) withdraws the site entirely from every invocation granted the old form: its next connection to that host is refused on every port, and a new call is granted the new form.

**The tool catalog (`tool.catalog`).** A subject fetches its own catalog with the action `tool.catalog`: each enabled entry its `Tool(...)` grants reach, with the entry's own `subcommands` that some effective allow overlaps and no deny covers, and every forge (§6.6), whether or not one of its entries binds `git`. It never carries an entry's image, isolation, network, volumes, resources, `deny_args` or credential class. The packaged `authz.yaml` grants `tool.catalog` to `admin` and `user`, and every agent holds it through its tasks right (§6.4). It is grantable in `roles:`, and a `subjects:` entry's `actions:` limit refuses it like any other limited term. A contained subject is refused `tool.catalog` and its catalog is empty, and an agent's catalog leaves out every entry whose credential class has no reach check. The catalog is a menu, not a permission: the PDP decides every tool call, whatever the catalog lists.

- **From the CLI.** `maknae tools` prints each entry, then its programs with their subcommands, the granted shapes with their slots, and the open programs, then the forges under `forges:`. It refuses a reply whose bytes do not match the digest the kernel sent.
- **In the Agent Daemon.** The reply to an agent's task claim carries the digest of its catalog. The Agent Daemon fetches the catalog again only when that digest changes, and drops the one it holds when a fetch is refused, or the reply does not match its digest or does not decode.

### 2.9 The board (#695)

The kernel keeps one message board for each person who gives an agent a task, in the `board/` directory beside the task store, sealed under the same key: `/var/lib/maknae/board` on Linux (`StateDirectory=maknae maknae/conversations maknae/tasks maknae/board`), `/usr/local/var/db/maknae/state/board` on macOS, both `_maknae 0700`. A board belongs to the person at the root of a task chain, so every agent working a task for that person is on that person's board, and on no one else's. A post informs and never authorizes: no decision reads a post's text, and a post cannot create a task or widen a grant.

**Records.** Each record is one `.board` file: `post.<uid>.<post id>.board` for a post, `board.<uid>.board` for the board's sequence, its settings and the person's seen mark, and `cursor.<uid>.<agent id>.board` for the place one agent has read to. `<uid>` is the person the board belongs to. A post record holds the post's body and attachments, so the directory holds content. Posts, boards and cursors survive a restart. Every change is written before it is visible, and the kernel answers definitely only when the disk durably agrees.

**At start.** A record that does not decode, is larger than 40 KiB or is misnamed is recorded in the trail, then renamed `<name>.board.quarantine`, never over an earlier one, and is never read again. A board record that is missing, or behind a stored post's or cursor's sequence, refuses the start ([runbook](runbook.md#when-the-board-store-refuses-to-start)).

**The board is off.** An agent's board request proceeds only when the site, the agent and the person who gave its task have each switched the board on. The site switch is `board: { enabled: <bool> }` in `maknae.yaml` (§6.7); it is off when the section is absent. The agent's switch is `board: <bool>` in its `policy.yaml` (§6.4), off when absent, and a reload that changes it applies to the next request. The person's switch is the `enabled` setting of their board, off until the person sets it with `maknae board settings --enabled on` (`board.manage`). Until all three are on, no `board.post` or `board.read` from an agent working that person's task is served, and nothing is stored. The switches are checked in that order, and the first that is off refuses the request: `board off: site`, `board off: agent`, `board off: tasker`. The check and the decision see one installed policy: a request that finds a different policy installed after its decision (by a reload, a live edit, or an accepted baseline applied live), or while a reply's target or a read's page is decided, is refused `board: the policy changed during the request` (`try again`), and nothing is stored. A request citing a task that an agent started on its own is refused `board off: the chain has no tasker`.

**Actions and grants.** The actions are `board.post`, `board.read` and `board.manage`. The shipped `authz.yaml` grants all three to `admin` and `user`; `guest` holds none. An enrolled agent holds `board.post` and `board.read` in its built-in tasks right (§6.4), so its `policy.yaml` cannot deny them, and its role still decides them: a site `authz.yaml` that withholds either from `user` refuses agents too. An agent never reads or posts to a board other than its cited task's. `board.manage` is a person's, on their own board: an enrolled agent is denied it whatever its role or its `policy.yaml` says, and it is not in the tasks right, so a `policy.yaml` may deny it. A person never posts; a person's `board.read` is the listing of their own board below, and a role without it cannot list.

**Managing the board.** `board.manage` is served on the client channel only, in the Control frame class, and acts only on the caller's own board (`users/<uid>`). An enrolled agent is denied it by the decision itself: `agent <id>: board.manage is never permitted to an agent` (for a role of `admin`, `agent <id>: an agent never holds admin`); a request on the agent channel that was somehow permitted is refused `board: only a person manages a board`. `maknae board settings`, `maknae board clear`, `maknae board seen` and `maknae board watch` send it ([runbook](runbook.md#managing-your-board)). It has three operations, and none is gated by the three switches: a person can read and set their settings, clear their board and mark it seen while the site switch is off. The settings have no effect on agents until all three switches are on.
- `settings` reads the person's two settings, or sets them: `enabled` (the third switch) and `report` (`off`, `summary` or `every`, under Reporting below). Both are off until set. A request that carries any other setting is malformed and changes nothing. The reply is the settings as the store now holds them; when it differs from a change asked for, `maknae board settings` prints what the store holds and `maknae: the kernel holds settings other than the ones asked for`, exit 1.
- `clear` removes at most 32 posts a request, lowest sequence first. It skips every post withheld from readers: a held post, a post marked for a hold, a post in its expiry delete and a post past its 7 days. The reply is `{ removed, more }`, where `removed` is the number of posts removed; the client repeats the request while `more` is true. A post that is marked for a hold, or whose author or person is contained, at the moment its removal returns is kept, marked for its hold, and its record written back. A containment that begins and ends during that removal leaves nothing to hold the post, and it is removed.
- A settings write that is not confirmed durable is answered `outcome unknown`. Until the kernel restarts it acts on `enabled` as off if either the old or the new value is off, and keeps the old `report`; that value can be one the person never sent, and a later post may write it to disk. The person sets the settings again.
- A clear whose delete fails is answered `try again`. A delete that is not confirmed durable is answered `outcome unknown`, and the removal is owed ([When the disk misbehaves](runbook.md#when-the-disk-misbehaves)); the trail record names what was removed. A clear is refused while 32 removals or unrecorded notices are outstanding.
- `seen` moves the person's seen mark forward to the sequence it names, clamped to the highest sequence the board has issued; a sequence at or below the mark changes nothing and is answered as done. `maknae board seen` names the newest; a watch names the newest post it printed. The mark is 0 until set, and while it is 0 the board record is stored exactly as before the mark existed. A write not confirmed durable is answered `outcome unknown` and the kernel keeps acting on the old mark; a later post or settings write may then store the old mark again. No agent's place or read depends on the mark.

**Reading the board.** `maknae board` lists the caller's own board, read-only ([runbook](runbook.md#managing-your-board)). It sends a listing request, served on the client channel only, in the Prompt frame class, and decided as `board.read` with the caller's own board (`users/<uid>`); the request carries no board, and the kernel keys it from the caller. A listing request on the agent channel is refused `board: not served on the agent channel`; a person's agent-style read or post is refused `board: not served on the client channel`. The listing is not gated by the three switches.
- Each page holds the newest posts below a place on the board, at most 32 and at most `transport.prompt_max_bytes` less 4096 bytes, held posts included and marked for whom, whatever their age; a post in its expiry delete, or past its 7 days and not held, is not listed.
- Each post is decided on its own as `board.read` through the whole composition, and only a permit releases it: a post denied, or whose own decision is undecided (an indeterminate operand, an obligation the kernel cannot discharge), is left out with no mark, and a reply to it carries no link. A page's posts are decided in one batch under one timeout, so a batch that does not complete refuses the whole listing, as below, and is never answered by leaving posts out.
- A contained person is refused, `subject contained: role=adversary`. A listing whose own request is not confirmed permitted, or whose decisions did not complete (a timeout, the decision breaker, or an accepted baseline applied live while they were made), is refused `board: the decision did not complete`; one during which a new policy is installed, by a reload, a live edit or an accepted baseline applied live (a new principal included), between its own decision and its reply is refused `board: the policy changed during the request`. Both are answered `try again`.
- A listing can ask for only the posts above the person's seen mark (`maknae board --new`); it is decided and recorded as any listing.
- A listing writes nothing: no post, cursor, setting or seen mark changes, and no agent's place moves.

**Reporting.** The person's `report` setting decides what the board reports to them.
- With `report` `summary` or `every`, the kernel's replies to the six requests a person types, `session.new` (the one-shot `maknae -p`) and the task submit, add, status, stop and drop, carry an unseen count: how many posts above the person's seen mark a `--new` listing would release to them, each decided on its own as `board.read`, as a listing decides it. It is counted on the client channel only, for the caller's own board, and needs the caller's `board.read`. At most 32 posts are considered; when more are above the mark the reply says only that there are more than 32. The task list, collect and agent list replies carry none, and with `report` `off` no reply carries it.
- The count is made after the request's own decision, its work and its audit record, and any failure leaves it out, so it never fails or changes the request. It costs at most 33 decisions, under a breaker of its own that every person shares: before it trips, a reply may wait at most one 5 s decision bound for the count; three timed-out counts in a row trip it, and then no reply carries a count until a probe after 30 s succeeds. The client waits one 5 s stage longer for those six replies. The count is not recorded in the trail.
- `maknae board watch` reads `report` at its first check and then whenever its next check would come more than a minute after the last read, so a change applies to every check a minute or more after it, and the watch ends when it is `off`; `summary` prints counts by author and kind, `every` each new post ([runbook](runbook.md#managing-your-board)).

**Bounds.**

- A post, body and attachments together, is at most 32 KiB; a larger one is refused, never cut. A post names at most 8 agents and carries at most 8 attachments, each with a label of 1 to 64 bytes.
- A post is refused `board full` when the board already has 1024 posts that are not held, and `author at cap` when its author already has 128 posts on the board; nothing is removed early. Posts held for containment count toward their author's 128, not the board's 1024. The 1024 cap applies only when a post is admitted: releasing held posts, or a containment lifted before its holds are written, can leave a board above 1024 live posts. The overall bound is 128 posts per author.
- A read returns at most 32 posts and at most `transport.prompt_max_bytes` less 4096 bytes. It decides at most the posts on the board when it was admitted, in batches of 32; a post written during the read is for the next one.
- The kernel keeps every record in memory: at most 128 posts for each distinct author that has ever posted on a board (4 MiB at the maximum post size), held posts included. A held post is kept until released, including the posts of agents since de-enrolled.

**Retention.** A post is removed once it is 7 days old, by the task sweeper (every 60 seconds), recorded first. A post is not returned after 7 days, whether or not the sweep has removed it, and an acknowledgement of it then moves nothing; the sweep removes it from disk within its next pass. A read walks the board in order: a post that is withheld from an agent when a later post is sent to it may be passed by that later post's acknowledgement, whenever the withholding ends, and a post that becomes live during a read below a post about to be sent is delivered before it. An agent's place moves only when it acknowledges a post it was sent, so an agent behind posts withheld from it decides them again on every read, at most the board's posts each time. A cursor is removed at the sweep after its agent is no longer enrolled, unless the agent is enrolled again by then. A post held for containment is neither removed nor expired until it is released, and a post whose author or person is contained when the sweep reaches it is held instead of removed.

**Containment.** When a person is contained, every post on their board is held for them; when an agent's account is contained, every post it wrote is held for that account. A held post is never delivered to an agent; the person still lists it, marked held, whatever its age, until it is released. Lifting the containment releases none of them; an administrator releases the held posts with the held tasks ([runbook: Release held tasks](runbook.md#release-held-tasks)). The trail's records of the board are in the [runbook](runbook.md#the-board).

---

### 2.10 `proxy.yaml` (#566)

`<config-dir>/proxy.yaml` is read by `maknae-proxy` alone, at start (`/etc/maknae/proxy.yaml`; `maknae-proxy --config <path>` names another). `maknaed` does not read it. It is a standalone document: it must be a regular file owned by root and not writable by group or other (packaged `0640 root:_maknae-proxy`; the account reads `/etc/maknae` through an ACL entry). It is read once; restart the proxy to apply an edit. A key the parser does not read refuses the load, as does a missing required key, and the proxy refuses to start with `maknae-proxy: refusing to start: ...` naming the key. It sets no default for a bound: every value below is a site's choice, and the shipped file's values are starting points that **have not been measured**.

```yaml
listen:
  - "127.0.0.1:9797"
  - "[::1]:9797"
kernel_socket: /run/maknae/proxy.sock
bounds:
  head_read_ms: 10000
  head_max_bytes: 65536
  head_max_count: 100
  decide_ms: 12000
  challenges: 1
  resolve_ms: 5000
  connect_ms: 10000
  chain_ms: 15000
  upstream_head_ms: 30000
  idle_ms: 300000
  stall_ms: 60000
  lifetime_ms: 3600000
  drain_ms: 10000
  copy_buffer: 16384
  linger_ms: 1000
  lingering: 64
capacity:
  peer_total: 1024
  per_peer_ip: 1024
  total: 4096
  per_subject: 64
proc_net_max_bytes: 4194304
# upstream:
#   host: proxy.corp.example
#   port: 3128
#   attribution_header: X-Maknae-Attribution
```

| Key | Type, unit | Required | Meaning |
|---|---|---|---|
| `listen` | list of `address:port` strings | yes, at least one | Where the proxy accepts. **Loopback only:** only `127.0.0.1` and `::1` are admitted, and anything else (a LAN address, `0.0.0.0`, `::`) refuses the load. Port 0 and a repeated entry refuse the load. IPv6 is bracketed. `maknae.yaml`'s `web.proxy` must name one of these addresses (§6.9). |
| `kernel_socket` | absolute path | no | The socket `maknaed` answers on. Defaults to the platform path (`/run/maknae/proxy.sock`; `/usr/local/var/run/maknae-proxy/proxy.sock` on macOS). It must be the path `proxy.socket_path` gives `maknaed` (§6.8), and the socket's listener must be the account `_maknae` or root, which the proxy checks before it serves. |
| `bounds.head_read_ms` | milliseconds | yes | Time to read a request head. |
| `bounds.head_max_bytes` | bytes | yes | Largest request or response head. The engine refuses a value below 8192. |
| `bounds.head_max_count` | count | yes | Header-count limit. The engine refuses a value above 6400. |
| `bounds.decide_ms` | milliseconds | yes | Time `maknaed` has to answer a decision. A slower answer, or none, refuses the connection `503`. **Set it above 10000**, `maknaed`'s own bound on one answer (5 seconds to decide and 5 to record the connection); at or below it, `maknaed` can record as `admitted` a connection the proxy has already refused `503` (ADR-0036 amendment 2026-12-01, statement 11). The shipped value is 12000. |
| `bounds.challenges` | count | yes | `407` challenges allowed per connection. **Zero is allowed** and means no retry: a client that sends no credential with its first request is refused and not re-challenged. Git's `anyauth` needs at least 1. |
| `bounds.resolve_ms` | milliseconds | yes | Time for name resolution. |
| `bounds.connect_ms` | milliseconds | yes | Time for the whole connect stage. |
| `bounds.chain_ms` | milliseconds | yes | Time for the `CONNECT` handshake with the upstream proxy. Required; it has no effect without `upstream`. |
| `bounds.upstream_head_ms` | milliseconds | yes | Time to read an upstream response head. |
| `bounds.idle_ms` | milliseconds | yes | Idle time after which a relay closes. |
| `bounds.stall_ms` | milliseconds | yes | Time a single direction may make no progress. |
| `bounds.lifetime_ms` | milliseconds | yes | Longest life of one relay. An identity's expiry closes its tunnels sooner. |
| `bounds.drain_ms` | milliseconds | yes | Time for in-flight work at shutdown. |
| `bounds.copy_buffer` | bytes | yes | The relay's copy buffer. |
| `bounds.linger_ms` | milliseconds | yes | Time a refused connection may linger before it closes. |
| `bounds.lingering` | count | yes | Most refused connections lingering at once. |
| `capacity.peer_total` | count | yes | Connections admitted at once, all peers, counted from accept, before the identity is read, until the connection closes. A connection holds up to about four descriptors, so set `LimitNOFILE` above about four times this (see the runbook). |
| `capacity.per_peer_ip` | count | yes | Connections admitted at once from one client address, before the identity is read. The proxy listens on loopback, where every local process shares one address, so this is a host-wide limit rather than a per-client one; it ships equal to `peer_total`. Any local user can hold these slots (ADR-0036 amendment 2026-12-01, statement 11). |
| `capacity.total` | count | yes | Tunnels held at once, after `maknaed` admits them. Each tunnel also holds a connection slot, so at most `peer_total` are ever held. |
| `capacity.per_subject` | count | yes | Tunnels held at once under one subject, so one subject cannot hold all of `total`. |
| `proc_net_max_bytes` | bytes | yes | The most the proxy reads of each of `/proc/net/tcp` and `/proc/net/tcp6` to find a client's owner. It stops at the connection's row; a connection with no row within this bound in either table is refused `503`. |
| `upstream` | mapping | no | The one upstream proxy every admitted request is chained through. Absent, every request goes straight to its target. Any key other than the three below refuses the load. |
| `upstream.host` | string | yes, in `upstream` | A host name or an IP address. Write an IPv6 address without brackets (`2001:db8::3`); a bracketed one refuses the load. |
| `upstream.port` | integer | yes, in `upstream` | 1 to 65535. |
| `upstream.attribution_header` | header name | no | The header that carries the attribution on the chained leg. Absent, none is sent. A name that is not a valid header name, or one the engine reserves (`Host`, `Via`, `Forwarded`, `Content-Length` or a hop-by-hop header such as `Proxy-Authorization`), refuses the start, naming the key. |

**Zero.** Every count, size and duration must be a positive integer; zero refuses the load (`'bounds.decide_ms' must not be zero`) except `bounds.challenges`. Negative and non-integer values refuse it, and so does a duration over the engine's 100-year limit. The `*_ms` values must be at most that, and the engine also checks the limits in the table (`head_max_bytes`, `head_max_count`); a refusal names the `proxy.yaml` key.

**Upstream chaining.** With `upstream` set, the proxy still asks `maknaed` to decide every request and still holds the ticket, but it connects to the upstream instead of the target: a tunnel is a `CONNECT` to the upstream, and a plain `http://` request is forwarded to the upstream in absolute form. The proxy sends no credential to the upstream, and the leg is plain HTTP. With `attribution_header` set, the `CONNECT` and each forwarded request carry that header with `subject=<subject>; invocation=<invocation id>`: the subject is the person's username, or the agent's account for an agent's call, and the invocation id is the one in the `tool.invoke` and connection audit records. It never carries the proxy identity. A copy the client sent is removed first. A subject that cannot be written as a header value (it holds a control or non-ASCII character) sends no header, and the request still goes. A plain `http://` request's destination also receives the header unless the upstream removes it before forwarding, so configure the upstream to drop it on the way out. On a chained route the upstream resolves the target name, so the proxy screens no address: what the upstream reaches, a grant reaches, internal hosts included. A ticket revoked or expired between the decision and the connect still opens the connection to the upstream and sends its `CONNECT`; the relay is cut when the revocation fires. The value crosses the network in clear text, so trust the header only from the proxy's host, which is the upstream's configuration (ADR-0036 amendment 2026-12-07, residuals C1 to C5). An upstream `407`, or on a tunnel any answer other than `2xx`, refuses the request `502` (`refused: chain` in the connection record), and a tunnel the upstream does not answer within `chain_ms` is refused `504`. An upstream the proxy cannot connect to refuses the request `502` (`refused: connect`), or `504` past `connect_ms` (see the runbook).

### 2.11 `launch.yaml` (#806)

`/etc/maknae-launch/launch.yaml` holds the site settings of the launch helper, `maknae-launch`, the per-uid process that starts tool containers as rootless Podman containers: a person's for their `maknae`, and an agent's on the kernel's order. The `maknae-launch` package installs it (runbook chapter 6), and the path is compiled into the helper and `maknaed`. It is read by the helper at each start and again at each launch. An edit to `registries` or `images` applies from the next launch, which also runs the cosign version check and warns about each insecure registry entry from that read; an edit to `swap` or `runtime` applies only when the helper restarts. A file the helper refuses at a launch refuses that launch, as does a file that existed when the helper started and is missing at the launch (a missing file at start is the default); the helper logs `maknae-launch: launch refused: launch.yaml: <reason>`. `maknaed` mints each pull identity's sites from its own read of the file, so an edit to `registries` or `images.lookaside` that adds an endpoint on a port other than 443 or 80 is reachable only once `maknaed` has been reloaded as well (`sudo systemctl reload maknaed`). `maknaed` reads it too, with the same parser, at start and on each `SIGHUP` reload, for the endpoints a launch's pull identity may reach (§6.8): a file it refuses stops `maknaed` from starting, or refuses the reload and keeps the previous file's settings. It is a standalone document: it must be a regular file owned by root and not writable by group or other, and the helper's uid must be able to read it, `/etc/maknae-launch` included. It holds no secret, and the package installs it `root:root 0644`, kept on upgrade. A missing file is the default; a file the helper cannot read, or one that does not parse, refuses the start.

```yaml
schema_version: 1
swap:
  allow_unencrypted: false
images:
  signature: true
  sbom: true
  keys:
    - { path: /etc/maknae-launch/keys/site.pub, format: cosign }
    - { path: /etc/maknae-launch/keys/redhat.gpg, format: gpg }
  lookaside:
    registry.access.redhat.com: https://access.redhat.com/webassets/docker/content/sigstore
runtime:
  mode: rootless
  landlock: required
  oci_runtime: crun
  oci_runtime_path: /usr/bin/crun
  conmon: /usr/bin/conmon
  helper_binaries: /usr/libexec/podman
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | integer | yes | Must be `1`. |
| `swap` | mapping | no | Absent, every key under it takes its default. |
| `swap.allow_unencrypted` | boolean | no, default `false` | Admits a host with an unencrypted swap device. With `false`, the helper refuses to start while any active swap device is unencrypted (the rule is in the runbook, [Install the launch helper](runbook.md#chapter-6--install-the-launch-helper-806-to-809), step 5). With `true`, it starts and logs `maknae-launch: warning: swap <device> is not encrypted; /etc/maknae-launch/launch.yaml swap.allow_unencrypted admits it` for each such device, at every start. It does not let a tool's memory swap: both helper units set `MemorySwapMax=0`, and a rootful launch's cgroup has `memory.swap.max` 0, whatever this key says. |
| `images` | mapping | no | Absent, every key under it takes its default. |
| `images.signature` | boolean | no, default `true` | Requires every tool image to carry a signature made by one of `images.keys`. With `false`, an entry's own `image.verify.signature: required` still requires one. |
| `images.sbom` | boolean | no, default `true` | Requires every tool image to carry an SPDX or CycloneDX attestation signed by one of the `cosign` keys in `images.keys`. With `false`, an entry's own `image.verify.sbom: required` still requires one. |
| `images.keys` | list | no, default empty | The site's image keys, each `{ path, format }`. `path` names a file directly in `/etc/maknae-launch/keys/` (any other path refuses the file: `'images.keys' path '<path>' is not a file directly under /etc/maknae-launch/keys/`); the file and every directory above it must be owned by root and not writable by group or other, with no symbolic link on the path, and the file at most 1 MiB. `format` is `cosign` (a cosign public key, for signatures and attestations) or `gpg` (a GPG public key or keyring, binary or armored, for GPG simple signing, the signature check only). A private key of either format is refused at start. |
| `images.lookaside` | mapping | no, default empty | Per registry host (`host` or `host:port`), the `https://` URL of the GPG simple-signing lookaside store its signatures are read from. Any other scheme refuses the file, and so does `index.docker.io`, which Podman reads as `docker.io`. It applies to `gpg` keys. |
| `runtime` | mapping | no | Absent, every key under it takes its default. |
| `runtime.mode` | string | no, default `rootless` | `rootless` or `rootful`. With `rootless`, the helper runs each tool under its own uid's rootless Podman, and refuses to start on a host whose `/proc/sys/user/max_user_namespaces` is `0` or absent: `user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful in /etc/maknae-launch/launch.yaml`. With `rootful`, no launch helper runs: it refuses to start with `runtime.mode is rootful in /etc/maknae-launch/launch.yaml; maknae-tool-run starts every launch there, so no launch helper runs`, and the kernel orders each launch from `maknae-tool-run` (runbook chapter 6, step 13). In either mode a helper running as root refuses to start. Any other value refuses the file: `'runtime.mode' must be rootless or rootful`. |
| `runtime.landlock` | string | no, default `required` | `required` or `recorded`. Every tool runs under `maknae-confine`, which applies a Landlock ruleset and a seccomp filter before it starts the tool (runbook chapter 6, step 7). The ruleset uses Landlock ABI 6 (`landlock`, `refer`, `truncate`, `tcp`, `ioctl_dev`, `scoping`, by the ABI each arrived in). With `required`, a launch on a kernel without all of them ends not started, and the helper's journal says `maknae-launch: launch <id> refused: this kernel's Landlock ABI <n> lacks <feature>, which the ruleset requires`. With `recorded`, the launch runs without that feature and every later one, and the journal says `maknae-launch: launch <id>: runtime.landlock is recorded: this kernel's Landlock ABI <n> lacks <feature>, so the tool runs without it and what follows it`. Any other value refuses the file: `'runtime.landlock' must be required or recorded`. It applies from the next launch. |
| `runtime.oci_runtime` | string | no, default `crun` | The OCI runtime's name in Podman's generated `containers.conf`: `a`-`z`, `0`-`9`, `_` and `-`, at most 32, starting with a lowercase letter or digit. |
| `runtime.oci_runtime_path` | path | no, default `/usr/bin/crun` | The OCI runtime's program. |
| `runtime.conmon` | path | no, default `/usr/bin/conmon` | Podman's container monitor. |
| `runtime.helper_binaries` | path | no, default `/usr/libexec/podman` | Podman's helper-binaries directory. The DEB's shipped file sets `/usr/lib/podman`, where Debian's Podman keeps it. |

The three `runtime` paths are absolute, without an empty, `.` or `..` component. At every start the helper refuses one that is not owned by root or is writable by group or other, and the same for every link on the way to it and every directory above them (`the runtime path <path> cannot be trusted (…)`). They are the paths the helper writes into Podman's generated `containers.conf`, not programs it starts: Podman and cosign are always `/usr/bin/podman` and `/usr/bin/cosign`. catatonit is not a setting, because Podman looks for it only at `/usr/libexec/podman/catatonit` and `/usr/bin/catatonit`; the helper checks the one Podman will run by the same owner rule.

Any other key, at the top level, under `swap`, `images`, an `images.keys` item, `runtime` or `registries` (below), refuses the file, as do an `images.keys` `format` other than `cosign` or `gpg`, a `schema_version` other than the integer `1`, and a value of the wrong type. The helper then prints `maknae-launch: refusing to start: …` with the reason.

A launch pulls its image, by digest, into the helper's image store under a signature policy written for that launch alone, so a check one launch requires is never waived by another launch of the same repository. The pull re-evaluates that policy against the image's manifest signature even when the image is already in the store, and an unsigned image in the store is refused once a check is on; the layers already stored are not read again, and a process of the helper's own uid can change them (ADR-0036, amendment 2026-12-09, statement 15). An image's `image.ref` must name its registry and its digest, and the helper's `registries.conf` searches no registry. Each key format has its own policy, and the pull is tried under each in turn: the first that passes accepts the image. A key file is read again for every launch that requires a check. A `gpg` key verifies only images from a registry named in `images.lookaside`.

A cosign signature must be in the `sha256-<digest>.sig` attachment Podman reads, and an image signed in cosign 3's default bundle format is refused. With Podman 5.8.2 and cosign 3.1.6, the versions tested, sign and attest with all three of these flags:

```sh
cosign sign --key site.key --use-signing-config=false --tlog-upload=false --new-bundle-format=false <registry>/<repository>@sha256:<digest>
cosign attest --key site.key --type spdxjson --predicate sbom.spdx.json --use-signing-config=false --tlog-upload=false --new-bundle-format=false <registry>/<repository>@sha256:<digest>
```

cosign marks all three flags deprecated, and `--new-bundle-format` is documented as becoming the only format, so a later cosign may no longer write what the helper's Podman reads. The SBOM check runs `cosign verify-attestation` with each `cosign` key in `images.keys`, for `spdxjson` and then `cyclonedx`, keys only: it never reads a transparency log or a certificate authority, and in the one observation made (cosign 3.1.6 against a plain registry on loopback) it connected to nothing else. cosign's cloud keychains (for GCR, ECR and ACR) may contact other endpoints. A launch whose image fails a required check, or whose required check has no key in `images.keys` that can make it (the SBOM check needs a `cosign` key), ends not started (`Image`). The pull and both checks go through `maknae-proxy` (below).

At every start in `rootless` mode the helper refuses a host whose `user.max_user_namespaces` is `0`, or that lacks rootless Podman `5.4.0` or later (a pre-release of `5.4.0` refuses; any later release starts), subordinate id ranges for its uid in `/etc/subuid` and `/etc/subgid`, `catatonit` at `/usr/libexec/podman/catatonit` or `/usr/bin/catatonit`, cgroup v2 with a delegated subtree, `cosign` `2.5.0` or later, in major version 2 or 3, while the SBOM check is on (and, when `images.keys` holds a `cosign` key, any installed `cosign` older than `2.5.0` or of another major version; a `cosign` that reports no release version, as Debian's 2.5.0 reports `devel`, starts with a warning), an admissible `/etc/containers/registries.conf.d` (only an `[aliases]` table is admitted), or the account `_maknae-proxy` (`the account _maknae-proxy does not exist; every launch pulls through maknae-proxy`); a helper running as root, or a Podman that reports itself rootful, is refused. These are the checks of `runtime.mode: rootless`; with `rootful` the helper runs none of the Podman, cosign, cgroup, catatonit and registry drop-in checks, and checks only its runner socket. In either mode, each check that is turned off (`images.signature`, `images.sbom`, `swap.allow_unencrypted`) and each registry endpoint pulled from without TLS verification is warned about at every start. The runbook's chapter 6, step 9, lists the fixes.

The override accepts that a credential the helper holds can reach the swap device in clear text. Prefer removing the swap device, or making it zram or dm-crypt, to setting it.

The helper's trust inputs are not in this file. An agent's helper reads the agent's client file and the CA pin under `/etc/maknae`, as `maknae-agentd` does. A person's helper reads `~/.maknae` under the home in the person's passwd record (§6.1.2), and does not read `MAKNAE_CONFIG_DIR` or `$HOME`.

**Pulls go through `maknae-proxy`.** For every local launch, `maknaed` mints a pull identity beside the launch: the same subject, uid and deadline, with the site `*` plus the `host:port` of each endpoint below whose port is not 443 or 80, and of the ref's own registry and its `images.lookaside` URL when either names such a port. No list of public registry or blob hosts is kept anywhere: the image is pinned by digest in the signed entry and checked by signature and SBOM. The helper sets `HTTPS_PROXY` and `HTTP_PROXY` (and the lower-case pair) to `http://maknae:<pull identity>@<proxy.address>`, with an empty `NO_PROXY`, for the pull and for cosign only; the pull identity never enters the container. `proxy.address` comes from `maknae.yaml` (§6.8), signed into the launch; it must equal one of `proxy.yaml`'s `listen` entries (the shipped `127.0.0.1:9797`), and before using either identity the helper checks that the listener there belongs to `_maknae-proxy`. The helper never reads `proxy.yaml`. `maknae-proxy` decides each pull `CONNECT` while the entry is installed with the same `image.ref`, against the pull identity's own sites, and records it with `origin: pull`.

**`registries`.** A site can mirror registries and rewrite repository paths, at the level of RKE2's `registries.yaml`, without editing any `image.ref`:

```yaml
registries:
  disable_default_endpoint: false
  mirrors:
    docker.io:
      endpoint:
        - "https://harbor.lab.example:5000"
      rewrite:
        "^library/(.*)": "dockerhub/library/$1"
    "*":
      endpoint:
        - "https://harbor.lab.example"
  configs:
    "harbor.lab.example:5000":
      tls:
        insecure_skip_verify: false
```

| Key | Meaning |
|---|---|
| `mirrors.<registry>.endpoint` | The endpoints tried for that registry, in order: `https://` or `http://`, a host with an optional port, and an optional path of `/v2` or nothing; no user, query or fragment. |
| `mirrors.<registry>.rewrite` | Regular expressions over the repository path (not the tag or digest), tried in file order; the first whose replacement changes the path is applied, replacing every match of it in the path, as k3s does, with `$1`, `${1}` and `$$` in the replacement. A rewrite that matches but leaves the path unchanged does not count: the next one is tried. A rewrite that leaves an empty or invalid path skips that mirror's endpoints for the ref. |
| `mirrors."*"` | The mirror of every registry with no entry of its own. A registry's own entry wins whole; the two are never merged. |
| `configs.<host[:port]>.tls` | `insecure_skip_verify` only. `ca_file`, `cert_file` and `key_file` are refused (`... is not a site setting`): a registry's CA is installed in the host's system trust store, which Podman and cosign verify against, and a registry client certificate is the person's or agent's own credential (#765). `"*"` applies to a host with no entry of its own. `insecure_skip_verify: true` refuses the file when the entry applies to any `https://` endpoint, the registry's own default included unless `disable_default_endpoint` removes it, because Podman would then also pull from that endpoint over plaintext HTTP: install the registry's CA in the host trust store, or name the endpoint `http://`. Unlike RKE2, the key cannot turn off certificate verification for an `https://` endpoint. |
| `disable_default_endpoint` | For a registry with a `mirrors` entry (including through `"*"`), the registry itself is never tried, only its endpoints. Registries with no entry are pulled from as written. |

`maknaed` and the helper read this section with the same parser and resolve each ref with the same function. The helper renders it for the one ref each launch pulls: one `[[registry]]` for that repository with its mirrors in order, marked `blocked` when the default endpoint is disabled, so a pull never falls back to the registry when every mirror fails. It writes no `certs.d`. The signature policy stays keyed to the ref's own name, so a mirror cannot change what is verified: an image served from a mirror must carry a signature made for the upstream name (`cosign sign --sign-container-identity docker.io/library/alpine ...`). cosign verifies at each endpoint in turn against the host's CA store; it does not read `registries.conf`, so the mirror must serve the signature and attestation attachments (`sha256-<digest>.sig` and `.att`) itself: a pull-through cache that does not fetch them fails the checks, and the attachments must then be replicated to it. An `http://` endpoint is allowed and warned about at every helper start and at every launch: `maknae-launch: warning: /etc/maknae-launch/launch.yaml registries: <entry> is pulled from without TLS verification`.

- A `mirrors` or `configs` key is compared in one canonical form: lower case, no trailing dot, `:443` dropped, no leading zero in a port. A key in another form refuses the file, and two keys that are one name are refused as given twice. An `image.ref` must already be in that form: `quay.io:443/a/b` is refused, in `tools.yaml` and by `maknaed` and the helper, because Podman matches the rendered `[[registry]]` prefix by its literal spelling. An endpoint URL keeps `:443`, so `https://h:443` is an endpoint distinct from the default `h`.
- `docker.io` is the registry name of Docker Hub, and `index.docker.io` is refused, in a ref and in a key. `registry-1.docker.io` is a different registry name, so `mirrors."docker.io"` does not apply to a ref written with it.
- A loopback registry (`localhost`, `127.0.0.0/8`) is refused in a ref, a key and an endpoint (`... is loopback, which is not reached through maknae-proxy`), because Podman and cosign would reach it without the proxy.
- `configs.<host>.auth` is refused by name: registry credentials are not read from `launch.yaml`; an entry's `image.credential` (§2.8) is the login, and it is sent to the ref's own registry only. A mirror endpoint that needs a login has no credential (#765).
- Host `/etc/containers/certs.d` and `/etc/docker/certs.d` still apply, because Podman reads them: they can only add trust, and they are root-owned.

### 2.12 `external.yaml`

`/etc/maknae-external/external.yaml` holds what every program needs of the [`tls` section](#610-the-tls-section), in a file every account can read. Edit `tls` in `/etc/maknae/maknae.yaml`, never this file: `maknae first-start` writes it from the `tls` section of the configuration `maknaed` reads, at every boot and when you run it ([runbook, Change the TLS settings or the internal CA](runbook.md#change-the-tls-settings-or-the-internal-ca)). It writes the whole file as a new one renamed over the old, so a program starting at that moment reads one or the other. It compares what the file holds with what it would write and never parses it: one that is missing, cut short, of an old shape, edited by hand, or with another mode, owner or group is written again. A `tls` section it refuses, and `ca: cert_manager` on either side, stop it with nothing written. When `maknae.yaml` or `config.d` cannot be read or parsed, or `maknae.yaml` is missing, it leaves the copy as it is and exits 10, which the boot unit counts as success, when the copy and the files first start writes with it are all in place, and otherwise refuses with nothing written ([runbook, When it runs](runbook.md#when-it-runs)). A `maknae.yaml` with no `tls` section is the defaults. It has two sides:

- `tls.external` sets the TLS profile of every connection Maknae's own programs make to a service outside it: Vault, the model providers, the forges and the web. One setting covers them all, Vault included; there is no setting per destination. It does not reach the TLS of other programs: Podman and cosign, which pull and check container images, and the tools an agent or a person runs.
- `tls.internal` names the internal CA, profile and curve refusal. Each program that reads the file checks them, and builds every connection to another of Maknae's components under them ([6.10](#610-the-tls-section)): `cnsa2` with the 256-bit curves refused unless the file says otherwise.

```yaml
tls:
  internal: { ca: maknae, profile: cnsa2, refuse_256_bit_curves: true }
  external: { profile: preferred, refuse_256_bit_curves: false }
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `tls.internal.ca` | string | yes; ships as `maknae` | `maknae`, `vault` or `cert_manager`. |
| `tls.internal.profile` | string | yes; ships as `cnsa2` | `cnsa2`, `preferred` or `fips1403`. |
| `tls.internal.refuse_256_bit_curves` | boolean | yes; ships as `true` | `true` or `false`. |
| `tls.external.profile` | string | yes; ships as `preferred` | `preferred` or `fips1403`, the crypto-profile profiles of those names. `fips1403` also offers TLS 1.2, its four ECDHE suites and the RSA PKCS#1 v1.5 handshake signatures. Any other name, `cnsa2` included, refuses the file: ``tls.external.profile: not one of preferred or fips1403``. |
| `tls.external.refuse_256_bit_curves` | boolean | yes; ships as `false` | With `true`, a connection offers no P-256 or X25519 key exchange and accepts no P-256 or Ed25519 signature or certificate key, so a service whose certificate chain uses one is refused before anything is sent. On Linux the refusal covers the whole chain. On macOS it does so for Vault only: for the model providers, the forges and the web, macOS itself checks the chain, so the refusal applies to the handshake and the server's own key but not to a signature by a certificate authority above it. The hybrid post-quantum groups stay. OpenAI, Anthropic, OpenRouter, Mistral, GitHub, npm and Docker's login server refuse a client that offers no P-256, so with `true` they cannot be reached. A value that is not `true` or `false` refuses the file. |

The file must be a regular file owned by root and not writable by group or other. Every package installs it and first start writes it, so an absent file was removed, and is refused like any other: ``<path>: it does not exist; run `sudo maknae first-start`, which writes it again from the tls section of maknae.yaml``. First start does not need it, because it writes it. A file that is there must name all five: an empty file, a missing value, a file that cannot be read, any other key at either level, and a value of the wrong type refuse it. It holds no secret.

Each process reads it once, at its own start: the CLI wherever it reaches the kernel or Vault (`maknae login` and `maknae enroll` included), each Agent Daemon, the Egress Daemon, the forward proxy, both tool runners and every launch helper, a person's and an agent's. Each installs `tls.external` for its connections to services outside Maknae and builds its connections to other components under `tls.internal`. A refused file stops that process from starting, and its refusal names the file and ends ``run `sudo maknae first-start`, which writes it again from the tls section of maknae.yaml``. `maknae first-start` and `maknae ca renew` do not read it: they install `tls.external` from the `tls` section they read. A change takes a restart of each process. `maknaed` reads the file at its start and installs `tls.external` for its connection to Vault, which it opens only when Vault is the internal CA. It builds its own connections under the `tls` section of `maknae.yaml`, and refuses to start on a file it refuses or one that does not hold that section's values (§6.10). `maknae status` prints the sides it started under as `external_at_start     ca=<ca> profile=<name> refuse_256_bit_curves=<true|false>` and `internal_at_start` likewise, or `not reported` from a kernel that does not report them.

### 2.13 `ui.yaml` (#913, #889)

`~/.maknae/ui.yaml` says how your full-screen sessions look. It is optional, and you write it yourself:

```yaml
theme: light
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `theme` | string | no; without it `dark`, or `mono` under `NO_COLOR` | The palette, by name, from the table below. |

| Palette | Look |
|---|---|
| `dark` | Maknae's purple and gold on a dark background |
| `light` | dark text on a light background |
| `contrast` | the strongest contrast: text at 7:1 or more, on black |
| `seoul-night` | deep navy, violet, neon pink and river blue |
| `catppuccin` | soft pastels, after Catppuccin Mocha |
| `gruvbox` | warm and retro, after Gruvbox dark, with three shades lightened so they can be read |
| `system` | the terminal's own 16 colours and its own background; how well it reads depends on the terminal |
| `mono` | no colour; dim, bold and reversed text only |

`/theme` in a session lists the palettes, and `/theme <name>` switches to one until the session ends. It writes nothing to this file.

`NO_COLOR`, set to anything but the empty string, starts a session in `mono`. A palette you name, here or with `/theme`, wins over it.

There is no setting for a single colour or for a width: a session uses the window's whole width. The operator's banner keeps its own colours under every palette and under `NO_COLOR` ([2.7](#27-banneryaml-630)), with one exception on a bare Linux console, below. A terminal that announces 24-bit colour (`COLORTERM` is `truecolor` or `24bit`) gets the palette's exact colours, and any other gets the nearest of the 256.

**A bare Linux console** (`TERM` is `linux`) has 16 colours, so a session loads its palette into them. It puts the console's standard colours back when it ends, is suspended, or is stopped by a signal it handles or a crash. `system` and `mono` load nothing. Three limits:

- What cannot run cannot restore. After `kill -9`, after a `SIGSTOP` from outside until the session is resumed, or when you leave while the console is still taking a screen update (it is held by Scroll Lock, or very slow), the palette stays loaded. `printf '\033]R'; clear` puts the standard colours back.
- The console's standard colours come back, not ones you had loaded yourself: a console does not say what it holds. Use `system` if you load your own.
- Under `system` and `mono`, a banner colour given as `#rrggbb` is shown in the one of the console's eight background colours nearest in hue, because nothing is loaded to hold the exact one: `#007a33` is shown as the standard green, and a very dark colour or one with almost no hue as black or grey. The text on a yellow is black there, because a console's own yellow may be much lighter than the standard one.

The file is read once, when a full-screen session opens. A session without a terminal has no colours and does not read it. **A file that cannot be used never stops a session:** it opens in `dark`, and its first line names the file and the reason, for example `~/.maknae/ui.yaml: no palette is named lilac; there are dark, light, contrast, seoul-night, catppuccin, gruvbox, system, mono. Using the dark palette.` Under `NO_COLOR` it opens in `mono` instead. That covers a name there is no palette for, any key but `theme`, YAML that does not parse, and a file other accounts can read (§2.2).

## 3. Sections and precedence

> **Every section with a parser refuses a key it does not read** (#210), naming the token and the level: `unknown key 'jsonl_pth' in 'audit'`. An ignored key would silently substitute the default for what you wrote — `jsonl_pth` would quietly move the audit sink to `<config-dir>/audit.jsonl`, and `handlng` would hide the whole classification-ceiling block so the instance came up at the system's lowest level — and the direction is not always weaker: `max_connections` defaults to 64 against a ceiling of 4096, so a typo'd raise would land stricter. No single section of this reference lists every key, so the closed sets are listed here (§4 does not enumerate all of `core`; it omits `deployment_id`, which is on every enrolled host):
>
> | section | every key its parser reads |
> |---|---|
> | `core` (own level) | `schema_version`, `deployment_id`, `identity`, `handling` |
> | `core.handling` | `ceiling`, `accreditation_ref`, `policy` |
> | `transport` | `socket_path`, `agent_socket_path`, `max_connections`, `prompt_max_bytes`, `handshake_timeout_ms`, `read_timeout_ms`, `relay_max_launches`, `relay_max_per_uid`. `agent_socket_path` is where a host-mode `maknaed` accepts enrolled agents: `/run/maknae-agent/maknaed.sock` on Linux, `/usr/local/var/run/maknae-agent/maknaed.sock` on macOS. A value in the directory of `socket_path` refuses the configuration. The same `maknaed` also binds `control.sock` in that directory (`/run/maknae-agent/control.sock` on Linux, `/usr/local/var/run/maknae-agent/control.sock` on macOS), with the agent socket's owner, group and mode, for the agents' state polls; it has no key of its own. Each agent holds one session open on it, under the internal profile ([runbook, TLS key exchange](runbook.md#tls-key-exchange)), and `maknaed` ends a session that sends no poll for `max(3 × read_timeout_ms, 15 s)`, so a `read_timeout_ms` under 5 s does not shorten it. An `agent_socket_path` whose file name is `control.sock` refuses the configuration. On Linux `maknaed` also binds the component socket on which a person's rootless launch helper is told what of that person's work is stopped, and acknowledges it, and is sent the kernel's revocation list: `/run/maknae/component.sock` (group `maknae`, mode 0660). Its path is fixed, with no key, because the helper is built with it. A `socket_path` or `agent_socket_path` that names it refuses the configuration; a component socket that cannot be bound is journaled and the daemon serves without it. `relay_max_launches` and `relay_max_per_uid` bound the tool runs whose input and output `maknaed` relays between a front end and the runner or an agent's helper (#874): at most `relay_max_launches` at once on the host, and at most `relay_max_per_uid` for one uid, which is checked first. `relay_max_launches` is 1 or more and defaults to `min(32, max(1, max_connections / 2))`; a value above `max(1, max_connections / 2)` refuses the configuration, so relays never hold the connections that decisions, stops and control polls need. `relay_max_per_uid` is 1 to 4096 and defaults to 4. A run past either bound is refused (`not authorized`), and its `tool.invoke` record names the bound (`the relay budget is spent: relay_max_launches` or `relay_max_per_uid`), posture `unavailable`. `maknaed` locks each relayed run's credentials in RAM until the member takes them, at most 18 values a run of up to 64 KiB each, so the worst case is `relay_max_launches` × 1,253,376 bytes with 4 KiB pages and × 2,359,296 bytes with 64 KiB pages. `maknaed.service` sets `LimitMEMLOCK=80M`, which holds the default 32 on either page size and at most 35 runs with 64 KiB pages; to raise `relay_max_launches` past that, raise `LimitMEMLOCK=` in a drop-in for `maknaed.service` to at least that product. When the limit is lower, `maknaed` journals `maknaed: warning: RLIMIT_MEMLOCK is <limit> bytes, below the <needed> bytes that relay_max_launches = <n> can pin; launches past it are refused` at start and serves, and a run whose credentials cannot be locked is refused. |
> | `audit` | `jsonl_path`, `siem`, `au3_1`, `readers` (§6.3) |
> | `principal` | `name`, `uid` |
> | `vault` | read only by the CLI, in each user's `maknae.yaml`: `url`, `auth`, `kv_mount`, `user_prefix` (`crates/maknae-vault/src/config.rs`, §6.1.2). `maknaed` registers no `vault` section and refuses one: `unknown config section 'vault' in '<file>' (no registered spec)`. The host's `kv_mount` and `user_prefix` live in the `vault` block of `egress-bounds.yaml` (§6.1.3) |
> | `vault.auth` | `type`, `mount` |
> | `providers` (each entry) | `name`, `endpoint`, `models`, `reasoning_effort`, `output_tokens_field` (§6.1) |
> | `forges` (each entry) | `name`, `kind`, `host`, `provider` (§6.6) |
> | `egress` | `socket_path`, `deadline_ms` (§6.2) |
> | `deployment` | `mode`, `account_source`, `directory_canary` (§6.5) |
> | `board` | `enabled` (§6.7) |
> | `proxy` | `socket_path`, `address`, `max_identities`, `max_identities_per_subject` (§6.8) |
> | `web` | `proxy`, `sites`, `max_bytes`, `timeout_ms`, `search` (§6.9) |
> | `web.search` | `engine`, `url` (§6.9) |
> | `tls` | `internal`, `external` (§6.10) |
> | `tls.internal`, `tls.external` | `profile`, `refuse_256_bit_curves`, `ca`, `issuing_ca_file`, `vault`, `cert_manager` |
> | `tls.<side>.vault` | `url`, `ca_file`, `namespace`, `auth`, `pki_mount`, `pki_role` |
> | `tls.<side>.vault.auth` | `type`, `mount`, `role_id` |
> | `tls.<side>.cert_manager` | `url`, `ca_file`, `namespace`, `auth`, `issuer` |
> | `tls.<side>.cert_manager.auth` | `type`, `token_file` |
> | `tls.<side>.cert_manager.issuer` | `name`, `kind`, `group` |
>
> The CLI's own `maknae.yaml` registers `vault`, `transport` and `agent` only (`bins/maknae/src/cli.rs`), so any other section there — a `provider:` block included — refuses every CLI verb with `UnknownSection`. Standalone documents close their keys the same way: `egress-bounds.yaml` (§6.1.3), `providers.yaml` (§6.1.1), `ui.yaml` (§2.13) and `authz.yaml`.
>
> **Two places are deliberately still open** and a key there continues to load: `lake`, which is registered for a forthcoming subsystem and has no parser, and `core.identity`, left as it is by maintainer direction. **Three limits, stated so the note is not read as more than it is.** (1) This closes wrong key NAMES. A key with the right name and the wrong SHAPE is handled per field and NOT uniformly: the bounded numeric and typed fields refuse (`transport: { max_connections: nope }` is `InvalidTransport`), while the shape-TOLERANT ones — `audit.jsonl_path`, `audit.siem`, and `vault`'s `get_str` keys — silently default that one field. That tolerance is a deliberate decision recorded in the parsers. (2) `core`'s own level is checked where the DAEMON consumes it, so a `core` typo in a CLI-side `maknae.yaml` is not caught by this at all — it may surface later as a missing-key refusal, or not at all: an extra `handlng` beside a valid `deployment_id` is simply ignored there, and a misspelled `deployment_id` is reported as a missing `core.deployment_id`. (3) A `core` that is present but not a MAP still boots at the system's lowest level, as `ceiling_from_core` has always documented and a test pins — the sibling sections refuse a non-map, `core` does not, and changing that is a decision nobody has taken. **The check applies to the contribution that WINS precedence** — a `config.d/` member replaces a whole section, so a key in a shadowed block is never read and is not refused. Three checks are the exceptions and read shadowed blocks too: the plaintext-key scan of `providers`, the root `vault` check above, and `principal`, where a shadowed block must not carry an unknown key such as `home`.

A configuration file is a YAML **mapping** whose top-level keys are **sections**. Each
section is owned by one subsystem; a section's value is *conventionally* a mapping, but
**the config loader is schema-agnostic** — it carries whatever `Value` the section
holds and does **not** enforce its shape. The **owning subsystem** validates the
section when it reads it. So a wrong-shaped section (e.g. `core: 1`, `lake: false`)
*loads*; it is caught — or, per §4.1 for a non-map `core`, treated as the Public
baseline — only when its consumer reads it.

- **`core`** is owned by `maknae-config` itself (§4). A non-map `core` value yields no
  `handling` block → the Public baseline (§4.1).
- Every other section is an **extension** owned by a subsystem, which must be
  **registered** before load. An **unregistered** top-level key is a hard error
  (`UnknownSection`) — a typo'd or unknown section never loads silently. (The section's
  *shape* is still the subsystem's to validate.)

### 3.1 Merge and precedence

- **`config.d/` overrides the base**, section by section. For a given section, a
  `config.d/` definition **wins** over the `maknae.yaml` definition.
- **Whole-section replacement, never deep merge.** A winning source supplies the
  *entire* section value; keys are not partially merged. What you read in the winning
  file is the whole section.
- **Ambiguity is an error, not last-wins.** The same section defined in **two
  `config.d/` files** is a hard error (`DuplicateSection`).
- **`core` is base-only.** The `core` section may be defined **only** in `maknae.yaml`;
  a `config.d/` file that defines `core` is a hard error (`CoreOverride`). A dropped-in
  overlay file can never lower the ingest ceiling.
- Overrides are **recorded** (available to the caller for auditing which source won
  each section).

### 3.2 The baseline

Everything in `maknae.yaml` and `config.d/` is the **baseline**: every section, `core` included. `maknaed` keeps the accepted baseline in its kernel graph store, one canonical-JSON value per section with a digest over all of them, and compares the files with it at every start, every applied reload, every `maknae baseline-show` and every `maknae baseline-accept`. A start runs the accepted baseline, never the files as they stand.

**The first start takes the files.** On a fresh install, and on the first start of this version over an existing store, there is no accepted baseline yet: the start takes the files as the accepted baseline with no accept, and records it (`graph.baseline`, reason `baseline seeded from maknae.yaml and config.d (no accepted baseline yet)`). A file that does not validate then refuses to start, as it always has: exit 1 with nothing written to the audit trail, or exit 3 for a `principal` defect and exit 4 for an audit offload refusal, each recorded.

**`audit`, `deployment` and `tls` follow the file at start.** The start runs the accepted baseline with the files' `audit`, `deployment` and `tls` sections in their place, except `audit.readers`, which keeps its accepted value, and records each section that changed (`graph.baseline`, `audit follows maknae.yaml at start`, `deployment follows maknae.yaml at start`, `tls follows maknae.yaml at start`). A change to `tls` needs no accept: run `sudo maknae first-start`, which writes `/etc/maknae-external/external.yaml` and the anchor copies from it, then restart (§6.10). `audit.readers` changes only by an accept, where each account is resolved (§6.3); a readers difference stays in the pending change set, and no restart, a package upgrade's included, folds it into the accepted baseline. That combination is validated as a whole first; if it does not validate, or it moves the audit trail to a file that is not prepared (§6.3), the start runs the accepted baseline unchanged and the files are an invalid change. A reload never applies any of them. `tls` is the exception: when the files parse and their `tls` is refused, `maknaed` does not start, with or without an accepted baseline, so it never runs an accepted `tls` in place of the file's. When the files do not parse at all, the start runs the accepted baseline as before.

**Every other difference is a pending change set.** There is one set per source, and today the only source is the files (`root-file`). The set is the whole difference between the files and the accepted baseline, recomputed every time it is read, so a further edit changes the same set rather than adding another; it is never persisted, and a restart never applies it. It applies only when a granted operator accepts it:

```bash
maknae baseline-show                 # the changed settings, how they apply, and the set's hash
maknae baseline-accept <hash>        # the 96-character hash baseline-show printed
```

`admin.baseline.show` renders each changed setting as `<section>.<path>: <old> -> <new>`, through the same rules as `maknae config-show`: a masked value renders `<value set>`, a missing side `<absent>`, and every change under a withheld setting (`core.handling`, `audit.au3_1`, `lake`) collapses into one line, `a suppressed setting changed (not disclosed)`. The hash binds the accepted baseline and the proposed one, so an accept names exactly the set that was shown: after any edit, or any other accept, the old hash is refused (`baseline accept refused: stale; run maknae baseline-show`) and nothing changes. The full hash appears only in `maknae baseline-show`'s reply; the audit trail carries its first 12 hex digits, and `maknae status` prints only `baseline: 1 pending (live)`, `(restart)` or `(invalid)`, as of the last start, applied reload or accept. `maknae baseline-show` always reads the files afresh.

**An accept runs the start's checks.** The proposed baseline is validated as a start validates it, and in addition each account in `audit.readers` is resolved in the account database (§6.3), a changed `transport.socket_path` is bound and removed again, and, when providers are authorized, a changed `egress.socket_path` is connected to and closed. Any failure refuses the accept, and nothing is written. An accept is refused while a reload holds its turn for more than 5 seconds (`busy; a reload holds the turn`) and while the daemon is stopping or already restarting into an earlier accept.

**What applies live, and what applies by restart.**

| Changed | Applies |
|---|---|
| `principal`, and `providers` while it stays non-empty | **live**: the next decision uses it |
| `audit.readers` | **live**: no restart; `maknaed` reads nothing from it. The grant follows the file: the packages and the runbook's "Grant the declared readers" block read `maknae.yaml`, and the accept records the list and resolves each account (§6.3) |
| everything else, including all of `core.handling`: adding the block, the ceiling and its level, `accreditation_ref` and `policy` (the classification system); every other `core` key, `transport`, `egress`, `forges`, `board`, `proxy`, `web`, `lake`, the other `audit` keys, `providers` going from empty to non-empty or back, and a section added or removed | **by restart** |

A set that contains any restart change applies by restart as a whole. A live accept is persisted, then installed in one step once the decisions in flight have finished; no decision sees part of it. A restart accept is persisted and checkpointed, then `maknaed` stops admitting connections (each is closed unserved, recorded as `connect` denied `draining to apply an accepted baseline`), lets the requests in flight finish under the old baseline, and exits **6**. systemd (`Restart=on-failure`) and launchd (`KeepAlive` with `SuccessfulExit` false) start it again, and the new process runs the accepted baseline. A live accept whose install fails after the persist applies by restart in the same way. A restart accept whose persist fails after admission stopped exits 1, and the supervisor restarts the daemon on the unchanged baseline, with the set still pending.

**An invalid file over an accepted baseline.** The daemon keeps running the accepted baseline, records the files as an invalid change (`graph.baseline`, deny, `baseline change refused: invalid (cause in the journal)`), and refuses to accept it. The validator's cause can quote any configured value, a suppressed one included, so only the journal carries it, verbatim (`baseline change refused: root-file invalid: <cause>`). The same holds for an accept refused as invalid (trail: `baseline accept refused: invalid (cause in the journal)`) and for an accepted baseline that cannot start (trail: `accepted baseline cannot start (cause in the journal)`). A start refused before any baseline was accepted still records the validator's text in the trail. `maknae baseline-show` prints `state invalid` and does not repeat the cause, because its reply reaches every grantee of `admin.baseline.show`. Fix the files; the next start, applied reload or `maknae baseline-show` sees the change.

**An accepted baseline that no longer starts.** If the accepted baseline itself stops validating on this host (an account, a socket directory or `egress-bounds.yaml` changed under it), the start refuses with `accepted baseline cannot start: <cause>` in the journal; the trail's record of it omits the cause. Root replaces the accepted baseline from the files with a reseed: runbook, "The accepted baseline cannot start".

---

## 4. The `core` section

`core` holds Maknae-wide settings. Today the security-bearing piece — the
**classification ceiling** — is typed and validated; the rest of `core` is carried
verbatim for its consumers.

```yaml
core:
  schema_version: 1
  identity:
    instance_id: "maknae-prod-1"
    name: "Maknae — Prod"
    domain: "DoD DevSecOps"
    urn_root: "urn:maknae"
  handling:
    ceiling:
      classification: "UNCLASSIFIED"
      sci: false
      releasable_to: []
      cui_permitted: false
      cui_categories_permitted: []
      dissemination_permitted: ["Distribution Statement A"]
    accreditation_ref: null
    policy: US
```

- **`schema_version`**, **`identity`** (`instance_id`, `name`, `domain`, `urn_root`) —
  carried as-is (the shape is shared with, and inherited by, the lake — see §5). Not
  yet type-validated by Maknae.
- **`handling`** — the classification ceiling (§4.1), the one block Maknae type-reads.

### 4.1 The classification ceiling (`core.handling`)

The ceiling governs the coarse **ingest gate**: whether this Maknae instance may reach
past the *public* gate. The vocabulary is reused **verbatim** from the lake
(`lake.yaml` / `lake.schema.json`), so the lake and the optional DCS classification
backend read the same declaration — plus one key of Maknae's own, `handling.policy`,
which names the **classification system** the enclave operates under (ADR-0022).

> **How it is read.** Loading the config *directory* carries the `core` section
> verbatim (like any section) — the directory load does **not** itself validate the
> ceiling. At startup the kernel first reads `handling.policy` and selects that system
> from the ones **compiled into the build** (`US`, the default; `AUS`); then it
> validates the ceiling **through the selected system** (`ceiling_from_core`). A name
> the build does not carry refuses boot (`UnknownClassificationPolicy`); config names a
> system, it never adds one. The rule and errors below describe that read; the ceiling
> is then enforced on every content request (the box at the end of this section).

**The rule** (applied when the ceiling is read):

- **Absent → Public.** If `core`, or `core.handling`, is absent, the instance runs at
  the **Public baseline** — reach and ingest *publicly available* information only.
  This is the default deployment state; **you do not need to write it down.**
- **Present → validated.** If `core.handling` is present, it is validated **strictly**
  (below). A conformant block is accepted.
- **Present but invalid → refused.** A present-but-malformed `handling` block is
  rejected when the ceiling is read (`InvalidCeiling`) — the read fails, and the kernel
  refuses to start. It is **not** clamped or guessed. Omit the block for Public; write
  it *completely and correctly* for anything above Public.

**The ingest gate** is a single coarse bit derived from the ceiling:

| Posture | When |
|---|---|
| **`Public`** (reach-only) | the ceiling's **parsed values** equal the baseline |
| **`Gated`** *(the INGEST gate's bit — it has no bearing on the per-request ceiling operand, which reads the level only; see the box below)* | the ceiling differs from the baseline in **any** way — higher, lower, or lateral (e.g. a higher level, CUI, SCI, a releasability set, a non-public *or empty* dissemination, or an accreditation reference) |

The comparison is on the **parsed ceiling values**, not the source text — cosmetic YAML
differences (quoting, whitespace, key order, flow vs. block) that parse to the same
values are still `Public`. The gate is `Public` **iff** the parsed ceiling equals the
baseline; **any** value deviation reads as `Gated` — including a
more-*restrictive*-looking one (an empty `dissemination_permitted`, say). The coarse
bit only answers "is this the wide-open Public default, or has the operator declared
*something else*?"; interpreting *what* was declared (fine-grained lattice/dominance)
is the optional DCS backend's job. The only way to reach `Gated` is a **valid, present**
ceiling whose values differ from the baseline; no absence, typo, wrong type, or unknown
key can widen the gate.

#### `core.handling` fields

The `handling` block is **strict**: exactly the keys below, all required when the block
is present, exact types (this matches the lake's `lake.schema.json`).

| Key | Type | Baseline (Public) | Notes |
|---|---|---|---|
| `handling.ceiling.classification` | string | the selected system's lowest level (`"UNCLASSIFIED"` for `US`) | A **bare level name** of the selected system (below), matched case-insensitively. Not a marking: no caveats after `//`, and `CUI` (a marking's spelling of UNCLASSIFIED) is not a level. |
| `handling.ceiling.sci` | bool | `false` | |
| `handling.ceiling.releasable_to` | list of strings | `[]` | Releasability caveats (e.g. `["REL FVEY"]`). Opaque here; interpreted by DCS. |
| `handling.ceiling.cui_permitted` | bool | `false` | The primary "private-network" switch. |
| `handling.ceiling.cui_categories_permitted` | list of strings | `[]` | Opaque CUI category strings. |
| `handling.ceiling.dissemination_permitted` | list of strings | `["Distribution Statement A"]` | e.g. Distribution Statements. |
| `handling.accreditation_ref` | string or `null` | `null` | Accreditation pointer (ATO reference, etc.). |
| `handling.policy` | string | `"US"` (may be omitted) | The classification **system**: one of the names this build carries. Optional — the one `handling` key that is. |

Recognized **`classification`** values are the selected system's ladder, lowest first
(CUI is the separate `cui_permitted` dimension, not a classification level):

| `policy` | Ladder | Baseline (unmarked) |
|---|---|---|
| `US` (default; shipped in the kernel) | `UNCLASSIFIED` · `CONFIDENTIAL` · `SECRET` · `TOP SECRET` | `UNCLASSIFIED` |
| `AUS` (`maknae-classification-aus`; PSPF Release 2025) | `UNOFFICIAL` · `OFFICIAL` · `"OFFICIAL: SENSITIVE"` · `PROTECTED` · `SECRET` · `TOP SECRET` | `UNOFFICIAL` |

`OFFICIAL: Sensitive` contains a colon, so in YAML it **must be quoted**
(`classification: "OFFICIAL: Sensitive"`); unquoted, the YAML parser refuses the file
before any ceiling code runs (`mapping values are not allowed in this context`).

The kernel maps **nothing** between systems: `PROTECTED` boots an `AUS` enclave and
refuses a `US` one. An `AUS` enclave declares both keys:

```yaml
core:
  handling:
    ceiling:
      classification: PROTECTED
      sci: false
      releasable_to: []
      cui_permitted: false
      cui_categories_permitted: []
      dissemination_permitted: ["Distribution Statement A"]
    accreditation_ref: null
    policy: AUS
```

A level the selected system does not rank — a typo, a caveat-bearing marking, another
system's level — is **invalid** and refuses the load. It never silently becomes `Gated`.
Case variants such as `secret` are accepted.

> **What the ceiling does at runtime (#148 / #154, 2026-09-06).** The declared **level**,
> in the declared **system**, is a mandatory operand of the authorization composition
> (ADR-0008 decision 1; ADR-0022), evaluated on **every** request beside the RBAC baseline,
> deny-overrides. Control-plane verbs (`admin.*`, `liveness.*`, `kernel.*`) are unaffected.
> For every other verb (today `fs.*`, `session.*`, `terminal.*`, `mcp.*`, and any namespace
> added later): content whose marking's **first token** ranks **at or below** the declared
> level flows; content marked **above** it is refused (the deny reason names the operand:
> `ceiling: …`). Caveats after `//` are opaque here and belong to the DCS library. A first
> token of **another** compiled-in system is refused **by name** (`PROTECTED` under a `US`
> enclave: *"a level of the AUS system, not US"*) — the kernel maps nothing between
> systems. **Unmarked content is the system's lowest level** (`UNCLASSIFIED`;
> `UNOFFICIAL` under `AUS`) — at or below every ceiling — so a HomeLab with no `handling`
> block, a small business that declares CUI, and an enterprise that declares SECRET all
> serve their unmarked content out of the box; no labeler is needed for any tier to
> function. A labeler ([#229](https://github.com/darkhonor/maknae/issues/229)) only makes
> *higher* markings expressible. Only `classification` is consulted here: `sci`,
> `releasable_to`, the CUI fields and `accreditation_ref` have **no bearing** on this
> operand (an ATO is a US-government artifact; most deployments will never have one).
> The boot trail records what will be enforced: the `authz` boot record's reason reads
> `authorization composition: maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition; system: US; ceiling: SECRET; sensitive: <n> host entries`,
> where `<n>` is the number of entries in `/etc/maknae/sensitive.yaml`.

---

## 5. The `lake` section

The **`lake`** section configures **Maknae's own** long-term-memory subsystem — a
forthcoming Maknae feature, informed by the design of the standalone knowledge lake but
a **separate product**. Maknae has no `~/knowledgebase`; it does not clone, mount, or
read the standalone lake at runtime — that lake is **prior-art reference only**. This
document is the authority for Maknae's `lake` section.

- Its **classification ceiling** and **identity** come from **`core`** (§4) — one
  declaration.
- Its **lake-specific** settings live in a **`lake`** section:

```yaml
lake:
  in_scope_domains: [...]
  corpus_topology: {...}
  framework: {...}
```

Today the `lake` section is **registered (reserved, inert)** at boot: a present `lake`
block loads and is carried in the document (available to a consumer via the section
accessor), but **nothing reads it yet** — neither the keys nor the shape are validated,
and nothing is forwarded anywhere. The memory subsystem that consumes it lands in a
following cycle; its `in_scope_domains`, `corpus_topology`, and `framework` keys will be
documented in full **in this reference** as that subsystem is built.

`core` is recognized **internally** and must **not** be registered — registering it is
a `ReservedSection` error. The `lake` section, like any extension (§3), is **registered
by the caller** (the kernel, when it is wired); an unregistered `lake` section would be
an `UnknownSection` error.

---

## 6. Extension sections

A section the daemon does not register is `ConfigError::UnknownSection`, which **refuses boot** and names the file it came from: `unknown config section '<section>' in '<path>' (no registered spec)`. The registered set is `crates/maknae-kernel/src/boot.rs`'s `boot_specs()` — `lake`, `transport`, `audit`, `principal`, `providers`, `forges`, `egress`, `deployment`, `board`, `proxy`, `web`, `tls`, plus `core` — so every row below marked Forthcoming or Withdrawn stops the daemon if written, rather than being ignored, and so does a `vault` section: `maknaed` reads no `vault` section, and logs in to Vault only when `tls.internal.ca` is `vault`, with what `tls.internal.vault` names (§6.10). Of the extension sections, `providers` (§6.1), `egress` (§6.2), `audit` (§6.3), `deployment` (§6.5), `forges` (§6.6), `board` (§6.7), `proxy` (§6.8), `web` (§6.9) and `tls` (§6.10) can be configured today.

| Section | Owner | Status |
|---|---|---|
| `authz` | authorization policy *(the config-section registration; the policy FILES `/etc/maknae/authz.yaml` and `/etc/maknae/bindings.yaml` (§2.3) are separate and are enforced per request from a snapshot compiled at start and at `SIGHUP` reload — see the runbook)* | Forthcoming |
| `providers` | the model providers this host authorizes (ADR-0028 decision 1) — **see §6.1** | **Shipped** |
| `forges` | the git servers this host authorizes (#674) — **see §6.6** | **Shipped** |
| `egress` | where `maknaed` finds the egress deputy, and the outer bound on one provider call (#240) — **see §6.2** | **Shipped** |
| `deployment` | the kind of host `maknaed` runs on, and the account-state source it asks (#115) — **see §6.5** | **Shipped**; required |
| `board` | the site switch for the agent message board (#698) — **see §6.7** | **Shipped** |
| `proxy` | where `maknaed` answers `maknae-proxy` (#566) — **see §6.8** | **Shipped** |
| `web` | the `web_fetch` and `web_search` tools: their sites, proxy and bounds (#566) — **see §6.9** | **Shipped** |
| `tls` | the certificate authority and crypto profile of the control plane and of clients — **see §6.10** | **Shipped** |
| `provider` | the single registered provider, replaced by `providers` (#153) | Withdrawn — **writing it refuses boot** |
| `llm` | LLM-provider authentication, replaced by `provider` and then `providers` | Withdrawn — **writing it refuses boot** |
| `channels` | channel/comms adapters (Discord, Matrix, …) | Forthcoming |
| `dcs` | optional DCS classification backend | Forthcoming |

### 6.1 The `providers` section

The OpenAI-compatible model providers this host authorizes, and the models each may be asked for (ADR-0028 decision 1). Each user then chooses, per request, among these in their own `providers.yaml` (§6.1.1); the kernel admits a request only for a provider in this list and a model on that provider's list. Which roles may send content to a provider is decided separately in `authz.yaml` (`roles:` and `destinations:`, destination id `provider:<name>`), see the runbook, Chapter 3 §7.

```yaml
providers:
  - name: openai
    endpoint: https://api.openai.com/v1/chat/completions
    models: [gpt-5.6-luna, gpt-5.6]
    reasoning_effort: none
    output_tokens_field: max_completion_tokens
  - name: local
    endpoint: http://127.0.0.1:8080/v1/chat/completions
    models: [llama]
    output_tokens_field: max_tokens
```

The value is a list of at most **32** entries, and each `name` may appear once (`providers[<i>].name '<name>' is listed more than once`). Each entry has exactly the keys `name`, `endpoint`, `models`, `reasoning_effort` and `output_tokens_field`; any other key refuses with `unknown key '<key>' in 'providers'` — including the singular block's `model`, `key_vault_path` and `key_field` (`crates/maknae-config/src/providers.rs`).

| Key | Required | Accepted |
|---|---|---|
| `name` | yes | 1 to 32 bytes of ASCII letters, digits, `-`, `_` and `.`. It is written into every egress audit record, and the user's `providers.yaml` names it. |
| `endpoint` | yes | `https://`, or `http://` **to loopback only** (`localhost`, a loopback IPv4 literal, or a bracketed loopback IPv6). Refused: any other scheme, an uppercase `HTTPS://` (the scheme match is case-sensitive), whitespace anywhere, **userinfo** (`user:pw@host`), an `http://` to a routable address, a port outside 1–65535 or with a leading zero, and a malformed host such as `256.256.256.256` or `api..example.com`. |
| `models` | yes | a list of 1 to 32 model identifiers, each 1 to 128 printable ASCII characters with no whitespace, none listed twice. |
| `reasoning_effort` | no | 1 to 16 lowercase ASCII letters. When set, it is sent as `reasoning_effort` on every request to this provider; when absent, nothing is sent. It is not checked against any provider's list of levels, which differ between providers: a level the provider does not know comes back as the provider's own error. Some models need it: `gpt-5.6-luna` refuses function tools on `/v1/chat/completions` unless it is `none`, answering `400` (#242). |
| `output_tokens_field` | no | `max_completion_tokens` (the default, and OpenAI's current name) or `max_tokens` (the older name, which some OpenAI-compatible servers still require). It names the request field the deputy sends a user's `output_tokens` under (§6.1.1); without one, neither field is sent. A provider that rejects the name answers `400`, and the deputy's journal carries the provider's reason (§6.2). |

A malformed entry refuses boot with `InvalidProvider`, which reads `invalid provider config: <reason>` and names the entry by index, for example `invalid provider config: providers[0].endpoint must be an https:// URL (http:// is permitted to loopback only)`.

- **No providers is a valid state.** An absent section, or `providers: []`, boots, and `egress-bounds.yaml` is then not read unless a `forges:` entry observes reach (a GitHub forge, §6.1.3). Every prompt is then refused by the kernel: the administrator's `jq` over the audit trail shows the reason `no model access: no providers are authorized on this host`, while the user sees only `maknae: stopped: ` followed by the CLI's generic refusal text (§6.1.1). A `providers:` key with no value (YAML `null`) is not the same thing and refuses boot: `invalid provider config: providers must be a sequence of provider entries`.
- **Values are taken as written.** Nothing is trimmed; a value with surrounding whitespace fails its own shape rule.
- **No key is ever in this file.** A key named `key`, `api_key`, `apikey`, `token`, `secret`, `secret_key` or `bearer` (case-insensitive) in any entry refuses boot before any other defect in the section is reported (ownership and classification checks run earlier in boot): `provider config carries a plaintext credential under '<field>': each user's key lives in Vault under their own login, never in the config` (`ProviderPlaintextKey`). The scan covers every entry and **every contribution** to the section, including a base block that a `config.d/` member shadows. It is a field-name check only, not a general secret scanner: a secret pasted as the *value* of `name` is not detected.
- **Who may write the section.** The file that contributes `providers` — `maknae.yaml` **or a `config.d/` member** — must be **root-owned and not group/other-writable**, and so must the **config directory and `config.d/` themselves** (a subject who owns the directory could otherwise choose between root-authored candidates by renaming one out of the scan); otherwise boot refuses with `SourceNotRootOwned` (§2.2). The packaged `/etc/maknae` (`root:_maknae 0640` under `0750`) satisfies this; the subject the loop runs as cannot authorize a destination. A dev-shape `~/.maknae/maknae.yaml` owned by the operator does not, by design.
- **Authorized providers make `/etc/maknae/egress-bounds.yaml` mandatory** (§6.1.3), and `maknaed` resolves the deputy's account at boot (§6.2).
- **The daemon's `transport.prompt_max_bytes`** defaults to 1 MiB and may be raised to 16 MiB (#372), so a user's declared context window can be carried whole. Raise it to at least the cap a user's loop derives (§6.1.1).
- **Disclosure.** `admin.config.show` shows `providers[].name`, `providers[].endpoint`, `providers[].models` (and each `models[]` entry), `providers[].reasoning_effort` and `providers[].output_tokens_field` in the clear (the `Disclose` table beside `AuthorizedProvider`, in `crates/maknae-config/src/providers.rs`). None of them is a credential.
- `admin.provider.list` / `.set` / `.disable` are **not built**; authorization is this section, the bounds file, and the `authz.yaml` grant.

### 6.1.1 Each user's `providers.yaml`

Each user lists the providers they use in `providers.yaml` in their own configuration directory (`~/.maknae/providers.yaml`, or under `$MAKNAE_CONFIG_DIR`). The file is the user's, written by the user, held to the same file rules as any config file (§2.2), and read by `maknae -p` only (`crates/maknae-config/src/user_providers.rs`, `user_providers_io.rs`).

```yaml
# ~/.maknae/providers.yaml
providers:
  - label: work-luna
    provider: openai
    model: gpt-5.6-luna
    key:
      subpath: openai/personal
      field: api_key
    context_tokens: 128000
    output_tokens: 16000
    default: true
  - label: home
    provider: local
    model: llama
    key:
      subpath: local
      field: api_key
    context_tokens: 32000
```

The top-level key is `providers` only, a list of at most **32** entries. Each entry has exactly the keys below; any other key refuses with `unknown key '<key>' in 'providers.yaml/providers'` (and inside `key`, `unknown key '<key>' in 'providers.yaml/providers/key'`).

| Key | Required | Accepted |
|---|---|---|
| `label` | yes | 1 to 32 bytes of ASCII letters, digits, `-`, `_` and `.`; unique in the file (`providers[<i>].label '<label>' is used more than once`). |
| `provider` | yes | the `name` of a provider the host authorizes (§6.1); same grammar as `label`. |
| `model` | yes | 1 to 128 printable ASCII characters with no whitespace; it must be on that provider's `models` list. |
| `key` | yes | a map of exactly `subpath` and `field` — where your API key is in Vault, never the key itself. `subpath`: at most 256 bytes, `/`-separated segments of `[A-Za-z0-9._-]`, with no empty, `.`, `..` or `data` segment and no leading or trailing `/`. `field`: 1 to 64 printable ASCII characters with no whitespace — the field name inside your Vault secret. |
| `context_tokens` | yes | the model's context window in tokens, at most 16,777,216. |
| `output_tokens` | no | the reply cap sent with every request: at least 1, and `context_tokens` less `output_tokens` must exceed the 3,712-token preamble allowance. |
| `default` | no | `true` or `false` (default `false`). |

**How the CLI prints these.** `maknae -p` prints every setup refusal after `maknae: ` and exits 1 (`bins/maknae/src/cli.rs`); `maknae login` prints its own after `maknae login: ` (`bins/maknae/src/login.rs`). The texts below are quoted without the prefix.

Every refusal of this file reads `providers.yaml: <reason>` (`UserProviders`), for example `providers.yaml: providers[0].context_tokens is required: declare the model's context window in tokens`. Two worth knowing:

- Writing `key:` as a string refuses with `providers.yaml: providers[<i>].key must be a map of subpath and field; the API key itself is stored only in Vault, never in this file`. Another spelling, such as `api_key:`, refuses as an unknown key.
- `maknae -p` checks the budget before it sends anything, prefixed by the entry's label: `provider entry <label>: context_tokens <N> is above the 16777216 ceiling`, `provider entry <label>: output_tokens must be at least 1`, or `provider entry <label>: context_tokens less output_tokens must exceed the 3712-token preamble allowance` (`crates/maknae-agent/src/budget.rs`). The smallest window accepted is therefore 3,713.

**Which entry a turn uses.**

- With one entry, it is used. With two or more, exactly one must be `default: true`, or the file refuses: `providers.yaml: <N> entries and none is marked default: true; mark exactly one (labels: <labels>)`, or `providers.yaml: more than one entry is marked default: true (<labels>)`.
- `maknae -p "<prompt>" --provider <label>` uses the entry with that label instead. An unknown label refuses with `providers.yaml: no entry is labelled '<label>' (labels: <labels>)`; a value that is not a valid label refuses with `providers.yaml: the requested provider is not a valid label (1 to 32 bytes of ASCII letters, digits, '-', '_' and '.')`.
- An absent file, an empty document, or a document with no `providers` key means no model access: `maknae -p` stops before contacting anything with `no model access: no providers are defined in <path>`.

**Where the key is.** Each turn, `maknae -p` reads the entry's key from Vault with the user's own `maknae login` token, at

```
<kv_mount>/data/<user_prefix>/<username>/<subpath>
```

field `<field>`, where `kv_mount` and `user_prefix` come from the user's `vault` block (§6.1.2) and `<username>` is the local account name of the uid running the CLI, never a value from any file (ADR-0028 decision 3). The account name must be 1 to 32 bytes of `[a-z0-9._-]`, starting and ending with `[a-z0-9_]`, and must not be `data`. With enroll's defaults (`maknae-kv`, `maknae/users`), user `alice` and the first entry above, that is `maknae-kv/data/maknae/users/alice/openai/personal`, field `api_key`. The read is response-wrapped: Vault answers with a single-use wrapping token, which the CLI seals to the Egress Daemon's `seal.pub` (§2) and sends; the kernel admits the request on metadata alone and never sees the key (ADR-0028 §5). Loading the key into Vault is `docs/first-provider.md`'s step U2.

**What the user sees when the kernel refuses.** A kernel refusal reaches the user only as `maknae: stopped: the kernel refused the exchange — whether the prompt reached the provider is in the host's audit trail (ask your administrator); if it did not, check that your providers.yaml names a provider and model your administrator has authorized for your role and the key subpath and field of your own Vault secret, that your maknae.yaml vault block matches the host's, and that your login is current (maknae login)`. The reason — for example `provider not in the authorized set` or `model not on the authorized provider's list` — is what the administrator's `jq` over the audit trail shows (`crates/maknae-kernel/src/provider_choice.rs`).

**How the loop meters the window.**

- **The prompt budget** is `context_tokens` less `output_tokens`. When `output_tokens` is set, it rides on every `session.prompt`; the kernel bounds it, records it on the egress intent, and the deputy sends it under the name the provider's `output_tokens_field` gives (§6.1). A reply is capped at 1 MiB whatever this says, so above about 250,000 tokens the cap no longer limits the visible reply; on a reasoning model it still bounds the hidden reasoning tokens.
- Before each turn the loop projects the conversation's size in tokens: the provider's last reported `prompt_tokens`, plus the bytes added since at the bytes-per-token ratio it has observed (clamped to 1–4). Before the provider has reported usage, it counts bytes at 4 per token plus the preamble allowance. The projection is never lower than the conversation's bytes at 4 per token, so a provider that under-reports usage cannot switch the meter off; against such a provider the stop can come later than the model's real window, because that floor counts neither the preamble nor text denser than 4 bytes per token. **Dense text overshoots by one turn.** Bytes the provider has not yet measured are counted at the observed ratio, or at 4 bytes per token before there are two measurements, so text that tokenizes denser — base64, minified data, many non-English scripts — is undercounted until the next reply's usage corrects the ratio. Measured on `.42` (2026-09-28): an 8 KB base64 read projected 2,861 tokens, and the provider counted 6,429. Declare the window with that margin in mind. It warns on stderr once at 80% and once at 95% — `warning: this conversation is at 82% of the declared context budget (104,960 of 128,000 tokens)`, with ` — estimated from bytes; the provider has not reported usage` appended when it has nothing better. It does not send a turn projected past the budget: it prints `stopped: the conversation has reached the declared context budget; compaction arrives with #171` and exits 2. Nothing is sent and nothing is recorded for the turn it stops.
- **The loop's byte cap follows the window:** `context_tokens × 6` bytes, clamped to 65,536..=16,777,216 — or, when the user's `maknae.yaml` sets `transport.prompt_max_bytes` explicitly, the smaller of the two. `maknae fs write` keeps the configured `transport.prompt_max_bytes`, 1 MiB by default, so it accepts up to 1 MiB unless the configuration sets it lower.
- **The agent's `write_file` is bounded per call, not by `prompt_max_bytes`.** Its arguments, as JSON with the file's content escaped, may be at most 61,440 bytes, a bound chosen with a margin so that a call at this size, alone in a reply, fits the smallest `transport.prompt_max_bytes` an operator can set (65,536). A longer call is not run: the model is told its size and the limit, the other calls in the reply run, and the trail lists the refused call under `refused_tool_calls`. Several large calls in one reply, or one beside long text, can together exceed a small daemon `prompt_max_bytes` and are refused whole, and nothing in the reply runs; the tool's description tells the model to send a large write as the only call in its reply. The agent cannot write a file larger than one call yet. The written content also rides every later turn back to the model, so with a loop cap near 65,536 a near-limit write leaves little room for the rest of the conversation. A near-limit write is roughly 15,000–20,000 output tokens, so an `output_tokens` below that cuts the call off before it is complete.
- **The daemon's `transport.prompt_max_bytes` must be at least the user's derived cap, or the daemon refuses the frame and the loop stops with a transport error.** The daemon's default, 1 MiB, covers a window of about 174,000 tokens; its ceiling is 16 MiB.
- **Where to find a model's window:** the provider's documentation, or models.dev. Maknae reads neither; the number declared here is the number the loop uses.

### 6.1.2 The user `vault` block

Each user's `~/.maknae/maknae.yaml` carries a `vault` block, written by `sudo maknae enroll` (`bins/maknae/src/enroll/mod.rs`) and parsed by `VaultConfig` (`crates/maknae-vault/src/config.rs`). It holds exactly `url`, `auth`, `kv_mount` and `user_prefix`; any other key refuses with `unknown key '<key>' in 'vault'`. The deployment name is read from `core.deployment_id`. `url` must be `https://`:

```yaml
# ~/.maknae/maknae.yaml (the vault block, as enroll writes it with its defaults)
vault:
  url: https://vault.example:8200
  auth:
    type: userpass
    mount: maknae-userpass
  kv_mount: maknae-kv
  user_prefix: maknae/users
```

- **`kv_mount` and `user_prefix`** are required by `maknae -p`, and enroll writes them as the host's `egress-bounds.yaml` has them (§6.1.3). Each is at most 256 bytes of `[A-Za-z0-9._/-]`, with no empty, `.`, `..` or `data` segment and no leading or trailing `/`. When one is missing, `maknae -p` stops with ``vault.kv_mount is not set in your maknae.yaml: `sudo maknae enroll` writes it`` (likewise `vault.user_prefix`). Only `maknae -p` requires them, but every CLI verb parses the `vault` block, so a malformed value refuses every verb.
- **`auth { type, mount }`** says how `maknae login` authenticates. An absent block means userpass on `maknae-userpass`. When the block is present, `type` is required and must be `userpass`; anything else refuses with ``vault.auth.type "<type>" is not supported: the only method is `userpass` ``. `mount` defaults to `maknae-userpass` and is a bare mount name: a leading `auth` segment refuses (`invalid Vault mount: vault.auth.mount starts with 'auth' — the auth/ prefix is composed by the client; write the bare mount name`), as does a character outside `[A-Za-z0-9._/-]`, whitespace, or an empty, `.` or `..` segment. Keys other than `type` and `mount` refuse with `unknown key '<key>' in 'vault.auth'`.

- **They must match the host.** A user whose `kv_mount` or `user_prefix` differs from the host's `egress-bounds.yaml` (§6.1.3) seals a key the Egress Daemon cannot open: the seal binds the key path from the user's copy, the deputy opens it under the path from the host's, so it refuses with `OpenFailed(Seal)` before any Vault request or provider I/O; `maknaed` records every such turn `Failed` (ADR-0028 §5, amended, and §6). The user sees only the generic refusal text (§6.1.1). Keep both files written from the same enroll flags.

### 6.1.3 `egress-bounds.yaml`

`/etc/maknae/egress-bounds.yaml` declares, for the host, where user keys live and where the Egress Daemon reaches Vault. `maknaed` composes each user's key path beneath it per request, and the deputy checks each frame's path against it at use (`crates/maknae-config/src/bounds.rs`). `maknae enroll` sets `vault.url` from `--vault-url` and `deployment_id` from `--deployment-id`. It takes `vault.kv_mount` and `vault.user_prefix` from `--kv-mount` and `--user-prefix` when they are given, otherwise from this file, and otherwise uses `maknae-kv` and `maknae/users`. It keeps every other key:

```yaml
vault:
  url: https://vault.example:8200
  kv_mount: maknae-kv
  user_prefix: maknae/users
  agent_prefix: maknae/agents   # optional
deployment_id: dev-01
call_timeout_ms: 120000   # optional
```

- **Three keys at the top level**: `vault`, `deployment_id` and the optional `call_timeout_ms`. `vault` holds `url`, `kv_mount`, `user_prefix` and the optional `agent_prefix`. Any other key refuses with `unknown key '<key>' in 'egress-bounds.yaml'` (or `in 'egress-bounds.yaml/vault'`), including the retired `key_vault_path_prefix`.
- **`deployment_id`** is `maknae.yaml`'s `core.deployment_id`, the trust domain of the Egress Daemon's control-plane leaf, which it asks `maknaed` for. `maknaed` does not read it; the deputy requires it, non-empty, without whitespace and at most 256 bytes, and refuses to start without it. After changing `--deployment-id`, run `maknae enroll` again.
- **`vault.agent_prefix`** (optional): where Agent Daemon keys live below `kv_mount`, each agent's under `<agent_prefix>/<id>/`. It follows the same fragment grammar as `vault.user_prefix`, and must not equal `vault.user_prefix` or contain it or lie inside it at a `/` boundary (`maknae/users2` beside `maknae/users` is accepted); an overlap refuses with `'vault.agent_prefix' overlaps 'vault.user_prefix'`. Without it agents have no model access: `maknaed` refuses an agent's prompt before deciding it, and `maknae enroll agent` refuses (§6.4). `maknae enroll` does not write it. `maknaed` builds an agent's key path from the agent id on its verified certificate, never from the request, and the Egress Daemon accepts a key path within either prefix and refuses any other (ADR-0028 decision 3, amended).
- **The fragment grammar.** `vault.kv_mount` and `vault.user_prefix` are each required, a string, at most 256 bytes, in `[A-Za-z0-9._/-]`, with no whitespace, no empty, `.`, `..` or `data` segment, and no leading or trailing `/`. `vault.url` is required, non-empty, without whitespace, at most 256 bytes, and must be `https://` (checked at boot).
- **Required only when providers are authorized.** With an empty or absent `providers` section the file is read only when a `forges:` entry observes reach (a GitHub forge), for its `vault.user_prefix`, where a person's forge token is kept: then an absent file boots and every person-tasked task bound to that forge is refused (`no user key prefix is configured`), a file that cannot be read refuses boot, and one whose `vault.user_prefix` or `vault.agent_prefix` is refused refuses boot, each with `a forge observes reach but egress-bounds.yaml was refused: <reason>`. Otherwise the file is not read. With providers authorized, a file that cannot be read refuses boot with `providers are authorized but egress-bounds.yaml could not be read: <reason>`, and one that was read but refused — by its parser or by the boot gate's own `vault.user_prefix`, `vault.agent_prefix`, `vault.url` and `call_timeout_ms` checks — refuses with `providers are authorized but the egress bounds were refused — <reason>` (`crates/maknae-kernel/src/boot_gate.rs`). A parser refusal's reason reads `egress-bounds.yaml: <reason>` (`InvalidEgressBounds`).
- **Mode `0644 root:root`, by design.** It is read through the root-artifact rule — root-owned, not group- or other-writable — by both `maknaed` and `_maknae-egress`, so it is owned by neither and editable by neither; it is world-readable because nothing in it is a secret and because the deputy is in neither `root` nor `_maknae`. To reach it, the deputy has a POSIX ACL `u:_maknae-egress:rx` on `/etc/maknae` (`r` as well as `x`, because the anchored reader opens the directory `O_RDONLY|O_DIRECTORY`), set by the package's `postinst`/`%post` and re-asserted by `maknae enroll`. A write-granting ACL would raise the group bits into the loader's `0o022` mask and be refused, so the root-artifact check is not weakened.
- **`call_timeout_ms`** (optional, default `120000`, `1000..=440000`): how long the deputy waits for one provider answer, end to end; the call is not streamed. Raise it for a self-hosted model that is slow to begin answering on a long, uncached context, or that writes long replies. Boot refuses a value that does not fit `egress.deadline_ms` (§6.2), so raise both together; 440000 is the most that fits the 600000 ceiling. The deputy reads this file when it starts and `maknaed` checks it at boot, so restart both after changing it; until both are restarted, the deputy refuses any request whose deadline (sent by `maknaed` with each request) its timeout does not fit, and the kernel records that request as failed. `maknae enroll` keeps it, and `vault.agent_prefix`.
- **It limits keys, not providers.** The Egress Daemon takes the approved providers and their addresses from the policy graph `maknaed` sends it, and makes a call only when both the graph and this file allow it. A provider is never entered here.
- **Not in `config.d/`.** It is a standalone document with its own reader, never merged or shadowed.
- **The same address appears in each user's file, independently.** `vault.url` here is where the deputy unwraps; a user's `maknae.yaml` `vault.url` is where that user's CLI logs in and reads. Enroll writes both from `--vault-url`, and nothing compares them.
- On an SELinux host, run `restorecon -R /etc/maknae` after creating the file by hand or after enroll creates `egress/`: a new file or directory inherits `maknae_etc_t`, and the deputy is granted the file's own type (`maknae_egress_bounds_t`) and the directory's (`maknae_egress_etc_t`, `packaging/common/maknae.fc`), not the parent's.

### 6.1.4 `minting.yaml`

`/etc/maknae/egress/minting.yaml` holds the Egress Daemon's forge API map and its credential-minting settings. It is operator-owned: `maknae enroll` never writes or regenerates it, and `egress-bounds.yaml` is unaffected by it. Parser: `crates/maknae-config/src/egress_mint.rs`.

```yaml
apis:
  github.com:
    provider: github
    api: https://api.github.com
vault:
  auth:
    type: approle
    mount: approle-mint
github_apps:
  ci-bot:
    app_id: 12345
    installation_id: 67890
    host: github.com
    api: https://api.github.com
    transit_mount: transit
    transit_key: gh-app-1
```

- **`apis`** (optional mapping, at most 32 entries): where each forge's API is, for the reach check a task submission runs (§6.6). Each key is a forge host spelled exactly as its `maknae.yaml` `forges:` `host` is, lowercase, port included when the forge has one (`ghe.example:8443`). Each entry takes exactly `provider` (`github` or `gitlab`) and `api`. **Every `github` forge in `forges:` needs an entry here.** The Egress Daemon refuses a reach frame for a server that is not listed, or is listed under another provider, so without one every task bound to that forge is refused (`task not reached: …` in the trail).
- **`vault`** (a mapping holding only `auth`): required when `github_apps` is present, and refused when absent with `'github_apps' requires the 'vault' mapping`. A file with `apis` alone, or with `vault` but no `github_apps`, loads and configures no minting: the tasker side of a reach check needs only `apis`. The daemon's control-plane leaf does not depend on this file, so a file that fails to load leaves minting unavailable and the deputy serving.
- **`vault.auth`** (required in `vault`) holds `type` and `mount`, both required. `type` must be `approle`. `mount` is the AppRole mount the daemon's minting identity logs in at. The role id is not here; enroll writes it to `egress/role-id`.
- **`github_apps`** (optional mapping): one entry per GitHub App, keyed by a name of 1 to 64 characters in `[a-z0-9-]`. Each entry takes exactly `app_id` and `installation_id` (positive integers), `host`, `api`, `transit_mount` and `transit_key` (1 to 64 characters in `[A-Za-z0-9_-]`, naming the Vault transit key that signs the App's JWT). `transit_mount` must equal Terraform's `transit_mount_path` (`deploy/vault-pki`): the egress policy grants signing on that mount only, so any other mount answers every sign 403. Any other key refuses with `unknown key '<key>' in 'minting.yaml'` (or `in 'minting.yaml/vault'`, `in 'minting.yaml/vault.auth'`, `in 'minting.yaml/github_apps.<name>'`); a private key in this file is one of them.
- **`host`** (required in each App): the forge host the App is installed for. It must be a `github` entry of `apis` (`'github_apps.<name>.host' is outside its grammar` otherwise), and the App's `api` must equal that entry's `api` (`'github_apps.<name>.api' differs from 'apis.<host>.api'`). An agent's App counts for a reach check only on its own `host`; two of one agent's Apps on the same host refuse the task.
- **`api`**: `https://host[:port]` and nothing else. `http://` is refused, loopback included. A path, query, userinfo or fragment is refused; one trailing `/` is accepted and dropped. Host and port follow the provider endpoint rules (§6.1).
- **Size.** The file is refused over 64 KiB, before it is parsed.
- **Owner and mode: `root:_maknae-egress 0640`.** The file is read through `maknae-io`: it must be a regular file owned by root with no mode bit beyond `0640`. The loader requires owner root and refuses a group-write, any execute bit and any bit for other users; it cannot name the group, so setting it to `_maknae-egress` is the operator's job (`chown root:_maknae-egress`, `chmod 0640`).
- **Refusals.** A file that is present but has the wrong owner or mode, or fails to parse, is an error naming the path and what was wrong; its contents are never quoted.
- **Without the file.** No minting is configured, and every reach frame is refused. **A host whose `maknae.yaml` lists a `github` forge and that has no `minting.yaml` refuses every task bound to that forge**, because the tasker's reach cannot be observed (ADR-0037 decision 7). Write a file with at least that forge's `apis` entry. With `apis` but no App for the host, or minting configured but unavailable, a task is accepted: its agent side is `no forge credential observed it`, so its effective reach is empty.
- On an SELinux host, run `restorecon -R /etc/maknae` after creating the file.
- **Enrollment.** `maknae enroll` reads the file before it touches Vault and stops on any refusal above, naming the path and `root:_maknae-egress 0640`; it also refuses a `vault.auth.mount` equal to the AppRole mount any enrolled agent records. When the file configures a GitHub App, enroll writes `egress/role-id`, seals a SecretID for the `maknae-egress` role to `private/maknae-egress-secret-id.cred`, writes the drop-in `/etc/systemd/system/maknae-egress.service.d/50-minting.conf` that loads it as `maknae-egress-secret-id`, and restarts the Egress Daemon before it destroys the SecretIDs it replaced. When it does not, and an earlier enroll placed that login, enroll takes it back: it removes the drop-in, the role id and the sealed SecretID, restarts the Egress Daemon, and destroys every SecretID of the role. Minting is Linux-only: on macOS enroll refuses a host whose file configures minting (ADR-0038); a file with `apis` alone is accepted there. The GitHub App and Transit setup is in the runbook ([Mint GitHub App tokens](runbook.md#mint-github-app-tokens)).

---

### 6.2 The `egress` section (#240)

Where `maknaed` finds the egress deputy, how long one `session.prompt` send may take, and
how long a task submission's reach check may take. All three keys are optional and default to what the packaging ships, so a deployment on the
packaged Linux layout needs no `egress` block at all.

```yaml
egress:
  socket_path: /run/maknae-egress/egress.sock   # the deputy's activation socket (maknae-egress.socket)
  deadline_ms: 280000                            # the outer bound on one send to the deputy; 1000..=600000
  reach_deadline_ms: 20000                       # the bound on one submission's reach check; 1000..=300000
```

- **`socket_path`** — the Unix socket the deputy accepts on. Linux packaging creates it by
  socket activation at the default path; on macOS the deputy binds
  `/usr/local/var/run/maknae-egress/egress.sock` itself (its launchd job's `--bind`), and
  enroll writes that path here, beside the daemon's own `transport.socket_path`
  (`/usr/local/var/run/maknae/maknaed.sock`). So on macOS `/etc/maknae/maknae.yaml` already
  has an `egress:` block: put `deadline_ms` under it, because a second `egress:` key
  refuses the whole file with `duplicate config key 'egress' at LINE:COL`. A non-string or
  empty value refuses boot (`InvalidEgress`).
- **`deadline_ms`** — the kernel's outer bound on one send to the deputy. It replaced
  `transport.read_timeout_ms` in that role: five seconds was a frame read timeout, never
  a provider deadline. The CLI waits for a prompt reply for 690 s: this bound's 600 s
  maximum, the 60 s transport maximum for the reply write, and 30 s for the group
  lookup, the PDP decision and the audit appends. So it does not stop a turn the daemon
  would still answer, unless an audit append stalls, since those have no time bound.
  A file action's reply waits `transport.read_timeout_ms` plus 5 s, the daemon's bound on
  resolving the requester's home. `admin.contain` and `admin.release` wait
  `transport.read_timeout_ms` plus 60 s and `admin.baseline.accept` plus 65 s: the
  daemon's sequential 5 s stages (the decision, the audit appends, the account lookup,
  the reload turn, the binding resolution and the checks) and a 10 s margin, so a `busy`
  or a committed change is answered rather than reported as no response. Every other
  reply is bounded by `transport.read_timeout_ms`. The default, 280000,
  covers the deputy's worst-case wall time on one request with room to spare: per turn
  the deputy makes one wrapping lookup and one unwrap at Vault, each bounded at 30 s,
  then the provider call, bounded by `call_timeout_ms` in `egress-bounds.yaml` (§6.1.3,
  default 120 s) — 180 s at defaults. There is no boot probe and no key cache. If this
  bound expired first, the kernel would record delivery-unknown for a call the deputy
  answered, so with providers authorized boot refuses a `deadline_ms` below
  `60000 + call_timeout_ms + 100000` (two Vault calls and a 100 s margin), naming both
  values. The bound holds per request: the deputy serves up to 36 requests at once (four
  more than the daemon admits), and answers one past that at once as refused before any
  provider I/O, so no request spends its deadline queued behind another. Out of range
  refuses boot by name. Shutdown waits
  for a send in flight: the daemon's handler drain is bounded by one connection's whole
  work — the handshake, the frame read and the response write (each at
  its `transport` timeout), the session-fact lookups at connect and at the request, a cited task's root presence lookup and the admission audit append (each a fixed 5 s), the requester home's resolution, the PDP decision and the verb's own blocking step, the
  longer of this deadline and a task submission's reach (`reach_deadline_ms`, one 20 s
  forge call, the 100 s margin, and eight 5 s stages for its decisions, store steps and
  audit appends; a connection carries one request, so never both), the close, and a
  ten-second margin for the audit appends — so the outcome
  record is written, and the shipped units' stop timeouts (`TimeoutStopSec=862`, launchd
  `ExitTimeOut`) cover that drain at every ceiling (60 s transport timeouts, 600 s
  deadline, 300 s reach deadline) plus every other term of the shutdown chain — the bounded wait for a policy reload's turn, the stop record's append, the
  credential supervisor's abort and reap, the reap of aborted handlers, the audit drain,
  the proxy's held tickets, the issue socket's refusal records, the queued `cert.revoke` records, the runtime teardown and the diagnostics flush — and
  a kernel test holds the unit values to that chain, two-sided. At the defaults the
  chain is 377 s; a stop with nothing in flight exits in milliseconds. One more bound at
  the ceiling: the deputy's request cap is 16,842,752 bytes — 16 MiB and a 64 KiB margin
  for the re-wrap — so a prompt that fills `transport.prompt_max_bytes` at its own 16
  MiB maximum still reaches the deputy.
- **`reach_deadline_ms`** (default 20000, `1000..=300000`): the bound on one task
  submission's or addition's reach check (§6.6), from when the check starts. Each reach frame
  carries the time left, and the deputy stops at it, revoking any token it holds; its exit
  revoke can take up to 20 s more, and `maknaed` waits that plus a 100 s margin before it
  calls the outcome unknown. At most 4 reach exchanges
  run at once on each side of the deputy socket, and waiting for a turn counts against this
  bound. Reach shares the deputy's connection pool with prompts but is not counted in the
  prompt breaker. After the check, storing the task gets its own fresh bound. The client waits
  for a submit or an add for its control-class wait plus 460 s (this key's ceiling, one 20 s
  forge call, the 100 s margin and eight 5 s stages), whatever the host sets. The tasker's
  forge token travels as a Vault wrapping token that lives 60 s from the client's read, which
  is shorter than this key's ceiling: a token whose tasker side is reached more than 60 s
  after the read, after a long wait for a reach turn, cannot be unwrapped, and the task is
  refused as `reach refused: login`, not as a timeout. Resubmitting reads a fresh token. Out of
  range refuses boot by name; `admin.config.show` shows it.
- **A provider's error reaches the deputy's journal** (#372). When the provider answers
  non-2xx, the deputy reads at most 4 KiB of the body, masks the provider key wherever it
  appears, escapes everything outside printable ASCII and writes one line:
  `maknae-egress: provider answered 400 (conversation c…): <body>`. On Linux that is
  `journalctl -u maknae-egress`; on macOS it is the deputy's stderr file,
  `/usr/local/var/log/maknae-egress/maknae-egress.err`, which nothing rotates. The
  trail records the turn `LandedUndelivered` with a closed reason (`reply unusable:
  provider-rejected`, or `provider-auth`, `provider-rate-limit`, `provider-error`), and
  the subject sees a fixed line for that class. Neither the trail nor the subject's
  terminal carries the body. **The logged line can carry
  conversation content:** some OpenAI-compatible servers quote the offending request in a
  `400`/`422` body, so up to 4 KiB of the prompt — including file content the agent read —
  may be written to the journal, outside the trail's never-the-content rule. Treat the
  deputy's journal as holding conversation content, and limit who can read it (on Linux,
  root and the `systemd-journal`, `adm` and — on Enterprise Linux — `wheel` groups; on
  macOS, root and the `_maknae-egress` group, through the file's `_maknae-egress:_maknae-egress
  0750` directory). A journal forwarded to syslog (`/var/log/messages` through rsyslog's
  `imjournal`) or to a remote collector carries the content too.
- **What the section changes at boot.** With providers authorized, `maknaed` resolves
  the deputy's account (`_maknae-egress`) ONCE, before the Vault mint, and refuses to start
  by name if the account does not exist (`providers are authorized but the egress deputy's
  account '_maknae-egress' does not exist on this host`) or cannot be looked up — the macOS
  package creates it (`preinstall`). With no providers the backend is `Unavailable`, the account is never
  looked up, and the section is parsed but idle. Whether the deputy's socket exists is
  checked per request (`egress backend not ready` in the trail), not at boot: the socket
  unit and the daemon start independently — and **nothing enables the socket unit for
  you**: `sudo systemctl enable --now maknae-egress.socket` once `egress-bounds.yaml` is
  complete, or every permitted prompt is refused as not ready (the install READMEs and
  enroll's closing hint carry the step). On macOS, a job that is not yet loaded is started
  with `sudo launchctl enable system/io.maknae.maknae-egress && sudo launchctl bootstrap
  system /Library/LaunchDaemons/io.maknae.maknae-egress.plist`; a second `bootstrap` of a
  loaded job errors, so [first-provider step 5](first-provider.md#5-start)'s loop checks
  first and restarts a loaded job instead.
- **The control socket.** The Egress Daemon also serves the kernel's orders (a credential revoke) on `/run/maknae-egress/control.sock` (`maknae-egress-control.socket` on Linux; on macOS the daemon binds `/usr/local/var/run/maknae-egress/control.sock` itself, group `_maknae`). Nothing in `maknaed` sends an order yet ([#875](https://github.com/darkhonor/maknae/issues/875)), so a minted token lives to its TTL. The path is fixed, with no key. It admits only `maknaed`'s plane leaf at `_maknae`'s uid (and `maknaed_t` under SELinux), and `maknaed` admits the server end by the Egress Daemon's leaf and the socket's owner: on macOS that owner may be `_maknae-egress` or root, because root is in the trusted base.
- Both keys are disclosed by `admin.config.show`; neither is a credential.

### 6.3 The `audit` section

```yaml
audit:
  jsonl_path: /var/log/maknae/audit.jsonl   # as packaged
  readers: [vector]                          # accounts that may read the trail (#500)
```

`maknaed` refuses to start without an `audit:` section. Its keys are `jsonl_path`, the trail `maknaed` appends to; `siem` and `au3_1` (ADR-0019); and `readers`. Like `vault`, the section follows the file at start (§3.2), except that the accepted `readers` changes only by an accept (the OS grant itself follows the file, below); an accept that changes anything in it other than `readers` applies by restart.

**`readers`** lists the accounts that may read the trail, by account name only, never a group. Each name must match `^[a-z_][a-z0-9_-]{0,30}[$]?$` and appear once (`audit.readers entry "<name>" is not a portable account name`, `audit.readers names <name> twice`); that is checked at every load. `maknaed` never reads the list to decide anything. The grant follows the file: the packages and the runbook's "Grant the declared readers" block apply the list in `/etc/maknae/maknae.yaml` as ACL entries, through `sudo maknae audit-readers`, which prints the validated names one per line, so a reader added to the file can be granted access before any accept. The accept records the list in the accepted baseline and runs the account check below. That helper, and an accept that changes `audit.readers`, also resolve each name in the account database and refuse the whole list, naming the account (`audit.readers <name>: <why>`), when the account does not exist or the lookup fails (`_maknae`'s primary group having no group entry included), is `root`, `nobody`, `_maknae` or `_maknae-egress`, has a uid below 100 or uid 65534 (or -2 on macOS), shares a uid with a Maknae service account, has `_maknae`'s group as its primary or a supplementary group, or is returned by the directory under any other spelling. A start checks the grammar only, so an account-directory outage does not stop the daemon over a list it never reads. `maknae config-show` renders the list `<value set>`: naming the readers names who to target for the trail.

**Moving the trail.** A start that finds a different `jsonl_path` in the file moves the trail to it, as does the restart after an accepted change to it. The new path must name a file in the same directory as the current trail, and that file must already exist, prepared by root: a regular file with one link, owned by the daemon account, not group-writable and with no world access, carrying the append-only flag only root can clear (`chattr +a` on Linux, `chflags sappnd` on macOS; `uappnd` is refused). `maknaed` never creates it. The move records the new path as the last record of the old trail (`audit trail moves to <path> at start`), opens the new trail with a back-link (`audit trail continues from <old path>; last checkpoint revision <n>`), checks the kernel graph store against the newer checkpoint of the two trails, and records `audit trail moved from <old> to <new>` with the start's store transition. A target that is not a sibling (`the audit trail may move only within <directory>`) or is not prepared (`<path> is not append-only; prepare it with chattr +a (Linux) or chflags sappnd (macOS) as root`) leaves the current trail in use and makes the files an invalid change. The runbook's "Move the audit trail" prepares the file. Once an accepted baseline exists, `maknaed` never creates any trail: a missing one refuses to start, naming that runbook section.

### 6.4 Enrolling an Agent Daemon

`sudo maknae enroll agent` places an Agent Daemon's standing AppRole SecretID in OS custody, bound to the host's address (ADR-0006 decision 9).

**Prerequisites.**

- The host is enrolled (`sudo maknae enroll`).
- `/etc/maknae/egress-bounds.yaml` sets `vault.agent_prefix` (§6.1.3). Enrollment copies it, with `vault.kv_mount`, into the agent's `agent.yaml`, and refuses before any Vault request when it is absent. When `vault.agent_prefix` in `egress-bounds.yaml` changes, enroll the agent again: an `agent.yaml` whose copy differs seals its key at a path the Egress Daemon does not authorize, and every turn is refused before provider I/O; the Egress Daemon logs `maknae-egress: connection refused: OpenFailed(Seal)` or `maknae-egress: connection refused: OpenFailed(WrongPath)`.
- The Agent Daemon does not read `maknae.yaml`, so the host's `transport` section does not reach it. It uses its own defaults plus the values enrollment copies into `agent.yaml`: `vault.agent_prefix` and `vault.kv_mount` from `egress-bounds.yaml`, and `agent_socket_path` and `prompt_max_bytes` from the `transport` section `maknaed` reads (a `config.d/` member's when one supplies it, otherwise `maknae.yaml`'s). It derives the control socket it polls for its stopped state, `control.sock`, from the directory of `agent_socket_path`; an `agent.yaml` whose `agent_socket_path` is named `control.sock` is refused. After changing any of them on the host, enroll the agent again with `--rotate` (see Rotating below), which rewrites `agent.yaml`, and restart its daemon. Until then a report the kernel accepts may be refused locally as too large, or one the kernel refuses may be sent.
- The agent's Vault objects exist: the AppRole role `agent-<id>` on the agent mount, and the entity `maknae-agent-<id>` with an alias on that mount whose name is the role's RoleID (`deploy/vault-pki` is one way to create them; how they are made is the deployment's choice). Enrollment refuses before it mints anything when any of them is missing.
- For the agent's own Vault login, the policy `maknae-agent-<id>` on the role, which enrollment does not check. The agent's token must have a `token_max_ttl` (never 0); the residuals below are bounded by it. The agent's control-plane leaf comes from `maknaed`, not Vault: enrollment makes the agent's identity key and, on Linux, its helper's, and registers their public halves.
- An operator Vault token carrying the `maknae-enroll-agent` policy, supplied by `--token-file` or a no-echo prompt. The policy grants, on the agent mount only: reading a role's RoleID, creating SecretIDs, listing and destroying SecretID accessors; and `read` and `update` on `identity/entity/name/maknae-agent-*`, where `update` may set only the `disabled` field.
- A dedicated service account for the agent: it is not root, it is not the enrolling principal's account, its shell is one of the non-login shells `/usr/sbin/nologin`, `/sbin/nologin`, `/usr/bin/nologin`, `/bin/false` or `/usr/bin/false`, it is outside the `maknae` group and a member of the `maknae-agents` group (enroll prints the `usermod -aG` or `dseditgroup` command and changes nothing), it is not bound in `bindings.yaml` under `admin`, `user` or `guest`, by name or uid (`adversary` contains it), it is not a Maknae daemon account and is not a member (primary or supplementary) of the `_maknae` or `_maknae-egress` group, and no other agent is enrolled to it. Enrollment refuses any other account.
- The agent id is enrolled on this host only. Each agent id is enrolled on exactly one host: enrolling or rotating the same id on another host destroys this host's SecretID, because every enrollment retires every other SecretID on `agent-<id>`.
- Linux: a usable TPM2. There is no plaintext fallback.
- macOS: `/usr/local/bin/maknae-agentd` installed and Developer ID-signed, and the running `maknae` binary itself root-installed and Developer ID-signed. Enrollment refuses until both are.

```bash
sudo maknae enroll agent <id> --account <service-account> --bind-cidr <cidr> [--bind-cidr <cidr>…] \
  --provider <provider> --model <model> --key-subpath <subpath> --key-field <field> \
  --context-tokens <n> [--output-tokens <n>] [--persona admin|self] \
  [--approle-mount <mount>] [--token-file <file>] [--verbose]
sudo maknae enroll agent <id> --refresh-access [--verbose]
```

The provider flags name the agent's one model: the authorized provider, the model, where its API key sits in Vault (`<kv_mount>/data/<agent_prefix>/<id>/<subpath>`, field `<field>`), and its context window and answer bound in tokens, under the grammar of a `providers.yaml` entry (§6.1.1). `--persona` defaults to `admin` on a first enroll: the agent's persona is `/etc/maknae/agents/<id>/persona.md`, written by root, which the Agent Daemon reads itself. `self` lets the agent keep its own: at the start of each task the daemon uses the task partition's `persona.md`, else `persona.md` in the agent's home, else the one in `/etc`. The home and partition files are read through the kernel, as a read cited to the task, so the agent's policy and the mandatory operands decide them and the trail records them; an absent file is skipped. The partition's file is inside the agent's tasks right; the home file is not, and the agent's `policy.yaml` must grant `Read(~/persona.md)` for it, or the read is refused and the task stops `persona-unavailable`. Before that read the daemon checks the file locally: a persona file the agent's account does not own, one others can write, or a home or partition directory others can write (a `0775` home, say) refuses it, and every task then stops `persona-unavailable`, as it does when the kernel refuses the read. Enroll checks that the `agent.yaml` it will write loads before it mints a SecretID.

Every agent is bound to `user`, or to `adversary` when `bindings.yaml` contains its account; an `enrollment.yaml` that says `role: guest` does not parse and refuses the reload with the fix named (edit `role:` to `user`). Enroll writes `/etc/maknae/agents/<id>/policy.yaml` (root:`_maknae`, `0640`) as a commented starter when the file is absent and never replaces an existing one; `--refresh-access` writes it too when absent. Before minting a SecretID, enroll reads the Vault entity `maknae-agent-<id>` and refuses, with no side effect, when it is absent or has no alias on the agent mount named by the role's RoleID. A disabled entity is re-enabled as the last step, and only when every earlier SecretID of the role was destroyed; if any destroy failed, the entity stays disabled until a `--rotate` retires them all. Enroll ends by telling you to reload `maknaed`.

Re-enabling an entity makes the tokens issued before it was disabled usable again until they reach `agent_token_max_ttl`. Disabling does not revoke them.

`--bind-cidr` is required, once per address range. The SecretID is minted with `cidr_list` and `token_bound_cidrs` set to those ranges, so Vault refuses it, and any token it yields, from a source address outside them. Vault sees the address after any NAT, so behind NAT bind the translated address. A prefix is plain decimal digits with no leading zero, an IPv4-mapped IPv6 range (`::ffff:a.b.c.d/n`) is taken as its IPv4 range, and enrollment refuses `0.0.0.0/0`, `::/0`, or any set of ranges that together covers every IPv4 or every IPv6 address. `--approle-mount` defaults to `maknae-agent-approle`; it may use only `A-Z`, `a-z`, `0-9`, `.`, `_`, `/` and `-`, and the Egress Daemon's minting mount must differ from it.

**Files written.**

| Path | Contents |
|---|---|
| `/etc/maknae/private/agent-<id>-secret-id.cred` (Linux) | the SecretID, a TPM2-bound `systemd-creds` credential named `maknae-agent-secret-id` |
| System keychain (macOS) | an item with service `io.maknae.maknae-agentd` and account `<id>`, trusted only to `/usr/local/bin/maknae-agentd` |
| `/etc/maknae/private/agent-<id>-identity-key.cred` and `helper-<id>-identity-key.cred` (Linux, `root:root 0400`) | the agent's identity key and its helper's, TPM2-bound `systemd-creds` credentials named `maknae-agent-identity-key` and `maknae-helper-identity-key`; on macOS the agent's is the System-keychain item `io.maknae.maknae-agentd.identity-key`, account `<id>` |
| `/etc/maknae/identity/maknae-agent-<id>.pub` (and `maknae-helper-<id>.pub` on Linux), `root:root 0644` | their registered public halves, which the issue socket checks each request against |
| `/etc/maknae/private/agent-<id>-enroll-state.yaml` | the mount, the role, and the `live`, `pending` and `retiring` SecretID accessors |
| `/etc/maknae/agents/<id>/enrollment.yaml` | the agent's id, account, uid, mount, AppRole role, RoleID, bound CIDRs, bound role and custody source (directory `root:_maknae 0750`) |
| `/etc/systemd/system/maknae-agent@<id>.service.d/account.conf` (Linux, `root:root 0644`) | the instance's account: `User=<uid>`, `Group=<primary gid>`, `SupplementaryGroups=maknae-agents` and `ReadWritePaths=<home>` |
| `/etc/systemd/system/maknae-agent-fence@<id>.service.d/rules.conf` (Linux, `root:root 0644`) | the agent's network fence: `ExecStart=` and `ExecReload=` set to `/usr/sbin/nft '<transaction>'`, which loads `table inet maknae_agent_<uid>` (Network fence, below) |
| `/etc/systemd/system/user@<uid>.service.d/maknae-fence-<id>.conf` (Linux, `root:root 0644`) | `Requires=` and `After=maknae-agent-fence@<id>.service`, so the account's user manager never starts unfenced |
| `/Library/LaunchDaemons/io.maknae.maknae-agentd.<id>.plist` (macOS, `root:wheel 0644`) | the agent's launchd job: `/usr/local/bin/maknae-agentd <id>` as `UserName=<account>`, its stderr to `agentd.err` in the log directory below |
| `/usr/local/var/log/maknae-agent/<id>/agentd.err` (macOS, `<account>:<primary group> 0640`, in a `root:wheel 0755` directory under the package's `root:wheel 0755` `/usr/local/var/log/maknae-agent`) | the Agent Daemon's stderr, which nothing rotates |
| `/etc/maknae/agents/<id>/policy.yaml` (`root:_maknae 0640`, only when absent) | a commented starter that grants nothing; enroll never replaces an existing one |
| `/etc/maknae/agents/<id>/agent.yaml` (`root:_maknae 0640`) | what the Agent Daemon reads to log in and reach `maknaed`: `agent_id`, `vault` (`url`, `auth` (`type`, `mount`, `role_id`), `kv_mount`, `agent_prefix`), `deployment_id`, `agent_socket_path`, `prompt_max_bytes`, `provider` and `persona`. The RoleID is not a secret; the SecretID never appears in it |

**What the agent account may read.** As its last step, after the SecretID is sealed and the earlier ones are retired, enrollment gives the agent's account read access, and nothing more, to exactly these, and reads each entry back: `/etc/maknae`, `/etc/maknae/agents`, `/etc/maknae/agents/<id>` and `/etc/maknae/tls` (`r-x`: the reader opens each directory), and `agent.yaml`, `enrollment.yaml`, `persona.md` when present, and `tls/maknae-int-ca.crt` and `tls/vault-ca.crt` (`r`). Nothing is granted on `/etc/maknae/private`, and no entry follows a symbolic link: a path that is a link fails its read-back.

- **Linux:** POSIX ACL entries for the account's uid, `u:<uid>:r-x` and `u:<uid>:r--`, written with `setfacl -P -n -m` and read back with `getfacl -P -p -n`. `-n` leaves the ACL mask as it is, so the grant never widens another named entry the mask holds back. An entry the existing mask limits does not read back, and the grant refuses.
- **macOS:** ACEs `user:<account> allow list,search` and `user:<account> allow read`, written with `chmod -h +a` and read back with `ls -led`. Enrollment refuses an account name outside `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, or one starting with `-`, before it writes any ACE.

**Starting the agent (Linux).** Each agent runs as an instance of the packaged template `maknae-agent@.service`, which runs `/usr/bin/maknae-agentd <id>` on its sealed credential. The package enables no instance. After the read access is granted, enrollment writes the fence's `rules.conf`, the user manager's `maknae-fence-<id>.conf` and the drop-in `account.conf` above, then runs `systemctl daemon-reload`, loads the network fence (below), and only then runs `systemctl enable maknae-agent@<id>`, `systemctl reset-failed maknae-agent@<id>` and `systemctl restart maknae-agent@<id>`; a re-enrollment restarts a running instance so it logs in with the new SecretID. The template `Requires=` `maknae-agent-fence@<id>.service`, so an instance whose fence does not start does not start either. The template's own `User=` names an account that does not exist, so an instance with no drop-in fails before it starts instead of running as root. Before any Vault request, enrollment refuses an account whose passwd home is not absolute, is not already canonical (a symbolic link, `.`, `..`, a repeated or trailing `/`, or not a directory), is not UTF-8, or contains whitespace, a control character, `%`, `"`, `'` or `\`, because the unit carries the home unquoted, and on Linux one with any character outside `A-Z`, `a-z`, `0-9`, `.`, `_`, `-` and `/`, because the AppArmor profile names it. The instance restarts after a crash 5 s later, but never after a stop; after 10 starts within 300 s systemd stops trying until the operator runs `systemctl reset-failed maknae-agent@<id>`, or re-runs enrollment or `--refresh-access`, which clear it. A stop waits up to 131 s (`TimeoutStopSec=131`) for the daemon to finish the exchange in flight and revoke its Vault login. Removing the package stops every running instance first, and aborts, leaving the package installed and, on Debian, the `maknae-agentd` AppArmor profile loaded, when the stop fails or an instance is still running; the message names the instance. An upgrade restarts each running instance onto the new binary: on Debian a profile that does not load, or an instance that does not restart, fails the configuration, with the parser's diagnostic or the instance's name, and a profile that does not load fails it before any instance restarts; `rpm -U` cannot fail at that point, so it prints a warning naming each instance that did not restart.

**Confinement (Linux).** Under SELinux every instance runs in the domain `maknae_agentd_t`. It lists and searches `/etc/maknae` but reads no file there except under `/etc/maknae/agents` (`maknae_agent_etc_t`) and `/etc/maknae/tls` (`maknae_tls_t`), which `maknaed` reads too; it reads its decrypted credential, connects to `maknaed` on its socket, opens TCP to Vault on the port labelled `maknae_vault_port_t` and to port 53 for name resolution, executes nothing but itself, lists and searches `/var/lib/maknae-agents` (`maknae_agent_homes_root_t`), and writes files only in `maknae_agent_home_t`, the label of each home in it. On a host where the rpm installed the policy package `/usr/share/selinux/packages/targeted/maknae.pp.bz2`, enrollment and `--refresh-access` refuse before any Vault request unless `/sys/fs/selinux/enforce` reads `1`: a permissive or disabled SELinux would run the agent unconfined. On a host where SELinux is enabled, enrollment and `--refresh-access` read the home's label with `stat --format=%C` and refuse a home of any other type, naming the `restorecon -RF` to run; so agent homes go in `/var/lib/maknae-agents`. Under AppArmor every instance runs under the one profile `maknae-agentd`, which lists `/etc/maknae` and each home's parent directory, reads its own configuration files, and writes only files its own account owns in the homes of enrolled agents. After writing the drop-in, enrollment writes the agent's home and its parent directory to `/etc/apparmor.d/tunables/maknae-agents.d/<id>.home` (`root:root 0644`; the `.home` suffix keeps AppArmor's directory include from skipping an id that ends like `.orig` or `.dpkg-old`) and runs `apparmor_parser -r /etc/apparmor.d/usr.bin.maknae-agentd`; a failed reload fails the enrollment, which you re-run once the cause is fixed. `remove-agent` removes that file once the instance has stopped, and reloads. On a host with `/etc/apparmor.d/tunables/maknae-agents.d` (the deb creates it) whose kernel does not enforce AppArmor (`/sys/module/apparmor/parameters/enabled` is not `Y`), enrollment refuses before any Vault request rather than start an unconfined agent; on a host without that directory nothing is written. Both refuse the mail spool and writing to a terminal, and SELinux refuses the journal's sockets; the unit sets `SyslogLevelPrefix=no` so the daemon cannot give its own stderr messages `emerg` priority, which journald forwards to every terminal by default. Under SELinux, within the host, an agent reaches a person only through its task report. Under AppArmor on Debian 13's 6.12 kernel, which does not mediate a Unix-socket connect or send by path or address, the profile's journal-socket denials do not bind: the agent can send a datagram to the journal and connect to any Unix socket its account can reach (#860, #861). Enrollment and `--refresh-access` also refuse while an account named `maknae-agent-unenrolled` exists, because an instance without its drop-in would run as that account. The unit allows only the `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` socket families (`RestrictAddressFamilies=`), which bounds no destination: under SELinux the name-resolution rules let the agent send UDP to any host and port and open TCP to port 53 on any host, and under AppArmor it can open TCP and send UDP anywhere. The network fence bounds the destinations.

**Network fence (Linux).** Each enrolled agent's account, its uid and the subordinate uid ranges `/etc/subuid` gives it, reaches the network only at three destinations: TCP to each `listen:` address and port in `/etc/maknae/proxy.yaml` (`maknae-proxy`); TCP to each address the agent's Vault address (`vault.url` in `agent.yaml`) resolves to, on its port, or 443 when it names none; and UDP and TCP to port 53 at each `nameserver` in `/etc/resolv.conf`, which may be remote. Everything else it sends is dropped and counted. The Vault server and the resolvers are admitted directly because the Agent Daemon's Vault login has no path through the proxy yet. The fence is one nftables table, `table inet maknae_agent_<uid>`, commented `maknae agent <id>`: its `output` chain sends the account's uids (`meta skuid`) to a chain named `agent`, which accepts a reply the account sends on loopback to a connection root opened (the `output` chain marks each new loopback connection from uid 0 with ct mark bit `0x00800000`; this is how the rootful runner reaches the agent's relay), then those destinations, and ends `counter drop`. Another uid's connection to a port the account holds gets no answer. Other accounts' traffic, and packets that belong to no socket (a reset the kernel sends for a closed port), are not touched. The packaged template `maknae-agent-fence@.service` loads it from the `rules.conf` drop-in; without that drop-in an instance fails, and with no `ExecStop` a stopped fence leaves its table. Enrollment reads the three inputs and `/etc/subuid` before it mints a SecretID, and refuses with `the agent's network fence cannot be rendered: <input>: <why>; nothing was minted or changed in Vault` when `proxy.yaml` is missing or invalid, the Vault name resolves to no address, or `/etc/subuid` or `/etc/resolv.conf` is present but fails its checks (owned by root, or for `resolv.conf` by `systemd-resolve`, and not group- or world-writable; an unusable `/etc/subuid` range). An absent `/etc/subuid` means no ranges, and an absent `resolv.conf` no resolvers. To load it, enrollment runs `systemctl enable` and `systemctl reload-or-restart` on `maknae-agent-fence@<id>.service`, reads the table back with `nft -nn list table inet maknae_agent_<uid>`, and refuses unless every rule equals what it rendered (`table inet maknae_agent_<uid> does not read back as rendered, so the Agent Daemon was not (re)started`); the agent is not started until it does. `--refresh-access` reads the inputs again and reloads the fence the same way, so run it after the Vault name moves to another address, the resolvers in `resolv.conf` change, or `proxy.yaml`'s `listen:` changes: until then that path is dropped. The fence is tied to `nftables.service` where that runs: a restart of it reloads the table and restarts the agent, a reload reloads the table and leaves the agent running, and a stop, which flushes the whole ruleset, stops the fence and the agent; a later `systemctl start nftables` reloads the table but leaves the agent stopped, so start it with `systemctl start maknae-agent@<id>`. The account's user manager, `user@<uid>.service`, requires the fence through its `maknae-fence-<id>.conf` drop-in, so if one runs for the account, restarting the fence restarts it and stopping the fence, or `nftables.service`, stops it. firewalld is not tied to it: the table is separate from firewalld's, survives its reloads and restarts, and changes no firewalld zone, policy or backend, so a host that keeps firewalld active (the RHEL STIG requires it) needs no firewall change. Its named residuals are in `packaging/isolation-contract.md`, row "Agent Daemon network fence": among them, an out-of-band `nft flush ruleset` leaves the fence unit active with no table and nothing notices, and a session as the agent's uid outside its user manager (`sudo -u`, `su`) is not gated by the fence unit, though the table applies to its sockets.

**What removal leaves.** `rpm -e` and `dpkg --remove` stop every running instance. `rpm -e` and `dpkg --purge` then disable each instance that has a drop-in directory or a `multi-user.target.wants` link, remove both (an operator's own drop-in in that directory included), and reload systemd; `dpkg --remove` leaves them, naming a template that is gone, until the purge. An upgrade disables nothing. Every removal leaves `/var/lib/maknae-agents` with every home in it. `dpkg --purge` also removes `/etc/maknae`, enrollments included, and `/etc/apparmor.d/tunables/maknae-agents.d`; `rpm -e` and `dpkg --remove` keep both. `rpm -e` and `dpkg --purge` also stop and disable every fence instance, remove its `rules.conf` directory and its `multi-user.target.wants` and `nftables.service.wants` links, and every removal (`dpkg --remove` included) deletes every `user@<uid>.service.d/maknae-fence-<id>.conf`, so no user manager is left requiring a missing unit. No removal deletes an agent's nft table: it stays, fencing the account, until `remove-agent` or a reboot. An upgrade over an agent enrolled before the fence existed, which has no `rules.conf` or no `maknae-fence-<id>.conf`, leaves that agent stopped, because its fence cannot start, and prints `maknae enroll agent <id> --refresh-access` for it; run that to fence and start it. Run `sudo maknae enroll remove-agent <id>` for each agent before removing the package to leave no enrollment, Vault role or SecretID behind.

**Starting the agent (macOS).** Each agent runs as its own launchd job, `io.maknae.maknae-agentd.<id>`, which enrollment writes; the package ships none and never disables one. After the read access is granted, enrollment checks that `/usr/local/var/log/maknae-agent` is root-owned and not writable by group or other (refusing otherwise), creates the agent's directory in it and the file `agentd.err` owned by the account (replacing, never following, a link or anything else of that name; a re-enrollment for another account changes only the file's owner), and writes the job's plist, with every value XML-escaped. If launchd already holds the job, enrollment runs `launchctl bootout system/io.maknae.maknae-agentd.<id>` and waits up to 141 s for launchd to drop it, then runs `launchctl enable` and `launchctl bootstrap system /Library/LaunchDaemons/io.maknae.maknae-agentd.<id>.plist`; so a re-enrollment, or `--refresh-access`, restarts a running agent onto the new SecretID. The job runs as the account named in `UserName`, with the account's primary group and, through `initgroups`, `maknae-agents`. launchd restarts the agent 5 s after a crash or any other non-zero exit, and has no limit on how often; a `launchctl bootout` removes the job, so the agent is not restarted after it, whatever its exit status. A stop waits up to 131 s (`ExitTimeOut`) before launchd kills the daemon. The Agent Daemon's own messages, a start refusal among them, go to `/usr/local/var/log/maknae-agent/<id>/agentd.err`. A package upgrade restarts every loaded agent job onto the new binary with `launchctl kickstart -k`.

When an entry cannot be written or does not read back, the agent is enrolled but cannot read its configuration. Fix the cause and run `sudo maknae enroll agent <id> --refresh-access`. It first admits the account `enrollment.yaml` names again, with every check enrollment runs (the account still exists with the recorded uid, is still in `maknae-agents`, is not root, the principal, a Maknae daemon account, a person bound in `bindings.yaml` or another agent's account), and refuses, granting nothing, when one fails: `agent <id> was enrolled for account <account> with uid <n>, but <account> now has uid <m>` names a changed uid. Then it grants the same list again, reading each entry back. It writes the account's uid into the agent's state file when the file exists without one, and never changes a uid the file already holds. On Linux it then reads the fence's inputs again, rewrites the fence's `rules.conf` and the user manager's drop-in, and rewrites the instance's `account.conf` from the account's current passwd home, refusing a home enrollment would refuse; it reloads the fence, reads it back, and restarts `maknae-agent@<id>`; so it also applies a changed home and a changed Vault address, resolver or proxy listen address. It makes no Vault request and refuses an id with no `enrollment.yaml`. An entry is lost when its file is replaced, so run it after installing or replacing `persona.md`.

**Named residuals.**

- On macOS, the loaders' mode checks read only the POSIX mode bits, so they cannot see an ACE root adds to a configuration file or directory. A wider ACE added by hand is not refused at load.
- On macOS, the System keychain items that hold each agent's SecretID and identity key trust the one signed `maknae-agentd` binary, which every agent runs, so one agent's process could read another agent's. The SecretID's CIDR binding and the uid checks bound it: the issue socket issues an agent's leaf only to that agent's uid, and the agent socket and its control socket refuse a leaf for one agent on another agent's uid.
- On macOS, an upgrade restarts each agent job with `launchctl kickstart -k`, which may kill the daemon before it revokes its Vault login; the login then lives until `agent_token_max_ttl`.
- On macOS, a stop that is not a `launchctl bootout`, followed by a failed revoke, exits non-zero, and launchd starts the agent again. A usage refusal (exit 2) is restarted every 5 s: launchd has nothing like `RestartPreventExitStatus`.
- On macOS, there is no MAC layer and no `NoNewPrivileges`, so a compromised agent process could reach a person without the kernel: a logged-in person's terminal through the setgid `/usr/bin/write`; a person's mailbox through local mail (`sendmail` and the setgid `/usr/sbin/postdrop`, delivered to `/var/mail/<person>`); and every logged-in terminal through a syslog emergency message, which `/etc/asl.conf` configures macOS to broadcast. Its network egress is unrestricted, TCP and UDP to any host; bound it with a `pf` rule on the agent's uid.
- On macOS, nothing bounds or rotates `agentd.err`. The agent's account owns it and can grow it until the Data volume is full; that volume also holds the audit trail and the state store, so a full volume makes `maknaed` refuse every request, because an audit write that fails fails closed. Rotating it by rename would free nothing, because launchd holds the file open.
- The agent exits non-zero when revoking its own Vault login fails or takes longer than the shutdown bound.
- If the agent's 30 s wait for its login supervisor ends while the supervisor is logging in again, a token Vault issued but the agent never stored is not revoked and lives until its TTL.
- On macOS, an existing `deny` ACE for the account, listed before the ACE enrollment adds, wins. The grant reads back, but the Agent Daemon's read is refused at run time. On `agent.yaml`, `enrollment.yaml` or a CA certificate it fails closed at start, naming the file it cannot read; on `persona.md` it starts, and each task that reaches that file stops `persona-unavailable`. Remove the deny ACE and run `--refresh-access`.


**Rotating.** `sudo maknae enroll agent <id> --account <service-account> --bind-cidr <cidr>… <provider flags> --rotate` takes the same `--account` and mount as the enrollment, and `--bind-cidr`, `--provider`, `--model`, `--key-subpath`, `--key-field` and `--context-tokens` again. `--persona`, `--output-tokens` and `--approle-mount` are optional: a flag you give wins, and one you leave out keeps the value the agent's `agent.yaml` holds (`persona`, `provider.output_tokens`, `vault.auth.mount`), and takes the default only when there is no `agent.yaml`, as after `maknae enroll remove-agent`. To clear a kept `provider.output_tokens`, remove the key from `agent.yaml` before the re-enroll. An `agent.yaml` that does not load stops the enroll, naming the file, before anything changes; correct or remove it. So does a `--context-tokens` and `--output-tokens` pair the Agent Daemon would refuse at start (`context_tokens` less `output_tokens` must exceed 3,712), whether the output bound was given or kept. The enroll rewrites `agent.yaml` and grants the agent's read access again. It mints and seals the new SecretID before destroying the old one, and an accessor stays recorded in the state file until its destroy succeeds. Every enrollment, first or rotating, also lists the role's SecretID accessors in Vault after sealing and retires each one except the new SecretID's, so a SecretID that an interrupted earlier run minted but never recorded is destroyed too. That includes a SecretID another host holds for the same id, which is why an agent id is enrolled on one host only. A different account or mount means de-enrolling first.

**What `maknaed` reads.** At every start and reload `maknaed` reads `/etc/maknae/agents/` with `authz.yaml`, `bindings.yaml`, `sensitive.yaml` and `tools.yaml`, as one policy. The `agents/` directory and every file in it must be owned by root, not group- or world-writable and not world-readable, and each file in it must be a regular file with one link and at most 64 KiB (`tools.yaml`'s own rules are in §2.8). For each `agents/<id>/` that holds an `enrollment.yaml`, it runs the same account checks enrollment ran (above) and also refuses an enrollment whose recorded uid now names another account or whose account `bindings.yaml` binds under `admin`, `user` or `guest`. An enrollment that fails is ignored: the account keeps whatever role `bindings.yaml` gives it and the client socket as before, it is never admitted on the agent socket, and a `graph.identity` record says `agent '<id>' (uid <n>) is not enrolled: <why>`. The exception refuses the whole reload, and the running policy stands: an account that passes every other check but that `bindings.yaml` binds under `admin`, by name or `uid:` entry (``authz agents: the service account <account> of agent `<id>` is bound to admin in bindings.yaml; an agent never holds admin``). The same binding made by a live edit is refused the same way. `bindings.yaml` may list an enrolled agent's account under `adversary`, which contains it.

Each agent accepted is recorded as `agent '<id>' (uid <n>) is enrolled`, and one that is gone as `agent '<id>' (uid <n>) is no longer enrolled` (both `graph.identity`, `graph.anchor:"enrolling"`). A directory with no `enrollment.yaml`, a name that is not an agent id, or an entry that is not a directory is skipped and recorded as `agents/<entry> is skipped: <why>`. An `enrollment.yaml` or `policy.yaml` that does not parse, or an `enrollment.yaml` whose `agent_id` is not its directory's name, refuses the reload. A `policy.yaml` without an `enrollment.yaml` beside it is not read. `maknae status` counts these problems, and `maknae subject-list` lists each enrolled agent with its id; when `bindings.yaml` has no `bindings:` key it also lists the principal as `admin`, marked as the principal.

**The agent's policy (`policy.yaml`).** `/etc/maknae/agents/<id>/policy.yaml` is a commented starter that enroll writes when the file is absent, and root edits it from there. It holds this agent's grants and limits beyond its built-in tasks right (below); they never live in `authz.yaml`, and an `authz.yaml` `subjects:` entry that names an enrolled agent's account refuses the reload. Its keys are `schema_version: 1` and, each optional, the three keys of an `authz.yaml` `subjects:` entry (`permissions`, `actions` and `models`, with the grammar and rules of the runbook's Chapter 3 §7 and ADR-0032: the site `deny` is a floor, deny beats allow, and a limit never grants) `taskers` and `board`:

```yaml
schema_version: 1
permissions:
  allow:
    - "Read(~/notes/**)"
    - "Write(~/notes/**)"
actions:
  allow:
    - "fs.read"
    - "fs.write"
    - "fs.mkdir"
models:
  allow:
    - "local/llama"
taskers:
  - "alice"
  - "uid:1001"
  - "agent:hobi"
board: true
```

- Every agent holds a built-in tasks right whatever its `policy.yaml` says or whether it has one. Files: `Read(~/tasks/**)`, `Write(~/tasks)` and `Write(~/tasks/**)`, decided after the site `deny` and before the agent's own `permissions`, cited `rule:agents.<id>.tasks-right:allow:<i>` in the section `agents.<id>.tasks-right`. Actions: `session.new`, `session.prompt`, `session.close`, `tool.catalog`, `board.post` and `board.read`, added to an `actions.allow` the agent writes. The agent's `actions:` limit never refuses a file request the right decides; the role decides these actions, and the packaged `user` role holds all six.
- Without `permissions`, the agent holds no file access beyond its tasks right. `permissions.allow` replaces the site allow list for the agent and adds to the right.
- A `permissions.deny` whose path is `~/tasks` or begins `~/tasks/`, and an `actions.deny` that covers `session.new`, `session.prompt`, `session.close`, `tool.catalog`, `board.post` or `board.read` (`session.*`, `tool.*` and `board.*` included), refuse the reload. Any other deny loads and is outranked inside `~/tasks`.
- `actions` limits `fs.stat` and `fs.list` by its `fs.read` entry; naming either refuses the reload (§2.5).
- `actions` also limits `net.connect`, the action `maknaed` decides for each connection opened through `maknae-proxy`. An agent with an `actions:` key that calls entries routed `network: { via: maknae-proxy }` must list `net.connect` (or `net.*`) beside `tool.invoke`, and one that uses the web tools must list `net.connect` beside `web.fetch` or `web.search` (§6.9); otherwise each of those connections is refused at stage `policy`. The same holds for a `subjects:` entry's `actions:` in `authz.yaml`. Neither web action is in the tasks right.
- `admin.*` is always refused to an agent, except `admin.whoami`; no file can grant it.
- `agent.control`, the state poll on the control socket, comes with enrollment and is decided before the agent's `policy.yaml`: no file can grant it or deny it, and naming `agent.control` (or `agent.*`) in an `actions:` list or a role's `allow` refuses the reload. Containing the agent (binding its account under `adversary`) has its state polls recorded `deny` and answered with a state that stops the whole agent.
- `taskers` names who may task this agent with `session.task`: account names, `uid:<n>` entries and `agent:<id>` entries. Without the key, only people may task it; another agent may task it only when listed. `taskers: []` admits nobody. Each tasker also needs `session.task` from its own role; the shipped `authz.yaml` grants it to `admin` and `user`. How tasks are stored and bounded, and the partition each works in, are in §2.6.
- `board` is the agent's own switch for the message board (§2.9). It is off when the key is absent or `false`; only a YAML boolean is accepted (`true`, `True` or `TRUE` for on, `false`, `False` or `FALSE` for off), and any other value (`yes`, `"true"`, `1`, `{}`, an empty `board:`) refuses the reload. Changing it changes the agent's `agents.<id>` section digest.
- Unknown keys, and any `schema_version` other than `1`, refuse the reload.

**De-enrolling.**

```bash
sudo maknae enroll remove-agent <id> [--token-file <file>] [--verbose]
```

It takes the same operator token as enrollment (`--token-file` or a no-echo prompt, never an argument) and runs in this order:

1. On Linux it stops `maknae-agent@<id>` and, where the `maknae-launch` package is installed, the agent's helper `maknae-launch@<uid>`, waiting for them to stop, disables the agent's instance, then removes the agent's `account.conf` (leaving the empty drop-in directory) and runs `systemctl daemon-reload`. The fence stays enabled and loaded until step 9. When the stop is refused, it removes nothing. On macOS it runs `launchctl bootout system/io.maknae.maknae-agentd.<id>` when launchd holds the job and waits up to 141 s for launchd to drop it, then removes the job's plist and the agent's log directory `/usr/local/var/log/maknae-agent/<id>` (a log directory it cannot remove is reported and left), and runs `launchctl enable system/io.maknae.maknae-agentd.<id>`, as the uninstaller does, so no `launchctl disable` on the label outlives the agent (launchctl cannot delete the entry itself). When the bootout is refused or launchd still holds the job, it removes nothing.
2. It removes the read access enrollment gave the agent's account from every entry on the grant list whose file still exists, and confirms each entry is gone; an entry the account does not hold is skipped. On Linux it removes the entry by uid, without recalculating the mask, so one left by an account deleted since enrollment goes too. On macOS an ACE names the account, so when the account no longer exists it warns that its ACEs are left in place (they grant nothing until an account of that name exists again) and continues. When an entry cannot be removed, it stops before removing anything else. A run whose `enrollment.yaml` is already gone has no account to remove access for.
3. It removes the registry files of the agent and, on Linux, of its helper (`/etc/maknae/identity/maknae-agent-<id>.pub` and `maknae-helper-<id>.pub`), then their sealed identity keys (`/etc/maknae/private/agent-<id>-identity-key.cred` and `helper-<id>-identity-key.cred`; on macOS the System-keychain item `io.maknae.maknae-agentd.identity-key`, account `<id>`). One already gone counts as removed.
4. It removes `/etc/maknae/agents/<id>/agent.yaml` and then `enrollment.yaml`, so the next reload of `maknaed` drops the agent whatever Vault does. A file or directory that is already gone counts as removed, so a run after a failed one completes from the state file.
5. It reads the agent's Vault role. When the role read errors for any reason other than not-found, it refuses. When the role is not found, it reads the entity `maknae-agent-<id>` (which does not depend on the mount): if the entity exists too, it refuses, saying the role was not found on the mount while the entity still exists (the recorded mount may be wrong), and changes nothing in Vault or locally beyond steps 1 to 4. If both are not found, Vault holds neither, so it skips the disable and the destroys, removes the sealed SecretID and the state file, and says the Vault role and entity were already absent. When the role exists, it reads the entity; if the entity is absent or has no alias on the agent mount named by the role's RoleID, it stops before changing anything in Vault and names what remains: the sealed SecretID and state file that exist, and the recorded accessors. Restore the entity and run it again, or clean Vault by hand.
6. It disables the entity.
7. It destroys every SecretID accessor of `agent-<id>` that the state file records or Vault lists. An accessor whose destroy fails stays recorded, the command exits non-zero, and running it again retries.
8. When no accessor remains, it removes the sealed SecretID (the `.cred` file on Linux, the keychain item on macOS) and the state file.
9. On Linux, last, it tears the fence down, in this order: `systemctl disable --now maknae-agent-fence@<id>` (a host without the fence template counts as done), removal of the fence's `rules.conf` and every `/etc/systemd/system/user@*.service.d/maknae-fence-<id>.conf`, together with each drop-in directory that leaves empty, `systemctl daemon-reload`, `systemctl stop user@<uid>.service`, `pgrep -u <uid>`, and `nft delete table inet maknae_agent_<uid>` when the table exists. The table is deleted only when `pgrep` finds no process running as the uid; a process it finds, or a `pgrep` that cannot answer, keeps the table and fails the teardown, with `processes <pid>, <pid> still run as uid <uid>` as the reason. Processes under the account's subordinate ids are not checked. This also runs when step 5 found neither the role nor the entity. The uid is the one `enrollment.yaml` or the state file recorded. Before step 1, when `enrollment.yaml` names a uid the state file does not hold, it writes that uid into the state file, so a run after a failed one still names the table once `enrollment.yaml` is gone. With neither, it deletes no table and exits non-zero with ``agent <id> was removed, but neither enrollment.yaml nor the state file recorded its account's uid, so its nftables table may remain: find the `inet maknae_agent_<uid>` table whose comment is "maknae agent <id>" in `nft list ruleset` and delete it with `nft delete table inet maknae_agent_<uid>` ``. A run that stops at any earlier step leaves the fence unit enabled with its drop-ins, so the account stays fenced, across a reboot or an `nftables.service` restart too, until a later run completes. When any part of the teardown fails, the command exits non-zero with ``agent <id> was removed except for its network fence (<why>); remove it by hand: `systemctl disable --now maknae-agent-fence@<id>.service`, delete /etc/systemd/system/maknae-agent-fence@<id>.service.d/rules.conf and /etc/systemd/system/user@<uid>.service.d/maknae-fence-<id>.conf, run `systemctl daemon-reload` and `systemctl stop user@<uid>.service`, stop every process `pgrep -u <uid>` lists, then run `nft delete table inet maknae_agent_<uid>` ``.

It ends by telling you to reload `maknaed`. The reload stops the agent on every component that holds its work (its daemon, its launch helper, the agents' tool runner, the Egress Daemon and the proxy), waits for at most 2 s for those connected to say they have, and only then removes it; its open tasks close as `agent-gone`. The agent's `policy.yaml`, `persona.md` and its directory are left in place, and the entity stays disabled. Disabling does not revoke tokens already issued, and `remove-agent` cannot revoke them because no token accessor is recorded: a login token the agent already holds stays valid until `agent_token_max_ttl`.

### 6.5 The `deployment` section

```yaml
deployment:
  mode: linux-host          # linux-host, macos-host or container
  account_source: userdb    # userdb or none; linux-host only
  directory_canary: maknae-canary   # optional; a directory account that always exists
```

`maknaed` refuses to start without it. `maknae enroll` sets `mode: macos-host` on macOS. On Linux it keeps the keys the section has and fills only a missing one: `mode: linux-host`, then, when the mode is `linux-host`, `account_source: userdb`, or `account_source: none` when the host has no `systemd-userdbd.socket` unit (el9 ships none). It warns whenever the file it writes holds `account_source: none` on `linux-host`. It follows the file at start (§3.2); a reload never applies it. `admin.config.show` discloses all three keys.

**`mode`** names the host, and the daemon checks it against the host at boot, refusing (exit 1) when they disagree. It never infers the mode from what it finds.

| `mode` | Required at boot | Refused when |
|---|---|---|
| `linux-host` | a Linux build, `/run/systemd/system` present | a container file marker is present: `/var/run/secrets/kubernetes.io/serviceaccount`, `/run/.containerenv` or `/.dockerenv` |
| `macos-host` | a macOS build | — |
| `container` | a Linux build, and a container file marker or a non-empty `KUBERNETES_SERVICE_HOST` or `container` variable | no marker is present |

A marker that cannot be examined refuses the boot. The check applies to the baseline the start runs (§3.2): over an accepted baseline whose mode the host confirms, a file whose mode it contradicts is recorded as an invalid change and the accepted mode runs. The environment variables only ever let `container` start; they never refuse `linux-host`. On `linux-host` and `macos-host` the daemon binds the client socket and checks every session as the runbook's "Session checks" describes. On `container` it binds no client socket at all and logs `maknaed: deployment.mode is container; no client listener is bound`; the human path in a container deployment is the gateway (#117).

**`account_source`** is where the daemon asks a local account's state on every request. `userdb` (the default on `linux-host`) asks `systemd-userdbd` (`/run/systemd/userdb/io.systemd.Multiplexer`) about each account listed in `/etc/passwd`; a locked, expired or not-yet-valid account is refused, and a userdbd that does not answer refuses every local account. `none` checks no account state, and each admission record says so (`admitted (account: not-checked:configured)`). Set `none` only on a host without `systemd-userdbd`, and set `userdb` once it is installed. On `macos-host` only `none` is accepted (omit the key); `container` mode checks no account state, so on `container` the key may not be set at all. A directory-backed account (SSSD, LDAP, AD) is never asked; its admission record reads `not-checked:directory` (#117).

**`directory_canary`** (optional, `linux-host` and `macos-host`) names an account that always exists in the source your people's accounts come from, so the daemon can tell a person removed from that source from a source that is not answering. When an agent's request cites a task whose chain a person started, the daemon looks up that person's uid. When the uid has no entry, it looks up the canary, then the uid again. Only when the uid is missing both times and the canary resolves in between is the person taken as removed: the agent's request is refused (`the task's root tasker has no account`) and the kernel stops all of that person's work, as `/stop all` would ([runbook](runbook.md#a-person-removed-from-the-directory)). A failed lookup, a canary that does not resolve, or no canary at all means the answer is unknown: the request goes on and nothing is stopped, so agents keep working through a directory outage. Without a canary, a removed person's tasks are never stopped this way, on Linux or macOS; contain the person instead (`adversary:` in `bindings.yaml`, §2.3). The canary vouches only for the source it lives in: name an account in the same source as your people (on a host whose people are local accounts, a local account), and one nothing else on the host looks up, so the host's cache is not kept warm for it. What it shows is narrower than it looks: the host's resolver may answer the canary from its cache without asking the directory, online as well as offline, so a cached canary beside a person the cache does not hold reads as removed; the second lookup of the uid helps only where the resolver does not cache the first "no such user"; and a person removed from the directory still resolves until the host's cache drops them. An empty name, or one containing `:`, `,` or a control character, refuses the start; so does the key on `container`.

### 6.6 The `forges` section

The git servers ("forges") this host authorizes, beside `providers` (§6.1). `maknaed` reads the list at start. A forge's `host` is a link server: listing one grants no network reach, and it is not a container network site.

```yaml
forges:
  - { name: github, kind: git, host: github.com,            provider: github }
  - { name: lab,    kind: git, host: gitlab.lab.local:8443, provider: gitlab }
```

The value is a list of at most **32** entries, and each `name` may appear once (`forges[<i>].name '<name>' is listed more than once`). Each entry has exactly the keys `name`, `kind`, `host` and `provider`, all required; any other key refuses with `unknown key '<key>' in 'forges'` (`crates/maknae-config/src/forges.rs`).

| Key | Accepted |
|---|---|
| `name` | 1 to 64 bytes of lowercase ASCII letters, digits and `-`. |
| `kind` | `git`, the only binding kind today. |
| `host` | a host name, an IPv4 literal or a bracketed IPv6 literal, with an optional `:port` in 1–65535 and no leading zero. It follows the same host rules as a provider `endpoint` (§6.1): refused are a scheme (`https://github.com`), a path, userinfo, whitespace, an empty host (`:22`), `a..b`, a leading or trailing `-` or `.`, and a port of `0`, `08` or `65536`. It is stored lowercased, and at most 255 bytes, so every forge can be a task binding's server. |
| `provider` | `github`, `gitlab`, `gitea` or `forgejo`. It tells the client which link forms to recognize. |

A malformed entry refuses start with `InvalidForge`, which reads `invalid forge config: <reason>` and names the entry by index, for example `invalid forge config: forges[0].host must be a host name or IP address with an optional port in 1 to 65535, at most 255 bytes, and no scheme, path or userinfo`.

- **No forges is a valid state.** An absent section, or `forges: []`, starts with an empty list. A `forges:` key with no value (YAML `null`) refuses start: `invalid forge config: forges must be a sequence of forge entries`.
- **A change applies by restart** (§3.2). An accepted change to `forges` is never installed live, alone or beside a live change.
- **Who may write the section.** The same as `providers` (§6.1): the file that contributes it, and the config directory and `config.d/`, must be root-owned and not group- or world-writable.
- **Disclosure.** `admin.config.show` shows `forges[].name`, `forges[].kind`, `forges[].host` and `forges[].provider` in the clear (the `Disclose` table beside `AuthorizedForge`, in `crates/maknae-config/src/forges.rs`). None of them is a credential.

**What the list does.** With the person's own `forges.yaml` (§6.6.1), it is the only list of servers a binding may name, and it names hosts only, never a repository or a path. A task binding is checked against this list alone; a person's conversation binding is checked against this list first and then the conversation's own personal forges.

- **Clients learn it from the catalog.** Every catalog `tool.catalog` permits carries every forge (§2.8), so a tasker's client can recognize a link to one. `maknae agent <name>` fetches the catalog once when the session opens; a subject refused `tool.catalog` gets no forge list, and its tasks are submitted with no bindings ([runbook](runbook.md#task-an-agent)).
- **Intake checks every binding against it.** A submitted binding whose server is not the `host` of a `kind: git` entry is refused, and the task with it: the trail reads `task not bound: server <server> is not the host of a git forge`. A sub-task's binding must also be one of its parent's, and its server must still be a forge's host.
- **The `provider` decides the link forms.** For `github`: `https://<host>/<owner>/<repo>/pull/<n>` binds that pull request, and any other link into a repository binds the repository; `owner/repo#<n>` binds the pull request when this list names exactly one forge, counting entries with the same `host` and `provider` as one. For `gitlab`: `https://<host>/<group>/…/<project>/-/merge_requests/<n>` binds the merge request, any other link binds the project before `/-/`, and, again with exactly one forge, `group/project!<n>` binds the merge request and `group/project#<n>` (an issue) the project. For `gitea` and `forgejo`, which share one recognizer: `https://<host>/<owner>/<repo>/pulls/<n>` binds that pull request, any other link into a repository binds the repository, and `owner/repo#<n>` binds the repository only, because issues and pull requests share one number space (`!<n>` is not a form). A first path segment that is the forge's own page (`settings`, `orgs` and the like on GitHub; GitLab's reserved names; Gitea's and Forgejo's reserved user names) never binds.
- **Remotes match on the hostname.** A working-directory remote such as `git@github.com:o/r.git` matches the forge whose `host` has that hostname, whatever its port, and the binding's server is the forge's `host` as written here. Two forges on one hostname (two ports, or two names) leave such a remote unbound.
- **A `github` forge observes reach.** Each task bound to it is checked at submission against GitHub, as the tasker and as the agent, and the result is sealed into the task as its `reach` (ADR-0037 decision 7). Nothing enforces `reach` yet: it is shown, listed and recorded, and the tool calls and tokens that will be bounded by it come later (#479). For the check the host needs: an `apis` entry for the forge's `host` in `minting.yaml` (§6.1.4), without which every task bound to the forge is refused; `egress-bounds.yaml` for its `vault.user_prefix` (§6.1.3); and, from each tasker, a forge login stored with `maknae forge login <host>` ([runbook](runbook.md#store-your-forge-login)). The agent side needs a `github_apps` entry on that `host` granted to the agent; without one the task is accepted with an empty reach. Any answer from GitHub but success refuses the task, including a 404 for a repository that does not exist, that the tasker's token does not cover, or that a working-directory remote still names after it moved: a stale remote refuses every task from that checkout. A `gitlab`, `gitea` or `forgejo` forge has no reach check: its bindings seal an empty reach, and `maknae forge login` takes no login for it.

#### 6.6.1 The personal `forges.yaml`

A person adds git servers of their own, such as a homelab Forgejo, in `~/.maknae/forges.yaml` (`$MAKNAE_CONFIG_DIR/forges.yaml` when that is set). It uses the site schema (§6.6) under a top-level `forges:` key:

```yaml
# ~/.maknae/forges.yaml
forges:
  - { name: homelab, kind: git, host: forge.lab.local:3000, provider: forgejo }
```

- **Custody.** The file is read with the same rules as the personal `sensitive.yaml` (§2.2): the user's own, mode `600` or `640`. An absent file is no entries. A malformed file, an entry that breaks the site grammar or a top-level key other than `forges` stops the CLI before the conversation opens, naming the file.
- **No count cap.** The cap of 32 belongs to `maknae.yaml`. The list is bounded only by the `session.new` frame: a conversation whose remotes, `sensitive.yaml` and `forges.yaml` do not fit in one request (65536 bytes) is refused at the CLI, naming the files.
- **A snapshot.** The CLI reads the file when it opens a conversation and sends the entries with `session.new`, with the bindings it made from the checkout's remotes (the runbook's [Bind a conversation to its checkout](runbook.md#bind-a-conversation-to-its-checkout)). The kernel checks each entry with the site parser, refuses the whole `session.new` if one fails or if two entries share a `name`, and stores them on the conversation. An edit takes effect in the next conversation, not the open one.
- **The site entry wins.** A personal entry whose hostname a site forge already has, with any port, is dropped at the CLI, and the site's entry is the one matched.
- **Recognition only.** A personal forge lets that person's conversation bind a remote on that host. It grants no network reach: container network sites stay the site's (`tools.yaml`), so a tool entry still needs the host in its `network.sites`.
- **The agent channel refuses it.** A `session.new` from an agent that carries a personal forge, or a binding, is refused: an agent's bindings come from its task.

---

### 6.7 The `board` section

```yaml
board:
  enabled: true
```

`enabled` is the site switch for the agent message board (§2.9). It must be a boolean: `"true"`, `1`, `null` or a list refuses the load (`invalid board config: board.enabled: not a boolean`), as does a `board` that is not a map. The section absent, `board: {}` and `enabled: false` all leave the board off. It applies by baseline accept and restart (§3.2), never by `SIGHUP`. A key other than `enabled` is `UnknownKey`.

### 6.8 The `proxy` section (#566)

Where `maknaed` binds the socket `maknae-proxy` asks, the bounds on its proxy identity map (#784), and the address tool launches pull their images through (#808). The section is required: without it `maknaed` refuses to start (`required config section 'proxy' is missing`).

```yaml
proxy:
  socket_path: /run/maknae/proxy.sock   # optional; the default on Linux
  address: "127.0.0.1:9797"             # required for a tool launch on this host
  max_identities: 4096
  max_identities_per_subject: 256
```

- **`max_identities`** (required) is the most proxy identities `maknaed` holds at once, and **`max_identities_per_subject`** (required) the most one subject holds: one person, by username, or one agent, by its account. Each is an integer of at least 1, with no default. `maknaed` mints a pull identity for each permitted local `tool.invoke`, whatever the entry's `network`, a second identity for one routed through `maknae-proxy`, and one for each permitted `web.fetch` or `web.search`, and holds each until its deadline. Before it mints one it drops the identities whose deadline has passed, so only live ones count. When the map is at either bound, the call is refused with posture `unavailable`, and the caller is answered `not authorized` and recorded once, with the reason `tool.invoke: the proxy identity map is full` or `web: the proxy identity map is full`. The shipped values, which `maknae enroll` writes when the keys are missing and otherwise keeps, are starting points that **have not been measured**. A missing bound, a value below 1 and a non-integer refuse boot (`invalid proxy config: proxy.max_identities: required`, `... must be at least 1`, `... not an integer`).
- **`socket_path`** is optional, an absolute path. The default is `/run/maknae/proxy.sock` on Linux and `/usr/local/var/run/maknae-proxy/proxy.sock` on macOS. `maknaed` creates the socket `_maknae:_maknae-proxy 0660`, answers only the `_maknae-proxy` uid, and reads the peer uid before the first byte. A relative path, a non-string value, a non-map `proxy` and any other key under `proxy` refuse boot (`invalid proxy config: proxy.socket_path: not absolute`). Keep it equal to `proxy.yaml`'s `kernel_socket` (§2.10).
- **`address`** is the `127.0.0.1:<port>` the launch helper pulls images through. It must equal one of `proxy.yaml`'s `listen` entries (§2.10); the helper checks that the listener there belongs to `_maknae-proxy` before it uses either identity, so a mismatch refuses every launch at that check. `maknaed` signs it into every local-lane launch as `proxy.address`, beside a pull identity it mints for that launch, so a launch on this host takes one identity from the map with `network: none` and two with `network: { via: maknae-proxy }`. It is optional for boot, but while it is unset every local tool launch is refused with posture `unavailable` and the reason `tool.invoke: proxy.address is not set`. Only `127.0.0.1` with a non-zero port is accepted, because the launch's relay reaches the host's IPv4 loopback only: `[::1]`, another loopback address, a non-loopback address, port 0 and a non-string value refuse boot (`invalid proxy config: proxy.address: not an IPv4 address`, `... not 127.0.0.1`, `... not a loopback address`, `... port is zero`, `... not an ip:port`, `... not a string`).
- A mode with no client listener leaves the socket unbound, and `maknaed` says so in the journal (`maknaed: <path> is not bound: <why>`).
- The proxy's own bounds are not here; they are `proxy.yaml` (§2.10).
- An edit applies by `maknae baseline-accept` and a restart (§3.2), never by `SIGHUP`. `maknae config-show` discloses all four keys.

### 6.9 The `web` section (#566)

The `web_fetch` and `web_search` tools. Absent, both are off: the model is not offered them, and a request for either is refused `web tools are not configured`. Each call is an ordinary `maknae-proxy` client: `maknaed` decides it, mints a proxy identity for that one call, and decides every connection under it (runbook, [Enable the web tools](runbook.md#enable-the-web-tools)).

```yaml
web:
  proxy: "127.0.0.1:9797"
  sites: [example.com, "docs.rs:443", "intranet.example:8080"]
  max_bytes: 262144
  timeout_ms: 15000
  search:
    engine: searxng
    url: https://search.example.com
```

| Key | Type, unit | Required | Meaning |
|---|---|---|---|
| `proxy` | `ip:port` | yes | The `maknae-proxy` listener the tools connect to. Loopback only, and a port other than 0. **It must equal one of `proxy.yaml`'s `listen:` addresses** (§2.10); `maknaed` does not read `proxy.yaml`, so nothing checks that they agree. On Linux the tool reads `/proc/net/tcp` and `/proc/net/tcp6` before it sends the identity and refuses the call unless the listener at this address is the `_maknae-proxy` account's. macOS reads no listener owner, so there a value that names another listener sends it the call's identity and URL. |
| `sites` | list of sites | yes, at least one | The sites `web_fetch` may reach, for people and agents alike, in the `tools.yaml` site grammar (§2.8): `host`, `host:port`, `[v6]`, `[v6]:port` or an address. A portless site admits ports 443 and 80, as in `tools.yaml`, for `http` and `https` URLs alike. `"*"` (quoted) admits every host; a fetch is screened by the `web.sites` entry that allows its target, so under `"*"` a URL naming a loopback or link-local address is refused on a direct route (with `upstream` set, the upstream decides what it reaches), and a site other than `*` that allows the target decides the screen. |
| `max_bytes` | bytes | yes | The most bytes of a response body one call reads; the connection is dropped there, and the text is cut on a character boundary and marked truncated. The tool reserves this much for each call before it reads, so a value it cannot hold refuses the call. No default; the shipped example's value **has not been measured**. |
| `timeout_ms` | milliseconds | yes | The bound on one call, and the lifetime of its proxy identity. No default. |
| `search` | map | no | The search engine `web_search` asks. Without it only `web_fetch` is offered, and `web_search` is refused `web search is not configured`. `engine: duckduckgo` takes no `url` and reaches `html.duckduckgo.com:443`. `engine: searxng` needs `url`, an `http` or `https` URL with a host and no userinfo, query or fragment; the search is `<url>/search?format=json&q=<query>`, and the engine's host and port are the only site a search reaches. The engine's site need not be in `sites`. |

**Who may call them.** Each call is decided as its own action, `web.fetch` or `web.search`, on the role's grant; `web.fetch` does not stand in for `web.search`, and `web.*` names both. The shipped `authz.yaml` grants both to `admin` and `user`; `guest` holds neither. An `actions:` allow list, in a `subjects:` entry of `authz.yaml` or an agent's `policy.yaml`, must list the web action **and** `net.connect` (or `web.*` and `net.*`): the call is decided as the web action, and each connection under its identity as `net.connect`, so a list without `net.connect` permits the call and refuses its connection at stage `policy`. Neither action is in an agent's tasks right (§6.4).

**Refused before the decision.** A call off the local lane (`web tools need the local lane`); an agent's call that cites no task; a URL that is not an absolute `https` or `http` URL with a host, that carries a user name or password, or that is `http` to a listed host none of whose matching sites names a port. Every refusal answers the client `Unauthorized`, and the trail records why (runbook).

**What the model sees.** Text only: a `text/plain`, `text/markdown`, `text/html`, `application/xhtml+xml` or `application/json` body, HTML reduced to its text; any other type is refused. A redirect is not followed: the model is told its target and may fetch it in a new call. A search shows at most 10 results. The text is wrapped in `<untrusted-web-content host="...">`, and the call's own identity is masked wherever it appears. Fetched content informs and never authorizes.

**Applies by restart.** `web` is a baseline section (§3.2): an edit applies by `maknae baseline-accept` and a restart, never by `SIGHUP`. `maknae config-show` discloses `proxy`, `sites`, `max_bytes` and `timeout_ms`; `search` is withheld, since a SearXNG URL can itself be a deployment secret.

### 6.10 The `tls` section

`tls` chooses, for each of two sides, the certificate authority, the crypto profile and whether 256-bit curves are refused. `internal` is `maknaed` and its components. `external` is clients: its settings are checked and its issuing CA must differ from the internal one, but no certificate is asked of it, so Maknae does not contact it. The two sides never share an issuing CA, and `maknaed` refuses to start when they do; they may chain to the same site root.

```yaml
tls:
  internal:
    profile: cnsa2                  # default; also preferred, fips1403
    refuse_256_bit_curves: true     # default for this side
    ca: vault                       # maknae (default), vault or cert_manager
    issuing_ca_file: /etc/maknae/tls/internal-issuing-ca.crt
    vault:
      url: https://vault.example:8200
      ca_file: /etc/maknae/tls/vault-ca.crt
      namespace: maknae             # optional, Vault Enterprise only
      auth:
        type: approle
        mount: maknae-approle
        role_id: <role id>
      pki_mount: maknae-pki-int
      pki_role: maknae-plane
  external:
    profile: preferred              # default; also fips1403
    refuse_256_bit_curves: false    # default for this side
    ca: maknae
```

An absent section, an absent side and an absent key take the defaults: Maknae's own CA on both sides, `cnsa2` with 256-bit curves refused inside, `preferred` with them allowed outside. No secret goes in the file.

| Key, under `tls.internal` or `tls.external` | Required | Meaning |
|---|---|---|
| `profile` | no | `internal`: `cnsa2` (default), `preferred` or `fips1403`. `external`: `preferred` (default) or `fips1403`, and never `cnsa2`. |
| `refuse_256_bit_curves` | no, default `true` inside and `false` outside | `true` or `false`. `true` refuses P-256, X25519 and Ed25519. |
| `ca` | no, default `maknae` | `maknae`, `vault` or `cert_manager`. `cert_manager` is checked like the others and stops `maknaed` at start as not supported yet. |
| `issuing_ca_file` | with `vault` or `cert_manager` | The certificate of the CA that signs this side's certificates. On the internal side it is the only anchor the control plane trusts; nothing trusts a root above it. |
| `vault.url` | yes, in a `vault` block | An `https` URL of the server alone: no userinfo, path, query or fragment. With no port it is port 443, which a host with Maknae's SELinux policy cannot label for Vault (443 is `http_port_t`): there `maknae enroll` refuses port 443, naming `tls.internal.vault.url`, before it asks for a token or changes anything. Elsewhere it works. |
| `vault.ca_file` | yes, in a `vault` block | The CA certificates that check the Vault server at `url`; it may hold more than one. Like `issuing_ca_file`, it must be root's, with every directory above it, and writable by no one else. |
| `vault.namespace` | no | A Vault Enterprise namespace. |
| `vault.auth.type` | yes, in a `vault` block | `approle`. |
| `vault.auth.mount`, `vault.auth.role_id` | yes, in a `vault` block | The AppRole mount, and `maknaed`'s RoleID, which is not secret: 1 to 1024 characters of `[A-Za-z0-9._-]`. One host per mount: `maknae enroll` destroys every SecretID of the role `maknaed` on this mount, so two hosts that name the same mount destroy each other's login. Give each host its own mount and role ([runbook, Vault as the internal CA](runbook.md#vault-as-the-internal-ca)). |
| `vault.pki_mount`, `vault.pki_role` | yes, in a `vault` block | `maknaed` signs at `<pki_mount>/sign/<pki_role>`; `pki_role` is one path segment. **The role must set `key_usage = ["DigitalSignature"]`.** Vault's default role allows more key usages, and `maknaed` refuses a certificate that carries them. **A role made by hand must also set `not_before_duration = "60s"`.** `maknaed` accepts a certificate whose end is up to 60 seconds after the one it asked for, to allow for Vault's clock, but it refuses one that is not yet valid. Vault's default backdates the start by only 30 seconds, so a Vault clock 31 to 60 seconds ahead would give certificates that `maknaed` refuses. [`deploy/vault-ca`](../deploy/vault-ca/README.md) is a Terraform example. |
| `cert_manager.url` | yes, in a `cert_manager` block | An `https` URL without userinfo, a query or a fragment. |
| `cert_manager.ca_file` | yes, in a `cert_manager` block | The CA certificate that checks the server at `url`. |
| `cert_manager.namespace` | yes, in a `cert_manager` block | A DNS name. |
| `cert_manager.auth.type`, `cert_manager.auth.token_file` | yes, in a `cert_manager` block | `service_account`, and the file holding its token. |
| `cert_manager.issuer.name`, `.kind`, `.group` | yes, in a `cert_manager` block | `name` and `group` are DNS names; `kind` is not empty. |

**What is checked.** Every key that is present is checked, whether or not the side's `ca` uses it, so an unused `vault` or `cert_manager` block must still be complete. A refusal names the key by its dotted path, for example `tls.internal.vault.url: missing` or `tls.external.extra: unknown key`. Every `*_file` is an absolute path. `issuing_ca_file` and `vault.ca_file` must also be under the configuration directory (`/etc/maknae`), with no `..`, because `maknaed`'s confinement reaches nothing else. `vault.auth.mount`, `vault.pki_mount`, `vault.pki_role` and `vault.namespace` are at most 256 bytes of `[A-Za-z0-9._/-]`, with no leading or trailing `/`, no `.` or `..` segment, and no leading `auth` segment. A DNS name is lowercase letters, digits and `-`, in labels of at most 63 characters joined by `.`, at most 253 in all; no label starts or ends with `-`.

**At start.** `tls` follows the file at each start of `maknaed` (§3.2). `maknaed` checks, in this order, and refuses to start at the first that fails: the `tls` section itself; `cert_manager`; that `/etc/maknae-external/external.yaml` holds the five values of this `tls` (a refusal names each value that differs, as `tls.internal.ca is maknae there`, and `sudo maknae first-start`, which writes the copy again); each side's issuing CA, which is `/etc/maknae/tls/maknae-internal-issuer.crt` and `/etc/maknae/tls/maknae-client-ca.crt` under Maknae's CA and the side's `issuing_ca_file` otherwise; that the anchor copy `/etc/maknae/tls/maknae-int-ca.crt` is the internal side's issuing CA; that the two sides' issuing CAs hold different public keys; and, when `deployment.mode` binds listeners, the `maknae` and `maknae-agents` groups and that each listener's directory takes a socket; and with Vault on the internal side, that `vault.ca_file` is root's, with every directory above it, and writable by no one else (`tls.internal.vault.ca_file <path>: <cause>`). With Vault on the internal side it then reads its SecretID (none: `... maknaed has no Vault login; run sudo maknae enroll`), logs in to Vault, has its own certificate signed and checks it, and serves nothing before that check passes, so a host that fails an earlier check has Vault sign nothing. A failure of the cryptographic provider's own check stops the start before any of these, with the provider's message. When `maknae.yaml` or a `config.d` member was refused for another section and the accepted sections run, each refusal of the accepted `tls` above names the refused files and their cause in the journal instead of `maknae first-start`, which cannot help until they are fixed; the trail records `the tls section last accepted cannot start, and maknae.yaml or its config.d was refused (cause in the journal)`.

**In `maknae status`.** `internal_at_start` and `external_at_start` print each side as `maknaed` started under it: `ca=`, `profile=` and `refuse_256_bit_curves=`, and on the internal side `warning=the internal profile is <profile>, weaker than cnsa2` under `preferred` or `fips1403`. A kernel that predates them prints `not reported`.

**`ca_file` and `maknae enroll`.** `maknae enroll` writes `/etc/maknae/tls/vault-ca.crt` from `--vault-ca` on every run. `vault.ca_file` may name that file only when the CA's Vault is the Vault enroll is given. Use another file name otherwise, or enroll overwrites it. Before it asks for a token, enroll holds `vault.ca_file` to the owner rule `maknaed` does (`tls.internal.vault.ca_file <path>: <cause>; nothing was changed`). When `vault.ca_file` is that copy, enroll trusts `--vault-ca` instead. Both `maknaed` and enroll trust the Vault with the bytes they checked and do not read the file again.

**Disclosure.** `maknae config-show` shows `ca`, `profile`, `refuse_256_bit_curves`, `url`, `namespace`, `pki_mount`, `pki_role`, `auth.type`, `auth.mount` and the `issuer` keys. It withholds `role_id` and every file path.

**What a site gives up.** The recommended arrangement is Maknae's own CA with `cnsa2`, or an outside CA whose issuing CA is ML-DSA-87. Component keys and certificates are ML-DSA-87 under every internal profile.

- **An outside CA.** Whoever can sign with its issuing CA can make a certificate for any component, so its operator is part of the trusted base, and it has to be available when the components that depend on it start. Revocation stays with Maknae's own list; the CA may show a revoked certificate as valid until it expires.
- **A classical issuing CA.** Maknae accepts an RSA or ECDSA issuing CA from an outside CA, and who a component is then rests on a classical signature: whoever breaks that algorithm can forge a component's certificate. An RSA or ECDSA site root above an ML-DSA-87 issuing CA gives nothing up, because only the issuing CA is trusted. A P-256 issuing CA is refused while `refuse_256_bit_curves` is `true`.
- **A weaker internal profile.** `preferred` and `fips1403` allow between components what `cnsa2` does not: AES-128-GCM, the hybrid key-exchange groups (ML-KEM-768 ones among them), classical P-384 key exchange and, with `refuse_256_bit_curves: false`, classical P-256. `maknaed` starts, and warns in its journal and in `maknae status`. `fips1403` also offers TLS 1.2, but its TLS 1.2 suites cannot authenticate an ML-DSA-87 certificate, so between components only TLS 1.3 completes.

---

## 7. Accepted YAML

Maknae parses a **restricted, reject-exotic** subset of YAML. The intent is that a
config file means exactly one thing, with no surprising YAML features on a
security-relevant input.

**Accepted:**

- Mappings, sequences, and scalars. Mapping key order is preserved.
- Scalar typing follows the YAML 1.2 core schema: `null`/`~`, `true`/`false`,
  integers, floats, and strings. A **quoted** scalar is always a string (`"1"` is the
  string `1`, `1` is the integer).
- A single leading byte-order mark (BOM) is stripped.

**Rejected (each refuses the load with a hard error — see §8 for the exact variant):**

- **Duplicate mapping keys** — never last-wins (a `DuplicateKey` error, not `Parse`).
- **Aliases** (`*anchor`) and **tags** (`!!str`, `!foo`). An anchor definition on its
  own is inert (the value builds), but *referencing* it via an alias is rejected.
- **Multiple documents** (`---` separators).
- **Non-string mapping keys** (e.g. `1: a`, `true: a`) and **container keys**.
- **Non-finite floats** (`.inf`, `.nan`, `1e999`) and integers too large for a 64-bit
  signed integer (no silent lossy conversion).
- **Nesting deeper than 128 levels.**

Malformed input always fails closed to a hard error (the exact variant per §8) — no
partial or wrong value is ever produced.

---

## 8. Validation and errors (fail-closed catalogue)

Every failure below refuses the operation. The names are the config crate's error
variants. Most are raised by the **directory load** itself; `InvalidCeiling` is raised
by the **typed ceiling read** (`ceiling_from_core`, §4.1), and `UnknownKey` by the
individual **section parsers**, two of which live outside `maknae-config` (`vault`'s in
`maknae-vault`, `core`'s own level in `maknae-kernel`'s boot). `egress-bounds.yaml` is
not part of the directory load at all and is read by the DEPUTY as well as the daemon,
and `providers.yaml` is read by the CLI. One name below is not the config crate's:
`UnknownRole` is `maknae-authz-basic`'s.

| Condition | Error |
|---|---|
| Missing `maknae.yaml`, unreadable file, invalid UTF-8, or a non-regular file (FIFO/socket/device/directory) | `Io` |
| Malformed / rejected YAML (see §7) | `Parse` |
| Duplicate mapping key within a file | `DuplicateKey` |
| A config file or directory with world/other permission bits | `InsecurePermissions` |
| A config file or `config.d/` that is a symlink | `Symlink` |
| Non-Unix platform (permission model unavailable) | `PermissionsUnsupported` |
| A config file whose root is not a mapping | `NotAMap` |
| A top-level key matching no registered section | `UnknownSection` |
| The same section in two `config.d/` files | `DuplicateSection` |
| A required section absent from every source | `MissingSection` |
| `core` defined in a `config.d/` file | `CoreOverride` |
| A caller registering a reserved name (`core`) | `ReservedSection` |
| A duplicate section name in the registration | `DuplicateSpec` |
| `egress-bounds.yaml` read but refused: a missing `vault` block or key, a fragment outside `[A-Za-z0-9._/-]` or with an empty, `.`, `..` or `data` segment, a value over 256 bytes, a `call_timeout_ms` that is not an integer or is outside `1000..=440000` (§6.1.3). Reads `egress-bounds.yaml: <reason>`; an unknown key such as `key_vault_path_prefix`, or `kv_mount` outside `vault`, is `UnknownKey` | `InvalidEgressBounds` |
| The `egress` section (§6.2): a non-map section, a value of the wrong type or out of range (#240) | `InvalidEgress` |
| **A key no parser reads** — in `maknae.yaml`'s `core` (own level), `transport`, `audit`, `principal`, each `providers` entry, each `forges` entry, `egress`, `deployment`, `board`, `proxy`, `web`, `web.search`, `vault` and `vault.auth`; in `core.handling` and `core.handling.ceiling`; in `egress-bounds.yaml` and its `vault` block (`egress-bounds.yaml/vault`); in `providers.yaml` at its top level (`providers.yaml`), each entry (`providers.yaml/providers`) and each entry's `key` (`providers.yaml/providers/key`); in `ui.yaml`, which refuses the file and not the session (§2.13); and at `authz.yaml`'s map levels (the document, `permissions`, each role body under `roles:`/`destinations:`, each `subjects:` entry, and its `permissions`, `actions` and `models` maps — a mistyped ROLE NAME is `UnknownRole`, not this). **Not** `lake` or `core.identity`, which are deliberately open (§3) (#210) | **`UnknownKey`** |
| A present-but-malformed `core.handling` ceiling | `InvalidCeiling` |
| `transport.prompt_max_bytes` outside 65536..=16777216 (default 1048576 since #372; it bounds prompt-class frames only, and control and attempt frames have fixed caps) | `InvalidTransport` |
| The `providers` section (§6.1): not a list (a null `providers:` included), more than 32 entries, a duplicate `name`, an entry that is not a map, a missing or malformed `name`, `endpoint` or `models`, a malformed `reasoning_effort`, an `output_tokens_field` other than `max_completion_tokens` or `max_tokens`. Reads `invalid provider config: <reason>` | `InvalidProvider` |
| The `forges` section (§6.6): not a list (a null `forges:` included), more than 32 entries, a duplicate `name`, an entry that is not a map, a missing or malformed `name`, `kind`, `host` or `provider`. Reads `invalid forge config: <reason>` | `InvalidForge` |
| A key named `key`, `api_key`, `apikey`, `token`, `secret`, `secret_key` or `bearer` in any `providers` contribution, shadowed ones included: `provider config carries a plaintext credential under '<field>': each user's key lives in Vault under their own login, never in the config` | `ProviderPlaintextKey` |
| `maknae.yaml`, any `config.d/` member, `<config-dir>` or `config.d/` not root-owned, or group/other-writable: `<path> must be owned by root and not group- or world-writable, as must every maknae.yaml and config.d source and the directories that hold them` | `SourceNotRootOwned` |
| `core.handling.policy` names a system the build does not carry: `core.handling.policy names a classification system this build does not carry: '<name>'` | `UnknownClassificationPolicy` |
| `providers.yaml` (§6.1.1) malformed, or no entry selectable: `providers.yaml: <reason>` | `UserProviders` |
| `ui.yaml` (§2.13): not a mapping, or a `theme` that is not 1 to 32 ASCII letters, digits and `-`. Any other key is `UnknownKey`. Neither stops a session: it opens in `dark` (`mono` under `NO_COLOR`), and its first line reads `~/.maknae/ui.yaml: <reason>. Using the <name> palette.` | `InvalidUi` |
| `sensitive.yaml` (§2.5), host or personal: a missing `sensitive:` key, a `schema_version` other than `1`, an entry that is not a quoted string, or an entry that is relative, uses `~name`, or has a `.` or `..` component. An unknown key reads `sensitive.yaml: unknown key '<key>' in 'sensitive.yaml'`, and every other cause `sensitive.yaml: <reason>`. A missing host file is `NotFound` and refuses start | `InvalidSensitive` |
| `tools.yaml` (§2.8): a document that does not parse or is not a mapping, a `schema_version` other than `1`, a top-level key other than `schema_version`, `credential_classes` and `tools`, or a credential class named `none`. Reads `tools.yaml: <reason>`. A missing file is an empty catalog, and an entry that fails its own checks is disabled alone | `ToolsError` (`Invalid`, or `Config` wrapping the loader's error, such as `UnknownKey`) |
| `audit.readers` not a list of strings, an entry outside `^[a-z_][a-z0-9_-]{0,30}[$]?$`, or a name listed twice (§6.3) | `InvalidAudit` |
| The `deployment` section (§6.5) absent or not a map, `mode` missing, not a string or not one of the three: `invalid deployment config: deployment.mode: <what was found>; it must be one of linux-host, macos-host, container`. An `account_source` other than `userdb` or `none`, `userdb` on `macos-host`, or any `account_source` on `container`: `invalid deployment config: deployment.account_source: <reason>`. A `directory_canary` that is not a string, is empty, contains `:`, `,` or a control character, or is set on `container`: `invalid deployment config: deployment.directory_canary: <reason>` | `InvalidDeployment` |
| The `board` section (§6.7) not a map, or `board.enabled` not a boolean: `invalid board config: board: not a map` or `invalid board config: board.enabled: not a boolean` | `InvalidBoard` |
| The `proxy` section (§6.8) not a map; `socket_path` not an absolute path or not a string; `address` not `127.0.0.1:<port>` with a non-zero port; `max_identities` or `max_identities_per_subject` missing, not an integer or below 1: `invalid proxy config: proxy.<key>: <reason>`, for example `invalid proxy config: proxy.max_identities: required` | `InvalidProxy` |
| The `web` section (§6.9) not a map; `proxy` missing, not a loopback `ip:port` or port 0; `sites` missing, empty or holding an entry that is not a site; `max_bytes` or `timeout_ms` missing, not an integer or not positive; `search` not a map, `engine` missing or not `searxng` or `duckduckgo`, a `searxng` engine without an `http` or `https` `url` with a host and no userinfo, query or fragment, or a `duckduckgo` engine with a `url`: `invalid web config: web.<key>: <reason>`, for example `invalid web config: web.sites: empty` | `InvalidWeb` |
| The `tls` section (§6.10): a key no parser reads, a missing key a chosen CA needs, or a value the table there refuses, named by its dotted path, for example `tls.internal.vault.url: missing`. No value of a refused `tls` is printed: a URL refused for its userinfo is named, not shown. `cert_manager` on either side parses and stops `maknaed` at start: `tls.<side>.ca: cert_manager is not supported yet` | `maknae-vault`'s `tls_from_section` refusal |
| `launch.yaml` (§2.11), read by `maknae-launch` at start and at each launch, and by `maknaed` at start and reload: not a mapping, `schema_version` missing or not the integer `1`, `swap` not a mapping, or `swap.allow_unencrypted` not a boolean. Reads `launch.yaml: <reason>`; a key the parser does not read is `UnknownKey` | `InvalidLaunchFile` |
| At an accept or in `sudo maknae audit-readers`: an `audit.readers` account that is missing or refused (§6.3): `audit.readers <name>: <why>` | `InvalidAudit` |

The baseline (§3.2) adds refusals of its own. At a start over an accepted baseline, a file that fails any row above is not a refusal: the daemon keeps the accepted baseline and records the files as an invalid change. The `tls` row is the exception: a file that parses with a refused `tls` refuses to start over an accepted baseline too. A trail move (§6.3) to a file outside the current trail's directory is `the audit trail may move only within <directory>`, and to a file root has not prepared, the open's own refusal, for example `<path> is not append-only; prepare it with chattr +a (Linux) or chflags sappnd (macOS) as root`; at a start either leaves the current trail in use. Once an accepted baseline exists, a missing trail refuses to start (exit 1): `the audit trail <path> is missing; prepare it as the runbook's "Move the audit trail" step does, then start`. An accepted baseline that no longer validates refuses to start with `accepted baseline cannot start: <cause>` in the journal, at the exit code of the row that failed; the trail records `accepted baseline cannot start (cause in the journal)`.

---

## 9. Examples

### 9.1 Minimal — Public (the default)

The smallest useful config. No `handling` block, so the instance runs at the Public
baseline (reach and ingest publicly available information only).

`maknae.yaml`:

```yaml
core:
  schema_version: 1
  identity:
    instance_id: "maknae-lab-1"
    name: "Maknae — Lab"
    domain: "DoD DevSecOps"
    urn_root: "urn:maknae"
deployment:
  mode: linux-host
proxy:
  max_identities: 4096
  max_identities_per_subject: 256
```

`deployment` and `proxy` cannot be dropped (§6.5, §6.8): without either, an empty
`maknae.yaml` included, the daemon refuses to start, naming `deployment.mode` or the
`proxy` section. Without `core` it still runs at the Public baseline.

### 9.2 CUI — a private-network deployment

To reach beyond the public gate, declare a **complete** `handling` block. This example
authorizes CUI (the ingest gate reads as `Gated`):

`maknae.yaml`:

```yaml
core:
  schema_version: 1
  identity:
    instance_id: "maknae-enclave-1"
    name: "Maknae — Enclave"
    domain: "DoD DevSecOps"
    urn_root: "urn:maknae"
  handling:
    ceiling:
      classification: "UNCLASSIFIED"
      sci: false
      releasable_to: []
      cui_permitted: true
      cui_categories_permitted: ["SP-PRVCY"]
      dissemination_permitted: ["Distribution Statement C"]
    accreditation_ref: "ATO-2026-0042"
deployment:
  mode: linux-host
proxy:
  max_identities: 4096
  max_identities_per_subject: 256
```

> Remember: the whole block is required and strict. Setting only `cui_permitted: true`
> without the other five ceiling fields is **invalid** and refuses the load.

### 9.3 Authorizing providers in `config.d/`

Extension sections belong in `config.d/` (or inline in the base). `config.d/` files override the base **section by section**. A host that authorizes two providers:

```
/etc/maknae/                 # 0750 root:_maknae
├── maknae.yaml              # 0640 root:_maknae — core (+ inline sections)
├── egress-bounds.yaml       # 0644 root:root (root:wheel on macOS) — written by enroll; NOT a config.d member
└── config.d/                # 0750 root:_maknae
    └── 10-provider.yaml     # 0640 root:_maknae — the `providers` section (§6.1)
```

`config.d/10-provider.yaml`:

```yaml
providers:
  - name: openai
    endpoint: https://api.openai.com/v1/chat/completions
    models: [gpt-5.6-luna, gpt-5.6]
    reasoning_effort: none
  - name: local
    endpoint: http://127.0.0.1:8080/v1/chat/completions
    models: [llama]
    output_tokens_field: max_tokens
```

`/etc/maknae/egress-bounds.yaml`, as `sudo maknae enroll --deployment-id dev-01 --vault-url https://vault.example:8200` writes it with the default `--kv-mount` and `--user-prefix` (§6.1.3):

```yaml
vault:
  url: https://vault.example:8200
  kv_mount: maknae-kv
  user_prefix: maknae/users
deployment_id: dev-01
```

A user's `~/.maknae/providers.yaml`, choosing from that set (§6.1.1):

```yaml
providers:
  - label: work-luna
    provider: openai
    model: gpt-5.6-luna
    key:
      subpath: openai
      field: api_key
    context_tokens: 128000
    output_tokens: 16000
    default: true
  - label: home
    provider: local
    model: llama
    key:
      subpath: local
      field: api_key
    context_tokens: 32000
```

#### Permissions — stricter than §2.2 for this section

As §2.2 states for every section, `maknae.yaml`, every `config.d/` member **and** `<config-dir>` **and** `config.d/` must each be **root-owned** and **not writable by group or other** (`mode & 0o022 == 0`) — `loader.rs`'s `ROOT_ARTIFACT` (`owner: Some(0)`, `mode_mask: 0o022`). The file carrying `providers` is held to exactly that rule.

| Path | Valid | Refused |
|---|---|---|
| The file carrying `providers` | `640`, `600`, `440` — root-owned | **`660`** (group-writable), any world bit, any non-root owner |
| `<config-dir>`, `config.d/` | `750`, `700` — root-owned | **`770`** (group-writable), any world bit, any non-root owner |
| `egress-bounds.yaml` | `644` — root-owned | any group or other write bit, any non-root owner |
| `~/.maknae/providers.yaml`, `~/.maknae/sensitive.yaml`, `~/.maknae/forges.yaml`, `~/.maknae/ui.yaml` | `600`, `640` — the user's own | any world bit |

The failure names the path that failed (`SourceNotRootOwned`, §2.2). The packaged `/etc/maknae` (`root:_maknae 0640` under `0750`) satisfies this as shipped. **A dev-shape `~/.maknae/maknae.yaml` owned by the operator does not, by design** — the subject the loop runs as must not be able to authorize a destination for its own content. `config.d/` itself is checked as well as the file, because a subject who can write the directory could otherwise hide a root-authored override and hand the win to the base file.

#### The key is never in a file

No configuration file holds a provider key — not the root `providers` section (a key-named field refuses boot with `ProviderPlaintextKey`, §6.1), and not `providers.yaml` (an entry's `key` is a map naming where the key is; a string refuses, §6.1.1). Each user's key lives in Vault under their own login, at `<kv_mount>/data/<user_prefix>/<username>/<subpath>`, and the user loads it there themselves with their own `maknae login` identity: `docs/first-provider.md`, step U2. Each turn the CLI reads it response-wrapped and seals the wrapping token to the Egress Daemon, so neither `maknaed` nor any file on the host ever holds it (ADR-0028 §5).

#### `config.d/` mechanics that apply here (§2.1)

Only immediate entries are read; only `*.yaml` / `*.yml` (case-insensitive); dotfiles are skipped, so an editor's `.10-provider.yaml.swp` is harmless; a subdirectory or a **symlink** in `config.d/` is an **error**, not ignored; files are read in **lexical order**, which is why the example is named `10-provider.yaml`.

#### Verifying it loaded

- `maknaed` boots: a defect in `providers`, a missing or refused `egress-bounds.yaml`, or a missing `_maknae-egress` account refuses start by name (§6.1, §6.1.3, §6.2).
- `admin.config.show` shows each provider's `name`, `endpoint`, `models`, `reasoning_effort` and `output_tokens_field` in the clear (§6.1).
- The deputy's socket unit is enabled (`sudo systemctl enable --now maknae-egress.socket`, §6.2), or every permitted prompt is refused as not ready.
- Which roles may send content to a provider is a separate decision, made in `authz.yaml` (`roles:` and `destinations:`, destination `provider:<name>`) — see the runbook, Chapter 3 §7. An authorized provider is reachable by nobody until that grant exists.
- A user's first turn (`maknae login`, then `maknae -p "<prompt>"`) is `docs/first-provider.md`'s walk-through.
