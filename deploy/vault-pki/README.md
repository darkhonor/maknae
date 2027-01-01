# Maknae Vault objects (dev)

Terraform that provisions the **secrets side of Maknae in HashiCorp Vault** for development:
a **userpass** auth mount for local users with one **templated user policy**, the **KV v2**
mount holding each user's provider API keys, per Agent Daemon a read-only credential policy
and an **AppRole** role on a separate agent mount, the administrator policy that writes agent
credentials, the `maknae-egress` **AppRole** and GitHub App signing through **Transit**, and
the `maknae-enroll` and `maknae-enroll-agent` policies. It creates no PKI objects: for a
site that has Vault sign Maknae's certificates, see [`../vault-ca`](../vault-ca/README.md).

This Terraform is one way to create the Vault objects Maknae uses, not a requirement: Maknae checks the mounts, roles, policies and entities it needs, not how they were made, and a deployment may manage Vault its own way. `docs/configuration.md` §6.4 and ADR-0033 decision 9 list what an Agent Daemon needs.

## What it stands up

- **Userpass mount** (`maknae-userpass`, ADR-0028) — each local user's single Vault
  identity. The Vault username must equal the local username.
- **`maknae-user` policy** — templated on the userpass alias name, so each user reaches
  only `<kv_mount>/data/<user_prefix>/<own username>/*` (every read must be
  response-wrapped: `min_wrapping_ttl = "1s"`) and the matching `metadata/` paths, and looks
  up and revokes its own token.
- **Users** — one `vault_userpass_auth_backend_user` per entry of `maknae_users`, carrying
  no policy of its own, with an 8h token TTL and a 24h maximum. The user token does
  **not** carry Vault's `default` policy (`token_no_default_policy = true`). The `maknae`
  CLI needs nothing from it: it calls only the userpass login, `auth/token/lookup-self`,
  `auth/token/revoke-self` and the response-wrapped read of the user's own KV key. It never
  renews a token.
- **User identities** — one identity entity per user, named `maknae-<user>`, with one
  alias: the username, on the userpass mount.
- **`maknae-users` group** — an internal identity group whose members are those entities;
  it carries the `maknae-user` policy, so every user token gets it as an identity policy.
- **KV v2 mount** (`maknae-kv`) — provider API keys, one subtree per user. The Egress
  Daemon reads no key with a Vault identity of its own (where minting is configured, its
  AppRole may only sign with Transit); it opens only the single-use wrapping token a user's
  CLI sends it.
- **Agent AppRole mount** (`maknae-agent-approle`, #168) — the mount Agent Daemons log in
  through.
- **`maknae-agent-<id>` policy and `agent-<id>` role** — one pair per entry of
  `maknae_agents`: the policy allows only a wrapped read of
  `<kv_mount>/data/<agent_prefix>/<id>/*`; the role issues a bounded, non-periodic token
  carrying that policy alone (see "Agent credentials").
- **`maknae-agent-<id>` entity and alias** (#609) — per agent: an identity entity whose alias
  is the role's RoleID on the agent mount.
- **`maknae-egress` AppRole** — always provisioned, on its own mount (`egress_approle_path`),
  under the `maknae-egress` policy, which holds only the token's own renew, lookup and revoke
  paths. With `github_apps` set, its token also carries `maknae-egress-minting` (sign with each
  App's Transit key); with none it has no Transit path.
- **`maknae-admin-agent-credentials` policy** — what an administrator attaches to their own
  token to write agent credentials; it reaches nothing outside `<agent_prefix>`.
- **`maknae-enroll-agent` policy** — what an operator attaches to their own token to run
  `maknae enroll agent` and `maknae enroll remove-agent`: read a role's RoleID, mint, list
  and destroy its SecretIDs, on the agent mount only, and read and set only the `disabled`
  field of a `maknae-agent-*` entity.
- **`maknae-enroll` policy** — what `maknae enroll` runs under when `minting.yaml` asks for a
  mint: it reads the `maknae-egress` role id, and mints, lists and destroys SecretIDs for that
  role.

## Requirements

- Terraform `>= 1.11` (write-only attributes and ephemeral resources),
  `hashicorp/vault` `~> 5.13` and `hashicorp/random` `~> 3.7`, pinned in
  `.terraform.lock.hcl` to the validated versions. The lock carries `h1:` + registry
  `zh:` hashes for **linux and darwin, amd64 and arm64**, so a clean `terraform init`
  is reproducible on any of them without lock drift. To refresh after a version bump,
  regenerate for all supported platforms (not a single-platform `init`, which records
  only the local hash):
  ```bash
  terraform providers lock \
    -platform=linux_amd64 -platform=linux_arm64 \
    -platform=darwin_amd64 -platform=darwin_arm64
  ```
- A reachable Vault with a token that can create KV and Transit mounts, policies, AppRole and
  userpass auth mounts, roles and users, and identity entities and groups. Provide it via the
  environment — **never in code**:
  ```bash
  export VAULT_ADDR="https://vault.example.internal:8200"
  export VAULT_TOKEN="<a token with the privileges above>"
  ```

## Run it

```bash
cd deploy/vault-pki
terraform init
terraform plan  -var 'maknae_users={"alice"={password_version=1}}' -var 'egress_bind_cidrs=["<host>/32"]'
terraform apply -var 'maknae_users={"alice"={password_version=1}}' -var 'egress_bind_cidrs=["<host>/32"]'
```

`egress_bind_cidrs` has no default: it names the addresses the Egress Daemon may log in from. No
entry may have a zero-length prefix (`/0`).
TTLs, mount paths, `userpass_mount`, `kv_mount_path` and `user_prefix` have dev defaults you
can override with additional `-var`s (all TTLs are **seconds**). `userpass_mount`,
`kv_mount_path` and `user_prefix` must equal the values passed to `maknae enroll`
(`--userpass-mount`, `--kv-mount`, `--user-prefix`); the outputs of the same names print them.

## Users and passwords

Each key of `maknae_users` is a local username: 1–32 bytes of `[a-z0-9._-]`, starting
and ending with `[a-z0-9_]`, not `data`, and not starting with `agent-` (a user's entity is
`maknae-<username>`, and `maknae-agent-*` entities belong to agents and fall under
`maknae-enroll-agent`) (Vault lower-cases userpass usernames, and
`maknaed` derives the key path from the local account, refuses a `data` segment in it,
and refuses a name longer than the 32 bytes its audit trail records). `user_prefix` likewise has no `data` segment. Terraform creates the user with a random password
from an ephemeral `random_password`, sent through the write-only `password_wo`: it is in
neither the plan nor the state, and nobody learns it. Set the user's real password out of
band, with an admin token. The path is `auth/<userpass_mount>/users/<username>/password`;
with the default `userpass_mount`, in zsh (macOS):

```zsh
read -rs "PW?New password: " && echo && printf %s "$PW" | vault write auth/maknae-userpass/users/alice/password password=- && unset PW
```

In bash: `read -rsp "New password: " PW && echo && printf %s "$PW" | vault write auth/maknae-userpass/users/alice/password password=- && unset PW`
(the bash form is not yet measured). `read -s` keeps the password off the screen and out of
history, and `printf %s` sends no trailing newline. Do not type the password into a bare
`password=-` prompt: it is echoed, and the Enter key is stored as part of the password, so
every login fails.

Never edit a user resource after creation. The provider resends the write-only password
on any in-place update of a `vault_userpass_auth_backend_user`, and the ephemeral value is
a fresh random one each run, so any such update resets that user's password (measured: an
apply that only changed `token_policies` reset every user). The user policy is bound through
the `maknae-users` identity group, whose members are per-user identity entities aliased to
the userpass mount, so policy changes, adding a policy, and adding or removing users never
touch an existing user's resource. A user's password is reset by: changing an attribute
applied to every user (for example a shared TTL), renaming a key in `maknae_users`, or
incrementing that user's `password_version`; each locks the user out until a password is set again.

Removing a user from `maknae_users` deletes the Vault userpass user, its identity entity and
alias, and its group membership, and nothing else: the user's KV subtree
`<kv_mount>/<user_prefix>/<username>/` remains and is removed by hand (`vault kv metadata
delete` per key). Re-adding a removed username gives the new holder the old KV subtree;
remove the subtree first.

Users need no SecretID: each logs in with `maknae login` (userpass), which stores only the
resulting token.

## Loading a user's provider key

Every read of a key under the user policy is answered only wrapped, and an unwrapped read is refused with `403 permission denied` (measured on the homelab Vault; Vault reports a `min_wrapping_ttl` violation as a plain permission denied). An unwrapped write is refused too (measured on a throwaway Vault 2.0.0 in #434). The user loads their own key, logged in with their userpass identity, so the command uses `-wrap-ttl=60s`.

Get a user token without replacing another token in the shell: `vault login -method=userpass -path=<userpass_mount> -token-only username=<user>` (`maknae login` keeps its own token, not `VAULT_TOKEN`).

zsh (measured on macOS; it stored the key at `maknae-kv/data/maknae/users/<user>/openai`):

```zsh
read -rs "VT?Maknae user token: " && echo && read -rs "KEY?OpenAI API key: " && echo && printf '{"data":{"api_key":"%s"}}' "$KEY" | VAULT_TOKEN="$VT" vault write -wrap-ttl=60s <kv_mount>/data/<user_prefix>/<username>/<subpath> - ; unset VT KEY
```

bash (not yet measured):

```bash
read -rsp "Maknae user token: " VT && echo && read -rsp "OpenAI API key: " KEY && echo && printf '{"data":{"api_key":"%s"}}' "$KEY" | VAULT_TOKEN="$VT" vault write -wrap-ttl=60s <kv_mount>/data/<user_prefix>/<username>/<subpath> - ; unset VT KEY
```

`read -s` keeps both secrets off the screen and out of shell history; `printf` is a builtin, so the key never appears in `ps`; `vault write <kv_mount>/data/...` with `-` writes the KV v2 data path directly, avoiding the `vault kv` preflight against `sys/internal/ui/mounts`, which a user token may not be allowed; Vault answers with a wrapping token around the write's metadata, which holds nothing secret. Do not use `vault kv put ... api_key=-` (measured not to work for a user). A wrapping token from a wrapped read wraps the key itself, so never paste one anywhere.

## Agent credentials (#168)

Each Agent Daemon's credentials live at `<kv_mount_path>/data/<agent_prefix>/<id>/<name>`,
for example `maknae-kv/data/maknae/agents/hobi/github`. `agent_prefix` defaults to
`maknae/agents` and must not equal, contain or sit inside `user_prefix`.

`maknae_agents = { hobi = {} }` creates the policy `maknae-agent-hobi` and the AppRole role
`agent-hobi` on the `maknae-agent-approle` mount (`agent_approle_path`, which must differ
from `egress_approle_path`). Agent ids follow the same rule as usernames: 1–32 bytes of
`[a-z0-9._-]`, starting and ending with `[a-z0-9_]`, and not `data`.

The agent may do one thing: a response-wrapped read of its own subtree
(`min_wrapping_ttl = "1s"`, `max_wrapping_ttl = "300s"`), plus lookup, renew and revoke of
its own token. Everything else there is denied (unwrapped read, write, patch, delete, and
every `metadata/`, `delete/`, `destroy/`, `undelete/` and `subkeys/` path), and it gets
nothing outside its subtree.

The RoleID is not secret and is published as an output: `terraform output -json agent_role_ids`
(or `vault read -field=role_id auth/maknae-agent-approle/role/agent-<id>/role-id` with an admin
or root token). Login requires the SecretID as well (`bind_secret_id = true`), and the token is
a revocable `service` token.

The token is bounded and never periodic: `agent_token_ttl` (default 1h) and
`agent_token_max_ttl` (default 24h, also set as the hard `explicit_max_ttl`; never 0)
(ADR-0006 decision 9). The SecretID is standing. On the agent's host,
`sudo maknae enroll agent <id> --account <service-account> --bind-cidr <host address>` (with an
operator token carrying `maknae-enroll-agent`) mints the agent's SecretID bound to that address
(`cidr_list` and `token_bound_cidrs`), seals it into OS custody, and `--rotate` replaces it.

`maknae enroll agent` runs under the operator's own Vault token, which must carry the
`maknae-enroll-agent` policy. Provisioning the policy does not grant it to anyone: the
administrator attaches it to the operator's identity the same way as `maknae-enroll`. It
allows `read` on `auth/<agent_approle_path>/role/+/role-id`, `create`, `update` and `list`
on `.../role/+/secret-id`, and `update` on `.../role/+/secret-id-accessor/destroy`, and
the entity grant under "Agent identity" below; nothing else. `list` lets enrollment find and retire a SecretID that an interrupted earlier
run minted but never recorded.

### Agent identity (#609)

`maknae-agent-<id>` is an identity entity with one alias: the agent's RoleID on the agent
mount (an AppRole login's entity alias is its RoleID). `maknae enroll agent` refuses an
agent whose entity lacks that alias. `disabled` is not managed by Terraform
(`ignore_changes`), so `maknae enroll agent` can toggle it. `maknae-enroll-agent` grants
`read` and `update` on `identity/entity/name/maknae-agent-*` with
`allowed_parameters = { "disabled" = [] }`: it can write the `disabled` field and no other
(no policy, alias or metadata change). Vault creates a missing entity on that write, so the
grant can also create a `maknae-agent-*` entity, which holds no alias or policy and is inert.

If an agent has already logged in before the alias was provisioned, Vault created an alias
automatically (#558). Import it before the first apply so the explicit alias does not
collide:

```sh
terraform import 'vault_identity_entity_alias.agent["<id>"]' <alias id>
```

Revocation scope: disabling the entity makes Vault refuse that agent's existing tokens at
once, and they end by `agent_token_max_ttl`. No lease prefix is used, because
`revoke-prefix` on the agent mount would cover every agent. Disabling does not revoke:
`maknae enroll remove-agent` records no token accessor, so a login token the agent already
holds stays valid until `agent_token_max_ttl`, refused only while the entity stays disabled.
Re-enabling the entity, as a re-enrollment does, makes the tokens issued before it was
disabled usable again until `agent_token_max_ttl`; to avoid that, wait out
`agent_token_max_ttl` before re-enrolling a removed agent.

The agent mount keeps agent login leases off the Egress Daemon's prefix. It does **not**
separate one agent's leases from another's; per-agent revocation is the entity `disabled` flag above.

To write a credential, an administrator attaches `maknae-admin-agent-credentials` to an
admin token, then writes the KV v2 data path directly (`read -s` keeps both secrets off the
screen and out of history). The subpath `github` and the field `token` are an example: the
Egress Daemon's GitHub call (#168 slice 3) fixes the real layout.

```bash
read -rsp "Admin token: " VT && echo && read -rsp "Credential: " CRED && echo && printf '{"data":{"token":"%s"}}' "$CRED" | VAULT_TOKEN="$VT" vault write <kv_mount>/data/<agent_prefix>/<id>/github - ; unset VT CRED
```

Do not use `vault kv put`: it preflights `sys/internal/ui/mounts` and was measured not to
work for a policy-scoped token (see "Loading a user's provider key").

## GitHub App minting (#168)

`github_apps = { acme = { transit_key = "gh-acme" } }` lets `maknae-egress` sign GitHub App JWTs. Whatever the map holds, Terraform creates an AppRole mount at `egress_approle_path` (default `maknae-egress-approle`, which must differ from `agent_approle_path`) with the role `maknae-egress`, whose SecretID and token are bound to `egress_bind_cidrs` (required, CIDRs) and whose token lives `egress_token_ttl` (default 900 s) up to `egress_token_max_ttl` (default 3600 s). The role's token carries the `maknae-egress` policy, which holds only the token's own renew, lookup and revoke paths. With the map empty (the default) that is all. Otherwise Terraform also creates:

- a Transit mount at `transit_mount_path` (default `maknae-transit`);
- the policy `maknae-egress-minting`, one `update` grant on `<transit_mount_path>/sign/<transit_key>/sha2-256` per App, ordered by App name, and nothing else, which the `maknae-egress` role's token carries beside `maknae-egress`.

The App's private key is never in Terraform, so it never reaches state. The operator converts
it to base64 PKCS #8 DER and imports it into Transit by CLI, non-exportable, then checks and
locks it, as the runbook's
[Mint GitHub App tokens](../../docs/runbook.md#mint-github-app-tokens) sets out step by step:

```bash
umask 077
openssl pkcs8 -topk8 -nocrypt -in app-key.pem -outform DER | base64 | tr -d '\n' > /tmp/app-key.b64
vault transit import maknae-transit/keys/gh-acme @/tmp/app-key.b64 type=rsa-2048
```

Run `maknae enroll` with `minting.yaml` removed before removing an App from `github_apps`, so
enroll destroys the egress SecretIDs while the mount still exists.

Removing the last App from `github_apps`, or changing `transit_mount_path`, destroys the Transit
mount and every App key imported into it; `deletion_allowed=false` on a key does not prevent
it. Recovery means generating a new private key in GitHub and importing it again.
`minting.yaml`'s `transit_mount` must equal `transit_mount_path`, or every sign is refused 403.

Each egress AppRole serves one minting host: enroll retires every SecretID on the
`maknae-egress` role, so a second host on the same `egress_approle_path` destroys the first's.
Give each minting host its own `egress_approle_path`.
`maknae enroll` reads the egress RoleID and mints its SecretID under the operator's own Vault
token, so `maknae-enroll` carries `read` on `auth/<egress_approle_path>/role/maknae-egress/role-id`,
`create`, `update` and `list` on `.../secret-id`, and `update` on `.../secret-id-accessor/destroy`.
Provisioning the policy does not grant it to anyone: before `sudo maknae enroll` on a minting
host, the operator's Vault identity must be attached to it, for example with
`vault token create -policy=maknae-enroll` or through whatever auth-method mapping (LDAP/OIDC
group, userpass policy list) governs that operator's login.

## Offline validation (no Vault needed)

```bash
terraform init -backend=false
terraform fmt -check
terraform validate
terraform test
```

`terraform test` runs `tests/agents.tftest.hcl`, `tests/members.tftest.hcl` and
`tests/minting.tftest.hcl` under a mocked Vault provider: it needs `init` but no Vault. It pins
the user, agent, agent-administrator, enroll and egress policies byte for byte, and the
validations that guard the agent ids, prefixes, mount paths, bind CIDRs and token lifetimes.

No CI workflow runs this module; run these before pushing. They check provider-schema and
config validity and the policy text; they do **not** contact Vault, so they do not prove that a
live Vault enforces a policy as written.

## Verify on a live Vault (post-merge, maintainer; not CI)

Getting a SecretID for `agent-hobi` needs a token carrying `maknae-enroll-agent` (see
"Agent credentials"), or a root token, on
`auth/maknae-agent-approle/role/agent-hobi/secret-id`. Take the RoleID from `terraform output -json agent_role_ids` (or `vault read
-field=role_id auth/maknae-agent-approle/role/agent-hobi/role-id` with an admin or root
token). Then, as `hobi` logged in by AppRole on the agent mount, confirm:

- a wrapped read of its own credential succeeds;
- an unwrapped read is refused;
- write, patch and delete are refused;
- every `metadata/`, `delete/`, `destroy/`, `undelete/` and `subkeys/` operation is refused;
- an AppRole login with the RoleID and no SecretID is refused;
- an admin token with `maknae-admin-agent-credentials` can
  `vault list <kv_mount>/metadata/<agent_prefix>`;
- another agent's credential is refused;
- a wrap TTL above 300s is refused (`max_wrapping_ttl`);
- `token lookup-self` shows `explicit_max_ttl` equal to `agent_token_max_ttl` (it comes from
  `token_explicit_max_ttl`) and no `period`.

Write every check with raw `vault read`, `write`, `delete` and `list` against the KV v2 API
paths, never `vault kv …`: the `kv` subcommands preflight `sys/internal/ui/mounts`, which an
agent token is not granted, so a refusal there proves nothing.
