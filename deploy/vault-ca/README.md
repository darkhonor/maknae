# Maknae certificate authority in Vault (example)

Terraform for a site that has HashiCorp Vault sign Maknae's certificates: a **site root**, two
**issuing CAs** under it (one for `maknaed` and its components, one for clients), and `maknaed`'s
own **AppRole** login with a policy that can sign and nothing else. It is one way to create these
objects, not a requirement, and a deployment may manage Vault its own way. The secrets side of
Maknae (users, KV, the Egress Daemon and agent logins) is [`../vault-pki`](../vault-pki/README.md).

## What it stands up

| Object | Default | Use |
|---|---|---|
| PKI mount, root CA | `maknae-pki-root` | signs the two issuing CAs, ~10y |
| PKI mount, internal issuing CA | `maknae-pki-int` | `maknaed` and its components, ~5y |
| PKI role on it | `maknae-plane` | what `maknaed` signs on |
| PKI mount, client issuing CA | `maknae-pki-client` | the external side, ~5y |
| PKI role on it | `maknae-client` | client certificates |
| AppRole mount and role | `maknae-approle`, `maknaed` | `maknaed`'s login |
| Policy | `maknaed` | `update` on `maknae-pki-int/sign/maknae-plane`, `not_after` denied |
| Policy | `maknae-enroll-ca` | what `maknae enroll` needs on the `maknaed` role |

All three CA keys are ML-DSA-87, are generated inside Vault and never leave it, and are not in the
Terraform state.

**The roles** take no name from the certificate request: the one name is the `spiffe://` URI
`maknaed` sends beside it, which must lie under `spiffe://<deployment_id>/`. Certificates carry
`digitalSignature`, `serverAuth` and `clientAuth`, and live 72 hours at most. Each starts 60 seconds
before Vault signs it (`not_before_duration`), so a Vault clock up to 60 seconds ahead of
`maknaed`'s still gives a certificate that is valid when it arrives. The CA certificates start as
early, because Vault refuses a certificate that starts before its CA's. Vault does **not**
apply a role's ML-DSA `parameter_set` to `sign/`, so the role does not keep a weaker key out:
`maknaed` checks the key of every certificate Vault returns, and every component refuses a peer
whose key is not ML-DSA-87.

**The `maknaed` token** can get a certificate for any name under the deployment, so treat it as the
CA. It is bound, as its SecretID is, to `maknaed_bind_cidrs`, lives 900 seconds, carries no
`default` policy and cannot be renewed: `maknaed` logs in again. It cannot issue, revoke or read
anything, and does not reach the client CA: Maknae asks that CA for no certificate. Grant `sign` or
`issue` on these mounts to nothing else.

**Revocation.** Maknae keeps its own revocation list and asks Vault to revoke nothing. Vault may
show a revoked certificate as valid until it expires, and this module configures no CRL.

**Each issuing mount** signs with the issuing CA certificate it imported last, set as its default
issuer, and Vault's auto-tidy removes a stored certificate 72 hours after it expires.

## Which CA to use

**Recommended: an ML-DSA-87 issuing CA**, which is what this creates. Each side's issuing CA is the
only anchor Maknae trusts for that side. An RSA or ECDSA site root above an ML-DSA-87 issuing CA
therefore gives nothing up.

The loss is when **the issuing CA itself** is classical (RSA or ECDSA). Maknae accepts it, but who a
component is then rests on a classical signature, so whoever breaks that algorithm can forge a
component's certificate. Component keys stay ML-DSA-87, and the key exchange and cipher do not
change. While `refuse_256_bit_curves` is `true`, the internal default, a P-256 issuing CA is
refused.

The two sides never share an issuing CA: `maknaed` refuses to start when they do.

## Requirements

- Terraform `>= 1.11` and `hashicorp/vault` `~> 5.13`, pinned in `.terraform.lock.hcl`. The lock
  carries hashes for linux and darwin, amd64 and arm64. To refresh it after a version bump:
  ```bash
  terraform providers lock \
    -platform=linux_amd64 -platform=linux_arm64 \
    -platform=darwin_amd64 -platform=darwin_arm64
  ```
- Vault 2.2.0 or later, whose PKI issues ML-DSA certificates.
- A token that can create PKI mounts, policies, an AppRole auth mount and its role. Provide it in
  the environment, never in code:
  ```bash
  export VAULT_ADDR="https://vault.example:8200"
  export VAULT_TOKEN="<a token with the privileges above>"
  ```

## Run it

```bash
cd deploy/vault-ca
terraform init
terraform apply \
  -var 'deployment_id=<your-deployment-id>' \
  -var 'vault_url=https://vault.example:8200' \
  -var 'maknaed_bind_cidrs=["<host>/32"]'
```

| Variable | |
|---|---|
| `deployment_id` | required; the same value as `maknae enroll --deployment-id` |
| `vault_url` | required; the address `maknaed` reaches Vault at, written into the `tls` output. With no port it is 443, which `maknae enroll` refuses on a host with Maknae's SELinux policy, since 443 cannot be labeled for Vault there |
| `maknaed_bind_cidrs` | required; the addresses Vault sees `maknaed` connect from, none with a `/0` prefix |
| `root_mount_path`, `internal_mount_path`, `client_mount_path`, `approle_path` | the mount names above |
| `root_ttl_seconds`, `int_ttl_seconds` | CA lifetimes, about 10 and 5 years; an issuing CA at least 30 days, and the root at least 30 days more than that |

A lifetime applies **when a certificate is made**. Changing `root_ttl_seconds` or `int_ttl_seconds`
later updates the mounts' maximum lease and reports success, but alters no certificate:
`int_ttl_seconds` takes effect at the next renewal of an issuing CA, and the root is not renewed.

`prevent_destroy` guards the root certificate and each issuing CA's **key**: Terraform refuses a
change that would replace one of them, and `terraform destroy`. It does not guard the two issuing CA
**certificates**, so that they can be renewed.

## Put it on the host

1. Run first start, which makes `/etc/maknae/tls/`:
   ```bash
   sudo maknae first-start
   ```
2. Write the two issuing CA certificates where the `tls` block names them, owned by root:
   ```bash
   terraform output -raw internal_issuing_ca_certificate > internal-issuing-ca.crt
   terraform output -raw external_issuing_ca_certificate > external-issuing-ca.crt
   sudo install -m 0644 internal-issuing-ca.crt external-issuing-ca.crt /etc/maknae/tls/
   ```
3. `ca_file` in the block is `/etc/maknae/tls/vault-ca.crt`, the CA that checks Vault's own TLS
   certificate. `maknae enroll` writes that file from `--vault-ca` on every run, so install your
   Vault's CA there now and give enroll the same file. If the Vault that signs is **not** the one
   you pass to enroll as `--vault-url`, install its CA under another name in `/etc/maknae/tls/`
   and change `ca_file`, or enroll overwrites it. Install it as step 2 does: root's and writable
   by no one else, or `maknaed` and enroll both refuse it.
4. Merge the output of `terraform output -raw tls` into `/etc/maknae/maknae.yaml`. It sets `ca:
   vault` on both sides and leaves each side's profile at its default. To keep Maknae's own CA for
   clients, leave out `external`. On Vault Enterprise, apply with `VAULT_NAMESPACE` set and add
   `namespace:` to each `vault` block.
5. Attach the `maknae-enroll-ca` policy to the identity of the operator who enrolls the host, then
   follow the [runbook](../../docs/runbook.md): `sudo maknae first-start` again, then `sudo maknae
   enroll`, which mints `maknaed`'s SecretID and seals it, then start the services. `maknaed`
   checks the copies first start wrote, logs in to Vault and checks the certificate Vault signs
   for it before it serves anything; it does not start while this Vault is away (runbook, "When
   Vault is away at start").

The RoleID is not secret; it is in the `tls` block and the `maknaed_role_id` output.

## A second host

`maknaed`'s login is for one host. Each `maknae enroll` destroys every SecretID of the role
`maknaed` on the AppRole mount the host's `tls.internal.vault.auth.mount` names, so two hosts that
share a mount destroy each other's login, and the other host's next login to Vault fails. This
example makes one mount, `approle_path`, with one role bound to `maknaed_bind_cidrs`: the login of
one host.

A second host needs an AppRole mount of its own, and on it a role named `maknaed`, the name enroll
uses, bound to that host's addresses and given the `maknaed` policy, and a policy like
`maknae-enroll-ca` over that mount's `role/maknaed` paths for the operator who enrolls it. The
example has no variable for this: add a `vault_auth_backend`, a `vault_approle_auth_backend_role`
and a `vault_policy` beside `vault_auth_backend.approle`, `vault_approle_auth_backend_role.maknaed`
and `vault_policy.maknaed_enroll`, with another mount path, the second host's CIDRs and another
policy name. Then set the second host's `tls.internal.vault.auth.mount` to that mount and its
`role_id` to that role's RoleID. Applying the example a second time does not do this: it would make
a second root and issuing CAs, and its policies `maknaed` and `maknae-enroll-ca` would collide with
the first's.

## Renew an issuing CA

Vault refuses a certificate that would outlive its issuing CA, so renew well before the CA's last 72
hours. The key stays and the certificate is replaced. For the internal side:

1. Sign a new certificate, with the same `-var` values as before:
   ```bash
   terraform apply -replace=vault_pki_secret_backend_root_sign_intermediate.internal \
     -var 'deployment_id=<your-deployment-id>' \
     -var 'vault_url=https://vault.example:8200' \
     -var 'maknaed_bind_cidrs=["<host>/32"]'
   ```
   It also imports the certificate and makes it the mount's default issuer.
2. Reinstall `issuing_ca_file`, and check its end date: a new certificate cannot outlast the root,
   and Vault shortens it to fit without an error.
   ```bash
   terraform output -raw internal_issuing_ca_certificate > internal-issuing-ca.crt
   openssl x509 -noout -enddate -in internal-issuing-ca.crt
   sudo install -m 0644 internal-issuing-ca.crt /etc/maknae/tls/
   ```
3. `sudo maknae first-start`
4. Restart `maknaed`, and the other Maknae services before the old certificate expires.

For the client CA, replace `...root_sign_intermediate.client` and reinstall
`external_issuing_ca_certificate` as `external-issuing-ca.crt`. Replace only the signed certificate:
replacing `intermediate_set_signed` by itself imports nothing new, so the apply fails for want of a
default issuer, and so does every apply after it until the signed certificate is replaced.

## Offline validation (no Vault needed)

```bash
terraform init -backend=false
terraform fmt -check -recursive
terraform validate
terraform test
```

`terraform test` runs `tests/ca.tftest.hcl` under a mocked Vault provider. It pins the separate
issuing CAs and their default issuers and tidying, the two policies byte for byte, the lifetime
limits, the login's address binding, what the roles accept and the `tls` output. No CI workflow runs
this module; run these before pushing. They do **not** contact Vault, so they do not prove that a
live Vault behaves as configured.

## Verify on a live Vault (maintainer; not CI)

With a SecretID minted on `auth/maknae-approle/role/maknaed/secret-id`, log in from an address in
`maknaed_bind_cidrs`, then confirm:

- `sign/maknae-plane` on the internal mount, with an ML-DSA-87 `csr`, a `uri_sans` under the
  deployment and `ttl=259200s`, returns a certificate with that one name, `digitalSignature` alone
  and both extended usages;
- the same request is refused with a `common_name`, with a `not_after`, and with a `uri_sans` of
  another deployment;
- `issue/maknae-plane`, `revoke`, and `sign/maknae-client` on the client mount are refused;
- a login from another address is refused.

With an admin token, `issuer/default` on each issuing mount returns that side's issuing CA
certificate, after the first apply and again after a renewal.
