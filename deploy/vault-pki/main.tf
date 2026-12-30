# Maknae's Vault objects (dev): user and agent secrets, their logins, and GitHub App signing.
# All wiring is by resource reference so Terraform derives the create-ordering edges.

resource "vault_mount" "maknae_kv" {
  path        = var.kv_mount_path
  type        = "kv"
  options     = { version = "2" }
  description = "Maknae provider API keys, one subtree per Vault user"
}

# ---- Operator enroll policy ---------------------------------------------------
# `maknae enroll` runs under the operator's own Vault token. AUTH-METHOD paths need the
# literal `auth/` prefix: the backend's `path` is the bare mount name.
resource "vault_policy" "maknae_enroll" {
  name   = "maknae-enroll"
  policy = <<-EOT
    path "auth/${var.egress_approle_path}/role/maknae-egress/role-id"                    { capabilities = ["read"] }
    path "auth/${var.egress_approle_path}/role/maknae-egress/secret-id"                  { capabilities = ["create", "update", "list"] }
    path "auth/${var.egress_approle_path}/role/maknae-egress/secret-id-accessor/destroy" { capabilities = ["update"] }
  EOT
}

resource "vault_auth_backend" "userpass" {
  type = "userpass"
  path = var.userpass_mount
}

resource "vault_policy" "maknae_user" {
  name   = "maknae-user"
  policy = <<-EOT
    path "${vault_mount.maknae_kv.path}/data/${var.user_prefix}/{{identity.entity.aliases.${vault_auth_backend.userpass.accessor}.name}}/*" {
      capabilities     = ["create", "read", "update", "delete", "list"]
      min_wrapping_ttl = "1s"
    }
    path "${vault_mount.maknae_kv.path}/metadata/${var.user_prefix}/{{identity.entity.aliases.${vault_auth_backend.userpass.accessor}.name}}/*" {
      capabilities = ["read", "list", "delete"]
    }
    path "auth/token/lookup-self" { capabilities = ["read"] }
    path "auth/token/revoke-self" { capabilities = ["update"] }
  EOT
}

ephemeral "random_password" "maknae_user" {
  for_each = var.maknae_users
  length   = 32
}

# Policies bind through the maknae-users group; any in-place update of this resource resends the write-only password and resets it.
resource "vault_userpass_auth_backend_user" "maknae" {
  for_each                = var.maknae_users
  mount                   = vault_auth_backend.userpass.path
  username                = each.key
  password_wo             = ephemeral.random_password.maknae_user[each.key].result
  password_wo_version     = each.value.password_version
  token_ttl               = 28800
  token_max_ttl           = 86400
  token_no_default_policy = true
}

resource "vault_identity_entity" "maknae_user" {
  for_each = var.maknae_users
  name     = "maknae-${each.key}"
}

resource "vault_identity_entity_alias" "maknae_user" {
  for_each       = var.maknae_users
  name           = each.key
  mount_accessor = vault_auth_backend.userpass.accessor
  canonical_id   = vault_identity_entity.maknae_user[each.key].id
}

resource "vault_identity_group" "maknae_users" {
  name              = "maknae-users"
  type              = "internal"
  policies          = [vault_policy.maknae_user.name]
  member_entity_ids = [for e in vault_identity_entity.maknae_user : e.id]
}
