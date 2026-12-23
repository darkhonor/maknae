locals {
  member_sans = {
    "maknae-tool-run-people" = "runner/people"
    "maknae-tool-run-agents" = "runner/agents"
    "maknae-egress"          = "egress"
    "maknae-proxy"           = "proxy"
  }
  runner_audiences = toset(["people", "agents"])
}

resource "vault_pki_secret_backend_role" "member" {
  for_each       = local.member_sans
  backend        = vault_mount.maknae_int.path
  name           = each.key
  key_type       = local.plane_key.key_type
  key_bits       = local.plane_key.key_bits
  parameter_set  = local.plane_key.parameter_set
  signature_bits = local.plane_key.signature_bits

  allowed_uri_sans    = ["spiffe://${var.deployment_id}/plane/${each.value}"]
  use_csr_sans        = true
  use_csr_common_name = false

  allow_ip_sans               = false
  allow_localhost             = false
  allow_wildcard_certificates = false
  allowed_domains             = []
  allowed_other_sans          = []
  require_cn                  = false
  allow_any_name              = false

  key_usage   = ["DigitalSignature"]
  client_flag = true
  server_flag = true
  no_store    = true

  ttl     = var.leaf_ttl_seconds
  max_ttl = var.leaf_ttl_seconds
}

resource "vault_policy" "member" {
  for_each = local.member_sans
  name     = each.key
  policy   = <<-EOT
    path "${vault_mount.maknae_int.path}/sign/${each.key}" {
      capabilities      = ["update"]
      denied_parameters = { "not_after" = [] }
    }
    path "${vault_mount.maknae_int.path}/issuer/default/json" { capabilities = ["read"] }
    path "auth/token/renew-self"  { capabilities = ["update"] }
    path "auth/token/lookup-self" { capabilities = ["read"] }
    path "auth/token/revoke-self" { capabilities = ["update"] }
  EOT
}

resource "vault_auth_backend" "runner_approle" {
  type = "approle"
  path = var.runner_approle_path
}

resource "vault_approle_auth_backend_role" "runner" {
  for_each                = local.runner_audiences
  backend                 = vault_auth_backend.runner_approle.path
  role_name               = "maknae-tool-run-${each.key}"
  token_policies          = [vault_policy.member["maknae-tool-run-${each.key}"].name]
  token_ttl               = var.agent_token_ttl
  token_max_ttl           = var.agent_token_max_ttl
  token_explicit_max_ttl  = var.agent_token_max_ttl
  token_bound_cidrs       = var.runner_bind_cidrs
  secret_id_bound_cidrs   = var.runner_bind_cidrs
  secret_id_ttl           = 0
  secret_id_num_uses      = 0
  token_no_default_policy = true
  bind_secret_id          = true
  token_type              = "service"
}

resource "vault_auth_backend" "proxy_approle" {
  type = "approle"
  path = var.proxy_approle_path
}

resource "vault_approle_auth_backend_role" "proxy" {
  backend                 = vault_auth_backend.proxy_approle.path
  role_name               = "maknae-proxy"
  token_policies          = [vault_policy.member["maknae-proxy"].name]
  token_ttl               = var.proxy_token_ttl
  token_max_ttl           = var.proxy_token_max_ttl
  token_explicit_max_ttl  = var.proxy_token_max_ttl
  token_bound_cidrs       = var.proxy_bind_cidrs
  secret_id_bound_cidrs   = var.proxy_bind_cidrs
  secret_id_ttl           = 0
  secret_id_num_uses      = 0
  token_no_default_policy = true
  bind_secret_id          = true
  token_type              = "service"
}
