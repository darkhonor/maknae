# Maknae's certificate authority in Vault: a site root over two issuing CAs, and maknaed's login.
locals {
  # maknaed's longest certificate lifetime
  leaf_ttl_seconds = 259200

  # Tolerates a Vault clock 60 s ahead. Vault refuses a leaf that starts before its CA does,
  # so the CAs are backdated as far. Vault reads "60s" back as "1m".
  backdate = "1m"

  # 30 days: what an issuing CA lives at least, and what the root lives beyond it
  min_issuing_ca_ttl_seconds = 2592000
  min_root_headroom_seconds  = 2592000
}

resource "vault_mount" "root" {
  path                  = var.root_mount_path
  type                  = "pki"
  description           = "Maknae site root CA"
  max_lease_ttl_seconds = var.root_ttl_seconds
}

resource "vault_pki_secret_backend_root_cert" "root" {
  backend       = vault_mount.root.path
  type          = "internal"
  common_name   = "Maknae Site Root CA"
  key_type      = "ml-dsa"
  parameter_set = "ml-dsa-87"
  ttl           = "${var.root_ttl_seconds}s"

  not_before_duration = local.backdate

  lifecycle {
    prevent_destroy = true
  }
}

# ---- Internal issuing CA (maknaed and its components) -------------------------
resource "vault_mount" "internal" {
  path                  = var.internal_mount_path
  type                  = "pki"
  description           = "Maknae internal issuing CA"
  max_lease_ttl_seconds = var.int_ttl_seconds

  lifecycle {
    precondition {
      condition     = var.root_ttl_seconds >= var.int_ttl_seconds + local.min_root_headroom_seconds
      error_message = "root_ttl_seconds (${var.root_ttl_seconds}) must be at least ${local.min_root_headroom_seconds} more than int_ttl_seconds (${var.int_ttl_seconds}): Vault cuts an issuing CA short at the root's expiry."
    }
    precondition {
      condition     = var.int_ttl_seconds >= local.min_issuing_ca_ttl_seconds
      error_message = "int_ttl_seconds (${var.int_ttl_seconds}) must be >= ${local.min_issuing_ca_ttl_seconds}: Vault refuses a certificate that would outlive its issuing CA."
    }
  }
}

resource "vault_pki_secret_backend_intermediate_cert_request" "internal" {
  backend       = vault_mount.internal.path
  type          = "internal"
  common_name   = "Maknae Internal Issuing CA"
  key_type      = "ml-dsa"
  parameter_set = "ml-dsa-87"

  lifecycle {
    prevent_destroy = true
  }
}

resource "vault_pki_secret_backend_root_sign_intermediate" "internal" {
  backend     = vault_mount.root.path
  csr         = vault_pki_secret_backend_intermediate_cert_request.internal.csr
  common_name = "Maknae Internal Issuing CA"
  ttl         = "${var.int_ttl_seconds}s"

  not_before_duration = local.backdate

  depends_on = [vault_pki_secret_backend_root_cert.root]
}

# The issuing CA alone, so the one issuer imported is the one the mount signs with.
resource "vault_pki_secret_backend_intermediate_set_signed" "internal" {
  backend     = vault_mount.internal.path
  certificate = vault_pki_secret_backend_root_sign_intermediate.internal.certificate
}

resource "vault_pki_secret_backend_config_issuers" "internal" {
  backend = vault_mount.internal.path
  default = one(vault_pki_secret_backend_intermediate_set_signed.internal.imported_issuers)
}

resource "vault_pki_secret_backend_config_auto_tidy" "internal" {
  backend         = vault_mount.internal.path
  enabled         = true
  tidy_cert_store = true
  safety_buffer   = "72h"
}

# ---- External side's issuing CA (clients) -------------------------------------
resource "vault_mount" "client" {
  path                  = var.client_mount_path
  type                  = "pki"
  description           = "Maknae client issuing CA"
  max_lease_ttl_seconds = var.int_ttl_seconds

  lifecycle {
    precondition {
      condition     = var.root_ttl_seconds >= var.int_ttl_seconds + local.min_root_headroom_seconds
      error_message = "root_ttl_seconds (${var.root_ttl_seconds}) must be at least ${local.min_root_headroom_seconds} more than int_ttl_seconds (${var.int_ttl_seconds}): Vault cuts an issuing CA short at the root's expiry."
    }
    precondition {
      condition     = var.int_ttl_seconds >= local.min_issuing_ca_ttl_seconds
      error_message = "int_ttl_seconds (${var.int_ttl_seconds}) must be >= ${local.min_issuing_ca_ttl_seconds}: Vault refuses a certificate that would outlive its issuing CA."
    }
  }
}

resource "vault_pki_secret_backend_intermediate_cert_request" "client" {
  backend       = vault_mount.client.path
  type          = "internal"
  common_name   = "Maknae Client Issuing CA"
  key_type      = "ml-dsa"
  parameter_set = "ml-dsa-87"

  lifecycle {
    prevent_destroy = true
  }
}

resource "vault_pki_secret_backend_root_sign_intermediate" "client" {
  backend     = vault_mount.root.path
  csr         = vault_pki_secret_backend_intermediate_cert_request.client.csr
  common_name = "Maknae Client Issuing CA"
  ttl         = "${var.int_ttl_seconds}s"

  not_before_duration = local.backdate

  depends_on = [vault_pki_secret_backend_root_cert.root]
}

# The issuing CA alone, so the one issuer imported is the one the mount signs with.
resource "vault_pki_secret_backend_intermediate_set_signed" "client" {
  backend     = vault_mount.client.path
  certificate = vault_pki_secret_backend_root_sign_intermediate.client.certificate
}

resource "vault_pki_secret_backend_config_issuers" "client" {
  backend = vault_mount.client.path
  default = one(vault_pki_secret_backend_intermediate_set_signed.client.imported_issuers)
}

resource "vault_pki_secret_backend_config_auto_tidy" "client" {
  backend         = vault_mount.client.path
  enabled         = true
  tidy_cert_store = true
  safety_buffer   = "72h"
}

# ---- Signing roles: the name comes from the request's uri_sans alone ----------
# The provider defaults allow_ip_sans, allow_localhost and allow_wildcard_certificates to true.
resource "vault_pki_secret_backend_role" "plane" {
  backend       = vault_mount.internal.path
  name          = "maknae-plane"
  key_type      = "ml-dsa"
  parameter_set = "ml-dsa-87"

  allowed_uri_sans          = ["spiffe://${var.deployment_id}/*"]
  allowed_uri_sans_template = false
  use_csr_sans              = false
  use_csr_common_name       = false
  require_cn                = false

  allow_ip_sans               = false
  allow_localhost             = false
  allow_wildcard_certificates = false
  allow_any_name              = false
  allow_bare_domains          = false
  allow_subdomains            = false
  allow_glob_domains          = false
  allowed_domains             = []
  allowed_other_sans          = []
  allowed_user_ids            = []
  allowed_serial_numbers      = []

  key_usage             = ["DigitalSignature"]
  server_flag           = true
  client_flag           = true
  code_signing_flag     = false
  email_protection_flag = false
  ext_key_usage         = []
  ext_key_usage_oids    = []

  ttl                 = local.leaf_ttl_seconds
  max_ttl             = local.leaf_ttl_seconds
  not_before_duration = local.backdate
}

resource "vault_pki_secret_backend_role" "client" {
  backend       = vault_mount.client.path
  name          = "maknae-client"
  key_type      = "ml-dsa"
  parameter_set = "ml-dsa-87"

  allowed_uri_sans          = ["spiffe://${var.deployment_id}/*"]
  allowed_uri_sans_template = false
  use_csr_sans              = false
  use_csr_common_name       = false
  require_cn                = false

  allow_ip_sans               = false
  allow_localhost             = false
  allow_wildcard_certificates = false
  allow_any_name              = false
  allow_bare_domains          = false
  allow_subdomains            = false
  allow_glob_domains          = false
  allowed_domains             = []
  allowed_other_sans          = []
  allowed_user_ids            = []
  allowed_serial_numbers      = []

  key_usage             = ["DigitalSignature"]
  server_flag           = true
  client_flag           = true
  code_signing_flag     = false
  email_protection_flag = false
  ext_key_usage         = []
  ext_key_usage_oids    = []

  ttl                 = local.leaf_ttl_seconds
  max_ttl             = local.leaf_ttl_seconds
  not_before_duration = local.backdate
}

# ---- maknaed's login ----------------------------------------------------------
resource "vault_auth_backend" "approle" {
  type = "approle"
  path = var.approle_path
}

resource "vault_policy" "maknaed" {
  name   = "maknaed"
  policy = <<-EOT
    path "${vault_mount.internal.path}/sign/${vault_pki_secret_backend_role.plane.name}" {
      capabilities      = ["update"]
      denied_parameters = { "not_after" = [] }
    }
  EOT
}

# maknaed logs in again when the token ends; it renews and revokes nothing.
resource "vault_approle_auth_backend_role" "maknaed" {
  backend                 = vault_auth_backend.approle.path
  role_name               = "maknaed"
  token_policies          = [vault_policy.maknaed.name]
  token_ttl               = 900
  token_max_ttl           = 900
  token_explicit_max_ttl  = 900
  token_bound_cidrs       = var.maknaed_bind_cidrs
  secret_id_bound_cidrs   = var.maknaed_bind_cidrs
  secret_id_ttl           = 0
  secret_id_num_uses      = 0
  token_no_default_policy = true
  bind_secret_id          = true
  token_type              = "service"
}

# `maknae enroll` runs under the operator's own token.
resource "vault_policy" "maknaed_enroll" {
  name   = "maknae-enroll-ca"
  policy = <<-EOT
    path "auth/${vault_auth_backend.approle.path}/role/maknaed/role-id"                    { capabilities = ["read"] }
    path "auth/${vault_auth_backend.approle.path}/role/maknaed/secret-id"                  { capabilities = ["create", "update", "list"] }
    path "auth/${vault_auth_backend.approle.path}/role/maknaed/secret-id-accessor/destroy" { capabilities = ["update"] }
  EOT
}
