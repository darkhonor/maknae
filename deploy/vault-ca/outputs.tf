locals {
  vault_at = {
    url     = var.vault_url
    ca_file = "/etc/maknae/tls/vault-ca.crt"
    auth = {
      type    = "approle"
      mount   = vault_auth_backend.approle.path
      role_id = vault_approle_auth_backend_role.maknaed.role_id
    }
  }
}

output "maknaed_role_id" {
  description = "AppRole RoleID of maknaed. Non-secret; maknae enroll seals the SecretID."
  value       = vault_approle_auth_backend_role.maknaed.role_id
}

output "internal_issuing_ca_certificate" {
  description = "PEM of the internal issuing CA, for /etc/maknae/tls/internal-issuing-ca.crt."
  value       = vault_pki_secret_backend_root_sign_intermediate.internal.certificate
}

output "external_issuing_ca_certificate" {
  description = "PEM of the external side's issuing CA, for /etc/maknae/tls/external-issuing-ca.crt."
  value       = vault_pki_secret_backend_root_sign_intermediate.client.certificate
}

output "tls" {
  description = "The tls section for /etc/maknae/maknae.yaml."
  value = yamlencode({
    tls = {
      internal = {
        ca              = "vault"
        issuing_ca_file = "/etc/maknae/tls/internal-issuing-ca.crt"
        vault = merge(local.vault_at, {
          pki_mount = vault_mount.internal.path
          pki_role  = vault_pki_secret_backend_role.plane.name
        })
      }
      external = {
        ca              = "vault"
        issuing_ca_file = "/etc/maknae/tls/external-issuing-ca.crt"
        vault = merge(local.vault_at, {
          pki_mount = vault_mount.client.path
          pki_role  = vault_pki_secret_backend_role.client.name
        })
      }
    }
  })
}
