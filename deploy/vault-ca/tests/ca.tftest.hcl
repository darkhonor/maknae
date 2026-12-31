mock_provider "vault" {}

variables {
  deployment_id      = "rabbithole"
  maknaed_bind_cidrs = ["10.0.0.5/32"]
  vault_url          = "https://vault.example:8200"
}

run "the_two_sides_have_separate_issuing_cas" {
  command = apply

  override_resource {
    target = vault_pki_secret_backend_root_sign_intermediate.internal
    values = { certificate = "INTERNAL-ISSUING-CA" }
  }
  override_resource {
    target = vault_pki_secret_backend_root_sign_intermediate.client
    values = { certificate = "CLIENT-ISSUING-CA" }
  }
  override_resource {
    target = vault_pki_secret_backend_intermediate_cert_request.internal
    values = { csr = "INTERNAL-CSR" }
  }
  override_resource {
    target = vault_pki_secret_backend_intermediate_cert_request.client
    values = { csr = "CLIENT-CSR" }
  }
  override_resource {
    target = vault_pki_secret_backend_root_cert.root
    values = { certificate = "SITE-ROOT" }
  }

  assert {
    condition     = vault_mount.internal.path == "maknae-pki-int" && vault_mount.client.path == "maknae-pki-client" && vault_mount.root.path == "maknae-pki-root" && vault_mount.internal.type == "pki" && vault_mount.client.type == "pki" && vault_mount.root.type == "pki"
    error_message = "the root and the two issuing CAs are three PKI mounts"
  }
  assert {
    condition     = vault_pki_secret_backend_intermediate_cert_request.internal.backend == "maknae-pki-int" && vault_pki_secret_backend_intermediate_cert_request.client.backend == "maknae-pki-client"
    error_message = "each issuing CA's key is made in its own mount"
  }
  assert {
    condition     = vault_pki_secret_backend_root_sign_intermediate.internal.backend == "maknae-pki-root" && vault_pki_secret_backend_root_sign_intermediate.client.backend == "maknae-pki-root" && vault_pki_secret_backend_root_sign_intermediate.internal.csr == "INTERNAL-CSR" && vault_pki_secret_backend_root_sign_intermediate.client.csr == "CLIENT-CSR"
    error_message = "one site root signs each issuing CA's own request"
  }
  assert {
    condition     = vault_pki_secret_backend_intermediate_set_signed.internal.backend == "maknae-pki-int" && vault_pki_secret_backend_intermediate_set_signed.internal.certificate == "INTERNAL-ISSUING-CA\nSITE-ROOT" && vault_pki_secret_backend_intermediate_set_signed.client.backend == "maknae-pki-client" && vault_pki_secret_backend_intermediate_set_signed.client.certificate == "CLIENT-ISSUING-CA\nSITE-ROOT"
    error_message = "each mount is given its own signed certificate"
  }
  assert {
    condition     = vault_pki_secret_backend_role.plane.name == "maknae-plane" && vault_pki_secret_backend_role.plane.backend == "maknae-pki-int" && vault_pki_secret_backend_role.client.name == "maknae-client" && vault_pki_secret_backend_role.client.backend == "maknae-pki-client"
    error_message = "maknae-plane signs on the internal CA and maknae-client on the client CA"
  }
  assert {
    condition     = output.internal_issuing_ca_certificate == "INTERNAL-ISSUING-CA" && output.external_issuing_ca_certificate == "CLIENT-ISSUING-CA"
    error_message = "each issuing_ca_file output is that side's issuing CA certificate alone"
  }
}

run "the_cas_are_ml_dsa_87" {
  command = plan

  assert {
    condition     = vault_pki_secret_backend_root_cert.root.key_type == "ml-dsa" && vault_pki_secret_backend_root_cert.root.parameter_set == "ml-dsa-87"
    error_message = "the site root is ML-DSA-87"
  }
  assert {
    condition     = vault_pki_secret_backend_intermediate_cert_request.internal.key_type == "ml-dsa" && vault_pki_secret_backend_intermediate_cert_request.internal.parameter_set == "ml-dsa-87" && vault_pki_secret_backend_intermediate_cert_request.client.key_type == "ml-dsa" && vault_pki_secret_backend_intermediate_cert_request.client.parameter_set == "ml-dsa-87"
    error_message = "both issuing CAs are ML-DSA-87"
  }
  assert {
    condition     = vault_pki_secret_backend_root_cert.root.type == "internal" && vault_pki_secret_backend_intermediate_cert_request.internal.type == "internal" && vault_pki_secret_backend_intermediate_cert_request.client.type == "internal"
    error_message = "no CA private key leaves Vault or enters the state"
  }
}

run "each_ca_gets_its_lifetime_and_its_mount_allows_it" {
  command = plan

  assert {
    condition     = vault_mount.root.max_lease_ttl_seconds == 315360000 && vault_pki_secret_backend_root_cert.root.ttl == "315360000s"
    error_message = "the site root lives ten years, past Vault's 768 h default"
  }
  assert {
    condition     = alltrue([for m in [vault_mount.internal, vault_mount.client] : m.max_lease_ttl_seconds == 157680000]) && vault_pki_secret_backend_root_sign_intermediate.internal.ttl == "157680000s" && vault_pki_secret_backend_root_sign_intermediate.client.ttl == "157680000s"
    error_message = "each issuing CA lives five years"
  }
}

run "an_issuing_ca_may_last_as_long_as_its_root_and_as_one_leaf" {
  command = plan

  variables {
    root_ttl_seconds = 259200
    int_ttl_seconds  = 259200
  }

  assert {
    condition     = vault_pki_secret_backend_root_sign_intermediate.internal.ttl == "259200s" && vault_mount.client.max_lease_ttl_seconds == 259200
    error_message = "equal lifetimes are the lower bound"
  }
}

run "maknaeds_policy_names_the_one_sign_path_and_nothing_else" {
  command = apply

  assert {
    condition     = vault_policy.maknaed.name == "maknaed" && vault_policy.maknaed.policy == <<-EOT
      path "maknae-pki-int/sign/maknae-plane" {
        capabilities      = ["update"]
        denied_parameters = { "not_after" = [] }
      }
    EOT
    error_message = "maknaed may sign on maknae-plane and nothing else"
  }
  assert {
    condition     = vault_approle_auth_backend_role.maknaed.token_policies == toset(["maknaed"]) && vault_approle_auth_backend_role.maknaed.token_no_default_policy == true
    error_message = "maknaed's token carries that policy alone, never default"
  }
  assert {
    condition     = vault_auth_backend.approle.type == "approle" && vault_auth_backend.approle.path == "maknae-approle" && vault_approle_auth_backend_role.maknaed.backend == "maknae-approle" && vault_approle_auth_backend_role.maknaed.role_name == "maknaed"
    error_message = "the role is maknaed on the maknae-approle mount"
  }
  assert {
    condition     = vault_approle_auth_backend_role.maknaed.token_ttl == 900 && vault_approle_auth_backend_role.maknaed.token_max_ttl == 900 && vault_approle_auth_backend_role.maknaed.token_explicit_max_ttl == 900 && coalesce(vault_approle_auth_backend_role.maknaed.token_period, 0) == 0
    error_message = "the token ends after 900 s: maknaed logs in again and renews nothing"
  }
  assert {
    condition     = vault_approle_auth_backend_role.maknaed.bind_secret_id == true && vault_approle_auth_backend_role.maknaed.token_type == "service" && vault_approle_auth_backend_role.maknaed.secret_id_ttl == 0 && vault_approle_auth_backend_role.maknaed.secret_id_num_uses == 0
    error_message = "a login needs the standing SecretID"
  }
}

run "the_policy_follows_the_internal_mount" {
  command = plan

  variables {
    internal_mount_path = "site-int"
  }

  assert {
    condition     = strcontains(vault_policy.maknaed.policy, "path \"site-int/sign/maknae-plane\"") && length(regexall("path \"", vault_policy.maknaed.policy)) == 1
    error_message = "the one path is on the internal mount"
  }
}

run "the_enroll_policy_reaches_only_the_maknaed_roles_secret_id" {
  command = apply

  assert {
    condition     = vault_policy.maknaed_enroll.name == "maknae-enroll-ca" && vault_policy.maknaed_enroll.policy == <<-EOT
      path "auth/maknae-approle/role/maknaed/role-id"                    { capabilities = ["read"] }
      path "auth/maknae-approle/role/maknaed/secret-id"                  { capabilities = ["create", "update", "list"] }
      path "auth/maknae-approle/role/maknaed/secret-id-accessor/destroy" { capabilities = ["update"] }
    EOT
    error_message = "maknae enroll reads the RoleID and mints, lists and destroys SecretIDs, on this role only"
  }
}

run "the_login_is_bound_to_the_hosts_address" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["10.0.0.5/32", "fd00::5/128"]
  }

  assert {
    condition     = vault_approle_auth_backend_role.maknaed.secret_id_bound_cidrs == toset(["10.0.0.5/32", "fd00::5/128"]) && vault_approle_auth_backend_role.maknaed.token_bound_cidrs == toset(["10.0.0.5/32", "fd00::5/128"])
    error_message = "maknaed's SecretID and token are bound to maknaed_bind_cidrs"
  }
}

run "an_unbound_login_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = []
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "a_malformed_bind_cidr_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["10.0.0.5/32", "not-a-cidr"]
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "the_role_takes_no_name_from_the_request" {
  command = plan

  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.use_csr_sans == false && r.use_csr_common_name == false && r.require_cn == false])
    error_message = "neither the names nor the common name come from the CSR, and none is required"
  }
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.allowed_uri_sans == tolist(["spiffe://rabbithole/*"]) && r.allowed_uri_sans_template == false])
    error_message = "the only name is a SPIFFE URI under the deployment"
  }
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.allow_ip_sans == false && r.allow_localhost == false && r.allow_wildcard_certificates == false && r.allow_any_name == false && r.allow_bare_domains == false && r.allow_subdomains == false && r.allow_glob_domains == false])
    error_message = "no IP, localhost, wildcard or domain name"
  }
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : length(r.allowed_domains) == 0 && length(r.allowed_other_sans) == 0 && length(r.allowed_user_ids) == 0 && length(r.allowed_serial_numbers) == 0])
    error_message = "no allowed domain, other SAN, user id or subject serial number"
  }
}

run "the_roles_sign_an_ml_dsa_87_leaf_for_both_ends_of_a_connection" {
  command = plan

  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.key_type == "ml-dsa" && r.parameter_set == "ml-dsa-87"])
    error_message = "the roles ask for ML-DSA-87"
  }
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.key_usage == tolist(["DigitalSignature"]) && r.server_flag == true && r.client_flag == true && r.code_signing_flag == false && r.email_protection_flag == false && length(r.ext_key_usage) == 0 && length(r.ext_key_usage_oids) == 0])
    error_message = "key usage is digitalSignature alone, extended key usage serverAuth and clientAuth alone"
  }
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.max_ttl == "259200" && r.ttl == "259200"])
    error_message = "a leaf lives 72 h at most"
  }
}

run "the_tls_block_names_what_maknae_reads" {
  command   = apply
  state_key = "tls"

  override_resource {
    target = vault_approle_auth_backend_role.maknaed
    values = { role_id = "0b6c2d1e-role-id" }
  }

  assert {
    condition = jsonencode(yamldecode(output.tls)) == jsonencode({
      tls = {
        internal = {
          ca              = "vault"
          issuing_ca_file = "/etc/maknae/tls/internal-issuing-ca.crt"
          vault = {
            url       = "https://vault.example:8200"
            ca_file   = "/etc/maknae/tls/vault-ca.crt"
            auth      = { type = "approle", mount = "maknae-approle", role_id = "0b6c2d1e-role-id" }
            pki_mount = "maknae-pki-int"
            pki_role  = "maknae-plane"
          }
        }
        external = {
          ca              = "vault"
          issuing_ca_file = "/etc/maknae/tls/external-issuing-ca.crt"
          vault = {
            url       = "https://vault.example:8200"
            ca_file   = "/etc/maknae/tls/vault-ca.crt"
            auth      = { type = "approle", mount = "maknae-approle", role_id = "0b6c2d1e-role-id" }
            pki_mount = "maknae-pki-client"
            pki_role  = "maknae-client"
          }
        }
      }
    })
    error_message = "the tls block is the one maknae.yaml takes"
  }
  assert {
    condition     = output.maknaed_role_id == "0b6c2d1e-role-id"
    error_message = "the RoleID is an output"
  }
}

run "a_deployment_id_with_a_glob_is_refused" {
  command = plan

  variables {
    deployment_id = "rabbit*"
  }

  expect_failures = [var.deployment_id]
}

run "a_deployment_id_with_no_letter_or_digit_is_refused" {
  command = plan

  variables {
    deployment_id = "..."
  }

  expect_failures = [var.deployment_id]
}

run "a_deployment_id_over_255_bytes_is_refused" {
  command = plan

  variables {
    deployment_id = join("", [for i in range(256) : "a"])
  }

  expect_failures = [var.deployment_id]
}

run "a_deployment_id_of_255_bytes_is_accepted" {
  command = plan

  variables {
    deployment_id = join("", [for i in range(255) : "a"])
  }

  assert {
    condition     = vault_pki_secret_backend_role.plane.allowed_uri_sans == tolist(["spiffe://${join("", [for i in range(255) : "a"])}/*"])
    error_message = "255 bytes is the longest trust domain"
  }
}

run "a_plaintext_vault_url_is_refused" {
  command = plan

  variables {
    vault_url = "http://vault.example:8200"
  }

  expect_failures = [var.vault_url]
}

run "a_vault_url_with_userinfo_is_refused" {
  command = plan

  variables {
    vault_url = "https://user:pass@vault.example:8200"
  }

  expect_failures = [var.vault_url]
}

run "a_vault_url_with_no_host_is_refused" {
  command = plan

  variables {
    vault_url = "https://:8200"
  }

  expect_failures = [var.vault_url]
}

run "one_mount_for_both_sides_is_refused" {
  command = plan

  variables {
    client_mount_path = "maknae-pki-int"
  }

  expect_failures = [var.client_mount_path]
}

run "an_issuing_ca_on_the_root_mount_is_refused" {
  command = plan

  variables {
    internal_mount_path = "maknae-pki-root"
  }

  expect_failures = [var.internal_mount_path]
}

run "a_client_ca_on_the_root_mount_is_refused" {
  command = plan

  variables {
    client_mount_path = "maknae-pki-root"
  }

  expect_failures = [var.client_mount_path]
}

run "a_root_mount_path_with_a_glob_is_refused" {
  command = plan

  variables {
    root_mount_path = "pki*"
  }

  expect_failures = [var.root_mount_path]
}

run "an_internal_mount_path_with_a_glob_is_refused" {
  command = plan

  variables {
    internal_mount_path = "int+"
  }

  expect_failures = [var.internal_mount_path]
}

run "a_client_mount_path_with_a_slash_is_refused" {
  command = plan

  variables {
    client_mount_path = "client/sub"
  }

  expect_failures = [var.client_mount_path]
}

run "an_approle_path_with_a_glob_is_refused" {
  command = plan

  variables {
    approle_path = "approle*"
  }

  expect_failures = [var.approle_path]
}

run "mount_paths_of_64_bytes_are_accepted" {
  command = plan

  variables {
    root_mount_path     = join("", [for i in range(64) : "r"])
    internal_mount_path = join("", [for i in range(64) : "i"])
    client_mount_path   = join("", [for i in range(64) : "c"])
    approle_path        = join("", [for i in range(64) : "a"])
  }

  assert {
    condition     = vault_mount.internal.path == join("", [for i in range(64) : "i"]) && vault_auth_backend.approle.path == join("", [for i in range(64) : "a"])
    error_message = "64 bytes is the longest mount path"
  }
}

run "a_root_mount_path_of_65_bytes_is_refused" {
  command = plan

  variables {
    root_mount_path = join("", [for i in range(65) : "r"])
  }

  expect_failures = [var.root_mount_path]
}

run "an_internal_mount_path_of_65_bytes_is_refused" {
  command = plan

  variables {
    internal_mount_path = join("", [for i in range(65) : "i"])
  }

  expect_failures = [var.internal_mount_path]
}

run "a_client_mount_path_of_65_bytes_is_refused" {
  command = plan

  variables {
    client_mount_path = join("", [for i in range(65) : "c"])
  }

  expect_failures = [var.client_mount_path]
}

run "an_approle_path_of_65_bytes_is_refused" {
  command = plan

  variables {
    approle_path = join("", [for i in range(65) : "a"])
  }

  expect_failures = [var.approle_path]
}

run "an_issuing_ca_that_outlives_its_root_is_refused" {
  command = plan

  variables {
    root_ttl_seconds = 31536000
    int_ttl_seconds  = 63072000
  }

  expect_failures = [vault_mount.internal, vault_mount.client]
}

run "an_issuing_ca_shorter_than_a_leaf_is_refused" {
  command = plan

  variables {
    int_ttl_seconds = 259199
  }

  expect_failures = [vault_mount.internal, vault_mount.client]
}
