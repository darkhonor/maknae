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
    condition     = vault_pki_secret_backend_intermediate_set_signed.internal.backend == "maknae-pki-int" && vault_pki_secret_backend_intermediate_set_signed.internal.certificate == "INTERNAL-ISSUING-CA" && vault_pki_secret_backend_intermediate_set_signed.client.backend == "maknae-pki-client" && vault_pki_secret_backend_intermediate_set_signed.client.certificate == "CLIENT-ISSUING-CA"
    error_message = "each mount imports its own issuing CA certificate and nothing else"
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

run "each_issuing_mount_signs_with_the_certificate_it_imported" {
  command   = apply
  state_key = "issuers"

  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.internal
    values = { imported_issuers = ["internal-issuer-id"] }
  }
  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.client
    values = { imported_issuers = ["client-issuer-id"] }
  }

  assert {
    condition     = vault_pki_secret_backend_config_issuers.internal.backend == "maknae-pki-int" && vault_pki_secret_backend_config_issuers.internal.default == "internal-issuer-id"
    error_message = "the internal mount's default issuer is the one its set-signed imported"
  }
  assert {
    condition     = vault_pki_secret_backend_config_issuers.client.backend == "maknae-pki-client" && vault_pki_secret_backend_config_issuers.client.default == "client-issuer-id"
    error_message = "the client mount's default issuer is the one its set-signed imported"
  }
}

run "the_issuing_cas_before_a_renewal" {
  state_key = "renewal"

  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.internal
    values = { imported_issuers = ["internal-first"] }
  }

  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.client
    values = { imported_issuers = ["client-first"] }
  }
}

run "a_renewed_issuing_ca_certificate_becomes_the_default" {
  state_key = "renewal"

  plan_options {
    replace = [
      vault_pki_secret_backend_root_sign_intermediate.internal,
      vault_pki_secret_backend_intermediate_set_signed.internal,
      vault_pki_secret_backend_root_sign_intermediate.client,
      vault_pki_secret_backend_intermediate_set_signed.client,
    ]
  }

  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.internal
    values = { imported_issuers = ["internal-renewed"] }
  }

  override_resource {
    target = vault_pki_secret_backend_intermediate_set_signed.client
    values = { imported_issuers = ["client-renewed"] }
  }

  assert {
    condition     = vault_pki_secret_backend_config_issuers.internal.default == "internal-renewed" && vault_pki_secret_backend_config_issuers.client.default == "client-renewed"
    error_message = "each mount must sign with the certificate the renewal imported"
  }
}

run "expired_certificates_are_tidied_from_both_issuing_mounts" {
  command = plan

  assert {
    condition     = vault_pki_secret_backend_config_auto_tidy.internal.backend == "maknae-pki-int" && vault_pki_secret_backend_config_auto_tidy.client.backend == "maknae-pki-client"
    error_message = "both issuing mounts are tidied"
  }
  assert {
    condition     = alltrue([for t in [vault_pki_secret_backend_config_auto_tidy.internal, vault_pki_secret_backend_config_auto_tidy.client] : t.enabled == true && t.tidy_cert_store == true && t.safety_buffer == "72h"])
    error_message = "a certificate is removed 72 h after it expires, never before"
  }
  assert {
    condition     = alltrue([for t in [vault_pki_secret_backend_config_auto_tidy.internal, vault_pki_secret_backend_config_auto_tidy.client] : coalesce(t.tidy_expired_issuers, false) == false])
    error_message = "tidy removes no issuer"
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

run "the_shortest_ca_lifetimes_are_accepted" {
  command = plan

  variables {
    int_ttl_seconds  = 2592000
    root_ttl_seconds = 5184000
  }

  assert {
    condition     = vault_pki_secret_backend_root_sign_intermediate.internal.ttl == "2592000s" && vault_mount.client.max_lease_ttl_seconds == 2592000
    error_message = "30 days is the shortest issuing CA, and 30 days more the shortest root over it"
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

run "a_bind_cidr_with_an_out_of_range_prefix_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["10.0.0.5/33"]
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "a_bind_cidr_of_every_ipv4_address_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "a_bind_cidr_of_every_ipv6_address_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["::/0"]
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "a_zero_prefix_beside_a_host_address_is_refused" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["10.0.0.5/32", "10.0.0.5/00"]
  }

  expect_failures = [var.maknaed_bind_cidrs]
}

run "a_bind_cidr_of_a_one_bit_prefix_is_accepted" {
  command = plan

  variables {
    maknaed_bind_cidrs = ["128.0.0.0/1"]
  }

  assert {
    condition     = vault_approle_auth_backend_role.maknaed.token_bound_cidrs == toset(["128.0.0.0/1"])
    error_message = "only a zero-length prefix is refused"
  }
}

run "the_role_takes_no_name_from_the_request" {
  state_key = "roles"
  command   = plan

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
  assert {
    condition     = alltrue([for r in [vault_pki_secret_backend_role.plane, vault_pki_secret_backend_role.client] : r.not_before_duration == "1m"])
    error_message = "a leaf starts 60 s before Vault signs it, so a Vault clock up to 60 s ahead still gives a leaf valid now"
  }
  assert {
    condition     = alltrue([for d in [vault_pki_secret_backend_root_cert.root.not_before_duration, vault_pki_secret_backend_root_sign_intermediate.internal.not_before_duration, vault_pki_secret_backend_root_sign_intermediate.client.not_before_duration] : d == "1m"])
    error_message = "a CA starts as early as a leaf it signs at once"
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

run "a_vault_url_with_a_path_is_refused" {
  command = plan

  variables {
    vault_url = "https://vault.example:8200/v1"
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

run "an_issuing_ca_of_one_leaf_lifetime_is_refused" {
  command = plan

  variables {
    int_ttl_seconds = 259200
  }

  expect_failures = [vault_mount.internal, vault_mount.client]
}

run "an_issuing_ca_one_second_under_30_days_is_refused" {
  command = plan

  variables {
    int_ttl_seconds = 2591999
  }

  expect_failures = [vault_mount.internal, vault_mount.client]
}

run "a_root_with_under_30_days_more_than_its_issuing_cas_is_refused" {
  command = plan

  variables {
    int_ttl_seconds  = 157680000
    root_ttl_seconds = 160271999
  }

  expect_failures = [vault_mount.internal, vault_mount.client]
}
