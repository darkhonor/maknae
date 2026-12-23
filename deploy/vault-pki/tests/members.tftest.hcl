mock_provider "vault" {}

variables {
  deployment_id     = "test"
  egress_bind_cidrs = ["10.0.0.5/32"]
  runner_bind_cidrs = ["10.0.0.6/32"]
  proxy_bind_cidrs  = ["10.0.0.7/32"]
  maknae_agents = {
    hobi = {}
    suga = {}
  }
}

run "member_pki_roles" {
  command = plan

  assert {
    condition     = toset(keys(vault_pki_secret_backend_role.member)) == toset(["maknae-tool-run-people", "maknae-tool-run-agents", "maknae-egress", "maknae-proxy"])
    error_message = "one PKI role per control-plane member, named exactly"
  }
  assert {
    condition     = vault_pki_secret_backend_role.member["maknae-tool-run-people"].allowed_uri_sans == tolist(["spiffe://test/plane/runner/people"]) && vault_pki_secret_backend_role.member["maknae-tool-run-agents"].allowed_uri_sans == tolist(["spiffe://test/plane/runner/agents"]) && vault_pki_secret_backend_role.member["maknae-egress"].allowed_uri_sans == tolist(["spiffe://test/plane/egress"])
    error_message = "each role admits exactly its own plane URI SAN"
  }
  assert {
    condition     = alltrue([for r in vault_pki_secret_backend_role.member : r.client_flag == true && r.server_flag == true && r.no_store == true && r.backend == vault_mount.maknae_int.path])
    error_message = "a member leaf is both client and server, unstored, on the intermediate mount"
  }
  assert {
    condition     = alltrue([for r in vault_pki_secret_backend_role.member : r.use_csr_sans == true && r.use_csr_common_name == false && r.allow_ip_sans == false && r.allow_localhost == false && r.allow_wildcard_certificates == false && length(r.allowed_domains) == 0 && length(r.allowed_other_sans) == 0 && r.require_cn == false && r.allow_any_name == false])
    error_message = "every SAN channel but the plane URI is closed"
  }
  assert {
    condition     = alltrue([for r in vault_pki_secret_backend_role.member : r.key_type == local.plane_key.key_type && r.parameter_set == local.plane_key.parameter_set && r.key_usage == tolist(["DigitalSignature"]) && r.ttl == "259200" && r.max_ttl == "259200"])
    error_message = "member keys come from plane_key and the leaf ttl from leaf_ttl_seconds"
  }
}

run "member_pki_role_follows_the_algorithm_and_trust_domain" {
  command = plan
  variables {
    deployment_id = "prod-1"
  }

  assert {
    condition     = vault_pki_secret_backend_role.member["maknae-egress"].allowed_uri_sans == tolist(["spiffe://prod-1/plane/egress"]) && vault_pki_secret_backend_role.member["maknae-egress"].parameter_set == "ml-dsa-87"
    error_message = "the SAN carries deployment_id and the key is ML-DSA-87"
  }
}

run "member_policies_grant_exactly_their_paths" {
  command = plan

  assert {
    condition     = vault_policy.member["maknae-tool-run-people"].name == "maknae-tool-run-people" && vault_policy.member["maknae-tool-run-people"].policy == <<-EOT
      path "maknae-pki-int/sign/maknae-tool-run-people" {
        capabilities      = ["update"]
        denied_parameters = { "not_after" = [] }
      }
      path "maknae-pki-int/issuer/default/json" { capabilities = ["read"] }
      path "auth/token/renew-self"  { capabilities = ["update"] }
      path "auth/token/lookup-self" { capabilities = ["read"] }
      path "auth/token/revoke-self" { capabilities = ["update"] }
    EOT
    error_message = "a member policy is its own sign path, the issuer bundle and its own token, nothing else"
  }
  assert {
    condition     = alltrue([for k, p in vault_policy.member : strcontains(p.policy, "/sign/${k}\"") && length(regexall("path \"", p.policy)) == 5 && !strcontains(p.policy, "revoke\"") && !strcontains(p.policy, "transit") && !strcontains(p.policy, "kv")])
    error_message = "each member policy names only its own sign role and five paths"
  }
  assert {
    condition     = vault_policy.member["maknae-egress"].name == "maknae-egress" && !strcontains(vault_policy.member["maknae-egress"].policy, "transit")
    error_message = "the egress plane policy carries no transit path"
  }
}

run "runner_approle_roles" {
  command = plan

  assert {
    condition     = vault_auth_backend.runner_approle.path == "maknae-runner-approle" && vault_auth_backend.runner_approle.type == "approle"
    error_message = "the runners log in through their own AppRole mount"
  }
  assert {
    condition     = vault_auth_backend.runner_approle.path != vault_auth_backend.approle.path && vault_auth_backend.runner_approle.path != vault_auth_backend.agent_approle.path && vault_auth_backend.runner_approle.path != vault_auth_backend.egress_approle.path
    error_message = "no two login classes share a lease prefix"
  }
  assert {
    condition     = toset(keys(vault_approle_auth_backend_role.runner)) == toset(["people", "agents"]) && vault_approle_auth_backend_role.runner["people"].role_name == "maknae-tool-run-people" && vault_approle_auth_backend_role.runner["agents"].role_name == "maknae-tool-run-agents"
    error_message = "roles maknae-tool-run-people and maknae-tool-run-agents"
  }
  assert {
    condition     = alltrue([for k, r in vault_approle_auth_backend_role.runner : r.backend == "maknae-runner-approle" && r.token_policies == toset(["maknae-tool-run-${k}"]) && r.token_no_default_policy == true && r.bind_secret_id == true && r.token_type == "service"])
    error_message = "each runner token carries exactly its member policy, never default, and a SecretID is required"
  }
  assert {
    condition     = alltrue([for r in vault_approle_auth_backend_role.runner : r.secret_id_ttl == 0 && r.secret_id_num_uses == 0 && r.token_ttl == 3600 && r.token_max_ttl == 86400 && r.token_explicit_max_ttl == 86400 && coalesce(r.token_period, 0) == 0])
    error_message = "a standing SecretID and a bounded, non-periodic token"
  }
  assert {
    condition     = output.runner_approle_mount_path == "maknae-runner-approle" && output.runner_role_names == { people = "maknae-tool-run-people", agents = "maknae-tool-run-agents" } && output.member_pki_role_names == { "maknae-egress" = "maknae-egress", "maknae-proxy" = "maknae-proxy", "maknae-tool-run-agents" = "maknae-tool-run-agents", "maknae-tool-run-people" = "maknae-tool-run-people" }
    error_message = "outputs name the runner mount, roles and the member PKI roles"
  }
}

run "egress_approle_exists_with_no_github_apps" {
  command = plan

  assert {
    condition     = vault_auth_backend.egress_approle.path == "maknae-egress-approle" && vault_approle_auth_backend_role.egress.role_name == "maknae-egress" && vault_approle_auth_backend_role.egress.backend == "maknae-egress-approle"
    error_message = "the egress AppRole is unconditional"
  }
  assert {
    condition     = vault_approle_auth_backend_role.egress.token_policies == toset(["maknae-egress"])
    error_message = "with no github_apps the egress token carries its plane policy alone"
  }
  assert {
    condition     = length(vault_policy.egress_minting) == 0 && length(vault_mount.transit) == 0 && !strcontains(vault_policy.member["maknae-egress"].policy, "transit")
    error_message = "with no github_apps there is no transit path anywhere"
  }
  assert {
    condition     = vault_approle_auth_backend_role.egress.bind_secret_id == true && vault_approle_auth_backend_role.egress.token_no_default_policy == true
    error_message = "a SecretID is required and the default policy is never attached"
  }
  assert {
    condition     = output.egress_role_name == "maknae-egress" && output.egress_approle_mount_path == "maknae-egress-approle" && output.egress_minting_policy_name == null
    error_message = "the egress outputs name the role and mount; the minting policy is null"
  }
}

run "runner_mount_equal_to_another_login_mount_refused" {
  command = plan
  variables {
    runner_approle_path = "maknae-approle"
  }
  expect_failures = [var.runner_approle_path]
}

run "runner_mount_equal_to_agent_mount_refused" {
  command = plan
  variables {
    runner_approle_path = "maknae-agent-approle"
  }
  expect_failures = [var.runner_approle_path]
}

run "runner_mount_equal_to_egress_mount_refused" {
  command = plan
  variables {
    runner_approle_path = "maknae-egress-approle"
  }
  expect_failures = [var.runner_approle_path]
}

run "egress_mount_equal_to_runner_mount_refused" {
  command = plan
  variables {
    egress_approle_path = "maknae-runner-approle"
  }
  expect_failures = [var.runner_approle_path]
}

run "runner_mount_with_a_slash_refused" {
  command = plan
  variables {
    runner_approle_path = "auth/runner"
  }
  expect_failures = [var.runner_approle_path]
}

run "helper_pki_roles" {
  command = plan

  assert {
    condition     = toset(keys(vault_pki_secret_backend_role.helper)) == toset(["hobi", "suga"]) && vault_pki_secret_backend_role.helper["hobi"].name == "maknae-helper-hobi" && vault_pki_secret_backend_role.helper["hobi"].backend == vault_mount.maknae_int.path
    error_message = "one PKI role maknae-helper-<id> per agent"
  }
  assert {
    condition     = vault_pki_secret_backend_role.helper["hobi"].allowed_uri_sans == tolist(["spiffe://test/plane/helper/hobi"]) && vault_pki_secret_backend_role.helper["suga"].allowed_uri_sans == tolist(["spiffe://test/plane/helper/suga"])
    error_message = "each helper role admits exactly its own SAN"
  }
  assert {
    condition     = alltrue([for r in vault_pki_secret_backend_role.helper : r.client_flag == true && r.server_flag == true && r.no_store == true && r.use_csr_sans == true && r.use_csr_common_name == false && r.allow_ip_sans == false && r.allow_localhost == false && r.allow_wildcard_certificates == false && length(r.allowed_domains) == 0 && length(r.allowed_other_sans) == 0 && r.require_cn == false && r.allow_any_name == false])
    error_message = "a helper leaf is client and server, unstored, with every other SAN channel closed"
  }
  assert {
    condition     = alltrue([for r in vault_pki_secret_backend_role.helper : r.key_type == local.plane_key.key_type && r.parameter_set == local.plane_key.parameter_set && r.ttl == "3600" && r.max_ttl == "3600"])
    error_message = "helper keys come from plane_key; the leaf ttl is the agent leaf ttl"
  }
  assert {
    condition     = output.helper_pki_role_names == { hobi = "maknae-helper-hobi", suga = "maknae-helper-suga" }
    error_message = "outputs name each helper PKI role"
  }
}

run "an_agent_policy_signs_its_helper_role_and_no_other" {
  command = plan

  assert {
    condition     = strcontains(vault_policy.agent["hobi"].policy, "maknae-pki-int/sign/maknae-helper-hobi\" {") && !strcontains(vault_policy.agent["hobi"].policy, "maknae-helper-suga")
    error_message = "an agent's token signs its own helper role only"
  }
}

run "no_agents_no_helper_roles" {
  command = plan
  variables {
    maknae_agents = {}
  }

  assert {
    condition     = length(vault_pki_secret_backend_role.helper) == 0
    error_message = "no agents, no helper roles"
  }
}

run "enroll_policy_reaches_the_runner_roles" {
  command = plan

  assert {
    condition     = strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-runner-approle/role/maknae-tool-run-people/role-id\"") && strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-runner-approle/role/maknae-tool-run-agents/secret-id\"") && strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-runner-approle/role/maknae-tool-run-agents/secret-id-accessor/destroy\"")
    error_message = "maknae enroll reads each runner role id and mints and destroys its SecretIDs"
  }
}

run "runner_and_egress_logins_are_bound" {
  command = plan

  assert {
    condition     = alltrue([for r in vault_approle_auth_backend_role.runner : r.token_bound_cidrs == toset(["10.0.0.6/32"]) && r.secret_id_bound_cidrs == toset(["10.0.0.6/32"])])
    error_message = "a runner's SecretID and token are bound to runner_bind_cidrs"
  }
  assert {
    condition     = vault_approle_auth_backend_role.egress.token_bound_cidrs == toset(["10.0.0.5/32"]) && vault_approle_auth_backend_role.egress.secret_id_bound_cidrs == toset(["10.0.0.5/32"])
    error_message = "egress's SecretID and token are bound with no github_apps"
  }
}

run "empty_egress_bind_cidrs_refused" {
  command = plan
  variables {
    egress_bind_cidrs = []
  }
  expect_failures = [var.egress_bind_cidrs]
}

run "empty_runner_bind_cidrs_refused" {
  command = plan
  variables {
    runner_bind_cidrs = []
  }
  expect_failures = [var.runner_bind_cidrs]
}

run "malformed_runner_bind_cidr_refused" {
  command = plan
  variables {
    runner_bind_cidrs = ["nope"]
  }
  expect_failures = [var.runner_bind_cidrs]
}

run "kernel_policy_revokes_its_own_token" {
  command = plan

  assert {
    condition     = strcontains(vault_policy.maknae_kernel.policy, "path \"auth/token/revoke-self\" { capabilities = [\"update\"] }")
    error_message = "the kernel's AppRole policy grants revoke-self: a 403 from revoke-self is read as a token Vault no longer honours"
  }
}

run "proxy_pki_role_and_policy_grant_exactly_its_paths" {
  command = plan

  assert {
    condition     = vault_pki_secret_backend_role.member["maknae-proxy"].name == "maknae-proxy" && vault_pki_secret_backend_role.member["maknae-proxy"].allowed_uri_sans == tolist(["spiffe://test/plane/proxy"])
    error_message = "the proxy's PKI role admits exactly spiffe://<deployment_id>/plane/proxy"
  }
  assert {
    condition     = vault_policy.member["maknae-proxy"].name == "maknae-proxy" && vault_policy.member["maknae-proxy"].policy == <<-EOT
      path "maknae-pki-int/sign/maknae-proxy" {
        capabilities      = ["update"]
        denied_parameters = { "not_after" = [] }
      }
      path "maknae-pki-int/issuer/default/json" { capabilities = ["read"] }
      path "auth/token/renew-self"  { capabilities = ["update"] }
      path "auth/token/lookup-self" { capabilities = ["read"] }
      path "auth/token/revoke-self" { capabilities = ["update"] }
    EOT
    error_message = "the proxy policy is its own sign path, the issuer bundle and its own token, nothing else"
  }
}

run "proxy_approle_exists" {
  command = plan

  assert {
    condition     = vault_auth_backend.proxy_approle.path == "maknae-proxy-approle" && vault_auth_backend.proxy_approle.type == "approle"
    error_message = "the proxy logs in through its own AppRole mount"
  }
  assert {
    condition     = vault_approle_auth_backend_role.proxy.role_name == "maknae-proxy" && vault_approle_auth_backend_role.proxy.backend == "maknae-proxy-approle"
    error_message = "role maknae-proxy, on the proxy's mount"
  }
  assert {
    condition     = vault_approle_auth_backend_role.proxy.token_policies == toset(["maknae-proxy"]) && vault_approle_auth_backend_role.proxy.token_no_default_policy == true && vault_approle_auth_backend_role.proxy.bind_secret_id == true && vault_approle_auth_backend_role.proxy.token_type == "service"
    error_message = "the proxy token carries exactly its member policy, never default, and a SecretID is required"
  }
  assert {
    condition     = vault_approle_auth_backend_role.proxy.secret_id_ttl == 0 && vault_approle_auth_backend_role.proxy.secret_id_num_uses == 0 && vault_approle_auth_backend_role.proxy.token_ttl == 900 && vault_approle_auth_backend_role.proxy.token_max_ttl == 3600 && vault_approle_auth_backend_role.proxy.token_explicit_max_ttl == 3600 && coalesce(vault_approle_auth_backend_role.proxy.token_period, 0) == 0
    error_message = "a standing SecretID and a bounded, non-periodic token"
  }
  assert {
    condition     = vault_approle_auth_backend_role.proxy.token_bound_cidrs == toset(["10.0.0.7/32"]) && vault_approle_auth_backend_role.proxy.secret_id_bound_cidrs == toset(["10.0.0.7/32"])
    error_message = "the proxy's SecretID and token are bound to proxy_bind_cidrs"
  }
  assert {
    condition     = output.proxy_approle_mount_path == "maknae-proxy-approle" && output.proxy_role_name == "maknae-proxy"
    error_message = "the outputs name the proxy's mount and role"
  }
}

run "proxy_token_ttls_follow_their_variables" {
  command = plan
  variables {
    proxy_token_ttl     = 60
    proxy_token_max_ttl = 120
  }

  assert {
    condition     = vault_approle_auth_backend_role.proxy.token_ttl == 60 && vault_approle_auth_backend_role.proxy.token_max_ttl == 120 && vault_approle_auth_backend_role.proxy.token_explicit_max_ttl == 120
    error_message = "proxy_token_ttl and proxy_token_max_ttl set the proxy token's life"
  }
}

run "proxy_token_ttl_above_its_max_refused" {
  command = plan
  variables {
    proxy_token_ttl     = 7200
    proxy_token_max_ttl = 3600
  }
  expect_failures = [var.proxy_token_ttl]
}

run "proxy_token_max_ttl_of_zero_refused" {
  command = plan
  variables {
    proxy_token_max_ttl = 0
  }
  expect_failures = [var.proxy_token_max_ttl]
}

run "proxy_mount_equal_to_another_login_mount_refused" {
  command = plan
  variables {
    proxy_approle_path = "maknae-approle"
  }
  expect_failures = [var.proxy_approle_path]
}

run "proxy_mount_equal_to_agent_mount_refused" {
  command = plan
  variables {
    proxy_approle_path = "maknae-agent-approle"
  }
  expect_failures = [var.proxy_approle_path]
}

run "proxy_mount_equal_to_runner_mount_refused" {
  command = plan
  variables {
    proxy_approle_path = "maknae-runner-approle"
  }
  expect_failures = [var.proxy_approle_path]
}

run "proxy_mount_equal_to_egress_mount_refused" {
  command = plan
  variables {
    proxy_approle_path = "maknae-egress-approle"
  }
  expect_failures = [var.proxy_approle_path]
}

run "egress_mount_equal_to_proxy_mount_refused" {
  command = plan
  variables {
    egress_approle_path = "maknae-proxy-approle"
  }
  expect_failures = [var.proxy_approle_path]
}

run "proxy_mount_with_a_slash_refused" {
  command = plan
  variables {
    proxy_approle_path = "auth/proxy"
  }
  expect_failures = [var.proxy_approle_path]
}

run "empty_proxy_bind_cidrs_refused" {
  command = plan
  variables {
    proxy_bind_cidrs = []
  }
  expect_failures = [var.proxy_bind_cidrs]
}

run "malformed_proxy_bind_cidr_refused" {
  command = plan
  variables {
    proxy_bind_cidrs = ["nope"]
  }
  expect_failures = [var.proxy_bind_cidrs]
}

run "enroll_policy_reaches_the_proxy_role" {
  command = plan

  assert {
    condition     = strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-proxy-approle/role/maknae-proxy/role-id\"                    { capabilities = [\"read\"] }") && strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-proxy-approle/role/maknae-proxy/secret-id\"                  { capabilities = [\"create\", \"update\", \"list\"] }") && strcontains(vault_policy.maknae_enroll.policy, "path \"auth/maknae-proxy-approle/role/maknae-proxy/secret-id-accessor/destroy\" { capabilities = [\"update\"] }")
    error_message = "maknae enroll reads the proxy role id and mints, lists and destroys its SecretIDs"
  }
}
