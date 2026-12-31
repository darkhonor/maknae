mock_provider "vault" {}

variables {
  egress_bind_cidrs = ["10.0.0.5/32"]
}

run "egress_approle_exists_with_no_github_apps" {
  command = plan

  assert {
    condition     = vault_auth_backend.egress_approle.path == "maknae-egress-approle" && vault_approle_auth_backend_role.egress.role_name == "maknae-egress" && vault_approle_auth_backend_role.egress.backend == "maknae-egress-approle"
    error_message = "the egress AppRole is unconditional"
  }
  assert {
    condition     = length(vault_policy.egress_minting) == 0 && length(vault_mount.transit) == 0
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

run "the_egress_login_is_bound_with_no_github_app" {
  command = plan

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

run "the_egress_role_has_a_policy_with_no_github_app" {
  command = plan

  assert {
    condition     = vault_policy.egress.name == "maknae-egress" && vault_policy.egress.policy == <<-EOT
      path "auth/token/renew-self"  { capabilities = ["update"] }
      path "auth/token/lookup-self" { capabilities = ["read"] }
      path "auth/token/revoke-self" { capabilities = ["update"] }
    EOT
    error_message = "the egress policy is the token's own paths, nothing else"
  }
  assert {
    condition     = vault_approle_auth_backend_role.egress.token_policies == toset(["maknae-egress"]) && length(vault_policy.egress_minting) == 0
    error_message = "with no github_apps the egress token carries that policy alone"
  }
}
