mock_provider "vault" {}

variables {
  egress_bind_cidrs = ["10.0.0.5/32"]
  maknae_agents = {
    hobi = {}
    suga = {}
  }
}

run "agents_shape" {
  command = plan

  assert {
    condition     = toset(keys(vault_policy.agent)) == toset(["hobi", "suga"]) && toset(keys(vault_approle_auth_backend_role.agent)) == toset(["hobi", "suga"])
    error_message = "one policy and one AppRole role per agent id"
  }
  assert {
    condition     = vault_auth_backend.agent_approle.path == "maknae-agent-approle" && vault_auth_backend.agent_approle.path != vault_auth_backend.egress_approle.path
    error_message = "agents log in through their own AppRole mount, never egress's"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].role_name == "agent-hobi" && vault_approle_auth_backend_role.agent["hobi"].backend == "maknae-agent-approle"
    error_message = "role agent-<id> on the agent mount"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].token_policies == toset(["maknae-agent-hobi"])
    error_message = "an agent's token carries exactly its own policy"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].token_no_default_policy == true
    error_message = "the default policy is never attached"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].token_ttl == 3600 && vault_approle_auth_backend_role.agent["hobi"].token_max_ttl == 86400 && vault_approle_auth_backend_role.agent["hobi"].token_explicit_max_ttl == 86400
    error_message = "token ttl, max_ttl and the hard explicit_max_ttl come from the variables"
  }
  assert {
    condition     = coalesce(vault_approle_auth_backend_role.agent["hobi"].token_period, 0) == 0
    error_message = "an agent token is never periodic (ADR-0006 decision 9)"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].secret_id_ttl == 0 && vault_approle_auth_backend_role.agent["hobi"].secret_id_num_uses == 0
    error_message = "standing SecretID (custody and rotation are maknae enroll agent)"
  }
  assert {
    condition     = vault_approle_auth_backend_role.agent["hobi"].bind_secret_id == true && vault_approle_auth_backend_role.agent["hobi"].token_type == "service"
    error_message = "a SecretID is required to log in (the RoleID is a published output), and the token is a revocable service token, never batch (#472 revokes per agent)"
  }
  assert {
    condition     = vault_policy.agent["hobi"].policy == <<-EOT
      path "maknae-kv/data/maknae/agents/hobi/*" {
        capabilities     = ["read"]
        min_wrapping_ttl = "1s"
        max_wrapping_ttl = "300s"
      }
      path "maknae-kv/metadata/maknae/agents/hobi" { capabilities = ["deny"] }
      path "maknae-kv/metadata/maknae/agents/hobi/*" { capabilities = ["deny"] }
      path "maknae-kv/delete/maknae/agents/hobi" { capabilities = ["deny"] }
      path "maknae-kv/delete/maknae/agents/hobi/*" { capabilities = ["deny"] }
      path "maknae-kv/destroy/maknae/agents/hobi" { capabilities = ["deny"] }
      path "maknae-kv/destroy/maknae/agents/hobi/*" { capabilities = ["deny"] }
      path "maknae-kv/undelete/maknae/agents/hobi" { capabilities = ["deny"] }
      path "maknae-kv/undelete/maknae/agents/hobi/*" { capabilities = ["deny"] }
      path "maknae-kv/subkeys/maknae/agents/hobi" { capabilities = ["deny"] }
      path "maknae-kv/subkeys/maknae/agents/hobi/*" { capabilities = ["deny"] }
      path "auth/token/renew-self"  { capabilities = ["update"] }
      path "auth/token/lookup-self" { capabilities = ["read"] }
      path "auth/token/revoke-self" { capabilities = ["update"] }
    EOT
    error_message = "hobi's policy is read-only, wrapped (1s-300s) on its own subtree, denies every metadata/delete/destroy/undelete/subkeys path, and grants nothing else"
  }
  assert {
    condition     = strcontains(vault_policy.agent["suga"].policy, "maknae-kv/data/maknae/agents/suga/*") && !strcontains(vault_policy.agent["suga"].policy, "agents/hobi")
    error_message = "each agent's policy names only its own subtree"
  }
  assert {
    condition     = vault_policy.agent_credential_admin.policy == <<-EOT
      path "maknae-kv/data/maknae/agents/*" {
        capabilities = ["create", "read", "update", "patch", "delete", "list"]
      }
      path "maknae-kv/metadata/maknae/agents/*" {
        capabilities = ["read", "list", "delete"]
      }
      path "maknae-kv/delete/maknae/agents/*" { capabilities = ["update"] }
      path "maknae-kv/destroy/maknae/agents/*" { capabilities = ["update"] }
      path "maknae-kv/undelete/maknae/agents/*" { capabilities = ["update"] }
    EOT
    error_message = "the admin policy writes agent credentials and reaches nothing outside the agent prefix"
  }
  assert {
    condition     = vault_policy.enroll_agent.policy == <<-EOT
      path "auth/maknae-agent-approle/role/+/role-id"                    { capabilities = ["read"] }
      path "auth/maknae-agent-approle/role/+/secret-id"                  { capabilities = ["create", "update", "list"] }
      path "auth/maknae-agent-approle/role/+/secret-id-accessor/destroy" { capabilities = ["update"] }
      path "identity/entity/name/maknae-agent-*" {
        capabilities       = ["read", "update"]
        allowed_parameters = { "disabled" = [] }
      }
    EOT
    error_message = "maknae-enroll-agent policy text drifted"
  }
  assert {
    condition     = vault_policy.enroll_agent.name == "maknae-enroll-agent" && output.agent_enroll_policy_name == "maknae-enroll-agent"
    error_message = "maknae-enroll-agent name drifted"
  }
  assert {
    condition     = output.agent_role_names == { hobi = "agent-hobi", suga = "agent-suga" } && output.agent_policy_names == { hobi = "maknae-agent-hobi", suga = "maknae-agent-suga" }
    error_message = "outputs name each agent's role and policy"
  }
  assert {
    condition     = output.agent_credential_admin_policy_name == "maknae-admin-agent-credentials" && output.agent_prefix == "maknae/agents" && output.agent_approle_mount_path == "maknae-agent-approle"
    error_message = "outputs carry the admin policy, prefix and mount"
  }
}

run "no_agents" {
  command = plan

  variables {
    maknae_agents = {}
  }

  assert {
    condition     = length(vault_policy.agent) == 0 && length(vault_approle_auth_backend_role.agent) == 0
    error_message = "no agents, no agent policies or roles"
  }
  assert {
    condition     = vault_policy.agent_credential_admin.name == "maknae-admin-agent-credentials" && vault_auth_backend.agent_approle.path == "maknae-agent-approle"
    error_message = "the admin policy and the agent mount exist with no agents"
  }
  assert {
    condition     = vault_policy.enroll_agent.name == "maknae-enroll-agent"
    error_message = "the agent enrollment policy exists with no agents"
  }
}

run "agent_id_glob_refused" {
  command = plan
  variables {
    maknae_agents = { "hob*" = {} }
  }
  expect_failures = [var.maknae_agents]
}

run "agent_id_slash_refused" {
  command = plan
  variables {
    maknae_agents = { "a/b" = {} }
  }
  expect_failures = [var.maknae_agents]
}

run "agent_id_data_refused" {
  command = plan
  variables {
    maknae_agents = { data = {} }
  }
  expect_failures = [var.maknae_agents]
}

run "agent_id_uppercase_refused" {
  command = plan
  variables {
    maknae_agents = { Hobi = {} }
  }
  expect_failures = [var.maknae_agents]
}

run "agent_id_too_long_refused" {
  command = plan
  variables {
    maknae_agents = { "abcdefghijklmnopqrstuvwxyz0123456" = {} }
  }
  expect_failures = [var.maknae_agents]
}

run "agent_prefix_equal_to_user_prefix_refused" {
  command = plan
  variables {
    agent_prefix = "maknae/users"
  }
  expect_failures = [var.agent_prefix]
}

run "agent_prefix_inside_user_prefix_refused" {
  command = plan
  variables {
    agent_prefix = "maknae/users/agents"
  }
  expect_failures = [var.agent_prefix]
}

run "agent_prefix_containing_user_prefix_refused" {
  command = plan
  variables {
    agent_prefix = "maknae"
  }
  expect_failures = [var.agent_prefix]
}

run "sibling_prefix_is_not_overlap" {
  command = plan
  variables {
    agent_prefix = "maknae/users-agents"
  }
  assert {
    condition     = strcontains(vault_policy.agent["hobi"].policy, "maknae-kv/data/maknae/users-agents/hobi/*")
    error_message = "a prefix that only shares leading characters with user_prefix is not an overlap"
  }
}

run "agent_mount_equal_to_egress_mount_refused" {
  command = plan
  variables {
    agent_approle_path = "maknae-egress-approle"
  }
  expect_failures = [var.egress_approle_path]
}

run "unbounded_token_refused" {
  command = plan
  variables {
    agent_token_max_ttl = 0
  }
  expect_failures = [var.agent_token_max_ttl]
}

run "ttl_above_max_refused" {
  command = plan
  variables {
    agent_token_ttl     = 7200
    agent_token_max_ttl = 3600
  }
  expect_failures = [var.agent_token_ttl]
}

run "agent_prefix_overlap_refused_with_no_agents" {
  command = plan
  variables {
    maknae_agents = {}
    agent_prefix  = "maknae"
  }
  expect_failures = [var.agent_prefix]
}

run "no_agent_policy_can_take_the_admin_policy_name" {
  command = plan
  variables {
    maknae_agents = { "credential-admin" = {}, "admin-agent-credentials" = {} }
  }
  assert {
    condition     = !startswith(vault_policy.agent_credential_admin.name, "maknae-agent-") && alltrue([for p in vault_policy.agent : p.name != vault_policy.agent_credential_admin.name])
    error_message = "the admin policy's name lies outside the maknae-agent-* namespace, so no agent id can collide with it"
  }
}

run "zero_token_ttl_refused" {
  command = plan
  variables {
    agent_token_ttl = 0
  }
  expect_failures = [var.agent_token_ttl]
}

run "agent_prefix_segment_glob_refused" {
  command = plan
  variables {
    agent_prefix = "maknae/+"
  }
  expect_failures = [var.agent_prefix]
}

run "agent_prefix_trailing_glob_refused" {
  command = plan
  variables {
    agent_prefix = "maknae/*"
  }
  expect_failures = [var.agent_prefix]
}

run "agent_entity_and_alias" {
  command = apply

  assert {
    condition     = vault_identity_entity.agent["hobi"].name == "maknae-agent-hobi" && toset(keys(vault_identity_entity_alias.agent)) == toset(["hobi", "suga"])
    error_message = "one entity maknae-agent-<id> and one alias per agent"
  }
  assert {
    condition     = vault_identity_entity_alias.agent["hobi"].name == vault_approle_auth_backend_role.agent["hobi"].role_id && vault_identity_entity_alias.agent["hobi"].mount_accessor == vault_auth_backend.agent_approle.accessor
    error_message = "the alias is the agent AppRole RoleID on the agent mount accessor"
  }
  assert {
    condition     = vault_identity_entity_alias.agent["hobi"].canonical_id == vault_identity_entity.agent["hobi"].id
    error_message = "the alias belongs to its own entity"
  }
  assert {
    condition     = output.agent_entity_names == { hobi = "maknae-agent-hobi", suga = "maknae-agent-suga" }
    error_message = "outputs name each agent's entity"
  }
}

run "user_key_in_the_agent_entity_namespace_refused" {
  command = plan
  variables {
    maknae_users = { "agent-hobi" = { password_version = 1 } }
  }
  expect_failures = [var.maknae_users]
}

run "user_keys_near_the_agent_prefix_accepted" {
  command = plan
  variables {
    maknae_users = { agentx = { password_version = 1 }, agent = { password_version = 1 } }
  }
  assert {
    condition     = vault_identity_entity.maknae_user["agentx"].name == "maknae-agentx" && vault_identity_entity.maknae_user["agent"].name == "maknae-agent"
    error_message = "only keys starting with agent- collide with the maknae-agent-* entity namespace"
  }
}

run "the_agent_policy_grants_no_pki_path" {
  command = plan

  assert {
    condition     = alltrue([for p in vault_policy.agent : length(regexall("path \"", p.policy)) == 14 && alltrue([for m in regexall("path \"([^\"]*)\"", p.policy) : startswith(m[0], "maknae-kv/") || startswith(m[0], "auth/token/")])]) && length(vault_policy.agent) == 2
    error_message = "an agent's token reaches its own KV paths and its own token, and no sign, issuer or revoke path"
  }
}

run "the_user_policy_grants_no_pki_path" {
  command = apply
  variables {
    maknae_users = { alice = { password_version = 1 } }
  }

  assert {
    condition     = vault_policy.maknae_user.policy == <<-EOT
      path "maknae-kv/data/maknae/users/{{identity.entity.aliases.${vault_auth_backend.userpass.accessor}.name}}/*" {
        capabilities     = ["create", "read", "update", "delete", "list"]
        min_wrapping_ttl = "1s"
      }
      path "maknae-kv/metadata/maknae/users/{{identity.entity.aliases.${vault_auth_backend.userpass.accessor}.name}}/*" {
        capabilities = ["read", "list", "delete"]
      }
      path "auth/token/lookup-self" { capabilities = ["read"] }
      path "auth/token/revoke-self" { capabilities = ["update"] }
    EOT
    error_message = "a user's token reaches their own KV paths and their own token, and no sign path"
  }
}
