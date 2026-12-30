output "userpass_mount_path" {
  description = "Userpass auth mount path local users log in through (maknae enroll --userpass-mount)."
  value       = vault_auth_backend.userpass.path
}

output "kv_mount_path" {
  description = "KV v2 mount holding each user's provider API keys (maknae enroll --kv-mount)."
  value       = vault_mount.maknae_kv.path
}

output "user_prefix" {
  description = "Per-user key prefix within kv_mount_path (maknae enroll --user-prefix)."
  value       = var.user_prefix
}

output "user_policy_name" {
  description = "Templated user policy, bound to every userpass user through the maknae-users group."
  value       = vault_policy.maknae_user.name
}

output "agent_approle_mount_path" {
  description = "AppRole auth mount the Agent Daemons log in through."
  value       = vault_auth_backend.agent_approle.path
}

output "agent_prefix" {
  description = "Per-agent credential prefix within kv_mount_path."
  value       = var.agent_prefix
}

output "agent_role_names" {
  description = "AppRole role name per agent id."
  value       = { for id, r in vault_approle_auth_backend_role.agent : id => r.role_name }
}

output "agent_role_ids" {
  description = "AppRole RoleID per agent id. Non-secret; pair with a SecretID to log in."
  value       = { for id, r in vault_approle_auth_backend_role.agent : id => r.role_id }
}

output "agent_policy_names" {
  description = "Read-only credential policy per agent id."
  value       = { for id, p in vault_policy.agent : id => p.name }
}

output "agent_credential_admin_policy_name" {
  description = "Policy an administrator attaches to their own token to write agent credentials."
  value       = vault_policy.agent_credential_admin.name
}

output "agent_enroll_policy_name" {
  description = "Policy an operator attaches to their own token to run maknae enroll agent."
  value       = vault_policy.enroll_agent.name
}

output "agent_entity_names" {
  description = "Identity entity name per agent id."
  value       = { for id, e in vault_identity_entity.agent : id => e.name }
}

output "egress_approle_mount_path" {
  description = "AppRole auth mount maknae-egress logs in through."
  value       = vault_auth_backend.egress_approle.path
}

output "egress_role_name" {
  description = "AppRole role name for maknae-egress."
  value       = vault_approle_auth_backend_role.egress.role_name
}

output "egress_role_id" {
  description = "AppRole RoleID for maknae-egress. Non-secret; pair with a SecretID to log in."
  value       = vault_approle_auth_backend_role.egress.role_id
}

output "egress_minting_policy_name" {
  description = "Policy maknae-egress's token carries: sign with each configured GitHub App's Transit key, nothing else (null with no github_apps)."
  value       = one(vault_policy.egress_minting[*].name)
}

output "transit_mount_path" {
  description = "Transit mount holding the GitHub App signing keys (null with no github_apps)."
  value       = one(vault_mount.transit[*].path)
}
