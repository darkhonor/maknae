mock_provider "vault" {}

variables {
  deployment_id     = "test"
  egress_bind_cidrs = ["10.0.0.5/32"]
  runner_bind_cidrs = ["10.0.0.6/32"]
  proxy_bind_cidrs  = ["10.0.0.7/32"]
}

run "the_intermediate_publishes_one_whole_crl" {
  command = plan

  assert {
    condition     = vault_pki_secret_backend_crl_config.maknae_int.backend == vault_mount.maknae_int.path
    error_message = "the list is the intermediate's, which issues every plane leaf"
  }
  assert {
    condition     = vault_pki_secret_backend_crl_config.maknae_int.disable == false && vault_pki_secret_backend_crl_config.maknae_int.auto_rebuild == false && vault_pki_secret_backend_crl_config.maknae_int.enable_delta == false
    error_message = "the list is published, rebuilt at each revoke and never a delta"
  }
  assert {
    condition     = vault_pki_secret_backend_crl_config.maknae_int.max_crl_entries == 100000
    error_message = "the list holds up to 100000 entries"
  }
  assert {
    condition     = toset(vault_mount.maknae_int.audit_non_hmac_response_keys) == toset(["certificate", "serial_number"])
    error_message = "the audit log records an issued certificate in clear, and nothing else of the response"
  }
}
