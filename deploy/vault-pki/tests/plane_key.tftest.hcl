mock_provider "vault" {}

variables {
  deployment_id     = "test"
  egress_bind_cidrs = ["10.0.0.5/32"]
  runner_bind_cidrs = ["10.0.0.6/32"]
  proxy_bind_cidrs  = ["10.0.0.7/32"]
}

run "default_is_ml_dsa_87_everywhere" {
  command = plan

  assert {
    condition     = vault_pki_secret_backend_root_cert.maknae_root.key_type == "ml-dsa" && vault_pki_secret_backend_root_cert.maknae_root.parameter_set == "ml-dsa-87"
    error_message = "the root is ML-DSA-87"
  }
  assert {
    condition     = vault_pki_secret_backend_intermediate_cert_request.maknae_int.key_type == "ml-dsa" && vault_pki_secret_backend_intermediate_cert_request.maknae_int.parameter_set == "ml-dsa-87"
    error_message = "the intermediate is ML-DSA-87"
  }
  assert {
    condition     = vault_pki_secret_backend_role.maknae_kernel.key_type == "ml-dsa" && vault_pki_secret_backend_role.maknae_kernel.parameter_set == "ml-dsa-87" && vault_pki_secret_backend_role.maknae_cli.key_type == "ml-dsa" && vault_pki_secret_backend_role.maknae_cli.parameter_set == "ml-dsa-87"
    error_message = "both plane roles issue ML-DSA-87"
  }
}

run "ecdsa_is_refused" {
  command = plan

  variables {
    plane_key_algorithm = "ecdsa-p384-sha384"
  }

  expect_failures = [var.plane_key_algorithm]
}

run "an_unknown_algorithm_is_refused" {
  command = plan

  variables {
    plane_key_algorithm = "p384"
  }

  expect_failures = [var.plane_key_algorithm]
}
