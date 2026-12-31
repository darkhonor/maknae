terraform {
  required_version = ">= 1.11"

  required_providers {
    vault = {
      source = "hashicorp/vault"
      # the ml-dsa key_type and parameter_set do not exist before 5.13.0
      version = "~> 5.13"
    }
  }
}

# Auth comes from the environment (VAULT_ADDR + a Vault token). No credentials in code.
provider "vault" {}
