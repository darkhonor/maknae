resource "vault_policy" "egress" {
  name   = "maknae-egress"
  policy = <<-EOT
    path "auth/token/renew-self"  { capabilities = ["update"] }
    path "auth/token/lookup-self" { capabilities = ["read"] }
    path "auth/token/revoke-self" { capabilities = ["update"] }
  EOT
}

moved {
  from = vault_policy.member["maknae-egress"]
  to   = vault_policy.egress
}
