variable "deployment_id" {
  type        = string
  description = "SPIFFE trust domain of the deployment, branded into every plane leaf SAN (spiffe://<deployment_id>/plane/*). No default: an explicit value is REQUIRED so a prod apply cannot silently emit 'dev'-branded certs. At most 255 bytes of [a-z0-9._-] with at least one [a-z0-9]; the charset keeps a Vault glob out of allowed_uri_sans."

  validation {
    condition     = can(regex("^[a-z0-9._-]+$", var.deployment_id))
    error_message = "deployment_id may contain only [a-z0-9._-]: no glob metacharacters (notably '*'), slashes, spaces or upper case."
  }
  validation {
    condition     = can(regex("[a-z0-9]", var.deployment_id))
    error_message = "deployment_id must contain at least one [a-z0-9]."
  }
  validation {
    condition     = length(var.deployment_id) <= 255
    error_message = "deployment_id is at most 255 bytes."
  }
}

variable "root_ttl_seconds" {
  type        = number
  description = "Root CA cert validity AND root mount max_lease, in seconds. Default ~10y."
  default     = 315360000
}

variable "int_ttl_seconds" {
  type        = number
  description = "Intermediate CA cert validity AND intermediate mount max_lease, in seconds. MUST be >= leaf_ttl_seconds, else a raised leaf ttl is silently capped at Vault's 768h system default. Default ~5y."
  default     = 157680000
}

variable "plane_key_algorithm" {
  type        = string
  description = "Key algorithm of the Maknae root, intermediate and plane leaves (#573): ml-dsa-87 only (needs Vault >= 2.2.0). Must equal vault.plane_key in maknae.yaml."
  default     = "ml-dsa-87"
  validation {
    condition     = contains(["ml-dsa-87"], var.plane_key_algorithm)
    error_message = "plane_key_algorithm must be ml-dsa-87."
  }
}

variable "leaf_ttl_seconds" {
  type        = number
  description = "Plane leaf cert ttl/max_ttl, in seconds. Default 72h."
  default     = 259200
}

variable "agent_leaf_ttl_seconds" {
  type        = number
  description = "Agent plane leaf cert ttl/max_ttl, in seconds. Default 1h. Must not exceed leaf_ttl_seconds."
  default     = 3600

  validation {
    condition     = var.agent_leaf_ttl_seconds > 0 && var.agent_leaf_ttl_seconds <= var.leaf_ttl_seconds
    error_message = "agent_leaf_ttl_seconds must be > 0 and <= leaf_ttl_seconds: the intermediate mount caps leaf TTLs and an agent leaf never outlives a plane leaf."
  }
}

variable "token_period" {
  type        = number
  description = "Period for the `maknaed` daemon's PERIODIC token (ADR-0018): the token renews indefinitely as long as it is renewed within each period and is never force-expired by a max-TTL ceiling — only genuine Vault failure or revocation fails it closed. A shorter period tightens custody (a leaked/orphaned token dies sooner after the last renewal) at the cost of transient-outage tolerance; longer favors availability. Mirrors the retired 24h operational cadence as a renewable floor. Seconds. Default 24h."
  default     = 86400

  # Fail closed on the one invariant-breaking value: token_period = 0 makes the daemon
  # token NON-periodic, silently reinstating the token_max_ttl self-expiry that ADR-0018
  # removes (a scheduled daemon self-outage — the exact Availability vector ADR-0018 rejects).
  # The period is tunable across any positive duration; it may never be disabled.
  validation {
    condition     = var.token_period > 0
    error_message = "token_period must be > 0: a period of 0 disables the daemon's periodic token and reintroduces the ADR-0018-removed scheduled self-outage. Tune the duration, never zero it."
  }
}

# NOTE: there is deliberately NO `secret_id_ttl` variable. A standing SecretID (ttl=0) is an
# ADR-0018 invariant for the `maknaed` role, so it is HARD-CODED to 0 in main.tf rather than exposed
# as a variable — an advisory default would let a stale `terraform.tfvars` / `TF_VAR_secret_id_ttl`
# override silently reintroduce a time-expiring SecretID and break hands-free reboot.
# secret_id_num_uses=0 is likewise hard-coded. (Fail closed, not advisory.)

variable "root_mount_path" {
  type        = string
  description = "Vault mount path for the Maknae dev Root PKI."
  default     = "maknae-pki-root"
}

variable "int_mount_path" {
  type        = string
  description = "Vault mount path for the Maknae Intermediate PKI."
  default     = "maknae-pki-int"
}

variable "approle_path" {
  type        = string
  description = "Dedicated AppRole auth mount path. NOT the shared default 'approle', which commonly already exists and would hard-fail apply with 'path is already in use'."
  default     = "maknae-approle"
}

variable "user_prefix" {
  description = "KV v2 path prefix, relative to kv_mount_path, under which each Vault user owns <user_prefix>/<username>/*. Must equal user_prefix in /etc/maknae/egress-bounds.yaml."
  type        = string
  default     = "maknae/users"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.user_prefix)) && !contains(split("/", var.user_prefix), ".") && !contains(split("/", var.user_prefix), "..") && !contains(split("/", var.user_prefix), "data") && length(var.user_prefix) <= 256
    error_message = "user_prefix must be 1-256 bytes of '/'-separated [A-Za-z0-9._-] segments, with no empty, '.', '..' or 'data' segment and no leading or trailing '/'."
  }
}

variable "userpass_mount" {
  description = "Userpass auth mount path for local users. Must equal vault.user_auth.mount in maknae.yaml."
  type        = string
  default     = "maknae-userpass"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.userpass_mount)) && !contains(split("/", var.userpass_mount), ".") && !contains(split("/", var.userpass_mount), "..") && split("/", var.userpass_mount)[0] != "auth" && length(var.userpass_mount) <= 256
    error_message = "userpass_mount must be 1-256 bytes of '/'-separated [A-Za-z0-9._-] segments, with no empty, '.' or '..' segment, no leading or trailing '/', and no leading 'auth' segment (write the bare mount name)."
  }
}

variable "maknae_users" {
  description = "Local users to create in the userpass mount, keyed by local username. Increment password_version to replace that user's password with a new random one."
  type = map(object({
    password_version = number
  }))
  default = {}

  validation {
    condition     = alltrue([for name in keys(var.maknae_users) : can(regex("^[a-z0-9_]([a-z0-9._-]{0,30}[a-z0-9_])?$", name)) && name != "data" && !startswith(name, "agent-")])
    error_message = "Each maknae_users key must be 1-32 bytes of [a-z0-9._-], starting and ending with [a-z0-9_], not 'data', and must not start with 'agent-' (the entity maknae-agent-<id> belongs to an agent, and the maknae-enroll-agent policy may write any entity named maknae-agent-*): Vault userpass lower-cases usernames, and maknaed derives the key path from the local username and refuses a 'data' segment in it."
  }
}

variable "kv_mount_path" {
  description = "Mount path of the KV v2 engine holding each user's provider API keys. Must equal kv_mount in /etc/maknae/egress-bounds.yaml."
  type        = string
  default     = "maknae-kv"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.kv_mount_path)) && !contains(split("/", var.kv_mount_path), ".") && !contains(split("/", var.kv_mount_path), "..") && !contains(split("/", var.kv_mount_path), "data") && length(var.kv_mount_path) <= 256
    error_message = "kv_mount_path must be 1-256 bytes of '/'-separated [A-Za-z0-9._-] segments, with no empty, '.', '..' or 'data' segment and no leading or trailing '/'."
  }
}

variable "maknae_agents" {
  description = "Agent Daemons to provision, keyed by agent id. Each gets its own policy, reading only <kv_mount_path>/data/<agent_prefix>/<id>/*, and its own AppRole role agent-<id>."
  type        = map(object({}))
  default     = {}

  validation {
    condition     = alltrue([for id in keys(var.maknae_agents) : can(regex("^[a-z0-9_]([a-z0-9._-]{0,30}[a-z0-9_])?$", id)) && id != "data"])
    error_message = "Each maknae_agents key must be 1-32 bytes of [a-z0-9._-], starting and ending with [a-z0-9_], and not 'data': the id lands in Vault paths and must never carry a glob ('*'), a '/' or a space (ADR-0006 decision 9)."
  }
}

variable "agent_prefix" {
  description = "KV v2 path prefix, relative to kv_mount_path, under which each agent's credentials live at <agent_prefix>/<id>/*. Must not equal, contain or sit inside user_prefix."
  type        = string
  default     = "maknae/agents"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.agent_prefix)) && !contains(split("/", var.agent_prefix), ".") && !contains(split("/", var.agent_prefix), "..") && !contains(split("/", var.agent_prefix), "data") && length(var.agent_prefix) <= 256
    error_message = "agent_prefix must be 1-256 bytes of '/'-separated [A-Za-z0-9._-] segments, with no empty, '.', '..' or 'data' segment and no leading or trailing '/'."
  }

  validation {
    condition     = !(var.agent_prefix == var.user_prefix || startswith("${var.agent_prefix}/", "${var.user_prefix}/") || startswith("${var.user_prefix}/", "${var.agent_prefix}/"))
    error_message = "agent_prefix and user_prefix must not be equal or nested: an agent's credential must never sit inside a subtree a human can write, and the agent admin policy must never reach a human's keys."
  }
}

variable "agent_approle_path" {
  description = "AppRole auth mount for Agent Daemons. Must differ from approle_path (maknaed's)."
  type        = string
  default     = "maknae-agent-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.agent_approle_path))
    error_message = "agent_approle_path must be a non-empty bare mount name of [A-Za-z0-9._-]."
  }
}

variable "agent_token_ttl" {
  description = "Agent and runner token TTL, in seconds. Default 1h."
  type        = number
  default     = 3600

  validation {
    condition     = var.agent_token_ttl > 0 && var.agent_token_ttl <= var.agent_token_max_ttl
    error_message = "agent_token_ttl must be > 0 and <= agent_token_max_ttl."
  }
}

variable "agent_token_max_ttl" {
  description = "Hard ceiling on an agent or runner token's life, in seconds. Never 0: an agent token is bounded, unlike maknaed's periodic token (ADR-0006 decision 9). Default 24h."
  type        = number
  default     = 86400

  validation {
    condition     = var.agent_token_max_ttl > 0
    error_message = "agent_token_max_ttl must be > 0: an agent token is never unbounded (ADR-0006 decision 9)."
  }
}

variable "github_apps" {
  description = "GitHub Apps maknae-egress may sign with, keyed by App name. Each transit_key names a Transit key that is imported by CLI (never through Terraform: a key resource would put the private key in state). Empty disables minting: no Transit mount or minting policy is created; the egress AppRole and PKI role exist either way."
  type = map(object({
    transit_key = string
  }))
  default = {}

  validation {
    condition     = alltrue([for name, app in var.github_apps : can(regex("^[a-z0-9-]{1,64}$", name)) && can(regex("^[A-Za-z0-9_-]{1,64}$", app.transit_key))])
    error_message = "Each github_apps key must be 1-64 bytes of [a-z0-9-] and each transit_key 1-64 bytes of [A-Za-z0-9_-], the grammar minting.yaml accepts for an App name and a key."
  }
}

variable "transit_mount_path" {
  description = "Mount path of the Transit engine holding the GitHub App signing keys."
  type        = string
  default     = "maknae-transit"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.transit_mount_path))
    error_message = "transit_mount_path must be 1-64 bytes of [A-Za-z0-9_-], the grammar minting.yaml accepts for transit_mount."
  }
}

variable "egress_approle_path" {
  description = "AppRole auth mount for maknae-egress. Must differ from approle_path (maknaed's), agent_approle_path, runner_approle_path and proxy_approle_path."
  type        = string
  default     = "maknae-egress-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.egress_approle_path))
    error_message = "egress_approle_path must be 1-64 bytes of [A-Za-z0-9_-], the grammar minting.yaml accepts for vault.approle_mount."
  }
  validation {
    condition     = var.egress_approle_path != var.approle_path && var.egress_approle_path != var.agent_approle_path
    error_message = "egress_approle_path must differ from approle_path and agent_approle_path (runner_approle_path's own check covers the runner mount): egress, maknaed and agent logins must not share a lease prefix."
  }
}

variable "runner_approle_path" {
  description = "AppRole auth mount for the tool runners. Must differ from approle_path (maknaed's), agent_approle_path, egress_approle_path and proxy_approle_path, and equal vault.runner_approle_path in maknae.yaml."
  type        = string
  default     = "maknae-runner-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.runner_approle_path))
    error_message = "runner_approle_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
  validation {
    condition     = var.runner_approle_path != var.approle_path && var.runner_approle_path != var.agent_approle_path && var.runner_approle_path != var.egress_approle_path
    error_message = "runner_approle_path must differ from approle_path, agent_approle_path and egress_approle_path: runner, maknaed, agent and egress logins must not share a lease prefix."
  }
}

variable "egress_bind_cidrs" {
  description = "Addresses maknae-egress may log in from: binds both its SecretID and its token. Required and never empty: the egress login is never unbound."
  type        = list(string)

  validation {
    condition     = length(var.egress_bind_cidrs) > 0 && alltrue([for c in var.egress_bind_cidrs : can(cidrhost(c, 0))])
    error_message = "egress_bind_cidrs must name at least one CIDR, each such as 10.0.0.5/32."
  }
}

variable "runner_bind_cidrs" {
  description = "Addresses the tool runners may log in from: binds both their SecretIDs and their tokens. Required and never empty: a runner login is never unbound."
  type        = list(string)

  validation {
    condition     = length(var.runner_bind_cidrs) > 0 && alltrue([for c in var.runner_bind_cidrs : can(cidrhost(c, 0))])
    error_message = "runner_bind_cidrs must name at least one CIDR, each such as 10.0.0.5/32."
  }
}

variable "egress_token_ttl" {
  description = "maknae-egress token TTL, in seconds. Default 15m."
  type        = number
  default     = 900

  validation {
    condition     = var.egress_token_ttl > 0 && var.egress_token_ttl <= var.egress_token_max_ttl
    error_message = "egress_token_ttl must be > 0 and <= egress_token_max_ttl."
  }
}

variable "egress_token_max_ttl" {
  description = "Hard ceiling on a maknae-egress token's life, in seconds. Never 0. Default 1h."
  type        = number
  default     = 3600

  validation {
    condition     = var.egress_token_max_ttl > 0
    error_message = "egress_token_max_ttl must be > 0: an egress token is never unbounded."
  }
}

variable "proxy_approle_path" {
  description = "AppRole auth mount for maknae-proxy. Must differ from approle_path (maknaed's), agent_approle_path, runner_approle_path and egress_approle_path."
  type        = string
  default     = "maknae-proxy-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.proxy_approle_path))
    error_message = "proxy_approle_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
  validation {
    condition     = !contains([var.approle_path, var.agent_approle_path, var.runner_approle_path, var.egress_approle_path], var.proxy_approle_path)
    error_message = "proxy_approle_path must differ from approle_path, agent_approle_path, runner_approle_path and egress_approle_path: no two login classes share a lease prefix."
  }
}

variable "proxy_bind_cidrs" {
  description = "Addresses maknae-proxy may log in from: binds both its SecretID and its token. Required and never empty: the proxy login is never unbound."
  type        = list(string)

  validation {
    condition     = length(var.proxy_bind_cidrs) > 0 && alltrue([for c in var.proxy_bind_cidrs : can(cidrhost(c, 0))])
    error_message = "proxy_bind_cidrs must name at least one CIDR, each such as 10.0.0.5/32."
  }
}

variable "proxy_token_ttl" {
  description = "maknae-proxy token TTL, in seconds. Default 15m."
  type        = number
  default     = 900

  validation {
    condition     = var.proxy_token_ttl > 0 && var.proxy_token_ttl <= var.proxy_token_max_ttl
    error_message = "proxy_token_ttl must be > 0 and <= proxy_token_max_ttl."
  }
}

variable "proxy_token_max_ttl" {
  description = "Hard ceiling on a maknae-proxy token's life, in seconds. Never 0. Default 1h."
  type        = number
  default     = 3600

  validation {
    condition     = var.proxy_token_max_ttl > 0
    error_message = "proxy_token_max_ttl must be > 0: a proxy token is never unbounded."
  }
}
