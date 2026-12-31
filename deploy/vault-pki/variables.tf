variable "user_prefix" {
  description = "KV v2 path prefix, relative to kv_mount_path, under which each Vault user owns <user_prefix>/<username>/*. Must equal vault.user_prefix in /etc/maknae/egress-bounds.yaml."
  type        = string
  default     = "maknae/users"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.user_prefix)) && !contains(split("/", var.user_prefix), ".") && !contains(split("/", var.user_prefix), "..") && !contains(split("/", var.user_prefix), "data") && length(var.user_prefix) <= 256
    error_message = "user_prefix must be 1-256 bytes of '/'-separated [A-Za-z0-9._-] segments, with no empty, '.', '..' or 'data' segment and no leading or trailing '/'."
  }
}

variable "userpass_mount" {
  description = "Userpass auth mount path for local users. Must equal vault.auth.mount in maknae.yaml."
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
  description = "Mount path of the KV v2 engine holding each user's provider API keys. Must equal vault.kv_mount in /etc/maknae/egress-bounds.yaml."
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
  description = "AppRole auth mount for Agent Daemons. Must differ from egress_approle_path."
  type        = string
  default     = "maknae-agent-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.agent_approle_path))
    error_message = "agent_approle_path must be a non-empty bare mount name of [A-Za-z0-9._-]."
  }
}

variable "agent_token_ttl" {
  description = "Agent token TTL, in seconds. Default 1h."
  type        = number
  default     = 3600

  validation {
    condition     = var.agent_token_ttl > 0 && var.agent_token_ttl <= var.agent_token_max_ttl
    error_message = "agent_token_ttl must be > 0 and <= agent_token_max_ttl."
  }
}

variable "agent_token_max_ttl" {
  description = "Hard ceiling on an agent token's life, in seconds. Never 0: an agent token is bounded (ADR-0006 decision 9). Default 24h."
  type        = number
  default     = 86400

  validation {
    condition     = var.agent_token_max_ttl > 0
    error_message = "agent_token_max_ttl must be > 0: an agent token is never unbounded (ADR-0006 decision 9)."
  }
}

variable "github_apps" {
  description = "GitHub Apps maknae-egress may sign with, keyed by App name. Each transit_key names a Transit key that is imported by CLI (never through Terraform: a key resource would put the private key in state). Empty disables minting: no Transit mount or minting policy is created; the egress AppRole and its policy exist either way."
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
  description = "AppRole auth mount for maknae-egress. Must differ from agent_approle_path."
  type        = string
  default     = "maknae-egress-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.egress_approle_path))
    error_message = "egress_approle_path must be 1-64 bytes of [A-Za-z0-9_-], the grammar minting.yaml accepts for vault.auth.mount."
  }
  validation {
    condition     = var.egress_approle_path != var.agent_approle_path
    error_message = "egress_approle_path must differ from agent_approle_path: egress and agent logins must not share a lease prefix."
  }
}

variable "egress_bind_cidrs" {
  description = "Addresses maknae-egress may log in from: binds both its SecretID and its token. Required, never empty, and no entry may have a zero-length prefix."
  type        = list(string)

  validation {
    condition     = length(var.egress_bind_cidrs) > 0 && alltrue([for c in var.egress_bind_cidrs : can(cidrhost(c, 0))])
    error_message = "egress_bind_cidrs must name at least one CIDR, each such as 10.0.0.5/32."
  }
  validation {
    condition     = alltrue([for c in var.egress_bind_cidrs : try(tonumber(split("/", c)[1]) > 0, false)])
    error_message = "egress_bind_cidrs may not contain a /0: it would bind the login to every address."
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
