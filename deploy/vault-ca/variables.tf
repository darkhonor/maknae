variable "deployment_id" {
  type        = string
  description = "The deployment name (core.deployment_id in maknae.yaml), the SPIFFE trust domain of every certificate name. No default. At most 255 bytes of [a-z0-9._-] with at least one [a-z0-9]; the charset keeps a Vault glob out of allowed_uri_sans."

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

variable "maknaed_bind_cidrs" {
  type        = list(string)
  description = "Addresses maknaed may log in from, as Vault sees them: binds both its SecretID and its token. Required, never empty, and no entry may have a zero-length prefix."

  validation {
    condition     = length(var.maknaed_bind_cidrs) > 0 && alltrue([for c in var.maknaed_bind_cidrs : can(cidrhost(c, 0))])
    error_message = "maknaed_bind_cidrs must name at least one CIDR, each such as 10.0.0.5/32."
  }
  validation {
    condition     = alltrue([for c in var.maknaed_bind_cidrs : try(tonumber(split("/", c)[1]) > 0, false)])
    error_message = "maknaed_bind_cidrs may not contain a /0: it would bind the login to every address."
  }
}

variable "vault_url" {
  type        = string
  description = "The URL maknaed reaches this Vault at. It goes into the tls output; the provider itself reads VAULT_ADDR. With no port it is 443, which maknae enroll refuses on a host with Maknae's SELinux policy, since 443 cannot be labeled for Vault there."

  validation {
    condition     = can(regex("^https://[^/?#:@\\s][^/?#@\\s]*/?$", var.vault_url))
    error_message = "vault_url must be https://<host>, with a port if it needs one, and no user name, password, path or query."
  }
}

variable "root_mount_path" {
  type        = string
  description = "Vault mount path of the site root PKI."
  default     = "maknae-pki-root"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.root_mount_path))
    error_message = "root_mount_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
}

variable "internal_mount_path" {
  type        = string
  description = "Vault mount path of the internal issuing CA, which signs for maknaed and its components."
  default     = "maknae-pki-int"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.internal_mount_path))
    error_message = "internal_mount_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
  validation {
    condition     = var.internal_mount_path != var.root_mount_path
    error_message = "internal_mount_path must differ from root_mount_path."
  }
}

variable "client_mount_path" {
  type        = string
  description = "Vault mount path of the external side's issuing CA, which signs for clients."
  default     = "maknae-pki-client"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.client_mount_path))
    error_message = "client_mount_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
  validation {
    condition     = !contains([var.root_mount_path, var.internal_mount_path], var.client_mount_path)
    error_message = "client_mount_path must differ from root_mount_path and internal_mount_path: the two sides never share an issuing CA."
  }
}

variable "approle_path" {
  type        = string
  description = "AppRole auth mount maknaed logs in through."
  default     = "maknae-approle"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.approle_path))
    error_message = "approle_path must be 1-64 bytes of [A-Za-z0-9_-], a bare mount name."
  }
}

variable "root_ttl_seconds" {
  type        = number
  description = "Site root certificate lifetime and root mount max lease, in seconds. A certificate's lifetime is set when it is made: a later change does not alter it. Default ~10y."
  default     = 315360000
}

variable "int_ttl_seconds" {
  type        = number
  description = "Lifetime of each issuing CA certificate and of its mount's max lease, in seconds. A certificate's lifetime is set when it is made: a later change applies at its next renewal. Default ~5y."
  default     = 157680000
}
