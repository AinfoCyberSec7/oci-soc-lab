# =====================================================================
#  Research archive (harvest step H-3)
#  A private bucket that core-arm can ADD encrypted daily bundles to,
#  but can never read, overwrite or delete. Always Free: 20 GB total.
#  Bundles are encrypted on core-arm with your age PUBLIC key before upload;
#  only the passphrase-protected private key on your Mac can open them.
# =====================================================================

variable "archive_bucket_name" {
  description = "Bucket for the encrypted daily research bundles"
  type        = string
  default     = "soc-research-archive"
}

variable "archive_retention_days" {
  description = "Objects can't be deleted or changed for this many days after upload (locked from archive_lock_at)."
  type        = number
  default     = 730
}

variable "archive_lock_at" {
  description = "When the retention rule becomes permanent (RFC 3339, at least 14 days after apply)"
  type        = string
  default     = "2026-12-22T00:00:00Z"
}

data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.tenancy_ocid
}

resource "oci_objectstorage_bucket" "archive" {
  compartment_id        = local.cid
  namespace             = data.oci_objectstorage_namespace.ns.namespace
  name                  = var.archive_bucket_name
  access_type           = "NoPublicAccess" # never public
  storage_tier          = "Standard"
  auto_tiering          = "Disabled"
  versioning            = "Disabled" # OCI does not allow versioning together with retention rules
  object_events_enabled = false

  retention_rules {
    display_name = "research-archive-hold"
    duration {
      time_amount = var.archive_retention_days
      time_unit   = "DAYS"
    }
    # Step H-6: locked. Until this date the rule can still be removed (Oracle's 14-day safety window);
    # from then on it is permanent and can only ever be extended. Must be >= 14 days after `apply`.
    time_rule_locked = var.archive_lock_at
  }

  lifecycle {
    prevent_destroy = true # `terraform destroy` must never wipe the research data
  }
}

# Only the core-arm instance (never the honeypot) gets this identity.
resource "oci_identity_dynamic_group" "archive_writer" {
  compartment_id = var.tenancy_ocid
  name           = "soc-archive-writer"
  description    = "core-arm only: may add objects to the research archive"
  matching_rule  = "ALL {instance.id = '${oci_core_instance.core.id}'}"
}

# Write-only: create new objects and see their names/sizes. No read, overwrite or delete.
resource "oci_identity_policy" "archive_writer" {
  compartment_id = local.cid
  name           = "soc-archive-write-only"
  description    = "core-arm may add bundles to the research archive, nothing else"
  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.archive_writer.name} to manage objects in compartment id ${local.cid} where all {target.bucket.name = '${oci_objectstorage_bucket.archive.name}', any {request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_INSPECT'}}",
  ]
}

output "archive_bucket" {
  description = "Research archive bucket (private, write-only for core-arm)"
  value       = oci_objectstorage_bucket.archive.name
}
