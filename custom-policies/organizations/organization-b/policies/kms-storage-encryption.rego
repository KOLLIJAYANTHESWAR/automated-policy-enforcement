
package main

# =============================================================================
# Organization B: ORG-B-001 — Customer-Managed KMS Storage Encryption
# =============================================================================
# Requires aws_ebs_volume resources to have encryption enabled and a KMS key
# identifier configured.
#
# Recognizable AWS-managed key aliases are blocked.
# IMPORTANT: Terraform Plan JSON alone cannot conclusively verify whether a
# referenced KMS key is customer-managed or AWS-managed.
# =============================================================================

# Lifecycle helper: Evaluates creates and updates, excludes pure deletions and no-ops.
org_b_is_created_or_updated(resource) if {
    action := resource.change.actions[_]
    action != "delete"
    action != "no-op"
    resource.change.after != null
}

# Helper: Checks if a key identifier represents a recognizable AWS-managed KMS key.
org_b_is_aws_managed_key(kms_key) if {
    kms_key == "alias/aws/ebs"
}

org_b_is_aws_managed_key(kms_key) if {
    kms_key == "aws/ebs"
}

org_b_is_aws_managed_key(kms_key) if {
    startswith(kms_key, "alias/aws/")
}

org_b_is_aws_managed_key(kms_key) if {
    contains(kms_key, ":alias/aws/")
}

# Helper: Performs static checks for encryption and recognizable AWS-managed
# key aliases. Terraform Plan JSON alone cannot conclusively verify KMS key ownership.
org_b_has_customer_kms_encryption(resource) if {
    encrypted := object.get(resource.change.after, "encrypted", null)
    encrypted == true

    kms_key := object.get(resource.change.after, "kms_key_id", null)
    kms_key != null
    is_string(kms_key)
    trimmed_key := trim_space(kms_key)
    trimmed_key != ""

    not org_b_is_aws_managed_key(trimmed_key)
}

# --- ORG-B-001 Deny Rule: Unencrypted or recognizably AWS-managed-key encrypted EBS volumes ---
deny contains violation if {
    some resource in input.resource_changes
    resource.type == "aws_ebs_volume"
    org_b_is_created_or_updated(resource)
    not org_b_has_customer_kms_encryption(resource)

    violation := {
        "policy_id": "ORG-B-001",
        "policy": "Customer-Managed KMS Storage Encryption",
        "organization_id": "organization-b",
        "severity": "HIGH",
        "resource": resource.address,
        "msg": sprintf("ORG-B-001: Storage resource '%v' does not satisfy the required encryption and KMS key-reference checks.", [resource.address]),
        "remediation": "Enable encryption (encrypted = true) and specify a customer-managed KMS key identifier in kms_key_id. AWS-managed default keys (such as alias/aws/ebs) are not permitted. Note: Static plan analysis verifies key reference presence and rejects default AWS aliases, but cannot independently verify cloud-side KMS key ownership.",
    }
}
