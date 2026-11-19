
package main

# =============================================================================
# Organization C: ORG-C-001 — Approved EC2 Instance Families
# =============================================================================
# Restricts EC2 instances (aws_instance) to an organization-approved list of
# modern instance families (e.g., t3, m5, c5).
# Unapproved or malformed instance types are blocked.
# =============================================================================

# Centralized Organization C allowlist configuration.
# Reads approved families from the organization registry.
# Falls back to defaults only when no valid configuration is supplied.
default_approved_families := {"t3", "m5", "c5"}

org_c_approved_families := families if {
    data_families := data.organizations["organization-c"].approved_instance_families
    is_set(data_families)
    families := data_families
} else := families if {
    data_families := data.organizations["organization-c"].approved_instance_families
    is_array(data_families)
    families := {f | some f in data_families}
} else := default_approved_families

# Lifecycle helper: Evaluates creates and updates, excludes pure deletions and no-ops.
org_c_is_created_or_updated(resource) if {
    action := resource.change.actions[_]
    action != "delete"
    action != "no-op"
    resource.change.after != null
}

# Helper: Extracts the instance family only from a valid two-part format.
# Examples: t3.micro -> t3; m5.large -> m5.
# Rejects malformed values such as t3. and t3.micro.extra.
org_c_get_instance_family(instance_type) := family if {
    is_string(instance_type)
    trimmed_type := trim_space(instance_type)
    trimmed_type == instance_type
    parts := split(instance_type, ".")
    count(parts) == 2
    parts[0] != ""
    parts[1] != ""
    family := parts[0]
}

# Helper: Checks if instance type belongs to an approved family.
org_c_is_approved_instance_type(instance_type) if {
    family := org_c_get_instance_family(instance_type)
    family in org_c_approved_families
}

# Helper: Formats instance type for violation display.
org_c_display_instance_type(instance_type) := sprintf("'%v'", [instance_type]) if {
    instance_type != null
    is_string(instance_type)
    instance_type != ""
} else := "missing, null, or empty"

# --- ORG-C-001 Deny Rule: Unapproved or missing instance types ---
deny contains violation if {
    some resource in input.resource_changes
    resource.type == "aws_instance"
    org_c_is_created_or_updated(resource)

    instance_type := object.get(resource.change.after, "instance_type", null)
    not org_c_is_approved_instance_type(instance_type)

    display_type := org_c_display_instance_type(instance_type)

    violation := {
        "policy_id": "ORG-C-001",
        "policy": "Approved EC2 Instance Families",
        "organization_id": "organization-c",
        "severity": "HIGH",
        "resource": resource.address,
        "msg": sprintf("ORG-C-001: EC2 instance '%v' specifies unapproved instance type (%v). Approved instance families: %v.", [
            resource.address,
            display_type,
            concat(", ", sort([f | some f in org_c_approved_families])),
        ]),
        "remediation": sprintf("Configure instance_type using an approved instance family for this organization: %v.", [
            concat(", ", sort([f | some f in org_c_approved_families])),
        ]),
    }
}
