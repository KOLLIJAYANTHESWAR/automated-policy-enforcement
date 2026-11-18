package main

# List of AWS resource types in the framework that require mandatory tags.
# Genuinely non-taggable resources (e.g., aws_s3_bucket_public_access_block)
# and auxiliary resources are excluded.
taggable_resource_types := {
	"aws_s3_bucket",
	"aws_instance",
	"aws_ebs_volume",
}

# Lifecycle helper: Evaluates creates and updates, excludes pure deletions and no-ops.
is_created_or_updated(resource) if {
	action := resource.change.actions[_]
	action != "delete"
	action != "no-op"
	resource.change.after != null
}

# Helper: Validates whether a specific required tag exists with a valid non-empty string value.
has_valid_tag(resource, tag_name) if {
	tags := object.get(resource.change.after, "tags", null)
	is_object(tags)
	val := object.get(tags, tag_name, null)
	val != null
	is_string(val)
	trim_space(val) != ""
}

# --- COMP-001 Mandatory Tags Deny Rules ---

deny contains violation if {
	some resource in input.resource_changes
	taggable_resource_types[resource.type]
	is_created_or_updated(resource)
	not has_valid_tag(resource, "Environment")

	violation := {
		"msg": "COMP-001: Mandatory tag 'Environment' is missing.",
		"policy_id": "COMP-001",
		"policy": "Mandatory Tags",
		"severity": "MEDIUM",
		"resource": resource.address,
		"remediation": "Add the required Environment tag.",
	}
}

deny contains violation if {
	some resource in input.resource_changes
	taggable_resource_types[resource.type]
	is_created_or_updated(resource)
	not has_valid_tag(resource, "Owner")

	violation := {
		"msg": "COMP-001: Mandatory tag 'Owner' is missing.",
		"policy_id": "COMP-001",
		"policy": "Mandatory Tags",
		"severity": "MEDIUM",
		"resource": resource.address,
		"remediation": "Add the required Owner tag.",
	}
}

deny contains violation if {
	some resource in input.resource_changes
	taggable_resource_types[resource.type]
	is_created_or_updated(resource)
	not has_valid_tag(resource, "Project")

	violation := {
		"msg": "COMP-001: Mandatory tag 'Project' is missing.",
		"policy_id": "COMP-001",
		"policy": "Mandatory Tags",
		"severity": "MEDIUM",
		"resource": resource.address,
		"remediation": "Add the required Project tag.",
	}
}
