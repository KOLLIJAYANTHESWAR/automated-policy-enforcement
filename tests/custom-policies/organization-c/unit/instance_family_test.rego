package main

# =============================================================================
# Organization C: ORG-C-001 — Approved EC2 Instance Families Unit Tests
# =============================================================================

# --- 1. Comprehensive 7-Field Metadata Assertion ---
test_org_c_001_metadata_comprehensive_all_seven_fields if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.disallowed",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "m4.large"},
		},
	}]}

	# Isolate to default fallback allowlist {"t3", "m5", "c5"}
	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1

	v := violations[0]
	v.policy_id == "ORG-C-001"
	v.policy == "Approved EC2 Instance Families"
	v.organization_id == "organization-c"
	v.severity == "HIGH"
	v.resource == "aws_instance.disallowed"
	v.msg == "ORG-C-001: EC2 instance 'aws_instance.disallowed' specifies unapproved instance type ('m4.large'). Approved instance families: c5, m5, t3."
	v.remediation == "Configure instance_type using an approved instance family for this organization: c5, m5, t3."
}

# --- 2. Default Allowlist Fallback Suite ---
# Explicitly isolates fallback evaluation from external registry data by overriding
# data.organizations to an empty object, guaranteeing fallback even when CLI passes --data.

test_org_c_001_fallback_t3_permitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.t3_inst",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}

test_org_c_001_fallback_m5_permitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.m5_inst",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "m5.large"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}

test_org_c_001_fallback_c5_permitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.c5_inst",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "c5.xlarge"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}

test_org_c_001_fallback_unapproved_family_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.unapproved_m4",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "m4.large"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.unapproved_m4"
	contains(violations[0].msg, "Approved instance families: c5, m5, t3")
}

# --- 3. Dynamic Registry Allowlist Overrides via Rego 'with' ---

# Dynamic array override allows an approved custom family
test_org_c_001_registry_override_allows_custom_family if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.custom_family",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "c6i.large"},
		},
	}]}

	violations := [v |
		some v in deny
		with input as mock_input
		with data.organizations["organization-c"].approved_instance_families as ["c6i", "m6i"]
		; v.policy_id == "ORG-C-001"
	]
	count(violations) == 0
}

# Dynamic array override rejects a default family that is absent from the override
test_org_c_001_registry_override_rejects_omitted_default_family if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.omitted_default",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro"},
		},
	}]}

	violations := [v |
		some v in deny
		with input as mock_input
		with data.organizations["organization-c"].approved_instance_families as ["c6i", "m6i"]
		; v.policy_id == "ORG-C-001"
	]
	count(violations) == 1
	violations[0].resource == "aws_instance.omitted_default"
	contains(violations[0].msg, "Approved instance families: c6i, m6i")
	contains(violations[0].remediation, "c6i, m6i")
}

# Dynamic set representation override allows family
test_org_c_001_registry_override_set_allows_family if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.set_family",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "r5.large"},
		},
	}]}

	violations := [v |
		some v in deny
		with input as mock_input
		with data.organizations["organization-c"].approved_instance_families as {"r5"}
		; v.policy_id == "ORG-C-001"
	]
	count(violations) == 0
}

# Dynamic set representation override rejects default family missing from set
test_org_c_001_registry_override_set_rejects_omitted_default if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.set_rejected",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro"},
		},
	}]}

	violations := [v |
		some v in deny
		with input as mock_input
		with data.organizations["organization-c"].approved_instance_families as {"r5"}
		; v.policy_id == "ORG-C-001"
	]
	count(violations) == 1
	violations[0].resource == "aws_instance.set_rejected"
	contains(violations[0].msg, "Approved instance families: r5")
}

# --- 4. Type Validation & Edge Cases ---

# Missing instance_type attribute is blocked
test_org_c_001_missing_instance_type_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.missing_type",
		"change": {
			"actions": ["create"],
			"after": {"ami": "ami-12345678"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.missing_type"
	contains(violations[0].msg, "missing, null, or empty")
}

# Null instance_type is blocked
test_org_c_001_null_instance_type_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.null_type",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": null},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.null_type"
	contains(violations[0].msg, "missing, null, or empty")
}

# Empty string instance_type is blocked
test_org_c_001_empty_instance_type_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.empty_type",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": ""},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.empty_type"
	contains(violations[0].msg, "missing, null, or empty")
}

# Malformed instance_type with trailing dot is blocked
test_org_c_001_malformed_type_trailing_dot if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.trailing_dot",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3."},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.trailing_dot"
	contains(violations[0].msg, "('t3.')")
}

# Malformed instance_type with leading dot is blocked
test_org_c_001_malformed_type_leading_dot if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.leading_dot",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": ".micro"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.leading_dot"
	contains(violations[0].msg, "('.micro')")
}

# Malformed instance_type with three segments is blocked
test_org_c_001_malformed_type_three_parts if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.three_parts",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro.extra"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.three_parts"
	contains(violations[0].msg, "('t3.micro.extra')")
}

# Malformed instance_type with whitespace is blocked
test_org_c_001_malformed_type_whitespace if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.spaced_type",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": " t3.micro "},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.spaced_type"
	contains(violations[0].msg, "(' t3.micro ')")
}

# --- 5. Lifecycle & Resource Type Scenarios ---

# Pure no-op change with unapproved instance type is excluded from enforcement
test_org_c_001_instance_noop_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.existing",
		"change": {
			"actions": ["no-op"],
			"before": {"instance_type": "m4.large"},
			"after": {"instance_type": "m4.large"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}

# Pure delete change with unapproved instance type is excluded from enforcement
test_org_c_001_instance_delete_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.deleting",
		"change": {
			"actions": ["delete"],
			"before": {"instance_type": "m4.large"},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}

# Non-EC2 instance resource types are not evaluated by ORG-C-001
test_org_c_001_non_instance_resource_ignored if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_ebs_volume",
			"address": "aws_ebs_volume.storage",
			"change": {
				"actions": ["create"],
				"after": {"size": 20},
			},
		},
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.bucket",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "my-bucket"},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input with data.organizations as {}; v.policy_id == "ORG-C-001"]
	count(violations) == 0
}
