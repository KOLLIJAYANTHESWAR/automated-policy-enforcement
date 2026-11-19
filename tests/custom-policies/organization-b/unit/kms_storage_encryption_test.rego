package main

# =============================================================================
# Organization B: ORG-B-001 — Customer-Managed KMS Storage Encryption Unit Tests
# =============================================================================

# --- 1. Comprehensive 7-Field Metadata Assertion ---
test_org_b_001_metadata_comprehensive_all_seven_fields if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.bad_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/aws/ebs",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1

	v := violations[0]
	v.policy_id == "ORG-B-001"
	v.policy == "Customer-Managed KMS Storage Encryption"
	v.organization_id == "organization-b"
	v.severity == "HIGH"
	v.resource == "aws_ebs_volume.bad_vol"
	v.msg == "ORG-B-001: Storage resource 'aws_ebs_volume.bad_vol' does not satisfy the required encryption and KMS key-reference checks."
	v.remediation == "Enable encryption (encrypted = true) and specify a customer-managed KMS key identifier in kms_key_id. AWS-managed default keys (such as alias/aws/ebs) are not permitted. Note: Static plan analysis verifies key reference presence and rejects default AWS aliases, but cannot independently verify cloud-side KMS key ownership."
}

# --- 2. Key Identification & Encryption Variations ---

# Customer-managed KMS key full ARN is permitted
test_org_b_001_cmk_arn_permitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.cmk_arn_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "arn:aws:kms:ap-south-1:123456789012:key/12345678-1234-1234-1234-123456789012",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0
}

# Customer-managed KMS key alias is permitted
test_org_b_001_custom_alias_permitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.custom_alias_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/my-company-ebs-cmk",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0
}

# Default AWS-managed EBS key alias is blocked
test_org_b_001_aws_managed_alias_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.default_aws_alias",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/aws/ebs",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.default_aws_alias"
}

# Short form AWS-managed alias (without alias/ prefix) is blocked
test_org_b_001_aws_managed_short_alias_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.short_aws_alias",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "aws/ebs",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.short_aws_alias"
}

# Any AWS-managed alias prefix (alias/aws/...) is blocked
test_org_b_001_aws_managed_wildcard_alias_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.s3_aws_alias",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/aws/s3",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.s3_aws_alias"
}

# AWS-managed key ARN containing ':alias/aws/' is blocked
test_org_b_001_aws_managed_arn_alias_blocked if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.arn_aws_alias",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "arn:aws:kms:ap-south-1:123456789012:alias/aws/ebs",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.arn_aws_alias"
}

# Missing kms_key_id attribute is blocked
test_org_b_001_missing_kms_key_id if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.missing_key",
		"change": {
			"actions": ["create"],
			"after": {"encrypted": true},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.missing_key"
}

# Null kms_key_id attribute is blocked
test_org_b_001_null_kms_key_id if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.null_key",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": null,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.null_key"
}

# Empty string kms_key_id attribute is blocked
test_org_b_001_empty_string_kms_key_id if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.empty_key",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.empty_key"
}

# Whitespace-only kms_key_id attribute is blocked
test_org_b_001_whitespace_kms_key_id if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.whitespace_key",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "   ",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.whitespace_key"
}

# Disabled encryption (encrypted = false) is blocked even if valid KMS key ID is specified
test_org_b_001_encryption_disabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.unencrypted",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": false,
				"kms_key_id": "arn:aws:kms:ap-south-1:123456789012:key/12345678-1234-1234-1234-123456789012",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.unencrypted"
}

# Null encryption attribute is blocked
test_org_b_001_encryption_null if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.null_enc",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": null,
				"kms_key_id": "alias/my-ebs-cmk",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.null_enc"
}

# Omitted encryption attribute is blocked
test_org_b_001_encryption_omitted if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.omitted_enc",
		"change": {
			"actions": ["create"],
			"after": {"kms_key_id": "alias/my-ebs-cmk"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.omitted_enc"
}

# --- 3. Static Ownership Limitation Confirmation ---

# Static plan analysis accepts custom-named key alias, but cannot independently verify
# cloud-side KMS key ownership. This test confirms static pass and validates remediation warning.
test_org_b_001_static_ownership_limitation_confirmation if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.custom_key_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/finance-app-cmk",
			},
		},
	}]}

	# Static validation succeeds because alias does not match AWS-managed prefixes
	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0

	# Verify that if violation triggers on an invalid volume, remediation contains ownership notice
	failing_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.failing",
		"change": {
			"actions": ["create"],
			"after": {
				"encrypted": true,
				"kms_key_id": "alias/aws/ebs",
			},
		},
	}]}

	failing_violations := [v | some v in deny with input as failing_input; v.policy_id == "ORG-B-001"]
	count(failing_violations) == 1
	contains(failing_violations[0].remediation, "Static plan analysis verifies key reference presence and rejects default AWS aliases, but cannot independently verify cloud-side KMS key ownership")
}

# --- 4. Lifecycle & Resource Type Scenarios ---

# Pure no-op change is excluded from enforcement
test_org_b_001_volume_noop_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.existing",
		"change": {
			"actions": ["no-op"],
			"before": {
				"encrypted": false,
				"kms_key_id": "alias/aws/ebs",
			},
			"after": {
				"encrypted": false,
				"kms_key_id": "alias/aws/ebs",
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0
}

# Pure delete change is excluded from enforcement
test_org_b_001_volume_delete_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.deleting",
		"change": {
			"actions": ["delete"],
			"before": {"encrypted": false},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0
}

# Non-EBS resource types are not evaluated by ORG-B-001
test_org_b_001_non_ebs_resource_ignored if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.storage",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "my-bucket"},
			},
		},
		{
			"type": "aws_instance",
			"address": "aws_instance.server",
			"change": {
				"actions": ["create"],
				"after": {"instance_type": "t3.micro"},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-B-001"]
	count(violations) == 0
}
