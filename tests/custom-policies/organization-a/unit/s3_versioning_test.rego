package main

# =============================================================================
# Organization A: ORG-A-001 — S3 Bucket Versioning Unit Tests
# =============================================================================

# --- 1. Comprehensive 7-Field Metadata Assertion ---
test_org_a_001_metadata_comprehensive_all_seven_fields if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.prod_storage",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "prod-storage-bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1

	v := violations[0]
	v.policy_id == "ORG-A-001"
	v.policy == "S3 Bucket Versioning"
	v.organization_id == "organization-a"
	v.severity == "HIGH"
	v.resource == "aws_s3_bucket.prod_storage"
	v.msg == "ORG-A-001: S3 bucket 'aws_s3_bucket.prod_storage' does not have versioning enabled."
	v.remediation == "Enable versioning by adding an aws_s3_bucket_versioning resource with status 'Enabled' or defining an inline versioning block with enabled = true."
}

# --- 2. Functional & Association Scenarios ---

# Standalone versioning resource matched by exact bucket name attribute
test_org_a_001_standalone_versioning_enabled_by_bucket_name if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.data_bucket",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "shared-data-bucket"},
			},
		},
		{
			"type": "aws_s3_bucket_versioning",
			"address": "aws_s3_bucket_versioning.data_versioning",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "shared-data-bucket",
					"versioning_configuration": [{"status": "Enabled"}],
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Standalone versioning resource matched by address short name suffix (e.g. .app -> .app)
test_org_a_001_standalone_versioning_enabled_by_address_suffix if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.app",
			"change": {
				"actions": ["create"],
				"after": {},
			},
		},
		{
			"type": "aws_s3_bucket_versioning",
			"address": "aws_s3_bucket_versioning.app",
			"change": {
				"actions": ["create"],
				"after": {"versioning_configuration": [{"status": "Enabled"}]},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Standalone versioning resource matched via root module configuration references
test_org_a_001_standalone_versioning_enabled_by_config_reference if {
	mock_input := {
		"resource_changes": [
			{
				"type": "aws_s3_bucket",
				"address": "aws_s3_bucket.b1",
				"change": {
					"actions": ["create"],
					"after": {},
				},
			},
			{
				"type": "aws_s3_bucket_versioning",
				"address": "aws_s3_bucket_versioning.v1",
				"change": {
					"actions": ["create"],
					"after": {"versioning_configuration": {"status": "Enabled"}},
				},
			},
		],
		"configuration": {"root_module": {"resources": [{
			"address": "aws_s3_bucket_versioning.v1",
			"type": "aws_s3_bucket_versioning",
			"expressions": {"bucket": {"references": ["aws_s3_bucket.b1"]}},
		}]}},
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Inline versioning configuration as an array
test_org_a_001_inline_versioning_array_enabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.inline_array",
		"change": {
			"actions": ["create"],
			"after": {"versioning": [{"enabled": true}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Inline versioning configuration as an object
test_org_a_001_inline_versioning_object_enabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.inline_object",
		"change": {
			"actions": ["create"],
			"after": {"versioning": {"enabled": true}},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Suspended versioning status triggers both Deny 1 (versioning resource) and Deny 2 (bucket unversioned)
test_org_a_001_standalone_versioning_suspended if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.target",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "target-bucket"},
			},
		},
		{
			"type": "aws_s3_bucket_versioning",
			"address": "aws_s3_bucket_versioning.target",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "target-bucket",
					"versioning_configuration": [{"status": "Suspended"}],
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 2

	resources := {v.resource | some v in violations}
	resources == {"aws_s3_bucket.target", "aws_s3_bucket_versioning.target"}
}

# Missing versioning entirely triggers Deny 2 on the bucket
test_org_a_001_missing_versioning_entirely if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.unversioned",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "unversioned-bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.unversioned"
}

# Standalone versioning resource with null status triggers Deny 1
test_org_a_001_standalone_versioning_null_status if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_versioning",
		"address": "aws_s3_bucket_versioning.null_status",
		"change": {
			"actions": ["create"],
			"after": {"versioning_configuration": [{"status": null}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket_versioning.null_status"
	violations[0].msg == "ORG-A-001: S3 bucket versioning resource 'aws_s3_bucket_versioning.null_status' does not have status 'Enabled'."
}

# Standalone versioning resource with missing status attribute
test_org_a_001_standalone_versioning_missing_status if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_versioning",
		"address": "aws_s3_bucket_versioning.missing_status",
		"change": {
			"actions": ["create"],
			"after": {"versioning_configuration": [{}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket_versioning.missing_status"
}

# Inline versioning explicitly disabled
test_org_a_001_inline_versioning_disabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.disabled_inline",
		"change": {
			"actions": ["create"],
			"after": {"versioning": [{"enabled": false}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.disabled_inline"
}

# Mismatched bucket association: versioning exists for another bucket, target bucket fails
test_org_a_001_mismatched_bucket_association if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.target",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "target-bucket"},
			},
		},
		{
			"type": "aws_s3_bucket_versioning",
			"address": "aws_s3_bucket_versioning.unrelated",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "unrelated-bucket",
					"versioning_configuration": [{"status": "Enabled"}],
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.target"
}

# --- 3. Lifecycle & Resource Type Scenarios ---

# Pure no-op bucket change is excluded from enforcement
test_org_a_001_bucket_noop_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.existing",
		"change": {
			"actions": ["no-op"],
			"before": {"bucket": "existing-bucket"},
			"after": {"bucket": "existing-bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Pure delete bucket change is excluded from enforcement
test_org_a_001_bucket_delete_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.deleting",
		"change": {
			"actions": ["delete"],
			"before": {"bucket": "deleting-bucket"},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Pure no-op versioning change is excluded from enforcement
test_org_a_001_versioning_noop_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_versioning",
		"address": "aws_s3_bucket_versioning.existing",
		"change": {
			"actions": ["no-op"],
			"after": {"versioning_configuration": [{"status": "Suspended"}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Pure delete versioning change is excluded from enforcement
test_org_a_001_versioning_delete_lifecycle if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_versioning",
		"address": "aws_s3_bucket_versioning.deleting",
		"change": {
			"actions": ["delete"],
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}

# Non-S3 resource types are not evaluated by ORG-A-001
test_org_a_001_non_s3_resource_ignored if {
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
			"type": "aws_instance",
			"address": "aws_instance.server",
			"change": {
				"actions": ["create"],
				"after": {"instance_type": "t3.micro"},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "ORG-A-001"]
	count(violations) == 0
}
