package main

# --- SEC-002: Public S3 Access Unit Tests ---

test_sec_002_all_protection_flags_enabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.secure",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": true,
				"block_public_policy": true,
				"ignore_public_acls": true,
				"restrict_public_buckets": true,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

test_sec_002_all_flags_disabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.public_bucket",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": false,
				"block_public_policy": false,
				"ignore_public_acls": false,
				"restrict_public_buckets": false,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 4
}

test_sec_002_single_flag_disabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.partial",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": false,
				"block_public_policy": true,
				"ignore_public_acls": true,
				"restrict_public_buckets": true,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
}

# Scenario 1: One bucket with its own compliant block
test_sec_002_one_bucket_with_compliant_block if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.single_bucket",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "my-single-bucket"},
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.single_bucket",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "my-single-bucket",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Scenario 2: One bucket without a block
test_sec_002_one_bucket_without_block if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.unprotected",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "unprotected-bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.unprotected"
}

# Scenario 3: Two buckets where only one has a block
test_sec_002_two_buckets_one_has_block if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.bucket_a",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "bucket-alpha"},
			},
		},
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.bucket_b",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "bucket-beta"},
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.bucket_a",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "bucket-alpha",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.bucket_b"
}

# Scenario 4: Two buckets with separate compliant blocks
test_sec_002_two_buckets_separate_compliant_blocks if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.bucket_1",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "prod-bucket-1"},
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.bucket_1",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "prod-bucket-1",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		},
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.bucket_2",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "prod-bucket-2"},
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.bucket_2",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "prod-bucket-2",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Scenario 5: An unchanged bucket and unchanged block in planned_values
test_sec_002_unchanged_bucket_and_block_in_planned_values if {
	mock_input := {
		"resource_changes": [],
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_s3_bucket.existing_bucket",
				"type": "aws_s3_bucket",
				"values": {"bucket": "existing-bucket-name"},
			},
			{
				"address": "aws_s3_bucket_public_access_block.existing_bucket",
				"type": "aws_s3_bucket_public_access_block",
				"values": {
					"bucket": "existing-bucket-name",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		]}},
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Unchanged bucket in planned_values WITHOUT a block must trigger violation
test_sec_002_unchanged_bucket_without_block_in_planned_values if {
	mock_input := {
		"resource_changes": [],
		"planned_values": {"root_module": {"resources": [{
			"address": "aws_s3_bucket.unprotected_existing",
			"type": "aws_s3_bucket",
			"values": {"bucket": "unprotected-existing-bucket"},
		}]}},
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.unprotected_existing"
}

# Scenario 6: A block associated with the wrong bucket
test_sec_002_block_associated_with_wrong_bucket if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.primary",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "primary-bucket"},
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.mismatched",
			"change": {
				"actions": ["create"],
				"after": {
					"bucket": "completely-different-bucket",
					"block_public_acls": true,
					"block_public_policy": true,
					"ignore_public_acls": true,
					"restrict_public_buckets": true,
				},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket.primary"
}

# Scenario 7: A bucket deletion must NOT trigger missing-block violation
test_sec_002_bucket_deletion_not_flagged if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.deleted_bucket",
		"change": {
			"actions": ["delete"],
			"before": {"bucket": "old-bucket"},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Scenario 8: Module resources - bucket and PAB in child module
test_sec_002_module_resources_compliant if {
	mock_input := {
		"resource_changes": [
			{
				"address": "module.storage.aws_s3_bucket.data",
				"type": "aws_s3_bucket",
				"change": {
					"actions": ["create"],
					"after": {"bucket": "module-data-bucket"},
				},
			},
			{
				"address": "module.storage.aws_s3_bucket_public_access_block.data",
				"type": "aws_s3_bucket_public_access_block",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "module-data-bucket",
						"block_public_acls": true,
						"block_public_policy": true,
						"ignore_public_acls": true,
						"restrict_public_buckets": true,
					},
				},
			},
		],
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Scenario 9: Module resources - bucket in child module missing PAB
test_sec_002_module_resources_missing_block if {
	mock_input := {
		"resource_changes": [{
			"address": "module.storage.aws_s3_bucket.data",
			"type": "aws_s3_bucket",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "module-data-bucket"},
			},
		}],
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 1
	violations[0].resource == "module.storage.aws_s3_bucket.data"
}

# Scenario 10: Association via configuration references when bucket name is computed
test_sec_002_association_via_config_reference if {
	mock_input := {
		"configuration": {"root_module": {"resources": [{
			"address": "aws_s3_bucket_public_access_block.computed",
			"type": "aws_s3_bucket_public_access_block",
			"expressions": {"bucket": {"references": ["aws_s3_bucket.computed.id"]}},
		}]}},
		"resource_changes": [
			{
				"address": "aws_s3_bucket.computed",
				"type": "aws_s3_bucket",
				"change": {
					"actions": ["create"],
					"after": {},
				},
			},
			{
				"address": "aws_s3_bucket_public_access_block.computed",
				"type": "aws_s3_bucket_public_access_block",
				"change": {
					"actions": ["create"],
					"after": {
						"block_public_acls": true,
						"block_public_policy": true,
						"ignore_public_acls": true,
						"restrict_public_buckets": true,
					},
				},
			},
		],
	}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

# Null/missing individual flag values default to false via object.get
test_sec_002_null_flag_values if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.null_fields",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": null,
				"block_public_policy": false,
				"ignore_public_acls": true,
				"restrict_public_buckets": true,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 2
}

# Missing flag keys default to false
test_sec_002_missing_flag_keys if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.missing_keys",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": true,
				"block_public_policy": true,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 2
}

test_sec_002_unrelated_resource_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.storage",
		"change": {
			"actions": ["create"],
			"after": {"encrypted": true},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

test_sec_002_destroy_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.deleted",
		"change": {
			"actions": ["delete"],
			"before": {
				"block_public_acls": false,
				"block_public_policy": false,
				"ignore_public_acls": false,
				"restrict_public_buckets": false,
			},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}
