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
	count(violations) == 1
	violations[0].resource == "aws_s3_bucket_public_access_block.public_bucket"
	violations[0].severity == "HIGH"
}

# Known limitation test: SEC-002 requires all four flags to be false simultaneously.
# If only one or two flags are false, the current production policy does not flag it.
test_sec_002_partially_disabled_flags_limitation if {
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
	count(violations) == 0
}

# Known limitation test: If an aws_s3_bucket exists without an aws_s3_bucket_public_access_block
# resource, the current production policy produces no violation.
test_sec_002_missing_public_access_block_resource_limitation if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.bucket_without_pab",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "bucket-without-pab"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
}

test_sec_002_missing_or_null_fields if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket_public_access_block",
		"address": "aws_s3_bucket_public_access_block.null_fields",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": null,
				"block_public_policy": false,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-002"]
	count(violations) == 0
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

