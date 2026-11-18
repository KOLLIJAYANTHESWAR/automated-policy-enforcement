package main

# --- COMP-001: Mandatory Tags Unit Tests ---

test_comp_001_all_mandatory_tags_present if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.valid_bucket",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "valid-bucket",
				"tags": {
					"Environment": "production",
					"Owner": "platform-team",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 0
}

test_comp_001_missing_environment_tag if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.no_env",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "no-env-bucket",
				"tags": {
					"Owner": "platform-team",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Environment' is missing."
	violations[0].resource == "aws_s3_bucket.no_env"
	violations[0].severity == "MEDIUM"
}

test_comp_001_missing_owner_tag if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.no_owner",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "no-owner-bucket",
				"tags": {
					"Environment": "staging",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Owner' is missing."
	violations[0].resource == "aws_s3_bucket.no_owner"
}

test_comp_001_missing_project_tag if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.no_project",
		"change": {
			"actions": ["create"],
			"after": {
				"instance_type": "t3.micro",
				"tags": {
					"Environment": "development",
					"Owner": "platform-team",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Project' is missing."
	violations[0].resource == "aws_instance.no_project"
}

test_comp_001_tags_object_absent if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.absent_tags",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "no-tags-bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 3
}

test_comp_001_tags_object_null if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.null_tags",
		"change": {
			"actions": ["create"],
			"after": {
				"size": 20,
				"tags": null,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 3
}

test_comp_001_empty_tags_object if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.empty_tags",
		"change": {
			"actions": ["create"],
			"after": {
				"instance_type": "t3.micro",
				"tags": {},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 3
}

test_comp_001_empty_string_tag_values if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.empty_val",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "empty-val-bucket",
				"tags": {
					"Environment": "",
					"Owner": "platform-team",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Environment' is missing."
}

test_comp_001_whitespace_only_tag_values if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.whitespace_val",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "ws-bucket",
				"tags": {
					"Environment": "   \t  ",
					"Owner": "platform-team",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Environment' is missing."
}

test_comp_001_null_tag_values if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.null_val",
		"change": {
			"actions": ["create"],
			"after": {
				"bucket": "null-val-bucket",
				"tags": {
					"Environment": "test",
					"Owner": null,
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Owner' is missing."
}

test_comp_001_non_taggable_resource_types if {
	mock_input := {"resource_changes": [
		{
			"type": "aws_s3_bucket_public_access_block",
			"address": "aws_s3_bucket_public_access_block.pab",
			"change": {
				"actions": ["create"],
				"after": {"bucket": "bucket"},
			},
		},
		{
			"type": "aws_security_group",
			"address": "aws_security_group.sg",
			"change": {
				"actions": ["create"],
				"after": {"name": "sg"},
			},
		},
	]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 0
}

test_comp_001_destroy_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.deleted",
		"change": {
			"actions": ["delete"],
			"before": {"bucket": "bucket"},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 0
}

test_comp_001_update_operation_with_missing_tag if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.updated",
		"change": {
			"actions": ["update"],
			"before": {
				"bucket": "bucket",
				"tags": {
					"Environment": "test",
					"Owner": "old-owner",
					"Project": "secure-iac",
				},
			},
			"after": {
				"bucket": "bucket",
				"tags": {
					"Environment": "test",
					"Project": "secure-iac",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 1
	violations[0].msg == "COMP-001: Mandatory tag 'Owner' is missing."
}

# Phase 2.3: Replacement operations (delete+create) should still check tags.
test_comp_001_replacement_operation_missing_tags if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.replaced",
		"change": {
			"actions": ["delete", "create"],
			"before": {
				"bucket": "old-bucket",
				"tags": {
					"Environment": "test",
					"Owner": "team",
					"Project": "secure-iac",
				},
			},
			"after": {
				"bucket": "new-bucket",
				"tags": {
					"Environment": "test",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 2
}

# Phase 2.3: No-op operations should NOT check tags (resource is unchanged).
test_comp_001_noop_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.unchanged",
		"change": {
			"actions": ["no-op"],
			"before": {
				"bucket": "bucket",
				"tags": {
					"Owner": "team",
				},
			},
			"after": {
				"bucket": "bucket",
				"tags": {
					"Owner": "team",
				},
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-001"]
	count(violations) == 0
}

