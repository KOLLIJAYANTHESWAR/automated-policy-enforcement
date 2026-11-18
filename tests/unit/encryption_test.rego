package main

# --- SEC-003: Storage Encryption Unit Tests ---

test_sec_003_ebs_encryption_enabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.encrypted_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"size": 20,
				"encrypted": true,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 0
}

test_sec_003_ebs_encryption_disabled if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.unencrypted_vol",
		"change": {
			"actions": ["create"],
			"after": {
				"size": 20,
				"encrypted": false,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 1
	violations[0].resource == "aws_ebs_volume.unencrypted_vol"
	violations[0].severity == "HIGH"
}

# Known limitation test: SEC-003 requires explicit `encrypted == false`.
# If the `encrypted` attribute is absent from `change.after`, the current
# production policy does not flag it even though AWS defaults may be unencrypted.
test_sec_003_missing_encryption_attribute_limitation if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.missing_encrypted_attr",
		"change": {
			"actions": ["create"],
			"after": {"size": 20},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 0
}

test_sec_003_null_encryption_value if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.null_encrypted",
		"change": {
			"actions": ["create"],
			"after": {
				"size": 20,
				"encrypted": null,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 0
}

test_sec_003_unrelated_resource_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.server",
		"change": {
			"actions": ["create"],
			"after": {
				"instance_type": "t3.micro",
				"encrypted": false,
			},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 0
}

test_sec_003_destroy_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.deleted_vol",
		"change": {
			"actions": ["delete"],
			"before": {
				"size": 20,
				"encrypted": false,
			},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-003"]
	count(violations) == 0
}

