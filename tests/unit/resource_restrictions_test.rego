package main

# --- GOV-001: Resource Restrictions Unit Tests ---

test_gov_001_restricted_instance_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.disallowed",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t2.micro"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 1
	violations[0].resource == "aws_instance.disallowed"
	violations[0].severity == "MEDIUM"
	violations[0].msg == "GOV-001: Restricted instance configuration detected. The t2.micro instance type is not approved."
}

test_gov_001_permitted_instance_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.approved",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 0
}

test_gov_001_missing_instance_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.missing_type",
		"change": {
			"actions": ["create"],
			"after": {"ami": "ami-12345678"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 0
}

test_gov_001_null_instance_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.null_type",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": null},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 0
}

test_gov_001_unrelated_resource_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_ebs_volume",
		"address": "aws_ebs_volume.storage",
		"change": {
			"actions": ["create"],
			"after": {"size": 20},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 0
}

test_gov_001_destroy_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.deleted",
		"change": {
			"actions": ["delete"],
			"before": {"instance_type": "t2.micro"},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "GOV-001"]
	count(violations) == 0
}

