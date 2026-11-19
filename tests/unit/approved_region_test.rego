package main

# --- COMP-002: Approved Region Unit Tests ---

test_comp_002_approved_region if {
	mock_input := {"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {"region": {"constant_value": "ap-south-1"}},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 0
}

test_comp_002_unauthorized_region if {
	mock_input := {"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {"region": {"constant_value": "us-east-1"}},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 1
	violations[0].resource == "provider.aws"
	violations[0].severity == "MEDIUM"
	violations[0].msg == "COMP-002: AWS provider is configured for an unauthorized region."
}

# Phase 2.3: Missing region expression is now detected.
test_comp_002_missing_region_expression if {
	mock_input := {"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 1
	violations[0].msg == "COMP-002: AWS provider has no region configuration."
}

test_comp_002_null_region if {
	mock_input := {"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {"region": {"constant_value": null}},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 1
	violations[0].resource == "provider.aws"
}

test_comp_002_unrelated_provider_type if {
	mock_input := {"configuration": {"provider_config": {"google": {
		"name": "google",
		"expressions": {"region": {"constant_value": "us-central1"}},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 0
}

# Phase 2.3: Variable-based region is now detected.
test_comp_002_variable_region if {
	mock_input := {"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {"region": {"references": ["var.aws_region"]}},
	}}}}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 1
	violations[0].msg == "COMP-002: AWS provider region is set via variable and cannot be statically verified."
}

test_comp_002_no_configuration_block if {
	mock_input := {"resource_changes": [{
		"type": "aws_s3_bucket",
		"address": "aws_s3_bucket.bucket",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "bucket"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "COMP-002"]
	count(violations) == 0
}
