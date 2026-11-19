package main

# --- SEC-001: Unrestricted SSH Unit Tests ---

test_sec_001_ssh_ingress_open_to_all if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.open_ssh",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"cidr_blocks": ["0.0.0.0/0"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 1
	violations[0].resource == "aws_security_group.open_ssh"
	violations[0].severity == "HIGH"
}

test_sec_001_ssh_ingress_restricted_cidr if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.restricted_ssh",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"cidr_blocks": ["10.0.0.0/16"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

test_sec_001_no_ssh_ingress_rules if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.no_ingress",
		"change": {
			"actions": ["create"],
			"after": {"ingress": []},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

test_sec_001_different_ingress_ports if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.web_http",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 80,
				"to_port": 80,
				"protocol": "tcp",
				"cidr_blocks": ["0.0.0.0/0"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

test_sec_001_missing_or_incomplete_ingress_fields if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.incomplete",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

# Phase 2.3: IPv6 unrestricted SSH is now detected.
test_sec_001_ipv6_unrestricted_ssh if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.ipv6_ssh",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"ipv6_cidr_blocks": ["::/0"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 1
	violations[0].resource == "aws_security_group.ipv6_ssh"
}

# IPv6 restricted CIDR should not trigger a violation.
test_sec_001_ipv6_restricted_cidr if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.ipv6_restricted",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"ipv6_cidr_blocks": ["fd00::/64"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

# Both IPv4 and IPv6 unrestricted should produce 2 violations.
test_sec_001_dual_stack_unrestricted_ssh if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.dual_stack",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"cidr_blocks": ["0.0.0.0/0"],
				"ipv6_cidr_blocks": ["::/0"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 2
}

# Missing ipv6_cidr_blocks key should not trigger.
test_sec_001_missing_ipv6_cidr_blocks if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.no_ipv6",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"cidr_blocks": ["10.0.0.0/8"],
			}]},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

test_sec_001_unrelated_resource_type if {
	mock_input := {"resource_changes": [{
		"type": "aws_instance",
		"address": "aws_instance.server",
		"change": {
			"actions": ["create"],
			"after": {"instance_type": "t3.micro"},
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}

test_sec_001_destroy_operation if {
	mock_input := {"resource_changes": [{
		"type": "aws_security_group",
		"address": "aws_security_group.deleted",
		"change": {
			"actions": ["delete"],
			"before": {"ingress": [{
				"from_port": 22,
				"to_port": 22,
				"protocol": "tcp",
				"cidr_blocks": ["0.0.0.0/0"],
			}]},
			"after": null,
		},
	}]}

	violations := [v | some v in deny with input as mock_input; v.policy_id == "SEC-001"]
	count(violations) == 0
}
