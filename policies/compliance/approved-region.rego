package main

# COMP-002: Detect unauthorized AWS region (constant value is not ap-south-1).
deny contains violation if {
	some provider_name, provider_config in input.configuration.provider_config

	provider_config.name == "aws"

	provider_config.expressions.region.constant_value != "ap-south-1"

	violation := {
		"msg": "COMP-002: AWS provider is configured for an unauthorized region.",
		"policy_id": "COMP-002",
		"policy": "Approved Region",
		"severity": "MEDIUM",
		"resource": sprintf("provider.%s", [provider_name]),
		"remediation": "Configure the AWS provider to use the approved region: ap-south-1.",
	}
}

# COMP-002: Detect variable-based region that cannot be statically verified.
# When Terraform uses a variable for the region, the plan JSON contains
# "references" instead of "constant_value", making static verification impossible.
deny contains violation if {
	some provider_name, provider_config in input.configuration.provider_config

	provider_config.name == "aws"

	# Region expression exists but has no constant_value (uses references)
	provider_config.expressions.region
	not provider_config.expressions.region.constant_value

	violation := {
		"msg": "COMP-002: AWS provider region is set via variable and cannot be statically verified.",
		"policy_id": "COMP-002",
		"policy": "Approved Region",
		"severity": "MEDIUM",
		"resource": sprintf("provider.%s", [provider_name]),
		"remediation": "Use a constant region value 'ap-south-1' instead of a variable reference.",
	}
}

# COMP-002: Detect missing region configuration entirely.
deny contains violation if {
	some provider_name, provider_config in input.configuration.provider_config

	provider_config.name == "aws"

	not provider_config.expressions.region

	violation := {
		"msg": "COMP-002: AWS provider has no region configuration.",
		"policy_id": "COMP-002",
		"policy": "Approved Region",
		"severity": "MEDIUM",
		"resource": sprintf("provider.%s", [provider_name]),
		"remediation": "Configure the AWS provider to use the approved region: ap-south-1.",
	}
}
