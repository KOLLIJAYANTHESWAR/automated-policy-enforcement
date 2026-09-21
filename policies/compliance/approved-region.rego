package main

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
    "remediation": "Configure the AWS provider to use the approved region: ap-south-1."
  }
}
