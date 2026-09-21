package main

deny contains violation if {
  some resource in input.resource_changes

  resource.type == "aws_security_group"

  some ingress in resource.change.after.ingress

  ingress.from_port == 22
  ingress.to_port == 22
  ingress.protocol == "tcp"

  some cidr in ingress.cidr_blocks
  cidr == "0.0.0.0/0"

  violation := {
    "msg": "SEC-001: Unrestricted SSH detected. SSH port 22 must not be exposed to 0.0.0.0/0.",
    "policy_id": "SEC-001",
    "policy": "Unrestricted SSH",
    "severity": "HIGH",
    "resource": resource.address,
    "remediation": "Restrict SSH access to an approved CIDR range."
  }
}
