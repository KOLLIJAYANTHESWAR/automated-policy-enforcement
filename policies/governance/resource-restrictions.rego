package main

deny contains violation if {
  some resource in input.resource_changes

  resource.type == "aws_instance"

  resource.change.after.instance_type == "t2.micro"

  violation := {
    "msg": "GOV-001: Restricted instance configuration detected. The t2.micro instance type is not approved.",
    "policy_id": "GOV-001",
    "policy": "Restricted Resource Configuration",
    "severity": "MEDIUM",
    "resource": resource.address,
    "remediation": "Use an approved instance type such as t3.micro."
  }
}
