package main

deny contains violation if {
  some resource in input.resource_changes

  resource.type == "aws_ebs_volume"

  resource.change.after.encrypted == false

  violation := {
    "msg": "SEC-003: Encryption is not enabled for the storage resource.",
    "policy_id": "SEC-003",
    "policy": "Encryption Required",
    "severity": "HIGH",
    "resource": resource.address,
    "remediation": "Enable encryption for the storage resource."
  }
}
