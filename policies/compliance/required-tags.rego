package main

deny contains violation if {
  some resource in input.resource_changes

  resource.change.after.tags != null

  not resource.change.after.tags.Environment

  violation := {
    "msg": "COMP-001: Mandatory tag 'Environment' is missing.",
    "policy_id": "COMP-001",
    "policy": "Mandatory Tags",
    "severity": "MEDIUM",
    "resource": resource.address,
    "remediation": "Add the required Environment tag."
  }
}

deny contains violation if {
  some resource in input.resource_changes

  resource.change.after.tags != null

  not resource.change.after.tags.Owner

  violation := {
    "msg": "COMP-001: Mandatory tag 'Owner' is missing.",
    "policy_id": "COMP-001",
    "policy": "Mandatory Tags",
    "severity": "MEDIUM",
    "resource": resource.address,
    "remediation": "Add the required Owner tag."
  }
}

deny contains violation if {
  some resource in input.resource_changes

  resource.change.after.tags != null

  not resource.change.after.tags.Project

  violation := {
    "msg": "COMP-001: Mandatory tag 'Project' is missing.",
    "policy_id": "COMP-001",
    "policy": "Mandatory Tags",
    "severity": "MEDIUM",
    "resource": resource.address,
    "remediation": "Add the required Project tag."
  }
}
