package main

# SEC-003: Detect unencrypted EBS volumes.
# Violation fires when encrypted is false, null, or absent.
# Only encrypted == true is compliant.
deny contains violation if {
	some resource in input.resource_changes

	resource.type == "aws_ebs_volume"
	resource.change.after != null

	encrypted_val := object.get(resource.change.after, "encrypted", null)
	encrypted_val != true

	violation := {
		"msg": "SEC-003: Encryption is not enabled for the storage resource.",
		"policy_id": "SEC-003",
		"policy": "Encryption Required",
		"severity": "HIGH",
		"resource": resource.address,
		"remediation": "Enable encryption for the storage resource.",
	}
}
