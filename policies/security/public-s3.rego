package main

deny contains violation if {
  some resource in input.resource_changes

  resource.type == "aws_s3_bucket_public_access_block"

  resource.change.after.block_public_acls == false
  resource.change.after.block_public_policy == false
  resource.change.after.ignore_public_acls == false
  resource.change.after.restrict_public_buckets == false

  violation := {
    "msg": "SEC-002: Public S3 access detected. All S3 public access block protections must be enabled.",
    "policy_id": "SEC-002",
    "policy": "Public S3 Access",
    "severity": "HIGH",
    "resource": resource.address,
    "remediation": "Enable all S3 public access block protections."
  }
}
