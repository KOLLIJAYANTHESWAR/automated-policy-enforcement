package main

# =============================================================================
# Organization A: ORG-A-001 — S3 Bucket Versioning Enforcement
# =============================================================================
# Requires all Amazon S3 buckets to have bucket versioning enabled.
# Evaluates both standalone aws_s3_bucket_versioning resources and inline
# versioning attributes on aws_s3_bucket.
# =============================================================================

# Lifecycle helper: Evaluates creates and updates, excludes pure deletions and no-ops.
org_a_is_created_or_updated(resource) if {
	action := resource.change.actions[_]
	action != "delete"
	action != "no-op"
	resource.change.after != null
}

# Helper: Validates if an aws_s3_bucket has inline versioning enabled.
org_a_bucket_has_inline_versioning(resource) if {
	versioning := object.get(resource.change.after, "versioning", null)
	is_array(versioning)
	count(versioning) > 0
	enabled := object.get(versioning[0], "enabled", null)
	enabled == true
}

org_a_bucket_has_inline_versioning(resource) if {
	versioning := object.get(resource.change.after, "versioning", null)
	is_object(versioning)
	enabled := object.get(versioning, "enabled", null)
	enabled == true
}

# Helper: Find all planned active aws_s3_bucket_versioning resources.
org_a_active_versioning_resources contains rc if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_versioning"
	org_a_is_created_or_updated(rc)
}

# Helper: Checks if an aws_s3_bucket_versioning resource has status "Enabled".
org_a_versioning_resource_is_enabled(rc) if {
	v_config := object.get(rc.change.after, "versioning_configuration", null)
	is_array(v_config)
	count(v_config) > 0
	status := object.get(v_config[0], "status", null)
	status == "Enabled"
}

org_a_versioning_resource_is_enabled(rc) if {
	v_config := object.get(rc.change.after, "versioning_configuration", null)
	is_object(v_config)
	status := object.get(v_config, "status", null)
	status == "Enabled"
}

# Helper: Match an aws_s3_bucket to an enabled aws_s3_bucket_versioning resource.
# Match 1: By exact bucket name in change.after.bucket
org_a_bucket_has_versioning_resource(bucket_rc) if {
	bucket_name := object.get(bucket_rc.change.after, "bucket", null)
	bucket_name != null
	bucket_name != ""

	some v_rc in org_a_active_versioning_resources
	v_bucket := object.get(v_rc.change.after, "bucket", null)
	v_bucket == bucket_name
	org_a_versioning_resource_is_enabled(v_rc)
}

# Match 2: By address matching in root module (e.g. aws_s3_bucket.foo -> aws_s3_bucket_versioning.foo)
org_a_bucket_has_versioning_resource(bucket_rc) if {
	bucket_parts := split(bucket_rc.address, ".")
	bucket_short_name := bucket_parts[count(bucket_parts) - 1]

	some v_rc in org_a_active_versioning_resources
	v_parts := split(v_rc.address, ".")
	v_short_name := v_parts[count(v_parts) - 1]
	v_short_name == bucket_short_name
	org_a_versioning_resource_is_enabled(v_rc)
}

# Match 3: By reference in input.configuration.root_module
org_a_bucket_has_versioning_resource(bucket_rc) if {
	some res in input.configuration.root_module.resources
	res.type == "aws_s3_bucket_versioning"
	bucket_expr := object.get(res.expressions, "bucket", null)
	bucket_expr != null
	some ref in bucket_expr.references
	ref == bucket_rc.address

	some v_rc in org_a_active_versioning_resources
	v_rc.address == res.address
	org_a_versioning_resource_is_enabled(v_rc)
}

# --- Deny Rule 1: Standalone aws_s3_bucket_versioning resource with disabled/missing status ---
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_versioning"
	org_a_is_created_or_updated(rc)
	not org_a_versioning_resource_is_enabled(rc)

	violation := {
		"policy_id": "ORG-A-001",
		"policy": "S3 Bucket Versioning",
		"organization_id": "organization-a",
		"severity": "HIGH",
		"resource": rc.address,
		"msg": sprintf("ORG-A-001: S3 bucket versioning resource '%v' does not have status 'Enabled'.", [rc.address]),
		"remediation": "Set versioning_configuration { status = \"Enabled\" } in the aws_s3_bucket_versioning resource.",
	}
}

# --- Deny Rule 2: aws_s3_bucket without enabled versioning (neither inline nor separate resource) ---
deny contains violation if {
	some bucket_rc in input.resource_changes
	bucket_rc.type == "aws_s3_bucket"
	org_a_is_created_or_updated(bucket_rc)

	not org_a_bucket_has_inline_versioning(bucket_rc)
	not org_a_bucket_has_versioning_resource(bucket_rc)

	violation := {
		"policy_id": "ORG-A-001",
		"policy": "S3 Bucket Versioning",
		"organization_id": "organization-a",
		"severity": "HIGH",
		"resource": bucket_rc.address,
		"msg": sprintf("ORG-A-001: S3 bucket '%v' does not have versioning enabled.", [bucket_rc.address]),
		"remediation": "Enable versioning by adding an aws_s3_bucket_versioning resource with status 'Enabled' or defining an inline versioning block with enabled = true.",
	}
}
