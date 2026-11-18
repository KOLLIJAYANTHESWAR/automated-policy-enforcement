package main

# -----------------------------------------------------------------------------
# SEC-002: Public S3 Access Enforcement
# -----------------------------------------------------------------------------

# Helper: Detect deleted resources
is_action_delete(actions) if {
	"delete" in actions
	not "create" in actions
}

is_resource_deleted(address) if {
	some rc in input.resource_changes
	rc.address == address
	rc.change.after == null
}

is_resource_deleted(address) if {
	some rc in input.resource_changes
	rc.address == address
	is_action_delete(rc.change.actions)
}

# Collect all resources from planned_values using built-in walk
planned_resources contains r if {
	some _, r in walk(input.planned_values)
	is_object(r)
	r.address
	r.type
}

# Collect all resources from configuration using built-in walk
config_resources contains r if {
	some _, r in walk(input.configuration)
	is_object(r)
	r.address
	r.type
}

# Helper: Check if resource address is already in resource_changes
has_resource_change(addr) if {
	some rc in input.resource_changes
	rc.address == addr
}

# Collect active S3 buckets from resource_changes
active_s3_buckets contains bucket if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after != null
	not is_action_delete(rc.change.actions)

	bucket := {
		"address": rc.address,
		"name": object.get(rc, "name", null),
		"bucket": object.get(rc.change.after, "bucket", null),
		"id": object.get(rc.change.after, "id", null),
		"arn": object.get(rc.change.after, "arn", null),
	}
}

# Collect active S3 buckets from planned_values (unchanged resources)
active_s3_buckets contains bucket if {
	some r in planned_resources
	r.type == "aws_s3_bucket"
	not has_resource_change(r.address)
	not is_resource_deleted(r.address)

	bucket := {
		"address": r.address,
		"name": object.get(r, "name", null),
		"bucket": object.get(r.values, "bucket", null),
		"id": object.get(r.values, "id", null),
		"arn": object.get(r.values, "arn", null),
	}
}

# Collect active public access blocks from resource_changes
active_pabs contains pab if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	rc.change.after != null
	not is_action_delete(rc.change.actions)

	pab := {
		"address": rc.address,
		"name": object.get(rc, "name", null),
		"target_bucket": object.get(rc.change.after, "bucket", null),
		"flags": {
			"block_public_acls": object.get(rc.change.after, "block_public_acls", false),
			"block_public_policy": object.get(rc.change.after, "block_public_policy", false),
			"ignore_public_acls": object.get(rc.change.after, "ignore_public_acls", false),
			"restrict_public_buckets": object.get(rc.change.after, "restrict_public_buckets", false),
		},
	}
}

# Collect active public access blocks from planned_values (unchanged resources)
active_pabs contains pab if {
	some r in planned_resources
	r.type == "aws_s3_bucket_public_access_block"
	not has_resource_change(r.address)
	not is_resource_deleted(r.address)

	pab := {
		"address": r.address,
		"name": object.get(r, "name", null),
		"target_bucket": object.get(r.values, "bucket", null),
		"flags": {
			"block_public_acls": object.get(r.values, "block_public_acls", false),
			"block_public_policy": object.get(r.values, "block_public_policy", false),
			"ignore_public_acls": object.get(r.values, "ignore_public_acls", false),
			"restrict_public_buckets": object.get(r.values, "restrict_public_buckets", false),
		},
	}
}

# References from configuration for a PAB address
pab_config_references(pab_addr) := refs if {
	some r in config_resources
	r.address == pab_addr
	bucket_expr := object.get(r.expressions, "bucket", null)
	bucket_expr != null
	raw_refs := object.get(bucket_expr, "references", [])
	refs := [ref | some ref in raw_refs]
}

reference_matches_bucket(ref, bucket_addr) if {
	ref == bucket_addr
}

reference_matches_bucket(ref, bucket_addr) if {
	startswith(ref, concat("", [bucket_addr, "."]))
}

# --- Association Matching Rules ---

# Match 1: Target matches bucket name attribute
pab_matches_bucket(pab, b) if {
	pab.target_bucket != null
	pab.target_bucket != ""
	b.bucket != null
	b.bucket != ""
	pab.target_bucket == b.bucket
}

# Match 2: Target matches bucket address
pab_matches_bucket(pab, b) if {
	pab.target_bucket != null
	pab.target_bucket != ""
	pab.target_bucket == b.address
}

# Match 3: Target matches bucket id attribute
pab_matches_bucket(pab, b) if {
	pab.target_bucket != null
	pab.target_bucket != ""
	b.id != null
	b.id != ""
	pab.target_bucket == b.id
}

# Match 4: Target matches bucket ARN attribute
pab_matches_bucket(pab, b) if {
	pab.target_bucket != null
	pab.target_bucket != ""
	b.arn != null
	b.arn != ""
	pab.target_bucket == b.arn
}

# Match 5: Configuration reference points to bucket address
pab_matches_bucket(pab, b) if {
	some ref in pab_config_references(pab.address)
	reference_matches_bucket(ref, b.address)
}

# Helper: Bucket has at least one associated active PAB
bucket_has_pab(b) if {
	some pab in active_pabs
	pab_matches_bucket(pab, b)
}

# --- DENY RULES ---

# SEC-002: Flag-level checks - every active public access block must have all 4 flags true
deny contains violation if {
	some pab in active_pabs

	some flag_name, flag_val in pab.flags
	flag_val != true

	violation := {
		"msg": sprintf("SEC-002: S3 public access protection '%s' is not enabled.", [flag_name]),
		"policy_id": "SEC-002",
		"policy": "Public S3 Access",
		"severity": "HIGH",
		"resource": pab.address,
		"remediation": "Enable all S3 public access block protections.",
	}
}

# SEC-002: Association check - every active S3 bucket must have a corresponding PAB
deny contains violation if {
	some b in active_s3_buckets
	not bucket_has_pab(b)

	violation := {
		"msg": sprintf("SEC-002: S3 bucket '%s' has no corresponding public access block configuration.", [b.address]),
		"policy_id": "SEC-002",
		"policy": "Public S3 Access",
		"severity": "HIGH",
		"resource": b.address,
		"remediation": "Add an aws_s3_bucket_public_access_block resource associated with this bucket with all protections enabled.",
	}
}
