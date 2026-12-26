package kai.s3

block_settings := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

public_acl_values := {"public-read", "public-read-write"}

# A deleted resource has no after-state. Replacements still have an after-state to evaluate.
deleted(rc) if {
	rc.change.actions == ["delete"]
}

configuration_resource(address) := cfg if {
	some cfg in input.configuration.root_module.resources
	cfg.address == address
}

# A reference links resources even when the bucket ID is unknown until apply.
references_bucket(rc, bucket) if {
	cfg := configuration_resource(rc.address)
	some ref in cfg.expressions.bucket.references
	ref == bucket.address
}

references_bucket(rc, bucket) if {
	cfg := configuration_resource(rc.address)
	some ref in cfg.expressions.bucket.references
	startswith(ref, concat("", [bucket.address, "."]))
}

# Known before or after bucket values provide a fallback when configuration is absent.
values_link(rc, bucket) if {
	rc.change.after.bucket == bucket.change.after.bucket
}

values_link(rc, bucket) if {
	rc.change.before.bucket == bucket.change.after.bucket
}

linked(rc, bucket) if {
	references_bucket(rc, bucket)
}

linked(rc, bucket) if {
	values_link(rc, bucket)
}

buckets contains bucket if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	not deleted(bucket)
}

bucket_blocks(bucket) := {rc |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	not deleted(rc)
	linked(rc, bucket)
}

deleted_bucket_blocks(bucket) := {rc |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	deleted(rc)
	linked(rc, bucket)
}

bucket_policies(bucket) := {rc |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	not deleted(rc)
	linked(rc, bucket)
}

bucket_acls(bucket) := {rc |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_acl"
	not deleted(rc)
	linked(rc, bucket)
}

bucket_ownership_controls(bucket) := {rc |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_ownership_controls"
	not deleted(rc)
	linked(rc, bucket)
}

account_protection_true(setting) if {
	some rc in input.resource_changes
	rc.type == "aws_s3_account_public_access_block"
	not deleted(rc)
	rc.change.after[setting] == true
}

protection_true(bucket, setting) if {
	some _ in bucket_blocks(bucket)
	rc := bucket_blocks(bucket)[_]
	rc.change.after[setting] == true
}

protection_true(_, setting) if {
	account_protection_true(setting)
}

account_fully_protected if {
	every setting in block_settings {
		account_protection_true(setting)
	}
}

acls_disabled_by_ownership(bucket) if {
	some rc in bucket_ownership_controls(bucket)
	rc.change.after.rule[_].object_ownership == "BucketOwnerEnforced"
}

protection_required(bucket, _) if {
	not acls_disabled_by_ownership(bucket)
}

protection_required(bucket, setting) if {
	acls_disabled_by_ownership(bucket)
	not setting in {"block_public_acls", "ignore_public_acls"}
}

new_or_updated(rc) if {
	rc.change.actions[_] in {"create", "update"}
}

new_policy_rejected(bucket, policy) if {
	new_or_updated(policy)
	protection_true(bucket, "block_public_policy")
}

new_acl_rejected(bucket, acl) if {
	new_or_updated(acl)
	protection_true(bucket, "block_public_acls")
}

principal_public(principal) if {
	principal == "*"
}

principal_public(principal) if {
	principal.AWS == "*"
}

principal_public(principal) if {
	principal.AWS[_] == "*"
}

statement_public(stmt) if {
	stmt.Effect == "Allow"
	principal_public(stmt.Principal)
	not stmt.Condition
}

policy_statements(doc) := doc.Statement if {
	is_array(doc.Statement)
}

policy_statements(doc) := {doc.Statement} if {
	is_object(doc.Statement)
}

public_policy_statement(policy) := {stmt |
	raw := policy.change.after.policy
	is_string(raw)
	json.is_valid(raw)
	doc := json.unmarshal(raw)
	some stmt in policy_statements(doc)
	statement_public(stmt)
}

invalid_policy(policy) if {
	raw := object.get(policy.change.after, "policy", null)
	not is_string(raw)
}

invalid_policy(policy) if {
	raw := policy.change.after.policy
	is_string(raw)
	not json.is_valid(raw)
}

# Missing after on a deleted block is expected. If the bucket remains and account
# protection is incomplete, deleting its block is a protection gap, not a silent pass.

public_access_block_deleted_finding(bucket) := {msg |
	count(bucket_blocks(bucket)) == 0
	count(deleted_bucket_blocks(bucket)) > 0
	not account_fully_protected
	block := deleted_bucket_blocks(bucket)[_]
	msg := sprintf("protection gap on %s: %s deletes the bucket-level public access block and account-level protection is incomplete", [bucket.address, block.address])
}

# No matching block means no bucket-level override. A complete account block is
# accepted as the replacement protection; otherwise the missing block fails closed.

public_access_block_missing_finding(bucket) := {msg |
	count(bucket_blocks(bucket)) == 0
	count(deleted_bucket_blocks(bucket)) == 0
	not account_fully_protected
	msg := sprintf("protection gap on %s: no public access block is linked to the bucket and account-level protection is incomplete", [bucket.address])
}

# A false, missing, or unknown flag is not treated as protection. Only an explicit
# true at bucket or account level satisfies the setting; P2 will classify unknowns.

public_access_block_ineffective_finding(bucket) := {msg |
	count(bucket_blocks(bucket)) > 0
	block := bucket_blocks(bucket)[_]
	some setting in block_settings
	protection_required(bucket, setting)
	not protection_true(bucket, setting)
	msg := sprintf("protection gap on %s: %s does not provide effective %s protection at bucket or account level", [bucket.address, block.address, setting])
}

public_access_block_finding(bucket) := (public_access_block_deleted_finding(bucket) | public_access_block_missing_finding(bucket)) | public_access_block_ineffective_finding(bucket)

# A missing or invalid policy document cannot be proven safe, so it fails closed.

bucket_policy_invalid_finding(bucket) := {msg |
	policy := bucket_policies(bucket)[_]
	invalid_policy(policy)
	msg := sprintf("%s cannot be evaluated safely: %s has a missing or invalid bucket policy document", [bucket.address, policy.address])
}

# Principal * with no Condition is public. A new public policy can be rejected by
# block_public_policy; otherwise restrict_public_buckets must neutralize it.

bucket_policy_public_finding(bucket) := {msg |
	policy := bucket_policies(bucket)[_]
	public_policy_statement(policy)[_]
	not protection_true(bucket, "restrict_public_buckets")
	not new_policy_rejected(bucket, policy)
	msg := sprintf("%s is exposed through public bucket policy %s: Principal * is allowed without a restrictive condition and neither block_public_policy nor restrict_public_buckets is enabled", [bucket.address, policy.address])
}

bucket_policy_finding(bucket) := bucket_policy_invalid_finding(bucket) | bucket_policy_public_finding(bucket)

# A canned public ACL is exposure unless ignored or disabled by ownership controls.
# block_public_acls can reject a new ACL, while ignore_public_acls handles existing ones.

bucket_acl_finding(bucket) := {msg |
	acl := bucket_acls(bucket)[_]
	acl.change.after.acl in public_acl_values
	not protection_true(bucket, "ignore_public_acls")
	not new_acl_rejected(bucket, acl)
	not acls_disabled_by_ownership(bucket)
	msg := sprintf("%s is exposed through public ACL %s (%s): neither block_public_acls nor ignore_public_acls is enabled", [bucket.address, acl.address, acl.change.after.acl])
}

# Inline bucket ACLs need the same checks. A missing ACL field produces no exposure
# claim; unknown values are handled explicitly by P2 rather than guessed here.

inline_acl_finding(bucket) := {msg |
	bucket.change.after.acl in public_acl_values
	not protection_true(bucket, "ignore_public_acls")
	not new_acl_rejected(bucket, bucket)
	not acls_disabled_by_ownership(bucket)
	msg := sprintf("%s is exposed through its inline %s ACL: neither block_public_acls nor ignore_public_acls is enabled", [bucket.address, bucket.change.after.acl])
}

check_public_access_block(bucket) := public_access_block_finding(bucket)

check_bucket_policy(bucket) := bucket_policy_finding(bucket)

check_bucket_acl(bucket) := bucket_acl_finding(bucket)

check_inline_acl(bucket) := inline_acl_finding(bucket)

# Coverage comes from the evaluation result, not from the bucket selection set.
# If a check function is missing, the bucket is not reported as evaluated.
bucket_evaluation(bucket) := {
	"address": bucket.address,
	"checks": ["public_access_block", "bucket_policy", "bucket_acl", "inline_acl"],
	"findings": (((check_public_access_block(bucket) | check_bucket_policy(bucket)) | check_bucket_acl(bucket)) | check_inline_acl(bucket)),
} if {
	_ := check_public_access_block(bucket)
	_ := check_bucket_policy(bucket)
	_ := check_bucket_acl(bucket)
	_ := check_inline_acl(bucket)
}

evaluations contains evaluation if {
	some bucket in buckets
	evaluation := bucket_evaluation(bucket)
}

evaluated := {evaluation.address | some evaluation in evaluations}

deny contains msg if {
	some evaluation in evaluations
	some msg in evaluation.findings
}

warn := set()

unverifiable := set()
