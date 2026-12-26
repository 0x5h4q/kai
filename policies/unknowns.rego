package kai.unknowns

# Declared security-relevant attribute paths per resource type. A "*" segment
# matches any index or key. Resource types not listed here are outside P2, and
# unknown values on unrelated fields (ids, arns) are ignored.
relevant_attributes := {
	"aws_iam_policy": [["policy"]],
	"aws_iam_role_policy": [["policy"]],
	"aws_iam_user_policy": [["policy"]],
	"aws_iam_group_policy": [["policy"]],
	"aws_s3_bucket_policy": [["policy"]],
	"aws_s3_bucket_acl": [["acl"]],
	"aws_s3_bucket_public_access_block": [
		["block_public_acls"],
		["block_public_policy"],
		["ignore_public_acls"],
		["restrict_public_buckets"],
	],
	"aws_s3_bucket_versioning": [["versioning_configuration", "*", "status"]],
	"aws_s3_bucket_server_side_encryption_configuration": [["rule"]],
	"aws_security_group": [["ingress"]],
	"aws_security_group_rule": [
		["cidr_blocks"],
		["ipv6_cidr_blocks"],
	],
	"aws_vpc_security_group_ingress_rule": [
		["cidr_ipv4"],
		["cidr_ipv6"],
	],
	"aws_ebs_volume": [["encrypted"]],
	"aws_ebs_encryption_by_default": [["enabled"]],
	"aws_db_instance": [["storage_encrypted"]],
	"aws_rds_cluster": [["storage_encrypted"]],
	"aws_efs_file_system": [["encrypted"]],
}

valid_modes := {"protected", "warn"}

# Missing, invalid, or unknown configuration fails closed to protected mode.
configured_mode := m if {
	m := data.kai.unknowns_config.mode
	m in valid_modes
}

mode := m if {
	m := configured_mode
} else := "protected"

# A delete has no after-state. A no-op changes nothing. Replacements still
# contain create, so they are evaluated against their planned after-state.
eligible(rc) if {
	some action in rc.change.actions
	action in {"create", "update"}
	some _ in relevant_attributes[rc.type]
}

# Missing or null after_unknown metadata is not the same as "nothing is unknown".
# Fail closed instead of treating the missing key as an empty map.
missing_metadata(rc) if {
	not rc.change.after_unknown
}

missing_metadata(rc) if {
	rc.change.after_unknown == null
}

missing_metadata(rc) if {
	value := rc.change.after_unknown
	not is_object(value)
	not value == true
}

path_label(path) := concat(".", path)

segment_matches(segment, other) if {
	segment == other
}

segment_matches(segment, _) if {
	segment == "*"
}

segment_matches(_, other) if {
	other == "*"
}

# True when one path is a compatible prefix of the other. This catches an
# unknown at the declared path, at an ancestor (whole block unknown), or below
# it (one nested field unknown).
paths_overlap(unknown_path, _) if {
	count(unknown_path) == 0
}

paths_overlap(_, declared_path) if {
	count(declared_path) == 0
}

paths_overlap(unknown_path, declared_path) if {
	count(unknown_path) > 0
	count(declared_path) > 0
	limit := min([count(unknown_path), count(declared_path)])
	every i in numbers.range(0, limit - 1) {
		segment_matches(unknown_path[i], declared_path[i])
	}
}

# Any true value in after_unknown overlapping a declared path makes that
# attribute unverifiable. The path itself is safe to report; values never are.
# An empty after_unknown only means no unknowns were declared. Presence and
# safety of known values are separate checks owned by other policies.
unknown_attributes(rc) := {label |
	some declared_path in relevant_attributes[rc.type]
	not missing_metadata(rc)
	walk(rc.change.after_unknown, [unknown_path, value])
	value == true
	paths_overlap(unknown_path, declared_path)
	label := path_label(declared_path)
}

missing_metadata_entries(rc) := {entry |
	missing_metadata(rc)
	some declared_path in relevant_attributes[rc.type]
	entry := {
		"policy": "kai.unknowns",
		"address": rc.address,
		"attribute": path_label(declared_path),
		"reason": "after_unknown_missing",
	}
}

unknown_attribute_entries(rc) := {entry |
	attr := unknown_attributes(rc)[_]
	entry := {
		"policy": "kai.unknowns",
		"address": rc.address,
		"attribute": attr,
		"reason": "unknown_until_apply",
	}
}

# Coverage comes from the evaluation result, not from the selection helper.
# If either check function is missing, the resource is not reported as evaluated.
resource_evaluation(rc) := {
	"address": rc.address,
	"unverifiable": (missing_metadata_entries(rc) | unknown_attribute_entries(rc)),
} if {
	eligible(rc)
	_ := missing_metadata_entries(rc)
	_ := unknown_attribute_entries(rc)
}

evaluations contains evaluation if {
	some rc in input.resource_changes
	evaluation := resource_evaluation(rc)
}

evaluated := {evaluation.address | some evaluation in evaluations}

unverifiable contains entry if {
	some evaluation in evaluations
	some entry in evaluation.unverifiable
}

reason_text := {
	"unknown_until_apply": "is unknown until apply and cannot be checked",
	"after_unknown_missing": "cannot be checked because after_unknown metadata is missing",
}

unverifiable_message(entry, mode_note) := sprintf(
	"unverifiable on %s: %s %s (kai.unknowns %s mode)",
	[entry.address, entry.attribute, reason_text[entry.reason], mode_note],
)

deny contains msg if {
	mode == "protected"
	some entry in unverifiable
	msg := unverifiable_message(entry, "protected")
}

warn contains msg if {
	mode == "warn"
	some entry in unverifiable
	msg := unverifiable_message(entry, "warn")
}
