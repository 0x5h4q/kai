package kai.unknowns

plan(rc) := {"resource_changes": [rc]}

resource(rc_type, actions, after_unknown) := {
	"address": sprintf("%s.demo", [rc_type]),
	"type": rc_type,
	"change": {
		"actions": actions,
		"before": null,
		"after": {"name": "demo"},
		"after_unknown": after_unknown,
	},
}

without_after_unknown(rc) := {
	"address": rc.address,
	"type": rc.type,
	"change": object.remove(rc.change, ["after_unknown"]),
}

has_unverifiable(address, attribute, reason) if {
	some entry in unverifiable
	entry.policy == "kai.unknowns"
	entry.address == address
	entry.attribute == attribute
	entry.reason == reason
}

has_message(fragment) if {
	some msg in deny
	contains(msg, fragment)
}

test_unknown_security_attribute_blocks_in_protected_mode if {
	rc := resource("aws_iam_role_policy", ["create"], {"policy": true})
	p := plan(rc)
	count(deny) == 1 with input as p
	count(warn) == 0 with input as p
	has_unverifiable("aws_iam_role_policy.demo", "policy", "unknown_until_apply") with input as p
}

test_known_security_attribute_passes if {
	rc := resource("aws_iam_role_policy", ["create"], {"id": true, "arn": true})
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
	count(warn) == 0 with input as p
}

test_empty_after_unknown_has_no_unverifiable if {
	rc := resource("aws_s3_bucket_policy", ["create"], {})
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_empty_after_unknown_does_not_prove_attribute_presence if {
	rc := {
		"address": "aws_iam_role_policy.empty_metadata",
		"type": "aws_iam_role_policy",
		"change": {
			"actions": ["create"],
			"before": null,
			"after": {"name": "demo"},
			"after_unknown": {},
		},
	}
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_missing_after_unknown_is_unverifiable if {
	rc := without_after_unknown(resource("aws_iam_role_policy", ["create"], {}))
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_iam_role_policy.demo", "policy", "after_unknown_missing") with input as p
	has_message("after_unknown metadata is missing") with input as p
}

test_null_after_unknown_is_unverifiable if {
	rc := resource("aws_iam_role_policy", ["create"], null)
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_iam_role_policy.demo", "policy", "after_unknown_missing") with input as p
}

test_delete_is_not_evaluated if {
	rc := without_after_unknown(resource("aws_iam_role_policy", ["delete"], {}))
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_delete_ignores_unknown_attribute if {
	rc := resource("aws_iam_role_policy", ["delete"], {"policy": true})
	p := plan(rc)
	count(deny) == 0 with input as p
}

test_noop_is_not_evaluated if {
	rc := resource("aws_iam_role_policy", ["no-op"], {"policy": true})
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_update_unknown_is_unverifiable if {
	rc := resource("aws_iam_role_policy", ["update"], {"policy": true})
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_iam_role_policy.demo", "policy", "unknown_until_apply") with input as p
}

test_replace_with_delete_create_is_unverifiable if {
	rc := resource("aws_iam_role_policy", ["delete", "create"], {"policy": true})
	p := plan(rc)
	count(deny) == 1 with input as p
	evaluated == {"aws_iam_role_policy.demo"} with input as p
}

test_replace_with_create_delete_is_unverifiable if {
	rc := resource("aws_iam_role_policy", ["create", "delete"], {"policy": true})
	p := plan(rc)
	count(deny) == 1 with input as p
	evaluated == {"aws_iam_role_policy.demo"} with input as p
}

test_evaluated_reports_only_eligible_resources if {
	created := plan(resource("aws_iam_role_policy", ["create"], {"id": true}))
	evaluated == {"aws_iam_role_policy.demo"} with input as created
	deleted := plan(resource("aws_iam_role_policy", ["delete"], {}))
	evaluated == set() with input as deleted
	noop := plan(resource("aws_iam_role_policy", ["no-op"], {}))
	evaluated == set() with input as noop
	outside := plan(resource("aws_s3_bucket_website_configuration", ["create"], {}))
	evaluated == set() with input as outside
	missing_metadata := plan(without_after_unknown(resource("aws_iam_role_policy", ["create"], {})))
	evaluated == {"aws_iam_role_policy.demo"} with input as missing_metadata
}

test_resource_type_outside_declared_list_is_ignored if {
	rc := without_after_unknown(resource("aws_s3_bucket_website_configuration", ["create"], {}))
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_nested_unknown_under_declared_attribute_is_unverifiable if {
	rc := resource("aws_security_group", ["create"], {
		"ingress": [{"cidr_blocks": true}],
	})
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_security_group.demo", "ingress", "unknown_until_apply") with input as p
}

test_whole_declared_attribute_unknown_is_unverifiable if {
	rc := resource("aws_security_group", ["create"], {"ingress": true})
	p := plan(rc)
	count(deny) == 1 with input as p
}

test_missing_metadata_reports_every_declared_attribute if {
	rc := without_after_unknown(resource("aws_s3_bucket_public_access_block", ["create"], {}))
	p := plan(rc)
	count(unverifiable) == 4 with input as p
	has_unverifiable("aws_s3_bucket_public_access_block.demo", "block_public_acls", "after_unknown_missing") with input as p
	has_unverifiable("aws_s3_bucket_public_access_block.demo", "block_public_policy", "after_unknown_missing") with input as p
	has_unverifiable("aws_s3_bucket_public_access_block.demo", "ignore_public_acls", "after_unknown_missing") with input as p
	has_unverifiable("aws_s3_bucket_public_access_block.demo", "restrict_public_buckets", "after_unknown_missing") with input as p
}

test_unknown_security_relevant_encryption_flag_is_unverifiable if {
	rc := resource("aws_db_instance", ["create"], {"storage_encrypted": true})
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_db_instance.demo", "storage_encrypted", "unknown_until_apply") with input as p
}

test_warn_mode_warns_without_blocking if {
	rc := resource("aws_iam_role_policy", ["create"], {"policy": true})
	p := plan(rc)
	count(deny) == 0 with input as p with data.kai.unknowns_config.mode as "warn"
	count(warn) == 1 with input as p with data.kai.unknowns_config.mode as "warn"
	has_unverifiable("aws_iam_role_policy.demo", "policy", "unknown_until_apply") with input as p with data.kai.unknowns_config.mode as "warn"
}

test_invalid_mode_fails_closed_to_protected if {
	rc := resource("aws_iam_role_policy", ["create"], {"policy": true})
	p := plan(rc)
	mode == "protected" with input as p with data.kai.unknowns_config.mode as "off"
	count(deny) == 1 with input as p with data.kai.unknowns_config.mode as "off"
	count(warn) == 0 with input as p with data.kai.unknowns_config.mode as "off"
}

test_message_never_includes_plan_values if {
	rc := {
		"address": "aws_iam_role_policy.demo",
		"type": "aws_iam_role_policy",
		"change": {
			"actions": ["create"],
			"before": null,
			"after": {
				"name": "demo",
				"policy": "SUPER_SECRET_POLICY_BODY",
			},
			"after_unknown": {"policy": true},
		},
	}
	p := plan(rc)
	count(deny) == 1 with input as p
	has_message("aws_iam_role_policy.demo") with input as p
	has_message("policy") with input as p
	not has_message("SUPER_SECRET_POLICY_BODY") with input as p
}

test_unknown_declared_nested_path_is_unverifiable if {
	rc := resource("aws_s3_bucket_versioning", ["create"], {
		"versioning_configuration": [{"status": true}],
	})
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_s3_bucket_versioning.demo", "versioning_configuration.*.status", "unknown_until_apply") with input as p
}

test_unknown_sibling_of_declared_nested_path_passes if {
	rc := resource("aws_s3_bucket_versioning", ["create"], {
		"versioning_configuration": [{"mfa_delete": true}],
	})
	p := plan(rc)
	count(unverifiable) == 0 with input as p
	count(deny) == 0 with input as p
}

test_unknown_parent_of_declared_nested_path_is_unverifiable if {
	rc := resource("aws_s3_bucket_versioning", ["create"], {
		"versioning_configuration": true,
	})
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_s3_bucket_versioning.demo", "versioning_configuration.*.status", "unknown_until_apply") with input as p
}

test_malformed_after_unknown_is_unverifiable if {
	rc := resource("aws_iam_role_policy", ["create"], "not-an-object")
	p := plan(rc)
	count(deny) == 1 with input as p
	has_unverifiable("aws_iam_role_policy.demo", "policy", "after_unknown_missing") with input as p
}

test_root_unknown_marks_every_declared_attribute if {
	rc := resource("aws_s3_bucket_public_access_block", ["create"], true)
	p := plan(rc)
	count(unverifiable) == 4 with input as p
	has_unverifiable("aws_s3_bucket_public_access_block.demo", "block_public_acls", "unknown_until_apply") with input as p
}
