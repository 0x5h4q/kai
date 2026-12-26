package kai.s3

all_true := {
	"block_public_acls": true,
	"block_public_policy": true,
	"ignore_public_acls": true,
	"restrict_public_buckets": true,
}

all_false := {
	"block_public_acls": false,
	"block_public_policy": false,
	"ignore_public_acls": false,
	"restrict_public_buckets": false,
}

bucket := {
	"address": "aws_s3_bucket.demo",
	"type": "aws_s3_bucket",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": {"bucket": "demo"},
		"after_unknown": {"id": true},
	},
}

block := {
	"address": "aws_s3_bucket_public_access_block.demo",
	"type": "aws_s3_bucket_public_access_block",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": all_true,
		"after_unknown": {"bucket": true, "id": true},
	},
}

bucket_config := {
	"address": "aws_s3_bucket.demo",
	"expressions": {"bucket": {"constant_value": "demo"}},
}

block_config := {
	"address": "aws_s3_bucket_public_access_block.demo",
	"expressions": {"bucket": {"references": [
		"aws_s3_bucket.demo.id",
		"aws_s3_bucket.demo",
	]}},
}

good_plan := {
	"resource_changes": [bucket, block],
	"configuration": {"root_module": {"resources": [bucket_config, block_config]}},
}

with_block_flags(plan, flags) := json.patch(plan, [{
	"op": "replace",
	"path": "/resource_changes/1/change/after",
	"value": flags,
}])

control_config(address) := {
	"address": address,
	"expressions": {"bucket": {"references": [
		"aws_s3_bucket.demo.id",
		"aws_s3_bucket.demo",
	]}},
}

public_policy := {
	"address": "aws_s3_bucket_policy.demo",
	"type": "aws_s3_bucket_policy",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": {"policy": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Principal": "*",
				"Action": "s3:GetObject",
				"Resource": "arn:aws:s3:::demo/*",
			}],
		})},
	},
}

public_acl := {
	"address": "aws_s3_bucket_acl.demo",
	"type": "aws_s3_bucket_acl",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": {"acl": "public-read"},
	},
}

account_block := {
	"address": "aws_s3_account_public_access_block.demo",
	"type": "aws_s3_account_public_access_block",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": all_true,
	},
}

ownership_enforced := {
	"address": "aws_s3_bucket_ownership_controls.demo",
	"type": "aws_s3_bucket_ownership_controls",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": {"rule": [{"object_ownership": "BucketOwnerEnforced"}]},
	},
}

with_public_policy(plan) := object.union(plan, {
	"resource_changes": array.concat(plan.resource_changes, [public_policy]),
	"configuration": {"root_module": {"resources": array.concat(
		plan.configuration.root_module.resources,
		[control_config("aws_s3_bucket_policy.demo")],
	)}},
})

with_public_acl(plan) := object.union(plan, {
	"resource_changes": array.concat(plan.resource_changes, [public_acl]),
	"configuration": {"root_module": {"resources": array.concat(
		plan.configuration.root_module.resources,
		[control_config("aws_s3_bucket_acl.demo")],
	)}},
})

with_account_block(plan) := object.union(plan, {
	"resource_changes": array.concat(plan.resource_changes, [account_block]),
})

with_ownership(plan) := object.union(plan, {
	"resource_changes": array.concat(plan.resource_changes, [ownership_enforced]),
	"configuration": {"root_module": {"resources": array.concat(
		plan.configuration.root_module.resources,
		[control_config("aws_s3_bucket_ownership_controls.demo")],
	)}},
})

without_block := json.patch(good_plan, [
	{"op": "remove", "path": "/resource_changes/1"},
	{"op": "remove", "path": "/configuration/root_module/resources/1"},
])

has_finding(fragment) if {
	msg := deny[_]
	contains(msg, fragment)
}

test_good_plan_passes if {
	count(deny) == 0 with input as good_plan
}

test_partly_disabled_block_reports_each_gap if {
	plan := with_block_flags(good_plan, object.union(all_true, {"block_public_acls": false}))
	count(deny) == 1 with input as plan
	has_finding("block_public_acls") with input as plan
}

test_missing_block_is_a_protection_gap if {
	has_finding("no public access block is linked") with input as without_block
}

test_deleted_block_is_a_protection_gap if {
	deleted_block := object.union(block, {"change": {
		"actions": ["delete"],
		"before": object.union(all_true, {"bucket": "demo"}),
		"after": null,
	}})
	plan := {
		"resource_changes": [bucket, deleted_block],
		"configuration": {"root_module": {"resources": [bucket_config]}},
	}
	has_finding("deletes the bucket-level public access block") with input as plan
}

test_deleted_bucket_is_not_an_exposure_finding if {
	deleted_bucket := object.union(bucket, {"change": {
		"actions": ["delete"],
		"before": {"bucket": "demo"},
		"after": null,
	}})
	plan := {
		"resource_changes": [deleted_bucket],
		"configuration": {"root_module": {"resources": [bucket_config]}},
	}
	count(deny) == 0 with input as plan
}

test_public_policy_without_override_is_exposed if {
	plan := with_public_policy(with_block_flags(good_plan, all_false))
	has_finding("exposed through public bucket policy") with input as plan
}

test_public_policy_with_restrict_is_not_exposed if {
	plan := with_public_policy(good_plan)
	count(deny) == 0 with input as plan
}

test_new_public_policy_can_be_rejected_by_block_public_policy if {
	flags := object.union(all_true, {"restrict_public_buckets": false})
	plan := with_public_policy(with_block_flags(good_plan, flags))
	not has_finding("exposed through public bucket policy") with input as plan
}

test_existing_public_policy_is_not_neutralized_by_block_public_policy if {
	flags := object.union(all_true, {"restrict_public_buckets": false})
	existing_policy := json.patch(public_policy, [{"op": "replace", "path": "/change/actions", "value": ["no-op"]}])
	base := with_block_flags(good_plan, flags)
	plan := object.union(base, {
		"resource_changes": array.concat(base.resource_changes, [existing_policy]),
		"configuration": {"root_module": {"resources": array.concat(
			base.configuration.root_module.resources,
			[control_config("aws_s3_bucket_policy.demo")],
		)}},
	})
	has_finding("exposed through public bucket policy") with input as plan
}

test_public_acl_without_override_is_exposed if {
	plan := with_public_acl(with_block_flags(good_plan, all_false))
	has_finding("exposed through public ACL") with input as plan
}

test_public_acl_with_ignore_is_not_exposed if {
	plan := with_public_acl(good_plan)
	count(deny) == 0 with input as plan
}

test_account_block_overrides_bucket_gap if {
	flags := object.union(all_true, {"restrict_public_buckets": false})
	plan := with_account_block(with_public_policy(with_block_flags(good_plan, flags)))
	count(deny) == 0 with input as plan
}

test_complete_account_block_covers_missing_bucket_block if {
	plan := with_account_block(without_block)
	count(deny) == 0 with input as plan
}

test_ownership_enforced_disables_public_acl if {
	flags := object.union(all_true, {
		"block_public_acls": false,
		"ignore_public_acls": false,
	})
	plan := with_ownership(with_public_acl(with_block_flags(good_plan, flags)))
	count(deny) == 0 with input as plan
}

test_invalid_policy_json_fails_closed if {
	invalid := json.patch(public_policy, [{"op": "replace", "path": "/change/after/policy", "value": "not json"}])
	base := good_plan
	plan := object.union(base, {
		"resource_changes": array.concat(base.resource_changes, [invalid]),
		"configuration": {"root_module": {"resources": array.concat(
			base.configuration.root_module.resources,
			[control_config("aws_s3_bucket_policy.demo")],
		)}},
	})
	has_finding("missing or invalid bucket policy document") with input as plan
}

test_unknown_bucket_id_still_links_through_configuration if {
	plan := with_block_flags(good_plan, all_false)
	count(deny) == 4 with input as plan
}

test_missing_block_flag_fails_closed if {
	plan := json.patch(good_plan, [{
		"op": "remove",
		"path": "/resource_changes/1/change/after/block_public_acls",
	}])
	count(deny) == 1 with input as plan
	has_finding("block_public_acls") with input as plan
}

test_inline_public_acl_is_exposed if {
	base := with_block_flags(good_plan, all_false)
	plan := json.patch(base, [{
		"op": "add",
		"path": "/resource_changes/0/change/after/acl",
		"value": "public-read",
	}])
	has_finding("exposed through its inline public-read ACL") with input as plan
}

test_resource_order_does_not_change_decisions if {
	bad := with_block_flags(good_plan, all_false)
	plan := {
		"resource_changes": [bad.resource_changes[1], bad.resource_changes[0]],
		"configuration": {"root_module": {"resources": [
			bad.configuration.root_module.resources[1],
			bad.configuration.root_module.resources[0],
		]}},
	}
	count(deny) == 4 with input as plan
}

test_evaluated_includes_evaluated_buckets_only if {
	evaluated == {"aws_s3_bucket.demo"} with input as good_plan
	deleted_bucket := object.union(bucket, {"change": {
		"actions": ["delete"],
		"before": {"bucket": "demo"},
		"after": null,
	}})
	plan := {
		"resource_changes": [deleted_bucket],
		"configuration": {"root_module": {"resources": [bucket_config]}},
	}
	evaluated == set() with input as plan
}

test_replaced_bucket_is_evaluated_in_both_action_orders if {
	delete_create := object.union(good_plan, {
		"resource_changes": [
			object.union(bucket, {"change": {
				"actions": ["delete", "create"],
				"before": {"bucket": "demo"},
				"after": {"bucket": "demo"},
				"after_unknown": {"id": true},
			}}),
			block,
		],
	})
	create_delete := object.union(good_plan, {
		"resource_changes": [
			object.union(bucket, {"change": {
				"actions": ["create", "delete"],
				"before": {"bucket": "demo"},
				"after": {"bucket": "demo"},
				"after_unknown": {"id": true},
			}}),
			block,
		],
	})
	evaluated == {"aws_s3_bucket.demo"} with input as delete_create
	evaluated == {"aws_s3_bucket.demo"} with input as create_delete
	count(deny) == 0 with input as delete_create
	count(deny) == 0 with input as create_delete
	bad_delete_create := with_block_flags(delete_create, all_false)
	bad_create_delete := with_block_flags(create_delete, all_false)
	count(deny) == 4 with input as bad_delete_create
	count(deny) == 4 with input as bad_create_delete
}

test_replaced_public_policy_is_evaluated_in_both_action_orders if {
	flags := object.union(all_true, {"restrict_public_buckets": false})
	base_delete_create := json.patch(with_public_policy(with_block_flags(good_plan, flags)), [{
		"op": "replace",
		"path": "/resource_changes/2/change/actions",
		"value": ["delete", "create"],
	}])
	base_create_delete := json.patch(with_public_policy(with_block_flags(good_plan, flags)), [{
		"op": "replace",
		"path": "/resource_changes/2/change/actions",
		"value": ["create", "delete"],
	}])
	not has_finding("exposed through public bucket policy") with input as base_delete_create
	not has_finding("exposed through public bucket policy") with input as base_create_delete
	open_delete_create := with_block_flags(base_delete_create, all_false)
	open_create_delete := with_block_flags(base_create_delete, all_false)
	has_finding("exposed through public bucket policy") with input as open_delete_create
	has_finding("exposed through public bucket policy") with input as open_create_delete
}
