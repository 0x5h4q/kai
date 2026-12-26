package kai.meta.coverage_guard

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

s3_bucket := {
	"address": "aws_s3_bucket.demo",
	"type": "aws_s3_bucket",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": {"bucket": "demo"},
		"after_unknown": {"id": true},
	},
}

s3_block := {
	"address": "aws_s3_bucket_public_access_block.demo",
	"type": "aws_s3_bucket_public_access_block",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": all_true,
		"after_unknown": {"bucket": true, "id": true},
	},
}

s3_bucket_config := {
	"address": "aws_s3_bucket.demo",
	"expressions": {"bucket": {"constant_value": "demo"}},
}

s3_block_config := {
	"address": "aws_s3_bucket_public_access_block.demo",
	"expressions": {"bucket": {"references": [
		"aws_s3_bucket.demo.id",
		"aws_s3_bucket.demo",
	]}},
}

s3_plan := {
	"format_version": "1.2",
	"resource_changes": [s3_bucket, s3_block],
	"configuration": {"root_module": {"resources": [s3_bucket_config, s3_block_config]}},
}

s3_account_block := {
	"address": "aws_s3_account_public_access_block.demo",
	"type": "aws_s3_account_public_access_block",
	"change": {
		"actions": ["create"],
		"before": null,
		"after": all_true,
		"after_unknown": {"id": true},
	},
}

s3_account_plan := {
	"format_version": "1.2",
	"resource_changes": [s3_bucket, s3_account_block],
}

bucket_at(address) := object.union(s3_bucket, {"address": address})

block_at(address) := object.union(s3_block, {"address": address})

bucket_config_at(address) := object.union(s3_bucket_config, {"address": address})

block_config_at(address, bucket_address) := {
	"address": address,
	"expressions": {"bucket": {"references": [
		concat(".", [bucket_address, "id"]),
		bucket_address,
	]}},
}

two_bucket_plan := {
	"format_version": "1.2",
	"resource_changes": [
		bucket_at("aws_s3_bucket.one"),
		block_at("aws_s3_bucket_public_access_block.one"),
		bucket_at("aws_s3_bucket.two"),
		block_at("aws_s3_bucket_public_access_block.two"),
	],
	"configuration": {"root_module": {"resources": [
		bucket_config_at("aws_s3_bucket.one"),
		block_config_at("aws_s3_bucket_public_access_block.one", "aws_s3_bucket.one"),
		bucket_config_at("aws_s3_bucket.two"),
		block_config_at("aws_s3_bucket_public_access_block.two", "aws_s3_bucket.two"),
	]}},
}

with_bucket_actions(plan, actions) := json.patch(plan, [{
	"op": "replace",
	"path": "/resource_changes/0/change/actions",
	"value": actions,
}])

with_bad_block(plan) := json.patch(plan, [{
	"op": "replace",
	"path": "/resource_changes/1/change/after",
	"value": all_false,
}])

block_with_flags(flags) := json.patch(s3_block, [{
	"op": "replace",
	"path": "/change/after",
	"value": flags,
}])

public_policy(actions) := {
	"address": "aws_s3_bucket_policy.demo",
	"type": "aws_s3_bucket_policy",
	"change": {
		"actions": actions,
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

policy_config := {
	"address": "aws_s3_bucket_policy.demo",
	"expressions": {"bucket": {"references": ["aws_s3_bucket.demo.id"]}},
}

policy_plan(actions, flags) := {
	"format_version": "1.2",
	"resource_changes": [s3_bucket, block_with_flags(flags), public_policy(actions)],
	"configuration": {"root_module": {"resources": [
		s3_bucket_config,
		s3_block_config,
		policy_config,
	]}},
}

iam_resource(actions, after_unknown) := {
	"address": "aws_iam_role_policy.demo",
	"type": "aws_iam_role_policy",
	"change": {
		"actions": actions,
		"before": null,
		"after": {"name": "demo"},
		"after_unknown": after_unknown,
	},
}

p2_clean_plan := {
	"format_version": "1.2",
	"resource_changes": [iam_resource(["create"], {"id": true})],
}

p2_unknown_plan := {
	"format_version": "1.2",
	"resource_changes": [iam_resource(["create"], {"policy": true})],
}

sqs_plan := {
	"format_version": "1.2",
	"resource_changes": [{
		"address": "aws_sqs_queue.uncovered",
		"type": "aws_sqs_queue",
		"change": {
			"actions": ["create"],
			"before": null,
			"after": {"name": "uncovered"},
			"after_unknown": {},
		},
	}],
}

empty_plan := {
	"format_version": "1.2",
	"resource_changes": [],
}

inventory_without_package(pkg) := {"checks": [check |
	some check in data.kai.inventory.checks
	check.package != pkg
]}

inventory_without_type(rc_type) := {"checks": [modified |
	some check in data.kai.inventory.checks
	modified := object.union(check, {"resource_types": [t |
		some t in check.resource_types
		t != rc_type
	]})
]}

inventory_with_extra(extra) := {"checks": array.concat(data.kai.inventory.checks, [extra])}

has_deny(fragment) if {
	some msg in deny
	contains(msg, fragment)
}

has_warn(fragment) if {
	some msg in warn
	contains(msg, fragment)
}

has_check(check_id) if {
	some record in coverage
	record.check == check_id
}

coverage_field(check_id, field) := value if {
	some record in coverage
	record.check == check_id
	value := record[field]
}

test_pass_requires_evaluated_coverage if {
	summary.verdict == "pass" with input as s3_plan
	summary.blocking == false with input as s3_plan
	summary.ci_continue == true with input as s3_plan
	summary.error_messages == 0 with input as s3_plan
	summary.checks == 2 with input as s3_plan
	summary.pass == 2 with input as s3_plan
	summary.not_applicable == 0 with input as s3_plan
	count(deny) == 0 with input as s3_plan
	count(warn) == 0 with input as s3_plan
	coverage_field("s3.effective_exposure", "policy") == "kai.s3" with input as s3_plan
	coverage_field("s3.effective_exposure", "status") == "pass" with input as s3_plan
	coverage_field("s3.effective_exposure", "in_scope") == 1 with input as s3_plan
	coverage_field("s3.effective_exposure", "evaluated") == 1 with input as s3_plan
	coverage_field("s3.effective_exposure", "missing") == [] with input as s3_plan
	coverage_field("s3.effective_exposure", "unexpected") == [] with input as s3_plan
	coverage_field("s3.effective_exposure", "deny") == 0 with input as s3_plan
	coverage_field("s3.effective_exposure", "warn") == 0 with input as s3_plan
	coverage_field("s3.effective_exposure", "unverifiable") == 0 with input as s3_plan
	coverage_field("s3.effective_exposure", "blocking") == false with input as s3_plan
	coverage_field("unknowns.fail_closed", "status") == "pass" with input as s3_plan
	coverage_field("unknowns.fail_closed", "in_scope") == 1 with input as s3_plan
	coverage_field("unknowns.fail_closed", "evaluated") == 1 with input as s3_plan
}

test_s3_account_plan_passes_with_p2_not_applicable if {
	summary.verdict == "pass" with input as s3_account_plan
	summary.pass == 1 with input as s3_account_plan
	summary.not_applicable == 1 with input as s3_account_plan
	coverage_field("s3.effective_exposure", "status") == "pass" with input as s3_account_plan
	coverage_field("unknowns.fail_closed", "status") == "not_applicable" with input as s3_account_plan
}

test_p2_clean_plan_passes_with_p1_not_applicable if {
	summary.verdict == "pass" with input as p2_clean_plan
	coverage_field("unknowns.fail_closed", "status") == "pass" with input as p2_clean_plan
	coverage_field("unknowns.fail_closed", "in_scope") == 1 with input as p2_clean_plan
	coverage_field("unknowns.fail_closed", "evaluated") == 1 with input as p2_clean_plan
	coverage_field("s3.effective_exposure", "status") == "not_applicable" with input as p2_clean_plan
}

test_zero_evaluated_resources_is_coverage_gap if {
	summary.verdict == "error" with input as s3_account_plan with data.kai.s3.evaluated as set()
	summary.blocking == true with input as s3_account_plan with data.kai.s3.evaluated as set()
	summary.ci_continue == false with input as s3_account_plan with data.kai.s3.evaluated as set()
	summary.error_messages == 0 with input as s3_account_plan with data.kai.s3.evaluated as set()
	summary.coverage_gap == 1 with input as s3_account_plan with data.kai.s3.evaluated as set()
	summary.pass == 0 with input as s3_account_plan with data.kai.s3.evaluated as set()
	coverage_field("s3.effective_exposure", "status") == "coverage_gap" with input as s3_account_plan with data.kai.s3.evaluated as set()
	coverage_field("s3.effective_exposure", "evaluated") == 0 with input as s3_account_plan with data.kai.s3.evaluated as set()
	coverage_field("s3.effective_exposure", "missing") == ["aws_s3_bucket.demo"] with input as s3_account_plan with data.kai.s3.evaluated as set()
	has_deny("coverage gap on s3.effective_exposure") with input as s3_account_plan with data.kai.s3.evaluated as set()
	has_deny("aws_s3_bucket.demo") with input as s3_account_plan with data.kai.s3.evaluated as set()
}

test_partial_coverage_is_coverage_gap if {
	summary.verdict == "error" with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
	summary.blocking == true with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
	coverage_field("s3.effective_exposure", "status") == "coverage_gap" with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
	coverage_field("s3.effective_exposure", "in_scope") == 2 with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
	coverage_field("s3.effective_exposure", "evaluated") == 1 with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
	coverage_field("s3.effective_exposure", "missing") == ["aws_s3_bucket.two"] with input as two_bucket_plan with data.kai.s3.evaluated as {"aws_s3_bucket.one"}
}

test_missing_evaluated_output_is_error if {
	summary.verdict == "error" with input as s3_plan with data.kai.s3.evaluated as null
	summary.blocking == true with input as s3_plan with data.kai.s3.evaluated as null
	summary.ci_continue == false with input as s3_plan with data.kai.s3.evaluated as null
	summary.error == 1 with input as s3_plan with data.kai.s3.evaluated as null
	coverage_field("s3.effective_exposure", "status") == "error" with input as s3_plan with data.kai.s3.evaluated as null
	has_deny("did not report a valid evaluated set") with input as s3_plan with data.kai.s3.evaluated as null
}

test_unexpected_evaluated_resource_is_inventory_drift if {
	summary.verdict == "error" with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
	summary.blocking == true with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
	summary.error == 1 with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
	coverage_field("s3.effective_exposure", "status") == "error" with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
	has_deny("outside inventory scope") with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
	has_deny("aws_s3_bucket.rogue") with input as s3_plan with data.kai.s3.evaluated as {"aws_s3_bucket.demo", "aws_s3_bucket.rogue"}
}

test_findings_without_in_scope_resources_is_error if {
	summary.verdict == "error" with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.deny as {"synthetic p1 finding"}
	summary.error == 1 with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.deny as {"synthetic p1 finding"}
	coverage_field("s3.effective_exposure", "status") == "error" with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.deny as {"synthetic p1 finding"}
	has_deny("reported findings but no in-scope resources") with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.deny as {"synthetic p1 finding"}
}

test_unverifiable_output_without_in_scope_resources_is_error if {
	summary.verdict == "error" with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.unverifiable as {"synthetic unverifiable"}
	has_deny("reported findings but no in-scope resources") with input as p2_clean_plan with data.kai.s3.evaluated as set() with data.kai.s3.unverifiable as {"synthetic unverifiable"}
}

test_not_applicable_plan_is_warning_not_pass if {
	summary.verdict == "not_applicable" with input as sqs_plan
	summary.blocking == false with input as sqs_plan
	summary.ci_continue == true with input as sqs_plan
	summary.pass == 0 with input as sqs_plan
	summary.not_applicable == 2 with input as sqs_plan
	count(deny) == 0 with input as sqs_plan
	count(warn) == 1 with input as sqs_plan
	has_warn("no policy in the inventory applies to this plan") with input as sqs_plan
	coverage_field("s3.effective_exposure", "status") == "not_applicable" with input as sqs_plan
	coverage_field("unknowns.fail_closed", "status") == "not_applicable" with input as sqs_plan
}

test_empty_plan_with_changes_expected_is_error if {
	summary.verdict == "error" with input as empty_plan
	summary.blocking == true with input as empty_plan
	summary.ci_continue == false with input as empty_plan
	summary.error_messages == 1 with input as empty_plan
	count(deny) == 1 with input as empty_plan
	has_deny("plan has zero resource_changes but changes were expected") with input as empty_plan
}

test_empty_plan_allowed_by_config_is_not_applicable_warning if {
	summary.verdict == "not_applicable" with input as empty_plan with data.kai.coverage_config.expect_changes as false
	summary.blocking == false with input as empty_plan with data.kai.coverage_config.expect_changes as false
	summary.ci_continue == true with input as empty_plan with data.kai.coverage_config.expect_changes as false
	summary.pass == 0 with input as empty_plan with data.kai.coverage_config.expect_changes as false
	count(deny) == 0 with input as empty_plan with data.kai.coverage_config.expect_changes as false
	count(warn) == 1 with input as empty_plan with data.kai.coverage_config.expect_changes as false
	has_warn("no policy in the inventory applies to this plan") with input as empty_plan with data.kai.coverage_config.expect_changes as false
}

test_invalid_expect_changes_value_fails_closed if {
	summary.verdict == "error" with input as empty_plan with data.kai.coverage_config.expect_changes as "false"
	has_deny("plan has zero resource_changes but changes were expected") with input as empty_plan with data.kai.coverage_config.expect_changes as "false"
}

test_unsupported_format_version_is_error if {
	summary.verdict == "error" with input as object.union(s3_plan, {"format_version": "0.1"})
	summary.blocking == true with input as object.union(s3_plan, {"format_version": "0.1"})
	summary.ci_continue == false with input as object.union(s3_plan, {"format_version": "0.1"})
	has_deny("unsupported or missing plan format_version") with input as object.union(s3_plan, {"format_version": "0.1"})
}

test_missing_format_version_is_error if {
	summary.verdict == "error" with input as object.remove(s3_plan, ["format_version"])
	has_deny("unsupported or missing plan format_version") with input as object.remove(s3_plan, ["format_version"])
}

test_missing_or_malformed_inventory_is_error if {
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as {}
	has_deny("inventory checks are missing or not a list") with input as s3_plan with data.kai.inventory as {}
	not has_check("s3.effective_exposure") with input as s3_plan with data.kai.inventory as {}
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as null
	has_deny("inventory is malformed") with input as s3_plan with data.kai.inventory as null
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as {"checks": []}
	has_deny("inventory checks are empty") with input as s3_plan with data.kai.inventory as {"checks": []}
}

test_incomplete_inventory_entry_is_error if {
	inventory := {"checks": [{"id": "s3.effective_exposure"}]}
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as inventory
	has_deny("incomplete or malformed check entry") with input as s3_plan with data.kai.inventory as inventory
	not has_check("s3.effective_exposure") with input as s3_plan with data.kai.inventory as inventory
}

test_duplicate_inventory_ids_and_packages_are_errors if {
	duplicate_id := json.patch(data.kai.inventory, [{
		"op": "replace",
		"path": "/checks/1/id",
		"value": "s3.effective_exposure",
	}])
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as duplicate_id
	has_deny("duplicate check ids") with input as s3_plan with data.kai.inventory as duplicate_id
	duplicate_package := json.patch(data.kai.inventory, [
		{"op": "replace", "path": "/checks/1/package", "value": "s3"},
		{"op": "replace", "path": "/checks/1/policy", "value": "kai.s3"},
	])
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as duplicate_package
	has_deny("duplicate policy packages") with input as s3_plan with data.kai.inventory as duplicate_package
	has_deny("missing required policy package(s): unknowns") with input as s3_plan with data.kai.inventory as duplicate_package
}

test_inventory_dropping_p1_is_error_not_pass if {
	inventory := inventory_without_package("s3")
	summary.verdict == "error" with input as s3_account_plan with data.kai.inventory as inventory
	summary.blocking == true with input as s3_account_plan with data.kai.inventory as inventory
	summary.ci_continue == false with input as s3_account_plan with data.kai.inventory as inventory
	summary.pass == 0 with input as s3_account_plan with data.kai.inventory as inventory
	summary.checks == 1 with input as s3_account_plan with data.kai.inventory as inventory
	has_deny("missing required policy package(s): s3") with input as s3_account_plan with data.kai.inventory as inventory
	not has_check("s3.effective_exposure") with input as s3_account_plan with data.kai.inventory as inventory
}

test_unknown_inventory_package_is_error if {
	inventory := inventory_with_extra({
		"id": "iam.grants",
		"policy": "kai.iam",
		"package": "iam",
		"resource_types": ["aws_iam_policy"],
		"actions": ["create"],
	})
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as inventory
	has_deny("unknown policy package(s): iam") with input as s3_plan with data.kai.inventory as inventory
}

test_inventory_namespace_mismatch_is_error if {
	inventory := json.patch(data.kai.inventory, [{
		"op": "replace",
		"path": "/checks/0/policy",
		"value": "kai.unknowns",
	}])
	summary.verdict == "error" with input as s3_plan with data.kai.inventory as inventory
	has_deny("policy namespace does not match package s3") with input as s3_plan with data.kai.inventory as inventory
	not has_check("s3.effective_exposure") with input as s3_plan with data.kai.inventory as inventory
}

test_inventory_drift_when_p2_scope_is_missing_resource_type if {
	inventory := inventory_without_type("aws_iam_role_policy")
	summary.verdict == "error" with input as p2_clean_plan with data.kai.inventory as inventory
	summary.error == 1 with input as p2_clean_plan with data.kai.inventory as inventory
	coverage_field("unknowns.fail_closed", "status") == "error" with input as p2_clean_plan with data.kai.inventory as inventory
	has_deny("policy evaluated resource(s) outside inventory scope") with input as p2_clean_plan with data.kai.inventory as inventory
	has_deny("aws_iam_role_policy.demo") with input as p2_clean_plan with data.kai.inventory as inventory
}

test_protected_unverifiable_is_not_pass_and_blocks if {
	summary.verdict == "unverifiable" with input as p2_unknown_plan
	summary.blocking == true with input as p2_unknown_plan
	summary.ci_continue == false with input as p2_unknown_plan
	summary.pass == 0 with input as p2_unknown_plan
	summary.unverifiable == 1 with input as p2_unknown_plan
	coverage_field("unknowns.fail_closed", "status") == "unverifiable" with input as p2_unknown_plan
	coverage_field("unknowns.fail_closed", "deny") == 1 with input as p2_unknown_plan
	coverage_field("unknowns.fail_closed", "unverifiable") == 1 with input as p2_unknown_plan
	coverage_field("unknowns.fail_closed", "blocking") == true with input as p2_unknown_plan
	count(deny) == 0 with input as p2_unknown_plan
}

test_warn_mode_unverifiable_is_not_pass_but_ci_continues if {
	summary.verdict == "unverifiable" with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	summary.blocking == false with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	summary.ci_continue == true with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	summary.pass == 0 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	summary.unverifiable == 1 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	coverage_field("unknowns.fail_closed", "status") == "unverifiable" with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	coverage_field("unknowns.fail_closed", "deny") == 0 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	coverage_field("unknowns.fail_closed", "warn") == 1 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	coverage_field("unknowns.fail_closed", "unverifiable") == 1 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	coverage_field("unknowns.fail_closed", "blocking") == false with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	count(deny) == 0 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
	count(warn) == 0 with input as p2_unknown_plan with data.kai.unknowns_config.mode as "warn"
}

test_warning_is_not_pass_and_ci_continues if {
	summary.verdict == "warning" with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
	summary.blocking == false with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
	summary.ci_continue == true with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
	summary.pass == 0 with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
	summary.warning == 1 with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
	coverage_field("s3.effective_exposure", "status") == "warning" with input as s3_account_plan with data.kai.s3.warn as {"synthetic warning"}
}

test_violation_fails_and_blocks_while_p5_itself_has_no_coverage_error if {
	bad_plan := with_bad_block(s3_plan)
	summary.verdict == "fail" with input as bad_plan
	summary.blocking == true with input as bad_plan
	summary.ci_continue == false with input as bad_plan
	summary.violation == 1 with input as bad_plan
	coverage_field("s3.effective_exposure", "status") == "violation" with input as bad_plan
	coverage_field("s3.effective_exposure", "deny") == 4 with input as bad_plan
	coverage_field("s3.effective_exposure", "blocking") == true with input as bad_plan
	coverage_field("unknowns.fail_closed", "status") == "pass" with input as bad_plan
	count(deny) == 0 with input as bad_plan
}

test_p1_replacements_work_in_both_action_orders if {
	delete_create := with_bucket_actions(s3_plan, ["delete", "create"])
	create_delete := with_bucket_actions(s3_plan, ["create", "delete"])
	summary.verdict == "pass" with input as delete_create
	summary.verdict == "pass" with input as create_delete
	coverage_field("s3.effective_exposure", "status") == "pass" with input as delete_create
	coverage_field("s3.effective_exposure", "status") == "pass" with input as create_delete
	coverage_field("s3.effective_exposure", "evaluated") == 1 with input as delete_create
	coverage_field("s3.effective_exposure", "evaluated") == 1 with input as create_delete
	bad_delete_create := with_bucket_actions(with_bad_block(s3_plan), ["delete", "create"])
	bad_create_delete := with_bucket_actions(with_bad_block(s3_plan), ["create", "delete"])
	summary.verdict == "fail" with input as bad_delete_create
	summary.verdict == "fail" with input as bad_create_delete
	coverage_field("s3.effective_exposure", "deny") == 4 with input as bad_delete_create
	coverage_field("s3.effective_exposure", "deny") == 4 with input as bad_create_delete
}

test_p2_replacements_work_in_both_action_orders if {
	delete_create := iam_resource(["delete", "create"], {"policy": true})
	create_delete := iam_resource(["create", "delete"], {"policy": true})
	plan_delete_create := {"format_version": "1.2", "resource_changes": [delete_create]}
	plan_create_delete := {"format_version": "1.2", "resource_changes": [create_delete]}
	summary.verdict == "unverifiable" with input as plan_delete_create
	summary.verdict == "unverifiable" with input as plan_create_delete
	summary.blocking == true with input as plan_delete_create
	summary.blocking == true with input as plan_create_delete
	coverage_field("unknowns.fail_closed", "status") == "unverifiable" with input as plan_delete_create
	coverage_field("unknowns.fail_closed", "status") == "unverifiable" with input as plan_create_delete
	coverage_field("unknowns.fail_closed", "evaluated") == 1 with input as plan_delete_create
	coverage_field("unknowns.fail_closed", "evaluated") == 1 with input as plan_create_delete
	summary.ci_continue == true with input as plan_delete_create with data.kai.unknowns_config.mode as "warn"
	summary.ci_continue == true with input as plan_create_delete with data.kai.unknowns_config.mode as "warn"
	summary.pass == 0 with input as plan_delete_create with data.kai.unknowns_config.mode as "warn"
	summary.pass == 0 with input as plan_create_delete with data.kai.unknowns_config.mode as "warn"
}

test_coverage_messages_do_not_include_raw_plan_values if {
	secret_plan := json.patch(s3_plan, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/bucket",
		"value": "SUPER_SECRET_BUCKET_VALUE",
	}])
	has_deny("aws_s3_bucket.demo") with input as secret_plan with data.kai.s3.evaluated as set()
	not has_deny("SUPER_SECRET_BUCKET_VALUE") with input as secret_plan with data.kai.s3.evaluated as set()
}

plan_with_extra_resource(entry) := object.union(s3_plan, {
	"resource_changes": array.concat(s3_plan.resource_changes, [entry]),
})

malformed_resource_entry_is_error(entry) if {
	plan := plan_with_extra_resource(entry)
	summary.verdict == "error" with input as plan
	summary.blocking == true with input as plan
	summary.ci_continue == false with input as plan
	summary.pass == 0 with input as plan
	summary.error == 2 with input as plan
	summary.error_messages == 1 with input as plan
	has_deny("malformed resource_change entry") with input as plan
}

test_appended_empty_resource_entry_is_error if {
	malformed_resource_entry_is_error({})
}

test_malformed_resource_entry_fields_are_errors_independently_of_scope if {
	malformed_resource_entry_is_error({
		"type": "aws_sqs_queue",
		"change": {"actions": ["create"]},
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.no_type",
		"change": {"actions": ["create"]},
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.no_change",
		"type": "aws_sqs_queue",
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.no_actions",
		"type": "aws_sqs_queue",
		"change": {"before": null, "after": {}, "after_unknown": {}},
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.empty_actions",
		"type": "aws_sqs_queue",
		"change": {"actions": []},
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.non_string_action",
		"type": "aws_sqs_queue",
		"change": {"actions": [123]},
	})
	malformed_resource_entry_is_error({
		"address": "aws_sqs_queue.empty_action",
		"type": "aws_sqs_queue",
		"change": {"actions": [""]},
	})
}

test_missing_resource_changes_with_empty_allowed_is_error if {
	plan := {"format_version": "1.2"}
	summary.verdict == "error" with input as plan with data.kai.coverage_config.expect_changes as false
	summary.blocking == true with input as plan with data.kai.coverage_config.expect_changes as false
	summary.ci_continue == false with input as plan with data.kai.coverage_config.expect_changes as false
	summary.not_applicable == 0 with input as plan with data.kai.coverage_config.expect_changes as false
	summary.error == 2 with input as plan with data.kai.coverage_config.expect_changes as false
	summary.error_messages == 1 with input as plan with data.kai.coverage_config.expect_changes as false
	count(warn) == 0 with input as plan with data.kai.coverage_config.expect_changes as false
	has_deny("resource_changes is missing or not an array") with input as plan with data.kai.coverage_config.expect_changes as false
	summary.verdict == "error" with input as plan
	has_deny("resource_changes is missing or not an array") with input as plan
}

test_non_array_resource_changes_is_error if {
	object_container := {"format_version": "1.2", "resource_changes": {}}
	null_container := {"format_version": "1.2", "resource_changes": null}
	summary.verdict == "error" with input as object_container
	has_deny("resource_changes is missing or not an array") with input as object_container
	summary.verdict == "error" with input as null_container
	has_deny("resource_changes is missing or not an array") with input as null_container
}

test_missing_deny_output_is_error_not_zero if {
	bad_plan := with_bad_block(s3_plan)
	summary.verdict == "error" with input as bad_plan with data.kai.s3.deny as null
	summary.blocking == true with input as bad_plan with data.kai.s3.deny as null
	summary.ci_continue == false with input as bad_plan with data.kai.s3.deny as null
	summary.error == 1 with input as bad_plan with data.kai.s3.deny as null
	summary.error_messages == 1 with input as bad_plan with data.kai.s3.deny as null
	summary.violation == 0 with input as bad_plan with data.kai.s3.deny as null
	coverage_field("s3.effective_exposure", "status") == "error" with input as bad_plan with data.kai.s3.deny as null
	has_deny("coverage error on s3.effective_exposure (kai.s3): policy did not report a valid deny set") with input as bad_plan with data.kai.s3.deny as null
}

test_missing_warn_and_unverifiable_outputs_are_errors if {
	summary.verdict == "error" with input as s3_plan with data.kai.s3.warn as null
	summary.error == 1 with input as s3_plan with data.kai.s3.warn as null
	has_deny("coverage error on s3.effective_exposure (kai.s3): policy did not report a valid warn set") with input as s3_plan with data.kai.s3.warn as null
	summary.verdict == "error" with input as p2_clean_plan with data.kai.unknowns.unverifiable as null
	summary.error == 1 with input as p2_clean_plan with data.kai.unknowns.unverifiable as null
	has_deny("coverage error on unknowns.fail_closed (kai.unknowns): policy did not report a valid unverifiable set") with input as p2_clean_plan with data.kai.unknowns.unverifiable as null
}

test_malformed_output_types_are_errors if {
	summary.verdict == "error" with input as s3_plan with data.kai.s3.evaluated as ["aws_s3_bucket.demo"]
	has_deny("did not report a valid evaluated set") with input as s3_plan with data.kai.s3.evaluated as ["aws_s3_bucket.demo"]
	summary.verdict == "error" with input as s3_plan with data.kai.s3.deny as "not a set"
	has_deny("did not report a valid deny set") with input as s3_plan with data.kai.s3.deny as "not a set"
	summary.verdict == "error" with input as s3_plan with data.kai.s3.deny as ["not a set"]
	has_deny("did not report a valid deny set") with input as s3_plan with data.kai.s3.deny as ["not a set"]
	summary.verdict == "error" with input as s3_plan with data.kai.s3.deny as {123}
	has_deny("did not report a valid deny set") with input as s3_plan with data.kai.s3.deny as {123}
	summary.verdict == "error" with input as s3_plan with data.kai.s3.warn as {""}
	has_deny("did not report a valid warn set") with input as s3_plan with data.kai.s3.warn as {""}
	summary.verdict == "error" with input as p2_clean_plan with data.kai.unknowns.deny as null
	has_deny("coverage error on unknowns.fail_closed (kai.unknowns): policy did not report a valid deny set") with input as p2_clean_plan with data.kai.unknowns.deny as null
}

test_malformed_unverifiable_record_is_error if {
	bad_record := {{"policy": "kai.unknowns"}}
	summary.verdict == "error" with input as p2_clean_plan with data.kai.unknowns.unverifiable as bad_record
	has_deny("coverage error on unknowns.fail_closed (kai.unknowns): policy did not report a valid unverifiable set") with input as p2_clean_plan with data.kai.unknowns.unverifiable as bad_record
}
