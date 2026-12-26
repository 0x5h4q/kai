package kai.meta.coverage_guard

# P5 compares an independent inventory of expected checks with the plan and
# with each policy's actual evaluation result. It does not use Conftest's
# aggregate pass count or OPA test coverage.

required_policies := {
	"s3": "kai.s3",
	"unknowns": "kai.unknowns",
}

required_packages := {pkg | some pkg, _ in required_policies}

policy_package("s3") := data.kai.s3

policy_package("unknowns") := data.kai.unknowns

required_outputs := {"evaluated", "deny", "warn", "unverifiable"}

package_exists(pkg_name) if {
	_ := policy_package(pkg_name)
}

raw_output("s3", "evaluated") := data.kai.s3.evaluated

raw_output("s3", "deny") := data.kai.s3.deny

raw_output("s3", "warn") := data.kai.s3.warn

raw_output("s3", "unverifiable") := data.kai.s3.unverifiable

raw_output("unknowns", "evaluated") := data.kai.unknowns.evaluated

raw_output("unknowns", "deny") := data.kai.unknowns.deny

raw_output("unknowns", "warn") := data.kai.unknowns.warn

raw_output("unknowns", "unverifiable") := data.kai.unknowns.unverifiable

policy_output(pkg_name, output_name) := value if {
	value := raw_output(pkg_name, output_name)
} else := null

valid_unverifiable_item(item) if {
	is_nonempty_string(item)
}

valid_unverifiable_item(item) if {
	is_object(item)
	is_nonempty_string(item.policy)
	is_nonempty_string(item.address)
	is_nonempty_string(item.attribute)
	is_nonempty_string(item.reason)
}

valid_policy_output(output_name, value) if {
	output_name in {"evaluated", "deny", "warn"}
	type_name(value) == "set"
	every item in value {
		is_nonempty_string(item)
	}
}

valid_policy_output("unverifiable", value) if {
	type_name(value) == "set"
	every item in value {
		valid_unverifiable_item(item)
	}
}

policy_output_valid(pkg_name, output_name) if {
	valid_policy_output(output_name, policy_output(pkg_name, output_name))
}

policy_evaluated(pkg_name) := evaluated if {
	policy_output_valid(pkg_name, "evaluated")
	evaluated := policy_output(pkg_name, "evaluated")
}

evaluated_set(check) := evaluated if {
	evaluated := policy_evaluated(check.package)
} else := set()

count_deny(pkg_name) := count(value) if {
	policy_output_valid(pkg_name, "deny")
	value := policy_output(pkg_name, "deny")
} else := 0

count_warn(pkg_name) := count(value) if {
	policy_output_valid(pkg_name, "warn")
	value := policy_output(pkg_name, "warn")
} else := 0

count_unverifiable(pkg_name) := count(value) if {
	policy_output_valid(pkg_name, "unverifiable")
	value := policy_output(pkg_name, "unverifiable")
} else := 0

outputs_total(pkg_name) := (count_deny(pkg_name) + count_warn(pkg_name)) + count_unverifiable(pkg_name)

inventory_checks := checks if {
	checks := data.kai.inventory.checks
	is_array(checks)
} else := []

is_nonempty_string(value) if {
	is_string(value)
	value != ""
}

valid_check(check) if {
	is_object(check)
	is_nonempty_string(check.id)
	is_nonempty_string(check.policy)
	is_nonempty_string(check.package)
	is_array(check.resource_types)
	count(check.resource_types) > 0
	every resource_type in check.resource_types {
		is_nonempty_string(resource_type)
	}
	is_array(check.actions)
	count(check.actions) > 0
	every action in check.actions {
		is_nonempty_string(action)
	}
}

all_checks_well_formed if {
	count(inventory_checks) > 0
	every check in inventory_checks {
		valid_check(check)
	}
}

policy_namespace_matches(check) if {
	required_policies[check.package] == check.policy
}

all_checks_valid if {
	all_checks_well_formed
	every check in inventory_checks {
		policy_namespace_matches(check)
	}
}

inventory_ids := {check.id |
	some check in inventory_checks
	is_nonempty_string(check.id)
}

inventory_packages := {check.package |
	some check in inventory_checks
	is_nonempty_string(check.package)
}

missing_required_packages := required_packages - inventory_packages

unknown_inventory_packages := inventory_packages - required_packages

inventory_errors contains msg if {
	not data.kai.inventory
	msg := "coverage error: inventory is missing"
}

inventory_errors contains msg if {
	data.kai.inventory
	not is_object(data.kai.inventory)
	msg := "coverage error: inventory is malformed"
}

inventory_errors contains msg if {
	data.kai.inventory
	is_object(data.kai.inventory)
	not data.kai.inventory.checks
	msg := "coverage error: inventory checks are missing or not a list"
}

inventory_errors contains msg if {
	data.kai.inventory
	is_object(data.kai.inventory)
	checks := data.kai.inventory.checks
	not is_array(checks)
	msg := "coverage error: inventory checks are missing or not a list"
}

inventory_errors contains msg if {
	data.kai.inventory
	is_object(data.kai.inventory)
	is_array(data.kai.inventory.checks)
	count(data.kai.inventory.checks) == 0
	msg := "coverage error: inventory checks are empty"
}

inventory_errors contains msg if {
	some check in inventory_checks
	not valid_check(check)
	msg := "coverage error: inventory contains an incomplete or malformed check entry"
}

inventory_errors contains msg if {
	all_checks_well_formed
	count(inventory_ids) != count(inventory_checks)
	msg := "coverage error: inventory contains duplicate check ids"
}

inventory_errors contains msg if {
	all_checks_well_formed
	count(inventory_packages) != count(inventory_checks)
	msg := "coverage error: inventory contains duplicate policy packages"
}

inventory_errors contains msg if {
	all_checks_well_formed
	count(missing_required_packages) > 0
	msg := sprintf("coverage error: inventory is missing required policy package(s): %s", [concat(", ", sort(missing_required_packages))])
}

inventory_errors contains msg if {
	all_checks_well_formed
	count(unknown_inventory_packages) > 0
	msg := sprintf("coverage error: inventory contains unknown policy package(s): %s", [concat(", ", sort(unknown_inventory_packages))])
}

inventory_errors contains msg if {
	all_checks_well_formed
	some check in inventory_checks
	not policy_namespace_matches(check)
	msg := sprintf("coverage error: inventory check %s policy namespace does not match package %s", [check.id, check.package])
}

input_is_object if {
	is_object(input)
}

resource_changes_present if {
	input_is_object
	is_array(object.get(input, "resource_changes", null))
}

resource_changes := changes if {
	input_is_object
	changes := input.resource_changes
	is_array(changes)
} else := []

valid_resource_change(rc) if {
	is_object(rc)
	is_nonempty_string(rc.address)
	is_nonempty_string(rc.type)
	change := rc.change
	is_object(change)
	actions := change.actions
	is_array(actions)
	count(actions) > 0
	every action in actions {
		is_nonempty_string(action)
	}
}

supported_format_version if {
	input_is_object
	version := input.format_version
	is_string(version)
	parts := split(version, ".")
	parts[0] == "1"
}

expect_changes := value if {
	value := data.kai.coverage_config.expect_changes
	is_boolean(value)
} else := true

plan_errors contains msg if {
	not input_is_object
	msg := "coverage error: plan input is not a JSON object"
}

plan_errors contains msg if {
	input_is_object
	not supported_format_version
	msg := "coverage error: unsupported or missing plan format_version (expected major version 1)"
}

plan_errors contains msg if {
	input_is_object
	not resource_changes_present
	msg := "coverage error: plan resource_changes is missing or not an array"
}

plan_errors contains msg if {
	resource_changes_present
	some rc in resource_changes
	not valid_resource_change(rc)
	msg := "coverage error: plan contains a malformed resource_change entry"
}

plan_errors contains msg if {
	resource_changes_present
	count(resource_changes) == 0
	expect_changes
	msg := "coverage error: plan has zero resource_changes but changes were expected"
}

in_scope(check) := {rc.address |
	some rc in resource_changes
	rc.type in check.resource_types
	some action in rc.change.actions
	action in check.actions
}

package_missing_error(check) := {msg |
	not package_exists(check.package)
	msg := sprintf("coverage error: policy package %s is missing", [check.package])
}

output_contract_errors(check) := {msg |
	package_exists(check.package)
	some output_name in required_outputs
	not policy_output_valid(check.package, output_name)
	msg := sprintf("coverage error on %s (%s): policy did not report a valid %s set", [check.id, check.policy, output_name])
}

unexpected_evaluated_error(check) := {msg |
	package_exists(check.package)
	evaluated := policy_evaluated(check.package)
	unexpected := evaluated - in_scope(check)
	count(unexpected) > 0
	msg := sprintf("coverage error on %s (%s): policy evaluated resource(s) outside inventory scope: %s", [check.id, check.policy, concat(", ", sort(unexpected))])
}

findings_without_scope_error(check) := {msg |
	package_exists(check.package)
	evaluated := policy_evaluated(check.package)
	count(in_scope(check)) == 0
	count(evaluated) == 0
	outputs_total(check.package) > 0
	msg := sprintf("coverage error on %s (%s): policy reported findings but no in-scope resources", [check.id, check.policy])
}

check_errors(check) := ((package_missing_error(check) | output_contract_errors(check)) | unexpected_evaluated_error(check)) | findings_without_scope_error(check)

check_error_messages contains msg if {
	all_checks_valid
	some check in inventory_checks
	some msg in check_errors(check)
}

errors := (inventory_errors | plan_errors) | check_error_messages

check_status(_) := "error" if {
	count(plan_errors) > 0
}

check_status(check) := "error" if {
	count(plan_errors) == 0
	count(check_errors(check)) > 0
}

check_status(check) := "coverage_gap" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) > 0
}

check_status(check) := "not_applicable" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	count(in_scope(check)) == 0
	count(evaluated_set(check)) == 0
	outputs_total(check.package) == 0
}

check_status(check) := "unverifiable" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) > 0
}

check_status(check) := "violation" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) == 0
	count_deny(check.package) > 0
}

check_status(check) := "warning" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) == 0
	count_deny(check.package) == 0
	count_warn(check.package) > 0
}

check_status(check) := "pass" if {
	count(plan_errors) == 0
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) == 0
	count_deny(check.package) == 0
	count_warn(check.package) == 0
}

check_blocking(check) if {
	check_status(check) in {"error", "coverage_gap"}
} else if {
	count_deny(check.package) > 0
} else := false

has_status(status) if {
	all_checks_valid
	some check in inventory_checks
	check_status(check) == status
}

plan_verdict := "error" if {
	count(errors) > 0
} else := "error" if {
	all_checks_valid
	has_status("coverage_gap")
} else := "fail" if {
	all_checks_valid
	has_status("violation")
} else := "unverifiable" if {
	all_checks_valid
	has_status("unverifiable")
} else := "warning" if {
	all_checks_valid
	has_status("warning")
} else := "pass" if {
	all_checks_valid
	has_status("pass")
} else := "not_applicable" if {
	all_checks_valid
	count(inventory_checks) > 0
	every check in inventory_checks {
		check_status(check) == "not_applicable"
	}
} else := "error"

plan_blocking if {
	count(errors) > 0
}

plan_blocking if {
	all_checks_valid
	has_status("coverage_gap")
}

plan_blocking if {
	all_checks_valid
	some check in inventory_checks
	check_blocking(check)
}

blocking if {
	plan_blocking
} else := false

ci_continue if {
	not plan_blocking
} else := false

coverage contains record if {
	all_checks_valid
	some check in inventory_checks
	record := {
		"check": check.id,
		"policy": check.policy,
		"status": check_status(check),
		"in_scope": count(in_scope(check)),
		"evaluated": count(evaluated_set(check)),
		"missing": sort(in_scope(check) - evaluated_set(check)),
		"unexpected": sort(evaluated_set(check) - in_scope(check)),
		"deny": count_deny(check.package),
		"warn": count_warn(check.package),
		"unverifiable": count_unverifiable(check.package),
		"blocking": check_blocking(check),
	}
}

summary := {
	"verdict": plan_verdict,
	"blocking": blocking,
	"ci_continue": ci_continue,
	"error_messages": count(errors),
	"checks": count(inventory_checks),
	"pass": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "pass"]),
	"not_applicable": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "not_applicable"]),
	"violation": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "violation"]),
	"unverifiable": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "unverifiable"]),
	"warning": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "warning"]),
	"coverage_gap": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "coverage_gap"]),
	"error": count([check | all_checks_valid; some check in inventory_checks; check_status(check) == "error"]),
}

deny contains msg if {
	some msg in errors
}

deny contains msg if {
	all_checks_valid
	some check in inventory_checks
	check_status(check) == "coverage_gap"
	missing := in_scope(check) - evaluated_set(check)
	msg := sprintf("coverage gap on %s (%s): %d in-scope resource(s), %d evaluated; missing %s", [check.id, check.policy, count(in_scope(check)), count(evaluated_set(check)), concat(", ", sort(missing))])
}

warn contains msg if {
	all_checks_valid
	count(errors) == 0
	count(inventory_checks) > 0
	every check in inventory_checks {
		check_status(check) == "not_applicable"
	}
	msg := "coverage warning: no policy in the inventory applies to this plan"
}
