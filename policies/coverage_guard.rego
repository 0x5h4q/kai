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

package_exists(pkg_name) if {
	_ := policy_package(pkg_name)
}

policy_evaluated(pkg_name) := evaluated if {
	pkg := policy_package(pkg_name)
	evaluated := pkg.evaluated
	type_name(evaluated) == "set"
}

evaluated_set(check) := evaluated if {
	evaluated := policy_evaluated(check.package)
} else := set()

count_deny(pkg_name) := count(deny) if {
	pkg := policy_package(pkg_name)
	deny := pkg.deny
} else := 0

count_warn(pkg_name) := count(warn) if {
	pkg := policy_package(pkg_name)
	warn := pkg.warn
} else := 0

count_unverifiable(pkg_name) := count(unverifiable) if {
	pkg := policy_package(pkg_name)
	unverifiable := pkg.unverifiable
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

resource_changes := changes if {
	changes := input.resource_changes
	is_array(changes)
} else := []

supported_format_version if {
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
	not supported_format_version
	msg := "coverage error: unsupported or missing plan format_version (expected major version 1)"
}

plan_errors contains msg if {
	expect_changes
	count(resource_changes) == 0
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

evaluated_missing_error(check) := {msg |
	package_exists(check.package)
	not policy_evaluated(check.package)
	msg := sprintf("coverage error: policy %s did not report a valid evaluated set", [check.policy])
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

check_errors(check) := ((package_missing_error(check) | evaluated_missing_error(check)) | unexpected_evaluated_error(check)) | findings_without_scope_error(check)

check_error_messages contains msg if {
	all_checks_valid
	some check in inventory_checks
	some msg in check_errors(check)
}

errors := (inventory_errors | plan_errors) | check_error_messages

check_status(check) := "error" if {
	count(check_errors(check)) > 0
}

check_status(check) := "coverage_gap" if {
	count(check_errors(check)) == 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) > 0
}

check_status(check) := "not_applicable" if {
	count(check_errors(check)) == 0
	count(in_scope(check)) == 0
	count(evaluated_set(check)) == 0
	outputs_total(check.package) == 0
}

check_status(check) := "unverifiable" if {
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) > 0
}

check_status(check) := "violation" if {
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) == 0
	count_deny(check.package) > 0
}

check_status(check) := "warning" if {
	count(check_errors(check)) == 0
	count(in_scope(check)) > 0
	missing := in_scope(check) - evaluated_set(check)
	count(missing) == 0
	count_unverifiable(check.package) == 0
	count_deny(check.package) == 0
	count_warn(check.package) > 0
}

check_status(check) := "pass" if {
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
