<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/kai-header-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/kai-header-light.png">
    <img alt="Kai logo" src="docs/assets/kai-header-light.png" width="520">
  </picture>
</p>

<p align="center">
  <img alt="Status: Phase 1 in progress" src="https://img.shields.io/badge/status-phase%201%20in%20progress-yellow">
  <img alt="Policies: 3 of 5" src="https://img.shields.io/badge/policies-3%20of%205-orange">
  <img alt="Terraform: plan only" src="https://img.shields.io/badge/terraform-plan%20only-7B42BC?logo=terraform">
  <img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue">
</p>

<h3 align="center">A policy gate for Terraform and OpenTofu that gives you proof, not just a pass or fail.</h3>

Kai checks what an infrastructure change will actually do *before* it is deployed, blocks the risky ones, and (soon) signs the verdict so anyone can verify later that what got deployed is exactly what passed.

> **Status: early.** Phase 0 is done. P1, P2, and the P5 coverage guard work today with their test fixtures. Everything else below is the plan, built in order. See [Status](#status).

---

## The problem

Most teams already scan their infrastructure code. A tool runs in CI, says "pass", and the change gets deployed.

But ask later *"prove that the change we deployed is the one that passed the checks"* and usually all you have is "trust us, it's in the CI logs". Nothing ties the check to the exact change that went live.

And there's a quieter problem: a check that silently looked at nothing looks exactly like a check that passed.

Kai is built around those two gaps.

---

## Kai in one picture: a building inspection

| In Kai | In a building inspection |
|---|---|
| `tfplan` | the real blueprint the builders will follow |
| `plan.json` | the photocopy the inspector reads |
| policies | the building code |
| verdict | approved or rejected |
| attestation | the stamped certificate, with the blueprint's serial number on it |
| CI signing identity | the inspector's official seal |
| `kai verify` | the site manager checking the certificate matches the blueprint before anyone builds |

A normal scanner is an inspector who says "looks fine!" and walks off. Kai's intended design adds a signed certificate tied to *that exact blueprint*. The planned verification step is meant to detect a swapped plan, invalid signature or receipt that does not apply to the current change.

---

## How it is designed to work

![Kai architecture: plan-time policy gate with verifiable verdicts](docs/kai-architecture.png)

The diagram follows one change from pull request to apply. The main idea is simple: do not trust a file just because another CI job produced it. Check it again before using it.

1. **Review the change.** A pull request can change the infrastructure, the policies, and the workflow, so none of it is trusted automatically. Reviews and code owners decide what reaches protected `main`. Only approved policies from `main` can produce an apply-eligible verdict.
2. **Make the plan.** The plan job creates two versions of the same change: `tfplan`, the file Terraform applies, and `plan.json`, the readable copy the policies check. It records a SHA-256 hash of each one. A hash is the file's fingerprint, so any later change to the file produces a different fingerprint. The binary plan stays in restricted storage because it can contain secrets.
3. **Check the plan.** `kai eval` recomputes the hashes and regenerates `plan.json` from `tfplan`. This stops someone pairing a dangerous binary plan with a harmless JSON copy. The approved policies then decide what passes, what fails, and what is impossible to verify.
4. **Stamp the verdict.** `kai attest` creates a signed receipt called an attestation. It contains the plan fingerprints, the exact policy bundle used, the verdict, and what the policies checked. Sigstore proves which GitHub workflow signed it, and Rekor keeps a public record of the signing event. The receipt contains fingerprints, not the private plan itself.
5. **Check the receipt before building.** `kai verify` checks the signature, the signing workflow, the policy bundle, the verdict, and the attestation's age. Most importantly, it hashes the local `tfplan` again and compares that fingerprint with the one in the receipt. A swapped plan or an old receipt will not match.
6. **Apply the same plan.** Only after those checks pass does `kai apply` run Terraform on the exact `tfplan` that was just verified.

The **red arrows** are trust boundaries. They show where a file or decision passes from one place to another and has to be checked again.

Three jobs that are easy to mix up:

- **The policy decides whether the change passes.**
- **The hash proves the plan is still the same file.**
- **The signature proves which CI identity approved it.**

Today only the checking step exists, as Conftest plus a Rego policy. The rest is being built in order.

---

## What makes it different

- **It reads the plan, not just the code.** The plan is what will actually happen, after variables and modules are resolved.
- **It is designed to look at what changes.** Turning encryption off or deleting a protected bucket is a risk on its own, even if the end state looks fine. P3 will address security regressions.
- **It refuses to pass what it can't see.** If a value is "known after apply", Kai marks it unverifiable instead of quietly passing it. Undefined is not false. (Learned that one the hard way ಠ_ಠ)
- **It checks itself.** If a policy should have checked something and checked nothing, that is an error, not a pass.
- **Verifiable verdicts are planned.** The intended Sigstore-based receipt binds a verdict to the exact plan and policy bundle. Signing and verification are not implemented yet.

Kai is not trying to out-count other scanners. Checkov, Trivy and friends have hundreds of rules. Kai is meant to run alongside them and add the part they don't: proof.

---

## Status

**Works today**
- [x] Terraform plan to `plan.json`, offline with mock credentials
- [x] P1: effective S3 exposure across bucket policies, ACLs, ownership controls and public access blocks
- [x] P2: fail closed on security-relevant values unknown until apply, with protected and warn modes
- [x] P5: coverage guard comparing an independent inventory with actual policy evaluation
- [x] P1 fixtures: bad gives 6 failures, good gives 0
- [x] P2 fixtures: bad gives 2 unverifiable failures in protected mode, good gives 0
- [x] P5 fixtures: synthetic edge cases for empty, unsupported, uncovered, and empty-allowed plans
- [x] Threat model: [THREAT_MODEL.md](THREAT_MODEL.md)

**Next**
- [ ] Coverage floor and mutation testing
- [ ] `kai eval` CLI with structured output
- [ ] Signing, `kai verify` and the apply gate in GitHub Actions
- [ ] P3: security regressions in the plan diff
- [ ] P4: IAM privilege escalation grants
- [ ] Terraform and OpenTofu parity

---

## Try it

You need Terraform (or OpenTofu) and Conftest.

Run all three policies together. Passing repeated `--namespace` flags makes Conftest evaluate P1, P2, and P5 in the same command, so a policy cannot silently pass by running only one namespace. Conftest does not load JSON from the policy directory, so pass the independent inventory with `--data`:

```bash
# should report 8 failures: 6 from kai.s3 and 2 from kai.unknowns
conftest test \
  --namespace kai.s3 \
  --namespace kai.unknowns \
  --namespace kai.meta.coverage_guard \
  --data policies/inventory.json \
  -p policies \
  fixtures/s3_exposure/good/plan.json \
  fixtures/s3_exposure/bad/plan.json \
  fixtures/unknowns/good/plan.json \
  fixtures/unknowns/bad/plan.json
```

P5 does not repeat P1 or P2 findings. It reports only coverage errors and warnings, so the combined bad run still has the same 8 findings.

Focused runs during development:

```bash
# P1 only: should report 6 failures on bad, 0 on good
conftest test --namespace kai.s3 fixtures/s3_exposure/bad/plan.json -p policies
conftest test --namespace kai.s3 fixtures/s3_exposure/good/plan.json -p policies

# P2 only protected mode: should report 2 unverifiable failures on bad, 0 on good
conftest test --namespace kai.unknowns fixtures/unknowns/bad/plan.json -p policies
conftest test --namespace kai.unknowns fixtures/unknowns/good/plan.json -p policies

# P2 optional warn mode: reports warnings, exits 0 unless --fail-on-warn is passed
conftest test --namespace kai.unknowns --data fixtures/unknowns/warn-mode.json fixtures/unknowns/bad/plan.json -p policies

# P5 only: check coverage on a passing P1 plan
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json -p policies fixtures/s3_exposure/good/plan.json

# P5 synthetic edge fixtures
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json -p policies fixtures/coverage/empty/plan.json
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json --data fixtures/coverage/empty-allowed.json -p policies fixtures/coverage/empty/plan.json
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json -p policies fixtures/coverage/unsupported/plan.json
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json -p policies fixtures/coverage/malformed-resource/plan.json
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json --data fixtures/coverage/empty-allowed.json -p policies fixtures/coverage/missing-resource-changes/plan.json
conftest test --namespace kai.meta.coverage_guard --data policies/inventory.json -p policies fixtures/coverage/uncovered/plan.json
```

These commands cover P5's edge cases: empty plan with changes expected (failure), empty plan allowed by config (warning, exit 0, not a verified pass), unsupported format (failure), malformed resource entry (failure), missing `resource_changes` even when empty plans are allowed (failure), and a plan with no in-scope resource (warning, exit 0, not a verified pass).

Do not use a single focused namespace as the full gate. For example, P1 alone passes the P2 bad plan because that plan has no bucket resources, while the combined command catches the two unverifiable values. P5 alone checks coverage, not whether a policy found a violation. Conftest does not enforce that the full set of namespaces is present: omitting `--namespace kai.meta.coverage_guard` skips the coverage guard entirely, so a coverage gap can pass.

P2 protected mode is the default. If the mode setting is missing or not one of `protected` or `warn`, P2 stays in protected mode. The mode lives in policy data, so the future CLI must include that data in the signed policy bundle digest. The P5 inventory is also policy data and must be in that digest.

### What P2 checks

P2 only inspects a declared list of security-relevant attribute paths, such as IAM and S3 policy documents, public access block flags, S3 ACLs and versioning status, security group ingress, and encryption flags. A create, update, or replace is reported as unverifiable when `after_unknown` is `true` at, above, or under one of those paths. A missing, null, or malformed `after_unknown` block is also unverifiable, because the plan is hiding whether anything was unknown. Deletes and no-ops are not evaluated.

An empty `after_unknown: {}` only means Terraform declared no unknown values for that resource. It does not prove that a declared attribute exists, is configured, or is safe. Known unsafe values and missing safeguards still need their own checks. P1 handles S3 exposure; other coverage is listed below.

Messages name only the resource address, attribute path, reason, and policy name. They never include plan values, policy documents, or secret contents.

Known gaps in P2:

- P2 does not prove a declared attribute exists or is safe. It only reports values the plan marks unknown. Missing attributes and unsafe known values need separate checks.
- Resource types and attribute paths outside the declared list can still be unknown and pass P2.
- Deprecated inline `aws_s3_bucket` fields (`acl`, `versioning`, and similar) are not declared because Terraform marks them unknown even when unset. Use the separate ACL, policy, versioning, and encryption resources. P1 still handles known inline ACLs.
- Inline `inline_policy` fields on `aws_iam_role`, `aws_iam_user`, and `aws_iam_group` are not declared for the same reason. Use `aws_iam_role_policy`, `aws_iam_user_policy`, or `aws_iam_group_policy`.
- Only `versioning_configuration.*.status` is declared for bucket versioning. An unknown `mfa_delete` alone is not flagged.
- A security group with no explicit ingress block can show `ingress` as unknown and will be reported unverifiable in protected mode. That is fail-closed behavior, not a crash.
- Deleted or replaced security-critical resources are P3's job. P2 does not score change risk.

### What P5 checks

P5 (`kai.meta.coverage_guard`) compares an independent inventory, `policies/inventory.json`, with the plan and with each policy's reported `evaluated` set. The inventory declares expected check ids, policy namespaces, packages, resource types, and actions for P1 and P2.

- P1 and P2 derive `evaluated` from the per-resource evaluation functions that actually run their checks, not from their resource selection helpers. If a check function is removed or stops producing an evaluation, the resource is missing from `evaluated` instead of still being counted.
- Each policy must expose valid sets for `evaluated`, `deny`, `warn`, and `unverifiable`. A missing or malformed output is an `error`, never a zero count. P1 exposes empty `warn` and `unverifiable` sets to satisfy the same contract as P2.
- Before scope matching, P5 validates the plan shape: the plan must be a JSON object, have a supported `format_version` major version 1, contain a `resource_changes` array, and every entry must have non-empty `address` and `type` strings plus a `change` object with a non-empty `actions` array of non-empty strings. Missing `resource_changes`, non-array `resource_changes`, and malformed entries are errors independently of inventory scope.
- P5 computes in-scope resources from the inventory and checks for missing evaluated resources (`coverage_gap`), evaluated resources outside inventory scope (`error`), and a missing or invalid `evaluated` output (`error`).
- Missing, empty, malformed, incomplete, duplicate, unknown, or namespace-mismatched inventory entries fail closed. P5 also has a fixed required package list, so an inventory that drops P1 or P2 is an error, not a pass.
- An empty plan fails when changes are expected. `data.kai.coverage_config.expect_changes: false` allows an explicitly present, valid empty `resource_changes` array, but the plan verdict is `not_applicable` with a warning, not a verified pass. A missing `resource_changes` field is still an error when empty plans are allowed.
- An unsupported or missing plan `format_version` major version is an error.
- Replacements are evaluated in both action orders, `["delete", "create"]` and `["create", "delete"]`.

P5 exposes per-check records in `coverage` and a plan-level `summary` with `verdict`, `blocking`, `ci_continue`, counts, and error messages. Read them with `opa eval` (OPA, unlike Conftest, loads `inventory.json` from the `-d policies` directory):

```bash
opa eval -d policies -i fixtures/s3_exposure/good/plan.json 'data.kai.meta.coverage_guard.summary' --format pretty
```

Per-check statuses are `pass`, `not_applicable`, `warning`, `unverifiable`, `violation`, `coverage_gap`, and `error`. The plan verdict is `error` for inventory, plan, policy output, or coverage gap errors; `fail` for a policy finding; `unverifiable`; `warning`; `pass`; or `not_applicable`. A warning or unverifiable result is never a verified pass. `blocking` and `ci_continue` are separate from the verdict: protected-mode unverifiable blocks, while warn-mode unverifiable still has verdict `unverifiable` but allows CI to continue. `not_applicable` also allows CI to continue but is only a warning.

Right now `conftest test` exits 1 on P5 errors because Conftest has no exit code 2 for policy failures. The future `kai eval` CLI will map P5 plan errors to exit 2. P5 messages include only check ids, policy namespaces, counts, and resource addresses, never raw plan values.

Known gaps in P5:

- The inventory covers only declared checks. Resource types outside every inventory entry are not checked and produce a `not_applicable` warning.
- P5 trusts each policy's reported `evaluated` set. It catches accidental partial or broken evaluation, not a policy deliberately written to lie about what it evaluated. Policy review, tests, mutation testing, and bundle signing are still required.
- The inventory and required package list must be updated together when a new policy is added and must be included in the signed policy bundle digest later.
- Conftest only runs the namespaces and data files the caller passes. If `--namespace kai.meta.coverage_guard` is omitted, P5 does not run at all and a coverage gap can pass. If P5 runs without `--data policies/inventory.json`, it fails closed. The future `kai eval` CLI must load and enforce the complete required bundle itself, including every required policy namespace, the inventory, and policy configuration data. It must not rely on users remembering flags.
- Conftest exits 1, not 2, on P5 errors until the CLI exists.

Regenerate a fixture plan yourself. It runs offline with mock credentials, so nothing gets created anywhere:

```bash
cd fixtures/s3_exposure/good
terraform init
terraform plan -out tfplan
terraform show -json tfplan > plan.json
rm tfplan
```

The same steps work for `fixtures/unknowns/good` and `fixtures/unknowns/bad`. Never run `terraform apply` on the fixtures.

---

## Security model

Who Kai defends against, where it draws its trust boundaries and what it deliberately does not cover are all in [THREAT_MODEL.md](THREAT_MODEL.md).

Short version: Kai guards the path from pull request to apply. It does not watch your live cloud, catch console changes, or replace secret and dependency scanners.

---

## Why I'm building this

I'm an offensive security person learning the DevSecOps side, and I wanted a project that forced me to think properly about trust. I'm writing up the whole journey:

- [I Built a Gate That Blocks Bad Infra Before It Ships](https://0x5h4q.github.io/cloud%20security/devsecops/policy-as-code-gate/)
- [The Pass That Checked Nothing](https://0x5h4q.github.io/cloud%20security/devsecops/the-pass-that-checked-nothing/)

---

## Who

Built by **0x5h4q** · [0x5h4q.github.io](https://0x5h4q.github.io)

## License

Licensed under [Apache-2.0](LICENSE). Copyright 2026 **0x5h4q**.
