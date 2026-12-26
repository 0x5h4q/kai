# Kai Threat Model

Kai judges a Terraform or OpenTofu plan before apply and signs the verdict. The security goal is simple: only the exact plan that passed the approved policies should reach apply. This is the target model for v1. The current code has the P1 S3 exposure policy, the P2 unknown-value policy, and the P5 coverage guard, each with fixtures; the verification controls below are not implemented yet.

## Assets

| Asset | What compromise means |
| --- | --- |
| Binary `tfplan` | Tampering: a different change is applied than the one that passed. Information disclosure also matters because plans can contain secrets. |
| `plan.json` | Tampering: the readable input Kai checks is doctored or does not match the binary plan. |
| Policy bundle | Tampering or fail-open behavior: rules are swapped, quietly weakened, or made to evaluate nothing. |
| Policy inventory | Tampering: expected checks are removed or narrowed so a broken policy appears fully covered. This data must be covered by the signed policy bundle digest. |
| Policy configuration data | Tampering: P2 protected mode is downgraded to warn so unverifiable plans stop blocking. This data must be covered by the signed policy bundle digest. |
| Verdict and attestation | Spoofing or replay: a pass is forged, or an old pass is reused for another plan. The signed plan hashes prevent reuse. |
| CI signing identity | Spoofing: a compromised identity signs bad verdicts that look legitimate. |

## Adversaries

I assume strong attackers.

- **Malicious PR author:** can change anything in the repo, including Terraform, policies, and workflows. Apply eligibility requires an attestation from protected `main`, an approved policy bundle digest, and code-owner review for policy and workflow changes. PR attestations never qualify.
- **Compromised CI step:** can read or modify anything on its runner and can sign if it reaches the signing job. Separate jobs, pinned actions, least privilege, and signing permission only in the attest job reduce this risk. Compromise inside that job remains a limitation; isolated builders are later SLSA L3 work.
- **Plan-swapper:** can reach CI artifacts and the runner filesystem. `kai verify` recomputes the binary plan hash immediately before apply, so a swap fails unless the attacker can also produce a valid signature.

Someone with direct cloud admin access who bypasses the pipeline is out of scope.

## Trust boundaries

1. **PR to protected `main`:** every PR is untrusted, including policies and workflows. Branch protection, required review, and code owners establish trust. Only protected-main attestations are apply-eligible.
2. **Plan job to artifact storage:** storage is untrusted after the job ends. The plan job records SHA-256 hashes of both plan forms as outputs. Artifacts are restricted, and `tfplan` is never public.
3. **Artifacts to evaluate and sign:** downloads are untrusted. The job compares their hashes with the plan-job outputs and regenerates `plan.json` from `tfplan` rather than trusting the uploaded JSON. Policies, the P5 inventory, and policy configuration data come from `main` and receive a fresh bundle digest. The evaluation entrypoint must enforce the complete required bundle rather than a caller-selected subset of namespaces or data files. Errors and unknowns fail closed, with protected mode as the default. Only this job can sign.
4. **Verify to apply:** the attestation and incoming `tfplan` are untrusted. `kai verify` checks the signature, pins the Kai workflow on `main` and GitHub's OIDC issuer, accepts only the new bundle format, matches the local plan hash to the signed subject, requires a passing verdict, and checks the policy allowlist and freshness. `kai apply` then applies that exact file. Terraform's stale-plan check covers state freshness.

## Non-goals

Kai does not detect runtime drift, console changes, or anything else outside the plan. It complements CSPM rather than replacing it. It also does not cover:

- Direct cloud-admin changes that bypass the pipeline.
- Secret, dependency, or SBOM scanning; TruffleHog and Trivy are separate gates.
- Deciding whether values unknown until apply are safe. Kai marks them unverifiable and fails closed.
- Proving infrastructure secure. An attestation proves what was checked and passed, not that the rules are complete.
- Full rule coverage. v1 deliberately has five fixture-tested and mutation-tested policies: P1 cross-resource reasoning, P2 unknowns, P3 diff-aware risk, P4 IAM attack paths, and P5 self-checking. Breadth comes from Checkov or Trivy alongside Kai and from the pluggable policy folder, not a rule-count race.
- Compromise inside the signing job itself.
- Malicious Terraform providers or a compromised Terraform binary. Kai trusts the plan producer.
- Clouds other than AWS in v1. Azure is planned for v2.

## Unknown values and sensitive data (P2)

P2 `kai.unknowns` treats a security-relevant value that Terraform only knows after apply as unverifiable. Unverifiable means not proven safe and not proven dangerous.

- P2 checks only a declared list of security-relevant attribute paths, including IAM and S3 policy documents, S3 ACLs, public access block flags, bucket versioning status, security group ingress, and encryption flags.
- Create, update, and replace changes are evaluated. Deletes and no-ops are skipped because they do not produce a planned after-state to check.
- `after_unknown` true at, above, or below a declared path marks that path unverifiable. A missing, null, malformed, or otherwise non-object `after_unknown` block marks every declared path for that resource unverifiable.
- An empty `after_unknown` object only means Terraform declared no unknown values for that resource. It does not prove a declared attribute exists, is configured, or is safe. Known unsafe values and missing safeguards still need their own checks.
- Protected mode is the default and emits blocking failures. Warn mode emits warnings and does not block. Missing or invalid mode configuration falls back to protected.
- Structured unverifiable records and policy messages contain only the policy name, resource address, attribute path, reason code, and mode. They never interpolate raw plan values, policy document contents, or secrets.
- When the CLI and attestation exist, the attestation must carry only digests, verdicts, policy bundle digests, coverage, safe metadata, and these safe messages. It must not carry raw plan contents or secret values.

Known P2 limits:

- P2 does not prove a declared attribute exists or is safe. It only reports unknown values. Missing attributes and unsafe known values need separate checks.
- Undeclared resource types and attribute paths can still be unknown and pass P2. P5 does not make undeclared paths known; it checks that declared checks actually evaluated their inventory scope.
- Deprecated inline `aws_s3_bucket` fields are not declared because Terraform marks them unknown even when unset. Use the separate ACL, policy, versioning, and encryption resources. P1 still evaluates known inline ACLs.
- Inline `inline_policy` fields on `aws_iam_role`, `aws_iam_user`, and `aws_iam_group` are not declared for the same reason.
- Bucket versioning checks only `versioning_configuration.*.status`; an unknown `mfa_delete` alone is not flagged.
- A security group with no explicit ingress block can mark `ingress` unknown and fail closed as unverifiable.
- P2 mode comes from policy data. Until the CLI signs policy configuration data with the policy bundle, anything that can change the CI data directory can downgrade protected mode to warn.
- The warning mode is not a way to ignore a known exposure. P1 still reports violations independently of P2 mode.

## Coverage guard and inventory (P5)

P5 `kai.meta.coverage_guard` checks whether each expected policy check actually evaluated the resources it declares. It is a runtime self-check, not a replacement for tests, mutation testing, or policy review.

- `policies/inventory.json` is an independent declaration of expected check ids, policy namespaces, packages, resource types, and actions.
- P1 and P2 report an `evaluated` set derived from their per-resource evaluation functions, not from their selection helpers.
- Each policy must expose valid sets for `evaluated`, `deny`, `warn`, and `unverifiable`. Missing or malformed outputs are errors, not zero counts. P1 exposes empty `warn` and `unverifiable` sets to satisfy the same output contract as P2.
- Before scope matching, P5 validates the plan shape: the plan must be a JSON object, have a supported `format_version` major version 1, contain a `resource_changes` array, and every entry must have non-empty `address` and `type` strings plus a `change` object with a non-empty `actions` array of non-empty strings. Missing or non-array `resource_changes` and malformed entries are errors independently of inventory scope.
- P5 compares plan resources in inventory scope with each policy's `evaluated` set. Missing resources produce a `coverage_gap`. Evaluated resources outside inventory scope, missing or invalid `evaluated` output, findings without in-scope resources, and missing, empty, malformed, incomplete, duplicate, unknown, or namespace-mismatched inventory entries fail closed.
- P5 keeps a fixed required package list so an inventory that silently drops P1 or P2 fails with an error instead of passing.
- An empty plan fails when changes are expected. `expect_changes: false` allows an explicitly present, valid empty `resource_changes` array, but the verdict is `not_applicable` with a warning, not a verified pass. A missing `resource_changes` field is still an error when empty plans are allowed. An unsupported or missing plan format major version is an error.
- Replacements are evaluated in both action orders, `delete/create` and `create/delete`.
- Per-check statuses are `pass`, `not_applicable`, `warning`, `unverifiable`, `violation`, `coverage_gap`, and `error`. Plan verdict, `blocking`, and `ci_continue` are separate fields. Warning and unverifiable outcomes are never verified passes. Protected-mode unverifiable blocks; warn-mode unverifiable still reports `unverifiable` but allows CI to continue.
- P5 messages contain only check ids, policy namespaces, counts, and resource addresses. They never contain raw plan values.

Known P5 limits:

- P5 verifies declared checks against the inventory. Resource types outside the inventory are not checked and can produce a `not_applicable` warning.
- P5 trusts each policy's reported `evaluated` set. It catches accidental broken or partial evaluation, not a policy deliberately written to lie. Policy review, tests, mutation testing, and signed bundle integrity remain required.
- Inventory completeness is a maintainer responsibility. A new policy must be added to both `inventory.json` and P5's required package list. The inventory must be part of the signed policy bundle digest; until then, anyone who can modify CI policy data can weaken coverage declarations.
- `conftest test` runs only the namespaces and data files the caller supplies. Omitting `--namespace kai.meta.coverage_guard` bypasses P5 completely, so a coverage gap can pass. Omitting the inventory data fails closed only when P5 actually runs. The future `kai eval` CLI must load and enforce the complete required bundle, including every required policy namespace, the inventory, and policy configuration data. It must fail closed when any required part is absent and must not trust the caller to remember flags.
- `conftest test` exits 1 on P5 errors and cannot produce exit 2. The future CLI must map P5 plan errors to exit 2.

## Current implementation limitations

- P1 joins buckets with their exposure controls and reports missing or degraded protection. P5 checks that P1 and P2 report evaluation for their declared inventory scope.
- Deleting a public access block is reported by P1 as a protection gap; full diff-aware regression scoring is P3.
- Values unknown until apply are reported by P2 as unverifiable and block by default; they are not proven safe or dangerous.
- Coverage floor, mutation testing, and CI integration are still planned. Conftest exits 1, not 2, on policy failures.
- The verification controls (CLI, signing, `kai verify`, apply gate) are not implemented yet.
