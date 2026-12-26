# Kai Threat Model

Kai judges a Terraform or OpenTofu plan before apply and signs the verdict. The security goal is simple: only the exact plan that passed the approved policies should reach apply. This is the target model for v1. The current code has the P1 S3 exposure policy and the P2 unknown-value policy, each with good/bad fixtures; the verification controls below are not implemented yet.

## Assets

| Asset | What compromise means |
| --- | --- |
| Binary `tfplan` | Tampering: a different change is applied than the one that passed. Information disclosure also matters because plans can contain secrets. |
| `plan.json` | Tampering: the readable input Kai checks is doctored or does not match the binary plan. |
| Policy bundle | Tampering or fail-open behavior: rules are swapped, quietly weakened, or made to evaluate nothing. |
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
3. **Artifacts to evaluate and sign:** downloads are untrusted. The job compares their hashes with the plan-job outputs and regenerates `plan.json` from `tfplan` rather than trusting the uploaded JSON. Policies and policy configuration data come from `main` and receive a fresh bundle digest. Errors and unknowns fail closed, with protected mode as the default. Only this job can sign.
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
- Undeclared resource types and attribute paths can still be unknown and pass P2. P5's coverage guard is not built yet and would not make undeclared paths known by itself.
- Deprecated inline `aws_s3_bucket` fields are not declared because Terraform marks them unknown even when unset. Use the separate ACL, policy, versioning, and encryption resources. P1 still evaluates known inline ACLs.
- Inline `inline_policy` fields on `aws_iam_role`, `aws_iam_user`, and `aws_iam_group` are not declared for the same reason.
- Bucket versioning checks only `versioning_configuration.*.status`; an unknown `mfa_delete` alone is not flagged.
- A security group with no explicit ingress block can mark `ingress` unknown and fail closed as unverifiable.
- P2 mode comes from policy data. Until the CLI signs policy configuration data with the policy bundle, anything that can change the CI data directory can downgrade protected mode to warn.
- The warning mode is not a way to ignore a known exposure. P1 still reports violations independently of P2 mode.

## Current implementation limitations

- P1 now joins buckets with their exposure controls and reports missing or degraded protection, but P5's runtime coverage guard is still planned.
- Deleting a public access block is reported by P1 as a protection gap; full diff-aware regression scoring is P3.
- Values unknown until apply are reported by P2 as unverifiable and block by default; they are not proven safe or dangerous.
- The verification controls (CLI, signing, `kai verify`, apply gate) are not implemented yet.
