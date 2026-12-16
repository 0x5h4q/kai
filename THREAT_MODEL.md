# Kai Threat Model

Kai judges a Terraform or OpenTofu plan before apply and signs the verdict. The security goal is simple: only the exact plan that passed the approved policies should reach apply. This is the target model for v1. The current code has the first S3 policy and good/bad fixtures; the verification controls below are not implemented yet.

## Assets

| Asset | What compromise means |
| --- | --- |
| Binary `tfplan` | Tampering: a different change is applied than the one that passed. Information disclosure also matters because plans can contain secrets. |
| `plan.json` | Tampering: the readable input Kai checks is doctored or does not match the binary plan. |
| Policy bundle | Tampering or fail-open behavior: rules are swapped, quietly weakened, or made to evaluate nothing. |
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
3. **Artifacts to evaluate and sign:** downloads are untrusted. The job compares their hashes with the plan-job outputs and regenerates `plan.json` from `tfplan` rather than trusting the uploaded JSON. Policies come from `main` and receive a fresh bundle digest. Errors and unknowns fail closed. Only this job can sign.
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

## Known limitations

The current single-resource S3 rule has three fail-open gaps:

| Gap | Planned fix |
| --- | --- |
| A bucket with no `aws_s3_bucket_public_access_block` matches nothing and passes. | **P1** joins buckets with their exposure controls and reports missing protection. **P5** catches a policy evaluating nothing despite in-scope resources. |
| Deleting that block leaves `change.after` null, so the current rule passes. | **P3** flags the security regression. **P1** also evaluates the exposed after-state. |
| A flag known only after apply is omitted from `after`, so comparison with `false` passes. | **P2** marks the value unverifiable and fails closed by default. |
