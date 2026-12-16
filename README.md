# Kai

![Status: Phase 0 complete](https://img.shields.io/badge/status-phase%200%20complete-brightgreen)
![Policies: 1 of 5](https://img.shields.io/badge/policies-1%20of%205-orange)
![Terraform: plan only](https://img.shields.io/badge/terraform-plan%20only-7B42BC?logo=terraform)
![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)

**A policy gate for Terraform and OpenTofu that gives you proof, not just a pass or fail.**

Kai checks what an infrastructure change will actually do *before* it is deployed, blocks the risky ones, and (soon) signs the verdict so anyone can verify later that what got deployed is exactly what passed.

> **Status: early.** Phase 0 is done. One policy and its test fixtures work today. Everything else below is the plan, built in order. See [Status](#status).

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

A normal scanner is an inspector who says "looks fine!" and walks off. Kai is an inspector who stamps a certificate tied to *that exact blueprint*. Nobody can swap the blueprint afterwards, forge the stamp, or reuse an old certificate for a new building.

---

## How it works

![Kai architecture: plan-time policy gate with verifiable verdicts](docs/kai-architecture.png)

Today only the checking step exists, as Conftest plus a Rego policy. The rest is being built in order.

---

## What makes it different

- **It reads the plan, not just the code.** The plan is what will actually happen, after variables and modules are resolved.
- **It looks at what changes.** Turning encryption off or deleting a protected bucket is a risk on its own, even if the end state looks fine.
- **It refuses to pass what it can't see.** If a value is "known after apply", Kai marks it unverifiable instead of quietly passing it. Undefined is not false. (Learned that one the hard way ಠ_ಠ)
- **It checks itself.** If a policy should have checked something and checked nothing, that is an error, not a pass.
- **Anyone can verify its verdicts.** Signed with Sigstore (keyless, through GitHub OIDC) and bound to the exact plan and the exact policies that ran.

Kai is not trying to out-count other scanners. Checkov, Trivy and friends have hundreds of rules. Kai is meant to run alongside them and add the part they don't: proof.

---

## Status

**Works today**
- [x] Terraform plan to `plan.json`, offline with mock credentials
- [x] First policy: S3 Block Public Access (fails when any of the 4 flags is off)
- [x] Good and bad fixtures: bad gives 4 failures, good gives 0
- [x] Threat model: [THREAT_MODEL.md](THREAT_MODEL.md)

**Next**
- [ ] P1: effective S3 exposure across bucket policy, ACLs and Block Public Access
- [ ] P2: fail closed on values unknown until apply
- [ ] P5: error when a policy evaluated nothing
- [ ] Policy tests, coverage and mutation testing
- [ ] `kai eval` CLI with structured output
- [ ] Signing, `kai verify` and the apply gate in GitHub Actions
- [ ] P3: security regressions in the plan diff
- [ ] P4: IAM privilege escalation grants
- [ ] Terraform and OpenTofu parity

---

## Try it

You need Terraform (or OpenTofu) and Conftest.

Run the current policy against both fixtures:

```bash
# should report 4 failures
conftest test fixtures/s3_exposure/bad/plan.json -p policies

# should report 0 failures
conftest test fixtures/s3_exposure/good/plan.json -p policies
```

Regenerate a fixture plan yourself. It runs offline with mock credentials, so nothing gets created anywhere:

```bash
cd fixtures/s3_exposure/good
terraform init
terraform plan -out tfplan
terraform show -json tfplan > plan.json
rm tfplan
```

Never run `terraform apply` on the fixtures.

---

## Security model

Who Kai defends against, where it draws its trust boundaries and what it deliberately does not cover are all in [THREAT_MODEL.md](THREAT_MODEL.md).

Short version: Kai guards the path from pull request to apply. It does not watch your live cloud, catch console changes, or replace secret and dependency scanners.

---

## Why I'm building this

I'm an offensive security person learning the DevSecOps side, and I wanted a project that forced me to think properly about trust. I'm writing up the whole journey: [Part 1: I Built a Gate That Blocks Bad Infra Before It Ships](https://0x5h4q.github.io/cloud%20security/devsecops/policy-as-code-gate/).

---

## Who

Built by **0x5h4q** · [0x5h4q.github.io](https://0x5h4q.github.io)

## License

Licensed under [Apache-2.0](LICENSE). Copyright 2026 **0x5h4q**.
