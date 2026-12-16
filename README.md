# Kai

Kai is a policy gate whose verdicts you can verify: it evaluates what a plan will change, refuses to pass what it cannot see, and signs a verdict bound to the exact plan and policy bundle, so only attested, passing plans get applied.

## Current status

Only the initial S3 public access policy and its known-good and known-bad Terraform fixtures exist. The other four policies, Kai CLI, attestation signing, verification, and apply gate have not been built yet.

## Run the fixture checks

Run these commands from the repository root.

The known-bad fixture must produce four failures and exit with status 1:

```sh
conftest test -p policies fixtures/s3_exposure/bad/plan.json
```

The known-good fixture must produce zero failures and exit with status 0:

```sh
conftest test -p policies fixtures/s3_exposure/good/plan.json
```

Both `plan.json` files were generated from real Terraform plans using mock credentials. No infrastructure was applied.
