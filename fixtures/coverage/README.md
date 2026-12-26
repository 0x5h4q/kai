# Coverage guard fixtures

These plans are small synthetic inputs for P5 edge cases. They are not real
Terraform plans. The real good and bad plans for P1 and P2 stay under
`fixtures/s3_exposure/` and `fixtures/unknowns/`.

- `empty/plan.json`: zero `resource_changes`. Fails closed when changes are
  expected, and is a warning rather than a verified pass when
  `empty-allowed.json` sets `expect_changes: false`.
- `unsupported/plan.json`: an unsupported plan format major version.
- `uncovered/plan.json`: one resource type that no policy in the inventory
  covers. The plan verdict is `not_applicable`, not a verified pass.
- `empty-allowed.json`: P5 data that allows an empty plan.
