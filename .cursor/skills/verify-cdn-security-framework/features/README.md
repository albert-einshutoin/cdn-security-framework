# CDN Security Framework verification feature map

Each feature file maps a user-facing capability to one script in `../scripts/` and lists the exact PASS/FAIL lines that script prints when the product behaves as documented. The product is the source of truth. If a script disagrees with the product, fix the script and this map, not the product.

## Baseline preconditions

- Working directory: repository root (`cd "$(git rev-parse --show-toplevel)"`)
- `npm ci` done, `VERIFY_DIR` and `EDGE_ADMIN_TOKEN` exported (see SKILL.md "Launch")

## Running

| Feature | Command (from repo root) |
|---|---|
| [Build](./build.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-build.sh` |
| [CLI init](./cli-init.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-init.sh` |
| [Policy lint](./policy-lint.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-lint.sh` |
| [Edge build](./edge-build.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-edge-build.sh` |
| [Doctor](./doctor.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-doctor.sh` |
| [OpenAPI and contract drift](./openapi-contract.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-openapi.sh` |
| [Determinism](./determinism.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-determinism.sh` |
| [Test suites](./test-suites.md) | `bash .cursor/skills/verify-cdn-security-framework/scripts/verify-suites.sh [suite ...]` |

## Proof standards

- A check prints PASS only after asserting the property in its name. Security behavior is checked by running the generated edge code on synthetic requests and reading the status, whether the origin was reached, and the response headers. A grep of generated source does not count.
- Error paths assert the exit code and the product's message, not just a nonzero exit.
- Every check that blocks or rejects has a paired check that allows, so a handler that rejects everything fails.
- Outputs go to `$VERIFY_DIR/outputs/<feature>/`, which each run empties first. Policies under `policy/` are copied before they are modified. Temp writes go under `$VERIFY_DIR/tmp`, because `harness.sh` sets `TMPDIR` there. Cleanup in SKILL.md states what a run may write in the repository and how to remove it.

## Feature entry contract

Each feature file has an H1 title, one behavior paragraph, sub-features, user entry points, the verification procedure (command and expected output), and gotchas.

## Not covered

- Deploying to real CloudFront or Cloudflare, and Terraform apply of the generated `infra/*.tf.json`
- npm suites outside `verify-suites.sh`, such as `test:impact-smoke` (neither `test:ci` nor `test:all` runs it), benchmarks, `advisory check` (needs network), and the opt-in auth/cache model gate in AGENTS.md
- Release and publish workflows

## Maintenance

When product behavior changes, update the script check and the expected lines in the feature file together, rerun the script, and paste its real output.
