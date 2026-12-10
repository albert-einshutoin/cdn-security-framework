# OpenAPI and contract drift

`openapi inspect` summarizes an OpenAPI contract. `openapi generate-policy` writes a review-only policy candidate and a `.meta.json` sidecar. `contract diff` compares a contract with the effective policy for a target and reports findings with `ruleId`, `severity`, `route`, `expected` and `actual`. It exits 1 when a finding reaches `--fail-on` (default `error`) and 2 on a usage or input error.

## Sub-features

- `openapi-inspect`: `examples/openapi/openapi.yaml` has 5 operations
- `openapi-generate`: `--profile balanced --out candidate.yml` writes `candidate.yml` and `candidate.meta.json`, and the candidate lints clean
- `contract-findings`: the candidate sets one `allow_methods` list for every route from all the methods the spec declares (`GET`, `POST`), so it allows POST on GET-only routes. `contract diff` therefore reports `SC-EXPOSURE-001` ("Policy allows undeclared methods on a declared route") with `actual.extraMethods: ["POST"]` on `/health` and exits 1
- `contract-usage`: a missing `--target` exits 2

## User entry points

- `npx cdn-security openapi inspect --input <spec>`
- `npx cdn-security openapi generate-policy --input <spec> --profile <name> --out <candidate.yml>`
- `npx cdn-security contract diff --openapi <spec> --policy <policy> --target aws|cloudflare [--format text|json|sarif|github-summary] [--fail-on error|warning|never]`
- `npm run test:drift` compares compiled edge and infra output with `tests/golden/` (in `test:ci`). It does not exercise OpenAPI or `contract diff`.

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-openapi.sh; echo "exit=$?"
```

Expected output (exit 0):

```
PASS: openapi inspect exits 0 and counts the example's 5 operations
PASS: openapi generate-policy writes candidate.yml and candidate.meta.json
PASS: generated candidate passes policy-lint
PASS: contract diff exits 1 and reports SC-EXPOSURE-001 (extra POST) on GET-only /health
PASS: contract diff without --target is a usage error (exit 2)
SUMMARY: 5 pass, 0 fail, 0 skip
```

## Gotchas

- `generate-policy` requires `--profile`. `contract diff` requires `--target`. There is no `contract --openapi` shorthand.
- Inputs and outputs must be inside `--workspace-root` (default `.`). The script copies the spec into `$VERIFY_DIR/outputs/openapi/` and runs there.
- A hand-written policy fixture must pass the schema (`request` and `response_headers` are required), or `contract diff` fails with `CONTRACT_DIFF_POLICY_INVALID` before comparing anything.
