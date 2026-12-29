# CDN Security Framework

> **Languages:** English · [日本語](./README.ja.md)

[![CI](https://github.com/albert-einshutoin/cdn-security-framework/actions/workflows/policy-lint.yml/badge.svg)](https://github.com/albert-einshutoin/cdn-security-framework/actions/workflows/policy-lint.yml)
[![npm release](https://github.com/albert-einshutoin/cdn-security-framework/actions/workflows/release-npm.yml/badge.svg)](https://github.com/albert-einshutoin/cdn-security-framework/actions/workflows/release-npm.yml)
[![coverage ≥ 80%](https://img.shields.io/badge/coverage-%E2%89%A580%25%20lines-brightgreen)](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/.github/workflows/policy-lint.yml)
[![SLSA v1 provenance](https://img.shields.io/badge/SLSA-v1%20provenance-blue)](./docs/supply-chain.md)

CDN Security Framework turns a YAML policy into edge code and WAF configuration for AWS or Cloudflare.

**The 2.0 preview** compares declared OpenAPI operations with CDN policy. Use the orders example below to find a blocked operation and verify a fix.

## Try the published CLI (1.4.0)

With Node.js 20.17.0 or later and npm, build a policy for a static site. The block runs only if it can create a new directory. Your project's policy stays in place.

```bash
mkdir cdn-security-1.4-demo && (
  set -e
  cd cdn-security-1.4-demo
  npm init -y
  npm install --save-dev --save-exact cdn-security-framework@1.4.0
  ./node_modules/.bin/cdn-security init --platform aws --archetype spa-static-site
  ./node_modules/.bin/cdn-security build --target aws
)
```

Inside `cdn-security-1.4-demo/`, compare the schema 1 input `policy/security.yml` with the generated `dist/edge/viewer-request.js` and `dist/infra/waf-rules.tf.json`. The build runs locally. Running the same `init` again in that directory stops if the policy already exists.

## Preview 2.0 locally: catch a blocked API operation

An API team adds `POST /orders` alongside `GET /orders`. The policy still allows only `GET`. Run this from the root of the unpublished 2.0.0-rc.0 source checkout (Policy schema 2) with Node.js 24 and npm. For a supplied tarball, start with the [candidate verification guide](docs/quickstart.md).

```bash
npm ci
demo_dir=$(mktemp -d)
cp examples/github-actions/fixtures/policy.yml "${demo_dir:?}/policy.yml"
cat > "$demo_dir/openapi.yml" <<'YAML'
openapi: 3.1.0
info: {title: Orders, version: 1.0.0}
security: []
paths:
  /orders:
    get:  {responses: {'200': {description: OK}}}
    post: {responses: {'201': {description: Created}}}
YAML

check_orders() {
  node bin/cli.js contract diff --workspace-root "$demo_dir" --target aws \
    --openapi "$demo_dir/openapi.yml" --policy "$1" --fail-on error
}
check_orders "$demo_dir/policy.yml"
```

The command exits **1** with `ERROR SC-EXPOSURE-002 [deterministic] POST /orders Declared operation blocked by Policy`. The finding points to `/request/allow_methods` in the policy. To accept the new operation in this single-path demo, add `POST` to the policy's global method list and check the same OpenAPI file again in the same shell.

```bash
sed 's/allow_methods: \[GET\]/allow_methods: [GET, POST]/' \
  "$demo_dir/policy.yml" > "$demo_dir/reviewed.yml"
check_orders "$demo_dir/reviewed.yml"
```

The command now exits **0** with `Summary: total=0 error=0 warning=0 info=0 suppressed=0`. The method mismatch is resolved. The report still lists seven omitted or unknown comparisons.

## Product Surface and Release Status

**CDN Security Framework** is an **Application-aware Edge Security Compiler**.
It turns declared application intent and a reviewed security policy into
provider-specific edge and WAF artifacts. It does not reimplement a CDN, WAF,
bot-management service, or application authorization layer.

The product workflow is **Generate → Diff → Review → Apply**. Findings are
deterministic wherever the input is supported, and an omitted or unsupported
comparison is reported rather than guessed. OpenAPI, source analysis, policy,
and runtime evidence are separate truths; none is proof of the others.

The published version is **1.4.0 / Policy schema 1**. The **unpublished 2.0.0-rc.0 / Policy schema 2** requires explicit migration. H01 allows owner-reviewed AI walkthroughs in English and Japanese for 2.0.0. See the [candidate audit](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024) and [decision for the specific RC](https://github.com/albert-einshutoin/cdn-security-framework/issues/895). Publication requires separate approval.

### Capability status

This table includes unpublished additions to main since the technical baseline above.

| Capability | Status | Interface | Limit |
| --- | --- | --- | --- |
| OpenAPI inspect | Implemented | CLI/API | local refs only |
| OpenAPI policy candidate | Implemented | CLI/API | review-only; never auto-applied |
| OpenAPI↔Policy drift | Implemented | CLI/JSON/SARIF/GHA | no source needed |
| NestJS Source Analyzer core | Experimental/Implemented core | Programmatic | no app execution; metadata is not enforcement proof |
| Source-aware contract diff CLI | Planned v2.1 | — | — |
| Next.js advisory guard and diagnostics | Experimental / opt-in | Policy candidate and `advisory check` | guard for CVE-2025-29927 only, diagnostics for five other catalog entries |
| Cloudflare Free preflight | Experimental / opt-in | `compile-cloudflare-waf.js --cloudflare-free` | local limits and optional saved inventory only |
| Cloudflare Free static-site profile | Experimental / opt-in | `firewall.waf.cloudflare_static_site` | WAF only, requires `--cloudflare-free` |
| Cloudflare event review | Experimental / opt-in | `analyze --format cloudflare-events` | synthetic JSONL only, no automatic changes |
| Build output checks | Implemented | `doctor --out-dir <dir>` | checks both `edge/` and `infra/` under the selected directory |
| Auth/cache model verification (#1119) | Implemented bounded core | Internal harness | model-only; no deployed authentication proof |
| Auth/cache regression gate | Experimental / opt-in | Internal `scripts/auth-cache-regression.js` | compares AWS and Cloudflare model inputs at two commits outside product CI |
| Cloudflare artifact HTTP verification (#1123) | Implemented local MVP | Internal native HTTP harness | bound artifact/runtime; no live Cloud or AWS cache proof |
| Saved deployment evidence | Internal / experimental | Artifact receipts and Cloudflare WAF comparison | saved fixtures only, no live verification |
| Local Edge benchmark | Opt-in / development only | `npm run benchmark:edge:check` | local workerd timings and deny responses only |
| Runtime / Deployment Evidence (#534) | Planned beyond local and saved evidence | — | Phase B; release version not adopted |
| Policy Composition / Regression Guard (#536) | Planned | — | Phase D; release version not adopted |
| LSP/VS Code (#539) | Optional after GA | — | release version not adopted |

The bounded verifier implementations are on main and remain unpublished; they do not complete their parent phase Epics. Source-aware integration in `dev/2.1-source-aware` is separate from the standard main CLI. See [#1119](https://github.com/albert-einshutoin/cdn-security-framework/issues/1119), [#1123](https://github.com/albert-einshutoin/cdn-security-framework/issues/1123), and the [adoption order](docs/ROADMAP.md#4-version-release-train).

For the runnable paths, see the [OpenAPI integration guide](docs/openapi-integration.md),
[NestJS source analysis guide](docs/source-analysis-nestjs.md),
[CLI reference](docs/cli.md), and [Programmatic API](docs/programmatic-api.md).
The [version roadmap](./docs/ROADMAP.md) is the release-status source of truth.

The framework does not claim that a generated artifact is fully secure, that a
Guard or analyzer result proves runtime enforcement, or that an unsupported
provider control is available. Review generated candidates and provider
capability findings before applying them.

---

## Why This Framework Is Needed

Many CDN security setups suffer from issues such as:

* **Repeatedly hand-writing similar Edge rules** for each project
* **Fragmented design** across CloudFront vs Cloudflare
* Unclear **separation of responsibilities between WAF and Edge Functions**
* **Inconsistent initial security quality** depending on who implements it

This framework addresses these with **"policy-driven" + "runtime separation"**.

---

## Design Philosophy (Important)

### 1. Edge Is the "Front Line—Don't Let Attacks In"

* **Reduce the attack surface** before traffic reaches Origin or the app
* **Block obvious anomalies immediately**
* **Prevent accidents** through normalization and removal of unnecessary elements

### 2. Rules Are Written Declaratively (Policy)

* Do not edit CDN-specific code directly
* First write **human-readable policy**
* Then compile it into each CDN runtime

### 3. No Overlap with WAF

* **Functions / Workers**
  * Normalization, lightweight blocking, header injection
* **WAF**
  * Rate limiting, OWASP, Bot, CAPTCHA

> Edge Functions are the "upstream filter"; WAF is the "main defense"

---

## Supported CDN / Edge Runtimes

| Platform             | Support                          |
| -------------------- | -------------------------------- |
| AWS CloudFront       | Behavior / Policy design         |
| CloudFront Functions | Viewer Request / Response        |
| AWS Lambda@Edge      | Origin Request / Response       |
| Cloudflare           | CDN / Security Rules             |
| Cloudflare Workers   | Fetch Handler                    |

---

## Generated-edge performance: preliminary Cloudflare pilot

In a **2026-10-16 Cloudflare Workers Free pilot**, provider CPU p95 log-display values were **1–5 ms** across five selected workloads: normal forwarding, 256 regex rules with an approximately 8 KiB path, 64 KiB GraphQL, 1 MiB HMAC body signing, and RS256/JWKS authentication. The run started 8,809 client requests and retained 6,500 samples from completed measurement intervals.

These CPU values aggregate the whole pilot, including startup and warmup; their effective CPU sample counts and underlying precision are unverified. They are separate from the client timing samples. The run stopped when the **test gateway** hit its Free CPU limit on the no-op 1 MiB path, so the planned three runs did not complete. Qualification remains **INCONCLUSIVE**, with no production SLO or regression threshold established.

The [local benchmark](docs/benchmarks/cloudflare-edge-pilot.md) rerun was **INCONCLUSIVE** because the workerd version differed from calibration. The separate Cloudflare capture lacks complete per-request CPU data.

See the [pilot results, conditions, and benchmark qualification plan](docs/benchmarks/cloudflare-edge-pilot.md) and [aggregate data](docs/benchmarks/cloudflare-edge-pilot.json). This is a version-pinned observation, not a speed guarantee for all policies, requests, or Edge platforms.

---

## Repository Structure

```
  README.md
  src/
    bin/cli.ts             # TypeScript source for the CLI
    scripts/               # TypeScript source for compilers, tests, and tools
    lib/                   # TypeScript source for public library APIs
  bin/                    # Generated package artifacts; do not edit or commit
    cli.js                 # Generated CLI entry (npx cdn-security)
  docs/
    architecture.md
    quickstart.md
    policy-runtime-sync.md
  policy/
    security.yml / base.yml
    profiles/
  scripts/                # Generated from src/scripts/*.ts; do not edit or commit
    compile.js
    compile-cloudflare.js
    compile-infra.js
    policy-lint.js
    runtime-tests.js
    cloudflare-runtime-tests.js
    compile-unit-tests.js
    infra-unit-tests.js
    check-drift.js
  templates/                # Internal: used by build to generate dist/edge/
    aws/
  dist/
    edge/                  # Generated: deploy this (viewer-request.js, viewer-response.js, origin-request.js)
    infra/                 # Generated WAF IaC: Terraform JSON and optional CloudFormation
  runtimes/                # Legacy / reference; deploy from dist/edge/
  examples/
```

The authoritative source for package code lives under `src/**/*.ts`. `npm run build:ts` generates the root-level JavaScript and `.d.ts` package artifacts during CI and npm packaging; they are not source files to edit or commit. Runtime templates under `templates/` are hand-written and generate deployable `dist/edge/` output.

See [IaC integration](docs/iac.md) for Terraform / CloudFormation / CDK / WAF usage.

### Operational docs
- [Quick start](docs/quickstart.md) — install, policy build, contract review, and deployment boundary
- [OpenAPI integration](docs/openapi-integration.md) — inspect an API contract, generate a review-only policy candidate, and understand safety limits
- [NestJS source analysis](docs/source-analysis-nestjs.md) — experimental programmatic source metadata with an explicit no-execution boundary
- [CLI reference](docs/cli.md) — `init` / `build` / `emit-waf` / `doctor` / `readiness` / `capabilities` / `explain` / `diff` / `migrate`
- [Programmatic API](docs/programmatic-api.md) — `require('cdn-security-framework')` for CI / IaC integration
- [Package/API manifest](docs/programmatic-api.md) — machine-readable entrypoint, schema, bin, and package-file contract
- [Compiler strictness](docs/compiler-strictness.md) — phase contracts, strict checks, and remaining dynamic areas
- [Archetypes](docs/archetypes.md) — app-shaped policy presets (SPA, REST API, admin, microservice)
- [Policy recipes](docs/recipes.md) — copyable snippets for Cognito APIs, SPAs, admin panels, signed downloads, and Cloudflare GraphQL
- [Response DLP](docs/response-dlp.md) — Cloudflare Workers response masking/blocking for high-confidence data leaks
- [Secret rotation runbook](docs/runbooks/secret-rotation.md) — JWT / JWKS / signed URL / admin token / origin secret
- [Schema migration](docs/schema-migration.md) — how `policy/schema.json` evolves and the `migrate` CLI
- [Supply chain](docs/supply-chain.md) — SLSA v1 provenance and `npm audit signatures`
- [Template injection contract](docs/template-injection-contract.md) — marker-safe, parse-checked runtime config injection
- [Test strategy](docs/test-strategy.md) — Vitest migration policy and release-gate test workflow
- [Selective CI testing](docs/selective-testing.md) — change-impact analysis, safe fallback, and shadow comparison operations
- [ADR 0001: Plugin-safe emitter path](docs/adr/0001-plugin-safe-emitter-path.md) — bundler-backed prototype and migration criteria

- [Origin authentication](docs/origin-auth.md)
- [Signed URLs (Cloudflare)](docs/signed-urls.md)
- [Threat model](docs/threat-model.md)
- [Decision matrix](docs/decision-matrix.md)
- [Observability](docs/observability.md)
- [Changelog](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/CHANGELOG.md)

---

## Policy and Runtimes

* **Policy** (`policy/security.yml` or `policy/base.yml`) is the **single source of truth**. Edit the policy to change blocking rules, headers, or route protection.
* **Build** runs the CLI compiler: `./node_modules/.bin/cdn-security build` reads the policy, validates it, and generates **Edge Runtime** code into `dist/edge/*.js`. No manual sync of `CFG` or runtime config.
* See [Policy and runtime sync](docs/policy-runtime-sync.md) for details and IaC usage.

---

## Quick Start

Follow the [complete commands, fixtures and expected results](docs/quickstart.md), verifying the supplied candidate tarball SHA/digest. Unpublished-candidate installation differs from future published2.0.0 installation.

```bash
# Set this to the verified tarball supplied with the candidate SHA and SHA-256.
export CANDIDATE_TARBALL=/path/to/verified-candidate.tgz
shasum -a 256 "$CANDIDATE_TARBALL"
mkdir consumer
cd consumer
npm init -y
npm install --save-dev "$CANDIDATE_TARBALL"
./node_modules/.bin/cdn-security --help
```

### Init, lint and build

```bash
./node_modules/.bin/cdn-security init --platform aws --profile balanced
export EDGE_ADMIN_TOKEN=docs-fixture-token-not-for-deploy
node node_modules/cdn-security-framework/scripts/policy-lint.js policy/security.yml
./node_modules/.bin/cdn-security build --policy policy/security.yml --target aws --out-dir dist/aws
```

The Quickstart also covers Cloudflare JWT `init --guided`, playground authentication fixtures and POST JSON, OpenAPI inspect→review-only candidate→contract diff, and migration preview/save/backup/rollback. JWT/signed_url are not AWS success examples.

### 5. Deploy boundary

With the example’s `--out-dir dist/aws`, runtime code is in `dist/aws/edge/` and IaC fragments are in `dist/aws/infra/`. Without that option the defaults are `dist/edge/` and `dist/infra/`. Review the [IaC guide](docs/iac.md) before handing them to your Terraform/CDK/CDN workflow. Build does not deploy. Never deploy synthetic-token/placeholder artifacts; production needs a separately reviewed build with production secrets.

## Product Core and Generated Security Controls

### Product core

* Reviewable policy and schema validation
* OpenAPI inspection, review-only policy candidates, and OpenAPI↔Policy drift findings
* Programmatic API for CI / IaC integration
* Deterministic provider capability diagnostics and generated artifact diffs

### Generated security controls (maintenance surface)

* Block unwanted HTTP methods
* Early Path Traversal blocking
* UA / query anomaly detection
* Auth gates: static token, Basic auth, JWT (RS256/HS256), Signed URL
* Enforced security headers (HSTS, CSP, Referrer-Policy, Permissions-Policy)
* CORS and Cookie attribute management
* Cache poisoning mitigation
* Monitor mode for non-blocking observation
* Design that does not conflict with WAF

---

## What It Does Not Do (By Design)

* Advanced bot behavior analysis (WAF / Bot Management responsibility)
* Internal DB abuse
* Business logic tampering

---

## Target Use Cases

* Initial security for new Web / API services
* Global services using multiple CDNs
* OSS / SaaS "secure template" offerings
* Standardizing in-house security baselines

---

## For maintainers (publishing to npm)

* **package-lock.json**: Commit it so CI can run `npm ci`.
* **dist/**: Ignored via `.gitignore`. Consumers run `./node_modules/.bin/cdn-security build` to generate `dist/edge/` and `dist/infra/`. For CI drift checks, run `npm run build` in CI and compare with policy (do not commit `dist/`).
* **CI workflows**:
  * `.github/workflows/policy-lint.yml`: selective PR validation with required shadow comparison; exhaustive validation on `main`, `release/**`, manual, and daily runs
  * `.github/workflows/release-request.yml` / `release-npm.yml`: owner-requested publish workflow (see [supply chain](docs/supply-chain.md))
  * [Release compatibility matrix](docs/release-matrix.md): Node 20.17.0 / 22 / 24 evidence and cross-version digest comparison
  * [Deterministic output audit](docs/determinism-audit.md): repeated contract/report/golden checks and privacy boundary
* **Release (owner-requested)**:
  1. Complete the technical audits and both timed walkthroughs on the same candidate. Record the owner’s GO under the [release criteria](docs/ROADMAP.md).
  2. Limit the release PR to the package and lock versions and both changelogs. Verify the final main artifact and follow the [approval and publication procedure](docs/supply-chain.md).
* **npm auth for release**:
  * Preferred: npm Trusted Publishing (OIDC) with `npm publish --provenance`
  * Fallback: set repository secret `NPM_TOKEN` and workflow uses token publish

---

## License

MIT License

---

### Node compatibility and candidate verification

Node.js **>=20.17.0** is required. The verification rows 20.17.0, 22 and 24 are
representative supported runtimes, not an allowlist. In the unpublished 2.0.0
candidate, unsupported Node now fails before loading the compiler or its
third-party modules: direct CLI/scripts print `ERR_CSF_UNSUPPORTED_NODE` to
stderr and exit 1 (no stdout result); root and documented JavaScript subpath
imports throw an Error with `code`, `required` and `current`, without exiting the
calling process. Upgrade Node before retrying. This enforces the existing engine
floor; older versions that previously ran after npm's engine warning no longer
run. JSON Schema data and generated edge runtimes do not acquire this guard.

The `package-producer` CI job builds and packs once at the PR HEAD (or the event
SHA for main/manual/scheduled runs). It records source/tree/harness SHA, run and
attempt, tarball SHA-256/size and a common consumer lock. Linux consumer jobs
verify that metadata and the **tgz contents hash**, prepare dependencies online,
then install from a dedicated cache and run offline in a network namespace.
They do not build or pack the product. Supported rows run the existing CJS,
strict TypeScript, direct/local-npx CLI, schema and workflow smoke. Real Node
18.20.8 and 20.16.0 rows assert early, catchable rejection. `package-acceptance`
requires every row exactly once with the same candidate and successful checks;
missing, cancelled or skipped required work fails. The existing PR package and
main release gates depend on that result. Artifact-container digests are distinct
from the tgz SHA-256. Other full-validation tests may independently pack, and do
not constitute this single-pack lane.

Evidence includes actual Node/npm/dependency versions and package-relative
module/bin resolution. Action runtimes are separate from consumer Node. Linux is
the hosted acceptance platform; macOS rehearsal is additional evidence, and
Windows/network-filesystem parity is not claimed. This lane does not replace the
detailed acceptance and EN/JA H01 walkthroughs tracked in #890, or authorize
publication/deployment. Restoring published 1.4.0 for rollback still requires the
separate documented isolated environment and original policy bytes.
