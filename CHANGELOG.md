# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once versioned.

---

## [Unreleased]

## [2.0.0]

### Upgrading from 1.4.0

1. **Start with a copy.** Keep the original v1 policy, package lock and workflow. Use Node.js 20.17.0 or later. Before publication use the verified 2.0.0 tarball. The [Quickstart](docs/quickstart.md) checks the earlier `2.0.0-rc.0` artifact and will reject this tarball. After publication pin `cdn-security-framework@2.0.0`.
2. **Migrate the policy.** Schema 2 is required, including in inherited files. Verify that `./node_modules/.bin/cdn-security --version` prints `2.0.0`. Preview with `./node_modules/.bin/cdn-security migrate --policy policy/security.yml --target aws` (or `--target cloudflare`). Review [manual decisions](docs/schema-migration.md) before adding `--write`, which saves the original bytes in a new `.v1.bak`. Choose a difficulty of 1–4 explicitly for old values 5/6. AWS rejects `csp_nonce: true` (use origin-managed nonces or Cloudflare), `jwt` and `signed_url`. Keep protected traffic blocked until authentication runs before cache lookup and old protected responses are invalidated. Migration never lowers difficulty or disables controls automatically. Run `node node_modules/cdn-security-framework/scripts/policy-lint.js policy/security.yml` and build for the intended target before switching.
3. **Review the contract.** Optionally run `openapi inspect`, review the separate `openapi generate-policy` candidate, then run `contract diff` against your policy. Review the [findings](docs/finding-reference.md) and use a separate, expiring exception file only when needed. Exit codes are 0 below threshold, 1 at or above it, 2 for invalid input or configuration and 3 for unexpected failure. Try the [GitHub Actions check](docs/ci-integration.md) before requiring it with `--fail-on error`. SARIF stays an artifact unless a trusted upload job gets `security-events: write`.
4. **To roll back**, restore the previous workflow and report readers, pin `cdn-security-framework@1.4.0` in isolation and restore the saved v1 bytes. Its Cloudflare build also needs `esbuild@0.28.0`. Recheck protections before deployment. There is no automatic downgrade.

### Known limitations

- The [public API](docs/programmatic-api.md) retains the six 1.4.0 export paths and adds twelve. Security IR, Finding and Contract Diff report schemas stay at version 1 independently of Policy schema 2. Review [trust boundaries](docs/adr/0003-security-contract-trust-model.md) and [OpenAPI input limits](docs/openapi-threat-model.md). Declarations and local checks cannot establish deployed behavior or provider equivalence. No policy is automatically applied or deployed.
- NestJS Source analysis is an **experimental API**. The standard source-aware CLI is planned for 2.1. Internal model and HTTP checks do not establish live enforcement. Policy composition and editor integration are outside 2.0.0. See the [roadmap](docs/ROADMAP.md).

### Upgrade notes

- `doctor` and `runDoctor` now fail with exit code 1 if the report would overwrite the selected policy or cannot be saved safely. Use `--no-report` or `reportPath: null` for diagnostics without a file. The public TypeScript options now include `outDir`. [#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)

- **Cloudflare WAF: non-ASCII User-Agent literals now stop the build.** In both default and Free Cloudflare WAF generation, a non-ASCII `ua_contains` literal fails with `CLOUDFLARE_WAF_UNKNOWN: UA_UNICODE_CASE_UNSUPPORTED`, and a literal with control characters fails with `CLOUDFLARE_WAF_UNKNOWN: UA_LITERAL_ENCODING_UNSUPPORTED`. Reason: [Cloudflare `lower()`](https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#lower) folds ASCII only, so the compiler checks the original literal before case conversion, including Unicode-to-ASCII mappings. A policy with a non-ASCII `ua_contains` entry that built with 1.4.0 now fails the Cloudflare build; use ASCII literals. In both modes, printable ASCII literals now escape double quotes and backslashes per Cloudflare's quoted-string rules. Terraform template markers differ by mode: default mode keeps them as literal text in Terraform JSON (`${` → `$${`, `%{` → `%%{`), while explicit Free mode (`--cloudflare-free`) rejects any emitted expression containing `${` or `%{` with `EXPRESSION_TEMPLATE_UNSUPPORTED`. See [architecture](docs/architecture.md). [#1153](https://github.com/albert-einshutoin/cdn-security-framework/pull/1153) [#1143](https://github.com/albert-einshutoin/cdn-security-framework/pull/1143) [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- **`doctor` adds a `dist_infra_writable` check.** By default, `doctor` checks `dist/edge/` then `dist/infra/` and leaves any directories it creates in place. If it cannot create the default `dist/infra/` or open a probe there, it warns and suggests `--out-dir`. Plain `doctor` exits 0 if no other check fails. With `--strict`, warnings also cause failure. For a custom build directory, pass the same `--out-dir <dir>` to `doctor` and `build`. Both `edge/` and `infra/` under an explicit directory must be usable. Probe name collisions, write errors and cleanup errors always fail (exit 1). [#1154](https://github.com/albert-einshutoin/cdn-security-framework/pull/1154) [#1181](https://github.com/albert-einshutoin/cdn-security-framework/pull/1181)
- `analyze` validates JSONL records and reports input diagnostics; partial, invalid, or empty input now exits 1. [#1029](https://github.com/albert-einshutoin/cdn-security-framework/pull/1029)
- The CLI rejects unsupported Node.js versions at runtime with `ERR_CSF_UNSUPPORTED_NODE` (`engines`: `>=20.17.0`). [#1039](https://github.com/albert-einshutoin/cdn-security-framework/pull/1039)
- Breaking entries below also need action on upgrade: policy schema 2 [#1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033), fail-closed Cloudflare WAF approximation [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094), AWS `jwt` / `signed_url` rejection [#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017), explicit Cloudflare rate-limit profiles [#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103), and the manual Cloudflare v1 rate-limit migration decision [#1104](https://github.com/albert-einshutoin/cdn-security-framework/pull/1104).

### Added

- `openapi inspect` reports an OpenAPI document's security-relevant surface (`openapi-inspection-v1` schema). [#380](https://github.com/albert-einshutoin/cdn-security-framework/pull/380)
- `openapi generate-policy` writes a non-destructive candidate policy with a metadata sidecar; `--force` is required to overwrite. [#383](https://github.com/albert-einshutoin/cdn-security-framework/pull/383)
- `contract diff` compares OpenAPI, policy, and target capabilities against the Allowed Surface and reports `text`, `json`, `sarif` (SARIF 2.1.0), or `github-summary`, with `--fail-on error|warning|never` controlling the exit code. [#369](https://github.com/albert-einshutoin/cdn-security-framework/pull/369) [#371](https://github.com/albert-einshutoin/cdn-security-framework/pull/371) [#385](https://github.com/albert-einshutoin/cdn-security-framework/pull/385) [#386](https://github.com/albert-einshutoin/cdn-security-framework/pull/386) [#387](https://github.com/albert-einshutoin/cdn-security-framework/pull/387) [#389](https://github.com/albert-einshutoin/cdn-security-framework/pull/389) [#390](https://github.com/albert-einshutoin/cdn-security-framework/pull/390) [#391](https://github.com/albert-einshutoin/cdn-security-framework/pull/391) [#1000](https://github.com/albert-einshutoin/cdn-security-framework/pull/1000) [#1001](https://github.com/albert-einshutoin/cdn-security-framework/pull/1001) [#1002](https://github.com/albert-einshutoin/cdn-security-framework/pull/1002)
- Governed finding exceptions (`contract diff --exceptions`) require an owner, reason, and expiry. [#388](https://github.com/albert-einshutoin/cdn-security-framework/pull/388)
- Package export subpaths `./contract`, `./contract/security-ir`, `./openapi`, `./recommendation`, `./source-analysis`, and `./source/nestjs`, plus JSON schemas for these reports. [#371](https://github.com/albert-einshutoin/cdn-security-framework/pull/371) [#373](https://github.com/albert-einshutoin/cdn-security-framework/pull/373) [#377](https://github.com/albert-einshutoin/cdn-security-framework/pull/377) [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396)
- `readiness --fail-on-weak-waf-baseline` and the `firewall.waf.logging.missing` finding. [#160](https://github.com/albert-einshutoin/cdn-security-framework/pull/160)
- Read-only `wafRecommendations` in readiness reports. [#161](https://github.com/albert-einshutoin/cdn-security-framework/pull/161)
- `visualize --format mermaid|html`. [#163](https://github.com/albert-einshutoin/cdn-security-framework/pull/163)
- `playground` for evaluating fixtures against a policy (`--fixture`, `--target all`, `--json`). [#165](https://github.com/albert-einshutoin/cdn-security-framework/pull/165)
- `diff --semantic --baseline --json` for semantic policy review. [#164](https://github.com/albert-einshutoin/cdn-security-framework/pull/164) [#166](https://github.com/albert-einshutoin/cdn-security-framework/pull/166)
- `yaml-language-server` schema hints for policy files. [#171](https://github.com/albert-einshutoin/cdn-security-framework/pull/171) [#208](https://github.com/albert-einshutoin/cdn-security-framework/pull/208)
- `extends` policy inheritance and overlays: objects deep-merge, arrays append parent then child. [#172](https://github.com/albert-einshutoin/cdn-security-framework/pull/172)
- `analyze` aggregates monitor JSONL (`--min-count` default 5, `--top` default 20, `--json`), with a bundled synthetic default-mode sample (`sample-monitor.jsonl`). [#174](https://github.com/albert-einshutoin/cdn-security-framework/pull/174) [#1156](https://github.com/albert-einshutoin/cdn-security-framework/pull/1156)
- Deterministic allow-log sampling via `observability.sample_rate` (default 0). [#259](https://github.com/albert-einshutoin/cdn-security-framework/pull/259)

### Added (opt-in, experimental)

- `advisory check` reads `package.json` / `package-lock.json` and reports Next.js advisories; for an affected self-hosted Next.js it proposes `request.block.header_present: [x-middleware-subrequest]` (CVE-2025-29927). Five further advisories are diagnostics-only (`nextjs-advisory-v2` catalog). [#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121) [#1126](https://github.com/albert-einshutoin/cdn-security-framework/pull/1126)
- NestJS source analysis (TypeScript loader, routes, auth metadata) with Source↔OpenAPI and Source↔Policy drift findings. [#392](https://github.com/albert-einshutoin/cdn-security-framework/pull/392) [#394](https://github.com/albert-einshutoin/cdn-security-framework/pull/394) [#395](https://github.com/albert-einshutoin/cdn-security-framework/pull/395) [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396) [#401](https://github.com/albert-einshutoin/cdn-security-framework/pull/401) [#402](https://github.com/albert-einshutoin/cdn-security-framework/pull/402) [#403](https://github.com/albert-einshutoin/cdn-security-framework/pull/403)
- Cloudflare Free preflight: `node scripts/compile-cloudflare-waf.js --cloudflare-free [--cloudflare-free-inventory <file>]` enforces Free limits (5 custom rules, 1 rate-limit rule, 1 ruleset); `--allow-waf-approximation` does not bypass it. [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- Cloudflare Free static-site profile: `firewall.waf.cloudflare_static_site` and `policy/archetypes/cloudflare-free-static-site.yml`. It requires `--cloudflare-free`; AWS and Worker targets and `readiness` reject it. [#1147](https://github.com/albert-einshutoin/cdn-security-framework/pull/1147)
- `analyze --format cloudflare-events` for synthetic Cloudflare event JSONL (bounded at 1 MiB, 8 KiB lines, 1,000 events; partial or UNKNOWN input exits 1), with a bundled synthetic sample. [#1151](https://github.com/albert-einshutoin/cdn-security-framework/pull/1151)
- `node scripts/auth-cache-regression.js <repo-root> <base> <head> <bundle>`: internal opt-in auth/cache model regression gate (exit 0 PASS, 1 VIOLATED or UNKNOWN, 2 Error; requires Git `--no-lazy-fetch`). Not wired into product CI. [#1122](https://github.com/albert-einshutoin/cdn-security-framework/pull/1122) [#1157](https://github.com/albert-einshutoin/cdn-security-framework/pull/1157) [#1158](https://github.com/albert-einshutoin/cdn-security-framework/pull/1158)
- Supported-subset matrix for the internal auth/cache model (`docs/auth-cache-supported-subset.md`, EN/JA): Supported, Partial, UNKNOWN, Error, and out-of-model constructs, kept in sync with the shipped model by a drift test. No public API or runtime behavior change. [#1185](https://github.com/albert-einshutoin/cdn-security-framework/pull/1185)
- Internal saved Cloudflare deployment and event comparisons (deployment fixture receipts, per-phase WAF configuration comparison: MATCHED / DIFFERENT / UNKNOWN). No public CLI or schema. [#1139](https://github.com/albert-einshutoin/cdn-security-framework/pull/1139) [#1149](https://github.com/albert-einshutoin/cdn-security-framework/pull/1149)
- The opt-in development check `npm run benchmark:edge:check` compares local workerd wall times against a calibrated budget and checks that denied requests return the expected status without reaching the origin. The [benchmark report](docs/benchmarks/cloudflare-edge-pilot.md) records two **INCONCLUSIVE** results. The local rerun used a different workerd version, and the separate real-Edge capture lacks complete per-request CPU data. [#1187](https://github.com/albert-einshutoin/cdn-security-framework/pull/1187) [#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) [#1196](https://github.com/albert-einshutoin/cdn-security-framework/pull/1196)

### Changed

- **Breaking:** Policy schema 2 is canonical; v1 is accepted only by the explicit migration adapter. Migration defaults to preview, preserves configuration, requires manual decisions for difficulty 5/6 and unsupported AWS auth/nonce, and saves only with an original-byte backup. [Migration and rollback](docs/schema-migration.md). [#1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033) [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Path normalization defaults are now secure-by-default (`collapse_slashes`, `remove_dot_segments`, case-insensitive auth matching, and ambiguous-encoding rejection). Explicit `false` still disables each option. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Cloudflare WAF approximation/unsupported mappings fail closed by default; pass `--allow-waf-approximation` for warn-only local exploration. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Runtime dependencies: `js-yaml` 5 [#223](https://github.com/albert-einshutoin/cdn-security-framework/pull/223), `esbuild` [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258), `typescript` [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396), `@types/node` [#1010](https://github.com/albert-einshutoin/cdn-security-framework/pull/1010), and `semver` [#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121).
- Generated edge handlers, GraphQL scanning, path handling, and compiler startup do less work. [#1106](https://github.com/albert-einshutoin/cdn-security-framework/pull/1106) [#1107](https://github.com/albert-einshutoin/cdn-security-framework/pull/1107) [#1108](https://github.com/albert-einshutoin/cdn-security-framework/pull/1108) [#1109](https://github.com/albert-einshutoin/cdn-security-framework/pull/1109) [#1110](https://github.com/albert-einshutoin/cdn-security-framework/pull/1110) [#1111](https://github.com/albert-einshutoin/cdn-security-framework/pull/1111)
- CI verifies one packed artifact across jobs, binds approved releases to it, and gates native Cloudflare HTTP/JWKS and generated-artifact HTTP regressions. [#1039](https://github.com/albert-einshutoin/cdn-security-framework/pull/1039) [#1049](https://github.com/albert-einshutoin/cdn-security-framework/pull/1049) [#1112](https://github.com/albert-einshutoin/cdn-security-framework/pull/1112) [#1124](https://github.com/albert-einshutoin/cdn-security-framework/pull/1124)
- EN/JA security-controls documentation with policy examples. [#1155](https://github.com/albert-einshutoin/cdn-security-framework/pull/1155)
- EN/JA OpenAPI policy-candidate docs record the adopted Next.js advisory scope: the CVE-2025-29927 guard and `advisory check` are experimental and opt-in, take npm single-application input only, evaluate the 6 `nextjs-advisory-v2` IDs locally for a valid input that resolves a stable `next` version as guard (`mitigation-generated`) / `unknown` / `upgrade-required` / `not-applicable` / `not-affected-version`, and state no prevention percentage. [#1183](https://github.com/albert-einshutoin/cdn-security-framework/pull/1183)

### Security

- Enforce the CloudFront Functions 10 KiB code limit after optimization and stop uploading secret-bearing AWS edge code as a workflow artifact. [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- Bake Lambda@Edge origin-auth credentials at build time because Lambda@Edge does not support custom environment variables. [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258) [#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017)
- **Breaking:** Reject AWS `jwt` and `signed_url` builds because CloudFront cache hits skip their origin-request verifier. Readiness and capability/Allowed Surface reports now reflect this restriction. Cloudflare auth and AWS static/basic auth remain supported; see [migration guidance](docs/auth.md#aws-authentication-support-and-migration). [#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017)
- Reject unsupported AWS CSP nonces; Cloudflare now passes a cryptographic nonce to the origin before rendering and bounds response-DLP body reads. [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- Close auth-gate path-notation bypasses (`//admin`, `/Admin`, `/%61dmin`, matrix params, `/./admin`, encoded traversal) on AWS and Cloudflare; reject encoded slash/backslash (`%2f`/`%5c`) and dangerous double-encoding before auth matching. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094) [#1101](https://github.com/albert-einshutoin/cdn-security-framework/pull/1101)
- Cloudflare rate-limit Terraform includes required `cf.colo.id`; mitigation 10s alone does not make a 300s counting window Free-compatible. [#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103)
- Breaking: Cloudflare rate limits require an explicit `free` or `business` profile. Free requires an explicit 10s period/threshold and one total rule; Business preserves the existing 300s default (up to five rules). IP/block/simple path expressions only; unsupported settings reject across build/API/direct compilers even with approximation allowed. AWS stays at 300s. See [rate-limit profiles](docs/cloudflare-waf-parity.md#cloudflare-rate-limit-configuration-profiles). [#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103)
- Cloudflare v1 rate-limit migration now stops for an explicit manual plan/window/threshold decision before preview/save; v2 target-specific noops use the same rate validator. AWS rates are preserved. [#1104](https://github.com/albert-einshutoin/cdn-security-framework/pull/1104)
- AWS edge writes now create exclusive 0600 staging and 0600 outputs, clean only owned temporary files on caught failures, and report sanitized write/descriptor/cleanup failure diagnostics. File-level only; no multi-file transaction or crash-cleanup promise. [#1105](https://github.com/albert-einshutoin/cdn-security-framework/pull/1105)
- Cloudflare JWT unknown-`kid` handling no longer deletes the JWKS cache before refresh. Each JWKS URL gets at most two refresh attempts per 5-second window per isolate, with a shared in-flight fetch, a 2-second fetch/body deadline, no redirects, and a per-URL negative cache. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094) [#1101](https://github.com/albert-einshutoin/cdn-security-framework/pull/1101)
- `analyze` output redacts sensitive values. [#1025](https://github.com/albert-einshutoin/cdn-security-framework/pull/1025)
- In default mode, generated Terraform JSON escapes `${` and `%{` so policy strings cannot become template interpolation; explicit Free mode rejects them instead (see Upgrade notes). [#1143](https://github.com/albert-einshutoin/cdn-security-framework/pull/1143) [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- Dependency security fixes (`fast-uri`, `source-map-js`, and a critical `npm audit` finding). [#1014](https://github.com/albert-einshutoin/cdn-security-framework/pull/1014) [#1093](https://github.com/albert-einshutoin/cdn-security-framework/pull/1093) [#1166](https://github.com/albert-einshutoin/cdn-security-framework/pull/1166)
- For 2.0.0 only, the owner can confirm both EN and JA AI walkthroughs with `evaluatorClass=ai` in `CSF_H01_ASSESSED_V1`. Human comprehension and the ten-minute goal remain unmeasured. Human sessions retain `novice` and `maintainer`. Missing or unknown classes and duplicate keys within any object are rejected. Publication still requires separate approval. [#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895)
- npm releases are requested through the owner-only `release-request.yml`, which dispatches `release-npm.yml` with `GITHUB_TOKEN`; a tag push no longer starts a release. `release-npm.yml` skips its `publish` job, and its first step fails, unless `github.actor` and `github.triggering_actor` are `github-actions[bot]` on `main`, so direct starts and human re-runs never request `npm-release` approval; a unit test detects five known dispatch patterns in other YAML under `.github/`, but not in scripts or actions that YAML calls, so no other dispatcher may be added. One human approves the `npm-release` job. The release verifier now fails closed unless the environment reports `can_admins_bypass: false`. [#1186](https://github.com/albert-einshutoin/cdn-security-framework/pull/1186)

### Fixed

- Ship `esbuild` to npm consumers, align Commander with Node 20 support, preserve template replacement tokens, generate `wrangler.toml`, and pin generated deployment tooling. [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- Atomic CloudFront Function writes: size-limit failures no longer leave unminified secret-bearing files in `dist/`. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Guided Cloudflare init no longer emits AWS-only `scope: REGIONAL` / hygiene lint noise; AWS BotControl hygiene warnings are scoped to AWS WAF only. [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Legacy `(?i)\.{2}/` path patterns no longer expand to a bare `..` substring (false positive on names like `release-1..2.txt`). [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- `npm audit` high finding via `source-map-js` (devDependency chain) cleared for `test:ci`. [#1093](https://github.com/albert-einshutoin/cdn-security-framework/pull/1093) [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- `readiness --report` refuses to overwrite the input policy. [#1032](https://github.com/albert-einshutoin/cdn-security-framework/pull/1032)
- AWS monitor handles unparseable responses without weakening the auth boundary. [#1128](https://github.com/albert-einshutoin/cdn-security-framework/pull/1128)
- `contract diff` applies the policy's case setting to shared drift comparison; Allowed Surface requires an explicit case flag. [#1130](https://github.com/albert-einshutoin/cdn-security-framework/pull/1130)
- Policy lint (`scripts/policy-lint.js`) keeps the WAF managed-rule warning when `scope` is omitted. [#1132](https://github.com/albert-einshutoin/cdn-security-framework/pull/1132)
- Edge benchmark tooling now matches CPU measurements to the exact set of client request IDs and reports `UNKNOWN` for missing measurements. [#1184](https://github.com/albert-einshutoin/cdn-security-framework/pull/1184)

## [1.4.0] - 2026-06-07

### Security

- Added HMAC origin authentication support for origin-bound request signing.
- Added edge security primitives for JavaScript challenges, GraphQL depth/complexity guarding, and response DLP guard coverage.
- Hardened JWT/JWKS behavior, including fail-closed HS256 secret handling, RS256 JWK `alg` handling, and JWKS resilience.
- Added raw request anomaly checks for encoded traversal, CRLF indicators, header multi-values, query object values, and CloudFront cookie maps before normalization hides the original input shape.
- Tightened CORS response behavior with `Vary: Origin` handling.

### Added

- Added guided `init` wizard support, deployment workflow templates, and production readiness reporting.
- Added target capability reporting and policy recipe documentation for common deployment archetypes.
- Added local CI/test helper coverage, CODEOWNERS wiring, and security baseline release checks.

### Changed

- Updated npm dependencies and documented local build/test secret prerequisites.
- Clarified the source/generated artifact boundary for OSS consumers.

### Fixed

- Addressed post-merge review findings around body-hash handling and CloudFront request-anomaly event shapes.

## [1.3.0] - 2026-05-01

### Added

- Added AWS CloudFormation WAFv2 output via `emit-waf --format cloudformation`.
- Added policy authoring DX commands: `explain`, `diff`, and `doctor --strict`.
- Added shared template injection helpers so compiler config injection is structured and marker-safe.
- Split the compiler into parser, validator, and emitter phase modules behind the programmatic API.
- Added schema-derived policy type generation and a drift check for `src/types/policy.d.ts`.
- Added post-injection AST validation plus a documented template injection contract.
- Added strict compiler-phase typechecking and an initial Vitest contract test suite with CI reporting.
- Added ADR 0001 and an isolated esbuild virtual-module prototype for a future plugin-safe emitter path.

## [1.2.0] - 2026-04-29

### Security

- Signed URL validation now binds signatures to the canonical query string, not only the path and expiry. Appending unsigned selector parameters after signing is rejected on AWS Lambda@Edge and Cloudflare Workers.
- Cloudflare Workers authentication failures now return generic response bodies while preserving detailed `block_reason` values in structured logs.
- Product-review hardening tightened edge/runtime behavior, fixtures, and package smoke coverage for release readiness.
- AWS CloudFront Functions builds now warn when `response_headers.csp_nonce` is enabled because CloudFront Functions do not expose a cryptographic RNG for nonce generation.

### Added

- Programmatic API in `lib/` with structured results, with CLI commands delegating to the public API surface.
- Edge container attack harness covering AWS and Cloudflare pseudo-edge behavior.
- Cloudflare WAF parity transparency warnings and a `--fail-on-waf-approximation` guardrail.
- Additional runtime, Cloudflare integration, compiler unit, infra/WAF, fingerprint candidate, coverage, drift, and package smoke tests.

### Changed

- Completed the TypeScript source migration and enabled stricter TypeScript checks across public API, shared scripts, unit tests, and CLI slices.
- Raised the Node.js engine floor to `>=20.17.0`.
- Updated `inquirer` to v13 and adjusted CommonJS interop.
- Polished package contents and product documentation for OSS release readiness.

### Fixed

- Package smoke and runtime fixtures now align with generated outputs.
- NPM release workflow is idempotent.

## [1.1.0] - 2026-04-23

### Security / Breaking

- `request.block.path_patterns` is now typed: pass either an array of literal substrings (legacy) or an object with `contains:` and `regex:` keys. Ambiguous regex-like array entries fail the build instead of being silently downgraded to substring matches. Affected the `strict` profile (migrated to the object form).
- `static_token` and `basic_auth` gates now require their env vars at build time. The silent `BUILD_TIME_INJECTION` fallback is removed; missing env fails the build unless `--allow-placeholder-token` is passed, in which case the visible placeholder `INSECURE_PLACEHOLDER__REBUILD_WITH_REAL_TOKEN` is embedded and a warning is logged.
- CloudFront Functions and Cloudflare Workers now compare `static_token` / `basic_auth` credentials with a constant-time equality helper to mitigate timing side-channels.
- Removed the legacy `CFG.adminGate` double-evaluation path. Auth is driven exclusively by `CFG.authGates`.
- `policy-lint` now validates policies against `policy/schema.json` via ajv, in addition to the existing cross-field auth-gate checks.
- **Edge-auth marker spoofing**: both the AWS CloudFront Functions handler and the Cloudflare Workers handler now strip any client-supplied `x-edge-authenticated` header at request entry / before forwarding to origin. Previously a client could set this header on an unauthenticated request and trick downstream code into trusting it.
- **`path_patterns.contains` case-normalization**: `contains` entries are lowercased at compile time. The runtime lowercases the URI before calling `includes()`, so uppercase policy entries like `%2E%2E` used to silently never match. This is the same silent-downgrade class as the regex reject; now both forms are normalized.
- **`auth_gate.header` case-normalization**: CloudFront Functions expose header keys in lowercase only, so the compiled `tokenHeaderName` is forced to lowercase. Policies that set `header: X-Edge-Token` previously caused every authenticated lookup to return `undefined` and reject valid requests.
- **JWT alg-confusion attack**: `verifyJwtRS256` / `verifyJwtHS256` (AWS) and `verifyJwt` (Cloudflare) now validate `header.alg` against a per-gate whitelist before running any signature math. Tokens carrying `alg=none` are always rejected, and by default a gate accepts only its configured `algorithm`. `auth_gate.allowed_algorithms: [...]` is accepted only when every entry matches the verifier selected by `auth_gate.algorithm`; cross-alg entries (e.g. `algorithm: RS256` + `allowed_algorithms: ["HS256"]`) are rejected at build time with an explicit error rather than silently routing tokens through the wrong verifier and locking every caller out. Previously a forged `alg=none` or `alg` substitution (e.g., RS256 → HS256 using the public JWKS key as an HMAC secret) could bypass signature verification.
- **JWT clock skew**: `exp` and `nbf` checks now honor a configurable tolerance `auth_gate.clock_skew_sec` (default 30s, clamped 0..600). Previously a client and edge disagreeing by a few seconds could cause valid tokens to be rejected at the exact expiry boundary.
- **X-Forwarded-For spoofing**: CloudFront Functions, Lambda@Edge origin-request, and Cloudflare Workers now strip any client-supplied `x-forwarded-for` header by default. The real client IP is available from CDN-provided headers (`cloudfront-viewer-address`, `cf-connecting-ip`); trusting an incoming XFF value could poison downstream rate limiters, IP-based allowlists, and audit logs. Users who terminate TLS behind a trusted upstream proxy can opt back in with `request.trust_forwarded_for: true`.
- **Host header allowlist (optional)**: `request.allowed_hosts: [...]` lets policies enforce a Host allowlist at the edge. Entries support exact match and `*.example.com` wildcard prefix, are case-insensitive, and ignore port suffixes. When unset, Host is not checked at the edge (behavior unchanged).

### Added

- Threat model (`docs/threat-model.md`) and decision matrix (`docs/decision-matrix.md`) for Edge vs WAF.
- Policy profile `policy/profiles/balanced.yml`; Quick Start uses `cp policy/profiles/balanced.yml policy/base.yml`.
- Deploy examples: `examples/aws-cloudfront/`, `examples/cloudflare/` with README (EN + JA).
- CONTRIBUTING.md, CODE_OF_CONDUCT.md, and `.github` issue/PR templates.
- OSS readiness audit: `docs/OSS-READINESS-AUDIT.ja.md` (Japanese).
- Lambda@Edge origin-request runtime support for JWT auth gates (RS256/HS256), Signed URL validation, and origin auth injection.
- Compiler unit tests for `scripts/compile.js` core logic (`parsePathPatterns`, `regexesLiteralCode`, `getAuthGates`, `validateAuthGates`).
- Cloudflare Workers auth/runtime support for JWT (`HS256`/`RS256`), Signed URL, and origin custom-header auth generated from policy.
- Drift check with committed golden generated artifacts (`tests/golden/base/*`) and CI integration (`npm run test:drift`).
- Infra compiler support for JA3 fingerprint WAF block rules via `firewall.waf.ja3_fingerprints`.
- Infra compiler support for JA4 fingerprint rules and staged rollout mode via `firewall.waf.ja4_fingerprints` + `firewall.waf.fingerprint_action` (`count`/`block`).
- Fingerprint candidate extraction helper: `scripts/fingerprint-candidates.js` (WAF JSONL → JA3/JA4 candidates).
- Security baseline guardrail check: `scripts/security-baseline-check.js` + CI integration (`npm run test:security-baseline`).

### Changed

- Repository structure in README aligned with actual layout (`base.yml`, `profiles/`, `docs/quickstart.md`, `examples/`).
- Quick Start steps use existing paths: `policy/base.yml`, `policy/profiles/balanced.yml`, deploy via `runtimes/` or `examples/`.
- All runtime code and comments (CloudFront Functions, Lambda@Edge, Cloudflare Workers) use English only.
- Policy `policy/base.yml` comments and `.ja`-only files: Japanese only in `.ja` files; non-`.ja` files and code: English only.
- CI quality gate now includes compiler unit tests in addition to policy lint, build, and runtime tests.
- Runtime tests now include Cloudflare target checks; CI gate includes runtime + unit + drift checks.

### Fixed

- README no longer references non-existent files (`base.yaml`, `threat-model.md`, `decision-matrix.md`, empty `examples/`).
- `package.json` repository metadata (`repository`, `homepage`, `bugs`) now points to the actual GitHub repository.

---

## [0.1.0] – Initial (template)

- CloudFront Functions: Viewer Request / Viewer Response.
- Lambda@Edge: Origin Request (template; JWT/signing TODO).
- Cloudflare Workers: fetch handler with entry blocking, normalization, headers.
- Policy: `policy/base.yml` (human-readable; runtimes are hand-synced until compiler exists).
- Docs: README, architecture, quick start (EN + JA); SECURITY (EN + JA).

---

[Unreleased]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.4.0...v2.0.0
[1.4.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.0.0...v1.1.0
[0.1.0]: https://github.com/albert-einshutoin/cdn-security-framework/releases/tag/v0.1.0
