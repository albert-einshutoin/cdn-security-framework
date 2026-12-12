# Auth × cache model: supported subset (AWS / Cloudflare)

[日本語](./auth-cache-supported-subset.ja.md)

> **Experimental. Internal model only.** This page describes the bounded internal
> auth × cache model under `src/contract/verification/auth-cache.ts`. It is **not
> a public verifier API**, has no package entrypoint or CLI subcommand, and is
> **not an AWS/Cloudflare security-equivalence guarantee**. A `VERIFIED` row means
> the explicit finite model covers every modeled cell; it says nothing about a
> deployed CDN.

The model is used by the opt-in `scripts/auth-cache-regression.js` gate
(exit 0 PASS, 1 VIOLATED or UNKNOWN, 2 Error), which compares one committed model
bundle at two commits. It is not wired into product CI. The model's input
semantics (R, E, cache key, TTL, witness replay and bounds) are described in
[Internal auth × cache verification MVP](./openapi-integration.md#internal-auth--cache-verification-mvp-1119).

## What the matrix covers

The matrix lists representative probes: one small fixture per construct, with the
model's result for that fixture. It is not the full set of inputs the model accepts.

- **Accepted inputs.** The model accepts any input that passes its validation: the
  providers, phases and effect kinds that have rows below, the auth gate types of
  the policy schema, the cache key partitions under [Fixed limits](#fixed-limits),
  and the resource bounds of the MVP. It evaluates every accepted input with the
  same rules, including combinations that have no row. For example, an AWS
  `viewer-request` gate with `cache.key.host: viewer` is accepted and returns
  `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH`, although no row shows that
  combination.
- **Inputs not listed.** For a combination without a row, the result is whatever
  the model returns for it. This page does not state or pin that result.
- **Rejected inputs.** Input that fails validation is rejected with an `Error`,
  never turned into `UNKNOWN`.
- **Out of model.** The `Out of model` rows hold for every input. The model never
  claims anything about those properties.

## How to read the matrix

Each row is one construct, probed by running the model on a small fixture: one
`GET /api/admin/users` operation that requires authentication, one route rule
with an auth gate, host `admin.example.test`, and a resident shared cache fill
stored by a valid-credential `GET`. Unless the row says otherwise, the gate is
placed before cache (`viewer-request` / `worker-before-cache`).

- **Status**
  - `Supported`: the model decides every cell (`VERIFIED` or `VIOLATED`).
  - `Partial`: some cells are decided, others stay `UNKNOWN`.
  - `UNKNOWN`: the model accepts the input but cannot decide any cell. UNKNOWN is
    never "safe"; the regression gate blocks on it.
  - `Error`: the input is rejected. Errors are thrown, never turned into UNKNOWN.
  - `Out of model`: the model never claims anything about this property.
- **Model result**: the distinct `verdict reason` pairs over all cells
  (credential `absent` and `valid`), as the model returns them.

`Supported` means "the model can evaluate it", not "it is safe". For example, an
AWS `origin-request` gate is `Supported` and evaluates to `VIOLATED`, because a
resident cache HIT skips it.

<!-- auth-cache-subset:begin -->

### Providers and model version

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `provider:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Explicit CloudFront execution model. |
| `provider:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | Explicit Workers execution model. |
| `provider:other` | `Error` | `Error INVALID_MODEL` | Only `aws` and `cloudflare` exist. |
| `model:version-1` | `Error` | `Error INVALID_MODEL` | Version 1 models are rejected; there is no implicit AWS fallback. |

### Auth gate type (Policy `routes[].auth_gate.type`)

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `auth-gate:static_token:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Abstract gate: rejects absent, accepts valid credentials. |
| `auth-gate:static_token:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | Same abstract gate. |
| `auth-gate:basic_auth:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Same abstract gate. |
| `auth-gate:basic_auth:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | Same abstract gate. |
| `auth-gate:jwt:aws` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | JWT is not a modeled gate. AWS JWT gates are also unsupported by the compiler. |
| `auth-gate:jwt:cloudflare` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | Not modeled, even when the projected Policy marks it enforced for Workers. |
| `auth-gate:signed_url:aws` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | Signed URLs are not a modeled gate. |
| `auth-gate:signed_url:cloudflare` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | Not modeled, even when the projected Policy marks it enforced for Workers. |

### Declared gate placement (model `associations[].phase`)

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `phase:aws:viewer-request` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Runs before cache lookup, so it covers HIT and MISS. |
| `phase:aws:origin-request` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | Runs only on MISS; a resident HIT skips it. A witness is produced. |
| `phase:aws:origin-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | Response-phase auth is not modeled. |
| `phase:aws:viewer-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | Response-phase auth is not modeled. |
| `phase:aws:unassociated` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | Declared as not deployed: no gate runs. |
| `phase:aws:unknown` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | Placement is not known. |
| `phase:aws:worker-before-cache` | `Error` | `Error INVALID_ASSOCIATION` | Cloudflare phases are rejected in an AWS model. |
| `phase:cloudflare:worker-before-cache` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | Worker check before cache lookup covers HIT and MISS. |
| `phase:cloudflare:worker-after-cache` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | Runs only on MISS; a resident HIT skips it. A witness is produced. |
| `phase:cloudflare:worker-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | Response-phase auth is not modeled. |
| `phase:cloudflare:unassociated` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | Declared as not deployed: no gate runs. |
| `phase:cloudflare:unknown` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | Placement is not known. |
| `phase:cloudflare:viewer-request` | `Error` | `Error INVALID_ASSOCIATION` | AWS phases are rejected in a Cloudflare model. |

### Declared cache state (AWS, gate at `origin-request`)

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `cache:resident-shared-hit` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | A shared key and an unexpired resident fill make a HIT reachable. |
| `cache:disabled` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | Only MISS is reachable, so the after-cache gate always runs. |
| `cache:not-cacheable` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | Declared `cacheable: false`. |
| `cache:ttl-expired` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | `nowMs - storedAtMs >= ttlMs`; the fill is no longer resident. |
| `cache:key-credential-partitioned` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH; VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | Absent credential misses; a valid-credential HIT still skips the gate. |
| `cache:key-missing` | `UNKNOWN` | `UNKNOWN CACHE_REACHABILITY_UNKNOWN` | Without an explicit key no HIT/MISS can be decided. |
| `cache:state-absent` | `UNKNOWN` | `UNKNOWN CACHE_REACHABILITY_UNKNOWN` | No cache state was declared. |
| `cache:fill-in-future` | `Error` | `Error INVALID_FILL_TIME_LOCATION` | A fill must be stored before `nowMs`. |

### Model completeness and unsupported effects

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `model:flow-omitted` | `UNKNOWN` | `UNKNOWN EXECUTION_ORDER_UNKNOWN` | Only the declared `standard` flow is modeled. |
| `model:associations-omitted` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | Policy alone does not establish deployment placement. |
| `model:effects-omitted` | `UNKNOWN` | `UNKNOWN EXCEPTION_COVERAGE_UNKNOWN` | An empty `effects` list must be declared explicitly. |
| `model:origin-response-omitted` | `UNKNOWN` | `UNKNOWN ORIGIN_RESPONSE_UNKNOWN` | Ungated MISS with no declared origin response. |
| `effect:redirect` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_REDIRECT` | Matching cells stay UNKNOWN. |
| `effect:custom-error` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_CUSTOM-ERROR` | Matching cells stay UNKNOWN. |
| `effect:bypass` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_BYPASS` | Matching cells stay UNKNOWN. |
| `effect:skip` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_SKIP` | Matching cells stay UNKNOWN. |
| `effect:unknown` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_UNKNOWN` | Matching cells stay UNKNOWN. |

### Request, Policy and contract domain

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `policy:case-insensitive-path` | `UNKNOWN` | `UNKNOWN PATH_CASE_NORMALIZATION_UNSUPPORTED` | Only case-sensitive literal paths are modeled. |
| `policy:block-header-present` | `UNKNOWN` | `UNKNOWN HEADER_ADMISSION_UNMODELED` | Header presence is not a model dimension. |
| `policy:host-outside-allowlist` | `Partial` | `UNKNOWN GLOBAL_ADMISSION_OUTSIDE_MODEL; VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Hosts excluded by the Policy stay UNKNOWN; they are not turned into bypasses. |
| `request:host-outside-test-tld` | `Error` | `Error INVALID_MODEL_SET` | Model hosts must be synthetic `.test` names. |
| `request:path-template` | `UNKNOWN` | `UNKNOWN PATH_DOMAIN_UNSUPPORTED` | Only canonical literal paths; templates stay UNKNOWN. |
| `contract:coverage-incomplete` | `UNKNOWN` | `UNKNOWN IR_COVERAGE_INCOMPLETE` | Security IR route/auth coverage must be complete. |
| `contract:exposure-unknown` | `UNKNOWN` | `UNKNOWN PROTECTION_REQUIREMENT_UNKNOWN` | No protection obligation can be derived. |

### AWS ↔ Cloudflare comparison

Both providers are evaluated on the same contract, hosts, time and location.
Gate-coverage equality is reported separately from safety: two equally unsafe
providers remain `VIOLATED`.

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `compare:both-before-cache` | `Supported` | `VERIFIED gateCoverageEqual=true` | Both providers gate before cache. |
| `compare:aws-after-cache-only` | `Supported` | `VIOLATED gateCoverageEqual=false` | One-sided bypass; the AWS counterexample is replayed independently. |
| `compare:both-after-cache` | `Supported` | `VIOLATED gateCoverageEqual=true` | Equal coverage, both unsafe: never `VERIFIED`. |
| `compare:one-side-unknown` | `Partial` | `UNKNOWN gateCoverageEqual=null` | Equality is not claimed when either side is UNKNOWN. |

### Out of model

| Construct | Status | Model result | Notes |
|---|---|---|---|
| `out:runtime` | `Out of model` | `always UNKNOWN` | No native AWS/Cloudflare runtime execution. |
| `out:deployment` | `Out of model` | `always UNKNOWN` | Placement is declared input, not read from a deployment. |
| `out:waf-execution` | `Out of model` | `always UNKNOWN` | No WAF execution or WAF equivalence. |
| `out:cryptography` | `Out of model` | `stated limitation` | Credentials are abstract `absent`/`valid` states; no signature or token verification. |
| `out:authorization` | `Out of model` | `stated limitation` | No application authorization or scope checks. |
| `out:performance` | `Out of model` | `stated limitation` | No latency or CPU claim. |
| `out:aws-cache-lifecycle` | `Out of model` | `stated limitation` | No real eviction, revalidation, origin failover or request rewriting. |
| `out:native-equivalence` | `Out of model` | `stated limitation` | No native, runtime or deployment equivalence between providers. |

<!-- auth-cache-subset:end -->

## Fixed limits

- Request dimensions: method, `.test` host, canonical literal path, and an
  abstract credential state (`absent`/`valid`). Query, cookie and other header
  dimensions are not modeled.
- Cache key: namespace, literal path, GET/HEAD group (OPTIONS separate), and the
  explicit `host` (`namespace`/`viewer`) and `credential` (`shared`/`partitioned`)
  partitions.
- Resource bounds: see
  [Internal auth × cache verification MVP](./openapi-integration.md#internal-auth--cache-verification-mvp-1119).

## What this page is not

- Not a common AWS/Cloudflare supported subset for the whole product. It only
  covers the internal auth × cache model.
- Not a public verifier API, CLI contract or schema. Names may change.
- Not evidence about a real deployment, a live cloud comparison, or a
  differential runtime observation.

## Keeping this page accurate

`test/contract/auth-cache-supported-subset.test.ts` (run by `npm run test:vitest`)
re-derives the rows between the matrix markers from the shipped model. It fails
in these cases:

- a row's Construct, Status or Model result cell differs from the model, or a
  row is added or missing;
- the model accepts a provider, phase or effect kind, or the policy schema
  declares an auth gate type, that has no row;
- the English and Japanese matrices differ in those three cells or in row order.

The test does not check the Notes column or the prose. Keeping those accurate,
and keeping English and Japanese in the same meaning, is left to review.
