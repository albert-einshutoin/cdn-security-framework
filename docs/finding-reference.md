# Finding reference

Security Compiler findings use the internal `SecurityFindingV1` contract and
the stable rule ID form `SC-<CATEGORY>-<3 digits>`.

## Rule ID allocation

| Category | Prefix | Example |
| --- | --- | --- |
| Inventory drift | `SC-INVENTORY` | `SC-INVENTORY-001`: route found only in Source |
| Exposure | `SC-EXPOSURE` | `SC-EXPOSURE-001`: undeclared Method allowed by Policy |
| Authentication | `SC-AUTHN` | `SC-AUTHN-001`: authentication contract mismatch |
| Authorization | `SC-AUTHZ` | `SC-AUTHZ-001`: authorization contract mismatch |
| Resource limits | `SC-LIMIT` | `SC-LIMIT-001`: request limit below a finite requirement |
| Request validation | `SC-REQUEST` | `SC-REQUEST-001`: declared required header is not checked at Edge |
| Misconfiguration | `SC-MISCONFIG` | `SC-MISCONFIG-001`: inconsistent security setting |
| Governance | `SC-GOVERNANCE` | `SC-GOVERNANCE-001`: required review evidence missing |
| Runtime evidence | `SC-RUNTIME` | `SC-RUNTIME-001`: observed contract drift candidate |

For each prefix, `001`–`099` are allocated to v1 built-in rules, `100`–`899`
are reserved for future built-in rules, and `900`–`999` are reserved for local
rules and are never emitted by the core compiler. Published IDs are not reused.

## Stability and safety

- `instanceId` is the SHA-256 digest of the rule ID, normalized route, and
  canonical evidence identity. Evidence must include a URI, content digest,
  analyzer, declared capability, and completeness. Absolute filesystem paths
  require an explicit workspace root and are stored
  relative to it. Message wording, evidence order, timestamps, and workspace
  location do not affect the ID.
- Findings are ordered by severity, rule ID, path, method, then instance ID.
- Sensitive object keys, authorization values, bearer values, cookies, API
  keys, and URL query values are redacted before a Finding is returned.
- Confidence values follow [ADR 0003](adr/0003-security-contract-trust-model.md):
  `deterministic`, `high-confidence`, and `heuristic`.

The contract and drift comparators are exported from `cdn-security-framework/contract`.

## OpenAPI and Policy drift rules

`compareSecurityContracts({ declared, allowed, target }, options)` compares one
normalized OpenAPI Security Contract with one effective Allowed Surface Model.
The target is required because AWS and Cloudflare do not enforce every Policy
capability in the same way. Monitor mode is retained in `actual`; a control that
would block only in enforce mode is not reported as an enforce-mode Error.

Policy route comparisons use the canonical `request.normalize.path.case_insensitive`
setting (default `true`) for both operation paths and Policy match values. Explicit
`false` preserves case differences and path-segment boundaries still apply. The
Allowed Surface `caseInsensitive` field and `RouteRelationOptions.caseInsensitive`
are required booleans; missing or invalid values are input Errors. This compares
paths without rewriting OpenAPI or Source identity, expanding regex/template
support, or removing the broad-prefix warning. The finite auth/cache verifier
continues to report case-insensitive normalization as unsupported/UNKNOWN.

| Rule | Severity | Deterministic condition |
| --- | --- | --- |
| `SC-EXPOSURE-001` | Error; Warning in monitor mode | The effective method surface allows a method absent from a completely declared route. Monitor mode observes method rejection but permits the request. |
| `SC-EXPOSURE-002` | Error; Warning in monitor mode | An OpenAPI operation is outside the effective method set. |
| `SC-INVENTORY-002` | Error; Warning for partial route inventory | An exact Policy route has no same-shape OpenAPI route. Parameter names do not affect shape equality. |
| `SC-EXPOSURE-003` | Warning | A broad prefix rule may extend beyond the declared surface. Unknown overlap is never promoted to Error. |
| `SC-AUTHN-001` | Warning | An authenticated operation has no enforced Edge auth gate. |
| `SC-AUTHN-002` | Error | An explicitly public operation is definitely covered by an enforced Edge auth gate. |
| `SC-AUTHN-003` | Warning | Credential kind, location, or name is provably incompatible. |
| `SC-AUTHN-004` | Info | Auth compatibility cannot be proved. |
| `SC-LIMIT-001` | Error; Warning in monitor mode or for conditional CORS preflight | An effective limit is below a finite exact or upper-bound recommendation. |
| `SC-LIMIT-002` | Warning | An effective limit is more than `materiallyBroaderRatio` times a positive finite recommendation. The default ratio is `2`; the recommendation already includes its documented safety margin. |
| `SC-REQUEST-001` | Info | An OpenAPI-required header is not required at Edge. |
| `SC-REQUEST-002` | Error; Warning in monitor mode or for conditional CORS preflight | Edge requires a header missing from a complete OpenAPI parameter contract. Effective runtime defaults are included. |
| `SC-REQUEST-003` | Info | OpenAPI declares request content types, but the current Policy schema has no Edge content-type allowlist. |
| `SC-REQUEST-004` | Warning | Neither target enforces `routes[].request.allow_methods`. Follow the route and global policy pointers, verify any per-route control at the origin, then remove the ineffective field. This warning cannot be waived. |
| `SC-GOV-001` | Error | An expired exception remains in the exception set and suppresses nothing. |
| `SC-GOV-002` | Warning | A live exception matches no current Finding. |
| `SC-GOV-003` | Warning | Multiple live exceptions match one Finding; only the most specific is applied. |

## Source AST and OpenAPI drift rules

`compareSourceOpenApiContracts(input, options)` compares normalized Source AST metadata with OpenAPI. Parameter names do not affect route-shape equality. Missing operations become Errors only when the relevant route inventory is complete; explicit authentication and role contradictions remain Warnings because metadata does not prove runtime Guard behavior.

| Rule | Severity | Condition |
| --- | --- | --- |
| `SC-INVENTORY-001` | Error; Warning unless both inventories are complete | A statically detected Source operation has no same-shape OpenAPI route. |
| `SC-INVENTORY-003` | Error; Warning for partial Source inventory | An OpenAPI operation has no statically detected same-shape Source route. |
| `SC-INVENTORY-004` | Error; Warning unless both inventories are complete | The same normalized route shape has different HTTP method sets. |
| `SC-AUTHN-005` | Warning | Explicit OpenAPI auth contradicts high-confidence Source decorator metadata. Unknown metadata is not reported; partial route identity lowers confidence to heuristic. |
| `SC-AUTHZ-001` | Warning | Explicitly supplied privileged roles contradict high-confidence Source role metadata with complete authorization evidence. Partial route identity lowers confidence to heuristic. |

## Source AST and Policy drift rules

`compareSourcePolicyContracts(input)` compares statically detected Source operations with the selected target's Allowed Surface Model. It uses the existing route-relation engine, never treats unknown Guard metadata as public, and requires complete Source route coverage before absence becomes an Error.

| Rule | Severity | Condition |
| --- | --- | --- |
| `SC-EXPOSURE-004` | Error; Warning in monitor mode | An implemented method is rejected by the effective Policy method set. |
| `SC-EXPOSURE-005` | Error for a complete definite route; otherwise Warning | Policy permits methods not detected for a Source route or definitely covered route group. Prefix groups aggregate every definitely covered Source route. |
| `SC-INVENTORY-005` | Error; Warning for partial Source inventory | An exact Policy route has no detected Source implementation. Broad prefixes never prove absence. |
| `SC-AUTHN-006` | Error for explicit public plus Edge auth; Warning for mapped Source auth without Edge auth | High-confidence explicit Source auth metadata differs from an enforceable Edge gate. Unknown or unsupported comparisons emit no mismatch. |
| `SC-AUTHZ-002` | Info with Edge auth; otherwise Warning | Explicit role metadata recommends a stricter Edge posture. Role metadata is not enforcement proof. |

Both Source and Policy evidence are included. The comparator does not execute code, inspect Guard bodies, infer Global Guards, discover runtime routes, or modify Policy.

See [Finding Exceptions](finding-exceptions.md) for the exception lifecycle and audit procedure.

### Authentication compatibility

OpenAPI alternatives remain OR branches; schemes inside an alternative remain
AND requirements. The comparator reports compatibility only when one complete
alternative is satisfied.

| OpenAPI scheme | Edge gate | Result |
| --- | --- | --- |
| API key | Static token with the same header location and name | Compatible |
| API key | Different kind, location, or name | Incompatible |
| HTTP Basic | Basic auth | Compatible |
| HTTP Basic | Other supported gate | Incompatible |
| Bearer | JWT | Unknown; Bearer is not inferred to mean JWT |
| Unsupported or incomplete scheme | Any | Unknown |

All authentication findings describe only the selected Edge target. They do
not claim that Application authentication is absent. Expected/actual evidence
contains credential metadata, never credential values.

### False-positive boundaries and remediation

- Partial, unsupported, pattern, or unknown route relations do not produce a
  deterministic Error. Review the evidence and make the contract complete
  before tightening Policy.
- Zero-valued recommendations do not trigger broad-limit warnings. Partial or
  unknown request estimates do not produce limit Errors.
- Header names are compared case-insensitively. API-key headers required by every
  non-anonymous authentication alternative count as declared client headers. `SC-REQUEST-001` may be an
  intentional Application-only validation boundary; `SC-REQUEST-002` means an
  Edge requirement must be documented for clients or removed.
- Content-type validation remains an Application responsibility until the
  Policy schema and selected target expose that capability.
