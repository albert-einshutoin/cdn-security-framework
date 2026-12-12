# OpenAPI policy candidates

`cdn-security openapi generate-policy` creates a review-only policy candidate
and a deterministic metadata sidecar. It never reads, merges, or overwrites
`policy/security.yml`, and it never deploys generated artifacts.

## Mapping contract

| OpenAPI / recommendation | Policy candidate | Rule |
| --- | --- | --- |
| Union of operation methods | `request.allow_methods` | Applied globally only when the OpenAPI routes capability is `complete` and no application inputs are supplied; otherwise reported as omitted. Route-specific method restrictions are reported as omitted because the current route matcher cannot express exact OpenAPI paths. |
| Headers required by every operation | `request.block.header_missing` | The intersection is added to the selected profile baseline. Route-specific required headers are reported as omitted. |
| Finite query and URI limit recommendations | Metadata `omittedRecommendations` | OpenAPI does not forbid undeclared query parameters, so the selected profile limits are retained instead of treating the declared parameters as a closed upper bound. |
| Route-specific methods or headers | Metadata `omittedRecommendations` | A policy path prefix also matches descendants, so it is broader than an exact OpenAPI path. |
| Request content types, body size, and parameter constraints | Metadata `omittedRecommendations` | The current policy schema has no equivalent request control. No invented field or approximate control is emitted. |
| Bearer, OAuth2, API key, or other authentication declarations | Metadata `omittedRecommendations` | Authentication remains a recommendation unless a future explicit mapping contract provides all required policy values. JWT issuer, audience, JWKS, algorithms, and secrets are never inferred. |

The selected built-in profile supplies the reviewed baseline controls. Example
profile routes are removed because they contain application-specific path and
authentication assumptions. OpenAPI-derived fields replace only the mappings
listed above.
Limit recommendations are reported as omitted and the selected profile values
are retained. A future contract may apply them only if it can prove that
additional query input is forbidden.

## Generate and review

```bash
npx cdn-security openapi generate-policy \
  --input openapi.yaml \
  --profile balanced \
  --out policy/openapi.candidate.yml
```

The command also writes `policy/openapi.candidate.meta.json`. Existing output
files cause the command to fail; use `--force` only after reviewing the paths.
Both files stay inside `--workspace-root` (the current directory by default),
and neither file may replace the OpenAPI input or a referenced source file.

Review the candidate and sidecar before copying any setting into the active
policy. In particular, inspect `omittedRecommendations` and
`capabilityFindings`. Then validate and build the candidate explicitly:

```bash
npm run lint:policy -- policy/openapi.candidate.yml
npx cdn-security build --policy policy/openapi.candidate.yml --out-dir dist/candidate
```

Building the candidate only generates local artifacts. It does not apply or
deploy the policy.

## Version-aware Next.js virtual patch

Provide both the application's manifest and npm lockfile to add reviewed,
version-specific controls to the same candidate:

```bash
npx cdn-security openapi generate-policy \
  --input openapi.yaml --profile balanced \
  --package-json package.json --package-lock package-lock.json \
  --deployment self-hosted --out policy/next.candidate.yml
npx cdn-security build --policy policy/next.candidate.yml --target aws --out-dir dist/next-aws
```

Current catalog `nextjs-advisory-v2` covers **CVE-2025-29927 plus the listed Next.js GHSA advisories**. It is not
a complete dependency audit or a live advisory feed. It checks direct production
`next` declarations against npm lockfile v2/v3, including matching root identity
and dependency declarations. Only stable exact versions resolved from the public
npm `next` tarball are supported. Aliases, local/workspace links, private registries,
prereleases, missing resolutions, and development-only Next installations remain
unknown. Inputs must be regular UTF-8 files inside the workspace, at most 8 MiB
each. No package scripts, installs, network lookups, or module traversal run.

`--deployment` describes the **origin**, independently of the edge provider:

| Origin | Result for an affected Next.js version |
| --- | --- |
| `self-hosted` (`next start` or standalone) | Generate `request.block.header_present: [x-middleware-subrequest]`. |
| `static-export` | Report this CVE as not applicable; no middleware runtime exists. |
| `unknown` (default) | Refuse generation with `APPLICATION_ANALYSIS_UNKNOWN`; no files are written. |

The [vendor advisory](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)
lists affected versions `>=11.1.4 <12.3.5`, `>=13.0.0 <13.5.9`,
`>=14.0.0 <14.2.25`, and `>=15.0.0 <15.2.3`. Versions outside these ranges
receive no patch for **this CVE**; that does not establish general safety.
Managed hosting is not inferred. Choose `unknown` for unsupported deployment
contexts rather than guessing that a host is unaffected.

For additional catalog entries, the candidate is deliberately conservative: the
rewrite/redirect hostname SSRF and AVIF optimization RCE are `unknown` because
package metadata cannot prove the exact route/config entry or safe disablement.
The Edge Server Action body advisory is also `unknown` until a provider proves a
5 MiB limit before origin (AWS WAF body inspection is 16 KiB by default and 64
KiB maximum for CloudFront; [inspection limits](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html)
alone do not establish a 5 MiB enforcement rule). Cache confusion and the
Turbopack middleware bypass are `upgrade-required`. The latter also has a vendor
workaround requiring authorization in the page's server-side data path; neither
is converted to a generic Edge rule.

Curated boundaries, checked 2026-10-26 (stable versions only):

| Advisory | Affected Next.js versions | Diagnostic for an affected self-hosted version |
| --- | --- | --- |
| [Hostname SSRF](https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4) | `>=12.0.0 <15.5.21` or `>=16.0.0 <16.2.11` | `unknown` |
| [Server Action body](https://github.com/vercel/next.js/security/advisories/GHSA-4c39-4ccg-62r3) | `>=13.0.0 <15.5.21` or `>=16.0.0 <16.2.11` | `unknown` |
| [AVIF optimization](https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4) | `>=10.0.0 <15.5.24` or `>=16.0.0 <16.3.3` | `unknown` |
| [Server-fetch cache confusion](https://github.com/vercel/next.js/security/advisories/GHSA-68g3-v927-f742) | `>=13.0.0 <15.5.21` or `>=16.0.0 <16.2.11` | `upgrade-required` |
| [Turbopack middleware bypass](https://github.com/vercel/next.js/security/advisories/GHSA-6gpp-xcg3-4w24) | `>=16.0.0 <16.2.11` | `upgrade-required` |

Version matching does not prove the vulnerable feature is enabled. An explicit
static export has no relevant Next.js server runtime; an unknown deployment
stops generation and the live check (the check reports `not-declared` first when valid inputs declare `next` in none of `dependencies`, `optionalDependencies` or `devDependencies`). A version outside a listed range is only
`not-affected-version` for that entry. Catalog changes require vendor-source and
boundary-test review; an updated, withdrawn, or contradictory advisory requires
reassessment. A contradictory live version range fails the check.

Both AWS CloudFront Functions and Cloudflare Workers reject any occurrence of
the header, including an empty value, before CORS preflight or origin forwarding.
The rule applies to every path, including framework routes absent from OpenAPI.
With application inputs, OpenAPI-derived global methods, required headers and
numeric limits are omitted and the selected profile baseline is retained because
an API specification does not describe all application traffic. Other OpenAPI
recommendations remain visible for review. Review profile limits and CSP against
your pages, assets and authentication before adoption.

The candidate also records omissions for runtime API-schema validation, adaptive
bot/rate suppression, and origin-direct-access prevention. Those require
application, provider, or network evidence and are not claimed by an OpenAPI
policy candidate.

The sidecar's `application` field records both raw input digests, the supplied
deployment, catalog coverage, resolved version, decision and advisory source.
Invalid input or manifest/lock mismatch is `APPLICATION_INPUT_INVALID`; unresolved
analysis stops generation. Source digests bind supplied files, not installed code
or a running deployment. Upgrade Next.js as the permanent fix. The virtual patch
depends on enforcing the edge rule on every external route and preventing direct
origin access; monitor mode only logs.

For a self-hosted origin behind Cloudflare, review `capabilityFindings` first.
The balanced profile contains AWS managed-WAF mappings that Cloudflare cannot
represent exactly, so a full `build --target cloudflare` can refuse those
mappings. Review and edit that candidate's WAF settings for the provider before
building; do not treat this header control as proof of WAF parity or account
entitlement.

Programmatic callers of `generatePolicyCandidate` can supply the same offline
inputs as `application: { packageJson: manifestText, packageLock: lockText,
deployment: 'self-hosted' }` in its options. Omit `application` to retain the
existing OpenAPI-only mapping. Unknown analysis throws an error with code
`APPLICATION_ANALYSIS_UNKNOWN`; invalid inputs use `APPLICATION_INPUT_INVALID`.
The API parses the supplied strings and does not read files.

## Continuous advisory check

`cdn-security advisory check --package-json package.json --package-lock
package-lock.json --deployment self-hosted` queries public GitHub-reviewed npm
advisories for an exact direct production Next.js version. Its JSON separates
`mitigation-candidate-available` (supported by this catalog), `unassessed`
(no curated assessment), `unknown`, `upgrade-required`, and `not-applicable` (only this advisory and deployment
combination). A candidate does not prove that a policy is active at the CDN.
The `catalogFindings` field separately reports curated entries as `unknown`,
`upgrade-required`, `not-affected-version`, or `not-applicable`; unknown and
upgrade-required entries remain actionable even when the GitHub feed is empty or
has not yet ingested a vendor advisory.

The GitHub API endpoint is fixed. The check is bounded to 100 entries, 4 MiB,
and 10 seconds; a next page, unavailable or invalid response, or unknown version
or deployment never produces a clean result. Exit `0` means no actionable result
within this scope, `2` means action is needed, and `1` means the check is unknown,
input is invalid, or `next` is in none of `dependencies`, `optionalDependencies` or `devDependencies` (`not-declared`, defined below). Coverage is limited to direct production `next`, the listed
vendor catalog, and public GitHub-reviewed advisories. The check time and input digests do not attest the
running deployment or CDN attachment. Upgrading Next.js according to the vendor
advisory is the permanent remedy.

## 2.0.0 adopted scope and limits

2.0.0 adopts exactly two Next.js advisory capabilities. Both are experimental and
opt-in: neither runs unless you supply application inputs or call the command.

1. The CVE-2025-29927 virtual patch. `openapi generate-policy` with
   `--package-json`, `--package-lock` and `--deployment self-hosted` adds
   `request.block.header_present: [x-middleware-subrequest]` for an affected version.
2. `advisory check`, using the curated `nextjs-advisory-v2` catalog (6 IDs) and
   public GitHub-reviewed npm advisories.

The only supported input is a single npm application: one `package.json` and its
npm lockfile v2/v3. That application must have a direct production `next`
dependency resolved to a stable exact version from the public npm registry.
Other inputs end as follows:

- `APPLICATION_INPUT_INVALID`, which stops generation and the check:
  - a file outside the workspace, not a regular file, larger than 8 MiB or not UTF-8;
  - JSON that does not parse or is not an object;
  - with a v2/v3 lock that has a root entry: a `dependencies`, `optionalDependencies` or `devDependencies` table
    that is not an object of strings, or a manifest whose `name`, `version` or
    one of those tables differs from that root.
    `peerDependencies` is not read.
- `not-declared`: the inputs are valid, the lock is v2/v3 with a root entry, and
  `next` is in none of `dependencies`, `optionalDependencies` or `devDependencies`.
  With a known deployment (`self-hosted` or `static-export`), generation still
  writes a candidate, without the header block; with an `unknown` deployment it
  stops with `APPLICATION_ANALYSIS_UNKNOWN`. `advisory check` reports
  `status: not-declared` and exits `1` for every deployment.
- `unknown`, which stops generation with `APPLICATION_ANALYSIS_UNKNOWN` for every
  deployment and makes the check exit `1`:
  - another lockfile version, or a lock without a root entry;
  - `next` only in `devDependencies`;
  - conflicting `next` declarations;
  - a declaration or lock entry that does not resolve to a stable exact version
    from the public npm registry, such as an alias, a local link, a private
    registry or a prerelease.

On a `self-hosted` origin, generation also writes a candidate when the version
is outside the CVE-2025-29927 ranges. That candidate has no header block.

Status of each catalog ID for a version inside that ID's range on a `self-hosted` origin:

| ID | Advisory | Status | Edge control in 2.0.0 |
| --- | --- | --- | --- |
| CVE-2025-29927 (GHSA-f82v-jwr5-mffw) | Middleware authorization bypass | guard: `mitigation-generated` (`advisory check`: `mitigation-candidate-available` when the live feed is valid and lists this GHSA; otherwise exit `1`) | Header-presence block |
| GHSA-p9j2-gv94-2wf4 | Hostname SSRF | `unknown` | None |
| GHSA-4c39-4ccg-62r3 | Server Action body | `unknown` | None |
| GHSA-2xp9-vwfh-vxw4 | AVIF optimization | `unknown` | None |
| GHSA-68g3-v927-f742 | Server-fetch cache confusion | `upgrade-required` | None |
| GHSA-6gpp-xcg3-4w24 | Turbopack middleware bypass | `upgrade-required` | None |
| — | Browser DOM issues, supply chain, business authorization | Out of scope: no catalog status. `advisory check` can still list a live GitHub advisory outside the catalog as `unassessed`. | None |
| — | Origin direct access | Out of scope (recorded as omission `origin-direct-access`) | None |

The range is checked first. For every deployment, a version outside an ID's
range is `not-affected-version` for that ID only. Inside the range,
`static-export` gives `not-applicable`. With an `unknown` deployment, generation
stops with `APPLICATION_ANALYSIS_UNKNOWN`. `advisory check` stops with the same
error and exits `1`, unless the inputs are `not-declared` as defined above; then
it reports `not-declared` first, also with exit `1`. A `next` only in
`devDependencies` is `unknown`, not `not-declared`, so it gets the error.

When `advisory check` completes, its status is `action-required` (exit `2`) if
any catalog entry is `unknown` or `upgrade-required`, or if any live-feed
finding is not `not-applicable`. Feed errors exit `1` instead. These include an
unavailable, oversized, invalid or paginated response, and a feed that lacks
GHSA-f82v-jwr5-mffw when the guard applies.

Denominator rule. Do not state a prevention percentage for this feature.

- The denominator is the six catalog IDs above, as checked 2026-10-26. It is
  never "all recent Next.js vulnerabilities" or the live GitHub feed.
- Count `mitigation-generated`, `unknown`, `upgrade-required`, `not-applicable`
  and `not-affected-version` separately. `unknown` is never counted as safe or covered.
- A generated candidate is not proof of CDN enforcement. Local tests of generated
  handlers are not evidence against a real Next.js exploit or of behavior on real
  AWS or Cloudflare deployments.
- A check that has not run is reported as not run, never as 0% or 100%.

Not in 2.0.0 (planned for 2.0.x or later):

- a guard for the Server Action body limit (GHSA-4c39-4ccg-62r3);
- input expansion (workspaces and other package managers);
- adopting live-feed results into the catalog;
- real-cloud evaluation;
- compatibility, exception and rollback operations.

Code references:

- Guard decision: `src/openapi/application-dependencies.ts:138-148`.
- Diagnostic statuses: `src/openapi/application-dependencies.ts:149-164`.
- Candidate emission: `src/openapi/policy-candidate.ts:231-236`.
- Edge enforcement: `templates/aws/viewer-request.js:618-623` and `templates/cloudflare/index.ts:1385-1390`.
- `advisory check` command and exit codes: `src/bin/commands/openapi-inspect.ts:612-637`.
- `advisory check` feed bounds and classification: `src/openapi/application-advisories.ts:53-82` and `src/openapi/application-advisories.ts:114-172`.

## Determinism and metadata

The YAML and JSON sidecar contain no timestamp or absolute path. Repeating the
command with the same input bytes and options produces byte-identical output;
normalized field order does not affect the candidate policy. The sidecar
records the raw source digest, Security IR digest, candidate digest,
generator version, applied and omitted recommendations, and target capability
findings. It never records raw credentials, request bodies, or inferred secret
values.
