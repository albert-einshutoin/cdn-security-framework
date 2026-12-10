# Policy lint

`scripts/policy-lint.js <policy>` validates a policy against the JSON schema and semantic rules. It exits 0 for a valid policy and 1 with a `Schema validation failed: ...` message for an invalid one. `npm run lint:policy:ci` lints the base policy (or `policy/security.yml` when present), the three profiles and the four archetypes.

## Sub-features

- `lint-shipped`: every policy `lint:policy:ci` covers passes
- `lint-reject`: a `policy/base.yml` copy with an unknown root key fails with exit 1 and names the key

## User entry points

- `npm run lint:policy -- <policy>`, `npm run lint:policy:ci`
- `node scripts/policy-lint.js <policy>` after `npm run build:ts`

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-lint.sh; echo "exit=$?"
```

Expected output (exit 0):

```
PASS: npm run lint:policy:ci (base, 3 profiles, 4 archetypes) exits 0
PASS: a base.yml copy with an unknown root key fails lint with exit 1 naming invalid_key
SUMMARY: 2 pass, 0 fail, 0 skip
```

The rejected copy prints this on stderr (stdout is empty), after a `Policy lint warnings:` block that `base.yml` itself triggers:

```
Policy lint failed: <path>/invalid.yml
Schema validation failed:
  - (root) must NOT have additional properties (property "invalid_key")
```

## Gotchas

- The message starts with a capital `S`. Match it case-sensitively as `Schema validation failed`.
- `lint:policy:ci` does not lint `policy/archetypes/cloudflare-free-static-site.yml`. Run `node scripts/policy-lint.js` on it by hand to cover it.
- `lint:policy` runs `build:ts` first, so it takes about 10 seconds.
