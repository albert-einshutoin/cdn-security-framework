# Edge build

`build --target aws|cloudflare --policy <policy> --out-dir <dir>` compiles a policy into edge code and WAF Terraform JSON. The generated code enforces the policy on each request. For `policy/base.yml` that means GET/HEAD/POST only, path traversal rejected, `/admin` gated by header `x-edge-token` equal to `EDGE_ADMIN_TOKEN`, `nosniff` and HSTS on responses that come back from the origin, and the `Server` header stripped. Responses the edge code generates itself (405, 400, 401) carry neither header. Cloudflare WAF parity fails closed when a policy relies on approximate mappings.

## Sub-features

- `aws-artifacts`: `edge/viewer-request.js`, `edge/viewer-response.js`, `edge/origin-request.js` (all pass `node --check`) and `infra/waf-rules.tf.json`
- `aws-behavior`: the CloudFront Functions run in a `vm` context against CloudFront event objects
- `cloudflare-artifacts`: `edge/cloudflare/index.ts` and `infra/cloudflare-waf.tf.json`
- `cloudflare-behavior`: the Worker is transpiled with esbuild and called with `fetch(request, env)` and a stubbed origin
- `waf-parity`: the balanced profile fails closed without `--allow-waf-approximation` and builds with it

## User entry points

- `npx cdn-security build --target aws|cloudflare [--policy p] [--out-dir d] [--allow-waf-approximation]`
- `npm run build` (AWS, default policy, output in `dist/`)

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-edge-build.sh; echo "exit=$?"
```

Expected output (exit 0). The Worker also prints one JSON `"event":"block"` log line per blocked request. Those lines are not checks.

```
PASS: build --target aws writes 3 parseable edge scripts and infra/waf-rules.tf.json
PASS: aws viewer-request forwards GET /
PASS: aws viewer-request rejects TRACE with 405
PASS: aws viewer-request rejects /a/../../etc/passwd with 400
PASS: aws viewer-request rejects /admin without x-edge-token with 401
PASS: aws viewer-request rejects /admin with a wrong x-edge-token with 401
PASS: aws viewer-request forwards /admin with the right x-edge-token
PASS: aws viewer-response sets nosniff and HSTS and strips Server
PASS: build --target cloudflare (base.yml, no flag) writes index.ts and infra/cloudflare-waf.tf.json
PASS: cloudflare worker forwards GET / and returns the origin 200
PASS: cloudflare worker rejects DELETE with 405 without reaching origin
PASS: cloudflare worker rejects /x%2e%2e/y with 400 without reaching origin
PASS: cloudflare worker rejects /admin without x-edge-token with 401
PASS: cloudflare worker rejects /admin with a wrong x-edge-token with 401
PASS: cloudflare worker forwards /admin with the right x-edge-token
PASS: cloudflare worker response has nosniff and HSTS and no Server
PASS: balanced profile without --allow-waf-approximation fails closed (exit 1, cloudflare-waf-parity)
PASS: balanced profile with --allow-waf-approximation builds (exit 0)
PASS: edge builds leave the working tree clean
SUMMARY: 19 pass, 0 fail, 0 skip
```

## Gotchas

- `policy/base.yml` does not need `--allow-waf-approximation`. The balanced and strict profiles do. `permissive.yml` has no `firewall` block and builds without it.
- The Cloudflare WAF output is `infra/cloudflare-waf.tf.json`. There is no `dist/waf/` directory.
- `base.yml` sets no `X-Frame-Options`. It uses CSP `frame-ancestors`. CloudFront header names are lowercase.
- The gate header is `x-edge-token`, not `Authorization`. A Bearer token on `/admin` gets 401.
- Node's `Request` rejects `TRACE` and collapses `../` in URLs, so the Worker checks use `DELETE` and a literal `%2e%2e` segment.
