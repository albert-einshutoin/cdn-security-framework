# Build locally for Cloudflare Workers

Start at the repository root with Node.js 24 and npm. The example includes a schema 2 `policy/security.yml`. It needs no cloud account or initialization.

```bash
npm ci
cd examples/cloudflare
npm ci --ignore-scripts
EDGE_ADMIN_TOKEN=example-only-do-not-deploy npm run build
```

The example uses the local framework via `file:../..`. The `x-edge-token` gate protects `/admin`, `/docs` and `/swagger`. The method list applies globally. Keep `policy/profiles/balanced.yml` as a reference.

Inspect `dist/edge/cloudflare/index.ts` and `dist/infra/`. The Worker reads `env.EDGE_ADMIN_TOKEN` at runtime. The five-minute rate limit assumes the Business plan. Account entitlements and remaining slots are unverified. Review the managed rules warning. This example keeps rejection of approximate AWS mappings enabled.

Cloudflare Workers can also enforce response DLP. Start in `report_only` mode before masking or blocking:

```yaml
response_dlp:
  enabled: true
  action: report_only
  body:
    max_bytes: 32768
    content_types: ["text/", "application/json"]
  headers:
    names: ["set-cookie", "authorization", "x-api-key"]
```

See [Response DLP](../../docs/response-dlp.md) for detector behavior and rollout notes.

## See also

- [Cloudflare Workers Runtime](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/runtimes/cloudflare-workers/README.md)
- [Quick Start](../../docs/quickstart.md)
- [Policy and runtime sync](../../docs/policy-runtime-sync.md)
- [Response DLP](../../docs/response-dlp.md)
