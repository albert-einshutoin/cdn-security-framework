# Build locally for AWS CloudFront

Start at the repository root with Node.js 24 and npm. The example includes a schema 2 `policy/security.yml`. It needs no cloud account or initialization.

```bash
npm ci
cd examples/aws-cloudfront
npm ci --ignore-scripts
EDGE_ADMIN_TOKEN=example-only-do-not-deploy npm run build
```

The example uses the local framework via `file:../..`. The `x-edge-token` gate protects `/admin`, `/docs` and `/swagger`. The method list applies globally. Keep `policy/profiles/balanced.yml` as a reference.

Inspect `dist/edge/viewer-request.js`, `dist/edge/viewer-response.js` and the WAF configuration in `dist/infra/`. AWS embeds the token in generated code at build time. Keep these example artifacts private and local.

## See also

- [CloudFront Functions Runtime](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/runtimes/aws-cloudfront-functions/README.md)
- [Quick Start](../../docs/quickstart.md)
- [Policy and runtime sync](../../docs/policy-runtime-sync.md)
