# Local examples

Run `npm ci` from the repository root with Node.js 24. Both targets use the bundled schema 2 policies and build locally without cloud access.

| Example | Platform | Flow |
|---------|----------|------|
| [aws-cloudfront/](aws-cloudfront/) | AWS CloudFront Functions | Review the bundled policy → build locally → inspect the output |
| [cloudflare/](cloudflare/) | Cloudflare Workers | Review the bundled policy → build locally → inspect the output |
| [openapi/](openapi/) | OpenAPI 3.1 | inspect → generate a review-only policy candidate → lint/build locally |
| [nestjs-contract/](nestjs-contract/) | NestJS static source | analyze routes/auth metadata → compare OpenAPI and Policy without starting the app |
