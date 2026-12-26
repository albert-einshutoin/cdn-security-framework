# ローカルで試せるサンプル

リポジトリのルートで Node.js 24 を使って `npm ci` を実行します。両ターゲットとも同梱のスキーマ2を使い、クラウドへの接続は不要です。

| 例 | プラットフォーム | 流れ |
|----|------------------|------|
| [aws-cloudfront/](aws-cloudfront/) | AWS CloudFront Functions | 同梱の設定を確認 → ローカルビルド → 生成物を確認 |
| [cloudflare/](cloudflare/) | Cloudflare Workers | 同梱の設定を確認 → ローカルビルド → 生成物を確認 |
| [openapi/](openapi/) | OpenAPI 3.1 | inspect → review専用Policy Candidate生成 → local lint/build |
| [nestjs-contract/](nestjs-contract/) | NestJS static source | appを起動せずroute/auth metadata解析 → OpenAPI/Policy比較 |
