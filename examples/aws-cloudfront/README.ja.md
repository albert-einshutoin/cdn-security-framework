# AWS CloudFront のローカルビルド

リポジトリのルートで Node.js 24 と npm を使います。クラウドアカウントは不要です。スキーマ2の `policy/security.yml` は同梱済みです。初期化をやり直す必要はありません。

```bash
npm ci
cd examples/aws-cloudfront
npm ci --ignore-scripts
EDGE_ADMIN_TOKEN=example-only-do-not-deploy npm run build
```

`file:../..` でローカルのフレームワークを使用します。`/admin`、`/docs`、`/swagger` は `x-edge-token` で保護し、メソッドの許可リストは全体に適用します。`policy/profiles/balanced.yml` は比較用です。

`dist/edge/viewer-request.js` と `dist/edge/viewer-response.js`、`dist/infra/` の WAF 設定を確認します。AWS ではビルド時にトークンが生成コードに埋め込まれます。この例の成果物を公開・デプロイしないでください。

## 関連リンク

- [CloudFront Functions ランタイム](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/runtimes/aws-cloudfront-functions/README.ja.md)
- [クイックスタート](../../docs/quickstart.ja.md)
- [ポリシーとランタイムの同期](../../docs/policy-runtime-sync.ja.md)
