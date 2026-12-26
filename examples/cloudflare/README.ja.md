# Cloudflare Workers のローカルビルド

リポジトリのルートで Node.js 24 と npm を使います。クラウドアカウントは不要です。スキーマ2の `policy/security.yml` は同梱済みです。初期化をやり直す必要はありません。

```bash
npm ci
cd examples/cloudflare
npm ci --ignore-scripts
EDGE_ADMIN_TOKEN=example-only-do-not-deploy npm run build
```

`file:../..` でローカルのフレームワークを使用します。`/admin`、`/docs`、`/swagger` は `x-edge-token` で保護し、メソッドの許可リストは全体に適用します。`policy/profiles/balanced.yml` は比較用です。

`dist/edge/cloudflare/index.ts` と `dist/infra/` を確認します。Worker は実行時に `env.EDGE_ADMIN_TOKEN` を参照します。5分間のレート制限は Business プランを前提とする例で、契約や空き枠の確認は行いません。マネージドルールの警告を確認し、AWS用ルールの近似変換を許可せずにビルドします。

Cloudflare Workers ではレスポンス DLP も enforcement できます。mask/block の前に `report_only` で開始してください。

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

detector の挙動と rollout メモは [レスポンス DLP](../../docs/response-dlp.ja.md) を参照してください。

## 関連リンク

- [Cloudflare Workers ランタイム](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/runtimes/cloudflare-workers/README.ja.md)
- [クイックスタート](../../docs/quickstart.ja.md)
- [ポリシーとランタイムの同期](../../docs/policy-runtime-sync.ja.md)
- [レスポンス DLP](../../docs/response-dlp.ja.md)
