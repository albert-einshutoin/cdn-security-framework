# CDN Security Framework へのコントリビューション

コントリビューションに興味を持っていただきありがとうございます。変更の提案方法と、こちらが期待する内容をまとめています。

---

## コントリビューションの方法

### バグ報告・機能提案

- [Issue](https://github.com/albert-einshutoin/cdn-security-framework/issues) を立て、タイトルと説明を明確に記載してください。
- バグ: 再現手順、期待する動作と実際の動作、環境（CDN・ランタイム）を含めてください。
- 機能: ユースケースと、フレームワークのスコープ（Edge セキュリティ、ポリシー駆動、WAF と補完）にどう合うかを記載してください。

### コード・ドキュメント

このプロジェクトは GitHub Flow で運用します。`main` をリリース可能な統合ブランチとし、すべての変更は短命の feature / fix / docs ブランチから Pull Request で取り込みます。

1. リポジトリを **Fork** し、`main` からブランチを作成（例: `fix/admin-gate`, `docs/quickstart`）。
2. **変更**は小さく分けたコミットで行ってください。`.ja` が付かないファイルとコード内コメントは **英語**、`.ja` ファイルには **日本語** のみ記載してください。
3. **手動でテスト**: 変更したランタイム（CloudFront Functions のコンソール、Workers の `wrangler dev` など）で動作確認してください。
4. **Pull Request** を `main` 向けに作成し、短い説明と、あれば Issue へのリンクを書いてください。

---

## レビューで見るポイント

- **設計との整合**: Edge を「最前線」とする、可能な範囲でポリシー駆動、WAF の責務（レート制限、OWASP、Bot）と重複しないこと。
- **後方互換**: 既存のポリシー・ランタイムの挙動を壊す変更は、移行パスを明示した上で行ってください。
- **ドキュメント**: 機能追加・セットアップ変更時は README や docs を更新してください。`.ja` 以外のファイルは英語で記載してください。

---

## CI 品質ゲート

ローカル開発と `npm run test:ci` には Node.js `^22.12.0 || ^24.0.0 || >=26.0.0`（ロックされた `vitest` の `engines`）が必要です。公開パッケージ利用者向けの対応範囲（package.json の `engines`、`>=20.17.0`）はこれとは別です。

PR 作成前に、次のチェックがローカルで通ることを確認してください。

1. `npm run lint:policy -- policy/base.yml`
2. `npm run build`
3. `node scripts/compile-cloudflare.js`
4. `npm run test:runtime`
5. `npm run test:unit`
6. `npm run test:drift`
7. `npm run test:security-baseline`

GitHub Actions でも、`main` への push/PR で同じゲートを実行します。

リリースはownerが開始します:

1. `package.json` の version を更新
2. リリースコミットを `main` にマージ
3. `vX.Y.Z` タグを push
4. そのタグを指定して `.github/workflows/release-request.yml` を実行し、`.github/workflows/release-npm.yml` を開始
5. 承認待ちの `npm-release` jobを承認すると、品質ゲートを実行し、成功時のみ npm 公開。[supply chain](docs/supply-chain.ja.md)を参照

---

## サプライチェーンポリシー

- **GitHub Actions は SHA でピン留め**してください。40文字のコミット SHA とタグコメントを併記する形式です。例:
  `uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4`
  Dependabot が毎週更新 PR を作成します。差分を確認してからマージしてください。
- **`uses: <action>@<tag>` のみの記法は使用しない**でください。Lint 追加後は CI で弾きます。
- **npm 依存**は `.github/dependabot.yml` で追跡。`npm audit` の HIGH/CRITICAL はマージをブロックします。
- **セキュリティに影響する経路**（スキーマ、コンパイラ、テンプレート、ワークフロー）は CODEOWNERS によるレビューを必須化（`.github/CODEOWNERS`）。
- **リリース整合性**: タグ駆動リリースは、`NPM_TOKEN` が未設定の場合 `npm publish --provenance` で公開します。

---

## リポジトリ構成

- `src/` - TypeScript ソース。CLI、コンパイラ、ライブラリ、テストのロジックはここを編集します。
- `bin/`, `lib/`, `scripts/`, `parser/`, `validator/`, `emitter/`, `contract/`, `openapi/`, `recommendation/`, `reporters/`, `source-analysis/`, `source/` - `npm run build:ts` が出力する compiled JavaScript と `.d.ts` の package artifact。直接編集しないでください。
- `docs/` – アーキテクチャ、脅威モデル、判断マトリクス、クイックスタート（英語 + `.ja`）。
- `policy/` – YAML ポリシー。`profiles/` にプロファイル（例: `balanced.yml`）を配置。
- `templates/` - compiler が deploy 可能な edge code を生成するために使う runtime template。
- `tests/golden/` - 生成された drift fixture。手編集ではなく drift workflow で更新します。
- `runtimes/` – CloudFront Functions、Lambda@Edge、Cloudflare Workers。コード・コメントは **英語**。
- `examples/` – AWS CloudFront / Cloudflare のデプロイ例。

---

## ソースと生成物

正となる実装ソースは `src/**/*.ts`、`templates/` 配下の runtime template、policy/docs です。`bin/`, `lib/`, `scripts/`, `parser/`, `validator/`, `emitter/`, `contract/`, `openapi/`, `recommendation/`, `reporters/`, `source-analysis/`, `source/` 配下の root JavaScript と `.d.ts` は `npm run build:ts` の生成物であり、commit しません。`prepare` が `npm ci` / `npm install` 後に生成するため、clean checkoutから再現できます。

TypeScript ソースを変更するときは:

1. 対応する `src/` 配下のファイルを編集します。
2. `npm run build:ts` を実行します。
3. `npm run test:generated-boundary` で生成された package artifact がtrackedになっていないことを確認します。
4. `src/**/*.ts` と、意図した policy/docs/template/golden だけを commit します。

生成済み JavaScript や `.d.ts` を直接編集しないでください。`.gitattributes` では package artifact、golden fixture、coverage output、生成型定義を generated として扱い、GitHub の言語統計が手書きソースをより正確に表すようにしています。

---

## コードと言語

- **`.ja` が付かないファイル**（`.js`, `.ts`, `.yml`, `.md` 等）: **英語のみ**（コメント・ドキュメント・PR のコミットメッセージ）。
- **`.ja` が付くファイル**（例: `README.ja.md`, `docs/quickstart.ja.md`）: ユーザー向け文面は **日本語のみ**。

---

## ライセンス

コントリビューションいただいた内容は、本プロジェクトと同じライセンス（MIT）で提供されることにご同意いただいたものとみなします。

---

## 質問

不明点があれば、Issue を「question」ラベルで立てるか、機密にしたい場合は [SECURITY.md](SECURITY.md) の連絡手段をご利用ください。

index上の`config/artifact-ownership.json`に、手書き/template/goldenの例外ファイル、正本、理由、削除条件を正確に記録します。ownership変更をstageしてからindex対象のgateを実行してください。directory一括許可はしません。`build:ts`後の`node scripts/check-generated-boundary.js --json`で相対pathの分類台帳を出力できます。stale metadata、orphan、build directory内のtracking、symlink、case衝突を拒否し、列挙ファイルの本文は読みません。
