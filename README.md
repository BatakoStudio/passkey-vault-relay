# Cloudflare鍵受け渡し Worker 仮テンプレート

Zatubaku・npm SDKとは別のサーバー用。架空データで試すローカル実証実験専用。
Git初期化、GitHub公開、npm公開、Cloudflareへのデプロイはしていません。

## ローカル検証

Node.js 22.16以降で `npm ci`、`npm test`、`npm run check:bundle`。
手元で起動する場合は `npm run dev`。接続先は表示されるlocalhostのURLです。
Worker単体なので画面はありません。クライアントは別のSDK・アプリから接続します。

`wrangler.local.jsonc` のみ試験用APIを有効にします。
`wrangler.jsonc` は配布用の雛形で、アカウント・D1リソースID・シークレットを含みません。
既定では公開URLも試験用APIも無効です。

## 将来のDeploy to Cloudflare

正式な別リポジトリURLが決まったら、Deploy to Cloudflareのリンクを設定する想定です。
D1は配布先のアカウントで用意し、マイグレーションではバインディング名 `RELAY_DB` を使います。
その段階でビルド・デプロイ手順を用意します。現段階では実デプロイ用のnpmコマンドはありません。

- [Deploy to Cloudflare buttons](https://developers.cloudflare.com/workers/platform/deploy-buttons/)
- [D1 migrations](https://developers.cloudflare.com/d1/reference/migrations/)

公開前に、管理者本人と保管庫の権限の検証、権限の失効、鍵の更新、復旧、レート制限、
履歴の管理、RP IDと許可オリジンの設定が必要です。実データに使わないでください。
