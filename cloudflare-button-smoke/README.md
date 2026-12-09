# Deploy to Cloudflare ボタンの疎通確認専用

Cloudflareで専用Workerと専用D1を起動し、初回のマイグレーションが適用されるかだけを確認します。
通常の受け渡しWorkerとは別の設定です。鍵や実データは扱いません。

ボタンが表示するデフォルトのデプロイコマンドは `npm run deploy`。
Cloudflareがこの設定のD1を用意できたら、マイグレーションで確認用の行を作ります。
動作確認は、表示された検証用URLに `/healthz` を足して開き、`{"status":"ready"}` を確認します。
ほかのURLは404です。既存のWorkerやD1を選ばず、検証専用の名前を使用してください。

ローカルでは `npm ci` のあと `npm run dev`。実デプロイせずにビルドを確認するには
`npx wrangler deploy --dry-run`。初回のGitHub連携やCloudflareの自動作成はローカルでは検証できません。

[Deploy to Cloudflareの公式ガイド](https://developers.cloudflare.com/workers/platform/deploy-buttons/)
