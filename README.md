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

公開前に、実際の管理者認証と保管庫の権限を結びつける仕組み、鍵の更新、復旧、レート制限、
履歴の管理、RP IDと許可オリジンの設定が必要です。実データに使わないでください。


## 試験用の受領権限を取り消す

仮の管理者Aだけが `POST /api/relay/{招待ID}/revoke` を呼べます。
取り消し後はBの取得・受領を拒否し、サーバー保管方式の暗号化済みの鍵と中継用のコピーを削除します。
承認・受領・取り消しの履歴は保持します。すでに端末に渡した復号鍵や暗号文を遠隔削除したり、
古い鍵でコピーを読めなくしたりはできません。鍵の更新や既存データの再暗号化は別作業です。

## 鍵を更新した後の動作を確かめる

`scripts/rotation-proof.mjs` はSDKをインストールした別のローカルNodeプロジェクトにコピーして実行します。
`RELAY_TEST_URL` はローカルで起動した検証用WorkerのURLを指定します。
架空のA・B・Cを使い、Bの失効後にAが新しい保管庫の鍵で新規ログを暗号化し、Cだけに新しい鍵を渡します。
Bが新しいログを取得・復号できず、AとCが読めること、およびBの手元の古いコピーは読めることを確認します。
鍵の更新は検証クライアントで実行し、Workerに自動更新処理や過去ログの再暗号化は追加していません。

## すべての管理者パスキーを失った場合のローカル検証

`scripts/recovery-proof.mjs` をSDKをインストール済みの別のローカルNodeプロジェクトにコピーし、
`RELAY_TEST_URL` をローカルWorkerのURLにして実行します。A・Bのパスキーは模擬し、実データは使いません。
暗号化バックアップとオフライン復旧キーだけを別のプロセスに渡して復旧し、別のC用の権限を登録します。
Cは保存した鍵で過去ログを読め、受け渡しコピーは削除済みです。誤った復旧キーや改ざんしたバックアップは拒否します。
本番アカウントの権限を復旧するAPIや、実パスキーでCを登録し直す本番画面は未実装です。
