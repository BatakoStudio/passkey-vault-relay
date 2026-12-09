# Cloudflareへの導入

Worker + D1 + Cloudflare Accessを、使う人自身のアカウントでセットアップします。このリポジトリのルートはRelay本体です。過去のボタン検証に使った `cloudflare-button-smoke/` はD1接続専用で、本体は起動しません。

## 1. 配布設定を作る

```sh
npm ci
cp wrangler.jsonc wrangler.deploy.jsonc
npx wrangler d1 create passkey-vault-relay
```

`wrangler.deploy.jsonc` に自分のWorker名とD1の名前・IDを設定します。バインディング名 `RELAY_DB` と `migrations_dir: "migrations"` はそのまま。運用するホストへのルートを追加し、使わない `workers.dev` とプレビューURLは無効のままにします。必要なら未受領の招待を定期削除するために `"triggers": {"crons": ["*/15 * * * *"]}` を設定します。

```sh
npx wrangler d1 migrations apply RELAY_DB --remote --config wrangler.deploy.jsonc
npx wrangler deploy --config wrangler.deploy.jsonc --dry-run
npx wrangler deploy --config wrangler.deploy.jsonc
```

`wrangler.deploy.jsonc` はGitの管理対象外です。個別の実アカウントID・D1 ID・主体IDを公開設定にコピーしないでください。まずAPIを無効のままデプロイし、Accessを設定してから有効にします。詳しくは [Workerのルーティング](https://developers.cloudflare.com/workers/configuration/routing/) と [D1のマイグレーション](https://developers.cloudflare.com/d1/reference/migrations/)。

## 2. 認証を付ける

Cloudflare Accessで、実際のホストの `/api/relay/*` を対象にアプリケーションを作り、許可する利用者を絞ります。Worker全体に保護を適用する場合は紹介ページもログインが必要です。 [Cloudflare AccessでWorkerを保護](https://developers.cloudflare.com/workers/configuration/cloudflare-access/)

| Workerのランタイム変数 | 値 |
| --- | --- |
| `RELAY_AUTH_MODE` | `access`（従来の `access-preview` も互換） |
| `ACCESS_TEAM_ORIGIN` | `https://<チーム名>.cloudflareaccess.com`。末尾スラッシュなし |
| `ACCESS_AUDIENCE` | 対象アプリケーションのAUD |
| `RELAY_ACCESS_ORIGIN` | ブラウザから見えるRelayのHTTPSオリジン。末尾スラッシュなし |
| `RELAY_APPROVER_SUBJECTS` | 承認を許可する `sub` をカンマ区切りで記入。最初は空欄で可 |

`LOCAL_RELAY`・`PROBE_ORIGIN` は公開環境に設定しません。ダッシュボードでランタイム変数を管理する場合、以後も値を維持する設定でデプロイしてください。たとえばWranglerでは `--keep-vars` を指定します。

## 3. 役割とオリジンを確かめる

1. 未ログインでは `/api/relay/me` が通らないことを確認。
2. Aがログインして `/api/relay/me` から取得した `subject` を承認者に登録。Aは `canApprove: true`、Bは `false` を確認。
3. 導入アプリの管理画面とRelay APIは**同じHTTPSオリジン**から見えるようにする。Workerルート等で APIだけをRelayに渡し、Appの画面はAppが返す。別ドメインからの直接ブラウザ呼び出しやCORSは現在サポートしない。
4. 架空のデータで招待・受領・再取得・取り消しを確認。WorkerはブラウザのオリジンとWebAuthn RP IDを検証するため、ドメインを後から変えるなら既存のパスキーへの影響を先に確認する。

SDKのインストールは `cd packages/passkey-vault && npm pack` で作ったtgzを、導入先で `npm install /path/to/batakostudio-passkey-vault-0.1.0.tgz` として行えます。
