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

SDKは[別リポジトリ](https://github.com/BatakoStudio/passkey-vault-sdk)で配布します。npm公開前はSDKのルートで `npm pack` し、導入先で `npm install /path/to/batakostudio-passkey-vault-sdk-0.1.0.tgz` を実行します。Relay本体のビルド・デプロイにSDKは不要です。

## アプリとRelayを別々のWorkerにする

Cloudflareでアプリも動かすなら、ブラウザにはアプリのHTTPSオリジンだけを見せ、アプリWorkerが `/api/relay/*` だけを非公開のRelay Workerへ [Service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/http/) で転送します。RelayのDBには鍵の受け渡し用データだけを置き、アプリの暗号文はアプリ自身のDBで管理します。SDKはアプリのブラウザ側に組み込みます。

1. Accessは**ブラウザから見えるアプリ側のURL**に設定します。対象は少なくとも `/api/relay/*` と管理画面です。
2. Relay Workerの `workers_dev` と `preview_urls` は `false` のままにして、公開ルートは付けません。専用のD1をバインドします。Relayの `RELAY_ACCESS_ORIGIN` はアプリのHTTPSオリジン、`ACCESS_AUDIENCE` はアプリを守るAccess設定のAUDです。パスキーのRP IDもアプリ側のホスト名になります。
3. アプリのWrangler設定に `services: [{ "binding": "RELAY", "service": "実際のRelayのWorker名" }]` を追加します。アプリWorkerは、たとえば既存のルーティングに次の分岐を入れます。

```js
if (new URL(request.url).pathname.startsWith("/api/relay/")) {
  return env.RELAY.fetch(request);
}
```

元のRequestを転送するため、ブラウザのURL、Origin、Accessが付けた署名付きJWTを維持できます。別ホストにURLを書き換えたり、ユーザーIDを独自ヘッダーで渡して本人確認の代わりにしたりしません。RelayもJWTとOriginを検証します。アプリ側のデータAPIではアプリ自身で閲覧権限を検証します。

未ログインの拒否、A・Bの権限、鍵の取得、アプリ側の暗号文の復号を別々に確認してください。ブラウザの管理画面を別ドメインに移す場合は、登録済みのパスキーをそのまま使えるとは限りません。
