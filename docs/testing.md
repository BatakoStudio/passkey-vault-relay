# 検証

```sh
npm ci
npm run test:relay
npm run check:bundle
npm run check:cloudflare-smoke
```

SDKのチェックアウトは不要です。すべてローカルで行います。D1はテスト用の一時データを使い、実環境へのデプロイはしません。

- `test:entry`：トップの紹介、未知ルート・サンプル・公開APIが開かないこと。
## SDKを使う統合テスト

Relayルートで次を実行します。SDKは独立したGitリポジトリで、RelayのGitでは無視します。先にSDKを切り出したMacでは、すでにこの場所にあるため clone は不要です。

```sh
git clone https://github.com/BatakoStudio/passkey-vault-sdk.git packages/passkey-vault-sdk
npm run test:all
```

- `test:sdk`：別の鍵・別レコード・改ざんの拒否、鍵更新、復旧キーと暗号化バックアップからの復旧。npmの配布物を別の一時プロジェクトにインストールして実際にimport。
- `test:access`：ローカルD1と署名を使った認証・本人縛り・チャレンジ再利用拒否・失効・保管期限。SDKで暗号化した実際のテストデータを使い、古い鍵が新規データを復号できないこと、復旧後に新たな受取人が読めることも確認。
- `npm test`：実際にWranglerをローカル起動し、マイグレーション・API・デフォルト無効を確認。
- `test:cloudflare-smoke`：過去の接続検証用Workerの回帰テスト。本体の動作証明とは別。
- Wranglerのドライランは配布物を確認するだけで、デプロイではない。

Access/WebAuthnテストは署名を検証しますが、実ブラウザ・パスキー・新しいCloudflareアカウントでの通し確認を置き換えるものではありません。導入者は本番のオリジンと対応端末で、ログイン、受取人以外の拒否、再取得、失効、復旧を架空データで試してから実データを扱ってください。

アプリと別Workerとして接続する回帰テストは `npm run test:split`。ローカルで独立したApp／Relay WorkerとD1を起動し、Service bindingで元の署名付き認証を維持すること、誤ったAUDやOriginの拒否、暗号文と鍵がそれぞれ別のDBに置かれることを確認します。テスト用のアプリは配布版に同梱しません。
