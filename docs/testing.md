# 検証

新規チェックアウトから実行できます。SDKリポジトリのcloneもnpmログインも不要です。公開済みの SDK `0.1.0` をテスト用依存として固定し、`npm ci` でロックファイルどおりに取得します。

```sh
npm ci
npm run test:all
npm run check:bundle
npm run check:cloudflare-smoke
```

- `test:relay`：紹介ページ、デフォルトでのAPI無効、ローカルD1マイグレーションとWorker起動を確認。
- `test:integration`：公開SDKを使い、実際に配布されたエントリから暗号化・復号できること、署名付き認証、受領・再取得・失効、鍵更新・復旧を確認。
- `test:split`：別々のApp／Relay WorkerとD1を起動し、Service bindingで元の認証情報が維持されること、誤ったAUDやOriginの拒否、暗号文と鍵が別々のDBに置かれることを確認。
- `check:bundle` と `check:cloudflare-smoke`：Wranglerのドライラン。実環境へのデプロイはしません。

GitHub Actionsも `npm ci` と `npm run test:integration` を実行します。対応SDKを変更するときはバージョンを完全一致で指定し、`package.json` と `package-lock.json` を同じ変更に含めます。

ローカルに別のSDKリポジトリを `packages/passkey-vault-sdk/` として置いている場合、`npm run test:sdk:local` でその作業中の版だけを検証できます。通常の統合テストはこのフォルダを参照しません。

署名やローカルD1のテストは、実ブラウザ・パスキー・本番オリジンの確認の代わりにはなりません。実データを扱う前に、導入環境と対象端末でログイン、受取人以外の拒否、再取得、失効、復旧を架空データで確認してください。
