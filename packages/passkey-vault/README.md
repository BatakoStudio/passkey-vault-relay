# Passkey Vault SDK

アプリが選んだ項目だけを暗号化し、利用者側で復号するためのUIなしのJavaScript SDKです。
Node.js 22.16+とWeb Crypto対応ブラウザで使えます。パスキーの機能には、WebAuthn PRFに対応するブラウザ・認証器とHTTPSが必要です。

`createVaultVersion` → `encryptVaultRecord` → `decryptVaultRecord` が基本です。
記録を保存したアプリは、`recordId` と鍵の `keyId` を保持してください。
新規の記録にはこの形式を使い、従来の検証用 `seal` / `read` 形式と混ぜないでください。

- `prepareVaultRotation` は新しい鍵を作るだけです。アプリが配布を確認してから書き込み先の鍵を切り替えます。
- `createRecoveryBackup` / `restoreRecoveryBackup` はクライアント側の処理です。復旧キーはバックアップとは別経路・別の保管場所へ置きます。
- `registerPasskey` / `authenticatePasskey` / `readPasskeyPrf` は呼び出し側が適切な画面の操作から呼び出します。復号鍵・PRF結果・復旧キーをAPIに送らないでください。
- `createRelayClient` はWorkerとの接続用。デプロイ先・データベース・画面に依存しません。

まだnpm未公開です。このディレクトリで `npm test` と `npm pack` を実行でき、親リポジトリなしでも動きます。
