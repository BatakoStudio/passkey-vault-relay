# APIと鍵の流れ

プレフィックスは `/api/relay/`。Accessでログインしたブラウザの同一オリジンで使用します。POSTで本文がある場合はJSONです。招待ID・本人IDは鍵そのものではありませんが、URLやログへの不要な出力を避けてください。

| 呼び出し | 誰が / 何をする |
| --- | --- |
| `GET me` | ログイン済みの人。本人の `subject` と `canApprove` |
| `POST new` | 承認者A。`{mode:"device"\|"server",recipientSubject}` でBを指名。返り値の `id` が招待ID |
| `GET {id}/mode` | 指名されたB。保管方式を確認 |
| `POST {id}/registration-options` | B。サーバー保管のパスキー登録チャレンジを発行 |
| `POST {id}/apply` | B。`publicKey`（受け渡し用RSA公開鍵のSPKIバイト配列）。サーバー保管では `server:{challengeId,registration,prfSalt,transitBox}` も送る |
| `GET {id}/status` | 招待したA。申請済みかと、申請された公開鍵を確認 |
| `POST {id}/approve` | A。`{approval}`: Bの受け渡し用公開鍵で暗号化した保管庫の秘密鍵。既存との互換用の `record` は省略可。本番のアプリデータはApp側に置く |
| `GET {id}/collect` | B。`{approval,record}`。鍵だけ運ぶ場合 `record:null` |
| `POST {id}/receipt` | B。復号と指定先への保存が成功したときだけ受領を記録 |
| `POST server/read-options` → `POST server/read` | B。サーバー保管時。後者に `{challengeId,assertion}`。受領済みの `id,salt,transitBox,approval,record` を返す |
| `POST {id}/revoke` / `GET {id}/history` | 招待したA。取り消し / 承認・受領・失効の履歴 |

`record` 付きの旧APIには `GET {id}/record`（`page=1` または `page=2`）もあります。鍵だけで承認した場合は存在しないため404。汎用DB APIではありません。

## クライアント側で行うこと

1. Aが `createVaultVersion()` で保管庫の鍵を作ります。アプリの書き込み側が必要とするのは公開部分だけ。機密項目の暗号文は `encryptVaultRecord` で作り、アプリのDBに保存します。レコードIDとフィールド名を合わせた安定した文字列（例：`case:42:ip`）を使います。
2. Bは `newVault()` で受け渡し用鍵を作り、公開鍵だけで申請。Aは `seal(Bの公開鍵, "grant:" + 招待ID, JSON.stringify(保管庫の秘密鍵))` で承認用の暗号文を作ります。利用アプリはどの保管庫・鍵世代への承認かを自分のデータで管理します。
3. Bは同じ `"grant:" + 招待ID` を指定して `read` で受け渡しを開きます。端末保管では秘密鍵をそのまま永続化せず、パスキーPRF等を使って `grant` で包み、暗号化済みの箱を端末に保存してから受領します。
4. サーバー保管では、Bの受け渡し用の秘密鍵を `grant(秘密鍵, PRF出力, "relay-server-transit")` で包み、その箱を `transitBox` として申請します。PRFの出力ではなく、PRFに使った32バイトのソルトを `prfSalt` として送ります。再取得後は同じソルトと用途文字列で箱を開きます。用途文字列は導入アプリのプロトコルで固定し、過去の検証画面との互換は別途確認してください。
5. アプリ上でログを表示するとき、秘密鍵を使って `decryptVaultRecord` し、ブラウザに表示。PDFもアプリの扱いです。本人確認とPRFの取得を別々のユーザー操作にするなど、対象ブラウザで試してください。

`401` は未認証、`403` は権限・オリジン・パスキー等の拒否、`409` は招待の段階違い、`400` は入力不正です。失敗時に生の鍵や認証データをログ出力しないでください。Workerは招待・状態・識別子を扱うため、メタデータを秘匿する方式ではありません。
