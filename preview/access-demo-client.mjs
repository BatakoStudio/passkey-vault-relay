import { grant, newVault, read, seal, unlock } from "@batakostudio/passkey-vault/crypto";
import { readPasskeyPrf } from "@batakostudio/passkey-vault/passkey";

const el = id => document.getElementById(id);
const status = el("status");
const fixture = "synthetic@example.invalid / 192.0.2.1";
const random = () => crypto.getRandomValues(new Uint8Array(32));
let a = null, b = null, verifiedInvite = null, registered = null;
const invitePattern = /^[a-f0-9]{64}$/;
const subjectPattern = /^[A-Za-z0-9_-]{1,128}$/;

async function request(path, method = "GET", payload) {
  const response = await fetch("/api/relay/" + path, {
    method, redirect:"error", cache:"no-store",
    ...(payload === undefined ? {} : {headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)}),
  });
  const data = await response.json();
  if (!response.ok) throw Error(data.error ?? ("HTTP " + response.status));
  return data;
}
function step(id, run) {
  const button = el(id);
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "処理中";
    try { await run(); }
    catch (error) { status.textContent = error.message; }
    finally { button.disabled = false; }
  });
}
async function start() {
  const {subject,canApprove} = await request("me");
  el("identity").textContent = subject;
  el(canApprove ? "owner" : "receiver").hidden = false;
  status.textContent = canApprove ? "A：承認できるアカウント" : "B：受け取り専用アカウント";
  if (canApprove) {
    step("invite", async () => {
      const recipientSubject = el("recipient").value.trim();
      if (!subjectPattern.test(recipientSubject) || recipientSubject === subject) throw Error("BのIDを入力してください");
      if (a) throw Error("新しい招待を作る前に、現在の権限を取り消してください");
      a = await request("new","POST",{mode:"device",recipientSubject});
      el("code").textContent = a.id;
      el("approve").disabled = false;
      el("revoke").disabled = false;
      status.textContent = "招待コードをBへ渡してください";
    });
    step("approve", async () => {
      if (!a) throw Error("先に招待してください");
      const pending = await request(a.id + "/status");
      if (pending.state !== "requested" || !pending.request) throw Error("Bの申請はまだ届いていません");
      const vault = await newVault();
      const approval = await seal(pending.request.publicKey, a.id + "/approval", JSON.stringify(vault.privateKey));
      const record = await seal(vault.publicKey, a.id + "/record", fixture);
      await request(a.id + "/approve","POST",{approval,record});
      status.textContent = "承認済み。Bが受け取れます";
    });
    step("revoke", async () => {
      if (!a) throw Error("取り消せる招待がありません");
      await request(a.id + "/revoke","POST",{});
      a = null;
      el("code").textContent = "";
      el("approve").disabled = true;
      status.textContent = "権限を取り消しました";
    });
  } else {
    step("check", async () => {
      if (registered) throw Error("パスキー登録済みです。2cを押してください");
      const id = el("invitation").value.trim();
      if (!invitePattern.test(id)) throw Error("Aから受け取った招待コードを入力してください");
      const {mode} = await request(id + "/mode");
      if (mode !== "device") throw Error("この画面は端末保管方式だけを検証します");
      verifiedInvite = id;
      el("invitation").readOnly = true;
      el("register").disabled = false;
      status.textContent = "招待を確認しました。2bを押してください";
    });
    step("register", async () => {
      if (!verifiedInvite) throw Error("先に2aで招待を確認してください");
      if (registered) throw Error("パスキー登録済みです。2cを押してください");
      if (!document.hasFocus()) throw Error("登録：Bのウィンドウを手前にして2bを押してください");
      const credential = await navigator.credentials.create({ publicKey:{
        rp:{name:"Passkey Vault Relay 実機検証"},
        user:{id:random(),name:"relay-demo-" + verifiedInvite.slice(0,10),displayName:"Relay 実機検証 B"},
        challenge:random(), pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
        authenticatorSelection:{residentKey:"required",userVerification:"required"},attestation:"none",
      }}).catch(error => { throw Error("パスキー登録：" + error.message); });
      if (!credential) throw Error("パスキーの登録がキャンセルされました");
      registered = {id:verifiedInvite,credentialId:credential.rawId};
      el("apply").disabled = false;
      status.textContent = "パスキーを登録しました。2cを押してください";
    });
    step("apply", async () => {
      if (!registered) throw Error("先に2bでパスキーを登録してください");
      if (b) throw Error("この画面ではすでに申請済みです");
      if (!document.hasFocus()) throw Error("申請：Bのウィンドウを手前にして2cを押してください");
      const {id,credentialId} = registered;
      const salt = random();
      const secret = await readPasskeyPrf({id:credentialId,salt}).catch(error => { throw Error("パスキー認証：" + error.message); });
      const transit = await newVault();
      const transitBox = await grant(transit.privateKey,secret,id + "/transit");
      await request(id + "/apply","POST",{publicKey:transit.publicKey});
      b = {id,credentialId,salt,transitBox};
      el("collect").disabled = false;
      status.textContent = "申請済み。Aが承認したら鍵を開いてください";
    });
    step("collect", async () => {
      if (!b) throw Error("先に申請してください");
      if (!document.hasFocus()) throw Error("受領：Bのウィンドウを手前にして4を押してください");
      const secret = await readPasskeyPrf({id:b.credentialId,salt:b.salt});
      const {approval,record} = await request(b.id + "/collect");
      const transitKey = await unlock(b.transitBox,secret,b.id + "/transit");
      const key = JSON.parse(await read(transitKey,b.id + "/approval",approval));
      const log = await read(key,b.id + "/record",record);
      if (log !== fixture) throw Error("架空ログが一致しません");
      await request(b.id + "/receipt","POST",{});
      status.textContent = "復号成功：" + log;
    });
  }
}
start().catch(error => { status.textContent = error.message; });
