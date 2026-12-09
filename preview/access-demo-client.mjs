import { grant, newVault, read, seal, unlock } from "@batakostudio/passkey-vault/crypto";
import { authenticatePasskey, readPasskeyPrf, registerPasskey } from "@batakostudio/passkey-vault/passkey";

const el = id => document.getElementById(id);
const status = el("status");
const ttl = 120_000;
let revealed = null, timer, page = 1, revision = 0;
const makeRecord = prefix => "synthetic@example.invalid / " + prefix + (random()[0] % 254 + 1);
function syntheticIp(record) {
  const ip = record.split(" / ").at(-1);
  if (!/^(192[.]0[.]2|198[.]51[.]100)[.][0-9]{1,3}$/.test(ip)) throw Error("架空ログではありません");
  return ip;
}
function lockList() {
  ++revision;
  clearTimeout(timer);
  revealed = null;
  el("maskedIp").textContent = "••••";
}
async function showPage(number) {
  const current = ++revision;
  page = number;
  el("recordNumber").textContent = String(number);
  el("maskedIp").textContent = "••••";
  el("previousPage").disabled = number === 1;
  el("nextPage").disabled = number === 2;
  const session = revealed;
  if (!session || Date.now() >= session.until) { lockList(); return; }
  try {
    const { record } = await request(session.id + "/record?page=" + number);
    if (current !== revision) return;
    const plain = await read(session.key,session.id + (number === 1 ? "/record" : "/record/2"),record);
    if (current === revision && session === revealed && Date.now() < session.until) {
      el("maskedIp").textContent = syntheticIp(plain);
    }
  } catch (error) {
    if (current !== revision) return;
    lockList();
    throw error;
  }
}
async function openList(id,key) {
  lockList();
  revealed = {id,key,until:Date.now()+ttl};
  timer = setTimeout(lockList,ttl);
  await showPage(1);
}
const random = () => crypto.getRandomValues(new Uint8Array(32));
let a = null, b = null, verifiedInvite = null, registered = null, readChallenge = null, serverRead = null;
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
    finally { button.disabled = id === "previousPage" ? page === 1 : id === "nextPage" ? page === 2 : false; }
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
      a = await request("new","POST",{mode:el("mode").value,recipientSubject});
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
      const record = await seal(vault.publicKey,a.id + "/record",makeRecord("192.0.2."));
      const nextRecord = await seal(vault.publicKey,a.id + "/record/2",makeRecord("198.51.100."));
      await request(a.id + "/approve","POST",{approval,record,nextRecord});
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
    for (const event of ["pagehide","freeze"]) addEventListener(event,lockList);
    step("previousPage", async () => { await showPage(1); status.textContent = "1ページ目"; });
    step("nextPage", async () => { await showPage(2); status.textContent = "2ページ目"; });
    step("lockList", async () => { lockList(); status.textContent = "IPを隠しました"; });
    step("check", async () => {
      if (registered) throw Error("パスキー登録済みです。2cを押してください");
      const id = el("invitation").value.trim();
      if (!invitePattern.test(id)) throw Error("Aから受け取った招待コードを入力してください");
      const {mode} = await request(id + "/mode");
      const registration = mode === "server" ? await request(id + "/registration-options","POST",{}) : null;
      verifiedInvite = {id,mode,registration};
      el("invitation").readOnly = true;
      el("register").disabled = false;
      status.textContent = "招待を確認しました。2bを押してください";
    });
    step("register", async () => {
      if (!verifiedInvite) throw Error("先に2aで招待を確認してください");
      if (registered) throw Error("パスキー登録済みです。2cを押してください");
      if (!document.hasFocus()) throw Error("登録：Bのウィンドウを手前にして2bを押してください");
      const {id,mode,registration} = verifiedInvite;
      let credentialId, serverRegistration;
      if (registration) {
        const made = await registerPasskey(registration.options)
          .catch(error => { throw Error("パスキー登録：" + error.message); });
        credentialId = made.rawId;
        serverRegistration = {challengeId:registration.challengeId,registration:made.registration};
      } else {
        const credential = await navigator.credentials.create({ publicKey:{
        rp:{name:"Passkey Vault Relay 実機検証"},
        user:{id:random(),name:"relay-demo-" + id.slice(0,10),displayName:"Relay 実機検証 B"},
        challenge:random(), pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
        authenticatorSelection:{residentKey:"required",userVerification:"required"},attestation:"none",
      }}).catch(error => { throw Error("パスキー登録：" + error.message); });
        if (!credential) throw Error("パスキーの登録がキャンセルされました");
        credentialId = credential.rawId;
      }
      registered = {id,mode,credentialId,serverRegistration};
      el("apply").disabled = false;
      status.textContent = "パスキーを登録しました。2cを押してください";
    });
    step("apply", async () => {
      if (!registered) throw Error("先に2bでパスキーを登録してください");
      if (b) throw Error("この画面ではすでに申請済みです");
      if (!document.hasFocus()) throw Error("申請：Bのウィンドウを手前にして2cを押してください");
      const {id,mode,credentialId,serverRegistration} = registered;
      const salt = random();
      const secret = await readPasskeyPrf({id:credentialId,salt}).catch(error => { throw Error("パスキー認証：" + error.message); });
      const transit = await newVault();
      const transitBox = await grant(transit.privateKey,secret,id + "/transit");
      const server = serverRegistration ? {...serverRegistration, prfSalt:Array.from(salt), transitBox} : undefined;
      await request(id + "/apply","POST",{publicKey:transit.publicKey,server});
      b = {id,mode,credentialId,salt,transitBox};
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
      syntheticIp(log);
      await request(b.id + "/receipt","POST",{});
      await openList(b.id,key);
      status.textContent = b.mode === "server" ? "暗号化した鍵をサーバーに保存。復号成功" : "復号成功";
    });
    step("prepareRead", async () => {
      serverRead = null;
      readChallenge = null;
      el("openRead").disabled = true;
      el("authenticateRead").disabled = true;
      readChallenge = await request("server/read-options","POST",{});
      el("authenticateRead").disabled = false;
      status.textContent = "読み出す準備ができました。5bを押してください";
    });
    step("authenticateRead", async () => {
      if (!readChallenge) throw Error("先に5aを押してください");
      if (!document.hasFocus()) throw Error("Bのウィンドウを手前にして5bを押してください");
      const challenge = readChallenge;
      const {rawId,assertion} = await authenticatePasskey(challenge.options);
      readChallenge = null;
      const reply = await request("server/read","POST",{challengeId:challenge.challengeId,assertion});
      serverRead = {...reply,credentialId:rawId};
      el("openRead").disabled = false;
      status.textContent = "本人確認済み。5cを押してください";
    });
    step("openRead", async () => {
      if (!serverRead) throw Error("先に5bで本人確認してください");
      if (!document.hasFocus()) throw Error("Bのウィンドウを手前にして5cを押してください");
      const {id,credentialId,salt,transitBox,approval,record} = serverRead;
      const secret = await readPasskeyPrf({id:credentialId,salt:new Uint8Array(salt)});
      const transitKey = await unlock(transitBox,secret,id + "/transit");
      const key = JSON.parse(await read(transitKey,id + "/approval",approval));
      const log = await read(key,id + "/record",record);
      syntheticIp(log);
      serverRead = null;
      await openList(id,key);
      status.textContent = "サーバー保管の鍵で復号成功";
    });
  }
}
start().catch(error => { status.textContent = error.message; });
