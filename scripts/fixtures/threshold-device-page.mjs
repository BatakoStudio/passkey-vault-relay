import { createThresholdDeliverySender } from "../../packages/passkey-vault-sdk/src/threshold-delivery.mjs";
import { createThresholdBrowserClient, createThresholdBrowserStore, createThresholdPasskey } from "../../packages/passkey-vault-sdk/src/threshold-browser.mjs";

const output = document.querySelector("output");
const controls = Object.fromEntries([...document.querySelectorAll("button")].map(b => [b.id, b]));
const store = createThresholdBrowserStore();
const recoveryTab = new URLSearchParams(location.search).get("recovery") === "1";
const token = location.hash.slice(1) || sessionStorage.getItem("pv-lab");
const fixtureFetch = (url, init) => fetch(url, { ...init, headers: { ...init?.headers, "x-fixture-token": token } });
const client = createThresholdBrowserClient({ fetcher: fixtureFetch, devices: store });
const post = async (path, body = {}) => {
  const response = await fixtureFetch(path, {
    method: "POST", redirect: "error", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  if (!response.ok) {
    const problem = await response.json().catch(() => ({}));
    throw Error(problem.error ?? "HTTP " + response.status);
  }
  return response.json();
};
let fixture, device, credentialId, unlock, session, enableReceiver, update, install, openPrepared, enrollmentGesture, enrollmentFallback, selfRestore, storeKey, busy = false;
let shareConfirmed, shareAccess, installedSender, sharingTargets = [];
const field = id => document.getElementById(id);
const actions = {
  prepareShare: async () => {
    shareConfirmed = null;
    controls.sendShare.disabled = true;
    const request = sharingTargets.find(row => row.deviceId === field("sharingTargets").value);
    if (!request) throw Error("共有先を選んでください");
    const sender = await createThresholdDeliverySender();
    const seal = await store.prepareShare(device, request, sender.keyPair);
    shareConfirmed = { seal, sender: sender.publicKey };
    controls.sendShare.disabled = false;
    return "共有先の端末コード「" + request.deviceId.slice(-6) + "」を確認し、パスキーで共有を許可してください。";
  },
  sendShare: async () => {
    const operation = shareConfirmed;
    shareConfirmed = null;
    controls.sendShare.disabled = true;
    const packet = await operation.seal();
    await post("/lab/share", { packet, sender: operation.sender, source: device.deviceId, shareAccess });
    await loadSharingTargets();
    return "共有しました。新しい端末で「承認を確認」を押してください。";
  },
  register: async () => {
    if (fixture.browserRestore) {
      let enrollment;
      if (enrollmentFallback) enrollment = await enrollmentFallback();
      else {
        const result = await enrollmentGesture();
        if (result.state === "needs-verification") {
          enrollmentFallback = result.finish;
          controls.register.textContent = "パスキーで登録を完了";
          return "パスキーは作成済みです。この端末では、登録を完了するためにもう一度だけ認証が必要です。";
        }
        enrollment = result.enrollment;
      }
      enrollmentFallback = null;
      controls.register.disabled = true;
      return review(enrollment);
    }
    if (fixture.approval) {
      let enrollment;
      if (credentialId) {
        enrollment = await store.registerReceiver({ ...device, credentialId });
      } else {
        const result = await store.beginRegistration({ ...device, label: "Passkey Vault 実機検証" });
        if (result.state === "needs-verification") {
          credentialId = result.credentialId;
          sessionStorage.setItem("pv-credential:" + fixture.run, JSON.stringify(Array.from(credentialId)));
          controls.register.textContent = "パスキーで登録を完了";
          return "パスキーは作成済みです。この端末では、登録を完了するためにもう一度だけ認証が必要です。";
        }
        enrollment = result.enrollment;
      }
      sessionStorage.removeItem("pv-credential:" + fixture.run);
      controls.register.disabled = true;
      return review(enrollment);
    }
    credentialId = await createThresholdPasskey({ deviceId: device.deviceId, label: "Passkey Vault 実機検証" });
    controls.register.disabled = true;
    controls.protect.disabled = false;
    return "登録成功。次に「2 持ち分を保護」。";
  },
  reviewStatus: async () => review(await store.getDevice(device)),
  forgetBrowser: async () => {
    const db = await new Promise((resolve, reject) => {
      const open = indexedDB.open("passkey-vault-threshold", 1);
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction("devices", "readwrite");
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
        tx.objectStore("devices").delete([device.vaultId, device.deviceId]);
      });
    } finally { db.close(); }
    session?.close();
    localStorage.removeItem(storeKey);
    location.reload();
    return "ブラウザ登録を消しました。";
  },
  restoreOptions: async () => {
    selfRestore = null;
    controls.selfRestore.disabled = true;
    selfRestore = await client.prepareBrowserRestore(document.getElementById("restoreDevice").value, fixture.sender);
    controls.selfRestore.disabled = false;
    return "「既存のパスキーで復旧」を押してください。";
  },
  selfRestore: async () => {
    controls.selfRestore.disabled = true;
    try {
      const recovered = await selfRestore();
      selfRestore = null;
      session?.close();
      session = recovered.session;
      device = { vaultId: recovered.vaultId, deviceId: recovered.deviceId };
      localStorage.setItem(storeKey, recovered.deviceId);
      controls.register.disabled = true;
      controls.forgetBrowser.disabled = false;
      controls.openRecord.disabled = true;
      controls.restoreOptions.disabled = true;
      const value = await open(0);
      controls.readNext.disabled = !value.startsWith("復号成功");
      await refreshOpen();
      return value;
    } catch (error) {
      throw Error(error.message + "。「復旧を確認」から再試行できます。");
    }
  },
  protect: async () => {
    const enrollment = await store.enroll({ ...device, credentialId, share: fixture.share });
    await prepare(enrollment);
    if (fixture.sender) return "保護成功。次に「更新を受け取る端末登録」。";
    return "保護成功。次に「3 パスキーで解除」。";
  },
  unlock: async () => {
    session?.close();
    session = null;
    controls.read1.disabled = controls.read2.disabled = true;
    session = await unlock();
    controls.read1.disabled = controls.read2.disabled = false;
    return "解除成功。「4 1件目を復号」を押す。";
  },
  receiver: async () => {
    const enrollment = await enableReceiver();
    await prepare(enrollment);
    return fixture.onePasskey ? "端末登録済み。次に「ログを開く」。" : "端末登録済み。次に「3 パスキーで解除」。";
  },
  rotate: async () => {
    await post("/lab/rotate", device);
    session?.close();
    session = null;
    controls.read1.disabled = controls.read2.disabled = controls.rotate.disabled = true;
    if (fixture.onePasskey) {
      controls.readNext.disabled = true;
      await refreshOpen();
      return "検証用の鍵を更新しました。次に「ログを開く」。";
    }
    return "検証用の鍵を更新しました。次に「更新を確認」。";
  },
  openRecord: async () => {
    session?.close();
    session = null;
    controls.readNext.disabled = true;
    if (!openPrepared) return "403: この端末ではログを開けません。";
    try {
      session = await openPrepared();
      const value = await open(0);
      controls.readNext.disabled = !value.startsWith("復号成功");
      if (fixture.sharing && value.startsWith("復号成功")) await loadSharingTargets();
      if (controls.readNext.disabled) await refreshOpen();
      return value;
    } catch (error) {
      await refreshOpen();
      throw error;
    }
  },
  readNext: () => open(1),
  check: async () => {
    update = install = null;
    controls.unwrap.disabled = controls.save.disabled = true;
    try { update = await client.prepareUpdate(device, fixture.sender); }
    catch (error) { if (error.status === 403) return "403: 更新を取得できません。"; throw error; }
    if (!update) return "この端末は更新済みです。";
    controls.unwrap.disabled = false;
    return "新しい持ち分を受信。次に「新しい持ち分をパスキーで開く」。";
  },
  unwrap: async () => {
    install = await update.unwrap();
    controls.unwrap.disabled = true;
    controls.save.disabled = false;
    return "持ち分を開きました。保存する前に再読み込みすると、更新の確認から再開できます。";
  },
  save: async () => {
    const persist = install;
    install = null;
    controls.save.disabled = true;
    try { await persist(); }
    catch (error) { throw Error(error.message + "。「更新を確認」からやり直してください"); }
    session?.close();
    session = null;
    controls.read1.disabled = controls.read2.disabled = true;
    unlock = await client.prepareUnlock(device);
    return "更新を保存しました。次に「3 パスキーで解除」、そのあと「4 1件目を復号」。";
  },
  read1: () => open(0),
  read2: () => open(1),
  revoke: async () => {
    await post("/lab/revoke", device);
    controls.revoke.disabled = true;
    return fixture.onePasskey ? "失効済み。この端末ではログを開けません。" :
      "失効済み。再度「4 1件目を復号」を押すと403になる。";
  },
};
async function open(index) {
  const { id, row } = fixture.rows[index];
  try { return "復号成功: " + await session.open(fixture.publicKey, id, row); }
  catch (error) { if (error.status === 403) return "403: 復号要求を拒否。"; throw error; }
}
async function loadSharingTargets() {
  const { targets } = await post("/lab/sharing-targets", { source: device.deviceId, shareAccess });
  sharingTargets = targets;
  shareConfirmed = null;
  controls.sendShare.disabled = true;
  const select = field("sharingTargets");
  select.replaceChildren(new Option("選択してください", ""), ...targets.map(row =>
    new Option("端末 " + row.deviceId.slice(-6), row.deviceId)));
  select.onchange = () => {
    shareConfirmed = null;
    controls.sendShare.disabled = true;
  };
  controls.prepareShare.disabled = targets.length === 0;
}
async function review(enrollment) {
  const state = await post(fixture.browserRestore && !enrollment.restoreSetup ? "/lab/device-state" : "/lab/apply", fixture.sharing ? { ...enrollment, shareAccess } : enrollment);
  if (fixture.browserRestore && state.approved && !state.revoked) controls.forgetBrowser.disabled = false;
  controls.reviewStatus.disabled = false;
  const code = device.deviceId.slice(-6);
  if (fixture.sharing) {
    installedSender = state.sender;
    if (state.registered && !state.approved && !state.revoked) {
      controls.openRecord.disabled = true;
      return "端末登録は承認済み。データの共有待ちです。";
    }
    if (!state.revoked && state.approved && (await store.deviceEpoch(device)) >= 1) await loadSharingTargets();
  }
  if (state.revoked) {
    controls.openRecord.disabled = true;
    return "この端末は失効済みです。";
  }
  if (!state.approved) return "承認待ち。管理者に端末コード「" + code + "」を伝えてください。";
  await refreshOpen();
  return "端末コード「" + code + "」は承認済み。「ログを開く」を押してください。";
}
async function refreshOpen() {
  controls.openRecord.disabled = true;
  openPrepared = null;
  try {
    openPrepared = await client.prepareOpen(device, fixture.sharing
      ? installedSender || fixture.sender
      : fixture.sender);
  }
  catch (error) { if (error.status !== 403) throw error; }
  finally { controls.openRecord.disabled = false; }
}
async function prepare(enrollment) {
  controls.register.disabled = controls.protect.disabled = true;
  if (fixture.sender && !enrollment.deliveryKey) {
    enableReceiver = await store.prepareReceiver(device);
    controls.receiver.disabled = false;
    return;
  }
  await post("/lab/approve", enrollment);
  if (fixture.onePasskey) await refreshOpen();
  else unlock = await client.prepareUnlock(device);
  controls.register.disabled = controls.protect.disabled = true;
  controls.unlock.disabled = controls.revoke.disabled = false;
  if (fixture.sender) {
    controls.receiver.disabled = true;
    controls.rotate.disabled = controls.check.disabled = false;
  }
}
for (const [id, button] of Object.entries(controls)) button.addEventListener("click", async () => {
  if (busy || button.disabled) return;
  busy = true;
  try { output.textContent = await actions[id](); }
  catch (error) { output.textContent = error.name + ": " + error.message; }
  finally { busy = false; }
});
async function start() {
  if (!isSecureContext || !globalThis.PublicKeyCredential) throw Error("セキュア接続とWebAuthnが必要です");
  if (!/^[0-9a-f]{64}$/.test(token ?? "")) throw Error("案内された検証リンクを開いてください");
  sessionStorage.setItem("pv-lab", token);
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  fixture = await post("/lab/fixture");
  if (recoveryTab) fixture.run += ":new-device";
  if (recoveryTab && !fixture.recovery) throw Error("この画面は復旧検証に対応していません");
  const name = "pv-device:" + fixture.run + (recoveryTab ? ":recovery" : "");
  storeKey = name;
  let deviceId = localStorage.getItem(name);
  if (!deviceId) {
    deviceId = "lab-" + Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem(name, deviceId);
  }
  device = { vaultId: "vault", deviceId };
  if (fixture.sharing) {
    const accessKey = name + ":sharing";
    shareAccess = localStorage.getItem(accessKey);
    if (!shareAccess) {
      shareAccess = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, "0")).join("");
      localStorage.setItem(accessKey, shareAccess);
    }
  }
  const enrollment = await store.getDevice(device);
  if (fixture.browserRestore && !enrollment) {
    const { credentials } = await post("/api/threshold/browser-restore/credentials");
    const select = document.getElementById("restoreDevice");
    select.replaceChildren(...credentials.map(({ credentialId, deviceId }) => new Option(deviceId.slice(-6), credentialId)));
    controls.restoreOptions.disabled = credentials.length === 0;
    try {
      enrollmentGesture = await store.prepareVerifiedRegistration(device, payload => post("/lab/verified-registration", payload));
      controls.register.disabled = false;
    } catch (error) {
      if (!credentials.length) throw error;
    }
    output.textContent = credentials.length ? "新しい端末の登録、または既存パスキーの復旧ができます。"
      : "「この端末を登録」を押してください。";
    return;
  }
  if (fixture.approval) {
    if (enrollment) {
      output.textContent = await review(enrollment);
    } else {
      const saved = sessionStorage.getItem("pv-credential:" + fixture.run);
      if (saved) {
        credentialId = Uint8Array.from(JSON.parse(saved));
        controls.register.textContent = "パスキーで登録を完了";
      }
      controls.register.disabled = false;
      output.textContent = saved ? "「パスキーで登録を完了」を押してください。" : "「この端末を登録」を押してください。";
    }
    return;
  }
  if (enrollment) {
    await prepare(enrollment);
    output.textContent = fixture.sender && !enrollment.deliveryKey
      ? "「更新を受け取る端末登録」を押す。"
      : fixture.onePasskey ? "端末登録済み。「ログを開く」を押してください。"
      : "端末登録済み。初回は「3 パスキーで解除」。鍵を更新後なら「更新を確認」。";
  } else {
    if (!fixture.share) throw Error("更新開始後の新規登録はできません");
    controls.register.disabled = false;
    output.textContent = "未登録。「1 パスキーを登録」を押す。";
  }
}
document.addEventListener("visibilitychange", () => {
  if (!fixture?.onePasskey || document.hidden || controls.openRecord.disabled || busy) return;
  refreshOpen().catch(error => { output.textContent = error.message; });
});
start().catch(error => { output.textContent = error.message; });
