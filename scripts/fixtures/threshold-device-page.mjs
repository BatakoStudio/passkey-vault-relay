import { createThresholdBrowserClient, createThresholdBrowserStore, createThresholdPasskey } from "../../packages/passkey-vault-sdk/src/threshold-browser.mjs";

const output = document.querySelector("output");
const controls = Object.fromEntries([...document.querySelectorAll("button")].map(b => [b.id, b]));
const store = createThresholdBrowserStore();
const token = location.hash.slice(1) || sessionStorage.getItem("pv-lab");
const fixtureFetch = (url, init) => fetch(url, { ...init, headers: { ...init?.headers, "x-fixture-token": token } });
const client = createThresholdBrowserClient({ fetcher: fixtureFetch, devices: store });
const post = async (path, body = {}) => {
  const response = await fixtureFetch(path, {
    method: "POST", redirect: "error", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  if (!response.ok) throw Error("HTTP " + response.status);
  return response.json();
};
let fixture, device, credentialId, unlock, session, busy = false;
const actions = {
  register: async () => {
    credentialId = await createThresholdPasskey({ deviceId: device.deviceId, label: "Passkey Vault 実機検証" });
    controls.register.disabled = true;
    controls.protect.disabled = false;
    return "登録成功。次に「2 持ち分を保護」。";
  },
  protect: async () => {
    const enrollment = await store.enroll({ ...device, credentialId, share: fixture.share });
    await prepare(enrollment);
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
  read1: () => open(0),
  read2: () => open(1),
  revoke: async () => {
    await post("/lab/revoke", device);
    controls.revoke.disabled = true;
    return "失効済み。再度「4 1件目を復号」を押すと403になる。";
  },
};
async function open(index) {
  const { id, row } = fixture.rows[index];
  try { return "復号成功: " + await session.open(fixture.publicKey, id, row); }
  catch (error) { if (error.status === 403) return "403: 復号要求を拒否。"; throw error; }
}
async function prepare(enrollment) {
  await post("/lab/approve", enrollment);
  unlock = await client.prepareUnlock(device);
  controls.register.disabled = controls.protect.disabled = true;
  controls.unlock.disabled = controls.revoke.disabled = false;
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
  if (location.hash) history.replaceState(null, "", location.pathname);
  fixture = await post("/lab/fixture");
  const name = "pv-device:" + fixture.run;
  let deviceId = localStorage.getItem(name);
  if (!deviceId) {
    deviceId = "lab-" + Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem(name, deviceId);
  }
  device = { vaultId: "vault", deviceId };
  const enrollment = await store.getDevice(device);
  if (enrollment) {
    await prepare(enrollment);
    output.textContent = "端末登録済み。現在はロック中。次に「3 パスキーで解除」。";
  } else {
    controls.register.disabled = false;
    output.textContent = "未登録。「1 パスキーを登録」を押す。";
  }
}
start().catch(error => { output.textContent = error.message; });
