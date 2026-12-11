import { recoveryKeyPdf, recoveryKeyLines } from "./recovery-key-pdf.mjs";
const token = location.hash.slice(1) || sessionStorage.getItem("pv-admin");
let backupUrl, pdfUrl, issuedEpoch;
function clearKit() {
  for (const url of [backupUrl, pdfUrl]) if (url) URL.revokeObjectURL(url);
  backupUrl = pdfUrl = issuedEpoch = undefined;
  for (const id of ["backupFile", "recoveryPdf"]) document.getElementById(id)?.removeAttribute("href");
  document.getElementById("backupFile")?.setAttribute("hidden", "");
  document.getElementById("issuedKit")?.setAttribute("hidden", "");
  const key = document.getElementById("issuedKey"), print = document.getElementById("recoveryPrint");
  if (key) key.value = "";
  if (print) print.textContent = "";
}
addEventListener("pagehide", clearKit);
addEventListener("afterprint", () => {
  const print = document.getElementById("recoveryPrint");
  if (print) print.textContent = "";
});

const status = document.querySelector("output"), list = document.getElementById("devices");
let busy = false;
const post = async (action, body = {}) => {
  const res = await fetch("/admin/" + action, { method: "POST", redirect: "error",
    headers: { "content-type": "application/json", "x-fixture-token": token }, body: JSON.stringify(body) });
  const result = await res.json();
  if (!res.ok) throw Error(result.error ?? "HTTP " + res.status);
  return result;
};
async function refresh() {
  const result = await post("list");
  if (issuedEpoch !== undefined && issuedEpoch !== result.generation) clearKit();
  list.replaceChildren(...result.devices.map(device => {
    const row = document.createElement("li");
    row.textContent = device.code + " " + (device.revoked ? "失効済み" : device.approved ? "承認済み" : "承認待ち");
    if (!device.revoked) {
      for (const [action, label] of device.approved ? [["approve", "承認を再試行"], ["revoke", "失効"]]
        : result.recovery && result.generation === 2 ? [["restore", "この端末を復旧"]] : [["approve", "承認"]]) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = label;
        button.dataset.action = action;
        button.onclick = () => perform(action, { deviceId: device.deviceId });
        row.append(button);
      }
    }
    return row;
  }));
}
async function perform(action, body) {
  if (busy) return;
  busy = true;
  try {
    if (action === "backup") {
      const { backup, recoveryKey } = await post("backup");
      clearKit();
      const serialized = JSON.stringify(backup);
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(serialized));
      const setId = Array.from(new Uint8Array(digest).slice(0, 8), b => b.toString(16).padStart(2, "0")).join("");
      const pdf = recoveryKeyPdf(backup.epoch, setId, recoveryKey);
      issuedEpoch = backup.epoch;
      backupUrl = URL.createObjectURL(new Blob([serialized], { type: "application/json" }));
      const link = document.getElementById("backupFile");
      link.href = backupUrl;
      link.download = "passkey-vault-recovery-generation-" + backup.epoch + "-" + setId + ".json";
      link.hidden = false;
      const pdfLink = document.getElementById("recoveryPdf");
      pdfUrl = URL.createObjectURL(new Blob([pdf], { type: "application/pdf" }));
      pdfLink.href = pdfUrl;
      pdfLink.download = "passkey-vault-recovery-key-" + setId + ".pdf";
      document.getElementById("issuedKey").value = recoveryKey;
      document.getElementById("kitId").textContent = "世代 " + backup.epoch + " / セットID " + setId;
      document.getElementById("issuedKit").hidden = false;
      document.getElementById("printKey").onclick = () => {
        if (issuedEpoch !== backup.epoch) return;
        document.getElementById("recoveryPrint").textContent = recoveryKeyLines(backup.epoch, setId,
          document.getElementById("issuedKey").value).join("\n\n");
        window.print();
      };
      document.getElementById("copyKey").onclick = async () => {
        try {
          await navigator.clipboard.writeText(document.getElementById("issuedKey").value);
          status.textContent = "復旧キーをコピーしました";
        } catch {
          document.getElementById("issuedKey").select();
          status.textContent = "表示された復旧キーを手動でコピーしてください";
        }
      };
    } else if (action === "restore") {
      const file = document.getElementById("restoreFile").files[0];
      const input = document.getElementById("restoreKey");
      if (!file || file.size > 2048 || !/^[a-fA-F0-9]{64}$/.test(input.value.trim())) {
        throw Error("バックアップファイルと復旧鍵を指定してください");
      }
      const backup = JSON.parse(await file.text());
      await post("restore", { ...body, backup, recoveryKey: input.value.trim().toLowerCase() });
      input.value = "";
    } else if (action !== "list") {
      await post(action, body);
      if (action === "rotate") clearKit();
    }
    await refresh();
    status.textContent = ({ approve: "承認しました", revoke: "失効しました", rotate: "鍵を更新しました", list: "申請を更新しました", backup: "復旧資料を取得しました", restore: "新しい端末を復旧しました" })[action];
  } catch (e) { status.textContent = e.message; }
  finally { busy = false; }
}
if (/^[0-9a-f]{64}$/.test(token ?? "")) {
  sessionStorage.setItem("pv-admin", token);
  history.replaceState(null, "", location.pathname);
  document.getElementById("refresh").onclick = () => perform("list");
  document.getElementById("rotate").onclick = () => perform("rotate");
  if (document.getElementById("backup")) document.getElementById("backup").onclick = () => perform("backup");
  perform("list");
} else status.textContent = "管理者用の検証リンクを開いてください。";
