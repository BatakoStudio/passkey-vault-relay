const token = location.hash.slice(1) || sessionStorage.getItem("pv-admin");
let backupUrl;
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
      if (backupUrl) URL.revokeObjectURL(backupUrl);
      backupUrl = URL.createObjectURL(new Blob([JSON.stringify(backup)], { type: "application/json" }));
      const link = document.getElementById("backupFile");
      link.href = backupUrl;
      link.download = "passkey-vault-recovery-generation-" + backup.epoch + ".json";
      link.hidden = false;
      document.getElementById("issuedKey").value = recoveryKey;
    } else if (action === "restore") {
      const file = document.getElementById("restoreFile").files[0];
      const input = document.getElementById("restoreKey");
      if (!file || file.size > 2048 || !/^[a-fA-F0-9]{64}$/.test(input.value.trim())) {
        throw Error("バックアップファイルと復旧鍵を指定してください");
      }
      const backup = JSON.parse(await file.text());
      await post("restore", { ...body, backup, recoveryKey: input.value.trim().toLowerCase() });
      input.value = "";
    } else if (action !== "list") await post(action, body);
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
