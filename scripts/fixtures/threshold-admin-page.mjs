const token = location.hash.slice(1) || sessionStorage.getItem("pv-admin");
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
        : [["approve", "承認"]]) {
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
    if (action !== "list") await post(action, body);
    await refresh();
    status.textContent = ({ approve: "承認しました", revoke: "失効しました", rotate: "鍵を更新しました", list: "申請を更新しました" })[action];
  } catch (e) { status.textContent = e.message; }
  finally { busy = false; }
}
if (/^[0-9a-f]{64}$/.test(token ?? "")) {
  sessionStorage.setItem("pv-admin", token);
  history.replaceState(null, "", location.pathname);
  document.getElementById("refresh").onclick = () => perform("list");
  document.getElementById("rotate").onclick = () => perform("rotate");
  perform("list");
} else status.textContent = "管理者用の検証リンクを開いてください。";
