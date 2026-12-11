// Tailnet or loopback only, synthetic data and a temporary Miniflare database.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { build } from "esbuild";

const html = (rotation, onePasskey, approval, browserRestore, sharing) => `<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passkey Vault 実機検証</title><style>
body{font:17px system-ui;max-width:36rem;margin:2rem auto;padding:0 1rem}
button{font:inherit;padding:.65rem;margin:.25rem;display:block}
output{display:block;margin:1rem 0;background:#f2f2f2;color:#171717;padding:1rem;overflow-wrap:anywhere}
</style><h1>Passkey Vault 実機検証</h1>
<p>架空データのみ。通常タブで開いてください。各ボタンで必要なときだけパスキーを求めます。</p>
<button disabled id="register">${approval ? "この端末を登録" : "1 パスキーを登録"}</button><button disabled id="protect"${approval ? " hidden" : ""}>2 持ち分を保護</button>
${approval ? '<button id="reviewStatus" disabled>承認を確認</button>' : ""}
<button disabled id="unlock"${onePasskey ? " hidden" : ""}>3 パスキーで解除</button>
<button disabled id="read1"${onePasskey ? " hidden" : ""}>4 1件目を復号</button>
<button disabled id="read2"${onePasskey ? " hidden" : ""}>5 2件目を復号</button>
${onePasskey ? `<button disabled id="openRecord">ログを開く</button>
<button disabled id="readNext">次のログ</button>${approval ? "" : "<h2>管理者の操作（検証用）</h2>"}` : ""}
<button disabled id="revoke"${approval ? " hidden" : ""}>${onePasskey ? "この端末を失効" : "6 この検証端末を失効"}</button>
${rotation ? `<button disabled id="receiver"${approval ? " hidden" : ""}>更新を受け取る端末登録</button>
<button disabled id="rotate"${approval ? " hidden" : ""}>検証用の鍵を更新</button>
<button disabled id="check"${onePasskey ? " hidden" : ""}>更新を確認</button>
<button disabled id="unwrap"${onePasskey ? " hidden" : ""}>新しい持ち分をパスキーで開く</button>
<button disabled id="save"${onePasskey ? " hidden" : ""}>新しい持ち分を保存</button>` : ""}
${browserRestore ? `<h2>ブラウザのデータを失ったとき</h2>
<button disabled id="forgetBrowser">この検証サイトのブラウザ登録を消す</button>
<label for="restoreDevice">復旧する端末コード</label><select id="restoreDevice"></select>
<button disabled id="restoreOptions">復旧を確認</button><button disabled id="selfRestore">既存のパスキーで復旧</button>` : ""}
${sharing ? `<h2>端末間の共有（検証用）</h2>
<p>Bの共有申請をAに、共有後にAに出る確認キーをBに直接渡してください。</p>
<label>この端末の共有申請 <textarea id="ownShare" readonly></textarea></label>
<label>共有先の申請 <textarea id="targetShare"></textarea></label>
<button disabled id="prepareShare">共有先を確認</button>
<button disabled id="sendShare">パスキーで共有を許可</button>
<label>今回の共有確認キー <textarea id="issuedSender" readonly></textarea></label>
<label>Aから受け取った共有確認キー <textarea id="acceptedSender"></textarea></label>` : ""}
<output aria-live="polite">準備中</output><script defer src="/fixture.js"></script></html>`;

export async function serveThresholdDeviceLab({ root, share, publicKey, rows, request, approve, revoke, rotation, browserRestore, options = {} }) {
  const onePasskey = Boolean(rotation && options.onePasskey);
  const approval = Boolean(onePasskey && options.approval);
  const sharing = Boolean(approval && options.sharing);
  const recovery = Boolean(approval && options.recovery && !sharing);
  const adminToken = randomBytes(32);
  const pending = new Map(), ready = new Set();
  const adminHtml = `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>端末管理（検証用）</title><h1>端末管理（検証用）</h1><button id="refresh">申請を更新</button><button id="rotate"${sharing ? " hidden" : ""}>残した端末向けに鍵を更新</button><ul id="devices"></ul>${recovery ? `<h2>全端末を失った場合の復旧（架空データ）</h2>
  <button id="backup">現在の復旧資料を取得</button><a id="backupFile" hidden>暗号化バックアップを保存</a>
  <style>@media screen { #recoveryPrint { display:none } } @media print { html body > :not(#recoveryPrint) { display:none !important } #recoveryPrint { white-space:pre-wrap; overflow-wrap:anywhere; font:14pt monospace } }</style>
  <section id="issuedKit" hidden>
  <p id="kitId"></p><p><label>復旧キー <input id="issuedKey" readonly size="34" autocomplete="off"></label></p>
  <button id="copyKey">復旧キーをコピー</button>
  <a id="recoveryPdf" target="_blank" rel="noopener noreferrer">復旧キーをPDFで保存（別タブ）</a>
  <button id="printKey">復旧キーを印刷</button>
  <p>PDFと紙には復旧キーが含まれます。暗号化バックアップと別の場所に保管してください。</p>
  </section><pre id="recoveryPrint"></pre>
  <p><label>復旧用バックアップ <input id="restoreFile" type="file" accept=".json,application/json"></label></p>
  <p><label>復旧鍵を貼る <input id="restoreKey" type="password" autocomplete="off"></label></p>
  ` : ""}<output aria-live="polite"></output><script defer src="/admin.js"></script>`;
  const port = options.port ?? 18792;
  const local = options.url ?? "http://localhost:" + port;
  const origin = new URL(local);
  if (origin.origin !== local || !Number.isInteger(port) || port < 1024 || port > 65535 ||
      !(origin.protocol === "https:" || origin.hostname === "localhost" && origin.protocol === "http:")) {
    throw Error("Invalid device lab origin");
  }
  const token = randomBytes(32), run = randomBytes(8).toString("hex");
  const key = token.toString("hex");
  const allowed = new Map();
  const revoked = new Set();
  let generation = 1, mutating = false;
  const bundle = await build({ absWorkingDir: root, entryPoints: ["scripts/fixtures/threshold-device-page.mjs"],
    write: false, bundle: true, platform: "browser", format: "iife" });
  const adminJs = approval ? await build({ absWorkingDir: root, entryPoints: ["scripts/fixtures/threshold-admin-page.mjs"],
    write: false, bundle: true, platform: "browser", format: "iife" }) : null;
  const server = createServer(async (req, res) => {
    res.setHeader("cache-control", "no-store");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("content-security-policy",
      "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
    const json = (code, value) => res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(value));
    try {
      if (req.method === "GET" && (req.url === "/" || recovery && req.url === "/?recovery=1")) {
        return res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html(rotation, onePasskey, approval, browserRestore, sharing));
      }
      if (req.method === "GET" && req.url === "/fixture.js") {
        return res.writeHead(200, { "content-type": "text/javascript" }).end(bundle.outputFiles[0].text);
      }
      if (approval && req.method === "GET" && req.url === "/admin") {
        return res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(adminHtml);
      }
      if (approval && req.method === "GET" && req.url === "/admin.js") {
        return res.writeHead(200, { "content-type": "text/javascript" }).end(adminJs.outputFiles[0].text);
      }
      if (req.method !== "POST") return json(404, {});
      const management = approval && req.url.startsWith("/admin/");
      const supplied = req.headers["x-fixture-token"];
      if (req.headers.origin !== local || typeof supplied !== "string" || !/^[a-f0-9]{64}$/.test(supplied) ||
          !timingSafeEqual(management ? adminToken : token, Buffer.from(supplied, "hex"))) return json(403, {});
      if (req.headers["content-type"] !== "application/json") return json(415, {});
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > (browserRestore && req.url === "/lab/apply" ? 16000 : 4096)) return json(413, {});
        chunks.push(chunk);
      }
      let payload;
      try { payload = JSON.parse(Buffer.concat(chunks)); } catch { return json(400, {}); }
      if (req.url === "/lab/fixture") return json(200, { run, share: !approval && generation === 1 ? share : null,
        publicKey, rows, sender: rotation?.sender, onePasskey, approval, recovery, sharing, browserRestore: Boolean(browserRestore) });
      if (browserRestore && req.url === "/lab/verified-registration") {
        const { deviceId, proofKey } = payload ?? {};
        if (generation !== 1 || pending.size >= 2 || typeof deviceId !== "string" ||
            !/^lab-[a-f0-9]{32}$/.test(deviceId) || typeof proofKey !== "string" ||
            !/^04[a-f0-9]{128}$/.test(proofKey)) return json(403, {});
        const challenge = await browserRestore.begin(deviceId, proofKey);
        return challenge ? json(200, challenge) : json(403, {});
      }
      if (browserRestore && req.url === "/lab/device-state") {
        if (typeof payload?.deviceId !== "string" || typeof payload.proofKey !== "string") return json(400, {});
        return json(200, await browserRestore.status(payload));
      }
      const zeroActive = () => ready.size === revoked.size;
      if (approval && req.url === "/lab/apply") {
        const { vaultId, deviceId, proofKey, deliveryKey, restoreSetup } = payload ?? {};
        if (vaultId !== "vault" || typeof deviceId !== "string" || !/^lab-[a-f0-9]{32}$/.test(deviceId) ||
            typeof proofKey !== "string" || typeof deliveryKey !== "string" ||
            !/^04[a-f0-9]{128}$/.test(proofKey) || !/^04[a-f0-9]{128}$/.test(deliveryKey)) return json(400, {});
        const existing = pending.get(deviceId);
        if (existing) return existing.proofKey === proofKey && existing.deliveryKey === deliveryKey ?
          json(200, { approved: ready.has(deviceId), registered: allowed.has(deviceId), initial: sharing && deviceId === pending.keys().next().value, revoked: revoked.has(deviceId) }) : json(403, {});
        const canRegister = generation === 1 && pending.size < 2 ||
          recovery && generation === 2 && ready.size === 2 && zeroActive() && pending.size < 3;
        if (!canRegister) return json(409, { error: "現在は新しい端末を登録できません" });
        const verified = browserRestore ? await browserRestore.verify({ deviceId, proofKey, deliveryKey, restoreSetup }) : null;
        if (browserRestore && !verified) return json(403, { error: "パスキーの登録を確認できませんでした" });
        if (pending.size >= (recovery && generation === 2 ? 3 : 2) || pending.has(deviceId)) return json(409, {});
        pending.set(deviceId, { vaultId, deviceId, proofKey, deliveryKey, verified });
        return json(200, { approved: false });
      }
      if (sharing && req.url === "/lab/share") {
        const { packet, recipient } = payload ?? {};
        const target = allowed.get(packet?.deviceId);
        if (!target || target.deviceId === pending.keys().next().value ||
            ready.has(target.deviceId) || revoked.has(target.deviceId) || packet.epoch !== 1 ||
            recipient !== target.deliveryKey || packet.recipientPublic !== target.deliveryKey) {
          return json(403, { error: "共有先が登録されていません" });
        }
        if (!await rotation.share(packet)) return json(409, { error: "共有を完了できませんでした" });
        ready.add(target.deviceId);
        return json(200, { ok: true });
      }
      if (management && req.url === "/admin/list") return json(200, {
        generation, recovery, sharing, devices: [...pending.keys()].map(deviceId => ({
          deviceId, code: deviceId.slice(-6), approved: sharing ? allowed.has(deviceId) : ready.has(deviceId), revoked: revoked.has(deviceId),
        })),
      });
      if (management && recovery && req.url === "/admin/backup") {
        return json(200, await rotation.backup(generation));
      }
      if (management && ["/admin/approve", "/admin/revoke", "/admin/rotate", "/admin/restore"].includes(req.url)) {
        if (mutating) return json(409, { error: "操作を実行中です" });
        mutating = true;
        try {
          const id = payload?.deviceId;
          if (req.url === "/admin/approve") {
            const row = pending.get(id);
            if (!row || generation !== 1 || revoked.has(id)) return json(409, {});
            if (!allowed.has(id)) {
              const reply = await approve(row);
              if (reply.status !== 200) return json(reply.status, await reply.json());
              allowed.set(id, row);
            }
            if (browserRestore && !await browserRestore.bind(id, row.verified)) {
              return json(409, { error: "パスキー登録の確認が完了しませんでした" });
            }
            if (sharing && id !== pending.keys().next().value) return json(200, { ok: true });
            const ok = await rotation.bootstrap(row);
            if (!ok) return json(409, { error: "初回の配布準備が未完了。承認を再試行してください" });
            ready.add(id);
            return json(200, { ok: true });
          }
          if (req.url === "/admin/restore") {
            const row = pending.get(id);
            if (!recovery || generation !== 2 || !zeroActive() || !row || revoked.has(id) || ready.has(id)) {
              return json(409, { error: "失効済みではない新しい端末の申請が必要です" });
            }
            try {
              const ok = await rotation.restore(row, payload.backup, payload.recoveryKey, {
                approve: async () => {
                  if (allowed.has(id)) return true;
                  const reply = await approve(row);
                  if (reply.status !== 200) return false;
                  allowed.set(id, row);
                  return true;
                },
              });
              if (!ok) return json(409, { error: "復旧用の登録を完了できませんでした" });
            } catch {
              return json(409, { error: "現在の世代のバックアップと正しい復旧鍵が必要です" });
            }
            ready.add(id);
            return json(200, { ok: true });
          }
          if (sharing) return json(409, { error: "この検証では鍵の更新と失効は行いません" });
          if (req.url === "/admin/revoke") {
            const mayRevokeLast = recovery && generation === 2 && revoked.size === 1;
            if (ready.size !== 2 || (!mayRevokeLast && revoked.size !== 0) || !ready.has(id) || revoked.has(id)) {
              return json(409, { error: "2台承認したあとに、片方を失効してください" });
            }
            const reply = await revoke({ vaultId: "vault", deviceId: id });
            if (reply.status === 200) revoked.add(id);
            return json(reply.status, await reply.json());
          }
          if (generation === 2) return json(200, { generation });
          if (ready.size !== 2 || revoked.size !== 1) return json(409, { error: "先に1台だけ失効してください" });
          const survivor = [...allowed.values()].find(row => !revoked.has(row.deviceId));
          if (!await rotation.activate(survivor)) return json(409, { error: "更新を有効にできませんでした" });
          generation = 2;
          return json(200, { generation });
        } finally { mutating = false; }
      }
      if (["/lab/approve", "/lab/revoke", "/lab/rotate"].includes(req.url)) {
        if (approval) return json(404, {});
        const { deviceId, proofKey, vaultId, deliveryKey } = payload ?? {};
        if (vaultId !== "vault" || !/^lab-[a-f0-9]{32}$/.test(deviceId ?? "")) return json(400, {});
        if (mutating) return json(409, { error: "検証用の操作を実行中です" });
        mutating = true;
        try {
          const existing = allowed.get(deviceId);
          if (req.url === "/lab/approve") {
            if (existing) return existing.proofKey === proofKey && existing.deliveryKey === deliveryKey
              ? json(200, { ok: true }) : json(403, {});
            if (rotation && (generation !== 1 || allowed.size >= 2 || !deliveryKey)) return json(409, {
              error: "この検証は更新前に登録した2台だけが対象です",
            });
            const reply = await approve({ vaultId, deviceId, proofKey, deliveryKey });
            if (reply.status === 200) allowed.set(deviceId, { proofKey, deliveryKey });
            return json(reply.status, await reply.json());
          }
          if (!existing) return json(403, {});
          if (req.url === "/lab/rotate") {
            if (!rotation || revoked.has(deviceId)) return json(403, {});
            if (generation === 2) return json(200, { generation });
            if (allowed.size !== 2 || revoked.size !== 1) return json(409, {
              error: "先に2台を登録し、片方だけ失効させてください",
            });
            if (!await rotation.activate({ vaultId, deviceId, deliveryKey: existing.deliveryKey })) {
              return json(409, { error: "更新を有効にできませんでした" });
            }
            generation = 2;
            return json(200, { generation });
          }
          if (rotation && (allowed.size !== 2 || revoked.size !== 0)) return json(409, {
            error: "失効できるのは、2台登録したあとの1台だけです",
          });
          const reply = await revoke({ vaultId, deviceId });
          if (reply.status === 200) revoked.add(deviceId);
          return json(reply.status, await reply.json());
        } finally { mutating = false; }
      }
      const restoreRoute = browserRestore && ["/api/threshold/browser-restore/credentials",
        "/api/threshold/browser-restore/options", "/api/threshold/browser-restore/finish"].includes(req.url) ?
        req.url.slice("/api/threshold/".length) : null;
      const route = restoreRoute ?? (req.url === "/api/threshold/session" ? "session" :
        req.url === "/api/threshold/contribute" ? "contribute" :
        rotation && req.url === "/api/threshold/delivery" ? "delivery" : null);
      if (!route) return json(404, {});
      const reply = await request(route, payload, generation);
      return json(reply.status, await reply.json());
    } catch { if (!res.headersSent) json(500, {}); else res.end(); }
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  const close = () => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
  return { link: local + "/#" + key, adminLink: approval ? local + "/admin#" + adminToken.toString("hex") : null, async wait() {
    try { await delay(2 * 60 * 60 * 1000); } finally { await close(); }
  }, close };
}
