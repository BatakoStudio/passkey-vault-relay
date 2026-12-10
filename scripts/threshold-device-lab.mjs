// Tailnet or loopback only, synthetic data and a temporary Miniflare database.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { build } from "esbuild";

const html = `<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passkey Vault 実機検証</title><style>
body{font:17px system-ui;max-width:36rem;margin:2rem auto;padding:0 1rem}
button{font:inherit;padding:.65rem;margin:.25rem;display:block}
output{display:block;margin:1rem 0;background:#f2f2f2;color:#171717;padding:1rem;overflow-wrap:anywhere}
</style><h1>Passkey Vault 実機検証</h1>
<p>架空データのみ。通常タブで開いてください。最初の2操作ではそれぞれパスキーが求められます。</p>
<button disabled id="register">1 パスキーを登録</button><button disabled id="protect">2 持ち分を保護</button>
<button disabled id="unlock">3 パスキーで解除</button><button disabled id="read1">4 1件目を復号</button>
<button disabled id="read2">5 2件目を復号</button><button disabled id="revoke">6 この検証端末を失効</button>
<output aria-live="polite">準備中</output><script defer src="/fixture.js"></script></html>`;

export async function serveThresholdDeviceLab({ root, share, publicKey, rows, request, approve, revoke, options = {} }) {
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
  const bundle = await build({ absWorkingDir: root, entryPoints: ["scripts/fixtures/threshold-device-page.mjs"],
    write: false, bundle: true, platform: "browser", format: "iife" });
  const server = createServer(async (req, res) => {
    res.setHeader("cache-control", "no-store");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("content-security-policy",
      "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
    const json = (code, value) => res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(value));
    try {
      if (req.method === "GET" && req.url === "/") {
        return res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
      }
      if (req.method === "GET" && req.url === "/fixture.js") {
        return res.writeHead(200, { "content-type": "text/javascript" }).end(bundle.outputFiles[0].text);
      }
      if (req.method !== "POST") return json(404, {});
      const supplied = req.headers["x-fixture-token"];
      if (req.headers.origin !== local || typeof supplied !== "string" || !/^[a-f0-9]{64}$/.test(supplied) ||
          !timingSafeEqual(token, Buffer.from(supplied, "hex"))) return json(403, {});
      if (req.headers["content-type"] !== "application/json") return json(415, {});
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 4096) return json(413, {});
        chunks.push(chunk);
      }
      let payload;
      try { payload = JSON.parse(Buffer.concat(chunks)); } catch { return json(400, {}); }
      if (req.url === "/lab/fixture") return json(200, { run, share, publicKey, rows });
      if (req.url === "/lab/approve" || req.url === "/lab/revoke") {
        const { deviceId, proofKey, vaultId } = payload ?? {};
        if (vaultId !== "vault" || !/^lab-[a-f0-9]{32}$/.test(deviceId ?? "")) return json(400, {});
        const existing = allowed.get(deviceId);
        if (req.url === "/lab/approve") {
          if (existing) return existing === proofKey ? json(200, { ok: true }) : json(403, {});
          const reply = await approve({ vaultId, deviceId, proofKey });
          if (reply.status === 200) allowed.set(deviceId, proofKey);
          return json(reply.status, await reply.json());
        }
        if (!existing) return json(403, {});
        const reply = await revoke({ vaultId, deviceId });
        return json(reply.status, await reply.json());
      }
      const route = req.url === "/api/threshold/session" ? "session" :
        req.url === "/api/threshold/contribute" ? "contribute" : null;
      if (!route) return json(404, {});
      const reply = await request(route, payload);
      return json(reply.status, await reply.json());
    } catch { if (!res.headersSent) json(500, {}); else res.end(); }
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  const close = () => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
  return { link: local + "/#" + key, async wait() {
    try { await delay(2 * 60 * 60 * 1000); } finally { await close(); }
  }, close };
}
