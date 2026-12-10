// Local-only PRF integration test with a disposable Chrome profile.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { build } from "esbuild";

export async function verifyThresholdChrome(t, { root, chrome, request, revoke, share, publicKey, rows, replacement }) {
  const bundle = await build({ stdin: { resolveDir: root, contents: `
    import { createThresholdBrowserClient, createThresholdBrowserStore, createThresholdPasskey } from "./packages/passkey-vault-sdk/src/threshold-browser.mjs";
    const device = { vaultId: "vault", deviceId: "chrome-fixture" };
    const store = createThresholdBrowserStore();
    const client = createThresholdBrowserClient({ devices: store });
    let access, replace;
    Object.assign(globalThis, {
      async add(share) {
        const credentialId = await createThresholdPasskey({ deviceId: device.deviceId, label: "PRF fixture" });
        return store.enroll({ ...device, credentialId, share });
      },
      async inspect() {
        const db = await new Promise((resolve, reject) => {
          const r = indexedDB.open("passkey-vault-threshold", 1);
          r.onsuccess = () => resolve(r.result);
          r.onerror = () => reject(r.error);
        });
        try {
          return await new Promise((resolve, reject) => {
            const r = db.transaction("devices").objectStore("devices").get([device.vaultId, device.deviceId]);
            r.onsuccess = () => resolve({ fields: Object.keys(r.result).sort(), extractable: r.result.privateKey.extractable });
            r.onerror = () => reject(r.error);
          });
        } finally { db.close(); }
      },
      enrolled: () => store.getDevice(device),
      async prepareReplacement(publicShare) {
        replace = await store.prepareReplacement({ ...device, previousEpoch: 1, newPublicShare: publicShare });
      },
      saveReplacement: share => replace(share),
      retryReplacement: () => replace(undefined, { get: () => { throw Error("unexpected passkey prompt"); } }),
      async epoch() {
        const prepared = await store.prepareUnlock(device);
        const temporary = await prepared();
        try { return (await temporary.sign({ subject: "manager-a", recordId: "row-1", enc: "fixture" })).epoch; }
        finally { temporary.close(); }
      },
      async openSession() { access = await client.unlock(device); },
      async read(publicKey, id, row) {
        if (!access) throw Error("locked");
        try { return await access.open(publicKey, id, row); }
        catch (error) { if (error.status) throw Error(String(error.status)); throw error; }
      },
    });
  ` }, write: false, bundle: true, platform: "browser" });
  const routes = new Set(["session", "contribute"]);
  const http = createServer(async (req, res) => {
    try {
      res.setHeader("cache-control", "no-store");
      if (req.method === "GET" && req.url === "/") {
        res.setHeader("content-type", "text/html");
        res.end('<!doctype html><meta charset="utf-8"><script src="/fixture.js"></script>');
      } else if (req.method === "GET" && req.url === "/fixture.js") {
        res.setHeader("content-type", "text/javascript");
        res.end(bundle.outputFiles[0].text);
      } else if (req.method === "POST" && routes.has(req.url.slice("/api/threshold/".length)) &&
          req.url.startsWith("/api/threshold/") && req.headers.origin === "http://" + req.headers.host) {
        const chunks = [];
        let bytes = 0;
        for await (const chunk of req) {
          bytes += chunk.length;
          if (bytes > 4096) throw Error("fixture request too large");
          chunks.push(chunk);
        }
        const reply = await request(req.url.slice("/api/threshold/".length), JSON.parse(Buffer.concat(chunks)));
        res.writeHead(reply.status, { "content-type": "application/json" });
        res.end(await reply.text());
      } else { res.writeHead(404).end(); }
    } catch { res.writeHead(500).end(); }
  });
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  t.after(() => new Promise(resolve => { http.close(resolve); http.closeAllConnections(); }));
  const profile = await mkdtemp(join(tmpdir(), "pv-chrome-"));
  const child = spawn(chrome, ["--headless", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
    "--user-data-dir=" + profile, "about:blank"], { stdio: "ignore" });
  const stopped = new Promise(resolve => {
    child.once("exit", resolve);
    child.once("error", resolve);
  });
  t.after(async () => {
    child.kill();
    await stopped;
    await rm(profile, { recursive: true, force: true, maxRetries: 5 });
  });
  let port;
  for (let attempt = 0; attempt < 100 && !port; attempt++) {
    try { port = (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]; }
    catch { await delay(100); }
  }
  assert.match(port ?? "", /^[0-9]+$/);
  const targets = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  const ws = new WebSocket(targets.find(x => x.type === "page").webSocketDebuggerUrl);
  t.after(() => ws.close());
  await Promise.race([once(ws, "open"), delay(5000, undefined, { ref: false }).then(() => { throw Error("Chrome connection timed out"); })]);
  let next = 0;
  const pending = new Map();
  ws.addEventListener("message", event => {
    const msg = JSON.parse(event.data);
    pending.get(msg.id)?.(msg);
  });
  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++next;
    const timer = setTimeout(() => { pending.delete(id); reject(Error(method + " timed out")); }, 15000);
    pending.set(id, msg => {
      clearTimeout(timer);
      pending.delete(id);
      if (msg.error) reject(Error(method + ": " + msg.error.message));
      else resolve(msg.result);
    });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const js = async (expression, { allowError = false } = {}) => {
    const value = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (value.exceptionDetails) {
      // Do not print CDP expressions: the enrollment expression includes a fixture share.
      if (allowError) return value.exceptionDetails.exception?.description?.split("\n")[0];
      throw Error(value.exceptionDetails.exception?.description?.split("\n")[0] ?? "Chrome fixture failed");
    }
    return value.result.value;
  };
  await cdp("WebAuthn.enable");
  await cdp("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal",
    hasResidentKey: true, hasUserVerification: true, hasPrf: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  await cdp("Page.navigate", { url: "http://localhost:" + http.address().port + "/" });
  const ready = async (previous = 0) => {
    for (let i = 0; i < 75; i++) {
      try { if (await js("typeof enrolled === 'function' && performance.timeOrigin > " + previous)) return; } catch {}
      await delay(50);
    }
    throw Error("Chrome fixture did not load");
  };
  await ready();
  const enrollment = await js("add(" + JSON.stringify(share) + ")");
  assert.deepEqual(await js("inspect()"), {
    fields: ["credentialId", "privateKey", "proofKey", "protectedShare"], extractable: false,
  });
  const approved = await request("devices/approve", { ...enrollment, subject: "manager-a" });
  assert.equal(approved.status, 200);
  await js("openSession()");
  const read = (row, id, allowError = false) => js(
    "read(" + [publicKey, id, row].map(value => JSON.stringify(value)).join(",") + ")", { allowError });
  assert.equal(await read(rows[0], "row-1"), "架空ログ");
  assert.equal(await read(rows[1], "row-2"), "次ページ");
  const previous = await js("performance.timeOrigin");
  await cdp("Page.reload");
  await ready(previous);
  assert.deepEqual(await js("enrolled()"), enrollment);
  assert.equal(await read(rows[0], "row-1", true), "Error: locked");
  await js("openSession()");
  assert.equal(await read(rows[0], "row-1"), "架空ログ");
  assert.equal((await revoke(enrollment)).status, 200);
  assert.equal(await read(rows[1], "row-2", true), "Error: 403");

  const prepare = () => js("prepareReplacement(" + JSON.stringify(replacement.publicShare) + ")");
  async function reload() {
    const before = await js("performance.timeOrigin");
    await cdp("Page.reload");
    await ready(before);
  }
  // Test local crash/retry only. The real approver transport is not simulated
  // by this injected share; the revoked device never regains access.
  await prepare();
  await reload();
  assert.equal(await js("epoch()"), 1);
  await prepare();
  assert.deepEqual(await js("saveReplacement(" + JSON.stringify(replacement.secret) + ")"),
    { epoch: 2, changed: true });
  await reload();
  await prepare();
  assert.deepEqual(await js("retryReplacement()"), { epoch: 2, changed: false });
  assert.equal(await js("epoch()"), 2);
  await js("openSession()");
  assert.equal(await read(rows[0], "row-1", true), "Error: 403");
}
