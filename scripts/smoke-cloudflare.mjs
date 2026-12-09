import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { once } from "node:events";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const state = await mkdtemp(join(tmpdir(), "relay-cloudflare-smoke-"));
const args = ["node_modules/wrangler/bin/wrangler.js"];
const config = "wrangler.smoke.jsonc";
const env = { ...process.env, WRANGLER_SEND_METRICS: "false" };

async function withLocalWorker(check) {
  const port = await new Promise((resolve, reject) => {
    const socket = createServer();
    socket.once("error", reject);
    socket.listen(0, "127.0.0.1", () => {
      const port = socket.address().port;
      socket.close(() => resolve(port));
    });
  });
  const root = "http://127.0.0.1:" + port;
  const child = spawn(process.execPath, [...args, "dev", "--config", config, "--local", "--persist-to", state,
    "--ip", "127.0.0.1", "--port", String(port)], { env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  let logs = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", chunk => { logs = (logs + chunk).slice(-2500); });
  const ended = once(child, "exit");
  try {
    for (let attempt = 0; attempt < 60 && child.exitCode === null; attempt++) {
      const result = await fetch(root + "/healthz", { signal: AbortSignal.timeout(250) }).catch(() => null);
      if (result) {
        await check(root, result);
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 150));
    }
    throw Error("Local Worker did not start");
  } catch (error) {
    process.stderr.write(logs);
    throw error;
  } finally {
    if (child.exitCode === null) {
      try { process.kill(-child.pid, "SIGINT"); } catch {}
      await ended;
    }
  }
}
try {
  await withLocalWorker(async (root, health) => {
    assert.equal(health.status, 503);
    assert.deepEqual(await health.json(), { status: "schema_not_ready" });
    assert.equal((await fetch(root + "/api/relay/new", { method: "POST" })).status, 404);
  });
  execFileSync(process.execPath, [...args, "d1", "migrations", "apply", "RELAY_DB", "--config", config,
    "--local", "--persist-to", state], { env, stdio: "inherit" });
  await withLocalWorker(async (root, health) => {
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: "ready" });
    assert.equal(health.headers.get("cache-control"), "no-store");
    assert.equal((await fetch(root + "/healthz", { method: "POST" })).status, 405);
    assert.equal((await fetch(root + "/api/relay/new", { method: "POST" })).status, 404);
    assert.equal((await fetch(root + "/api/relay/server/read-options", { method: "POST" })).status, 404);
  });
  console.log("Cloudflare smoke Worker: D1 not ready before migration; ready afterward; relay endpoints stay disabled.");
} finally { await rm(state, { recursive: true, force: true, maxRetries: 3 }); }
