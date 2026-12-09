import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { once } from "node:events";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
const args = ["node_modules/wrangler/bin/wrangler.js"];
const env = { ...process.env, WRANGLER_SEND_METRICS: "false" };
const state = await mkdtemp(join(tmpdir(), "relay-d1-"));
async function usingWorker(config, check) {
  const port = await new Promise((resolve, reject) => {
    const socket = createServer();
    socket.on("error", reject);
    socket.listen(0, "127.0.0.1", () => {
      const port = socket.address().port;
      socket.close(() => resolve(port));
    });
  });
  const root = "http://localhost:" + port;
  const proc = spawn(process.execPath, [...args, "dev", "--config", config, "--local",
    "--persist-to", state, "--ip", "127.0.0.1", "--port", String(port)], {
    env, detached: true, stdio: ["ignore", "pipe", "pipe"]
  });
  let logs = "";
  for (const s of [proc.stdout, proc.stderr]) s.on("data", chunk => { logs = (logs + chunk).slice(-6000); });
  const ended = once(proc, "exit");
  try {
    let ready = false;
    for (let i = 0; i < 70 && proc.exitCode === null; i++) {
      const r = await fetch(root + "/", { signal: AbortSignal.timeout(250) }).catch(() => null);
      if (r) { ready = true; break; }
      await new Promise(resolve => setTimeout(resolve, 150));
    }
    if (!ready) throw Error("Local Worker did not start");
    await check(root);
  } catch (error) {
    process.stderr.write(logs);
    throw error;
  } finally {
    if (proc.exitCode === null) {
      try { process.kill(-proc.pid, "SIGINT"); } catch {}
      await ended;
    }
  }
}
try {
  execFileSync(process.execPath, [...args, "d1", "migrations", "apply", "RELAY_DB", "--config", "wrangler.local.jsonc",
    "--local", "--persist-to", state], { stdio: "inherit", env });
  await usingWorker("wrangler.local.jsonc", async root => {
    const invite = await fetch(root + "/api/relay/new", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode: "server" }) });
    assert.equal(invite.status, 201);
    const data = await invite.json();
    assert.match(data.id, /^[0-9a-f]{64}$/);
    assert.deepEqual(await (await fetch(root + "/api/relay/" + data.id + "/mode")).json(), { mode: "server" });
    const options = await fetch(root + "/api/relay/" + data.id + "/registration-options", { method: "POST" });
    assert.equal(options.status, 200);
    assert.equal((await options.json()).options.rp.id, "localhost");
    assert.equal((await fetch(root + "/api/relay/" + data.id + "/history")).status, 403);
  });
  await usingWorker("wrangler.jsonc", async root => {
    assert.equal((await fetch(root + "/api/relay/new", { method: "POST" })).status, 404);
  });
  console.log("Local D1 migrations, invite and passkey challenge verified; default config does not enable preview APIs.");
} finally { await rm(state, { recursive: true, force: true, maxRetries: 3 }); }
