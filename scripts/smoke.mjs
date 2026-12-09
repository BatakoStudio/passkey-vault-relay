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
  await usingWorker("wrangler.local.jsonc", async root => {
    async function call(path, { method = "GET", token, body } = {}) {
      const headers = token ? { Authorization: "Bearer " + token } : {};
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const r = await fetch(root + "/api/relay/" + path, {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body)
      });
      return [r.status, await r.json()];
    }
    const blob = { iv: Array(12).fill(1), key: Array(384).fill(2), contents: Array(16).fill(3) };
    const pair = await crypto.subtle.generateKey(
      { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1,0,1]), hash: "SHA-256" },
      true, ["encrypt","decrypt"]);
    const publicKey = Array.from(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
    const [, owner] = await call("new", { method: "POST", body: { mode: "device" } });
    const route = action => owner.id + "/" + action;
    const [applied, b] = await call(route("apply"), { method: "POST", body: { publicKey } });
    assert.equal(applied, 201);
    assert.equal((await call(route("revoke"), { method: "POST", token: b.recipient }))[0], 403);
    assert.equal((await call(route("approve"), { method:"POST", token: owner.owner, body: { approval:blob, record:blob } }))[0], 200);
    assert.equal((await call(route("collect"), {token:b.recipient}))[0], 200);
    assert.equal((await call(route("receipt"), {method:"POST",token:b.recipient}))[0], 200);
    assert.equal((await call(route("record"), {token:b.recipient}))[0], 200);
    const [, revoked] = await call(route("revoke"), {method:"POST",token:owner.owner});
    assert.equal(revoked.state,"revoked");
    assert.deepEqual((await call(route("revoke"), {method:"POST",token:owner.owner}))[1],revoked);
    assert.equal((await call(route("record"), {token:b.recipient}))[0],403);
    assert.equal((await call(route("collect"), {token:b.recipient}))[0],403);
    assert.equal((await call(route("receipt"), {method:"POST",token:b.recipient}))[0],403);
    const [, events] = await call(route("history"), {token:owner.owner});
    assert.deepEqual(events.map(e=>e.action),["approved","received","revoked"]);
  });
  // A synthetic server-mode row proves the same revocation removes the stored
  // encrypted grant, without writing a real credential or real key to the fixture.
  const fixtureId="c".repeat(64);
  const ownerToken="d".repeat(64);
  const ownerHash=Array.from(new Uint8Array(await crypto.subtle.digest(
    "SHA-256",new TextEncoder().encode(ownerToken))), n=>n.toString(16).padStart(2,"0")).join("");
  function d1(query) {
    return JSON.parse(execFileSync(process.execPath,[...args,"d1","execute","RELAY_DB","--local",
      "--config","wrangler.local.jsonc","--persist-to",state,"--json","--command",query], {env, encoding:"utf8"}));
  }
  d1("INSERT INTO handoff(id,owner_hash,expires,state,mode,record) VALUES ('"+fixtureId+"','"+ownerHash+
    "',unixepoch()+1800,'received','server','{}'); INSERT INTO server_key VALUES ('"+fixtureId+
    "','test-credential','[]',0,'[]','{}','{}');");
  await usingWorker("wrangler.local.jsonc", async root => {
    const r=await fetch(root+"/api/relay/"+fixtureId+"/revoke",{method:"POST",headers:{Authorization:"Bearer "+ownerToken}});
    assert.equal(r.status,200);
  });
  assert.equal(d1("SELECT count(*) AS remaining FROM server_key WHERE handoff_id='"+fixtureId+"'")[0].results[0].remaining,0);
  await usingWorker("wrangler.jsonc", async root => {
    assert.equal((await fetch(root + "/api/relay/new", { method: "POST" })).status, 404);
  });
  console.log("Local D1 migrations, invite and passkey challenge verified; default config does not enable preview APIs.");
} finally { await rm(state, { recursive: true, force: true, maxRetries: 3 }); }
