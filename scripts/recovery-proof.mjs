import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRelayClient, grant, newRecoveryKey, newVault, read, seal, unlock } from "@batakostudio/passkey-vault-sdk";

const file = fileURLToPath(import.meta.url);
const recordId = "synthetic:stored-before-the-loss";
const content = "架空の過去ログを新しい管理者が読む";
const base = new URL(process.env.RELAY_TEST_URL ?? "http://localhost:8799");
assert.ok(base.protocol === "http:" && ["127.0.0.1", "localhost"].includes(base.hostname), "localhost only");
const relay = createRelayClient(base);
const [phase, dir] = process.argv.slice(2);
const pathOf = (name) => join(dir, name);
const save = (name, value) => writeFile(pathOf(name), JSON.stringify(value), { mode: 0o600, flag: "wx" });
const load = async (name) => JSON.parse(await readFile(pathOf(name), "utf8"));

async function prepare() {
  const vault = await newVault();
  const recovery = newRecoveryKey();
  const oldRow = await seal(vault.publicKey, recordId, content);
  const oldPasskeys = [newRecoveryKey(), newRecoveryKey()]; // Simulated PRF results for A and B.
  for (const old of oldPasskeys) {
    const protectedKey = await grant(vault.privateKey, old, "administrator");
    assert.equal(await read(await unlock(protectedKey, old, "administrator"), recordId, oldRow), content);
  }
  const protectedVault = await grant(vault.privateKey, recovery, "recovery");
  // No old administrator PRF, old device state, or plaintext vault key is saved.
  await save("encrypted-backup.json", { v: 1, recordId, protectedVault, oldRow });
  await save("offline-recovery-key.json", Array.from(recovery));
}

async function restore() {
  // Separate process: the only persisted inputs are the backup and offline recovery key.
  const backup = await load("encrypted-backup.json");
  assert.equal(backup.v, 1);
  const recovery = new Uint8Array(await load("offline-recovery-key.json"));
  const snapshot = JSON.stringify(backup);
  assert.ok(!snapshot.includes(content));
  assert.ok(!snapshot.includes(JSON.stringify(Array.from(recovery))));
  await assert.rejects(unlock(backup.protectedVault, new Uint8Array(32), "recovery"));
  const damaged = structuredClone(backup.protectedVault);
  damaged.blob[0] ^= 1;
  await assert.rejects(unlock(damaged, recovery, "recovery"));
  const vaultKey = await unlock(backup.protectedVault, recovery, "recovery");
  assert.equal(await read(vaultKey, backup.recordId, backup.oldRow), content);

  // Re-enroll C with a fresh (simulated) passkey and a fresh recipient identity.
  const c = await newVault();
  const cPrf = newRecoveryKey();
  const request = await relay("new", { method: "POST", body: { mode: "device" } });
  const route = action => request.id + "/" + action;
  const { recipient } = await relay(route("apply"), { method: "POST", body: { publicKey: c.publicKey } });
  const approvedKey = await seal(c.publicKey, "grant:" + request.id, JSON.stringify(vaultKey));
  await relay(route("approve"), { method: "POST", token: request.owner,
    body: { approval: approvedKey, record: backup.oldRow } });
  const handoff = await relay(route("collect"), { token: recipient });
  const wrappedC = await grant(c.privateKey, cPrf, "remote-enrollment");
  const cKey = await unlock(wrappedC, cPrf, "remote-enrollment");
  const privateVaultKey = JSON.parse(await read(cKey, "grant:" + request.id, handoff.approval));
  const localBox = await grant(privateVaultKey, cPrf, "administrator");
  await save("new-device.json", { routeId: request.id, token: recipient, recordId: backup.recordId, localBox });
  // This file stands in for the secret inside C's passkey provider in the experiment.
  await save("simulated-c-passkey.json", Array.from(cPrf));
  await relay(route("receipt"), { method: "POST", token: recipient });
}

async function verify() {
  // Another process reads only the saved state of C, not the recovery key.
  const device = await load("new-device.json");
  const cPrf = new Uint8Array(await load("simulated-c-passkey.json"));
  const token = device.token;
  const route = action => device.routeId + "/" + action;
  await assert.rejects(relay(route("collect"), { token }), { status: 409 });
  const { record } = await relay(route("record"), { token });
  const key = await unlock(device.localBox, cPrf, "administrator");
  assert.equal(await read(key, device.recordId, record), content);
}

if (phase) {
  const tasks = { prepare, restore, verify };
  if (!(phase in tasks) || !dir) throw Error("Invalid test phase");
  await tasks[phase]();
} else {
  const scratch = await mkdtemp(join(tmpdir(), "vault-recovery-proof-"));
  try {
    for (const step of ["prepare", "restore", "verify"]) {
      execFileSync(process.execPath, [file, step, scratch], { stdio: "inherit" });
    }
    console.log("PASS: recovered without A or B, rejected a wrong key and tampered backup, and re-opened the old record as C without the recovery key.");
  } finally { await rm(scratch, { recursive: true, force: true }); }
}
