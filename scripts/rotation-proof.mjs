import assert from "node:assert/strict";
import { createRelayClient, grant, newRecoveryKey, newVault, read, seal, unlock } from "@batakostudio/passkey-vault-sdk";

const base = new URL(process.env.RELAY_TEST_URL ?? "http://localhost:8798");
assert.ok(base.protocol === "http:" && ["127.0.0.1", "localhost"].includes(base.hostname),
  "This experiment only runs against localhost");
const api = createRelayClient(base);
const oldVault = await newVault();
const b = { identity: await newVault(), prf: newRecoveryKey() };
const c = { identity: await newVault(), prf: newRecoveryKey() };
const oldId = "fake:before-rotation";
const nextId = "fake:after-rotation";
const oldText = "架空ログ 鍵を変える前";
const nextText = "架空ログ 鍵を変えた後";

async function issue(person, vault, row) {
  const invite = await api("new", { method: "POST", body: { mode: "device" } });
  const route = action => invite.id + "/" + action;
  const { recipient } = await api(route("apply"), {
    method: "POST", body: { publicKey: person.identity.publicKey },
  });
  const pending = await api(route("status"), { token: invite.owner });
  assert.deepEqual(pending.request.publicKey, person.identity.publicKey);
  const approval = await seal(pending.request.publicKey, "grant:" + invite.id, JSON.stringify(vault.privateKey));
  await api(route("approve"), { method: "POST", token: invite.owner, body: { approval, record: row } });
  const payload = await api(route("collect"), { token: recipient });
  const localIdentity = await grant(person.identity.privateKey, person.prf, "remote-enrollment");
  const receiver = await unlock(localIdentity, person.prf, "remote-enrollment");
  const priv = JSON.parse(await read(receiver, "grant:" + invite.id, payload.approval));
  const local = await grant(priv, person.prf, "administrator");
  await api(route("receipt"), { method: "POST", token: recipient });
  return {
    invite, recipient, route, row: payload.record, local,
    getKey: () => unlock(local, person.prf, "administrator"),
    retrieve: async () => (await api(route("record"), { token: recipient })).record,
  };
}

const oldRow = await seal(oldVault.publicKey, oldId, oldText);
const [oldB, oldC] = await Promise.all([issue(b, oldVault, oldRow), issue(c, oldVault, oldRow)]);
const oldKeyB = await oldB.getKey();
assert.equal(await read(oldKeyB, oldId, await oldB.retrieve()), oldText);

const revoked = await api(oldB.route("revoke"), { method: "POST", token: oldB.invite.owner });
assert.equal(revoked.state, "revoked");
await assert.rejects(oldB.retrieve(), { status: 403 });
assert.equal(await read(await oldC.getKey(), oldId, await oldC.retrieve()), oldText);

const nextVault = await newVault();
const nextRow = await seal(nextVault.publicKey, nextId, nextText);
const nextC = await issue(c, nextVault, nextRow);
assert.equal(await read(nextVault.privateKey, nextId, nextRow), nextText);
assert.equal(await read(await nextC.getKey(), nextId, await nextC.retrieve()), nextText);
await assert.rejects(api(nextC.route("record"), { token: oldB.recipient }), { status: 403 });
await assert.rejects(read(oldKeyB, nextId, nextRow));
assert.equal(await read(oldKeyB, oldId, oldB.row), oldText, "Copies already handed out cannot be recalled");
assert.deepEqual((await api(oldB.route("history"), { token: oldB.invite.owner })).map(x => x.action),
  ["approved", "received", "revoked"]);
console.log("PASS: A and C read after rotation; revoked B cannot fetch or decrypt the new record; B's old offline copy remains readable.");
