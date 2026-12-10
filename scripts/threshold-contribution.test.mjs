import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex } from "@noble/curves/utils.js";
import { issueThresholdContribution, pruneThresholdNonces, thresholdProofMessage } from "../src/threshold/contribution.mjs";

const schema = await readFile(new URL("../src/threshold/schema.sql", import.meta.url), "utf8");
const now = 1000;
const ephemeral = () => bytesToHex(p256.getPublicKey(p256.utils.randomSecretKey(), false));

test("only an active, proven device can get a one-use partial for a registered ciphertext", async () => {
  using sql = new DatabaseSync(":memory:");
  sql.exec(schema);
  const db = { prepare: query => ({ bind: (...args) => ({
    first: async () => sql.prepare(query).get(...args),
    run: async () => sql.prepare(query).run(...args),
  }) }) };
  const signers = await Promise.all([1, 2].map(() =>
    crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])));
  for (let i = 0; i < signers.length; i++) {
    sql.prepare("INSERT INTO threshold_device(vault_id,device_id,subject,proof_key) VALUES (?, ?, ?, ?)").run(
      "vault", "device-" + i, "same-account", bytesToHex(new Uint8Array(
        await crypto.subtle.exportKey("raw", signers[i].publicKey))));
  }
  const enc = ephemeral();
  sql.prepare("INSERT INTO threshold_record VALUES (?, ?, ?)").run("vault", "row", enc);
  const relay = p256.utils.randomSecretKey();
  const resolveShare = async vault => vault === "vault" ? bytesToHex(relay) : null;
  async function request(i = 0, overrides = {}, signWith = i) {
    const body = { vaultId: "vault", deviceId: "device-" + i, recordId: "row", enc,
      nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(32))), expiresAt: now + 30, epoch: 1, ...overrides };
    body.signature = bytesToHex(new Uint8Array(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, signers[signWith].privateKey,
      thresholdProofMessage("same-account", body))));
    return body;
  }
  const issue = (request, subject = "same-account") =>
    issueThresholdContribution({ db, subject, request, resolveShare, now });
  const legit = await request();
  assert.equal(await issue(legit, "other-account"), null);
  assert.equal(await issue({ ...legit, recordId: "other" }), null);
  assert.equal(await issue(await request(0, {}, 1)), null);
  assert.equal(await issue(await request(0, { enc: ephemeral() })), null);
  assert.equal(await issue(await request(0, { expiresAt: now })), null);
  const expected = bytesToHex(p256.getSharedSecret(relay, Buffer.from(enc, "hex"), false));
  assert.deepEqual(await issue(legit), { contribution: expected });
  assert.equal(await issue(legit), null);
  sql.prepare("UPDATE threshold_device SET revoked_at=? WHERE device_id=?").run(now, "device-0");
  assert.equal(await issue(await request()), null);
  assert.deepEqual(await issue(await request(1)), { contribution: expected });
  await pruneThresholdNonces(db, now + 30);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM threshold_nonce").get().n, 0);
});
