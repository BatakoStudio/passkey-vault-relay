import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createVaultVersion, prepareVaultRotation, encryptVaultRecord, decryptVaultRecord,
  newRecoveryKey, createRecoveryBackup, restoreRecoveryBackup,
} from "../src/index.mjs";

const old = await createVaultVersion();
const { next, previousKeyId } = await prepareVaultRotation(old);
const plaintext = "架空の氏名: テスト太郎";
const id = "claim:100:name";
const [original, newer] = await Promise.all([
  encryptVaultRecord(old, id, plaintext),
  encryptVaultRecord(next, id, plaintext),
]);

test("rotating a vault isolates new records and keeps historic ones readable", async () => {
  assert.equal(previousKeyId, old.keyId);
  assert.notEqual(next.keyId, old.keyId);
  assert.equal(await decryptVaultRecord(old, id, original), plaintext);
  assert.equal(await decryptVaultRecord(next, id, newer), plaintext);
  await assert.rejects(decryptVaultRecord(old, id, newer));
  await assert.rejects(decryptVaultRecord(old, id, { ...newer, keyId: old.keyId }));
  await assert.rejects(prepareVaultRotation({ ...old, keyId: next.keyId }));
});

test("record envelopes authenticate record identity and ciphertext", async () => {
  assert.equal(JSON.stringify(original).includes(plaintext), false);
  await assert.rejects(decryptVaultRecord(old, "claim:101:name", original));
  await assert.rejects(decryptVaultRecord(old, id, { ...original, version: 2 }));
  const altered = structuredClone(original);
  altered.sealed.contents[0] ^= 1;
  await assert.rejects(decryptVaultRecord(old, id, altered));
});

test("the recovery backup can be serialized and restores old records without a passkey", async () => {
  const key = newRecoveryKey();
  const backup = JSON.parse(JSON.stringify(await createRecoveryBackup(old, key)));
  assert.equal(Object.hasOwn(backup, "privateKey"), false);
  assert.equal(Object.hasOwn(backup, "recoveryKey"), false);
  const restored = await restoreRecoveryBackup(backup, key);
  assert.equal(await decryptVaultRecord(restored, id, original), plaintext);
  await assert.rejects(restoreRecoveryBackup(backup, newRecoveryKey()));
  await assert.rejects(restoreRecoveryBackup(backup, new Uint8Array(31)));
  await assert.rejects(restoreRecoveryBackup({ ...backup, keyId: next.keyId, publicKey: next.publicKey }, key));
  await assert.rejects(createRecoveryBackup({ ...old, privateKey: next.privateKey }, key));
  backup.protectedKey.blob[0] ^= 1;
  await assert.rejects(restoreRecoveryBackup(backup, key));
});
