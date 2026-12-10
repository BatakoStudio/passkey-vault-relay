import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { beginBrowserRestore, beginRestoreCredentialEnrollment, finishBrowserRestore,
  finishRestoreCredentialEnrollment } from "../src/threshold/browser-restore.mjs";
import { approveThresholdDevice, issueThresholdContribution, registerThresholdRecord, revokeThresholdDevice }
  from "../src/threshold/contribution.mjs";
import { createThresholdDeviceProof, signThresholdRequest } from "../packages/passkey-vault-sdk/src/threshold-device.mjs";
import { createThresholdReceiver } from "../packages/passkey-vault-sdk/src/threshold-delivery.mjs";
import { createThresholdShare, sealThresholdRecord } from "../packages/passkey-vault-sdk/src/threshold.mjs";

function authenticator(origin) {
  const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { x, y } = keys.publicKey.export({ format: "jwk" });
  const raw = randomBytes(32), credentialId = raw.toString("base64url");
  const hash = v => createHash("sha256").update(v).digest();
  const rpHash = hash(new URL(origin).hostname);
  const cose = isoCBOR.encode(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(x,"base64url")],[-3,Buffer.from(y,"base64url")]]));
  const clientData = (type, challenge, here = origin) => Buffer.from(JSON.stringify({ type, challenge, origin: here, crossOrigin: false }));
  function flags(value, counter) {
    const data = Buffer.alloc(5);
    data[0] = value;
    data.writeUInt32BE(counter, 1);
    return data;
  }
  const toURL = value => Buffer.from(value).toString("base64url");
  return {
    raw, credentialId,
    register(options) {
      const auth = Buffer.concat([rpHash, flags(0x45, 0), Buffer.alloc(16), Buffer.from([0,32]), raw, cose]);
      const data = isoCBOR.encode(new Map([["fmt","none"],["attStmt",new Map()],["authData",auth]]));
      return { id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {},
        response: { clientDataJSON: toURL(clientData("webauthn.create", options.challenge)), attestationObject: toURL(data) } };
    },
    assert(options, counter, here = origin, flag = 0x05) {
      const client = clientData("webauthn.get", options.challenge, here);
      const auth = Buffer.concat([rpHash, flags(flag, counter)]);
      return { id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {},
        response: { clientDataJSON: toURL(client), authenticatorData: toURL(auth),
          signature: toURL(sign("sha256", Buffer.concat([auth, hash(client)]), keys.privateKey)) } };
    },
  };
}

test("restoration verifies an enrolled passkey, replaces only the proof key and never unrevokes a device", async t => {
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: "export default { fetch() { return new Response('test') } }",
    compatibilityDate: "2026-12-09", d1Databases: ["DB"],
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database("DB");
  const sql = await readFile(new URL("../src/threshold/schema.sql", import.meta.url), "utf8");
  for (const part of sql.trim().split(/;\s*(?=CREATE)/)) await db.prepare(part).run();
  const ctx = { origin: "https://app.example.invalid", vault: "vault", subject: "operator", now: 1000 };
  const binding = { vaultId: ctx.vault, deviceId: "browser" };
  const passkey = authenticator(ctx.origin);
  const mockPrf = { get: async () => ({ getClientExtensionResults: () => ({
    prf: { results: { first: new Uint8Array(32).fill(9).buffer } },
  }) }) };
  const receiver = await createThresholdReceiver({ ...binding, credentialId: passkey.raw }, mockPrf);
  const before = await createThresholdDeviceProof(), after = await createThresholdDeviceProof(),
    later = await createThresholdDeviceProof();
  const begin = (proof = after, other = {}) => beginBrowserRestore(db, {
    ...ctx, ...other, body: { credentialId: passkey.credentialId, nextProof: proof.proofKey },
  });
  assert.equal(await begin(), null, "unregistered credentials must not restore");
  assert.equal(await approveThresholdDevice(db, { ...binding, subject: ctx.subject, proofKey: before.proofKey,
    deliveryKey: receiver.recipientPublic }, ctx.vault), true);
  const enrollment = await beginRestoreCredentialEnrollment(db, { ...ctx, device: binding.deviceId });
  assert.equal(await finishRestoreCredentialEnrollment(db, { ...ctx, body: {
    challengeId: enrollment.challengeId, registration: passkey.register(enrollment.options), receiver,
  } }), true);
  assert.equal(await begin(after, { subject: "other" }), null);

  const finish = (challenge, assertion, other = {}) => finishBrowserRestore(db,
    { ...ctx, ...other, body: { challengeId: challenge.challengeId, assertion } });
  const wrongOrigin = await begin();
  assert.equal(await finish(wrongOrigin, passkey.assert(wrongOrigin.options, 1, "https://evil.invalid")), null);
  const noUV = await begin();
  assert.equal(await finish(noUV, passkey.assert(noUV.options, 1, ctx.origin, 0x01)), null);
  const expired = await begin();
  assert.equal(await finish(expired, passkey.assert(expired.options, 1), { now: 1120 }), null);
  const challenge = await begin(), competing = await begin(later);
  assert.equal(challenge.salt, receiver.salt);
  const valid = passkey.assert(challenge.options, 1);
  assert.deepEqual(await finish(challenge, valid), {
    ...binding, proofKey: after.proofKey, receiver,
  });
  assert.equal(await finish(challenge, valid), null, "single use");
  assert.equal(await finish(competing, passkey.assert(competing.options, 2)), null, "previous proof state changed");

  const relayShare = createThresholdShare();
  const row = await sealThresholdRecord(relayShare.publicShare, "row", "fixture");
  assert.equal(await registerThresholdRecord(db, { vaultId: ctx.vault, recordId: "row", enc: row.enc }, ctx.vault), true);
  async function contribution(proof) {
    const request = await signThresholdRequest(proof.privateKey, {
      ...binding, subject: ctx.subject, recordId: "row", enc: row.enc, now: ctx.now,
    });
    return issueThresholdContribution({ db, subject: ctx.subject, request, now: ctx.now, resolveShare: async () => relayShare.secret });
  }
  assert.equal(await contribution(before), null);
  assert.match((await contribution(after)).contribution, /^04[a-f0-9]{128}$/);
  const pending = await begin(later);
  assert.equal(await revokeThresholdDevice(db, binding, ctx.vault, ctx.now), true);
  assert.equal(await finish(pending, passkey.assert(pending.options, 2)), null);
  assert.equal(await begin(later), null, "explicitly revoked role never self-restores");
});
