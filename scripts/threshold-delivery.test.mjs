import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { build } from "esbuild";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { serveThresholdDeviceLab } from "./threshold-device-lab.mjs";
import { beginRestoreCredentialEnrollment, bindVerifiedRestoreCredential, verifyRestoreCredentialEnrollment } from "../src/threshold/browser-restore.mjs";
import { stageThresholdDelivery } from "../src/threshold/delivery.mjs";
import { registerThresholdRecord } from "../src/threshold/contribution.mjs";
import { createThresholdDeviceProof, signThresholdDeliveryRequest, signThresholdRequest } from "../packages/passkey-vault-sdk/src/threshold-device.mjs";
import { createThresholdDeliverySender, createThresholdReceiver, openThresholdDelivery, sealThresholdDelivery } from "../packages/passkey-vault-sdk/src/threshold-delivery.mjs";
import { backupThresholdGeneration, recoverThresholdGeneration } from "../packages/passkey-vault-sdk/src/threshold-recovery.mjs";
import { hexToBytes, bytesToHex } from "@noble/curves/utils.js";
import { createThresholdAdjustment, refreshThresholdShare } from "../packages/passkey-vault-sdk/src/threshold-refresh.mjs";
import { combineThresholdPublicShares, createThresholdShare, openThresholdRecord, sealThresholdRecord } from "../packages/passkey-vault-sdk/src/threshold.mjs";

import { protectThresholdShare } from "../packages/passkey-vault-sdk/src/threshold-unlock.mjs";
import { prepareThresholdDeviceShare } from "../packages/passkey-vault-sdk/src/threshold-share-device.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const origin = worker => "https://" + worker + ".app.example.invalid";
const issuer = "https://fixture.cloudflareaccess.com";
const audience = "0".repeat(64), vaultId = "vault";

test("isolated Workers release authenticated rotation packets only to retained devices", async t => {
  const signing = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(signing.publicKey), alg: "RS256", kid: "fixture" };
  const jwt = async sub => new SignJWT({ type: "app", email: "fixture@example.invalid" })
    .setProtectedHeader({ alg: "RS256", kid: "fixture" }).setSubject(sub)
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime("5m").sign(signing.privateKey);
  const [admin, user, stranger] = await Promise.all(["admin", "user", "stranger"].map(jwt));
  const output = await build({
    stdin: { resolveDir: root, contents: `
      import { createThresholdWorker } from "./src/threshold/worker.mjs";
      export { ThresholdRotation } from "./src/threshold/rotation-registry.mjs";
      export { ThresholdSharing } from "./src/threshold/sharing-registry.mjs";
      import { createLocalJWKSet } from "jose";
      export default createThresholdWorker({ resolveKeys: createLocalJWKSet({keys:[${JSON.stringify(jwk)}]}) });
    ` },
    write: false, bundle: true, format: "esm", platform: "browser", external: ["cloudflare:workers"],
  });
  const oldDevice = createThresholdShare(), oldRelay = createThresholdShare(), delta = createThresholdAdjustment();
  const newDevice = refreshThresholdShare(oldDevice.secret, delta, "device");
  const newRelay = refreshThresholdShare(oldRelay.secret, delta, "relay");
  const publicKey = combineThresholdPublicShares(oldDevice.publicShare, oldRelay.publicShare);
  const browserRestore = process.env.THRESHOLD_BROWSER_RESTORE_LAB === "1";
  const browserOrigin = process.env.THRESHOLD_LAB_ORIGIN ||
    "http://localhost:" + (process.env.THRESHOLD_LAB_PORT ?? 18793);
  const configuration = {
    ENABLE_THRESHOLD_EXPERIMENT: "1", THRESHOLD_VAULT_ID: vaultId, THRESHOLD_VAULT_PUBLIC_KEY: publicKey,
    ACCESS_TEAM_ORIGIN: issuer, ACCESS_AUDIENCE: audience, RELAY_APPROVER_SUBJECTS: "admin",
    ...(browserRestore ? { ENABLE_THRESHOLD_BROWSER_RESTORE: "1", THRESHOLD_RESTORE_ORIGIN: browserOrigin } : {}),
  };
  const fixture = (name, generation, secret) => ({
    name, routes: [origin(name) + "/*"], modules: true, script: output.outputFiles[0].text, compatibilityDate: "2026-12-09",
    d1Databases: { THRESHOLD_DB: "rotation-shared" }, bindings: {
      ...configuration, RELAY_ACCESS_ORIGIN: origin(name), THRESHOLD_RELAY_EPOCH: String(generation), THRESHOLD_RELAY_SHARE: secret,
    },
  });
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    fixture("old-relay", 1, oldRelay.secret), fixture("new-relay", 2, newRelay.secret),
    { name: "initial-sharing-controller", modules: true, compatibilityDate: "2026-12-09",
      serviceBindings: { SHARING: { name: "old-relay", entrypoint: "ThresholdSharing" } },
      script: `export default {async fetch(req, env) {
        return Response.json(await env.SHARING.deliver(await req.json()));
      }}`,
    },
    { name: "sharing-controller", modules: true, compatibilityDate: "2026-12-09",
      serviceBindings: { SHARING: { name: "new-relay", entrypoint: "ThresholdSharing" } },
      script: `export default {async fetch(req, env) {
        return Response.json(await env.SHARING.deliver(await req.json()));
      }}`,
    },
    { name: "offline-provisioner", modules: true, compatibilityDate: "2026-12-09",
      serviceBindings: { ROTATION: { name: "new-relay", entrypoint: "ThresholdRotation" } },
      script: `export default {async fetch(req, env) {
        const path = new URL(req.url).pathname;
        const body = await req.json();
        return Response.json(path === "/stage" ? await env.ROTATION.stage(body) :
          path === "/restore" ? await env.ROTATION.restore(body) : await env.ROTATION.activate(body));
      }}`,
    },
  ] }));
  t.after(() => mf.dispose());
  const old = "old-relay", updated = "new-relay";
  const provisioner = await mf.getWorker("offline-provisioner");
  const db = await mf.getD1Database("THRESHOLD_DB", "old-relay");
  const schema = await readFile(new URL("../src/threshold/schema.sql", import.meta.url), "utf8");
  for (const part of schema.trim().split(/;\s*(?=CREATE)/)) await db.prepare(part).run();
  const api = (worker, route, body, token = user) => mf.dispatchFetch(origin(worker) + "/api/threshold/" + route, {
    method: "POST", headers: { origin: origin(worker), "content-type": "application/json",
      "Cf-Access-Jwt-Assertion": token }, body: JSON.stringify(body),
  });
  const manage = (route, body) => api(old, "devices/" + route, body, admin);
  const privateCall = async (route, body) => (await provisioner.fetch("https://fixture.invalid/" + route, {
    method: "POST", body: JSON.stringify(body),
  })).json();
  const stage = body => privateCall("stage", body);
  const activate = body => privateCall("activate", body);
  const sender = await createThresholdDeliverySender();
  if (process.env.THRESHOLD_ROTATION_LAB === "1") {
    const plan = { vaultId, currentEpoch: 1, devicePublic: newDevice.publicShare, relayPublic: newRelay.publicShare };
    const rows = [];
    for (const [id, plain] of [["row-1", "架空ログ"], ["row-2", "次の架空ログ"]]) {
      const row = await sealThresholdRecord(publicKey, id, plain);
      assert.equal(await registerThresholdRecord(db, { vaultId, recordId: id, enc: row.enc }, vaultId), true);
      rows.push({ id, row });
    }
    const packets = new Map(), recoveryPackets = new Map();
    const lab = await serveThresholdDeviceLab({
      root, share: oldDevice.secret, publicKey, rows,
      approve: async body => api(old, "devices/approve", { ...body, subject: "user" }, await jwt("admin")),
      revoke: async body => api(old, "devices/revoke", body, await jwt("admin")),
      request: async (route, body, generation) => api(generation === 2 ? updated : old, route, body, await jwt("user")),
      browserRestore: browserRestore ? {
        async begin(deviceId, proofKey) {
          return beginRestoreCredentialEnrollment(db, { origin: browserOrigin, vault: vaultId,
            device: deviceId, subject: "user", pendingProof: proofKey, now: Math.floor(Date.now()/1000) });
        },
        async verify({ deviceId, proofKey, deliveryKey, restoreSetup }) {
          const verified = await verifyRestoreCredentialEnrollment(db, { origin: browserOrigin,
            vault: vaultId, subject: "user", now: Math.floor(Date.now()/1000), body: restoreSetup,
            expectedDevice: deviceId, expectedProof: proofKey });
          return verified?.box.recipientPublic === deliveryKey ? verified : null;
        },
        async bind(deviceId, verified) {
          const existing = await db.prepare("SELECT credential_id FROM threshold_restore_credential WHERE vault_id=? AND device_id=?")
            .bind(vaultId, deviceId).first();
          return existing ? existing.credential_id === verified?.credentialId
            : bindVerifiedRestoreCredential(db, verified);
        },
        async status({ deviceId, proofKey }) {
          const row = await db.prepare("SELECT proof_key,revoked_at FROM threshold_device WHERE vault_id=? AND device_id=? AND subject=?")
            .bind(vaultId, deviceId, "user").first();
          return { approved: row?.revoked_at === null && row?.proof_key === proofKey,
            revoked: row?.revoked_at != null };
        },
      } : null,
      rotation: { sender: sender.publicKey, async bootstrap({ vaultId, deviceId, deliveryKey }) {
        const key = "initial:" + deviceId;
        if (!packets.has(key)) packets.set(key, await sealThresholdDelivery({ vaultId, deviceId,
          epoch: 1, recipientPublic: deliveryKey }, oldDevice.secret, sender.keyPair));
        return stageThresholdDelivery(db, packets.get(key), vaultId, { initial: true });
      }, async share(packet) {
        const controller = await mf.getWorker("initial-sharing-controller");
        return (await controller.fetch("https://fixture.invalid/deliver",
          { method: "POST", body: JSON.stringify(packet) })).json();
      }, async backup(epoch) {
        const key = crypto.getRandomValues(new Uint8Array(32));
        try {
          return { backup: await backupThresholdGeneration({ vaultId, epoch },
            epoch === 1 ? oldDevice.secret : newDevice.secret, key), recoveryKey: bytesToHex(key) };
        } finally { key.fill(0); }
      }, async restore(row, backup, recoveryKey, { approve }) {
        if (typeof recoveryKey !== "string" || !/^[a-f0-9]{64}$/.test(recoveryKey)) return false;
        const key = hexToBytes(recoveryKey);
        try {
          const share = await recoverThresholdGeneration({ vaultId, epoch: 2, publicShare: newDevice.publicShare }, backup, key);
          if (!recoveryPackets.has(row.deviceId)) recoveryPackets.set(row.deviceId, await sealThresholdDelivery({
            vaultId, deviceId: row.deviceId, epoch: 2, recipientPublic: row.deliveryKey,
          }, share, sender.keyPair));
          return await approve() && await privateCall("restore", recoveryPackets.get(row.deviceId));
        } finally { key.fill(0); }
      }, async activate({ vaultId, deviceId, deliveryKey }) {
        if (!packets.has(deviceId)) packets.set(deviceId, await sealThresholdDelivery({
          vaultId, deviceId, epoch: 2, recipientPublic: deliveryKey,
        }, newDevice.secret, sender.keyPair));
        return await stage(packets.get(deviceId)) && await activate(plan);
      } },
      options: { port: Number(process.env.THRESHOLD_LAB_PORT ?? 18793), url: process.env.THRESHOLD_LAB_ORIGIN || undefined,
        onePasskey: process.env.THRESHOLD_ONE_PASSKEY_LAB === "1", approval: process.env.THRESHOLD_APPROVAL_LAB === "1", recovery: process.env.THRESHOLD_RECOVERY_LAB === "1", sharing: process.env.THRESHOLD_SHARING_LAB === "1" },
    });
    console.log("ROTATION_LAB_LINK=" + lab.link);
    if (lab.adminLink) console.log("ROTATION_ADMIN_LINK=" + lab.adminLink);
    await lab.wait();
    return;
  }
  const devices = [];
  for (const index of [0, 1, 2]) {
    const binding = { vaultId, deviceId: "device-" + index, credentialId: Uint8Array.of(index + 1) };
    const credentials = { get: async () => ({ getClientExtensionResults: () =>
      ({ prf: { results: { first: new Uint8Array(32).fill(index + 1).buffer } } }) }) };
    const proof = await createThresholdDeviceProof(), receiver = await createThresholdReceiver(binding, credentials);
    const approval = { vaultId, deviceId: binding.deviceId, subject: "user", proofKey: proof.proofKey,
      deliveryKey: receiver.recipientPublic };
    const approved = await manage("approve", approval);
    assert.equal(approved.status, 200, await approved.text());
    devices.push({ binding, credentials, proof, receiver, approval });
  }
  const packet = index => sealThresholdDelivery({
    ...devices[index].binding, epoch: 2, recipientPublic: devices[index].receiver.recipientPublic,
  }, newDevice.secret, sender.keyPair);
  const sealed = await packet(1), secondSealed = await packet(2);
  const fresh = (index, deviceId = devices[index].binding.deviceId) => signThresholdDeliveryRequest(
    devices[index].proof.privateKey, { subject: "user", vaultId, deviceId, now: Math.floor(Date.now() / 1000) });
  const plan = { vaultId, currentEpoch: 1, devicePublic: newDevice.publicShare, relayPublic: newRelay.publicShare };
  const row = await sealThresholdRecord(publicKey, "row", "既存の架空ログ");
  assert.equal(await registerThresholdRecord(db, { vaultId, recordId: "row", enc: row.enc }, vaultId), true);
  assert.equal((await manage("revoke", devices[0].approval)).status, 200);
  assert.equal(await stage(await packet(0)), false);
  assert.equal(await stage({ ...sealed, deviceId: devices[2].binding.deviceId }), false);
  assert.equal((await api(updated, "rotation/stage", sealed, admin)).status, 404);
  assert.equal(await stage(sealed), true);
  assert.equal(await stage(sealed), true, "identical staging can be retried");
  assert.equal(await stage(await packet(1)), false, "a staged packet cannot be silently replaced");
  assert.equal((await api(old, "delivery", await fresh(1))).status, 403, "not activated");
  assert.equal(await activate(plan), false, "refuse to lock out retained device 2");
  assert.equal(await stage(secondSealed), true);
  assert.equal(await activate({ ...plan, relayPublic: oldRelay.publicShare }), false, "wrong Relay secret");
  assert.equal(await activate(plan), true);
  assert.equal((await (await api(updated, "session", {})).json()).epoch, 2);
  assert.equal((await api(updated, "delivery", await fresh(0))).status, 403);
  assert.equal((await api(updated, "delivery", await fresh(2, devices[1].binding.deviceId))).status, 403);
  assert.equal((await api(updated, "delivery", await fresh(1), stranger)).status, 403);
  const signed = await fresh(1);
  const received = await api(updated, "delivery", signed);
  assert.equal(received.status, 200);
  assert.equal(received.headers.get("cache-control"), "no-store");
  assert.deepEqual(await received.json(), sealed);
  assert.equal((await api(updated, "delivery", signed)).status, 403, "no nonce reuse");
  const retry = await api(updated, "delivery", await fresh(1));
  const { binding, receiver, credentials, proof } = devices[1];
  const installed = await openThresholdDelivery(binding, receiver, await retry.json(), sender.publicKey, credentials);
  const proofForRecord = epoch => signThresholdRequest(proof.privateKey, {
    subject: "user", vaultId, deviceId: binding.deviceId, recordId: "row", enc: row.enc, epoch,
    now: Math.floor(Date.now() / 1000),
  });
  assert.equal((await api(old, "contribute", await proofForRecord(1))).status, 403);
  const result = await api(updated, "contribute", await proofForRecord(2));
  assert.equal(result.status, 200);
  const { contribution } = await result.json();
  assert.equal(await openThresholdRecord(publicKey, "row", row, installed, contribution), "既存の架空ログ");
  await assert.rejects(openThresholdRecord(publicKey, "row", row, oldDevice.secret, contribution));
  assert.equal((await manage("revoke", devices[1].approval)).status, 200);
  assert.equal((await api(updated, "delivery", await fresh(1))).status, 403);
  assert.equal((await api(updated, "delivery", await fresh(2))).status, 200);

  const key = crypto.getRandomValues(new Uint8Array(32));
  const oldBackup = await backupThresholdGeneration({ vaultId, epoch: 1 }, oldDevice.secret, key);
  const newBackup = await backupThresholdGeneration({ vaultId, epoch: 2 }, newDevice.secret, key);
  const expected = { vaultId, epoch: 2, publicShare: newDevice.publicShare };
  await assert.rejects(recoverThresholdGeneration(expected, oldBackup, key));
  const recovered = await recoverThresholdGeneration(expected, newBackup, key);
  const replacement = { vaultId, deviceId: "replacement", credentialId: Uint8Array.of(99) };
  const recoveryCredentials = devices[0].credentials;
  const recoveryReceiver = await createThresholdReceiver(replacement, recoveryCredentials);
  const replacementProof = await createThresholdDeviceProof();
  const recoveredPacket = await sealThresholdDelivery({ ...replacement, epoch: 2,
    recipientPublic: recoveryReceiver.recipientPublic }, recovered, sender.keyPair);
  const grant = { vaultId, deviceId: replacement.deviceId, subject: "user", proofKey: replacementProof.proofKey,
    deliveryKey: recoveryReceiver.recipientPublic };
  assert.equal((await manage("approve", grant)).status, 200);
  assert.equal(await privateCall("restore", recoveredPacket), false, "another device is still active");
  assert.equal((await manage("revoke", devices[2].approval)).status, 200);
  assert.equal(await privateCall("restore", { ...recoveredPacket, newPublicShare: oldDevice.publicShare }), false);
  assert.equal(await privateCall("restore", recoveredPacket), true);
  assert.equal((await manage("approve", devices[0].approval)).status, 403);
  assert.equal((await api(updated, "delivery", await fresh(2))).status, 403);
  const recoveryReq = await signThresholdDeliveryRequest(replacementProof.privateKey, {
    vaultId, deviceId: replacement.deviceId, subject: "user", now: Math.floor(Date.now()/1000),
  });
  const download = await api(updated, "delivery", recoveryReq);
  assert.equal(download.status, 200);
  const downloaded = await openThresholdDelivery(replacement, recoveryReceiver, await download.json(),
    sender.publicKey, recoveryCredentials);
  const recoveryRead = await signThresholdRequest(replacementProof.privateKey, {
    vaultId, deviceId: replacement.deviceId, subject: "user", recordId: "row", enc: row.enc, epoch: 2,
    now: Math.floor(Date.now()/1000),
  });
  const reply = await api(updated, "contribute", recoveryRead);
  assert.equal(reply.status, 200);
  const restoredContribution = (await reply.json()).contribution;
  assert.equal(await openThresholdRecord(publicKey, "row", row, downloaded, restoredContribution),
    "既存の架空ログ");
  const newBinding = { vaultId, deviceId: "new-reader", credentialId: Uint8Array.of(5), epoch: 2 };
  const newCredentials = devices[1].credentials;
  const newReceiver = await createThresholdReceiver(newBinding, newCredentials);
  const newProof = await createThresholdDeviceProof();
  const enrollment = { vaultId, deviceId: newBinding.deviceId, subject: "user", proofKey: newProof.proofKey,
    deliveryKey: newReceiver.recipientPublic };
  const controller = await mf.getWorker("sharing-controller");
  const deliver = async packet => (await controller.fetch("https://fixture.invalid/deliver",
    { method: "POST", body: JSON.stringify(packet) })).json();
  const saved = await protectThresholdShare({ ...replacement, epoch: 2 }, downloaded, recoveryCredentials);
  const newPacket = await prepareThresholdDeviceShare({ ...replacement, epoch: 2,
    publicShare: newDevice.publicShare }, saved, { ...newBinding, recipientPublic: newReceiver.recipientPublic },
    sender.keyPair)(recoveryCredentials);
  assert.equal(await deliver(newPacket), false, "sharing cannot approve a pending enrollment");
  assert.equal((await manage("approve", enrollment)).status, 200);
  const requestNew = () => signThresholdDeliveryRequest(newProof.privateKey, {
    vaultId, deviceId: newBinding.deviceId, subject: "user", now: Math.floor(Date.now()/1000),
  });
  assert.equal((await api(updated, "delivery", await requestNew())).status, 403, "approval alone has no share");
  assert.equal(await deliver({ ...newPacket, epoch: 1 }), false);
  assert.equal(await deliver(newPacket), true);
  const newDelivery = await api(updated, "delivery", await requestNew());
  assert.equal(newDelivery.status, 200);
  const newShare = await openThresholdDelivery(newBinding, newReceiver, await newDelivery.json(),
    sender.publicKey, newCredentials);
  assert.equal(await openThresholdRecord(publicKey, "row", row, newShare, restoredContribution), "既存の架空ログ");
  key.fill(0);
});
