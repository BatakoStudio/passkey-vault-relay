import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { build } from "esbuild";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { advanceThresholdEpoch, issueThresholdContribution } from "../src/threshold/contribution.mjs";
import { createThresholdAdjustment, refreshThresholdShare } from "../packages/passkey-vault-sdk/src/threshold-refresh.mjs";
import { serveThresholdDeviceLab } from "./threshold-device-lab.mjs";
import { verifyThresholdChrome } from "./threshold-chrome.mjs";
import * as sdk from "../packages/passkey-vault-sdk/src/threshold.mjs";
import { createThresholdDeviceProof, signThresholdRequest } from "../packages/passkey-vault-sdk/src/threshold-device.mjs";

import { protectThresholdShare, unlockThresholdSession } from "../packages/passkey-vault-sdk/src/threshold-unlock.mjs";
import { backupThresholdDeviceShare, recoverThresholdDeviceShare } from "../packages/passkey-vault-sdk/src/threshold-recovery.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const origin = "https://app.example.invalid";
const issuer = "https://fixture.cloudflareaccess.com";
const audience = "0".repeat(64);

test("SDK and isolated Worker open records through D1 and block a revoked device", async t => {
  const signing = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(signing.publicKey), alg: "RS256", kid: "fixture" };
  const makeJWT = async subject => new SignJWT({ type: "app", email: "fixture@example.invalid" })
    .setProtectedHeader({ alg: "RS256", kid: "fixture" }).setSubject(subject)
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime("5m").sign(signing.privateKey);
  const jwt = await makeJWT("manager-a");
  const outsider = await makeJWT("manager-b");
  const approver = await makeJWT("vault-owner");
  const output = await build({
    stdin: { resolveDir: root, contents: `
      import { createThresholdWorker } from "./src/threshold/worker.mjs";
      export { ThresholdRegistry } from "./src/threshold/registry.mjs";
      import { createLocalJWKSet } from "jose";
      export default createThresholdWorker({ resolveKeys: createLocalJWKSet({ keys: [${JSON.stringify(jwk)}] }) });
    ` },
    write: false, bundle: true, format: "esm", platform: "browser", external: ["cloudflare:workers"],
  });
  const share = sdk.createThresholdShare();
  const relay = sdk.createThresholdShare();
  const publicKey = sdk.combineThresholdPublicShares(share.publicShare, relay.publicShare);
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{
    name: "threshold", modules: true, script: output.outputFiles[0].text, compatibilityDate: "2026-12-09",
    d1Databases: ["THRESHOLD_DB"], bindings: {
      ENABLE_THRESHOLD_EXPERIMENT: "1", THRESHOLD_RELAY_SHARE: relay.secret, THRESHOLD_VAULT_ID: "vault",
      ACCESS_TEAM_ORIGIN: issuer, ACCESS_AUDIENCE: audience, RELAY_ACCESS_ORIGIN: origin,
      RELAY_APPROVER_SUBJECTS: "vault-owner",
    },
  }, {
    name: "trusted-writer", modules: true, compatibilityDate: "2026-12-09",
    serviceBindings: { REGISTRY: { name: "threshold", entrypoint: "ThresholdRegistry" } },
    script: `export default { async fetch(request, env) {
      return Response.json(await env.REGISTRY.register(await request.json()));
    } }`,
  }] }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database("THRESHOLD_DB", "threshold");
  const sql = await readFile(new URL("../src/threshold/schema.sql", import.meta.url), "utf8");
  for (const part of sql.trim().split(/;\s*(?=CREATE)/)) await db.prepare(part).run();
  const devices = await Promise.all([0, 1].map(() => createThresholdDeviceProof()));
  const recoveryKey = crypto.getRandomValues(new Uint8Array(32));
  const backup = await backupThresholdDeviceShare("vault", share.secret, recoveryKey);
  let prompts = 0;
  const credentials = i => ({ get: async options => {
    prompts++;
    assert.equal(options.publicKey.userVerification, "required");
    return { getClientExtensionResults: () => ({
      prf: { results: { first: new Uint8Array(32).fill(i + 2).buffer } },
    }) };
  } });
  const binding = i => ({ vaultId: "vault", deviceId: "device-" + i, credentialId: Uint8Array.of(i + 1) });
  const secured = await protectThresholdShare(binding(0), share.secret, credentials(0));
  const session = await unlockThresholdSession(binding(0), secured, credentials(0));
  t.after(() => session.close());
  const row = await sdk.sealThresholdRecord(publicKey, "row-1", "架空ログ");
  const writer = await mf.getWorker("trusted-writer");
  const register = async (recordId, enc) => (await writer.fetch(origin + "/register", {
    method: "POST", body: JSON.stringify({ vaultId: "vault", recordId, enc }),
  })).json();
  assert.equal(await register("row-1", row.enc), true);
  assert.equal(await register("duplicate", row.enc), false);
  assert.equal(await register("bad", "04" + "00".repeat(64)), false);
  const row2 = await sdk.sealThresholdRecord(publicKey, "row-2", "次ページ");
  assert.equal(await register("row-2", row2.enc), true);
  assert.equal(await register("row-1", row2.enc), false);
  const proof = (i, recordId = "row-1", record = row) => signThresholdRequest(devices[i].privateKey, {
    subject: "manager-a", vaultId: "vault", deviceId: "device-" + i, recordId,
    enc: record.enc, now: Math.floor(Date.now() / 1000),
  });
  async function fetch(body, token, from = origin, route = "contribute") {
    const headers = { "content-type": "application/json", origin: from };
    if (token) headers["Cf-Access-Jwt-Assertion"] = token;
    return mf.dispatchFetch(origin + "/api/threshold/" + route, { method: "POST", headers, body: JSON.stringify(body) });
  }

  assert.equal((await fetch({}, null, origin, "session")).status, 401);
  assert.equal((await fetch({}, jwt, "https://elsewhere.invalid", "session")).status, 403);
  assert.equal((await fetch({ subject: "vault-owner" }, jwt, origin, "session")).status, 400);
  assert.deepEqual(await (await fetch({}, jwt, origin, "session")).json(),
    { subject: "manager-a", canApprove: false, epoch: 1 });
  assert.deepEqual(await (await fetch({}, approver, origin, "session")).json(),
    { subject: "vault-owner", canApprove: true, epoch: 1 });
  const management = (route, body, token = approver) => fetch(body, token, origin, "devices/" + route);
  const enrollment = i => ({
    vaultId: "vault", deviceId: "device-" + i, proofKey: devices[i].proofKey, subject: "manager-a",
  });
  assert.equal((await management("approve", enrollment(0), jwt)).status, 403);
  assert.equal((await management("approve", enrollment(0))).status, 200);
  assert.equal((await management("approve", enrollment(1))).status, 200);
  const publicRegister = await mf.dispatchFetch(origin + "/api/threshold/register", {
    method: "POST", headers: { "Cf-Access-Jwt-Assertion": approver, origin },
  });
  assert.equal(publicRegister.status, 404);
  const first = await proof(0);
  assert.equal((await fetch(first)).status, 401);
  assert.equal((await fetch(first, outsider)).status, 403);
  assert.equal((await fetch(first, jwt, "https://elsewhere.invalid")).status, 403);
  const response = await fetch(first, jwt);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const keys = await response.json();
  assert.deepEqual(Object.keys(keys), ["contribution"]);
  assert.equal(await session.open(publicKey, "row-1", row, keys.contribution), "架空ログ");
  const count = prompts;
  const next = await fetch(await proof(0, "row-2", row2), jwt);
  assert.equal(next.status, 200);
  assert.equal(await session.open(publicKey, "row-2", row2, (await next.json()).contribution), "次ページ");
  assert.equal(prompts, count, "pagination does not prompt again");
  assert.equal((await fetch(first, jwt)).status, 403);

  assert.equal((await management("revoke", enrollment(0), jwt)).status, 403);
  assert.equal((await management("revoke", enrollment(0))).status, 200);
  assert.equal((await management("approve", enrollment(0))).status, 403);
  assert.equal((await fetch(await proof(0), jwt)).status, 403);
  const remaining = await fetch(await proof(1), jwt);
  assert.equal(remaining.status, 200);
  const recovered = await recoverThresholdDeviceShare("vault", backup, recoveryKey);
  const reprotected = await protectThresholdShare(binding(1), recovered, credentials(1));
  const recoveredSession = await unlockThresholdSession(binding(1), reprotected, credentials(1));
  t.after(() => recoveredSession.close());
  assert.equal(await recoveredSession.open(publicKey, "row-1", row,
    (await remaining.json()).contribution), "架空ログ");

  if (process.env.THRESHOLD_DEVICE_LAB === "1") {
    const lab = await serveThresholdDeviceLab({
      root, share: share.secret, publicKey, rows: [{ id: "row-1", row }, { id: "row-2", row: row2 }],
      request: async (route, body) => fetch(body, await makeJWT("manager-a"), origin, route),
      approve: async body => management("approve", { ...body, subject: "manager-a" }, await makeJWT("vault-owner")),
      revoke: async body => management("revoke", body, await makeJWT("vault-owner")),
      options: { url: process.env.THRESHOLD_LAB_ORIGIN },
    });
    console.log("DEVICE_LAB_LINK=" + lab.link);
    await lab.wait();
  }

  if (process.env.THRESHOLD_CHROME_BIN) {
    await t.test("Chrome PRF and IndexedDB persist enrollment but not the unlocked session", async browser => {
      await verifyThresholdChrome(browser, { root, chrome: process.env.THRESHOLD_CHROME_BIN,
        request: (route, body) => fetch(body, route === "devices/approve" ? approver : jwt, origin, route),
        revoke: enrollment => management("revoke", enrollment),
        share: share.secret, publicKey, rows: [row, row2],
        replacement: refreshThresholdShare(share.secret, createThresholdAdjustment(), "device"),
      });
    });
  }

  await t.test("D1 advances once and rejects obsolete or mismatched shares without rewriting records", async () => {
    const delta = createThresholdAdjustment();
    const newerDevice = refreshThresholdShare(share.secret, delta, "device");
    const newerRelay = refreshThresholdShare(relay.secret, delta, "relay");
    const input = { vaultId: "vault", currentEpoch: 1, devicePublic: newerDevice.publicShare,
      relayPublic: newerRelay.publicShare };
    assert.equal(await advanceThresholdEpoch(db, input, share.publicShare), false);
    assert.deepEqual((await Promise.all([
      advanceThresholdEpoch(db, input, publicKey), advanceThresholdEpoch(db, input, publicKey),
    ])).sort(), [false, true]);
    const makeProof = (deviceId, epoch) => signThresholdRequest(devices[deviceId].privateKey, {
      vaultId: "vault", deviceId: "device-" + deviceId, subject: "manager-a", recordId: "row-1",
      enc: row.enc, now: Math.floor(Date.now() / 1000), epoch,
    });
    const partial = async (deviceId, epoch, secret) => issueThresholdContribution({
      db, subject: "manager-a", request: await makeProof(deviceId, epoch),
      now: Math.floor(Date.now() / 1000), resolveShare: async () => secret,
    });
    assert.equal((await fetch(await makeProof(1, 1), jwt)).status, 403);
    assert.equal((await fetch(await makeProof(1, 2), jwt)).status, 403, "old Worker credentials cannot serve new epoch");
    assert.equal(await partial(1, 1, relay.secret), null);
    assert.equal(await partial(1, 2, relay.secret), null);
    assert.equal(await partial(0, 2, newerRelay.secret), null, "revoked device remains revoked");
    const response = await partial(1, 2, newerRelay.secret);
    assert.equal(await sdk.openThresholdRecord(publicKey, "row-1", row, newerDevice.secret, response.contribution), "架空ログ");
    await assert.rejects(sdk.openThresholdRecord(publicKey, "row-1", row, share.secret, response.contribution));
  });
});
