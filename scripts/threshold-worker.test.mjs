import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { build } from "esbuild";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import * as sdk from "../packages/passkey-vault-sdk/src/threshold.mjs";
import { createThresholdDeviceProof, signThresholdRequest } from "../packages/passkey-vault-sdk/src/threshold-device.mjs";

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
      import { createLocalJWKSet } from "jose";
      export default createThresholdWorker({ resolveKeys: createLocalJWKSet({ keys: [${JSON.stringify(jwk)}] }) });
    ` },
    write: false, bundle: true, format: "esm", platform: "browser",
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
  }] }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database("THRESHOLD_DB", "threshold");
  const sql = await readFile(new URL("../src/threshold/schema.sql", import.meta.url), "utf8");
  for (const part of sql.trim().split(/;\s*(?=CREATE)/)) await db.prepare(part).run();
  const devices = await Promise.all([0, 1].map(() => createThresholdDeviceProof()));
  const row = await sdk.sealThresholdRecord(publicKey, "row-1", "架空ログ");
  await db.prepare("INSERT INTO threshold_record VALUES (?,?,?)").bind("vault", "row-1", row.enc).run();
  const proof = i => signThresholdRequest(devices[i].privateKey, {
    subject: "manager-a", vaultId: "vault", deviceId: "device-" + i, recordId: "row-1",
    enc: row.enc, now: Math.floor(Date.now() / 1000),
  });
  async function fetch(body, token, from = origin, route = "contribute") {
    const headers = { "content-type": "application/json", origin: from };
    if (token) headers["Cf-Access-Jwt-Assertion"] = token;
    return mf.dispatchFetch(origin + "/api/threshold/" + route, { method: "POST", headers, body: JSON.stringify(body) });
  }

  const management = (route, body, token = approver) => fetch(body, token, origin, "devices/" + route);
  const enrollment = i => ({
    vaultId: "vault", deviceId: "device-" + i, proofKey: devices[i].proofKey, subject: "manager-a",
  });
  assert.equal((await management("approve", enrollment(0), jwt)).status, 403);
  assert.equal((await management("approve", enrollment(0))).status, 200);
  assert.equal((await management("approve", enrollment(1))).status, 200);
  const first = await proof(0);
  assert.equal((await fetch(first)).status, 401);
  assert.equal((await fetch(first, outsider)).status, 403);
  assert.equal((await fetch(first, jwt, "https://elsewhere.invalid")).status, 403);
  const response = await fetch(first, jwt);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const keys = await response.json();
  assert.deepEqual(Object.keys(keys), ["contribution"]);
  assert.equal(await sdk.openThresholdRecord(publicKey, "row-1", row, share.secret, keys.contribution), "架空ログ");
  assert.equal((await fetch(first, jwt)).status, 403);

  assert.equal((await management("revoke", enrollment(0), jwt)).status, 403);
  assert.equal((await management("revoke", enrollment(0))).status, 200);
  assert.equal((await management("approve", enrollment(0))).status, 403);
  assert.equal((await fetch(await proof(0), jwt)).status, 403);
  const remaining = await fetch(await proof(1), jwt);
  assert.equal(remaining.status, 200);
  assert.equal(await sdk.openThresholdRecord(publicKey, "row-1", row, share.secret,
    (await remaining.json()).contribution), "架空ログ");
});
