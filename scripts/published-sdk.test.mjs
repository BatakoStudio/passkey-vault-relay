import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import {
  createVaultVersion,
  decryptVaultRecord,
  encryptVaultRecord,
} from "@batakostudio/passkey-vault-sdk";

test("the pinned public SDK installs and round-trips a record", async () => {
  const name = "@batakostudio/passkey-vault-sdk";
  const manifest = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const installed = JSON.parse(await readFile(new URL("../package.json", import.meta.resolve(name)), "utf8"));
  assert.equal(installed.name, name);
  assert.equal(installed.version, manifest.devDependencies[name]);
  const key = await createVaultVersion();
  const record = await encryptVaultRecord(key, "fixture:1", "192.0.2.1");
  assert.equal(await decryptVaultRecord(key, "fixture:1", record), "192.0.2.1");
});
