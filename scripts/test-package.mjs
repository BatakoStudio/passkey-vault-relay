import { execFileSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const scratch = await mkdtemp(join(tmpdir(), "vault-pack-"));
const sdk = fileURLToPath(new URL("../packages/passkey-vault/", import.meta.url));
try {
  const [{filename}] = JSON.parse(execFileSync("npm",
    ["pack","--json","--offline","--pack-destination",scratch], {cwd:sdk, encoding:"utf8"}));
  execFileSync("npm",["install","--offline","--no-save","--ignore-scripts","--no-audit","--no-fund",join(scratch,filename)],
    {cwd:scratch, stdio:"inherit"});
  execFileSync(process.execPath,["--input-type=module","--eval",`
    import assert from "node:assert/strict";
    import { createRelayClient, newRecoveryKey } from "@batakostudio/passkey-vault";
    import { createVaultVersion, encryptVaultRecord, decryptVaultRecord } from "@batakostudio/passkey-vault/lifecycle";
    assert.equal(typeof createRelayClient,"function");
    assert.equal(newRecoveryKey().length,32);
    const key = await createVaultVersion();
    const record = await encryptVaultRecord(key,"fixture:1","synthetic");
    assert.equal(await decryptVaultRecord(key,"fixture:1",record),"synthetic");
  `],{cwd:scratch, stdio:"inherit"});
  console.log("Installed SDK tarball and exercised its public exports from an unrelated project");
} finally {
  await rm(scratch,{recursive:true,force:true,maxRetries:3});
}
