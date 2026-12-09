import { execFileSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
const config = process.argv.includes("--smoke") ? "wrangler.smoke.jsonc" : "wrangler.jsonc";
const out = await mkdtemp(join(tmpdir(), "relay-bundle-"));
try {
  execFileSync(process.execPath, ["node_modules/wrangler/bin/wrangler.js", "deploy", "--dry-run", "--config",
    config, "--outdir", out], { stdio: "inherit", env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
} finally { await rm(out, { recursive: true, force: true }); }
