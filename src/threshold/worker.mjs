// Separate experimental entry point; not routed by the existing Relay Worker.
import { beginBrowserRestore, finishBrowserRestore, listBrowserRestoreCredentials } from "./browser-restore.mjs";
import { getThresholdDelivery } from "./delivery.mjs";
import { accessConfig, accessIdentity } from "../access.mjs";
import { activeThresholdEpoch, approveThresholdDevice, issueThresholdContribution, pruneThresholdNonces, revokeThresholdDevice } from "./contribution.mjs";

const answer = (status, value) => Response.json(value, { status, headers: {
  "cache-control": "no-store", "x-content-type-options": "nosniff",
} });

async function boundedBody(request) {
  if (request.headers.get("content-type")?.split(";")[0] !== "application/json") throw Error();
  const reader = request.body?.getReader();
  if (!reader) throw Error();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0, body = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return JSON.parse(body + decoder.decode());
      size += value.length;
      if (size > 4096) { await reader.cancel(); throw Error(); }
      body += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

export function createThresholdWorker({ resolveKeys } = {}) {
  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      const prepareRestore = url.pathname === "/api/threshold/browser-restore/options";
      const commitRestore = url.pathname === "/api/threshold/browser-restore/finish";
      const listRestore = url.pathname === "/api/threshold/browser-restore/credentials";
      const restore = env.ENABLE_THRESHOLD_BROWSER_RESTORE === "1" && (prepareRestore || commitRestore || listRestore);
      const delivery = url.pathname === "/api/threshold/delivery";
      const contribution = url.pathname === "/api/threshold/contribute";
      const session = url.pathname === "/api/threshold/session";
      const approve = url.pathname === "/api/threshold/devices/approve";
      const revoke = url.pathname === "/api/threshold/devices/revoke";
      if (env.ENABLE_THRESHOLD_EXPERIMENT !== "1" ||
          request.method !== "POST" || !(contribution || session || approve || revoke || delivery || restore)) {
        return answer(404, { error: "not found" });
      }
      try {
        const config = accessConfig(env);
        if (url.origin !== config.origin || request.headers.get("origin") !== config.origin) {
          return answer(403, { error: "origin rejected" });
        }
        const actor = await accessIdentity(request, config, resolveKeys);
        if (!actor) return answer(401, { error: "authentication required" });
        if ((approve || revoke) && !actor.canApprove) return answer(403, { error: "not authorized" });
        let payload;
        try { payload = await boundedBody(request); } catch { return answer(400, { error: "invalid request" }); }
        if (session) {
          if (!payload || Array.isArray(payload) || typeof payload !== "object" || Object.keys(payload).length) {
            return answer(400, { error: "invalid request" });
          }
          const { epoch } = await activeThresholdEpoch(env.THRESHOLD_DB, env.THRESHOLD_VAULT_ID);
          return answer(200, { subject: actor.subject, canApprove: actor.canApprove, epoch });
        }
        const now = Math.floor(Date.now() / 1000);
        if (restore) {
          if (listRestore) return answer(200, { credentials: await listBrowserRestoreCredentials(env.THRESHOLD_DB, {
            vault: env.THRESHOLD_VAULT_ID, subject: actor.subject,
          }) });
          const operation = prepareRestore ? beginBrowserRestore : finishBrowserRestore;
          const result = await operation(env.THRESHOLD_DB, {
            origin: env.THRESHOLD_RESTORE_ORIGIN ?? config.origin, vault: env.THRESHOLD_VAULT_ID, subject: actor.subject, now, body: payload,
          });
          return result ? answer(200, result) : answer(403, { error: "not authorized" });
        }
        if (delivery) {
          const packet = await getThresholdDelivery(env.THRESHOLD_DB, payload, actor.subject, env.THRESHOLD_VAULT_ID, now);
          return packet ? answer(200, packet) : answer(403, { error: "not authorized" });
        }
        if (approve || revoke) {
          const ok = approve
            ? await approveThresholdDevice(env.THRESHOLD_DB, payload, env.THRESHOLD_VAULT_ID)
            : await revokeThresholdDevice(env.THRESHOLD_DB, payload, env.THRESHOLD_VAULT_ID, now);
          return ok ? answer(200, { ok: true }) : answer(403, { error: "not authorized" });
        }
        const result = await issueThresholdContribution({
          db: env.THRESHOLD_DB, subject: actor.subject, request: payload, now,
          resolveShare: async (vault, epoch) =>
            vault === env.THRESHOLD_VAULT_ID && epoch === Number(env.THRESHOLD_RELAY_EPOCH ?? 1)
              ? env.THRESHOLD_RELAY_SHARE : null,
        });
        return result ? answer(200, result) : answer(403, { error: "not authorized" });
      } catch {
        return answer(500, { error: "threshold relay failed" });
      }
    },
    async scheduled(_controller, env) {
      if (env.ENABLE_THRESHOLD_EXPERIMENT === "1") {
        await pruneThresholdNonces(env.THRESHOLD_DB, Math.floor(Date.now() / 1000));
      }
    },
  };
}
export default createThresholdWorker();
