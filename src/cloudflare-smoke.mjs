const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
const response = (body, status = 200, extra = {}) =>
  Response.json(body, { status, headers: { ...headers, ...extra } });

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== "/healthz") {
      return response({ status: "not_found" }, 404);
    }
    if (request.method !== "GET") {
      return response({ status: "method_not_allowed" }, 405, { allow: "GET" });
    }
    try {
      // Inspect only the schema; never read persisted logs, keys, or identities.
      const result = await env.RELAY_DB.prepare(
        "SELECT count(*) AS tables_ready FROM sqlite_schema WHERE type = 'table' AND name IN (?, ?, ?, ?)"
      ).bind("handoff", "handoff_history", "server_key", "passkey_challenge").first();
      const revokedColumn = await env.RELAY_DB.prepare(
        "SELECT 1 FROM pragma_table_info('handoff') WHERE name = 'revoked_at'"
      ).first();
      return result?.tables_ready === 4 && revokedColumn
        ? response({ status: "ready" })
        : response({ status: "schema_not_ready" }, 503);
    } catch {
      return response({ status: "not_ready" }, 503);
    }
  },
};
