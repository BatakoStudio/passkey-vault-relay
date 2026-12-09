// This app deliberately exports no relay routes and has no SDK dependency.
const reply = (status, code, extra = {}) => Response.json({ status }, {
  status: code, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra }
});
export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== "/healthz") return reply("not_found", 404);
    if (request.method !== "GET") return reply("method_not_allowed", 405, { allow: "GET" });
    try {
      const row = await env.RELAY_DB.prepare("SELECT ready FROM smoke_ready WHERE id = 1").first();
      return row?.ready === 1 ? reply("ready", 200) : reply("not_ready", 503);
    } catch {
      return reply("not_ready", 503);
    }
  },
};
