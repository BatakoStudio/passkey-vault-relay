// Small client for the standalone relay; no application framework or Cloudflare SDK required.
export function createRelayClient(base = globalThis.location?.origin, send = globalThis.fetch) {
  return async function relay(path, { token, body, method = "GET" } = {}) {
    const headers = {};
    if (token) headers.authorization = "Bearer " + token;
    if (body !== undefined) headers["content-type"] = "application/json";
    const result = await send(new URL("/api/relay/" + path, base), {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store"
    });
    const value = await result.json();
    if (!result.ok) throw Object.assign(Error(value.error), { status: result.status });
    return value;
  };
}
