import { rpFor, makeRegistration, checkRegistration, makeRead, readAfterAuthentication } from "./webauthn.mjs";

const json = (data, status = 200) => Response.json(data, {
  status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" }
});
const err = (error, status) => json({ error }, status);
const time = () => Math.floor(Date.now() / 1000);
const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
const randomToken = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const digest = async value => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
const isToken = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const bytes = (value, min, max = min) => Array.isArray(value) && value.length >= min &&
  value.length <= max && value.every(v => Number.isInteger(v) && v >= 0 && v <= 255);
const sealed = (v, max) => bytes(v?.iv, 12) && bytes(v?.key, 384) && bytes(v?.contents, 16, max);
const envelope = v => ({ iv: v.iv, key: v.key, contents: v.contents });
const dbrow = (db, query, ...args) => db.prepare(query).bind(...args).first();

async function body(request) {
  if (request.headers.get("content-type")?.split(";")[0] !== "application/json") throw Error();
  const reader = request.body?.getReader();
  if (!reader) throw Error();
  let size = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 131072) { await reader.cancel(); throw Error(); }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

// Synthetic-data harness only. Real administrator auth, durable audit identity and
// deployment configuration belong in the integration layer, not this experiment.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/relay/")) {
      return env.ASSETS ? env.ASSETS.fetch(request) : err("not found", 404);
    }
    if (env.LOCAL_RELAY !== "1") return err("not found", 404);
    const method = request.method;
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin && origin !== env.PROBE_ORIGIN) return err("origin rejected", 403);
    try {
      return await handle(env.RELAY_DB, request, url, method, env);
    } catch {
      return err("relay failed", 500);
    }
  },
  async scheduled(_controller, env) {
    if (env.LOCAL_RELAY === "1") await expire(env.RELAY_DB);
  },
};

function expire(db) {
  return db.prepare(
    "UPDATE handoff SET request=NULL, approval=NULL, state='expired' WHERE revoked_at IS NULL AND expires<=? AND state IN ('invited','requested','approved')"
  ).bind(time()).run();
}

async function handle(db, request, url, method, env) {
  await expire(db);
  if (method === "POST" && url.pathname === "/api/relay/server/read-options") {
    return json(await makeRead(db, rpFor(url, env)));
  }
  if (method === "POST" && url.pathname === "/api/relay/server/read") {
    let payload;
    try { payload = await body(request); } catch { return err("invalid request", 400); }
    const value = await readAfterAuthentication(db, rpFor(url, env), payload);
    return value ? json(value) : err("passkey verification failed", 403);
  }
  if (method === "POST" && url.pathname === "/api/relay/new") {
    let mode = "device";
    if (request.headers.has("content-type")) {
      try { mode = (await body(request)).mode; } catch { return err("invalid request", 400); }
      if (mode !== "device" && mode !== "server") return err("invalid mode", 400);
    }
    const id = randomToken();
    const owner = randomToken();
    await db.prepare("INSERT INTO handoff (id,owner_hash,expires,state,mode) VALUES (?,?,?,'invited',?)")
      .bind(id, await digest(owner), time() + 1800, mode).run();
    return json({ id, owner, mode }, 201);
  }
  const match = /^\/api\/relay\/([a-f0-9]{64})\/(apply|status|approve|collect|receipt|record|history|mode|registration-options|revoke)$/.exec(url.pathname);
  if (!match) return err("not found", 404);
  const [, id, action] = match;
  if ((action === "mode" && method === "GET") || (action === "registration-options" && method === "POST")) {
    const invite = await dbrow(db, "SELECT mode FROM handoff WHERE id=? AND state='invited' AND revoked_at IS NULL", id);
    if (!invite) return err("invite not available", 409);
    if (action === "mode") return json(invite);
    return invite.mode === "server" ? json(await makeRegistration(db, rpFor(url, env), id))
      : err("registration not available", 409);
  }
  if (action === "apply" && method === "POST") {
    const invite = await dbrow(db, "SELECT mode FROM handoff WHERE id=? AND state='invited' AND revoked_at IS NULL", id);
    if (!invite) return err("invite not available", 409);
    let req;
    try { req = await body(request); } catch { return err("invalid request", 400); }
    if (!bytes(req?.publicKey, 422, 550)) return err("invalid public key", 400);
    try {
      const key = await crypto.subtle.importKey("spki", new Uint8Array(req.publicKey),
        { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]);
      if (key.algorithm.modulusLength !== 3072) return err("invalid public key", 400);
    } catch { return err("invalid public key", 400); }
    const recipient = randomToken();
    if (invite.mode === "server") {
      const credential = await checkRegistration(db, rpFor(url, env), id, req.server);
      if (!credential) return err("registration passkey verification failed", 403);
      // Atomically claim the invite and record the verified credential. A stale claim inserts nothing.
      const hash = await digest(recipient);
      const result = await db.batch([
        db.prepare("UPDATE handoff SET recipient_hash=?,request=?,state='requested' WHERE id=? AND state='invited' AND revoked_at IS NULL")
          .bind(hash, JSON.stringify({ publicKey: req.publicKey }), id),
        db.prepare("INSERT INTO server_key (handoff_id,credential_id,credential_public_key,counter,prf_salt,transit_box) SELECT id,?,?,?,?,? FROM handoff WHERE id=? AND state='requested' AND recipient_hash=?")
          .bind(credential.id, credential.publicKey, credential.counter, credential.salt, credential.transit, id, hash),
      ]);
      return result[1].meta.changes === 1 ? json({ recipient }, 201) : err("invite not available", 409);
    }
    const changed = await dbrow(db,
      "UPDATE handoff SET recipient_hash=?,request=?,state='requested' WHERE id=? AND state='invited' AND revoked_at IS NULL RETURNING id",
      await digest(recipient), JSON.stringify({ publicKey: req.publicKey }), id);
    return changed ? json({ recipient }, 201) : err("invite not available", 409);
  }
  const token = request.headers.get("authorization")?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
  if (!isToken(token)) return err("not authorized", 403);
  const row = await dbrow(db, "SELECT * FROM handoff WHERE id=?", id);
  const hash = await digest(token);
  const owner = row?.owner_hash === hash, recipient = row?.recipient_hash === hash;
  if (!row || (!owner && !recipient)) return err("not authorized", 403);
  if (method === "GET" && action === "status" && owner) {
    return json({ state: row.revoked_at === null ? row.state : "revoked", request: row.request ? JSON.parse(row.request) : null });
  }
  if (method === "POST" && action === "revoke" && owner) {
    const result = await dbrow(db,
      "UPDATE handoff SET approval=NULL,request=NULL,revoked_at=? WHERE id=? AND revoked_at IS NULL RETURNING revoked_at",
      time(), id);
    return json({ state: "revoked", revokedAt: result?.revoked_at ?? row.revoked_at });
  }
  if (method === "GET" && action === "history" && owner) {
    const { results } = await db.prepare(
      "SELECT actor, recipient, action, occurred_at, sequence FROM handoff_history WHERE handoff_id=? ORDER BY sequence"
    ).bind(id).all();
    const events = results.map(({ actor, recipient, action, occurred_at }) => ({ actor, recipient, action, occurred_at }));
    if (row.revoked_at !== null) {
      events.push({ actor: "A", recipient: "B", action: "revoked", occurred_at: row.revoked_at });
    }
    return json(events);
  }
  if (row.revoked_at !== null) return err("authorization revoked", 403);
  if (method === "POST" && action === "approve" && owner) {
    let data;
    try { data = await body(request); } catch { return err("invalid request", 400); }
    if (!sealed(data?.approval, 12000) || !sealed(data?.record, 4096)) return err("invalid envelope", 400);
    const result = await dbrow(db,
      "UPDATE handoff SET approval=?,record=?,state='approved' WHERE id=? AND state='requested' AND revoked_at IS NULL RETURNING state",
      JSON.stringify(envelope(data.approval)), JSON.stringify(envelope(data.record)), id);
    return result ? json(result) : err("request not pending", 409);
  }
  if (method === "GET" && action === "collect" && recipient) {
    return row.state === "approved" ? json({ approval: JSON.parse(row.approval), record: JSON.parse(row.record) })
      : err("approval not available", 409);
  }
  if (method === "POST" && action === "receipt" && recipient) {
    const result = await dbrow(db,
      "UPDATE handoff SET approval=NULL,request=NULL,state='received' WHERE id=? AND state='approved' AND revoked_at IS NULL RETURNING state", id);
    return result ? json(result) : row.state === "received" ? json({ state: "received" }) : err("approval not available", 409);
  }
  if (method === "GET" && action === "record" && recipient) {
    return row.state === "received" && row.record ? json({ record: JSON.parse(row.record) }) : err("not authorized", 403);
  }
  return err("not authorized", 403);
}
