import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "../src/worker.mjs";

const request = (path, method) =>
  worker.fetch(new Request("https://relay.example.invalid" + path, { method }), {});

test("root serves only a static introduction and documentation link", async () => {
  const response = await request("/");
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /^text\/html/);
  assert.match(response.headers.get("content-security-policy"), /default-src 'none'/);
  const html = await response.text();
  assert.match(html, /github\.com\/BatakoStudio\/passkey-vault-relay#readme/);
  assert.doesNotMatch(html, /<(script|form|iframe|input)\b/i);
  assert.equal(await (await request("/", "HEAD")).text(), "");
  assert.equal((await request("/", "POST")).status, 405);
});

test("the public entry point does not expose a demo or enable any API", async () => {
  for (const path of ["/__relay-demo/", "/api/relay/me", "/unknown"]) {
    assert.equal((await request(path)).status, 404);
  }
  assert.equal((await request("/api/relay/new", "POST")).status, 404);
});
