import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const chrome = process.env.THRESHOLD_CHROME_BIN;
const root = fileURLToPath(new URL("..", import.meta.url));
const poll = async (predicate, message) => {
  for (let i = 0; i < 160; i++) {
    const value = await predicate();
    if (value) return value;
    await delay(50);
  }
  throw Error(message);
};
function stopped(child) {
  return new Promise(resolve => { child.once("exit", resolve); child.once("error", resolve); });
}
async function openChrome(t, url) {
  const profile = await mkdtemp(join(tmpdir(), "pv-rotation-"));
  const child = spawn(chrome, ["--headless", "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1", "--user-data-dir=" + profile, "about:blank"],
    { stdio: "ignore" });
  const done = stopped(child);
  t.after(async () => { child.kill(); await done; await rm(profile, { recursive: true, force: true, maxRetries: 5 }); });
  const port = await poll(async () => readFile(join(profile, "DevToolsActivePort"), "utf8")
    .then(s => s.split("\n")[0], () => null), "Chrome did not start");
  const list = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  const ws = new WebSocket(list.find(x => x.type === "page").webSocketDebuggerUrl);
  t.after(() => ws.close());
  await once(ws, "open");
  let sequence = 0;
  const pending = new Map();
  ws.addEventListener("message", e => {
    const reply = JSON.parse(e.data);
    pending.get(reply.id)?.(reply);
  });
  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => { pending.delete(id); reject(Error(method + " timed out")); }, 12000);
    pending.set(id, result => {
      pending.delete(id);
      clearTimeout(timer);
      if (result.error) reject(Error(method + ": " + result.error.message));
      else resolve(result.result);
    });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const js = async expression => {
    const response = await cdp("Runtime.evaluate", { expression, returnByValue: true, userGesture: true });
    if (response.exceptionDetails) throw Error("Fixture expression failed");
    return response.result.value;
  };
  const wait = async text => {
    let status;
    await poll(async () => {
      try { status = await js("document.querySelector('output')?.textContent"); }
      catch { return false; }
      return status?.includes(text);
    }, "Expected: " + text).catch(() => { throw Error("Expected " + text + ", saw " + status); });
  };
  await cdp("WebAuthn.enable");
  await cdp("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });
  await cdp("Page.navigate", { url });
  await wait("未登録");
  return {
    async press(button, message) {
      assert.equal(await js(`(() => {
        const button = document.getElementById(${JSON.stringify(button)});
        if (!button || button.disabled) return false;
        button.click();
        return true;
      })()`), true, button + " was not enabled");
      await wait(message);
    },
    async reload(message) {
      const before = await js("performance.timeOrigin");
      await cdp("Page.reload");
      await poll(async () => {
        try { return await js("performance.timeOrigin") > before; }
        catch { return false; }
      }, "Page did not reload");
      await wait(message);
    },
  };
}

test("two Chrome sessions use the visible rotation page and recover after interruption",
  { skip: !chrome, timeout: 60000 }, async t => {
    const probe = createServer().listen(0, "127.0.0.1");
    await once(probe, "listening");
    const port = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const child = spawn(process.execPath, ["scripts/threshold-delivery.test.mjs"], {
      cwd: root, env: { ...env, THRESHOLD_ROTATION_LAB: "1", THRESHOLD_LAB_ORIGIN: "",
        THRESHOLD_LAB_PORT: String(port) }, stdio: ["ignore", "pipe", "ignore"],
    });
    const done = stopped(child), lines = createInterface({ input: child.stdout });
    t.after(async () => { lines.close(); child.kill(); await done; });
    let url;
    lines.on("line", line => { if (line.startsWith("ROTATION_LAB_LINK=")) url = line.slice(18); });
    await poll(() => url, "Rotation lab did not start");
    const [a, b] = await Promise.all([openChrome(t, url), openChrome(t, url)]);
    for (const browser of [a, b]) {
      await browser.press("register", "登録成功");
      await browser.press("protect", "保護成功");
      await browser.press("receiver", "端末登録済み");
      await browser.press("unlock", "解除成功");
      await browser.press("read1", "復号成功: 架空ログ");
    }
    await a.press("revoke", "失効済み");
    await b.press("rotate", "検証用の鍵を更新しました");
    await a.press("check", "403: 更新を取得できません");
    await a.press("read1", "403: 復号要求を拒否");
    await b.press("check", "新しい持ち分を受信");
    await b.press("unwrap", "持ち分を開きました");
    await b.reload("端末登録済み");
    await b.press("check", "新しい持ち分を受信");
    await b.press("unwrap", "持ち分を開きました");
    await b.press("save", "更新を保存しました");
    await b.press("unlock", "解除成功");
    await b.press("read1", "復号成功: 架空ログ");
    await b.reload("端末登録済み");
    await b.press("check", "この端末は更新済みです");
  });
