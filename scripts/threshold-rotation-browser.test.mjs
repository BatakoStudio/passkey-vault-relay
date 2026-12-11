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
async function openChrome(t, url, ready = "未登録") {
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
    const response = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (response.exceptionDetails) throw Error("Fixture expression failed");
    return response.result.value;
  };
  const wait = async text => {
    let status;
    await poll(async () => {
      try { status = await js("document.querySelector('output')?.textContent"); }
      catch { return false; }
      return (Array.isArray(text) ? text : [text]).some(part => status?.includes(part));
    }, "Expected: " + text).catch(() => { throw Error("Expected " + text + ", saw " + status); });
  };
  await cdp("WebAuthn.enable");
  const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });
  await cdp("Page.navigate", { url });
  await wait(ready);
  const click = async button => assert.equal(await js(`(() => {
    const button = document.getElementById(${JSON.stringify(button)});
    if (!button || button.disabled || button.hidden) return false;
    document.querySelector("output").textContent = "";
    button.click();
    return true;
  })()`), true, button + " was not enabled");
  return {
    click,
    js,
    wait,
    async clickInList(code, action) {
      assert.equal(await js(`(() => {
        const row = [...document.querySelectorAll("#devices li")].find(r => r.textContent.startsWith(${JSON.stringify(code)}));
        const button = row?.querySelector('[data-action="${action}"]');
        if (!button) return false;
        document.querySelector("output").textContent = "";
        button.click();
        return true;
      })()`), true, code + " " + action);
    },
    async press(button, message) { await click(button); await wait(message); },
    async count() {
      const { credentials } = await cdp("WebAuthn.getCredentials", { authenticatorId });
      return credentials.reduce((sum, c) => sum + c.signCount, 0);
    },
    setPresence: enabled => cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled }),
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

async function useLab(t, onePasskey, approval = false, recovery = false, browserRestore = false, sharing = false) {
    const probe = createServer().listen(0, "127.0.0.1");
    await once(probe, "listening");
    const port = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const child = spawn(process.execPath, ["scripts/threshold-delivery.test.mjs"], {
      cwd: root, env: { ...env, THRESHOLD_ROTATION_LAB: "1", THRESHOLD_LAB_ORIGIN: "",
        THRESHOLD_LAB_PORT: String(port), THRESHOLD_ONE_PASSKEY_LAB: onePasskey ? "1" : "0", THRESHOLD_APPROVAL_LAB: approval ? "1" : "0", THRESHOLD_RECOVERY_LAB: recovery ? "1" : "0", THRESHOLD_BROWSER_RESTORE_LAB: browserRestore ? "1" : "0", THRESHOLD_SHARING_LAB: sharing ? "1" : "0" }, stdio: ["ignore", "pipe", "ignore"],
    });
    const done = stopped(child), lines = createInterface({ input: child.stdout });
    t.after(async () => { lines.close(); child.kill(); await done; });
    let url, admin;
    lines.on("line", line => {
      if (line.startsWith("ROTATION_LAB_LINK=")) url = line.slice(18);
      if (line.startsWith("ROTATION_ADMIN_LINK=")) admin = line.slice(20);
    });
    await poll(() => url && (!approval || admin), "Rotation lab did not start");
    if (!approval) return Promise.all([openChrome(t, url), openChrome(t, url)]);
    const views = await Promise.all([openChrome(t, url, "この端末を登録"), openChrome(t, url, "この端末を登録"),
      openChrome(t, admin, "申請を更新")]);
    if (recovery) views.push(() => openChrome(t, url.replace("/#", "/?recovery=1#"), "この端末を登録"));
    return views;
}

test("two Chrome sessions use the visible rotation page and recover after interruption",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b] = await useLab(t, false);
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

test("opening a log after rotation saves the new share with exactly one PRF assertion",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b] = await useLab(t, true);
    for (const browser of [a, b]) {
      await browser.press("register", "登録成功");
      await browser.press("protect", "保護成功");
      await browser.press("receiver", "端末登録済み");
      const before = await browser.count();
      await browser.press("openRecord", "復号成功: 架空ログ");
      assert.equal(await browser.count(), before + 1);
      await browser.press("readNext", "復号成功: 次の架空ログ");
      assert.equal(await browser.count(), before + 1);
    }
    await a.press("revoke", "失効済み");
    await b.press("rotate", "検証用の鍵を更新しました");
    await a.reload("端末登録済み");
    const countA = await a.count();
    await a.press("openRecord", "403: この端末ではログを開けません");
    assert.equal(await a.count(), countA);

    const countB = await b.count();
    await b.setPresence(false);
    await b.click("openRecord"); // Interrupt while the authenticator is awaiting presence.
    await b.reload("端末登録済み");
    assert.equal(await b.count(), countB);
    await b.setPresence(true);
    await b.press("openRecord", "復号成功: 架空ログ");
    assert.equal(await b.count(), countB + 1, "the rotation and the first record used one assertion");
    await b.press("readNext", "復号成功: 次の架空ログ");
    assert.equal(await b.count(), countB + 1);
    await b.reload("端末登録済み");
    await b.press("openRecord", "復号成功: 架空ログ");
    assert.equal(await b.count(), countB + 2, "persisted new share opens with one assertion");
  });

test("first enrollment stays locked until approval and updated browsing needs one assertion",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b, admin] = await useLab(t, true, true);
    const codes = [];
    for (const browser of [a, b]) {
      await browser.press("register", ["パスキーは作成済み", "承認待ち"]);
      const fallback = await browser.js("document.querySelector('output').textContent.includes('パスキーは作成済み')");
      if (fallback) {
        const before = await browser.count();
        await browser.reload("パスキーで登録を完了");
        await browser.press("register", "承認待ち");
        assert.equal(await browser.count(), before + 1);
      }
      codes.push(await browser.js("document.querySelector('output').textContent.match(/[0-9a-f]{6}/)[0]"));
      assert.equal(await browser.js("document.getElementById('openRecord').disabled"), true);

    }
    await admin.press("refresh", "申請を更新");
    for (const [i, code] of codes.entries()) {
      await admin.clickInList(code, "approve");
      const device = [a, b][i];
      await admin.wait("承認しました");
      await device.press("reviewStatus", "承認済み");
      const before = await device.count();
      await device.press("openRecord", "復号成功: 架空ログ");
      assert.equal(await device.count(), before + 1);
    }
    await admin.clickInList(codes[0], "revoke");
    await admin.wait("失効しました");
    await admin.press("rotate", "鍵を更新しました");
    await a.reload("この端末は失効済み");
    await b.reload("承認済み");
    const before = await b.count();
    await b.press("openRecord", "復号成功: 架空ログ");
    assert.equal(await b.count(), before + 1);
  });

test("all prior devices stay revoked while a new browser restores from the current backup",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b, admin, openReplacement] = await useLab(t, true, true, true);
    async function apply(browser) {
      await browser.press("register", ["パスキーは作成済み", "承認待ち"]);
      if (await browser.js("document.querySelector('output').textContent.includes('パスキーは作成済み')")) {
        await browser.press("register", "承認待ち");
      }
      return browser.js("document.querySelector('output').textContent.match(/[0-9a-f]{6}/)[0]");
    }
    const codes = [await apply(a), await apply(b)];
    await admin.press("refresh", "申請を更新");
    for (const code of codes) {
      await admin.clickInList(code, "approve");
      await admin.wait("承認しました");
    }
    const backup = () => admin.js(`fetch("/admin/backup",{method:"POST",headers:{
      "content-type":"application/json","x-fixture-token":sessionStorage.getItem("pv-admin")},body:"{}"}).then(r=>r.json())`);
    await admin.press("backup", "復旧資料を取得しました");
    const stale = await backup();
    assert.equal(stale.backup.epoch, 1);
    await admin.clickInList(codes[0], "revoke");
    await admin.wait("失効しました");
    await admin.press("rotate", "鍵を更新しました");
    assert.equal(await admin.js("document.getElementById('issuedKit').hidden && !document.getElementById('issuedKey').value"), true);
    await admin.press("backup", "復旧資料を取得しました");
    assert.match(await admin.js("document.getElementById('backupFile').download"), /^passkey-vault-recovery-generation-2-[a-f0-9]{16}\.json$/);
    assert.deepEqual(await admin.js(`(() => {
      const link = document.getElementById("recoveryPdf");
      return [link.target, link.rel, link.hasAttribute("download")];
    })()`), ["_blank", "noopener noreferrer", false]);
    const keyBeforePreview = await admin.js("document.getElementById('issuedKey').value");
    await admin.js("document.getElementById('recoveryPdf').click(); true");
    assert.equal(await admin.js("location.pathname"), "/admin");
    assert.equal(await admin.js("document.getElementById('issuedKey').value"), keyBeforePreview);
    assert.equal(await admin.js("document.getElementById('recoveryPdf').href.startsWith('blob:')"), true);
    const current = await backup();
    assert.equal(current.backup.epoch, 2);
    await admin.clickInList(codes[1], "revoke");
    await admin.wait("失効しました");
    await a.reload("この端末は失効済み");
    await b.reload("この端末は失効済み");
    const replacement = await openReplacement();
    const code = await apply(replacement);
    await admin.press("refresh", "申請を更新");
    const input = kit => admin.js(`(() => {
      const data = new DataTransfer();
      data.items.add(new File([${JSON.stringify(JSON.stringify(kit.backup))}], "backup.json", {type:"application/json"}));
      document.getElementById("restoreFile").files = data.files;
      document.getElementById("restoreKey").value = ${JSON.stringify(kit.recoveryKey)};
      return true;
    })()`);
    await input(stale);
    await admin.clickInList(code, "restore");
    await admin.wait("現在の世代のバックアップ");
    assert.equal(await replacement.js("document.getElementById('openRecord').disabled"), true);
    await input(current);
    await admin.clickInList(code, "restore");
    await admin.wait("新しい端末を復旧しました");
    await replacement.press("reviewStatus", "承認済み");
    await replacement.press("openRecord", "復号成功: 架空ログ");
    await a.reload("この端末は失効済み");
  });

test("browser storage can be deleted and restored using the same registered passkey",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b, admin] = await useLab(t, true, true, false, true);
    async function register(browser) {
      await browser.press("register", ["パスキーは作成済み", "承認待ち"]);
      if (await browser.js("document.querySelector('output').textContent.includes('パスキーは作成済み')")) {
        await browser.press("register", "承認待ち");
      }
      return browser.js("document.querySelector('output').textContent.match(/[0-9a-f]{6}/)[0]");
    }
    const codeA = await register(a), codeB = await register(b);
    await admin.press("refresh", "申請を更新");
    for (const code of [codeA, codeB]) {
      await admin.clickInList(code, "approve");
      await admin.wait("承認しました");
    }
    await a.press("reviewStatus", "承認済み");
    await a.press("openRecord", "復号成功: 架空ログ");
    const count = await a.count();
    await a.click("forgetBrowser");
    await a.wait("既存パスキーの復旧");
    assert.equal(await a.js(`Array.from(document.getElementById("restoreDevice").options)
      .some(o=>o.textContent===${JSON.stringify(codeA)})`), true);
    await a.js(`document.getElementById("restoreDevice").value = [...document.getElementById("restoreDevice").options]
      .find(o=>o.textContent===${JSON.stringify(codeA)}).value`);
    await a.press("restoreOptions", "既存のパスキーで復旧");
    await a.press("selfRestore", "復号成功: 架空ログ");
    assert.equal(await a.count(), count + 1);
    await a.reload("承認済み");
    await a.press("openRecord", "復号成功: 架空ログ");
    await admin.clickInList(codeA, "revoke");
    await admin.wait("失効しました");
    await a.reload("この端末は失効済み");
    assert.equal(await a.js("document.getElementById('openRecord').disabled"), true);
  });

test("approved B stays locked until A confirms sharing with a passkey",
  { skip: !chrome, timeout: 60000 }, async t => {
    const [a, b, admin] = await useLab(t, true, true, false, false, true);
    const codes = [];
    for (const browser of [a, b]) {
      await browser.press("register", ["パスキーは作成済み", "承認待ち"]);
      if (await browser.js("document.querySelector('output').textContent.includes('パスキーは作成済み')")) {
        await browser.press("register", "承認待ち");
      }
      codes.push(await browser.js("document.querySelector('output').textContent.match(/[a-f0-9]{6}/)[0]"));
    }
    await admin.press("refresh", "申請を更新");
    for (const code of codes) {
      await admin.clickInList(code, "approve");
      await admin.wait("承認しました");
    }
    await a.press("reviewStatus", "承認済み");
    await a.press("openRecord", "復号成功: 架空ログ");
    await b.press("reviewStatus", "端末登録は承認済み。データの共有待ち");
    assert.equal(await b.js("document.getElementById('openRecord').disabled"), true);
    const request = await b.js("document.getElementById('ownShare').value");
    await a.js(`document.getElementById("targetShare").value = ${JSON.stringify(request)}`);
    await a.press("prepareShare", "共有先の端末コード");
    const before = await a.count();
    await a.press("sendShare", "共有しました");
    assert.equal(await a.count(), before + 1);
    await b.press("reviewStatus", "Aから受け取った共有確認キーを入力");
    const sender = await a.js("document.getElementById('issuedSender').value");
    await b.js(`document.getElementById("acceptedSender").value = ${JSON.stringify(sender)}`);
    await b.press("reviewStatus", "承認済み");
    await b.press("openRecord", "復号成功: 架空ログ");
  });
