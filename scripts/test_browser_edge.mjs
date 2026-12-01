// Real browser contract. No npm dependencies, no certificate bypass.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { waitForBrowser } from "./browser_startup.mjs";

const [chrome, home, profile, mode, fixture] = process.argv.slice(2);
const origin = "https://localhost:18445";
const session = "/api/v1/identity/web/session";
const login = "/api/v1/identity/web/sessions";
const name = "__Host-rsuite_session";
const check = (condition, label) => {
  if (!condition) throw new Error(label);
  console.log("Browser contract passed: " + label);
};
const migration = ["rotation-login", "rotation-untrusted", "rotation-resume"].includes(mode);
assert.ok(chrome && home && profile && fixture && (migration || ["untrusted", "trusted"].includes(mode)));
const browser = spawn(chrome, [
  "--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
  "--disable-background-networking", "--no-first-run", "--no-default-browser-check",
  "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost",
  "--remote-debugging-pipe", "--user-data-dir=" + profile,
  "about:blank",
], { env: { ...process.env, HOME: home, XDG_DATA_HOME: home + "/.local/share" },
  stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
let next = 0, pending = new Map(), buffer = "";
const rejectAll = () => {
  for (const p of pending.values()) p.reject(new Error("Browser pipe closed"));
  pending.clear();
};
browser.on("error", rejectAll);
browser.on("exit", rejectAll);
browser.stdio[3].on("error", rejectAll);
browser.stdio[4].setEncoding("utf8");
browser.stdio[4].on("data", chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf("\0")) !== -1) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const p = pending.get(message.id);
    if (!p) continue;
    pending.delete(message.id);
    if (message.error) p.reject(new Error("CDP failed: " + p.method));
    else p.resolve(message.result);
  }
});
function send(method, params = {}, sessionId, timeoutMs = 12000) {
  return new Promise((resolve, reject) => {
    const id = ++next;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error("CDP timeout: " + method));
    }, timeoutMs);
    pending.set(id, { method,
      resolve: v => { clearTimeout(timer); resolve(v); },
      reject: e => { clearTimeout(timer); reject(e); } });
    browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
  });
}
let server;
try {
  const targetId = await waitForBrowser(send);
  console.log("Browser startup passed: DevTools responsive and initial page ready");
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const page = (method, params) => send(method, params, sessionId);
  await page("Page.enable");
  await page("Network.enable");
  async function evaluate(expression) {
    const result = await page("Runtime.evaluate", {
      expression, awaitPromise: true, returnByValue: true,
    });
    if (result.exceptionDetails) throw new Error("Page evaluation failed");
    return result.result.value;
  }
  async function navigate(url) {
    const result = await page("Page.navigate", { url });
    if (result.errorText) return result.errorText;
    for (let i = 0; i < 50; i++) {
      try {
        if (await evaluate("location.href === " + JSON.stringify(url) +
          " && document.readyState === 'complete'")) return "";
      } catch { /* execution context can change during navigation */ }
      await delay(100);
    }
    throw new Error("Navigation did not settle");
  }
  const error = await navigate(origin + "/readyz");
  if (mode === "untrusted" || mode === "rotation-untrusted") {
    check(error === "net::ERR_CERT_AUTHORITY_INVALID",
      migration ? "persisted profile with retired CA rejects replacement certificate" : "untrusted CA rejected");
  } else {
    check(!error, "trusted CA navigation");
    check(await evaluate("isSecureContext && location.origin === " + JSON.stringify(origin)),
      "secure browser context");
    const request = (path, options = {}) => evaluate(
      "(async()=>{const r=await fetch(" + JSON.stringify(path) + "," +
      JSON.stringify(options) + ");return {status:r.status,body:await r.text()};})()");
    const headers = { "X-RSuite-CSRF": "1" };
    if (mode !== "rotation-resume") {
      const issued = await request(login, { method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({ handle: "web-alice", password: "fixture rotated web passphrase" }) });
    check(issued.status === 201, "browser login");
    const body = JSON.parse(issued.body);
    check(Object.keys(body).length === 1 && body.expires_in === 3600, "no bearer in login body");
    }
    const cookies = () => page("Network.getCookies", { urls: [origin + session] });
    const cookie = (await cookies()).cookies.find(c => c.name === name);
    check(cookie && cookie.secure && cookie.httpOnly && cookie.sameSite === "Strict" &&
      cookie.path === "/" && cookie.domain === "localhost" && cookie.value.length === 43,
      "browser accepted Secure HttpOnly SameSite Strict host cookie");
    check(await evaluate("!document.cookie.includes(" + JSON.stringify(name + "=") + ")"),
      "HttpOnly invisible to JavaScript");
    check((await request(session, { headers })).status === 200,
      mode === "rotation-resume" ? "persisted browser session authenticated under new CA without login" : "authenticated browser GET");
    check((await request(session)).status === 403, "missing CSRF header rejected");
    if (mode === "trusted") {
    // A distinct HTTPS origin on the already trusted localhost hostname,
    // but a different port, is cross-origin and same-site. This exercises
    // CORS even when SameSite alone would not block the session cookie.
    // This disposable server does not read or log incoming cookie headers.
    server = createServer({
      cert: readFileSync(fixture + "/edge.pem"),
      key: readFileSync(fixture + "/edge.key"),
    }, (_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" });
      res.end("<!doctype html><title>Isolated foreign origin</title>");
    });
    server.listen(18446, "127.0.0.1");
    await once(server, "listening");
    const foreign = "https://localhost:18446/";
    const foreignError = await navigate(foreign);
    check(!foreignError, "distinct browser origin loaded" +
      (foreignError && /^net::ERR_[A-Z0-9_]+$/.test(foreignError) ? " (" + foreignError + ")" : ""));
    check(await evaluate("isSecureContext && location.origin === " + JSON.stringify(new URL(foreign).origin) +
      " && document.title === 'Isolated foreign origin'"), "distinct secure origin verified");
    check(await evaluate("(async()=>{try{await fetch(" + JSON.stringify(origin + session) +
      ",{method:'DELETE',credentials:'include',headers:{'X-RSuite-CSRF':'1'}});return false;" +
      "}catch(e){return e instanceof TypeError;}})()"), "cross-origin credentialed fetch denied");
    check(!await navigate(origin + "/readyz"), "return to trusted origin");
    check((await request(session, { headers })).status === 200, "foreign origin did not revoke session");
    }
    if (mode !== "rotation-login") {
    check((await request(session, { method: "DELETE", headers })).status === 204, "browser logout");
    check(!(await cookies()).cookies.some(c => c.name === name), "browser removed cookie");
    check((await request(session, { headers })).status === 401, "logged-out browser rejected");
    // Reinstall the original cookie in this isolated browser to prove
    // server-side revocation, not merely removal from the browser cookie jar.
    const replay = await page("Network.setCookie", { name, value: cookie.value,
      url: origin + "/", path: "/", secure: true, httpOnly: true, sameSite: "Strict" });
    check(replay.success, "replay fixture cookie installed");
    check((await request(session, { headers })).status === 401, "original cookie replay rejected");
    await page("Network.clearBrowserCookies");
    }
  }
  if (migration) {
    // Graceful close is required before reusing the actual persistent profile
    // or editing its isolated NSS store. Never export or reinject a cookie
    // to restore the session. The only injection is the post-logout replay test.
    const exited = once(browser, "exit");
    const closeRequest = send("Browser.close", {}, undefined, 8000).catch(() => {});
    const status = await Promise.race([exited, delay(8000, null, { ref: false })]);
    await closeRequest;
    check(status && status[0] === 0 && status[1] === null, "migration browser closed cleanly");
  }
} catch (error) {
  // Avoid assertion dumps, DevTools messages, response bodies and credentials.
  console.error("Browser contract failed: " + (error instanceof Error ? error.message : "unknown"));
  process.exitCode = 1;
} finally {
  if (server) { server.close(); server.closeAllConnections(); }
  if (browser.exitCode === null && browser.signalCode === null) {
    const exited = once(browser, "exit").catch(() => {});
    browser.kill("SIGTERM");
    await Promise.race([exited, delay(3000)]);
    if (browser.exitCode === null && browser.signalCode === null) browser.kill("SIGKILL");
  }
  browser.stdio[3].destroy();
  browser.stdio[4].destroy();
}
