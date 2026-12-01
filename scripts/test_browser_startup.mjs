import test from "node:test";
import assert from "node:assert/strict";
import { waitForBrowser } from "./browser_startup.mjs";

test("startup tolerates a delayed DevTools response and reuses the blank page", async () => {
  let time = 0, calls = [];
  const send = async (method, params, session, timeout) => {
    calls.push({ method, timeout });
    if (calls.length === 1) { time += timeout; throw new Error("CDP timeout: Browser.getVersion"); }
    if (method === "Browser.getVersion") return { product: "Chrome/158" };
    if (method === "Target.getTargets") return { targetInfos: [
      { targetId: "worker", type: "service_worker", url: "about:blank" },
      { targetId: "page", type: "page", url: "about:blank" },
    ] };
    throw new Error("unexpected command");
  };
  assert.equal(await waitForBrowser(send, { now: () => time, sleep: async ms => { time += ms; } }), "page");
  assert.deepEqual(calls.map(c => c.method), ["Browser.getVersion", "Browser.getVersion", "Target.getTargets"]);
});

test("startup waits for an actual blank page, not another target", async () => {
  let time = 0, probes = 0;
  const send = async method => {
    if (method === "Browser.getVersion") return {};
    return { targetInfos: ++probes === 1 ? [{ type: "page", url: "https://example.invalid", targetId: "wrong" }] :
      [{ type: "page", url: "about:blank", targetId: "right" }] };
  };
  assert.equal(await waitForBrowser(send, { now: () => time, sleep: async ms => { time += ms; } }), "right");
});

test("startup has a fixed time budget", async () => {
  let time = 0;
  await assert.rejects(waitForBrowser(async (_m, _p, _s, timeout) => {
    time += timeout;
    throw new Error("CDP timeout");
  }, { budgetMs: 1200, now: () => time, sleep: async ms => { time += ms; } }), /startup deadline/);
  assert.equal(time, 1200);
});

test("closed pipe is not retried", async () => {
  let calls = 0;
  await assert.rejects(waitForBrowser(async () => { calls++; throw new Error("Browser pipe closed"); }), /pipe closed/);
  assert.equal(calls, 1);
});
