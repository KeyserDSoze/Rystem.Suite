// Read-only startup probes. No retry of authentication or security assertions.
import { setTimeout as delay } from "node:timers/promises";
import { performance } from "node:perf_hooks";

export async function waitForBrowser(send, {
  budgetMs = 45000,
  now = () => performance.now(),
  sleep = delay,
} = {}) {
  const deadline = now() + budgetMs;
  const remaining = () => Math.max(0, Math.floor(deadline - now()));
  while (remaining() > 0) {
    try {
      await send("Browser.getVersion", {}, undefined, Math.min(5000, remaining()));
      if (!remaining()) break;
      const { targetInfos } = await send("Target.getTargets", {}, undefined, Math.min(5000, remaining()));
      const page = targetInfos.find(t => t.type === "page" && t.url === "about:blank");
      if (page && remaining()) return page.targetId;
    } catch (error) {
      // Only a command deadline is transient here. A closed pipe or protocol
      // failure is a real fixture error, not a reason to retry.
      if (!(error instanceof Error) || !error.message.startsWith("CDP timeout")) throw error;
    }
    const pause = Math.min(250, remaining());
    if (pause > 0) await sleep(pause);
  }
  throw new Error("Browser startup deadline exceeded");
}
