// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// A minimal WebDriver client (as scripts/smoke.py, over HTTP to chromedriver) for tests that need
// a real browser: input goes through the W3C actions, so the browser makes the events itself.
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { join } from "node:path";
import { env, getuid } from "node:process";

const EL = "element-6066-11e4-a52e-4f735466cecf";
/** $CHROMEWEBDRIVER is the directory GitHub's runner images name; else chromedriver on the PATH. */
const driver = env.CHROMEWEBDRIVER ? join(env.CHROMEWEBDRIVER, "chromedriver") : "chromedriver";
export const haveDriver = () => spawnSync(driver, ["--version"]).status === 0;

const freePort = () => new Promise<number>((resolve) => {
  const s = createServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

export interface Point { x: number; y: number }
export interface Rect { left: number; right: number; top: number; bottom: number }

export class Browser {
  private constructor(private proc: ChildProcess, private base: string, private pointer: "mouse" | "touch") {}

  /** `touch`: a phone of this size with touch emulation; without it, a desktop window with a mouse. */
  static async start(touch?: { width: number; height: number }): Promise<Browser> {
    const port = await freePort(), base = `http://127.0.0.1:${port}`;
    const proc = spawn(driver, [`--port=${port}`], { stdio: "ignore" });
    let failed: Error | undefined; proc.on("error", (e) => (failed = e));
    try {
      for (const end = Date.now() + 15000; !(await fetch(`${base}/status`).then((r) => r.ok, () => false));) {
        if (failed || Date.now() > end) throw failed ?? new Error("chromedriver did not start");
        await new Promise((r) => setTimeout(r, 50));
      }
      const args = ["--headless=new", "--window-size=1200,1000"];
      if (getuid?.() === 0) args.push("--no-sandbox"); // Chrome refuses its sandbox as root
      const mobileEmulation = touch && { deviceMetrics: { ...touch, pixelRatio: 2, touch: true, mobile: true } };
      const b = new Browser(proc, `${base}/session`, touch ? "touch" : "mouse");
      const s = await b.req("POST", "", { capabilities: { alwaysMatch: { "goog:chromeOptions": { args, ...(mobileEmulation && { mobileEmulation }) } } } }) as { sessionId: string };
      b.base += `/${s.sessionId}`;
      return b;
    } catch (e) { proc.kill(); throw e; }
  }
  async stop() { await this.req("DELETE", "").catch(() => {}); this.proc.kill(); }

  private async req(method: string, path: string, body?: unknown): Promise<unknown> {
    const r = await fetch(this.base + path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    const { value } = await r.json() as { value: unknown };
    if (!r.ok) throw new Error(`${method} ${path}: ${(value as { message?: string })?.message}`);
    return value;
  }
  open(url: string) { return this.req("POST", "/url", { url }); }
  run<T>(script: string, ...args: unknown[]) { return this.req("POST", "/execute/sync", { script, args }) as Promise<T>; }
  text() { return this.run<string>("return document.body.innerText"); }

  /** Polls `f` until it answers without throwing and truthy (a redraw makes an element stale). */
  async until<T>(what: string, f: () => Promise<T>, ms = 15000): Promise<T> {
    const end = Date.now() + ms; let last = "";
    for (;;) {
      try { const v = await f(); if (v) return v; } catch (e) { last = String(e); }
      if (Date.now() > end) throw new Error(`timeout: ${what} ${last}; page:\n${await this.text()}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  see(text: string) { return this.until(`"${text}"`, async () => (await this.text()).includes(text)); }
  private async elements(xpath: string) { return (await this.req("POST", "/elements", { using: "xpath", value: xpath }) as Record<string, string>[]).map((e) => e[EL]); }
  click(xpath: string, ms?: number) { return this.until(`click ${xpath}`, async () => { await this.req("POST", `/element/${(await this.elements(xpath))[0]}/click`, {}); return true; }, ms); }
  type(xpath: string, text: string, i = 0) {
    return this.until(`type ${xpath}`, async () => {
      const el = (await this.elements(xpath))[i];
      await this.req("POST", `/element/${el}/clear`, {}); await this.req("POST", `/element/${el}/value`, { text }); return true;
    });
  }
  rect(css: string) {
    return this.run<Rect>("const e = document.querySelector(arguments[0]); e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }", css);
  }
  /** Press at `from`, move to `to` in steps, release: the browser's own mouse or touch input. */
  async drag(from: Point, to: Point, steps = 10) {
    const at = (i: number) => ({ type: "pointerMove", origin: "viewport", duration: i ? 20 : 0, x: Math.round(from.x + ((to.x - from.x) * i) / steps), y: Math.round(from.y + ((to.y - from.y) * i) / steps) });
    const moves = Array.from({ length: steps }, (_, i) => at(i + 1));
    await this.req("POST", "/actions", { actions: [{ type: "pointer", id: "pointer", parameters: { pointerType: this.pointer }, actions: [at(0), { type: "pointerDown", button: 0 }, ...moves, { type: "pointerUp", button: 0 }] }] });
  }
}
