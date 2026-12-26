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
      if (Date.now() > end) throw new Error(`timeout: ${what} ${last}; page ${await this.req("GET", "/url")}:\n${await this.text()}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  see(text: string) { return this.until(`"${text}"`, async () => (await this.text()).includes(text)); }
  /** The `i`th element at `xpath` once it can take input: there, shown, enabled and the topmost at its
   *  centre (scrolled there); else an error that says which of these it is not. */
  private async ready(xpath: string, i = 0): Promise<string> {
    const found = await this.req("POST", "/elements", { using: "xpath", value: xpath }) as Record<string, string>[];
    if (!found[i]) throw new Error(`no element ${xpath}${i ? ` #${i}` : ""} on the page`);
    const why = await this.run<string>(`const e = arguments[0]; if (e.disabled) return "disabled";
      e.scrollIntoView({ block: "center" }); const r = e.getBoundingClientRect();
      if (!r.width || !r.height) return "not shown";
      const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      return top && (top === e || e.contains(top)) ? "" : \`covered by \${top?.outerHTML.slice(0, 60) ?? "nothing"}\`;`, found[i]);
    if (why) throw new Error(`${xpath}${i ? ` #${i}` : ""} is ${why}`);
    return found[i][EL];
  }
  click(xpath: string, ms?: number) { return this.until(`click ${xpath}`, async () => { await this.req("POST", `/element/${await this.ready(xpath)}/click`, {}); return true; }, ms); }
  /** Types `text` into the `i`th field at `xpath` until the field on the page holds it: a redraw that
   *  replaces the field under the typing is typed into again. */
  type(xpath: string, text: string, i = 0) {
    return this.until(`type ${xpath}${i ? ` #${i}` : ""}`, async () => {
      const value = (el: string) => this.req("GET", `/element/${el}/property/value`) as Promise<string>;
      let el = await this.ready(xpath, i);
      if (await value(el) === text) return true;
      await this.req("POST", `/element/${el}/clear`, {}); await this.req("POST", `/element/${el}/value`, { text });
      el = await this.ready(xpath, i);
      if (await value(el) !== text) throw new Error(`${xpath}${i ? ` #${i}` : ""} holds "${await value(el)}", not the text typed`);
      return true;
    });
  }
  /** Whether each field at its xpath holds its text now. */
  holds(fields: [string, string][]) {
    return this.run<boolean>("return arguments[0].every(([x, t]) => document.evaluate(x, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue?.value === t)", fields);
  }
  rect(css: string): Promise<Rect> {
    return this.until<Rect | null>(`the element ${css}`, () => this.run<Rect | null>("const e = document.querySelector(arguments[0]); if (!e) return null; e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }", css)) as Promise<Rect>;
  }
  /** Press at `from`, move to `to` in steps, release: the browser's own mouse or touch input. */
  async drag(from: Point, to: Point, steps = 10) {
    const at = (i: number) => ({ type: "pointerMove", origin: "viewport", duration: i ? 20 : 0, x: Math.round(from.x + ((to.x - from.x) * i) / steps), y: Math.round(from.y + ((to.y - from.y) * i) / steps) });
    const moves = Array.from({ length: steps }, (_, i) => at(i + 1));
    await this.req("POST", "/actions", { actions: [{ type: "pointer", id: "pointer", parameters: { pointerType: this.pointer }, actions: [at(0), { type: "pointerDown", button: 0 }, ...moves, { type: "pointerUp", button: 0 }] }] });
  }
}
