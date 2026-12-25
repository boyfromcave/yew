// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Slide to send under real pointer input: Chrome, driven through chromedriver, on the dev server's
// mock core. Only a full drag confirms. In CI a missing chromedriver is a failure, not a skip.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "node:process";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, type ViteDevServer } from "vite";
import { Browser, haveDriver } from "./webdriver";

const PASS = "correct horse battery";
const PHONE = { width: 360, height: 740 };
const next = "//button[text()='Continue']";
let server: ViteDevServer, url = "", cacheDir = "";

async function onboard(b: Browser) {
  await b.open(url);
  await b.click("//button[text()='Create a new wallet']"); await b.see("Your recovery phrase");
  const words = await b.run<string[]>("return [...document.querySelectorAll('ol.seed li')].map((e) => e.textContent)");
  await b.click("//button[text()='I have written it down']"); await b.see("Confirm your copy");
  const asked = await b.run<string[]>("return [...document.querySelectorAll('input[type=text]')].map((e) => e.placeholder)");
  for (const [i, label] of asked.entries()) await b.type("//input[@type='text']", words[Number(label.split(" ").at(-1)) - 1], i);
  await b.click(next); await b.click("//button[text()='Check server']"); await b.see("Server ok");
  await b.click(next); await b.click("//input[@type='checkbox']"); await b.click(next);
  await b.see("Passphrase"); for (const i of [0, 1]) await b.type("//input[@type='password']", PASS, i);
  await b.click("//button[text()='Create wallet']"); await b.see("$125.00");
}
const asset = (name: string) => `//div[@class='seg']/button[text()='${name}']`;
/** The Send form for YEC, its From choices loaded (their arrival redraws the form, and would lose input).
 *  Tried again as a whole: Home redraws just after the wallet opens, and a click then is lost. */
async function sendForm(b: Browser) {
  await b.until("the From choices", async () => { await b.click("//nav/a[text()='Send']", 500); await b.click(asset("YEC"), 500); return b.run("return document.querySelector('select')?.options.length > 1"); });
}
async function review(b: Browser) {
  await sendForm(b); await b.click(asset("YED")); await b.see("Amount, $");
  await b.type("//input[@type='text']", "yrfRecipient000000000000000000000000"); await b.type("//input[@inputmode='decimal']", "25.00");
  await b.click("//button[text()='Preview']"); await b.see("Node verdict");
}
/** Drags the thumb from its rest to `share` of the track. */
async function slide(b: Browser, share: number) {
  const r = await b.rect("input.slide"), y = (r.top + r.bottom) / 2, thumb = 22;
  await b.drag({ x: r.left + thumb, y }, { x: r.left + thumb + (r.right - r.left - 2 * thumb) * share, y });
}
/** The largest value the slider took, and the trust of the events that moved it. */
const watch = (b: Browser) => b.run(`const s = document.querySelector('input.slide'); window.unwatch?.abort(); window.unwatch = new AbortController();
  const signal = unwatch.signal; window.seen = { max: 0, trusted: true, types: [] };
  s.addEventListener('input', (e) => { seen.max = Math.max(seen.max, Number(s.value)); seen.trusted &&= e.isTrusted; }, { signal });
  s.addEventListener('pointerdown', (e) => seen.types.push(e.pointerType), { signal });`);
const seen = (b: Browser) => b.run<{ max: number; trusted: boolean; types: string[] }>("return window.seen");

describe.skipIf(!env.CI && !haveDriver())("slide to send, real pointer input", () => {
  beforeAll(async () => {
    cacheDir = mkdtempSync(join(tmpdir(), "yew-web-vite-"));
    server = await createServer({
      root: new URL("..", import.meta.url).pathname, cacheDir, logLevel: "error", server: { port: 0, host: "127.0.0.1", hmr: false },
      optimizeDeps: { include: ["qrcode-generator"] },
      // the dev server serves the stylesheet as <style>, which the page's policy refuses
      plugins: [{ name: "dev-style", transformIndexHtml: (html) => html.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'") }],
    });
    await server.listen(); url = `${server.resolvedUrls!.local[0]}?mock=1`;
  }, 60000);
  afterAll(async () => { await server?.close(); if (cacheDir) rmSync(cacheDir, { recursive: true, force: true }); });

  for (const [name, pointer, screen] of [["desktop, mouse", "mouse", undefined], ["phone, touch", "touch", PHONE]] as const) {
    describe(name, () => {
      let b: Browser;
      beforeAll(async () => { b = await Browser.start(screen); await onboard(b); }, 60000);
      afterAll(async () => { await b?.stop(); });

      it("a partial drag does not confirm: the slider goes back and the preview stays", async () => {
        await review(b);
        for (const share of [0.5, 0.9]) {
          await watch(b); await slide(b, share);
          const s = await seen(b);
          expect(s.types).toEqual([pointer]); expect(s.trusted).toBe(true);
          expect(s.max).toBeGreaterThan(share * 100 - 5); expect(s.max).toBeLessThan(100);
          await new Promise((r) => setTimeout(r, 500)); // ten times the mock core's answer
          const text = await b.text();
          expect(text).not.toContain("Copy txid"); expect(text).toContain("Node verdict");
          expect(await b.run("const s = document.querySelector('input.slide'); return [s.value, s.disabled]")).toEqual(["0", false]);
        }
      }, 60000);
      it("a full drag confirms", async () => {
        await review(b); await watch(b); await slide(b, 1);
        await b.see("Copy txid");
        const s = await seen(b); expect(s.types).toEqual([pointer]); expect(s.trusted).toBe(true); expect(s.max).toBe(100);
        await b.click("//button[text()='Done']");
      }, 60000);
    });
  }

  it("on a phone the review card breaks no word, and the address only between its groups", async () => {
    const b = await Browser.start(PHONE);
    try {
      await onboard(b);
      await sendForm(b);
      await b.run("const s = document.querySelector('select'); s.selectedIndex = 1; s.dispatchEvent(new Event('change'))");
      await b.type("//input[@type='text']", "rqf1Recipient0000000000000000000000000000000000000000000000000000"); await b.type("//input[@inputmode='decimal']", "0.1");
      await b.click("//button[text()='Preview']"); await b.see("back to the same");
      // every run of characters without an allowed break must lie on one line
      const r = await b.run<{ broken: string[]; lines: number; overflow: boolean }>(`
        const broken = [], rows = [...document.querySelectorAll('.row .v')];
        const lines = (n, a, z) => { const r = document.createRange(); r.setStart(n, a); r.setEnd(n, z); return new Set([...r.getClientRects()].map((c) => Math.round(c.top))).size; };
        for (const v of rows) for (const n of v.childNodes) if (n.nodeType === 3)
          for (const m of n.data.matchAll(/[A-Za-z0-9]+/g)) if (lines(n, m.index, m.index + m[0].length) > 1) broken.push(m[0]);
        const to = document.createRange(); to.selectNodeContents(rows[0]);
        return { broken, lines: new Set([...to.getClientRects()].map((c) => Math.round(c.top))).size, overflow: document.documentElement.scrollWidth > innerWidth };`);
      expect(r.broken).toEqual([]); expect(r.lines).toBeGreaterThan(1); expect(r.overflow).toBe(false);
    } finally { await b.stop(); }
  }, 60000);
});
