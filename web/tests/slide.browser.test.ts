// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Slide to send under real pointer input: Chrome, driven through chromedriver, on the dev server's
// mock core. Only a full drag confirms. In CI a missing chromedriver is a failure, not a skip.
import { mkdtempSync, rmSync } from "node:fs";
import { createServer as createHttp } from "node:http";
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
  await b.click("//button[text()='Create wallet']"); await b.see("Your balance");
}
/** The Send form for YEC, its From choices loaded (their arrival redraws the form, and would lose input).
 *  Tried again as a whole: Home redraws just after the wallet opens, and a click then is lost. */
async function sendForm(b: Browser) {
  await b.until("the From choices", async () => { await b.click("//nav/a[text()='Send']", 500); return b.run("return document.querySelector('select')?.options.length > 1"); });
}
const TO = "//input[@type='text']", AMOUNT = "//input[@inputmode='decimal']";
/** Fills the form and asks for its preview until `shown` is on the page. An answer (the From choices, the
 *  check of the address) may redraw the form under the typing: the fields are then filled again, and
 *  Preview is pressed only while both hold their text. */
async function preview(b: Browser, to: string, amount: string, shown: string) {
  await b.until(`the preview ("${shown}")`, async () => {
    if ((await b.text()).includes(shown)) return true;
    if (await b.run<boolean>("return !!document.querySelector('input[type=text]')?.disabled")) return false; // answer pending
    await b.type(TO, to); await b.type(AMOUNT, amount);
    if (!await b.holds([[TO, to], [AMOUNT, amount]])) return false;
    await b.click("//button[text()='Preview']", 500); return false;
  });
}
async function review(b: Browser) {
  // YED is not armed on the mock network (yew #122): the review card is a YEC send's
  await sendForm(b); await b.see("Amount, YEC");
  await preview(b, "smMockTransparentAddress000000000000", "2", "your public balance");
}
/** Drags the thumb from its rest to `share` of the track. */
async function slide(b: Browser, share: number) {
  // the YEC review card is taller than the YED one: the track is brought into view before the drag
  await b.run("document.querySelector('input.slide').scrollIntoView({ block: 'center' })");
  const r = await b.rect("input.slide"), y = (r.top + r.bottom) / 2, thumb = 22;
  await b.drag({ x: r.left + thumb, y }, { x: r.left + thumb + (r.right - r.left - 2 * thumb) * share, y });
}
/** The largest value the slider took, and the trust of the events that moved it. */
const watch = (b: Browser) => b.run(`const s = document.querySelector('input.slide'); window.unwatch?.abort(); window.unwatch = new AbortController();
  const signal = unwatch.signal; window.seen = { max: 0, trusted: true, types: [] };
  s.addEventListener('input', (e) => { seen.max = Math.max(seen.max, Number(s.value)); seen.trusted &&= e.isTrusted; }, { signal });
  s.addEventListener('pointerdown', (e) => seen.types.push(e.pointerType), { signal });`);
const seen = (b: Browser) => b.run<{ max: number; trusted: boolean; types: string[] }>("return window.seen");
/** Counts from here the confirms the page asks of its mock core and the payments it sends (the dev
 *  server gives the page and this import one module, so its prototype is the core's). */
async function countSent(b: Browser) {
  await b.run(`window.sent = { calls: 0, txids: [] }; if (!window.hooked) import('/src/mock.ts').then(({ MockCore }) => { const confirm = MockCore.prototype.confirm;
    MockCore.prototype.confirm = function (...a) { sent.calls++; return confirm.apply(this, a).then((r) => { sent.txids.push(r.txid); return r; }); }; window.hooked = true; });`);
  await b.until("the send counter", () => b.run<boolean>("return window.hooked === true"));
}
const sent = (b: Browser) => b.run<{ calls: number; txids: string[] }>("return window.sent");
const none = { calls: 0, txids: [] };
const settle = () => new Promise((r) => setTimeout(r, 500)); // ten times the mock core's answer

describe.skipIf(!env.CI && !haveDriver())("slide to send, real pointer input", () => {
  beforeAll(async () => {
    cacheDir = mkdtempSync(join(tmpdir(), "yew-web-vite-"));
    server = await createServer({
      root: new URL("..", import.meta.url).pathname, cacheDir, logLevel: "error", server: { port: 0, host: "127.0.0.1", hmr: false },
      optimizeDeps: { include: ["qrcode-generator"] },
      // the dev server serves the stylesheet as <style>, which the page's policy refuses
      plugins: [{ name: "probe-worker", configureServer: (s) => { s.middlewares.use("/probe-worker.js", (q, r) => {
        r.setHeader("Content-Type", "text/javascript"); r.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
        if (q.originalUrl?.includes("policy")) r.setHeader("Content-Security-Policy", "connect-src 'self'");
        r.end("onmessage = (e) => fetch(e.data).then(() => postMessage('asked'), () => postMessage('refused'));");
      }); } }, { name: "dev-style", transformIndexHtml: (html) => html.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'") }],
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
          expect(text).not.toContain("Copy txid"); expect(text).toContain("your public balance");
          expect(await b.run("const s = document.querySelector('input.slide'); return [s.value, s.disabled]")).toEqual(["0", false]);
        }
      }, 60000);
      it("a drag past 90 % released short of the end does not confirm", async () => {
        await review(b); await countSent(b);
        for (const share of [0.95, 0.98]) {
          await watch(b); await slide(b, share);
          const s = await seen(b); expect(s.types).toEqual([pointer]); expect(s.max).toBeGreaterThan(90); expect(s.max).toBeLessThan(100);
          await settle();
          expect(await b.text()).not.toContain("Copy txid"); expect(await sent(b)).toEqual(none);
          expect(await b.run("const s = document.querySelector('input.slide'); return [s.value, s.disabled]")).toEqual(["0", false]);
        }
      }, 60000);
      it("one full drag sends exactly once", async () => {
        await review(b); await countSent(b); await watch(b); await slide(b, 1);
        await b.see("Copy txid"); await settle();
        const n = await sent(b); expect((await seen(b)).max).toBe(100); expect(n.calls).toBe(1); expect(n.txids).toHaveLength(1);
        await b.click("//button[text()='Done']");
      }, 60000);
      it("a held slider does not confirm under a full drag", async () => {
        await sendForm(b);
        await preview(b, "ys1qprivaterecipient00000000000000000000", "0.1", "Download the private sending files (52 MB)");
        expect(await b.run("return document.querySelector('input.slide').disabled")).toBe(true);
        expect(await b.run("return getComputedStyle(document.querySelector('input.slide')).borderTopStyle")).toBe("dashed"); // looks held
        await countSent(b); await watch(b); await slide(b, 1); await settle();
        expect((await seen(b)).max).toBe(0); expect(await sent(b)).toEqual(none);
        const text = await b.text(); expect(text).not.toContain("Copy txid"); expect(text).toContain("Download the private sending files (52 MB)");
        expect(await b.run("const s = document.querySelector('input.slide'); return [s.value, s.disabled]")).toEqual(["0", true]);
        await b.click("//button[text()='Change']");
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
      await preview(b, "rqf1Recipient0000000000000000000000000000000000000000000000000000", "0.1", "back to the same");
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

  // a page wider than the phone gives a layout viewport wider than the visual one, and taps then miss
  it("on the narrowest phone Home and its nav fit: the page never scrolls sideways", async () => {
    const b = await Browser.start({ width: 320, height: 640 });
    try {
      await onboard(b);
      expect(await b.run("return { page: document.documentElement.scrollWidth, screen: innerWidth, out: [...document.querySelectorAll('nav a')].filter((a) => a.getBoundingClientRect().right > innerWidth).map((a) => a.textContent) }"))
        .toEqual({ page: 320, screen: 320, out: [] });
    } finally { await b.stop(); }
  }, 60000);

  it("a wallet forgotten while its record is written stays forgotten", async () => {
    const b = await Browser.start();
    try {
      await b.open(url);
      // a module of its own, so that its database is not the page's
      expect(await b.run(`const k = await import('/src/keystore.ts?race'); k.useDatabase('yew-race');
        const meta = { birthday: 0, serverUrl: 'x', network: 'regtest', createdAt: 0 }, patch = { paramsMirror: 'https://m.example/' }, left = [];
        const save = () => k.saveSeed('words', { method: 'passphrase', passphrase: 'long enough' }, meta);
        await save(); await k.updateMeta(patch); left.push((await k.walletMeta()).paramsMirror);
        await k.forget(); await k.updateMeta(patch); left.push(await k.hasWallet());
        for (let i = 0; i < 5; i++) { await save(); await Promise.all([k.updateMeta(patch), k.forget()]); left.push(await k.hasWallet()); }
        return left;`)).toEqual(["https://m.example/", ...Array(6).fill(false)]);
    } finally { await b.stop(); }
  }, 60000);

  it("the page's <meta> policy governs the page, not its worker; the header of the worker's script does", async () => {
    const other = createHttp((_, r) => { r.writeHead(200, { "Access-Control-Allow-Origin": "*" }); r.end("x"); });
    await new Promise<void>((ok) => other.listen(0, "127.0.0.1", ok));
    const b = await Browser.start(), to = `http://127.0.0.1:${other.address().port}/f`;
    try {
      await b.open(url);
      expect(await b.run(`const to = arguments[0], ask = (script) => new Promise((ok) => { const w = new Worker(script); w.onmessage = (e) => { w.terminate(); ok(e.data); }; w.postMessage(to); });
        return [await fetch(to).then(() => 'asked', () => 'refused'), await ask('/probe-worker.js'), await ask('/probe-worker.js?policy')];`, to)).toEqual(["refused", "asked", "refused"]);
    } finally { await b.stop(); other.close(); }
  }, 60000);

  it("a mirror set in Settings is kept over a reload, a wrong one is refused, and long texts fit a phone", async () => {
    const b = await Browser.start(PHONE), source = "//input[@type='url']", mirror = `https://mirror.example/${"p".repeat(200)}`;
    const settings = async () => { await b.click("//header//a[text()='Settings']"); await b.until("the Source field", () => b.run<boolean>("return !!document.querySelector('input[type=url]')")); };
    const overflows = () => b.run<boolean>("return document.documentElement.scrollWidth > innerWidth");
    try {
      await onboard(b); await settings();
      await b.type(source, "mirror.example/p"); await b.click("//h3[text()='Import private key']"); await b.see("must be a web address that starts with https://");
      await b.type(source, mirror); await b.click("//h3[text()='Import private key']");
      await b.see(`fetched once from ${mirror}/ and kept`); await b.until("the refusal gone", async () => !(await b.text()).includes("must be a web address")); expect(await overflows()).toBe(false);
      await b.run("location.hash = ''"); await b.open(url); await b.type("//input[@type='password']", PASS); await b.click("//button[text()='Unlock']"); await b.see("Your balance");
      await settings(); await b.see(`fetched once from ${mirror}/ and kept`);
      expect(await b.run("return document.querySelector('input[type=url]').value")).toBe(`${mirror}/`);
      await b.run("const { errorCard } = await import('/src/widgets.ts'); document.getElementById('app').append(errorCard('f'.repeat(128)));");
      await b.see("f".repeat(128)); expect(await overflows()).toBe(false);
    } finally { await b.stop(); }
  }, 60000);
});
