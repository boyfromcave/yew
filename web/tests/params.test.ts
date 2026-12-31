// @vitest-environment jsdom
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The private sending files' download on every screen that has it: the mirror set in Settings reaches
// the core and is kept, how a download ends is told in the same words, a held slider says why, the
// keyboard's focus stays, and the build's own rules (no console, the commit). The core's half (what is
// asked, what an answer means, what is kept) is tested in core/src/sapling_params.rs.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { cwd } from "node:process";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MOCK_SEED, MockCore } from "../src/mock";
import { type Core, CoreClient, type ParamsProgress, serialized } from "../src/core";
import { MIRROR_FORM, MIRROR_MAX, MIRROR_NEEDS, downloadSource, mirrorBase, withoutLabel } from "../src/plain";
import type { WalletMeta } from "../src/keystore";
import { HomeVm } from "../src/vm/home";
import { SendVm } from "../src/vm/send";
import { SettingsVm } from "../src/vm/settings";
import { YellowbackVm } from "../src/vm/yellowback";
import { renderHome } from "../src/screens/home";
import { renderMove, renderSend } from "../src/screens/send";
import { renderSettings } from "../src/screens/settings";
import { renderClaimable } from "../src/screens/yellowback";
import { h } from "../src/dom";
import { errorCard, progressBar, unusualFeeCard } from "../src/widgets";
import * as wasm from "./worker-core";
import mainSource from "../src/main.ts?raw";
import bindingSource from "../core-wasm/src/lib.rs?raw";
import index from "../index.html?raw";
import readme from "../README.md?raw";

/** This site, as the cards name it. */
const HERE = `this site (${location.origin})`;
const read = (path: string) => readFileSync(join(cwd(), path), "utf8");
const MIRROR = "https://mirror.example/p/";
const PQ = "rqfMockMiner000000000000000000000000000000000000000000";
const PRIVATE_TO = "ys1qprivaterecipient00000000000000000000";
const DOWNLOAD = "Download the private sending files (52 MB)";
const MISSING = "This wallet's server does not provide the private sending files (HTTP 404). Ask the wallet's operator, or enter a mirror under Source, in Settings.";
const CANCELLED = "params: The download was cancelled.";
const noKeystore = { forget: async () => {} };
const tick = () => new Promise((r) => setTimeout(r, 0));
const button = (root: HTMLElement, text: string) => [...root.querySelectorAll("button")].find((b) => b.textContent === text);
const slider = (root: HTMLElement) => root.querySelector<HTMLInputElement>("input.slide")!;
const text = (root: HTMLElement, css: string) => root.querySelector(css)?.textContent;
let root: HTMLElement;
beforeEach(() => { document.body.replaceChildren(); root = document.createElement("div"); document.body.append(root); });
afterEach(() => { vi.unstubAllGlobals(); });

async function openWallet() { const c = new MockCore(); await c.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return c; }
async function privateReview(core: Core, sources?: () => string[], hosted = false) {
  const vm = new SendVm(core, "yec", hosted, sources); renderSend(root, vm); await tick();
  await vm.setTo(PRIVATE_TO); vm.state.amount = "0.1"; await vm.preview(); expect(vm.paramsMissing).toBe(true);
  return vm;
}
/** Home with a post-quantum reward that waits for the files. */
async function rewardWaits(core: MockCore, sources?: () => string[], hosted = false) {
  core.rewardRows = [{ address: PQ, postQuantum: true, outpoint: "cc:0", valueZat: "1250000000", height: 400, maturesIn: 0 }];
  const vm = new HomeVm(core, sources, hosted); await vm.load(); await vm.previewReward(PQ); expect(vm.state.rewardParamsFor).toBe(PQ);
  return vm;
}
/** A core whose download waits: `progress` and `end` are the test's. */
function held(core: MockCore) {
  const h = { progress: (_: ParamsProgress) => {}, end: (_?: Error) => {} }, real = core.fetch_params.bind(core);
  core.fetch_params = async (fn) => { h.progress = fn; await new Promise<void>((ok, no) => (h.end = (e) => e ? no(e) : ok())); await real(() => {}); };
  return h;
}

describe("the mirror set in Settings", () => {
  it("goes through the worker's client and the worker to the core, from every screen", async () => {
    // the worker, its messages handed over in this thread
    const scope = { postMessage: (data: unknown) => worker.onmessage!({ data } as MessageEvent), onmessage: null as null | ((e: MessageEvent) => void) };
    vi.stubGlobal("self", scope);
    const worker = { onmessage: null as null | ((e: MessageEvent) => void), postMessage: (data: unknown) => scope.onmessage!({ data } as MessageEvent) };
    await import("../src/worker");
    const client = new CoreClient(worker as unknown as Worker), core = await openWallet(), seen: ParamsProgress[] = [];
    core.fetch_params = (fn, sources) => client.fetch_params((p) => { seen.push(p); fn(p); }, sources);
    const settings = new SettingsVm(core, noKeystore, ` ${MIRROR.slice(0, -1)} `), sources = () => settings.paramsSources();
    const home = await rewardWaits(core, sources);
    for (const download of [() => settings.fetchParams(), () => home.fetchParamsForReward(), () => new SendVm(core, "yec", false, sources).downloadParams()]) {
      wasm.asked.length = 0; expect(await download()).toBe("ready"); expect(wasm.asked).toEqual([[MIRROR]]);
    }
    expect(seen).toHaveLength(3);
    settings.state.paramsSource = ""; wasm.asked.length = 0;
    await settings.fetchParams(); expect(wasm.asked).toEqual([[]]);
    await client.cancel_params(); expect(wasm.calls).toEqual(["cancel_params"]);
  });
  it("main.ts hands Settings' source to Home, Send and Move, and the wallet's kept mirror to Settings", () => {
    const made = [...mainSource.matchAll(/new (?:HomeVm|SendVm)\(([^)]*)\)/g)].map((m) => m[1]);
    expect(made).toEqual(["core, sources", 'core, "yec", undefined, sources, features, balances', 'core, "yec", undefined, sources, features, balances']);
    expect(mainSource).toContain("const sources = () => settings.paramsSources();");
    expect(mainSource).toContain("settings.restoreMirror(meta?.paramsMirror);");
  });
  it("only an https address, http on this computer, or a path of this site; never a password", () => {
    for (const [typed, base] of [["", ""], ["  ", ""], [" https://mirror.example/p ", MIRROR], [MIRROR, MIRROR], ["https://m.example:8443", "https://m.example:8443/"],
      ["http://localhost:8766/params/", "http://localhost:8766/params/"], ["http://127.0.0.1:8766/params", "http://127.0.0.1:8766/params/"], ["/files", "/files/"],
      ["HTTPS://Mirror.Example/p", MIRROR], ["https://mirror.example:443/p/", MIRROR], ["https://xn--80ak6aa92e.example/", "https://xn--80ak6aa92e.example/"], ["https://[::1]:8/", "https://[::1]:8/"], ["https://m.example/a%20b", "https://m.example/a%20b/"]]) {
      expect(mirrorBase(typed)).toBe(base); expect(mirrorBase(mirrorBase(typed)), typed).toBe(base);
    }
    for (const bad of ["mirror.example/p", "p/", "http://mirror.example/p", "http://localhost.example/", "http://evil.localhost/", "http://127.0.0.1.evil.example/", "//mirror.example/p", "/\\mirror.example/p", "ftp://m.example/", "javascript:alert(1)", "data:,x", "https://",
      "https://alice:s3cretpw@m.example/p/", "https://alice@m.example/", "http://alice:s3cretpw@localhost/", "https://m.example/p?key=s3cretpw", "https://m.example/#x",
      "https://:s3cretpw@m.example/", "https://@m.example/", "https://m.example/?", "https://m.example/#"]) {
      let said = ""; try { mirrorBase(bad); } catch (e) { said = (e as Error).message; }
      expect(said, bad).toBe(MIRROR_FORM);
    }
  });
  it("one the browser would resolve to anything but what is written is refused: another host, dot segments, backslashes, encoded slashes", () => {
    for (const bad of ["/.//evil.example/p", "/a/..//evil.example/p", "/%2e//evil.example/p", "/./\\evil.example/p", "//evil.example//evil.example/p", "///evil.example/p", "/\t/evil.example/p", "/\n/evil.example/p", "\\\\evil.example/p",
      "/files/../p", "/files/./p", "/files/%2E%2e/p", "/files\\p", "/%2fevil.example/p", "/files/%2F/p", "/%5cevil.example/p", "/a b", "/<img src=x>",
      "https:///evil.example/p", "https:evil.example/p", "https:/evil.example/p", "https://\\evil.example/p", "https://m.example\\@evil.example/p", "https://m.example/a/../p", "https://m.example/%2e%2e/p", "https://m.example/a%2fb", "https://m.example/a%5Cb", "https://m.ex\tample/p",
      "https://m%2eexample/", "https://m\u3002example/", "https://\u0430pple.example/", "https://127.1/", "http://127.1/", "http://0x7f.1/", "http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/"]) expect(() => mirrorBase(bad), JSON.stringify(bad)).toThrow(MIRROR_FORM);
  });
  it("whatever is taken is asked at the host written, and the card names it", () => {
    const page = "https://wallet.example/#/settings", parts = ["", "/", "//", "\\", ".", "..", "%2e", "%2f", "\t", "@", ":", "?", "#", "a", "evil.example", "https://", "http://", "localhost", "m.example"];
    let taken = 0;
    for (const a of parts) for (const b of parts) for (const c of parts) for (const d of parts) {
      const typed = (a + b + c + d).trim(); let base: string;
      try { base = mirrorBase(typed); } catch { continue; }
      if (!base) continue;
      taken++; const asked = new URL(`${base}sapling-spend.params`, page), own = typed.startsWith("/");
      expect(asked.host, typed).toBe(own ? "wallet.example" : typed.split("/")[2]);
      expect(mirrorBase(base)).toBe(base); expect(downloadSource(() => [base], page)).toContain(asked.href.replace("sapling-spend.params", ""));
    }
    expect(taken).toBeGreaterThan(100);
    // the card names the real address whatever it is given
    expect(downloadSource(() => ["//evil.example/p/"], page)).toBe("https://evil.example/p/");
    expect(downloadSource(() => [], page)).toBe("this site (https://wallet.example)"); expect(downloadSource(() => ["/files/"], page)).toBe("this site (https://wallet.example/files/)");
  });
  it("an address longer than the bound is refused", () => {
    const long = (n: number) => `https://m.example/${"p".repeat(n - 19)}/`;
    expect(mirrorBase(long(MIRROR_MAX))).toHaveLength(MIRROR_MAX); expect(() => mirrorBase(long(MIRROR_MAX + 1))).toThrow(MIRROR_FORM);
  });
  it("one that cannot be used is refused in Settings and on the cards; the default is not asked instead", async () => {
    const core = await openWallet(), fetched = vi.spyOn(core, "fetch_params"), kept: Partial<WalletMeta>[] = [];
    const settings = new SettingsVm(core, { ...noKeystore, updateMeta: async (p) => { kept.push(p); } }), sources = () => settings.paramsSources();
    renderSettings(root, settings, null, "0", () => {}); await vi.waitFor(() => expect(root.querySelector("input[type=url]")).not.toBeNull());
    const field = root.querySelector<HTMLInputElement>("input[type=url]")!, fetch = button(root, "Fetch (52 MB)")!;
    field.value = "https://alice:s3cretpw@m.example/"; field.dispatchEvent(new Event("input")); field.dispatchEvent(new Event("change"));
    await vi.waitFor(() => expect(text(root, '[data-params="mirror-wrong"]')).toBe(MIRROR_FORM));
    expect(button(root, "Fetch (52 MB)")).toBe(fetch); // not redrawn under the click that left the field
    expect(kept).toEqual([]);
    fetch.click(); await vi.waitFor(() => expect(text(root, ".card.error")).toBe(MIRROR_FORM));
    root.replaceChildren();
    const send = await privateReview(core, sources); await send.downloadParams(); expect(text(root, ".card.error")).toBe(MIRROR_FORM);
    const home = await rewardWaits(core, sources); await home.fetchParamsForReward(); expect(home.state.rewardNote).toBe(MIRROR_FORM);
    expect(root.textContent).not.toContain("s3cretpw"); expect(fetched).not.toHaveBeenCalled();
  });
  it("is kept with the wallet for the next visit; a hosted build keeps, takes and uses none", async () => {
    let meta: Partial<WalletMeta> = {};
    const keystore = { ...noKeystore, updateMeta: async (p: Partial<WalletMeta>) => { meta = { ...meta, ...p }; } }, core = await openWallet();
    const visit = async (query = "", hosted = false) => { const vm = new SettingsVm(core, keystore, query, "regtest", hosted); vm.restoreMirror(meta.paramsMirror); return vm; };
    const first = await visit(); expect(first.paramsSources()).toEqual([]);
    first.state.paramsSource = "https://mirror.example/p"; expect(await first.saveMirror()).toBe("");
    expect((await visit()).paramsSources()).toEqual([MIRROR]);
    expect((await visit("https://other.example/")).paramsSources()).toEqual(["https://other.example/"]);
    expect((await visit()).paramsSources()).toEqual([MIRROR]); // a link's is for its visit only
    const linked = await visit("https://other.example/"); await linked.fetchParams(); expect(meta.paramsMirror).toBe(MIRROR); // nor does a download keep it
    linked.restoreMirror(meta.paramsMirror); expect(linked.paramsSources()).toEqual(["https://other.example/"]); // the second unlock of a visit
    linked.state.paramsSource = "https://third.example"; expect(await linked.saveMirror()).toBe(""); expect((await visit()).paramsSources()).toEqual(["https://third.example/"]); // edited: the user's own
    const hosted = await visit(MIRROR, true); hosted.state.paramsSource = MIRROR;
    expect(hosted.paramsSources()).toEqual([]); expect(await hosted.saveMirror()).toBe(""); expect(meta.paramsMirror).toBe("https://third.example/");
    const last = await visit(); last.state.paramsSource = ""; await last.saveMirror(); expect((await visit()).paramsSources()).toEqual([]);
  });
  it("a kept one that is no text (a damaged record) counts as none, at every unlock", async () => {
    const vm = new SettingsVm(await openWallet(), noKeystore);
    for (const kept of [5, null, {}, undefined]) { vm.restoreMirror(kept); vm.restoreMirror(kept); expect(vm.state.paramsSource).toBe(""); expect(vm.paramsSources()).toEqual([]); }
  });
  it("the address a download uses is on every card", async () => {
    const core = await openWallet(), sources = () => [MIRROR];
    await privateReview(core, sources); expect(text(root, '[data-params="from"]')).toBe(`Source: ${MIRROR}`);
    root.replaceChildren(); await privateReview(core); expect(text(root, '[data-params="from"]')).toBe(`Source: ${HERE}`);
    root.replaceChildren(); renderHome(root, await rewardWaits(core, sources)); expect(text(root, '[data-params="from"]')).toBe(`Source: ${MIRROR}`);
    root.replaceChildren(); renderSettings(root, new SettingsVm(core, noKeystore, MIRROR), null, "0", () => {});
    await vi.waitFor(() => expect(root.textContent).toContain(`fetched once from ${MIRROR} and kept only if`)); expect(root.textContent).not.toContain("from this site");
    const field = root.querySelector<HTMLInputElement>("input[type=url]")!; field.value = ""; field.dispatchEvent(new Event("input")); field.dispatchEvent(new Event("change"));
    expect(text(root, '[data-params="from"]')).toBe(HERE);
  });
  it("the Source field says what a mirror needs, as the README and the core do; none says that the page's own policy governs the download", async () => {
    renderSettings(root, new SettingsVm(await openWallet(), noKeystore), null, "0", () => {});
    await vi.waitFor(() => expect(root.querySelector("input[type=url]")?.getAttribute("aria-describedby")).toBe("mirror-needs"));
    expect(text(root, "#mirror-needs")).toBe(MIRROR_NEEDS); expect(MIRROR_NEEDS).toContain("a security policy with the wallet's worker script, its connect-src must allow the mirror"); expect(MIRROR_NEEDS).not.toContain("this site's security policy");
    expect(index).toContain("connect-src 'self' https://download.z.cash https://fastnet-lightwallet.ycash.team;"); // not widened
    const said = readme.replace(/\s+/g, " ");
    expect(said).toContain("The policy in `index.html` (`<meta>`) does not govern this download: it runs in a worker, and a worker obeys only the `Content-Security-Policy` response header of its own script.");
    expect(said).not.toContain("the site's security policy must allow it"); expect(read("../core/src/sapling_params.rs")).not.toMatch(/this site's security policy/);
    root.replaceChildren(); renderSettings(root, new SettingsVm(await openWallet(), noKeystore, "", "regtest", true), null, "0", () => {}, "https://lw.example");
    await vi.waitFor(() => expect(root.textContent).toContain("they come only from this site: it takes no mirror.")); expect(root.textContent).not.toContain("security policy");
  });
});

describe("how a download ends", () => {
  it("Send, Settings and Home say it in the same words, without the core's label; a hosted build names no mirror", async () => {
    for (const hosted of [false, true]) {
      const core = await openWallet(), home = await rewardWaits(core, undefined, hosted), settings = new SettingsVm(core, noKeystore, "", "regtest", hosted), send = await privateReview(core, undefined, hosted);
      core.fetch_params = async () => { throw new Error(`params: ${MISSING}`); };
      await home.fetchParamsForReward(); await settings.fetchParams(); await send.downloadParams();
      const said = [home.state.rewardNote, settings.state.error, send.state.error];
      expect(said).toEqual(Array(3).fill(hosted ? MISSING.replace(", or enter a mirror under Source, in Settings.", ".") : MISSING));
      expect(said[0].includes("mirror")).toBe(!hosted); root.replaceChildren();
    }
    // the words cut are the core's; a text about no answer names no field at all
    expect(read("../core/src/sapling_params.rs")).toContain('"Ask the wallet\'s operator, or enter a mirror under Source, in Settings."');
  });
  it("an error card drops the label of any core error, and is an alert", () => {
    const card = errorCard("network: the server did not answer", "network")!;
    expect(card.firstChild?.textContent).toBe("the server did not answer"); expect(card.getAttribute("role")).toBe("alert");
    expect(errorCard("store: x; status unknown, txid 00: check before sending again")!.getAttribute("role")).toBe("alert");
    expect(withoutLabel("this price: 5")).toBe("this price: 5");
  });
  it("markup in an error or in a mirror is text, never elements", async () => {
    const markup = "<img src=x onerror=alert(1)><b>bold</b>", core = await openWallet();
    const card = errorCard(`params: ${markup}`)!; expect(card.firstChild?.textContent).toBe(markup); expect(card.querySelector("img, b")).toBeNull();
    const send = await privateReview(core, () => [`https://m.example/${markup}/`]);
    core.fetch_params = async () => { throw new Error(`params: ${markup}`); };
    await send.downloadParams(); expect(text(root, ".card.error p")).toBe(markup); expect(text(root, '[data-params="from"]')).toContain("https://m.example/%3Cimg");
    expect(root.querySelector("img, b")).toBeNull(); expect(h("p", null, markup).childNodes[0].nodeType).toBe(Node.TEXT_NODE);
  });
  it("the real-run walk finds a failed download by its card, which shows no label", () => {
    const walk = read("../scripts/real-run/web/web_real_walk.py");
    expect(errorCard("network: x")!.matches(".card.error")).toBe(true); expect(walk).toContain("document.querySelector('.card.error')");
    expect(walk).toContain("('Fetch (52 MB)' in t and error_card())"); expect(walk).not.toMatch(/'(?:network|params):'/);
  });
  it("the worker's binding labels an error with the core's own kind (web_kind), never one of its own", () => {
    expect(bindingSource).toContain("err(e.web_kind(), e)");
    expect(bindingSource.match(/sapling_params::(?:cached|fetch_with)\(/g)).toHaveLength(3);
    expect(bindingSource.match(/map_err\(params_err\)/g)).toHaveLength(3);
  });
  it("Cancel ends it at once, past the queue, without an error; one still waiting never starts", async () => {
    const core = await openWallet(), h = held(core), queue = serialized(core);
    const vm = await privateReview(queue);
    core.cancel_params = async () => h.end(new Error(CANCELLED));
    button(root, DOWNLOAD)!.click(); await tick();
    button(root, "Cancel download")!.click();
    await vi.waitFor(() => expect(vm.state.downloading).toBe(false));
    expect(vm.state.error).toBe(""); expect(button(root, DOWNLOAD)).toBeDefined(); expect(slider(root).disabled).toBe(true);
    expect(document.getElementById("announce")?.textContent).toBe("Download cancelled.");
    let free!: () => void; core.sync = () => new Promise((r) => (free = () => r({} as never)));
    const fetched = vi.spyOn(core, "fetch_params"), sync = queue.sync(), waiting = queue.fetch_params(() => {}); await tick();
    await queue.cancel_params(); free(); await sync;
    await expect(waiting).rejects.toThrow(CANCELLED); expect(fetched).not.toHaveBeenCalled();
  });
  for (const [name, leave] of [["Lock", (vm: SettingsVm) => vm.lock()], ["Forget", (vm: SettingsVm) => vm.forget()]] as const) it(`${name} does not wait for a download`, async () => {
    const core = await openWallet(), h = held(core), queue = serialized(core), forgot = vi.fn(async () => {}), vm = new SettingsVm(queue, { forget: forgot });
    const cancel = vi.fn(async () => h.end(new Error(CANCELLED))); core.cancel_params = cancel;
    const download = vm.fetchParams(); await tick(); const left = leave(vm); expect(cancel).toHaveBeenCalledTimes(1);
    await left; expect(await download).toBe("cancelled"); expect((await core.status()).server).toBeNull(); expect(forgot).toHaveBeenCalledTimes(name === "Forget" ? 1 : 0);
  });
});

describe("the review card's controls", () => {
  it("a failed check of the files counts as missing", async () => {
    const core = await openWallet(); await core.fetch_params(() => {});
    core.params_status = async () => { throw new Error("store: no"); };
    await privateReview(core); expect(slider(root).disabled).toBe(true); expect(button(root, DOWNLOAD)).toBeDefined();
  });
  it("Move asks again on a visit", async () => {
    const core = await openWallet();
    core.move_preview = async (d, z) => { const c = await openWallet(); await c.fetch_params(() => {}); return { ...await c.move_preview(d, z), paramsNeeded: true }; };
    const vm = new SendVm(core, "yec"); renderMove(root, vm); await vm.movePreview("to_private", "0.4"); expect(slider(root).disabled).toBe(true);
    await core.fetch_params(() => {});
    const again = document.createElement("div"); renderMove(again, vm); await vi.waitFor(() => expect(slider(again).disabled).toBe(false));
  });
  it("a held slider names the sentence that says why: the files, an unusual fee", async () => {
    const why = () => { const id = slider(root).getAttribute("aria-describedby"); return id && document.getElementById(id)?.textContent; };
    const core = await openWallet(), vm = await privateReview(core);
    expect(String(why())).toContain("A private payment needs the private sending files");
    await vm.downloadParams(); expect(slider(root).disabled).toBe(false); expect(why()).toBe(null);
    core.unusualPqFee = "This fee is unusual (mock).";
    const pq = new SendVm(core, "yec"); root.replaceChildren(); renderSend(root, pq); await tick();
    pq.setFrom(core.pqSourceRows[0].address); await pq.setTo("rqf1Recipient0000000000000000000000000000000000000000000000000000"); pq.state.amount = "0.1"; await pq.preview();
    expect(slider(root).disabled).toBe(true); expect(why()).toBe("This fee is unusual (mock).");
    pq.acceptFee(); expect(slider(root).disabled).toBe(false); expect(why()).toBeNull();
    const claim = new YellowbackVm(core), real = core.claim_preview.bind(core);
    core.claim_preview = async (v) => ({ ...await real(v), feeNote: "Claim fee.", unusualFeeAck: "a" });
    root.replaceChildren(); renderClaimable(root, claim); await vi.waitFor(() => expect(claim.state.busy).toBe(false));
    await claim.claimPreview(claim.state.claimable[0].vaultTxid); expect(slider(root).disabled).toBe(true); expect(why()).toBe("Claim fee.");
    expect(unusualFeeCard("n", false, () => {})!.getAttribute("role")).toBe("alert");
  });
  it("a held slider looks held", () => {
    const css = read("src/style.css");
    for (const part of [".slide:disabled {", ".slide:disabled::-webkit-slider-thumb {", ".slide:disabled::-moz-range-thumb {"]) expect(css).toContain(part);
  });
  it("the focus stays on the download's control, start and end are announced, and never lands on the slider", async () => {
    const core = await openWallet(), h = held(core), vm = await privateReview(core);
    const said = () => document.getElementById("announce")!, focused = () => document.activeElement?.textContent;
    button(root, DOWNLOAD)!.focus(); button(root, DOWNLOAD)!.click();
    expect(focused()).toBe("Downloading…"); expect(said().textContent).toBe("Downloading the private sending files.");
    expect(said().getAttribute("aria-live")).toBe("polite"); const region = said();
    const cancel = button(root, "Cancel download")!;
    h.progress({ name: "sapling-spend.params", bytesDone: 10e6, bytesTotal: 50e6 });
    const bar = root.querySelector('[role="progressbar"]')!;
    expect(bar.getAttribute("aria-label")).toBe("Download of the private sending files"); expect(bar.getAttribute("aria-valuenow")).toBe("20");
    expect(button(root, "Cancel download")).toBe(cancel); expect(focused()).toBe("Downloading…"); // in place: a click is not lost
    h.end(); await vi.waitFor(() => expect(vm.state.downloading).toBe(false));
    expect(focused()).toBe("Private sending files ready."); expect(document.activeElement).not.toBe(slider(root));
    await vi.waitFor(() => expect(said().textContent).toBe("Private sending files ready.")); expect(said()).toBe(region);
  });
  it("after a failure and a cancel the focus is on the button that tries again", async () => {
    const core = await openWallet(), h = held(core), vm = await privateReview(core);
    for (const [press, e] of [["Downloading…", `params: ${MISSING}`], ["Cancel download", CANCELLED]]) {
      button(root, DOWNLOAD)!.focus(); button(root, DOWNLOAD)!.click(); button(root, press)!.focus();
      h.end(new Error(e)); await vi.waitFor(() => expect(vm.state.downloading).toBe(false)); expect(document.activeElement?.textContent).toBe(DOWNLOAD);
    }
  });
  it("every progress bar is one to a screen reader, with a name", () => {
    const bar = progressBar(40, "4 / 10", "Sync"); expect(bar.getAttribute("role")).toBe("progressbar"); expect(bar.getAttribute("aria-label")).toBe("Sync"); expect(bar.getAttribute("aria-valuenow")).toBe("40");
  });
});

describe("the wallet's sources", () => {
  it("write nothing to the console: a seed or a passphrase would stay there", () => {
    const sources = { ...import.meta.glob<string>("../src/**/*.ts", { query: "?raw", import: "default", eager: true }), "lib.rs": bindingSource };
    const files = Object.entries(sources).filter(([path]) => !path.includes("/wasm/"));
    expect(files.length).toBeGreaterThan(25);
    for (const [path, source] of files) expect(source.match(/\bconsole\b|\bconsole_log\b|\bdebugger\b/g), path).toBeNull();
  });
  it("build-release.sh sets the commit and checks it; both workflows look for it in the bundle", () => {
    const script = read("scripts/build-release.sh");
    expect(script).toMatch(/^VITE_BUILD_COMMIT=\$\{VITE_BUILD_COMMIT:-\$\(git rev-parse HEAD/m); expect(script).toMatch(/^export VITE_BUILD_COMMIT$/m);
    expect(script).toContain('grep -qF "$VITE_BUILD_COMMIT" "$TMP"/dist2/assets/index-*.js');
    for (const w of ["ci", "web-wallet-deploy"]) expect(read(`../.github/workflows/${w}.yml`)).toContain('grep -lF "$GITHUB_SHA" dist/assets/index-*.js');
    expect(readme).toMatch(/build-release\.sh +# dist\/ for the ycash-infra web image/); expect(readme).not.toMatch(/npm run build .*web image/);
  });
});
