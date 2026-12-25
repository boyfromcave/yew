// @vitest-environment jsdom
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The review card of Send and Move: the private sending files' download, the shapes offered, the
// wrapping of addresses; and the build shown in Settings, About.
import { afterEach, describe, expect, it, vi } from "vitest";
import { MOCK_SEED, MockCore } from "../src/mock";
import type { ParamsProgress } from "../src/core";
import { addressGroups, buildCommit } from "../src/format";
import { SendVm } from "../src/vm/send";
import { SettingsVm } from "../src/vm/settings";
import { renderMove, renderSend } from "../src/screens/send";
import { renderSettings } from "../src/screens/settings";
import coreSource from "../core-wasm/src/lib.rs?raw";

const PRIVATE_TO = "ys1qprivaterecipient00000000000000000000";
const DOWNLOAD = "Download the private sending files (52 MB)";
const tick = () => new Promise((r) => setTimeout(r, 0));
async function openWallet() { const c = new MockCore(); await c.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return c; }
const button = (root: HTMLElement, text: string) => [...root.querySelectorAll("button")].find((b) => b.textContent === text);
const slider = (root: HTMLElement) => root.querySelector<HTMLInputElement>("input.slide")!;

async function privateReview(core: MockCore, hosted = false) {
  const vm = new SendVm(core, "yec", hosted), root = document.createElement("div");
  renderSend(root, vm); await tick();
  await vm.setTo(PRIVATE_TO); vm.state.amount = "0.1"; await vm.preview();
  expect(vm.state.error).toBe(""); expect(vm.state.yec?.paramsNeeded).toBe(true);
  return { vm, root };
}

describe("private sending files on the review card", () => {
  it("missing: the slider is held and the button downloads them; then the slider is free", async () => {
    const core = await openWallet(); const { vm, root } = await privateReview(core);
    expect(slider(root).disabled).toBe(true);
    await vm.confirm(); expect(vm.state.error).toContain("download the private sending files first"); expect(core.broadcasts).toHaveLength(0);
    button(root, DOWNLOAD)!.click();
    expect(button(root, "Downloading…")!.disabled).toBe(true); expect(slider(root).disabled).toBe(true);
    await vi.waitFor(() => expect(vm.state.downloading).toBe(false));
    expect(root.querySelector("[data-params]")).toBeNull(); expect(slider(root).disabled).toBe(false);
    await vm.confirm(); expect(vm.state.txid).not.toBe(""); expect(core.broadcasts).toHaveLength(1);
  });
  it("cached but not loaded (after a reload): nothing to download, the slider is free", async () => {
    const core = await openWallet(); await core.fetch_params(() => {});
    const { root } = await privateReview(core);
    expect(root.querySelector("[data-params]")).toBeNull(); expect(slider(root).disabled).toBe(false);
  });
  it("a payment that proves nothing is never held", async () => {
    const vm = new SendVm(await openWallet(), "yed"), root = document.createElement("div"); renderSend(root, vm); await tick();
    vm.state.to = "yrfRecipient00000000000000000000000000"; vm.state.amount = "1.00"; await vm.preview();
    expect(vm.state.yed).not.toBeNull(); expect(root.querySelector("[data-params]")).toBeNull(); expect(slider(root).disabled).toBe(false);
    await vm.confirm(); expect(vm.state.txid).not.toBe("");
    vm.setAsset("yec"); vm.state.to = "s1PublicRecipient0000000000000000000"; vm.state.amount = "2"; await vm.preview(); // more than the private balance
    expect(vm.state.yec?.paramsNeeded).toBe(false); expect(root.querySelector("[data-params]")).toBeNull(); expect(slider(root).disabled).toBe(false);
  });
  it("a failed download says why, keeps the slider held and can be tried again; a hosted build names no mirror", async () => {
    const refused = "params: this server did not send the file. Enter a mirror that does under Source, in Settings.";
    for (const hosted of [false, true]) {
      const core = await openWallet(); const { vm, root } = await privateReview(core, hosted);
      core.fetch_params = async () => { throw new Error(refused); };
      await vm.downloadParams();
      expect(root.querySelector(".card.error")?.textContent).toContain("did not send the file");
      expect(vm.state.error.includes("mirror")).toBe(!hosted);
      expect(slider(root).disabled).toBe(true); expect(button(root, DOWNLOAD)!.disabled).toBe(false);
    }
  });
  it("the cache lost before confirm: the error is shown and the download offered again", async () => {
    const core = await openWallet(); await core.fetch_params(() => {});
    const { vm, root } = await privateReview(core);
    core.confirm = async () => { throw new Error("params: Private sending needs a one-time download of 52 MB (the Sapling proving parameters)."); };
    await vm.confirm();
    expect(vm.state.error).toContain("one-time download"); expect(button(root, DOWNLOAD)).toBeDefined(); expect(slider(root).disabled).toBe(true);
  });
  it("fetched in Settings meanwhile: the next visit frees the slider", async () => {
    const core = await openWallet(); const { vm } = await privateReview(core);
    await core.fetch_params(() => {});
    const again = document.createElement("div"); renderSend(again, vm);
    await vi.waitFor(() => expect(slider(again).disabled).toBe(false));
  });
  it("\"Change\" during the download: the form is not redrawn under the user, and the download still counts", async () => {
    const core = await openWallet(); const { vm, root } = await privateReview(core);
    let progress!: (p: ParamsProgress) => void, finish!: () => void;
    const real = core.fetch_params.bind(core);
    core.fetch_params = async (fn) => { progress = fn; await new Promise<void>((r) => (finish = r)); await real(() => {}); };
    const done = vm.downloadParams();
    progress({ name: "sapling-spend.params", bytesDone: 10e6, bytesTotal: 48e6 });
    expect(root.querySelector(".progress")?.textContent).toContain("10.0 / 48.0 MB");
    vm.reset(); const field = root.querySelector("input[type=text]");
    progress({ name: "sapling-spend.params", bytesDone: 20e6, bytesTotal: 48e6 }); finish(); await done;
    expect(root.querySelector("input[type=text]")).toBe(field);
    await vm.preview(); expect(vm.paramsMissing).toBe(false);
  });
  it("Move holds its slider the same way", async () => {
    const core = await openWallet();
    // the real core previews a move without the files and reports paramsNeeded
    core.move_preview = async (d, z) => { const c = await openWallet(); await c.fetch_params(() => {}); return { ...await c.move_preview(d, z), paramsNeeded: true }; };
    const vm = new SendVm(core, "yec"), root = document.createElement("div"); renderMove(root, vm);
    await vm.movePreview("to_private", "0.4");
    expect(slider(root).disabled).toBe(true);
    button(root, DOWNLOAD)!.click(); await vi.waitFor(() => expect(slider(root).disabled).toBe(false));
  });
  it("no message of the core names its own function to the user", () => {
    expect(coreSource).toContain("Private sending needs a one-time download of 52 MB"); expect(coreSource).not.toContain("call fetch_params first");
  });
});

describe("the send form's shapes and addresses", () => {
  it("private to post-quantum is named only while From is Automatic", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yec"), root = document.createElement("div"); renderSend(root, vm);
    await vi.waitFor(() => expect(root.querySelector('[data-shape="private_to_pq"]')).not.toBeNull());
    vm.setFrom(core.pqSourceRows[0].address); expect(root.querySelector('[data-shape="private_to_pq"]')).toBeNull();
    vm.setFrom(""); expect(root.querySelector('[data-shape="private_to_pq"]')).not.toBeNull();
  });
  it("groups an address without changing it", () => {
    expect(addressGroups("abcdefghijklmnopqrs")).toEqual(["abcdefgh", "ijklmnop", "qrs"]); expect(addressGroups("")).toEqual([]);
  });
  it("the review card may wrap the address between groups only, and no value inside a word", async () => {
    const core = await openWallet(); await core.fetch_params(() => {}); const { root } = await privateReview(core);
    const values = [...root.querySelectorAll<HTMLElement>(".row .v")];
    expect(values.length).toBeGreaterThan(2); for (const v of values) expect(v.style.wordBreak).toBe("normal");
    const to = values[0];
    expect(to.textContent).toBe(PRIVATE_TO); expect(to.querySelectorAll("wbr")).toHaveLength(Math.ceil(PRIVATE_TO.length / 8) - 1);
  });
});

describe("the build in Settings, About", () => {
  afterEach(() => { vi.unstubAllEnvs(); });
  const about = async () => {
    const root = document.createElement("div");
    renderSettings(root, new SettingsVm(await openWallet(), { forget: async () => {} }), null, "0.1.0", () => {});
    return root.querySelector('[data-build="commit"]')?.textContent;
  };
  it("shows VITE_BUILD_COMMIT, and unknown when it is unset or empty", async () => {
    const commit = "b484876786952de81018b1a4ef9c7b13e0a1f06b";
    vi.stubEnv("VITE_BUILD_COMMIT", commit); expect(await about()).toBe(`yew commit ${commit}`);
    vi.stubEnv("VITE_BUILD_COMMIT", ""); expect(await about()).toBe("yew commit unknown");
    vi.stubEnv("VITE_BUILD_COMMIT", undefined); expect(await about()).toBe("yew commit unknown");
    expect(buildCommit(" ")).toBe("unknown");
  });
});
