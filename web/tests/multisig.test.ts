// @vitest-environment jsdom
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// beta7 CL-17: shared addresses and Bonsai in the browser, against MockCore.
import { readFileSync } from "node:fs";
import { cwd } from "node:process";
import { describe, expect, it } from "vitest";
import { MOCK_BONSAI, MOCK_COSIGNER, MOCK_MULTISIG, MOCK_OTHER_KEYS, MOCK_SEED, MockCore } from "../src/mock";
import { MultisigVm } from "../src/vm/multisig";
import { SAVE_TOO_LARGE, SAVE_URL_LIMIT, renderMultisig, saveAsFile } from "../src/screens/multisig";
import { renderReceive } from "../src/screens/receive";
import { ReceiveVm } from "../src/vm/receive";
import { renderDetails, renderHome } from "../src/screens/home";
import { HomeVm } from "../src/vm/home";
import { FeaturesVm } from "../src/vm/features";
import { REFUSAL_TEXTS, SHARED_SAVE_FIRST, refusalText } from "../src/plain";
import { localize, receiveKindOf, setNetwork } from "../src/prefixes";

async function opened(core = new MockCore()) { await core.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return core; }

/** A 2-of-3 shared address made and saved in `vm`. */
async function made(core: MockCore) {
  const vm = new MultisigVm(core);
  await vm.load();
  await vm.addMyKey(); vm.addKey(MOCK_OTHER_KEYS[0]); vm.addKey(MOCK_OTHER_KEYS[1]);
  await vm.create("family");
  return vm;
}

const tickAll = (vm: MultisigVm) => { vm.check("code", true); vm.check("count", true); vm.check("needed", true); };
const flush = () => new Promise((r) => setTimeout(r, 0));

describe("refusal texts", () => {
  it("are the message table of docs/address-types.md §7, row for row", () => {
    const doc = readFileSync(`${cwd()}/../docs/address-types.md`, "utf8");
    const sec = doc.slice(doc.indexOf("## 7. Shared addresses and Bonsai"));
    const rows = [...sec.matchAll(/^\| `([^`]+)` \| (.+) \|$/gm)].map((m) => [m[1], m[2]]);
    expect(rows).toEqual(REFUSAL_TEXTS);
    expect(refusalText("build: pqmultisig-incomplete: 1 of 2 signatures")).toBe("Not enough key holders have signed yet.");
    expect(refusalText("build: this post-quantum key may not sign: none left")).toContain("no signatures left");
    expect(refusalText("network: the server did not answer")).toBe("network: the server did not answer");
  });
});

describe("shared addresses", () => {
  it("are not offered while no first-use height is known and no account exists", async () => {
    const core = await opened(); core.featureHeight = null;
    const vm = new MultisigVm(core); await vm.load();
    expect(vm.offered).toBe(false); expect(vm.active).toBe(false); expect(vm.bonsaiOffered).toBe(false);
  });

  it("saves a file as a data: URL download (the hosted CSP refuses object URLs), text unchanged", () => {
    const text = 'yew-account:{"keys":["a b"],"n":2}\n#%&?+ é';
    let href = "", name = "";
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) { href = this.getAttribute("href") ?? ""; name = this.download; };
    try { saveAsFile("shared-payment.txt", text); } finally { HTMLAnchorElement.prototype.click = click; }
    expect(name).toBe("shared-payment.txt");
    expect(href.startsWith("data:text/plain;charset=utf-8,")).toBe(true);
    expect(decodeURIComponent(href.slice("data:text/plain;charset=utf-8,".length))).toBe(text);
    expect(document.querySelector("a[download]")).toBeNull();
  });

  it("refuses to save a file whose data: URL would pass Chrome's URL limit, offering nothing", () => {
    let clicked = false;
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () { clicked = true; };
    try {
      expect(() => saveAsFile("shared-payment.txt", "+".repeat(Math.ceil(SAVE_URL_LIMIT / 3)))).toThrow(SAVE_TOO_LARGE);
      expect(clicked).toBe(false);
      saveAsFile("shared-payment.txt", "A".repeat(SAVE_URL_LIMIT - 100));
      expect(clicked).toBe(true);
    } finally { HTMLAnchorElement.prototype.click = click; }
  });

  it("create: the address is shown only after the account file was saved, as a download", async () => {
    const core = await opened();
    const vm = await made(core);
    expect(vm.state.account?.saved).toBe(false); expect(vm.state.account?.address).toBe("");
    const root = document.createElement("div");
    renderMultisig(root, vm); await flush();
    expect(root.querySelector('[data-ms="save-first"]')?.textContent).toBe(SHARED_SAVE_FIRST);
    expect(root.textContent).not.toContain(MOCK_MULTISIG);
    expect(root.querySelector('[data-ms="build"]')).toBeNull();
    let saved = "";
    await vm.saveFile((t) => { saved = t; });
    expect(saved).toBe("");                       // not before the three confirmations
    vm.check("code", true); vm.check("count", true); vm.check("needed", true);
    await vm.saveFile((t) => { saved = t; });
    expect(saved).toContain(MOCK_COSIGNER);
    expect(root.querySelector('[data-ms="address"]')?.textContent).toBe(MOCK_MULTISIG);
    expect(root.textContent).toContain("2 of the 3 key holders must sign");
    expect(root.querySelector('[data-ms="build"]')).not.toBeNull();
  });

  it("refuses a duplicate key, and an account without an own key unless watch-only, with fixed texts", async () => {
    const core = await opened();
    const vm = new MultisigVm(core); await vm.load();
    vm.addKey(MOCK_OTHER_KEYS[0]); vm.addKey(MOCK_OTHER_KEYS[0]);
    expect(vm.state.error).toBe("The same key is listed twice.");
    vm.addKey(MOCK_OTHER_KEYS[1]);
    await vm.create("");
    expect(vm.state.error).toBe("This wallet holds none of the keys of this shared address.");
    await vm.join('yew-mock-account:{"keys":[]}', "", false);
    expect(vm.state.error).toBe("This wallet holds none of the keys of this shared address.");
    await vm.join('yew-mock-account:{"keys":[]}', "", true);
    expect(vm.state.error).toBe(""); expect(vm.state.account?.ownKey).toBeNull();
    await vm.join("not a file", "", true);
    expect(vm.state.error).toBe("This account file is damaged or was changed.");
  });

  it("a payment: made, co-signed after its coins were checked, combined to 2 of 2 and sent", async () => {
    const core = await opened();
    const vm = await made(core); tickAll(vm); await vm.saveFile(() => {});
    await vm.newPayment("smMockRecipient00000000000000000000", "100000000", 3);
    expect(vm.state.error).toBe("The expiry must be 4 to 34,560 blocks.");
    await vm.newPayment("smMockRecipient00000000000000000000", "100000000", 2000);
    const file = vm.state.draft!.text;
    // compared with the chain on the same screen: it can be signed at once
    expect(vm.state.draft!.checked).toBe(true); expect(vm.canSign).toBe(true);
    await vm.show(file);
    expect(vm.state.draft!.checked).toBe(true); expect(vm.canSign).toBe(true);
    await vm.sign();
    expect(vm.state.draft!.signed).toBe(1); expect(vm.canSend).toBe(false);
    const mine = vm.state.draft!.text;
    // the other key holder's copy, signed by them
    const theirs = mine.replace(MOCK_COSIGNER, MOCK_OTHER_KEYS[0]);
    await vm.combine([mine, theirs]);
    expect(vm.state.draft!.signed).toBe(2); expect(vm.state.draft!.complete).toBe(true); expect(vm.canSend).toBe(true);
    await vm.send();
    expect(vm.state.sentTxid).toBe("ms".repeat(32)); expect(core.broadcasts).toContain("ms".repeat(32));
  });

  it("a co-sign with a changed amount is refused in the browser: nothing can be signed", async () => {
    const core = await opened();
    const vm = await made(core); tickAll(vm); await vm.saveFile(() => {});
    await vm.newPayment("smMockRecipient00000000000000000000", "100000000", 1152);
    const changed = vm.state.draft!.text.replace('"amountZat":"300000000"', '"amountZat":"900000000"');
    await vm.show(changed);
    expect(vm.state.draft).toBeNull();
    expect(vm.state.error).toBe("A coin in this file is not what the chain says. Do not sign it.");
    expect(vm.canSign).toBe(false);
    await vm.sign();
    expect(core.broadcasts).toHaveLength(0);
  });

  it("refuses files of different payments, too few signatures and an expired payment with fixed texts", async () => {
    const core = await opened();
    const vm = await made(core); tickAll(vm); await vm.saveFile(() => {});
    await vm.newPayment("smMockRecipient00000000000000000000", "100000000", 1152);
    const file = vm.state.draft!.text;
    await vm.combine([file, file.replace("smMockRecipient", "smOtherRecipient")]);
    expect(vm.state.error).toBe("These files are of different payments.");
    await core.multisig_send(file).catch((e: Error) => expect(refusalText(e.message)).toBe("Not enough key holders have signed yet."));
    core.mine(5000);
    await vm.show(file);
    expect(vm.state.error).toBe("This payment has expired. Make a new one.");
  });
});

describe("Bonsai and the shared address in Receive and Home", () => {
  it("the prefix table knows the Bonsai and multisig forms", () => {
    expect(receiveKindOf(MOCK_BONSAI, "regtest")).toBe("pq_bonsai");
    expect(receiveKindOf(MOCK_MULTISIG, "regtest")).toBe("multisig");
    expect(receiveKindOf("tqbX", "testnet")).toBe("pq_bonsai");
    expect(localize("Bonsai sqb… and shared sqk…", "testnet")).toBe("Bonsai tqb… and shared tqk…");
  });

  it("the Bonsai tab shows where Bonsai is in use; before its height the core refuses it", async () => {
    const core = await opened();
    const ms = new MultisigVm(core); await ms.load();
    expect(ms.bonsaiOffered).toBe(true);
    const vm = new ReceiveVm(core, () => "regtest"); const root = document.createElement("div");
    const f = await core.network_features();
    renderReceive(root, vm, () => ({ features: f, bonsaiKeys: ms.state.bonsaiKeys, accounts: [] }));
    await vm.show("pq_bonsai");
    expect(vm.shown).toBe(MOCK_BONSAI);
    expect(root.textContent).toContain("Bonsai (test networks only)");
    const late = await opened(new MockCore({ tip: 100 }));
    const ms2 = new MultisigVm(late); await ms2.load();
    expect(ms2.bonsaiOffered).toBe(false);
    const vm2 = new ReceiveVm(late, () => "regtest"); const root2 = document.createElement("div");
    const f2 = await late.network_features();
    renderReceive(root2, vm2, () => ({ features: f2, bonsaiKeys: [], accounts: [] }));
    expect(root2.querySelector('[data-receive-row="pq_bonsai"]')?.hasAttribute("disabled")).toBe(true);
  });

  it("mainnet offers no Bonsai: the core's state 'unavailable' hides it", async () => {
    const core = await opened();
    const ms = new MultisigVm(core); await ms.load();
    ms.set({ features: { ...ms.state.features!, bonsai: { name: "bonsai", state: "unavailable", height: null } } });
    expect(ms.bonsaiOffered).toBe(false);
  });

  it("Home shows the shared address's balance as post-quantum and the Bonsai signatures left", async () => {
    const core = await opened();
    const ms = await made(core);
    const home = new HomeVm(core); await home.load();
    const root = document.createElement("div");
    renderHome(root, home, ms); await flush();
    // no signature count on Home; the shared entry where shared addresses are in use
    expect(root.textContent).not.toContain("signatures left");
    expect(root.querySelector('[data-bonsai="low-home"]')).toBeNull();
    expect(root.querySelector('[data-go="multisig"]')).not.toBeNull();
    // the Bonsai warning only when half of a key's signatures or fewer remain (Home and details)
    setNetwork("regtest");
    ms.set({ bonsaiKeys: [{ ...ms.state.bonsaiKeys[0], signaturesLeft: "1048576" }] });
    expect(root.querySelector('[data-bonsai="low-home"]')?.textContent).toBe("Bonsai: few signatures left. See details.");
    const fv = new FeaturesVm(core); await fv.load();
    const details = document.createElement("div"); renderDetails(details, home, ms, fv);
    expect(details.querySelector('[data-note="bonsai-low"]')?.textContent).toContain("Few signatures left (1,048,576)");
    ms.set({ bonsaiKeys: [{ ...ms.state.bonsaiKeys[0], signaturesLeft: "1048577" }] });
    expect(root.querySelector('[data-bonsai="low-home"]')).toBeNull();
    setNetwork("mainnet");
  });
});
