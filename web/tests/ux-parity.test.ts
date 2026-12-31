// @vitest-environment jsdom
// The app's simplified UX in the browser (yew #121, #122, #126, #127): the Receive picker by the network's
// features, Home with one total and the places, YED only where armed, Send's Automatic over every YEC source.
import { describe, expect, it } from "vitest";
import { MOCK_SEED, MockCore } from "../src/mock";
import type { Balances, NetworkFeatures } from "../src/core";
import { ADDRESS_TYPES, FeaturesVm, balancePlaces, bonsaiLow, networkRows, receiveRows, totalYecZat } from "../src/vm/features";
import { ReceiveVm } from "../src/vm/receive";
import { renderReceive } from "../src/screens/receive";
import { HomeVm } from "../src/vm/home";
import { renderDetails, renderHome } from "../src/screens/home";
import { SendVm, yecShortText } from "../src/vm/send";
import { renderSend } from "../src/screens/send";

async function wallet(o: Partial<MockCore> = {}) { const c = new MockCore(); Object.assign(c, o); await c.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return c; }
const flush = () => new Promise((r) => setTimeout(r, 0));
const kinds = (f: NetworkFeatures | null, mainnet = false, shared = false) => receiveRows(f, { mainnet, shared }).map((r) => r.kind);

describe("Receive picker (yew #121)", () => {
  it("orders by the network's features: post-quantum first where active, YED only when armed, no Bonsai on mainnet", async () => {
    const f = await (await wallet()).network_features();
    expect(kinds(f)).toEqual(["pq_falcon", "pq_slh", "pq_bonsai", "shielded", "transparent"]);
    expect(kinds(f, true)).toEqual(["pq_falcon", "pq_slh", "shielded", "transparent"]);
    expect(kinds({ ...f, yedArmed: true }, false, true)).toEqual(["pq_falcon", "pq_slh", "pq_bonsai", "multisig", "shielded", "transparent", "yed"]);
    const before = await (await wallet({ pqHeight: 5000, featureHeight: null })).network_features();
    const rows = receiveRows(before, { mainnet: false, shared: false });
    expect(rows.map((r) => r.kind)).toEqual(["shielded", "transparent", "pq_falcon", "pq_slh"]);
    expect(rows.find((r) => r.kind === "pq_falcon")?.scheduledFrom).toBe(5000);
  });
  it("pins the ratings table", () => {
    const r = Object.fromEntries(ADDRESS_TYPES.filter((t) => t.rating).map((t) => [t.kind, t.rating]));
    expect(r).toEqual({ pq_falcon: { lowFees: 3, security: 2, keyCare: 2 }, pq_slh: { lowFees: 1, security: 3, keyCare: 3 }, pq_bonsai: { lowFees: 1, security: 2, keyCare: 1 } });
  });
  it("opens on the recommended type, greys a scheduled one, and says when Private receives from private addresses only", async () => {
    const core = await wallet({ noDepositHeight: 2000 }); const f = await core.network_features();
    const vm = new ReceiveVm(core, () => "regtest"); const root = document.createElement("div");
    renderReceive(root, vm, () => ({ features: f, bonsaiKeys: [], accounts: [] })); await flush();
    expect(vm.state.kind).toBe("pq_falcon");
    expect(root.querySelector('[data-receive-row="pq_falcon"] [data-receive="recommended"]')).not.toBeNull();
    expect(root.querySelector('[data-receive-row="pq_falcon"]')?.textContent).toContain("Low fees ●●●");
    expect(root.querySelector('[data-receive="sentence"]')?.textContent).toBe("Cheapest to spend. Each signature uses fresh randomness.");
    expect(root.querySelector('[data-receive="no-deposit"]')?.textContent).toBe("From block 2000: receives from private addresses only.");
    const late = await (await wallet({ pqHeight: 5000 })).network_features();
    const root2 = document.createElement("div"); renderReceive(root2, new ReceiveVm(core, () => "regtest"), () => ({ features: late, bonsaiKeys: [], accounts: [] }));
    expect(root2.querySelector('[data-receive-row="pq_slh"]')?.hasAttribute("disabled")).toBe(true);
    expect(root2.querySelector('[data-receive-scheduled="pq_slh"]')?.textContent).toBe("from block 5000");
  });
});

describe("Home and details (yew #122, #126)", () => {
  const b = (o: Partial<Balances>): Balances => ({ yecZat: "0", yecReservedZat: "0", yecPendingZat: "0", yedCents: "0", yedPendingCents: "0", priceCents: null, priceMicroUsd: null, heldCount: 0, syncHeight: 1, yedSendMinZat: "0",
    shieldedZat: "0", shieldedSpendableZat: "0", shieldedPendingZat: "0", shieldedScannedHeight: 1, shieldedSendable: true, pqZat: "0", pqSlhZat: "0", pqFalconZat: "0", pqBonsaiZat: "0", stagedForMintZat: "0", multisigZat: "0", pqTotalZat: "0", ...o });
  it("one place per holding, post-quantum together, a place at 0 left out; one total", () => {
    const x = b({ pqFalconZat: "5", pqBonsaiZat: "2", pqTotalZat: "10", multisigZat: "3", yecZat: "4", yecReservedZat: "1" });
    expect(balancePlaces(x)).toEqual([{ place: "quantumSafe", zat: "7" }, { place: "shared", zat: "3" }, { place: "older", zat: "5" }]);
    expect(totalYecZat(x)).toBe("15");
  });
  it("the Bonsai warning only at half of the signatures or fewer", () => {
    const k = (left: string) => ({ index: 0, address: "a", signaturesUsed: "0", signaturesLeft: left, signatureLimit: "100" });
    expect(bonsaiLow([k("51")])).toBeNull();
    expect(bonsaiLow([k("51"), k("50")])).toEqual({ left: 50, limit: 100 });
  });
  it("no YED card, price or fee reserve while YED is not armed; they show once it is", async () => {
    for (const armed of [false, true]) {
      const core = await wallet({ yedArmed: armed }); const fv = new FeaturesVm(core); await fv.load();
      const vm = new HomeVm(core); await vm.load();
      const root = document.createElement("div"); renderHome(root, vm, undefined, fv);
      expect(root.querySelector('[data-card="yed"]') !== null).toBe(armed);
      expect(root.querySelector('[data-balance="total"]')?.textContent).toBe("4.80000000 YEC");
      expect([...root.querySelectorAll("[data-place]")].map((e) => e.getAttribute("data-place"))).toEqual(["quantumSafe", "private", "older"]);
      expect(root.textContent).not.toContain("signatures left");
      const d = document.createElement("div"); renderDetails(d, vm, undefined, fv);
      expect(d.querySelector('[data-note="reserve"]') !== null).toBe(armed);
      expect(d.textContent).toContain("Falcon"); expect(d.textContent).toContain("Older address (ECC)");
    }
  });
  it("This network: one row per feature, YED armed or not", async () => {
    const f = await (await wallet()).network_features();
    const rows = networkRows(f, false);
    expect(rows.map((r) => r.key)).toEqual(["sapling", "legacy", "falcon", "slhdsa", "bonsai", "multisig", "sharedsignatures", "saplingnodeposit", "coinbasestep1", "coinbasestep2", "vault", "yed"]);
    expect(rows.find((r) => r.key === "falcon")?.state).toBe("Active since block 100");
    expect(rows.find((r) => r.key === "yed")?.state).toBe("Not armed");
    expect(networkRows(f, true).some((r) => r.key === "bonsai")).toBe(false);
  });
});

describe("Send (yew #122, #127)", () => {
  const send = async (core: MockCore, to: string, amount: string) => {
    const fv = new FeaturesVm(core); await fv.load(); const home = new HomeVm(core); await home.load();
    const vm = new SendVm(core, "yec", false, () => [], () => fv.state.features, () => home.state.balances);
    await vm.loadSources(); await vm.setTo(to); vm.state.amount = amount; await vm.preview(); return vm;
  };
  const S = "smMockTransparentAddress000000000000";
  it("Automatic pays from post-quantum YEC once private and public fall short: Falcon, then SLH-DSA, then Bonsai", async () => {
    const core = await wallet();
    core.pqSourceRows = [
      { address: "rqs1A", scheme: 1, schemeName: "SLH-DSA-SHA2-128s", balanceZat: "900000000" },
      { address: "rqf1B", scheme: 2, schemeName: "FN-DSA-512", balanceZat: "600000000" },
      { address: "rqb1C", scheme: 3, schemeName: "Bonsai", balanceZat: "1200000000" }];
    expect((await send(core, S, "5")).state.pq?.from).toBe("rqf1B");
    expect((await send(core, S, "8")).state.pq?.from).toBe("rqs1A");
    expect((await send(core, S, "10")).state.pq?.from).toBe("rqb1C");
  });
  it("a plain shortfall: no public-path fee once post-quantum YEC is held; the old text without it", async () => {
    const core = await wallet();
    const vm = await send(core, S, "20");
    expect(vm.state.error).toBe("build: Not enough YEC: one send pays from one place, and none holds 20.00000000 YEC plus its fee. The most one place holds is 4.00000000 YEC.");
    expect(yecShortText("build: insufficient-yec: need 2000001000 zat, have 400000000 zat available", [], 2000000000n)).toBe("Not enough YEC: this send needs 20.00001000 YEC with its fee, and 4.00000000 YEC is private and public.");
  });
  it("no YED toggle while YED is not armed; under no-deposit only the private balance pays a ys1…", async () => {
    const core = await wallet({ noDepositHeight: 1000 });
    const vm = await send(core, "yregtestsapling1qmockshieldedaddress0000000000000000000000000000000000000000qq", "3");
    expect(vm.state.error).toBe("invalid: Only your private balance can pay a private address on this network. You have 1.50000000 YEC private.");
    const root = document.createElement("div"); renderSend(root, vm);
    expect(root.querySelector(".seg")).toBeNull();
    expect(root.querySelector("select")?.textContent).toContain("Automatic: private, public, then post-quantum");
  });
});
