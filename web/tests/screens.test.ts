// The screens' view-models against MockCore: the flows of app/lib/screens translated, with the
// one rule that matters checked everywhere — nothing is broadcast except through confirm().
import { describe, expect, it } from "vitest";
import { MOCK_SEED, MockCore } from "../src/mock";
import { OnboardingVm } from "../src/vm/onboarding";
import { HomeVm } from "../src/vm/home";
import { SendVm, destinationMismatch } from "../src/vm/send";
import { ReceiveVm } from "../src/vm/receive";
import { HistoryVm } from "../src/vm/history";
import { SettingsVm } from "../src/vm/settings";
import { YellowbackVm } from "../src/vm/yellowback";
import type { Unlock, WalletMeta } from "../src/keystore";
import { localize, setNetwork } from "../src/prefixes";
import { termsRefusedText } from "../src/screens/home";
import { unusualFeeTitle } from "../src/widgets";

class FakeKeystore {
  saved: { seed: string; unlock: Unlock; meta: WalletMeta } | null = null; forgotten = false;
  async saveSeed(seed: string, unlock: Unlock, meta: WalletMeta) { this.saved = { seed, unlock, meta }; }
  async forget() { this.forgotten = true; }
}
async function openWallet(core = new MockCore()) { await core.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return core; }

describe("onboarding", () => {
  it("creates: seed shown once, confirm step, server, trust, unlock → encrypted at rest, opened", async () => {
    const core = new MockCore(), ks = new FakeKeystore();
    const vm = new OnboardingVm(core, ks, "http://localhost:8080");
    await vm.create();
    expect(vm.state.step).toBe("seed"); expect(vm.state.seedWords.split(" ")).toHaveLength(12);
    vm.written(); expect(vm.state.step).toBe("confirm");
    expect(vm.confirmWords(["wrong", "wrong", "wrong"])).toBe(false); expect(vm.state.error).toContain("not the words");
    const words = vm.state.seedWords.split(" ");
    expect(vm.confirmWords(vm.state.confirmIndexes.map((i) => words[i]))).toBe(true); expect(vm.state.step).toBe("server");
    await vm.checkServer("not a url"); expect(vm.state.error).toContain("invalid");
    await vm.checkServer("http://localhost:8080"); expect(vm.state.tip).toBe(1200); expect(vm.state.birthday).toBe(1180); // tip − 20 for a seed made here
    vm.serverDone(); expect(vm.state.step).toBe("trust");
    vm.trustDone(); expect(vm.state.step).toBe("trust"); vm.acceptTrust(true); vm.trustDone(); expect(vm.state.step).toBe("unlock");
    await vm.finish({ method: "passphrase", passphrase: "correct horse" });
    expect(vm.state.step).toBe("done"); expect(vm.state.seedWords).toBe(""); // the seed does not linger in the view-model
    expect(ks.saved?.seed).toBe(MOCK_SEED); expect(ks.saved?.meta.serverUrl).toBe("http://localhost:8080"); expect(ks.saved?.meta.network).toBe("regtest");
    expect((await core.status()).server).not.toBeNull();
  });
  it("restores: 12 or 24 words and a birthday", async () => {
    const vm = new OnboardingVm(new MockCore(), new FakeKeystore());
    vm.startRestore(); vm.restore("one two three", 5); expect(vm.state.error).toContain("12 or 24");
    vm.restore(MOCK_SEED, 100); expect(vm.state.step).toBe("server"); expect(vm.state.birthday).toBe(100);
    await vm.checkServer("https://lite.example.org"); expect(vm.state.serverUrl).toBe("https://lite.example.org:443"); expect(vm.state.birthday).toBe(100); // a restore keeps its birthday
  });
  it("restores beside an older store: the default holds another seed, so a fresh yew/<network>/<n> is opened and remembered (W0.6)", async () => {
    const core = new MockCore(); await core.open("other " + MOCK_SEED, 0, "http://localhost:8080", "regtest"); await core.close();
    const ks = new FakeKeystore(); const vm = new OnboardingVm(core, ks, "http://localhost:8080");
    vm.startRestore(); vm.restore(MOCK_SEED, 100); await vm.checkServer("http://localhost:8080"); vm.serverDone(); vm.acceptTrust(true); vm.trustDone();
    await vm.finish({ method: "passphrase", passphrase: "correct horse" });
    expect(vm.state.error).toBe(""); expect(vm.state.step).toBe("done");
    expect(ks.saved?.meta.storeDir).toBe("yew/regtest/1"); expect(await core.stores()).toEqual(["yew/regtest", "yew/regtest/1"]);
    // A seed made here never takes another store: the refusal is shown.
    await core.close(); const vm2 = new OnboardingVm(core, new FakeKeystore(), "http://localhost:8080"); await vm2.create();
    vm2.set({ seedWords: "third " + MOCK_SEED, step: "unlock", serverUrl: "http://localhost:8080" });
    await vm2.finish({ method: "passphrase", passphrase: "correct horse" }); expect(vm2.state.error).toContain("another seed");
  });
  it("shows the core's error text verbatim", async () => {
    const vm = new OnboardingVm(new MockCore({ failNetwork: true }), new FakeKeystore());
    await vm.checkServer("http://localhost:8080"); expect(vm.state.error).toBe("network: the server did not answer");
  });
});

describe("home", () => {
  it("balances and the progress callback", async () => {
    const core = await openWallet(); const vm = new HomeVm(core);
    await vm.attach(); await vm.load();
    expect(vm.state.balances?.yedCents).toBe("12500"); expect(vm.state.network).toBe("regtest");
    const b = vm.state.balances!; expect(BigInt(b.pqSlhZat) + BigInt(b.pqFalconZat) + BigInt(b.pqBonsaiZat)).toBe(BigInt(b.pqZat)); expect(b.stagedForMintZat).toBe("0");
    await vm.sync(); expect(vm.state.progress?.pct).toBe(100); expect(vm.state.syncing).toBe(false);
    expect(vm.state.pqNote).toBe("");
  });
  it("a server that cannot look up post-quantum addresses is said, never a silent 0 (yew#38 review)", async () => {
    const core = await openWallet(new MockCore({ pqUnindexed: true }));
    const vm = new HomeVm(core); await vm.attach(); await vm.sync();
    expect(vm.state.pqNote).toBe("post-quantum addresses not looked up");
  });
  it("a history still to be read once more is said, and no longer once it was", async () => {
    for (const historyNote of ["checking", ""]) {
      const vm = new HomeVm(await openWallet(new MockCore({ historyNote }))); await vm.attach(); await vm.sync();
      expect(vm.state.historyNote).toBe(historyNote);
    }
  });
});

describe("send", () => {
  it("YED: preview carries the node's verdict; confirm is the only broadcast", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yed");
    await vm.setTo("ye1Recipient000000000000000000000000"); vm.state.amount = "25.00";
    await vm.preview(); expect(vm.state.yed?.verdict).toContain("ok"); expect(core.broadcasts).toHaveLength(0);
    await vm.confirm(); expect(vm.state.txid).toHaveLength(64); expect(core.broadcasts).toHaveLength(1);
  });
  it("YED: an unusual fee shows its note and needs its own step before confirm passes the ack (review YEW-REVIEW-5 L4)", async () => {
    const core = await openWallet(); core.unusualYedFee = "Unusual fee: 2 YEC, 5.0× the usual."; const vm = new SendVm(core, "yed");
    await vm.setTo("ye1Recipient000000000000000000000000"); vm.state.amount = "25.00";
    await vm.preview(); expect(vm.feeNote).toContain("Unusual fee"); expect(vm.state.feeAccepted).toBe(false);
    await vm.confirm(); expect(vm.state.error).toContain("Pay this fee"); expect(core.broadcasts).toHaveLength(0);
    vm.acceptFee(); await vm.confirm(); expect(vm.state.error).toBe(""); expect(core.broadcasts).toHaveLength(1);
  });
  it("YED to a private address is refused before the core is asked", async () => {
    const vm = new SendVm(await openWallet(), "yed");
    await vm.setTo("ys1qprivaterecipient00000000000000000000"); vm.state.amount = "1";
    await vm.preview(); expect(vm.state.error).toContain("public address"); expect(vm.state.yed).toBeNull();
  });
  it("YEC: a memo only for ys1…, the reveal warning when private pays a public address", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yec");
    await vm.setTo("s1PublicRecipient0000000000000000000"); vm.state.amount = "0.5"; vm.state.memo = "hi";
    await vm.preview(); expect(vm.state.error).toContain("private (ys1…) recipient");
    vm.state.memo = ""; await vm.preview(); expect(vm.state.errorKind).toBe("params"); // privacy first: the proving files are needed
    await core.fetch_params(() => {}); await vm.preview(); expect(vm.state.yec?.revealsShielded).toBe(true); expect(vm.state.yec?.funding).toBe("shielded");
    await vm.setTo("ys1qprivaterecipient00000000000000000000"); vm.state.memo = "thanks"; vm.reset();
    await vm.preview(); expect(vm.state.yec?.revealsShielded).toBe(false); expect(vm.state.error).toBe("");
  });
  it("a gate refusal is shown with its kind", async () => {
    const vm = new SendVm(await openWallet(), "yed"); vm.state.yed = { previewId: "stale" } as unknown as import("../src/core").YedPreview;
    await vm.confirm(); expect(vm.state.errorKind).toBe("gate"); expect(vm.state.txid).toBe("");
  });
  it("From a post-quantum address (beta2 D-8): the preview shows fee, size and \"not measured\" signing; confirm is the only broadcast", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yec");
    await vm.loadSources(); expect(vm.state.sources.map((x) => x.schemeName)).toEqual(["FN-DSA-512", "SLH-DSA-SHA2-128s"]);
    vm.setFrom(vm.state.sources[1].address);
    await vm.setTo("rqf1RecipientFalcon00000000000000000000000000000000000"); vm.state.amount = "0.1";
    await vm.preview(); expect(vm.state.error).toBe(""); expect(vm.state.pq?.schemeName).toBe("SLH-DSA-SHA2-128s");
    expect(vm.state.pq?.signMillis).toBeNull(); expect(vm.state.pq?.sizeBytes).toBeGreaterThan(8000); expect(core.broadcasts).toHaveLength(0);
    await vm.confirm(); expect(vm.state.txid).toHaveLength(64); expect(core.broadcasts).toHaveLength(1); expect(vm.state.pq).toBeNull();
  });
  it("a post-quantum source to ys1… and private → post-quantum are named unavailable, never sent (browser build)", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yec");
    await vm.loadSources(); expect(vm.unavailableReason("private_to_pq")).toContain("only the app");
    vm.setFrom(vm.state.sources[0].address);
    await vm.setTo("ys1qprivaterecipient00000000000000000000"); expect(vm.blockedReason).toContain("only the app");
    vm.state.amount = "0.1"; await vm.preview(); expect(vm.state.errorKind).toBe("unsupported"); expect(vm.state.pq).toBeNull(); expect(core.broadcasts).toHaveLength(0);
    vm.setFrom(""); expect(vm.blockedReason).toBeNull(); expect(vm.toPrivate).toBe(true);
  });
  it("a post-quantum send's unusual fee needs its own step (the ack goes back only after it)", async () => {
    const core = await openWallet(); core.unusualPqFee = "Unusual fee: 0.84 YEC, 4.0× the usual."; const vm = new SendVm(core, "yec");
    await vm.loadSources(); vm.setFrom(vm.state.sources[0].address);
    await vm.setTo("s1PublicRecipient0000000000000000000"); vm.state.amount = "0.1"; await vm.preview();
    expect(vm.feeNote).toContain("Unusual fee"); await vm.confirm(); expect(vm.state.error).toContain("Pay this fee"); expect(core.broadcasts).toHaveLength(0);
    vm.acceptFee(); await vm.confirm(); expect(vm.state.error).toBe(""); expect(core.broadcasts).toHaveLength(1);
  });
  it("a fee flagged only for a low server price is a price check, and still needs its own step (yew#37 review)", async () => {
    const note = "Low YEC price: your server reports a YEC price of $0.1000 per YEC, less than half the $0.5000 per YEC this wallet has seen over the last 30 days. Fees are set in dollars, so at that price this one is 0.575 YEC (about $0.06) instead of about 0.115 YEC.";
    expect(unusualFeeTitle(note)).toBe("YEC price check"); expect(unusualFeeTitle("Unusual fee: 0.84 YEC, 4.0× the usual.")).toBe("Unusual fee");
    const core = await openWallet(); core.unusualPqFee = note; const vm = new SendVm(core, "yec");
    await vm.loadSources(); vm.setFrom(vm.state.sources[0].address);
    await vm.setTo("s1PublicRecipient0000000000000000000"); vm.state.amount = "0.1"; await vm.preview();
    expect(vm.feeNote).not.toContain("×"); await vm.confirm(); expect(vm.state.error).toContain("Pay this fee"); expect(core.broadcasts).toHaveLength(0);
    vm.acceptFee(); await vm.confirm(); expect(vm.state.error).toBe(""); expect(core.broadcasts).toHaveLength(1);
  });
  it("post-quantum forms are asset-bound (D-Q-20/D-Q-21)", async () => {
    expect(destinationMismatch("yec", "pq")).toContain("YED address"); expect(destinationMismatch("yed", "pq_yec")).toContain("receives YEC");
    const vm = new SendVm(await openWallet(), "yec");
    await vm.setTo("yrf1FalconHolder0000000000000000000000000000000000000"); vm.state.amount = "0.1";
    await vm.preview(); expect(vm.state.error).toContain("sqf… or sqs…"); expect(vm.state.yec).toBeNull();
  });
  it("move: shield needs the params", async () => {
    const core = await openWallet(); const vm = new SendVm(core, "yec");
    await vm.movePreview("to_private", "1"); expect(vm.state.errorKind).toBe("params");
    await core.fetch_params(() => {}); await vm.movePreview("to_private", "1"); expect(vm.state.move?.fee).toBe("1000");
  });
});

describe("receive / history / settings", () => {
  it("five address kinds, each under its own tab, and a fresh private one", async () => {
    const vm = new ReceiveVm(await openWallet(), () => "regtest");
    await vm.show("shielded"); expect(vm.shown.startsWith("yregtestsapling1")).toBe(true);
    await vm.show("yed"); expect(vm.shown.startsWith("yrf")).toBe(true);
    await vm.show("transparent"); expect(vm.shown.startsWith("sm")).toBe(true);
    await vm.show("pq_falcon"); expect(vm.shown.startsWith("rqf")).toBe(true);
    await vm.show("pq_slh"); expect(vm.shown.startsWith("rqs")).toBe(true);
    await vm.show("shielded");
    const a = vm.state.address; const f = vm.fresh();
    expect(vm.shown).toBe(""); expect(vm.state.loading).toBe(true); // the old private address leaves at once
    await f; expect(vm.state.kind).toBe("shielded"); expect(vm.shown).not.toBe(a); expect(vm.shown.startsWith("yregtestsapling1")).toBe(true);
    vm.show("transparent"); await vm.show("shielded"); expect(vm.shown).not.toBe(a); // the fresh one is kept
  });
  it("history pages and memos", async () => {
    const vm = new HistoryVm(await openWallet()); await vm.load(0);
    expect(vm.state.rows).toHaveLength(4); expect(vm.state.rows[0].memo).toBe("thanks for lunch");
    await vm.more(); expect(vm.state.more).toBe(false);
  });
  it("params fetch with progress, export WIF, forget", async () => {
    const core = await openWallet(); const ks = new FakeKeystore(); const vm = new SettingsVm(core, ks);
    await vm.loadParams(); expect(vm.state.params?.present).toBe(false);
    const seen: number[] = []; vm.subscribe(() => { if (vm.state.fetching) seen.push(vm.state.fetching.bytesDone); });
    await vm.fetchParams(); expect(seen.length).toBeGreaterThan(0); expect(vm.state.params?.present).toBe(true); expect(vm.state.fetching).toBeNull();
    await vm.exportWif("nope"); expect(vm.state.error).toContain("invalid"); await vm.exportWif("smMockTransparentAddress000000000000"); expect(vm.state.wif.startsWith("c")).toBe(true); expect(vm.state.wifFor).toBe("smMockTransparentAddress000000000000");
    await vm.forget({ birthday: 1, serverUrl: "", network: "regtest", createdAt: 0 }); expect(ks.forgotten).toBe(true); expect((await core.status()).server).toBeNull();
    expect(await core.stores()).toEqual([]); // the store's files went with the seed
  });
});

describe("yellowback", () => {
  it("mint: availability → estimate → start → confirm the carrier (mintId) → finish staged → confirm opens a vault", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    await vm.load(); expect(vm.state.vaults).toHaveLength(1);
    await vm.loadAvailability(); expect(vm.state.availability?.allowed).toBe(true);
    await vm.estimate("abc", 100); expect(vm.state.error).toContain("dollars");
    await vm.estimate("100", 100); expect(vm.state.estimate?.termClass).toBe("A"); expect(vm.state.estimate?.collateralZat).toBe("57692307692");
    await vm.mintStart(); expect(vm.state.mint?.previewId).toBeTruthy(); expect(vm.state.mintId).toBeNull(); expect(core.broadcasts).toHaveLength(0);
    await vm.mintConfirm(); expect(core.broadcasts).toHaveLength(1); expect(vm.state.mintId).toBeGreaterThan(0);
    expect(vm.state.step?.mintId).toBe(vm.state.mintId); expect(vm.state.mintStatus?.inProgress).toBe(true); // the MINT is staged, not sent
    await vm.mintStepConfirm(); expect(core.broadcasts).toHaveLength(2); expect(vm.state.mintStatus?.state).toBe("DONE"); expect(vm.state.mintStatus?.inProgress).toBe(false);
    await vm.load(); expect(vm.state.vaults).toHaveLength(2);
  });
  it("mint \"Fund from\" a post-quantum address (beta2 D-3): the estimate names the source and its carrier fee; start passes only the core's estimate id", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    await vm.loadSources(); expect(vm.unavailableReason("mint_from_private")).toContain("only the app");
    const src = vm.state.sources[0]; vm.setFrom(src.address);
    await vm.estimate("1", 100); const e = vm.state.estimate!; expect(e.from).toBe(src.address); expect(e.carrierFeeZat).toBe("20000"); expect(e.availableZat).toBe(src.balanceZat);
    await vm.mintStart(); const st = core.lastMintStart!; expect(st.args).toBe(2); expect(Object.keys(st.acks ?? {})).toEqual(["acceptUnusualCarrierFee"]);
    expect(st.estimate.estimateId).toBe(e.estimateId); expect(st.estimate.from).toBe(src.address); expect(st.estimate.carrierFeeZat).toBe("20000");
    expect(core.broadcasts).toHaveLength(0);
  });
  it("mint start: an estimate id the core did not issue is refused (review YEW-REVIEW-10 L2)", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    await expect(core.mint_start("e999")).rejects.toThrow(/^invalid: This estimate is no longer valid/);
    await vm.estimate("1", 100); (vm as unknown as { set(p: object): void }).set({ estimate: { ...vm.state.estimate!, estimateId: "forged", carrierFeeZat: "99999999" } });
    await vm.mintStart(); expect(vm.state.error).toContain("no longer valid"); expect(vm.state.mint).toBeNull(); expect(core.lastMintStart).toBeUndefined();
  });
  it("mint finish: a fee above what the start accepted is asked for, then confirmed with the new ack (review YEW-REVIEW-5 M2, L4)", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    await vm.estimate("100", 100); await vm.mintStart(); await vm.mintConfirm();
    core.finishFeeAck = `accept-unusual-fee:50000000:row:${vm.state.mintId}`;
    await vm.mintStepConfirm(); expect(core.broadcasts).toHaveLength(1); expect(vm.state.error).toBe("");
    expect(vm.state.finishFee?.ack).toBe(core.finishFeeAck); expect(vm.state.finishFee?.note).toContain("You accepted 0.1 YEC");
    await vm.acceptFinishFee(); expect(vm.state.error).toContain("Pay this fee"); expect(core.broadcasts).toHaveLength(1);
    vm.acceptFee(); await vm.acceptFinishFee(); expect(core.broadcasts).toHaveLength(2); expect(vm.state.mintStatus?.state).toBe("DONE");
  });
  it("redeem: preview shows the burn and the collateral returned; confirm closes the vault", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core); await vm.load();
    const v = vm.state.vaults[0]; await vm.redeemPreview(v.vaultTxid);
    expect(vm.state.redeem?.burnCents).toBe(v.cents); expect(vm.state.redeem?.collateralZat).toBe(v.collateralZat);
    await vm.confirm(); expect(vm.state.txid).toHaveLength(64); expect(vm.state.vaults[0].open).toBe(false);
  });
  it("claimable: list, preview with the bounds the confirm holds the server to, confirm", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    await vm.loadClaimable(); expect(vm.state.claimable).toHaveLength(1);
    await vm.claimPreview(vm.state.claimable[0].vaultTxid); expect(vm.state.claim?.minOutZat).toBe("119900000"); expect(vm.state.claim?.maxBurnCents).toBe("5000");
    await vm.confirm(); expect(core.broadcasts).toHaveLength(1);
  });
  it("the Mint screen's gate follows the syncs: \"Waiting for a price\" becomes open without a reload (real-stack run WEB-FIX)", async () => {
    const core = await openWallet(); const vm = new YellowbackVm(core);
    const open = await core.mint_availability();
    const waiting = { ...open, allowed: false, reason: "Waiting for a price: the attestors have not published a YEC price the network can mint at yet." };
    let next = waiting; core.mint_availability = async () => next;
    vm.onSynced(); await new Promise((r) => setTimeout(r, 0)); expect(vm.state.availability).toBeNull(); // the screen was never opened: nothing asked
    await vm.loadAvailability(); expect(vm.state.availability?.allowed).toBe(false); expect(vm.state.availability?.reason).toContain("Waiting for a price");
    next = open; vm.onSynced(); await new Promise((r) => setTimeout(r, 0));
    expect(vm.state.availability?.allowed).toBe(true); expect(vm.state.availability?.reason).toBe("");
    core.mint_availability = async () => { throw new Error("network: down"); };
    vm.onSynced(); await new Promise((r) => setTimeout(r, 0)); expect(vm.state.availability?.allowed).toBe(true); expect(vm.state.error).toBe("");
  });
  it("busy: a second call while one is in progress rejects", async () => {
    const core = new MockCore({ delayMs: 20 }); await core.open(MOCK_SEED, 0, "http://x", "regtest");
    const a = core.vaults(); await expect(core.balances()).rejects.toThrow("busy"); await a;
  });
});

describe("serialized core", () => {
  it("queues concurrent calls instead of surfacing busy", async () => {
    const { serialized } = await import("../src/core");
    const core = serialized(new MockCore({ delayMs: 20 })); await core.open(MOCK_SEED, 0, "http://x", "regtest");
    const [a, b] = await Promise.all([core.vaults(), core.balances()]); expect(a).toHaveLength(1); expect(b.yedCents).toBe("12500");
  });
});

describe("real-stack run WEB-REAL (2026-11-12)", () => {
  it("refused fee terms: the FN-DSA and YED balances say why instead of 0 (LOW-5)", () => {
    const t = termsRefusedText("inconsistent-server: plain.zatPerKB 800000");
    expect(t).toContain("cannot be computed"); expect(t).toContain("inconsistent-server");
  });
  it("labels name the prefixes of the network in use (LOW-4): rqs…/rqf… on regtest, tqs…/tqf… on testnet", () => {
    expect(localize("PQ · SLH-DSA (sqs…)", "regtest")).toBe("PQ · SLH-DSA (rqs…)");
    expect(localize("ys1… (private), s…, sqf… or sqs… address", "testnet")).toBe("ytestsapling1… (private), s…, tqf… or tqs… address");
    expect(localize("post-quantum YED address (ybf…/ybs…) … a yb… address", "regtest")).toBe("post-quantum YED address (yrf…/yrs…) … a yr… address");
    expect(localize("sqf… sqs…", "mainnet")).toBe("sqf… sqs…");
    setNetwork("regtest");
    try { expect(destinationMismatch("yed", "pq_yec")).toBe("This is a post-quantum YEC address (rqf…/rqs…): it receives YEC, not YED. Ask for a yr… address."); }
    finally { setNetwork("mainnet"); }
  });
  it("a restore with birthday 0 (\"scan everything\") reaches the core as height 1, never 0 (the core's new-seed tip start)", () => {
    const vm = new OnboardingVm(new MockCore(), new FakeKeystore());
    vm.startRestore(); vm.restore(MOCK_SEED, 0); expect(vm.state.step).toBe("server"); expect(vm.state.birthday).toBe(1);
    vm.restore(MOCK_SEED, 2500); expect(vm.state.birthday).toBe(2500);
  });
  it("a private send's message does not outlive it: the form clears after confirm, and a hidden message goes with its field", async () => {
    const core = await openWallet(); await core.fetch_params(() => {}); const vm = new SendVm(core, "yec");
    await vm.setTo("ys1qprivaterecipient00000000000000000000"); vm.state.amount = "0.1"; vm.state.memo = "hello";
    await vm.preview(); expect(vm.state.error).toBe(""); await vm.confirm(); expect(vm.state.txid).not.toBe("");
    expect(vm.state.memo).toBe(""); expect(vm.state.to).toBe(""); expect(vm.state.amount).toBe("");
    vm.reset(); await vm.setTo("ys1qprivaterecipient00000000000000000000"); vm.state.memo = "typed, then the address changed";
    await vm.setTo("s1PublicRecipient0000000000000000000"); expect(vm.state.memo).toBe(""); vm.state.amount = "0.1";
    await vm.preview(); expect(vm.state.error).not.toContain("needs a private");
  });
});
