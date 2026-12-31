// @vitest-environment jsdom
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The app's yew #129, #130 and #132 in the browser: released vault coins are spent by Send (no move flow),
// the shared-address steps and check code, lock / auto-lock, the network switch and its badge.
import { readFileSync } from "node:fs";
import { cwd } from "node:process";
import { describe, expect, it } from "vitest";
import { MOCK_CHECK_CODE, MOCK_COSIGNER, MOCK_MULTISIG, MOCK_OTHER_KEYS, MOCK_SEED, MockCore } from "../src/mock";
import type { MultisigDraftInfo } from "../src/core";
import { MultisigVm, paymentStatus, paymentStep } from "../src/vm/multisig";
import { renderMultisig } from "../src/screens/multisig";
import { NO_KEY_HELP, SHARED_STEPS, TEST_FIRST } from "../src/plain";
import { AUTO_LOCK_CHOICES, AutoLock, type Clock, autoLockSecondsOf } from "../src/vm/lock";
import { SettingsVm } from "../src/vm/settings";
import { renderSettings } from "../src/screens/settings";
import { NetworkVm, offeredNetworks, type SwitchKeystore } from "../src/vm/network";
import type { WalletMeta } from "../src/keystore";
import { networkBadge, setNetwork } from "../src/prefixes";
import { HomeVm } from "../src/vm/home";
import { renderHome } from "../src/screens/home";
import { SendVm } from "../src/vm/send";

const SERVER = "http://localhost:8080";
async function opened(core = new MockCore()) { await core.open(MOCK_SEED, 0, SERVER, "regtest"); return core; }
const flush = () => new Promise((r) => setTimeout(r, 0));
const ticks = (vm: MultisigVm) => { vm.check("code", true); vm.check("count", true); vm.check("needed", true); };
async function made(core: MockCore) {
  const vm = new MultisigVm(core); await vm.load();
  await vm.addMyKey(); vm.addKey(MOCK_OTHER_KEYS[0]); vm.addKey(MOCK_OTHER_KEYS[1]);
  await vm.create("family");
  return vm;
}

describe("#129: vault releases pay post-quantum keys; Send spends them", () => {
  it("no screen offers to move post-quantum coins back to the wallet", () => {
    const dir = `${cwd()}/src`;
    const files = ["main.ts", "core.ts", "plain.ts", "screens/home.ts", "screens/send.ts", "screens/yellowback.ts", "screens/settings.ts", "vm/home.ts", "vm/send.ts", "vm/yellowback.ts", "vm/features.ts"];
    for (const f of files) {
      const t = readFileSync(`${dir}/${f}`, "utf8");
      expect(t, f).not.toMatch(/move to (your )?wallet|tap to move|pq_move|release_preview/i);
    }
  });

  it("an owner residual or a claim's release at an SLH-DSA or Falcon key is a Send source", async () => {
    const core = await opened();
    core.pqSourceRows = [
      { address: "rqs1MockResidual00000000000000000000000000000000000", scheme: 2, schemeName: "SLH-DSA-SHA2-128s", balanceZat: "40000000" },
      { address: "rqf1MockRelease000000000000000000000000000000000000", scheme: 1, schemeName: "FN-DSA-512", balanceZat: "25000000" },
    ];
    const vm = new SendVm(core, "yec"); await vm.loadSources();
    expect(vm.state.sources.map((x) => x.balanceZat)).toEqual(["40000000", "25000000"]);
    vm.setFrom(core.pqSourceRows[0].address); expect(vm.state.from).toBe(core.pqSourceRows[0].address);
  });
});

describe("#130: shared addresses", () => {
  it("the list: how it works in five steps, then set up, show my key code, join and watch apart", async () => {
    const core = await opened(); const vm = new MultisigVm(core); const root = document.createElement("div");
    renderMultisig(root, vm); await flush(); await flush();
    expect(root.querySelectorAll('[data-ms="how"] li')).toHaveLength(5);
    expect(root.textContent).toContain(SHARED_STEPS[1]);
    expect([...root.querySelectorAll("[data-ms-choice]")].map((e) => e.getAttribute("data-ms-choice"))).toEqual(["create", "join", "watch"]);
    expect(root.textContent).not.toMatch(/co-signer/i);
    expect(root.textContent).toContain("Show my key code");
  });

  it("my key code is the same on every tap (multisig_my_key), never a new key per tap", async () => {
    const core = await opened(); const vm = new MultisigVm(core); await vm.load();
    let newKeys = 0; const nk = core.multisig_new_key.bind(core); core.multisig_new_key = () => { newKeys++; return nk(); };
    await vm.myKey(); const a = vm.state.key!.address; await vm.myKey();
    expect(vm.state.key!.address).toBe(a); expect(a).toBe(MOCK_COSIGNER); expect(newKeys).toBe(0);
    await vm.addMyKey(); expect(vm.state.keys).toEqual([MOCK_COSIGNER]); expect(newKeys).toBe(0);
  });

  it("the check code in five groups and three confirmations before the account file and the address", async () => {
    const core = await opened(); const vm = await made(core); const root = document.createElement("div");
    renderMultisig(root, vm); await flush();
    const code = root.querySelector('[data-ms="code"]')!.textContent!;
    expect(code).toBe(MOCK_CHECK_CODE); expect(code.split("-")).toHaveLength(5);
    expect(root.textContent).toContain("We are 3 people, one key each. This address has 3 keys.");
    expect(root.textContent).toContain("We agreed that 2 of us must sign a payment.");
    const save = () => root.querySelector<HTMLButtonElement>('[data-ms="save"]')!;
    expect(save().disabled).toBe(true);
    vm.check("code", true); vm.check("count", true); expect(save().disabled).toBe(true);
    let offered = ""; await vm.saveFile((t) => { offered = t; }); expect(offered).toBe("");
    vm.check("needed", true); expect(save().disabled).toBe(false);
    await vm.saveFile((t) => { offered = t; });
    expect(offered).not.toBe(""); expect(root.querySelector('[data-ms="address"]')?.textContent).toBe(MOCK_MULTISIG);
    expect(root.querySelector('[data-ms="code"]')?.textContent).toBe(MOCK_CHECK_CODE);      // kept on the address screen
    expect(root.querySelector('[data-ms-key="0"]')?.textContent).toContain("· yours");
    expect(root.querySelector('[data-ms-key="1"]')?.textContent).not.toContain("yours");
  });

  it("the small test payment hint while the balance is 0", async () => {
    const core = await opened(); const vm = await made(core); ticks(vm); await vm.saveFile(() => {});
    const root = document.createElement("div"); renderMultisig(root, vm); await flush();
    expect(root.querySelector('[data-ms="test-first"]')).toBeNull();               // 3 YEC there
    vm.set({ account: { ...vm.state.account!, balanceZat: "0" } });
    expect(root.querySelector('[data-ms="test-first"]')?.textContent).toBe(TEST_FIRST);
  });

  it("a file without this wallet's key is refused with what to do; Watch is its own path", async () => {
    const core = await opened(); const vm = new MultisigVm(core); await vm.load();
    const root = document.createElement("div"); renderMultisig(root, vm); await flush();
    vm.setEntry("join");
    await vm.join('yew-mock-account:{"keys":[]}', "", false);
    expect(root.querySelector('[data-ms="no-key-help"]')?.textContent).toBe(NO_KEY_HELP);
    vm.setEntry("watch");
    expect(root.querySelector("h2")?.textContent).toBe("Watch a shared address");
    await vm.join('yew-mock-account:{"keys":[]}', "", true);
    expect(vm.state.account?.ownKey).toBeNull();
    expect(root.querySelector('[data-ms="role"]')?.textContent).toBe("View only: this wallet has no key here and cannot sign.");
  });

  it("one status line with the next step for each state of a payment", () => {
    const d = (signed: number, checked = true): MultisigDraftInfo => ({ id: "", text: "", from: "", inputs: [], outputs: [], feeZat: "0", expiryHeight: 0, signed, needed: 2, signers: [], invalidSigners: [], checked, complete: signed >= 2, notes: [], unusualFeeAck: null, feeNote: null });
    const line = (x: MultisigDraftInfo, o: { signedHere: boolean; viewOnly: boolean; sent?: boolean }) => paymentStatus(x, paymentStep(x, o));
    expect(line(d(0), { signedHere: false, viewOnly: false })).toBe("0 of 2 signed. Your turn: read the payment above, then tap Sign.");
    expect(line(d(1), { signedHere: true, viewOnly: false })).toBe("1 of 2 signed, 1 more needed. Copy the payment and send it to a key holder who has not signed yet.");
    expect(line(d(1), { signedHere: false, viewOnly: true })).toBe("1 of 2 signed, 1 more needed. This wallet is view only: send the payment to a key holder to sign.");
    expect(line(d(2), { signedHere: false, viewOnly: false })).toBe("2 of 2 signed. Ready: tap Send.");
    expect(line(d(0, false), { signedHere: false, viewOnly: false })).toContain("could not be checked");
    expect(line(d(2), { signedHere: false, viewOnly: false, sent: true })).toBe("Sent. Nothing more to do.");
  });

  it("start, sign and pass on on one screen; open several copies, put together, send", async () => {
    const core = await opened(); const vm = await made(core); ticks(vm); await vm.saveFile(() => {});
    const root = document.createElement("div"); renderMultisig(root, vm); await flush();
    await vm.newPayment("smMockRecipient00000000000000000000", "100000000", 1152);
    expect(root.querySelector('[data-ms="status"]')?.textContent).toContain("Your turn");
    await vm.sign();
    expect(root.querySelector('[data-ms="status"]')?.textContent).toBe("1 of 2 signed, 1 more needed. Copy the payment and send it to a key holder who has not signed yet.");
    const mine = vm.state.draft!.text, theirs = mine.replace(MOCK_COSIGNER, MOCK_OTHER_KEYS[0]);
    await vm.openPayment([mine, "", theirs]);
    expect(vm.state.draft!.checked).toBe(true);
    expect(root.querySelector('[data-ms="status"]')?.textContent).toBe("2 of 2 signed. Ready: tap Send.");
    await vm.send();
    expect(root.querySelector('[data-ms="status"]')?.textContent).toBe("Sent. Nothing more to do.");
    await vm.openPayment(["  "]); expect(vm.state.error).toBe("Paste the payment first.");
  });
});

/** A clock the test moves; its timers run when it passes their time (or never, as a paused tab's). */
function fakeClock() {
  let t = 0; const timers = new Map<number, { at: number; f: () => void }>(); let id = 0;
  const clock: Clock = { now: () => t, setTimeout: (f, ms) => { timers.set(++id, { at: t + ms, f }); return id; }, clearTimeout: (x) => { timers.delete(x as number); } };
  const advance = (ms: number, runTimers = true) => { t += ms; if (runTimers) for (const [k, v] of [...timers]) if (v.at <= t) { timers.delete(k); v.f(); } };
  return { clock, advance };
}

describe("#132: lock and auto-lock", () => {
  it("locks after the grace period hidden (default 1 minute), not before", () => {
    const { clock, advance } = fakeClock(); let locks = 0;
    const al = new AutoLock(() => locks++, clock); al.arm(true);
    expect(al.seconds).toBe(60);
    al.hidden(); advance(59_000); expect(locks).toBe(0);
    al.visible(); advance(120_000); expect(locks).toBe(0);           // back in time: nothing
    al.hidden(); advance(60_000); expect(locks).toBe(1);
    al.hidden(); advance(600_000); expect(locks).toBe(1);            // locked: nothing left to lock
  });

  it("a paused tab locks on return; Immediately locks on hide; not while no wallet is open", () => {
    const { clock, advance } = fakeClock(); let locks = 0;
    const al = new AutoLock(() => locks++, clock);
    al.hidden(); advance(3_600_000); al.visible(); expect(locks).toBe(0);
    al.arm(true); al.seconds = 300;
    al.hidden(); advance(400_000, false); expect(locks).toBe(0); al.visible(); expect(locks).toBe(1);
    al.arm(true); al.seconds = 0; al.hidden(); expect(locks).toBe(1 + 1);
  });

  it("Settings: the four choices, kept in the wallet's record, 1 minute by default", async () => {
    const kept: Partial<WalletMeta>[] = []; let told = -1;
    const core = await opened(); const vm = new SettingsVm(core, { forget: async () => {}, updateMeta: async (p) => { kept.push(p); } });
    vm.onAutoLock = (s) => { told = s; };
    expect(AUTO_LOCK_CHOICES.map((c) => c.label)).toEqual(["Immediately", "1 minute", "5 minutes", "15 minutes"]);
    vm.restoreAutoLock(undefined); expect(vm.state.autoLockSeconds).toBe(60); expect(told).toBe(60);
    expect(autoLockSecondsOf(42)).toBe(60);
    await vm.setAutoLock(900); expect(kept).toEqual([{ autoLockSeconds: 900 }]); expect(told).toBe(900);
    setNetwork("regtest");
    const root = document.createElement("div");
    renderSettings(root, vm, { birthday: 1, serverUrl: SERVER, network: "regtest", createdAt: 0 }, "mock", () => {});
    expect(root.querySelector<HTMLSelectElement>("[data-autolock]")!.value).toBe("900");
    expect(root.querySelector('[data-go="switch"]')).not.toBeNull();
    const hosted = document.createElement("div");
    renderSettings(hosted, vm, { birthday: 1, serverUrl: SERVER, network: "testnet", createdAt: 0 }, "mock", () => {}, "https://fastnet-lightwallet.ycash.team");
    expect(hosted.querySelector('[data-go="switch"]')).toBeNull();          // a hosted build reaches its one server only
  });

  it("the top bar has a Lock button; the Settings Lock and auto-lock go through the same lock", () => {
    const main = readFileSync(`${cwd()}/src/main.ts`, "utf8");
    expect(main).toContain('"data-lock": "top"');
    expect(main).toMatch(/new AutoLock\(\(\) => \{ void lockNow\(\); \}\)/);
    expect(main).toMatch(/renderSettings\(body, settings, meta, version, \(\) => \{ void lockNow\(\); \}/);
    expect(main).toContain('document.addEventListener("visibilitychange"');
    // the screens and dialogs close first, then the core drops the keys
    const lock = main.slice(main.indexOf("const lockNow"), main.indexOf("const thirdTab"));
    expect(lock.indexOf("clear(app)")).toBeLessThan(lock.indexOf("settings.lock()"));
    expect(lock).toContain('dialog[open]');
  });

  it("the third tab going away while its screen is open goes back to Home", () => {
    const main = readFileSync(`${cwd()}/src/main.ts`, "utf8");
    expect(main).toMatch(/thirdTab\(\) === null && YB_ROUTES\.includes\(currentRoute\(\)\.name\)\) \{ go\("home"\)/);
  });
});

/** The keystore's record in memory: the seed under a passphrase, the meta beside it. */
function memKeystore(meta: WalletMeta, pass = "correct horse"): SwitchKeystore & { meta: WalletMeta } {
  const ks = {
    meta,
    async unlockSeed(u: { method: string; passphrase?: string }) { if (u.method !== "passphrase" || u.passphrase !== pass) throw new Error("invalid: wrong passphrase or passkey"); return { seedWords: MOCK_SEED, meta: { ...ks.meta } }; },
    async walletMeta() { return { ...ks.meta }; },
    async updateMeta(p: Partial<WalletMeta>) { ks.meta = { ...ks.meta, ...p }; },
  };
  return ks;
}

describe("#132: one wallet per network", () => {
  const start: WalletMeta = { birthday: 7, serverUrl: SERVER, network: "regtest", createdAt: 0 };

  it("offers Mainnet and Testnet, Regtest in a dev build or while it is open; the badge off mainnet", () => {
    expect(offeredNetworks("mainnet", false)).toEqual(["mainnet", "testnet"]);
    expect(offeredNetworks("regtest", false)).toEqual(["mainnet", "testnet", "regtest"]);
    expect([networkBadge("mainnet"), networkBadge("testnet"), networkBadge("regtest")]).toEqual([null, "Testnet", "Regtest"]);
  });

  it("first switch: from the server's tip unless a block is given, then back to the saved wallet", async () => {
    const core = await opened(); const ks = memKeystore({ ...start }); const seen: string[] = [];
    const tip = await core.latest_height(SERVER, "regtest");
    const opens: unknown[][] = []; const o = core.open.bind(core); core.open = (...a: Parameters<MockCore["open"]>) => { opens.push(a); return o(...a); };
    const vm = new NetworkVm(core, ks, (n) => (n === "testnet" ? "https://fastnet-lightwallet.ycash.team" : ""), async (ok) => { seen.push(`${ok}:${vm.state.progress}`); });
    await vm.load();
    vm.choose("testnet"); expect(vm.firstTime).toBe(true); expect(vm.state.server).toBe("https://fastnet-lightwallet.ycash.team");
    expect(await vm.switchTo({ method: "passphrase", passphrase: "wrong" })).toBe(false);
    expect(vm.state.error).toContain("wrong passphrase"); expect(opens).toHaveLength(0);
    const p = vm.switchTo({ method: "passphrase", passphrase: "correct horse" });
    expect(vm.state.progress).toBe("Switching to Testnet…");
    expect(await p).toBe(true);
    expect(opens[0]).toEqual([MOCK_SEED, tip, "https://fastnet-lightwallet.ycash.team", "testnet"]);
    expect(ks.meta).toMatchObject({ network: "testnet", serverUrl: "https://fastnet-lightwallet.ycash.team", birthday: tip, profiles: { regtest: { serverUrl: SERVER, birthday: 7 } } });
    expect(JSON.stringify(ks.meta)).not.toContain(MOCK_SEED);            // the seed is in no new place
    expect(seen).toEqual(["true:"]);
    await vm.load(); vm.choose("regtest"); expect(vm.firstTime).toBe(false);
    expect(await vm.switchTo({ method: "passphrase", passphrase: "correct horse" })).toBe(true);
    expect(opens[1]).toEqual([MOCK_SEED, 7, SERVER, "regtest"]);
    expect(ks.meta).toMatchObject({ network: "regtest", birthday: 7, profiles: { testnet: { birthday: tip } } });
    expect(ks.meta.profiles?.regtest).toBeUndefined();
    vm.choose("testnet"); vm.set({ birthday: "" });
    vm.choose("mainnet"); vm.set({ birthday: "1200" });
    expect(await vm.switchTo({ method: "passphrase", passphrase: "correct horse" })).toBe(false);   // no mainnet server in the dev loop
    expect(vm.state.error).toBe("Enter a server.");
    vm.set({ server: SERVER }); await vm.switchTo({ method: "passphrase", passphrase: "correct horse" });
    expect(opens[2]).toEqual([MOCK_SEED, 1200, SERVER, "mainnet"]);
  });

  it("a failed switch reopens the previous network's wallet and says why", async () => {
    const core = await opened(); const ks = memKeystore({ ...start }); const seen: boolean[] = [];
    const opens: string[] = []; const o = core.open.bind(core);
    core.open = (s: string, b: number, u: string, n?: string) => { opens.push(n ?? ""); return n === "testnet" ? Promise.reject(new Error("network: the server did not answer")) : o(s, b, u, n); };
    const vm = new NetworkVm(core, ks, () => SERVER, async (ok) => { seen.push(ok); });
    await vm.load(); vm.choose("testnet"); vm.set({ birthday: "5" });
    expect(await vm.switchTo({ method: "passphrase", passphrase: "correct horse" })).toBe(false);
    expect(opens).toEqual(["testnet", "regtest"]);
    expect(vm.state.error).toBe("network: the server did not answer"); expect(vm.state.progress).toBe("");
    expect(ks.meta).toEqual(start); expect(seen).toEqual([true]);
    expect((await core.status()).server).not.toBeNull();                   // open again
  });

  it("Home shows the Testnet badge, none on mainnet", async () => {
    const core = await opened(); const home = new HomeVm(core); await home.load();
    const root = document.createElement("div");
    setNetwork("testnet"); renderHome(root, home);
    expect(root.querySelector("[data-network-badge]")?.textContent).toBe("Testnet");
    setNetwork("mainnet"); home.set({});
    expect(root.querySelector("[data-network-badge]")).toBeNull();
    setNetwork("regtest");
  });
});
