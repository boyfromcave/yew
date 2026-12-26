// @vitest-environment jsdom
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// A post-quantum send the server refuses for its shared signature: the core signs it again, each coin by
// itself, keeps it under the same id and sends nothing (`rebuilt: …`). The page shows the rebuilt send with the
// new fee against the first and every amount that changed, and sends it only by a confirmation of its own that
// names that fee. Any other refusal is shown as it is. The send screen and the reward card, over MockCore, which
// holds the core's rules (web/core-wasm `take_pq`, `pq_send_refused`).
import { describe, expect, it } from "vitest";
import { MOCK_SEED, MockCore } from "../src/mock";
import { kindOf } from "../src/core";
import { formatYec } from "../src/format";
import { HomeVm } from "../src/vm/home";
import { SendVm } from "../src/vm/send";
import { renderHome } from "../src/screens/home";
import { pqRebuiltCard, renderSend } from "../src/screens/send";

const PQ = "rqfMockMiner000000000000000000000000000000000000000000";
const TO = "s1PublicRecipient0000000000000000000";

/** A core that records every confirmation call. */
class Recording extends MockCore {
  log: string[] = [];
  override confirm(id: string, ack?: string) { this.log.push(`confirm ${id}${ack ? ` ack=${ack}` : ""}`); return super.confirm(id, ack); }
  override pq_send_rebuilt(id: string) { this.log.push(`rebuilt ${id}`); return super.pq_send_rebuilt(id); }
  override confirm_rebuilt(id: string, feeZat: string, ack?: string) { this.log.push(`confirm_rebuilt ${id} fee=${feeZat}${ack ? ` ack=${ack}` : ""}`); return super.confirm_rebuilt(id, feeZat, ack); }
}
async function open() { const c = new Recording(); await c.open(MOCK_SEED, 0, "http://localhost:8080", "regtest"); return c; }
async function previewed(core: Recording) {
  const vm = new SendVm(core, "yec"); await vm.loadSources(); vm.setFrom(vm.state.sources[0].address);
  await vm.setTo(TO); vm.state.amount = "0.1"; await vm.preview(); expect(vm.state.error).toBe("");
  return vm;
}

describe("send: a refused shared signature", () => {
  it("is shown signed again; only a second confirmation at the new fee sends it, under the same id", async () => {
    const core = await open(); core.refusesShared = true; const vm = await previewed(core);
    const first = vm.state.pq!; const id = first.previewId;
    await vm.confirm();
    // nothing was sent, no error is shown in place of the notice, and the card is now the rebuilt send's
    expect(core.broadcasts).toHaveLength(0); expect(vm.state.txid).toBe(""); expect(vm.state.error).toBe("");
    expect(core.log).toEqual([`confirm ${id}`, `rebuilt ${id}`]);
    const r = vm.state.rebuilt!; expect(r).not.toBeNull();
    expect(vm.state.pq).toEqual(r.preview); expect(vm.previewId).toBe(id);
    expect(BigInt(r.preview.feeZat)).toBe(5n * BigInt(first.feeZat));
    expect([r.firstFeeZat, r.firstAmountZat, r.firstChangeZat]).toEqual([first.feeZat, first.amountZat, first.changeZat]);
    // the notice with the server's words, the new fee against the first, the change that changed, not the amount
    const card = pqRebuiltCard(r);
    expect(card.querySelector('[data-rebuilt="notice"]')?.textContent).toBe(r.notice);
    expect(r.notice).toContain("pq-shared-signature-not-yet");
    expect(card.querySelector('[data-rebuilt="fee"]')?.textContent).toMatch(/^Fee0\.001\d* YEC \(was 0\.0002\d* YEC\)$/);
    expect(card.querySelector('[data-rebuilt="change"]')?.textContent).toContain("(was");
    expect(card.querySelector('[data-rebuilt="amount"]')).toBeNull();
    // the second confirmation names the fee the card shows
    await vm.confirm();
    expect(core.log[2]).toBe(`confirm_rebuilt ${id} fee=${r.preview.feeZat}`);
    expect(core.broadcasts).toEqual([id]); expect(vm.state.txid).toHaveLength(64);
    expect(vm.state.rebuilt).toBeNull(); expect(vm.state.pq).toBeNull();
  });
  it("is not sent by the first confirmation's call, however often it is made, nor by another fee", async () => {
    const core = await open(); core.refusesShared = true; const vm = await previewed(core);
    const id = vm.state.pq!.previewId; const firstFee = vm.state.pq!.feeZat;
    await vm.confirm(); const r = vm.state.rebuilt!;
    // a page that lost the notice calls the first confirmation again: the core answers `rebuilt` again
    vm.state.rebuilt = null;
    await vm.confirm();
    expect(core.broadcasts).toHaveLength(0); expect(vm.state.rebuilt).toEqual(r);
    await expect(core.confirm(id)).rejects.toThrow(/^rebuilt: /);
    await expect(core.confirm_rebuilt(id, firstFee)).rejects.toThrow(/^rebuilt: /);
    expect(core.broadcasts).toHaveLength(0);
    // "Change" drops it: nothing is sent, and its id is not confirmed by the page again
    const calls = core.log.length; vm.reset();
    expect(vm.state.rebuilt).toBeNull(); expect(vm.state.pq).toBeNull();
    await vm.confirm(); expect(vm.state.error).toContain("nothing to confirm");
    expect(core.log).toHaveLength(calls); expect(core.broadcasts).toHaveLength(0);
  });
  it("with an unusual fee needs that fee's own step: the first one's acceptance is not taken over", async () => {
    const core = await open(); core.refusesShared = true;
    core.unusualPqFee = "Unusual fee: the first one."; core.unusualRebuiltFee = "Unusual fee: the rebuilt one.";
    const vm = await previewed(core); const id = vm.state.pq!.previewId; const firstAck = vm.feeAck!;
    vm.acceptFee(); await vm.confirm();
    expect(core.log).toEqual([`confirm ${id} ack=${firstAck}`, `rebuilt ${id}`]);
    const r = vm.state.rebuilt!; const ownAck = r.preview.unusualFeeAck!;
    expect(ownAck).not.toBe(firstAck); expect(vm.feeNote).toBe("Unusual fee: the rebuilt one."); expect(vm.state.feeAccepted).toBe(false);
    // the slider alone does not send it
    await vm.confirm(); expect(vm.state.error).toContain("Pay this fee"); expect(core.log).toHaveLength(2); expect(core.broadcasts).toHaveLength(0);
    // nor does the first acknowledgement
    await expect(core.confirm_rebuilt(id, r.preview.feeZat, firstAck)).rejects.toThrow(/^unusual-fee: /);
    vm.acceptFee(); await vm.confirm();
    expect(core.log.at(-1)).toBe(`confirm_rebuilt ${id} fee=${r.preview.feeZat} ack=${ownAck}`);
    expect(core.broadcasts).toEqual([id]); expect(vm.state.error).toBe("");
  });
  it("the send screen draws the notice above the rebuilt send, a slider that names the new fee, and keeps it off until an unusual fee is accepted", async () => {
    const core = await open(); core.refusesShared = true; core.unusualRebuiltFee = "Unusual fee: the rebuilt one.";
    const vm = await previewed(core); const first = vm.state.pq!;
    const root = document.createElement("div"); const unsub = renderSend(root, vm);
    const slider = () => root.querySelector<HTMLInputElement>("input.slide")!;
    // the first preview: no notice, the slider names the amount
    vm.set({}); expect(root.querySelector('[data-card="pq-rebuilt"]')).toBeNull();
    expect(slider().getAttribute("aria-label")).toBe(`Slide to send ${formatYec(first.amountZat)} YEC`);
    await vm.confirm(); const r = vm.state.rebuilt!;
    const card = root.querySelector('[data-card="pq-rebuilt"]')!; expect(card).not.toBeNull();
    expect(card.querySelector('[data-rebuilt="notice"]')?.textContent).toBe(r.notice);
    const label = slider().getAttribute("aria-label")!;
    expect(label).toMatch(/^Slide to send at the new fee of 0\.001\d* YEC$/); expect(root.querySelector(".slide-label")?.textContent).toBe(label);
    // the rebuilt send's unusual fee: the slider is off until that fee is accepted on the screen
    expect(root.textContent).toContain("Unusual fee: the rebuilt one."); expect(slider().disabled).toBe(true);
    [...root.querySelectorAll("button")].find((b) => b.textContent === "Pay this fee")!.click();
    expect(slider().disabled).toBe(false); expect(core.broadcasts).toHaveLength(0);
    unsub();
  });
  it("any other refusal is shown as it is: nothing is fetched, kept or sent again", async () => {
    const core = await open(); const vm = await previewed(core); const id = vm.state.pq!.previewId;
    const spent = "network: send rejected (-26): 18: bad-txns-inputs-spent";
    core.confirm = function (this: Recording, pid: string) { this.log.push(`confirm ${pid}`); return Promise.reject(new Error(spent)); };
    await vm.confirm();
    expect(vm.state.error).toBe(spent); expect(vm.state.errorKind).toBe("network"); expect(vm.state.rebuilt).toBeNull();
    expect(core.log).toEqual([`confirm ${id}`]); expect(core.broadcasts).toHaveLength(0);
  });
  it("a kind that only looks like it rebuilds nothing without a post-quantum preview", async () => {
    const core = await open(); const vm = new SendVm(core, "yed");
    vm.state.yed = { previewId: "y1" } as unknown as import("../src/core").YedPreview;
    core.confirm = () => Promise.reject(new Error("rebuilt: not a post-quantum send"));
    await vm.confirm();
    expect(kindOf(new Error(vm.state.error))).toBe("rebuilt"); expect(vm.state.rebuilt).toBeNull(); expect(core.log).toEqual([]);
  });
});

describe("reward card: a refused shared signature", () => {
  async function refusedMove() {
    const core = await open(); core.refusesShared = true;
    await core.fetch_params(() => {}, []);
    core.rewardRows = [{ address: PQ, postQuantum: true, outpoint: "cc:0", valueZat: "1250000000", height: 400, maturesIn: 0 }];
    const vm = new HomeVm(core); await vm.load();
    const root = document.createElement("div"); renderHome(root, vm);
    await vm.previewReward(PQ); const first = vm.state.rewardPreview!;
    await vm.confirmReward();
    return { core, vm, root, first };
  }
  it("asks again with the new amount and fee, then sends under the same id", async () => {
    const { core, vm, root, first } = await refusedMove(); const id = first.previewId;
    expect(core.broadcasts).toHaveLength(0); expect(vm.state.rewardPreview).toBeNull(); expect(vm.state.rewardNote).toBe("");
    expect(core.log).toEqual([`confirm ${id}`, `rebuilt ${id}`]);
    const r = vm.state.rewardRebuilt!;
    // a reward move pays the higher fee out of the amount
    expect(BigInt(r.preview.amountZat) + BigInt(r.preview.feeZat)).toBe(1250000000n);
    expect(BigInt(r.preview.amountZat)).toBeLessThan(BigInt(first.amountZat));
    expect(root.querySelector('[data-reward="preview"]')).toBeNull();
    expect(root.querySelector('[data-reward="rebuilt-notice"]')?.textContent).toBe(r.notice);
    expect(root.querySelector('[data-reward="rebuilt-text"]')?.textContent).toMatch(/^Moves 12\.499\d* YEC \(was 12\.4998\d* YEC\) at a fee of 0\.001\d* YEC \(was 0\.0002\d* YEC\)\.$/);
    (root.querySelector('[data-reward="confirm-rebuilt"]') as HTMLButtonElement).click();
    for (let i = 0; i < 5 && vm.state.rewardRebuilt; i++) await new Promise((res) => setTimeout(res, 0));
    expect(core.log[2]).toBe(`confirm_rebuilt ${id} fee=${r.preview.feeZat}`);
    expect(core.broadcasts).toEqual([id]); expect(vm.state.rewardNote).toContain("Moved to your private balance");
    expect(root.querySelector('[data-reward="rebuilt"]')).toBeNull();
  });
  it("cancelled, moves nothing", async () => {
    const { core, vm, root } = await refusedMove();
    (root.querySelector('[data-reward="cancel-rebuilt"]') as HTMLButtonElement).click();
    await new Promise((res) => setTimeout(res, 0));
    expect(vm.state.rewardRebuilt).toBeNull(); expect(root.querySelector('[data-reward="rebuilt"]')).toBeNull();
    await vm.confirmRewardRebuilt(); await vm.confirmReward();
    expect(core.log.filter((c) => c.startsWith("confirm_rebuilt"))).toEqual([]); expect(core.broadcasts).toHaveLength(0);
  });
  it("its unusual fee is shown on the card and confirmed with its own acknowledgement", async () => {
    const core = await open(); core.refusesShared = true; core.unusualRebuiltFee = "Unusual fee: the rebuilt one.";
    await core.fetch_params(() => {}, []);
    core.rewardRows = [{ address: PQ, postQuantum: true, outpoint: "cc:0", valueZat: "1250000000", height: 400, maturesIn: 0 }];
    const vm = new HomeVm(core); await vm.load();
    const root = document.createElement("div"); renderHome(root, vm);
    await vm.previewReward(PQ); const id = vm.state.rewardPreview!.previewId; await vm.confirmReward();
    const r = vm.state.rewardRebuilt!;
    expect(root.querySelector('[data-reward="rebuilt-fee-note"]')?.textContent).toBe("Unusual fee: the rebuilt one.");
    await vm.confirmRewardRebuilt();
    expect(core.log.at(-1)).toBe(`confirm_rebuilt ${id} fee=${r.preview.feeZat} ack=${r.preview.unusualFeeAck}`);
    expect(core.broadcasts).toEqual([id]);
  });
  it("any other refusal is shown as it is", async () => {
    const core = await open(); await core.fetch_params(() => {}, []);
    core.rewardRows = [{ address: PQ, postQuantum: true, outpoint: "cc:0", valueZat: "1250000000", height: 400, maturesIn: 0 }];
    const vm = new HomeVm(core); await vm.load(); await vm.previewReward(PQ);
    const expiring = "network: send rejected (-26): tx-expiring-soon";
    core.confirm = function (this: Recording, pid: string) { this.log.push(`confirm ${pid}`); return Promise.reject(new Error(expiring)); };
    await vm.confirmReward();
    expect(vm.state.rewardNote).toBe(expiring); expect(vm.state.rewardRebuilt).toBeNull();
    expect(core.log.filter((c) => c.startsWith("rebuilt"))).toEqual([]); expect(core.broadcasts).toHaveLength(0);
  });
});
