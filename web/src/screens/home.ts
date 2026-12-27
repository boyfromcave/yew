import { mount } from "../dom";
import { clear, go, h, keepingFocus } from "../dom";
import { formatPriceLine, formatYec, formatYed, shorten } from "../format";
import { rewardFeeZat } from "../core";
import type { PqSendRebuilt } from "../core";
import { HomeVm } from "../vm/home";
import { withoutLabel } from "../plain";
import { downloadControls, errorCard, progressBar, showDownload } from "../widgets";
import { localize } from "../prefixes";
import type { MultisigVm } from "../vm/multisig";
import { BONSAI_LABEL } from "../plain";

/** WEB-REAL LOW-5: a balance that could not be computed is never shown as 0. */
export function termsRefusedText(why: string): string {
  return `The FN-DSA-512 and YED balances cannot be computed: this server's fee terms were refused (${why}). Use another server.`;
}

/** A reward move the core signed again after the server refused its shared signature: the core's notice, the
 *  new amount and fee against the first, and a button of its own. Nothing was sent. */
function rewardRebuilt(vm: HomeVm, r: PqSendRebuilt): HTMLElement {
  const p = r.preview;
  return h("div", { "data-reward": "rebuilt", role: "alert" }, h("p", { class: "warn", "data-reward": "rebuilt-notice" }, r.notice),
    h("p", { "data-reward": "rebuilt-text" }, `Moves ${formatYec(p.amountZat)} YEC (was ${formatYec(r.firstAmountZat)} YEC) at a fee of ${formatYec(p.feeZat)} YEC (was ${formatYec(r.firstFeeZat)} YEC).`),
    p.feeNote ? h("p", { class: "small pending", "data-reward": "rebuilt-fee-note" }, p.feeNote) : null,
    h("div", { class: "actions" }, h("button", { "data-reward": "confirm-rebuilt", on: { click: () => vm.confirmRewardRebuilt() } }, "Move at the new fee"), h("button", { class: "secondary", "data-reward": "cancel-rebuilt", on: { click: () => vm.cancelReward() } }, "Cancel")));
}

/** beta4: the mining rewards, apart from every balance: immature ones with the blocks left; the mature ones of
 *  one address moved to Sapling at the exact amount, from a public or a post-quantum address (the latter proved
 *  in this browser with the cached parameters, offered for download when missing). */
function rewardsCard(vm: HomeVm): HTMLElement | null {
  const s = vm.state;
  // the card stays while a move is previewed or its result shown (the last reward's move empties the list)
  if (!s.rewards.length && !s.rewardPreview && !s.rewardRebuilt && !s.rewardNote && !s.rewardParamsFor) return null;
  const by = new Map<string, { pq: boolean; mature: bigint; immature: { zat: string; n: number }[] }>();
  for (const r of s.rewards) {
    const g = by.get(r.address) ?? { pq: r.postQuantum, mature: 0n, immature: [] };
    if (r.maturesIn === 0) g.mature += BigInt(r.valueZat); else g.immature.push({ zat: r.valueZat, n: r.maturesIn });
    by.set(r.address, g);
  }
  const p = s.rewardPreview;
  return h("div", { class: "card wrap", "data-card": "mining-rewards" }, h("h3", { tabindex: -1, "data-focus": "params-done" }, "Mining reward — shield first"),
    h("p", { class: "small" }, "A mining reward is in no balance: it can only be moved into your private balance, at the exact amount, after 101 confirmations."),
    ...[...by.entries()].map(([addr, g]) => h("div", null,
      h("div", { class: "small" }, `${g.pq ? "Post-quantum" : "Public"} · ${addr}`),
      ...g.immature.map((i) => h("div", { class: "small pending", "data-reward": "immature" }, `${formatYec(i.zat)} YEC matures in ${i.n} block${i.n === 1 ? "" : "s"}`)),
      g.mature > 0n ? h("div", { class: "row" }, h("span", null, `${formatYec(g.mature.toString())} YEC ready to move`),
        h("button", { class: "secondary", "data-reward-move": addr, on: { click: () => vm.previewReward(addr) } }, "Move to Sapling")) : null)),
    p ? h("div", { "data-reward": "preview" }, h("p", null, `Moves exactly ${formatYec(p.amountZat)} YEC into your private balance (the reward less the fee of ${formatYec(rewardFeeZat(p))} YEC), with no change.`),
      "feeNote" in p && p.feeNote ? h("p", { class: "small pending", "data-reward": "fee-note" }, p.feeNote) : null,
      h("div", { class: "actions" }, h("button", { "data-reward": "confirm", on: { click: () => vm.confirmReward() } }, "Move"), h("button", { class: "secondary", on: { click: () => vm.cancelReward() } }, "Cancel"))) : null,
    s.rewardRebuilt ? rewardRebuilt(vm, s.rewardRebuilt) : null,
    s.rewardNote ? h("p", { class: "small", "data-reward": "note" }, withoutLabel(s.rewardNote)) : null,
    s.rewardParamsFor ? [h("p", { class: "small", "data-params": "from" }, `Source: ${vm.paramsFrom}`),
      downloadControls("Download the proving parameters (52 MB, once) and continue", s.rewardFetching, () => vm.fetchParamsForReward(), () => vm.cancelDownload(), () => vm.state.rewardNote, { class: "secondary", "data-reward": "fetch-params" })] : null);
}

/** "Synced 14:05 · block 512,017": when the last sync completed and the tip it reached. */
export function syncedLine(at: number, tip: number | null): string {
  const time = new Date(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return tip === null ? `Synced ${time}` : `Synced ${time} · block ${tip.toLocaleString("en-US")}`;
}

/** beta7: the shared addresses' balance (post-quantum) and Bonsai's, and their entries, only where the feature is
 *  in use or an account or key exists (`ms.offered`, `ms.bonsaiOffered`: never Bonsai on mainnet). */
function beta7Rows(b: { multisigZat: string; pqBonsaiZat: string } | null, ms: MultisigVm | undefined): (HTMLElement | null)[] {
  const bonsaiHeld = !!b && BigInt(b.pqBonsaiZat) !== 0n;
  if (!ms) return [bonsaiHeld ? h("div", { class: "row", "data-balance": "bonsai" }, h("span", null, BONSAI_LABEL), h("span", { class: "yec" }, `${formatYec(b!.pqBonsaiZat)} YEC`)) : null];
  const shared = ms.offered || (!!b && BigInt(b.multisigZat) !== 0n), bonsai = ms.bonsaiOffered || bonsaiHeld;
  return [
    shared ? h("div", { class: "row", "data-balance": "multisig" }, h("span", null, localize("PQ · Shared address (sqk…)")), h("span", { class: "yec" }, b ? `${formatYec(b.multisigZat)} YEC` : "—")) : null,
    bonsai ? h("div", { class: "row", "data-balance": "bonsai" }, h("span", null, BONSAI_LABEL), h("span", { class: "yec" }, b ? `${formatYec(b.pqBonsaiZat)} YEC` : "—")) : null,
    bonsai && ms.state.bonsaiKeys.length ? h("div", { class: "small", "data-bonsai": "signatures" }, ms.state.bonsaiKeys.map((k) => h("div", null, `${shorten(k.address)}: ${k.signaturesLeft} of ${k.signatureLimit} signatures left`))) : null,
    ms.offered ? h("div", { class: "actions" }, h("button", { class: "secondary", "data-go": "multisig", on: { click: () => go("multisig") } }, "Shared addresses")) : null,
  ];
}

export function renderHome(root: HTMLElement, vm: HomeVm, ms?: MultisigVm) {
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state; const b = s.balances;
    const p = s.progress;
    mount(root, 
      h("div", { class: "card" }, h("h3", null, "Yellowback"), h("div", { class: "big yed" }, b && !b.termsRefused ? formatYed(b.yedCents) : "—"),
        b && BigInt(b.yedPendingCents) !== 0n ? h("div", { class: "small pending" }, `${formatYed(b.yedPendingCents)} pending`) : null,
        h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => go("yellowback") } }, "Mint, vaults, claims"))),
      h("div", { class: "card" }, h("h3", null, "Ycash"),
        h("div", { class: "row" }, h("span", null, "Private"), h("span", { class: "yec" }, b ? `${formatYec(b.shieldedZat)} YEC` : "—")),
        b && b.shieldedSpendableZat !== b.shieldedZat ? h("div", { class: "small pending" }, `${formatYec(b.shieldedSpendableZat)} spendable now`) : null,
        h("div", { class: "row" }, h("span", null, "Public (ECC)"), h("span", { class: "yec" }, b ? `${formatYec(b.yecZat)} YEC` : "—")),
        b && BigInt(b.yecPendingZat) !== 0n ? h("div", { class: "small pending" }, `${formatYec(b.yecPendingZat)} YEC pending`) : null,
        // beta2 D-8: balances by type; post-quantum YEC is spent only from its own address (Send → From)
        h("div", { class: "row" }, h("span", null, localize("PQ · SLH-DSA (sqs…)")), h("span", { class: "yec" }, b ? `${formatYec(b.pqSlhZat)} YEC` : "—")),
        h("div", { class: "row" }, h("span", null, localize("PQ · FN-DSA-512 (sqf…)")), h("span", { class: "yec" }, b && !b.termsRefused ? `${formatYec(b.pqFalconZat)} YEC` : "—")),
        ...beta7Rows(b, ms),
        s.pqNote ? h("div", { class: "small pending", "data-balance": "pq-unindexed" }, s.pqNote) : null,
        // never in a spendable total: held outputs and YEC staged for a mint are listed on their own
        b && BigInt(b.stagedForMintZat) !== 0n ? h("div", { class: "small pending", "data-balance": "staged" }, `${formatYec(b.stagedForMintZat)} YEC staged for a mint in progress (not spendable until the mint finishes or lapses)`) : null,
        b && b.heldCount > 0 ? h("div", { class: "small pending", "data-balance": "held" }, `${b.heldCount} output${b.heldCount === 1 ? "" : "s"} held: in no balance and never spent as plain YEC (${b.heldCount === 1 ? "it may carry" : "they may carry"} YED, or the origin could not be verified)`) : null,
        h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => go("move") } }, "Move…"))),
      rewardsCard(vm),
      h("p", { class: "small" }, b ? formatPriceLine(b.priceCents ?? "0") : "", s.network ? ` · ${s.network}` : ""),
      // beta4 list item 6: a quiet line, not a flashing state; progress only for a sync the user sees
      s.behindNote ? h("p", { class: "small pending", "data-sync": "behind" }, s.behindNote)
        : s.lastSyncAt !== null ? h("p", { class: "small", "data-sync": "last" }, syncedLine(s.lastSyncAt, s.tip)) : null,
      s.historyNote ? h("p", { class: "small pending", "data-sync": "history" }, s.historyNote) : null,
      p && s.syncing ? progressBar(p.pct, `${p.phase} · ${p.height} / ${p.tip}`, "Sync") : null,
      errorCard(s.error),
      b?.termsRefused ? errorCard(termsRefusedText(b.termsRefused)) : null,
      h("div", { class: "actions" },
        h("button", { on: { click: () => go("receive") } }, "Receive"),
        h("button", { on: { click: () => go("send") } }, "Send"),
        h("button", { class: "secondary", disabled: s.syncing, on: { click: () => vm.sync() } }, s.syncing ? "Syncing…" : "Sync")));
  });
  draw();
  const off = ms?.subscribe(draw);
  const unwatch = vm.watch(draw, () => showDownload(root, vm.state.rewardFetching));
  return () => { off?.(); unwatch(); };
}
