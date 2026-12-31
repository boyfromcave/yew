import { mount } from "../dom";
import { clear, go, h, keepingFocus } from "../dom";
import { formatPriceLine, formatYec, formatYed } from "../format";
import { rewardFeeZat } from "../core";
import type { PqSendRebuilt } from "../core";
import { HomeVm } from "../vm/home";
import { withoutLabel } from "../plain";
import type { FeaturesVm } from "../vm/features";
import { PLACE_NAMES, balancePlaces, bonsaiLow, groupThousands, publicYecZat, totalYecZat } from "../vm/features";
import { downloadControls, errorCard, progressBar, showDownload } from "../widgets";
import { currentNetwork, networkBadge } from "../prefixes";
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

/** Home (home.dart, yew #126): one total, a short sync line, Send and Receive, the places that hold YEC (a tap
 *  opens the details), the notes that say the balance may be incomplete, and YED only where it is armed. */
export function renderHome(root: HTMLElement, vm: HomeVm, ms?: MultisigVm, fv?: FeaturesVm) {
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state; const b = s.balances;
    const p = s.progress;
    const armed = !!fv?.yedArmed;
    const pending = b ? BigInt(b.yecPendingZat) + BigInt(b.shieldedPendingZat) : 0n;
    const low = currentNetwork() === "mainnet" || !ms ? null : bonsaiLow(ms.state.bonsaiKeys);
    const showShared = !!ms?.offered;
    const syncState = s.syncing ? (p ? `${p.phase} · ${p.pct}%` : "Syncing…") : s.behindNote ? "Server is behind" : b && b.syncHeight > 0 ? "Up to date" : "Not synced yet";
    const link = (label: string, route: string) => h("button", { class: "link", "data-go": route, on: { click: () => go(route) } }, label);
    const badge = networkBadge(currentNetwork());
    mount(root,
      badge ? h("span", { class: "badge", "data-network-badge": currentNetwork() }, badge) : null,
      h("div", { class: "card", "data-card": "yec" }, h("h3", null, "Your balance"),
        h("div", { class: "big yec", "data-balance": "total" }, b && !b.termsRefused ? `${formatYec(totalYecZat(b))} YEC` : "—"),
        pending > 0n ? h("div", { class: "small pending", "data-balance": "pending" }, `+ ${formatYec(pending.toString())} YEC on the way`) : null,
        h("div", { class: "small pending", "data-sync": "state" }, syncState),
        // the balance may be short: said, never a silent 0
        s.behindNote ? h("div", { class: "small pending", "data-sync": "behind" }, s.behindNote) : null,
        s.pqNote ? h("div", { class: "small pending", "data-balance": "pq-unindexed" }, s.pqNote) : null,
        s.historyNote ? h("div", { class: "small pending", "data-sync": "history" }, s.historyNote) : null,
        low ? h("div", { class: "small error", "data-bonsai": "low-home" }, "Bonsai: few signatures left. See details.") : null),
      h("div", { class: "actions big-actions" },
        h("button", { "data-go": "send", on: { click: () => go("send") } }, "Send"),
        h("button", { "data-go": "receive", on: { click: () => go("receive") } }, "Receive")),
      h("div", { class: "links" }, link("Move", "move"), link("Details", "details"), showShared ? link("Shared", "multisig") : null,
        h("button", { class: "link", disabled: s.syncing, on: { click: () => vm.sync() } }, s.syncing ? "Syncing…" : "Sync")),
      b ? (() => { const places = balancePlaces(b); return places.length ? h("div", { class: "card", "data-card": "places" }, places.map((x) =>
        h("button", { class: "place row", "data-place": x.place, on: { click: () => go("details") } }, h("span", null, PLACE_NAMES[x.place]), h("span", { class: "yec" }, `${formatYec(x.zat)} YEC`)))) : null; })() : null,
      armed ? h("div", { class: "card", "data-card": "yed" }, h("h3", null, "Yellowback"), h("div", { class: "big yed" }, b && !b.termsRefused ? formatYed(b.yedCents) : "—"),
        b && BigInt(b.yedPendingCents) !== 0n ? h("div", { class: "small pending" }, `+ ${formatYed(b.yedPendingCents)} pending`) : null,
        b ? h("div", { class: "small" }, formatPriceLine(b.priceCents ?? "0")) : null) : null,
      rewardsCard(vm),
      p && s.syncing ? progressBar(p.pct, `${p.phase} · ${p.height} / ${p.tip}`, "Sync") : null,
      errorCard(s.error),
      b?.termsRefused ? errorCard(termsRefusedText(b.termsRefused)) : null);
  });
  draw();
  const off = ms?.subscribe(draw), offF = fv?.subscribe(draw);
  const unwatch = vm.watch(draw, () => showDownload(root, vm.state.rewardFetching));
  return () => { off?.(); offF?.(); unwatch(); };
}

/** Balance details (balance_detail.dart): the YEC by type with the scheme names, pending coins, the fee reserve
 *  (YED armed only), the no-deposit and private-sync notes, staged and held coins, the synced block. */
export function renderDetails(root: HTMLElement, vm: HomeVm, ms?: MultisigVm, fv?: FeaturesVm) {
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const b = vm.state.balances; const f = fv?.state.features ?? null;
    const armed = !!fv?.yedArmed; const mainnet = currentNetwork() === "mainnet";
    const nz = (z: string) => BigInt(z) > 0n;
    const line = (key: string, label: string, zat: string) => h("div", { class: "row", "data-balance": key }, h("span", null, label), h("span", { class: "yec" }, `${formatYec(zat)} YEC`));
    const note = (text: string, key?: string, cls = "small pending") => h("div", { class: cls, ...(key ? { "data-note": key } : {}) }, text);
    if (!b) { mount(root, h("h2", null, "Balance details"), h("p", { class: "small" }, "Not synced yet")); return; }
    const low = mainnet || !ms ? null : bonsaiLow(ms.state.bonsaiKeys);
    const showBonsai = nz(b.pqBonsaiZat) || (!mainnet && f?.bonsai.state === "active");
    const shared = (ms?.state.accounts.length ?? 0) > 0 || nz(b.multisigZat);
    const privateNote = b.shieldedSendable ? null : vm.state.syncing ? "Syncing private balance… sending available at 100%" : "Private balance not up to date: sync to send from it";
    mount(root, h("h2", null, "Balance details"), h("div", { class: "card" },
      f?.falcon.state === "active" || nz(b.pqFalconZat) ? line("pq-falcon", "Falcon", b.termsRefused ? "0" : b.pqFalconZat) : null,
      f?.slhDsa.state === "active" || nz(b.pqSlhZat) ? line("pq-slh", "SLH-DSA", b.pqSlhZat) : null,
      showBonsai ? line("pq-bonsai", BONSAI_LABEL, b.pqBonsaiZat) : null,
      showBonsai && low ? note(`Few signatures left (${groupThousands(low.left)}). Move these coins to a new address.`, "bonsai-low", "small error") : null,
      shared ? line("multisig", "Shared address", b.multisigZat) : null,
      line("private", "Private (Sapling)", b.shieldedZat),
      fv?.noDepositActive ? note("Receives from private (Sapling) addresses only", "private-no-deposit") : null,
      privateNote ? note(privateNote, "private-note") : null,
      b.shieldedSpendableZat !== b.shieldedZat ? note(`${formatYec(b.shieldedSpendableZat)} YEC spendable now`) : null,
      nz(b.shieldedPendingZat) ? note(`${formatYec(b.shieldedPendingZat)} YEC pending`) : null,
      line("public", "Older address (ECC)", publicYecZat(b).toString()),
      armed ? note(`${formatYec(b.yecReservedZat)} YEC reserved for fees`, "reserve") : null,
      nz(b.yecPendingZat) ? note(`${formatYec(b.yecPendingZat)} YEC pending`) : null,
      // never in a spendable total: YEC staged for a mint in progress is listed on its own
      nz(b.stagedForMintZat) ? note(`${formatYec(b.stagedForMintZat)} YEC staged for a mint in progress (not spendable until the mint finishes or lapses)`, "staged") : null,
      b.heldCount > 0 ? note(armed
        ? `${b.heldCount} output${b.heldCount === 1 ? "" : "s"} held: not spent as YEC until ${b.heldCount === 1 ? "it is" : "they are"} shown to carry no YED`
        : `${b.heldCount} output${b.heldCount === 1 ? "" : "s"} held, not spendable yet`, "held") : null),
      h("p", { class: "small", "data-sync": "height" }, b.syncHeight > 0 ? `Synced to block ${b.syncHeight}` : "Not synced yet"),
      vm.state.lastSyncAt !== null ? h("p", { class: "small", "data-sync": "last" }, syncedLine(vm.state.lastSyncAt, vm.state.tip)) : null,
      h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => go("home") } }, "Back")));
  });
  draw();
  const off = ms?.subscribe(draw), offF = fv?.subscribe(draw), offH = vm.subscribe(draw);
  return () => { off?.(); offF?.(); offH(); };
}
