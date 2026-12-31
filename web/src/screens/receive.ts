// Receive (receive.dart, yew #121/#126): a list of address types driven by the network's features, the first
// selectable one recommended; the post-quantum types rated (three dots each); a scheduled type greyed with its
// block. The chosen type's address, its QR and one sentence under it. Only the current type's own,
// prefix-checked address is shown, copied or encoded (vm.shown).
import { mount } from "../dom";
import { clear, copy, h } from "../dom";
import type { AddressKind, BonsaiKeyInfo, MultisigAccountInfo, NetworkFeatures } from "../core";
import { ReceiveVm } from "../vm/receive";
import { errorCard, qr } from "../widgets";
import { BONSAI_LABEL, sharedRule, sharedTitle } from "../plain";
import { RATING_LABELS, SHARED_SIGNATURE_NOTE, type ReceiveRow, addressTypeOf, groupThousands, receiveRows, saplingNoDepositNote } from "../vm/features";

/** What the picker reads besides the addresses: the network's features, the Bonsai keys, the shared accounts. */
export interface ReceiveContext { features: NetworkFeatures | null; bonsaiKeys: BonsaiKeyInfo[]; accounts: MultisigAccountInfo[] }

const CAPTIONS: Record<AddressKind, string> = {
  shielded: "Send YEC here privately. The amount and any message are hidden on the chain.",
  transparent: "Your public Ycash address, for any Ycash wallet (YecWallet, Ywallet).",
  yed: "Send YED here. YED only: send YEC to your public address.",
  pq_falcon: "Send YEC here: your post-quantum FN-DSA-512 (Falcon) address. YEC only, public on the chain. Each spend from it carries about 1.6 KB (key and signature).",
  pq_slh: "Send YEC here: your post-quantum SLH-DSA address. YEC only, public on the chain. Spending from it signs with a ~7.9 KB signature, so its fees are the largest and signing is slower.",
  pq_bonsai: `${BONSAI_LABEL}. Send YEC here: YEC only, public on the chain. Each Bonsai key can make a limited number of signatures.`,
  multisig: "",
};

function dots(label: string, value: number, grey: boolean): HTMLElement {
  return h("span", { class: `rating${grey ? " pending" : ""}`, "aria-label": `${label}: ${value} of 3` }, `${label} `, h("span", { "aria-hidden": "true" }, "●".repeat(value) + "○".repeat(3 - value)));
}

export function renderReceive(root: HTMLElement, vm: ReceiveVm, ctx: () => ReceiveContext = () => ({ features: null, bonsaiKeys: [], accounts: [] }), subscribe?: (draw: () => void) => () => void) {
  /** The picker opens on: the type chosen in this visit, else the remembered one, else the recommended one. */
  let picked: AddressKind | null = null, settled = false;
  const draw = () => {
    clear(root);
    const c = ctx(); const f = c.features;
    const saved = c.accounts.filter((a) => a.saved && a.address);
    const shared = saved.length ? saved[saved.length - 1] : null;
    const rows = receiveRows(f, { mainnet: vm.net === "mainnet", shared: !!shared });
    const selectable = rows.filter((r) => r.scheduledFrom === null);
    const recommended = selectable[0]?.kind ?? null;
    const can = (k: AddressKind | null) => !!k && selectable.some((r) => r.kind === k);
    const want = can(picked) ? picked : can(vm.remembered()) ? vm.remembered() : recommended;
    // on opening, and when the type shown is no longer offered: the type the picker opens on
    // once the features are known: the type the picker opens on, and again whenever the type shown is not offered
    if (f && (!settled || !can(vm.state.kind))) { settled = true; if (want && want !== vm.state.kind) { void vm.show(want); return; } }
    const kind = vm.state.kind;
    const bonsaiAddr = vm.cached("pq_bonsai");
    const bonsaiKey = c.bonsaiKeys.find((k) => k.address === bonsaiAddr);
    const nd = f?.saplingNoDeposit;
    const rowCard = (r: ReceiveRow) => {
      const t = addressTypeOf(r.kind); const grey = r.scheduledFrom !== null; const sel = r.kind === kind;
      const addr = vm.cached(r.kind);
      const prefix = addr && ["pq_falcon", "pq_slh", "pq_bonsai", "multisig"].includes(r.kind) ? ` · ${addr.slice(0, 3)}…` : "";
      const budget = t.signatureBudget;
      const left = bonsaiKey ? Number(bonsaiKey.signaturesLeft) : budget, limit = bonsaiKey ? Number(bonsaiKey.signatureLimit) : budget;
      return h("button", { class: `pick${sel ? " on" : ""}`, disabled: grey, "aria-pressed": String(sel), "data-receive-row": r.kind,
        on: { click: () => { picked = r.kind; void vm.choose(r.kind); } } },
        h("div", { class: "row" }, h("strong", null, `${sel ? "◉" : "○"} ${r.kind === "multisig" && shared ? sharedTitle(shared.k, shared.n) : t.name}${prefix}`),
          r.kind === recommended ? h("span", { class: "badge", "data-receive": "recommended" }, "Recommended") : null,
          grey ? h("span", { class: "small pending", "data-receive-scheduled": r.kind }, `from block ${r.scheduledFrom}`) : null),
        h("div", { class: "small" }, r.kind === "multisig" && shared ? `${sharedRule(shared.k, shared.n)}.` : t.line),
        t.rating ? h("div", { class: "ratings" }, dots(RATING_LABELS.lowFees, t.rating.lowFees, grey), dots(RATING_LABELS.security, t.rating.security, grey), dots(RATING_LABELS.keyCare, t.rating.keyCare, grey)) : null,
        // the signatures left only when few are (half or fewer)
        r.kind === "pq_bonsai" && !grey && left !== undefined && limit !== undefined && left * 2 <= limit ? h("div", { class: "small error", "data-bonsai": "low" }, `Few signatures left (${groupThousands(left)}). Use a new address.`) : null,
        r.kind === "shielded" && nd && nd.state !== "off" && nd.height !== null ? h("div", { class: "small error", "data-receive": "no-deposit" }, saplingNoDepositNote(nd.height)) : null);
    };
    const addr = vm.shown;
    const cp = h("button", { class: "secondary", disabled: !addr, on: { click: () => { if (vm.shown) copy(vm.shown, cp); } } }, "Copy");
    const t = addressTypeOf(kind);
    const pqSoon = f?.pqAddresses.state === "scheduled" && f.pqAddresses.height !== null;
    const caption = kind === "multisig" && shared ? `${sharedTitle(shared.k, shared.n)}. YEC only, public on the chain: ${sharedRule(shared.k, shared.n)} to spend it.` : CAPTIONS[kind];
    mount(root, h("h2", null, "Receive"), h("div", { class: "picker", "data-receive": "picker" }, rows.map(rowCard)),
      pqSoon ? h("p", { class: "small", "data-receive": "pq-scheduled" }, `Post-quantum addresses from block ${f!.pqAddresses.height}`) : null,
      f?.sharedSignatures.state === "active" && rows.some((r) => addressTypeOf(r.kind).rating) ? h("p", { class: "small", "data-receive": "shared-signature" }, SHARED_SIGNATURE_NOTE) : null,
      addr ? qr(addr) : null, addr ? h("code", { class: "addr" }, addr) : null,
      addr ? h("p", { class: "small", "data-receive": "caption" }, caption) : null,
      t.sentence ? h("p", { class: "small", "data-receive": "sentence" }, t.sentence) : null,
      ["pq_falcon", "pq_slh", "pq_bonsai", "multisig"].includes(kind) ? h("p", { class: "small error", "data-receive": "pq-mining-warning" }, "Not for mining payouts: a mining reward paid here can only be moved by shielding it at the exact amount after 101 confirmations. Pay mining rewards to a ycashd or yewd wallet address instead.") : null,
      vm.state.loading ? h("p", { class: "small pending", "data-receive": "loading" }, "Getting this address…") : null, errorCard(vm.state.error),
      h("div", { class: "actions" }, cp, kind === "shielded" ? h("button", { class: "secondary", on: { click: () => vm.fresh() } }, "New private address") : null),
      h("p", { class: "small" }, kind === "shielded" ? "Every private address reaches the same private balance, and they cannot be linked to each other."
        : "Everything received here is public on the chain. A new address for each payer keeps them from being linked."));
  };
  // subscribed first: show() answers from the cache synchronously, and that change must draw
  const unsub = vm.subscribe(draw); const off = subscribe?.(draw);
  draw(); void vm.show(vm.state.kind);
  return () => { unsub(); off?.(); };
}
