import { mount } from "../dom";
import { clear, go, h, keepingFocus } from "../dom";
import { formatSigning, formatYec, formatYed, shorten } from "../format";
import type { PqSendPreview, PqSendRebuilt, YedPreview } from "../core";
import { SendVm, feeClassOf } from "../vm/send";
import { errorCard, downloadControls, feeLine, resultCard, reviewCard, showDownload, slideToConfirm, unusualFeeCard } from "../widgets";
import { localize } from "../prefixes";
import { BONSAI_LABEL } from "../plain";

/** `behindNote`: Home's note while the server is behind the chain. */
export function renderSend(root: HTMLElement, vm: SendVm, behindNote: () => string = () => "") {
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state;
    if (s.txid) { mount(root, resultCard("Sent", s.txid, () => { vm.reset(); go("home"); })); return; }
    // the form is frozen while a preview is asked for or shown: the card shows what will be sent, and
    // that is the preview's own recipient and amount (beta3); "Change" unfreezes it
    const frozen = s.busy || !!(s.yed || s.yec || s.pq);
    const to = h("input", { type: "text", value: s.to, disabled: frozen, autocomplete: "off", spellcheck: false, placeholder: localize(s.asset === "yed" ? "yb… address" : s.from ? "s…, sqf… or sqs… address" : "ys1… (private), s…, sqf… or sqs… address"), on: { change: () => vm.setTo(to.value) } });
    const amount = h("input", { type: "text", inputmode: "decimal", value: s.amount, disabled: frozen, placeholder: s.asset === "yed" ? "25.00" : "0.5", on: { input: () => (vm.state.amount = amount.value) } });
    const memo = h("textarea", { value: s.memo, disabled: frozen, placeholder: "Message to the recipient (private payments only)", on: { input: () => (vm.state.memo = memo.value) } });
    const seg = (a: "yed" | "yec", label: string) => h("button", { class: s.asset === a ? "on" : "", on: { click: () => vm.setAsset(a) } }, label);
    const previewing = s.yed || s.yec || s.pq;
    // beta2 D-8: the From chooser (YEC only), the post-quantum sources with their balances; a shape
    // this build cannot run is one line of text, never an option
    // yew #127: Automatic pays from every YEC source; each source row with its balance and fee class, off for a
    // private recipient under no-deposit (only the private balance pays it)
    const fromSelect = h("select", { disabled: !!previewing, "aria-label": "From", on: { change: () => vm.setFrom(fromSelect.value) } },
      h("option", { value: "", selected: s.from === "" }, vm.pqActive ? "Automatic: private, public, then post-quantum" : "Automatic: private first, then public"),
      s.sources.map((x) => h("option", { value: x.address, selected: s.from === x.address, disabled: vm.privateOnly }, `${x.scheme === 3 ? BONSAI_LABEL : `Post-quantum ${x.schemeName}`} · ${shorten(x.address, 6, 4)} · ${formatYec(x.balanceZat)} YEC · ${feeClassOf(x.scheme)}`)));
    // only the automatic source could have paid it privately
    const privateToPq = s.from ? null : vm.unavailableReason("private_to_pq");
    mount(root, h("h2", null, "Send"), vm.yedArmed ? h("div", { class: "seg" }, seg("yed", "YED"), seg("yec", "YEC")) : null,
      behindNote() ? h("p", { class: "small pending", "data-sync": "behind" }, behindNote()) : null,
      s.asset === "yec" ? [h("label", null, "From"), fromSelect,
        privateToPq ? h("p", { class: "small", "data-shape": "private_to_pq" }, localize(`Private → post-quantum (sqf…/sqs…): ${privateToPq}`)) : null] : null,
      h("label", null, "To"), to,
      vm.blockedReason ? h("p", { class: "warn", "data-shape": "pq_to_private" }, vm.blockedReason) : null, h("label", null, s.asset === "yed" ? "Amount, $" : "Amount, YEC"), amount,
      s.asset === "yec" && vm.toPrivate ? [h("label", null, `Message (${vm.memoBytes} / 512 bytes)`), memo] : null,
      errorCard(s.error, s.errorKind, vm.paramsMissing),
      !previewing ? h("div", { class: "actions" }, h("button", { disabled: s.busy || !!vm.blockedReason, on: { click: () => vm.preview() } }, s.busy ? "Asking the node…" : "Preview")) : null,
      s.yed ? [reviewCard(`Send ${formatYed(s.yed.cents)}`, [["To", s.yed.to], ["Fee", feeLine(s.yed.feeZat)], ["YED inputs", String(s.yed.inputs)], ["Node check before signing", yedCheck(s.yed)],
          ...(s.yed.dryRun.accepted ? [["", "The node checks the signed payment when you send it"] as [string, string]] : [])]),
        unusualFeeCard(s.yed.feeNote, s.feeAccepted, () => vm.acceptFee()),
        slideToConfirm("Slide to send", () => vm.confirm(), s.busy || !s.yed.dryRun.accepted || (!!s.yed.unusualFeeAck && !s.feeAccepted), !!s.yed.unusualFeeAck && !s.feeAccepted && "fee-why"), h("button", { class: "secondary", on: { click: () => vm.reset() } }, "Change")] : null,
      s.yec ? [reviewCard(`Send ${formatYec(s.yec.amountZat)} YEC`, [["To", s.yec.to], ...(s.yec.memo ? [["Message", s.yec.memo] as [string, string]] : []), ["Fee", feeLine(s.yec.fee)], ["Change", `${formatYec(s.yec.change)} YEC`], ["Paid from", s.yec.funding === "shielded" ? "your private balance" : "your public balance"]],
          s.yec.revealsShielded ? "This payment leaves your private balance for a public address: its amount will be visible on the chain."
            : s.yec.funding !== "shielded" && s.yecToPrivate ? publicToPrivateNote : undefined),
        s.yec.paramsNeeded ? h("p", { class: "small" }, "Proved in this browser at confirm (private spends take a while).") : null,
        paramsCard(vm), slideToConfirm("Slide to send", () => vm.confirm(), s.busy || vm.paramsMissing, vm.paramsMissing && "params-why"), h("button", { class: "secondary", on: { click: () => vm.reset() } }, "Change")] : null,
      s.pq ? [s.rebuilt ? pqRebuiltCard(s.rebuilt) : null, pqPreviewCard(s.pq),
        unusualFeeCard(s.pq.feeNote, s.feeAccepted, () => vm.acceptFee()),
        slideToConfirm(s.rebuilt ? `Slide to send at the new fee of ${formatYec(s.pq.feeZat)} YEC` : `Slide to send ${formatYec(s.pq.amountZat)} YEC`, () => vm.confirm(), s.busy || (!!s.pq.unusualFeeAck && !s.feeAccepted), !!s.pq.unusualFeeAck && !s.feeAccepted && "fee-why"), h("button", { class: "secondary", on: { click: () => vm.reset() } }, "Change")] : null);
  });
  // the From chooser's balances change with every send and sync: read them again on every visit
  vm.syncAsset(); draw(); vm.loadSources(); vm.recheckParams(); return vm.watch(draw, () => showDownload(root, vm.state.fetching));
}

/** The private sending files' download, while the preview shown waits for them (its slider is off). */
function paramsCard(vm: SendVm): HTMLElement | null {
  if (vm.state.downloaded) return h("p", { class: "small", tabindex: -1, "data-focus": "params-done" }, "Private sending files ready.");
  if (!vm.paramsMissing) return null;
  return h("div", { class: "card wrap", "data-params": "missing" },
    h("p", { class: "small", id: "params-why" }, "A private payment needs the private sending files, downloaded once and kept in this browser."),
    h("p", { class: "small", "data-params": "from" }, `Source: ${vm.paramsFrom}`),
    downloadControls("Download the private sending files (52 MB)", vm.state.downloading ? vm.state.fetching : null, () => vm.downloadParams(), () => vm.cancelDownload()));
}

/** The node's answer on a YED preview, whose copy has no signatures (never `dryRun.valid`). */
export function yedCheck(p: YedPreview): string {
  const d = p.dryRun;
  if (d.accepted) return `verdict ${d.verdict}`;
  if (d.verdict === "ok" && d.burnedCents === "0" && !d.wouldBeRejected) return "refused: the node does not have one of the coins in a block";
  return `refused: verdict ${d.verdict}, burned ${formatYed(d.burnedCents)}${d.wouldBeRejected ? ", would be rejected" : ""}`;
}

/** A private (ys1…) recipient paid from the public balance (WEB-REAL MEDIUM-4): what the chain shows. */
export const publicToPrivateNote = "Paid from your public balance: the amount and the public address it comes from are visible on the chain; the recipient's address and the message are not.";

/** Above the preview of a send the core signed again (`rebuilt: …`): the core's notice (the server's words,
 *  that nothing was sent), then the new fee against the first and every amount that changed. */
export function pqRebuiltCard(r: PqSendRebuilt): HTMLElement {
  const p = r.preview;
  const rows: [string, string][] = [["Fee", `${formatYec(p.feeZat)} YEC (was ${formatYec(r.firstFeeZat)} YEC)`]];
  if (p.amountZat !== r.firstAmountZat) rows.push(["Amount", `${formatYec(p.amountZat)} YEC (was ${formatYec(r.firstAmountZat)} YEC)`]);
  if (p.changeZat !== r.firstChangeZat) rows.push(["Change", `${formatYec(p.changeZat)} YEC (was ${formatYec(r.firstChangeZat)} YEC)`]);
  if (p.inputs !== r.firstInputs) rows.push(["Coins", `${p.inputs} (was ${r.firstInputs})`]);
  return h("div", { class: "card error", role: "alert", "data-card": "pq-rebuilt" }, h("h3", null, "Not sent — confirm the new fee"),
    h("p", { "data-rebuilt": "notice" }, r.notice), rows.map(([k, v]) => h("div", { class: "row", "data-rebuilt": k.toLowerCase() }, h("span", null, k), h("span", null, v))));
}

/** A post-quantum send's preview (app/lib/widgets/preview_card.dart PqSendPreviewCard): the fee, the
 *  signed size and the signing time ("not measured" where the platform has no clock: the browser). */
export function pqPreviewCard(p: PqSendPreview): HTMLElement {
  const ms = p.signMillis;
  const signing = formatSigning(ms);
  const rows: [string, string][] = [["To", p.to], ["Amount", `${formatYec(p.amountZat)} YEC`]];
  if (p.amountBumped) rows.push(["", "Raised by 1 zat: exactly 0.0001 YEC would look like a YED token"]);
  rows.push(["From", p.fromPrivate ? "your private balance" : `${p.schemeName === "Bonsai" ? BONSAI_LABEL : `post-quantum ${p.schemeName}`} · ${shorten(p.from, 6, 4)}`],
    ["Fee", feeLine(p.feeZat)], ["Size", `${p.sizeBytes} bytes · ${p.inputs} ${p.fromPrivate ? "note" : "input"}${p.inputs === 1 ? "" : "s"}`],
    [p.fromPrivate ? "Proving" : "Signing", signing]);
  if (BigInt(p.changeZat) > 0n) rows.push(["Change", p.fromPrivate ? `${formatYec(p.changeZat)} YEC back to your private balance` : `${formatYec(p.changeZat)} YEC back to the same address`]);
  rows.push(["Expires", `height ${p.expiryHeight}`]);
  return reviewCard(`Send ${formatYec(p.amountZat)} YEC`, rows,
    p.fromPrivate ? "This payment leaves your private balance for a public address: its amount will be visible on the chain." : undefined);
}

/** Move YEC between the own private and public balances (home.dart "Move…"). */
export function renderMove(root: HTMLElement, vm: SendVm) {
  let direction: "to_private" | "to_public" = "to_private";
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state;
    // Sapling no-deposit: public YEC cannot move into the private balance (yew #122, D5)
    const canPrivate = !vm.noDepositActive;
    if (!canPrivate) direction = "to_public";
    if (s.txid) { mount(root, resultCard("Moved", s.txid, () => { vm.reset(); go("home"); })); return; }
    const amount = h("input", { type: "text", inputmode: "decimal", placeholder: "0.5", value: s.amount, disabled: s.busy || !!(s.move && s.moveDirection === direction), on: { input: () => (vm.state.amount = amount.value) } });
    const seg = (d: typeof direction, label: string) => h("button", { class: direction === d ? "on" : "", on: { click: () => { direction = d; vm.reset(); } } }, label);
    mount(root, h("h2", null, "Move YEC"), h("div", { class: "seg" }, canPrivate ? seg("to_private", "Public → private") : null, seg("to_public", "Private → public")),
      h("p", { class: "small" }, direction === "to_private" ? "Shield: public YEC becomes private. Needs the private sending files (52 MB, downloaded once)." : "Unshield: private YEC becomes public; the amount is visible on the chain."),
      h("label", null, "Amount, YEC"), amount, errorCard(s.error, s.errorKind, vm.paramsMissing),
      !(s.move && s.moveDirection === direction) ? h("div", { class: "actions" }, h("button", { disabled: s.busy, on: { click: () => vm.movePreview(direction, amount.value) } }, "Preview")) : null,
      s.move && s.moveDirection === direction ? [reviewCard(`Move ${formatYec(s.move.amountZat)} YEC`, [["Fee", feeLine(s.move.fee)], ["Change", `${formatYec(s.move.change)} YEC`], ["Paid from", s.move.funding === "shielded" ? "your private balance" : "your public balance"]]),
        paramsCard(vm), slideToConfirm("Slide to move", () => vm.confirm(), s.busy || vm.paramsMissing, vm.paramsMissing && "params-why")] : null);
  });
  draw(); vm.recheckParams(); return vm.watch(draw, () => showDownload(root, vm.state.fetching));
}
