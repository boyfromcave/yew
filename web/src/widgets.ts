// Shared widgets: the preview card (fee, verdict, reveal warning), slide-to-confirm (the one
// gesture that calls confirm()), the result, the error card, a QR, a progress bar.
import { announce, h, copy } from "./dom";
import type { ParamsProgress } from "./core";
import type { DownloadResult } from "./vm/params";
import { withoutLabel } from "./plain";
import { addressGroups, formatYec, shorten } from "./format";
import qrcode from "qrcode-generator";

/** `text`: a core error; its label is not shown. `downloadBelow`: the screen shows the private sending files' Download button under this card. */
export function errorCard(text: string, kind = "", downloadBelow = false): HTMLElement | null {
  if (!text) return null;
  text = withoutLabel(text);
  // a broadcast whose outcome is unknown ("…; status unknown, txid …: check before sending again"):
  // the core's text stands as it is, and no hint may suggest that nothing was sent
  if (text.includes("status unknown, txid")) return h("div", { class: "card error", role: "alert" }, h("p", null, text), h("p", { class: "small" }, "This transaction may have reached the network: look up its txid before you send again."));
  const hint = kind === "gate" ? "The node refused this transaction; nothing was sent." : kind === "network" ? "The server did not answer." : kind === "params" ? (downloadBelow ? "Download the private sending files with the button below." : "Fetch the private sending files in Settings.") : "";
  return h("div", { class: "card error", role: "alert" }, h("p", null, text), hint ? h("p", { class: "small" }, hint) : null);
}

export function row(k: string, v: string): HTMLElement { return h("div", { class: "row" }, h("span", { class: "k" }, k), h("span", { class: "v" }, v)); }

export function previewCard(title: string, rows: [string, string][], warning?: string): HTMLElement {
  return h("div", { class: "card preview" }, h("h3", null, title), rows.map(([k, v]) => row(k, v)), warning ? h("p", { class: "warn" }, warning) : null);
}

/** The preview card, its values wrapped at words and the addresses (the rows named in `addresses`) only
 *  between their groups. */
export function reviewCard(title: string, rows: [string, string][], warning?: string, addresses: string[] = ["To"]): HTMLElement {
  const card = previewCard(title, rows, warning);
  card.querySelectorAll<HTMLElement>(".row .v").forEach((v, i) => {
    v.style.wordBreak = "normal"; v.style.overflowWrap = "anywhere"; // over .row .v's break-all
    if (addresses.includes(rows[i][0])) v.replaceChildren(...addressGroups(rows[i][1]).flatMap((g, n) => (n ? [h("wbr"), g] : [g])));
  });
  return card;
}

/** Review YEW-REVIEW-4 M2 / YEW-REVIEW-5 L4: an unusual fee's note and its own confirmation step. The
 *  slider stays disabled until the user presses "Pay this fee"; only then does the view-model pass the
 *  core's acknowledgement back with confirm. */
/** The card's title: a note the core flagged only because the server's YEC price is below half this
 *  wallet's reference (the fee in dollars is normal; yew-core `terms::PRICE_ONLY_NOTE_PREFIX`) is a
 *  price check, not an unusual fee (yew#37 review). */
export function unusualFeeTitle(note: string): string { return note.startsWith("Low YEC price:") ? "YEC price check" : "Unusual fee"; }

/** `id`: the note's, for the slider it holds (`slideToConfirm`'s `heldBy`). */
export function unusualFeeCard(note: string | null | undefined, accepted: boolean, onAccept: () => void, id = "fee-why"): HTMLElement | null {
  if (!note) return null;
  return h("div", { class: "card error", role: "alert" }, h("h3", null, unusualFeeTitle(note)), h("p", { id }, note),
    accepted ? h("p", { class: "small" }, "You accepted this fee. Slide to confirm.")
      : h("div", { class: "actions" }, h("button", { on: { click: onAccept } }, "Pay this fee")));
}

/** Slide to confirm: a range input dragged to the end fires `onConfirm` once, else snaps back.
 *  `heldBy`: the id of the sentence that says what a disabled slider waits for. */
export function slideToConfirm(label: string, onConfirm: () => void, disabled = false, heldBy: string | false = false): HTMLElement {
  const input = h("input", { type: "range", min: 0, max: 100, value: 0, class: "slide", disabled, "aria-label": label, "aria-describedby": heldBy });
  let fired = false;
  const done = () => { if (!fired && Number(input.value) >= 100) { fired = true; input.disabled = true; onConfirm(); } else input.value = "0"; };
  input.addEventListener("change", done);
  input.addEventListener("pointerup", done);
  input.addEventListener("keyup", (e) => { if ((e as KeyboardEvent).key === "End" || (e as KeyboardEvent).key === "Enter") { input.value = "100"; done(); } });
  return h("div", { class: "slide-wrap" }, input, h("span", { class: "slide-label" }, label));
}

export function resultCard(title: string, txid: string, onDone: () => void): HTMLElement {
  const b = h("button", { class: "secondary", on: { click: () => copy(txid, b) } }, "Copy txid");
  return h("div", { class: "card result" }, h("h3", null, title), h("code", { class: "txid" }, shorten(txid, 16, 8)), h("div", { class: "actions" }, b, h("button", { on: { click: onDone } }, "Done")));
}

/** `name`: what is in progress, for a screen reader. */
export function progressBar(pct: number, text: string, name: string): HTMLElement {
  const fill = h("div", { class: "fill" }); fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  return h("div", { class: "progress", role: "progressbar", "aria-label": name, "aria-valuenow": Math.round(pct) }, h("div", { class: "bar" }, fill), h("span", { class: "small" }, text));
}

function downloadBar(p: ParamsProgress): HTMLElement {
  const mb = (n: number) => (n / 1e6).toFixed(1);
  return progressBar((100 * p.bytesDone) / Math.max(1, p.bytesTotal), p.bytesTotal ? `${p.name} · ${mb(p.bytesDone)} / ${mb(p.bytesTotal)} MB` : "Starting…", "Download of the private sending files");
}
/** The private sending files' download on a screen: its button, and while it runs (`progress` set) the
 *  bar and Cancel. The button then ignores a press but keeps the focus, which a disabled one loses. */
export function downloadControls(label: string, progress: ParamsProgress | null, start: () => Promise<DownloadResult>, cancel: () => void, failure: () => string = () => "", attrs: Record<string, unknown> = {}): HTMLElement {
  const run = async () => {
    if (progress) return;
    announce("Downloading the private sending files.");
    const r = await start();
    announce(r === "ready" ? "Private sending files ready." : r === "cancelled" ? "Download cancelled." : failure()); // an error card speaks for itself
  };
  return h("div", { "data-download": "" }, progress ? downloadBar(progress) : null,
    h("div", { class: "actions" }, h("button", { ...attrs, "data-focus": "params", "aria-disabled": progress ? "true" : null, on: { click: () => void run() } }, progress ? "Downloading…" : label),
      progress ? h("button", { class: "secondary", "data-focus": "params-cancel", on: { click: cancel } }, "Cancel download") : null));
}
/** The running download's bar, renewed in place. */
export function showDownload(root: HTMLElement, p: ParamsProgress | null) {
  if (p) root.querySelector("[data-download] .progress")?.replaceWith(downloadBar(p));
}

export function qr(text: string): HTMLElement {
  const q = qrcode(0, "M"); q.addData(text); q.make();
  const box = h("div", { class: "qr" }); box.innerHTML = q.createSvgTag({ scalable: true, margin: 2 });
  return box;
}

export function feeLine(zat: string) { return `${formatYec(zat)} YEC`; }
