// Shared addresses (beta7 CL-17): the steps of the app's screens/multisig in the browser. Account and payment
// files are opened with the file picker and saved as downloads (or pasted and copied as text); only the core
// reads them. The address shows only after its account file was saved.
import { clear, copy, h, mount } from "../dom";
import { formatYec, parseYecZat, shorten } from "../format";
import type { MultisigDraftInfo } from "../core";
import { MultisigVm } from "../vm/multisig";
import { SHARED_SAVE_FIRST, sharedRule, sharedTitle } from "../plain";
import { errorCard, qr, row } from "../widgets";

/** The longest data: URL saved as a download: Chrome refuses a URL over 2 MiB (2,097,152 characters). */
export const SAVE_URL_LIMIT = 2_000_000;
export const SAVE_TOO_LARGE = "This file is too large to save from the browser. Use Copy and paste it into a text file.";

/** Offer `text` as a file download (no network: a data: URL of the text, which the hosted CSP allows where it
 * refuses object URLs). Throws SAVE_TOO_LARGE, offering nothing, when the URL would pass SAVE_URL_LIMIT. */
export function saveAsFile(name: string, text: string) {
  const href = "data:text/plain;charset=utf-8," + encodeURIComponent(text);
  if (href.length > SAVE_URL_LIMIT) throw new Error(SAVE_TOO_LARGE);
  const a = h("a", { href, download: name });
  document.body.append(a); a.click(); a.remove();
}

/** A text box with "Open file…": the file's text goes into the box, nothing else reads it. */
function fileBox(name: string, label: string): { el: HTMLElement; value: () => string } {
  const area = h("textarea", { "data-ms": name, rows: 3, "aria-label": label, placeholder: label });
  const pick = h("input", { type: "file", accept: ".txt,text/plain", class: "unseen", "data-ms": `${name}-pick`, on: { change: async () => { const f = pick.files?.[0]; if (f) area.value = await f.text(); } } });
  return { el: h("div", null, h("label", { class: "small" }, label), area, pick, h("button", { class: "secondary", on: { click: () => pick.click() } }, "Open file…")), value: () => area.value };
}

function draftCard(d: MultisigDraftInfo): HTMLElement {
  const unchecked = d.checked ? "" : " (unchecked)";
  return h("div", { class: "card preview", "data-ms": "draft" },
    row("From", shorten(d.from)),
    d.inputs.map((i) => row("Coin", `${formatYec(i.amountZat)} YEC${unchecked} · ${shorten(i.outpoint)}`)),
    d.outputs.map((o) => row(o.change ? "Change" : "Pays", `${formatYec(o.amountZat)} YEC to ${shorten(o.address)}`)),
    row("Fee", `${formatYec(d.feeZat)} YEC${unchecked}`),
    row("Expiry", d.expiryHeight === 0 ? "never expires" : `block ${d.expiryHeight}`),
    h("div", { class: "row", "data-ms": "signed" }, h("span", { class: "k" }, "Signed"), h("span", { class: "v" }, `${d.signed} of ${d.needed}`)),
    d.signers.map((s) => row("", shorten(s))),
    d.invalidSigners.length ? h("p", { class: "warn" }, `Signatures that do not verify: ${d.invalidSigners.map((s) => shorten(s)).join(", ")}`) : null,
    d.checked ? null : h("p", { class: "small pending", "data-ms": "unchecked" }, "The amounts of the coins and the fee are the file's word until the coins are compared with the chain."),
    d.notes.map((n) => h("p", { class: "small warn" }, n)),
    d.feeNote ? h("p", { class: "small pending" }, d.feeNote) : null);
}

export function renderMultisig(root: HTMLElement, vm: MultisigVm) {
  // what was typed survives a redraw (each state change draws the screen anew)
  const form: Record<string, string> = { label: "", to: "", amount: "", expiry: "1152" };
  const input = (name: string, attrs: Record<string, unknown>) => h("input", { ...attrs, "data-ms": name, value: form[name], on: { input: (e: Event) => { form[name] = (e.target as HTMLInputElement).value; } } });
  const draw = () => {
    clear(root);
    const s = vm.state, a = s.account;
    if (!a) {
      const entry = h("input", { "data-ms": "key-entry", placeholder: "A key holder's sqf… address" });
      const label = input("label", { placeholder: "Name (only in this wallet)" });
      const join = fileBox("join-file", "Account file");
      const watch = h("input", { type: "checkbox", "data-ms": "watch-only" });
      const n = s.keys.length, k = Math.min(Math.max(s.k, 1), Math.max(n, 1));
      mount(root, h("h2", null, "Shared addresses"),
        vm.active ? null : h("p", { class: "small", "data-ms": "not-active" }, "Shared addresses cannot be used on this network yet."),
        s.accounts.map((x) => h("div", { class: "card row", "data-ms-account": x.id, on: { click: () => vm.open(x.id) } },
          h("span", null, x.label ? `${x.label} · ${sharedTitle(x.k, x.n)}` : sharedTitle(x.k, x.n)), h("span", { class: "yec" }, `${formatYec(x.balanceZat)} YEC`))),
        vm.active ? [
          h("div", { class: "card" }, h("h3", null, "My co-signer key"),
            h("p", { class: "small" }, "Give this address to the other key holders. It is a key of its own, never a receive address."),
            s.key ? [qr(s.key.address), h("code", { class: "addr", "data-ms": "my-key" }, s.key.address)] : null,
            h("button", { class: "secondary", "data-ms": "new-key", on: { click: () => vm.newKey() } }, "Show my co-signer key")),
          h("div", { class: "card" }, h("h3", null, "New shared address"), label,
            s.keys.map((x, i) => h("div", { class: "row" }, h("code", null, shorten(x)), h("button", { class: "secondary", on: { click: () => vm.removeKey(i) } }, "Remove"))),
            entry, h("div", { class: "actions" }, h("button", { class: "secondary", "data-ms": "add-key", on: { click: () => vm.addKey(entry.value) } }, "Add"), h("button", { class: "secondary", "data-ms": "add-my-key", on: { click: () => vm.addMyKey() } }, "Add my key")),
            n >= 2 ? [h("label", null, "Signatures needed ", h("select", { "data-ms": "k", on: { change: (e: Event) => vm.setK(Number((e.target as HTMLSelectElement).value)) } },
              Array.from({ length: Math.min(n, 5) }, (_, i) => h("option", { value: String(i + 1), selected: i + 1 === k }, String(i + 1))))),
              h("p", { "data-ms": "rule" }, sharedRule(k, n)), n > k ? h("p", { class: "small warn" }, `Losing more than ${n - k} of the keys loses the coins for good.`) : null] : null,
            h("button", { "data-ms": "create", disabled: n < 2 || s.busy, on: { click: () => vm.create(label.value) } }, "Create")),
        ] : null,
        h("div", { class: "card" }, h("h3", null, "Join with an account file"), join.el,
          h("label", null, watch, " Watch only (none of the keys is in this wallet)"),
          h("button", { class: "secondary", "data-ms": "join", on: { click: () => vm.join(join.value(), label.value, watch.checked) } }, "Join")),
        errorCard(s.error));
      return;
    }
    const to = input("to", { placeholder: "To (a YEC address)" });
    const amount = input("amount", { inputmode: "decimal", placeholder: "Amount (YEC)" });
    const expiry = input("expiry", { inputmode: "numeric", "aria-label": "Expires after (blocks, 4 to 34,560)" });
    const cosign = fileBox("cosign-file", "Payment file to co-sign");
    const combine = [fileBox("combine-0", "Signed payment file 1"), fileBox("combine-1", "Signed payment file 2"), fileBox("combine-2", "Signed payment file 3")];
    const d = s.draft;
    mount(root, h("h2", null, sharedTitle(a.k, a.n)),
      h("p", { "data-ms": "rule" }, sharedRule(a.k, a.n)),
      h("p", { class: "yec", "data-ms": "balance" }, `${formatYec(a.balanceZat)} YEC in ${a.coins} coins (post-quantum)`),
      h("p", { class: "small" }, a.ownKey === null ? "Watch only" : `Your key: co-signer key ${a.ownKey}`),
      a.saved ? [qr(a.address), h("code", { class: "addr", "data-ms": "address" }, a.address)]
        : [h("p", { "data-ms": "save-first" }, SHARED_SAVE_FIRST), h("button", { "data-ms": "save", on: { click: () => vm.saveFile((t) => saveAsFile("shared-address-account.txt", t)) } }, "Save the account file")],
      h("div", { class: "small" }, "Keys", a.keyAddresses.map((x, i) => h("div", null, `${i + 1}. ${shorten(x)}`))),
      a.saved && a.ownKey !== null && vm.active ? h("div", { class: "card" }, h("h3", null, "New payment"), to, amount, expiry,
        h("button", { "data-ms": "build", on: { click: () => { const z = parseYecZat(amount.value); void vm.newPayment(to.value, z === null ? "" : z.toString(), Number(expiry.value)); } } }, "Make the payment file")) : null,
      a.saved ? h("div", { class: "card" }, h("h3", null, "Co-sign a payment"), cosign.el, h("button", { class: "secondary", "data-ms": "show", on: { click: () => vm.show(cosign.value()) } }, "Show the payment")) : null,
      a.saved ? h("div", { class: "card" }, h("h3", null, "Combine and send"), combine.map((c) => c.el), h("button", { class: "secondary", "data-ms": "combine", on: { click: () => vm.combine(combine.map((c) => c.value())) } }, "Combine")) : null,
      d ? [draftCard(d),
        d.unusualFeeAck && !s.feeAccepted ? h("button", { class: "secondary", "data-ms": "accept-fee", on: { click: () => vm.acceptFee() } }, "Accept this unusual fee") : null,
        d.complete ? h("button", { "data-ms": "send", disabled: !vm.canSend, on: { click: () => vm.send() } }, "Send")
          : h("button", { "data-ms": "sign", disabled: !vm.canSign, on: { click: () => vm.sign() } }, "Sign"),
        h("div", { class: "actions" },
          h("button", { class: "secondary", "data-ms": "save-payment", on: { click: () => { try { saveAsFile("shared-payment.txt", d.text); } catch (e) { vm.set({ error: (e as Error).message }); } } } }, "Save the payment file"),
          h("button", { class: "secondary", on: { click: (e: Event) => copy(d.text, e.target as HTMLButtonElement) } }, "Copy"))] : null,
      s.sentTxid ? h("p", { "data-ms": "sent" }, `Sent: ${s.sentTxid}`) : null,
      errorCard(s.error),
      h("button", { class: "secondary", on: { click: () => { vm.set({ account: null, draft: null }); } } }, "All shared addresses"));
  };
  const unsub = vm.subscribe(draw); draw(); void vm.load(); return unsub;
}
