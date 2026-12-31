// Shared addresses (beta7 CL-17, yew #130): the app's screens/multisig in the browser. How it works in five
// steps; set up from key codes, show my key code, join, watch; the check code and three confirmations before
// the account file and the address; one status line with the next step per payment. Account and payment
// files are opened with the file picker and saved as downloads (or pasted and copied as text); only the core
// reads them.
import { clear, copy, h, mount } from "../dom";
import { formatYec, parseYecZat, shorten } from "../format";
import type { MultisigAccountInfo, MultisigDraftInfo } from "../core";
import { MultisigVm, paymentStatus } from "../vm/multisig";
import { CHECK_CODE_NOTE, MY_KEY_NOTE, NO_KEY_HELP, NO_KEY_REFUSAL, SHARED_INTRO, SHARED_NO_SERVER, SHARED_SAVE_FIRST, SHARED_STEPS, TEST_FIRST, sharedRule, sharedTitle } from "../plain";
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

/** The keys of an address (or a payment), the own one marked. */
function keyRows(a: MultisigAccountInfo, signers: string[] | null): HTMLElement[] {
  return a.keyAddresses.map((k, i) => h("div", { class: "small", "data-ms-key": String(i) },
    `${i + 1}. ${shorten(k)}${i === a.ownPlace ? " · yours" : ""}${signers ? ` · ${signers.includes(k) ? "signed" : "not yet"}` : ""}`));
}

function checkCode(code: string): HTMLElement {
  return h("div", { class: "card", "data-ms": "check" }, h("p", { class: "small" }, "Check code"),
    h("p", { class: "checkcode", "data-ms": "code" }, code), h("p", { class: "small" }, CHECK_CODE_NOTE));
}

function draftCard(d: MultisigDraftInfo, a: MultisigAccountInfo | null): HTMLElement {
  const unchecked = d.checked ? "" : " (unchecked)";
  return h("div", { class: "card preview", "data-ms": "draft" },
    row("From", shorten(d.from)),
    d.inputs.map((i) => row("Coin", `${formatYec(i.amountZat)} YEC${unchecked} · ${shorten(i.outpoint)}`)),
    d.outputs.map((o) => row(o.change ? "Change" : "Pays", `${formatYec(o.amountZat)} YEC to ${shorten(o.address)}`)),
    row("Fee", `${formatYec(d.feeZat)} YEC${unchecked}`),
    row("Expiry", d.expiryHeight === 0 ? "never expires" : `block ${d.expiryHeight}`),
    a ? keyRows(a, d.signers) : d.signers.map((s) => row("Signed", shorten(s))),
    d.invalidSigners.length ? h("p", { class: "warn" }, `Signatures that do not verify: ${d.invalidSigners.map((s) => shorten(s)).join(", ")}`) : null,
    d.notes.map((n) => h("p", { class: "small warn" }, n)),
    d.feeNote ? h("p", { class: "small pending" }, d.feeNote) : null);
}

export function renderMultisig(root: HTMLElement, vm: MultisigVm) {
  // what was typed survives a redraw (each state change draws the screen anew)
  const form: Record<string, string> = { label: "", to: "", amount: "", expiry: "1152", entry: "", file: "" };
  const input = (name: string, attrs: Record<string, unknown>) => h("input", { ...attrs, "data-ms": name, value: form[name], on: { input: (e: Event) => { form[name] = (e.target as HTMLInputElement).value; } } });
  let opening = false, copies = 1;
  const back = (f: () => void, text = "Back") => h("button", { class: "secondary", "data-ms": "back", on: { click: f } }, text);
  const draw = () => {
    clear(root);
    const s = vm.state, a = s.account;
    if (!a && s.entry === "create") {
      const n = s.keys.length, k = Math.min(Math.max(s.k, 1), Math.max(n, 1));
      const entry = input("entry", { placeholder: "Another person's key code" });
      mount(root, h("h2", null, "New shared address"),
        h("p", { class: "small" }, "1. Name it. 2. Add every key code, yours too. 3. Choose how many must sign."),
        input("label", { placeholder: "Name (only you see it)" }),
        h("p", { class: "small" }, "Yours, and the code each other person posted (\"Show my key code\" in their wallet). 2 to 16 codes. Everyone who adds the same codes gets the same address."),
        s.keys.map((x, i) => h("div", { class: "row" }, h("code", null, shorten(x)), h("button", { class: "secondary", on: { click: () => vm.removeKey(i) } }, "Remove"))),
        h("div", { class: "actions" }, h("button", { class: "secondary", "data-ms": "add-my-key", on: { click: () => vm.addMyKey() } }, "Add my key code")),
        entry, h("div", { class: "actions" }, h("button", { class: "secondary", "data-ms": "add-key", on: { click: () => { vm.addKey(form.entry); if (!vm.state.error) form.entry = ""; draw(); } } }, "Add")),
        n < 2 ? h("p", { class: "small", "data-ms": "need-keys" }, "Add at least 2 key codes first.") : [
          h("label", null, "How many must sign ", h("select", { "data-ms": "k", on: { change: (e: Event) => vm.setK(Number((e.target as HTMLSelectElement).value)) } },
            Array.from({ length: Math.min(n, 5) }, (_, i) => h("option", { value: String(i + 1), selected: i + 1 === k }, String(i + 1))))),
          h("p", { "data-ms": "rule" }, sharedRule(k, n)),
          k === 1 ? h("p", { class: "small warn" }, "Any one of them can spend everything alone.") : null,
          n > k ? h("p", { class: "small warn" }, `If more than ${n - k} of the keys are lost, the money is lost for good.`) : h("p", { class: "small warn" }, "If one key is lost, the money is lost for good."),
          n > 5 ? h("p", { class: "small" }, "At most 5 can be asked to sign.") : null],
        h("button", { "data-ms": "create", disabled: n < 2 || s.busy, on: { click: () => vm.create(form.label) } }, "Create"),
        errorCard(s.error), back(() => vm.setEntry("list")));
      return;
    }
    if (!a && (s.entry === "join" || s.entry === "watch")) {
      const watch = s.entry === "watch";
      const file = fileBox("join-file", "Account file");
      mount(root, h("h2", null, watch ? "Watch a shared address" : "Join a shared address"),
        h("p", { "data-ms": "join-help" }, watch ? "Paste the account file of the shared address. You will see its balance. This wallet will not be able to sign."
          : "Paste the account file you were sent. It lists the key codes and holds no secret. Your own key code must be in it."),
        file.el, input("label", { placeholder: "Name (only you see it)" }),
        h("button", { "data-ms": "join", on: { click: () => vm.join(file.value(), form.label, watch) } }, watch ? "Watch" : "Join"),
        s.error === NO_KEY_REFUSAL ? h("p", { "data-ms": "no-key-help" }, NO_KEY_HELP) : null,
        errorCard(s.error), back(() => vm.setEntry("list")));
      return;
    }
    if (!a) {
      const choice = (name: string, title: string, when: string, f: () => void) => h("div", { class: "card row", "data-ms-choice": name, on: { click: f } }, h("span", null, h("div", null, title), h("div", { class: "small" }, when)), h("span", null, "›"));
      mount(root, h("h2", null, "Shared addresses"),
        h("div", { class: "card", "data-ms": "how" }, h("h3", null, "How it works"), h("p", null, SHARED_INTRO),
          h("ol", null, SHARED_STEPS.map((t) => h("li", null, t))), h("p", { class: "small" }, SHARED_NO_SERVER)),
        vm.active ? null : h("p", { class: "small", "data-ms": "not-active" }, "Shared addresses cannot be used on this network yet."),
        s.accounts.map((x) => h("div", { class: "card row", "data-ms-account": x.id, on: { click: () => vm.open(x.id) } },
          h("span", null, h("div", null, x.label || sharedTitle(x.k, x.n)), h("div", { class: "small" }, x.saved ? sharedRule(x.k, x.n) : "Next step: save the account file")), h("span", { class: "yec" }, `${formatYec(x.balanceZat)} YEC`))),
        vm.active ? [
          choice("create", "Set up a shared address", "You have the key code of each person.", () => vm.setEntry("create")),
          h("div", { class: "card" }, h("h3", null, "Show my key code"), h("p", { class: "small" }, "The first step for everyone. Public, safe to send."),
            s.key ? [qr(s.key.address), h("p", { class: "small" }, `My key code ${s.key.index + 1}`), h("code", { class: "addr", "data-ms": "my-key" }, s.key.address),
              h("p", { class: "small" }, MY_KEY_NOTE), h("p", { class: "small" }, "This code stays the same until a shared address uses it. The next shared address gets a new one."),
              h("button", { class: "secondary", on: { click: (e: Event) => copy(s.key!.address, e.target as HTMLButtonElement) } }, "Copy")]
              : h("button", { class: "secondary", "data-ms": "my-key-show", on: { click: () => vm.myKey() } }, "Show my key code")),
        ] : null,
        choice("join", "Join with an account file", "Someone set it up with your key code and sent you the file.", () => vm.setEntry("join")),
        choice("watch", "Watch an address I hold no key of", "See its balance only. You cannot sign.", () => vm.setEntry("watch")),
        errorCard(s.error));
      return;
    }
    const viewOnly = a.ownKey === null, d = s.draft, step = vm.step;
    const toAll = () => { opening = false; copies = 1; vm.set({ account: null, draft: null, entry: "list" }); };
    const status = d && step ? h("p", { class: "status", "data-ms": "status", role: "status" }, paymentStatus(d, step)) : null;
    const payment = d ? [draftCard(d, a), status,
      d.unusualFeeAck && !s.feeAccepted ? h("button", { class: "secondary", "data-ms": "accept-fee", on: { click: () => vm.acceptFee() } }, "I accept this unusual fee") : null,
      step === "sign" ? h("button", { "data-ms": "sign", disabled: !vm.canSign || s.busy, on: { click: () => vm.sign() } }, "Sign") : null,
      step === "send" ? h("button", { "data-ms": "send", disabled: !vm.canSend || s.busy, on: { click: () => vm.send() } }, "Send") : null,
      step === "check" ? h("button", { class: "secondary", "data-ms": "recheck", on: { click: () => vm.show(d.text) } }, "Check again") : null,
      step !== "done" ? h("div", { class: "actions" },
        h("button", { class: step === "passOn" || step === "askHolder" ? "" : "secondary", "data-ms": "copy-payment", on: { click: (e: Event) => copy(d.text, e.target as HTMLButtonElement) } }, step === "send" ? "Or copy it, for another key holder to send" : "Copy the payment"),
        h("button", { class: "secondary", "data-ms": "save-payment", on: { click: () => { try { saveAsFile("shared-payment.txt", d.text); } catch (e) { vm.set({ error: (e as Error).message }); } } } }, "Save as a file")) : null,
      s.sentTxid ? h("p", { "data-ms": "sent" }, `Sent: ${s.sentTxid}`) : null] : null;
    if (a.saved && opening) {
      const boxes = Array.from({ length: copies }, (_, i) => fileBox(`open-${i}`, i === 0 ? "Payment" : `Signed copy ${i + 1}`));
      mount(root, h("h2", null, "Open a payment"),
        h("p", { "data-ms": "open-help" }, "Paste the payment a key holder sent you. You see what it pays before you sign."),
        boxes.map((b) => b.el),
        h("button", { class: "secondary", "data-ms": "add-copy", on: { click: () => { copies++; draw(); } } }, "Others signed separate copies? Add a copy"),
        h("button", { "data-ms": "open", on: { click: () => vm.openPayment(boxes.map((b) => b.value())) } }, "Open"),
        payment, errorCard(s.error), back(() => { opening = false; copies = 1; vm.set({ draft: null, signedHere: false, sentTxid: "", error: "" }); }));
      return;
    }
    const c = s.checks;
    const tick = (name: "code" | "count" | "needed", text: string) => h("label", { class: "tick" }, h("input", { type: "checkbox", "data-ms": `ok-${name}`, checked: c[name], on: { change: (e: Event) => vm.check(name, (e.target as HTMLInputElement).checked) } }), " ", text);
    const to = input("to", { placeholder: "To (a YEC address)" });
    const amount = input("amount", { inputmode: "decimal", placeholder: "Amount (YEC)" });
    const expiry = input("expiry", { inputmode: "numeric", "aria-label": "Expires after (blocks, 4 to 34,560)" });
    const others = a.k - 1;
    mount(root, h("h2", null, a.label || sharedTitle(a.k, a.n)),
      h("p", { class: "yec", "data-ms": "balance" }, `${formatYec(a.balanceZat)} YEC`),
      h("p", { class: "small" }, "Everyone who joined sees this balance. It is not part of the money you can spend alone."),
      a.lockedZat !== "0" ? h("p", { class: "small", "data-ms": "locked" }, `${formatYec(a.lockedZat)} YEC is in a payment that is being signed.`) : null,
      h("p", { "data-ms": "rule" }, `${sharedTitle(a.k, a.n)}: ${sharedRule(a.k, a.n)}.`),
      h("p", { class: "small", "data-ms": "role" }, viewOnly ? "View only: this wallet has no key here and cannot sign." : "You are one of the key holders."),
      !a.saved ? h("div", { class: "card", "data-ms": "check-first" }, h("h3", null, "Check before you use it"),
        h("p", { class: "small" }, "Whoever set this up could have added a key or changed the number that must sign. These three checks rule that out."),
        checkCode(a.checkCode),
        tick("code", viewOnly ? "A key holder read me the same check code, on a call or in person." : "Everyone read out the same check code, on a call or in person."),
        tick("count", viewOnly ? `There are ${a.n} key holders, one key each. This address has ${a.n} keys.` : `We are ${a.n} people, one key each. This address has ${a.n} keys.`),
        tick("needed", viewOnly ? `They agreed that ${a.k} of them must sign a payment.` : `We agreed that ${a.k} of us must sign a payment.`),
        h("p", { "data-ms": "save-first" }, SHARED_SAVE_FIRST),
        h("p", { class: "small" }, "A key holder who did not set it up themselves can join with the same file."),
        h("button", { "data-ms": "save", disabled: !vm.checked || s.busy, on: { click: () => vm.saveFile((t) => saveAsFile("shared-address-account.txt", t)) } }, "Save the account file"))
      : [checkCode(a.checkCode),
        h("div", { class: "card" }, h("h3", null, "Receive"), h("p", { class: "small" }, "Anyone can pay to this address."),
          a.balanceZat === "0" ? h("p", { class: "small", "data-ms": "test-first" }, TEST_FIRST) : null,
          qr(a.address), h("code", { class: "addr", "data-ms": "address" }, a.address)),
        h("div", { class: "card" }, h("h3", null, "Pay"), h("p", { class: "small", "data-ms": "pay-help" }, `${a.k} of the ${a.n} must sign, one after the other. The last one sends.`),
          !viewOnly && vm.active ? [h("p", { class: "small" }, `You start and sign. Then ${others === 0 ? "you send it" : others === 1 ? "1 more key holder signs and sends it" : `${others} more key holders sign, and the last one sends it`}.`),
            to, amount, h("label", { class: "small" }, "Expires after (blocks, 4 to 34,560). How long the others have to sign. 1,152 blocks is about one day on mainnet."), expiry,
            h("button", { "data-ms": "build", disabled: s.busy, on: { click: () => { const z = parseYecZat(form.amount); void vm.newPayment(form.to, z === null ? "" : z.toString(), Number(form.expiry)); } } }, "Start a payment")] : null,
          h("button", { class: "secondary", "data-ms": "open-payment", on: { click: () => { opening = true; vm.set({ draft: null, signedHere: false, sentTxid: "", error: "" }); } } }, viewOnly ? "Open a payment someone sent me" : "Sign a payment someone sent me")),
        payment,
        h("div", { class: "card" }, h("h3", null, "For the others"), h("p", { class: "small" }, "A key holder who has not joined yet needs the account file."),
          h("button", { class: "secondary", "data-ms": "save-again", on: { click: async () => { try { saveAsFile("shared-address-account.txt", await vm.exportFile()); } catch (e) { vm.set({ error: (e as Error).message }); } } } }, "Save the account file again"))],
      h("h3", null, `The ${a.n} keys`), keyRows(a, null),
      errorCard(s.error), back(toAll, "All shared addresses"));
  };
  const unsub = vm.subscribe(draw); draw(); void vm.load(); return unsub;
}
