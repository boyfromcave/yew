// Shared addresses and Bonsai in the browser (beta7 CL-17; the app's screens/multisig): the co-signer key, create
// and join, the account file saved before the address is shown, a new payment, co-sign (shown as the core
// computed it, signed only once its coins were compared with the chain), combine and send. Account and payment
// files are text the core reads; this view-model only passes them on. Every refusal is shown with its fixed text
// (plain.ts REFUSAL_TEXTS = docs/address-types.md §7).
import type { BonsaiKeyInfo, Core, CosignerKeyInfo, MultisigAccountInfo, MultisigDraftInfo, PqFeatures } from "../core";
import { messageOf } from "../core";
import { Vm } from "./base";
import { refusalText } from "../plain";

export interface MultisigState {
  features: PqFeatures | null;
  accounts: MultisigAccountInfo[];
  bonsaiKeys: BonsaiKeyInfo[];
  /** This wallet's key code to post to the group (its sqf… address): the same until a shared address uses it. */
  key: CosignerKeyInfo | null;
  /** The keys of the address being created, in order. */
  keys: string[];
  k: number;
  /** The account on screen. */
  account: MultisigAccountInfo | null;
  /** The payment on screen: a new one, the one to co-sign, or the combined one. */
  draft: MultisigDraftInfo | null;
  /** The payment was signed here: its file goes back to the others. */
  signedHere: boolean;
  sentTxid: string;
  /** The unusual fee was accepted for `draft`. */
  feeAccepted: boolean;
  /** The three confirmations before the account file is offered (asked again each time the address opens unsaved). */
  checks: Checks;
  /** The list screen's sub-screen: setting up, joining, or watching an address. */
  entry: Entry;
  busy: boolean;
  error: string;
}

export interface Checks { code: boolean; count: boolean; needed: boolean }
export type Entry = "list" | "create" | "join" | "watch";
const NO_CHECKS: Checks = { code: false, count: false, needed: false };

/** What the person holding a payment does next. */
export type PaymentStep = "check" | "sign" | "passOn" | "askHolder" | "send" | "done";

/** The next step of `d` in this wallet (the app's paymentStep). */
export function paymentStep(d: MultisigDraftInfo, o: { signedHere: boolean; viewOnly: boolean; sent?: boolean }): PaymentStep {
  if (o.sent) return "done";
  if (!d.checked) return "check";
  if (d.complete) return "send";
  if (o.viewOnly) return "askHolder";
  return o.signedHere ? "passOn" : "sign";
}

/** The one status line: how many signed, and the next step in plain words (the app's paymentStatus). */
export function paymentStatus(d: MultisigDraftInfo, step: PaymentStep): string {
  const count = `${d.signed} of ${d.needed} signed`, left = d.needed - d.signed;
  switch (step) {
    case "done": return "Sent. Nothing more to do.";
    case "check": return "This payment could not be checked with the network yet. Nothing can be signed until it is.";
    case "send": return `${count}. Ready: tap Send.`;
    case "sign": return `${count}. Your turn: read the payment above, then tap Sign.`;
    case "passOn": return `${count}, ${left} more needed. Copy the payment and send it to a key holder who has not signed yet.`;
    case "askHolder": return `${count}, ${left} more needed. This wallet is view only: send the payment to a key holder to sign.`;
  }
}

export class MultisigVm extends Vm<MultisigState> {
  constructor(private core: Core) {
    super({ features: null, accounts: [], bonsaiKeys: [], key: null, keys: [], k: 2, account: null, draft: null, signedHere: false, sentTxid: "", feeAccepted: false, checks: NO_CHECKS, entry: "list", busy: false, error: "" });
  }

  /** Shared addresses are offered while the next block may use them, or while one is followed. */
  get offered(): boolean { return this.state.features?.multisig.state === "active" || this.state.accounts.length > 0; }
  /** New addresses and payments only while the network uses them. */
  get active(): boolean { return this.state.features?.multisig.state === "active"; }
  /** Bonsai only on a test network where it is in use (the core says "unavailable" on mainnet). */
  get bonsaiOffered(): boolean { return this.state.features?.bonsai.state === "active"; }
  /** The Sign button: the coins were compared with the chain, not signed here yet, any unusual fee accepted. */
  get canSign(): boolean { const d = this.state.draft; return !!d && d.checked && !this.state.signedHere && !d.complete && (!d.unusualFeeAck || this.state.feeAccepted); }
  /** The account file (and so the address) only after all three confirmations. */
  get checked(): boolean { const c = this.state.checks; return c.code && c.count && c.needed; }
  check(name: keyof Checks, on: boolean) { this.set({ checks: { ...this.state.checks, [name]: on } }); }
  /** The step of the payment on screen, in this wallet. */
  get step(): PaymentStep | null {
    const d = this.state.draft; if (!d) return null;
    const a = this.state.accounts.find((x) => x.address === d.from) ?? this.state.account;
    return paymentStep(d, { signedHere: this.state.signedHere, viewOnly: !!a && a.ownKey === null, sent: !!this.state.sentTxid });
  }
  get canSend(): boolean { const d = this.state.draft; return !!d && d.checked && d.complete && !this.state.sentTxid && (!d.unusualFeeAck || this.state.feeAccepted); }

  private async run(f: () => Promise<void>) {
    this.set({ busy: true, error: "" });
    try { await f(); } catch (e) { this.set({ error: refusalText(messageOf(e)) }); } finally { this.set({ busy: false }); }
  }

  load(): Promise<void> {
    return this.run(async () => {
      const features = await this.core.pq_features();
      const accounts = await this.core.multisig_accounts();
      const bonsaiKeys = await this.core.bonsai_keys();
      const account = this.state.account ? accounts.find((a) => a.id === this.state.account!.id) ?? null : null;
      this.set({ features, accounts, bonsaiKeys, account });
    });
  }

  /** "Show my key code": the same code until a shared address uses it. */
  myKey(): Promise<void> { return this.run(async () => { this.set({ key: await this.core.multisig_my_key() }); }); }
  setEntry(entry: Entry) { this.set({ entry, error: "" }); }

  addKey(text: string) {
    const v = text.trim();
    if (!v) return;
    if (this.state.keys.includes(v)) { this.set({ error: "The same key is listed twice." }); return; }
    this.set({ keys: [...this.state.keys, v], error: "" });
  }
  addMyKey(): Promise<void> { return this.run(async () => { this.addKey((await this.core.multisig_my_key()).address); }); }
  removeKey(i: number) { this.set({ keys: this.state.keys.filter((_, j) => j !== i) }); }
  setK(k: number) { this.set({ k }); }

  create(label: string): Promise<void> {
    return this.run(async () => {
      const a = await this.core.multisig_create(Math.min(this.state.k, this.state.keys.length), [...this.state.keys], label);
      this.set({ account: a, keys: [], checks: NO_CHECKS, entry: "list", accounts: await this.core.multisig_accounts() });
    });
  }

  /** Join with an account file (`watchOnly` false: a file without this wallet's key is refused) or watch one. */
  join(record: string, label: string, watchOnly: boolean): Promise<void> {
    return this.run(async () => {
      const a = await this.core.multisig_join(record, label, watchOnly);
      this.set({ account: a, checks: NO_CHECKS, entry: "list", accounts: await this.core.multisig_accounts() });
    });
  }

  open(id: string) { this.set({ account: this.state.accounts.find((a) => a.id === id) ?? null, draft: null, signedHere: false, sentTxid: "", checks: NO_CHECKS, error: "" }); }

  /** The account file, to save; `saved` is called once the page offered it as a download. The address shows only after. */
  saveFile(offer: (text: string) => void): Promise<void> {
    return this.run(async () => {
      const a = this.state.account; if (!a || !this.checked) return;
      offer(await this.core.multisig_export(a.id));
      const saved = await this.core.multisig_file_saved(a.id);
      this.set({ account: saved, accounts: this.state.accounts.map((x) => x.id === saved.id ? saved : x) });
    });
  }

  /** The account file of the address on screen, to give to a key holder who has not joined yet. */
  exportFile(): Promise<string> { const a = this.state.account; return a ? this.core.multisig_export(a.id) : Promise.reject(new Error("no shared address open")); }

  newPayment(to: string, zat: string, expiryDelta: number): Promise<void> {
    return this.run(async () => {
      const a = this.state.account; if (!a) return;
      if (!/^[0-9]+$/.test(zat) || BigInt(zat) <= 0n) throw new Error("Enter an amount in YEC.");
      if (!Number.isInteger(expiryDelta) || expiryDelta < 4 || expiryDelta > 34560) throw new Error("invalid: pqmultisig-expirydelta-out-of-range: from 4 to 34560 blocks");
      const made = await this.core.multisig_draft_new(a.id, to.trim(), zat, false, expiryDelta);
      this.set({ draft: made, signedHere: false, sentTxid: "", feeAccepted: false });
      // compared with the chain on the same screen, so it can be signed here
      this.set({ draft: await this.core.multisig_describe(made.text) });
    });
  }

  /** "Open a payment": one copy, or several signed apart (put together first); compared with the chain. */
  openPayment(texts: string[]): Promise<void> {
    const t = texts.filter((x) => x.trim() !== "");
    if (!t.length) { this.set({ error: "Paste the payment first." }); return Promise.resolve(); }
    return t.length === 1 ? this.show(t[0]) : this.combine(t);
  }

  /** A payment file to co-sign: the core reads it and compares its coins with the chain first. */
  show(text: string): Promise<void> {
    this.set({ draft: null, signedHere: false, sentTxid: "", feeAccepted: false });
    return this.run(async () => { this.set({ draft: await this.core.multisig_describe(text) }); });
  }

  acceptFee() { this.set({ feeAccepted: true }); }

  sign(): Promise<void> {
    return this.run(async () => {
      const d = this.state.draft; if (!this.canSign || !d) return;
      this.set({ draft: await this.core.multisig_sign(d.text, this.state.feeAccepted ? d.unusualFeeAck ?? undefined : undefined), signedHere: true });
    });
  }

  /** The signed copies joined, then shown with the coins compared with the chain before Send. */
  combine(texts: string[]): Promise<void> {
    this.set({ draft: null, signedHere: false, sentTxid: "", feeAccepted: false });
    return this.run(async () => {
      const joined = await this.core.multisig_combine(texts.filter((t) => t.trim() !== ""));
      this.set({ draft: await this.core.multisig_describe(joined.text) });
    });
  }

  send(): Promise<void> {
    return this.run(async () => {
      const d = this.state.draft; if (!this.canSend || !d) return;
      this.set({ sentTxid: (await this.core.multisig_send(d.text, this.state.feeAccepted ? d.unusualFeeAck ?? undefined : undefined)).txid });
    });
  }
}
