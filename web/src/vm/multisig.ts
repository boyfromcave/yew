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
  /** The co-signer key to give to the other key holders (its sqf… address). */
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
  busy: boolean;
  error: string;
}

export class MultisigVm extends Vm<MultisigState> {
  constructor(private core: Core) {
    super({ features: null, accounts: [], bonsaiKeys: [], key: null, keys: [], k: 2, account: null, draft: null, signedHere: false, sentTxid: "", feeAccepted: false, busy: false, error: "" });
  }

  /** Shared addresses are offered while the next block may use them, or while one is followed. */
  get offered(): boolean { return this.state.features?.multisig.state === "active" || this.state.accounts.length > 0; }
  /** New addresses and payments only while the network uses them. */
  get active(): boolean { return this.state.features?.multisig.state === "active"; }
  /** Bonsai only on a test network where it is in use (the core says "unavailable" on mainnet). */
  get bonsaiOffered(): boolean { return this.state.features?.bonsai.state === "active"; }
  /** The Sign button: the coins were compared with the chain, not signed here yet, any unusual fee accepted. */
  get canSign(): boolean { const d = this.state.draft; return !!d && d.checked && !this.state.signedHere && !d.complete && (!d.unusualFeeAck || this.state.feeAccepted); }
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

  newKey(): Promise<void> { return this.run(async () => { this.set({ key: await this.core.multisig_new_key() }); }); }

  addKey(text: string) {
    const v = text.trim();
    if (!v) return;
    if (this.state.keys.includes(v)) { this.set({ error: "The same key is listed twice." }); return; }
    this.set({ keys: [...this.state.keys, v], error: "" });
  }
  addMyKey(): Promise<void> { return this.run(async () => { this.addKey((await this.core.multisig_new_key()).address); }); }
  removeKey(i: number) { this.set({ keys: this.state.keys.filter((_, j) => j !== i) }); }
  setK(k: number) { this.set({ k }); }

  create(label: string): Promise<void> {
    return this.run(async () => {
      const a = await this.core.multisig_create(Math.min(this.state.k, this.state.keys.length), [...this.state.keys], label);
      this.set({ account: a, keys: [], accounts: await this.core.multisig_accounts() });
    });
  }

  join(record: string, label: string, watchOnly: boolean): Promise<void> {
    return this.run(async () => {
      const a = await this.core.multisig_join(record, label, watchOnly);
      this.set({ account: a, accounts: await this.core.multisig_accounts() });
    });
  }

  open(id: string) { this.set({ account: this.state.accounts.find((a) => a.id === id) ?? null, draft: null, signedHere: false, sentTxid: "", error: "" }); }

  /** The account file, to save; `saved` is called once the page offered it as a download. The address shows only after. */
  saveFile(offer: (text: string) => void): Promise<void> {
    return this.run(async () => {
      const a = this.state.account; if (!a) return;
      offer(await this.core.multisig_export(a.id));
      const saved = await this.core.multisig_file_saved(a.id);
      this.set({ account: saved, accounts: this.state.accounts.map((x) => x.id === saved.id ? saved : x) });
    });
  }

  newPayment(to: string, zat: string, expiryDelta: number): Promise<void> {
    return this.run(async () => {
      const a = this.state.account; if (!a) return;
      if (!/^[0-9]+$/.test(zat) || BigInt(zat) <= 0n) throw new Error("Enter an amount in YEC.");
      if (!Number.isInteger(expiryDelta) || expiryDelta < 4 || expiryDelta > 34560) throw new Error("invalid: pqmultisig-expirydelta-out-of-range: from 4 to 34560 blocks");
      this.set({ draft: await this.core.multisig_draft_new(a.id, to.trim(), zat, false, expiryDelta), signedHere: false, sentTxid: "", feeAccepted: false });
    });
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
