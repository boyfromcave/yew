// Send (send.dart): asset YED/YEC, address, amount, a message for ys1… recipients, preview
// (fee, where the YEC comes from, the reveal warning, the node's dry-run verdict for YED),
// slide-to-confirm → confirm(previewId), result. Every core error is shown verbatim.
// Sends between address types (beta2 D-8, as app/lib/screens/send.dart): a From chooser offers
// Automatic (private first, then public: ECC or private to s…/ys1…/sqf…/sqs…) and each of the
// wallet's post-quantum addresses (to s…/sqf…/sqs…); the shapes the browser build cannot run
// (post-quantum to ys1…, private to post-quantum) are named by the core (`unavailable_shapes`)
// and shown as one line instead of an option. A post-quantum preview shows the fee, the signed
// size and the signing time ("not measured" here), and a flagged fee its separate confirmation.
import type { Balances, Core, MoveDirection, NetworkFeatures, ParamsProgress, PqSendPreview, PqSendRebuilt, PqSource, Unavailable, YecPreview, YedPreview } from "../core";
import { kindOf, messageOf } from "../core";
import { parseYecZat, parseYedCents } from "../format";
import { Vm } from "./base";
import { localize } from "../prefixes";
import { downloadSource, withoutLabel } from "../plain";
import { formatYec } from "../format";
import { type DownloadResult, STARTING, downloadParamsFiles } from "./params";

export type Asset = "yed" | "yec";
export interface SendState {
  asset: Asset; to: string; amount: string; memo: string; toKind: string; busy: boolean; error: string; errorKind: string;
  yec: YecPreview | null; yed: YedPreview | null; move: YecPreview | null; txid: string;
  /** The user pressed "Pay this fee" for the current preview's unusual fee (review YEW-REVIEW-5 L4). */
  feeAccepted: boolean;
  /** The YEC source: "" = automatic (private first, then public), else one of `sources`' addresses. */
  from: string;
  /** The wallet's post-quantum addresses holding plain YEC (the From chooser). */
  sources: PqSource[];
  /** The shapes this build cannot run, with the core's one-line reason. */
  unavailable: Unavailable[];
  pq: PqSendPreview | null;
  /** Set when the server refused `pq`'s shared signature and the core signed the send again (`rebuilt: …`):
   *  `pq` is then the rebuilt send, shown with this notice, and the next slide is its own confirmation. */
  rebuilt: PqSendRebuilt | null;
  /** The `yec` preview's recipient is private (ys1…), from that preview's own address check. */
  yecToPrivate: boolean;
  /** The direction `move` was previewed for (the Move screen shows only a preview of its own direction). */
  moveDirection: MoveDirection | null;
  /** The private sending files are in the browser cache (asked with each preview that needs them). */
  paramsReady: boolean;
  /** Their download runs, and its last progress. */
  downloading: boolean; fetching: ParamsProgress | null;
  /** They were downloaded for the preview shown. */
  downloaded: boolean;
}

/** Why a valid address of `kind` is not a destination for `asset` (app/lib/screens/send.dart
 *  `destinationMismatch`): the post-quantum forms are asset-bound (D-Q-20/D-Q-21). */
export function destinationMismatch(asset: Asset, kind: string): string | null {
  if (asset === "yec" && kind === "pq") return localize("This is a post-quantum YED address (ybf…/ybs…). To send YEC to the same wallet, ask for its sqf… or sqs… address.");
  if (asset === "yed" && kind === "pq_yec") return localize("This is a post-quantum YEC address (sqf…/sqs…): it receives YEC, not YED. Ask for a yb… address.");
  return null;
}

/** The core's refusal of a send over the post-quantum input limit names a node RPC; the wallet says what to do
 *  instead (send.dart `sendErrorText`). Every other text is shown as the core gave it. */
export function sendErrorText(core: string): string {
  const m = /This send needs (\d+) post-quantum inputs, more than the (\d+) one transaction may carry/.exec(core);
  if (!m) return core;
  return `This send needs ${m[1]} post-quantum coins, more than the ${m[2]} one transaction may carry. Send a smaller amount, or first move part of this address's YEC to your own Falcon address in smaller sends.`;
}

/** A YEC send no source can cover (the core's `insufficient-yec: need N zat, have H zat available`), in YEC
 *  (send.dart `yecShortText`). Without post-quantum YEC: N with the public path's fee. With it (Automatic tried
 *  every address) no fee is quoted, each source has its own; the largest one balance is named. */
export function yecShortText(core: string, sources: PqSource[], zat: bigint): string {
  const m = /insufficient-yec: need (\d+) zat, have (\d+) zat available/.exec(core);
  if (!m) return sendErrorText(core);
  const have = BigInt(m[2]);
  if (!sources.length) return `Not enough YEC: this send needs ${formatYec(m[1])} YEC with its fee, and ${formatYec(have.toString())} YEC is private and public.`;
  const most = sources.reduce((a, x) => (BigInt(x.balanceZat) > a ? BigInt(x.balanceZat) : a), have);
  return `Not enough YEC: one send pays from one place, and none holds ${formatYec(zat.toString())} YEC plus its fee. The most one place holds is ${formatYec(most.toString())} YEC.`;
}

/** Under Sapling no-deposit only the private balance pays a ys1… (D5). */
export function noDepositShortText(privateZat: string): string {
  return `Only your private balance can pay a private address on this network. You have ${formatYec(privateZat)} YEC private.`;
}

/** The fee class of a source row: null = the private balance, 1 SLH-DSA, 2 Falcon, 3 Bonsai. */
export function feeClassOf(scheme: number | null): string { return scheme === null || scheme === 2 ? "low fee" : "higher fee"; }

export class SendVm extends Vm<SendState> {
  /** Bumped by every change that makes an answer in flight stale (reset: the asset, the source, the
   *  direction, "Change"): a preview asked for before it is dropped, never shown (beta3). */
  private gen = 0;
  /** `hosted`: a hosted build, whose download errors must not name the mirror field it does not show.
   *  `paramsSources`: where the download fetches from (Settings' Source; none = the core's). */
  /** `features`: the network's features (YED armed, post-quantum, no-deposit); `balances`: Home's last balances. */
  constructor(private core: Core, asset: Asset = "yec", private hosted = !!import.meta.env.VITE_DEFAULT_SERVER, private paramsSources: () => string[] = () => [],
    private features: () => NetworkFeatures | null = () => null, private balances: () => Balances | null = () => null) {
    super({ asset, to: "", amount: "", memo: "", toKind: "", busy: false, error: "", errorKind: "", yec: null, yed: null, move: null, txid: "", feeAccepted: false, from: "", sources: [], unavailable: [], pq: null, rebuilt: null, moveDirection: null, yecToPrivate: false, paramsReady: false, downloading: false, fetching: null, downloaded: false });
  }
  /** `g`: the generation a preview was asked for in; its error is dropped, like its answer, once the
   *  user has left that selection (beta3 review). A confirm passes none: its error always shows. */
  private async run(f: () => Promise<void>, g?: number) {
    this.set({ busy: true, error: "", errorKind: "" });
    try { await f(); } catch (e) { if (g === undefined || g === this.gen) this.set({ error: messageOf(e), errorKind: kindOf(e) }); } finally { this.set({ busy: false }); }
  }
  reset() { this.gen++; this.set({ yec: null, yed: null, move: null, moveDirection: null, pq: null, rebuilt: null, error: "", errorKind: "", txid: "", feeAccepted: false, downloaded: false }); }
  setAsset(asset: Asset) { this.set({ asset }); this.reset(); }
  get yedArmed(): boolean { return !!this.features()?.yedArmed; }
  get pqActive(): boolean { return this.features()?.pqAddresses.state === "active"; }
  get noDepositActive(): boolean { return this.features()?.saplingNoDeposit.state === "active"; }
  /** YED is offered only where it is armed: elsewhere the screen is YEC. */
  syncAsset() { if (this.features() && !this.yedArmed && this.state.asset !== "yec") this.setAsset("yec"); }
  /** A private recipient under no-deposit: only the private balance can pay it, every other source is off (D5). */
  get privateOnly(): boolean { return this.state.asset === "yec" && this.noDepositActive && this.state.toKind === "sapling"; }
  /** The From chooser's contents: the post-quantum sources and what this build cannot do. A source that
   *  dropped out of the list (spent, a refresh) falls back to Automatic (review YEW-REVIEW-3 L5). */
  async loadSources() {
    try {
      const [sources, unavailable] = await Promise.all([this.core.pq_sources(), this.core.unavailable_shapes()]);
      const from = sources.some((x) => x.address === this.state.from) ? this.state.from : "";
      this.set({ sources, unavailable, from });
    } catch (e) { this.set({ error: messageOf(e), errorKind: kindOf(e) }); }
  }
  setFrom(from: string) { this.set({ from }); this.reset(); }
  /** The core's reason a shape cannot run here, or null when it can. */
  unavailableReason(shape: Unavailable["shape"]): string | null { return this.state.unavailable.find((u) => u.shape === shape)?.reason ?? null; }
  /** The chosen post-quantum source cannot pay the current recipient in this build (ys1…): the reason, else null. */
  get blockedReason(): string | null {
    const s = this.state;
    if (s.asset !== "yec" || !s.from || s.toKind !== "sapling") return null;
    return this.unavailableReason("pq_to_private");
  }
  /** Records the recipient; re-renders only when its kind changes (a memo field appears for ys1…). */
  async setTo(to: string) {
    this.state.to = to;
    const k = to.trim() ? await this.core.validate_address(to.trim()).catch(() => ({ valid: false, kind: "" })) : { valid: false, kind: "" };
    // the recipient changed again while this one was checked: its answer is not the field's
    if (this.state.to !== to) return;
    const toKind = k.valid ? k.kind : "";
    // the message field exists only for a private recipient: when it goes, its text goes with it (a hidden
    // message the user cannot see or clear would refuse every later preview)
    if (toKind !== this.state.toKind) this.set(toKind === "sapling" ? { toKind } : { toKind, memo: "" });
  }
  get toPrivate() { return this.state.asset === "yec" && !this.state.from && this.state.toKind === "sapling"; }
  get memoBytes() { return new TextEncoder().encode(this.state.memo).length; }
  preview() {
    const g = this.gen;
    return this.run(async () => {
      const s = this.state; const to = s.to.trim();
      if (!to) throw new Error("invalid: enter an address");
      const check = await this.core.validate_address(to);
      // private-ness from this check of this address, never from an older field check
      const toPrivate = s.asset === "yec" && !s.from && check.valid && check.kind === "sapling";
      if (check.valid) { const wrong = destinationMismatch(s.asset, check.kind); if (wrong) throw new Error(`invalid: ${wrong}`); }
      if (s.asset === "yed") {
        if (check.kind === "sapling") throw new Error(localize("invalid: YED can only be sent to a public address (yb… or s…)."));
        const cents = parseYedCents(s.amount); if (cents === null || cents <= 0n) throw new Error("invalid: enter an amount in dollars, like 25.00");
        const yed = await this.core.send_yed_preview(to, cents.toString());
        if (g === this.gen) this.set({ yed, yec: null, feeAccepted: false });
      } else {
        const zat = parseYecZat(s.amount); if (zat === null || zat <= 0n) throw new Error("invalid: enter an amount in YEC, like 0.5");
        if (s.memo && !toPrivate) throw new Error("invalid: a message needs a private (ys1…) recipient");
        if (this.memoBytes > 512) throw new Error("invalid: the message is longer than 512 bytes");
        if (s.from) {
          // from a post-quantum address: the core plans and signs (build::pq_send); its refusals verbatim
          const blocked = check.kind === "sapling" ? this.unavailableReason("pq_to_private") : null;
          if (blocked) throw new Error(`unsupported: ${blocked}`);
          const pq = await this.core.pq_send_preview(s.from, to, zat.toString()).catch((e) => { throw new Error(`${kindOf(e) || "build"}: ${sendErrorText(withoutLabel(messageOf(e)))}`); });
          if (g === this.gen) this.set({ pq, yec: null, yed: null, feeAccepted: false });
          return;
        }
        const toSapling = check.valid && check.kind === "sapling";
        const noDeposit = toSapling && this.noDepositActive;
        // D5: under no-deposit only the private balance pays a ys1…; said before any build
        const priv = this.balances()?.shieldedSpendableZat;
        if (noDeposit && priv !== undefined && zat > BigInt(priv)) throw new Error(`invalid: ${noDepositShortText(priv)}`);
        let yec: YecPreview;
        try { yec = await this.core.send_yec_preview(to, zat.toString(), toPrivate && s.memo ? s.memo : undefined); }
        catch (e) {
          // D3a: private and public fall short; where post-quantum is active the core pays from the first own
          // post-quantum address (Falcon, SLH-DSA, then Bonsai) that covers the send and its own fee
          const short = /insufficient-yec: need/.test(messageOf(e));
          if (!short) throw new Error(`${kindOf(e) || "build"}: ${sendErrorText(withoutLabel(messageOf(e)))}`);
          const auto = noDeposit || toSapling || !this.pqActive || !s.sources.length ? null : await this.core.pq_send_preview_auto(to, zat.toString());
          if (!auto) throw new Error(`build: ${yecShortText(messageOf(e), s.sources, zat)}`);
          if (g === this.gen) this.set({ pq: auto, yec: null, yed: null, feeAccepted: false });
          return;
        }
        const paramsReady = await this.paramsReadyFor(yec);
        if (g === this.gen) this.set({ yec, paramsReady, yed: null, yecToPrivate: toSapling });
      }
    }, g);
  }
  /** The preview shown is proved at confirm and the private sending files are missing: no confirm yet. */
  get paramsMissing(): boolean { return this.provesAtConfirm && !this.state.paramsReady; }
  private get provesAtConfirm(): boolean { return !!(this.state.yec ?? this.state.move)?.paramsNeeded; }
  /** Whether a preview can be proved: its `paramsNeeded` says only that no prover is loaded yet, and
   *  confirm loads a cached one. A failed check counts as missing (the download reads the cache first). */
  private async paramsReadyFor(p: YecPreview): Promise<boolean> {
    return !p.paramsNeeded || this.core.params_status().then((s) => s.present, () => false);
  }
  /** Asks again on a visit: the files may have been fetched in Settings meanwhile. */
  async recheckParams() {
    const p = this.state.yec ?? this.state.move;
    if (p && this.paramsMissing && !this.state.downloading && await this.paramsReadyFor(p)) this.set({ paramsReady: true });
  }
  /** The address a download would use. */
  get paramsFrom(): string { return downloadSource(this.paramsSources); }
  /** Download the private sending files (52 MB, once; the core checks them against its pins). It goes on
   *  after "Change"; the form is then not redrawn under the user's typing, and an error is dropped. */
  async downloadParams(): Promise<DownloadResult> {
    if (this.state.downloading) return "failed";
    const update = (patch: Partial<SendState>) => { if (this.provesAtConfirm) this.set(patch); else Object.assign(this.state, patch); };
    this.set({ downloading: true, fetching: STARTING, error: "", errorKind: "" });
    const { result, error } = await downloadParamsFiles(this.core, this.paramsSources, this.hosted, (fetching) => this.setProgress({ fetching }));
    const ready = result === "ready";
    update({ downloading: false, fetching: null, paramsReady: ready, downloaded: ready && this.provesAtConfirm, ...(this.provesAtConfirm ? { error, errorKind: "" } : {}) });
    return result;
  }
  cancelDownload() { void this.core.cancel_params().catch(() => {}); }
  /** Move YEC between the own private and public balances. */
  movePreview(direction: MoveDirection, amount: string) {
    const g = this.gen;
    return this.run(async () => {
      const zat = parseYecZat(amount); if (zat === null || zat <= 0n) throw new Error("invalid: enter an amount in YEC");
      const move = await this.core.move_preview(direction, zat.toString());
      const paramsReady = await this.paramsReadyFor(move);
      // the direction changed meanwhile (reset): this preview moves the other way, so it is not shown
      if (g === this.gen) this.set({ move, paramsReady, moveDirection: direction });
    }, g);
  }
  get previewId(): string { const s = this.state; return s.yed?.previewId ?? s.pq?.previewId ?? s.yec?.previewId ?? s.move?.previewId ?? ""; }
  /** The flagged fee's note (null when the fee is usual). */
  get feeNote(): string | null { return this.state.yed?.feeNote ?? this.state.pq?.feeNote ?? null; }
  /** The flagged fee's acknowledgement the core needs back (null when the fee is usual). */
  get feeAck(): string | null { return this.state.yed?.unusualFeeAck ?? this.state.pq?.unusualFeeAck ?? null; }
  /** The user's own confirmation of an unusual fee (the separate step; the slider stays off until then). */
  acceptFee() { this.set({ feeAccepted: true }); }
  /** The broadcast of the preview `id`. A rebuilt send goes out only by its own confirmation, naming the fee the
   *  card shows. A post-quantum send the core answers with `rebuilt: …` was not sent: the rebuilt one is fetched
   *  and shown in its place (null), its unusual fee, if any, to be accepted anew; nothing else is done. */
  private async send(id: string, ack: string | undefined) {
    const rebuilt = this.state.rebuilt;
    if (rebuilt) return this.core.confirm_rebuilt(id, rebuilt.preview.feeZat, ack);
    try { return await this.core.confirm(id, ack); }
    catch (e) {
      if (kindOf(e) !== "rebuilt" || !this.state.pq) throw e;
      const again = await this.core.pq_send_rebuilt(id);
      this.set({ rebuilt: again, pq: again.preview, feeAccepted: false });
      return null;
    }
  }
  /** The one path that signs and broadcasts. An unusual fee's acknowledgement goes back only after
   *  acceptFee(); without it the core refuses and nothing is sent. */
  confirm() {
    return this.run(async () => {
      const id = this.previewId; if (!id) throw new Error("invalid: nothing to confirm");
      if (this.state.yed?.dryRun?.accepted === false) throw new Error("gate: the node refused this preview; nothing was sent");
      const ack = this.feeAck;
      if (ack && !this.state.feeAccepted) throw new Error("invalid: this fee is unusual; press \"Pay this fee\" first");
      if (this.paramsMissing) throw new Error("invalid: download the private sending files first");
      const r = await this.send(id, ack ?? undefined).catch((e) => {
        // the browser dropped its cache since the preview: the card offers the download again
        if (kindOf(e) === "params" && this.provesAtConfirm) Object.assign(this.state, { paramsReady: false, downloaded: false });
        throw e;
      });
      if (!r) return;
      // a sent payment's form is done with: the next send starts empty (its message included)
      this.set({ txid: r.txid, yec: null, yed: null, move: null, moveDirection: null, pq: null, rebuilt: null, feeAccepted: false, downloaded: false, to: "", toKind: "", amount: "", memo: "" });
    });
  }
}
