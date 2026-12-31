// The one place the UI talks to the core: a typed RPC to the worker hosting the WebAssembly
// module (yew-web-core). The surface is what web/core-wasm exports (W1a; the DTOs are
// core-wasm/src/dto.rs, camelCase): method names mirror core/src/api.rs, every call is async,
// every error is an Error whose message is "<kind>: <detail>" (kinds: busy, unsupported,
// network, store, gate, build, params, invalid). Amounts are strings (u64 zat / cents), heights
// are numbers. Nothing here constructs bytes; the screens render these DTOs and send intents,
// as app/lib does for Flutter. W2 reconciled the names to the real core (plan §5 W2).
import { PARAMS_CANCELLED } from "./plain";

/** `pq_falcon` / `pq_slh`: the plain-YEC post-quantum forms paired with the receive key (beta2 D-8, D-9):
 *  `sqf…` FN-DSA-512, `sqs…` SLH-DSA-SHA2-128s (testnet `tq…`, regtest `rq…`). */
export type AddressKind = "shielded" | "transparent" | "yed" | "pq_falcon" | "pq_slh" | "pq_bonsai" | "multisig";
export type MoveDirection = "to_private" | "to_public";

export interface Status { version: string; server: string | null; network: string | null; tip: number | null; yellowbackUsable: boolean | null; branchId: string | null }
export interface SyncResult {
  tip: number; scanned_height: number; blocks: number; received_notes: number; millis: number;
  /** The server cannot look up post-quantum addresses: their balance is unknown, not 0; `pq_note` says so (yew#38 review). */
  pq_unindexed?: boolean; pq_note?: string;
  /** Says that the history is still to be read once more; empty when it was. */
  history_note?: string;
  /** The server is behind the chain: says up to which block the balance is known; else empty. */
  behind_note?: string;
}
export interface Progress { scanned_height: number; tip_height: number; percent: number; enhancing: boolean }
export interface ProgressEvent { phase: string; pct: number; height: number; tip: number }
export interface ShieldedBalance { total_zat: string; spendable_zat: string; pending_incoming_zat: string }
export interface Balances {
  yecZat: string; yecReservedZat: string; yecPendingZat: string; yedCents: string; yedPendingCents: string;
  /** Price in cents per YEC (the server's `GetPrice.pMint`); null when undefined. */
  priceCents: string | null; priceMicroUsd: string | null; heldCount: number; syncHeight: number; yedSendMinZat: string;
  shieldedZat: string; shieldedSpendableZat: string; shieldedPendingZat: string; shieldedScannedHeight: number; shieldedSendable: boolean;
  /** YEC at the wallet's own post-quantum keys (in neither balance above), and its split by scheme (beta2 D-8): SLH-DSA, FN-DSA-512, Bonsai (scheme 3, test networks only). */
  pqZat: string; pqSlhZat: string; pqFalconZat: string; pqBonsaiZat: string;
  /** YEC staged for mints in progress: locked to the mint, never in a spendable total. */
  stagedForMintZat: string;
  /** Why the server's fee terms were refused; while set, the FN-DSA-512 and YED balances cannot be computed (WEB-REAL LOW-5). */
  termsRefused?: string | null;
  /** beta7: YEC at the Falcon multisig addresses the wallet follows (post-quantum, in no spendable total); SLH-DSA +
   *  FN-DSA-512 + Bonsai + multisig, every post-quantum YEC shown. */
  multisigZat: string; pqTotalZat: string;
}
/** beta7 (CL-14): a post-quantum feature for the block after the last sync. */
export type FeatureState = "unavailable" | "off" | "scheduled" | "active";
export interface FeatureInfo { name: string; state: FeatureState; height: number | null }
export interface PqFeatures { nextHeight: number; sharedSignatures: FeatureInfo; multisig: FeatureInfo; bonsai: FeatureInfo }
/** What the network supports for the block after the last sync (`network_features`): every screen decides
 *  what to offer from this. `yedArmed`: the last sync's node reported YED armed. */
export interface NetworkFeatures extends PqFeatures {
  pqAddresses: FeatureInfo; falcon: FeatureInfo; slhDsa: FeatureInfo; saplingNoDeposit: FeatureInfo;
  coinbaseStep1: FeatureInfo; coinbaseStep2: FeatureInfo; vault: FeatureInfo; yedArmed: boolean;
}
/** An own Bonsai key and its signature counter (counts as strings). */
export interface BonsaiKeyInfo { index: number; address: string; signaturesUsed: string; signaturesLeft: string; signatureLimit: string }
export interface CosignerKeyInfo { index: number; address: string }
/** A shared address the wallet follows; `address` is "" until its account file was saved. */
export interface MultisigAccountInfo {
  id: string; address: string; saved: boolean; k: number; n: number; label: string; keyAddresses: string[];
  ownKey: number | null;
  /** The place of the own key in `keyAddresses` (null: watch only). */
  ownPlace: number | null;
  /** The check code every key holder compares: 20 characters in five groups (`JJ02-AGP9-QXWA-14WD-SXEP`). */
  checkCode: string;
  balanceZat: string; lockedZat: string; coins: number;
}
/** A multisig payment as the core computed it from the transaction; `text` is the payment file (no secret). */
export interface MultisigDraftInfo {
  id: string; text: string; from: string; inputs: { outpoint: string; amountZat: string }[];
  outputs: { address: string; amountZat: string; change: boolean }[]; feeZat: string; expiryHeight: number;
  signed: number; needed: number; signers: string[]; invalidSigners: string[];
  /** The coins were compared with the chain: only then may it be signed. */
  checked: boolean; complete: boolean; notes: string[]; unusualFeeAck: string | null; feeNote: string | null;
}
export interface HistoryRow {
  txid: string; height: number; pending: boolean; yecDelta: string; yedDelta: string;
  /** "received YEC", "sent private YEC", a Yellowback label, … (the text to show). */
  label: string; verdict: string; kind: string; hasPayload: boolean; shielded: boolean; memo: string;
}
export interface ParamsStatus { present: boolean; bytes: number; needed: number; loaded: boolean }
export interface ParamsProgress { bytesDone: number; bytesTotal: number; name: string }
/** A YEC send, a shield or an unshield (`build::yec_private::YecSendPlan`). */
export interface YecPreview {
  previewId: string; to: string; amountZat: string; amountBumped: boolean; fee: string; change: string; inputs: number;
  usesReserve: boolean; keepsReservedZat: string; expiryHeight: number; txid: string;
  /** "transparent" | "shielded": where the YEC comes from. */
  funding: string; revealsShielded: boolean; memo: string | null; paramsNeeded: boolean;
}
export interface DryRun { valid: boolean; verdict: string; burnedCents: string; wouldBeRejected: boolean; yedInCents: string; yedOutCents: string; accepted: boolean }
export interface YedPreview {
  previewId: string; to: string; cents: string; stage: string; inputs: number; changeCents: string; yecInputs: number;
  feeZat: string; yecChangeZat: string; expiryHeight: number; txid: string; verdict: string; dryRun: DryRun;
  /** review YEW-REVIEW-4 M2: set when the fee is unusual (a separate confirmation; pass unusualFeeAck to confirm). */
  feeNote: string | null; unusualFeeAck: string | null; feePriceMicroUsd: string | null;
}
export type MovePreview = YecPreview;
export interface MintAvailability {
  allowed: boolean; reason: string; mintRequiresArmed: boolean; armed: boolean; attestStatus: string;
  mintableClasses: string[]; enabledClasses: string[]; halts: string[];
}
export interface MintEstimate {
  /** The id the core issued for this estimate: `mint_start` takes only it (and the acknowledgement tokens);
   *  the terms, the carrier fee cap and the source come from the estimate the core keeps (review YEW-REVIEW-10 L2). */
  estimateId: string;
  cents: string; lockBlocks: number; termClass: string; refHeight: number; lockHeight: number; claimHeight: number; expiryHeight: number;
  requiredZat: string; collateralZat: string; feeZat: string; attestFeeZat: string; payee: string; carrierZat: string; tokenZat: string;
  networkFeeZat: string; totalZat: string; availableZat: string; affordable: boolean; pMintMicroUsd: string | null; armed: boolean; bundleSeqs: number[];
  feeNote: string | null; unusualFeeAck: string | null; feePriceMicroUsd: string | null;
  /** The funding source (beta2 D-3): "" = the public balance, else one of the wallet's post-quantum addresses. */
  from: string;
  /** The carrier funding's fee (from a post-quantum address: priced on its signatures' size), in networkFeeZat. */
  carrierFeeZat: string; carrierFeeNote: string | null; unusualCarrierFeeAck: string | null;
}
/** `mint_start`: the carrier, staged; `confirm` funds and broadcasts it and answers the mintId. */
export interface MintStart { previewId: string; cents: string; lockBlocks: number }
export interface MintStatus {
  mintId: number; kind: string; state: string; createdHeight: number; cents: string; lockBlocks: number; termClass: string;
  refHeight: number; lockHeight: number; claimHeight: number; expiryHeight: number; collateralZat: string; feeZat: string;
  attestFeeZat: string; residualZat: string; payee: string; attestPayee: string; bundleSeqs: string; carrierTxid: string;
  mainTxid: string; sweepTxid: string; vaultTxid: string; tip: number; inProgress: boolean; windowOpen: boolean; blocksLeft: number;
  canFinish: boolean; canSweep: boolean; note: string;
}
/** `mint_finish` / `mint_sweep`: the step staged for `confirm`, with the mint's row. */
export interface MintStep { previewId: string; mintId: number; row: MintStatus }
export interface Vault {
  vaultTxid: string; status: string; ownerAddress: string; termClass: string; cents: string; collateralZat: string;
  lockHeight: number; claimHeight: number; mintHeight: number; tip: number; open: boolean; redeemable: boolean;
  blocksUntilRedeem: number; blocksUntilTermEnd: number; earlyRedeem: boolean; earlyRedeemFeeZat: string; earlyRedeemFeeBps: number;
  inTermClaims: boolean; claimThresholdBps: number; claimPriceMicroUsd: string; nearThreshold: boolean; releasable: boolean;
  claimable: boolean; underwaterAtMicroUsd: string; underwater: boolean; closeHeight: number; closingTxid: string; voidReason: string;
  lockTimeSecs: number; claimTimeSecs: number; blocksUntilClaim: number; renewable: boolean; renewLockBlocks: number;
  claimWarning: boolean; claimOpen: boolean; claiming: boolean; reopened: boolean;
}
export interface RedeemPreview {
  previewId: string; vaultTxid: string; kind: string; burnCents: string; extraBurnCents: string; changeCents: string; yedInputs: number;
  feeZat: string; enforcementFeeZat: string; earlyRedeemFeeZat: string; lockHeight: number; payee: string;
  /** The collateral returned to the owner. */
  collateralZat: string; collateralAddress: string; lockTime: number; expiryHeight: number; txid: string;
}
export interface ClaimableItem {
  vaultTxid: string; ownerAddress: string; cents: string; collateralZat: string; claimHeight: number; claimPath: string;
  pClaimMicroUsd: string; feeZat: string; attestFeeZat: string; residualZat: string; claimantZat: string; payee: string;
  claimable: boolean; underwaterAtMicroUsd: string; lockHeight: number; inTerm: boolean;
}
/** The bounds the confirm holds the server to (H-9.3): never more burned, never less paid. */
export interface ClaimPreview { previewId: string; item: ClaimableItem; maxBurnCents: string; minOutZat: string; feeNote: string | null; unusualFeeAck: string | null; feePriceMicroUsd: string | null; }
/** One of the wallet's post-quantum addresses holding plain YEC (a send or mint source, beta2 D-8). */
export interface PqSource { address: string; scheme: number; schemeName: string; balanceZat: string }
/** A mining reward (a coinbase output) at an own address (`api::MiningReward`, beta4): in no balance and no
 *  ordinary send; moved only into Sapling at the exact amount once `maturesIn` is 0 (101 confirmations). */
export interface MiningReward { address: string; postQuantum: boolean; outpoint: string; valueZat: string; height: number; maturesIn: number }
/** A mining reward's move to Sapling (beta4): a shield of a public address's rewards, or a post-quantum send. */
export type RewardPreview = MovePreview | PqSendPreview;
/** The fee of a reward move, whichever its shape. */
export function rewardFeeZat(p: RewardPreview): string { return "feeZat" in p ? p.feeZat : p.fee; }
/** A post-quantum send the server refused for its shared signature, signed again with one signature per coin
 *  and waiting for its own confirmation (`api::PqSendRebuiltInfo`). Nothing was sent. */
export interface PqSendRebuilt {
  /** The send as it is now: the same `previewId`, its own fee, amount, change, size and, when its fee is
   *  unusual, its own `feeNote` and `unusualFeeAck`. */
  preview: PqSendPreview;
  /** The text to show: the server's words, the new fee against the first, every amount that changed. */
  notice: string;
  /** The server's own words for the refusal. */
  refusal: string;
  firstFeeZat: string; firstAmountZat: string; firstChangeZat: string; firstInputs: number;
}
/** A send from a post-quantum address before confirmation (`api::PqSendPreviewInfo`). */
export interface PqSendPreview {
  previewId: string; from: string; schemeName: string; to: string; amountZat: string; amountBumped: boolean;
  feeZat: string; changeZat: string; inputs: number; sizeBytes: number;
  /** null in the browser: there is no clock to measure the signing with ("not measured"). */
  signMillis: number | null;
  feeNote: string | null; unusualFeeAck: string | null; feePriceMicroUsd: string | null; expiryHeight: number; txid: string;
  fromPrivate: boolean;
}
/** A shape the app supports that this build cannot run, and the one-line reason the screen shows. */
export interface Unavailable { shape: "pq_to_private" | "private_to_pq" | "mint_from_private"; reason: string }
/** The acknowledgement tokens an estimate issued, passed back to `mint_start` after their separate confirmations.
 *  The terms the start holds the server to (audit G-2), the carrier fee cap and the source (beta2 D-3) are the
 *  core's stored estimate's, never the page's (review YEW-REVIEW-10 L2). */
export interface MintStartAcks { acceptUnusualFee?: string | null; acceptUnusualCarrierFee?: string | null }
export interface Confirmed { txid: string; verdict: string; mintId: number | null }
export interface AddressCheck { valid: boolean; kind: string; yellowbackForm: boolean; message: string }
export interface AddressPair { ye: string; s: string; path: string; coveredBySeed: boolean; address: string; kind: string }

/** The contract. `MockCore` (mock.ts) and `CoreClient` (the worker) both implement it. */
export interface Core {
  install_storage(): Promise<void>;
  new_seed_words(): Promise<string>;
  latest_height(serverUrl: string, network: string): Promise<number>;
  /** `birthday` 0 = the current tip (a seed made here). Refuses a store holding another seed. */
  open(seedWords: string, birthday: number, serverUrl: string, network: string): Promise<void>;
  open_at(seedWords: string, birthday: number, serverUrl: string, network: string, storeDir: string): Promise<void>;
  /** The store directories on this origin (`yew/<network>`, `yew/<network>/<n>`), sorted. */
  stores(): Promise<string[]>;
  /** Close the wallet if open and delete the store's files (W0.6); the keystore is the shell's. Returns the files removed. */
  forget(storeDir: string): Promise<number>;
  sync(): Promise<SyncResult>;
  progress(): Promise<Progress>;
  shielded_balance(): Promise<ShieldedBalance>;
  receive_address(kind: AddressKind): Promise<string>;
  new_shielded_address(): Promise<string>;
  network(): Promise<string>;
  close(): Promise<void>;
  status(): Promise<Status>;
  set_progress_callback(fn: ((e: ProgressEvent) => void) | null): Promise<void>;
  balances(): Promise<Balances>;
  history(page: number): Promise<HistoryRow[]>;
  params_status(): Promise<ParamsStatus>;
  /** `sources`: base URLs ending in `/`; empty = this page's own server, `/sapling-params/` (download.z.cash sends no CORS header). */
  fetch_params(fn: (p: ParamsProgress) => void, sources?: string[]): Promise<void>;
  /** End the `fetch_params` in progress or waiting: it rejects with "params: The download was cancelled." */
  cancel_params(): Promise<void>;
  send_yec_preview(to: string, zat: string, memo?: string): Promise<YecPreview>;
  send_yed_preview(to: string, cents: string): Promise<YedPreview>;
  /** The wallet's post-quantum addresses holding spendable plain YEC, largest first. */
  pq_sources(): Promise<PqSource[]>;
  /** The mining rewards (coinbase outputs), oldest first, as of the last sync (beta4). */
  mining_rewards(): Promise<MiningReward[]>;
  /** "Move to Sapling" for the mature rewards of the own address `from`: exactly the rewards less the fee, no change;
   *  confirm with `confirm`. A public address's are shielded (a `MovePreview`, proved at confirm); a post-quantum
   *  address's (FN-DSA-512 or SLH-DSA) are signed and proved now with the cached parameters (a `PqSendPreview`;
   *  `params: …` when they are not fetched yet). */
  reward_move_preview(from: string): Promise<RewardPreview>;
  /** A send from the own post-quantum address `from` to an `s…` or post-quantum address; confirm with `confirm`. */
  pq_send_preview(from: string, to: string, zat: string): Promise<PqSendPreview>;
  /** Automatic from post-quantum YEC, for when the private and public path falls short: the first own address,
   *  Falcon, then SLH-DSA, then Bonsai, that covers `zat` and its own fee; null when none does. */
  pq_send_preview_auto(to: string, zat: string): Promise<PqSendPreview | null>;
  /** The shapes the app supports that this build cannot run (hidden by the screens; the core refuses them anyway). */
  unavailable_shapes(): Promise<Unavailable[]>;
  move_preview(direction: MoveDirection, zat: string): Promise<MovePreview>;
  mint_availability(): Promise<MintAvailability>;
  /** `from`: "" (the public balance) or one of the wallet's post-quantum addresses. */
  mint_estimate(cents: string, lockBlocks: number, from?: string): Promise<MintEstimate>;
  mint_start(estimateId: string, acks?: MintStartAcks): Promise<MintStart>;
  mint_finish(mintId: number): Promise<MintStep>;
  mint_sweep(mintId: number): Promise<MintStep>;
  mints(): Promise<MintStatus[]>;
  vaults(): Promise<Vault[]>;
  redeem_preview(vaultTxid: string): Promise<RedeemPreview>;
  claimable(): Promise<ClaimableItem[]>;
  claim_preview(vaultTxid: string): Promise<ClaimPreview>;
  /** The ONLY path that signs and broadcasts; passes gate.rs. A preview with `unusualFeeAck`
   *  needs it back as `acceptUnusualFee` after a separate confirmation; without it the core refuses. */
  confirm(previewId: string, acceptUnusualFee?: string): Promise<Confirmed>;
  /** The rebuilt send kept under `previewId` after `confirm` answered `rebuilt: …`: show it before `confirm_rebuilt`. */
  pq_send_rebuilt(previewId: string): Promise<PqSendRebuilt>;
  /** The second confirmation of a rebuilt send, under the same id. `feeZat` is the fee the user confirmed: the
   *  core sends only when it is the rebuilt send's own. An unusual fee needs the rebuilt send's own acknowledgement. */
  confirm_rebuilt(previewId: string, feeZat: string, acceptUnusualFee?: string): Promise<Confirmed>;
  export_wif(address: string): Promise<string>;
  import_wif(wif: string, birthday?: number): Promise<AddressPair>;
  /** The open wallet's network, or `network` when none is open. */
  validate_address(s: string, network?: string): Promise<AddressCheck>;
  // ---- beta7 (CL-14): feature states, Bonsai keys, Falcon multisig. Files are read by the core only.
  pq_features(): Promise<PqFeatures>;
  network_features(): Promise<NetworkFeatures>;
  bonsai_keys(): Promise<BonsaiKeyInfo[]>;
  multisig_new_key(): Promise<CosignerKeyInfo>;
  /** The key code to give out now: the same until a shared address uses it (`api::multisig_my_key`). */
  multisig_my_key(): Promise<CosignerKeyInfo>;
  multisig_create(k: number, keys: string[], label: string): Promise<MultisigAccountInfo>;
  multisig_join(record: string, label: string, watchOnly: boolean): Promise<MultisigAccountInfo>;
  multisig_accounts(): Promise<MultisigAccountInfo[]>;
  multisig_export(id: string): Promise<string>;
  multisig_file_saved(id: string): Promise<MultisigAccountInfo>;
  multisig_draft_new(id: string, to: string, zat: string, subtractFee: boolean, expiryDelta?: number): Promise<MultisigDraftInfo>;
  multisig_describe(text: string): Promise<MultisigDraftInfo>;
  multisig_sign(text: string, acceptUnusualFee?: string): Promise<MultisigDraftInfo>;
  multisig_combine(texts: string[]): Promise<MultisigDraftInfo>;
  multisig_send(text: string, acceptUnusualFee?: string): Promise<Confirmed>;
}

/** The text to show for any core error: the message verbatim (a gate refusal is the node's verdict). */
export function messageOf(e: unknown): string { return e instanceof Error ? e.message : String(e); }
/** The kind prefix of a core error ("gate", "network", …) or "" for anything else. */
export function kindOf(e: unknown): string {
  const m = messageOf(e); const i = m.indexOf(":"); return i > 0 ? m.slice(0, i).trim() : "";
}

type Pending = { resolve: (v: unknown) => void; reject: (e: unknown) => void };

/** The worker bridge. Calls are dispatched by method name; the two callbacks (sync progress,
 *  params fetch) arrive as `{event}` messages from the worker (worker.ts). */
export class CoreClient implements Core {
  private worker: Worker;
  private seq = 0;
  private pending = new Map<number, Pending>();
  private onProgress: ((e: ProgressEvent) => void) | null = null;
  private onParams: ((p: ParamsProgress) => void) | null = null;

  constructor(worker?: Worker) {
    this.worker = worker ?? new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    this.worker.onmessage = (ev: MessageEvent) => {
      const d = ev.data;
      if (d.event === "progress") { this.onProgress?.(d.value); return; }
      if (d.event === "params") { this.onParams?.(d.value); return; }
      const p = this.pending.get(d.id);
      if (!p) return;
      this.pending.delete(d.id);
      d.ok ? p.resolve(d.value) : p.reject(new Error(d.error));
    };
  }

  private call<T>(method: string, ...args: unknown[]): Promise<T> {
    const id = ++this.seq;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.worker.postMessage({ id, method, args });
    });
  }

  install_storage() { return this.call<void>("install_storage"); }
  new_seed_words() { return this.call<string>("new_seed_words"); }
  // wasm-bindgen crosses a bare u64 / i64 as a BigInt (the DTOs' fields, through serde, are numbers).
  async latest_height(serverUrl: string, network: string) { return Number(await this.call<bigint>("latest_height", serverUrl, network)); }
  async open(seedWords: string, birthday: number, serverUrl: string, network: string) { await this.call("open", seedWords, BigInt(birthday), serverUrl, network); }
  async open_at(seedWords: string, birthday: number, serverUrl: string, network: string, storeDir: string) { await this.call("open_at", seedWords, BigInt(birthday), serverUrl, network, storeDir); }
  stores() { return this.call<string[]>("stores"); }
  forget(storeDir: string) { return this.call<number>("forget", storeDir); }
  sync() { return this.call<SyncResult>("sync"); }
  progress() { return this.call<Progress>("progress"); }
  shielded_balance() { return this.call<ShieldedBalance>("shielded_balance"); }
  receive_address(kind: AddressKind) { return this.call<string>("receive_address", kind); }
  new_shielded_address() { return this.call<string>("new_shielded_address"); }
  network() { return this.call<string>("network"); }
  close() { return this.call<void>("close"); }
  status() { return this.call<Status>("status"); }
  async set_progress_callback(fn: ((e: ProgressEvent) => void) | null) {
    this.onProgress = fn;
    await this.call<void>("set_progress_callback", fn !== null);
  }
  balances() { return this.call<Balances>("balances"); }
  history(page: number) { return this.call<HistoryRow[]>("history", page); }
  params_status() { return this.call<ParamsStatus>("params_status"); }
  async fetch_params(fn: (p: ParamsProgress) => void, sources: string[] = []) {
    this.onParams = fn;
    try { await this.call<void>("fetch_params", sources); } finally { this.onParams = null; }
  }
  cancel_params() { return this.call<void>("cancel_params"); }
  send_yec_preview(to: string, zat: string, memo?: string) { return this.call<YecPreview>("send_yec_preview", to, zat, memo); }
  send_yed_preview(to: string, cents: string) { return this.call<YedPreview>("send_yed_preview", to, cents); }
  pq_sources() { return this.call<PqSource[]>("pq_sources"); }
  mining_rewards() { return this.call<MiningReward[]>("mining_rewards"); }
  reward_move_preview(from: string) { return this.call<RewardPreview>("reward_move_preview", from); }
  pq_send_preview(from: string, to: string, zat: string) { return this.call<PqSendPreview>("pq_send_preview", from, to, zat); }
  pq_send_preview_auto(to: string, zat: string) { return this.call<PqSendPreview | null>("pq_send_preview_auto", to, zat); }
  unavailable_shapes() { return this.call<Unavailable[]>("unavailable_shapes"); }
  move_preview(direction: MoveDirection, zat: string) { return this.call<MovePreview>("move_preview", direction, zat); }
  mint_availability() { return this.call<MintAvailability>("mint_availability"); }
  mint_estimate(cents: string, lockBlocks: number, from = "") { return this.call<MintEstimate>("mint_estimate", cents, lockBlocks, from); }
  mint_start(estimateId: string, acks?: MintStartAcks) { return this.call<MintStart>("mint_start", estimateId, acks ?? null); }
  mint_finish(mintId: number) { return this.call<MintStep>("mint_finish", BigInt(mintId)); }
  mint_sweep(mintId: number) { return this.call<MintStep>("mint_sweep", BigInt(mintId)); }
  mints() { return this.call<MintStatus[]>("mints"); }
  vaults() { return this.call<Vault[]>("vaults"); }
  redeem_preview(vaultTxid: string) { return this.call<RedeemPreview>("redeem_preview", vaultTxid); }
  claimable() { return this.call<ClaimableItem[]>("claimable"); }
  claim_preview(vaultTxid: string) { return this.call<ClaimPreview>("claim_preview", vaultTxid); }
  confirm(previewId: string, acceptUnusualFee?: string) { return this.call<Confirmed>("confirm", previewId, acceptUnusualFee); }
  pq_send_rebuilt(previewId: string) { return this.call<PqSendRebuilt>("pq_send_rebuilt", previewId); }
  confirm_rebuilt(previewId: string, feeZat: string, acceptUnusualFee?: string) { return this.call<Confirmed>("confirm_rebuilt", previewId, feeZat, acceptUnusualFee); }
  export_wif(address: string) { return this.call<string>("export_wif", address); }
  import_wif(wif: string, birthday?: number) { return this.call<AddressPair>("import_wif", wif, birthday === undefined ? undefined : BigInt(birthday)); }
  validate_address(s: string, network?: string) { return this.call<AddressCheck>("validate_address", s, network); }
  pq_features() { return this.call<PqFeatures>("pq_features"); }
  network_features() { return this.call<NetworkFeatures>("network_features"); }
  bonsai_keys() { return this.call<BonsaiKeyInfo[]>("bonsai_keys"); }
  multisig_new_key() { return this.call<CosignerKeyInfo>("multisig_new_key"); }
  multisig_my_key() { return this.call<CosignerKeyInfo>("multisig_my_key"); }
  multisig_create(k: number, keys: string[], label: string) { return this.call<MultisigAccountInfo>("multisig_create", k, keys, label); }
  multisig_join(record: string, label: string, watchOnly: boolean) { return this.call<MultisigAccountInfo>("multisig_join", record, label, watchOnly); }
  multisig_accounts() { return this.call<MultisigAccountInfo[]>("multisig_accounts"); }
  multisig_export(id: string) { return this.call<string>("multisig_export", id); }
  multisig_file_saved(id: string) { return this.call<MultisigAccountInfo>("multisig_file_saved", id); }
  multisig_draft_new(id: string, to: string, zat: string, subtractFee: boolean, expiryDelta?: number) { return this.call<MultisigDraftInfo>("multisig_draft_new", id, to, zat, subtractFee, expiryDelta); }
  multisig_describe(text: string) { return this.call<MultisigDraftInfo>("multisig_describe", text); }
  multisig_sign(text: string, acceptUnusualFee?: string) { return this.call<MultisigDraftInfo>("multisig_sign", text, acceptUnusualFee); }
  multisig_combine(texts: string[]) { return this.call<MultisigDraftInfo>("multisig_combine", texts); }
  multisig_send(text: string, acceptUnusualFee?: string) { return this.call<Confirmed>("multisig_send", text, acceptUnusualFee); }
}

/** One call at a time: the core rejects a second call while one is in progress ("busy"), and
 *  two screens (a recipient check on blur, Preview on click) can race for it. The shell talks
 *  to the core through this queue, so a call waits instead of failing. `cancel_params` does not
 *  wait behind the download it ends; a download still waiting then never starts. */
export function serialized(core: Core): Core {
  let tail: Promise<unknown> = Promise.resolve(), cancels = 0;
  return new Proxy(core, {
    get(target, prop, receiver) {
      const v = Reflect.get(target, prop, receiver);
      if (typeof v !== "function") return v;
      if (prop === "cancel_params") return () => { cancels++; return v.apply(target); };
      return (...args: unknown[]) => {
        const asked = cancels;
        const run = tail.then(() => {
          if (prop === "fetch_params" && asked !== cancels) throw new Error(`params: ${PARAMS_CANCELLED}`);
          return (v as (...a: unknown[]) => unknown).apply(target, args);
        });
        tail = run.catch(() => {});
        return run;
      };
    },
  });
}
