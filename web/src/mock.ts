// MockCore: the W1a contract with canned data, so every screen can be built and tested before
// the wasm binding lands. Dev only: main.ts selects it on the dev server (`?mock=1`) or in a
// VITE_MOCK=1 build, with a keystore database of its own; no other build contains this file. The
// mock never leaves the browser's memory and constructs no bytes: previews are opaque ids.
import type {
  AddressCheck, AddressKind, AddressPair, Balances, ClaimPreview, ClaimableItem, Confirmed, Core, HistoryRow,
  MiningReward, MintAvailability, MintEstimate, MintStart, MintStatus, MintStep, MintStartAcks, MoveDirection, MovePreview, ParamsProgress, ParamsStatus,
  PqSendPreview, PqSendRebuilt, PqSource, Progress, ProgressEvent, RedeemPreview, ShieldedBalance, Status, SyncResult, Unavailable, Vault, YecPreview, YedPreview,
  BonsaiKeyInfo, CosignerKeyInfo, FeatureInfo, MultisigAccountInfo, MultisigDraftInfo, NetworkFeatures, PqFeatures,
} from "./core";

export const MOCK_SEED = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// The wallet's own addresses carry regtest prefixes (the mock's network; src/prefixes.ts): Receive
// shows an address only under the tab its prefix names.
const SHIELDED = "yregtestsapling1qmockshieldedaddress0000000000000000000000000000000000000000qq";
const TRANSPARENT = "smMockTransparentAddress000000000000";
const YED = "yrfMockYedAddress00000000000000000000000000000000000";
const PQ_FALCON = "rqf1MockFalconAddress000000000000000000000000000000000";
const PQ_SLH = "rqs1MockSlhAddress000000000000000000000000000000000000";
/** beta7: the receive key's Bonsai address, the mock's own co-signer key, the other key holders, the shared address. */
export const MOCK_BONSAI = "rqb1MockBonsaiAddress000000000000000000000000000000000";
export const MOCK_COSIGNER = "rqf1MockCosignerKey00000000000000000000000000000000000";
export const MOCK_OTHER_KEYS = ["rqf1MockOtherKeyOne000000000000000000000000000000000", "rqf1MockOtherKeyTwo000000000000000000000000000000000"];
/** The check code of the mock's shared address (the core's pinned vector, `multisig::tests::check_codes`). */
export const MOCK_CHECK_CODE = "JJ02-AGP9-QXWA-14WD-SXEP";
export const MOCK_MULTISIG = "rqk1MockSharedAddress0000000000000000000000000000000000";
const ACCOUNT_FILE = "yew-mock-account:";
const PAYMENT_FILE = "yew-mock-payment:";
/** The regtest answers of core/tests/fixtures/beta7_blockchaininfo.json (-pqbonsaiheight=220; the mock takes 220 for all three). */
function mockFeatures(tip: number, height: number | null): PqFeatures {
  const f = (name: string): FeatureInfo => ({ name, state: height === null ? "off" : tip + 1 >= height ? "active" : "scheduled", height });
  return { nextHeight: tip + 1, sharedSignatures: f("sharedsignatures"), multisig: f("multisig"), bonsai: f("bonsai") };
}
interface MockPayment { id: string; from: string; to: string; inputs: { outpoint: string; amountZat: string }[]; amountZat: string; changeZat: string; feeZat: string; expiryHeight: number; signers: string[] }
const NO_HYBRID = "Not available in the browser: this send needs the wallet's combined private and post-quantum builder, which only the app has. Use the app.";
/** The node's fee for a plain send (yew-core `any_to_any::node_fee`, beta3 item 10): 1,000 zat. */
const FEE = "1000";

export interface MockOptions { delayMs?: number; tip?: number; failNetwork?: boolean; pqUnindexed?: boolean; historyNote?: string; behindNote?: string }

export class MockCore implements Core {
  private isOpen = false;
  private previews = new Map<string, { kind: string; mintId?: number }>();
  private seq = 0;
  private onProgress: ((e: ProgressEvent) => void) | null = null;
  private tip: number;
  private delayMs: number;
  private failNetwork: boolean;
  private pqUnindexed: boolean;
  private historyNote: string;
  private behindNote: string;
  private params: ParamsStatus = { present: false, bytes: 0, needed: 52_000_000, loaded: false };
  private busy = false;
  readonly broadcasts: string[] = [];
  private bal: Balances = {
    yecZat: "250000000", yecReservedZat: "0", yecPendingZat: "0", yedCents: "12500", yedPendingCents: "0",
    priceCents: "52", priceMicroUsd: "520000", heldCount: 1, syncHeight: 1200, yedSendMinZat: "21000",
    shieldedZat: "150000000", shieldedSpendableZat: "150000000", shieldedPendingZat: "0", shieldedScannedHeight: 1200, shieldedSendable: true,
    pqZat: "80000000", pqSlhZat: "30000000", pqFalconZat: "50000000", stagedForMintZat: "0",
    pqBonsaiZat: "0", multisigZat: "0", pqTotalZat: "80000000",
  };
  /** The post-quantum sources (largest first, as the core lists them). */
  pqSourceRows: PqSource[] = [
    { address: PQ_FALCON, scheme: 2, schemeName: "FN-DSA-512", balanceZat: "50000000" },
    { address: PQ_SLH, scheme: 1, schemeName: "SLH-DSA-SHA2-128s", balanceZat: "30000000" },
  ];
  /** When set, a post-quantum send's fee is flagged with this note, and confirm needs the ack. */
  unusualPqFee: string | null = null;
  /** When set, the server refuses the shared signature of a post-quantum send: `confirm` sends nothing, keeps the
   *  send signed again under the same id and answers `rebuilt: …`, as the real core does. */
  refusesShared = false;
  /** The ids whose shared send the server refused. */
  refusedShared: string[] = [];
  /** When set, the rebuilt send's own fee is flagged with this note, and `confirm_rebuilt` needs its own ack. */
  unusualRebuiltFee: string | null = null;
  /** The estimates this core issued, by id (as the real core keeps them; review YEW-REVIEW-10 L2). */
  private issuedEstimates = new Map<string, MintEstimate>();
  /** The last mint_start: the stored estimate it took and the acknowledgements the screen passed. */
  lastMintStart: { estimate: MintEstimate; acks: MintStartAcks | undefined; args: number } | undefined;
  private rows: HistoryRow[] = [
    hist("a1", 1180, "received private YEC", "", "150000000", "0", "", "thanks for lunch", true),
    hist("b2", 1175, "sent YED", "transfer", "-10000", "-2500", "ok", ""),
    hist("c3", 1170, "minted YED", "mint", "-200010000", "10000", "ok", ""),
    hist("d4", 1100, "received YEC", "", "450000000", "0", "", ""),
  ];
  private mintRows: MintStatus[] = [];
  /** The seed each store directory holds (a store refuses another seed, as the core does). */
  private storeSeeds = new Map<string, string>();
  private vaultRows: Vault[] = [vault("c3".repeat(32), YED, "10000", "200000000", 1230, 1290, 1170, 1200)];
  claimRows: ClaimableItem[] = [{
    vaultTxid: "e5".repeat(32), ownerAddress: "ye1OtherOwner00000000000000000000000", cents: "5000",
    collateralZat: "120000000", claimHeight: 1190, claimPath: "a", pClaimMicroUsd: "520000", feeZat: "100000", attestFeeZat: "0", residualZat: "0",
    claimantZat: "119900000", payee: "s1MinerPayee000000000000000000000000", claimable: true, underwaterAtMicroUsd: "400000", lockHeight: 1150, inTerm: false,
  }];
  /** As the real core: a claim's carrier needs one confirmation before its CLAIM (mint_finish) can go out.
   *  The test "mines" it here; `lapse` closes the window instead (the carrier is then swept back). */
  confirmCarriers(lapse = false) {
    for (const m of this.mintRows) {
      if (m.state !== "CARRIER_SENT") continue;
      if (lapse) Object.assign(m, { state: "LAPSED", inProgress: false, canFinish: false, canSweep: true, windowOpen: false, note: "window closed before the main transaction" });
      else Object.assign(m, { state: "CARRIER_CONFIRMED", canFinish: true });
    }
  }

  /** The chain grows by `n` blocks (the auto-sync tests; `latest_height` and `sync` see it). */
  mine(n = 1) { this.tip += n; }
  /** Sets the public balance's pending amount (a transaction of the wallet's waiting for a block). */
  setPendingZat(zat: string) { this.bal.yecPendingZat = zat; }
  /** The network fails (or works again) from now on. */
  setFailNetwork(fail: boolean) { this.failNetwork = fail; }
  constructor(o: MockOptions = {}) { this.tip = o.tip ?? 1200; this.delayMs = o.delayMs ?? 0; this.failNetwork = !!o.failNetwork; this.pqUnindexed = !!o.pqUnindexed; this.historyNote = o.historyNote ?? ""; this.behindNote = o.behindNote ?? ""; }

  private async step<T>(f: () => T): Promise<T> {
    if (this.busy) throw new Error("busy: a call is in progress");
    this.busy = true;
    try { if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs)); return f(); } finally { this.busy = false; }
  }
  private need() { if (!this.isOpen) throw new Error("store: no wallet is open"); }
  private net() { if (this.failNetwork) throw new Error("network: the server did not answer"); }
  private preview(kind: string, extra: object = {}): string {
    const id = `p${++this.seq}`; this.previews.set(id, { kind, ...extra }); return id;
  }

  install_storage() { return this.step(() => {}); }
  new_seed_words() { return this.step(() => MOCK_SEED); }
  latest_height(_s: string, _n: string) { return this.step(() => { this.net(); return this.tip; }); }
  open(seedWords: string, b: number, s: string, n = "regtest") { return this.open_at(seedWords, b, s, n, `yew/${n}`); }
  open_at(seedWords: string, _b: number, _s: string, _n: string, dir: string) {
    return this.step(() => {
      if (seedWords.trim().split(/\s+/).length < 12) throw new Error("invalid: not a recovery phrase");
      this.net();
      const held = this.storeSeeds.get(dir);
      if (held !== undefined && held !== seedWords) throw new Error("store: wallet file belongs to another seed (private store)");
      this.storeSeeds.set(dir, seedWords); this.isOpen = true;
    });
  }
  stores() { return this.step(() => [...this.storeSeeds.keys()].sort()); }
  forget(dir: string) { return this.step(() => { this.isOpen = false; return this.storeSeeds.delete(dir) ? 3 : 0; }); }
  sync() {
    return this.step(() => {
      this.need(); this.net();
      for (let i = 1; i <= 4; i++) this.onProgress?.({ phase: "scan", pct: i * 25, height: this.tip - 4 + i, tip: this.tip });
      return { tip: this.tip, scanned_height: this.tip, blocks: 4, received_notes: 0, millis: 12, pq_unindexed: this.pqUnindexed, pq_note: this.pqUnindexed ? "post-quantum addresses not looked up" : "", history_note: this.historyNote, behind_note: this.behindNote } as SyncResult;
    });
  }
  progress() { return this.step(() => ({ scanned_height: this.tip, tip_height: this.tip, percent: 100, enhancing: false } as Progress)); }
  shielded_balance() { return this.step(() => ({ total_zat: this.bal.shieldedZat, spendable_zat: this.bal.shieldedSpendableZat, pending_incoming_zat: "0" } as ShieldedBalance)); }
  receive_address(kind: AddressKind) { return this.step(() => { this.need(); return kind === "shielded" ? SHIELDED : kind === "yed" ? YED : kind === "pq_falcon" ? PQ_FALCON : kind === "pq_slh" ? PQ_SLH : kind === "pq_bonsai" ? this.bonsaiAddress() : kind === "multisig" ? this.sharedAddress() : TRANSPARENT; }); }
  private bonsaiAddress(): string {
    if (this.featureHeight === null || this.tip + 1 < this.featureHeight) throw new Error("build: pqbonsai-not-active: Bonsai addresses cannot be used on this network yet");
    return MOCK_BONSAI;
  }
  private sharedAddress(): string {
    const a = this.accountRows.find((x) => x.saved);
    if (!a) throw new Error("invalid: Save the account file. Your recovery phrase alone cannot restore this address.");
    return a.address;
  }
  new_shielded_address() { return this.step(() => { this.need(); return SHIELDED.replace("0000qq", `${++this.seq}`.padStart(4, "0") + "qq"); }); }
  network() { return this.step(() => "regtest"); }
  close() { return this.step(() => { this.isOpen = false; }); }
  status() { return this.step(() => ({ version: "mock", server: this.isOpen ? "localhost:8080" : null, network: this.isOpen ? "regtest" : null, tip: this.tip, yellowbackUsable: true, branchId: "6d5b7a31" } as Status)); }
  async set_progress_callback(fn: ((e: ProgressEvent) => void) | null) { this.onProgress = fn; }
  balances() { return this.step(() => { this.need(); return { ...this.bal }; }); }
  history(page: number) { return this.step(() => { this.need(); return page === 0 ? [...this.rows] : []; }); }
  params_status() { return this.step(() => ({ ...this.params })); }
  private cancelled = false;
  async cancel_params() { this.cancelled = true; }
  async fetch_params(fn: (p: ParamsProgress) => void, _sources: string[] = []) {
    this.cancelled = false;
    return this.step(() => {
      if (this.cancelled) throw new Error("params: The download was cancelled.");
      this.net();
      for (const [name, total] of [["sapling-spend.params", 47_958_396], ["sapling-output.params", 3_592_860]] as const) {
        fn({ bytesDone: 0, bytesTotal: total, name }); fn({ bytesDone: total, bytesTotal: total, name });
      }
      this.params = { present: true, bytes: 51_551_256, needed: 0, loaded: true };
    });
  }
  send_yec_preview(to: string, zat: string, memo?: string) {
    return this.step(() => {
      this.need();
      const check = checkAddress(to);
      if (!check.valid) throw new Error("invalid: not an address of this network");
      if (check.kind === "yed") throw new Error("invalid: YEC cannot be sent to a YED address");
      if (memo && check.kind !== "sapling") throw new Error("invalid: a message needs a private (ys1…) recipient");
      const amount = BigInt(zat);
      if (amount <= 0n) throw new Error("invalid: amount");
      const priv = BigInt(this.bal.shieldedSpendableZat);
      const fromPrivate = amount + BigInt(FEE) <= priv;
      if (!fromPrivate && amount + BigInt(FEE) > BigInt(this.bal.yecZat) + priv) throw new Error(`build: insufficient-yec: need ${amount + BigInt(FEE)} zat, have ${BigInt(this.bal.yecZat) + priv} zat available`);
      if (fromPrivate && check.kind !== "sapling" && !this.params.present) throw new Error("params: the proving files are not fetched");
      return yec(this.preview("yec", { zat, fromPrivate }), to, zat, fromPrivate ? (priv - amount - BigInt(FEE)).toString() : (BigInt(this.bal.yecZat) - amount - BigInt(FEE)).toString(),
        fromPrivate ? "shielded" : "transparent", fromPrivate && check.kind !== "sapling", memo ?? null, this.tip);
    });
  }
  pq_sources() { return this.step(() => { this.need(); return this.pqSourceRows.map((x) => ({ ...x })); }); }
  /** beta4: the wallet's mining rewards (none unless a test sets them). */
  rewardRows: MiningReward[] = [];
  mining_rewards() { return this.step(() => { this.need(); return this.rewardRows.map((x) => ({ ...x })); }); }
  reward_move_preview(from: string) {
    return this.step(() => {
      this.need();
      const rows = this.rewardRows.filter((r) => r.address === from && r.maturesIn === 0);
      if (!rows.length) throw new Error("build: This address holds no mature mining reward (a mining reward can be moved after 101 confirmations).");
      const total = rows.reduce((a, r) => a + BigInt(r.valueZat), 0n);
      if (rows[0].postQuantum) {
        // signed and proved at preview with the cached parameters (one Sapling output proof)
        if (!this.params.present) throw new Error("params: Private sending needs a one-time download of 52 MB (the Sapling proving parameters).");
        const slh = from.startsWith("rqs"); const fee = slh ? 84000n : 20000n;
        const ack = this.unusualPqFee ? `accept-unusual-fee:${fee}:mock` : null;
        return this.pqPreview({ previewId: "", from, schemeName: slh ? "SLH-DSA-SHA2-128s" : "FN-DSA-512", to: SHIELDED, amountZat: (total - fee).toString(),
          amountBumped: false, feeZat: fee.toString(), changeZat: "0", inputs: rows.length, sizeBytes: slh ? 8300 : 1900, signMillis: null,
          feeNote: this.unusualPqFee, unusualFeeAck: ack, feePriceMicroUsd: null, expiryHeight: this.tip + 40, txid: "", fromPrivate: false } as PqSendPreview, true);
      }
      return yec(this.preview("reward"), SHIELDED, (total - BigInt(FEE)).toString(), "0", "transparent", false, null, this.tip) as MovePreview;
    });
  }
  unavailable_shapes() {
    return this.step(() => [
      { shape: "pq_to_private", reason: NO_HYBRID }, { shape: "private_to_pq", reason: NO_HYBRID },
      { shape: "mint_from_private", reason: "Not available in the browser: funding a mint from the private balance needs the wallet's combined private and post-quantum builder, which only the app has. Use the app." },
    ] as Unavailable[]);
  }
  pq_send_preview(from: string, to: string, zat: string) {
    return this.step(() => {
      this.need();
      const src = this.pqSourceRows.find((x) => x.address === from);
      if (!src) throw new Error("build: From address does not belong to this node, post-quantum key not found.");
      const check = checkAddress(to);
      if (check.kind === "sapling") throw new Error("unsupported: Sending from a post-quantum address to a private (ys1…) address is not available in the browser (the app has it).");
      if (!check.valid || check.kind === "pq") throw new Error("invalid: not a YEC address of this network");
      const slh = src.scheme === 1; const fee = slh ? 84000n : 20000n;
      if (BigInt(zat) + fee > BigInt(src.balanceZat)) throw new Error("build: Insufficient funds");
      const ack = this.unusualPqFee ? `accept-unusual-fee:${fee}:mock` : null;
      return this.pqPreview({ previewId: "", from, schemeName: src.schemeName, to, amountZat: zat, amountBumped: false, feeZat: fee.toString(),
        changeZat: (BigInt(src.balanceZat) - BigInt(zat) - fee).toString(), inputs: 1, sizeBytes: slh ? 8300 : 1900, signMillis: null,
        feeNote: this.unusualPqFee, unusualFeeAck: ack, feePriceMicroUsd: null, expiryHeight: this.tip + 40, txid: "", fromPrivate: false } as PqSendPreview, false);
    });
  }
  /** As the core's `build_pq_send_automatic`: Falcon, then SLH-DSA, then Bonsai, largest first; the first address
   *  that covers `zat` and its own fee pays it, or null. */
  pq_send_preview_auto(to: string, zat: string) {
    const order = (x: PqSource) => (x.scheme === 2 ? 0 : x.scheme === 1 ? 1 : 2);
    const fee = (x: PqSource) => (x.scheme === 2 ? 20000n : 84000n);
    const src = [...this.pqSourceRows].sort((a, b) => order(a) - order(b) || (BigInt(b.balanceZat) > BigInt(a.balanceZat) ? 1 : -1))
      .find((x) => BigInt(x.balanceZat) >= BigInt(zat) + fee(x));
    return src ? this.pq_send_preview(src.address, to, zat) : this.step((): PqSendPreview | null => { this.need(); return null; });
  }
  /** What `network_features` answers: post-quantum addresses from `pqHeight` (null: none), YED armed or not. */
  pqHeight: number | null = 100;
  noDepositHeight: number | null = null;
  vaultHeight: number | null = 100;
  yedArmed = false;
  network_features() {
    return this.step((): NetworkFeatures => {
      this.need();
      const f = (name: string, height: number | null): FeatureInfo => ({ name, state: height === null ? "off" : this.tip + 1 >= height ? "active" : "scheduled", height });
      return { ...mockFeatures(this.tip, this.featureHeight), pqAddresses: f("pqaddresses", this.pqHeight), falcon: f("falcon", this.pqHeight), slhDsa: f("slhdsa", this.pqHeight),
        saplingNoDeposit: f("saplingnodeposit", this.noDepositHeight), coinbaseStep1: f("coinbasestep1", this.pqHeight), coinbaseStep2: f("coinbasestep2", null),
        vault: f("vault", this.vaultHeight), yedArmed: this.yedArmed };
    });
  }
  /** Review YEW-REVIEW-5 L4: when set, a YED send's fee is flagged with this note, and confirm needs the ack. */
  unusualYedFee: string | null = null;
  /** Review YEW-REVIEW-5 M2: when set, a finish's confirm without this ack is refused as the core refuses it. */
  finishFeeAck: string | null = null;
  /** The core's judgement of the node's answer on a YED preview. */
  yedAccepted = true;
  send_yed_preview(to: string, cents: string) {
    return this.step(() => {
      this.need();
      const check = checkAddress(to);
      if (!check.valid || check.kind === "sapling") throw new Error("invalid: YED can only be sent to a public address (yb… or s…)");
      if (BigInt(cents) <= 0n || BigInt(cents) > BigInt(this.bal.yedCents)) throw new Error("build: insufficient YED");
      const verdict = "ok: valid, burns nothing, would be accepted";
      const ack = this.unusualYedFee ? `accept-unusual-fee:${FEE}:mock` : null;
      return { feeNote: this.unusualYedFee, unusualFeeAck: ack, feePriceMicroUsd: null, previewId: this.preview("yed", { cents, ack }), to, cents, stage: "ready", inputs: 1, changeCents: (BigInt(this.bal.yedCents) - BigInt(cents)).toString(), yecInputs: 1, feeZat: FEE, yecChangeZat: "0", expiryHeight: this.tip + 40, txid: "", verdict,
        dryRun: { valid: false, verdict, burnedCents: "0", wouldBeRejected: false, yedInCents: this.bal.yedCents, yedOutCents: this.bal.yedCents, accepted: this.yedAccepted } } as YedPreview;
    });
  }
  move_preview(direction: MoveDirection, zat: string) {
    return this.step(() => {
      this.need();
      const from = direction === "to_private" ? BigInt(this.bal.yecZat) : BigInt(this.bal.shieldedSpendableZat);
      if (BigInt(zat) + BigInt(FEE) > from) throw new Error("build: insufficient YEC");
      if (!this.params.present) throw new Error("params: the proving files are not fetched");
      return yec(this.preview("move"), direction === "to_private" ? SHIELDED : TRANSPARENT, zat, (from - BigInt(zat) - BigInt(FEE)).toString(), direction === "to_private" ? "transparent" : "shielded", false, null, this.tip) as MovePreview;
    });
  }
  mint_availability() {
    return this.step(() => { this.need(); this.net(); return { allowed: true, reason: "", mintRequiresArmed: false, armed: false, attestStatus: "UNARMED", mintableClasses: ["A", "B", "C"], enabledClasses: ["A", "B", "C"], halts: [] } as MintAvailability; });
  }
  mint_estimate(cents: string, lockBlocks: number, from = "") {
    return this.step(() => {
      this.need(); this.net();
      if (from === "private") throw new Error("unsupported: Funding a mint from the private balance is not available in the browser (the app has it).");
      const src = from ? this.pqSourceRows.find((x) => x.address === from) : null;
      if (from && !src) throw new Error("invalid: Fund the mint from your public balance or one of your post-quantum (sqf…/sqs…) addresses.");
      const carrierFee = src ? (src.scheme === 1 ? 84000n : 20000n) : 1000n;
      if (BigInt(cents) <= 0n) throw new Error("invalid: amount");
      if (lockBlocks < 10) throw new Error("invalid: the lock must be inside one term class");
      const collateral = (BigInt(cents) * 100000000n * 3n) / BigInt(this.bal.priceCents ?? "0");
      const total = collateral + 100000n + carrierFee + 10000n + 10000n;
      const available = src ? BigInt(src.balanceZat) : BigInt(this.bal.yecZat);
      const e = {
        estimateId: `e${this.issuedEstimates.size + 1}`,
        cents, lockBlocks, termClass: lockBlocks < 1000 ? "A" : lockBlocks < 10000 ? "B" : "C", refHeight: this.tip,
        lockHeight: this.tip + lockBlocks, claimHeight: this.tip + lockBlocks + 60, expiryHeight: this.tip + 40,
        requiredZat: collateral.toString(), collateralZat: collateral.toString(), feeZat: "100000", attestFeeZat: "0", payee: "s1MinerPayee000000000000000000000000",
        carrierZat: (collateral + 100000n).toString(), tokenZat: "10000", networkFeeZat: (carrierFee + 10000n).toString(), totalZat: total.toString(), availableZat: available.toString(),
        affordable: total <= available, pMintMicroUsd: "520000", armed: false, bundleSeqs: [],
        feeNote: null, unusualFeeAck: null, feePriceMicroUsd: null, from, carrierFeeZat: carrierFee.toString(), carrierFeeNote: null, unusualCarrierFeeAck: null,
      } as MintEstimate;
      this.issuedEstimates.set(e.estimateId, { ...e });
      return e;
    });
  }
  /** The carrier, staged: confirm funds it and answers the mintId (as the real core). */
  mint_start(estimateId: string, acks?: MintStartAcks, ...rest: unknown[]) {
    return this.step(() => {
      this.need();
      const e = this.issuedEstimates.get(estimateId); if (!e) throw new Error("invalid: This estimate is no longer valid. Estimate the mint again.");
      this.lastMintStart = { estimate: { ...e }, acks, args: 2 + rest.length };
      return { previewId: this.preview("carrier", { cents: e.cents, lockBlocks: e.lockBlocks }), cents: e.cents, lockBlocks: e.lockBlocks } as MintStart;
    });
  }
  /** The MINT, staged for confirm; "build: …" until the carrier is confirmed. */
  mint_finish(mintId: number) {
    return this.step(() => {
      const m = this.mintRows.find((x) => x.mintId === mintId); if (!m) throw new Error(`invalid: no mint with id ${mintId}`);
      if (!m.canFinish) throw new Error("build: the carrier is not confirmed yet");
      return { previewId: this.preview("finish", { mintId }), mintId, row: { ...m } } as MintStep;
    });
  }
  mint_sweep(mintId: number) {
    return this.step(() => { const m = this.mintRows.find((x) => x.mintId === mintId); if (!m) throw new Error(`invalid: no mint with id ${mintId}`); return { previewId: this.preview("sweep", { mintId }), mintId, row: { ...m } } as MintStep; });
  }
  mints() { return this.step(() => this.mintRows.map((m) => ({ ...m }))); }
  vaults() { return this.step(() => { this.need(); return this.vaultRows.map((v) => ({ ...v })); }); }
  redeem_preview(vaultTxid: string) {
    return this.step(() => {
      const v = this.vaultRows.find((x) => x.vaultTxid === vaultTxid); if (!v) throw new Error("store: no such vault");
      if (!v.open) throw new Error("build: the vault is closed");
      if (BigInt(this.bal.yedCents) < BigInt(v.cents)) throw new Error("build: not enough YED to burn");
      return { previewId: this.preview("redeem", { vaultTxid }), vaultTxid, kind: v.redeemable ? "redeem" : "early", burnCents: v.cents, extraBurnCents: "0", changeCents: (BigInt(this.bal.yedCents) - BigInt(v.cents)).toString(), yedInputs: 1,
        feeZat: "100000", enforcementFeeZat: "100000", earlyRedeemFeeZat: v.redeemable ? "0" : "2000000", lockHeight: v.lockHeight, payee: "s1MinerPayee000000000000000000000000",
        collateralZat: v.collateralZat, collateralAddress: TRANSPARENT, lockTime: 0, expiryHeight: this.tip + 40, txid: "" } as RedeemPreview;
    });
  }
  claimable() { return this.step(() => { this.need(); this.net(); return this.claimRows.map((c) => ({ ...c })); }); }
  claim_preview(vaultTxid: string) {
    return this.step(() => {
      const c = this.claimRows.find((x) => x.vaultTxid === vaultTxid); if (!c) throw new Error("store: not claimable");
      if (BigInt(this.bal.yedCents) < BigInt(c.cents)) throw new Error("build: not enough YED to burn");
      return { previewId: this.preview("claim", { vaultTxid }), item: { ...c }, maxBurnCents: c.cents, minOutZat: c.claimantZat } as ClaimPreview;
    });
  }
  /** Keep a post-quantum preview under a new id (`reward`: a reward move, whose amount is the coins less the fee). */
  private pqPreview(p: PqSendPreview, reward: boolean): PqSendPreview {
    const out = { ...p }; out.previewId = this.preview("pq", { ack: p.unusualFeeAck, pq: out, reward }); return out;
  }
  /** The rebuilt send the core keeps for `p` (five times the fee: one signature per coin), as `Rebuilt::notice` words it. */
  private rebuild(p: PqSendPreview, reward: boolean): PqSendRebuilt {
    const more = BigInt(p.feeZat) * 4n; const fee = BigInt(p.feeZat) + more;
    const ack = this.unusualRebuiltFee ? `accept-unusual-fee:${fee}:rebuilt` : null;
    const preview: PqSendPreview = { ...p, feeZat: fee.toString(), feeNote: this.unusualRebuiltFee, unusualFeeAck: ack, sizeBytes: p.sizeBytes * 2,
      amountZat: reward ? (BigInt(p.amountZat) - more).toString() : p.amountZat, changeZat: reward ? "0" : (BigInt(p.changeZat) - more).toString() };
    const refusal = "send rejected (-26): 64: pq-shared-signature-not-yet";
    return { preview, refusal, firstFeeZat: p.feeZat, firstAmountZat: p.amountZat, firstChangeZat: p.changeZat, firstInputs: p.inputs,
      notice: `The server refused the send: ${refusal}. It does not accept one signature for several coins of an address yet. The send was signed again, each coin by itself, and is not sent yet. Fee: ${fee} zat instead of ${p.feeZat} zat. Confirm the new fee to send it.` };
  }
  /** As the real core: the rebuilt send kept under `previewId`, or `invalid: …`. */
  pq_send_rebuilt(previewId: string) {
    return this.step(() => {
      const p = this.previews.get(previewId) as { kind: string; rebuilt?: PqSendRebuilt } | undefined;
      if (p?.kind !== "pqRebuilt" || !p.rebuilt) throw new Error("invalid: This preview is no longer valid. Start again.");
      return { ...p.rebuilt, preview: { ...p.rebuilt.preview } };
    });
  }
  /** As the real core: sends the rebuilt send only when `feeZat` is its own fee, and its own acknowledgement came. */
  confirm_rebuilt(previewId: string, feeZat: string, acceptUnusualFee?: string) {
    return this.step(() => {
      const p = this.previews.get(previewId) as { kind: string; rebuilt?: PqSendRebuilt } | undefined;
      if (p?.kind !== "pqRebuilt" || !p.rebuilt) throw new Error("invalid: This preview is no longer valid. Start again.");
      const q = p.rebuilt.preview;
      if (feeZat !== q.feeZat) throw new Error(`rebuilt: ${p.rebuilt.notice}`);
      if (q.unusualFeeAck && acceptUnusualFee !== q.unusualFeeAck) throw new Error("unusual-fee: this fee needs its own confirmation.");
      if (!q.unusualFeeAck && acceptUnusualFee) throw new Error("unusual-fee: the acknowledgement does not match this transaction's fee; start again");
      this.previews.delete(previewId);
      this.broadcasts.push(previewId);
      return { txid: `${(this.seq++).toString(16).padStart(2, "0")}`.repeat(32), verdict: "", mintId: null } as Confirmed;
    });
  }
  confirm(previewId: string, acceptUnusualFee?: string) {
    return this.step(() => {
      const p = this.previews.get(previewId) as { kind: string; mintId?: number; vaultTxid?: string; cents?: string; lockBlocks?: number; ack?: string | null; pq?: PqSendPreview; reward?: boolean; rebuilt?: PqSendRebuilt } | undefined;
      if (!p) throw new Error("gate: unknown or expired preview");
      // the core's rule: this call never sends a rebuilt send
      if (p.kind === "pqRebuilt") throw new Error(`rebuilt: ${p.rebuilt!.notice}`);
      if (p.ack && acceptUnusualFee !== p.ack) throw new Error("unusual-fee: this fee needs its own confirmation.");
      if (p.kind === "pq" && this.refusesShared && p.pq) {
        // the shared send went out and the server refused it: signed again, kept under the same id, not sent
        const rebuilt = this.rebuild(p.pq, !!p.reward);
        this.previews.set(previewId, { kind: "pqRebuilt", rebuilt } as { kind: string });
        this.refusedShared.push(previewId);
        throw new Error(`rebuilt: ${rebuilt.notice}`);
      }
      if (p.kind === "finish" && this.finishFeeAck && acceptUnusualFee !== this.finishFeeAck) {
        this.previews.delete(previewId);
        throw new Error(`unusual-fee: the fee changed after you confirmed, so nothing was sent. It is now 0.5 YEC for 900 bytes. You accepted 0.1 YEC for 900 bytes at the start (0.1 YEC at this size). To pay it, confirm again with the acknowledgement ${this.finishFeeAck}; otherwise the carrier lapses at the end of its window and can then be swept back.`);
      }
      this.previews.delete(previewId);
      const txid = `${(this.seq++).toString(16).padStart(2, "0")}`.repeat(32);
      this.broadcasts.push(previewId);
      let mintId: number | null = null;
      if (p.kind === "carrier") {
        mintId = ++this.seq;
        this.mintRows.push(mintRow(mintId, p.cents!, p.lockBlocks!, txid, this.tip));
      }
      if (p.kind === "claim") {
        // the real core's confirm of a claim: the carrier only, and the row of kind "claim" (wasm confirm)
        const c = this.claimRows.find((x) => x.vaultTxid === p.vaultTxid)!;
        mintId = ++this.seq;
        this.mintRows.push({ ...mintRow(mintId, c.cents, 0, txid, this.tip), kind: "claim", collateralZat: c.collateralZat, feeZat: c.feeZat, canFinish: false, vaultTxid: c.vaultTxid });
      }
      const fin = p.kind === "finish" ? this.mintRows.find((x) => x.mintId === p.mintId) : undefined;
      if (fin && fin.kind === "claim") {
        mintId = fin.mintId;
        Object.assign(fin, { state: "MAIN_SENT", canFinish: false, mainTxid: txid });
        this.bal.yedCents = (BigInt(this.bal.yedCents) - BigInt(fin.cents)).toString();
        this.claimRows = this.claimRows.filter((x) => x.vaultTxid !== fin.vaultTxid);
      } else if (p.kind === "finish") {
        const m = this.mintRows.find((x) => x.mintId === p.mintId)!; mintId = m.mintId;
        m.state = "DONE"; m.inProgress = false; m.canFinish = false; m.mainTxid = txid; m.vaultTxid = txid;
        this.vaultRows.unshift(vault(txid, YED, m.cents, m.collateralZat, this.tip + m.lockBlocks, this.tip + m.lockBlocks + 60, this.tip, this.tip));
        this.bal.yedCents = (BigInt(this.bal.yedCents) + BigInt(m.cents)).toString();
      }
      if (p.kind === "sweep") { const m = this.mintRows.find((x) => x.mintId === p.mintId)!; mintId = m.mintId; m.state = "SWEPT"; m.inProgress = false; m.canSweep = false; m.sweepTxid = txid; }
      if (p.kind === "redeem") { const v = this.vaultRows.find((x) => x.vaultTxid === p.vaultTxid)!; v.open = false; v.status = "CLOSED"; }
      this.rows.unshift(hist(txid.slice(0, 2), 0, p.kind, p.kind, "-10000", "0", "ok", "", false, true));
      return { txid, verdict: "ok", mintId } as Confirmed;
    });
  }
  export_wif(address: string) { return this.step(() => { if (address !== TRANSPARENT && address !== YED) throw new Error("invalid: not an own transparent address"); return "cMockWifKey0000000000000000000000000000000000000000"; }); }
  import_wif(wif: string, _b?: number) {
    return this.step(() => {
      if (!wif.startsWith("c") && !wif.startsWith("L") && !wif.startsWith("K")) throw new Error("invalid: not a WIF");
      return { ye: YED, s: TRANSPARENT, path: "imported", coveredBySeed: false, address: TRANSPARENT, kind: "transparent" } as AddressPair;
    });
  }
  // ---- beta7 (CL-14): feature states, Bonsai keys, Falcon multisig. The files are text the mock reads back,
  // and it refuses them as the core does (`build: <node's error name>: …`): a coin whose amount differs from
  // the chain's, files of different payments, too few signatures, an expired payment.
  /** The first-use height of the three features (null: none, every feature off). */
  featureHeight: number | null = 220;
  bonsaiKeyRows: BonsaiKeyInfo[] = [{ index: 0, address: MOCK_BONSAI, signaturesUsed: "12", signaturesLeft: "2097140", signatureLimit: "2097152" }];
  accountRows: MultisigAccountInfo[] = [];
  /** The coins of the shared address on the chain: outpoint -> zat. */
  chainCoins = new Map<string, string>([["aa".repeat(32) + ":0", "300000000"]]);
  private savedFiles = new Set<string>();
  private ms(code: string, detail: string): Error { return new Error(`build: ${code}: ${detail}`); }
  private accountInfo(saved: boolean, label: string): MultisigAccountInfo {
    return { id: "ab".repeat(32), address: saved ? MOCK_MULTISIG : "", saved, k: 2, n: 3, label, keyAddresses: [MOCK_COSIGNER, ...MOCK_OTHER_KEYS], ownKey: 0, ownPlace: 0, checkCode: MOCK_CHECK_CODE, balanceZat: "300000000", lockedZat: "0", coins: 1 };
  }
  private draftOf(p: MockPayment, checked: boolean): MultisigDraftInfo {
    return {
      id: p.id, text: PAYMENT_FILE + JSON.stringify(p), from: p.from, inputs: p.inputs.map((x) => ({ ...x })),
      outputs: [{ address: p.to, amountZat: p.amountZat, change: false }, ...(p.changeZat !== "0" ? [{ address: p.from, amountZat: p.changeZat, change: true }] : [])],
      feeZat: p.feeZat, expiryHeight: p.expiryHeight, signed: p.signers.length, needed: 2, signers: [...p.signers], invalidSigners: [],
      checked, complete: p.signers.length >= 2, notes: [], unusualFeeAck: null, feeNote: null,
    };
  }
  private readPayment(text: string): MockPayment {
    const t = text.trim();
    if (!t.startsWith(PAYMENT_FILE)) throw this.ms("pqmultisig-container-malformed", "not a payment file");
    let p: MockPayment;
    try { p = JSON.parse(t.slice(PAYMENT_FILE.length)) as MockPayment; } catch { throw this.ms("pqmultisig-container-malformed", "not a payment file"); }
    if (p.from !== MOCK_MULTISIG) throw this.ms("pqmultisig-unknown-policy", "this wallet does not follow that address");
    return p;
  }
  /** The coins compared with the chain (`MultisigDraft::check_amounts`). */
  private check(p: MockPayment) {
    this.net();
    for (const i of p.inputs) {
      if (this.chainCoins.get(i.outpoint) !== i.amountZat) throw this.ms("pqmultisig-amount-mismatch", `the coin ${i.outpoint} is not what the file says`);
    }
    if (p.expiryHeight !== 0 && p.expiryHeight <= this.tip) throw this.ms("pqmultisig-expired", "");
  }
  pq_features() { return this.step(() => { this.need(); return mockFeatures(this.tip, this.featureHeight); }); }
  bonsai_keys() { return this.step(() => { this.need(); return this.bonsaiKeyRows.map((k) => ({ ...k })); }); }
  multisig_my_key() { return this.step((): CosignerKeyInfo => { this.need(); return { index: 0, address: MOCK_COSIGNER }; }); }
  multisig_new_key() { return this.step((): CosignerKeyInfo => { this.need(); return { index: 0, address: MOCK_COSIGNER }; }); }
  multisig_create(k: number, keys: string[], label: string) {
    return this.step(() => {
      this.need();
      if (keys.length < 2 || keys.length > 16) throw this.ms("pqmultisig-n-out-of-range", "a shared address has 2 to 16 keys");
      if (k < 1 || k > keys.length) throw this.ms("pqmultisig-k-out-of-range", "at least 1 key and at most every key must sign");
      if (new Set(keys).size !== keys.length) throw this.ms("pqmultisig-duplicate-key", "");
      const bad = keys.findIndex((x) => !/^rqf/.test(x));
      if (bad >= 0) throw this.ms("pqmultisig-key-scheme", `key ${bad + 1} is not an FN-DSA-512 key`);
      if (!keys.includes(MOCK_COSIGNER)) throw this.ms("pqmultisig-no-key", "this wallet has none of the keys");
      const a = this.accountInfo(false, label); this.accountRows = [a]; return { ...a };
    });
  }
  multisig_join(record: string, label: string, watchOnly: boolean) {
    return this.step(() => {
      this.need();
      if (!record.trim().startsWith(ACCOUNT_FILE)) throw this.ms("pqmultisig-record-mismatch", "not an account file");
      if (!record.includes(MOCK_COSIGNER) && !watchOnly) throw this.ms("pqmultisig-no-key", "this wallet has none of the keys");
      const a = { ...this.accountInfo(this.savedFiles.has("ab".repeat(32)), label), ownKey: record.includes(MOCK_COSIGNER) ? 0 : null, ownPlace: record.includes(MOCK_COSIGNER) ? 0 : null };
      this.accountRows = [a]; return { ...a };
    });
  }
  multisig_accounts() { return this.step(() => { this.need(); return this.accountRows.map((a) => ({ ...a })); }); }
  multisig_export(id: string) { return this.step(() => { this.need(); if (!this.accountRows.some((a) => a.id === id)) throw this.ms("pqmultisig-unknown-policy", ""); return ACCOUNT_FILE + JSON.stringify({ k: 2, keys: [MOCK_COSIGNER, ...MOCK_OTHER_KEYS] }); }); }
  multisig_file_saved(id: string) {
    return this.step(() => {
      this.need();
      const a = this.accountRows.find((x) => x.id === id);
      if (!a) throw this.ms("pqmultisig-unknown-policy", "");
      this.savedFiles.add(id); Object.assign(a, { saved: true, address: MOCK_MULTISIG }); return { ...a };
    });
  }
  multisig_draft_new(id: string, to: string, zat: string, _subtractFee: boolean, expiryDelta?: number) {
    return this.step(() => {
      this.need();
      if (!this.accountRows.some((a) => a.id === id)) throw this.ms("pqmultisig-unknown-policy", "");
      const delta = expiryDelta ?? 1152;
      if (delta < 4 || delta > 34560) throw this.ms("pqmultisig-expirydelta-out-of-range", "from 4 to 34560 blocks");
      const [outpoint, coin] = [...this.chainCoins.entries()][0];
      const fee = "10000", change = BigInt(coin) - BigInt(zat) - BigInt(fee);
      if (change < 0n) throw new Error("build: insufficient funds at the shared address");
      const p: MockPayment = { id: "cd".repeat(32), from: MOCK_MULTISIG, to, inputs: [{ outpoint, amountZat: coin }], amountZat: zat, changeZat: change.toString(), feeZat: fee, expiryHeight: this.tip + delta, signers: [] };
      return this.draftOf(p, false);
    });
  }
  multisig_describe(text: string) { return this.step(() => { this.need(); const p = this.readPayment(text); this.check(p); return this.draftOf(p, true); }); }
  multisig_sign(text: string, _ack?: string) {
    return this.step(() => {
      this.need(); const p = this.readPayment(text); this.check(p);
      if (!p.signers.includes(MOCK_COSIGNER)) p.signers.push(MOCK_COSIGNER);
      return this.draftOf(p, true);
    });
  }
  multisig_combine(texts: string[]) {
    return this.step(() => {
      this.need();
      const all = texts.map((t) => this.readPayment(t));
      if (!all.length) throw this.ms("pqmultisig-container-malformed", "no file");
      const first = all[0];
      for (const q of all) {
        const { signers: _a, ...x } = q, { signers: _b, ...y } = first;
        if (JSON.stringify(x) !== JSON.stringify(y)) throw this.ms("pqmultisig-container-mismatch", "the files are of different transactions");
      }
      const signers = [...new Set(all.flatMap((q) => q.signers))];
      return this.draftOf({ ...first, signers }, false);
    });
  }
  multisig_send(text: string, _ack?: string) {
    return this.step((): Confirmed => {
      this.need(); const p = this.readPayment(text); this.check(p);
      if (p.signers.length < 2) throw this.ms("pqmultisig-incomplete", `${p.signers.length} of 2 signatures`);
      const txid = "ms".repeat(32); this.broadcasts.push(txid); return { txid, verdict: "", mintId: null };
    });
  }
  validate_address(s: string, _n?: string) { return this.step(() => checkAddress(s)); }
}

/** The core's kinds: `sapling`, `p2pkh` (with `yellowbackForm` for the ye… form), `p2sh`. */
export function checkAddress(s: string): AddressCheck {
  const t = s.trim();
  if (/^(ys1|yregtestsapling1)[a-z0-9]{20,}$/.test(t)) return { valid: true, kind: "sapling", yellowbackForm: false, message: "" };
  if (/^ye1?[A-Za-z0-9]{20,}$/.test(t)) return { valid: true, kind: "p2pkh", yellowbackForm: true, message: "" };
  if (/^r?qf1?[A-Za-z0-9]{20,}$/.test(t) || /^r?qs1?[A-Za-z0-9]{20,}$/.test(t)) return { valid: true, kind: "pq_yec", yellowbackForm: false, message: "" };
  if (/^yr[fs][A-Za-z0-9]{20,}$/.test(t)) return { valid: true, kind: "pq", yellowbackForm: true, message: "" };
  if (/^(s1|sm)[A-Za-z0-9]{20,}$/.test(t)) return { valid: true, kind: "p2pkh", yellowbackForm: false, message: "" };
  return { valid: false, kind: "", yellowbackForm: false, message: "not an address of this network" };
}

function hist(pair: string, height: number, label: string, kind: string, yecDelta: string, yedDelta: string, verdict: string, memo: string, shielded = false, pending = false): HistoryRow {
  return { txid: pair.repeat(32), height, pending, yecDelta, yedDelta, label, verdict, kind, hasPayload: kind !== "", shielded, memo };
}
function yec(previewId: string, to: string, zat: string, change: string, funding: string, revealsShielded: boolean, memo: string | null, tip: number): YecPreview {
  return { previewId, to, amountZat: zat, amountBumped: false, fee: FEE, change, inputs: 1, usesReserve: false, keepsReservedZat: "0", expiryHeight: tip + 40, txid: "", funding, revealsShielded, memo, paramsNeeded: funding === "shielded" };
}
function vault(vaultTxid: string, owner: string, cents: string, collateralZat: string, lockHeight: number, claimHeight: number, mintHeight: number, tip: number): Vault {
  return {
    vaultTxid, status: "ACTIVE", ownerAddress: owner, termClass: "A", cents, collateralZat, lockHeight, claimHeight, mintHeight, tip,
    open: true, redeemable: tip >= lockHeight, blocksUntilRedeem: lockHeight - tip, blocksUntilTermEnd: lockHeight - tip, earlyRedeem: true, earlyRedeemFeeZat: "2000000", earlyRedeemFeeBps: 100,
    inTermClaims: true, claimThresholdBps: 12500, claimPriceMicroUsd: "520000", nearThreshold: false, releasable: false, claimable: false, underwaterAtMicroUsd: "400000", underwater: false,
    closeHeight: 0, closingTxid: "", voidReason: "", lockTimeSecs: (lockHeight - tip) * 75, claimTimeSecs: (claimHeight - tip) * 75, blocksUntilClaim: claimHeight - tip, renewable: false, renewLockBlocks: 0,
    claimWarning: false, claimOpen: false, claiming: false, reopened: false,
  };
}
function mintRow(mintId: number, cents: string, lockBlocks: number, carrierTxid: string, tip: number): MintStatus {
  return {
    mintId, kind: "mint", state: "CARRIER_SENT", createdHeight: tip, cents, lockBlocks, termClass: "A", refHeight: tip, lockHeight: tip + lockBlocks, claimHeight: tip + lockBlocks + 60, expiryHeight: tip + 40,
    collateralZat: "57692307692", feeZat: "100000", attestFeeZat: "0", residualZat: "0", payee: "s1MinerPayee000000000000000000000000", attestPayee: "", bundleSeqs: "", carrierTxid, mainTxid: "", sweepTxid: "", vaultTxid: "",
    tip, inProgress: true, windowOpen: true, blocksLeft: 40, canFinish: true, canSweep: false, note: "",
  };
}
