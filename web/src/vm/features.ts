// What the network supports (the app's AppState.features, `network_features`): read at open and after every
// sync. The screens decide what to offer from it: the Receive picker, Home's places, Send's sources and YED.
// The pure helpers below are the app's tables (app/lib/address_types.dart, widgets/balance_places.dart,
// screens/network.dart), kept here so vitest pins them.
import type { AddressKind, Balances, BonsaiKeyInfo, Core, FeatureInfo, NetworkFeatures } from "../core";
import { Vm } from "./base";

export interface FeaturesState { features: NetworkFeatures | null }

export class FeaturesVm extends Vm<FeaturesState> {
  constructor(private core: Core) { super({ features: null }); }
  /** Before a sync the core has no tip: the features stay as they were (null at first). */
  async load() { try { this.set({ features: await this.core.network_features() }); } catch { /* not synced yet */ } }
  clear() { this.set({ features: null }); }
  get yedArmed(): boolean { return !!this.state.features?.yedArmed; }
  get pqActive(): boolean { return this.state.features?.pqAddresses.state === "active"; }
  get falconActive(): boolean { return this.state.features?.falcon.state === "active"; }
  get noDepositActive(): boolean { return this.state.features?.saplingNoDeposit.state === "active"; }
  get vaultActive(): boolean { return this.state.features?.vault.state === "active"; }
}

// ---- Ratings and rows of the Receive picker (address_types.dart)

export interface AddressRating { lowFees: number; security: number; keyCare: number }
export interface AddressType { kind: AddressKind; name: string; line: string; rating?: AddressRating; signatureBudget?: number; sentence?: string }
export const RATING_LABELS = { lowFees: "Low fees", security: "Security", keyCare: "Easy key care" } as const;
export const SHARED_SIGNATURE_NOTE = "One signature covers all coins of one address, so its size is paid once per address in a payment.";
export const ADDRESS_TYPES: AddressType[] = [
  { kind: "pq_falcon", name: "Falcon", line: "Quantum-safe. Low fees. For everyday use.", rating: { lowFees: 3, security: 2, keyCare: 2 }, sentence: "Cheapest to spend. Each signature uses fresh randomness." },
  { kind: "pq_slh", name: "SLH-DSA", line: "Quantum-safe. Most cautious. Higher fees.", rating: { lowFees: 1, security: 3, keyCare: 3 }, sentence: "Rests on hash functions alone. Largest fees." },
  { kind: "pq_bonsai", name: "Bonsai", line: "Quantum-safe. Test networks only.", rating: { lowFees: 1, security: 2, keyCare: 1 }, signatureBudget: 2_097_152, sentence: "Fees like SLH-DSA. Limited signatures: never copy this wallet to a second device." },
  { kind: "multisig", name: "Shared address", line: "Several people must sign." },
  { kind: "shielded", name: "Private", line: "Hides amounts and addresses." },
  { kind: "transparent", name: "Older address", line: "For older wallets and exchanges." },
  { kind: "yed", name: "YED", line: "For YED." },
];
export function addressTypeOf(kind: AddressKind): AddressType { return ADDRESS_TYPES.find((t) => t.kind === kind)!; }
export function saplingNoDepositNote(height: number): string { return `From block ${height}: receives from private addresses only.`; }
export function groupThousands(n: number): string { return n.toLocaleString("en-US"); }

/** One row of the picker: selectable, or greyed with the block it starts at. */
export interface ReceiveRow { kind: AddressKind; scheduledFrom: number | null }

/** The picker's rows (receive.dart `_rows`): where post-quantum addresses are active, Falcon, SLH-DSA, Bonsai
 *  (never on mainnet), Shared (once an account file was saved), then Private, Older address and YED (armed only);
 *  elsewhere the older types first. A scheduled post-quantum type is listed greyed. The first selectable row is
 *  the recommended one. */
export function receiveRows(f: NetworkFeatures | null, o: { mainnet: boolean; shared: boolean }): ReceiveRow[] {
  const pq = (kind: AddressKind, i: FeatureInfo | undefined): ReceiveRow | null =>
    i?.state === "active" ? { kind, scheduledFrom: null } : i?.state === "scheduled" && i.height !== null ? { kind, scheduledFrom: i.height } : null;
  const postQuantum = [pq("pq_falcon", f?.falcon), pq("pq_slh", f?.slhDsa), o.mainnet ? null : pq("pq_bonsai", f?.bonsai),
    o.shared ? { kind: "multisig" as AddressKind, scheduledFrom: null } : null].filter((r): r is ReceiveRow => r !== null);
  const older: ReceiveRow[] = [{ kind: "shielded", scheduledFrom: null }, { kind: "transparent", scheduledFrom: null }, ...(f?.yedArmed ? [{ kind: "yed" as AddressKind, scheduledFrom: null }] : [])];
  return f?.pqAddresses.state === "active" ? [...postQuantum, ...older] : [...older, ...postQuantum];
}

// ---- Home's places and the Bonsai warning (balance_places.dart)

export type BalancePlace = "quantumSafe" | "shared" | "private" | "older";
export const PLACE_NAMES: Record<BalancePlace, string> = { quantumSafe: "Quantum-safe", shared: "Shared", private: "Private", older: "Older address" };

/** The public (ECC) YEC, the fee reserve included. */
export function publicYecZat(b: Balances): bigint { return BigInt(b.yecZat) + BigInt(b.yecReservedZat); }

/** The places that hold YEC, in Home order; a place at 0 is left out. The post-quantum schemes are one place. */
export function balancePlaces(b: Balances): { place: BalancePlace; zat: string }[] {
  const pq = BigInt(b.pqTotalZat) - BigInt(b.multisigZat);
  return ([["quantumSafe", pq], ["shared", BigInt(b.multisigZat)], ["private", BigInt(b.shieldedZat)], ["older", publicYecZat(b)]] as [BalancePlace, bigint][])
    .filter(([, z]) => z > 0n).map(([place, z]) => ({ place, zat: z.toString() }));
}

/** Home's one total: every YEC the wallet can spend, the post-quantum and shared addresses included. */
export function totalYecZat(b: Balances): string {
  return (publicYecZat(b) + BigInt(b.shieldedZat) + BigInt(b.pqTotalZat)).toString();
}

/** The fewest signatures left of any Bonsai key, when half of its limit or fewer remain; null otherwise. */
export function bonsaiLow(keys: BonsaiKeyInfo[]): { left: number; limit: number } | null {
  let low: { left: number; limit: number } | null = null;
  for (const k of keys) {
    const left = Number(k.signaturesLeft), limit = Number(k.signatureLimit);
    if (left * 2 <= limit && (low === null || left < low.left)) low = { left, limit };
  }
  return low;
}

// ---- Settings › This network (network.dart)

export function featureStateLine(i: FeatureInfo): string {
  if (i.state === "active") return i.height === null || i.height <= 1 ? "Active" : `Active since block ${i.height}`;
  if (i.state === "scheduled") return i.height === null ? "Scheduled" : `Scheduled: from block ${i.height}`;
  return "Not on this network";
}

export interface NetworkRow { key: string; name: string; state: string; active: boolean }
export function networkRows(f: NetworkFeatures, mainnet: boolean): NetworkRow[] {
  const of = (key: string, name: string, i: FeatureInfo): NetworkRow => ({ key, name, state: featureStateLine(i), active: i.state === "active" });
  const nd = f.saplingNoDeposit;
  const sapling = nd.state === "active" ? `Active · receives from private (Sapling) addresses only since block ${nd.height}`
    : nd.state === "scheduled" ? `Active · from block ${nd.height} receives from private (Sapling) addresses only` : "Active";
  return [
    { key: "sapling", name: "Private (Sapling)", state: sapling, active: true },
    { key: "legacy", name: "Legacy (transparent)", state: "Active", active: true },
    of("falcon", "Falcon (FN-DSA-512)", f.falcon),
    of("slhdsa", "SLH-DSA", f.slhDsa),
    ...(!mainnet && f.bonsai.state !== "unavailable" ? [of("bonsai", "Bonsai (test networks only)", f.bonsai)] : []),
    of("multisig", "Shared address", f.multisig),
    of("sharedsignatures", "Shared signatures", f.sharedSignatures),
    of("saplingnodeposit", "Sapling no-deposit", nd),
    of("coinbasestep1", "Post-quantum mining rewards, step 1", f.coinbaseStep1),
    of("coinbasestep2", "Post-quantum mining rewards, step 2", f.coinbaseStep2),
    of("vault", "Vaults", f.vault),
    { key: "yed", name: "YED (Yellowback)", state: f.yedArmed ? "Armed" : "Not armed", active: f.yedArmed },
  ];
}
