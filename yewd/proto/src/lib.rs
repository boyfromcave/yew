// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The façade↔signer protocol (workspace plan `docs/plans/kogany/kogany-yellowback-plan.md` §3b S2,
//! decision K-24), version [`PROTO_VERSION`].
//!
//! **The rule the types encode:** the signer is shown the **unsigned transaction bytes and every
//! spent prevout** (script and amount), and recomputes every digest itself: the ZIP-243 sighash of
//! each input it signs, the set-signature message of a vault spend, the act message of a `YV` act.
//! No field carries a digest for the signer to sign blindly. Every key the signer is asked to use
//! is named by its derivation ([`KeyRef`]) and checked against the script it is to spend, so a
//! request the signer cannot bind to a prevout and an amount is refused, never signed.
//!
//! **Transport.** One JSON object per line over a Unix-domain socket (`<datadir>/<net>/signer/
//! signer.sock`, mode 0600, the peer's UID checked by the signer): a [`Envelope`] request, a
//! [`Response`] answer, in order; a connection may carry many requests. A version other than
//! [`PROTO_VERSION`] is refused (`bad-version`) before the request is read further.
//!
//! **S1's public bundle** ([`PublicBundle`], [`PublicRequest`]) is unchanged: the façade holds
//! public material only (K-24, plan §4.3 rule 2).

pub mod act;
pub mod argv;
pub mod attest;
pub mod client;
pub mod preview;

use serde::{Deserialize, Serialize};

// Review YEW-PORT-5 R1: the refusal codes and the Sapling part's wire types live in yew-core
// (the hybrid builder moves there, R3); re-exported here, the wire format unchanged.
pub use yew_core::refuse;
pub use yew_core::sapling_part::{SaplingOut, SaplingPart, SaplingSpend};

/// The protocol version every request names; a signer refuses any other (S1 was version 0: the
/// child-process `init`/`public` commands, which every version keeps). Version 2 (decision
/// record Y-W13): `yugen_engine_seed` is gone, so no request hands the Yugen account seed or a
/// Yugen signing key out without the export passphrase; the Yugen engine works with
/// `yugen_view_keys`, `yugen_address_keys` and `sign_yugen_transfer`. Version 3 (Y-W13 §5.6):
/// the signer signs on the façade's channel only (`open_channel`, or the inherited descriptor
/// of a signer the façade started); a façade of version 2 would be refused request by request.
pub const PROTO_VERSION: u32 = 3;

/// The refusal code of a request the peer's role may not make (decision record Y-W13 §5.4:
/// a signer started with `-allowuid`/`-adminuid` gives each peer a role by its user).
pub const REFUSE_ROLE: &str = "role";

/// One spent output, as the signer needs it to recompute the ZIP-243 digest and the outflow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prevout {
    /// `txid:n` (the display txid).
    pub outpoint: String,
    /// The spent output's `scriptPubKey`, hex.
    pub script: String,
    /// Its value in zatoshi.
    pub amount_zat: i64,
}

/// A key of the signer's seed, named by its derivation. The signer derives it and checks it
/// against the script it is asked to spend or to recognise: a reference that does not own the
/// script is refused (`key-mismatch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyRef {
    /// Not the signer's input: a foreign input, or a template input whose scriptSig (set
    /// signatures, a selector) the façade already placed and the signer keeps as it is.
    None,
    /// The BIP32 key `m/44'/347'/0'/chain/index` (P2PKH; also a set member or admit key).
    /// `chain` [`IMPORTED_CHAIN`] names the signer's imported key `index` instead
    /// (`importprivkey`, S3): not a derivation, an entry of the signer's key store.
    Bip32 { chain: u32, index: u32 },
    /// The post-quantum key `DerivePQSeed(seed, scheme, index)` (`TX_PQPKH`).
    Pq { scheme: u8, index: u32 },
    /// The same key as a vault or intent **owner**: the V selector 2 (owner) or 3
    /// (owner-released), or the I selector 3 (quantum spec §1.5).
    PqOwner {
        scheme: u8,
        index: u32,
        selector: u8,
    },
    /// The BIP32 key of a v3 **carrier** `P2SH(carrierScript(pk, SHA256(bundle)))` (W7): the input
    /// carries the bundle ([`SignInput::carrier_bundle`]), which the signer hashes into the
    /// redeem script it checks the prevout against and pushes into the scriptSig.
    Carrier { chain: u32, index: u32 },
    /// The key of an attestor or set-member **bond** `P2SH(<locktime> CLTV DROP <pk> CHECKSIG)`
    /// (`yed_withdrawbond`, S3): the signer rebuilds the redeem script from the key and the
    /// locktime, checks the prevout against it and signs the CLTV path (`<sig> <redeem>`).
    Bond {
        chain: u32,
        index: u32,
        locktime: u32,
    },
}

/// The `chain` of a [`KeyRef::Bip32`] that names an imported key (`importprivkey`).
pub const IMPORTED_CHAIN: u32 = 2;

/// A [`KeyRef::Pq`] index at or above this names the signer's imported post-quantum key
/// `index - IMPORTED_PQ_BASE` (`z_importpqkey`, a dump's `pqseed=` lines; S4), never a derivation.
pub const IMPORTED_PQ_BASE: u32 = 0x8000_0000;

/// A [`KeyRef::Pq`] index in `COSIGNER_PQ_BASE..IMPORTED_PQ_BASE` names the Falcon co-signer key
/// `index - COSIGNER_PQ_BASE` (`pqmultisig_newkey`, MS 4.3): coins paid to its own `sqf…` address
/// are the wallet's and spend as any post-quantum coin (ycash6 `PQKEY2_ROLE_COSIGNER`).
pub const COSIGNER_PQ_BASE: u32 = 0x4000_0000;

/// One transaction input as the signer sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInput {
    /// The output it spends: must name `vin[i].prevout`.
    pub prevout: Prevout,
    /// The key that signs it ([`KeyRef::None`]: not signed here).
    pub key: KeyRef,
    /// The attestation bundle of a [`KeyRef::Carrier`] input, hex (possibly empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_bundle: Option<String>,
}

/// An output the façade says pays the wallet: the signer checks the key owns the script, and
/// counts the value against the outflow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnOutput {
    pub n: u32,
    pub key: KeyRef,
    /// A `SET_JOIN` bond `P2SH(<locktime> CLTV DROP <memberkey> CHECKSIG)` of the member key
    /// [`OwnOutput::key`] (ycash6 `HandoffSend` counts it as the wallet's own).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond_locktime: Option<u32>,
}

/// One input of a [`Preview`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewCoin {
    pub vin: u32,
    pub outpoint: String,
    pub amount_zat: i64,
}

/// One output of a [`Preview`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewOutput {
    pub n: u32,
    pub amount_zat: i64,
    /// The output's address when it has one (`s…`, `sq…`, P2SH), else `None` and [`Self::script`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The script, hex, when there is no address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    pub mine: bool,
    /// `payment`, `vault`, `intent`, `act`, `bond`, `data` (ycash6 `OutputKind`, plus `data` for a
    /// non-act `OP_RETURN`).
    pub kind: String,
}

/// The `HandoffPreview` of `ycash6/doc/vault-rpc.md` "Shapes", in zatoshi: what a human or a
/// device is shown, and what the signer recomputes from the bytes and refuses on any difference
/// (`preview-mismatch`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    /// The inputs the signer is asked to sign (every input with a key).
    pub sign: Vec<PreviewCoin>,
    pub outputs: Vec<PreviewOutput>,
    /// Inputs minus outputs (every prevout is known to the signer, so it is never absent).
    pub fee_zat: i64,
    /// The signed inputs minus the wallet's own outputs.
    pub outflow_zat: i64,
}

/// The broadcast-gate path (yew-core `gate.rs`, plus the vault primitive's) the signer checks the
/// inputs and outputs against before it signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatePath {
    /// A plain YEC payment (`sendtoaddress`, `sendmany`, a split): P2PKH / PQ inputs only, no
    /// template input, no data output.
    Yec,
    /// A vault primitive build (`vault_lock`, `vault_release`, `vault_send`, the act RPCs, …):
    /// at most one template input, never signed with a key (its scriptSig is the façade's).
    Vault,
    /// An owner spend of a V or I (`vault_ownerspend`, YED redeem's owner path): input 0 is the
    /// template, signed by its owner key ([`KeyRef::PqOwner`]).
    Owner,
    /// A YED transaction (`yed_send`, mint, redeem, claim): its payload is checked by the node
    /// (`yed_validaterawtransaction`) before broadcast; the signer checks the prevouts and the
    /// outflow.
    Yed,
    /// `signrawtransaction`: the caller's transaction, signed where the wallet's keys own a
    /// prevout. The cap is the caller's own statement (`outflow_cap_zat`).
    Raw,
}

/// A request to sign the transparent inputs of one transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    /// The transaction, hex: its inputs' scriptSigs are empty except where [`KeyRef::None`]
    /// keeps one (a template input, a foreign input already signed).
    pub tx: String,
    /// The consensus branch ID of the next block (ZIP-243 binds it).
    pub branch_id: u32,
    /// Exactly one per input, in input order.
    pub inputs: Vec<SignInput>,
    /// The outputs that pay the wallet.
    pub own_outputs: Vec<OwnOutput>,
    pub gate_path: GatePath,
    /// The largest net outflow the caller allows, in zatoshi.
    pub outflow_cap_zat: i64,
    pub preview: Preview,
    /// A Sapling part built with the transparent one (S4, F-S2-8: a YED transaction funded from
    /// or paying a Sapling address): the signer builds, proves and authorizes it, and every
    /// transparent digest covers it (ZIP-243's `hashShieldedSpends` / `hashShieldedOutputs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sapling: Option<SaplingPart>,
    /// Shared post-quantum signatures (beta7 SS §2, ycash6 `src/script/pqshared.cpp`): the inputs
    /// that spend one `TX_PQPKH` script are signed as one group, one signature for all of them.
    /// The signer forms the groups again from the prevouts and signs only when every input of a
    /// group is this wallet's key of that script; the bytes must carry empty scriptSigs there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub share_pq: bool,
    /// Bonsai (scheme 3) is usable at the next block (ycashd's `IsPQFeatureUsable(BONSAI, next)`,
    /// `getblockchaininfo.pqfeatures.bonsai.useheight`): without it a Bonsai input is refused
    /// before its signature count is reserved, so a transaction the node would refuse uses none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bonsai_usable: bool,
    /// The signatures on the chain of each Bonsai key the inputs spend from (hash hex, count;
    /// ycash6 `CountPQBonsaiSignaturesInWallet`): before it signs, the signer raises the key's
    /// counter to that count plus the restore margin, so a restored seed never signs a number
    /// the chain shows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bonsai_chain: Vec<(String, u64)>,
}

/// The fee of a leaf transfer: `BASE_FEE + LEAF_PROOF_FEE` (yugen-spec 0.5.2 §2, §16.1; ycashd
/// `YUGEN_LEAF_TRANSFER_FEE`), the only fee a [`YugenDepositRequest`] is signed with.
pub const YUGEN_LEAF_FEE_ZAT: i64 = 100_000 + 155_600;

/// The largest outgoing-tag counter (exclusive) the signer signs for a note that holds this
/// wallet's own value, per outgoing-tag epoch (decision record Y-W13 §5.3,
/// `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`). The Yugen engine's restore scan
/// tries every counter below it in every epoch (`yewd/yugen/wallet/src/scan.rs`, the same
/// constant), so such a note is found from the seed whatever counters went unused before it.
pub const OTAG_SIGN_BOUND: u32 = 4096;

/// yugen-spec's restore gap for outgoing tags (§7.5, `OTAG_GAP`): a restore that follows the
/// spec stops after this many consecutive counters without a tag on chain. The signer signs a
/// counter only below the highest counter it has signed or seen on chain in that epoch plus
/// this gap (decision record Y-W13 §5.3, finding G), so a spec restore finds every one whose
/// predecessors were mined.
pub const OTAG_GAP: u32 = 20;

/// Yugen's anchor window (spec §8, `ANCHOR_WINDOW`): a transfer anchored at `ha` may be mined
/// up to block `ha + YUGEN_ANCHOR_WINDOW` (its expiry height).
pub const YUGEN_ANCHOR_WINDOW: u32 = 96;
/// Blocks per outgoing-tag epoch (spec §7.5, `OTAG_EPOCH_BLOCKS`).
pub const YUGEN_OTAG_EPOCH_BLOCKS: u32 = 8064;
/// Blocks past a transfer's expiry height before yewd takes "not on chain" as final: above
/// the node's deepest reorganisation (`MAX_REORG_LENGTH`, 99 blocks), the engine's
/// `REORG_WINDOW` (decision record Y-W13, fifth review round, C).
pub const YUGEN_REORG_MARGIN: u32 = 100;

/// True when a transfer anchored at `anchor` may be signed with the façade's node at `tip`
/// (decision record Y-W13, fifth review round, B): the anchor is not above the tip (an epoch
/// ahead of the chain cannot be named), and it is recent enough to still be mined (one far
/// below cannot be named either). Both bound the epochs the signer's counter record holds.
///
/// Strict at the top (sixth review round, 4(c)): the transfer enters the block after `tip` at
/// the earliest, so at `tip = anchor + YUGEN_ANCHOR_WINDOW` it could no longer be mined and is
/// not signed (it would only hold the wallet's later payments back).
pub fn yugen_anchor_current(anchor: u32, tip: u32) -> bool {
    anchor <= tip && anchor.saturating_add(YUGEN_ANCHOR_WINDOW) > tip
}

/// A transparent → Yugen payment as ONE transaction (kogany Yugen M5 YW-1, ycashd `YugenSendMany`):
/// a version-group `0x59474e47` transaction whose `vin` are the wallet's own coins (P2PKH or
/// `TX_PQPKH`), whose `vout` are only the wallet's own change, and whose Yugen field is a leaf
/// deposit (`value_balance = -(amount_zat + fee_zat)`, `FLAG_LEAFFEE`). The signer parses the
/// whole transaction and the transfer itself, checks spec §7.9 rule 1c (SPEC-220:
/// `Σ vin = Σ vout + vb_in` exactly), the amount and the fee, recomputes the preview
/// ([`preview::yugen_deposit`]) and signs every input ZIP-243 + `hashYugen` under `branch_id`.
/// The recipient inside the pool is checked too (review H-1): the request opens both notes of
/// the transfer ([`YugenOpening`]); the signer recomputes each note commitment and re-seals the
/// recipient's package, so output 1 pays the amount to [`YugenDepositRequest::recipient`] (or to
/// this wallet's own change address, derived from the signer's seed) and output 2 is a zero note
/// or this wallet's own. The amount is the opened note's value, never a bound the caller sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenDepositRequest {
    /// The Yugen transaction, hex, every scriptSig empty.
    pub tx: String,
    /// The consensus branch ID of the next block (the transfer and every digest bind it).
    pub branch_id: u32,
    /// Exactly one per input, in input order; every one a [`KeyRef::Bip32`] or [`KeyRef::Pq`].
    pub inputs: Vec<SignInput>,
    /// Every output (each is the wallet's change).
    pub own_outputs: Vec<OwnOutput>,
    /// What the recipient's note holds, in zatoshi.
    pub amount_zat: i64,
    /// The transfer fee: [`YUGEN_LEAF_FEE_ZAT`].
    pub fee_zat: i64,
    /// The largest net outflow the caller allows (at least `amount_zat + fee_zat`).
    pub outflow_cap_zat: i64,
    pub preview: Preview,
    /// The recipient exactly as the user gave it to `z_sendmany` (a Yugen address in its text
    /// form, or a full address as hex); `None` for a deposit to this wallet's own change. The
    /// façade passes it: the signer has no other path to what the user typed (the residual risk
    /// of a compromised façade that substitutes it before the request is made).
    #[serde(default)]
    pub recipient: Option<String>,
    /// The recipient's full address (spec §12.1 bytes, hex) the deposit's package is sealed to:
    /// the typed address itself, or the record a short address resolved to (the signer checks
    /// that it hashes to that short address). `None` with [`Self::recipient`] `None`.
    #[serde(default)]
    pub recipient_full: Option<String>,
    /// The openings of the transfer's two output notes, in output order (exactly two).
    #[serde(default)]
    pub outputs: Vec<YugenOpening>,
    /// Also sign the deposit for a bundle (decision record yugen-bundler-first, rule 6): each
    /// input over `dep_sighash` (spec §15.5) as well, answered in [`Signed::bundle_tx`]. `None`:
    /// the leaf only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<YugenBundleContext>,
}

/// What the transfer hash (spec §7.3) takes beyond the transaction: the anchor's note-tree root
/// and block hash, as the engine built the deposit with. The signer recomputes the hash from the
/// transfer it checked and these; a wrong value only yields a hash no valid deposit has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenBundleContext {
    /// 48 bytes, hex.
    pub anchor_root: String,
    /// 32 bytes, hex (internal byte order, as the transfer hash takes it).
    pub anchor_block_hash: String,
}

/// One output note of a Yugen deposit's transfer, opened (spec 0.5.2 §5, §10): enough for the
/// signer to recompute `cm_j = H_cm(LE32(asset 0) || LE64(v) || auth_d || nkc_d || rho_j || rcm)`
/// with `rho_j = H_rho(nf_1 || j)` and `rcm = H_rcm(rseed)`, and, for a packaged output, the
/// package `seal_with_coins(ek, kem_coins, cm_j || j || LE32(branch) || network, plaintext)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenOpening {
    /// The note's value, in zatoshi.
    pub v: u64,
    /// `rseed`, 32 bytes hex.
    pub rseed: String,
    /// `auth_d` (32 bytes) and `nkc_d` (48 bytes) of the note's address, hex.
    pub auth: String,
    pub nkc: String,
    /// The engine's internal (change) address index the note is to, when it claims the note is
    /// this wallet's own (the signer derives that address from its seed and compares).
    #[serde(default)]
    pub change: Option<u32>,
    /// A packaged output: the memo (hex, empty or 512 bytes) and the KEM coins (32 bytes hex).
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub kem_coins: Option<String>,
}

/// The whole transaction signed. Never half-signed (H10): every input with a key is signed, or
/// the request is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub tx: String,
    /// The ZIP-243 digest the signer signed for each input (`None` where it signed nothing).
    pub sighashes: Vec<Option<String>>,
    /// A Yugen deposit signed for a bundle ([`YugenDepositRequest::bundle`]): the same
    /// transaction with each input signed over `dep_sighash` (spec §15.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_tx: Option<String>,
}

/// A request for act signatures (`set_signact`, `set_join`, `set_heartbeat`, `set_leave`): the
/// signer decodes the act from the transaction's `YV` output, recomputes
/// `SHA256d("YcashSetAct" ‖ P ‖ vin[0].prevout)` and signs it with each key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActSignRequest {
    pub tx: String,
    /// The keys to add, in order (member keys and admit keys are BIP32 keys of the seed).
    pub keys: Vec<KeyRef>,
}

/// The act signatures, in request order: 65-byte recoverable compact signatures, hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActSigs {
    /// The payload `P` the signatures bind, hex.
    pub payload: String,
    pub msg: String,
    pub sigs: Vec<String>,
}

/// A request for set signatures over a vault spend (`set_signunlock`, `set_signcancel`): the
/// signer recomputes the ZIP-243 `SIGHASH_ALL|ANYONECANPAY` sighash of the template input from the
/// bytes and the template prevout, the set-signature message
/// `SHA256d("YcashSetSig" ‖ setId ‖ role ‖ prevout ‖ sighash)`, checks and writes its sign-once
/// record for `(setid, prevout)`, then signs it with each key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSignRequest {
    pub tx: String,
    pub branch_id: u32,
    /// The template input's index.
    pub index: u32,
    /// The template coin (a V for role 1, an I for role 2).
    pub prevout: Prevout,
    /// The set: the V's `setid` (role 1) or the I's `cancelsetid` (role 2); the signer checks it
    /// against the template.
    pub set_id: String,
    /// 1 unlock, 2 cancel.
    pub role: u8,
    /// The member keys to sign with (current members of the set, by the façade's reading of the
    /// set state).
    pub keys: Vec<KeyRef>,
    /// `{"acknowledgerestore": true}`: sign a prevout without a record while the restore marker
    /// is set (07/F-5).
    pub acknowledge_restore: bool,
}

/// The set signatures, in request order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSigs {
    /// The sighash, raw order hex (what `set_signunlock` reports).
    pub sighash: String,
    pub msg: String,
    pub sigs: Vec<String>,
}

/// One sign-once record (`set_listsigned`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignedRecord {
    /// Display hex.
    pub setid: String,
    /// `txid:n`.
    pub prevout: String,
    pub role: u8,
    /// Raw order hex.
    pub sighash: String,
}

/// The signer's sign-once records and its restore marker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecords {
    pub restored: bool,
    pub records: Vec<SignedRecord>,
    /// Imported keys that were no set member when imported, watched for a `SET_JOIN` (07/F-5
    /// review S3; ycashd's `setVaultPendingKeys`): `set_acknowledgerestore`'s `pendingkeys`.
    #[serde(default)]
    pub pending: u32,
}

/// `set_importsigned`'s answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Imported {
    pub imported: u32,
    pub present: u32,
}

/// A price attestation (`yed_signattestation`, `yed_revive`; S3): the signer derives the key,
/// checks it is `pubkey` (the attestor record's key, from the node), recomputes `AttestMessage`
/// and passes the **equivocation guard** (`attest-signed`) before it signs: a second price for one
/// `(key, citedHeight, blockHash)` is refused, the same price returns the recorded signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestRequest {
    pub key: KeyRef,
    /// The attestor key the record names, hex (33 bytes).
    pub pubkey: String,
    pub seq: u16,
    pub price_micro_usd: u32,
    pub cited_height: u32,
    /// The block hash at `cited_height` (display hex).
    pub block_hash: String,
}

/// A signed (or recalled) attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestSigned {
    /// The 74 bytes, hex.
    pub hex: String,
    /// The guard already held this price for this height: the recorded signature.
    pub reused: bool,
}

/// A cancel co-signature (`yed_signcancelcosign`, S3): the member's price statement at the
/// claim's `R`, locked through the equivocation guard, then the recoverable signature over
/// `CancelCosignMessage`. The signer refuses a statement under which the vault was claimable
/// (`cancel-statement-claimable`), so it never signs a cancel of an honest claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignRequest {
    pub key: KeyRef,
    pub pubkey: String,
    pub seq: u16,
    /// The attestor set (display hex).
    pub set_id: String,
    /// The claimant intent, `txid:n`.
    pub intent: String,
    pub ref_height: u32,
    /// The block hash at `ref_height` (display hex).
    pub block_hash: String,
    /// The price stated; `None`: the price this key already signed for `ref_height`.
    pub price_micro_usd: Option<u32>,
    /// The vault the claim spent, as the cancel is judged against it.
    pub collateral_zat: i64,
    pub minted_cents: i64,
    pub claim_threshold_bps: i64,
}

/// A co-signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosigned {
    /// The 69 bytes `price_le32 ‖ sig65`, hex.
    pub cosig: String,
    pub price_micro_usd: u32,
    pub reused: bool,
}

/// `signmessage` (S3): the signer computes the message digest itself (the magic prefix, so a
/// message can never be a transaction digest) and signs it recoverably.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRequest {
    pub key: KeyRef,
    pub message: String,
}

/// `importprivkey`: a WIF of this network into the signer's key store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportKeyRequest {
    pub wif: String,
    /// The hash160s (hex) of every set member key at the tip, as the façade read them
    /// (`set_list`, `set_getinfo`): a new key among them sets the restore marker, any other new
    /// key is kept pending until its `SET_JOIN` connects ([`Request::JoinsSeen`]; ycashd's
    /// `MarkVaultKeyImported`). `None` (not read): the marker is set, as for a member.
    #[serde(default)]
    pub members: Option<Vec<String>>,
}

/// The imported key's place in the store ([`KeyRef::Bip32`] with [`IMPORTED_CHAIN`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedKey {
    pub index: u32,
    pub pubkey: String,
    /// `false`: the store already held it.
    pub new: bool,
}

/// One line of a wallet dump (`z_exportwallet`, S4): the façade writes the public text, the
/// signer puts each secret in (§4.3 rule 2: "a dump is produced by the signer").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DumpLine {
    /// Written as is.
    Text { text: String },
    /// `<WIF of key> <rest>`.
    Key { key: KeyRef, rest: String },
    /// `pqseed=<scheme>:<index>:<seed hex> <rest>` (an imported key: index as `index_text`).
    PqSeed {
        scheme: u8,
        index: u32,
        index_text: String,
        rest: String,
    },
    /// A Bonsai key, ycash6's line (`src/wallet/pqbonsai.cpp:387` `PQBonsaiDumpLine`):
    /// `pqbonsai=3:<mode>:<index>:<seed hex> <time> pqsigcount=<used>:<exact> <comment>`, the key
    /// text and the count filled in by the signer (`index` is the key reference's index).
    PqBonsai {
        index: u32,
        time: String,
        comment: String,
    },
    /// `<the Sapling account's extended spending key> <rest>`.
    Sapling { rest: String },
    /// `# - recovery_phrase="<phrase>"`.
    Recovery,
}

/// `z_exportwallet`: write `lines` to `path` (which must not exist).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpRequest {
    pub path: String,
    pub lines: Vec<DumpLine>,
    /// The wallet passphrase, given again with this one export (lead architect's ruling,
    /// 2026-11-29: every key export of an encrypted wallet): verified by the signer, never kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

/// `dumpprivkey`: the WIF of one transparent key, with the passphrase of an encrypted wallet
/// (as [`DumpRequest::passphrase`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpKeyRequest {
    pub key: KeyRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

/// The Yugen account seed as an export (a dump's `yugenseed=` line), with the passphrase of an
/// encrypted wallet (as [`DumpRequest::passphrase`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenSeedExport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

/// A Yugen account seed the signer takes into its custody (decision record Y-W13 §5.2): the
/// account's seed when it is not the recovery phrase's. Equal to the phrase's own Yugen seed:
/// nothing is stored. Another seed already adopted: refused. Refused while locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case")]
pub enum YugenAdopt {
    /// The seed itself, hex (64 to 128 characters): a dump's `yugenseed=` line, or the seed an
    /// earlier yewd left in its Yugen state file. Nothing vouches for such a seed, so an
    /// encrypted wallet stores one only with its `passphrase` in the same request (second
    /// review round, item 3): the operator's `yewd-signer adopt`, never the façade's own move.
    Plain {
        seed: Secret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<Secret>,
    },
    /// An earlier yewd's `legacy-seed.sealed` content (or a dump's `yugensealed=` line), hex:
    /// `nonce (12) || ChaCha20-Poly1305 ciphertext` under `BLAKE2b-256("Ycash_YugenWrap_",
    /// the phrase's Yugen seed)`. The signer opens it itself.
    Sealed { blob: String },
}

/// What [`Request::YugenAdoptSeed`] did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenAdopted {
    /// The seed was stored now (false: it is the phrase's own seed, or it was held already).
    pub stored: bool,
    /// The account seed's fingerprint as the Yugen engine keeps it
    /// (`BLAKE2b-256("Ycash_YugenSd_FP", seed)`, hex).
    pub seed_fp: String,
}

/// The Yugen account's keys without spend authority (decision record Y-W13 §5.1; yugen-spec
/// §4.2, §4.5): what the Yugen engine scans and builds with. Not among them: the Falcon signing
/// seed, the recovery-key master `rkm` (its `rk_d` spends through the hash-only exit and in mode
/// 1), the account key `sk_a` (it derives `rkm`) and `delm`. Each key is 32 bytes, hex. The
/// holder sees everything the account does and can sign nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenViewKeys {
    /// The Yugen network byte (spec §2) and the account number.
    pub network: u8,
    pub account: u32,
    pub nk: Secret,
    pub ovk_view: Secret,
    pub rsk: Secret,
    pub ivk_req: Secret,
    pub dkm: Secret,
    pub saltm: Secret,
    /// The account's Falcon-512 public key (897 bytes, hex): witness material, never on chain.
    pub falcon_pk: String,
    /// The account seed's fingerprint as the engine's state file keeps it
    /// (`BLAKE2b-256("Ycash_YugenSd_FP", seed)`, hex).
    pub seed_fp: String,
    /// The engine's mailbox-host deletion token (`BLAKE2b-256("YugenDelToken", seed)`, hex):
    /// it replaces or deletes this wallet's address records at the hosts, nothing else.
    pub host_del_token: Secret,
    /// The account's first static address in its full text form, with the on-chain package
    /// flag and no mailbox host (a dump's `# yugenaddr=` comment is this, the signer's own
    /// derivation; the wallet's listed short address also commits to its hosts).
    #[serde(default)]
    pub first_address: String,
}

/// A Yugen address identifier `d` (spec §4.3): `kind` 0 static, 1 request, 2 internal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenAddrId {
    pub kind: u8,
    pub a: u32,
    #[serde(default)]
    pub b: u16,
}

/// One spend of a [`YugenTransferRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum YugenSpend {
    /// A note of this account's address `d`: its value and `rho` (48 bytes) and `rcm` (32
    /// bytes), hex. The signer computes the commitment and the nullifier with its own keys for
    /// `d`, so a note of another account cannot be named.
    Note {
        d: YugenAddrId,
        v: u64,
        rho: String,
        rcm: String,
    },
    /// A dummy spend with counter `c` (spec §5.6).
    Dummy { c: u32 },
}

/// One output of a [`YugenTransferRequest`], as yugen-ref `wallet::Output`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum YugenOut {
    /// To a static address (its full form, spec §12.1 bytes, hex) with the note package on
    /// chain; `memo` is empty or 512 bytes, hex.
    Static {
        addr: String,
        v: u64,
        #[serde(default)]
        memo: String,
    },
    /// To a payment request (spec §9.1, 122 bytes, hex).
    Request { req: String, v: u64 },
    /// To this account's internal (change) address `n`.
    Change { n: u32, v: u64 },
}

/// What the user asked for, as the façade has it from the RPC call (or from its own record of
/// a queued payment): the signer checks the transfer it rebuilds against it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum YugenIntent {
    /// Pay `amount_zat` to the Yugen address `to` exactly as typed (its text form, or a full
    /// address as hex), with `memo` (the text typed; empty for none).
    Send {
        to: String,
        amount_zat: u64,
        #[serde(default)]
        memo: String,
    },
    /// Withdraw `amount_zat` to the transparent address `to` exactly as typed.
    Withdraw { to: String, amount_zat: u64 },
}

/// A Yugen transfer that spends this account's notes (decision record Y-W13 §5.1; spec §7.7's
/// signer rule): the signer rebuilds the whole transfer from these parts with its own keys,
/// checks it against [`Self::intent`], signs the digest of its own bytes and answers them
/// ([`YugenTransferSigned`]). No field is a digest or a commitment for the signer to trust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenTransferRequest {
    /// The consensus branch (the Yugen branch only).
    pub branch_id: u32,
    /// Exactly two; at least one a note.
    pub spends: Vec<YugenSpend>,
    /// Exactly two, in output order.
    pub outputs: Vec<YugenOut>,
    /// The anchor: its height (on the anchor grid), the note-tree root (48 bytes hex) and the
    /// hash of that block (32 bytes hex, internal byte order).
    pub anchor_height: u32,
    pub anchor_root: String,
    pub anchor_block_hash: String,
    /// Positive for a withdrawal, zero for a payment inside the pool.
    pub value_balance: i64,
    /// The transaction's `vout` in its consensus serialisation (what the transfer hash binds,
    /// spec §7.3), hex: `00` for none.
    pub vout: String,
    /// The outgoing-tag counters of outputs 1 and 2 within the anchor's epoch.
    pub otag_counters: [u32; 2],
    pub intent: YugenIntent,
    /// Nullifiers (32 bytes each, hex; at most two) the transfer MUST spend as notes of this
    /// account (seventh review round, A2). The façade sets it, from its own signature log,
    /// when the payment replaces earlier signed transfers that are not decided: the signer
    /// signs only if each named nullifier is the nullifier it computes itself for one of the
    /// request's note spends, so consensus admits at most one of the replaced transfer and
    /// this one. Empty: no such condition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub must_spend_nfs: Vec<String>,
}

/// [`Request::YugenOwnAddress`]: the address as text, and for a short form the full address
/// it names (hex), which the signer recomputes from its own keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenOwnAddress {
    pub address: String,
    #[serde(default)]
    pub full: Option<String>,
    /// The mailbox hosts the façade is configured with (`-yugenhosts`; empty: none). The
    /// signer recomputes the address with these, never with the candidate's own (sixth review
    /// round, 5). `None` (an earlier façade): the candidate's hosts.
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
}

/// [`Response::YugenRecipientKey`]: the short hash (hex) of the static address a typed Yugen
/// address names, and whether the text carries a payment request (a one-time address).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenRecipient {
    pub key: String,
    #[serde(default)]
    pub request: bool,
}

/// A transfer the signer built and signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenTransferSigned {
    /// The transfer's bytes (spec §7.1), hex.
    pub transfer: String,
    /// The transfer hash (spec §7.3, 48 bytes), hex.
    pub transfer_hash: String,
    /// The Falcon-512 signature on the digest of that hash (spec §7.4, 666 bytes), hex.
    pub sig: String,
    /// The transfer's two nullifiers (spec §7.1), hex: the façade follows the signed transfer
    /// on its own node by them (fifth review round, C). Empty from an earlier signer.
    #[serde(default)]
    pub nullifiers: Vec<String>,
}

/// One outgoing tag of this account found on chain, as the façade read it from the node
/// (decision record Y-W13 §5.3): the block's height, the transfer's bytes as the block holds
/// them, the output (`j`, 1 or 2) and the counter the engine says the tag is of. The signer
/// recomputes the epoch from the transfer's anchor slot and the tag from its own keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenOtagEvidence {
    pub height: u32,
    /// The transfer (spec §7.1), hex.
    pub transfer: String,
    pub j: u8,
    pub c: u32,
}

/// [`Request::YugenOtagReport`]: the account's outgoing tags on chain in `epoch`, to bring the
/// signer's counter record up to the chain after a restore, and the Yugen activation height
/// of the network (the node's `yugen_getinfo`), which the anchor slot is resolved with. With no
/// `hits` it only asks for the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenOtagReport {
    pub epoch: u32,
    pub activation: u32,
    #[serde(default)]
    pub hits: Vec<YugenOtagEvidence>,
    /// The tip of the façade's own node when it passed the report on (eighth review round,
    /// 4), never the engine's word: a record without `born_epoch` takes it from this at its
    /// first contact. None from an earlier façade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip: Option<u32>,
}

/// [`Response::YugenOtagState`]: the epoch's top (one past the highest counter the signer has
/// signed or accepted from the chain) and whether the signer's record of the epoch is complete
/// (seventh review round, B): every counter it signed in the epoch is on record, so a report
/// was not followed and the pair to sign is `[top, top + 1]` whatever tags of the account the
/// chain holds above it (a deposit someone else paid for can carry them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YugenOtagState {
    pub top: u32,
    pub complete: bool,
}

/// The most hits one [`Request::YugenOtagReport`] carries.
pub const YUGEN_OTAG_REPORT_MAX: usize = 4096;

/// The most address identifiers one [`Request::YugenAddressKeys`] names.
pub const YUGEN_ADDRESS_KEYS_MAX: usize = 4096;

/// `importwallet` / `z_importwallet`: read the dump at `path`; the signer keeps its secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDumpRequest {
    pub path: String,
    /// `z_importwallet`: the Sapling key lines too.
    pub zkeys: bool,
    /// As [`ImportKeyRequest::members`], for the dump's new transparent keys.
    #[serde(default)]
    pub members: Option<Vec<String>>,
}

/// What an import added, public parts only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDumpResult {
    /// Transparent keys: the store entry and the line's label (`label=`; `None` for reserve/change).
    pub keys: Vec<(ImportedKey, Option<String>)>,
    pub pq: Vec<PqImported>,
    /// `vaultbuild=<txid>:<n>:<hex>` lines: (outpoint, hex).
    pub builds: Vec<(String, String)>,
    /// `vaultrecipient=<hash>:<script>` lines.
    pub recipients: Vec<(String, String)>,
    /// `vaultsetsig=` records imported into the sign-once store.
    pub records: usize,
    /// Sapling key lines this signer could not import (another account's spending key).
    pub skipped_zkeys: usize,
}

/// `z_importpqkey`: one post-quantum key from its keygen seed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqImportRequest {
    pub scheme: u8,
    /// The HD index the caller claims (`<scheme>:<index>:<seed>`), if any.
    pub index: Option<u32>,
    /// 48 bytes (60 for a Bonsai key, scheme 3), hex.
    pub seed: String,
    /// A Bonsai key's mode (0 regular, 1 custody; ycash6 `DecodePQBonsaiKeyText`).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub mode: u8,
    /// A Bonsai key's signatures used, as the line gives it (`pqsigcount=<used>:…`): the counter
    /// starts above it and above any count the signer already holds, never lower.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigcount: Option<u64>,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// ycash6's `EncodePQBonsaiKeyText` (`src/pqkey.cpp:173`): `3:<mode>:<index>:<seed hex>`, the
/// index `-1` for a key that is not this wallet's own derivation.
pub fn encode_bonsai_key_text(mode: u8, index: Option<u32>, seed: &[u8]) -> String {
    let i = index.map_or("-1".to_string(), |i| i.to_string());
    format!("3:{mode}:{i}:{}", hex::encode(seed))
}

/// A Bonsai key text, ycash6's `DecodePQBonsaiKeyText` (`src/pqkey.cpp:188`).
pub struct BonsaiKeyText {
    pub mode: u8,
    pub index: Option<u32>,
    pub seed: Vec<u8>,
}

impl Drop for BonsaiKeyText {
    fn drop(&mut self) {
        for b in self.seed.iter_mut() {
            // SAFETY: `b` is a valid, exclusively borrowed `u8`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// Parse `3:<mode>:<index>:<seed hex>` (ycash6 `src/pqkey.cpp:188`): its error texts.
pub fn decode_bonsai_key_text(text: &str) -> Result<BonsaiKeyText, &'static str> {
    let f: Vec<&str> = text.split(':').collect();
    if f.len() != 4 {
        return Err("a Bonsai key must be \"3:<mode>:<index>:<seed hex>\"");
    }
    if f[0] != "3" {
        return Err("not a Bonsai key: the scheme must be 3");
    }
    let mode = match f[1] {
        "0" => 0,
        "1" => 1,
        _ => return Err("the Bonsai mode must be 0 (regular) or 1 (custody)"),
    };
    let index = if f[2] == "-1" {
        None
    } else {
        let ok = !f[2].is_empty() && f[2].bytes().all(|c| c.is_ascii_digit());
        match f[2].parse::<u64>() {
            Ok(i) if ok && i < u64::from(u32::MAX) => Some(i as u32),
            _ => return Err("the Bonsai key index must be -1 or a number from 0 to 4294967294"),
        }
    };
    if f[3].len() != 120 {
        return Err("the Bonsai seed must be 60 bytes of hex");
    }
    let seed = hex::decode(f[3]).map_err(|_| "the Bonsai seed must be 60 bytes of hex")?;
    Ok(BonsaiKeyText { mode, index, seed })
}

/// An imported post-quantum key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqImported {
    pub scheme: u8,
    /// Its own derivation index when it is this seed's key, else `IMPORTED_PQ_BASE + store index`.
    pub index: u32,
    /// Whether it is this seed's own key at `index`.
    pub own: bool,
    pub pk: String,
    /// `false`: already held.
    pub added: bool,
}

/// `backupwallet`: write a backup of the signer's files and the façade's state to `path`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRequest {
    pub path: String,
    /// The façade's `wallet.json` text (public material).
    pub facade: String,
    /// As [`DumpRequest::passphrase`]: a backup of an encrypted wallet is an export too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

/// A transparent input of a Sapling-capable build: a wallet P2PKH coin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaplingTInput {
    pub prevout: Prevout,
    pub key: KeyRef,
}

/// `z_sendmany` (S4): the whole build in the signer (K-24: the spending key never leaves it):
/// transparent P2PKH inputs, Sapling spends with their paths, the outputs, the exact fee; the
/// signer proves, signs and returns the transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaplingBuildRequest {
    /// The height the transaction is for (its branch: the Vault branch from `vault_height`).
    pub target_height: u32,
    pub expiry_height: u32,
    /// Regtest's vault activation height (`-nuparams=6d5b7a31:<h>`), if any.
    pub vault_height: Option<u32>,
    /// Regtest's other upgrade heights as the node reports them (`getblockchaininfo.upgrades`),
    /// `name=height` pairs, `none` for an upgrade the node does not activate: the build's branch
    /// and its notes' format (ZIP-212 from Canopy) follow the node, not the devnet's all-at-1.
    /// Ignored on mainnet and testnet. Absent: the devnet's heights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrades: Option<String>,
    pub inputs: Vec<SaplingTInput>,
    pub spends: Vec<SaplingSpend>,
    pub outputs: Vec<SaplingOut>,
    pub fee_zat: i64,
    /// The Sapling anchor (the root the spends' paths lead to), 32 bytes hex; empty without spends.
    pub anchor: String,
    /// Inputs minus the own outputs may not exceed this (the payment and its fee).
    pub outflow_cap_zat: i64,
    /// The directory holding `sapling-spend.params` and `sapling-output.params`.
    pub params_dir: String,
}

/// The backup file's format tag.
pub const BACKUP_FORMAT: &str = "yewd-backup-1";

/// Whether `path` holds a yewd backup (its format tag), and the SHA-256 of its bytes (hex).
pub fn backup_digest(path: &std::path::Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if v["format"].as_str() != Some(BACKUP_FORMAT) {
        return None;
    }
    Some(hex::encode(yew_core::keys::sha256(&bytes)))
}

/// What the signer says about itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    pub network: String,
    pub seed_fp: String,
    /// The wallet is encrypted (`encryptwallet`, S4).
    #[serde(default)]
    pub encrypted: bool,
    /// Unix time the unlock lasts until; 0 while locked (or never encrypted).
    #[serde(default)]
    pub unlocked_until: i64,
}

/// `encryptwallet` (S4): seal the seed under `passphrase`; `pq` names the post-quantum public
/// keys the façade holds, which the signer caches so a locked signer can still answer `public`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptRequest {
    pub passphrase: Secret,
    #[serde(default)]
    pub pq: Vec<(u8, u32, u32)>,
}

/// `walletpassphrase` (S4): unlock for `timeout` seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockRequest {
    pub passphrase: Secret,
    pub timeout: i64,
}

/// The encryption state after `encrypt`, `unlock` or `lock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletState {
    pub encrypted: bool,
    pub unlocked_until: i64,
}

/// A request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "body", rename_all = "snake_case")]
pub enum Request {
    Hello,
    Public(PublicRequest),
    Sign(SignRequest),
    SignAct(ActSignRequest),
    SignSet(SetSignRequest),
    ListSigned,
    ImportSigned(Vec<SignedRecord>),
    AcknowledgeRestore,
    SignAttestation(AttestRequest),
    CancelCosign(CosignRequest),
    SignMessage(MessageRequest),
    ImportKey(ImportKeyRequest),
    /// `dumpprivkey`: the WIF of a transparent key (the dump is the signer's, §4.3 rule 2).
    DumpKey(DumpKeyRequest),
    /// `encryptwallet` (S4).
    Encrypt(EncryptRequest),
    /// `walletpassphrase` (S4).
    Unlock(UnlockRequest),
    /// `walletlock` (S4).
    Lock,
    /// `z_exportwallet` (S4).
    Dump(DumpRequest),
    /// `importwallet`, `z_importwallet` (S4).
    ImportDump(ImportDumpRequest),
    /// `z_importpqkey` (S4).
    ImportPq(PqImportRequest),
    /// `backupwallet` (S4).
    Backup(BackupRequest),
    /// `z_sendmany` (S4).
    SaplingBuild(SaplingBuildRequest),
    /// The hash160s (hex) of member keys whose `SET_JOIN` connected in a block the wallet read:
    /// a pending imported key among them sets the restore marker (ycashd's `VaultCheckJoins`).
    /// Answered with [`Response::Acknowledged`].
    JoinsSeen(Vec<String>),
    /// The Yugen account seed (the one the signer adopted, [`Request::YugenAdoptSeed`], else
    /// decision N-A2's `BLAKE2b-256("Ycash_YugenSeed_", BIP 39 seed)`),
    /// hex, as an **export** (a dump's `yugenseed=` line), answered with [`Response::Dumped`]:
    /// refused while an encrypted wallet is locked, and without its passphrase.
    YugenSeed(YugenSeedExport),
    /// A transparent → Yugen deposit as one transaction (YW-1), answered with
    /// [`Response::Signed`].
    SignYugenDeposit(YugenDepositRequest),
    /// Take a Yugen account seed that is not the phrase's into the signer's custody (Y-W13
    /// §5.2), answered with [`Response::YugenAdopted`].
    YugenAdoptSeed(YugenAdopt),
    /// The Yugen account's keys without spend authority, for the engine (Y-W13 §5.1), answered
    /// with [`Response::YugenViewKeys`]; refused while locked. Not an export of a spending key:
    /// no passphrase is asked.
    YugenViewKeys,
    /// `rkh_d = H_rkh(rk_d)` (spec §4.3, 32 bytes hex) of each address identifier, in order (at
    /// most [`YUGEN_ADDRESS_KEYS_MAX`]): the one part of `auth_d` the viewing keys do not give,
    /// since it comes from the recovery key. Answered with [`Response::YugenAddressKeys`];
    /// refused while locked.
    YugenAddressKeys(Vec<YugenAddrId>),
    /// A transfer that spends this account's notes (a payment inside the pool or a
    /// withdrawal), rebuilt, checked against the caller's intent and signed by the signer
    /// (Y-W13 §5.1), answered with [`Response::YugenTransferSigned`]; refused while locked.
    SignYugenTransfer(YugenTransferRequest),
    /// The account's outgoing tags on chain (Y-W13 §5.3, finding G), answered with
    /// [`Response::YugenOtagState`]: one past the highest outgoing-tag counter of the epoch the
    /// signer has signed or now accepts from the chain, and whether its record of the epoch is
    /// complete (then the report is not followed: seventh review round, B); refused while
    /// locked.
    YugenOtagReport(YugenOtagReport),
    /// Is this Yugen address text (with the full address of a short form, hex) one of this
    /// account's (fifth review round, I)? Static address 0 in full or short form, with an
    /// optional payment request of the account's. Answered with [`Response::YugenOwnAddress`];
    /// refused while locked. The façade asks before it hands an address the engine made to the
    /// user, and before it trusts the engine-writable address file.
    YugenOwnAddress(YugenOwnAddress),
    /// The canonical recipient of a typed Yugen address (seventh review round, A2): the
    /// short hash (spec §12.2, 32 bytes, hex) of the static address the text names, whether it
    /// is typed in full, as its short form or as hex, with or without a payment request and
    /// in any letter case. Two texts with one answer pay the same recipient. No key is
    /// used; answered with [`Response::YugenRecipientKey`], refused for text that is not a
    /// Yugen address of this network.
    YugenRecipientKey(String),
    /// The façade's channel (decision record Y-W13 §5.6): the connection that asks first after
    /// the signer's start becomes the one on which the signer signs, and is given a resume
    /// secret; a later connection is the channel only with that secret. Answered by the server
    /// (not the signing core) with [`Response::Channel`]. A signer started with an inherited
    /// channel (`-channelfd`) refuses it on every socket connection.
    OpenChannel(OpenChannel),
    /// `pqmultisig_newkey` and the key search of `pqmultisig_import` (beta7 CL-19, MS §4.4): the
    /// public keys (hex) of the Falcon co-signer keys `from .. from + count`; answered with
    /// [`Response::CosignerKeys`].
    CosignerKeys(CosignerKeysRequest),
    /// `pqmultisig_sign` (beta7 CL-19): the signer reads the container itself, checks its amounts
    /// against the parents, refuses `preview-mismatch` when its own lines differ from `preview`,
    /// and signs with its co-signer keys at `keys`; answered with [`Response::MultisigSigned`].
    SignMultisig(MultisigSignRequest),
    /// `validateaddress`'s `pqsignatures` of an own Bonsai key (bonsai.md §4.4): its counter,
    /// started if it has none and raised to the chain's count plus the restore margin as
    /// [`SignRequest::bonsai_chain`] does; answered with [`Response::BonsaiCount`].
    BonsaiCount(BonsaiCountRequest),
}

/// [`Request::BonsaiCount`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonsaiCountRequest {
    /// The key's index (at or above [`IMPORTED_PQ_BASE`] an imported key).
    pub index: u32,
    /// The key's 32-byte hash, hex.
    pub hash: String,
    /// Its signatures on the chain.
    pub chain: u64,
}

/// [`Response::BonsaiCount`]: ycash6 `PQBonsaiSignaturesJSON`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonsaiCount {
    pub used: u64,
    pub limit: u64,
    /// `regular` or `custody`.
    pub mode: String,
    pub exact: bool,
}

/// [`Request::CosignerKeys`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignerKeysRequest {
    pub from: u32,
    pub count: u32,
}

/// The most co-signer keys one [`Request::CosignerKeys`] derives.
pub const MAX_COSIGNER_KEYS: u32 = 10_100;

/// [`Request::SignMultisig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigSignRequest {
    /// The container, base64.
    pub container: String,
    /// The raw transactions (hex) that made the container's coins.
    pub parents: Vec<String>,
    /// The next block: height, branch ID, whether multisig is usable in it.
    pub next_height: u64,
    pub branch_id: u32,
    pub multisig: bool,
    /// The co-signer key indexes to sign with.
    pub keys: Vec<u32>,
    /// The lines the façade shows (`MultisigDraftView::lines`, amounts checked).
    pub preview: Vec<String>,
}

/// [`Response::MultisigSigned`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigSigned {
    pub container: String,
    pub added: u32,
}

/// [`Request::OpenChannel`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenChannel {
    /// The secret an earlier [`Response::Channel`] of this signer run gave (a reconnection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<Secret>,
}

/// [`Response::Channel`]: this connection is the façade's channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelOpened {
    /// To be kept in memory only, and presented when the connection has to be reopened.
    pub resume: Secret,
}

/// A request with its protocol version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u32,
    #[serde(flatten)]
    pub request: Request,
}

impl Envelope {
    pub fn new(request: Request) -> Envelope {
        Envelope {
            version: PROTO_VERSION,
            request,
        }
    }
}

/// Why the signer refused. `code` is stable (the façade maps it to ycashd's RPC error); `reason`
/// is for the operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub code: String,
    pub reason: String,
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", content = "body", rename_all = "snake_case")]
pub enum Response {
    Hello(Hello),
    Public(PublicBundle),
    Signed(Signed),
    ActSigs(ActSigs),
    SetSigs(SetSigs),
    Records(SignedRecords),
    Imported(Imported),
    Acknowledged(SignedRecords),
    Attestation(AttestSigned),
    Cosign(Cosigned),
    /// A `signmessage` signature: the 65 recoverable bytes, hex (the façade writes them base64).
    MessageSig(String),
    ImportedKey(ImportedKey),
    /// A WIF.
    Dumped(Secret),
    /// After `encrypt`, `unlock`, `lock` (S4).
    WalletState(WalletState),
    /// The file written (`dump`, `backup`).
    Written(String),
    ImportedDump(ImportDumpResult),
    ImportedPq(PqImported),
    /// A built transaction, hex (`sapling_build`).
    Built(String),
    YugenAdopted(YugenAdopted),
    YugenViewKeys(YugenViewKeys),
    YugenAddressKeys(Vec<String>),
    YugenTransferSigned(YugenTransferSigned),
    /// An earlier signer's answer to [`Request::YugenOtagReport`]: the top only (not
    /// complete).
    YugenOtagTop(u32),
    /// [`Request::YugenOtagReport`]: the epoch's top and whether the record of the epoch is
    /// complete.
    YugenOtagState(YugenOtagState),
    /// [`Request::YugenOwnAddress`]: true when the address is this account's.
    YugenOwnAddress(bool),
    /// [`Request::YugenRecipientKey`].
    YugenRecipientKey(YugenRecipient),
    /// [`Request::OpenChannel`] was granted.
    Channel(ChannelOpened),
    /// [`Request::CosignerKeys`]: the public keys, hex, in index order.
    CosignerKeys(Vec<String>),
    MultisigSigned(MultisigSigned),
    BonsaiCount(BonsaiCount),
    Refused(Refusal),
}

impl Response {
    pub fn refused(code: &str, reason: impl Into<String>) -> Response {
        Response::Refused(Refusal {
            code: code.to_string(),
            reason: reason.into(),
        })
    }
}

/// The format tag a [`PublicBundle`] carries.
pub const PUBLIC_FORMAT: &str = "yewd-public-1";

/// A BIP32 extended public key without depth, fingerprint or child number (yew-core never
/// serializes xpubs): the account node `m/44'/347'/0'`; the façade derives `/chain/index` itself
/// (CKDpub, non-hardened).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountXpub {
    /// The compressed public key, hex (33 bytes).
    pub pubkey: String,
    /// The chain code, hex (32 bytes).
    pub chain_code: String,
}

/// One post-quantum public key of the seed (quantum spec A-12: `DerivePQSeed(seed, scheme, index)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPublic {
    /// 1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512.
    pub scheme: u8,
    /// The derivation index within the scheme.
    pub index: u32,
    /// The public key, hex (32 bytes for scheme 1, 897 for scheme 2).
    pub pk: String,
}

/// What the façade asks the signer for: the post-quantum keys `[from, from + count)` of each
/// listed scheme (the transparent and Sapling material always comes with it).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicRequest {
    /// `(scheme, from, count)`.
    pub pq: Vec<(u8, u32, u32)>,
}

/// The public material of one seed: everything the façade needs to recognise the wallet's
/// coins, notes and vaults, and nothing that can spend them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBundle {
    /// [`PUBLIC_FORMAT`].
    pub format: String,
    /// `main`, `test` or `regtest` (yew-core `Network::chain_name`).
    pub network: String,
    /// The ZIP-32 seed fingerprint (`BLAKE2b-256("Zcash_HD_Seed_FP", len ‖ seed)`), hex: what
    /// ycashd's `getwalletinfo` reports as `mnemonic_seedfp`; it identifies the seed, it does not
    /// reveal it.
    pub seed_fp: String,
    /// The transparent account node `m/44'/347'/0'`.
    pub account: AccountXpub,
    /// The Sapling diversifiable full viewing key of the account `m/32'/347'/0'`
    /// (`ak ‖ nk ‖ ovk ‖ dk`, 128 bytes), hex.
    pub sapling_dfvk: String,
    /// The post-quantum public keys asked for.
    pub pq: Vec<PqPublic>,
    /// The public keys of the signer's imported keys, in store order (S3, `importprivkey`), hex.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fifth review round, B: a signature's anchor is at or below the façade's tip and still
    /// minable there.
    #[test]
    fn an_anchor_is_current_at_or_below_the_tip_within_the_window() {
        assert!(yugen_anchor_current(48, 60));
        assert!(yugen_anchor_current(48, 48));
        assert!(yugen_anchor_current(48, 47 + YUGEN_ANCHOR_WINDOW));
        assert!(!yugen_anchor_current(48, 48 + YUGEN_ANCHOR_WINDOW));
        assert!(!yugen_anchor_current(48, 49 + YUGEN_ANCHOR_WINDOW));
        assert!(!yugen_anchor_current(64, 60));
        assert!(!yugen_anchor_current(u32::MAX - 15, 60));
    }

    #[test]
    fn response_round_trips() {
        let r = Response::refused(refuse::PREVIEW_MISMATCH, "output 0 amount");
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(
            s,
            r#"{"result":"refused","body":{"code":"preview-mismatch","reason":"output 0 amount"}}"#
        );
        assert_eq!(serde_json::from_str::<Response>(&s).unwrap(), r);
    }

    #[test]
    fn envelope_carries_the_version() {
        let e = Envelope::new(Request::Hello);
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(s, r#"{"version":3,"op":"hello"}"#);
        assert_eq!(serde_json::from_str::<Envelope>(&s).unwrap(), e);
        let e = Envelope::new(Request::Public(PublicRequest {
            pq: vec![(1, 0, 20)],
        }));
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(s, r#"{"version":3,"op":"public","body":{"pq":[[1,0,20]]}}"#);
        assert_eq!(serde_json::from_str::<Envelope>(&s).unwrap(), e);
    }

    #[test]
    fn key_refs_are_tagged() {
        let k = KeyRef::PqOwner {
            scheme: 1,
            index: 3,
            selector: 2,
        };
        let s = serde_json::to_string(&k).unwrap();
        assert_eq!(
            s,
            r#"{"kind":"pq_owner","scheme":1,"index":3,"selector":2}"#
        );
        assert_eq!(
            serde_json::to_string(&KeyRef::None).unwrap(),
            r#"{"kind":"none"}"#
        );
    }

    #[test]
    fn public_request_round_trips() {
        let r = PublicRequest {
            pq: vec![(1, 0, 20), (2, 5, 1)],
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(s, r#"{"pq":[[1,0,20],[2,5,1]]}"#);
        assert_eq!(serde_json::from_str::<PublicRequest>(&s).unwrap(), r);
    }
}

/// A secret string in a response (a WIF, a seed in hex): zeroed when dropped, never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: String) -> Secret {
        Secret(s)
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Secret {
        Secret(s)
    }
}

impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}
