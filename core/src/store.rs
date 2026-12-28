// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Storage (D-W-6): the SQLite schema (wallet meta, addresses, utxos with class and cents,
//! locks, history with labels, own outputs, own tokens, pending transactions, imported keys,
//! and — W4 — the mint / claim state machine and the own-vault table) and its queries.
//! `rusqlite`, bundled. Schema v2 (W2) adds `utxos.cents`, the history label columns and
//! `own_tokens`; schema v3 (W4) adds the `mints` and `vaults` tables (plan §5.3: `Estimated →
//! CarrierSent → CarrierConfirmed → MainSent → Done | Lapsed → Swept`, persisted so a killed
//! app resumes); schema v4 (in-term claims, IT-1) adds the V's branch heights to `vaults`
//! (`owner_height`, `app_height`); schema v5 (the post-quantum line, rpcversion 7) replaces the
//! 33-byte `owner_pubkey` of `mints` and `vaults` with the post-quantum owner's `owner_scheme` and
//! `owner_hash` (quantum spec §1, §3.4) and adds `pq_owners`, the cached public ids of the
//! wallet's SLH-DSA owner keys. Every migration but v4 → v5's column drop is additive (`ALTER
//! TABLE` / `CREATE TABLE IF NOT EXISTS`); v4 → v5 keeps an owner only where the old column
//! already held a scheme-1 `scheme ‖ hash` (a secp256k1 owner, `02`/`03`, is no vault owner on the
//! quantum line: those vault rows are dropped and found again by the next sync from the mint
//! rows and history; a mint row keeps its carrier and loses only the owner).
//!
//! The database is a cache: deleting it and restoring from seed plus birthday rebuilds it.
//! The seed is never here. Imported keys (D-W-11, "outside the HD tree") have to live
//! somewhere the core can read at spend time; in Phase W1 they are stored *wrapped* under a
//! key derived from the seed (HMAC-SHA256 counter keystream, `wrap_key`), never in the clear.
//! Phase W3 moves them to the platform keystore alongside the seed.

use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

use crate::coins::{Utxo, UtxoClass};
use crate::keys::Chain;
use crate::tx::OutPoint;

/// Storage errors.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite.
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    /// A stored value did not parse (class name, number).
    #[error("corrupt store: {0}")]
    Corrupt(String),
    /// A multisig row's field over its limit ([`Store::upsert_multisig_account`],
    /// [`Store::upsert_multisig_draft`]).
    #[error("a multisig {what} of {size} bytes: the most is {max}")]
    TooLarge {
        /// The field.
        what: &'static str,
        /// Its size.
        size: usize,
        /// The limit.
        max: usize,
    },
    /// A key with a limited number of signatures has no counter, or none left
    /// ([`Store::reserve_pq_signature`]).
    #[error("this post-quantum key may not sign: {0}")]
    SignatureLimit(&'static str),
    /// Another sync of the same file started ([`Store::begin_found`]).
    #[error("another sync of this wallet file started; this one stopped")]
    OtherSync,
}

/// The schema version this build writes and reads.
pub const SCHEMA_VERSION: i64 = 5;

/// The `chain` column value of an imported key (D-W-11): outside the HD tree.
pub const CHAIN_IMPORTED: u32 = 2;

/// The chain number of a multisig co-signer key (`wallet::CosignerKeyRef`). Never written to
/// `addresses`: [`Store::insert_address`] refuses it.
pub const CHAIN_COSIGNER: u32 = 3;

/// The most bytes of a stored policy: `k ‖ n` and [`crate::multisig::MAX_KEYS`] hashes.
pub const MAX_MULTISIG_POLICY: usize = 2 + 32 * crate::multisig::MAX_KEYS;
/// The most bytes of an account's label.
pub const MAX_MULTISIG_LABEL: usize = 256;

/// One row of `addresses`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRow {
    /// 0 external, 1 change, 2 imported.
    pub chain: u32,
    /// The derivation index (0 for imported keys; the hash keeps them apart).
    pub index: u32,
    /// The `s…` form.
    pub address_s: String,
    /// The `yb…` form.
    pub address_ye: String,
    /// `HASH160(pubkey)`.
    pub hash160: [u8; 20],
    /// Seen in any transaction.
    pub used: bool,
}

impl AddressRow {
    /// The HD chain, if this is an HD address.
    pub fn hd_chain(&self) -> Option<Chain> {
        Chain::from_number(self.chain)
    }
}

/// One row of `history`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRow {
    /// The txid (internal order).
    pub txid: [u8; 32],
    /// The height, or 0 while pending.
    pub height: u64,
    /// Net YEC change to the wallet's own P2PKH outputs minus own inputs, in zat.
    pub yec_delta: i64,
    /// The transaction carried an `OP_RETURN` output (a possible `"YB"` payload).
    pub has_payload: bool,
    /// Broadcast by this wallet and not yet seen confirmed.
    pub pending: bool,
    /// The transaction had shielded components.
    pub shielded: bool,
    /// Net YED change to this wallet in cents (own assigned cents minus own tokens spent),
    /// from `GetTxInfo` once labelled, from the local payload while pending.
    pub yed_delta: i64,
    /// `GetTxInfo.type` (`mint`, `transfer`, `redeem`, …) or `""`.
    pub kind: String,
    /// `GetTxInfo.verdict` (`ok`, a rule name, `expired`) or `""`.
    pub verdict: String,
    /// The display label derived from the verdict (`sync::label_for`), or `""`.
    pub label: String,
    /// `GetTxInfo` has answered for this row (or said `tx-not-found`).
    pub labelled: bool,
}

/// One row of `locks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockRow {
    /// The locked outpoint.
    pub outpoint: OutPoint,
    /// Why (`"spent-by:<txid hex>"`, `"token"`, `"vault"`, `"carrier:<mint id>"`).
    pub reason: String,
    /// Height after which the lock lapses (0 = never).
    pub expiry_height: u64,
}

/// A broadcast transaction awaiting confirmation: `(txid, raw bytes, expiry height)`.
pub type PendingTx = ([u8; 32], Vec<u8>, u64);

/// The state of a two-step operation (plan §5.3). `Estimated` is never stored: a row exists
/// from the carrier broadcast on. Translated from the wallet fork's in-memory flow
/// (`yecwallet-dd/src/yellowbackcontroller.cpp:811-851` `awaitPending`: the carrier, one
/// confirmation, the main transaction, the lapse when the chain passes `refHeight +
/// REF_WINDOW`) into rows the sync loop advances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintState {
    /// The carrier funding transaction was broadcast.
    CarrierSent,
    /// The carrier is confirmed; the main transaction can be built while the window is open.
    CarrierConfirmed,
    /// The main (MINT or CLAIM) transaction was broadcast.
    MainSent,
    /// The main transaction confirmed (its verdict is in `history`).
    Done,
    /// `refHeight + REF_WINDOW` passed without the main transaction confirming; the carrier is
    /// unspent and sweepable.
    Lapsed,
    /// The sweep of the lapsed carrier was broadcast.
    SweepSent,
    /// The sweep confirmed: `CARRIER_VALUE − fee` is back in class `YEC`.
    Swept,
    /// The carrier never confirmed (its funding expired); nothing is on the chain.
    Failed,
}

impl MintState {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            MintState::CarrierSent => "CARRIER_SENT",
            MintState::CarrierConfirmed => "CARRIER_CONFIRMED",
            MintState::MainSent => "MAIN_SENT",
            MintState::Done => "DONE",
            MintState::Lapsed => "LAPSED",
            MintState::SweepSent => "SWEEP_SENT",
            MintState::Swept => "SWEPT",
            MintState::Failed => "FAILED",
        }
    }

    /// From the stored name.
    pub fn parse(s: &str) -> Option<MintState> {
        Some(match s {
            "CARRIER_SENT" => MintState::CarrierSent,
            "CARRIER_CONFIRMED" => MintState::CarrierConfirmed,
            "MAIN_SENT" => MintState::MainSent,
            "DONE" => MintState::Done,
            "LAPSED" => MintState::Lapsed,
            "SWEEP_SENT" => MintState::SweepSent,
            "SWEPT" => MintState::Swept,
            "FAILED" => MintState::Failed,
            _ => return None,
        })
    }

    /// True while the sync loop still has something to do with the row.
    pub fn in_flight(self) -> bool {
        !matches!(self, MintState::Done | MintState::Swept | MintState::Failed)
    }

    /// True while the wallet holds an unspent carrier for the row (class `CARRIER`).
    pub fn holds_carrier(self) -> bool {
        matches!(
            self,
            MintState::CarrierConfirmed
                | MintState::MainSent
                | MintState::Lapsed
                | MintState::SweepSent
        )
    }
}

/// What a two-step row is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintKind {
    /// A MINT (the owner persona).
    Mint,
    /// A CLAIM of another wallet's vault (the liquidator persona).
    Claim,
}

impl MintKind {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            MintKind::Mint => "mint",
            MintKind::Claim => "claim",
        }
    }
}

/// One row of `mints`: everything the carrier step fixed, so the main step and the sweep can
/// be rebuilt from the file alone (D-W-6: a killed app resumes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintRow {
    /// The row id (`mint_id` of the API).
    pub id: i64,
    /// MINT or CLAIM.
    pub kind: MintKind,
    /// The state.
    pub state: MintState,
    /// The tip when the carrier was broadcast.
    pub created_height: u64,
    /// The cents to mint (MINT) or the debt to burn (CLAIM, `mintedCents`).
    pub cents: u64,
    /// `lockBlocks` (MINT).
    pub lock_blocks: u32,
    /// The term class letter (`"A"`, `"B"`, `"C"`).
    pub term_class: String,
    /// `R`, the reference height of the carrier and the main transaction.
    pub ref_height: u32,
    /// The vault's `lockHeight`.
    pub lock_height: u32,
    /// The vault's `claimHeight`.
    pub claim_height: u32,
    /// The collateral (`requiredZat` rounded, or the claimed vault's `collateralZat`).
    pub collateral_zat: i64,
    /// The enforcement fee (`feeZat`), 0 under FEE-0.
    pub fee_zat: i64,
    /// The fee payee (`s…`), empty under FEE-0.
    pub payee: String,
    /// The attestor fee (`attestFeeZat`), 0 under AFEE-0.
    pub attest_fee_zat: i64,
    /// The attestor payee (`bondKeyAddress`, `s…`), empty under AFEE-0.
    pub attest_payee: String,
    /// The claim's residual to the owner (RED-5), 0 when none is due.
    pub residual_zat: i64,
    /// The bundle bytes committed by the carrier.
    pub bundle: Vec<u8>,
    /// The `seq`s the bundle carries, as `"0,1,2"`.
    pub bundle_seqs: String,
    /// The carrier key's hash (an own key; re-derived through `Wallet::key_for_hash`).
    pub carrier_hash160: [u8; 20],
    /// The owner key's hash (MINT: the vault owner and the token recipient; CLAIM: unused).
    pub owner_hash160: [u8; 20],
    /// The carrier funding txid.
    pub carrier_txid: [u8; 32],
    /// The carrier output index (0).
    pub carrier_vout: u32,
    /// The main transaction's txid, once broadcast (zero before).
    pub main_txid: [u8; 32],
    /// The sweep's txid, once broadcast (zero before).
    pub sweep_txid: [u8; 32],
    /// `refHeight + REF_WINDOW`: the expiry of the carrier and of the main transaction.
    pub expiry_height: u32,
    /// CLAIM: the vault's txid (zero for a MINT).
    pub vault_txid: [u8; 32],
    /// The vault's post-quantum owner (quantum spec §3.1, §3.4; columns `owner_scheme`,
    /// `owner_hash`): a MINT's own owner, a CLAIM's target vault's owner (for the residual and
    /// the V). `None` for a row written before the owner is known, or migrated from a
    /// pre-quantum store.
    pub owner: Option<crate::pq::PqKeyId>,
    /// Why the row failed or lapsed, for the screen.
    pub note: String,
}

/// One row of `vaults`: an own vault as `GetVault` last reported it (plan §3.7 class VAULT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultRow {
    /// The mint txid (the vault outpoint is `txid:0`).
    pub txid: [u8; 32],
    /// The output index (0).
    pub vout: u32,
    /// `ACTIVE`, `VOID`, `CLOSED`, `CLAIMED`.
    pub status: String,
    /// The external key hash the vault's owner is paired with (an own key; the mint's token
    /// holder): the PQ owner is `Wallet::pq_owner_key` of that key's index.
    pub owner_hash160: [u8; 20],
    /// The post-quantum owner (`GetVault` `ownerScheme` + `ownerHash`).
    pub owner: crate::pq::PqKeyId,
    /// The term class letter.
    pub term_class: String,
    /// `lockHeight`.
    pub lock_height: u32,
    /// `claimHeight`.
    pub claim_height: u32,
    /// `collateralZat`.
    pub collateral_zat: i64,
    /// `mintedCents`.
    pub minted_cents: u64,
    /// `mintHeight`.
    pub mint_height: u64,
    /// `claimable` as the node judges it at its tip.
    pub claimable: bool,
    /// `underwaterAt` (micro-USD per YEC), 0 when undefined.
    pub underwater_at: i64,
    /// `sweepBefore`, 0 when not applicable.
    pub sweep_before: u64,
    /// `closeHeight`, 0 while open.
    pub close_height: u64,
    /// `closingTxid` (display hex), empty while open.
    pub closing_txid: String,
    /// `voidReason`, empty unless VOID.
    pub void_reason: String,
    /// The tip at the last refresh.
    pub updated_height: u64,
    /// The V's `ownerHeight` (in-term plan IT-1, D-IT-15: `refHeight + 1`; `lockHeight` for a vault
    /// minted before the rule): the owner's redeem is valid from here. 0 = not yet refreshed.
    pub owner_height: u32,
    /// The V's `appHeight` (`refHeight + 1`; `lockHeight + GRACE` before the rule): a claim may be
    /// made from here, RED-4's threshold deciding. 0 = not yet refreshed.
    pub app_height: u32,
    /// `pMint` (rpcversion 8): the stored mint price (micro-USD per YEC) every fee of the vault is
    /// struck at — FEE-1′ on the redeem, IT-9′'s early fee. 0 = not yet refreshed (column
    /// `vaults.p_mint`, additive: no schema version change).
    pub p_mint: i64,
    /// The per-vault cancel limit as `GetVault` last reported it (CAN-2, CAN-3; columns
    /// `vaults.cancel_count`, `cancels_required`, `cancel_quiet_until`, `held_residuals`, additive:
    /// no schema version change; the next sync fills them).
    pub cancel: VaultCancel,
}

/// The per-vault cancel limit of one vault (CAN-2, CAN-3), as `yed_getvault` answers it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultCancel {
    /// `cancelCount`: the position's cancels counted by the escalation schedule (0 at the mint;
    /// it survives every re-creation).
    pub count: i64,
    /// `cancelsRequired`: how many distinct attestor-set members must co-sign a cancel of a claim
    /// on it that confirms in the block after the last refresh (1 for a vault never cancelled).
    /// 0 = not yet refreshed.
    pub required: i64,
    /// `cancelQuietUntil`: the first height at which the schedule starts from one again; 0 when
    /// the vault was never cancelled (the node's `null`).
    pub quiet_until: u64,
    /// `heldResiduals`: the residual intents of cancelled claims this position holds (CAN-3).
    /// Their release is refused (`intent-residual-held`) until the position is CLOSED or CLAIMED,
    /// or ACTIVE from `quiet_until` while no claim on it could pass.
    pub held_residuals: Vec<OutPoint>,
}

impl VaultCancel {
    /// `held_residuals` as stored: `txid:n` (display hex), comma-separated.
    fn held_text(&self) -> String {
        self.held_residuals
            .iter()
            .map(|o| format!("{}:{}", crate::tx::txid_hex(&o.txid), o.n))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn parse_held(text: &str) -> Result<Vec<OutPoint>, StoreError> {
        let mut out = Vec::new();
        for item in text.split(',').filter(|s| !s.is_empty()) {
            let (t, n) = item
                .rsplit_once(':')
                .ok_or_else(|| StoreError::Corrupt(format!("held residual {item}")))?;
            let txid = crate::tx::txid_from_hex(t)
                .map_err(|e| StoreError::Corrupt(format!("held residual {item}: {e}")))?;
            let n = n
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("held residual {item}")))?;
            out.push(OutPoint { txid, n });
        }
        Ok(out)
    }
}

/// The state of a claim intent this wallet is paid by (the vault upgrade, U-23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentState {
    /// Created (or broadcast in the claim); not yet released.
    Pending,
    /// The release was broadcast.
    Releasing,
    /// The release confirmed: the value is the recipient's YEC — or, for a residual paying the
    /// vault owner's `PQPKH` (quantum spec F-3), a post-quantum coin still to be moved to a
    /// P2PKH key ([`IntentRow::pq_spend_txid`]).
    Released,
    /// A residual's post-quantum coin was moved to an own P2PKH key, confirmed (schema v5).
    Swept,
    /// The attestor set cancelled the claim (I-2): the collateral went back into the vault and
    /// the claim's burn came back as one YED token to [`IntentRow::refund`]'s holder (CAN-1,
    /// U-24 revised); the claim's YEC fees did not.
    Cancelled,
}

impl IntentState {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            IntentState::Pending => "PENDING",
            IntentState::Releasing => "RELEASING",
            IntentState::Released => "RELEASED",
            IntentState::Cancelled => "CANCELLED",
            IntentState::Swept => "SWEPT",
        }
    }

    /// From the stored name.
    pub fn parse(s: &str) -> Option<IntentState> {
        Some(match s {
            "PENDING" => IntentState::Pending,
            "RELEASING" => IntentState::Releasing,
            "RELEASED" => IntentState::Released,
            "CANCELLED" => IntentState::Cancelled,
            "SWEPT" => IntentState::Swept,
            _ => return None,
        })
    }

    /// True while the wallet still waits on the intent.
    pub fn open(self) -> bool {
        matches!(self, IntentState::Pending | IntentState::Releasing)
    }
}

/// One row of `claim_intents`: an intent I output whose recipient is this wallet — the
/// claimant's intent of a claim it made, or the RED-5 residual intent of its own claimed vault
/// (upgrade plan U-23). Additive table (no schema version change).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentRow {
    /// The intent outpoint: the claim's txid and output index.
    pub outpoint: OutPoint,
    /// The claimed vault's outpoint txid (its position).
    pub vault_txid: [u8; 32],
    /// `"claimant"` or `"residual"`.
    pub role: String,
    /// The intent's value, zat.
    pub value: i64,
    /// The recipient scriptPubKey (an own P2PKH): what the release pays.
    pub recipient_script: Vec<u8>,
    /// The intent scriptPubKey.
    pub intent_script: Vec<u8>,
    /// The intent's delay (`CLAIM_DELAY`).
    pub delay: i64,
    /// The height the claim confirmed at, 0 while unconfirmed.
    pub height: u64,
    /// The state.
    pub state: IntentState,
    /// The release (or cancel) transaction, zero until known.
    pub spend_txid: [u8; 32],
    /// A residual paying the owner's `PQPKH`: the transaction moving that post-quantum coin
    /// (`spend_txid:0`) to an own P2PKH key, zero until broadcast (schema v5).
    pub pq_spend_txid: [u8; 32],
    /// What the screen says about it.
    pub note: String,
    /// CAN-1 (a claimant intent): where a cancel of the claim re-issues its burn, and how much
    /// (columns `claim_intents.refund_script`, `refund_cents`, additive: no schema version change).
    pub refund: IntentRefund,
}

/// The refund of a cancelled claim (CAN-1, audit 03/H-1): an attestor-set cancel re-issues the
/// claim's whole burn as one YED token to the holder of the token the claim spent at its
/// lowest-index YED input (the node's `refundHolder` on the CLAIMING vault, `burnedCents`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentRefund {
    /// The holder's scriptPubKey; empty when unknown (a residual, or an unsynced row).
    pub script: Vec<u8>,
    /// The YED it re-issues, cents.
    pub cents: u64,
}

impl IntentRow {
    /// The first height its release can be mined at (`height + delay`), `None` while unconfirmed.
    pub fn release_height(&self) -> Option<u64> {
        (self.height > 0).then(|| crate::vault::release_height(self.height, self.delay))
    }
}

impl VaultRow {
    /// True while the vault can still be spent by its owner (ACTIVE: REDEEM; VOID: release).
    pub fn is_open(&self) -> bool {
        self.status == "ACTIVE" || self.status == "VOID"
    }
}

/// One row of `multisig_accounts`: a Falcon multisig address the wallet follows. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigAccountRow {
    /// The policy hash, the address's payload.
    pub policy_hash: [u8; 32],
    /// The serialized policy, `k ‖ n ‖ keyHash_1 .. keyHash_n`.
    pub policy: Vec<u8>,
    /// The index of the wallet's own co-signer key in the policy; `None` to follow only.
    pub cosigner_index: Option<u32>,
    /// The user's name for it.
    pub label: String,
    /// The height to look for its coins from.
    pub birthday: u64,
}

/// One row of `multisig_drafts`: a spend that waits for signatures, of an account the wallet
/// follows.
///
/// Limits: the number of drafts and accounts is not bounded, and nothing removes a draft whose
/// `expiry_height` has passed; whoever adds drafts removes them ([`Store::delete_multisig_draft`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraftRow {
    /// Which spend: the same for every set of signatures on it.
    pub id: [u8; 32],
    /// The policy it spends from ([`MultisigAccountRow::policy_hash`]).
    pub policy_hash: [u8; 32],
    /// The container with the signatures so far, at most [`crate::multisig::MAX_CONTAINER`] bytes.
    pub container: Vec<u8>,
    /// `nExpiryHeight` (0: none).
    pub expiry_height: u64,
}

/// One row of `pq_sig_counters`: the signatures a key with a limit has made.
///
/// Another crate reads a counter and cannot start one: a key signs only after its history was
/// read, and then from the margin above it (`Wallet::start_bonsai_counter`).
///
/// ```
/// use yew_core::{pq::PqKeyId, store::Store};
/// let key = PqKeyId { scheme: 3, hash: [1; 32] };
/// let store = Store::open_in_memory().unwrap();
/// assert_eq!(store.pq_sig_counter(&key).unwrap(), None);
/// ```
///
/// ```compile_fail
/// use yew_core::{pq::PqKeyId, store::{PqSigCounter, Store}};
/// let key = PqKeyId { scheme: 3, hash: [1; 32] };
/// let store = Store::open_in_memory().unwrap();
/// let start = PqSigCounter { used: 0, exact: false };
/// store.start_pq_sig_counter(&key, start).unwrap();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSigCounter {
    /// Signatures made, or begun.
    pub used: u64,
    /// `false` when the key may have signed elsewhere (a restored seed): `used` is a lower bound.
    /// The wallet never writes `true` and nothing reads it yet: a phrase that is new looks like one
    /// restored. A shell cannot tell from it how much of the key's life is used (CL-14).
    pub exact: bool,
}

/// The open wallet database.
pub struct Store {
    conn: Connection,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store")
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS addresses (
  chain INTEGER NOT NULL, idx INTEGER NOT NULL,
  address_s TEXT NOT NULL UNIQUE, address_ye TEXT NOT NULL UNIQUE,
  hash160 BLOB NOT NULL UNIQUE, used INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chain, idx, hash160));
CREATE TABLE IF NOT EXISTS imported_keys (hash160 BLOB PRIMARY KEY, wrapped BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS utxos (
  txid BLOB NOT NULL, n INTEGER NOT NULL, address TEXT NOT NULL, script BLOB NOT NULL,
  value INTEGER NOT NULL, height INTEGER NOT NULL, class TEXT NOT NULL,
  cents INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS locks (
  txid BLOB NOT NULL, n INTEGER NOT NULL, reason TEXT NOT NULL,
  expiry_height INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS history (
  txid BLOB PRIMARY KEY, height INTEGER NOT NULL, yec_delta INTEGER NOT NULL,
  has_payload INTEGER NOT NULL, pending INTEGER NOT NULL, shielded INTEGER NOT NULL,
  yed_delta INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
  labelled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS found_txs (id INTEGER PRIMARY KEY, txid BLOB NOT NULL UNIQUE, height INTEGER NOT NULL, shielded INTEGER NOT NULL, tx BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pending_txs (txid BLOB PRIMARY KEY, raw BLOB NOT NULL, expiry_height INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pending_since (txid BLOB PRIMARY KEY, secs INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mined_txs (txid BLOB PRIMARY KEY, raw BLOB NOT NULL, expiry_height INTEGER NOT NULL, height INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS own_outputs (txid BLOB NOT NULL, n INTEGER NOT NULL, value INTEGER NOT NULL, hash160 BLOB NOT NULL, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS own_tokens (txid BLOB NOT NULL, n INTEGER NOT NULL, cents INTEGER NOT NULL, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS spent_outputs (txid BLOB NOT NULL, n INTEGER NOT NULL, spender BLOB NOT NULL, PRIMARY KEY (txid, n, spender));
CREATE INDEX IF NOT EXISTS spent_outputs_spender ON spent_outputs (spender);
CREATE TABLE IF NOT EXISTS p2pkh_listed (txid BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS spent_tokens (spender BLOB NOT NULL, txid BLOB NOT NULL, n INTEGER NOT NULL, cents INTEGER NOT NULL, PRIMARY KEY (spender, txid, n));
CREATE TABLE IF NOT EXISTS mints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, state TEXT NOT NULL,
  created_height INTEGER NOT NULL, cents INTEGER NOT NULL, lock_blocks INTEGER NOT NULL,
  term_class TEXT NOT NULL, ref_height INTEGER NOT NULL, lock_height INTEGER NOT NULL,
  claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, fee_zat INTEGER NOT NULL,
  payee TEXT NOT NULL, attest_fee_zat INTEGER NOT NULL, attest_payee TEXT NOT NULL,
  residual_zat INTEGER NOT NULL, bundle BLOB NOT NULL, bundle_seqs TEXT NOT NULL,
  carrier_hash160 BLOB NOT NULL, owner_hash160 BLOB NOT NULL, carrier_txid BLOB NOT NULL,
  carrier_vout INTEGER NOT NULL, main_txid BLOB NOT NULL, sweep_txid BLOB NOT NULL,
  expiry_height INTEGER NOT NULL, vault_txid BLOB NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  owner_scheme INTEGER NOT NULL DEFAULT 0, owner_hash BLOB NOT NULL DEFAULT x'');
CREATE TABLE IF NOT EXISTS vaults (
  txid BLOB PRIMARY KEY, vout INTEGER NOT NULL, status TEXT NOT NULL, owner_hash160 BLOB NOT NULL,
  term_class TEXT NOT NULL, lock_height INTEGER NOT NULL,
  claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, minted_cents INTEGER NOT NULL,
  mint_height INTEGER NOT NULL, claimable INTEGER NOT NULL, underwater_at INTEGER NOT NULL,
  sweep_before INTEGER NOT NULL, close_height INTEGER NOT NULL, closing_txid TEXT NOT NULL,
  void_reason TEXT NOT NULL, updated_height INTEGER NOT NULL,
  owner_height INTEGER NOT NULL DEFAULT 0, app_height INTEGER NOT NULL DEFAULT 0,
  owner_scheme INTEGER NOT NULL DEFAULT 0, owner_hash BLOB NOT NULL DEFAULT x'',
  p_mint INTEGER NOT NULL DEFAULT 0,
  cancel_count INTEGER NOT NULL DEFAULT 0, cancels_required INTEGER NOT NULL DEFAULT 0,
  cancel_quiet_until INTEGER NOT NULL DEFAULT 0, held_residuals TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS pq_owners (idx INTEGER PRIMARY KEY, scheme INTEGER NOT NULL, hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pq_holders (idx INTEGER PRIMARY KEY, scheme INTEGER NOT NULL, hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS provenance (txid BLOB NOT NULL, n INTEGER NOT NULL, verdict TEXT NOT NULL, classifier INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS tx_coinbase (txid BLOB PRIMARY KEY, coinbase INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS claim_bounds (
  mint_id INTEGER PRIMARY KEY, max_burn_cents INTEGER NOT NULL, min_out_zat INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS claim_intents (
  txid BLOB NOT NULL, n INTEGER NOT NULL, vault_txid BLOB NOT NULL, role TEXT NOT NULL,
  value INTEGER NOT NULL, recipient_script BLOB NOT NULL, intent_script BLOB NOT NULL,
  delay INTEGER NOT NULL, height INTEGER NOT NULL, state TEXT NOT NULL, spend_txid BLOB NOT NULL,
  note TEXT NOT NULL DEFAULT '', pq_spend_txid BLOB NOT NULL DEFAULT x'',
  refund_script BLOB NOT NULL DEFAULT x'', refund_cents INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS multisig_utxos (
  txid BLOB NOT NULL, n INTEGER NOT NULL, address TEXT NOT NULL, script BLOB NOT NULL,
  value INTEGER NOT NULL, height INTEGER NOT NULL, PRIMARY KEY (txid, n));
CREATE TABLE IF NOT EXISTS multisig_accounts (
  policy_hash BLOB PRIMARY KEY, policy BLOB NOT NULL, cosigner_index INTEGER,
  label TEXT NOT NULL, birthday INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS multisig_drafts (
  id BLOB PRIMARY KEY, policy_hash BLOB NOT NULL, container BLOB NOT NULL, expiry_height INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pq_sig_counters (
  scheme INTEGER NOT NULL, hash BLOB NOT NULL, used INTEGER NOT NULL, exact INTEGER NOT NULL,
  PRIMARY KEY (scheme, hash));
CREATE TABLE IF NOT EXISTS pq_sig_seen (
  scheme INTEGER NOT NULL, hash BLOB NOT NULL, mark BLOB NOT NULL,
  PRIMARY KEY (scheme, hash, mark));
";

/// Every coin. Those of class `PQ_MULTISIG` have their own table: a build from before the class
/// cannot read a `utxos` row that names it, and would fail on the whole table. An outpoint is in one
/// of the two only ([`Store::put_utxo`]); where another build left it in both, it is the multisig one.
const COINS: &str = "(SELECT txid, n, address, script, value, height, class, cents FROM utxos
  WHERE NOT EXISTS (SELECT 1 FROM multisig_utxos m WHERE m.txid = utxos.txid AND m.n = utxos.n)
  UNION ALL SELECT txid, n, address, script, value, height, 'PQ_MULTISIG', 0 FROM multisig_utxos)";

/// The `utxos` rows whose outpoint is a multisig coin too: a build from before that table, or one
/// that did not compare the two, wrote them.
const IN_BOTH: &str = "FROM utxos
  WHERE EXISTS (SELECT 1 FROM multisig_utxos m WHERE m.txid = utxos.txid AND m.n = utxos.n)";

/// The additive v1 → v2 migration (W2).
const MIGRATE_1_TO_2: &str = "
ALTER TABLE utxos ADD COLUMN cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE history ADD COLUMN yed_delta INTEGER NOT NULL DEFAULT 0;
ALTER TABLE history ADD COLUMN kind TEXT NOT NULL DEFAULT '';
ALTER TABLE history ADD COLUMN verdict TEXT NOT NULL DEFAULT '';
ALTER TABLE history ADD COLUMN label TEXT NOT NULL DEFAULT '';
ALTER TABLE history ADD COLUMN labelled INTEGER NOT NULL DEFAULT 0;
";

/// The additive v3 → v4 migration (in-term claims): the V's branch heights.
const MIGRATE_3_TO_4: &str = "
ALTER TABLE vaults ADD COLUMN owner_height INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vaults ADD COLUMN app_height INTEGER NOT NULL DEFAULT 0;
";

/// The v4 → v5 migration (the post-quantum line): the owner moves from the 33-byte
/// `owner_pubkey` to `owner_scheme` + `owner_hash`. Only a `01 ‖ hash` value is a post-quantum
/// owner (a compressed secp256k1 key starts `02`/`03`, and `02` would read as a Falcon owner);
/// every other owner becomes "none" (scheme 0). A vault row without an owner is a cache entry for
/// a vault this line cannot have: it is dropped (the next sync finds every own vault again from
/// the mint rows and history).
const MIGRATE_4_TO_5: &str = "
ALTER TABLE mints ADD COLUMN owner_scheme INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mints ADD COLUMN owner_hash BLOB NOT NULL DEFAULT x'';
ALTER TABLE vaults ADD COLUMN owner_scheme INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vaults ADD COLUMN owner_hash BLOB NOT NULL DEFAULT x'';
UPDATE mints SET owner_scheme = 1, owner_hash = substr(owner_pubkey, 2, 32)
  WHERE length(owner_pubkey) = 33 AND hex(substr(owner_pubkey, 1, 1)) = '01';
UPDATE vaults SET owner_scheme = 1, owner_hash = substr(owner_pubkey, 2, 32)
  WHERE length(owner_pubkey) = 33 AND hex(substr(owner_pubkey, 1, 1)) = '01';
DELETE FROM vaults WHERE owner_scheme = 0;
ALTER TABLE mints DROP COLUMN owner_pubkey;
ALTER TABLE vaults DROP COLUMN owner_pubkey;
";

/// A transaction a running sync has read ([`Store::next_found`]).
pub struct FoundRow {
    /// The row's number.
    pub id: i64,
    /// The transaction id.
    pub txid: [u8; 32],
    /// The height the server gave.
    pub height: u64,
    /// The transaction has a shielded part (not kept in `tx`).
    pub shielded: bool,
    /// The transparent part, as `sync::collect` reduced it.
    pub tx: Vec<u8>,
}

fn at_most(what: &'static str, size: usize, max: usize) -> Result<(), StoreError> {
    if size > max {
        return Err(StoreError::TooLarge { what, size, max });
    }
    Ok(())
}

/// The owner columns of a row: `(scheme, hash)`, `(0, x'')` for none.
fn owner_cols(o: Option<&crate::pq::PqKeyId>) -> (i64, Vec<u8>) {
    o.map(|o| (o.scheme as i64, o.hash.to_vec()))
        .unwrap_or((0, Vec::new()))
}

/// The owner a row's columns hold: scheme 0 is none; anything else must be 32 bytes of hash.
fn owner_of(scheme: i64, hash: &[u8]) -> Result<Option<crate::pq::PqKeyId>, StoreError> {
    if scheme == 0 {
        return Ok(None);
    }
    let scheme = u8::try_from(scheme).map_err(|_| StoreError::Corrupt("owner scheme".into()))?;
    Ok(Some(crate::pq::PqKeyId {
        scheme,
        hash: arr32(hash)?,
    }))
}

/// Sync with `F_FULLFSYNC`: plain `fsync` on iOS and macOS leaves a commit, such as a signature
/// count, in the drive's cache. SQLite has the setting on every system and uses it on those two.
fn full_fsync(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch("PRAGMA fullfsync=ON;")
}

impl Store {
    /// Open (or create) the database at `path` and ensure the schema. On Unix the file is made
    /// owner-only (`0600`; SQLite creates it `0644 & ~umask`, and its `-wal` / `-shm` files
    /// inherit the mode) — the cache holds addresses, history and the wrapped imported keys
    /// (W5 review, docs/security-review.md S-5).
    pub fn open(path: &str) -> Result<Store, StoreError> {
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mut perm = meta.permissions();
                if perm.mode() & 0o077 != 0 {
                    perm.set_mode(0o600);
                    let _ = std::fs::set_permissions(path, perm);
                }
            }
        }
        Store::init(conn)
    }

    /// An in-memory database (tests).
    pub fn open_in_memory() -> Result<Store, StoreError> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store, StoreError> {
        // `synchronous=FULL` is SQLite's default, but only of a build that left it so: a commit,
        // such as a signature count, is on the drive before it returns.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        if cfg!(any(target_os = "ios", target_os = "macos")) {
            full_fsync(&conn)?;
        }
        // Read the version before creating tables: a v1 `utxos` must be altered, not recreated.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if existing.as_deref() == Some("1") {
            conn.execute_batch(MIGRATE_1_TO_2)?;
            conn.execute(
                "UPDATE meta SET value = '2' WHERE key = 'schema_version'",
                [],
            )?;
        }
        // v3 → v4: the vaults table exists and gains two columns (a v1 / v2 store gets them from SCHEMA).
        if existing.as_deref() == Some("3") {
            conn.execute_batch(MIGRATE_3_TO_4)?;
        }
        // v4 → v5 (and a v3 store after its v4 columns): the post-quantum owner columns.
        if matches!(existing.as_deref(), Some("3") | Some("4")) {
            conn.execute_batch(MIGRATE_4_TO_5)?;
        }
        conn.execute_batch(SCHEMA)?;
        // v5: `claim_intents.pq_spend_txid` (the table is additive, so a v3/v4 file may or may
        // not have it; added here, after SCHEMA, whenever it is missing).
        let has_pq_spend: bool = conn
            .prepare(
                "SELECT 1 FROM pragma_table_info('claim_intents') WHERE name = 'pq_spend_txid'",
            )?
            .exists([])?;
        if !has_pq_spend {
            conn.execute_batch(
                "ALTER TABLE claim_intents ADD COLUMN pq_spend_txid BLOB NOT NULL DEFAULT x'';",
            )?;
        }
        // rpcversion 8: `vaults.p_mint` (additive like the column above; the next sync fills it).
        let has_p_mint: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('vaults') WHERE name = 'p_mint'")?
            .exists([])?;
        if !has_p_mint {
            conn.execute_batch("ALTER TABLE vaults ADD COLUMN p_mint INTEGER NOT NULL DEFAULT 0;")?;
        }
        // review YEW-REVIEW-5 L2: the classifier version of each provenance verdict (a store from
        // the build that added the table has none: 0, so its held verdicts are re-checked)
        let has_classifier: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('provenance') WHERE name = 'classifier'")?
            .exists([])?;
        if !has_classifier {
            conn.execute_batch(
                "ALTER TABLE provenance ADD COLUMN classifier INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        // CAN-1 (a cancelled claim refunds its burn): additive like `pq_spend_txid`.
        for (column, decl) in [
            ("refund_script", "BLOB NOT NULL DEFAULT x''"),
            ("refund_cents", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            let has: bool = conn
                .prepare("SELECT 1 FROM pragma_table_info('claim_intents') WHERE name = ?1")?
                .exists([column])?;
            if !has {
                conn.execute_batch(&format!(
                    "ALTER TABLE claim_intents ADD COLUMN {column} {decl};"
                ))?;
            }
        }
        // The per-vault cancel limit (CAN-2, CAN-3): additive like `p_mint`; the next sync fills them.
        for (column, decl) in [
            ("cancel_count", "INTEGER NOT NULL DEFAULT 0"),
            ("cancels_required", "INTEGER NOT NULL DEFAULT 0"),
            ("cancel_quiet_until", "INTEGER NOT NULL DEFAULT 0"),
            ("held_residuals", "TEXT NOT NULL DEFAULT ''"),
        ] {
            let has: bool = conn
                .prepare("SELECT 1 FROM pragma_table_info('vaults') WHERE name = ?1")?
                .exists([column])?;
            if !has {
                conn.execute_batch(&format!("ALTER TABLE vaults ADD COLUMN {column} {decl};"))?;
            }
        }
        // Asked first: a delete takes the write lock also when it finds nothing.
        if conn.prepare(&format!("SELECT 1 {IN_BOTH}"))?.exists([])? {
            conn.execute(&format!("DELETE {IN_BOTH}"), [])?;
        }
        // v2 → v3 (W4) is the two new tables SCHEMA just created; v3 → v4 and v4 → v5 the
        // columns above; v5's `pq_owners` comes from SCHEMA.
        if matches!(
            existing.as_deref(),
            Some("1") | Some("2") | Some("3") | Some("4")
        ) {
            conn.execute(
                "UPDATE meta SET value = '5' WHERE key = 'schema_version'",
                [],
            )?;
        }
        let s = Store { conn };
        match s.meta("schema_version")? {
            None => s.set_meta("schema_version", &SCHEMA_VERSION.to_string())?,
            Some(v) if v == SCHEMA_VERSION.to_string() => {}
            Some(v) => {
                return Err(StoreError::Corrupt(format!(
                    "schema version {v}, want {SCHEMA_VERSION}"
                )))
            }
        }
        Ok(s)
    }

    /// Run `f` in one SQLite transaction: all of its writes or none. Inside another `atomically`,
    /// `f` is part of that one: its error must end that one too.
    pub fn atomically<T, E: From<StoreError>>(
        &self,
        f: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if !self.conn.is_autocommit() {
            return f();
        }
        // Immediate: another opener of the file waits here, not half-way through `f`.
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(StoreError::from)?;
        let v = f()?;
        tx.commit().map_err(StoreError::from)?;
        Ok(v)
    }

    // ---- meta

    /// Read a meta value.
    pub fn meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Write a meta value.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// A numeric meta value, defaulting to 0.
    pub fn meta_u64(&self, key: &str) -> Result<u64, StoreError> {
        match self.meta(key)? {
            None => Ok(0),
            Some(v) => v
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("meta {key} = {v:?}"))),
        }
    }

    // ---- addresses

    /// Insert an address row (ignored if the hash is already present). A row on
    /// [`CHAIN_COSIGNER`] is refused: a co-signer key is no address of the wallet.
    pub fn insert_address(&self, row: &AddressRow) -> Result<(), StoreError> {
        if row.chain == CHAIN_COSIGNER {
            return Err(StoreError::Corrupt("a co-signer key as an address".into()));
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO addresses (chain, idx, address_s, address_ye, hash160, used) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![row.chain, row.index, row.address_s, row.address_ye, row.hash160.as_slice(), row.used as i64],
        )?;
        Ok(())
    }

    /// Every address, ordered by chain then index.
    pub fn addresses(&self) -> Result<Vec<AddressRow>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT chain, idx, address_s, address_ye, hash160, used FROM addresses ORDER BY chain, idx",
        )?;
        let rows = st.query_map([], |r| {
            let h: Vec<u8> = r.get(4)?;
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                h,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (chain, index, address_s, address_ye, h, used) = row?;
            let hash160: [u8; 20] = h
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("hash160 length".into()))?;
            out.push(AddressRow {
                chain,
                index,
                address_s,
                address_ye,
                hash160,
                used: used != 0,
            });
        }
        Ok(out)
    }

    /// The highest index on `chain` (None when the chain has no address yet).
    pub fn max_index(&self, chain: u32) -> Result<Option<u32>, StoreError> {
        Ok(self.conn.query_row(
            "SELECT MAX(idx) FROM addresses WHERE chain = ?1",
            params![chain],
            |r| r.get::<_, Option<u32>>(0),
        )?)
    }

    /// The highest *used* index on `chain`.
    pub fn max_used_index(&self, chain: u32) -> Result<Option<u32>, StoreError> {
        Ok(self.conn.query_row(
            "SELECT MAX(idx) FROM addresses WHERE chain = ?1 AND used = 1",
            params![chain],
            |r| r.get::<_, Option<u32>>(0),
        )?)
    }

    /// Mark an address used by its key hash. Returns whether it was newly marked.
    pub fn mark_used(&self, hash160: &[u8; 20]) -> Result<bool, StoreError> {
        let n = self.conn.execute(
            "UPDATE addresses SET used = 1 WHERE hash160 = ?1 AND used = 0",
            params![hash160.as_slice()],
        )?;
        Ok(n > 0)
    }

    /// The lowest unused index on `chain`, if one exists.
    pub fn first_unused(&self, chain: u32) -> Result<Option<AddressRow>, StoreError> {
        Ok(self
            .addresses()?
            .into_iter()
            .find(|a| a.chain == chain && !a.used))
    }

    // ---- imported keys

    /// Store a wrapped imported key.
    pub fn insert_imported_key(
        &self,
        hash160: &[u8; 20],
        wrapped: &[u8],
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO imported_keys (hash160, wrapped) VALUES (?1, ?2)",
            params![hash160.as_slice(), wrapped],
        )?;
        Ok(())
    }

    /// Read a wrapped imported key.
    pub fn imported_key(&self, hash160: &[u8; 20]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT wrapped FROM imported_keys WHERE hash160 = ?1",
                params![hash160.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    // ---- found_txs: what a running sync has read so far, saved to history when it has read all

    /// Start a run: forget what other runs found, and make them stop ([`Store::in_run`]).
    /// Returns the run's name.
    pub fn begin_found(&self) -> Result<String, StoreError> {
        self.atomically(|| {
            self.clear_found()?;
            let run: String = self
                .conn
                .query_row("SELECT hex(randomblob(16))", [], |r| r.get(0))?;
            self.set_meta("found_run", &run)?;
            Ok(run)
        })
    }

    /// [`Store::atomically`] for the writes of the sync `run`: none when another run started after
    /// it.
    pub fn in_run<T, E: From<StoreError>>(
        &self,
        run: &str,
        f: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        self.atomically(|| {
            if self.meta("found_run")?.as_deref() != Some(run) {
                return Err(StoreError::OtherSync.into());
            }
            f()
        })
    }

    /// Forget every found transaction.
    pub fn clear_found(&self) -> Result<(), StoreError> {
        self.conn.execute("DELETE FROM found_txs", [])?;
        Ok(())
    }

    /// Keep a found transaction (the first one of a txid stays).
    pub fn insert_found(
        &self,
        txid: &[u8; 32],
        height: u64,
        shielded: bool,
        tx: &[u8],
    ) -> Result<(), StoreError> {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO found_txs (txid, height, shielded, tx) VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![txid.as_slice(), height as i64, shielded, tx])?;
        Ok(())
    }

    /// The found transaction `txid`, as it was kept.
    pub fn found_tx(&self, txid: &[u8; 32]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT tx FROM found_txs WHERE txid = ?1")?
            .query_row([txid.as_slice()], |r| r.get(0))
            .optional()?)
    }

    /// Is `txid` among the found transactions?
    pub fn is_found(&self, txid: &[u8; 32]) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM found_txs WHERE txid = ?1")?
            .exists([txid.as_slice()])?)
    }

    /// The number of found transactions.
    pub fn found_count(&self) -> Result<usize, StoreError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM found_txs", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// The first found transaction after row `id` (0 = from the start).
    pub fn next_found(&self, id: i64) -> Result<Option<FoundRow>, StoreError> {
        let row = self
            .conn
            .prepare_cached(
                "SELECT id, txid, height, shielded, tx FROM found_txs WHERE id > ?1 ORDER BY id LIMIT 1",
            )?
            .query_row([id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .optional()?;
        row.map(|(id, txid, height, shielded, tx)| {
            Ok(FoundRow {
                id,
                txid: arr32(&txid)?,
                height: height as u64,
                shielded,
                tx,
            })
        })
        .transpose()
    }

    // ---- utxos

    /// Remove one UTXO row (its spend confirmed).
    pub fn remove_utxo(&self, op: &OutPoint) -> Result<(), StoreError> {
        self.atomically(|| {
            for table in ["utxos", "multisig_utxos"] {
                self.conn.execute(
                    &format!("DELETE FROM {table} WHERE txid = ?1 AND n = ?2"),
                    params![op.txid.as_slice(), op.n],
                )?;
            }
            Ok(())
        })
    }

    /// Replace the whole UTXO table with `utxos` (the server's set, classified).
    pub fn replace_utxos(&mut self, utxos: &[Utxo]) -> Result<(), StoreError> {
        self.atomically(|| self.put_utxos(utxos))
    }

    /// [`Store::replace_utxos`] within a transaction ([`Store::atomically`]).
    pub(crate) fn put_utxos(&self, utxos: &[Utxo]) -> Result<(), StoreError> {
        self.conn
            .execute_batch("DELETE FROM utxos; DELETE FROM multisig_utxos;")?;
        utxos.iter().try_for_each(|u| self.put_utxo(u))
    }

    /// Insert or replace one UTXO row (the builders add `PENDING_TOKEN` rows at broadcast;
    /// the next sync's `replace_utxos` re-derives them from the pending record).
    pub fn upsert_utxo(&self, u: &Utxo) -> Result<(), StoreError> {
        self.atomically(|| {
            self.remove_utxo(&u.outpoint)?;
            self.put_utxo(u)
        })
    }

    /// Write one coin to the table of its class ([`COINS`]). Refused when the outpoint is in the
    /// other table; the primary key refuses it in the same one.
    fn put_utxo(&self, u: &Utxo) -> Result<(), StoreError> {
        let (txid, height) = (u.outpoint.txid.as_slice(), u.height as i64);
        let multisig = u.class == UtxoClass::PqMultisig;
        let other = if multisig { "utxos" } else { "multisig_utxos" };
        if self
            .conn
            .prepare_cached(&format!("SELECT 1 FROM {other} WHERE txid = ?1 AND n = ?2"))?
            .exists(params![txid, u.outpoint.n])?
        {
            return Err(StoreError::Corrupt(format!(
                "coin {} given twice, as a multisig coin and as another",
                u.outpoint.display()
            )));
        }
        if multisig {
            self.conn
                .prepare_cached(
                    "INSERT INTO multisig_utxos (txid, n, address, script, value, height) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?
                .execute(params![txid, u.outpoint.n, u.address, u.script, u.value, height])?;
        } else {
            self.conn
                .prepare_cached(
                    "INSERT INTO utxos (txid, n, address, script, value, height, class, cents) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?
                .execute(params![
                    txid,
                    u.outpoint.n,
                    u.address,
                    u.script,
                    u.value,
                    height,
                    u.class.as_str(),
                    u.cents as i64
                ])?;
        }
        Ok(())
    }

    /// Every UTXO.
    pub fn utxos(&self) -> Result<Vec<Utxo>, StoreError> {
        let mut st = self.conn.prepare(&format!(
            "SELECT txid, n, address, script, value, height, class, cents FROM {COINS} ORDER BY height, txid, n"
        ))?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, n, address, script, value, height, class, cents) = row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            let class = UtxoClass::parse(&class)
                .ok_or_else(|| StoreError::Corrupt(format!("class {class}")))?;
            out.push(Utxo {
                outpoint: OutPoint { txid, n },
                address,
                script,
                value,
                height: height as u64,
                class,
                cents: cents.max(0) as u64,
            });
        }
        Ok(out)
    }

    /// The value and script the wallet recorded for one outpoint, if known (layer 3 compares
    /// them with the creating transaction, review YEW-REVIEW-4 L2).
    pub fn utxo_txout(&self, op: &OutPoint) -> Result<Option<crate::tx::TxOut>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT value, script FROM {COINS} WHERE txid = ?1 AND n = ?2"),
                params![op.txid.as_slice(), op.n],
                |r| {
                    Ok(crate::tx::TxOut {
                        value: r.get(0)?,
                        script_pubkey: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// The class of one outpoint, if known.
    pub fn utxo_class(&self, op: &OutPoint) -> Result<Option<UtxoClass>, StoreError> {
        let c: Option<String> = self
            .conn
            .query_row(
                &format!("SELECT class FROM {COINS} WHERE txid = ?1 AND n = ?2"),
                params![op.txid.as_slice(), op.n],
                |r| r.get(0),
            )
            .optional()?;
        match c {
            None => Ok(None),
            Some(s) => UtxoClass::parse(&s)
                .map(Some)
                .ok_or_else(|| StoreError::Corrupt(format!("class {s}"))),
        }
    }

    // ---- locks

    /// Lock an outpoint.
    pub fn lock(&self, op: &OutPoint, reason: &str, expiry_height: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO locks (txid, n, reason, expiry_height) VALUES (?1, ?2, ?3, ?4)",
            params![op.txid.as_slice(), op.n, reason, expiry_height as i64],
        )?;
        Ok(())
    }

    /// Release one lock (sync only, never a screen).
    pub fn unlock(&self, op: &OutPoint) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM locks WHERE txid = ?1 AND n = ?2",
            params![op.txid.as_slice(), op.n],
        )?;
        Ok(())
    }

    /// Every lock.
    pub fn locks(&self) -> Result<Vec<LockRow>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT txid, n, reason, expiry_height FROM locks")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, n, reason, e) = row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            out.push(LockRow {
                outpoint: OutPoint { txid, n },
                reason,
                expiry_height: e as u64,
            });
        }
        Ok(out)
    }

    // ---- history and pending transactions

    /// Insert or update a history row (every column).
    pub fn upsert_history(&self, row: &HistoryRow) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO history (txid, height, yec_delta, has_payload, pending, shielded, yed_delta, kind, verdict, label, labelled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(txid) DO UPDATE SET height = excluded.height, yec_delta = excluded.yec_delta,
             has_payload = excluded.has_payload, pending = excluded.pending, shielded = excluded.shielded,
             yed_delta = excluded.yed_delta, kind = excluded.kind, verdict = excluded.verdict,
             label = excluded.label, labelled = excluded.labelled",
            params![row.txid.as_slice(), row.height as i64, row.yec_delta, row.has_payload as i64, row.pending as i64, row.shielded as i64,
                    row.yed_delta, row.kind, row.verdict, row.label, row.labelled as i64],
        )?;
        Ok(())
    }

    /// Update only the chain-side columns of a history row (height, yec delta, payload flag,
    /// pending, shielded), inserting it if absent; the label columns are kept.
    pub fn upsert_history_seen(&self, row: &HistoryRow) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO history (txid, height, yec_delta, has_payload, pending, shielded, yed_delta, kind, verdict, label, labelled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(txid) DO UPDATE SET height = excluded.height, yec_delta = excluded.yec_delta,
             has_payload = excluded.has_payload, pending = excluded.pending, shielded = excluded.shielded",
            params![row.txid.as_slice(), row.height as i64, row.yec_delta, row.has_payload as i64, row.pending as i64, row.shielded as i64,
                    row.yed_delta, row.kind, row.verdict, row.label, row.labelled as i64],
        )?;
        Ok(())
    }

    /// Set the label columns of a history row.
    pub fn set_history_label(
        &self,
        txid: &[u8; 32],
        yed_delta: i64,
        kind: &str,
        verdict: &str,
        label: &str,
        labelled: bool,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE history SET yed_delta = ?2, kind = ?3, verdict = ?4, label = ?5, labelled = ?6 WHERE txid = ?1",
            params![txid.as_slice(), yed_delta, kind, verdict, label, labelled as i64],
        )?;
        Ok(())
    }

    /// One history row.
    pub fn history_row(&self, txid: &[u8; 32]) -> Result<Option<HistoryRow>, StoreError> {
        Ok(self.history()?.into_iter().find(|h| h.txid == *txid))
    }

    /// History, newest first (pending rows first).
    pub fn history(&self) -> Result<Vec<HistoryRow>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT txid, height, yec_delta, has_payload, pending, shielded, yed_delta, kind, verdict, label, labelled
             FROM history ORDER BY pending DESC, height DESC",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, i64>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, height, yec_delta, p, pending, sh, yed_delta, kind, verdict, label, labelled) =
                row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            out.push(HistoryRow {
                txid,
                height: height as u64,
                yec_delta,
                has_payload: p != 0,
                pending: pending != 0,
                shielded: sh != 0,
                yed_delta,
                kind,
                verdict,
                label,
                labelled: labelled != 0,
            });
        }
        Ok(out)
    }

    /// Record a broadcast transaction until it confirms or expires.
    pub fn insert_pending_tx(
        &self,
        txid: &[u8; 32],
        raw: &[u8],
        expiry_height: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_txs (txid, raw, expiry_height) VALUES (?1, ?2, ?3)",
            params![txid.as_slice(), raw, expiry_height as i64],
        )?;
        self.conn.execute(
            "DELETE FROM mined_txs WHERE txid = ?1",
            params![txid.as_slice()],
        )?;
        self.set_pending_since(txid, crate::wallet::unix_secs())
    }

    /// A pending transaction was seen in a block at `height`: its record is kept as mined there,
    /// with its expiry and send time. Whether there was a record. (Called inside the sync's
    /// transaction.)
    pub fn set_mined(&self, txid: &[u8; 32], height: u64) -> Result<bool, StoreError> {
        let t = txid.as_slice();
        self.conn.execute(
            "INSERT OR REPLACE INTO mined_txs (txid, raw, expiry_height, height)
             SELECT txid, raw, expiry_height, ?2 FROM pending_txs WHERE txid = ?1",
            params![t, height as i64],
        )?;
        self.conn
            .execute("DELETE FROM pending_txs WHERE txid = ?1", params![t])?;
        let known = self.conn.execute(
            "UPDATE mined_txs SET height = ?2 WHERE txid = ?1",
            params![t, height as i64],
        )?;
        Ok(known != 0)
    }

    /// The block of a mined record is gone: it is pending again, as it was. Whether there was one.
    pub fn set_unmined(&self, txid: &[u8; 32]) -> Result<bool, StoreError> {
        let t = txid.as_slice();
        let moved = self.conn.execute(
            "INSERT OR REPLACE INTO pending_txs (txid, raw, expiry_height)
             SELECT txid, raw, expiry_height FROM mined_txs WHERE txid = ?1",
            params![t],
        )?;
        self.conn
            .execute("DELETE FROM mined_txs WHERE txid = ?1", params![t])?;
        Ok(moved != 0)
    }

    /// Own transactions seen mined whose record is still kept: `(txid, expiry_height, height)`.
    pub fn mined_txs(&self) -> Result<Vec<([u8; 32], u64, u64)>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT txid, expiry_height, height FROM mined_txs")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, e, h) = row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            out.push((txid, e.max(0) as u64, h.max(0) as u64));
        }
        Ok(out)
    }

    /// Drop a mined record (its block is buried).
    pub fn remove_mined_tx(&self, txid: &[u8; 32]) -> Result<(), StoreError> {
        let t = txid.as_slice();
        self.conn
            .execute("DELETE FROM mined_txs WHERE txid = ?1", params![t])?;
        self.conn
            .execute("DELETE FROM pending_since WHERE txid = ?1", params![t])?;
        Ok(())
    }

    fn set_pending_since(&self, txid: &[u8; 32], secs: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_since (txid, secs) VALUES (?1, ?2)",
            params![txid.as_slice(), secs],
        )?;
        Ok(())
    }

    /// How long ago, by this device's clock, `txid` was sent. The count starts now for one an older
    /// build sent, and for one sent in the future: the clock was set back since.
    pub fn pending_age(&self, txid: &[u8; 32], now: i64) -> Result<i64, StoreError> {
        let since: Option<i64> = self
            .conn
            .query_row(
                "SELECT secs FROM pending_since WHERE txid = ?1",
                params![txid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match since.filter(|s| *s <= now) {
            Some(s) => Ok(now.saturating_sub(s)),
            None => {
                self.set_pending_since(txid, now)?;
                Ok(0)
            }
        }
    }

    /// Pending transactions: `(txid, raw, expiry_height)`.
    pub fn pending_txs(&self) -> Result<Vec<PendingTx>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT txid, raw, expiry_height FROM pending_txs")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, raw, e) = row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            out.push((txid, raw, e as u64));
        }
        Ok(out)
    }

    /// Remember an output paid to an own key (so a later spend of it can be valued in history).
    pub fn insert_own_output(
        &self,
        op: &OutPoint,
        value: i64,
        hash160: &[u8; 20],
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO own_outputs (txid, n, value, hash160) VALUES (?1, ?2, ?3, ?4)",
            params![op.txid.as_slice(), op.n, value, hash160.as_slice()],
        )?;
        Ok(())
    }

    /// Whether an own output paid to `hash160` was ever seen.
    pub fn has_own_output_at(&self, hash160: &[u8; 20]) -> Result<bool, StoreError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM (SELECT 1 FROM own_outputs WHERE hash160 = ?1 LIMIT 1)",
            params![hash160.as_slice()],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Remember that a server listed `txid` under an own P2PKH address.
    pub fn insert_p2pkh_listed(&self, txid: &[u8; 32]) -> Result<(), StoreError> {
        self.conn
            .prepare_cached("INSERT OR IGNORE INTO p2pkh_listed (txid) VALUES (?1)")?
            .execute([txid.as_slice()])?;
        Ok(())
    }

    /// Was `txid` ever listed under an own P2PKH address?
    pub fn is_p2pkh_listed(&self, txid: &[u8; 32]) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM p2pkh_listed WHERE txid = ?1")?
            .exists([txid.as_slice()])?)
    }

    /// Remember that the confirmed transaction `spender` spent `op`.
    pub fn insert_spent_output(&self, op: &OutPoint, spender: &[u8; 32]) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO spent_outputs (txid, n, spender) VALUES (?1, ?2, ?3)",
            params![op.txid.as_slice(), op.n, spender.as_slice()],
        )?;
        Ok(())
    }

    /// Is it known what `spender` spends?
    pub fn has_spends(&self, spender: &[u8; 32]) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM spent_outputs WHERE spender = ?1")?
            .exists([spender.as_slice()])?)
    }

    /// Does the history hold a spend of `op` that confirmed above `height`?
    pub fn spent_above(&self, op: &OutPoint, height: u64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT 1 FROM spent_outputs s JOIN history h ON h.txid = s.spender
                 WHERE s.txid = ?1 AND s.n = ?2 AND h.pending = 0 AND h.height > ?3",
            )?
            .exists(params![op.txid.as_slice(), op.n, height as i64])?)
    }

    /// The value of an own output, if known.
    pub fn own_output_value(&self, op: &OutPoint) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM own_outputs WHERE txid = ?1 AND n = ?2",
                params![op.txid.as_slice(), op.n],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The own outputs of one transaction: `(n, value, hash160)`.
    pub fn own_outputs_of(&self, txid: &[u8; 32]) -> Result<Vec<(u32, i64, [u8; 20])>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT n, value, hash160 FROM own_outputs WHERE txid = ?1 ORDER BY n")?;
        let rows = st.query_map(params![txid.as_slice()], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (n, v, h) = row?;
            let hash160: [u8; 20] = h
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("hash160 length".into()))?;
            out.push((n, v, hash160));
        }
        Ok(out)
    }

    /// Remember a token the wallet held (from `GetAddressTokens`), so a later spend of it can
    /// be valued in history after IN-1 erased it from the live set.
    pub fn insert_own_token(&self, op: &OutPoint, cents: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO own_tokens (txid, n, cents) VALUES (?1, ?2, ?3)",
            params![op.txid.as_slice(), op.n, cents as i64],
        )?;
        Ok(())
    }

    /// True when the wallet ever held a token (`own_tokens` is not empty).
    pub fn ever_held_token(&self) -> Result<bool, StoreError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM own_tokens", [], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// The cents of a token the wallet ever held, if known.
    pub fn own_token_cents(&self, op: &OutPoint) -> Result<Option<u64>, StoreError> {
        let c: Option<i64> = self
            .conn
            .query_row(
                "SELECT cents FROM own_tokens WHERE txid = ?1 AND n = ?2",
                params![op.txid.as_slice(), op.n],
                |r| r.get(0),
            )
            .optional()?;
        Ok(c.map(|c| c.max(0) as u64))
    }

    /// Record that `spender` spent the own token `op` of `cents`.
    pub fn insert_spent_token(
        &self,
        spender: &[u8; 32],
        op: &OutPoint,
        cents: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO spent_tokens (spender, txid, n, cents) VALUES (?1, ?2, ?3, ?4)",
            params![spender.as_slice(), op.txid.as_slice(), op.n, cents as i64],
        )?;
        Ok(())
    }

    /// The own tokens `spender` spent: `(outpoint, cents)`.
    pub fn spent_tokens_by(&self, spender: &[u8; 32]) -> Result<Vec<(OutPoint, u64)>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT txid, n, cents FROM spent_tokens WHERE spender = ?1 ORDER BY txid, n",
        )?;
        let rows = st.query_map(params![spender.as_slice()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (t, n, c) = row?;
            let txid: [u8; 32] = t
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("txid length".into()))?;
            out.push((OutPoint { txid, n }, c.max(0) as u64));
        }
        Ok(out)
    }

    /// Drop a pending transaction (confirmed or expired).
    pub fn remove_pending_tx(&self, txid: &[u8; 32]) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM pending_txs WHERE txid = ?1",
            params![txid.as_slice()],
        )?;
        self.conn.execute(
            "DELETE FROM pending_since WHERE txid = ?1",
            params![txid.as_slice()],
        )?;
        Ok(())
    }

    /// Undo what a broadcast recorded for `txid` before `SendTransaction` refused it
    /// (`build::mint::send_recorded`): its pending record, history row, own outputs and tokens,
    /// the tokens it spent, the outputs pre-locked as its change (`PendingToken`) and the claim
    /// intents it would have made. The inputs' locks are the caller's (they are restored to
    /// what they were). One SQLite transaction: all or nothing.
    pub fn forget_tx(&self, txid: &[u8; 32]) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let t = txid.as_slice();
        tx.execute("DELETE FROM pending_txs WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM pending_since WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM mined_txs WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM history WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM own_outputs WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM own_tokens WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM spent_tokens WHERE spender = ?1", params![t])?;
        tx.execute("DELETE FROM utxos WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM multisig_utxos WHERE txid = ?1", params![t])?;
        tx.execute("DELETE FROM claim_intents WHERE txid = ?1", params![t])?;
        tx.commit()?;
        Ok(())
    }

    // ---- mints (the two-step state machine, W4)

    /// Insert a new row (state `CarrierSent`); returns its id.
    pub fn insert_mint(&self, m: &MintRow) -> Result<i64, StoreError> {
        let (owner_scheme, owner_hash) = owner_cols(m.owner.as_ref());
        self.conn.execute(
            "INSERT INTO mints (kind, state, created_height, cents, lock_blocks, term_class, ref_height, lock_height, claim_height,
               collateral_zat, fee_zat, payee, attest_fee_zat, attest_payee, residual_zat, bundle, bundle_seqs, carrier_hash160,
               owner_hash160, carrier_txid, carrier_vout, main_txid, sweep_txid, expiry_height, vault_txid, owner_scheme,
               owner_hash, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
            params![
                m.kind.as_str(), m.state.as_str(), m.created_height as i64, m.cents as i64, m.lock_blocks, m.term_class,
                m.ref_height, m.lock_height, m.claim_height, m.collateral_zat, m.fee_zat, m.payee, m.attest_fee_zat,
                m.attest_payee, m.residual_zat, m.bundle, m.bundle_seqs, m.carrier_hash160.as_slice(),
                m.owner_hash160.as_slice(), m.carrier_txid.as_slice(), m.carrier_vout, m.main_txid.as_slice(),
                m.sweep_txid.as_slice(), m.expiry_height, m.vault_txid.as_slice(), owner_scheme, owner_hash, m.note
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The bounds a claim row was confirmed with (hardening H-9.3; additive table, no schema
    /// version change: `CREATE TABLE IF NOT EXISTS` on every open).
    pub fn set_claim_bounds(
        &self,
        mint_id: i64,
        max_burn_cents: u64,
        min_out_zat: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO claim_bounds (mint_id, max_burn_cents, min_out_zat) VALUES (?1, ?2, ?3)",
            params![mint_id, max_burn_cents as i64, min_out_zat],
        )?;
        Ok(())
    }

    /// `(max_burn_cents, min_out_zat)` of a claim row, if it was started with bounds.
    pub fn claim_bounds(&self, mint_id: i64) -> Result<Option<(u64, i64)>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT max_burn_cents, min_out_zat FROM claim_bounds WHERE mint_id = ?1",
                params![mint_id],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?)),
            )
            .optional()?)
    }

    /// Advance a row: state, the txid the step produced (main or sweep), and a note.
    pub fn set_mint_state(
        &self,
        id: i64,
        state: MintState,
        main_txid: Option<&[u8; 32]>,
        sweep_txid: Option<&[u8; 32]>,
        note: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE mints SET state = ?2, main_txid = COALESCE(?3, main_txid), sweep_txid = COALESCE(?4, sweep_txid), note = ?5 WHERE id = ?1",
            params![
                id,
                state.as_str(),
                main_txid.map(|t| t.as_slice()),
                sweep_txid.map(|t| t.as_slice()),
                note
            ],
        )?;
        Ok(())
    }

    /// Put a row's step back exactly as it was (state, main and sweep txids, note): the undo of
    /// [`Store::set_mint_state`] when the broadcast it recorded was refused.
    pub fn restore_mint_step(
        &self,
        id: i64,
        state: MintState,
        main_txid: &[u8; 32],
        sweep_txid: &[u8; 32],
        note: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE mints SET state = ?2, main_txid = ?3, sweep_txid = ?4, note = ?5 WHERE id = ?1",
            params![
                id,
                state.as_str(),
                main_txid.as_slice(),
                sweep_txid.as_slice(),
                note
            ],
        )?;
        Ok(())
    }

    /// Drop a row (and its claim bounds): the undo of [`Store::insert_mint`] when the carrier it
    /// was recorded for was refused before anything reached the chain.
    pub fn delete_mint(&self, id: i64) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM claim_bounds WHERE mint_id = ?1", params![id])?;
        tx.execute("DELETE FROM mints WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    /// One row.
    pub fn mint(&self, id: i64) -> Result<Option<MintRow>, StoreError> {
        Ok(self.mints()?.into_iter().find(|m| m.id == id))
    }

    /// Every row, oldest first.
    pub fn mints(&self) -> Result<Vec<MintRow>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT id, kind, state, created_height, cents, lock_blocks, term_class, ref_height, lock_height, claim_height,
               collateral_zat, fee_zat, payee, attest_fee_zat, attest_payee, residual_zat, bundle, bundle_seqs, carrier_hash160,
               owner_hash160, carrier_txid, carrier_vout, main_txid, sweep_txid, expiry_height, vault_txid, owner_scheme,
               owner_hash, note
             FROM mints ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(MintRowRaw {
                id: r.get(0)?,
                kind: r.get(1)?,
                state: r.get(2)?,
                created_height: r.get(3)?,
                cents: r.get(4)?,
                lock_blocks: r.get(5)?,
                term_class: r.get(6)?,
                ref_height: r.get(7)?,
                lock_height: r.get(8)?,
                claim_height: r.get(9)?,
                collateral_zat: r.get(10)?,
                fee_zat: r.get(11)?,
                payee: r.get(12)?,
                attest_fee_zat: r.get(13)?,
                attest_payee: r.get(14)?,
                residual_zat: r.get(15)?,
                bundle: r.get(16)?,
                bundle_seqs: r.get(17)?,
                carrier_hash160: r.get(18)?,
                owner_hash160: r.get(19)?,
                carrier_txid: r.get(20)?,
                carrier_vout: r.get(21)?,
                main_txid: r.get(22)?,
                sweep_txid: r.get(23)?,
                expiry_height: r.get(24)?,
                vault_txid: r.get(25)?,
                owner_scheme: r.get(26)?,
                owner_hash: r.get(27)?,
                note: r.get(28)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(MintRow {
                id: r.id,
                kind: match r.kind.as_str() {
                    "mint" => MintKind::Mint,
                    "claim" => MintKind::Claim,
                    other => return Err(StoreError::Corrupt(format!("mint kind {other}"))),
                },
                state: MintState::parse(&r.state)
                    .ok_or_else(|| StoreError::Corrupt(format!("mint state {}", r.state)))?,
                created_height: r.created_height as u64,
                cents: r.cents as u64,
                lock_blocks: r.lock_blocks,
                term_class: r.term_class,
                ref_height: r.ref_height,
                lock_height: r.lock_height,
                claim_height: r.claim_height,
                collateral_zat: r.collateral_zat,
                fee_zat: r.fee_zat,
                payee: r.payee,
                attest_fee_zat: r.attest_fee_zat,
                attest_payee: r.attest_payee,
                residual_zat: r.residual_zat,
                bundle: r.bundle,
                bundle_seqs: r.bundle_seqs,
                carrier_hash160: arr20(&r.carrier_hash160)?,
                owner_hash160: arr20(&r.owner_hash160)?,
                carrier_txid: arr32(&r.carrier_txid)?,
                carrier_vout: r.carrier_vout,
                main_txid: arr32(&r.main_txid)?,
                sweep_txid: arr32(&r.sweep_txid)?,
                expiry_height: r.expiry_height,
                vault_txid: arr32(&r.vault_txid)?,
                owner: owner_of(r.owner_scheme, &r.owner_hash)?,
                note: r.note,
            });
        }
        Ok(out)
    }

    // ---- post-quantum owner ids (schema v5)

    /// The cached public id of the SLH-DSA owner key paired with external index `idx`
    /// (`Wallet::pq_owner_id`). Public data: a key hash, never a key.
    pub fn pq_owner(&self, idx: u32) -> Result<Option<crate::pq::PqKeyId>, StoreError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT scheme, hash FROM pq_owners WHERE idx = ?1",
                params![idx],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((scheme, hash)) => owner_of(scheme, &hash),
        }
    }

    /// Cache the owner id of external index `idx`.
    pub fn set_pq_owner(&self, idx: u32, id: &crate::pq::PqKeyId) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pq_owners (idx, scheme, hash) VALUES (?1, ?2, ?3)",
            params![idx, id.scheme as i64, id.hash.as_slice()],
        )?;
        Ok(())
    }

    /// The cached public id of the Falcon YED holder key at holder index `idx`
    /// (`Wallet::falcon_holder_id`; additive table, no schema version change: `CREATE TABLE IF
    /// NOT EXISTS` on every open). Public data: a key hash, never a key.
    pub fn pq_holder(&self, idx: u32) -> Result<Option<crate::pq::PqKeyId>, StoreError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT scheme, hash FROM pq_holders WHERE idx = ?1",
                params![idx],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((scheme, hash)) => owner_of(scheme, &hash),
        }
    }

    /// Cache the Falcon holder id of holder index `idx`.
    pub fn set_pq_holder(&self, idx: u32, id: &crate::pq::PqKeyId) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pq_holders (idx, scheme, hash) VALUES (?1, ?2, ?3)",
            params![idx, id.scheme as i64, id.hash.as_slice()],
        )?;
        Ok(())
    }

    // ---- Falcon multisig and signature counters (additive tables, no schema version change)

    /// Add or replace a multisig account. Refused with [`StoreError::TooLarge`] when its policy or
    /// label is over [`MAX_MULTISIG_POLICY`] or [`MAX_MULTISIG_LABEL`].
    pub fn upsert_multisig_account(&self, a: &MultisigAccountRow) -> Result<(), StoreError> {
        at_most("policy", a.policy.len(), MAX_MULTISIG_POLICY)?;
        at_most("label", a.label.len(), MAX_MULTISIG_LABEL)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO multisig_accounts (policy_hash, policy, cosigner_index, label, birthday)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                a.policy_hash.as_slice(),
                a.policy,
                a.cosigner_index,
                a.label,
                a.birthday as i64
            ],
        )?;
        Ok(())
    }

    /// Every multisig account, by policy hash.
    pub fn multisig_accounts(&self) -> Result<Vec<MultisigAccountRow>, StoreError> {
        let mut q = self.conn.prepare(
            "SELECT policy_hash, policy, cosigner_index, label, birthday FROM multisig_accounts
             ORDER BY policy_hash",
        )?;
        let mut rows = q.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(MultisigAccountRow {
                policy_hash: arr32(&r.get::<_, Vec<u8>>(0)?)?,
                policy: r.get(1)?,
                cosigner_index: r.get(2)?,
                label: r.get(3)?,
                birthday: r.get::<_, i64>(4)? as u64,
            });
        }
        Ok(out)
    }

    /// Stop following a multisig account, and forget its drafts.
    pub fn delete_multisig_account(&self, policy_hash: &[u8; 32]) -> Result<(), StoreError> {
        self.atomically(|| {
            for table in ["multisig_drafts", "multisig_accounts"] {
                self.conn.execute(
                    &format!("DELETE FROM {table} WHERE policy_hash = ?1"),
                    params![policy_hash.as_slice()],
                )?;
            }
            Ok(())
        })
    }

    /// Add or replace a draft of a followed account. Refused without that account, when the draft
    /// is another account's (its signatures would be lost), and with
    /// [`StoreError::TooLarge`] when its container is over [`crate::multisig::MAX_CONTAINER`].
    pub fn upsert_multisig_draft(&self, d: &MultisigDraftRow) -> Result<(), StoreError> {
        at_most(
            "container",
            d.container.len(),
            crate::multisig::MAX_CONTAINER,
        )?;
        let written = self.conn.execute(
            "INSERT INTO multisig_drafts (id, policy_hash, container, expiry_height)
             SELECT ?1, policy_hash, ?3, ?4 FROM multisig_accounts WHERE policy_hash = ?2
             ON CONFLICT (id) DO UPDATE
             SET container = excluded.container, expiry_height = excluded.expiry_height
             WHERE policy_hash = excluded.policy_hash",
            params![
                d.id.as_slice(),
                d.policy_hash.as_slice(),
                d.container,
                d.expiry_height as i64
            ],
        )?;
        if written == 0 {
            return Err(StoreError::Corrupt(
                "a multisig draft of no followed account, or of another one".into(),
            ));
        }
        Ok(())
    }

    /// Every draft, by id.
    pub fn multisig_drafts(&self) -> Result<Vec<MultisigDraftRow>, StoreError> {
        let mut q = self.conn.prepare(
            "SELECT id, policy_hash, container, expiry_height FROM multisig_drafts ORDER BY id",
        )?;
        let mut rows = q.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(MultisigDraftRow {
                id: arr32(&r.get::<_, Vec<u8>>(0)?)?,
                policy_hash: arr32(&r.get::<_, Vec<u8>>(1)?)?,
                container: r.get(2)?,
                expiry_height: r.get::<_, i64>(3)? as u64,
            });
        }
        Ok(out)
    }

    /// Forget a draft.
    pub fn delete_multisig_draft(&self, id: &[u8; 32]) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM multisig_drafts WHERE id = ?1",
            params![id.as_slice()],
        )?;
        Ok(())
    }

    /// Start the signature counter of `key`. A counter that exists stays as it is. Only the wallet
    /// starts one, after the key's history was read (`Wallet::start_bonsai_counter`).
    pub(crate) fn start_pq_sig_counter(
        &self,
        key: &crate::pq::PqKeyId,
        start: PqSigCounter,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO pq_sig_counters (scheme, hash, used, exact) VALUES (?1, ?2, ?3, ?4)",
            params![
                key.scheme,
                key.hash.as_slice(),
                start.used as i64,
                start.exact
            ],
        )?;
        Ok(())
    }

    /// The signature counter of `key`.
    pub fn pq_sig_counter(
        &self,
        key: &crate::pq::PqKeyId,
    ) -> Result<Option<PqSigCounter>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT used, exact FROM pq_sig_counters WHERE scheme = ?1 AND hash = ?2",
                params![key.scheme, key.hash.as_slice()],
                |r| {
                    Ok(PqSigCounter {
                        used: r.get::<_, i64>(0)? as u64,
                        exact: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Remember signatures of `key` seen outside this store (`marks`: one value a signature), for
    /// good and each once, and lift the key's counter, if it has one, to `floor(all seen)` in the
    /// same commit. A counter is never lowered. Returns how many are known in all.
    pub fn note_pq_signatures(
        &self,
        key: &crate::pq::PqKeyId,
        marks: &[[u8; 32]],
        floor: impl Fn(u64) -> u64,
    ) -> Result<u64, StoreError> {
        self.atomically(|| {
            for mark in marks {
                self.conn
                    .prepare_cached(
                        "INSERT OR IGNORE INTO pq_sig_seen (scheme, hash, mark) VALUES (?1, ?2, ?3)",
                    )?
                    .execute(params![key.scheme, key.hash.as_slice(), mark.as_slice()])?;
            }
            let seen: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM pq_sig_seen WHERE scheme = ?1 AND hash = ?2",
                params![key.scheme, key.hash.as_slice()],
                |r| r.get(0),
            )?;
            let seen = seen as u64;
            self.conn.execute(
                "UPDATE pq_sig_counters SET used = MAX(used, ?3) WHERE scheme = ?1 AND hash = ?2",
                params![key.scheme, key.hash.as_slice(), floor(seen) as i64],
            )?;
            Ok(seen)
        })
    }

    /// Count one signature of `key` before it is made: the new count is on disk when this returns.
    /// Refused without a counter, or at `limit`. Not inside [`Store::atomically`], whose error
    /// would take the count back.
    pub fn reserve_pq_signature(
        &self,
        key: &crate::pq::PqKeyId,
        limit: u64,
    ) -> Result<u64, StoreError> {
        if !self.conn.is_autocommit() {
            return Err(StoreError::SignatureLimit(
                "its counter would not be on disk before the signature",
            ));
        }
        self.atomically(|| {
            let used = self
                .pq_sig_counter(key)?
                .ok_or(StoreError::SignatureLimit("it has no signature counter"))?
                .used;
            if used >= limit {
                return Err(StoreError::SignatureLimit("it has no signatures left"));
            }
            self.conn.execute(
                "UPDATE pq_sig_counters SET used = used + 1 WHERE scheme = ?1 AND hash = ?2",
                params![key.scheme, key.hash.as_slice()],
            )?;
            Ok(used + 1)
        })
    }

    // ---- layer-3 provenance verdicts (review YEW-REVIEW-4 M3; additive table)

    /// The stored provenance verdict of an own output: `Some("")` proven plain YEC, `Some(why)`
    /// carries YED or cannot be YEC (final: the verdict rests on the creating transaction's
    /// bytes, bound to the txid), `None` not decided yet. Review YEW-REVIEW-5 L2: a "held"
    /// verdict reached by a classifier older than `classifier` is not answered (`None`), so the
    /// coin is checked again after an upgrade; a "plain" verdict stands whatever its classifier
    /// (it is bound to verified bytes, and any payload the classifier did not know was held,
    /// never judged plain).
    pub fn provenance(&self, op: &OutPoint, classifier: i64) -> Result<Option<String>, StoreError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT verdict, classifier FROM provenance WHERE txid = ?1 AND n = ?2",
                params![op.txid.as_slice(), op.n],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(v, c)| (v.is_empty() || c >= classifier).then_some(v)))
    }

    /// Whether the transaction `txid` is a coinbase, as last found (beta4: the server's
    /// `GetAddressUtxosReply.coinbase`, or the transaction itself); `None` when not yet known.
    /// A txid's coinbase-ness never changes, so the answer is kept for good.
    pub fn tx_coinbase(&self, txid: &[u8; 32]) -> Result<Option<bool>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT coinbase FROM tx_coinbase WHERE txid = ?1",
                params![txid.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|v| v != 0))
    }

    /// Record whether `txid` is a coinbase ([`Store::tx_coinbase`]).
    pub fn set_tx_coinbase(&self, txid: &[u8; 32], coinbase: bool) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO tx_coinbase (txid, coinbase) VALUES (?1, ?2)",
            params![txid.as_slice(), coinbase as i64],
        )?;
        Ok(())
    }

    /// Record a final provenance verdict (`""` = proven plain YEC), reached by `classifier`.
    pub fn set_provenance(
        &self,
        op: &OutPoint,
        verdict: &str,
        classifier: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO provenance (txid, n, verdict, classifier) VALUES (?1, ?2, ?3, ?4)",
            params![op.txid.as_slice(), op.n, verdict, classifier],
        )?;
        Ok(())
    }

    // ---- claim intents (the vault upgrade, U-23; additive table)

    /// Insert or replace an intent row.
    pub fn upsert_intent(&self, i: &IntentRow) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO claim_intents (txid, n, vault_txid, role, value, recipient_script, intent_script, delay,
               height, state, spend_txid, note, pq_spend_txid, refund_script, refund_cents)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                i.outpoint.txid.as_slice(), i.outpoint.n, i.vault_txid.as_slice(), i.role, i.value, i.recipient_script,
                i.intent_script, i.delay, i.height as i64, i.state.as_str(), i.spend_txid.as_slice(), i.note,
                if i.pq_spend_txid == [0; 32] { &[][..] } else { i.pq_spend_txid.as_slice() },
                i.refund.script, i.refund.cents as i64
            ],
        )?;
        Ok(())
    }

    /// Every intent row, newest claim first.
    pub fn intents(&self) -> Result<Vec<IntentRow>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT txid, n, vault_txid, role, value, recipient_script, intent_script, delay, height, state, spend_txid, note,
               pq_spend_txid, refund_script, refund_cents FROM claim_intents ORDER BY height DESC, txid, n",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, Vec<u8>>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, Vec<u8>>(12)?,
                (r.get::<_, Vec<u8>>(13)?, r.get::<_, i64>(14)?),
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                txid,
                n,
                vault,
                role,
                value,
                rs,
                is,
                delay,
                height,
                state,
                spend,
                note,
                pq_spend,
                (refund_script, refund_cents),
            ) = row?;
            out.push(IntentRow {
                outpoint: OutPoint {
                    txid: arr32(&txid)?,
                    n,
                },
                vault_txid: arr32(&vault)?,
                role,
                value,
                recipient_script: rs,
                intent_script: is,
                delay,
                height: height.max(0) as u64,
                state: IntentState::parse(&state)
                    .ok_or_else(|| StoreError::Corrupt(format!("intent state {state:?}")))?,
                spend_txid: arr32(&spend)?,
                pq_spend_txid: if pq_spend.is_empty() {
                    [0; 32]
                } else {
                    arr32(&pq_spend)?
                },
                note,
                refund: IntentRefund {
                    script: refund_script,
                    cents: refund_cents.max(0) as u64,
                },
            });
        }
        Ok(out)
    }

    /// One intent row.
    pub fn intent(&self, op: &OutPoint) -> Result<Option<IntentRow>, StoreError> {
        Ok(self.intents()?.into_iter().find(|i| i.outpoint == *op))
    }

    // ---- vaults (own vaults as GetVault reports them, W4)

    /// Insert or replace a vault row.
    pub fn upsert_vault(&self, v: &VaultRow) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO vaults (txid, vout, status, owner_hash160, owner_scheme, owner_hash, term_class, lock_height,
               claim_height, collateral_zat, minted_cents, mint_height, claimable, underwater_at, sweep_before, close_height,
               closing_txid, void_reason, updated_height, owner_height, app_height, p_mint,
               cancel_count, cancels_required, cancel_quiet_until, held_residuals)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22,
               ?23, ?24, ?25, ?26)",
            params![
                v.txid.as_slice(), v.vout, v.status, v.owner_hash160.as_slice(), v.owner.scheme as i64,
                v.owner.hash.as_slice(), v.term_class, v.lock_height, v.claim_height, v.collateral_zat,
                v.minted_cents as i64, v.mint_height as i64, v.claimable as i64, v.underwater_at,
                v.sweep_before as i64, v.close_height as i64, v.closing_txid, v.void_reason,
                v.updated_height as i64, v.owner_height, v.app_height, v.p_mint,
                v.cancel.count, v.cancel.required, v.cancel.quiet_until as i64, v.cancel.held_text()
            ],
        )?;
        Ok(())
    }

    /// One vault by its mint txid.
    pub fn vault(&self, txid: &[u8; 32]) -> Result<Option<VaultRow>, StoreError> {
        Ok(self.vaults()?.into_iter().find(|v| v.txid == *txid))
    }

    /// Every vault, by mint height.
    pub fn vaults(&self) -> Result<Vec<VaultRow>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT txid, vout, status, owner_hash160, owner_hash, term_class, lock_height, claim_height, collateral_zat,
               minted_cents, mint_height, claimable, underwater_at, sweep_before, close_height, closing_txid, void_reason,
               updated_height, owner_height, app_height, owner_scheme, p_mint, cancel_count, cancels_required,
               cancel_quiet_until, held_residuals FROM vaults ORDER BY mint_height, txid",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, u32>(6)?,
                r.get::<_, u32>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, i64>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, String>(15)?,
                r.get::<_, String>(16)?,
                r.get::<_, i64>(17)?,
                r.get::<_, u32>(18)?,
                r.get::<_, u32>(19)?,
                r.get::<_, i64>(20)?,
                r.get::<_, i64>(21)?,
                (
                    r.get::<_, i64>(22)?,
                    r.get::<_, i64>(23)?,
                    r.get::<_, i64>(24)?,
                    r.get::<_, String>(25)?,
                ),
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                txid,
                vout,
                status,
                oh,
                opk,
                term_class,
                lock_height,
                claim_height,
                collateral_zat,
                minted,
                mint_height,
                claimable,
                underwater_at,
                sweep_before,
                close_height,
                closing_txid,
                void_reason,
                updated,
                owner_height,
                app_height,
                owner_scheme,
                p_mint,
                (cancel_count, cancels_required, cancel_quiet_until, held),
            ) = row?;
            let owner = owner_of(owner_scheme, &opk)?
                .ok_or_else(|| StoreError::Corrupt("vault without an owner".into()))?;
            out.push(VaultRow {
                txid: arr32(&txid)?,
                vout,
                status,
                owner_hash160: arr20(&oh)?,
                owner,
                term_class,
                lock_height,
                claim_height,
                collateral_zat,
                minted_cents: minted.max(0) as u64,
                mint_height: mint_height.max(0) as u64,
                claimable: claimable != 0,
                underwater_at,
                sweep_before: sweep_before.max(0) as u64,
                close_height: close_height.max(0) as u64,
                closing_txid,
                void_reason,
                updated_height: updated.max(0) as u64,
                owner_height,
                app_height,
                p_mint,
                cancel: VaultCancel {
                    count: cancel_count,
                    required: cancels_required,
                    quiet_until: cancel_quiet_until.max(0) as u64,
                    held_residuals: VaultCancel::parse_held(&held)?,
                },
            });
        }
        Ok(out)
    }
}

/// The raw column tuple of `mints`, before validation.
struct MintRowRaw {
    id: i64,
    kind: String,
    state: String,
    created_height: i64,
    cents: i64,
    lock_blocks: u32,
    term_class: String,
    ref_height: u32,
    lock_height: u32,
    claim_height: u32,
    collateral_zat: i64,
    fee_zat: i64,
    payee: String,
    attest_fee_zat: i64,
    attest_payee: String,
    residual_zat: i64,
    bundle: Vec<u8>,
    bundle_seqs: String,
    carrier_hash160: Vec<u8>,
    owner_hash160: Vec<u8>,
    carrier_txid: Vec<u8>,
    carrier_vout: u32,
    main_txid: Vec<u8>,
    sweep_txid: Vec<u8>,
    expiry_height: u32,
    vault_txid: Vec<u8>,
    owner_scheme: i64,
    owner_hash: Vec<u8>,
    note: String,
}

fn arr32(v: &[u8]) -> Result<[u8; 32], StoreError> {
    v.try_into()
        .map_err(|_| StoreError::Corrupt("32-byte field length".into()))
}

fn arr20(v: &[u8]) -> Result<[u8; 20], StoreError> {
    v.try_into()
        .map_err(|_| StoreError::Corrupt("20-byte field length".into()))
}

/// Wrap or unwrap bytes under `key` with an HMAC-SHA256 counter keystream (XOR; symmetric).
/// `nonce` must be unique per secret (the key's own hash160 is used).
pub fn wrap_key(key: &[u8], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 0u32;
    while out.len() < data.len() {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
        mac.update(b"yew-imported-key-v1");
        mac.update(nonce);
        mac.update(&counter.to_le_bytes());
        let block = mac.finalize().into_bytes();
        for b in block.iter() {
            if out.len() == data.len() {
                break;
            }
            out.push(data[out.len()] ^ b);
        }
        counter += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yew-store-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        let s = Store::open(p).unwrap();
        s.set_meta("network", "regtest").unwrap();
        drop(s);
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Reopening keeps it; a loosened file is tightened again.
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(Store::open(p).unwrap());
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A commit is on the drive: `synchronous` FULL (2) everywhere, and `fullfsync` on iOS and macOS.
    /// The statement is run and read back on every system.
    #[test]
    fn commits_are_synced_to_the_drive() {
        let s = Store::open_in_memory().unwrap();
        let read = |name: &str| -> i64 {
            s.conn
                .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(read("synchronous"), 2);
        // set by the store, not left to the default of the SQLite it was built with
        for level in ["OFF", "NORMAL"] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(&format!("PRAGMA synchronous={level};"))
                .unwrap();
            let opened = Store::init(conn).unwrap();
            let now: i64 = opened
                .conn
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap();
            assert_eq!(now, 2, "{level}");
        }
        let apple = cfg!(any(target_os = "ios", target_os = "macos"));
        assert_eq!(read("fullfsync"), i64::from(apple));
        full_fsync(&s.conn).unwrap();
        assert_eq!((read("fullfsync"), read("synchronous")), (1, 2));
    }

    #[test]
    fn schema_meta_addresses_utxos_locks_history() {
        let mut s = Store::open_in_memory().unwrap();
        assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
        s.set_meta("network", "regtest").unwrap();
        s.set_meta("network", "regtest").unwrap();
        assert_eq!(s.meta("network").unwrap().as_deref(), Some("regtest"));
        assert_eq!(s.meta_u64("last_synced_height").unwrap(), 0);

        let a = AddressRow {
            chain: 0,
            index: 0,
            address_s: "s".into(),
            address_ye: "y".into(),
            hash160: [1; 20],
            used: false,
        };
        s.insert_address(&a).unwrap();
        s.insert_address(&a).unwrap();
        assert_eq!(s.addresses().unwrap(), vec![a.clone()]);
        assert_eq!(s.max_index(0).unwrap(), Some(0));
        assert_eq!(s.max_index(1).unwrap(), None);
        assert!(s.mark_used(&[1; 20]).unwrap());
        assert!(!s.mark_used(&[1; 20]).unwrap());
        assert_eq!(s.max_used_index(0).unwrap(), Some(0));
        assert!(s.first_unused(0).unwrap().is_none());

        let u = Utxo {
            outpoint: OutPoint {
                txid: [2; 32],
                n: 1,
            },
            address: "s".into(),
            script: vec![1, 2],
            value: 5,
            height: 9,
            class: UtxoClass::Held,
            cents: 42,
        };
        s.replace_utxos(std::slice::from_ref(&u)).unwrap();
        assert_eq!(s.utxos().unwrap(), vec![u.clone()]);
        assert_eq!(s.utxo_class(&u.outpoint).unwrap(), Some(UtxoClass::Held));
        assert_eq!(
            s.utxo_class(&OutPoint {
                txid: [3; 32],
                n: 0
            })
            .unwrap(),
            None
        );

        s.lock(&u.outpoint, "spent-by:abc", 100).unwrap();
        assert_eq!(s.locks().unwrap().len(), 1);
        s.unlock(&u.outpoint).unwrap();
        assert!(s.locks().unwrap().is_empty());

        let h = HistoryRow {
            txid: [4; 32],
            height: 0,
            yec_delta: -7,
            has_payload: false,
            pending: true,
            shielded: false,
            yed_delta: 0,
            kind: String::new(),
            verdict: String::new(),
            label: String::new(),
            labelled: false,
        };
        s.upsert_history(&h).unwrap();
        s.set_history_label(&[4; 32], -500, "transfer", "ok", "sent $5.00", true)
            .unwrap();
        s.upsert_history_seen(&HistoryRow {
            height: 12,
            pending: false,
            ..h.clone()
        })
        .unwrap();
        let hist = s.history().unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].height, 12);
        assert!(!hist[0].pending);
        assert_eq!(
            (hist[0].yed_delta, hist[0].kind.as_str(), hist[0].labelled),
            (-500, "transfer", true)
        );
        assert_eq!(
            s.history_row(&[4; 32]).unwrap().unwrap().label,
            "sent $5.00"
        );
        s.insert_own_token(&u.outpoint, 42).unwrap();
        assert_eq!(s.own_token_cents(&u.outpoint).unwrap(), Some(42));
        assert_eq!(
            s.own_token_cents(&OutPoint {
                txid: [8; 32],
                n: 0
            })
            .unwrap(),
            None
        );
        s.insert_spent_token(&[4; 32], &u.outpoint, 42).unwrap();
        s.insert_spent_token(&[4; 32], &u.outpoint, 42).unwrap();
        assert_eq!(s.spent_tokens_by(&[4; 32]).unwrap(), vec![(u.outpoint, 42)]);
        assert!(s.spent_tokens_by(&[5; 32]).unwrap().is_empty());

        s.insert_pending_tx(&[4; 32], &[9, 9], 50).unwrap();
        assert_eq!(s.pending_txs().unwrap().len(), 1);
        s.remove_pending_tx(&[4; 32]).unwrap();
        assert!(s.pending_txs().unwrap().is_empty());

        s.insert_own_output(&u.outpoint, 5, &[1; 20]).unwrap();
        assert_eq!(s.own_output_value(&u.outpoint).unwrap(), Some(5));
        assert_eq!(s.own_outputs_of(&[2; 32]).unwrap(), vec![(1, 5, [1; 20])]);
        s.insert_imported_key(&[7; 20], &[1, 2, 3]).unwrap();
        assert_eq!(s.imported_key(&[7; 20]).unwrap(), Some(vec![1, 2, 3]));
    }

    #[test]
    fn v1_file_migrates_in_place() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schema_version', '1');
             CREATE TABLE utxos (txid BLOB NOT NULL, n INTEGER NOT NULL, address TEXT NOT NULL, script BLOB NOT NULL,
               value INTEGER NOT NULL, height INTEGER NOT NULL, class TEXT NOT NULL, PRIMARY KEY (txid, n));
             CREATE TABLE history (txid BLOB PRIMARY KEY, height INTEGER NOT NULL, yec_delta INTEGER NOT NULL,
               has_payload INTEGER NOT NULL, pending INTEGER NOT NULL, shielded INTEGER NOT NULL);
             INSERT INTO history VALUES (x'0101010101010101010101010101010101010101010101010101010101010101', 3, 4, 0, 0, 0);",
        )
        .unwrap();
        let s = Store::init(conn).unwrap();
        assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
        assert!(s.mints().unwrap().is_empty() && s.vaults().unwrap().is_empty());
        assert!(s.utxos().unwrap().is_empty());
        let h = s.history().unwrap();
        assert_eq!(h.len(), 1);
        assert!(!h[0].labelled && h[0].label.is_empty());
    }

    #[test]
    fn wrap_is_symmetric_and_nonce_bound() {
        let secret = [0x5a; 32];
        let w = wrap_key(b"k", b"n1", &secret);
        assert_ne!(w, secret.to_vec());
        assert_eq!(wrap_key(b"k", b"n1", &w), secret.to_vec());
        assert_ne!(wrap_key(b"k", b"n2", &w), secret.to_vec());
        assert_eq!(wrap_key(b"k", b"n", &[0u8; 100]).len(), 100);
    }

    #[test]
    fn v3_file_gains_the_vault_heights() {
        // A schema-v3 store (W4 tables, no V heights) migrates in place: its vault row reads back
        // with heights 0 (refreshed from GetVault on the next sync).
        let s = Store::open_in_memory().unwrap();
        s.conn
            .execute_batch(
                "DROP TABLE vaults; DROP TABLE mints; DROP TABLE pq_owners;
                 CREATE TABLE mints (
                   id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, state TEXT NOT NULL,
                   created_height INTEGER NOT NULL, cents INTEGER NOT NULL, lock_blocks INTEGER NOT NULL,
                   term_class TEXT NOT NULL, ref_height INTEGER NOT NULL, lock_height INTEGER NOT NULL,
                   claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, fee_zat INTEGER NOT NULL,
                   payee TEXT NOT NULL, attest_fee_zat INTEGER NOT NULL, attest_payee TEXT NOT NULL,
                   residual_zat INTEGER NOT NULL, bundle BLOB NOT NULL, bundle_seqs TEXT NOT NULL,
                   carrier_hash160 BLOB NOT NULL, owner_hash160 BLOB NOT NULL, carrier_txid BLOB NOT NULL,
                   carrier_vout INTEGER NOT NULL, main_txid BLOB NOT NULL, sweep_txid BLOB NOT NULL,
                   expiry_height INTEGER NOT NULL, vault_txid BLOB NOT NULL, owner_pubkey BLOB NOT NULL,
                   note TEXT NOT NULL DEFAULT '');
                 CREATE TABLE vaults (
                   txid BLOB PRIMARY KEY, vout INTEGER NOT NULL, status TEXT NOT NULL, owner_hash160 BLOB NOT NULL,
                   owner_pubkey BLOB NOT NULL, term_class TEXT NOT NULL, lock_height INTEGER NOT NULL,
                   claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, minted_cents INTEGER NOT NULL,
                   mint_height INTEGER NOT NULL, claimable INTEGER NOT NULL, underwater_at INTEGER NOT NULL,
                   sweep_before INTEGER NOT NULL, close_height INTEGER NOT NULL, closing_txid TEXT NOT NULL,
                   void_reason TEXT NOT NULL, updated_height INTEGER NOT NULL);
                 INSERT INTO vaults VALUES (x'0606060606060606060606060606060606060606060606060606060606060606', 0, 'ACTIVE',
                   x'0202020202020202020202020202020202020202', x'010202020202020202020202020202020202020202020202020202020202020202',
                   'A', 526, 550, 1000000000, 10000, 481, 0, 0, 0, 0, '', '', 490);
                 UPDATE meta SET value = '3' WHERE key = 'schema_version';",
            )
            .unwrap();
        let s = Store::init(s.conn).unwrap();
        assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
        let v = s.vault(&[6; 32]).unwrap().unwrap();
        assert_eq!((v.lock_height, v.owner_height, v.app_height), (526, 0, 0));
        assert_eq!((v.owner.scheme, v.owner.hash), (1, [2; 32]));
    }

    #[test]
    fn v4_file_moves_the_owner_to_scheme_and_hash() {
        // A schema-v4 store: a scheme-1 `scheme ‖ hash` owner (a YEW-a build on the quantum line)
        // survives as owner_scheme/owner_hash; a secp256k1 owner (02/03, the upgrade line) is no
        // vault owner here: its vault row is dropped (found again by sync), its mint row keeps
        // everything but the owner.
        let s = Store::open_in_memory().unwrap();
        s.conn
            .execute_batch(
                "DROP TABLE vaults; DROP TABLE mints; DROP TABLE pq_owners;
                 CREATE TABLE mints (
                   id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, state TEXT NOT NULL,
                   created_height INTEGER NOT NULL, cents INTEGER NOT NULL, lock_blocks INTEGER NOT NULL,
                   term_class TEXT NOT NULL, ref_height INTEGER NOT NULL, lock_height INTEGER NOT NULL,
                   claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, fee_zat INTEGER NOT NULL,
                   payee TEXT NOT NULL, attest_fee_zat INTEGER NOT NULL, attest_payee TEXT NOT NULL,
                   residual_zat INTEGER NOT NULL, bundle BLOB NOT NULL, bundle_seqs TEXT NOT NULL,
                   carrier_hash160 BLOB NOT NULL, owner_hash160 BLOB NOT NULL, carrier_txid BLOB NOT NULL,
                   carrier_vout INTEGER NOT NULL, main_txid BLOB NOT NULL, sweep_txid BLOB NOT NULL,
                   expiry_height INTEGER NOT NULL, vault_txid BLOB NOT NULL, owner_pubkey BLOB NOT NULL,
                   note TEXT NOT NULL DEFAULT '');
                 CREATE TABLE vaults (
                   txid BLOB PRIMARY KEY, vout INTEGER NOT NULL, status TEXT NOT NULL, owner_hash160 BLOB NOT NULL,
                   owner_pubkey BLOB NOT NULL, term_class TEXT NOT NULL, lock_height INTEGER NOT NULL,
                   claim_height INTEGER NOT NULL, collateral_zat INTEGER NOT NULL, minted_cents INTEGER NOT NULL,
                   mint_height INTEGER NOT NULL, claimable INTEGER NOT NULL, underwater_at INTEGER NOT NULL,
                   sweep_before INTEGER NOT NULL, close_height INTEGER NOT NULL, closing_txid TEXT NOT NULL,
                   void_reason TEXT NOT NULL, updated_height INTEGER NOT NULL,
                   owner_height INTEGER NOT NULL DEFAULT 0, app_height INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO vaults VALUES (x'0606060606060606060606060606060606060606060606060606060606060606', 0, 'ACTIVE',
                   x'0202020202020202020202020202020202020202', x'01AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                   'A', 526, 550, 1000000000, 10000, 481, 0, 0, 0, 0, '', '', 490, 479, 479);
                 INSERT INTO vaults VALUES (x'0707070707070707070707070707070707070707070707070707070707070707', 0, 'ACTIVE',
                   x'0202020202020202020202020202020202020202', x'02BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
                   'A', 526, 550, 1000000000, 10000, 482, 0, 0, 0, 0, '', '', 490, 479, 479);
                 INSERT INTO mints (kind, state, created_height, cents, lock_blocks, term_class, ref_height, lock_height,
                   claim_height, collateral_zat, fee_zat, payee, attest_fee_zat, attest_payee, residual_zat, bundle,
                   bundle_seqs, carrier_hash160, owner_hash160, carrier_txid, carrier_vout, main_txid, sweep_txid,
                   expiry_height, vault_txid, owner_pubkey, note)
                 VALUES ('mint', 'CARRIER_SENT', 480, 10000, 48, 'A', 478, 526, 550, 1, 2, 'p', 3, 'q', 0, x'', '',
                   zeroblob(20), zeroblob(20), zeroblob(32), 0, zeroblob(32), zeroblob(32), 518, zeroblob(32),
                   x'03CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC', ''),
                        ('claim', 'CARRIER_SENT', 480, 10000, 48, 'A', 478, 526, 550, 1, 2, 'p', 3, 'q', 0, x'', '',
                   zeroblob(20), zeroblob(20), zeroblob(32), 0, zeroblob(32), zeroblob(32), 518, zeroblob(32),
                   x'01DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD', '');
                 UPDATE meta SET value = '4' WHERE key = 'schema_version';",
            )
            .unwrap();
        let s = Store::init(s.conn).unwrap();
        assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
        let vs = s.vaults().unwrap();
        assert_eq!(vs.len(), 1, "the secp256k1-owned row is dropped");
        assert_eq!(vs[0].txid, [6; 32]);
        assert_eq!((vs[0].owner.scheme, vs[0].owner.hash), (1, [0xAA; 32]));
        assert_eq!((vs[0].owner_height, vs[0].app_height), (479, 479));
        let ms = s.mints().unwrap();
        assert_eq!(ms.len(), 2);
        assert_eq!((ms[0].owner, ms[0].lock_height), (None, 526));
        assert_eq!(
            ms[1].owner,
            Some(crate::pq::PqKeyId {
                scheme: 1,
                hash: [0xDD; 32]
            })
        );
        // pq_owners exists and round-trips
        let id = crate::pq::PqKeyId {
            scheme: 1,
            hash: [9; 32],
        };
        assert_eq!(s.pq_owner(3).unwrap(), None);
        s.set_pq_owner(3, &id).unwrap();
        assert_eq!(s.pq_owner(3).unwrap(), Some(id));
    }

    #[test]
    fn v2_file_gains_the_w4_tables_and_rows_round_trip() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schema_version', '2');",
        )
        .unwrap();
        let s = Store::init(conn).unwrap();
        assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
        let m = MintRow {
            id: 0,
            kind: MintKind::Mint,
            state: MintState::CarrierSent,
            created_height: 480,
            cents: 10_000,
            lock_blocks: 48,
            term_class: "A".into(),
            ref_height: 478,
            lock_height: 526,
            claim_height: 550,
            collateral_zat: 1_000_000_000,
            fee_zat: 50_000_000,
            payee: "smX".into(),
            attest_fee_zat: 12_500_000,
            attest_payee: "smY".into(),
            residual_zat: 0,
            bundle: vec![0x59, 0x41, 1, 0],
            bundle_seqs: "0,1,2".into(),
            carrier_hash160: [1; 20],
            owner_hash160: [2; 20],
            carrier_txid: [3; 32],
            carrier_vout: 0,
            main_txid: [0; 32],
            sweep_txid: [0; 32],
            expiry_height: 518,
            vault_txid: [0; 32],
            owner: None,
            note: String::new(),
        };
        let id = s.insert_mint(&m).unwrap();
        assert_eq!(id, 1);
        assert_eq!(s.mint(1).unwrap().unwrap(), MintRow { id: 1, ..m.clone() });
        s.set_mint_state(1, MintState::MainSent, Some(&[4; 32]), None, "sent")
            .unwrap();
        let got = s.mint(1).unwrap().unwrap();
        assert_eq!(
            (got.state, got.main_txid, got.note.as_str()),
            (MintState::MainSent, [4; 32], "sent")
        );
        s.set_mint_state(1, MintState::Lapsed, None, Some(&[5; 32]), "")
            .unwrap();
        let got = s.mint(1).unwrap().unwrap();
        assert_eq!((got.main_txid, got.sweep_txid), ([4; 32], [5; 32]));
        assert!(MintState::Lapsed.in_flight() && !MintState::Swept.in_flight());
        for st in [
            MintState::CarrierSent,
            MintState::Done,
            MintState::Failed,
            MintState::SweepSent,
        ] {
            assert_eq!(MintState::parse(st.as_str()), Some(st));
        }
        let v = VaultRow {
            txid: [6; 32],
            vout: 0,
            status: "ACTIVE".into(),
            owner_hash160: [2; 20],
            owner: crate::pq::PqKeyId {
                scheme: 1,
                hash: [2; 32],
            },
            term_class: "A".into(),
            lock_height: 526,
            claim_height: 550,
            collateral_zat: 1_000_000_000,
            minted_cents: 10_000,
            mint_height: 481,
            claimable: false,
            underwater_at: 11_000_000,
            sweep_before: 0,
            close_height: 0,
            closing_txid: String::new(),
            void_reason: String::new(),
            updated_height: 490,
            owner_height: 479,
            app_height: 479,
            p_mint: 520_000,
            cancel: VaultCancel {
                count: 2,
                required: 3,
                quiet_until: 8_554,
                held_residuals: vec![
                    OutPoint {
                        txid: [7; 32],
                        n: 1,
                    },
                    OutPoint {
                        txid: [8; 32],
                        n: 2,
                    },
                ],
            },
        };
        s.upsert_vault(&v).unwrap();
        assert_eq!(s.vault(&[6; 32]).unwrap(), Some(v.clone()));
        assert!(v.is_open());
        s.upsert_vault(&VaultRow {
            status: "CLOSED".into(),
            close_height: 530,
            ..v
        })
        .unwrap();
        let got = s.vaults().unwrap();
        assert_eq!(got.len(), 1);
        assert!(!got[0].is_open() && got[0].close_height == 530);
    }

    /// Review YEW-REVIEW-5 L2: a held verdict of an older classifier is re-checked (not
    /// answered), a plain one stands; a store from before the column gets it (held rows at 0).
    #[test]
    fn provenance_verdicts_carry_their_classifier() {
        let op = OutPoint {
            txid: [7; 32],
            n: 1,
        };
        let plain = OutPoint { n: 2, ..op };
        let dir = std::env::temp_dir().join(format!("yew-store-prov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        {
            let s = Store::open(p).unwrap();
            // the table as the build that added it wrote it
            s.conn
                .execute_batch("ALTER TABLE provenance DROP COLUMN classifier;")
                .unwrap();
            for (o, v) in [(op, "carries YED"), (plain, "")] {
                s.conn
                    .execute(
                        "INSERT INTO provenance (txid, n, verdict) VALUES (?1, ?2, ?3)",
                        params![o.txid.as_slice(), o.n, v],
                    )
                    .unwrap();
            }
        }
        let s = Store::open(p).unwrap();
        assert_eq!(
            s.provenance(&op, 2).unwrap(),
            None,
            "held, older: re-checked"
        );
        assert_eq!(
            s.provenance(&op, 0).unwrap().as_deref(),
            Some("carries YED")
        );
        assert_eq!(
            s.provenance(&plain, 2).unwrap().as_deref(),
            Some(""),
            "plain stands"
        );
        s.set_provenance(&op, "still YED", 2).unwrap();
        assert_eq!(s.provenance(&op, 2).unwrap().as_deref(), Some("still YED"));
        assert_eq!(s.provenance(&op, 3).unwrap(), None);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file the code before the beta7 tables wrote (`store_before_beta7.sql`, the dump of one made
    /// at commit b484876) opens, keeps every row, and gains the four tables at the same version.
    #[test]
    fn a_file_from_before_beta7_keeps_its_rows() {
        const TABLES: [&str; 5] = [
            "multisig_accounts",
            "multisig_drafts",
            "multisig_utxos",
            "pq_sig_counters",
            "pq_sig_seen",
        ];
        let dir = std::env::temp_dir().join(format!("yew-store-beta7-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        // every row of every table the old file has, as text
        let rows = |c: &Connection| -> Vec<String> {
            let mut names = c
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let names: Vec<String> = names
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let mut out = Vec::new();
            for t in names.iter().filter(|t| !TABLES.contains(&t.as_str())) {
                let mut q = c.prepare(&format!("SELECT * FROM {t}")).unwrap();
                let n = q.column_count();
                let mut found = q.query([]).unwrap();
                while let Some(r) = found.next().unwrap() {
                    let cols: Vec<rusqlite::types::Value> =
                        (0..n).map(|i| r.get(i).unwrap()).collect();
                    out.push(format!("{t} {cols:?}"));
                }
            }
            out
        };
        let old = {
            let c = Connection::open(p).unwrap();
            c.execute_batch(include_str!("../tests/vectors/store_before_beta7.sql"))
                .unwrap();
            for t in TABLES {
                assert!(!c.table_exists(None, t).unwrap(), "{t} in the old file");
            }
            rows(&c)
        };
        for t in [
            "meta",
            "addresses",
            "utxos",
            "history",
            "locks",
            "pq_holders",
        ] {
            assert!(old.iter().any(|r| r.starts_with(&format!("{t} "))), "{t}");
        }
        for _ in 0..2 {
            let s = Store::open(p).unwrap();
            assert_eq!(rows(&s.conn), old);
            assert_eq!(s.meta("schema_version").unwrap().as_deref(), Some("5"));
            assert_eq!(s.utxos().unwrap().len(), 2);
            assert_eq!(s.addresses().unwrap().len(), 1);
            assert!(s.multisig_accounts().unwrap().is_empty());
            assert!(s.multisig_drafts().unwrap().is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multisig_rows_round_trip() {
        let s = Store::open_in_memory().unwrap();
        let account = |n: u8, cosigner_index| MultisigAccountRow {
            policy_hash: [n; 32],
            policy: vec![1, 1, n],
            cosigner_index,
            label: format!("account {n}"),
            birthday: 7,
        };
        let draft = |id: u8, n: u8| MultisigDraftRow {
            id: [id; 32],
            policy_hash: [n; 32],
            container: vec![id],
            expiry_height: 40,
        };
        let (a, b) = (account(1, Some(u32::MAX)), account(2, None));
        s.upsert_multisig_account(&b).unwrap();
        s.upsert_multisig_account(&account(1, None)).unwrap();
        s.upsert_multisig_account(&a).unwrap();
        assert_eq!(s.multisig_accounts().unwrap(), [a, b.clone()]);
        for d in [draft(1, 1), draft(2, 2), draft(3, 2)] {
            s.upsert_multisig_draft(&d).unwrap();
        }
        let signed = MultisigDraftRow {
            container: vec![9; 5],
            expiry_height: 41,
            ..draft(2, 2)
        };
        s.upsert_multisig_draft(&signed).unwrap();
        // the same id for the other account does not take the draft over
        let taken = s.upsert_multisig_draft(&draft(2, 1));
        assert!(matches!(taken, Err(StoreError::Corrupt(_))), "{taken:?}");
        s.delete_multisig_draft(&[3; 32]).unwrap();
        assert_eq!(s.multisig_drafts().unwrap(), [draft(1, 1), signed.clone()]);
        // an account goes with its own drafts only
        s.delete_multisig_account(&[1; 32]).unwrap();
        assert_eq!(s.multisig_accounts().unwrap(), [b]);
        assert_eq!(s.multisig_drafts().unwrap(), [signed]);
    }

    /// A row over a limit, or a draft of no followed account, is refused and leaves the store as it
    /// was.
    #[test]
    fn multisig_rows_are_bounded() {
        let s = Store::open_in_memory().unwrap();
        let account = |policy: usize, label: usize| MultisigAccountRow {
            policy_hash: [1; 32],
            policy: vec![1; policy],
            cosigner_index: None,
            label: "x".repeat(label),
            birthday: 0,
        };
        let draft = |container: usize| MultisigDraftRow {
            id: [2; 32],
            policy_hash: [1; 32],
            container: vec![0; container],
            expiry_height: 0,
        };
        let max = crate::multisig::MAX_CONTAINER;
        let orphan = s.upsert_multisig_draft(&draft(1));
        assert!(matches!(orphan, Err(StoreError::Corrupt(_))), "{orphan:?}");
        assert!(s.multisig_drafts().unwrap().is_empty());

        let largest = account(514, 256);
        s.upsert_multisig_account(&largest).unwrap();
        s.upsert_multisig_draft(&draft(max)).unwrap();
        for (what, refused) in [
            ("policy", s.upsert_multisig_account(&account(515, 0))),
            ("label", s.upsert_multisig_account(&account(0, 257))),
            ("container", s.upsert_multisig_draft(&draft(max + 1))),
            ("container", s.upsert_multisig_draft(&draft(3_000_000))),
        ] {
            assert!(
                matches!(refused, Err(StoreError::TooLarge { what: w, .. }) if w == what),
                "{what}: refused as {}",
                refused
                    .as_ref()
                    .map_or_else(|e| e.to_string(), |()| "Ok".into())
            );
        }
        assert_eq!(s.multisig_accounts().unwrap(), [largest]);
        assert_eq!(s.multisig_drafts().unwrap(), [draft(max)]);

        // the label's limit is in bytes: 128 times a two-byte character is the longest
        let two_byte = |n: usize| MultisigAccountRow {
            label: "\u{e9}".repeat(n),
            ..account(1, 0)
        };
        for n in [129, 256] {
            let refused = s.upsert_multisig_account(&two_byte(n));
            assert!(
                matches!(refused, Err(StoreError::TooLarge { what: "label", size, max: 256 }) if size == 2 * n),
                "label of {n}: refused as {}",
                refused
                    .as_ref()
                    .map_or_else(|e| e.to_string(), |()| "Ok".into())
            );
        }
        s.upsert_multisig_account(&two_byte(128)).unwrap();
        assert_eq!(s.multisig_accounts().unwrap(), [two_byte(128)]);
    }

    /// A multisig coin reads back like any other, and is never in `utxos`: a build from before the
    /// class fails on a row that names it.
    #[test]
    fn a_multisig_coin_stays_out_of_the_utxos_table() {
        // `UtxoClass::parse` at commit b484876
        const OLD_CLASSES: [&str; 12] = [
            "YEC",
            "FEE_RESERVE",
            "TOKEN",
            "PENDING_TOKEN",
            "VAULT",
            "CARRIER",
            "UNKNOWN_P2SH",
            "HELD",
            "PQ_OWNED",
            "COINBASE",
            "PQ_COINBASE",
            "FOREIGN",
        ];
        let mut s = Store::open_in_memory().unwrap();
        let coin = |b: u8, class: UtxoClass| Utxo {
            outpoint: OutPoint {
                txid: [b; 32],
                n: 1,
            },
            address: format!("a{b}"),
            script: vec![b; 35],
            value: 1_000 + i64::from(b),
            height: u64::from(b),
            class,
            cents: 0,
        };
        let old_rows = |s: &Store| -> Vec<String> {
            let mut q = s.conn.prepare("SELECT class FROM utxos").unwrap();
            let rows = q.query_map([], |r| r.get(0)).unwrap();
            let rows: Vec<String> = rows.collect::<Result<_, _>>().unwrap();
            for class in &rows {
                assert!(OLD_CLASSES.contains(&class.as_str()), "{class}");
            }
            rows
        };
        let multisig = coin(2, UtxoClass::PqMultisig);
        let all = [
            coin(1, UtxoClass::Yec),
            multisig.clone(),
            coin(3, UtxoClass::Held),
        ];
        for _ in 0..2 {
            s.replace_utxos(&all).unwrap();
            assert_eq!(s.utxos().unwrap(), all);
            assert_eq!(old_rows(&s).len(), 2);
        }
        let op = multisig.outpoint;
        assert_eq!(s.utxo_class(&op).unwrap(), Some(UtxoClass::PqMultisig));
        let out = s.utxo_txout(&op).unwrap().unwrap();
        assert_eq!((out.value, out.script_pubkey), (1_002, vec![2; 35]));

        // one row per outpoint, also when its class changes
        for class in [UtxoClass::Held, UtxoClass::PqMultisig] {
            s.upsert_utxo(&coin(2, class)).unwrap();
            assert_eq!(s.utxos().unwrap().len(), 3);
            assert_eq!(s.utxo_class(&op).unwrap(), Some(class));
            old_rows(&s);
        }
        s.remove_utxo(&op).unwrap();
        assert_eq!(s.utxo_class(&op).unwrap(), None);
        s.upsert_utxo(&multisig).unwrap();
        s.forget_tx(&op.txid).unwrap();
        assert_eq!(s.utxos().unwrap(), [all[0].clone(), all[2].clone()]);
        s.replace_utxos(&all).unwrap();
        s.replace_utxos(&[]).unwrap();
        assert!(s.utxos().unwrap().is_empty());
    }

    /// An outpoint is in one coin table only: the second row is refused in either order and leaves
    /// the store as it was. A file that has it in both is read as the multisig coin, and has it in
    /// one again once opened.
    #[test]
    fn an_outpoint_is_in_one_coin_table() {
        let coin = |b: u8, class: UtxoClass| Utxo {
            outpoint: OutPoint {
                txid: [b; 32],
                n: 1,
            },
            address: format!("a{b}"),
            script: vec![
                if class == UtxoClass::PqMultisig {
                    0xc3
                } else {
                    b
                };
                35
            ],
            value: 1_000 + i64::from(b),
            height: u64::from(b),
            class,
            cents: 0,
        };
        let (multisig, yec) = (coin(2, UtxoClass::PqMultisig), coin(2, UtxoClass::Yec));
        let foreign = coin(2, UtxoClass::Foreign);
        let rest = [coin(1, UtxoClass::Yec), coin(3, UtxoClass::PqMultisig)];
        let dir = std::env::temp_dir().join(format!("yew-store-twice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        let mut s = Store::open(p).unwrap();
        s.replace_utxos(&rest).unwrap();
        for (a, b) in [
            (&multisig, &yec),
            (&yec, &multisig),
            (&multisig, &foreign),
            (&foreign, &multisig),
            (&yec, &yec),
            (&multisig, &multisig),
        ] {
            let refused = s.replace_utxos(&[a.clone(), b.clone()]);
            assert!(refused.is_err(), "{:?} then {:?}", a.class, b.class);
            assert_eq!(s.utxos().unwrap(), rest);
            // one at a time the last one stands
            s.upsert_utxo(a).unwrap();
            s.upsert_utxo(b).unwrap();
            assert_eq!(s.utxo_class(&b.outpoint).unwrap(), Some(b.class));
            assert_eq!(s.utxos().unwrap().len(), 3);
            s.remove_utxo(&b.outpoint).unwrap();
        }

        let both = |s: &Store| -> i64 {
            s.conn
                .query_row(&format!("SELECT COUNT(*) {IN_BOTH}"), [], |r| r.get(0))
                .unwrap()
        };
        let all = [rest[0].clone(), multisig.clone(), rest[1].clone()];
        for class in ["YEC", "FOREIGN"] {
            s.replace_utxos(&all).unwrap();
            // the row the build before this check wrote, or the one from before the table
            s.conn
                .execute(
                    "INSERT INTO utxos (txid, n, address, script, value, height, class, cents)
                     VALUES (?1, 1, 'a2', x'76', 1002, 2, ?2, 0)",
                    params![[2u8; 32].as_slice(), class],
                )
                .unwrap();
            assert_eq!(both(&s), 1);
            for opened in [false, true] {
                if opened {
                    s = Store::open(p).unwrap();
                    assert_eq!(both(&s), 0, "{class}");
                }
                assert_eq!(s.utxos().unwrap(), all, "{class} {opened}");
                let op = &multisig.outpoint;
                assert_eq!(s.utxo_class(op).unwrap(), Some(UtxoClass::PqMultisig));
                assert_eq!(
                    s.utxo_txout(op).unwrap().unwrap().script_pubkey,
                    multisig.script
                );
            }
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A signature is counted before it is made: never without a counter, never past the limit,
    /// never inside a transaction that could take the count back.
    #[test]
    fn signature_counter_fails_closed() {
        let s = Store::open_in_memory().unwrap();
        let key = crate::pq::PqKeyId {
            scheme: 3,
            hash: [1; 32],
        };
        let refused = |r: Result<u64, StoreError>| match r {
            Err(StoreError::SignatureLimit(why)) => why,
            other => panic!("not refused: {other:?}"),
        };
        assert_eq!(
            refused(s.reserve_pq_signature(&key, 9)),
            "it has no signature counter"
        );
        assert_eq!(s.pq_sig_counter(&key).unwrap(), None);
        let start = PqSigCounter {
            used: 1,
            exact: false,
        };
        s.start_pq_sig_counter(&key, start).unwrap();
        assert_eq!(s.reserve_pq_signature(&key, 3).unwrap(), 2);
        // starting again never lowers it
        s.start_pq_sig_counter(&key, start).unwrap();
        assert_eq!(s.reserve_pq_signature(&key, 3).unwrap(), 3);
        assert_eq!(
            refused(s.reserve_pq_signature(&key, 3)),
            "it has no signatures left"
        );
        let nested = s.atomically(|| s.reserve_pq_signature(&key, 9));
        assert_eq!(
            refused(nested),
            "its counter would not be on disk before the signature"
        );
        let now = s.pq_sig_counter(&key).unwrap().unwrap();
        assert_eq!((now.used, now.exact), (3, false));
        // the same hash under another scheme is another key
        assert_eq!(
            s.pq_sig_counter(&crate::pq::PqKeyId { scheme: 2, ..key })
                .unwrap(),
            None
        );
    }

    /// Signatures seen outside the store: each once, kept without a counter and across a reopen,
    /// and a counter is lifted to their floor in the same call, never lowered, never made.
    #[test]
    fn seen_signatures_are_kept_and_lift_the_counter() {
        let dir = std::env::temp_dir().join(format!("yew-store-seen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let key = crate::pq::PqKeyId {
            scheme: 3,
            hash: [1; 32],
        };
        let other = crate::pq::PqKeyId {
            hash: [2; 32],
            ..key
        };
        let floor = |seen: u64| seen + 10;
        let used = |s: &Store| s.pq_sig_counter(&key).unwrap().map(|c| c.used);
        {
            let s = Store::open(path.to_str().unwrap()).unwrap();
            let seen = s.note_pq_signatures(&key, &[[7; 32], [8; 32], [7; 32]], floor);
            assert_eq!(seen.unwrap(), 2);
            assert_eq!(s.note_pq_signatures(&other, &[[7; 32]], floor).unwrap(), 1);
            assert_eq!(used(&s), None, "noting starts no counter");
        }
        let s = Store::open(path.to_str().unwrap()).unwrap();
        assert_eq!(s.note_pq_signatures(&key, &[[8; 32]], floor).unwrap(), 2);
        let start = PqSigCounter {
            used: 5,
            exact: false,
        };
        s.start_pq_sig_counter(&key, start).unwrap();
        assert_eq!(s.note_pq_signatures(&key, &[], floor).unwrap(), 2);
        assert_eq!(used(&s), Some(12), "lifted to the floor of what was seen");
        assert_eq!(s.note_pq_signatures(&key, &[[9; 32]], floor).unwrap(), 3);
        assert_eq!(used(&s), Some(13));
        for _ in 0..4 {
            s.reserve_pq_signature(&key, 99).unwrap();
        }
        assert_eq!(s.note_pq_signatures(&key, &[[9; 32]], floor).unwrap(), 3);
        assert_eq!(used(&s), Some(17), "never lowered");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a transaction spends is looked up through an index, also in a file from before it.
    #[test]
    fn spends_have_an_index() {
        let dir = std::env::temp_dir().join(format!("yew-spends-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        let op = OutPoint {
            txid: [1; 32],
            n: 2,
        };
        {
            let s = Store::open(p).unwrap();
            s.conn
                .execute_batch("DROP INDEX spent_outputs_spender;")
                .unwrap();
            s.insert_spent_output(&op, &[3; 32]).unwrap();
        }
        let s = Store::open(p).unwrap();
        assert!(s.has_spends(&[3; 32]).unwrap() && !s.has_spends(&[1; 32]).unwrap());
        let plan: String = s
            .conn
            .query_row(
                "EXPLAIN QUERY PLAN SELECT 1 FROM spent_outputs WHERE spender = x'03'",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("spent_outputs_spender"), "{plan}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
