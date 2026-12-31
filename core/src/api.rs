// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The bridge surface (plan §3.4): the small set of calls the Flutter app sees through
//! `flutter_rust_bridge`, each returning a plain data struct or a [`YewError`] whose `message`
//! the UI may show verbatim (a gate refusal carries the node's verdict text).
//!
//! Shape (Phase W3):
//!
//! - One wallet handle, behind an async mutex ([`WALLET`]); seed material is passed at
//!   [`unlock`] / [`create_wallet`] and never returned (the one exception is a mnemonic this
//!   call *generated*, handed back once so the app can store it in the platform keystore,
//!   D-W-6). [`lock`] drops the handle and its derived keys.
//! - Every function here is a blocking Rust function (Dart sees a `Future`): it runs on the
//!   bridge's worker pool and drives the core's async network code on a private tokio runtime
//!   ([`runtime`]). The core's futures borrow the SQLite store across awaits and are not
//!   `Send`, which is why the calls are not `async fn` themselves.
//! - Every `*_confirm` goes through `gate::confirm` inside the core's `broadcast` (D-W-5);
//!   nothing here builds a transaction and nothing here can skip the gate.
//! - `mint_*`, `vaults`, `redeem_preview` / `redeem_confirm`, `claimable`, `claim` (Phase W4) drive the core's two-step
//!   state machine and the vault builders exactly as `yew-cli` does: sync first, then the
//!   step with the sync's `tip` / `branch_id`; every broadcast runs both gate layers inside
//!   the core. The rows come back as [`MintStatus`] (the `mints` table, plan §5.3) so a
//!   screen reopened mid-mint renders the state the file holds.
//!
//! - Shielded YEC (yew-shielded plan S2): [`Balances`] carries the private balance and the
//!   "sending available" flag, [`receive_address`] / [`new_shielded_address`] the `ys1…`
//!   addresses, [`send_yec_preview`] accepts `ys1…` recipients and a memo and picks the funding
//!   privacy first (`build::yec_private`), [`HistoryItem::memo`] shows memos, [`sync_now`]
//!   streams one combined progress, [`params_status`] / [`download_params`] fetch the proving
//!   parameters on first shielded send. No `zcash_*` type crosses this file: DTOs only.
//!
//! `yew-cli` (`core/cli/src/main.rs`) is the other driver of the same core; the two agree on
//! every step (connect → probe → sync → build → broadcast).

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use flutter_rust_bridge::frb;

use crate::frb_generated::StreamSink;
use tokio::sync::Mutex;

use crate::build::yec_move;
use crate::build::yec_private::{self, Funding, YecSendPlan};
use crate::build::yed_transfer;
use crate::coins::UtxoClass;
use crate::gate::{GateError, Validator};
use crate::keys;
use crate::net::{Availability, CompactClient, NetError, Server, YellowbackClient};
use crate::params::{self, Network};
use crate::sapling_params;
use crate::shielded::{ShieldedError, ShieldedProgress, ShieldedSyncReport};
use crate::sync;
use crate::tx::txid_hex;
use crate::wallet::{Wallet, WalletError};

// ---------------------------------------------------------------------------------------------
// Plain data the app sees
// ---------------------------------------------------------------------------------------------

/// The network a wallet is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkId {
    /// Regtest (the devnet).
    Regtest,
    /// Testnet.
    Testnet,
    /// Mainnet.
    Mainnet,
}

impl NetworkId {
    fn to_network(self) -> Network {
        match self {
            NetworkId::Regtest => Network::Regtest,
            NetworkId::Testnet => Network::Testnet,
            NetworkId::Mainnet => Network::Mainnet,
        }
    }

    fn from_network(n: Network) -> NetworkId {
        match n {
            Network::Regtest => NetworkId::Regtest,
            Network::Testnet => NetworkId::Testnet,
            Network::Mainnet => NetworkId::Mainnet,
        }
    }
}

/// What kind of failure a [`YewError`] is; `message` is always the text to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// No wallet is open ([`unlock`] first).
    Locked,
    /// A wallet is already open ([`lock`] first).
    AlreadyOpen,
    /// A call the core does not offer yet (none in W4; kept for the app's exhaustive match).
    NotYetImplemented,
    /// The broadcast gate refused (the node's verdict is in `message`, D-W-5).
    Gate,
    /// The server could not be reached or answered with an error.
    Network,
    /// The server offers no usable Yellowback service (contract rule 1).
    YellowbackUnavailable,
    /// The builder refused (`change-floor`, `insufficient-yed`, bad address, ...).
    Refused,
    /// Not enough YEC for the fee of a YED operation (§3.7 item 4).
    NeedYecForFees,
    /// Minting is not possible now (hardening H-1: the price is not armed and the network
    /// requires it; H-5 / W16 / W20: no term class is mintable). `message` is the reason.
    MintBlocked,
    /// Bad input from the app (mnemonic, address, WIF, amount).
    Input,
    /// A preview id that no longer exists.
    PreviewExpired,
    /// Private (shielded) sending needs the wallet scanned to the tip ("syncing… sending
    /// available at 100%"): sync, then try again.
    ShieldedNotReady,
    /// The Sapling proving parameters are not downloaded yet: call [`download_params`] (the
    /// one-time "Preparing private sending (52 MB)" sheet), then confirm again.
    ParamsMissing,
    /// Anything else (storage, key derivation).
    Other,
    /// Spending these private notes needs transactions the wallet does not hold yet; fetching
    /// them now would tell the server which notes the payment spends (review YEW-REVIEW-8 M1).
    /// `message` says so in plain words. Sync again, or repeat the call with the go-ahead
    /// (`allow_note_lookup`) after the user agreed.
    NoteLookupNeeded,
    /// No single public address holds the amount; paying it would combine coins of several of
    /// the wallet's public addresses in one transaction and so link them on the chain (beta2
    /// D-5: ycashd's `z_sendmany` refuses this under its default privacy policy). `message`
    /// says so in plain words. Repeat the call with the go-ahead (`allow_linking`) after the
    /// user agreed.
    AddressLinkingNeeded,
    /// The server refused a post-quantum send because it shares one signature, and the send was
    /// signed again with one signature per coin. Nothing was sent. `message` is the notice: the
    /// server's words, the new fee against the first and every amount that changed. The new
    /// preview is kept under the same id: read it with [`pq_send_rebuilt`], show it, and send it
    /// with [`pq_send_confirm_rebuilt`] only after the user confirmed the new fee.
    SendRebuilt,
}

/// The one error type of the surface. `message` is complete and showable as-is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YewError {
    /// The kind.
    pub kind: ErrorKind,
    /// The text to show.
    pub message: String,
}

impl std::fmt::Display for YewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for YewError {}

impl YewError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> YewError {
        YewError {
            kind,
            message: message.into(),
        }
    }

    fn locked() -> YewError {
        YewError::new(ErrorKind::Locked, "The wallet is locked. Unlock it first.")
    }
}

impl From<WalletError> for YewError {
    fn from(e: WalletError) -> YewError {
        let text = e.to_string();
        match e {
            WalletError::Gate(g) => YewError::new(ErrorKind::Gate, gate_message(&g)),
            WalletError::Net(n) => YewError::from(n),
            WalletError::Coins(c @ crate::coins::CoinError::LinkingNeeded { .. }) => {
                YewError::new(ErrorKind::AddressLinkingNeeded, c.to_string())
            }
            WalletError::Coins(c) => YewError::new(ErrorKind::NeedYecForFees, c.to_string()),
            WalletError::Transfer(t) => YewError::new(ErrorKind::Refused, t.to_string()),
            WalletError::Key(k) => YewError::new(ErrorKind::Input, k.to_string()),
            WalletError::Other(m) => match m.strip_prefix(crate::build::NOTE_LOOKUP_NEEDED) {
                Some(text) => YewError::new(ErrorKind::NoteLookupNeeded, text),
                None => YewError::new(ErrorKind::Refused, m),
            },
            WalletError::Mint(crate::build::mint::MintError::Unaffordable { .. }) => {
                YewError::new(ErrorKind::NeedYecForFees, text)
            }
            WalletError::Mint(
                crate::build::mint::MintError::BadAmount { .. }
                | crate::build::mint::MintError::BadLock { .. },
            ) => YewError::new(ErrorKind::Input, text),
            WalletError::Mint(crate::build::mint::MintError::Blocked { reason }) => {
                YewError::new(ErrorKind::MintBlocked, reason)
            }
            WalletError::Mint(m) => YewError::new(ErrorKind::Refused, m.to_string()),
            WalletError::Shielded(s) => YewError::from(s),
            other => YewError::new(ErrorKind::Other, other.to_string()),
        }
    }
}

impl From<ShieldedError> for YewError {
    fn from(e: ShieldedError) -> YewError {
        let text = e.to_string();
        match e {
            ShieldedError::NotSynced { .. } => YewError::new(ErrorKind::ShieldedNotReady, text),
            ShieldedError::Params(sapling_params::ParamsError::Missing(_)) => {
                YewError::new(ErrorKind::ParamsMissing, text)
            }
            ShieldedError::Address(_) | ShieldedError::Memo(_) => {
                YewError::new(ErrorKind::Input, text)
            }
            ShieldedError::Net(n) => YewError::from(n),
            ShieldedError::Light(_) => YewError::new(ErrorKind::Network, text),
            ShieldedError::Insufficient { .. }
            | ShieldedError::Branch { .. }
            | ShieldedError::Propose(_)
            | ShieldedError::Create(_) => YewError::new(ErrorKind::Refused, text),
            _ => YewError::new(ErrorKind::Other, text),
        }
    }
}

impl From<NetError> for YewError {
    fn from(e: NetError) -> YewError {
        match e {
            NetError::Unimplemented | NetError::UnknownRpcVersion(_) => {
                YewError::new(ErrorKind::YellowbackUnavailable, e.to_string())
            }
            other => YewError::new(ErrorKind::Network, other.to_string()),
        }
    }
}

/// The verdict text of a gate refusal, verbatim from `GateError`'s display (the node's
/// `verdict` is inside it for the remote layer).
fn gate_message(g: &GateError) -> String {
    match g {
        GateError::YellowbackAbsent => g.to_string(),
        _ => g.to_string(),
    }
}

/// The result of [`create_wallet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    /// The wallet id (the primary address's key hash, hex-prefixed).
    pub wallet_id: String,
    /// The mnemonic, **only when this call generated it** (the app stores it in the platform
    /// keystore and shows it once for backup); `None` when the caller supplied the words.
    pub seed_words: Option<String>,
    /// The primary receive address, `yb…` form.
    pub address_ye: String,
}

/// Yellowback availability on the server (contract rule 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YellowbackStatus {
    /// The server offers the service (`GetYellowbackInfo` answered).
    pub present: bool,
    /// `enabled && active`: YED features may be shown.
    pub usable: bool,
    /// The `rpcversion` (0 when absent).
    pub rpcversion: i64,
    /// `enabled`.
    pub enabled: bool,
    /// `active`.
    pub active: bool,
    /// The server's Yellowback build string.
    pub server_version: String,
    /// The node's `feeZat` (0 when absent).
    pub fee_zat: i64,
}

/// [`status`]: the open wallet and its server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The wallet id.
    pub wallet_id: String,
    /// The network.
    pub network: NetworkId,
    /// `host:port`.
    pub server: String,
    /// Plain HTTP/2 (regtest only).
    pub plain: bool,
    /// A certificate is pinned for this server (the only trust anchor).
    pub ca_pinned: bool,
    /// The server's `version`.
    pub server_version: String,
    /// The server's chain name.
    pub chain_name: String,
    /// `consensusBranchId`, hex.
    pub branch_id: String,
    /// The tip.
    pub tip: i64,
    /// The wallet's birthday height.
    pub birthday: i64,
    /// The height the wallet last synced to (0 = never).
    pub sync_height: i64,
    /// The number of addresses the wallet watches.
    pub addresses: i64,
    /// Yellowback on this server.
    pub yellowback: YellowbackStatus,
    /// The core's version.
    pub core_version: String,
}

/// [`probe_server`]: what a server answers before any wallet is open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerProbe {
    /// The server's `version`.
    pub server_version: String,
    /// The server's chain name.
    pub chain_name: String,
    /// The tip (the default birthday of a new wallet).
    pub tip: i64,
    /// `taddrSupport`.
    pub taddr_support: bool,
    /// Yellowback on this server.
    pub yellowback: YellowbackStatus,
}

/// [`balances`] (plan §3.4 shape; computed from classes, §3.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    /// YEC available (class `YEC`), zat.
    pub yec_zat: i64,
    /// YEC reserved for YED fees (class `FEE_RESERVE`), zat.
    pub yec_reserved_zat: i64,
    /// YEC change of own unconfirmed transactions, zat (in neither balance).
    pub yec_pending_zat: i64,
    /// YED (class `TOKEN`), cents.
    pub yed_cents: i64,
    /// Pending YED (class `PENDING_TOKEN`), cents.
    pub yed_pending_cents: i64,
    /// `GetPrice.pMint` at the last sync, micro-USD per YEC; `None` when undefined.
    pub price_micro_usd: Option<i64>,
    /// Outputs held (class `HELD`): of `TOKEN_VALUE` and not listed by the server, or plain coins
    /// whose creating transaction assigns them YED or could not be verified (layer 3 at sync):
    /// count. In no balance and in no selection.
    pub held_count: i64,
    /// The height the wallet last synced to (0 = never).
    pub sync_height: i64,
    /// The YEC a YED send needs at least (`fee + 2 · TOKEN_VALUE`), zat.
    pub yed_send_min_zat: i64,
    /// Private (shielded, Sapling) YEC: every unspent note, zat. Never used for YED or fees.
    pub yec_shielded_zat: i64,
    /// Private YEC spendable now, zat (0 until the scan reaches the tip).
    pub yec_shielded_spendable_zat: i64,
    /// Private YEC waiting for a confirmation or for the scan, zat (own change + incoming).
    pub yec_shielded_pending_zat: i64,
    /// The height the private wallet is scanned to without gaps (0 = never).
    pub shielded_scanned_height: i64,
    /// Scanned to the tip: private sending is available ("sending available at 100%").
    pub shielded_sendable: bool,
    /// YEC at the wallet's own post-quantum keys (class `PQ_OWNED`: a payment to a Falcon
    /// holder's `sq…` form, a vault owner's residual), zat. In neither YEC balance: no P2PKH
    /// path spends it; [`release_preview`] of a coin in [`Balances::pq_coins`] moves it.
    pub yec_pq_zat: i64,
    /// The `PQ_OWNED` coins not already being moved, `txid:n`, oldest first.
    pub pq_coins: Vec<String>,
    /// [`Balances::yec_pq_zat`] at SLH-DSA-SHA2-128s keys (`sqs…`, the vault owners), zat
    /// (beta2 D-8: balances by type; the split of `build::any_to_any::TypeSplit`).
    pub yec_pq_slh_zat: i64,
    /// [`Balances::yec_pq_zat`] at FN-DSA-512 keys (`sqf…`, the Falcon holders), zat.
    pub yec_pq_falcon_zat: i64,
    /// [`Balances::yec_pq_zat`] at Bonsai keys (scheme 3, post-quantum), zat.
    pub yec_pq_bonsai_zat: i64,
    /// YEC staged for mints in progress (`build::mint::staged_for_mint_zat`): the staged funding
    /// output of a mint funded from a post-quantum address or the private balance, locked to its
    /// mint row until the MINT spends it or the row lapses or fails. In no balance and never in a
    /// spendable total; shown on its own row.
    pub yec_staged_for_mint_zat: i64,
    /// YEC at the Falcon multisig addresses the wallet follows (`sqk…`), confirmed, zat. Spent only
    /// through [`multisig_draft_new`]; never in a spendable total.
    pub yec_multisig_zat: i64,
    /// Every post-quantum YEC the wallet shows: SLH-DSA, FN-DSA-512, Bonsai (scheme 3) and Falcon
    /// multisig, zat (a multisig coin counts as post-quantum, the lead architect's ruling for beta7).
    pub yec_pq_total_zat: i64,
}

/// Which receive address [`receive_address`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveKind {
    /// The transparent `s…` form (YEC from any wallet).
    Transparent,
    /// The private Sapling `ys1…` address (shielded YEC, memos).
    Shielded,
    /// The Yellowback `yb…` form of the transparent address (YED, mint).
    Yed,
    /// The post-quantum FN-DSA-512 address paired with the transparent receive key (`sqf…` /
    /// `tqf…` / `rqf…`, the Falcon holder's plain-YEC form; beta2 D-8, D-9). Plain YEC only.
    PqFalcon,
    /// The post-quantum SLH-DSA-SHA2-128s address paired with the transparent receive key
    /// (`sqs…` / `tqs…` / `rqs…`, the key's vault owner; beta2 D-8, D-9). Plain YEC only; each
    /// spend from it carries a ~7.9 KB signature, so its fees are the largest.
    PqSlh,
    /// The Bonsai address paired with the transparent receive key (`tqb…` / `rqb…`, scheme 3):
    /// test networks only, and only from its first-use height ([`pq_features`]); refused on
    /// mainnet and before that height. Plain YEC only.
    PqBonsai,
    /// The Falcon multisig address saved last ([`multisig_accounts`]): refused while no account's
    /// file was saved ([`multisig_file_saved`]).
    Multisig,
}

/// A receive address: `address` is the one of `kind`; for the transparent kinds `ye` and `s`
/// are the two forms of the same key (once Falcon is active, `receive_address`'s `ye` is the
/// 53-character Falcon holder address paired with that key), for a shielded address both are
/// empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressPair {
    /// The Yellowback form (`yb…` / `yt…` / `yr…`; 53 characters for a Falcon holder).
    pub ye: String,
    /// The transparent form (`s1…` / `sm…`).
    pub s: String,
    /// The derivation path, or `imported`.
    pub path: String,
    /// `false` for an imported key (not covered by the seed backup).
    pub covered_by_seed: bool,
    /// The address of `kind` (`s…`, `yb…` or `ys1…`).
    pub address: String,
    /// The kind of `address`.
    pub kind: ReceiveKind,
}

/// One history row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryItem {
    /// Txid, display form.
    pub txid: String,
    /// Block height (0 while pending).
    pub height: i64,
    /// Unconfirmed.
    pub pending: bool,
    /// Net YEC, zat (negative = sent).
    pub yec_delta_zat: i64,
    /// Net YED, cents (negative = sent).
    pub yed_delta_cents: i64,
    /// The verdict-derived label (`received $12.34`, `sent $12.34`, `minted $…`, ...), or the
    /// CLI's fallbacks for an unlabelled payload.
    pub label: String,
    /// The node's verdict, when known.
    pub verdict: String,
    /// The Yellowback kind (`transfer`, `mint`, ...), when known.
    pub kind: String,
    /// The transaction carries an `OP_RETURN`.
    pub has_payload: bool,
    /// The transaction has shielded components (a transparent leg of a shielded tx, or a
    /// private send / receipt).
    pub shielded: bool,
    /// The memo of a private receipt or send (text), empty when none.
    pub memo: String,
}

/// One page of [`history`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryPage {
    /// The rows of this page, pending first then newest first.
    pub rows: Vec<HistoryItem>,
    /// The page index requested.
    pub page: u32,
    /// Total rows.
    pub total: i64,
}

/// A YEC send, before confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YecPreview {
    /// Pass to [`send_yec_confirm`].
    pub preview_id: String,
    /// The recipient as given.
    pub to: String,
    /// The amount actually sent, zat.
    pub amount_zat: i64,
    /// The amount was raised by one zat off `TOKEN_VALUE`.
    pub amount_bumped: bool,
    /// The fee, zat.
    pub fee_zat: i64,
    /// The change, zat.
    pub change_zat: i64,
    /// Number of inputs.
    pub inputs: u32,
    /// The fee reserve was spent (`send_everything`).
    pub uses_reserve: bool,
    /// YEC that stays reserved for YED fees after this send, zat.
    pub keeps_reserved_zat: i64,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The txid the transaction will have (empty for a private send: its proofs are made at
    /// confirm, so the txid is known only then).
    pub txid: String,
    /// Where the money comes from (privacy first, `build::yec_private`).
    pub funding: YecFunding,
    /// Private funds go to a transparent address: the amber line "This send leaves the
    /// private pool".
    pub reveals_shielded: bool,
    /// The memo that will be sent (private recipients only).
    pub memo: Option<String>,
    /// A private send whose proving parameters are not downloaded yet: run
    /// [`download_params`] before [`send_yec_confirm`].
    pub params_needed: bool,
}

/// The funding of a YEC send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YecFunding {
    /// Transparent `YEC` (and, with `send_everything`, `FEE_RESERVE`) outputs.
    Transparent,
    /// Private (Sapling) notes.
    Shielded,
}

/// [`params_status`]: the Sapling proving parameters on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamsStatus {
    /// Both files are present (pinned lengths): a private send can be proved.
    pub ready: bool,
    /// Both were hashed against their SHA-256 pins in this session.
    pub verified: bool,
    /// Bytes still to download.
    pub missing_bytes: i64,
    /// Bytes of a full download (51,551,256).
    pub total_bytes: i64,
}

/// One event of [`download_params`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamsProgress {
    /// The file being fetched (`sapling-spend.params` / `sapling-output.params`).
    pub file: String,
    /// Bytes received so far in this call.
    pub done_bytes: i64,
    /// Bytes this call fetches.
    pub total_bytes: i64,
    /// The last event: both files verified and in place.
    pub finished: bool,
    /// The last event of a failed download: why (empty otherwise). A failure is reported only
    /// here: flutter_rust_bridge hands a stream function's `Err` to a future the generated Dart
    /// never awaits, so the app would never see it.
    pub error: String,
}

/// The node's dry run of a preview (`ValidateRawTransaction`), of a copy without signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DryRun {
    /// `valid`, as received: always false, as the copy has no signatures. Not to be shown.
    pub valid: bool,
    /// `verdict`.
    pub verdict: String,
    /// `burned`, cents.
    pub burned_cents: i64,
    /// `wouldBeRejected`.
    pub would_be_rejected: bool,
    /// `yedIn`, cents.
    pub yed_in_cents: i64,
    /// `yedOut`, cents.
    pub yed_out_cents: i64,
    /// `gate::accept_preview`: false, and the preview cannot be confirmed. The signatures are
    /// checked at the confirm.
    pub accepted: bool,
}

/// One recipient of a YED send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// `yb…` / `yr…` / `s…`.
    pub address: String,
    /// Cents.
    pub cents: i64,
}

/// A YED send, before confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YedPreview {
    /// Pass to [`send_yed_confirm`].
    pub preview_id: String,
    /// The recipients.
    pub recipients: Vec<Recipient>,
    /// Total cents to the recipients.
    pub total_cents: i64,
    /// The selection stage (`exact`, `single`, `greedy`, `search`).
    pub stage: String,
    /// Number of YED inputs.
    pub yed_inputs: u32,
    /// YED change, cents.
    pub change_cents: i64,
    /// Number of YEC inputs (fee).
    pub yec_inputs: u32,
    /// The network fee, zat (rpcversion 8: the Yellowback size fee, dollars per KB at the attested
    /// price).
    pub fee_zat: i64,
    /// [`YedPreview::fee_zat`] in US cents at the last sync's price (0 when unknown).
    pub fee_usd_cents: i64,
    /// YEC change, zat.
    pub yec_change_zat: i64,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The txid the transaction will have.
    pub txid: String,
    /// The node's dry run on these bytes (the same rule the gate applies at confirm).
    pub dry_run: DryRun,
    /// Set when the fee is unusual (review YEW-REVIEW-4 M2): the text of the separate confirmation
    /// (the fee in YEC, how many times the usual fee for this size it is, that the terms came from
    /// the server; or, when only the server's low YEC price flags it, that price against the
    /// wallet's reference, `terms::PRICE_ONLY_NOTE_PREFIX`). `None`: the normal confirmation.
    pub fee_note: Option<String>,
    /// Set exactly when [`YedPreview::fee_note`] is: pass it as `accept_unusual_fee` to the confirm call
    /// after the user confirmed the fee separately; without it the confirm refuses.
    pub unusual_fee_ack: Option<String>,
    /// The YEC price the server's fee terms rest on, µUSD per YEC (`None`: none reported). Shown in
    /// the preview: the app cannot verify it.
    pub fee_price_micro_usd: Option<i64>,
}

/// The result of a confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendResult {
    /// The txid, display form.
    pub txid: String,
    /// The node's verdict on the broadcast bytes (`ok`), empty on the plain YEC paths (ECC,
    /// Sapling, post-quantum) against a server without Yellowback.
    pub verdict: String,
}

// Debug is written by hand below and redacts `wif` (a private key), so a `{:?}` in a log line or a
// panic never prints it (contrib/semgrep/rules/yew.yaml `yew.keys.secret-type-derives-debug`).
/// [`export_wif`].
#[derive(Clone, PartialEq, Eq)]
pub struct WifExport {
    /// The key's P2PKH address, `yb…` form (35 characters). Once Falcon is in force YED is
    /// received at the key's Falcon holder instead, which has no WIF.
    pub address_ye: String,
    /// The address, `s…` form.
    pub address_s: String,
    /// The WIF (`dumpprivkey` format, D-W-11).
    pub wif: String,
    /// `false` for an imported key.
    pub covered_by_seed: bool,
}

impl std::fmt::Debug for WifExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifExport")
            .field("address_ye", &self.address_ye)
            .field("address_s", &self.address_s)
            .field("wif", &"<redacted>")
            .field("covered_by_seed", &self.covered_by_seed)
            .finish()
    }
}

/// [`validate_address`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressCheck {
    /// Parses for the network.
    pub valid: bool,
    /// `p2pkh` / `p2sh`, `sapling` for a private address (`ys1…` / `ytestsapling1…` /
    /// `yregtestsapling1…`); for the 53-character post-quantum forms (rpcversion 7, D-Q-20):
    /// `pq` (a Falcon YED holder address: valid, it receives YED once Falcon is active),
    /// `pq_owner` (an SLH-DSA vault-owner address: never a payment address, C-10) and `pq_yec`
    /// (`sq…`/`tq…`/`rq…`, D-Q-20: valid, it receives YEC and never YED). The kind is
    /// asset-blind: a `pq` address is refused as a YEC destination and a `pq_yec` one as a YED
    /// destination (the Send screen says so before the preview; the builders refuse too).
    /// Empty when unknown.
    pub kind: String,
    /// The `yb…` form was given.
    pub yellowback_form: bool,
    /// Why it is invalid, empty when valid.
    pub message: String,
}

/// A stage of [`sync_now`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncStage {
    /// Opening the channel.
    Connecting,
    /// `GetLightdInfo` + `GetYellowbackInfo`.
    Probing,
    /// The §3.2 loop.
    Scanning,
    /// The private (Sapling) scan: `percent`, `shielded_height` move.
    ShieldedScanning,
    /// Fetching the memos and status of private transactions.
    ShieldedMemos,
    /// Finished; `tip` and `sync_height` are set.
    Done,
    /// Failed; `message` is set.
    Failed,
}

/// One event of [`sync_now`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncEvent {
    /// The stage.
    pub stage: SyncStage,
    /// A one-line description (or the error on `Failed`).
    pub message: String,
    /// The tip (from `Probing` on).
    pub tip: i64,
    /// The height synced to (`Done`).
    pub sync_height: i64,
    /// Yellowback usable on this server (from `Probing` on).
    pub yellowback_usable: bool,
    /// Overall progress 0..=100 (transparent scan to 10, private scan 10..95, memos, done).
    pub percent: i32,
    /// The height the private wallet is scanned to.
    pub shielded_height: i64,
    /// Private sending is available (scanned to the tip).
    pub shielded_sendable: bool,
    /// On `Done`: why the private sync did not run or failed, empty when it succeeded (the
    /// transparent sync still counts; YED and transparent YEC are unaffected).
    pub shielded_message: String,
    /// On `Done`: the server refused the wallet's post-quantum addresses (a lightwalletd that
    /// cannot index them), so their coins were not looked up this run: the post-quantum balance
    /// is unknown, not 0. Show [`pq_unindexed_note`] (yew#38 review).
    pub pq_unindexed: bool,
    /// On `Done`: the line to show while the history is still to be read once more
    /// ([`crate::sync::HISTORY_UNCHECKED_NOTE`]), else empty.
    pub history_note: String,
    /// On `Done`: the line to show in place of the height synced to while the server is behind
    /// the chain ([`crate::sync::SyncReport::behind_note`]), else empty.
    pub behind_note: String,
}

/// The line a shell shows while [`SyncEvent::pq_unindexed`] is set
/// ([`crate::sync::PQ_UNINDEXED_NOTE`]; the web wallet shows the same text, `web/core-wasm`
/// `SyncResult.pq_note`).
#[frb(sync)]
pub fn pq_unindexed_note() -> String {
    crate::sync::PQ_UNINDEXED_NOTE.to_string()
}

/// [`mint_estimate`]: what the Mint screen shows before anything is signed (plan §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintEstimate {
    /// Cents to mint.
    pub cents: i64,
    /// The lock in blocks.
    pub lock_blocks: u32,
    /// The term class letter (`A`, `B`, `C`).
    pub term_class: String,
    /// `R`, the reference height the two transactions cite.
    pub ref_height: i64,
    /// `R + lockBlocks`: when the owner may redeem.
    pub lock_height: i64,
    /// `lockHeight + GRACE`: when a liquidator may claim.
    pub claim_height: i64,
    /// `R + REF_WINDOW`: the carrier and the MINT expire here.
    pub expiry_height: i64,
    /// `requiredZat` as the node reports it.
    pub required_zat: i64,
    /// The collateral the MINT will lock (rounded as `BuildMint` does).
    pub collateral_zat: i64,
    /// The protocol fee, zat (0 under FEE-0): FEE-1′ (rpcversion 8), the debt's dollars in marginal
    /// bands (1 % to $1,000, 0.5 % to $10,000, 0.1 % above, at least $1) at `pMint`; a redeem of the
    /// vault pays the same dollars again at the same price.
    pub fee_zat: i64,
    /// The protocol fee in US cents (shown even under FEE-0, where it is not paid).
    pub protocol_fee_cents: i64,
    /// The attestor fee, zat (0 under AFEE-0).
    pub attest_fee_zat: i64,
    /// The protocol fee payee (`s…`), empty under FEE-0. The amount is computed locally (FEE-1′);
    /// the payee's eligibility is the node's to judge (audit G-2).
    pub payee: String,
    /// `CARRIER_VALUE`, zat.
    pub carrier_zat: i64,
    /// `TOKEN_VALUE` for the new YED output, zat.
    pub token_zat: i64,
    /// The two network fees, zat: the carrier's flat fee and the MINT's Yellowback size fee
    /// (dollars per KB at the attested price, rpcversion 8).
    pub network_fee_zat: i64,
    /// `MAX_MINT`, cents ($100,000 on every network, D-Q-24).
    pub max_mint_cents: i64,
    /// Everything the two steps need from YEC, zat.
    pub total_zat: i64,
    /// Spendable `YEC` + `FEE_RESERVE`, zat.
    pub available_zat: i64,
    /// `available_zat >= total_zat`.
    pub affordable: bool,
    /// `pMint` at `R`, micro-USD per YEC; `None` when undefined.
    pub p_mint_micro_usd: Option<i64>,
    /// `armed` at `R`.
    pub armed: bool,
    /// The attestor `seq`s the bundle would carry.
    pub bundle_seqs: Vec<u32>,
    /// Set when the fee is unusual (review YEW-REVIEW-4 M2): the text of the separate confirmation
    /// (the fee in YEC, how many times the usual fee for this size it is, that the terms came from
    /// the server; or, when only the server's low YEC price flags it, that price against the
    /// wallet's reference, `terms::PRICE_ONLY_NOTE_PREFIX`). `None`: the normal confirmation.
    pub fee_note: Option<String>,
    /// Set exactly when [`MintEstimate::fee_note`] is: pass it back in `accept_unusual_fee` of
    /// [`MintTerms`] to [`mint_start`] after the separate confirmation; without it the start refuses.
    pub unusual_fee_ack: Option<String>,
    /// The YEC price the server's fee terms rest on, µUSD per YEC (`None`: none reported).
    pub fee_price_micro_usd: Option<i64>,
    /// Where the YEC comes from (beta2 D-3): empty = the public (ECC) balance, `private` = the
    /// private (Sapling) balance, else the own post-quantum address the mint is funded from.
    pub from: String,
    /// The carrier funding transaction's fee, zat (in `network_fee_zat`): the flat fee from the
    /// public balance; from a post-quantum address the size fee of its signatures.
    pub carrier_fee_zat: i64,
    /// Set when the post-quantum carrier fee is unusual: show it beside that fee and confirm it
    /// separately.
    pub carrier_fee_note: Option<String>,
    /// Set exactly when `carrier_fee_note` is: pass it back as
    /// [`MintTerms::accept_unusual_carrier_fee`] after the separate confirmation.
    pub unusual_carrier_fee_ack: Option<String>,
}

/// One `mints` row (plan §5.3, README "the two-step state machine is a table"): a mint or a
/// claim from the moment its carrier is broadcast. `state` is the stored name
/// (`CARRIER_SENT`, `CARRIER_CONFIRMED`, `MAIN_SENT`, `DONE`, `LAPSED`, `SWEEP_SENT`, `SWEPT`,
/// `FAILED`). Heights are judged against `tip`, the last height the wallet synced to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintStatus {
    /// The row id.
    pub mint_id: i64,
    /// `mint` or `claim`.
    pub kind: String,
    /// The stored state name.
    pub state: String,
    /// The tip when the carrier was broadcast.
    pub created_height: i64,
    /// Cents minted (mint) or the debt burned (claim).
    pub cents: i64,
    /// `lockBlocks` (mint).
    pub lock_blocks: u32,
    /// The term class letter.
    pub term_class: String,
    /// `R`.
    pub ref_height: i64,
    /// The vault's `lockHeight`.
    pub lock_height: i64,
    /// The vault's `claimHeight`.
    pub claim_height: i64,
    /// `R + REF_WINDOW`.
    pub expiry_height: i64,
    /// The collateral, zat.
    pub collateral_zat: i64,
    /// The enforcement fee, zat.
    pub fee_zat: i64,
    /// The attestor fee, zat.
    pub attest_fee_zat: i64,
    /// A claim's residual to the vault owner, zat.
    pub residual_zat: i64,
    /// The enforcement fee payee (`s…`), empty under FEE-0.
    pub payee: String,
    /// The attestor fee payee (`s…`), empty under AFEE-0.
    pub attest_payee: String,
    /// The bundle's `seq`s as `"0,1,2"`.
    pub bundle_seqs: String,
    /// The carrier funding txid (display form).
    pub carrier_txid: String,
    /// The MINT / CLAIM txid, empty until `MAIN_SENT`.
    pub main_txid: String,
    /// The sweep txid, empty until `SWEEP_SENT`.
    pub sweep_txid: String,
    /// A claim's vault txid, empty for a mint.
    pub vault_txid: String,
    /// The last synced height the flags below were judged at.
    pub tip: i64,
    /// `CARRIER_SENT`, `CARRIER_CONFIRMED` or `MAIN_SENT`: still moving.
    pub in_progress: bool,
    /// The node would still accept the main transaction (`CheckExpiry` at `tip`).
    pub window_open: bool,
    /// Blocks until the window closes (0 when closed).
    pub blocks_left: i64,
    /// `CARRIER_CONFIRMED` with the window open: [`mint_finish`] may be called.
    pub can_finish: bool,
    /// `LAPSED`: [`mint_sweep`] may be called.
    pub can_sweep: bool,
    /// Why the row failed or lapsed, for the screen.
    pub note: String,
}

/// One own vault as `GetVault` last reported it (the Yellowback screen, plan §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSummary {
    /// The mint txid (the vault outpoint is `txid:0`).
    pub vault_txid: String,
    /// `ACTIVE`, `VOID`, `CLOSED`, `CLAIMED`.
    pub status: String,
    /// The vault owner's post-quantum address (quantum spec §4, §6.2 `ownerAddress`: 53
    /// characters, `yb…`/`yt…`/`yr…`): a vault identifier, **never** a receive address (client
    /// survey C-10). YED and YEC go to the receive addresses.
    pub owner_address: String,
    /// The term class letter.
    pub term_class: String,
    /// Cents minted (the debt).
    pub cents: i64,
    /// Collateral, zat.
    pub collateral_zat: i64,
    /// `lockHeight`.
    pub lock_height: i64,
    /// `claimHeight`.
    pub claim_height: i64,
    /// `mintHeight`.
    pub mint_height: i64,
    /// The last synced height the flags below were judged at.
    pub tip: i64,
    /// `ACTIVE` or `VOID`: still spendable by its owner.
    pub open: bool,
    /// `ACTIVE` and `tip >= ownerHeight`: [`redeem`] builds the owner-path REDEEM. Since the
    /// in-term plan's D-IT-15 that is any height after the mint; before `lockHeight` the redeem
    /// also pays the early-redeem fee ([`VaultSummary::early_redeem`]).
    pub redeemable: bool,
    /// Blocks until the owner's branch opens (`ownerHeight`; 0 once reached).
    pub blocks_until_redeem: i64,
    /// Blocks until `lockHeight`, the end of the term (0 once reached): a redeem before it pays
    /// the early-redeem fee.
    pub blocks_until_term_end: i64,
    /// `ACTIVE` and the next block is below `lockHeight`: a redeem now pays the early-redeem fee
    /// (IT-9).
    pub early_redeem: bool,
    /// The early-redeem fee a redeem now would pay, zat: `earlyRedeemFeeBps[class]` of the debt at
    /// the vault's `pMint` (IT-9′, rpcversion 8) while [`VaultSummary::early_redeem`], else 0 (the
    /// preview's figure is the one signed: it is 0 under FEE-0, which this offline summary cannot know).
    pub early_redeem_fee_zat: i64,
    /// The early-redeem fee in US cents: the debt's share, exact (it no longer moves with the price);
    /// shown beside the debt, and gone at the end of the term (the lockup report's recommendation).
    pub early_redeem_fee_usd_cents: i64,
    /// The class's early-redeem fee rate, bps of the debt (500 / 250 / 100).
    pub early_redeem_fee_bps: i64,
    /// The vault's stored mint price, µUSD per YEC (0 until a sync has read it): every fee of the
    /// vault is struck at it.
    pub p_mint_micro_usd: i64,
    /// The protocol fee a redeem pays, US cents (FEE-1′ of the debt; 0 for a vault that is not ACTIVE).
    pub protocol_fee_cents: i64,
    /// [`VaultSummary::protocol_fee_cents`] in zat at `pMint` (0 when the price is unknown).
    pub protocol_fee_zat: i64,
    /// Claims are judged by the threshold at every height (in-term plan IT-2): always true on this
    /// build (the server's `inTermClaims` is checked at connect).
    pub in_term_claims: bool,
    /// The claim threshold θ, bps (12,500).
    pub claim_threshold_bps: i64,
    /// The claim price at the last sync, micro-USD per YEC (0 when unknown).
    pub claim_price_micro_usd: i64,
    /// `ACTIVE`, not claimable, and the claim price within 25 % above `underwaterAt`
    /// (`WARN_MARGIN_BPS`): the warning before the threshold (IT-8: "your wallet will warn you").
    pub near_threshold: bool,
    /// `VOID`: [`redeem`] releases the collateral without a payload.
    pub releasable: bool,
    /// `claimable` as the node judged it at its tip: anyone may close it now by paying its debt
    /// (in term too, IT-2); redeeming stops it.
    pub claimable: bool,
    /// `underwaterAt`, micro-USD per YEC (0 when undefined): the claimable-at price — below it the
    /// vault's collateral is worth less than θ × its debt at the claim price.
    pub underwater_at_micro_usd: i64,
    /// The last sync's claim price (else `pMint`) is at or below `underwaterAt`.
    pub underwater: bool,
    /// `closeHeight`, 0 while open.
    pub close_height: i64,
    /// `closingTxid`, empty while open — except while a spend of the open vault is pending (a
    /// redeem or release broadcast and not yet confirmed, or one the server reports in its
    /// mempool): then that spend's txid, and `redeemable`, `releasable` and `renewable` are false
    /// (the vault shows "redemption pending"; cf. DigiByte v9.26.7 00136af6).
    pub closing_txid: String,
    /// `voidReason`, empty unless VOID.
    pub void_reason: String,
    /// `lockHeight` as a date (H-9.2): Unix seconds, estimated from the last synced height and
    /// the chain's target spacing (75 s): `now + (lockHeight − tip) · 75`; in the past once
    /// reached.
    pub lock_time_secs: i64,
    /// `claimHeight` as a date, estimated the same way.
    pub claim_time_secs: i64,
    /// Blocks until `claimHeight` (0 once reached).
    pub blocks_until_claim: i64,
    /// `ACTIVE` and `tip >= lockHeight`: the wallet offers **renew** (redeem, then re-mint the
    /// same amount and term in one flow) beside redeem (H-9.2).
    pub renewable: bool,
    /// The lock to re-mint with on renew: the original mint's `lockBlocks` when this wallet
    /// made it, else `lockHeight − mintHeight` clamped into the class (a restored wallet).
    pub renew_lock_blocks: u32,
    /// The persistent warning (H-9.2 as the in-term plan's IT-8 reshapes it): `ACTIVE` and either
    /// claimable now or [`VaultSummary::near_threshold`]. With in-term claims the danger is the
    /// threshold, not a height. No sunset warning (upgrade plan §7).
    pub claim_warning: bool,
    /// `ACTIVE` and `tip >= appHeight`: the claim branch is open (from the block after the mint
    /// since IT-1); RED-4's threshold decides a claim.
    pub claim_open: bool,
    /// `CLAIMING` (the vault upgrade, U-23): a liquidator moved the collateral into a claim
    /// intent; one attestor may still cancel it until it is released after the claim delay.
    /// The owner's RED-5 residual, if any, is a [`ClaimIntent`] of role `residual`.
    pub claiming: bool,
    /// `REOPENED`: an attestor cancelled the claim and the vault lives on at `closing_txid`
    /// (U-24), the same position at a new outpoint (shown there; this row is history).
    pub reopened: bool,
    /// `cancelCount` (the per-vault cancel limit, CAN-2): the claims of this position the
    /// attestor set cancelled that still count (0 at the mint; it survives every re-creation).
    pub cancel_count: i64,
    /// `cancelsRequired`: how many attestors must sign together to cancel a claim of this vault
    /// that confirms in the next block (1, one more for each recent cancel, at most 4; regtest 3).
    /// 0 = not yet synced.
    pub cancels_required: i64,
    /// `cancelQuietUntil`: from this height the count starts again from one; 0 when the vault was
    /// never cancelled.
    pub cancel_quiet_until: i64,
    /// Blocks until `cancel_quiet_until` (0 once reached, or never cancelled).
    pub blocks_until_quiet_end: i64,
    /// `heldResiduals` (CAN-3): how many of the owner's leftovers (the residual intents of
    /// cancelled claims) this vault holds.
    pub held_residuals: i64,
    /// Why those leftovers cannot be released now (empty when none is held, or when the release
    /// may pass): release needs the vault closed, or past its quiet period and not claimable.
    pub held_reason: String,
}

/// A claim intent paying this wallet (the vault upgrade, U-15, U-23, U-24): the claimant's
/// intent of a claim it made, or the owner's RED-5 residual intent of a claimed own vault.
/// Released after the claim delay by [`release_preview`] / [`release_confirm`] (no signature
/// on the intent: anyone may release it, the wallet just does it first), unless an attestor
/// cancelled the claim first (a claimant intent only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimIntent {
    /// The intent outpoint, `txid:n`.
    pub intent: String,
    /// The claimed vault's txid.
    pub vault_txid: String,
    /// `claimant` (a claim this wallet made) or `residual` (its own vault's residual).
    pub role: String,
    /// The intent's value, zat (what the release pays).
    pub value_zat: i64,
    /// `PENDING`, `RELEASING`, `RELEASED`, `CANCELLED` or `SWEPT` (a residual's post-quantum
    /// coin moved to the wallet).
    pub state: String,
    /// The height the claim confirmed at, 0 while unconfirmed.
    pub height: i64,
    /// The first height the release can be mined at (0 while unconfirmed).
    pub release_height: i64,
    /// Blocks until then (0 once reached).
    pub blocks_until_release: i64,
    /// The release can be built now — or, with [`ClaimIntent::pq_move`], the move.
    pub releasable: bool,
    /// The residual was released to the vault owner's post-quantum key (quantum spec F-3) and
    /// [`release_preview`] now builds the move of that coin into the wallet (one ~8 KB
    /// post-quantum spend; its size-priced fee comes out of the coin).
    pub pq_move: bool,
    /// The attestor set cancelled the claim: the collateral went back into the vault and the
    /// claim's burn came back as YED to [`ClaimIntent::refund_address`] (CAN-1, U-24 revised); the
    /// claim's YEC fees did not.
    pub cancelled: bool,
    /// CAN-1, a claim this wallet made: the YED a cancel re-issues, cents (the claim's whole burn;
    /// 0 when unknown or for a residual).
    pub refund_cents: i64,
    /// Where it goes: the YED address (P2PKH `y…` or 53-character Falcon holder) of the token the
    /// claim spent at its lowest-index YED input — the node's `refundHolder`. Empty when unknown.
    pub refund_address: String,
    /// [`ClaimIntent::refund_address`] is one of this wallet's own addresses.
    pub refund_own: bool,
    /// The release date estimate (Unix seconds; `now + (releaseHeight − tip) · 75`).
    pub release_time_secs: i64,
    /// A residual of a cancelled claim that the vault now holds (CAN-3): the node refuses its
    /// release until the vault is closed, or past its quiet period and not claimable.
    pub held: bool,
    /// Why it is held now (empty unless [`ClaimIntent::held`]); the text to show.
    pub held_reason: String,
    /// The release (or the transaction that spent it), empty until known.
    pub spend_txid: String,
    /// What to tell the user.
    pub note: String,
}

/// [`release_preview`]: the signed RELEASE (or post-quantum move) waiting for [`release_confirm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePreview {
    /// Pass to [`release_confirm`].
    pub preview_id: String,
    /// `release`, or `pq_move` (a released residual's post-quantum coin, or any own
    /// post-quantum coin of [`Balances::pq_coins`], into the wallet).
    pub kind: String,
    /// The intent released (or the post-quantum coin moved), `txid:n`.
    pub intent: String,
    /// What the recipient receives, zat.
    pub value_zat: i64,
    /// The address it pays: an own `s…` key, or (a residual's release) the vault owner's
    /// 53-character post-quantum address.
    pub recipient_address: String,
    /// The network fee, zat: from the wallet's YEC (a release), or out of the coin, priced by
    /// size (a move: `max(1,000, pqfeerate × size)`).
    pub fee_zat: i64,
    /// The txid the broadcast will have.
    pub txid: String,
    /// Set when the fee is unusual (review YEW-REVIEW-4 M2): the text of the separate confirmation
    /// (the fee in YEC, how many times the usual fee for this size it is, that the terms came from
    /// the server; or, when only the server's low YEC price flags it, that price against the
    /// wallet's reference, `terms::PRICE_ONLY_NOTE_PREFIX`). `None`: the normal confirmation.
    pub fee_note: Option<String>,
    /// Set exactly when [`ReleasePreview::fee_note`] is: pass it as `accept_unusual_fee` to the confirm call
    /// after the user confirmed the fee separately; without it the confirm refuses.
    pub unusual_fee_ack: Option<String>,
    /// The YEC price the server's fee terms rest on, µUSD per YEC (`None`: none reported). Shown in
    /// the preview: the app cannot verify it.
    pub fee_price_micro_usd: Option<i64>,
}

/// The result of [`release_confirm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseResult {
    /// The txid, display form.
    pub txid: String,
    /// The node's verdict on the broadcast bytes.
    pub verdict: String,
    /// What it pays, zat.
    pub value_zat: i64,
}

/// Whether a mint can be made now (hardening H-1, H-5; the Mint screen's gate): read from
/// `GetYellowbackInfo.mintRequiresArmed`, `GetPrice.armed` and `GetStats.mintableClasses`,
/// with the server's parameter set checked against the network's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintAvailability {
    /// No reason blocks a mint.
    pub allowed: bool,
    /// Why not (empty when `allowed`), the text to show.
    pub reason: String,
    /// `MINT_REQUIRES_ARMED`.
    pub mint_requires_armed: bool,
    /// The price is armed at the index tip.
    pub armed: bool,
    /// The attestation status at the tip.
    pub attest_status: String,
    /// The term classes a mint can use now (empty = none).
    pub mintable_classes: Vec<String>,
    /// The term classes this network enables (H-5: `A` alone on mainnet and testnet).
    pub enabled_classes: Vec<String>,
    /// The halts in force (`GetStats.haltMask`).
    pub halts: Vec<String>,
}

/// The bounds a claim was confirmed with (H-9.3; `yed_claim`'s `maxBurnCents` / `minOutZat`):
/// from the [`ClaimableItem`] the user saw. The core refuses before signing when the server's
/// numbers would burn more or pay less.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimTerms {
    /// `ClaimableItem::cents`.
    pub max_burn_cents: i64,
    /// `ClaimableItem::claimant_zat`.
    pub min_out_zat: i64,
    /// `ClaimableItem::unusual_fee_ack` when the user confirmed the unusual fee separately.
    pub accept_unusual_fee: Option<String>,
}

/// One `ListClaimable` row (the liquidator persona, plan §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimableItem {
    /// The vault's mint txid.
    pub vault_txid: String,
    /// The owner's post-quantum address as the server reports it (`ownerAddress`, 53
    /// characters on rpcversion 7): it names the vault, never a payment address.
    pub owner_address: String,
    /// The debt to burn, cents (the wallet must hold at least this).
    pub cents: i64,
    /// The collateral, zat.
    pub collateral_zat: i64,
    /// `claimHeight`.
    pub claim_height: i64,
    /// `a` (underwater at `pClaim`) or `b` (notice + emergency price).
    pub claim_path: String,
    /// `pClaim` at the node's tip, micro-USD per YEC.
    pub p_claim_micro_usd: i64,
    /// The protocol fee, zat: FEE-1′ of the debt at the vault's `pMint` (rpcversion 8).
    pub fee_zat: i64,
    /// The protocol fee, US cents.
    pub protocol_fee_cents: i64,
    /// The vault's stored mint price, µUSD per YEC.
    pub p_mint_micro_usd: i64,
    /// The attestor fee, zat.
    pub attest_fee_zat: i64,
    /// RED-5's residual to the owner, zat.
    pub residual_zat: i64,
    /// What the claimant keeps, zat.
    pub claimant_zat: i64,
    /// The enforcement fee payee (`s…`), empty under FEE-0.
    pub payee: String,
    /// rpcversion 6 (in-term IT-7): a claim of this vault would be accepted now. A `false` row is
    /// listed (its claim branch is open) but above θ: [`claim`] refuses it.
    pub claimable: bool,
    /// The claimable-at price (`underwaterAt`), micro-USD per YEC.
    pub underwater_at_micro_usd: i64,
    /// `lockHeight`.
    pub lock_height: i64,
    /// The vault is still in its term (a claim now is a claim in term).
    pub in_term: bool,
    /// CAN-2 (`yed_listclaimable`): how many attestors must sign together to cancel a claim of
    /// this vault confirmed in the next block (1 for a vault not cancelled lately; 0 from a node
    /// that does not say).
    pub cancels_required: i64,
    /// The vault's recent (counted) cancels.
    pub cancel_count: i64,
    /// From this height a cancel needs one attestor again; 0 when never cancelled.
    pub cancel_quiet_until: i64,
    /// Set when the fee is unusual (review YEW-REVIEW-4 M2): the text of the separate confirmation
    /// (the fee in YEC, how many times the usual fee for this size it is, that the terms came from
    /// the server; or, when only the server's low YEC price flags it, that price against the
    /// wallet's reference, `terms::PRICE_ONLY_NOTE_PREFIX`). `None`: the normal confirmation.
    pub fee_note: Option<String>,
    /// Set exactly when [`ClaimableItem::fee_note`] is: pass it back in `accept_unusual_fee` of
    /// [`ClaimTerms`] to [`claim`] after the separate confirmation; without it the start refuses.
    pub unusual_fee_ack: Option<String>,
    /// The YEC price the server's fee terms rest on, µUSD per YEC (`None`: none reported).
    pub fee_price_micro_usd: Option<i64>,
}

/// The terms of a [`MintEstimate`] the user confirmed, passed back to [`mint_start`] so the
/// server's second answer may not differ from what was shown (audit G-2). They must equal the
/// estimate the core issued for the same amount, lock and `from`, field for field: the start uses
/// the core's copy and only the acknowledgement tokens from here (review YEW-REVIEW-10 L2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintTerms {
    /// `MintEstimate::collateral_zat`.
    pub collateral_zat: i64,
    /// `MintEstimate::fee_zat`.
    pub fee_zat: i64,
    /// `MintEstimate::payee`.
    pub payee: String,
    /// `MintEstimate::term_class`.
    pub term_class: String,
    /// `MintEstimate::unusual_fee_ack` when the user confirmed the unusual fee separately.
    pub accept_unusual_fee: Option<String>,
    /// `MintEstimate::from` (beta2 D-3): empty = the public balance, `private` = the private
    /// balance (proven at start: [`ErrorKind::ParamsMissing`] without the parameters).
    pub from: String,
    /// `MintEstimate::carrier_fee_zat`: the carrier funding may not pay more.
    pub carrier_fee_zat: i64,
    /// `MintEstimate::unusual_carrier_fee_ack` when the user confirmed it separately.
    pub accept_unusual_carrier_fee: Option<String>,
    /// From the private balance: the user's go-ahead to fetch, from the server, note
    /// transactions the wallet does not hold yet ([`ErrorKind::NoteLookupNeeded`]).
    pub allow_note_lookup: bool,
}

/// [`MintEstimate::from`] / [`MintTerms::from`] naming the private (Sapling) balance.
pub(crate) const MINT_FROM_PRIVATE: &str = "private";

/// The mint source an estimate or a start names: empty = the public (ECC) balance,
/// [`MINT_FROM_PRIVATE`] = the private (Sapling) balance, else one of the wallet's post-quantum
/// addresses holding plain YEC.
fn mint_source_of(
    network: params::Network,
    from: &str,
) -> Result<crate::build::mint::MintSource, YewError> {
    let from = from.trim();
    if from.is_empty() {
        return Ok(crate::build::mint::MintSource::Ecc);
    }
    if from == MINT_FROM_PRIVATE {
        return Ok(crate::build::mint::MintSource::Sapling);
    }
    let id = keys::parse_pq_yec_address(network, from).map_err(|_| {
        YewError::new(
            ErrorKind::Input,
            "Fund the mint from your public balance, your private balance or one of your post-quantum (sqf…/sqs…) addresses.",
        )
    })?;
    // refused here, before an estimate is made of it
    crate::build::mint::no_bonsai_source(&id)
        .map_err(|e| YewError::new(ErrorKind::Input, e.to_string()))?;
    Ok(crate::build::mint::MintSource::Pq(id))
}

/// [`redeem_preview`]: the signed REDEEM (or VOID release) waiting for [`redeem_confirm`]
/// (audit G-2): everything the Vault screen shows before the slider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemPreview {
    /// Pass to [`redeem_confirm`].
    pub preview_id: String,
    /// The vault's mint txid.
    pub vault_txid: String,
    /// `redeem` (ACTIVE) or `release` (VOID).
    pub kind: String,
    /// Cents burned (the debt plus any sub-dollar remainder).
    pub burn_cents: i64,
    /// The sub-dollar remainder burned on top of the debt.
    pub extra_burn_cents: i64,
    /// YED change, cents.
    pub change_cents: i64,
    /// YED inputs spent.
    pub yed_inputs: u32,
    /// What the fee output pays, zat: the protocol fee (FEE-1′, computed locally) plus the
    /// early-redeem fee.
    pub fee_zat: i64,
    /// The protocol fee alone (FEE-1′ of the debt at the vault's `pMint`), zat.
    pub protocol_fee_zat: i64,
    /// The protocol fee, US cents (rpcversion 8: the same dollars the mint paid).
    pub protocol_fee_cents: i64,
    /// The vault's stored mint price, µUSD per YEC: the price both fees are struck at.
    pub p_mint_micro_usd: i64,
    /// The early-redeem fee within `fee_zat` (IT-9′, of the debt): due when the redeem confirms
    /// before `lockHeight`, 0 otherwise and under FEE-0. Shown before the slider.
    pub early_redeem_fee_zat: i64,
    /// [`RedeemPreview::early_redeem_fee_zat`] in US cents: the debt's share, exact (0 when none).
    pub early_redeem_fee_usd_cents: i64,
    /// The vault's `lockHeight` (the end of the term).
    pub lock_height: i64,
    /// The enforcement fee payee (`s…`), empty under FEE-0.
    pub payee: String,
    /// The network fee taken from the collateral, zat: the Yellowback size fee of the ~8 KB
    /// post-quantum owner spend (dollars per KB at the attested price, rpcversion 8).
    pub network_fee_zat: i64,
    /// [`RedeemPreview::network_fee_zat`] in US cents at the last sync's price (0 when unknown).
    pub network_fee_usd_cents: i64,
    /// The collateral returned, zat.
    pub collateral_zat: i64,
    /// The own address it returns to.
    pub collateral_address: String,
    /// `nLockTime` (= the V's `ownerHeight`).
    pub lock_time: i64,
    /// `nExpiryHeight`.
    pub expiry_height: i64,
    /// The txid the broadcast will have.
    pub txid: String,
}

/// The result of [`redeem`]: the REDEEM (or the release of a VOID vault) was broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemResult {
    /// The txid, display form.
    pub txid: String,
    /// The node's verdict on the broadcast bytes.
    pub verdict: String,
    /// `redeem` (ACTIVE) or `release` (VOID).
    pub kind: String,
    /// Cents burned (the debt plus any sub-dollar remainder).
    pub burn_cents: i64,
    /// The sub-dollar remainder burned on top of the debt.
    pub extra_burn_cents: i64,
    /// YED change, cents.
    pub change_cents: i64,
    /// The protocol fee plus any early-redeem fee, zat (the fee output).
    pub fee_zat: i64,
    /// The early-redeem fee within `fee_zat` (IT-9′).
    pub early_redeem_fee_zat: i64,
    /// The enforcement fee payee (`s…`), empty under FEE-0.
    pub payee: String,
    /// The collateral returned, zat.
    pub collateral_zat: i64,
    /// The own address it returns to.
    pub collateral_address: String,
    /// `nLockTime` (= the V's `ownerHeight`).
    pub lock_time: i64,
    /// `nExpiryHeight`.
    pub expiry_height: i64,
}

// ---------------------------------------------------------------------------------------------
// The handle
// ---------------------------------------------------------------------------------------------

/// The live connection, built lazily from `Open::server`.
struct Conn {
    compact: CompactClient,
    validator: Validator,
    availability: Availability,
    branch_id: u32,
    tip: u64,
    server_version: String,
    chain_name: String,
}

/// A signed preview waiting for its confirm.
enum Preview {
    Yec(Box<YecSendPlan>),
    Yed(yed_transfer::YedTransferPreview),
    Redeem(crate::build::redeem::RedeemBuild),
    Release(crate::build::release::ReleaseBuild),
    Pq(Box<crate::build::pq_send::PqSendPreview>),
    /// A refused shared send signed again (`build::pq_send::answer_refusal`), under the id of
    /// the refused one: sent only by [`pq_send_confirm_rebuilt`].
    PqRebuilt(Box<crate::build::pq_send::Rebuilt>),
    /// A send from the private balance to a post-quantum address (`build::sapling_pq`).
    SaplingPq(Box<crate::build::sapling_pq::SaplingPqPreview>),
}

/// The open wallet.
struct Open {
    wallet: Wallet,
    server: Server,
    conn: Option<Conn>,
    previews: HashMap<String, Preview>,
    /// The mint estimates the core issued: a start takes its terms from here (review
    /// YEW-REVIEW-10 L2).
    mint_estimates: crate::build::mint::IssuedEstimates,
    /// `<data_dir>/sapling-params`: the proving parameters (S0-2).
    params_dir: PathBuf,
}

/// Ids for private-send previews (their txid exists only after proving).
static PREVIEW_SEQ: AtomicU64 = AtomicU64::new(1);

/// The proving parameters' directory under the app's data directory.
fn params_dir_of(data_dir: &str) -> PathBuf {
    PathBuf::from(data_dir.trim_end_matches('/')).join("sapling-params")
}

/// The single wallet handle.
static WALLET: Mutex<Option<Open>> = Mutex::const_new(None);

/// The private tokio runtime the core's network code runs on.
fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// Run `f` with the open wallet.
fn with_open<T>(f: impl FnOnce(&mut Open) -> Result<T, YewError>) -> Result<T, YewError> {
    runtime().block_on(async {
        let mut guard = WALLET.lock().await;
        let open = guard.as_mut().ok_or_else(YewError::locked)?;
        f(open)
    })
}

/// A future borrowing the open wallet.
type OpenFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, YewError>> + 'a>>;

/// Run an async `f` with the open wallet, on the private runtime.
fn with_open_async<T>(
    f: impl for<'a> FnOnce(&'a mut Open) -> OpenFuture<'a, T>,
) -> Result<T, YewError> {
    runtime().block_on(async {
        let mut guard = WALLET.lock().await;
        let open = guard.as_mut().ok_or_else(YewError::locked)?;
        f(open).await
    })
}

fn wallet_id(w: &Wallet) -> Result<String, YewError> {
    let h = w
        .store
        .meta("primary_hash160")
        .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?
        .unwrap_or_default();
    Ok(format!("yew-{}", &h[..h.len().min(16)]))
}

/// Why a present Yellowback service is not believed on `network`, if it is not: its Falcon
/// activation (`params.pq`) is not the one compiled into this build (mainnet, testnet;
/// `terms::check_falcon_activation`). YED is then hidden as for a server without the service.
fn yellowback_refusal(a: &Availability, network: Network) -> Option<String> {
    let Availability::Present { info, .. } = a else {
        return None;
    };
    let pq = info.params.as_ref()?.pq.as_ref()?;
    crate::build::terms::check_falcon_activation(network, pq)
        .err()
        .map(|e| e.to_string())
}

/// YED may be shown and used: the service is usable ([`Availability::usable`]) and not refused
/// ([`yellowback_refusal`]).
fn yellowback_usable(a: &Availability, network: Network) -> bool {
    a.usable() && yellowback_refusal(a, network).is_none()
}

fn yellowback_status(a: &Availability, network: Network) -> YellowbackStatus {
    match a {
        Availability::Absent => YellowbackStatus {
            present: false,
            usable: false,
            rpcversion: 0,
            enabled: false,
            active: false,
            server_version: String::new(),
            fee_zat: 0,
        },
        Availability::Present {
            info,
            enabled,
            active,
        } => YellowbackStatus {
            present: true,
            usable: yellowback_usable(a, network),
            rpcversion: info.rpcversion,
            enabled: *enabled,
            active: *active,
            server_version: info.server_version.clone(),
            fee_zat: info.params.as_ref().map(|p| p.fee_zat).unwrap_or(0),
        },
    }
}

async fn connect(server: &Server, network: Network) -> Result<Conn, YewError> {
    let channel = server.connect().await?;
    let mut compact = CompactClient::from_channel(channel.clone());
    let info = compact.lightd_info_for(network).await?;
    let tip = compact.latest_height().await?.max(info.block_height);
    let (validator, availability) =
        Validator::detect(YellowbackClient::from_channel(channel)).await?;
    Ok(Conn {
        compact,
        validator,
        availability,
        branch_id: info.branch_id,
        tip,
        server_version: info.version,
        chain_name: info.chain_name,
    })
}

/// Connect if not connected.
async fn ensure_conn(o: &mut Open) -> Result<(), YewError> {
    if o.conn.is_none() {
        let c = connect(&o.server, o.wallet.network).await?;
        // rpcversion 7: the size fee rate and the Falcon activation, for every builder. A bad
        // `params.pq` is not fatal here: the mint/redeem/claim paths re-read and refuse it.
        if let Availability::Present { info, .. } = &c.availability {
            let _ = o.wallet.note_server_params(info.params.as_ref());
        }
        o.conn = Some(c);
    }
    Ok(())
}

impl Open {
    /// Sync (the CLI's `synced`): connect if needed, run the §3.2 loop; on a network error
    /// drop the connection so the next call reconnects.
    async fn sync(&mut self) -> Result<sync::SyncReport, YewError> {
        self.sync_with(None).await
    }

    /// [`Open::sync`], reporting the provenance checks' progress (review YEW-REVIEW-5 L1).
    async fn sync_with(
        &mut self,
        progress: Option<sync::CheckProgress>,
    ) -> Result<sync::SyncReport, YewError> {
        let network = self.wallet.network;
        if self.conn.is_none() {
            self.conn = Some(connect(&self.server, network).await?);
        }
        let conn = self.conn.as_mut().expect("set above");
        let r = sync::sync_with_progress(
            &mut self.wallet,
            &mut conn.compact,
            conn.validator.client_mut(),
            progress,
        )
        .await;
        match r {
            Ok(r) => {
                conn.tip = r.tip;
                conn.branch_id = r.branch_id;
                Ok(r)
            }
            Err(e) => {
                if matches!(e, WalletError::Net(_)) {
                    self.conn = None;
                }
                Err(e.into())
            }
        }
    }

    /// The private (Sapling) sync after [`Open::sync`] (connected): the light client's scan,
    /// then memos and status through YEW's channel. `progress` ticks during the scan.
    async fn sync_shielded(
        &mut self,
        progress: crate::shielded::ProgressFn,
    ) -> Result<ShieldedSyncReport, YewError> {
        ensure_conn(self).await?;
        let Open {
            wallet,
            server,
            conn,
            ..
        } = self;
        let conn = conn.as_mut().expect("connected");
        yec_private::sync_shielded(wallet, server, &mut conn.compact, progress)
            .await
            .map_err(YewError::from)
    }
}

/// `host:port`, `plain` (regtest only) and an optional pinned certificate (PEM; the only trust
/// anchor when set, audit G-4).
fn parse_server(
    server: &str,
    plain: bool,
    ca_pem: Option<String>,
    network: Network,
) -> Result<Server, YewError> {
    if let Some(p) = &ca_pem {
        Server::check_ca_pem(p).map_err(|m| YewError::new(ErrorKind::Input, m))?;
    }
    Ok(Server::parse_for(network, server, plain)
        .map_err(|m| YewError::new(ErrorKind::Input, m))?
        .with_ca_pem(ca_pem))
}

fn open_wallet(
    data_dir: &str,
    network: Network,
    mnemonic: &str,
    passphrase: &str,
    birthday: Option<u64>,
) -> Result<Wallet, YewError> {
    // The app's private directory (`Application Support` on iOS) need not exist yet (W6).
    std::fs::create_dir_all(data_dir)
        .map_err(|e| YewError::new(ErrorKind::Other, format!("data directory {data_dir}: {e}")))?;
    let path = format!(
        "{}/yew-{}.sqlite",
        data_dir.trim_end_matches('/'),
        network.chain_name()
    );
    let words = keys::SecretString::new(mnemonic.split_whitespace().collect::<Vec<_>>().join(" "));
    Wallet::open(&path, network, &words, passphrase, birthday).map_err(|e| match e {
        WalletError::Key(k) => YewError::new(ErrorKind::Input, k.to_string()),
        WalletError::Shielded(ShieldedError::OtherSeed) => YewError::new(
            ErrorKind::Other,
            "wallet file belongs to another seed (private store)",
        ),
        other => YewError::new(ErrorKind::Other, other.to_string()),
    })
}

// ---------------------------------------------------------------------------------------------
// The surface
// ---------------------------------------------------------------------------------------------

/// Bridge initialisation hook: backtraces on panics (which the bridge turns into errors).
/// Not `setup_default_user_utils()`: with the crate's default `log` feature that installs a
/// Trace-level console logger, and every dependency's records (h2 frames, rustls handshakes,
/// hosts) would go to logcat / os_log on a release build (W5 review A-2).
#[frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_backtrace();
}

/// The core's version.
#[frb(sync)]
pub fn core_version() -> String {
    crate::VERSION.to_string()
}

/// A fresh BIP39 English mnemonic of 12 or 24 words (the app stores it in the keystore).
#[frb(sync)]
pub fn generate_seed_words(words: u32) -> Result<String, YewError> {
    keys::generate_mnemonic(words as usize)
        .map_err(|e| YewError::new(ErrorKind::Input, e.to_string()))
}

/// Check a mnemonic without opening anything.
#[frb(sync)]
pub fn check_seed_words(seed_words: String) -> Result<(), YewError> {
    let seed_words = keys::SecretString::new(seed_words);
    let words =
        keys::SecretString::new(seed_words.split_whitespace().collect::<Vec<_>>().join(" "));
    keys::seed_from_mnemonic(&words, "")
        .map(|mut seed| keys::wipe(&mut seed))
        .map_err(|e| YewError::new(ErrorKind::Input, e.to_string()))
}

/// Parse an address for `network` (the Send screen's field check).
#[frb(sync)]
pub fn validate_address(network: NetworkId, address: String) -> AddressCheck {
    if crate::shielded_keys::is_sapling_address(network.to_network(), address.trim()) {
        return AddressCheck {
            valid: true,
            kind: "sapling".into(),
            yellowback_form: false,
            message: String::new(),
        };
    }
    let net = network.to_network();
    if let Ok(id) = keys::parse_pq_address(net, address.trim()) {
        let falcon = id.scheme == crate::pq::SCHEME_FN_DSA_512;
        return AddressCheck {
            valid: falcon,
            kind: if falcon { "pq" } else { "pq_owner" }.into(),
            yellowback_form: true,
            message: if falcon {
                String::new()
            } else {
                keys::KeyError::PqOwnerAddress(address.trim().into()).to_string()
            },
        };
    }
    if keys::parse_pq_yec_address(net, address.trim()).is_ok() {
        return AddressCheck {
            valid: true,
            kind: "pq_yec".into(),
            yellowback_form: false,
            message: String::new(),
        };
    }
    match keys::parse_address(net, address.trim()) {
        Ok(a) => AddressCheck {
            valid: true,
            kind: match a.kind {
                keys::AddressKind::P2pkh(_) => "p2pkh".into(),
                keys::AddressKind::P2sh(_) => "p2sh".into(),
            },
            yellowback_form: a.yellowback_form,
            message: String::new(),
        },
        Err(e) => AddressCheck {
            valid: false,
            kind: String::new(),
            yellowback_form: false,
            message: e.to_string(),
        },
    }
}

/// A default endpoint for a network (`docs/release.md` "Default endpoints"; the mainnet list is
/// empty until the Yellowback lead architect supplies it, plan §8 Q4; testnet has the fast testnet's server).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultEndpoint {
    /// `host:port`.
    pub address: String,
    /// Plain HTTP/2 (regtest only).
    pub plain: bool,
}

/// The default endpoints the app offers for `network`, in order of preference (possibly none).
#[frb(sync)]
pub fn default_servers(network: NetworkId) -> Vec<DefaultEndpoint> {
    crate::net::default_servers(network.to_network())
        .iter()
        .map(|d| DefaultEndpoint {
            address: d.address.to_string(),
            plain: d.plain,
        })
        .collect()
}

/// Probe a server before any wallet is open (Onboarding's default birthday, Settings' server
/// check). Contract rule 1: an unknown `rpcversion` is an error. `ca_pem` pins a certificate
/// (PEM) as the only trust anchor (audit G-4).
pub fn probe_server(
    server: String,
    plain: bool,
    ca_pem: Option<String>,
    network: NetworkId,
) -> Result<ServerProbe, YewError> {
    let network = network.to_network();
    let server = parse_server(&server, plain, ca_pem, network)?;
    runtime().block_on(async {
        let c = connect(&server, network).await?;
        Ok(ServerProbe {
            server_version: c.server_version,
            chain_name: c.chain_name,
            tip: c.tip as i64,
            taddr_support: true,
            yellowback: yellowback_status(&c.availability, network),
        })
    })
}

/// Create (or restore) a wallet and open it. `seed_words` `None` generates a 12-word mnemonic
/// and returns it once in [`Created::seed_words`]. `birthday` `None` = from the first block
/// (pass the server's tip for a new seed). `data_dir` is the app's private directory.
#[allow(clippy::too_many_arguments)]
pub fn create_wallet(
    seed_words: Option<String>,
    passphrase: String,
    birthday: Option<i64>,
    network: NetworkId,
    server: String,
    plain: bool,
    ca_pem: Option<String>,
    data_dir: String,
) -> Result<Created, YewError> {
    let network = network.to_network();
    let server = parse_server(&server, plain, ca_pem, network)?;
    // The bridge's `String`s are wiped when these guards drop (W5 review S-1); the generated
    // mnemonic goes back to the app once, by value, and is the app's to store (D-W-6).
    let passphrase = keys::SecretString::new(passphrase);
    let (words, generated) = match seed_words {
        Some(w) => (keys::SecretString::new(w), None),
        None => {
            let w = keys::generate_mnemonic(12)
                .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?;
            (keys::SecretString::new(w.clone()), Some(w))
        }
    };
    runtime().block_on(async {
        let mut guard = WALLET.lock().await;
        if guard.is_some() {
            return Err(YewError::new(
                ErrorKind::AlreadyOpen,
                "A wallet is already open. Lock it first.",
            ));
        }
        let wallet = open_wallet(
            &data_dir,
            network,
            &words,
            &passphrase,
            birthday.map(|b| b.max(0) as u64),
        )?;
        let id = wallet_id(&wallet)?;
        let primary = wallet.receive_address(false)?;
        // The YED form as `receive_address` gives it: the Falcon holder once TOK-PQ is in force
        // (mainnet and testnet always; regtest once the server's terms are known), never a
        // P2PKH `yb…` a sender's node would refuse as `bad-yed-holder`.
        let address_ye = wallet.yed_receive_address(&primary).0;
        if generated.is_some() {
            // A seed generated here has no history: the private account starts at the tip
            // when no birthday was given (`build::yec_private::sync_shielded`).
            wallet.store.set_meta("new_seed", "1").map_err(store_err)?;
        }
        *guard = Some(Open {
            wallet,
            server,
            conn: None,
            previews: HashMap::new(),
            mint_estimates: Default::default(),
            params_dir: params_dir_of(&data_dir),
        });
        Ok(Created {
            wallet_id: id,
            seed_words: generated,
            address_ye,
        })
    })
}

/// Open an existing wallet with its seed (from the keystore). Returns the wallet id.
pub fn unlock(
    seed_words: String,
    passphrase: String,
    network: NetworkId,
    server: String,
    plain: bool,
    ca_pem: Option<String>,
    data_dir: String,
) -> Result<String, YewError> {
    let network = network.to_network();
    let server = parse_server(&server, plain, ca_pem, network)?;
    let seed_words = keys::SecretString::new(seed_words);
    let passphrase = keys::SecretString::new(passphrase);
    runtime().block_on(async {
        let mut guard = WALLET.lock().await;
        if guard.is_some() {
            return Err(YewError::new(
                ErrorKind::AlreadyOpen,
                "A wallet is already open. Lock it first.",
            ));
        }
        let wallet = open_wallet(&data_dir, network, &seed_words, &passphrase, None)?;
        let id = wallet_id(&wallet)?;
        *guard = Some(Open {
            wallet,
            server,
            conn: None,
            previews: HashMap::new(),
            mint_estimates: Default::default(),
            params_dir: params_dir_of(&data_dir),
        });
        Ok(id)
    })
}

/// Drop the wallet handle, its derived keys, its connection and any preview.
pub fn lock() {
    runtime().block_on(async {
        let mut guard = WALLET.lock().await;
        *guard = None;
    });
}

/// Is a wallet open?
#[frb(sync)]
pub fn is_unlocked() -> bool {
    runtime().block_on(async { WALLET.lock().await.is_some() })
}

/// Change the server of the open wallet (Settings). The next call reconnects.
pub fn set_server(server: String, plain: bool, ca_pem: Option<String>) -> Result<(), YewError> {
    with_open(|o| {
        o.server = parse_server(&server, plain, ca_pem, o.wallet.network)?;
        // review YEW-REVIEW-5 L1: another server may answer what this one did not
        o.wallet.reset_provenance_backoff()?;
        o.conn = None;
        o.previews.clear();
        o.mint_estimates.clear();
        if let Some(sh) = o.wallet.shielded.as_mut() {
            sh.disconnect();
        }
        Ok(())
    })
}

/// Forget the YEC price reports the unusual-fee check compares against (Settings; review
/// YEW-REVIEW-5 M1): for a reference a server poisoned. Until three days have reported again,
/// every fee above 0.1 YEC needs its own confirmation.
pub fn reset_fee_reference() -> Result<(), YewError> {
    with_open(|o| Ok(o.wallet.reset_fee_reference()?))
}

/// Server info, Yellowback info, tip, sync height (connects if needed).
pub fn status() -> Result<Status, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let network = o.wallet.network;
            let server = o.server.clone();
            let birthday = o.wallet.birthday()?;
            let sync_height = o
                .wallet
                .store
                .meta_u64("last_synced_height")
                .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?;
            let addresses = o.wallet.addresses()?.len() as u64;
            let id = wallet_id(&o.wallet)?;
            if let Err(e) = ensure_conn(o).await {
                o.conn = None;
                return Err(e);
            }
            let c = o.conn.as_mut().expect("connected");
            c.tip = c.compact.latest_height().await.unwrap_or(c.tip);
            Ok(Status {
                wallet_id: id,
                network: NetworkId::from_network(network),
                server: format!("{}:{}", server.host, server.port),
                plain: server.plain,
                ca_pinned: server.ca_pem.is_some(),
                server_version: c.server_version.clone(),
                chain_name: c.chain_name.clone(),
                branch_id: format!("{:08x}", c.branch_id),
                tip: c.tip as i64,
                birthday: birthday as i64,
                sync_height: sync_height as i64,
                addresses: addresses as i64,
                yellowback: yellowback_status(&c.availability, network),
                core_version: crate::VERSION.to_string(),
            })
        })
    })
}

/// A reported price as the previews carry it (`None` for none).
fn price_opt(micro_usd: i64) -> Option<i64> {
    (micro_usd > 0).then_some(micro_usd)
}

/// The balances from the store (no network).
pub fn balances() -> Result<Balances, YewError> {
    with_open(|o| {
        let b = o.wallet.balances()?;
        let held = o
            .wallet
            .store
            .utxos()
            .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?
            .iter()
            .filter(|u| u.class == UtxoClass::Held)
            .count() as u64;
        let sync_height = o
            .wallet
            .store
            .meta_u64("last_synced_height")
            .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?;
        let z = match o.wallet.shielded.as_ref() {
            Some(sh) => sh.balance()?,
            None => Default::default(),
        };
        Ok(Balances {
            yec_zat: b.yec_zat,
            yec_reserved_zat: b.yec_reserved_zat,
            yec_pending_zat: b.yec_pending_zat,
            yed_cents: b.yed_cents as i64,
            yed_pending_cents: b.yed_pending_cents as i64,
            price_micro_usd: b.price_micro_usd,
            held_count: held as i64,
            sync_height: sync_height as i64,
            yed_send_min_zat: params::FEE_ZAT + 2 * params::TOKEN_VALUE,
            yec_shielded_zat: z.total_zat as i64,
            yec_shielded_spendable_zat: z.spendable_zat as i64,
            yec_shielded_pending_zat: (z.pending_change_zat + z.pending_incoming_zat) as i64,
            shielded_scanned_height: z.scanned_height as i64,
            shielded_sendable: z.sendable,
            yec_pq_zat: b.yec_pq_zat,
            pq_coins: b
                .pq_coins
                .iter()
                .map(|op| format!("{}:{}", txid_hex(&op.txid), op.n))
                .collect(),
            yec_pq_slh_zat: b
                .yec_pq_by_scheme
                .scheme(crate::pq::SCHEME_SLH_DSA_SHA2_128S),
            yec_pq_falcon_zat: b.yec_pq_by_scheme.scheme(crate::pq::SCHEME_FN_DSA_512),
            yec_pq_bonsai_zat: b.yec_pq_by_scheme.scheme(crate::pq::SCHEME_BONSAI),
            yec_staged_for_mint_zat: crate::build::mint::staged_for_mint_zat(&o.wallet)?,
            yec_multisig_zat: multisig_total(&o.wallet)?,
            yec_pq_total_zat: pq_total_zat(&o.wallet, &b)?,
        })
    })
}

/// The receive address of `kind`. Transparent kinds: the first unused external address
/// (`fresh` marks the current one used first). Shielded: the address last handed out by
/// [`new_shielded_address`], or the default `ys1…` address (`fresh` is ignored; diversified
/// addresses all reach the same account).
pub fn receive_address(kind: ReceiveKind, fresh: bool) -> Result<AddressPair, YewError> {
    with_open(|o| match kind {
        ReceiveKind::Shielded => {
            let index = o
                .wallet
                .store
                .meta_u64("sapling_diversifier")
                .map_err(store_err)?;
            shielded_pair(o, index)
        }
        ReceiveKind::PqBonsai => {
            o.wallet
                .bonsai_usable_after(synced_tip(o)?)
                .map_err(refusal)?;
            let row = o.wallet.receive_address(fresh)?;
            Ok(AddressPair {
                ye: String::new(),
                s: row.address_s.clone(),
                path: format!("m/44'/347'/0'/{}/{} (Bonsai)", row.chain, row.index),
                covered_by_seed: true,
                address: o.wallet.bonsai_address(row.index).map_err(refusal)?,
                kind,
            })
        }
        ReceiveKind::Multisig => {
            let saved = multisig_infos(&o.wallet)?
                .into_iter()
                .rfind(|a| a.saved)
                .ok_or_else(|| {
                    YewError::new(ErrorKind::Refused, MULTISIG_SAVE_FIRST.to_string())
                })?;
            Ok(AddressPair {
                ye: String::new(),
                s: String::new(),
                path: format!("shared address ({} of {})", saved.k, saved.n),
                covered_by_seed: false,
                address: saved.address,
                kind,
            })
        }
        ReceiveKind::PqFalcon | ReceiveKind::PqSlh => {
            let row = o.wallet.receive_address(fresh)?;
            let (id, name) = if kind == ReceiveKind::PqFalcon {
                (
                    o.wallet.falcon_holder_id(&row).ok_or_else(|| {
                        YewError::new(ErrorKind::Other, "this key has no post-quantum pair")
                    })?,
                    "FN-DSA-512",
                )
            } else {
                (o.wallet.pq_owner_id(row.index), "SLH-DSA-SHA2-128s")
            };
            let address = keys::encode_pq_yec(o.wallet.network, &id).ok_or_else(|| {
                YewError::new(ErrorKind::Other, "the scheme has no address version")
            })?;
            Ok(AddressPair {
                ye: String::new(),
                s: row.address_s.clone(),
                path: format!("m/44'/347'/0'/{}/{} ({name})", row.chain, row.index),
                covered_by_seed: true,
                address,
                kind,
            })
        }
        _ => {
            let row = o.wallet.receive_address(fresh)?;
            // TOK-PQ (mainnet and testnet from the first block; regtest from its Falcon height):
            // YED is received by the Falcon holder paired with this key, so the YED form is its
            // 53-character post-quantum address (YED only: YEC goes to the `s…` form).
            let (ye, falcon) = o.wallet.yed_receive_address(&row);
            Ok(AddressPair {
                address: if kind == ReceiveKind::Yed {
                    ye.clone()
                } else {
                    row.address_s.clone()
                },
                kind,
                ye,
                s: row.address_s,
                path: if falcon {
                    format!("m/44'/347'/0'/{}/{} (Falcon holder)", row.chain, row.index)
                } else {
                    format!("m/44'/347'/0'/{}/{}", row.chain, row.index)
                },
                covered_by_seed: true,
            })
        }
    })
}

/// The shielded address at the first valid diversifier index at or after `index`.
fn shielded_pair(o: &Open, index: u64) -> Result<AddressPair, YewError> {
    let sh = o.wallet.shielded()?;
    let (j, address) = if index == 0 {
        sh.default_address()
    } else {
        sh.address_at(index)?
    };
    Ok(AddressPair {
        ye: String::new(),
        s: String::new(),
        path: format!("m/32'/347'/0' diversifier {j}"),
        covered_by_seed: true,
        address,
        kind: ReceiveKind::Shielded,
    })
}

/// A new diversified `ys1…` address of the same private account (Receive → "new address"):
/// unlinkable to the others on chain, received into the same balance. Remembered, so
/// [`receive_address`] with [`ReceiveKind::Shielded`] shows it until the next one.
pub fn new_shielded_address() -> Result<AddressPair, YewError> {
    with_open(|o| {
        let last = o
            .wallet
            .store
            .meta_u64("sapling_diversifier")
            .map_err(store_err)?;
        let start = if last == 0 {
            o.wallet.shielded()?.default_address().0 + 1
        } else {
            last + 1
        };
        let pair = shielded_pair(o, start)?;
        let j: u64 = pair
            .path
            .rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(start);
        o.wallet
            .store
            .set_meta("sapling_diversifier", &j.to_string())
            .map_err(store_err)?;
        Ok(pair)
    })
}

/// Every address of the wallet (Settings → export private key picks one).
pub fn addresses() -> Result<Vec<AddressPair>, YewError> {
    with_open(|o| {
        // TOK-PQ: once Falcon is in force the YED form of an HD key is its Falcon holder (as
        // `receive_address`); the P2PKH `yb…` form is the key's WIF export only
        // (`export_wif`, labelled there). An imported key has no Falcon pair.
        Ok(o.wallet
            .addresses()?
            .into_iter()
            .map(|r| {
                let hd = r.hd_chain().is_some();
                let (ye, holder) = o.wallet.yed_receive_address(&r);
                AddressPair {
                    address: r.address_s.clone(),
                    kind: ReceiveKind::Transparent,
                    path: match (hd, holder) {
                        (true, true) => {
                            format!("m/44'/347'/0'/{}/{} (Falcon holder)", r.chain, r.index)
                        }
                        (true, false) => format!("m/44'/347'/0'/{}/{}", r.chain, r.index),
                        _ => "imported".into(),
                    },
                    ye,
                    s: r.address_s,
                    covered_by_seed: hd,
                }
            })
            .collect())
    })
}

fn history_item(h: &crate::store::HistoryRow) -> HistoryItem {
    let label = if h.label.is_empty() {
        if h.has_payload {
            if h.labelled {
                "payload, not yellowback"
            } else {
                "payload, unlabelled"
            }
        } else if h.yec_delta < 0 {
            "sent YEC"
        } else if h.yec_delta > 0 {
            "received YEC"
        } else {
            ""
        }
        .to_string()
    } else {
        h.label.clone()
    };
    HistoryItem {
        txid: txid_hex(&h.txid),
        height: h.height as i64,
        pending: h.pending,
        yec_delta_zat: h.yec_delta,
        yed_delta_cents: h.yed_delta,
        label,
        verdict: h.verdict.clone(),
        kind: h.kind.clone(),
        has_payload: h.has_payload,
        shielded: h.shielded,
        memo: String::new(),
    }
}

/// The history row of a private transaction (merged into its transparent row when the same
/// transaction also moved transparent funds of this wallet).
fn merge_shielded(rows: &mut Vec<HistoryItem>, z: &crate::shielded::ShieldedTx) {
    let txid = txid_hex(&z.txid);
    if let Some(r) = rows.iter_mut().find(|r| r.txid == txid) {
        r.yec_delta_zat += z.delta_zat;
        r.shielded = true;
        if r.memo.is_empty() {
            r.memo = z.memo.clone();
        }
        if z.height > 0 && r.height == 0 {
            r.height = z.height as i64;
            r.pending = false;
        }
        return;
    }
    rows.push(HistoryItem {
        txid,
        height: z.height as i64,
        pending: z.height == 0,
        yec_delta_zat: z.delta_zat,
        yed_delta_cents: 0,
        label: if z.delta_zat < 0 {
            "sent private YEC"
        } else {
            "received private YEC"
        }
        .into(),
        verdict: String::new(),
        kind: String::new(),
        has_payload: false,
        shielded: true,
        memo: z.memo.clone(),
    });
}

/// One page of history (pending first, then newest first). `page_size` 0 = 50.
pub fn history(page: u32, page_size: u32) -> Result<HistoryPage, YewError> {
    with_open(|o| {
        let all = o
            .wallet
            .store
            .history()
            .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?;
        let size = if page_size == 0 {
            50
        } else {
            page_size as usize
        };
        let mut merged: Vec<HistoryItem> = all.iter().map(history_item).collect();
        if let Some(sh) = o.wallet.shielded.as_mut() {
            for z in sh.history()?.iter().filter(|z| !z.expired) {
                merge_shielded(&mut merged, z);
            }
            // Pending first, then newest first (a stable sort keeps the store's order within).
            merged.sort_by_key(|r| (!r.pending, std::cmp::Reverse(r.height)));
        }
        let total = merged.len() as i64;
        let rows = merged
            .into_iter()
            .skip(page as usize * size)
            .take(size)
            .collect();
        Ok(HistoryPage { rows, page, total })
    })
}

/// Plan a YEC send (after a sync of both pools), funded **privacy first**
/// (`build::yec_private`): a `ys1…` recipient (optionally with a text `memo` of at most 512
/// bytes) from private notes; a transparent recipient from private notes when they cover it
/// (`reveals_shielded` set: the amber line), else from transparent YEC exactly as before.
/// A transparent preview is signed already; a private one is proved and signed at confirm.
/// Nothing is broadcast. Transparent funding takes the coins of one public address; when only
/// several together cover the send the answer is [`ErrorKind::AddressLinkingNeeded`], and the
/// call with `allow_linking` (the user's go-ahead) combines them.
pub fn send_yec_preview(
    to: String,
    zat: i64,
    send_everything: bool,
    allow_linking: bool,
    memo: Option<String>,
) -> Result<YecPreview, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            // The private side is synced too; its failure only matters for a private recipient
            // (a transparent one falls back to transparent funds).
            let shielded = o.sync_shielded(yec_private::no_progress()).await;
            if crate::shielded_keys::is_sapling_address(o.wallet.network, to.trim()) {
                shielded?;
            }
            let plan = yec_private::plan_yec_send(
                &mut o.wallet,
                &to,
                zat,
                send_everything,
                allow_linking,
                memo.as_deref(),
                r.tip,
                r.branch_id,
            )?;
            let out = yec_preview_of(o, &plan, r.yec.1);
            o.previews
                .insert(out.preview_id.clone(), Preview::Yec(Box::new(plan)));
            Ok(out)
        })
    })
}

/// The bridge preview of a planned send or move (`reserved`: the fee reserve before it).
fn yec_preview_of(o: &Open, plan: &YecSendPlan, reserved: i64) -> YecPreview {
    match &plan.funding {
        Funding::Transparent(p) => {
            let txid = txid_hex(&p.txid);
            let reserved_spent: i64 = p
                .inputs
                .iter()
                .filter(|u| u.class == UtxoClass::FeeReserve)
                .map(|u| u.value)
                .sum();
            YecPreview {
                preview_id: txid.clone(),
                to: p.to.clone(),
                amount_zat: p.amount,
                amount_bumped: p.amount_bumped,
                fee_zat: p.fee,
                change_zat: p.change,
                inputs: p.inputs.len() as u32,
                uses_reserve: p.uses_reserve,
                keeps_reserved_zat: reserved - reserved_spent,
                expiry_height: p.expiry_height,
                txid,
                funding: YecFunding::Transparent,
                reveals_shielded: false,
                memo: None,
                params_needed: false,
            }
        }
        Funding::Shielded(p) => YecPreview {
            preview_id: format!("z{}", PREVIEW_SEQ.fetch_add(1, Ordering::SeqCst)),
            to: p.to.clone(),
            amount_zat: p.amount_zat as i64,
            amount_bumped: p.amount_bumped,
            fee_zat: p.fee_zat as i64,
            change_zat: p.change_zat as i64,
            inputs: p.notes,
            uses_reserve: false,
            keeps_reserved_zat: reserved,
            expiry_height: p.expiry_height,
            txid: String::new(),
            funding: YecFunding::Shielded,
            reveals_shielded: plan.reveals_shielded,
            memo: p.memo.clone(),
            params_needed: !sapling_params::status(&o.params_dir).present(),
        },
        Funding::Shield(p) => YecPreview {
            preview_id: format!("z{}", PREVIEW_SEQ.fetch_add(1, Ordering::SeqCst)),
            to: p.to.clone(),
            amount_zat: p.amount,
            amount_bumped: p.amount_bumped,
            fee_zat: p.fee,
            change_zat: p.change,
            inputs: p.inputs.len() as u32,
            uses_reserve: false,
            keeps_reserved_zat: reserved,
            expiry_height: p.expiry_height,
            txid: String::new(),
            funding: YecFunding::Transparent,
            reveals_shielded: false,
            memo: p.memo.clone(),
            params_needed: !sapling_params::status(&o.params_dir).present(),
        },
    }
}

/// The direction of [`move_preview`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveDirection {
    /// Public YEC into the private balance (shield, to the wallet's own `ys1…`).
    ToPrivate,
    /// Private YEC to the wallet's own public `s…` address (unshield; the amount becomes
    /// visible on the chain, `reveals_shielded`).
    ToPublic,
}

/// Plan a move of `amount_zat` (`None`: everything that direction can move, less the fee)
/// between the wallet's own public and private balances, after a sync of both (yew-shielded
/// plan S4, `build::yec_move`). To private spends plain public YEC only, never the fee reserve
/// or anything YED. The preview is the send preview (`to` is the wallet's own address); confirm
/// with [`move_confirm`]. Both directions prove at confirm (`params_needed`). To private takes
/// the coins of one public address unless `allow_linking` (the user's go-ahead after
/// [`ErrorKind::AddressLinkingNeeded`]).
pub fn move_preview(
    direction: MoveDirection,
    amount_zat: Option<i64>,
    allow_linking: bool,
) -> Result<YecPreview, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            // A move always involves the private side: its sync must succeed.
            o.sync_shielded(yec_private::no_progress()).await?;
            let plan = yec_move::plan_move(
                &mut o.wallet,
                match direction {
                    MoveDirection::ToPrivate => yec_move::Direction::ToPrivate,
                    MoveDirection::ToPublic => yec_move::Direction::ToPublic,
                },
                amount_zat,
                allow_linking,
                r.tip,
            )?;
            let out = yec_preview_of(o, &plan, r.yec.1);
            o.previews
                .insert(out.preview_id.clone(), Preview::Yec(Box::new(plan)));
            Ok(out)
        })
    })
}

/// Broadcast a [`move_preview`] (the same gate and bookkeeping as [`send_yec_confirm`]).
pub fn move_confirm(preview_id: String) -> Result<SendResult, YewError> {
    send_yec_confirm(preview_id)
}

/// One of the wallet's own post-quantum addresses holding plain YEC (a send source, beta2 D-8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSource {
    /// The address (`sqf…`/`sqs…`, `tqf…`/`tqs…`, `rqf…`/`rqs…`).
    pub address: String,
    /// The scheme number (1 SLH-DSA-SHA2-128s, 2 FN-DSA-512).
    pub scheme: u8,
    /// The scheme's name, as the node lists it.
    pub scheme_name: String,
    /// Its spendable `PQ_OWNED` YEC, zat (confirmed, not being moved).
    pub balance_zat: i64,
}

/// The wallet's post-quantum addresses that hold spendable plain YEC, largest first (the send
/// screen's source chooser), Bonsai included. Empty on a server that indexes no post-quantum
/// address.
pub fn pq_sources() -> Result<Vec<PqSource>, YewError> {
    with_open(|o| {
        Ok(crate::build::pq_send::pq_balances(&o.wallet)?
            .into_iter()
            .map(|b| PqSource {
                address: b.address,
                scheme: b.scheme,
                scheme_name: keys::pq_scheme_name(b.scheme)
                    .unwrap_or("unknown")
                    .to_string(),
                balance_zat: b.balance,
            })
            .collect())
    })
}

/// A send from a post-quantum address, before confirmation (beta2 D-8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSendPreviewInfo {
    /// Pass to [`pq_send_confirm`].
    pub preview_id: String,
    /// The source address.
    pub from: String,
    /// The source's scheme name (`SLH-DSA-SHA2-128s`, `FN-DSA-512`).
    pub scheme_name: String,
    /// The recipient as given.
    pub to: String,
    /// The amount actually sent, zat.
    pub amount_zat: i64,
    /// The amount was raised by one zat off `TOKEN_VALUE`.
    pub amount_bumped: bool,
    /// The fee, zat: priced on the transaction's size (an SLH-DSA input carries a ~7.9 KB
    /// signature, a Falcon one ~1.6 KB).
    pub fee_zat: i64,
    /// The change back to the source address, zat (D-4).
    pub change_zat: i64,
    /// Number of post-quantum inputs.
    pub inputs: u32,
    /// The signed transaction's size, bytes.
    pub size_bytes: u32,
    /// Milliseconds the signatures took on this device; `None` where the platform cannot
    /// measure it (the browser).
    pub sign_millis: Option<u64>,
    /// Set when the fee is unusual (review YEW-REVIEW-4 M2): the text of the separate confirmation
    /// (the fee in YEC, how many times the usual fee for this size it is, that the terms came from
    /// the server; or, when only the server's low YEC price flags it, that price against the
    /// wallet's reference, `terms::PRICE_ONLY_NOTE_PREFIX`). Show it next to the fee.
    pub fee_note: Option<String>,
    /// Set exactly when [`PqSendPreviewInfo::fee_note`] is: pass it as `accept_unusual_fee` to
    /// [`pq_send_confirm`] after the separate confirmation; without it the confirm refuses.
    pub unusual_fee_ack: Option<String>,
    /// The YEC price the server's fee terms rest on, µUSD per YEC (`None`: none reported).
    pub fee_price_micro_usd: Option<i64>,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The txid the transaction will have.
    pub txid: String,
    /// The send is from the private (Sapling) balance to a post-quantum address
    /// ([`private_pq_send_preview`]): `from` is empty, `scheme_name` is the recipient's,
    /// `inputs` counts the notes spent, `change_zat` goes back to the private balance, and the
    /// amount and the recipient become visible on the chain (beta2 D-5: show the private ->
    /// public notice).
    pub from_private: bool,
}

/// Plan and sign a send of `zat` from the own post-quantum address `from` to `to` (ECC `s…`,
/// post-quantum, or a private `ys1…` address, beta2 item 5: proven here, so it needs the Sapling
/// parameters, [`ErrorKind::ParamsMissing`] otherwise), after a sync (`build::pq_send`, the
/// planner yewd's `z_sendmany` uses). Nothing is broadcast. Refusals carry the node's text.
pub fn pq_send_preview(from: String, to: String, zat: i64) -> Result<PqSendPreviewInfo, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            // beta2 item 5: a private (Sapling) recipient is proven here, so the parameters
            // must be present (download, then preview again)
            let p = if crate::shielded_keys::is_sapling_address(o.wallet.network, to.trim()) {
                if !sapling_params::status(&o.params_dir).present() {
                    return Err(YewError::new(
                        ErrorKind::ParamsMissing,
                        "Private sending needs a one-time download of 52 MB (the Sapling proving parameters).",
                    ));
                }
                let side = crate::build::pq_send::SaplingSide::of(&o.wallet, &o.params_dir)?;
                crate::build::pq_send::build_pq_to_sapling(
                    &o.wallet,
                    &side,
                    &from,
                    &to,
                    zat,
                    r.tip,
                    r.branch_id,
                )?
            } else {
                crate::build::pq_send::build_pq_send(
                    &o.wallet,
                    &from,
                    &to,
                    zat,
                    r.tip,
                    r.branch_id,
                )?
            };
            Ok(pq_preview_info(o, p))
        })
    })
}

/// Automatic funding from post-quantum YEC (UX plan D3a), for when [`send_yec_preview`] finds
/// too little private and legacy YEC: the first own post-quantum address, Falcon, then SLH-DSA,
/// then Bonsai, that holds more than `zat` and pays it with its own fee. `None` when no address
/// holds more than `zat`. Confirm with [`pq_send_confirm`].
pub fn pq_send_preview_auto(to: String, zat: i64) -> Result<Option<PqSendPreviewInfo>, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            let side = if crate::shielded_keys::is_sapling_address(o.wallet.network, to.trim()) {
                if !sapling_params::status(&o.params_dir).present() {
                    return Err(YewError::new(
                        ErrorKind::ParamsMissing,
                        "Private sending needs a one-time download of 52 MB (the Sapling proving parameters).",
                    ));
                }
                Some(crate::build::pq_send::SaplingSide::of(
                    &o.wallet,
                    &o.params_dir,
                )?)
            } else {
                None
            };
            let p = crate::build::pq_send::build_pq_send_automatic(
                &o.wallet,
                side.as_ref(),
                &to,
                zat,
                r.tip,
                r.branch_id,
            )?;
            Ok(p.map(|p| pq_preview_info(o, p)))
        })
    })
}

/// The preview of a post-quantum send, kept under its id for [`pq_send_confirm`].
fn pq_preview_info(o: &mut Open, p: crate::build::pq_send::PqSendPreview) -> PqSendPreviewInfo {
    let out = pq_info(format!("q{}", txid_hex(&p.txid)), &p);
    o.previews
        .insert(out.preview_id.clone(), Preview::Pq(Box::new(p)));
    out
}

/// What the app shows of the post-quantum send `p`, kept under `preview_id`.
fn pq_info(preview_id: String, p: &crate::build::pq_send::PqSendPreview) -> PqSendPreviewInfo {
    PqSendPreviewInfo {
        preview_id,
        from: p.from.clone(),
        scheme_name: keys::pq_scheme_name(p.scheme)
            .unwrap_or("unknown")
            .to_string(),
        to: p.to.clone(),
        amount_zat: p.amount,
        amount_bumped: p.amount_bumped,
        fee_zat: p.fee,
        change_zat: p.change,
        inputs: p.inputs.len() as u32,
        size_bytes: p.raw.len() as u32,
        sign_millis: p.sign_millis,
        fee_note: p.fee_note.clone(),
        unusual_fee_ack: p.fee_guard.ack.clone(),
        fee_price_micro_usd: price_opt(p.fee_guard.reported_price_micro_usd),
        expiry_height: p.expiry_height,
        txid: txid_hex(&p.txid),
        from_private: false,
    }
}

/// A post-quantum send the server refused for its shared signature, signed again with one
/// signature per coin and waiting for its own confirmation ([`ErrorKind::SendRebuilt`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSendRebuiltInfo {
    /// The send as it is now: the same `preview_id`, its own fee, amount, change, size, txid
    /// and, when its fee is unusual, its own `fee_note` and `unusual_fee_ack`.
    pub preview: PqSendPreviewInfo,
    /// The text to show: the server's words, the new fee against the first, every amount that
    /// changed.
    pub notice: String,
    /// The server's own words for the refusal.
    pub refusal: String,
    /// The fee the first preview showed, zat.
    pub first_fee_zat: i64,
    /// The amount the first preview showed, zat.
    pub first_amount_zat: i64,
    /// The change the first preview showed, zat.
    pub first_change_zat: i64,
    /// The number of coins the first preview spent.
    pub first_inputs: u32,
}

/// The rebuilt send kept under `preview_id` after [`pq_send_confirm`] answered
/// [`ErrorKind::SendRebuilt`]: what to show before the second confirmation
/// ([`pq_send_confirm_rebuilt`]). [`ErrorKind::PreviewExpired`] when there is none.
pub fn pq_send_rebuilt(preview_id: String) -> Result<PqSendRebuiltInfo, YewError> {
    with_open(|o| match o.previews.get(&preview_id) {
        Some(Preview::PqRebuilt(r)) => Ok(pq_rebuilt_info(preview_id, r)),
        _ => Err(YewError::new(
            ErrorKind::PreviewExpired,
            "This preview is no longer valid. Start the send again.",
        )),
    })
}

fn pq_rebuilt_info(preview_id: String, r: &crate::build::pq_send::Rebuilt) -> PqSendRebuiltInfo {
    PqSendRebuiltInfo {
        preview: pq_info(preview_id, &r.preview),
        notice: r.notice(),
        refusal: r.refusal.clone(),
        first_fee_zat: r.first.fee,
        first_amount_zat: r.first.amount,
        first_change_zat: r.first.change,
        first_inputs: r.first.inputs as u32,
    }
}

/// One mining reward (a coinbase output) at one of the wallet's own addresses (beta4). Consensus
/// spends it only after 100 blocks and only into a transaction with no transparent output, so
/// it is in no balance and in no ordinary send: it is moved to the private balance at the exact
/// amount ([`reward_move_preview`]) once [`MiningReward::matures_in`] is 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningReward {
    /// The own address that holds it (`s…`, or a post-quantum `sqf…`/`sqs…` form).
    pub address: String,
    /// True for a post-quantum address.
    pub post_quantum: bool,
    /// The coin, `txid:n`.
    pub outpoint: String,
    /// Its value, zat.
    pub value_zat: i64,
    /// The height it was mined at.
    pub height: i64,
    /// Blocks until it can be moved (0: mature, 101 confirmations).
    pub matures_in: i64,
}

/// The wallet's mining rewards, oldest first, as of the last sync (beta4). A reward being moved
/// (an input of an own unconfirmed transaction) is left out.
pub fn mining_rewards() -> Result<Vec<MiningReward>, YewError> {
    with_open(|o| {
        let tip = o
            .wallet
            .store
            .meta_u64("last_synced_height")
            .map_err(|e| YewError::new(ErrorKind::Other, e.to_string()))?;
        Ok(o.wallet
            .spendable_utxos()?
            .into_iter()
            .filter(|u| u.class.is_coinbase())
            .map(|u| MiningReward {
                address: u.address.clone(),
                post_quantum: u.class == UtxoClass::PqCoinbase,
                outpoint: format!("{}:{}", txid_hex(&u.outpoint.txid), u.outpoint.n),
                value_zat: u.value,
                height: u.height as i64,
                matures_in: crate::coins::coinbase_matures_in(u.height, tip) as i64,
            })
            .collect())
    })
}

/// beta4, "Move to Sapling" for the mature mining rewards of the own post-quantum address
/// `from`: all of them (the largest 100), into the wallet's own private (Sapling) address at the
/// exact amount, the coins less the fee, no change (`build::pq_send::build_pq_reward_move`).
/// Proven here: it needs the Sapling parameters ([`ErrorKind::ParamsMissing`] otherwise). Confirm
/// with [`pq_send_confirm`]. Nothing is broadcast.
pub fn reward_move_preview(from: String) -> Result<PqSendPreviewInfo, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            if !sapling_params::status(&o.params_dir).present() {
                return Err(YewError::new(
                    ErrorKind::ParamsMissing,
                    "Moving a mining reward to the private balance needs a one-time download of 52 MB (the Sapling proving parameters).",
                ));
            }
            let side = crate::build::pq_send::SaplingSide::of(&o.wallet, &o.params_dir)?;
            let to = o.wallet.shielded()?.default_address().1;
            let p = crate::build::pq_send::build_pq_reward_move(
                &o.wallet,
                &side,
                &from,
                &to,
                r.tip,
                r.branch_id,
            )?;
            Ok(pq_preview_info(o, p))
        })
    })
}

/// beta4, "Move to Sapling" for the mature mining rewards of the own public (`s…`) address
/// `from`: a shield of exactly the coins less the node's fee, no change
/// (`build::yec_move::plan_reward_shield`). Confirm with [`move_confirm`].
pub fn reward_shield_preview(from: String) -> Result<YecPreview, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            o.sync_shielded(yec_private::no_progress()).await?;
            let plan = yec_move::plan_reward_shield(&o.wallet, &from, r.tip)?;
            let out = yec_preview_of(o, &plan, r.yec.1);
            o.previews
                .insert(out.preview_id.clone(), Preview::Yec(Box::new(plan)));
            Ok(out)
        })
    })
}

/// Plan, prove and authorize a send of `zat` from the private (Sapling) balance to the
/// post-quantum address `to` (`sqf…`/`sqs…` of this network), after a sync of both pools
/// (`build::sapling_pq`; beta2 D-2, D-8). Proven here, so it needs the Sapling parameters
/// ([`ErrorKind::ParamsMissing`] otherwise). The amount and the recipient become visible on the
/// chain (`from_private` set: D-5). Confirm with [`pq_send_confirm`]. Nothing is broadcast.
///
/// The notes' transactions are read from the wallet's own store; one the store lacks is fetched
/// from the server only with `allow_note_lookup` (the user's go-ahead after
/// [`ErrorKind::NoteLookupNeeded`], review YEW-REVIEW-8 M1).
pub fn private_pq_send_preview(
    to: String,
    zat: i64,
    allow_note_lookup: bool,
) -> Result<PqSendPreviewInfo, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            o.sync_shielded(yec_private::no_progress()).await?;
            if !sapling_params::status(&o.params_dir).present() {
                return Err(YewError::new(
                    ErrorKind::ParamsMissing,
                    "Private sending needs a one-time download of 52 MB (the Sapling proving parameters).",
                ));
            }
            let plan = crate::build::sapling_pq::plan_sapling_to_pq(
                &mut o.wallet,
                &to,
                zat,
                r.tip,
                r.branch_id,
            )?;
            // the notes' plaintexts are decrypted again from their transactions (the store keeps
            // `rcm` only, the builder spends ZIP-212 notes by their `rseed`): from the store,
            // the server only with the user's go-ahead (review YEW-REVIEW-8 M1)
            ensure_conn(o).await?;
            let fetched = crate::build::sapling_pq::note_txs(
                &mut o.conn.as_mut().expect("connected").compact,
                o.wallet.shielded()?,
                plan.note_txids(),
                allow_note_lookup,
            )
            .await?;
            let side = crate::build::pq_send::SaplingSide::of(&o.wallet, &o.params_dir)?;
            let p =
                crate::build::sapling_pq::build_sapling_to_pq(&o.wallet, &side, plan, &fetched)?;
            let txid = txid_hex(&p.txid);
            let out = PqSendPreviewInfo {
                preview_id: format!("zq{txid}"),
                from: String::new(),
                scheme_name: keys::pq_scheme_name(p.id.scheme)
                    .unwrap_or("unknown")
                    .to_string(),
                to: p.to.clone(),
                amount_zat: p.amount,
                amount_bumped: p.amount_bumped,
                fee_zat: p.fee,
                change_zat: p.change,
                inputs: p.notes,
                size_bytes: p.raw.len() as u32,
                sign_millis: p.prove_millis,
                fee_note: p.fee_note.clone(),
                unusual_fee_ack: p.fee_guard.ack.clone(),
                fee_price_micro_usd: price_opt(p.fee_guard.reported_price_micro_usd),
                expiry_height: p.expiry_height,
                txid,
                from_private: true,
            };
            o.previews
                .insert(out.preview_id.clone(), Preview::SaplingPq(Box::new(p)));
            Ok(out)
        })
    })
}

/// Broadcast a [`pq_send_preview`] (or a [`private_pq_send_preview`]) through both gate layers (the node's dry run must say `ok,
/// burned 0`; on a server without Yellowback the local layer alone, as an ECC send: the verdict is
/// then empty). A send whose outcome is unknown says
/// `…; status unknown, txid <txid>: check before sending again`. A flagged fee
/// ([`PqSendPreviewInfo::unusual_fee_ack`]) needs that acknowledgement as `accept_unusual_fee`;
/// without it the call refuses and the preview stays. A send the server refuses because it
/// shares one signature is signed again and kept, not sent ([`ErrorKind::SendRebuilt`]); this
/// call never sends such a rebuild: [`pq_send_confirm_rebuilt`] does.
pub fn pq_send_confirm(
    preview_id: String,
    accept_unusual_fee: Option<String>,
) -> Result<SendResult, YewError> {
    with_open_async(|o| {
        Box::pin(pq_confirm(
            o,
            preview_id,
            PqConfirm::First,
            accept_unusual_fee,
        ))
    })
}

/// The second confirmation of a send that was signed again ([`ErrorKind::SendRebuilt`],
/// [`pq_send_rebuilt`]), under the same `preview_id`. `fee_zat` is the fee the user confirmed: it
/// must be the rebuilt send's own ([`PqSendRebuiltInfo::preview`]'s `fee_zat`), else the call
/// refuses with the notice and the preview stays. An unusual fee needs the rebuilt send's own
/// acknowledgement as `accept_unusual_fee`; the first preview's is never taken over. A refusal
/// of this send is final.
pub fn pq_send_confirm_rebuilt(
    preview_id: String,
    fee_zat: i64,
    accept_unusual_fee: Option<String>,
) -> Result<SendResult, YewError> {
    with_open_async(|o| {
        Box::pin(pq_confirm(
            o,
            preview_id,
            PqConfirm::Rebuilt { fee_zat },
            accept_unusual_fee,
        ))
    })
}

/// Which confirmation [`pq_confirm`] runs.
#[derive(Clone, Copy)]
enum PqConfirm {
    /// [`pq_send_confirm`].
    First,
    /// [`pq_send_confirm_rebuilt`], naming the fee.
    Rebuilt { fee_zat: i64 },
}

/// [`pq_send_confirm`] and [`pq_send_confirm_rebuilt`] on the open wallet.
async fn pq_confirm(
    o: &mut Open,
    preview_id: String,
    which: PqConfirm,
    accept_unusual_fee: Option<String>,
) -> Result<SendResult, YewError> {
    use crate::build::{pq_send, terms};
    let expired = || {
        YewError::new(
            ErrorKind::PreviewExpired,
            "This preview is no longer valid. Start the send again.",
        )
    };
    match (o.previews.get(&preview_id), which) {
        (Some(Preview::Pq(p)), PqConfirm::First) => {
            terms::require_ack(&p.fee_guard, accept_unusual_fee.as_deref())?
        }
        (Some(Preview::SaplingPq(p)), PqConfirm::First) => {
            terms::require_ack(&p.fee_guard, accept_unusual_fee.as_deref())?
        }
        // a rebuilt send is never sent by the first confirmation's call
        (Some(Preview::PqRebuilt(r)), PqConfirm::First) => {
            return Err(YewError::new(ErrorKind::SendRebuilt, r.notice()))
        }
        (Some(Preview::PqRebuilt(r)), PqConfirm::Rebuilt { fee_zat }) => {
            pq_send::require_rebuilt_fee(r, Some(fee_zat))
                .map_err(|e| YewError::new(ErrorKind::SendRebuilt, e.to_string()))?;
            terms::require_ack(&r.preview.fee_guard, accept_unusual_fee.as_deref())?
        }
        _ => return Err(expired()),
    }
    if let Some(Preview::SaplingPq(_)) = o.previews.get(&preview_id) {
        let Some(Preview::SaplingPq(p)) = o.previews.remove(&preview_id) else {
            unreachable!("matched above")
        };
        ensure_conn(o).await?;
        let Open { wallet, conn, .. } = o;
        let conn = conn.as_mut().expect("connected");
        let (txid, v) = crate::build::sapling_pq::broadcast(
            wallet,
            &mut conn.compact,
            &mut conn.validator,
            &p,
            accept_unusual_fee.as_deref(),
        )
        .await?;
        return Ok(SendResult {
            txid,
            verdict: v.map(|v| v.verdict).unwrap_or_default(),
        });
    }
    let p = match o.previews.remove(&preview_id) {
        Some(Preview::Pq(p)) => *p,
        Some(Preview::PqRebuilt(r)) => r.preview,
        _ => return Err(expired()),
    };
    ensure_conn(o).await?;
    let Open {
        wallet,
        conn,
        previews,
        params_dir,
        ..
    } = o;
    let conn = conn.as_mut().expect("connected");
    let sent = pq_send::broadcast(
        wallet,
        &mut conn.compact,
        &mut conn.validator,
        &p,
        accept_unusual_fee.as_deref(),
    )
    .await;
    let (txid, v) = match sent {
        Ok(sent) => sent,
        Err(e) => {
            // the tip as the connection last knew it (a sync's, or the server's word at
            // connect): the rebuild's expiry counts from it
            let at = (conn.tip, conn.branch_id);
            return Err(pq_send_refused(
                wallet, params_dir, previews, preview_id, &p, e, at,
            ));
        }
    };
    Ok(SendResult {
        txid,
        verdict: v.map(|v| v.verdict).unwrap_or_default(),
    })
}

/// [`pq_confirm`] after `e`, the broadcast's error for the preview `p` it took
/// (`build::pq_send::answer_refusal`). Only the node's own refusal of a shared signature is
/// answered: the send is built again with one signature per input, at `at` (the tip and the next
/// block's branch), and kept under the same id as a rebuilt send, which only
/// [`pq_send_confirm_rebuilt`] sends; the error is [`ErrorKind::SendRebuilt`] with the notice.
/// Where it cannot be built again the error says so beside the server's words. Any other error
/// passes unchanged and nothing is kept.
fn pq_send_refused(
    wallet: &Wallet,
    params_dir: &std::path::Path,
    previews: &mut HashMap<String, Preview>,
    preview_id: String,
    p: &crate::build::pq_send::PqSendPreview,
    e: WalletError,
    at: (u64, u32),
) -> YewError {
    use crate::build::pq_send::{self, RefusalAnswer};
    let side = match p.path {
        crate::gate::Path::PqToSapling(_) => pq_send::SaplingSide::of(wallet, params_dir).ok(),
        _ => None,
    };
    match pq_send::answer_refusal(wallet, side.as_ref(), p, e, at.0, at.1) {
        RefusalAnswer::Stands(e) => YewError::from(e),
        RefusalAnswer::Rebuilt(r) => {
            let refusal = YewError::new(ErrorKind::SendRebuilt, r.notice());
            previews.insert(preview_id, Preview::PqRebuilt(r));
            refusal
        }
        RefusalAnswer::NotRebuilt { refusal, message } => {
            let mut refusal = YewError::from(refusal);
            refusal.message = message;
            refusal
        }
    }
}

/// Broadcast a YEC preview through the gate (D-W-5). A private send is proved and signed
/// here (seconds), with the proving parameters verified first ([`ErrorKind::ParamsMissing`]
/// when they are not downloaded: the preview stays valid, download, then confirm again).
pub fn send_yec_confirm(preview_id: String) -> Result<SendResult, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let plan = match o.previews.remove(&preview_id) {
                Some(Preview::Yec(p)) => p,
                _ => {
                    return Err(YewError::new(
                        ErrorKind::PreviewExpired,
                        "This preview is no longer valid. Start the send again.",
                    ))
                }
            };
            if plan.funding.needs_params() && !sapling_params::status(&o.params_dir).present() {
                let e = YewError::new(
                    ErrorKind::ParamsMissing,
                    "Private sending needs a one-time download of 52 MB (the Sapling proving parameters).",
                );
                o.previews.insert(preview_id, Preview::Yec(plan));
                return Err(e);
            }
            ensure_conn(o).await?;
            let Open {
                wallet,
                conn,
                params_dir,
                ..
            } = o;
            let conn = conn.as_mut().expect("connected");
            let txid = yec_private::confirm_yec_send(
                wallet,
                &mut conn.compact,
                &mut conn.validator,
                &plan,
                params_dir,
            )
            .await?
            .txid;
            Ok(SendResult {
                txid,
                verdict: match &conn.validator {
                    Validator::Remote(_) => "ok".into(),
                    Validator::Absent => String::new(),
                },
            })
        })
    })
}

/// Where the proving parameters stand on this device (no network).
pub fn params_status() -> Result<ParamsStatus, YewError> {
    let dir = with_open(|o| Ok(o.params_dir.clone()))?;
    Ok(params_status_of(&dir))
}

fn params_status_of(dir: &std::path::Path) -> ParamsStatus {
    let st = sapling_params::status(dir);
    ParamsStatus {
        ready: st.present(),
        verified: st.verified,
        missing_bytes: st.missing_bytes as i64,
        total_bytes: sapling_params::TOTAL_BYTES as i64,
    }
}

/// Download the Sapling proving parameters from `base_url` (`https://host/dir/`; `file://` or a
/// loopback `http://` for tests), or, when `base_url` is empty, from
/// [`sapling_params::DEFAULT_SOURCES`] in order (the next is tried when one fails), into the app's data directory,
/// each file verified against its pinned SHA-256 before it is kept. Progress on `sink`, ending
/// with a `finished` event ([`params_status`] then says `ready`) or, on any failure, an event
/// carrying `error`; the wallet stays usable meanwhile (the download does not hold the wallet).
pub fn download_params(base_url: String, sink: StreamSink<ParamsProgress>) -> Result<(), YewError> {
    download_params_to(base_url, |p| {
        let _ = sink.add(p);
    });
    Ok(())
}

/// [`download_params`] with its events going to `emit`: every outcome is an event, the last one
/// `finished` or carrying `error` (never a returned error, which the app would not see).
fn download_params_to(base_url: String, emit: impl Fn(ParamsProgress) + Send + Sync + Clone) {
    if let Err(e) = download_params_inner(base_url, emit.clone()) {
        emit(ParamsProgress {
            file: String::new(),
            done_bytes: 0,
            total_bytes: 0,
            finished: false,
            error: e.message,
        });
    }
}

fn download_params_inner(
    base_url: String,
    emit: impl Fn(ParamsProgress) + Send + Sync + Clone,
) -> Result<(), YewError> {
    static DOWNLOADING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_guard) = DOWNLOADING.try_lock() else {
        return Err(YewError::new(
            ErrorKind::Refused,
            "The proving parameters are already downloading.",
        ));
    };
    let urls: Vec<String> = if base_url.trim().is_empty() {
        sapling_params::DEFAULT_SOURCES
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        vec![base_url]
    };
    let mut sources = Vec::with_capacity(urls.len());
    for u in &urls {
        sources.push(
            sapling_params::ParamsSource::parse(u)
                .map_err(|e| YewError::new(ErrorKind::Input, e.to_string()))?,
        );
    }
    let dir = with_open(|o| Ok(o.params_dir.clone()))?;
    let mut last_err = String::new();
    let mut done = None;
    for source in &sources {
        let progress = emit.clone();
        match runtime().block_on(sapling_params::download(source, &dir, move |p| {
            progress(ParamsProgress {
                file: p.file.to_string(),
                done_bytes: p.done as i64,
                total_bytes: p.total as i64,
                finished: false,
                error: String::new(),
            });
        })) {
            Ok(st) => {
                done = Some(st);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let st = done.ok_or_else(|| YewError::new(ErrorKind::Network, last_err))?;
    emit(ParamsProgress {
        file: String::new(),
        done_bytes: (sapling_params::TOTAL_BYTES - st.missing_bytes) as i64,
        total_bytes: sapling_params::TOTAL_BYTES as i64,
        finished: true,
        error: String::new(),
    });
    Ok(())
}

/// Build and sign a YED transfer (after a sync) and dry-run it on the node. Nothing is
/// broadcast. With too little YEC for the fee the error is [`ErrorKind::NeedYecForFees`].
pub fn send_yed_preview(recipients: Vec<Recipient>) -> Result<YedPreview, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            let min = params::FEE_ZAT + 2 * params::TOKEN_VALUE;
            if r.yec.0 + r.yec.1 < min {
                return Err(YewError::new(
                    ErrorKind::NeedYecForFees,
                    format!(
                        "You need about {} YEC to send YED. Receive YEC first.",
                        format_yec(min)
                    ),
                ));
            }
            let recips: Vec<(String, u64)> = recipients
                .iter()
                .map(|r| (r.address.clone(), r.cents.max(0) as u64))
                .collect();
            let p = yed_transfer::build_yed_transfer(&o.wallet, &recips, r.tip, r.branch_id)?;
            ensure_conn(o).await?;
            let conn = o.conn.as_mut().expect("connected");
            let yb = conn.validator.client_mut().ok_or_else(|| {
                YewError::new(
                    ErrorKind::YellowbackUnavailable,
                    GateError::YellowbackAbsent.to_string(),
                )
            })?;
            let v = yed_transfer::preview_dry_run(yb, &p).await?;
            let txid = txid_hex(&p.txid);
            let out = YedPreview {
                preview_id: txid.clone(),
                recipients,
                total_cents: recips.iter().map(|r| r.1 as i64).sum(),
                stage: p.stage.name().into(),
                yed_inputs: p.yed_inputs.len() as u32,
                change_cents: p.change_cents as i64,
                yec_inputs: p.yec_inputs.len() as u32,
                fee_zat: p.fee,
                fee_usd_cents: crate::params::zat_to_usd_cents(
                    p.fee,
                    r.price_micro_usd.unwrap_or(0),
                ),
                yec_change_zat: p.yec_change,
                expiry_height: p.expiry_height,
                txid: txid.clone(),
                dry_run: DryRun {
                    valid: v.valid,
                    verdict: v.verdict.clone(),
                    burned_cents: v.burned,
                    would_be_rejected: v.would_be_rejected,
                    yed_in_cents: v.yed_in,
                    yed_out_cents: v.yed_out,
                    accepted: crate::gate::accept_preview(&v),
                },
                fee_note: p.fee_guard.note.clone(),
                unusual_fee_ack: p.fee_guard.ack.clone(),
                fee_price_micro_usd: price_opt(p.fee_guard.reported_price_micro_usd),
            };
            // a refused preview cannot be confirmed, nor the same one from before (it has the same id):
            // its coins would be held for nothing
            if out.dry_run.accepted {
                o.previews.insert(txid, Preview::Yed(p));
            } else {
                o.previews.remove(&txid);
            }
            Ok(out)
        })
    })
}

/// Broadcast a YED preview through the gate (D-W-5): both layers again on the same bytes. A
/// preview whose fee is flagged ([`YedPreview::unusual_fee_ack`]) is confirmed only with that
/// acknowledgement as `accept_unusual_fee`; without it the call refuses and the preview stays.
pub fn send_yed_confirm(
    preview_id: String,
    accept_unusual_fee: Option<String>,
) -> Result<SendResult, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            if let Some(Preview::Yed(p)) = o.previews.get(&preview_id) {
                crate::build::terms::require_ack(&p.fee_guard, accept_unusual_fee.as_deref())?;
            }
            let p = match o.previews.remove(&preview_id) {
                Some(Preview::Yed(p)) => p,
                _ => {
                    return Err(YewError::new(
                        ErrorKind::PreviewExpired,
                        "This preview is no longer valid. Start the send again.",
                    ))
                }
            };
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let (txid, v) = yed_transfer::broadcast(
                wallet,
                &mut conn.compact,
                &mut conn.validator,
                &p,
                accept_unusual_fee.as_deref(),
            )
            .await?;
            Ok(SendResult {
                txid,
                verdict: v.verdict,
            })
        })
    })
}

/// Export the WIF of an own address (D-W-11). The app shows the warning: YEC **and** YED on
/// this address move with the key.
pub fn export_wif(address: String) -> Result<WifExport, YewError> {
    with_open(|o| {
        let row = o.wallet.row_for_address(&address)?.ok_or_else(|| {
            YewError::new(
                ErrorKind::Input,
                format!("{address} is not an address of this wallet"),
            )
        })?;
        let wif = o.wallet.export_wif(&address)?;
        Ok(WifExport {
            address_ye: row.address_ye.clone(),
            address_s: row.address_s.clone(),
            wif,
            covered_by_seed: row.hd_chain().is_some(),
        })
    })
}

/// Import a WIF (from YecWallet / `dumpprivkey`) as a key outside the HD tree (D-W-11).
/// `birthday` (the height to rescan from) lowers the wallet's scan floor so the next sync
/// finds the key's history. The key is not covered by the seed backup.
pub fn import_wif(wif: String, birthday: Option<i64>) -> Result<AddressPair, YewError> {
    let wif = keys::SecretString::new(wif);
    with_open(|o| {
        let row = o.wallet.import_wif(wif.trim())?;
        if let Some(b) = birthday {
            let b = b.max(0) as u64;
            let store = &o.wallet.store;
            let err = |e: crate::store::StoreError| YewError::new(ErrorKind::Other, e.to_string());
            let scanned = store.meta_u64("scanned_height").map_err(err)?;
            if scanned > 0 && b.saturating_sub(1) < scanned {
                store
                    .set_meta("scanned_height", &b.saturating_sub(1).to_string())
                    .map_err(err)?;
            }
            let wallet_birthday = store.meta_u64("birthday").map_err(err)?;
            if b < wallet_birthday {
                store.set_meta("birthday", &b.to_string()).map_err(err)?;
            }
        }
        Ok(AddressPair {
            address: row.address_s.clone(),
            kind: ReceiveKind::Transparent,
            ye: row.address_ye,
            s: row.address_s,
            path: "imported".into(),
            covered_by_seed: false,
        })
    })
}

/// Sync now, reporting progress on `sink` (Dart: a `Stream<SyncEvent>`), ending with `Done`
/// or `Failed`: the transparent sync (addresses, YED) and then the private (Sapling) scan, as
/// one progress (`percent`). A failed private sync does not fail the call: `Done` carries it
/// in `shielded_message` (transparent YEC and YED are synced either way). A failure is the
/// `Failed` event, never the returned error (which the generated Dart does not await).
pub fn sync_now(sink: StreamSink<SyncEvent>) -> Result<(), YewError> {
    let emit = |e: SyncEvent| {
        let _ = sink.add(e);
    };
    let event = |stage, message: String, tip: i64, percent: i32| SyncEvent {
        stage,
        message,
        tip,
        sync_height: 0,
        yellowback_usable: false,
        percent,
        shielded_height: 0,
        shielded_sendable: false,
        shielded_message: String::new(),
        pq_unindexed: false,
        history_note: String::new(),
        behind_note: String::new(),
    };
    let inner = sink.clone();
    type Both = (sync::SyncReport, Result<ShieldedSyncReport, YewError>);
    let result: Result<Both, YewError> = with_open_async(|o| {
        Box::pin(async move {
            let emit = |e: SyncEvent| {
                let _ = inner.add(e);
            };
            emit(event(
                SyncStage::Connecting,
                format!("Connecting to {}:{}", o.server.host, o.server.port),
                0,
                0,
            ));
            let network = o.wallet.network;
            if o.conn.is_none() {
                o.conn = Some(connect(&o.server, network).await?);
            }
            let (tip, usable, refused) = {
                let c = o.conn.as_ref().expect("set above");
                let refused = yellowback_refusal(&c.availability, network);
                (
                    c.tip as i64,
                    c.availability.usable() && refused.is_none(),
                    refused,
                )
            };
            emit(SyncEvent {
                yellowback_usable: usable,
                ..event(
                    SyncStage::Probing,
                    match refused {
                        Some(why) => format!("Yellowback service refused, YED hidden: {why}"),
                        None if usable => "Yellowback service present".into(),
                        None => "No usable Yellowback service: YED hidden".into(),
                    },
                    tip,
                    2,
                )
            });
            emit(SyncEvent {
                yellowback_usable: usable,
                ..event(SyncStage::Scanning, "Scanning addresses".into(), tip, 5)
            });
            // review YEW-REVIEW-5 L1: the provenance checks (one GetTransaction per creating
            // transaction, four at a time) report through the same stream
            let check_sink = inner.clone();
            let checking: sync::CheckProgress = Arc::new(move |done: usize, total: usize| {
                let _ = check_sink.add(SyncEvent {
                    stage: SyncStage::Scanning,
                    message: format!("Checking where your coins came from: {done} of {total}"),
                    tip,
                    sync_height: 0,
                    yellowback_usable: usable,
                    percent: 5 + (done * 4 / total.max(1)) as i32,
                    shielded_height: 0,
                    shielded_sendable: false,
                    shielded_message: String::new(),
                    pq_unindexed: false,
                    history_note: String::new(),
                    behind_note: String::new(),
                });
            });
            let r = o.sync_with(Some(checking)).await?;
            emit(SyncEvent {
                yellowback_usable: r.yellowback,
                ..event(
                    SyncStage::ShieldedScanning,
                    "Scanning private notes".into(),
                    r.tip as i64,
                    10,
                )
            });
            let tick_sink = inner.clone();
            let usable = r.yellowback;
            let tip = r.tip as i64;
            let progress: crate::shielded::ProgressFn = Arc::new(move |p: ShieldedProgress| {
                let (stage, message, percent) = if p.enhancing {
                    (
                        SyncStage::ShieldedMemos,
                        "Reading private memos".to_string(),
                        97,
                    )
                } else {
                    (
                        SyncStage::ShieldedScanning,
                        format!(
                            "Scanning private notes: {}% (block {} of {}); sending available at 100%",
                            p.percent, p.scanned_height, p.tip_height
                        ),
                        10 + (p.percent as i32 * 85) / 100,
                    )
                };
                let _ = tick_sink.add(SyncEvent {
                    stage,
                    message,
                    tip,
                    sync_height: 0,
                    yellowback_usable: usable,
                    percent,
                    shielded_height: p.scanned_height as i64,
                    shielded_sendable: p.percent == 100,
                    shielded_message: String::new(),
                    pq_unindexed: false,
                    history_note: String::new(),
                    behind_note: String::new(),
                });
            });
            let z = o.sync_shielded(progress).await;
            Ok((r, z))
        })
    });
    match result {
        Ok((r, z)) => {
            let (shielded_height, shielded_sendable, shielded_message, extra) = match &z {
                Ok(z) => (
                    z.scanned_height as i64,
                    z.sendable,
                    String::new(),
                    format!(", private scan to {}", z.scanned_height),
                ),
                Err(e) => (0, false, e.message.clone(), ", private sync failed".into()),
            };
            let refused = r
                .yellowback_refused
                .as_ref()
                .map(|why| format!("; Yellowback service refused, YED hidden: {why}"))
                .unwrap_or_default();
            let pq = if r.pq_unindexed {
                "; post-quantum addresses not looked up (the server cannot index them)"
            } else {
                ""
            };
            emit(SyncEvent {
                stage: SyncStage::Done,
                message: format!(
                    "Synced to {}: {} transactions, {} outputs, {} tokens{extra}{refused}{pq}",
                    r.tip, r.transactions, r.utxos, r.tokens
                ),
                tip: r.tip as i64,
                sync_height: r.tip as i64,
                yellowback_usable: r.yellowback,
                percent: 100,
                shielded_height,
                shielded_sendable,
                shielded_message,
                pq_unindexed: r.pq_unindexed,
                behind_note: r.behind_note(),
                history_note: if r.history_unchecked {
                    sync::HISTORY_UNCHECKED_NOTE.to_string()
                } else {
                    String::new()
                },
            });
            Ok(())
        }
        Err(e) => {
            // The failure is the stream's last event, and only that: flutter_rust_bridge hands a
            // stream function's `Err` to a future the generated Dart never awaits, so returning
            // it surfaced as an uncaught "Instance of 'YewError'" (the q device flow, a sync
            // refused by lightwalletd's rate limit) instead of the Failed event the app reads.
            emit(event(SyncStage::Failed, e.message, 0, 0));
            Ok(())
        }
    }
}

// ---- Phase W4: the two-step mint / claim, the vaults ------------------------------------------

fn parse_txid(s: &str) -> Result<[u8; 32], YewError> {
    crate::tx::txid_from_hex(s.trim()).map_err(|m| YewError::new(ErrorKind::Input, m))
}

fn hex_or_empty(txid: &[u8; 32]) -> String {
    if *txid == [0; 32] {
        String::new()
    } else {
        txid_hex(txid)
    }
}

fn mint_status_of(m: &crate::store::MintRow, tip: u64) -> MintStatus {
    use crate::store::MintState as S;
    let open = crate::build::mint::window_open(tip, m.expiry_height);
    let blocks_left = (m.expiry_height as i64)
        .saturating_sub(tip as i64 + 1 + params::TX_EXPIRING_SOON_THRESHOLD as i64)
        .max(0);
    MintStatus {
        mint_id: m.id,
        kind: m.kind.as_str().into(),
        state: m.state.as_str().into(),
        created_height: m.created_height as i64,
        cents: m.cents as i64,
        lock_blocks: m.lock_blocks,
        term_class: m.term_class.clone(),
        ref_height: m.ref_height as i64,
        lock_height: m.lock_height as i64,
        claim_height: m.claim_height as i64,
        expiry_height: m.expiry_height as i64,
        collateral_zat: m.collateral_zat,
        fee_zat: m.fee_zat,
        attest_fee_zat: m.attest_fee_zat,
        residual_zat: m.residual_zat,
        payee: m.payee.clone(),
        attest_payee: m.attest_payee.clone(),
        bundle_seqs: m.bundle_seqs.clone(),
        carrier_txid: hex_or_empty(&m.carrier_txid),
        main_txid: hex_or_empty(&m.main_txid),
        sweep_txid: hex_or_empty(&m.sweep_txid),
        vault_txid: hex_or_empty(&m.vault_txid),
        tip: tip as i64,
        in_progress: matches!(m.state, S::CarrierSent | S::CarrierConfirmed | S::MainSent),
        window_open: open,
        blocks_left,
        can_finish: m.state == S::CarrierConfirmed && open,
        can_sweep: m.state == S::Lapsed,
        note: m.note.clone(),
    }
}

/// The lock to re-mint a vault with (H-9.2 renew): the original mint's `lock_blocks` when a
/// `mints` row of this wallet made it, else `lockHeight − mintHeight` clamped into the
/// vault's class (or class A) of `network`.
fn renew_lock_blocks(
    v: &crate::store::VaultRow,
    mints: &[crate::store::MintRow],
    network: Network,
) -> u32 {
    if let Some(m) = mints.iter().find(|m| {
        m.kind == crate::store::MintKind::Mint && m.vault_txid == v.txid && m.lock_blocks > 0
    }) {
        return m.lock_blocks;
    }
    let class = network
        .enabled_classes()
        .find(|c| c.letter == v.term_class)
        .or_else(|| network.enabled_classes().next());
    let guess = (v.lock_height as i64 - v.mint_height as i64).max(0) as u32;
    match class {
        Some(c) => guess.clamp(c.min_blocks, c.max_blocks),
        None => guess,
    }
}

/// A height as a date: `now + (height − tip) · spacing` (H-9.2).
fn height_time(network: Network, height: u64, tip: u64, now_secs: i64) -> i64 {
    now_secs + (height as i64 - tip as i64) * network.target_spacing_secs()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `price`: the claim price of the last sync (else its `pMint`), micro-USD per YEC.
fn vault_summary(
    v: &crate::store::VaultRow,
    tip: u64,
    price: Option<i64>,
    network: Network,
    mints: &[crate::store::MintRow],
    now_secs: i64,
) -> VaultSummary {
    let active = v.status == "ACTIVE";
    let void = v.status == "VOID";
    // In-term IT-1 / D-IT-15: the owner's branch opens at ownerHeight (the block after the mint);
    // a row not refreshed since the schema-v4 migration (0) is judged by lockHeight until then.
    let owner_from = if v.owner_height > 0 {
        v.owner_height
    } else {
        v.lock_height
    } as u64;
    let app_from = if v.app_height > 0 {
        v.app_height
    } else {
        v.claim_height
    } as u64;
    let early = active && tip + 1 < v.lock_height as u64;
    let fee_bps = network
        .term_classes()
        .iter()
        .find(|c| c.letter == v.term_class)
        .map(|c| c.early_redeem_fee_bps)
        .unwrap_or(0);
    let p_claim = price.unwrap_or(0);
    let near = active && !v.claimable && crate::params::near_threshold(p_claim, v.underwater_at);
    VaultSummary {
        vault_txid: txid_hex(&v.txid),
        status: v.status.clone(),
        owner_address: keys::encode_pq_yellowback(network, &v.owner).unwrap_or_default(),
        term_class: v.term_class.clone(),
        cents: v.minted_cents as i64,
        collateral_zat: v.collateral_zat,
        lock_height: v.lock_height as i64,
        claim_height: v.claim_height as i64,
        mint_height: v.mint_height as i64,
        tip: tip as i64,
        open: v.is_open(),
        redeemable: active && tip >= owner_from,
        blocks_until_redeem: (owner_from as i64 - tip as i64).max(0),
        blocks_until_term_end: (v.lock_height as i64 - tip as i64).max(0),
        early_redeem: early,
        early_redeem_fee_zat: if early {
            crate::params::early_redeem_fee_zat(v.minted_cents, fee_bps, v.p_mint)
        } else {
            0
        },
        early_redeem_fee_usd_cents: if early {
            crate::params::early_redeem_fee_cents(v.minted_cents, fee_bps)
        } else {
            0
        },
        early_redeem_fee_bps: fee_bps,
        p_mint_micro_usd: v.p_mint,
        protocol_fee_cents: if active {
            crate::params::protocol_fee_cents(v.minted_cents)
        } else {
            0
        },
        protocol_fee_zat: if active {
            crate::params::protocol_fee_zat(v.minted_cents, v.p_mint).unwrap_or(0)
        } else {
            0
        },
        in_term_claims: true,
        claim_threshold_bps: crate::params::CLAIM_THRESHOLD_BPS,
        claim_price_micro_usd: p_claim,
        near_threshold: near,
        releasable: void,
        claimable: v.claimable,
        underwater_at_micro_usd: v.underwater_at,
        underwater: v.is_open()
            && v.underwater_at > 0
            && price.is_some_and(|p| p > 0 && p <= v.underwater_at),
        close_height: v.close_height as i64,
        closing_txid: v.closing_txid.clone(),
        void_reason: v.void_reason.clone(),
        lock_time_secs: height_time(network, v.lock_height as u64, tip, now_secs),
        claim_time_secs: height_time(network, v.claim_height as u64, tip, now_secs),
        blocks_until_claim: (v.claim_height as i64 - tip as i64).max(0),
        renewable: active && tip >= v.lock_height as u64,
        renew_lock_blocks: renew_lock_blocks(v, mints, network),
        claim_warning: active && (v.claimable || near),
        claim_open: active && tip >= app_from,
        claiming: v.status == "CLAIMING",
        reopened: v.status == "REOPENED",
        cancel_count: v.cancel.count,
        cancels_required: v.cancel.required,
        cancel_quiet_until: v.cancel.quiet_until as i64,
        blocks_until_quiet_end: if v.cancel.quiet_until == 0 {
            0
        } else {
            (v.cancel.quiet_until as i64 - (tip as i64 + 1)).max(0)
        },
        held_residuals: v.cancel.held_residuals.len() as i64,
        held_reason: if v.cancel.held_residuals.is_empty() {
            String::new()
        } else {
            crate::build::release::held_reason(v, tip)
                .map(|w| w.trim_start_matches("intent-residual-held: ").to_string())
                .unwrap_or_default()
        },
    }
}

/// An open vault with a spend pending (`build::redeem::pending_spend`) offers no second redeem,
/// release or renew; the pending spend's txid is shown in `closing_txid`.
fn with_pending_spend(mut s: VaultSummary, spender: Option<String>) -> VaultSummary {
    if let Some(txid) = spender {
        if s.open {
            s.redeemable = false;
            s.releasable = false;
            s.renewable = false;
            s.closing_txid = txid;
        }
    }
    s
}

fn claim_intent_of(
    i: &crate::store::IntentRow,
    vaults: &[crate::store::VaultRow],
    own: &crate::build::claim::OwnHolders,
    tip: u64,
    network: Network,
    now: i64,
) -> ClaimIntent {
    let (refund_addr, refund_own) =
        crate::build::claim::refund_address(&i.refund.script, own, network);
    let rh = i.release_height().unwrap_or(0);
    let held = crate::build::release::residual_held(i, vaults, tip);
    ClaimIntent {
        intent: format!("{}:{}", txid_hex(&i.outpoint.txid), i.outpoint.n),
        vault_txid: txid_hex(&i.vault_txid),
        role: i.role.clone(),
        value_zat: i.value,
        state: i.state.as_str().into(),
        height: i.height as i64,
        release_height: rh as i64,
        blocks_until_release: if rh == 0 {
            0
        } else {
            (rh as i64 - (tip as i64 + 1)).max(0)
        },
        releasable: crate::build::release::not_releasable(i, tip).is_none() && held.is_none(),
        pq_move: crate::build::release::pq_coin(i).is_some(),
        cancelled: i.state == crate::store::IntentState::Cancelled,
        refund_cents: i.refund.cents as i64,
        refund_address: refund_addr,
        refund_own,
        release_time_secs: if rh == 0 {
            0
        } else {
            height_time(network, rh, tip, now)
        },
        held: held.is_some(),
        held_reason: held
            .map(|w| w.trim_start_matches("intent-residual-held: ").to_string())
            .unwrap_or_default(),
        spend_txid: hex_or_empty(&i.spend_txid),
        note: i.note.clone(),
    }
}

fn parse_outpoint(s: &str) -> Result<crate::tx::OutPoint, YewError> {
    let (t, n) = s
        .trim()
        .split_once(':')
        .ok_or_else(|| YewError::new(ErrorKind::Input, "an outpoint is txid:n"))?;
    let n: u32 = n
        .parse()
        .map_err(|_| YewError::new(ErrorKind::Input, "an outpoint is txid:n"))?;
    Ok(crate::tx::OutPoint {
        txid: parse_txid(t)?,
        n,
    })
}

fn store_err(e: crate::store::StoreError) -> YewError {
    YewError::new(ErrorKind::Other, e.to_string())
}

/// The last synced height (what the store's rows are judged against without a network call).
fn synced_tip(o: &Open) -> Result<u64, YewError> {
    o.wallet
        .store
        .meta_u64("last_synced_height")
        .map_err(store_err)
}

fn row_status(o: &Open, id: i64) -> Result<MintStatus, YewError> {
    let m = o
        .wallet
        .store
        .mint(id)
        .map_err(store_err)?
        .ok_or_else(|| YewError::new(ErrorKind::Input, format!("no mint with id {id}")))?;
    Ok(mint_status_of(&m, synced_tip(o)?))
}

/// Whether a mint can be made now (connects; no sync): the Mint screen calls it before the
/// estimate and blocks the screen with `reason` when it is not `allowed` (hardening H-1:
/// `mintRequiresArmed` and the price not armed; H-5: an empty `mintableClasses` = no class
/// mintable, class A only at launch).
pub fn mint_availability() -> Result<MintAvailability, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let g = wallet.mint_gate(&mut conn.validator).await?;
            Ok(MintAvailability {
                allowed: g.blocked.is_none(),
                reason: g.blocked.clone().unwrap_or_default(),
                mint_requires_armed: g.requires_armed,
                armed: g.armed,
                attest_status: g.attest_status.clone(),
                mintable_classes: g.mintable_classes.iter().map(|c| c.to_string()).collect(),
                enabled_classes: wallet
                    .network
                    .enabled_classes()
                    .map(|c| c.letter.to_string())
                    .collect(),
                halts: g.halts.clone(),
            })
        })
    })
}

/// The mint estimate (after a sync): collateral, fees, payee, heights, term class, attestor
/// seqs, each checked against the network's rules (audit G-1, G-2). Nothing is signed. An
/// amount outside `[MIN_MINT, MAX_MINT]` is [`ErrorKind::Input`] (audit G-9).
pub fn mint_estimate(cents: i64, lock_blocks: u32, from: String) -> Result<MintEstimate, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            if cents <= 0 || cents > u32::MAX as i64 {
                return Err(YewError::new(
                    ErrorKind::Input,
                    "Enter an amount in dollars to mint.",
                ));
            }
            let r = o.sync().await?;
            let source = mint_source_of(o.wallet.network, &from)?;
            if source == crate::build::mint::MintSource::Sapling {
                o.sync_shielded(yec_private::no_progress()).await?;
            }
            let Open {
                wallet,
                conn,
                mint_estimates,
                ..
            } = o;
            let conn = conn.as_mut().expect("connected");
            let e = wallet
                .mint_estimate(
                    &mut conn.validator,
                    cents as u64,
                    lock_blocks,
                    r.tip,
                    source,
                )
                .await?;
            // review YEW-REVIEW-10 L2: the start takes its terms from the estimate issued here
            mint_estimates.issue(&e);
            Ok(MintEstimate {
                cents: e.cents as i64,
                lock_blocks: e.lock_blocks,
                term_class: e.term_class.clone(),
                ref_height: e.ref_height as i64,
                lock_height: e.lock_height as i64,
                claim_height: e.claim_height as i64,
                expiry_height: e.ref_height as i64 + params::REF_WINDOW as i64,
                required_zat: e.required_zat,
                collateral_zat: e.collateral_zat,
                fee_zat: e.fee_zat,
                protocol_fee_cents: e.protocol_fee_cents,
                attest_fee_zat: e.attest_fee_zat,
                payee: e.payee.clone(),
                carrier_zat: params::CARRIER_VALUE,
                token_zat: params::TOKEN_VALUE,
                network_fee_zat: e.network_fee_zat,
                max_mint_cents: params::MAX_MINT_CENTS as i64,
                total_zat: e.total_zat,
                available_zat: e.available_zat,
                affordable: e.affordable(),
                p_mint_micro_usd: if e.p_mint > 0 { Some(e.p_mint) } else { None },
                armed: e.armed,
                bundle_seqs: e.bundle_seqs.iter().map(|s| *s as u32).collect(),
                fee_note: e.fee_guard.note.clone(),
                unusual_fee_ack: e.fee_guard.ack.clone(),
                fee_price_micro_usd: price_opt(e.fee_guard.reported_price_micro_usd),
                from: from.trim().to_string(),
                carrier_fee_zat: e.carrier_fee_zat,
                carrier_fee_note: e.carrier_fee_guard.as_ref().and_then(|g| g.note.clone()),
                unusual_carrier_fee_ack: e.carrier_fee_guard.as_ref().and_then(|g| g.ack.clone()),
            })
        })
    })
}

/// Start a mint (after a sync): verify the bundle, fund the carrier through the gate, record
/// the row. `confirmed` is the estimate the user confirmed: a server answer that differs in
/// collateral, fee, payee or class is refused (`terms-changed`, audit G-2). The start takes its
/// terms from the estimate this wallet issued for `(cents, lock_blocks, from)` (review
/// YEW-REVIEW-10 L2): none issued is [`ErrorKind::PreviewExpired`], terms that differ from it (a
/// raised carrier fee included) are refused before anything is fetched. Returns the row
/// (`CARRIER_SENT`); [`mint_finish`] sends the MINT once a sync has seen the carrier confirm.
pub fn mint_start(
    cents: i64,
    lock_blocks: u32,
    confirmed: MintTerms,
) -> Result<MintStatus, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            if cents <= 0 || cents > u32::MAX as i64 {
                return Err(YewError::new(
                    ErrorKind::Input,
                    "Enter an amount in dollars to mint.",
                ));
            }
            let source = mint_source_of(o.wallet.network, &confirmed.from)?;
            // review YEW-REVIEW-10 L2: the terms (the carrier fee cap and the source included)
            // are those of the estimate the core issued for this amount, lock and source; the
            // screen's must equal them, and only its acknowledgement tokens are taken
            let issued = o
                .mint_estimates
                .latest_for(cents as u64, lock_blocks, source)
                .ok_or_else(|| {
                    YewError::new(
                        ErrorKind::PreviewExpired,
                        "Estimate the mint again: a start takes the terms of an estimate this wallet made.",
                    )
                })?;
            let terms = crate::build::mint::terms_from_issued(
                issued,
                &crate::build::mint::ConfirmedTerms {
                    collateral_zat: confirmed.collateral_zat,
                    fee_zat: confirmed.fee_zat,
                    payee: confirmed.payee,
                    term_class: confirmed.term_class,
                    accept_unusual_fee: confirmed.accept_unusual_fee,
                    carrier_fee_zat: Some(confirmed.carrier_fee_zat),
                    accept_unusual_carrier_fee: confirmed.accept_unusual_carrier_fee,
                },
            )
            .map_err(|e| YewError::from(WalletError::Mint(e)))?;
            let r = o.sync().await?;
            if source == crate::build::mint::MintSource::Sapling {
                if !sapling_params::status(&o.params_dir).present() {
                    return Err(YewError::new(
                        ErrorKind::ParamsMissing,
                        "Funding a mint from the private balance needs a one-time download of 52 MB (the Sapling proving parameters).",
                    ));
                }
                o.sync_shielded(yec_private::no_progress()).await?;
                let Open {
                    wallet,
                    conn,
                    params_dir,
                    ..
                } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                let id = crate::build::mint_sapling::start_from_sapling(
                    wallet,
                    &mut conn.compact,
                    &mut conn.validator,
                    cents as u64,
                    lock_blocks,
                    Some(&terms),
                    r.tip,
                    r.branch_id,
                    params_dir,
                    confirmed.allow_note_lookup,
                )
                .await?;
                return row_status(o, id);
            }
            let id = {
                let Open { wallet, conn, .. } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .mint_start(
                        &mut conn.compact,
                        &mut conn.validator,
                        cents as u64,
                        lock_blocks,
                        Some(&terms),
                        r.tip,
                        r.branch_id,
                        source,
                    )
                    .await?
            };
            row_status(o, id)
        })
    })
}

/// One row of the two-step table (no network; heights judged at the last synced height).
pub fn mint_status(mint_id: i64) -> Result<MintStatus, YewError> {
    with_open(|o| row_status(o, mint_id))
}

/// Every two-step row (mints and claims), oldest first (no network).
pub fn mints() -> Result<Vec<MintStatus>, YewError> {
    with_open(|o| {
        let tip = synced_tip(o)?;
        Ok(o.wallet
            .mints()?
            .iter()
            .map(|m| mint_status_of(m, tip))
            .collect())
    })
}

/// Send the MINT (or, for a claim row, the CLAIM) over the confirmed carrier (after a sync;
/// both gate layers). The row must be `CARRIER_CONFIRMED` with the window open; a lapsed
/// row is refused with `carrier-lapsed`. Returns the row (`MAIN_SENT`). A main fee above what the
/// start accepted is refused (`unusual-fee: …`) with a new acknowledgement in the message
/// (`accept-unusual-fee:<fee>:row:<id>`); calling again with it in `accept_unusual_fee` pays that
/// fee (review YEW-REVIEW-5 M2).
pub fn mint_finish(
    mint_id: i64,
    accept_unusual_fee: Option<String>,
) -> Result<MintStatus, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            {
                let Open { wallet, conn, .. } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .mint_finish(
                        &mut conn.compact,
                        &mut conn.validator,
                        mint_id,
                        r.tip,
                        r.branch_id,
                        accept_unusual_fee.as_deref(),
                    )
                    .await?;
            }
            row_status(o, mint_id)
        })
    })
}

/// Sweep the carrier of a `LAPSED` row (`CARRIER_VALUE − fee` back to the wallet; after a
/// sync; both gate layers). Returns the row (`SWEEP_SENT`).
pub fn mint_sweep(mint_id: i64) -> Result<MintStatus, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            {
                let Open { wallet, conn, .. } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .mint_sweep(
                        &mut conn.compact,
                        &mut conn.validator,
                        mint_id,
                        r.tip,
                        r.branch_id,
                    )
                    .await?;
            }
            row_status(o, mint_id)
        })
    })
}

/// The vaults this wallet owns, as the last sync left them (no network).
pub fn vaults() -> Result<Vec<VaultSummary>, YewError> {
    with_open(|o| {
        let tip = synced_tip(o)?;
        let price = o.wallet.balances()?.price_micro_usd;
        let claim_price = match o.wallet.store.meta_u64("claim_price_micro_usd") {
            Ok(p) if p > 0 => Some(p as i64),
            _ => None,
        };
        let network = o.wallet.network;
        let mints = o.wallet.mints()?;
        let now = now_secs();
        Ok(o.wallet
            .vaults()?
            .iter()
            .map(|v| {
                let s = vault_summary(v, tip, claim_price.or(price), network, &mints, now);
                Ok(with_pending_spend(
                    s,
                    crate::build::redeem::pending_spend(&o.wallet, v)?,
                ))
            })
            .collect::<Result<Vec<_>, crate::wallet::WalletError>>()?)
    })
}

/// Build and sign the REDEEM of an own `ACTIVE` vault at or past `lockHeight` (burning its
/// debt from the wallet's YED), or the release of a `VOID` one, after a sync. Nothing is
/// broadcast: the preview shows the collateral returned, the enforcement fee and its payee
/// (FEE-1, checked locally) and the burn before the slider (audit G-2).
pub fn redeem_preview(vault_txid: String) -> Result<RedeemPreview, YewError> {
    let txid = parse_txid(&vault_txid)?;
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            let p = {
                let Open { wallet, conn, .. } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .redeem_preview(&mut conn.validator, &txid, r.tip, r.branch_id)
                    .await?
            };
            let id = txid_hex(&p.txid);
            let price_micro_usd = r.price_micro_usd.unwrap_or(0);
            let out = RedeemPreview {
                preview_id: id.clone(),
                vault_txid: p.vault_txid.clone(),
                kind: p.kind.into(),
                burn_cents: p.burn_cents as i64,
                extra_burn_cents: p.extra_burn_cents as i64,
                change_cents: p.change_cents as i64,
                yed_inputs: p.yed_inputs.len() as u32,
                fee_zat: p.fee_zat,
                protocol_fee_zat: p.fee_zat - p.early_redeem_fee_zat,
                protocol_fee_cents: p.protocol_fee_cents,
                p_mint_micro_usd: p.p_mint,
                early_redeem_fee_zat: p.early_redeem_fee_zat,
                early_redeem_fee_usd_cents: p.early_redeem_fee_cents,
                lock_height: p.lock_height as i64,
                payee: p.payee.clone(),
                network_fee_zat: p.network_fee_zat,
                network_fee_usd_cents: crate::params::zat_to_usd_cents(
                    p.network_fee_zat,
                    price_micro_usd,
                ),
                collateral_zat: p.collateral_out,
                collateral_address: p.collateral_address.clone(),
                lock_time: p.lock_time as i64,
                expiry_height: p.expiry_height as i64,
                txid: id.clone(),
            };
            o.previews.insert(id, Preview::Redeem(p));
            Ok(out)
        })
    })
}

/// Broadcast a redeem preview through both gate layers (the planned burn known to the
/// remote layer).
pub fn redeem_confirm(preview_id: String) -> Result<RedeemResult, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let p = match o.previews.remove(&preview_id) {
                Some(Preview::Redeem(p)) => p,
                _ => {
                    return Err(YewError::new(
                        ErrorKind::PreviewExpired,
                        "This preview is no longer valid. Start the redeem again.",
                    ))
                }
            };
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let (sent, v) = wallet
                .redeem_confirm(&mut conn.compact, &mut conn.validator, &p)
                .await?;
            Ok(RedeemResult {
                txid: sent,
                verdict: v.verdict,
                kind: p.kind.into(),
                burn_cents: p.burn_cents as i64,
                extra_burn_cents: p.extra_burn_cents as i64,
                change_cents: p.change_cents as i64,
                fee_zat: p.fee_zat,
                early_redeem_fee_zat: p.early_redeem_fee_zat,
                payee: p.payee,
                collateral_zat: p.collateral_out,
                collateral_address: p.collateral_address,
                lock_time: p.lock_time as i64,
                expiry_height: p.expiry_height as i64,
            })
        })
    })
}

/// The claim intents paying this wallet, as the last sync left them (no network): pending
/// claims with their release heights, releases in flight, released ones, and claims the
/// attestor set cancelled.
pub fn claim_intents() -> Result<Vec<ClaimIntent>, YewError> {
    with_open(|o| {
        let tip = synced_tip(o)?;
        let network = o.wallet.network;
        let now = now_secs();
        let vaults = o.wallet.vaults()?;
        let own = crate::build::claim::OwnHolders {
            p2pkh: o.wallet.own_hashes()?,
            falcon: o.wallet.own_falcon_holders()?.into_keys().collect(),
        };
        Ok(o.wallet
            .intents()?
            .iter()
            .map(|i| claim_intent_of(i, &vaults, &own, tip, network, now))
            .collect())
    })
}

/// Build and sign the RELEASE of a matured claim intent (after a sync). Nothing is broadcast.
pub fn release_preview(intent: String) -> Result<ReleasePreview, YewError> {
    let op = parse_outpoint(&intent)?;
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            let p = o.wallet.release_preview(&op, r.tip, r.branch_id)?;
            let id = txid_hex(&p.txid);
            let out = ReleasePreview {
                preview_id: id.clone(),
                kind: match p.kind {
                    crate::build::release::ReleaseKind::Release => "release",
                    crate::build::release::ReleaseKind::PqSweep => "pq_move",
                }
                .into(),
                intent: format!("{}:{}", txid_hex(&p.intent.txid), p.intent.n),
                value_zat: p.value,
                recipient_address: p.recipient_address.clone(),
                fee_zat: p.fee,
                txid: id.clone(),
                fee_note: p.fee_guard.note.clone(),
                unusual_fee_ack: p.fee_guard.ack.clone(),
                fee_price_micro_usd: price_opt(p.fee_guard.reported_price_micro_usd),
            };
            o.previews.insert(id, Preview::Release(p));
            Ok(out)
        })
    })
}

/// Broadcast a release preview through both gate layers. A flagged fee
/// ([`ReleasePreview::unusual_fee_ack`]) needs that acknowledgement as `accept_unusual_fee`;
/// without it the call refuses and the preview stays.
pub fn release_confirm(
    preview_id: String,
    accept_unusual_fee: Option<String>,
) -> Result<ReleaseResult, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            if let Some(Preview::Release(p)) = o.previews.get(&preview_id) {
                crate::build::terms::require_ack(&p.fee_guard, accept_unusual_fee.as_deref())?;
            }
            let p = match o.previews.remove(&preview_id) {
                Some(Preview::Release(p)) => p,
                _ => {
                    return Err(YewError::new(
                        ErrorKind::PreviewExpired,
                        "This preview is no longer valid. Start the release again.",
                    ))
                }
            };
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let (sent, v) = wallet
                .release_confirm(
                    &mut conn.compact,
                    &mut conn.validator,
                    &p,
                    accept_unusual_fee.as_deref(),
                )
                .await?;
            Ok(ReleaseResult {
                txid: sent,
                verdict: v.verdict,
                value_zat: p.value,
            })
        })
    })
}

/// `ListClaimable` at the node's tip (connects; the liquidator persona).
pub fn claimable() -> Result<Vec<ClaimableItem>, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let g = crate::build::mint::main_fee_guard(wallet, "claim")?;
            Ok(wallet
                .claimable(&mut conn.validator)
                .await?
                .into_iter()
                .map(|c| ClaimableItem {
                    fee_note: g.note.clone(),
                    unusual_fee_ack: g.ack.clone(),
                    fee_price_micro_usd: price_opt(g.reported_price_micro_usd),
                    vault_txid: c.vault_txid,
                    owner_address: c.owner_address,
                    cents: c.minted_cents as i64,
                    collateral_zat: c.collateral_zat,
                    claim_height: c.claim_height as i64,
                    claim_path: c.claim_path,
                    p_claim_micro_usd: c.p_claim,
                    fee_zat: c.fee_zat,
                    protocol_fee_cents: c.protocol_fee_cents,
                    p_mint_micro_usd: c.p_mint,
                    attest_fee_zat: c.attest_fee_zat,
                    residual_zat: c.residual_zat,
                    claimant_zat: c.claimant_zat,
                    payee: c.payee,
                    claimable: c.claimable,
                    underwater_at_micro_usd: c.underwater_at,
                    lock_height: c.lock_height as i64,
                    in_term: c.in_term,
                    cancels_required: c.cancels_required,
                    cancel_count: c.cancel_count,
                    cancel_quiet_until: c.cancel_quiet_until,
                })
                .collect())
        })
    })
}

/// Start a claim of another wallet's claimable vault (after a sync): the bundle, the carrier
/// through the gate, a row of kind `claim`. Returns the row; [`mint_finish`] sends the CLAIM
/// once the carrier is confirmed. `confirmed` is the debt and the take the Claimable screen
/// showed: a server answer that would burn more or pay less is refused before anything is
/// signed (`claim-burn-above-max` / `claim-out-below-min`, H-9.3).
pub fn claim(vault_txid: String, confirmed: ClaimTerms) -> Result<MintStatus, YewError> {
    let txid = parse_txid(&vault_txid)?;
    if confirmed.max_burn_cents <= 0 || confirmed.min_out_zat <= 0 {
        return Err(YewError::new(
            ErrorKind::Input,
            "A claim needs the debt and the take you confirmed.",
        ));
    }
    let bounds = crate::build::terms::ClaimBounds {
        max_burn_cents: confirmed.max_burn_cents as u64,
        min_out_zat: confirmed.min_out_zat,
        accept_unusual_fee: confirmed.accept_unusual_fee,
    };
    with_open_async(|o| {
        Box::pin(async move {
            let r = o.sync().await?;
            let id = {
                let Open { wallet, conn, .. } = &mut *o;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .claim(
                        &mut conn.compact,
                        &mut conn.validator,
                        &txid,
                        Some(&bounds),
                        r.tip,
                        r.branch_id,
                    )
                    .await?
            };
            row_status(o, id)
        })
    })
}

/// `N.NNNNNNNN` for zat (no unit).
fn format_yec(zat: i64) -> String {
    format!("{}.{:08}", zat / 100_000_000, (zat % 100_000_000).abs())
}

// ---------------------------------------------------------------------------------------------
// beta7 (CL-14): the post-quantum features, Bonsai keys and Falcon multisig
// ---------------------------------------------------------------------------------------------

/// Where a post-quantum feature of node 6.25.0-beta7 stands for the next block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureState {
    /// Never on this network (Bonsai on mainnet).
    Unavailable,
    /// This build knows no first-use height for it: not used.
    Off,
    /// A first-use height is known and not reached.
    Scheduled,
    /// The next block may use it.
    Active,
}

/// One feature's state and its first-use height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureInfo {
    /// Its key in `getblockchaininfo.pqfeatures` (`sharedsignatures`, `multisig`, `bonsai`).
    pub name: String,
    /// The state for [`PqFeatures::next_height`].
    pub state: FeatureState,
    /// The first block that may use it; `None` when none is known.
    pub height: Option<i64>,
}

/// [`pq_features`]: the three features of beta7, judged for the block after the last sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFeatures {
    /// The block after the last sync.
    pub next_height: i64,
    /// One signature for the coins of one address (only the lower fee is shown, §2.3).
    pub shared_signatures: FeatureInfo,
    /// Falcon k-of-n multisig: "Shared address (k of n)".
    pub multisig: FeatureInfo,
    /// Bonsai: "Bonsai (test networks only)".
    pub bonsai: FeatureInfo,
}

/// The feature states for the block after the last sync (no network call). The heights are this
/// build's table (`params::Network::pq_first_use_height`); regtest's Bonsai and multisig heights
/// are the ones the wallet was told. Screens offer a feature only when it is [`FeatureState::Active`] (multisig
/// also while an account exists).
pub fn pq_features() -> Result<PqFeatures, YewError> {
    with_open(|o| Ok(pq_features_of(&o.wallet, synced_tip(o)?)))
}

/// A feature with first-use height `height` is active for block `next` from that height on.
fn active_from(next: u64, height: Option<u64>) -> bool {
    height.is_some_and(|h| next >= h)
}

fn pq_features_of(w: &Wallet, tip: u64) -> PqFeatures {
    use crate::params::PqFeature;
    let next = tip.saturating_add(1);
    let info = |f: PqFeature, height: Option<u64>, active: bool| FeatureInfo {
        name: f.rpc_name().to_string(),
        state: match height {
            None => FeatureState::Off,
            Some(_) if active => FeatureState::Active,
            Some(_) => FeatureState::Scheduled,
        },
        height: height.map(|h| h as i64),
    };
    let shared = w.network.pq_first_use_height(PqFeature::SharedSignatures);
    let multisig = w.multisig_first_use_height();
    let multisig_active = crate::multisig_send::NextBlock::of(w, None)
        .map(|n| n.multisig)
        .unwrap_or(false);
    let bonsai = if w.network == Network::Mainnet {
        FeatureInfo {
            name: PqFeature::Bonsai.rpc_name().to_string(),
            state: FeatureState::Unavailable,
            height: None,
        }
    } else {
        let h = w.bonsai_first_use_height();
        info(PqFeature::Bonsai, h, w.bonsai_usable_after(tip).is_ok())
    };
    PqFeatures {
        next_height: next as i64,
        shared_signatures: info(
            PqFeature::SharedSignatures,
            shared,
            active_from(next, shared),
        ),
        multisig: info(PqFeature::Multisig, multisig, multisig_active),
        bonsai,
    }
}

/// [`network_features`]: what the wallet's network supports, judged for the block after the last
/// sync. Every screen reads this; nothing else decides what is offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkFeatures {
    /// The block after the last sync.
    pub next_height: i64,
    /// Post-quantum addresses (PQREADY): `sqf…` / `sqs…` may be paid and spent.
    pub pq_addresses: FeatureInfo,
    /// Falcon (FN-DSA-512) addresses: PQREADY and the Falcon height.
    pub falcon: FeatureInfo,
    /// SLH-DSA addresses: PQREADY.
    pub slh_dsa: FeatureInfo,
    /// Bonsai addresses ([`PqFeatures::bonsai`]).
    pub bonsai: FeatureInfo,
    /// Falcon multisig ([`PqFeatures::multisig`]).
    pub multisig: FeatureInfo,
    /// Shared signatures ([`PqFeatures::shared_signatures`]).
    pub shared_signatures: FeatureInfo,
    /// Sapling no-deposit. `Off`: the network has no height and Sapling is open. `Active`: the
    /// next block refuses value moving into Sapling from the transparent pools; Sapling to
    /// Sapling stays valid.
    pub sapling_no_deposit: FeatureInfo,
    /// Step 1 of the post-quantum coinbase rule.
    pub coinbase_step1: FeatureInfo,
    /// Step 2 of the post-quantum coinbase rule.
    pub coinbase_step2: FeatureInfo,
    /// The vault upgrade.
    pub vault: FeatureInfo,
    /// The last sync's node reported YED armed ([`sync::yed_armed_of`]); false before a sync.
    pub yed_armed: bool,
}

/// The network's features for the block after the last sync (no network call). Mainnet and
/// testnet: this build's height table, which a sync has compared with the server (a server whose
/// upgrades differ is refused, [`crate::params::signing_branch_id_for`]). Regtest: the heights of
/// the last sync's server, and those the wallet was told. YED armed is the last sync's node report.
pub fn network_features() -> Result<NetworkFeatures, YewError> {
    with_open(|o| network_features_of(&o.wallet, synced_tip(o)?))
}

fn network_features_of(w: &Wallet, tip: u64) -> Result<NetworkFeatures, YewError> {
    let next = tip.saturating_add(1);
    let info = |name: &str, height: Option<u64>| FeatureInfo {
        name: name.to_string(),
        state: match height {
            None => FeatureState::Off,
            Some(h) if next >= h => FeatureState::Active,
            Some(_) => FeatureState::Scheduled,
        },
        height: height.map(|h| h as i64),
    };
    let pq = w.pqready_height();
    // `pqFalconHeight`: this build's, or on regtest the server's (`params.pq`).
    let terms = w.pq_terms();
    let falcon_own = w.network.pq_falcon_height().or(if terms.falcon_active {
        Some(0)
    } else {
        terms.falcon_height
    });
    let falcon = pq.zip(falcon_own).map(|(p, f)| p.max(f));
    let vault = match w.network {
        Network::Regtest => w.vault_activation()?,
        Network::Mainnet | Network::Testnet => w.network.vault_activation_height(),
    };
    let (step1, step2) = w.pq_coinbase_heights();
    let f = pq_features_of(w, tip);
    Ok(NetworkFeatures {
        next_height: next as i64,
        pq_addresses: info("pqaddresses", pq),
        falcon: info("falcon", falcon),
        slh_dsa: info("slhdsa", pq),
        bonsai: f.bonsai,
        multisig: f.multisig,
        shared_signatures: f.shared_signatures,
        sapling_no_deposit: info("saplingnodeposit", w.sapling_no_deposit_height()),
        coinbase_step1: info("coinbasestep1", step1),
        coinbase_step2: info("coinbasestep2", step2),
        vault: info("vault", vault),
        yed_armed: w
            .store
            .meta(sync::YED_ARMED)
            .map_err(store_err)?
            .is_some_and(|v| v == "1"),
    })
}

/// The fixed text shown for each refusal of a multisig or Bonsai call, by the node's error name:
/// the message table of `docs/address-types.md` §7 (a test compares the two). The web wallet
/// keeps the same table (`web/src/plain.ts`).
pub(crate) const REFUSAL_TEXTS: &[(&str, &str)] = &[
    ("pqmultisig-amount-mismatch", "A coin in this file is not what the chain says. Do not sign it."),
    ("pqmultisig-amounts-unknown", "The coins of this file could not be compared with the chain. Nothing was signed; try again when the server answers."),
    ("pqmultisig-signature-invalid", "A signature in this file does not verify. Ask that key holder to sign again."),
    ("pqmultisig-container-mismatch", "These files are of different payments."),
    ("pqmultisig-container-malformed", "This file is not a valid payment file."),
    ("pqmultisig-container-shape", "This payment file is not one this wallet can sign."),
    ("pqmultisig-container-version", "This payment file is of a version this wallet does not know."),
    ("pqmultisig-container-network", "This file is for another network."),
    ("pqmultisig-incomplete", "Not enough key holders have signed yet."),
    ("pqmultisig-expired", "This payment has expired. Make a new one."),
    ("pqmultisig-branch-changed", "A network upgrade made these signatures worthless. Make a new payment."),
    ("pqmultisig-no-key", "This wallet holds none of the keys of this shared address."),
    ("pqmultisig-unknown-policy", "This wallet does not follow that shared address. Join it with its account file first."),
    ("pqmultisig-not-active", "Shared addresses cannot be used on this network yet."),
    ("pqmultisig-duplicate-key", "The same key is listed twice."),
    ("pqmultisig-key-scheme", "Only FN-DSA-512 (sqf…) addresses can be keys of a shared address."),
    ("pqmultisig-key-invalid", "One of the keys is not a valid address for this network."),
    ("pqmultisig-n-out-of-range", "A shared address has 2 to 16 keys."),
    ("pqmultisig-k-out-of-range", "At least one key and at most every key must sign."),
    ("pqmultisig-k-not-relayable", "At most 5 key holders can be asked to sign."),
    ("pqmultisig-record-mismatch", "This account file is damaged or was changed."),
    ("pqmultisig-mining-reward", "A mining reward cannot be paid to a shared address."),
    ("pqmultisig-too-many-inputs", "This payment spends too many coins. Send a smaller amount."),
    ("pqmultisig-expirydelta-out-of-range", "The expiry must be 4 to 34,560 blocks."),
    ("pqbonsai-not-active", "Bonsai addresses cannot be used on this network yet."),
    ("pq-signature-limit", "This Bonsai key has no signatures left. Move its coins with another key."),
];

/// Shown before a multisig address, and in place of it until its account file is saved (§2.3).
pub(crate) const MULTISIG_SAVE_FIRST: &str =
    "Save the account file. Your recovery phrase alone cannot restore this address.";

/// The node's error name a refusal starts with (`pqmultisig-…: detail`), mapped to its fixed text.
pub(crate) fn refusal_text(message: &str) -> Option<&'static str> {
    if message.starts_with("this post-quantum key may not sign") {
        return refusal_text("pq-signature-limit");
    }
    let code = message.split(": ").next().unwrap_or_default().trim();
    REFUSAL_TEXTS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, t)| *t)
}

/// A core error of a multisig or Bonsai call: [`ErrorKind::Refused`] with the fixed text when the
/// table has its name, else as [`YewError::from`].
fn refusal(e: WalletError) -> YewError {
    match refusal_text(&e.to_string()) {
        Some(text) => YewError::new(ErrorKind::Refused, text),
        None => YewError::from(e),
    }
}

/// An own Bonsai key with its signature counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BonsaiKeyInfo {
    /// The external key index it is paired with.
    pub index: u32,
    /// Its `tqb…` / `rqb…` address.
    pub address: String,
    /// Signatures made or begun (a lower bound after a restore).
    pub signatures_used: i64,
    /// Signatures left before the key refuses to sign.
    pub signatures_left: i64,
    /// The key's limit.
    pub signature_limit: i64,
}

/// The own Bonsai keys that have a signature counter, by index. Empty on mainnet.
pub fn bonsai_keys() -> Result<Vec<BonsaiKeyInfo>, YewError> {
    with_open(|o| {
        if o.wallet.network == Network::Mainnet {
            return Ok(Vec::new());
        }
        let limit = crate::bonsai::BonsaiMode::Regular.signature_limit();
        let mut out = Vec::new();
        let mut keys: Vec<(crate::pq::PqKeyId, u32)> = o
            .wallet
            .own_bonsai_keys()
            .map_err(refusal)?
            .into_iter()
            .collect();
        keys.sort_by_key(|(_, i)| *i);
        for (id, index) in keys {
            if let Some(c) = o.wallet.store.pq_sig_counter(&id).map_err(store_err)? {
                out.push(BonsaiKeyInfo {
                    index,
                    address: o.wallet.bonsai_address(index).map_err(refusal)?,
                    signatures_used: c.used as i64,
                    signatures_left: limit.saturating_sub(c.used) as i64,
                    signature_limit: limit as i64,
                });
            }
        }
        Ok(out)
    })
}

/// A new co-signer key ([`multisig_new_key`]): give `address` to the other key holders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignerKeyInfo {
    /// Its count among the wallet's co-signer keys.
    pub index: u32,
    /// Its `sqf…` address (53 characters: fits one QR code).
    pub address: String,
}

/// A shared address the wallet follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigAccountInfo {
    /// Its id: the policy hash, hex.
    pub id: String,
    /// Its `sqk…` address; empty until the account file was saved ([`multisig_file_saved`]).
    pub address: String,
    /// The account file was saved: the address may be shown.
    pub saved: bool,
    /// Signatures needed.
    pub k: u32,
    /// Keys in the set.
    pub n: u32,
    /// The user's name for it.
    pub label: String,
    /// The `sqf…` addresses of its keys, in the policy's order.
    pub key_addresses: Vec<String>,
    /// This wallet's own key in it; `None`: watch-only.
    pub own_key: Option<u32>,
    /// The place of that key in `key_addresses`.
    pub own_place: Option<u32>,
    /// The check code of k and the keys (`MultisigPolicy::check_code`): the same in every wallet
    /// that follows this address. The key holders compare it before they use the address.
    pub check_code: String,
    /// Its confirmed coins, zat (post-quantum; in no spendable total).
    pub balance_zat: i64,
    /// The part a payment under way spends, zat.
    pub locked_zat: i64,
    /// The number of its coins.
    pub coins: u32,
}

/// One coin a multisig payment spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigInput {
    /// `txid:n`.
    pub outpoint: String,
    /// Its amount, zat (the file's word until [`MultisigDraftInfo::checked`]).
    pub amount_zat: i64,
}

/// One output of a multisig payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigOutput {
    /// Where it pays.
    pub address: String,
    /// Zat.
    pub amount_zat: i64,
    /// It pays back to the shared address.
    pub change: bool,
}

/// A multisig payment, computed from its transaction (rule 2 of §2.4): what a co-signer sees.
/// `text` is the payment file; it carries signatures but no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraftInfo {
    /// The payment's id, hex.
    pub id: String,
    /// The payment file, to save or share.
    pub text: String,
    /// The shared address it spends from.
    pub from: String,
    /// The coins it spends.
    pub inputs: Vec<MultisigInput>,
    /// Every output, change included.
    pub outputs: Vec<MultisigOutput>,
    /// The fee, zat.
    pub fee_zat: i64,
    /// Its expiry height (0: never expires).
    pub expiry_height: i64,
    /// Signatures that verify.
    pub signed: u32,
    /// Signatures needed.
    pub needed: u32,
    /// The `sqf…` addresses that signed.
    pub signers: Vec<String>,
    /// The `sqf…` addresses whose signature does not verify.
    pub invalid_signers: Vec<String>,
    /// The coins were compared with the chain: only then may it be signed.
    pub checked: bool,
    /// Enough keys signed: it may be sent.
    pub complete: bool,
    /// The payment as lines, as the CLI shows it.
    pub lines: Vec<String>,
    /// Notes to show before signing (an output that looks like a YED token, relay refusals).
    pub notes: Vec<String>,
    /// Set when the fee is unusual: its acknowledgement for sign and send.
    pub unusual_fee_ack: Option<String>,
    /// The note that goes with it.
    pub fee_note: Option<String>,
}

/// The post-quantum total: SLH-DSA, Falcon and Bonsai coins plus the Falcon multisig accounts' coins.
fn pq_total_zat(w: &Wallet, b: &crate::wallet::Balances) -> Result<i64, YewError> {
    Ok(b.yec_pq_by_scheme
        .scheme(crate::pq::SCHEME_SLH_DSA_SHA2_128S)
        + b.yec_pq_by_scheme.scheme(crate::pq::SCHEME_FN_DSA_512)
        + b.yec_pq_by_scheme.scheme(crate::pq::SCHEME_BONSAI)
        + multisig_total(w)?)
}

fn multisig_total(w: &Wallet) -> Result<i64, YewError> {
    Ok(crate::multisig_send::accounts(w)?
        .iter()
        .map(|a| a.balance)
        .sum())
}

fn saved_key(id: &str) -> String {
    format!("multisig_saved:{id}")
}

fn multisig_infos(w: &Wallet) -> Result<Vec<MultisigAccountInfo>, YewError> {
    let mut out = Vec::new();
    for a in crate::multisig_send::accounts(w)? {
        let id = keys::hex(&a.policy.hash());
        let saved = w.store.meta(&saved_key(&id)).map_err(store_err)?.is_some();
        out.push(MultisigAccountInfo {
            address: if saved {
                a.address.clone()
            } else {
                String::new()
            },
            saved,
            k: a.policy.k() as u32,
            n: a.policy.n() as u32,
            label: a.label.clone(),
            key_addresses: (0..a.policy.n())
                .map(|i| a.policy.key_address(w.network, i))
                .collect(),
            own_key: a.own_key.map(|k| k.index()),
            own_place: crate::multisig_send::own_place(w, &a)
                .map_err(refusal)?
                .map(|p| p as u32),
            check_code: a.policy.check_code(),
            balance_zat: a.balance,
            locked_zat: a.locked,
            coins: a.coins as u32,
            id,
        });
    }
    Ok(out)
}

fn account_by_id(w: &Wallet, id: &str) -> Result<crate::multisig_send::MultisigAccount, YewError> {
    let hash: [u8; 32] = keys::unhex(id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| YewError::new(ErrorKind::Input, "not a shared address id"))?;
    crate::multisig_send::account(w, &hash).map_err(refusal)
}

/// A new co-signer key: a Falcon key of its own label, never a receive or YED key (§2.4 rule 1).
pub fn multisig_new_key() -> Result<CosignerKeyInfo, YewError> {
    with_open(|o| {
        let (key, address) = crate::multisig_send::new_cosigner_key(&o.wallet).map_err(refusal)?;
        Ok(CosignerKeyInfo {
            index: key.index(),
            address,
        })
    })
}

/// The co-signer key to give out now: the same one until a shared address uses it, then a new
/// one (`multisig_send::current_cosigner_key`).
pub fn multisig_my_key() -> Result<CosignerKeyInfo, YewError> {
    with_open(|o| {
        let (key, address) =
            crate::multisig_send::current_cosigner_key(&o.wallet).map_err(refusal)?;
        Ok(CosignerKeyInfo {
            index: key.index(),
            address,
        })
    })
}

/// Make the account file of a `k` of `keys.len()` shared address and follow it. The wallet's own
/// key must be one of `keys`. The address stays hidden until the file was saved
/// ([`multisig_export`], then [`multisig_file_saved`]).
pub fn multisig_create(
    k: u32,
    keys: Vec<String>,
    label: String,
) -> Result<MultisigAccountInfo, YewError> {
    with_open(|o| {
        let policy = crate::multisig::MultisigPolicy::create(o.wallet.network, i64::from(k), &keys)
            .map_err(|e| refusal(e.into()))?;
        let record = policy.to_record(o.wallet.network);
        join_record(o, &record, label, false)
    })
}

/// Follow the shared address of an account file. Refused when none of its keys is the wallet's,
/// unless `watch_only`. The text is parsed by the core only.
pub fn multisig_join(
    record: String,
    label: String,
    watch_only: bool,
) -> Result<MultisigAccountInfo, YewError> {
    with_open(|o| join_record(o, &record, label, watch_only))
}

fn join_record(
    o: &mut Open,
    record: &str,
    label: String,
    watch_only: bool,
) -> Result<MultisigAccountInfo, YewError> {
    if record.len() > crate::multisig::MAX_RECORD_SIZE {
        return Err(YewError::new(
            ErrorKind::Refused,
            refusal_text("pqmultisig-record-mismatch").unwrap_or_default(),
        ));
    }
    let options = crate::multisig_send::ImportOptions {
        label,
        watch_only,
        ..Default::default()
    };
    let a = crate::multisig_send::import_account(&o.wallet, record.trim(), &options)
        .map_err(refusal)?;
    let id = keys::hex(&a.policy.hash());
    multisig_infos(&o.wallet)?
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| YewError::new(ErrorKind::Other, "the account was not kept"))
}

/// The shared addresses the wallet follows, as of the last sync.
pub fn multisig_accounts() -> Result<Vec<MultisigAccountInfo>, YewError> {
    with_open(|o| multisig_infos(&o.wallet))
}

/// The account file of `id`, to save or share (public: keys' hashes and k).
pub fn multisig_export(id: String) -> Result<String, YewError> {
    with_open(|o| {
        let a = account_by_id(&o.wallet, &id)?;
        Ok(a.policy.to_record(o.wallet.network))
    })
}

/// The user saved or shared the account file of `id`: its address may be shown from now on.
pub fn multisig_file_saved(id: String) -> Result<MultisigAccountInfo, YewError> {
    with_open(|o| {
        account_by_id(&o.wallet, &id)?;
        o.wallet
            .store
            .set_meta(&saved_key(&id), "1")
            .map_err(store_err)?;
        multisig_infos(&o.wallet)?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| YewError::new(ErrorKind::Other, "the account was not kept"))
    })
}

fn draft_info(
    w: &Wallet,
    d: &crate::multisig_send::MultisigDraft,
    checked: bool,
) -> Result<MultisigDraftInfo, YewError> {
    let network = w.network;
    let v = d.view();
    let names = |places: &[usize]| -> Vec<String> {
        places
            .iter()
            .map(|i| v.policy.key_address(network, *i))
            .collect()
    };
    let guard = crate::multisig_send::guard(w, d).ok();
    let mut notes: Vec<String> = v.send_refusal().into_iter().collect();
    notes.extend(v.relay_refusals.iter().cloned());
    Ok(MultisigDraftInfo {
        id: keys::hex(&d.id()),
        text: d.to_text(),
        from: v.policy.address(network),
        inputs: v
            .inputs
            .iter()
            .map(|(op, amount)| MultisigInput {
                outpoint: format!("{}:{}", txid_hex(&op.txid), op.n),
                amount_zat: *amount,
            })
            .collect(),
        outputs: v
            .outputs
            .iter()
            .map(|out| MultisigOutput {
                address: crate::multisig_send::output_address(network, &out.script_pubkey),
                amount_zat: out.value,
                change: v.is_change(out),
            })
            .collect(),
        fee_zat: v.fee,
        expiry_height: i64::from(v.expiry_height),
        signed: v.signers.len() as u32,
        needed: v.policy.k() as u32,
        signers: names(&v.signers),
        invalid_signers: names(&v.invalid_signers),
        checked,
        complete: v.complete(),
        lines: v.lines(network, checked),
        notes,
        unusual_fee_ack: guard.as_ref().and_then(|g| g.ack.clone()),
        fee_note: guard.and_then(|g| g.note),
    })
}

fn parse_draft(w: &Wallet, text: &str) -> Result<crate::multisig_send::MultisigDraft, YewError> {
    if text.len() > crate::multisig_send::MAX_CONTAINER_TEXT + 2 {
        return Err(YewError::new(
            ErrorKind::Refused,
            refusal_text("pqmultisig-container-malformed").unwrap_or_default(),
        ));
    }
    crate::multisig_send::MultisigDraft::from_text(w.network, text.trim_end())
        .map_err(|e| refusal(e.into()))
}

/// A new payment from the shared address `id` to `to`, unsigned; its coins are locked to it. The
/// file goes to each co-signer. `expiry_delta`: blocks until it expires, 4 to 34,560 (default
/// 1,152). Judged against the last sync.
pub fn multisig_draft_new(
    id: String,
    to: String,
    zat: i64,
    subtract_fee: bool,
    expiry_delta: Option<u32>,
) -> Result<MultisigDraftInfo, YewError> {
    with_open(|o| {
        let a = account_by_id(&o.wallet, &id)?;
        let next = crate::multisig_send::NextBlock::of(&o.wallet, None).map_err(refusal)?;
        let options = crate::multisig_send::SpendOptions {
            subtract_fee,
            expiry_delta,
            ..Default::default()
        };
        let p = crate::multisig_send::build_spend(
            &o.wallet,
            &a.policy.hash(),
            &[(to, zat)],
            &options,
            &next,
        )
        .map_err(refusal)?;
        crate::multisig_send::keep_spend(&o.wallet, &p).map_err(refusal)?;
        draft_info(&o.wallet, &p.draft, false)
    })
}

/// A payment file as the core reads it, its coins compared with the chain (connects). A coin that
/// differs from the chain is refused here, before anything can be signed.
pub fn multisig_describe(text: String) -> Result<MultisigDraftInfo, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let d = parse_draft(&o.wallet, &text)?;
            ensure_conn(o).await?;
            let conn = o.conn.as_mut().expect("connected");
            d.check_amounts(&conn.compact)
                .await
                .map_err(|e| refusal(e.into()))?;
            draft_info(&o.wallet, &d, true)
        })
    })
}

/// Sign a payment file with this wallet's keys, after its coins were compared with the chain
/// again. Returns the file with the new signatures (kept in the wallet too).
pub fn multisig_sign(
    text: String,
    accept_unusual_fee: Option<String>,
) -> Result<MultisigDraftInfo, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let mut d = parse_draft(&o.wallet, &text)?;
            let next = crate::multisig_send::NextBlock::of(&o.wallet, None).map_err(refusal)?;
            ensure_conn(o).await?;
            let conn = o.conn.as_mut().expect("connected");
            let checked = d
                .check_amounts(&conn.compact)
                .await
                .map_err(|e| refusal(e.into()))?;
            crate::multisig_send::sign_checked(
                &o.wallet,
                &mut d,
                &checked,
                &next,
                accept_unusual_fee.as_deref(),
            )
            .map_err(refusal)?;
            let kept = crate::multisig_send::keep_draft(&o.wallet, &d).map_err(refusal)?;
            draft_info(&o.wallet, &kept, true)
        })
    })
}

/// Join copies of one payment signed by different key holders. Files of different payments are
/// refused.
pub fn multisig_combine(texts: Vec<String>) -> Result<MultisigDraftInfo, YewError> {
    with_open(|o| {
        let drafts = texts
            .iter()
            .map(|t| parse_draft(&o.wallet, t))
            .collect::<Result<Vec<_>, _>>()?;
        let d = crate::multisig_send::MultisigDraft::combine_all(&drafts)
            .map_err(|e| refusal(e.into()))?;
        draft_info(&o.wallet, &d, false)
    })
}

/// Send a payment with enough signatures: coins compared again, then both gate layers. Fewer than
/// k signatures, an expired payment and a changed coin are refused.
pub fn multisig_send(
    text: String,
    accept_unusual_fee: Option<String>,
) -> Result<SendResult, YewError> {
    with_open_async(|o| {
        Box::pin(async move {
            let d = parse_draft(&o.wallet, &text)?;
            let next = crate::multisig_send::NextBlock::of(&o.wallet, None).map_err(refusal)?;
            ensure_conn(o).await?;
            let Open { wallet, conn, .. } = o;
            let conn = conn.as_mut().expect("connected");
            let checked = d
                .check_amounts(&conn.compact)
                .await
                .map_err(|e| refusal(e.into()))?;
            let (txid, validation) = crate::multisig_send::send_checked(
                wallet,
                &mut conn.compact,
                &mut conn.validator,
                &d,
                &checked,
                &next,
                accept_unusual_fee.as_deref(),
            )
            .await
            .map_err(refusal)?;
            Ok(SendResult {
                txid,
                verdict: validation.map(|v| v.verdict).unwrap_or_default(),
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::Transaction;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn tmp_dir(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("yew-api-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    /// The source of a mint: the public balance, the private one, an sqf…/sqs… address. A Bonsai
    /// address is refused by name, on the networks that have them.
    #[test]
    fn a_mint_names_no_bonsai_source() {
        use crate::build::mint::{MintSource, NO_MINT_FROM_BONSAI};
        let regtest = params::Network::Regtest;
        let id = |scheme| crate::pq::PqKeyId {
            scheme,
            hash: [7; 32],
        };
        let address = |scheme| keys::encode_pq_yec(regtest, &id(scheme)).unwrap();
        assert_eq!(mint_source_of(regtest, " "), Ok(MintSource::Ecc));
        assert_eq!(mint_source_of(regtest, "private"), Ok(MintSource::Sapling));
        for scheme in [1, 2] {
            let source = mint_source_of(regtest, &address(scheme));
            assert_eq!(source, Ok(MintSource::Pq(id(scheme))));
        }
        let e = mint_source_of(regtest, &address(3)).unwrap_err();
        assert_eq!(
            (e.kind, e.message.as_str()),
            (ErrorKind::Input, NO_MINT_FROM_BONSAI)
        );
        let e = mint_source_of(regtest, "nonsense").unwrap_err();
        assert!(e.message.starts_with("Fund the mint from"), "{e}");
    }

    #[test]
    fn locked_and_stubs_and_lifecycle() {
        lock();
        assert!(!is_unlocked());
        assert_eq!(balances().unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(
            receive_address(ReceiveKind::Transparent, false)
                .unwrap_err()
                .kind,
            ErrorKind::Locked
        );
        assert_eq!(new_shielded_address().unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(params_status().unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(history(0, 10).unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(
            mint_estimate(100, 10, String::new()).unwrap_err().kind,
            ErrorKind::Locked
        );
        assert_eq!(vaults().unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(mints().unwrap_err().kind, ErrorKind::Locked);
        // A malformed vault txid is refused before the wallet is looked at.
        let terms = ClaimTerms {
            max_burn_cents: 10_000,
            min_out_zat: 1,
            accept_unusual_fee: None,
        };
        assert_eq!(
            claim("x".into(), terms.clone()).unwrap_err().kind,
            ErrorKind::Input
        );
        // A claim without the confirmed bounds is refused (H-9.3).
        let unbounded = ClaimTerms {
            max_burn_cents: 0,
            min_out_zat: 0,
            accept_unusual_fee: None,
        };
        assert_eq!(
            claim("ab".repeat(32), unbounded).unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(mint_availability().unwrap_err().kind, ErrorKind::Locked);
        assert_eq!(
            claim("ab".repeat(32), terms).unwrap_err().kind,
            ErrorKind::Locked
        );
        assert_eq!(
            redeem_preview("zz".into()).unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            redeem_confirm("nope".into()).unwrap_err().kind,
            ErrorKind::Locked
        );

        // Default endpoints: none for mainnet, the fast testnet's server (TLS) for testnet (beta3
        // item 17), the devnet for regtest (W5).
        assert!(default_servers(NetworkId::Mainnet).is_empty());
        let t = default_servers(NetworkId::Testnet);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].address, "fastnet-lightwallet.ycash.team:443");
        assert!(!t[0].plain);
        assert!(default_servers(NetworkId::Regtest)[0].plain);
        // A plain connection is refused on testnet too, before anything is opened.
        assert_eq!(
            probe_server("127.0.0.1:1".into(), true, None, NetworkId::Testnet)
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        // A plain connection is refused on mainnet before anything is opened.
        let e = unlock(
            PHRASE.into(),
            String::new(),
            NetworkId::Mainnet,
            "127.0.0.1:1".into(),
            true,
            None,
            tmp_dir("main"),
        )
        .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Input);
        // A pin that is not a PEM certificate is refused before anything is opened (G-4).
        assert_eq!(
            probe_server(
                "lwd.example.org:443".into(),
                false,
                Some("garbage".into()),
                NetworkId::Mainnet
            )
            .unwrap_err()
            .kind,
            ErrorKind::Input
        );

        // Mainnet is Falcon from day one: the created wallet's YED address is its 53-character
        // Falcon holder (`yb…`), the one Receive shows, not the P2PKH form (device run, q flow).
        let m = create_wallet(
            Some(PHRASE.into()),
            String::new(),
            Some(5),
            NetworkId::Mainnet,
            "lwd.example.org:443".into(),
            false,
            None,
            tmp_dir("main-created"),
        )
        .unwrap();
        assert_eq!(
            (m.address_ye.len(), &m.address_ye[..2]),
            (53, "yb"),
            "{}",
            m.address_ye
        );
        assert_eq!(
            receive_address(ReceiveKind::Yed, false).unwrap().ye,
            m.address_ye
        );
        // The address list shows the Falcon holders too; the P2PKH form is the WIF export's.
        let listed = addresses().unwrap();
        assert!(!listed.is_empty());
        for a in &listed {
            assert_eq!(a.ye.len(), 53, "{a:?}");
            assert!(a.path.ends_with("(Falcon holder)"), "{a:?}");
        }
        assert!(listed.iter().any(|a| a.ye == m.address_ye));
        let w = export_wif(listed[0].s.clone()).unwrap();
        assert_eq!((w.address_ye.len(), &w.address_ye[..2]), (35, "yb"));
        lock();

        // download_params reports every failure as its stream's last event (`error`), never as
        // a returned error the generated Dart would leave unawaited.
        for url in ["not a url", "https://params.example/"] {
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = events.clone();
            download_params_to(url.into(), move |p| sink.lock().unwrap().push(p));
            let events = events.lock().unwrap();
            let last = events.last().expect("a terminal event");
            assert!(
                !last.finished && !last.error.is_empty(),
                "{url}: {events:?}"
            );
        }

        let dir = tmp_dir("regtest");
        let c = create_wallet(
            None,
            String::new(),
            Some(5),
            NetworkId::Regtest,
            "127.0.0.1:1".into(),
            true,
            None,
            dir.clone(),
        )
        .unwrap();
        let words = c
            .seed_words
            .clone()
            .expect("generated words are returned once");
        assert_eq!(words.split_whitespace().count(), 12);
        assert!(c.address_ye.starts_with("yr"));
        assert!(is_unlocked());
        let again = create_wallet(
            None,
            String::new(),
            None,
            NetworkId::Regtest,
            "127.0.0.1:1".into(),
            true,
            None,
            dir.clone(),
        )
        .unwrap_err();
        assert_eq!(again.kind, ErrorKind::AlreadyOpen);

        let b = balances().unwrap();
        assert_eq!(b.yed_cents, 0);
        assert_eq!(b.yed_send_min_zat, 21_000);
        let a = receive_address(ReceiveKind::Transparent, false).unwrap();
        assert_eq!(a.ye, c.address_ye);
        assert!(a.s.starts_with("sm"));
        assert_eq!(a.address, a.s);
        assert_eq!(a.path, "m/44'/347'/0'/0/0");
        let y = receive_address(ReceiveKind::Yed, false).unwrap();
        assert_eq!(
            (y.address.as_str(), y.kind),
            (a.ye.as_str(), ReceiveKind::Yed)
        );
        // Shielded (S2): the default ys1… address of the same seed, then diversified ones that
        // stick until the next "new address"; offline, before any sync.
        let z0 = receive_address(ReceiveKind::Shielded, false).unwrap();
        assert!(z0.address.starts_with("yregtestsapling1"), "{}", z0.address);
        assert!(z0.ye.is_empty() && z0.s.is_empty() && z0.covered_by_seed);
        assert!(z0.path.starts_with("m/32'/347'/0' diversifier "));
        let z1 = new_shielded_address().unwrap();
        assert_ne!(z1.address, z0.address);
        assert_eq!(receive_address(ReceiveKind::Shielded, true).unwrap(), z1);
        let z2 = new_shielded_address().unwrap();
        assert!(z2.address != z1.address && z2.address != z0.address);
        // No private balance yet, nothing sendable; the parameters are not downloaded.
        let b = balances().unwrap();
        assert_eq!((b.yec_shielded_zat, b.shielded_sendable), (0, false));
        let ps = params_status().unwrap();
        assert!(!ps.ready && ps.missing_bytes == ps.total_bytes && ps.total_bytes == 51_551_256);
        // A bad parameters source is an input error before anything is fetched.
        assert_eq!(
            download_params_checked("ftp://nowhere/").unwrap_err().kind,
            ErrorKind::Input
        );
        // The private store sits beside the transparent file.
        assert!(std::path::Path::new(&dir)
            .join("shielded/yew-regtest/wallet.sqlite")
            .is_file());
        let e = export_wif(a.ye.clone()).unwrap();
        assert_eq!(e.address_s, a.s);
        assert!(e.covered_by_seed);
        let foreign = keys::AddressKey::from_secret(
            secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
        );
        let imported = import_wif(foreign.wif(Network::Regtest), Some(2)).unwrap();
        assert!(!imported.covered_by_seed);
        assert_eq!(addresses().unwrap().len(), 41);
        assert!(history(0, 0).unwrap().rows.is_empty());
        // W4, no network: an empty table, an empty vault list, an unknown row id.
        assert!(mints().unwrap().is_empty());
        assert!(vaults().unwrap().is_empty());
        assert_eq!(mint_status(7).unwrap_err().kind, ErrorKind::Input);
        assert_eq!(
            mint_estimate(0, 10, String::new()).unwrap_err().kind,
            ErrorKind::Input
        );
        // Above u32 (audit G-9): refused before any network call.
        assert_eq!(
            mint_estimate(u32::MAX as i64 + 1, 48, String::new())
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        // review YEW-REVIEW-10 L2: a start needs an estimate this wallet issued (none yet)
        let terms = MintTerms {
            collateral_zat: 1_000,
            fee_zat: 0,
            payee: String::new(),
            term_class: "A".into(),
            accept_unusual_fee: None,
            from: String::new(),
            carrier_fee_zat: 1_000,
            accept_unusual_carrier_fee: None,
            allow_note_lookup: false,
        };
        assert_eq!(
            mint_start(100, 48, terms).unwrap_err().kind,
            ErrorKind::PreviewExpired
        );
        assert_eq!(
            send_yec_confirm("nope".into()).unwrap_err().kind,
            ErrorKind::PreviewExpired
        );
        assert_eq!(
            redeem_confirm("nope".into()).unwrap_err().kind,
            ErrorKind::PreviewExpired
        );
        // No server behind 127.0.0.1:1: the network error surfaces as such.
        assert_eq!(status().unwrap_err().kind, ErrorKind::Network);

        lock();
        assert!(!is_unlocked());
        // Reopen with the same words, a different seed is refused by the file.
        let id = unlock(
            words,
            String::new(),
            NetworkId::Regtest,
            "127.0.0.1:1".into(),
            true,
            None,
            dir.clone(),
        )
        .unwrap();
        assert_eq!(id, c.wallet_id);
        lock();
        let e = unlock(
            PHRASE.into(),
            String::new(),
            NetworkId::Regtest,
            "127.0.0.1:1".into(),
            true,
            None,
            dir,
        )
        .unwrap_err();
        assert!(e.message.contains("another seed"), "{e}");
        lock();
    }

    /// [`download_params`]'s checks before the sink is used (a `StreamSink` needs the bridge).
    fn download_params_checked(base_url: &str) -> Result<(), YewError> {
        sapling_params::ParamsSource::parse(base_url)
            .map(|_| ())
            .map_err(|e| YewError::new(ErrorKind::Input, e.to_string()))
    }

    #[test]
    fn w4_rows_map_to_screen_flags() {
        use crate::store::{MintKind, MintRow, MintState, VaultRow};
        let row = MintRow {
            id: 3,
            kind: MintKind::Mint,
            state: MintState::CarrierConfirmed,
            created_height: 500,
            cents: 25_000,
            lock_blocks: 20,
            term_class: "A".into(),
            ref_height: 498,
            lock_height: 518,
            claim_height: 538,
            collateral_zat: 950_000_000,
            fee_zat: 1_000,
            payee: String::new(),
            attest_fee_zat: 0,
            attest_payee: String::new(),
            residual_zat: 0,
            bundle: vec![],
            bundle_seqs: "0,1".into(),
            carrier_hash160: [1; 20],
            owner_hash160: [2; 20],
            carrier_txid: [0xab; 32],
            carrier_vout: 0,
            main_txid: [0; 32],
            sweep_txid: [0; 32],
            expiry_height: 538,
            vault_txid: [0; 32],
            owner: None,
            note: String::new(),
        };
        // Window open at tip 500: 500 + 1 + 3 <= 538, 34 blocks left; finish allowed.
        let s = mint_status_of(&row, 500);
        assert_eq!(
            (s.mint_id, s.kind.as_str(), s.state.as_str()),
            (3, "mint", "CARRIER_CONFIRMED")
        );
        assert!(s.in_progress && s.window_open && s.can_finish && !s.can_sweep);
        assert_eq!(s.blocks_left, 34);
        assert_eq!(s.carrier_txid, txid_hex(&[0xab; 32]));
        assert!(s.main_txid.is_empty() && s.vault_txid.is_empty());
        // The window closes at 535 (`CheckExpiry`): no finish, nothing to sweep yet either
        // (the sync loop marks the row LAPSED, the API never guesses).
        let s = mint_status_of(&row, 535);
        assert!(!s.window_open && !s.can_finish && s.blocks_left == 0 && !s.can_sweep);
        let lapsed = MintRow {
            state: MintState::Lapsed,
            ..row.clone()
        };
        let s = mint_status_of(&lapsed, 540);
        assert!(s.can_sweep && !s.in_progress);
        let done = MintRow {
            state: MintState::Done,
            main_txid: [0xcd; 32],
            ..row.clone()
        };
        let s = mint_status_of(&done, 540);
        assert!(!s.in_progress && !s.can_finish && s.main_txid == txid_hex(&[0xcd; 32]));

        // In-term claims (IT-1, D-IT-15): minted at R = 498, so ownerHeight = appHeight = 499.
        let vault = VaultRow {
            txid: [0xef; 32],
            vout: 0,
            status: "ACTIVE".into(),
            owner_hash160: [2; 20],
            owner: crate::pq::PqKeyId {
                scheme: 1,
                hash: [3; 32],
            },
            term_class: "A".into(),
            lock_height: 518,
            claim_height: 538,
            collateral_zat: 950_000_000,
            minted_cents: 25_000,
            mint_height: 501,
            claimable: false,
            underwater_at: 400_000,
            sweep_before: 0,
            close_height: 0,
            closing_txid: String::new(),
            void_reason: String::new(),
            updated_height: 510,
            owner_height: 499,
            app_height: 499,
            p_mint: 520_000,
            cancel: Default::default(),
        };
        const NOW: i64 = 1_790_000_000;
        let v = vault_summary(&vault, 510, Some(520_000), Network::Regtest, &[], NOW);
        // Y2: a spend of it pending (locked `spent-by`): no second redeem, release or renew; the
        // pending spend's txid is the row's closing txid while it is open.
        let pending = with_pending_spend(v.clone(), Some("5e".repeat(32)));
        assert!(pending.open && !pending.redeemable && !pending.releasable && !pending.renewable);
        assert_eq!(pending.closing_txid, "5e".repeat(32));
        assert_eq!(with_pending_spend(v.clone(), None), v);
        // The owner redeems at any height after the mint; before lockHeight with the early fee.
        assert!(v.open && v.redeemable && !v.releasable && !v.underwater);
        assert_eq!((v.blocks_until_redeem, v.blocks_until_term_end), (0, 8));
        assert!(v.early_redeem && v.in_term_claims);
        assert_eq!(
            (v.early_redeem_fee_bps, v.early_redeem_fee_zat),
            (500, 2_403_846_154) // IT-9′: 5 % of the $250 debt at the vault's pMint $0.52
        );
        assert_eq!(v.early_redeem_fee_usd_cents, 1_250);
        // FEE-1′ of the $250 debt: 1 % = $2.50, at $0.52
        assert_eq!(
            (v.protocol_fee_cents, v.protocol_fee_zat, v.p_mint_micro_usd),
            (250, 480_769_231, 520_000)
        );
        assert_eq!(
            (v.claim_threshold_bps, v.claim_price_micro_usd),
            (12_500, 520_000)
        );
        // $0.52 is more than 25 % above the claimable-at $0.40: no warning; the branch is open.
        assert!(!v.near_threshold && !v.claim_warning && v.claim_open);
        assert_eq!(v.lock_time_secs, NOW + 8 * 75);
        assert_eq!(v.claim_time_secs, NOW + 28 * 75);
        assert!(!v.renewable);
        // No mints row: the renew lock is lockHeight − mintHeight clamped into class A (48..96).
        assert_eq!(v.renew_lock_blocks, 48);
        // Within 25 % above it ($0.49 < $0.50): the warning, and the vault is not claimable yet.
        let v = vault_summary(&vault, 510, Some(490_000), Network::Regtest, &[], NOW);
        assert!(v.near_threshold && v.claim_warning && !v.claimable && !v.underwater);
        // Claimable now (the node's judgement): the warning, not the "near" state.
        let claimable = VaultRow {
            claimable: true,
            ..vault.clone()
        };
        let v = vault_summary(&claimable, 510, Some(390_000), Network::Regtest, &[], NOW);
        assert!(v.claimable && v.claim_warning && !v.near_threshold && v.underwater);
        // The block before lockHeight is the last early one: a redeem then confirms at lockHeight.
        let v = vault_summary(&vault, 516, Some(520_000), Network::Regtest, &[], NOW);
        assert!(v.early_redeem && v.early_redeem_fee_zat == 2_403_846_154);
        // shown in dollars: the debt's share, exact (rpcversion 8), whatever the price now
        assert_eq!(v.early_redeem_fee_usd_cents, 1_250);
        let v = vault_summary(&vault, 517, Some(520_000), Network::Regtest, &[], NOW);
        assert!(!v.early_redeem && v.early_redeem_fee_zat == 0 && !v.renewable);
        assert_eq!(v.early_redeem_fee_usd_cents, 0);
        let row_for_vault = MintRow {
            vault_txid: [0xef; 32],
            lock_blocks: 60,
            ..row.clone()
        };
        let v = vault_summary(&vault, 536, None, Network::Regtest, &[row_for_vault], NOW);
        assert!(v.renewable && !v.claim_warning && v.renew_lock_blocks == 60);
        assert_eq!(v.lock_time_secs, NOW - 18 * 75);
        assert_eq!(v.cents, 25_000);
        // C-10: the owner address is the 53-character post-quantum form, never the holder's.
        assert_eq!(
            v.owner_address,
            keys::encode_pq_yellowback(Network::Regtest, &vault.owner).unwrap()
        );
        assert_eq!(v.owner_address.len(), 53);
        assert_ne!(
            v.owner_address,
            keys::encode_yellowback(Network::Regtest, &[2; 20])
        );
        // A row migrated from schema v3, not refreshed yet: judged by lockHeight until GetVault.
        let migrated = VaultRow {
            owner_height: 0,
            app_height: 0,
            ..vault.clone()
        };
        let v = vault_summary(&migrated, 510, None, Network::Regtest, &[], NOW);
        assert!(!v.redeemable && v.blocks_until_redeem == 8 && !v.claim_open);
        let void = VaultRow {
            status: "VOID".into(),
            void_reason: "abandoned".into(),
            ..vault.clone()
        };
        let v = vault_summary(&void, 540, None, Network::Regtest, &[], NOW);
        assert!(v.open && v.releasable && !v.redeemable && !v.underwater);
        assert!(!v.renewable && !v.claim_warning && !v.early_redeem);
        let closed = VaultRow {
            status: "CLOSED".into(),
            close_height: 520,
            ..vault
        };
        let v = vault_summary(&closed, 540, Some(100_000), Network::Regtest, &[], NOW);
        assert!(!v.open && !v.redeemable && !v.underwater && v.close_height == 520);
        assert!(!v.renewable && !v.claim_warning && !v.claim_open);
        // Mainnet, class B (91–180 d): the early-redeem fee is 2.5 % of the debt (IT-9′): $6.25 at $0.52.
        let main = VaultRow {
            term_class: "B".into(),
            lock_height: 1_100_000,
            claim_height: 1_134_560,
            mint_height: 930_000,
            owner_height: 929_998,
            app_height: 929_998,
            status: "ACTIVE".into(),
            void_reason: String::new(),
            ..void.clone()
        };
        let v = vault_summary(&main, 1_000_000, None, Network::Mainnet, &[], NOW);
        assert!(v.redeemable && v.early_redeem && !v.renewable && !v.claim_warning);
        assert_eq!(
            (
                v.early_redeem_fee_bps,
                v.early_redeem_fee_zat,
                v.early_redeem_fee_usd_cents
            ),
            (250, 1_201_923_077, 625)
        );
        assert_eq!(v.renew_lock_blocks, 170_000);
    }

    /// The per-vault cancel limit (CAN-2, CAN-3) on the vault summary: the count, the co-signers a
    /// cancel now needs, the end of the quiet period, and the held leftovers with why they wait.
    #[test]
    fn vault_summary_cancel_limit() {
        use crate::store::{VaultCancel, VaultRow};
        let base = VaultRow {
            txid: [0xab; 32],
            vout: 0,
            status: "ACTIVE".into(),
            owner_hash160: [2; 20],
            owner: crate::pq::PqKeyId {
                scheme: 1,
                hash: [2; 32],
            },
            term_class: "A".into(),
            lock_height: 900,
            claim_height: 900,
            collateral_zat: 1_000_000_000,
            minted_cents: 10_000,
            mint_height: 90,
            claimable: false,
            underwater_at: 0,
            sweep_before: 0,
            close_height: 0,
            closing_txid: String::new(),
            void_reason: String::new(),
            updated_height: 150,
            owner_height: 91,
            app_height: 91,
            p_mint: 520_000,
            cancel: VaultCancel {
                count: 0,
                required: 1,
                quiet_until: 0,
                held_residuals: vec![],
            },
        };
        const NOW: i64 = 1_790_000_000;
        let never = vault_summary(&base, 150, None, Network::Regtest, &[], NOW);
        assert_eq!(
            (
                never.cancel_count,
                never.cancels_required,
                never.cancel_quiet_until,
                never.blocks_until_quiet_end
            ),
            (0, 1, 0, 0)
        );
        assert!(never.held_residuals == 0 && never.held_reason.is_empty());
        let cancelled = VaultRow {
            cancel: VaultCancel {
                count: 2,
                required: 3,
                quiet_until: 190,
                held_residuals: vec![crate::tx::OutPoint {
                    txid: [5; 32],
                    n: 1,
                }],
            },
            ..base.clone()
        };
        let v = vault_summary(&cancelled, 150, None, Network::Regtest, &[], NOW);
        assert_eq!(
            (
                v.cancel_count,
                v.cancels_required,
                v.cancel_quiet_until,
                v.blocks_until_quiet_end,
                v.held_residuals
            ),
            (2, 3, 190, 39, 1)
        );
        assert!(
            v.held_reason.contains("190") && !v.held_reason.starts_with("intent-"),
            "{}",
            v.held_reason
        );
        // Past the quiet period and not claimable: the release may pass, no reason shown.
        let v = vault_summary(&cancelled, 189, None, Network::Regtest, &[], NOW);
        assert!(v.blocks_until_quiet_end == 0 && v.held_reason.is_empty());
        // Claimable: still held.
        let claimable = VaultRow {
            claimable: true,
            ..cancelled.clone()
        };
        let v = vault_summary(&claimable, 300, None, Network::Regtest, &[], NOW);
        assert!(
            v.held_reason.contains("can be claimed"),
            "{}",
            v.held_reason
        );
    }

    #[test]
    fn sync_checks() {
        assert!(check_seed_words(PHRASE.into()).is_ok());
        assert_eq!(
            check_seed_words("abandon x".into()).unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            generate_seed_words(24).unwrap().split_whitespace().count(),
            24
        );
        let ok = validate_address(
            NetworkId::Regtest,
            keys::encode_yellowback(Network::Regtest, &[1; 20]),
        );
        assert!(ok.valid && ok.yellowback_form && ok.kind == "p2pkh");
        let bad = validate_address(NetworkId::Regtest, "ye-not-an-address".into());
        assert!(!bad.valid && !bad.message.is_empty());
        // The post-quantum forms (rpcversion 7; D-Q-20): a Falcon holder is valid (the builder
        // applies the Falcon rule), an SLH-DSA owner never a payment address (C-10), sq… known.
        let id = |scheme| crate::pq::PqKeyId {
            scheme,
            hash: [3; 32],
        };
        let f = validate_address(
            NetworkId::Regtest,
            keys::encode_pq_yellowback(Network::Regtest, &id(2)).unwrap(),
        );
        assert!(f.valid && f.kind == "pq" && f.yellowback_form);
        let o = validate_address(
            NetworkId::Regtest,
            keys::encode_pq_yellowback(Network::Regtest, &id(1)).unwrap(),
        );
        assert!(!o.valid && o.kind == "pq_owner" && o.message.contains("vault-owner"));
        let q = validate_address(
            NetworkId::Regtest,
            keys::encode_pq_yec(Network::Regtest, &id(1)).unwrap(),
        );
        assert!(q.valid && q.kind == "pq_yec" && q.message.is_empty());
        // the node's regtest pair (lightwalletd-dd q/pqaddr pqPlainVectors): rq… is a YEC address
        let n = validate_address(
            NetworkId::Regtest,
            "rqf37MAujTiHQadywBQeNWk42bweehqf1UdcCrXg4oAqhqZQhCebM".into(),
        );
        assert!(n.valid && n.kind == "pq_yec" && !n.yellowback_form, "{n:?}");
        let m = validate_address(
            NetworkId::Mainnet,
            "sqf3ARYKcaUk1YK34TAkwvGjSQRuLkLH2sCqnofzQ1Fr59eA2Past".into(),
        );
        assert!(m.valid && m.kind == "pq_yec", "{m:?}");
        // the pre-D-9 form of the same key (D-9: refused, never read as an address)
        let old = validate_address(
            NetworkId::Mainnet,
            "sq4ekeYR7pAE7ByLpq428jfiHrrsVyMnSTs58MNJeFMXDFL63vTbT".into(),
        );
        assert!(!old.valid && old.kind.is_empty(), "{old:?}");
        assert!(validate_address(
            NetworkId::Regtest,
            "sqf3ARYKcaUk1YK34TAkwvGjSQRuLkLH2sCqnofzQ1Fr59eA2Past".into()
        )
        .kind
        .is_empty());
        // a mainnet PQ address on regtest is nothing
        assert!(validate_address(
            NetworkId::Regtest,
            keys::encode_pq_yellowback(Network::Mainnet, &id(2)).unwrap()
        )
        .kind
        .is_empty());
        // Private addresses are kind `sapling` on their own network only (S4; the app no longer
        // guesses by prefix).
        for (net, id) in [
            (Network::Mainnet, NetworkId::Mainnet),
            (Network::Testnet, NetworkId::Testnet),
            (Network::Regtest, NetworkId::Regtest),
        ] {
            let z = crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", net)
                .unwrap()
                .default_address()
                .1;
            let c = validate_address(id, z.clone());
            assert!(
                c.valid && c.kind == "sapling" && !c.yellowback_form,
                "{z}: {c:?}"
            );
            let other = if id == NetworkId::Mainnet {
                NetworkId::Regtest
            } else {
                NetworkId::Mainnet
            };
            assert!(!validate_address(other, z).valid);
        }
        assert!(validate_address(NetworkId::Mainnet, "ys1x".into())
            .kind
            .is_empty());
        assert_eq!(format_yec(21_000), "0.00021000");
        assert!(!core_version().is_empty());
    }

    /// A stand-in lightwalletd for the confirm path (HTTP/2, gRPC framing, trailers): it has no
    /// Yellowback service, knows the transactions in `txs`, and answers `SendTransaction` from
    /// `refusals`, front first; once that is empty it takes the transaction. Every transaction
    /// sent to it is kept in `sent`.
    #[derive(Default)]
    struct Lwd {
        tip: u64,
        txs: Vec<Vec<u8>>,
        refusals: Vec<(i32, String)>,
        sent: Vec<Vec<u8>>,
    }

    impl Lwd {
        fn answer(&mut self, method: &str, body: &[u8]) -> Result<Vec<u8>, u32> {
            use crate::net::rpc;
            use prost::Message;
            match method {
                "GetLightdInfo" => Ok(rpc::LightdInfo {
                    chain_name: "regtest".into(),
                    taddr_support: true,
                    consensus_branch_id: format!("{:08x}", params::VAULT_BRANCH_ID),
                    block_height: self.tip,
                    ..Default::default()
                }
                .encode_to_vec()),
                "GetLatestBlock" => Ok(rpc::BlockId {
                    height: self.tip,
                    hash: vec![],
                }
                .encode_to_vec()),
                "GetTransaction" => {
                    let f = rpc::TxFilter::decode(body).unwrap();
                    self.txs
                        .iter()
                        .find(|raw| Transaction::parse(raw).unwrap().1[..] == f.hash[..])
                        .map(|raw| {
                            rpc::RawTransaction {
                                data: raw.clone(),
                                height: 10,
                            }
                            .encode_to_vec()
                        })
                        .ok_or(5)
                }
                "SendTransaction" => {
                    let raw = rpc::RawTransaction::decode(body).unwrap().data;
                    let txid = txid_hex(&Transaction::parse(&raw).unwrap().1);
                    self.sent.push(raw);
                    let (error_code, error_message) = if self.refusals.is_empty() {
                        (0, format!("\"{txid}\""))
                    } else {
                        self.refusals.remove(0)
                    };
                    Ok(rpc::SendResponse {
                        error_code,
                        error_message,
                    }
                    .encode_to_vec())
                }
                // no Yellowback service, and nothing else is asked on this path
                _ => Err(12),
            }
        }
    }

    fn listen(lwd: std::sync::Arc<std::sync::Mutex<Lwd>>) -> Server {
        use tonic::codegen::http;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            while let Ok((s, _)) = l.accept().await {
                let lwd = lwd.clone();
                tokio::spawn(async move {
                    let mut c = h2::server::handshake(s).await.unwrap();
                    while let Some(Ok((req, mut out))) = c.accept().await {
                        let lwd = lwd.clone();
                        tokio::spawn(async move {
                            let method = req.uri().path().rsplit('/').next().unwrap().to_string();
                            let mut body = Vec::new();
                            let mut b = req.into_body();
                            while let Some(Ok(d)) = b.data().await {
                                let _ = b.flow_control().release_capacity(d.len());
                                body.extend_from_slice(&d);
                            }
                            let answer = lwd.lock().unwrap().answer(&method, &body[5..]);
                            let head = http::Response::builder()
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut s = out.send_response(head, false).unwrap();
                            let mut trailers = http::HeaderMap::new();
                            let status = match answer {
                                Ok(m) => {
                                    let mut f = vec![0u8];
                                    f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                                    f.extend_from_slice(&m);
                                    let _ = s.send_data(f.into(), false);
                                    0
                                }
                                Err(code) => code,
                            };
                            trailers.insert("grpc-status", status.to_string().parse().unwrap());
                            let _ = s.send_trailers(trailers);
                        });
                    }
                });
            }
        });
        Server::parse(&format!("127.0.0.1:{port}"), true).unwrap()
    }

    /// An open wallet over an in-memory store whose first Falcon address holds three coins of
    /// 10 YEC, the outputs of a transaction `lwd` knows, connected to nothing yet. Shared
    /// signatures are taken as usable (no network has a first-use height).
    fn open_with_pq_coins(lwd: &std::sync::Arc<std::sync::Mutex<Lwd>>) -> (Open, String, String) {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let store = crate::store::Store::open_in_memory().unwrap();
        let mut w = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        let mut terms = w.pq_terms();
        terms.falcon_active = true;
        w.set_pq_terms_for_test(terms);
        w.set_share_from_for_test(Some(0));
        let id = *w.own_falcon_holders().unwrap().keys().min().unwrap();
        let from = keys::encode_pq_yec(Network::Regtest, &id).unwrap();
        let script = crate::pq::pqpkh_script(&id).unwrap();
        let mut funding = Transaction::new_v4();
        funding.vin.push(crate::tx::TxIn::new(crate::tx::OutPoint {
            txid: [7; 32],
            n: 0,
        }));
        for _ in 0..3 {
            funding.vout.push(crate::tx::TxOut {
                value: 10 * params::COIN,
                script_pubkey: script.clone(),
            });
        }
        let txid = funding.txid().unwrap();
        let utxos: Vec<crate::coins::Utxo> = (0..3)
            .map(|n| crate::coins::Utxo {
                outpoint: crate::tx::OutPoint { txid, n },
                address: from.clone(),
                script: script.clone(),
                value: 10 * params::COIN,
                height: 10,
                class: UtxoClass::PqOwned,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        lwd.lock().unwrap().txs.push(funding.serialize().unwrap());
        let o = Open {
            wallet: w,
            server: listen(lwd.clone()),
            conn: None,
            previews: HashMap::new(),
            mint_estimates: Default::default(),
            params_dir: PathBuf::from("unused"),
        };
        let to = keys::encode_p2pkh(Network::Regtest, &[0x42; 20]);
        (o, from, to)
    }

    fn not_yet() -> (i32, String) {
        (-26, "64: pq-shared-signature-not-yet".to_string())
    }

    /// A shared send the server refuses with the node's reason, end to end against a server: it
    /// stays on record with its coins, nothing is signed again and no rebuild is kept, the error
    /// says until when the coins are held, and the wallet shares no more.
    #[tokio::test]
    async fn a_refused_shared_send_is_held_and_not_rebuilt() {
        use crate::build::pq_send;
        let lwd = std::sync::Arc::new(std::sync::Mutex::new(Lwd {
            tip: 100,
            refusals: vec![not_yet()],
            ..Default::default()
        }));
        let (mut o, from, to) = open_with_pq_coins(&lwd);
        let zat = 15 * params::COIN;
        let p = pq_send::build_pq_send(&o.wallet, &from, &to, zat, 100, params::VAULT_BRANCH_ID)
            .unwrap();
        assert!(p.shared && p.fee_guard.ack.is_none());
        let first = pq_preview_info(&mut o, p.clone());
        let id = first.preview_id.clone();
        let e = pq_confirm(&mut o, id.clone(), PqConfirm::First, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Network, "{e}");
        for part in [
            "send rejected (-26): 64: pq-shared-signature-not-yet",
            "The coins of this send are held until it expires, after block 140",
            "check that it was not paid before paying again",
            "The next send is signed coin by coin",
        ] {
            assert!(e.message.contains(part), "{part}: {e}");
        }
        assert_eq!(lwd.lock().unwrap().sent, vec![p.raw.clone()]);
        // on record, with its coins; no rebuild is kept and none can be confirmed
        let pending = o.wallet.store.pending_txs().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, p.txid);
        let locked = o.wallet.store.locks().unwrap();
        assert!(p.inputs.iter().all(|u| locked
            .iter()
            .any(|l| l.outpoint == u.outpoint && l.reason.starts_with("spent-by:"))));
        assert!(o.previews.is_empty());
        for which in [
            PqConfirm::First,
            PqConfirm::Rebuilt {
                fee_zat: first.fee_zat,
            },
        ] {
            let gone = pq_confirm(&mut o, id.clone(), which, None)
                .await
                .unwrap_err();
            assert_eq!(gone.kind, ErrorKind::PreviewExpired);
        }
        assert_eq!(lwd.lock().unwrap().sent.len(), 1);
        // remembered: the next preview is signed coin by coin, over the coin that is left
        assert!(o.wallet.shared_refused());
        let next = pq_send::build_pq_send(
            &o.wallet,
            &from,
            &to,
            5 * params::COIN,
            100,
            params::VAULT_BRANCH_ID,
        )
        .unwrap();
        assert!(!next.shared && next.inputs.len() == 1);
        assert!(p
            .inputs
            .iter()
            .all(|u| u.outpoint != next.inputs[0].outpoint));
    }

    /// Any other refusal is shown as the server gave it, with the hold: nothing is signed again,
    /// no preview is kept, and the wallet goes on sharing. A second confirmation without a
    /// rebuild is no confirmation of anything.
    #[tokio::test]
    async fn another_refusal_is_shown_with_the_hold_and_nothing_is_rebuilt() {
        use crate::build::pq_send;
        let spent = (-26, "18: bad-txns-inputs-spent".to_string());
        let lwd = std::sync::Arc::new(std::sync::Mutex::new(Lwd {
            tip: 100,
            refusals: vec![spent],
            ..Default::default()
        }));
        let (mut o, from, to) = open_with_pq_coins(&lwd);
        let build = |o: &mut Open| {
            let p = pq_send::build_pq_send(
                &o.wallet,
                &from,
                &to,
                15 * params::COIN,
                100,
                params::VAULT_BRANCH_ID,
            )
            .unwrap();
            assert!(p.shared);
            pq_preview_info(o, p)
        };
        let first = build(&mut o);
        let id = first.preview_id.clone();
        // a rebuilt-send confirmation of a send that was not rebuilt
        let which = PqConfirm::Rebuilt {
            fee_zat: first.fee_zat,
        };
        let e = pq_confirm(&mut o, id.clone(), which, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::PreviewExpired);
        assert!(lwd.lock().unwrap().sent.is_empty() && o.previews.contains_key(&id));
        let e = pq_confirm(&mut o, id.clone(), PqConfirm::First, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Refused);
        assert!(
            e.message
                .starts_with("send rejected (-26): 18: bad-txns-inputs-spent; status unknown")
                && e.message.contains("Its coins are held until"),
            "{e}"
        );
        assert!(o.previews.is_empty() && !o.wallet.shared_refused());
        assert_eq!(lwd.lock().unwrap().sent.len(), 1);
        assert_eq!(o.wallet.store.pending_txs().unwrap().len(), 1);
    }

    /// A refused send to Sapling is built again with the wallet's own Sapling side and the
    /// proving parameters of the open wallet: it stays a send to Sapling of the same amount.
    #[test]
    fn a_refused_send_to_sapling_is_rebuilt_as_one() {
        use crate::build::pq_send;
        use crate::params::VAULT_BRANCH_ID;
        let dir = std::env::temp_dir().join(format!("yew-api-rebuilt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let mut w = Wallet::open(
            path.to_str().unwrap(),
            Network::Regtest,
            PHRASE,
            "",
            Some(100),
        )
        .unwrap();
        let mut terms = w.pq_terms();
        terms.falcon_active = true;
        w.set_pq_terms_for_test(terms);
        w.set_share_from_for_test(Some(0));
        let id = *w.own_falcon_holders().unwrap().keys().min().unwrap();
        let from = keys::encode_pq_yec(Network::Regtest, &id).unwrap();
        let utxos: Vec<crate::coins::Utxo> = (1u8..4)
            .map(|i| crate::coins::Utxo {
                outpoint: crate::tx::OutPoint {
                    txid: [i; 32],
                    n: 0,
                },
                address: from.clone(),
                script: crate::pq::pqpkh_script(&id).unwrap(),
                value: 1_000_000,
                height: 10,
                class: UtxoClass::PqOwned,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        let params_dir: PathBuf = crate::sapling_params::tests::local_params_dir()
            .expect("Sapling params: YEW_SAPLING_PARAMS, ~/Library/Application Support/ZcashParams or ~/.zcash-params");
        let side = pq_send::SaplingSide::of(&w, &params_dir).unwrap();
        let to = w.shielded().unwrap().default_address().1;
        let p =
            pq_send::build_pq_to_sapling(&w, &side, &from, &to, 2_500_000, 100, VAULT_BRANCH_ID)
                .unwrap();
        assert!(p.shared && matches!(p.path, crate::gate::Path::PqToSapling(_)));
        let refused = WalletError::Net(NetError::SendRejected {
            code: not_yet().0,
            message: not_yet().1,
        });
        let mut previews = HashMap::new();
        let at = (100, VAULT_BRANCH_ID);
        let y = pq_send_refused(&w, &params_dir, &mut previews, "q1".into(), &p, refused, at);
        assert_eq!(y.kind, ErrorKind::SendRebuilt, "{y}");
        let Some(Preview::PqRebuilt(r)) = previews.get("q1") else {
            panic!("the rebuild is not kept: {y}");
        };
        let q = &r.preview;
        assert!(!q.shared && q.fee > p.fee);
        assert_eq!((q.path, q.amount, &q.to), (p.path, p.amount, &p.to));
        let (tx, _) = Transaction::parse(&q.raw).unwrap();
        assert_eq!(tx.shielded.value_balance, -p.amount);
        drop(w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refused shared send whose fee was flagged and acknowledged is held like any other: its
    /// acknowledgement confirms nothing else.
    #[tokio::test]
    async fn a_refused_flagged_send_is_held_and_not_rebuilt() {
        use crate::build::pq_send;
        let lwd = std::sync::Arc::new(std::sync::Mutex::new(Lwd {
            tip: 100,
            refusals: vec![not_yet()],
            ..Default::default()
        }));
        let (mut o, from, to) = open_with_pq_coins(&lwd);
        let mut t = o.wallet.pq_terms();
        t.fee_rate_zat_per_kb = params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB;
        o.wallet.set_pq_terms_for_test(t);
        o.wallet.set_fee_reference_for_test(50_000);
        let p = pq_send::build_pq_send(
            &o.wallet,
            &from,
            &to,
            11 * params::COIN,
            100,
            params::VAULT_BRANCH_ID,
        )
        .unwrap();
        assert!(p.shared);
        let first = pq_preview_info(&mut o, p);
        let id = first.preview_id.clone();
        let first_ack = first.unusual_fee_ack.clone().expect("a flagged fee");
        let e = pq_confirm(
            &mut o,
            id.clone(),
            PqConfirm::First,
            Some(first_ack.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Network, "{e}");
        assert!(e.message.contains("held until it expires"), "{e}");
        assert!(o.previews.is_empty());
        let which = PqConfirm::Rebuilt {
            fee_zat: first.fee_zat,
        };
        let gone = pq_confirm(&mut o, id, which, Some(first_ack))
            .await
            .unwrap_err();
        assert_eq!(gone.kind, ErrorKind::PreviewExpired);
        assert_eq!(lwd.lock().unwrap().sent.len(), 1);
    }
    // ---- beta7 (CL-14)

    /// The refusal texts are the message table of `docs/address-types.md` §7, row for row.
    #[test]
    fn refusal_texts_are_the_docs_table() {
        let doc = include_str!("../../docs/address-types.md");
        let sec = &doc[doc.find("## 7. Shared addresses and Bonsai").unwrap()..];
        let rows: Vec<(String, String)> = sec
            .lines()
            .filter_map(|l| {
                let l = l.strip_prefix("| `")?;
                let (code, rest) = l.split_once("` | ")?;
                Some((code.to_string(), rest.trim_end_matches(" |").to_string()))
            })
            .collect();
        let want: Vec<(String, String)> = REFUSAL_TEXTS
            .iter()
            .map(|(c, t)| (c.to_string(), t.to_string()))
            .collect();
        assert_eq!(rows, want);
        // the core's own refusals map to them
        assert_eq!(
            refusal_text("pqmultisig-amount-mismatch: the coin ab:0 is not what the file says"),
            Some("A coin in this file is not what the chain says. Do not sign it.")
        );
        let limit = crate::store::StoreError::SignatureLimit("none left").to_string();
        assert!(refusal_text(&limit).unwrap().contains("no signatures left"));
        assert_eq!(refusal_text("something else"), None);
    }

    fn plain_wallet(network: Network, n: u8) -> Wallet {
        let store = crate::store::Store::open_in_memory().unwrap();
        Wallet::from_parts(store, network, &[n; 64], None).unwrap()
    }

    /// Mainnet offers no Bonsai and has no first-use height, so its features are off; the fast
    /// testnet has the nodes' 543,210 for each (scheduled before it, active from it), and a Bonsai
    /// receive before it is refused with its fixed text.
    #[test]
    fn feature_states_follow_the_height_table() {
        let main = pq_features_of(&plain_wallet(Network::Mainnet, 1), 100);
        assert_eq!(main.bonsai.state, FeatureState::Unavailable);
        assert_eq!(main.multisig.state, FeatureState::Off);
        assert_eq!(main.shared_signatures.state, FeatureState::Off);
        assert_eq!(main.next_height, 101);
        let test = plain_wallet(Network::Testnet, 1);
        let f = pq_features_of(&test, 100);
        for x in [&f.bonsai, &f.shared_signatures, &f.multisig] {
            assert_eq!(
                (x.state, x.height),
                (FeatureState::Scheduled, Some(543_210)),
                "{}",
                x.name
            );
        }
        assert_eq!(f.bonsai.name, "bonsai");
        let f = pq_features_of(&test, 543_208);
        assert_eq!(f.bonsai.state, FeatureState::Scheduled);
        let f = pq_features_of(&test, 543_209);
        assert_eq!(f.bonsai.state, FeatureState::Active);
        assert_eq!(f.shared_signatures.state, FeatureState::Active);
        test.bonsai_usable_after(543_209).unwrap();
        let e = refusal(test.bonsai_usable_after(543_208).unwrap_err());
        assert_eq!(e.kind, ErrorKind::Refused);
        assert_eq!(
            e.message,
            "Bonsai addresses cannot be used on this network yet."
        );
        let reg = plain_wallet(Network::Regtest, 1);
        reg.set_regtest_bonsai_height(Some(150)).unwrap();
        assert_eq!(
            pq_features_of(&reg, 100).bonsai.state,
            FeatureState::Scheduled
        );
        assert_eq!(pq_features_of(&reg, 149).bonsai.state, FeatureState::Active);
        assert_eq!(pq_features_of(&reg, 149).bonsai.height, Some(150));
    }

    fn state_of(f: &FeatureInfo) -> (FeatureState, Option<i64>) {
        (f.state, f.height)
    }

    /// P1.1: mainnet has no post-quantum address, no Bonsai, no multisig, no vault and no YED;
    /// Sapling is open.
    #[test]
    fn network_features_mainnet_is_sapling_and_legacy_only() {
        let f = network_features_of(&plain_wallet(Network::Mainnet, 1), 3_100_000).unwrap();
        for x in [
            &f.pq_addresses,
            &f.falcon,
            &f.slh_dsa,
            &f.multisig,
            &f.shared_signatures,
            &f.vault,
            &f.coinbase_step1,
            &f.coinbase_step2,
        ] {
            assert_eq!(state_of(x), (FeatureState::Off, None), "{}", x.name);
        }
        assert_eq!(state_of(&f.bonsai), (FeatureState::Unavailable, None));
        assert_eq!(state_of(&f.sapling_no_deposit), (FeatureState::Off, None));
        assert!(!f.yed_armed);
    }

    /// P1.2: the fast testnet's table. No-deposit flips at 536,224; Bonsai, multisig and shared
    /// signatures at 543,210. YED is not armed there.
    #[test]
    fn network_features_testnet_flips_at_the_table_heights() {
        let w = plain_wallet(Network::Testnet, 1);
        // the next block is 536,223, then 536,224
        let f = network_features_of(&w, 536_222).unwrap();
        assert_eq!(
            state_of(&f.sapling_no_deposit),
            (FeatureState::Scheduled, Some(536_224))
        );
        let f = network_features_of(&w, 536_223).unwrap();
        assert_eq!(
            state_of(&f.sapling_no_deposit),
            (FeatureState::Active, Some(536_224))
        );
        for x in [&f.pq_addresses, &f.falcon, &f.slh_dsa, &f.vault] {
            assert_eq!(
                state_of(x),
                (FeatureState::Active, Some(510_400)),
                "{}",
                x.name
            );
        }
        assert_eq!(
            state_of(&f.coinbase_step1),
            (FeatureState::Active, Some(527_008))
        );
        assert_eq!(
            state_of(&f.coinbase_step2),
            (FeatureState::Active, Some(535_072))
        );
        // the next block is 543,209, then 543,210
        let f = network_features_of(&w, 543_208).unwrap();
        for x in [&f.bonsai, &f.multisig, &f.shared_signatures] {
            assert_eq!(
                state_of(x),
                (FeatureState::Scheduled, Some(543_210)),
                "{}",
                x.name
            );
        }
        // multisig also needs a synced branch id; Bonsai and shared signatures follow the height
        w.store.set_meta("last_synced_height", "543209").unwrap();
        w.store.set_meta("branch_id", "59474e30").unwrap();
        let f = network_features_of(&w, 543_209).unwrap();
        for x in [&f.bonsai, &f.multisig, &f.shared_signatures] {
            assert_eq!(
                state_of(x),
                (FeatureState::Active, Some(543_210)),
                "{}",
                x.name
            );
        }
        assert!(!f.yed_armed);
        // before PQREADY everything post-quantum is scheduled
        let f = network_features_of(&w, 510_398).unwrap();
        assert_eq!(
            state_of(&f.falcon),
            (FeatureState::Scheduled, Some(510_400))
        );
    }

    /// P1.3: regtest follows the server's heights (the upgrades and the Falcon height of the last
    /// sync, YED armed as the node reported) and the heights the wallet was told.
    #[test]
    fn network_features_regtest_follows_the_server() {
        let mut w = plain_wallet(Network::Regtest, 1);
        let f = network_features_of(&w, 100).unwrap();
        for x in [&f.pq_addresses, &f.falcon, &f.slh_dsa, &f.vault] {
            assert_eq!(state_of(x), (FeatureState::Off, None), "{}", x.name);
        }
        assert_eq!(state_of(&f.sapling_no_deposit), (FeatureState::Off, None));
        assert!(!f.yed_armed);

        w.set_chain_upgrades(Some(
            "overwinter=1,sapling=1,ycash=1,blossom=1,heartwood=1,canopy=150,pqready=280,yugen=300"
                .into(),
        ))
        .unwrap();
        w.set_vault_activation(Some(290)).unwrap();
        let p = crate::net::rpc::YellowbackParams {
            pq: Some(crate::net::rpc::YellowbackPqParams {
                schemes: vec![1],
                falcon_active: false,
                falcon_height: 285,
                fee_rate_zat_per_kb: 300,
            }),
            fees: Some(crate::build::terms::fallback_fee_params(300)),
            ..Default::default()
        };
        w.note_server_params(Some(&p)).unwrap();
        w.store.set_meta(sync::YED_ARMED, "1").unwrap();
        w.set_regtest_sapling_no_deposit_height(Some(310)).unwrap();
        w.set_regtest_pq_coinbase_heights(None, Some(305)).unwrap();

        let f = network_features_of(&w, 278).unwrap();
        assert_eq!(
            state_of(&f.pq_addresses),
            (FeatureState::Scheduled, Some(280))
        );
        let f = network_features_of(&w, 279).unwrap();
        assert_eq!(state_of(&f.pq_addresses), (FeatureState::Active, Some(280)));
        assert_eq!(state_of(&f.slh_dsa), (FeatureState::Active, Some(280)));
        assert_eq!(state_of(&f.falcon), (FeatureState::Scheduled, Some(285)));
        assert_eq!(
            state_of(&f.coinbase_step1),
            (FeatureState::Active, Some(280))
        );
        assert_eq!(state_of(&f.vault), (FeatureState::Scheduled, Some(290)));
        let f = network_features_of(&w, 309).unwrap();
        assert_eq!(state_of(&f.falcon), (FeatureState::Active, Some(285)));
        assert_eq!(state_of(&f.vault), (FeatureState::Active, Some(290)));
        assert_eq!(
            state_of(&f.coinbase_step2),
            (FeatureState::Active, Some(305))
        );
        assert_eq!(
            state_of(&f.sapling_no_deposit),
            (FeatureState::Active, Some(310))
        );
        assert!(f.yed_armed);

        // the heights of a public network are never set by hand
        let t = plain_wallet(Network::Testnet, 1);
        assert!(t.set_regtest_sapling_no_deposit_height(Some(1)).is_err());
        assert!(t.set_regtest_pq_coinbase_heights(Some(1), None).is_err());
    }

    /// YED is armed only when the node is enabled, the vault upgrade is active and it names an
    /// attestor set.
    #[test]
    fn yed_armed_needs_an_attestor_set() {
        use crate::net::rpc;
        let info = |network: Network, set: &str, status: &str| rpc::YellowbackInfo {
            enabled: true,
            params: Some(rpc::YellowbackParams {
                attestor_set_id: set.into(),
                claim_delay: network.claim_delay(),
                ..Default::default()
            }),
            upgrade: Some(rpc::YellowbackActivation {
                status: status.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let zero = "00".repeat(32);
        let set = "11".repeat(32);
        let reg = Network::Regtest;
        assert!(!sync::yed_armed_of(reg, &info(reg, &zero, "active")));
        assert!(!sync::yed_armed_of(reg, &info(reg, "", "active")));
        assert!(!sync::yed_armed_of(reg, &info(reg, &set, "pending")));
        assert!(sync::yed_armed_of(reg, &info(reg, &set, "active")));
        let mut off = info(reg, &set, "active");
        off.enabled = false;
        assert!(!sync::yed_armed_of(reg, &off));
        let test = Network::Testnet;
        assert!(!sync::yed_armed_of(test, &info(test, &zero, "active")));
    }

    /// Falcon multisig coins count in the post-quantum total.
    #[test]
    fn multisig_coins_count_as_post_quantum() {
        let mut w = plain_wallet(Network::Regtest, 1);
        let own = w
            .cosigner_key(crate::wallet::CosignerKeyRef::new(0))
            .id()
            .hash;
        let policy = crate::multisig::MultisigPolicy::new(2, &[own, [2; 32]]).unwrap();
        let record = policy.to_record(Network::Regtest);
        crate::multisig_send::import_account(&w, &record, &Default::default()).unwrap();
        let coin = crate::coins::Utxo {
            outpoint: crate::tx::OutPoint {
                txid: [7; 32],
                n: 0,
            },
            address: policy.address(Network::Regtest),
            script: policy.script(),
            value: 4_000_000,
            height: 10,
            class: crate::coins::UtxoClass::PqMultisig,
            cents: 0,
        };
        w.store.replace_utxos(&[coin]).unwrap();
        let b = w.balances().unwrap();
        assert_eq!(pq_total_zat(&w, &b).unwrap(), 4_000_000);
    }

    /// Bonsai coins (scheme 3) count in the post-quantum total.
    #[test]
    fn bonsai_coins_count_as_post_quantum() {
        let mut w = plain_wallet(Network::Regtest, 1);
        let coin = crate::coins::Utxo {
            outpoint: crate::tx::OutPoint {
                txid: [8; 32],
                n: 0,
            },
            address: String::new(),
            script: crate::pq::pqpkh_script(&crate::pq::PqKeyId {
                scheme: crate::pq::SCHEME_BONSAI,
                hash: [3; 32],
            })
            .unwrap(),
            value: 2_500_000,
            height: 10,
            class: crate::coins::UtxoClass::PqOwned,
            cents: 0,
        };
        w.store.replace_utxos(&[coin]).unwrap();
        let b = w.balances().unwrap();
        assert_eq!(
            b.yec_pq_by_scheme.scheme(crate::pq::SCHEME_BONSAI),
            2_500_000
        );
        assert_eq!(pq_total_zat(&w, &b).unwrap(), 2_500_000);
    }

    /// A feature is active exactly at its first-use height, not one block before.
    #[test]
    fn shared_signatures_active_from_their_height() {
        assert!(active_from(200, Some(200)));
        assert!(!active_from(199, Some(200)));
        assert!(!active_from(200, None));
    }

    /// A shared address made here shows its address only after the account file was saved; a file
    /// for another network and one without an own key are refused with their fixed texts.
    #[test]
    fn multisig_address_hidden_until_the_file_is_saved() {
        let ws: Vec<Wallet> = (1..=3).map(|n| plain_wallet(Network::Regtest, n)).collect();
        let keys: Vec<String> = ws
            .iter()
            .map(|w| crate::multisig_send::new_cosigner_key(w).unwrap().1)
            .collect();
        let policy = crate::multisig::MultisigPolicy::create(Network::Regtest, 2, &keys).unwrap();
        let record = policy.to_record(Network::Regtest);
        let w = &ws[0];
        crate::multisig_send::import_account(w, &record, &Default::default()).unwrap();
        let a = &multisig_infos(w).unwrap()[0];
        assert!(!a.saved && a.address.is_empty());
        assert_eq!((a.k, a.n, a.own_key), (2, 3, Some(0)));
        assert_eq!(a.key_addresses.len(), 3);
        // the place of the own key in the list, and the code every member sees
        assert_eq!(a.key_addresses[a.own_place.unwrap() as usize], keys[0]);
        assert_eq!(a.check_code, policy.check_code());
        for other in &ws[1..] {
            crate::multisig_send::import_account(other, &record, &Default::default()).unwrap();
            let b = &multisig_infos(other).unwrap()[0];
            assert_eq!(b.check_code, a.check_code);
            assert_ne!(b.own_place, a.own_place);
        }
        w.store.set_meta(&saved_key(&a.id), "1").unwrap();
        let a = &multisig_infos(w).unwrap()[0];
        assert!(a.saved);
        assert_eq!(a.address, policy.address(Network::Regtest));
        assert!(a.address.starts_with("rqk"));
        // a fourth wallet holds none of the keys
        let other = plain_wallet(Network::Regtest, 9);
        let e = refusal(
            crate::multisig_send::import_account(&other, &record, &Default::default()).unwrap_err(),
        );
        assert_eq!(e.kind, ErrorKind::Refused);
        assert!(
            e.message.starts_with("This wallet holds none of the keys"),
            "{}",
            e.message
        );
        let test = plain_wallet(Network::Testnet, 1);
        let e = refusal(
            crate::multisig_send::import_account(&test, &record, &Default::default()).unwrap_err(),
        );
        assert_eq!(e.kind, ErrorKind::Refused, "{}", e.message);
    }

    /// No secret crosses the bridge in the beta7 surface: no field or argument there holds a key,
    /// a seed or a WIF.
    #[test]
    fn beta7_surface_carries_no_secret() {
        let src = include_str!("api.rs");
        let start = src
            .find("// beta7 (CL-14): the post-quantum features")
            .unwrap();
        let end = start + src[start..].find("#[cfg(test)]").unwrap();
        let surface = &src[start..end];
        for word in [
            "SecretString",
            "PqKey,",
            "PqKey>",
            "PqKey)",
            "seed",
            "wif",
            "secret_key",
        ] {
            let hits: Vec<&str> = surface
                .lines()
                .filter(|l| l.trim_start().starts_with("pub ") && l.contains(word))
                .collect();
            assert!(hits.is_empty(), "{word}: {hits:?}");
        }
    }
}
