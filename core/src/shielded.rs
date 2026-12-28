// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The Ycash shielded (Sapling) side of the wallet (yew-shielded plan S2): one Sapling account
//! (ZIP-32 `m/32'/347'/0'` of the YEW seed, [`crate::shielded_keys`]) kept in a
//! `zcash_client_sqlite` store under `shielded/<wallet file stem>/` beside the transparent store,
//! synced by the Ycash light client `x402_ycash_light` (boyfromcave/x402-ycash `light/`).
//!
//! **Who does what.**
//! - The light library ([`LightWallet`]) owns compact-block sync: overlapped download and scan
//!   from lightwalletd-dd, the `GetTreeState` checkpoint at the birthday, checkpoint reorg
//!   rewinds, the synthesized tree sizes the 0.4.6 wire format lacks (its `sync.rs`). It is
//!   opened lazily at the first sync (it connects on open) and registers the account once.
//! - This module reads and writes the same store through its own `WalletDb` handle: balances
//!   (offline), the spend path (privacy-first funding is decided in `api.rs`; here: proposal
//!   with the node's fee for the shape for the preview, then prove and sign at confirm, transparent recipients
//!   included), memo enhancement (`GetTransaction` + `decrypt_and_store_transaction`, which the
//!   light library does not do: compact outputs carry no memo), transaction status, history.
//! - Network calls other than the light library's sync go through YEW's own channel
//!   ([`CompactClient`]), so broadcast and memo fetches use YEW's TLS settings and CA pin.
//!
//! **Keys.** The spending key is never written by YEW. The store holds the account's viewing
//! key (the UFVK `import_account_ufvk` records: Sapling full viewing key only) and the wallet's
//! decrypted notes, memos and transactions — privacy-sensitive, not spend-capable; it lives in
//! the app's private, backup-excluded data directory. The light library receives the spending
//! key only for the one `register_key` call that creates the account and is then reopened
//! without it; a spend builds a transient unified spending key and drops it.
//! `tests::no_spending_key_in_any_file` checks every file under the directory.
//!
//! **Spendability.** Ycash has no `GetSubtreeRoots`, so a note has a witness only once the
//! wallet has scanned from its birthday to the tip: [`ShieldedBalance::sendable`] is that flag
//! ("sending available at 100 %"), and [`Shielded::plan`] refuses before it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use rand::rngs::OsRng;
use thiserror::Error;
use x402_ycash_light::wallet::{clock, elapsed_ms, now_ms};
use x402_ycash_light::{Options as LightOptions, Wallet as LightWallet, YcashNetwork};
use zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector;
use zcash_client_backend::data_api::wallet::{
    create_proposed_transactions, decrypt_and_store_transaction, propose_transfer,
    ConfirmationsPolicy, SpendingKeys,
};
#[cfg(not(target_arch = "wasm32"))]
use zcash_client_backend::data_api::WalletSummary;
use zcash_client_backend::data_api::{
    Account as _, TransactionDataRequest, TransactionStatus, WalletRead, WalletWrite,
};
use zcash_client_backend::fees::DustOutputPolicy;
use zcash_client_backend::proposal::Proposal;
use zcash_client_backend::wallet::OvkPolicy;
use zcash_client_sqlite::wallet::init::init_wallet_db;
use zcash_client_sqlite::{AccountUuid, ReceivedNoteId, WalletDb};
use zcash_keys::address::Address;
use zcash_primitives::transaction::builder::{BuildConfig, Builder};
use zcash_primitives::transaction::fees::fixed;
use zcash_primitives::transaction::Transaction as ZTransaction;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::Zatoshis;
use zcash_protocol::ShieldedProtocol;
use zcash_protocol::TxId;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::{OutPoint, TxOut};

use crate::net::{Channel, CompactClient, NetError};
use crate::params::{Network, TOKEN_VALUE};
use crate::sapling_params;
use crate::sapling_params::ParamsError;
use crate::shielded_keys::SaplingAccount;

/// The note store type: `zcash_client_sqlite` over Ycash parameters, with the light library's
/// per-target clock (the system clock natively, `Date.now()` in the browser).
pub type Db = x402_ycash_light::wallet::Db;

/// The longest memo text (ZIP-302: 512 bytes, UTF-8).
pub const MAX_MEMO_BYTES: usize = 512;
/// Transaction data requests (memo fetches, status checks) answered per sync.
const MAX_ENHANCE_PER_SYNC: usize = 500;
/// How often the progress ticker reads the store during a scan (native; see `sync`).
#[cfg(not(target_arch = "wasm32"))]
const PROGRESS_EVERY: Duration = Duration::from_millis(400);

/// Stops the progress ticker when the sync that started it ends, returns early or is dropped
/// mid-await (an abandoned sync must not keep reading the store; S5).
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Shielded errors. The text is showable.
#[derive(Debug, Error)]
pub enum ShieldedError {
    /// The note store.
    #[error("private wallet store: {0}")]
    Store(String),
    /// The light client (sync, registration).
    #[error("private sync: {0}")]
    Light(x402_ycash_light::wallet::Error),
    /// The server's compact-block cache trails its node for a moment: sync again shortly.
    #[error("The server is still catching up (wallet at {wallet}, server at {server}); try again in a moment.")]
    ServerBehind {
        /// The wallet's tip (0 = none yet).
        wallet: u64,
        /// The server's tip.
        server: u64,
    },
    /// Another open wallet holds this private store (one per store per process).
    #[error("The private wallet is already open elsewhere in this app; close it and try again.")]
    Busy,
    /// YEW's own network calls.
    #[error(transparent)]
    Net(#[from] NetError),
    /// The proving parameters.
    #[error(transparent)]
    Params(#[from] ParamsError),
    /// The store holds another seed's account.
    #[error("the private wallet store belongs to another seed")]
    OtherSeed,
    /// Scanning has not reached the tip: no note has a witness yet.
    #[error("Private YEC can be sent once sync reaches 100% (scanned to {scanned}, tip {tip}).")]
    NotSynced {
        /// Fully scanned height.
        scanned: u64,
        /// The chain tip the store knows.
        tip: u64,
    },
    /// Not enough shielded funds.
    #[error("Not enough private YEC: {available} zat spendable, {required} zat needed (amount plus fee).")]
    Insufficient {
        /// Spendable zat.
        available: u64,
        /// Amount plus fee.
        required: u64,
    },
    /// A recipient this path cannot pay.
    #[error("{0}")]
    Address(String),
    /// A memo that cannot be sent.
    #[error("{0}")]
    Memo(String),
    /// The server's branch id disagrees with ours for the next block.
    #[error("branch id mismatch: the server wants {server:08x} for height {height}, this wallet's Ycash parameters give {ours:08x}")]
    Branch {
        /// The height compared.
        height: u64,
        /// The server's id.
        server: u32,
        /// Ours.
        ours: u32,
    },
    /// The proposal could not be made.
    #[error("cannot plan the private send: {0}")]
    Propose(String),
    /// Proving / signing failed.
    #[error("cannot build the private send: {0}")]
    Create(String),
}

impl From<x402_ycash_light::wallet::Error> for ShieldedError {
    fn from(e: x402_ycash_light::wallet::Error) -> Self {
        use x402_ycash_light::wallet::Error as L;
        match e {
            L::NotAtServerTip { wallet, server } => ShieldedError::ServerBehind {
                wallet: wallet.unwrap_or(0) as u64,
                server: server as u64,
            },
            L::Locked(_) => ShieldedError::Busy,
            other => ShieldedError::Light(other),
        }
    }
}

fn store_err(e: impl std::fmt::Display) -> ShieldedError {
    ShieldedError::Store(e.to_string())
}

/// The Ycash consensus parameters of a YEW network, as the light library knows them: mainnet and
/// testnet from librustzcash6's Ycash constants; regtest is the Yellowback devnets' (every
/// upgrade through Canopy at height 1, no NU5), which the light library checks against the
/// server's branch id on every sync.
pub fn ycash_network(n: Network) -> YcashNetwork {
    ycash_network_with_vault(n, None)
}

/// [`ycash_network`] with the vault upgrade (`UPGRADE_VAULT`, branch `6d5b7a31`, upgrade plan
/// §15.1) activated at `vault` on regtest, the height the server reports
/// (`GetChainInfo.upgrades["6d5b7a31"]`, the node's `-nuparams=6d5b7a31:<h>`). Mainnet and
/// testnet take librustzcash6's compiled-in heights (no vault activation until a release sets
/// one, P8) and ignore `vault`, the rule of [`Network::vault_activation_from_server`].
pub fn ycash_network_with_vault(n: Network, vault: Option<u64>) -> YcashNetwork {
    ycash_network_with_upgrades(n, vault, None)
}

/// [`ycash_network_with_vault`] with the server's other upgrade heights on regtest: `upgrades` is
/// a `name=height` list (`YcashNetwork::with_upgrades`; `none` = not active), from the server's
/// `GetChainInfo.upgrades` ([`crate::net::yellowback::upgrades_spec`]), so a regtest whose Canopy
/// is later than the devnet's height 1 scans its pre-Canopy notes (lead byte 0x01) under the
/// right ZIP-212 enforcement. `None`, or a list the library refuses, keeps the devnet heights.
/// Mainnet and testnet ignore both arguments: their heights are compiled in.
pub fn ycash_network_with_upgrades(
    n: Network,
    vault: Option<u64>,
    upgrades: Option<&str>,
) -> YcashNetwork {
    match (n, ycash_network_base(n)) {
        (Network::Regtest, base) => {
            let base = upgrades
                .and_then(|u| base.with_upgrades(u).ok())
                .unwrap_or(base);
            let YcashNetwork::Regtest(mut local) = base else {
                return base;
            };
            local.vault = vault
                .filter(|h| *h > 0)
                .map(|h| BlockHeight::from_u32(u32::try_from(h).unwrap_or(u32::MAX)));
            YcashNetwork::Regtest(local)
        }
        (_, base) => base,
    }
}

/// Whether the light library's consensus parameters for `n` (librustzcash6's `MAIN_NETWORK` /
/// `TEST_NETWORK`, which every Sapling transaction's branch id and note format come from) agree
/// with the node's, YEW's compiled-in table ([`Network::upgrades`], pinned against ycash6 by
/// `core/tests/vectors/testnet_profiles.json`). `Err` names the first disagreement; nothing
/// Sapling may be built then, since the node would reject it (a wrong ZIP-243 branch id, or a
/// pre-Canopy note plaintext). Regtest is always `Ok` (its heights come from the server).
///
/// Since librustzcash6's `TEST_NETWORK` is testnet-yb-fast (Blossom 510,250, Heartwood 510,252,
/// Canopy 510,254, Vault 510,400, and since librustzcash6 #31 Yugen 513,488; before it, the old
/// Ycash testnet's 661,610 / 661,622 / 661,634 and no Vault) every network passes. It stays as the tripwire for a later move on one side
/// only: fast's Vault height is a placeholder until the testnet's launch ceremony.
pub fn check_light_params(n: Network) -> Result<(), String> {
    let Some(table) = n.upgrades() else {
        return Ok(());
    };
    let lib = ycash_network(n);
    for u in table {
        let nu = match u.name {
            "overwinter" => NetworkUpgrade::Overwinter,
            "sapling" => NetworkUpgrade::Sapling,
            "ycash" => NetworkUpgrade::Ycash,
            "blossom" => NetworkUpgrade::Blossom,
            "heartwood" => NetworkUpgrade::Heartwood,
            "canopy" => NetworkUpgrade::Canopy,
            "nu5" => NetworkUpgrade::Nu5,
            "pqready" => NetworkUpgrade::PqReady,
            "vault" => NetworkUpgrade::Vault,
            "yugen" => NetworkUpgrade::Yugen,
            other => return Err(format!("unknown upgrade {other:?} in the network table")),
        };
        let theirs = lib.activation_height(nu).map(u64::from);
        let branch = u32::from(BranchId::for_height(
            &lib,
            BlockHeight::from_u32(u.height.unwrap_or(0) as u32),
        ));
        // the branch in force at the height, which for two upgrades at one height (PQREADY and
        // Vault on testnet-yb-fast) is the later one's
        let ours = u.height.and_then(|h| n.branch_id_at(h));
        if theirs != u.height || (u.height.is_some() && Some(branch) != ours) {
            return Err(format!(
                "this build's Sapling parameters for {} do not match the node's: {} activates at \
                 {} in librustzcash6 but at {} on the node; a private transaction built here would \
                 be rejected, so none is built (librustzcash6 needs the node's heights first)",
                if n == Network::Testnet {
                    "testnet-yb-fast"
                } else {
                    n.chain_name()
                },
                u.name,
                theirs.map_or("never".to_string(), |h| h.to_string()),
                u.height.map_or("never".to_string(), |h| h.to_string()),
            ));
        }
    }
    Ok(())
}

fn ycash_network_base(n: Network) -> YcashNetwork {
    match n {
        Network::Mainnet => YcashNetwork::Main,
        Network::Testnet => YcashNetwork::Test,
        Network::Regtest => YcashNetwork::devnet_regtest(),
    }
}

/// The shielded store directory for a transparent store at `wallet_path`:
/// `<dir>/shielded/<file stem>/` (`yew-regtest.sqlite` → `shielded/yew-regtest/`).
pub fn shielded_dir(wallet_path: &Path) -> PathBuf {
    let parent = wallet_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = wallet_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wallet".into());
    parent.join("shielded").join(stem)
}

/// The shielded balance (one confirmation, the node's `z_sendmany` default).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShieldedBalance {
    /// Every unspent note, zat.
    pub total_zat: u64,
    /// Spendable now, zat (0 until scanning reaches the tip).
    pub spendable_zat: u64,
    /// Own change waiting for its confirmation, zat.
    pub pending_change_zat: u64,
    /// Received but not yet spendable (unconfirmed, or the scan is behind), zat.
    pub pending_incoming_zat: u64,
    /// The height scanned without gaps from the birthday (0 = never).
    pub scanned_height: u64,
    /// The chain tip as of the last sync (0 = never).
    pub tip_height: u64,
    /// Scanned to the tip: notes have witnesses, sending is available.
    pub sendable: bool,
    /// The account exists in the store (registered at the first sync).
    pub registered: bool,
}

/// A progress tick of the shielded scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShieldedProgress {
    /// The fully scanned height.
    pub scanned_height: u64,
    /// The tip being scanned to.
    pub tip_height: u64,
    /// 0..=100, by Sapling outputs scanned in the ranges still to scan.
    pub percent: u8,
    /// Scanning has finished and memos/status are being fetched.
    pub enhancing: bool,
}

/// The progress callback (called from the ticker task and at the end).
pub type ProgressFn = Arc<dyn Fn(ShieldedProgress) + Send + Sync>;

/// What one shielded sync did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShieldedSyncReport {
    /// The tip scanned to.
    pub tip: u64,
    /// The fully scanned height afterwards.
    pub scanned_height: u64,
    /// Blocks scanned this run.
    pub blocks: u64,
    /// Sapling outputs trial-decrypted this run.
    pub outputs: u64,
    /// Notes received this run.
    pub received_notes: u64,
    /// Own notes seen spent this run.
    pub spent_notes: u64,
    /// Reorgs handled (each a ten-block rewind in the light library, or a rewind to the
    /// birthday when the store refuses that one; Z-9, fixed in the library).
    pub reorgs: u64,
    /// Of `reorgs`, those the light library answered by rewinding to the account birthday.
    pub birthday_rewinds: u64,
    /// Transactions fetched in full for memos.
    pub enhanced: u64,
    /// Status answers given to the store (mined / not in chain / unknown).
    pub statuses: u64,
    /// The account was registered in this run (first sync).
    pub registered_now: bool,
    /// Scanned to the tip.
    pub sendable: bool,
    /// Wall time, milliseconds.
    pub millis: u64,
}

/// A planned shielded spend (the preview): nothing proved, nothing stored, no note locked.
pub struct SpendPlan {
    /// The recipient as given.
    pub to: String,
    /// The amount paid, zat (after the `TOKEN_VALUE` bump for a transparent recipient).
    pub amount_zat: u64,
    /// The amount was bumped from exactly `TOKEN_VALUE`.
    pub amount_bumped: bool,
    /// The fee, zat: the node's fee for the shape ([`ycash_fee_rule`]).
    pub fee_zat: u64,
    /// Shielded change back to the wallet, zat.
    pub change_zat: u64,
    /// Notes spent.
    pub notes: u32,
    /// The memo text, if any.
    pub memo: Option<String>,
    /// The recipient is transparent: funds leave the shielded pool.
    pub transparent_recipient: bool,
    /// `nExpiryHeight` the transaction will have (target height + 40, the builder's default).
    pub expiry_height: u32,
    /// The height the transaction is built for (the store's tip + 1); its branch id is the one
    /// every signature commits to.
    pub target_height: u32,
    /// Read by `build`.
    proposal: Proposal<fixed::FeeRule, ReceivedNoteId>,
}

impl std::fmt::Debug for SpendPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendPlan")
            .field("to", &self.to)
            .field("amount_zat", &self.amount_zat)
            .field("fee_zat", &self.fee_zat)
            .field("change_zat", &self.change_zat)
            .field("notes", &self.notes)
            .field("transparent_recipient", &self.transparent_recipient)
            .finish()
    }
}

/// A proved and signed shielded spend, recorded in the store (its notes are spent until it
/// expires unmined), ready for the gate and `SendTransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendBuilt {
    /// The raw transaction.
    pub raw: Vec<u8>,
    /// The txid, internal byte order.
    pub txid: [u8; 32],
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The fee paid, zat.
    pub fee_zat: u64,
    /// Milliseconds spent verifying and loading the proving parameters (0 when cached).
    pub params_millis: u64,
    /// Milliseconds spent proving and signing.
    pub prove_millis: u64,
}

/// A transparent P2PKH coin a shielding transaction spends (selected by YEW's coin rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldInput {
    /// Txid, internal byte order.
    pub txid: [u8; 32],
    /// Output index.
    pub n: u32,
    /// Value, zat.
    pub value: u64,
    /// The compressed public key of the P2PKH output.
    pub pubkey: [u8; 33],
    /// `HASH160(pubkey)`.
    pub hash160: [u8; 20],
}

/// Where a shielding transaction's Sapling output goes and what fee it pays.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum ShieldTo {
    /// The wallet's own default address (a move, S4), empty memo, [`ycash_fee_rule`].
    #[default]
    Own,
    /// Another wallet's Sapling address (WEB-REAL MEDIUM-4: public YEC to someone else's
    /// `ys1…`), with an optional text memo, at the fee ycash6's `z_sendmany` charges the same
    /// shape (`-feepolicy=peroutput`: [`crate::build::any_to_any::peroutput_fee`] of the padded
    /// Sapling outputs).
    Recipient {
        /// The encoded Sapling address of this network.
        address: String,
        /// The memo text (at most [`MAX_MEMO_BYTES`] bytes).
        memo: Option<String>,
        /// The fee, zat: [`ShieldTo::node_fee`], plus a change too small to keep.
        fee: u64,
    },
}

impl ShieldTo {
    /// The fee ycash6's `z_sendmany` charges a transaction with one Sapling output (padded to
    /// two) under its default `-feepolicy=peroutput`: 1,000 zat.
    pub fn node_fee() -> u64 {
        crate::build::any_to_any::node_fee(1) as u64
    }

    /// The fee a shield to this destination pays when it is set by the caller (a change too small
    /// to keep folded in); `None`: [`ycash_fee_rule`].
    pub fn fixed_fee(&self) -> Option<u64> {
        match self {
            ShieldTo::Own => None,
            ShieldTo::Recipient { fee, .. } => Some(*fee),
        }
    }
}

/// The fee rule of every plain Sapling transaction the core builds (the app, the web wallet, and
/// yewd through the same core): the fee ycashd's own wallet pays the shape when no fee is given,
/// [`crate::build::any_to_any::node_fee`] (ycash6 `src/wallet/wallet_tx_builder.cpp`
/// `CalcZIP317Fee` under the default `-feepolicy=peroutput`, `src/zip317.h`
/// `DEFAULT_FEE_POLICY`): 1,000 zat for any transaction with at most 50 Sapling outputs. The
/// shapes built here have at most two (the payment and the change, padded to two), so the rule
/// is that fixed 1,000 zat. Not librustzcash's `zip317::FeeRule::standard()` (Zcash's 5,000 zat a
/// logical action: 10,000 / 15,000 zat for these shapes before beta3). It equals the relay floor
/// both node lines apply (`PerSaplingOutputFees`, 1,000 zat up to 50 Sapling outputs) and clears
/// the minimum relay fee (100 zat/kB, capped at 1,000).
pub fn ycash_fee_rule() -> fixed::FeeRule {
    fixed::FeeRule::non_standard(Zatoshis::const_from_u64(
        crate::build::any_to_any::NODE_FEE_ZAT as u64,
    ))
}

fn zat(v: u64) -> Result<Zatoshis, ShieldedError> {
    Zatoshis::from_u64(v).map_err(|_| ShieldedError::Propose(format!("bad amount {v}")))
}

/// One shielded history row (from the store's `v_transactions` / `v_tx_outputs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShieldedTx {
    /// Txid, internal byte order.
    pub txid: [u8; 32],
    /// Mined height (0 while unmined).
    pub height: u64,
    /// Net change of the shielded balance, zat (negative = sent; fee included).
    pub delta_zat: i64,
    /// The fee, when the wallet knows it (own sends).
    pub fee_zat: Option<u64>,
    /// The first text memo of a received or sent output, or empty.
    pub memo: String,
    /// Unmined and past its expiry height.
    pub expired: bool,
}

/// The shielded wallet.
pub struct Shielded {
    network: Network,
    params: YcashNetwork,
    /// The server's upgrade heights before the vault upgrade (regtest; see
    /// [`ycash_network_with_upgrades`]), kept so a new vault height does not drop them.
    upgrades: Option<String>,
    dir: PathBuf,
    /// YEW's own store handle. Natively always open. In the browser the OPFS VFS allows one
    /// connection per file (yew/web plan W0.1 finding 3), so it is closed while the light
    /// client is open and every read goes through the light client's handle ([`Shielded::store`]).
    db: Option<Db>,
    account: SaplingAccount,
    light: Option<LightWallet>,
    light_lwd: String,
    /// The loaded prover (parameters verified once, parsed once per session), with the
    /// directory it was loaded from — or [`PROVER_FROM_BYTES`] when injected as bytes
    /// ([`Shielded::set_prover_bytes`], the browser).
    prover: Option<(PathBuf, LocalTxProver)>,
}

/// The own payments are kept out of the store's expiry, which takes the chain's height from the
/// server alone: until a payment is due ([`Shielded::due_sent`]) its transaction has the expiry
/// height 0 (never) there, and its own height in this table. A row is made when the payment is
/// built, or found in a file of an older build (one that has expired there stays so); a send time
/// in the future means that the clock was set back since, and counts from now.
const HOLD_SENT: &str = "BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ext_yew_sent (txid BLOB PRIMARY KEY, expiry INTEGER NOT NULL,
  since INTEGER NOT NULL, released INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO ext_yew_sent (txid, expiry, since)
  SELECT txid, expiry_height, :now FROM transactions
  WHERE expiry_height > 0
    AND id_tx IN (SELECT transaction_id FROM sapling_received_note_spends)
    AND (mined_height IS NOT NULL
      OR expiry_height > (SELECT COALESCE(MAX(height), 0) FROM blocks));
UPDATE ext_yew_sent SET since = :now WHERE since > :now;
UPDATE transactions SET expiry_height = 0
  WHERE mined_height IS NULL AND expiry_height > 0
    AND txid IN (SELECT txid FROM ext_yew_sent WHERE released = 0);
COMMIT;";

/// The `prover` tag of a prover built from bytes rather than a directory.
const PROVER_FROM_BYTES: &str = "<bytes>";

impl std::fmt::Debug for Shielded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Shielded({:?}, {})", self.network, self.dir.display())
    }
}

fn policy() -> ConfirmationsPolicy {
    x402_ycash_light::wallet::default_policy()
}

#[cfg(not(target_arch = "wasm32"))]
fn percent_of(s: &WalletSummary<AccountUuid>) -> u8 {
    if s.is_synced() {
        return 100;
    }
    let r = s.progress().scan();
    if *r.denominator() == 0 {
        return 0;
    }
    ((r.numerator().saturating_mul(100)) / r.denominator()).min(99) as u8
}

impl Shielded {
    /// The account's extended spending key, a transient copy (beta2 item 5: the output viewing
    /// key of a post-quantum -> Sapling send's output, `build::pq_send`; in the browser too since
    /// beta4, the mining reward move). Never stored.
    pub(crate) fn extended_spending_key(&self) -> sapling_crypto::zip32::ExtendedSpendingKey {
        self.account.extended_spending_key()
    }

    /// Open (creating if needed) the store under `dir` for `account` on `network`. Offline:
    /// the light client connects at the first [`Shielded::sync`]. A store holding another
    /// seed's account is refused.
    pub fn open(
        dir: &Path,
        network: Network,
        account: SaplingAccount,
    ) -> Result<Shielded, ShieldedError> {
        // The browser has no directories: OPFS files are named by their path string, and
        // `wasm::install_opfs` has run before this (yew/web plan W0.5).
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::fs::create_dir_all(dir).map_err(store_err)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let params = ycash_network(network);
        let db = open_db(dir, params)?;
        let mut s = Shielded {
            network,
            params,
            upgrades: None,
            dir: dir.to_path_buf(),
            db: Some(db),
            account,
            light: None,
            light_lwd: String::new(),
            prover: None,
        };
        s.check_account()?;
        s.hold_sent()?;
        Ok(s)
    }

    /// Run `f` on a plain connection to the store file. In the browser, one connection per file:
    /// the others are closed for it, and the light client reconnects at the next sync.
    fn with_conn<T>(
        &mut self,
        f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> Result<T, ShieldedError> {
        #[cfg(target_arch = "wasm32")]
        {
            self.light = None;
            self.db = None;
        }
        let r = rusqlite::Connection::open(self.dir.join("wallet.sqlite")).and_then(|conn| {
            conn.busy_timeout(std::time::Duration::from_secs(10))?;
            f(&conn)
        });
        self.reopen_db()?;
        r.map_err(store_err)
    }

    /// Hold what the own payments spend ([`HOLD_SENT`]).
    pub(crate) fn hold_sent(&mut self) -> Result<(), ShieldedError> {
        let now = crate::wallet::unix_secs();
        self.with_conn(|c| c.execute_batch(&HOLD_SENT.replace(":now", &now.to_string())))
    }

    /// Free what the recorded payment `txid` spends: it never left this device.
    pub(crate) fn not_sent(&mut self, txid: &[u8; 32]) -> Result<(), ShieldedError> {
        self.with_conn(|c| {
            let t = c.unchecked_transaction()?;
            t.execute(
                "UPDATE transactions SET expiry_height = 1 WHERE txid = ?1 AND mined_height IS NULL",
                [txid],
            )?;
            t.execute(
                "UPDATE ext_yew_sent SET released = 1 WHERE txid = ?1",
                [txid],
            )?;
            t.commit()
        })
    }

    /// The held payments whose last block was scanned and that were sent at least `wait` seconds
    /// before `now`.
    fn due_sent(&mut self, now: i64, wait: i64) -> Result<Vec<[u8; 32]>, ShieldedError> {
        self.with_conn(|c| {
            c.prepare(
                "SELECT s.txid FROM ext_yew_sent s JOIN transactions t ON t.txid = s.txid
                 WHERE s.released = 0 AND t.mined_height IS NULL AND ?1 - s.since >= ?2
                   AND s.expiry < (SELECT MAX(height) FROM blocks)",
            )?
            .query_map([now, wait], |r| r.get(0))?
            .collect()
        })
    }

    /// Ask for the payments that are due, once every block is scanned.
    pub(crate) async fn settle_due(
        &mut self,
        client: &mut CompactClient,
        now: i64,
        wait: i64,
    ) -> Result<(), ShieldedError> {
        if !self.balance()?.sendable {
            return Ok(());
        }
        for txid in self.due_sent(now, wait)? {
            // no answer: asked again by the next sync
            if let Ok(answer) = client.place_of(&txid).await {
                self.settle_sent(&txid, answer)?;
            }
        }
        Ok(())
    }

    /// What the server says of a payment that is due: its block, 0 in its mempool (it stays held),
    /// or `None`, it does not have it (it expires).
    fn settle_sent(&mut self, txid: &[u8; 32], answer: Option<u64>) -> Result<(), ShieldedError> {
        let Some(height) = answer else {
            return self.with_conn(|c| {
                let t = c.unchecked_transaction()?;
                t.execute(
                    "UPDATE transactions SET expiry_height =
                       (SELECT expiry FROM ext_yew_sent s WHERE s.txid = transactions.txid)
                     WHERE txid = ?1",
                    [txid],
                )?;
                t.execute(
                    "UPDATE ext_yew_sent SET released = 1 WHERE txid = ?1",
                    [txid],
                )?;
                t.commit()
            });
        };
        match u32::try_from(height) {
            Ok(h) if h != 0 => self
                .store_mut()?
                .set_transaction_status(
                    TxId::from_bytes(*txid),
                    TransactionStatus::Mined(BlockHeight::from_u32(h)),
                )
                .map_err(store_err),
            _ => Ok(()),
        }
    }

    /// The store: YEW's own handle, or the light client's while that is open and ours is
    /// closed (the browser; see the `db` field).
    fn store(&self) -> Result<&Db, ShieldedError> {
        if let Some(db) = self.db.as_ref() {
            return Ok(db);
        }
        self.light
            .as_ref()
            .map(LightWallet::db)
            .ok_or_else(|| store_err("the private store is closed"))
    }

    /// See [`Shielded::store`].
    fn store_mut(&mut self) -> Result<&mut Db, ShieldedError> {
        if let Some(db) = self.db.as_mut() {
            return Ok(db);
        }
        self.light
            .as_mut()
            .map(LightWallet::db_mut)
            .ok_or_else(|| store_err("the private store is closed"))
    }

    /// Reopen YEW's own handle if it is closed (the browser, after the light client is dropped).
    fn reopen_db(&mut self) -> Result<(), ShieldedError> {
        if self.db.is_none() {
            self.db = Some(open_db(&self.dir, self.params)?);
        }
        Ok(())
    }

    fn account_id(&self) -> Result<Option<AccountUuid>, ShieldedError> {
        Ok(self
            .store()?
            .get_account_ids()
            .map_err(store_err)?
            .into_iter()
            .next())
    }

    /// The store's account must be ours (same viewing key).
    fn check_account(&self) -> Result<(), ShieldedError> {
        let Some(id) = self.account_id()? else {
            return Ok(());
        };
        let acct = self
            .store()?
            .get_account(id)
            .map_err(store_err)?
            .ok_or_else(|| store_err("account vanished"))?;
        let theirs = acct
            .ufvk()
            .and_then(|k| k.sapling().map(|d| d.to_bytes()))
            .ok_or(ShieldedError::OtherSeed)?;
        if theirs != self.account.viewing_key_bytes() {
            return Err(ShieldedError::OtherSeed);
        }
        Ok(())
    }

    /// The store directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The default shielded address (`ys1…` on mainnet) and its diversifier index.
    pub fn default_address(&self) -> (u64, String) {
        self.account.default_address()
    }

    /// A diversified address at the first valid index at or after `index`.
    pub fn address_at(&self, index: u64) -> Result<(u64, String), ShieldedError> {
        self.account
            .address_at(index)
            .map_err(|e| ShieldedError::Address(e.to_string()))
    }

    /// Is `s` a Sapling address of this network?
    pub fn is_address(&self, s: &str) -> bool {
        crate::shielded_keys::is_sapling_address(self.network, s)
    }

    /// The account is in the store.
    pub fn registered(&self) -> Result<bool, ShieldedError> {
        Ok(self.account_id()?.is_some())
    }

    /// The balance from the store (no network).
    pub fn balance(&self) -> Result<ShieldedBalance, ShieldedError> {
        let Some(id) = self.account_id()? else {
            return Ok(ShieldedBalance::default());
        };
        let mut out = ShieldedBalance {
            registered: true,
            ..Default::default()
        };
        if let Some(s) = self
            .store()?
            .get_wallet_summary(policy())
            .map_err(store_err)?
        {
            out.scanned_height = u32::from(s.fully_scanned_height()) as u64;
            out.tip_height = u32::from(s.chain_tip_height()) as u64;
            out.sendable = s.is_synced();
            if let Some(b) = s.account_balances().get(&id) {
                let sb = b.sapling_balance();
                out.total_zat = sb.total().into_u64();
                out.spendable_zat = sb.spendable_value().into_u64();
                out.pending_change_zat = sb.change_pending_confirmation().into_u64();
                out.pending_incoming_zat = sb.value_pending_spendability().into_u64();
            }
        }
        Ok(out)
    }

    /// Open the light client over `channel` (YEW's own: its TLS settings, the webpki roots and
    /// any pinned certificate; Z-3) if it is not open for `lwd` already. `lwd` is only the
    /// label the light library reports; it never dials it. The light wallet locks the store
    /// directory while open, so the previous one is dropped before the next is opened.
    async fn light(
        &mut self,
        lwd: &str,
        channel: &Channel,
    ) -> Result<&mut LightWallet, ShieldedError> {
        if self.light.is_none() || self.light_lwd != lwd {
            self.light = None;
            // The browser: one connection per file, so ours closes while the light client's
            // is open (reads go through it; `disconnect` reopens ours).
            #[cfg(target_arch = "wasm32")]
            {
                self.db = None;
            }
            let opened = LightWallet::open(LightOptions {
                channel: Some(channel.clone()),
                ..LightOptions::new(self.dir.clone(), lwd, self.params)
            })
            .await;
            let w = match opened {
                Ok(w) => w,
                Err(e) => {
                    self.reopen_db()?;
                    return Err(e.into());
                }
            };
            self.light = Some(w);
            self.light_lwd = lwd.to_string();
        }
        Ok(self.light.as_mut().expect("opened above"))
    }

    /// Drop the light client (its connection); the next sync reopens it. In the browser this
    /// also reopens YEW's own store handle (closed while the light client held the file).
    pub fn disconnect(&mut self) {
        self.light = None;
        if self.reopen_db().is_err() {
            // `store()` reports the closed store; the next `light()` reopens through it.
            self.db = None;
        }
    }

    /// One shielded sync: register the account at `birthday` on the first run (`None`: the
    /// current tip, for a seed generated by this wallet), scan to the tip
    /// (the light library; resumable, reorgs rewound there), then fetch memos and answer status
    /// requests through `client`. `progress` ticks while scanning.
    pub async fn sync(
        &mut self,
        lwd: &str,
        birthday: Option<u64>,
        client: &mut CompactClient,
        progress: ProgressFn,
    ) -> Result<ShieldedSyncReport, ShieldedError> {
        let channel = client.channel();
        let started = now_ms();
        let mut report = ShieldedSyncReport::default();
        if !self.registered()? {
            let extsk = self.account.extended_spending_key();
            let light = self.light(lwd, &channel).await?;
            let registered = light
                .register_key(
                    extsk,
                    birthday.map(|b| u32::try_from(b).unwrap_or(u32::MAX)),
                )
                .await;
            // The light wallet now holds the key in memory; reopen it without.
            self.disconnect();
            registered?;
            report.registered_now = true;
        }
        // The browser's progress (no ticker task there): the height scanned before this sync is
        // the base of the percentage the chunk callback reports.
        #[cfg(target_arch = "wasm32")]
        let base = self.balance()?.scanned_height;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_guard = StopOnDrop(stop.clone());
        // The progress ticker reads the store on a second connection from a tokio task; native
        // only (no tokio runtime in the browser, and OPFS sahpool holds one connection per file,
        // W0.1 finding 3). The browser gets the final progress calls below.
        #[cfg(not(target_arch = "wasm32"))]
        let ticker = {
            let stop = stop.clone();
            let path = self.dir.join("wallet.sqlite");
            let params = self.params;
            let progress = progress.clone();
            tokio::spawn(async move {
                let Ok(db) = WalletDb::for_path(&path, params, clock(), OsRng) else {
                    return;
                };
                while !stop.load(Ordering::SeqCst) {
                    if let Ok(Some(s)) = db.get_wallet_summary(policy()) {
                        progress(ShieldedProgress {
                            scanned_height: u32::from(s.fully_scanned_height()) as u64,
                            tip_height: u32::from(s.chain_tip_height()) as u64,
                            percent: percent_of(&s),
                            enhancing: false,
                        });
                    }
                    tokio::time::sleep(PROGRESS_EVERY).await;
                }
            })
        };
        // The browser gets its progress from the light library after each scanned chunk (the
        // ticker above is native: a task and a second connection, neither exists there).
        #[cfg(target_arch = "wasm32")]
        let progress_chunk = progress.clone();
        #[cfg(target_arch = "wasm32")]
        let mut on_chunk = move |scanned: u32, tip: u32| {
            let (scanned, tip) = (scanned as u64, tip as u64);
            let percent = if tip > base && scanned >= base {
                (((scanned - base) * 100) / (tip - base)).min(99) as u8
            } else {
                0
            };
            progress_chunk(ShieldedProgress {
                scanned_height: scanned,
                tip_height: tip,
                percent,
                enhancing: false,
            });
        };
        #[cfg(target_arch = "wasm32")]
        let on_chunk: Option<x402_ycash_light::sync::OnChunk<'_>> = Some(&mut on_chunk);
        #[cfg(not(target_arch = "wasm32"))]
        let on_chunk: Option<x402_ycash_light::sync::OnChunk<'_>> = None;
        // Reorgs, including those within ten blocks of the birthday (Z-9), are rewound in
        // the light library.
        let r = match self.light(lwd, &channel).await {
            Ok(l) => l
                .sync_with(x402_ycash_light::sync::DEFAULT_CHUNK_BLOCKS, on_chunk)
                .await
                .map_err(ShieldedError::from),
            Err(e) => Err(e),
        };
        drop(stop_guard);
        #[cfg(not(target_arch = "wasm32"))]
        let _ = ticker.await;
        // A payment that a reorganisation put back among the unmined ones.
        self.hold_sent()?;
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                // A failed connection is reopened next time.
                self.disconnect();
                return Err(e);
            }
        };
        report.tip = r.tipHeight as u64;
        report.blocks = r.blocksScanned as u64;
        report.outputs = r.outputsScanned;
        report.received_notes = r.receivedNotes as u64;
        report.spent_notes = r.spentNotes as u64;
        report.reorgs = r.reorgs as u64;
        report.birthday_rewinds = r.birthdayRewinds as u64;

        let b = self.balance()?;
        progress(ShieldedProgress {
            scanned_height: b.scanned_height,
            tip_height: b.tip_height,
            percent: if b.sendable { 100 } else { 99 },
            enhancing: true,
        });
        let (enhanced, statuses) = self.enhance(client, report.tip).await?;
        report.enhanced = enhanced;
        report.statuses = statuses;
        let wait = crate::sync::network_expiry_wait(self.network);
        self.settle_due(client, crate::wallet::unix_secs(), wait)
            .await?;
        let b = self.balance()?;
        report.scanned_height = b.scanned_height;
        report.sendable = b.sendable;
        report.millis = elapsed_ms(started) as u64;
        progress(ShieldedProgress {
            scanned_height: b.scanned_height,
            tip_height: b.tip_height,
            percent: if b.sendable { 100 } else { 99 },
            enhancing: false,
        });
        Ok(report)
    }

    /// Answer the store's transaction data requests: full transactions for memos
    /// (`Enhancement`), mined / not-in-chain / unknown for `GetStatus`. Returns the counts.
    async fn enhance(
        &mut self,
        client: &mut CompactClient,
        tip: u64,
    ) -> Result<(u64, u64), ShieldedError> {
        let requests = self
            .store()?
            .transaction_data_requests()
            .map_err(store_err)?;
        let (mut enhanced, mut statuses) = (0u64, 0u64);
        for req in requests.into_iter().take(MAX_ENHANCE_PER_SYNC) {
            #[allow(unreachable_patterns)] // the transparent-inputs variant is not compiled in
            match req {
                TransactionDataRequest::Enhancement(txid) => {
                    match client.get_transaction(txid.as_ref()).await? {
                        Some((data, height)) => {
                            let mined = (height > 0).then(|| BlockHeight::from_u32(height as u32));
                            let branch = BranchId::for_height(
                                &self.params,
                                mined.unwrap_or(BlockHeight::from_u32(tip as u32 + 1)),
                            );
                            let tx = ZTransaction::read(&data[..], branch).map_err(|e| {
                                store_err(format!("transaction {txid} does not parse: {e}"))
                            })?;
                            if tx.txid() != txid {
                                return Err(store_err(format!(
                                    "the server answered {} for transaction {txid}",
                                    tx.txid()
                                )));
                            }
                            let params = self.params;
                            decrypt_and_store_transaction(&params, self.store_mut()?, &tx, mined)
                                .map_err(store_err)?;
                            enhanced += 1;
                        }
                        None => {
                            self.store_mut()?
                                .set_transaction_status(txid, TransactionStatus::TxidNotRecognized)
                                .map_err(store_err)?;
                            statuses += 1;
                        }
                    }
                }
                TransactionDataRequest::GetStatus(txid) => {
                    let status = match client.get_transaction(txid.as_ref()).await? {
                        Some((_, h)) if h > 0 => {
                            TransactionStatus::Mined(BlockHeight::from_u32(h as u32))
                        }
                        Some(_) => TransactionStatus::NotInMainChain,
                        None => TransactionStatus::TxidNotRecognized,
                    };
                    self.store_mut()?
                        .set_transaction_status(txid, status)
                        .map_err(store_err)?;
                    statuses += 1;
                }
                _ => {}
            }
        }
        Ok((enhanced, statuses))
    }

    /// Refuse to build unless our parameters give the server's branch id: `server_height` and
    /// `server_branch` from `GetChainInfo` (`next_block`: the id is the next block's) or, from
    /// an older server, `GetLightdInfo`'s chaintip id.
    pub fn check_branch(
        &self,
        server_height: u64,
        server_branch: u32,
        next_block: bool,
    ) -> Result<(), ShieldedError> {
        self.check_branch_at(server_height, server_branch, next_block, None)
    }

    /// [`Shielded::check_branch`], and also that a transaction built for `target` (the plan's
    /// target height: the builder takes its branch id from it) commits to the same id as the
    /// next block. A plan made before a network upgrade and confirmed after it (the vault
    /// upgrade, `6d5b7a31`) would sign the old branch and be rejected: it is refused here and
    /// planned again.
    pub fn check_branch_at(
        &self,
        server_height: u64,
        server_branch: u32,
        next_block: bool,
        target: Option<u32>,
    ) -> Result<(), ShieldedError> {
        let at = if next_block {
            server_height + 1
        } else {
            server_height
        };
        let ours = u32::from(self.params.branch_id_at(BlockHeight::from_u32(at as u32)));
        if ours != server_branch {
            return Err(ShieldedError::Branch {
                height: at,
                server: server_branch,
                ours,
            });
        }
        if let Some(t) = target {
            let planned = u32::from(self.params.branch_id_at(BlockHeight::from_u32(t)));
            if planned != server_branch {
                return Err(ShieldedError::Branch {
                    height: t as u64,
                    server: server_branch,
                    ours: planned,
                });
            }
        }
        Ok(())
    }

    /// Take the vault upgrade's activation height (regtest: the server's, `None` or 0 when it
    /// reports none; mainnet / testnet: ignored, the compiled-in heights stand). When the
    /// parameters change, the note store and the light client are reopened with them, so the
    /// scan's branch check, transaction parsing, proposals and the builder all use the Vault
    /// branch from the activation height on. Returns whether anything changed.
    pub fn set_vault_activation(&mut self, vault: Option<u64>) -> Result<bool, ShieldedError> {
        let upgrades = self.upgrades.clone();
        self.set_chain_upgrades(vault, upgrades)
    }

    /// [`Shielded::set_vault_activation`] with the server's other upgrade heights (regtest:
    /// [`ycash_network_with_upgrades`]; mainnet and testnet: ignored).
    pub fn set_chain_upgrades(
        &mut self,
        vault: Option<u64>,
        upgrades: Option<String>,
    ) -> Result<bool, ShieldedError> {
        let params = ycash_network_with_upgrades(self.network, vault, upgrades.as_deref());
        self.upgrades = upgrades;
        if params == self.params {
            return Ok(false);
        }
        // Both handles go first (one connection per file in the browser), then ours reopens
        // with the new parameters; the light client reopens at the next sync.
        self.light = None;
        self.db = None;
        self.db = Some(open_db(&self.dir, params)?);
        self.params = params;
        Ok(true)
    }

    /// The vault upgrade's activation height in this wallet's parameters, if any.
    pub fn vault_activation(&self) -> Option<u64> {
        self.params
            .activation_height(NetworkUpgrade::Vault)
            .map(|h| u32::from(h) as u64)
    }

    /// Plan a shielded spend of `amount_zat` to `to` (a Sapling address of this network, or a
    /// transparent `s…` / `t…` one) with an optional text memo (Sapling recipients only, at most
    /// [`MAX_MEMO_BYTES`] bytes of UTF-8). The node's fee ([`ycash_fee_rule`]), change to the wallet's Sapling account,
    /// greedy note selection. Nothing is proved, stored or locked.
    pub fn plan(
        &mut self,
        to: &str,
        amount_zat: u64,
        memo: Option<&str>,
    ) -> Result<SpendPlan, ShieldedError> {
        let id = self
            .account_id()?
            .ok_or(ShieldedError::NotSynced { scanned: 0, tip: 0 })?;
        let b = self.balance()?;
        if !b.sendable {
            return Err(ShieldedError::NotSynced {
                scanned: b.scanned_height,
                tip: b.tip_height,
            });
        }
        let to = to.trim();
        let addr = Address::decode(&self.params, to).ok_or_else(|| {
            ShieldedError::Address(format!("{to} is not a Ycash address of this network"))
        })?;
        let transparent = match addr {
            Address::Sapling(_) => false,
            Address::Transparent(_) => true,
            _ => {
                return Err(ShieldedError::Address(format!(
                    "{to}: YEW pays Sapling (ys1…) and transparent (s1…) addresses only"
                )))
            }
        };
        let memo = memo.map(str::trim_end).filter(|m| !m.is_empty());
        let memo_bytes = match memo {
            None => None,
            Some(_) if transparent => {
                return Err(ShieldedError::Memo(
                    "A memo can only be sent to a private (ys1…) address.".into(),
                ))
            }
            Some(m) => Some(memo_to_bytes(m)?),
        };
        if amount_zat == 0 {
            return Err(ShieldedError::Propose("amount must be positive".into()));
        }
        // A transparent output of exactly TOKEN_VALUE would look like a YED token (plan §3.7).
        let (amount_zat, amount_bumped) = if transparent && amount_zat == TOKEN_VALUE as u64 {
            (amount_zat + 1, true)
        } else {
            (amount_zat, false)
        };
        let amount = Zatoshis::from_u64(amount_zat)
            .map_err(|_| ShieldedError::Propose(format!("bad amount {amount_zat}")))?;
        let params = self.params;
        // librustzcash's `propose_standard_transfer_to_address`, with the node's fee rule in
        // place of its `StandardFeeRule` (Zcash's 5,000-zat marginal fee)
        #[allow(deprecated)]
        let request = zcash_client_backend::zip321::TransactionRequest::new(vec![
            zcash_client_backend::zip321::Payment::new(
                addr.to_zcash_address(&params),
                Some(amount),
                memo_bytes,
                None,
                None,
                vec![],
            )
            .map_err(|e| ShieldedError::Propose(format!("{e:?}")))?,
        ])
        .map_err(|e| ShieldedError::Propose(e.to_string()))?;
        let input_selector = GreedyInputSelector::<Db>::new();
        let change_strategy =
            zcash_client_backend::fees::fixed::SingleOutputChangeStrategy::<Db>::new(
                ycash_fee_rule(),
                None,
                ShieldedProtocol::Sapling,
                DustOutputPolicy::default(),
            );
        let proposal = propose_transfer::<_, _, _, _, std::convert::Infallible>(
            self.store_mut()?,
            &params,
            id,
            &input_selector,
            &change_strategy,
            request,
            policy(),
            None,
        )
        .map_err(|e| {
            use zcash_client_backend::data_api::error::Error as E;
            match e {
                E::InsufficientFunds {
                    available,
                    required,
                }
                | E::Change(zcash_client_backend::fees::ChangeError::InsufficientFunds {
                    available,
                    required,
                }) => ShieldedError::Insufficient {
                    available: available.into_u64(),
                    required: required.into_u64(),
                },
                E::ScanRequired => ShieldedError::NotSynced {
                    scanned: b.scanned_height,
                    tip: b.tip_height,
                },
                other => ShieldedError::Propose(other.to_string()),
            }
        })?;
        if proposal.steps().len() != 1 {
            return Err(ShieldedError::Propose(format!(
                "expected one transaction, planned {}",
                proposal.steps().len()
            )));
        }
        let step = &proposal.steps().head;
        let fee_zat = step.balance().fee_required().into_u64();
        let change_zat = step
            .balance()
            .proposed_change()
            .iter()
            .map(|c| c.value().into_u64())
            .sum();
        let target = u32::from(BlockHeight::from(proposal.min_target_height()));
        let expiry_height =
            target.saturating_add(zcash_primitives::transaction::builder::DEFAULT_TX_EXPIRY_DELTA);
        let notes = step
            .shielded_inputs()
            .map(|i| i.notes().len() as u32)
            .unwrap_or(0);
        Ok(SpendPlan {
            to: to.to_string(),
            amount_zat,
            amount_bumped,
            fee_zat,
            change_zat,
            notes,
            memo: memo.map(str::to_string),
            transparent_recipient: transparent,
            expiry_height,
            target_height: target,
            proposal,
        })
    }

    /// Prove and sign `plan` with the parameters in `params_dir` (verified against their
    /// SHA-256 pins first). The transaction is recorded in the store (its notes count as spent
    /// until it is mined or expires); the caller runs the gate and broadcasts. In the browser
    /// `params_dir` is unused: the prover comes from [`Shielded::set_prover_bytes`].
    pub fn build(
        &mut self,
        plan: &SpendPlan,
        params_dir: &Path,
    ) -> Result<SpendBuilt, ShieldedError> {
        check_light_params(self.network).map_err(ShieldedError::Create)?;
        let params_millis = self.load_prover(params_dir)?;
        let t1 = now_ms();
        let Some((_, prover)) = self.prover.take() else {
            return Err(ParamsError::Missing("no prover loaded".into()).into());
        };
        let usk = x402_ycash_light::keys::usk_from_extsk(&self.account.extended_spending_key());
        let params = self.params;
        let created = create_proposed_transactions::<
            _,
            _,
            std::convert::Infallible,
            _,
            std::convert::Infallible,
            _,
        >(
            self.store_mut()?,
            &params,
            &prover,
            &prover,
            &SpendingKeys::from_unified_spending_key(usk),
            OvkPolicy::Sender,
            &plan.proposal,
            None,
        );
        self.prover = Some((self.prover_tag(params_dir), prover));
        let created = created.map_err(|e| ShieldedError::Create(e.to_string()))?;
        let prove_millis = elapsed_ms(t1) as u64;
        if created.len() != 1 {
            return Err(ShieldedError::Create(format!(
                "expected one transaction, built {}",
                created.len()
            )));
        }
        let txid: TxId = created.head;
        self.hold_sent()?;
        let tx = self
            .store()?
            .get_transaction(txid)
            .map_err(store_err)?
            .ok_or_else(|| ShieldedError::Create("built transaction not stored".into()))?;
        let mut raw = Vec::new();
        tx.write(&mut raw)
            .map_err(|e| ShieldedError::Create(e.to_string()))?;
        let fee_zat = tx
            .fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
            .ok()
            .flatten()
            .map(|z| z.into_u64())
            .unwrap_or(plan.fee_zat);
        Ok(SpendBuilt {
            raw,
            txid: *txid.as_ref(),
            expiry_height: u32::from(tx.expiry_height()),
            fee_zat,
            params_millis,
            prove_millis,
        })
    }

    /// The builder of a shielding transaction (S4): `inputs` (YEW's selected transparent P2PKH
    /// coins) pay `amount_zat` into one Sapling output to the wallet's own default address
    /// (external OVK, empty memo) and `change` back to a transparent address, at `target`
    /// (the next block; `nExpiryHeight` = target + 40, the builder's default).
    fn shield_builder(
        &self,
        target: u32,
        inputs: &[ShieldInput],
        to: &ShieldTo,
        amount_zat: u64,
        change: Option<([u8; 20], u64)>,
    ) -> Result<Builder<'static, YcashNetwork, ()>, ShieldedError> {
        check_light_params(self.network).map_err(ShieldedError::Create)?;
        let mut b = Builder::new(
            self.params,
            BlockHeight::from_u32(target),
            BuildConfig::Standard {
                sapling_anchor: Some(sapling_crypto::Anchor::empty_tree()),
                orchard_anchor: None,
            },
        );
        for i in inputs {
            let pubkey = secp256k1_zcash::PublicKey::from_slice(&i.pubkey)
                .map_err(|e| ShieldedError::Create(format!("bad input key: {e}")))?;
            let coin = TxOut::new(
                zat(i.value)?,
                TransparentAddress::PublicKeyHash(i.hash160).script().into(),
            );
            b.add_transparent_p2pkh_input(pubkey, OutPoint::new(i.txid, i.n), coin)
                .map_err(|e| ShieldedError::Create(e.to_string()))?;
        }
        let (own, ovk) = self.account.default_output();
        let (to, memo) = match to {
            ShieldTo::Own => (own, MemoBytes::empty()),
            ShieldTo::Recipient { address, memo, .. } => (
                self.sapling_recipient(address)?,
                match memo.as_deref().map(str::trim_end).filter(|m| !m.is_empty()) {
                    Some(m) => memo_to_bytes(m)?,
                    None => MemoBytes::empty(),
                },
            ),
        };
        // the wallet's external outgoing viewing key either way: the sender can read back what
        // it sent (as the private send path's OvkPolicy::Sender)
        b.add_sapling_output::<std::convert::Infallible>(Some(ovk), to, zat(amount_zat)?, memo)
            .map_err(|e| ShieldedError::Create(e.to_string()))?;
        if let Some((h, v)) = change {
            b.add_transparent_output(&TransparentAddress::PublicKeyHash(h), zat(v)?)
                .map_err(|e| ShieldedError::Create(e.to_string()))?;
        }
        Ok(b)
    }

    /// The fee ([`ycash_fee_rule`]) of the shielding transaction [`Shielded::build_shield`] would build with
    /// these inputs and outputs (no proving; the value of the change does not matter).
    pub fn shield_fee(
        &self,
        target: u32,
        inputs: &[ShieldInput],
        to: &ShieldTo,
        amount_zat: u64,
        change: Option<[u8; 20]>,
    ) -> Result<u64, ShieldedError> {
        let b = self.shield_builder(
            target,
            inputs,
            to,
            amount_zat.max(1),
            change.map(|h| (h, 1)),
        )?;
        if let Some(fee) = to.fixed_fee() {
            return Ok(fee);
        }
        Ok(b.get_fee(&ycash_fee_rule())
            .map_err(|e| ShieldedError::Propose(format!("fee: {e:?}")))?
            .into_u64())
    }

    /// `to` as a Sapling payment address of this network (a shield's recipient).
    pub fn sapling_recipient(
        &self,
        to: &str,
    ) -> Result<sapling_crypto::PaymentAddress, ShieldedError> {
        match Address::decode(&self.params, to.trim()) {
            Some(Address::Sapling(pa)) => Ok(pa),
            _ => Err(ShieldedError::Address(format!(
                "{} is not a Sapling address of this network",
                to.trim()
            ))),
        }
    }

    /// Build the shielding transaction (S4): prove the Sapling output with the parameters in
    /// `params_dir` (verified against their pins first) and sign the transparent inputs with
    /// `secrets` (one 32-byte key per input, in order; used for this call only). The fee must
    /// be exactly what [`Shielded::shield_fee`] said, or the builder refuses. Nothing is written
    /// to the note store: the output is found by the next scan once mined.
    #[allow(clippy::too_many_arguments)]
    pub fn build_shield(
        &mut self,
        target: u32,
        inputs: &[ShieldInput],
        secrets: &[[u8; 32]],
        to: &ShieldTo,
        amount_zat: u64,
        change: Option<([u8; 20], u64)>,
        params_dir: &Path,
    ) -> Result<SpendBuilt, ShieldedError> {
        if inputs.is_empty() || secrets.len() != inputs.len() {
            return Err(ShieldedError::Create(
                "one key per transparent input".into(),
            ));
        }
        let params_millis = self.load_prover(params_dir)?;
        let t1 = now_ms();
        let b = self.shield_builder(target, inputs, to, amount_zat, change)?;
        // The fee the builder charges ([`ycash_fee_rule`], or the fee set for a shield to another
        // wallet; `fee_paid` cannot see the transparent input values once built).
        let fixed = to.fixed_fee();
        let fee_zat = match fixed {
            Some(f) => f,
            None => b
                .get_fee(&ycash_fee_rule())
                .map_err(|e| ShieldedError::Propose(format!("fee: {e:?}")))?
                .into_u64(),
        };
        let mut keys = TransparentSigningSet::new();
        for s in secrets {
            let sk = secp256k1_zcash::SecretKey::from_slice(s)
                .map_err(|e| ShieldedError::Create(format!("bad input key: {e}")))?;
            keys.add_key(sk);
        }
        let (_, prover) = self.prover.as_ref().expect("loaded above");
        let built = match fixed {
            Some(f) => b
                .build(
                    &keys,
                    &[],
                    &[],
                    OsRng,
                    prover,
                    prover,
                    &zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(zat(f)?),
                )
                .map_err(|e| ShieldedError::Create(e.to_string())),
            None => b
                .build(&keys, &[], &[], OsRng, prover, prover, &ycash_fee_rule())
                .map_err(|e| ShieldedError::Create(e.to_string())),
        }?;
        drop(keys);
        let tx = built.transaction();
        let mut raw = Vec::new();
        tx.write(&mut raw)
            .map_err(|e| ShieldedError::Create(e.to_string()))?;
        Ok(SpendBuilt {
            raw,
            txid: *tx.txid().as_ref(),
            expiry_height: u32::from(tx.expiry_height()),
            fee_zat,
            params_millis,
            prove_millis: elapsed_ms(t1) as u64,
        })
    }

    /// The prover from the two parameter files' bytes (yew/web plan W0.3: the browser fetches
    /// them into the Cache API, [`sapling_params::fetch`]); each is checked against its pin
    /// first and refused otherwise. Replaces a prover loaded before. Usable natively too.
    pub fn set_prover_bytes(&mut self, spend: &[u8], output: &[u8]) -> Result<(), ShieldedError> {
        sapling_params::verify_bytes(&sapling_params::SPEND, spend)?;
        sapling_params::verify_bytes(&sapling_params::OUTPUT, output)?;
        self.prover = Some((
            PathBuf::from(PROVER_FROM_BYTES),
            LocalTxProver::from_bytes(spend, output),
        ));
        Ok(())
    }

    /// A prover is loaded (from a directory or from bytes).
    pub fn has_prover(&self) -> bool {
        self.prover.is_some()
    }

    /// The loaded prover, if any (beta4: the browser's, from [`Shielded::set_prover_bytes`], for
    /// a post-quantum mining reward moved to Sapling, `build::pq_send`).
    pub fn loaded_prover(&self) -> Option<&LocalTxProver> {
        self.prover.as_ref().map(|(_, p)| p)
    }

    /// What `prover` records for the prover loaded for `params_dir`: the directory natively,
    /// the bytes tag in the browser (where `params_dir` is never read).
    fn prover_tag(&self, params_dir: &Path) -> PathBuf {
        if cfg!(target_arch = "wasm32") {
            PathBuf::from(PROVER_FROM_BYTES)
        } else {
            params_dir.to_path_buf()
        }
    }

    /// Verify (once) and load the proving parameters from `params_dir`; returns the
    /// milliseconds it took (0 when already loaded from that directory, or injected as bytes).
    /// The browser never reads a directory: without [`Shielded::set_prover_bytes`] the
    /// parameters are [`ParamsError::Missing`].
    fn load_prover(&mut self, params_dir: &Path) -> Result<u64, ShieldedError> {
        let t0 = now_ms();
        if matches!(&self.prover, Some((d, _)) if d == params_dir || d.as_os_str() == std::ffi::OsStr::new(PROVER_FROM_BYTES))
        {
            return Ok(0);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = t0;
            return Err(
                ParamsError::Missing("no prover bytes set (set_prover_bytes)".into()).into(),
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            sapling_params::ensure_verified(params_dir)?;
            let prover = LocalTxProver::new(
                &params_dir.join(sapling_params::SPEND.name),
                &params_dir.join(sapling_params::OUTPUT.name),
            );
            self.prover = Some((params_dir.to_path_buf(), prover));
            Ok(elapsed_ms(t0) as u64)
        }
    }

    /// The shielded history, newest first (unmined first). Natively a second, read-only
    /// connection; in the browser (one connection per file) every handle is closed around the
    /// query and YEW's own reopened after it (the light client reopens at the next sync).
    pub fn history(&mut self) -> Result<Vec<ShieldedTx>, ShieldedError> {
        let path = self.dir.join("wallet.sqlite");
        #[cfg(target_arch = "wasm32")]
        {
            self.light = None;
            self.db = None;
            let r = rusqlite::Connection::open(&path)
                .map_err(store_err)
                .and_then(|conn| history_rows(&conn));
            self.reopen_db()?;
            r
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let conn = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(store_err)?;
            history_rows(&conn)
        }
    }

    /// The Sapling activation height of this network (the lowest useful birthday).
    pub fn sapling_activation(&self) -> u64 {
        self.params
            .activation_height(NetworkUpgrade::Sapling)
            .map(|h| u32::from(h) as u64)
            .unwrap_or(1)
    }

    /// How many notes [`Shielded::select_spends`] would select for `amount_zat` plus
    /// `fee_of(notes)`, the fee settled and the notes' total, without their paths (read-only: a
    /// quote, e.g. a mint estimate's carrier fee from the private balance). Nothing is locked.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn quote_spends(
        &self,
        amount_zat: u64,
        fee_of: impl Fn(usize) -> u64,
    ) -> Result<(usize, u64, u64), ShieldedError> {
        let (notes, total, fee, _, _) = self.pick_notes(amount_zat, fee_of)?;
        Ok((notes.len(), fee, total))
    }

    /// The creating transactions (txids, internal order, deduplicated) of every note the store
    /// would select from now: the selection of [`Shielded::select_spends`] for the whole
    /// spendable balance, no fee (read-only; review YEW-REVIEW-9 L2: an upper bound of the notes
    /// any spend can take, known before its amount is). Empty when nothing is spendable; a store
    /// whose balance and selection disagree (`Insufficient`) also answers empty, so the caller's
    /// later per-spend check still runs.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn spendable_note_txids(&self) -> Result<Vec<[u8; 32]>, ShieldedError> {
        let b = self.balance()?;
        if b.spendable_zat == 0 {
            return Ok(Vec::new());
        }
        let notes = match self.pick_notes(b.spendable_zat, |_| 0) {
            Ok((notes, ..)) => notes,
            Err(ShieldedError::Insufficient { .. }) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut t: Vec<[u8; 32]> = notes.iter().map(|n| *n.txid().as_ref()).collect();
        t.sort();
        t.dedup();
        Ok(t)
    }

    /// The selection half of [`Shielded::select_spends`] (the store's own selection, the fee
    /// settled in a few rounds).
    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::type_complexity)]
    fn pick_notes(
        &self,
        amount_zat: u64,
        fee_of: impl Fn(usize) -> u64,
    ) -> Result<
        (
            Vec<
                zcash_client_backend::wallet::ReceivedNote<
                    zcash_client_sqlite::ReceivedNoteId,
                    sapling_crypto::Note,
                >,
            >,
            u64,
            u64,
            BlockHeight,
            BlockHeight,
        ),
        ShieldedError,
    > {
        use zcash_client_backend::data_api::{InputSource, TargetValue};
        let id = self
            .account_id()?
            .ok_or(ShieldedError::NotSynced { scanned: 0, tip: 0 })?;
        let b = self.balance()?;
        let not_synced = ShieldedError::NotSynced {
            scanned: b.scanned_height,
            tip: b.tip_height,
        };
        if !b.sendable {
            return Err(not_synced);
        }
        let (target, anchor_height) = self
            .store()?
            .get_target_and_anchor_heights(policy().trusted())
            .map_err(store_err)?
            .ok_or(not_synced)?;
        // the fee rises with the number of notes only: settle it in a few rounds
        let mut fee = fee_of(1);
        let mut chosen = None;
        for _ in 0..6 {
            let need = amount_zat
                .checked_add(fee)
                .ok_or_else(|| ShieldedError::Propose("amount out of range".into()))?;
            let notes = self
                .store()?
                .select_spendable_notes(
                    id,
                    TargetValue::AtLeast(zat(need)?),
                    &[ShieldedProtocol::Sapling],
                    target,
                    policy(),
                    &[],
                )
                .map_err(store_err)?
                .take_sapling();
            let total: u64 = notes.iter().map(|n| n.note().value().inner()).sum();
            if total < need {
                return Err(ShieldedError::Insufficient {
                    available: b.spendable_zat,
                    required: need,
                });
            }
            let f = fee_of(notes.len());
            if f == fee {
                chosen = Some((notes, total));
                break;
            }
            fee = f;
        }
        let (notes, total_zat) =
            chosen.ok_or_else(|| ShieldedError::Propose("the fee did not settle".into()))?;
        Ok((notes, total_zat, fee, target.into(), anchor_height))
    }

    /// Spendable notes covering `amount_zat` plus the fee `fee_of(number of notes)`, each with
    /// its Merkle path at the anchor, for a transaction the hybrid builder makes
    /// (`build::sapling_pq`: a Sapling -> post-quantum send). Not a new witness store: the
    /// notes come from the store's own selection (`select_spendable_notes`, what
    /// [`Shielded::plan`]'s proposal calls) at the store's target and anchor heights
    /// (`get_target_and_anchor_heights` under the same confirmation policy), and the paths from
    /// the store's commitment tree exactly as `create_proposed_transactions` takes them
    /// (`root_at_checkpoint_id` and `witness_at_checkpoint_id_caching` at the anchor height).
    /// Refuses before the scan reaches the tip. Nothing is locked or stored.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn select_spends(
        &mut self,
        amount_zat: u64,
        fee_of: impl Fn(usize) -> u64,
    ) -> Result<NoteSpends, ShieldedError> {
        use zcash_client_backend::data_api::WalletCommitmentTrees;
        let (notes, total_zat, fee, target, anchor_height) = self.pick_notes(amount_zat, fee_of)?;
        type TreeErr<T> = zcash_client_backend::data_api::error::Error<
            std::convert::Infallible,
            T,
            std::convert::Infallible,
            std::convert::Infallible,
            std::convert::Infallible,
            std::convert::Infallible,
        >;
        let (anchor, paths) = self
            .store_mut()?
            .with_sapling_tree_mut(|tree| {
                let anchor = tree.root_at_checkpoint_id(&anchor_height)?;
                let mut paths = Vec::with_capacity(notes.len());
                for n in &notes {
                    paths.push(tree.witness_at_checkpoint_id_caching(
                        n.note_commitment_tree_position(),
                        &anchor_height,
                    )?);
                }
                Ok::<_, TreeErr<_>>((anchor, paths))
            })
            .map_err(|e| store_err(format!("the note paths: {e:?}")))?;
        // a pruned checkpoint (as `create_proposed_transactions` refuses it)
        let pruned = || store_err(format!("no note path at the anchor height {anchor_height}"));
        let anchor = sapling_crypto::Anchor::from(anchor.ok_or_else(pruned)?);
        let paths = paths
            .into_iter()
            .map(|p| p.ok_or_else(pruned))
            .collect::<Result<Vec<_>, _>>()?;
        let notes = notes
            .iter()
            .zip(paths)
            .map(|(n, path)| SelectedNote {
                txid: *n.txid().as_ref(),
                output_index: n.output_index(),
                cmu: n.note().cmu().to_bytes(),
                value: n.note().value().inner(),
                internal: n.spending_key_scope() == zip32::Scope::Internal,
                position: u64::from(n.note_commitment_tree_position()),
                path: path
                    .path_elems()
                    .iter()
                    .map(|e| hex::encode(e.to_bytes()))
                    .collect(),
            })
            .collect();
        Ok(NoteSpends {
            notes,
            anchor: hex::encode(anchor.to_bytes()),
            total_zat,
            fee_zat: fee,
            target_height: u32::from(target),
        })
    }

    /// The raw bytes of those of `txids` (internal order) the store holds: memo enhancement
    /// (`decrypt_and_store_transaction` on every transaction that paid the wallet a note) and
    /// [`Shielded::record_sent`] keep each full transaction. No network request (review
    /// YEW-REVIEW-8 M1: the notes a spend takes are not revealed to the server by fetching their
    /// transactions just before it).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stored_transactions(
        &self,
        txids: &[[u8; 32]],
    ) -> Result<std::collections::HashMap<[u8; 32], Vec<u8>>, ShieldedError> {
        let mut out = std::collections::HashMap::new();
        for t in txids {
            if let Some(tx) = self
                .store()?
                .get_transaction(TxId::from_bytes(*t))
                .map_err(store_err)?
            {
                let mut raw = Vec::new();
                tx.write(&mut raw).map_err(store_err)?;
                out.insert(*t, raw);
            }
        }
        Ok(out)
    }

    /// Record a transaction this wallet built outside the store's own builder (the hybrid
    /// builder's Sapling -> post-quantum send) before a server gets it: the store
    /// decrypts it with the account's keys as it does a fetched transaction (the memo enhancement
    /// path, `decrypt_and_store_transaction`), so its notes count as spent and its Sapling change
    /// as pending until it is mined or expires.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn record_sent(&mut self, raw: &[u8], branch_id: u32) -> Result<(), ShieldedError> {
        let branch = BranchId::try_from(branch_id)
            .map_err(|_| store_err(format!("branch id {branch_id:08x}")))?;
        let tx = ZTransaction::read(raw, branch).map_err(store_err)?;
        let params = self.params;
        decrypt_and_store_transaction(&params, self.store_mut()?, &tx, None).map_err(store_err)?;
        // sent again: held again
        let txid = *tx.txid().as_ref();
        self.with_conn(|c| {
            c.execute(
                "DELETE FROM ext_yew_sent WHERE txid = ?1 AND released = 1",
                [txid],
            )
        })?;
        self.hold_sent()
    }
}

/// A test chain for the store (no server): the account registered at `birthday`, notes of
/// `values` to its default address in the block at `birthday`, empty blocks up to `tip`, all
/// scanned by the store's own scanner (`scan_cached_blocks`), so the store selects the notes and
/// its commitment tree gives their paths exactly as after a real sync.
#[cfg(all(test, not(target_arch = "wasm32")))]
impl Shielded {
    pub(crate) fn receive_for_test(
        &mut self,
        birthday: u32,
        tip: u32,
        values: &[u64],
        params_dir: &Path,
    ) -> Vec<u8> {
        use zcash_client_backend::proto::compact_formats as cf;
        // the paying transaction, proven by the hybrid builder: Sapling outputs to the account's
        // default address, nothing transparent (its balance does not matter to a scan)
        let (_, own) = self.account.default_address();
        let part = crate::sapling_part::SaplingPart {
            target_height: birthday,
            vault_height: None,
            spends: Vec::new(),
            outputs: values
                .iter()
                .map(|v| crate::sapling_part::SaplingOut::Shielded {
                    address: own.clone(),
                    value: *v as i64,
                    memo: String::new(),
                    own: true,
                })
                .collect(),
            anchor: String::new(),
            params_dir: params_dir.display().to_string(),
        };
        let mut t = crate::tx::Transaction::new_v4();
        t.expiry_height = birthday + 40;
        let h = crate::build::hybrid::sapling_prepare(
            self.account.extended_spending_key(),
            self.network,
            &part,
            &t,
            crate::params::VAULT_BRANCH_ID,
            OsRng,
        )
        .expect("prepare");
        let raw = crate::build::hybrid::finish_signed(Some(h), &t, OsRng).expect("finish");
        let ztx = ZTransaction::read(
            &raw[..],
            BranchId::try_from(crate::params::VAULT_BRANCH_ID).unwrap(),
        )
        .expect("parse");
        let outputs: Vec<cf::CompactSaplingOutput> = ztx
            .sapling_bundle()
            .expect("sapling")
            .shielded_outputs()
            .iter()
            .map(|o| cf::CompactSaplingOutput {
                cmu: o.cmu().to_bytes().to_vec(),
                ephemeral_key: o.ephemeral_key().0.to_vec(),
                ciphertext: o.enc_ciphertext()[..52].to_vec(),
            })
            .collect();
        self.scan_outputs_for_test(birthday, tip, ztx.txid().as_ref().to_vec(), outputs);
        raw
    }

    /// Pre-ZIP-212 notes (lead byte 0x01, `Rseed::BeforeZip212`, what a sender makes before
    /// Canopy) of `values` to the account's default address in the block at `birthday`, empty
    /// blocks up to `tip`, scanned as in [`Shielded::receive_for_test`]. No proof: the scan reads
    /// the compact outputs only.
    pub(crate) fn receive_pre_zip212_for_test(&mut self, birthday: u32, tip: u32, values: &[u64]) {
        use zcash_client_backend::proto::compact_formats as cf;
        use zcash_note_encryption::Domain;
        let dfvk = self
            .account
            .extended_spending_key()
            .to_diversifiable_full_viewing_key();
        let (_, addr) = dfvk.default_address();
        let outputs = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let note = addr.create_note(
                    sapling_crypto::value::NoteValue::from_raw(*v),
                    sapling_crypto::Rseed::BeforeZip212(jubjub::Fr::from(1_000 + i as u64)),
                );
                let ne = sapling_crypto::note_encryption::sapling_note_encryption(
                    None,
                    note.clone(),
                    [0; 512],
                    &mut OsRng,
                );
                let enc = ne.encrypt_note_plaintext();
                cf::CompactSaplingOutput {
                    cmu: note.cmu().to_bytes().to_vec(),
                    ephemeral_key: sapling_crypto::note_encryption::SaplingDomain::epk_bytes(
                        ne.epk(),
                    )
                    .0
                    .to_vec(),
                    ciphertext: enc[..52].to_vec(),
                }
            })
            .collect();
        self.scan_outputs_for_test(birthday, tip, vec![7; 32], outputs);
    }

    /// The chain of [`Shielded::receive_for_test`]: the account registered at `birthday`, one
    /// transaction `txid` with `outputs` in the block at `birthday`, empty blocks up to `tip`,
    /// all scanned by the store's own scanner under this store's parameters.
    fn scan_outputs_for_test(
        &mut self,
        birthday: u32,
        tip: u32,
        txid: Vec<u8>,
        outputs: Vec<zcash_client_backend::proto::compact_formats::CompactSaplingOutput>,
    ) {
        use zcash_client_backend::data_api::chain::{
            error::Error as ChainError, scan_cached_blocks, BlockSource, ChainState,
        };
        use zcash_client_backend::data_api::{AccountBirthday, AccountPurpose};
        use zcash_client_backend::proto::compact_formats as cf;
        let usk = x402_ycash_light::keys::usk_from_extsk(&self.account.extended_spending_key());
        let ufvk = x402_ycash_light::keys::ufvk(&usk);
        let hash = |h: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&h.to_le_bytes());
            b[31] = 0xaa;
            b
        };
        let prior = ChainState::empty(
            BlockHeight::from_u32(birthday - 1),
            zcash_primitives::block::BlockHash(hash(birthday - 1)),
        );
        let mut size = 0u32;
        let mut blocks = Vec::new();
        for h in birthday..=tip {
            let mut vtx = Vec::new();
            if h == birthday {
                size += outputs.len() as u32;
                vtx.push(cf::CompactTx {
                    index: 1,
                    txid: txid.clone(),
                    outputs: outputs.clone(),
                    ..Default::default()
                });
            }
            blocks.push(cf::CompactBlock {
                height: h as u64,
                hash: hash(h).to_vec(),
                prev_hash: hash(h - 1).to_vec(),
                time: 1_600_000_000 + h,
                vtx,
                chain_metadata: Some(cf::ChainMetadata {
                    sapling_commitment_tree_size: size,
                    orchard_commitment_tree_size: 0,
                }),
                ..Default::default()
            });
        }
        struct Src(Vec<cf::CompactBlock>);
        impl BlockSource for Src {
            type Error = std::convert::Infallible;
            fn with_blocks<F, E>(
                &self,
                from: Option<BlockHeight>,
                limit: Option<usize>,
                mut f: F,
            ) -> Result<(), ChainError<E, Self::Error>>
            where
                F: FnMut(cf::CompactBlock) -> Result<(), ChainError<E, Self::Error>>,
            {
                let from = from.map_or(0, |h| u32::from(h) as u64);
                for b in self
                    .0
                    .iter()
                    .filter(|b| b.height >= from)
                    .take(limit.unwrap_or(usize::MAX))
                {
                    f(b.clone())?;
                }
                Ok(())
            }
        }
        let params = self.params;
        let db = self.store_mut().expect("store");
        db.import_account_ufvk(
            "yew-test",
            &ufvk,
            &AccountBirthday::from_parts(prior.clone(), None),
            AccountPurpose::Spending { derivation: None },
            None,
        )
        .expect("account");
        db.update_chain_tip(BlockHeight::from_u32(tip))
            .expect("tip");
        scan_cached_blocks(
            &params,
            &Src(blocks),
            db,
            BlockHeight::from_u32(birthday),
            &prior,
            (tip - birthday + 1) as usize,
        )
        .expect("scan");
    }

    /// Continue [`Shielded::receive_for_test`]'s chain: `raw` (a transaction this wallet built,
    /// e.g. a first send leaving Sapling change) mined in the block at `at`, empty blocks up to
    /// `tip`; only empty blocks if `raw` is empty. `earlier` are the transactions already mined on this chain, in order (the
    /// `receive_for_test` paying transaction first): they give the commitment tree's frontier
    /// at `at - 1`. Every block at or below `at - 1` must already be scanned.
    pub(crate) fn mine_for_test(&mut self, earlier: &[&[u8]], at: u32, tip: u32, raw: &[u8]) {
        use zcash_client_backend::data_api::chain::{
            error::Error as ChainError, scan_cached_blocks, BlockSource, ChainState,
        };
        use zcash_client_backend::proto::compact_formats as cf;
        let hash = |h: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&h.to_le_bytes());
            b[31] = 0xaa;
            b
        };
        let parse = |r: &[u8]| {
            ZTransaction::read(
                r,
                BranchId::try_from(crate::params::VAULT_BRANCH_ID).unwrap(),
            )
            .expect("parse")
        };
        let mut frontier = incrementalmerkletree::frontier::Frontier::<
            sapling_crypto::Node,
            { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH },
        >::empty();
        let mut size = 0u32;
        for r in earlier {
            if let Some(b) = parse(r).sapling_bundle() {
                for o in b.shielded_outputs() {
                    frontier.append(sapling_crypto::Node::from_cmu(o.cmu()));
                    size += 1;
                }
            }
        }
        let prior = ChainState::new(
            BlockHeight::from_u32(at - 1),
            zcash_primitives::block::BlockHash(hash(at - 1)),
            frontier,
        );
        let none = raw.is_empty();
        let ztx = parse(if none { earlier[0] } else { raw });
        let bundle = ztx.sapling_bundle().expect("sapling");
        let outputs: Vec<cf::CompactSaplingOutput> = bundle
            .shielded_outputs()
            .iter()
            .map(|o| cf::CompactSaplingOutput {
                cmu: o.cmu().to_bytes().to_vec(),
                ephemeral_key: o.ephemeral_key().0.to_vec(),
                ciphertext: o.enc_ciphertext()[..52].to_vec(),
            })
            .collect();
        let spends: Vec<cf::CompactSaplingSpend> = bundle
            .shielded_spends()
            .iter()
            .map(|s| cf::CompactSaplingSpend {
                nf: s.nullifier().0.to_vec(),
            })
            .collect();
        let mut blocks = Vec::new();
        for h in at..=tip {
            let mut vtx = Vec::new();
            if h == at && !none {
                size += outputs.len() as u32;
                vtx.push(cf::CompactTx {
                    index: 1,
                    txid: ztx.txid().as_ref().to_vec(),
                    spends: spends.clone(),
                    outputs: outputs.clone(),
                    ..Default::default()
                });
            }
            blocks.push(cf::CompactBlock {
                height: h as u64,
                hash: hash(h).to_vec(),
                prev_hash: hash(h - 1).to_vec(),
                time: 1_600_000_000 + h,
                vtx,
                chain_metadata: Some(cf::ChainMetadata {
                    sapling_commitment_tree_size: size,
                    orchard_commitment_tree_size: 0,
                }),
                ..Default::default()
            });
        }
        struct Src(Vec<cf::CompactBlock>);
        impl BlockSource for Src {
            type Error = std::convert::Infallible;
            fn with_blocks<F, E>(
                &self,
                from: Option<BlockHeight>,
                limit: Option<usize>,
                mut f: F,
            ) -> Result<(), ChainError<E, Self::Error>>
            where
                F: FnMut(cf::CompactBlock) -> Result<(), ChainError<E, Self::Error>>,
            {
                let from = from.map_or(0, |h| u32::from(h) as u64);
                for b in self
                    .0
                    .iter()
                    .filter(|b| b.height >= from)
                    .take(limit.unwrap_or(usize::MAX))
                {
                    f(b.clone())?;
                }
                Ok(())
            }
        }
        let params = self.params;
        let db = self.store_mut().expect("store");
        db.update_chain_tip(BlockHeight::from_u32(tip))
            .expect("tip");
        scan_cached_blocks(
            &params,
            &Src(blocks),
            db,
            BlockHeight::from_u32(at),
            &prior,
            (tip - at + 1) as usize,
        )
        .expect("scan");
    }

    /// The store's own rewind: the blocks above `height` were replaced.
    pub(crate) fn rewind_for_test(&mut self, height: u32) {
        let db = self.store_mut().expect("store");
        db.truncate_to_height(BlockHeight::from_u32(height))
            .expect("rewind");
    }

    /// The chain is known to reach `tip`; its blocks are not scanned yet.
    pub(crate) fn tip_for_test(&mut self, tip: u32) {
        let db = self.store_mut().expect("store");
        db.update_chain_tip(BlockHeight::from_u32(tip))
            .expect("tip");
    }
}

/// Notes and their paths for a hybrid spend ([`Shielded::select_spends`]).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub struct NoteSpends {
    /// The selected notes with their Merkle paths at [`NoteSpends::anchor`].
    pub notes: Vec<SelectedNote>,
    /// The anchor (the tree's root at the anchor height), hex.
    pub anchor: String,
    /// The notes' total, zat.
    pub total_zat: u64,
    /// The fee settled for this many notes, zat.
    pub fee_zat: u64,
    /// The height the transaction is built for (the store's tip + 1).
    pub target_height: u32,
}

/// One selected note as the store holds it. The store keeps a note's `rcm`, not the ZIP-212
/// `rseed` it was derived from (`zcash_client_sqlite` reads every note back as pre-ZIP-212),
/// and the hybrid builder needs a ZIP-212 note's `rseed` (a note from before Canopy it spends by
/// its `rcm`); so the note plaintext is decrypted again from its transaction
/// (`build::sapling_pq::note_spends`), bound to this commitment.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedNote {
    /// The transaction that created it (internal order).
    pub txid: [u8; 32],
    /// Its index among that transaction's Sapling outputs.
    pub output_index: u16,
    /// Its note commitment (`cmu`), as the store and the tree hold it.
    pub cmu: [u8; 32],
    /// Its value, zat.
    pub value: u64,
    /// Received on the account's internal (change) scope.
    pub internal: bool,
    /// Its position in the commitment tree.
    pub position: u64,
    /// Its Merkle path at the anchor, 32 nodes hex (leaf to root).
    pub path: Vec<String>,
}

/// The browser's storage setup (yew/web plan W0.1/W0.5): SQLite on OPFS through the sahpool
/// VFS, installed once per worker before the first [`Shielded::open`]; later calls are no-ops.
/// The light library owns the VFS (`x402_ycash_light::wasm::install_opfs`).
#[cfg(target_arch = "wasm32")]
pub async fn install_storage() -> Result<(), ShieldedError> {
    x402_ycash_light::wasm::install_opfs()
        .await
        .map_err(ShieldedError::Store)
}

/// Every file name in the browser's storage pool (the path strings the stores were opened
/// with); the shell's store listing and the forget flow derive from it (yew/web plan W0.6).
#[cfg(target_arch = "wasm32")]
pub async fn storage_files() -> Result<Vec<String>, ShieldedError> {
    x402_ycash_light::wasm::list_files()
        .await
        .map_err(ShieldedError::Store)
}

/// Deletes the named files from the browser's storage pool (their connections closed first);
/// a name not in the pool is skipped. Returns the number removed.
#[cfg(target_arch = "wasm32")]
pub async fn delete_storage_files(names: &[String]) -> Result<u32, ShieldedError> {
    let mut n = 0;
    for name in names {
        // `delete_store` removes every file under a directory; a single file is the same call
        // on the pool's handle, which the light library owns.
        n += x402_ycash_light::wasm::delete_file(name)
            .await
            .map_err(ShieldedError::Store)? as u32;
    }
    Ok(n)
}

/// Open (creating if needed) the store file under `dir` and run its migrations.
fn open_db(dir: &Path, params: YcashNetwork) -> Result<Db, ShieldedError> {
    let mut db =
        WalletDb::for_path(dir.join("wallet.sqlite"), params, clock(), OsRng).map_err(store_err)?;
    init_wallet_db(&mut db, None).map_err(store_err)?;
    Ok(db)
}

/// The history rows (`v_transactions` / `v_tx_outputs`) over an open connection.
fn history_rows(conn: &rusqlite::Connection) -> Result<Vec<ShieldedTx>, ShieldedError> {
    {
        let mut stmt = conn
            .prepare(
                "SELECT txid, mined_height, account_balance_delta, fee_paid, expired_unmined
                 FROM v_transactions
                 ORDER BY mined_height IS NOT NULL, mined_height DESC, tx_index DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                let txid: Vec<u8> = r.get(0)?;
                let height: Option<i64> = r.get(1)?;
                let delta: i64 = r.get(2)?;
                let fee: Option<i64> = r.get(3)?;
                let expired: Option<bool> = r.get(4)?;
                Ok((txid, height, delta, fee, expired.unwrap_or(false)))
            })
            .map_err(store_err)?;
        let mut memo_stmt = conn
            .prepare(
                "SELECT memo FROM v_tx_outputs
                 WHERE txid = ?1 AND output_pool = 2 AND memo IS NOT NULL AND is_change = 0
                 ORDER BY output_index",
            )
            .map_err(store_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (txid, height, delta, fee, expired) = row.map_err(store_err)?;
            let Ok(txid32) = <[u8; 32]>::try_from(txid.as_slice()) else {
                continue;
            };
            let memos = memo_stmt
                .query_map([&txid], |r| r.get::<_, Vec<u8>>(0))
                .map_err(store_err)?;
            let mut memo = String::new();
            for m in memos {
                if let Some(t) = memo_text(&m.map_err(store_err)?) {
                    memo = t;
                    break;
                }
            }
            out.push(ShieldedTx {
                txid: txid32,
                height: height.unwrap_or(0).max(0) as u64,
                delta_zat: delta,
                fee_zat: fee.map(|f| f.max(0) as u64),
                memo,
                expired,
            });
        }
        Ok(out)
    }
}

/// The memo bytes of a text memo (ZIP-302 text: UTF-8, at most 512 bytes).
pub fn memo_to_bytes(text: &str) -> Result<MemoBytes, ShieldedError> {
    if text.len() > MAX_MEMO_BYTES {
        return Err(ShieldedError::Memo(format!(
            "The memo is {} bytes; at most {MAX_MEMO_BYTES} bytes fit.",
            text.len()
        )));
    }
    let memo = text
        .parse::<Memo>()
        .map_err(|e| ShieldedError::Memo(format!("bad memo: {e:?}")))?;
    Ok(memo.encode())
}

/// The text of a stored memo blob, if it is a non-empty text memo.
pub fn memo_text(blob: &[u8]) -> Option<String> {
    let mb = MemoBytes::from_bytes(blob).ok()?;
    match Memo::try_from(&mb).ok()? {
        Memo::Text(t) => {
            let s: &str = &t;
            (!s.is_empty()).then(|| s.to_string())
        }
        _ => None,
    }
}

/// The light library's endpoint form for YEW's server: plaintext `grpc://` (regtest only, as
/// YEW enforces) or `grpcs://` (TLS with the platform roots).
pub fn light_endpoint(host: &str, port: u16, plain: bool) -> String {
    if plain {
        format!("grpc://{host}:{port}")
    } else {
        format!("grpcs://{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The light client's sync does not believe a server tip past the clock's bound: right after
    /// the last block, a payment's expiry (tip + `TX_EXPIRY_DELTA`) cannot be reached by a claim.
    #[test]
    fn a_server_tip_past_a_payments_expiry_is_not_believed() {
        use x402_ycash_light::sync::{believed_tip, TARGET_SPACING};
        let (h, now) = (3_100_000u32, 1_800_000_000i64);
        let expiry = h + crate::params::TX_EXPIRY_DELTA;
        let tip = believed_tip(h + 1_000, Some((h, now)), now, TARGET_SPACING);
        assert!(tip < expiry, "{tip}");
        // an honest tip an hour later is believed
        let later = believed_tip(h + 48, Some((h, now)), now + 3_600, TARGET_SPACING);
        assert_eq!(later, h + 48);
    }

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yew-shielded-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn account(net: Network, pass: &str) -> SaplingAccount {
        SaplingAccount::from_mnemonic(PHRASE, pass, net).unwrap()
    }

    #[test]
    fn dirs_endpoints_and_networks() {
        assert_eq!(
            shielded_dir(Path::new("/data/yew-regtest.sqlite")),
            PathBuf::from("/data/shielded/yew-regtest")
        );
        assert_eq!(
            shielded_dir(Path::new("yew-wallet.sqlite")),
            PathBuf::from("./shielded/yew-wallet")
        );
        assert_eq!(
            light_endpoint("127.0.0.1", 9267, true),
            "grpc://127.0.0.1:9267"
        );
        assert_eq!(
            light_endpoint("lwd.example", 443, false),
            "grpcs://lwd.example:443"
        );
        assert_eq!(ycash_network(Network::Mainnet), YcashNetwork::Main);
        assert_eq!(ycash_network(Network::Regtest).name(), "regtest");
    }

    #[test]
    fn memos_are_text_and_bounded() {
        let b = memo_to_bytes("hello Ycash").unwrap();
        assert_eq!(memo_text(b.as_slice()).as_deref(), Some("hello Ycash"));
        // 512 bytes of UTF-8 fit, 513 do not; multi-byte characters count in bytes.
        assert!(memo_to_bytes(&"a".repeat(512)).is_ok());
        assert!(memo_to_bytes(&"a".repeat(513)).is_err());
        assert!(memo_to_bytes(&"é".repeat(256)).is_ok());
        assert!(memo_to_bytes(&"é".repeat(257)).is_err());
        // The empty memo (0xF6) is no text.
        assert_eq!(memo_text(MemoBytes::empty().as_slice()), None);
        assert_eq!(memo_text(&[0xff; 512]), None);
    }

    #[test]
    fn open_is_offline_and_empty_and_refuses_before_sync() {
        let dir = tmp("open");
        let mut s = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        assert!(!s.registered().unwrap());
        assert_eq!(s.balance().unwrap(), ShieldedBalance::default());
        assert!(s.history().unwrap().is_empty());
        let (j, a) = s.default_address();
        assert!(a.starts_with("yregtestsapling1"));
        assert!(s.is_address(&a));
        let (j2, a2) = s.address_at(j + 1).unwrap();
        assert!(j2 > j && a2 != a);
        assert!(matches!(
            s.plan(&a, 1000, None),
            Err(ShieldedError::NotSynced { .. })
        ));
        assert_eq!(s.sapling_activation(), 1);
        // Branch check: regtest is Canopy from height 1, Ycash's Canopy id 19bd2d2f; the
        // upstream Zcash Canopy id (e9ff75a6) is another chain's.
        s.check_branch(100, 0x19bd_2d2f, true).unwrap();
        assert!(matches!(
            s.check_branch(100, 0xe9ff_75a6, true),
            Err(ShieldedError::Branch { .. })
        ));
        drop(s);
        // Reopening is fine; mainnet keys in the same directory are another network's store,
        // but an unregistered store has nothing to compare yet.
        Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
    }

    /// Finding 58: the vault upgrade (branch 6d5b7a31) at the server's regtest height. The
    /// block before the activation is Canopy, the activation block and after are Vault; mainnet
    /// and testnet ignore a server height (their heights are compiled in: none on mainnet until a
    /// release sets one, 510,400 on testnet-yb-fast).
    #[test]
    fn vault_activation_moves_the_branch_at_the_boundary() {
        const CANOPY: u32 = 0x19bd_2d2f;
        let vault = crate::params::VAULT_BRANCH_ID;
        let at = |n: YcashNetwork, h: u32| u32::from(n.branch_id_at(BlockHeight::from_u32(h)));
        let r = ycash_network_with_vault(Network::Regtest, Some(200));
        assert_eq!(at(r, 1), CANOPY);
        assert_eq!(at(r, 199), CANOPY);
        assert_eq!(at(r, 200), vault);
        assert_eq!(at(r, 10_000), vault);
        assert_eq!(
            BranchId::for_height(&r, BlockHeight::from_u32(200)),
            BranchId::Vault
        );
        // None and 0 (the server's "unscheduled") are the plain devnet regtest.
        assert_eq!(
            ycash_network_with_vault(Network::Regtest, None),
            ycash_network(Network::Regtest)
        );
        assert_eq!(
            ycash_network_with_vault(Network::Regtest, Some(0)),
            ycash_network(Network::Regtest)
        );
        assert_eq!(at(ycash_network(Network::Regtest), 10_000), CANOPY);
        for (n, vault_height, last) in [
            (Network::Mainnet, None, CANOPY),
            // testnet-yb-fast: Vault from 510,400, then Yugen from 513,488 (librustzcash6 #31)
            (
                Network::Testnet,
                Some(BlockHeight::from_u32(510_400)),
                0x5947_4e30,
            ),
        ] {
            let p = ycash_network_with_vault(n, Some(200));
            assert_eq!(p, ycash_network(n));
            assert_eq!(p.activation_height(NetworkUpgrade::Vault), vault_height);
            assert_eq!(at(p, 5_000_000), last);
        }
        let t = ycash_network(Network::Testnet);
        assert_eq!(at(t, 513_487), vault);
        assert_eq!(at(t, 513_488), 0x5947_4e30);
    }

    /// Real-stack run YEW-REAL finding 0, the plain private arm: Sapling -> Sapling through the
    /// store's own builder (`create_proposed_transactions`), twice in a row, the second spending
    /// the internal change the first left once mined.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn private_send_twice_spends_the_change() {
        let other = SaplingAccount::from_mnemonic(PHRASE, "another", Network::Regtest).unwrap();
        private_send_twice(&other.default_address().1, "twice");
    }

    /// Review of the real-run fixes, test gap: Sapling -> ECC (a transparent recipient) through
    /// the store's own builder, twice, the second spending the first's internal change.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn private_send_to_ecc_twice_spends_the_change() {
        let to = crate::keys::encode_p2pkh(Network::Regtest, &[0x4e; 20]);
        private_send_twice(&to, "twice-ecc");
    }

    /// Two private sends of 300,000 zat to `to`, each mined, from one received note.
    #[cfg(not(target_arch = "wasm32"))]
    fn private_send_twice(to: &str, name: &str) {
        let home = std::env::var("HOME").unwrap_or_default();
        let params: PathBuf = std::env::var("YEW_SAPLING_PARAMS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                if cfg!(target_os = "macos") {
                    format!("{home}/Library/Application Support/ZcashParams").into()
                } else {
                    format!("{home}/.zcash-params").into()
                }
            });
        let dir = tmp(name);
        let mut s = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        s.set_vault_activation(Some(1)).unwrap();
        let mut mined = vec![s.receive_for_test(100, 120, &[2_000_000], &params)];
        let mut height = 120u32;
        for round in 0..2 {
            let plan = s.plan(to, 300_000, None).unwrap();
            let built = s
                .build(&plan, &params)
                .unwrap_or_else(|e| panic!("send {}: {e}", round + 1));
            let held: bool = s
                .with_conn(|c| {
                    let q = "SELECT expiry_height = 0 FROM transactions WHERE txid = ?1";
                    c.query_row(q, [built.txid], |r| r.get(0))
                })
                .unwrap();
            assert!(held, "a payment is held from the moment it is built");
            let earlier: Vec<&[u8]> = mined.iter().map(|r| r.as_slice()).collect();
            s.mine_for_test(&earlier, height + 1, height + 20, &built.raw);
            height += 20;
            mined.push(built.raw);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review LOW-4: the light sync finds a pre-Canopy note (lead byte 0x01) exactly where
    /// ZIP-212 allows one, under Ycash's 3-block grace period (`ZIP212_GRACE_PERIOD`). The scan's
    /// enforcement follows the store's parameters:
    /// - regtest with the devnet heights (Canopy at 1): a 0x01 note at 100 is past the grace
    ///   window and rejected (what the real-stack run saw on a regtest whose Canopy was at 150);
    /// - regtest with the server's heights (Canopy at 150, `set_chain_upgrades`): found;
    /// - mainnet (Canopy 1,100,006, compiled in; a server height is ignored): found below Canopy
    ///   and in the grace window, rejected from Canopy + 3 on.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn light_sync_finds_pre_canopy_notes_where_zip212_allows_them() {
        const MAIN_CANOPY: u32 = 1_100_006;
        let found = |net: Network, upgrades: Option<&str>, at: u32, name: &str| {
            let dir = tmp(name);
            let mut s = Shielded::open(&dir, net, account(net, "")).unwrap();
            s.set_chain_upgrades(None, upgrades.map(str::to_string))
                .unwrap();
            s.receive_pre_zip212_for_test(at, at + 2, &[300_000]);
            let total = s.balance().unwrap().total_zat;
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
            total
        };
        let node = "overwinter=1,sapling=1,ycash=1,blossom=1,heartwood=1,canopy=150";
        assert_eq!(found(Network::Regtest, None, 100, "pre-devnet"), 0);
        assert_eq!(
            found(Network::Regtest, Some(node), 100, "pre-node"),
            300_000
        );
        assert_eq!(
            found(Network::Regtest, Some(node), 152, "pre-grace"),
            300_000
        );
        assert_eq!(found(Network::Regtest, Some(node), 153, "pre-after"), 0);
        // mainnet: the compiled-in Canopy, whatever a server says
        assert_eq!(
            ycash_network(Network::Mainnet).activation_height(NetworkUpgrade::Canopy),
            Some(BlockHeight::from_u32(MAIN_CANOPY))
        );
        assert_eq!(
            ycash_network_with_upgrades(Network::Mainnet, Some(5), Some("canopy=150")),
            YcashNetwork::Main
        );
        let main = |at: u32, name: &str| found(Network::Mainnet, Some("canopy=1"), at, name);
        assert_eq!(main(MAIN_CANOPY - 10, "pre-main-below"), 300_000);
        assert_eq!(main(MAIN_CANOPY + 2, "pre-main-grace"), 300_000);
        assert_eq!(main(MAIN_CANOPY + 3, "pre-main-after"), 0);
    }

    /// The shielded store takes the activation: the branch check agrees with a server that
    /// signs the activation block under Vault only once it has, a plan targeting the block
    /// before the activation is refused once the next block is past it, and a mainnet store
    /// ignores a server height.
    #[test]
    fn shielded_store_takes_the_vault_activation() {
        const CANOPY: u32 = 0x19bd_2d2f;
        let vault = crate::params::VAULT_BRANCH_ID;
        let dir = tmp("vault");
        let mut s = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        assert_eq!(s.vault_activation(), None);
        // Before: the server's Vault id for block 200 is refused (it used to be the only answer).
        assert!(matches!(
            s.check_branch(199, vault, true),
            Err(ShieldedError::Branch {
                height: 200,
                ours: CANOPY,
                ..
            })
        ));
        assert!(s.set_vault_activation(Some(200)).unwrap());
        assert!(!s.set_vault_activation(Some(200)).unwrap());
        assert_eq!(s.vault_activation(), Some(200));
        // Tip 198: the next block (199) is still Canopy; tip 199: block 200 is Vault.
        s.check_branch(198, CANOPY, true).unwrap();
        s.check_branch(199, vault, true).unwrap();
        assert!(s.check_branch(199, CANOPY, true).is_err());
        // Older server (chaintip id): the activation block itself is Vault.
        s.check_branch(200, vault, false).unwrap();
        s.check_branch(199, CANOPY, false).unwrap();
        // A plan for block 199 confirmed when the next block is 200 would sign Canopy.
        assert!(matches!(
            s.check_branch_at(199, vault, true, Some(199)),
            Err(ShieldedError::Branch {
                height: 199,
                ours: CANOPY,
                ..
            })
        ));
        s.check_branch_at(199, vault, true, Some(200)).unwrap();
        s.check_branch_at(250, vault, true, Some(240)).unwrap();
        // The store still opens and reads with the new parameters.
        assert!(s.history().unwrap().is_empty());
        assert_eq!(s.balance().unwrap(), ShieldedBalance::default());
        assert!(s.set_vault_activation(None).unwrap());
        assert!(s.check_branch(199, vault, true).is_err());
        drop(s);

        let dir = tmp("vault-main");
        let mut m = Shielded::open(&dir, Network::Mainnet, account(Network::Mainnet, "")).unwrap();
        assert!(!m.set_vault_activation(Some(200)).unwrap());
        assert_eq!(m.vault_activation(), None);
        assert!(m.check_branch(3_500_000, vault, true).is_err());
    }

    /// The light wallet locks its directory: a second open in the same process is `Busy`
    /// (showable), and dropping the first releases it. YEW holds one per open wallet and drops
    /// it before reopening.
    #[tokio::test]
    async fn one_light_wallet_per_store() {
        let dir = tmp("lock");
        let mut a = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        let mut b = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        let ch = tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy();
        a.light("grpc://a", &ch).await.unwrap();
        // Reopening on another label drops the first light wallet before opening the next.
        a.light("grpc://a2", &ch).await.unwrap();
        let e = b.light("grpc://b", &ch).await.err().unwrap();
        assert!(matches!(e, ShieldedError::Busy), "{e}");
        assert!(e.to_string().contains("already open"));
        a.disconnect();
        b.light("grpc://b", &ch).await.unwrap();
    }

    #[test]
    fn another_seed_is_refused_once_registered() {
        let dir = tmp("other-seed");
        let s = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        // Register the account the way the light library does (viewing key + birthday at 0),
        // without a server: the store then belongs to this seed.
        let mut s = s;
        let mut db = s.db.take().unwrap();
        let usk = x402_ycash_light::keys::usk_from_extsk(&s.account.extended_spending_key());
        let genesis = zcash_client_backend::data_api::chain::ChainState::empty(
            BlockHeight::from_u32(0),
            zcash_primitives::block::BlockHash([0; 32]),
        );
        db.import_account_ufvk(
            "test",
            &usk.to_unified_full_viewing_key(),
            &zcash_client_backend::data_api::AccountBirthday::from_parts(genesis, None),
            zcash_client_backend::data_api::AccountPurpose::Spending { derivation: None },
            None,
        )
        .unwrap();
        drop(db);
        let s = Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "")).unwrap();
        assert!(s.registered().unwrap());
        let b = s.balance().unwrap();
        assert!(b.registered && b.total_zat == 0);
        drop(s);
        let e =
            Shielded::open(&dir, Network::Regtest, account(Network::Regtest, "other")).unwrap_err();
        assert!(matches!(e, ShieldedError::OtherSeed), "{e}");
        // Nothing under the directory holds the spending key, in any encoding.
        no_spending_key_in(&dir, &account(Network::Regtest, ""));
    }

    /// Every file under `dir`: neither the 169-byte key, nor its 32-byte `ask`/`nsk` halves'
    /// carrier (the serialized key), nor the Bech32 `secret-extended-key-…` text appears.
    pub(crate) fn no_spending_key_in(dir: &Path, a: &SaplingAccount) {
        let raw = a.spending_key_bytes();
        let bech = a.spending_key();
        // The expanded spending key (ask ‖ nsk ‖ ovk) sits at offset 41 of the serialization.
        let ask = &raw[41..73];
        let nsk = &raw[73..105];
        let mut stack = vec![dir.to_path_buf()];
        let mut files = 0;
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                files += 1;
                let bytes = std::fs::read(&p).unwrap();
                for (what, needle) in [
                    ("extsk", &raw[..]),
                    ("ask", ask),
                    ("nsk", nsk),
                    ("bech32", bech.as_bytes()),
                ] {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "{} holds the spending key ({what})",
                        p.display()
                    );
                }
            }
        }
        assert!(files > 0, "no files under {}", dir.display());
    }
}
