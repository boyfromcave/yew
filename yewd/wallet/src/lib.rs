// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet behind the façade (workspace plan §3b S1): state and sync bound to yew-core's
//! modules directly (keys, scripts, the transaction parser, payloads, PQ ids, the vault
//! templates; never its `api.rs`, the Flutter bridge's one global wallet), and the read RPCs.
//!
//! **Keys (K-24).** The wallet holds public material only: the [`yewd_proto::PublicBundle`] the
//! signer derives from the seed. Transparent keys are CKDpub children of the account xpub,
//! Sapling notes are found with the account's viewing key, PQ keys are a lookahead pool of public
//! keys the signer tops up ([`Signer`]).
//!
//! **Sync (H1, H2).** The node's RPC is the truth. [`Wallet::sync`] brings the wallet to the
//! node's best block: it finds the fork point in its window of recent hashes, rewinds every
//! wallet transaction above it, then reads each new block whole (`getblock <hash> 0`) and the
//! mempool (`getrawmempool`, `getrawtransaction`). Every wallet RPC runs it first (the barrier),
//! and the façade also runs it on a timer (the poll fallback: ycash6 has no indexer streams;
//! kogany's `ChainTipChange` stream becomes the wake-up in S4). Reading blocks over JSON-RPC
//! instead of lightwalletd-dd's `GetTaddressTxids`/`GetAddressUtxos` (K-23 (a)) is recorded in
//! `docs/plans/yewd-plan.md` §3 S1: a wallet-less ycash6 runs without `-insightexplorer`, so the
//! address index is not there to ask, and one block reader serves the transparent, PQ and
//! Sapling sides with the reorg handling in one place.

pub mod admin;
pub mod armed;
pub mod attest;
pub mod build;
pub mod bytype;
pub mod claim;
pub mod json;
pub mod keys;
pub mod legacy;
pub mod lockfrom;
pub mod merge;
pub mod mint;
pub mod multisig;
pub mod no_deposit;
pub mod node;
pub mod raw;
pub mod rpc;
pub mod sapling;
pub mod send;
pub mod shield;
pub mod state;
pub mod vaultrpc;
pub mod watch;
pub mod yed;
pub mod yugendeposit;
pub mod zfund;
pub mod zsend;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};

pub use yew_core;
use yew_core::params::Network;
use yew_core::tx::Transaction as YTx;
use yewd_proto::{PublicBundle, PublicRequest};

use crate::keys::{KeyBook, Owner, EXTERNAL, INTERNAL, PQ_LOOKAHEAD, WINDOW};
use crate::node::{Node, NodeError};
use crate::sapling::{Received, Viewing};
use crate::state::{BlockRef, ScanMark, State, Tip, WalletTx, RECENT};

/// The yew-core version this daemon is built on (reported by `getwalletinfo`).
pub const CORE_VERSION: &str = yew_core::VERSION;

/// The vault network upgrade's branch ID, as yew-core signs for it.
pub const VAULT_BRANCH_ID: u32 = yew_core::params::VAULT_BRANCH_ID;

/// Coinbase maturity (`COINBASE_MATURITY`): spendable at depth 101.
pub const COINBASE_MATURITY: u32 = 100;

/// The signer as the wallet sees it: a source of public material (S1) and, from S2, the
/// signing protocol of `yewd-proto` (K-24). A signer that cannot sign (S1's child process for
/// `-initwallet`) answers every other request with an error, which the wallet maps to `-13`.
pub trait Signer: Send + Sync {
    fn public(&self, req: &PublicRequest) -> Result<PublicBundle, String>;
    fn request(&self, _r: yewd_proto::Request) -> Result<yewd_proto::Response, String> {
        Err("this signer does not sign".into())
    }
}

/// A JSON-RPC error the wallet answers with (code, message), ycashd's codes.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl From<NodeError> for RpcError {
    fn from(e: NodeError) -> RpcError {
        match e {
            NodeError::Rpc { code, message } => RpcError { code, message },
            NodeError::Unreachable(m) => {
                RpcError::new(code::IN_WARMUP, format!("yewd: backend not reachable: {m}"))
            }
            NodeError::Other(m) => RpcError::new(code::MISC_ERROR, format!("yewd: {m}")),
        }
    }
}

/// ycashd's error codes (`src/rpc/protocol.h`).
pub mod code {
    pub const MISC_ERROR: i64 = -1;
    pub const TYPE_ERROR: i64 = -3;
    pub const WALLET_ERROR: i64 = -4;
    pub const INVALID_ADDRESS_OR_KEY: i64 = -5;
    pub const WALLET_INSUFFICIENT_FUNDS: i64 = -6;
    pub const INVALID_PARAMETER: i64 = -8;
    pub const WALLET_INVALID_ACCOUNT_NAME: i64 = -11;
    /// ycashd's `RPC_WALLET_ACCOUNTS_UNSUPPORTED` (the same -11).
    pub const WALLET_ACCOUNTS_UNSUPPORTED: i64 = -11;
    pub const WALLET_UNLOCK_NEEDED: i64 = -13;
    pub const WALLET_PASSPHRASE_INCORRECT: i64 = -14;
    pub const WALLET_WRONG_ENC_STATE: i64 = -15;
    pub const WALLET_ENCRYPTION_FAILED: i64 = -16;
    pub const DESERIALIZATION_ERROR: i64 = -22;
    pub const TRANSACTION_ERROR: i64 = -25;
    pub const TRANSACTION_REJECTED: i64 = -26;
    pub const IN_WARMUP: i64 = -28;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Internal (never on the wire): a `wait=true` call parked its completion on its carrier
    /// (`Wallet::defer_wait`); the message is the carrier outpoint.
    pub const CARRIER_PARKED: i64 = -90_001;
}

/// A transaction of the wallet, parsed once.
#[derive(Clone, Debug)]
pub struct Parsed {
    pub tx: YTx,
    pub size: usize,
    pub coinbase: bool,
    pub received: Vec<Received>,
    pub nullifiers: Vec<[u8; 32]>,
    /// Outputs that pay a PQ owner of this wallet's vault or intent templates.
    pub owned_templates: Vec<u32>,
    pub sapling_outputs: usize,
}

/// One coin of the wallet (an output to one of its scripts).
#[derive(Clone, Debug)]
pub struct Coin {
    pub txid: String,
    pub vout: u32,
    pub value: i64,
    pub script: Vec<u8>,
    pub owner: Owner,
    pub height: Option<u32>,
    pub coinbase: bool,
    /// Spent by a wallet transaction (confirmed or in the mempool).
    pub spent: bool,
}

/// One Sapling note of the wallet.
#[derive(Clone, Debug)]
pub struct NoteRow {
    pub txid: String,
    pub outindex: u32,
    pub value: u64,
    pub address: String,
    pub internal: bool,
    pub memo: [u8; 512],
    pub height: Option<u32>,
    pub nullifier: Option<[u8; 32]>,
    pub spent: bool,
    /// The note itself (for a spend in the signer, S4) and its commitment-tree position.
    pub note: sapling_crypto::Note,
    pub position: Option<u64>,
}

/// The open wallet.
pub struct Wallet {
    pub network: Network,
    path: PathBuf,
    pub st: State,
    pub book: KeyBook,
    pub view: Viewing,
    signer: Box<dyn Signer>,
    parsed: BTreeMap<String, Parsed>,
    mempool_seen: BTreeSet<String>,
    /// ycashd's `ReacceptWalletTransactions` at wallet open: the first mempool read offers the
    /// wallet's own unconfirmed transactions to the node again (a restarted node's mempool is
    /// empty; yellowback_fees_reaccept.py).
    reaccept_pending: bool,
    /// The chain facts (`refresh_chain`) were read since the wallet opened: a restarted pair whose
    /// wallet is already at the node's tip still reads them once (the Vault activation height).
    chain_read: bool,
    pub coins: Vec<Coin>,
    /// The coins of the scripts the wallet watches without a key (`importaddress`): never in
    /// `coins`, so no selection, change, vault or YED path sees them ([`watch`]).
    pub watch_coins: Vec<watch::WatchCoin>,
    /// The watched scripts (`st.watch`'s keys, bytes).
    pub(crate) watched: BTreeSet<Vec<u8>>,
    pub notes: Vec<NoteRow>,
    /// Chain facts the read RPCs need, refreshed by [`Wallet::sync`] when the tip moves.
    pub chain: ChainFacts,
    /// Mints between their carrier and their MINT (`yed_mint … wait = false`), completed by the
    /// poll once the carrier confirms; in memory only, as ycashd's.
    pub pending: Vec<mint::PendingMint>,
    /// Audit C-2: when set, a `wait=true` call parks its completion here (carrier outpoint →
    /// pending) and returns [`code::CARRIER_PARKED`], so the caller waits without the wallet.
    pub defer_wait: bool,
    pub parked: BTreeMap<String, mint::PendingMint>,
    /// The wallet options (`-exportdir`, `-paytxfee`, encryption allowed; S4).
    pub opts: admin::Opts,
    /// The asynchronous operations (`z_sendmany`'s operation ids), in memory as ycashd's.
    pub ops: zsend::Operations,
    /// The coins [`Wallet::fund`] locked during the vault RPC call in progress (ycashd's
    /// `FundScope`, beta2 item 21b and audit L-1): released when the call ends unless a
    /// remembered build holds them; `None` outside a vault RPC call.
    pub(crate) fund_scope: Option<BTreeSet<String>>,
}

/// What the wallet knows about the chain beyond blocks (from `getblockchaininfo`).
#[derive(Clone, Debug, Default)]
pub struct ChainFacts {
    pub vault_activation: Option<u32>,
    /// PQREADY's activation height (`getblockchaininfo.upgrades["50515231"]`): the post-quantum
    /// schemes and addresses from that height ([`Wallet::pq_active_next`]). A node without the
    /// slot (before 6.25.0) lists none; the vault upgrade carried them there.
    pub pqready_activation: Option<u32>,
    /// The post-quantum coinbase rule's step heights (step 1, step 2) as the node announces them
    /// in `getcoinbasetemplatefor`'s `pqcoinbase` (ycash6 doc/pqready.md): set only from an answer
    /// that carries `pqcoinbase`. `None` until one has, and again after an answer without it (the
    /// node has no rule now). While `None`, every coinbase is treated as before step 1
    /// ([`Wallet::coinbase_waived`]).
    pub pq_coinbase_steps: Option<(Option<u32>, Option<u32>)>,
    /// The height from which the node takes a scheme 3 script for a post-quantum coinbase
    /// (`getblockchaininfo.pqfeatures.bonsai.height`, its activation height, not `useheight`).
    /// `None` from a node without Bonsai ([`Wallet::coinbase_waived`]).
    pub bonsai_activation: Option<u32>,
    /// From this height the node makes and relays Bonsai transactions
    /// (`getblockchaininfo.pqfeatures.bonsai.useheight`, `IsPQFeatureUsable`); `None` without Bonsai.
    pub bonsai_use: Option<u32>,
    /// The tip height at which the step heights were last asked for, whatever the answer: asked
    /// at most once per tip.
    pub pq_coinbase_tried_at: Option<u32>,
    /// The tip height of the last answer, with or without `pqcoinbase`: it stands for
    /// [`PQ_COINBASE_REREAD_TIPS`] tips. `None` until the first.
    pub pq_coinbase_read_at: Option<u32>,
    /// The node was lost since that answer (a call refused as unreachable or warming up: it may
    /// have restarted with other heights): the heights are read again at the next sync, at the same
    /// tip too.
    pub pq_coinbase_recheck: bool,
    /// The node's other upgrade heights, a `name=height` list for the signer's regtest
    /// parameters ([`upgrades_spec`]).
    pub upgrades: Option<String>,
    pub falcon_active: Option<bool>,
    /// The node has the chain (out of its initial download): [`node_synced`] of its
    /// `getblockchaininfo`. A restore stays in progress until it is, or until the node has
    /// stayed at its header tip (`at_header_tip_since`).
    pub synced: bool,
    /// Since when the node, not calling itself synced, has been at the tip of the headers it
    /// knows ([`node_at_header_tip`]) with peers (on regtest, without): a chain that is not
    /// advancing (no miner), whose tip is too old for the node's own synced test. `None` while
    /// it downloads, or while the node is synced.
    pub at_header_tip_since: Option<std::time::Instant>,
}

impl ChainFacts {
    /// The post-quantum coinbase rule (ycash6 `IsCoinbaseShieldingWaived`, doc/pqready.md): a
    /// coinbase output paying `script`, spent in block `next`, is under no shielding rule: from
    /// step 2 every one, from step 1 one that pays a post-quantum key hash (`IsPQCoinbaseScript`:
    /// TX_PQPKH, and scheme 3 from Bonsai's activation). The heights are the node's
    /// ([`Self::pq_coinbase_steps`], [`Self::bonsai_activation`]); while unknown, none is waived.
    pub(crate) fn coinbase_waived(&self, next: u32, script: &[u8]) -> bool {
        let Some((step1, step2)) = self.pq_coinbase_steps else {
            return false;
        };
        let from = |height: Option<u32>| height.is_some_and(|h| next >= h);
        let post_quantum = yew_core::pq::pq_coin_of(script)
            .is_some_and(|id| id.is_known() || from(self.bonsai_activation));
        from(step2) || (from(step1) && post_quantum)
    }
}

/// How long a node outside regtest that does not call itself synced must stay at its header
/// tip, with peers, before a restore's scan to that tip completes the restore: long enough for
/// a node that has just started to hear its peers' headers (it is at its own header tip before
/// it has).
pub const RESTORE_SETTLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether the node is at the tip of the headers it knows (`getblockchaininfo` `blocks >=
/// headers`, both reported): it is not downloading. Unlike [`node_synced`], true on a chain no
/// block has extended for a long time (ycashd reports `initial_block_download_complete` false
/// when its tip is older than `-maxtipage`, koganyd stays behind its clock estimate).
pub fn node_at_header_tip(info: &serde_json::Value) -> bool {
    match (info["blocks"].as_u64(), info["headers"].as_u64()) {
        (Some(blocks), Some(headers)) => blocks >= headers,
        _ => false,
    }
}

/// Whether a restore whose scan has reached the node's tip, every re-pass done, completes: the
/// node is synced, or it has been at its header tip for [`RESTORE_SETTLE`] (at once on regtest).
pub fn restore_may_close(network: Network, chain: &ChainFacts, now: std::time::Instant) -> bool {
    let settle = if network == Network::Regtest {
        std::time::Duration::ZERO
    } else {
        RESTORE_SETTLE
    };
    chain.synced
        || chain
            .at_header_tip_since
            .is_some_and(|t| now.saturating_duration_since(t) >= settle)
}

/// The backend is on the wallet's network (`getblockchaininfo`): on testnet, the testnet-yb-fast
/// profile (`testnetprofile`, when the node reports it: ycashd and kogany do) with the Vault height
/// this build compiles in, and the PQREADY and Yugen heights too where the node lists those slots.
/// A node on testnet-yb-slow or testnet-legacy reports `chain` `test` too, and a wallet following
/// it would sign for the wrong branch: refused.
pub fn check_backend_network(network: Network, info: &serde_json::Value) -> Result<(), RpcError> {
    let Some(profile) = network.testnet_profile() else {
        return Ok(());
    };
    let bad = |what: String| {
        Err(RpcError::new(
            code::MISC_ERROR,
            format!("yewd: the backend is not on testnet-yb-fast: {what}"),
        ))
    };
    if let Some(chain) = info["chain"].as_str() {
        if chain != network.chain_name() {
            return bad(format!("it reports chain {chain:?}"));
        }
    }
    if let Some(p) = info["testnetprofile"].as_str() {
        if p != profile.name() {
            return bad(format!("it reports testnetprofile {p:?}"));
        }
    }
    let key = format!("{:08x}", VAULT_BRANCH_ID);
    let vault = info["upgrades"][&key]["activationheight"].as_u64();
    if info["upgrades"].is_object() && vault != network.vault_activation_height() {
        return bad(format!(
            "it schedules the vault upgrade at {vault:?}, this build at {:?}",
            network.vault_activation_height()
        ));
    }
    // PQREADY and Yugen, where the node lists them (a node from before either does not): a
    // different height would have yewd sign for a branch the node does not expect there
    for (name, id) in [
        ("pqready", yew_core::params::PQREADY_BRANCH_ID),
        ("yugen", yew_core::params::YUGEN_BRANCH_ID),
    ] {
        let Some(slot) = info["upgrades"].get(format!("{id:08x}")) else {
            continue;
        };
        let theirs = slot["activationheight"].as_u64();
        if theirs != network.activation_height(name) {
            return bad(format!(
                "it schedules the {name} upgrade at {theirs:?}, this build at {:?}",
                network.activation_height(name)
            ));
        }
    }
    Ok(())
}

/// Whether the node reports it has the chain, from `getblockchaininfo`: ycashd's
/// `initial_block_download_complete`; koganyd, which has no such field, when its tip is at its
/// header chain's (`blocks >= headers`) and at the height it estimates from the clock
/// (`verificationprogress >= 1`, which koganyd sets on regtest, or `blocks >= estimatedheight`).
/// A missing or unreadable field answers false: a restore stays open rather than closing early.
pub fn node_synced(info: &serde_json::Value) -> bool {
    if let Some(done) = info["initial_block_download_complete"].as_bool() {
        return done;
    }
    let Some(blocks) = info["blocks"].as_u64() else {
        return false;
    };
    let headers_ok = info["headers"].as_u64().is_some_and(|h| blocks >= h);
    let estimate_ok = info["verificationprogress"]
        .as_f64()
        .is_some_and(|p| p >= 1.0)
        || info["estimatedheight"]
            .as_u64()
            .is_some_and(|e| blocks >= e);
    headers_ok && estimate_ok
}

/// The node's peer count (`getnetworkinfo.connections`, which ycashd and koganyd report); 0 when
/// it cannot be read.
async fn node_peers(node: &dyn Node) -> u64 {
    node::call(node, "getnetworkinfo", serde_json::json!([]))
        .await
        .ok()
        .and_then(|v| v["connections"].as_u64())
        .unwrap_or(0)
}

/// The node's upgrade heights before the vault upgrade (`getblockchaininfo.upgrades`, keyed by
/// branch id) as the light library's regtest spec (`YcashNetwork::with_upgrades`): every upgrade
/// through Canopy, its height, or `none` when the node does not list it (on regtest an upgrade
/// without `-nuparams` is not active). The vault upgrade travels separately (`vault_height`).
/// PQREADY (`50515231`, before Vault) and Yugen (`59474e30`, after Vault) are listed too, so a
/// Sapling build for a block at or past either height signs under the branch the node expects
/// (decisions Y-W11; ycash6 doc/pqready.md).
pub fn upgrades_spec(upgrades: &serde_json::Value) -> String {
    const BRANCHES: [(&str, &str); 8] = [
        ("overwinter", "5ba81b19"),
        ("sapling", "76b809bb"),
        ("ycash", "374d694f"),
        ("blossom", "8e471bd6"),
        ("heartwood", "66314da3"),
        ("canopy", "19bd2d2f"),
        ("pqready", "50515231"),
        ("yugen", "59474e30"),
    ];
    BRANCHES
        .iter()
        .map(
            |(name, id)| match upgrades[*id]["activationheight"].as_u64() {
                Some(h) => format!("{name}={h}"),
                None => format!("{name}=none"),
            },
        )
        .collect::<Vec<_>>()
        .join(",")
}

/// How many tips a read of the post-quantum coinbase step heights stands before the node is asked
/// again. The heights are the network's (chain parameters, or regtest's `-pqcoinbaseheight`), so
/// they change only with a node restart: a restart yewd notices (a refused call) is re-read at the
/// next sync, and this bounds one it did not notice to about two hours of 75-second blocks at one
/// call per 100 blocks. An answer without the rule stands as long (no public network has a step
/// height today), and waives nothing meanwhile. A verdict that outlives the node's own is a send the node refuses, never a
/// coin spent early.
pub const PQ_COINBASE_REREAD_TIPS: u32 = 100;

/// The post-quantum coinbase rule's step heights in a `getcoinbasetemplatefor` (or
/// `getblocktemplate`) answer: `pqcoinbase.step1height` and `step2height` (-1: the network has
/// none). `None` when the answer carries no `pqcoinbase` object (the node announces no rule).
pub fn pq_coinbase_steps(answer: &serde_json::Value) -> Option<(Option<u32>, Option<u32>)> {
    let pq = answer.get("pqcoinbase").filter(|v| v.is_object())?;
    let step = |k: &str| pq[k].as_i64().filter(|h| *h >= 0).map(|h| h as u32);
    Some((step("step1height"), step("step2height")))
}

/// The addresses yewd names to `getcoinbasetemplatefor` to read `pqcoinbase`: a plain-YEC
/// SLH-DSA-SHA2-128s address (payable on ycashd and koganyd from PQREADY, at every step: scheme 1
/// is active from PQREADY), then a P2PKH address (payable at any height before step 2). Each has
/// an all-zero key hash: the coinbase built for it is read and dropped, never mined, and no wallet
/// address is shown to the node.
pub fn pq_coinbase_probe_addresses(network: Network) -> [String; 2] {
    let id = yew_core::pq::PqKeyId {
        scheme: yew_core::pq::SCHEME_SLH_DSA_SHA2_128S,
        hash: [0; 32],
    };
    [
        yew_core::keys::encode_pq_yec(network, &id).unwrap_or_default(),
        yew_core::keys::encode_p2pkh(network, &[0; 20]),
    ]
}

/// The façade's mock clock (H11, F-S4-11): `-mocktime` at start and every `setmocktime` the façade
/// forwards set it, as ycashd's `SetMockTime`; 0 = the system clock.
static MOCKTIME: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// `-pqfeerate` (ycashd's, zat per kB): the size-priced fees' rate while no attested price is known
/// (the node reports none: Yellowback not live); 0 = ycashd's default, the relay floor (100 zat/kB).
static PQ_FEE_RATE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn set_pq_fee_rate(zat_per_kb: i64) {
    PQ_FEE_RATE.store(zat_per_kb.max(0), std::sync::atomic::Ordering::SeqCst);
}

/// `::pqFeeRate`: `-pqfeerate`, by default `-minrelaytxfee` (`DEFAULT_MIN_RELAY_TX_FEE`, 100 zat/kB).
pub fn pq_fee_rate() -> i64 {
    match PQ_FEE_RATE.load(std::sync::atomic::Ordering::SeqCst) {
        0 => 100,
        r => r,
    }
}

/// `-pqfalconheight` (`-pqfalcon=1` = 0), ycashd's regtest Falcon height, which the wallet reads
/// from its own options as ycashd's does (no node RPC reports it outside a live Yellowback);
/// -1 = not given.
static FALCON_HEIGHT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

pub fn set_falcon_height(h: i64) {
    FALCON_HEIGHT.store(h, std::sync::atomic::Ordering::SeqCst);
}

pub fn falcon_height() -> Option<i64> {
    match FALCON_HEIGHT.load(std::sync::atomic::Ordering::SeqCst) {
        h if h >= 0 => Some(h),
        _ => None,
    }
}

pub fn set_mocktime(t: i64) {
    MOCKTIME.store(t.max(0), std::sync::atomic::Ordering::SeqCst);
}

/// ycashd's `GetTime()`: the mock time when set, else the system clock.
pub fn now() -> i64 {
    let m = MOCKTIME.load(std::sync::atomic::Ordering::SeqCst);
    if m > 0 {
        return m;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The display txid (reversed hex) of internal bytes.
pub fn txid_hex(b: &[u8; 32]) -> String {
    yew_core::tx::txid_hex(b)
}

/// One transaction of a raw block: its bytes, and the zcash_primitives parse.
type BlockTx = (Vec<u8>, zcash_primitives::transaction::Transaction);

/// A raw block's header fields and transactions.
pub(crate) fn split_block(raw: &[u8]) -> Result<(BlockHead, Vec<BlockTx>), String> {
    if raw.len() < 140 {
        return Err("block too short".into());
    }
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&raw[4..36]);
    let time = u32::from_le_bytes(raw[100..104].try_into().expect("4 bytes")) as i64;
    let mut c = Cursor::new(raw);
    c.set_position(140);
    let sol = read_compact(&mut c)?;
    c.set_position(c.position() + sol);
    let n = read_compact(&mut c)?;
    let mut txs = Vec::with_capacity(n.min(10_000) as usize);
    let mut yugen = false;
    for _ in 0..n {
        let start = c.position() as usize;
        // A Yugen transaction (group 0x59474e47) is read by the YEW core parser, which skips its
        // Yugen field; zcash_primitives gets its transparent twin (`yugen_as_sapling`).
        if raw.len() >= start + 8
            && u32::from_le_bytes(raw[start + 4..start + 8].try_into().expect("4 bytes"))
                == yew_core::params::YUGEN_VERSION_GROUP_ID
        {
            let (_, _, used) = YTx::parse_prefix(&raw[start..])
                .map_err(|e| format!("Yugen transaction at byte {start}: {e}"))?;
            let bytes = raw[start..start + used].to_vec();
            let tx =
                read_ztx(&bytes).map_err(|e| format!("Yugen transaction at byte {start}: {e}"))?;
            c.set_position((start + used) as u64);
            txs.push((bytes, tx));
            yugen = true;
            continue;
        }
        let tx = zcash_primitives::transaction::Transaction::read(
            &mut c,
            zcash_protocol::consensus::BranchId::Sapling,
        )
        .map_err(|e| format!("transaction at byte {start}: {e}"))?;
        let end = c.position() as usize;
        txs.push((raw[start..end].to_vec(), tx));
    }
    if c.position() as usize != raw.len() {
        if !yugen {
            return Err("trailing bytes after the last transaction".into());
        }
        skip_yugen_sidecar(&mut c)?;
        if c.position() as usize != raw.len() {
            return Err("trailing bytes after the Yugen proof sidecar".into());
        }
    }
    Ok((
        BlockHead {
            prev: txid_hex(&prev),
            time,
        },
        txs,
    ))
}

/// zcash_primitives' form of a transaction's bytes; a Yugen transaction as its transparent
/// twin (zcash_primitives knows no Yugen group). Its `txid()` is then not the Yugen txid: use
/// [`tx_id`].
pub(crate) fn read_ztx(bytes: &[u8]) -> Result<zcash_primitives::transaction::Transaction, String> {
    let twin = YTx::yugen_as_sapling(bytes);
    zcash_primitives::transaction::Transaction::read(
        twin.as_deref().unwrap_or(bytes),
        zcash_protocol::consensus::BranchId::Sapling,
    )
    .map_err(|e| e.to_string())
}

/// The txid of a transaction's bytes (a Yugen transaction's by its own rule, N-D7).
pub(crate) fn tx_id(bytes: &[u8], ztx: &zcash_primitives::transaction::Transaction) -> String {
    match YTx::yugen_as_sapling(bytes).and_then(|_| YTx::parse(bytes).ok()) {
        Some((_, id)) => txid_hex(&id),
        None => ztx.txid().to_string(),
    }
}

/// Step over a block's Yugen proof sidecar: the proofs a bundle transaction commits to by
/// `proof_hash_A` and `proof_hash_B` are block data beside the transaction, not in it (yugen-spec
/// 0.5.4 §15.1 "The proofs are block data beside the transaction"; §16.2). ycashd's network and
/// RPC form (`getblock <hash> 0` included) writes them after `vtx`, only when there are any
/// (ycash6 `src/primitives/block.h` `CBlock::SerializationOp`, `YugenProofEntry`; doc/yugen-node.md
/// decision N-D4): `compactsize(n) || n x [txid(32) || compactsize(k) || k x (compactsize(len) ||
/// proof)]`. The wallet keeps none of it: it tracks bundles by their transactions (§15.9).
fn skip_yugen_sidecar(c: &mut Cursor<&[u8]>) -> Result<(), String> {
    let err = |what: &str| format!("Yugen proof sidecar: {what}");
    let len = c.get_ref().len() as u64;
    let skip = |c: &mut Cursor<&[u8]>, k: u64| -> Result<(), String> {
        let to = c.position().checked_add(k).filter(|&e| e <= len);
        c.set_position(to.ok_or_else(|| err("truncated"))?);
        Ok(())
    };
    let n = read_compact(c).map_err(|e| err(&e))?;
    for _ in 0..n {
        skip(c, 32)?; // txid
        let k = read_compact(c).map_err(|e| err(&e))?;
        for _ in 0..k {
            let l = read_compact(c).map_err(|e| err(&e))?;
            skip(c, l)?;
        }
    }
    Ok(())
}

struct BlockHead {
    prev: String,
    time: i64,
}

fn read_compact(c: &mut Cursor<&[u8]>) -> Result<u64, String> {
    let b = c.get_ref();
    let p = c.position() as usize;
    let first = *b.get(p).ok_or("truncated")?;
    let (n, len) = match first {
        0xfd => (
            u16::from_le_bytes(
                b.get(p + 1..p + 3)
                    .ok_or("truncated")?
                    .try_into()
                    .expect("2"),
            ) as u64,
            3,
        ),
        0xfe => (
            u32::from_le_bytes(
                b.get(p + 1..p + 5)
                    .ok_or("truncated")?
                    .try_into()
                    .expect("4"),
            ) as u64,
            5,
        ),
        0xff => (
            u64::from_le_bytes(
                b.get(p + 1..p + 9)
                    .ok_or("truncated")?
                    .try_into()
                    .expect("8"),
            ),
            9,
        ),
        n => (n as u64, 1),
    };
    // ycashd's ReadCompactSize: the shortest form only, at most MAX_SIZE (serialize.h)
    let min = match len {
        3 => 0xfd,
        5 => 0x1_0000,
        9 => 0x1_0000_0000,
        _ => 0,
    };
    if n < min {
        return Err("non-canonical compact size".into());
    }
    if n > 0x0200_0000 {
        return Err("compact size too large".into());
    }
    c.set_position((p + len) as u64);
    Ok(n)
}

/// Parse one transaction's bytes (`zcash` = the zcash_primitives form, when the caller has it).
fn parse_tx(
    view: &Viewing,
    book: &KeyBook,
    bytes: &[u8],
    zcash: Option<&zcash_primitives::transaction::Transaction>,
) -> Result<Parsed, String> {
    parse_tx_with(view, book, bytes, zcash, true)
}

/// [`parse_tx`]; `decrypt = false` leaves the Sapling outputs untried (`received` empty): the
/// re-pass, which looks for transparent transactions only.
fn parse_tx_with(
    view: &Viewing,
    book: &KeyBook,
    bytes: &[u8],
    zcash: Option<&zcash_primitives::transaction::Transaction>,
    decrypt: bool,
) -> Result<Parsed, String> {
    let (tx, _) = YTx::parse(bytes).map_err(|e| e.to_string())?;
    let owned;
    let ztx = match zcash {
        Some(z) => z,
        None => {
            owned = read_ztx(bytes)?;
            &owned
        }
    };
    let (received, nullifiers, sapling_outputs) = match ztx.sapling_bundle() {
        Some(b) => (
            if decrypt { view.decrypt(b) } else { Vec::new() },
            sapling::nullifiers(b),
            b.shielded_outputs().len(),
        ),
        None => (Vec::new(), Vec::new(), 0),
    };
    let coinbase =
        tx.vin.len() == 1 && tx.vin[0].prevout.txid == [0u8; 32] && tx.vin[0].prevout.n == u32::MAX;
    let owned_templates = owned_templates(book, &tx);
    Ok(Parsed {
        tx,
        size: bytes.len(),
        coinbase,
        received,
        nullifiers,
        owned_templates,
        sapling_outputs,
    })
}

/// The PQ owner of a vault or intent template output.
fn template_owner(script: &[u8]) -> Option<yew_core::pq::PqKeyId> {
    yew_core::vault::parse_vault(script)
        .map(|v| v.owner)
        .or_else(|| yew_core::vault::parse_intent(script).map(|p| p.owner))
}

/// The outputs of `tx` that pay a vault or intent template a PQ key of `book` owns.
fn owned_templates(book: &KeyBook, tx: &YTx) -> Vec<u32> {
    tx.vout
        .iter()
        .enumerate()
        .filter(|(_, o)| {
            template_owner(&o.script_pubkey).is_some_and(|id| book.pq_by_id(&id).is_some())
        })
        .map(|(i, _)| i as u32)
        .collect()
}

/// How often a long scan writes its progress (`wallet.json`), so a restore stopped part-way
/// resumes where it was (a block count, or a time, whichever comes first).
const SCAN_SAVE_BLOCKS: u32 = 2_000;
const SCAN_SAVE_SECS: u64 = 30;
/// How often a long scan says where it is on stderr (ycashd's "Still rescanning").
const SCAN_LOG_SECS: u64 = 60;

impl Wallet {
    /// Open the wallet in `dir` (`<datadir>/<net>/yewd`), creating it from the signer's bundle
    /// when there is none. `birthday` is used for a new wallet only.
    pub fn open(
        dir: &Path,
        network: Network,
        signer: Box<dyn Signer>,
        birthday: u32,
    ) -> Result<Wallet, String> {
        let path = dir.join("wallet.json");
        let st = match State::load(&path)? {
            Some(mut s) => {
                if s.network != network.chain_name() {
                    return Err(format!(
                        "{} is a {} wallet, asked for {}",
                        path.display(),
                        s.network,
                        network.chain_name()
                    ));
                }
                // D-9: a book from before the scheme-visible prefixes is rewritten once.
                let m = s.migrate_pq_book(network);
                for w in &m.warnings {
                    eprintln!("yewd: {w}");
                }
                if m.rewritten > 0 {
                    // as before D-9, a wallet on a datadir it cannot write still opens: the
                    // rewritten book is kept in memory and written at the next save that succeeds
                    if let Err(e) = s.save(&path) {
                        eprintln!("yewd: could not save the rewritten address book ({e}); continuing with it in memory");
                    }
                }
                s
            }
            None => {
                let public = signer.public(&PublicRequest {
                    pq: vec![(1, 0, PQ_LOOKAHEAD), (2, 0, PQ_LOOKAHEAD)],
                })?;
                if public.network != network.chain_name() {
                    return Err(format!(
                        "the signer's seed is for {}, asked for {}",
                        public.network,
                        network.chain_name()
                    ));
                }
                let mut s = State::new(public, birthday, now());
                // The coinbase address (H8): the first external key, issued and in the book, so
                // a backend started with -mineraddress=<it> pays this wallet.
                s.issued.external = 1;
                let w = Wallet::from_state(path.clone(), network, s, signer)?;
                let addr = w.taddr(EXTERNAL, 0);
                let mut s = w.st;
                s.book.insert(
                    addr,
                    state::BookEntry {
                        label: String::new(),
                        purpose: "receive".into(),
                    },
                );
                s.save(&path)?;
                return Wallet::from_state(path, network, s, w.signer);
            }
        };
        Wallet::from_state(path, network, st, signer)
    }

    fn from_state(
        path: PathBuf,
        network: Network,
        st: State,
        signer: Box<dyn Signer>,
    ) -> Result<Wallet, String> {
        let book = KeyBook::new(&st.public.account)?;
        let view = Viewing::new(network, &st.public.sapling_dfvk)?;
        let mut w = Wallet {
            network,
            path,
            st,
            book,
            view,
            signer,
            parsed: BTreeMap::new(),
            mempool_seen: BTreeSet::new(),
            reaccept_pending: true,
            chain_read: false,
            coins: Vec::new(),
            watch_coins: Vec::new(),
            watched: BTreeSet::new(),
            notes: Vec::new(),
            chain: ChainFacts::default(),
            pending: Vec::new(),
            defer_wait: false,
            parked: BTreeMap::new(),
            opts: admin::Opts::default(),
            ops: zsend::Operations::default(),
            fund_scope: None,
        };
        w.refresh_keys()?;
        w.load_watched();
        let txids: Vec<String> = w.st.wtx.keys().cloned().collect();
        for t in txids {
            let bytes = hex::decode(&w.st.wtx[&t].hex).map_err(|e| e.to_string())?;
            let p = parse_tx(&w.view, &w.book, &bytes, None)?;
            w.parsed.insert(t, p);
        }
        w.rebuild();
        // review M1: a fund scope the last process left open (stopped inside a vault RPC call)
        w.end_stale_fund_scope();
        // review M-2: a Yugen deposit the last process left between its plan and its signature
        w.end_stale_deposit_scope();
        Ok(w)
    }

    /// `-rescan`: forget every block-derived row and read the chain again from the birthday at
    /// the next sync.
    pub fn rescan_all(&mut self) {
        self.rewind(None);
    }

    pub fn save(&self) -> Result<(), String> {
        self.st.save(&self.path)
    }

    /// Derive keys up to `issued + WINDOW`, and ask the signer for PQ keys up to
    /// `issued + PQ_LOOKAHEAD`.
    pub fn refresh_keys(&mut self) -> Result<(), String> {
        let watched_own = self.watched_own();
        self.book
            .extend(EXTERNAL, self.st.issued.external + WINDOW)?;
        self.book
            .extend(INTERNAL, self.st.issued.internal + WINDOW)?;
        let mut req = PublicRequest::default();
        // Bonsai keys (scheme 3) where the node has Bonsai and the network has its addresses
        let bonsai = self.chain.bonsai_activation.is_some() && self.network != Network::Mainnet;
        let schemes: &[u8] = if bonsai { &[1, 2, 3] } else { &[1, 2] };
        for &scheme in schemes {
            let have = self
                .st
                .public
                .pq
                .iter()
                .filter(|p| p.scheme == scheme && p.index < yewd_proto::IMPORTED_PQ_BASE)
                .count() as u32;
            // a state written before the guard in mark_used may hold an imported index here
            let issued = self.st.pq_issued(scheme);
            let issued = if issued > yewd_proto::IMPORTED_PQ_BASE {
                have.saturating_sub(PQ_LOOKAHEAD)
            } else {
                issued
            };
            let want = issued + PQ_LOOKAHEAD;
            if have < want {
                req.pq.push((scheme, have, want - have));
            }
        }
        if !req.pq.is_empty() {
            let b = self.signer.public(&req)?;
            if b.seed_fp != self.st.public.seed_fp {
                return Err("the signer holds another seed than this wallet's".into());
            }
            self.st.public.pq.extend(b.pq);
        }
        for p in self.st.public.pq.clone() {
            if self.book.pq_key(p.scheme, p.index).is_none() {
                self.book.add_pq(&p)?;
            }
        }
        for (i, pk) in self.st.public.imported.clone().iter().enumerate() {
            let pk: [u8; 33] = hex::decode(pk)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("an imported public key is not 33 bytes")?;
            self.book.add_imported(i as u32, pk);
        }
        self.add_cosigner_keys()?;
        // a key derived or imported now may be one a watched script pays: the key wins
        // (ycashd's IsMineInner), so that script's coins move from the watched to the own ones
        if self.watched_own() != watched_own {
            self.rebuild();
        }
        Ok(())
    }

    /// The co-signer keys handed out (`pqmultisig_newkey`, an import's seats) as the wallet's own
    /// post-quantum keys, so coins paid to their `sqf…` addresses are its coins (MS 4.3, MS-6a).
    pub(crate) fn add_cosigner_keys(&mut self) -> Result<(), String> {
        let mut added = false;
        for (i, pk) in self.st.cosigners.pks.clone() {
            let index = yewd_proto::COSIGNER_PQ_BASE + i;
            if self
                .book
                .pq_key(yew_core::pq::SCHEME_FN_DSA_512, index)
                .is_none()
            {
                self.book.add_pq(&yewd_proto::PqPublic {
                    scheme: yew_core::pq::SCHEME_FN_DSA_512,
                    index,
                    pk,
                })?;
                added = true;
            }
        }
        if added {
            self.rebuild();
        }
        Ok(())
    }

    /// The `s…` address of a transparent key.
    pub fn taddr(&self, chain: u32, index: u32) -> String {
        let k = self.book.key(chain, index).expect("derived");
        yew_core::keys::encode_p2pkh(self.network, &k.hash)
    }

    pub fn tip_height(&self) -> u32 {
        self.st.tip.as_ref().map(|t| t.height).unwrap_or(0)
    }

    /// Depth of a block height (1 = the tip); 0 for the mempool.
    pub fn depth(&self, height: Option<u32>) -> i64 {
        match height {
            Some(h) if h <= self.tip_height() => (self.tip_height() - h + 1) as i64,
            _ => 0,
        }
    }

    /// Note a key as used: hand-outs move past it, and the lookahead follows.
    fn mark_used(&mut self, owner: Owner) -> bool {
        match owner {
            Owner::T(EXTERNAL, i) if i >= self.st.issued.external => {
                self.st.issued.external = i + 1;
                true
            }
            Owner::T(INTERNAL, i) if i >= self.st.issued.internal => {
                self.st.issued.internal = i + 1;
                true
            }
            // an imported PQ key (index from IMPORTED_PQ_BASE) is no hand-out of the seed's chain:
            // counting it asked the signer for two billion keys (vault_pq_wallet.py's importwallet);
            // nor is a co-signer key (from COSIGNER_PQ_BASE), which has its own counter
            Owner::Pq(s, i) if i >= self.st.pq_issued(s) && i < yewd_proto::COSIGNER_PQ_BASE => {
                self.st.set_pq_issued(s, i + 1);
                true
            }
            _ => false,
        }
    }

    /// How many keys the book holds (the lookaheads' growth is measured by it).
    fn book_size(&self) -> usize {
        self.book.tkeys.len() + self.book.pq.len()
    }

    /// Mark the keys the wallet's transactions pay (outputs, and the PQ owners of their vault
    /// and intent templates), as `admit` does, for keys the book holds only now: a transaction
    /// admitted earlier can pay a key the lookahead reached later (one transaction paying keys
    /// 150 and 60 in that order; a transaction found for its Sapling note that also pays a key
    /// held only after a later payment; ycash6's `NoteKeysUsed` in the re-pass, review M-3).
    /// Returns whether a counter moved.
    fn mark_known(&mut self) -> bool {
        let mut used = Vec::new();
        for p in self.parsed.values_mut() {
            p.owned_templates = owned_templates(&self.book, &p.tx);
            for o in &p.tx.vout {
                if let Some(owner) = self.book.owns_script(&o.script_pubkey) {
                    used.push(owner);
                }
            }
            for &i in &p.owned_templates {
                let id = template_owner(&p.tx.vout[i as usize].script_pubkey);
                if let Some(k) = id.and_then(|id| self.book.pq_by_id(&id)) {
                    used.push(Owner::Pq(k.scheme, k.index));
                }
            }
        }
        let mut moved = false;
        for owner in used {
            moved |= self.mark_used(owner);
        }
        moved
    }

    /// A key was marked used: top the lookaheads up, then mark what the wallet's transactions
    /// pay among the keys that brought in, until nothing moves. Returns whether the book grew (a
    /// scan in progress then has blocks to read again: the re-pass).
    fn follow_keys(&mut self) -> Result<bool, String> {
        let before = self.book_size();
        loop {
            self.refresh_keys()?;
            if !self.mark_known() {
                break;
            }
        }
        let grew = self.book_size() > before;
        if grew {
            if let Some(m) = self.st.scan.as_mut() {
                m.grew = true;
            }
        }
        Ok(grew)
    }

    /// Whether a parsed transaction concerns the wallet (pays or spends it, a note, a
    /// nullifier of a note, a template it owns).
    fn relevant(
        &self,
        p: &Parsed,
        own_outpoints: &BTreeSet<(String, u32)>,
        own_nfs: &BTreeSet<[u8; 32]>,
    ) -> bool {
        p.tx.vout
            .iter()
            .any(|o| self.book.owns_script(&o.script_pubkey).is_some())
            || p.tx
                .vin
                .iter()
                .any(|i| own_outpoints.contains(&(txid_hex(&i.prevout.txid), i.prevout.n)))
            || !p.received.is_empty()
            // a payment to a watched script (ycashd's IsMine includes watch-only: mapWallet)
            || p.tx
                .vout
                .iter()
                .any(|o| self.watched.contains(&o.script_pubkey))
            || p.nullifiers.iter().any(|n| own_nfs.contains(n))
            || !p.owned_templates.is_empty()
            // a claim's release or cancel spends the intent of an own claim (a YED payload in a
            // wallet transaction): yed_history's claim_release / claim_released rows need it
            || p.tx.vin.first().is_some_and(|i| {
                self.parsed
                    .get(&txid_hex(&i.prevout.txid))
                    .is_some_and(|c| yew_core::payload::find_payload(&c.tx).is_some())
            })
    }

    fn own_sets(&self) -> (BTreeSet<(String, u32)>, BTreeSet<[u8; 32]>) {
        let outs = self
            .coins
            .iter()
            .map(|c| (c.txid.clone(), c.vout))
            .chain(self.watch_coins.iter().map(|c| (c.txid.clone(), c.vout)))
            .collect();
        let nfs = self.notes.iter().filter_map(|n| n.nullifier).collect();
        (outs, nfs)
    }

    /// Admit a relevant transaction; returns whether the key pool moved (a lookahead key used).
    fn admit(
        &mut self,
        txid: String,
        hex: String,
        block: Option<BlockRef>,
        p: Parsed,
    ) -> Result<bool, String> {
        let mut moved = false;
        for o in &p.tx.vout {
            if let Some(owner) = self.book.owns_script(&o.script_pubkey) {
                moved |= self.mark_used(owner);
            }
        }
        // a vault or intent this wallet's PQ key owns uses that key too (ycashd marks the owner key
        // seen on chain: a restored wallet never hands it out again, vault_pq_wallet_restore.py)
        for &i in &p.owned_templates {
            let id = template_owner(&p.tx.vout[i as usize].script_pubkey);
            if let Some(k) = id.and_then(|id| self.book.pq_by_id(&id)) {
                let owner = Owner::Pq(k.scheme, k.index);
                moved |= self.mark_used(owner);
            }
        }
        let time_received = self
            .st
            .wtx
            .get(&txid)
            .map(|w| w.time_received)
            .unwrap_or_else(|| block.as_ref().map(|b| b.time).unwrap_or_else(now));
        self.st.evicted.remove(&txid);
        self.st.wtx.insert(
            txid.clone(),
            WalletTx {
                hex,
                block,
                time_received,
            },
        );
        self.parsed.insert(txid, p);
        Ok(moved)
    }

    /// Derive coins and notes from the wallet transactions (as ycashd derives balances from
    /// `mapWallet`).
    pub fn rebuild(&mut self) {
        let mut spent: BTreeSet<(String, u32)> = BTreeSet::new();
        let mut nfs: BTreeSet<[u8; 32]> = BTreeSet::new();
        for p in self.parsed.values() {
            for i in &p.tx.vin {
                spent.insert((txid_hex(&i.prevout.txid), i.prevout.n));
            }
            nfs.extend(p.nullifiers.iter().copied());
        }
        let mut coins = Vec::new();
        let mut notes = Vec::new();
        for (txid, p) in &self.parsed {
            let w = &self.st.wtx[txid];
            let height = w.block.as_ref().map(|b| b.height);
            for (n, o) in p.tx.vout.iter().enumerate() {
                if let Some(owner) = self.book.owns_script(&o.script_pubkey) {
                    coins.push(Coin {
                        txid: txid.clone(),
                        vout: n as u32,
                        value: o.value,
                        script: o.script_pubkey.clone(),
                        owner,
                        height,
                        coinbase: p.coinbase,
                        spent: spent.contains(&(txid.clone(), n as u32)),
                    });
                }
            }
            for r in &p.received {
                let pos = w
                    .block
                    .as_ref()
                    .and_then(|b| b.sapling_pos)
                    .map(|p0| p0 + r.outindex as u64);
                let nullifier = pos.map(|pos| r.nullifier(&self.view, pos));
                notes.push(NoteRow {
                    txid: txid.clone(),
                    outindex: r.outindex,
                    value: r.value,
                    address: r.address.clone(),
                    internal: r.internal,
                    memo: r.memo,
                    height,
                    nullifier,
                    spent: nullifier.is_some_and(|n| nfs.contains(&n)),
                    note: r.note.clone(),
                    position: pos,
                });
            }
        }
        coins.sort_by(|a, b| {
            (a.height.unwrap_or(u32::MAX), &a.txid, a.vout).cmp(&(
                b.height.unwrap_or(u32::MAX),
                &b.txid,
                b.vout,
            ))
        });
        self.coins = coins;
        self.notes = notes;
        self.watch_coins = self.watched_coins(&spent);
    }

    /// Rewind every wallet transaction above `fork` (`None`: everything) to the mempool; coinbase
    /// transactions are dropped (they cannot return to the mempool). The mempool step then drops
    /// whatever the node did not put back.
    pub(crate) fn rewind(&mut self, fork: Option<u32>) {
        let above = |b: &Option<BlockRef>| {
            b.as_ref()
                .is_some_and(|b| fork.is_none_or(|f| b.height > f))
        };
        let drop: Vec<String> = self
            .st
            .wtx
            .iter()
            .filter(|(t, w)| above(&w.block) && self.parsed.get(*t).is_some_and(|p| p.coinbase))
            .map(|(t, _)| t.clone())
            .collect();
        for t in drop {
            self.st.wtx.remove(&t);
            self.parsed.remove(&t);
        }
        for w in self.st.wtx.values_mut() {
            if above(&w.block) {
                w.block = None;
            }
        }
        self.st
            .recent
            .retain(|t| fork.is_some_and(|f| t.height <= f));
        self.st.tip = self.st.recent.last().cloned();
        if fork.is_none() {
            // a scan from the birthday reads everything again: no earlier pass is owed
            self.st.scan = None;
        }
        // the mempool view is re-read from scratch after a rewind
        self.mempool_seen.clear();
    }

    /// Bring the wallet to the node's best block and mempool (the barrier, H1/H2). Returns
    /// whether anything changed.
    /// Sync with the node; while the wallet has not held YED, a sync that saw something new also
    /// asks the node's index whether any of the wallet's outputs is a YED token (the write-once
    /// "has held YED" marker, beta2; a failing or absent index answer leaves it unset).
    pub async fn sync(&mut self, node: &dyn Node) -> Result<bool, RpcError> {
        let changed = match self.sync_chain(node).await {
            Ok(c) => c,
            Err(e) => {
                if e.code == code::IN_WARMUP {
                    // the node is unreachable or warming up: it may come back with other
                    // post-quantum coinbase step heights
                    self.chain.pq_coinbase_recheck = true;
                    self.chain.pq_coinbase_tried_at = None;
                }
                return Err(e);
            }
        };
        self.follow_bundled_deposits(node).await;
        if changed && !self.st.yed_held {
            if let Ok(t) = self.tokens(node).await {
                if !t.is_empty() {
                    self.mark_yed_held();
                }
            }
        }
        Ok(changed)
    }

    async fn sync_chain(&mut self, node: &dyn Node) -> Result<bool, RpcError> {
        let mut changed = false;
        if !self.chain_read {
            self.refresh_chain(node).await?;
            self.chain_read = true;
        }
        for _attempt in 0..4 {
            let best = node::best_hash(node).await?;
            if self.st.tip.as_ref().is_some_and(|t| t.hash == best) {
                if self.st.scan.is_some() {
                    // a scan stopped in its re-pass (an earlier run, a lost backend): finish it
                    changed = true;
                    match self.repass(node).await {
                        Ok(()) => {}
                        Err(ScanError::Moved) => continue,
                        Err(e) => return Err(self.scan_failed(e)),
                    }
                    self.rebuild();
                }
                if self.st.restore_pending
                    || (self.chain.pq_coinbase_recheck && self.chain.pq_coinbase_tried_at.is_none())
                {
                    // a restore closes once the node has the chain, which can happen with no new
                    // block: ask again; and a node that was lost is asked once for its coinbase
                    // step heights, also when it comes back at the same tip
                    self.refresh_chain(node).await?;
                }
                changed |= self.restore_done();
                changed |= self.sync_mempool(node).await?;
                if changed {
                    self.save()
                        .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
                }
                return Ok(changed);
            }
            changed = true;
            self.refresh_chain(node).await?;
            // the fork point: the highest recent block still on the node's chain
            let mut fork: Option<u32> = None;
            let mut found = self.st.tip.is_none();
            for t in self.st.recent.clone().iter().rev() {
                match node::block_hash(node, t.height).await {
                    Ok(h) if h == t.hash => {
                        fork = Some(t.height);
                        found = true;
                        break;
                    }
                    Ok(_) | Err(NodeError::Rpc { .. }) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            let resume = match (found, fork, self.st.tip.as_ref()) {
                (true, Some(f), Some(t)) if f == t.height => f + 1,
                (true, Some(f), _) => {
                    self.rewind(Some(f));
                    f + 1
                }
                (true, None, None) => self.st.birthday.max(1),
                _ => {
                    // deeper than the window: rescan from the birthday
                    self.rewind(None);
                    self.st.birthday.max(1)
                }
            };
            match self.scan_from(node, resume).await {
                Ok(()) => {}
                Err(ScanError::Moved) => continue,
                Err(e) => return Err(self.scan_failed(e)),
            }
            self.sync_mempool(node).await?;
            self.rebuild();
            if self.st.tip.as_ref().is_some_and(|t| t.hash == best) {
                let _ = self.restore_done();
            }
            self.save()
                .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
            if self.st.tip.as_ref().is_some_and(|t| t.hash == best) {
                return Ok(true);
            }
        }
        Ok(changed)
    }

    /// [`ChainFacts::pq_coinbase_steps`] from the node's `getcoinbasetemplatefor` (`pqcoinbase`,
    /// present only on a network with a step 1 height; ycash6 doc/pqready.md), which needs neither
    /// a wallet nor a miner address on ycashd or koganyd. Not asked before the post-quantum schemes
    /// are active at the next block (step 1 is at or above PQREADY). Asked at every new tip until
    /// the node answers, then again after [`PQ_COINBASE_REREAD_TIPS`] tips, after a reorg below
    /// the read, or at the next sync once the node was lost
    /// ([`ChainFacts::pq_coinbase_recheck`]). An answer without `pqcoinbase` clears the heights;
    /// a failed call (downloading, a stale tip, no answer) leaves the verdict as it was.
    async fn refresh_pq_coinbase_steps(&mut self, node: &dyn Node, info: &serde_json::Value) {
        let tip = info["blocks"].as_u64().unwrap_or(0) as u32;
        let pq = self
            .chain
            .pqready_activation
            .or(self.chain.vault_activation);
        if pq.is_none_or(|h| h > tip + 1) {
            self.chain.pq_coinbase_recheck = false; // nothing read yet that could be out of date
            return;
        }
        if self.chain.pq_coinbase_tried_at == Some(tip) {
            return;
        }
        let due = match self.chain.pq_coinbase_read_at {
            None => true,
            Some(r) => {
                self.chain.pq_coinbase_recheck
                    || tip < r
                    || tip >= r.saturating_add(PQ_COINBASE_REREAD_TIPS)
            }
        };
        if !due {
            return;
        }
        self.chain.pq_coinbase_tried_at = Some(tip);
        let hash = match info["bestblockhash"].as_str() {
            Some(h) => h.to_string(),
            None => match node::best_hash(node).await {
                Ok(h) => h,
                Err(_) => return,
            },
        };
        let template = serde_json::json!({"previousblockhash": hash, "txids": []});
        let mut answer = Err(());
        for address in pq_coinbase_probe_addresses(self.network) {
            match node::call(
                node,
                "getcoinbasetemplatefor",
                serde_json::json!([address, template]),
            )
            .await
            {
                Ok(a) => {
                    answer = Ok(a);
                    break;
                }
                // the address kind is not payable at this height (or not known to this node):
                // try the other
                Err(NodeError::Rpc { code: c, .. }) if c == code::INVALID_ADDRESS_OR_KEY => {}
                Err(_) => break,
            }
        }
        let Ok(answer) = answer else {
            return;
        };
        self.chain.pq_coinbase_recheck = false;
        self.chain.pq_coinbase_steps = pq_coinbase_steps(&answer);
        self.chain.pq_coinbase_read_at = Some(tip);
    }

    async fn refresh_chain(&mut self, node: &dyn Node) -> Result<(), RpcError> {
        let info = node::call(node, "getblockchaininfo", serde_json::json!([])).await?;
        check_backend_network(self.network, &info)?;
        let key = format!("{:08x}", VAULT_BRANCH_ID);
        self.chain.vault_activation = info["upgrades"][&key]["activationheight"]
            .as_u64()
            .map(|h| h as u32);
        self.chain.pqready_activation = info["upgrades"]
            [&format!("{:08x}", yew_core::params::PQREADY_BRANCH_ID)]["activationheight"]
            .as_u64()
            .map(|h| h as u32);
        self.chain.bonsai_activation = info["pqfeatures"]["bonsai"]["height"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok());
        self.chain.bonsai_use = info["pqfeatures"]["bonsai"]["useheight"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok());
        self.chain.upgrades = Some(upgrades_spec(&info["upgrades"]));
        self.refresh_pq_coinbase_steps(node, &info).await;
        self.chain.synced = node_synced(&info);
        // a restore against a node that does not call itself synced: is it at its header tip
        // (with peers, outside regtest)?
        let at_tip = self.st.restore_pending
            && !self.chain.synced
            && node_at_header_tip(&info)
            && (self.network == Network::Regtest || node_peers(node).await > 0);
        self.chain.at_header_tip_since = if at_tip {
            Some(
                self.chain
                    .at_header_tip_since
                    .unwrap_or_else(std::time::Instant::now),
            )
        } else {
            None
        };
        Ok(())
    }

    /// A scan that failed part-way keeps what it read: written now, so a restart resumes there
    /// (the scan mark says which blocks a re-pass still owes).
    fn scan_failed(&mut self, e: ScanError) -> RpcError {
        let e = match e {
            ScanError::Rpc(e) => e,
            ScanError::Moved => RpcError::new(code::MISC_ERROR, "yewd: the chain moved"),
        };
        if let Some(m) = &self.st.scan {
            eprintln!(
                "yewd: the wallet scan stopped at height {} (pass {}): {}; it resumes there",
                if m.pass == 1 {
                    self.tip_height() + 1
                } else {
                    m.next
                },
                m.pass,
                e.message
            );
        }
        self.rebuild();
        if let Err(s) = self.save() {
            eprintln!("yewd: could not save the scan's progress: {s}");
        }
        e
    }

    /// A wallet restored from its recovery phrase has scanned the chain to the node's tip with
    /// no re-pass owed, and the node has the chain: it is synced, or it is not downloading (at
    /// its header tip, [`restore_may_close`]) although its tip is old, as on a chain no miner
    /// extends (beta4 list item 2): `getwalletinfo.restore_in_progress` clears. While the node
    /// downloads (headers ahead of blocks) the restore stays open, as ycash6 keeps its
    /// `restorescan` marker through the initial download.
    fn restore_done(&mut self) -> bool {
        if self.st.restore_pending
            && self.st.scan.is_none()
            && restore_may_close(self.network, &self.chain, std::time::Instant::now())
        {
            self.st.restore_pending = false;
            self.chain.at_header_tip_since = None;
            if self.chain.synced {
                eprintln!("yewd: the restore's scan is complete");
            } else {
                eprintln!(
                    "yewd: the restore's scan is complete (the node is at its header tip, which no new block has extended)"
                );
            }
            return true;
        }
        false
    }

    /// Write the scan's progress now and then (a long restore stopped part-way resumes there).
    fn scan_checkpoint(&mut self, since: &mut (u32, std::time::Instant)) {
        since.0 += 1;
        if since.0 >= SCAN_SAVE_BLOCKS || since.1.elapsed().as_secs() >= SCAN_SAVE_SECS {
            self.rebuild();
            if let Err(e) = self.save() {
                eprintln!("yewd: could not save the scan's progress: {e}");
            }
            *since = (0, std::time::Instant::now());
        }
    }

    /// Read the blocks `from..=` the node's count (the main pass), then, if the key lookahead grew
    /// meanwhile, the re-passes ([`Wallet::repass`]).
    async fn scan_from(&mut self, node: &dyn Node, from: u32) -> Result<(), ScanError> {
        let count = node::block_count(node).await?;
        let mut prev = self.st.tip.clone();
        // the range a re-pass reads starts at the lowest block this scan (or the one it resumes)
        // has read; while a restore is in progress, at the birthday: a node still in its initial
        // download hands the restore its blocks over many syncs, and a key found in a later one
        // may be paid in a block an earlier one read (review YEW-41 finding 1)
        let range_from = if self.st.restore_pending {
            from.min(self.st.birthday.max(1))
        } else {
            from
        };
        match self.st.scan.as_mut() {
            Some(m) => m.from = m.from.min(range_from),
            None => {
                self.st.scan = Some(ScanMark {
                    from: range_from,
                    pass: 1,
                    next: range_from,
                    grew: false,
                })
            }
        }
        let mut since = (0u32, std::time::Instant::now());
        let mut said = std::time::Instant::now();
        for h in from..=count {
            if said.elapsed().as_secs() >= SCAN_LOG_SECS {
                eprintln!("yewd: still scanning, at block {h} of {count}");
                said = std::time::Instant::now();
            }
            let hash = node::block_hash(node, h).await?;
            let raw = node::raw_block(node, &hash).await?;
            let (head, txs) = split_block(&raw).map_err(|e| {
                ScanError::Rpc(RpcError::new(
                    code::MISC_ERROR,
                    format!("yewd: block {hash}: {e}"),
                ))
            })?;
            if let Some(p) = &prev {
                if head.prev != p.hash {
                    return Err(ScanError::Moved); // the chain moved under the scan: start over
                }
            }
            self.process_block(node, h, &hash, head.time, txs).await?;
            let tip = Tip {
                height: h,
                hash: hash.clone(),
            };
            self.st.recent.push(tip.clone());
            if self.st.recent.len() > RECENT {
                let n = self.st.recent.len() - RECENT;
                self.st.recent.drain(..n);
            }
            self.st.tip = Some(tip.clone());
            prev = Some(tip);
            self.scan_checkpoint(&mut since);
        }
        self.repass(node).await
    }

    /// The re-pass (ycash6 `ScanForWalletTransactions`, beta2 seed-only restore): a key the
    /// lookahead derives while a scan runs may have been paid, or its coin spent, in a block the
    /// scan has passed (a restored wallet's keys are used in the order the original issued them,
    /// not in chain order). When the lookahead grew during a pass, the whole scanned range is read
    /// again, from the scan's first block to the wallet's tip, for transactions the wallet does
    /// not have that pay or spend its keys; passes go on while one grows the lookahead (each pass
    /// reads in chain order, so it also finds every spend of a coin it finds). Termination: the
    /// lookahead grows only when an output in the range pays a key at or past a counter, which
    /// then moves past it for good. Transactions the wallet has are re-marked at each growth
    /// ([`Wallet::mark_known`]), and a Sapling transaction of the wallet was found by the main
    /// pass, so a re-pass tries no Sapling output. The pass and the next block to read are in the
    /// scan mark (`wallet.json`): a re-pass stopped part-way resumes there.
    async fn repass(&mut self, node: &dyn Node) -> Result<(), ScanError> {
        loop {
            let Some(mut m) = self.st.scan.clone() else {
                return Ok(());
            };
            let tip = self.tip_height();
            if m.pass == 1 || m.next > tip {
                if !m.grew {
                    self.st.scan = None;
                    return Ok(());
                }
                m = ScanMark {
                    from: m.from,
                    pass: m.pass + 1,
                    next: m.from,
                    grew: false,
                };
                eprintln!(
                    "yewd: the key lookahead moved during the scan; re-checking the scanned heights up to {tip} (pass {})",
                    m.pass
                );
            } else {
                eprintln!(
                    "yewd: resuming the scan's re-check up to height {tip} (pass {})",
                    m.pass
                );
            }
            self.st.scan = Some(m.clone());
            let mut added = 0usize;
            let mut since = (0u32, std::time::Instant::now());
            let mut said = std::time::Instant::now();
            for h in m.next..=tip {
                if said.elapsed().as_secs() >= SCAN_LOG_SECS {
                    eprintln!(
                        "yewd: still scanning (pass {}), at block {h} of {tip}",
                        m.pass
                    );
                    said = std::time::Instant::now();
                }
                let hash = node::block_hash(node, h).await?;
                let raw = node::raw_block(node, &hash).await?;
                let (head, txs) = split_block(&raw).map_err(|e| {
                    ScanError::Rpc(RpcError::new(
                        code::MISC_ERROR,
                        format!("yewd: block {hash}: {e}"),
                    ))
                })?;
                added += self.repass_block(node, h, &hash, head.time, txs).await?;
                if let Some(s) = self.st.scan.as_mut() {
                    s.next = h + 1;
                }
                self.scan_checkpoint(&mut since);
            }
            // a reorg while the pass read: blocks it read by height may not be the wallet's. The
            // pass is read again from its start once the main pass has followed the reorg
            // (review YEW-41 finding 2)
            if let Some(t) = self.st.tip.clone() {
                let moved = match node::block_hash(node, t.height).await {
                    Ok(h) => h != t.hash,
                    // the height is gone: the chain is shorter now
                    Err(NodeError::Rpc { .. }) => true,
                    Err(e) => return Err(e.into()),
                };
                if moved {
                    if let Some(s) = self.st.scan.as_mut() {
                        s.next = s.from;
                    }
                    eprintln!("yewd: the chain moved during the re-check; it is read again");
                    return Err(ScanError::Moved);
                }
            }
            let grew = self.st.scan.as_ref().is_some_and(|s| s.grew);
            eprintln!(
                "yewd: the re-check found {added} more transaction(s){}",
                if grew {
                    "; the lookahead grew again"
                } else {
                    ""
                }
            );
            if added > 0 {
                self.rebuild();
            }
            if let Some(s) = self.st.scan.as_mut() {
                s.next = tip + 1;
            }
        }
    }

    /// One block of a re-pass: admit the transactions the wallet does not have that pay or spend
    /// its keys (transparent outputs, PQ outputs and templates, spends of its coins). Returns how
    /// many it admitted.
    async fn repass_block(
        &mut self,
        node: &dyn Node,
        height: u32,
        hash: &str,
        time: i64,
        txs: Vec<BlockTx>,
    ) -> Result<usize, ScanError> {
        let mut added = 0usize;
        let mut notes: Vec<(String, u64)> = Vec::new();
        let mut outputs_before = 0u64;
        let (mut outs, mut nfs) = self.own_sets();
        for (index, (bytes, ztx)) in txs.into_iter().enumerate() {
            let txid = tx_id(&bytes, &ztx);
            let n_out = ztx
                .sapling_bundle()
                .map(|b| b.shielded_outputs().len() as u64)
                .unwrap_or(0);
            if self.st.wtx.contains_key(&txid) {
                outputs_before += n_out;
                continue;
            }
            let wrap = |e: String| {
                ScanError::Rpc(RpcError::new(
                    code::MISC_ERROR,
                    format!("yewd: {txid}: {e}"),
                ))
            };
            let quick =
                parse_tx_with(&self.view, &self.book, &bytes, Some(&ztx), false).map_err(wrap)?;
            if self.relevant(&quick, &outs, &nfs) {
                let p = parse_tx(&self.view, &self.book, &bytes, Some(&ztx)).map_err(wrap)?;
                let block = BlockRef {
                    height,
                    hash: hash.to_string(),
                    index: index as u32,
                    time,
                    sapling_pos: None,
                };
                if !p.received.is_empty() {
                    notes.push((txid.clone(), outputs_before));
                }
                let moved = self
                    .admit(txid, hex::encode(&bytes), Some(block), p)
                    .map_err(|e| ScanError::Rpc(RpcError::new(code::WALLET_ERROR, e)))?;
                self.rebuild();
                if moved {
                    self.follow_keys()
                        .map_err(|e| ScanError::Rpc(RpcError::new(code::WALLET_ERROR, e)))?;
                    self.rebuild();
                }
                (outs, nfs) = self.own_sets();
                added += 1;
            }
            outputs_before += n_out;
        }
        if !notes.is_empty() {
            self.place_notes(node, hash, outputs_before, notes).await?;
        }
        Ok(added)
    }

    /// The commitment-tree positions of the Sapling outputs of the admitted transactions of
    /// block `hash`: the tree size after the block, less the block's outputs.
    async fn place_notes(
        &mut self,
        node: &dyn Node,
        hash: &str,
        outputs_before: u64,
        admitted: Vec<(String, u64)>,
    ) -> Result<(), ScanError> {
        let info = node::block_info(node, hash).await?;
        let size_after = info["trees"]["sapling"]["size"].as_u64().ok_or_else(|| {
            ScanError::Rpc(RpcError::new(
                code::MISC_ERROR,
                format!("yewd: getblock {hash}: no trees.sapling.size"),
            ))
        })?;
        let start = size_after.saturating_sub(outputs_before);
        for (txid, before) in admitted {
            if let Some(b) = self.st.wtx.get_mut(&txid).and_then(|w| w.block.as_mut()) {
                b.sapling_pos = Some(start + before);
            }
        }
        self.rebuild();
        Ok(())
    }

    async fn process_block(
        &mut self,
        node: &dyn Node,
        height: u32,
        hash: &str,
        time: i64,
        txs: Vec<BlockTx>,
    ) -> Result<(), ScanError> {
        let mut admitted: Vec<(String, u64)> = Vec::new(); // txid, sapling outputs before it
        let mut outputs_before = 0u64;
        let mut moved = false;
        let mut joined: Vec<String> = Vec::new(); // imported member keys whose SET_JOIN connected
        for (index, (bytes, ztx)) in txs.into_iter().enumerate() {
            let txid = tx_id(&bytes, &ztx);
            joined.extend(self.imported_joins(&ztx));
            let p = parse_tx(&self.view, &self.book, &bytes, Some(&ztx)).map_err(|e| {
                ScanError::Rpc(RpcError::new(
                    code::MISC_ERROR,
                    format!("yewd: {txid}: {e}"),
                ))
            })?;
            let n_out = p.sapling_outputs as u64;
            let (outs, nfs) = self.own_sets();
            if self.st.wtx.contains_key(&txid) || self.relevant(&p, &outs, &nfs) {
                let block = BlockRef {
                    height,
                    hash: hash.to_string(),
                    index: index as u32,
                    time,
                    sapling_pos: None,
                };
                let has_notes = !p.received.is_empty();
                moved |= self
                    .admit(txid.clone(), hex::encode(&bytes), Some(block), p)
                    .map_err(|e| ScanError::Rpc(RpcError::new(code::WALLET_ERROR, e)))?;
                if has_notes {
                    admitted.push((txid, outputs_before));
                }
                self.rebuild();
            }
            outputs_before += n_out;
            if moved {
                if self
                    .follow_keys()
                    .map_err(|e| ScanError::Rpc(RpcError::new(code::WALLET_ERROR, e)))?
                {
                    self.rebuild();
                }
                moved = false;
            }
        }
        if !admitted.is_empty() {
            self.place_notes(node, hash, outputs_before, admitted)
                .await?;
        }
        if !joined.is_empty() {
            // ycash6 VaultCheckJoins: a pending imported key that joined a set brings no
            // sign-once history; the signer sets the restore marker (07/F-5 review S3)
            match self.signer.request(yewd_proto::Request::JoinsSeen(joined)) {
                Ok(yewd_proto::Response::Acknowledged(_)) => {}
                other => return Err(ScanError::Rpc(crate::build::signer_error(other))),
            }
        }
        Ok(())
    }

    /// The hash160s (hex) of imported keys of this wallet that `tx`'s `SET_JOIN` act names as
    /// its member key.
    fn imported_joins(&self, tx: &zcash_primitives::transaction::Transaction) -> Vec<String> {
        let Some(b) = tx.transparent_bundle() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for o in &b.vout {
            let spk = &o.script_pubkey().0 .0;
            if !yewd_proto::act::is_act_output(spk) {
                continue;
            }
            if let Ok(yewd_proto::act::Act {
                body: yewd_proto::act::Body::Join { member_key, .. },
                ..
            }) = yewd_proto::act::decode(spk)
            {
                let h = yew_core::keys::hash160(&member_key);
                if self
                    .book
                    .by_hash(&h)
                    .is_some_and(|k| k.chain == crate::keys::IMPORTED)
                {
                    out.push(hex::encode(h));
                }
            }
        }
        out
    }

    /// Read the node's mempool: admit relevant transactions not seen yet, drop wallet
    /// transactions that left it unmined.
    async fn sync_mempool(&mut self, node: &dyn Node) -> Result<bool, RpcError> {
        let mut ids: BTreeSet<String> = node::mempool(node).await?.into_iter().collect();
        if std::mem::take(&mut self.reaccept_pending) {
            let mut own: Vec<(i64, String, String)> = self
                .st
                .wtx
                .iter()
                .filter(|(t, w)| w.block.is_none() && !ids.contains(*t))
                .filter(|(t, _)| self.parsed.get(*t).is_some_and(|p| !p.coinbase))
                .map(|(t, w)| (w.time_received, t.clone(), w.hex.clone()))
                .collect();
            own.sort();
            for (_, txid, hex) in own {
                // the node judges it again; a refusal leaves it to the drop below
                match node::call(node, "sendrawtransaction", serde_json::json!([hex, true])).await {
                    Ok(_) => {
                        ids.insert(txid);
                    }
                    // ycashd logs the refusal at reaccept the same way (wallet.cpp)
                    Err(e) => eprintln!("yewd: reaccept {txid} refused: {e:?}"),
                }
            }
        }
        let mut changed = false;
        let mut fresh: Vec<(String, Vec<u8>)> = Vec::new();
        for txid in &ids {
            if self.mempool_seen.contains(txid)
                || self.st.wtx.get(txid).is_some_and(|w| w.block.is_some())
            {
                continue;
            }
            if let Some(bytes) = node::raw_tx(node, txid).await? {
                fresh.push((txid.clone(), bytes));
            }
        }
        // until nothing more is admitted: a mempool child of a mempool parent
        let examined: Vec<String> = fresh.iter().map(|(t, _)| t.clone()).collect();
        loop {
            let mut admitted = false;
            let mut rest = Vec::new();
            for (txid, bytes) in fresh {
                let p = parse_tx(&self.view, &self.book, &bytes, None)
                    .map_err(|e| RpcError::new(code::MISC_ERROR, format!("yewd: {txid}: {e}")))?;
                let (outs, nfs) = self.own_sets();
                if self.st.wtx.contains_key(&txid) || self.relevant(&p, &outs, &nfs) {
                    let moved = self
                        .admit(txid, hex::encode(&bytes), None, p)
                        .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
                    if moved {
                        self.follow_keys()
                            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
                    }
                    self.rebuild();
                    admitted = true;
                    changed = true;
                } else {
                    rest.push((txid, bytes));
                }
            }
            fresh = rest;
            if !admitted || fresh.is_empty() {
                break;
            }
        }
        self.mempool_seen.extend(examined);
        self.mempool_seen.retain(|t| ids.contains(t));
        let gone: Vec<String> = self
            .st
            .wtx
            .iter()
            .filter(|(t, w)| w.block.is_none() && !ids.contains(*t))
            .map(|(t, _)| t.clone())
            .collect();
        for t in gone {
            if let Some(p) = self.parsed.get(&t) {
                if p.tx.expiry_height != 0 && yew_core::payload::find_payload(&p.tx).is_some() {
                    if let Some(w) = self.st.wtx.get(&t) {
                        self.st.expired.insert(t.clone(), w.hex.clone());
                    }
                }
            }
            if let Some(w) = self.st.wtx.remove(&t) {
                self.st.evicted.insert(t.clone(), w);
            }
            self.parsed.remove(&t);
            changed = true;
        }
        if changed {
            self.rebuild();
        }
        Ok(changed)
    }

    pub fn parsed(&self, txid: &str) -> Option<&Parsed> {
        self.parsed.get(txid)
    }

    pub fn parsed_all(&self) -> impl Iterator<Item = (&String, &Parsed)> {
        self.parsed.iter()
    }
}

enum ScanError {
    Moved,
    Rpc(RpcError),
}

impl From<NodeError> for ScanError {
    fn from(e: NodeError) -> ScanError {
        ScanError::Rpc(e.into())
    }
}

impl From<RpcError> for ScanError {
    fn from(e: RpcError) -> ScanError {
        ScanError::Rpc(e)
    }
}

#[cfg(test)]
mod tests {
    /// A block holding a Yugen transaction (group 0x59474e47) splits: the Yugen transaction is
    /// read past its Yugen field, zcash_primitives gets its transparent twin, and its txid is the
    /// Yugen one (N-D7), so a withdrawal's transparent output is the wallet's coin.
    #[test]
    fn block_with_a_yugen_transaction_splits() {
        use yew_core::tx::{OutPoint, TxIn, TxOut};
        let mut t = super::YTx::new_v4();
        t.vin.push(TxIn {
            prevout: OutPoint {
                txid: [3; 32],
                n: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_ffff,
        });
        t.vout.push(TxOut {
            value: 1234,
            script_pubkey: vec![0x51],
        });
        let plain = t.serialize().unwrap();
        let mut y = plain.clone();
        y[4..8].copy_from_slice(&yew_core::params::YUGEN_VERSION_GROUP_ID.to_le_bytes());
        y.extend([2, 0xaa, 0xbb, 3, 1, 2, 3, 1, 9]);
        let mut raw = vec![0u8; 140];
        raw.push(0); // empty solution
        raw.push(2);
        raw.extend(&y);
        raw.extend(&plain);
        let (_, txs) = super::split_block(&raw).unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].0, y);
        assert_eq!(txs[1].0, plain);
        let (_, yid) = super::YTx::parse(&y).unwrap();
        assert_eq!(super::tx_id(&txs[0].0, &txs[0].1), super::txid_hex(&yid));
        assert_ne!(
            super::tx_id(&txs[0].0, &txs[0].1),
            txs[0].1.txid().to_string()
        );
        assert_eq!(
            super::tx_id(&txs[1].0, &txs[1].1),
            txs[1].1.txid().to_string()
        );
    }

    /// Regtest block 141 of a yugen-devnet m2 walk on ycashd 6.23.0-beta4, as its block file
    /// holds it (header and `vtx`, 6,551 bytes): a coinbase and the bundle transaction
    /// 6ff13928...6317 (bundle_version 0x80, four transfers, both proof fields empty; yugen-spec
    /// 0.5.4 §15.1). `getblock <hash> 0` appends the proof sidecar (743,209 and 780,604 bytes).
    const YUGEN_BUNDLE_BLOCK: &[u8] = include_bytes!("../tests/fixtures/yugen-bundle-block.bin");
    const YUGEN_BUNDLE_TXID: &str =
        "6ff13928d8670a66e64633ab0bb22020729be87f9b3234012db547907d206317";

    /// ycashd's sidecar wire form (ycash6 `src/primitives/block.h`, `YugenProofEntry`) for one
    /// transaction (display txid) and its proofs' lengths, the proof bytes zero.
    fn sidecar(txid: &str, proofs: &[usize]) -> Vec<u8> {
        fn compact(v: &mut Vec<u8>, n: usize) {
            match n {
                0..=0xfc => v.push(n as u8),
                0xfd..=0xffff => {
                    v.push(0xfd);
                    v.extend((n as u16).to_le_bytes());
                }
                _ => {
                    v.push(0xfe);
                    v.extend((n as u32).to_le_bytes());
                }
            }
        }
        let mut v = vec![1];
        let mut id = hex::decode(txid).unwrap();
        id.reverse();
        v.extend(id);
        compact(&mut v, proofs.len());
        for &l in proofs {
            compact(&mut v, l);
            v.resize(v.len() + l, 0);
        }
        v
    }

    fn assert_bundle_block(raw: &[u8]) {
        let (_, txs) = super::split_block(raw).unwrap();
        assert_eq!(txs.len(), 2);
        // header 140, solution 1 + 36 (regtest), tx count 1: the transactions are the rest
        assert_eq!(
            txs[0].0.len() + txs[1].0.len(),
            YUGEN_BUNDLE_BLOCK.len() - 178
        );
        assert!(super::YTx::yugen_as_sapling(&txs[0].0).is_none());
        assert!(super::YTx::yugen_as_sapling(&txs[1].0).is_some());
        assert_eq!(super::tx_id(&txs[1].0, &txs[1].1), YUGEN_BUNDLE_TXID);
    }

    /// The bug the devnet showed: `getblock 0` of a block with a bundle carries the proof
    /// sidecar after `vtx`, which the split refused as trailing bytes. The block file form (no
    /// sidecar) and the RPC form both split, to the same transactions.
    #[test]
    fn a_bundle_block_splits_with_and_without_its_proof_sidecar() {
        assert_bundle_block(YUGEN_BUNDLE_BLOCK);
        let mut raw = YUGEN_BUNDLE_BLOCK.to_vec();
        raw.extend(sidecar(YUGEN_BUNDLE_TXID, &[743_209, 780_604]));
        assert_bundle_block(&raw);
    }

    /// Exactly the node's form: a truncated sidecar, a byte after it, or a non-canonical compact
    /// size is refused; so are trailing bytes after a block with no Yugen transaction.
    #[test]
    fn a_malformed_proof_sidecar_is_refused() {
        let mut raw = YUGEN_BUNDLE_BLOCK.to_vec();
        raw.extend(sidecar(YUGEN_BUNDLE_TXID, &[300, 5]));
        assert!(super::split_block(&raw[..raw.len() - 1])
            .err()
            .unwrap()
            .contains("Yugen proof sidecar: truncated"));
        let mut extra = raw.clone();
        extra.push(0);
        assert_eq!(
            super::split_block(&extra).err().unwrap(),
            "trailing bytes after the Yugen proof sidecar"
        );
        let mut wide = YUGEN_BUNDLE_BLOCK.to_vec();
        wide.extend([0xfd, 1, 0]); // n = 1 in three bytes
        assert!(super::split_block(&wide)
            .err()
            .unwrap()
            .contains("non-canonical"));
        // the same block without its bundle: [count 1][coinbase], then sidecar bytes
        let (_, txs) = super::split_block(YUGEN_BUNDLE_BLOCK).unwrap();
        let mut plain = YUGEN_BUNDLE_BLOCK[..177].to_vec();
        plain.push(1);
        plain.extend(&txs[0].0);
        assert!(super::split_block(&plain).is_ok());
        plain.extend(sidecar(YUGEN_BUNDLE_TXID, &[5]));
        assert_eq!(
            super::split_block(&plain).err().unwrap(),
            "trailing bytes after the last transaction"
        );
    }

    /// The whole `getblock <hash> 0` bytes of a real bundle block (1.5 MB, so not in the tree),
    /// when `YEW_YUGEN_BLOCK` names a file holding them (raw bytes).
    #[test]
    fn a_real_rpc_bundle_block_splits() {
        let Ok(path) = std::env::var("YEW_YUGEN_BLOCK") else {
            return;
        };
        let raw = std::fs::read(path).unwrap();
        assert_eq!(&raw[..YUGEN_BUNDLE_BLOCK.len()], YUGEN_BUNDLE_BLOCK);
        assert!(raw.len() > YUGEN_BUNDLE_BLOCK.len());
        assert_bundle_block(&raw);
    }

    #[test]
    fn links_the_core() {
        assert_eq!(super::VAULT_BRANCH_ID, 0x6d5b_7a31);
        assert!(!super::CORE_VERSION.is_empty());
    }

    /// The backend's `getblockchaininfo` must be testnet-yb-fast's on testnet (KG-TESTNET's
    /// koganyd reported `chain test`, `testnetprofile fast`, Vault 510,400 pending); a slow or
    /// legacy node, or another Vault height, is refused. Mainnet and regtest are not checked.
    #[test]
    fn the_backend_must_be_on_the_wallets_testnet_profile() {
        use super::{check_backend_network, Network};
        let info = |chain: &str, profile: Option<&str>, vault: Option<u64>| {
            let mut v = serde_json::json!({"chain": chain, "upgrades": {
                "19bd2d2f": {"name": "Canopy", "activationheight": 510_254}}});
            if let Some(p) = profile {
                v["testnetprofile"] = p.into();
            }
            if let Some(h) = vault {
                v["upgrades"]["6d5b7a31"] =
                    serde_json::json!({"name": "Vault", "activationheight": h});
            }
            v
        };
        let t = Network::Testnet;
        assert!(check_backend_network(t, &info("test", Some("fast"), Some(510_400))).is_ok());
        assert!(check_backend_network(t, &info("test", None, Some(510_400))).is_ok());
        for bad in [
            info("test", Some("slow"), None),
            info("test", Some("legacy"), None),
            info("test", Some("fast"), None),
            info("test", Some("fast"), Some(510_500)),
            info("main", None, Some(510_400)),
        ] {
            let e = check_backend_network(t, &bad).unwrap_err();
            assert!(e.message.contains("testnet-yb-fast"), "{}", e.message);
        }
        assert!(check_backend_network(Network::Mainnet, &info("main", None, None)).is_ok());
        assert!(check_backend_network(Network::Regtest, &info("regtest", None, Some(5))).is_ok());
    }

    /// Review A L-2: the PQREADY and Yugen heights are compared where the node lists the slot
    /// (testnet-yb-fast: PQREADY 510,400, Yugen 513,488); a node without the slot (before either)
    /// passes as before; another height, or a listed slot with no height, is refused.
    #[test]
    fn the_backend_must_schedule_pqready_and_yugen_as_this_build() {
        use super::{check_backend_network, Network};
        let info = |pqready: Option<Option<u64>>, yugen: Option<Option<u64>>| {
            let mut v = serde_json::json!({"chain": "test", "testnetprofile": "fast", "upgrades": {
                "6d5b7a31": {"name": "Vault", "activationheight": 510_400}}});
            if let Some(h) = pqready {
                v["upgrades"]["50515231"] = match h {
                    Some(h) => serde_json::json!({"name": "PQReady", "activationheight": h}),
                    None => serde_json::json!({"name": "PQReady"}),
                };
            }
            if let Some(h) = yugen {
                v["upgrades"]["59474e30"] = match h {
                    Some(h) => serde_json::json!({"name": "Yugen", "activationheight": h}),
                    None => serde_json::json!({"name": "Yugen"}),
                };
            }
            v
        };
        let t = Network::Testnet;
        for ok in [
            info(None, None),
            info(Some(Some(510_400)), None),
            info(Some(Some(510_400)), Some(Some(513_488))),
            info(None, Some(Some(513_488))),
        ] {
            assert!(check_backend_network(t, &ok).is_ok(), "{ok}");
        }
        for (bad, what) in [
            (
                info(Some(Some(510_400)), Some(Some(513_500))),
                "yugen upgrade at Some(513500)",
            ),
            (info(None, Some(None)), "yugen upgrade at None"),
            (
                info(Some(Some(510_300)), Some(Some(513_488))),
                "pqready upgrade at Some(510300)",
            ),
        ] {
            let e = check_backend_network(t, &bad).unwrap_err();
            assert!(
                e.message.contains("testnet-yb-fast") && e.message.contains(what),
                "{}",
                e.message
            );
        }
    }
}

#[cfg(test)]
mod node_synced_tests {
    use super::node_synced;
    use serde_json::json;

    /// ycashd's flag decides; koganyd (no flag) is synced at its header tip and its estimate
    /// (or with `verificationprogress` 1, which it reports on regtest); anything missing is not.
    #[test]
    fn node_synced_reads_ycashd_and_koganyd() {
        assert!(node_synced(
            &json!({"initial_block_download_complete": true, "blocks": 5})
        ));
        assert!(!node_synced(
            &json!({"initial_block_download_complete": false, "blocks": 5, "headers": 5})
        ));
        let k = |b: u64, h: u64, p: f64, e: u64| json!({"blocks": b, "headers": h, "verificationprogress": p, "estimatedheight": e});
        assert!(node_synced(&k(10, 10, 1.0, 900))); // regtest: progress forced to 1
        assert!(node_synced(&k(201, 201, 0.995, 201)));
        assert!(!node_synced(&k(100, 200, 1.0, 100))); // headers ahead
        assert!(!node_synced(&k(200, 200, 0.99, 202))); // behind the clock's estimate
        assert!(!node_synced(&json!({"blocks": 10})));
        assert!(!node_synced(&json!({})));
    }
}

#[cfg(test)]
mod restore_close_tests {
    use super::{node_at_header_tip, restore_may_close, ChainFacts, Network, RESTORE_SETTLE};
    use serde_json::json;
    use std::time::{Duration, Instant};

    /// At the header tip: `blocks >= headers`, both reported; headers ahead or missing is not.
    #[test]
    fn header_tip_reads_blocks_and_headers() {
        assert!(node_at_header_tip(
            &json!({"blocks": 512017, "headers": 512017})
        ));
        assert!(!node_at_header_tip(&json!({"blocks": 100, "headers": 200})));
        assert!(!node_at_header_tip(&json!({"blocks": 100})));
        assert!(!node_at_header_tip(&json!({})));
    }

    /// beta4 list item 2: synced closes at once; a node at its header tip closes at once on
    /// regtest and after RESTORE_SETTLE elsewhere; a downloading node never.
    #[test]
    fn a_restore_closes_on_a_synced_or_settled_node() {
        let now = Instant::now();
        let synced = ChainFacts {
            synced: true,
            ..ChainFacts::default()
        };
        assert!(restore_may_close(Network::Testnet, &synced, now));
        let downloading = ChainFacts::default();
        assert!(!restore_may_close(Network::Regtest, &downloading, now));
        assert!(!restore_may_close(Network::Mainnet, &downloading, now));
        let just = ChainFacts {
            at_header_tip_since: Some(now),
            ..ChainFacts::default()
        };
        assert!(restore_may_close(Network::Regtest, &just, now));
        assert!(!restore_may_close(Network::Testnet, &just, now));
        assert!(!restore_may_close(
            Network::Mainnet,
            &just,
            now + RESTORE_SETTLE - Duration::from_secs(1)
        ));
        assert!(restore_may_close(
            Network::Testnet,
            &just,
            now + RESTORE_SETTLE
        ));
    }
}

#[cfg(test)]
mod upgrades_spec_tests {
    /// The node's `getblockchaininfo.upgrades` as the signer's regtest spec: listed upgrades at
    /// their heights, an unlisted one `none`, the vault upgrade left out (it travels apart).
    #[test]
    fn upgrades_spec_mirrors_the_node() {
        let u = serde_json::json!({
            "5ba81b19": {"name": "Overwinter", "activationheight": 1},
            "76b809bb": {"name": "Sapling", "activationheight": 1},
            "374d694f": {"name": "Ycash", "activationheight": 1},
            "8e471bd6": {"name": "Blossom", "activationheight": 1},
            "66314da3": {"name": "Heartwood", "activationheight": 1},
            "19bd2d2f": {"name": "Canopy", "activationheight": 150},
            "6d5b7a31": {"name": "Vault", "activationheight": 210}
        });
        assert_eq!(
            super::upgrades_spec(&u),
            "overwinter=1,sapling=1,ycash=1,blossom=1,heartwood=1,canopy=150,pqready=none,yugen=none"
        );
        // PQREADY alone at 200, Vault at 210: a Sapling build for block 200 signs under
        // 0x50515231, 199 under Canopy, 210 under Vault
        let mut p = u.clone();
        p["50515231"] = serde_json::json!({"name": "PQReady", "activationheight": 200});
        let pnet = yew_core::shielded::ycash_network_with_vault(
            yew_core::params::Network::Regtest,
            Some(210),
        )
        .with_upgrades(&super::upgrades_spec(&p))
        .unwrap();
        let pat = |h: u32| {
            u32::from(pnet.branch_id_at(zcash_protocol::consensus::BlockHeight::from_u32(h)))
        };
        assert_eq!(pat(199), 0x19bd_2d2f);
        assert_eq!(pat(200), 0x5051_5231);
        assert_eq!(pat(209), 0x5051_5231);
        assert_eq!(pat(210), 0x6d5b_7a31);
        // Yugen at 240: a Sapling build for block 240 signs under 0x59474e30, 239 under Vault
        let mut y = u.clone();
        y["59474e30"] = serde_json::json!({"name": "Yugen", "activationheight": 240});
        let net = yew_core::shielded::ycash_network_with_vault(
            yew_core::params::Network::Regtest,
            Some(210),
        )
        .with_upgrades(&super::upgrades_spec(&y))
        .unwrap();
        let at = |h: u32| {
            u32::from(net.branch_id_at(zcash_protocol::consensus::BlockHeight::from_u32(h)))
        };
        assert_eq!(at(239), 0x6d5b_7a31);
        assert_eq!(at(240), 0x5947_4e30);
        let mut no_canopy = u.clone();
        no_canopy.as_object_mut().unwrap().remove("19bd2d2f");
        assert!(super::upgrades_spec(&no_canopy).contains(",canopy=none,"));
        let spec = super::upgrades_spec(&u);
        assert!(
            yew_core::shielded::ycash_network(yew_core::params::Network::Regtest)
                .with_upgrades(&spec)
                .is_ok()
        );
    }
}

#[cfg(test)]
mod coinbase_rule {
    use super::ChainFacts;

    /// ycash6 `IsCoinbaseShieldingWaived` for every kind of script, at each side of each height:
    /// step 1 at 10, Bonsai active at 20, step 2 at 30.
    #[test]
    fn a_scheme_3_coinbase_is_waived_from_bonsais_activation() {
        let key = |scheme| {
            let hash = [8; 32];
            yew_core::pq::pqpkh_script(&yew_core::pq::PqKeyId { scheme, hash }).unwrap()
        };
        let p2pkh = yew_core::script::p2pkh_script(&[8; 20]);
        let multisig = yew_core::script::pq_multisig_script(&[8; 32]);
        let mut chain = ChainFacts {
            pq_coinbase_steps: Some((Some(10), Some(30))),
            bonsai_activation: Some(20),
            ..ChainFacts::default()
        };
        for (script, from) in [
            (key(1), 10),
            (key(2), 10),
            (key(3), 20),
            (p2pkh, 30),
            (multisig, 30),
        ] {
            assert!(!chain.coinbase_waived(from - 1, &script), "{script:02x?}");
            assert!(chain.coinbase_waived(from, &script), "{script:02x?}");
        }
        // Bonsai is active before step 1: step 1 decides
        chain.bonsai_activation = Some(5);
        assert!(!chain.coinbase_waived(9, &key(3)));
        assert!(chain.coinbase_waived(10, &key(3)));
        // a node without Bonsai, and one that announced no steps
        chain.bonsai_activation = None;
        assert!(!chain.coinbase_waived(29, &key(3)));
        chain.pq_coinbase_steps = None;
        assert!(!chain.coinbase_waived(99, &key(1)));
    }
}
