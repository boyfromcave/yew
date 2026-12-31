// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Sync (plan §3.2): gap-limit address derivation, `GetTaddressTxids` per address for history
//! (the yodl baseline streams the raw transactions with heights), `GetAddressUtxos` for the
//! confirmed UTXO set — both also on the `sq…`/`tq…`/`rq…` form of every own post-quantum key
//! (Falcon holders, vault owners; lightwalletd-dd q/pqaddr), whose YEC is `PQ_OWNED` —,
//! **`GetAddressTokens` for the YED token set** (the only source of the TOKEN class, D-W-8), classification (`coins`), the `PreLock` pending rule for the wallet's
//! own unconfirmed transactions, the fee reserve, lock release, `GetTxInfo` labels for every
//! own transaction that carries a `"YB"` payload or spends an own token, and `GetPrice.pMint`.
//!
//! Translation source (plan §3.6): `yecwallet-dd/src/yellowbackmodels.cpp:202-216`
//! (`typeLabel`), `:743-810` (`YellowbackTxModel::data`: the self-transfer, expired and burn
//! rules) for the verdict-to-label mapping; `ycash-dd/src/yellowback/wallet.cpp:410-427`
//! (`PreLock`). The verdict is the server's, the label is derived from it, never from the
//! payload alone (contract rule 3); the payload is read locally only for the *pending* label of
//! a transaction this wallet itself broadcast.
//!
//! Locks are released **only** here: when the spending transaction is seen confirmed, or when
//! its `nExpiryHeight` has passed (plan §3.7 "Locks"), by the server's word and by this device's
//! clock ([`expiry_wait`]).
//!
//! **W4.** Each sync also advances every in-flight two-step row (`mints`, plan §5.3): the
//! carrier seen confirmed ⇒ `CarrierConfirmed`; the main transaction seen confirmed ⇒ `Done`;
//! the window (`refHeight + REF_WINDOW`) closed without it ⇒ `Lapsed` (the sweep is the
//! wallet's explicit `mint_sweep`; `yew-cli sync` runs it for every lapsed row); the sweep
//! seen confirmed ⇒ `Swept`. It refreshes every own vault from `GetVault` (the mint rows'
//! and every history row the server labelled `mint`, so a restore from seed finds them) and
//! synthesises the `VAULT` (open own vaults) and `CARRIER` (rows holding a carrier) UTXO rows,
//! which `GetAddressUtxos` never lists: they are P2SH, not an own address.
//!
//! **Falcon multisig.** The address of every followed account (`multisig_accounts`) is asked for
//! too, apart from the wallet's own: its coins get the class `PQ_MULTISIG` and are in no balance.

use std::collections::{HashMap, HashSet};

use tonic::Code;

use crate::build::mint::window_open;
use crate::build::terms;
use crate::bundle;
use crate::coins::{self, Utxo, UtxoClass};
use crate::gate;
use crate::keys;
use crate::net::rpc::YedTxInfo;
use crate::net::{CompactClient, NetError, YellowbackClient};
use crate::params::{self, CARRIER_VALUE, GAP_LIMIT, TOKEN_VALUE};
use crate::script;
use crate::store::{
    HistoryRow, IntentRow, IntentState, MintRow, MintState, StoreError, VaultCancel, VaultRow,
};
use crate::tx::{txid_from_hex, txid_hex, OutPoint, Transaction, TxIn, TxOut};
use crate::wallet::{dollars, Wallet, WalletError};

/// Blocks of history read again on every sync, so a reorg that drops or moves a transaction
/// inside them corrects its row (the private side's light library rewinds the same ten).
pub const REORG_WINDOW: u64 = 10;

/// How far behind the tip a server may have been that does not say how far it had read
/// ([`crate::net::compact::INDEX_HEIGHT_KEY`]): an address index answers up to 8 blocks behind
/// its node, and for 5 minutes (4 blocks on average, 22 allowed here) after the node's last word.
pub const UNSTATED_LAG: u64 = 30;

/// A height more than this above the tip of the present server is not believed, whoever stated it:
/// an honest server is not that far behind the last one, and a made-up height must not hide or add
/// a coin for longer than the chain needs to get there and be read.
pub const AHEAD: u64 = 100;

/// An own payment seen in a block keeps its record and its locks until that block is this deep
/// (the node's longest reorganisation is 99 blocks): until then the block can be replaced, and
/// the payment is pending again.
pub const MINED_DEPTH: u64 = 100;

/// Meta: [`expiry_wait`] on regtest, where blocks are made at will (absent = none).
pub const REGTEST_EXPIRY_WAIT: &str = "regtest_expiry_wait";

/// Meta: `height:hash` of the block [`REORG_WINDOW`] below `scanned_height`, as the server that was
/// read gave it. Blocks count as read only while the present server has the same block there.
const READ_BLOCK: &str = "history_read_block";

/// Meta: the height of the last [`search_vaults`].
const VAULT_SEARCH: &str = "vault_search";

/// Meta: the full re-read of the history ([`recheck_history`]). Absent = due, `p2pkh` = done
/// but for the post-quantum addresses (the server could not look them up), `done`.
const RECHECK: &str = "history_recheck";
/// Meta: `failures:earliest next attempt` of the re-read.
const RECHECK_WAIT: &str = "history_recheck_wait";
/// Meta, with the chain's number: the highest address index the last finished sync read.
const READ_INDEX: &str = "history_read_index_";
/// `meta` key: "1" when the last sync did not read the Bonsai addresses, as the server refused them.
const BONSAI_UNREAD: &str = "bonsai_unread";
/// Meta, with a policy hash: `1` once a finished sync read that account from its birthday.
pub(crate) fn multisig_read_key(policy_hash: &[u8; 32]) -> String {
    format!("multisig_read_{}", keys::hex(policy_hash))
}
/// Meta: how many multisig co-signer keys a finished sync has read the own addresses of.
const COSIGNERS_READ: &str = "cosigners_read";
/// Each request of the re-read is given this long.
const RECHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// What the shells show while [`SyncReport::history_unchecked`] is set.
pub const HISTORY_UNCHECKED_NOTE: &str =
    "The history is being checked once more; an older transaction may still be missing.";

/// What the shells show while [`SyncReport::pq_unindexed`] is set: the post-quantum balance is
/// unknown, not 0 (yew#38 review; the W-P1 symptom was a silent 0).
pub const PQ_UNINDEXED_NOTE: &str = "This server cannot look up post-quantum addresses: their \
YEC is not shown here (it may not be 0). Use a server that indexes them to see it.";

/// What one sync did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// The tip the sync ran to.
    pub tip: u64,
    /// The `consensusBranchId` the server reports (stored for signing).
    pub branch_id: u32,
    /// Addresses scanned.
    pub addresses: usize,
    /// Transactions parsed into history this run.
    pub transactions: usize,
    /// UTXOs after classification (pending tokens included).
    pub utxos: usize,
    /// Locks released.
    pub locks_released: usize,
    /// `(available, reserved)` YEC in zat, spendable (locked outputs left out).
    pub yec: (i64, i64),
    /// `(cents, pending cents)` YED, spendable (a token a pending transaction spends is locked
    /// and left out; that transaction's change is the pending figure).
    pub yed: (u64, u64),
    /// Tokens `GetAddressTokens` listed.
    pub tokens: usize,
    /// History rows labelled from `GetTxInfo` this run.
    pub labelled: usize,
    /// A Yellowback client was given (the YED steps ran).
    pub yellowback: bool,
    /// `GetPrice.pMint` at the tip, when defined.
    pub price_micro_usd: Option<i64>,
    /// Two-step rows advanced this run, as `(id, new state)`.
    pub mints_advanced: Vec<(i64, MintState)>,
    /// Own vaults refreshed from `GetVault`.
    pub vaults: usize,
    /// Claim intents paying this wallet whose state moved this run (the vault upgrade).
    pub intents: usize,
    /// Own post-quantum plain-YEC addresses (`sq…`/`tq…`/`rq…`) asked about this run.
    pub pq_addresses: usize,
    /// The server refused a post-quantum address in the taddr methods (`INVALID_ARGUMENT`: a
    /// lightwalletd before q/pqaddr): its `TX_PQPKH` outputs were not looked up this run. The
    /// shells show [`PQ_UNINDEXED_NOTE`] (yew#38 review: never a silent 0). Also set when it
    /// refused the address of a followed multisig account.
    pub pq_unindexed: bool,
    /// The server refused a Bonsai address only: Bonsai coins were not looked up this run.
    pub bonsai_unindexed: bool,
    /// Addresses of followed multisig accounts asked about this run.
    pub multisig_addresses: usize,
    /// Own plain coins held because layer 3 did not prove them plain YEC (a creating
    /// transaction that assigns them YED, or one that could not be fetched and verified).
    pub provenance_held: usize,
    /// The server's Yellowback service was refused for this run, and why: on mainnet and testnet
    /// its Falcon activation is not this build's (`terms::check_falcon_activation`). The YED steps
    /// did not run (`yellowback` is false) and the wallet kept its own terms.
    pub yellowback_refused: Option<String>,
    /// The height the next sync goes on from: the server had read every block up to it.
    pub scanned: u64,
    /// The one full re-read of the history ([`recheck_history`]) is still to be done.
    pub history_unchecked: bool,
    /// The server stated that it had read only up to this height, more than [`BEHIND`] blocks
    /// below the tip: the balance is known up to there ([`SyncReport::behind_note`]).
    pub behind: Option<u64>,
}

/// An address index this many blocks behind the tip is not worth a note.
pub const BEHIND: u64 = 3;

impl SyncReport {
    /// What the shells show instead of the height synced to; empty when the server was level.
    pub fn behind_note(&self) -> String {
        self.behind.map_or(String::new(), |h| {
            format!(
                "This server is behind: balance known up to block {h} of {}.",
                self.tip
            )
        })
    }
}

/// How far the server's address answers of one sync reached.
#[derive(Default)]
struct Reach {
    lowest: Option<u64>,
    unstated: bool,
}

impl Reach {
    fn note(&mut self, read: Option<u64>) {
        match read {
            Some(h) => self.lowest = Some(self.lowest.map_or(h, |l| l.min(h))),
            None => self.unstated = true,
        }
    }

    /// The height every answer covered. Above it the server said nothing: what the wallet knows
    /// from there stays.
    fn height(&self, tip: u64) -> u64 {
        let unstated = if self.unstated {
            covered(None, tip)
        } else {
            tip
        };
        self.lowest.unwrap_or(tip).min(unstated)
    }
}

/// The height an answer covers: as stated, at most `tip`; [`UNSTATED_LAG`] below it when not.
fn covered(stated: Option<u64>, tip: u64) -> u64 {
    stated.map_or(tip.saturating_sub(UNSTATED_LAG), |h| h.min(tip))
}

/// An own transaction expires only this many seconds after it was sent, by this device's clock,
/// however high the server says the chain is: three times what the blocks to its expiry take on
/// average.
fn expiry_wait(wallet: &Wallet) -> Result<i64, StoreError> {
    Ok(match wallet.network {
        params::Network::Regtest => wallet.store.meta_u64(REGTEST_EXPIRY_WAIT)? as i64,
        n => network_expiry_wait(n),
    })
}

/// [`expiry_wait`] of a network, for private payments too (`shielded.rs`).
pub(crate) fn network_expiry_wait(n: params::Network) -> i64 {
    match n {
        params::Network::Regtest => 0,
        n => 3 * params::TX_EXPIRY_DELTA as i64 * n.target_spacing_secs(),
    }
}

/// A Yellowback node at `node` (0 = it does not say) has not read what was seen at `last`. A `last`
/// more than [`AHEAD`] above that node and the tip was a false height: not believed.
fn node_behind(node: u64, tip: u64, last: u64) -> bool {
    node == 0 || (node < last && last <= node.max(tip).saturating_add(AHEAD))
}

/// The height the history was read to on the chain of this server: at most `scanned`, 0 when it does
/// not have the block of [`READ_BLOCK`] (an earlier tip was false, or a reorganisation went deeper).
async fn read_on_this_chain(
    wallet: &Wallet,
    client: &mut CompactClient,
    scanned: u64,
) -> Result<u64, WalletError> {
    let block = wallet.store.meta(READ_BLOCK)?.unwrap_or_default();
    // A file without one: read before there was one, or a chain shorter than the window.
    let Some((height, hash)) = block
        .split_once(':')
        .and_then(|(h, hash)| Some((h.parse::<u64>().ok()?, hash)))
        .filter(|_| scanned > REORG_WINDOW)
    else {
        return Ok(scanned);
    };
    match client.block_hash(height).await {
        Ok(h) if keys::hex(&h) == hash => Ok(scanned.min(height.saturating_add(REORG_WINDOW))),
        // the connection failed: that says nothing about the block
        Err(NetError::Status(s))
            if matches!(
                s.code(),
                Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled
            ) =>
        {
            Err(NetError::Status(s).into())
        }
        _ => Ok(0),
    }
}

/// Store key: `1` when the last sync's node reported YED armed ([`yed_armed_of`]), else empty.
pub const YED_ARMED: &str = "yed_armed";

/// YED is armed on the node of `info`: the module is enabled, the vault upgrade is active and the
/// node names an attestor set ([`crate::build::terms::vault_terms`] reads one). No public network
/// has a set; regtest and the devnet have the node's `-yellowbackattestorset`.
pub fn yed_armed_of(network: params::Network, info: &crate::net::rpc::YellowbackInfo) -> bool {
    info.enabled
        && info.upgrade.as_ref().is_some_and(|u| u.status == "active")
        && crate::build::terms::vault_terms(network, info).is_ok()
}

/// Progress of step 2c (review YEW-REVIEW-5 L1): `(fetched, to_fetch)` creating transactions.
pub type CheckProgress = std::sync::Arc<dyn Fn(usize, usize) + Send + Sync>;

/// Run one sync of `wallet` against `client`, and against `yellowback` for the YED steps when
/// the server offers the service (`None` = contract rule 1 said absent: every own
/// `TOKEN_VALUE` output stays `HELD`, no labels, no price).
pub async fn sync(
    wallet: &mut Wallet,
    client: &mut CompactClient,
    yellowback: Option<&mut YellowbackClient>,
) -> Result<SyncReport, WalletError> {
    sync_with_progress(wallet, client, yellowback, None).await
}

/// [`sync`], reporting step 2c's fetches through `progress`.
pub async fn sync_with_progress(
    wallet: &mut Wallet,
    client: &mut CompactClient,
    mut yellowback: Option<&mut YellowbackClient>,
    progress: Option<CheckProgress>,
) -> Result<SyncReport, WalletError> {
    let info = client.lightd_info_for(wallet.network).await?;
    let tip = client.latest_height().await?.max(info.block_height);
    // The branch id every transparent signature commits to is the NEXT block's (ZIP-243): the
    // id of the latest of PQREADY, Vault and Yugen whose activation height it reaches (upgrade
    // plan §8, §15.1; ycash6 doc/pqready.md).
    // `GetLightdInfo` carries the chaintip's; `GetChainInfo` the next block's and the upgrade
    // heights, which the height rule must agree with (`params::signing_branch_id`).
    let mut branch_id = info.branch_id;
    let mut next_height = tip + 1;
    let mut activation = None;
    let mut activations = params::Activations::default();
    let mut next_server = None;
    // The Yellowback node's own height; 0 when it does not say.
    let mut node_height = 0;
    if let Some(yb) = yellowback.as_mut() {
        if let Some(ci) = yb.chain_info_full().await? {
            next_height = ci.block_height + 1;
            node_height = ci.block_height;
            next_server = Some(
                u32::from_str_radix(ci.next_block_branch_id.trim_start_matches("0x"), 16).map_err(
                    |_| {
                        NetError::Mismatch(format!(
                            "bad nextBlockBranchId {:?}",
                            ci.next_block_branch_id
                        ))
                    },
                )?,
            );
            if let Some(b) =
                u32::from_str_radix(ci.consensus_branch_id.trim_start_matches("0x"), 16)
                    .ok()
                    .filter(|b| params::UPGRADES_AFTER_CANOPY.contains(b))
            {
                branch_id = b;
            }
            activation = crate::net::yellowback::vault_activation(&ci);
            activations = crate::net::yellowback::activations(&ci);
            // the other upgrade heights too (regtest's scan parameters, review LOW-4)
            wallet.set_chain_upgrades(crate::net::yellowback::upgrades_spec(&ci))?;
        }
    }
    let branch_id = params::signing_branch_id_for(
        wallet.network,
        branch_id,
        next_height,
        activations,
        next_server,
    )
    .map_err(|e| WalletError::Other(e.to_string()))?;
    wallet
        .store
        .set_meta("branch_id", &format!("{:08x}", branch_id))?;
    wallet.set_vault_activation(activation)?;
    let birthday = wallet.birthday()?;
    // From here on this sync writes only while no other one of the file started ([`Store::in_run`]).
    // What a sync that stopped had read is not used: the chain may have changed since.
    let run = wallet.store.begin_found()?;
    let mut scanned = wallet.store.meta_u64("scanned_height")?;
    // An earlier tip was false, or this one is: read everything again. Saved at the end only: a
    // server in trouble for a moment does not cost the next sync a full read.
    scanned = if scanned > tip.saturating_add(REORG_WINDOW) {
        0
    } else {
        read_on_this_chain(wallet, client, scanned).await?
    };
    let mut report = SyncReport {
        tip,
        branch_id,
        yellowback: yellowback.is_some(),
        ..Default::default()
    };

    // rpcversion 7: the post-quantum terms (fee rate, Falcon activation) for this sync and the
    // builders after it. A bad `params.pq` is not fatal here (the builders re-read and refuse),
    // except a Falcon activation that is not this build's (mainnet, testnet): then the server's
    // YED is not believed at all — the YED steps are skipped, as for a server without the
    // service, and the report says why (the wallet keeps its compiled terms).
    let mut yed_armed = false;
    if let Some(yb) = yellowback.as_mut() {
        if let Ok(info) = yb.info().await {
            let refused = info
                .params
                .as_ref()
                .and_then(|p| p.pq.as_ref())
                .and_then(|pq| {
                    crate::build::terms::check_falcon_activation(wallet.network, pq).err()
                });
            match refused {
                Some(e) => {
                    report.yellowback = false;
                    report.yellowback_refused = Some(e.to_string());
                    yellowback = None;
                }
                None => {
                    yed_armed = yed_armed_of(wallet.network, &info);
                    wallet.store.in_run(&run, || {
                        let _ = wallet.note_server_params(info.params.as_ref());
                        Ok::<(), StoreError>(())
                    })?
                }
            }
        }
    }
    // What the screens show YED by until the next sync ([`YED_ARMED`]).
    wallet.store.in_run(&run, || {
        wallet
            .store
            .set_meta(YED_ARMED, if yed_armed { "1" } else { "" })
    })?;
    // TOK-PQ: once Falcon is announced ([`falcon_announced`]), every HD key also has a Falcon
    // key; with the Yellowback service its YED holder tokens are found through
    // `GetAddressTokens` on the 53-character addresses (the only source of YED), and whatever the
    // service, its plain YEC and history through the taddr methods on the `sq…` form (below,
    // [`plain_pq_keys`]).
    let falcon_on = falcon_announced(wallet);
    let mut falcon_tokens: HashMap<OutPoint, crate::net::Token> = HashMap::new();
    let mut pq_indexed = true;

    // 1-3. Addresses and history, extending the gap until no address in the last GAP_LIMIT
    // of either chain turns out used. The last REORG_WINDOW blocks already scanned are read
    // again, so a reorg there corrects the history (yew-shielded plan S5).
    let window_from = if scanned == 0 {
        birthday
    } else {
        (scanned + 1).saturating_sub(REORG_WINDOW).max(birthday)
    };
    // An address added since the last sync that finished (by a sync that failed, or by a receive
    // or a change address in between) was never read: its history is read from the birthday.
    let mut read_index = [0u32; 2];
    wallet.store.in_run(&run, || {
        for (chain, read) in (0u32..).zip(read_index.iter_mut()) {
            let key = format!("{READ_INDEX}{chain}");
            *read = match wallet.store.meta(&key)?.and_then(|v| v.parse().ok()) {
                Some(i) => i,
                None => {
                    // the first sync of this build; the full re-read below covers what is there
                    let i = wallet.store.max_index(chain)?.unwrap_or(0);
                    wallet.store.set_meta(&key, &i.to_string())?;
                    i
                }
            };
        }
        // A sync that failed may have marked an address used and not added the ones after it.
        wallet.ensure_gap()
    })?;
    let mut asked: HashSet<String> = HashSet::new();
    let mut pending: Vec<(String, u64)> = wallet
        .addresses()?
        .into_iter()
        .map(|a| {
            let read = read_index.get(a.chain as usize);
            let new = read.is_some_and(|read| a.index > *read);
            (a.address_s, if new { birthday } else { window_from })
        })
        .collect();
    let mut reach = Reach::default();
    while !pending.is_empty() {
        let own = wallet.own_hashes()?;
        let (own_falcon, own_pq) = plain_pq_keys(wallet)?;
        let mut any_new_use = false;
        if falcon_on && yellowback.is_some() {
            // The Falcon holders paired with this pass's addresses: a listed token marks the
            // pair used (the gap rule), and its transaction goes into history.
            let batch: HashSet<&str> = pending.iter().map(|(a, _)| a.as_str()).collect();
            let falcon_addrs: Vec<String> = own_falcon
                .iter()
                .filter(|(_, r)| batch.contains(r.address_s.as_str()))
                .filter_map(|(id, _)| keys::encode_pq_yellowback(wallet.network, id))
                .collect();
            if let Some(yb) = yellowback.as_mut() {
                for t in yb.address_tokens(&falcon_addrs, 0).await? {
                    let Ok(id) = keys::parse_pq_address(wallet.network, &t.address) else {
                        continue;
                    };
                    if let Some(row) = own_falcon.get(&id) {
                        let used = || wallet.store.mark_used(&row.hash160);
                        any_new_use |= wallet.store.in_run(&run, used)?;
                    }
                    falcon_tokens.insert(t.outpoint, t);
                }
            }
        }
        // This pass's post-quantum addresses: the sq… forms paired with its P2PKH addresses.
        // A Bonsai one is read from the birthday until that was done once, and after a refusal.
        let bonsai_unread = wallet.store.meta(BONSAI_UNREAD)?.as_deref() == Some("1");
        let pq_pending: Vec<(String, u64, crate::pq::PqKeyId)> = if pq_indexed {
            let by_hash: HashMap<[u8; 20], u64> = wallet
                .addresses()?
                .into_iter()
                .filter_map(|r| {
                    let from = pending.iter().find(|(a, _)| *a == r.address_s)?.1;
                    Some((r.hash160, from))
                })
                .collect();
            let mut v = Vec::new();
            for (id, h) in &own_pq {
                let address = keys::encode_pq_yec(wallet.network, id);
                let (Some(address), Some(from)) = (address, by_hash.get(h)) else {
                    continue;
                };
                let whole =
                    is_bonsai(id) && (bonsai_unread || wallet.store.pq_sig_counter(id)?.is_none());
                v.push((address, if whole { birthday } else { *from }, *id));
            }
            v.sort();
            v
        } else {
            Vec::new()
        };
        for (address, from) in pending.drain(..) {
            asked.insert(address.clone());
            report.addresses += 1;
            // lightwalletd refuses a range starting at 0 ("Start and end are expected to be
            // greater than zero"); a birthday of 0 means "from the first block".
            let from = from.max(1);
            if from > tip {
                continue;
            }
            let read = client
                .taddress_txs_each(&address, from, tip, |txs| {
                    any_new_use |= collect(wallet, &run, false, tip, txs, &own, &own_pq)?;
                    Ok::<(), WalletError>(())
                })
                .await?;
            reach.note(read);
        }
        for (address, from, id) in pq_pending {
            let mut from = from.max(1);
            if from > tip || (is_bonsai(&id) && report.bonsai_unindexed) {
                continue;
            }
            report.pq_addresses += 1;
            let answer = loop {
                let mut spends = BonsaiSpends::default();
                let answer = client
                    .taddress_txs_each(&address, from, tip, |txs| {
                        if is_bonsai(&id) {
                            spends.note(&txs, &id, tip)?;
                        }
                        any_new_use |= collect(wallet, &run, true, tip, txs, &own, &own_pq)?;
                        Ok::<(), WalletError>(())
                    })
                    .await;
                // A signature in the last blocks: the whole history is read again, as before the
                // signatures were kept as they are read. One answer holds at most 64 MiB
                // (`MAX_TX_BYTES_PER_ADDRESS`), about 8,000 Bonsai inputs at one address: a key with more
                // ends the sync here, with the error of the answer.
                if answer.is_ok() && !spends.txs.is_empty() && from > birthday.max(1) {
                    from = birthday.max(1);
                    continue;
                }
                break answer;
            };
            match answer {
                Ok(read) => {
                    reach.note(read);
                    // Every signature read was counted as it came (`collect`), level or not. A
                    // key starts to sign only after its whole history, as far as an index that is
                    // level has it.
                    if is_bonsai(&id) && level(read, tip) {
                        wallet.start_bonsai_counter(&id, &[])?;
                    }
                }
                Err(WalletError::Net(e)) if is_bonsai(&id) && pq_refused(&e) => {
                    report.bonsai_unindexed = true;
                }
                Err(WalletError::Net(e)) if pq_refused(&e) => {
                    pq_indexed = false;
                    report.pq_unindexed = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if any_new_use {
            wallet.store.in_run(&run, || wallet.ensure_gap())?;
        }
        // Every address not asked yet, also one that another opener of the file added.
        for a in wallet.addresses()? {
            if let Some(read) = read_index.get_mut(a.chain as usize) {
                *read = (*read).max(a.index);
            }
            if !asked.contains(&a.address_s) {
                pending.push((a.address_s, birthday));
            }
        }
    }
    // The own addresses of the multisig co-signer keys (specification 4.1), asked for like any own
    // post-quantum address. A key no finished sync has read is read from the birthday.
    let cosigners = cosigner_addresses(wallet)?;
    let cosigners_read: u32 = (wallet.store.meta(COSIGNERS_READ)?)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if pq_indexed && !cosigners.is_empty() {
        let own = wallet.own_hashes()?;
        let (_, own_pq) = plain_pq_keys(wallet)?;
        for (index, address) in &cosigners {
            let from = if *index < cosigners_read {
                window_from
            } else {
                birthday
            };
            let from = from.max(1);
            if from > tip {
                continue;
            }
            report.pq_addresses += 1;
            let answer = client
                .taddress_txs_each(address, from, tip, |txs| {
                    collect(wallet, &run, true, tip, txs, &own, &own_pq).map(|_| ())
                })
                .await;
            match answer {
                Ok(read) => reach.note(read),
                Err(WalletError::Net(e)) if pq_refused(&e) => {
                    pq_indexed = false;
                    report.pq_unindexed = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
    }
    // The followed multisig accounts: their transactions, asked for like the ones of an own
    // post-quantum address. What such a transaction pays to own addresses counts as ever.
    let accounts = multisig_addresses(wallet)?;
    let mut multisig_refused = false;
    let mut multisig_txs: HashSet<[u8; 32]> = HashSet::new();
    for a in &accounts {
        let from = if wallet.store.meta(&multisig_read_key(&a.policy_hash))? == Some("1".into()) {
            window_from.max(a.birthday)
        } else {
            a.birthday
        };
        report.multisig_addresses += 1;
        if from.max(1) > tip {
            continue;
        }
        let own = wallet.own_hashes()?;
        let (_, own_pq) = plain_pq_keys(wallet)?;
        let answer = client
            .taddress_txs_each(&a.address, from.max(1), tip, |txs| {
                for t in &txs {
                    multisig_txs.insert(Transaction::parse(&t.data)?.1);
                }
                collect(wallet, &run, true, tip, txs, &own, &own_pq).map(|_| ())
            })
            .await;
        match answer {
            Ok(read) => reach.note(read),
            Err(WalletError::Net(e)) if pq_refused(&e) => {
                multisig_refused = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    let _ = GAP_LIMIT; // the gap rule lives in Wallet::ensure_gap
    report.transactions = wallet.store.found_count()?;

    // A row recorded confirmed inside the re-read window that no address listed again left the
    // chain in a reorg: it is unconfirmed again (back in the mempool, or gone), so it shows as
    // pending until a later sync sees it mined, rather than confirmed at a height it is not at.
    // Its locks and own outputs are untouched: the UTXO set below is re-read in full anyway.
    // A row above what the server had read is left as it is: the server said nothing about it.
    // Also in a first sync: one that stopped may have saved rows.
    let window = window_from..=reach.height(tip);
    // A server that was asked for no post-quantum address has not answered for them either.
    let pq = pq_indexed && !report.bonsai_unindexed && report.pq_addresses > 0 && !multisig_refused;
    save_history(wallet, &run, pq, tip, &HashMap::new(), Some(window))?;

    // 4a. The token set (D-W-8): the only source of class TOKEN.
    let own = wallet.own_hashes()?;
    let addresses: Vec<String> = wallet
        .addresses()?
        .into_iter()
        .map(|a| a.address_s)
        .collect();
    let mut tokens: HashMap<OutPoint, u64> = HashMap::new();
    let (own_falcon, own_pq) = plain_pq_keys(wallet)?;
    // Every token at an own post-quantum key, Falcon holder or not (a vault owner holds none
    // by design, C-10, but its outputs must still never pass for YEC): the PQ classifier's
    // token marker, beside the Falcon rows below.
    let mut pq_tokens: HashMap<OutPoint, u64> =
        falcon_tokens.iter().map(|(op, t)| (*op, t.cents)).collect();
    if let Some(yb) = yellowback.as_mut() {
        let listed = yb.address_tokens(&addresses, 0).await?;
        wallet.store.in_run(&run, || {
            for t in &listed {
                wallet.store.insert_own_token(&t.outpoint, t.cents)?;
                tokens.insert(t.outpoint, t.cents);
            }
            Ok::<(), StoreError>(())
        })?;
        let owner_addrs: Vec<String> = own_pq
            .keys()
            .filter(|id| !own_falcon.contains_key(id))
            .filter_map(|id| keys::encode_pq_yellowback(wallet.network, id))
            .collect();
        if !owner_addrs.is_empty() {
            for t in yb.address_tokens(&owner_addrs, 0).await? {
                pq_tokens.insert(t.outpoint, t.cents);
            }
        }
    }
    // The Falcon holder tokens (TOK-PQ), as UTXO rows of class TOKEN: built from the token and
    // the output's own script (`GetAddressUtxos` lists a `TX_PQPKH` only from lightwalletd-dd
    // q/pqaddr on, and never says it is YED; step 2b skips these outpoints), read
    // from the transaction (a `TX_PQCHANNEL` client output is listed under the same address but
    // is not a wallet coin, D-Q-19: it is skipped).
    let mut falcon_rows = falcon_token_utxos(wallet, &run, client, &falcon_tokens, tip).await?;
    wallet.store.in_run(&run, || {
        for u in &falcon_rows {
            wallet.store.insert_own_token(&u.outpoint, u.cents)?;
            tokens.insert(u.outpoint, u.cents);
        }
        Ok::<(), StoreError>(())
    })?;
    if yellowback.is_some() {
        report.tokens = tokens.len();
    }

    // 2. The confirmed UTXO set, classified, then the fee reserve.
    // beta4: the outpoints the server says are coinbase (`GetAddressUtxosReply.coinbase`)
    let mut flagged_coinbase: HashSet<OutPoint> = HashSet::new();
    let (mut listed, read) = client.address_utxos_read(&addresses, birthday).await?;
    reach.note(read);
    listed.extend(unread_coins(
        wallet,
        &listed,
        covered(read, tip),
        Listed::Ecc,
    )?);
    let mut utxos: Vec<Utxo> = listed
        .into_iter()
        .map(|u| {
            let outpoint = OutPoint {
                txid: u.txid,
                n: u.index,
            };
            if u.coinbase {
                flagged_coinbase.insert(outpoint);
            }
            let (class, cents) = coins::classify(
                &outpoint,
                &u.script,
                u.value_zat,
                |h| own.contains(h),
                &tokens,
            );
            Utxo {
                outpoint,
                address: u.address,
                script: u.script,
                value: u.value_zat,
                height: u.height,
                class,
                cents,
            }
        })
        .collect();
    // 2b. The own post-quantum addresses' UTXOs (lightwalletd-dd q/pqaddr). A Falcon token
    // is already a TOKEN row (`falcon_rows`); any other listed token, or an output of exactly
    // `TOKEN_VALUE`, is HELD; plain YEC is PQ_OWNED: shown, never in a P2PKH path's selection.
    let falcon_ops: HashSet<OutPoint> = falcon_rows.iter().map(|u| u.outpoint).collect();
    let mut pq_rows: Vec<Utxo> = Vec::new();
    if pq_indexed && !own_pq.is_empty() {
        let addrs = |bonsai: bool| {
            let mut v: Vec<String> = own_pq
                .keys()
                .filter(|id| is_bonsai(id) == bonsai)
                .filter_map(|id| keys::encode_pq_yec(wallet.network, id))
                .collect();
            v.sort();
            v
        };
        match client.address_utxos_read(&addrs(false), birthday).await {
            Ok((mut list, read)) => {
                reach.note(read);
                let mut covers = covered(read, tip);
                // Asked apart: a server that does not know Bonsai refuses the whole question.
                let bonsai = addrs(true);
                if !bonsai.is_empty() && !report.bonsai_unindexed {
                    match client.address_utxos_read(&bonsai, birthday).await {
                        Ok((more, read)) => {
                            reach.note(read);
                            covers = covers.min(covered(read, tip));
                            list.extend(more);
                        }
                        Err(e) if pq_refused(&e) => report.bonsai_unindexed = true,
                        Err(e) => return Err(e.into()),
                    }
                }
                list.extend(unread_coins(wallet, &list, covers, Listed::Pq)?);
                for u in list {
                    let outpoint = OutPoint {
                        txid: u.txid,
                        n: u.index,
                    };
                    if falcon_ops.contains(&outpoint) {
                        continue;
                    }
                    if u.coinbase {
                        flagged_coinbase.insert(outpoint);
                    }
                    let (class, cents) = coins::classify_pq_listed(
                        &outpoint,
                        &u.script,
                        u.value_zat,
                        |id| own_pq.contains_key(id),
                        &pq_tokens,
                    );
                    pq_rows.push(Utxo {
                        outpoint,
                        address: u.address,
                        script: u.script,
                        value: u.value_zat,
                        height: u.height,
                        class,
                        cents,
                    });
                }
            }
            Err(e) if pq_refused(&e) => report.pq_unindexed = true,
            Err(e) => return Err(e.into()),
        }
    }
    // 2b''. The coins of the followed multisig accounts, in no balance of the wallet. A mining
    // reward could not be spent to an address, so it is not offered: one the server flags is HELD
    // here, one it does not flag in step 2b' (`mark_coinbase`), from its creating transaction.
    let mut multisig_rows: Vec<Utxo> = Vec::new();
    for a in &accounts {
        if multisig_refused {
            break;
        }
        let asked = std::slice::from_ref(&a.address);
        match client.address_utxos_read(asked, a.birthday).await {
            Ok((mut list, read)) => {
                reach.note(read);
                let unread = unread_coins(wallet, &list, covered(read, tip), Listed::Multisig)?;
                list.extend(unread.into_iter().filter(|u| u.address == a.address));
                for u in list {
                    let outpoint = OutPoint {
                        txid: u.txid,
                        n: u.index,
                    };
                    let class = coins::classify_pq_multisig(&u.script, |h| *h == a.policy_hash);
                    if class != Some(UtxoClass::PqMultisig) {
                        continue;
                    }
                    multisig_rows.push(Utxo {
                        outpoint,
                        address: a.address.clone(),
                        script: u.script,
                        value: u.value_zat,
                        height: u.height,
                        class: if u.coinbase {
                            UtxoClass::Held
                        } else {
                            UtxoClass::PqMultisig
                        },
                        cents: 0,
                    });
                }
            }
            Err(e) if pq_refused(&e) => multisig_refused = true,
            Err(e) => return Err(e.into()),
        }
    }
    // What the server had read, for everything concluded from an absence below.
    let read = reach.height(tip);
    // A coin whose spend the history holds, in a block this server had not read, is spent. An
    // earlier build kept the row of such a spend, not what it spends: that is fetched.
    for row in wallet.store.history()? {
        if row.pending || row.height <= read || wallet.store.has_spends(&row.txid)? {
            continue;
        }
        // A server that does not have it does not stop the sync.
        if let Ok(Some((raw, _))) = client.get_transaction(&row.txid).await {
            let (tx, txid) = Transaction::parse(&raw)?;
            if txid == row.txid {
                wallet
                    .store
                    .in_run(&run, || note_spends(wallet, &tx, &txid))?;
            }
        }
    }
    for rows in [
        &mut utxos,
        &mut pq_rows,
        &mut falcon_rows,
        &mut multisig_rows,
    ] {
        let mut spent = HashSet::new();
        for u in rows.iter() {
            if wallet.store.spent_above(&u.outpoint, read)? {
                spent.insert(u.outpoint);
            }
        }
        rows.retain(|u| !spent.contains(&u.outpoint));
    }
    // 2c. Layer 3 at sync (review YEW-REVIEW-4 M3): an own plain coin (YEC or PQ_OWNED) whose
    // creating transaction assigns it YED, or cannot be fetched and verified, is HELD: out of the
    // balance and of every selection, so it can neither burn YED nor block a send other coins
    // can fund. The broadcast gate checks again (`gate::confirm_provenance`).
    // 2b'. beta4: the mining rewards (coinbase outputs) become their own classes before the
    // provenance check and the fee reserve, so no ordinary path ever selects one.
    let mut prefetched = mark_coinbase(wallet, &run, client, &mut utxos, &flagged_coinbase).await?;
    prefetched.extend(mark_coinbase(wallet, &run, client, &mut pq_rows, &flagged_coinbase).await?);
    mark_coinbase(wallet, &run, client, &mut multisig_rows, &flagged_coinbase).await?;
    report.provenance_held = hold_unproven(
        wallet,
        &run,
        client,
        &mut utxos,
        progress.as_ref(),
        &prefetched,
    )
    .await?
        + hold_unproven(
            wallet,
            &run,
            client,
            &mut pq_rows,
            progress.as_ref(),
            &prefetched,
        )
        .await?;
    utxos.extend(falcon_rows);
    // the YED fee reserve only where YED is armed: elsewhere no YED operation can use it
    if yed_armed {
        coins::apply_fee_reserve(&mut utxos);
    }
    wallet.store.in_run(&run, || {
        for u in &utxos {
            if let Some(h) = script::p2pkh_hash(&u.script) {
                if own.contains(&h) {
                    wallet.store.insert_own_output(&u.outpoint, u.value, &h)?;
                    wallet.store.mark_used(&h)?;
                }
            }
        }
        for u in &pq_rows {
            if let Some(h) = crate::pq::pq_coin_of(&u.script).and_then(|id| own_pq.get(&id)) {
                wallet.store.insert_own_output(&u.outpoint, u.value, h)?;
                wallet.store.mark_used(h)?;
            }
        }
        Ok::<(), StoreError>(())
    })?;
    utxos.extend(pq_rows);
    // A server may name an outpoint twice; the first class stays.
    let mut listed: HashSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
    multisig_rows.retain(|u| listed.insert(u.outpoint));
    utxos.extend(multisig_rows);

    // Locks: a spending transaction seen confirmed keeps them, with its record, while its block can
    // be replaced ([`MINED_DEPTH`]); here the expired ones lapse (nExpiryHeight passed and the spend
    // never confirmed, in blocks the server had read).
    // Not while the history of an address that would show it is missing: of any, before the re-read
    // after the update; of a post-quantum one, from a server's refusal to the re-read that makes up
    // for it.
    // Nor before `expiry_wait`: the tip and what was read are the server's word alone.
    let (now, wait) = (crate::wallet::unix_secs(), expiry_wait(wallet)?);
    let state = wallet.store.meta(RECHECK)?.unwrap_or_default();
    let all_read =
        !report.pq_unindexed && !report.bonsai_unindexed && (scanned == 0 || state == "done");
    let p2pkh_read = scanned == 0 || !state.is_empty();
    let due = wallet.store.in_run(&run, || {
        let mut due = Vec::new();
        for (txid, raw, expiry) in wallet.store.pending_txs()? {
            let age = wallet.store.pending_age(&txid, now)?;
            if expiry != 0 && read > expiry && age >= wait {
                let of_multisig = |tx: &Transaction| {
                    (tx.vin.iter())
                        .any(|i| crate::multisig::script_sig_policy(&i.script_sig).is_some())
                };
                if multisig_refused
                    && Transaction::parse(&raw).is_ok_and(|(tx, _)| of_multisig(&tx))
                {
                    continue; // it may have confirmed: nobody could say
                }
                let shown =
                    || Transaction::parse(&raw).is_ok_and(|(tx, _)| p2pkh_only(&tx, &own, &own_pq));
                if all_read || p2pkh_read && shown() {
                    due.push(txid);
                }
            }
        }
        Ok::<_, WalletError>(due)
    })?;
    // A mined one ends by the same rule, once its block is [`MINED_DEPTH`] deep.
    let buried = wallet.store.in_run(&run, || {
        let mut buried = Vec::new();
        for (txid, expiry, height) in wallet.store.mined_txs()? {
            let age = wallet.store.pending_age(&txid, now)?;
            let row = wallet.store.history_row(&txid)?;
            if row.is_none_or(|r| r.pending || r.height != height) {
                // no row says it is in that block
                wallet.store.set_unmined(&txid)?;
            } else if read > expiry && age >= wait && read >= height.saturating_add(MINED_DEPTH) {
                buried.push(txid);
            }
        }
        Ok::<_, WalletError>(buried)
    })?;
    // Nor while this server has it: an earlier one may have left it out of a block that counts as
    // read. Then the next sync reads from there again.
    let mut read_again = u64::MAX;
    let mut expired = Vec::new();
    for txid in due {
        match client.place_of(&txid).await {
            Ok(None) => expired.push(txid),
            Ok(Some(h)) if h != 0 => read_again = read_again.min(h - 1),
            // in its mempool, or no answer: asked again by the next sync
            _ => {}
        }
    }
    wallet.store.in_run(&run, || {
        for txid in &buried {
            release_spent_by(wallet, txid)?;
            wallet.store.remove_mined_tx(txid)?;
        }
        for txid in &expired {
            release_spent_by(wallet, txid)?;
            wallet.store.remove_pending_tx(txid)?;
            if let Some(row) = wallet.store.history_row(txid)? {
                wallet.store.upsert_history(&HistoryRow {
                    pending: false,
                    height: 0,
                    yec_delta: 0,
                    yed_delta: 0,
                    verdict: "expired".into(),
                    label: "expired".into(),
                    labelled: true,
                    ..row
                })?;
            }
            report.locks_released += 1;
        }
        Ok::<(), WalletError>(())
    })?;

    // 4b. PENDING_TOKEN (`PreLock`): the outputs of the wallet's own still-unconfirmed
    // transactions that their payload marks as YED for own keys. In neither balance.
    let own_falcon = if falcon_on {
        wallet.own_falcon_holders()?
    } else {
        HashMap::new()
    };
    let present: HashSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
    for (txid, raw, _expiry) in wallet.store.pending_txs()? {
        let (tx, _) = match Transaction::parse(&raw) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for (n, cents) in
            coins::pre_lock_scripts(&tx, |s| Wallet::is_own_holder_script(s, &own, &own_falcon))
        {
            let outpoint = OutPoint { txid, n };
            if present.contains(&outpoint) {
                continue;
            }
            let script = tx.vout[n as usize].script_pubkey.clone();
            let address = crate::build::yed_transfer::holder_address(wallet.network, &script);
            utxos.push(Utxo {
                outpoint,
                address,
                script,
                value: tx.vout[n as usize].value,
                height: 0,
                class: UtxoClass::PendingToken,
                cents,
            });
        }
    }
    // 4c. Labels from GetTxInfo, and the price.
    if let Some(yb) = yellowback.as_mut() {
        report.labelled = label_history(wallet, &run, yb).await?;
        let p = yb.price(0).await?;
        report.price_micro_usd = if p.p_mint > 0 { Some(p.p_mint) } else { None };
        wallet.store.in_run(&run, || {
            wallet.store.set_meta(
                "price_micro_usd",
                &report.price_micro_usd.unwrap_or(0).to_string(),
            )?;
            // In-term IT-8: the claim price the vault warnings compare against `underwaterAt`.
            wallet
                .store
                .set_meta("claim_price_micro_usd", &p.p_claim.max(0).to_string())
        })?;
    }

    // 5. W4: the two-step rows, the own vaults, and the VAULT / CARRIER rows.
    report.mints_advanced = wallet
        .store
        .in_run(&run, || advance_mints(wallet, tip, read))?;
    let mut vt = None;
    if let Some(yb) = yellowback.as_mut() {
        let (n, terms) = refresh_vaults(wallet, &run, yb, tip, node_height).await?;
        report.vaults = n;
        vt = terms;
        if let Some(t) = vt.as_ref() {
            report.intents = refresh_intents(wallet, &run, yb, t, node_height).await?;
        }
    }
    let present: HashSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
    for v in wallet.store.vaults()? {
        let op = OutPoint {
            txid: v.txid,
            n: v.vout,
        };
        if !v.is_open() || present.contains(&op) {
            continue;
        }
        // The vault upgrade (U-23): the vault is the bare V template, which no address lists.
        let Some(t) = vt.as_ref() else { continue };
        // In-term IT-1: the V's own branch heights, as the last refresh checked them (0 = a store
        // migrated from schema v3 before its first refresh: the in-term mint's V is not
        // derivable without refHeight, so the row waits for GetVault).
        if v.owner_height == 0 || v.app_height == 0 {
            continue;
        }
        let vs = t.vault_script_at(&v.owner, v.owner_height, v.app_height)?;
        utxos.push(Utxo {
            outpoint: op,
            address: String::new(),
            script: vs,
            value: v.collateral_zat,
            height: v.mint_height,
            class: UtxoClass::Vault,
            cents: 0,
        });
    }
    for m in wallet.store.mints()? {
        if !m.state.holds_carrier() {
            continue;
        }
        let op = OutPoint {
            txid: m.carrier_txid,
            n: m.carrier_vout,
        };
        if present.contains(&op) {
            continue;
        }
        let key = match wallet.key_for_hash(&m.carrier_hash160)? {
            Some(k) => k,
            None => continue,
        };
        let redeem = script::carrier_script(&key.pubkey, &bundle::bundle_hash(&m.bundle))
            .map_err(|e| WalletError::Other(e.to_string()))?;
        let hash = keys::hash160(&redeem);
        utxos.push(Utxo {
            outpoint: op,
            address: keys::encode_p2sh(wallet.network, &hash),
            script: script::p2sh_script(&hash),
            value: CARRIER_VALUE,
            height: m.created_height,
            class: UtxoClass::Carrier,
            cents: 0,
        });
    }

    // A server that does not have the block it says it has read: nothing new counts as read.
    let height = read.saturating_sub(REORG_WINDOW);
    let read_block = match height {
        0 => Some(String::new()),
        _ => (client.block_hash(height).await.ok()).map(|h| format!("{height}:{}", keys::hex(&h))),
    };
    report.behind = reach.lowest.filter(|h| h.saturating_add(BEHIND) < tip);
    // How far this sync read, with the coins: all or none.
    let pq = !report.pq_unindexed;
    let want = if pq { "done" } else { "p2pkh" };
    wallet.store.in_run(&run, || {
        wallet.store.put_utxos(&utxos)?;
        report.utxos = utxos.len();
        // The has-held-YED marker (beta2 item 32): a token of this wallet, listed or pending, at any
        // of its keys (P2PKH, Falcon holder, vault owner) marks the wallet once and for good.
        if !tokens.is_empty()
            || !pq_tokens.is_empty()
            || utxos
                .iter()
                .any(|u| matches!(u.class, UtxoClass::Token | UtxoClass::PendingToken))
        {
            wallet.mark_held_yed()?;
        }

        let present: HashSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
        let spenders: HashSet<String> = recorded(wallet)?
            .iter()
            .map(|txid| format!("spent-by:{}", txid_hex(txid)))
            .collect();
        for l in wallet.store.locks()? {
            if !present.contains(&l.outpoint)
                && l.reason.starts_with("spent-by:")
                && !spenders.contains(&l.reason)
            {
                // The output is gone from the confirmed set, and its spend has no record: the lock
                // has nothing left to protect. While it is pending the output may be listed again, by
                // a server that is behind.
                wallet.store.unlock(&l.outpoint)?;
                report.locks_released += 1;
            }
        }

        // A multisig draft locks its coins until they are spent or no later block can hold it.
        for l in wallet.store.locks()? {
            if l.reason.starts_with(crate::multisig_send::LOCK_PREFIX)
                && !multisig_refused
                && (!present.contains(&l.outpoint) || read >= l.expiry_height)
            {
                wallet.store.unlock(&l.outpoint)?;
                report.locks_released += 1;
            }
        }
        for txid in &multisig_txs {
            let row = wallet.store.history_row(txid)?;
            if row.is_some_and(|r| !r.pending && r.yec_delta == 0 && r.label.is_empty()) {
                let label = "shared address";
                wallet
                    .store
                    .set_history_label(txid, 0, "", "", label, true)?;
            }
        }
        // The co-signer keys this sync asked for. One that was paid counts as handed out, so the
        // next sync watches the keys after it.
        if pq && !cosigners.is_empty() {
            wallet
                .store
                .set_meta(COSIGNERS_READ, &cosigners.len().to_string())?;
            crate::multisig_send::note_cosigner_use(wallet, |id| {
                Ok(wallet.store.has_own_output_at(&cosigner_pair(id))?)
            })?;
        }
        // After a refusal the blocks of this sync count as read, but not for these addresses: the
        // next answer is asked for from the birthday again.
        let account_read = if multisig_refused { "" } else { "1" };
        for a in &accounts {
            wallet
                .store
                .set_meta(&multisig_read_key(&a.policy_hash), account_read)?;
        }

        // review YEW-REVIEW-8 L2: a staged mint funding is locked to its row while the row is in a
        // carrier state; afterwards it is ordinary YEC again
        report.locks_released += crate::build::mint::release_staged_locks(wallet)? as usize;

        // The balances once the locks are settled: what the wallet can spend, not every confirmed
        // output (an own token a pending transaction spends is locked, and not counted).
        (report.yec, report.yed) = wallet.spendable_balances()?;

        // Only what the server had read counts as read (a later sync reads the rest).
        report.scanned = if let Some(block) = &read_block {
            wallet.store.set_meta(READ_BLOCK, block)?;
            read.min(read_again)
        } else {
            scanned
        };
        wallet
            .store
            .set_meta("scanned_height", &report.scanned.to_string())?;
        // The addresses this sync asked for: the coins below may have added some since.
        for (chain, i) in read_index.iter().enumerate() {
            wallet
                .store
                .set_meta(&format!("{READ_INDEX}{chain}"), &i.to_string())?;
        }
        wallet
            .store
            .set_meta("last_synced_height", &tip.to_string())?;
        let unread = report.pq_unindexed || report.bonsai_unindexed;
        wallet
            .store
            .set_meta(BONSAI_UNREAD, if unread { "1" } else { "" })?;
        if scanned == 0 || (state == "done" && !pq) {
            // read from the birthday just now, or the post-quantum part of this sync is missing
            wallet.store.set_meta(RECHECK, want)?;
        }
        Ok::<(), WalletError>(())
    })?;

    // 6. The one full re-read of the history, after everything above is saved: a failure leaves
    // this sync as it is and is tried again later.
    if scanned != 0 && state != "done" && state != want {
        report.history_unchecked = true;
        let now = crate::wallet::unix_secs();
        let wait = wallet.store.meta(RECHECK_WAIT)?.unwrap_or_default();
        let (failures, next) = wait
            .split_once(':')
            .and_then(|(f, n)| Some((f.parse::<u32>().ok()?, n.parse::<i64>().ok()?)))
            .unwrap_or((0, 0));
        if next <= now {
            let bonsai = !report.bonsai_unindexed;
            if recheck_history(
                wallet,
                &run,
                client,
                (pq, bonsai, !multisig_refused),
                tip,
                report.scanned,
            )
            .await
            .is_ok()
            {
                wallet.store.in_run(&run, || {
                    wallet.store.set_meta(RECHECK, want)?;
                    wallet.store.set_meta(RECHECK_WAIT, "")
                })?;
                report.history_unchecked = false;
                if let Some(yb) = yellowback.as_mut() {
                    // the rows found; one that fails here is labelled by the next sync
                    report.labelled += label_history(wallet, &run, yb).await.unwrap_or(0);
                }
            } else {
                let failures = failures.saturating_add(1);
                let wait = format!("{failures}:{}", now + check_backoff_secs(failures));
                wallet
                    .store
                    .in_run(&run, || wallet.store.set_meta(RECHECK_WAIT, &wait))?;
            }
        }
    }
    // Only the note: what the wallet concluded above about its own addresses stands.
    report.pq_unindexed |= multisig_refused;
    Ok(report)
}

/// Read the whole history again, birthday to `end`, for the own addresses (`pq`: and their
/// post-quantum forms, `bonsai`: the Bonsai one too; `multisig`: and the followed multisig
/// accounts), and correct the rows that differ. A sync before beta7 could count blocks as read that
/// its server had not read yet. Nothing is written until every address has answered for the whole
/// range, and then all of it at once, so no half-corrected amount is ever shown.
/// The server sees the requests of a first sync: the same addresses, from the same birthday.
async fn recheck_history(
    wallet: &Wallet,
    run: &str,
    client: &CompactClient,
    (pq, bonsai, multisig): (bool, bool, bool),
    tip: u64,
    end: u64,
) -> Result<(), WalletError> {
    let from = wallet.birthday()?.max(1);
    let mut asked: HashSet<String> = HashSet::new();
    if from > end {
        return Ok(());
    }
    loop {
        // The gap rule: a use found here, or by the list of coins, may bring more addresses.
        wallet.store.in_run(run, || wallet.ensure_gap())?;
        let own = wallet.own_hashes()?;
        let (_, own_pq) = plain_pq_keys(wallet)?;
        let mut addresses: Vec<String> = wallet
            .addresses()?
            .into_iter()
            .map(|a| a.address_s)
            .collect();
        if pq {
            addresses.extend(
                own_pq
                    .keys()
                    .filter(|id| bonsai || !is_bonsai(id))
                    .filter_map(|id| keys::encode_pq_yec(wallet.network, id)),
            );
        }
        if multisig {
            addresses.extend(multisig_addresses(wallet)?.into_iter().map(|a| a.address));
        }
        addresses.retain(|a| asked.insert(a.clone()));
        if addresses.is_empty() {
            break;
        }
        for batch in addresses.chunks(CHECK_CONCURRENCY) {
            let answers = join_all(
                batch
                    .iter()
                    .map(|a| {
                        let mut c = client.clone();
                        let (own, own_pq) = (&own, &own_pq);
                        let of_pq = keys::parse_pq_yec_address(wallet.network, a).is_ok()
                            || keys::parse_pq_multisig_address(wallet.network, a).is_ok();
                        async move {
                            let each = c.taddress_txs_each(a, from, end, |txs| {
                                collect(wallet, run, of_pq, end, txs, own, own_pq).map(|_| ())
                            });
                            within(RECHECK_TIMEOUT, each).await
                        }
                    })
                    .collect(),
            )
            .await;
            for answer in answers {
                let read = answer
                    .ok_or_else(|| WalletError::Other("history re-read: timeout".into()))??;
                if covered(read, tip) < end {
                    return Err(WalletError::Other(
                        "history re-read: the server is behind".into(),
                    ));
                }
            }
        }
    }

    let rows: HashMap<[u8; 32], HistoryRow> = wallet
        .store
        .history()?
        .into_iter()
        .map(|r| (r.txid, r))
        .collect();
    // Every own address was asked for the whole range: a row not found is not on the chain.
    let pq = pq && bonsai;
    let window = (pq && multisig).then_some(from..=end);
    save_history(wallet, run, pq, tip, &rows, window)
}

/// The followed multisig account at `address`.
struct MultisigAddress {
    policy_hash: [u8; 32],
    address: String,
    birthday: u64,
}

fn multisig_addresses(wallet: &Wallet) -> Result<Vec<MultisigAddress>, WalletError> {
    Ok((wallet.store.multisig_accounts()?.into_iter())
        .map(|a| MultisigAddress {
            address: keys::encode_pq_multisig(wallet.network, &a.policy_hash),
            policy_hash: a.policy_hash,
            birthday: a.birthday,
        })
        .collect())
}

/// Which question about coins a stored coin belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listed {
    Ecc,
    Pq,
    Multisig,
}

impl Listed {
    /// Bonsai (scheme 3) coins are asked with the post-quantum addresses (`pq_coin_of`).
    fn of(script: &[u8]) -> Listed {
        if crate::pq::pq_coin_of(script).is_some() {
            Listed::Pq
        } else if script::pq_multisig_hash(script).is_some() {
            Listed::Multisig
        } else {
            Listed::Ecc
        }
    }
}

/// The stored coins from blocks above `read`, the height a list of coins covers: the list says
/// nothing about them. Only those whose transaction is confirmed, by the height it has now.
fn unread_coins(
    wallet: &Wallet,
    listed: &[crate::net::compact::Utxo],
    read: u64,
    question: Listed,
) -> Result<Vec<crate::net::compact::Utxo>, WalletError> {
    let mut kept = Vec::new();
    for u in wallet.store.utxos()? {
        let from_list = !matches!(
            u.class,
            UtxoClass::PendingToken
                | UtxoClass::Vault
                | UtxoClass::Carrier
                | UtxoClass::UnknownP2sh
                | UtxoClass::Foreign
        );
        let Some(height) = confirmed_height(wallet, &u.outpoint.txid)?.filter(|h| *h > read) else {
            continue;
        };
        if !from_list
            || Listed::of(&u.script) != question
            || listed
                .iter()
                .any(|l| (l.txid, l.index) == (u.outpoint.txid, u.outpoint.n))
        {
            continue;
        }
        kept.push(crate::net::compact::Utxo {
            address: u.address,
            txid: u.outpoint.txid,
            index: u.outpoint.n,
            script: u.script,
            value_zat: u.value,
            height,
            // the only multisig coin that is held is a mining reward
            coinbase: matches!(u.class, UtxoClass::Coinbase | UtxoClass::PqCoinbase)
                || question == Listed::Multisig && u.class == UtxoClass::Held,
        });
    }
    Ok(kept)
}

/// Take in a part of one address's history: mark the own addresses used, and keep each transaction
/// once in the wallet file (`found_txs`), without what its row does not need. Nothing the user sees
/// changes. `of_pq`: the address is a post-quantum one. A transaction above `to`, the last block
/// asked for, is made up and left out. Returns whether an address was newly marked used.
fn collect(
    wallet: &Wallet,
    run: &str,
    of_pq: bool,
    to: u64,
    txs: Vec<crate::net::compact::RawTx>,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Result<bool, WalletError> {
    // First, and whatever becomes of this run: no signature of a Bonsai key is seen and forgotten.
    note_bonsai_signatures(wallet, &txs)?;
    wallet.store.in_run(run, || {
        let mut newly_used = false;
        for raw in txs {
            if raw.height > to && raw.height != u64::MAX {
                continue;
            }
            let (mut tx, txid) = Transaction::parse(&raw.data)?;
            if !of_pq {
                wallet.store.insert_p2pkh_listed(&txid)?;
            }
            // Also for one already found: the own addresses may be more by now.
            newly_used |= mark_own_use(wallet, &tx, own, own_pq)?;
            if wallet.store.is_found(&txid)? {
                continue;
            }
            for i in &mut tx.vin {
                i.script_sig = Vec::new();
            }
            for o in &mut tx.vout {
                // Another address may turn out to be an own one.
                let address = script::p2pkh_hash(&o.script_pubkey).is_some()
                    || crate::pq::pq_coin_of(&o.script_pubkey).is_some()
                    || script::pq_multisig_hash(&o.script_pubkey).is_some();
                if !address {
                    o.script_pubkey
                        .truncate(usize::from(script::is_op_return(&o.script_pubkey)));
                }
            }
            // Only the transparent part serializes, and only as v4; the txid is kept beside it.
            let kept = Transaction {
                vin: tx.vin,
                vout: tx.vout,
                ..Transaction::new_v4()
            };
            let shielded = tx.shielded.any();
            wallet
                .store
                .insert_found(&txid, raw.height, shielded, &kept.serialize()?)?;
        }
        Ok(newly_used)
    })
}

/// Count the Bonsai signatures of own keys in `txs`, whatever their height, the index's or the
/// order they come in ([`Wallet::note_bonsai_signatures`]). A signature is checked when its coin is
/// in a transaction of this answer or of this run; if not, it counts unchecked. Only transactions
/// that can hold such a signature are parsed here and kept, one at a time otherwise.
fn note_bonsai_signatures(
    wallet: &Wallet,
    txs: &[crate::net::compact::RawTx],
) -> Result<(), WalletError> {
    let Some(least) = crate::pq::plain_sig_pushes_size(crate::pq::SCHEME_BONSAI) else {
        return Ok(());
    };
    if wallet.network == params::Network::Mainnet {
        return Ok(());
    }
    let signs = |i: &TxIn| i.script_sig.len() >= least;
    let mut signed: Vec<(Transaction, [u8; 32])> = Vec::new();
    for raw in txs.iter().filter(|r| r.data.len() > least) {
        let (tx, txid) = Transaction::parse(&raw.data)?;
        if tx.vin.iter().any(signs) {
            signed.push((tx, txid));
        }
    }
    if signed.is_empty() {
        return Ok(());
    }
    // the coins these inputs spend, as far as this answer has their transactions
    let spent = signed.iter().flat_map(|(t, _)| &t.vin).filter(|i| signs(i));
    let mut values: HashMap<OutPoint, Option<i64>> = spent.map(|i| (i.prevout, None)).collect();
    for raw in txs {
        let (tx, txid) = Transaction::parse(&raw.data)?;
        for (coin, value) in values.iter_mut().filter(|(c, _)| c.txid == txid) {
            *value = tx.vout.get(coin.n as usize).map(|o| o.value);
        }
    }
    let amount_of = |coin: &OutPoint| -> Option<i64> {
        if let Some(Some(value)) = values.get(coin) {
            return Some(*value);
        }
        let kept = wallet.store.found_tx(&coin.txid).ok()??;
        let (tx, _) = Transaction::parse(&kept).ok()?;
        tx.vout.get(coin.n as usize).map(|o| o.value)
    };
    let refs: Vec<(&Transaction, [u8; 32])> = signed.iter().map(|(t, id)| (t, *id)).collect();
    wallet.note_bonsai_signatures(&refs, &amount_of)
}

/// Run `f` on every transaction found, one in memory at a time.
fn each_found(
    wallet: &Wallet,
    mut f: impl FnMut(&Transaction, &[u8; 32], u64) -> Result<(), WalletError>,
) -> Result<(), WalletError> {
    let mut id = 0;
    while let Some(row) = wallet.store.next_found(id)? {
        let (mut tx, _) = Transaction::parse(&row.tx)?;
        // that it has a shielded part is all a row needs of it
        tx.shielded.spends = usize::from(row.shielded);
        f(&tx, &row.txid, row.height)?;
        id = row.id;
    }
    Ok(())
}

/// Save the rows of all found transactions, all or none, once every own address is known. A row
/// that is already in `known` with the same height and amount is left alone. A confirmed row in
/// `window` that was not found again is pending again, and so is one too far above `tip`
/// ([`AHEAD`]); without post-quantum answers (`pq`) only one that a P2PKH address would show.
/// Empties the table.
fn save_history(
    wallet: &Wallet,
    run: &str,
    pq: bool,
    tip: u64,
    known: &HashMap<[u8; 32], HistoryRow>,
    window: Option<std::ops::RangeInclusive<u64>>,
) -> Result<(), WalletError> {
    let own = wallet.own_hashes()?;
    let (_, own_pq) = plain_pq_keys(wallet)?;
    wallet.store.in_run(run, || {
        // Every own output first: a spend's amount needs the outputs it spends.
        each_found(wallet, |tx, txid, _| {
            own_outputs(wallet, tx, txid, &own, &own_pq)
        })?;
        each_found(wallet, |tx, txid, height| {
            let delta = yec_delta(wallet, tx, &own, &own_pq)?;
            if known
                .get(txid)
                .is_some_and(|r| !r.pending && r.height == height && r.yec_delta == delta)
            {
                wallet.store.set_mined(txid, height)?;
                // an earlier build did not keep them
                return note_spends(wallet, tx, txid);
            }
            record_transaction(wallet, tx, txid, height, &own, &own_pq)?;
            Ok(())
        })?;
        for row in wallet.store.history()? {
            let left = window.as_ref().is_some_and(|w| w.contains(&row.height))
                && !wallet.store.is_found(&row.txid)?;
            if !row.pending
                && (left || row.height > tip.saturating_add(AHEAD))
                && (pq || wallet.store.is_p2pkh_listed(&row.txid)?)
            {
                // its record, kept with its locks, is pending again
                wallet.store.set_unmined(&row.txid)?;
                wallet.store.upsert_history(&HistoryRow {
                    height: 0,
                    pending: true,
                    ..row
                })?;
            }
        }
        Ok(wallet.store.clear_found()?)
    })
}

/// Step 2c's bounds (review YEW-REVIEW-5 L1): at most this many `GetTransaction` calls at once,
const CHECK_CONCURRENCY: usize = 4;
/// each given this long,
const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// and a creating transaction that could not be fetched is asked for again only after
/// `CHECK_BACKOFF_SECS × 2^(failures − 1)`, at most [`CHECK_BACKOFF_MAX_SECS`] (the coin stays held
/// meanwhile); [`Wallet::reset_provenance_backoff`] (a server change) clears it.
const CHECK_BACKOFF_SECS: i64 = 60;
/// The longest wait between two attempts.
const CHECK_BACKOFF_MAX_SECS: i64 = 86_400;

/// The wait after `failures` failed fetches of one creating transaction.
pub(crate) fn check_backoff_secs(failures: u32) -> i64 {
    CHECK_BACKOFF_SECS
        .saturating_mul(1i64 << failures.saturating_sub(1).min(20))
        .min(CHECK_BACKOFF_MAX_SECS)
}

/// Whether the creating transaction `id` may be asked for at `now` (no failure recorded, or its
/// wait is over).
pub(crate) fn is_due(backoff: &HashMap<[u8; 32], (u32, i64)>, id: &[u8; 32], now: i64) -> bool {
    backoff.get(id).is_none_or(|(_, next)| *next <= now)
}

/// Record one fetch of `id`: a verified answer clears its retry state, a failure doubles the wait.
pub(crate) fn note_fetch(
    backoff: &mut HashMap<[u8; 32], (u32, i64)>,
    id: &[u8; 32],
    ok: bool,
    now: i64,
) {
    if ok {
        backoff.remove(id);
    } else {
        let failures = backoff.get(id).map_or(0, |(f, _)| *f) + 1;
        backoff.insert(*id, (failures, now + check_backoff_secs(failures)));
    }
}

/// Poll every future to completion together (no runtime needed: the browser has none of
/// tokio's); the outputs in order.
async fn join_all<F: std::future::Future>(futs: Vec<F>) -> Vec<F::Output> {
    let mut futs: Vec<std::pin::Pin<Box<F>>> = futs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, o) in futs.iter_mut().zip(out.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => *o = Some(v),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().map(|o| o.expect("ready")).collect()
}

/// `f`, or `None` once `d` has passed.
async fn within<F: std::future::Future>(d: std::time::Duration, f: F) -> Option<F::Output> {
    use std::future::Future as _;
    let mut f = Box::pin(f);
    let mut t = Box::pin(crate::net::yellowback::pause(d));
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(v));
        }
        if t.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::task::Poll::Pending
    })
    .await
}

/// One creating transaction's bytes from the server: `None` on an error, a transaction the
/// server does not know, or no answer within [`CHECK_TIMEOUT`].
pub(crate) async fn fetch_parent(mut client: CompactClient, id: [u8; 32]) -> Option<Vec<u8>> {
    match within(CHECK_TIMEOUT, client.get_transaction(&id)).await {
        Some(Ok(Some((bytes, _)))) => Some(bytes),
        _ => None,
    }
}

/// True when `tx` is a coinbase: exactly one input, with the null prevout (all-zero txid,
/// index `0xffffffff`), as `CTransaction::IsCoinBase`.
pub(crate) fn is_coinbase_tx(tx: &Transaction) -> bool {
    tx.vin.len() == 1 && tx.vin[0].prevout.txid == [0u8; 32] && tx.vin[0].prevout.n == u32::MAX
}

/// Step 2b' (beta4): give every own `YEC` / `PQ_OWNED` row that is a coinbase output its class,
/// [`UtxoClass::Coinbase`] / [`UtxoClass::PqCoinbase`] ([`coins::coinbase_class`]). The server's
/// flag (`flagged`) decides when it is set; otherwise the stored answer for the txid; otherwise
/// the creating transaction is fetched once ([`CHECK_CONCURRENCY`] at a time, each bounded by
/// [`CHECK_TIMEOUT`]) and its first input read, so a server without the flag (an older
/// lightwalletd, or an index such as ycash-infra's yindex that does not fill it) costs one
/// `GetTransaction` per new transaction, once. The answer is stored for good (a txid's
/// coinbase-ness never changes). A row whose transaction cannot be fetched or does not match
/// its txid is `HELD` for this sync: it is not offered until the wallet knows. A `PQ_MULTISIG`
/// row is read the same way and is `HELD` when it is a reward. Returns the fetched transactions,
/// verified by txid, for step 2c to reuse.
async fn mark_coinbase(
    wallet: &Wallet,
    run: &str,
    client: &mut CompactClient,
    rows: &mut [Utxo],
    flagged: &HashSet<OutPoint>,
) -> Result<HashMap<[u8; 32], Vec<u8>>, WalletError> {
    let mut known: HashMap<[u8; 32], bool> = HashMap::new();
    let mut want: Vec<[u8; 32]> = Vec::new();
    for u in rows.iter() {
        if !matches!(
            u.class,
            UtxoClass::Yec | UtxoClass::PqOwned | UtxoClass::PqMultisig
        ) {
            continue;
        }
        let id = u.outpoint.txid;
        if flagged.contains(&u.outpoint) {
            if known.insert(id, true) != Some(true) {
                wallet
                    .store
                    .in_run(run, || wallet.store.set_tx_coinbase(&id, true))?;
            }
            continue;
        }
        if known.contains_key(&id) || want.contains(&id) {
            continue;
        }
        match wallet.store.tx_coinbase(&id)? {
            Some(v) => {
                known.insert(id, v);
            }
            None => want.push(id),
        }
    }
    let mut fetched: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    for chunk in want.chunks(CHECK_CONCURRENCY) {
        let got = join_all(
            chunk
                .iter()
                .map(|id| fetch_parent(client.clone(), *id))
                .collect(),
        )
        .await;
        for (id, bytes) in chunk.iter().zip(got) {
            let Some(raw) = bytes else { continue };
            let Ok((tx, txid)) = Transaction::parse(&raw) else {
                continue;
            };
            if txid != *id {
                continue;
            }
            let cb = is_coinbase_tx(&tx);
            wallet
                .store
                .in_run(run, || wallet.store.set_tx_coinbase(id, cb))?;
            known.insert(*id, cb);
            fetched.insert(*id, raw);
        }
    }
    for u in rows.iter_mut() {
        if !matches!(
            u.class,
            UtxoClass::Yec | UtxoClass::PqOwned | UtxoClass::PqMultisig
        ) {
            continue;
        }
        match known.get(&u.outpoint.txid) {
            // a multisig spend always has a transparent output, so no path spends such a reward
            Some(true) if u.class == UtxoClass::PqMultisig => u.class = UtxoClass::Held,
            Some(true) => u.class = coins::coinbase_class(u.class),
            Some(false) => {}
            None => u.class = UtxoClass::Held,
        }
    }
    Ok(fetched)
}

/// Step 2c: classify `HELD` every row of class `YEC` or `PQ_OWNED` that layer 3 does not prove
/// plain YEC ([`gate::output_provenance`]). A verdict reached on bytes whose txid matches the
/// outpoint is final and stored (the bytes are the transaction); a fetch error or a server that
/// returns other bytes holds the coin, and it is asked for again after a growing wait
/// ([`check_backoff_secs`]). The fetches run [`CHECK_CONCURRENCY`] at a time, each bounded by
/// [`CHECK_TIMEOUT`], and report `(fetched, to_fetch)` to `progress` (review YEW-REVIEW-5 L1).
/// Returns how many rows are held.
async fn hold_unproven(
    wallet: &Wallet,
    run: &str,
    client: &mut CompactClient,
    rows: &mut [Utxo],
    progress: Option<&CheckProgress>,
    prefetched: &HashMap<[u8; 32], Vec<u8>>,
) -> Result<usize, WalletError> {
    let now = crate::wallet::unix_secs();
    let mut backoff = wallet.provenance_backoff();
    let mut verdicts: HashMap<OutPoint, bool> = HashMap::new();
    // a coin held because its creating transaction assigns it YED (yew#38 review)
    let mut carries_yed = false;
    // the creating transactions to ask for (distinct, in row order), the rest decided already
    let mut want: Vec<[u8; 32]> = Vec::new();
    for u in rows.iter() {
        if !matches!(u.class, UtxoClass::Yec | UtxoClass::PqOwned) {
            continue;
        }
        if let Some(v) = wallet
            .store
            .provenance(&u.outpoint, gate::PROVENANCE_CLASSIFIER)?
        {
            carries_yed |= stored_verdict_carries_yed(&v);
            verdicts.insert(u.outpoint, v.is_empty());
            continue;
        }
        let id = u.outpoint.txid;
        if is_due(&backoff, &id, now) && !want.contains(&id) && !prefetched.contains_key(&id) {
            want.push(id);
        }
    }
    // the transactions [`mark_coinbase`] fetched already (verified by txid there)
    let mut fetched: HashMap<[u8; 32], Option<Vec<u8>>> = prefetched
        .iter()
        .map(|(id, raw)| (*id, Some(raw.clone())))
        .collect();
    let total = want.len();
    for chunk in want.chunks(CHECK_CONCURRENCY) {
        let got = join_all(
            chunk
                .iter()
                .map(|id| fetch_parent(client.clone(), *id))
                .collect(),
        )
        .await;
        for (id, bytes) in chunk.iter().zip(got) {
            let ok = bytes
                .as_deref()
                .and_then(|r| Transaction::parse(r).ok())
                .is_some_and(|(_, txid)| txid == *id);
            note_fetch(&mut backoff, id, ok, now);
            fetched.insert(*id, bytes);
        }
        if let Some(p) = progress {
            p(fetched.len(), total);
        }
    }
    wallet.store.in_run(run, || {
        wallet.set_provenance_backoff(&backoff)?;
        for u in rows.iter() {
            if !matches!(u.class, UtxoClass::Yec | UtxoClass::PqOwned)
                || verdicts.contains_key(&u.outpoint)
            {
                continue;
            }
            let id = u.outpoint.txid;
            // not due (backing off): held for this sync, not fetched
            let raw = fetched.get(&id).and_then(|r| r.as_deref());
            let verdict = gate::output_provenance(&u.outpoint, raw, None);
            carries_yed |= matches!(verdict, Err(gate::GateError::InputCarriesYed { .. }));
            let is_final = raw
                .and_then(|r| Transaction::parse(r).ok())
                .is_some_and(|(_, txid)| txid == id);
            if is_final {
                let why = verdict
                    .as_ref()
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                wallet
                    .store
                    .set_provenance(&u.outpoint, &why, gate::PROVENANCE_CLASSIFIER)?;
            }
            // review YEW-REVIEW-4 L2: the listed value and script must be the creating transaction's
            // (a listing that differs holds the coin for this sync, not finally: the parent's own
            // verdict above is what is stored)
            let listed = TxOut {
                value: u.value,
                script_pubkey: u.script.clone(),
            };
            let verdict =
                verdict.and_then(|()| gate::output_provenance(&u.outpoint, raw, Some(&listed)));
            verdicts.insert(u.outpoint, verdict.is_ok());
        }
        // yew#38 review: a coin that layer 3 holds because it carries YED is YED this wallet holds,
        // so it sets the has-held-YED marker as a listed token does (beta2 item 32)
        if carries_yed {
            wallet.mark_held_yed()?;
        }
        Ok::<(), WalletError>(())
    })?;
    Ok(hold_by_provenance(rows, |op| {
        verdicts.get(op).copied().unwrap_or(false)
    }))
}

/// A verdict [`hold_unproven`] stored (`gate::GateError` text, empty for plain YEC) is
/// `InputCarriesYed`: the coin's creating transaction assigns it YED. The stored text is the
/// error's display, so a verdict from an earlier build marks the wallet too.
pub(crate) fn stored_verdict_carries_yed(why: &str) -> bool {
    why.starts_with("gate: input ") && why.contains(" carries YED (the ")
}

/// The pure half of step 2c: every `YEC` / `PQ_OWNED` row that `proven` does not prove plain YEC
/// becomes `HELD` (no other class is touched). Returns the count.
pub(crate) fn hold_by_provenance(rows: &mut [Utxo], proven: impl Fn(&OutPoint) -> bool) -> usize {
    let mut held = 0;
    for u in rows.iter_mut() {
        if matches!(u.class, UtxoClass::Yec | UtxoClass::PqOwned) && !proven(&u.outpoint) {
            u.class = UtxoClass::Held;
            u.cents = 0;
            held += 1;
        }
    }
    held
}

/// The wallet's own post-quantum key ids with the key hash each is paired with: the Falcon
/// holders given (`falcon`, empty before TOK-PQ is announced), the SLH-DSA
/// vault owners of the external keys (`Wallet::own_pq_owners`), and on the test networks their
/// Bonsai keys (`Wallet::own_bonsai_keys`).
fn own_pq_keys(
    wallet: &Wallet,
    falcon: &HashMap<crate::pq::PqKeyId, crate::store::AddressRow>,
) -> Result<HashMap<crate::pq::PqKeyId, [u8; 20]>, WalletError> {
    let mut m: HashMap<crate::pq::PqKeyId, [u8; 20]> =
        falcon.iter().map(|(id, r)| (*id, r.hash160)).collect();
    m.extend(wallet.own_pq_owners()?);
    if wallet.network != params::Network::Mainnet {
        let paired: HashMap<u32, [u8; 20]> = wallet
            .addresses()?
            .into_iter()
            .filter(|r| r.hd_chain() == Some(keys::Chain::External))
            .map(|r| (r.index, r.hash160))
            .collect();
        let bonsai = wallet.own_bonsai_keys()?.into_iter();
        m.extend(bonsai.filter_map(|(id, index)| Some((id, *paired.get(&index)?))));
    }
    Ok(m)
}

fn is_bonsai(id: &crate::pq::PqKeyId) -> bool {
    id.scheme == crate::pq::SCHEME_BONSAI
}

/// An index that read up to `read` is as good as at the tip. One that does not say is taken to be.
fn level(read: Option<u64>, tip: u64) -> bool {
    read.is_none_or(|h| h.saturating_add(BEHIND) >= tip)
}

/// The confirmed transactions of one Bonsai address that carry a signature of its key, each once
/// and with those inputs only: one in the blocks read again makes the sync read the key's whole
/// history. (The count itself is [`Wallet::note_bonsai_signatures`]'s, in `collect`.)
#[derive(Default)]
struct BonsaiSpends {
    seen: HashSet<[u8; 32]>,
    txs: Vec<Transaction>,
}

impl BonsaiSpends {
    fn note(
        &mut self,
        txs: &[crate::net::compact::RawTx],
        id: &crate::pq::PqKeyId,
        tip: u64,
    ) -> Result<(), WalletError> {
        for raw in txs.iter().filter(|r| (1..=tip).contains(&r.height)) {
            let (tx, txid) = Transaction::parse(&raw.data)?;
            let signed = |i: &TxIn| {
                crate::pq::parse_pqpkh_script_sig(&i.script_sig)
                    .is_some_and(|(_, pk)| crate::pq::PqKeyId::of(id.scheme, &pk) == *id)
            };
            let vin: Vec<TxIn> = tx.vin.into_iter().filter(signed).collect();
            if !vin.is_empty() && self.seen.insert(txid) {
                self.txs.push(Transaction {
                    vin,
                    ..Transaction::new_v4()
                });
            }
        }
        Ok(())
    }
}

/// Falcon (TOK-PQ) is announced as far as this wallet knows: mainnet and testnet compile it in
/// (from the first block), regtest takes the server's terms.
fn falcon_announced(wallet: &Wallet) -> bool {
    let t = wallet.pq_terms();
    t.falcon_active || t.falcon_height.is_some()
}

/// W-P1: the own post-quantum keys whose plain YEC the sync looks up through the stock taddr
/// methods (`GetTaddressTxids`, `GetAddressUtxos` on the `sq…`/`tq…`/`rq…` form; lightwalletd-dd
/// q/pqaddr serves `TX_PQPKH` there, in CompactTxStreamer), **with or without the Yellowback
/// service**: a network without the YED module still has post-quantum YEC. The Falcon keys once
/// Falcon is announced ([`falcon_announced`]; returned first, the YED steps use them too) and the
/// SLH-DSA keys (the vault owners, `sqs…`/`tqs…`/`rqs…`) always; with the Falcon keys the watched
/// multisig co-signer keys, whose own addresses hold plain YEC only. YED at them is only ever
/// learnt through `GetAddressTokens` (4a); without the service nothing there is a token, an
/// output of exactly `TOKEN_VALUE` is HELD (`coins::classify_pq_listed`) and layer 3 (2c) holds
/// any other a YED payload names.
#[allow(clippy::type_complexity)]
fn plain_pq_keys(
    wallet: &Wallet,
) -> Result<
    (
        HashMap<crate::pq::PqKeyId, crate::store::AddressRow>,
        HashMap<crate::pq::PqKeyId, [u8; 20]>,
    ),
    WalletError,
> {
    let own_falcon = if falcon_announced(wallet) {
        wallet.own_falcon_holders()?
    } else {
        HashMap::new()
    };
    let mut own_pq = own_pq_keys(wallet, &own_falcon)?;
    if falcon_announced(wallet) {
        for (_, id) in crate::multisig_send::watched_cosigner_keys(wallet)? {
            own_pq.insert(id, cosigner_pair(&id));
        }
    }
    Ok((own_falcon, own_pq))
}

/// What stands for the paired key hash of a multisig co-signer key, which has none: the hash of
/// its own key hash. No address of the wallet has it, so nothing is marked used by it.
fn cosigner_pair(id: &crate::pq::PqKeyId) -> [u8; 20] {
    keys::hash160(&id.hash)
}

/// The `sqf…` addresses of the watched co-signer keys with their indexes
/// (`multisig_send::watched_cosigner_keys`), once Falcon is announced.
fn cosigner_addresses(wallet: &Wallet) -> Result<Vec<(u32, String)>, WalletError> {
    if !falcon_announced(wallet) {
        return Ok(Vec::new());
    }
    Ok(crate::multisig_send::watched_cosigner_keys(wallet)?
        .into_iter()
        .filter_map(|(key, id)| Some((key.index(), keys::encode_pq_yec(wallet.network, &id)?)))
        .collect())
}

/// The server refused a post-quantum address in a taddr method: a lightwalletd before q/pqaddr
/// answers `INVALID_ARGUMENT`, or, as the yodl baseline does (`checkTaddress`: a plain Go error),
/// `UNKNOWN` "Invalid address". The sync goes on without the PQ lookups.
fn pq_refused(e: &NetError) -> bool {
    matches!(e, NetError::Status(s) if s.code() == tonic::Code::InvalidArgument
        || (s.code() == tonic::Code::Unknown && s.message().trim() == "Invalid address"))
}

/// The height a transaction was seen confirmed at, if the history scan saw it.
fn confirmed_height(wallet: &Wallet, txid: &[u8; 32]) -> Result<Option<u64>, WalletError> {
    Ok(wallet
        .store
        .history_row(txid)?
        .filter(|r| !r.pending && r.height > 0)
        .map(|r| r.height))
}

/// Advance every in-flight two-step row (plan §5.3) from what the history scan saw at `tip`. `read`
/// is the height the history was read to: a transaction counts as expired only once its last block
/// was read and its pending record is gone. Returns `(id, new state)` for the rows that moved.
pub fn advance_mints(
    wallet: &Wallet,
    tip: u64,
    read: u64,
) -> Result<Vec<(i64, MintState)>, WalletError> {
    let mut moved = Vec::new();
    let waiting: HashSet<[u8; 32]> = (wallet.store.pending_txs()?.iter())
        .map(|(txid, _, _)| *txid)
        .collect();
    let expired =
        |m: &MintRow, txid: &[u8; 32]| read > m.expiry_height as u64 && !waiting.contains(txid);
    for m in wallet.store.mints()? {
        if !m.state.in_flight() && m.state != MintState::Failed {
            continue;
        }
        let next: Option<(MintState, String)> = match m.state {
            MintState::CarrierSent => {
                if confirmed_height(wallet, &m.carrier_txid)?.is_some() {
                    Some((MintState::CarrierConfirmed, String::new()))
                } else if expired(&m, &m.carrier_txid) {
                    Some((
                        MintState::Failed,
                        format!("carrier {} expired unconfirmed", txid_hex(&m.carrier_txid)),
                    ))
                } else {
                    None
                }
            }
            MintState::CarrierConfirmed => {
                if window_open(tip, m.expiry_height) {
                    None
                } else {
                    Some((
                        MintState::Lapsed,
                        format!(
                            "window closed at {} without the main transaction",
                            m.expiry_height
                        ),
                    ))
                }
            }
            // Lapsed too: the main transaction may be found later than its last block
            MintState::MainSent | MintState::Lapsed => {
                if let Some(h) = confirmed_height(wallet, &m.main_txid)? {
                    let verdict = wallet
                        .store
                        .history_row(&m.main_txid)?
                        .map(|r| r.verdict)
                        .unwrap_or_default();
                    Some((
                        MintState::Done,
                        format!(
                            "confirmed at {h}{}",
                            if verdict.is_empty() {
                                String::new()
                            } else {
                                format!(", verdict {verdict}")
                            }
                        ),
                    ))
                } else if m.state == MintState::MainSent && expired(&m, &m.main_txid) {
                    Some((
                        MintState::Lapsed,
                        format!(
                            "main transaction {} expired unconfirmed",
                            txid_hex(&m.main_txid)
                        ),
                    ))
                } else {
                    None
                }
            }
            MintState::SweepSent => {
                if confirmed_height(wallet, &m.sweep_txid)?.is_some() {
                    Some((MintState::Swept, String::new()))
                } else if wallet
                    .store
                    .pending_txs()?
                    .iter()
                    .all(|(t, _, _)| *t != m.sweep_txid)
                {
                    // The sweep expired (its pending record lapsed): the carrier is back.
                    Some((MintState::Lapsed, "sweep expired unconfirmed".into()))
                } else {
                    None
                }
            }
            // The carrier was found later than its last block: it is on the chain, and held.
            MintState::Failed => confirmed_height(wallet, &m.carrier_txid)?
                .map(|h| (MintState::Lapsed, format!("carrier confirmed at {h}"))),
            MintState::Done | MintState::Swept => None,
        };
        if let Some((state, note)) = next {
            let note = if note.is_empty() {
                m.note.clone()
            } else {
                note
            };
            wallet
                .store
                .set_mint_state(m.id, state, None, None, &note)?;
            moved.push((m.id, state));
        }
    }
    Ok(moved)
}

/// Refresh the own vaults from `GetVault`: every mint row's main transaction and every
/// history row labelled `mint`, kept when the owner key is ours and its script terms follow
/// the network's rules (`terms::check_vault`, and since the vault upgrade the V script the node
/// reports, `terms::check_vault_script`). A vault an attestor cancel re-created at a new
/// outpoint (U-24: the node keys it there and forgets the old one) is found again through
/// `ListVaultOutputs` by its owner key. The owner's RED-5 residual intent of a `CLAIMING` vault
/// is recorded for release ([`refresh_intents`]). A vault not found is `GONE` only when the node, at
/// `node_height`, is not below the height the vault was last found at (`updated_height`). Every own
/// row is asked for again in every sync, whatever its status: no one answer hides a vault for good.
/// Returns the rows written and the vault terms (`None` when the server reports no usable YED
/// attestor set and the wallet has no vault).
pub async fn refresh_vaults(
    wallet: &Wallet,
    run: &str,
    yb: &mut YellowbackClient,
    tip: u64,
    node_height: u64,
) -> Result<(usize, Option<terms::VaultTerms>), WalletError> {
    // A node that does not say its height: the tip, for what it has; nothing, for what it has not.
    let asked_at = if node_height == 0 { tip } else { node_height };
    let info = yb.info().await.map_err(WalletError::from);
    let terms = info.and_then(|info| {
        wallet.store.in_run(run, || {
            // kept also when the terms are refused
            Ok::<_, WalletError>(crate::build::mint::vault_terms_of(wallet, &info))
        })?
    });
    let vt = match terms {
        Ok(t) => t,
        Err(e) => {
            if wallet
                .store
                .vaults()?
                .iter()
                .any(|v| v.is_open() || v.status == "CLAIMING")
                || wallet.store.intents()?.iter().any(|i| i.state.open())
            {
                return Err(e);
            }
            return Ok((0, None));
        }
    };
    // Own vaults are recognised by their post-quantum owner (quantum spec §1): the owner paired
    // with each own external key (`Wallet::pq_owner_key`), mapped to that key's hash.
    let own = wallet.own_pq_owners()?;
    let mut candidates: HashSet<[u8; 32]> = HashSet::new();
    for m in wallet.store.mints()? {
        if m.kind == crate::store::MintKind::Mint
            && matches!(m.state, MintState::Done | MintState::MainSent)
            && m.main_txid != [0; 32]
        {
            candidates.insert(m.main_txid);
        }
    }
    for h in wallet.store.history()? {
        if h.kind == "mint" && !h.pending {
            candidates.insert(h.txid);
        }
    }
    let mut lost: Vec<VaultRow> = Vec::new();
    for v in wallet.store.vaults()? {
        candidates.insert(v.txid);
    }
    let mut n = 0;
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut queue: Vec<[u8; 32]> = candidates.into_iter().collect();
    let mut unknown = false;
    loop {
        let Some(txid) = queue.pop() else {
            if std::mem::take(&mut unknown) {
                queue = search_vaults(wallet, run, yb, &vt, &own, asked_at).await?;
                continue;
            }
            break;
        };
        if !seen.insert(txid) {
            continue;
        }
        let v = match yb.vault(&txid_hex(&txid)).await {
            Ok(v) => v,
            Err(NetError::Node { identifier, .. }) if identifier == "vault-not-found" => {
                match wallet.store.vault(&txid)? {
                    // its new outpoint has a row of its own
                    Some(row) if row.status == "REOPENED" => {}
                    Some(row) => lost.push(row),
                    None => {
                        unknown |= (wallet.store.history_row(&txid)?)
                            .is_some_and(|h| !h.pending && h.height <= node_height);
                    }
                }
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let Ok(owner) = terms::vault_owner(&v) else {
            continue;
        };
        let Some(&owner_hash160) = own.get(&owner) else {
            continue;
        };
        // The script terms the wallet would sign against, checked before the vault is shown
        // as redeemable (audit G-1); an inconsistent answer fails the sync with that error.
        terms::check_vault(wallet.network, &v)?;
        let yv = terms::check_vault_script(&vt, &v)?;
        let vault_txid = txid_from_hex(&v.txid).unwrap_or(txid);
        // A close, or a cancel, that this node has not read yet.
        if (wallet.store.vault(&vault_txid)?).is_some_and(|k| {
            !live(&k) && k.status != "GONE" && node_behind(node_height, tip, k.updated_height)
        }) {
            continue;
        }
        wallet.store.in_run(run, || {
            wallet.store.upsert_vault(&VaultRow {
                txid: vault_txid,
                vout: v.vout,
                status: v.status.clone(),
                owner_hash160,
                owner,
                term_class: v.term_class.clone(),
                lock_height: v.lock_height as u32,
                claim_height: v.claim_height as u32,
                collateral_zat: v.collateral_zat,
                minted_cents: v.minted_cents.max(0) as u64,
                mint_height: v.mint_height.max(0) as u64,
                claimable: v.claimable,
                underwater_at: v.underwater_at,
                sweep_before: 0,
                close_height: v.close_height.max(0) as u64,
                closing_txid: v.closing_txid.clone(),
                void_reason: v.void_reason.clone(),
                updated_height: asked_at.max(v.mint_height.max(0) as u64),
                owner_height: yv.owner_height(),
                app_height: yv.app_height(),
                p_mint: v.p_mint,
                cancel: cancel_of(&v),
            })?;
            note_pending_spend(
                wallet,
                &OutPoint {
                    txid: vault_txid,
                    n: v.vout,
                },
                &v,
            )
        })?;
        n += 1;
        if v.status == "CLAIMING" {
            record_residual_intents(wallet, run, yb, &v, &owner, &yv, vault_txid).await?;
        }
    }
    // U-24: a vault the node no longer knows under its old outpoint was either re-created by an
    // attestor cancel (ACTIVE again at the cancel's output 0) or reorganised away. Look for the
    // owner's live YED vaults and adopt the new outpoint.
    for row in lost {
        let behind = node_behind(node_height, tip, row.updated_height);
        let mut found = None;
        for o in yb
            .list_vault_outputs("", "", &keys::hex(&row.owner.to_bytes()), "vault")
            .await?
        {
            let Ok(t) = txid_from_hex(&o.txid) else {
                continue;
            };
            if let Some(k) = wallet.store.vault(&t)? {
                // asked for above, by its own row
                if !behind
                    && k.is_open()
                    && (k.lock_height, k.minted_cents) == (row.lock_height, row.minted_cents)
                {
                    found = Some(t);
                    break;
                }
                continue;
            }
            if seen.contains(&t) {
                continue;
            }
            let Ok(v) = yb.vault(&o.txid).await else {
                continue;
            };
            if v.lock_height as u32 != row.lock_height
                || v.minted_cents.max(0) as u64 != row.minted_cents
            {
                continue;
            }
            terms::check_vault(wallet.network, &v)?;
            let yv = terms::check_vault_script(&vt, &v)?;
            let new = VaultRow {
                txid: t,
                vout: v.vout,
                status: v.status.clone(),
                owner_height: yv.owner_height(),
                app_height: yv.app_height(),
                collateral_zat: v.collateral_zat,
                claimable: v.claimable,
                underwater_at: v.underwater_at,
                close_height: 0,
                closing_txid: String::new(),
                updated_height: asked_at.max(o.height.max(0) as u64),
                p_mint: v.p_mint,
                cancel: cancel_of(&v),
                ..row.clone()
            };
            wallet
                .store
                .in_run(run, || wallet.store.upsert_vault(&new))?;
            found = Some(t);
            n += 1;
            break;
        }
        if found.is_none() && (behind || !live(&row)) {
            continue;
        }
        let old = VaultRow {
            status: if found.is_some() {
                "REOPENED".into()
            } else {
                "GONE".into()
            },
            closing_txid: found.map(|t| txid_hex(&t)).unwrap_or_default(),
            updated_height: asked_at,
            ..row
        };
        wallet
            .store
            .in_run(run, || wallet.store.upsert_vault(&old))?;
    }
    Ok((n, Some(vt)))
}

/// The vault holds its collateral at this outpoint, as far as the wallet knows.
fn live(v: &VaultRow) -> bool {
    v.is_open() || v.status == "CLAIMING"
}

/// Own live vaults this file has no row of, for a mint whose outpoint the node no longer has (a
/// file restored from the seed after a cancel): all vaults of the attestor set, so the request names
/// no key of the wallet. Asked at most every [`AHEAD`] blocks.
async fn search_vaults(
    wallet: &Wallet,
    run: &str,
    yb: &mut YellowbackClient,
    vt: &terms::VaultTerms,
    own: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
    height: u64,
) -> Result<Vec<[u8; 32]>, WalletError> {
    let last = wallet.store.meta_u64(VAULT_SEARCH)?;
    if last != 0 && last <= height && height < last.saturating_add(AHEAD) {
        return Ok(Vec::new());
    }
    let set = txid_hex(&vt.attestor_set_id);
    // too many for one answer, or refused: the rest of the sync does not depend on it
    let Ok(all) = yb.list_vault_outputs("", &set, "", "vault").await else {
        return Ok(Vec::new());
    };
    wallet.store.in_run(run, || {
        wallet.store.set_meta(VAULT_SEARCH, &height.to_string())
    })?;
    let own: HashSet<String> = own.keys().map(|k| keys::hex(&k.to_bytes())).collect();
    Ok(all
        .iter()
        .filter(|o| own.contains(&o.owner))
        .filter_map(|o| txid_from_hex(&o.txid).ok())
        .collect())
}

/// The server's view of a pending spend of an own vault (`YedVault.spendPending` /
/// `spendTxid`; cf. DigiByte v9.26.7 00136af6). A spend this wallet did not broadcast (the same
/// seed on another device) locks the vault outpoint `spent-by` it, so `build_redeem` refuses
/// the vault and the screen shows it pending; that lock is released again once the server stops
/// reporting it (the spend left the mempool; a confirmed spend closes the vault and the
/// confirmed-set check releases it). A spend this wallet broadcast is held by its own pending
/// record and is never released here. A node that predates the fields answers false, which
/// releases only server-reported locks.
fn note_pending_spend(
    wallet: &Wallet,
    op: &OutPoint,
    v: &crate::net::rpc::YedVault,
) -> Result<(), WalletError> {
    use crate::build::redeem::SPENT_BY;
    let current = wallet
        .store
        .locks()?
        .into_iter()
        .find(|l| l.outpoint == *op && l.reason.starts_with(SPENT_BY));
    if v.spend_pending {
        if current.is_none() {
            if let Ok(t) = txid_from_hex(&v.spend_txid) {
                wallet
                    .store
                    .lock(op, &format!("{SPENT_BY}{}", txid_hex(&t)), 0)?;
            }
        }
        return Ok(());
    }
    if let Some(l) = current {
        let own: HashSet<String> = recorded(wallet)?.iter().map(txid_hex).collect();
        if !own.contains(&l.reason[SPENT_BY.len()..]) {
            wallet.store.unlock(op)?;
        }
    }
    Ok(())
}

/// The per-vault cancel limit of a `GetVault` answer (CAN-2, CAN-3), as the store keeps it: the
/// node's `null` `cancelQuietUntil` arrives as 0; a held residual whose txid does not parse is
/// skipped (it cannot match an intent of this wallet).
fn cancel_of(v: &crate::net::rpc::YedVault) -> VaultCancel {
    VaultCancel {
        count: v.cancel_count,
        required: v.cancels_required,
        quiet_until: v.cancel_quiet_until.max(0) as u64,
        held_residuals: v
            .held_residuals
            .iter()
            .filter_map(|o| {
                txid_from_hex(&o.txid)
                    .ok()
                    .map(|txid| OutPoint { txid, n: o.vout })
            })
            .collect(),
    }
}

/// The owner's RED-5 residual intent of an own `CLAIMING` vault (`yed_getvault.intents`, role
/// `"residual"`): its value and script from `ListVaultOutputs`, the script checked to be the
/// intent this wallet derives (paying `PQPKH(owner)`, quantum spec F-3), recorded for release.
async fn record_residual_intents(
    wallet: &Wallet,
    run: &str,
    yb: &mut YellowbackClient,
    v: &crate::net::rpc::YedVault,
    owner: &crate::pq::PqKeyId,
    yv: &terms::YedV,
    vault_txid: [u8; 32],
) -> Result<(), WalletError> {
    let residual: Vec<_> = v
        .intents
        .iter()
        .filter(|i| i.role == crate::build::claim::ROLE_RESIDUAL)
        .collect();
    if residual.is_empty() {
        return Ok(());
    }
    let recipient = crate::pq::pqpkh_script(owner)
        .ok_or_else(|| WalletError::Other("the vault owner's scheme is not registered".into()))?;
    let want = crate::vault::build_intent(&crate::vault::intent_for(
        &yv.params, &yv.script, &recipient,
    ))
    .ok_or_else(|| WalletError::Other("cannot build the residual intent".into()))?;
    let live = yb
        .list_vault_outputs("", "", &keys::hex(&owner.to_bytes()), "intent")
        .await?;
    for i in residual {
        let Ok(txid) = txid_from_hex(&i.txid) else {
            continue;
        };
        let op = OutPoint { txid, n: i.vout };
        if wallet.store.intent(&op)?.is_some() {
            continue;
        }
        let Some(o) = live.iter().find(|o| o.txid == i.txid && o.vout == i.vout) else {
            continue;
        };
        if keys::unhex(&o.script).ok().as_deref() != Some(&want[..]) {
            return Err(terms_inconsistent(format!(
                "the residual intent {}:{} is not the one paying this vault's owner",
                i.txid, i.vout
            )));
        }
        let row = IntentRow {
            outpoint: op,
            vault_txid,
            role: crate::build::claim::ROLE_RESIDUAL.into(),
            value: o.valuezat,
            recipient_script: recipient.clone(),
            intent_script: want.clone(),
            delay: yv.params.delay,
            height: i.height.max(0) as u64,
            state: IntentState::Pending,
            spend_txid: [0; 32],
            pq_spend_txid: [0; 32],
            note: format!(
                "your vault {} was claimed: the RED-5 residual is yours after the claim delay. If the claim is cancelled, it stays held until the vault closes. After the quiet period it can be released only once the position is no longer claimable",
                &txid_hex(&vault_txid)[..8]
            ),
            refund: Default::default(),
        };
        wallet
            .store
            .in_run(run, || wallet.store.upsert_intent(&row))?;
    }
    Ok(())
}

fn terms_inconsistent(what: String) -> WalletError {
    crate::build::mint::MintError::Inconsistent { what }.into()
}

/// Advance every open claim intent paying this wallet (the vault upgrade, U-15, U-23, U-24):
/// its confirmation height from the history scan (the claim spends own coins, so the scan sees
/// it); a release seen confirmed ⇒ `Released`, a release that expired ⇒ back to `Pending`; a
/// confirmed intent no longer among the live template outputs ⇒ `Released` when the vault is
/// `CLAIMED` (or it is the owner's residual), `Cancelled` when the attestor set re-created the
/// vault (CAN-1: the claim's burn came back as a YED token to the refund holder, which the token
/// sync finds like any own token; the YEC fees did not). While the vault is CLAIMING a claimant
/// row takes the node's `refundHolder` / `burnedCents` (what a cancel would re-issue, to whom).
/// Nothing is concluded from a node at `node_height` about an intent in a later block. What a node
/// said of an intent (`Cancelled`, or `Released` by another party) is asked again in every sync: one
/// that lists it makes it `Pending` again. Returns the rows that moved.
pub async fn refresh_intents(
    wallet: &Wallet,
    run: &str,
    yb: &mut YellowbackClient,
    vt: &terms::VaultTerms,
    node_height: u64,
) -> Result<usize, WalletError> {
    let mut moved = 0;
    let set_hex = txid_hex(&vt.attestor_set_id);
    let mut live: Option<HashSet<OutPoint>> = None;
    for i in wallet.store.intents()? {
        // A released residual's post-quantum coin being moved (quantum spec F-3): confirmed ⇒
        // `Swept`; dropped unconfirmed ⇒ offered again.
        if i.state == IntentState::Released && i.pq_spend_txid != [0; 32] {
            let mut row = i.clone();
            if confirmed_height(wallet, &i.pq_spend_txid)?.is_some() {
                row.state = IntentState::Swept;
                row.note = "the residual is in your wallet".into();
            } else if wallet
                .store
                .pending_txs()?
                .iter()
                .all(|(t, _, _)| *t != i.pq_spend_txid)
            {
                row.pq_spend_txid = [0; 32];
                row.note = "the move expired unconfirmed; move it again".into();
            }
            if row != i {
                wallet
                    .store
                    .in_run(run, || wallet.store.upsert_intent(&row))?;
                moved += 1;
            }
            continue;
        }
        // Concluded from an answer alone: the history has no spend of it (a release pays an own key).
        let told = matches!(i.state, IntentState::Released | IntentState::Cancelled)
            && !wallet.store.spent_above(&i.outpoint, 0)?;
        if !i.state.open() && !told {
            continue;
        }
        let mut row = i.clone();
        if row.height == 0 {
            if let Some(h) = confirmed_height(wallet, &row.outpoint.txid)? {
                row.height = h;
            }
        }
        if row.state == IntentState::Releasing {
            if confirmed_height(wallet, &row.spend_txid)?.is_some() {
                row.state = IntentState::Released;
                row.note = if crate::build::release::pq_coin(&row).is_some() {
                    "released to your vault-owner (post-quantum) key: move it to your wallet".into()
                } else {
                    "released".into()
                };
            } else if wallet
                .store
                .pending_txs()?
                .iter()
                .all(|(t, _, _)| *t != row.spend_txid)
            {
                row.state = IntentState::Pending;
                row.note = "the release expired unconfirmed; release again".into();
            }
        }
        // A node that has not read the claim's block says nothing about its intents.
        if (told || row.state == IntentState::Pending) && (1..=node_height).contains(&row.height) {
            // GetVault is a light call: while the vault is CLAIMING its live intents are listed.
            // Only an intent it no longer lists needs the (heavy) template-output scan.
            let (status, listed) = match yb.vault(&txid_hex(&row.vault_txid)).await {
                Ok(v) => {
                    if row.role == crate::build::claim::ROLE_CLAIMANT
                        && v.status == "CLAIMING"
                        && !v.refund_holder.is_empty()
                    {
                        if let Ok(script) = keys::unhex(&v.refund_holder) {
                            row.refund = crate::store::IntentRefund {
                                script,
                                cents: v.burned_cents.max(0) as u64,
                            };
                        }
                    }
                    let listed = v.intents.iter().any(|x| {
                        x.vout == row.outpoint.n
                            && txid_from_hex(&x.txid).ok() == Some(row.outpoint.txid)
                    });
                    (v.status, listed)
                }
                Err(NetError::Node { identifier, .. }) if identifier == "vault-not-found" => {
                    (String::new(), false)
                }
                Err(_) if told => continue,
                Err(e) => return Err(e.into()),
            };
            let alive = if listed {
                true
            } else if row.role == crate::build::claim::ROLE_RESIDUAL {
                // A residual outlives its vault's CLAIMING state (and a cancel of the claimant
                // intent, which re-keys the vault): ask the template-output index.
                if live.is_none() {
                    let mut s = HashSet::new();
                    let all = match yb.list_vault_outputs("", &set_hex, "", "intent").await {
                        Err(_) if told => continue,
                        all => all?,
                    };
                    for o in all {
                        if let Ok(t) = txid_from_hex(&o.txid) {
                            s.insert(OutPoint { txid: t, n: o.vout });
                        }
                    }
                    live = Some(s);
                }
                live.as_ref().is_some_and(|s| s.contains(&row.outpoint))
            } else {
                false
            };
            if alive && told {
                row.state = IntentState::Pending;
                row.note = "the server lists it again: release it".into();
            } else if !alive
                && (!told || (status == "CLAIMED" && row.state == IntentState::Cancelled))
            {
                if row.role == crate::build::claim::ROLE_RESIDUAL || status == "CLAIMED" {
                    row.state = IntentState::Released;
                    row.note = if crate::pq::pqpkh_of(&row.recipient_script).is_some() {
                        // The coin is `PQPKH(owner)` in a transaction this wallet did not make:
                        // the sync finds it on the owner's sq… form (lightwalletd-dd q/pqaddr) as
                        // a PQ_OWNED row, moved from Home like any own post-quantum coin.
                        "released by another party to your vault-owner (post-quantum) key; it shows on Home as YEC at your post-quantum addresses, to move into your wallet".into()
                    } else {
                        "released (by another party: a release needs no signature, U-15)".into()
                    };
                } else {
                    row.state = IntentState::Cancelled;
                    row.note = "cancelled by the attestor set: the collateral went back into the vault and the YED you burned came back to you as a token (CAN-1); the claim's YEC fees did not".into();
                }
            }
        }
        if row != i {
            wallet
                .store
                .in_run(run, || wallet.store.upsert_intent(&row))?;
            moved += 1;
        }
    }
    Ok(moved)
}

/// Would the history of the own P2PKH addresses alone show `tx`, and does no own post-quantum key
/// pay or get paid in it?
fn p2pkh_only(
    tx: &Transaction,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> bool {
    let pays = |o: &TxOut| script::p2pkh_hash(&o.script_pubkey).is_some_and(|h| own.contains(&h));
    let own_pq_payee = |o: &TxOut| {
        crate::pq::pq_coin_of(&o.script_pubkey).is_some_and(|id| own_pq.contains_key(&id))
    };
    let spends = |i: &TxIn| {
        script::pushes(&i.script_sig)
            .is_some_and(|p| p.len() == 2 && own.contains(&keys::hash160(&p[1])))
    };
    (tx.vout.iter().any(pays) || tx.vin.iter().any(spends))
        && !tx.vout.iter().any(own_pq_payee)
        && !tx
            .vin
            .iter()
            .any(|i| crate::pq::is_pq_script_sig(&i.script_sig))
}

/// The own key an output pays: P2PKH, or an own post-quantum output (a Falcon holder, TOK-PQ, or a
/// vault owner's residual), which counts like its paired key's.
fn own_payee(
    o: &TxOut,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Option<[u8; 20]> {
    script::p2pkh_hash(&o.script_pubkey)
        .filter(|h| own.contains(h))
        .or_else(|| {
            crate::pq::pq_coin_of(&o.script_pubkey)
                .and_then(|id| own_pq.get(&id))
                .copied()
        })
}

/// Remember the own outputs of `tx`.
fn own_outputs(
    wallet: &Wallet,
    tx: &Transaction,
    txid: &[u8; 32],
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Result<(), WalletError> {
    for (n, o) in tx.vout.iter().enumerate() {
        if let Some(h) = own_payee(o, own, own_pq) {
            let op = OutPoint {
                txid: *txid,
                n: n as u32,
            };
            wallet.store.insert_own_output(&op, o.value, &h)?;
        }
    }
    Ok(())
}

/// What `tx` changed in the own balance: its own outputs less the known own outputs it spends.
fn yec_delta(
    wallet: &Wallet,
    tx: &Transaction,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Result<i64, WalletError> {
    let mut delta = 0i64;
    for o in &tx.vout {
        if own_payee(o, own, own_pq).is_some() {
            delta += o.value;
        }
    }
    for i in &tx.vin {
        delta -= wallet.store.own_output_value(&i.prevout)?.unwrap_or(0);
    }
    Ok(delta)
}

/// Mark the own addresses `tx` pays or spends from used. Returns whether one was newly marked.
fn mark_own_use(
    wallet: &Wallet,
    tx: &Transaction,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Result<bool, WalletError> {
    let mut newly_used = false;
    for o in &tx.vout {
        if let Some(h) = own_payee(o, own, own_pq) {
            newly_used |= wallet.store.mark_used(&h)?;
        }
    }
    for i in &tx.vin {
        // A P2PKH scriptSig's second push is the pubkey: an own key spending marks it used.
        if let Some(p) = script::pushes(&i.script_sig) {
            if p.len() == 2 && p[1].len() == 33 {
                let h = crate::keys::hash160(&p[1]);
                if own.contains(&h) {
                    newly_used |= wallet.store.mark_used(&h)?;
                }
            }
        }
    }
    Ok(newly_used)
}

/// Remember what the confirmed `tx` spends. Every input: that a coin is an own one may be found out
/// later.
fn note_spends(wallet: &Wallet, tx: &Transaction, txid: &[u8; 32]) -> Result<(), WalletError> {
    for i in &tx.vin {
        wallet.store.insert_spent_output(&i.prevout, txid)?;
    }
    Ok(())
}

/// Record one transaction touching an own address: history row, own outputs, used marks,
/// pending-transaction confirmation. Returns whether an address was newly marked used.
fn record_transaction(
    wallet: &Wallet,
    tx: &Transaction,
    txid: &[u8; 32],
    height: u64,
    own: &HashSet<[u8; 20]>,
    own_pq: &HashMap<crate::pq::PqKeyId, [u8; 20]>,
) -> Result<bool, WalletError> {
    let has_payload = tx
        .vout
        .iter()
        .any(|o| script::is_op_return(&o.script_pubkey));
    own_outputs(wallet, tx, txid, own, own_pq)?;
    let delta = yec_delta(wallet, tx, own, own_pq)?;
    let newly_used = mark_own_use(wallet, tx, own, own_pq)?;
    for i in &tx.vin {
        if let Some(cents) = wallet.store.own_token_cents(&i.prevout)? {
            wallet.store.insert_spent_token(txid, &i.prevout, cents)?;
        }
    }
    let confirmed = height != 0 && height != u64::MAX;
    if confirmed {
        note_spends(wallet, tx, txid)?;
    }
    if !confirmed {
        // no longer in the block it was seen in: pending again, as it was
        wallet.store.set_unmined(txid)?;
    } else if wallet.store.set_mined(txid, height)? {
        // The record and the locks stay ([`MINED_DEPTH`]). The coins go: the UTXO set is only
        // replaced later in the sync, and one that stops before must not leave a spent coin
        // spendable.
        for i in &tx.vin {
            wallet.store.remove_utxo(&i.prevout)?;
        }
    }
    let prior = wallet.store.history_row(txid)?;
    let mut row = HistoryRow {
        txid: *txid,
        height: if confirmed { height } else { 0 },
        yec_delta: delta,
        has_payload,
        pending: !confirmed,
        shielded: tx.shielded.any(),
        yed_delta: 0,
        kind: String::new(),
        verdict: String::new(),
        label: String::new(),
        labelled: false,
    };
    if let Some(mut p) = prior {
        // A row given up as expired that is on the chain after all starts over like a pending one.
        if confirmed && !p.pending && p.height == 0 {
            p.pending = true;
            p.label = match p.kind.as_str() {
                "carrier" => "funding carrier".into(),
                "sweep" => "sweeping lapsed carrier".into(),
                _ => String::new(),
            };
        }
        // A row this wallet broadcast keeps its pending label until GetTxInfo labels it; once
        // confirmed, the local label is dropped so nothing "pending" survives confirmation.
        if confirmed && p.pending && (p.kind == "carrier" || p.kind == "sweep") {
            // The wallet's own carrier and sweep rows carry no payload: nothing to relabel.
            row.kind = p.kind;
            row.label = p.label;
            row.labelled = true;
        } else if confirmed && p.pending {
            row.labelled = false;
        } else {
            row.yed_delta = p.yed_delta;
            row.kind = p.kind;
            row.verdict = p.verdict;
            row.label = p.label;
            // A label made with another amount is asked for again (not the wallet's own ones).
            row.labelled = p.labelled
                && (p.yec_delta == delta || row.kind == "carrier" || row.kind == "sweep");
        }
    }
    wallet.store.upsert_history(&row)?;
    Ok(newly_used)
}

/// The UTXO rows of the wallet's Falcon holder tokens (`tokens`, from `GetAddressTokens` on the
/// 53-character addresses): each output's script is checked to be the own `TX_PQPKH` (a row the
/// last sync stored is trusted; otherwise the transaction is fetched once, recorded in history,
/// and read). Class TOKEN, the address the token was listed under.
async fn falcon_token_utxos(
    wallet: &Wallet,
    run: &str,
    client: &mut CompactClient,
    tokens: &HashMap<OutPoint, crate::net::Token>,
    tip: u64,
) -> Result<Vec<Utxo>, WalletError> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let own = wallet.own_hashes()?;
    let (own_falcon, own_pq) = plain_pq_keys(wallet)?;
    let known: HashMap<OutPoint, (Vec<u8>, i64)> = wallet
        .store
        .utxos()?
        .into_iter()
        .filter(|u| crate::pq::pq_coin_of(&u.script).is_some())
        .map(|u| (u.outpoint, (u.script, u.value)))
        .collect();
    let mut fetched: HashMap<[u8; 32], Option<Transaction>> = HashMap::new();
    let mut out = Vec::new();
    for (op, t) in tokens {
        let Ok(id) = keys::parse_pq_address(wallet.network, &t.address) else {
            continue;
        };
        if !own_falcon.contains_key(&id) {
            continue;
        }
        let want = crate::pq::pqpkh_script(&id).unwrap_or_default();
        if t.value_zat != TOKEN_VALUE {
            continue;
        }
        // A stored row is trusted for its script, and its value (a `GetAddressUtxos` row's, or
        // TOKEN_VALUE checked when the row was built) must be the carrier's too.
        let script = if let Some((s, v)) = known.get(op).filter(|(s, _)| *s == want) {
            if *v != TOKEN_VALUE {
                continue;
            }
            s.clone()
        } else {
            if let std::collections::hash_map::Entry::Vacant(slot) = fetched.entry(op.txid) {
                let tx = match client.get_transaction(&op.txid).await? {
                    Some((raw, height)) => {
                        let (tx, txid) = Transaction::parse(&raw)?;
                        let height = if height == 0 && t.height > 0 {
                            t.height as u64
                        } else {
                            height
                        };
                        if height <= tip {
                            wallet.store.in_run(run, || {
                                record_transaction(wallet, &tx, &txid, height, &own, &own_pq)
                            })?;
                        }
                        Some(tx)
                    }
                    None => None,
                };
                slot.insert(tx);
            }
            match fetched
                .get(&op.txid)
                .and_then(|t| t.as_ref())
                .and_then(|tx| tx.vout.get(op.n as usize))
            {
                Some(o) if o.script_pubkey == want && o.value == TOKEN_VALUE => want.clone(),
                _ => continue, // a channel output, or a transaction the server cannot serve
            }
        };
        out.push(Utxo {
            outpoint: *op,
            address: t.address.clone(),
            script,
            value: TOKEN_VALUE,
            height: t.height.max(0) as u64,
            class: UtxoClass::Token,
            cents: t.cents,
        });
    }
    out.sort_by_key(|u| (u.height, u.outpoint.txid, u.outpoint.n));
    Ok(out)
}

/// The own transactions that have a record: pending, or mined and not yet [`MINED_DEPTH`] deep.
fn recorded(wallet: &Wallet) -> Result<HashSet<[u8; 32]>, WalletError> {
    let pending = wallet.store.pending_txs()?.into_iter().map(|(t, _, _)| t);
    let mined = wallet.store.mined_txs()?.into_iter().map(|(t, _, _)| t);
    Ok(pending.chain(mined).collect())
}

fn release_spent_by(wallet: &Wallet, txid: &[u8; 32]) -> Result<(), WalletError> {
    let reason = format!("spent-by:{}", txid_hex(txid));
    for l in wallet.store.locks()? {
        if l.reason == reason {
            wallet.store.unlock(&l.outpoint)?;
        }
    }
    Ok(())
}

/// Label every confirmed, unlabelled history row that carries a payload or spends a token the
/// wallet ever held, from `GetTxInfo` (contract rule 3). A `tx-not-found` (an `OP_RETURN`
/// that is not a Yellowback payload) marks the row labelled with an empty label. Returns the
/// number of rows labelled.
pub async fn label_history(
    wallet: &Wallet,
    run: &str,
    yb: &mut YellowbackClient,
) -> Result<usize, WalletError> {
    let mut n = 0;
    for row in wallet.store.history()? {
        if row.labelled || row.pending {
            continue;
        }
        let spends_token = spent_own_token_cents(wallet, &row.txid)?.is_some();
        if !row.has_payload && !spends_token {
            continue;
        }
        let txid = txid_hex(&row.txid);
        match yb.tx_info(&txid).await {
            Ok(info) => {
                let own_out = own_assigned_cents(wallet, &row.txid, &info)?;
                let own_in = spent_own_token_cents(wallet, &row.txid)?.unwrap_or(0);
                let (label, yed_delta) = label_for(&info, own_in, own_out);
                wallet.store.in_run(run, || {
                    wallet.store.set_history_label(
                        &row.txid,
                        yed_delta,
                        &info.r#type,
                        &info.verdict,
                        &label,
                        true,
                    )
                })?;
                n += 1;
            }
            Err(NetError::Node { identifier, .. }) if identifier == "tx-not-found" => {
                wallet.store.in_run(run, || {
                    wallet
                        .store
                        .set_history_label(&row.txid, 0, "", "", "", true)
                })?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

/// The cents `info.assigned` gives to outputs of `txid` paid to own keys.
fn own_assigned_cents(
    wallet: &Wallet,
    txid: &[u8; 32],
    info: &YedTxInfo,
) -> Result<u64, WalletError> {
    let own_vouts: HashSet<u32> = wallet
        .store
        .own_outputs_of(txid)?
        .into_iter()
        .map(|(n, _, _)| n)
        .collect();
    Ok(info
        .assigned
        .iter()
        .filter(|a| own_vouts.contains(&a.vout))
        .map(|a| a.cents)
        .sum())
}

/// The cents of tokens the wallet ever held that `txid` spent, or `None` when it spent none
/// (`spent_tokens`, written by `record_transaction` and by the transfer builder's broadcast;
/// IN-1 erases spent tokens server-side, so the wallet keeps its own record). A token
/// created and spent between two syncs was never listed and is not counted — the row then
/// reads as "received" for its own change; the verdict and cents are still the server's.
fn spent_own_token_cents(wallet: &Wallet, txid: &[u8; 32]) -> Result<Option<u64>, WalletError> {
    let spent = wallet.store.spent_tokens_by(txid)?;
    if spent.is_empty() {
        return Ok(None);
    }
    Ok(Some(spent.iter().map(|(_, c)| *c).sum()))
}

/// The verdict-to-label mapping (translated from `yellowbackmodels.cpp`, W2). Returns the
/// label and the wallet's net YED change in cents.
pub fn label_for(info: &YedTxInfo, own_in: u64, own_out: u64) -> (String, i64) {
    let delta = own_out as i64 - own_in as i64;
    let burned = if info.burned > 0 {
        format!(", burned {}", dollars(info.burned))
    } else {
        String::new()
    };
    if info.expired || info.verdict == "expired" {
        return ("expired".into(), 0);
    }
    let ok = info.verdict == "ok";
    let label = match info.r#type.as_str() {
        "mint" => {
            if ok {
                format!("minted {}", dollars(own_out as i64))
            } else {
                format!("VOID mint ({})", info.verdict)
            }
        }
        "transfer" => {
            if !ok {
                format!("transfer refused ({}){burned}", info.verdict)
            } else if own_in > 0 && own_out > 0 && delta == 0 {
                format!("self-transfer{burned}")
            } else if delta < 0 {
                format!("sent {}{burned}", dollars(-delta))
            } else {
                format!("received {}{burned}", dollars(delta))
            }
        }
        "redeem" if info.path == "claim" => {
            if ok {
                format!("claimed vault{burned}")
            } else {
                format!("claim ({}){burned}", info.verdict)
            }
        }
        "redeem" => {
            if ok {
                format!("redeemed{burned}")
            } else {
                format!("redeem ({}){burned}", info.verdict)
            }
        }
        "" if info.burned > 0 => format!("burned {}", dollars(info.burned)),
        other => {
            if ok {
                format!("{other}{burned}")
            } else {
                format!("{other} ({}){burned}", info.verdict)
            }
        }
    };
    (label, delta)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review YEW-REVIEW-4 M3. Property: over random own coin sets, some of them poisoned (a third
    /// party paid the address an output its own TRANSFER, MINT or CANCEL_COSIGN "assigns" YED, or
    /// a server that withholds the parent), step 2c holds exactly the coins layer 3 refuses; a
    /// send that the clean coins can fund always selects, and never selects a held coin, so the
    /// selection always passes layer 3 at broadcast. Post-quantum rows: the clean ones stay
    /// `PQ_OWNED` (the post-quantum send's only candidates), the poisoned ones are `HELD`.
    #[test]
    fn a_poisoned_coin_never_blocks_a_send_other_coins_fund() {
        use crate::payload::{encode, payload_script, Assignment, Payload};
        use crate::tx::{TxIn, TxOut};
        let mut seed: u64 = 0x0b5e_55ed_7a11;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..300u32 {
            let n = 1 + next(10) as usize;
            let mut served: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
            let mut rows: Vec<Utxo> = Vec::new();
            let mut poisoned: HashSet<OutPoint> = HashSet::new();
            for i in 0..n {
                let value = 1_000 + next(2_000_000) as i64;
                let kind = next(5); // 0, 1 clean; 2 TRANSFER; 3 MINT (vout 1); 4 withheld
                let mut t = Transaction::new_v4();
                t.vin.push(TxIn::new(OutPoint {
                    txid: [round as u8; 32],
                    n: i as u32,
                }));
                t.vout.push(TxOut {
                    value: 7,
                    script_pubkey: script::p2pkh_script(&[9; 20]),
                });
                t.vout.push(TxOut {
                    value,
                    script_pubkey: script::p2pkh_script(&[1; 20]),
                });
                let p = match kind {
                    2 => Some(Payload::Transfer {
                        assignments: vec![Assignment { vout: 1, cents: 5 }],
                    }),
                    3 => Some(Payload::Mint {
                        term_class: 0,
                        cents: 5,
                        lock_height: 1,
                        ref_height: 1,
                        owner: crate::pq::PqKeyId {
                            scheme: 1,
                            hash: [0; 32],
                        },
                        fee_vout: 0xff,
                        attest_fee_vout: 0xff,
                    }),
                    _ => None,
                };
                if let Some(p) = p {
                    t.vout.push(TxOut {
                        value: 0,
                        script_pubkey: payload_script(&encode(&p).unwrap()),
                    });
                }
                let raw = t.serialize().unwrap();
                let (_, txid) = Transaction::parse(&raw).unwrap();
                if kind != 4 {
                    served.insert(txid, raw);
                }
                let outpoint = OutPoint { txid, n: 1 };
                if kind >= 2 {
                    poisoned.insert(outpoint);
                }
                rows.push(Utxo {
                    outpoint,
                    address: String::new(),
                    script: script::p2pkh_script(&[1; 20]),
                    value,
                    height: 5,
                    class: if next(2) == 0 {
                        UtxoClass::Yec
                    } else {
                        UtxoClass::PqOwned
                    },
                    cents: 0,
                });
            }
            let proven = |op: &OutPoint| {
                gate::output_provenance(op, served.get(&op.txid).map(Vec::as_slice), None).is_ok()
            };
            let before = rows.clone();
            let held = hold_by_provenance(&mut rows, proven);
            assert_eq!(held, poisoned.len(), "round {round}");
            for (a, b) in before.iter().zip(&rows) {
                let want = if poisoned.contains(&a.outpoint) {
                    UtxoClass::Held
                } else {
                    a.class
                };
                assert_eq!(b.class, want, "round {round}");
            }
            let clean: i64 = rows
                .iter()
                .filter(|u| u.class == UtxoClass::Yec)
                .map(|u| u.value)
                .sum();
            if clean > 0 {
                let needed = 1 + next(clean as u64) as i64;
                let sel = coins::select_yec(&rows, needed, false).expect("the clean coins fund it");
                assert!(sel.iter().map(|u| u.value).sum::<i64>() >= needed);
                for u in &sel {
                    assert!(!poisoned.contains(&u.outpoint), "round {round}");
                    assert!(proven(&u.outpoint));
                }
            }
            assert!(rows
                .iter()
                .filter(|u| u.class == UtxoClass::PqOwned)
                .all(|u| !poisoned.contains(&u.outpoint)));
        }
    }

    /// A found transaction keeps the scripts an account or address added during the sync may own: a
    /// multisig one like a P2PKH or a `TX_PQPKH` one. Any other is cut, an `OP_RETURN` to its first
    /// byte.
    #[test]
    fn a_found_transaction_keeps_a_multisig_script() {
        let w = Wallet::from_parts(
            crate::store::Store::open_in_memory().unwrap(),
            crate::params::Network::Regtest,
            &[1; 64],
            None,
        )
        .unwrap();
        let key = |scheme| {
            let hash = [8; 32];
            crate::pq::pqpkh_script(&crate::pq::PqKeyId { scheme, hash }).unwrap()
        };
        let multisig = script::pq_multisig_script(&[8; 32]);
        let mut cut = multisig.clone();
        cut[33] = 0x53;
        let scripts = [
            (script::p2pkh_script(&[8; 20]), None),
            (key(2), None),
            (multisig, None),
            (cut, Some(0)),
            (script::p2sh_script(&[8; 20]), Some(0)),
            (vec![0x6a, 0x01, 0x07], Some(1)),
        ];
        let mut tx = Transaction::new_v4();
        tx.vin.push(crate::tx::TxIn::new(OutPoint {
            txid: [1; 32],
            n: 0,
        }));
        for (s, _) in &scripts {
            tx.vout.push(TxOut {
                value: 1_000,
                script_pubkey: s.clone(),
            });
        }
        let run = w.store.begin_found().unwrap();
        let raw = crate::net::compact::RawTx {
            data: tx.serialize().unwrap(),
            height: 5,
        };
        collect(
            &w,
            &run,
            true,
            9,
            vec![raw],
            &HashSet::new(),
            &HashMap::new(),
        )
        .unwrap();
        let mut found = 0;
        each_found(&w, |kept, _, _| {
            found += 1;
            for (o, (s, len)) in kept.vout.iter().zip(&scripts) {
                assert_eq!(o.script_pubkey, s[..len.unwrap_or(s.len())], "{s:02x?}");
            }
            assert_eq!(kept.vout.len(), scripts.len());
            Ok(())
        })
        .unwrap();
        assert_eq!(found, 1);
    }

    /// A list the server had not read far enough says nothing about the coins above: those are kept,
    /// each for the question that lists it, a multisig coin for none but the shared addresses'.
    #[test]
    fn unread_coins_leaves_a_multisig_coin_out() {
        let mut w = Wallet::from_parts(
            crate::store::Store::open_in_memory().unwrap(),
            crate::params::Network::Regtest,
            &[1; 64],
            None,
        )
        .unwrap();
        let coin = |b: u8, class: UtxoClass, script: Vec<u8>| Utxo {
            outpoint: OutPoint {
                txid: [b; 32],
                n: 0,
            },
            address: String::new(),
            script,
            value: 1_000,
            height: 20,
            class,
            cents: 0,
        };
        let falcon = crate::pq::PqKeyId {
            scheme: 2,
            hash: [8; 32],
        };
        let coins = [
            coin(1, UtxoClass::Yec, script::p2pkh_script(&[8; 20])),
            coin(
                2,
                UtxoClass::PqMultisig,
                script::pq_multisig_script(&[8; 32]),
            ),
            coin(
                3,
                UtxoClass::PqOwned,
                crate::pq::pqpkh_script(&falcon).unwrap(),
            ),
        ];
        w.store.replace_utxos(&coins).unwrap();
        for u in &coins {
            w.store
                .upsert_history(&HistoryRow {
                    txid: u.outpoint.txid,
                    height: u.height,
                    yec_delta: u.value,
                    has_payload: false,
                    pending: false,
                    shielded: false,
                    yed_delta: 0,
                    kind: String::new(),
                    verdict: String::new(),
                    label: String::new(),
                    labelled: false,
                })
                .unwrap();
        }
        let kept = |read: u64, question: Listed| -> Vec<[u8; 32]> {
            let kept = unread_coins(&w, &[], read, question).unwrap();
            kept.into_iter().map(|u| u.txid).collect()
        };
        assert_eq!(kept(10, Listed::Ecc), [[1; 32]]);
        assert_eq!(kept(10, Listed::Pq), [[3; 32]]);
        assert_eq!(kept(10, Listed::Multisig), [[2; 32]]);
        assert!(kept(20, Listed::Ecc).is_empty());
    }

    /// beta4, step 2b': the server's flag makes a coin a mining reward (and is stored); a stored
    /// answer decides without a fetch; a coin the wallet cannot check (the server unreachable)
    /// is HELD for this sync; other classes are untouched; a fetched coinbase is recognised.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn mark_coinbase_flag_store_and_fallback() {
        let dir = std::env::temp_dir().join(format!("yew-sync-coinbase-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let w = Wallet::open(
            path.to_str().unwrap(),
            crate::params::Network::Regtest,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
            Some(5),
        )
        .unwrap();
        let mut client = CompactClient::from_channel(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy(),
        );
        let row = |b: u8, class: UtxoClass| Utxo {
            outpoint: OutPoint {
                txid: [b; 32],
                n: 0,
            },
            address: String::new(),
            script: Vec::new(),
            value: 1_250_000_000,
            height: 5,
            class,
            cents: 0,
        };
        w.store.set_tx_coinbase(&[2; 32], true).unwrap();
        w.store.set_tx_coinbase(&[3; 32], false).unwrap();
        let mut rows = vec![
            row(1, UtxoClass::Yec),
            row(2, UtxoClass::PqOwned),
            row(3, UtxoClass::Yec),
            row(4, UtxoClass::PqOwned),
            row(5, UtxoClass::Token),
            row(2, UtxoClass::PqMultisig),
            row(3, UtxoClass::PqMultisig),
            row(4, UtxoClass::PqMultisig),
        ];
        let flagged: HashSet<OutPoint> = [
            row(1, UtxoClass::Yec).outpoint,
            row(5, UtxoClass::Token).outpoint,
        ]
        .into();
        let run = w.store.begin_found().unwrap();
        let fetched = mark_coinbase(&w, &run, &mut client, &mut rows, &flagged)
            .await
            .unwrap();
        assert!(fetched.is_empty());
        let classes: Vec<UtxoClass> = rows.iter().map(|u| u.class).collect();
        assert_eq!(
            classes,
            [
                UtxoClass::Coinbase,
                UtxoClass::PqCoinbase,
                UtxoClass::Yec,
                UtxoClass::Held,
                UtxoClass::Token,
                // a shared-address coin: a reward and one that cannot be checked are held
                UtxoClass::Held,
                UtxoClass::PqMultisig,
                UtxoClass::Held
            ]
        );
        assert_eq!(w.store.tx_coinbase(&[1; 32]).unwrap(), Some(true));
        assert_eq!(
            w.store.tx_coinbase(&[4; 32]).unwrap(),
            None,
            "not stored when unknown"
        );
        // the fallback's reading of a fetched transaction
        let mut cb = Transaction::new_v4();
        cb.vin.push(crate::tx::TxIn::new(OutPoint {
            txid: [0; 32],
            n: u32::MAX,
        }));
        assert!(is_coinbase_tx(&cb));
        cb.vin[0].prevout.n = 0;
        assert!(!is_coinbase_tx(&cb));
        cb.vin[0].prevout.n = u32::MAX;
        cb.vin.push(cb.vin[0].clone());
        assert!(!is_coinbase_tx(&cb));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// yew#38 review: the stored layer-3 verdict that sets the has-held-YED marker is exactly
    /// `InputCarriesYed` (the text the sync stores), never another provenance refusal, nor the
    /// plain-YEC verdict (empty).
    #[test]
    fn stored_carries_yed_verdict_marks_the_wallet() {
        let carries = gate::GateError::InputCarriesYed {
            outpoint: format!("{}:0", crate::tx::txid_hex(&[7; 32])),
            payload: "transfer",
        };
        assert!(stored_verdict_carries_yed(&carries.to_string()));
        for why in [
            "the server did not return the transaction that created it",
            "its creating transaction carries a Yellowback payload of a type or version this app does not know",
        ] {
            let e = gate::GateError::InputProvenance {
                outpoint: "ab:0".into(),
                why: why.into(),
            };
            assert!(!stored_verdict_carries_yed(&e.to_string()), "{why}");
        }
        assert!(!stored_verdict_carries_yed(""));
    }

    /// 2.5 hours on the public networks; none on regtest unless the file says so.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_time_before_an_expiry() {
        use crate::params::Network;
        let dir = std::env::temp_dir().join(format!("yew-sync-expiry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (n, secs) in [
            (Network::Mainnet, 9_000),
            (Network::Testnet, 9_000),
            (Network::Regtest, 0),
        ] {
            let path = dir.join(format!("{secs}-{}", n.chain_name()));
            let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
            let w = Wallet::open(path.to_str().unwrap(), n, words, "", Some(1)).unwrap();
            assert_eq!(
                (expiry_wait(&w).unwrap(), network_expiry_wait(n)),
                (secs, secs)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// yew#38 review: step 2c over a coin whose stored verdict is `InputCarriesYed` (a
    /// post-quantum coin a TRANSFER assigns YED, found on a server without the service) holds
    /// it and sets the has-held-YED marker; a held coin of another cause does not.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn layer3_yed_coin_sets_the_held_yed_marker() {
        let dir = std::env::temp_dir().join(format!("yew-sync-heldyed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let w = Wallet::open(
            path.to_str().unwrap(),
            crate::params::Network::Regtest,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
            Some(5),
        )
        .unwrap();
        let mut client = CompactClient::from_channel(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy(),
        );
        let row = |b: u8| Utxo {
            outpoint: OutPoint {
                txid: [b; 32],
                n: 0,
            },
            address: String::new(),
            script: Vec::new(),
            value: 2_000_000,
            height: 5,
            class: UtxoClass::PqOwned,
            cents: 0,
        };
        // another cause first: held, no marker
        let lost = gate::GateError::InputProvenance {
            outpoint: "x".into(),
            why: "its creating transaction has no such output".into(),
        };
        w.store
            .set_provenance(
                &row(1).outpoint,
                &lost.to_string(),
                gate::PROVENANCE_CLASSIFIER,
            )
            .unwrap();
        let run = w.store.begin_found().unwrap();
        let mut rows = vec![row(1)];
        assert_eq!(
            hold_unproven(&w, &run, &mut client, &mut rows, None, &HashMap::new())
                .await
                .unwrap(),
            1
        );
        assert!(!w.has_held_yed().unwrap());
        // a coin its creating TRANSFER assigns YED: held, and the wallet is marked
        let carries = gate::GateError::InputCarriesYed {
            outpoint: format!("{}:0", crate::tx::txid_hex(&[2; 32])),
            payload: "transfer",
        };
        w.store
            .set_provenance(
                &row(2).outpoint,
                &carries.to_string(),
                gate::PROVENANCE_CLASSIFIER,
            )
            .unwrap();
        let mut rows = vec![row(1), row(2)];
        assert_eq!(
            hold_unproven(&w, &run, &mut client, &mut rows, None, &HashMap::new())
                .await
                .unwrap(),
            2
        );
        assert!(rows.iter().all(|u| u.class == UtxoClass::Held));
        assert!(w.has_held_yed().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Step 2c touches no class but YEC and PQ_OWNED (tokens, vaults, carriers, held, the fee
    /// reserve keep theirs).
    #[test]
    fn hold_by_provenance_touches_only_plain_classes() {
        for c in [
            UtxoClass::Yec,
            UtxoClass::FeeReserve,
            UtxoClass::Token,
            UtxoClass::PendingToken,
            UtxoClass::Vault,
            UtxoClass::Carrier,
            UtxoClass::UnknownP2sh,
            UtxoClass::Held,
            UtxoClass::PqOwned,
            UtxoClass::Foreign,
        ] {
            let mut rows = vec![Utxo {
                outpoint: OutPoint {
                    txid: [1; 32],
                    n: 0,
                },
                address: String::new(),
                script: Vec::new(),
                value: 50_000,
                height: 1,
                class: c,
                cents: 0,
            }];
            let n = hold_by_provenance(&mut rows, |_| false);
            let plain = matches!(c, UtxoClass::Yec | UtxoClass::PqOwned);
            assert_eq!(n, plain as usize, "{c:?}");
            assert_eq!(rows[0].class, if plain { UtxoClass::Held } else { c });
        }
    }

    fn info(t: &str, verdict: &str, burned: i64) -> YedTxInfo {
        YedTxInfo {
            r#type: t.into(),
            verdict: verdict.into(),
            burned,
            ..Default::default()
        }
    }

    #[test]
    fn labels_follow_the_verdict() {
        assert_eq!(
            label_for(&info("mint", "ok", 0), 0, 10_000),
            ("minted $100.00".into(), 10_000)
        );
        assert_eq!(
            label_for(&info("mint", "mintpol-no-price", 0), 0, 0),
            ("VOID mint (mintpol-no-price)".into(), 0)
        );
        assert_eq!(
            label_for(&info("transfer", "ok", 0), 500, 250),
            ("sent $2.50".into(), -250)
        );
        assert_eq!(
            label_for(&info("transfer", "ok", 0), 0, 250),
            ("received $2.50".into(), 250)
        );
        assert_eq!(
            label_for(&info("transfer", "ok", 0), 500, 500),
            ("self-transfer".into(), 0)
        );
        assert_eq!(
            label_for(&info("transfer", "xfer-conservation", 500), 500, 0),
            (
                "transfer refused (xfer-conservation), burned $5.00".into(),
                -500
            )
        );
        assert_eq!(
            label_for(&info("redeem", "ok", 10_000), 10_000, 0),
            ("redeemed, burned $100.00".into(), -10_000)
        );
        assert_eq!(
            label_for(&info("", "ok", 700), 700, 0),
            ("burned $7.00".into(), -700)
        );
        assert_eq!(
            label_for(&info("notice", "ok", 0), 0, 0),
            ("notice".into(), 0)
        );
        let mut e = info("transfer", "expired", 0);
        e.expired = true;
        assert_eq!(label_for(&e, 500, 0), ("expired".into(), 0));
    }

    #[test]
    fn advance_mints_follows_the_history() {
        use crate::keys;
        use crate::params::Network;
        use crate::store::{MintKind, MintRow, Store};
        let seed = keys::seed_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let w = Wallet::from_parts(
            Store::open_in_memory().unwrap(),
            Network::Regtest,
            &seed,
            None,
        )
        .unwrap();
        let row = MintRow {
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
            fee_zat: 0,
            payee: String::new(),
            attest_fee_zat: 0,
            attest_payee: String::new(),
            residual_zat: 0,
            bundle: vec![],
            bundle_seqs: String::new(),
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
        let id = w.store.insert_mint(&row).unwrap();
        let seen = |txid: [u8; 32], height: u64| HistoryRow {
            txid,
            height,
            yec_delta: 0,
            has_payload: false,
            pending: false,
            shielded: false,
            yed_delta: 0,
            kind: String::new(),
            verdict: String::new(),
            label: String::new(),
            labelled: true,
        };
        // Nothing seen yet: still CarrierSent.
        assert!(advance_mints(&w, 481, 481).unwrap().is_empty());
        w.store.upsert_history(&seen([3; 32], 481)).unwrap();
        assert_eq!(
            advance_mints(&w, 481, 481).unwrap(),
            vec![(id, MintState::CarrierConfirmed)]
        );
        // The window closes at 518: tip 514 is the last open tip (514 + 4 <= 518).
        assert!(advance_mints(&w, 514, 514).unwrap().is_empty());
        assert_eq!(
            advance_mints(&w, 515, 515).unwrap(),
            vec![(id, MintState::Lapsed)]
        );
        // A second row that finishes: MainSent → Done with the verdict.
        let id2 = w
            .store
            .insert_mint(&MintRow {
                carrier_txid: [4; 32],
                ..row.clone()
            })
            .unwrap();
        w.store.upsert_history(&seen([4; 32], 482)).unwrap();
        assert_eq!(
            advance_mints(&w, 482, 482).unwrap(),
            vec![(id2, MintState::CarrierConfirmed)]
        );
        w.store
            .set_mint_state(id2, MintState::MainSent, Some(&[5; 32]), None, "")
            .unwrap();
        assert!(advance_mints(&w, 483, 483).unwrap().is_empty());
        w.store
            .upsert_history(&HistoryRow {
                verdict: "ok".into(),
                ..seen([5; 32], 484)
            })
            .unwrap();
        assert_eq!(
            advance_mints(&w, 484, 484).unwrap(),
            vec![(id2, MintState::Done)]
        );
        assert!(w
            .store
            .mint(id2)
            .unwrap()
            .unwrap()
            .note
            .contains("verdict ok"));
        // A third whose carrier never confirms: Failed once the expiry passed.
        let id3 = w
            .store
            .insert_mint(&MintRow {
                carrier_txid: [6; 32],
                ..row
            })
            .unwrap();
        assert!(advance_mints(&w, 518, 518).unwrap().is_empty());
        // The expiry height itself is not read yet: nothing is given up.
        assert!(advance_mints(&w, 530, 518).unwrap().is_empty());
        assert_eq!(
            advance_mints(&w, 519, 519).unwrap(),
            vec![(id3, MintState::Failed)]
        );
        // It is on the chain after all: held again, to be swept.
        w.store.upsert_history(&seen([6; 32], 512)).unwrap();
        assert_eq!(
            advance_mints(&w, 531, 531).unwrap(),
            vec![(id3, MintState::Lapsed)]
        );
        // So is a main transaction found after its row lapsed.
        w.store
            .set_mint_state(id3, MintState::Lapsed, Some(&[7; 32]), None, "")
            .unwrap();
        w.store.upsert_history(&seen([7; 32], 513)).unwrap();
        assert_eq!(
            advance_mints(&w, 532, 532).unwrap(),
            vec![(id3, MintState::Done)]
        );
        assert!(w.store.mint(id).unwrap().unwrap().state.in_flight());
        let mut c = info("redeem", "ok", 10_000);
        c.path = "claim".into();
        assert_eq!(
            label_for(&c, 10_000, 0),
            ("claimed vault, burned $100.00".into(), -10_000)
        );
    }

    /// Y2: the server's `spendPending` locks an own vault `spent-by` a spend this wallet did not
    /// broadcast, and releases that lock once the server stops reporting it; a spend this
    /// wallet broadcast (its own pending record) is never released here.
    #[test]
    fn server_reported_pending_spends_lock_and_release_the_vault() {
        let w = {
            let seed = crate::keys::seed_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
            crate::wallet::Wallet::from_parts(
                crate::store::Store::open_in_memory().unwrap(),
                crate::params::Network::Regtest,
                &seed,
                None,
            )
            .unwrap()
        };
        let op = OutPoint {
            txid: [0xef; 32],
            n: 0,
        };
        let spender = txid_hex(&[0x5e; 32]);
        let lock_of = |w: &Wallet| {
            w.store
                .locks()
                .unwrap()
                .into_iter()
                .find(|l| l.outpoint == op)
                .map(|l| l.reason)
        };
        let mut v = crate::net::rpc::YedVault {
            spend_pending: true,
            spend_txid: spender.clone(),
            ..Default::default()
        };
        note_pending_spend(&w, &op, &v).unwrap();
        assert_eq!(lock_of(&w), Some(format!("spent-by:{spender}")));
        // Still pending: unchanged. No longer pending: released.
        note_pending_spend(&w, &op, &v).unwrap();
        assert_eq!(lock_of(&w), Some(format!("spent-by:{spender}")));
        v.spend_pending = false;
        v.spend_txid.clear();
        note_pending_spend(&w, &op, &v).unwrap();
        assert_eq!(lock_of(&w), None);
        // An own broadcast: the server not (yet) reporting it does not release it.
        let own = [0x6f; 32];
        w.store.insert_pending_tx(&own, &[1], 530).unwrap();
        w.store
            .lock(&op, &format!("spent-by:{}", txid_hex(&own)), 530)
            .unwrap();
        note_pending_spend(&w, &op, &v).unwrap();
        assert_eq!(lock_of(&w), Some(format!("spent-by:{}", txid_hex(&own))));
    }

    // ---- review YEW-REVIEW-5 L1: step 2c's bounds

    /// A failed fetch is not asked for again until its wait is over; the wait doubles per
    /// failure up to a day; a verified answer clears it; the state persists in the store and a
    /// server change (the reset) clears it.
    #[test]
    fn provenance_fetch_backoff() {
        assert_eq!(check_backoff_secs(1), 60);
        assert_eq!(check_backoff_secs(2), 120);
        assert_eq!(check_backoff_secs(5), 960);
        assert_eq!(check_backoff_secs(40), CHECK_BACKOFF_MAX_SECS);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut m = HashMap::new();
        assert!(is_due(&m, &a, 1_000));
        note_fetch(&mut m, &a, false, 1_000);
        assert!(!is_due(&m, &a, 1_059) && is_due(&m, &a, 1_060));
        note_fetch(&mut m, &a, false, 1_060);
        assert!(!is_due(&m, &a, 1_179) && is_due(&m, &a, 1_180));
        assert!(is_due(&m, &b, 1_000), "another parent is not affected");
        note_fetch(&mut m, &b, false, 1_000);
        note_fetch(&mut m, &a, true, 1_180);
        assert!(is_due(&m, &a, 0), "cleared by a verified answer");
        let seed = keys::seed_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let w = Wallet::from_parts(
            crate::store::Store::open_in_memory().unwrap(),
            crate::params::Network::Regtest,
            &seed,
            None,
        )
        .unwrap();
        w.set_provenance_backoff(&m).unwrap();
        assert_eq!(w.provenance_backoff(), m);
        w.reset_provenance_backoff().unwrap();
        assert!(w.provenance_backoff().is_empty());
    }

    /// join_all completes every future whatever order they finish in; within gives up after its
    /// duration (a server that never answers holds one fetch at most that long).
    #[tokio::test]
    async fn provenance_fetch_join_and_timeout() {
        let futs: Vec<_> = [30u64, 5, 15, 0]
            .into_iter()
            .map(|ms| async move {
                crate::net::yellowback::pause(std::time::Duration::from_millis(ms)).await;
                ms
            })
            .collect();
        let started = std::time::Instant::now();
        assert_eq!(join_all(futs).await, vec![30, 5, 15, 0]);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(45),
            "run together"
        );
        let never = std::future::pending::<()>();
        assert_eq!(
            within(std::time::Duration::from_millis(10), never).await,
            None
        );
        assert_eq!(
            within(std::time::Duration::from_secs(5), async { 7 }).await,
            Some(7)
        );
    }

    /// W-P1 (the beta2 walkthrough, testnet-yb-fast: Vault active, no YED module, so lightwalletd
    /// registers no Yellowback service): the post-quantum addresses the sync looks up through the
    /// stock taddr methods do not depend on the service. On testnet (and mainnet) a fresh wallet
    /// that no server has answered yet looks up both of Receive's post-quantum addresses (the
    /// `tqf…` Falcon key and the `tqs…` SLH-DSA key of every derived external key); on regtest the
    /// Falcon keys follow the server's terms, the SLH-DSA keys are looked up always.
    #[test]
    fn plain_pq_lookups_do_not_need_the_yellowback_service() {
        use crate::params::Network;
        const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        for network in [Network::Testnet, Network::Mainnet, Network::Regtest] {
            let w = Wallet::from_parts(
                crate::store::Store::open_in_memory().unwrap(),
                network,
                &seed,
                None,
            )
            .unwrap();
            assert!(w.terms_refused().is_none());
            let (falcon, pq) = plain_pq_keys(&w).unwrap();
            let external: Vec<_> = w
                .addresses()
                .unwrap()
                .into_iter()
                .filter(|r| r.hd_chain() == Some(crate::keys::Chain::External))
                .collect();
            assert!(!external.is_empty());
            for row in &external {
                // what Receive hands out for this key (`api::receive_address` PqSlh / PqFalcon)
                let slh = w.pq_owner_id(row.index);
                let fal = w
                    .falcon_holder_id(row)
                    .expect("an HD key has a Falcon pair");
                assert_eq!(pq.get(&slh), Some(&row.hash160), "{network:?} SLH-DSA");
                let addr = keys::encode_pq_yec(network, &slh).unwrap();
                assert_eq!(keys::parse_pq_yec_address(network, &addr).unwrap(), slh);
                if network == Network::Regtest {
                    assert!(!falcon_announced(&w));
                    assert!(!pq.contains_key(&fal), "regtest: Falcon follows the server");
                } else {
                    assert!(falcon_announced(&w), "{network:?}: Falcon is compiled in");
                    assert_eq!(pq.get(&fal), Some(&row.hash160), "{network:?} Falcon");
                    assert!(falcon.contains_key(&fal));
                }
            }
            // and the Bonsai key of every external key, on the test networks only
            let bonsai = pq.keys().filter(|id| is_bonsai(id)).count();
            if network == Network::Mainnet {
                assert_eq!(bonsai, 0);
            } else {
                assert_eq!(bonsai, external.len());
                let id = w.bonsai_key_id(external[0].index).unwrap();
                assert_eq!(pq.get(&id), Some(&external[0].hash160));
            }
            if network == Network::Testnet {
                let a = keys::encode_pq_yec(network, &w.pq_owner_id(external[0].index)).unwrap();
                assert!(a.starts_with("tqs"), "{a}");
                let f = keys::encode_pq_yec(network, &w.falcon_holder_id(&external[0]).unwrap())
                    .unwrap();
                assert!(f.starts_with("tqf"), "{f}");
            }
        }
    }

    /// A server that does not index post-quantum addresses refuses them: lightwalletd-dd before
    /// q/pqaddr with `INVALID_ARGUMENT`, the yodl baseline with `UNKNOWN` "Invalid address" (a
    /// plain Go error). Either switches the PQ lookups off for the run instead of failing the
    /// sync (now that they run without the Yellowback service too, W-P1); any other error stays
    /// an error.
    #[test]
    fn a_server_without_pq_addresses_does_not_fail_the_sync() {
        let st = |code, m: &str| NetError::Status(tonic::Status::new(code, m));
        assert!(pq_refused(&st(
            tonic::Code::InvalidArgument,
            "invalid address"
        )));
        assert!(pq_refused(&st(tonic::Code::Unknown, "Invalid address")));
        assert!(!pq_refused(&st(tonic::Code::Unknown, "Cache is empty")));
        assert!(!pq_refused(&st(
            tonic::Code::Unavailable,
            "Invalid address"
        )));
    }
}
