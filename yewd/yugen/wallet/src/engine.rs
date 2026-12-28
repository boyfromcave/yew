// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet operations behind the `yugen_*` RPCs (yewd/yugen/docs/node-interface.md, W-FINAL).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use yugen_ref::address::FullAddress;
use yugen_ref::keys::AddrId;
use yugen_ref::params::*;
use yugen_ref::registry::Registry;
use yugen_ref::request::{issue_day, PaymentRequest};
use yugen_ref::transfer::{self, FLAG_LEAFFEE};
use yugen_ref::tree::Path as TPath;
use yugen_ref::vectors::{public_json, witness_json};
use yugen_ref::wallet::{BuildParams, Built, Output, Spend};

use zeroize::Zeroizing;

use crate::account::Account;
use crate::coins;
use crate::node::{clip, clip_to, ListError, Rpc};
use crate::scan::{apply_block, BlockData};
use crate::store::{h, hx, HostLists, HostRead, HostRetry, NoteRec, PendingSend, Store, Submitted};
use crate::tx::{self, TxIn, TxOut, YugenTx};
use crate::yaddr::{self, Choice, Static, YugenAddress};

/// Pads a memo to 512 bytes (§10.1); empty for none.
fn memo_pad(memo: Option<&str>) -> Result<Vec<u8>, String> {
    Ok(match memo.filter(|m| !m.is_empty()) {
        None => Vec::new(),
        Some(m) => {
            if m.len() > MEMO_LEN {
                return Err(format!("memo longer than {MEMO_LEN} bytes"));
            }
            let mut b = m.as_bytes().to_vec();
            b.resize(MEMO_LEN, 0);
            b
        }
    })
}

pub struct Engine {
    pub dir: PathBuf,
    pub node: Rpc,
    pub st: Store,
    /// The account on viewing keys ([`Engine::open_view`]): the engine holds no seed and no
    /// signing key (decision record Y-W13 §5.1).
    pub acct: Account,
    /// The queued payment (its id) this run is sending, named to the façade with the signing
    /// request so that it states the intent from its own record.
    pub queued: Option<u32>,
    /// The prover binary (this executable), run as `prove a|b`.
    pub prover: PathBuf,
    /// The mailbox host pair (M3), from `-yugenhosts`.
    pub hosts: Option<crate::hosts::Pair>,
    /// The chain scan writes its state every this many blocks ([`SCAN_CHECKPOINT_BLOCKS`]).
    pub checkpoint_every: u32,
    /// yewd's `-mustspend=<nf>[,<nf>]` (decision record Y-W13, seventh review round, A2): the
    /// payment of this run REPLACES earlier signed transfers that yewd's node has not shown:
    /// it must spend the notes with these nullifiers (hex), whatever spend is pending on
    /// them, so that at most one of the replaced transfers and this one can be mined. yewd
    /// puts the same nullifiers into the signing request and its signer refuses a transfer
    /// that does not spend them; a payment that cannot spend them is refused here.
    pub must_spend: Vec<String>,
    /// The bundlers a transfer goes to first (`-yugenbundler`, decision record
    /// yugen-bundler-first, rule 4), tried in order; empty: the leaf goes to the node.
    pub bundlers: Vec<yewd_bundler_client::Bundler>,
    /// Blocks a bundler has to get an accepted transfer mined before the one leaf fallback
    /// (`-yugenbundlerwait`, rule 5; default 8).
    pub bundler_wait: u32,
    /// The pause between two submissions of a transfer the bundlers refuse for capacity
    /// ([`yewd_bundler_client::CAPACITY_RETRY`]).
    pub capacity_retry: Duration,
    /// How the last submission of this run left the wallet ("bundler", "leaf", "leaf-fallback")
    /// and the bundler that took it, for the operation's answer.
    pub last_route: Option<(String, Option<String>)>,
    /// How long one [`Engine::sync`] works on a host session before it stops at the next saved
    /// step and leaves the rest to the next run ([`SESSION_BUDGET`]).
    pub session_budget: Duration,
    /// When every call to the hosts in one run is over ([`HOSTS_DEADLINE`]).
    pub hosts_deadline: Duration,
    /// Held while this engine lives ([`crate::store::lock`]).
    _lock: std::fs::File,
}

/// A host session's share of one run: a long range is read in many short runs, between which
/// yewd serves the user's calls (it runs one engine at a time).
pub const SESSION_BUDGET: Duration = Duration::from_secs(60);
/// When every call to the hosts in one run is over, from the run's start. Doubled after a run it
/// ended before one more list was read, at most twice: yewd stops a run at 1,800 s.
pub const HOSTS_DEADLINE: Duration = Duration::from_secs(300);
const HOSTS_DEADLINE_DOUBLINGS: u32 = 2;

/// The most notes one sync asks a loopback node about ([`Engine::hold_mempool_spends`]).
const MEMPOOL_CHECKS: usize = 256;

/// The longest reason of a failed payment or sync kept in the state (the wallet's own words
/// around at most one text of another machine).
const REASON_MAX: usize = 600;

/// How far a host session came.
enum Session {
    /// Complete: the number of notes credited.
    Complete(usize),
    /// It got further, all of it saved, and goes on in the next run.
    Partial(String),
    /// The hosts are not at the session's boundary, or are past the wallet's node.
    Waiting(String),
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// How often a chain scan writes its state (blocks): a catch-up that a run's time limit
/// (yewd's `-yugentimeout`) stops keeps what it read, and the next run goes on from there
/// (decision record Y-W13, third review round, item 2).
pub const SCAN_CHECKPOINT_BLOCKS: u32 = 500;

pub struct Info {
    pub activation: u32,
    pub branch_id: u32,
    pub tip: u32,
}

/// Resubmissions to the bundlers of a transfer its bundler no longer knows (review Y3).
const BUNDLER_RESUBMITS: u32 = 3;

/// The scanned blocks whose hashes are kept: above the node's deepest reorganisation
/// (`MAX_REORG_LENGTH`, 99 blocks).
pub const REORG_WINDOW: u32 = 100;

/// The blocks past a transfer's expiry height after which ycashd gives it up and releases its
/// notes (ycashd `YUGEN_DEPOSIT_REORG_MARGIN`).
pub const NODE_RELEASE_MARGIN: u32 = 10;

/// Attempts at a queued payment before it fails for good (third review round, M4).
pub const QUEUED_TRIES: u32 = 3;

/// Finished submitted transfers kept in the state.
const SUBMITTED_DONE_KEPT: usize = 64;

/// The engine directory's folder of submitted transfers' bytes (removed when each is over).
pub const PENDING_TX_DIR: &str = "pending-tx";

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

impl Engine {
    /// The first step of both ways to open `dir`: takes its lock, then reads its state. A state
    /// file that cannot be read is refused, never replaced by a new account: the queue and the
    /// open transfers are in it.
    fn load(dir: &Path, network: u8) -> Result<(std::fs::File, Store), String> {
        let lock = crate::store::lock(dir)?;
        match Store::load(dir) {
            Some(s) => Ok((lock, s)),
            None if Store::path(dir).exists() => Err(format!("{} cannot be read: nothing was changed", Store::path(dir).display())),
            None => Ok((lock, Store { network, ..Default::default() })),
        }
    }

    /// The last step of both: the engine on the state and the account, with the records an
    /// earlier run left settled ([`Engine::reopen_ended`], [`Engine::date_marks`],
    /// [`Engine::settle_queued`]).
    fn opened(dir: &Path, node: Rpc, st: Store, acct: Account, lock: std::fs::File) -> Result<Self, String> {
        let mut e = Engine { dir: dir.into(), node, st, acct, queued: None, prover: std::env::current_exe().map_err(err)?, hosts: None, checkpoint_every: SCAN_CHECKPOINT_BLOCKS, must_spend: Vec::new(),
            bundlers: Vec::new(), bundler_wait: yewd_bundler_client::DEFAULT_WAIT_BLOCKS, capacity_retry: yewd_bundler_client::CAPACITY_RETRY, last_route: None, session_budget: SESSION_BUDGET, hosts_deadline: HOSTS_DEADLINE, _lock: lock };
        e.reopen_ended();
        e.date_marks();
        e.settle_queued();
        Ok(e)
    }

    /// Opens `dir` on the account's viewing keys (decision record Y-W13 §5.1): the engine can
    /// scan and build, and signs no spend. `relay` is its line to the signer through the façade
    /// (`rkh_d` of new addresses, the signature of a transfer). The state keeps the account
    /// seed's fingerprint, so a bundle of another account is refused. A state file that
    /// still holds a seed (an earlier yewd) is refused here: the façade moves that seed into the
    /// signer and rewrites the file without it first.
    pub fn open_view(dir: &Path, node: Rpc, network: u8, view: &crate::account::ViewKeys, relay: Option<crate::account::Relay>) -> Result<Self, String> {
        if view.network != network {
            return Err("the key bundle is of another network".into());
        }
        let (lock, mut st) = Self::load(dir, network)?;
        if !st.legacy_seed.is_empty() {
            return Err("the wallet state still holds a seed of an earlier yewd: it moves into the signer first".into());
        }
        if st.seed_fp.is_empty() {
            st.seed_fp = view.seed_fp.clone();
        } else if st.seed_fp != view.seed_fp {
            return Err("the key bundle is not this Yugen account's".into());
        }
        let mut table = std::collections::BTreeMap::new();
        for (d, r) in st.rkh.borrow().iter() {
            if let (Some(d), Some(r)) = (hex::decode(d).ok().and_then(|b| <[u8; 7]>::try_from(b).ok()), hex::decode(r).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())) {
                table.insert(d, r);
            }
        }
        let fresh = !Store::path(dir).exists();
        let acct = Account::from_view(view, table, relay);
        acct.ensure(&[AddrId::stat(0)])?;
        let e = Self::opened(dir, node, st, acct, lock)?;
        if fresh {
            e.save()?;
        }
        Ok(e)
    }
    /// Opens `dir` on the account seed, as ycashd runs the engine (`-seedfd=N`, build feature
    /// `node-seed`; CL-9): the engine derives every key and signs its own transfers. A state
    /// file of the same seed opens whatever engine wrote it (an earlier engine's, the seed still
    /// in it, too: the seed is checked and the file rewritten without it). The seed itself stays
    /// in the caller's wiped buffer; the account keeps the keys derived from it.
    #[cfg(feature = "node-seed")]
    pub fn open_seed(dir: &Path, node: Rpc, network: u8, seed: &[u8]) -> Result<Self, String> {
        let fp = crate::store::seed_fingerprint(seed);
        let (lock, mut st) = Self::load(dir, network)?;
        if st.network != network {
            return Err("the wallet state is of another network".into());
        }
        if !st.legacy_seed.is_empty() {
            let legacy = Zeroizing::new(hex::decode(&st.legacy_seed.0).map_err(|_| "the wallet state holds a malformed seed".to_string())?);
            if !crate::store::ct_eq(legacy.as_slice(), seed) {
                return Err("the wallet state holds another seed".into());
            }
        }
        if st.seed_fp.is_empty() {
            st.seed_fp = fp;
        } else if st.seed_fp != fp {
            return Err("the supplied seed is not this Yugen account's seed".into());
        }
        let migrate = !st.legacy_seed.is_empty() || !Store::path(dir).exists();
        let acct = Account::from_seed(seed, network).ok_or("seed refused (spec §4)")?;
        let mut e = Self::opened(dir, node, st, acct, lock)?;
        let released = e.follow_node_release();
        if migrate || released > 0 {
            e.save()?;
            e.st.legacy_seed.clear();
        }
        Ok(e)
    }

    /// ycashd clears `notes[].pending` of a transfer that can no longer be mined, in the state
    /// file between engine runs (`yugenwallet::ReleasePendingSpend`). An open submitted record
    /// one of whose notes is unspent, not pending and not held through a rewind was released so:
    /// it ends `unmined`, its other notes and held spends are released with it, its bytes are
    /// removed. The engine itself never leaves such a note (it marks the notes before the
    /// record and puts a held spend back before the record is read). ycashd does so only past the
    /// transfer's expiry height and [`NODE_RELEASE_MARGIN`] blocks, so a record whose window by
    /// that rule is not scanned is left open: one that [`Engine::reopen_ended`] opened again has
    /// free notes too, and can still be mined. Answers the records ended.
    pub fn follow_node_release(&mut self) -> usize {
        let Some(at) = self.st.scanned else { return 0 };
        let held: std::collections::BTreeSet<String> = self.st.held_pending.iter().map(|x| x.0.clone()).collect();
        let released: Vec<String> = self
            .st
            .submitted
            .iter()
            .filter(|s| s.state == "submitted" && at > s.expiry.saturating_add(NODE_RELEASE_MARGIN))
            .filter(|s| self.st.notes.iter().any(|n| s.nfs.contains(&n.nf) && n.spent_in.is_none() && n.pending.is_none() && !held.contains(&n.nf)))
            .map(|s| s.txid.clone())
            .collect();
        let scanned = self.st.scanned;
        for txid in &released {
            for n in self.st.notes.iter_mut().filter(|n| n.pending.as_deref() == Some(txid.as_str()) && n.spent_in.is_none()) {
                n.pending = None;
                n.pending_expiry = None;
            }
            self.st.held_pending.retain(|x| &x.1 != txid);
            if let Some(s) = self.st.submitted.iter_mut().find(|s| &s.txid == txid && s.state == "submitted") {
                s.state = "unmined".into();
                s.decided = scanned;
                s.node_state = Some("released-by-node".into());
            }
            for p in self.st.pending_sends.iter_mut().filter(|p| p.txid.as_deref() == Some(txid.as_str())) {
                p.state = "unmined".into();
                p.error = Some(format!("its transfer {txid} can no longer be mined (the node released its notes): it was not paid; send it again"));
            }
            let _ = std::fs::remove_file(self.dir.join(PENDING_TX_DIR).join(format!("{txid}.hex")));
        }
        released.len()
    }
    /// Uses the host pair: static address 0 names the two hosts, and static-address payments are
    /// found only through them.
    pub fn set_hosts(&mut self, p: crate::hosts::Pair) {
        self.acct.by_hosts = true;
        self.hosts = Some(p);
    }
    /// Static address 0: with hosts, the address naming them (its short form is what users see).
    pub fn my_static(&self) -> FullAddress {
        match &self.hosts {
            Some(p) => self.acct.static_address_hosts(0, &p.names),
            None => self.acct.static_address(0),
        }
    }
    /// A short address resolved through the hosts (§12.3), or an error naming what is missing.
    /// A short address this wallet has resolved at an earlier sync session; resolving a new one
    /// waits for the next session (§17.8: no host query outside the schedule).
    fn resolve_short(&self, flags: u8, sa: &[u8; 32]) -> Result<FullAddress, String> {
        if self.hosts.is_none() {
            return Err("this Yugen address needs its record from a mailbox host (spec §12.3): start with -yugenhosts".into());
        }
        self.cached(flags, sa).ok_or_else(|| "this Yugen address is resolved at the next scheduled sync (spec §17.8): send it with yugen_send, which queues it".into())
    }
    pub fn save(&self) -> Result<(), String> {
        if self.acct.is_view() {
            *self.st.rkh.borrow_mut() = self.acct.rkh_table().iter().map(|(d, r)| (hex::encode(d), hex::encode(r))).collect();
        }
        self.st.save(&self.dir).map_err(err)
    }

    pub fn info(&self) -> Result<Info, String> {
        let v = self.node.call("yugen_getinfo", json!([])).map_err(err)?;
        Ok(Info {
            activation: v["activation_height"].as_u64().ok_or("yugen_getinfo: activation_height")? as u32,
            branch_id: v["branch_id"].as_u64().unwrap_or(BRANCH_ID as u64) as u32,
            tip: v["tip_height"].as_u64().ok_or("yugen_getinfo: tip_height")? as u32,
        })
    }

    /// Scans the node's blocks from activation (or the last scanned) to the tip: the wallet's own
    /// node, not a host, so this runs on every call (on-chain request payments, change, spends).
    /// The state is written (atomically: a new file renamed over the old) every
    /// `checkpoint_every` blocks and at the end, so a scan that is stopped or fails keeps every
    /// block up to its last checkpoint and the next one goes on from there; a block that failed
    /// half way is never written.
    pub fn chain_scan(&mut self) -> Result<Info, String> {
        let i = self.info()?;
        self.check_reorg(&i)?;
        let from = self.st.scanned.map(|h| h + 1).unwrap_or(i.activation);
        let every = self.checkpoint_every.max(1);
        for hgt in from..=i.tip {
            let v = self.node.call("yugen_getblockdata", json!([hgt])).map_err(err)?;
            let b = BlockData::from_json(&v)?;
            if let Err(e) = apply_block(&mut self.st, &self.acct, &b, i.activation, i.branch_id) {
                self.keep_address_keys();
                return Err(e);
            }
            // (a node that names no hash leaves the block unchecked)
            if let Some(hash) = b.hash.or_else(|| self.block_hash(hgt).ok()) {
                self.st.hashes.insert(hgt, hash);
            }
            let keep = hgt.saturating_sub(REORG_WINDOW);
            self.st.hashes.retain(|h, _| *h > keep);
            if (hgt - from + 1).is_multiple_of(every) && hgt < i.tip {
                self.save()?;
            }
        }
        self.follow_submitted(i.tip);
        self.save()?;
        Ok(i)
    }

    /// Eighth review round, 5: a scan that stops on a block (the façade's relay answers only so
    /// many address identifiers in one run, and outputs planted with the account's outgoing
    /// tags make a view account ask for one each) writes the address keys it has fetched into
    /// the last checkpoint's state, and nothing else of the half-applied block. The next run
    /// starts with them and asks only for the rest, so the stop is not permanent: every run
    /// gets as many identifiers further as the relay allows. A failure here changes nothing
    /// (the scan's own error is what the caller sees).
    fn keep_address_keys(&self) {
        if !self.acct.is_view() {
            return;
        }
        if let Some(saved) = Store::load(&self.dir) {
            *saved.rkh.borrow_mut() = self.acct.rkh_table().iter().map(|(d, r)| (hex::encode(d), hex::encode(r))).collect();
            let _ = saved.save(&self.dir);
        }
    }

    /// The node's hash of block `h` (display hex).
    fn block_hash(&self, h: u32) -> Result<String, String> {
        let v = self.node.call("getblockhash", json!([h])).map_err(err)?;
        v.as_str().map(String::from).ok_or_else(|| "getblockhash".to_string())
    }

    /// Reorg handling (third review round): the last scanned block's hash is checked against
    /// the node's; when it differs (or the node's chain is now shorter) the scan goes back to
    /// the highest block of the kept window (`REORG_WINDOW`, above the node's deepest reorg)
    /// whose hash still matches and rewinds the state to it; with no match in the window it
    /// starts again from activation ([`Engine::rescan`]). A state of an earlier engine (no
    /// hashes kept) is not checked until it has scanned a block with this one.
    fn check_reorg(&mut self, i: &Info) -> Result<(), String> {
        let Some(s) = self.st.scanned else { return Ok(()) };
        if self.st.hashes.is_empty() {
            return Ok(());
        }
        // fifth review round, G: a node whose tip is below what this wallet has scanned is
        // behind (still syncing, or another node): nothing is rewound on its word
        // Sixth review round, 10: unless its chain differs from the one scanned at a kept
        // height at or below its tip (a reorganisation to a shorter, heavier chain), which is
        // rewound as any other.
        if i.tip < s {
            let below = self.st.hashes.range(..=i.tip).next_back().map(|(h, x)| (*h, x.clone()));
            match below {
                Some((h, kept)) if self.block_hash(h)? != kept => {}
                _ => return Err(format!("the node is behind this wallet: its tip {} is below the last scanned block {s}; nothing was changed (wait for the node to catch up)", i.tip)),
            }
        } else if let Some((h, kept)) = self.st.hashes.range(..=s).next_back().map(|(h, x)| (*h, x.clone())) {
            // the last scanned block's hash, else (a block the node named no hash for) the
            // highest one kept: a match means no reorganisation, never a rewind of one block
            // per scan
            if self.block_hash(h)? == kept {
                return Ok(());
            }
        }
        let mut fork = None;
        let kept: Vec<(u32, String)> = self.st.hashes.iter().rev().map(|(h, x)| (*h, x.clone())).collect();
        for (h, x) in kept {
            if h > i.tip {
                continue;
            }
            if self.block_hash(h)? == x {
                fork = Some(h);
                break;
            }
        }
        match fork {
            Some(f) => {
                eprintln!("yewd-yugen: the chain was reorganised above block {f}: the wallet goes back to it");
                self.rewind(f, i.activation);
            }
            None => {
                eprintln!("yewd-yugen: the chain was reorganised below the kept window: the wallet scans again from activation");
                self.rescan();
            }
        }
        self.save()
    }

    /// Takes the state back to the end of block `f`: the note tree, the blocks' sizes and
    /// hashes, the notes found above it (found again if still on the chain), the spends
    /// above it (spendable again, or pending on this wallet's own transfer), the scan's tag
    /// hits above it, and a host session past it (the next one fetches from there).
    pub fn rewind(&mut self, f: u32, activation: u32) {
        let size = self.st.size_at(f) as usize;
        let last = self.st.scanned.unwrap_or(f);
        // pending spends of notes found above the fork are held until those notes are found again
        // a note is kept by its leaf, not by its recorded height: a leaf below the kept size
        // is in a block at or below `f`, and the scan resumes above it, so it is never found again
        for n in self.st.notes.iter().filter(|n| (n.pos as usize) >= size && n.pending.is_some() && n.spent_in.is_none()) {
            if !self.st.held_pending.iter().any(|x| x.0 == n.nf) {
                self.st.held_pending.push((n.nf.clone(), n.pending.clone().unwrap_or_default(), Some(held_expiry(n.pending_expiry, last))));
            }
        }
        self.st.leaves.truncate(size);
        self.st.sizes.retain(|h, _| *h <= f);
        self.st.hashes.retain(|h, _| *h <= f);
        self.st.notes.retain(|n| (n.pos as usize) < size);
        // a recorded height above `f` is corrected to the block that holds the leaf
        let heights: Vec<Option<u32>> = self.st.notes.iter().map(|n| if n.height > f { self.st.output_at(n.pos, 0).map(|o| o.0) } else { None }).collect();
        for (n, h) in self.st.notes.iter_mut().zip(heights) {
            if let Some(h) = h {
                n.height = h.min(f);
            }
        }
        for n in self.st.notes.iter_mut().filter(|n| n.spent_height.is_some_and(|h| h > f)) {
            n.spent_in = None;
            n.spent_height = None;
        }
        for v in self.st.otag_hits.values_mut() {
            v.retain(|x| x.height <= f);
        }
        self.unmine(Some(f));
        self.st.spends.retain(|h, _| *h <= f);
        self.st.spends_from = self.st.spends_from.map(|h| h.min(f + 1));
        if self.st.host_read.as_ref().is_some_and(|p| p.to > f) {
            self.st.host_read = None;
        }
        if self.st.host_lists.as_ref().is_some_and(|p| p.at > f) {
            self.st.host_lists = None;
        }
        if self.st.host_synced.is_some_and(|h| h > f) {
            let b = crate::schedule::boundary(f);
            self.st.host_synced = (b >= activation).then_some(b);
        }
        self.st.scanned = Some(f);
    }

    /// Forgets everything the scan derived from the chain, so the next scan starts again from
    /// activation (`yugen_rescan`, yewd's `-rescan`): the note tree, the notes, the blocks'
    /// sizes and hashes, the tag hits and the host sessions. What the wallet issued or chose
    /// (requests, counters, queued payments, resolved addresses) stays.
    pub fn rescan(&mut self) {
        let last = self.st.scanned.unwrap_or(0);
        // fifth review round, G (L8): the spends this wallet has submitted and not seen mined
        // stay pending through the rescan (an earlier engine's ones too, which no submitted
        // record names): the notes are found again and put back on them
        for n in self.st.notes.iter().filter(|n| n.pending.is_some() && n.spent_in.is_none()) {
            if !self.st.held_pending.iter().any(|x| x.0 == n.nf) {
                self.st.held_pending.push((n.nf.clone(), n.pending.clone().unwrap_or_default(), Some(held_expiry(n.pending_expiry, last))));
            }
        }
        self.st.leaves.clear();
        self.st.sizes.clear();
        self.st.hashes.clear();
        self.st.notes.clear();
        self.st.otag_hits.clear();
        self.unmine(None);
        self.st.spends.clear();
        self.st.spends_from = None;
        self.st.host_read = None;
        self.st.host_lists = None;
        self.st.host_synced = None;
        self.st.scanned = None;
    }

    /// Transfers seen mined above `f`, and those found unmined by a scan above `f` (all with
    /// `None`), are open again: a later scan decides them again (fifth review round, C).
    fn unmine(&mut self, f: Option<u32>) {
        let above = |h: Option<u32>| f.is_none_or(|f| h.is_some_and(|h| h > f));
        for s in self.st.submitted.iter_mut().filter(|s| (s.state == "mined" && above(s.height)) || ((s.state == "unmined" || s.state == "unknown") && above(s.decided))) {
            s.state = "submitted".into();
            s.height = None;
            s.decided = None;
            for p in self.st.pending_sends.iter_mut().filter(|p| p.txid.as_deref() == Some(s.txid.as_str())) {
                p.state = "submitted".into();
                p.error = None;
            }
        }
    }

    /// Follows the transfers this wallet submitted (third review round, M4), after a scan:
    /// one whose note a scanned block spends is `mined`; one whose expiry height is scanned
    /// without that is `unmined`, and the notes it would have spent are spendable again
    /// (`unknown` when another transaction spent its note and nothing is kept to compare with
    /// that block: paid or not, the wallet cannot say); one
    /// still open is looked up on the node (`gettransferstatus` of its first nullifier) and,
    /// when the node no longer knows it and it can still be mined, submitted again from the
    /// copy kept at submission (the same bytes: the node takes a copy it holds as accepted).
    /// A queued payment's record follows its transfer. A spend of an earlier engine's file
    /// (no expiry kept) is released once the node no longer knows its nullifier.
    pub fn follow_submitted(&mut self, tip: u32) {
        let Some(scanned) = self.st.scanned else { return };
        // spends held through a rescan go back on their notes once the scan finds them again;
        // one whose expiry has passed with the margin is dropped
        let mut held = std::mem::take(&mut self.st.held_pending);
        held.retain(|(nf, txid, exp)| {
            if exp.is_some_and(|e| scanned >= e.saturating_add(REORG_WINDOW)) {
                return false;
            }
            match self.st.notes.iter_mut().find(|n| &n.nf == nf) {
                Some(n) => {
                    if n.spent_in.is_none() && n.pending.is_none() {
                        n.pending = Some(txid.clone());
                        n.pending_expiry = *exp;
                    }
                    false
                }
                None => true,
            }
        });
        self.st.held_pending = held;
        // a note an open transfer spends is pending on it (again, after a rewind or a rescan)
        // (one past its window takes no note: this scan ends it)
        for s in self.st.submitted.iter().filter(|s| s.state == "submitted" && scanned < s.expiry.saturating_add(REORG_WINDOW)) {
            for n in self.st.notes.iter_mut().filter(|n| n.spent_in.is_none() && n.pending.is_none() && s.nfs.contains(&n.nf)) {
                n.pending = Some(s.txid.clone());
                n.pending_expiry = Some(s.expiry);
            }
        }
        let mut changed = Vec::new();
        for k in 0..self.st.submitted.len() {
            let s = self.st.submitted[k].clone();
            if s.state != "submitted" {
                continue;
            }
            // mined at the height of the block that spent its notes (not the scan's end)
            let mined = self.st.notes.iter().filter(|n| n.spent_in.as_deref() == Some(s.txid.as_str())).map(|n| n.spent_height.unwrap_or(scanned)).min();
            if let Some(h) = mined {
                // kept: a reorganisation can mine it again in a bundle, under another txid
                if let Some(o) = self.outputs_in(k, h) {
                    self.st.submitted[k].outputs = Some(o);
                }
            }
            let mined = mined.or_else(|| self.mined_in_bundle(k));
            let past = scanned >= s.expiry.saturating_add(REORG_WINDOW);
            // (what a block that spent its note can be compared with)
            let comparable = past && (s.outputs.is_some() || self.pending_tx(&s.txid).is_some());
            let e = &mut self.st.submitted[k];
            if let Some(h) = mined {
                e.state = "mined".into();
                e.height = Some(h);
            } else if past {
                // fifth review round, C: not at the expiry height itself, where a reorganisation
                // of a block or two could still mine it after its notes were released
                let other = self.st.notes.iter().any(|n| n.spent_in.is_some() && s.nfs.contains(&n.nf));
                e.state = if other && !comparable { "unknown" } else { "unmined" }.into();
                e.decided = Some(scanned);
            } else if s.route.as_deref() == Some("bundler") {
                self.follow_bundled(k, tip);
                continue;
            } else {
                let st = s.nfs.first().and_then(|nf| self.node.call("gettransferstatus", json!([nf])).ok());
                let ns = st.as_ref().and_then(|v| v["state"].as_str()).map(String::from);
                // a leaf-fallback is sent once and never again (decision record
                // yugen-bundler-first, rule 5 limits)
                if ns.as_deref() == Some("unknown") && tip.saturating_add(4) <= s.expiry && s.route.as_deref() != Some("leaf-fallback") {
                    if let Some(hexs) = self.pending_tx(&s.txid) {
                        if self.node.call("submittransfer", json!([{"tx": hexs, "route": "leaf"}])).is_ok() {
                            self.st.submitted[k].resubmitted += 1;
                        }
                    }
                }
                self.st.submitted[k].node_state = ns;
                continue;
            }
            changed.push(k);
        }
        let mut over = Vec::new();
        for k in changed {
            let s = self.st.submitted[k].clone();
            over.push(s.txid.clone());
            if s.state == "unmined" || s.state == "unknown" {
                for n in self.st.notes.iter_mut().filter(|n| n.pending.as_deref() == Some(s.txid.as_str()) && n.spent_in.is_none()) {
                    // a note that another open transfer spends stays pending, on that transfer
                    let open = self.st.submitted.iter().find(|o| o.state == "submitted" && scanned < o.expiry.saturating_add(REORG_WINDOW) && o.nfs.contains(&n.nf));
                    n.pending = open.map(|o| o.txid.clone());
                    n.pending_expiry = open.map(|o| o.expiry);
                }
            }
            for p in self.st.pending_sends.iter_mut().filter(|p| p.txid.as_deref() == Some(s.txid.as_str())) {
                p.state = s.state.clone();
                let other = self.st.notes.iter().filter(|n| s.nfs.contains(&n.nf)).find_map(|n| n.spent_in.clone());
                p.error = match (s.state.as_str(), other) {
                    ("mined", _) => None,
                    ("unknown", x) => Some(format!("a note of its transfer {} was spent by transaction {}: this wallet cannot tell whether it was paid; ask the recipient before sending it again", s.txid, x.unwrap_or_default())),
                    (_, Some(x)) => Some(format!("a note of its transfer {} was spent by transaction {x}, whose block does not hold its outputs: it was not paid; send it again", s.txid)),
                    (_, None) => Some(format!("its transfer {} was not mined by its expiry height {} ({} blocks later it is still not on chain): it was not paid, and its notes are spendable again; send it again", s.txid, s.expiry, REORG_WINDOW)),
                };
            }
        }
        // the bytes go once the state says that they are not needed
        if !over.is_empty() && self.save().is_ok() {
            for t in over {
                let _ = std::fs::remove_file(self.dir.join(PENDING_TX_DIR).join(format!("{t}.hex")));
            }
        }
        // spends whose transfer is past its expiry, or (an earlier engine's) unknown to the node
        let mut legacy = Vec::new();
        for n in self.st.notes.iter_mut().filter(|n| n.pending.is_some() && n.spent_in.is_none()) {
            match n.pending_expiry {
                Some(e) if scanned >= e.saturating_add(REORG_WINDOW) => {
                    n.pending = None;
                    n.pending_expiry = None;
                }
                Some(_) => {}
                None => legacy.push(n.nf.clone()),
            }
        }
        for nf in legacy {
            let unknown = self.node.call("gettransferstatus", json!([nf])).ok().is_some_and(|v| v["state"].as_str() == Some("unknown"));
            if unknown {
                if let Some(n) = self.st.notes.iter_mut().find(|n| n.nf == nf) {
                    n.pending = None;
                }
            }
        }
        // the most recent finished records only
        let done = self.st.submitted.iter().filter(|s| s.state != "submitted").count();
        let mut drop_n = done.saturating_sub(SUBMITTED_DONE_KEPT);
        self.st.submitted.retain(|s| {
            if drop_n > 0 && s.state != "submitted" {
                drop_n -= 1;
                return false;
            }
            true
        });
    }

    /// The height at which submitted transfer `k` was mined in a bundle: the node lists it there
    /// under the bundle's txid, so it is known by its two outputs, which stand side by side in the
    /// block's part of the note tree and in the transfer's bytes.
    fn mined_in_bundle(&mut self, k: usize) -> Option<u32> {
        let s = &self.st.submitted[k];
        let at = self.st.notes.iter().filter(|n| n.spent_in.is_some() && s.nfs.contains(&n.nf)).find_map(|n| n.spent_height)?;
        // kept: the bytes go once it is mined, and a reorganisation can open it again
        self.st.submitted[k].outputs = Some(self.outputs_in(k, at)?);
        Some(at)
    }

    /// The two outputs of submitted transfer `k` (from its record, else its bytes) if block `at`
    /// added them to the note tree.
    fn outputs_in(&self, k: usize, at: u32) -> Option<String> {
        let s = &self.st.submitted[k];
        let bytes = s.outputs.clone().or_else(|| self.pending_tx(&s.txid))?;
        let block = self.st.size_at(at.checked_sub(1)?) as usize..self.st.size_at(at) as usize;
        self.st.leaves.get(block)?.windows(2).map(|w| w.concat()).find(|o| bytes.contains(o))
    }

    /// A transfer a bundler accepted (decision record yugen-bundler-first, rule 5): asks the
    /// bundler for it. The chain decides (review Y1): a bundler's `mined` is advisory, the
    /// scan sees the mining, and the wait bound keeps running until it does. When the bundler
    /// no longer knows it (a restart, or a record written before its answer) it is submitted
    /// to the bundlers again first (review Y3). When the bundler dropped it, it is still
    /// unknown, or it is not on chain `bundler_wait` blocks after the acceptance, and its
    /// anchor window still allows a leaf, the leaf goes to the node (route "leaf-fallback",
    /// logged); a leaf the node did not take is tried again at the next scan (review Y2).
    /// Its notes are released only by the scan, past its expiry and the reorganisation window.
    fn follow_bundled(&mut self, k: usize, tip: u32) {
        let s = self.st.submitted[k].clone();
        let url = s.bundler.clone().unwrap_or_default();
        let b = self.bundlers.iter().find(|b| b.url == url).cloned().or_else(|| yewd_bundler_client::Bundler::parse(&url).ok());
        use yewd_bundler_client::Status;
        let status = match (&b, s.nfs.first()) {
            (Some(b), Some(nf)) => b.status(nf),
            // no bundler recorded: the record was written before a bundler answered
            (None, Some(_)) => Ok(Status::Unknown),
            _ => Err("no nullifier recorded".into()),
        };
        let timed_out = tip >= s.since.unwrap_or(0).saturating_add(self.bundler_wait);
        let status = match status {
            Ok(Status::Dropped(r)) => Ok(Status::Dropped(clip(&r))),
            s => s,
        };
        let mut why = match &status {
            Ok(Status::Mined { .. }) => timed_out.then(|| format!("the bundler says mined, but it is not on chain {} blocks after the bundler's acceptance", self.bundler_wait)),
            Ok(Status::Dropped(r)) => Some(format!("the bundler dropped it ({r})")),
            Ok(Status::Unknown) => Some("the bundler no longer knows it".to_string()),
            _ if timed_out => Some(format!("not mined within {} blocks of the bundler's acceptance", self.bundler_wait)),
            _ => None,
        };
        self.st.submitted[k].node_state = Some(match &status {
            Ok(Status::Mined { .. }) => "bundler:mined".into(),
            Ok(Status::Dropped(r)) => format!("bundler:dropped:{r}"),
            Ok(Status::Pending) => "bundler:pending".into(),
            Ok(Status::Unknown) => "bundler:unknown".into(),
            Err(_) => "bundler:unreachable".into(),
        });
        let late = tip.saturating_add(4) > s.expiry;
        if matches!(status, Ok(Status::Unknown)) && s.resubmitted < BUNDLER_RESUBMITS && !late && !self.bundlers.is_empty() {
            if let Some(hexs) = self.pending_tx(&s.txid) {
                let out = yewd_bundler_client::submit_first(&self.bundlers, "leaf", &hexs);
                let e = &mut self.st.submitted[k];
                e.resubmitted += 1;
                match out {
                    yewd_bundler_client::Outcome::Accepted { url, .. } => {
                        eprintln!("yewd-yugen: transfer {} resubmitted to the bundler {url}", s.txid);
                        e.bundler = Some(url);
                        e.since = Some(tip);
                        e.node_state = Some("bundler:resubmitted".into());
                        return;
                    }
                    yewd_bundler_client::Outcome::Verdict { reason, .. } => why = Some(format!("the bundler refused it again ({})", clip(&reason))),
                    _ => {}
                }
            }
        }
        let Some(why) = why else { return };
        if late {
            // past what a leaf can still make: it ends `unmined` at its expiry (rule 8)
            return;
        }
        let Some(hexs) = self.pending_tx(&s.txid) else { return };
        eprintln!("yewd-yugen: transfer {} at bundler {url}: {why}; broadcasting its leaf (route leaf-fallback)", s.txid);
        match self.node_leaf(&hexs) {
            Ok(_) => self.st.submitted[k].route = Some("leaf-fallback".into()),
            // a lost answer: the node may hold it; followed as a leaf
            Err((code, _)) if !node_refused(code) => self.st.submitted[k].route = Some("leaf-fallback".into()),
            Err((code, m)) => {
                // review Y2: not taken; still followed through the bundler, tried again
                eprintln!("yewd-yugen: the leaf of transfer {} was not taken ({code}: {m}); trying again at the next scan", s.txid);
                self.st.submitted[k].node_state = Some(format!("leaf-fallback-refused:{m}"));
            }
        }
    }

    /// The transfers this wallet submitted and their state (`yugen_listsubmitted` in the
    /// engine's interface; also in a sync's answer).
    pub fn submitted_json(&self) -> Value {
        json!(self.st.submitted.iter().map(|s| json!({"txid": s.txid, "state": s.state, "expiry": s.expiry, "height": s.height,
            "queued": s.queued, "node_state": s.node_state, "resubmitted": s.resubmitted,
            "submit_route": s.route.as_deref().unwrap_or("leaf"), "bundler": s.bundler})).collect::<Vec<_>>())
    }

    /// A record an earlier engine ended as `failed`, of a transfer that did not go to the node
    /// alone, is open again while its window is not scanned: watched by the scan (its bytes are
    /// not kept), and its payment takes its state ([`Engine::settle_queued`]).
    fn reopen_ended(&mut self) {
        let scanned = self.st.scanned.unwrap_or(0);
        for s in self.st.submitted.iter_mut().filter(|s| s.state == "failed" && s.route.as_deref() != Some("leaf") && scanned < s.expiry.saturating_add(REORG_WINDOW)) {
            s.state = "submitted".into();
        }
    }

    /// A mark an earlier engine left without an expiry, on a note that an open transfer spends,
    /// takes that transfer's expiry: it is held to that transfer's window like any other.
    fn date_marks(&mut self) {
        let open = |sub: &[Submitted], nf: &str| sub.iter().find(|s| s.state == "submitted" && s.nfs.iter().any(|n| n == nf)).map(|s| s.expiry);
        for n in self.st.notes.iter_mut().filter(|n| n.pending.is_some() && n.pending_expiry.is_none() && n.spent_in.is_none()) {
            n.pending_expiry = open(&self.st.submitted, &n.nf);
        }
        for h in self.st.held_pending.iter_mut().filter(|h| h.2.is_none()) {
            h.2 = open(&self.st.submitted, &h.0);
        }
    }

    /// A queued payment takes the state of its transfer on record: in the write that
    /// records the transfer, before the hand-over, and when the state is opened. A transfer
    /// that is `unmined`, or `failed` with route `leaf` (an earlier engine's), pays nothing:
    /// its payment waits. With several records of one payment the last one counts.
    fn settle_queued(&mut self) {
        for p in self.st.pending_sends.iter_mut().filter(|p| p.txid.is_none() && (p.state == "waiting" || p.state == "failed")) {
            if let Some(s) = self.st.submitted.iter().rev().find(|s| s.queued == Some(p.id) && s.state != "failed" && s.state != "unmined") {
                p.state = if s.state == "mined" { "mined" } else { "submitted" }.into();
                p.txid = Some(s.txid.clone());
                p.expiry = Some(s.expiry);
                p.error = None;
            }
        }
    }

    /// Records a submitted transfer (and keeps its bytes, for a resubmission while it can
    /// still be mined).
    fn track(&mut self, tx_hex: &str, txid: &str, nfs: Vec<String>, expiry: u32, outputs: Option<String>) -> Result<(), String> {
        if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            crate::store::write_private(&self.dir.join(PENDING_TX_DIR), &format!("{txid}.hex"), tx_hex.as_bytes(), false).map_err(|e| format!("{e}: the transfer cannot be kept; not sent"))?;
        }
        self.st.submitted.push(Submitted {
            txid: txid.to_string(),
            nfs,
            expiry,
            state: "submitted".into(),
            height: None,
            queued: self.queued,
            node_state: None,
            resubmitted: 0,
            decided: None,
            // where it goes first: a run that ends before the answer leaves it to be followed there
            route: Some(if self.bundlers.is_empty() { "leaf" } else { "bundler" }.into()),
            bundler: None,
            since: self.st.scanned,
            outputs,
        });
        self.settle_queued();
        Ok(())
    }

    /// The bytes of submitted transfer `txid`, as kept by [`Engine::track`].
    fn pending_tx(&self, txid: &str) -> Option<String> {
        use std::os::unix::fs::OpenOptionsExt;
        if !(txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit())) {
            return None;
        }
        let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(self.dir.join(PENDING_TX_DIR).join(format!("{txid}.hex"))).ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(f, 8 << 20), &mut s).ok()?;
        (s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s)
    }

    /// The status of the fixed sync schedule and the balances (no host session).
    /// A user's `yugen_sync`: it also ends a pause that began at least `RETRY_MIN_SECS` ago, so
    /// the scheduler's next run (within about a minute, at its random time) asks the hosts again.
    pub fn sync_status(&mut self) -> Result<Value, String> {
        if let Some(x) = self.st.host_retry.as_mut().filter(|x| unix_now().abs_diff(x.since) >= crate::schedule::RETRY_MIN_SECS) {
            x.at = 0; // (the scan below saves it)
        }
        let i = self.chain_scan()?;
        Ok(json!({"tip": i.tip, "scanned": self.st.scanned, "hosts": self.hosts.is_some(),
                  "last_sync": self.st.host_synced, "next_sync": crate::schedule::next_boundary(i.tip.max(self.st.host_synced.unwrap_or(0))),
                  "sync_incomplete": self.st.sync_incomplete, "pending_sends": self.pending_json(), "submitted": self.submitted_json()}))
    }

    /// The scheduled sync (spec §17.8; ruling 16). Run by yewd's scheduler only, never on a
    /// user's request. Without hosts it is the chain scan. With hosts, at most one complete
    /// session per 16-block boundary: first the address queries (exactly `SYNC_ADDR_QUERIES` to
    /// each host, real ones for the oldest queued payments to short addresses, the rest cover),
    /// then the package buckets of every epoch since the last session (the fixed four lists per
    /// epoch); then the queued payments whose addresses are resolved are built and submitted.
    ///
    /// A session counts as run (`host_synced`, `host_epochs_version`) only when every epoch of
    /// its range was read. Until then `sync_incomplete` says why (it is written before the
    /// session starts, so a run that is stopped leaves it too). The epochs no later block can
    /// change are kept as read ([`HostRead`]), and the place within an epoch ([`HostLists`]); one
    /// run works `session_budget` on a session and the next goes on. A session that got
    /// no further is tried again after a growing pause ([`crate::schedule::retry_secs`]). The queued payments are worked in every one of these
    /// cases: they need the address step only, and nothing the hosts do later holds them.
    pub fn sync(&mut self) -> Result<Value, String> {
        let start = Instant::now();
        // (`seen` is saved by the scan)
        let now = unix_now();
        let slept = self.st.host_retry.as_mut().is_some_and(|x| now.saturating_sub(std::mem::replace(&mut x.seen, now)) > crate::schedule::RETRY_GAP_SECS);
        let i = self.chain_scan()?;
        let Some(p) = &self.hosts else {
            return Ok(json!({"tip": i.tip, "session": false}));
        };
        let names = p.names.clone();
        let Some(target) = crate::schedule::due(self.st.host_synced, i.tip, i.activation) else {
            return Ok(json!({"tip": i.tip, "session": false, "last_sync": self.st.host_synced, "next_sync": crate::schedule::next_boundary(i.tip)}));
        };
        // a session stopped within an epoch goes on, and ends, at the boundary it began with
        let due = target;
        let from = crate::hosts::package_from(self.st.host_synced, self.st.host_epochs_version, i.activation);
        let scanned = self.st.scanned.unwrap_or(0);
        self.st.host_lists = self.st.host_lists.take().filter(|l| {
            let epochs = crate::hosts::package_epochs(from, l.to);
            l.next < l.lists.len() && l.hosts == names && l.first == *epochs.start() && epochs.contains(&l.epoch) && l.to <= due && l.to <= l.at && l.at <= scanned && self.st.host_synced.is_none_or(|h| h < l.to)
        });
        let target = self.st.host_lists.as_ref().map_or(due, |l| l.to);
        // (a time further off than the longest pause is a clock that was set back)
        let paused = !slept && self.st.host_retry.as_ref().is_some_and(|x| x.hosts == names && x.at > now && x.at - now <= crate::schedule::RETRY_MAX_SECS);
        let mut until = start;
        let mut address_error = None;
        let out = if paused {
            Ok(Session::Waiting(self.st.sync_incomplete.clone().unwrap_or_default()))
        } else if start.elapsed() >= SESSION_BUDGET {
            Ok(Session::Partial(format!("the chain is scanned; the hosts' session of boundary {target} starts in the next run")))
        } else {
            let (failures, late) = self.st.host_retry.as_ref().filter(|x| x.hosts == names).map_or((0, 0), |x| (x.failures, x.late));
            self.pause(&names, failures.saturating_add(1), late);
            self.st.sync_incomplete = Some(format!("the session of boundary {target} was stopped before its end (the run's time limit, or yewd stopped)"));
            self.save()?;
            until = start + self.hosts_deadline * (1 << late.min(HOSTS_DEADLINE_DOUBLINGS));
            self.host_session(&i, target, start, until, &mut address_error)
        };
        if !paused {
            match &out {
                Ok(Session::Complete(_)) => {}
                Ok(Session::Partial(why)) => {
                    self.st.host_retry = None;
                    self.st.sync_incomplete = Some(clip_to(why, REASON_MAX));
                }
                Ok(Session::Waiting(why)) | Err(why) => {
                    // (no pause on record: the session got further before it failed)
                    let (failures, late) = self.st.host_retry.as_ref().filter(|x| x.hosts == names).map_or((1, 0), |x| (x.failures, x.late));
                    self.pause(&names, failures, if Instant::now() >= until { late.saturating_add(1) } else { 0 });
                    self.st.sync_incomplete = Some(clip_to(why, REASON_MAX));
                }
            }
            self.save()?;
        }
        if matches!(out, Ok(Session::Complete(_))) {
            self.hold_mempool_spends();
            self.save()?;
        }
        // 3. the payments whose addresses are now known
        let sent = self.work_queue(crate::schedule::boundary(i.tip))?;
        let mut answer = match out? {
            Session::Complete(n) => json!({"tip": i.tip, "session": true, "retry": target < due, "boundary": target, "via_hosts": n, "sent": sent,
                  "pending_sends": self.pending_json(), "submitted": self.submitted_json()}),
            _ => json!({"tip": i.tip, "session": false, "retry": true, "boundary": target, "sync_incomplete": self.st.sync_incomplete, "sent": sent}),
        };
        if let Some(m) = address_error {
            answer["address_error"] = json!(m);
        }
        Ok(answer)
    }

    fn pause(&mut self, hosts: &[String], failures: u32, late: u32) {
        let now = unix_now();
        self.st.host_retry = Some(HostRetry { hosts: hosts.to_vec(), failures, at: now + crate::schedule::retry_secs(failures), since: now, seen: now, late });
    }

    /// Builds and submits the queued payments whose addresses are resolved, each at most once
    /// per sync boundary.
    fn work_queue(&mut self, boundary: u32) -> Result<Vec<Value>, String> {
        let ready: Vec<PendingSend> = self
            .st
            .pending_sends
            .iter()
            .filter(|x| x.state == "waiting" && x.tried_at != Some(boundary) && self.cached_short(&x.to).is_some())
            .cloned()
            .collect();
        let mut sent = Vec::new();
        for ps in ready {
            self.queued = Some(ps.id);
            let r = self.send(&ps.to, ps.amount, ps.memo.as_deref());
            self.queued = None;
            // a transfer recorded before its submission whose answer was lost: it is followed
            let followed = self.st.submitted.iter().find(|s| s.queued == Some(ps.id) && s.state == "submitted").map(|s| (s.txid.clone(), s.expiry));
            let e = self.st.pending_sends.iter_mut().find(|x| x.id == ps.id).expect("queued");
            e.tried_at = Some(boundary);
            match r {
                Ok(v) => {
                    // submitted, not paid: the record follows the transfer until it is mined
                    // or expires (`follow_submitted`)
                    e.state = "submitted".into();
                    e.txid = v["txid"].as_str().map(String::from);
                    e.expiry = v["expiry"].as_u64().map(|x| x as u32);
                    e.error = None;
                    sent.push(v);
                }
                Err(m) if followed.is_some() => {
                    let (t, x) = followed.expect("some");
                    e.state = "submitted".into();
                    e.txid = Some(t);
                    e.expiry = Some(x);
                    e.error = Some(clip_to(&m, REASON_MAX));
                }
                Err(m) => {
                    // a refusal that can pass (a locked wallet, the signer or the node out of
                    // reach, notes still pending) is tried again at the next session; the
                    // payment fails for good after QUEUED_TRIES, or at once when yewd has no
                    // record of it to sign from
                    // yewd holding the queue while a signed payment is undecided is no try
                    if !m.contains("is not signed yet:") {
                        e.tries += 1;
                    }
                    if e.tries >= QUEUED_TRIES || m.contains("no intent is recorded") {
                        e.state = "failed".into();
                    }
                    e.error = Some(clip_to(&m, REASON_MAX));
                }
            }
            self.save()?;
        }
        Ok(sent)
    }

    /// Steps 1 and 2 of [`Engine::sync`]: the address queries, and the package lists up to
    /// `target`, epoch by epoch.
    ///
    /// What tells whether a found note is spent is this wallet's own record of the scanned
    /// blocks' nullifiers ([`Store::spends`]). It is brought back to the first epoch read
    /// **before** any list is asked for, by reading those blocks again from the node: which
    /// blocks are read never depends on what is found, and no nullifier of a note is sent
    /// anywhere.
    fn host_session(&mut self, i: &Info, target: u32, start: Instant, until: Instant, address_error: &mut Option<String>) -> Result<Session, String> {
        let scanned = self.st.scanned.ok_or("nothing is scanned yet")?;
        let p = self.hosts.as_mut().ok_or("no mailbox hosts")?;
        p.set_deadline(until);
        let names = p.names.clone();
        // the hosts serve the snapshot of `target` only once they have taken it (§17.5)
        let at = p.list_roots()?.h;
        if at < target {
            return Ok(Session::Waiting(format!("the hosts are at boundary {at}: the session of boundary {target} waits for them")));
        }
        if at > scanned {
            return Ok(Session::Waiting(format!("the hosts are at boundary {at}, past this wallet's node (block {scanned}): the session waits for the node")));
        }
        // 1. the queued payments' addresses: a failure or half the time left does not hold step 2
        let now = Instant::now();
        p.set_deadline(now + until.saturating_duration_since(now) / 2);
        *address_error = self.resolve_queued()?;
        self.hosts.as_mut().ok_or("no mailbox hosts")?.set_deadline(until);
        // 2. package buckets for the epochs since the last session
        let from = crate::hosts::package_from(self.st.host_synced, self.st.host_epochs_version, i.activation);
        let epochs = crate::hosts::package_epochs(from, target);
        let (first, last) = (*epochs.start(), *epochs.end());
        let next = self.st.host_read.as_ref().filter(|r| r.hosts == names && r.first == first && r.next > first && r.to <= target).map_or(first, |r| r.next);
        let next = self.st.host_lists.as_ref().map_or(next, |l| l.epoch);
        if !self.fill_spends(next.saturating_mul(MAILBOX_EPOCH_BLOCKS).max(i.activation), i.activation, start)? {
            let lo = self.st.spends_from.unwrap_or(scanned);
            return Ok(Session::Partial(format!("reading the scanned blocks again for their spends: block {lo}, down to {}", i.activation)));
        }
        let p = self.hosts.as_ref().ok_or("no mailbox hosts")?;
        let note_root = |h: u32| -> Result<crate::B48, String> {
            let v = self.node.call("yugen_getblockdata", json!([h])).map_err(err)?;
            Ok(v["root_after"].as_str().map(h48).unwrap_or_else(|| self.st.tree_at(h).root()))
        };
        let mut roots = p.package_roots(&note_root, target, scanned)?;
        if let Some(l) = self.st.host_lists.as_ref().filter(|l| l.at != roots.h) {
            (roots.h, roots.note_root) = (l.at, note_root(l.at)?);
        }
        let mut credited = 0;
        for epoch in next..=last {
            let mut l = match self.st.host_lists.take() {
                Some(l) => l,
                None => {
                    let (lists, own) = crate::hosts::Pair::epoch_plan(&self.acct, epoch)?;
                    HostLists { first, to: target, hosts: names.clone(), at: roots.h, epoch, lists, own, next: 0 }
                }
            };
            let (before, mut own) = (l.next, Vec::new());
            let read = self.hosts.as_ref().ok_or("no mailbox hosts")?.epoch_lists(&roots, &mut l, &|x| self.place(x, epoch), &mut own, &|| start.elapsed() < self.session_budget);
            // opened only here: this run asks for no more lists of the epoch
            let found = crate::hosts::Pair::open_own(&self.acct, own, i.branch_id)?;
            credited += self.credit(found, target);
            let (n, of) = (l.next, l.lists.len());
            if n > before {
                self.st.host_retry = None;
            }
            if n < of {
                // a host that refuses may no longer serve this boundary: start the epoch again
                self.st.host_lists = (!matches!(read, Err(ListError::Refused(_) | ListError::Bad(_)))).then_some(l);
                self.save()?;
                return match read {
                    Ok(()) => Ok(Session::Partial(format!("reading the package lists: {n} of {of} of mailbox epoch {epoch}, of {first} to {last}"))),
                    Err(ListError::Link(m) | ListError::Refused(m) | ListError::Bad(m)) => Err(m),
                };
            }
            if epoch < last {
                if crate::hosts::epoch_closed(epoch, target) {
                    self.st.host_read = Some(HostRead { first, next: epoch + 1, to: target, hosts: names.clone() });
                }
                let over = start.elapsed() >= self.session_budget;
                if over {
                    let (lists, own) = crate::hosts::Pair::epoch_plan(&self.acct, epoch + 1)?;
                    self.st.host_lists = Some(HostLists { epoch: epoch + 1, lists, own, next: 0, ..l });
                }
                self.save()?;
                if over {
                    return Ok(Session::Partial(format!("reading the package lists: mailbox epoch {epoch} of {first} to {last} is read")));
                }
            }
        }
        self.st.sync_incomplete = None;
        self.st.host_read = None;
        self.st.host_lists = None;
        self.st.host_retry = None;
        self.st.host_synced = Some(target);
        self.st.host_epochs_version = crate::hosts::HOST_EPOCHS_VERSION;
        // the next session finds notes in blocks from its first epoch on: the rest is dropped
        let keep = crate::hosts::package_epochs(target, target).start().saturating_mul(MAILBOX_EPOCH_BLOCKS);
        self.st.spends.retain(|h, _| *h >= keep);
        self.st.spends_from = self.st.spends_from.map(|h| h.max(keep));
        self.save()?;
        Ok(Session::Complete(credited))
    }

    /// Address queries for the oldest waiting payments (needs beyond the count wait). A failure
    /// of the hosts is returned and shown on these payments; they wait for the next session.
    fn resolve_queued(&mut self) -> Result<Option<String>, String> {
        let mut needs: Vec<(u32, u8, [u8; 32])> = Vec::new();
        for ps in self.st.pending_sends.iter().filter(|x| x.state == "waiting") {
            if let Ok(YugenAddress { stat: Static::Short(f, sa), .. }) = YugenAddress::decode(&ps.to, self.st.network) {
                if !self.st.resolved.contains_key(&short_key(f, &sa)) {
                    needs.push((ps.id, f, sa));
                }
            }
        }
        let asks: Vec<(u8, [u8; 32])> = needs.iter().map(|(_, f, sa)| (*f, *sa)).collect();
        let outcomes = self.hosts.as_ref().ok_or("no mailbox hosts")?.resolve_session(self.st.network, &asks);
        let failed = outcomes.as_ref().err().map(|m| clip_to(m, REASON_MAX));
        for ps in self.st.pending_sends.iter_mut().filter(|x| needs.iter().any(|(id, ..)| *id == x.id)) {
            ps.error = failed.clone();
        }
        for ((id, f, sa), o) in needs.iter().zip(outcomes.unwrap_or_default()) {
            match o {
                crate::hosts::Resolution::Resolved(a) if a.valid() && a.network == self.st.network => {
                    self.st.resolved.insert(short_key(*f, sa), hex::encode(a.to_bytes()));
                }
                crate::hosts::Resolution::Invalid => {
                    for ps in self.st.pending_sends.iter_mut().filter(|x| x.id == *id) {
                        ps.state = "invalid-record".into();
                        ps.error = Some("this Yugen address has an invalid record at its hosts".into());
                    }
                }
                _ => {}
            }
        }
        if !needs.is_empty() {
            self.save()?;
        }
        Ok(failed)
    }

    /// Brings [`Store::spends`] back to block `first`: the scanned blocks below its start are read
    /// again from the node, downwards, each checked against the note tree of the scan (the same
    /// commitments at the same positions). Saved every `checkpoint_every` blocks; `false` when
    /// the run's budget is used up first.
    fn fill_spends(&mut self, first: u32, activation: u32, start: Instant) -> Result<bool, String> {
        let mut lo = match (self.st.spends_from, self.st.scanned) {
            (Some(h), _) => h,
            (None, Some(s)) => s + 1,
            (None, None) => return Err("nothing is scanned yet".into()),
        };
        let every = self.checkpoint_every.max(1);
        let mut n = 0;
        while lo > first {
            let hgt = lo - 1;
            let v = self.node.call("yugen_getblockdata", json!([hgt])).map_err(err)?;
            let b = BlockData::from_json(&v)?;
            let before = if hgt == activation { 1 } else { self.st.size_at(hgt - 1) };
            let same = b.height == hgt
                && before + 2 * b.transfers.len() as u64 == self.st.size_at(hgt)
                && b.transfers.iter().flat_map(|(_, t)| t.cm.iter()).zip(before as usize..).all(|(cm, k)| self.st.leaves.get(k).is_some_and(|l| *l == hx(cm)));
            if !same {
                return Err(format!("block {hgt}: the node's transfers are not the ones this wallet scanned"));
            }
            self.st.keep_spends(&b);
            lo = hgt;
            n += 1;
            let over = start.elapsed() >= self.session_budget;
            if n % every == 0 || over {
                self.st.host_retry = None;
                self.save()?;
            }
            if over && lo > first {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The height and txid of a package entry's output, by this wallet's own scan: the entry's
    /// commitment is the leaf at its position, and its output number and first nullifier are
    /// those of the transfer that appended it, in a block a package of `epoch` can be in. What a
    /// host states of the height and the txid is not read. A scanned transfer whose txid is not
    /// 32 bytes of hex (the node gave none) is refused: no note is credited without its txid.
    fn place(&self, x: &crate::hosts::Entry, epoch: u32) -> Result<(u32, String), String> {
        let fault = |m: &str| format!("host fault: {m}");
        let (height, k, j) = self.st.output_at(x.pos, epoch.saturating_mul(MAILBOX_EPOCH_BLOCKS)).filter(|_| self.st.leaves.get(x.pos as usize).is_some_and(|l| *l == hx(&x.cm))).ok_or_else(|| fault("a package is not in the note tree at its position"))?;
        let epoch_end = epoch.saturating_add(1).saturating_mul(MAILBOX_EPOCH_BLOCKS).saturating_add(ANCHOR_WINDOW);
        if height <= epoch.saturating_mul(MAILBOX_EPOCH_BLOCKS) || height >= epoch_end || self.st.spends_from.is_none_or(|h| h > height) {
            return Err(fault(&format!("a package of block {height} is listed under mailbox epoch {epoch}")));
        }
        // the row: the transfer's txid, then the kept characters of its two nullifiers
        let row = self.st.spends.get(&height).and_then(|b| b.get(k)).and_then(|r| r.split_at_checked(r.len().checked_sub(2 * crate::store::NF_KEPT)?));
        match row {
            // (a node that gave the transfer no txid: nothing is credited without one)
            Some((txid, nfs)) if j == x.j && nfs.starts_with(&hx(&x.nf1)[..crate::store::NF_KEPT]) => match hex::decode(txid) {
                Ok(t) if t.len() == 32 => Ok((height, txid.to_string())),
                _ => Err(format!("node fault: the scan of block {height} holds no txid for a transfer; scan again from activation (yugen_rescan)")),
            },
            _ => Err(fault(&format!("a package of block {height} does not name its transfer"))),
        }
    }

    /// Credits the notes the hosts handed over, checked against the wallet's own scan when they
    /// were read ([`Engine::place`]); one is spent when a scanned block spends it. Returns the
    /// number of new notes.
    fn credit(&mut self, found: Vec<NoteRec>, target: u32) -> usize {
        // (a note above `target`, from hosts already past it, is the next session's)
        let notes: Vec<NoteRec> = found.into_iter().filter(|f| f.height <= target && !self.st.notes.iter().any(|n| n.nf == f.nf && n.spent_in.is_some())).collect();
        // (the record is read with no note too: the time to the next epoch's lists is the same)
        let spends = self.st.spends_of(&notes.iter().map(|f| f.nf.clone()).collect::<Vec<_>>());
        let mut new = 0;
        for f in notes {
            let k = match self.st.notes.iter().position(|n| n.nf == f.nf) {
                Some(k) => k,
                None => {
                    new += 1;
                    self.st.notes.push(f);
                    self.st.notes.len() - 1
                }
            };
            let n = &mut self.st.notes[k];
            if let Some((height, txid)) = spends.get(&n.nf) {
                n.spent_in = Some(txid.clone());
                n.spent_height = Some(*height);
                n.pending = None;
            }
        }
        new
    }

    /// A note another copy of this wallet is spending: pending when the node has the spend in
    /// its mempool. The question names the note, so it goes to a node on a loopback address
    /// only (as [`Engine::dummy`]'s); with a remote node such a note is spendable here until a
    /// scanned block spends it. The hold ends as any pending spend's does, by its expiry
    /// height: the latest the transfer can have.
    fn hold_mempool_spends(&mut self) {
        if !self.node.is_loopback() {
            return;
        }
        let expiry = self.st.scanned.map(|s| s.saturating_add(ANCHOR_WINDOW));
        for n in self.st.notes.iter_mut().rev().filter(|n| n.v > 0 && n.spent_in.is_none() && n.pending.is_none()).take(MEMPOOL_CHECKS) {
            let Ok(st) = self.node.call("gettransferstatus", json!([n.nf])) else { return };
            if let (Some("mempool"), Some(txid)) = (st["state"].as_str(), st["txid"].as_str()) {
                if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    n.pending = Some(txid.to_string());
                    n.pending_expiry = expiry;
                }
            }
        }
    }

    fn pending_json(&self) -> Value {
        json!(self.st.pending_sends.iter().map(|p| json!({"id": p.id, "to": p.to, "amount": coins(p.amount), "state": p.state,
            "queued": p.queued, "txid": p.txid, "expiry": p.expiry, "tries": p.tries, "error": p.error})).collect::<Vec<_>>())
    }

    /// The full address of a short Yugen address this wallet has resolved before.
    fn cached_short(&self, to: &str) -> Option<FullAddress> {
        match YugenAddress::decode(to, self.st.network).ok()?.stat {
            Static::Short(f, sa) => self.cached(f, &sa),
            Static::Full(a) => Some(a),
        }
    }
    fn cached(&self, f: u8, sa: &[u8; 32]) -> Option<FullAddress> {
        let b = hex::decode(self.st.resolved.get(&short_key(f, sa))?).ok()?;
        FullAddress::from_bytes(&b)
    }

    /// Balances (ruling 16): `spendable` (found, under the wallet's anchor, unspent); `pending`
    /// (found but not yet under an anchor, or spent in a transfer not yet mined: change);
    /// `outgoing_pending` (payments to short addresses waiting for the next sync, and the notes
    /// held by sends not yet mined: at a bundler or as a leaf in the mempool, so an in-flight
    /// send never shows as 0 with nothing pending; its change is in it until it is mined; ycashd
    /// counts the waiting payments only). A payment to this wallet's short address is found only by the sync session after it is mined, so it
    /// appears at that session, as pending first if it is not yet anchored.
    pub fn balances(&mut self) -> Result<Value, String> {
        let i = self.chain_scan()?;
        let ha = transfer::wallet_anchor(i.tip);
        let size = if ha >= i.activation { self.st.size_at(ha) } else { 0 };
        let mut spendable = 0;
        let mut pending = 0;
        let mut in_flight = 0;
        for n in self.st.notes.iter().filter(|n| n.spent_in.is_none() && n.v > 0) {
            if n.applied && n.pending.is_none() && n.pos < size {
                spendable += n.v;
            } else if n.pending.is_none() {
                pending += n.v;
            } else {
                // beta6: held by a send not yet mined (at a bundler, or its leaf in the mempool)
                in_flight += n.v;
            }
        }
        let out: u64 = in_flight + self.st.pending_sends.iter().filter(|p| p.state == "waiting").map(|p| p.amount).sum::<u64>();
        Ok(json!({"spendable": coins(spendable), "pending": coins(pending), "outgoing_pending": coins(out),
                  "last_sync": self.st.host_synced, "next_sync": crate::schedule::next_boundary(i.tip)}))
    }

    pub fn new_request(&mut self) -> Result<String, String> {
        let tip = self.node.call("getblockcount", json!([])).map_err(err)?.as_u64().unwrap_or(0) as u32;
        let day = issue_day(tip);
        let c = self.st.requests.iter().filter(|(d, _)| *d == day).count() as u16;
        self.acct.ensure(&[AddrId::req(day, c)])?;
        self.st.requests.push((day, c));
        self.save()?;
        Ok(self.acct.request(day, c).to_string())
    }

    pub fn balance(&self) -> f64 {
        coins(self.st.balance())
    }

    pub fn list_received(&self) -> Value {
        json!(self
            .st
            .notes
            .iter()
            .map(|n| json!({"txid": n.txid, "height": n.height, "amount": coins(n.v), "pos": n.pos, "applied": n.applied,
                            "spent": n.spent_in.is_some(), "nf": n.nf, "memo": n.memo_text()}))
            .collect::<Vec<_>>())
    }

    fn anchor(&self, i: &Info) -> Result<(u32, [u8; 32]), String> {
        let ha = transfer::wallet_anchor(i.tip);
        if ha < i.activation {
            return Err(format!("no anchor yet: tip {} gives anchor {ha} below activation {}", i.tip, i.activation));
        }
        let hash = self.node.call("getblockhash", json!([ha])).map_err(err)?;
        let mut b = hex::decode(hash.as_str().ok_or("getblockhash")?).map_err(err)?;
        b.reverse(); // internal byte order (W-RPC-3)
        Ok((ha, b.try_into().map_err(|_| "block hash length")?))
    }

    /// A dummy spend at anchor `ha` (spec §5.6): `c` is the smallest counter not yet used with
    /// that anchor height. "Used" is read from the chain, not only from this wallet's state: a
    /// wallet restored from its seed alone has no counter record, so each candidate's nullifier
    /// is looked up on the node (`gettransferstatus`, which matches either spend of a pending
    /// transfer) and a counter whose nullifier is already mined or pending is skipped.
    ///
    /// The lookup sends candidate nullifiers, which are linkable to this wallet's next transfer,
    /// so it is made only when the node is on a loopback address (`Rpc::is_loopback`). With a
    /// remote backend the wallet keeps to its own record for the anchor height, and with no record
    /// (the first dummy at that height in this state, e.g. after a restore) starts at a counter
    /// drawn uniformly from [2^31, 2^32 - 2^20): a value a wallet that kept its record never
    /// reaches (it starts at 0). Two restores without a record, each making a transfer (at most two
    /// dummy counters) at the same anchor height, share a counter with probability about
    /// 3·2^-31 per transfer pair; the outcome is a refused transfer, no funds at risk (SPEC-215,
    /// `yugen-spec` `spec/decisions.md`). The nullifier stays a function of the seed, the anchor height and `c`
    /// (§7.7: `c` is wallet state, not a free byte; this wallet is its own signer and keeps the
    /// record of §7.7's signer rule).
    pub fn dummy(&mut self, ha: u32) -> Result<Spend, String> {
        let probe = self.node.is_loopback();
        let mut c = match self.st.dummy_next.get(&ha) {
            Some(n) => *n,
            None if probe => 0,
            None => random_dummy_start(),
        };
        if probe {
            loop {
                let dx = yugen_ref::note::dummy_preimage(&self.acct.wallet.keys.rsk, &self.acct.wallet.keys.nk, ha, c);
                let nf = yugen_ref::note::nullifier_dummy(&dx);
                let st = self.node.call("gettransferstatus", json!([hex::encode(nf)])).map_err(err)?;
                if st["state"].as_str() == Some("unknown") {
                    break;
                }
                c = c.checked_add(1).ok_or("dummy counter exhausted")?;
            }
        }
        self.st.dummy_next.insert(ha, c.checked_add(1).ok_or("dummy counter exhausted")?);
        // anchors leave the window: keep the record of the recent ones only
        let keep = ha.saturating_sub(4096);
        self.st.dummy_next.retain(|h, _| *h >= keep);
        Ok(Spend::Dummy { c })
    }

    /// Builds, proves (both systems, in two child processes) and returns the transaction.
    /// Transparent inputs (a deposit's, the caller's coins) are left unsigned: yewd's signer
    /// signs them (`SignYugenDeposit`).
    #[allow(clippy::too_many_arguments)]
    fn make(&mut self, i: &Info, spends: [Spend; 2], outputs: [Output; 2], ha: u32, abh: [u8; 32], vb: i64, vout: Vec<TxOut>, vin: Vec<TxIn>) -> Result<(Built, YugenTx), String> {
        let tree = self.st.tree_at(ha);
        let epoch = transfer::otag_epoch(ha);
        let oc = self.otag_pair(epoch)?;
        let bp = BuildParams {
            branch_id: i.branch_id,
            fee_class: 0,
            anchor_height: ha,
            anchor_root: tree.root(),
            anchor_block_hash: abh,
            value_balance: vb,
            vout: tx::vout_bytes(&vout),
            otag_counter: oc,
            auth_mode: 0,
            registry: Registry::default(),
        };
        check_leaf_balance(vb, &vin, &vout)?;
        // rkh_d of every address this transfer touches (a view account: the signer's table)
        let mut ids = Vec::new();
        for sp in &spends {
            if let Spend::Note { d, .. } = sp {
                ids.push(*d);
            }
        }
        for o in &outputs {
            if let Output::Change { n, .. } = o {
                ids.push(AddrId::internal(*n));
            }
        }
        self.acct.ensure(&ids)?;
        let view = self.acct.is_view();
        let real = spends.iter().any(|sp| matches!(sp, Spend::Note { .. }));
        // The builder's signer. A view account has no account key: a throw-away key of this
        // call signs here. For a transfer with two dummy spends (a deposit) that is the
        // signature ("signed by any key", spec §11.5; its value is authorized by the transparent
        // inputs, which yewd's signer signs). For a spend it is replaced below by the signer's.
        let mut signer = if view {
            let mut r = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut r[..]).map_err(err)?;
            yugen_ref::falcon::Signer::from_seed(&r)
        } else {
            yugen_ref::falcon::Signer::from_seed(&self.acct.wallet.keys.falcon_seed)
        };
        let acct = &self.acct;
        let mut built = crate::build::Keyed { w: &acct.wallet, rkh: &|d| acct.rkh(d) }.build_flags(&mut signer, &spends, &outputs, &bp, FLAG_LEAFFEE);
        if view && real {
            // decision record Y-W13 §5.1: the signer rebuilds this transfer from its parts with
            // its own keys, checks it against the user's intent (which the façade adds) and
            // signs its own bytes; they must be the bytes built here
            let ans = acct.relay(&json!({"op": "sign_transfer", "queued": self.queued, "body": transfer_parts(&spends, &outputs, &bp)}))?;
            if ans["transfer"].as_str() != Some(hex::encode(built.transfer.encode()).as_str()) || ans["transfer_hash"].as_str() != Some(hex::encode(built.transfer_hash).as_str()) {
                return Err("the signer's transfer is not the one built here".into());
            }
            let sig = ans["sig"].as_str().and_then(|s| hex::decode(s).ok()).ok_or("the signer's answer has no signature")?;
            if !yugen_ref::falcon::FalconVerifier::verify(&yugen_ref::falcon::YugenFalconVerifier, &acct.wallet.pk, &built.public.sig_digest, &sig) {
                return Err("the signer's signature does not verify under the account key".into());
            }
            built.witness.sig = yugen_ref::falcon::sig_decode(&sig).ok_or("the signer's signature does not decode")?;
        } else if view {
            use yugen_ref::falcon::FalconSigner;
            built.witness.pk_h = yugen_ref::falcon::pk_decode_raw(&signer.public_key()).ok_or("throw-away key")?;
        }
        yugen_ref::statement::check_statement(&built.public, &built.witness).map_err(|v| format!("statement refused: {v:?}"))?;
        let stmt = json!({"public": public_json(&built.public), "witness": witness_json(&built.witness)});
        let (pa, pb) = prove_both(&self.prover, &stmt)?;
        let t = YugenTx { vin, vout, expiry: transfer::expiry_height(ha), transfer: built.transfer.encode(), proof_a: pa, proof_b: pb };
        Ok((built, t))
    }

    /// The outgoing-tag counters of a transfer's two outputs in `epoch` (spec §7.5; output 1
    /// first). yewd's signer signs exactly the epoch's next counter (none skipped, none twice)
    /// and below `OTAG_SIGN_BOUND` (decision record Y-W13 §5.3, finding G): the engine asks it
    /// for that top first, reports the account's tags its scan found at or above it (a restored
    /// signer's record is behind the chain), and the pair is the top and the one after
    /// ([`otag_choice`]).
    ///
    /// Seventh review round, B: the signer answers whether its record of the epoch is complete
    /// (every counter it signed there is on record; it then does not follow reports). In a
    /// complete epoch a tag of the account on chain at the pair's counters is not this
    /// signer's (a deposit someone holding the outgoing viewing key paid for): the pair goes
    /// on, so such deposits no longer stall the wallet. In an epoch that is not complete (a
    /// restore, or a record that began in it) a pair the chain already holds is refused as
    /// before: it may be a counter this account signed. An earlier façade's bare number counts
    /// as not complete. A full account (fixtures) counts on its own.
    pub fn otag_pair(&mut self, epoch: u32) -> Result<[u32; 2], String> {
        if !self.acct.is_view() {
            return Ok([self.st.next_otag(epoch), self.st.next_otag(epoch)]);
        }
        let ask = |hits: Vec<Value>| -> Result<(u32, bool), String> {
            let v = self.acct.relay(&json!({"op": "otag_report", "epoch": epoch, "hits": hits}))?;
            otag_state(&v).ok_or_else(|| "relay: otag_report: not a counter".to_string())
        };
        let (mut top, mut complete) = ask(Vec::new())?;
        let above: Vec<Value> = self.st.otag_hits.get(&epoch).map(|v| v.iter().filter(|h| h.c >= top).map(|h| json!({"height": h.height, "txid": h.txid, "j": h.j, "c": h.c})).collect()).unwrap_or_default();
        if !above.is_empty() && !complete {
            if let Ok((t, c)) = ask(above) {
                top = top.max(t);
                complete = c;
            }
        }
        let on_chain: std::collections::BTreeSet<u32> = self.st.otag_hits.get(&epoch).map(|v| v.iter().map(|h| h.c).collect()).unwrap_or_default();
        let assigned = self.st.otag_assigned.get(&epoch).cloned().unwrap_or_default();
        let own = self.st.otag_counters.get(&epoch).copied().unwrap_or(0);
        let pair = otag_choice(top, own, &on_chain, &assigned);
        if pair[1] >= crate::scan::OTAG_SIGN_BOUND {
            let next = epoch.saturating_add(1).saturating_mul(yugen_ref::params::OTAG_EPOCH_BLOCKS);
            return Err(format!("outgoing-tag counters of epoch {epoch} are used up ({top} signed): nothing is sent until the next epoch, which starts with anchors at height {next}"));
        }
        if !complete && pair.iter().any(|c| on_chain.contains(c)) {
            return Err(format!("the signer's counter record for epoch {epoch} ({top}) is behind this account's tags on chain and did not accept them: not sent (a repeated tag would link the transfers)"));
        }
        if pair[0] >= top {
            self.st.otag_counters.insert(epoch, pair[1] + 1);
        }
        self.st.otag_assign(epoch, &pair);
        Ok(pair)
    }

    /// Records the signed transfer (its notes pending, its bytes kept, the state written)
    /// **before** it is submitted (fifth review round, C), then submits it. Answers the
    /// transfer's txid.
    ///
    /// Once the transfer is handed over, its payment is this transfer until it can no
    /// longer be mined. A refusal, a bundler's or the node's, ends nothing: after a bundler's
    /// the leaf goes to the node, and the bytes never change; the record stays open and the
    /// same bytes are sent again by later runs, until the scan sees it mined or its expiry
    /// height and the reorganisation window pass. Only then are its notes free and its payment
    /// reported as not paid.
    fn submit_tracked(&mut self, t: &YugenTx, built: &Built, picked: &[NoteRec]) -> Result<String, String> {
        let outputs = built.transfer.cm.iter().map(|c| hx(&c[..])).collect::<String>();
        self.submit_outputs(&hex::encode(t.serialize()), &t.txid(), built.transfer.nf.iter().map(hex::encode).collect(), t.expiry, picked, Some(outputs))
    }

    /// [`Engine::submit_tracked`] on the transaction's bytes (hex), its txid, its nullifiers
    /// and its expiry height.
    pub fn submit_recorded(&mut self, tx_hex: &str, txid: &str, nfs: Vec<String>, expiry: u32, picked: &[NoteRec]) -> Result<String, String> {
        self.submit_outputs(tx_hex, txid, nfs, expiry, picked, None)
    }

    /// [`Engine::submit_recorded`]; `outputs`: the transfer's two note commitments (hex, side by
    /// side), by which it is known when it is mined in a bundle.
    fn submit_outputs(&mut self, tx_hex: &str, txid: &str, nfs: Vec<String>, expiry: u32, picked: &[NoteRec], outputs: Option<String>) -> Result<String, String> {
        let txid = txid.to_string();
        self.track(tx_hex, &txid, nfs, expiry, outputs)?;
        let replaced = self.mark_pending(picked, &txid, expiry);
        self.save().map_err(|m| format!("{m}: transfer {txid} was not handed over; if its record was written all the same, a later run sends it: see yugen_listsubmitted before paying again"))?;
        // (the bytes go once the state says that they are not needed)
        for t in replaced {
            let _ = std::fs::remove_file(self.dir.join(PENDING_TX_DIR).join(format!("{t}.hex")));
        }
        // decision record yugen-bundler-first: a bundler first, then the leaf
        let mut refusal = None;
        let route = if self.bundlers.is_empty() {
            eprintln!("yewd-yugen: no bundler configured (-yugenbundler): transfer {txid} goes to the node as a leaf");
            "leaf"
        } else {
            match yewd_bundler_client::submit_first_waiting(&self.bundlers, "leaf", tx_hex, yewd_bundler_client::CAPACITY_ATTEMPTS, self.capacity_retry) {
                yewd_bundler_client::Outcome::Accepted { url, .. } => {
                    let since = self.st.scanned;
                    if let Some(s) = self.st.submitted.iter_mut().find(|s| s.txid == txid && s.state == "submitted") {
                        s.route = Some("bundler".into());
                        s.bundler = Some(url.clone());
                        s.since = since;
                    }
                    self.last_route = Some(("bundler".into(), Some(url)));
                    self.save_after_handover();
                    return Ok(txid);
                }
                yewd_bundler_client::Outcome::Verdict { url, reason } => {
                    refusal = Some(format!("the bundler {url} refused the transfer ({})", clip(&reason)));
                    "leaf-fallback"
                }
                yewd_bundler_client::Outcome::Capacity { url } => {
                    refusal = Some(format!("the bundler {url} refused the transfer for capacity (the Yugen pool's value cap or note tree; temporary)"));
                    "leaf-fallback"
                }
                yewd_bundler_client::Outcome::Unavailable(m) => {
                    eprintln!("yewd-yugen: no bundler took transfer {txid} ({}); broadcasting its leaf (route leaf-fallback)", clip(&m));
                    "leaf-fallback"
                }
            }
        };
        if route == "leaf-fallback" {
            // review Y1/Y2: a bundler may have taken it (a lost reply, or whatever it answered):
            // followed through the bundlers (resubmitted, then the leaf again) until the leaf is
            // taken or the scan decides; recorded as leaf-fallback only once the node took the leaf
            if let Some(why) = &refusal {
                eprintln!("yewd-yugen: {why}; transfer {txid} stays on record, broadcasting its leaf (route leaf-fallback)");
            }
            return match self.submit(tx_hex) {
                Err((code, m)) if node_refused(code) => {
                    if let Some(s) = self.st.submitted.iter_mut().find(|s| s.txid == txid && s.state == "submitted") {
                        s.node_state = Some(format!("leaf-fallback-refused:{m}"));
                    }
                    self.last_route = Some(("bundler".into(), None));
                    self.save_after_handover();
                    let m = refusal.map_or(m.clone(), |why| format!("{why}, and the node its leaf ({m})"));
                    Err(format!("{m}: the transfer {txid} is followed: submitted to the bundlers and as a leaf again at the next scans; its notes stay pending until it is mined or past its expiry; nothing new is signed for it before that"))
                }
                r => {
                    if let Some(s) = self.st.submitted.iter_mut().find(|s| s.txid == txid && s.state == "submitted") {
                        s.route = Some("leaf-fallback".into());
                    }
                    self.last_route = Some(("leaf-fallback".into(), None));
                    self.save_after_handover();
                    match r {
                        Ok(_) => Ok(txid),
                        Err((_, m)) => Err(format!("{m}: the transfer {txid} may have reached the node; it is followed until it is mined or expires")),
                    }
                }
            };
        }
        self.last_route = Some((route.into(), None));
        match self.submit(tx_hex) {
            Ok(_) => Ok(txid),
            Err((code, m)) if node_refused(code) => Err(format!("{m}: the transfer {txid} is followed: submitted as a leaf again at the next scans; its notes stay pending until it is mined or past its expiry; nothing new is signed for it before that")),
            // the answer was lost (the relay or the connection): followed as submitted
            Err((_, m)) => Err(format!("{m}: the transfer {txid} may have reached the node; it is followed until it is mined or expires")),
        }
    }

    /// A write after a transfer was handed over. A failure is no failure of the payment: the state
    /// on disk has the transfer as open, and the next run follows it.
    fn save_after_handover(&self) {
        if let Err(m) = self.save() {
            eprintln!("yewd-yugen: the state was not written after a transfer was handed over ({m}); the next run follows it");
        }
    }

    /// The leaf to the node (the fallback of a bundled transfer).
    fn node_leaf(&self, hexs: &str) -> Result<String, (i64, String)> {
        self.submit(hexs)
    }

    /// The operation answer's fields for the last submission's route.
    fn route_fields(&self, mut v: Value) -> Value {
        if let Some((r, b)) = &self.last_route {
            v["submit_route"] = json!(r);
            if let Some(b) = b {
                v["bundler"] = json!(b);
            }
        }
        v
    }

    fn submit(&self, hexs: &str) -> Result<String, (i64, String)> {
        let e2 = |e: crate::node::RpcError| (e.code, err(&e));
        match self.node.call("submittransfer", json!([{"tx": hexs, "route": "leaf"}])) {
            Ok(v) => Ok(v["txid"].as_str().map(String::from).unwrap_or_default()),
            Err(e) if e.code == -32601 => self.node.call("sendrawtransaction", json!([hexs])).map(|v| v.as_str().unwrap_or("").to_string()).map_err(e2),
            Err(e) => Err(e2(e)),
        }
    }

    /// A deposit's recipient: `None` for this wallet's change (no address, or its own address or
    /// a request), else the static address with the padded memo.
    fn deposit_dest(&self, to: Option<&str>, memo: Option<&str>) -> Result<Option<(FullAddress, Vec<u8>)>, String> {
        match to {
            Some(a) if !self.is_own(a) => Ok(Some(self.static_output(a, memo)?)),
            _ => {
                if memo.is_some_and(|m| !m.is_empty()) {
                    return Err("memo refused: a deposit to this wallet's change carries no memo; give a static address".into());
                }
                Ok(None)
            }
        }
    }

    /// YW-1 (ycashd `YugenSendMany`, ycash6 doc/yugen-sendmany.md): a deposit of `amount` to
    /// `to` (or this wallet's change) as ONE transaction over the caller's coins: `vin` are the
    /// caller's (unsigned), `vout` the caller's change. The deposit shape of spec 0.5.2 §7.1 (two
    /// dummy spends, `value_balance = -(amount + fee)`, FLAG_LEAFFEE), output 1 pays `amount`,
    /// output 2 is a zero note; `Σ vin = Σ vout + amount + fee` exactly (SPEC-220, checked in
    /// `make` before proving). Built and proved here; the inputs stay unsigned for the caller's
    /// signer (yewd's `SignYugenDeposit`: ZIP-243 + hashYugen). Not submitted.
    pub fn deposit_build(&mut self, to: Option<&str>, amount: u64, memo: Option<&str>, vin: Vec<TxIn>, vout: Vec<TxOut>) -> Result<Value, String> {
        let dest = self.deposit_dest(to, memo)?;
        if amount == 0 {
            return Err("amount must be positive".into());
        }
        if vin.is_empty() {
            return Err("a deposit spends at least one coin".into());
        }
        let fee = BASE_FEE + LEAF_PROOF_FEE;
        let total = amount.checked_add(fee).filter(|t| *t <= MAX_MONEY).ok_or("amount out of range")?;
        self.chain_scan()?;
        let i = self.info()?;
        let (ha, abh) = self.anchor(&i)?;
        let n0 = self.st.next_change;
        self.st.next_change += 2;
        let spends = [self.dummy(ha)?, self.dummy(ha)?];
        let first = match dest {
            None => Output::Change { n: n0, v: amount },
            Some((addr, memo)) => Output::Static { addr, v: amount, memo },
        };
        let outputs = [first, Output::Change { n: n0 + 1, v: 0 }];
        // this wallet's own address typed: its full address too, which the signer checks a short
        // form against (yewd's SignYugenDeposit: own change only for this wallet's own address)
        let recipient_full = match &outputs[0] {
            Output::Static { addr, .. } => Some(hex::encode(addr.to_bytes())),
            _ if to.is_some() => Some(hex::encode(self.my_static().to_bytes())),
            _ => None,
        };
        let opened = outputs.clone();
        let (built, t) = self.make(&i, spends, outputs, ha, abh, -(total as i64), vout, vin)?;
        let openings = self.openings(&opened, &built, i.branch_id);
        self.save()?;
        Ok(json!({"tx": hex::encode(t.serialize()), "txid": t.txid(), "nf1": hex::encode(built.transfer.nf[0]),
                  "amount": coins(amount), "fee": coins(fee), "branch_id": i.branch_id, "expiry": t.expiry,
                  "recipient_full": recipient_full, "outputs": openings,
                  // for a bundle deposit's dep_sighash (spec §15.5): the signer recomputes the
                  // transfer hash (§7.3) from the transfer, the outputs and these two
                  "anchor_root": hex::encode(built.ctx.anchor_root), "anchor_block_hash": hex::encode(built.ctx.anchor_block_hash)}))
    }

    /// The openings of a deposit's two notes for yewd's signer (its recipient check, review
    /// H-1; `yewd_proto::YugenOpening`): value, `rseed`, the address's `auth_d` and `nkc_d`, the
    /// change index of an own note, and for a packaged note its memo and KEM coins, recomputed
    /// as `yugen_ref::wallet::Wallet::build` derives them (spec §5.4, §10.2).
    fn openings(&self, outputs: &[Output; 2], built: &Built, branch_id: u32) -> Value {
        use yugen_ref::{note, package};
        let w = &self.acct.wallet;
        let nf1 = built.transfer.nf[0];
        let net = self.st.network;
        let rows: Vec<Value> = outputs
            .iter()
            .enumerate()
            .map(|(idx, o)| {
                let j = idx as u8 + 1;
                let rho = note::rho_out(&nf1, j);
                match o {
                    Output::Static { addr, v, memo } => {
                        let rid = note::rid(&addr.auth, &addr.nkc);
                        let rseed = note::rseed(&w.keys.rsk, &nf1, j, *v, &rid, &note::memo_hash(memo));
                        let plain = package::Plain { v: *v, rho, rseed, memo: memo.clone() };
                        let ad = package::associated_data(&built.transfer.cm[idx], j, branch_id, net);
                        let coins = package::kem_coins(&w.keys.rsk, &ad, &plain.encode());
                        json!({"v": v, "rseed": hex::encode(rseed), "auth": hex::encode(addr.auth), "nkc": hex::encode(addr.nkc),
                               "memo": hex::encode(memo), "kem_coins": hex::encode(coins)})
                    }
                    Output::Change { n, v } => {
                        let d = AddrId::internal(*n);
                        let (auth, nkc) = (self.acct.auth(d), w.address_keys(d).nkc_d);
                        let rseed = note::rseed(&w.keys.rsk, &nf1, j, *v, &note::rid(&auth, &nkc), &note::memo_hash(&[]));
                        json!({"v": v, "rseed": hex::encode(rseed), "auth": hex::encode(auth), "nkc": hex::encode(nkc), "change": n})
                    }
                    Output::Request { .. } => json!(null),
                }
            })
            .collect();
        Value::Array(rows)
    }

    /// Picks up to two applied notes at anchor `ha` covering `need`. Returns (notes, sum).
    pub fn select(&self, ha: u32, need: u64) -> Result<(Vec<NoteRec>, u64), String> {
        let size = self.st.size_at(ha);
        let mut picked = Vec::new();
        let mut sum = 0;
        // a replacement (`-mustspend`): the named notes first, pending or not; the rest of the
        // amount from the notes no transfer is pending on
        for nf in &self.must_spend {
            let n = self.st.notes.iter().find(|n| n.nf.eq_ignore_ascii_case(nf)).ok_or_else(|| format!("cannot replace: this wallet has no note with nullifier {nf}"))?;
            if n.spent_in.is_some() {
                return Err(format!("cannot replace: the note with nullifier {nf} is spent on chain (the earlier payment, or another, was mined)"));
            }
            if !n.applied || n.pos >= size || n.v == 0 {
                return Err(format!("cannot replace: the note with nullifier {nf} is not in the note tree at anchor {ha}"));
            }
            if picked.iter().any(|p: &NoteRec| p.nf == n.nf) {
                continue;
            }
            sum += n.v;
            picked.push(n.clone());
        }
        if picked.len() > 2 {
            return Err("cannot replace: a transfer spends two notes".into());
        }
        let mut cand: Vec<_> = self.st.spendable().into_iter().filter(|n| n.pos < size && !picked.iter().any(|p| p.nf == n.nf)).cloned().collect();
        cand.sort_by_key(|n| std::cmp::Reverse(n.v));
        for n in cand {
            if sum >= need || picked.len() == 2 {
                break;
            }
            sum += n.v;
            picked.push(n);
        }
        if sum < need {
            return Err(format!("insufficient applied funds at anchor {ha}: {} < {}", coins(sum), coins(need)));
        }
        Ok((picked, sum))
    }

    fn spends_of(&mut self, ha: u32, picked: &[NoteRec]) -> Result<[Spend; 2], String> {
        let tree = self.st.tree_at(ha);
        let mut sp: Vec<Spend> = picked
            .iter()
            .map(|n| Spend::Note { d: n.addr(), note: n.note(), pos: n.pos, path: Box::new(tree.path(n.pos) as TPath) })
            .collect();
        while sp.len() < 2 {
            let d = self.dummy(ha)?;
            sp.push(d);
        }
        Ok(sp.try_into().unwrap_or_else(|_| unreachable!()))
    }

    /// Answers the replaced transfers' txids: their bytes go after the state is written.
    fn mark_pending(&mut self, picked: &[NoteRec], txid: &str, expiry: u32) -> Vec<String> {
        // a replacement: the transfers it replaces (they spend one of its notes) are no longer
        // followed or submitted again by this wallet; at most one of them and this one is mined
        let nfs: Vec<&String> = picked.iter().map(|p| &p.nf).collect();
        let mut gone = Vec::new();
        for s in self.st.submitted.iter_mut().filter(|s| s.state == "submitted" && s.txid != txid && s.nfs.iter().any(|n| nfs.contains(&n))) {
            s.state = "replaced".into();
            gone.push(s.txid.clone());
        }
        for p in picked {
            if let Some(n) = self.st.notes.iter_mut().find(|x| x.nf == p.nf) {
                n.pending = Some(txid.to_string());
                n.pending_expiry = Some(expiry);
            }
        }
        gone
    }

    /// Static address 0 (spec §12.1, flag ONCHAIN, no hosts): the full address as hex (the M1
    /// text form; spec 0.5.2 gives a full address no text form of its own) and its short string (§12.2).
    pub fn static_address(&self) -> Value {
        let a = self.my_static();
        json!({"address": hex::encode(a.to_bytes()), "short": a.short_string()})
    }

    /// Parses a static full address (hex, §12.1) and pads a memo to 512 bytes (§10.1).
    fn static_output(&self, to: &str, memo: Option<&str>) -> Result<(FullAddress, Vec<u8>), String> {
        if let Ok(y) = YugenAddress::decode(to, self.st.network) {
            return match y.stat {
                Static::Full(a) => Ok((a, memo_pad(memo)?)),
                Static::Short(f, sa) => Ok((self.resolve_short(f, &sa)?, memo_pad(memo)?)),
            };
        }
        let b = hex::decode(to.trim()).map_err(|_| "not a Yugen address")?;
        let a = FullAddress::from_bytes(&b).ok_or("static full address refused (spec §12.1)")?;
        if !a.valid() || a.network != self.st.network {
            return Err("static full address refused (spec §12.1: network, flags or encapsulation key)".into());
        }
        Ok((a, memo_pad(memo)?))
    }

    /// True for this wallet's own Yugen address (static address 0), or any payment request string.
    fn is_own(&self, to: &str) -> bool {
        match YugenAddress::decode(to, self.st.network) {
            Ok(y) => {
                let m = self.my_static();
                y.stat == Static::Short(m.flags, m.short()) || y.stat == Static::Full(m)
            }
            Err(_) => false,
        }
    }

    /// The Yugen address (ruling 15): by default static address 0 alone, in its 66-character
    /// short form when the wallet has hosts (the full form without); with `onetime` the same plus
    /// a fresh single-payer payment request (new `(day, c)`; about 262 characters), which a sender
    /// pays at once with no host lookup.
    pub fn get_address(&mut self, onetime: bool) -> Result<Value, String> {
        let reusable = !onetime;
        let stat = match &self.hosts {
            // M3 (ruling 11): the short form, its record published at both hosts
            Some(p) => {
                let a = self.my_static();
                p.publish(&a, &self.acct.del_token)?;
                Static::Short(a.flags, a.short())
            }
            None => Static::Full(self.my_static()),
        };
        let request = if reusable {
            None
        } else {
            let tip = self.node.call("getblockcount", json!([])).map_err(err)?.as_u64().unwrap_or(0) as u32;
            let day = issue_day(tip);
            let c = self.st.requests.iter().filter(|(d, _)| *d == day).count() as u16;
            self.acct.ensure(&[AddrId::req(day, c)])?;
            self.st.requests.push((day, c));
            self.save()?;
            Some(self.acct.request(day, c))
        };
        Ok(YugenAddress { network: self.st.network, stat, request }.encode().into())
    }

    /// Leaf-route send to a payment request (§9.2) or to a static full address (§12.1, with an
    /// on-chain note package, §10). A memo is refused for a request (§9.2: "A memo needs a static
    /// address"), never dropped.
    pub fn send(&mut self, to: &str, amount: u64, memo: Option<&str>) -> Result<Value, String> {
        let memo = memo.filter(|m| !m.is_empty());
        // `to`: the Yugen address (UX-1); a §12.1 full address in hex stays accepted for tests. The
        // 0.5.2 strings `yug1…` and `yugreq1…` are refused (ruling 13).
        if yaddr::is_legacy(to) {
            return Err(yaddr::LEGACY_REFUSED.into());
        }
        let ya = match YugenAddress::decode(to, self.st.network) {
            Ok(a) => Some(a),
            Err(e) if yaddr::looks_like(to) => return Err(e.into()),
            Err(_) => None,
        };
        let legacy_req: Option<PaymentRequest> = None;
        if legacy_req.is_some() && memo.is_some() {
            return Err("memo refused: a Yugen payment request carries no memo (spec §9.2: a memo needs a static address)".into());
        }
        self.chain_scan()?;
        let i = self.info()?;
        let fee = BASE_FEE + LEAF_PROOF_FEE;
        let (ha, abh) = self.anchor(&i)?;
        let choice = match (&ya, legacy_req) {
            (Some(a), _) => {
                let paid = |r: &PaymentRequest| self.st.paid_requests.contains(&hex::encode(r.k));
                match yaddr::choose(a, memo.is_some(), ha, paid) {
                    Ok(c) => c,
                    Err(_) if matches!(a.stat, Static::Short(..)) => match &a.stat {
                        Static::Short(f, sa) => match self.cached(*f, sa) {
                            Some(full) => Choice::Static(full),
                            None if self.hosts.is_some() => return self.queue_send(to, amount, memo, i.tip),
                            None => return Err(self.resolve_short(*f, sa).unwrap_err()),
                        },
                        _ => unreachable!(),
                    },
                    Err(e) => return Err(e),
                }
            }
            (None, Some(r)) => Choice::Request(r),
            (None, None) => Choice::Static(self.static_output(to, None)?.0),
        };
        let memo_bytes = match &choice {
            Choice::Static(_) => memo_pad(memo)?,
            Choice::Request(_) => Vec::new(),
        };
        let paid_k = match &choice {
            Choice::Request(r) => Some(hex::encode(r.k)),
            _ => None,
        };
        let (picked, sum) = self.select(ha, amount + fee)?;
        let spends = self.spends_of(ha, &picked)?;
        let n0 = self.st.next_change;
        self.st.next_change += 1;
        let route = if paid_k.is_some() { "request" } else { "static" };
        let first = match choice {
            Choice::Request(req) => Output::Request { req, v: amount },
            Choice::Static(addr) => Output::Static { addr, v: amount, memo: memo_bytes },
        };
        let outputs = [first, Output::Change { n: n0, v: sum - amount - fee }];
        let (built, t) = self.make(&i, spends, outputs, ha, abh, 0, vec![], vec![])?;
        let txid = self.submit_tracked(&t, &built, &picked)?;
        if let Some(k) = paid_k {
            self.st.paid_requests.push(k);
        }
        self.save_after_handover();
        Ok(self.route_fields(json!({"txid": txid, "nf1": hex::encode(built.transfer.nf[0]), "fee": coins(fee), "route": route, "expiry": t.expiry})))
    }

    /// Queues a payment to a short address until the scheduled sync that resolves it (ruling
    /// 16): nothing is sent to a host now. Checks the funds first, so a payment that cannot be
    /// made is refused at once.
    fn queue_send(&mut self, to: &str, amount: u64, memo: Option<&str>, tip: u32) -> Result<Value, String> {
        let fee = BASE_FEE + LEAF_PROOF_FEE;
        let have = self.st.balance();
        let queued: u64 = self.st.pending_sends.iter().filter(|p| p.state == "waiting").map(|p| p.amount + fee).sum();
        if have < queued + amount + fee {
            return Err(format!("insufficient funds: {} spendable, {} already queued, {} needed", coins(have), coins(queued), coins(amount + fee)));
        }
        memo_pad(memo)?;
        let id = self.st.pending_sends.iter().map(|p| p.id + 1).max().unwrap_or(0);
        self.st.pending_sends.push(PendingSend {
            id,
            to: to.to_string(),
            amount,
            memo: memo.map(String::from),
            queued: tip,
            state: "waiting".into(),
            txid: None,
            error: None,
            expiry: None,
            tries: 0,
            tried_at: None,
        });
        self.save()?;
        // the session that sends it: an overdue boundary's when one is due now, else the next
        let next = self.info().ok().and_then(|i| crate::schedule::due(self.st.host_synced, tip, i.activation)).unwrap_or_else(|| crate::schedule::next_boundary(tip));
        Ok(json!({"txid": null, "status": "pending", "id": id, "next_sync": next,
                  "message": format!("queued: the address is resolved at the next scheduled sync (block {next}), then paid")}))
    }

    /// Withdrawal (spec §7.9 rule 4): spends notes into one transparent output (any script:
    /// P2PKH, or a post-quantum SLH-DSA / FN-DSA-512 script) with a positive `value_balance`
    /// (§7.1: positive when value leaves the pool), the change back to this wallet. The address is
    /// resolved to its script by the node's `validateaddress`. A Sapling address is refused: a
    /// Yugen transaction has no Sapling part (W-TX), so Yugen to Sapling is two steps through a
    /// transparent address.
    pub fn withdraw(&mut self, to: &str, amount: u64, memo: Option<&str>) -> Result<Value, String> {
        if memo.is_some_and(|m| !m.is_empty()) {
            return Err("memo refused: a transparent output carries no memo (a memo needs a static Yugen address or a Sapling address)".into());
        }
        let va = self.node.call("validateaddress", json!([to])).map_err(err)?;
        let script = match va["scriptPubKey"].as_str() {
            Some(s) if va["isvalid"].as_bool() == Some(true) => hex::decode(s).map_err(err)?,
            _ => {
                let z = self.node.call("z_validateaddress", json!([to])).ok();
                if z.as_ref().and_then(|z| z["isvalid"].as_bool()) == Some(true) {
                    return Err("withdrawal to a shielded (Sapling) address refused: a Yugen transaction has no Sapling part; withdraw to a transparent address, then send it on (two steps)".into());
                }
                return Err(format!("not a transparent address: {to}"));
            }
        };
        if amount == 0 {
            return Err("amount must be positive".into());
        }
        self.chain_scan()?;
        let i = self.info()?;
        let fee = BASE_FEE + LEAF_PROOF_FEE;
        let (ha, abh) = self.anchor(&i)?;
        let (picked, sum) = self.select(ha, amount + fee)?;
        let spends = self.spends_of(ha, &picked)?;
        let n0 = self.st.next_change;
        self.st.next_change += 2;
        let outputs = [Output::Change { n: n0, v: sum - amount - fee }, Output::Change { n: n0 + 1, v: 0 }];
        let vout = vec![TxOut { value: amount, script }];
        let (built, t) = self.make(&i, spends, outputs, ha, abh, amount as i64, vout, vec![])?;
        let txid = self.submit_tracked(&t, &built, &picked)?;
        Ok(self.route_fields(json!({"txid": txid, "nf1": hex::encode(built.transfer.nf[0]), "fee": coins(fee), "script": hex::encode(&t.vout[0].script), "expiry": t.expiry})))
    }
}

/// The parts of a transfer as yewd's signer takes them (`yewd_proto::YugenTransferRequest`
/// without its intent, which the façade adds): the signer rebuilds the transfer from these.
pub fn transfer_parts(spends: &[Spend; 2], outputs: &[Output; 2], bp: &BuildParams) -> Value {
    let sp: Vec<Value> = spends
        .iter()
        .map(|s| match s {
            Spend::Dummy { c } => json!({"kind": "dummy", "c": c}),
            Spend::Note { d, note, .. } => json!({"kind": "note", "d": {"kind": d.kind, "a": d.a, "b": d.b}, "v": note.v,
                                                    "rho": hex::encode(note.rho), "rcm": hex::encode(note.rcm)}),
        })
        .collect();
    let out: Vec<Value> = outputs
        .iter()
        .map(|o| match o {
            Output::Static { addr, v, memo } => json!({"kind": "static", "addr": hex::encode(addr.to_bytes()), "v": v, "memo": hex::encode(memo)}),
            Output::Request { req, v } => json!({"kind": "request", "req": hex::encode(req.to_bytes()), "v": v}),
            Output::Change { n, v } => json!({"kind": "change", "n": n, "v": v}),
        })
        .collect();
    json!({"branch_id": bp.branch_id, "spends": sp, "outputs": out, "anchor_height": bp.anchor_height,
           "anchor_root": hex::encode(bp.anchor_root), "anchor_block_hash": hex::encode(bp.anchor_block_hash),
           "value_balance": bp.value_balance, "vout": hex::encode(&bp.vout), "otag_counters": bp.otag_counter})
}

/// The caller's coins and change of a `depositbuild` (YW-1): `vin` as `[{txid, n, valueZat,
/// script}]` (display txid, the spent output's script hex), `vout` as `[{valueZat, script}]`.
/// Integers only (never a float `value`): SPEC-220 is an exact equation over these values.
pub fn deposit_coins(vin: &Value, vout: &Value) -> Result<(Vec<TxIn>, Vec<TxOut>), String> {
    let zat = |o: &Value, what: &str| -> Result<u64, String> {
        o["valueZat"].as_u64().filter(|v| *v > 0 && *v <= MAX_MONEY).ok_or_else(|| format!("{what}: valueZat, an integer in (0, MAX_MONEY]"))
    };
    let script = |o: &Value, what: &str| -> Result<Vec<u8>, String> {
        hex::decode(o["script"].as_str().ok_or_else(|| format!("{what}: script"))?).map_err(|e| format!("{what}: script: {e}"))
    };
    let mut ins = Vec::new();
    for (k, o) in vin.as_array().ok_or("vin: an array")?.iter().enumerate() {
        let what = format!("vin {k}");
        let t = o["txid"].as_str().ok_or_else(|| format!("{what}: txid"))?;
        let b = hex::decode(t).ok().filter(|b| b.len() == 32).ok_or_else(|| format!("{what}: txid, 32 bytes hex"))?;
        let mut prev = [0u8; 32];
        prev.copy_from_slice(&b);
        prev.reverse();
        let n = o["n"].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| format!("{what}: n"))?;
        ins.push(TxIn { prev, vout: n, value: zat(o, &what)?, script_pubkey: script(o, &what)?, script_sig: vec![] });
    }
    let mut outs = Vec::new();
    for (k, o) in vout.as_array().ok_or("vout: an array")?.iter().enumerate() {
        let what = format!("vout {k}");
        outs.push(TxOut { value: zat(o, &what)?, script: script(o, &what)? });
    }
    Ok((ins, outs))
}

/// The transparent side of a leaf transaction (spec §7.9 rules 1a-1c), checked before proving:
/// a pool-internal transfer (`vb = 0`) has no transparent input or output; a withdrawal
/// (`vb > 0`, SPEC-219) has no transparent input and outputs summing to exactly `vb`; a deposit
/// (`vb < 0`, SPEC-220) has `Σ vin = Σ vout + vb_in` exactly (`vb_in = -vb`). The transaction fee
/// is then exactly the transfer's declared fee, paid from the pool.
pub fn check_leaf_balance(vb: i64, vin: &[TxIn], vout: &[TxOut]) -> Result<(), String> {
    let sin: u128 = vin.iter().map(|i| i.value as u128).sum();
    let sout: u128 = vout.iter().map(|o| o.value as u128).sum();
    let ok = match vb {
        0 => vin.is_empty() && vout.is_empty(),
        v if v > 0 => vin.is_empty() && !vout.is_empty() && sout == v as u128,
        v => sin == sout + v.unsigned_abs() as u128,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("leaf balance refused (spec §7.9 rule 1, SPEC-219/220): value_balance {vb}, {} input(s) of {sin}, {} output(s) of {sout} zatoshi", vin.len(), vout.len()))
    }
}

/// Runs `prove a` and `prove b` as two child processes in parallel (each verifies its own
/// proof before printing it). Returns (proof A, proof B).
pub fn prove_both(prover: &Path, stmt: &Value) -> Result<(Vec<u8>, Vec<u8>), String> {
    let spawn = |sys: &str| -> Result<std::process::Child, String> {
        use std::io::Write;
        let mut c = Command::new(prover).args(["prove", sys]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(err)?;
        c.stdin.take().unwrap().write_all(stmt.to_string().as_bytes()).map_err(err)?;
        Ok(c)
    };
    let (ca, cb) = (spawn("a")?, spawn("b")?);
    let out = |c: std::process::Child, sys: &str| -> Result<Vec<u8>, String> {
        let o = c.wait_with_output().map_err(err)?;
        if !o.status.success() {
            return Err(format!("prover {sys}: {}", String::from_utf8_lossy(&o.stderr)));
        }
        hex::decode(String::from_utf8_lossy(&o.stdout).trim()).map_err(err)
    };
    Ok((out(ca, "a")?, out(cb, "b")?))
}

pub fn addr_of(d: AddrId) -> String {
    hex::encode(d.to_bytes())
}

/// The cache key of a short address: hex `flags || short`.
fn short_key(f: u8, sa: &[u8; 32]) -> String {
    let mut b = vec![f];
    b.extend_from_slice(sa);
    hex::encode(b)
}

fn h48(s: &str) -> [u8; 48] {
    h::<48>(s)
}

/// A dummy counter start for a remote backend with no record (see `Engine::dummy`).
fn random_dummy_start() -> u32 {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).expect("the system random source");
    (1u32 << 31) + u32::from_le_bytes(b) % ((1u32 << 31) - (1u32 << 20))
}

/// The expiry a held pending spend keeps (sixth review round, 10): its transfer's, else (an
/// earlier engine's spend, no expiry kept) the latest any transfer built by then can have,
/// the last scanned block plus the anchor window. Every held entry is dropped once the scan
/// passes it with the reorganisation margin.
pub fn held_expiry(pending_expiry: Option<u32>, last_scanned: u32) -> u32 {
    pending_expiry.unwrap_or_else(|| last_scanned.saturating_add(ANCHOR_WINDOW))
}

/// The node's codes that state a transfer was not taken (sixth review round, 2):
/// `RPC_VERIFY_ERROR` (-25), `RPC_VERIFY_REJECTED` (-26), `RPC_DESERIALIZATION_ERROR` (-22).
/// Both nodes use exactly these for a refused `submittransfer` (seventh round, D): ycashd's
/// `sendrawtransaction` path, and kogany's, which answers ycashd's codes for its mempool's
/// rejections (its `ycash_reject`: -26 "<code>: <reason>", -25 "Missing inputs", -22 for
/// bytes that do not decode). Not among them, on either node: -27 "transaction already in
/// block chain" (it was mined), -1 (kogany's service errors, after which the transaction may
/// be queued) and -8 (a malformed request this engine does not make).
/// No answer ends a transfer: refused or lost (the node warming up, the façade's relay or the
/// connection losing the answer), it is followed until it is mined or its expiry height and
/// 100 more blocks are scanned. These codes say in the answer that the node refused the leaf,
/// and on the record only when a bundler was given the transfer first.
pub const NODE_NOT_TAKEN: [i64; 3] = [-25, -26, -22];

/// True when a submission's error `code` states that the node did not take the transfer.
pub fn node_refused(code: i64) -> bool {
    NODE_NOT_TAKEN.contains(&code)
}

/// The signer's answer to an `otag_report`, as the façade relays it: `{"top": t, "complete":
/// b}` (seventh review round, B), or an earlier façade's bare top (not complete).
pub fn otag_state(v: &Value) -> Option<(u32, bool)> {
    if let Some(t) = v.as_u64() {
        return u32::try_from(t).ok().map(|t| (t, false));
    }
    let t = u32::try_from(v["top"].as_u64()?).ok()?;
    Some((t, v["complete"].as_bool().unwrap_or(false)))
}

/// The counter pair for a transfer, given the signer's `top` for the epoch (decision record
/// Y-W13 §5.3): the top and the one after it, the only pair the signer signs (sixth review
/// round, 7: each counter exactly the epoch's next, never one it signed before). `own`,
/// `on_chain` and `assigned` are no longer used; [`Engine::otag_pair`] refuses a pair past the
/// ceiling, and in an epoch the signer's record does not hold completely one the chain already
/// holds (a report the signer did not accept), instead of reusing a counter: two outputs with
/// one tag would be linked publicly. In a complete epoch the signer does not follow the chain,
/// so deposits at the account's tags no longer use the epoch up (seventh review round, B).
pub fn otag_choice(top: u32, own: u32, on_chain: &std::collections::BTreeSet<u32>, assigned: &std::collections::BTreeSet<u32>) -> [u32; 2] {
    // the signer signs each counter once, exactly the epoch's next (sixth review round, 7):
    // the pair is its top and the one after, whatever this engine's own next counter, the
    // chain or the earlier assignments say; [`Engine::otag_pair`] refuses a pair the chain
    // already holds or one past the ceiling rather than ask for a counter that would repeat
    let _ = (own, on_chain, assigned);
    [top, top.saturating_add(1)]
}


#[cfg(test)]
mod tests {
    use super::*;

    const SPK: [u8; 3] = [0x76, 0xa9, 0x14];

    fn tin(value: u64) -> TxIn {
        TxIn { prev: [0; 32], vout: 0, value, script_pubkey: SPK.to_vec(), script_sig: vec![] }
    }
    fn tout(value: u64) -> TxOut {
        TxOut { value, script: SPK.to_vec() }
    }

    /// SPEC-220: Σ vin = Σ vout + vb_in, the shape of a deposit without change (no vout, vb = -total).
    #[test]
    fn deposit_coins_read_integers_only() {
        let t = "11".repeat(32);
        let (vin, vout) = deposit_coins(
            &json!([{"txid": t, "n": 3, "valueZat": 500_000, "script": "76a9"}]),
            &json!([{"valueZat": 244_400, "script": "51"}]),
        )
        .unwrap();
        assert_eq!((vin[0].vout, vin[0].value, vin[0].prev[0]), (3, 500_000, 0x11));
        assert_eq!((vout[0].value, vout[0].script.clone()), (244_400, vec![0x51]));
        // a float, a zero, a missing script, a short txid: refused
        for bad in [
            json!([{"txid": t, "n": 0, "valueZat": 1.5, "script": "51"}]),
            json!([{"txid": t, "n": 0, "valueZat": 0, "script": "51"}]),
            json!([{"txid": t, "n": 0, "valueZat": 5}]),
            json!([{"txid": "11", "n": 0, "valueZat": 5, "script": "51"}]),
        ] {
            assert!(deposit_coins(&bad, &json!([])).is_err(), "{bad}");
        }
        // the deposit over them must balance (SPEC-220): 500,000 = 244,400 + 255,600
        assert!(check_leaf_balance(-255_600, &vin, &vout).is_ok());
        assert!(check_leaf_balance(-255_599, &vin, &vout).is_err());
    }

    #[test]
    fn deposit_balance_is_exact() {
        let vin = [tin(70_000), tin(30_000)];
        assert!(check_leaf_balance(-100_000, &vin, &[]).is_ok());
        assert!(check_leaf_balance(-60_000, &vin, &[tout(40_000)]).is_ok());
        // a surplus to the miner or a fee taken back into change: refused
        assert!(check_leaf_balance(-99_999, &vin, &[]).is_err());
        assert!(check_leaf_balance(-100_001, &vin, &[]).is_err());
        assert!(check_leaf_balance(-60_000, &vin, &[tout(39_999)]).is_err());
        assert!(check_leaf_balance(-1, &[], &[]).is_err());
    }

    /// SPEC-219: no transparent input and Σ vout = vb exactly, the shape `withdraw` builds.
    #[test]
    fn withdrawal_balance_is_exact() {
        assert!(check_leaf_balance(50_000, &[], &[tout(50_000)]).is_ok());
        assert!(check_leaf_balance(50_000, &[], &[tout(20_000), tout(30_000)]).is_ok());
        assert!(check_leaf_balance(50_000, &[], &[tout(49_999)]).is_err());
        assert!(check_leaf_balance(50_000, &[], &[tout(50_001)]).is_err());
        assert!(check_leaf_balance(50_000, &[tin(1)], &[tout(50_001)]).is_err());
        assert!(check_leaf_balance(50_000, &[], &[]).is_err());
        // rule 1a: a pool-internal transfer has no transparent side
        assert!(check_leaf_balance(0, &[], &[]).is_ok());
        assert!(check_leaf_balance(0, &[], &[tout(1)]).is_err());
        assert!(check_leaf_balance(0, &[tin(1)], &[]).is_err());
    }
}

