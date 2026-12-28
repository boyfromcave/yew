// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet file: `<datadir>/wallet.json`. It never holds the seed, and the engine never
//! has one (yewd decision record Y-W13): the account's viewing keys reach the engine per call
//! on an inherited file descriptor (`-keysfd=N`), and the file keeps only the seed's
//! fingerprint. A file that still holds a `seed` field (written by an earlier yewd) is refused
//! and left untouched; yewd moves that seed into its signer and rewrites the file.
//! Written atomically (temporary file, fsync, rename, directory fsync) with mode 0600.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yugen_ref::keys::AddrId;
use yugen_ref::note::Note;
use yugen_ref::tree::Tree;

use crate::{B32, B48};

pub fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| panic!("hex of {N} bytes: {s}"))
}

/// One own outgoing tag the scan matched: the block, the transaction, the output and the counter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtagHit {
    pub c: u32,
    pub height: u32,
    pub txid: String,
    pub j: u8,
}

/// Epochs whose hits a state file keeps (an anchor is at most a few hundred blocks old; an
/// epoch is 8,064 blocks).
pub const OTAG_HIT_EPOCHS: usize = 8;

impl Store {
    /// Records a hit of the scan (once; the oldest epochs drop out).
    pub fn otag_hit(&mut self, epoch: u32, hit: OtagHit) {
        let v = self.otag_hits.entry(epoch).or_default();
        if !v.contains(&hit) {
            v.push(hit);
        }
        while self.otag_hits.len() > OTAG_HIT_EPOCHS {
            let oldest = *self.otag_hits.keys().next().expect("non-empty");
            self.otag_hits.remove(&oldest);
        }
    }
    /// Records counters this engine put in a transfer (the oldest epochs drop out).
    pub fn otag_assign(&mut self, epoch: u32, cs: &[u32]) {
        self.otag_assigned.entry(epoch).or_default().extend(cs.iter().copied());
        while self.otag_assigned.len() > OTAG_HIT_EPOCHS {
            let oldest = *self.otag_assigned.keys().next().expect("non-empty");
            self.otag_assigned.remove(&oldest);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NoteRec {
    /// AddrId as 7 bytes hex (kind, LE32 a, LE16 b).
    pub d: String,
    pub v: u64,
    pub auth: String,
    pub nkc: String,
    pub rho: String,
    pub rcm: String,
    pub pos: u64,
    pub height: u32,
    pub txid: String,
    pub nf: String,
    pub spent_in: Option<String>,
    /// The height of the block that spent it (absent in an earlier engine's file: such a
    /// spend is kept through a rewind).
    #[serde(default)]
    pub spent_height: Option<u32>,
    /// Pending spend submitted (txid): cleared when the transfer is mined (the note is then
    /// `spent_in`) or when its expiry height is scanned without it ([`NoteRec::pending_expiry`]).
    pub pending: Option<String>,
    /// The expiry height of the transfer named by `pending` (absent in an earlier engine's
    /// file: such a spend is released once the node no longer knows its nullifier).
    #[serde(default)]
    pub pending_expiry: Option<u32>,
    /// The membership path recomputed to the root after the block matched (spec §7.7).
    pub applied: bool,
    /// The 512-byte memo of a note package (§10.1), hex; absent for no memo.
    #[serde(default)]
    pub memo: Option<String>,
}

impl NoteRec {
    /// The memo as text: trailing zero bytes removed, UTF-8 (lossy).
    pub fn memo_text(&self) -> Option<String> {
        let b = hex::decode(self.memo.as_ref()?).ok()?;
        let end = b.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0);
        Some(String::from_utf8_lossy(&b[..end]).into_owned())
    }
    pub fn note(&self) -> Note {
        Note { asset: 0, v: self.v, auth: h(&self.auth), nkc: h(&self.nkc), rho: h(&self.rho), rcm: h(&self.rcm) }
    }
    pub fn addr(&self) -> AddrId {
        let b: [u8; 7] = h(&self.d);
        AddrId { kind: b[0], a: u32::from_le_bytes(b[1..5].try_into().unwrap()), b: u16::from_le_bytes([b[5], b[6]]) }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub spent: bool,
}

/// The hex seed of an earlier version's state file: zeroed when dropped, never printed.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct LegacySeed(pub String);
impl LegacySeed {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn clear(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
impl Drop for LegacySeed {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
impl std::fmt::Debug for LegacySeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "none" } else { "<redacted>" })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Store {
    /// The seed of a file written before seeds left it (read for migration, never written).
    #[serde(default, rename = "seed", skip_serializing)]
    pub legacy_seed: LegacySeed,
    /// `seed_fingerprint` of the account seed: refuses a call with another seed.
    #[serde(default)]
    pub seed_fp: String,
    /// A fresh random value at every [`Store::save`], written here (before the note tree) and
    /// into the summary beside it (decision record Y-W13, seventh review round, D): yewd's
    /// façade takes a summary only when it carries the stamp of the state file it stands
    /// for, so a summary left from an earlier state is never read as the current one,
    /// whatever the two files' times say.
    #[serde(default)]
    pub stamp: std::cell::RefCell<String>,
    pub network: u8,
    /// Last block height applied (None: nothing scanned).
    pub scanned: Option<u32>,
    /// Note-tree leaves (cm) in position order, and the tree size after each scanned height.
    pub leaves: Vec<String>,
    pub sizes: BTreeMap<u32, u64>,
    /// The hash of each of the last `REORG_WINDOW` scanned blocks (display hex): a scan first
    /// checks the last one against the node, and rewinds to the fork point on a reorg.
    #[serde(default)]
    pub hashes: BTreeMap<u32, String>,
    /// Issued payment requests (day, c).
    pub requests: Vec<(u32, u16)>,
    pub next_change: u32,
    pub otag_counters: BTreeMap<u32, u32>,
    /// Where the scan found this account's own outgoing tags, per epoch: what the engine
    /// reports to the signer when the signer's counter record is behind the chain (a restore;
    /// decision record Y-W13 §5.3, finding G). The most recent epochs only.
    #[serde(default)]
    pub otag_hits: BTreeMap<u32, Vec<OtagHit>>,
    /// The counters this engine has put in transfers it built, per epoch (the most recent
    /// epochs only): a counter chosen below the signer's top is one neither the chain nor an
    /// earlier build of this wallet holds (decision record Y-W13 §5.3, the counter stall).
    #[serde(default)]
    pub otag_assigned: BTreeMap<u32, std::collections::BTreeSet<u32>>,
    /// The scan's outgoing-tag tables (memory only, never written).
    #[serde(skip)]
    pub otag_tables: crate::scan::OtagTables,
    /// Unused since the dummy rule reads the chain (spec §5.6); kept so older files load.
    #[serde(default, skip_serializing)]
    pub dummy_counter: u32,
    /// The next dummy counter per anchor height (§5.6), for recent anchors.
    #[serde(default)]
    pub dummy_next: BTreeMap<u32, u32>,
    pub notes: Vec<NoteRec>,
    pub deposit_utxos: Vec<Utxo>,
    /// Requests this wallet has paid (hex `k`): a payer pays a request once (§9.1; UX-1 P-3).
    #[serde(default)]
    pub paid_requests: Vec<String>,
    /// The boundary of the last host session (§17.8 item 1); None before the first.
    #[serde(default)]
    pub host_synced: Option<u32>,
    /// The `hosts::HOST_EPOCHS_VERSION` the host sessions last ran under (0: none
    /// recorded; the next session reads from activation).
    #[serde(default)]
    pub host_epochs_version: u32,
    /// Why the last host session is not complete (it goes on or runs again); None after a
    /// complete one.
    #[serde(default)]
    pub sync_incomplete: Option<String>,
    /// The epochs an unfinished host session has read for good; None between sessions, and
    /// after a rescan or a reorganisation below its boundary.
    #[serde(default)]
    pub host_read: Option<HostRead>,
    /// Where the last run of an unfinished session stopped within an epoch.
    #[serde(default)]
    pub host_lists: Option<HostLists>,
    /// When the hosts are asked again after a session that got no further.
    #[serde(default)]
    pub host_retry: Option<HostRetry>,
    /// The nullifiers of the scanned blocks from height `spends_from` on (wallets with hosts
    /// only): what tells whether a note the hosts hand over is spent, without naming it to
    /// the node. By block, each transfer as its txid followed by the first `NF_KEPT` hex
    /// characters of its two nullifiers. A complete session drops the blocks no later one can
    /// find a note in.
    #[serde(default)]
    pub spends: BTreeMap<u32, Vec<String>>,
    #[serde(default)]
    pub spends_from: Option<u32>,
    /// Payments to short addresses waiting for the sync session that resolves them (ruling 16).
    #[serde(default)]
    pub pending_sends: Vec<PendingSend>,
    /// The transfers this wallet submitted, followed until they are mined or expire (third
    /// review round, M4); the most recent finished ones are kept for the listing.
    #[serde(default)]
    pub submitted: Vec<Submitted>,
    /// Pending spends kept through a rescan (nullifier, the spending txid, its expiry when
    /// known) until the scan finds their notes again (fifth review round, G).
    #[serde(default)]
    pub held_pending: Vec<(String, String, Option<u32>)>,
    /// Short addresses already resolved (hex `flags || short` -> full address hex, §12.2/§12.3).
    #[serde(default)]
    pub resolved: BTreeMap<String, String>,
    /// `rkh_d` by address identifier (7 bytes hex -> 32 bytes hex), as yewd's signer answered
    /// them (decision record Y-W13 §5.1). Not a key: `rkh_d` is the hash of the recovery key,
    /// spends nothing, and is one input of the address's `auth_d`. It is not public either:
    /// it appears in the proof's witness only, which is private, so this table is viewing
    /// material like the rest of the file.
    #[serde(default)]
    pub rkh: std::cell::RefCell<BTreeMap<String, String>>,
}

/// The hex characters of a nullifier kept in [`Store::spends`]: 128 bits, beyond any search
/// for a note whose nullifier only starts like a spent one's.
pub const NF_KEPT: usize = 32;

/// The progress of a host session over many epochs. Only an epoch no later block can add a
/// package to is counted ([`crate::hosts::epoch_closed`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRead {
    /// The first epoch of the session's range.
    pub first: u32,
    /// The next epoch to read: `first..next` are read.
    pub next: u32,
    /// The boundary they were read at.
    pub to: u32,
    /// The hosts they were read from: another pair is asked for all of them again.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// The progress of a host session within one epoch. An epoch that can still grow was read as of
/// `at`, so the session ends at the boundary it began with; the next one reads what came later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLists {
    /// The first epoch of the session's range, its boundary and its hosts.
    pub first: u32,
    pub to: u32,
    pub hosts: Vec<String>,
    /// The boundary the lists are asked at (the hosts' own when the session began).
    pub at: u32,
    pub epoch: u32,
    /// The buckets in the order they are asked for, the wallet's own `own` first; `next` of
    /// them are read.
    pub lists: Vec<u16>,
    pub own: usize,
    pub next: usize,
}

/// The pause after host sessions that got no further ([`crate::schedule::retry_secs`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRetry {
    /// The hosts it holds for: other hosts are asked at once.
    pub hosts: Vec<String>,
    pub failures: u32,
    /// Unix time, seconds: when the pause ends, and when it began.
    pub at: u64,
    #[serde(default)]
    pub since: u64,
    /// Unix time of the last run in the pause: a long gap is a machine that slept.
    #[serde(default)]
    pub seen: u64,
    /// Runs in a row that [`crate::engine::HOSTS_DEADLINE`] ended before one more list was read.
    #[serde(default)]
    pub late: u32,
}

/// A transfer this wallet submitted (third review round, M4): `submitted` until a scanned
/// block spends one of its notes (`mined`), or `unmined` once its expiry height plus the
/// reorganisation window is scanned without that (its notes are spendable again; fifth review
/// round, C: at the expiry height itself a one-block reorganisation could still mine it). It
/// is recorded before it is submitted, so a submission whose answer is lost is followed too.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Submitted {
    pub txid: String,
    /// Both nullifiers, hex (the first is the one `gettransferstatus` is asked about).
    pub nfs: Vec<String>,
    pub expiry: u32,
    /// "submitted" | "mined" | "unmined" | "unknown" (its note was spent by another transaction
    /// and nothing is kept to compare with: paid or not, the wallet cannot say) | "failed" (written
    /// by an earlier engine only) | "replaced"
    pub state: String,
    /// The scanned height at which it was seen mined.
    #[serde(default)]
    pub height: Option<u32>,
    /// The queued payment it pays, if any.
    #[serde(default)]
    pub queued: Option<u32>,
    /// The node's last answer to `gettransferstatus` ("mempool", "mined", "unknown").
    #[serde(default)]
    pub node_state: Option<String>,
    /// How often it was submitted again after the node had lost it.
    #[serde(default)]
    pub resubmitted: u32,
    /// The scanned height at which it was found `unmined` (a rewind below it opens it again).
    #[serde(default)]
    pub decided: Option<u32>,
    /// How it left the wallet (decision record yugen-bundler-first, rules 1 and 5): "bundler"
    /// (a bundler accepted it), "leaf" (no bundler configured) or "leaf-fallback" (the one leaf
    /// broadcast after the bundler path failed). `None`: an earlier engine's leaf.
    #[serde(default)]
    pub route: Option<String>,
    /// The bundler that accepted it (its URL without credentials).
    #[serde(default)]
    pub bundler: Option<String>,
    /// The scanned height when the bundler accepted it: the leaf fallback is allowed once it
    /// is not mined `bundler_wait` blocks later.
    #[serde(default)]
    pub since: Option<u32>,
    /// Its two note commitments (hex, one after the other): how it is known when it is mined in
    /// a bundle. From the transfer when it is built here, else from the block that mined it.
    #[serde(default)]
    pub outputs: Option<String>,
}

/// A payment to a short Yugen address queued until a scheduled sync resolves it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingSend {
    pub id: u32,
    pub to: String,
    pub amount: u64,
    pub memo: Option<String>,
    /// Tip height when queued.
    pub queued: u32,
    /// "waiting" | "submitted" | "mined" | "unmined" (not paid) | "unknown" (cannot be told;
    /// never read as not paid) | "failed" | "invalid-record" ("sent": an
    /// earlier engine's, for "submitted")
    pub state: String,
    pub txid: Option<String>,
    pub error: Option<String>,
    /// The expiry height of the submitted transfer.
    #[serde(default)]
    pub expiry: Option<u32>,
    /// Failed attempts so far (a payment fails for good after `QUEUED_TRIES`).
    #[serde(default)]
    pub tries: u32,
    /// The sync boundary of the last attempt: one attempt per boundary, whatever the hosts do.
    #[serde(default)]
    pub tried_at: Option<u32>,
}

/// The façade's view of the state (fifth review round, H): [`Store::save`] writes it beside
/// `wallet.json`.
pub const SUMMARY_FILE: &str = "summary.json";
pub const SUMMARY_FORMAT: &str = "yewd-yugen-summary-1";

impl Store {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("wallet.json")
    }
    pub fn load(dir: &Path) -> Option<Store> {
        // the file may hold a legacy seed: the buffer is zeroed after parsing
        let b = zeroize::Zeroizing::new(std::fs::read(Self::path(dir)).ok()?);
        serde_json::from_slice(&b).ok()
    }
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let mut r = [0u8; 16];
        getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
        *self.stamp.borrow_mut() = hex::encode(r);
        // a file with the old `seed` field is overwritten in place before it is replaced
        write_private(dir, "wallet.json", &serde_json::to_vec_pretty(self)?, !self.legacy_seed.is_empty())?;
        // fifth review round, H: what yewd's façade reads for its balances, listings and
        // queued payments, without the note tree's leaves (wallet.json passes 256 MiB at about
        // 2.6 million leaves); written after the state, from the same values
        let summary = serde_json::json!({"format": SUMMARY_FORMAT, "stamp": *self.stamp.borrow(), "network": self.network, "scanned": self.scanned,
            "host_synced": self.host_synced, "notes": self.notes, "pending_sends": self.pending_sends, "submitted": self.submitted});
        // The state is written: a summary that is not is no failed save. The one left on disk
        // carries another stamp and is not read as this state's.
        if let Err(e) = write_private(dir, SUMMARY_FILE, &serde_json::to_vec(&summary)?, false) {
            eprintln!("yewd-yugen: {SUMMARY_FILE} was not written ({e}); the state itself is");
        }
        Ok(())
    }
    /// Keeps the nullifiers of block `height` ([`Store::spends`]).
    pub fn keep_spends(&mut self, b: &crate::scan::BlockData) {
        if !b.transfers.is_empty() {
            let row = |(txid, t): &(String, yugen_ref::transfer::Transfer)| t.nf.iter().fold(txid.clone(), |s, nf| s + &hx(nf)[..NF_KEPT]);
            self.spends.insert(b.height, b.transfers.iter().map(row).collect());
        }
        self.spends_from = Some(self.spends_from.map_or(b.height, |h| h.min(b.height)));
    }
    /// The scanned blocks' spends of the notes with nullifiers `nfs` (hex): height and txid by
    /// nullifier, from [`Store::spends`].
    pub fn spends_of(&self, nfs: &[String]) -> BTreeMap<String, (u32, String)> {
        let want: BTreeMap<&str, &String> = nfs.iter().filter_map(|n| Some((n.get(..NF_KEPT)?, n))).collect();
        let mut out = BTreeMap::new();
        for (height, rows) in &self.spends {
            for r in rows {
                let Some((txid, kept)) = r.len().checked_sub(2 * NF_KEPT).and_then(|k| r.split_at_checked(k)) else { continue };
                for k in [kept.get(..NF_KEPT), kept.get(NF_KEPT..)].into_iter().flatten() {
                    if let Some(nf) = want.get(k) {
                        out.insert(nf.to_string(), (*height, txid.to_string()));
                    }
                }
            }
        }
        out
    }
    /// The block and the transfer (its place in the block, and which of its two outputs, 1 or
    /// 2) that appended leaf `pos` to the note tree, by this wallet's own scan; `None` for a leaf
    /// no transfer appended. The search starts at block `near` when the leaf is above it.
    pub fn output_at(&self, pos: u64, near: u32) -> Option<(u32, usize, u8)> {
        let from = if self.size_at(near) <= pos { near } else { 0 };
        let height = self.sizes.range(from..).find(|(_, s)| **s > pos).map(|(h, _)| *h)?;
        // the first scanned block's first leaf is the canary
        let first = self.sizes.range(..height).next_back().map_or(1, |(_, s)| *s);
        let k = pos.checked_sub(first)?;
        Some((height, (k / 2) as usize, (k % 2) as u8 + 1))
    }
    pub fn leaf(&self, i: usize) -> B48 {
        h(&self.leaves[i])
    }
    /// Tree size after block `height` (the last scanned height at or below it).
    pub fn size_at(&self, height: u32) -> u64 {
        self.sizes.range(..=height).next_back().map(|(_, s)| *s).unwrap_or(0)
    }
    /// The tree as of the end of block `height`.
    pub fn tree_at(&self, height: u32) -> Tree {
        let mut t = Tree::new();
        for i in 0..self.size_at(height) as usize {
            t.append(&self.leaf(i));
        }
        t
    }
    pub fn balance(&self) -> u64 {
        self.spendable().iter().map(|n| n.v).sum()
    }
    pub fn spendable(&self) -> Vec<&NoteRec> {
        self.notes.iter().filter(|n| n.applied && n.spent_in.is_none() && n.pending.is_none() && n.v > 0).collect()
    }
    pub fn next_otag(&mut self, epoch: u32) -> u32 {
        let c = self.otag_counters.entry(epoch).or_insert(0);
        *c += 1;
        *c - 1
    }
}

pub fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
pub fn addr_hex(d: AddrId) -> String {
    hex::encode(d.to_bytes())
}
pub type Hash32 = B32;

/// `BLAKE2b-256("Ycash_YugenSd_FP", seed)`: identifies a seed without revealing it.
pub fn seed_fingerprint(seed: &[u8]) -> String {
    hex::encode(blake2b_simd::Params::new().hash_length(32).personal(b"Ycash_YugenSd_FP").hash(seed).as_bytes())
}

/// Takes the wallet directory for this process, until the file is dropped or the process ends: one
/// run works on a state at a time. A second one is answered an error.
pub fn lock(dir: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let p = dir.join("engine.lock");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc_nofollow()).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err("another run of the Yugen engine still works on this wallet: try again when it has ended".into()),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", p.display())),
    }
}

/// Writes `dir/name` atomically with mode 0600: a temporary file created 0600, written and
/// synced (F_FULLFSYNC on macOS: `sync_all`), renamed over the target, then the directory synced.
/// The directory is made 0700. With `scrub_old` the file being replaced held a seed: it is opened
/// first (O_NOFOLLOW, a regular file only), and only after the rename and the directory sync is
/// the old inode, still open, overwritten with zeros and synced; a crash leaves either the old file
/// whole or the new one in place.
pub fn write_private(dir: &Path, name: &str, bytes: &[u8], scrub_old: bool) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let old = if scrub_old { open_regular_nofollow(&dir.join(name)) } else { None };
    let tmp = dir.join(format!("{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc_nofollow()).open(&tmp)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()?;
    if let Some(f) = old {
        zero_file(f)?;
    }
    Ok(())
}

fn libc_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

/// The file at `p` opened for writing without following a symbolic link, if it is a regular file with one link.
fn open_regular_nofollow(p: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().write(true).custom_flags(libc_nofollow()).open(p).ok()?;
    // a regular file with a single link only: zeroing another link's content is not ours to do
    f.metadata().ok().filter(|m| m.file_type().is_file() && std::os::unix::fs::MetadataExt::nlink(m) == 1).map(|_| f)
}

fn zero_file(mut f: std::fs::File) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    let n = f.metadata()?.len() as usize;
    f.seek(std::io::SeekFrom::Start(0))?;
    f.write_all(&vec![0u8; n])?;
    f.sync_all()
}

/// Overwrites a file's content with zeros and syncs it (best effort against a plain undelete;
/// copy-on-write file systems and SSD remapping can keep old blocks, stated in the record).
/// A symbolic link or anything but a regular file is left alone.
pub fn scrub(p: &Path) -> std::io::Result<()> {
    match open_regular_nofollow(p) {
        Some(f) => zero_file(f),
        None => Ok(()),
    }
}

/// Constant-time equality (no early exit on the first differing byte).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Reads the account seed (hex, one line, 32 to 64 bytes) from the inherited descriptor `fd`
/// and closes it: ycashd's `-seedfd=N` (build feature `node-seed`). Every buffer is wiped when
/// dropped.
#[cfg(feature = "node-seed")]
pub fn read_seed_fd(fd: i32) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::os::fd::FromRawFd;
    if fd < 3 {
        return Err("-seedfd: a descriptor above 2".into());
    }
    // SAFETY: the descriptor is inherited for this purpose and owned (and closed) here alone.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = zeroize::Zeroizing::new([0u8; 128]);
    let mut n = 0usize;
    let mut b = zeroize::Zeroizing::new([0u8; 1]);
    loop {
        match std::io::Read::read(&mut f, &mut b[..]) {
            Ok(0) => return Err("-seedfd: the seed must end with a newline".into()),
            Ok(_) if b[0] == b'\n' => break,
            Ok(_) if n < buf.len() => {
                buf[n] = b[0];
                n += 1;
            }
            Ok(_) => return Err("-seedfd: the seed must be 32 to 64 bytes".into()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("-seedfd: {e}")),
        }
    }
    if n < 64 || n % 2 != 0 {
        return Err("-seedfd: the seed must be 32 to 64 bytes".into());
    }
    let mut out = zeroize::Zeroizing::new(vec![0u8; n / 2]);
    hex::decode_to_slice(&buf[..n], &mut out[..]).map_err(|_| "-seedfd: the seed is not hex")?;
    Ok(out)
}

/// Reads one line (to the newline, at most `max` bytes) from the inherited descriptor `fd` and
/// closes it: the key bundle of `-keysfd` (decision record Y-W13 §5.1). The buffer is wiped
/// when dropped.
pub fn read_line_fd(fd: i32, max: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::os::fd::FromRawFd;
    if fd < 3 {
        return Err("-keysfd: a descriptor above 2".into());
    }
    // SAFETY: the descriptor is inherited for this purpose and owned (and closed) here alone.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(max));
    let mut b = zeroize::Zeroizing::new([0u8; 1]);
    loop {
        match std::io::Read::read(&mut f, &mut b[..]) {
            Ok(0) => return Err("-keysfd: the key bundle must end with a newline".into()),
            Ok(_) if b[0] == b'\n' => return Ok(buf),
            Ok(_) if buf.len() < max => buf.push(b[0]),
            Ok(_) => return Err("-keysfd: the key bundle is too long".into()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("-keysfd: {e}")),
        }
    }
}
