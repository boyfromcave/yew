// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Finding incoming notes in node data (M1: direct scan of `yugen_getblockdata`, the stand-in
//! for the mailbox, addendum W-5). For each applied transfer, in block order: own nullifiers are
//! marked spent; `cm_1`, `cm_2` are appended to the note tree (spec §8); each output is tried as
//! change (outgoing tag, spec §7.4), as a payment to an issued request (§9.3) and as an on-chain
//! package to static address 0 (§10.3). A found note is credited only when its membership path
//! recomputes the tree root after the block (`yugen_ref::wallet::is_applied`, §7.7).

use serde_json::Value;
use yugen_ref::keys::AddrId;
use yugen_ref::note;
use yugen_ref::params::*;
use yugen_ref::transfer::{self, Transfer};
use yugen_ref::wallet::is_applied;

use crate::account::Account;
use crate::store::{addr_hex, h, hx, NoteRec, Store};
use crate::B48;

#[derive(Clone, Debug)]
pub struct BlockData {
    pub height: u32,
    /// The block's hash (display hex), if the node reports it.
    pub hash: Option<String>,
    pub transfers: Vec<(String, Transfer)>,
    /// The node's note-tree root after the block, if it reports one.
    pub root_after: Option<B48>,
    pub tree_size_before: Option<u64>,
}

impl BlockData {
    /// Parses the W-RPC-2 shape (yewd/yugen/docs/node-interface.md).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let height = v["height"].as_u64().ok_or("height")? as u32;
        let mut transfers = Vec::new();
        for t in v["transfers"].as_array().cloned().unwrap_or_default() {
            let bytes = hex::decode(t["transfer"].as_str().ok_or("transfer")?).map_err(|e| e.to_string())?;
            let tr = Transfer::decode(&bytes).map_err(|e| format!("transfer decode: {e:?}"))?;
            transfers.push((t["txid"].as_str().unwrap_or("").to_string(), tr));
        }
        let root_after = v["root_after"].as_str().map(h::<48>);
        let tree_size_before = v["tree_size_before"].as_u64();
        let hash = v["hash"].as_str().map(String::from);
        Ok(BlockData { height, hash, transfers, root_after, tree_size_before })
    }
}

/// The anchor height a slot denotes in a block at `h` (spec §8.1), with the activation height
/// of the network the node reports (the reference's `resolve_anchor` uses the constant
/// `ACTIVATION_HEIGHT`; regtest activates by `-nuparams`).
pub fn resolve_anchor(slot: u8, h: u32, activation: u32) -> Option<u32> {
    let mut ha = h.checked_sub(1)? / ANCHOR_GRID * ANCHOR_GRID;
    while ha >= activation && h - ha <= ANCHOR_WINDOW {
        if transfer::anchor_slot(ha) == slot {
            return Some(ha);
        }
        ha = ha.checked_sub(ANCHOR_GRID)?;
    }
    None
}

/// The largest outgoing-tag counter (exclusive) yewd's signer signs for a note that holds this
/// wallet's value, per epoch (decision record Y-W13 §5.3; the same constant as
/// `yewd_proto::OTAG_SIGN_BOUND`, which lives in yewd's other workspace). A restore tries every
/// counter below it in every epoch, so such a note is found whatever counters went unused.
pub const OTAG_SIGN_BOUND: u32 = 4096;

/// One epoch's outgoing tags by counter: `otag(ovk_view, epoch, c) -> c` for `c < upto`.
#[derive(Clone, Debug, Default)]
struct OtagTable {
    upto: u32,
    by_tag: std::collections::HashMap<[u8; 8], Vec<u32>>,
}

/// The outgoing-tag tables of the epochs a scan has met (memory only; rebuilt per run).
#[derive(Clone, Debug, Default)]
pub struct OtagTables {
    ovk: Option<crate::B32>,
    epochs: std::collections::BTreeMap<u32, OtagTable>,
}

impl OtagTables {
    /// The counters whose tag in `epoch` is `tag`, among `c < max(OTAG_SIGN_BOUND, top +
    /// OTAG_GAP)`; `top` is one past the highest counter known used in the epoch (spec §7.5's
    /// restore rule, widened: the spec's window is a subset of this one).
    pub fn candidates(&mut self, ovk: &crate::B32, epoch: u32, top: u32, tag: &[u8; 8]) -> Vec<u32> {
        if self.ovk.as_ref() != Some(ovk) {
            self.ovk = Some(*ovk);
            self.epochs.clear();
        }
        // a scan moves forward: tables of epochs well behind are dropped
        if self.epochs.len() > 4 && !self.epochs.contains_key(&epoch) {
            self.epochs.clear();
        }
        let want = OTAG_SIGN_BOUND.max(top.saturating_add(OTAG_GAP));
        let t = self.epochs.entry(epoch).or_default();
        for c in t.upto..want {
            t.by_tag.entry(transfer::otag(ovk, epoch, c)).or_default().push(c);
        }
        t.upto = t.upto.max(want);
        t.by_tag.get(tag).cloned().unwrap_or_default()
    }
}

/// Applies one block to the store. Returns the number of notes credited.
pub fn apply_block(st: &mut Store, acct: &Account, b: &BlockData, activation: u32, branch_id: u32) -> Result<usize, String> {
    if let Some(n) = b.tree_size_before {
        if n != st.leaves.len() as u64 {
            return Err(format!("block {}: node tree size {n}, wallet {}", b.height, st.leaves.len()));
        }
    }
    // Spec §13.2: the canary commitment cm* is leaf 0, appended in the activation block.
    if b.height == activation && st.leaves.is_empty() {
        st.leaves.push(hx(&yugen_ref::tree::canary_nullifier().1));
    }
    let w = &acct.wallet;
    // a view account: rkh_d of static address 0 and of every issued request (one request to
    // the signer, the first time; then the state file's table)
    let mut ids = vec![AddrId::stat(0)];
    ids.extend(st.requests.iter().map(|&(day, c)| AddrId::req(day, c)));
    acct.ensure(&ids)?;
    let mut found = Vec::new();
    for (txid, t) in &b.transfers {
        for nf in &t.nf {
            let nfh = hx(nf);
            for n in st.notes.iter_mut().filter(|n| n.nf == nfh) {
                n.spent_in = Some(txid.clone());
                n.spent_height = Some(b.height);
                n.pending = None;
            }
        }
        let ha = resolve_anchor(t.anchor_slot, b.height, activation).unwrap_or(b.height.saturating_sub(1) / ANCHOR_GRID * ANCHOR_GRID);
        let epoch = transfer::otag_epoch(ha);
        for j in 1..=2u8 {
            let i = (j - 1) as usize;
            let pos = st.leaves.len() as u64;
            st.leaves.push(hx(&t.cm[i]));
            let mut hit: Option<(AddrId, note::Note)> = None;
            let mut memo = None;
            // decision record Y-W13 §5.3: the tag is looked up in the epoch's table (every counter
            // below OTAG_SIGN_BOUND, and OTAG_GAP past the highest one matched), which widens on a
            // hit; a hit also moves the wallet's next counter past it
            let top = st.otag_counters.get(&epoch).copied().unwrap_or(0);
            for c in st.otag_tables.candidates(&w.keys.ovk_view, epoch, top, &t.otag[i]) {
                if let Some((n, nt)) = acct.recover_change(t, j, epoch, c)? {
                    hit = Some((AddrId::internal(n), nt));
                    let next = st.otag_counters.entry(epoch).or_insert(0);
                    *next = (*next).max(c.saturating_add(1));
                    st.otag_hit(epoch, crate::store::OtagHit { c, height: b.height, txid: txid.clone(), j });
                    break;
                }
            }
            if hit.is_none() {
                for &(day, c) in &st.requests {
                    if let Some(nt) = acct.request(day, c).recover(t, j) {
                        hit = Some((AddrId::req(day, c), nt));
                        break;
                    }
                }
            }
            if hit.is_none() && t.pkg[i].is_some() && !acct.by_hosts {
                if let Some((nt, m)) = acct.recover_static(t, j, 0, branch_id) {
                    hit = Some((AddrId::stat(0), nt));
                    memo = (!m.is_empty()).then(|| hx(&m));
                }
            }
            if let Some((d, nt)) = hit {
                let nf = note::nullifier(&acct.nk_d(d), &nt.rho, &nt.cm());
                found.push(NoteRec {
                    d: addr_hex(d),
                    v: nt.v,
                    auth: hx(&nt.auth),
                    nkc: hx(&nt.nkc),
                    rho: hx(&nt.rho),
                    rcm: hx(&nt.rcm),
                    pos,
                    height: b.height,
                    txid: txid.clone(),
                    nf: hx(&nf),
                    spent_in: None,
                    spent_height: None,
                    pending: None,
                    pending_expiry: None,
                    applied: false,
                    memo,
                });
            }
        }
    }
    if acct.by_hosts {
        st.keep_spends(b);
    } else {
        // every note is found by this scan: nothing is looked up later
        st.spends.clear();
        st.spends_from = None;
    }
    st.sizes.insert(b.height, st.leaves.len() as u64);
    st.scanned = Some(b.height);
    let n = found.len();
    if n > 0 {
        let tree = st.tree_at(b.height);
        let root = tree.root();
        if let Some(r) = b.root_after {
            if r != root {
                return Err(format!("block {}: node root differs from the wallet's", b.height));
            }
        }
        for mut f in found {
            f.applied = is_applied(&f.note(), f.pos, &tree.path(f.pos), &root);
            st.notes.retain(|x| x.nf != f.nf);
            st.notes.push(f);
        }
    }
    Ok(n)
}
