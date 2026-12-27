// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet side of the two-host mailbox / retrieval pair (spec 0.5.2 §17; addendum W-7, L-4).
//! Every answer is checked against the per-sync roots both hosts publish (§17.5, §17.8 item 3):
//! the address root `aroot_h` (with the counts and the locator chain, S-7) and the note-tree root
//! at the boundary, which the wallet also compares with the node's `root_after`. A disagreement or
//! a failed check is a host fault; nothing found through a faulty answer is credited.
//!
//! Devnet cut (recorded in docs/decisions.md Y-W8): a session runs when the wallet syncs or pays a
//! short address, not on the fixed 16-block schedule of §17.8 item 1; no hybrid transport (§17.7);
//! path records (§17.3) are replaced by a full membership path beside each package entry, served
//! with the bucket (public data downloaded whole).

use serde_json::{json, Value};
use yugen_ref::address::{self, FullAddress};
use yugen_ref::hostidx::{addr_catch_up, addr_outcome, addr_query_indices, check_addr_answer, AddrOutcome};
use yugen_ref::keys::{self, AddrId};
use yugen_ref::note::{self, Note};
use yugen_ref::package;
use yugen_ref::params::*;
use yugen_ref::tree::{leaf_hash, root_from_path, Path as TPath};

use crate::account::Account;
use crate::dpf;
use crate::node::{clip, Limits, ListError, Rpc};
use crate::store::{addr_hex, hx, HostLists, NoteRec};
use crate::{B32, B48};

/// What a sync session learned about one short address.
#[derive(Clone, Debug)]
pub enum Resolution {
    Resolved(FullAddress),
    /// No record listed yet (it is served from the boundary after it is written), or no real
    /// query for it this session: asked again at the next sync.
    NoRecord,
    /// Both hosts committed to a record that fails §12.3's client rule: the need is closed.
    Invalid,
}

pub struct Pair {
    pub names: Vec<String>,
    pub a: Rpc,
    pub b: Rpc,
}

#[derive(Clone, Debug)]
pub struct Roots {
    pub h: u32,
    pub n: u32,
    pub aroot: B32,
    pub note_root: B48,
    pub counts: Vec<u32>,
}

/// What the package lists need of the hosts' roots.
#[derive(Clone, Debug)]
pub struct ListRoots {
    pub h: u32,
    pub note_root: B48,
}

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}
fn unhex<const N: usize>(v: &Value) -> Result<[u8; N], String> {
    hex::decode(v.as_str().unwrap_or("")).ok().and_then(|x| x.try_into().ok()).ok_or_else(|| "host fault: malformed answer".to_string())
}
/// A call to a mailbox host whose answer takes at most `max` bytes. What the host says in an
/// error is cut to a short line.
fn ask(host: &Rpc, method: &str, params: Value, max: usize) -> Result<Value, String> {
    let mut host = host.clone();
    host.limits = host.limits.map(|l| Limits { max, ..l });
    host.call(method, params).map_err(|x| clip(&format!("mailbox host {}: {}", host.addr, x)))
}
/// The largest `yh_getsyncroots` answer: 65,536 boundaries of at most 31 bytes, and the roots.
pub const ROOTS_MAX: usize = 2 << 20;
/// The largest answer to any other call that gives no list.
const ANSWER_MAX: usize = 1 << 16;
/// The longest item of a locator list, as text.
const LOCATOR_ITEM_MAX: usize = 1 << 10;
/// The longest item of a package list, as text (one with a memo takes about 10,500 bytes).
const LIST_ITEM_MAX: usize = 1 << 15;
/// The longest a host may leave a call without a byte.
const HOST_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

fn draw() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("os random");
    u64::from_le_bytes(b)
}

/// The mailbox epoch a static payment's package is filed under: its anchor's (§17.4; the sender
/// in `build.rs`), not the epoch of the block that mines it.
pub fn package_epoch(anchor_height: u32) -> u32 {
    anchor_height / MAILBOX_EPOCH_BLOCKS
}

/// The epochs a host session reads for the blocks after `from` up to `to`. A transfer mined above
/// `from` was anchored at most `ANCHOR_WINDOW` blocks below its block (its expiry height is
/// `anchor + ANCHOR_WINDOW`), so the range starts at the epoch of the oldest anchor such a
/// transfer can carry (one grid step more as margin): a package anchored at the end of an epoch
/// and mined after the previous session crossed into the next one is still read.
pub fn package_epochs(from: u32, to: u32) -> std::ops::RangeInclusive<u32> {
    package_epoch(from.saturating_sub(ANCHOR_WINDOW + ANCHOR_GRID))..=package_epoch(to)
}

/// Every package of `epoch` is in a block at or below `height`: its last anchor is the epoch's
/// last grid height, and a transfer is mined at most `ANCHOR_WINDOW` blocks after its anchor.
pub fn epoch_closed(epoch: u32, height: u32) -> bool {
    (epoch as u64 + 1) * MAILBOX_EPOCH_BLOCKS as u64 + ANCHOR_WINDOW as u64 <= height as u64
}

/// Bumped when the epochs a session reads widen: a wallet whose sessions ran with a lower
/// version reads every epoch from activation once.
pub const HOST_EPOCHS_VERSION: u32 = 1;

/// The height a host session reads packages from: the last session's boundary, or activation
/// for a first session or a wallet whose sessions ran under an older [`HOST_EPOCHS_VERSION`].
pub fn package_from(host_synced: Option<u32>, epochs_version: u32, activation: u32) -> u32 {
    match host_synced {
        Some(h) if epochs_version >= HOST_EPOCHS_VERSION => h.max(activation),
        _ => activation,
    }
}

impl Pair {
    /// `-yugenhosts=host1,host2`, each `https://host[:port]` (the fastnet and public hosts),
    /// `http://host[:port]` or `host:port` (a local test host: plain HTTP is refused for any
    /// other host). The names are kept in their canonical
    /// spelling ([`crate::node::Endpoint::canonical`]): they are what a short address commits to,
    /// so one host has one name however it was typed.
    pub fn new(spec: &str) -> Result<Pair, String> {
        Self::with_tls(spec, None)
    }
    /// [`Pair::new`] with `tls` trusted in place of the Mozilla roots (tests: a local CA).
    pub fn with_tls(spec: &str, tls: Option<std::sync::Arc<rustls::ClientConfig>>) -> Result<Pair, String> {
        let names: Vec<String> = spec.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if names.len() != 2 {
            return Err("-yugenhosts needs exactly two hosts (spec §17.6: a pair that does not collude)".into());
        }
        let host = |n: &str| -> Result<Rpc, String> {
            let r = Rpc::checked(n, "", "").map_err(|e| format!("-yugenhosts: {e}"))?;
            if let Some(ep) = r.ep.as_ref().filter(|e| !e.tls && !yewd_bundler_client::is_loopback(&e.host)) {
                return Err(format!("-yugenhosts: {n}: plain HTTP only to a loopback address (127.0.0.0/8, ::1, localhost); use https://{}", ep.host));
            }
            let mut r = match &tls {
                Some(t) => r.with_tls(t.clone()),
                None => r,
            };
            r.limits = Some(Limits { idle: HOST_IDLE, until: None, max: ANSWER_MAX });
            Ok(r)
        };
        let (a, b) = (host(&names[0])?, host(&names[1])?);
        let names = [&a, &b].iter().map(|r| r.ep.as_ref().map(|e| e.canonical()).unwrap_or_else(|| r.addr.clone())).collect();
        Ok(Pair { a, b, names })
    }

    /// The deletion token of this wallet's records (R-27), derived from the seed so a restore can
    /// replace its own record.
    pub fn del_token(seed: &[u8]) -> B32 {
        let h = blake2b_simd::Params::new().hash_length(32).personal(b"YugenDelToken\0\0\0").hash(seed);
        h.as_bytes().try_into().unwrap()
    }

    /// Writes the record of `addr` (§12.3) to both hosts. Byte-identical rewrites are accepted.
    pub fn publish(&self, addr: &FullAddress, del_token: &B32) -> Result<(), String> {
        let (loc, rec) = address::record_seal(addr, &address::del_hash(del_token));
        for h in [&self.a, &self.b] {
            let r = ask(h, "yh_putrecord", json!([hx(&loc), hx(&rec)]), ANSWER_MAX)?;
            if r["accepted"] != json!(true) {
                return Err(format!("host {} refused the address record (a different record holds this locator)", h.addr));
            }
        }
        Ok(())
    }

    /// The first host's answer for its per-sync roots, `keys` of it the same at both (§17.5).
    fn agreed(&self, keys: &[&str]) -> Result<Value, String> {
        let ra = ask(&self.a, "yh_getsyncroots", json!([]), ROOTS_MAX)?;
        let rb = ask(&self.b, "yh_getsyncroots", json!([]), ROOTS_MAX)?;
        match keys.iter().find(|k| ra[**k] != rb[**k]) {
            Some(k) => Err(format!("host fault: the two hosts disagree on {k}")),
            None => Ok(ra),
        }
    }

    /// The hosts' boundary and note root. Their address records may differ: no package list
    /// depends on them.
    pub fn list_roots(&self) -> Result<ListRoots, String> {
        let r = self.agreed(&["h", "note_root"])?;
        Ok(ListRoots { h: r["h"].as_u64().ok_or("host fault: h")? as u32, note_root: unhex(&r["note_root"])? })
    }

    /// Both hosts' per-sync roots, all of them agreed: what an address is checked against.
    pub fn roots(&self) -> Result<Roots, String> {
        let ra = self.agreed(&["h", "aroot", "n", "counts", "note_root"])?;
        Ok(Roots {
            h: ra["h"].as_u64().ok_or("host fault: h")? as u32,
            n: ra["n"].as_u64().ok_or("host fault: n")? as u32,
            aroot: unhex(&ra["aroot"])?,
            note_root: unhex(&ra["note_root"])?,
            counts: ra["counts"].as_array().cloned().unwrap_or_default().iter().map(|c| c["n"].as_u64().unwrap_or(0) as u32).collect(),
        })
    }

    /// One sync session's address queries (§17.8 item 3): exactly `SYNC_ADDR_QUERIES` to each
    /// host (none while `n_h = 0`), the oldest needs first, then covers drawn from `[0, n)`, every
    /// answer checked against `aroot_h` (§17.5), a real one opened under §12.3's client rule.
    /// Returns one outcome per need, in order; `Err` is a host fault (one reaction, §17.8 item 3).
    pub fn resolve_session(&self, network: u8, needs: &[(u8, B32)]) -> Result<Vec<Resolution>, String> {
        let r = self.roots()?;
        let mut out = vec![Resolution::NoRecord; needs.len()];
        if r.n == 0 {
            return Ok(out); // SPEC-200: no address query, real or cover, while n_h = 0
        }
        // locators from one host, counts from both (a first sync: from activation, S-7)
        let mut locators: Vec<B32> = Vec::new();
        self.a
            .call_list("yh_getlocators", json!([0, r.h]), LOCATOR_ITEM_MAX, &mut |v| {
                locators.push(unhex(&v)?);
                // (as many as both hosts count, so memory is bounded by the agreed `n`)
                if locators.len() > r.n as usize { Err("host fault: more locators than address records".into()) } else { Ok(()) }
            })
            .map_err(|x| match x {
                ListError::Bad(m) => clip(&m),
                ListError::Link(m) | ListError::Refused(m) => clip(&format!("mailbox host {}: {m}", self.a.addr)),
            })?;
        let chain = addr_catch_up(&[0u8; 32], 0, &r.counts, &r.counts, &locators).ok_or("host fault: counts do not account for the locators")?;
        let locs = *chain.last().unwrap();
        // the needs with a listed locator, oldest first; the rest have no record yet
        let wants: Vec<B32> = needs.iter().map(|(_, sa)| address::locator(sa)).collect();
        let listed: Vec<(usize, u64)> =
            wants.iter().enumerate().filter_map(|(k, w)| locators.iter().position(|l| l == w).map(|i| (k, i as u64))).collect();
        let pending: Vec<u64> = listed.iter().map(|(_, i)| *i).collect();
        let draws: Vec<u64> = (0..SYNC_ADDR_QUERIES).map(|_| draw()).collect();
        let indices = addr_query_indices(r.n, &pending, &draws);
        // sync_queries puts the real queries first: the distinct pending indices, oldest first
        let n_real = { let mut d: Vec<u64> = Vec::new(); for p in &pending { if !d.contains(p) { d.push(*p); } } d.len() }.min(SYNC_ADDR_QUERIES);
        let mut fault = false;
        for (q, &i) in indices.iter().enumerate() {
            let (ka, kb) = dpf::gen_random(i, ADDR_TREE_DEPTH);
            let aa = hex::decode(ask(&self.a, "yh_addrquery", json!([r.h, hx(&ka.encode())]), ANSWER_MAX)?.as_str().unwrap_or("")).map_err(e)?;
            let ab = hex::decode(ask(&self.b, "yh_addrquery", json!([r.h, hx(&kb.encode())]), ANSWER_MAX)?.as_str().unwrap_or("")).map_err(e)?;
            if aa.len() != ab.len() {
                fault = true;
                continue;
            }
            let x: Vec<u8> = aa.iter().zip(&ab).map(|(p, q)| p ^ q).collect();
            let passed = check_addr_answer(&x, i as u32, r.h, r.n, &locs, &r.aroot);
            // a real query: one of the listed needs whose index this is (duplicates merged)
            let need = (q < n_real).then(|| listed.iter().find(|(_, li)| *li == i).map(|(k, _)| *k)).flatten();
            let opened = std::cell::RefCell::new(None);
            let (flags, sa) = need.map(|k| needs[k]).unwrap_or((0, [0u8; 32]));
            let want = need.map(|k| wants[k]);
            match addr_outcome(passed.as_ref(), want.as_ref(), |rec| {
                *opened.borrow_mut() = address::record_open(network, flags, &sa, rec);
                opened.borrow().is_some()
            }) {
                AddrOutcome::Fault => fault = true,
                AddrOutcome::Discarded => {}
                AddrOutcome::Resolved => {
                    if let (Some(k), Some(a)) = (need, opened.into_inner()) {
                        for (m, w) in wants.iter().enumerate() {
                            if *w == wants[k] {
                                out[m] = Resolution::Resolved(a.clone());
                            }
                        }
                    }
                }
                AddrOutcome::RecordInvalid => {
                    if let Some(k) = need {
                        out[k] = Resolution::Invalid;
                    }
                }
            }
        }
        if fault {
            // one reaction whatever failed (§17.8 item 3): report, no retry in this session
            return Err("host fault: an answer failed its check against the hosts' roots; try the other host next sync".into());
        }
        Ok(out)
    }

    /// Every call to the hosts from now on must be over at `until`.
    pub fn set_deadline(&mut self, until: std::time::Instant) {
        for h in [&mut self.a, &mut self.b] {
            h.limits = Some(Limits { idle: HOST_IDLE, until: Some(until), max: ANSWER_MAX });
        }
    }

    /// The hosts' roots for reading package lists: at a boundary from `to` to `scanned` (the
    /// wallet's last scanned block), and with the note root `note_root` gives for it, which the
    /// wallet takes from its own chain.
    pub fn package_roots(&self, note_root: &dyn Fn(u32) -> Result<B48, String>, to: u32, scanned: u32) -> Result<ListRoots, String> {
        let r = self.list_roots()?;
        if r.h < to {
            return Err(format!("the hosts are at boundary {}, below {to}: the package lists are not complete", r.h));
        }
        if r.h > scanned {
            return Err(format!("the hosts are at boundary {}, above the last block {scanned} of this wallet's node", r.h));
        }
        if note_root(r.h)? != r.note_root {
            return Err("host fault: the hosts' note root differs from the node's".into());
        }
        Ok(r)
    }

    /// The buckets to ask for in one mailbox epoch (§17.4), in order: the `PKG_BUCKET_BITS + 1`
    /// widths of `SYNC_ADDR_SLOTS` keys, own first, then covers; and how many are own.
    pub fn epoch_plan(acct: &Account, epoch: u32) -> Result<(Vec<u16>, usize), String> {
        let d = AddrId::stat(0);
        acct.ensure(&[d])?;
        let ak = acct.wallet.address_keys(d);
        let (_, ek) = keys::kem_keypair(&ak.kem_d, &ak.kem_z);
        let lists = |full: u16| -> Vec<u16> {
            let mut v: Vec<u16> = (0..=PKG_BUCKET_BITS).map(|b| (((full as u32) >> (PKG_BUCKET_BITS - b)) << (PKG_BUCKET_BITS - b)) as u16).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let mut v = address::pkg_fetch_buckets(&ek, epoch);
        let own = v.len();
        for _ in 1..SYNC_ADDR_SLOTS {
            v.extend(lists((draw() % (1 << PKG_BUCKET_BITS)) as u16));
        }
        Ok((v, own))
    }

    /// Reads the lists of `l` from `l.next` on, which moves past each one read whole, until
    /// `more` says no. The entries of the wallet's own lists go to `own` with their heights.
    ///
    /// Every entry, the covers' too, is checked by its public parts: its path against the note
    /// root of `r`, and `place`, the wallet's record of the chain, which also gives its height and
    /// txid. What the hosts are asked, and
    /// when it ends, must not depend on whose the packages are: open `own` only after the call.
    ///
    /// Memory is bounded by the outputs `place` accepts, each kept once per list.
    pub fn epoch_lists(&self, r: &ListRoots, l: &mut HostLists, place: &Place, own: &mut Vec<(Entry, u32)>, more: &dyn Fn() -> bool) -> Result<(), ListError> {
        while let Some(&bucket) = l.lists.get(l.next) {
            let mut seen = std::collections::HashSet::new();
            let mut kept = Vec::new();
            let mine = l.next < l.own;
            let mut item = |it: Value| -> Result<(), String> {
                let mut x = Entry::parse(&it, &r.note_root)?;
                let height;
                (height, x.txid) = place(&x)?;
                if seen.insert(x.pos) && mine {
                    kept.push((x, height)); // (a cover's entry is checked, then discarded)
                }
                Ok(())
            };
            let said = |m: String| clip(&format!("mailbox host {}: {m}", self.a.addr));
            self.a.call_list("yh_getpackages", json!([l.epoch, bucket, r.h]), LIST_ITEM_MAX, &mut item).map_err(|x| match x {
                ListError::Link(m) => ListError::Link(said(m)),
                ListError::Refused(m) => ListError::Refused(said(m)),
                ListError::Bad(m) => ListError::Bad(clip(&m)),
            })?;
            own.append(&mut kept);
            l.next += 1;
            if !more() {
                break;
            }
        }
        Ok(())
    }

    /// The notes to static address 0 among `own` ([`Pair::epoch_lists`]).
    pub fn open_own(acct: &Account, own: Vec<(Entry, u32)>, branch_id: u32) -> Result<Vec<NoteRec>, String> {
        let mut out = Vec::new();
        if own.is_empty() {
            return Ok(out);
        }
        let d = AddrId::stat(0);
        acct.ensure(&[d])?;
        let ak = acct.wallet.address_keys(d);
        let (dk, _) = keys::kem_keypair(&ak.kem_d, &ak.kem_z);
        for (x, height) in own {
            let Some(plain) = package::open(&dk, &x.cm, x.j, branch_id, acct.network(), &x.sealed) else { continue };
            let nt = Note { asset: ASSET_YEC, v: plain.v, auth: acct.auth(d), nkc: ak.nkc_d, rho: plain.rho, rcm: note::rcm_static(&plain.rseed) };
            if plain.rho != note::rho_out(&x.nf1, x.j) || nt.cm() != x.cm {
                continue;
            }
            let nf = note::nullifier(&acct.nk_d(d), &nt.rho, &nt.cm());
            out.push(NoteRec {
                d: addr_hex(d),
                v: nt.v,
                auth: hx(&nt.auth),
                nkc: hx(&nt.nkc),
                rho: hx(&nt.rho),
                rcm: hx(&nt.rcm),
                pos: x.pos,
                height,
                txid: x.txid,
                nf: hx(&nf),
                spent_in: None,
                spent_height: None,
                pending: None,
                pending_expiry: None,
                applied: true,
                memo: (!plain.memo.is_empty()).then(|| hx(&plain.memo)),
            });
        }
        Ok(out)
    }
}

/// The height and the txid of an entry's output by the wallet's own scan, or why it is refused.
pub type Place<'a> = dyn Fn(&Entry) -> Result<(u32, String), String> + 'a;

/// An entry of a package list: the output it belongs to, all public, and the sealed package.
pub struct Entry {
    pub cm: B48,
    /// Which output of its transfer, 1 or 2.
    pub j: u8,
    pub pos: u64,
    pub nf1: B32,
    /// Of the transfer, by the wallet's own scan (`place` of [`Pair::epoch_lists`]): the host's
    /// `txid` and `height` are not read.
    pub txid: String,
    sealed: Vec<u8>,
}

impl Entry {
    fn parse(it: &Value, note_root: &B48) -> Result<Entry, String> {
        let entry = hex::decode(it["entry"].as_str().unwrap_or("")).map_err(e)?;
        let path_b = hex::decode(it["path"].as_str().unwrap_or("")).map_err(e)?;
        if ![54 + PKG_SHORT_LEN, 54 + PKG_LONG_LEN].contains(&entry.len()) || path_b.len() != TREE_DEPTH * 3 * 48 {
            return Err("host fault: malformed package entry".into());
        }
        let cm: B48 = entry[..48].try_into().unwrap();
        let pos = u64::from_le_bytes([entry[49], entry[50], entry[51], entry[52], entry[53], 0, 0, 0]);
        let mut path: TPath = [[[0u8; 48]; 3]; TREE_DEPTH];
        for (k, c) in path_b.chunks(48).enumerate() {
            path[k / 3][k % 3] = c.try_into().unwrap();
        }
        if root_from_path(&leaf_hash(&cm), pos, &path) != *note_root {
            return Err("host fault: a package entry's path does not reach the agreed note root".into());
        }
        Ok(Entry { cm, j: entry[48], pos, nf1: unhex(&it["nf1"])?, txid: String::new(), sealed: entry[54..].to_vec() })
    }
}
