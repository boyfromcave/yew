// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Reorg handling (Y-W13 third review round): the scan keeps the hashes of its last blocks,
//! checks the last one first, and on a reorganisation rewinds to the fork point and reads the
//! new branch; deeper than the kept window, and on `rescan`, it starts again from activation.
//! Injected reorgs: one that leaves the note tree's size as it was (empty blocks replaced by
//! empty blocks) and one that changes it (a block with a transfer replaced by an empty one).

mod common;

use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::{Account, Relay, ViewKeys};
use yewd_yugen::engine::Engine;
use yewd_yugen::node::Rpc;
use yewd_yugen::store::Store;
use yugen_ref::keys::AddrId;

const ACTIVATION: u32 = 100;

/// A chain the test changes: its tip, the branch tag of each height above a fork, and the
/// heights whose block holds a transfer.
#[derive(Clone)]
struct Chain {
    tip: u32,
    fork: u32,
    branch: char,
    with_transfer: Vec<u32>,
}

impl Chain {
    fn hash(&self, h: u32) -> String {
        let tag = if h > self.fork { self.branch } else { 'a' };
        format!("{tag}{h:063}")
    }
}

fn relay(seed: &[u8], chain: Arc<Mutex<Chain>>, transfer_hex: String) -> (Relay, Arc<Mutex<Vec<u32>>>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        let mut w = b.try_clone().unwrap();
        for line in BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: Value = serde_json::from_str(&line).unwrap();
            let c = chain.lock().unwrap().clone();
            let ans = match (v["op"].as_str(), v["method"].as_str()) {
                (Some("address_keys"), _) => {
                    let r: Vec<String> = v["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 })
                        .map(|d| hex::encode(full.wallet.address_keys(d).rkh_d))
                        .collect();
                    json!({ "ok": r })
                }
                (Some("node"), Some("yugen_getinfo")) => json!({"ok": {"result": {"activation_height": ACTIVATION, "tip_height": c.tip}}}),
                (Some("node"), Some("getblockhash")) => {
                    let h = v["params"][0].as_u64().unwrap() as u32;
                    if h > c.tip {
                        json!({"ok": {"error": {"code": -8, "message": "Block height out of range"}}})
                    } else {
                        json!({"ok": {"result": c.hash(h)}})
                    }
                }
                (Some("node"), Some("yugen_getblockdata")) => {
                    let h = v["params"][0].as_u64().unwrap() as u32;
                    seen.lock().unwrap().push(h);
                    let ts: Vec<Value> = if c.with_transfer.contains(&h) && (h <= c.fork || c.branch == 'a') {
                        vec![json!({"txid": format!("{h:064}"), "transfer": transfer_hex})]
                    } else {
                        vec![]
                    };
                    json!({"ok": {"result": {"height": h, "hash": c.hash(h), "transfers": ts}}})
                }
                (Some("node"), Some("gettransferstatus")) => json!({"ok": {"result": {"state": "unknown"}}}),
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), asked)
}

fn engine(dir: &std::path::Path, seed: &[u8], chain: &Arc<Mutex<Chain>>, t: &str) -> (Engine, Arc<Mutex<Vec<u32>>>) {
    let keys = ViewKeys::from_json(&common::bundle(seed)).unwrap();
    let (r, asked) = relay(seed, chain.clone(), t.to_string());
    let node = Rpc::relayed(r.another().unwrap(), true);
    (Engine::open_view(dir, node, 2, &keys, Some(r)).unwrap(), asked)
}

#[test]
fn a_reorg_of_the_same_tree_size_is_found_by_hash_and_rewound() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-reorg-same-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [5u8; 32];
    let chain = Arc::new(Mutex::new(Chain { tip: 130, fork: 130, branch: 'a', with_transfer: vec![] }));
    let (mut e, asked) = engine(&dir, &seed, &chain, "");
    e.chain_scan().unwrap();
    assert_eq!(Store::load(&dir).unwrap().hashes.get(&130), Some(&chain.lock().unwrap().hash(130)));
    // blocks 121.. replaced by another branch of empty blocks: the size is the same
    *chain.lock().unwrap() = Chain { tip: 132, fork: 120, branch: 'b', with_transfer: vec![] };
    asked.lock().unwrap().clear();
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&121), "the scan went back to the fork point");
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.scanned, Some(132));
    assert_eq!(st.hashes.get(&125), Some(&chain.lock().unwrap().hash(125)));
    assert!(st.hashes.keys().all(|h| *h <= 132));
    *chain.lock().unwrap() = Chain { tip: 128, fork: 120, branch: 'b', with_transfer: vec![] };
    // a reorg deeper than the kept window: the scan starts again from activation
    let mut st = Store::load(&dir).unwrap();
    for x in st.hashes.values_mut() {
        *x = "f".repeat(64);
    }
    drop(e);
    st.save(&dir).unwrap();
    *chain.lock().unwrap() = Chain { tip: 132, fork: 120, branch: 'b', with_transfer: vec![] };
    let (mut e, asked) = engine(&dir, &seed, &chain, "");
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&ACTIVATION));
    assert_eq!(Store::load(&dir).unwrap().scanned, Some(132));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_reorg_that_changes_the_tree_size_is_rewound_and_rescan_starts_again() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-reorg-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [5u8; 32];
    let (_, _, _, built) = common::leaf_transfer();
    let t = hex::encode(built.transfer.encode());
    let chain = Arc::new(Mutex::new(Chain { tip: 130, fork: 130, branch: 'a', with_transfer: vec![125] }));
    let (mut e, asked) = engine(&dir, &seed, &chain, &t);
    e.chain_scan().unwrap();
    assert_eq!(Store::load(&dir).unwrap().leaves.len(), 3, "the canary leaf and the transfer's two");
    // block 125 (with the transfer) is replaced by an empty one: the tree is smaller
    *chain.lock().unwrap() = Chain { tip: 131, fork: 122, branch: 'b', with_transfer: vec![125] };
    asked.lock().unwrap().clear();
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&123));
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.leaves.len(), 1, "the transfer of the old branch left the tree");
    assert_eq!(st.size_at(131), 1);
    assert_eq!(st.scanned, Some(131));
    // rescan: from activation, the same result
    e.rescan();
    asked.lock().unwrap().clear();
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&ACTIVATION));
    assert_eq!(Store::load(&dir).unwrap().leaves.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fifth review round, G (and J): a node whose tip is below what the wallet has scanned is
/// behind: the scan says so and changes nothing (no rewind on its word); when it has caught
/// up on the same chain the scan goes on. A last scanned block whose hash is not kept is
/// checked by the highest kept one, never rewound one block per scan.
#[test]
fn a_node_behind_the_wallet_changes_nothing_and_a_missing_last_hash_rewinds_nothing() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-reorg-behind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [5u8; 32];
    let chain = Arc::new(Mutex::new(Chain { tip: 130, fork: 130, branch: 'a', with_transfer: vec![] }));
    let (mut e, asked) = engine(&dir, &seed, &chain, "");
    e.chain_scan().unwrap();
    let before = std::fs::read(Store::path(&dir)).unwrap();
    chain.lock().unwrap().tip = 110;
    asked.lock().unwrap().clear();
    let err = e.chain_scan().err().expect("an error");
    assert!(err.contains("behind"), "{err}");
    assert!(asked.lock().unwrap().is_empty(), "no block read");
    assert_eq!(std::fs::read(Store::path(&dir)).unwrap(), before, "nothing changed");
    assert_eq!(e.st.scanned, Some(130));
    chain.lock().unwrap().tip = 133;
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&131), "caught up: on from where it was");
    // the last block's hash is not kept (a node that named none): no rewind
    e.st.hashes.remove(&133);
    e.save().unwrap();
    chain.lock().unwrap().tip = 134;
    asked.lock().unwrap().clear();
    e.chain_scan().unwrap();
    assert_eq!(asked.lock().unwrap().first(), Some(&134), "not one block back");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sixth review round, 10: a node whose tip is below the last scanned block but whose chain
/// differs at a kept height at or below that tip has reorganised to a shorter, heavier chain:
/// the wallet rewinds to the fork and goes on there, instead of waiting for a height the node
/// may never reach on its branch. (Fails before: "the node is behind" at every scan.)
#[test]
fn a_reorg_to_a_shorter_chain_is_rewound_not_taken_for_a_node_behind() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-reorg-shorter-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [6u8; 32];
    let chain = Arc::new(Mutex::new(Chain { tip: 130, fork: 130, branch: 'a', with_transfer: vec![] }));
    let (mut e, asked) = engine(&dir, &seed, &chain, "");
    e.chain_scan().unwrap();
    assert_eq!(e.st.scanned, Some(130));
    *chain.lock().unwrap() = Chain { tip: 120, fork: 115, branch: 'b', with_transfer: vec![] };
    asked.lock().unwrap().clear();
    e.chain_scan().unwrap();
    assert_eq!(e.st.scanned, Some(120));
    assert_eq!(asked.lock().unwrap().first(), Some(&116), "from the fork");
    assert_eq!(e.st.hashes.get(&120).map(String::as_str), Some(chain.lock().unwrap().hash(120).as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A note recorded above the fork whose leaf is below the kept tree size (its block is at or
/// below the fork) stays through the rewind, at the height of its block: the scan resumes
/// above the fork and would never find it again. (Fails before: the note is dropped.)
#[test]
fn a_rewind_keeps_a_note_whose_leaf_is_below_the_fork() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-reorg-keep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let (_, _, _, built) = common::leaf_transfer();
    let t = hex::encode(built.transfer.encode());
    let chain = Arc::new(Mutex::new(Chain { tip: 130, fork: 130, branch: 'a', with_transfer: vec![125] }));
    let (mut e, _) = engine(&dir, &seed, &chain, &t);
    e.chain_scan().unwrap();
    let found = e.st.notes.len();
    assert!(found > 0, "the transfer's change is this wallet's");
    let bal = e.st.balance();
    for n in e.st.notes.iter_mut() {
        n.height = 128;
    }
    e.rewind(126, ACTIVATION);
    assert_eq!(e.st.notes.len(), found, "no note lost");
    assert!(e.st.notes.iter().all(|n| n.height == 125));
    assert_eq!(e.st.balance(), bal);
    // the height the node-side wallet test records for a block it has no hash of
    for n in e.st.notes.iter_mut() {
        n.height = u32::MAX;
    }
    e.rewind(126, ACTIVATION);
    assert_eq!(e.st.notes.len(), found, "no note lost at height u32::MAX");
    assert!(e.st.notes.iter().all(|n| n.height == 125));
    assert_eq!(e.st.balance(), bal);
    // a kept note with a pending spend stays pending, is not held, and is not spendable
    let nf = e.st.notes[0].nf.clone();
    let v0 = e.st.notes[0].v;
    e.st.notes[0].height = u32::MAX;
    e.st.notes[0].pending = Some("ab".repeat(32));
    e.st.notes[0].pending_expiry = Some(200);
    e.rewind(126, ACTIVATION);
    let n = e.st.notes.iter().find(|n| n.nf == nf).expect("the pending note is kept");
    assert_eq!(n.pending, Some("ab".repeat(32)));
    assert_eq!(n.height, 125);
    assert!(!e.st.held_pending.iter().any(|x| x.0 == nf), "a kept note is not held");
    assert_eq!(e.st.balance(), bal - v0);
    let _ = std::fs::remove_dir_all(&dir);
}
