// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13, third review round, item 2: the chain scan writes its state every
//! `checkpoint_every` blocks, so a catch-up that is stopped (yewd's `-yugentimeout`) or fails
//! keeps what it read, and the next run goes on from the last checkpoint.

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
const TIP: u32 = 130;

/// The façade's side of the relay: the signer's `rkh_d` answers and a node of empty blocks
/// from `ACTIVATION` to `TIP` that fails `yugen_getblockdata` once at `fail_at` (the
/// interruption), recording every height asked for.
fn relay(seed: &[u8], fail_at: u32) -> (Relay, Arc<Mutex<Vec<u32>>>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        let mut failed = false;
        let mut w = b.try_clone().unwrap();
        for line in BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: Value = serde_json::from_str(&line).unwrap();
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
                (Some("node"), Some("yugen_getinfo")) => json!({"ok": {"result": {"activation_height": ACTIVATION, "tip_height": TIP}}}),
                (Some("node"), Some("yugen_getblockdata")) => {
                    let h = v["params"][0].as_u64().unwrap() as u32;
                    seen.lock().unwrap().push(h);
                    if h == fail_at && !failed {
                        failed = true;
                        json!({"ok": {"error": {"code": -1, "message": "interrupted"}}})
                    } else {
                        json!({"ok": {"result": {"height": h, "transfers": []}}})
                    }
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), asked)
}

#[test]
fn an_interrupted_scan_keeps_its_checkpoint_and_the_next_run_goes_on_from_it() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-checkpoint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [9u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let (r, asked) = relay(&seed, 117);
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    e.checkpoint_every = 5;
    assert!(e.chain_scan().err().unwrap().contains("interrupted"));
    // 100..=104, 105..=109, 110..=114 were written; 115 and 116 were read after the last
    // checkpoint and are read again
    assert_eq!(Store::load(&dir).unwrap().scanned, Some(114));
    drop(e);
    // the next run (a new engine process on the same directory) goes on from 115
    let (r, asked2) = relay(&seed, u32::MAX);
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    e.checkpoint_every = 5;
    assert!(e.chain_scan().is_ok());
    assert_eq!(asked2.lock().unwrap().first(), Some(&115));
    assert_eq!(Store::load(&dir).unwrap().scanned, Some(TIP));
    assert_eq!(asked.lock().unwrap().last(), Some(&117));
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.leaves.len(), 1, "the canary leaf of the activation block, once");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The façade's relay with its cap on address identifiers per run (`cap`), in front of a node
/// whose block 215 holds one transfer with both outputs planted: each carries the account's
/// own outgoing tag and a record that decodes to a change index the wallet never used (what
/// a holder of the outgoing viewing key can pay for).
fn planting_relay(seed: &[u8], cap: usize, planted: String) -> Relay {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    std::thread::spawn(move || {
        let mut ids = 0usize;
        let mut w = b.try_clone().unwrap();
        for line in BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: Value = serde_json::from_str(&line).unwrap();
            let ans = match (v["op"].as_str(), v["method"].as_str()) {
                (Some("address_keys"), _) => {
                    let asked = v["ids"].as_array().unwrap();
                    ids += asked.len();
                    if ids > cap {
                        json!({"error": "relay: more address identifiers than one run may ask for"})
                    } else {
                        let r: Vec<String> = asked
                            .iter()
                            .map(|d| AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 })
                            .map(|d| hex::encode(full.wallet.address_keys(d).rkh_d))
                            .collect();
                        json!({ "ok": r })
                    }
                }
                (Some("node"), Some("yugen_getinfo")) => json!({"ok": {"result": {"activation_height": 192, "tip_height": 230}}}),
                (Some("node"), Some("yugen_getblockdata")) => {
                    let h = v["params"][0].as_u64().unwrap() as u32;
                    let transfers = if h == 215 { json!([{"txid": "ab".repeat(32), "transfer": planted}]) } else { json!([]) };
                    json!({"ok": {"result": {"height": h, "transfers": transfers}}})
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap()
}

/// Eighth review round, 5: a scan stopped by the relay's cap on address identifiers keeps
/// the keys it fetched, so the next run asks only for the rest and gets past the block.
/// Before, a block that needed more identifiers than one run may ask for stopped every run
/// at the same place: the keys fetched for it were dropped with the half-applied block.
#[test]
fn a_scan_stopped_by_the_address_key_cap_keeps_the_keys_it_fetched() {
    use yugen_ref::transfer;
    let dir = std::env::temp_dir().join(format!("yewd-yugen-keycap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [9u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let ovk = Account::from_seed(&seed, 2).unwrap().wallet.keys.ovk_view;
    // somebody's transfer anchored at 208, its outputs re-labelled with this account's tags
    // for counters 0 and 1 and records naming the change indexes 500 and 501
    let (_, _, _, built) = common::leaf_transfer();
    let mut t = built.transfer.clone();
    for (i, n) in [(0usize, 500u32), (1, 501)] {
        t.otag[i] = transfer::otag(&ovk, transfer::otag_epoch(208), i as u32);
        t.orec[i] = transfer::orec_xor(&ovk, &t.cm[i], &transfer::orec_plain(7, n));
    }
    let planted = hex::encode(t.encode());
    // the first run may ask for two identifiers: the static address, the first planted index
    let r = planting_relay(&seed, 2, planted.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    e.checkpoint_every = 5;
    assert!(e.chain_scan().err().unwrap().contains("more address identifiers"));
    drop(e);
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.scanned, Some(211), "the last checkpoint, nothing of the block that failed");
    let id = hex::encode(AddrId::internal(500).to_bytes());
    assert!(st.rkh.borrow().contains_key(&id), "the key fetched before the stop is kept");
    assert!(st.notes.is_empty());
    // the next run may ask for one only: it has the first, asks for the second, and finishes
    let r = planting_relay(&seed, 1, planted);
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    e.checkpoint_every = 5;
    e.chain_scan().unwrap();
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.scanned, Some(230));
    assert!(st.notes.is_empty(), "a planted output is no note of the wallet");
    let _ = std::fs::remove_dir_all(&dir);
}
