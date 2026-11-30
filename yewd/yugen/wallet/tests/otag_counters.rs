// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.3, finding G: the engine's outgoing-tag counters follow the
//! signer's record (it signs only within `OTAG_GAP` of the highest counter it has signed or
//! been shown on chain), and the engine reports the account's tags its scan found above that
//! record; the constants are the ones yewd's other workspace uses (`qa/fixtures`).

mod common;

use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::{Account, Relay, ViewKeys};
use yewd_yugen::engine::Engine;
use yewd_yugen::node::Rpc;
use yewd_yugen::store::OtagHit;
use yugen_ref::keys::AddrId;

/// A relay whose signer record stands at `top`; it moves the top along the hits reported as
/// the signer does (a chain with no step above the gap) and keeps every report.
fn relay(seed: &[u8], top: u32) -> (Relay, Arc<Mutex<Vec<Vec<u32>>>>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    let reports = Arc::new(Mutex::new(Vec::new()));
    let seen = reports.clone();
    std::thread::spawn(move || {
        let mut top = top;
        let mut w = b.try_clone().unwrap();
        for line in BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: Value = serde_json::from_str(&line).unwrap();
            let ans = match v["op"].as_str() {
                Some("address_keys") => {
                    let r: Vec<String> = v["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 })
                        .map(|d| hex::encode(full.wallet.address_keys(d).rkh_d))
                        .collect();
                    json!({ "ok": r })
                }
                Some("otag_report") => {
                    let mut cs: Vec<u32> = v["hits"].as_array().unwrap().iter().map(|h| h["c"].as_u64().unwrap() as u32).collect();
                    seen.lock().unwrap().push(cs.clone());
                    cs.sort_unstable();
                    for c in cs {
                        if c >= top && c < top + yugen_ref::params::OTAG_GAP {
                            top = c + 1;
                        }
                    }
                    json!({ "ok": top })
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), reports)
}

fn engine(name: &str, top: u32) -> (Engine, Arc<Mutex<Vec<Vec<u32>>>>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-otag-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [9u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let (r, reports) = relay(&seed, top);
    (Engine::open_view(&dir, Rpc::new("127.0.0.1:1", "", ""), 2, &keys, Some(r)).unwrap(), reports, dir)
}

fn hit(c: u32) -> OtagHit {
    OtagHit { c, height: 200 + c, txid: format!("{c:064x}"), j: 1 }
}

#[test]
fn counters_follow_the_signers_record() {
    // a fresh wallet: 0, 1, then 2, 3
    let (mut e, reports, dir) = engine("fresh", 0);
    assert_eq!(e.otag_pair(7).unwrap(), [0, 1]);
    assert_eq!(e.otag_pair(7).unwrap(), [2, 3]);
    assert!(reports.lock().unwrap().iter().all(|r| r.is_empty()), "nothing to report");
    // an engine counter far above the record (runs that failed before signing, or a hostile
    // state file): the signer's top, never a counter it would refuse
    e.st.otag_counters.insert(7, 100);
    assert_eq!(e.otag_pair(7).unwrap(), [0, 1]);
    let _ = std::fs::remove_dir_all(&dir);
    // within the gap of the record: the engine's own next counter
    let (mut e, _, dir) = engine("within", 30);
    e.st.otag_counters.insert(7, 40);
    assert_eq!(e.otag_pair(7).unwrap(), [40, 41]);
    // below the record (an old state file): the record's top, no counter reused
    e.st.otag_counters.insert(7, 3);
    assert_eq!(e.otag_pair(7).unwrap(), [30, 31]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_restored_signer_is_brought_up_to_the_chain_by_the_scans_hits() {
    // the scan found own change at 0..=40 (and moved the engine's next counter past it); the
    // signer was restored and has no record: the hits at or above its top are reported, and
    // the wallet goes on after the last one
    let (mut e, reports, dir) = engine("restored", 0);
    for c in 0..=40 {
        e.st.otag_hit(7, hit(c));
    }
    e.st.otag_counters.insert(7, 41);
    assert_eq!(e.otag_pair(7).unwrap(), [41, 42]);
    let r = reports.lock().unwrap().clone();
    assert_eq!(r.len(), 2, "the top, then the hits");
    assert_eq!(r[1], (0..=40).collect::<Vec<_>>());
    let _ = std::fs::remove_dir_all(&dir);
    // a signer ahead of part of the hits gets only those at or above its top
    let (mut e, reports, dir) = engine("partly", 30);
    for c in 0..=40 {
        e.st.otag_hit(7, hit(c));
    }
    e.st.otag_counters.insert(7, 41);
    assert_eq!(e.otag_pair(7).unwrap(), [41, 42]);
    assert_eq!(reports.lock().unwrap()[1], (30..=40).collect::<Vec<_>>());
    // a hit is kept once, and only the most recent epochs are kept
    e.st.otag_hit(7, hit(3));
    assert_eq!(e.st.otag_hits[&7].len(), 41);
    for ep in 100..120 {
        e.st.otag_hit(ep, hit(0));
    }
    assert_eq!(e.st.otag_hits.len(), yewd_yugen::store::OTAG_HIT_EPOCHS);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The two workspaces' constants are one: yewd-proto's (signer, façade) are checked against
/// the same file by `signer/tests/yugen_transfer.rs`.
#[test]
fn the_counter_constants_are_yewd_protos() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../qa/fixtures/yugen-constants.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    assert_eq!(v["OTAG_SIGN_BOUND"], yewd_yugen::scan::OTAG_SIGN_BOUND);
    assert_eq!(v["OTAG_GAP"], yugen_ref::params::OTAG_GAP);
}
