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

/// A relay whose signer record stands at `top` (shared: a test moves it as a signature
/// would); it moves the top along the hits reported as the signer does (a chain with no step
/// above the gap) and keeps every report.
/// In mode [`COMPLETE`] (seventh review round, B) it answers as a signer whose record of the
/// epoch is complete: the top as its own signatures moved it, the report not followed; in mode
/// [`REFUSES`] a report with hits is refused (a hit the façade could not confirm).
fn relay(seed: &[u8], top: Arc<Mutex<u32>>, mode: u8) -> (Relay, Arc<Mutex<Vec<Vec<u32>>>>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    let reports = Arc::new(Mutex::new(Vec::new()));
    let seen = reports.clone();
    std::thread::spawn(move || {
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
                    let mut top = top.lock().unwrap();
                    if mode == COMPLETE {
                        let _ = writeln!(w, "{}", json!({ "ok": {"top": *top, "complete": true} }));
                        continue;
                    }
                    if mode == REFUSES && !cs.is_empty() {
                        let _ = writeln!(w, "{}", json!({ "error": "yewd-signer refused" }));
                        continue;
                    }
                    for c in cs {
                        if c >= *top && c < *top + yugen_ref::params::OTAG_GAP {
                            *top = c + 1;
                        }
                    }
                    json!({ "ok": *top })
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), reports)
}

fn engine(name: &str, top: u32) -> (Engine, Arc<Mutex<Vec<Vec<u32>>>>, std::path::PathBuf) {
    let (e, r, d, _) = engine_top(name, top);
    (e, r, d)
}

type Reports = Arc<Mutex<Vec<Vec<u32>>>>;

const FOLLOWS: u8 = 0;
const COMPLETE: u8 = 1;
const REFUSES: u8 = 2;

fn engine_top(name: &str, top: u32) -> (Engine, Reports, std::path::PathBuf, Arc<Mutex<u32>>) {
    engine_with(name, top, FOLLOWS)
}

fn engine_with(name: &str, top: u32, mode: u8) -> (Engine, Reports, std::path::PathBuf, Arc<Mutex<u32>>) {
    let top = Arc::new(Mutex::new(top));
    let dir = std::env::temp_dir().join(format!("yewd-yugen-otag-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [9u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let (r, reports) = relay(&seed, top.clone(), mode);
    (Engine::open_view(&dir, Rpc::new("127.0.0.1:1", "", ""), 2, &keys, Some(r)).unwrap(), reports, dir, top)
}

fn hit(c: u32) -> OtagHit {
    OtagHit { c, height: 200 + c, txid: format!("{c:064x}"), j: 1 }
}

#[test]
fn counters_follow_the_signers_record() {
    // a fresh wallet: 0, 1, then 2, 3
    let (mut e, reports, dir, top) = engine_top("fresh", 0);
    assert_eq!(e.otag_pair(7).unwrap(), [0, 1]);
    *top.lock().unwrap() = 2; // signed
    assert_eq!(e.otag_pair(7).unwrap(), [2, 3]);
    // a build whose signature never came: the signer's top stands, the same pair again
    assert_eq!(e.otag_pair(7).unwrap(), [2, 3]);
    *top.lock().unwrap() = 0;
    assert!(reports.lock().unwrap().iter().all(|r| r.is_empty()), "nothing to report");
    // an engine counter far above the record (runs that failed before signing, or a hostile
    // state file): the signer's top, never a counter it would refuse
    e.st.otag_counters.insert(7, 100);
    assert_eq!(e.otag_pair(7).unwrap(), [0, 1]);
    let _ = std::fs::remove_dir_all(&dir);
    // within the old gap of the record: still the record's top, no counter skipped (third
    // review round: a skip after an unmined transfer breaks a spec restore's walk)
    let (mut e, _, dir) = engine("within", 30);
    e.st.otag_counters.insert(7, 40);
    assert_eq!(e.otag_pair(7).unwrap(), [30, 31]);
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

/// The signer's admission rule (yewd `signer/src/yugenotag.rs` `admit`, sixth review round,
/// 7), restated: each counter exactly the epoch's next (none skipped, none repeated) and
/// below the ceiling.
fn admitted(top: u32, cs: [u32; 2]) -> Option<u32> {
    let mut t = top;
    for c in cs {
        if c >= yewd_yugen::scan::OTAG_SIGN_BOUND || c != t {
            return None;
        }
        t = c + 1;
    }
    Some(t)
}

/// Decision record Y-W13 §5.3, the counter stall (second review round, item 4, reopened by
/// the sixth round, 7): someone who holds the account's viewing keys pays for deposits that
/// carry the account's own tags at counters 18, 37, 56, ... up to the ceiling. The honest
/// engine reports them, the signer's top follows the chain, and the wallet sends at the
/// counters left above it; past the ceiling it is refused until the next epoch, and it never
/// repeats a counter (which would link its transfers).
#[test]
fn a_chain_of_paid_deposits_at_the_accounts_tags_is_refused_not_linked() {
    let (mut e, _, dir, shared) = engine_top("stuffed", 0);
    let stuffed: Vec<u32> = (0..).map(|k| 18 + 19 * k).take_while(|&c| c < yewd_yugen::scan::OTAG_SIGN_BOUND).collect();
    assert!(stuffed.len() > 200 && *stuffed.last().unwrap() > 4070);
    for &c in &stuffed {
        e.st.otag_hit(7, hit(c));
    }
    e.st.otag_counters.insert(7, stuffed.last().unwrap() + 1);
    let mut used = std::collections::BTreeSet::new();
    let mut top = *stuffed.last().unwrap() + 1;
    *shared.lock().unwrap() = top;
    let mut sent = 0;
    loop {
        match e.otag_pair(7) {
            Ok(pair) => {
                top = admitted(top, pair).unwrap_or_else(|| panic!("{pair:?} refused at top {top}"));
                *shared.lock().unwrap() = top;
                for c in pair {
                    assert!(!stuffed.contains(&c), "{c} is a deposit's");
                    assert!(used.insert(c), "{c} again");
                }
                sent += 1;
            }
            Err(m) => {
                assert!(m.contains("used up"), "{m}");
                break;
            }
        }
        assert!(sent < 100);
    }
    assert!(sent < 10, "{sent}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Seventh review round, B: in an epoch the signer's record holds completely, a chain of
/// deposits at the account's tags (counters the signer never signed, taken on chain by
/// someone holding the outgoing viewing key) no longer stalls or refuses the wallet: the pair
/// is the signer's next two, through the deposits' counters, up to the ceiling. Before, the
/// pair was refused as soon as the chain held one of its counters.
#[test]
fn in_a_complete_epoch_paid_deposits_at_the_accounts_tags_do_not_stall_the_wallet() {
    let (mut e, reports, dir, shared) = engine_with("complete", 0, COMPLETE);
    let stuffed: Vec<u32> = (0..).flat_map(|k| [18 + 40 * k, 19 + 40 * k]).take_while(|&c| c < yewd_yugen::scan::OTAG_SIGN_BOUND).collect();
    for &c in &stuffed {
        e.st.otag_hit(7, hit(c));
    }
    // also the very next pair is on chain already
    e.st.otag_hit(7, hit(0));
    e.st.otag_hit(7, hit(1));
    let mut top = 0;
    let mut used = std::collections::BTreeSet::new();
    let mut sent = 0;
    loop {
        match e.otag_pair(7) {
            Ok(pair) => {
                top = admitted(top, pair).unwrap_or_else(|| panic!("{pair:?} refused at top {top}"));
                *shared.lock().unwrap() = top;
                for c in pair {
                    assert!(used.insert(c), "{c} again");
                }
                sent += 1;
            }
            Err(m) => {
                assert!(m.contains("used up") && m.contains("64512"), "{m}");
                break;
            }
        }
    }
    assert_eq!(sent, yewd_yugen::scan::OTAG_SIGN_BOUND / 2, "the whole epoch, two counters a transfer");
    assert!(reports.lock().unwrap().iter().all(|r| r.is_empty()), "a complete epoch is not reported");
    let _ = std::fs::remove_dir_all(&dir);
    // not complete, the report refused: a pair the chain holds is refused as before (it may be
    // a counter this account signed before its signer's record was lost); the same signer
    // with a complete record goes on
    for (mode, ok) in [(REFUSES, false), (COMPLETE, true)] {
        let (mut e, _, dir, _) = engine_with(&format!("held-{mode}"), 4, mode);
        e.st.otag_hit(7, hit(5));
        match e.otag_pair(7) {
            Ok(p) => assert!(ok && p == [4, 5], "{p:?}"),
            Err(m) => assert!(!ok && m.contains("behind"), "{m}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    // an earlier façade's bare number is not complete
    assert_eq!(yewd_yugen::engine::otag_state(&json!(7)), Some((7, false)));
    assert_eq!(yewd_yugen::engine::otag_state(&json!({"top": 7, "complete": true})), Some((7, true)));
    assert_eq!(yewd_yugen::engine::otag_state(&json!({"top": 7})), Some((7, false)));
    assert_eq!(yewd_yugen::engine::otag_state(&json!("7")), None);
}

/// The pair is always the signer's top and the next; one the chain holds already (a report
/// the signer did not accept) or one past the ceiling is refused, never replaced by a counter
/// below the top.
#[test]
fn the_pair_is_the_signers_next_two_or_none() {
    use std::collections::BTreeSet;
    use yewd_yugen::engine::otag_choice;
    let all: BTreeSet<u32> = (0..yewd_yugen::scan::OTAG_SIGN_BOUND).collect();
    for top in [0, 30, 4094] {
        assert_eq!(otag_choice(top, 4096, &all, &all), [top, top + 1]);
        assert!(admitted(top, otag_choice(top, 0, &BTreeSet::new(), &BTreeSet::new())).is_some());
    }
    assert!(admitted(4095, otag_choice(4095, 4095, &BTreeSet::new(), &BTreeSet::new())).is_none());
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
