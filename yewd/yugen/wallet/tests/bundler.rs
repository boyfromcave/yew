// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record yugen-bundler-first (beta6): a transfer goes to a bundler first. Against a
//! fake bundler (JSON-RPC over HTTP on loopback) and the façade's relay to a fake node:
//! an acceptance sends nothing to the node; a bundler that cannot be reached lets the leaf go to
//! the node; a verdict is final (no leaf); a transfer the bundler drops is sent as a leaf once.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::{Account, Relay, ViewKeys};
use yewd_yugen::engine::Engine;
use yewd_yugen::node::Rpc;
use yewd_yugen::store::{NoteRec, Store};
use yugen_ref::keys::AddrId;

/// The façade's relay with a node at tip 130 that answers `gettransferstatus` "unknown" and
/// records every `submittransfer`.
fn relay(seed: &[u8], refuse: Arc<std::sync::atomic::AtomicBool>) -> (Relay, Arc<Mutex<Vec<String>>>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    let subs = Arc::new(Mutex::new(Vec::new()));
    let seen = subs.clone();
    std::thread::spawn(move || {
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
                (Some("node"), Some("gettransferstatus")) => json!({"ok": {"result": {"state": "unknown"}}}),
                (Some("node"), Some("submittransfer")) => {
                    seen.lock().unwrap().push(v["params"][0]["tx"].as_str().unwrap_or("").to_string());
                    if refuse.load(std::sync::atomic::Ordering::SeqCst) {
                        json!({"ok": {"error": {"code": -26, "message": "anchor not yet known"}}})
                    } else {
                        json!({"ok": {"result": {"txid": "x"}}})
                    }
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), subs)
}

/// A fake bundler on loopback: answers `submittransfer` with `submit` and `gettransferstatus`
/// with `status`; records the methods called. Returns its URL.
fn bundler(submit: Value, status: Arc<Mutex<Value>>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let v: Value = serde_json::from_slice(&body).unwrap();
            let result = match v["method"].as_str() {
                Some("submittransfer") => submit.clone(),
                _ => status.lock().unwrap().clone(),
            };
            seen.lock().unwrap().push(v);
            let out = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
            let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
        }
    });
    (url, calls)
}

fn note(nf: &str) -> NoteRec {
    NoteRec {
        d: "00000000000000".into(),
        v: 5,
        auth: String::new(),
        nkc: String::new(),
        rho: String::new(),
        rcm: String::new(),
        pos: 0,
        height: 100,
        txid: String::new(),
        nf: nf.into(),
        spent_in: None,
        spent_height: None,
        pending: None,
        pending_expiry: None,
        applied: true,
        memo: None,
    }
}

fn engine(name: &str, bundlers: &[String]) -> (Engine, Arc<Mutex<Vec<String>>>, std::path::PathBuf) {
    engine_with(name, bundlers, Arc::new(std::sync::atomic::AtomicBool::new(false)))
}

fn engine_with(name: &str, bundlers: &[String], refuse: Arc<std::sync::atomic::AtomicBool>) -> (Engine, Arc<Mutex<Vec<String>>>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-bundler-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let (r, subs) = relay(&seed, refuse);
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    e.bundlers = bundlers.iter().map(|u| yewd_bundler_client::Bundler::parse(u).unwrap()).collect();
    e.st.scanned = Some(130);
    (e, subs, dir)
}

fn submit(e: &mut Engine, k: u8) -> (String, Result<String, String>) {
    let (txid, nf) = (format!("{k:02x}").repeat(32), format!("{k:02x}").repeat(32));
    e.st.notes.push(note(&nf));
    let picked = vec![e.st.notes.last().unwrap().clone()];
    let r = e.submit_recorded("abcd", &txid, vec![nf], 200, &picked);
    (txid, r)
}

#[test]
fn an_accepted_transfer_is_not_sent_to_the_node() {
    let (url, calls) = bundler(json!({"nf1": "01", "route": "leaf", "accepted": true}), Arc::new(Mutex::new(json!({"status": "pending"}))));
    let (mut e, subs, dir) = engine("accepted", std::slice::from_ref(&url));
    let (txid, r) = submit(&mut e, 1);
    assert_eq!(r.unwrap(), txid);
    assert!(subs.lock().unwrap().is_empty(), "no leaf to the node");
    let c = calls.lock().unwrap().clone();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0]["params"][0], json!({"route": "leaf", "tx": "abcd"}));
    let st = Store::load(&dir).unwrap();
    let s = st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!((s.route.as_deref(), s.bundler.as_deref(), s.since), (Some("bundler"), Some(url.as_str()), Some(130)));
    // still pending at the bundler within the wait: no fallback
    e.follow_submitted(131);
    assert!(subs.lock().unwrap().is_empty());
    // a duplicate is an acceptance too
    let (url2, _) = bundler(json!({"accepted": false, "reason": "duplicate"}), Arc::new(Mutex::new(json!({}))));
    e.bundlers = vec![yewd_bundler_client::Bundler::parse(&url2).unwrap()];
    assert!(submit(&mut e, 2).1.is_ok());
    assert!(subs.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bundler_out_of_reach_lets_the_leaf_go_to_the_node() {
    // a closed port, then a busy bundler: both unavailable
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/", l.local_addr().unwrap())
    };
    let (busy, calls) = bundler(json!({"accepted": false, "reason": "busy"}), Arc::new(Mutex::new(json!({}))));
    let (mut e, subs, dir) = engine("transport", &[closed, busy]);
    let (txid, r) = submit(&mut e, 3);
    assert_eq!(r.unwrap(), txid);
    assert_eq!(calls.lock().unwrap().len(), 1, "the second bundler was tried");
    assert_eq!(*subs.lock().unwrap(), vec!["abcd".to_string()], "one leaf to the node");
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted.iter().find(|s| s.txid == txid).unwrap().route.as_deref(), Some("leaf-fallback"));
    // never resent in a loop, even when the node forgets it
    e.follow_submitted(131);
    assert_eq!(subs.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A bundler's refusal changes the route, not the transfer: the leaf goes to the node, and a
/// leaf the node refuses too stays on record with its notes pending and its bytes kept.
#[test]
fn a_refused_transfer_stays_on_record_and_its_leaf_goes_to_the_node() {
    for (k, reason) in ["bad-proof", "capacity"].into_iter().enumerate() {
        for node_refuses in [false, true] {
            let (url, _) = bundler(json!({"accepted": false, "reason": reason}), Arc::new(Mutex::new(json!({}))));
            let refuse = Arc::new(std::sync::atomic::AtomicBool::new(node_refuses));
            let (mut e, subs, dir) = engine_with(&format!("refused-{reason}-{node_refuses}"), &[url], refuse.clone());
            e.capacity_retry = std::time::Duration::ZERO;
            let (txid, r) = submit(&mut e, 4 + k as u8);
            match node_refuses {
                false => assert_eq!(r.unwrap(), txid),
                true => assert!(r.as_ref().is_err_and(|m| m.contains(reason) && m.contains("is followed")), "{r:?}"),
            }
            assert_eq!(subs.lock().unwrap().len(), 1, "the leaf");
            let st = Store::load(&dir).unwrap();
            let s = st.submitted.iter().find(|s| s.txid == txid).unwrap();
            assert_eq!((s.state.as_str(), s.route.as_deref()), ("submitted", Some(if node_refuses { "bundler" } else { "leaf-fallback" })));
            assert!(st.notes.iter().any(|n| n.pending.as_deref() == Some(txid.as_str())), "its notes stay pending");
            assert!(dir.join(yewd_yugen::engine::PENDING_TX_DIR).join(format!("{txid}.hex")).exists());
            // a later scan sends the same bytes again
            refuse.store(false, std::sync::atomic::Ordering::SeqCst);
            e.follow_submitted(131);
            let subs = subs.lock().unwrap();
            assert!(subs.iter().all(|t| t == "abcd") && subs.len() == 1 + node_refuses as usize, "{subs:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[test]
fn a_dropped_transfer_is_sent_as_a_leaf_once() {
    let status = Arc::new(Mutex::new(json!({"status": "pending"})));
    let (url, _) = bundler(json!({"accepted": true}), status.clone());
    let (mut e, subs, dir) = engine("dropped", &[url]);
    let (txid, r) = submit(&mut e, 5);
    r.unwrap();
    *status.lock().unwrap() = json!({"status": "dropped", "reason": "evicted"});
    e.follow_submitted(131);
    assert_eq!(*subs.lock().unwrap(), vec!["abcd".to_string()]);
    e.follow_submitted(132);
    e.follow_submitted(133);
    assert_eq!(subs.lock().unwrap().len(), 1, "one leaf, never more");
    e.save().unwrap();
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted.iter().find(|s| s.txid == txid).unwrap().route.as_deref(), Some("leaf-fallback"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_transfer_not_mined_within_the_wait_is_sent_as_a_leaf_once() {
    let (url, _) = bundler(json!({"accepted": true}), Arc::new(Mutex::new(json!({"status": "pending"}))));
    let (mut e, subs, dir) = engine("wait", &[url]);
    e.bundler_wait = 8;
    submit(&mut e, 6).1.unwrap();
    e.follow_submitted(137);
    assert!(subs.lock().unwrap().is_empty(), "within the wait");
    e.follow_submitted(138);
    assert_eq!(subs.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bundler_urls_need_https_except_to_loopback() {
    assert!(yewd_bundler_client::parse_list("http://bundler.example:8080").is_err());
    assert!(yewd_bundler_client::parse_list("https://bundler.example,http://127.0.0.1:9000").unwrap().len() == 2);
}

/// Bundler URLs and their credentials never ride on the engine's command line (`ps` shows argv
/// to every local user): `-yugenbundler` is refused with the variable to use instead.
#[test]
fn the_engine_refuses_bundlers_on_its_command_line() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_yewd-yugen"))
        .args(["-yugenbundler=https://u:p@b.example/", "getbalance"])
        .env_remove(yewd_bundler_client::BUNDLERS_ENV)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("-yugenbundler is refused"), "{s}");
    assert!(s.contains(yewd_bundler_client::BUNDLERS_ENV), "{s}");
}

/// Review Y1: a bundler's "mined" is advisory; not on chain, the wait bound still runs and the
/// leaf goes out; the record stays open (its notes pending) until the scan decides.
#[test]
fn a_bundler_mined_claim_not_on_chain_still_falls_back() {
    let (url, _) = bundler(json!({"accepted": true}), Arc::new(Mutex::new(json!({"status": "mined", "height": 131, "txid": "bb"}))));
    let (mut e, subs, dir) = engine("mined-claim", &[url]);
    e.bundler_wait = 8;
    let (txid, r) = submit(&mut e, 7);
    r.unwrap();
    e.follow_submitted(131);
    assert!(subs.lock().unwrap().is_empty(), "within the wait");
    let s = e.st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!(s.state, "submitted", "a claim is not a confirmation");
    e.follow_submitted(138);
    assert_eq!(subs.lock().unwrap().len(), 1, "the wait bound ran");
    let s = e.st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!((s.state.as_str(), s.route.as_deref()), ("submitted", Some("leaf-fallback")));
    assert!(e.st.notes.iter().any(|n| n.pending.as_deref() == Some(txid.as_str())), "notes stay pending");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review Y2: a fallback leaf the node refused is not recorded as leaf-fallback, and not
/// failed (a bundler may hold it): followed and tried again.
#[test]
fn a_refused_fallback_leaf_is_retried_not_recorded() {
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/", l.local_addr().unwrap())
    };
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (mut e, subs, dir) = engine_with("refused-leaf", &[closed], refuse.clone());
    let (txid, r) = submit(&mut e, 8);
    assert!(r.unwrap_err().contains("followed"));
    let st = Store::load(&dir).unwrap();
    let s = st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!((s.state.as_str(), s.route.as_deref()), ("submitted", Some("bundler")));
    assert!(st.notes.iter().any(|n| n.pending.as_deref() == Some(txid.as_str())), "notes stay pending");
    // the node takes it at the next scan: recorded as leaf-fallback then
    refuse.store(false, std::sync::atomic::Ordering::SeqCst);
    e.follow_submitted(131);
    assert_eq!(subs.lock().unwrap().len(), 2);
    let s = e.st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!(s.route.as_deref(), Some("leaf-fallback"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review Y3: a bundler that no longer knows the transfer (a restart) gets it again before
/// any leaf.
#[test]
fn an_unknown_transfer_is_resubmitted_before_the_leaf() {
    let (url, calls) = bundler(json!({"accepted": true}), Arc::new(Mutex::new(json!({"status": "unknown"}))));
    let (mut e, subs, dir) = engine("unknown", &[url]);
    let (txid, r) = submit(&mut e, 9);
    r.unwrap();
    e.follow_submitted(131);
    assert!(subs.lock().unwrap().is_empty(), "no leaf: resubmitted");
    let n = calls.lock().unwrap().iter().filter(|c| c["method"] == "submittransfer").count();
    assert_eq!(n, 2);
    let s = e.st.submitted.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!((s.route.as_deref(), s.resubmitted, s.since), (Some("bundler"), 1, Some(131)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What is kept and shown of a bundler's reasons is short and one line.
#[test]
fn a_bundlers_words_are_cut() {
    let long = "no\u{1b}[31m\r\n".repeat(100_000);
    let short = |t: &str| t.len() < 400 && !t.contains(char::is_control);
    let status = Arc::new(Mutex::new(json!({"status": "dropped", "reason": long})));
    let (url, _) = bundler(json!({"accepted": true}), status);
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (mut e, _, dir) = engine_with("words", &[url], refuse.clone());
    let (txid, r) = submit(&mut e, 6);
    r.unwrap();
    e.follow_submitted(199); // too late for a leaf: the reason stays on the record
    let kept = e.st.submitted.iter().find(|s| s.txid == txid).unwrap().node_state.clone().unwrap();
    assert!(kept.starts_with("bundler:dropped:no") && short(&kept), "{} bytes", kept.len());
    let (url, _) = bundler(json!({"accepted": false, "reason": long}), Arc::new(Mutex::new(json!({}))));
    e.bundlers = vec![yewd_bundler_client::Bundler::parse(&url).unwrap()];
    // (in the answer only when the node refuses the leaf too)
    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let m = submit(&mut e, 7).1.unwrap_err();
    assert!(m.contains("refused the transfer (no") && m.len() < 700 && !m.contains(char::is_control), "{} bytes", m.len());
    let _ = std::fs::remove_dir_all(&dir);
}
