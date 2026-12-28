// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13, third review round, M4: a submitted transfer is followed until it
//! is mined or expires. One that is never mined releases the notes it would have spent once
//! its expiry height is scanned, and its queued payment says so; one the node lost while it
//! can still be mined is submitted again; a spend of an earlier engine's file (no expiry
//! kept) is released once the node no longer knows it.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::{Account, Relay, ViewKeys};
use yewd_yugen::engine::{Engine, PENDING_TX_DIR};
use yewd_yugen::node::Rpc;
use yewd_yugen::store::{NoteRec, PendingSend, Store, Submitted};
use yugen_ref::keys::AddrId;

const ACTIVATION: u32 = 100;

/// The façade's relay with a node of empty blocks up to `tip`, answering `gettransferstatus`
/// "unknown" and recording every `submittransfer`.
fn relay(seed: &[u8], tip: Arc<AtomicU32>) -> (Relay, Arc<Mutex<Vec<String>>>) {
    relay_answering(seed, tip, Arc::new(Mutex::new(json!({"ok": {"result": {"txid": "x"}}}))))
}

/// [`relay`] whose answer to `submittransfer` is `answer` (the relay's whole line).
fn relay_answering(seed: &[u8], tip: Arc<AtomicU32>, answer: Arc<Mutex<Value>>) -> (Relay, Arc<Mutex<Vec<String>>>) {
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
                (Some("node"), Some("yugen_getinfo")) => json!({"ok": {"result": {"activation_height": ACTIVATION, "tip_height": tip.load(Ordering::SeqCst)}}}),
                (Some("node"), Some("yugen_getblockdata")) => {
                    let h = v["params"][0].as_u64().unwrap() as u32;
                    json!({"ok": {"result": {"height": h, "transfers": []}}})
                }
                (Some("node"), Some("gettransferstatus")) => json!({"ok": {"result": {"state": "unknown"}}}),
                (Some("node"), Some("submittransfer")) => {
                    seen.lock().unwrap().push(v["params"][0]["tx"].as_str().unwrap_or("").to_string());
                    answer.lock().unwrap().clone()
                }
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), subs)
}

fn note(nf: &str, pending: Option<&str>, expiry: Option<u32>) -> NoteRec {
    NoteRec {
        d: "00000000000000".into(),
        v: 5,
        auth: String::new(),
        nkc: String::new(),
        rho: String::new(),
        rcm: String::new(),
        pos: 0,
        height: ACTIVATION,
        txid: String::new(),
        nf: nf.into(),
        spent_in: None,
        spent_height: None,
        pending: pending.map(String::from),
        pending_expiry: expiry,
        applied: true,
        memo: None,
    }
}

fn sub(txid: &str, expiry: u32, queued: Option<u32>) -> Submitted {
    Submitted { txid: txid.into(), nfs: vec!["11".repeat(32)], expiry, state: "submitted".into(), height: None, queued, node_state: None, resubmitted: 0, decided: None, route: None, bundler: None, since: None, outputs: None }
}

#[test]
fn a_transfer_never_mined_releases_its_notes_at_expiry_and_its_payment_says_so() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-submitted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let (r, subs) = relay(&seed, tip.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let (lost, mined) = ("aa".repeat(32), "bb".repeat(32));
    e.st.notes = vec![
        note("n1", Some(&lost), Some(140)),
        // spent by a block the scan has read: the transfer is mined
        NoteRec { spent_in: Some(mined.clone()), spent_height: Some(125), ..note("n2", Some(&mined), Some(140)) },
        // an earlier engine's spend: no expiry kept
        note("n3", Some(&"cc".repeat(32)), None),
    ];
    e.st.submitted = vec![sub(&lost, 140, Some(0)), sub(&mined, 140, None)];
    e.st.pending_sends = vec![PendingSend {
        id: 0,
        to: "yr1x".into(),
        amount: 1,
        memo: None,
        queued: 120,
        state: "submitted".into(),
        txid: Some(lost.clone()),
        error: None,
        expiry: Some(140),
        tries: 0,
        tried_at: None,
    }];
    std::fs::create_dir_all(dir.join(PENDING_TX_DIR)).unwrap();
    std::fs::write(dir.join(PENDING_TX_DIR).join(format!("{lost}.hex")), "abcd").unwrap();
    // before expiry: the node lost it, so the same bytes go again; the notes stay pending
    e.chain_scan().unwrap();
    assert_eq!(*subs.lock().unwrap(), vec!["abcd".to_string()]);
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted[0].state, "submitted");
    assert_eq!(st.submitted[0].resubmitted, 1);
    assert_eq!(st.submitted[0].node_state.as_deref(), Some("unknown"));
    assert_eq!(st.submitted[1].state, "mined");
    // mined at the spending block's height, not the scan's end (fifth round, G)
    assert_eq!(st.submitted[1].height, Some(125));
    // fifth round, H: the façade's summary beside the state, without the note tree
    let sum: Value = serde_json::from_slice(&std::fs::read(dir.join(yewd_yugen::store::SUMMARY_FILE)).unwrap()).unwrap();
    assert_eq!(sum["submitted"][1]["state"], "mined");
    // seventh round, D: the summary carries the stamp of the state it was written with
    assert!(sum["stamp"].as_str().is_some_and(|x| x.len() == 32 && x == st.stamp.borrow().as_str()));
    assert_eq!(sum["notes"].as_array().unwrap().len(), 3);
    assert!(sum.get("leaves").is_none());
    assert!(st.notes[0].pending.is_some());
    assert_eq!(st.pending_sends[0].state, "submitted");
    // the earlier engine's spend is unknown to the node: released
    assert!(st.notes[2].pending.is_none());
    // fifth review round, C: its expiry height scanned without it is not enough (a
    // reorganisation of a block could still mine it): still followed, the note still pending
    tip.store(140, Ordering::SeqCst);
    e.chain_scan().unwrap();
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted[0].state, "submitted");
    assert!(st.notes[0].pending.is_some());
    tip.store(140 + yewd_yugen::engine::REORG_WINDOW - 1, Ordering::SeqCst);
    e.chain_scan().unwrap();
    assert_eq!(Store::load(&dir).unwrap().submitted[0].state, "submitted");
    // past the reorganisation window too: unmined, the note spendable again
    tip.store(140 + yewd_yugen::engine::REORG_WINDOW, Ordering::SeqCst);
    e.chain_scan().unwrap();
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted[0].state, "unmined");
    assert!(st.notes[0].pending.is_none() && st.notes[0].spent_in.is_none());
    assert_eq!(st.pending_sends[0].state, "unmined");
    assert!(st.pending_sends[0].error.as_deref().unwrap().contains("not mined"));
    assert!(!dir.join(PENDING_TX_DIR).join(format!("{lost}.hex")).exists());
    assert_eq!(subs.lock().unwrap().len(), 1, "never submitted past its expiry");
    assert_eq!(e.st.balance(), 10, "n1 and n3 are spendable again");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fifth review round, C (and J: a reorganisation with spent notes): a rewind below the
/// height where a transfer was found mined, or found unmined, opens it again, its notes
/// pending on it once more and its queued payment following it; a later scan decides again.
#[test]
fn a_rewind_reopens_transfers_decided_above_the_fork_with_their_notes() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-unmine-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let (r, _subs) = relay(&seed, tip.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let (gone, mined, kept) = ("aa".repeat(32), "bb".repeat(32), "dd".repeat(32));
    e.st.notes = vec![
        // its transfer was found unmined by the scan at 250
        note("n1", None, None),
        // spent by a block at 205, above the fork
        NoteRec { spent_in: Some(mined.clone()), spent_height: Some(205), ..note("n2", None, None) },
        // spent by a block at 150, below it
        NoteRec { spent_in: Some(kept.clone()), spent_height: Some(150), ..note("n3", None, None) },
    ];
    let mut s1 = sub(&gone, 140, Some(0));
    s1.nfs = vec!["n1".into()];
    s1.state = "unmined".into();
    s1.decided = Some(250);
    let mut s2 = sub(&mined, 290, None);
    s2.state = "mined".into();
    s2.height = Some(205);
    let mut s3 = sub(&kept, 240, None);
    s3.state = "mined".into();
    s3.height = Some(150);
    e.st.submitted = vec![s1, s2, s3];
    e.st.pending_sends = vec![PendingSend {
        id: 0,
        to: "yr1x".into(),
        amount: 1,
        memo: None,
        queued: 120,
        state: "unmined".into(),
        txid: Some(gone.clone()),
        error: Some("not mined".into()),
        expiry: Some(140),
        tries: 0,
        tried_at: None,
    }];
    e.st.scanned = Some(260);
    e.st.sizes.insert(ACTIVATION, 3);
    e.rewind(200, ACTIVATION);
    let st = &e.st;
    assert_eq!(st.submitted[0].state, "submitted", "unmined above the fork: open again");
    assert_eq!(st.submitted[0].decided, None);
    assert_eq!(st.submitted[1].state, "submitted", "mined above the fork: open again");
    assert_eq!(st.submitted[2].state, "mined", "mined below the fork: kept");
    assert_eq!(st.pending_sends[0].state, "submitted");
    assert_eq!(st.pending_sends[0].error, None, "the reason of the decision that was undone goes with it");
    assert!(st.notes[1].spent_in.is_none(), "the spend above the fork is undone");
    assert!(st.notes[2].spent_in.is_some(), "the spend below it stays");
    // the next pass over the submitted transfers puts the reopened notes back on them
    tip.store(200, Ordering::SeqCst);
    e.follow_submitted(200);
    assert_eq!(e.st.notes[0].pending.as_deref(), Some(gone.as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fifth review round, G (L8): a rescan keeps the spends this wallet submitted and has not
/// seen mined, an earlier engine's too (no submitted record names them): when the scan finds
/// the note again it is pending on its transfer, not spendable.
#[test]
fn a_rescan_keeps_pending_spends_until_their_notes_are_found_again() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let (r, _subs) = relay(&seed, tip.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let t = "cc".repeat(32);
    e.st.notes = vec![note("n9", Some(&t), Some(200)), note("n8", None, None)];
    e.rescan();
    assert!(e.st.notes.is_empty());
    // the scan finds both notes again
    e.st.notes = vec![note("n9", None, None), note("n8", None, None)];
    e.st.scanned = Some(130);
    e.follow_submitted(130);
    assert_eq!(e.st.notes[0].pending.as_deref(), Some(t.as_str()), "held through the rescan");
    assert_eq!(e.st.notes[0].pending_expiry, Some(200));
    assert!(e.st.notes[1].pending.is_none());
    assert!(e.st.held_pending.is_empty(), "applied once");
    assert_eq!(e.st.balance(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sixth review round, 2: the node's own "not taken" codes. A lost answer (the node warming up,
/// -28; the façade's relay without the node's answer, -32098; a connection error, -1) is none.
#[test]
fn the_nodes_refusal_codes() {
    use yewd_yugen::engine::node_refused;
    for c in [-25, -26, -22] {
        assert!(node_refused(c), "{c}");
    }
    // -27: "transaction already in block chain" (both nodes): mined, not refused
    for c in [-1, -27, -28, -32098, -32601, -8, 0] {
        assert!(!node_refused(c), "{c}");
    }
}

/// Seventh review round, D: a submission recorded before it is sent, against a node that
/// REFUSES it (both nodes' codes: -26, -25, -22) and against an answer that is LOST (the
/// façade's relay without the node's answer -32098, the node warming up -28, kogany's
/// service error -1, "already in block chain" -27). Either way the notes stay pending and the
/// transfer is followed, its bytes kept for a resubmission; the answer says which it was.
#[test]
fn a_refused_submission_and_a_lost_answer_are_followed() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-subtrack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let answer = Arc::new(Mutex::new(json!(null)));
    let (r, subs) = relay_answering(&seed, tip, answer.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let mut k = 0u8;
    let mut submit = |e: &mut Engine, ans: Value| -> (String, Result<String, String>) {
        k += 1;
        let (txid, nf) = (format!("{k:02x}").repeat(32), format!("a{k}"));
        e.st.notes.push(note(&nf, None, None));
        let picked = vec![e.st.notes.last().unwrap().clone()];
        *answer.lock().unwrap() = ans;
        let r = e.submit_recorded("abcd", &txid, vec![nf], 140, &picked);
        (txid, r)
    };
    for code in [-26, -25, -22] {
        let (txid, r) = submit(&mut e, json!({"ok": {"error": {"code": code, "message": "bad-yugen-proof"}}}));
        let m = r.unwrap_err();
        assert!(m.contains("bad-yugen-proof") && m.contains("is followed") && m.contains(&txid), "{code}: {m}");
        let st = Store::load(&dir).unwrap();
        let s = st.submitted.iter().find(|s| s.txid == txid).unwrap();
        assert_eq!(s.state, "submitted", "{code}");
        let n = st.notes.iter().find(|n| n.pending.as_deref() == Some(txid.as_str())).expect("pending");
        assert_eq!(n.pending_expiry, Some(140), "{code}");
        assert!(dir.join(PENDING_TX_DIR).join(format!("{txid}.hex")).exists());
    }
    let lost = [
        json!({"ok": {"error": {"code": -32098, "message": "backend not answering"}}}),
        json!({"ok": {"error": {"code": -28, "message": "Loading block index..."}}}),
        json!({"ok": {"error": {"code": -1, "message": "service error"}}}),
        json!({"ok": {"error": {"code": -27, "message": "transaction already in block chain"}}}),
        // the relay itself fails (no node answer at all)
        json!({"error": "relay: node: no node"}),
    ];
    for ans in lost {
        let (txid, r) = submit(&mut e, ans.clone());
        let m = r.unwrap_err();
        assert!(m.contains("may have reached the node") && m.contains(&txid), "{ans}: {m}");
        let st = Store::load(&dir).unwrap();
        let s = st.submitted.iter().find(|s| s.txid == txid).unwrap();
        assert_eq!(s.state, "submitted", "{ans}");
        let n = st.notes.iter().find(|n| n.pending.as_deref() == Some(txid.as_str())).expect("pending");
        assert_eq!(n.pending_expiry, Some(140));
        assert!(dir.join(PENDING_TX_DIR).join(format!("{txid}.hex")).exists());
    }
    assert_eq!(subs.lock().unwrap().len(), 8);
    // taken: the txid, the notes pending
    let (txid, r) = submit(&mut e, json!({"ok": {"result": {"txid": "x"}}}));
    assert_eq!(r.unwrap(), txid);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Seventh review round, A2: a replacement (`-mustspend`) spends the named notes, pending or
/// not, with the rest from free notes; it is refused when the wallet has no such note, when
/// the note is spent on chain, or when the amount cannot be reached with it; and the
/// transfers it replaces are no longer followed or resubmitted.
#[test]
fn a_replacement_spends_the_named_notes_and_ends_the_following_of_the_replaced() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-mustspend-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [7u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let (r, _subs) = relay(&seed, tip);
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let old = "aa".repeat(32);
    let (n1, n2, n3) = ("01".repeat(32), "02".repeat(32), "03".repeat(32));
    e.st.sizes.insert(100, 10);
    e.st.notes = vec![
        // held by the earlier transfer
        note(&n1, Some(&old), Some(140)),
        // free notes: a larger and a smaller one
        NoteRec { v: 9, ..note(&n2, None, None) },
        NoteRec { v: 2, ..note(&n3, None, None) },
    ];
    e.st.submitted = vec![Submitted { nfs: vec![n1.clone(), "ff".repeat(32)], ..sub(&old, 140, None) }];
    std::fs::create_dir_all(dir.join(PENDING_TX_DIR)).unwrap();
    std::fs::write(dir.join(PENDING_TX_DIR).join(format!("{old}.hex")), "abcd").unwrap();
    // without -mustspend the pending note is not spendable: the largest free notes
    let (p, sum) = e.select(120, 10).unwrap();
    assert_eq!((p.iter().map(|n| n.nf.clone()).collect::<Vec<_>>(), sum), (vec![n2.clone(), n3.clone()], 11));
    // with it: the named note first, then the largest free one for the rest
    e.must_spend = vec![n1.to_uppercase()];
    let (p, sum) = e.select(120, 3).unwrap();
    assert_eq!((p.iter().map(|n| n.nf.clone()).collect::<Vec<_>>(), sum), (vec![n1.clone()], 5));
    let (p, sum) = e.select(120, 12).unwrap();
    assert_eq!((p.iter().map(|n| n.nf.clone()).collect::<Vec<_>>(), sum), (vec![n1.clone(), n2.clone()], 14));
    assert!(e.select(120, 15).unwrap_err().contains("insufficient"));
    let picked = e.select(120, 3).unwrap().0;
    let new = "bb".repeat(32);
    // a replacement whose record cannot be written: the replaced transfer's bytes stay
    e.save().unwrap();
    std::fs::create_dir_all(dir.join("wallet.json.tmp").join("full")).unwrap();
    assert!(e.submit_recorded("abcd", &new, vec![n1.clone()], 150, &picked).unwrap_err().contains("was not handed over"));
    assert!(dir.join(PENDING_TX_DIR).join(format!("{old}.hex")).exists());
    std::fs::remove_dir_all(dir.join("wallet.json.tmp")).unwrap();
    e.st = Store::load(&dir).unwrap();
    // the replacement recorded: the replaced transfer is no longer followed, its bytes gone
    e.submit_recorded("abcd", &new, vec![n1.clone()], 150, &picked).unwrap();
    let st = Store::load(&dir).unwrap();
    assert_eq!(st.submitted.iter().find(|s| s.txid == old).unwrap().state, "replaced");
    assert_eq!(st.notes[0].pending.as_deref(), Some(new.as_str()));
    assert!(!dir.join(PENDING_TX_DIR).join(format!("{old}.hex")).exists());
    assert!(dir.join(PENDING_TX_DIR).join(format!("{new}.hex")).exists());
    // no such note; a note spent on chain
    e.must_spend = vec!["0f".repeat(32)];
    assert!(e.select(120, 3).unwrap_err().contains("no note with nullifier"));
    e.st.notes[0].spent_in = Some(old.clone());
    e.must_spend = vec![n1.clone()];
    assert!(e.select(120, 3).unwrap_err().contains("spent on chain"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sixth review round, 10: a held pending spend always has an expiry, an earlier engine's
/// spend (none kept) the last scanned block plus the anchor window, so the hold ends.
#[test]
fn a_held_pending_spend_always_expires() {
    use yewd_yugen::engine::held_expiry;
    assert_eq!(held_expiry(Some(700), 500), 700);
    assert_eq!(held_expiry(None, 500), 500 + yugen_ref::params::ANCHOR_WINDOW);
}

/// beta6: while a send is in flight (unmined; at a bundler or as a leaf) the notes it holds are
/// outgoing-pending, so the account never shows 0 with nothing pending.
#[test]
fn an_in_flight_send_is_outgoing_pending() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-inflight-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = [9u8; 32];
    let keys = ViewKeys::from_json(&common::bundle(&seed)).unwrap();
    let tip = Arc::new(AtomicU32::new(130));
    let (r, _subs) = relay(&seed, tip.clone());
    let node = Rpc::relayed(r.another().unwrap(), true);
    let mut e = Engine::open_view(&dir, node, 2, &keys, Some(r)).unwrap();
    let held = "dd".repeat(32);
    e.st.notes = vec![note("n1", Some(&held), Some(140))];
    e.st.submitted = vec![sub(&held, 140, None)];
    std::fs::create_dir_all(dir.join(PENDING_TX_DIR)).unwrap();
    std::fs::write(dir.join(PENDING_TX_DIR).join(format!("{held}.hex")), "abcd").unwrap();
    let b = e.balances().unwrap();
    assert_eq!(b["spendable"].as_f64(), Some(0.0), "{b}");
    assert_eq!(b["pending"].as_f64(), Some(0.0), "{b}");
    assert_eq!(b["outgoing_pending"].as_f64(), Some(yewd_yugen::coins(5)), "the held note is outgoing-pending: {b}");
    let _ = std::fs::remove_dir_all(&dir);
}
