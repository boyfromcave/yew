// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record yugen-bundler-first, rule 5, for a Yugen deposit a bundler accepted, with
//! reviews Y1-Y3: the chain decides (a bundler's `mined` is advisory, the coins stay locked
//! until the inputs are spent on chain, and nothing fails before its expiry and the margin); a
//! refused fallback leaf is tried again, never recorded as sent; a bundler that no longer knows
//! the deposit gets it again before any leaf.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use common::*;
use yewd_wallet::state::BundledDeposit;

/// A fake bundler on loopback answering `gettransferstatus` with `status`.
fn bundler(status: Arc<Mutex<Value>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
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
            let result = if v["method"] == "submittransfer" {
                json!({"accepted": true})
            } else {
                status.lock().unwrap().clone()
            };
            let out = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    url
}

/// A coin on the chain (a coinbase at the next height) and a leaf spending it.
fn coin(node: &MockNode, h: u32) -> (String, Vec<u8>) {
    let cb = coinbase(h, vec![0x51], 1000);
    let id = Transaction::parse(&cb).unwrap().1;
    node.mine(vec![cb], 0);
    let leaf = payment(OutPoint { txid: id, n: 0 }, vec![0x51], 900);
    (format!("{}:0", rev_hex(&id)), leaf)
}

#[tokio::test]
async fn a_bundled_deposit_is_decided_by_the_chain() {
    let status = Arc::new(Mutex::new(json!({"status": "pending"})));
    let url = bundler(status.clone());
    yewd_wallet::yugendeposit::BUNDLERS
        .set((vec![yewd_bundler_client::Bundler::parse(&url).unwrap()], 8))
        .unwrap();
    let node = MockNode::default();
    genesis(&node);
    let d = dir("ybundled");
    let mut w = Wallet::open(&d, Network::Regtest, signer(), 0).unwrap();
    let nf = "11".repeat(32);
    let rec = |input: &str, leaf: &[u8], tip: u32, url: &str| BundledDeposit {
        leaf_tx: hex::encode(leaf),
        nf1: nf.clone(),
        bundler: url.to_string(),
        since: tip,
        expiry_height: tip + 50,
        inputs: vec![input.to_string()],
        leaf_txid: rev_hex(&Transaction::parse(leaf).unwrap().1),
        state: "bundler".into(),
        bundle_txid: None,
        height: None,
        bundle_tx: Some("abcd".into()),
        no_leaf: false,
        resubmitted: 0,
        fallback_error: None,
    };
    let start = |w: &mut Wallet, r: BundledDeposit| {
        w.st.bundled_deposits.clear();
        w.st.locks.insert(r.inputs[0].clone());
        w.st.bundled_deposits.push(r);
    };
    let sent = |node: &MockNode| node.0.lock().unwrap().sent.len();

    // 1. held by the bundler within the wait: locked, nothing sent, no txid yet
    let (inp, leaf) = coin(&node, 1);
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    start(&mut w, rec(&inp, &leaf, tip, &url));
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), 0);
    assert!(w.st.locks.contains(&inp));
    let st = w.yugen_deposit_status(&nf).unwrap();
    assert_eq!(st["state"], "bundler");
    assert!(st["txid"].is_null());

    // 2. Y1: "mined" at the bundler but not on chain: still locked, still followed
    *status.lock().unwrap() =
        json!({"status": "mined", "height": tip + 1, "txid": "bb".repeat(32)});
    w.sync(&node).await.unwrap();
    assert!(w.st.locks.contains(&inp));
    assert_eq!(w.yugen_deposit_status(&nf).unwrap()["state"], "bundler");
    // ... and the wait bound still runs: the leaf goes out after it
    for h in 2..12 {
        node.mine(vec![coinbase(h, vec![0x52], 0)], 0);
    }
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), 1);
    assert_eq!(
        w.yugen_deposit_status(&nf).unwrap()["state"],
        "leaf-fallback"
    );
    // the leaf taken is not yet mined: the coins stay locked
    node.clear_mempool();
    w.sync(&node).await.unwrap();
    assert!(w.st.locks.contains(&inp), "locked until on chain");
    // mined: released; the deposit's txid is the leaf's
    node.mine(vec![leaf.clone()], 0);
    w.sync(&node).await.unwrap();
    assert!(!w.st.locks.contains(&inp));
    let st = w.yugen_deposit_status(&nf).unwrap();
    assert_eq!(st["state"], "leaf-fallback");
    assert_eq!(st["txid"], st["fallback_leaf_txid"]);

    // 3. Y2: dropped, and the node refuses the leaf: not recorded as a fallback, retried
    let (inp, leaf) = coin(&node, 20);
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    start(&mut w, rec(&inp, &leaf, tip, &url));
    *status.lock().unwrap() = json!({"status": "dropped", "reason": "evicted"});
    node.0.lock().unwrap().reject = Some("16: bad-txns".into());
    let before = sent(&node);
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), before + 1);
    let r = &w.st.bundled_deposits[0];
    assert_eq!(r.state, "bundler");
    assert!(r.fallback_error.is_some());
    assert!(w.st.locks.contains(&inp));
    node.0.lock().unwrap().reject = None;
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), before + 2);
    assert_eq!(w.st.bundled_deposits[0].state, "leaf-fallback");
    node.mine(vec![leaf.clone()], 0);
    w.sync(&node).await.unwrap();
    assert!(!w.st.locks.contains(&inp));

    // 4. Y3: unknown at the bundler (a restart): resubmitted, no leaf
    let (inp, leaf) = coin(&node, 30);
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    start(&mut w, rec(&inp, &leaf, tip, &url));
    *status.lock().unwrap() = json!({"status": "unknown"});
    let before = sent(&node);
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), before);
    assert_eq!(w.st.bundled_deposits[0].resubmitted, 1);
    assert_eq!(w.st.bundled_deposits[0].state, "bundler");
    // a record written before the bundler answered (no bundler yet) is resubmitted too
    start(&mut w, rec(&inp, &leaf, tip, ""));
    w.sync(&node).await.unwrap();
    assert_eq!(sent(&node), before);
    assert_eq!(w.st.bundled_deposits[0].bundler, url);

    // 5. mined at the bundler and on chain: released; the txid is the bundle's
    *status.lock().unwrap() =
        json!({"status": "mined", "height": tip + 1, "txid": "bb".repeat(32)});
    let bundle = payment(
        Transaction::parse(&leaf).unwrap().0.vin[0].prevout,
        vec![0x53],
        800,
    );
    node.mine(vec![bundle], 0);
    w.sync(&node).await.unwrap();
    assert!(!w.st.locks.contains(&inp));
    let st = w.yugen_deposit_status(&nf).unwrap();
    assert_eq!(st["state"], "mined");
    assert_eq!(st["txid"], "bb".repeat(32));
    assert_eq!(st["submit_route"], "deposit");

    // 6. Y1: a hop-funded deposit the bundler dropped is never a leaf and is failed (its
    // coins released) only past its expiry and the reorganisation margin
    let (inp, leaf) = coin(&node, 40);
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    let mut r = rec(&inp, &leaf, tip, &url);
    r.no_leaf = true;
    r.expiry_height = tip + 5;
    start(&mut w, r);
    *status.lock().unwrap() = json!({"status": "dropped", "reason": "evicted"});
    let before = sent(&node);
    let margin = yewd_proto::YUGEN_REORG_MARGIN;
    for h in 0..(4 + margin) {
        node.mine(vec![coinbase(1000 + h, vec![0x52], 0)], 0);
    }
    w.sync(&node).await.unwrap();
    assert_eq!(w.st.tip.as_ref().unwrap().height, tip + 4 + margin);
    assert_eq!(w.st.bundled_deposits[0].state, "bundler");
    assert!(w.st.locks.contains(&inp));
    node.mine(vec![coinbase(2000, vec![0x52], 0)], 0);
    w.sync(&node).await.unwrap();
    assert_eq!(w.yugen_deposit_status(&nf).unwrap()["state"], "failed");
    assert!(!w.st.locks.contains(&inp));
    assert_eq!(sent(&node), before, "never a leaf");

    // 7. follow-up review: a node with `gettransferstatus` decides by the nullifier, not by the
    // inputs: its coin spent on chain by another transaction is not this deposit mined
    let (inp, leaf) = coin(&node, 50);
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    start(&mut w, rec(&inp, &leaf, tip, &url));
    *status.lock().unwrap() = json!({"status": "pending"});
    node.0
        .lock()
        .unwrap()
        .answers
        .insert("gettransferstatus".into(), Ok(json!({"state": "unknown"})));
    let other = payment(
        Transaction::parse(&leaf).unwrap().0.vin[0].prevout,
        vec![0x54],
        700,
    );
    node.mine(vec![other], 0);
    w.sync(&node).await.unwrap();
    assert!(
        w.st.locks.contains(&inp),
        "inputs spent, nullifier not on chain"
    );
    assert_eq!(w.st.bundled_deposits[0].state, "bundler");
    node.0.lock().unwrap().answers.insert(
        "gettransferstatus".into(),
        Ok(json!({"state": "mined", "height": tip + 1})),
    );
    w.sync(&node).await.unwrap();
    assert!(!w.st.locks.contains(&inp));
    assert_eq!(w.yugen_deposit_status(&nf).unwrap()["state"], "mined");
}
