// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record yugen-bundler-first, rule 5, for a Yugen deposit a bundler accepted: its
//! coins stay locked while the bundler holds it within the wait; once the bundler drops it the
//! leaf goes to the node exactly once and the coins are released; mined at the bundler, the
//! coins are released and nothing is sent.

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
            let out = json!({"jsonrpc": "2.0", "id": 1, "result": status.lock().unwrap().clone()})
                .to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    url
}

#[tokio::test]
async fn a_bundled_deposit_falls_back_to_its_leaf_once() {
    let status = Arc::new(Mutex::new(json!({"status": "pending"})));
    let url = bundler(status.clone());
    yewd_wallet::yugendeposit::BUNDLERS
        .set((vec![yewd_bundler_client::Bundler::parse(&url).unwrap()], 8))
        .unwrap();
    let node = MockNode::default();
    genesis(&node);
    for h in 1..4u32 {
        node.mine(vec![coinbase(h, vec![0x51], 0)], 0);
    }
    let d = dir("ybundled");
    let mut w = Wallet::open(&d, Network::Regtest, signer(), 0).unwrap();
    w.sync(&node).await.unwrap();
    let tip = w.st.tip.as_ref().unwrap().height;
    let leaf = hex::encode(payment(
        OutPoint {
            txid: [9; 32],
            n: 0,
        },
        vec![0x51],
        1000,
    ));
    let rec = |leaf: &str| BundledDeposit {
        leaf_tx: leaf.to_string(),
        nf1: "11".repeat(32),
        bundler: url.clone(),
        since: tip,
        expiry_height: tip + 50,
        inputs: vec!["aa:0".into()],
        leaf_txid: "ee".repeat(32),
        state: "bundler".into(),
        bundle_txid: None,
        height: None,
    };
    // held by the bundler within the wait: locked, nothing sent
    w.st.locks.insert("aa:0".into());
    w.st.bundled_deposits.push(rec(&leaf));
    w.sync(&node).await.unwrap();
    assert!(node.0.lock().unwrap().sent.is_empty());
    assert!(w.st.locks.contains("aa:0"));
    assert_eq!(w.st.bundled_deposits.len(), 1);
    // while the bundler holds it the deposit has no txid; the leaf's is only the fallback's
    let st = w.yugen_deposit_status(&"11".repeat(32)).unwrap();
    assert_eq!(st["state"], "bundler");
    assert!(st["txid"].is_null());
    assert_eq!(st["fallback_leaf_txid"], "ee".repeat(32));
    // dropped: the leaf once, the coins released
    *status.lock().unwrap() = json!({"status": "dropped", "reason": "evicted"});
    w.sync(&node).await.unwrap();
    w.sync(&node).await.unwrap();
    assert_eq!(node.0.lock().unwrap().sent, vec![leaf.clone()]);
    assert!(!w.st.locks.contains("aa:0"));
    // after the fallback the deposit's txid is the leaf's
    let st = w.yugen_deposit_status(&"11".repeat(32)).unwrap();
    assert_eq!(st["state"], "leaf-fallback");
    assert_eq!(st["txid"], "ee".repeat(32));
    assert_eq!(st["submit_route"], "leaf-fallback");
    // mined at the bundler: released, nothing sent, and the deposit's txid is the BUNDLE's
    // (the bundler's `mined` reply), not the leaf's
    w.st.bundled_deposits.clear();
    *status.lock().unwrap() =
        json!({"status": "mined", "height": tip + 1, "txid": "bb".repeat(32)});
    w.st.locks.insert("aa:0".into());
    w.st.bundled_deposits.push(rec(&leaf));
    w.sync(&node).await.unwrap();
    w.sync(&node).await.unwrap();
    assert_eq!(node.0.lock().unwrap().sent.len(), 1);
    assert!(!w.st.locks.contains("aa:0"));
    let st = w.yugen_deposit_status(&"11".repeat(32)).unwrap();
    assert_eq!(st["state"], "mined");
    assert_eq!(st["txid"], "bb".repeat(32));
    assert_ne!(st["txid"], st["fallback_leaf_txid"]);
    assert_eq!(st["height"], tip + 1);
    assert_eq!(st["submit_route"], "deposit");
    assert!(w.yugen_deposit_status(&"22".repeat(32)).is_none());
}
