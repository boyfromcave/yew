// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The transparent sync against an address index that is behind the chain. A stand-in
//! lightwalletd (HTTP/2, gRPC framing, trailers) serves a small chain; its index can lag, refuse,
//! follow a reorganisation, and say or not say how far it has read (`address-index-height`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message;
use tonic::codegen::http;
use yew_core::net::tls::Server;
use yew_core::net::{rpc, CompactClient};
use yew_core::params::Network;
use yew_core::script;
use yew_core::store::HistoryRow;
use yew_core::sync::{self, SyncReport};
use yew_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use yew_core::wallet::{Wallet, WalletError};

const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon about";
const YEC: i64 = 100_000_000;

/// The wallet's directory, removed with the test.
#[derive(Default)]
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The chain, and how much of it the index has read.
#[derive(Default)]
struct Chain {
    tip: u64,
    /// The index's height.
    index: u64,
    /// The answers say the index's height (beta7) or not.
    states: bool,
    /// Every address question is refused.
    refuses: bool,
    /// The history of this address is refused.
    refused: String,
    /// What each answer waits (a phone's round trip).
    latency: Duration,
    /// Height, transaction.
    txs: Vec<(u64, Transaction)>,
    /// `GetTaddressTxids` ranges asked, and all bytes sent.
    ranges: Vec<(u64, u64)>,
    requests: usize,
    bytes: usize,
    dir: TempDir,
}

impl Chain {
    fn outputs(&self) -> BTreeMap<([u8; 32], u32), &TxOut> {
        let mut m = BTreeMap::new();
        for (_, t) in &self.txs {
            for (n, o) in t.vout.iter().enumerate() {
                m.insert((t.txid().unwrap(), n as u32), o);
            }
        }
        m
    }

    fn raw(h: u64, t: &Transaction) -> Vec<u8> {
        rpc::RawTransaction {
            data: t.serialize().unwrap(),
            height: h,
        }
        .encode_to_vec()
    }

    /// The messages of the answer, or a gRPC status.
    fn answer(&mut self, method: &str, body: &[u8]) -> Result<Vec<Vec<u8>>, u32> {
        self.requests += 1;
        let script_of =
            |a: &str| match yew_core::keys::parse_address(Network::Regtest, a).map(|a| a.kind) {
                Ok(yew_core::keys::AddressKind::P2pkh(h)) => Ok(script::p2pkh_script(&h)),
                _ => Err(()),
            };
        match method {
            "GetLightdInfo" => Ok(vec![rpc::LightdInfo {
                chain_name: "regtest".into(),
                taddr_support: true,
                consensus_branch_id: "19bd2d2f".into(),
                block_height: self.tip,
                ..Default::default()
            }
            .encode_to_vec()]),
            "GetLatestBlock" => Ok(vec![rpc::BlockId {
                height: self.tip,
                hash: vec![],
            }
            .encode_to_vec()]),
            "GetTransaction" => {
                let f = rpc::TxFilter::decode(body).unwrap();
                self.txs
                    .iter()
                    .find(|(_, t)| t.txid().unwrap()[..] == f.hash[..])
                    .map(|(h, t)| vec![Chain::raw(*h, t)])
                    .ok_or(5)
            }
            "GetTaddressTxids" | "GetAddressUtxos" if self.refuses => Err(14),
            "GetTaddressTxids" => {
                let f = rpc::TransparentAddressBlockFilter::decode(body).unwrap();
                let r = f.range.unwrap();
                let (from, to) = (r.start.unwrap().height, r.end.unwrap().height);
                self.ranges.push((from, to));
                if f.address == self.refused {
                    return Err(14);
                }
                let Ok(s) = script_of(&f.address) else {
                    return Ok(vec![]); // a post-quantum address: nothing there
                };
                let outs = self.outputs();
                Ok(self
                    .txs
                    .iter()
                    .filter(|(h, _)| (from..=to.min(self.index)).contains(h))
                    .filter(|(_, t)| {
                        t.vout.iter().any(|o| o.script_pubkey == s)
                            || t.vin.iter().any(|i| {
                                outs.get(&(i.prevout.txid, i.prevout.n))
                                    .is_some_and(|o| o.script_pubkey == s)
                            })
                    })
                    .map(|(h, t)| Chain::raw(*h, t))
                    .collect())
            }
            "GetAddressUtxos" => {
                let a = rpc::GetAddressUtxosArg::decode(body).unwrap();
                let read = || self.txs.iter().filter(|(h, _)| *h <= self.index);
                let mut l = rpc::GetAddressUtxosReplyList::default();
                for address in &a.addresses {
                    let Ok(s) = script_of(address) else { continue };
                    for (h, t) in read() {
                        let txid = t.txid().unwrap();
                        for (n, o) in t.vout.iter().enumerate() {
                            let op = OutPoint { txid, n: n as u32 };
                            let spent = read().any(|(_, t)| t.vin.iter().any(|i| i.prevout == op));
                            if o.script_pubkey == s && !spent {
                                l.address_utxos.push(rpc::GetAddressUtxosReply {
                                    address: address.clone(),
                                    txid: txid.to_vec(),
                                    index: n as i32,
                                    script: s.clone(),
                                    value_zat: o.value,
                                    height: *h,
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
                Ok(vec![l.encode_to_vec()])
            }
            _ => Err(12),
        }
    }
}

type Shared = Arc<Mutex<Chain>>;

async fn serve(chain: Shared) -> CompactClient {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let chain = chain.clone();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut out))) = c.accept().await {
                    let chain = chain.clone();
                    tokio::spawn(async move {
                        let method = req.uri().path().rsplit('/').next().unwrap().to_string();
                        let mut body = Vec::new();
                        let mut b = req.into_body();
                        while let Some(Ok(d)) = b.data().await {
                            let _ = b.flow_control().release_capacity(d.len());
                            body.extend_from_slice(&d);
                        }
                        let (answer, index, states, latency) = {
                            let mut c = chain.lock().unwrap();
                            let a = c.answer(&method, &body[5..]);
                            if let Ok(m) = &a {
                                c.bytes += m.iter().map(|x| x.len() + 5).sum::<usize>();
                            }
                            (a, c.index, c.states && method.contains("ddress"), c.latency)
                        };
                        tokio::time::sleep(latency).await;
                        let head = http::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut s = out.send_response(head, false).unwrap();
                        let mut trailers = http::HeaderMap::new();
                        match answer {
                            Ok(messages) => {
                                for m in messages {
                                    let mut f = vec![0u8];
                                    f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                                    f.extend_from_slice(&m);
                                    s.send_data(f.into(), false).unwrap();
                                }
                                trailers.insert("grpc-status", "0".parse().unwrap());
                                if states {
                                    trailers.insert(
                                        "address-index-height",
                                        index.to_string().parse().unwrap(),
                                    );
                                }
                            }
                            Err(code) => {
                                trailers.insert("grpc-status", code.to_string().parse().unwrap());
                            }
                        }
                        s.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
    let server = Server::parse(&format!("127.0.0.1:{port}"), true).unwrap();
    CompactClient::connect(&server).await.unwrap()
}

/// A wallet with birthday 5 that never synced.
fn unsynced() -> (Wallet, TempDir) {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "yew-index-height-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wallet.sqlite");
    let w = Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", Some(5)).unwrap();
    (w, TempDir(dir))
}

/// [`unsynced`], synced to `tip` by a server that is level with the chain.
async fn wallet(tip: u64, states: bool) -> (Wallet, CompactClient, Shared) {
    let (mut w, dir) = unsynced();
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip,
        index: tip,
        states,
        dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    sync::sync(&mut w, &mut c, None).await.unwrap();
    (w, c, chain)
}

/// The same seed with 60 more receive addresses.
fn further() -> (Wallet, TempDir) {
    let (w, dir) = unsynced();
    for i in [19, 39, 59] {
        w.store
            .mark_used(&w.addresses().unwrap()[i].hash160)
            .unwrap();
        w.ensure_gap().unwrap();
    }
    (w, dir)
}

async fn run(w: &mut Wallet, c: &mut CompactClient) -> SyncReport {
    sync::sync(w, c, None).await.unwrap()
}

/// `value` to own address number `to`, spending `from` (or an output of no one here).
fn pay(w: &Wallet, to: usize, value: i64, from: &[OutPoint]) -> Transaction {
    let mut t = Transaction::new_v4();
    for p in from {
        t.vin.push(TxIn::new(*p));
    }
    if from.is_empty() {
        t.vin.push(TxIn::new(OutPoint {
            txid: [value as u8 | 1; 32],
            n: to as u32,
        }));
    }
    t.vout.push(TxOut {
        value,
        script_pubkey: script::p2pkh_script(&w.addresses().unwrap()[to].hash160),
    });
    t
}

fn out(t: &Transaction) -> OutPoint {
    OutPoint {
        txid: t.txid().unwrap(),
        n: 0,
    }
}

fn row(w: &Wallet, t: &Transaction) -> Option<HistoryRow> {
    w.store.history_row(&t.txid().unwrap()).unwrap()
}

fn scanned(w: &Wallet) -> u64 {
    w.store.meta_u64("scanned_height").unwrap()
}

/// The YEC balance: spendable and the fee reserve.
fn yec(w: &Wallet) -> i64 {
    let (spendable, reserve) = w.spendable_balances().unwrap().0;
    spendable + reserve
}

/// The server is 16 blocks behind while the wallet syncs: the transaction in between is found once
/// the server has read it, and the wallet never counts more as read than the server had.
#[tokio::test]
async fn a_server_that_is_behind() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    assert_eq!(scanned(&w), 100);
    let t = pay(&w, 0, YEC, &[]);
    {
        let mut c = chain.lock().unwrap();
        c.txs.push((110, t.clone()));
        (c.tip, c.index) = (120, 104);
    }
    run(&mut w, &mut c).await;
    assert!(row(&w, &t).is_none());
    assert_eq!(scanned(&w), 104);
    {
        let mut c = chain.lock().unwrap();
        (c.tip, c.index) = (121, 121);
    }
    run(&mut w, &mut c).await;
    let r = row(&w, &t).expect("the transaction in block 110");
    assert_eq!((r.height, r.yec_delta, r.pending), (110, YEC, false));
    assert_eq!(scanned(&w), 121);
    // an index ahead of the tip the server names: the tip counts
    chain.lock().unwrap().index = 125;
    run(&mut w, &mut c).await;
    assert_eq!(scanned(&w), 121);
}

/// The index stops, refuses for a while, and comes back: nothing in between is lost, and an own
/// spend that confirmed unseen is not given up as expired.
#[tokio::test]
async fn a_server_that_stops_and_comes_back() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let r = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().txs.push((99, r.clone()));
    run(&mut w, &mut c).await;
    let mut s = pay(&w, 1, YEC - 1000, &[out(&r)]);
    s.expiry_height = 112;
    let id = s.txid().unwrap();
    w.store
        .insert_pending_tx(&id, &s.serialize().unwrap(), 112)
        .unwrap();
    w.store
        .lock(
            &out(&r),
            &format!("spent-by:{}", yew_core::tx::txid_hex(&id)),
            112,
        )
        .unwrap();
    w.store
        .upsert_history(&HistoryRow {
            height: 0,
            pending: true,
            yec_delta: -1000,
            txid: id,
            ..row(&w, &r).unwrap()
        })
        .unwrap();
    {
        let mut c = chain.lock().unwrap();
        c.txs.push((110, s.clone()));
        c.tip = 115; // the index stays at 100
    }
    let late = pay(&w, 2, 3 * YEC, &[]);
    for tip in [115, 125, 140] {
        chain.lock().unwrap().tip = tip;
        run(&mut w, &mut c).await;
        assert_eq!(scanned(&w), 100, "tip {tip}");
        let p = row(&w, &s).unwrap();
        assert!(p.pending && p.label != "expired", "tip {tip}: {p:?}");
        assert_eq!(yec(&w), 0, "the coin is spent");
    }
    {
        let mut c = chain.lock().unwrap();
        c.refuses = true;
        c.tip = 145;
        c.txs.push((130, late.clone()));
    }
    let e = sync::sync(&mut w, &mut c, None).await.unwrap_err();
    assert!(matches!(e, WalletError::Net(_)), "{e}");
    assert_eq!(scanned(&w), 100);
    {
        let mut c = chain.lock().unwrap();
        c.refuses = false;
        (c.tip, c.index) = (150, 150);
    }
    run(&mut w, &mut c).await;
    let p = row(&w, &s).unwrap();
    assert_eq!((p.height, p.yec_delta, p.pending), (110, -1000, false));
    assert_eq!(row(&w, &late).unwrap().height, 130);
    assert_eq!(yec(&w), 4 * YEC - 1000);
}

/// A reorganisation in the window: the row that left the chain is pending again, also when the
/// server that said so was behind in between; a row above what the server had read is left alone.
#[tokio::test]
async fn a_reorganisation_in_the_window() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (gone, moved) = (pay(&w, 0, YEC, &[]), pay(&w, 1, 2 * YEC, &[]));
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(104, gone.clone()), (103, moved.clone())];
        (c.tip, c.index) = (105, 105);
    }
    run(&mut w, &mut c).await;
    // another server, 4 behind: it has not read 103 and 104
    chain.lock().unwrap().index = 101;
    run(&mut w, &mut c).await;
    assert_eq!(scanned(&w), 101);
    for t in [&gone, &moved] {
        assert!(!row(&w, t).unwrap().pending);
    }
    // blocks 102.. are replaced: `gone` is not in the new ones, `moved` is in 106
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(106, moved.clone())];
        (c.tip, c.index) = (107, 107);
    }
    run(&mut w, &mut c).await;
    let g = row(&w, &gone).unwrap();
    assert!(g.pending && g.height == 0, "{g:?}");
    assert_eq!(row(&w, &moved).unwrap().height, 106);
    assert_eq!(yec(&w), 2 * YEC);
}

/// A server that does not say how far it had read, 8 blocks and 5 minutes (22 fast blocks) behind.
#[tokio::test]
async fn a_server_that_does_not_say() {
    let (mut w, mut c, chain) = wallet(100, false).await;
    let t = pay(&w, 0, YEC, &[]);
    {
        let mut c = chain.lock().unwrap();
        c.txs.push((171, t.clone()));
        (c.tip, c.index) = (200, 170);
    }
    run(&mut w, &mut c).await;
    assert!(row(&w, &t).is_none());
    {
        let mut c = chain.lock().unwrap();
        (c.tip, c.index) = (201, 201);
    }
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &t).unwrap().height, 171);
}

/// The wallet as an older build left it: `missed` (block 40, to address 0) has no row, and its
/// spend with address 1's coin (block 60) was recorded without it.
async fn older(states: bool) -> (Wallet, CompactClient, Shared, [Transaction; 3]) {
    let (mut w, mut c, chain) = wallet(30, states).await;
    let missed = pay(&w, 0, YEC, &[]);
    let known = pay(&w, 1, 2 * YEC, &[]);
    let spend = pay(&w, 2, 3 * YEC - 1000, &[out(&missed), out(&known)]);
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(41, known.clone()), (60, spend.clone())];
        (c.tip, c.index) = (100, 100);
    }
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &spend).unwrap().yec_delta, YEC - 1000);
    chain.lock().unwrap().txs.push((40, missed.clone()));
    w.store.set_meta("history_recheck", "").unwrap();
    (w, c, chain, [missed, known, spend])
}

/// The one re-read: the missing row appears, the amount recorded without it is corrected, the
/// balance does not move, and it happens once.
#[tokio::test]
async fn the_history_is_read_again_once() {
    for states in [true, false] {
        let (mut w, mut c, chain, [missed, known, spend]) = older(states).await;
        // and one row given up as expired although it is on the chain
        w.store
            .upsert_history(&HistoryRow {
                height: 0,
                yec_delta: 0,
                verdict: "expired".into(),
                label: "expired".into(),
                labelled: true,
                ..row(&w, &known).unwrap()
            })
            .unwrap();
        let r = run(&mut w, &mut c).await;
        assert!(!r.history_unchecked);
        let m = row(&w, &missed).unwrap();
        assert_eq!((m.height, m.yec_delta), (40, YEC));
        let k = row(&w, &known).unwrap();
        assert_eq!((k.height, k.yec_delta), (41, 2 * YEC));
        assert!(k.label.is_empty() && k.verdict.is_empty(), "{k:?}");
        assert_eq!(row(&w, &spend).unwrap().yec_delta, -1000);
        assert_eq!(yec(&w), 3 * YEC - 1000);
        chain.lock().unwrap().ranges.clear();
        run(&mut w, &mut c).await;
        let asked = chain.lock().unwrap().ranges.clone();
        assert!(asked.iter().all(|(from, _)| *from > 40), "{asked:?}");
    }
}

/// A re-read that cannot finish changes nothing, says so, does not fail the sync, waits before
/// the next attempt, and then completes.
#[tokio::test]
async fn a_re_read_that_fails_changes_nothing() {
    let (mut w, mut c, chain, [missed, _, spend]) = older(true).await;
    // more than the memory bound: 65 MiB of history (an output script of 1 MiB each)
    let kept = chain.lock().unwrap().txs.clone();
    for i in 0..65u8 {
        let mut t = pay(&w, 3 + usize::from(i % 2), YEC, &[out(&missed)]);
        t.lock_time = i.into();
        t.vout.push(TxOut {
            value: 0,
            script_pubkey: vec![i; 1 << 20],
        });
        chain.lock().unwrap().txs.push((45, t));
    }
    let before = w.store.history().unwrap();
    let r = run(&mut w, &mut c).await;
    assert!(r.history_unchecked);
    assert_eq!(scanned(&w), 100);
    assert_eq!(w.store.history().unwrap(), before);
    assert!(row(&w, &missed).is_none());
    // too early for another attempt, though it would succeed
    chain.lock().unwrap().txs = kept;
    assert!(run(&mut w, &mut c).await.history_unchecked);
    assert!(row(&w, &missed).is_none());
    w.store.set_meta("history_recheck_wait", "1:0").unwrap();
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    assert_eq!(row(&w, &spend).unwrap().yec_delta, -1000);
}

/// What a server costs that does not say its height, and what the one re-read costs: requests,
/// bytes and time at a phone's round trip.
#[tokio::test]
#[ignore = "a measurement: cargo test --test index_height cost -- --ignored --nocapture"]
async fn cost() {
    for states in [true, false] {
        let (mut w, mut c, chain) = wallet(1000, states).await;
        {
            let mut c = chain.lock().unwrap();
            // a busy wallet: one payment in every block, over ten addresses
            for h in 700..=1000u64 {
                let mut t = pay(&w, (h % 10) as usize, YEC, &[]);
                t.lock_time = h as u32;
                c.txs.push((h, t));
            }
            c.latency = Duration::from_millis(100);
        }
        run(&mut w, &mut c).await; // the coins' origins are checked once
        w.store.set_meta("history_recheck", "").unwrap();
        for what in ["with the re-read", "ordinary"] {
            {
                let mut c = chain.lock().unwrap();
                (c.requests, c.bytes) = (0, 0);
                c.tip += 1;
                c.index += 1;
            }
            let t = Instant::now();
            let r = run(&mut w, &mut c).await;
            let c = chain.lock().unwrap();
            println!(
                "COST states={states} {what}: {} requests, {} bytes, {} history transactions, {} ms",
                c.requests,
                c.bytes,
                r.transactions,
                t.elapsed().as_millis()
            );
        }
    }
}

/// An address added since the last sync that finished has its whole history read, whatever
/// happened in between: the sync that added it failed on it; the sync failed after it had marked
/// an address used and before it added any; or a receive screen added it.
#[tokio::test]
async fn an_added_address_is_read_from_the_birthday() {
    let (f, _dir) = further();
    let address = |i: usize| f.addresses().unwrap()[i].address_s.clone();
    for refused in [address(22), address(6), String::new()] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        let old = pay(&f, 22, YEC, &[]);
        let used = pay(&w, 5, 2 * YEC, &[]);
        chain.lock().unwrap().txs.push((40, old.clone()));
        if refused.is_empty() {
            w.store
                .mark_used(&w.addresses().unwrap()[5].hash160)
                .unwrap();
            w.ensure_gap().unwrap();
        } else {
            {
                let mut c = chain.lock().unwrap();
                c.txs.push((110, used));
                (c.tip, c.index) = (111, 111);
                c.refused = refused.clone();
            }
            sync::sync(&mut w, &mut c, None).await.unwrap_err();
            chain.lock().unwrap().refused.clear();
        }
        run(&mut w, &mut c).await;
        let r = row(&w, &old).unwrap_or_else(|| panic!("refused {refused:?}: no row"));
        assert_eq!((r.height, r.yec_delta), (40, YEC));
        // and once is enough
        chain.lock().unwrap().ranges.clear();
        run(&mut w, &mut c).await;
        let asked = chain.lock().unwrap().ranges.clone();
        assert!(asked.iter().all(|(from, _)| *from > 40), "{asked:?}");
    }
}
