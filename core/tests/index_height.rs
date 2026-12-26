// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The transparent sync against an address index that is behind the chain. A stand-in
//! lightwalletd (HTTP/2, gRPC framing, trailers) serves a small chain; its index can lag, refuse,
//! follow a reorganisation, and say or not say how far it has read (`address-index-height`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message;
use tonic::codegen::http;
use yew_core::build::terms::VaultTerms;
use yew_core::net::tls::Server;
use yew_core::net::{rpc, CompactClient};
use yew_core::params::Network;
use yew_core::script;
use yew_core::store::{HistoryRow, IntentState, MintKind, MintRow, MintState};
use yew_core::sync::{self, SyncReport};
use yew_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use yew_core::wallet::{Wallet, WalletError};

const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon about";
const YEC: i64 = 100_000_000;

/// Counts what each thread holds, and the most it held.
struct Counting;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
    static MOST: Cell<isize> = const { Cell::new(0) };
}

fn count(n: isize) {
    let _ = HELD.try_with(|h| {
        h.set(h.get() + n);
        let _ = MOST.try_with(|m| m.set(m.get().max(h.get())));
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        System.dealloc(p, l)
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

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
    /// Questions answered by another server, with this height: the history of an address, histories
    /// `"from the birthday"`, `"coins"`, `"pq coins"`, and of these the list of Bonsai addresses
    /// alone, `"bonsai coins"`.
    behind: HashMap<String, u64>,
    /// The one of these questions whose answer does not say a height.
    silent: String,
    /// The height the last answer was made at, and whether it says so.
    read: u64,
    says: bool,
    /// The answer to this request waits until `hold` is 0 again.
    hold: usize,
    held: bool,
    /// Requests are refused from this one on (0 = never); this one after its messages were sent.
    stop: usize,
    /// Post-quantum addresses are refused, as by a server that does not index them.
    no_pq: bool,
    /// Bonsai addresses alone are refused, as by a server from before them.
    no_bonsai: bool,
    /// Bonsai addresses are refused in the list of coins only.
    no_bonsai_coins: bool,
    /// The tokens the Yellowback service lists.
    tokens: Vec<rpc::YedToken>,
    /// The vault the Yellowback service knows.
    vault: Option<rpc::YedVault>,
    price: i64,
    /// Ready messages of the history of an address, before `txs`.
    bulk: HashMap<String, Vec<Vec<u8>>>,
    /// What each answer waits (a phone's round trip).
    latency: Duration,
    /// Height, transaction.
    txs: Vec<(u64, Transaction)>,
    /// `GetTaddressTxids` ranges asked, and all bytes sent.
    ranges: Vec<(u64, u64)>,
    requests: usize,
    /// The method of each request.
    methods: Vec<String>,
    /// `GetAddressUtxos` questions.
    lists: usize,
    bytes: usize,
    _dir: TempDir,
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
        // Not a stop: the origin of a coin is asked again later, and the coin is held until then.
        self.requests += usize::from(self.stop == 0 || method != "GetTransaction");
        if self.stop != 0 && self.requests > self.stop && method != "GetTransaction" {
            return Err(14);
        }
        self.methods.push(method.into());
        let pq = |a: &str| yew_core::keys::parse_pq_yec_address(Network::Regtest, a).is_ok();
        let bonsai = |a: &str| a.starts_with("rqb");
        let script_of =
            |a: &str| match yew_core::keys::parse_address(Network::Regtest, a).map(|a| a.kind) {
                Ok(yew_core::keys::AddressKind::P2pkh(h)) => Ok(script::p2pkh_script(&h)),
                _ => yew_core::keys::parse_pq_yec_address(Network::Regtest, a)
                    .map(|id| yew_core::pq::pqpkh_script(&id).unwrap())
                    .map_err(|_| ()),
            };
        let level = |c: &Chain, key: &str| c.behind.get(key).copied().unwrap_or(c.index);
        self.read = self.index;
        self.says = self.states;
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
                self.read = level(self, &f.address);
                self.says &= f.address != self.silent;
                if from <= 5 {
                    self.says &= self.silent != "from the birthday";
                    self.read = self.read.min(level(self, "from the birthday"));
                }
                if f.address == self.refused {
                    return Err(14);
                }
                if self.no_pq && pq(&f.address) || self.no_bonsai && bonsai(&f.address) {
                    return Err(3);
                }
                if let Some(messages) = self.bulk.get(&f.address) {
                    return Ok(messages.clone());
                }
                let Ok(s) = script_of(&f.address) else {
                    return Ok(vec![]);
                };
                let outs = self.outputs();
                Ok(self
                    .txs
                    .iter()
                    .filter(|(h, _)| (from..=to.min(self.read)).contains(h))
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
                self.lists += 1;
                let a = rpc::GetAddressUtxosArg::decode(body).unwrap();
                let of_bonsai = a.addresses.iter().any(|a| bonsai(a));
                if self.no_pq && a.addresses.iter().any(|a| pq(a))
                    || (self.no_bonsai || self.no_bonsai_coins) && of_bonsai
                {
                    return Err(3);
                }
                let of_pq = a.addresses.iter().any(|a| pq(a));
                self.read = level(self, if of_pq { "pq coins" } else { "coins" });
                if of_bonsai && self.behind.contains_key("bonsai coins") {
                    self.read = level(self, "bonsai coins");
                }
                let read = || self.txs.iter().filter(|(h, _)| *h <= self.read);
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
            "GetAddressTokens" => {
                let a = rpc::YedAddressList::decode(body).unwrap();
                let own = self
                    .tokens
                    .iter()
                    .filter(|t| a.addresses.contains(&t.address));
                Ok(own.map(|t| t.encode_to_vec()).collect())
            }
            "GetVault" => Ok(vec![self.vault.clone().ok_or(12u32)?.encode_to_vec()]),
            "GetTxInfo" => Ok(vec![rpc::YedTxInfo::default().encode_to_vec()]),
            "GetPrice" => Ok(vec![rpc::YedPrice {
                p_mint: self.price,
                ..Default::default()
            }
            .encode_to_vec()]),
            _ => Err(12),
        }
    }
}

type Shared = Arc<Mutex<Chain>>;

/// Serve `chain` on a thread of its own, so a test's thread holds only what the wallet holds.
fn listen(chain: Shared) -> Server {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let serve = async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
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
                        let (answer, index, states, latency, cut, number) = {
                            let mut c = chain.lock().unwrap();
                            let a = c.answer(&method, &body[5..]);
                            if let Ok(m) = &a {
                                c.bytes += m.iter().map(|x| x.len() + 5).sum::<usize>();
                            }
                            let states = c.says && method.contains("ddress");
                            let cut =
                                c.stop != 0 && c.requests == c.stop && method != "GetTransaction";
                            (a, c.read, states, c.latency, cut, c.requests)
                        };
                        tokio::time::sleep(latency).await;
                        while chain.lock().unwrap().hold == number {
                            chain.lock().unwrap().held = true;
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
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
                                    let _ = s.send_data(f.into(), false);
                                }
                                let status = if cut { "14" } else { "0" };
                                trailers.insert("grpc-status", status.parse().unwrap());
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
                        let _ = s.send_trailers(trailers);
                    });
                }
            });
        }
    };
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(serve)
    });
    Server::parse(&format!("127.0.0.1:{port}"), true).unwrap()
}

async fn serve(chain: Shared) -> CompactClient {
    CompactClient::connect(&listen(chain)).await.unwrap()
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
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    run(&mut w, &mut c).await;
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
                yec_delta: if states { 0 } else { 2 * YEC },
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
    // more than one address may have: 65 MiB of history (an output script of 1 MiB each)
    let kept = chain.lock().unwrap().txs.clone();
    for i in 0..65u8 {
        let mut t = pay(&w, 3, YEC, &[out(&missed)]);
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

/// The wallet file opened again, as after a stop.
fn reopen(w: Wallet, chain: &Shared) -> Wallet {
    drop(w);
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", None).unwrap()
}

/// A used seed: a spend of several own addresses with change to one a new wallet has not derived
/// yet, and a payment only found when that change extends the gap.
fn used_seed(f: &Wallet) -> (Vec<(u64, Transaction)>, [Transaction; 2]) {
    let a = pay(f, 1, YEC, &[]);
    let b = pay(f, 2, 2 * YEC, &[]);
    let used = pay(f, 5, 7 * YEC, &[]);
    let spend = pay(f, 22, YEC / 2, &[out(&a), out(&b)]);
    let last = pay(f, 41, 4 * YEC, &[]);
    let txs = vec![
        (20, a),
        (21, b),
        (22, used),
        (30, spend.clone()),
        (31, last.clone()),
    ];
    (txs, [spend, last])
}

/// A wallet that never synced and a server level with a chain of `txs`.
async fn restored(txs: Vec<(u64, Transaction)>) -> (Wallet, CompactClient, Shared) {
    let (w, dir) = unsynced();
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        states: true,
        txs,
        _dir: dir,
        ..Default::default()
    }));
    let c = serve(chain.clone()).await;
    (w, c, chain)
}

/// The first sync of a used seed saves the whole amount of every spend, and change to an address
/// not derived yet extends the gap.
#[tokio::test]
async fn a_restore_saves_whole_amounts() {
    let (f, _dir) = further();
    let (txs, [spend, last]) = used_seed(&f);
    let (mut w, mut c, _chain) = restored(txs).await;
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &spend).unwrap().yec_delta, YEC / 2 - 3 * YEC);
    assert_eq!(row(&w, &last).expect("past the change").yec_delta, 4 * YEC);
    assert_eq!(yec(&w), 11 * YEC + YEC / 2);
}

/// A file an earlier build wrote, with a part of an amount and a label made from it: the re-read
/// corrects the amount, and the label is asked for again.
#[tokio::test]
async fn a_wrong_amount_of_an_earlier_build_is_corrected() {
    let (f, _dir) = further();
    let (txs, [spend, _]) = used_seed(&f);
    let (mut w, mut c, _chain) = restored(txs).await;
    run(&mut w, &mut c).await;
    w.store
        .upsert_history(&HistoryRow {
            yec_delta: -YEC,
            yed_delta: -5,
            kind: "transfer".into(),
            label: "sent $0.05".into(),
            labelled: true,
            ..row(&w, &spend).unwrap()
        })
        .unwrap();
    w.store.set_meta("history_recheck", "").unwrap();
    run(&mut w, &mut c).await;
    let r = row(&w, &spend).unwrap();
    assert_eq!(r.yec_delta, YEC / 2 - 3 * YEC);
    assert!(!r.labelled, "asked again: {r:?}");
}

/// The rows a user sees: transaction, height, amount, pending.
type Rows = Vec<([u8; 32], u64, i64, bool)>;

fn rows(w: &Wallet) -> Rows {
    let all = w.store.history().unwrap().into_iter();
    let mut v: Rows = all
        .map(|r| (r.txid, r.height, r.yec_delta, r.pending))
        .collect();
    v.sort();
    v
}

/// Stop a sync at each of its requests in turn, half of an answer read, and open the file again:
/// what is there is the state before (`rows`, `yec`) or the one after, and only a sync that
/// finished counts blocks as read. Returns the number of stops.
async fn stop_everywhere(
    mut w: Wallet,
    c: &mut CompactClient,
    chain: &Shared,
    after: &Rows,
    balance: i64,
) -> (Wallet, usize) {
    let before = (rows(&w), yec(&w), scanned(&w));
    assert_ne!(&before.0, after);
    let mut saved = 0;
    for stop in 1.. {
        {
            let mut c = chain.lock().unwrap();
            (c.requests, c.stop) = (0, stop);
        }
        let done = sync::sync(&mut w, c, None).await.is_ok();
        w = reopen(w, chain);
        let now = rows(&w);
        if done {
            assert_eq!((&now, yec(&w)), (after, balance));
            chain.lock().unwrap().stop = 0;
            assert!(saved > 0, "no stop came after the history was saved");
            return (w, stop - 1);
        }
        assert!(now == before.0 || now == *after, "stop {stop}: {now:?}");
        saved += usize::from(now == *after);
        assert_eq!((yec(&w), scanned(&w)), (before.1, before.2), "stop {stop}");
    }
    unreachable!()
}

/// A first sync that stops anywhere leaves no part of an amount behind, and the next one is whole.
#[tokio::test]
async fn a_restore_that_stops_anywhere() {
    let (f, _dir) = further();
    let (txs, [spend, last]) = used_seed(&f);
    let t = |i: usize| txs[i].1.txid().unwrap();
    let mut after = vec![
        (t(0), 20, YEC, false),
        (t(1), 21, 2 * YEC, false),
        (t(2), 22, 7 * YEC, false),
        (spend.txid().unwrap(), 30, YEC / 2 - 3 * YEC, false),
        (last.txid().unwrap(), 31, 4 * YEC, false),
    ];
    after.sort();
    let (w, mut c, chain) = restored(txs).await;
    let (_, stops) = stop_everywhere(w, &mut c, &chain, &after, 11 * YEC + YEC / 2).await;
    assert!(stops > 60, "{stops}");
}

/// The same for a later sync, with an own payment that confirms: its coin is not offered again,
/// whatever the sync still had to do.
#[tokio::test]
async fn a_later_sync_that_stops_anywhere() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, YEC, &[]);
    let (x, y) = (pay(&w, 1, 2 * YEC, &[]), pay(&w, 2, 3 * YEC, &[]));
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(97, coin.clone()), (98, x.clone()), (99, y.clone())];
    }
    run(&mut w, &mut c).await;
    let mut own = pay(&w, 3, YEC / 4, &[out(&coin)]);
    own.expiry_height = 130;
    let id = own.txid().unwrap();
    w.store
        .insert_pending_tx(&id, &own.serialize().unwrap(), 130)
        .unwrap();
    let reason = format!("spent-by:{}", yew_core::tx::txid_hex(&id));
    w.store.lock(&out(&coin), &reason, 130).unwrap();
    // and a spend made with the same seed elsewhere
    let other = pay(&w, 4, YEC / 2, &[out(&x), out(&y)]);
    let mut after = rows(&w);
    after.push((id, 105, YEC / 4 - YEC, false));
    after.push((other.txid().unwrap(), 106, YEC / 2 - 5 * YEC, false));
    after.sort();
    {
        let mut c = chain.lock().unwrap();
        c.txs.extend([(105, own), (106, other)]);
        (c.tip, c.index) = (110, 110);
    }
    assert_eq!(yec(&w), 5 * YEC);
    let (w, stops) = stop_everywhere(w, &mut c, &chain, &after, 3 * YEC / 4).await;
    assert!(stops > 60, "{stops}");
    assert_eq!(scanned(&w), 110);
}

/// Saving the history that fails half-way (a full disk) saves nothing of it.
#[tokio::test]
async fn a_save_that_fails_saves_nothing() {
    let (f, _dir) = further();
    let (txs, _) = used_seed(&f);
    let (mut w, mut c, chain) = restored(txs).await;
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let file = rusqlite::Connection::open(path).unwrap();
    file.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON history WHEN (SELECT COUNT(*) FROM history) = 3
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();
    let e = sync::sync(&mut w, &mut c, None).await.unwrap_err();
    assert!(e.to_string().contains("disk full"), "{e}");
    assert!(rows(&w).is_empty());
    file.execute_batch("DROP TRIGGER full").unwrap();
    run(&mut w, &mut c).await;
    assert_eq!(rows(&w).len(), 5);
}

/// What a stopped sync had read is not saved by the next one: the chain changed in between. Also
/// when the stop came after the history was saved.
#[tokio::test]
async fn a_reorganisation_after_a_stop() {
    let (f, _dir) = further();
    let (txs, _) = used_seed(&f);
    // the last address question of a first sync, and the coins' question after the history is saved
    let (mut w, mut c, chain) = restored(txs.clone()).await;
    run(&mut w, &mut c).await;
    let histories = chain.lock().unwrap().ranges.len() + 2;
    for (stop, saved) in [(histories, false), (histories + 1, true)] {
        let gone = pay(&f, 3, 9 * YEC, &[]);
        let mut with = txs.clone();
        with.push((90, gone.clone()));
        let (mut w, mut c, chain) = restored(with).await;
        chain.lock().unwrap().stop = stop;
        sync::sync(&mut w, &mut c, None).await.unwrap_err();
        assert_eq!(row(&w, &gone).is_some(), saved, "stop {stop}");
        {
            let mut c = chain.lock().unwrap();
            c.txs.pop();
            c.stop = 0;
        }
        let mut w = reopen(w, &chain);
        run(&mut w, &mut c).await;
        let r = row(&w, &gone);
        assert!(r.as_ref().is_none_or(|r| r.pending), "stop {stop}: {r:?}");
        assert_eq!(yec(&w), 11 * YEC + YEC / 2);
    }
}

/// A sync holds a few chunks of the history in memory, however long it is: 36 MiB here.
#[tokio::test]
async fn a_long_history_is_not_held_in_memory() {
    const MIB: isize = 1 << 20;
    let (mut w, dir) = unsynced();
    let mut bulk = HashMap::new();
    for a in 0..3 {
        let mut t = pay(&w, a, YEC, &[]);
        for i in 0..30_000u32 {
            let mut h = [a as u8; 20];
            h[..4].copy_from_slice(&i.to_le_bytes());
            t.vout.push(TxOut {
                value: 1,
                script_pubkey: script::p2pkh_script(&h),
            });
        }
        let messages = (0..12u32).map(|i| {
            t.lock_time = i;
            Chain::raw(20 + u64::from(i), &t)
        });
        bulk.insert(
            w.addresses().unwrap()[a].address_s.clone(),
            messages.collect(),
        );
    }
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        states: true,
        bulk,
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain).await;
    // the first sync, then the re-read, which asks four addresses at a time
    for (what, limit) in [("sync", 10), ("re-read", 20)] {
        let start = HELD.get();
        MOST.set(start);
        run(&mut w, &mut c).await;
        let most = MOST.get() - start;
        println!("MEMORY {what}: {} KiB", most >> 10);
        assert!(most < limit * MIB, "{what}: {most} bytes held");
        let all = w.store.history().unwrap();
        assert_eq!(all.len(), 36);
        assert!(all.iter().all(|r| r.yec_delta == YEC));
        w.store.set_meta("history_recheck", "").unwrap();
    }
}

/// The chain's tip and the index's height.
fn at(chain: &Shared, tip: u64, index: u64) {
    let mut c = chain.lock().unwrap();
    (c.tip, c.index) = (tip, index);
}

/// The file an older build leaves: it kept no spends. (What it had read is read again.)
fn forget_spends(chain: &Shared) {
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let file = rusqlite::Connection::open(path).unwrap();
    file.execute("DELETE FROM spent_outputs", []).unwrap();
}

/// A Falcon token whose transaction also pays the wallet's vault owner key, on a server that does
/// not index post-quantum addresses: the row counts both outputs.
#[tokio::test]
async fn a_falcon_token_with_vault_owner_change() {
    let (w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta("pq_terms", "1000 1 1").unwrap(); // Falcon is active
    let mut w = reopen(w, &chain);
    let a = w.addresses().unwrap()[0].clone();
    let holder = w.falcon_holder_id(&a).unwrap();
    let mut t = pay(&w, 0, 0, &[]);
    t.vout.clear();
    for (value, id) in [
        (yew_core::params::TOKEN_VALUE, holder),
        (3 * YEC, w.pq_owner_id(a.index)),
    ] {
        t.vout.push(TxOut {
            value,
            script_pubkey: yew_core::pq::pqpkh_script(&id).unwrap(),
        });
    }
    {
        let mut c = chain.lock().unwrap();
        c.no_pq = true;
        c.tokens.push(rpc::YedToken {
            txid: yew_core::tx::txid_hex(&t.txid().unwrap()),
            cents: 500,
            value_zat: yew_core::params::TOKEN_VALUE,
            height: 104,
            address: yew_core::keys::encode_pq_yellowback(Network::Regtest, &holder).unwrap(),
            ..Default::default()
        });
        c.txs.push((104, t.clone()));
        (c.tip, c.index) = (105, 105);
    }
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    let r = sync::sync(&mut w, &mut c, Some(&mut yb)).await.unwrap();
    assert!(r.pq_unindexed);
    assert_eq!(r.yed.0, 500);
    let got = row(&w, &t).unwrap();
    assert_eq!(
        (got.height, got.yec_delta),
        (104, 3 * YEC + yew_core::params::TOKEN_VALUE)
    );
}

/// `value` to the post-quantum (SLH-DSA) address of own key number `to`.
fn pay_pq(w: &Wallet, to: usize, value: i64) -> Transaction {
    let mut t = pay(w, to, value, &[]);
    let id = w.pq_owner_id(w.addresses().unwrap()[to].index);
    t.vout[0].script_pubkey = yew_core::pq::pqpkh_script(&id).unwrap();
    t
}

fn pq_address(w: &Wallet, i: usize) -> String {
    let id = w.pq_owner_id(w.addresses().unwrap()[i].index);
    yew_core::keys::encode_pq_yec(Network::Regtest, &id).unwrap()
}

/// `t`, broadcast by this wallet: its record, its row, and `coin` locked by it.
fn broadcast(w: &Wallet, t: &Transaction, coin: &Transaction, delta: i64) {
    let id = t.txid().unwrap();
    w.store
        .insert_pending_tx(&id, &t.serialize().unwrap(), t.expiry_height.into())
        .unwrap();
    let reason = format!("spent-by:{}", yew_core::tx::txid_hex(&id));
    w.store.lock(&out(coin), &reason, 0).unwrap();
    w.store
        .upsert_history(&HistoryRow {
            txid: id,
            height: 0,
            pending: true,
            yec_delta: delta,
            ..row(w, coin).unwrap()
        })
        .unwrap();
}

/// One of the answers of a sync comes from a server that is behind the others: only the blocks
/// that one had read count, and what it left out is found later.
#[tokio::test]
async fn one_answer_that_is_behind() {
    let (w, _c, chain) = wallet(100, true).await;
    let old = pay(&w, 0, YEC, &[]);
    let pq = pay_pq(&w, 1, 2 * YEC);
    let address = w.addresses().unwrap()[0].address_s.clone();
    let slh = pq_address(&w, 1);
    drop((w, chain));
    for (question, missed) in [
        (address, Some(&old)),
        (slh, Some(&pq)),
        ("coins".into(), None),
        ("pq coins".into(), None),
    ] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        {
            let mut c = chain.lock().unwrap();
            c.txs = vec![(106, old.clone()), (107, pq.clone())];
            (c.tip, c.index) = (120, 120);
            c.behind.insert(question.clone(), 104);
        }
        run(&mut w, &mut c).await;
        assert_eq!(scanned(&w), 104, "{question}");
        for t in [&old, &pq] {
            let left_out = missed.is_some_and(|m| m == t);
            assert_eq!(row(&w, t).is_none(), left_out, "{question}");
        }
        chain.lock().unwrap().behind.clear();
        run(&mut w, &mut c).await;
        assert_eq!(row(&w, &old).unwrap().yec_delta, YEC);
        assert_eq!(row(&w, &pq).unwrap().yec_delta, 2 * YEC, "{question}");
        assert_eq!(scanned(&w), 120);
    }
}

/// An own payment near its expiry, on a server that is behind: it is not given up, and its coin not
/// offered again, before its last block was read; with a server that does not say how far it had
/// read, not before 30 blocks more. The same for a mint's carrier.
#[tokio::test]
async fn an_expiry_the_server_has_not_read() {
    for states in [true, false] {
        let (mut w, mut c, chain) = wallet(100, states).await;
        let coin = pay(&w, 0, 5 * YEC, &[]);
        {
            let mut c = chain.lock().unwrap();
            c.txs = vec![(101, coin.clone())];
            (c.tip, c.index) = (102, 102);
        }
        run(&mut w, &mut c).await;
        let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
        t.expiry_height = 142;
        broadcast(&w, &t, &coin, -YEC);
        let gone = [9; 32];
        w.store.insert_mint(&carrier(gone, 142)).unwrap();
        {
            let mut c = chain.lock().unwrap();
            c.txs.push((140, t.clone()));
            (c.tip, c.index) = (145, 138);
        }
        run(&mut w, &mut c).await;
        let r = row(&w, &t).unwrap();
        assert!(r.pending && r.label != "expired", "states {states}: {r:?}");
        assert_eq!(yec(&w), 0, "states {states}: the coin is spent");
        assert_eq!(w.store.locks().unwrap().len(), 1);
        let state = |w: &Wallet| w.store.mints().unwrap()[0].state;
        assert_eq!(state(&w), MintState::CarrierSent, "states {states}");
        {
            let mut c = chain.lock().unwrap();
            (c.tip, c.index) = (150, 150);
        }
        run(&mut w, &mut c).await;
        let r = row(&w, &t).unwrap();
        assert_eq!((r.height, r.yec_delta, r.pending), (140, -YEC, false));
        assert_eq!(yec(&w), 4 * YEC);
        {
            let mut c = chain.lock().unwrap();
            (c.tip, c.index) = (173, 173);
        }
        run(&mut w, &mut c).await;
        assert_eq!(state(&w), MintState::Failed, "states {states}: in the end");
    }
}

/// A mint whose carrier `txid` was broadcast.
fn carrier(txid: [u8; 32], expiry_height: u32) -> MintRow {
    MintRow {
        id: 0,
        kind: MintKind::Mint,
        state: MintState::CarrierSent,
        created_height: 102,
        cents: 10_000,
        lock_blocks: 48,
        term_class: "A".into(),
        ref_height: 100,
        lock_height: 148,
        claim_height: 172,
        collateral_zat: YEC,
        fee_zat: 0,
        payee: String::new(),
        attest_fee_zat: 0,
        attest_payee: String::new(),
        residual_zat: 0,
        bundle: vec![],
        bundle_seqs: String::new(),
        carrier_hash160: [1; 20],
        owner_hash160: [2; 20],
        carrier_txid: txid,
        carrier_vout: 0,
        main_txid: [0; 32],
        sweep_txid: [0; 32],
        expiry_height,
        vault_txid: [0; 32],
        owner: None,
        note: String::new(),
    }
}

/// The next server is behind the last one. Its list of coins says nothing about later blocks: a coin
/// the history shows spent there is not offered again, one received there stays, public and
/// post-quantum.
#[tokio::test]
async fn a_list_of_coins_that_is_behind() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (x, y) = (pay(&w, 0, YEC, &[]), pay(&w, 1, 2 * YEC, &[]));
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(101, x.clone()), (102, y.clone())];
        (c.tip, c.index) = (102, 102);
    }
    run(&mut w, &mut c).await;
    // an own payment, and a spend made with the same seed elsewhere
    let own = pay(&w, 2, YEC / 2, &[out(&x)]);
    broadcast(&w, &own, &x, -YEC / 2);
    let other = pay(&w, 3, YEC / 4, &[out(&y)]);
    let pq = pay_pq(&w, 4, 7 * YEC);
    {
        let mut c = chain.lock().unwrap();
        c.txs.extend([(107, own), (108, other), (108, pq.clone())]);
        (c.tip, c.index) = (110, 110);
    }
    run(&mut w, &mut c).await;
    let coins = |w: &Wallet| {
        let mut v: Vec<_> = (w.store.utxos().unwrap().into_iter())
            .map(|u| (u.outpoint.txid, u.value, u.class))
            .collect();
        v.sort_by_key(|u| u.0);
        v
    };
    let (before, history) = (coins(&w), rows(&w));
    assert_eq!(before.len(), 3);
    assert_eq!(yec(&w), 3 * YEC / 4);
    for index in [105, 107] {
        chain.lock().unwrap().index = index;
        run(&mut w, &mut c).await;
        assert_eq!(scanned(&w), index);
        assert_eq!(coins(&w), before, "index {index}");
        assert_eq!(yec(&w), 3 * YEC / 4, "index {index}");
        assert_eq!(rows(&w), history, "index {index}");
    }
    // a reorganisation takes the later blocks away: the coins are back, the received ones gone, also
    // when only the histories cover it
    {
        let mut c = chain.lock().unwrap();
        c.txs.truncate(2);
        (c.tip, c.index) = (111, 111);
        c.behind = [("coins".into(), 105), ("pq coins".into(), 105)].into();
    }
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), 3 * YEC);
    assert_eq!(coins(&w).len(), 2);
}

/// A list of coins that is ahead of the histories: the coin is gone from it, its spend not seen
/// yet. The lock stays with the payment, so a list that is behind does not offer the coin again.
#[tokio::test]
async fn a_lock_stays_while_its_payment_is_pending() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, YEC, &[]);
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(101, coin.clone())];
        (c.tip, c.index) = (102, 102);
    }
    run(&mut w, &mut c).await;
    let t = pay(&w, 1, YEC / 2, &[out(&coin)]);
    broadcast(&w, &t, &coin, -YEC / 2);
    {
        let mut c = chain.lock().unwrap();
        c.txs.push((104, t));
        (c.tip, c.index) = (104, 103);
        c.behind.insert("coins".into(), 104);
    }
    run(&mut w, &mut c).await;
    chain.lock().unwrap().behind.clear();
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), 0, "the coin is spent");
    chain.lock().unwrap().index = 104;
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), YEC / 2);
    assert!(w.store.locks().unwrap().is_empty());
}

/// Two syncs of one file: the one that started first stops, and neither loses a row.
#[tokio::test]
async fn two_syncs_of_one_file() {
    let (w, c, chain) = wallet(100, true).await;
    let t = pay(&w, 0, YEC, &[]);
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(105, t.clone())];
        (c.tip, c.index) = (130, 130);
        c.latency = Duration::from_millis(5);
        c.requests = 0;
    }
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let open = || Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", None).unwrap();
    let (mut a, mut b) = (open(), open());
    let (mut ca, mut cb) = (c.clone(), c);
    let first = sync::sync(&mut a, &mut ca, None);
    let second = async {
        while chain.lock().unwrap().requests < 12 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        sync::sync(&mut b, &mut cb, None).await
    };
    let (first, second) = tokio::join!(first, second);
    let e = first.unwrap_err().to_string();
    assert!(e.contains("another sync"), "{e}");
    second.unwrap();
    let r = row(&w, &t).unwrap();
    assert_eq!((r.height, r.pending), (105, false));
}

/// The re-read is not done while its server is behind what this sync had read.
#[tokio::test]
async fn a_re_read_from_a_server_that_is_behind() {
    let (mut w, mut c, chain, [missed, _, spend]) = older(true).await;
    let behind = ("from the birthday".to_string(), 39);
    chain.lock().unwrap().behind.extend([behind]);
    assert!(run(&mut w, &mut c).await.history_unchecked);
    assert!(row(&w, &missed).is_none());
    chain.lock().unwrap().behind.clear();
    w.store.set_meta("history_recheck_wait", "").unwrap();
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    assert_eq!(row(&w, &missed).unwrap().height, 40);
    assert_eq!(row(&w, &spend).unwrap().yec_delta, -1000);
}

/// A use the re-read finds extends the gap, and the new addresses are read by it too.
#[tokio::test]
async fn a_re_read_that_finds_more_addresses() {
    let (f, _dir) = further();
    let (mut w, mut c, chain, _) = older(true).await;
    let (used, last) = (pay(&f, 15, YEC, &[]), pay(&f, 30, YEC, &[]));
    chain
        .lock()
        .unwrap()
        .txs
        .extend([(42, used), (43, last.clone())]);
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    assert_eq!(row(&w, &last).expect("past the gap").height, 43);
}

/// While a server does not look up post-quantum addresses, their history is not counted as read: it
/// is read from the birthday by a server that does, before the first re-read and after it.
#[tokio::test]
async fn post_quantum_history_is_made_up_for() {
    for done in [false, true] {
        let (mut w, mut c, chain) = wallet(30, true).await;
        let t = pay_pq(&w, 2, YEC);
        {
            let mut c = chain.lock().unwrap();
            c.txs = vec![(40, t.clone())];
            c.no_pq = true;
            (c.tip, c.index) = (100, 100);
        }
        if !done {
            w.store.set_meta("history_recheck", "").unwrap();
        }
        let r = run(&mut w, &mut c).await;
        assert!(r.pq_unindexed && !r.history_unchecked);
        assert!(row(&w, &t).is_none());
        chain.lock().unwrap().no_pq = false;
        assert!(!run(&mut w, &mut c).await.history_unchecked);
        let r = row(&w, &t).unwrap_or_else(|| panic!("done {done}: no row"));
        assert_eq!((r.height, r.yec_delta), (40, YEC));
    }
}

/// A row knows that its transaction carries data, or has a shielded part.
#[tokio::test]
async fn a_row_keeps_what_its_transaction_has() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let mut data = pay(&w, 0, YEC, &[]);
    data.vout.push(TxOut {
        value: 0,
        script_pubkey: vec![0x6a, 2, 7, 7],
    });
    let plain = pay(&w, 0, 2 * YEC, &[]);
    // the same with one Sapling output: 948 bytes, and the binding signature
    let mut raw = plain.serialize().unwrap();
    let end = raw.len() - 3; // no spends, no outputs, no joinsplits
    raw.truncate(end);
    raw.extend([0, 1]);
    raw.extend([0; 948]);
    raw.push(0);
    raw.extend([0; 64]);
    let (parsed, shielded) = Transaction::parse(&raw).unwrap();
    assert!(parsed.shielded.any());
    let messages = [
        (101, data.serialize().unwrap()),
        (102, plain.serialize().unwrap()),
        (103, raw),
    ];
    {
        let mut c = chain.lock().unwrap();
        let encode = |(height, data)| rpc::RawTransaction { data, height }.encode_to_vec();
        let address = w.addresses().unwrap()[0].address_s.clone();
        c.bulk.insert(address, messages.map(encode).to_vec());
        (c.tip, c.index) = (104, 104);
    }
    run(&mut w, &mut c).await;
    let has = |txid: [u8; 32]| {
        let r = w.store.history_row(&txid).unwrap().unwrap();
        (r.has_payload, r.shielded)
    };
    assert_eq!(has(data.txid().unwrap()), (true, false));
    assert_eq!(has(plain.txid().unwrap()), (false, false));
    assert_eq!(has(shielded), (false, true));
}

/// Made-up heights. A spend of an own coin is not believed above the tip the same server names, nor
/// against a list of coins that covers its height. With a false tip too, it holds until an honest
/// server names a tip more than [`sync::AHEAD`] below, or has read the block; the same for a coin
/// that does not exist.
async fn made_up_heights(spend: bool, states: bool) {
    // the tip and the height the wrong server names; the honest tip at which the wallet is right
    for (tip, height, right) in [
        (103, 95, 103),
        (103, 103, 103),
        (103, 104, 103),
        (103, 5_000, 103),
        (103, 1_000_000_000, 103),
        (1_000_000_000, 5_000, 104),
        (1_000_000_000, 1_000_000_000, 104),
        (160, 140, 150),
    ] {
        // a coin in a block the list covers is simply gone from the next list
        if !spend && height <= 103 || !states && height == 1_000_000_000 {
            continue;
        }
        // a server that does not say counts as 30 blocks behind
        let more = if states { 0 } else { sync::UNSTATED_LAG };
        let right = right + if height > 103 { 0 } else { more };
        let at_all = format!("tip {tip} height {height} states {states} spend {spend}");
        let (mut w, mut c, chain) = wallet(100, states).await;
        let coin = pay(&w, 0, YEC, &[]);
        chain.lock().unwrap().txs = vec![(101, coin.clone())];
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let from: &[OutPoint] = if spend { &[out(&coin)] } else { &[] };
        let lie = pay(&w, 0, 7 * YEC, from);
        let address = w.addresses().unwrap()[0].address_s.clone();
        let answer = vec![Chain::raw(101, &coin), Chain::raw(height, &lie)];
        chain.lock().unwrap().bulk.insert(address, answer);
        if !spend {
            chain.lock().unwrap().txs.push((height, lie.clone()));
        }
        at(&chain, tip, tip.max(height));
        run(&mut w, &mut c).await;
        if spend && right == 103 {
            assert_eq!(yec(&w), YEC, "{at_all}: at once");
        }
        chain.lock().unwrap().bulk.clear();
        chain.lock().unwrap().txs.truncate(1);
        for h in [104, 150 + more] {
            at(&chain, h, h);
            run(&mut w, &mut c).await;
            if h >= right {
                assert_eq!(yec(&w), YEC, "{at_all}: honest at {h}");
            }
            assert_eq!(scanned(&w), h - more, "{at_all}");
        }
        assert_eq!(row(&w, &coin).unwrap().height, 101, "{at_all}");
        if height > 103 {
            let r = row(&w, &lie);
            assert!(r.is_none_or(|r| r.pending && r.height == 0), "{at_all}");
        }
    }
}

#[tokio::test]
async fn made_up_spends() {
    made_up_heights(true, true).await;
}

#[tokio::test]
async fn made_up_spends_not_said() {
    made_up_heights(true, false).await;
}

#[tokio::test]
async fn made_up_coins() {
    made_up_heights(false, true).await;
}

#[tokio::test]
async fn made_up_coins_not_said() {
    made_up_heights(false, false).await;
}

/// A tip above the chain, once: what the wrong server left out is read from an honest one, if the
/// chain is not there yet.
#[tokio::test]
async fn a_false_tip() {
    for tip in [141, 5_000] {
        false_tip(tip).await;
    }
}

async fn false_tip(tip: u64) {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let t = pay(&w, 0, YEC, &[]);
    at(&chain, tip, tip);
    run(&mut w, &mut c).await;
    chain.lock().unwrap().txs = vec![(102, t.clone())];
    at(&chain, 130, 130);
    // also after a sync that stops
    chain.lock().unwrap().stop = 50;
    sync::sync(&mut w, &mut c, None).await.unwrap_err();
    chain.lock().unwrap().stop = 0;
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &t).expect("read").height, 102);
    assert_eq!((yec(&w), scanned(&w)), (YEC, 130));
}

/// A server that is behind the last one and does not say so: a spend it has not read stays, its coin
/// is not offered again, and the change stays, sync after sync.
#[tokio::test]
async fn behind_and_not_said() {
    for own in [true, false] {
        for states in [true, false] {
            let (mut w, mut c, chain) = wallet(100, states).await;
            let coin = pay(&w, 0, 5 * YEC, &[]);
            chain.lock().unwrap().txs = vec![(101, coin.clone())];
            at(&chain, 102, 102);
            run(&mut w, &mut c).await;
            let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
            t.expiry_height = 142;
            if own {
                broadcast(&w, &t, &coin, -YEC);
            }
            chain.lock().unwrap().txs.push((107, t.clone()));
            at(&chain, 110, 110);
            run(&mut w, &mut c).await;
            for tip in [110, 111, 112] {
                at(&chain, tip, 105);
                run(&mut w, &mut c).await;
                let r = row(&w, &t).unwrap();
                assert_eq!((r.height, r.pending), (107, false), "own {own} {states}");
                assert_eq!(yec(&w), 4 * YEC, "own {own} states {states}");
            }
            at(&chain, 113, 113);
            run(&mut w, &mut c).await;
            assert_eq!(yec(&w), 4 * YEC);
        }
    }
}

/// Spends an older build saved count: at once, when the first server after the update is behind, and
/// after the re-read, though their rows do not change.
#[tokio::test]
async fn spends_saved_by_an_older_build() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, 5 * YEC, &[]);
    let t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    chain.lock().unwrap().txs = vec![(101, coin.clone()), (107, t.clone())];
    at(&chain, 110, 110);
    run(&mut w, &mut c).await;
    forget_spends(&chain);
    w.store.set_meta("history_recheck", "").unwrap();
    at(&chain, 111, 105);
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    assert_eq!(yec(&w), 4 * YEC, "at once");
    // read on to 130, so that no later sync reads 107 again by itself
    at(&chain, 130, 130);
    run(&mut w, &mut c).await;
    forget_spends(&chain);
    w.store.set_meta("history_recheck", "").unwrap();
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    let kept = w.store.has_spends(&t.txid().unwrap());
    assert!(kept.unwrap(), "by the re-read");
    at(&chain, 131, 105);
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), 4 * YEC);
}

/// The transaction of such a row cannot be had: the sync goes on. The re-read sets back a row that is
/// not on the chain, wherever it is.
#[tokio::test]
async fn a_row_that_is_not_on_the_chain() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (a, b) = (pay(&w, 0, YEC, &[]), pay(&w, 1, YEC, &[]));
    chain.lock().unwrap().txs = vec![(60, a.clone()), (107, b.clone())];
    w.store.set_meta("scanned_height", "50").unwrap();
    at(&chain, 110, 110);
    run(&mut w, &mut c).await;
    chain.lock().unwrap().txs.clear();
    forget_spends(&chain);
    at(&chain, 110, 105);
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &b).unwrap().height, 107);
    assert_eq!(row(&w, &a).unwrap().height, 60);
    w.store.set_meta("history_recheck", "").unwrap();
    at(&chain, 111, 111);
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    for t in [&a, &b] {
        let r = row(&w, t).unwrap();
        assert_eq!((r.height, r.pending), (0, true));
    }
}

/// An address only the list of coins shows as used, in the sync that ends with the re-read: the gap
/// after it is read as well.
#[tokio::test]
async fn a_re_read_after_a_coin_that_extends_the_gap() {
    let (f, _dir) = further();
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (used, last) = (pay(&f, 15, YEC, &[]), pay(&f, 30, YEC, &[]));
    chain.lock().unwrap().txs = vec![(43, last.clone()), (110, used)];
    chain.lock().unwrap().behind.insert("coins".into(), 110);
    at(&chain, 110, 109);
    w.store.set_meta("history_recheck", "").unwrap();
    assert!(!run(&mut w, &mut c).await.history_unchecked);
    assert_eq!(row(&w, &last).expect("past the gap").height, 43);
}

/// A spend is recorded while the server does not look up post-quantum addresses, so one of the
/// coins it spends is not known yet. A server that is behind lists that coin: it is spent.
#[tokio::test]
async fn a_spend_before_its_coin_is_known() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (x, q) = (pay(&w, 0, YEC, &[]), pay_pq(&w, 1, 2 * YEC));
    let t = pay(&w, 2, 2 * YEC, &[out(&x), out(&q)]);
    chain.lock().unwrap().txs = vec![(101, x), (102, q.clone()), (107, t)];
    chain.lock().unwrap().no_pq = true;
    at(&chain, 110, 110);
    run(&mut w, &mut c).await;
    assert!(row(&w, &q).is_none());
    chain.lock().unwrap().no_pq = false;
    at(&chain, 111, 105);
    run(&mut w, &mut c).await;
    let coins = w.store.utxos().unwrap();
    assert!(coins.iter().all(|u| u.outpoint != out(&q)), "{coins:?}");
    assert_eq!(yec(&w), 2 * YEC);
}

/// A coin whose transaction moved to a later block, and a list of coins that covers only its old
/// height.
#[tokio::test]
async fn a_coin_that_moved() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let t = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().txs = vec![(103, t.clone())];
    at(&chain, 105, 105);
    run(&mut w, &mut c).await;
    chain.lock().unwrap().txs = vec![(106, t.clone())];
    chain.lock().unwrap().behind.insert("coins".into(), 104);
    at(&chain, 107, 107);
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &t).unwrap().height, 106);
    assert_eq!(yec(&w), YEC);
    assert_eq!(w.store.utxos().unwrap()[0].height, 106);
}

/// Addresses another opener of the file adds while a sync asks for the coins: that sync does not
/// count them as read.
#[tokio::test]
async fn addresses_added_by_another_opener() {
    let (f, _dir) = further();
    let (mut w, mut c, chain) = wallet(100, true).await;
    let t = pay(&f, 30, YEC, &[]);
    {
        let mut c = chain.lock().unwrap();
        c.txs = vec![(50, t.clone())];
        (c.tip, c.index) = (130, 130);
        c.latency = Duration::from_millis(20);
        c.lists = 0;
    }
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let b = Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", None).unwrap();
    let other = async {
        while chain.lock().unwrap().lists == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let used = b.addresses().unwrap()[15].hash160;
        b.store.mark_used(&used).unwrap();
        b.ensure_gap().unwrap();
    };
    let (report, ()) = tokio::join!(sync::sync(&mut w, &mut c, None), other);
    report.unwrap();
    chain.lock().unwrap().latency = Duration::ZERO;
    at(&chain, 200, 200);
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &t).expect("read").height, 50);
    assert_eq!(yec(&w), YEC);
}

/// What the first of two syncs still reads does not get into the second one's table: here a payment
/// that only the first one's server has.
#[tokio::test]
async fn two_syncs_do_not_mix() {
    let (w, ca, chain) = wallet(100, true).await;
    let x = pay(&w, 19, YEC, &[]);
    let (tip, index, states) = (130, 130, true);
    let latency = Duration::from_millis(5);
    {
        let mut c = chain.lock().unwrap();
        (c.tip, c.index, c.latency, c.requests) = (tip, index, latency, 0);
        c.txs = vec![(125, x.clone())];
    }
    let cb = serve(Arc::new(Mutex::new(Chain {
        tip,
        index,
        states,
        latency,
        ..Default::default()
    })))
    .await;
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let open = || Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", None).unwrap();
    let ((mut a, mut ca), (mut b, mut cb)) = ((open(), ca), (open(), cb));
    let second = async {
        while chain.lock().unwrap().requests < 8 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        sync::sync(&mut b, &mut cb, None).await
    };
    let (first, second) = tokio::join!(sync::sync(&mut a, &mut ca, None), second);
    first.unwrap_err();
    second.unwrap();
    assert!(row(&w, &x).is_none());
}

/// A Falcon token spent in a block the present server has not read: its service lists it still.
#[tokio::test]
async fn a_falcon_token_that_is_spent() {
    let (w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta("pq_terms", "1000 1 1").unwrap(); // Falcon is active
    let mut w = reopen(w, &chain);
    let a = w.addresses().unwrap()[0].clone();
    let holder = w.falcon_holder_id(&a).unwrap();
    let value = yew_core::params::TOKEN_VALUE;
    let mut t = pay(&w, 0, value, &[]);
    t.vout[0].script_pubkey = yew_core::pq::pqpkh_script(&holder).unwrap();
    let token = rpc::YedToken {
        txid: yew_core::tx::txid_hex(&t.txid().unwrap()),
        cents: 500,
        value_zat: value,
        height: 101,
        address: yew_core::keys::encode_pq_yellowback(Network::Regtest, &holder).unwrap(),
        ..Default::default()
    };
    let spend = pay(&w, 1, value, &[out(&t)]);
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    chain.lock().unwrap().txs = vec![(101, t), (107, spend)];
    for (tip, index, yed) in [(103, 103, 500), (110, 110, 0), (111, 105, 0)] {
        at(&chain, tip, index);
        let listed = if index < 107 {
            vec![token.clone()]
        } else {
            vec![]
        };
        chain.lock().unwrap().tokens = listed;
        let r = sync::sync(&mut w, &mut c, Some(&mut yb)).await.unwrap();
        assert_eq!(r.yed.0, yed, "index {index}");
    }
}

/// `t`, spending its inputs with a post-quantum key.
fn signed_pq(mut t: Transaction) -> Transaction {
    for i in &mut t.vin {
        i.script_sig = yew_core::pq::pqpkh_script_sig(&[1; 700], &[2; 32]).unwrap();
    }
    t
}

fn state(w: &Wallet, t: &Transaction) -> (u64, bool, String) {
    let r = row(w, t).unwrap();
    (r.height, r.pending, r.label)
}

/// A server that refuses post-quantum addresses says nothing about payments of post-quantum keys and
/// to them: none expires, with its record and its lock, until another server's history of these
/// addresses was read. A payment between public addresses expires as always.
#[tokio::test]
async fn a_refused_question_is_not_an_answer() {
    for mined in [true, false] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        let (coin, public) = (pay_pq(&w, 0, 5 * YEC), pay(&w, 1, YEC, &[]));
        let (mixed, released) = (pay(&w, 2, 3 * YEC, &[]), pay(&w, 6, YEC / 2, &[]));
        let (other, last) = (pay(&w, 7, YEC / 4, &[]), pay(&w, 8, YEC / 4, &[]));
        let all = [&coin, &public, &mixed, &released, &other, &last];
        chain.lock().unwrap().txs = all.map(|t| (101, t.clone())).to_vec();
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        assert_eq!(yec(&w), 5 * YEC);
        // change to the source; from a post-quantum coin to a public address; a release's payout to
        // an owner key; between public addresses
        let mut back = pay_pq(&w, 0, 4 * YEC);
        back.vin = vec![TxIn::new(out(&coin))];
        let out_of = signed_pq(pay(&w, 3, 2 * YEC, &[out(&mixed)]));
        let payout = pay_pq(&w, 4, YEC / 4);
        let ordinary = pay(&w, 5, YEC / 2, &[out(&public)]);
        // of no own key
        let mut foreign = pay(&w, 0, YEC / 8, &[]);
        foreign.vout[0].script_pubkey = script::p2pkh_script(&[7; 20]);
        // from a public address to a post-quantum one, with public change
        let mut both = pay(&w, 8, YEC / 8, &[out(&last)]);
        both.vout.extend(pay_pq(&w, 9, YEC / 16).vout);
        let mut sent = vec![
            (signed_pq(back), &coin),
            (out_of, &mixed),
            (payout, &released),
            (foreign, &other),
            (both, &last),
            (ordinary, &public),
        ];
        for (t, coin) in &mut sent {
            t.expiry_height = 142;
            broadcast(&w, t, coin, -YEC);
        }
        // a mint whose main transaction is the first one
        let mint = w.store.insert_mint(&carrier([9; 32], 142)).unwrap();
        let main = sent[0].0.txid().unwrap();
        (w.store
            .set_mint_state(mint, MintState::MainSent, Some(&main), None, ""))
        .unwrap();
        let mint = |w: &Wallet| w.store.mint(mint).unwrap().unwrap().state;
        {
            let mut c = chain.lock().unwrap();
            c.no_pq = true;
            if mined {
                c.txs
                    .extend(sent[..3].iter().map(|(t, _)| (104, t.clone())));
            }
        }
        for tip in [143, 150, 200] {
            at(&chain, tip, tip);
            assert!(run(&mut w, &mut c).await.pq_unindexed);
            for (n, (t, _)) in sent[..5].iter().enumerate() {
                // the public address shows the second one
                if mined && n == 1 {
                    assert_eq!(state(&w, t).0, 104);
                    continue;
                }
                let s = state(&w, t);
                assert!(
                    s.1 && s.2 != "expired",
                    "mined {mined}, tip {tip}, {n}: {s:?}"
                );
                let id = t.txid().unwrap();
                assert!(w.store.pending_txs().unwrap().iter().any(|p| p.0 == id));
                let lock = format!("spent-by:{}", yew_core::tx::txid_hex(&id));
                assert!(w.store.locks().unwrap().iter().any(|l| l.reason == lock));
            }
            assert_eq!(state(&w, &sent[5].0).2, "expired", "tip {tip}");
            assert_eq!(mint(&w), MintState::MainSent, "tip {tip}");
        }
        chain.lock().unwrap().no_pq = false;
        for tip in [201, 202] {
            at(&chain, tip, tip);
            run(&mut w, &mut c).await;
            for (n, (t, _)) in sent[..5].iter().enumerate() {
                let s = state(&w, t);
                if mined && n < 3 {
                    assert_eq!((s.0, s.1), (104, false), "tip {tip}, {n}: {s:?}");
                } else if tip == 201 {
                    assert!(s.1, "read first: {n}: {s:?}");
                } else {
                    assert_eq!(s.2, "expired", "{n}");
                }
            }
        }
        let end = [MintState::Lapsed, MintState::Done][usize::from(mined)];
        assert_eq!(mint(&w), end);
        assert!(w.store.pending_txs().unwrap().is_empty());
        assert!(w.store.locks().unwrap().is_empty());
    }
}

/// Confirmed rows, while the server refuses post-quantum addresses: one only they show stays, one
/// that a public address no longer shows is pending again. Also in the re-read.
#[tokio::test]
async fn a_refused_question_sets_back_no_row() {
    for recheck in [false, true] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        let (public, pq) = (pay(&w, 0, YEC, &[]), pay_pq(&w, 1, 2 * YEC));
        chain.lock().unwrap().txs = vec![(104, public.clone()), (104, pq.clone())];
        at(&chain, 105, 105);
        run(&mut w, &mut c).await;
        chain.lock().unwrap().txs.clear();
        chain.lock().unwrap().no_pq = true;
        if recheck {
            w.store.set_meta("history_recheck", "").unwrap();
        }
        // a server that is far behind says as little about it
        for tip in [106, 107, 3] {
            at(&chain, tip, tip);
            assert!(run(&mut w, &mut c).await.pq_unindexed);
            assert_eq!(state(&w, &pq).0, 104, "tip {tip}");
            assert_eq!(state(&w, &public).0, 0, "tip {tip}");
        }
        chain.lock().unwrap().no_pq = false;
        at(&chain, 108, 108);
        run(&mut w, &mut c).await;
        assert_eq!(state(&w, &pq).0, 0);
    }
}

/// A payment an earlier build recorded does not expire before the history was read again: that build
/// may have counted its block as read.
#[tokio::test]
async fn nothing_expires_before_the_re_read() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, YEC / 2, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC / 2);
    chain.lock().unwrap().txs.push((110, t.clone()));
    // it had read to 130, but not found it; the first re-read fails
    w.store.set_meta("scanned_height", "130").unwrap();
    w.store.set_meta("history_recheck", "").unwrap();
    at(&chain, 150, 150);
    let behind = ("from the birthday".to_string(), 100);
    chain.lock().unwrap().behind.extend([behind]);
    assert!(run(&mut w, &mut c).await.history_unchecked);
    assert!(state(&w, &t).1);
    assert_eq!(w.store.locks().unwrap().len(), 1);
    chain.lock().unwrap().behind.clear();
    w.store.set_meta("history_recheck_wait", "").unwrap();
    run(&mut w, &mut c).await;
    assert_eq!(state(&w, &t).0, 110);
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), YEC / 2);
}

/// Answers with a height and one without: the lowest bound counts, and the re-read is not done by a
/// server that does not state enough.
#[tokio::test]
async fn stated_and_unstated_heights() {
    for (stated, all) in [(105, 105), (195, 170)] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        {
            let mut c = chain.lock().unwrap();
            c.behind.insert("coins".into(), stated);
            c.silent = w.addresses().unwrap()[3].address_s.clone();
        }
        at(&chain, 200, 200);
        assert_eq!(run(&mut w, &mut c).await.scanned, all);
        assert_eq!(scanned(&w), all);
    }
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta("history_recheck", "").unwrap();
    chain.lock().unwrap().silent = "from the birthday".into();
    at(&chain, 110, 110);
    assert!(run(&mut w, &mut c).await.history_unchecked);
}

/// Everything in the wallet file.
fn dump(path: &std::path::Path) -> Vec<String> {
    let file = rusqlite::Connection::open(path).unwrap();
    let names: Vec<String> = file
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut all = Vec::new();
    for name in names {
        let mut q = file.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let n = q.column_count();
        let mut rows = q.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let v: Vec<_> = (0..n).map(|i| r.get_ref(i).unwrap()).collect();
            all.push(format!("{name} {v:?}"));
        }
    }
    all.sort();
    all
}

/// Another opener of the file syncs, start to end, while this sync waits for one of its answers: each
/// in turn, but of many alike only the first. This one then stops and writes nothing more.
#[tokio::test]
async fn an_overtaken_sync_writes_nothing() {
    let value = yew_core::params::TOKEN_VALUE;
    let (w, _, chain) = wallet(100, true).await;
    w.store.set_meta("pq_terms", "1000 1 1").unwrap(); // Falcon is active
    let mut w = reopen(w, &chain);
    let mut ca = serve(chain.clone()).await;
    let holder = w.falcon_holder_id(&w.addresses().unwrap()[1]).unwrap();
    let mut token = pay(&w, 1, value, &[]);
    token.vout[0].script_pubkey = yew_core::pq::pqpkh_script(&holder).unwrap();
    let coins = [
        pay(&w, 0, 5 * YEC, &[]),
        pay(&w, 2, 2 * YEC, &[]),
        pay_pq(&w, 4, YEC),
    ];
    let listed = rpc::YedToken {
        txid: yew_core::tx::txid_hex(&token.txid().unwrap()),
        cents: 500,
        value_zat: value,
        height: 101,
        address: yew_core::keys::encode_pq_yellowback(Network::Regtest, &holder).unwrap(),
        ..Default::default()
    };
    chain.lock().unwrap().txs = vec![(101, coins[0].clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut ca).await;
    let mut lapsed = pay(&w, 3, YEC, &[out(&coins[0])]);
    lapsed.expiry_height = 103;
    broadcast(&w, &lapsed, &coins[0], -YEC);
    w.store.insert_mint(&carrier([9; 32], 103)).unwrap();
    w.store.set_meta("history_recheck", "p2pkh").unwrap();
    // above what the first one's server has read
    let spend = pay(&w, 5, 2 * YEC, &[out(&coins[1])]);
    let history = |upto: u64| {
        let [_, b, q] = coins.clone();
        let mut v = vec![
            (101, coins[0].clone()),
            (101, token.clone()),
            (102, b),
            (102, q),
        ];
        v.extend((upto >= 108).then(|| (108, spend.clone())));
        v
    };
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    drop(w);
    let saved = std::fs::read(&path).unwrap();
    let open = || Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", None).unwrap();
    let mut holds = vec![0]; // first a sync that nobody overtakes
    let mut n = 0;
    while let Some(&hold) = holds.get(n) {
        n += 1;
        for end in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", path.display()));
        }
        std::fs::write(&path, &saved).unwrap();
        let (mut w, mut b) = (open(), open());
        {
            let mut c = chain.lock().unwrap();
            (c.txs, c.tokens) = (history(105), vec![listed.clone()]);
            (c.tip, c.index, c.requests, c.hold) = (105, 105, 0, hold);
            c.methods.clear();
            c.held = false;
        }
        let other: Shared = Arc::new(Mutex::new(Chain {
            tip: 110,
            index: 110,
            states: true,
            price: 2,
            txs: history(110),
            ..Default::default()
        }));
        let connect = yew_core::net::YellowbackClient::connect;
        let mut ya = connect(&listen(chain.clone())).await.unwrap();
        let mut cb = serve(other.clone()).await;
        let mut yb = connect(&listen(other)).await.unwrap();
        let (done, after) = (Cell::new(false), std::cell::RefCell::new(None));
        let first = async {
            let r = sync::sync(&mut w, &mut ca, Some(&mut ya)).await;
            done.set(true);
            r
        };
        let second = async {
            while !chain.lock().unwrap().held && !done.get() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if !done.get() {
                sync::sync(&mut b, &mut cb, Some(&mut yb)).await.unwrap();
                *after.borrow_mut() = Some(dump(&path));
                chain.lock().unwrap().hold = 0;
            }
        };
        let (first, ()) = tokio::join!(first, second);
        let Some(after) = after.into_inner() else {
            first.unwrap();
            let methods = &chain.lock().unwrap().methods;
            holds.extend((2..=methods.len()).filter(|i| methods[i - 1] != methods[i - 2]));
            assert!(holds.len() > 10, "{methods:?}");
            continue;
        };
        let now = dump(&path);
        match first {
            // It asks for the tip before it starts to read.
            Ok(_) => assert!(hold <= 3, "request {hold}"),
            Err(e) => {
                assert!(
                    e.to_string().contains("another sync"),
                    "request {hold}: {e}"
                );
                assert_eq!(now, after, "request {hold}");
            }
        }
    }
}

/// A server that states a height more than a few blocks below the tip: the report says how far the
/// balance is known.
#[tokio::test]
async fn how_far_the_balance_is_known() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    for (index, note) in [(110, false), (107, false), (106, true), (80, true)] {
        at(&chain, 110, index);
        let r = run(&mut w, &mut c).await;
        assert_eq!(r.behind, note.then_some(index), "index {index}");
        let text = r.behind_note();
        assert_eq!(
            text.contains(&format!("up to block {index} of 110.")),
            note,
            "{text}"
        );
        assert_eq!(text.is_empty(), !note);
    }
    chain.lock().unwrap().states = false;
    assert_eq!(run(&mut w, &mut c).await.behind, None);
}

/// A main transaction whose last block the server had not read is not given up, nor one whose
/// payment is still pending; one read to its last block only after the next.
#[tokio::test]
async fn a_mint_and_a_payment_at_their_last_block() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut main = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    main.expiry_height = 142;
    broadcast(&w, &main, &coin, -YEC);
    let id = w.store.insert_mint(&carrier([9; 32], 142)).unwrap();
    let sent = main.txid().unwrap();
    (w.store
        .set_mint_state(id, MintState::MainSent, Some(&sent), None, ""))
    .unwrap();
    let mint = |w: &Wallet| w.store.mint(id).unwrap().unwrap().state;
    for (tip, index) in [(150, 138), (150, 142)] {
        at(&chain, tip, index);
        run(&mut w, &mut c).await;
        assert_eq!(mint(&w), MintState::MainSent, "index {index}");
        assert!(state(&w, &main).1, "index {index}");
    }
    at(&chain, 150, 143);
    run(&mut w, &mut c).await;
    assert_eq!(mint(&w), MintState::Lapsed);
    assert_eq!(state(&w, &main).2, "expired");
    // the same without a record of the payment
    w.store.set_meta("scanned_height", "138").unwrap();
    (w.store
        .set_mint_state(id, MintState::MainSent, None, None, ""))
    .unwrap();
    at(&chain, 150, 142);
    run(&mut w, &mut c).await;
    assert_eq!(mint(&w), MintState::MainSent);
}

/// An address that the gap adds during a sync is read from the birthday by that sync.
#[tokio::test]
async fn an_address_added_during_a_sync() {
    let (f, _dir) = further();
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (used, old) = (pay(&f, 15, YEC, &[]), pay(&f, 30, YEC, &[]));
    chain.lock().unwrap().txs = vec![(43, old.clone()), (110, used)];
    at(&chain, 111, 111);
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &old).expect("read").height, 43);
}

/// The last 10 blocks read are read again, and no more.
#[tokio::test]
async fn the_blocks_read_again() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let (first, before) = (pay(&w, 0, YEC, &[]), pay(&w, 1, YEC, &[]));
    chain.lock().unwrap().txs = vec![(90, before.clone()), (91, first.clone())];
    at(&chain, 101, 101);
    run(&mut w, &mut c).await;
    assert_eq!(row(&w, &first).expect("read again").height, 91);
    assert!(row(&w, &before).is_none());
}

/// A coin in the last block a list covers, and gone from the list: it is spent.
#[tokio::test]
async fn a_coin_spent_in_the_last_block_read() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().txs = vec![(105, coin.clone())];
    at(&chain, 105, 105);
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), YEC);
    let mut spend = pay(&w, 0, YEC, &[out(&coin)]);
    spend.vout.clear();
    chain.lock().unwrap().txs.push((105, spend));
    at(&chain, 106, 105);
    run(&mut w, &mut c).await;
    assert_eq!(yec(&w), 0);
}

/// 50,000 transactions of one address are taken, and not one more.
#[tokio::test]
async fn the_most_transactions_of_an_address() {
    let (w, mut c, chain) = wallet(100, true).await;
    let address = w.addresses().unwrap()[0].address_s.clone();
    for n in [50_000, 50_001] {
        let message = Chain::raw(9, &pay(&w, 0, YEC, &[]));
        (chain.lock().unwrap().bulk).insert(address.clone(), vec![message; n]);
        match c.taddress_txs(&address, 1, 100).await {
            Ok(txs) => assert_eq!((n, txs.len()), (50_000, 50_000)),
            Err(e) => {
                assert!(e.to_string().contains("transactions for one"), "{e}");
                assert_eq!(n, 50_001);
            }
        }
    }
}

/// A Yellowback node that has not read the block of a claim says nothing about its intent.
#[tokio::test]
async fn an_intent_the_node_has_not_read() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let labelled = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().txs = vec![(100, labelled.clone())];
    run(&mut w, &mut c).await;
    let intent = yew_core::store::IntentRow {
        outpoint: OutPoint {
            txid: [8; 32],
            n: 1,
        },
        vault_txid: [7; 32],
        role: "claimant".into(),
        value: YEC,
        recipient_script: vec![],
        intent_script: vec![],
        delay: 10,
        height: 90,
        state: IntentState::Pending,
        spend_txid: [0; 32],
        pq_spend_txid: [0; 32],
        note: String::new(),
        refund: Default::default(),
    };
    w.store.upsert_intent(&intent).unwrap();
    chain.lock().unwrap().vault = Some(rpc::YedVault {
        status: "ACTIVE".into(),
        ..Default::default()
    });
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain))
        .await
        .unwrap();
    let terms = VaultTerms {
        attestor_set_id: [0; 32],
        claim_delay: 10,
        grace: 0,
    };
    let run = w.store.begin_found().unwrap();
    for (height, state) in [(89, IntentState::Pending), (90, IntentState::Cancelled)] {
        (sync::refresh_intents(&w, &run, &mut yb, &terms, height).await).unwrap();
        let now = w.store.intents().unwrap().remove(0);
        assert_eq!(now.state, state, "node at {height}");
    }
    // An overtaken sync does not mark it, nor label a transaction.
    w.store.upsert_intent(&intent).unwrap();
    let unlabelled = HistoryRow {
        has_payload: true,
        labelled: false,
        pending: false,
        ..row(&w, &labelled).unwrap()
    };
    w.store.upsert_history(&unlabelled).unwrap();
    w.store.begin_found().unwrap();
    let r = sync::refresh_intents(&w, &run, &mut yb, &terms, 90).await;
    assert!(r.unwrap_err().to_string().contains("another sync"));
    let r = sync::label_history(&w, &run, &mut yb).await;
    assert!(r.unwrap_err().to_string().contains("another sync"));
    assert_eq!(w.store.intents().unwrap(), [intent]);
    assert_eq!(row(&w, &labelled).unwrap(), unlabelled);
}

/// `value` to the Bonsai address of own key number `to`.
fn pay_bonsai(w: &Wallet, to: u32, value: i64) -> Transaction {
    let mut t = pay(w, to as usize, value, &[]);
    let id = w.bonsai_key_id(to).unwrap();
    t.vout[0].script_pubkey = yew_core::pq::pqpkh_script(&id).unwrap();
    t
}

/// The spend of `coin` (output 0) by `signer`'s Bonsai key 0, back to that key.
fn spend_bonsai(signer: &Wallet, coin: &Transaction) -> Transaction {
    let (script, value) = (coin.vout[0].script_pubkey.clone(), coin.vout[0].value);
    let mut t = pay(signer, 0, value - 30_000, &[out(coin)]);
    t.vout[0].script_pubkey = script.clone();
    let branch = yew_core::params::PQREADY_BRANCH_ID;
    signer.set_regtest_bonsai_height(Some(1)).unwrap();
    signer
        .sign_bonsai_input(&mut t, 0, &script, value, 1, branch)
        .unwrap();
    t
}

/// The signatures counted for the wallet's Bonsai key 0, above the margin.
fn counted(w: &Wallet) -> Option<u64> {
    let id = w.bonsai_key_id(0).unwrap();
    let c = w.store.pq_sig_counter(&id).unwrap();
    c.map(|c| c.used - yew_core::wallet::BONSAI_RESTORE_MARGIN)
}

fn bonsai_coins(w: &Wallet) -> Vec<OutPoint> {
    let coins = w.store.utxos().unwrap();
    let own = coins.iter().filter(|u| u.address.starts_with("rqb"));
    own.map(|u| u.outpoint).collect()
}

/// A restore finds the Bonsai coins and their history, marks the address used, and counts the key's
/// signatures on the chain. What another copy of the phrase signs later is counted too, also when
/// its first block is long out of the window that is read again.
#[tokio::test]
async fn a_sync_finds_bonsai_coins_and_counts_their_spends() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let first = spend_bonsai(&other, &coin);
    let second = spend_bonsai(&other, &first);
    let third = spend_bonsai(&other, &second);

    let (mut w, dir) = unsynced();
    let chain: Shared = Arc::new(Mutex::new(Chain {
        states: true,
        txs: vec![(20, coin.clone()), (21, first.clone())],
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    assert_eq!(counted(&w), None);
    // an index that has not read the chain yet starts nothing
    at(&chain, 100, 20);
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), None);
    at(&chain, 100, 100);
    let r = run(&mut w, &mut c).await;
    assert!(!r.pq_unindexed && !r.bonsai_unindexed);
    assert_eq!(counted(&w), Some(1));
    assert_eq!(bonsai_coins(&w), [out(&first)]);
    assert_eq!(row(&w, &coin).unwrap().yec_delta, 5 * YEC);
    assert_eq!(row(&w, &first).unwrap().yec_delta, -30_000);
    assert!(w.addresses().unwrap()[0].used);
    let split = w.balances().unwrap().yec_pq_by_scheme;
    assert_eq!(split.scheme(3), 5 * YEC - 30_000);

    // the same history again counts nothing twice
    at(&chain, 200, 200);
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(1));
    let more = [(201, second.clone()), (202, third.clone())];
    chain.lock().unwrap().txs.extend(more);
    at(&chain, 203, 203);
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(3));
    assert_eq!(bonsai_coins(&w), [out(&third)]);
}

/// A transaction that is listed twice is not a signature more. One that is in no block yet is: it
/// was signed and handed out. One whose signature fails over its own digest is not.
#[tokio::test]
async fn a_bonsai_spend_counts_once_and_before_it_is_in_a_block() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let first = spend_bonsai(&other, &coin);
    let second = spend_bonsai(&other, &first);
    // and one that only names the key, over a coin of this answer, is none
    let mut forged = spend_bonsai(&other, &second);
    forged.vout[0].value -= 1;
    let (mut w, dir) = unsynced();
    let listed = vec![
        Chain::raw(20, &coin),
        Chain::raw(21, &first),
        Chain::raw(21, &first),
        Chain::raw(0, &second),
        Chain::raw(u64::MAX, &second),
        Chain::raw(22, &forged),
    ];
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        states: true,
        bulk: HashMap::from([(w.bonsai_address(0).unwrap(), listed)]),
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(2));
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(2));
}

/// A coin is known for the check also from an earlier part of a long answer: the signature over it
/// that fails is not counted, the one that holds is.
#[tokio::test]
async fn a_bonsai_signature_is_checked_against_a_coin_of_an_earlier_part() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    // more bytes than one part of an answer holds
    let mut long = pay_bonsai(&other, 0, YEC);
    for i in 0..70_000u32 {
        let mut h = [9; 20];
        h[..4].copy_from_slice(&i.to_le_bytes());
        long.vout.push(TxOut {
            value: 1,
            script_pubkey: script::p2pkh_script(&h),
        });
    }
    let real = spend_bonsai(&other, &coin);
    let mut forged = real.clone();
    forged.vout[0].value -= 1;
    for (spend, counts) in [(&forged, 0), (&real, 1)] {
        let (mut w, dir) = unsynced();
        let listed = vec![
            Chain::raw(20, &coin),
            Chain::raw(20, &long),
            Chain::raw(22, spend),
        ];
        let chain: Shared = Arc::new(Mutex::new(Chain {
            tip: 100,
            index: 100,
            states: true,
            bulk: HashMap::from([(w.bonsai_address(0).unwrap(), listed)]),
            _dir: dir,
            ..Default::default()
        }));
        let mut c = serve(chain.clone()).await;
        run(&mut w, &mut c).await;
        assert_eq!(counted(&w), Some(counts));
    }
}

/// The wallet of `chain`'s file, opened again as after a restart.
fn reopened(w: Wallet, chain: &Shared) -> Wallet {
    drop(w);
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    Wallet::open(path.to_str().unwrap(), Network::Regtest, WORDS, "", Some(5)).unwrap()
}

/// Another copy of the phrase spends while this wallet is away, and the first server to show the
/// spend has an index that is behind: the signature is counted then, and stays counted when the
/// later syncs no longer read its block. Also across a restart.
#[tokio::test]
async fn a_bonsai_spend_read_from_an_index_that_is_behind_is_counted() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let spend = spend_bonsai(&other, &coin);
    for restart in [false, true] {
        let (mut w, dir) = unsynced();
        let chain: Shared = Arc::new(Mutex::new(Chain {
            tip: 100,
            index: 100,
            states: true,
            txs: vec![(20, coin.clone())],
            _dir: dir,
            ..Default::default()
        }));
        let mut c = serve(chain.clone()).await;
        run(&mut w, &mut c).await;
        assert_eq!(counted(&w), Some(0));
        chain.lock().unwrap().txs.push((105, spend.clone()));
        at(&chain, 200, 150);
        run(&mut w, &mut c).await;
        assert_eq!(counted(&w), Some(1), "counted as it was read");
        for tip in [200, 220, 300] {
            if restart {
                w = reopened(w, &chain);
            }
            at(&chain, tip, tip);
            run(&mut w, &mut c).await;
            assert_eq!(counted(&w), Some(1), "at {tip}, restart {restart}");
        }
    }
}

/// What a server shows of two spends of the key, by another copy of the phrase.
#[derive(Clone, Copy, Debug, PartialEq)]
enum View {
    /// The first spend in a block, by an index that is behind the tip.
    Behind,
    /// Both spends, in no block.
    Unconfirmed,
    /// Neither: the block was replaced, or this server hides them.
    Gone,
    /// The first spend in a block, by an index at the tip.
    Level,
}

/// A signature of a Bonsai key that the wallet was shown once is counted for good: in every order
/// of an index that is behind, transactions in no block and a chain that lost them, with a restart
/// before each sync or none, and whether the key's counter had started before or not. A key signs
/// only once a level index gave its history, and then its counter has all that was ever shown.
#[tokio::test]
async fn bonsai_signatures_are_counted_in_every_order_of_arrival() {
    use View::*;
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let first = spend_bonsai(&other, &coin);
    let second = spend_bonsai(&other, &first);
    let orders = [
        [Behind, Unconfirmed, Gone],
        [Behind, Gone, Unconfirmed],
        [Unconfirmed, Behind, Gone],
        [Unconfirmed, Gone, Behind],
        [Gone, Behind, Unconfirmed],
        [Gone, Unconfirmed, Behind],
    ];
    for (n, order) in orders.iter().enumerate() {
        // each of the four pairs at least once
        for (started, restart) in [(n % 2 == 0, n < 3)] {
            let (mut w, dir) = unsynced();
            let address = w.bonsai_address(0).unwrap();
            let chain: Shared = Arc::new(Mutex::new(Chain {
                tip: 100,
                index: 100,
                states: true,
                txs: vec![(20, coin.clone())],
                _dir: dir,
                ..Default::default()
            }));
            let mut c = serve(chain.clone()).await;
            if started {
                run(&mut w, &mut c).await;
                assert_eq!(counted(&w), Some(0));
            }
            let (mut tip, mut shown, mut signs) = (100, [false; 2], started);
            for view in order.iter().chain([&Gone, &Level]) {
                tip += 100;
                {
                    let mut c = chain.lock().unwrap();
                    c.bulk.clear();
                    c.txs = vec![(20, coin.clone())];
                    (c.tip, c.index) = (tip, tip);
                    match view {
                        Behind | Level => c.txs.push((tip - 30, first.clone())),
                        Unconfirmed => {
                            let list = [(20, &coin), (u64::MAX, &first), (u64::MAX, &second)];
                            let list = list.iter().map(|(h, t)| Chain::raw(*h, t)).collect();
                            c.bulk.insert(address.clone(), list);
                        }
                        Gone => {}
                    }
                    if *view == Behind {
                        c.index = tip - 20;
                    }
                }
                shown[0] |= *view != Gone;
                shown[1] |= *view == Unconfirmed;
                signs |= *view != Behind;
                if restart {
                    w = reopened(w, &chain);
                }
                run(&mut w, &mut c).await;
                let seen = shown.iter().filter(|s| **s).count() as u64;
                let what = format!("{order:?} at {view:?}, started {started}, restart {restart}");
                assert_eq!(counted(&w), signs.then_some(seen), "{what}");
            }
            assert_eq!(counted(&w), Some(2));
        }
    }
}

/// A server that refuses Bonsai addresses only: the other post-quantum coins are found, no Bonsai
/// key may sign, and the Bonsai rows of an earlier server stay. Also in the re-read.
#[tokio::test]
async fn a_server_without_bonsai_serves_the_rest() {
    for recheck in [false, true] {
        let (mut w, dir) = unsynced();
        let (slh, bonsai) = (pay_pq(&w, 1, 2 * YEC), pay_bonsai(&w, 0, 3 * YEC));
        let chain: Shared = Arc::new(Mutex::new(Chain {
            tip: 100,
            index: 100,
            states: true,
            no_bonsai: true,
            txs: vec![(95, slh.clone()), (96, bonsai.clone())],
            _dir: dir,
            ..Default::default()
        }));
        let mut c = serve(chain.clone()).await;
        let r = run(&mut w, &mut c).await;
        assert!(r.bonsai_unindexed && !r.pq_unindexed);
        assert_eq!(state(&w, &slh).0, 95);
        assert_eq!(w.balances().unwrap().yec_pq_zat, 2 * YEC);
        assert_eq!(counted(&w), None);

        chain.lock().unwrap().no_bonsai = false;
        assert!(!run(&mut w, &mut c).await.bonsai_unindexed);
        assert_eq!(counted(&w), Some(0));
        assert_eq!(w.balances().unwrap().yec_pq_zat, 5 * YEC);

        chain.lock().unwrap().no_bonsai = true;
        if recheck {
            w.store.set_meta("history_recheck", "").unwrap();
        }
        let r = run(&mut w, &mut c).await;
        assert!(r.bonsai_unindexed && !r.history_unchecked);
        assert_eq!(state(&w, &bonsai).0, 96, "its row stays confirmed");

        // nor is a spend given up as expired that this server would not show
        let mut spend = spend_bonsai(&w, &bonsai);
        spend.expiry_height = 105;
        broadcast(&w, &spend, &bonsai, -30_000);
        at(&chain, 120, 120);
        assert!(run(&mut w, &mut c).await.bonsai_unindexed);
        assert!(state(&w, &spend).1 && state(&w, &spend).2 != "expired");
        chain.lock().unwrap().no_bonsai = false;
        for tip in [121, 122] {
            at(&chain, tip, tip);
            run(&mut w, &mut c).await;
        }
        assert_eq!(state(&w, &spend).2, "expired");

        // what was paid while the server refused is made up for, however long ago
        let late = pay_bonsai(&w, 2, 7 * YEC);
        chain.lock().unwrap().txs.push((124, late.clone()));
        chain.lock().unwrap().no_bonsai = true;
        for tip in [130, 160] {
            at(&chain, tip, tip);
            run(&mut w, &mut c).await;
            assert!(row(&w, &late).is_none());
        }
        chain.lock().unwrap().no_bonsai = false;
        at(&chain, 161, 161);
        run(&mut w, &mut c).await;
        assert_eq!(state(&w, &late).0, 124);
    }
}

/// A server that shows the history of a Bonsai address and refuses it in the list of coins: the
/// sync goes on without the Bonsai coins and says so, as after a refusal of the history.
#[tokio::test]
async fn a_bonsai_refusal_in_the_list_of_coins_is_said_and_not_an_error() {
    let (mut w, dir) = unsynced();
    let (slh, bonsai) = (pay_pq(&w, 1, 2 * YEC), pay_bonsai(&w, 0, 3 * YEC));
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        states: true,
        no_bonsai_coins: true,
        txs: vec![(95, slh), (96, bonsai)],
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    let r = sync::sync(&mut w, &mut c, None).await;
    let r = r.expect("a refusal of Bonsai coins is no failure of the sync");
    assert!(r.bonsai_unindexed && !r.pq_unindexed);
    assert_eq!(w.balances().unwrap().yec_pq_zat, 2 * YEC);
    chain.lock().unwrap().no_bonsai_coins = false;
    assert!(!run(&mut w, &mut c).await.bonsai_unindexed);
    assert_eq!(w.balances().unwrap().yec_pq_zat, 5 * YEC);
}

/// The two lists of post-quantum coins are two answers: a coin the wallet knows from a block that
/// the list of Bonsai coins has not read stays, though the other list is level. And the other way.
#[tokio::test]
async fn the_lists_of_pq_coins_cover_what_the_lower_of_them_read() {
    for behind in ["bonsai coins", "pq coins"] {
        let (mut w, dir) = unsynced();
        let (slh, bonsai) = (pay_pq(&w, 1, 2 * YEC), pay_bonsai(&w, 0, 3 * YEC));
        let chain: Shared = Arc::new(Mutex::new(Chain {
            tip: 100,
            index: 100,
            states: true,
            txs: vec![(95, slh), (96, bonsai)],
            _dir: dir,
            ..Default::default()
        }));
        let mut c = serve(chain.clone()).await;
        run(&mut w, &mut c).await;
        assert_eq!(w.balances().unwrap().yec_pq_zat, 5 * YEC);
        {
            let mut c = chain.lock().unwrap();
            c.behind.insert(behind.into(), 90);
            if behind == "pq coins" {
                // only the other list: the Bonsai one is level
                c.behind.insert("bonsai coins".into(), 101);
            }
            (c.tip, c.index) = (101, 101);
        }
        run(&mut w, &mut c).await;
        assert_eq!(w.balances().unwrap().yec_pq_zat, 5 * YEC, "{behind}");
        assert_eq!(bonsai_coins(&w).len(), 1, "{behind}");
    }
}

/// After a server that refused every post-quantum address, the Bonsai addresses are read from the
/// birthday again: a signature another copy of the phrase made in the meantime is counted, however
/// long ago, and not left to the full re-read of the history, which may fail and then waits.
#[tokio::test]
async fn bonsai_is_read_from_the_birthday_after_a_refusal_of_all() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let spend = spend_bonsai(&other, &coin);
    let (mut w, dir) = unsynced();
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        states: true,
        txs: vec![(20, coin.clone())],
        _dir: dir,
        ..Default::default()
    }));
    let mut c = serve(chain.clone()).await;
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(0));
    chain.lock().unwrap().txs.push((104, spend.clone()));
    chain.lock().unwrap().no_pq = true;
    for tip in [110, 140] {
        at(&chain, tip, tip);
        assert!(run(&mut w, &mut c).await.pq_unindexed);
        assert_eq!(counted(&w), Some(0));
    }
    chain.lock().unwrap().no_pq = false;
    let wait = format!("1:{}", i64::MAX / 2);
    w.store.set_meta("history_recheck_wait", &wait).unwrap();
    at(&chain, 141, 141);
    let r = run(&mut w, &mut c).await;
    assert!(!r.pq_unindexed && !r.bonsai_unindexed && r.history_unchecked);
    assert_eq!(counted(&w), Some(1));
    assert_eq!(state(&w, &spend).0, 104);
}

/// A wallet file from a build that did not look up Bonsai addresses: their history is read from the
/// birthday once, and not again without a spend.
#[tokio::test]
async fn an_older_file_reads_the_bonsai_history_once() {
    let (other, _dir) = unsynced();
    let id = other.bonsai_key_id(0).unwrap();
    other.start_bonsai_counter(&id, &[]).unwrap();
    let coin = pay_bonsai(&other, 0, 5 * YEC);
    let spend = spend_bonsai(&other, &coin);
    let (mut w, mut c, chain) = wallet(100, true).await;
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let file = rusqlite::Connection::open(path).unwrap();
    file.execute("DELETE FROM pq_sig_counters", []).unwrap();
    drop(file);
    chain.lock().unwrap().txs = vec![(20, coin), (21, spend.clone())];
    at(&chain, 101, 101);
    run(&mut w, &mut c).await;
    assert_eq!(counted(&w), Some(1));
    assert_eq!(state(&w, &spend).0, 21);
    chain.lock().unwrap().ranges.clear();
    run(&mut w, &mut c).await;
    let asked = chain.lock().unwrap().ranges.clone();
    assert!(asked.iter().all(|(from, _)| *from > 21), "{asked:?}");
}
