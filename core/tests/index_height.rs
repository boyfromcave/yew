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
use yew_core::store::{HistoryRow, IntentState, MintKind, MintRow, MintState, VaultRow};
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
    /// Blocks from this height on are not the real chain's.
    unreal: Option<u64>,
    /// Blocks from this height on are not served, with this gRPC status.
    refuse_block: Option<(u64, u32)>,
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
    /// The height that service says it is at (0 = it does not), and the vaults it has then.
    node: u64,
    vaults: Vec<rpc::YedVault>,
    price: i64,
    /// The height `GetYellowbackInfo` states (0: none).
    info_height: u64,
    /// What a sent transaction is answered: an error code (0 = taken) or a gRPC status.
    send: Option<Result<i32, u32>>,
    /// What a dry run is answered (its verdict, "" = "ok", or a gRPC status), and what it was given.
    dry: Option<Result<&'static str, u32>>,
    dry_raw: Vec<u8>,
    /// The node finds the scripts invalid, signed or not; it has no input in a block.
    dry_invalid: bool,
    dry_unknown: bool,
    /// The cents it finds burned, and the Yellowback fee it reports.
    dry_burned: i64,
    dry_fee: i64,
    /// Ready messages of the history of an address, before `txs`.
    bulk: HashMap<String, Vec<Vec<u8>>>,
    /// What each answer waits (a phone's round trip).
    latency: Duration,
    /// Height, transaction.
    txs: Vec<(u64, Transaction)>,
    /// In no block, but `GetTransaction` answers them (height 0): the node's mempool.
    mem: Vec<Transaction>,
    /// The blocks from a height on have another hash: the chain was reorganised there.
    salts: BTreeMap<u64, u8>,
    /// What every `GetTransaction` is answered: a gRPC status and its message.
    get_tx: Option<(u32, &'static str)>,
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
        // Not a stop: the origin of a coin is asked again later, and the coin is held until then;
        // without a block nothing counts as read.
        let aside = ["GetTransaction", "GetBlock"].contains(&method);
        self.requests += usize::from(self.stop == 0 || !aside);
        if self.stop != 0 && self.requests > self.stop && !aside {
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
            "GetBlock" if !self.refuses => {
                let height = rpc::BlockId::decode(body).unwrap().height;
                if height > self.tip {
                    return Err(11);
                }
                if let Some((_, code)) = self.refuse_block.filter(|(h, _)| height >= *h) {
                    return Err(code);
                }
                let mut hash = [7u8; 32];
                hash[..8].copy_from_slice(&height.to_le_bytes());
                hash[8] = u8::from(self.unreal.is_some_and(|h| height >= h));
                hash[9] = self.salts.range(..=height).next_back().map_or(0, |s| *s.1);
                Ok(vec![rpc::CompactBlock {
                    height,
                    hash: hash.to_vec(),
                    ..Default::default()
                }
                .encode_to_vec()])
            }
            "GetTransaction" => {
                let f = rpc::TxFilter::decode(body).unwrap();
                if let Some((code, _)) = self.get_tx {
                    return Err(code);
                }
                let of = |t: &&Transaction| t.txid().unwrap()[..] == f.hash[..];
                if let Some(t) = self.mem.iter().find(of) {
                    return Ok(vec![Chain::raw(0, t)]);
                }
                self.txs
                    .iter()
                    .find(|(_, t)| t.txid().unwrap()[..] == f.hash[..])
                    .map(|(h, t)| vec![Chain::raw(*h, t)])
                    .ok_or(5)
            }
            "GetTaddressTxids" | "GetAddressUtxos" | "GetBlock" if self.refuses => Err(14),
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
            "GetVault" if self.vault.is_some() => {
                Ok(vec![self.vault.as_ref().unwrap().encode_to_vec()])
            }
            "GetVault" => {
                let id = rpc::YedTxid::decode(body).unwrap().txid;
                let v = self.vaults.iter().find(|v| v.txid == id).ok_or(9u32)?;
                Ok(vec![v.encode_to_vec()])
            }
            "ListVaultOutputs" => Ok((self.vaults.iter())
                .map(|v| {
                    rpc::VaultOutput {
                        txid: v.txid.clone(),
                        height: v.mint_height,
                        owner: format!("{:02x}{}", v.owner_scheme, v.owner_hash),
                        ..Default::default()
                    }
                    .encode_to_vec()
                })
                .collect()),
            "GetYellowbackInfo" if self.node != 0 => Ok(vec![rpc::YellowbackInfo {
                height: self.info_height as i64,
                ..node_info()
            }
            .encode_to_vec()]),
            "GetFeePayee" => Ok(vec![rpc::YedPayee::default().encode_to_vec()]),
            "GetChainInfo" if self.node != 0 => Ok(vec![rpc::YedChainInfo {
                block_height: self.node,
                consensus_branch_id: "19bd2d2f".into(),
                next_block_branch_id: "19bd2d2f".into(),
                ..Default::default()
            }
            .encode_to_vec()]),
            "SendTransaction" if self.send.is_some() => {
                let error_code = self.send.unwrap()?;
                Ok(vec![rpc::SendResponse {
                    error_code,
                    error_message: String::from(if error_code == 0 { "" } else { "no" }),
                }
                .encode_to_vec()])
            }
            "ValidateRawTransaction" => {
                self.dry_raw = rpc::RawTransaction::decode(body).unwrap().data;
                let t = Transaction::parse(&self.dry_raw).unwrap().0;
                Ok(vec![rpc::YedValidation {
                    // as both node lines: an input that is unknown or not signed is not valid
                    valid: !self.dry_invalid
                        && !self.dry_unknown
                        && t.vin.iter().all(|i| !i.script_sig.is_empty()),
                    unconfirmed_inputs: (t.vin.iter())
                        .filter(|_| self.dry_unknown)
                        .map(|i| rpc::YedOutpoint {
                            txid: yew_core::tx::txid_hex(&i.prevout.txid),
                            vout: i.prevout.n,
                        })
                        .collect(),
                    verdict: self.dry.unwrap_or(Ok("ok"))?.into(),
                    burned: self.dry_burned,
                    fee_zat: self.dry_fee,
                    block_valid: true,
                    mempool_expiry_ok: true,
                    ..Default::default()
                }
                .encode_to_vec()])
            }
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

/// `yed_getinfo` on regtest, with the attestor set `75…`.
fn node_info() -> rpc::YellowbackInfo {
    use yew_core::params as p;
    let n = Network::Regtest;
    let early: Vec<i64> = (n.term_classes().iter())
        .map(|c| c.early_redeem_fee_bps)
        .collect();
    rpc::YellowbackInfo {
        params: Some(rpc::YellowbackParams {
            attestor_set_id: "75".repeat(32),
            claim_delay: n.claim_delay(),
            grace: n.grace() as i64,
            ref_window: p::REF_WINDOW as i64,
            token_value_zat: p::TOKEN_VALUE,
            max_mint_cents: n.max_mint_cents() as i64,
            claim_threshold_bps: p::CLAIM_THRESHOLD_BPS,
            early_redeem_fee_bps: early.clone(),
            sigma_mult_max_bps: p::SIGMA_MULT_MAX_BPS,
            in_term_claims: true,
            attest: Some(rpc::YellowbackAttestParams {
                attest_fee_bps: n.attest_fee_bps(),
                residual_min_zat: p::RESIDUAL_MIN_ZAT,
                mint_payload_version: 4,
                ..Default::default()
            }),
            pq: Some(rpc::YellowbackPqParams {
                schemes: vec![1],
                falcon_active: false,
                falcon_height: -1,
                fee_rate_zat_per_kb: 100,
            }),
            supply_cap: Some(rpc::YellowbackSupplyCap {
                max_vault_share_bps: p::MAX_VAULT_SHARE_BPS,
                vault_share_floor_cents: p::VAULT_SHARE_FLOOR_CENTS,
                ..Default::default()
            }),
            classes: (n.term_classes().iter())
                .map(|c| rpc::YellowbackClassParams {
                    base_ratio_bps: c.base_ratio_bps,
                    class: c.letter.into(),
                    max_blocks: c.max_blocks as i64,
                    min_blocks: c.min_blocks as i64,
                    early_redeem_fee_bps: c.early_redeem_fee_bps,
                })
                .collect(),
            fees: Some(rpc::YellowbackFeeParams {
                early_redeem_fee_bps: early,
                protocol: Some(rpc::YellowbackProtocolFee {
                    attest_fee_bps: n.attest_fee_bps(),
                    bands: (p::PROTOCOL_FEE_BANDS.iter())
                        .map(|(u, b)| rpc::YellowbackFeeBand {
                            upto_cents: *u as i64,
                            bps: *b,
                        })
                        .collect(),
                    floor_cents: p::PROTOCOL_FEE_FLOOR_CENTS,
                    price_source: "pMint".into(),
                }),
                network: Some(rpc::YellowbackNetworkFee {
                    price_source: "fallback".into(),
                    plain: Some(rpc::YellowbackNetworkRate {
                        usd_per_kb_micro: 20_000,
                        zat_per_kb: 100,
                        ..Default::default()
                    }),
                    yellowback: Some(rpc::YellowbackNetworkRate {
                        usd_per_kb_micro: 50_000,
                        zat_per_kb: 100,
                        max_tx_fee_usd_micro: 2_000_000,
                        max_tx_fee_ceiling_zat: 1_000_000_000,
                        max_tx_fee_zat: 10_000_000,
                    }),
                    floor_zat_per_kb: 5_000,
                    fallback_zat_per_kb: 100,
                    flat_zat: 1_000,
                    max_tx_fee_zat: 10_000_000,
                    ..Default::default()
                }),
            }),
            ..Default::default()
        }),
        rpcversion: yew_core::net::yellowback::KNOWN_RPCVERSION,
        enabled: true,
        ..Default::default()
    }
}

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
                        let (answer, index, states, latency, cut, number, said) = {
                            let mut c = chain.lock().unwrap();
                            let a = c.answer(&method, &body[5..]);
                            if let Ok(m) = &a {
                                c.bytes += m.iter().map(|x| x.len() + 5).sum::<usize>();
                            }
                            let states = c.says && method.contains("ddress");
                            let aside = ["GetTransaction", "GetBlock"].contains(&&method[..]);
                            let cut = c.stop != 0 && c.requests == c.stop && !aside;
                            let said = c.get_tx.filter(|_| method == "GetTransaction");
                            (a, c.read, states, c.latency, cut, c.requests, said)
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
                                if code == 9 {
                                    let what = "vault-not-found".parse().unwrap();
                                    trailers.insert("grpc-message", what);
                                }
                                if let Some((_, text)) = said {
                                    trailers.insert("grpc-message", text.parse().unwrap());
                                }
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
    // the own payment is pending again and keeps its coin
    assert_eq!(w.store.pending_txs().unwrap().len(), 1);
    assert_eq!(yec(&w), 2 * YEC);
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
    // mined: the lock stays with the record until block 104 is 100 deep
    let kept = |w: &Wallet| {
        (
            w.store.mined_txs().unwrap().len(),
            w.store.locks().unwrap().len(),
        )
    };
    assert_eq!(kept(&w), (1, 1));
    at(&chain, 203, 203);
    run(&mut w, &mut c).await;
    assert_eq!(kept(&w), (1, 1));
    at(&chain, 204, 204);
    run(&mut w, &mut c).await;
    assert_eq!(kept(&w), (0, 0));
    assert_eq!(yec(&w), YEC / 2);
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
    for tip in [115, 125, 131, 140, 141, 5_000] {
        false_tip(tip).await;
    }
}

async fn false_tip(tip: u64) {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let t = pay(&w, 0, YEC, &[]);
    chain.lock().unwrap().unreal = Some(101);
    at(&chain, tip, tip);
    run(&mut w, &mut c).await;
    chain.lock().unwrap().unreal = None;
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
        // the mined ones keep their locks until block 104 is 100 deep
        at(&chain, 204, 204);
        run(&mut w, &mut c).await;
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
    w.store.set_meta("history_read_block", "").unwrap();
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

fn sql(chain: &Shared, what: &str) {
    let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
    let file = rusqlite::Connection::open(path).unwrap();
    file.execute_batch(what).unwrap();
}

/// The next sync goes on from the last block that this server has too: a chain that did not change
/// is not read from the birthday again, nor counted as read without its block, and what an older
/// build counted as read in between is read again.
#[tokio::test]
async fn where_the_next_sync_goes_on() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let from = |chain: &Shared| chain.lock().unwrap().ranges.last().unwrap().0;
    at(&chain, 120, 120);
    run(&mut w, &mut c).await;
    assert_eq!(from(&chain), 91);
    chain.lock().unwrap().refuses = true;
    sync::sync(&mut w, &mut c, None).await.unwrap_err();
    assert_eq!(scanned(&w), 120, "a server that does not answer");
    chain.lock().unwrap().refuses = false;
    chain.lock().unwrap().refuse_block = Some((1, 14));
    sync::sync(&mut w, &mut c, None).await.unwrap_err();
    assert_eq!(from(&chain), 91, "a failed connection costs no full read");
    chain.lock().unwrap().refuse_block = Some((1, 11));
    at(&chain, 122, 122);
    {
        let mut c = chain.lock().unwrap();
        (c.requests, c.stop) = (0, 4);
    }
    sync::sync(&mut w, &mut c, None).await.unwrap_err();
    chain.lock().unwrap().stop = 0;
    assert_eq!(from(&chain), 5);
    assert_eq!(scanned(&w), 120, "a server in trouble for a moment");
    run(&mut w, &mut c).await;
    assert_eq!(
        (from(&chain), scanned(&w)),
        (5, 0),
        "not known to be the same"
    );
    chain.lock().unwrap().refuse_block = None;
    run(&mut w, &mut c).await;
    assert_eq!((from(&chain), scanned(&w)), (5, 122));
    w.store.set_meta("scanned_height", "140").unwrap();
    at(&chain, 141, 141);
    run(&mut w, &mut c).await;
    assert_eq!((from(&chain), scanned(&w)), (113, 141));
    // the block was there at the start of a sync, and not at its end
    chain.lock().unwrap().unreal = Some(142);
    at(&chain, 170, 170);
    chain.lock().unwrap().refuse_block = Some((160, 11));
    let r = run(&mut w, &mut c).await;
    assert_eq!((from(&chain), scanned(&w), r.scanned), (132, 141, 141));
}

/// A payment does not expire on the server's word alone: not before the time its blocks take has
/// passed three times on this device's clock, whatever the tip. Its coin is not offered until then.
#[tokio::test]
async fn an_expiry_takes_its_time() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    let ago = |secs: i64| {
        sql(
            &chain,
            &format!("UPDATE pending_since SET secs = strftime('%s','now') - {secs}"),
        )
    };
    let waits = |w: &Wallet| {
        assert!(state(w, &t).1, "pending");
        assert_eq!((yec(w), w.store.locks().unwrap().len()), (0, 1));
    };
    // The false tip, near and far, at once and later.
    chain.lock().unwrap().unreal = Some(103);
    for (tip, secs) in [(143, 0), (5_000, 0), (5_001, 8_900)] {
        at(&chain, tip, tip);
        ago(secs);
        run(&mut w, &mut c).await;
        waits(&w);
    }
    // The time alone does not do it either.
    chain.lock().unwrap().unreal = None;
    at(&chain, 141, 141);
    ago(9_000);
    run(&mut w, &mut c).await;
    waits(&w);
    // Sent by an older build, or before the clock was set back: counted from now on.
    at(&chain, 150, 150);
    for change in [
        "DELETE FROM pending_since",
        "UPDATE pending_since SET secs = secs + 100000000",
    ] {
        sql(&chain, change);
        run(&mut w, &mut c).await;
        waits(&w);
        let age = w
            .store
            .pending_age(&t.txid().unwrap(), i64::MAX / 2)
            .unwrap();
        let now = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs() as i64;
        assert!((0..60).contains(&(now - (i64::MAX / 2 - age))), "{change}");
        ago(8_900);
        run(&mut w, &mut c).await;
        waits(&w);
    }
    ago(9_000);
    run(&mut w, &mut c).await;
    assert_eq!(state(&w, &t).2, "expired");
    assert_eq!((yec(&w), w.store.locks().unwrap().len()), (5 * YEC, 0));
}

/// A payment that is only in a block that was replaced: the node answers it from its index, at
/// height -1. It expires.
#[tokio::test]
async fn a_payment_in_a_replaced_block() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    // in the mempool of a node that is late to drop it: it stays
    for (height, label) in [(0, ""), (u64::MAX, "expired")] {
        chain.lock().unwrap().txs = vec![(101, coin.clone()), (height, t.clone())];
        at(&chain, 150, 150);
        run(&mut w, &mut c).await;
        assert_eq!(state(&w, &t).1, height == 0, "{height}");
        assert!(state(&w, &t).2.ends_with(label), "{height}");
    }
    assert_eq!((yec(&w), w.store.locks().unwrap().len()), (5 * YEC, 0));
}

/// A server that refuses a payment or its dry run, or fails on it, has the payment and may pass it
/// on. The payment and its locks stay, and end as those of any other payment do.
#[tokio::test]
async fn a_refused_payment_is_held() {
    let (ok, bad) = (Some(Ok("ok")), Some(Ok("change-floor")));
    for way in ["yec", "yed", "private"] {
        // the dry run's answer (None: a server without one), the send's
        for (dry, send, mined) in [
            (ok, Ok(-26), true),
            (ok, Ok(-26), false),
            (ok, Err(4), false),
            (None, Err(3), false),
            (None, Err(8), true),
            (bad, Ok(0), true),
            (bad, Ok(0), false),
            (Some(Err(4)), Ok(0), false),
        ] {
            if way != "yed" || dry.is_some() {
                refused(way, dry, send, mined).await;
            }
        }
    }
}

async fn refused(
    way: &str,
    dry: Option<Result<&'static str, u32>>,
    send: Result<i32, u32>,
    mined: bool,
) {
    use yew_core::build::{yec_move, yec_send, yed_transfer};
    use yew_core::gate::Validator;
    const BRANCH: u32 = 0x19bd_2d2f;
    let case = format!("{way}, dry run {dry:?}, send {send:?}, mined {mined}");
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coins = [0, 1, 2, 3].map(|i| (101, pay(&w, i, 5 * YEC, &[])));
    chain.lock().unwrap().txs = coins.to_vec();
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let all = yec(&w);
    {
        let mut c = chain.lock().unwrap();
        (c.send, c.dry, c.node) = (Some(send), dry, 102);
        c.methods.clear();
    }
    let yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone())).await;
    let mut v = match dry {
        Some(_) => Validator::Remote(yb.unwrap()),
        None => Validator::Absent,
    };
    let (e, inputs) = match way {
        "yec" => {
            let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[7; 20]);
            let p = yec_send::build_yec_send(&w, &to, YEC, false, true, 102, BRANCH).unwrap();
            let r = yec_send::broadcast(&w, &mut c, &mut v, &p).await;
            (r.unwrap_err(), p.inputs)
        }
        "yed" => {
            w.store.upsert_utxo(&a_token(&w)).unwrap();
            let to = yew_core::keys::encode_yellowback(Network::Regtest, &[7; 20]);
            let p = yed_transfer::build_yed_transfer(&w, &[(to, 200)], 102, BRANCH).unwrap();
            let r = yed_transfer::broadcast(&w, &mut c, &mut v, &p, None).await;
            (r.unwrap_err(), [p.yed_inputs, p.yec_inputs].concat())
        }
        _ => {
            let params = std::env::var("YEW_SAPLING_PARAMS").unwrap_or_else(|_| {
                let home = std::env::var("HOME").unwrap();
                match cfg!(target_os = "macos") {
                    true => format!("{home}/Library/Application Support/ZcashParams"),
                    false => format!("{home}/.zcash-params"),
                }
            });
            let words = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
            let to =
                yew_core::shielded_keys::SaplingAccount::from_mnemonic(words, "", Network::Regtest);
            let to = to.unwrap().default_address().1;
            let p = yec_move::plan_shield_to(&w, &to, None, YEC, true, 102).unwrap();
            let params = params.as_ref();
            let r = yec_move::confirm_shield(&mut w, &mut c, &mut v, &p, params).await;
            (r.err().unwrap(), p.inputs)
        }
    };
    let (e, pending) = (e.to_string(), w.store.pending_txs().unwrap());
    assert_eq!(pending.len(), 1, "{case}: {e}");
    assert!(e.contains("A server may have this payment"), "{case}: {e}");
    let (txid, raw, expiry) = &pending[0];
    assert!(e.contains(&yew_core::tx::txid_hex(txid)), "{case}: {e}");
    assert!(e.contains(&format!("after block {expiry}")), "{case}: {e}");
    let sent = (chain.lock().unwrap().methods.iter()).any(|m| m == "SendTransaction");
    let passed = dry.is_none_or(|d| d == Ok("ok"));
    assert_eq!(sent, passed, "{case}: sent after a dry run that failed");
    let held = |w: &Wallet| {
        let locks = w.store.locks().unwrap();
        let row = w.store.history_row(txid).unwrap();
        !inputs.is_empty()
            && (inputs.iter()).all(|i| locks.iter().any(|l| l.outpoint == i.outpoint))
            && row.is_some_and(|r| r.pending)
    };
    assert!(held(&w), "{case}: at once");
    // the stand-in cannot serve a transaction with a private part
    if mined && way == "private" {
        return;
    }
    // it was passed on all the same
    if mined {
        let t = Transaction::parse(raw).unwrap().0;
        chain.lock().unwrap().txs.push((104, t));
    }
    at(&chain, 150, 150);
    run(&mut w, &mut c).await;
    if mined {
        let r = w.store.history_row(txid).unwrap().unwrap();
        assert_eq!((r.height, r.pending), (104, false), "{case}");
        return;
    }
    assert!(held(&w), "{case}: before its time");
    sql(&chain, "UPDATE pending_since SET secs = secs - 9100");
    run(&mut w, &mut c).await;
    assert!(!held(&w), "{case}: after its time");
    assert_eq!(
        (yec(&w), w.store.locks().unwrap().len()),
        (all, 0),
        "{case}"
    );
}

/// An own payment that was seen in a block keeps its record and its locks while that block can be
/// replaced. When the block is gone, or the server only stops showing the payment, it is pending
/// again with the expiry and the locks it had, and ends as any pending payment does.
#[tokio::test]
async fn a_mined_payment_whose_block_is_replaced() {
    for way in ["yec", "yed"] {
        for replaced in [true, false] {
            for again in [true, false] {
                mined_and_not(way, replaced, again).await;
            }
        }
    }
}

async fn mined_and_not(way: &str, replaced: bool, again: bool) {
    use yew_core::build::{yec_send, yed_transfer};
    use yew_core::gate::Validator;
    const BRANCH: u32 = 0x19bd_2d2f;
    let case = format!("{way}, replaced {replaced}, mined again {again}");
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coins = [0, 1, 2, 3].map(|i| (101, pay(&w, i, 5 * YEC, &[])));
    chain.lock().unwrap().txs = coins.to_vec();
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let all = yec(&w);
    chain.lock().unwrap().send = Some(Ok(0));
    let mut v = Validator::Absent;
    let (raw, inputs) = if way == "yec" {
        let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[7; 20]);
        let p = yec_send::build_yec_send(&w, &to, YEC, false, true, 102, BRANCH).unwrap();
        yec_send::broadcast(&w, &mut c, &mut v, &p).await.unwrap();
        (p.raw, p.inputs)
    } else {
        w.store.upsert_utxo(&a_token(&w)).unwrap();
        let to = yew_core::keys::encode_yellowback(Network::Regtest, &[7; 20]);
        let p = yed_transfer::build_yed_transfer(&w, &[(to, 200)], 102, BRANCH).unwrap();
        chain.lock().unwrap().node = 102;
        let yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone())).await;
        let mut v = Validator::Remote(yb.unwrap());
        (yed_transfer::broadcast(&w, &mut c, &mut v, &p, None).await).unwrap();
        (p.raw, [p.yed_inputs, p.yec_inputs].concat())
    };
    let t = Transaction::parse(&raw).unwrap().0;
    let txid = t.txid().unwrap();
    let spent: i64 = (inputs.iter().filter(|u| u.cents == 0))
        .map(|u| u.value)
        .sum();
    let (record, locks) = (w.store.pending_txs().unwrap(), w.store.locks().unwrap());
    assert_eq!((record.len(), locks.len()), (1, inputs.len()), "{case}");
    let since = |chain: &Shared| -> i64 {
        let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
        let file = rusqlite::Connection::open(path).unwrap();
        let q = "SELECT secs FROM pending_since";
        file.query_row(q, [], |r| r.get(0)).unwrap()
    };
    let sent_at = since(&chain);
    // its coins are held, whatever the record says of it
    let held = |w: &Wallet, what: &str, most: i64| {
        let free = w.spendable_utxos().unwrap();
        let offered = (inputs.iter()).any(|i| free.iter().any(|u| u.outpoint == i.outpoint));
        assert!(!offered, "{case}, {what}: a coin of it is offered");
        assert_eq!(w.store.locks().unwrap(), locks, "{case}, {what}");
        assert!(yec(w) <= most, "{case}, {what}: {}", yec(w));
    };
    let pending = |w: &Wallet, what: &str| {
        // without the coins it spends
        held(w, what, all - spent);
        assert_eq!(w.store.pending_txs().unwrap(), record, "{case}, {what}");
        assert!(w.store.mined_txs().unwrap().is_empty(), "{case}, {what}");
        assert!(state(w, &t).1, "{case}, {what}");
    };
    let mined = |w: &Wallet, height: u64, what: &str| {
        held(w, what, all);
        assert!(w.store.pending_txs().unwrap().is_empty(), "{case}, {what}");
        let kept = vec![(txid, record[0].2, height)];
        assert_eq!(w.store.mined_txs().unwrap(), kept, "{case}, {what}");
        assert_eq!(state(w, &t).0, height, "{case}, {what}");
    };
    pending(&w, "sent");
    chain.lock().unwrap().txs.push((104, t.clone()));
    at(&chain, 104, 104);
    run(&mut w, &mut c).await;
    mined(&w, 104, "in block 104");
    // block 104 is replaced and the payment is in the mempool again; or the server leaves it out
    {
        let mut c = chain.lock().unwrap();
        c.txs.pop();
        c.mem.push(t.clone());
        if replaced {
            c.salts.insert(104, 1);
        }
    }
    at(&chain, 105, 105);
    run(&mut w, &mut c).await;
    pending(&w, "block 104 gone");
    assert_eq!(since(&chain), sent_at, "{case}: the send time");
    if again {
        {
            let mut c = chain.lock().unwrap();
            c.mem.clear();
            c.txs.push((106, t.clone()));
        }
        at(&chain, 110, 110);
        run(&mut w, &mut c).await;
        mined(&w, 106, "in block 106");
        // its time is over, but its block is not deep enough
        sql(&chain, "UPDATE pending_since SET secs = secs - 9100");
        at(&chain, 205, 205);
        run(&mut w, &mut c).await;
        mined(&w, 106, "99 blocks on it");
        // deep enough, but its time is not over: a height is the server's word
        sql(&chain, "UPDATE pending_since SET secs = secs + 9100");
        at(&chain, 206, 206);
        run(&mut w, &mut c).await;
        mined(&w, 106, "before its time");
        sql(&chain, "UPDATE pending_since SET secs = secs - 9100");
        run(&mut w, &mut c).await;
        assert!(w.store.mined_txs().unwrap().is_empty(), "{case}: buried");
        assert!(w.store.locks().unwrap().is_empty(), "{case}: buried");
        let row = state(&w, &t);
        assert_eq!((row.0, row.1), (106, false), "{case}");
        return;
    }
    // never mined: it ends by the rule of a pending payment
    chain.lock().unwrap().mem.clear();
    at(&chain, 160, 160);
    run(&mut w, &mut c).await;
    pending(&w, "before its time");
    sql(&chain, "UPDATE pending_since SET secs = secs - 9100");
    run(&mut w, &mut c).await;
    assert_eq!(state(&w, &t).2, "expired", "{case}");
    let left = (
        w.store.pending_txs().unwrap().len(),
        w.store.locks().unwrap(),
    );
    assert_eq!(left, (0, vec![]), "{case}");
    if way == "yec" {
        assert_eq!(yec(&w), all, "{case}");
    }
}

/// The record of a mined payment goes back with its row, in the same write: a sync that stops right
/// after it leaves both. The payment's block is gone, or the server lists it in no block.
#[tokio::test]
async fn a_row_and_its_record_go_back_together() {
    for listed in [false, true] {
        let (mut w, mut c, chain, t) = mined(104).await;
        {
            let mut c = chain.lock().unwrap();
            c.txs.pop();
            c.salts.insert(104, 1);
            if listed {
                let address = w.addresses().unwrap()[1].address_s.clone();
                c.bulk.insert(address, vec![Chain::raw(u64::MAX, &t)]);
            }
        }
        at(&chain, 105, 105);
        for stop in 1.. {
            {
                let mut c = chain.lock().unwrap();
                (c.requests, c.stop) = (0, stop);
            }
            let done = sync::sync(&mut w, &mut c, None).await.is_ok();
            let pending = state(&w, &t).1;
            let records = (
                w.store.pending_txs().unwrap().len(),
                w.store.mined_txs().unwrap().len(),
            );
            let case = format!("listed {listed}, stop {stop}, pending {pending}");
            assert_eq!(records, if pending { (1, 0) } else { (0, 1) }, "{case}");
            assert_eq!(w.store.locks().unwrap().len(), 1, "{case}");
            assert!(!done, "{case}: no stop came after the row was set back");
            if pending {
                break;
            }
        }
    }
}

/// An older build sets a row back to pending and does not know the record: this build puts the
/// record back, and the payment ends as any pending one does.
#[tokio::test]
async fn a_row_set_back_by_an_older_build() {
    let (mut w, mut c, chain, t) = mined(104).await;
    let row = w.store.history_row(&t.txid().unwrap()).unwrap().unwrap();
    w.store
        .upsert_history(&HistoryRow {
            height: 0,
            pending: true,
            ..row
        })
        .unwrap();
    chain.lock().unwrap().txs.pop();
    at(&chain, 105, 105);
    run(&mut w, &mut c).await;
    assert!(w.store.mined_txs().unwrap().is_empty());
    let record = w.store.pending_txs().unwrap();
    assert_eq!((record.len(), record[0].2), (1, 142));
    assert_eq!(w.store.locks().unwrap().len(), 1);
    at(&chain, 150, 150);
    run(&mut w, &mut c).await;
    assert_eq!(state(&w, &t).2, "expired");
    assert_eq!((yec(&w), w.store.locks().unwrap().len()), (5 * YEC, 0));
}

/// A wallet whose payment (expiry 142) was seen in a block at `height`: one record, one lock.
async fn mined(height: u64) -> (Wallet, CompactClient, Shared, Transaction) {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    chain.lock().unwrap().txs.push((height, t.clone()));
    at(&chain, height, height);
    run(&mut w, &mut c).await;
    let kept = w.store.mined_txs().unwrap();
    assert_eq!(kept, [(t.txid().unwrap(), 142, height)]);
    assert_eq!(w.store.locks().unwrap().len(), 1);
    (w, c, chain, t)
}

/// Only a status code says that a server does not have a payment; a text that reads like it, or
/// holds the node's code somewhere, does not.
#[tokio::test]
async fn an_answer_that_reads_like_not_found() {
    let node = "-5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions.";
    for (answer, gone) in [
        (
            Some((14, "dial tcp: lookup ycashd-5.ycash.svc: no such host")),
            false,
        ),
        (Some((2, "lookup ycashd-5: no such host")), false),
        (
            Some((2, "No such mempool or blockchain transaction")),
            false,
        ),
        (Some((13, node)), false),
        (Some((14, node)), false),
        (Some((2, node)), true),
        (Some((5, "")), true),
    ] {
        let (mut w, mut c, chain) = wallet(100, true).await;
        let coin = pay(&w, 0, 5 * YEC, &[]);
        chain.lock().unwrap().txs = vec![(101, coin.clone())];
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
        t.expiry_height = 142;
        broadcast(&w, &t, &coin, -YEC);
        chain.lock().unwrap().get_tx = answer;
        at(&chain, 150, 150);
        run(&mut w, &mut c).await;
        let held = (state(&w, &t).1, w.store.locks().unwrap().len());
        assert_eq!(held, (!gone, usize::from(!gone)), "{answer:?}");
    }
}

/// Two previews of one coin: the confirm of the second is refused while the first payment has the
/// coin, and that payment keeps its lock and its expiry.
#[tokio::test]
async fn a_coin_in_two_previews() {
    use yew_core::build::yec_send;
    use yew_core::gate::Validator;
    const BRANCH: u32 = 0x19bd_2d2f;
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[7; 20]);
    let early = yec_send::build_yec_send(&w, &to, YEC, false, true, 102, BRANCH).unwrap();
    at(&chain, 130, 130);
    run(&mut w, &mut c).await;
    let late = yec_send::build_yec_send(&w, &to, 2 * YEC, false, true, 130, BRANCH).unwrap();
    assert!(late.expiry_height > early.expiry_height);
    chain.lock().unwrap().send = Some(Err(14));
    let mut v = Validator::Absent;
    (yec_send::broadcast(&w, &mut c, &mut v, &late).await).unwrap_err();
    let (record, locks) = (w.store.pending_txs().unwrap(), w.store.locks().unwrap());
    assert_eq!((record.len(), locks.len()), (1, 1));
    assert_eq!(locks[0].expiry_height, u64::from(late.expiry_height));
    let sends = |chain: &Shared| {
        let c = chain.lock().unwrap();
        c.methods.iter().filter(|m| *m == "SendTransaction").count()
    };
    let before = sends(&chain);
    let e = yec_send::broadcast(&w, &mut c, &mut v, &early).await;
    let e = e.unwrap_err().to_string();
    assert!(e.contains("another payment that is pending"), "{e}");
    assert!(e.contains(&yew_core::tx::txid_hex(&late.txid)), "{e}");
    assert_eq!(sends(&chain), before, "the second payment was sent");
    assert_eq!(w.store.pending_txs().unwrap(), record);
    assert_eq!(w.store.locks().unwrap(), locks);
    assert!(w.store.history_row(&early.txid).unwrap().is_none());
    // past the expiry of the one that was refused: the coin is still the first one's
    sql(&chain, "UPDATE pending_since SET secs = secs - 9100");
    at(&chain, 150, 150);
    run(&mut w, &mut c).await;
    assert_eq!(w.store.locks().unwrap(), locks);
    assert!(w.spendable_utxos().unwrap().is_empty());
    // the same payment again is not another one
    let e = yec_send::broadcast(&w, &mut c, &mut v, &late).await;
    assert!(e.unwrap_err().to_string().contains("status unknown"));
    assert_eq!(w.store.locks().unwrap(), locks);
}

const VAULT_BRANCH: u32 = 0x6d5b_7a31;

/// The validator of a server with a dry run (`dry`), or of one without.
async fn validator(chain: &Shared, dry: bool) -> yew_core::gate::Validator {
    use yew_core::gate::Validator;
    if !dry {
        return Validator::Absent;
    }
    let yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone())).await;
    Validator::Remote(yb.unwrap())
}

/// `inputs` are locked for the one payment that has a record, until `expiry`.
fn recorded(w: &Wallet, inputs: &[OutPoint], expiry: u32, case: &str) {
    let (record, locks) = (w.store.pending_txs().unwrap(), w.store.locks().unwrap());
    assert_eq!(record.len(), 1, "{case}");
    assert_eq!(record[0].2, u64::from(expiry), "{case}");
    let reason = format!("spent-by:{}", yew_core::tx::txid_hex(&record[0].0));
    assert!(!inputs.is_empty(), "{case}");
    for i in inputs {
        let lock = locks.iter().find(|l| l.outpoint == *i);
        let lock = lock.unwrap_or_else(|| panic!("{case}: an input is not locked"));
        assert_eq!(
            (&lock.reason, lock.expiry_height),
            (&reason, u64::from(expiry)),
            "{case}"
        );
    }
    let row = w.store.history_row(&record[0].0).unwrap();
    assert!(row.is_some_and(|r| r.pending), "{case}");
}

fn sent(chain: &Shared) -> bool {
    let c = chain.lock().unwrap();
    c.methods.iter().any(|m| m == "SendTransaction")
}

/// A send from a post-quantum address: recorded with its coins locked before the server has it,
/// whatever the server answers; a dry run that reports a Yellowback fee stops it.
#[tokio::test]
async fn a_post_quantum_send_at_the_server() {
    use yew_core::build::pq_send;
    // the dry run's verdict (None: a server without one) and fee, the send's answer
    for (dry, fee, send) in [
        (Some(Ok("ok")), 0, Ok(0)),
        (Some(Ok("ok")), 0, Err(4)),
        (Some(Ok("ok")), 7, Ok(0)),
        (Some(Ok("change-floor")), 0, Ok(0)),
        (None, 0, Ok(-26)),
    ] {
        let case = format!("dry run {dry:?}, fee {fee}, send {send:?}");
        let (mut w, mut c, chain) = wallet(100, true).await;
        chain.lock().unwrap().txs = vec![(101, pay_pq(&w, 0, 5 * YEC))];
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        {
            let mut c = chain.lock().unwrap();
            (c.send, c.dry, c.dry_fee, c.node) = (Some(send), dry, fee, 102);
            c.methods.clear();
        }
        let mut v = validator(&chain, dry.is_some()).await;
        let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[7; 20]);
        let from = pq_address(&w, 0);
        let p = pq_send::build_pq_send(&w, &from, &to, YEC, 102, VAULT_BRANCH).unwrap();
        let r = pq_send::broadcast(&w, &mut c, &mut v, &p, None).await;
        let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        let passes = dry.is_none_or(|d| d == Ok("ok")) && fee == 0;
        assert_eq!(r.is_ok(), passes && send == Ok(0), "{case}: {e}");
        assert_eq!(sent(&chain), passes, "{case}: {e}");
        assert_eq!(e.contains("Yellowback fee"), fee != 0, "{case}: {e}");
        let inputs: Vec<OutPoint> = p.inputs.iter().map(|u| u.outpoint).collect();
        recorded(&w, &inputs, p.expiry_height, &case);
    }
}

/// A mint's main transaction: its funding and its carrier are locked for it before the server has
/// it, whatever the server answers.
#[tokio::test]
async fn a_mint_at_the_server() {
    use yew_core::build::mint;
    use yew_core::coins::{Utxo, UtxoClass};
    for send in [Ok(0), Err(4), Ok(-26)] {
        let case = format!("send {send:?}");
        let (mut w, mut c, chain) = wallet(100, true).await;
        let a = w.addresses().unwrap();
        let row = MintRow {
            state: MintState::CarrierConfirmed,
            carrier_hash160: a[6].hash160,
            owner_hash160: a[0].hash160,
            owner: Some(w.pq_owner_id(a[0].index)),
            ..carrier([0; 32], 140)
        };
        let (_, redeem, _) = mint::carrier_of(&w, &row).unwrap();
        // the transaction that made the carrier
        let mut made = pay(&w, 7, 1, &[]);
        made.vout[0] = TxOut {
            value: yew_core::params::CARRIER_VALUE,
            script_pubkey: script::p2sh_of(&redeem),
        };
        let mut txs = [0, 1].map(|i| (101, pay(&w, i, 5 * YEC, &[]))).to_vec();
        txs.push((101, made.clone()));
        chain.lock().unwrap().txs = txs;
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let row = MintRow {
            carrier_txid: made.txid().unwrap(),
            ..row
        };
        let id = w.store.insert_mint(&row).unwrap();
        let carrier_out = out(&made);
        w.store
            .upsert_utxo(&Utxo {
                outpoint: carrier_out,
                address: String::new(),
                script: script::p2sh_of(&redeem),
                value: yew_core::params::CARRIER_VALUE,
                height: 101,
                class: UtxoClass::Carrier,
                cents: 0,
            })
            .unwrap();
        {
            let mut c = chain.lock().unwrap();
            (c.send, c.node, c.info_height) = (Some(send), 102, 102);
            c.methods.clear();
        }
        let mut v = validator(&chain, true).await;
        let r = mint::finish(&w, &mut c, &mut v, id, 102, VAULT_BRANCH, None).await;
        let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(r.is_ok(), send == Ok(0), "{case}: {e}");
        assert!(sent(&chain), "{case}: {e}");
        let record = w.store.pending_txs().unwrap();
        assert_eq!(record.len(), 1, "{case}: {e}");
        let t = Transaction::parse(&record[0].1).unwrap().0;
        let inputs: Vec<OutPoint> = t.vin.iter().map(|i| i.prevout).collect();
        assert!(inputs.len() > 1 && inputs.contains(&carrier_out), "{case}");
        recorded(&w, &inputs, 140, &case);
    }
}

/// A claim's main transaction: the dry run is given the cents the plan burns, and the tokens, the
/// funding and the carrier are locked for it before the server has it.
#[tokio::test]
async fn a_claim_at_the_server() {
    use yew_core::build::mint;
    use yew_core::coins::Utxo;
    // the cents the node finds burned, the send's answer
    for (burned, send) in [(10_000, Ok(0)), (10_000, Err(4)), (0, Ok(0))] {
        let case = format!("burned {burned}, send {send:?}");
        let (mut w, mut c, chain) = wallet(100, true).await;
        let a = w.addresses().unwrap();
        let vault = vault_at(&w, 9);
        let row = MintRow {
            kind: MintKind::Claim,
            state: MintState::CarrierConfirmed,
            carrier_hash160: a[6].hash160,
            owner_hash160: a[0].hash160,
            owner: Some(w.pq_owner_id(a[0].index)),
            vault_txid: [9; 32],
            lock_height: vault.lock_height as u32,
            claim_height: vault.claim_height as u32,
            collateral_zat: vault.collateral_zat,
            ..carrier([0; 32], 140)
        };
        let (_, redeem, _) = mint::carrier_of(&w, &row).unwrap();
        let mut made = pay(&w, 7, 1, &[]);
        made.vout[0] = TxOut {
            value: yew_core::params::CARRIER_VALUE,
            script_pubkey: script::p2sh_of(&redeem),
        };
        let mut txs = [0, 1].map(|i| (101, pay(&w, i, 5 * YEC, &[]))).to_vec();
        txs.push((101, made.clone()));
        chain.lock().unwrap().txs = txs;
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let row = MintRow {
            carrier_txid: made.txid().unwrap(),
            ..row
        };
        let id = w.store.insert_mint(&row).unwrap();
        w.store
            .upsert_utxo(&Utxo {
                outpoint: out(&made),
                address: String::new(),
                script: script::p2sh_of(&redeem),
                value: yew_core::params::CARRIER_VALUE,
                height: 101,
                class: yew_core::coins::UtxoClass::Carrier,
                cents: 0,
            })
            .unwrap();
        let token = Utxo {
            cents: 10_000,
            ..a_token(&w)
        };
        w.store.upsert_utxo(&token).unwrap();
        {
            let mut c = chain.lock().unwrap();
            (c.vault, c.node, c.info_height) = (Some(vault), 102, 102);
            (c.send, c.dry_burned) = (Some(send), burned);
            c.methods.clear();
        }
        let mut v = validator(&chain, true).await;
        let r = mint::finish(&w, &mut c, &mut v, id, 102, VAULT_BRANCH, None).await;
        let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(r.is_ok(), burned != 0 && send == Ok(0), "{case}: {e}");
        assert_eq!(sent(&chain), burned != 0, "{case}: {e}");
        let record = w.store.pending_txs().unwrap();
        assert_eq!(record.len(), 1, "{case}: {e}");
        let t = Transaction::parse(&record[0].1).unwrap().0;
        // all but the vault, which is not this wallet's to lock
        let inputs: Vec<OutPoint> = (t.vin.iter().map(|i| i.prevout))
            .filter(|o| o.txid != [9; 32])
            .collect();
        assert!(inputs.contains(&out(&made)) && inputs.contains(&token.outpoint));
        assert_eq!(inputs.len() + 1, t.vin.len(), "{case}");
        recorded(&w, &inputs, 140, &case);
    }
}

/// A redeem: the dry run is given the cents the plan burns, and the vault and the tokens are
/// locked for it before the server has it.
#[tokio::test]
async fn a_redeem_at_the_server() {
    use yew_core::build::redeem;
    use yew_core::coins::{Utxo, UtxoClass};
    // the cents the node finds burned (None: the plan's), the send's answer
    for (burned, send) in [(None, Ok(0)), (None, Err(4)), (Some(0), Ok(0))] {
        let case = format!("burned {burned:?}, send {send:?}");
        let (mut w, mut c, chain) = wallet(100, true).await;
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let vault = vault_at(&w, 9);
        let row = vault_row(&w, &vault, "ACTIVE", 102);
        w.store.upsert_vault(&row).unwrap();
        w.store
            .upsert_utxo(&Utxo {
                outpoint: OutPoint {
                    txid: row.txid,
                    n: 0,
                },
                address: String::new(),
                script: yew_core::keys::unhex(&vault.script_pub_key).unwrap(),
                value: vault.collateral_zat,
                height: 90,
                class: UtxoClass::Vault,
                cents: 0,
            })
            .unwrap();
        let token = Utxo {
            cents: 10_000,
            ..a_token(&w)
        };
        w.store.upsert_utxo(&token).unwrap();
        {
            let mut c = chain.lock().unwrap();
            (c.vault, c.node, c.info_height) = (Some(vault), 102, 102);
        }
        let mut v = validator(&chain, true).await;
        let yb = v.client_mut().unwrap();
        let p = (redeem::build_redeem(&w, yb, &row.txid, 102, VAULT_BRANCH).await).unwrap();
        assert_eq!(p.burn_cents, 10_000, "{case}");
        {
            let mut c = chain.lock().unwrap();
            c.dry_burned = burned.unwrap_or(p.burn_cents as i64);
            c.send = Some(send);
            c.methods.clear();
        }
        let r = redeem::broadcast(&w, &mut c, &mut v, &p).await;
        let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(r.is_ok(), burned.is_none() && send == Ok(0), "{case}: {e}");
        assert_eq!(sent(&chain), burned.is_none(), "{case}: {e}");
        let vault_out = OutPoint {
            txid: row.txid,
            n: 0,
        };
        recorded(&w, &[token.outpoint, vault_out], p.expiry_height, &case);
    }
}

/// The release of a VOID vault: nothing is burned, and the vault is locked for it before the
/// server has it.
#[tokio::test]
async fn a_void_release_at_the_server() {
    use yew_core::build::redeem;
    // the cents the node finds burned, the send's answer
    for (burned, send) in [(0, Ok(0)), (0, Err(4)), (0, Ok(-26)), (7, Ok(0))] {
        let case = format!("burned {burned}, send {send:?}");
        let (mut w, mut c, chain) = wallet(100, true).await;
        at(&chain, 102, 102);
        run(&mut w, &mut c).await;
        let vault = rpc::YedVault {
            status: "VOID".into(),
            ..vault_at(&w, 9)
        };
        let row = vault_row(&w, &vault, "VOID", 102);
        w.store.upsert_vault(&row).unwrap();
        let vault_out = OutPoint {
            txid: row.txid,
            n: 0,
        };
        w.store
            .upsert_utxo(&yew_core::coins::Utxo {
                outpoint: vault_out,
                address: String::new(),
                script: yew_core::keys::unhex(&vault.script_pub_key).unwrap(),
                value: vault.collateral_zat,
                height: 90,
                class: yew_core::coins::UtxoClass::Vault,
                cents: 0,
            })
            .unwrap();
        {
            let mut c = chain.lock().unwrap();
            (c.vault, c.node, c.info_height) = (Some(vault), 102, 102);
            (c.dry_burned, c.send) = (burned, Some(send));
        }
        let mut v = validator(&chain, true).await;
        let yb = v.client_mut().unwrap();
        let p = (redeem::build_redeem(&w, yb, &row.txid, 102, VAULT_BRANCH).await).unwrap();
        assert_eq!((p.kind, p.burn_cents), ("release", 0), "{case}");
        chain.lock().unwrap().methods.clear();
        let r = redeem::broadcast(&w, &mut c, &mut v, &p).await;
        let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(r.is_ok(), burned == 0 && send == Ok(0), "{case}: {e}");
        assert_eq!(sent(&chain), burned == 0, "{case}: {e}");
        recorded(&w, &[vault_out], p.expiry_height, &case);
    }
}

/// The release of a claim's intent or of an owner's residual, the move of a released residual's
/// coin, and the move of any own post-quantum coin: nothing is burned, and the wallet's coins are
/// locked for it before the server has it.
#[tokio::test]
async fn a_release_at_the_server() {
    use yew_core::build::release::{self, ReleaseKind};
    use yew_core::store::IntentRow;
    for way in ["claimant", "residual", "residual's coin", "coin"] {
        // the cents the node finds burned, the send's answer
        for (burned, send) in [(0, Ok(0)), (0, Err(4)), (7, Ok(0))] {
            let case = format!("{way}, burned {burned}, send {send:?}");
            let (mut w, mut c, chain) = wallet(100, true).await;
            // the coin at the vault owner's key: the output of a release
            let coin = pay_pq(&w, 0, 5 * YEC);
            let mut txs = vec![(101, pay(&w, 1, 5 * YEC, &[]))];
            if way.ends_with("coin") {
                txs = vec![(101, coin.clone())];
            }
            chain.lock().unwrap().txs = txs;
            at(&chain, 102, 102);
            run(&mut w, &mut c).await;
            let recipient = match way {
                "claimant" => script::p2pkh_script(&w.addresses().unwrap()[2].hash160),
                _ => coin.vout[0].script_pubkey.clone(),
            };
            let vault = yew_core::keys::unhex(&vault_at(&w, 9).script_pub_key).unwrap();
            let terms = yew_core::vault::parse_vault(&vault).unwrap();
            let intent = yew_core::vault::intent_for(&terms, &vault, &recipient);
            let moved = way == "residual's coin";
            let row = IntentRow {
                outpoint: OutPoint {
                    txid: [8; 32],
                    n: 0,
                },
                vault_txid: [9; 32],
                role: String::from(if way == "claimant" { way } else { "residual" }),
                value: 5 * YEC,
                recipient_script: recipient,
                intent_script: yew_core::vault::build_intent(&intent).unwrap(),
                delay: intent.delay,
                height: 90,
                state: match moved {
                    true => IntentState::Released,
                    false => IntentState::Pending,
                },
                spend_txid: if moved { out(&coin).txid } else { [0; 32] },
                pq_spend_txid: [0; 32],
                note: String::new(),
                refund: Default::default(),
            };
            let named = if way == "coin" {
                out(&coin)
            } else {
                w.store.upsert_intent(&row).unwrap();
                row.outpoint
            };
            {
                let mut c = chain.lock().unwrap();
                (c.send, c.dry_burned, c.node) = (Some(send), burned, 102);
                c.methods.clear();
            }
            let mut v = validator(&chain, true).await;
            let p = w.release_preview(&named, 102, VAULT_BRANCH).unwrap();
            let kind = match way.ends_with("coin") {
                true => ReleaseKind::PqSweep,
                false => ReleaseKind::Release,
            };
            assert_eq!(p.kind, kind, "{case}");
            let r = release::broadcast(&w, &mut c, &mut v, &p, None).await;
            let e = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
            assert_eq!(r.is_ok(), burned == 0 && send == Ok(0), "{case}: {e}");
            assert_eq!(sent(&chain), burned == 0, "{case}: {e}");
            // all but the intent, which is not a coin of this wallet
            let t = Transaction::parse(&p.raw).unwrap().0;
            let inputs: Vec<OutPoint> = (t.vin.iter().map(|i| i.prevout))
                .filter(|o| *o != row.outpoint)
                .collect();
            recorded(&w, &inputs, p.expiry_height, &case);
            assert!(w.spendable_utxos().unwrap().is_empty(), "{case}");
            if way != "coin" {
                let now = w.store.intent(&row.outpoint).unwrap().unwrap();
                let (state, spend, pq_spend) = match moved {
                    true => (IntentState::Released, row.spend_txid, p.txid),
                    false => (IntentState::Releasing, p.txid, [0; 32]),
                };
                assert_eq!(now.state, state, "{case}");
                assert_eq!((now.spend_txid, now.pq_spend_txid), (spend, pq_spend));
            }
        }
    }
}

/// A token of 500 cents of this wallet.
fn a_token(w: &Wallet) -> yew_core::coins::Utxo {
    yew_core::coins::Utxo {
        outpoint: OutPoint {
            txid: [6; 32],
            n: 1,
        },
        address: String::new(),
        script: script::p2pkh_script(&w.addresses().unwrap()[4].hash160),
        value: yew_core::params::TOKEN_VALUE,
        height: 101,
        class: yew_core::coins::UtxoClass::Token,
        cents: 500,
    }
}

/// The browser's preview fields, as they are built there.
#[allow(dead_code)]
#[path = "../../web/core-wasm/src/dto.rs"]
mod web_dto;

/// What the server was given holds no signature and no proof.
fn unsigned(raw: &[u8]) {
    let t = Transaction::parse(raw).unwrap().0;
    assert!(!t.vin.is_empty());
    assert!(t.vin.iter().all(|i| i.script_sig.is_empty()), "a signature");
    assert!(!t.shielded.any(), "a proof");
}

/// A YED preview through the app's calls: the server gets nothing it can pass on, no coin is held,
/// an unknown input refuses it, and what is sent needs the node's full yes.
#[test]
fn a_yed_preview() {
    use yew_core::api;
    let (w, dir) = unsynced();
    let (file, me) = (
        dir.0.to_str().unwrap().to_string(),
        &w.addresses().unwrap()[1],
    );
    let token = pay(&w, 1, yew_core::params::TOKEN_VALUE, &[]);
    let listed = rpc::YedToken {
        txid: yew_core::tx::txid_hex(&token.txid().unwrap()),
        cents: 500,
        value_zat: yew_core::params::TOKEN_VALUE,
        height: 101,
        address: me.address_s.clone(),
        ..Default::default()
    };
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 102,
        index: 102,
        node: 102,
        states: true,
        send: Some(Ok(0)),
        tokens: vec![listed],
        txs: vec![(101, token), (101, pay(&w, 0, 5 * YEC, &[]))],
        _dir: dir,
        ..Default::default()
    }));
    let server = listen(chain.clone());
    let at = format!("{}:{}", server.host, server.port);
    let regtest = api::NetworkId::Regtest;
    let words = Some(WORDS.to_string());
    api::create_wallet(
        words,
        String::new(),
        Some(5),
        regtest,
        at,
        true,
        None,
        file.clone(),
    )
    .unwrap();
    let store = format!("{file}/yew-regtest.sqlite");
    let store = Wallet::open(&store, Network::Regtest, WORDS, "", Some(5)).unwrap();
    let nothing_held = |what: &str| {
        assert!(
            store.store.pending_txs().unwrap().is_empty(),
            "{what}: a record"
        );
        assert!(store.store.locks().unwrap().is_empty(), "{what}: a lock");
        let sent = chain
            .lock()
            .unwrap()
            .methods
            .iter()
            .any(|m| m == "SendTransaction");
        assert!(!sent, "{what}: sent");
    };
    let preview = || {
        let to = yew_core::keys::encode_yellowback(Network::Regtest, &[7; 20]);
        let to = api::Recipient {
            address: to,
            cents: 200,
        };
        api::send_yed_preview(vec![to]).unwrap()
    };
    let p = preview();
    assert!(p.dry_run.accepted, "{:?}", p.dry_run);
    assert!(!p.dry_run.valid, "the node's own word");
    unsigned(&chain.lock().unwrap().dry_raw);
    nothing_held("a preview");
    // the node does not have an input
    chain.lock().unwrap().dry_unknown = true;
    let refused = preview();
    assert!(!refused.dry_run.accepted, "an unknown input");
    let e = api::send_yed_confirm(refused.preview_id, None).unwrap_err();
    assert_eq!(e.kind, api::ErrorKind::PreviewExpired, "{}", e.message);
    nothing_held("a refused preview");
    // a preview's yes is not enough for what is sent
    {
        let mut c = chain.lock().unwrap();
        (c.dry_unknown, c.dry_invalid) = (false, true);
    }
    let p = preview();
    assert!(p.dry_run.accepted);
    let e = api::send_yed_confirm(p.preview_id, None).map(|r| r.txid);
    let e = e
        .expect_err("sent though the node finds it invalid")
        .message;
    assert!(e.contains("valid false"), "{e}");
    let sent = chain
        .lock()
        .unwrap()
        .methods
        .iter()
        .any(|m| m == "SendTransaction");
    assert!(!sent, "sent though the node finds it invalid");
    assert_eq!(store.store.pending_txs().unwrap().len(), 1, "it is held");
    api::lock();
}

/// The browser's preview: the same call, and the same judgement of the answer.
#[tokio::test]
async fn a_yed_preview_in_the_browser() {
    use yew_core::build::yed_transfer;
    let (mut w, mut c, chain) = wallet(100, true).await;
    chain.lock().unwrap().txs = vec![(101, pay(&w, 0, 5 * YEC, &[]))];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    w.store.upsert_utxo(&a_token(&w)).unwrap();
    let to = yew_core::keys::encode_yellowback(Network::Regtest, &[7; 20]);
    let p = yed_transfer::build_yed_transfer(&w, &[(to, 200)], 102, 0x19bd_2d2f).unwrap();
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    for unknown in [false, true] {
        chain.lock().unwrap().dry_unknown = unknown;
        let a = yed_transfer::preview_dry_run(&mut yb, &p).await.unwrap();
        unsigned(&chain.lock().unwrap().dry_raw);
        let shown = web_dto::yed_preview("id".into(), &p, &a).dry_run;
        assert_eq!((shown.valid, shown.accepted), (false, !unknown));
    }
    assert!(w.store.pending_txs().unwrap().is_empty(), "a record");
    assert!(w.store.locks().unwrap().is_empty(), "a lock");
    // `send_yed_preview` runs in a browser only: that both ask through this one call is read here
    for (name, source) in [
        ("app", include_str!("../src/api.rs")),
        ("web", include_str!("../../web/core-wasm/src/lib.rs")),
    ] {
        let f = source.split("fn send_yed_preview(").nth(1).unwrap();
        let f = &f[..f.find("\n}\n").unwrap()];
        assert!(f.contains("yed_transfer::preview_dry_run("), "{name}");
        assert!(
            f.contains("dry_run.accepted {"),
            "{name}: a refused preview is kept"
        );
        assert!(
            f.contains("previews.remove("),
            "{name}: an earlier one is kept"
        );
        for call in [
            "validate_raw",
            "send_transaction",
            "broadcast",
            "gate::dry_run",
        ] {
            assert!(!f.contains(call), "{name}: {call}");
        }
    }
}

/// `Cancelled`, and `Released` by another party, are one node's word: the next one that lists the
/// intent makes it `Pending` again, until the history has its spend.
#[tokio::test]
async fn a_concluded_intent_is_asked_for_again() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    let terms = VaultTerms {
        attestor_set_id: [0; 32],
        claim_delay: 10,
        grace: 0,
    };
    let outpoint = OutPoint {
        txid: [8; 32],
        n: 1,
    };
    let listed = rpc::YedVaultIntent {
        txid: yew_core::tx::txid_hex(&outpoint.txid),
        vout: 1,
        ..Default::default()
    };
    for (role, status, told) in [
        ("claimant", "ACTIVE", IntentState::Cancelled),
        ("claimant", "CLAIMED", IntentState::Released),
        ("residual", "CLAIMED", IntentState::Released),
    ] {
        let intent = yew_core::store::IntentRow {
            outpoint,
            vault_txid: [7; 32],
            role: role.into(),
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
        let answer = |status: &str, intents: &[rpc::YedVaultIntent]| {
            chain.lock().unwrap().vault = Some(rpc::YedVault {
                status: status.into(),
                intents: intents.to_vec(),
                ..Default::default()
            })
        };
        let run = w.store.begin_found().unwrap();
        let mut ask = async |node: u64| {
            (sync::refresh_intents(&w, &run, &mut yb, &terms, node).await).unwrap();
            w.store.intents().unwrap().remove(0).state
        };
        answer(status, &[]);
        assert_eq!(ask(100).await, told, "{role} {status}");
        assert_eq!(ask(100).await, told, "{role} {status}: again");
        if role == "claimant" && told == IntentState::Released {
            answer("ACTIVE", &[]);
            assert_eq!(ask(100).await, told, "a cancel told after the release");
        }
        answer("CLAIMING", std::slice::from_ref(&listed));
        assert_eq!(ask(89).await, told, "{role} {status}: a node behind");
        assert_eq!(ask(100).await, IntentState::Pending, "{role} {status}");
    }
    // a cancel that was none: released
    let mut last = w.store.intents().unwrap().remove(0);
    last.role = "claimant".into();
    last.state = IntentState::Cancelled;
    w.store.upsert_intent(&last).unwrap();
    // released on the chain: final
    let spend = pay(&w, 0, YEC, &[outpoint]);
    chain.lock().unwrap().txs = vec![(101, spend)];
    at(&chain, 102, 102);
    for state in [IntentState::Released, IntentState::Cancelled] {
        if state == IntentState::Cancelled {
            run(&mut w, &mut c).await;
            last.state = state;
            w.store.upsert_intent(&last).unwrap();
        }
        let run = w.store.begin_found().unwrap();
        chain.lock().unwrap().vault.as_mut().unwrap().status = "CLAIMED".into();
        chain
            .lock()
            .unwrap()
            .vault
            .as_mut()
            .unwrap()
            .intents
            .clear();
        (sync::refresh_intents(&w, &run, &mut yb, &terms, 100).await).unwrap();
        assert_eq!(w.store.intents().unwrap()[0].state, state);
    }
}

/// An own vault at the outpoint `txid`, as the Yellowback node gives it.
fn vault_at(w: &Wallet, txid: u8) -> rpc::YedVault {
    let row = &w.addresses().unwrap()[0];
    let owner = w.pq_owner_id(row.index);
    let terms = VaultTerms {
        attestor_set_id: [0x75; 32],
        claim_delay: Network::Regtest.claim_delay(),
        grace: Network::Regtest.grace(),
    };
    let hex = yew_core::keys::hex;
    rpc::YedVault {
        txid: hex(&[txid; 32]),
        status: "ACTIVE".into(),
        term_class: "A".into(),
        mint_height: 90,
        ref_height: 85,
        lock_height: 133,
        claim_height: 157,
        minted_cents: 10_000,
        collateral_zat: 6_000 * YEC,
        p_mint: 50_000,
        owner_scheme: owner.scheme.into(),
        owner_hash: hex(&owner.hash),
        script_pub_key: hex(&terms.mint_vault_script(&owner, 85).unwrap()),
        ..Default::default()
    }
}

fn vault_row(w: &Wallet, v: &rpc::YedVault, status: &str, updated_height: u64) -> VaultRow {
    VaultRow {
        txid: yew_core::tx::txid_from_hex(&v.txid).unwrap(),
        vout: 0,
        status: status.into(),
        owner_hash160: w.addresses().unwrap()[0].hash160,
        owner: w.pq_owner_id(w.addresses().unwrap()[0].index),
        term_class: v.term_class.clone(),
        lock_height: v.lock_height as u32,
        claim_height: v.claim_height as u32,
        collateral_zat: v.collateral_zat,
        minted_cents: v.minted_cents as u64,
        mint_height: v.mint_height as u64,
        claimable: false,
        underwater_at: 0,
        sweep_before: 0,
        close_height: 0,
        closing_txid: String::new(),
        void_reason: String::new(),
        updated_height,
        owner_height: 86,
        app_height: 86,
        p_mint: v.p_mint,
        cancel: Default::default(),
    }
}

/// A Yellowback node that is behind does not know the newest outpoint of a vault: the vault stays.
/// Only a node that is not behind says that it is gone, and it is asked for again after that.
#[tokio::test]
async fn a_vault_the_node_has_not_read() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    at(&chain, 140, 140);
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    let (one, two) = (vault_at(&w, 1), vault_at(&w, 2));
    let (v1, v2) = (vec![one.clone()], vec![two.clone()]);
    let (none, both) = (vec![], vec![one.clone(), two.clone()]);
    let newest = vec![rpc::YedVault {
        mint_height: 131,
        ..two.clone()
    }];
    // The rows of a file (outpoint, status, last found at), then for each sync the node's height and
    // what it has, and the rows after it.
    type Rows = Vec<(u8, &'static str)>;
    let mint_row = HistoryRow {
        txid: [1; 32],
        height: 90,
        yec_delta: 0,
        has_payload: true,
        pending: false,
        shielded: false,
        yed_delta: 0,
        kind: "mint".into(),
        verdict: String::new(),
        label: String::new(),
        labelled: true,
    };
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, Vec<(u8, &str, u64)>, Vec<(u64, &Vec<_>, Rows)>)> = vec![
        (
            "a node that is behind",
            vec![(1, "ACTIVE", 120)],
            vec![
                (119, &none, vec![(1, "ACTIVE")]),
                (120, &none, vec![(1, "GONE")]),
                (119, &v1, vec![(1, "ACTIVE")]),
                // last found at 119
                (118, &none, vec![(1, "ACTIVE")]),
                (119, &none, vec![(1, "GONE")]),
                (150, &none, vec![(1, "GONE")]),
            ],
        ),
        (
            "a cancel, and nodes that have not read it",
            vec![(1, "ACTIVE", 120)],
            vec![
                (130, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (129, &v1, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (129, &none, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (131, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                // the cancel left the chain
                (131, &v1, vec![(1, "ACTIVE"), (2, "REOPENED")]),
                (132, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")]),
            ],
        ),
        (
            "a file with a vault given up too early",
            vec![(1, "REOPENED", 120), (2, "GONE", 125)],
            vec![(131, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")])],
        ),
        (
            "given up before its new outpoint was found",
            vec![(1, "GONE", 125)],
            vec![(131, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")])],
        ),
        (
            "a block after the node said its height",
            vec![(1, "ACTIVE", 120)],
            vec![
                (130, &newest, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (130, &none, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (130, &newest, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (130, &none, vec![(1, "REOPENED"), (2, "ACTIVE")]),
                (131, &none, vec![(1, "REOPENED"), (2, "GONE")]),
            ],
        ),
        (
            "two vaults with the same terms, one not read yet",
            vec![(1, "ACTIVE", 130), (2, "ACTIVE", 130)],
            vec![
                (129, &v2, vec![(1, "ACTIVE"), (2, "ACTIVE")]),
                (130, &both, vec![(1, "ACTIVE"), (2, "ACTIVE")]),
            ],
        ),
        (
            "a last height that was false",
            vec![(1, "ACTIVE", 1_000_000)],
            vec![(131, &v2, vec![(1, "REOPENED"), (2, "ACTIVE")])],
        ),
    ];
    // With the row of the mint, which asks for the first outpoint in every sync, and without it.
    for (mint, (name, before, syncs)) in
        (cases.iter().map(|c| (false, c))).chain(cases.iter().map(|c| (true, c)))
    {
        sql(&chain, "DELETE FROM vaults; DELETE FROM history");
        if mint {
            w.store.upsert_history(&mint_row).unwrap();
        }
        for &(txid, status, at) in before {
            let v = if txid == 1 { &one } else { &two };
            w.store.upsert_vault(&vault_row(&w, v, status, at)).unwrap();
        }
        for (i, (node, vaults, after)) in syncs.iter().enumerate() {
            {
                let mut c = chain.lock().unwrap();
                (c.node, c.vaults) = (*node, vaults.to_vec());
            }
            sync::sync(&mut w, &mut c, Some(&mut yb)).await.unwrap();
            let mut rows: Vec<_> = (w.store.vaults().unwrap().into_iter())
                .map(|v| (v.txid[0], v.status))
                .collect();
            rows.sort();
            let rows: Rows = (rows.iter())
                .map(|(t, s)| {
                    (
                        *t,
                        ["ACTIVE", "GONE", "REOPENED"]
                            .into_iter()
                            .find(|x| x == s)
                            .unwrap(),
                    )
                })
                .collect();
            assert_eq!(&rows, after, "{name}, sync {i}, mint {mint}");
        }
    }
    // A node that does not say its height.
    let run = w.store.begin_found().unwrap();
    chain.lock().unwrap().vaults.clear();
    (sync::refresh_vaults(&w, &run, &mut yb, 140, 0).await).unwrap();
    let rows = w.store.vaults().unwrap();
    assert!(rows.iter().any(|v| v.is_open()), "{rows:?}");
}

/// A payment that one server left out of a block, on servers that have it: found, not expired.
#[tokio::test]
async fn a_payment_an_earlier_server_left_out() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    at(&chain, 120, 120); // left out: it is in block 105
    run(&mut w, &mut c).await;
    assert!(state(&w, &t).1);
    chain.lock().unwrap().txs.push((105, t.clone()));
    at(&chain, 130, 130);
    run(&mut w, &mut c).await;
    sql(&chain, "UPDATE pending_since SET secs = secs - 9001");
    at(&chain, 160, 160);
    run(&mut w, &mut c).await;
    at(&chain, 170, 170);
    run(&mut w, &mut c).await;
    assert_eq!(state(&w, &t).0, 105, "{:?}", state(&w, &t));
}

/// The vault rows (outpoint, status) after a sync at each node height with these vaults, from a file
/// with the rows `before` (and the last height each was found at) and the row of the `mint`.
async fn vaults_after(
    before: &[(u8, &str, u64)],
    syncs: Vec<(u64, Vec<(u8, &str)>)>,
    mint: bool,
) -> Vec<(u8, String)> {
    let (mut w, mut c, chain) = wallet(100, true).await;
    at(&chain, 140, 140);
    let mut yb = yew_core::net::YellowbackClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    if mint {
        w.store
            .upsert_history(&HistoryRow {
                txid: [1; 32],
                height: 90,
                yec_delta: 0,
                has_payload: true,
                pending: false,
                shielded: false,
                yed_delta: 0,
                kind: "mint".into(),
                verdict: String::new(),
                label: String::new(),
                labelled: true,
            })
            .unwrap();
    }
    for &(id, s, h) in before {
        let v = vault_at(&w, id);
        w.store.upsert_vault(&vault_row(&w, &v, s, h)).unwrap();
    }
    let mut rows = vec![];
    for (node, vaults) in syncs {
        {
            let vs = vaults
                .iter()
                .map(|(id, s)| rpc::YedVault {
                    status: (*s).into(),
                    ..vault_at(&w, *id)
                })
                .collect();
            let mut c = chain.lock().unwrap();
            (c.node, c.vaults) = (node, vs);
        }
        sync::sync(&mut w, &mut c, Some(&mut yb)).await.unwrap();
        rows = (w.store.vaults().unwrap().into_iter())
            .map(|v| (v.txid[0], v.status))
            .collect();
        rows.sort();
    }
    rows
}

/// One server states a height that is far too high, and a new outpoint that does not exist.
#[tokio::test]
async fn a_vault_after_a_false_height() {
    for mint in [true, false] {
        let r = vaults_after(
            &[(1, "ACTIVE", 120)],
            vec![
                (1_000_000, vec![(2, "ACTIVE")]),
                (131, vec![(1, "ACTIVE")]),
                (5_000, vec![(1, "ACTIVE")]),
            ],
            mint,
        )
        .await;
        assert_eq!(r[0], (1, "ACTIVE".into()), "{r:?}");
    }
}

/// A vault that was closed once is asked for again (the redeem left the chain).
#[tokio::test]
async fn a_vault_that_was_closed_once() {
    for (id, mint) in [(1, true), (2, true), (2, false)] {
        let r = vaults_after(
            &[(id, "ACTIVE", 125)],
            vec![(130, vec![(id, "CLOSED")]), (131, vec![(id, "ACTIVE")])],
            mint,
        )
        .await;
        assert!(r.contains(&(id, "ACTIVE".into())), "{r:?}");
    }
}

/// The file of a build that kept no send times and no block.
#[tokio::test]
async fn a_file_without_send_times() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    sql(&chain, "DROP TABLE pending_since; DELETE FROM meta WHERE key IN ('history_read_block','history_recheck')");
    let mut w = reopen(w, &chain);
    at(&chain, 150, 150);
    run(&mut w, &mut c).await;
    assert!(state(&w, &t).1);
    assert_eq!(yec(&w), 0);
    sql(&chain, "UPDATE pending_since SET secs = secs - 9001");
    run(&mut w, &mut c).await;
    assert_eq!((state(&w, &t).2, yec(&w)), ("expired".into(), 5 * YEC));
}

/// A closed vault stays closed on a node that has not read that yet, and without an answer.
#[tokio::test]
async fn a_closed_vault_stays_closed() {
    let r = vaults_after(
        &[(2, "CLOSED", 130)],
        vec![(129, vec![(2, "ACTIVE")]), (131, vec![])],
        false,
    )
    .await;
    assert_eq!(r, [(2, "CLOSED".into())]);
}

/// A file restored from the seed after a cancel: the node no longer has the outpoint of the mint,
/// and the vault is found by its owner. The search is repeated only [`sync::AHEAD`] blocks later.
#[tokio::test]
async fn a_restored_vault_after_a_cancel() {
    let v2 = || vec![(2, "ACTIVE")];
    let r = vaults_after(&[], vec![(130, v2())], true).await;
    assert_eq!(r, [(2, "ACTIVE".into())]);
    let r = vaults_after(&[], vec![(130, vec![]), (229, v2())], true).await;
    assert_eq!(r, []);
    let r = vaults_after(&[], vec![(130, vec![]), (230, v2())], true).await;
    assert_eq!(r, [(2, "ACTIVE".into())]);
}

/// The time counts from the send, however often the wallet syncs in between.
#[tokio::test]
async fn the_time_counts_from_the_send() {
    let (mut w, mut c, chain) = wallet(100, true).await;
    w.store.set_meta(sync::REGTEST_EXPIRY_WAIT, "9000").unwrap();
    let coin = pay(&w, 0, 5 * YEC, &[]);
    chain.lock().unwrap().txs = vec![(101, coin.clone())];
    at(&chain, 102, 102);
    run(&mut w, &mut c).await;
    let mut t = pay(&w, 1, 4 * YEC, &[out(&coin)]);
    t.expiry_height = 142;
    broadcast(&w, &t, &coin, -YEC);
    let since = || -> Vec<i64> {
        let path = chain.lock().unwrap()._dir.0.join("wallet.sqlite");
        let f = rusqlite::Connection::open(path).unwrap();
        let mut q = f.prepare("SELECT secs FROM pending_since").unwrap();
        let rows = q.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    let sent = since();
    assert_eq!(sent.len(), 1, "stored with the payment");
    sql(&chain, "UPDATE pending_since SET secs = secs - 1000");
    for tip in [103, 104] {
        at(&chain, tip, tip);
        run(&mut w, &mut c).await;
        assert_eq!(since(), [sent[0] - 1000], "after a sync");
    }
}
