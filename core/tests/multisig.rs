// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon multisig between wallets: a 2-of-3 between three stores against a stand-in lightwalletd
//! (HTTP/2, gRPC framing) that serves a small chain, and what a co-signer refuses. The containers,
//! policies and signatures of the node's vectors are replayed in `multisig.rs` and
//! `multisig_send.rs` themselves.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use prost::Message;
use sha2::Digest;
use tonic::codegen::http;
use yew_core::coins::UtxoClass;
use yew_core::gate::{self, Validator};
use yew_core::keys;
use yew_core::multisig::MultisigPolicy;
use yew_core::multisig_send::{self as ms, ImportOptions, MultisigDraft, NextBlock, SpendOptions};
use yew_core::net::tls::Server;
use yew_core::net::{rpc, CompactClient, YellowbackClient};
use yew_core::params::{Network, PQREADY_BRANCH_ID, TOKEN_VALUE};
use yew_core::pq::PqKeyId;
use yew_core::script;
use yew_core::store::Store;
use yew_core::sync::{self, SyncReport};
use yew_core::tx::{txid_hex, OutPoint, Transaction, TxIn, TxOut};
use yew_core::wallet::Wallet;

const YEC: i64 = 100_000_000;
const NET: Network = Network::Regtest;

/// The chain, and what its server does wrong.
#[derive(Default)]
struct Chain {
    tip: u64,
    /// The height its address index has read; it says so in every address answer.
    index: u64,
    /// Height, transaction.
    txs: Vec<(u64, Transaction)>,
    /// Multisig addresses are refused, as by a server that does not know them.
    refuses_multisig: bool,
    /// These addresses are refused the same way.
    refuses: Vec<String>,
    /// What `GetTransaction` gives for a txid instead of the transaction; empty: an error.
    lies: HashMap<[u8; 32], Vec<u8>>,
    /// The coins of this transaction are named as mining rewards.
    coinbase: Option<[u8; 32]>,
    /// The script every listed coin is said to have, instead of its own.
    listed_script: Option<Vec<u8>>,
    /// The code `SendTransaction` refuses with (0: it accepts).
    send_error: i32,
    sent: Vec<Transaction>,
    /// The txids asked for with `GetTransaction`.
    asked: Vec<[u8; 32]>,
}

fn script_of(address: &str) -> Option<Vec<u8>> {
    keys::decode_yec_destination(NET, address)
        .ok()
        .map(|d| d.script())
}

impl Chain {
    fn raw(h: u64, t: &Transaction) -> Vec<u8> {
        rpc::RawTransaction {
            data: t.serialize().unwrap(),
            height: h,
        }
        .encode_to_vec()
    }

    fn output(&self, op: &OutPoint) -> Option<&TxOut> {
        (self.txs.iter())
            .find(|(_, t)| t.txid().unwrap() == op.txid)
            .and_then(|(_, t)| t.vout.get(op.n as usize))
    }

    /// Mine `tx` in a new block, and read it.
    fn mine(&mut self, tx: Transaction) {
        self.tip += 1;
        self.index = self.tip;
        self.txs.push((self.tip, tx));
    }

    /// The messages of the answer, or a gRPC status.
    fn answer(&mut self, method: &str, body: &[u8]) -> Result<Vec<Vec<u8>>, u32> {
        let multisig = |a: &str| keys::parse_pq_multisig_address(NET, a).is_ok();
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
            "GetBlock" => {
                let height = rpc::BlockId::decode(body).unwrap().height;
                if height > self.tip {
                    return Err(11);
                }
                let mut hash = [7u8; 32];
                hash[..8].copy_from_slice(&height.to_le_bytes());
                Ok(vec![rpc::CompactBlock {
                    height,
                    hash: hash.to_vec(),
                    ..Default::default()
                }
                .encode_to_vec()])
            }
            "GetTransaction" => {
                let f = rpc::TxFilter::decode(body).unwrap();
                let id: [u8; 32] = f.hash[..].try_into().unwrap();
                self.asked.push(id);
                if let Some(data) = self.lies.get(&id) {
                    let data = data.clone();
                    let lie = rpc::RawTransaction { data, height: 1 };
                    return if lie.data.is_empty() {
                        Err(14)
                    } else {
                        Ok(vec![lie.encode_to_vec()])
                    };
                }
                (self.txs.iter())
                    .find(|(_, t)| t.txid().unwrap() == id)
                    .map(|(h, t)| vec![Chain::raw(*h, t)])
                    .ok_or(5)
            }
            "GetTaddressTxids" => {
                let f = rpc::TransparentAddressBlockFilter::decode(body).unwrap();
                if self.refuses_multisig && multisig(&f.address)
                    || self.refuses.contains(&f.address)
                {
                    return Err(3);
                }
                let r = f.range.unwrap();
                let (from, to) = (r.start.unwrap().height, r.end.unwrap().height);
                let s = script_of(&f.address).ok_or(3u32)?;
                Ok((self.txs.iter())
                    .filter(|(h, _)| (from..=to.min(self.index)).contains(h))
                    .filter(|(_, t)| {
                        t.vout.iter().any(|o| o.script_pubkey == s)
                            || (t.vin.iter()).any(|i| {
                                (self.output(&i.prevout)).is_some_and(|o| o.script_pubkey == s)
                            })
                    })
                    .map(|(h, t)| Chain::raw(*h, t))
                    .collect())
            }
            "GetAddressUtxos" => {
                let a = rpc::GetAddressUtxosArg::decode(body).unwrap();
                if self.refuses_multisig && a.addresses.iter().any(|a| multisig(a))
                    || a.addresses.iter().any(|a| self.refuses.contains(a))
                {
                    return Err(3);
                }
                let read = || self.txs.iter().filter(|(h, _)| *h <= self.index);
                let spent: HashSet<OutPoint> = read()
                    .flat_map(|(_, t)| t.vin.iter().map(|i| i.prevout))
                    .collect();
                let mut l = rpc::GetAddressUtxosReplyList::default();
                for address in &a.addresses {
                    let s = script_of(address).ok_or(3u32)?;
                    for (h, t) in read() {
                        let txid = t.txid().unwrap();
                        for (n, o) in (0u32..).zip(&t.vout) {
                            if o.script_pubkey == s && !spent.contains(&OutPoint { txid, n }) {
                                l.address_utxos.push(rpc::GetAddressUtxosReply {
                                    address: address.clone(),
                                    txid: txid.to_vec(),
                                    index: n as i32,
                                    script: self.listed_script.clone().unwrap_or(s.clone()),
                                    value_zat: o.value,
                                    height: *h,
                                    coinbase: self.coinbase == Some(txid),
                                });
                            }
                        }
                    }
                }
                Ok(vec![l.encode_to_vec()])
            }
            "SendTransaction" => {
                let r = rpc::RawTransaction::decode(body).unwrap();
                let (tx, txid) = Transaction::parse(&r.data).unwrap();
                let error_code = self.send_error;
                if error_code == 0 {
                    self.sent.push(tx);
                }
                Ok(vec![rpc::SendResponse {
                    error_code,
                    error_message: txid_hex(&txid),
                }
                .encode_to_vec()])
            }
            // no Yellowback service
            _ => Err(12),
        }
    }
}

type Shared = Arc<Mutex<Chain>>;

/// Serve `chain` on a thread of its own.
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
                        let (answer, index) = {
                            let mut c = chain.lock().unwrap();
                            (c.answer(&method, &body[5..]), c.index)
                        };
                        let head = http::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut s = out.send_response(head, false).unwrap();
                        let mut trailers = http::HeaderMap::new();
                        let status = match answer {
                            Ok(messages) => {
                                for m in messages {
                                    let mut f = vec![0u8];
                                    f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                                    f.extend_from_slice(&m);
                                    let _ = s.send_data(f.into(), false);
                                }
                                0
                            }
                            Err(code) => code,
                        };
                        trailers.insert("grpc-status", status.to_string().parse().unwrap());
                        if method.contains("ddress") {
                            let index = index.to_string().parse().unwrap();
                            trailers.insert("address-index-height", index);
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

/// A wallet with a store of its own, from the phrase number `n`. Its SLH-DSA keys, which no test
/// here uses, are made up: a sync derives one per address, which takes a minute in a debug build.
fn wallet(n: u8) -> Wallet {
    let store = Store::open_in_memory().unwrap();
    for index in 0..60u8 {
        let mut hash = [n; 32];
        hash[0] = index;
        let id = PqKeyId { scheme: 1, hash };
        store.set_pq_owner(index.into(), &id).unwrap();
    }
    Wallet::from_parts(store, NET, &[n; 64], None).unwrap()
}

fn error<T: std::fmt::Debug>(r: Result<T, impl std::fmt::Display>) -> String {
    match r {
        Ok(v) => panic!("not refused: {v:?}"),
        Err(e) => e.to_string(),
    }
}

/// Three wallets that follow one 2-of-3 address, and the chain at height 100.
struct Three {
    w: [Wallet; 3],
    policy: MultisigPolicy,
    client: CompactClient,
    chain: Shared,
}

impl Three {
    async fn new() -> Three {
        let w = [wallet(1), wallet(2), wallet(3)];
        let addresses: Vec<String> = w
            .iter()
            .map(|w| ms::new_cosigner_key(w).unwrap().1)
            .collect();
        let policy = MultisigPolicy::create(NET, 2, &addresses).unwrap();
        for w in &w {
            ms::import_account(w, &policy.to_record(NET), &ImportOptions::default()).unwrap();
        }
        let chain: Shared = Arc::new(Mutex::new(Chain {
            tip: 100,
            index: 100,
            ..Default::default()
        }));
        let client = CompactClient::connect(&listen(chain.clone()))
            .await
            .unwrap();
        Three {
            w,
            policy,
            client,
            chain,
        }
    }

    /// A transaction that pays each of `values` to the shared address.
    fn funding(&self, fill: u8, values: &[i64]) -> Transaction {
        let mut t = Transaction::new_v4();
        t.vin.push(TxIn::new(OutPoint {
            txid: [fill; 32],
            n: 0,
        }));
        t.vout = (values.iter())
            .map(|value| TxOut {
                value: *value,
                script_pubkey: self.policy.script(),
            })
            .collect();
        t
    }

    fn mine(&self, tx: &Transaction) {
        self.chain.lock().unwrap().mine(tx.clone());
    }

    async fn sync(&mut self, n: usize) -> SyncReport {
        sync::sync(&mut self.w[n], &mut self.client, None)
            .await
            .unwrap()
    }

    /// The block after the tip, multisig in use.
    fn next(&self) -> NextBlock {
        NextBlock {
            height: self.chain.lock().unwrap().tip + 1,
            branch_id: PQREADY_BRANCH_ID,
            multisig: true,
        }
    }

    fn balance(&self, n: usize) -> i64 {
        ms::account(&self.w[n], &self.policy.hash())
            .unwrap()
            .balance
    }

    /// An unsigned payment by wallet `n` to a foreign address, kept.
    fn pay(&self, n: usize, value: i64) -> MultisigDraft {
        let to = vec![(keys::encode_p2pkh(NET, &[0x42; 20]), value)];
        let o = SpendOptions::default();
        let p = ms::build_spend(&self.w[n], &self.policy.hash(), &to, &o, &self.next()).unwrap();
        ms::keep_spend(&self.w[n], &p).unwrap();
        p.draft
    }

    async fn sign(&self, n: usize, d: &mut MultisigDraft) -> Result<usize, String> {
        ms::sign(&self.w[n], &self.client, d, &self.next(), None)
            .await
            .map_err(|e| e.to_string())
    }

    async fn send(&mut self, n: usize, d: &MultisigDraft) -> Result<String, String> {
        let yb = YellowbackClient::from_channel(self.client.channel());
        let (mut v, _) = Validator::detect(yb).await.unwrap();
        let next = self.next();
        ms::send(&self.w[n], &mut self.client, &mut v, d, &next, None)
            .await
            .map(|(txid, _)| txid)
            .map_err(|e| e.to_string())
    }
}

/// `d` changed by `f`, which gets the bytes before the checksum, with a new checksum.
fn changed(d: &MultisigDraft, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = d.as_bytes().to_vec();
    b.truncate(b.len() - 32);
    f(&mut b);
    let sum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// The same spend as an unsigned container, its transaction and amounts changed by `f`.
fn rebuilt(
    d: &MultisigDraft,
    network: u8,
    f: impl FnOnce(&mut Transaction, &mut Vec<i64>),
) -> Vec<u8> {
    let v = d.view();
    let mut tx = Transaction::new_v4();
    tx.vin = v.inputs.iter().map(|(op, _)| TxIn::new(*op)).collect();
    tx.vout = v.outputs;
    tx.expiry_height = v.expiry_height;
    let mut amounts: Vec<i64> = v.inputs.iter().map(|(_, a)| *a).collect();
    f(&mut tx, &mut amounts);
    let mut b = b"YPMT\x01".to_vec();
    b.push(network);
    b.extend(v.branch_id.to_le_bytes());
    for part in [tx.serialize().unwrap(), v.policy.to_bytes()] {
        yew_core::tx::write_compact_size(&mut b, part.len() as u64);
        b.extend(part);
    }
    b.extend(amounts.iter().flat_map(|a| a.to_le_bytes()));
    b.push(0);
    let sum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

fn read(b: &[u8]) -> MultisigDraft {
    MultisigDraft::parse(NET, b).unwrap()
}

/// From three phrases to a payment on the chain: the keys, the address, the coins, a payment built
/// by one, signed by the other two in turn from its text, combined and sent; the change is found.
/// Then one of them loses the wallet, and the phrase and the account file bring it back.
#[tokio::test]
async fn two_of_three_between_three_wallets() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC, 2 * YEC]));
    for n in 0..3 {
        let r = t.sync(n).await;
        assert_eq!((r.multisig_addresses, r.pq_unindexed), (1, false));
        assert_eq!(t.balance(n), 3 * YEC);
        // apart from what the wallet can spend by itself
        assert_eq!((r.yec, r.yed), ((0, 0), (0, 0)));
        assert_eq!(t.w[n].balances().unwrap().yec_pq_zat, 0);
        let coins = t.w[n].store.utxos().unwrap();
        assert!(coins.iter().all(|u| u.class == UtxoClass::PqMultisig));
    }
    let row = &t.w[0].store.history().unwrap()[0];
    assert_eq!((row.yec_delta, row.label.as_str()), (0, "shared address"));

    let d = t.pay(0, YEC / 2);
    let text = d.to_text();
    let mut signed = Vec::new();
    for n in [1, 2] {
        let got = MultisigDraft::from_text(NET, &text).unwrap();
        let mut got = ms::keep_draft(&t.w[n], &got).unwrap();
        let v = got.view();
        assert_eq!(v.outputs.len(), 2);
        assert!(!v.is_change(&v.outputs[0]) && v.is_change(&v.outputs[1]));
        assert_eq!(v.outputs[0].value, YEC / 2);
        assert_eq!(v.outputs[1].value, 2 * YEC - YEC / 2 - v.fee);
        assert_eq!(t.sign(n, &mut got).await, Ok(1));
        assert_eq!(got.view().signers.len(), 1);
        // k - 1 signatures send nothing
        let e = t.send(n, &got).await.unwrap_err();
        assert!(e.starts_with("pqmultisig-incomplete: 1 of 2"), "{e}");
        signed.push(got.to_text());
    }
    let mut all = d;
    for s in &signed {
        let one = MultisigDraft::from_text(NET, s).unwrap();
        all = ms::keep_draft(&t.w[0], &one).unwrap();
    }
    assert!(all.view().complete());
    // the server refuses: the payment is on record and its coin held, the draft stays
    t.chain.lock().unwrap().send_error = -26;
    let e = t.send(0, &all).await.unwrap_err();
    assert!(e.contains("Its coins are held until"), "{e}");
    assert_eq!(t.w[0].store.pending_txs().unwrap().len(), 1);
    assert_eq!(ms::drafts(&t.w[0]).unwrap(), [all.clone()]);
    let locked = |w: &Wallet| ms::accounts(w).unwrap()[0].locked;
    assert_eq!(locked(&t.w[0]), 2 * YEC);
    t.chain.lock().unwrap().send_error = 0;
    let txid = t.send(0, &all).await.unwrap();
    let tx = t.chain.lock().unwrap().sent.pop().unwrap();
    assert_eq!(txid_hex(&tx.txid().unwrap()), txid);
    assert_eq!(
        tx.serialize().unwrap(),
        all.finalize(&t.next()).unwrap(),
        "what was sent"
    );
    assert!(ms::drafts(&t.w[0]).unwrap().is_empty());
    let row = |w: &Wallet| {
        w.store
            .history_row(&tx.txid().unwrap())
            .unwrap()
            .expect("a row")
    };
    assert!(row(&t.w[0]).pending);
    assert_eq!(locked(&t.w[0]), 2 * YEC, "spent by the pending transaction");
    // before it is mined, a sync changes nothing
    t.sync(0).await;
    assert_eq!(locked(&t.w[0]), 2 * YEC);

    t.mine(&tx);
    let left = 3 * YEC - YEC / 2 - all.view().fee;
    for n in 0..3 {
        t.sync(n).await;
        assert_eq!(t.balance(n), left);
        assert_eq!(locked(&t.w[n]), 0);
        assert!(!row(&t.w[n]).pending);
    }
    assert!(t.w[0].store.pending_txs().unwrap().is_empty());

    // the phrase alone finds nothing; with the account file it finds the coins and signs
    t.w[1] = wallet(2);
    let r = t.sync(1).await;
    assert_eq!((r.multisig_addresses, r.utxos), (0, 0));
    let record = t.policy.to_record(NET);
    let a = ms::import_account(&t.w[1], &record, &ImportOptions::default()).unwrap();
    assert!(a.own_key.is_some());
    t.sync(1).await;
    assert_eq!(t.balance(1), left);
    assert_eq!(t.w[1].store.history().unwrap().len(), 2, "from the start");
    let mut d = t.pay(1, YEC / 4);
    assert_eq!(t.sign(1, &mut d).await, Ok(1));
    assert_eq!(t.sign(1, &mut d).await, Ok(0), "signed already");
    assert_eq!(t.sign(2, &mut d).await, Ok(1));
    t.send(2, &d).await.unwrap();
}

/// Nothing is signed when a coin is not what the container says, or cannot be looked up.
#[tokio::test]
async fn a_cosigner_checks_the_coins() {
    let mut t = Three::new().await;
    let funding = t.funding(9, &[YEC, YEC]);
    let txid = funding.txid().unwrap();
    t.mine(&funding);
    t.sync(0).await;
    let d = t.pay(0, YEC + YEC / 2);
    assert_eq!(d.view().inputs.len(), 2);

    // a wrong amount for either coin, or for both with the same total
    let wrong: [fn(&mut Vec<i64>); 3] = [
        |a| a[0] += 1,
        |a| a[1] -= 1_000,
        |a| (a[0], a[1]) = (YEC + 5, YEC - 5),
    ];
    for f in wrong {
        let mut bad = read(&rebuilt(&d, 2, |_, a| f(a)));
        let before = bad.clone();
        let e = t.sign(1, &mut bad).await.unwrap_err();
        assert!(e.starts_with("pqmultisig-amount-mismatch"), "{e}");
        assert_eq!(bad, before);
    }
    // a coin of another address, and a coin that does not exist
    let mut foreign = t.funding(8, &[YEC]);
    foreign.vout[0].script_pubkey = script::pq_multisig_script(&[1; 32]);
    let foreign_id = foreign.txid().unwrap();
    t.mine(&foreign);
    for (op, want) in [
        ((foreign_id, 0), "pqmultisig-amount-mismatch"),
        ((txid, 2), "pqmultisig-amount-mismatch"),
        (([5; 32], 0), "pqmultisig-amounts-unknown"),
    ] {
        let mut bad = read(&rebuilt(&d, 2, |tx, _| {
            tx.vin[1].prevout = OutPoint {
                txid: op.0,
                n: op.1,
            }
        }));
        let e = t.sign(1, &mut bad).await.unwrap_err();
        assert!(e.starts_with(want), "{e}");
    }
    // a server that fails, gives another transaction, a changed one, or bytes
    let mut richer = funding.clone();
    richer.vout[0].value += 1;
    for lie in [
        Vec::new(),
        foreign.serialize().unwrap(),
        richer.serialize().unwrap(),
        vec![0xff; 40],
    ] {
        t.chain.lock().unwrap().lies.insert(txid, lie);
        let mut own = d.clone();
        let e = t.sign(1, &mut own).await.unwrap_err();
        assert!(e.starts_with("pqmultisig-amounts-unknown"), "{e}");
        assert_eq!(own, d);
    }
    t.chain.lock().unwrap().lies.clear();
    let mut good = d.clone();
    assert_eq!(t.sign(1, &mut good).await, Ok(1));
    assert_eq!(t.sign(2, &mut good).await, Ok(1));
    // the sender checks them too
    t.chain.lock().unwrap().lies.insert(txid, Vec::new());
    let e = t.send(0, &good).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-amounts-unknown"), "{e}");
    assert!(t.chain.lock().unwrap().sent.is_empty());

    // more coins than a wallet spends: refused before the server is asked for any
    t.chain.lock().unwrap().asked.clear();
    let mut many = read(&rebuilt(&d, 2, |tx, a| {
        tx.vin = (0..101)
            .map(|n| {
                TxIn::new(OutPoint {
                    txid: [n as u8; 32],
                    n,
                })
            })
            .collect();
        *a = vec![YEC; 101];
    }));
    let e = t.sign(1, &mut many).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-too-many-inputs"), "{e}");
    assert!(t.chain.lock().unwrap().asked.is_empty());
}

/// Containers that are changed on the way: signers who do not belong, who come twice, another
/// network, a size above the bound, and outputs the first signer never saw.
#[tokio::test]
async fn a_changed_container_is_worthless() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    t.sync(0).await;
    let d = t.pay(0, YEC / 2);
    let mut one = d.clone();
    t.sign(1, &mut one).await.unwrap();
    let record = d.as_bytes().len() - 32 - 1..one.as_bytes().len() - 32;
    let parse = |b: &[u8]| error(MultisigDraft::parse(NET, b));

    // the same signer twice; a signer at a place that is not its own; a key outside the set
    let twice = changed(&one, |b| {
        let again = b[record.start + 1..].to_vec();
        b.extend(again);
        b[record.start] = 2;
    });
    assert!(parse(&twice).starts_with("pqmultisig-container-malformed"));
    let place = one.as_bytes()[record.start + 1];
    let moved = changed(&one, |b| b[record.start + 1] = (place + 1) % 3);
    assert!(parse(&moved).starts_with("pqmultisig-container-malformed"));
    let outsider = wallet(4).cosigner_key(yew_core::wallet::CosignerKeyRef::new(0));
    let foreign = changed(&one, |b| {
        b[record.start + 2..][..897].copy_from_slice(outsider.public_key())
    });
    assert!(parse(&foreign).starts_with("pqmultisig-container-malformed"));
    // a wallet outside the set, with the same container
    let stranger = wallet(4);
    ms::new_cosigner_key(&stranger).unwrap();
    let e = ms::sign(&stranger, &t.client, &mut d.clone(), &t.next(), None).await;
    assert!(error(e).starts_with("pqmultisig-no-key"));

    // another network, in the container and in the wallet
    assert!(parse(&rebuilt(&d, 1, |_, _| ())).starts_with("pqmultisig-container-network"));
    let test = MultisigDraft::parse(Network::Testnet, &rebuilt(&d, 1, |_, _| ())).unwrap();
    let e = t.sign(1, &mut test.clone()).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-container-network"), "{e}");
    let e = t.send(1, &test).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-container-network"), "{e}");
    // above the size bound
    let mut large = one.as_bytes().to_vec();
    large.resize(ms::MAX_CONTAINER + 1, 0);
    assert!(parse(&large).contains("too large"));
    let text = "A".repeat(ms::MAX_CONTAINER_TEXT + 1);
    assert!(error(MultisigDraft::from_text(NET, &text)).contains("too large"));

    // an extra output: the view shows it, the signature of the other payment is worthless in it,
    // and the two do not combine
    let extra = TxOut {
        value: YEC / 10,
        script_pubkey: script::p2pkh_script(&[0x66; 20]),
    };
    let more = read(&rebuilt(&d, 2, |tx, _| {
        tx.vout[1].value -= extra.value;
        tx.vout.push(extra.clone());
    }));
    let v = more.view();
    assert_eq!((v.outputs.len(), v.outputs.last()), (3, Some(&extra)));
    assert!(!v.is_change(&extra));
    let e = error(MultisigDraft::combine_all(&[one.clone(), more.clone()]));
    assert!(e.starts_with("pqmultisig-container-mismatch"), "{e}");
    let tail = one.as_bytes()[record.clone()].to_vec();
    let grafted = read(&changed(&more, |b| {
        b.pop();
        b.extend(&tail);
    }));
    let v = grafted.view();
    assert_eq!((v.signers.len(), v.invalid_signers.len()), (0, 1));
    let e = error(MultisigDraft::combine_all(std::slice::from_ref(&grafted)));
    assert!(e.starts_with("pqmultisig-signature-invalid: rqf"), "{e}");
    let mut late = grafted.clone();
    t.sign(2, &mut late).await.unwrap();
    let e = t.send(2, &late).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-incomplete: 1 of 2"), "{e}");
    // a data output, or a delay, is not even read
    for f in [
        (|tx: &mut Transaction| tx.vout[0].script_pubkey = vec![0x6a, 1, 1])
            as fn(&mut Transaction),
        |tx| tx.lock_time = 1,
        |tx| tx.vin[0].sequence = 0,
    ] {
        let e = parse(&rebuilt(&d, 2, |tx, _| f(tx)));
        assert!(e.starts_with("pqmultisig-container-shape"), "{e}");
    }
}

/// A fee far above the usual needs its own confirmation from each signer, and from the sender.
#[tokio::test]
async fn an_unusual_fee_is_confirmed() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    for n in 0..3 {
        t.sync(n).await;
    }
    let d = t.pay(0, YEC / 2);
    let mut costly = read(&rebuilt(&d, 2, |tx, _| tx.vout[1].value -= YEC / 5));
    assert!(costly.view().fee > YEC / 5);
    let e = t.sign(1, &mut costly).await.unwrap_err();
    assert!(e.starts_with("unusual-fee"), "{e}");
    let ack = ms::guard(&t.w[1], &costly).unwrap().ack;
    for n in [1, 2] {
        ms::sign(&t.w[n], &t.client, &mut costly, &t.next(), ack.as_deref())
            .await
            .unwrap();
    }
    let e = t.send(1, &costly).await.unwrap_err();
    assert!(e.starts_with("unusual-fee"), "{e}");
}

/// What the gate refuses in a finished spend of the address.
#[tokio::test]
async fn the_gate_checks_a_finished_spend() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    t.sync(0).await;
    let mut d = t.pay(0, YEC / 2);
    t.sign(1, &mut d).await.unwrap();
    t.sign(2, &mut d).await.unwrap();
    let raw = d.finalize(&t.next()).unwrap();
    let hash = t.policy.hash();
    let store = &t.w[0].store;
    let check = |path: gate::Path, tx: &Transaction| {
        gate::check_with_scripts(
            path,
            &tx.serialize().unwrap(),
            |op| store.utxo_class(op).unwrap(),
            |op| store.utxo_txout(op).unwrap().map(|o| o.script_pubkey),
        )
    };
    let (good, _) = Transaction::parse(&raw).unwrap();
    let path = gate::Path::PqMultisigSpend(hash);
    assert_eq!(check(path, &good), Ok(good.clone()));
    // no other path spends it, and this path spends no other account
    for other in [
        gate::Path::Yec,
        gate::Path::PqSpend,
        gate::Path::Shield,
        gate::Path::YedTransfer,
    ] {
        assert!(check(other, &good).is_err(), "{other:?}");
    }
    assert!(check(gate::Path::PqMultisigSpend([1; 32]), &good).is_err());
    let refused = |f: &dyn Fn(&mut Transaction), want: &str| {
        let mut tx = good.clone();
        f(&mut tx);
        let e = error(check(path, &tx));
        assert!(e.contains(want), "{e}");
    };
    refused(
        &|tx| tx.vin[0].prevout.n = 9,
        "not a known unspent output of this wallet",
    );
    refused(&|tx| tx.vout[0].value = TOKEN_VALUE, "TOKEN_VALUE");
    let data = |script_pubkey: Vec<u8>| TxOut {
        value: 0,
        script_pubkey,
    };
    refused(&|tx| tx.vout.push(data(vec![0x6a])), "OP_RETURN");
    refused(&|tx| tx.vout.push(data(vec![0x51])), "addresses only");
    refused(&|tx| tx.vin[0].script_sig.clear(), "policy and signatures");
    let other = MultisigPolicy::new(1, &[[1; 32], [2; 32]]).unwrap();
    let mut sig = vec![0x51; 4];
    script::push_data(&mut sig, &other.to_bytes());
    refused(
        &|tx| tx.vin[0].script_sig = sig.clone(),
        "policy and signatures",
    );
    // the relay limit of a scriptSig: 5 signers of 16 keys are below it, 6 are above
    let wide = |k: u8| {
        let mut bytes = vec![k, 16];
        bytes.extend((1..=16u8).flat_map(|i| [i; 32]));
        let policy = MultisigPolicy::parse(&bytes).unwrap();
        let signer = (&[1u8; 667][..], &[2u8; 897][..]);
        let mut tx = good.clone();
        tx.vin[0].script_sig = policy.script_sig(&vec![signer; usize::from(k)]);
        let size = tx.vin[0].script_sig.len();
        let checked = gate::check_with_scripts(
            gate::Path::PqMultisigSpend(policy.hash()),
            &tx.serialize().unwrap(),
            |_| Some(UtxoClass::PqMultisig),
            |_| Some(policy.script()),
        );
        (size, checked.map(|_| ()).map_err(|e| e.to_string()))
    };
    assert_eq!(wide(5), (8_392, Ok(())));
    let (size, refused) = wide(6);
    assert_eq!(size, 9_967);
    assert!(refused.unwrap_err().contains("policy and signatures"));
    // a coin of another followed account, or one whose script is not known
    for script in [Some(other.script()), None] {
        let check = gate::check_with_scripts(
            path,
            &raw,
            |_| Some(UtxoClass::PqMultisig),
            |_| script.clone(),
        );
        assert!(error(check).contains("only that address's coins"));
    }
    // a coin of another class
    let check = gate::check_with_scripts(
        path,
        &raw,
        |_| Some(UtxoClass::PqOwned),
        |_| Some(t.policy.script()),
    );
    assert!(error(check).contains("PQ_OWNED"));
}

/// A server that does not know multisig addresses: the note, never a silent 0; the wallet's own
/// coins and history are as ever, and a payment that may have confirmed is not given up.
#[tokio::test]
async fn a_server_without_multisig() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    let own = t.w[0].addresses().unwrap()[0].hash160;
    let mut plain = t.funding(7, &[3 * YEC]);
    plain.vout[0].script_pubkey = script::p2pkh_script(&own);
    t.mine(&plain);
    t.sync(0).await;
    let mut d = t.pay(0, YEC / 2);
    t.sign(1, &mut d).await.unwrap();
    t.sign(2, &mut d).await.unwrap();
    t.send(0, &d).await.unwrap();
    let kept = t.pay_plan(YEC);
    {
        let mut c = t.chain.lock().unwrap();
        c.refuses_multisig = true;
        c.tip = 2_000; // past the expiry
        c.index = 2_000;
    }
    let r = t.sync(0).await;
    assert!(r.pq_unindexed, "the note");
    assert_eq!(r.yec.0 + r.yec.1, 3 * YEC);
    assert_eq!(t.w[0].store.pending_txs().unwrap().len(), 1);
    assert!(kept.is_err(), "its coin is spent by the pending payment");
    let rows = t.w[0].store.history().unwrap();
    assert_eq!(rows.iter().filter(|r| r.pending).count(), 1);
    // with a server that knows them, it is seen to have expired, and the coin is free
    t.chain.lock().unwrap().refuses_multisig = false;
    let r = t.sync(0).await;
    assert!(!r.pq_unindexed);
    assert!(t.w[0].store.pending_txs().unwrap().is_empty());
    let a = ms::account(&t.w[0], &t.policy.hash()).unwrap();
    assert_eq!((a.balance, a.locked), (YEC, 0));
}

/// A payment that confirms while the server refuses the address is found later, however many blocks
/// were read in between, and not taken for expired.
#[tokio::test]
async fn a_payment_confirmed_unseen() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    t.sync(0).await;
    let mut d = t.pay(0, YEC / 2);
    t.sign(1, &mut d).await.unwrap();
    t.sign(2, &mut d).await.unwrap();
    let txid = t.send(0, &d).await.unwrap();
    let tx = t.chain.lock().unwrap().sent.pop().unwrap();
    t.mine(&tx);
    for (refuses, tip) in [(true, 500), (true, 3_000), (false, 3_001)] {
        {
            let mut c = t.chain.lock().unwrap();
            c.refuses_multisig = refuses;
            (c.tip, c.index) = (tip, tip);
        }
        t.sync(0).await;
    }
    let id = yew_core::tx::txid_from_hex(&txid).unwrap();
    let row = t.w[0].store.history_row(&id).unwrap().unwrap();
    assert_eq!((row.height, row.pending), (102, false), "{row:?}");
    assert_eq!(t.balance(0), YEC - YEC / 2 - d.view().fee);
}

impl Three {
    /// A payment of `value` by the first wallet, not kept.
    fn pay_plan(&self, value: i64) -> Result<ms::SpendPreview, String> {
        let to = vec![(keys::encode_p2pkh(NET, &[0x42; 20]), value)];
        let o = SpendOptions::default();
        ms::build_spend(&self.w[0], &self.policy.hash(), &to, &o, &self.next())
            .map_err(|e| e.to_string())
    }
}

/// An index that falls behind does not hide a coin; the coins of a draft are free again when no
/// later block can hold it, or when somebody else's transaction spent them.
#[tokio::test]
async fn coins_and_locks_over_time() {
    let mut t = Three::new().await;
    let first = t.funding(9, &[YEC]);
    t.mine(&first); // 101
    t.sync(0).await;
    t.mine(&t.funding(8, &[2 * YEC])); // 102
    t.sync(0).await;
    assert_eq!(t.balance(0), 3 * YEC);
    t.chain.lock().unwrap().index = 101;
    let r = t.sync(0).await;
    assert_eq!((r.scanned, t.balance(0)), (101, 3 * YEC));
    t.chain.lock().unwrap().index = 102;

    let d = t.pay(0, YEC / 2);
    let expiry = u64::from(d.view().expiry_height);
    let locked = |t: &Three| ms::accounts(&t.w[0]).unwrap()[0].locked;
    for (tip, want) in [(expiry - 1, 2 * YEC), (expiry, 0)] {
        {
            let mut c = t.chain.lock().unwrap();
            (c.tip, c.index) = (tip, tip);
        }
        t.sync(0).await;
        assert_eq!(locked(&t), want, "at {tip}");
    }
    // spent by a transaction of the others
    let mut d = t.pay(0, YEC / 2);
    t.sign(1, &mut d).await.unwrap();
    t.sign(2, &mut d).await.unwrap();
    let raw = d.finalize(&t.next()).unwrap();
    t.mine(&Transaction::parse(&raw).unwrap().0);
    t.sync(0).await;
    assert_eq!(t.balance(0), 3 * YEC - YEC / 2 - d.view().fee);
    assert!(t.w[0].store.locks().unwrap().is_empty());
}

/// The full re-read of the history after an update asks for the shared address too, so its rows
/// stand; with a server that refuses it they stand as well.
#[tokio::test]
async fn the_history_is_read_again() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    t.sync(0).await;
    let rows = t.w[0].store.history().unwrap();
    assert_eq!(rows.len(), 1);
    for refuses in [true, false] {
        t.chain.lock().unwrap().refuses_multisig = refuses;
        t.w[0].store.set_meta("history_recheck", "").unwrap();
        let r = t.sync(0).await;
        assert!(!r.history_unchecked);
        assert_eq!(t.w[0].store.history().unwrap(), rows, "{refuses}");
        assert_eq!(
            t.w[0].store.meta("history_recheck").unwrap().unwrap(),
            "done"
        );
    }
    // a block that a reorganisation dropped takes the coin and the row with it
    t.chain.lock().unwrap().txs.clear();
    t.sync(0).await;
    assert_eq!(t.balance(0), 0);
    assert!(t.w[0].store.history().unwrap()[0].pending);
}

/// A mining reward cannot be spent to an address: it is not offered, also not while the index is
/// behind.
#[tokio::test]
async fn a_mining_reward_is_not_offered() {
    let mut t = Three::new().await;
    let reward = t.funding(9, &[YEC]);
    t.chain.lock().unwrap().coinbase = Some(reward.txid().unwrap());
    t.mine(&reward);
    for index in [101, 100] {
        t.chain.lock().unwrap().index = index;
        t.sync(0).await;
        assert_eq!(t.balance(0), 0);
        assert_eq!(t.w[0].store.utxos().unwrap()[0].class, UtxoClass::Held);
    }
}

/// A mining reward a server does not mark (an older lightwalletd, an index that does not fill the
/// flag) is read from its transaction: it is in no balance and no payment. A co-signer's payment
/// that spends it is neither signed nor sent, whatever the server says.
#[tokio::test]
async fn a_mining_reward_without_the_flag() {
    let mut t = Three::new().await;
    let mut reward = t.funding(9, &[5 * YEC, YEC]);
    reward.vin[0].prevout = OutPoint {
        txid: [0; 32],
        n: u32::MAX,
    };
    let own = t.w[0].addresses().unwrap()[0].hash160;
    reward.vout[1].script_pubkey = script::p2pkh_script(&own);
    let reward_id = reward.txid().unwrap();
    let plain = t.funding(8, &[YEC]);
    t.mine(&reward);
    t.mine(&plain);
    t.sync(0).await;
    assert_eq!(t.balance(0), YEC);
    let class = |w: &Wallet, n: u32| {
        let op = OutPoint { txid: reward_id, n };
        w.store.utxo_class(&op).unwrap()
    };
    assert_eq!(class(&t.w[0], 0), Some(UtxoClass::Held));
    assert_eq!(class(&t.w[0], 1), Some(UtxoClass::Coinbase));
    // the answer is kept: the next sync does not ask for the transaction again
    t.chain.lock().unwrap().asked.clear();
    t.sync(0).await;
    assert!(!t.chain.lock().unwrap().asked.contains(&reward_id));
    assert_eq!(class(&t.w[0], 0), Some(UtxoClass::Held));
    // the builder takes the other coin, though the reward is larger
    let too_much = t.pay_plan(2 * YEC);
    assert!(too_much.is_err(), "{too_much:?}");
    let d = t.pay(0, YEC / 2);
    let inputs = d.view().inputs;
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].0.txid, plain.txid().unwrap());
    // a co-signer's payment that spends the reward: the amount is right, it is refused
    let spends_reward = read(&rebuilt(&d, 2, |tx, amounts| {
        tx.vin[0].prevout = OutPoint {
            txid: reward_id,
            n: 0,
        };
        amounts[0] = 5 * YEC;
        let last = tx.vout.len() - 1;
        tx.vout[last].value += 4 * YEC;
    }));
    assert_eq!(spends_reward.view().fee, d.view().fee);
    for n in [1, 2] {
        let mut signed = spends_reward.clone();
        let e = t.sign(n, &mut signed).await.unwrap_err();
        assert!(e.starts_with("pqmultisig-mining-reward"), "{e}");
        assert_eq!(signed, spends_reward);
    }
    let e = t.send(0, &spends_reward).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-mining-reward"), "{e}");
    assert!(t.chain.lock().unwrap().sent.is_empty());
    // the payment of the other coin is signed as ever
    let mut ok = d.clone();
    assert_eq!(t.sign(1, &mut ok).await, Ok(1));
}

/// An address followed later: its history and coins are read from the start, or from the height the
/// user gives; what it pays to the wallet's own address counts as the wallet's.
#[tokio::test]
async fn an_account_followed_later() {
    let mut t = Three::new().await;
    let mut both = t.funding(9, &[YEC, YEC]);
    let mut late = wallet(5);
    let own = late.addresses().unwrap()[0].hash160;
    both.vout[1].script_pubkey = script::p2pkh_script(&own);
    t.mine(&both); // 101
    t.mine(&t.funding(8, &[4 * YEC])); // 102
    t.chain.lock().unwrap().tip = 300;
    t.chain.lock().unwrap().index = 300;
    sync::sync(&mut late, &mut t.client, None).await.unwrap();
    let options = |birthday| ImportOptions {
        watch_only: true,
        birthday,
        ..Default::default()
    };
    let record = t.policy.to_record(NET);
    ms::import_account(&late, &record, &options(None)).unwrap();
    let r = sync::sync(&mut late, &mut t.client, None).await.unwrap();
    assert_eq!(r.yec.0 + r.yec.1, YEC, "only its own");
    assert_eq!(ms::accounts(&late).unwrap()[0].balance, 5 * YEC);
    let rows = late.store.history().unwrap();
    assert_eq!(rows.len(), 2);
    let deltas: HashSet<(i64, &str)> = rows
        .iter()
        .map(|r| (r.yec_delta, r.label.as_str()))
        .collect();
    assert_eq!(deltas, HashSet::from([(YEC, ""), (0, "shared address")]));
    // watch-only: it sees a payment, and cannot sign it
    t.sync(0).await;
    let mut d = ms::keep_draft(&late, &t.pay(0, YEC)).unwrap();
    let e = ms::sign(&late, &t.client, &mut d, &t.next(), None).await;
    assert!(error(e).starts_with("pqmultisig-no-key"));
}

/// A wallet as [`wallet`], with Falcon in force as a server's terms say it: only then are the own
/// addresses of the co-signer keys asked for.
fn falcon_wallet(n: u8) -> Wallet {
    let store = Store::open_in_memory().unwrap();
    for index in 0..60u8 {
        let mut hash = [n; 32];
        hash[0] = index;
        let id = PqKeyId { scheme: 1, hash };
        store.set_pq_owner(index.into(), &id).unwrap();
    }
    store.set_meta("pq_terms", "100 0 1").unwrap();
    Wallet::from_parts(store, NET, &[n; 64], None).unwrap()
}

/// Specification 4.1: what is paid to the own address of a co-signer key is found, is a plain
/// post-quantum balance marked as that key's, and is spent by that key alone as a plain
/// post-quantum send. The shared address's coins are no part of it. A key past the ones handed
/// out is watched too, and counts as handed out once it is paid. A wallet restored from the
/// phrase finds the coins again once it uses multisig; a wallet that does not asks for nothing.
#[tokio::test]
async fn coins_at_a_cosigner_key() {
    use yew_core::build::pq_send;
    let mut w = falcon_wallet(1);
    let (key, key_address) = ms::new_cosigner_key(&w).unwrap();
    let others: Vec<String> = [wallet(2), wallet(3)]
        .iter()
        .map(|w| ms::new_cosigner_key(w).unwrap().1)
        .collect();
    let all = [key_address.clone(), others[0].clone(), others[1].clone()];
    let policy = MultisigPolicy::create(NET, 2, &all).unwrap();
    ms::import_account(&w, &policy.to_record(NET), &ImportOptions::default()).unwrap();
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        ..Default::default()
    }));
    let mut client = CompactClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    let key_script = script_of(&key_address).unwrap();
    // a key the wallet has not handed out yet, within the ones it watches
    let (later, later_id) = ms::watched_cosigner_keys(&w).unwrap()[3];
    assert_eq!(later.index(), 3);
    let later_address = keys::encode_pq_yec(NET, &later_id).unwrap();
    // one transaction pays the shared address, this wallet's keys and another co-signer's key
    let mut paid = Transaction::new_v4();
    paid.vin.push(TxIn::new(OutPoint {
        txid: [1; 32],
        n: 0,
    }));
    for (value, script_pubkey) in [
        (5 * YEC, policy.script()),
        (YEC, key_script.clone()),
        (3 * YEC, script_of(&others[0]).unwrap()),
        (2 * YEC, script_of(&later_address).unwrap()),
    ] {
        paid.vout.push(TxOut {
            value,
            script_pubkey,
        });
    }
    let paid_id = paid.txid().unwrap();
    chain.lock().unwrap().mine(paid.clone());
    sync::sync(&mut w, &mut client, None).await.unwrap();

    let coin = OutPoint {
        txid: paid_id,
        n: 1,
    };
    let held = ms::cosigner_key_balances(&w).unwrap();
    let later_held = ms::CosignerKeyBalance {
        key: later,
        address: later_address.clone(),
        balance: 2 * YEC,
        coins: 1,
    };
    assert_eq!(
        held,
        [
            ms::CosignerKeyBalance {
                key,
                address: key_address.clone(),
                balance: YEC,
                coins: 1,
            },
            later_held.clone()
        ]
    );
    let utxos = w.store.utxos().unwrap();
    assert_eq!(yew_core::coins::pq_yec_balance(&utxos), 3 * YEC);
    let found = utxos.iter().find(|u| u.outpoint == coin).unwrap();
    assert_eq!(
        (found.class, &found.address),
        (UtxoClass::PqOwned, &key_address)
    );
    // the other co-signer's key is not this wallet's; the shared coin is in no balance of it
    assert_eq!(utxos.len(), 3);
    assert_eq!(ms::account(&w, &policy.hash()).unwrap().balance, 5 * YEC);
    assert_eq!(
        w.store.history_row(&paid_id).unwrap().unwrap().yec_delta,
        3 * YEC
    );

    // spent as a plain post-quantum send: that coin only, signed by that key
    let to = keys::encode_p2pkh(NET, &[0x42; 20]);
    let p = pq_send::build_pq_send(&w, &key_address, &to, YEC / 2, 101, PQREADY_BRANCH_ID).unwrap();
    assert_eq!(p.inputs.len(), 1);
    assert_eq!(
        (p.inputs[0].outpoint, p.inputs[0].class),
        (coin, UtxoClass::PqOwned)
    );
    let (tx, _) = Transaction::parse(&p.raw).unwrap();
    assert_eq!(tx.vin.len(), 1);
    assert_eq!(tx.vin[0].prevout, coin);
    let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&tx.vin[0].script_sig).unwrap();
    assert_eq!(PqKeyId::of(2, &pk), w.cosigner_key(key).id());
    let digest = tx
        .sighash(0, &key_script, YEC, 1, PQREADY_BRANCH_ID)
        .unwrap();
    assert!(yew_core::pq::verify(2, &pk, &sig[..sig.len() - 1], &digest));
    // the same signature is none for the shared address: its digest names another script
    let shared = tx
        .sighash(0, &policy.script(), YEC, 1, PQREADY_BRANCH_ID)
        .unwrap();
    assert!(!yew_core::pq::verify(
        2,
        &pk,
        &sig[..sig.len() - 1],
        &shared
    ));
    // a key that is not watched, and the address of another co-signer, are refused
    for from in [&others[0], &policy.address(NET)] {
        let r = pq_send::build_pq_send(&w, from, &to, YEC / 2, 101, PQREADY_BRANCH_ID);
        assert!(r.is_err(), "{from}");
    }
    let yb = YellowbackClient::from_channel(client.channel());
    let (mut v, _) = Validator::detect(yb).await.unwrap();
    pq_send::broadcast(&w, &mut client, &mut v, &p, None)
        .await
        .unwrap();
    let sent = chain.lock().unwrap().sent.pop().unwrap();
    assert_eq!(sent.txid().unwrap(), p.txid);
    chain.lock().unwrap().mine(sent);
    sync::sync(&mut w, &mut client, None).await.unwrap();
    let held = ms::cosigner_key_balances(&w).unwrap();
    assert_eq!((held.len(), held[0].balance), (2, p.change));
    assert_eq!(held[1], later_held);
    assert!(p.change > 0);
    assert_eq!(ms::account(&w, &policy.hash()).unwrap().balance, 5 * YEC);
    // the key that was paid counts as handed out: the next one is new
    assert_eq!(ms::new_cosigner_key(&w).unwrap().0.index(), 4);

    // the phrase alone, on a network where this build knows no first use of multisig: a wallet that
    // has no key handed out and follows no account asks for no such address
    let mut restored = falcon_wallet(1);
    assert!(ms::watched_cosigner_keys(&restored).unwrap().is_empty());
    sync::sync(&mut restored, &mut client, None).await.unwrap();
    assert!(ms::cosigner_key_balances(&restored).unwrap().is_empty());
    assert!(restored.store.history_row(&paid_id).unwrap().is_none());
    // with its first key it watches, and finds everything: the account file is not needed
    assert_eq!(ms::new_cosigner_key(&restored).unwrap().0.index(), 0);
    assert_eq!(ms::watched_cosigner_keys(&restored).unwrap().len(), 21);
    sync::sync(&mut restored, &mut client, None).await.unwrap();
    let again = ms::cosigner_key_balances(&restored).unwrap();
    assert_eq!(again, held);
    assert!(ms::accounts(&restored).unwrap().is_empty());
    // its history is that of the key's address: the payment in, and the send
    let delta = |txid: &[u8; 32]| {
        restored
            .store
            .history_row(txid)
            .unwrap()
            .map(|r| r.yec_delta)
    };
    assert_eq!(delta(&paid_id), Some(3 * YEC));
    assert_eq!(delta(&p.txid), Some(p.change - YEC));
    // the keys that were paid count as handed out: the next one is new
    assert_eq!(ms::new_cosigner_key(&restored).unwrap().0.index(), 4);
    // another phrase finds nothing there
    let mut stranger = falcon_wallet(4);
    ms::new_cosigner_key(&stranger).unwrap();
    sync::sync(&mut stranger, &mut client, None).await.unwrap();
    assert!(ms::cosigner_key_balances(&stranger).unwrap().is_empty());
}

/// The order of the refusals (specification 4.3): a coin that differs is named before a
/// transaction the server does not give, and before missing signatures. Nothing is signed or sent.
#[tokio::test]
async fn a_coin_that_differs_is_named_first() {
    let mut t = Three::new().await;
    let (first, second) = (t.funding(9, &[2 * YEC]), t.funding(8, &[YEC]));
    t.mine(&first);
    t.mine(&second);
    t.sync(0).await;
    let d = t.pay(0, 2 * YEC + YEC / 2);
    let inputs = d.view().inputs;
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].0.txid, first.txid().unwrap());
    // the first coin's transaction is not given, the second coin's amount is wrong
    let hidden = first.txid().unwrap();
    t.chain.lock().unwrap().lies.insert(hidden, Vec::new());
    let mut bad = read(&rebuilt(&d, 2, |_, a| a[1] += 1));
    let before = bad.clone();
    let e = t.sign(1, &mut bad).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-amount-mismatch"), "{e}");
    assert_eq!(bad, before);
    // both were asked for: the answer does not depend on which comes first
    let asked = t.chain.lock().unwrap().asked.clone();
    assert!(asked.contains(&hidden) && asked.contains(&second.txid().unwrap()));
    // with the right amounts it is the transaction that is missing
    let mut own = d.clone();
    let e = t.sign(1, &mut own).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-amounts-unknown"), "{e}");
    assert_eq!(own, d);
    t.chain.lock().unwrap().lies.clear();

    // send: an unsigned payment with a wrong amount, with the right ones, and one past its expiry
    let e = t.send(0, &before).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-amount-mismatch"), "{e}");
    let e = t.send(0, &d).await.unwrap_err();
    assert!(e.starts_with("pqmultisig-incomplete"), "{e}");
    t.chain.lock().unwrap().asked.clear();
    let late = NextBlock {
        height: u64::from(d.view().expiry_height) + 1,
        ..t.next()
    };
    let yb = YellowbackClient::from_channel(t.client.channel());
    let (mut v, _) = Validator::detect(yb).await.unwrap();
    let sent = ms::send(&t.w[0], &mut t.client, &mut v, &before, &late, None).await;
    assert!(error(sent).starts_with("pqmultisig-expired"));
    assert!(t.chain.lock().unwrap().asked.is_empty());
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// A wallet restored from its phrase signs before the account file is imported: its key is among
/// the watched ones. It signs what it was shown and checked, as any co-signer; a wallet of another
/// phrase is told what to do.
#[tokio::test]
async fn a_restored_wallet_signs() {
    let mut t = Three::new().await;
    let funding = t.funding(9, &[YEC]);
    t.mine(&funding);
    t.sync(0).await;
    let d = t.pay(0, YEC / 2);
    let mut restored = wallet(2);
    sync::sync(&mut restored, &mut t.client, None)
        .await
        .unwrap();
    assert!(ms::accounts(&restored).unwrap().is_empty());
    let next = t.next();
    // a wrong amount is refused by it too, and a server that gives no transaction
    let mut bad = read(&rebuilt(&d, 2, |_, a| a[0] += 1));
    let e = error(ms::sign(&restored, &t.client, &mut bad, &next, None).await);
    assert!(e.starts_with("pqmultisig-amount-mismatch"), "{e}");
    let txid = funding.txid().unwrap();
    t.chain.lock().unwrap().lies.insert(txid, Vec::new());
    let mut unknown = d.clone();
    let e = error(ms::sign(&restored, &t.client, &mut unknown, &next, None).await);
    assert!(e.starts_with("pqmultisig-amounts-unknown"), "{e}");
    assert_eq!(unknown, d);
    t.chain.lock().unwrap().lies.clear();
    let mut signed = d.clone();
    let added = ms::sign(&restored, &t.client, &mut signed, &next, None).await;
    assert_eq!(added.unwrap(), 1);
    // the record is the one wallet 2 itself makes for this payment: same key, same place
    let mut by_owner = d.clone();
    assert_eq!(t.sign(1, &mut by_owner).await, Ok(1));
    assert_eq!(signed.view().signers, by_owner.view().signers);
    assert_eq!(signed.id(), d.id());
    assert!(signed.view().invalid_signers.is_empty());
    // signing handed out nothing
    assert_eq!(ms::new_cosigner_key(&restored).unwrap().0.index(), 0);
    let mut stranger = wallet(9);
    sync::sync(&mut stranger, &mut t.client, None)
        .await
        .unwrap();
    let mut none = d.clone();
    let e = error(ms::sign(&stranger, &t.client, &mut none, &next, None).await);
    assert!(e.starts_with("pqmultisig-no-key: "), "{e}");
    assert!(e.contains("import the account file first"), "{e}");
    assert_eq!(none, d);
}

/// A coin a server lists for a shared address with another script is not a coin of it.
#[tokio::test]
async fn a_listed_coin_with_another_script() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    let other = script::pq_multisig_script(&[1; 32]);
    for wrong in [other, script::p2pkh_script(&[2; 20]), Vec::new()] {
        t.chain.lock().unwrap().listed_script = Some(wrong);
        t.sync(0).await;
        let rows = t.w[0].store.utxos().unwrap();
        let shared: Vec<_> = (rows.iter())
            .filter(|u| u.class == UtxoClass::PqMultisig)
            .collect();
        assert!(shared.is_empty(), "{shared:?}");
        assert_eq!(t.balance(0), 0);
    }
    t.chain.lock().unwrap().listed_script = None;
    t.sync(0).await;
    assert_eq!(t.balance(0), YEC);
}

/// A chain at height 100 and a client of its server.
async fn chain_at_100() -> (Shared, CompactClient) {
    let chain: Shared = Arc::new(Mutex::new(Chain {
        tip: 100,
        index: 100,
        ..Default::default()
    }));
    let client = CompactClient::connect(&listen(chain.clone()))
        .await
        .unwrap();
    (chain, client)
}

/// A transaction that spends `prevout` and pays `value` to each of `scripts`.
fn paying(prevout: OutPoint, value: i64, scripts: &[Vec<u8>]) -> Transaction {
    let mut t = Transaction::new_v4();
    t.vin.push(TxIn::new(prevout));
    for s in scripts {
        t.vout.push(TxOut {
            value,
            script_pubkey: s.clone(),
        });
    }
    t
}

const SOME_COIN: OutPoint = OutPoint {
    txid: [1; 32],
    n: 0,
};

/// A co-signer key watched for the first time is read from the wallet's birthday, not from the
/// last blocks: a payment older than the reorg window has its history row.
#[tokio::test]
async fn a_new_cosigner_key_is_read_from_the_birthday() {
    let mut w = falcon_wallet(1);
    let (chain, mut client) = chain_at_100().await;
    let key_id = w
        .cosigner_key(yew_core::wallet::CosignerKeyRef::new(0))
        .id();
    let address = keys::encode_pq_yec(NET, &key_id).unwrap();
    let paid = paying(SOME_COIN, YEC, &[script_of(&address).unwrap()]);
    let paid_id = paid.txid().unwrap();
    chain.lock().unwrap().mine(paid); // 101
    chain.lock().unwrap().tip = 300;
    chain.lock().unwrap().index = 300;
    // not in use yet: the blocks up to 300 count as read, the key's address was never asked for
    sync::sync(&mut w, &mut client, None).await.unwrap();
    assert!(w.store.history_row(&paid_id).unwrap().is_none());
    const { assert!(300 - 101 > sync::REORG_WINDOW) };
    let (key, handed) = ms::new_cosigner_key(&w).unwrap();
    assert_eq!((key.index(), &handed), (0, &address));
    sync::sync(&mut w, &mut client, None).await.unwrap();
    let row = w.store.history_row(&paid_id).unwrap().unwrap();
    assert_eq!((row.height, row.yec_delta), (101, YEC));
    assert_eq!(ms::cosigner_key_balances(&w).unwrap()[0].balance, YEC);
    // a key that comes into the watch later, by a payment to a key before it, likewise
    let later = ms::watched_cosigner_keys(&w).unwrap();
    assert_eq!(later.len(), 21);
    let new_id = w
        .cosigner_key(yew_core::wallet::CosignerKeyRef::new(21))
        .id();
    let new_address = keys::encode_pq_yec(NET, &new_id).unwrap();
    let old = paying(
        OutPoint {
            txid: [2; 32],
            n: 0,
        },
        2 * YEC,
        &[script_of(&new_address).unwrap()],
    );
    let old_id = old.txid().unwrap();
    {
        let mut c = chain.lock().unwrap();
        c.txs.push((150, old));
        c.tip = 600;
        c.index = 600;
    }
    sync::sync(&mut w, &mut client, None).await.unwrap();
    assert!(w.store.history_row(&old_id).unwrap().is_none());
    // two more keys handed out: key 21 is watched now
    ms::new_cosigner_key(&w).unwrap();
    ms::new_cosigner_key(&w).unwrap();
    sync::sync(&mut w, &mut client, None).await.unwrap();
    let row = w.store.history_row(&old_id).unwrap().unwrap();
    assert_eq!((row.height, row.yec_delta), (150, 2 * YEC));
}

/// A server that refuses the address of a co-signer key does not stop the sync, and the keys do
/// not count as read: when a server answers, they are read from the birthday.
#[tokio::test]
async fn a_server_refuses_the_cosigner_addresses() {
    let mut w = falcon_wallet(1);
    let (chain, mut client) = chain_at_100().await;
    let (_, address) = ms::new_cosigner_key(&w).unwrap();
    let own = w.addresses().unwrap()[0].hash160;
    let paid = paying(SOME_COIN, YEC, &[script_of(&address).unwrap()]);
    let paid_id = paid.txid().unwrap();
    let other = OutPoint {
        txid: [2; 32],
        n: 0,
    };
    {
        let mut c = chain.lock().unwrap();
        c.mine(paid); // 101
        c.mine(paying(other, 3 * YEC, &[script::p2pkh_script(&own)]));
        c.tip = 300;
        c.index = 300;
        c.refuses = vec![address.clone()];
    }
    let r = sync::sync(&mut w, &mut client, None).await.unwrap();
    assert!(r.pq_unindexed);
    // the rest of the wallet is synced
    assert_eq!(r.yec.0 + r.yec.1, 3 * YEC);
    assert!(ms::cosigner_key_balances(&w).unwrap().is_empty());
    assert!(w.store.history_row(&paid_id).unwrap().is_none());
    // the server answers: the payment, 199 blocks back, is found
    chain.lock().unwrap().refuses.clear();
    let r = sync::sync(&mut w, &mut client, None).await.unwrap();
    assert!(!r.pq_unindexed);
    assert_eq!(ms::cosigner_key_balances(&w).unwrap()[0].balance, YEC);
    let row = w.store.history_row(&paid_id).unwrap().unwrap();
    assert_eq!((row.height, row.yec_delta), (101, YEC));
}

/// A mining reward paid to a co-signer key's own address is part of that key's balance, in its own
/// class, whether the server marks it or not.
#[tokio::test]
async fn a_mining_reward_at_a_cosigner_key() {
    for flagged in [false, true] {
        let mut w = falcon_wallet(1);
        let (chain, mut client) = chain_at_100().await;
        let (key, address) = ms::new_cosigner_key(&w).unwrap();
        let null = OutPoint {
            txid: [0; 32],
            n: u32::MAX,
        };
        let key_script = script_of(&address).unwrap();
        let reward = paying(null, 5 * YEC, std::slice::from_ref(&key_script));
        let reward_id = reward.txid().unwrap();
        let plain = paying(SOME_COIN, YEC, &[key_script]);
        chain.lock().unwrap().coinbase = flagged.then_some(reward_id);
        chain.lock().unwrap().mine(reward);
        chain.lock().unwrap().mine(plain);
        sync::sync(&mut w, &mut client, None).await.unwrap();
        let op = OutPoint {
            txid: reward_id,
            n: 0,
        };
        assert_eq!(
            w.store.utxo_class(&op).unwrap(),
            Some(UtxoClass::PqCoinbase)
        );
        let held = ms::cosigner_key_balances(&w).unwrap();
        let both = ms::CosignerKeyBalance {
            key,
            address,
            balance: 6 * YEC,
            coins: 2,
        };
        assert_eq!(held, [both], "flagged: {flagged}");
    }
}

/// A kept hash of a co-signer key that is not the hash of the key: the key is derived again and
/// compared before it signs, so the coin of another key is not spent with it.
#[tokio::test]
async fn a_damaged_kept_hash_is_refused() {
    let w = falcon_wallet(1);
    ms::new_cosigner_key(&w).unwrap();
    let watched = ms::watched_cosigner_keys(&w).unwrap();
    let (key, id) = watched[1];
    assert_eq!(ms::cosigner_key_for(&w, &id).unwrap().unwrap().id(), id);
    // key 1 is kept with the hash of another wallet's key
    let stranger = wallet(2).cosigner_key(key).id();
    assert_ne!(stranger, id);
    (w.store)
        .set_meta("cosigner_key_1", &keys::hex(&stranger.hash))
        .unwrap();
    assert_eq!(ms::watched_cosigner_keys(&w).unwrap()[1].1, stranger);
    let e = error(ms::cosigner_key_for(&w, &stranger).map(|k| k.map(|k| k.id())));
    assert!(e.contains("the kept hash of co-signer key 1"), "{e}");
    // the plain send from that address is refused with the same words
    let from = keys::encode_pq_yec(NET, &stranger).unwrap();
    let to = keys::encode_p2pkh(NET, &[0x42; 20]);
    let r = yew_core::build::pq_send::build_pq_send(&w, &from, &to, YEC, 101, PQREADY_BRANCH_ID);
    let e = error(r.map(|p| p.txid));
    assert!(e.contains("the kept hash of co-signer key 1"), "{e}");
    assert!(ms::cosigner_key_for(&w, &id).unwrap().is_none());
}

/// A wallet that only follows an account, with no key of its own handed out, watches its
/// co-signer keys: what was paid to one is found.
#[tokio::test]
async fn a_watch_only_wallet_watches_its_keys() {
    let t = Three::new().await;
    let mut w = falcon_wallet(5);
    assert!(ms::watched_cosigner_keys(&w).unwrap().is_empty());
    let options = ImportOptions {
        watch_only: true,
        ..Default::default()
    };
    let a = ms::import_account(&w, &t.policy.to_record(NET), &options).unwrap();
    assert_eq!(a.own_key, None);
    let watched = ms::watched_cosigner_keys(&w).unwrap();
    assert_eq!(watched.len(), 20);
    let address = keys::encode_pq_yec(NET, &watched[0].1).unwrap();
    let mut client = t.client.clone();
    (t.chain.lock().unwrap()).mine(paying(SOME_COIN, YEC, &[script_of(&address).unwrap()]));
    sync::sync(&mut w, &mut client, None).await.unwrap();
    let held = ms::cosigner_key_balances(&w).unwrap();
    assert_eq!((held.len(), held[0].balance), (1, YEC));
    assert_eq!(held[0].address, address);
}

/// `sign` looks for its key among the ones handed out and 20 more: with none handed out, key 19
/// signs and key 20 does not.
#[tokio::test]
async fn sign_looks_twenty_keys_ahead() {
    let (chain, mut client) = chain_at_100().await;
    let mut builder = wallet(1);
    let own = ms::new_cosigner_key(&builder).unwrap().1;
    let third = ms::new_cosigner_key(&wallet(3)).unwrap().1;
    let restored = wallet(2);
    let key_address = |index: u32| {
        let id = restored
            .cosigner_key(yew_core::wallet::CosignerKeyRef::new(index))
            .id();
        keys::encode_pq_yec(NET, &id).unwrap()
    };
    let next = NextBlock {
        height: 103,
        branch_id: PQREADY_BRANCH_ID,
        multisig: true,
    };
    let mut drafts = Vec::new();
    for (fill, index) in [(1u8, 19u32), (2, 20)] {
        let all = [own.clone(), key_address(index), third.clone()];
        let policy = MultisigPolicy::create(NET, 2, &all).unwrap();
        ms::import_account(&builder, &policy.to_record(NET), &ImportOptions::default()).unwrap();
        let prevout = OutPoint {
            txid: [fill; 32],
            n: 0,
        };
        chain
            .lock()
            .unwrap()
            .mine(paying(prevout, YEC, &[policy.script()]));
        drafts.push(policy.hash());
    }
    sync::sync(&mut builder, &mut client, None).await.unwrap();
    let to = vec![(keys::encode_p2pkh(NET, &[0x42; 20]), YEC / 2)];
    let o = SpendOptions::default();
    let mut drafts = drafts.iter().map(|hash| {
        ms::build_spend(&builder, hash, &to, &o, &next)
            .unwrap()
            .draft
    });
    let (mut with_19, mut with_20) = (drafts.next().unwrap(), drafts.next().unwrap());
    assert_eq!(
        ms::sign(&restored, &client, &mut with_19, &next, None)
            .await
            .unwrap(),
        1
    );
    assert_eq!(with_19.view().signers.len(), 1);
    let before = with_20.clone();
    let e = error(ms::sign(&restored, &client, &mut with_20, &next, None).await);
    assert!(e.starts_with("pqmultisig-no-key: "), "{e}");
    assert!(e.contains("among its first 20 co-signer keys"), "{e}");
    assert_eq!(with_20, before);
    // signing handed out nothing
    assert_eq!(ms::new_cosigner_key(&restored).unwrap().0.index(), 0);
}

/// A caller that compared the coins itself hands the proof on: nothing is fetched a second time,
/// and the proof of another payment neither signs nor sends.
#[tokio::test]
async fn a_proof_is_of_one_payment() {
    let mut t = Three::new().await;
    t.mine(&t.funding(9, &[YEC]));
    t.mine(&t.funding(8, &[2 * YEC]));
    t.sync(0).await;
    let (first, second) = (t.pay(0, YEC + YEC / 2), t.pay(0, YEC / 2));
    assert_ne!(first.id(), second.id());
    let next = t.next();
    let proof = first.check_amounts(&t.client).await.unwrap();
    let other = second.check_amounts(&t.client).await.unwrap();
    t.chain.lock().unwrap().asked.clear();
    let mut signed = first.clone();
    let e = error(ms::sign_checked(&t.w[1], &mut signed, &other, &next, None));
    assert!(e.starts_with("pqmultisig-amounts-unknown"), "{e}");
    assert_eq!(signed, first);
    assert_eq!(
        ms::sign_checked(&t.w[1], &mut signed, &proof, &next, None).unwrap(),
        1
    );
    assert_eq!(
        ms::sign_checked(&t.w[2], &mut signed, &proof, &next, None).unwrap(),
        1
    );
    // the record is the one `sign` makes
    let mut by_sign = first.clone();
    assert_eq!(t.sign(1, &mut by_sign).await, Ok(1));
    let (one, both) = (by_sign.view().signers, signed.view().signers);
    assert_eq!((one.len(), both.len()), (1, 2));
    assert!(both.contains(&one[0]) && signed.view().invalid_signers.is_empty());
    assert_eq!(signed.id(), first.id());
    t.chain.lock().unwrap().asked.clear();
    let yb = YellowbackClient::from_channel(t.client.channel());
    let (mut v, _) = Validator::detect(yb).await.unwrap();
    let sent = ms::send_checked(&t.w[0], &mut t.client, &mut v, &signed, &other, &next, None).await;
    assert!(error(sent.map(|s| s.0)).starts_with("pqmultisig-amounts-unknown"));
    assert!(t.chain.lock().unwrap().sent.is_empty());
    let sent = ms::send_checked(&t.w[0], &mut t.client, &mut v, &signed, &proof, &next, None).await;
    sent.unwrap();
    assert_eq!(t.chain.lock().unwrap().sent.len(), 1);
    assert!(t.chain.lock().unwrap().asked.is_empty());
}
