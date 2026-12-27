// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The host-pair client pieces that need no running host: the DPF copy, the pair rule, the
//! deletion token, the short address of a hosted static address; and the mailbox epochs a session
//! reads, on their own and through the whole engine against two stand-in hosts.

mod common;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::Account;
use yewd_yugen::dpf;
use yewd_yugen::engine::Engine;
use yewd_yugen::hosts::Pair;
use yewd_yugen::yaddr::{Static, YugenAddress};

#[test]
fn dpf_shares_xor_to_the_point() {
    let (a, b) = dpf::gen_random(37, 24);
    let (x, y) = (a.eval_prefix(64), b.eval_prefix(64));
    for i in 0..64 {
        assert_eq!(x[i] ^ y[i], (i == 37) as u8);
    }
}

#[test]
fn pair_and_short_address() {
    assert!(Pair::new("127.0.0.1:1").is_err(), "one host is not a pair");
    let p = Pair::new("127.0.0.1:1,127.0.0.1:2").unwrap();
    assert_eq!(Pair::del_token(&[1u8; 32]), Pair::del_token(&[1u8; 32]));
    assert_ne!(Pair::del_token(&[1u8; 32]), Pair::del_token(&[2u8; 32]));
    let acct = Account::from_seed(&[9u8; 32], 2).unwrap();
    let a = acct.static_address_hosts(0, &p.names);
    assert_eq!(a.hosts.len(), 2);
    assert_ne!(a.short(), acct.static_address(0).short(), "the short address commits to the hosts");
    let s = YugenAddress { network: 2, stat: Static::Short(a.flags, a.short()), request: None }.encode();
    assert!(s.starts_with("yqrf1") && s.len() == 67, "{s}");
    let m = YugenAddress { network: 0, stat: Static::Short(a.flags, a.short()), request: None }.encode();
    assert_eq!(m.len(), 66, "mainnet short form: 66 characters");
}

/// A static payment anchored at the end of one mailbox epoch and mined after the receiver's last
/// session crossed into the next epoch is read by the session that covers its block; and a wallet
/// whose sessions ran under the older range reads again from activation once.
#[test]
fn package_anchored_before_an_epoch_boundary_is_found() {
    use yewd_yugen::hosts::{package_epoch, package_epochs, package_from, HOST_EPOCHS_VERSION};
    use yewd_yugen::schedule::due;
    use yugen_ref::params::{ANCHOR_GRID, ANCHOR_WINDOW, MAILBOX_EPOCH_BLOCKS};
    let activation = 160;
    let edge = 3 * MAILBOX_EPOCH_BLOCKS; // the first block of epoch 3
    for ha in (edge - 2 * ANCHOR_WINDOW..edge).step_by(ANCHOR_GRID as usize) {
        for mined in ha + 1..=ha + ANCHOR_WINDOW {
            // the receiver's sessions, one per sync period, from activation up to the block
            let mut last = None;
            let mut seen = false;
            while let Some(target) = due(last, mined + 16, activation) {
                let from = package_from(last, HOST_EPOCHS_VERSION, activation);
                if from < mined && mined <= target {
                    seen = package_epochs(from, target).contains(&package_epoch(ha));
                }
                last = Some(target);
            }
            assert!(seen, "anchor {ha} mined at {mined}");
        }
    }
    // the epoch of the session's own blocks alone would not hold it
    let (ha, from, to) = (edge - ANCHOR_GRID, edge, edge + 16);
    assert!(!(from / MAILBOX_EPOCH_BLOCKS..=to / MAILBOX_EPOCH_BLOCKS).contains(&package_epoch(ha)));
    assert!(package_epochs(from, to).contains(&package_epoch(ha)));
    // recovery: a wallet past the window under the older range reads from activation once
    let later = edge + 5 * MAILBOX_EPOCH_BLOCKS;
    assert_eq!(package_from(Some(later), 0, activation), activation);
    assert!(package_epochs(package_from(Some(later), 0, activation), later + 16).contains(&package_epoch(ha)));
    assert_eq!(package_from(Some(later), HOST_EPOCHS_VERSION, activation), later);
    assert_eq!(package_from(None, HOST_EPOCHS_VERSION, activation), activation);
}

const ACTIVATION: u32 = 1120;
/// The first block of mailbox epoch 2 (a sync boundary too).
const EDGE: u32 = 2 * yugen_ref::params::MAILBOX_EPOCH_BLOCKS;
const RECEIVER: [u8; 32] = [9; 32];

/// The chain the node and both hosts of the test serve: a tip, and one transfer in one block.
struct World {
    tip: u32,
    mined: u32,
    transfer: yugen_ref::transfer::Transfer,
    /// The mailbox epochs asked of the hosts.
    asked: BTreeSet<u32>,
    /// A block and the transfer in it that spends the received note.
    spend: Option<(u32, yugen_ref::transfer::Transfer)>,
    fault: Fault,
    /// `yh_getsyncroots` calls since the test last set the tip.
    roots: u32,
    /// All calls to the hosts, and the blocks read from the node.
    host_calls: u32,
    /// The epoch of each package list asked for, in order.
    lists: Vec<u32>,
    blocks: Vec<u32>,
    /// The nullifiers the node was asked about, and what its mempool holds: a nullifier and a
    /// txid.
    named: Vec<String>,
    mempool: Option<(String, String)>,
    /// The wallet's directory, and `sync_incomplete` of its state file as each host call saw it.
    dir: std::path::PathBuf,
    /// More packages, for other addresses.
    crowd: Option<Crowd>,
    /// How many more package lists the hosts answer whole; the one after is cut short.
    whole: Option<u32>,
    /// The hosts hold different address records.
    split: bool,
    /// How long the first host takes for the roots of the address step.
    slow_addresses: std::time::Duration,
    /// How long the hosts take for one package list.
    slow: std::time::Duration,
    /// Each package list asked for: epoch, bucket, boundary.
    asks: Vec<(u32, u16, u32)>,
    during: BTreeSet<Option<String>>,
}

/// What the hosts or the node of the test do not answer.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// The hosts lose their boundaries within a session (a rebuild after a reorganisation).
    NoBoundary,
    /// The hosts go back to an earlier boundary within a session.
    BoundaryBehind,
    /// Package lists are answered with null.
    NullPackages,
    /// The node gives its transfers no txid, or one that is not 32 bytes of hex.
    NodeTxid(&'static str),
    /// The hosts do not get past the boundary before the session's.
    Stuck,
    /// The lists of this mailbox epoch are refused, with this text.
    Refused(u32, &'static str),
    /// A package is listed under every epoch.
    EveryEpoch,
    /// The package is in every list of its epoch, with this field (if any) made wrong.
    Rigged(&'static str),
}

/// `n` other packages, two to a transfer, all in block `block` and in bucket 0.
struct Crowd {
    block: u32,
    transfers: Vec<(String, yugen_ref::transfer::Transfer)>,
    /// The host's answer for that bucket.
    list: Arc<String>,
}

impl Crowd {
    fn new(n: u32, block: u32, like: &yugen_ref::transfer::Transfer) -> Crowd {
        use yugen_ref::params::TREE_DEPTH;
        let pkg = [&[0u8; 2][..], &like.pkg[0].as_ref().unwrap()[2..]].concat();
        let field = |k: u32, tag: u8, n: usize| -> Vec<u8> { k.to_le_bytes().into_iter().chain([tag]).chain(std::iter::repeat(0)).take(n).collect() };
        let transfers: Vec<_> = (0..n / 2)
            .map(|k| {
                let mut t = like.clone();
                t.cm = [1, 2].map(|j| field(k, j, 48).try_into().unwrap());
                t.nf = [3, 4].map(|j| field(k, j, 32).try_into().unwrap());
                t.otag = [5, 6].map(|j| field(k, j, 8).try_into().unwrap());
                t.pkg = [Some(pkg.clone()), Some(pkg.clone())];
                (hex::encode(field(k, 7, 32)), t)
            })
            .collect();
        // the levels of the note tree with the payment `like` behind them, each node once
        let empty = yugen_ref::tree::Tree::new();
        let mut levels = vec![vec![yugen_ref::tree::leaf_hash(&yugen_ref::tree::canary_nullifier().1)]];
        levels[0].extend(transfers.iter().flat_map(|(_, t)| t.cm.iter()).chain(&like.cm).map(yugen_ref::tree::leaf_hash));
        let node = |levels: &[Vec<[u8; 48]>], l: usize, i: usize| levels[l].get(i).copied().unwrap_or_else(|| empty.node(l, 0));
        for l in 0..TREE_DEPTH {
            let up = (0..levels[l].len().div_ceil(4)).map(|i| yugen_ref::tree::node_hash(l as u8 + 1, &[0, 1, 2, 3].map(|c| node(&levels, l, 4 * i + c)))).collect();
            levels.push(up);
        }
        let mut list = String::from("{\"error\":null,\"result\":[");
        for (k, (txid, t)) in transfers.iter().enumerate() {
            for j in 1..=2usize {
                let pos = 2 * k + j;
                let path: Vec<u8> = (0..TREE_DEPTH).flat_map(|l| { let g = pos >> (2 * l); (0..4).map(move |c| (l, g / 4 * 4 + c)).filter(move |x| x.1 != g) }).flat_map(|(l, i)| node(&levels, l, i)).collect();
                let entry = [&t.cm[j - 1][..], &[j as u8], &(pos as u64).to_le_bytes()[..5], &pkg[2..]].concat();
                let it = json!({"entry": hex::encode(entry), "nf1": hex::encode(t.nf[0]), "height": block, "txid": txid, "path": hex::encode(path)});
                list.push_str(if pos == 1 { "" } else { "," });
                list.push_str(&it.to_string());
            }
        }
        list.push_str("]}");
        Crowd { block, transfers, list: Arc::new(list) }
    }
}

/// The two roots of a session's start check and the two of its address queries; the package
/// lists ask again after them.
const ROOTS_BEFORE_PACKAGES: u32 = 4;

type Answer = Result<Value, String>;

impl World {
    /// The note tree at the end of block `h`: the canary leaf, then the transfer's two.
    fn tree(&self, h: u32) -> yugen_ref::tree::Tree {
        let mut t = yugen_ref::tree::Tree::new();
        t.append(&yugen_ref::tree::canary_nullifier().1);
        if let Some(c) = self.crowd.as_ref().filter(|c| h >= c.block) {
            c.transfers.iter().flat_map(|(_, x)| x.cm.iter()).for_each(|cm| { t.append(cm); });
        }
        if h >= self.mined {
            self.transfer.cm.iter().for_each(|cm| { t.append(cm); });
        }
        if let Some((_, x)) = self.spend.as_ref().filter(|(at, _)| h >= *at) {
            x.cm.iter().for_each(|cm| { t.append(cm); });
        }
        t
    }
    fn node(&mut self, method: &str, p: &Value) -> Answer {
        let h = p[0].as_u64().unwrap_or(0) as u32;
        Ok(match method {
            "yugen_getinfo" => json!({"activation_height": ACTIVATION, "tip_height": self.tip}),
            "getblockhash" => json!(format!("{h:064}")),
            "yugen_getblockdata" => {
                let mined = [Some((self.mined, &self.transfer)), self.spend.as_ref().map(|(at, t)| (*at, t))];
                let mut ts: Vec<Value> = mined.into_iter().flatten().filter(|(at, _)| *at == h).map(|(_, t)| match self.fault {
                    Fault::NodeTxid("") => json!({"transfer": hex::encode(t.encode())}),
                    Fault::NodeTxid(x) => json!({"txid": x, "transfer": hex::encode(t.encode())}),
                    _ => json!({"txid": format!("{h:064}"), "transfer": hex::encode(t.encode())}),
                }).collect();
                if let Some(c) = self.crowd.as_ref().filter(|c| h == c.block) {
                    ts = c.transfers.iter().map(|(txid, t)| json!({"txid": txid, "transfer": hex::encode(t.encode())})).collect();
                }
                self.blocks.push(h);
                json!({"height": h, "hash": format!("{h:064}"), "transfers": ts, "root_after": hex::encode(self.tree(h).root())})
            }
            "gettransferstatus" => {
                self.named.push(p[0].as_str().unwrap().into());
                match &self.mempool {
                    Some((nf, txid)) if p[0] == json!(nf) => json!({"state": "mempool", "txid": txid}),
                    _ => json!({"state": "unknown"}),
                }
            }
            _ => panic!("not a node call of this test: {method}"),
        })
    }
    /// A mailbox host (lightwalletd's `yugen-hostd`): a package is filed under its anchor's
    /// epoch and its bucket, and served once its block is at or below the boundary asked.
    fn host(&mut self, method: &str, p: &Value) -> Answer {
        let mut boundary = yewd_yugen::schedule::boundary(self.tip);
        self.host_calls += 1;
        if let Some(st) = yewd_yugen::store::Store::load(&self.dir) {
            self.during.insert(st.sync_incomplete);
        }
        if self.fault == Fault::Stuck {
            boundary -= 16;
        }
        if method == "yh_getsyncroots" {
            self.roots += 1;
            if self.roots > ROOTS_BEFORE_PACKAGES {
                match self.fault {
                    Fault::NoBoundary => return Err("no boundary yet".into()),
                    Fault::BoundaryBehind => boundary -= 16,
                    _ => {}
                }
            }
        }
        Ok(match method {
            // (the two hosts are asked in turn)
            "yh_getsyncroots" if self.split => {
                let k = self.roots % 2;
                json!({"h": boundary, "n": k, "counts": [{"h": boundary, "n": k}], "aroot": format!("{k:064}"), "note_root": hex::encode(self.tree(boundary).root())})
            }
            "yh_getsyncroots" => json!({"h": boundary, "n": 0, "counts": [], "aroot": "00".repeat(32), "note_root": hex::encode(self.tree(boundary).root())}),
            "yh_getpackages" => {
                let (epoch, bucket, h) = (p[0].as_u64().unwrap() as u32, p[1].as_u64().unwrap() as u16, p[2].as_u64().unwrap() as u32);
                self.asked.insert(epoch);
                self.lists.push(epoch);
                self.asks.push((epoch, bucket, h));
                let rig = if let Fault::Rigged(f) = self.fault { Some(f) } else { None };
                if self.fault == Fault::NullPackages {
                    return Ok(Value::Null);
                }
                if let Fault::Refused(at, text) = self.fault {
                    if at == epoch {
                        return Err(text.repeat(1000));
                    }
                }
                let ha = yewd_yugen::scan::resolve_anchor(self.transfer.anchor_slot, self.mined, ACTIVATION).unwrap();
                let tree = self.tree(h);
                let mut out = Vec::new();
                let before = self.crowd.as_ref().map_or(0, |c| 2 * c.transfers.len() as u64);
                for j in 1..=2u8 {
                    let Some(pkg) = &self.transfer.pkg[j as usize - 1] else { continue };
                    let its = epoch == ha / yugen_ref::params::MAILBOX_EPOCH_BLOCKS;
                    if h < self.mined || (self.fault != Fault::EveryEpoch && (!its || (rig.is_none() && pkg[..2] != bucket.to_le_bytes()))) {
                        continue;
                    }
                    let out_no = if rig == Some("j") { 3 - j } else { j };
                    let entry = [&self.transfer.cm[j as usize - 1][..], &[out_no], &(before + j as u64).to_le_bytes()[..5], &pkg[2..]].concat();
                    let path: Vec<u8> = tree.path(before + j as u64).iter().flatten().flatten().copied().collect();
                    let mut it = json!({"entry": hex::encode(entry), "nf1": hex::encode(self.transfer.nf[0]), "height": self.mined, "txid": format!("{:064}", self.mined), "path": hex::encode(path)});
                    match rig {
                        Some("txid") => it["txid"] = json!("x".repeat(1 << 20)),
                        Some("another txid") => it["txid"] = json!("0".repeat(64)),
                        Some("no txid") => drop(it.as_object_mut().unwrap().remove("txid")),
                        Some("height") => it["height"] = json!(self.mined + 7),
                        Some("words") => (it["txid"], it["height"]) = (json!(7), json!(-1.5)),
                        Some("nf1") => it["nf1"] = json!("0".repeat(64)),
                        Some("path") => it["path"] = json!("0".repeat(it["path"].as_str().unwrap().len())),
                        _ => {}
                    }
                    if rig == Some("again") {
                        out = vec![it.clone(); 50];
                    }
                    out.push(it);
                }
                json!(out)
            }
            _ => panic!("not a host call of this test: {method}"),
        })
    }
}

/// A host of the pair on a local port, answering one request per connection, each on its own.
fn serve(world: &Arc<Mutex<World>>) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    let world = world.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (mut s, world) = (s.unwrap(), world.clone());
            std::thread::spawn(move || {
                let (mut req, mut buf) = (Vec::new(), [0u8; 4096]);
                while !yewd_yugen::node::complete(&req) {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let text = String::from_utf8(req).unwrap();
                let v: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
                let listed = v["method"] == json!("yh_getpackages");
                let (r, crowd, cut, slow) = {
                    let mut w = world.lock().unwrap();
                    let r = w.host(v["method"].as_str().unwrap(), &v["params"]);
                    let crowd = w.crowd.as_ref().filter(|c| listed && v["params"][0] == json!(c.block / yugen_ref::params::MAILBOX_EPOCH_BLOCKS) && v["params"][1] == json!(0)).map(|c| c.list.clone());
                    let cut = listed && w.whole.as_mut().is_some_and(|n| { let none = *n == 0; *n = n.saturating_sub(1); none });
                    (r, crowd, cut, if listed { w.slow } else if v["method"] == json!("yh_getsyncroots") && w.roots == 3 { w.slow_addresses } else { std::time::Duration::ZERO })
                };
                std::thread::sleep(slow);
                if let (Ok(r), Some(list)) = (&r, crowd) {
                    // chunked, in pieces that end anywhere
                    assert_eq!(*r, json!([]));
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                    for part in list.as_bytes().chunks(1_000_003) {
                        let _ = write!(s, "{:x}\r\n", part.len()).and_then(|_| s.write_all(part)).and_then(|_| s.write_all(b"\r\n"));
                    }
                    let _ = write!(s, "0\r\n\r\n");
                    return;
                }
                let body = match r {
                    Ok(r) => json!({"result": r, "error": null}),
                    Err(m) => json!({"result": null, "error": {"code": -1, "message": m}}),
                }
                .to_string();
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), &body[..if cut { body.len() / 2 } else { body.len() }]);
            });
        }
    });
    name
}

/// The façade's line: the signer's address keys and the node's answers.
fn line(seed: &[u8; 32], world: &Arc<Mutex<World>>) -> yewd_yugen::account::Relay {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let (world, full) = (world.clone(), Account::from_seed(seed, 2).unwrap());
    std::thread::spawn(move || {
        let mut w = b.try_clone().unwrap();
        for l in BufReader::new(b).lines() {
            let Ok(l) = l else { return };
            let v: Value = serde_json::from_str(&l).unwrap();
            let ans = match v["op"].as_str() {
                Some("address_keys") => {
                    let id = |d: &Value| yugen_ref::keys::AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 };
                    let r: Vec<String> = v["ids"].as_array().unwrap().iter().map(|d| hex::encode(full.wallet.address_keys(id(d)).rkh_d)).collect();
                    json!({ "ok": r })
                }
                Some("node") => match world.lock().unwrap().node(v["method"].as_str().unwrap(), &v["params"]) {
                    Ok(r) => json!({"ok": {"result": r}}),
                    Err(m) => json!({"ok": {"error": {"code": -28, "message": m}}}),
                },
                _ => json!({"error": "refused"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    yewd_yugen::account::Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap()
}

/// The receiver's engine, its node on another machine.
fn receiver(dir: &std::path::Path, world: &Arc<Mutex<World>>, hosts: &str) -> Engine {
    receiver_at(dir, world, hosts, false)
}

fn receiver_at(dir: &std::path::Path, world: &Arc<Mutex<World>>, hosts: &str, loopback: bool) -> Engine {
    wallet_of(&RECEIVER, dir, world, hosts, loopback)
}

fn wallet_of(seed: &[u8; 32], dir: &std::path::Path, world: &Arc<Mutex<World>>, hosts: &str, loopback: bool) -> Engine {
    let keys = yewd_yugen::account::ViewKeys::from_json(&common::bundle(seed)).unwrap();
    let r = line(seed, world);
    let node = yewd_yugen::node::Rpc::relayed(r.another().unwrap(), loopback);
    let mut e = Engine::open_view(dir, node, 2, &keys, Some(r)).unwrap();
    e.set_hosts(Pair::new(hosts).unwrap());
    e
}

/// A payment to the receiver's static address, built and sealed by the sender's own code.
fn payment(names: &[String], anchor_height: u32) -> yugen_ref::transfer::Transfer {
    use yewd_yugen::build::BuildExt;
    use yugen_ref::wallet::{BuildParams, Output, Spend};
    let mut payer = Account::from_seed(&[7u8; 32], 2).unwrap();
    let d = yugen_ref::keys::AddrId::internal(0);
    let note = yugen_ref::note::Note { asset: 0, v: common::NOTE_V, auth: payer.wallet.auth(d), nkc: payer.wallet.address_keys(d).nkc_d, rho: [3; 48], rcm: [4; 32] };
    let mut tree = yugen_ref::tree::Tree::new();
    let pos = tree.append(&note.cm());
    let fee = yugen_ref::params::BASE_FEE + yugen_ref::params::LEAF_PROOF_FEE;
    let addr = Account::from_seed(&RECEIVER, 2).unwrap().static_address_hosts(0, names);
    let spends = [Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, Spend::Dummy { c: 0 }];
    let outputs = [Output::Static { addr, v: common::PAY_V, memo: vec![] }, Output::Change { n: 1, v: common::NOTE_V - common::PAY_V - fee }];
    let bp = BuildParams {
        branch_id: yugen_ref::params::BRANCH_ID, fee_class: 0, anchor_height, anchor_root: tree.root(), anchor_block_hash: [5; 32],
        value_balance: 0, vout: vec![], otag_counter: [0, 1], auth_mode: 0, registry: Default::default(),
    };
    payer.wallet.build_flags(&mut payer.signer, &spends, &outputs, &bp, yugen_ref::transfer::FLAG_LEAFFEE).transfer
}

/// A world with a payment to the receiver anchored just below [`EDGE`] and mined above it, the
/// directory of the receiver's wallet, and the host pair.
fn setup(tag: &str) -> (std::path::PathBuf, Arc<Mutex<World>>, String) {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-hosts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let anchor = EDGE - yugen_ref::params::ANCHOR_GRID;
    // the address names the hosts, whose ports are known only once they serve
    let blank = payment(&["127.0.0.1:1".into(), "127.0.0.1:2".into()], anchor);
    let world = Arc::new(Mutex::new(World { tip: EDGE + 2, mined: EDGE + 5, transfer: blank, asked: BTreeSet::new(), spend: None, fault: Fault::None, roots: 0, host_calls: 0, lists: vec![], blocks: vec![], named: vec![], mempool: None, dir: dir.clone(), crowd: None, whole: None, split: false, slow_addresses: std::time::Duration::ZERO, slow: std::time::Duration::ZERO, asks: vec![], during: BTreeSet::new() }));
    let names = [serve(&world), serve(&world)];
    world.lock().unwrap().transfer = payment(&names, anchor);
    (dir, world, names.join(","))
}

fn sync_at(world: &Arc<Mutex<World>>, e: &mut Engine, tip: u32) -> Result<Value, String> {
    {
        let mut w = world.lock().unwrap();
        w.tip = tip;
        w.asked.clear();
        w.lists.clear();
        w.blocks.clear();
        w.asks.clear();
        w.during.clear();
        w.roots = 0;
    }
    e.st.host_retry = None; // as after the pause
    e.sync()
}

/// A session at `tip` that must be complete; the mailbox epochs it asked for.
fn session(world: &Arc<Mutex<World>>, e: &mut Engine, tip: u32) -> BTreeSet<u32> {
    let r = sync_at(world, e, tip).unwrap();
    assert_eq!(e.st.host_synced, Some(yewd_yugen::schedule::boundary(tip)), "a session ran: {r}");
    assert_eq!(e.st.sync_incomplete, None);
    world.lock().unwrap().asked.clone()
}

/// The notes of the wallet: value, height, and the height of the block that spends each.
fn held(e: &Engine) -> Vec<(u64, u32, Option<u32>)> {
    e.st.notes.iter().map(|n| (n.v, n.height, n.spent_height)).collect()
}

/// Block `at` spends the receiver's note (from another copy of its wallet, or its own send).
fn spend_at(world: &Arc<Mutex<World>>, nf: &str, at: u32) {
    let mut w = world.lock().unwrap();
    let mut t = w.transfer.clone();
    t.nf[0] = hex::decode(nf).unwrap().try_into().unwrap();
    w.spend = Some((at, t));
}

/// Rewrites the state file as an engine without `host_epochs_version` leaves it, with no note.
fn without_epochs_version(dir: &std::path::Path) {
    let path = yewd_yugen::store::Store::path(dir);
    let mut st: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for k in ["host_epochs_version", "spends", "spends_from", "host_read", "host_lists", "host_retry", "sync_incomplete"] {
        assert!(st.as_object_mut().unwrap().remove(k).is_some(), "{k}");
    }
    st["notes"] = json!([]);
    std::fs::write(&path, st.to_string()).unwrap();
}

/// The whole path of a payment across an epoch boundary: the sender's package, the hosts that
/// file it under its anchor's epoch, and the receiver's engine syncing on its schedule. The
/// session after the boundary finds the payment, and only once. A state file without
/// `host_epochs_version`: the next session reads every epoch from activation, and the one after
/// reads its own epochs only.
#[test]
fn engine_finds_a_payment_mined_across_an_epoch_boundary() {
    let (dir, world, hosts) = setup("epochs");
    let paid = vec![(common::PAY_V, EDGE + 5, None)];
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    assert_eq!(held(&e), [], "the last session before the payment is mined");
    session(&world, &mut e, EDGE + 17);
    assert_eq!(held(&e), paid, "the session after the epoch boundary finds the payment");
    session(&world, &mut e, EDGE + 33);
    assert_eq!(held(&e), paid, "read again, credited once");
    drop(e);

    without_epochs_version(&dir);
    let mut e = receiver(&dir, &world, &hosts);
    let later = EDGE + 400;
    assert_eq!(session(&world, &mut e, later), BTreeSet::from([0, 1, 2]), "every epoch from activation, once");
    assert_eq!(held(&e), paid);
    drop(e);
    let mut e = receiver(&dir, &world, &hosts);
    assert_eq!(session(&world, &mut e, later + 16), BTreeSet::from([2]), "then only the session's own epochs");
    assert_eq!(held(&e), paid, "two sessions credit once");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The read from activation is recorded only when it is complete: hosts that lose their
/// boundaries or go back below the session's within it, package lists that are not lists and a
/// package larger than an item may be all make the session an error. It credits nothing and records nothing, `yugen_sync` shows it, also after a restart, and the
/// next session reads every epoch again.
#[test]
fn an_incomplete_session_is_not_recorded() {
    for (k, fault) in [Fault::NoBoundary, Fault::BoundaryBehind, Fault::NullPackages, Fault::Rigged("txid")].into_iter().enumerate() {
        let (dir, world, hosts) = setup(&format!("incomplete{k}"));
        let mut e = receiver(&dir, &world, &hosts);
        session(&world, &mut e, EDGE + 17);
        drop(e);
        without_epochs_version(&dir);
        let mut e = receiver(&dir, &world, &hosts);
        world.lock().unwrap().fault = fault;
        let later = EDGE + 400;
        for _ in 0..2 {
            let m = sync_at(&world, &mut e, later).expect_err("not complete");
            assert_eq!((e.st.host_synced, e.st.host_epochs_version), (Some(EDGE + 16), 0), "fault {k}: {m}");
            assert_eq!(held(&e), [], "fault {k}");
            assert!(m.len() < 700, "fault {k}");
            assert_eq!(e.sync_status().unwrap()["sync_incomplete"], json!(m));
        }
        drop(e);
        let mut e = receiver(&dir, &world, &hosts);
        assert!(e.sync_status().unwrap()["sync_incomplete"].is_string(), "fault {k}: after a restart");
        world.lock().unwrap().fault = Fault::None;
        // (a session that failed after epoch 0 goes on behind it)
        let next = e.st.host_read.as_ref().map_or(0, |r| r.next);
        assert_eq!(next, (fault == Fault::Rigged("txid")) as u32);
        assert_eq!(session(&world, &mut e, later), (next..=2).collect(), "fault {k}: every epoch not read for good");
        assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)], "fault {k}");
        assert_eq!(e.sync_status().unwrap()["sync_incomplete"], Value::Null);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A note the hosts hand over is credited with the state the chain gives it: spent when a
/// scanned block spends it. After a rescan, in a restore from the seed, in the read from
/// activation and for a note already held without its spend; a spend the scan has not reached
/// is applied by the scan.
#[test]
fn a_found_note_carries_its_spend() {
    let (dir, world, hosts) = setup("spent");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 17);
    // unspent: a rescan gives the same balance
    let unspent = e.st.balance();
    assert_eq!(unspent, common::PAY_V);
    e.rescan();
    session(&world, &mut e, EDGE + 33);
    assert_eq!(e.st.balance(), unspent, "an unspent note after a rescan");

    let nf = e.st.notes[0].nf.clone();
    spend_at(&world, &nf, EDGE + 50);
    let spent = vec![(common::PAY_V, EDGE + 5, Some(EDGE + 50))];
    session(&world, &mut e, EDGE + 65);
    assert_eq!(held(&e), spent, "the scan applies the spend");
    let (balance, txid) = (e.st.balance(), e.st.notes[0].spent_in.clone());
    assert_eq!(balance, 0);
    e.rescan();
    session(&world, &mut e, EDGE + 81);
    session(&world, &mut e, EDGE + 97);
    assert_eq!((held(&e), e.st.balance(), e.st.notes[0].spent_in.clone()), (spent.clone(), balance, txid), "a spent note after a rescan");
    // a note held without its spend gets it
    e.st.notes[0].spent_in = None;
    e.st.notes[0].spent_height = None;
    session(&world, &mut e, EDGE + 113);
    assert_eq!(held(&e), spent);
    drop(e);

    // the read from activation, the note spent by another copy of the wallet meanwhile
    without_epochs_version(&dir);
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 400);
    session(&world, &mut e, EDGE + 416);
    assert_eq!((held(&e), e.st.balance()), (spent.clone(), 0));
    drop(e);

    // a restore from the seed: an empty directory
    std::fs::remove_dir_all(&dir).unwrap();
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 432);
    assert_eq!((held(&e), e.st.balance()), (spent, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Whether a found note is spent is learned from the blocks the wallet reads: the read from
/// activation of a wallet with no record of the spends reads every scanned block once more,
/// whatever it finds, and the node is asked about no nullifier. The record is then cut to the
/// blocks a later session can find a note in, and does not grow without hosts.
#[test]
fn spends_are_learned_from_the_wallets_own_blocks() {
    for spent in [true, false] {
        let (dir, world, hosts) = setup(&format!("private{spent}"));
        let mut e = receiver(&dir, &world, &hosts);
        session(&world, &mut e, EDGE + 17);
        let nf = e.st.notes[0].nf.clone();
        if spent {
            spend_at(&world, &nf, EDGE + 50);
        }
        session(&world, &mut e, EDGE + 65);
        drop(e);
        without_epochs_version(&dir);
        let mut e = receiver(&dir, &world, &hosts);
        let boundary = EDGE + 400;
        session(&world, &mut e, boundary);
        assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, spent.then_some(EDGE + 50))]);
        let w = world.lock().unwrap();
        // the new blocks, then the scanned ones downwards, then the boundary's for its note root
        let want: Vec<u32> = (EDGE + 66..=boundary).chain((ACTIVATION..EDGE + 66).rev()).chain([boundary]).collect();
        assert_eq!(w.blocks, want);
        assert_eq!(w.named, [""; 0], "no nullifier is sent to the node");
        drop(w);
        let first = EDGE; // of the next session: 112 blocks before this boundary is in epoch 2
        assert_eq!((e.st.spends_from, e.st.spends.keys().copied().collect::<Vec<_>>()), (Some(first), [EDGE + 5, EDGE + 50][..1 + spent as usize].to_vec()));
        session(&world, &mut e, EDGE + 1700);
        assert_eq!((e.st.spends_from, e.st.spends.len()), (Some(EDGE + 1152), 0), "older blocks are dropped");
        // a wallet without hosts finds every note in its own scan and keeps no record
        e.acct.by_hosts = false;
        e.rescan();
        e.chain_scan().unwrap();
        assert_eq!((e.st.spends_from, e.st.spends.len()), (None, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A package of a block before the epoch it is listed under is refused: the record of spends
/// may not reach back to it.
#[test]
fn a_package_listed_under_a_later_epoch_is_refused() {
    let (dir, world, hosts) = setup("later");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 400);
    world.lock().unwrap().fault = Fault::EveryEpoch;
    let m = sync_at(&world, &mut e, EDGE + 1700).unwrap_err();
    assert!(m.contains(&format!("a package of block {} is listed under mailbox epoch 3", EDGE + 5)), "{m}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The blocks read again for their spends must be the scanned ones.
#[test]
fn blocks_read_again_must_be_the_scanned_ones() {
    let (dir, world, hosts) = setup("again");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 65);
    drop(e);
    without_epochs_version(&dir);
    let mut e = receiver(&dir, &world, &hosts);
    // the node now leaves the payment's transfer out of its block
    let mined = std::mem::replace(&mut world.lock().unwrap().mined, u32::MAX);
    let m = sync_at(&world, &mut e, EDGE + 80).unwrap_err();
    assert!(m.contains(&format!("block {mined}: the node's transfers are not the ones")), "{m}");
    assert_eq!(e.st.host_epochs_version, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A long range is read in several runs: each keeps the epochs no later block can change, the
/// next one goes on behind them, and only the last one records the session. A failure keeps
/// them too. A rescan, and a reorganisation below the boundary they were read at, start again.
#[test]
fn an_unfinished_session_goes_on_where_it_was() {
    let (dir, world, hosts) = setup("progress");
    let tip = EDGE + 400;
    let zero = std::time::Duration::ZERO;
    let mut e = receiver(&dir, &world, &hosts);
    e.session_budget = zero;
    for epoch in 0..2 {
        let mut r = Value::Null;
        while e.st.host_read.as_ref().is_none_or(|r| r.next <= epoch) {
            r = sync_at(&world, &mut e, tip).unwrap();
            assert_eq!(world.lock().unwrap().asks.len(), 1, "one list in each of these runs");
        }
        assert_eq!((&r["session"], &r["retry"]), (&json!(false), &json!(true)), "{r}");
        assert_eq!(world.lock().unwrap().asked, BTreeSet::from([epoch]));
        assert_eq!((e.st.host_synced, e.st.host_epochs_version), (None, 0), "not recorded");
        assert!(e.sync_status().unwrap()["sync_incomplete"].as_str().unwrap().contains(&format!("epoch {epoch} of 0 to 2")));
        assert_eq!(e.st.host_retry, None, "no pause: it got further");
        drop(e);
        e = receiver(&dir, &world, &hosts);
        e.session_budget = zero;
    }
    // epoch 2 is refused: 0 and 1 stay read
    world.lock().unwrap().fault = Fault::Refused(2, "no");
    sync_at(&world, &mut e, tip + 16).unwrap_err();
    assert_eq!(world.lock().unwrap().asked, BTreeSet::from([2]));
    let read = e.st.host_read.clone();
    assert_eq!(read, Some(yewd_yugen::store::HostRead { first: 0, next: 2, to: tip, hosts: e.hosts.as_ref().unwrap().names.clone() }));
    world.lock().unwrap().fault = Fault::None;

    // another pair of hosts is asked for all of them again
    let kept = serde_json::to_string(&e.st).unwrap();
    e.set_hosts(Pair::new(&format!("{},{}", serve(&world), serve(&world))).unwrap());
    assert_eq!(sync_at(&world, &mut e, tip + 16).unwrap()["retry"], json!(true));
    assert_eq!(world.lock().unwrap().asked, BTreeSet::from([0]));
    e.st = serde_json::from_str(&kept).unwrap();
    e.set_hosts(Pair::new(&hosts).unwrap());

    // reorganisations above and below the boundary, and a rescan
    let saved = serde_json::to_string(&e.st).unwrap();
    e.rewind(tip, ACTIVATION);
    assert_eq!(e.st.host_read, read);
    e.rewind(tip - 1, ACTIVATION);
    assert_eq!(e.st.host_read, None);
    e.st = serde_json::from_str(&saved).unwrap();
    e.rescan();
    assert_eq!(e.st.host_read, None);
    assert_eq!((e.st.spends_from, e.st.spends.len()), (None, 0));
    e.st = serde_json::from_str(&saved).unwrap();

    e.session_budget = yewd_yugen::engine::SESSION_BUDGET;
    assert_eq!(session(&world, &mut e, tip + 16), BTreeSet::from([2]));
    assert_eq!((held(&e), e.st.host_read.clone()), (vec![(common::PAY_V, EDGE + 5, None)], None));

    // the blocks read again for their spends go on too
    drop(e);
    without_epochs_version(&dir);
    let mut e = receiver(&dir, &world, &hosts);
    e.session_budget = zero;
    let top = tip + 16;
    for k in 0..3 {
        assert_eq!(sync_at(&world, &mut e, top + 16).unwrap()["retry"], json!(true));
        assert_eq!((e.st.spends_from, world.lock().unwrap().blocks.last().copied()), (Some(top - k), Some(top - k)));
        assert!(e.st.sync_incomplete.as_ref().unwrap().contains("for their spends"));
    }
    e.session_budget = yewd_yugen::engine::SESSION_BUDGET;
    session(&world, &mut e, top + 16);
    assert_eq!(world.lock().unwrap().blocks.first(), Some(&(top - 3)), "on from there");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An epoch counts as read only once no later block can add a package to it: the payment
/// anchored in epoch 1 is mined after a run read that epoch, and the next run finds it.
#[test]
fn an_epoch_that_can_still_grow_is_read_again() {
    let (dir, world, hosts) = setup("grow");
    let mut e = receiver(&dir, &world, &hosts);
    world.lock().unwrap().fault = Fault::Refused(2, "no");
    sync_at(&world, &mut e, EDGE + 2).unwrap_err();
    assert_eq!(world.lock().unwrap().asked, BTreeSet::from([0, 1, 2]));
    assert_eq!(e.st.host_read.as_ref().map(|r| r.next), Some(1));
    world.lock().unwrap().fault = Fault::None;
    assert_eq!(session(&world, &mut e, EDGE + 17), BTreeSet::from([1, 2]));
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the wallet keeps and shows of a host's words is short and one line.
#[test]
fn a_hosts_words_are_cut() {
    let (dir, world, hosts) = setup("words");
    let mut e = receiver(&dir, &world, &hosts);
    world.lock().unwrap().fault = Fault::Refused(1, "\u{1b}[31mno\r\n\u{202e}\u{7}");
    let m = sync_at(&world, &mut e, EDGE + 17).unwrap_err();
    assert!(m.starts_with("mailbox host ") && m.contains("[31mno"), "{m}");
    let kept = e.sync_status().unwrap()["sync_incomplete"].as_str().unwrap().to_string();
    for t in [&m, &kept] {
        assert!(t.chars().count() <= 203 && !t.contains(|c: char| c.is_control() || c == '\u{202e}'), "{t:?}");
    }
    let size = std::fs::metadata(yewd_yugen::store::Store::path(&dir)).unwrap().len();
    assert!(size < 200_000, "{size}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sets the pause's end to `at` seconds from now.
fn pause_ends(e: &mut Engine, at: i64) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    e.st.host_retry.as_mut().unwrap().at = (now + at) as u64;
}

/// After a session that got no further the hosts are left alone for a growing pause, which a
/// restart keeps, and which holds for these hosts only.
#[test]
fn failed_sessions_pause_longer_and_longer() {
    let (dir, world, hosts) = setup("pause");
    let mut e = receiver(&dir, &world, &hosts);
    world.lock().unwrap().tip = EDGE + 17;
    world.lock().unwrap().fault = Fault::NullPackages;
    for n in 1..=9u32 {
        e.sync().unwrap_err();
        let x = e.st.host_retry.clone().unwrap();
        let wait = x.at as i64 - std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let c = (60i64 << (n - 1)).min(3600);
        assert!(x.failures == n && (c / 2 - 5..=c).contains(&wait), "{n}: {wait} s");
        let calls = world.lock().unwrap().host_calls;
        drop(e);
        e = receiver(&dir, &world, &hosts);
        let r = e.sync().unwrap();
        assert_eq!((&r["session"], &r["retry"]), (&json!(false), &json!(true)));
        assert!(r["sync_incomplete"].is_string());
        assert_eq!(world.lock().unwrap().host_calls, calls, "{n}: no host is asked");
        pause_ends(&mut e, -1);
    }
    world.lock().unwrap().fault = Fault::None;
    // a user's yugen_sync ends a pause that is a minute old, not a younger one
    let calls = |w: &Arc<Mutex<World>>| w.lock().unwrap().host_calls;
    let (before, failed) = (calls(&world), e.st.clone());
    pause_ends(&mut e, 1000);
    let young = e.st.clone();
    e.sync_status().unwrap();
    assert_eq!(e.sync().unwrap()["session"], json!(false));
    e.st.host_retry.as_mut().unwrap().since -= 61;
    e.sync_status().unwrap();
    assert_eq!(calls(&world), before, "the call itself asks no host");
    assert_eq!(e.sync().unwrap()["session"], json!(true));
    // nor does a pause outlast a sleep of the machine
    e.st = young;
    e.st.host_retry.as_mut().unwrap().seen -= 301;
    assert_eq!(e.sync().unwrap()["session"], json!(true));
    // a clock set back does not stretch the pause
    e.st = failed.clone();
    pause_ends(&mut e, 100_000);
    assert_eq!(e.sync().unwrap()["session"], json!(true));
    assert_eq!((e.st.host_retry.clone(), e.st.sync_incomplete.clone()), (None, None));
    // other hosts are asked at once
    e.st = failed;
    pause_ends(&mut e, 1000);
    assert_eq!(e.sync().unwrap()["session"], json!(false));
    e.st.host_retry.as_mut().unwrap().hosts = vec!["a:1".into(), "b:1".into()];
    assert_eq!(e.sync().unwrap()["session"], json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `sync_incomplete` while a session runs (what a run that is stopped leaves behind), and with
/// hosts that stay below the boundary.
#[test]
fn a_stopped_run_and_hosts_that_stay_behind_are_shown() {
    let (dir, world, hosts) = setup("shown");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    world.lock().unwrap().fault = Fault::Stuck;
    for _ in 0..2 {
        assert_eq!(sync_at(&world, &mut e, EDGE + 17).unwrap()["retry"], json!(true));
        let m = e.sync_status().unwrap()["sync_incomplete"].as_str().unwrap().to_string();
        assert!(m.contains(&format!("the hosts are at boundary {EDGE}")), "{m}");
        assert_eq!(e.st.host_synced, Some(EDGE));
    }
    world.lock().unwrap().fault = Fault::None;
    session(&world, &mut e, EDGE + 17);
    let during = world.lock().unwrap().during.clone();
    assert!(during.len() == 1 && during.iter().all(|m| m.as_ref().unwrap().contains("was stopped before its end")), "{during:?}");
    assert_eq!(e.sync_status().unwrap()["sync_incomplete"], Value::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A queued payment whose address is resolved is worked whatever the hosts do: with package
/// lists that fail, in the pause after it, and with hosts that stay behind; once per boundary.
#[test]
fn failing_hosts_do_not_hold_queued_payments() {
    let (dir, world, hosts) = setup("queue");
    let mut e = receiver(&dir, &world, &hosts);
    let to = Account::from_seed(&[8u8; 32], 2).unwrap().static_address_hosts(0, &Pair::new(&hosts).unwrap().names);
    e.st.resolved.insert(hex::encode([&[to.flags][..], &to.short()].concat()), hex::encode(to.to_bytes()));
    e.st.pending_sends = vec![yewd_yugen::store::PendingSend {
        id: 0,
        to: YugenAddress { network: 2, stat: Static::Short(to.flags, to.short()), request: None }.encode(),
        amount: 1000,
        memo: None,
        queued: 1,
        state: "waiting".into(),
        txid: None,
        error: None,
        expiry: None,
        tries: 0,
        tried_at: None,
    }];
    world.lock().unwrap().fault = Fault::NullPackages;
    let tries = |e: &Engine| (e.st.pending_sends[0].tries, e.st.pending_sends[0].error.clone().unwrap_or_default());
    // (the wallet holds no note: the attempt itself is what is seen)
    sync_at(&world, &mut e, EDGE + 1).unwrap_err();
    assert!(tries(&e).0 == 1 && tries(&e).1.contains("insufficient"), "{:?}", tries(&e));
    sync_at(&world, &mut e, EDGE + 2).unwrap_err();
    assert_eq!(tries(&e).0, 1, "once per boundary");
    world.lock().unwrap().tip = EDGE + 17;
    assert_eq!(e.sync().unwrap()["retry"], json!(true), "in the pause");
    assert_eq!(tries(&e).0, 2);
    world.lock().unwrap().fault = Fault::Stuck;
    sync_at(&world, &mut e, EDGE + 33).unwrap();
    assert_eq!((tries(&e).0, e.st.pending_sends[0].state.as_str()), (3, "failed"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A note whose spend the node has in its mempool only is pending after a session, with a node
/// on this host; a node elsewhere is never asked about it.
#[test]
fn a_spend_in_the_mempool_holds_the_note_on_loopback_only() {
    let (dir, world, hosts) = setup("mempool");
    let mut e = receiver_at(&dir, &world, &hosts, true);
    session(&world, &mut e, EDGE + 17);
    assert_eq!(e.st.balance(), common::PAY_V);
    let nf = e.st.notes[0].nf.clone();
    let spend = "ab".repeat(32);
    world.lock().unwrap().mempool = Some((nf.clone(), spend.clone()));
    session(&world, &mut e, EDGE + 33);
    assert_eq!((e.st.balance(), e.st.notes[0].pending.clone(), e.st.notes[0].pending_expiry), (0, Some(spend), Some(EDGE + 33 + 96)));
    // the next run is another process
    drop(e);
    let mut e = receiver_at(&dir, &world, &hosts, true);
    e.chain_scan().unwrap();
    assert_eq!(e.st.balance(), 0, "still held");
    assert_eq!(world.lock().unwrap().named, [nf.clone(), nf.clone()]);
    // never mined: free again past its expiry and the reorganisation window
    world.lock().unwrap().mempool = None;
    session(&world, &mut e, EDGE + 33 + 96 + 100);
    assert_eq!(e.st.balance(), common::PAY_V);
    drop(e);
    world.lock().unwrap().named.clear();
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 400);
    assert_eq!(world.lock().unwrap().named, [""; 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A host that answers a byte at a time does not hold a run past its deadline.
#[test]
fn a_slow_host_does_not_hold_the_run() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            while s.write_all(b"x").is_ok() {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    });
    let mut p = Pair::new(&format!("{name},{name}")).unwrap();
    let start = std::time::Instant::now();
    p.set_deadline(start + std::time::Duration::from_secs(1));
    let m = p.roots().unwrap_err();
    assert!(m.contains("in time") && start.elapsed().as_secs() < 5, "{m}");
    assert!(p.roots().unwrap_err().contains("no time left"));
}

/// A transfer the node gave no txid, or one that is not 32 bytes of hex: the package of its output
/// is refused with a reason, nothing is credited, and the status shows it.
#[test]
fn a_scanned_transfer_without_a_txid_is_not_credited() {
    for (k, txid) in ["", "7", "zz", "00"].into_iter().enumerate() {
        let (dir, world, hosts) = setup(&format!("nodetxid{k}"));
        let mut e = receiver(&dir, &world, &hosts);
        world.lock().unwrap().fault = Fault::NodeTxid(txid);
        for _ in 0..2 {
            let m = sync_at(&world, &mut e, EDGE + 17).expect_err("no txid");
            assert!(m.starts_with("node fault: the scan of block") && m.contains("holds no txid"), "{txid}: {m}");
            assert_eq!(held(&e), [], "{txid}");
            assert_eq!(e.sync_status().unwrap()["sync_incomplete"], json!(m));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What the hosts are asked, and where a session ends, is the same whether a package is the
/// wallet's or a stranger's: with a sound one in every list of its epoch, and with one wrong in
/// any field that is read. What a host states of a package's txid and height is not read (another
/// txid, none, another block's height, other types): the note is found with the txid and the
/// height of the wallet's own scan.
#[test]
fn the_hosts_cannot_tell_whose_a_package_is() {
    let (dir, world, hosts) = setup("whose");
    for rig in ["", "another txid", "no txid", "height", "words", "txid", "nf1", "j", "path"] {
        let sound = ["", "another txid", "no txid", "height", "words"].contains(&rig);
        let mut seen = Vec::new();
        for (seed, own) in [(RECEIVER, true), ([42u8; 32], false)] {
            let _ = std::fs::remove_dir_all(&dir);
            let mut e = wallet_of(&seed, &dir, &world, &hosts, false);
            world.lock().unwrap().fault = Fault::Rigged(rig);
            let out = sync_at(&world, &mut e, EDGE + 17).map(|v| v["session"].clone());
            assert_eq!(held(&e).len(), (own && sound) as usize, "{rig}");
            assert!(e.st.notes.iter().all(|n| n.txid == format!("{:064}", EDGE + 5) && n.height == EDGE + 5), "{rig}");
            let mut lists = world.lock().unwrap().lists.clone();
            let last = lists.iter().filter(|x| **x == lists[lists.len() - 1]).count();
            // (how many lists an epoch takes depends on the drawn covers)
            lists.dedup();
            seen.push((out.clone(), lists.clone(), out.is_err().then_some(last)));
        }
        assert_eq!(seen[0], seen[1], "{rig}");
        match sound {
            true => assert_eq!((&seen[0].0, &seen[0].1), (&Ok(json!(true)), &vec![0, 1, 2]), "{rig}"),
            _ => assert_eq!((&seen[0].1, seen[0].2), (&vec![0, 1], Some(1)), "{rig}: ends at the first list that holds it"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An answer without an end is given up at a fixed size.
#[test]
fn a_hosts_answer_has_a_largest_size() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = sent.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            while s.write_all(&[b'x'; 1 << 16]).is_ok() {
                n.fetch_add(1 << 16, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    let m = Pair::new(&format!("{name},{name}")).unwrap().roots().unwrap_err();
    assert!(m.contains("too large"), "{m}");
    let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
    assert!(sent < yewd_yugen::hosts::ROOTS_MAX + (16 << 20), "{sent}");
}

/// The size limit follows the epoch: a long list is read to its end.
#[test]
fn a_list_of_any_length_is_read() {
    let (dir, world, hosts) = setup("crowd");
    {
        let mut w = world.lock().unwrap();
        w.crowd = Some(Crowd::new(7300, EDGE + 3, &w.transfer));
        assert!(w.crowd.as_ref().unwrap().list.len() > 64 << 20);
    }
    let mut e = receiver(&dir, &world, &hosts);
    assert_eq!(session(&world, &mut e, EDGE + 400), BTreeSet::from([0, 1, 2]));
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// In an answer without an end, one item and what is around the items have a largest size; the
/// items go on until the time is up.
#[test]
fn a_list_without_an_end_takes_no_memory() {
    use yewd_yugen::node::{Limits, ListError, Rpc};
    for (head, more, bound) in [("{\"result\":[", "[[],1],", usize::MAX), ("{\"result\":[\"", "x", 1 << 20), ("{\"result\":[1", " ", 1 << 20), ("{\"error\":\"", "x", 8 << 20)] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut r = Rpc::new(&l.local_addr().unwrap().to_string(), "", "");
        r.limits = Some(Limits { idle: std::time::Duration::from_secs(5), until: Some(std::time::Instant::now() + std::time::Duration::from_secs(2)), max: 4 << 20 });
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = write!(s, "HTTP/1.1 200 OK\r\n\r\n{head}");
            let (part, mut sent) = (more.repeat(1 << 14), 0);
            while s.write_all(part.as_bytes()).is_ok() {
                sent += part.len();
            }
            sent
        });
        let mut items = 0u64;
        let m = r.call_list("x", json!([]), 1 << 15, &mut |_| { items += 1; Ok(()) }).unwrap_err();
        if bound == usize::MAX {
            assert!(matches!(&m, ListError::Link(m) if m.contains("in time")), "{m:?}");
            assert!(items > 1 << 15);
        } else {
            assert!(matches!(&m, ListError::Bad(m) if m.contains("too large")), "{m:?}");
        }
        let sent = t.join().unwrap();
        assert!(bound == usize::MAX || sent < bound + (4 << 20), "{head}: {sent}");
    }
}

/// `null`, another type, an error object and an answer cut at any byte are errors.
#[test]
fn only_a_whole_list_is_a_list() {
    use yewd_yugen::node::{ListError, Rpc};
    let ask = |answer: &str| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let r = Rpc::new(&l.local_addr().unwrap().to_string(), "", "");
        let answer = answer.to_string();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            while !yewd_yugen::node::complete(&req) {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).unwrap();
                req.extend_from_slice(&b[..n]);
            }
            let _ = s.write_all(answer.as_bytes());
        });
        let mut got = Vec::new();
        let out = r.call_list("x", json!([]), 1000, &mut |v| { got.push(v); Ok(()) });
        t.join().unwrap();
        out.map(|_| got)
    };
    let body = r#"{"id":"yugen","result":[1,{"a":[2]},"3"],"error":null}"#;
    let want = vec![json!(1), json!({"a": [2]}), json!("3")];
    let plain = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{}\r\n{:X};x=y\r\n{}\r\n0\r\n\r\n", &body[..7], body.len() - 7, &body[7..]);
    for whole in [&plain, &chunked, &format!("HTTP/1.1 200 OK\r\n\r\n{body}")] {
        assert_eq!(ask(whole).unwrap(), want);
        let end = whole.rfind('}').unwrap();
        for cut in 0..=end {
            assert!(matches!(ask(&whole[..cut]), Err(ListError::Link(_))), "{cut}: {}", &whole[..cut]);
        }
    }
    // a length that ends the body early
    assert!(matches!(ask(&plain.replace(&format!(": {}", body.len()), ": 30")), Err(ListError::Link(_))));
    let http = |b: &str| ask(&format!("HTTP/1.1 502 Bad Gateway\r\n\r\n{b}"));
    for b in [r#"{"result":null,"error":null}"#, r#"{"result":{},"error":null}"#, r#"{"result":7}"#, r#"{"error":null}"#, "[]"] {
        assert!(matches!(http(b), Err(ListError::Bad(_))), "{b}");
    }
    for b in [r#"{"result":null,"error":{"code":-1,"message":"no"}}"#, r#"{"result":[1],"error":{"code":-1,"message":"no"}}"#] {
        assert!(matches!(http(b), Err(ListError::Refused(m)) if m == "no"), "{b}");
    }
    assert!(matches!(http("<html>"), Err(ListError::Link(m)) if m.contains("502")));
}

/// A run cut off within an epoch keeps the lists it read and their notes; the next runs ask for
/// the rest only, at the same boundary while the chain goes on.
#[test]
fn a_session_goes_on_within_an_epoch() {
    let (dir, world, hosts) = setup("lists");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    // the payment's epoch, 1, and epoch 2, which can still grow
    let (mut all, mut runs, mut tip) = (Vec::new(), 0, EDGE + 17);
    loop {
        world.lock().unwrap().whole = Some(7);
        let r = sync_at(&world, &mut e, tip);
        let mut asks = world.lock().unwrap().asks.clone();
        runs += 1;
        if let Ok(r) = r {
            assert_eq!((&r["session"], &r["retry"], &r["boundary"]), (&json!(true), &json!(true), &json!(EDGE + 16)));
            all.append(&mut asks);
            break;
        }
        assert_eq!(asks.len(), 8, "seven whole, one cut");
        asks.pop();
        all.append(&mut asks);
        assert!(e.st.sync_incomplete.is_some());
        assert_eq!((e.st.host_synced, e.st.host_retry.as_ref().unwrap().failures), (Some(EDGE), 1), "not recorded; it got further");
        // (the wallet's own lists, at most nine, come first)
        assert!(runs < 2 || held(&e) == [(common::PAY_V, EDGE + 5, None)], "found, and shown");
        assert!(runs < 20, "it ends");
        tip += 16;
        // another process, and a state file read back
        drop(e);
        e = receiver(&dir, &world, &hosts);
    }
    assert!(runs > 3, "{runs}");
    assert!(all.iter().all(|x| x.2 == EDGE + 16), "one boundary: {all:?}");
    let epochs: Vec<u32> = all.iter().map(|x| x.0).collect();
    assert!(epochs.is_sorted() && all.len() <= 2 * 36, "each list once: {all:?}");
    assert_eq!((e.st.host_synced, e.st.sync_incomplete.clone(), e.st.host_lists.clone()), (Some(EDGE + 16), None, None));
    // a payment of the time in between is the next session's
    world.lock().unwrap().whole = None;
    session(&world, &mut e, tip);
    assert!(world.lock().unwrap().asks.iter().all(|x| x.2 == yewd_yugen::schedule::boundary(tip)));
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)], "credited once");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The place within an epoch is dropped with the blocks it was read at, for other hosts, by a
/// rescan and when the hosts refuse; a state file without it opens.
#[test]
fn the_place_within_an_epoch_is_dropped_when_it_does_not_hold() {
    let (dir, world, hosts) = setup("place");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    world.lock().unwrap().whole = Some(3);
    sync_at(&world, &mut e, EDGE + 17).unwrap_err();
    world.lock().unwrap().whole = None;
    let saved = serde_json::to_value(&e.st).unwrap();
    let l = e.st.host_lists.clone().unwrap();
    assert_eq!((l.epoch, l.next, l.at, l.to), (1, 3, EDGE + 16, EDGE + 16));
    let reset = |e: &mut Engine| e.st = serde_json::from_value(saved.clone()).unwrap();
    e.rewind(EDGE + 16, ACTIVATION);
    assert_eq!(e.st.host_lists, Some(l.clone()));
    e.rewind(EDGE + 15, ACTIVATION);
    assert_eq!(e.st.host_lists, None);
    reset(&mut e);
    e.rescan();
    assert_eq!(e.st.host_lists, None);
    // from here the whole epoch is read: at the boundary of the tip, with the hosts named
    let first = |world: &Arc<Mutex<World>>| world.lock().unwrap().asks.iter().filter(|x| x.0 == 1).count();
    reset(&mut e);
    session(&world, &mut e, EDGE + 17);
    let rest = first(&world);
    reset(&mut e);
    world.lock().unwrap().fault = Fault::Refused(1, "unknown boundary");
    sync_at(&world, &mut e, EDGE + 33).unwrap_err();
    assert_eq!(e.st.host_lists, None);
    world.lock().unwrap().fault = Fault::None;
    session(&world, &mut e, EDGE + 33);
    assert_eq!(world.lock().unwrap().asks[0].2, EDGE + 32);
    reset(&mut e);
    e.set_hosts(Pair::new(&format!("{},{}", serve(&world), serve(&world))).unwrap());
    session(&world, &mut e, EDGE + 33);
    assert_eq!(world.lock().unwrap().asks[0].2, EDGE + 32);
    assert_eq!(rest, l.lists.len() - 3);
    // a file of an earlier engine
    let mut old = saved.clone();
    old.as_object_mut().unwrap().remove("host_lists").unwrap();
    old["host_retry"].as_object_mut().unwrap().remove("late").unwrap();
    e.st = serde_json::from_value(old).unwrap();
    e.set_hosts(Pair::new(&hosts).unwrap());
    session(&world, &mut e, EDGE + 33);
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A list that does not fit in a run's time gets more of it in the next run.
#[test]
fn a_run_that_was_too_short_for_one_list_is_followed_by_a_longer_one() {
    let (dir, world, hosts) = setup("longer");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    e.hosts_deadline = std::time::Duration::from_millis(2000);
    e.session_budget = std::time::Duration::ZERO; // one list in a run
    world.lock().unwrap().slow = std::time::Duration::from_millis(2500);
    world.lock().unwrap().tip = EDGE + 17;
    assert!(e.sync().unwrap_err().contains("time"));
    assert_eq!((e.st.host_retry.as_ref().unwrap().late, e.st.host_lists.as_ref().unwrap().next), (1, 0));
    pause_ends(&mut e, -1);
    assert_eq!(e.sync().unwrap()["retry"], json!(true));
    assert_eq!(e.st.host_lists.as_ref().unwrap().next, 1, "read in the longer run");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A package a host hands over again and again is kept once.
#[test]
fn a_repeated_package_is_kept_once() {
    let (dir, world, hosts) = setup("again and again");
    world.lock().unwrap().tip = EDGE + 17;
    world.lock().unwrap().fault = Fault::Rigged("again");
    let p = Pair::new(&hosts).unwrap();
    let r = p.list_roots().unwrap();
    let mut l = yewd_yugen::store::HostLists { first: 1, to: r.h, hosts: p.names.clone(), at: r.h, epoch: 1, lists: vec![0, 0], own: 1, next: 0 };
    let (mut own, n) = (Vec::new(), std::cell::Cell::new(0));
    p.epoch_lists(&r, &mut l, &|x| { n.set(n.get() + 1); Ok((x.pos as u32, String::new())) }, &mut own, &|| true).unwrap();
    assert_eq!((l.next, n.get(), own.len()), (2, 102, 1), "every one checked, the own list's kept once, the cover's not");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Hosts whose address records differ give no address, and the payment that waits for one says
/// so; the package lists are read all the same.
#[test]
fn hosts_that_disagree_on_addresses_do_not_hold_the_lists() {
    let (dir, world, hosts) = setup("split");
    let mut e = receiver(&dir, &world, &hosts);
    let to = Account::from_seed(&[8u8; 32], 2).unwrap().static_address_hosts(0, &Pair::new(&hosts).unwrap().names);
    let to = YugenAddress { network: 2, stat: Static::Short(to.flags, to.short()), request: None }.encode();
    e.st.pending_sends = serde_json::from_value(json!([{"id": 0, "to": to, "amount": 1000, "queued": 1, "state": "waiting"}])).unwrap();
    world.lock().unwrap().split = true;
    let r = sync_at(&world, &mut e, EDGE + 17).unwrap();
    assert_eq!((&r["session"], e.st.host_synced), (&json!(true), Some(EDGE + 16)));
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)]);
    assert!(r["address_error"].as_str().unwrap().contains("the two hosts disagree on aroot"), "{r}");
    let p = &e.st.pending_sends[0];
    assert_eq!((p.state.as_str(), p.error.as_deref(), p.tries), ("waiting", r["address_error"].as_str(), 0));
    assert!(e.st.resolved.is_empty());
    world.lock().unwrap().split = false;
    session(&world, &mut e, EDGE + 33);
    assert_eq!((e.st.pending_sends[0].state.as_str(), &e.st.pending_sends[0].error), ("waiting", &None));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The address step ends at half the run's time, and the lists are read in the rest.
#[test]
fn slow_address_answers_leave_time_for_the_lists() {
    let (dir, world, hosts) = setup("half");
    let mut e = receiver(&dir, &world, &hosts);
    session(&world, &mut e, EDGE + 2);
    e.hosts_deadline = std::time::Duration::from_secs(6);
    world.lock().unwrap().slow_addresses = std::time::Duration::from_secs(7);
    let r = sync_at(&world, &mut e, EDGE + 17).unwrap();
    assert_eq!((&r["session"], e.st.host_synced), (&json!(true), Some(EDGE + 16)), "{r}");
    assert!(r["address_error"].as_str().unwrap().contains("in time"), "{r}");
    assert_eq!(held(&e), [(common::PAY_V, EDGE + 5, None)]);
    let _ = std::fs::remove_dir_all(&dir);
}
