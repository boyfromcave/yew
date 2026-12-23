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
    /// The node does not answer `gettransferstatus`.
    NoStatus,
    /// The node answers it without a known state.
    OddStatus,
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
        if h >= self.mined {
            self.transfer.cm.iter().for_each(|cm| { t.append(cm); });
        }
        if let Some((_, x)) = self.spend.as_ref().filter(|(at, _)| h >= *at) {
            x.cm.iter().for_each(|cm| { t.append(cm); });
        }
        t
    }
    fn node(&self, method: &str, p: &Value) -> Answer {
        let h = p[0].as_u64().unwrap_or(0) as u32;
        Ok(match method {
            "yugen_getinfo" => json!({"activation_height": ACTIVATION, "tip_height": self.tip}),
            "getblockhash" => json!(format!("{h:064}")),
            "yugen_getblockdata" => {
                let mined = [Some((self.mined, &self.transfer)), self.spend.as_ref().map(|(at, t)| (*at, t))];
                let ts: Vec<Value> = mined.into_iter().flatten().filter(|(at, _)| *at == h).map(|(_, t)| json!({"txid": format!("{h:064}"), "transfer": hex::encode(t.encode())})).collect();
                json!({"height": h, "hash": format!("{h:064}"), "transfers": ts, "root_after": hex::encode(self.tree(h).root())})
            }
            "gettransferstatus" if self.fault == Fault::NoStatus => return Err("the node is starting".into()),
            "gettransferstatus" if self.fault == Fault::OddStatus => Value::Null,
            "gettransferstatus" => match &self.spend {
                Some((at, t)) if *at <= self.tip && t.nf.iter().any(|x| p[0] == json!(hex::encode(x))) => json!({"state": "mined", "height": at}),
                _ => json!({"state": "unknown"}),
            },
            _ => panic!("not a node call of this test: {method}"),
        })
    }
    /// A mailbox host (lightwalletd's `yugen-hostd`): a package is filed under its anchor's
    /// epoch and its bucket, and served once its block is at or below the boundary asked.
    fn host(&mut self, method: &str, p: &Value) -> Answer {
        let mut boundary = yewd_yugen::schedule::boundary(self.tip);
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
            "yh_getsyncroots" => json!({"h": boundary, "n": 0, "counts": [], "aroot": "00".repeat(32), "note_root": hex::encode(self.tree(boundary).root())}),
            "yh_getpackages" => {
                let (epoch, bucket, h) = (p[0].as_u64().unwrap() as u32, p[1].as_u64().unwrap() as u16, p[2].as_u64().unwrap() as u32);
                self.asked.insert(epoch);
                if self.fault == Fault::NullPackages {
                    return Ok(Value::Null);
                }
                let ha = yewd_yugen::scan::resolve_anchor(self.transfer.anchor_slot, self.mined, ACTIVATION).unwrap();
                let tree = self.tree(h);
                let mut out = Vec::new();
                for j in 1..=2u8 {
                    let Some(pkg) = &self.transfer.pkg[j as usize - 1] else { continue };
                    if h < self.mined || epoch != ha / yugen_ref::params::MAILBOX_EPOCH_BLOCKS || pkg[..2] != bucket.to_le_bytes() {
                        continue;
                    }
                    let entry = [&self.transfer.cm[j as usize - 1][..], &[j], &(j as u64).to_le_bytes()[..5], &pkg[2..]].concat();
                    let path: Vec<u8> = tree.path(j as u64).iter().flatten().flatten().copied().collect();
                    out.push(json!({"entry": hex::encode(entry), "nf1": hex::encode(self.transfer.nf[0]), "height": self.mined, "txid": format!("{:064}", self.mined), "path": hex::encode(path)}));
                }
                json!(out)
            }
            _ => panic!("not a host call of this test: {method}"),
        })
    }
}

/// A host of the pair on a local port, answering one request per connection.
fn serve(world: &Arc<Mutex<World>>) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    let world = world.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (mut req, mut buf) = (Vec::new(), [0u8; 4096]);
            while !yewd_yugen::node::complete(&req) {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let text = String::from_utf8(req).unwrap();
            let v: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
            let r = world.lock().unwrap().host(v["method"].as_str().unwrap(), &v["params"]);
            let body = match r {
                Ok(r) => json!({"result": r, "error": null}),
                Err(m) => json!({"result": null, "error": {"code": -1, "message": m}}),
            }
            .to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        }
    });
    name
}

/// The façade's line: the signer's address keys and the node's answers.
fn line(world: &Arc<Mutex<World>>) -> yewd_yugen::account::Relay {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let (world, full) = (world.clone(), Account::from_seed(&RECEIVER, 2).unwrap());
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

fn receiver(dir: &std::path::Path, world: &Arc<Mutex<World>>, hosts: &str) -> Engine {
    let keys = yewd_yugen::account::ViewKeys::from_json(&common::bundle(&RECEIVER)).unwrap();
    let r = line(world);
    let node = yewd_yugen::node::Rpc::relayed(r.another().unwrap(), true);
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
    let world = Arc::new(Mutex::new(World { tip: EDGE + 2, mined: EDGE + 5, transfer: blank, asked: BTreeSet::new(), spend: None, fault: Fault::None, roots: 0 }));
    let names = [serve(&world), serve(&world)];
    world.lock().unwrap().transfer = payment(&names, anchor);
    (dir, world, names.join(","))
}

fn sync_at(world: &Arc<Mutex<World>>, e: &mut Engine, tip: u32) -> Result<Value, String> {
    {
        let mut w = world.lock().unwrap();
        w.tip = tip;
        w.asked.clear();
        w.roots = 0;
    }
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
    assert!(st.as_object_mut().unwrap().remove("host_epochs_version").is_some());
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
/// boundaries or go back below the session's within it, package lists that are not lists, and a
/// node that does not say whether a found note is spent all make the session an error. It
/// credits nothing and records nothing, `yugen_sync` shows it, also after a restart, and the
/// next session reads every epoch again.
#[test]
fn an_incomplete_session_is_not_recorded() {
    for (k, fault) in [Fault::NoBoundary, Fault::BoundaryBehind, Fault::NullPackages, Fault::NoStatus, Fault::OddStatus].into_iter().enumerate() {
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
            assert_eq!(e.sync_status().unwrap()["sync_incomplete"], json!(m));
        }
        drop(e);
        let mut e = receiver(&dir, &world, &hosts);
        assert!(e.sync_status().unwrap()["sync_incomplete"].is_string(), "fault {k}: after a restart");
        world.lock().unwrap().fault = Fault::None;
        assert_eq!(session(&world, &mut e, later), BTreeSet::from([0, 1, 2]), "fault {k}: every epoch again");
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
