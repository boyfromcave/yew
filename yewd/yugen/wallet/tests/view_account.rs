// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.1 (`yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`): the
//! engine's account holds viewing keys only. With `rkh_d` from the signer (here a stand-in
//! behind the relay socket, answering as yewd's signer does) it computes every address, finds
//! every note and builds every transfer exactly as the full account does; it cannot sign a
//! spend; a deposit (two dummy spends) is signed by a throw-away key.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use yewd_yugen::account::{Account, Relay, ViewKeys};
use yewd_yugen::build::{BuildExt, Keyed};
use yewd_yugen::engine::Engine;
use yewd_yugen::node::Rpc;
use yugen_ref::falcon::{self, FalconSigner, Signer};
use yugen_ref::keys::AddrId;
use yugen_ref::note::Note;
use yugen_ref::params::*;
use yugen_ref::registry::Registry;
use yugen_ref::statement::check_statement;
use yugen_ref::transfer::FLAG_LEAFFEE;
use yugen_ref::wallet::{BuildParams, Output, Spend};

const SEED: [u8; 32] = [7u8; 32];

/// The bundle as yewd's signer answers it (`yewd_proto::YugenViewKeys`).
fn bundle(full: &Account) -> Value {
    let k = &full.wallet.keys;
    json!({"network": k.network, "account": k.account, "nk": hex::encode(k.nk), "ovk_view": hex::encode(k.ovk_view),
           "rsk": hex::encode(k.rsk), "ivk_req": hex::encode(k.ivk_req), "dkm": hex::encode(k.dkm), "saltm": hex::encode(k.saltm),
           "falcon_pk": hex::encode(&full.wallet.pk), "seed_fp": yewd_yugen::store::seed_fingerprint(&SEED),
           "host_del_token": hex::encode(full.del_token)})
}

/// A stand-in for the façade's relay and the signer behind it: `rkh_d` from the full account,
/// and a transfer rebuilt by the reference builder and signed with the account key. Returns
/// the engine's end and the number of requests answered.
fn relay() -> (Relay, Arc<AtomicUsize>) {
    let (a, b) = UnixStream::pair().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        let full = Account::from_seed(&SEED, 2).unwrap();
        let mut w = b.try_clone().unwrap();
        for line in BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: Value = serde_json::from_str(&line).unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let ans = match v["op"].as_str() {
                Some("address_keys") => {
                    let r: Vec<String> = v["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 })
                        .map(|d| hex::encode(full.wallet.address_keys(d).rkh_d))
                        .collect();
                    json!({ "ok": r })
                }
                _ => json!({"error": "refused by the stand-in"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    (Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap(), n)
}

fn view() -> (Account, Account, Arc<AtomicUsize>) {
    let full = Account::from_seed(&SEED, 2).unwrap();
    let (r, n) = relay();
    let v = Account::from_view(&ViewKeys::from_json(&bundle(&full)).unwrap(), Default::default(), Some(r));
    (full, v, n)
}

fn bp(vb: i64) -> BuildParams {
    BuildParams { branch_id: BRANCH_ID, fee_class: 0, anchor_height: 48, anchor_root: [5; 48], anchor_block_hash: [6; 32], value_balance: vb, vout: vec![0], otag_counter: [3, 4], auth_mode: 0, registry: Registry::default() }
}

fn spend_of(a: &Account, d: AddrId, v: u64) -> Spend {
    let note = Note { asset: 0, v, auth: a.auth(d), nkc: a.wallet.address_keys(d).nkc_d, rho: [3; 48], rcm: [4; 32] };
    Spend::Note { d, note, pos: 0, path: Box::new([[[0u8; 48]; 3]; TREE_DEPTH]) }
}

#[test]
fn the_bundle_carries_no_spend_authority_and_is_refused_if_it_does() {
    let (full, v, _) = view();
    let k = &v.wallet.keys;
    assert!(v.is_view() && !full.is_view());
    assert_eq!((k.sk_a, k.rkm, k.delm, k.falcon_seed), ([0; 32], [0; 32], [0; 32], [0; 32]));
    // the throw-away key is not the account's
    assert_ne!(v.signer.public_key(), full.wallet.pk);
    for bad in ["falcon_seed", "rkm", "sk_a", "delm", "seed"] {
        let mut b = bundle(&full);
        b[bad] = json!("00".repeat(32));
        assert!(ViewKeys::from_json(&b).err().unwrap().contains(bad));
    }
}

#[test]
fn a_view_account_computes_what_the_full_account_computes() {
    let (full, v, asked) = view();
    let ids = [AddrId::stat(0), AddrId::internal(0), AddrId::internal(9), AddrId::req(5, 2)];
    v.ensure(&ids).unwrap();
    v.ensure(&ids).unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1, "one request, then the table");
    for d in ids {
        assert_eq!(v.auth(d), full.wallet.auth(d));
        // yugen-ref's own method on the view keys is wrong: the engine must not use it
        assert_ne!(v.wallet.auth(d), full.wallet.auth(d));
    }
    assert_eq!(v.request(5, 2), full.wallet.request(5, 2));
    assert_eq!(v.static_address(0), full.wallet.full_address(0, ADDR_FLAG_ONCHAIN, vec![]));
    // the builder: the same transfer and witness as the full wallet's
    let d = AddrId::internal(0);
    let fee = BASE_FEE + LEAF_PROOF_FEE;
    let payee = Account::from_seed(&[9u8; 32], 2).unwrap();
    // the spent note under a real anchor (the statement checks its membership path)
    let Spend::Note { note, .. } = spend_of(&full, d, 5_000_000) else { unreachable!() };
    let mut tree = yugen_ref::tree::Tree::new();
    let pos = tree.append(&note.cm());
    let spends = [Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, Spend::Dummy { c: 0 }];
    let outputs = [Output::Static { addr: payee.static_address(0), v: 1_000_000, memo: vec![] }, Output::Change { n: 9, v: 4_000_000 - fee }];
    let bp = |_: i64| BuildParams { anchor_root: tree.root(), ..bp(0) };
    let mut s = Signer::from_seed(&full.wallet.keys.falcon_seed);
    let want = full.wallet.build_flags(&mut s, &spends, &outputs, &bp(0), FLAG_LEAFFEE);
    check_statement(&want.public, &want.witness).expect("the full account's statement");
    let mut throw = Signer::from_seed(&[1u8; 32]);
    let mut got = Keyed { w: &v.wallet, rkh: &|d| v.rkh(d) }.build_flags(&mut throw, &spends, &outputs, &bp(0), FLAG_LEAFFEE);
    assert_eq!(got.transfer.encode(), want.transfer.encode());
    assert_eq!(got.transfer_hash, want.transfer_hash);
    assert_eq!(got.witness.spends[0].rkh, want.witness.spends[0].rkh);
    // a spend signed by the throw-away key is not a valid statement; with the account key's
    // signature (the signer's answer) it is
    let refused = format!("{:?}", check_statement(&got.public, &got.witness).expect_err("a view account signed a spend"));
    assert!(!refused.contains("Membership"), "refused for the signature, not the fixture: {refused}");
    // nor does naming the throw-away key in the witness help: auth_d binds the account key
    let mut forged = Keyed { w: &v.wallet, rkh: &|d| v.rkh(d) }.build_flags(&mut throw, &spends, &outputs, &bp(0), FLAG_LEAFFEE);
    forged.witness.pk_h = falcon::pk_decode_raw(&throw.public_key()).unwrap();
    assert!(check_statement(&forged.public, &forged.witness).is_err(), "a spend under another key");
    got.witness.sig = want.witness.sig.clone();
    check_statement(&got.public, &got.witness).expect("the signer's signature completes the witness");
    // restore: the change and the package of a transfer to this account
    let t = want.transfer;
    let (n, c) = v.recover_change(&t, 2, yugen_ref::transfer::otag_epoch(48), 4).unwrap().expect("change");
    assert_eq!((n, c.v), (9, 4_000_000 - fee));
    assert_eq!(Some((n, c)), full.wallet.recover_change(&t, 2, yugen_ref::transfer::otag_epoch(48), 4));
    let mut s = Signer::from_seed(&payee.wallet.keys.falcon_seed);
    let pay = payee.wallet.build_flags(&mut s, &[spend_of(&payee, d, 5_000_000), Spend::Dummy { c: 0 }], &[Output::Static { addr: v.static_address(0), v: 7, memo: vec![] }, Output::Change { n: 1, v: 5_000_000 - 7 - fee }], &bp(0), FLAG_LEAFFEE);
    assert_eq!(v.recover_static(&pay.transfer, 1, 0, BRANCH_ID), full.wallet.recover_static(&pay.transfer, 1, 0, BRANCH_ID));
    assert_eq!(v.recover_static(&pay.transfer, 1, 0, BRANCH_ID).unwrap().0.v, 7);
}

#[test]
fn a_deposit_is_signed_by_a_throw_away_key() {
    let (full, v, _) = view();
    v.ensure(&[AddrId::internal(0), AddrId::internal(1)]).unwrap();
    let fee = (BASE_FEE + LEAF_PROOF_FEE) as i64;
    let spends = [Spend::Dummy { c: 0 }, Spend::Dummy { c: 1 }];
    let outputs = [Output::Change { n: 0, v: 1_000_000 }, Output::Change { n: 1, v: 0 }];
    let mut throw = Signer::from_seed(&[1u8; 32]);
    let mut b = Keyed { w: &v.wallet, rkh: &|d| v.rkh(d) }.build_flags(&mut throw, &spends, &outputs, &bp(-(1_000_000 + fee)), FLAG_LEAFFEE);
    // the witness names the account key, the signature is the throw-away key's: refused
    assert!(check_statement(&b.public, &b.witness).is_err());
    // with the throw-away public key in the witness the statement holds: no account signature
    b.witness.pk_h = falcon::pk_decode_raw(&throw.public_key()).unwrap();
    check_statement(&b.public, &b.witness).expect("a two-dummy transfer is signed by any key (spec §11.5)");
    // and the note it makes is the account's own change, as the full account builds it
    let mut s = Signer::from_seed(&full.wallet.keys.falcon_seed);
    let want = full.wallet.build_flags(&mut s, &spends, &outputs, &bp(-(1_000_000 + fee)), FLAG_LEAFFEE);
    assert_eq!(b.transfer.encode(), want.transfer.encode());
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-yugen-view-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn the_engine_opens_on_viewing_keys_and_keeps_only_the_table() {
    let full = Account::from_seed(&SEED, 2).unwrap();
    let dir = tmp("open");
    let node = || Rpc::new("127.0.0.1:1", "", "");
    let keys = ViewKeys::from_json(&bundle(&full)).unwrap();
    // no line to the signer and no table: static address 0 cannot be computed
    assert!(Engine::open_view(&dir, node(), 2, &keys, None).err().unwrap().contains("signer"));
    let (r, asked) = relay();
    let e = Engine::open_view(&dir, node(), 2, &keys, Some(r)).unwrap();
    assert_eq!(e.my_static(), full.static_address(0));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    drop(e);
    // the state file: the rkh table, and none of the bundle's keys
    let text = std::fs::read_to_string(dir.join("wallet.json")).unwrap();
    assert!(text.contains(&hex::encode(full.wallet.address_keys(AddrId::stat(0)).rkh_d)));
    let k = &full.wallet.keys;
    for secret in [k.nk, k.ovk_view, k.rsk, k.ivk_req, k.dkm, k.saltm, k.rkm, k.sk_a, k.falcon_seed, full.del_token] {
        assert!(!text.contains(&hex::encode(secret)), "a key is in the state file");
    }
    // the next run needs no signer for what the table holds
    let e = Engine::open_view(&dir, node(), 2, &keys, None).unwrap();
    assert_eq!(e.my_static(), full.static_address(0));
    // (an engine keeps its directory to itself while it lives)
    drop(e);
    // another account's bundle, another network's
    let other = Account::from_seed(&[8u8; 32], 2).unwrap();
    let mut b = bundle(&other);
    b["seed_fp"] = json!(yewd_yugen::store::seed_fingerprint(&[8u8; 32]));
    assert!(Engine::open_view(&dir, node(), 2, &ViewKeys::from_json(&b).unwrap(), None).err().unwrap().contains("not this Yugen account"));
    assert!(Engine::open_view(&dir, node(), 1, &keys, None).err().unwrap().contains("network"));
}

#[test]
fn a_restore_scan_on_viewing_keys_finds_change() {
    use yewd_yugen::scan::{apply_block, BlockData};
    use yewd_yugen::store::Store;
    let (full, v, asked) = view();
    let d = AddrId::internal(0);
    let fee = BASE_FEE + LEAF_PROOF_FEE;
    let payee = Account::from_seed(&[9u8; 32], 2).unwrap();
    let mut s = Signer::from_seed(&full.wallet.keys.falcon_seed);
    let b = full.wallet.build_flags(&mut s, &[spend_of(&full, d, 5_000_000), Spend::Dummy { c: 0 }], &[Output::Static { addr: payee.static_address(0), v: 1_000_000, memo: vec![] }, Output::Change { n: 77, v: 4_000_000 - fee }], &bp(0), FLAG_LEAFFEE);
    let block = json!({"height": 50, "transfers": [{"txid": "aa", "transfer": hex::encode(b.transfer.encode())}]});
    let mut st = Store { network: 2, ..Default::default() };
    let found = apply_block(&mut st, &v, &BlockData::from_json(&block).unwrap(), 1, BRANCH_ID).unwrap();
    assert_eq!(found, 1);
    assert_eq!((st.notes[0].v, st.notes[0].addr()), (4_000_000 - fee, AddrId::internal(77)));
    // static 0 at the start of the scan, then the change index read from the record
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}
