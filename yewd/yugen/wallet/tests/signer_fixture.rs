// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The engine's side of the fixture `yewd/qa/fixtures/yugen-transfer-parts.json` (decision
//! record Y-W13 §5.1). The engine and yewd's signer live in two Cargo workspaces and cannot
//! link, so the request the one writes and the other reads is pinned by a checked-in file:
//!
//! - this test builds four transfers exactly as the engine does (the account on viewing keys,
//!   `rkh_d` from the relay, the `Keyed` builder with `FLAG_LEAFFEE`), states each by
//!   [`yewd_yugen::engine::transfer_parts`], and requires the file to hold exactly those parts,
//!   the transfer bytes and the transfer hash;
//! - yewd's tests (`signer/tests/yugen_transfer.rs`, `facade/tests/yugen_relay.rs`) feed the
//!   file's parts to the real signer, through the façade's real relay, and require the signer's
//!   own rebuild to give the file's bytes.
//!
//! A change of the parts' format, of the address text form, of a transparent script or of the
//! builder on either side fails one of the two. To regenerate after a deliberate change:
//! `YEWD_WRITE_FIXTURES=1 cargo test --no-default-features --test signer_fixture`, then run
//! yewd's tests.

mod common;

use serde_json::{json, Value};
use yewd_yugen::account::{Account, ViewKeys};
use yewd_yugen::build::Keyed;
use yewd_yugen::engine::transfer_parts;
use yewd_yugen::tx;
use yewd_yugen::yaddr::{Static, YugenAddress};
use yugen_ref::falcon::Signer;
use yugen_ref::keys::AddrId;
use yugen_ref::note::Note;
use yugen_ref::params::*;
use yugen_ref::registry::Registry;
use yugen_ref::transfer::FLAG_LEAFFEE;
use yugen_ref::wallet::{BuildParams, Output, Spend};

const SEED: [u8; 32] = [7u8; 32];
const PAYEE: [u8; 32] = [9u8; 32];
const NOTE_V: u64 = 5_000_000;
const AMOUNT: u64 = 1_200_000;
const FEE: u64 = BASE_FEE + LEAF_PROOF_FEE;
const HA: u32 = 48;

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../qa/fixtures/yugen-transfer-parts.json")
}

fn memo(m: &str) -> Vec<u8> {
    let mut b = m.as_bytes().to_vec();
    b.resize(MEMO_LEN, 0);
    b
}

/// One case: the transfer the engine builds for `outputs`, as it states it to the signer.
fn case(name: &str, (view, key): (&Account, u8), intent: Value, outputs: [Output; 2], vb: i64, vout: Vec<u8>) -> Value {
    let d = AddrId::internal(3);
    view.ensure(&[d, AddrId::internal(4), AddrId::internal(5)]).unwrap();
    let note = Note { asset: ASSET_YEC, v: NOTE_V, auth: view.auth(d), nkc: view.wallet.address_keys(d).nkc_d, rho: [0x31; 48], rcm: [0x32; 32] };
    let mut tree = yugen_ref::tree::Tree::new();
    let pos = tree.append(&note.cm());
    let spends = [Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, Spend::Dummy { c: 0 }];
    let bp = BuildParams { branch_id: BRANCH_ID, fee_class: 0, anchor_height: HA, anchor_root: tree.root(), anchor_block_hash: [0x42; 32], value_balance: vb, vout, otag_counter: [6, 7], auth_mode: 0, registry: Registry::default() };
    // the engine's builder: viewing keys, the signer's rkh table, a throw-away signature
    let mut throwaway = Signer::from_seed(&[key; 32]);
    let built = Keyed { w: &view.wallet, rkh: &|d| view.rkh(d) }.build_flags(&mut throwaway, &spends, &outputs, &bp, FLAG_LEAFFEE);
    json!({"name": name, "intent": intent, "parts": transfer_parts(&spends, &outputs, &bp),
           "transfer": hex::encode(built.transfer.encode()), "transfer_hash": hex::encode(built.transfer_hash)})
}

fn fixture(key: u8) -> Value {
    let view = Account::from_view(&ViewKeys::from_json(&common::bundle(&SEED)).unwrap(), Default::default(), Some(common::relay(&SEED)));
    let payee = Account::from_seed(&PAYEE, 2).unwrap();
    let full = payee.static_address(0);
    let hosted = payee.static_address_hosts(0, &["host-a.example:8443".to_string(), "host-b.example:8443".to_string()]);
    let req = payee.request(0, 0);
    let change = |v: u64| Output::Change { n: 4, v };
    let text = |stat: Static, request| YugenAddress { network: 2, stat, request }.encode();
    // a transparent recipient: the engine's own address text and script for one key
    let tkey = secp256k1::SecretKey::from_slice(&[0x21; 32]).unwrap();
    let (taddr, script) = (tx::taddr(&tkey, 2), tx::p2pkh_script(&tkey));
    let cases = vec![
        // the typed full address, with a memo
        case(
            "send-full-memo",
            (&view, key),
            json!({"kind": "send", "to": text(Static::Full(full.clone()), None), "amount_zat": AMOUNT, "memo": "hi"}),
            [Output::Static { addr: full.clone(), v: AMOUNT, memo: memo("hi") }, change(NOTE_V - AMOUNT - FEE)],
            0,
            vec![0],
        ),
        // a typed short address: the engine names the record it resolved at the hosts
        case(
            "send-short",
            (&view, key),
            json!({"kind": "send", "to": text(Static::Short(hosted.flags, hosted.short()), None), "amount_zat": AMOUNT}),
            [Output::Static { addr: hosted.clone(), v: AMOUNT, memo: vec![] }, change(NOTE_V - AMOUNT - FEE)],
            0,
            vec![0],
        ),
        // a one-time address: the short address with a payment request, paid to the request
        case(
            "send-request",
            (&view, key),
            json!({"kind": "send", "to": text(Static::Short(hosted.flags, hosted.short()), Some(req.clone())), "amount_zat": AMOUNT}),
            [Output::Request { req, v: AMOUNT }, change(NOTE_V - AMOUNT - FEE)],
            0,
            vec![0],
        ),
        // a withdrawal to a transparent address
        case(
            "withdraw",
            (&view, key),
            json!({"kind": "withdraw", "to": taddr, "amount_zat": AMOUNT}),
            [change(NOTE_V - AMOUNT - FEE), Output::Change { n: 5, v: 0 }],
            AMOUNT as i64,
            tx::vout_bytes(&[tx::TxOut { value: AMOUNT, script }]),
        ),
    ];
    json!({"about": "Written by yewd/yugen/wallet/tests/signer_fixture.rs; read by yewd's signer and façade tests. Do not edit by hand.",
           "seed": hex::encode(SEED), "network": "regtest", "cases": cases})
}

#[test]
fn the_parts_the_engine_states_are_the_checked_in_fixture() {
    let now = serde_json::to_string_pretty(&fixture(0x55)).unwrap() + "\n";
    if std::env::var("YEWD_WRITE_FIXTURES").is_ok_and(|v| v == "1") {
        std::fs::write(path(), &now).unwrap();
    }
    let file = std::fs::read_to_string(path()).expect("yewd/qa/fixtures/yugen-transfer-parts.json");
    assert!(file == now, "the engine's transfer parts changed: the fixture yewd's signer is tested with is stale (see this file's header)");
}

/// The builder is deterministic in what the signer recomputes: the transfer's bytes do not
/// depend on the key that signs (only the witness does).
#[test]
fn the_fixture_does_not_depend_on_the_signing_key() {
    assert_eq!(fixture(0x55), fixture(0x56));
}
