// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's Yugen deposit request (kogany Yugen M5 YW-1): what it signs (a leaf deposit over
//! the wallet's own P2PKH and post-quantum coins, change only, SPEC-220 exact) and everything it
//! refuses (another amount or fee, change left to the fee, fee routed into change, a foreign
//! output or input, a withdrawal or canary transfer, a pre-signed input, a mutated preview, an
//! outflow above the cap, another transaction format).

use std::collections::BTreeSet;
use std::path::PathBuf;

use secp256k1::{ecdsa::Signature, Message, PublicKey};
use yew_core::keys;
use yew_core::params::Network;
use yew_core::pq::{PqKey, PqSeedRoot};
use yew_core::tx::Transaction;
use yewd_proto::{
    refuse, Envelope, KeyRef, OwnOutput, Prevout, Request, Response, SignInput,
    YugenDepositRequest, YUGEN_LEAF_FEE_ZAT,
};
use yewd_signer::sign::SignerCore;
use yewd_signer::yugen::{parse, YIn, YugenTx};
use yewd_signer::Keystore;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BRANCH: u32 = 0x6d5b_7a31;
const AMOUNT: i64 = 1_000_000;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-signer-yugen-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn core(d: &std::path::Path) -> SignerCore {
    SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), d).unwrap()
}

fn p2pkh_of(c: &SignerCore, chain: u32, index: u32) -> Vec<u8> {
    let pk = c.bip32_pubkey(chain, index).unwrap();
    yew_core::script::p2pkh_script(&keys::hash160(&pk))
}

fn pq_key() -> PqKey {
    let root = PqSeedRoot::from_seed(&keys::seed_from_mnemonic(PHRASE, "").unwrap());
    PqKey::from_seed(1, &root.derive(1, 0)).unwrap()
}

/// A deposit transfer of `vb` (negative: a deposit) with `flags` (fee class 0).
fn transfer(vb: i64, flags: u16) -> Vec<u8> {
    let mut t = vec![0u8, 3];
    t.extend(flags.to_le_bytes());
    t.extend([1u8; 32]);
    t.extend([2u8; 32]);
    t.resize(232, 4);
    t.extend(vb.to_le_bytes());
    let mut pkg = vec![0x01, 0x00];
    pkg.resize(1674, 5);
    t.extend(pkg);
    t
}

const DEPOSIT_FLAGS: u16 = 0x0010 | 0x0040 | 0x0001;

struct Case {
    y: YugenTx,
    inputs: Vec<SignInput>,
    own: Vec<OwnOutput>,
}

/// Two wallet coins (a P2PKH coin of m/.../0/0 and a post-quantum coin) paying AMOUNT + fee into
/// the pool, the rest back to the P2PKH change key m/.../1/0.
fn case(c: &SignerCore) -> Case {
    let pq = pq_key();
    let (a, b) = (900_000i64, 600_000i64);
    let change = a + b - AMOUNT - YUGEN_LEAF_FEE_ZAT;
    let y = YugenTx {
        vin: [[1u8; 32], [2u8; 32]]
            .iter()
            .enumerate()
            .map(|(k, t)| YIn {
                prev: *t,
                n: k as u32,
                script_sig: vec![],
                sequence: 0xffff_ffff,
            })
            .collect(),
        vout: vec![(change, p2pkh_of(c, 1, 0))],
        lock_time: 0,
        expiry: 140,
        transfer: transfer(-(AMOUNT + YUGEN_LEAF_FEE_ZAT), DEPOSIT_FLAGS),
        proof_a: vec![0xaa; 40],
        proof_b: vec![0xbb; 40],
    };
    let prev = |t: [u8; 32], n: u32, script: Vec<u8>, amount_zat: i64| Prevout {
        outpoint: format!("{}:{n}", yew_core::tx::txid_hex(&t)),
        script: hex::encode(script),
        amount_zat,
    };
    let inputs = vec![
        SignInput {
            prevout: prev([1u8; 32], 0, p2pkh_of(c, 0, 0), a),
            key: KeyRef::Bip32 { chain: 0, index: 0 },
            carrier_bundle: None,
        },
        SignInput {
            prevout: prev(
                [2u8; 32],
                1,
                yew_core::pq::pqpkh_script(&pq.id()).unwrap(),
                b,
            ),
            key: KeyRef::Pq {
                scheme: 1,
                index: 0,
            },
            carrier_bundle: None,
        },
    ];
    let own = vec![OwnOutput {
        n: 0,
        key: KeyRef::Bip32 { chain: 1, index: 0 },
        bond_locktime: None,
    }];
    Case { y, inputs, own }
}

/// The request for `k` as the wallet makes it (the preview computed from the bytes).
fn request(k: &Case, amount: i64) -> YugenDepositRequest {
    let raw = k.y.serialize();
    let (tx, _) = Transaction::parse(&raw).unwrap();
    let prevouts: Vec<Prevout> = k.inputs.iter().map(|i| i.prevout.clone()).collect();
    let signed: BTreeSet<u32> = (0..tx.vin.len() as u32).collect();
    let own: BTreeSet<u32> = k.own.iter().map(|o| o.n).collect();
    YugenDepositRequest {
        tx: hex::encode(raw),
        branch_id: BRANCH,
        inputs: k.inputs.clone(),
        own_outputs: k.own.clone(),
        amount_zat: amount,
        fee_zat: YUGEN_LEAF_FEE_ZAT,
        outflow_cap_zat: amount + YUGEN_LEAF_FEE_ZAT,
        preview: yewd_proto::preview::yugen_deposit(
            yewd_proto::preview::compute(Network::Regtest, &tx, &prevouts, &signed, &own),
            amount,
        ),
    }
}

fn ask(c: &SignerCore, r: YugenDepositRequest) -> Response {
    c.handle(&Envelope::new(Request::SignYugenDeposit(r)))
}

#[track_caller]
fn refused(r: Response) -> (String, String) {
    match r {
        Response::Refused(f) => (f.code, f.reason),
        Response::Signed(_) => panic!("expected a refusal, got a signature"),
        _ => panic!("expected a refusal"),
    }
}

#[test]
fn signs_a_deposit_over_p2pkh_and_post_quantum_coins() {
    let d = dir("ok");
    let c = core(&d);
    let k = case(&c);
    let r = request(&k, AMOUNT);
    assert_eq!(r.preview.fee_zat, YUGEN_LEAF_FEE_ZAT);
    assert_eq!(r.preview.outflow_zat, AMOUNT + YUGEN_LEAF_FEE_ZAT);
    let Response::Signed(s) = ask(&c, r) else {
        panic!("not signed")
    };
    let y = parse(&hex::decode(&s.tx).unwrap()).unwrap();
    // only the scriptSigs changed
    let mut unsigned = y.clone();
    for i in &mut unsigned.vin {
        i.script_sig.clear();
    }
    assert_eq!(unsigned, k.y);
    // input 0: an ECDSA signature over the ZIP-243 + hashYugen digest, by m/.../0/0
    let d0 = y.sighash(0, &p2pkh_of(&c, 0, 0), 900_000, BRANCH);
    assert_eq!(s.sighashes[0].as_deref(), Some(hex::encode(d0).as_str()));
    let ss = &y.vin[0].script_sig;
    let sig_len = ss[0] as usize;
    let der = &ss[1..sig_len];
    assert_eq!(ss[sig_len], 1, "SIGHASH_ALL");
    let pk = PublicKey::from_slice(&ss[sig_len + 2..]).unwrap();
    assert_eq!(pk.serialize(), c.bip32_pubkey(0, 0).unwrap());
    Signature::from_der(der)
        .unwrap()
        .verify(Message::from_digest(d0), &pk)
        .expect("the P2PKH signature verifies");
    // input 1: the post-quantum signature over its own digest
    let pq = pq_key();
    let d1 = y.sighash(
        1,
        &yew_core::pq::pqpkh_script(&pq.id()).unwrap(),
        600_000,
        BRANCH,
    );
    assert_eq!(s.sighashes[1].as_deref(), Some(hex::encode(d1).as_str()));
    let want =
        yew_core::pq::pqpkh_script_sig(&[pq.sign(&d1), vec![1]].concat(), pq.public_key()).unwrap();
    assert_eq!(y.vin[1].script_sig.len(), want.len());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn refuses_every_other_shape() {
    let d = dir("refuse");
    let c = core(&d);
    let base = case(&c);
    let gate = |k: &Case, amount: i64| match ask(&c, request(k, amount)) {
        Response::Refused(f) => (f.code, f.reason),
        _ => ("signed".to_string(), String::new()),
    };

    // another amount than the deposit carries
    assert_eq!(gate(&base, AMOUNT - 1).0, refuse::GATE);
    // another fee claimed
    let mut r = request(&base, AMOUNT);
    r.fee_zat += 1;
    assert_eq!(refused(ask(&c, r)).0, refuse::GATE);

    // SPEC-220: dust change left to the fee (inputs exceed change + deposit)
    let mut k = case(&c);
    k.y.vout.clear();
    k.own.clear();
    let (code, why) = gate(&k, AMOUNT);
    assert_eq!(code, refuse::GATE);
    assert!(why.contains("SPEC-220"), "{why}");
    // the fee routed into the change (ycash6 R-10: a deposit below the transfer fee, its
    // inputs balanced against a larger change): no positive amount reaches the recipient
    let mut k = case(&c);
    let vb_in = YUGEN_LEAF_FEE_ZAT - 1_000;
    k.y.vout[0].0 += AMOUNT + YUGEN_LEAF_FEE_ZAT - vb_in;
    k.y.transfer = transfer(-vb_in, DEPOSIT_FLAGS);
    for amount in [AMOUNT, -1_000, 0] {
        assert_eq!(gate(&k, amount).0, refuse::GATE);
    }

    // a foreign output (a payment, not change)
    let mut k = case(&c);
    k.y.vout[0].1 = yew_core::script::p2pkh_script(&[9u8; 20]);
    k.own.clear();
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    // an output claimed as own that is not the named key's
    let mut k = case(&c);
    k.own[0].key = KeyRef::Bip32 { chain: 1, index: 5 };
    assert_eq!(gate(&k, AMOUNT).0, refuse::KEY_MISMATCH);
    // a foreign input (not signed here)
    let mut k = case(&c);
    k.inputs[1].key = KeyRef::None;
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    // an input whose key does not own its script
    let mut k = case(&c);
    k.inputs[0].key = KeyRef::Bip32 { chain: 0, index: 1 };
    assert_eq!(gate(&k, AMOUNT).0, refuse::KEY_MISMATCH);
    // a prevout that is not the input's
    let mut k = case(&c);
    k.y.vin[0].n = 9;
    assert_eq!(gate(&k, AMOUNT).0, refuse::UNBOUND_INPUT);

    // a withdrawal, no LEAFFEE, a canary, fee class 1
    for t in [
        transfer(AMOUNT + YUGEN_LEAF_FEE_ZAT, DEPOSIT_FLAGS),
        transfer(-(AMOUNT + YUGEN_LEAF_FEE_ZAT), DEPOSIT_FLAGS & !0x0040),
        transfer(-(AMOUNT + YUGEN_LEAF_FEE_ZAT), DEPOSIT_FLAGS | 0x0020),
        {
            let mut t = transfer(-(AMOUNT + YUGEN_LEAF_FEE_ZAT), DEPOSIT_FLAGS);
            t[0] = 1;
            t
        },
    ] {
        let mut k = case(&c);
        k.y.transfer = t;
        assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    }

    // an input already signed; a transaction without proofs; a Sapling transaction
    let mut k = case(&c);
    k.y.vin[0].script_sig = vec![0x51];
    assert_eq!(gate(&k, AMOUNT).0, refuse::MALFORMED);
    let mut k = case(&c);
    k.y.proof_a.clear();
    assert_eq!(gate(&k, AMOUNT).0, refuse::MALFORMED);
    let mut r = request(&base, AMOUNT);
    let mut raw = hex::decode(&r.tx).unwrap();
    raw[4..8].copy_from_slice(&yew_core::params::SAPLING_VERSION_GROUP_ID.to_le_bytes());
    r.tx = hex::encode(raw);
    assert_eq!(refused(ask(&c, r)).0, refuse::MALFORMED);

    // the preview mutated; the outflow above the cap
    let mut r = request(&base, AMOUNT);
    r.preview.fee_zat = 0;
    assert_eq!(refused(ask(&c, r)).0, refuse::PREVIEW_MISMATCH);
    let mut r = request(&base, AMOUNT);
    r.preview.outputs[0].amount_zat -= 1;
    assert_eq!(refused(ask(&c, r)).0, refuse::PREVIEW_MISMATCH);
    let mut r = request(&base, AMOUNT);
    r.outflow_cap_zat -= 1;
    assert_eq!(refused(ask(&c, r)).0, refuse::OUTFLOW);
    let _ = std::fs::remove_dir_all(&d);
}
