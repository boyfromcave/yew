// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Beta7 CL-18 step 1: the signer's group request (`SignRequest.share_pq`, SS §2). The signer
//! forms the groups again from the prevouts, signs each with one signature (the leader's, marked
//! `SIGHASH_PQ_SHARED`), leaves the members' scriptSigs empty, and refuses a group with a foreign
//! input, a prevout that differs from the preview, and a path other than a YEC payment.

use std::collections::BTreeSet;
use std::path::PathBuf;

use yew_core::keys;
use yew_core::params::Network;
use yew_core::pq::{PqKey, PqSeedRoot, SCHEME_FN_DSA_512};
use yew_core::pq_shared::{self, PqShareRole, MEMBER_INPUT_SIZE};
use yew_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use yewd_proto::{
    refuse, Envelope, GatePath, KeyRef, OwnOutput, Prevout, Request, Response, SignInput,
    SignRequest,
};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BRANCH: u32 = 0x6d5b_7a31;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-signer-shared-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn core(d: &std::path::Path) -> SignerCore {
    SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), d).unwrap()
}

/// The wallet's Falcon key `index` and its `TX_PQPKH` script.
fn falcon(index: u32) -> (PqKey, Vec<u8>) {
    let root = PqSeedRoot::from_seed(&keys::seed_from_mnemonic(PHRASE, "").unwrap());
    let k = PqKey::from_seed(SCHEME_FN_DSA_512, &root.derive(SCHEME_FN_DSA_512, index)).unwrap();
    let s = yew_core::pq::pqpkh_script(&k.id()).unwrap();
    (k, s)
}

fn op(n: u8) -> OutPoint {
    OutPoint {
        txid: [n; 32],
        n: u32::from(n),
    }
}

fn opstr(o: &OutPoint) -> String {
    format!("{}:{}", yew_core::tx::txid_hex(&o.txid), o.n)
}

/// `n` coins of 2 YEC at the wallet's Falcon key 0, paid to a foreign script and change to the key.
fn payment(n: u8) -> (Transaction, Vec<SignInput>, Vec<OwnOutput>) {
    let (_, script) = falcon(0);
    let mut tx = Transaction::new_v4();
    let mut inputs = Vec::new();
    for i in 1..=n {
        tx.vin.push(TxIn::new(op(i)));
        inputs.push(SignInput {
            prevout: Prevout {
                outpoint: opstr(&op(i)),
                script: hex::encode(&script),
                amount_zat: 200_000_000,
            },
            key: KeyRef::Pq {
                scheme: SCHEME_FN_DSA_512,
                index: 0,
            },
            carrier_bundle: None,
        });
    }
    tx.vout.push(TxOut {
        value: 100_000_000,
        script_pubkey: yew_core::script::p2pkh_script(&[9u8; 20]),
    });
    tx.vout.push(TxOut {
        value: i64::from(n) * 200_000_000 - 100_000_000 - 100_000,
        script_pubkey: script,
    });
    let own = vec![OwnOutput {
        n: 1,
        key: KeyRef::Pq {
            scheme: SCHEME_FN_DSA_512,
            index: 0,
        },
        bond_locktime: None,
    }];
    (tx, inputs, own)
}

fn request(
    tx: &Transaction,
    inputs: Vec<SignInput>,
    own: Vec<OwnOutput>,
    share: bool,
) -> SignRequest {
    let prev: Vec<Prevout> = inputs.iter().map(|i| i.prevout.clone()).collect();
    let signed: BTreeSet<u32> = inputs
        .iter()
        .enumerate()
        .filter(|(_, i)| i.key != KeyRef::None)
        .map(|(n, _)| n as u32)
        .collect();
    let mine: BTreeSet<u32> = own.iter().map(|o| o.n).collect();
    SignRequest {
        tx: hex::encode(tx.serialize().unwrap()),
        branch_id: BRANCH,
        preview: yewd_proto::preview::compute(Network::Regtest, tx, &prev, &signed, &mine),
        inputs,
        own_outputs: own,
        gate_path: GatePath::Yec,
        outflow_cap_zat: i64::MAX,
        sapling: None,
        share_pq: share,
    }
}

fn ask(c: &SignerCore, r: SignRequest) -> Response {
    c.handle(&Envelope::new(Request::Sign(r)))
}

fn refused(r: Response) -> (String, String) {
    match r {
        Response::Refused(x) => (x.code, x.reason),
        other => panic!("not refused: {other:?}"),
    }
}

fn signed_tx(r: Response) -> Transaction {
    let Response::Signed(s) = r else {
        panic!("not signed: {r:?}")
    };
    Transaction::parse(&hex::decode(&s.tx).unwrap()).unwrap().0
}

fn spent(inputs: &[SignInput]) -> Vec<TxOut> {
    inputs
        .iter()
        .map(|i| TxOut {
            value: i.prevout.amount_zat,
            script_pubkey: hex::decode(&i.prevout.script).unwrap(),
        })
        .collect()
}

#[test]
fn ten_coins_of_one_address_carry_one_signature() {
    let d = dir("ten");
    let c = core(&d);
    let (tx, inputs, own) = payment(10);
    let one_by_one = signed_tx(ask(&c, request(&tx, inputs.clone(), own.clone(), false)));
    assert!(
        one_by_one.vin.iter().all(|i| !i.script_sig.is_empty()),
        "unshared: each input signed"
    );
    let shared = signed_tx(ask(&c, request(&tx, inputs.clone(), own, true)));
    assert!(!shared.vin[0].script_sig.is_empty());
    assert!(
        shared.vin[1..].iter().all(|i| i.script_sig.is_empty()),
        "members carry no scriptSig"
    );
    let spent = spent(&inputs);
    let data = pq_shared::compute(&shared, &spent).unwrap().unwrap();
    assert_eq!(data.roles[0], PqShareRole::Leader);
    assert!((1..10).all(|i| data.is_member(i)));
    pq_shared::verify(&shared, &spent, BRANCH).unwrap();
    // the size: one full input and nine of MEMBER_INPUT_SIZE, the rest unchanged
    let full_input = one_by_one.serialize().unwrap().len() - shared.serialize().unwrap().len();
    let per_input = (one_by_one.vin[1].script_sig.len() + 41 + 2) - MEMBER_INPUT_SIZE;
    assert!(
        full_input >= 9 * (per_input - 2) && full_input <= 9 * per_input,
        "{full_input} {per_input}"
    );
    // a changed amount, output or sequence breaks the leader's signature
    let mut moved = shared.clone();
    moved.vout[0].value += 1;
    assert!(pq_shared::verify(&moved, &spent, BRANCH).is_err());
    let mut seq = shared.clone();
    seq.vin[3].sequence ^= 1;
    assert!(pq_shared::verify(&seq, &spent, BRANCH).is_err());
    let mut other = spent.clone();
    other[4].value += 1;
    assert!(pq_shared::verify(&shared, &other, BRANCH).is_err());
}

#[test]
fn a_group_with_a_foreign_input_is_refused() {
    let d = dir("foreign");
    let c = core(&d);
    let (tx, mut inputs, own) = payment(3);
    // the second coin of the address is not named as this wallet's: the caller would have the
    // signer sign a group that includes an input it does not sign
    inputs[1].key = KeyRef::None;
    let (code, why) = refused(ask(&c, request(&tx, inputs, own, true)));
    assert_eq!(code, refuse::FOREIGN_INPUT, "{why}");
}

#[test]
fn a_prevout_that_differs_from_the_preview_is_refused() {
    let d = dir("preview");
    let c = core(&d);
    let (tx, inputs, own) = payment(3);
    let mut r = request(&tx, inputs, own, true);
    // the caller grouped and previewed one amount, the request binds another
    r.inputs[2].prevout.amount_zat += 1;
    let (code, why) = refused(ask(&c, r));
    assert_eq!(code, refuse::PREVIEW_MISMATCH, "{why}");
}

#[test]
fn only_a_yec_payment_shares() {
    let d = dir("gate");
    let c = core(&d);
    let (tx, inputs, own) = payment(2);
    let mut r = request(&tx, inputs, own, true);
    r.gate_path = GatePath::Vault;
    assert_eq!(refused(ask(&c, r)).0, refuse::GATE);
}

#[test]
fn a_request_with_no_group_is_refused_and_a_lone_coin_is_unchanged() {
    let d = dir("lone");
    let c = core(&d);
    let (tx, inputs, own) = payment(1);
    assert_eq!(
        refused(ask(&c, request(&tx, inputs.clone(), own.clone(), true))).0,
        refuse::MALFORMED
    );
    let t = signed_tx(ask(&c, request(&tx, inputs, own, false)));
    assert!(!t.vin[0].script_sig.is_empty());
}

#[test]
fn two_addresses_make_two_groups_and_a_p2pkh_input_signs_alone() {
    let d = dir("two");
    let c = core(&d);
    let (tx0, mut inputs, own) = payment(2);
    let mut tx = tx0.clone();
    let (_, s1) = falcon(1);
    for n in [7u8, 8] {
        tx.vin.push(TxIn::new(op(n)));
        inputs.push(SignInput {
            prevout: Prevout {
                outpoint: opstr(&op(n)),
                script: hex::encode(&s1),
                amount_zat: 200_000_000,
            },
            key: KeyRef::Pq {
                scheme: SCHEME_FN_DSA_512,
                index: 1,
            },
            carrier_bundle: None,
        });
    }
    let pk = c.bip32_pubkey(0, 0).unwrap();
    tx.vin.push(TxIn::new(op(9)));
    inputs.push(SignInput {
        prevout: Prevout {
            outpoint: opstr(&op(9)),
            script: hex::encode(yew_core::script::p2pkh_script(&keys::hash160(&pk))),
            amount_zat: 200_000_000,
        },
        key: KeyRef::Bip32 { chain: 0, index: 0 },
        carrier_bundle: None,
    });
    tx.vout[1].value += 5 * 200_000_000 - 2 * 200_000_000;
    let t = signed_tx(ask(&c, request(&tx, inputs.clone(), own, true)));
    let spent = spent(&inputs);
    let data = pq_shared::compute(&t, &spent).unwrap().unwrap();
    assert_eq!(
        data.roles,
        vec![
            PqShareRole::Leader,
            PqShareRole::Member,
            PqShareRole::Leader,
            PqShareRole::Member,
            PqShareRole::None
        ]
    );
    for i in [0, 2] {
        pq_shared::verify_leader(&t, &data, i, &spent[i].script_pubkey, BRANCH).unwrap();
    }
    assert!(!t.vin[4].script_sig.is_empty());
}
