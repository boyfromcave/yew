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
        bonsai_usable: true,
        bonsai_chain: Vec::new(),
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

/// The wallet's Bonsai key `index` and its `TX_PQPKH` script.
fn bonsai(index: u32) -> (yew_core::bonsai::BonsaiKey, Vec<u8>) {
    let root = PqSeedRoot::from_seed(&keys::seed_from_mnemonic(PHRASE, "").unwrap());
    let k = yew_core::bonsai::BonsaiKey::derive(&root, index);
    let s = yew_core::pq::pqpkh_script(&k.id()).unwrap();
    (k, s)
}

/// `n` coins of 2 YEC at the wallet's Bonsai key 0, paid to a foreign script and change to the key.
fn bonsai_payment(n: u8, salt: u8) -> (Transaction, Vec<SignInput>, Vec<OwnOutput>) {
    let (_, script) = bonsai(0);
    let key = KeyRef::Pq {
        scheme: yew_core::pq::SCHEME_BONSAI,
        index: 0,
    };
    bonsai_payment_of(key, script, n, salt)
}

/// As [`bonsai_payment`], for the key `key` with the `TX_PQPKH` script `script`.
fn bonsai_payment_of(
    key: KeyRef,
    script: Vec<u8>,
    n: u8,
    salt: u8,
) -> (Transaction, Vec<SignInput>, Vec<OwnOutput>) {
    let mut tx = Transaction::new_v4();
    let mut inputs = Vec::new();
    for i in 1..=n {
        let o = OutPoint {
            txid: [salt; 32],
            n: u32::from(i),
        };
        tx.vin.push(TxIn::new(o));
        inputs.push(SignInput {
            prevout: Prevout {
                outpoint: opstr(&o),
                script: hex::encode(&script),
                amount_zat: 200_000_000,
            },
            key,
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
        key,
        bond_locktime: None,
    }];
    (tx, inputs, own)
}

fn bonsai_used(d: &std::path::Path) -> u64 {
    let store = yew_core::store::Store::open(&d.join("bonsai.sqlite").to_string_lossy()).unwrap();
    store
        .pq_sig_counter(&bonsai(0).0.id())
        .unwrap()
        .unwrap()
        .used
}

/// CL-18 step 3: a Bonsai input is signed alone (never shared), each signature counted on disk in
/// yew-core's counter before it is made, and no count is used twice, across a restart of the signer.
#[test]
fn bonsai_signatures_are_counted_and_never_reuse_a_count_across_restart() {
    let d = dir("bonsai-counter");
    let (key, script) = bonsai(0);
    let c = core(&d);
    let (tx, inputs, own) = bonsai_payment(2, 0x41);
    let signed = signed_tx(ask(&c, request(&tx, inputs, own, false)));
    for (i, input) in signed.vin.iter().enumerate() {
        let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&input.script_sig).unwrap();
        assert_eq!(pk, key.public_key().to_vec());
        let (hash_type, sig) = sig.split_last().unwrap();
        assert_eq!(u32::from(*hash_type), yew_core::params::SIGHASH_ALL);
        let digest = signed
            .sighash(
                i,
                &script,
                200_000_000,
                yew_core::params::SIGHASH_ALL,
                BRANCH,
            )
            .unwrap();
        assert_eq!(yew_core::bonsai::verify(&pk, sig, &digest), Ok(true));
    }
    let start = yew_core::wallet::BONSAI_RESTORE_MARGIN;
    assert_eq!(bonsai_used(&d), start + 2);
    drop(c);
    // a new signer process over the same directory continues the count
    let c = core(&d);
    let (tx, inputs, own) = bonsai_payment(1, 0x42);
    signed_tx(ask(&c, request(&tx, inputs, own, false)));
    assert_eq!(bonsai_used(&d), start + 3);
    // a shared group of Bonsai coins (lead architect's ruling, 2026-12-26): one counted signature
    // on the leader, the member empty, the whole transaction verifies
    let (tx, inputs, own) = bonsai_payment(2, 0x43);
    let spent: Vec<TxOut> = inputs
        .iter()
        .map(|i| TxOut {
            value: i.prevout.amount_zat,
            script_pubkey: hex::decode(&i.prevout.script).unwrap(),
        })
        .collect();
    let shared = signed_tx(ask(&c, request(&tx, inputs, own, true)));
    assert!(shared.vin[1].script_sig.is_empty());
    let roles = pq_shared::compute(&shared, &spent).unwrap().unwrap();
    assert_eq!(roles.roles[0], PqShareRole::Leader);
    assert!(roles.is_member(1));
    let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&shared.vin[0].script_sig).unwrap();
    let (hash_type, sig) = sig.split_last().unwrap();
    assert_eq!(*hash_type, pq_shared::SIGHASH_PQ_SHARED);
    let digest = pq_shared::digest(&shared, &roles, &script, BRANCH).unwrap();
    assert_eq!(yew_core::bonsai::verify(&pk, sig, &digest), Ok(true));
    assert_eq!(bonsai_used(&d), start + 4);
    // a refusal before signing uses no count: a foreign output amount (preview mismatch)
    let (tx, inputs, own) = bonsai_payment(1, 0x44);
    let mut r = request(&tx, inputs, own, false);
    r.preview.fee_zat += 1;
    refused(ask(&c, r));
    assert_eq!(bonsai_used(&d), start + 4);
    // mainnet has no Bonsai key
    let m = SignerCore::open(
        Keystore::from_mnemonic(Network::Mainnet, PHRASE),
        &dir("bonsai-main"),
    )
    .unwrap();
    let (tx, inputs, own) = bonsai_payment(1, 0x45);
    let mut r = request(&tx, inputs, own, false);
    r.preview = yewd_proto::preview::compute(
        Network::Mainnet,
        &tx,
        &[r.inputs[0].prevout.clone()],
        &BTreeSet::from([0]),
        &BTreeSet::from([1]),
    );
    assert_eq!(refused(ask(&m, r)).0, refuse::KEY_MISMATCH);
}

/// beta7, ycash6's Bonsai key format: an imported key (`3:<mode>:<index>:<seed>`, ycash6
/// `src/pqkey.cpp:188`, with a dump's `pqsigcount=`) is counted from above the line's count plus
/// the restore margin, never below; its count continues across a restart of the signer; the dump
/// writes ycash6's `pqbonsai=` line (`src/wallet/pqbonsai.cpp:387`) with the current count, and a
/// fresh signer importing that line resumes above it. The old `3:<seed>` form is refused.
#[test]
fn an_imported_bonsai_key_is_counted_and_dumped() {
    let d = dir("bonsai-imported");
    let seed = [0x5au8; yew_core::bonsai::SEED_SIZE];
    let key = yew_core::bonsai::BonsaiKey::from_seed(&seed, yew_core::bonsai::BonsaiMode::Regular);
    let script = yew_core::pq::pqpkh_script(&key.id()).unwrap();
    let used = |d: &std::path::Path| {
        let store =
            yew_core::store::Store::open(&d.join("bonsai.sqlite").to_string_lossy()).unwrap();
        store.pq_sig_counter(&key.id()).unwrap().unwrap().used
    };
    let margin = yew_core::wallet::BONSAI_RESTORE_MARGIN;
    let given = 300_000u64;
    let c = core(&d);
    let req = |sigcount| yewd_proto::PqImportRequest {
        scheme: yew_core::pq::SCHEME_BONSAI,
        index: None,
        seed: hex::encode(seed),
        mode: 0,
        sigcount,
    };
    // the old "3:<seed>" form (no mode, no count) through a dump line is refused
    assert!(c
        .import_pq(&yewd_proto::PqImportRequest {
            seed: hex::encode([0x5au8; 48]),
            ..req(None)
        })
        .is_err());
    let q = c.import_pq(&req(Some(given))).unwrap();
    assert!(q.added && !q.own);
    assert_eq!(q.index, yewd_proto::IMPORTED_PQ_BASE);
    assert_eq!(q.pk, hex::encode(key.public_key()));
    assert_eq!(used(&d), given + margin, "started above the line's count");
    // a second import with a lower count never lowers it
    c.import_pq(&req(Some(1))).unwrap();
    assert_eq!(used(&d), given + margin);
    let kref = KeyRef::Pq {
        scheme: yew_core::pq::SCHEME_BONSAI,
        index: q.index,
    };
    let (tx, inputs, own) = bonsai_payment_of(kref, script.clone(), 1, 0x61);
    let signed = signed_tx(ask(&c, request(&tx, inputs, own, false)));
    let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&signed.vin[0].script_sig).unwrap();
    assert_eq!(pk, key.public_key().to_vec());
    let (_, sig) = sig.split_last().unwrap();
    let digest = signed
        .sighash(
            0,
            &script,
            200_000_000,
            yew_core::params::SIGHASH_ALL,
            BRANCH,
        )
        .unwrap();
    assert_eq!(yew_core::bonsai::verify(&pk, sig, &digest), Ok(true));
    assert_eq!(used(&d), given + margin + 1);
    drop(c);
    // a restart: the imported key is still held and its count continues
    let c = core(&d);
    let (tx, inputs, own) = bonsai_payment_of(kref, script.clone(), 2, 0x62);
    signed_tx(ask(&c, request(&tx, inputs, own, false)));
    let now = given + margin + 3;
    assert_eq!(used(&d), now);
    // the dump writes ycash6's line with the current count
    let path = d.join("dump.txt");
    c.dump(&yewd_proto::DumpRequest {
        path: path.display().to_string(),
        lines: vec![yewd_proto::DumpLine::PqBonsai {
            index: q.index,
            time: "2026-12-26T00:00:00Z".into(),
            comment: format!("# owner=03{}", hex::encode(key.id().hash)),
        }],
        passphrase: None,
    })
    .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        text,
        format!(
            "pqbonsai=3:0:-1:{} 2026-12-26T00:00:00Z pqsigcount={now}:0 # owner=03{}\n",
            hex::encode(seed),
            hex::encode(key.id().hash)
        )
    );
    // a fresh signer reads it back and resumes above the dumped count
    let d2 = dir("bonsai-imported-2");
    let c2 = core(&d2);
    let back = c2
        .import_dump(&yewd_proto::ImportDumpRequest {
            path: path.display().to_string(),
            zkeys: false,
            members: None,
        })
        .unwrap();
    assert_eq!(back.pq.len(), 1, "{text}");
    assert_eq!(back.pq[0].pk, q.pk);
    // above the dumped count by the margin, at most the key's limit (never below it)
    let limit = yew_core::bonsai::BonsaiMode::Regular.signature_limit();
    assert_eq!(used(&d2), (now + margin).min(limit));
    assert!(used(&d2) > now);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

/// A dump line ycashd writes (ycash6 `PQBonsaiDumpLine`, src/wallet/pqbonsai.cpp:387, key text by
/// `EncodePQBonsaiKeyText`, src/pqkey.cpp:173: mode 0, index -1, the seed in lower-case hex) is
/// imported by `importwallet` with its count; a `pqseed=3:` line (the old form) is refused.
#[test]
fn a_ycashd_bonsai_dump_line_is_imported_with_its_count() {
    let d = dir("bonsai-ycashd-line");
    let seed = [0x3du8; yew_core::bonsai::SEED_SIZE];
    let key = yew_core::bonsai::BonsaiKey::from_seed(&seed, yew_core::bonsai::BonsaiMode::Regular);
    let owner = format!("03{}", hex::encode(key.id().hash));
    let line = format!(
        "pqbonsai=3:0:-1:{} 2026-12-20T10:00:00Z pqsigcount=4096:0 # owner={owner}\n",
        hex::encode(seed)
    );
    let path = d.join("ycashd-dump.txt");
    std::fs::write(&path, line).unwrap();
    let c = core(&d);
    // the old form is not a Bonsai line: refused
    let old = d.join("old-dump.txt");
    std::fs::write(
        &old,
        format!("pqseed=3:4294967295:{} 0\n", hex::encode([0x3eu8; 60])),
    )
    .unwrap();
    assert!(c
        .import_dump(&yewd_proto::ImportDumpRequest {
            path: old.display().to_string(),
            zkeys: false,
            members: None,
        })
        .is_err());
    let back = c
        .import_dump(&yewd_proto::ImportDumpRequest {
            path: path.display().to_string(),
            zkeys: false,
            members: None,
        })
        .unwrap();
    assert_eq!(back.pq.len(), 1);
    assert_eq!(back.pq[0].pk, hex::encode(key.public_key()));
    let store = yew_core::store::Store::open(&d.join("bonsai.sqlite").to_string_lossy()).unwrap();
    assert_eq!(
        store.pq_sig_counter(&key.id()).unwrap().unwrap().used,
        4096 + yew_core::wallet::BONSAI_RESTORE_MARGIN
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Review of #96: below `pqfeatures.bonsai.useheight` (`bonsai_usable` false) a Bonsai input is
/// refused before its count is reserved, so the count is unchanged; at the use height it signs.
#[test]
fn bonsai_below_the_use_height_is_refused_and_uses_no_count() {
    let d = dir("bonsai-useheight");
    let c = core(&d);
    let (tx, inputs, own) = bonsai_payment(1, 0x71);
    signed_tx(ask(&c, request(&tx, inputs, own, false)));
    let before = bonsai_used(&d);
    let (tx, inputs, own) = bonsai_payment(1, 0x72);
    let mut r = request(&tx, inputs, own, false);
    r.bonsai_usable = false;
    let (code, reason) = refused(ask(&c, r.clone()));
    assert_eq!(code, refuse::GATE, "{reason}");
    assert!(reason.starts_with("pqbonsai-not-active"), "{reason}");
    assert_eq!(bonsai_used(&d), before, "a refusal uses no count");
    r.bonsai_usable = true;
    signed_tx(ask(&c, r));
    assert_eq!(bonsai_used(&d), before + 1);
    let _ = std::fs::remove_dir_all(&d);
}
