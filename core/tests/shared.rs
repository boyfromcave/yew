// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Shared post-quantum signatures (`yew_core::pq_shared`) against the node's vectors
//! (`pq_shared_vectors.json`, `pq_combined_vectors.json`), and what the local check refuses. The
//! sends that use them are tested in `build::pq_send`.

use serde_json::Value;
use yew_core::keys::unhex;
use yew_core::params::{SAPLING_VERSION_GROUP_ID, VAULT_BRANCH_ID, YUGEN_VERSION_GROUP_ID};
use yew_core::pq::{self, PqError, PqKey};
use yew_core::pq_shared::{self, PqShareRole, PqSharedData, SIGHASH_PQ_SHARED};
use yew_core::script;
use yew_core::tx::{blake2b_256, OutPoint, Transaction, TxError, TxIn, TxOut};

fn load(file: &str) -> Value {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key].as_array().unwrap()
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    unhex(v[key].as_str().unwrap()).unwrap()
}

fn branch(v: &Value) -> u32 {
    u32::from_str_radix(v["branchId"].as_str().unwrap(), 16).unwrap()
}

fn spent_of(v: &Value) -> Vec<TxOut> {
    rows(v, "spent")
        .iter()
        .map(|o| TxOut {
            value: o["value"].as_i64().unwrap(),
            script_pubkey: bytes(o, "script"),
        })
        .collect()
}

/// A Yugen transaction with Sapling parts, which no chain accepts and the parser refuses: read as
/// a Sapling one, then its Yugen transfer.
fn parse_yugen_with_sapling(raw: &[u8]) -> Transaction {
    assert!(Transaction::parse(raw).is_err());
    let mut b = raw.to_vec();
    b[4..8].copy_from_slice(&SAPLING_VERSION_GROUP_ID.to_le_bytes());
    let (mut tx, _, used) = Transaction::parse_prefix(&b).unwrap();
    // its length is 253 or more: a marker and two bytes
    assert_eq!(b[used], 253);
    let n = usize::from(u16::from_le_bytes([b[used + 1], b[used + 2]]));
    tx.version_group_id = YUGEN_VERSION_GROUP_ID;
    tx.shielded.yugen = true;
    tx.shielded.hashes.yugen = blake2b_256(b"ZcashYugenTxHash", &b[used + 3..used + 3 + n]);
    tx
}

/// Every message of the node's file, byte for byte, with the hash of the spent coins.
#[test]
fn digest_vectors() {
    let v = load("pq_shared_vectors.json");
    assert_eq!(rows(&v, "digests").len(), 15);
    let mut by_hand = 0;
    for d in rows(&v, "digests") {
        let name = d["name"].as_str().unwrap();
        let raw = bytes(d, "tx");
        let tx = match Transaction::parse(&raw) {
            Ok((tx, _)) => tx,
            Err(_) => {
                by_hand += 1;
                assert_eq!(name, "Yugen version group with Sapling");
                parse_yugen_with_sapling(&raw)
            }
        };
        let shared = pq_shared::compute(&tx, &spent_of(d)).unwrap().expect(name);
        assert_eq!(
            shared.hash_spent_coins.to_vec(),
            bytes(d, "hashSpentCoins"),
            "{name}"
        );
        let got = pq_shared::digest(&tx, &shared, &bytes(d, "groupScript"), branch(d)).unwrap();
        assert_eq!(got.to_vec(), bytes(d, "digest"), "{name}");
    }
    assert_eq!(by_hand, 1);
}

/// The roles of every case of both files, and the verdict on every leader and on every empty
/// post-quantum input. Bonsai leaders are left out: this build cannot check scheme 3.
#[test]
fn case_vectors() {
    // (leaders that hold, leaders refused, members, empty inputs refused)
    for (file, count, want) in [
        ("pq_shared_vectors.json", 207, SHARED_COUNTS),
        ("pq_combined_vectors.json", 124, COMBINED_COUNTS),
    ] {
        let v = load(file);
        assert_eq!(rows(&v, "cases").len(), count);
        let mut seen = [0; 4];
        for c in rows(&v, "cases") {
            let name = c["name"].as_str().unwrap();
            let (tx, _) = Transaction::parse(&bytes(c, "tx")).unwrap();
            let spent = spent_of(c);
            let shared = pq_shared::compute(&tx, &spent).unwrap();
            let roles = match &shared {
                Some(s) => s.roles.clone(),
                None => vec![PqShareRole::None; tx.vin.len()],
            };
            let flags: Vec<&str> = rows(c, "flags")
                .iter()
                .map(|f| f.as_str().unwrap())
                .collect();
            for (i, role) in rows(c, "roles").iter().enumerate() {
                let want = match role.as_str().unwrap() {
                    "LEADER" => PqShareRole::Leader,
                    "MEMBER" => PqShareRole::Member,
                    _ => PqShareRole::None,
                };
                assert_eq!(roles[i], want, "{name}: input {i}");
                let coin = pq::pq_coin_of(&spent[i].script_pubkey);
                let node_accepts = c["inputs"][i] == "";
                match want {
                    PqShareRole::Leader if coin.unwrap().scheme != pq::SCHEME_BONSAI => {
                        // one leader at a time: the other groups' inputs have no say in it
                        let alone = PqSharedData {
                            roles: roles.clone(),
                            ..shared.clone().unwrap()
                        };
                        let ours = leader_holds(&tx, &alone, i, &spent[i].script_pubkey, branch(c));
                        // without the flag the node knows no post-quantum signature at all
                        if flags.contains(&"PQ")
                            && (coin.unwrap().scheme == 1 || flags.contains(&"PQ_FALCON"))
                        {
                            let node = node_accepts && !name.ends_with(EXTRA_PUSH);
                            assert_eq!(ours, node, "{name}: leader {i}");
                        }
                        seen[usize::from(!ours)] += 1;
                    }
                    PqShareRole::Member => seen[2] += 1,
                    PqShareRole::None if tx.vin[i].script_sig.is_empty() && coin.is_some() => {
                        if flags.contains(&"PQ") {
                            assert!(!node_accepts, "{name}: input {i}");
                        }
                        assert!(tx.check_shared_script_sig_sizes(&spent).is_err(), "{name}");
                        assert!(pq_shared::verify(&tx, &spent, branch(c)).is_err(), "{name}");
                        seen[3] += 1;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(seen, want, "{file}");
    }
}

/// The one case the node accepts and this check does not: the wallet writes no such scriptSig.
const EXTRA_PUSH: &str = "leader with an extra push";

const SHARED_COUNTS: [i32; 4] = [81, 78, 182, 30];
const COMBINED_COUNTS: [i32; 4] = [56, 35, 205, 10];

/// The node's check of a leader (`CheckPQSig`), written here from its parts.
fn leader_holds(tx: &Transaction, s: &PqSharedData, i: usize, spk: &[u8], branch: u32) -> bool {
    let id = pq::pq_coin_of(spk).unwrap();
    let Some((sig, pk)) = pq::parse_pqpkh_script_sig(&tx.vin[i].script_sig) else {
        return false;
    };
    let msg = pq_shared::digest(tx, s, spk, branch).unwrap();
    pq::PqKeyId::of(id.scheme, &pk) == id
        && sig.last() == Some(&SIGHASH_PQ_SHARED)
        && pq::verify(id.scheme, &pk, &sig[..sig.len() - 1], &msg)
}

/// The wallet's own check gives the node's verdict on every transaction of one or more groups and
/// nothing else, without Bonsai.
#[test]
fn verify_agrees_with_the_node() {
    let (mut good, mut bad) = (0, 0);
    for file in ["pq_shared_vectors.json", "pq_combined_vectors.json"] {
        let v = load(file);
        for c in rows(&v, "cases") {
            let spent = spent_of(c);
            let plain = |o: &TxOut| {
                pq::pq_coin_of(&o.script_pubkey).is_some_and(|id| id.scheme != pq::SCHEME_BONSAI)
            };
            let flags = c["flags"].to_string();
            if !spent.iter().all(plain)
                || !rows(c, "roles").iter().all(|r| r != "NONE")
                || !flags.contains("\"PQ_FALCON\"")
                || !flags.contains("\"PQ\"")
                || c["reasonClass"] == "transaction"
            {
                continue;
            }
            let (tx, _) = Transaction::parse(&bytes(c, "tx")).unwrap();
            let ours = pq_shared::verify(&tx, &spent, branch(c));
            let name = c["name"].as_str().unwrap();
            let node = c["valid"] == true && !name.ends_with(EXTRA_PUSH);
            assert_eq!(ours.is_ok(), node, "{name}: {ours:?}");
            if ours.is_ok() {
                good += 1;
            } else {
                bad += 1;
            }
        }
    }
    assert!(good > 20 && bad > 40, "{good} {bad}");
}

const KEY_SEED: [u8; 48] = [7; 48];

/// `n` coins of one address, one other output, unsigned.
fn unsigned(key: &PqKey, n: u32) -> (Transaction, Vec<TxOut>) {
    let mut tx = Transaction::new_v4();
    tx.expiry_height = 500;
    let mut spent = Vec::new();
    for i in 0..n {
        tx.vin.push(TxIn::new(OutPoint {
            txid: [9; 32],
            n: i,
        }));
        spent.push(TxOut {
            value: 1_000_000 + i64::from(i),
            script_pubkey: pq::pqpkh_script(&key.id()).unwrap(),
        });
    }
    tx.vout.push(TxOut {
        value: 1_500_000,
        script_pubkey: script::p2pkh_script(&[0x22; 20]),
    });
    (tx, spent)
}

/// Two node rules of `ComputePQShared` the vector files have no case for: a spent coin the node
/// does not know (it writes the null output, value -1) leaves no input with a role, whichever
/// input it is; and only the Sapling and Yugen version groups can share.
#[test]
fn an_unknown_coin_or_another_version_group_has_no_group() {
    let key = PqKey::from_seed(pq::SCHEME_FN_DSA_512, &KEY_SEED).unwrap();
    let (mut tx, mut spent) = unsigned(&key, 3);
    pq_shared::sign_group(&mut tx, &spent, &key, VAULT_BRANCH_ID).unwrap();
    // a P2PKH input beside the group, signed
    tx.vin.push(TxIn::new(OutPoint {
        txid: [8; 32],
        n: 0,
    }));
    tx.vin[3].script_sig = vec![0x51];
    spent.push(TxOut {
        value: 5_000,
        script_pubkey: script::p2pkh_script(&[0x33; 20]),
    });
    let roles =
        |tx: &Transaction, spent: &[TxOut]| pq_shared::compute(tx, spent).unwrap().map(|s| s.roles);
    use PqShareRole::{Leader, Member};
    let group = Some(vec![Leader, Member, Member, PqShareRole::None]);
    assert_eq!(roles(&tx, &spent), group);
    // an unknown coin: of a member, of the leader, of the input outside the group
    for i in 0..4 {
        let mut unknown = spent.clone();
        unknown[i] = TxOut {
            value: -1,
            script_pubkey: Vec::new(),
        };
        assert_eq!(roles(&tx, &unknown), None, "coin {i} unknown");
        // the value alone says so: the script may still be there
        let mut null_value = spent.clone();
        null_value[i].value = -1;
        assert_eq!(roles(&tx, &null_value), None, "coin {i} with value -1");
    }
    // a coin of value 0 is a coin
    let mut zero = spent.clone();
    zero[3].value = 0;
    assert_eq!(roles(&tx, &zero), group);
    // the version group
    assert_eq!(tx.version_group_id, SAPLING_VERSION_GROUP_ID);
    let mut yugen = tx.clone();
    yugen.version_group_id = YUGEN_VERSION_GROUP_ID;
    assert_eq!(roles(&yugen, &spent), group);
    for other in [0, 0x03C4_8270, SAPLING_VERSION_GROUP_ID + 1, u32::MAX] {
        let mut foreign = tx.clone();
        foreign.version_group_id = other;
        assert_eq!(roles(&foreign, &spent), None, "version group {other:08x}");
    }
}

/// The local check refuses the signed transaction after any change of what it commits to, an input
/// added or removed, and an empty input with no signature before it.
#[test]
fn local_check_refuses_changes() {
    for scheme in [pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512] {
        let key = PqKey::from_seed(scheme, &KEY_SEED).unwrap();
        let (mut tx, spent) = unsigned(&key, 3);
        pq_shared::sign_group(&mut tx, &spent, &key, VAULT_BRANCH_ID).unwrap();
        pq_shared::verify(&tx, &spent, VAULT_BRANCH_ID).unwrap();
        tx.check_shared_script_sig_sizes(&spent).unwrap();
        assert!(tx.vin[1].script_sig.is_empty() && tx.vin[2].script_sig.is_empty());

        let bad_sig = || TxError::SharedSignature(0, "the signature does not verify");
        type Change = fn(&mut Transaction, &mut Vec<TxOut>);
        let changes: [(&str, Change); 14] = [
            ("the leader's amount", |_, s| s[0].value += 1),
            ("a member's amount", |_, s| s[2].value += 1),
            ("an output's value", |t, _| t.vout[0].value += 1),
            ("an output's script", |t, _| t.vout[0].script_pubkey[5] ^= 1),
            ("an output removed", |t, _| t.vout.clear()),
            ("the leader's sequence", |t, _| t.vin[0].sequence -= 1),
            ("a member's sequence", |t, _| t.vin[1].sequence -= 1),
            ("the leader's outpoint", |t, _| t.vin[0].prevout.n = 77),
            ("a member's outpoint", |t, _| t.vin[2].prevout.txid[0] ^= 1),
            ("an input added", |t, s| {
                let mut i = t.vin[2].clone();
                i.prevout.n = 3;
                t.vin.push(i);
                s.push(s[2].clone());
            }),
            ("an input removed", |t, s| {
                t.vin.pop();
                s.pop();
            }),
            ("the lock time", |t, _| t.lock_time = 1),
            ("the expiry height", |t, _| t.expiry_height += 1),
            ("a Sapling output", |t, _| t.shielded.hashes.outputs[0] = 1),
        ];
        for (what, change) in changes {
            let (mut t, mut s) = (tx.clone(), spent.clone());
            change(&mut t, &mut s);
            assert_eq!(
                pq_shared::verify(&t, &s, VAULT_BRANCH_ID),
                Err(bad_sig()),
                "scheme {scheme}: {what}"
            );
        }
        assert_eq!(pq_shared::verify(&tx, &spent, 0x5051_5231), Err(bad_sig()));

        // an added input of another address, unsigned: in no group
        let (mut t, mut s) = (tx.clone(), spent.clone());
        t.vin.push(TxIn::new(OutPoint {
            txid: [8; 32],
            n: 0,
        }));
        s.push(TxOut {
            value: 5,
            script_pubkey: script::p2pkh_script(&[0x33; 20]),
        });
        pq_shared::sign_group(&mut t, &s, &key, VAULT_BRANCH_ID).unwrap();
        assert_eq!(
            pq_shared::verify(&t, &s, VAULT_BRANCH_ID),
            Err(TxError::SharedSignature(3, "it is in no group"))
        );
        assert_eq!(
            t.check_shared_script_sig_sizes(&s),
            Err(TxError::EmptyScriptSig(3))
        );

        // the first input empty, the signature on a later one; and all empty
        let mut t = tx.clone();
        let sig = std::mem::take(&mut t.vin[0].script_sig);
        for with_sig in [true, false] {
            if with_sig {
                t.vin[1].script_sig = sig.clone();
            } else {
                t.vin[1].script_sig.clear();
            }
            assert_eq!(
                pq_shared::verify(&t, &spent, VAULT_BRANCH_ID),
                Err(TxError::SharedSignature(0, "there is no group"))
            );
            assert_eq!(
                t.check_shared_script_sig_sizes(&spent),
                Err(TxError::EmptyScriptSig(0))
            );
        }

        // the byte after the signature, and another key's signature
        let (mut sig, pk) = pq::parse_pqpkh_script_sig(&sig).unwrap();
        *sig.last_mut().unwrap() = 1;
        let mut t = tx.clone();
        t.vin[0].script_sig = pq::pqpkh_script_sig(&sig, &pk).unwrap();
        assert_eq!(
            pq_shared::verify(&t, &spent, VAULT_BRANCH_ID),
            Err(TxError::SharedSignature(
                0,
                "the signature is not marked as shared"
            ))
        );
        let other = PqKey::from_seed(scheme, &[8; 48]).unwrap();
        *sig.last_mut().unwrap() = SIGHASH_PQ_SHARED;
        t.vin[0].script_sig = pq::pqpkh_script_sig(&sig, other.public_key()).unwrap();
        assert_eq!(
            pq_shared::verify(&t, &spent, VAULT_BRANCH_ID),
            Err(TxError::SharedSignature(
                0,
                "the public key does not hash to the coin's key hash"
            ))
        );
    }
}

/// An empty scriptSig passes the size check only inside a group, and never on the paths that sign
/// every input (`check_script_sig_sizes`).
#[test]
fn an_empty_script_sig_needs_a_group() {
    let key = PqKey::from_seed(pq::SCHEME_FN_DSA_512, &KEY_SEED).unwrap();
    let (mut tx, spent) = unsigned(&key, 2);
    assert_eq!(
        tx.check_shared_script_sig_sizes(&spent),
        Err(TxError::EmptyScriptSig(0))
    );
    pq_shared::sign_group(&mut tx, &spent, &key, VAULT_BRANCH_ID).unwrap();
    assert_eq!(tx.check_shared_script_sig_sizes(&spent), Ok(()));
    assert_eq!(tx.check_script_sig_sizes(), Err(TxError::EmptyScriptSig(1)));
}

/// The signer needs two coins of its key and the coin of every input, and leaves the transaction
/// as it was when it refuses.
#[test]
fn sign_group_refusals() {
    let key = PqKey::from_seed(pq::SCHEME_FN_DSA_512, &KEY_SEED).unwrap();
    let (tx, spent) = unsigned(&key, 2);
    let other = PqKey::from_seed(pq::SCHEME_FN_DSA_512, &[8; 48]).unwrap();
    let mut one = tx.clone();
    one.vin.pop();
    for (mut t, s, k) in [
        (one, &spent[..1], &key),
        (tx.clone(), &spent[..1], &key),
        (tx.clone(), &spent[..], &other),
    ] {
        let before = t.clone();
        assert!(pq_shared::sign_group(&mut t, s, k, VAULT_BRANCH_ID).is_err());
        assert_eq!(t, before);
    }
}

/// `PQGroupInputBytes`: the full input once per address, then 41 bytes each.
#[test]
fn group_bytes() {
    let spk = |scheme, b| {
        let hash = [b; 32];
        pq::pqpkh_script(&pq::PqKeyId { scheme, hash }).unwrap()
    };
    let (a, b, c) = (spk(2, 1), spk(2, 2), spk(1, 1));
    let bytes = |s: &[&[u8]]| pq_shared::group_input_bytes(s);
    assert_eq!(bytes(&[]), Ok(0));
    assert_eq!(bytes(&[&a]), Ok(1_620));
    assert_eq!(bytes(&[&a, &a, &a]), Ok(1_620 + 2 * 41));
    assert_eq!(bytes(&[&a, &c, &b, &a, &c]), Ok(2 * 1_620 + 7_981 + 2 * 41));
    // Bonsai groups too (shared-signatures.md §2: schemes 1 to 3)
    assert_eq!(bytes(&[&a, &spk(3, 1), &spk(3, 1)]), Ok(1_620 + 7_945 + 41));
    assert_eq!(bytes(&[&[0x51]]), Err(PqError::Scheme(0)));
}
