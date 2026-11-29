// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's Yugen deposit request (kogany Yugen M5 YW-1): what it signs (a leaf deposit over
//! the wallet's own P2PKH and post-quantum coins, change only, SPEC-220 exact) and everything it
//! refuses (another amount or fee, change left to the fee, fee routed into change, a foreign
//! output or input, a withdrawal or canary transfer, a pre-signed input, a mutated preview, an
//! outflow above the cap, another transaction format), and the recipient check of review H-1:
//! a hostile engine's deposit that pays another address, splits the value, opens another note,
//! claims a foreign note as change, or asks for another branch.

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
use yewd_signer::yugen::{bech32m_encode, parse, yaddr_hrp, YIn, YugenTx};
use yewd_signer::Keystore;
use yugen_ref::address::FullAddress;
use yugen_ref::falcon::{FalconSigner, Signer};
use yugen_ref::keys::{derive_account, AddrId};
use yugen_ref::params::{ADDR_FLAG_ONCHAIN, ASSET_YEC, NET_REGTEST};
use yugen_ref::transfer::{Transfer, FLAG_LEAFFEE};
use yugen_ref::wallet::Wallet;
use yugen_ref::{note, package};

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
/// The Yugen branch (yugen-ref `params::BRANCH_ID`), the only one a deposit is signed for.
const BRANCH: u32 = 0x5947_4e30;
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

/// A Yugen account 0 of `seed` (as the engine's `Account::from_seed`).
fn account(seed: &[u8]) -> Wallet {
    let k = derive_account(seed, NET_REGTEST, 0).unwrap();
    let pk = Signer::from_seed(&k.falcon_seed).public_key();
    Wallet::new(k, pk)
}

/// The signer's own Yugen account (its seed, decision N-A2).
fn own_account(c: &SignerCore) -> Wallet {
    account(&hex::decode(&*c.yugen_seed().unwrap()).unwrap())
}

/// The recipient: another wallet's static address 0.
fn recipient() -> FullAddress {
    account(&[7u8; 32]).full_address(0, ADDR_FLAG_ONCHAIN, vec![])
}

/// Where a built note goes, as the engine's `Output`.
#[derive(Clone)]
enum Out {
    Static(FullAddress, u64, Vec<u8>),
    Change(u32, u64),
    /// A note to `addr` without a package, claimed (or not) as change index `n`.
    Bare(FullAddress, u64, Option<u32>),
}

const NF1: [u8; 32] = [0x11; 32];

/// The transfer and its openings, as the Yugen engine builds a deposit (`yewd/yugen/wallet/src/
/// build.rs`, the static and change arms; `engine.rs` `openings`), sealed by `w` (its `rsk`).
fn built(w: &Wallet, outs: [Out; 2], vb_in: i64) -> (Vec<u8>, Vec<yewd_proto::YugenOpening>) {
    let mut cm = [[0u8; 48]; 2];
    let mut pkg: [Option<Vec<u8>>; 2] = [None, None];
    let mut opens = Vec::new();
    for (idx, o) in outs.iter().enumerate() {
        let j = idx as u8 + 1;
        let rho = note::rho_out(&NF1, j);
        let (v, auth, nkc, memo, change) = match o {
            Out::Static(a, v, m) => (*v, a.auth, a.nkc, m.clone(), None),
            Out::Change(n, v) => {
                let d = AddrId::internal(*n);
                (*v, w.auth(d), w.address_keys(d).nkc_d, vec![], Some(*n))
            }
            Out::Bare(a, v, n) => (*v, a.auth, a.nkc, vec![], *n),
        };
        let rseed = note::rseed(
            &w.keys.rsk,
            &NF1,
            j,
            v,
            &note::rid(&auth, &nkc),
            &note::memo_hash(&memo),
        );
        cm[idx] = note::commitment(ASSET_YEC, v, &auth, &nkc, &rho, &note::rcm_static(&rseed));
        let mut coins = None;
        if let Out::Static(a, ..) = o {
            let plain = package::Plain {
                v,
                rho,
                rseed,
                memo: memo.clone(),
            };
            let ad = package::associated_data(&cm[idx], j, BRANCH, NET_REGTEST);
            let c = package::kem_coins(&w.keys.rsk, &ad, &plain.encode());
            let sealed = package::seal_with_coins(&a.ek, &c, &ad, &plain.encode()).unwrap();
            pkg[idx] = Some([&[5u8, 0][..], &sealed].concat());
            coins = Some(hex::encode(c));
        }
        opens.push(yewd_proto::YugenOpening {
            v,
            rseed: hex::encode(rseed),
            auth: hex::encode(auth),
            nkc: hex::encode(nkc),
            change,
            memo: hex::encode(&memo),
            kem_coins: coins,
        });
    }
    let t = Transfer {
        fee_class: 0,
        anchor_slot: 3,
        nf: [NF1, [0x22; 32]],
        cm,
        otag: [[0; 8]; 2],
        orec: [[0; 12]; 2],
        itag: [[0; 6]; 2],
        iamt: [[0; 8]; 2],
        value_balance: -vb_in,
        pkg,
        canary: false,
        aux_flags: FLAG_LEAFFEE,
    };
    (t.encode(), opens)
}

/// The typed text form of a full address (the engine's `YugenAddress::encode`, form 0x01).
fn typed_full(a: &FullAddress) -> String {
    let b = a.to_bytes();
    let mut p = vec![0x01];
    p.extend((b.len() as u16).to_le_bytes());
    p.extend(b);
    bech32m_encode(&yaddr_hrp(NET_REGTEST, false), &p)
}

/// The typed text form of a short address (form 0x00).
fn typed_short(a: &FullAddress) -> String {
    let mut p = vec![0x00, 0x00, a.flags];
    p.extend(a.short());
    bech32m_encode(&yaddr_hrp(NET_REGTEST, false), &p)
}

struct Case {
    y: YugenTx,
    inputs: Vec<SignInput>,
    own: Vec<OwnOutput>,
    recipient: Option<String>,
    recipient_full: Option<String>,
    outputs: Vec<yewd_proto::YugenOpening>,
}

impl Case {
    /// The transfer replaced by the engine's build of `outs` (a deposit of `vb_in`).
    fn with(mut self, c: &SignerCore, outs: [Out; 2], vb_in: i64) -> Case {
        let (t, o) = built(&own_account(c), outs, vb_in);
        self.y.transfer = t;
        self.outputs = o;
        self
    }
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
        transfer: vec![],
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
    let to = recipient();
    Case {
        y,
        inputs,
        own,
        recipient: Some(typed_full(&to)),
        recipient_full: Some(hex::encode(to.to_bytes())),
        outputs: vec![],
    }
    .with(
        c,
        [Out::Static(to, AMOUNT as u64, vec![]), Out::Change(1, 0)],
        AMOUNT + YUGEN_LEAF_FEE_ZAT,
    )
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
        recipient: k.recipient.clone(),
        recipient_full: k.recipient_full.clone(),
        outputs: k.outputs.clone(),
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

/// Review H-1: what a hostile engine (or wallet) can no longer get signed.
#[test]
fn a_hostile_engine_cannot_redirect_split_or_rebranch() {
    let d = dir("hostile");
    let c = core(&d);
    let to = recipient();
    let thief = account(&[9u8; 32]).full_address(0, ADDR_FLAG_ONCHAIN, vec![]);
    let vb_in = AMOUNT + YUGEN_LEAF_FEE_ZAT;
    let gate = |k: &Case, amount: i64| match ask(&c, request(k, amount)) {
        Response::Refused(f) => (f.code, f.reason),
        _ => ("signed".to_string(), String::new()),
    };
    let signs = |k: &Case, amount: i64| matches!(ask(&c, request(k, amount)), Response::Signed(_));
    assert!(signs(&case(&c), AMOUNT));

    // the typed address in its other forms: hex, and a short address its full address hashes to
    let mut k = case(&c);
    k.recipient = Some(hex::encode(to.to_bytes()));
    assert!(signs(&k, AMOUNT));
    let mut k = case(&c);
    k.recipient = Some(typed_short(&to));
    assert!(signs(&k, AMOUNT));

    // redirected: the note and package to another address, its full address passed along
    let mut k = case(&c).with(
        &c,
        [
            Out::Static(thief.clone(), AMOUNT as u64, vec![]),
            Out::Change(1, 0),
        ],
        vb_in,
    );
    k.recipient_full = Some(hex::encode(thief.to_bytes()));
    assert_eq!(
        gate(&k, AMOUNT).0,
        refuse::GATE,
        "full address not the typed one"
    );
    // ... or with the typed recipient's full address named but the note elsewhere
    k.recipient_full = Some(hex::encode(to.to_bytes()));
    assert_eq!(
        gate(&k, AMOUNT).0,
        refuse::GATE,
        "note not to the recipient"
    );
    // ... or a short address another full address does not hash to
    let mut k = case(&c);
    k.recipient = Some(typed_short(&thief));
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    // the note to the recipient, the package sealed to another key
    let mut k = case(&c);
    let (t_thief, _) = built(
        &own_account(&c),
        [
            Out::Static(thief.clone(), AMOUNT as u64, vec![]),
            Out::Change(1, 0),
        ],
        vb_in,
    );
    let tlen = k.y.transfer.len();
    let pkg_at = tlen - 1674;
    k.y.transfer.truncate(pkg_at);
    k.y.transfer
        .extend_from_slice(&t_thief[t_thief.len() - 1674..]);
    assert_eq!(
        gate(&k, AMOUNT).0,
        refuse::GATE,
        "package not to the recipient"
    );
    // an opening that is not the note (another value or rseed)
    let mut k = case(&c);
    k.outputs[0].v -= 1;
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    let mut k = case(&c);
    k.outputs[0].rseed = hex::encode([3u8; 32]);
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    // no recipient named but the note pays an address
    let mut k = case(&c);
    k.recipient = None;
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);
    // one opening only
    let mut k = case(&c);
    k.outputs.pop();
    assert_eq!(gate(&k, AMOUNT).0, refuse::MALFORMED);

    // split: part of the value to another address as output 2, bare or claimed as change
    let split = 300_000u64;
    let k = case(&c).with(
        &c,
        [
            Out::Static(to.clone(), AMOUNT as u64 - split, vec![]),
            Out::Bare(thief.clone(), split, None),
        ],
        vb_in,
    );
    for amount in [AMOUNT, AMOUNT - split as i64] {
        assert_eq!(gate(&k, amount).0, refuse::GATE);
    }
    let k = case(&c).with(
        &c,
        [
            Out::Static(to.clone(), AMOUNT as u64 - split, vec![]),
            Out::Bare(thief.clone(), split, Some(1)),
        ],
        vb_in,
    );
    assert_eq!(gate(&k, AMOUNT - split as i64).0, refuse::GATE);
    // a split to the wallet's own change is the wallet's: signed, the amount the note's
    let k = case(&c).with(
        &c,
        [
            Out::Static(to.clone(), AMOUNT as u64 - split, vec![]),
            Out::Change(1, split),
        ],
        vb_in,
    );
    let mut r = request(&k, AMOUNT - split as i64);
    r.outflow_cap_zat = vb_in;
    assert!(matches!(ask(&c, r), Response::Signed(_)));
    assert_eq!(
        gate(&k, AMOUNT).0,
        refuse::GATE,
        "the request's amount is not the note's"
    );

    // a deposit to the wallet's own change: signed with no recipient; a foreign note claimed
    // as change is refused
    let mut k = case(&c).with(
        &c,
        [Out::Change(0, AMOUNT as u64), Out::Change(1, 0)],
        vb_in,
    );
    k.recipient = None;
    k.recipient_full = None;
    assert!(signs(&k, AMOUNT));
    let mut k = case(&c).with(
        &c,
        [
            Out::Bare(thief.clone(), AMOUNT as u64, Some(0)),
            Out::Change(1, 0),
        ],
        vb_in,
    );
    k.recipient = None;
    assert_eq!(gate(&k, AMOUNT).0, refuse::GATE);

    // another branch: the Vault branch (and any other) is refused
    for b in [0x6d5b_7a31u32, 0x5947_4e31, 0] {
        let mut r = request(&case(&c), AMOUNT);
        r.branch_id = b;
        let (code, why) = refused(ask(&c, r));
        assert_eq!(code, refuse::GATE);
        assert!(why.contains("Yugen branch"), "{why}");
    }

    // a prevout spent twice
    let mut k = case(&c);
    k.y.vin[1].prev = k.y.vin[0].prev;
    k.y.vin[1].n = k.y.vin[0].n;
    k.inputs[1] = k.inputs[0].clone();
    let (code, why) = gate(&k, AMOUNT);
    assert_eq!(code, refuse::MALFORMED);
    assert!(why.contains("twice"), "{why}");
    let _ = std::fs::remove_dir_all(&d);
}
