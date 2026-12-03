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
use yugen_ref::{note, package, transfer};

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
    NEXT.with(|n| n.set(0));
    SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), d).unwrap()
}

thread_local! {
    /// The next outgoing-tag counter of the epoch, as the engine asks the signer for it before
    /// a build (`otag_pair`: the signer's top): a case built without a counter takes this one
    /// and the next. [`ask`] reads it back from the signer after every request, since the
    /// signer signs no counter twice (sixth review round, 7).
    static NEXT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The signer's top for the cases' epoch, as the engine asks for it (an empty report).
fn signer_top(c: &SignerCore) -> Option<u32> {
    match c.handle(&Envelope::new(Request::YugenOtagReport(
        yewd_proto::YugenOtagReport {
            tip: None,
            epoch: transfer::otag_epoch(HA),
            activation: 16,
            hits: vec![],
        },
    ))) {
        Response::YugenOtagState(s) => Some(s.top),
        _ => None,
    }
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

/// The anchor height every case is built at: slot 3, epoch 0; the expiry is its expiry height.
const HA: u32 = 48;
const EXPIRY: u32 = HA + 96;

/// What a hostile engine picks in place of the spec's derivations.
#[derive(Clone, Copy, Default)]
struct Tweak {
    /// output j's `rseed` (the note committed with it, so the commitment still opens)
    rseed: Option<(u8, [u8; 32])>,
    /// output 1's KEM coins (the package sealed with them)
    coins: Option<[u8; 32]>,
    /// the otag counters of outputs 1 and 2
    counter: Option<[u32; 2]>,
}

/// The transfer and its openings, as the Yugen engine builds a deposit (`yewd/yugen/wallet/src/
/// build.rs`, the static and change arms, otag and orec; `engine.rs` `openings`), sealed by `w`
/// (its `rsk`, `ovk_view`).
fn built(w: &Wallet, outs: [Out; 2], vb_in: i64) -> (Vec<u8>, Vec<yewd_proto::YugenOpening>) {
    built_x(w, outs, vb_in, Tweak::default())
}

fn built_x(
    w: &Wallet,
    outs: [Out; 2],
    vb_in: i64,
    tw: Tweak,
) -> (Vec<u8>, Vec<yewd_proto::YugenOpening>) {
    let mut cm = [[0u8; 48]; 2];
    let mut otag = [[0u8; 8]; 2];
    let mut orec = [[0u8; 12]; 2];
    let mut pkg: [Option<Vec<u8>>; 2] = [None, None];
    let mut opens = Vec::new();
    let counter = tw.counter.unwrap_or_else(|| {
        let n = NEXT.with(|n| n.get());
        [n, n + 1]
    });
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
        let mut rseed = note::rseed(
            &w.keys.rsk,
            &NF1,
            j,
            v,
            &note::rid(&auth, &nkc),
            &note::memo_hash(&memo),
        );
        if let Some((jj, r)) = tw.rseed {
            if jj == j {
                rseed = r;
            }
        }
        cm[idx] = note::commitment(ASSET_YEC, v, &auth, &nkc, &rho, &note::rcm_static(&rseed));
        otag[idx] = transfer::otag(&w.keys.ovk_view, transfer::otag_epoch(HA), counter[idx]);
        let info = match o {
            Out::Change(n, _) => *n,
            _ => transfer::OREC_NOT_OWN,
        };
        orec[idx] = transfer::orec_xor(&w.keys.ovk_view, &cm[idx], &transfer::orec_plain(v, info));
        let mut coins = None;
        if let Out::Static(a, ..) = o {
            let plain = package::Plain {
                v,
                rho,
                rseed,
                memo: memo.clone(),
            };
            let ad = package::associated_data(&cm[idx], j, BRANCH, NET_REGTEST);
            let c = tw
                .coins
                .unwrap_or_else(|| package::kem_coins(&w.keys.rsk, &ad, &plain.encode()));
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
        anchor_slot: transfer::anchor_slot(HA),
        nf: [NF1, [0x22; 32]],
        cm,
        otag,
        orec,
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
    fn with(self, c: &SignerCore, outs: [Out; 2], vb_in: i64) -> Case {
        self.with_x(&own_account(c), outs, vb_in, Tweak::default())
    }

    /// The transfer replaced by `w`'s build of `outs`, tweaked as a hostile engine would.
    fn with_x(mut self, w: &Wallet, outs: [Out; 2], vb_in: i64, tw: Tweak) -> Case {
        let (t, o) = built_x(w, outs, vb_in, tw);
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
        expiry: EXPIRY,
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
        bundle: None,
    }
}

fn ask(c: &SignerCore, r: YugenDepositRequest) -> Response {
    let r = c.handle(&Envelope::new(Request::SignYugenDeposit(r)));
    if let Some(t) = signer_top(c) {
        NEXT.with(|n| n.set(t));
    }
    r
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
    // seventh review round, B: a deposit that is the record's first signature sets its
    // born_epoch as a transfer does (the epoch of anchor + 95), and the epoch after is complete
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join(yewd_signer::yugenotag::FILE)).unwrap())
            .unwrap();
    assert_eq!(
        rec["born_epoch"],
        serde_json::json!(transfer::otag_epoch(HA + 95))
    );
    match c.handle(&Envelope::new(Request::YugenOtagReport(
        yewd_proto::YugenOtagReport {
            tip: None,
            epoch: transfer::otag_epoch(HA) + 1,
            activation: 16,
            hits: vec![],
        },
    ))) {
        Response::YugenOtagState(s) => assert!(s.complete && s.top == 0, "{s:?}"),
        other => panic!("{other:?}"),
    }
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

/// Y-W13 §5.2 (review finding D): a wallet whose Yugen account is not its phrase's (an earlier
/// yewd's own seed, an imported `yugenseed=` line) is checked like any other once the signer
/// holds that seed: it deposits to other addresses with the rseed and KEM coins checked, and
/// keeps value in its own notes. Before the signer holds the seed, the same requests are
/// refused (the notes are not the account's in its custody); there is no flag the façade can
/// set to skip a check.
#[test]
fn a_wallet_on_another_yugen_seed_is_checked_once_the_signer_holds_it() {
    let d = dir("legacy");
    let c = core(&d);
    let legacy_seed = [0x7e; 32];
    let legacy = account(&legacy_seed);
    let to = recipient();
    let vb_in = AMOUNT + YUGEN_LEAF_FEE_ZAT;
    let cases = |c: &SignerCore| {
        let to_other = case(c).with_x(
            &legacy,
            [
                Out::Static(to.clone(), AMOUNT as u64, vec![]),
                Out::Change(1, 0),
            ],
            vb_in,
            Tweak::default(),
        );
        let mut to_self = case(c).with_x(
            &legacy,
            [Out::Change(0, AMOUNT as u64), Out::Change(1, 0)],
            vb_in,
            Tweak::default(),
        );
        to_self.recipient = None;
        to_self.recipient_full = None;
        let split = case(c).with_x(
            &legacy,
            [
                Out::Static(to.clone(), AMOUNT as u64 - 1_000, vec![]),
                Out::Change(1, 1_000),
            ],
            vb_in,
            Tweak::default(),
        );
        [to_other, to_self, split]
    };
    let req = |k: &Case| {
        let mut r = request(k, k.outputs[0].v as i64);
        r.outflow_cap_zat = vb_in;
        r
    };
    // the signer holds only the phrase's account: none of them is that account's
    for k in cases(&c) {
        assert_eq!(refused(ask(&c, req(&k))).0, refuse::GATE);
    }
    // the signer adopts the seed: all three are signed, with every check applied
    let r = c.handle(&Envelope::new(Request::YugenAdoptSeed(
        yewd_proto::YugenAdopt::Plain {
            seed: hex::encode(legacy_seed).into(),
            passphrase: None,
        },
    )));
    assert!(
        matches!(r, Response::YugenAdopted(ref a) if a.stored),
        "{r:?}"
    );
    // each built just before it is asked: the next counters of the signer's record (it signs
    // no counter twice, sixth review round, 7)
    for i in 0..3 {
        let k = cases(&c).into_iter().nth(i).unwrap();
        let r = ask(&c, req(&k));
        assert!(matches!(r, Response::Signed(_)), "{r:?}");
    }
    // ... and the engine still cannot choose the recipient's randomness on that account
    let k = case(&c).with_x(
        &legacy,
        [
            Out::Static(to.clone(), AMOUNT as u64, vec![]),
            Out::Change(1, 0),
        ],
        vb_in,
        Tweak {
            rseed: Some((1, [0x42; 32])),
            ..Tweak::default()
        },
    );
    let (code, why) = refused(ask(&c, req(&k)));
    assert_eq!(code, refuse::GATE);
    assert!(why.contains("not the seed's"), "{why}");
    // the phrase's own account is no longer this wallet's Yugen account
    let phrase_acct = account(
        &hex::decode(
            &*Keystore::from_mnemonic(Network::Regtest, PHRASE)
                .yugen_seed_hex()
                .unwrap(),
        )
        .unwrap(),
    );
    let mut k = case(&c).with_x(
        &phrase_acct,
        [Out::Change(0, AMOUNT as u64), Out::Change(1, 0)],
        vb_in,
        Tweak::default(),
    );
    k.recipient = None;
    k.recipient_full = None;
    assert_eq!(refused(ask(&c, req(&k))).0, refuse::GATE);
    // a zero output 2 naming any change index is accepted (it moves nothing)
    let [mut k, _, _] = cases(&c);
    k.outputs[1].change = Some(4_000_000);
    assert!(matches!(ask(&c, req(&k)), Response::Signed(_)));
    let _ = std::fs::remove_dir_all(&d);
}

/// Review fix 2: an own change note with value is one a restore finds from the seed: the seed's
/// rseed, an empty memo, its outgoing record and an outgoing tag below OTAG_SIGN_BOUND of the
/// anchor's epoch (Y-W13 §5.3: past OTAG_GAP, which the restore scan no longer stops at); the expiry names that anchor.
#[test]
fn own_change_is_recoverable_from_the_seed() {
    let d = dir("recover");
    let c = core(&d);
    let w = own_account(&c);
    let vb_in = AMOUNT + YUGEN_LEAF_FEE_ZAT;
    let to_self = |tw: Tweak| {
        let mut k = case(&c).with_x(
            &w,
            [Out::Change(0, AMOUNT as u64), Out::Change(1, 0)],
            vb_in,
            tw,
        );
        k.recipient = None;
        k.recipient_full = None;
        k
    };
    let gate = |k: &Case| refused(ask(&c, request(k, AMOUNT)));
    assert!(matches!(
        ask(&c, request(&to_self(Tweak::default()), AMOUNT)),
        Response::Signed(_)
    ));
    // an rseed the engine chose (the commitment opens, the seed does not give it)
    let k = to_self(Tweak {
        rseed: Some((1, [0x42; 32])),
        ..Tweak::default()
    });
    let (code, why) = gate(&k);
    assert_eq!(code, refuse::GATE);
    assert!(why.contains("rseed"), "{why}");
    // a memo on the change note
    let mut k = to_self(Tweak::default());
    k.outputs[0].memo = hex::encode([1u8; 512]);
    assert!(gate(&k).1.contains("memo"));
    // the outgoing record names another value or index
    let mut k = to_self(Tweak::default());
    let mut t = Transfer::decode(&k.y.transfer).unwrap();
    t.orec[0][0] ^= 1;
    k.y.transfer = t.encode();
    assert!(gate(&k).1.contains("outgoing record"));
    // an outgoing tag past what a restore tries
    let bound = yewd_proto::OTAG_SIGN_BOUND;
    let k = to_self(Tweak {
        counter: Some([bound, bound + 1]),
        ..Tweak::default()
    });
    assert!(gate(&k).1.contains("outgoing tag"));
    // the outgoing record's "not own" marker as the change index: a restore reads no index
    let mut k = case(&c).with_x(
        &w,
        [Out::Change(u32::MAX, AMOUNT as u64), Out::Change(1, 0)],
        vb_in,
        Tweak::default(),
    );
    k.recipient = None;
    k.recipient_full = None;
    assert!(gate(&k).1.contains("change index"));
    // review finding C: past OTAG_GAP (20) counters are signed, more than ten transfers an
    // epoch; finding G: only from the highest counter this signer has signed in the epoch (a
    // restore by the spec's gap walks them), and never far above it
    let at = |n: u32| {
        let k = to_self(Tweak {
            counter: Some([n, n + 1]),
            ..Tweak::default()
        });
        ask(&c, request(&k, AMOUNT))
    };
    assert!(
        matches!(at(bound - 1), Response::Refused(_)),
        "a hostile engine's counter just below the bound"
    );
    // fifth review round, J: as for a transfer, no counter is skipped (before: 19, 38, 57,
    // each within the gap of the last, were signed)
    assert!(
        matches!(at(19), Response::Refused(_)),
        "a counter past the top"
    );
    // sixth review round, 7: a counter already signed (0, 1: the first deposit above), or one
    // counter on both outputs, is refused and nothing is written (before: signed, so every
    // deposit could carry the same tags and be linked by them)
    assert_eq!(signer_top(&c), Some(2));
    for k in [[0, 1], [1, 2], [2, 2]] {
        let r = ask(
            &c,
            request(
                &to_self(Tweak {
                    counter: Some(k),
                    ..Tweak::default()
                }),
                AMOUNT,
            ),
        );
        let (code, why) = refused(r);
        assert_eq!(code, refuse::GATE, "{k:?}");
        assert!(why.contains("outgoing tag"), "{k:?}: {why}");
        assert_eq!(signer_top(&c), Some(2), "{k:?}: nothing written");
    }
    for n in (2..12).step_by(2) {
        assert!(matches!(at(n), Response::Signed(_)), "counter {n}");
    }
    assert!(matches!(at(2), Response::Refused(_)), "counter 2 again");
    let Response::Refused(why) = at(500) else {
        panic!("counter 500 signed")
    };
    assert!(why.reason.contains("outgoing tag"), "{}", why.reason);
    // an expiry that is not the anchor's: another height, off the grid
    for e in [EXPIRY + 16, EXPIRY + 1, 50] {
        let mut k = to_self(Tweak::default());
        k.y.expiry = e;
        assert!(gate(&k).1.contains("expiry"), "{e}");
    }
    // the split case: output 2 with value, its tag past the bound
    let k = case(&c).with_x(
        &w,
        [
            Out::Static(recipient(), AMOUNT as u64 - 1_000, vec![]),
            Out::Change(1, 1_000),
        ],
        vb_in,
        Tweak {
            counter: Some([0, bound + 5]),
            ..Tweak::default()
        },
    );
    let mut r = request(&k, AMOUNT - 1_000);
    r.outflow_cap_zat = vb_in;
    assert!(refused(ask(&c, r)).1.contains("outgoing tag"));
    let _ = std::fs::remove_dir_all(&d);
}

/// Review fix 3: the transparent change is a key of the seed a restore discovers: chain 0 or 1
/// and a post-quantum index below the bound, never an imported key.
#[test]
fn transparent_change_is_seed_derived_and_bounded() {
    let d = dir("tchange");
    let c = core(&d);
    let bound = yewd_signer::yugen::OWN_INDEX_BOUND;
    let gate = |k: &Case| refused(ask(&c, request(k, AMOUNT)));
    // m/.../1/bound: the named key's script, but beyond the bound
    let mut k = case(&c);
    k.y.vout[0].1 = p2pkh_of(&c, 1, bound);
    k.own[0].key = KeyRef::Bip32 {
        chain: 1,
        index: bound,
    };
    let (code, why) = gate(&k);
    assert_eq!(code, refuse::GATE);
    assert!(why.contains("never an imported key"), "{why}");
    // just below it: signed
    let mut k = case(&c);
    k.y.vout[0].1 = p2pkh_of(&c, 0, bound - 1);
    k.own[0].key = KeyRef::Bip32 {
        chain: 0,
        index: bound - 1,
    };
    assert!(matches!(ask(&c, request(&k, AMOUNT)), Response::Signed(_)));
    // a post-quantum key beyond the bound
    let root = PqSeedRoot::from_seed(&keys::seed_from_mnemonic(PHRASE, "").unwrap());
    let far = PqKey::from_seed(1, &root.derive(1, bound)).unwrap();
    let mut k = case(&c);
    k.y.vout[0].1 = yew_core::pq::pqpkh_script(&far.id()).unwrap();
    k.own[0].key = KeyRef::Pq {
        scheme: 1,
        index: bound,
    };
    assert_eq!(gate(&k).0, refuse::GATE);
    // an imported key the signer holds
    let sk = secp256k1::SecretKey::from_secret_bytes([0x33; 32]).unwrap();
    let wif = keys::encode_wif(Network::Regtest, &sk);
    let Response::ImportedKey(ik) = c.handle(&Envelope::new(Request::ImportKey(
        yewd_proto::ImportKeyRequest { wif, members: None },
    ))) else {
        panic!("not imported")
    };
    let mut k = case(&c);
    k.y.vout[0].1 =
        yew_core::script::p2pkh_script(&keys::hash160(&hex::decode(&ik.pubkey).unwrap()));
    k.own[0].key = KeyRef::Bip32 {
        chain: yewd_proto::IMPORTED_CHAIN,
        index: ik.index,
    };
    assert!(gate(&k).1.contains("never an imported key"));
    let _ = std::fs::remove_dir_all(&d);
}

/// Review fix 4: output 1 as own change while a recipient is named is signed only when that
/// recipient is this wallet's own address (static address 0, full or short form).
#[test]
fn own_change_with_a_recipient_is_the_wallets_own_address_only() {
    let d = dir("ownaddr");
    let c = core(&d);
    let vb_in = AMOUNT + YUGEN_LEAF_FEE_ZAT;
    let mine = own_account(&c).full_address(0, ADDR_FLAG_ONCHAIN, vec![]);
    let thief = account(&[9u8; 32]).full_address(0, ADDR_FLAG_ONCHAIN, vec![]);
    let to_self = |typed: String, full: Option<&FullAddress>| {
        let mut k = case(&c).with(
            &c,
            [Out::Change(0, AMOUNT as u64), Out::Change(1, 0)],
            vb_in,
        );
        k.recipient = Some(typed);
        k.recipient_full = full.map(|f| hex::encode(f.to_bytes()));
        ask(&c, request(&k, AMOUNT))
    };
    assert!(matches!(
        to_self(typed_full(&mine), Some(&mine)),
        Response::Signed(_)
    ));
    assert!(matches!(
        to_self(typed_full(&mine), None),
        Response::Signed(_)
    ));
    assert!(matches!(
        to_self(typed_short(&mine), Some(&mine)),
        Response::Signed(_)
    ));
    // another wallet's address typed, the value kept as change
    for r in [
        to_self(typed_full(&thief), Some(&thief)),
        to_self(typed_short(&thief), Some(&thief)),
        to_self(typed_short(&mine), None),
        to_self(typed_short(&mine), Some(&thief)),
    ] {
        let (code, why) = refused(r);
        assert_eq!(code, refuse::GATE);
        assert!(why.contains("own Yugen address"), "{why}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Review fix 5: the recipient note's rseed and its package's KEM coins are the spec's PRFs of
/// the seed's rsk: an engine that picks either (a covert channel) is refused.
#[test]
fn the_engine_cannot_choose_the_recipients_randomness() {
    let d = dir("prf");
    let c = core(&d);
    let w = own_account(&c);
    let vb_in = AMOUNT + YUGEN_LEAF_FEE_ZAT;
    let outs = [
        Out::Static(recipient(), AMOUNT as u64, vec![]),
        Out::Change(1, 0),
    ];
    for tw in [
        Tweak {
            rseed: Some((1, [0x42; 32])),
            ..Tweak::default()
        },
        Tweak {
            coins: Some([0x43; 32]),
            ..Tweak::default()
        },
    ] {
        let k = case(&c).with_x(&w, outs.clone(), vb_in, tw);
        let (code, why) = refused(ask(&c, request(&k, AMOUNT)));
        assert_eq!(code, refuse::GATE);
        assert!(why.contains("not the seed's"), "{why}");
    }
    let k = case(&c).with_x(&w, outs, vb_in, Tweak::default());
    assert!(matches!(ask(&c, request(&k, AMOUNT)), Response::Signed(_)));
    let _ = std::fs::remove_dir_all(&d);
}

/// Decision record yugen-bundler-first, rule 6: a deposit for a bundle is signed over
/// `dep_sighash` (spec §15.5) as well, the transfer hash recomputed by the signer; the leaf
/// signature (ZIP-243) comes in the same answer for the fallback.
#[test]
fn signs_a_bundle_deposit_over_dep_sighash() {
    use yugen_ref::bundle::{deposit_sighash, Outpoint};
    use yugen_ref::transfer::{transfer_hash, TxContext};
    let d = dir("bundle");
    let c = core(&d);
    let k = case(&c);
    let (root, abh) = ([5u8; 48], [6u8; 32]);
    let mut r = request(&k, AMOUNT);
    r.bundle = Some(yewd_proto::YugenBundleContext {
        anchor_root: hex::encode(root),
        anchor_block_hash: hex::encode(abh),
    });
    let Response::Signed(s) = ask(&c, r) else {
        panic!("not signed")
    };
    let leaf = parse(&hex::decode(&s.tx).unwrap()).unwrap();
    let b = parse(&hex::decode(s.bundle_tx.as_ref().unwrap()).unwrap()).unwrap();
    let mut unsigned = b.clone();
    for i in &mut unsigned.vin {
        i.script_sig.clear();
    }
    assert_eq!(unsigned, k.y, "only the scriptSigs differ");
    assert_ne!(b.vin[0].script_sig, leaf.vin[0].script_sig);
    // input 0: ECDSA over dep_sighash
    let t = Transfer::decode(&k.y.transfer).unwrap();
    let mut vout = vec![k.y.vout.len() as u8];
    for (v, sc) in &k.y.vout {
        vout.extend(v.to_le_bytes());
        vout.push(sc.len() as u8);
        vout.extend(sc);
    }
    let ctx = TxContext {
        branch_id: BRANCH,
        network: NET_REGTEST,
        anchor_height: k.y.expiry - 96,
        anchor_root: root,
        anchor_block_hash: abh,
        vout,
    };
    let th = transfer_hash(&t, &ctx);
    let ops: Vec<Outpoint> =
        k.y.vin
            .iter()
            .map(|i| Outpoint {
                txid: i.prev,
                index: i.n,
            })
            .collect();
    let dg = deposit_sighash(
        BRANCH,
        NET_REGTEST,
        &th,
        &ops,
        0,
        900_000,
        &p2pkh_of(&c, 0, 0),
    );
    let ss = &b.vin[0].script_sig;
    let sig_len = ss[0] as usize;
    let pk = PublicKey::from_slice(&ss[sig_len + 2..]).unwrap();
    Signature::from_der(&ss[1..sig_len])
        .unwrap()
        .verify(Message::from_digest(dg), &pk)
        .expect("a signature over dep_sighash");
}
