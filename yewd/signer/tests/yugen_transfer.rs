// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.1, `sign_yugen_transfer`: the signer rebuilds a transfer from its
//! parts with the account keys in its own custody, checks it against the intent the façade
//! states, and signs only its own bytes. A hostile engine (which chooses every part of the
//! request except the intent) cannot change the recipient, the amount, the memo, the
//! withdrawal script, the fee class or the flags, cannot spend as another address, cannot put
//! own value where a restore does not look, and gets no signature for a deposit shape here.

use yew_core::params::Network;
use yewd_proto::{
    refuse, Envelope, Request, Response, YugenAddrId, YugenIntent, YugenOut, YugenSpend,
    YugenTransferRequest, YugenTransferSigned, OTAG_SIGN_BOUND, YUGEN_LEAF_FEE_ZAT,
};
use yewd_signer::sign::SignerCore;
use yewd_signer::yugen::{bech32m_encode, yaddr_hrp};
use yewd_signer::Keystore;
use yugen_ref::address::FullAddress;
use yugen_ref::falcon::{self, FalconSigner, FalconVerifier, Signer, YugenFalconVerifier};
use yugen_ref::keys::{derive_account, AddrId};
use yugen_ref::note::{self, Note};
use yugen_ref::params::{ADDR_FLAG_ONCHAIN, ADDR_VERSION, ASSET_YEC, NET_REGTEST, TREE_DEPTH};
use yugen_ref::registry::Registry;
use yugen_ref::request::PaymentRequest;
use yugen_ref::transfer::{self, Transfer, TxContext, FLAG_LEAFFEE};
use yugen_ref::wallet::{BuildParams, Output, Spend, Wallet};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BRANCH: u32 = 0x5947_4e30;
const HA: u32 = 48;
const FEE: u64 = YUGEN_LEAF_FEE_ZAT as u64;
const NOTE_V: u64 = 5_000_000;
const AMOUNT: u64 = 1_200_000;
const RHO: [u8; 48] = [0x31; 48];
const RCM: [u8; 32] = [0x32; 32];
const ROOT: [u8; 48] = [0x41; 48];
const ABH: [u8; 32] = [0x42; 32];

fn core(name: &str) -> SignerCore {
    let d = std::env::temp_dir().join(format!("yewd-signer-ytr-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &d).unwrap()
}

fn account(seed: &[u8]) -> Wallet {
    let k = derive_account(seed, NET_REGTEST, 0).unwrap();
    let pk = Signer::from_seed(&k.falcon_seed).public_key();
    Wallet::new(k, pk)
}

fn own(c: &SignerCore) -> Wallet {
    account(&hex::decode(&*c.yugen_seed().unwrap()).unwrap())
}

/// Another wallet's static address 0, and one of its payment requests.
fn payee() -> Wallet {
    account(&[7u8; 32])
}
fn recipient() -> FullAddress {
    payee().full_address(0, ADDR_FLAG_ONCHAIN, vec![])
}
fn request() -> PaymentRequest {
    payee().request(0, 0)
}

/// The Yugen address text form (the engine's `yaddr.rs`): full or short, with or without a
/// payment request.
fn text(
    full: Option<&FullAddress>,
    short: Option<&FullAddress>,
    req: Option<&PaymentRequest>,
) -> String {
    let mut p = vec![u8::from(full.is_some()) | if req.is_some() { 2 } else { 0 }];
    if let Some(a) = full {
        let b = a.to_bytes();
        p.extend((b.len() as u16).to_le_bytes());
        p.extend(b);
    } else {
        let a = short.unwrap();
        p.extend([ADDR_VERSION, a.flags]);
        p.extend(a.short());
    }
    if let Some(r) = req {
        p.extend(r.to_bytes());
    }
    bech32m_encode(&yaddr_hrp(NET_REGTEST, false), &p)
}

fn memo512(m: &str) -> Vec<u8> {
    let mut b = m.as_bytes().to_vec();
    b.resize(512, 0);
    b
}

const D: YugenAddrId = YugenAddrId {
    kind: 2,
    a: 3,
    b: 0,
};

fn note_spend() -> YugenSpend {
    YugenSpend::Note {
        d: D,
        v: NOTE_V,
        rho: hex::encode(RHO),
        rcm: hex::encode(RCM),
    }
}

/// A payment of `AMOUNT` to the recipient's full address with the memo "hi", the change to
/// internal address 4: what an honest engine asks for.
fn payment() -> YugenTransferRequest {
    let to = recipient();
    YugenTransferRequest {
        branch_id: BRANCH,
        spends: vec![note_spend(), YugenSpend::Dummy { c: 0 }],
        outputs: vec![
            YugenOut::Static {
                addr: hex::encode(to.to_bytes()),
                v: AMOUNT,
                memo: hex::encode(memo512("hi")),
            },
            YugenOut::Change {
                n: 4,
                v: NOTE_V - AMOUNT - FEE,
            },
        ],
        anchor_height: HA,
        anchor_root: hex::encode(ROOT),
        anchor_block_hash: hex::encode(ABH),
        value_balance: 0,
        vout: "00".into(),
        otag_counters: NEXT_PAIR,
        intent: YugenIntent::Send {
            to: text(Some(&to), None, None),
            amount_zat: AMOUNT,
            memo: "hi".into(),
        },
        must_spend_nfs: Vec::new(),
    }
}

/// A withdrawal of `AMOUNT` to a P2PKH address.
fn withdrawal() -> (YugenTransferRequest, Vec<u8>) {
    let h = [0x55u8; 20];
    let script = yew_core::script::p2pkh_script(&h);
    let mut vout = vec![1u8];
    vout.extend(AMOUNT.to_le_bytes());
    vout.push(script.len() as u8);
    vout.extend(&script);
    let r = YugenTransferRequest {
        outputs: vec![
            YugenOut::Change {
                n: 4,
                v: NOTE_V - AMOUNT - FEE,
            },
            YugenOut::Change { n: 5, v: 0 },
        ],
        value_balance: AMOUNT as i64,
        vout: hex::encode(&vout),
        intent: YugenIntent::Withdraw {
            to: yew_core::keys::encode_p2pkh(Network::Regtest, &h),
            amount_zat: AMOUNT,
        },
        ..payment()
    };
    (r, vout)
}

/// The counters of a request built without its own: the signer's next two, filled in when it
/// is asked ([`resolve`]), as the engine asks the signer for its top before each build
/// (`otag_pair`). The signer signs no counter twice (sixth review round, 7), so a request asked
/// again takes the next ones.
const NEXT_PAIR: [u32; 2] = [u32::MAX, u32::MAX];

/// The signer's top for the requests' epoch, as the engine asks for it (an empty report;
/// none from a locked signer).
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

/// The answer to a report the signer followed (an epoch its record does not hold completely).
fn following(top: u32) -> Response {
    Response::YugenOtagState(yewd_proto::YugenOtagState {
        top,
        complete: false,
    })
}

/// `r` with [`NEXT_PAIR`] replaced by the signer's next two counters.
fn resolve(c: &SignerCore, r: &YugenTransferRequest) -> YugenTransferRequest {
    let mut r = r.clone();
    if r.otag_counters == NEXT_PAIR {
        let t = signer_top(c).unwrap_or(0);
        r.otag_counters = [t, t + 1];
    }
    r
}

fn ask(c: &SignerCore, r: &YugenTransferRequest) -> Response {
    c.handle(&Envelope::new(Request::SignYugenTransfer(resolve(c, r))))
}

fn signed(c: &SignerCore, r: &YugenTransferRequest) -> YugenTransferSigned {
    match ask(c, r) {
        Response::YugenTransferSigned(s) => s,
        other => panic!("{other:?}"),
    }
}

#[track_caller]
fn refused(c: &SignerCore, r: &YugenTransferRequest, code: &str, what: &str) {
    match ask(c, r) {
        Response::Refused(x) => {
            assert_eq!(x.code, code, "{}", x.reason);
            assert!(x.reason.contains(what), "{} lacks {what:?}", x.reason);
        }
        other => panic!("signed: {other:?}"),
    }
}

/// The same transfer built by the reference builder over the full account (what the engine
/// computes with its viewing keys), with `FLAG_LEAFFEE`.
fn reference(w: &Wallet, r: &YugenTransferRequest, outputs: [Output; 2]) -> (Transfer, TxContext) {
    let d = AddrId::internal(D.a);
    let spends = [
        Spend::Note {
            d,
            note: Note {
                asset: ASSET_YEC,
                v: NOTE_V,
                auth: w.auth(d),
                nkc: w.address_keys(d).nkc_d,
                rho: RHO,
                rcm: RCM,
            },
            pos: 9,
            path: Box::new([[[1u8; 48]; 3]; TREE_DEPTH]),
        },
        Spend::Dummy { c: 0 },
    ];
    let bp = BuildParams {
        branch_id: BRANCH,
        fee_class: 0,
        anchor_height: HA,
        anchor_root: ROOT,
        anchor_block_hash: ABH,
        value_balance: r.value_balance,
        vout: hex::decode(&r.vout).unwrap(),
        otag_counter: r.otag_counters,
        auth_mode: 0,
        registry: Registry::default(),
    };
    let mut s = Signer::from_seed(&[9u8; 32]);
    let b = w.build(&mut s, &spends, &outputs, &bp);
    let mut t = b.transfer;
    t.aux_flags = FLAG_LEAFFEE;
    (t, b.ctx)
}

/// The answer is the reference transfer with the leaf-fee flag, and its signature is the
/// account key's over that transfer's digest (and over no other).
fn check(c: &SignerCore, r: &YugenTransferRequest, outputs: [Output; 2]) -> Transfer {
    let w = own(c);
    let r = &resolve(c, r);
    let s = signed(c, r);
    let (t, ctx) = reference(&w, r, outputs);
    assert_eq!(
        s.transfer,
        hex::encode(t.encode()),
        "not the reference transfer"
    );
    let got = Transfer::decode(&hex::decode(&s.transfer).unwrap()).unwrap();
    assert_eq!((got.fee_class, got.fee()), (0, FEE));
    assert_ne!(got.flags() & FLAG_LEAFFEE, 0);
    let th = transfer::transfer_hash(&got, &ctx);
    assert_eq!(s.transfer_hash, hex::encode(th));
    let sig = hex::decode(&s.sig).unwrap();
    assert_eq!(sig.len(), 666);
    assert!(YugenFalconVerifier.verify(&w.pk, &falcon::sig_digest(&th), &sig));
    // not a signature on the builder's transfer without the leaf-fee flag
    let mut plain = got.clone();
    plain.aux_flags = 0;
    let other = falcon::sig_digest(&transfer::transfer_hash(&plain, &ctx));
    assert!(!YugenFalconVerifier.verify(&w.pk, &other, &sig));
    // the spend is of this account's address: its nullifier under this account's nk_d
    let d = AddrId::internal(D.a);
    let n = Note {
        asset: ASSET_YEC,
        v: NOTE_V,
        auth: w.auth(d),
        nkc: w.address_keys(d).nkc_d,
        rho: RHO,
        rcm: RCM,
    };
    assert_eq!(
        got.nf[0],
        note::nullifier(&w.address_keys(d).nk_d, &RHO, &n.cm())
    );
    got
}

#[test]
fn a_payment_is_rebuilt_and_signed_by_the_account_key() {
    let c = core("pay");
    let r = payment();
    let outs = [
        Output::Static {
            addr: recipient(),
            v: AMOUNT,
            memo: memo512("hi"),
        },
        Output::Change {
            n: 4,
            v: NOTE_V - AMOUNT - FEE,
        },
    ];
    let t = check(&c, &r, outs.clone());
    // the recipient opens the package; the change is found from the seed at its counter
    let (n, memo) = payee()
        .recover_static(&t, 1, 0, BRANCH)
        .expect("the recipient's note");
    assert_eq!((n.v, memo), (AMOUNT, memo512("hi")));
    let (idx, ch) = own(&c)
        .recover_change(&t, 2, transfer::otag_epoch(HA), 1)
        .expect("own change");
    assert_eq!((idx, ch.v), (4, NOTE_V - AMOUNT - FEE));
    // fields that are not the request's are not read: no fee class, no flags, no digest
    // (the next counters: the signer signs none twice, sixth review round, 7)
    let r = resolve(&c, &r);
    let mut v = serde_json::to_value(Envelope::new(Request::SignYugenTransfer(r.clone()))).unwrap();
    v["body"]["fee_class"] = 3.into();
    v["body"]["flags"] = 0x20.into();
    v["body"]["digest"] = "00".into();
    let Response::YugenTransferSigned(s) = c.handle(&serde_json::from_value(v).unwrap()) else {
        panic!()
    };
    let (t, _) = reference(&own(&c), &r, outs);
    assert_eq!(s.transfer, hex::encode(t.encode()));
}

#[test]
fn a_hostile_engine_cannot_redirect_or_resize_a_payment() {
    let c = core("hostile");
    let ok = payment();
    signed(&c, &ok);
    let other = account(&[8u8; 32]).full_address(0, ADDR_FLAG_ONCHAIN, vec![]);
    let set1 = |o: YugenOut| {
        let mut r = ok.clone();
        r.outputs[0] = o;
        r
    };
    let stat = |a: &FullAddress, v: u64, memo: &[u8]| YugenOut::Static {
        addr: hex::encode(a.to_bytes()),
        v,
        memo: hex::encode(memo),
    };
    // another recipient
    refused(
        &c,
        &set1(stat(&other, AMOUNT, &memo512("hi"))),
        refuse::GATE,
        "not to the address",
    );
    // the recipient's keys with another encapsulation key (a package only the engine opens)
    let mut swapped = recipient();
    swapped.ek = other.ek.clone();
    refused(
        &c,
        &set1(stat(&swapped, AMOUNT, &memo512("hi"))),
        refuse::GATE,
        "not to the address",
    );
    // another amount, the difference moved to the change (the balance still holds)
    let mut r = set1(stat(&recipient(), AMOUNT - 1, &memo512("hi")));
    r.outputs[1] = YugenOut::Change {
        n: 4,
        v: NOTE_V - AMOUNT - FEE + 1,
    };
    refused(&c, &r, refuse::GATE, "the intent pays");
    // another memo, no memo
    refused(
        &c,
        &set1(stat(&recipient(), AMOUNT, &memo512("ho"))),
        refuse::GATE,
        "memo",
    );
    refused(
        &c,
        &set1(stat(&recipient(), AMOUNT, &[])),
        refuse::GATE,
        "memo",
    );
    // a payment request the typed address does not carry
    let q = YugenOut::Request {
        req: hex::encode(request().to_bytes()),
        v: AMOUNT,
    };
    refused(&c, &set1(q), refuse::GATE, "does not carry");
    // output 1 kept as own change, output 2 to someone else
    let mut r = ok.clone();
    r.outputs[1] = stat(&other, NOTE_V - AMOUNT - FEE, &[]);
    refused(&c, &r, refuse::GATE, "output 2");
    refused(
        &c,
        &set1(YugenOut::Change { n: 9, v: AMOUNT }),
        refuse::GATE,
        "names a recipient",
    );
    // value out of the pool beside a payment
    let (w, _) = withdrawal();
    let mut r = ok.clone();
    r.value_balance = 1;
    r.vout = w.vout.clone();
    refused(&c, &r, refuse::GATE, "no value balance");
    let mut r = ok.clone();
    r.vout = w.vout;
    refused(&c, &r, refuse::GATE, "no transparent output");
    // value left to the fee, value made from nothing
    let mut r = ok.clone();
    r.outputs[1] = YugenOut::Change {
        n: 4,
        v: NOTE_V - AMOUNT - FEE - 1,
    };
    refused(&c, &r, refuse::GATE, "do not add up");
    let mut r = ok.clone();
    r.spends[0] = YugenSpend::Note {
        d: D,
        v: NOTE_V - 1,
        rho: hex::encode(RHO),
        rcm: hex::encode(RCM),
    };
    refused(&c, &r, refuse::GATE, "do not add up");
    // own change where a restore does not look
    let mut r = ok.clone();
    r.otag_counters = [7, OTAG_SIGN_BOUND];
    refused(&c, &r, refuse::GATE, "outgoing-tag counter");
    // finding G: every counter is checked against the record, the recipient's too
    r.otag_counters = [OTAG_SIGN_BOUND + 5, 9];
    refused(&c, &r, refuse::GATE, "outgoing-tag counter");
    let mut r = ok.clone();
    r.outputs[1] = YugenOut::Change {
        n: u32::MAX,
        v: NOTE_V - AMOUNT - FEE,
    };
    refused(&c, &r, refuse::GATE, "change index");
    // a deposit shape, a negative balance, another branch, an anchor off the grid, one note twice
    let mut r = ok.clone();
    r.spends = vec![YugenSpend::Dummy { c: 0 }, YugenSpend::Dummy { c: 1 }];
    refused(&c, &r, refuse::GATE, "two dummy spends");
    let mut r = ok.clone();
    r.value_balance = -1;
    refused(&c, &r, refuse::GATE, "deposit");
    let mut r = ok.clone();
    r.branch_id = 0x6d5b_7a31;
    refused(&c, &r, refuse::GATE, "branch");
    let mut r = ok.clone();
    r.anchor_height = HA + 1;
    refused(&c, &r, refuse::GATE, "anchor grid");
    let mut r = ok.clone();
    r.spends = vec![note_spend(), note_spend()];
    r.outputs[1] = YugenOut::Change {
        n: 4,
        v: 2 * NOTE_V - AMOUNT - FEE,
    };
    refused(&c, &r, refuse::GATE, "one note");
    // malformed parts
    let mut r = ok.clone();
    r.spends.pop();
    refused(&c, &r, refuse::MALFORMED, "two spends");
    let mut r = ok.clone();
    r.spends[0] = YugenSpend::Note {
        d: YugenAddrId {
            kind: 3,
            a: 0,
            b: 0,
        },
        v: NOTE_V,
        rho: hex::encode(RHO),
        rcm: hex::encode(RCM),
    };
    refused(&c, &r, refuse::MALFORMED, "kind 3");
    let mut r = ok.clone();
    r.anchor_root = "41".into();
    refused(&c, &r, refuse::MALFORMED, "anchor root");
}

#[test]
fn a_short_address_is_paid_only_through_the_record_it_hashes_to() {
    let c = core("short");
    let to = payee().full_address(
        0,
        ADDR_FLAG_ONCHAIN,
        vec![b"host-a:1".to_vec(), b"host-b:2".to_vec()],
    );
    let mut r = payment();
    r.intent = YugenIntent::Send {
        to: text(None, Some(&to), None),
        amount_zat: AMOUNT,
        memo: String::new(),
    };
    let stat = |a: &FullAddress| YugenOut::Static {
        addr: hex::encode(a.to_bytes()),
        v: AMOUNT,
        memo: String::new(),
    };
    r.outputs[0] = stat(&to);
    signed(&c, &r);
    // a record that names other hosts, or other keys, is another short address
    r.outputs[0] = stat(&recipient());
    refused(&c, &r, refuse::GATE, "not to the address");
    let mut forged = to.clone();
    forged.auth = account(&[8u8; 32])
        .full_address(0, ADDR_FLAG_ONCHAIN, vec![])
        .auth;
    r.outputs[0] = stat(&forged);
    refused(&c, &r, refuse::GATE, "not to the address");
}

#[test]
fn a_payment_request_is_paid_only_when_the_typed_address_carries_it() {
    let c = core("req");
    let to = recipient();
    let q = request();
    let mut r = payment();
    r.intent = YugenIntent::Send {
        to: text(Some(&to), None, Some(&q)),
        amount_zat: AMOUNT,
        memo: String::new(),
    };
    r.outputs[0] = YugenOut::Request {
        req: hex::encode(q.to_bytes()),
        v: AMOUNT,
    };
    let outs = [
        Output::Request {
            req: q.clone(),
            v: AMOUNT,
        },
        Output::Change {
            n: 4,
            v: NOTE_V - AMOUNT - FEE,
        },
    ];
    let t = check(&c, &r, outs);
    assert_eq!(q.recover(&t, 1).expect("the request's note").v, AMOUNT);
    // the static part of the same address is accepted too (the engine's choice, rule P-3)
    let mut s = r.clone();
    s.outputs[0] = YugenOut::Static {
        addr: hex::encode(to.to_bytes()),
        v: AMOUNT,
        memo: String::new(),
    };
    signed(&c, &s);
    // another request of the same recipient, another amount, a memo, an expired request
    let mut x = r.clone();
    x.outputs[0] = YugenOut::Request {
        req: hex::encode(payee().request(0, 1).to_bytes()),
        v: AMOUNT,
    };
    refused(&c, &x, refuse::GATE, "does not carry");
    let mut x = r.clone();
    x.outputs[0] = YugenOut::Request {
        req: hex::encode(q.to_bytes()),
        v: AMOUNT + 1,
    };
    x.outputs[1] = YugenOut::Change {
        n: 4,
        v: NOTE_V - AMOUNT - FEE - 1,
    };
    refused(&c, &x, refuse::GATE, "the intent pays");
    let mut x = r.clone();
    x.intent = YugenIntent::Send {
        to: text(Some(&to), None, Some(&q)),
        amount_zat: AMOUNT,
        memo: "note".into(),
    };
    refused(&c, &x, refuse::GATE, "memo");
    let mut x = r.clone();
    x.anchor_height = 16 * 100_000;
    refused(&c, &x, refuse::GATE, "not payable");
}

#[test]
fn a_withdrawal_pays_only_the_typed_address_its_amount() {
    let c = core("wd");
    let (r, _) = withdrawal();
    let outs = [
        Output::Change {
            n: 4,
            v: NOTE_V - AMOUNT - FEE,
        },
        Output::Change { n: 5, v: 0 },
    ];
    let t = check(&c, &r, outs);
    assert_eq!(t.value_balance, AMOUNT as i64);
    let vout_of = |amount: u64, script: &[u8], n: u8| {
        let mut o = vec![n];
        for _ in 0..n {
            o.extend(amount.to_le_bytes());
            o.push(script.len() as u8);
            o.extend(script);
        }
        hex::encode(o)
    };
    let mine = yew_core::script::p2pkh_script(&[0x55; 20]);
    let theirs = yew_core::script::p2pkh_script(&[0x66; 20]);
    // another script, a second output, another amount in the output
    let mut x = r.clone();
    x.vout = vout_of(AMOUNT, &theirs, 1);
    refused(&c, &x, refuse::GATE, "transparent output");
    let mut x = r.clone();
    x.vout = vout_of(AMOUNT / 2, &mine, 2);
    refused(&c, &x, refuse::GATE, "transparent output");
    let mut x = r.clone();
    x.vout = vout_of(AMOUNT - 1, &mine, 1);
    refused(&c, &x, refuse::GATE, "transparent output");
    // a larger withdrawal than the intent's
    let mut x = r.clone();
    x.value_balance = AMOUNT as i64 + 1;
    x.vout = vout_of(AMOUNT + 1, &mine, 1);
    x.outputs[0] = YugenOut::Change {
        n: 4,
        v: NOTE_V - AMOUNT - FEE - 1,
    };
    refused(&c, &x, refuse::GATE, "the intent withdraws");
    // value to a Yugen address beside the withdrawal
    let mut x = r.clone();
    x.outputs[1] = YugenOut::Static {
        addr: hex::encode(recipient().to_bytes()),
        v: 0,
        memo: String::new(),
    };
    refused(&c, &x, refuse::GATE, "both outputs");
    // an address the signer does not read as transparent
    let mut x = r.clone();
    x.intent = YugenIntent::Withdraw {
        to: "not-an-address".into(),
        amount_zat: AMOUNT,
    };
    refused(&c, &x, refuse::GATE, "withdrawal address");
}

#[test]
fn a_locked_wallet_signs_no_transfer() {
    let d = std::env::temp_dir().join(format!("yewd-signer-ytr-locked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    yewd_signer::init(&d, Network::Regtest, Some(PHRASE), 0).unwrap();
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    signed(&c, &payment());
    let st = c.handle(&Envelope::new(Request::Encrypt(
        yewd_proto::EncryptRequest {
            passphrase: yewd_proto::Secret::new("pass phrase".into()),
            pq: vec![],
        },
    )));
    assert!(matches!(st, Response::WalletState(_)), "{st:?}");
    let _ = c.handle(&Envelope::new(Request::Lock));
    refused(&c, &payment(), refuse::LOCKED, "");
}

/// The engine and this signer live in two Cargo workspaces. The request the engine writes is
/// pinned by `qa/fixtures/yugen-transfer-parts.json`, which the engine's own test
/// (`yugen/wallet/tests/signer_fixture.rs`) regenerates and compares: its `transfer_parts`
/// JSON for four transfers, and the bytes its builder made on viewing keys. Here the real
/// signer reads those parts as its wire type, rebuilds each transfer with the account keys in
/// its custody and must arrive at the same bytes; its signature verifies under the account
/// key. A drift of the format, the address text form, the transparent script or either
/// builder fails here or there.
#[test]
fn the_engines_own_parts_are_rebuilt_to_the_engines_own_bytes() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../../qa/fixtures/yugen-transfer-parts.json")).unwrap();
    let c = core("fixture");
    let seed = f["seed"].as_str().unwrap();
    let adopted = c.handle(&Envelope::new(Request::YugenAdoptSeed(
        yewd_proto::YugenAdopt::Plain {
            seed: yewd_proto::Secret::new(seed.to_string()),
            passphrase: None,
        },
    )));
    let Response::YugenAdopted(a) = adopted else {
        panic!("{adopted:?}")
    };
    // the fixture's transfers take counters 6 and 7: a record at 6 (as after three transfers
    // of the epoch), since the signer skips no counter
    // (each case on a signer whose record is at 6 again: all four take 6 and 7, and the signer
    // signs no counter twice, sixth review round, 7)
    let d = std::env::temp_dir().join(format!("yewd-signer-ytr-fixture-{}", std::process::id()));
    let at_six = || {
        std::fs::write(
            d.join(yewd_signer::yugenotag::FILE),
            serde_json::json!({"format": "yewd-signer-yugen-otag-1", "account": a.seed_fp,
                               "tops": {transfer::otag_epoch(48).to_string(): 6}})
            .to_string(),
        )
        .unwrap();
        SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &d).unwrap()
    };
    let pk = own(&c).pk.clone();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let request = |parts: &serde_json::Value, intent: &serde_json::Value| {
        let mut body = parts.clone();
        body["intent"] = intent.clone();
        serde_json::from_value::<YugenTransferRequest>(body).expect("the engine's parts parse")
    };
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let c = at_six();
        let s = signed(&c, &request(&case["parts"], &case["intent"]));
        assert_eq!(s.transfer, case["transfer"].as_str().unwrap(), "{name}");
        assert_eq!(
            s.transfer_hash,
            case["transfer_hash"].as_str().unwrap(),
            "{name}"
        );
        let hash: [u8; 48] = hex::decode(&s.transfer_hash).unwrap().try_into().unwrap();
        assert!(
            YugenFalconVerifier.verify(
                &pk,
                &falcon::sig_digest(&hash),
                &hex::decode(&s.sig).unwrap()
            ),
            "{name}"
        );
    }
    // the same parts under another call's intent: refused
    for (parts, intent) in [(0, 1), (1, 0), (2, 3), (3, 0)] {
        let r = request(&cases[parts]["parts"], &cases[intent]["intent"]);
        assert!(
            matches!(ask(&at_six(), &r), Response::Refused(_)),
            "parts {parts} under intent {intent}"
        );
    }
}

/// Finding G (decision record Y-W13 §5.3): the signer signs a counter only at the highest one
/// it has signed in the epoch plus one (no skip, third review round; none below it again,
/// sixth review round, 7: the old
/// rule, within the spec's gap, let one unmined transfer at the gap's edge and a retry at the
/// next edge leave a step a spec restore does not cross), keeps that record in its
/// directory, and after a restore takes it from the chain only along a chain of tags that
/// are its own (followed by the spec's gap), in the transfers' own epochs.
#[test]
fn counters_follow_the_spec_gap_and_the_record_is_rebuilt_from_the_chain() {
    let c = core("otag");
    let at = |c: &SignerCore, k: [u32; 2]| {
        let mut r = payment();
        r.otag_counters = k;
        ask(c, &r)
    };
    // a fresh record: 0 and 1 only (a hostile engine's 4095 is refused, and so is a skip)
    for k in [
        [OTAG_SIGN_BOUND - 1, 0],
        [20, 21],
        [0, 21],
        [1, 2],
        [18, 19],
    ] {
        assert!(matches!(at(&c, k), Response::Refused(_)), "{k:?}");
    }
    let Response::YugenTransferSigned(t1) = at(&c, [0, 1]) else {
        panic!()
    };
    // at the record's top (2), never past it: an unmined transfer at the old gap's edge and
    // its retry at the next edge are refused
    assert!(matches!(at(&c, [3, 4]), Response::Refused(_)));
    assert!(matches!(at(&c, [21, 22]), Response::Refused(_)));
    assert!(matches!(at(&c, [2, 3]), Response::YugenTransferSigned(_)));
    // sixth review round, 7: a counter below the top is never signed again (before: a retry
    // at 0 and 1 was, so a hostile engine could put the same tags on every transfer and link
    // them); nor one counter on both outputs; a refusal writes nothing
    let dir = std::env::temp_dir().join(format!("yewd-signer-ytr-otag-{}", std::process::id()));
    let file = dir.join(yewd_signer::yugenotag::FILE);
    let before = std::fs::read(&file).unwrap();
    for k in [[0, 1], [3, 4], [4, 4], [0, 4], [4, 0]] {
        let Response::Refused(why) = at(&c, k) else {
            panic!("{k:?} signed")
        };
        assert!(
            why.reason.contains("outgoing-tag counter"),
            "{k:?}: {}",
            why.reason
        );
    }
    assert_eq!(std::fs::read(&file).unwrap(), before, "nothing written");
    assert_eq!(signer_top(&c), Some(4));
    // the record survives the process: a new signer on the same directory
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &dir).unwrap();
    assert!(matches!(at(&c, [5, 6]), Response::Refused(_)));
    assert!(matches!(at(&c, [2, 3]), Response::Refused(_)));
    assert!(matches!(at(&c, [4, 5]), Response::YugenTransferSigned(_)));
    // a restore: a new directory, the same phrase; the record is empty, the chain is not
    let r = core("otag-restored");
    assert!(matches!(at(&r, [23, 24]), Response::Refused(_)));
    let hit = |t: &YugenTransferSigned, j: u8, c: u32| yewd_proto::YugenOtagEvidence {
        height: HA + 2,
        transfer: t.transfer.clone(),
        j,
        c,
    };
    // tags at counters 21 and 22 on chain (as a transfer signed before the no-skip rule, or
    // after a report, would have put them): output 1 of t1 with its tag at `k`
    let epoch = transfer::otag_epoch(HA);
    let ovk = own(&c).keys.ovk_view;
    let at_k = |k: u32| {
        let mut d = Transfer::decode(&hex::decode(&t1.transfer).unwrap()).unwrap();
        d.otag[0] = transfer::otag(&ovk, epoch, k);
        YugenTransferSigned {
            transfer: hex::encode(d.encode()),
            ..t1.clone()
        }
    };
    let t2 = at_k(21);
    let t3 = at_k(22);
    let report = |c: &SignerCore, hits: Vec<yewd_proto::YugenOtagEvidence>| {
        c.handle(&Envelope::new(Request::YugenOtagReport(
            yewd_proto::YugenOtagReport {
                tip: None,
                epoch: transfer::otag_epoch(HA),
                activation: 16,
                hits,
            },
        )))
    };
    // the tops only
    assert_eq!(report(&r, vec![]), following(0));
    // a chain that does not start below the gap is not followed
    assert_eq!(
        report(&r, vec![hit(&t2, 1, 21), hit(&t3, 1, 22)]),
        following(0)
    );
    // a tag named with a counter it is not of (the engine holds ovk_view: it could compute
    // that counter's tag, but not put it in the node's transfer)
    for bad in [hit(&t2, 1, 30), hit(&t1, 3, 0)] {
        assert!(matches!(report(&r, vec![bad]), Response::Refused(_)));
    }
    // a transfer whose anchor is in another epoch than the one reported
    let mut far = hit(&t1, 1, 0);
    far.height = HA + 200;
    assert!(matches!(report(&r, vec![far]), Response::Refused(_)));
    // the chain from 0: the top follows it, and the restored signer goes on from there
    assert_eq!(
        report(
            &r,
            vec![
                hit(&t3, 1, 22),
                hit(&t1, 1, 0),
                hit(&t1, 2, 1),
                hit(&t2, 1, 21)
            ]
        ),
        following(23)
    );
    assert!(matches!(at(&r, [23, 24]), Response::YugenTransferSigned(_)));
    // sixth review round, 7: every counter below the top a report moved counts as used (it may
    // be on chain: signed before the record was lost), reported or not
    for k in [[2, 3], [5, 6], [21, 22]] {
        assert!(matches!(at(&r, k), Response::Refused(_)), "{k:?}");
    }
}

/// The counter stall (decision record Y-W13 §5.3, second review round, item 4): someone who
/// holds the account's viewing keys pays for deposits carrying its tags at counters 18, 37,
/// ... up to the ceiling; the façade reads them from its node and the signer's top follows the
/// chain there. The signer then signs the pairs from that top to the ceiling and, since the
/// sixth review round (7), no counter below the top: those may be on chain, and a tag twice
/// links two transfers (before, the engine's `otag_choice` took counters below the top and
/// they were signed again). The epoch's counters are then used up a few transfers on: the
/// wallet goes on in the next epoch. A hostile engine's counter past the ceiling stays
/// refused, and a lost record file is rebuilt by the next report from the same chain.
#[test]
fn a_chain_of_paid_deposits_moves_the_top_and_no_counter_below_it_is_signed_again() {
    let c = core("otag-stuffed");
    let dir = std::env::temp_dir().join(format!(
        "yewd-signer-ytr-otag-stuffed-{}",
        std::process::id()
    ));
    let at = |c: &SignerCore, k: [u32; 2]| {
        let mut r = payment();
        r.otag_counters = k;
        ask(c, &r)
    };
    let Response::YugenTransferSigned(t) = at(&c, [0, 1]) else {
        panic!()
    };
    let epoch = transfer::otag_epoch(HA);
    let ovk = own(&c).keys.ovk_view;
    // a deposit an outsider built: the account's tag at counter `k` on output 1
    let deposit = |k: u32| {
        let mut d = Transfer::decode(&hex::decode(&t.transfer).unwrap()).unwrap();
        d.otag[0] = transfer::otag(&ovk, epoch, k);
        yewd_proto::YugenOtagEvidence {
            height: HA + 2,
            transfer: hex::encode(d.encode()),
            j: 1,
            c: k,
        }
    };
    let stuffed: Vec<u32> = (0..)
        .map(|k| 18 + 19 * k)
        .take_while(|&k| k < OTAG_SIGN_BOUND)
        .collect();
    let report = |c: &SignerCore, ks: &[u32]| {
        let mut top = following(0);
        for chunk in ks.chunks(yewd_proto::YUGEN_OTAG_REPORT_MAX) {
            top = c.handle(&Envelope::new(Request::YugenOtagReport(
                yewd_proto::YugenOtagReport {
                    tip: None,
                    epoch,
                    activation: 16,
                    hits: chunk.iter().map(|&k| deposit(k)).collect(),
                },
            )));
        }
        top
    };
    let last = *stuffed.last().unwrap();
    assert_eq!(report(&c, &stuffed), following(last + 1));
    // below the top, between the deposits: refused (sixth review round, 7)
    for k in [[2, 3], [4, 5], [last - 1, last]] {
        assert!(matches!(at(&c, k), Response::Refused(_)), "{k:?}");
    }
    // the pairs from the top to the ceiling, none skipped
    let mut k = last + 1;
    while k + 1 < OTAG_SIGN_BOUND {
        assert!(
            matches!(at(&c, [k, k + 1]), Response::YugenTransferSigned(_)),
            "{k}"
        );
        k += 2;
    }
    // the last counter with one below the top: refused (before: signed, a tag twice)
    assert!(matches!(
        at(&c, [OTAG_SIGN_BOUND - 1, 6]),
        Response::Refused(_)
    ));
    // the ceiling stays: a counter past it is refused whatever the top
    assert!(matches!(at(&c, [7, OTAG_SIGN_BOUND]), Response::Refused(_)));
    // a fresh account's record: the hostile engine's 4095 is refused
    let fresh = core("otag-stuffed-fresh");
    assert!(matches!(
        at(&fresh, [OTAG_SIGN_BOUND - 1, 0]),
        Response::Refused(_)
    ));
    // the record is lost (the file removed): a counter past the gap is refused until the
    // report, which brings the record back along the same chain
    drop(c);
    std::fs::remove_file(dir.join(yewd_signer::yugenotag::FILE)).unwrap();
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &dir).unwrap();
    assert!(matches!(at(&c, [100, 101]), Response::Refused(_)));
    assert!(
        matches!(report(&c, &stuffed), Response::YugenOtagState(s) if s.top == last + 1 && !s.complete)
    );
    assert!(matches!(at(&c, [100, 101]), Response::Refused(_)));
}

/// Seventh review round, B: the record is complete above the epoch of its first signature's
/// `anchor + 95` (`born_epoch`). There a report is not followed, so deposits that carry the
/// account's tags (paid for by someone holding the outgoing viewing key) no longer use the
/// epoch up: the top moves by the signer's own signatures only, each pair exactly the next.
/// At or below it (and before any signature: a restore) a report is still followed. The
/// record and `born_epoch` survive a restart.
#[test]
fn a_complete_epoch_ignores_reports_and_an_incomplete_one_follows_them() {
    const E: u32 = yewd_proto::YUGEN_OTAG_EPOCH_BLOCKS;
    let at = |c: &SignerCore, ha: u32, k: [u32; 2]| {
        let mut r = payment();
        r.anchor_height = ha;
        r.otag_counters = k;
        ask(c, &r)
    };
    let signed_at = |c: &SignerCore, ha: u32, k: [u32; 2]| match at(c, ha, k) {
        Response::YugenTransferSigned(t) => t,
        other => panic!("{ha} {k:?}: {other:?}"),
    };
    let report = |c: &SignerCore, ha: u32, hits: Vec<yewd_proto::YugenOtagEvidence>| {
        c.handle(&Envelope::new(Request::YugenOtagReport(
            yewd_proto::YugenOtagReport {
                tip: None,
                epoch: transfer::otag_epoch(ha),
                activation: 16,
                hits,
            },
        )))
    };
    let state = |top: u32, complete: bool| {
        Response::YugenOtagState(yewd_proto::YugenOtagState { top, complete })
    };
    // a deposit at anchor `ha` with the account's own tag at counter `k` on output 1, as a
    // holder of the outgoing viewing key can pay for (built from a signed transfer at `ha`)
    let planted = |c: &SignerCore, t: &YugenTransferSigned, ha: u32, k: u32| {
        let mut d = Transfer::decode(&hex::decode(&t.transfer).unwrap()).unwrap();
        d.otag[0] = transfer::otag(&own(c).keys.ovk_view, transfer::otag_epoch(ha), k);
        yewd_proto::YugenOtagEvidence {
            height: ha + 2,
            transfer: hex::encode(d.encode()),
            j: 1,
            c: k,
        }
    };
    let (h0, h1, h2) = (HA, E + HA, 2 * E + HA);
    let c = core("otag-born");
    let dir =
        std::env::temp_dir().join(format!("yewd-signer-ytr-otag-born-{}", std::process::id()));
    let file = dir.join(yewd_signer::yugenotag::FILE);
    // before any signature (a restore): followed
    let t0 = signed_at(&c, h0, [0, 1]);
    let born = |f: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(f).unwrap()).unwrap()
            ["born_epoch"]
            .clone()
    };
    assert_eq!(
        born(&file),
        serde_json::json!(0),
        "the first signature's epoch of anchor + 95"
    );
    // epoch 0 is not complete: a report of real tags above the top is followed (2 -> 20)
    assert_eq!(
        report(&c, h0, vec![planted(&c, &t0, h0, 19)]),
        state(20, false)
    );
    // epoch 1 is complete: the same kind of report is not followed, nor even read
    let t1 = signed_at(&c, h1, [0, 1]);
    assert_eq!(
        report(&c, h1, vec![planted(&c, &t1, h1, 19)]),
        state(2, true)
    );
    assert_eq!(
        report(
            &c,
            h1,
            vec![planted(&c, &t1, h1, 2), planted(&c, &t1, h1, 3)]
        ),
        state(2, true)
    );
    let mut junk = planted(&c, &t1, h1, 2);
    junk.transfer = "zz".into();
    assert_eq!(
        report(&c, h1, vec![junk]),
        state(2, true),
        "hits are not read"
    );
    // the next signature is exactly the top and the one after, none skipped, none twice
    for k in [[19, 20], [20, 21], [0, 1], [1, 2], [3, 4]] {
        assert!(matches!(at(&c, h1, k), Response::Refused(_)), "{k:?}");
    }
    signed_at(&c, h1, [2, 3]);
    // a planted chain all the way to the ceiling changes nothing: the wallet goes on
    let chain: Vec<_> = (0..)
        .map(|k| 23 + 20 * k)
        .take_while(|&k| k < OTAG_SIGN_BOUND)
        .map(|k| planted(&c, &t1, h1, k))
        .collect();
    assert_eq!(report(&c, h1, chain), state(4, true));
    signed_at(&c, h1, [4, 5]);
    // epoch 2 too, and born_epoch is never changed by later signatures or reports
    signed_at(&c, h2, [0, 1]);
    assert_eq!(born(&file), serde_json::json!(0));
    // after a restart: the same
    drop(c);
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &dir).unwrap();
    assert_eq!(
        report(&c, h1, vec![planted(&c, &t1, h1, 6)]),
        state(6, true)
    );
    assert_eq!(
        report(&c, h0, vec![planted(&c, &t0, h0, 21)]),
        state(22, false)
    );
    signed_at(&c, h1, [6, 7]);
    // the first signature at an anchor in the last 95 blocks of epoch 0: the tip may be in
    // epoch 1 already, so epoch 1 is not complete (reports there are followed); epoch 2 is
    let n = core("otag-born-edge");
    let late = E - 16;
    let tl = signed_at(&n, late, [0, 1]);
    let ndir = std::env::temp_dir().join(format!(
        "yewd-signer-ytr-otag-born-edge-{}",
        std::process::id()
    ));
    assert_eq!(
        born(&ndir.join(yewd_signer::yugenotag::FILE)),
        serde_json::json!(1)
    );
    let t1 = signed_at(&n, h1, [0, 1]);
    assert_eq!(
        report(&n, h1, vec![planted(&n, &t1, h1, 15)]),
        state(16, false)
    );
    let t2 = signed_at(&n, h2, [0, 1]);
    assert_eq!(
        report(&n, h2, vec![planted(&n, &t2, h2, 15)]),
        state(2, true)
    );
    let _ = tl;
    // a record written before born_epoch (the tops only): followed until its next signature
    let account = serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap())
        .unwrap()["account"]
        .clone();
    drop(c);
    std::fs::write(
        &file,
        serde_json::json!({"format": "yewd-signer-yugen-otag-1", "account": account, "tops": {"1": 8}}).to_string(),
    )
    .unwrap();
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &dir).unwrap();
    assert_eq!(
        report(&c, h1, vec![planted(&c, &t1, h1, 9)]),
        state(10, false)
    );
    signed_at(&c, h1, [10, 11]);
    assert_eq!(born(&file), serde_json::json!(1));
    let t2 = signed_at(&c, h2, [0, 1]);
    assert_eq!(
        report(&c, h2, vec![planted(&c, &t2, h2, 5)]),
        state(2, true)
    );
    // Eighth review round, 4: a record that never signs (a wallet that only receives, a
    // restore, a lost file) is born at its FIRST CONTACT, from the façade's tip. Before, it
    // followed reports in every epoch, so planted deposits stalled it epoch after epoch.
    drop(c);
    std::fs::remove_file(&file).unwrap();
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), &dir).unwrap();
    let report_at =
        |c: &SignerCore, ha: u32, tip: u32, hits: Vec<yewd_proto::YugenOtagEvidence>| {
            c.handle(&Envelope::new(Request::YugenOtagReport(
                yewd_proto::YugenOtagReport {
                    tip: Some(tip),
                    epoch: transfer::otag_epoch(ha),
                    activation: 16,
                    hits,
                },
            )))
        };
    // the first contact, in epoch 1: its tags on chain are followed (the restore path)
    assert_eq!(
        report_at(&c, h1, h1 + 10, vec![planted(&c, &t1, h1, 9)]),
        state(10, false)
    );
    assert_eq!(
        born(&file),
        serde_json::json!(1),
        "born at the first contact"
    );
    // an earlier epoch is still recovered from the chain
    assert_eq!(
        report_at(&c, h0, h1 + 11, vec![planted(&c, &t0, h0, 3)]),
        state(4, false)
    );
    // the next epoch is complete without a single signature: planted tags are not followed
    assert_eq!(
        report_at(&c, h2, h2 + 10, vec![planted(&c, &t2, h2, 15)]),
        state(0, true)
    );
    signed_at(&c, h2, [0, 1]);
    assert_eq!(born(&file), serde_json::json!(1), "never changed after");
}

/// The two workspaces' constants are one (decision record Y-W13 §5.3): the engine's
/// (`yewd/yugen/wallet/tests/otag_counters.rs`) are checked against the same file, and
/// `OTAG_GAP` is also yugen-ref's own, which the signer builds with.
/// Seventh review round, A2: a payment that replaces an earlier signed one names a nullifier
/// of that one; the signer signs only when the transfer it rebuilds spends it as a note of
/// this account. The nullifier compared is the signer's own for the note spend: the dummy
/// spend's nullifier, another note's, or free bytes do not pass.
#[test]
fn a_replacement_is_signed_only_when_it_spends_the_named_note() {
    let c = core("mustspend");
    let first = signed(&c, &payment());
    assert_eq!(first.nullifiers.len(), 2);
    let (note_nf, dummy_nf) = (first.nullifiers[0].clone(), first.nullifiers[1].clone());
    // the same note spent again (another amount): signed, and it carries the same nullifier
    let mut again = payment();
    again.must_spend_nfs = vec![note_nf.clone()];
    let second = signed(&c, &again);
    assert!(second.nullifiers.contains(&note_nf));
    assert_ne!(
        second.transfer, first.transfer,
        "new counters: another transfer"
    );
    // the transfer's bytes carry the nullifier fields at bytes 4..36 and 36..68 (spec 7.1)
    assert_eq!(&second.transfer[8..72], second.nullifiers[0]);
    assert_eq!(&second.transfer[72..136], second.nullifiers[1]);
    // another note of the account: not the named one
    let mut other = payment();
    other.spends[0] = YugenSpend::Note {
        d: D,
        v: NOTE_V,
        rho: hex::encode([0x77; 48]),
        rcm: hex::encode(RCM),
    };
    other.must_spend_nfs = vec![note_nf.clone()];
    refused(&c, &other, refuse::GATE, "does not spend the note");
    // the dummy spend's nullifier does not count as a note
    let mut dummy = payment();
    dummy.must_spend_nfs = vec![dummy_nf];
    refused(&c, &dummy, refuse::GATE, "does not spend the note");
    // not a nullifier, and more than two
    let mut bad = payment();
    bad.must_spend_nfs = vec!["zz".into()];
    refused(&c, &bad, refuse::MALFORMED, "must_spend_nfs");
    let mut many = payment();
    many.must_spend_nfs = vec![note_nf.clone(), note_nf.clone(), note_nf];
    refused(&c, &many, refuse::MALFORMED, "at most two");
}

/// Seventh review round, A2: the canonical recipient of an address text. The full form, the
/// short form, either with a payment request, in capitals, and the full address as hex all
/// name one recipient (the short hash of the static address); another wallet's address is
/// another; text that is not a Yugen address is refused. `request` says whether the text
/// carries a payment request (such an address is not listed as the account's static one).
#[test]
fn one_recipient_has_one_key_whatever_form_its_address_is_typed_in() {
    let c = core("recipientkey");
    let key = |t: &str| match c.handle(&Envelope::new(Request::YugenRecipientKey(t.into()))) {
        Response::YugenRecipientKey(k) => Some(k),
        _ => None,
    };
    let to = recipient();
    let req = request();
    let full = text(Some(&to), None, None);
    let k = key(&full).unwrap();
    assert_eq!(k.key, hex::encode(to.short()));
    assert!(!k.request);
    for t in [
        text(None, Some(&to), None),
        text(None, Some(&to), None).to_uppercase(),
        format!("  {full} "),
        hex::encode(to.to_bytes()),
    ] {
        assert_eq!(key(&t).unwrap(), k, "{t}");
    }
    for t in [
        text(Some(&to), None, Some(&req)),
        text(None, Some(&to), Some(&req)),
    ] {
        let r = key(&t).unwrap();
        assert_eq!(r.key, k.key);
        assert!(r.request);
    }
    let other = account(&[9u8; 32]).full_address(0, ADDR_FLAG_ONCHAIN, vec![]);
    assert_ne!(key(&text(Some(&other), None, None)).unwrap().key, k.key);
    assert!(key("not an address").is_none());
}

#[test]
fn the_counter_constants_are_the_engines() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../qa/fixtures/yugen-constants.json"
    );
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    assert_eq!(v["OTAG_SIGN_BOUND"], OTAG_SIGN_BOUND);
    assert_eq!(v["OTAG_GAP"], yewd_proto::OTAG_GAP);
    assert_eq!(yewd_proto::OTAG_GAP, yugen_ref::params::OTAG_GAP);
}
