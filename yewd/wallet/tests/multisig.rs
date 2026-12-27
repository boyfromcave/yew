// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon multisig on yewd (beta7 CL-19): the ten `pqmultisig_*` calls' names, shapes and error
//! names as ycash6 answers them (`src/rpc/pqmultisig.cpp`, `src/wallet/rpcpqmultisig.cpp`), a
//! 2-of-3 between three yewd wallets on the mock node, and the signer's refusal of a preview that
//! is not the container's.

mod common;

use std::collections::BTreeSet;

use common::*;

const COIN: i64 = 100_000_000;

/// Three phrases, three co-signers (BIP 39 vectors).
const PHRASES: [&str; 3] = [
    PHRASE,
    "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
];

/// ycash6's result fields, call by call (the `pushKV`s of the two source files).
const CREATE_KEYS: &[&str] = &[
    "address",
    "policyhash",
    "scriptPubKey",
    "scheme",
    "k",
    "n",
    "keys",
    "record",
    "spendsize",
];
const DECODE_KEYS: &[&str] = &[
    "version",
    "network",
    "branchid",
    "address",
    "k",
    "n",
    "inputs",
    "outputs",
    "fee",
    "expiryheight",
    "signers",
    "have",
    "need",
    "complete",
    "amounts",
];
const COMBINE_KEYS: &[&str] = &["container", "have", "need", "complete"];
const FINALIZE_KEYS: &[&str] = &["hex", "txid", "size", "complete", "sent"];
const NEWKEY_KEYS: &[&str] = &["address", "scheme", "pubkey", "keyhash", "index"];
const GETKEY_KEYS: &[&str] = &["address", "scheme", "pubkey", "keyhash"];
const IMPORT_KEYS: &[&str] = &["address", "k", "n", "mykeys", "searched", "found"];
const LIST_KEYS: &[&str] = &[
    "address",
    "label",
    "k",
    "n",
    "keys",
    "mykeys",
    "balance",
    "unconfirmed",
    "utxocount",
    "record",
];
const NEWTX_KEYS: &[&str] = &[
    "container",
    "fee",
    "inputs",
    "change",
    "expiryheight",
    "need",
    "have",
];
const SIGN_KEYS: &[&str] = &["container", "added", "have", "need", "complete"];

fn keys_of(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn assert_shape(v: &Value, want: &[&str]) {
    assert_eq!(
        keys_of(v),
        want.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
        "{v}"
    );
}

fn wallet(name: &str, phrase: &str) -> Wallet {
    let d = dir(name);
    let sd = d.join("signer");
    std::fs::create_dir_all(&sd).unwrap();
    let core = yewd_signer::sign::SignerCore::open(
        yewd_signer::Keystore::from_mnemonic(Network::Regtest, phrase),
        &sd,
    )
    .unwrap();
    Wallet::open(&d, Network::Regtest, Box::new(CoreSigner(core)), 0).unwrap()
}

fn node() -> MockNode {
    let node = MockNode::default();
    {
        let mut c = node.0.lock().unwrap();
        c.pqready_height = Some(1);
        c.multisig = true;
    }
    genesis(&node);
    node
}

fn mine_next(node: &MockNode, txs: Vec<Vec<u8>>) {
    let height = node.0.lock().unwrap().blocks.len();
    node.mine(txs, u8::try_from(height).unwrap());
}

async fn err(w: &mut Wallet, node: &MockNode, m: &str, p: &[Value]) -> (i64, String) {
    let e = w.call(node, m, p).await.unwrap_err();
    (e.code, e.message)
}

fn name(msg: &str) -> &str {
    msg.split(": ").next().unwrap()
}

/// Three wallets, a 2-of-3 address of their new keys, one coin of 2 YEC at it.
async fn setup(tag: &str) -> (MockNode, Vec<Wallet>, Value, OutPoint) {
    let node = node();
    let mut ws: Vec<Wallet> = (0..3)
        .map(|i| wallet(&format!("ms-{tag}-{i}"), PHRASES[i]))
        .collect();
    let mut keys = Vec::new();
    for w in ws.iter_mut() {
        w.sync(&node).await.unwrap();
        let k = call_json(w, &node, "pqmultisig_newkey", &[]).await;
        assert_shape(&k, NEWKEY_KEYS);
        assert_eq!(k["index"], json!(0));
        assert!(k["address"].as_str().unwrap().starts_with("rqf"));
        let again = call_json(w, &node, "pqmultisig_getkey", &[k["address"].clone()]).await;
        assert_shape(&again, GETKEY_KEYS);
        assert_eq!(again["pubkey"], k["pubkey"]);
        keys.push(k["address"].clone());
    }
    // every member makes the same address, whatever the order
    let a = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_create",
        &[json!(2), json!(keys)],
    )
    .await;
    let rev: Vec<Value> = keys.iter().rev().cloned().collect();
    let b = call_json(
        &mut ws[1],
        &node,
        "pqmultisig_create",
        &[json!(2), json!(rev)],
    )
    .await;
    assert_shape(&a, CREATE_KEYS);
    assert_eq!(a, b);
    assert!(a["address"].as_str().unwrap().starts_with("rqk"));
    let script = hex::decode(a["scriptPubKey"].as_str().unwrap()).unwrap();
    let pay = payment(
        OutPoint {
            txid: [7; 32],
            n: 0,
        },
        script.clone(),
        2 * COIN,
    );
    let coin = OutPoint {
        txid: Transaction::parse(&pay).unwrap().1,
        n: 0,
    };
    mine_next(&node, vec![coinbase(1, vec![0x51], 0), pay]);
    mine_next(&node, vec![coinbase(2, vec![0x51], 0)]);
    for (i, w) in ws.iter_mut().enumerate() {
        w.sync(&node).await.unwrap();
        let r = call_json(
            w,
            &node,
            "pqmultisig_import",
            &[a["record"].clone(), json!("shared")],
        )
        .await;
        assert_shape(&r, IMPORT_KEYS);
        assert_eq!(r["searched"], json!(true));
        assert_eq!(r["found"], json!(1), "wallet {i}");
        assert_eq!(r["mykeys"].as_array().unwrap().len(), 1);
        let l = call_json(w, &node, "pqmultisig_list", &[]).await;
        assert_shape(&l[0], LIST_KEYS);
        assert_eq!(zat(&l[0]["balance"]), 2 * COIN, "wallet {i}");
        assert_eq!(l[0]["utxocount"], json!(1));
        // a multisig coin is post-quantum, FN-DSA-512, counted with the watch-only coins
        let t = call_json(w, &node, "z_gettotalbalance", &[json!(1), json!(true)]).await;
        assert_eq!(zat(&t["transparent_pq"]), 2 * COIN);
        assert_eq!(zat(&t["transparent_ecc"]), 0);
        let s2 = t["pq_by_scheme"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["pqscheme"] == json!(2))
            .unwrap();
        assert_eq!(zat(&s2["transparent_pq"]), 2 * COIN);
    }
    (node, ws, a, coin)
}

#[tokio::test(flavor = "current_thread")]
async fn two_of_three_between_three_wallets() {
    let (node, mut ws, a, coin) = setup("2of3").await;
    let to = call_json(&mut ws[0], &node, "getnewaddress", &[]).await;
    let tx = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_newtx",
        &[
            a["address"].clone(),
            json!([{"address": to, "amount": 1.5}]),
        ],
    )
    .await;
    assert_shape(&tx, NEWTX_KEYS);
    assert_eq!(tx["need"], json!(2));
    assert_eq!(tx["inputs"][0]["txid"], json!(txid_hex(&coin.txid)));
    let d = call_json(
        &mut ws[1],
        &node,
        "pqmultisig_decode",
        &[tx["container"].clone()],
    )
    .await;
    assert_shape(&d, DECODE_KEYS);
    assert_eq!(d["amounts"], json!("checked"));
    assert_eq!(d["have"], json!(0));
    assert_eq!(zat(&d["fee"]), zat(&tx["fee"]));
    assert!(d["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["ismultisigchange"] == json!(true)));

    // an incomplete container is not finalized
    let (c, m) = err(
        &mut ws[0],
        &node,
        "pqmultisig_finalize",
        &[tx["container"].clone()],
    )
    .await;
    assert_eq!((c, name(&m)), (-8, "pqmultisig-incomplete"));

    // wallets 1 and 2 sign apart, then combine
    let s1 = call_json(
        &mut ws[1],
        &node,
        "pqmultisig_sign",
        &[tx["container"].clone()],
    )
    .await;
    assert_shape(&s1, SIGN_KEYS);
    assert_eq!(
        (
            s1["added"].clone(),
            s1["have"].clone(),
            s1["complete"].clone()
        ),
        (json!(1), json!(1), json!(false))
    );
    // signing again adds nothing and gives the container back
    let again = call_json(
        &mut ws[1],
        &node,
        "pqmultisig_sign",
        &[s1["container"].clone()],
    )
    .await;
    assert_eq!(
        (again["added"].clone(), again["container"].clone()),
        (json!(0), s1["container"].clone())
    );
    let s2 = call_json(
        &mut ws[2],
        &node,
        "pqmultisig_sign",
        &[tx["container"].clone()],
    )
    .await;
    let c = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_combine",
        &[json!([s1["container"], s2["container"]])],
    )
    .await;
    assert_shape(&c, COMBINE_KEYS);
    assert_eq!(
        (c["have"].clone(), c["complete"].clone()),
        (json!(2), json!(true))
    );
    let swapped = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_combine",
        &[json!([s2["container"], s1["container"]])],
    )
    .await;
    assert_eq!(swapped["container"], c["container"]);
    let f = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_finalize",
        &[c["container"].clone(), json!(true)],
    )
    .await;
    assert_shape(&f, FINALIZE_KEYS);
    assert_eq!(f["sent"], json!(true));
    let sent = node.0.lock().unwrap().sent.clone();
    assert_eq!(sent.last().unwrap(), f["hex"].as_str().unwrap());
    let (signed, id) =
        Transaction::parse(&hex::decode(f["hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(f["txid"], json!(txid_hex(&id)));
    assert_eq!(signed.vin[0].prevout, coin);
}

#[tokio::test(flavor = "current_thread")]
async fn names_and_errors_of_ycash6() {
    let (node, mut ws, a, _) = setup("errors").await;
    let w = &mut ws[0];
    let keys = a["keys"].clone();
    let cases: Vec<(&str, Vec<Value>, i64, &str)> = vec![
        (
            "pqmultisig_create",
            vec![json!(2), json!([keys[0]])],
            -8,
            "pqmultisig-n-out-of-range",
        ),
        (
            "pqmultisig_create",
            vec![json!(0), keys.clone()],
            -8,
            "pqmultisig-k-out-of-range",
        ),
        (
            "pqmultisig_create",
            vec![json!(2), json!([keys[0], keys[0]])],
            -8,
            "pqmultisig-duplicate-key",
        ),
        (
            "pqmultisig_create",
            vec![json!(2), json!([keys[0], "rqsnotakey"])],
            -8,
            "pqmultisig-key-invalid",
        ),
        (
            "pqmultisig_create",
            vec![json!("2"), keys.clone()],
            -3,
            "k is a number",
        ),
        (
            "pqmultisig_decode",
            vec![json!("WVBNVAEC")],
            -8,
            "pqmultisig-container-malformed",
        ),
        (
            "pqmultisig_decode",
            vec![json!(5)],
            -8,
            "pqmultisig-container-malformed",
        ),
        (
            "pqmultisig_combine",
            vec![json!([])],
            -8,
            "pqmultisig-container-malformed",
        ),
        (
            "pqmultisig_getkey",
            vec![json!("nope")],
            -8,
            "pqmultisig-key-invalid",
        ),
        (
            "pqmultisig_getkey",
            vec![keys[1].clone()],
            -8,
            "pqmultisig-no-key",
        ),
        (
            "pqmultisig_import",
            vec![json!("{")],
            -8,
            "pqmultisig-record-mismatch",
        ),
        (
            "pqmultisig_newtx",
            vec![json!("nope"), json!([])],
            -8,
            "pqmultisig-unknown-policy",
        ),
        (
            "pqmultisig_sign",
            vec![json!("")],
            -8,
            "pqmultisig-container-malformed",
        ),
    ];
    for (m, p, code, want) in cases {
        let (c, msg) = err(w, &node, m, &p).await;
        assert_eq!((c, name(&msg)), (code, want), "{m} {p:?}: {msg}");
    }
    // a record whose address is another
    let mut rec = a["record"].clone();
    rec["k"] = json!(1);
    let (c, msg) = err(w, &node, "pqmultisig_import", &[rec]).await;
    assert_eq!((c, name(&msg)), (-8, "pqmultisig-record-mismatch"));
    // a node without the multisig forms
    node.0.lock().unwrap().multisig = false;
    for m in ["pqmultisig_create", "pqmultisig_list", "pqmultisig_newkey"] {
        let (c, msg) = err(w, &node, m, &[]).await;
        assert_eq!((c, name(&msg)), (-8, "pqmultisig-not-active"), "{m}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn signer_refuses_a_preview_that_is_not_the_container() {
    let (node, mut ws, a, coin) = setup("preview").await;
    let to = call_json(&mut ws[0], &node, "getnewaddress", &[]).await;
    let tx = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), json!([{"address": to, "amount": 1}])],
    )
    .await;
    let text = tx["container"].as_str().unwrap();
    let draft = yew_core::multisig_send::MultisigDraft::from_text(Network::Regtest, text).unwrap();
    let mut preview = draft.view().lines(Network::Regtest, true);
    let pay = node
        .0
        .lock()
        .unwrap()
        .txs
        .iter()
        .flatten()
        .find(|t| Transaction::parse(t).unwrap().1 == coin.txid)
        .cloned()
        .unwrap();
    let req = |preview: Vec<String>| {
        yewd_proto::Request::SignMultisig(yewd_proto::MultisigSignRequest {
            container: text.to_string(),
            parents: vec![hex::encode(&pay)],
            next_height: 4,
            branch_id: 0x5051_5231,
            multisig: true,
            keys: vec![0],
            preview,
        })
    };
    let sd = dir("ms-preview-signer");
    std::fs::create_dir_all(&sd).unwrap();
    let core = yewd_signer::sign::SignerCore::open(
        yewd_signer::Keystore::from_mnemonic(Network::Regtest, PHRASES[1]),
        &sd,
    )
    .unwrap();
    // the same lines: signed
    match core.handle(&yewd_proto::Envelope::new(req(preview.clone()))) {
        yewd_proto::Response::MultisigSigned(s) => assert_eq!(s.added, 1),
        other => panic!("{other:?}"),
    }
    // one line changed (an amount shown that is not the bytes'): refused
    preview[1] = preview[1].replace('1', "9");
    match core.handle(&yewd_proto::Envelope::new(req(preview))) {
        yewd_proto::Response::Refused(r) => assert_eq!(r.code, yew_core::refuse::PREVIEW_MISMATCH),
        other => panic!("{other:?}"),
    }
}

/// MS 4.3: `newtx` locks the coins it picks, so two drafts never spend the same coin
/// (ycash6 `BuildPQMultisigSpend` `LockCoin`); `pqmultisig_list` still counts locked coins.
#[tokio::test(flavor = "current_thread")]
async fn newtx_locks_the_coins_it_picks() {
    let (node, mut ws, a, coin) = setup("locks").await;
    let script = hex::decode(a["scriptPubKey"].as_str().unwrap()).unwrap();
    let pay = payment(
        OutPoint {
            txid: [8; 32],
            n: 0,
        },
        script,
        2 * COIN,
    );
    mine_next(&node, vec![coinbase(3, vec![0x51], 0), pay]);
    mine_next(&node, vec![coinbase(4, vec![0x51], 0)]);
    let w = &mut ws[0];
    w.sync(&node).await.unwrap();
    let to = call_json(w, &node, "getnewaddress", &[]).await;
    let out = json!([{"address": to, "amount": 1.5}]);
    let t1 = call_json(
        w,
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), out.clone()],
    )
    .await;
    let t2 = call_json(
        w,
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), out.clone()],
    )
    .await;
    let (i1, i2) = (&t1["inputs"][0], &t2["inputs"][0]);
    assert_ne!((&i1["txid"], &i1["vout"]), (&i2["txid"], &i2["vout"]));
    // both coins are locked now: a third draft has nothing to spend
    assert!(w
        .call(
            &node,
            "pqmultisig_newtx",
            &[a["address"].clone(), out.clone()]
        )
        .await
        .is_err());
    // naming a locked coin is refused as ycash6 refuses it
    let named = json!({"inputs": [{"txid": txid_hex(&coin.txid), "vout": 0}]});
    let (c, m) = err(
        w,
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), out, named],
    )
    .await;
    assert_eq!(c, -8);
    assert!(m.contains("is locked (lockunspent)"), "{m}");
    let l = call_json(w, &node, "pqmultisig_list", &[]).await;
    assert_eq!(zat(&l[0]["balance"]), 4 * COIN);
    assert_eq!(l[0]["utxocount"], json!(2));
}

/// ycash6 `ReleasePQMultisigLocks`: a coin `newtx` locked stays locked below the draft's expiry
/// height and is picked again once the tip reaches it.
#[tokio::test(flavor = "current_thread")]
async fn newtx_lock_ends_at_the_expiry_height() {
    let (node, mut ws, a, coin) = setup("lockexpiry").await;
    let w = &mut ws[0];
    let to = call_json(w, &node, "getnewaddress", &[]).await;
    let out = json!([{"address": to, "amount": 1.5}]);
    let opts = json!({"expirydelta": 4});
    let t1 = call_json(
        w,
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), out.clone(), opts.clone()],
    )
    .await;
    let expiry = t1["expiryheight"].as_u64().unwrap();
    let tip = || node.0.lock().unwrap().blocks.len() as u64 - 1;
    while tip() + 1 < expiry {
        mine_next(&node, vec![coinbase(tip() as u32 + 1, vec![0x51], 0)]);
        w.sync(&node).await.unwrap();
        assert!(
            w.call(
                &node,
                "pqmultisig_newtx",
                &[a["address"].clone(), out.clone(), opts.clone()]
            )
            .await
            .is_err(),
            "locked at tip {}",
            tip()
        );
    }
    mine_next(&node, vec![coinbase(tip() as u32 + 1, vec![0x51], 0)]);
    w.sync(&node).await.unwrap();
    assert_eq!(tip(), expiry);
    let t2 = call_json(
        w,
        &node,
        "pqmultisig_newtx",
        &[a["address"].clone(), out, opts],
    )
    .await;
    assert_eq!(t2["inputs"][0]["txid"], json!(txid_hex(&coin.txid)));
}

/// MS 4.3 / MS-6a: a coin paid to a co-signer key's own `rqf…` address is the wallet's own
/// post-quantum coin, spendable, and `pqmultisig_list` does not count it.
#[tokio::test(flavor = "current_thread")]
async fn coins_at_a_cosigner_key_address_are_the_wallets() {
    let node = node();
    let mut w = wallet("ms-cosigner-addr", PHRASES[0]);
    w.sync(&node).await.unwrap();
    let k = call_json(&mut w, &node, "pqmultisig_newkey", &[]).await;
    let hash: [u8; 32] = hex::decode(k["keyhash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let id = yew_core::pq::PqKeyId { scheme: 2, hash };
    let script = yew_core::pq::pqpkh_script(&id).unwrap();
    let pay = payment(
        OutPoint {
            txid: [9; 32],
            n: 0,
        },
        script,
        3 * COIN,
    );
    mine_next(&node, vec![coinbase(1, vec![0x51], 0), pay]);
    mine_next(&node, vec![coinbase(2, vec![0x51], 0)]);
    w.sync(&node).await.unwrap();
    let t = call_json(&mut w, &node, "z_gettotalbalance", &[json!(1)]).await;
    assert_eq!(zat(&t["transparent_pq"]), 3 * COIN);
    assert_eq!(
        call_json(&mut w, &node, "pqmultisig_list", &[]).await,
        json!([])
    );
    // it spends as any post-quantum coin, signed with the co-signer key
    w.chain.falcon_active = Some(true);
    let to = call_json(&mut w, &node, "getnewaddress", &[]).await;
    let opid = call_json(
        &mut w,
        &node,
        "z_sendmany",
        &[
            k["address"].clone(),
            json!([{"address": to, "amount": 1.0}]),
            json!(1),
        ],
    )
    .await;
    let r = call_json(&mut w, &node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(r[0]["status"], json!("success"), "{r}");
}

/// ycash6 `pqmultisig_import`: the rescan starts at `startheight`, not at genesis.
#[tokio::test(flavor = "current_thread")]
async fn import_rescans_from_startheight() {
    let node = node();
    let mut ws: Vec<Wallet> = (0..2)
        .map(|i| wallet(&format!("ms-start-{i}"), PHRASES[i]))
        .collect();
    let mut keys = Vec::new();
    for w in ws.iter_mut() {
        w.sync(&node).await.unwrap();
        keys.push(call_json(w, &node, "pqmultisig_newkey", &[]).await["address"].clone());
    }
    let a = call_json(
        &mut ws[0],
        &node,
        "pqmultisig_create",
        &[json!(2), json!(keys)],
    )
    .await;
    let script = hex::decode(a["scriptPubKey"].as_str().unwrap()).unwrap();
    let early = payment(
        OutPoint {
            txid: [10; 32],
            n: 0,
        },
        script.clone(),
        COIN,
    );
    mine_next(&node, vec![coinbase(1, vec![0x51], 0), early]);
    let late = payment(
        OutPoint {
            txid: [11; 32],
            n: 0,
        },
        script,
        2 * COIN,
    );
    mine_next(&node, vec![coinbase(2, vec![0x51], 0), late]);
    mine_next(&node, vec![coinbase(3, vec![0x51], 0)]);
    for (w, start, want) in [(0usize, 2, 2 * COIN), (1, 1, 3 * COIN)] {
        let w = &mut ws[w];
        w.sync(&node).await.unwrap();
        call_json(
            w,
            &node,
            "pqmultisig_import",
            &[a["record"].clone(), json!(""), json!(true), json!(start)],
        )
        .await;
        let l = call_json(w, &node, "pqmultisig_list", &[]).await;
        assert_eq!(zat(&l[0]["balance"]), want, "startheight {start}");
    }
}

fn txid_hex(b: &[u8; 32]) -> String {
    yew_core::tx::txid_hex(b)
}
