// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `z_sendmany` between every address type on the mock chain (beta2 D-2, D-4, D-5): every source
//! (ECC transparent, SLH-DSA, FN-DSA, Sapling) to every recipient type, the change destination of
//! each, the post-quantum fee on the real signature size, the post-quantum signatures checked
//! against their ZIP-243 digests under the Vault branch, the Yellowback outputs never spent as
//! plain YEC, and a refused send never broadcast again. The signer is the real signer core; the
//! Sapling parts are proven with the local Sapling parameters.

mod common;

use common::*;
use std::future::Future;
use yew_core::pq::PqKeyId;

const VAULT_BRANCH: u32 = 0x6d5b7a31;
const COIN: i64 = 100_000_000;

struct Fix {
    node: MockNode,
    w: Wallet,
    ecc: String,
    slh: String,
    fn_: String,
    zaddr: String,
}

fn addr_script(a: &str) -> Vec<u8> {
    yewd_wallet::rpc::parse_taddr_script(Network::Regtest, a).unwrap()
}

/// A wallet on a chain past the Vault activation (Falcon on), funded with 5 YEC at its first SLH-DSA
/// and FN-DSA keys and at its ECC address (and four more coins of 1 YEC there), each in its own coin.
async fn fixture(name: &str) -> Fix {
    yewd_wallet::set_falcon_height(1);
    let node = MockNode::default();
    node.0.lock().unwrap().vault_height = Some(1);
    genesis(&node);
    let d = dir(name);
    let mut w = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    w.sync(&node).await.unwrap();
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let ecc = text(w.call(&node, "getnewaddress", &[]).await.unwrap());
    let slh = text(
        w.call(&node, "getnewaddress", &[json!("pqslh")])
            .await
            .unwrap(),
    );
    let fn_ = text(
        w.call(&node, "getnewaddress", &[json!("pq")])
            .await
            .unwrap(),
    );
    assert!(
        fn_.starts_with("rqf") && slh.starts_with("rqs"),
        "{fn_} {slh}"
    );
    let zaddr = text(w.call(&node, "z_getnewaddress", &[]).await.unwrap());
    let foreign = |n: u32| OutPoint { txid: [9; 32], n };
    node.mine(
        vec![
            coinbase(1, vec![0x51], 0),
            payment(foreign(0), addr_script(&ecc), 5 * COIN),
            payment(foreign(1), addr_script(&slh), 5 * COIN),
            payment(foreign(2), addr_script(&fn_), 5 * COIN),
            payment(foreign(3), addr_script(&ecc), COIN),
            payment(foreign(4), addr_script(&ecc), COIN),
            payment(foreign(5), addr_script(&ecc), COIN),
            payment(foreign(6), addr_script(&ecc), COIN),
        ],
        0,
    );
    w.sync(&node).await.unwrap();
    Fix {
        node,
        w,
        ecc,
        slh,
        fn_,
        zaddr,
    }
}

impl Fix {
    /// `z_sendmany from [{address, amount}] 1 fee policy`, run to its end: the txid, or the
    /// operation's (code, message), or the call's own refusal.
    async fn send(
        &mut self,
        from: &str,
        to: &[(&str, i64)],
        fee: Option<i64>,
        policy: Option<&str>,
    ) -> Result<String, (i64, String)> {
        let amounts: Vec<Value> = to
            .iter()
            .map(|(a, v)| json!({"address": a, "amount": *v as f64 / COIN as f64}))
            .collect();
        let mut p = vec![json!(from), json!(amounts), json!(1)];
        p.push(fee.map_or(Value::Null, |f| json!(f as f64 / COIN as f64)));
        if let Some(pol) = policy {
            p.push(json!(pol));
        }
        let opid = match self.w.call(&self.node, "z_sendmany", &p).await {
            Ok(v) => v.text().trim_matches('"').to_string(),
            Err(e) => return Err((e.code, e.message)),
        };
        let r = call_json(
            &mut self.w,
            &self.node,
            "z_getoperationresult",
            &[json!([opid])],
        )
        .await;
        let r = &r[0];
        match r["status"].as_str() {
            Some("success") => Ok(r["result"]["txid"].as_str().unwrap().to_string()),
            _ => Err((
                r["error"]["code"].as_i64().unwrap(),
                r["error"]["message"].as_str().unwrap().to_string(),
            )),
        }
    }

    /// The last transaction handed to `sendrawtransaction`.
    fn last_sent(&self) -> (Transaction, Vec<u8>) {
        let hexs = self.node.0.lock().unwrap().sent.last().cloned().unwrap();
        let raw = hex::decode(hexs).unwrap();
        (Transaction::parse(&raw).unwrap().0, raw)
    }

    fn mine(&mut self) {
        let txs: Vec<Vec<u8>> = {
            let c = self.node.0.lock().unwrap();
            c.mempool.iter().map(|(_, t)| t.clone()).collect()
        };
        let h = self.node.0.lock().unwrap().blocks.len() as u32;
        let mut all = vec![coinbase(h, vec![0x51], 0)];
        all.extend(txs);
        self.node.mine(all, 0);
    }

    async fn mine_sync(&mut self) {
        self.mine();
        self.w.sync(&self.node).await.unwrap();
    }

    async fn zbalance(&mut self, a: &str) -> i64 {
        let v = self
            .w
            .call(
                &self.node,
                "z_getbalance",
                &[json!(a), json!(1), json!(true)],
            )
            .await
            .unwrap();
        v.text().parse().unwrap()
    }

    /// The value of a wallet coin, by outpoint, from the transactions the wallet has seen.
    fn prevout(&self, txid: &[u8; 32], n: u32) -> (Vec<u8>, i64) {
        let id = yew_core::tx::txid_hex(txid);
        let coin = self
            .w
            .coins
            .iter()
            .find(|c| c.txid == id && c.vout == n)
            .unwrap_or_else(|| panic!("{id}:{n} is not a wallet coin"));
        (coin.script.clone(), coin.value)
    }
}

/// Every post-quantum input of a transparent-only `tx` carries a valid signature by the key its
/// coin names, over the ZIP-243 digest under the Vault branch (SIGHASH_ALL).
fn check_pq_signatures(f: &Fix, tx: &Transaction) {
    assert!(!tx.shielded.any());
    for (i, vin) in tx.vin.iter().enumerate() {
        let (script, value) = f.prevout(&vin.prevout.txid, vin.prevout.n);
        let Some(id) = yew_core::pq::pqpkh_of(&script) else {
            continue;
        };
        let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&vin.script_sig)
            .unwrap_or_else(|| panic!("input {i}: a TX_PQPKH scriptSig"));
        let (sig, pk) = (&sig, &pk);
        assert_eq!(*sig.last().unwrap(), 1, "SIGHASH_ALL");
        assert_eq!(PqKeyId::of(id.scheme, pk), id, "input {i}: the coin's key");
        let digest = tx.sighash(i, &script, value, 1, VAULT_BRANCH).unwrap();
        assert!(
            yew_core::pq::verify(id.scheme, pk, &sig[..sig.len() - 1], &digest),
            "input {i}: the signature verifies"
        );
    }
}

/// A post-quantum input of a transaction with a Sapling part: its signature verifies over
/// librustzcash's ZIP-243 digest of the broadcast bytes (hashShieldedSpends / hashShieldedOutputs
/// and valueBalance included) under the Vault branch.
fn check_pq_signature_with_sapling(f: &Fix, raw: &[u8], tx: &Transaction) {
    use zcash_primitives::transaction::sighash::SignableInput;
    let branch = zcash_protocol::consensus::BranchId::try_from(VAULT_BRANCH).unwrap();
    let full = zcash_primitives::transaction::Transaction::read(raw, branch).unwrap();
    assert!(full.sapling_bundle().is_some());
    let bundle = full.transparent_bundle().unwrap();
    for (i, vin) in tx.vin.iter().enumerate() {
        let (script, value) = f.prevout(&vin.prevout.txid, vin.prevout.n);
        let id = yew_core::pq::pqpkh_of(&script).unwrap();
        // a 35-byte script: one length byte, then the script (Script::read's encoding)
        let mut enc = vec![script.len() as u8];
        enc.extend_from_slice(&script);
        let s = zcash_transparent::address::Script::read(&enc[..]).unwrap();
        let input = zcash_transparent::sighash::SignableInput::from_parts(
            bundle,
            zcash_transparent::sighash::SighashType::ALL,
            i,
            &s,
            &s,
            zcash_protocol::value::Zatoshis::from_u64(value as u64).unwrap(),
        )
        .unwrap();
        let digest: [u8; 32] = zcash_primitives::transaction::sighash_v4::v4_signature_hash(
            &*full,
            &SignableInput::Transparent(input),
        )
        .as_bytes()
        .try_into()
        .unwrap();
        let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&vin.script_sig).unwrap();
        assert_eq!(PqKeyId::of(id.scheme, &pk), id);
        assert!(
            yew_core::pq::verify(id.scheme, &pk, &sig[..sig.len() - 1], &digest),
            "input {i}: the signature verifies over the digest with the Sapling part"
        );
        // (yew-core's transparent-only digest refuses a transaction with shielded parts)
        assert!(tx.sighash(i, &script, value, 1, VAULT_BRANCH).is_err());
    }
}

/// The address matrix: every source type to every recipient type, the change destination of each
/// (a PQ source's change back to the source address, D-4; an ECC source's to a new internal key;
/// a Sapling source's to itself), the fee, and the post-quantum signatures.
#[tokio::test]
async fn address_matrix_every_source_to_every_recipient() {
    let mut f = fixture("matrix").await;
    // the Sapling source's notes: 2 YEC from the ECC address (the signer's Sapling build)
    let zaddr = f.zaddr.clone();
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    assert_eq!(f.zbalance(&zaddr).await, 2 * COIN);
    // the recipients: foreign ECC and PQ addresses of both schemes, and this wallet's Sapling one
    let r_ecc = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let r_slh = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: 1,
            hash: [0x44; 32],
        },
    )
    .unwrap();
    let r_fn = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: 2,
            hash: [0x55; 32],
        },
    )
    .unwrap();
    let sources = [
        ("ecc", f.ecc.clone()),
        ("slh", f.slh.clone()),
        ("fn", f.fn_.clone()),
        ("sapling", zaddr.clone()),
    ];
    let recipients = [
        ("ecc", r_ecc.clone()),
        ("slh", r_slh.clone()),
        ("fn", r_fn.clone()),
        ("sapling", zaddr.clone()),
    ];
    let amount = COIN / 10;
    for (sk, src) in &sources {
        for (rk, to) in &recipients {
            if sk == rk && *sk == "sapling" {
                continue; // Sapling to itself: the existing path, not a type move
            }
            let what = format!("{sk} -> {rk}");
            let z_before = f.zbalance(&zaddr).await;
            let txid = f
                .send(src, &[(to.as_str(), amount)], None, None)
                .await
                .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            let (tx, raw) = f.last_sent();
            assert_eq!(
                yew_core::tx::txid_hex(&Transaction::parse(&raw).unwrap().1),
                txid,
                "{what}"
            );
            // the recipient's output
            if *rk == "sapling" {
                assert!(
                    tx.shielded.outputs >= 2,
                    "{what}: the Sapling output, padded"
                );
            } else {
                let s = addr_script(to);
                assert!(
                    tx.vout
                        .iter()
                        .any(|o| o.script_pubkey == s && o.value == amount),
                    "{what}: the payment"
                );
            }
            // the inputs and the change
            let src_script = (*sk != "sapling").then(|| addr_script(src));
            let mut in_value = 0;
            for vin in &tx.vin {
                let (s, v) = f.prevout(&vin.prevout.txid, vin.prevout.n);
                assert_eq!(
                    Some(&s),
                    src_script.as_ref(),
                    "{what}: spends only its source"
                );
                in_value += v;
            }
            let t_out: i64 = tx.vout.iter().map(|o| o.value).sum();
            match *sk {
                "slh" | "fn" => {
                    // D-4: the change returns to the source address
                    let change: Vec<_> = tx
                        .vout
                        .iter()
                        .filter(|o| Some(&o.script_pubkey) == src_script.as_ref())
                        .collect();
                    assert_eq!(change.len(), 1, "{what}: one change output, to the source");
                    assert!(tx.shielded.spends == 0);
                    let fee = in_value - t_out - if *rk == "sapling" { amount } else { 0 };
                    let min = if *sk == "slh" { 27_000 } else { 5_500 };
                    assert!(fee >= min, "{what}: fee {fee} >= {min}");
                    assert!(fee <= min + 2 * 500 + 2_000, "{what}: fee {fee} near {min}");
                    if *rk != "sapling" {
                        check_pq_signatures(&f, &tx);
                    } else {
                        check_pq_signature_with_sapling(&f, &raw, &tx);
                    }
                }
                "ecc" => {
                    // an ECC source's change: a new key of the internal chain
                    let change = tx
                        .vout
                        .iter()
                        .find(|o| f.w.book.is_change_script(&o.script_pubkey))
                        .unwrap_or_else(|| panic!("{what}: ECC change"));
                    assert!(change.value > 0);
                }
                _ => {
                    // a Sapling source: no transparent input, its change a note back to it
                    assert!(tx.vin.is_empty(), "{what}");
                    assert!(tx.shielded.spends >= 1, "{what}");
                }
            }
            f.mine_sync().await;
            if *sk == "sapling" || *rk == "sapling" {
                let z_after = f.zbalance(&zaddr).await;
                if *rk == "sapling" {
                    assert_eq!(z_after - z_before, amount, "{what}: the note arrived");
                } else {
                    assert!(z_after < z_before - amount, "{what}: the change note");
                }
            }
        }
    }
}

/// A post-quantum source never spends an output YED holds (`yed_reserved`, the coin lock's
/// equivalent here): not a token the index lists, not an output of an unconfirmed transaction
/// carrying a Yellowback payload; and while the node cannot answer for its index, it spends
/// nothing (ycash6 `YellowbackInputRefusal`).
#[tokio::test]
async fn pq_source_never_spends_a_yellowback_output() {
    let mut f = fixture("tokens").await;
    let fn_ = f.fn_.clone();
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    // the FN-DSA address's only coin is a token: nothing to spend
    let coin =
        f.w.coins
            .iter()
            .find(|c| c.script == addr_script(&fn_))
            .unwrap()
            .clone();
    {
        // Yellowback live and healthy, the index listing the token
        let mut c = f.node.0.lock().unwrap();
        c.yed_info = Some(json!({"healthy": true, "unhealthyReason": ""}));
        c.tokens = vec![json!({"txid": coin.txid, "vout": coin.vout})];
    }
    let e = f.send(&fn_, &[(&to, COIN)], None, None).await.unwrap_err();
    assert_eq!(
        e,
        (
            -6,
            "Insufficient transparent funds, no UTXOs found for taddr from address.".into()
        )
    );
    // with a plain coin beside it, only the plain coin is spent
    f.node.mine(
        vec![
            coinbase(2, vec![0x51], 0),
            payment(
                OutPoint {
                    txid: [8; 32],
                    n: 0,
                },
                addr_script(&fn_),
                3 * COIN,
            ),
        ],
        0,
    );
    f.w.sync(&f.node).await.unwrap();
    f.send(&fn_, &[(&to, COIN)], None, None).await.unwrap();
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vin.len(), 1);
    assert_ne!(
        (
            yew_core::tx::txid_hex(&tx.vin[0].prevout.txid),
            tx.vin[0].prevout.n
        ),
        (coin.txid.clone(), coin.vout),
        "the token is not spent"
    );
    f.mine_sync().await;
    // an unconfirmed output of a transaction with a Yellowback payload (minconf 0 reaches it)
    let mut t = Transaction::new_v4();
    t.vin.push(TxIn::new(OutPoint {
        txid: [7; 32],
        n: 0,
    }));
    t.vout.push(TxOut {
        value: 2 * COIN,
        script_pubkey: addr_script(&f.slh),
    });
    t.vout.push(TxOut {
        value: 0,
        // an OP_RETURN that is not a vault act: a Yellowback payload to yed_reserved
        script_pubkey: vec![0x6a, 0x04, 0x59, 0x45, 0x44, 0x00],
    });
    f.node.to_mempool(t.serialize().unwrap());
    f.w.sync(&f.node).await.unwrap();
    // spend everything the SLH-DSA address has at minconf 0 and more: the payload output is not counted
    let slh = f.slh.clone();
    let amounts = vec![json!({"address": to, "amount": 6.0})];
    let opid =
        f.w.call(
            &f.node,
            "z_sendmany",
            &[json!(slh), json!(amounts), json!(0)],
        )
        .await
        .unwrap()
        .text();
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_getoperationresult",
        &[json!([opid.trim_matches('"')])],
    )
    .await;
    let msg = r[0]["error"]["message"].as_str().unwrap().to_string();
    assert_eq!(
        msg,
        "Insufficient transparent funds, have 5.00, need 6.00001"
    );
    // the index cannot answer: nothing is spent as plain YEC
    f.node.0.lock().unwrap().tokens_error = Some((
        -26,
        "yellowback-unhealthy: a test reason; restart with -reindex-yellowback".into(),
    ));
    let sent_before = f.node.0.lock().unwrap().sent.len();
    let e = f.send(&slh, &[(&to, COIN)], None, None).await.unwrap_err();
    assert_eq!(
        e,
        (
            -4,
            "refusing to spend as plain YEC while the Yellowback index is unhealthy (a test reason): the wallet's YED coin locks cannot be trusted; restart with -reindex-yellowback".into()
        )
    );
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent_before);
    // Yellowback not live (-32601): this wallet has held YED (the sync saw its token), so it
    // cannot tell its YED outputs from plain YEC there; -yellowback=0 acknowledges it
    {
        let mut c = f.node.0.lock().unwrap();
        c.yed_info = None;
        c.tokens_error = Some((-32601, "Method not found".into()));
    }
    assert!(f.w.st.yed_held);
    let e = f.send(&slh, &[(&to, COIN)], None, None).await.unwrap_err();
    assert_eq!(e, (-4, yewd_wallet::build::HELD_YED_REFUSAL.into()));
    f.w.opts.yellowback_ack = true;
    f.send(&slh, &[(&to, COIN)], None, None).await.unwrap();
}

/// A send the node refuses fails its operation, is not recorded, and is never broadcast again (no
/// reaccept at the next start, audit H1's class); its coins stay spendable.
#[tokio::test]
async fn a_refused_send_is_never_broadcast_again() {
    let mut f = fixture("refused").await;
    let slh = f.slh.clone();
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    f.node.0.lock().unwrap().reject = Some("absurdly-high-fee".into());
    let e = f.send(&slh, &[(&to, COIN)], None, None).await.unwrap_err();
    assert_eq!(
        e,
        (
            -4,
            "SendTransaction: Transaction commit failed:: absurdly-high-fee (-26)".into()
        )
    );
    let (refused, raw) = f.last_sent();
    let refused_id = yew_core::tx::txid_hex(&Transaction::parse(&raw).unwrap().1);
    assert!(!f.w.st.wtx.contains_key(&refused_id), "not recorded");
    assert_eq!(f.node.0.lock().unwrap().sent.len(), 1, "one attempt");
    // a restart: the wallet reaccepts its unconfirmed transactions; the refused one is not among them
    f.node.0.lock().unwrap().reject = None;
    let d = dir("refused");
    let mut w2 = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    w2.sync(&f.node).await.unwrap();
    let sent = f.node.0.lock().unwrap().sent.clone();
    assert_eq!(sent.len(), 1, "nothing broadcast at the restart");
    assert!(f.node.0.lock().unwrap().mempool.is_empty());
    // the coin it would have spent is still spendable
    f.w = w2;
    f.send(&slh, &[(&to, COIN)], None, None).await.unwrap();
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vin[0].prevout, refused.vin[0].prevout);
}

/// The call's refusals and the privacy policy of a PQ party, with ycash6 92e434626's strings.
#[tokio::test]
async fn pq_refusals_fees_and_privacy() {
    let mut f = fixture("refusals").await;
    let (slh, fn_, zaddr) = (f.slh.clone(), f.fn_.clone(), f.zaddr.clone());
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let other_pq = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: 2,
            hash: [0x66; 32],
        },
    )
    .unwrap();
    let e = f
        .send(&other_pq, &[(&to, COIN)], None, None)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        (
            -5,
            "From address does not belong to this node, post-quantum key not found.".into()
        )
    );
    // a memo to a PQ recipient
    let p = [
        json!(f.ecc),
        json!([{"address": other_pq, "amount": 1.0, "memo": "00"}]),
    ];
    let e = f.w.call(&f.node, "z_sendmany", &p).await.unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (-8, "Memos cannot be sent to transparent addresses.")
    );
    // a PQ recipient below its dust threshold
    let dust = 3 * (100 * (8 + 1 + 35 + yew_core::params::pq_spend_input_size(2) as i64) / 1000);
    let e = f
        .send(&f.ecc.clone(), &[(&other_pq, dust - 1)], None, None)
        .await
        .unwrap_err();
    assert_eq!(e.0, -8);
    assert_eq!(e.1, "Invalid parameter, amount 0.00000497 is below the dust threshold 0.00000498 of a post-quantum output");
    // an explicit fee below what the PQ spend needs, and one above the cap
    let e = f
        .send(&slh, &[(&to, COIN)], Some(1_000), None)
        .await
        .unwrap_err();
    assert_eq!(e.0, -8);
    assert_eq!(
        e.1,
        "Fee 0.00001 is below the 0.00027 this post-quantum spend needs"
    );
    let e = f
        .send(&slh, &[(&to, COIN)], Some(20_000_000), None)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        (-8, "Fee 0.20 is above the 0.10 cap on a post-quantum spend (-maxtxfee, or $2 at the attested price, at most -yellowbackmaxtxfee)".into())
    );
    // privacy (D-5): PQ -> Sapling without change needs AllowRevealedSenders, with the D-4 change
    // AllowFullyTransparent; a PQ recipient needs AllowRevealedRecipients
    let exact = 5 * COIN - 5_500 - 1_000; // FN input, two padded Sapling outputs
    let e = f
        .send(
            &fn_,
            &[(&zaddr, exact)],
            None,
            Some("AllowRevealedRecipients"),
        )
        .await
        .unwrap_err();
    assert_eq!(e, (-4, "Failed to build transaction: The specified privacy policy, AllowRevealedRecipients, does not permit the creation of the requested transaction. Select AllowRevealedSenders or weaker to allow this transaction to be constructed.".into()));
    let e = f
        .send(&fn_, &[(&zaddr, COIN)], None, Some("AllowRevealedSenders"))
        .await
        .unwrap_err();
    assert_eq!(e, (-4, "Failed to build transaction: The specified privacy policy, AllowRevealedSenders, does not permit the creation of the requested transaction. Select AllowFullyTransparent or weaker to allow this transaction to be constructed.".into()));
    let e = f
        .send(&fn_, &[(&zaddr, COIN)], None, Some("FullPrivacy"))
        .await
        .unwrap_err();
    assert_eq!(e.0, -8);
    assert_eq!(e.1, "Could not send to the Sapling shielded pool without spending non-Sapling funds, which would reveal transaction amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit with the `privacyPolicy` parameter set to `AllowRevealedAmounts` or weaker if you wish to allow this transaction to proceed anyway.");
    let e = f
        .send(&fn_, &[(&to, COIN)], None, Some("AllowRevealedAmounts"))
        .await
        .unwrap_err();
    assert_eq!(e.0, -8);
    assert_eq!(e.1, "This transaction would have transparent recipients, which is not enabled by default because it will publicly reveal transaction recipients and amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit with the `privacyPolicy` parameter set to `AllowRevealedRecipients` or weaker if you wish to allow this transaction to proceed anyway.");
    let txid = f
        .send(&fn_, &[(&zaddr, exact)], None, Some("AllowRevealedSenders"))
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(tx.vout.is_empty(), "no change: {txid}");
    f.mine_sync().await;
    assert_eq!(f.zbalance(&zaddr).await, exact);
}

/// More post-quantum inputs than one transaction may carry: refused before signing.
#[tokio::test]
async fn more_than_100_pq_inputs_are_refused() {
    let mut f = fixture("inputs").await;
    let fn_ = f.fn_.clone();
    let coins: Vec<Vec<u8>> = (0..101u32)
        .map(|n| payment(OutPoint { txid: [6; 32], n }, addr_script(&fn_), 10_000_000))
        .collect();
    let mut block = vec![coinbase(2, vec![0x51], 0)];
    block.extend(coins);
    f.node.mine(block, 0);
    f.w.sync(&f.node).await.unwrap();
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    // 5 YEC + 101 x 0.1: all 102 coins are needed for 15 YEC and the fee of their inputs
    let e = f
        .send(&fn_, &[(&to, 15 * COIN)], None, None)
        .await
        .unwrap_err();
    assert_eq!(e, (-4, "This send needs 102 post-quantum inputs, more than the 100 one transaction may carry; combine the address's coins first with z_mergetoaddress".into()));
    assert!(f.node.0.lock().unwrap().sent.is_empty());
}

// ------------------------------------------------------------------ vault_lock "from" (D-3)

impl Fix {
    async fn lock(&mut self, from: Option<Value>) -> Result<Value, (i64, String)> {
        let mut p = json!({
            "tag": "TEST",
            "setid": "11".repeat(32),
            "delay": 1,
            "ownerheight": 1000,
            "amount": 1.0,
        });
        if let Some(f) = from {
            p["from"] = f;
        }
        match self.w.call(&self.node, "vault_lock", &[p]).await {
            Ok(v) => Ok(serde_json::from_str(&v.text()).unwrap()),
            Err(e) => Err((e.code, e.message)),
        }
    }
}

/// vault_lock funded from each address type: the V first, the inputs only the from address's
/// coins (or its notes), the change back to it, the fee per its rule, the PQ signatures valid.
#[tokio::test]
async fn vault_lock_from_every_address_type() {
    let mut f = fixture("lockfrom").await;
    let zaddr = f.zaddr.clone();
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    for (kind, from) in [
        ("ecc", f.ecc.clone()),
        ("slh", f.slh.clone()),
        ("fn", f.fn_.clone()),
        ("sapling", zaddr.clone()),
    ] {
        let z_before = f.zbalance(&zaddr).await;
        let r = f
            .lock(Some(json!(from)))
            .await
            .unwrap_or_else(|e| panic!("{kind}: {e:?}"));
        let (tx, raw) = f.last_sent();
        assert_eq!(
            r["txid"].as_str().unwrap(),
            yew_core::tx::txid_hex(&Transaction::parse(&raw).unwrap().1)
        );
        assert_eq!(tx.vout[0].value, COIN, "{kind}: the V first");
        assert!(yew_core::vault::parse_vault(&tx.vout[0].script_pubkey).is_some());
        if kind == "sapling" {
            assert!(tx.vin.is_empty() && tx.shielded.spends >= 1, "{kind}");
            assert_eq!(tx.vout.len(), 1, "{kind}: the change is a note");
            f.mine_sync().await;
            let fee = z_before - COIN - f.zbalance(&zaddr).await;
            assert_eq!(fee, 10_000, "{kind}: max(10,000, conventional)");
            continue;
        }
        let only = addr_script(&from);
        let mut in_value = 0;
        for vin in &tx.vin {
            let (s, v) = f.prevout(&vin.prevout.txid, vin.prevout.n);
            assert_eq!(s, only, "{kind}: spends only its from address");
            in_value += v;
        }
        assert_eq!(tx.vout.len(), 2, "{kind}: the V and the change");
        assert_eq!(
            tx.vout[1].script_pubkey, only,
            "{kind}: change back to from (D-4)"
        );
        let fee = in_value - tx.output_total();
        let want = match kind {
            "slh" => 27_000, // 54 ZIP-317 actions of one SLH-DSA input
            _ => 10_000,     // VAULT_RPC_FEE (an FN-DSA input: 11 actions, 5,500)
        };
        assert_eq!(fee, want, "{kind}: fee");
        if kind != "ecc" {
            check_pq_signatures(&f, &tx);
        }
        f.mine_sync().await;
    }
    // "" and no from: the default funding, the wallet's transparent P2PKH coins
    f.lock(Some(json!(""))).await.unwrap();
    let (tx, _) = f.last_sent();
    for vin in &tx.vin {
        let (s, _) = f.prevout(&vin.prevout.txid, vin.prevout.n);
        assert!(yew_core::script::p2pkh_hash(&s).is_some());
    }
}

/// The locked outpoints (`listlockunspent`) as `txid:n`.
async fn locked(f: &mut Fix) -> std::collections::BTreeSet<String> {
    call_json(&mut f.w, &f.node, "listlockunspent", &[])
        .await
        .as_array()
        .unwrap()
        .iter()
        .map(|o| format!("{}:{}", o["txid"].as_str().unwrap(), o["vout"]))
        .collect()
}

/// Audit L-1 (ycash6 src/rpc/vault.cpp `FundScope`, `Broadcast`; qa wallet_beta2_followups2.py
/// `lock_lifetime`): a vault_lock funded by default leaves no coin lock, whether the node accepts
/// it (its inputs are spent by a mempool transaction, then mined) or refuses it (its inputs are
/// free again); a coin locked with lockunspent stays locked throughout. Before: the inputs `Fund`
/// chose stayed locked until an unlock or a restart.
#[tokio::test]
async fn vault_lock_default_funding_leaves_no_coin_lock() {
    let mut f = fixture("locklife").await;
    let ecc = f.ecc.clone();
    let unspent = call_json(
        &mut f.w,
        &f.node,
        "listunspent",
        &[json!(1), json!(9999999), json!([ecc])],
    )
    .await;
    let kept = unspent.as_array().unwrap()[0].clone();
    f.w.call(
        &f.node,
        "lockunspent",
        &[
            json!(false),
            json!([{"txid": kept["txid"], "vout": kept["vout"]}]),
        ],
    )
    .await
    .unwrap();
    let before = locked(&mut f).await;
    assert_eq!(before.len(), 1);
    // refused by the node: nothing stays locked
    f.node.0.lock().unwrap().reject = Some("bad-txns-test".into());
    let e = f.lock(None).await.unwrap_err();
    assert!(e.1.contains("bad-txns-test"), "{e:?}");
    f.node.0.lock().unwrap().reject = None;
    assert_eq!(
        locked(&mut f).await,
        before,
        "a refused lock leaves its coins free"
    );
    // accepted: no lock, the inputs spent by the unconfirmed lock
    let r = f.lock(None).await.unwrap();
    let (tx, _) = f.last_sent();
    assert_eq!(
        r["txid"].as_str().unwrap(),
        yew_core::tx::txid_hex(&tx.txid().unwrap())
    );
    assert_eq!(
        locked(&mut f).await,
        before,
        "an accepted lock holds no coin lock"
    );
    let free: std::collections::BTreeSet<String> =
        call_json(&mut f.w, &f.node, "listunspent", &[json!(0)])
            .await
            .as_array()
            .unwrap()
            .iter()
            .map(|o| format!("{}:{}", o["txid"].as_str().unwrap(), o["vout"]))
            .collect();
    for vin in &tx.vin {
        let op = format!(
            "{}:{}",
            yew_core::tx::txid_hex(&vin.prevout.txid),
            vin.prevout.n
        );
        assert!(!free.contains(&op), "{op}: spent by the unconfirmed lock");
    }
    f.mine_sync().await;
    assert_eq!(locked(&mut f).await, before);
}

/// A node whose `sendrawtransaction` never answers (a hung backend): a vault RPC waiting on it is
/// cancelled by the client (hyper drops the service future).
struct HangSend(MockNode);

impl yewd_wallet::node::Node for HangSend {
    fn call<'a>(&'a self, method: &'a str, params: Value) -> yewd_wallet::node::NodeFuture<'a> {
        if method == "sendrawtransaction" {
            return Box::pin(std::future::pending());
        }
        self.0.call(method, params)
    }
}

fn lock_params() -> Value {
    json!({"tag": "TEST", "setid": "11".repeat(32), "delay": 1, "ownerheight": 1000, "amount": 1.0})
}

/// Review M1: a vault RPC whose future is dropped part-way (the client disconnected or timed out
/// while the node was being asked to accept the lock) leaves no coin lock: the fund scope ends in
/// its guard's `Drop`. Before: the scope ended only when the call returned, so the coins `Fund`
/// chose stayed locked, also across a restart (the locks are written to `wallet.json`).
#[tokio::test]
async fn a_cancelled_vault_call_leaves_no_coin_lock() {
    let mut f = fixture("lockcancel").await;
    let hang = HangSend(f.node.clone());
    let r = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        f.w.call(&hang, "vault_lock", &[lock_params()]),
    )
    .await;
    assert!(r.is_err(), "the call waits on the hung node");
    assert_eq!(f.node.0.lock().unwrap().sent.len(), 0);
    assert!(
        locked(&mut f).await.is_empty(),
        "the dropped call's coins are free"
    );
    // the next call funds from them again and is accepted
    f.lock(None).await.unwrap();
    assert!(locked(&mut f).await.is_empty());
}

/// Review M1: a fund scope left open (the process stopped inside the call: here the call's future
/// is forgotten, so no guard runs) is written with its locks, and is ended by the next vault RPC
/// call, and at the next open of the wallet.
#[tokio::test]
async fn a_stale_fund_scope_is_ended_by_the_next_call_and_at_open() {
    let name = "lockstale";
    let mut f = fixture(name).await;
    let hang = HangSend(f.node.clone());
    let params = [lock_params()];
    let leave_open = |f: &mut Fix| {
        let mut fut = Box::pin(f.w.call(&hang, "vault_lock", &params));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        std::mem::forget(fut);
    };
    leave_open(&mut f);
    let stuck = locked(&mut f).await;
    assert!(
        !stuck.is_empty(),
        "Fund locked the coins and the call never ended"
    );
    // the next vault RPC call ends the stale scope first
    f.lock(None).await.unwrap();
    assert!(
        locked(&mut f).await.is_empty(),
        "{stuck:?} released by the next call"
    );
    // and a restart: the stale scope is on disk with its locks, released at open
    leave_open(&mut f);
    assert!(!locked(&mut f).await.is_empty());
    let node = f.node.clone();
    drop(f);
    let d = std::env::temp_dir().join(format!("yewd-wallet-{}-{name}", std::process::id()));
    let mut w = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    w.sync(&node).await.unwrap();
    let after = call_json(&mut w, &node, "listlockunspent", &[]).await;
    assert_eq!(after, json!([]), "the stale scope is ended at open");
}

/// Review M2: `yed_buildcancel` runs inside a fund scope, as ycashd's (vault.cpp `FundScope`
/// around the cancel's build): a call, whatever its outcome, first ends a scope an earlier call
/// left open and ends its own.
#[tokio::test]
async fn yed_buildcancel_runs_inside_a_fund_scope() {
    let mut f = fixture("cancelscope").await;
    let hang = HangSend(f.node.clone());
    let params = [lock_params()];
    let mut fut = Box::pin(f.w.call(&hang, "vault_lock", &params));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    std::mem::forget(fut);
    assert!(!locked(&mut f).await.is_empty());
    let e =
        f.w.call(
            &f.node,
            "yed_buildcancel",
            &[json!(format!("{}:0", "22".repeat(32)))],
        )
        .await;
    assert!(e.is_err(), "no such intent");
    assert!(locked(&mut f).await.is_empty(), "the scope ended");
}

/// The funding change of a default-funded vault_lock (ycash6 vault.cpp `Fund`: a fresh external
/// key, `NewWalletKey`) is not change by `IsChange` (wallet.cpp:5808, the external key path), so
/// gettransaction lists it sent and received, and it stays out of the address book (ycash6 qa
/// vault_pq_wallet.py, "the funding change"). Before: an internal change key, left out of details.
#[tokio::test]
async fn vault_funding_change_is_listed_sent_and_received() {
    let mut f = fixture("lockchange").await;
    let r = f.lock(None).await.unwrap();
    f.mine_sync().await;
    let txid = r["txid"].as_str().unwrap().to_string();
    let gt = call_json(&mut f.w, &f.node, "gettransaction", &[json!(txid)]).await;
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vout.len(), 2, "the V and the funding change");
    let change = yew_core::keys::encode_p2pkh(
        Network::Regtest,
        &yew_core::script::p2pkh_hash(&tx.vout[1].script_pubkey).unwrap(),
    );
    let mut cats: Vec<String> = gt["details"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["address"].as_str() == Some(change.as_str()))
        .map(|d| d["category"].as_str().unwrap().to_string())
        .collect();
    cats.sort();
    assert_eq!(cats, ["receive", "send"], "{gt}");
    let listed = call_json(&mut f.w, &f.node, "getaddressesbyaccount", &[json!("")]).await;
    assert!(!listed
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a.as_str() == Some(change.as_str())));
}

/// z_mergetoaddress from post-quantum and ECC sources (ycash6 rpcwallet.cpp z_mergetoaddress, beta2
/// D-6; qa wallet_address_matrix.py): a post-quantum address merges its own coins into one output,
/// priced on its size; ANY_TADDR takes ECC coins only; the refusals are ycashd's. Before: only the
/// refusals were served ("use z_sendmany").
#[tokio::test]
async fn z_mergetoaddress_merges_post_quantum_and_ecc_coins() {
    let mut f = fixture("merge").await;
    let to = text_of(
        f.w.call(&f.node, "getnewaddress", &[json!("pqslh")])
            .await
            .unwrap(),
    );
    let merge = |froms: Value, to: &str| {
        vec![
            froms,
            json!(to),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("NoPrivacy"),
        ]
    };
    for (froms, want) in [
        (
            json!([]),
            "Invalid parameter, fromaddresses array is empty.",
        ),
        (
            json!([f.ecc, f.ecc]),
            "Invalid parameter, duplicated address: ",
        ),
        (
            json!(["ANY_TADDR", f.ecc]),
            "Cannot specify specific taddrs when using \"ANY_TADDR\"",
        ),
        (json!([to]), "Could not find any funds to merge."),
    ] {
        let e =
            f.w.call(&f.node, "z_mergetoaddress", &merge(froms, &f.slh))
                .await
                .unwrap_err();
        assert!(e.message.starts_with(want), "{}", e.message);
    }
    // the FN-DSA coin into the new SLH-DSA address
    let fn_ = f.fn_.clone();
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_mergetoaddress",
        &merge(json!([fn_]), &to),
    )
    .await;
    assert_eq!(
        (r["mergingUTXOs"].as_i64(), r["remainingUTXOs"].as_i64()),
        (Some(1), Some(0))
    );
    let opid = r["opid"].as_str().unwrap().to_string();
    let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(res[0]["status"], "success", "{res}");
    let (tx, _) = f.last_sent();
    assert_eq!((tx.vin.len(), tx.vout.len()), (1, 1));
    assert_eq!(tx.vout[0].script_pubkey, addr_script(&to));
    let fee = 5 * COIN - tx.vout[0].value;
    // PQBuilderFee at the default rate (Yellowback not live): the post-quantum spend's floor for one
    // FN-DSA input into one ECC output, exactly (review L2)
    assert_eq!(fee, 5_500, "an FN-DSA input's size-priced fee");
    check_pq_signatures(&f, &tx);
    f.mine_sync().await;
    // ANY_TADDR: the five ECC coins, never a post-quantum one; the default fee
    let ecc_to = text_of(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_mergetoaddress",
        &merge(json!(["ANY_TADDR"]), &ecc_to),
    )
    .await;
    assert_eq!(r["mergingUTXOs"].as_i64(), Some(5));
    let (tx, _) = f.last_sent();
    for vin in &tx.vin {
        let (s, _) = f.prevout(&vin.prevout.txid, vin.prevout.n);
        assert!(yew_core::script::p2pkh_hash(&s).is_some(), "ECC coins only");
    }
    assert_eq!(9 * COIN - tx.vout[0].value, 1_000, "-feepolicy=peroutput");
}

fn text_of(v: yewd_wallet::json::J) -> String {
    v.text().trim_matches('"').to_string()
}

/// vault_lock "from" refusals (ycash-dd 97338f107 / ycash6 554f07fc1 strings), and a PQ from
/// never spends an output YED holds.
#[tokio::test]
async fn vault_lock_from_refusals_and_tokens() {
    let mut f = fixture("lockfromno").await;
    let e = f.lock(Some(json!(7))).await.unwrap_err();
    assert_eq!(e, (-8, "from must be an address string".into()));
    let p2sh = yew_core::keys::encode_p2sh(Network::Regtest, &[0x22; 20]);
    for bad in [p2sh.as_str(), "nonsense"] {
        let e = f.lock(Some(json!(bad))).await.unwrap_err();
        assert_eq!(e, (-5, "bad-address: from: not a transparent P2PKH, post-quantum or Sapling address of this network".into()), "{bad}");
    }
    let foreign_pq = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: 1,
            hash: [0x66; 32],
        },
    )
    .unwrap();
    let foreign_ecc = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    for a in [foreign_pq, foreign_ecc] {
        let e = f.lock(Some(json!(a))).await.unwrap_err();
        assert_eq!(e, (-5, "from: not an address of this wallet".into()), "{a}");
    }
    // an address of this wallet with no coins, and an empty Sapling address
    let empty = yew_core::keys::encode_pq_yec(Network::Regtest, &f.w.book.pq_key(1, 1).unwrap().id)
        .unwrap();
    let e = f.lock(Some(json!(empty))).await.unwrap_err();
    assert_eq!(
        e,
        (
            -6,
            format!("insufficient confirmed funds at {empty}: need 1.0001 more")
        )
    );
    let e = f.lock(Some(json!(f.zaddr.clone()))).await.unwrap_err();
    assert_eq!(
        e,
        (
            -6,
            format!(
                "insufficient-yec: need 1.0001, have 0.00 in confirmed Sapling notes at {}",
                f.zaddr
            )
        )
    );
    // a token is never spent as plain YEC: the FN-DSA address's only coin, named when the address
    // cannot fund the lock without it (ycash-dd 97338f107 vault.cpp:1816)
    let fn_ = f.fn_.clone();
    let coin =
        f.w.coins
            .iter()
            .find(|c| c.script == addr_script(&fn_))
            .unwrap()
            .clone();
    f.node.0.lock().unwrap().tokens = vec![json!({"txid": coin.txid, "vout": coin.vout})];
    let e = f.lock(Some(json!(fn_))).await.unwrap_err();
    assert_eq!(
        e,
        (
            -4,
            format!("from: refusing to spend a Yellowback outpoint as plain YEC: {}:{} (its YED would burn; lock it again with yed_lockcoins)", coin.txid, coin.vout)
        )
    );
    // the index cannot answer: nothing is spent from a transparent or PQ from
    f.node.0.lock().unwrap().tokens_error = Some((
        -26,
        "yellowback-unhealthy: a test reason; restart with -reindex-yellowback".into(),
    ));
    let slh = f.slh.clone();
    let e = f.lock(Some(json!(slh))).await.unwrap_err();
    assert_eq!(e, (-4, "from: refusing to spend as plain YEC while the Yellowback index is unhealthy (a test reason): the wallet's YED coin locks cannot be trusted; restart with -reindex-yellowback".into()));
    assert!(f.node.0.lock().unwrap().sent.is_empty());
}

/// The digest `check_pq_signatures` verifies against (yew-core's ZIP-243 `sighash`) is the node's:
/// it reproduces every `sighashPerInput` of the node-generated `transparent.json` (ycash-dd
/// `gen` vectors, branch 0x6d5b7a31, `core/tests/vectors/PIN`), a digest produced outside the
/// signer's code path. There is no node-generated vector for a transaction with both a
/// post-quantum input and a Sapling part; `check_pq_signature_with_sapling` rests on
/// librustzcash's `v4_signature_hash` (the same algorithm the signer runs, over the re-parsed
/// broadcast bytes).
#[test]
fn node_zip243_vectors_anchor_the_digest_checks() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../core/tests/vectors/transparent.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let txs = v["transactions"].as_array().unwrap();
    assert!(txs.len() >= 10);
    let mut checked = 0;
    for (n, t) in txs.iter().enumerate() {
        let raw = hex::decode(t["unsignedHex"].as_str().unwrap()).unwrap();
        let (tx, _) = Transaction::parse(&raw).unwrap();
        let branch = u32::from_str_radix(t["branchId"].as_str().unwrap(), 16).unwrap();
        assert_eq!(branch, VAULT_BRANCH);
        for (i, p) in t["prevouts"].as_array().unwrap().iter().enumerate() {
            let spk = hex::decode(p["scriptPubKeyHex"].as_str().unwrap()).unwrap();
            let amount = p["valueZat"].as_i64().unwrap();
            let digest = tx.sighash(i, &spk, amount, 1, branch).unwrap();
            assert_eq!(
                hex::encode(digest),
                t["sighashPerInput"][i].as_str().unwrap(),
                "tx {n} input {i}"
            );
            checked += 1;
        }
    }
    assert!(checked >= txs.len());
}

/// Exact fees for an ECC and a Sapling source; ANY_TADDR as the source; several recipient types
/// in one send.
#[tokio::test]
async fn exact_fees_any_taddr_and_mixed_recipients() {
    let mut f = fixture("exact").await;
    let r_ecc = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x61; 20]);
    let r_slh = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: 1,
            hash: [0x62; 32],
        },
    )
    .unwrap();
    let fee_of = |f: &Fix, tx: &Transaction| -> i64 {
        let ins: i64 = tx
            .vin
            .iter()
            .map(|i| f.prevout(&i.prevout.txid, i.prevout.n).1)
            .sum();
        ins - tx.output_total()
    };
    // ECC -> ECC: one input, the payment and the change (ZIP-317: 2 logical actions)
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&r_ecc, COIN)], None, Some("AllowFullyTransparent"))
        .await
        .unwrap();
    // a send with no post-quantum input pays the node's fee for the shape (yew_core node_fee:
    // ycash6's default -feepolicy=peroutput, 1,000 zat up to 50 Sapling outputs), as ycashd does;
    // it used to be ZIP-317's conventional fee
    let (tx, _) = f.last_sent();
    assert_eq!((tx.vin.len(), tx.vout.len()), (1, 2));
    assert_eq!(fee_of(&f, &tx), yew_core::build::any_to_any::node_fee(0));
    assert_eq!(fee_of(&f, &tx), 1_000);
    f.mine_sync().await;
    // ANY_TADDR -> ECC + SLH-DSA + Sapling in one send
    let zaddr = f.zaddr.clone();
    let r = f
        .send(
            "ANY_TADDR",
            &[(&r_ecc, COIN / 10), (&r_slh, COIN / 10), (&zaddr, 2 * COIN)],
            None,
            Some("AllowFullyTransparent"),
        )
        .await;
    r.unwrap();
    let (tx, _) = f.last_sent();
    // one 5 YEC input; the ECC and PQ payments and the ECC change and two Sapling outputs: the
    // node's 1,000 zat (ZIP-317's conventional fee would be 3,000, 6 actions)
    assert_eq!(
        (tx.vin.len(), tx.vout.len(), tx.shielded.outputs),
        (1, 3, 2)
    );
    assert_eq!(fee_of(&f, &tx) - 2 * COIN, 1_000);
    for (a, v) in [(&r_ecc, COIN / 10), (&r_slh, COIN / 10)] {
        let s = addr_script(a);
        assert!(
            tx.vout.iter().any(|o| o.script_pubkey == s && o.value == v),
            "{a}"
        );
    }
    let (s, _) = f.prevout(&tx.vin[0].prevout.txid, tx.vin[0].prevout.n);
    assert!(
        yew_core::script::p2pkh_hash(&s).is_some(),
        "ANY_TADDR spends ECC coins"
    );
    f.mine_sync().await;
    // Sapling -> ECC: one spend, the payment, the change note (padded outputs)
    let before = f.zbalance(&zaddr).await;
    f.send(
        &zaddr,
        &[(&r_ecc, COIN / 10)],
        None,
        Some("AllowRevealedRecipients"),
    )
    .await
    .unwrap();
    f.mine_sync().await;
    // one spend, two (padded) outputs, one transparent output: the node's 1,000 zat (ZIP-317's
    // conventional fee would be 1,500, 3 actions)
    assert_eq!(before - f.zbalance(&zaddr).await - COIN / 10, 1_000);
}

/// Review L3: the fee a post-quantum send pays, its folded dust change included, stays within the
/// cap. Change below the dust threshold on an ECC source: another coin is taken (ycash6
/// `LimitToAmount`), and when none is left the send is refused (`DustThresholdError`).
#[tokio::test]
async fn folded_fee_cap_and_change_dust() {
    let mut f = fixture("dustcap").await;
    let slh = f.slh.clone();
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x71; 20]);
    // without a live Yellowback the cap is -maxtxfee's 0.1 YEC; SLH change dust is 2,406 zat
    let fee = 9_999_000;
    let e = f
        .send(&slh, &[(&to, 5 * COIN - fee - 2_000)], Some(fee), None)
        .await
        .unwrap_err();
    assert_eq!(e, (-8, "Fee 0.10001 is above the 0.10 cap on a post-quantum spend (-maxtxfee, or $2 at the attested price, at most -yellowbackmaxtxfee)".into()));
    assert!(f.node.0.lock().unwrap().sent.is_empty());
    // ECC: 30 zat of change on the 5 YEC coin: a 1 YEC coin is added instead
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&to, 5 * COIN - 1_000 - 30)], None, None)
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vin.len(), 2, "no dust change");
    f.mine_sync().await;
    // every ECC coin and still 30 zat of change: refused
    let have: i64 =
        f.w.coins
            .iter()
            .filter(|c| !c.spent && c.script == addr_script(&ecc))
            .map(|c| c.value)
            .sum();
    let n =
        f.w.coins
            .iter()
            .filter(|c| !c.spent && c.script == addr_script(&ecc))
            .count();
    let e = f
        .send(
            &ecc,
            &[(&to, have - yew_core::build::any_to_any::node_fee(0) - 30)],
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!((n, have), (3, 3 * COIN));
    assert_eq!(e, (-8, "Insufficient funds: have 3.00, need 0.00000024 more to avoid creating invalid change output 0.0000003 (dust threshold is 0.00000054); note that coinbase outputs will not be selected if you specify ANY_TADDR, any transparent recipients are included, or if the `privacyPolicy` parameter is not set to `AllowRevealedSenders` or weaker.".into()));
}

/// D-Q-26 (KG-YEWD-PQ-FEE): a post-quantum send whose size-priced fee is above the node's
/// `-maxtxfee` (0.1 YEC) but within the post-quantum cap (`PQMaxTxFee`) is committed with
/// `allowhighfees`, as ycashd's own wallet commits it (`CommitTransaction`,
/// `!PQFeeWithinCap(tx)`): the node behind yewd (ycashd or koganyd) keeps `-maxtxfee` for a
/// `sendrawtransaction` without it and refused every SLH-DSA send at a low attested price. A send
/// without a post-quantum input keeps the node's check, and a fee above the cap is still refused
/// before anything is sent.
#[tokio::test]
async fn pq_send_above_maxtxfee_within_the_cap_is_committed() {
    let mut f = fixture("pq-maxtxfee").await;
    // 0.06 YEC/kB: an SLH-DSA spend (~8.9 kB) pays ~0.53 YEC, an FN-DSA spend (~2 kB) ~0.12 YEC
    let rate = 6_000_000i64;
    let cap = 2 * COIN;
    let max_tx_fee = 10_000_000i64;
    {
        let mut c = f.node.0.lock().unwrap();
        c.max_tx_fee = Some(max_tx_fee);
        c.yed_info = Some(json!({"healthy": true, "unhealthyReason": "",
            "params": {"fees": {"network": {"plain": {"zatPerKB": rate},
                                            "yellowback": {"maxTxFeeZat": cap}}}}}));
    }
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x72; 20]);
    let zaddr = f.zaddr.clone();
    for (src, dst) in [(f.slh.clone(), to.clone()), (f.fn_.clone(), zaddr)] {
        let txid = f
            .send(&src, &[(&dst, COIN)], None, None)
            .await
            .unwrap_or_else(|e| panic!("{src} -> {dst}: {e:?}"));
        let (_, raw) = f.last_sent();
        let fee = f.node.0.lock().unwrap().fee_of(&raw).unwrap();
        assert!(fee > max_tx_fee && fee <= cap, "{src}: fee {fee}");
        assert_eq!(f.node.0.lock().unwrap().allow_high_fees.last(), Some(&true));
        assert!(f
            .node
            .0
            .lock()
            .unwrap()
            .mempool
            .iter()
            .any(|(id, _)| *id == txid));
        f.mine_sync().await;
    }
    // no post-quantum input: the node's -maxtxfee stays on
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&to, COIN)], None, None).await.unwrap();
    assert_eq!(
        f.node.0.lock().unwrap().allow_high_fees.last(),
        Some(&false)
    );
    // a fee above the post-quantum cap is refused by yewd, nothing is sent
    let sent = f.node.0.lock().unwrap().sent.len();
    let slh = f.slh.clone();
    let e = f
        .send(&slh, &[(&to, COIN)], Some(cap + 1), None)
        .await
        .unwrap_err();
    assert_eq!(e, (-8, "Fee 2.00000001 is above the 2.00 cap on a post-quantum spend (-maxtxfee, or $2 at the attested price, at most -yellowbackmaxtxfee)".into()));
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent);
}

/// A call's answer: its text, or its (code, message).
type Answer = Result<String, (i64, String)>;

/// ycash6 `CWallet::CreateTransaction`'s refusal when the ECC coins fall short and the wallet holds
/// post-quantum coins `z_sendmany` would spend (beta2 audit M-1).
fn pq_refusal(pq: i64) -> String {
    format!(
        "Insufficient funds in ordinary transparent addresses; this wallet also holds {} YEC at post-quantum addresses: send from one with z_sendmany, which returns the change to it",
        yewd_wallet::rpc::format_money(pq)
    )
}

impl Fix {
    /// One stock coin-selecting call paying `amount` to `to`.
    async fn stock_send(
        &mut self,
        call: &str,
        to: &str,
        amount: f64,
    ) -> Result<String, (i64, String)> {
        let p = match call {
            "sendtoaddress" => vec![json!(to), json!(amount)],
            "sendmany" => {
                let mut m = serde_json::Map::new();
                m.insert(to.to_string(), json!(amount));
                vec![json!(""), Value::Object(m)]
            }
            _ => {
                let mut raw = Transaction::new_v4();
                raw.vout.push(TxOut {
                    value: (amount * COIN as f64) as i64,
                    script_pubkey: addr_script(to),
                });
                vec![json!(hex::encode(raw.serialize().unwrap()))]
            }
        };
        self.w
            .call(&self.node, call, &p)
            .await
            .map(|v| v.text())
            .map_err(|e| (e.code, e.message))
    }

    /// The three stock coin-selecting calls, each paying `amount` to `to`: (call, its answer).
    async fn stock_sends(&mut self, to: &str, amount: f64) -> Vec<(&'static str, Answer)> {
        let mut out = Vec::new();
        for name in ["sendtoaddress", "sendmany", "fundrawtransaction"] {
            out.push((name, self.stock_send(name, to, amount).await));
        }
        out
    }

    /// The scripts of the coins `tx` spends (every one a wallet coin).
    fn input_scripts(&self, tx: &Transaction) -> Vec<Vec<u8>> {
        tx.vin
            .iter()
            .map(|i| self.prevout(&i.prevout.txid, i.prevout.n).0)
            .collect()
    }

    fn coin_at(&self, a: &str) -> yewd_wallet::Coin {
        self.w
            .coins
            .iter()
            .find(|c| c.script == addr_script(a))
            .unwrap()
            .clone()
    }
}

/// `sendtoaddress`, `sendmany` and `fundrawtransaction` select ordinary (ECC) coins only (beta2
/// audit M-1, review LOW-1, the C++ lines' `SelectCoins`): 8 YEC is covered by the 9 YEC of ECC
/// coins, so no post-quantum coin is spent even though two of the three 5 YEC coins are
/// post-quantum (largest first used to take them, with the change on a new ECC key).
#[tokio::test]
async fn stock_sends_spend_ecc_coins_only() {
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x34; 20]);
    for call in ["sendtoaddress", "sendmany", "fundrawtransaction"] {
        let mut f = fixture(&format!("ecc-only-{call}")).await;
        let ecc = addr_script(&f.ecc.clone());
        let r = f
            .stock_send(call, &to, 8.0)
            .await
            .unwrap_or_else(|e| panic!("{call}: {e:?}"));
        let tx = if call == "fundrawtransaction" {
            let v: Value = serde_json::from_str(&r).unwrap();
            let raw = hex::decode(v["hex"].as_str().unwrap()).unwrap();
            Transaction::parse(&raw).unwrap().0
        } else {
            f.last_sent().0
        };
        let scripts = f.input_scripts(&tx);
        assert!(!scripts.is_empty(), "{call}");
        for s in &scripts {
            assert_eq!(s, &ecc, "{call}: a post-quantum coin was selected");
        }
        // the change, if any, is a new ECC key's (never a post-quantum one)
        for o in &tx.vout {
            assert!(yew_core::pq::pqpkh_of(&o.script_pubkey).is_none(), "{call}");
        }
    }
}

/// ECC coins short, post-quantum coins present: each call refuses with the C++ lines' text and
/// its own code (`sendtoaddress` -4 after SendMoney's checks, `sendmany` -6, `fundrawtransaction`
/// -32603), naming only the post-quantum value `z_sendmany` would spend: no FN-DSA coin before
/// Falcon, no output YED holds, no unconfirmed coin, no locked coin. A YED-bearing ECC output is
/// never selected or counted either. Without such post-quantum coins the errors stay the ordinary
/// insufficient-funds ones. Nothing is broadcast.
#[tokio::test]
async fn stock_sends_name_the_post_quantum_value_when_ecc_coins_fall_short() {
    let mut f = fixture("ecc-short").await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x35; 20]);
    let codes = [
        ("sendtoaddress", -4),
        ("sendmany", -6),
        ("fundrawtransaction", -32603),
    ];
    let expect = |got: Vec<(&'static str, Answer)>, pq: i64| {
        for ((name, r), (n2, c)) in got.into_iter().zip(codes) {
            assert_eq!(name, n2);
            assert_eq!(r, Err((c, pq_refusal(pq))), "{name}");
        }
    };
    // 12 YEC: 9 at ECC, 5 SLH-DSA + 5 FN-DSA
    let got = f.stock_sends(&to, 12.0).await;
    expect(got, 10 * COIN);
    // before Falcon an FN-DSA coin is not one z_sendmany would spend
    f.w.chain.falcon_active = Some(false);
    let got = f.stock_sends(&to, 12.0).await;
    expect(got, 5 * COIN);
    f.w.chain.falcon_active = Some(true);
    // an unconfirmed post-quantum payment is not counted (z_sendmany's minconf 1)
    f.node.to_mempool(payment(
        OutPoint {
            txid: [6; 32],
            n: 0,
        },
        addr_script(&f.slh.clone()),
        3 * COIN,
    ));
    f.w.sync(&f.node).await.unwrap();
    let got = f.stock_sends(&to, 12.0).await;
    expect(got, 10 * COIN);
    // outputs YED holds (Yellowback live, the index listing them): the SLH-DSA coin is not
    // counted, the ECC 5 YEC coin neither counted nor selected
    let (slh_coin, ecc_coin) = (f.coin_at(&f.slh.clone()), f.coin_at(&f.ecc.clone()));
    let ecc_coin =
        f.w.coins
            .iter()
            .find(|c| c.script == ecc_coin.script && c.value == 5 * COIN)
            .unwrap()
            .clone();
    {
        let mut c = f.node.0.lock().unwrap();
        c.yed_info = Some(json!({"healthy": true, "unhealthyReason": ""}));
        c.tokens = vec![
            json!({"txid": slh_coin.txid, "vout": slh_coin.vout}),
            json!({"txid": ecc_coin.txid, "vout": ecc_coin.vout}),
        ];
    }
    // 4.5 YEC: the ECC coins without the token hold 4
    let got = f.stock_sends(&to, 4.5).await;
    expect(got, 5 * COIN);
    assert!(
        f.node.0.lock().unwrap().sent.is_empty(),
        "nothing broadcast"
    );
    // 3 YEC is covered by the ECC coins: the token is not among the inputs
    f.w.call(&f.node, "sendtoaddress", &[json!(to), json!(3.0)])
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(tx
        .vin
        .iter()
        .all(|i| (yew_core::tx::txid_hex(&i.prevout.txid), i.prevout.n)
            != (ecc_coin.txid.clone(), ecc_coin.vout)));
    for s in f.input_scripts(&tx) {
        assert!(yew_core::pq::pqpkh_of(&s).is_none());
    }
}

/// ECC coins short and no post-quantum coin `z_sendmany` would spend (here: locked): the ordinary
/// insufficient-funds errors, unchanged.
#[tokio::test]
async fn stock_sends_without_spendable_pq_coins_keep_the_insufficient_funds_errors() {
    let mut f = fixture("ecc-short-no-pq").await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x36; 20]);
    let (slh, fn_) = (f.coin_at(&f.slh.clone()), f.coin_at(&f.fn_.clone()));
    f.w.call(
        &f.node,
        "lockunspent",
        &[
            json!(false),
            json!([{"txid": slh.txid, "vout": slh.vout}, {"txid": fn_.txid, "vout": fn_.vout}]),
        ],
    )
    .await
    .unwrap();
    let got = f.stock_sends(&to, 12.0).await;
    let want = [
        ("sendtoaddress", (-6, "Insufficient funds")),
        ("sendmany", (-6, "Insufficient funds")),
        ("fundrawtransaction", (-32603, "Insufficient funds")),
    ];
    for ((name, r), (n2, (c, m))) in got.into_iter().zip(want) {
        assert_eq!(name, n2);
        assert_eq!(r, Err((c, m.to_string())), "{name}");
    }
    assert!(f.node.0.lock().unwrap().sent.is_empty());
}

/// Review LOW-2 and LOW-3 of the ECC-only selection: the C++ texts. Every post-quantum coin an
/// output YED holds (Yellowback live): the refusal names them in the node's order instead of a
/// bare "Insufficient funds". The payment covered by the ECC coins but not its fee: the amounts
/// carry the unit (`DisplayMoney`). Nothing is broadcast.
#[tokio::test]
async fn stock_sends_give_the_cpp_yed_and_fee_texts() {
    let mut f = fixture("cpp-texts").await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x37; 20]);
    let (slh, fn_) = (f.coin_at(&f.slh.clone()), f.coin_at(&f.fn_.clone()));
    {
        let mut c = f.node.0.lock().unwrap();
        c.yed_info = Some(json!({"healthy": true, "unhealthyReason": ""}));
        c.tokens = vec![
            json!({"txid": slh.txid, "vout": slh.vout}),
            json!({"txid": fn_.txid, "vout": fn_.vout}),
        ];
    }
    let mut held = [(slh.txid.clone(), slh.vout), (fn_.txid.clone(), fn_.vout)];
    held.sort_by_key(|(t, n)| (yew_core::tx::txid_from_hex(t).unwrap(), *n));
    let list = held
        .iter()
        .map(|(t, n)| format!("{t}:{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let refusal = format!("refusing to spend a Yellowback outpoint as plain YEC: {list} (its YED would burn; lock it again with yed_lockcoins)");
    let got = f.stock_sends(&to, 12.0).await;
    let want = [
        ("sendtoaddress", -6),
        ("sendmany", -6),
        ("fundrawtransaction", -32603),
    ];
    for ((name, r), (n2, c)) in got.into_iter().zip(want) {
        assert_eq!(name, n2);
        assert_eq!(r, Err((c, refusal.clone())), "{name}");
    }
    // 9 YEC of ECC coins pay 9 YEC but not the fee
    let e = f.stock_send("sendtoaddress", &to, 9.0).await.unwrap_err();
    assert_eq!(e, (-6, "Error: Insufficient funds to pay the fee. This transaction needs to spend 9.00 YEC plus a fee of at least 0.0001 YEC, but only 9.00 YEC is available".to_string()));
    assert!(f.node.0.lock().unwrap().sent.is_empty());
}

/// YEWD-PARITY gap 2: a post-quantum input NAMED in `fundrawtransaction` is priced by its real
/// size, as ycashd's `CreateTransaction` prices it with dummy signatures: max(min(max(the
/// ZIP-317 fee, the plain PQ rate x size), PQMaxTxFee()), the ZIP-317 conventional fee), the
/// conventional fee counting the SLH-DSA signature's bytes. It used to be priced as a P2PKH input
/// (10,000 zat, a seventh of the conventional fee alone).
#[tokio::test]
async fn fundrawtransaction_prices_a_named_pq_input_by_size() {
    let mut f = fixture("fund-named-pq").await;
    let rate = 40_000i64;
    let cap = 4_000_000i64;
    {
        let mut c = f.node.0.lock().unwrap();
        c.yed_info = Some(json!({"healthy": true, "unhealthyReason": "",
            "params": {"fees": {"network": {"plain": {"zatPerKB": rate},
                                            "yellowback": {"maxTxFeeZat": cap}}}}}));
    }
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x35; 20]);
    // the fixture's 5 YEC SLH-DSA coin, as the wallet lists it
    let list: Value =
        serde_json::from_str(&f.w.call(&f.node, "listunspent", &[]).await.unwrap().text()).unwrap();
    let coin = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["address"].as_str() == Some(f.slh.as_str()))
        .expect("the SLH-DSA coin")
        .clone();
    let mut txid: [u8; 32] = hex::decode(coin["txid"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    txid.reverse();
    let mut raw = Transaction::new_v4();
    raw.vin.push(TxIn::new(OutPoint {
        txid,
        n: coin["vout"].as_u64().unwrap() as u32,
    }));
    raw.vout.push(TxOut {
        value: COIN,
        script_pubkey: addr_script(&to),
    });
    let r =
        f.w.call(
            &f.node,
            "fundrawtransaction",
            &[json!(hex::encode(raw.serialize().unwrap()))],
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    let tx = Transaction::parse(&hex::decode(v["hex"].as_str().unwrap()).unwrap())
        .unwrap()
        .0;
    let slh = yew_core::pq::pq_sig_pushes_size(yew_core::pq::SCHEME_SLH_DSA_SHA2_128S).unwrap();
    let mut sizes = vec![slh];
    sizes.resize(tx.vin.len(), yew_core::tx::MAX_P2PKH_SCRIPT_SIG);
    let bytes = tx.size_with_script_sigs(&sizes).unwrap();
    let conventional = tx.zip317_conventional_fee(&sizes).unwrap();
    let want = (rate * bytes as i64 / 1000)
        .max(conventional)
        .min(cap)
        .max(conventional);
    let fee = (v["fee"].as_f64().unwrap() * COIN as f64).round() as i64;
    assert_eq!(fee, want, "bytes {bytes} conventional {conventional}");
    assert!(fee > 300_000, "{fee}");
    let paid: i64 = 5 * COIN - tx.vout.iter().map(|o| o.value).sum::<i64>()
        + tx.vin[1..]
            .iter()
            .map(|i| f.prevout(&i.prevout.txid, i.prevout.n).1)
            .sum::<i64>();
    assert_eq!(paid, fee);
}

/// ycashd's linking rule (wallet_tx_builder.cpp GetRequiredPrivacyPolicy): ANY_TADDR combines coins
/// of several transparent addresses only under NoPrivacy (a transparent recipient) or
/// AllowLinkingAccountAddresses (a shielded one); its "Insufficient funds" carries the linking hint
/// unless the policy allows linking. Found by KG-YEWD-REAL against a ycash6 wallet node.
#[tokio::test]
async fn any_taddr_links_addresses_only_where_the_policy_allows() {
    let mut f = fixture("linking").await;
    let r_ecc = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x61; 20]);
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let ecc2 = text(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
    // the 5 YEC coin pays 3 YEC to a second own address, its change to a third: three funded addresses
    let ecc = f.ecc.clone();
    f.send(
        &ecc,
        &[(&ecc2, 3 * COIN)],
        None,
        Some("AllowFullyTransparent"),
    )
    .await
    .unwrap();
    f.mine_sync().await;
    // one address covers 1 YEC: the default policy (LegacyCompat = AllowFullyTransparent) builds it
    f.send("ANY_TADDR", &[(&r_ecc, COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    // 6 YEC needs two addresses: refused as ycashd refuses, NoPrivacy builds it
    let e = f
        .send("ANY_TADDR", &[(&r_ecc, 6 * COIN)], None, None)
        .await
        .unwrap_err();
    assert_eq!(e, (-4, "Failed to build transaction: The specified privacy policy, AllowFullyTransparent, does not permit the creation of the requested transaction. Select NoPrivacy to allow this transaction to be constructed.".into()));
    // a shielded recipient needs AllowLinkingAccountAddresses or weaker
    let zaddr = f.zaddr.clone();
    let e = f
        .send(
            "ANY_TADDR",
            &[(&zaddr, 6 * COIN)],
            None,
            Some("AllowRevealedSenders"),
        )
        .await
        .unwrap_err();
    assert_eq!(e, (-4, "Failed to build transaction: The specified privacy policy, AllowRevealedSenders, does not permit the creation of the requested transaction. Select AllowLinkingAccountAddresses or weaker to allow this transaction to be constructed.".into()));
    // more than the wallet holds: the hint replaces the final full stop, unless linking is allowed
    let e = f
        .send("ANY_TADDR", &[(&r_ecc, 1000 * COIN)], None, None)
        .await
        .unwrap_err();
    assert_eq!(e.0, -8);
    assert!(
        e.1.ends_with("or weaker. (This transaction may require selecting transparent coins that were sent to multiple addresses, which is not enabled by default because it would create a public link between those addresses. THIS MAY AFFECT YOUR PRIVACY. Resubmit with the `privacyPolicy` parameter set to `AllowLinkingAccountAddresses` or weaker if you wish to allow this transaction to proceed anyway.)"),
        "{}",
        e.1
    );
    let e = f
        .send(
            "ANY_TADDR",
            &[(&r_ecc, 1000 * COIN)],
            None,
            Some("NoPrivacy"),
        )
        .await
        .unwrap_err();
    assert!(
        e.1.starts_with("Insufficient funds") && !e.1.contains("public link"),
        "{}",
        e.1
    );
    f.send("ANY_TADDR", &[(&r_ecc, 6 * COIN)], None, Some("NoPrivacy"))
        .await
        .unwrap();
}

/// A zat amount from its decimal text ("9.9999" -> 999_990_000).
fn zat_of(text: &str) -> i64 {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let frac = format!("{frac:0<8}");
    whole.parse::<i64>().unwrap() * COIN + frac.parse::<i64>().unwrap()
}

/// Beta4 item 7: the mining-rewards sentence of an insufficient-funds refusal (the C++ lines'
/// text), for `rewards` of rewards: the exact amount it names is the rewards less its fee, and the
/// fee is a post-quantum spend's (at least the 1,000 zat default). Returns the fee.
fn coinbase_left_out_fee(message: &str, rewards: i64) -> i64 {
    let m = yew_core::build::any_to_any::format_money;
    let head = format!(
        " The address holds {} YEC of mining rewards (coinbase), which can only be sent to a shielded (Sapling) address, with no change: send exactly ",
        m(rewards)
    );
    let (_, rest) = message
        .split_once(&head)
        .unwrap_or_else(|| panic!("{message}"));
    let (exact, rest) = rest.split_once(" to one Sapling address (the ").unwrap();
    let fee = zat_of(
        rest.strip_prefix(&format!("{} of rewards less the fee ", m(rewards)))
            .and_then(|t| t.strip_suffix(")."))
            .unwrap_or_else(|| panic!("{message}")),
    );
    assert_eq!(zat_of(exact), rewards - fee, "{message}");
    assert!(fee >= 1000, "{message}");
    fee
}

/// The fee a "When shielding coinbase funds" refusal names, and the whole message expected for
/// `change` left of `selected`.
fn coinbase_change_fee(message: &str, selected: i64, send: i64) -> i64 {
    let fee = zat_of(
        message
            .rsplit_once("less the fee ")
            .and_then(|(_, t)| t.strip_suffix(")."))
            .unwrap_or_else(|| panic!("{message}")),
    );
    let m = yew_core::build::any_to_any::format_money;
    assert_eq!(
        message,
        format!(
            "When shielding coinbase funds, the wallet does not allow any change. The proposed transaction would result in {} in change. To spend the selected coins, send exactly {} to shielded recipients (the {} selected less the fee {}).",
            m(selected - send - fee),
            m(selected - fee),
            m(selected),
            m(fee)
        )
    );
    fee
}

/// Beta3: a pool pays a block reward straight to a post-quantum address
/// (`getcoinbasetemplatefor`), and the miner shields it with `z_sendmany`. For both schemes: the
/// coinbase is not spendable and not in the balance before 101 confirmations; once mature it is
/// selected only when every recipient is shielded and the address's other coins fall short; it
/// never enters a transaction with a transparent output (a transparent recipient, or change);
/// the wallet refuses the wrong shapes itself, nothing is handed to the node; a wallet holding
/// coinbase and ordinary coins at one address spends the ordinary ones as before.
#[tokio::test]
async fn a_post_quantum_coinbase_is_shielded_once_mature() {
    let mut f = fixture("pqcoinbase").await;
    let (slh, fn_, zaddr, ecc) = (f.slh.clone(), f.fn_.clone(), f.zaddr.clone(), f.ecc.clone());
    // blocks 2 and 3 pay their 10 YEC reward to the SLH-DSA and the FN-DSA address; each address
    // also holds the fixture's ordinary 5 YEC coin
    let reward = 10 * COIN;
    f.node.mine(vec![coinbase(2, addr_script(&slh), reward)], 0);
    f.node.mine(vec![coinbase(3, addr_script(&fn_), reward)], 0);
    for _ in 0..98 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    // tip 101: the two coinbases are 100 and 99 deep, immature
    let sent0 = f.node.0.lock().unwrap().sent.len();
    let info = call_json(&mut f.w, &f.node, "getwalletinfo", &[]).await;
    assert_eq!(zat(&info["immature_balance"]), 2 * reward);
    assert_eq!(zat(&info["balance"]), 19 * COIN, "the fixture's coins only");
    let balance = f.w.call(&f.node, "getbalance", &[]).await.unwrap().text();
    assert_eq!(balance, "19.00000000");
    let total = call_json(&mut f.w, &f.node, "z_gettotalbalance", &[]).await;
    assert_eq!(total["transparent"], "19.00");
    let rows = call_json(&mut f.w, &f.node, "listunspent", &[]).await;
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|r| r["generated"] == false),
        "an immature coinbase is not listed"
    );
    // beta4 item 7: the C++ lines' text, with the confirmations the soonest reward still needs
    let immature_tail = |k: i64| {
        format!(" The address holds 10.00 YEC of mining rewards that are not spendable yet: a reward needs 101 confirmations, and the next one needs {k} more; it can then only be sent to a shielded (Sapling) address, with no change.")
    };
    for (from, k) in [(&slh, 1), (&fn_, 2)] {
        // more than the ordinary coin: refused, the immature coinbase named
        let e = f
            .send(
                from,
                &[(&zaddr, 7 * COIN)],
                None,
                Some("AllowRevealedSenders"),
            )
            .await
            .unwrap_err();
        assert_eq!(e.0, -6, "{e:?}");
        assert!(
            e.1.starts_with("Insufficient transparent funds, have 5.00, need 7.0")
                && e.1.ends_with(&format!(".{}", immature_tail(k))),
            "{e:?}"
        );
    }
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent0);

    // tip 102: the SLH-DSA coinbase is mature (101 deep), the FN-DSA one is not (100)
    f.mine_sync().await;
    let info = call_json(&mut f.w, &f.node, "getwalletinfo", &[]).await;
    assert_eq!(zat(&info["immature_balance"]), reward);
    assert_eq!(zat(&info["balance"]), 29 * COIN);
    let rows = call_json(&mut f.w, &f.node, "listunspent", &[]).await;
    let generated: Vec<&Value> = rows
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["generated"] == true)
        .collect();
    assert_eq!(generated.len(), 1);
    assert_eq!(generated[0]["address"], slh.as_str());
    assert_eq!(zat(&generated[0]["amount"]), reward);
    let e = f
        .send(
            &fn_,
            &[(&zaddr, 7 * COIN)],
            None,
            Some("AllowRevealedSenders"),
        )
        .await
        .unwrap_err();
    assert!(e.0 == -6 && e.1.ends_with(&immature_tail(1)), "{e:?}");
    // tip 103: both mature
    f.mine_sync().await;
    let info = call_json(&mut f.w, &f.node, "getwalletinfo", &[]).await;
    assert_eq!(zat(&info["immature_balance"]), 0);
    assert_eq!(zat(&info["balance"]), 39 * COIN);

    let mut shielded = 0i64;
    for from in [&slh, &fn_] {
        let sent0 = f.node.0.lock().unwrap().sent.len();
        let cb_script = addr_script(from);
        let is_coinbase = |f: &Fix, txid: &[u8; 32]| {
            let id = yew_core::tx::txid_hex(txid);
            f.w.coins.iter().any(|c| c.txid == id && c.coinbase)
        };
        // a transparent recipient: the coinbase stays out, and the refusal says what it is for
        let e = f
            .send(
                from,
                &[(&ecc, 7 * COIN)],
                None,
                Some("AllowFullyTransparent"),
            )
            .await
            .unwrap_err();
        assert_eq!(e.0, -6, "{e:?}");
        assert!(
            e.1.starts_with("Insufficient transparent funds, have 5.00, need 7.0"),
            "{e:?}"
        );
        coinbase_left_out_fee(&e.1, reward);
        // a shielded and a transparent recipient together: the same
        let e = f
            .send(
                from,
                &[(&zaddr, 6 * COIN), (&ecc, COIN)],
                None,
                Some("AllowFullyTransparent"),
            )
            .await
            .unwrap_err();
        assert!(
            e.0 == -6
                && e.1
                    .contains("which can only be sent to a shielded (Sapling) address"),
            "{e:?}"
        );
        // shielded, but change would be left: refused with the amount that works
        let e = f
            .send(
                from,
                &[(&zaddr, 7 * COIN)],
                None,
                Some("AllowRevealedSenders"),
            )
            .await
            .unwrap_err();
        assert_eq!(e.0, -4, "{e:?}");
        let fee = coinbase_change_fee(&e.1, reward, 7 * COIN);
        assert!(fee >= 1000, "{fee}");
        assert_eq!(
            f.node.0.lock().unwrap().sent.len(),
            sent0,
            "nothing reached the node"
        );
        // an amount the ordinary coin covers never touches the coinbase: a transparent payment
        // with change back to the address, as before
        f.send(from, &[(&ecc, COIN)], None, Some("AllowFullyTransparent"))
            .await
            .unwrap();
        let (tx, _) = f.last_sent();
        assert_eq!(tx.vin.len(), 1);
        assert!(!is_coinbase(&f, &tx.vin[0].prevout.txid));
        let change = tx
            .vout
            .iter()
            .find(|o| o.script_pubkey == cb_script)
            .expect("the change returns to the source")
            .value;
        f.mine_sync().await;
        // more than the ordinary change: the coinbase joins it, and the two are shielded whole
        let both = reward + change;
        let e = f
            .send(
                from,
                &[(&zaddr, 12 * COIN)],
                None,
                Some("AllowRevealedSenders"),
            )
            .await
            .unwrap_err();
        assert_eq!(e.0, -4, "{e:?}");
        let fee = coinbase_change_fee(&e.1, both, 12 * COIN);
        let before = f.node.0.lock().unwrap().sent.len();
        f.send(
            from,
            &[(&zaddr, both - fee)],
            None,
            Some("AllowRevealedSenders"),
        )
        .await
        .unwrap();
        assert_eq!(f.node.0.lock().unwrap().sent.len(), before + 1);
        let (tx, raw) = f.last_sent();
        assert_eq!(tx.vin.len(), 2);
        assert_eq!(
            tx.vin
                .iter()
                .filter(|i| is_coinbase(&f, &i.prevout.txid))
                .count(),
            1
        );
        assert!(
            tx.vout.is_empty(),
            "a coinbase spend has no transparent output"
        );
        check_pq_signature_with_sapling(&f, &raw, &tx);
        f.mine_sync().await;
        shielded += both - fee;
        assert_eq!(f.zbalance(&zaddr).await, shielded);
        // the address is empty
        let e = f
            .send(from, &[(&zaddr, COIN)], None, Some("AllowRevealedSenders"))
            .await
            .unwrap_err();
        assert_eq!(
            e,
            (
                -6,
                "Insufficient transparent funds, no UTXOs found for taddr from address.".into()
            )
        );
    }
}

/// Beta3: an address that holds nothing but its mature coinbase (a miner's payout address).
/// The whole coin is shielded at the amount the refusal names; a transparent recipient finds no
/// coin and is told why.
#[tokio::test]
async fn a_post_quantum_miner_shields_a_lone_coinbase() {
    let mut f = fixture("pqcoinbase-lone").await;
    let zaddr = f.zaddr.clone();
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let slh = text(
        f.w.call(&f.node, "getnewaddress", &[json!("pqslh")])
            .await
            .unwrap(),
    );
    let fn_ = text(
        f.w.call(&f.node, "getnewaddress", &[json!("pq")])
            .await
            .unwrap(),
    );
    let reward = 1_250_000_000;
    f.node.mine(vec![coinbase(2, addr_script(&slh), reward)], 0);
    f.node.mine(vec![coinbase(3, addr_script(&fn_), reward)], 0);
    for _ in 0..100 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    let ecc = f.ecc.clone();
    let mut shielded = 0;
    for from in [&slh, &fn_] {
        let sent0 = f.node.0.lock().unwrap().sent.len();
        let e = f
            .send(from, &[(&ecc, COIN)], None, Some("AllowFullyTransparent"))
            .await
            .unwrap_err();
        assert_eq!(e.0, -6, "{e:?}");
        assert!(
            e.1.starts_with("Insufficient transparent funds: this address has no coins this send can spend. The address holds 12.50 YEC of mining rewards (coinbase)"),
            "{e:?}"
        );
        coinbase_left_out_fee(&e.1, reward);
        let e = f
            .send(
                from,
                &[(&zaddr, reward)],
                None,
                Some("AllowRevealedSenders"),
            )
            .await
            .unwrap_err();
        assert_eq!(e.0, -6, "{e:?}");
        assert!(
            e.1.starts_with("Insufficient transparent funds, have 12.50, need 12.50"),
            "{e:?}"
        );
        let e = f
            .send(from, &[(&zaddr, COIN)], None, Some("AllowRevealedSenders"))
            .await
            .unwrap_err();
        assert_eq!(e.0, -4, "{e:?}");
        let fee = coinbase_change_fee(&e.1, reward, COIN);
        assert_eq!(f.node.0.lock().unwrap().sent.len(), sent0);
        f.send(
            from,
            &[(&zaddr, reward - fee)],
            None,
            Some("AllowRevealedSenders"),
        )
        .await
        .unwrap();
        let (tx, raw) = f.last_sent();
        assert_eq!(tx.vin.len(), 1);
        assert!(tx.vout.is_empty());
        check_pq_signature_with_sapling(&f, &raw, &tx);
        f.mine_sync().await;
        shielded += reward - fee;
        assert_eq!(f.zbalance(&zaddr).await, shielded);
    }
}

/// The answer `getcoinbasetemplatefor` gives on a network with the post-quantum coinbase rule.
fn pq_coinbase_answer(step1: u32, step2: Option<u32>) -> Value {
    json!({"height": 0, "addresstype": "pq",
        "pqcoinbase": {"step": 0, "step1height": step1, "step2height": step2.map_or(-1, i64::from)}})
}

/// The number of `getcoinbasetemplatefor` calls the mock has answered so far.
fn coinbase_asks(f: &Fix) -> usize {
    f.node
        .0
        .lock()
        .unwrap()
        .asked
        .iter()
        .filter(|(m, _)| m == "getcoinbasetemplatefor")
        .count()
}

/// Whether `tx` spends a coinbase coin of the wallet.
fn spends_coinbase(f: &Fix, tx: &Transaction) -> bool {
    f.w.coins.iter().any(|c| {
        c.coinbase
            && tx
                .vin
                .iter()
                .any(|i| yew_core::tx::txid_hex(&i.prevout.txid) == c.txid)
    })
}

/// The PQREADY coinbase rule (ycash6 doc/pqready.md, `IsCoinbaseShieldingWaived`), as the node
/// announces it in `getcoinbasetemplatefor.pqcoinbase`. Step 1: a mature coinbase at a
/// post-quantum address is spent as any coin (a transparent recipient, change back to the
/// source), while a legacy (P2PKH) coinbase stays under the shielding rule (no transparent
/// recipient, no change when shielded). Step 2: every coinbase is spent as any coin
/// (`coinbase_released_next`: selected beside a transparent recipient, change allowed, also when
/// shielding). While the wallet has not read the step heights it keeps the shielding rule.
#[tokio::test]
async fn a_post_quantum_coinbase_is_free_from_step_1() {
    let mut f = fixture("pqcoinbase-step1").await;
    let (slh, ecc, zaddr) = (f.slh.clone(), f.ecc.clone(), f.zaddr.clone());
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let ecc2 = text(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
    let ecc3 = text(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
    let reward = 10 * COIN;
    f.node.mine(vec![coinbase(2, addr_script(&slh), reward)], 0);
    f.node
        .mine(vec![coinbase(3, addr_script(&ecc2), reward)], 0);
    f.node
        .mine(vec![coinbase(4, addr_script(&ecc3), reward)], 0);
    for _ in 0..100 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    // tip 104: the three coinbases are mature; the node announces no rule (the mock answers
    // getcoinbasetemplatefor with "method not found"), so a transparent recipient keeps it out
    assert!(coinbase_asks(&f) > 0, "the node is asked");
    assert_eq!(f.w.chain.pq_coinbase_steps, None);
    let sent0 = f.node.0.lock().unwrap().sent.len();
    let e = f
        .send(
            &slh,
            &[(&ecc, 7 * COIN)],
            None,
            Some("AllowFullyTransparent"),
        )
        .await
        .unwrap_err();
    assert!(e.1.contains("mining rewards (coinbase)"), "{e:?}");
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent0);
    // the node announces step 1 from 106 and step 2 from 109; read at the next tip, 105
    f.node.0.lock().unwrap().answers.insert(
        "getcoinbasetemplatefor".into(),
        Ok(pq_coinbase_answer(106, Some(109))),
    );
    f.mine_sync().await;
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(106), Some(109))));
    {
        // the call names a probe address and the tip, no transactions
        let c = f.node.0.lock().unwrap();
        let (_, p) = c
            .asked
            .iter()
            .rfind(|(m, _)| m == "getcoinbasetemplatefor")
            .unwrap();
        let [pq, _] = yewd_wallet::pq_coinbase_probe_addresses(Network::Regtest);
        assert_eq!(p[0], json!(pq));
        assert_eq!(p[1]["previousblockhash"], json!(c.blocks.last().unwrap().0));
        assert_eq!(p[1]["txids"], json!([]));
    }
    f.send(
        &slh,
        &[(&ecc, 7 * COIN)],
        None,
        Some("AllowFullyTransparent"),
    )
    .await
    .unwrap();
    let (tx, _) = f.last_sent();
    assert!(spends_coinbase(&f, &tx), "the mature coinbase is selected");
    assert_eq!(tx.vout[0].script_pubkey, addr_script(&ecc));
    assert_eq!(tx.vout[0].value, 7 * COIN);
    assert!(
        tx.vout
            .iter()
            .skip(1)
            .any(|o| o.script_pubkey == addr_script(&slh)),
        "change back to the source"
    );
    // review L-1: a legacy (P2PKH) coinbase is still under the shielding rule at step 1: no
    // transparent recipient, and shielded only without change
    let sent1 = f.node.0.lock().unwrap().sent.len();
    let e = f
        .send(&ecc2, &[(&ecc, COIN)], None, Some("AllowFullyTransparent"))
        .await
        .unwrap_err();
    assert_eq!(e.0, -8, "{e:?}");
    assert!(
        e.1.starts_with("Insufficient funds: have 0.00, need 1.00001; note that coinbase outputs will not be selected"),
        "{e:?}"
    );
    let e = f
        .send(
            &ecc3,
            &[(&zaddr, 4 * COIN)],
            None,
            Some("AllowRevealedSenders"),
        )
        .await
        .unwrap_err();
    assert_eq!(e.0, -4, "{e:?}");
    assert!(
        e.1.starts_with("When shielding coinbase funds, the wallet does not allow any change"),
        "{e:?}"
    );
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent1);
    // step 2 from 109: tip 108
    for _ in 0..3 {
        f.mine_sync().await;
    }
    assert_eq!(f.w.tip_height(), 108);
    // a legacy coinbase beside a transparent recipient, change back to the source
    f.send(&ecc2, &[(&ecc, COIN)], None, Some("AllowFullyTransparent"))
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(spends_coinbase(&f, &tx), "the legacy coinbase is selected");
    assert_eq!(tx.vout[0].script_pubkey, addr_script(&ecc));
    assert_eq!(tx.vout[0].value, COIN);
    // the change (to a new change address, as any legacy send's): 10 YEC less 1 and the fee
    assert_eq!(tx.vout.len(), 2, "change on a coinbase send");
    assert!(tx.vout[1].value > 8 * COIN, "{}", tx.vout[1].value);
    // shielding a legacy coinbase with change
    f.send(
        &ecc3,
        &[(&zaddr, 4 * COIN)],
        None,
        Some("AllowRevealedSenders"),
    )
    .await
    .unwrap();
    let (tx, _) = f.last_sent();
    assert!(spends_coinbase(&f, &tx), "the legacy coinbase is shielded");
    f.mine_sync().await;
    assert_eq!(f.zbalance(&zaddr).await, 4 * COIN);
}

/// Review M-1/M-2: how yewd reads the step heights. An answer without `pqcoinbase` is "no rule
/// yet": nothing is waived. An answer, with the rule or without, stands for 100 tips. A failed
/// call leaves the verdict as it was and is made again at the next tip; a node lost (a refused
/// sync) is asked again at the next sync, at the same tip too; a reorg below the read asks again;
/// an answer without `pqcoinbase` clears the heights. An address the node refuses (`-5`) is
/// followed by the P2PKH probe, whose answer is used.
#[tokio::test]
async fn the_coinbase_step_heights_are_read_again() {
    let mut f = fixture("pqcoinbase-reread").await;
    let set = |f: &Fix, a: Result<Value, (i64, String)>| {
        f.node
            .0
            .lock()
            .unwrap()
            .answers
            .insert("getcoinbasetemplatefor".into(), a);
    };
    // no answer yet: asked at every tip, once per tip
    set(&f, Err((-10, "Ycash is downloading blocks...".into())));
    let n = coinbase_asks(&f);
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n + 1);
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(coinbase_asks(&f), n + 1, "not again at the same tip");
    // no rule: the answer stands
    set(&f, Ok(json!({"height": 3, "addresstype": "pq"})));
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n + 2, "asked again at the next tip");
    assert_eq!(f.w.chain.pq_coinbase_steps, None);
    let no_rule_at = f.w.tip_height();
    // the heights appear (a node upgraded under a running yewd): picked up after 100 tips
    set(&f, Ok(pq_coinbase_answer(50, None)));
    for _ in 0..99 {
        f.mine_sync().await;
    }
    assert_eq!(f.w.tip_height(), no_rule_at + 99);
    assert_eq!(coinbase_asks(&f), n + 2, "no probe per tip without a rule");
    assert_eq!(f.w.chain.pq_coinbase_steps, None);
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n + 3);
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(50), None)));
    let read_at = f.w.tip_height();
    // within 100 tips: not asked
    set(&f, Err((-10, "Ycash is downloading blocks...".into())));
    let n = coinbase_asks(&f);
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n);
    // the node is lost and comes back at the same tip: asked at the next sync, once; a failed
    // call keeps the verdict and asks again at the next tip
    f.node.0.lock().unwrap().fail_syncs = 1;
    assert_eq!(f.w.sync(&f.node).await.unwrap_err().code, -28);
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(coinbase_asks(&f), n + 1, "the same tip");
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(coinbase_asks(&f), n + 1, "once per tip");
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(50), None)));
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n + 2, "still owed");
    // the restarted node has no rule: the heights are cleared
    set(&f, Ok(json!({"height": 9, "addresstype": "pq"})));
    f.mine_sync().await;
    assert_eq!(f.w.chain.pq_coinbase_steps, None);
    assert!(f.w.tip_height() > read_at);
    // the node is lost again: the heights are read at the same tip, then not before 100 tips
    set(&f, Ok(pq_coinbase_answer(60, Some(70))));
    f.node.0.lock().unwrap().fail_syncs = 1;
    assert_eq!(f.w.sync(&f.node).await.unwrap_err().code, -28);
    f.w.sync(&f.node).await.unwrap();
    let read_at = f.w.tip_height();
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(60), Some(70))));
    set(&f, Ok(pq_coinbase_answer(61, Some(71))));
    let n = coinbase_asks(&f);
    for _ in 0..99 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(f.w.tip_height(), read_at + 99);
    assert_eq!(coinbase_asks(&f), n);
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n + 1, "read again after 100 tips");
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(61), Some(71))));
    // an address refused (-5): the P2PKH probe follows at the same tip; the verdict stands
    set(
        &f,
        Err((
            -5,
            "Address type cannot receive a coinbase at height 300: pq".into(),
        )),
    );
    f.node.0.lock().unwrap().fail_syncs = 1;
    let _ = f.w.sync(&f.node).await;
    f.mine_sync().await;
    let probes: Vec<String> = f
        .node
        .0
        .lock()
        .unwrap()
        .asked
        .iter()
        .filter(|(m, _)| m == "getcoinbasetemplatefor")
        .rev()
        .take(2)
        .map(|(_, p)| p[0].as_str().unwrap().to_string())
        .collect();
    let [pq, p2pkh] = yewd_wallet::pq_coinbase_probe_addresses(Network::Regtest);
    assert!(pq.starts_with("rqs"), "{pq}");
    assert_eq!(probes, [p2pkh.clone(), pq.clone()]);
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(61), Some(71))));
    // the post-quantum address refused, the P2PKH one answered: that answer is used
    f.node.0.lock().unwrap().answers.insert(
        format!("getcoinbasetemplatefor {p2pkh}"),
        Ok(pq_coinbase_answer(62, Some(72))),
    );
    f.mine_sync().await;
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(62), Some(72))));
    let read_at = f.w.tip_height();
    // a reorg below the read: asked again
    let n = coinbase_asks(&f);
    f.mine_sync().await;
    assert_eq!(coinbase_asks(&f), n, "the read stands");
    f.node.0.lock().unwrap().answers.insert(
        format!("getcoinbasetemplatefor {pq}"),
        Ok(pq_coinbase_answer(63, Some(73))),
    );
    f.node.disconnect_to(read_at as usize - 3);
    f.node.mine(vec![coinbase(read_at - 2, vec![0x51], 7)], 1);
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(f.w.tip_height(), read_at - 2);
    assert_eq!(coinbase_asks(&f), n + 1, "below the read");
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(63), Some(73))));
}

/// Bonsai's activation height is the node's `pqfeatures.bonsai.height`, read at every sync: none from
/// a node without it.
#[tokio::test]
async fn the_bonsai_activation_height_is_read() {
    let mut f = fixture("bonsai-activation").await;
    for height in [None, Some(40), Some(41), None] {
        f.node.0.lock().unwrap().bonsai_height = height;
        f.mine_sync().await;
        assert_eq!(f.w.chain.bonsai_activation, height.map(|h| h as u32));
    }
}

/// Review L-1: PQREADY active alone, below Vault (the node lists `50515231` and no Vault height):
/// post-quantum addresses are issued, paid and spent, the post-quantum input signed under the
/// PQREADY branch the node names for the next block, and the coinbase rule's step 1 read and
/// applied without the vault upgrade.
#[tokio::test]
async fn pqready_alone_below_vault() {
    let node = MockNode::default();
    node.0.lock().unwrap().pqready_height = Some(1);
    genesis(&node);
    let d = dir("pqready-alone");
    let mut w = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    w.sync(&node).await.unwrap();
    assert_eq!(w.chain.pqready_activation, Some(1));
    assert_eq!(w.chain.vault_activation, None);
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let ecc = text(w.call(&node, "getnewaddress", &[]).await.unwrap());
    let slh = text(
        w.call(&node, "getnewaddress", &[json!("pqslh")])
            .await
            .unwrap(),
    );
    assert!(slh.starts_with("rqs"), "{slh}");
    let zaddr = text(w.call(&node, "z_getnewaddress", &[]).await.unwrap());
    node.mine(
        vec![
            coinbase(1, vec![0x51], 0),
            payment(
                OutPoint {
                    txid: [9; 32],
                    n: 0,
                },
                addr_script(&slh),
                5 * COIN,
            ),
        ],
        0,
    );
    node.mine(vec![coinbase(2, addr_script(&slh), 10 * COIN)], 0);
    node.0.lock().unwrap().answers.insert(
        "getcoinbasetemplatefor".into(),
        Ok(pq_coinbase_answer(50, None)),
    );
    let mut f = Fix {
        node,
        w,
        ecc: ecc.clone(),
        slh: slh.clone(),
        fn_: String::new(),
        zaddr,
    };
    for _ in 0..100 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    assert_eq!(f.w.chain.pq_coinbase_steps, Some((Some(50), None)));
    // past step 1: the post-quantum coinbase goes to a transparent recipient, with change
    f.send(
        &slh,
        &[(&ecc, 12 * COIN)],
        None,
        Some("AllowFullyTransparent"),
    )
    .await
    .unwrap();
    let (tx, _) = f.last_sent();
    assert!(spends_coinbase(&f, &tx));
    const PQREADY_BRANCH: u32 = 0x5051_5231;
    for (i, vin) in tx.vin.iter().enumerate() {
        let (script, value) = f.prevout(&vin.prevout.txid, vin.prevout.n);
        let id = yew_core::pq::pqpkh_of(&script).unwrap();
        let (sig, pk) = yew_core::pq::parse_pqpkh_script_sig(&vin.script_sig).unwrap();
        let sig = &sig[..sig.len() - 1];
        let under = |branch| {
            let digest = tx.sighash(i, &script, value, 1, branch).unwrap();
            yew_core::pq::verify(id.scheme, &pk, sig, &digest)
        };
        assert!(under(PQREADY_BRANCH), "input {i}: signed for PQREADY");
        assert!(!under(VAULT_BRANCH), "input {i}: not for Vault");
    }
}

/// Sapling no-deposit (ycash6 doc/yugen-node.md, ycashd's wallet refusals): below the height
/// the node reports nothing changes; from it a transparent, post-quantum or ANY_TADDR source
/// paying Sapling, a merge of transparent coins into Sapling and a YED spend to a Sapling `to`
/// are refused by name before any proof, while Sapling to transparent (with Sapling change) and
/// Sapling to Sapling still go through with a non-negative value balance.
#[tokio::test]
async fn sapling_no_deposit_refusals() {
    let mut f = fixture("no-deposit").await;
    let zaddr = f.zaddr.clone();
    let ecc = f.ecc.clone();
    let fn_ = f.fn_.clone();
    let text = |v: yewd_wallet::json::J| v.text().trim_matches('"').to_string();
    let z2 = text(f.w.call(&f.node, "z_getnewaddress", &[]).await.unwrap());
    // the height is set but not reached: a deposit into Sapling is built as before
    let next = f.node.0.lock().unwrap().blocks.len() as u64;
    f.node.0.lock().unwrap().sapling_no_deposit = Some(next + 1);
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    assert_eq!(f.zbalance(&zaddr).await, 2 * COIN);
    // the next block is at the height now
    let w = f.node.0.lock().unwrap().blocks.len() as u64;
    assert_eq!(w, next + 1);
    let named = |amount: &str| {
        format!(
            "Sapling no longer accepts new funds: from height {w} no transaction may add value to the Sapling pool, and this one would add {amount} YEC (bad-txns-sapling-no-deposit). Send to a transparent, post-quantum or Yugen address; Sapling notes can still be spent, with Sapling change."
        )
    };
    let sent_before = f.node.0.lock().unwrap().sent.len();
    for src in [ecc.as_str(), fn_.as_str(), "ANY_TADDR"] {
        let e = f
            .send(src, &[(&zaddr, COIN / 10)], None, None)
            .await
            .unwrap_err();
        assert_eq!(e, (-8, named("0.10")), "{src} -> Sapling");
    }
    // a mixed send: only its Sapling part is counted
    let r_ecc = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let e = f
        .send(&ecc, &[(&r_ecc, COIN), (&zaddr, COIN / 4)], None, None)
        .await
        .unwrap_err();
    assert_eq!(e, (-8, named("0.25")));
    // z_mergetoaddress of transparent coins into Sapling
    let e =
        f.w.call(&f.node, "z_mergetoaddress", &[json!([ecc]), json!(zaddr)])
            .await
            .unwrap_err();
    assert_eq!(e.code, -8);
    assert!(
        e.message.starts_with(&format!(
            "Sapling no longer accepts new funds: from height {w} no transaction may add value"
        )) && e.message.contains("(bad-txns-sapling-no-deposit)"),
        "{}",
        e.message
    );
    // a YED spend or a bond withdrawal paying a Sapling `to`: refused at the call
    let to_named = format!(
        "bad-address: to: Sapling no longer accepts new funds: from height {w} no transaction may add value to the Sapling pool, so this cannot pay the Sapling address {zaddr} (bad-txns-sapling-no-deposit); give a transparent address as `to`"
    );
    let vault = "11".repeat(32);
    for (m, p) in [
        ("yed_redeem", vec![json!(vault), json!(zaddr)]),
        ("yed_claim", vec![json!(vault), json!(zaddr)]),
        ("yed_withdrawbond", vec![json!(0), json!(zaddr)]),
    ] {
        let e = f.w.call(&f.node, m, &p).await.unwrap_err();
        assert_eq!((e.code, e.message), (-8, to_named.clone()), "{m}");
    }
    assert_eq!(
        f.node.0.lock().unwrap().sent.len(),
        sent_before,
        "nothing refused was handed to the node"
    );
    // Sapling to transparent, its change a Sapling note back to the source: a withdrawal
    f.send(&zaddr, &[(&r_ecc, COIN / 2)], None, None)
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(tx.shielded.spends >= 1 && tx.shielded.value_balance > 0);
    f.mine_sync().await;
    // Sapling to Sapling: the notes spent cover the payment and the change
    f.send(&zaddr, &[(&z2, COIN / 2)], None, None)
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(tx.shielded.value_balance > 0, "the fee leaves Sapling");
    f.mine_sync().await;
    assert_eq!(f.zbalance(&z2).await, COIN / 2);
}

/// Sapling no-deposit on a claim completed after its call (ycashd `CompleteClaim` checks again):
/// a claim to a Sapling `to` parked with its carrier below the height, completed once the next
/// block is at the height, fails with the named `bad-address: to:` refusal before anything else.
#[tokio::test]
async fn a_parked_claim_to_sapling_meets_the_no_deposit_height() {
    let mut f = fixture("no-deposit-claim").await;
    let zaddr = f.zaddr.clone();
    let next = f.node.0.lock().unwrap().blocks.len() as u64;
    f.node.0.lock().unwrap().sapling_no_deposit = Some(next + 1);
    let vault = "22".repeat(32);
    let carrier = OutPoint {
        txid: [7; 32],
        n: 0,
    };
    let key = yew_core::tx::txid_hex(&carrier.txid) + ":0";
    f.w.parked.insert(
        key.clone(),
        yewd_wallet::mint::PendingMint {
            claim: Some(yewd_wallet::claim::ClaimArgs {
                vault_txid: vault,
                to: zaddr.clone(),
                min_out: 0,
                max_burn: 0,
                row: Value::Null,
            }),
            equivocation: None,
            notice: None,
            carrier,
            cents: 0,
            lock_blocks: 0,
            from: String::new(),
            max_collateral: 0,
            est: Value::Null,
            facts: Default::default(),
        },
    );
    // the carrier's block: the next block is now the height
    f.mine_sync().await;
    let w = f.node.0.lock().unwrap().blocks.len() as u64;
    assert_eq!(w, next + 1);
    let e = f.w.resume_parked(&f.node, &key, Ok(())).await.unwrap_err();
    assert_eq!(
        (e.code, e.message),
        (
            -8,
            format!(
                "bad-address: to: Sapling no longer accepts new funds: from height {w} no transaction may add value to the Sapling pool, so this cannot pay the Sapling address {zaddr} (bad-txns-sapling-no-deposit); give a transparent address as `to`"
            )
        )
    );
}

/// Sapling no-deposit on `z_shieldcoinbase` from a post-quantum address (ycashd
/// `ShieldPQCoinbase`): below the height its mature coinbase is shielded into Sapling; from the
/// height the same call is refused, naming what it would add, and nothing reaches the node.
#[tokio::test]
async fn pq_shieldcoinbase_into_sapling_meets_the_no_deposit_height() {
    let mut f = fixture("no-deposit-shield").await;
    let zaddr = f.zaddr.clone();
    let fn_ = f.fn_.clone();
    // two mining rewards at the FN-DSA address, then maturity (101 confirmations)
    for _ in 0..2 {
        let h = f.node.0.lock().unwrap().blocks.len() as u32;
        f.node
            .mine(vec![coinbase(h, addr_script(&fn_), 5 * COIN)], 0);
    }
    for _ in 0..101 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    let next = f.node.0.lock().unwrap().blocks.len() as u64;
    f.node.0.lock().unwrap().sapling_no_deposit = Some(next + 1);
    // below the height: one reward shielded (limit 1)
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_shieldcoinbase",
        &[json!(fn_), json!(zaddr), Value::Null, json!(1)],
    )
    .await;
    let opid = r["opid"].as_str().unwrap().to_string();
    let st = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(st[0]["status"], "success", "{st}");
    f.mine_sync().await;
    // from the height: the other reward is refused at the call
    let w = f.node.0.lock().unwrap().blocks.len() as u64;
    assert_eq!(w, next + 1);
    let sent = f.node.0.lock().unwrap().sent.len();
    let e =
        f.w.call(&f.node, "z_shieldcoinbase", &[json!(fn_), json!(zaddr)])
            .await
            .unwrap_err();
    assert_eq!(e.code, -8);
    assert!(
        e.message.starts_with(&format!(
            "Sapling no longer accepts new funds: from height {w} no transaction may add value to the Sapling pool, and this one would add 4.9"
        )) && e.message.ends_with("(bad-txns-sapling-no-deposit). Send to a transparent, post-quantum or Yugen address; Sapling notes can still be spent, with Sapling change."),
        "{}",
        e.message
    );
    assert_eq!(f.node.0.lock().unwrap().sent.len(), sent);
}

/// `signrawtransaction` beside a shared post-quantum signature (`yew_core::pq_shared`): an empty
/// input whose coin has the script of a lower input signed with `SIGHASH_PQ_SHARED` is a member
/// and stays empty, and the other inputs of the wallet are signed. This node verifies nothing,
/// so the answer is yewd's own: the leader's signature here is an ordinary one with its last byte
/// changed, which does not hold, so the answer is not complete and names the member. An empty
/// input beside an ordinary signature of its address is unsigned, and is signed.
#[tokio::test]
async fn signrawtransaction_leaves_a_shared_member_empty() {
    use yew_core::pq::{self, SCHEME_FN_DSA_512};
    use yew_core::pq_shared::SIGHASH_PQ_SHARED;
    use yew_core::tx::{Transaction, TxIn, TxOut};
    let mut f = fixture("signraw-shared").await;
    // two coins of the Falcon address and one of the ECC address, each paid by its own transaction
    let pays: Vec<Vec<u8>> = [&f.fn_, &f.fn_, &f.ecc]
        .into_iter()
        .zip(20u32..)
        .map(|(a, n)| payment(OutPoint { txid: [9; 32], n }, addr_script(a), COIN))
        .collect();
    let mut txs = vec![coinbase(2, vec![0x51], 0)];
    txs.extend(pays.iter().cloned());
    f.node.mine(txs, 0);
    f.w.sync(&f.node).await.unwrap();
    let mut tx = Transaction::new_v4();
    for raw in &pays {
        let txid = Transaction::parse(raw).unwrap().0.txid().unwrap();
        tx.vin.push(TxIn::new(OutPoint { txid, n: 0 }));
    }
    tx.vout.push(TxOut {
        value: 3 * COIN - 100_000,
        script_pubkey: addr_script(&f.ecc),
    });
    tx.expiry_height = 50;
    async fn sign(f: &mut Fix, tx: &Transaction) -> (Transaction, bool) {
        let hex_in = hex::encode(tx.serialize().unwrap());
        let v = call_json(&mut f.w, &f.node, "signrawtransaction", &[json!(hex_in)]).await;
        let raw = hex::decode(v["hex"].as_str().unwrap()).unwrap();
        (
            Transaction::parse(&raw).unwrap().0,
            v["complete"].as_bool().unwrap(),
        )
    }
    // nothing signed: every input is the wallet's to sign, each by itself
    let (alone, complete) = sign(&mut f, &tx).await;
    assert!(complete && alone.vin.iter().all(|i| !i.script_sig.is_empty()));
    let ordinary = alone.vin[0].script_sig.clone();
    let (sig, pk) = pq::parse_pqpkh_script_sig(&ordinary).unwrap();
    assert_eq!(sig.len(), pq::sig_size(SCHEME_FN_DSA_512) + 1);
    assert_eq!(sig.last(), Some(&1));
    // input 0 is marked as the leader of a shared signature: input 1 is left as its member
    let mut marked = sig.clone();
    *marked.last_mut().unwrap() = SIGHASH_PQ_SHARED;
    let leader = pq::pqpkh_script_sig(&marked, &pk).unwrap();
    let mut shared = tx.clone();
    shared.vin[0].script_sig = leader.clone();
    let (out, complete) = sign(&mut f, &shared).await;
    assert_eq!(out.vin[0].script_sig, leader);
    assert!(out.vin[1].script_sig.is_empty(), "the member was signed");
    assert!(!out.vin[2].script_sig.is_empty(), "the ECC input");
    // the marked signature does not verify as a shared one, and no node says otherwise
    assert!(!complete);
    let hex_in = hex::encode(shared.serialize().unwrap());
    let v = call_json(&mut f.w, &f.node, "signrawtransaction", &[json!(hex_in)]).await;
    let unsigned: Vec<i64> = v["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["vout"].as_i64().unwrap())
        .collect();
    assert_eq!(unsigned, vec![0], "the member's outpoint");
    // signed again, it is unchanged
    assert_eq!(sign(&mut f, &out).await, (out.clone(), false));
    // beside an ordinary signature the empty input is unsigned: it gets its own
    let mut half = tx.clone();
    half.vin[0].script_sig = ordinary.clone();
    let (out, complete) = sign(&mut f, &half).await;
    assert_eq!(out.vin[0].script_sig, ordinary);
    let (sig, _) = pq::parse_pqpkh_script_sig(&out.vin[1].script_sig).expect("signed");
    assert_eq!(sig.last(), Some(&1));
    assert!(complete && !out.vin[2].script_sig.is_empty());
}

/// `signrawtransaction` on a node that verifies nothing, for a transaction with a shared signature
/// of a foreign key and one more input. While that input's coin is unknown (the node writes such a
/// coin as the null output, value -1) no input has a role: the group's member is reported
/// unsigned, though its leader's signature was made over a coin of value 0 in that place. Once the
/// coin is known and the signature covers it, the same shape is complete.
#[tokio::test]
async fn signrawtransaction_gives_no_role_beside_an_unknown_coin() {
    use yew_core::pq::{self, PqKey, SCHEME_FN_DSA_512};
    use yew_core::pq_shared;
    use yew_core::tx::{Transaction, TxIn, TxOut};
    // the mock node's next block, with Vault active
    const BRANCH: u32 = 0x6d5b_7a31;
    let mut f = fixture("signraw-unknown").await;
    let key = PqKey::from_seed(SCHEME_FN_DSA_512, &[4u8; 48]).unwrap();
    let script = pq::pqpkh_script(&key.id()).unwrap();
    let other = yew_core::script::p2pkh_script(&[0x77; 20]);
    let pays: Vec<Vec<u8>> = [&script, &script, &other]
        .into_iter()
        .zip(30u32..)
        .map(|(s, n)| payment(OutPoint { txid: [9; 32], n }, s.clone(), COIN))
        .collect();
    // the two coins of the foreign key are in a block; the third coin is not
    f.node.mine(
        vec![coinbase(2, vec![0x51], 0), pays[0].clone(), pays[1].clone()],
        0,
    );
    f.w.sync(&f.node).await.unwrap();
    let mut tx = Transaction::new_v4();
    for raw in &pays {
        let txid = Transaction::parse(raw).unwrap().0.txid().unwrap();
        tx.vin.push(TxIn::new(OutPoint { txid, n: 0 }));
    }
    tx.vout.push(TxOut {
        value: 3 * COIN - 100_000,
        script_pubkey: addr_script(&f.ecc),
    });
    tx.expiry_height = 50;
    let coin = |s: &[u8], value| TxOut {
        value,
        script_pubkey: s.to_vec(),
    };
    async fn answer(f: &mut Fix, tx: &Transaction) -> (bool, Vec<usize>) {
        let hex_in = hex::encode(tx.serialize().unwrap());
        let v = call_json(&mut f.w, &f.node, "signrawtransaction", &[json!(hex_in)]).await;
        let unsigned = v["errors"].as_array().cloned().unwrap_or_default();
        let ids: Vec<String> = unsigned
            .iter()
            .map(|e| e["txid"].as_str().unwrap().to_string())
            .collect();
        let at = tx
            .vin
            .iter()
            .enumerate()
            .filter(|(_, i)| ids.contains(&yew_core::tx::txid_hex(&i.prevout.txid)))
            .map(|(n, _)| n)
            .collect();
        (v["complete"].as_bool().unwrap(), at)
    }
    // signed as if the unknown coin were worth nothing: the group holds for that signer only
    let mut blind = tx.clone();
    let assumed = [coin(&script, COIN), coin(&script, COIN), coin(&[], 0)];
    pq_shared::sign_group(&mut blind, &assumed, &key, BRANCH).unwrap();
    blind.vin[2].script_sig = vec![0x51];
    pq_shared::verify_leader(
        &blind,
        &pq_shared::compute(&blind, &assumed).unwrap().unwrap(),
        0,
        &script,
        BRANCH,
    )
    .unwrap();
    assert_eq!(answer(&mut f, &blind).await, (false, vec![1]));
    // the coin in a block, the signature over it: complete
    f.node
        .mine(vec![coinbase(3, vec![0x51], 0), pays[2].clone()], 0);
    f.w.sync(&f.node).await.unwrap();
    let mut whole = tx.clone();
    let spent = [coin(&script, COIN), coin(&script, COIN), coin(&other, COIN)];
    pq_shared::sign_group(&mut whole, &spent, &key, BRANCH).unwrap();
    whole.vin[2].script_sig = vec![0x51];
    assert_eq!(answer(&mut f, &whole).await, (true, vec![]));
    // and the signature made without it no longer holds
    assert_eq!(answer(&mut f, &blind).await, (false, vec![1]));
}

// ------------------------------------------------------------------ shared signatures (beta7 CL-18)

/// The input bytes of `tx` (outpoint, sequence, compact size, scriptSig): clients §2.5.
fn input_bytes(tx: &Transaction) -> usize {
    tx.vin
        .iter()
        .map(|i| 40 + if i.script_sig.len() < 0xfd { 1 } else { 3 } + i.script_sig.len())
        .sum()
}

/// The spent coins of `tx`, in input order, from the wallet's view.
fn spent_of(f: &Fix, tx: &Transaction) -> Vec<yew_core::tx::TxOut> {
    tx.vin
        .iter()
        .map(|i| {
            let (script_pubkey, value) = f.prevout(&i.prevout.txid, i.prevout.n);
            yew_core::tx::TxOut {
                value,
                script_pubkey,
            }
        })
        .collect()
}

/// A fixture whose Falcon address holds its 5 YEC coin and ten more of 1 YEC; with `share` the node
/// lists `pqfeatures.sharedsignatures.nextblock: true`.
async fn eleven_falcon_coins(name: &str, share: bool) -> Fix {
    let mut f = fixture(name).await;
    f.node.0.lock().unwrap().shared_signatures = share;
    let fn_ = f.fn_.clone();
    let mut block = vec![coinbase(2, vec![0x51], 0)];
    block.extend(
        (0..10u32).map(|n| payment(OutPoint { txid: [6; 32], n }, addr_script(&fn_), COIN)),
    );
    f.node.mine(block, 0);
    f.w.sync(&f.node).await.unwrap();
    f
}

/// N-5: `z_sendmany` from one Falcon address shares one signature over its eleven coins when the
/// next block takes it: the inputs are 1,620 + 10 x 41 bytes (clients §2.5), the group verifies
/// (`pq_shared::verify`), and the fee, priced on that size, is below the fee of the same send
/// signed input by input (1,620 x 11 bytes), which is what a node without the entry gets.
#[tokio::test]
async fn z_sendmany_shares_one_signature_per_address() {
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let mut fees = Vec::new();
    for share in [false, true] {
        let mut f = eleven_falcon_coins(if share { "share-on" } else { "share-off" }, share).await;
        let fn_ = f.fn_.clone();
        f.send(&fn_, &[(&to, 14 * COIN)], None, None).await.unwrap();
        let (tx, raw) = f.last_sent();
        assert_eq!(tx.vin.len(), 11);
        let spent = spent_of(&f, &tx);
        if share {
            assert_eq!(
                input_bytes(&tx),
                1_620 + 10 * 41,
                "clients §2.5, Falcon shared"
            );
            assert!(
                tx.vin[1..].iter().all(|i| i.script_sig.is_empty()),
                "members empty"
            );
            yew_core::pq_shared::verify(&tx, &spent, VAULT_BRANCH).unwrap();
        } else {
            assert_eq!(input_bytes(&tx), 11 * 1_620, "clients §2.5, Falcon today");
            check_pq_signatures(&f, &tx);
        }
        let paid: i64 = tx.vout.iter().map(|o| o.value).sum();
        let fee = spent.iter().map(|o| o.value).sum::<i64>() - paid;
        // the fee covers the signed size at the plain post-quantum rate
        assert!(fee >= (yewd_wallet::pq_fee_rate() * raw.len() as i64 + 999) / 1000);
        fees.push(fee);
    }
    assert!(fees[1] < fees[0], "the shared send pays less: {fees:?}");
}

/// N-5: `z_mergetoaddress` of one Falcon address's eleven coins shares, priced on the shared size:
/// 1,620 + 10 x 41 input bytes, a fee below the same merge signed input by input.
#[tokio::test]
async fn z_mergetoaddress_shares_one_signature_per_address() {
    let mut fees = Vec::new();
    for share in [false, true] {
        let mut f = eleven_falcon_coins(if share { "merge-on" } else { "merge-off" }, share).await;
        let to = text_of(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
        let fn_ = f.fn_.clone();
        let p = vec![
            json!([fn_]),
            json!(to),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("NoPrivacy"),
        ];
        let r = call_json(&mut f.w, &f.node, "z_mergetoaddress", &p).await;
        assert_eq!(r["mergingUTXOs"].as_i64(), Some(11));
        let opid = r["opid"].as_str().unwrap().to_string();
        let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
        assert_eq!(res[0]["status"], "success", "{res}");
        let (tx, raw) = f.last_sent();
        let spent = spent_of(&f, &tx);
        if share {
            assert_eq!(input_bytes(&tx), 1_620 + 10 * 41);
            yew_core::pq_shared::verify(&tx, &spent, VAULT_BRANCH).unwrap();
        } else {
            assert_eq!(input_bytes(&tx), 11 * 1_620);
        }
        let fee = 15 * COIN - tx.vout[0].value;
        assert!(fee >= (yewd_wallet::pq_fee_rate() * raw.len() as i64 + 999) / 1000);
        fees.push(fee);
    }
    assert!(fees[1] < fees[0], "the shared merge pays less: {fees:?}");
}

/// N-5: `signrawtransaction` signs input by input unless asked with "ALL|PQSHARED"; asked, it
/// shares, and an unknown amount is refused.
#[tokio::test]
async fn signrawtransaction_shares_only_when_asked() {
    let mut f = eleven_falcon_coins("raw-share", true).await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let mut t = Transaction::new_v4();
    t.expiry_height = 100;
    let script = addr_script(&f.fn_);
    let mine: Vec<(String, u32)> =
        f.w.coins
            .iter()
            .filter(|c| c.script == script && c.value == COIN)
            .map(|c| (c.txid.clone(), c.vout))
            .take(3)
            .collect();
    for (txid, n) in &mine {
        t.vin.push(yew_core::tx::TxIn::new(OutPoint {
            txid: yew_core::tx::txid_from_hex(txid).unwrap(),
            n: *n,
        }));
    }
    t.vout.push(yew_core::tx::TxOut {
        value: 29 * COIN / 10,
        script_pubkey: addr_script(&to),
    });
    let unsigned = hex::encode(t.serialize().unwrap());
    let sign = |kind: Option<&str>, prevtxs: Value| {
        let mut p = vec![json!(unsigned), prevtxs, Value::Null];
        if let Some(k) = kind {
            p.push(json!(k));
        }
        p
    };
    let decode = |v: &Value| {
        let raw = hex::decode(v["hex"].as_str().unwrap()).unwrap();
        Transaction::parse(&raw).unwrap().0
    };
    let r = call_json(
        &mut f.w,
        &f.node,
        "signrawtransaction",
        &sign(None, Value::Null),
    )
    .await;
    let alone = decode(&r);
    assert!(
        alone.vin.iter().all(|i| !i.script_sig.is_empty()),
        "ALL: one each"
    );
    let r = call_json(
        &mut f.w,
        &f.node,
        "signrawtransaction",
        &sign(Some("ALL|PQSHARED"), Value::Null),
    )
    .await;
    let shared = decode(&r);
    assert!(!shared.vin[0].script_sig.is_empty());
    assert!(shared.vin[1..].iter().all(|i| i.script_sig.is_empty()));
    yew_core::pq_shared::verify(&shared, &spent_of(&f, &shared), VAULT_BRANCH).unwrap();
    let no_amount = json!([{"txid": mine[0].0, "vout": mine[0].1,
        "scriptPubKey": hex::encode(&script)}]);
    let e =
        f.w.call(
            &f.node,
            "signrawtransaction",
            &sign(Some("ALL|PQSHARED"), no_amount),
        )
        .await
        .unwrap_err();
    assert!(
        e.message.starts_with("ALL|PQSHARED needs the amount"),
        "{}",
        e.message
    );
}

/// beta7 (bonsai.md §4.4): `getnewaddress "pqbonsai"` is refused while the node's
/// `pqfeatures.bonsai.useheight` is above the tip, and makes a Bonsai address once it is at the tip.
#[tokio::test]
async fn getnewaddress_pqbonsai_follows_the_use_height() {
    let mut f = fixture("pqbonsai-useheight").await;
    for _ in 0..60 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    // the mock lists useheight = height + 50; the wallet reads it at a sync over a new block
    let tip = f.w.tip_height() as u64 + 1;
    f.node.0.lock().unwrap().bonsai_height = Some(tip + 2 - 50);
    f.mine_sync().await;
    assert_eq!(f.w.chain.bonsai_use, Some((tip + 2) as u32));
    let e =
        f.w.call(&f.node, "getnewaddress", &[json!("pqbonsai")])
            .await
            .unwrap_err();
    assert!(e.message.starts_with("pqbonsai-not-active"), "{e:?}");
    let tip = tip + 1;
    f.node.0.lock().unwrap().bonsai_height = Some(tip - 50);
    f.mine_sync().await;
    assert_eq!(f.w.tip_height() as u64, tip, "useheight is the tip");
    let a =
        f.w.call(&f.node, "getnewaddress", &[json!("pqbonsai")])
            .await
            .unwrap()
            .text()
            .trim_matches('"')
            .to_string();
    let id = yew_core::keys::parse_pq_yec_address(Network::Regtest, &a).unwrap();
    assert_eq!(id.scheme, yew_core::pq::SCHEME_BONSAI, "{a}");
}

/// N-5: `z_shieldcoinbase` of three mature rewards at one Falcon address shares one signature when
/// the next block takes it: the leader signs, the members are empty, the group verifies.
#[tokio::test]
async fn z_shieldcoinbase_shares_one_signature_per_address() {
    let mut f = fixture("shield-shared").await;
    f.node.0.lock().unwrap().shared_signatures = true;
    let zaddr = f.zaddr.clone();
    let fn_ = f.fn_.clone();
    for _ in 0..3 {
        let h = f.node.0.lock().unwrap().blocks.len() as u32;
        f.node
            .mine(vec![coinbase(h, addr_script(&fn_), 5 * COIN)], 0);
    }
    for _ in 0..101 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_shieldcoinbase",
        &[json!(fn_), json!(zaddr)],
    )
    .await;
    let opid = r["opid"].as_str().unwrap().to_string();
    let st = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(st[0]["status"], "success", "{st}");
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vin.len(), 3);
    assert!(!tx.vin[0].script_sig.is_empty(), "the leader signs");
    assert!(
        tx.vin[1..].iter().all(|i| i.script_sig.is_empty()),
        "members empty"
    );
    let spent = spent_of(&f, &tx);
    yew_core::pq_shared::verify(&tx, &spent, VAULT_BRANCH).unwrap();
}

/// Review A of #96: mainnet has no Bonsai (`bonsai_next` is false on mainnet whatever the node
/// lists): a mainnet wallet whose node lists a Bonsai use height below the tip is refused
/// `getnewaddress "pqbonsai"` (`pqbonsai-not-active`) and a payment to a Bonsai address (mainnet
/// reads no Bonsai address, so that refusal is the address's).
#[tokio::test]
async fn mainnet_has_no_bonsai_whatever_the_use_height() {
    let node = MockNode::default();
    node.0.lock().unwrap().vault_height = Some(1);
    genesis(&node);
    for _ in 0..60 {
        let h = node.0.lock().unwrap().blocks.len() as u32;
        node.mine(vec![coinbase(h, vec![0x51], 0)], 0);
    }
    let tip = node.0.lock().unwrap().blocks.len() as u64 - 1;
    node.0.lock().unwrap().bonsai_height = Some(tip - 50);
    let d = dir("mainnet-bonsai");
    let mut w = Wallet::open(
        &d,
        Network::Mainnet,
        Box::new(TestSigner(yewd_signer::Keystore::from_mnemonic(
            Network::Mainnet,
            PHRASE,
        ))),
        0,
    )
    .unwrap();
    w.sync(&node).await.unwrap();
    assert_eq!(w.chain.bonsai_use, Some(tip as u32), "the node lists it");
    let e = w
        .call(&node, "getnewaddress", &[json!("pqbonsai")])
        .await
        .unwrap_err();
    assert!(e.message.starts_with("pqbonsai-not-active"), "{e:?}");
    let id = yew_core::pq::PqKeyId {
        scheme: yew_core::pq::SCHEME_BONSAI,
        hash: [0x44; 32],
    };
    let to = yew_core::keys::pq_yec_form(Network::Mainnet, &id).unwrap();
    let from = w
        .call(&node, "getnewaddress", &[])
        .await
        .unwrap()
        .text()
        .trim_matches('"')
        .to_string();
    let e = w
        .call(
            &node,
            "z_sendmany",
            &[json!(from), json!([{"address": to, "amount": 1.0}])],
        )
        .await
        .unwrap_err();
    // mainnet makes no Bonsai address, so the payment stops at the address, before the use height
    assert!(
        e.message.contains("unknown address format")
            || e.message.starts_with("pqbonsai-not-active"),
        "{e:?}"
    );
    assert!(node.0.lock().unwrap().sent.is_empty());
}

/// beta7 payment matrix: an ECC source pays a Bonsai address once the node lists Bonsai's use
/// height (`z_sendmany` and `z_mergetoaddress`): the wallet builds the 35-byte post-quantum output
/// itself, as for SLH-DSA and FN-DSA, and its fee counts the larger output.
#[tokio::test]
async fn ecc_pays_a_bonsai_address() {
    let mut f = fixture("ecc-bonsai").await;
    for _ in 0..60 {
        f.mine();
    }
    f.w.sync(&f.node).await.unwrap();
    let tip = f.w.tip_height() as u64 + 1;
    f.node.0.lock().unwrap().bonsai_height = Some(tip - 50);
    f.mine_sync().await;
    let to = yew_core::keys::encode_pq_yec(
        Network::Regtest,
        &PqKeyId {
            scheme: yew_core::pq::SCHEME_BONSAI,
            hash: [0x66; 32],
        },
    )
    .unwrap();
    assert!(to.starts_with("rqb"), "{to}");
    let s = addr_script(&to);
    assert!(yew_core::pq::pq_coin_of(&s).is_some() && yew_core::pq::pqpkh_of(&s).is_none());
    let ecc = f.ecc.clone();
    let amount = COIN / 10;
    f.send(&ecc, &[(to.as_str(), amount)], None, None)
        .await
        .unwrap_or_else(|e| panic!("ECC -> Bonsai: {e:?}"));
    let (tx, _) = f.last_sent();
    assert!(
        tx.vout
            .iter()
            .any(|o| o.script_pubkey == s && o.value == amount),
        "the Bonsai output"
    );
    f.mine_sync().await;
    // every ECC coin merged into the Bonsai address
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_mergetoaddress",
        &[
            json!(["ANY_TADDR"]),
            json!(to),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("NoPrivacy"),
        ],
    )
    .await;
    let opid = r["opid"].as_str().unwrap().to_string();
    let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(res[0]["status"], "success", "{res}");
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vout.len(), 1);
    assert_eq!(
        tx.vout[0].script_pubkey, s,
        "merged into the Bonsai address"
    );
}

/// beta7 payment matrix: `gettransaction` of a send funded by this wallet's Sapling notes lists
/// the fee (ycashd's form): the transparent and Sapling values in, less every value out.
#[tokio::test]
async fn gettransaction_lists_the_fee_of_a_sapling_funded_send() {
    let mut f = fixture("sapling-fee").await;
    let zaddr = f.zaddr.clone();
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x33; 20]);
    let amount = COIN / 10;
    let txid = f
        .send(&zaddr, &[(to.as_str(), amount)], None, None)
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    let out: i64 = tx.vout.iter().map(|o| o.value).sum();
    let fee = tx.shielded.value_balance - out;
    assert!(fee > 0, "fee {fee}");
    f.mine_sync().await;
    let g = call_json(&mut f.w, &f.node, "gettransaction", &[json!(txid)]).await;
    assert_eq!(g["fee"].as_f64(), Some(-(fee as f64) / COIN as f64), "{g}");
}

/// beta7 payment matrix (ycashd MS-6a): `z_sendmany` from an ECC and from a Sapling source, and
/// `z_mergetoaddress`, pay a Falcon multisig address once the node lists multisig usable; a node
/// without the multisig forms reads no such address.
#[tokio::test]
async fn z_sendmany_and_merge_pay_a_falcon_multisig_address() {
    let mut f = fixture("pay-multisig").await;
    let h = [0x77; 32];
    let to = yew_core::keys::encode_pq_multisig(Network::Regtest, &h);
    assert!(to.starts_with("rqk"), "{to}");
    let s = yew_core::script::pq_multisig_script(&h);
    let ecc = f.ecc.clone();
    let amount = COIN / 10;
    let e = f
        .send(&ecc, &[(to.as_str(), amount)], None, None)
        .await
        .unwrap_err();
    assert!(
        e.1.starts_with("Invalid parameter, unknown address format"),
        "{e:?}"
    );
    f.node.0.lock().unwrap().multisig = true;
    let zaddr = f.zaddr.clone();
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    f.mine_sync().await;
    for src in [ecc.clone(), zaddr.clone()] {
        f.send(&src, &[(to.as_str(), amount)], None, None)
            .await
            .unwrap_or_else(|e| panic!("{src} -> multisig: {e:?}"));
        let (tx, _) = f.last_sent();
        assert!(
            tx.vout
                .iter()
                .any(|o| o.script_pubkey == s && o.value == amount),
            "{src}: the multisig output"
        );
        f.mine_sync().await;
    }
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_mergetoaddress",
        &[
            json!(["ANY_TADDR"]),
            json!(to),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("NoPrivacy"),
        ],
    )
    .await;
    let opid = r["opid"].as_str().unwrap().to_string();
    let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(res[0]["status"], "success", "{res}");
    let (tx, _) = f.last_sent();
    assert_eq!(tx.vout.len(), 1);
    assert_eq!(
        tx.vout[0].script_pubkey, s,
        "merged into the multisig address"
    );
}

/// Review of #111: a Falcon multisig recipient of `z_sendmany` and `z_mergetoaddress` gets ycashd's
/// checks: its dust threshold priced at its largest spend (PQMultisigDustInputSize, 2,541 zat at
/// the relay floor), no memo, and `pq-multisig-not-yet` while multisig is not usable at the next
/// block.
#[tokio::test]
async fn falcon_multisig_recipient_dust_memo_and_not_yet() {
    let mut f = fixture("multisig-checks").await;
    let h = [0x78; 32];
    let to = yew_core::keys::encode_pq_multisig(Network::Regtest, &h);
    let s = yew_core::script::pq_multisig_script(&h);
    let ecc = f.ecc.clone();
    let zaddr = f.zaddr.clone();
    // listed but not usable at the next block
    {
        let mut c = f.node.0.lock().unwrap();
        c.multisig = true;
        c.multisig_not_yet = true;
    }
    let e = f
        .send(&ecc, &[(to.as_str(), COIN / 10)], None, None)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        (
            -5,
            "pq-multisig-not-yet: a Falcon multisig address can be paid only once multisig is usable at the next block".to_string()
        )
    );
    f.node.0.lock().unwrap().multisig_not_yet = false;
    assert_eq!(
        yew_core::multisig_send::multisig_dust(yew_core::params::RELAY_FLOOR_ZAT_PER_KB),
        2_541
    );
    // z_sendmany: one zat below the threshold refused, the threshold paid
    let e = f
        .send(&ecc, &[(to.as_str(), 2_540)], None, None)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        (
            -8,
            "Invalid parameter, amount 0.0000254 is below the dust threshold 0.00002541 of a post-quantum output".to_string()
        )
    );
    f.send(&ecc, &[(to.as_str(), 2_541)], None, None)
        .await
        .unwrap();
    let (tx, _) = f.last_sent();
    assert!(tx
        .vout
        .iter()
        .any(|o| o.script_pubkey == s && o.value == 2_541));
    f.mine_sync().await;
    // a memo to a multisig address: ycashd's text
    f.send(&ecc, &[(&zaddr, COIN)], None, None).await.unwrap();
    f.mine_sync().await;
    let e =
        f.w.call(
            &f.node,
            "z_sendmany",
            &[
                json!(zaddr),
                json!([{"address": to, "amount": 0.1, "memo": "00"}]),
            ],
        )
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (-8, "Memos cannot be sent to transparent addresses.")
    );
    // z_mergetoaddress: a coin of 3,540 / 3,541 zat at its own address, merged at a 1,000 zat fee
    let merge = |from: &str| {
        vec![
            json!([from]),
            json!(to),
            json!(0.00001),
            Value::Null,
            Value::Null,
            Value::Null,
            json!("NoPrivacy"),
        ]
    };
    for (value, refused) in [(3_540, true), (3_541, false)] {
        let a = text_of(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
        f.send(&ecc, &[(a.as_str(), value)], None, None)
            .await
            .unwrap();
        f.mine_sync().await;
        let r = f.w.call(&f.node, "z_mergetoaddress", &merge(&a)).await;
        if refused {
            let e = r.unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (-8, "Invalid parameter, amount 0.0000254 is below the dust threshold 0.00002541 of a post-quantum output")
            );
            continue;
        }
        let r: Value = serde_json::from_str(&r.unwrap().text()).unwrap();
        let opid = r["opid"].as_str().unwrap().to_string();
        let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
        assert_eq!(res[0]["status"], "success", "{res}");
        let (tx, _) = f.last_sent();
        assert_eq!(tx.vout.len(), 1);
        assert_eq!(
            (tx.vout[0].script_pubkey.clone(), tx.vout[0].value),
            (s.clone(), 2_541)
        );
    }
}

/// Review of #111 (ycashd gettransaction): a merge of ECC coins and Sapling notes into a foreign
/// address (a positive Sapling value balance) lists the amount as the credit less GetValueOut,
/// and a transaction with an input whose funding transaction the wallet does not hold lists no fee.
#[tokio::test]
async fn gettransaction_amount_and_fee_as_ycashd() {
    let mut f = fixture("gettx-ycashd").await;
    let zaddr = f.zaddr.clone();
    let ecc = f.ecc.clone();
    f.send(&ecc, &[(&zaddr, 2 * COIN)], None, None)
        .await
        .unwrap();
    // the note at the merge's anchor depth
    for _ in 0..3 {
        f.mine_sync().await;
    }
    let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x34; 20]);
    let r = call_json(
        &mut f.w,
        &f.node,
        "z_mergetoaddress",
        &[
            json!([ecc, zaddr]),
            json!(to),
            json!(0.00002),
            Value::Null,
            Value::Null,
            Value::Null,
            json!("AllowFullyTransparent"),
        ],
    )
    .await;
    let opid = r["opid"].as_str().unwrap().to_string();
    let res = call_json(&mut f.w, &f.node, "z_getoperationresult", &[json!([opid])]).await;
    assert_eq!(res[0]["status"], "success", "{res}");
    let txid = res[0]["result"]["txid"].as_str().unwrap().to_string();
    let (tx, _) = f.last_sent();
    assert!(tx.shielded.value_balance > 0 && !tx.vin.is_empty(), "{r}");
    assert_eq!(tx.vout.len(), 1);
    let out = tx.vout[0].value;
    f.mine_sync().await;
    let g = call_json(&mut f.w, &f.node, "gettransaction", &[json!(txid)]).await;
    assert_eq!(g["amountZat"].as_i64(), Some(-out), "{g}");
    assert_eq!(g["fee"].as_f64(), Some(-0.00002), "{g}");
    // a wallet coin and another party's coin in one transaction: no fee
    let ecc2 = text_of(f.w.call(&f.node, "getnewaddress", &[]).await.unwrap());
    let fund = payment(
        yew_core::tx::OutPoint {
            txid: [0xcd; 32],
            n: 0,
        },
        addr_script(&ecc2),
        COIN,
    );
    let h = f.node.0.lock().unwrap().blocks.len() as u32;
    f.node.mine(vec![coinbase(h, vec![0x51], 0), fund], 0);
    f.w.sync(&f.node).await.unwrap();
    let coin =
        f.w.coins
            .iter()
            .find(|c| c.script == addr_script(&ecc2))
            .unwrap()
            .clone();
    let mut id: [u8; 32] = hex::decode(&coin.txid).unwrap().try_into().unwrap();
    id.reverse();
    let mut t = Transaction::new_v4();
    for op in [
        yew_core::tx::OutPoint {
            txid: id,
            n: coin.vout,
        },
        yew_core::tx::OutPoint {
            txid: [0xab; 32],
            n: 0,
        },
    ] {
        let mut i = yew_core::tx::TxIn::new(op);
        i.script_sig = vec![0x51];
        t.vin.push(i);
    }
    t.vout.push(yew_core::tx::TxOut {
        value: 3 * COIN,
        script_pubkey: addr_script(&to),
    });
    let raw = t.serialize().unwrap();
    let joint = yew_core::tx::txid_hex(&Transaction::parse(&raw).unwrap().1);
    let h = f.node.0.lock().unwrap().blocks.len() as u32;
    f.node.mine(vec![coinbase(h, vec![0x51], 0), raw], 0);
    f.w.sync(&f.node).await.unwrap();
    let g = call_json(&mut f.w, &f.node, "gettransaction", &[json!(joint)]).await;
    assert!(g.get("fee").is_none(), "{g}");
    assert_eq!(g["amountZat"].as_i64(), Some(-3 * COIN), "{g}");
}
