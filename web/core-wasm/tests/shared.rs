//! The browser's half of a refused shared signature, run in the browser: what `confirm` and
//! `confirm_rebuilt` do with a post-quantum preview around its broadcast (`take_pq`,
//! `pq_send_refused`, `rebuilt_info` in `src/lib.rs`, through `PqPreviewsForTest`), on wasm32 in a
//! dedicated worker, over a wallet on OPFS that signs with the browser's own Falcon build.
//!
//! - Only the node's own refusal of a shared signature (`64: pq-shared-signature-not-yet`) is
//!   answered: the send is signed again, each coin by itself, at the tip given, kept under the
//!   same id, and the error is `rebuilt: <notice>`. Nothing is taken out for a broadcast by
//!   `confirm`'s side; only the fee named by `confirm_rebuilt`'s side takes it.
//! - Any other refusal reaches the page as it is and nothing is kept.
//! - A rebuilt send with an unusual fee is kept and needs its own acknowledgement.
//!
//! The first-use height of shared signatures is the test's (`share-for-test`): no network has
//! one. Needs no server (web/scripts/test-core-wasm.sh: `FUND=0 TESTS=shared`).
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;
use yew_core::build::pq_send::{self, PqSendPreview};
use yew_core::coins::{Utxo, UtxoClass};
use yew_core::gate::GateError;
use yew_core::keys;
use yew_core::net::NetError;
use yew_core::params::{self, Network, VAULT_BRANCH_ID};
use yew_core::tx::{OutPoint, Transaction};
use yew_core::wallet::{Wallet, WalletError};
use yew_web_core::PqPreviewsForTest;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const NOT_YET: &str = "64: pq-shared-signature-not-yet";
const ID: &str = "q-first";

fn message(e: &JsValue) -> String {
    js_sys::Reflect::get(e, &"message".into())
        .unwrap()
        .as_string()
        .expect("an Error")
}

fn field(v: &JsValue, key: &str) -> JsValue {
    js_sys::Reflect::get(v, &key.into()).unwrap()
}

fn text(v: &JsValue, key: &str) -> String {
    field(v, key)
        .as_string()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

fn rejected(message: &str) -> WalletError {
    WalletError::Net(NetError::SendRejected {
        code: -26,
        message: message.into(),
    })
}

/// A mainnet wallet (Falcon from the first block) whose first Falcon address holds three coins
/// of 10 YEC; shared signatures usable from the test's height 0.
async fn wallet(dir: &str) -> (Wallet, String, String) {
    yew_web_core::install_storage().await.expect("opfs");
    let network = Network::Mainnet;
    let mut w = Wallet::open(
        &format!("{dir}/yew-{}.sqlite", network.chain_name()),
        network,
        PHRASE,
        "",
        Some(5),
    )
    .expect("open");
    w.set_share_from_for_test(Some(0));
    let id = *w.own_falcon_holders().unwrap().keys().min().unwrap();
    let from = keys::encode_pq_yec(network, &id).unwrap();
    let utxos: Vec<Utxo> = (1u8..4)
        .map(|i| Utxo {
            outpoint: OutPoint {
                txid: [i; 32],
                n: 0,
            },
            address: from.clone(),
            script: yew_core::pq::pqpkh_script(&id).unwrap(),
            value: 10 * params::COIN,
            height: 10,
            class: UtxoClass::PqOwned,
            cents: 0,
        })
        .collect();
    w.store.replace_utxos(&utxos).unwrap();
    let to = keys::encode_p2pkh(network, &[0x42; 20]);
    (w, from, to)
}

fn shared_send(w: &Wallet, from: &str, to: &str, zat: i64) -> PqSendPreview {
    let p = pq_send::build_pq_send(w, from, to, zat, 100, VAULT_BRANCH_ID).expect("a send");
    assert!(p.shared && p.inputs.len() == 2);
    p
}

#[wasm_bindgen_test]
async fn a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee() {
    let (w, from, to) = wallet("shared-rebuilt").await;
    let p = shared_send(&w, &from, &to, 15 * params::COIN);
    let mut held = PqPreviewsForTest::default();
    held.hold(ID, p.clone());
    assert_eq!(held.kept(ID), Some("pq"));
    // `confirm` takes the preview out and broadcasts it; the server refuses the shared signature
    let taken = held.take(ID, None, None).expect("the first confirmation");
    assert_eq!(taken, p);
    assert_eq!(held.kept(ID), None);
    let e = held.refused(&w, ID, &p, rejected(NOT_YET), 150, VAULT_BRANCH_ID);
    assert_eq!(held.kept(ID), Some("rebuilt"));
    let m = message(&e);
    let server = format!("send rejected (-26): {NOT_YET}");
    assert!(
        m.starts_with(&format!("rebuilt: The server refused the send: {server}.")),
        "{m}"
    );
    // what `pq_send_rebuilt` gives the page
    let info = held.rebuilt(ID).expect("the rebuilt send");
    assert_eq!(format!("rebuilt: {}", text(&info, "notice")), m);
    assert_eq!(text(&info, "refusal"), server);
    assert_eq!(text(&info, "firstFeeZat"), p.fee.to_string());
    assert_eq!(text(&info, "firstAmountZat"), p.amount.to_string());
    assert_eq!(text(&info, "firstChangeZat"), p.change.to_string());
    assert_eq!(field(&info, "firstInputs").as_f64(), Some(2.0));
    let q = field(&info, "preview");
    assert_eq!(text(&q, "previewId"), ID);
    let fee: i64 = text(&q, "feeZat").parse().unwrap();
    assert!(fee > p.fee);
    assert_eq!(text(&q, "amountZat"), p.amount.to_string());
    assert_eq!(
        text(&q, "changeZat"),
        (p.change - (fee - p.fee)).to_string()
    );
    // at the tip handed over (150), not the refused preview's (100)
    assert_eq!(p.expiry_height, 140);
    assert_eq!(field(&q, "expiryHeight").as_f64(), Some(190.0));
    assert!(m.contains("Expires at block 190 instead of 140."), "{m}");
    // `confirm` never takes it, however often it is called; nor does another fee
    for _ in 0..2 {
        let again = held.take(ID, None, None).unwrap_err();
        assert_eq!(message(&again), m);
    }
    for named in [p.fee, fee - 1, fee + 1, 0] {
        let wrong = held.take(ID, Some(named), None).unwrap_err();
        assert_eq!(message(&wrong), m, "{named}");
    }
    assert_eq!(held.kept(ID), Some("rebuilt"));
    // `confirm_rebuilt` with the fee the page showed
    let sent = held
        .take(ID, Some(fee), None)
        .expect("the second confirmation");
    assert_eq!(held.kept(ID), None);
    assert!(!sent.shared && sent.fee == fee && sent.inputs == p.inputs);
    let (tx, _) = Transaction::parse(&sent.raw).unwrap();
    tx.check_script_sig_sizes().unwrap();
    assert!(tx.vin.iter().all(|i| !i.script_sig.is_empty()));
    // its refusal is final: the server's words, nothing kept
    let last = held.refused(&w, ID, &sent, rejected(NOT_YET), 150, VAULT_BRANCH_ID);
    assert_eq!(message(&last), format!("network: {server}"));
    assert_eq!(held.kept(ID), None);
    assert!(message(&held.rebuilt(ID).unwrap_err()).starts_with("invalid: "));
    assert!(message(&held.take(ID, Some(fee), None).unwrap_err()).starts_with("invalid: "));
}

#[wasm_bindgen_test]
async fn another_refusal_reaches_the_page_as_it_is() {
    let (w, from, to) = wallet("shared-other").await;
    let p = shared_send(&w, &from, &to, 15 * params::COIN);
    let mut held = PqPreviewsForTest::default();
    let dry_run = WalletError::Gate(GateError::Refused {
        valid: false,
        verdict: "pq-shared-signature-not-yet".into(),
        burned: 0,
        would_be_rejected: true,
        unconfirmed_inputs: 0,
    });
    let cases = [
        (rejected("18: bad-txns-inputs-spent"), "network"),
        (rejected("tx-expiring-soon"), "network"),
        (rejected("txn-already-in-mempool"), "network"),
        (
            rejected("64: pq-shared-signature-not-yet, and more"),
            "network",
        ),
        (rejected(""), "network"),
        (dry_run, "gate"),
        (
            WalletError::Other("x; status unknown, txid 00: check before sending again".into()),
            "build",
        ),
    ];
    for (e, kind) in cases {
        let want = format!("{kind}: {e}");
        held.hold(ID, p.clone());
        held.take(ID, None, None).expect("the first confirmation");
        let got = held.refused(&w, ID, &p, e, 150, VAULT_BRANCH_ID);
        assert_eq!(message(&got), want);
        assert_eq!(held.kept(ID), None, "{want}");
        assert!(!w.shared_refused(), "{want}");
        assert!(message(&held.take(ID, Some(p.fee), None).unwrap_err()).starts_with("invalid: "));
    }
    // a confirmation naming a fee is none for a send that was not rebuilt
    held.hold(ID, p.clone());
    assert!(message(&held.take(ID, Some(p.fee), None).unwrap_err()).starts_with("invalid: "));
    assert_eq!(held.kept(ID), Some("pq"));
}

#[wasm_bindgen_test]
async fn a_flagged_rebuild_is_kept_and_needs_its_own_acknowledgement() {
    let (w, from, to) = wallet("shared-flagged").await;
    let mut t = w.pq_terms();
    t.fee_rate_zat_per_kb = params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB;
    w.set_pq_terms_for_test(t);
    w.set_fee_reference_for_test(50_000);
    let p = shared_send(&w, &from, &to, 11 * params::COIN);
    let first_ack = p.fee_guard.ack.clone().expect("a flagged fee");
    let mut held = PqPreviewsForTest::default();
    held.hold(ID, p.clone());
    // the first confirmation needs the first acknowledgement
    assert!(message(&held.take(ID, None, None).unwrap_err()).starts_with("build: unusual-fee:"));
    held.take(ID, None, Some(&first_ack)).expect("acknowledged");
    let e = held.refused(&w, ID, &p, rejected(NOT_YET), 100, VAULT_BRANCH_ID);
    assert!(message(&e).starts_with("rebuilt: "), "{}", message(&e));
    assert_eq!(held.kept(ID), Some("rebuilt"));
    let q = field(&held.rebuilt(ID).unwrap(), "preview");
    let fee: i64 = text(&q, "feeZat").parse().unwrap();
    let own_ack = text(&q, "unusualFeeAck");
    assert!(own_ack != first_ack && !text(&q, "feeNote").is_empty());
    // the fee named, but not its own acknowledgement: nothing is taken
    for ack in [None, Some(first_ack.as_str())] {
        let e = held.take(ID, Some(fee), ack).unwrap_err();
        assert!(
            message(&e).starts_with("build: unusual-fee:"),
            "{}",
            message(&e)
        );
        assert_eq!(held.kept(ID), Some("rebuilt"));
    }
    // the acknowledgement, but not the fee
    assert!(message(&held.take(ID, None, Some(&own_ack)).unwrap_err()).starts_with("rebuilt: "));
    let sent = held.take(ID, Some(fee), Some(&own_ack)).expect("both");
    assert!(!sent.shared && sent.fee == fee);
}

#[wasm_bindgen_test]
async fn a_send_that_cannot_be_signed_again_says_so_beside_the_servers_words() {
    let (w, from, to) = wallet("shared-short").await;
    // two coins of 10 YEC cover the shared fee, not the fee of two signatures at this rate
    let mut t = w.pq_terms();
    t.fee_rate_zat_per_kb = params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB;
    w.set_pq_terms_for_test(t);
    let p = shared_send(&w, &from, &to, 15 * params::COIN);
    let ack = p.fee_guard.ack.clone();
    let mut held = PqPreviewsForTest::default();
    held.hold(ID, p.clone());
    held.take(ID, None, ack.as_deref())
        .expect("the first confirmation");
    let e = held.refused(&w, ID, &p, rejected(NOT_YET), 100, VAULT_BRANCH_ID);
    let m = message(&e);
    assert!(
        m.starts_with(&format!(
            "network: The server refused the send: send rejected (-26): {NOT_YET}."
        )) && m.contains("Insufficient")
            && m.contains("Nothing was signed again"),
        "{m}"
    );
    assert_eq!(held.kept(ID), None);
    // remembered: the next preview is signed coin by coin
    assert!(w.shared_refused());
    let next = pq_send::build_pq_send(&w, &from, &to, 5 * params::COIN, 100, VAULT_BRANCH_ID);
    assert!(!next.expect("a send").shared);
}
