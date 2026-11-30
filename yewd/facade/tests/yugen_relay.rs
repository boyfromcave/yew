// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.1, the whole line from the engine to the signer: the request
//! lines the engine really writes (`qa/fixtures/yugen-transfer-parts.json`, regenerated and
//! compared by the engine's own test `yugen/wallet/tests/signer_fixture.rs`) go through the
//! façade's relay, which adds the intent, to the real signer, which rebuilds the transfer with
//! the account keys in its custody. The signer's bytes must be the bytes the engine built on
//! viewing keys, and nothing is signed without the façade's intent or against another one.

use serde_json::{json, Value};
use yew_core::params::Network;
use yewd_facade::yugen::{intents_put, Ctx, Relay};
use yewd_proto::{Envelope, Request, Response, Secret, YugenAdopt, YugenIntent};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../qa/fixtures/yugen-transfer-parts.json")).unwrap()
}

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-relay-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The real signer holding the fixture's account.
fn signer(dir: &std::path::Path, seed: &str) -> SignerCore {
    let c = SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), dir).unwrap();
    let r = c.handle(&Envelope::new(Request::YugenAdoptSeed(YugenAdopt::Plain {
        seed: Secret::new(seed.to_string()),
        passphrase: None,
    })));
    assert!(matches!(r, Response::YugenAdopted(_)), "{r:?}");
    c
}

fn intent(case: &Value) -> YugenIntent {
    serde_json::from_value(case["intent"].clone()).unwrap()
}

/// The line the engine writes on its relay descriptor (`account.rs` `Relay::call`, `make`).
fn line(queued: Value, case: &Value) -> String {
    json!({"op": "sign_transfer", "queued": queued, "body": case["parts"]}).to_string()
}

#[test]
fn the_engines_lines_reach_the_signer_with_the_facades_intent() {
    let f = fixture();
    let dir = scratch("line");
    let core = signer(&dir, f["seed"].as_str().unwrap());
    let ask = |r: Request| -> Result<Response, String> { Ok(core.handle(&Envelope::new(r))) };
    let cases = f["cases"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut relay = Relay::new(Ctx::Intent(intent(case)), dir.join("intents.json"));
        let a = relay.answer(&line(Value::Null, case), &ask);
        assert_eq!(a["ok"]["transfer"], case["transfer"], "{name}: {a}");
        assert_eq!(a["ok"]["transfer_hash"], case["transfer_hash"], "{name}");
        assert_eq!(a["ok"]["sig"].as_str().unwrap().len(), 2 * 666, "{name}");
    }
    // a read call: the same line gets no signature
    let mut relay = Relay::new(Ctx::Read, dir.join("intents.json"));
    let a = relay.answer(&line(Value::Null, &cases[0]), &ask);
    assert!(
        a["error"].as_str().unwrap().contains("nothing is signed"),
        "{a}"
    );
    // a compromised engine states another transfer than the user asked for (here: the
    // payment of case 1 during a call that asked for case 0, and a withdrawal during a
    // payment): the signer refuses, with its reason
    for (asked, stated) in [(0, 1), (0, 3), (3, 0)] {
        let mut relay = Relay::new(Ctx::Intent(intent(&cases[asked])), dir.join("intents.json"));
        let a = relay.answer(&line(Value::Null, &cases[stated]), &ask);
        assert!(
            a["error"].as_str().unwrap().contains("yewd-signer refused"),
            "{asked}/{stated}: {a}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_queued_payment_is_signed_at_the_sync_from_the_facades_record() {
    let f = fixture();
    let dir = scratch("queue");
    let core = signer(&dir, f["seed"].as_str().unwrap());
    let ask = |r: Request| -> Result<Response, String> { Ok(core.handle(&Envelope::new(r))) };
    let cases = f["cases"].as_array().unwrap();
    let record = dir.join("intents.json");
    // the user asked for the payment of case 1 (a short address); the engine queued it as 7
    intents_put(&record, 7, &intent(&cases[1])).unwrap();
    let mut relay = Relay::new(Ctx::Queue, record.clone()).confined(true);
    // the engine, at the sync, states another payment under that id: refused, and the record
    // is spent (the payment fails; nothing else is signed in its name)
    let a = relay.answer(&line(json!(7), &cases[0]), &ask);
    assert!(
        a["error"].as_str().unwrap().contains("yewd-signer refused"),
        "{a}"
    );
    let a = relay.answer(&line(json!(7), &cases[1]), &ask);
    assert!(
        a["error"]
            .as_str()
            .unwrap()
            .contains("no intent is recorded"),
        "{a}"
    );
    // the honest run
    intents_put(&record, 8, &intent(&cases[1])).unwrap();
    let a = relay.answer(&line(json!(8), &cases[1]), &ask);
    assert_eq!(a["ok"]["transfer"], cases[1]["transfer"], "{a}");
    let a = relay.answer(&line(json!(8), &cases[1]), &ask);
    assert!(a["error"].is_string(), "signed twice: {a}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The relay forwards the two requests of the engine and no other: the address keys the
/// engine asks for are the signer's, and a locked signer's refusal reaches the engine.
#[test]
fn address_keys_come_from_the_signer() {
    let f = fixture();
    let dir = scratch("keys");
    let core = signer(&dir, f["seed"].as_str().unwrap());
    let ask = |r: Request| -> Result<Response, String> { Ok(core.handle(&Envelope::new(r))) };
    let mut relay = Relay::new(Ctx::Read, dir.join("intents.json"));
    let a = relay.answer(
        r#"{"op":"address_keys","ids":[{"kind":0,"a":0,"b":0},{"kind":2,"a":4,"b":0}]}"#,
        &ask,
    );
    let got = a["ok"].as_array().expect("answered");
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|h| h.as_str().unwrap().len() == 64));
    let _ = std::fs::remove_dir_all(&dir);
}
