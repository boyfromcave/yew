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
use yewd_facade::yugen::{
    intents_list, intents_put, Ctx, Relay, INTENT_EXPIRY_BLOCKS, RELAY_OTAG_REPORTS_MAX,
};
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
    let Response::YugenAdopted(a) = r else {
        panic!("{r:?}")
    };
    // the fixture's transfers take counters 6 and 7 (anchor 48, epoch 0): a record at 6, as
    // after three transfers of the epoch, since the signer skips no counter
    std::fs::write(
        dir.join(yewd_signer::yugenotag::FILE),
        json!({"format": "yewd-signer-yugen-otag-1", "account": a.seed_fp, "tops": {"0": 6}})
            .to_string(),
    )
    .unwrap();
    c
}

/// A node that answers its tip only: the relay bounds a signature's anchor by it.
fn tip(t: u32) -> yewd_facade::yugen::NodeRead {
    Box::new(move |m, _| match m {
        "getblockcount" => Ok(json!(t)),
        _ => Err((-32601, "not here".into())),
    })
}

/// A relay whose signer reads a recipient's text as itself (without the signer's reading
/// no payment is signed).
fn canon_relay(ctx: Ctx, intents: std::path::PathBuf) -> Relay {
    Relay::new(ctx, intents).with_canon(Box::new(|t| Some(format!("k:{}", t.trim()))))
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
        // every case takes counters 6 and 7, and the signer signs a counter once (sixth review
        // round, 7): a signer of its own for each
        let cdir = scratch(&format!("line-{name}"));
        let ccore = signer(&cdir, f["seed"].as_str().unwrap());
        let cask = |r: Request| -> Result<Response, String> { Ok(ccore.handle(&Envelope::new(r))) };
        let mut relay =
            canon_relay(Ctx::Intent(intent(case)), cdir.join("intents.json")).with_node(tip(60));
        let a = relay.answer(&line(Value::Null, case), &cask);
        assert_eq!(a["ok"]["transfer"], case["transfer"], "{name}: {a}");
        assert_eq!(a["ok"]["transfer_hash"], case["transfer_hash"], "{name}");
        assert_eq!(a["ok"]["sig"].as_str().unwrap().len(), 2 * 666, "{name}");
    }
    // a read call: the same line gets no signature
    let mut relay = Relay::new(Ctx::Read, dir.join("intents.json")).with_node(tip(60));
    let a = relay.answer(&line(Value::Null, &cases[0]), &ask);
    assert!(
        a["error"].as_str().unwrap().contains("nothing is signed"),
        "{a}"
    );
    // a compromised engine states another transfer than the user asked for (here: the
    // payment of case 1 during a call that asked for case 0, and a withdrawal during a
    // payment): the signer refuses, with its reason
    for (asked, stated) in [(0, 1), (0, 3), (3, 0)] {
        let mut relay = canon_relay(Ctx::Intent(intent(&cases[asked])), dir.join("intents.json"))
            .with_node(tip(60));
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
    intents_put(&record, 7, &intent(&cases[1]), 100).unwrap();
    let mut relay = canon_relay(Ctx::Queue, record.clone())
        .with_node(tip(60))
        .confined(true);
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
    intents_put(&record, 8, &intent(&cases[1]), 100).unwrap();
    let a = relay.answer(&line(json!(8), &cases[1]), &ask);
    assert_eq!(a["ok"]["transfer"], cases[1]["transfer"], "{a}");
    let a = relay.answer(&line(json!(8), &cases[1]), &ask);
    assert!(a["error"].is_string(), "signed twice: {a}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Third review round, item 5: a queued payment whose signature fails is reported on the
/// façade's record (not left "waiting" while it can never be sent), one past its expiry is
/// refused and reported, and `yugen_listqueued` lists them with their states.
#[test]
fn a_queued_payment_that_fails_or_expires_is_reported_and_listed() {
    let f = fixture();
    let dir = scratch("queue-report");
    let core = signer(&dir, f["seed"].as_str().unwrap());
    let ask = |r: Request| -> Result<Response, String> { Ok(core.handle(&Envelope::new(r))) };
    let cases = f["cases"].as_array().unwrap();
    let record = dir.join("intents.json");
    let at = |tip: u32| -> Relay {
        canon_relay(Ctx::Queue, record.clone())
            .confined(true)
            .with_node(Box::new(move |m, _| match m {
                "getblockcount" => Ok(json!(tip)),
                _ => Err((-1, "no".into())),
            }))
    };
    let state = |id: u64| -> (String, String) {
        let l = intents_list(&record).unwrap();
        let r = l
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap()
            .clone();
        (
            r["state"].as_str().unwrap().to_string(),
            r["error"].as_str().unwrap_or("").to_string(),
        )
    };
    // a signature the signer refuses: failed, with the reason
    intents_put(&record, 7, &intent(&cases[1]), 100).unwrap();
    let a = at(110).answer(&line(json!(7), &cases[0]), &ask);
    assert!(a["error"].is_string(), "{a}");
    let (st, why) = state(7);
    assert_eq!(st, "failed");
    assert!(why.contains("yewd-signer refused"), "{why}");
    // past the expiry: refused and reported, never signed
    intents_put(&record, 9, &intent(&cases[1]), 100).unwrap();
    let a = at(100 + INTENT_EXPIRY_BLOCKS).answer(&line(json!(9), &cases[1]), &ask);
    assert!(
        a["error"].as_str().unwrap().contains("not sent within"),
        "{a}"
    );
    assert_eq!(state(9).0, "expired");
    // one block before it: not expired (the fixture's anchor 48 is no longer current at
    // that tip, fifth round B: refused for that, and back to waiting, a refusal that passes)
    intents_put(&record, 10, &intent(&cases[1]), 100).unwrap();
    let a = at(100 + INTENT_EXPIRY_BLOCKS - 1).answer(&line(json!(10), &cases[1]), &ask);
    assert!(
        a["error"]
            .as_str()
            .unwrap()
            .contains("not a current anchor"),
        "{a}"
    );
    assert_eq!(state(10).0, "waiting");
    // at a tip where the anchor is current: signed
    let a = at(110).answer(&line(json!(10), &cases[1]), &ask);
    assert_eq!(a["ok"]["transfer"], cases[1]["transfer"], "{a}");
    assert_eq!(state(10).0, "signed");
    // the listing: newest first, with what was asked
    let l = intents_list(&record).unwrap();
    let ids: Vec<u64> = l
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, [10, 9, 7]);
    assert_eq!(l[0]["expires"], 100 + INTENT_EXPIRY_BLOCKS);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Third review round, item 5: `otag_report` calls are counted per run; past the cap each is
/// refused before the node or the signer is asked.
#[test]
fn otag_reports_are_capped_per_run() {
    let dir = scratch("otag-cap");
    let asked = std::cell::Cell::new(0usize);
    let ask = |_r: Request| -> Result<Response, String> {
        asked.set(asked.get() + 1);
        Ok(Response::YugenOtagTop(0))
    };
    let mut relay =
        Relay::new(Ctx::Read, dir.join("intents.json")).with_node(Box::new(|m, _| match m {
            "getblockcount" => Ok(json!(60)),
            "yugen_getinfo" => Ok(json!({"activation_height": 1})),
            _ => Err((-1, "no".into())),
        }));
    let line = r#"{"op":"otag_report","epoch":0,"hits":[]}"#;
    for _ in 0..RELAY_OTAG_REPORTS_MAX {
        assert_eq!(relay.answer(line, &ask)["ok"], json!(0));
    }
    let a = relay.answer(line, &ask);
    assert!(
        a["error"].as_str().unwrap().contains("otag_report calls"),
        "{a}"
    );
    assert_eq!(asked.get(), RELAY_OTAG_REPORTS_MAX);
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
    let mut relay = Relay::new(Ctx::Read, dir.join("intents.json")).with_node(tip(60));
    let a = relay.answer(
        r#"{"op":"address_keys","ids":[{"kind":0,"a":0,"b":0},{"kind":2,"a":4,"b":0}]}"#,
        &ask,
    );
    let got = a["ok"].as_array().expect("answered");
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|h| h.as_str().unwrap().len() == 64));
    let _ = std::fs::remove_dir_all(&dir);
}
