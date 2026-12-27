// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The CL-13 refusals of the YEW core on containers made by real nodes: the calls of the beta7
//! joining run (workspace plan clients.md CL-24), its ycash6 leg (`scripts/real-run/beta7/recorded/`,
//! yewd on ycashd -disablewallet) and its kogany leg (`recorded/kogany/`, yewd on koganyd). The
//! first `pqmultisig_newtx` of step 2 (made by ycashd) and its first signature (by yewd). The YEW
//! light seat (`recorded/yew-light/`, step 2y): the YEW core over lightwalletd-dd as one of three
//! co-signers with yewd and ycashd.

use sha2::Digest;
use yew_core::multisig_send::{self as ms, MultisigDraft, NextBlock};
use yew_core::params::Network;
use yew_core::script;
use yew_core::tx::{Transaction, TxIn, TxOut};

const NET: Network = Network::Regtest;

const RECORDED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../scripts/real-run/beta7/recorded"
);

/// The rows of a leg's `calls.jsonl` (`leg`: "" the ycash6 leg, "kogany/" the kogany leg).
fn calls(leg: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(format!("{RECORDED}/{leg}calls.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn results(leg: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{RECORDED}/{leg}results.json")).unwrap())
        .unwrap()
}

/// The unsigned container of the first step-2 spend and its first signed form, as the nodes answered.
fn recorded(leg: &str) -> (MultisigDraft, MultisigDraft) {
    let rows: Vec<serde_json::Value> = calls(leg)
        .into_iter()
        .filter(|r: &serde_json::Value| r["step"] == "2" && r.get("result").is_some())
        .collect();
    let newtx = rows
        .iter()
        .find(|r| r["method"] == "pqmultisig_newtx")
        .unwrap();
    let unsigned = newtx["result"]["container"].as_str().unwrap();
    let signed = rows
        .iter()
        .find(|r| r["method"] == "pqmultisig_sign" && r["params"][0] == unsigned)
        .unwrap()["result"]["container"]
        .as_str()
        .unwrap();
    (
        MultisigDraft::from_text(NET, unsigned).unwrap(),
        MultisigDraft::from_text(NET, signed).unwrap(),
    )
}

fn error<T: std::fmt::Debug>(r: Result<T, impl std::fmt::Display>) -> String {
    r.unwrap_err().to_string()
}

fn changed(d: &MultisigDraft, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = d.as_bytes().to_vec();
    b.truncate(b.len() - 32);
    f(&mut b);
    let sum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// The same spend, unsigned, for network byte `network`, its transaction changed by `f`.
fn rebuilt(d: &MultisigDraft, network: u8, f: impl FnOnce(&mut Transaction)) -> Vec<u8> {
    let v = d.view();
    let mut tx = Transaction::new_v4();
    tx.vin = v.inputs.iter().map(|(op, _)| TxIn::new(*op)).collect();
    tx.vout = v.outputs;
    tx.expiry_height = v.expiry_height;
    let amounts: Vec<i64> = v.inputs.iter().map(|(_, a)| *a).collect();
    f(&mut tx);
    let mut b = b"YPMT\x01".to_vec();
    b.push(network);
    b.extend(v.branch_id.to_le_bytes());
    for part in [tx.serialize().unwrap(), v.policy.to_bytes()] {
        yew_core::tx::write_compact_size(&mut b, part.len() as u64);
        b.extend(part);
    }
    b.extend(amounts.iter().flat_map(|a| a.to_le_bytes()));
    b.push(0);
    let sum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

#[test]
fn node_containers_and_the_core_refusals() {
    core_refusals("");
}

#[test]
fn kogany_leg_containers_and_the_core_refusals() {
    core_refusals("kogany/");
}

/// The kogany leg against the ycash6 leg: yewd builds the same merges on either node (bytes and fee
/// of every step-3 cell), every node of the run took each merge's block, koganyd included, and the
/// 2-of-3 spends of every maker and order were mined.
#[test]
fn kogany_leg_matches_the_ycash6_leg() {
    let (six, kg) = (results(""), results("kogany/"));
    assert_eq!(kg["backend"], "koganyd");
    for step in ["1", "2", "3", "6"] {
        assert_eq!(
            kg["steps"][step]["pass"], true,
            "kogany leg step {step}: {}",
            kg["steps"][step]
        );
    }
    let cells = |r: &serde_json::Value, wallet: &str| -> Vec<(String, u64, u64, u64)> {
        r["sizes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["wallet"] == wallet && c["scheme"] != "Bonsai")
            .map(|c| {
                let s = |k: &str| c[k].as_u64().unwrap();
                (
                    c["scheme"].as_str().unwrap().to_string(),
                    s("coins"),
                    s("bytes"),
                    s("fee"),
                )
            })
            .collect()
    };
    let yewd_kogany = cells(&kg, "yewd-kogany");
    assert_eq!(yewd_kogany.len(), 6);
    assert_eq!(yewd_kogany, cells(&six, "yewd"));
    assert_eq!(cells(&kg, "ycashd-2"), cells(&six, "ycashd-2"));
    for c in kg["sizes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["scheme"] != "Bonsai")
    {
        assert_eq!(c["full_signatures"], 1, "{c}");
        let accepted = c["accepted"].as_object().unwrap();
        assert_eq!(
            accepted.get("yewd-kogany"),
            Some(&serde_json::Value::Bool(true)),
            "{c}"
        );
        assert!(accepted.values().all(|v| v == true), "{c}");
    }
    let spends = calls("kogany/")
        .into_iter()
        .filter(|r| r["step"] == "2" && r["method"] == "pqmultisig_finalize")
        .filter(|r| r["result"]["txid"].as_str().is_some_and(|t| t.len() == 64))
        .count();
    assert_eq!(spends, 6);
}

/// The container rows of the YEW light seat: `(spend, kind)` to its text (kind `new`, `signed`,
/// `combined`).
fn yew_containers() -> std::collections::HashMap<(String, String), String> {
    calls("yew-light/")
        .into_iter()
        .filter(|r| r["step"] == "2y" && r["method"] == "container")
        .map(|r| {
            let p = |i: usize| r["params"][i].as_str().unwrap().to_string();
            (
                (p(0), p(1)),
                r["result"]["container"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// The YEW light wallet held one key of a 2-of-3 with yewd and ycashd: each of the three built two
/// spends, the other two signed in both orders, all six were mined. The core reads every container
/// the nodes made and signed; what it combines from the nodes' signatures is the container it sent,
/// and a node combines the core's signature with its own.
#[test]
fn yew_light_seat() {
    let r = results("yew-light/");
    assert_eq!(r["steps"]["2y"]["pass"], true, "{}", r["steps"]["2y"]);
    let spends = r["yew_light"].as_array().unwrap();
    assert_eq!(spends.len(), 6);
    for maker in ["yew-light", "yewd", "ycashd-2"] {
        let built = spends.iter().filter(|s| s["maker"] == maker).count();
        assert_eq!(built, 2, "{maker}");
        // both signing orders of the other two seats
        let mut orders: Vec<(&str, &str)> = spends
            .iter()
            .filter(|s| s["maker"] == maker)
            .map(|s| (s["first"].as_str().unwrap(), s["second"].as_str().unwrap()))
            .collect();
        orders.sort();
        let mut others: Vec<&str> = ["yew-light", "yewd", "ycashd-2"]
            .into_iter()
            .filter(|m| *m != maker)
            .collect();
        others.sort();
        let mut want = vec![(others[0], others[1]), (others[1], others[0])];
        want.sort();
        assert_eq!(orders, want, "{maker}");
    }
    assert!(spends
        .iter()
        .all(|s| s["conf"] == 1 && s["txid"].as_str().is_some_and(|t| t.len() == 64)));

    let texts = yew_containers();
    let rows = calls("yew-light/");
    let draft = |t: &str| MultisigDraft::from_text(NET, t).unwrap();
    let signed_by_nodes = |unsigned: &str| -> Vec<MultisigDraft> {
        rows.iter()
            .filter(|r| r["method"] == "pqmultisig_sign" && r["params"][0] == unsigned)
            .map(|r| draft(r["result"]["container"].as_str().unwrap()))
            .collect()
    };
    for s in spends {
        let tag = s["spend"].as_str().unwrap().to_string();
        let get = |kind: &str| texts.get(&(tag.clone(), kind.to_string()));
        if s["maker"] == "yew-light" {
            // built by the core: both nodes sign it, the core combines their signatures
            let new = draft(get("new").unwrap());
            assert_eq!(new.view().signers.len(), 0, "{tag}");
            assert_eq!(new.view().policy.k(), 2);
            assert!(
                new.view().outputs.iter().any(|o| o.value == 25_000_000),
                "{tag}"
            );
            let signed = signed_by_nodes(get("new").unwrap());
            assert_eq!(signed.len(), 2, "{tag}");
            let combined = MultisigDraft::combine_all(&signed).unwrap();
            assert_eq!(combined.view().signers.len(), 2, "{tag}");
            assert_eq!(
                combined.view().signers,
                draft(get("combined").unwrap()).view().signers,
                "{tag}"
            );
        } else {
            // built by a node: the core signs one signature, a node combines it with its own
            let ours = get("signed").unwrap();
            let one = draft(ours);
            assert_eq!(one.view().signers.len(), 1, "{tag}");
            let combine = rows
                .iter()
                .find(|r| {
                    r["method"] == "pqmultisig_combine"
                        && r["params"][0]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|t| t == ours))
                })
                .unwrap();
            let both = draft(combine["result"]["container"].as_str().unwrap());
            assert_eq!(both.view().signers.len(), 2, "{tag}");
            let finalized = rows.iter().any(|r| {
                r["method"] == "pqmultisig_finalize"
                    && r["params"][0] == combine["result"]["container"]
                    && r["result"]["txid"] == s["txid"]
            });
            assert!(finalized, "{tag}");
        }
    }
    // the core's refusals on the YEW seat: a false amount, a coin that is not on the chain
    let refused = |want: &str| {
        rows.iter().any(|r| {
            r["node"] == "yew-light"
                && r["method"] == "yew-cli multisig-sign"
                && r["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains(want))
        })
    };
    assert!(refused("pqmultisig-amount-mismatch"));
    assert!(refused("pqmultisig-amounts-unknown"));
}

fn core_refusals(leg: &str) {
    let (d, one) = recorded(leg);
    let parse = |b: &[u8]| error(MultisigDraft::parse(NET, b));
    assert_eq!(d.view().signers.len(), 0);
    assert_eq!(one.view().signers.len(), 1);
    let record = d.as_bytes().len() - 32 - 1..one.as_bytes().len() - 32;

    // the same signer twice; a signer at another place; a key outside the set
    let twice = changed(&one, |b| {
        let again = b[record.start + 1..].to_vec();
        b.extend(again);
        b[record.start] = 2;
    });
    let e = parse(&twice);
    println!("REFUSED signer twice: {e}");
    assert_eq!(e, "pqmultisig-container-malformed: its signers");
    let place = one.as_bytes()[record.start + 1];
    let e = parse(&changed(&one, |b| b[record.start + 1] = (place + 1) % 3));
    println!("REFUSED signer at another place: {e}");
    assert_eq!(e, "pqmultisig-container-malformed: its signers");
    let e = parse(&changed(&one, |b| {
        for x in &mut b[record.start + 2..][..897] {
            *x ^= 0x5a;
        }
    }));
    println!("REFUSED a key outside the set: {e}");
    assert_eq!(e, "pqmultisig-container-malformed: its signers");

    // k - 1 signatures
    let v = one.view();
    let next = NextBlock {
        height: u64::from(v.expiry_height) - 1,
        branch_id: v.branch_id,
        multisig: true,
    };
    let e = error(one.finalize(&next));
    println!("REFUSED k - 1 signatures: {e}");
    assert!(e.starts_with("pqmultisig-incomplete: 1 of 2"), "{e}");

    // another network; above the size bound
    let e = parse(&rebuilt(&d, 1, |_| ()));
    println!("REFUSED a foreign network: {e}");
    assert!(e.starts_with("pqmultisig-container-network"), "{e}");
    let mut large = one.as_bytes().to_vec();
    large.resize(ms::MAX_CONTAINER + 1, 0);
    let e = parse(&large);
    println!("REFUSED above the size bound: {e}");
    assert!(e.contains("too large"), "{e}");

    // a hidden extra output: the view shows it, it does not combine, a signature grafted onto it is invalid
    let extra = TxOut {
        value: 1_000_000,
        script_pubkey: script::p2pkh_script(&[0x66; 20]),
    };
    let more = MultisigDraft::parse(
        NET,
        &rebuilt(&d, 2, |tx| {
            let last = tx.vout.len() - 1;
            tx.vout[last].value -= extra.value;
            tx.vout.push(extra.clone());
        }),
    )
    .unwrap();
    assert_eq!(more.view().outputs.last(), Some(&extra));
    let e = error(MultisigDraft::combine_all(&[one.clone(), more.clone()]));
    println!("REFUSED a hidden extra output: {e}");
    assert!(e.starts_with("pqmultisig-container-mismatch"), "{e}");
    let tail = one.as_bytes()[record.clone()].to_vec();
    let grafted = MultisigDraft::parse(
        NET,
        &changed(&more, |b| {
            b.pop();
            b.extend(&tail);
        }),
    )
    .unwrap();
    let e = error(MultisigDraft::combine_all(std::slice::from_ref(&grafted)));
    println!("REFUSED a signature of another payment: {e}");
    assert!(e.starts_with("pqmultisig-signature-invalid"), "{e}");
}
