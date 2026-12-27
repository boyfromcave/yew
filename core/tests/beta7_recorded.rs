// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The CL-13 refusals of the YEW core on containers made by real nodes: the calls of the beta7
//! joining run (`scripts/real-run/beta7/recorded/calls.jsonl`, workspace plan clients.md CL-24).
//! The first `pqmultisig_newtx` of step 2 (made by ycashd) and its first signature (by yewd).

use sha2::Digest;
use yew_core::multisig_send::{self as ms, MultisigDraft, NextBlock};
use yew_core::params::Network;
use yew_core::script;
use yew_core::tx::{Transaction, TxIn, TxOut};

const NET: Network = Network::Regtest;

/// The unsigned container of the first step-2 spend and its first signed form, as the nodes answered.
fn recorded() -> (MultisigDraft, MultisigDraft) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/real-run/beta7/recorded/calls.jsonl");
    let rows: Vec<serde_json::Value> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|r: &serde_json::Value| r["step"] == "2" && r.get("result").is_some())
        .collect();
    let newtx = rows.iter().find(|r| r["method"] == "pqmultisig_newtx").unwrap();
    let unsigned = newtx["result"]["container"].as_str().unwrap();
    let signed = rows
        .iter()
        .find(|r| r["method"] == "pqmultisig_sign" && r["params"][0] == unsigned)
        .unwrap()["result"]["container"]
        .as_str()
        .unwrap();
    (MultisigDraft::from_text(NET, unsigned).unwrap(), MultisigDraft::from_text(NET, signed).unwrap())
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
    let (d, one) = recorded();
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
    assert!(e.starts_with("pqmultisig-container-malformed"), "{e}");
    let place = one.as_bytes()[record.start + 1];
    let e = parse(&changed(&one, |b| b[record.start + 1] = (place + 1) % 3));
    println!("REFUSED signer at another place: {e}");
    assert!(e.starts_with("pqmultisig-container-malformed"), "{e}");
    let e = parse(&changed(&one, |b| {
        for x in &mut b[record.start + 2..][..897] {
            *x ^= 0x5a;
        }
    }));
    println!("REFUSED a key outside the set: {e}");
    assert!(e.starts_with("pqmultisig-container-malformed"), "{e}");

    // k - 1 signatures
    let v = one.view();
    let next = NextBlock { height: u64::from(v.expiry_height) - 1, branch_id: v.branch_id, multisig: true };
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
    let extra = TxOut { value: 1_000_000, script_pubkey: script::p2pkh_script(&[0x66; 20]) };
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
