// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! A leaf transfer from a payer note to a payee request, built as the wallet builds it.
#![allow(dead_code)]
use yewd_yugen::account::Account;
use yewd_yugen::build::BuildExt;
use yugen_ref::keys::AddrId;
use yugen_ref::registry::Registry;
use yugen_ref::tree::Tree;
use yugen_ref::wallet::{BuildParams, Built, Output, Spend};

pub const NOTE_V: u64 = 5_000_000;
pub const PAY_V: u64 = 1_000_000;
/// The commitment at position 0 before the payer's note.
pub const PRE_CM: [u8; 48] = [1; 48];

pub fn leaf_transfer() -> (Account, Account, Tree, Built) {
    let mut payer = Account::from_seed(&[7u8; 32], 2).unwrap();
    let payee = Account::from_seed(&[9u8; 32], 2).unwrap();
    let d = AddrId::internal(0);
    let note = yugen_ref::note::Note { asset: 0, v: NOTE_V, auth: payer.wallet.auth(d), nkc: payer.wallet.address_keys(d).nkc_d, rho: [3; 48], rcm: [4; 32] };
    let mut tree = Tree::new();
    tree.append(&PRE_CM);
    let pos = tree.append(&note.cm());
    let fee = yugen_ref::params::BASE_FEE + yugen_ref::params::LEAF_PROOF_FEE;
    let spends = [Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, Spend::Dummy { c: 0 }];
    let outputs = [Output::Request { req: payee.request(0, 0), v: PAY_V }, Output::Change { n: 1, v: NOTE_V - PAY_V - fee }];
    let bp = BuildParams {
        branch_id: yugen_ref::params::BRANCH_ID,
        fee_class: 0,
        anchor_height: 208,
        anchor_root: tree.root(),
        anchor_block_hash: [5; 32],
        value_balance: 0,
        vout: vec![],
        otag_counter: [0, 1],
        auth_mode: 0,
        registry: Registry::default(),
    };
    let built = payer.wallet.build_flags(&mut payer.signer, &spends, &outputs, &bp, yugen_ref::transfer::FLAG_LEAFFEE);
    (payer, payee, tree, built)
}

/// The key bundle of the account of `seed` as yewd's signer answers it
/// (`yewd_proto::YugenViewKeys`): viewing keys only.
pub fn bundle(seed: &[u8]) -> serde_json::Value {
    let full = Account::from_seed(seed, 2).unwrap();
    let k = &full.wallet.keys;
    serde_json::json!({"network": k.network, "account": k.account, "nk": hex::encode(k.nk), "ovk_view": hex::encode(k.ovk_view),
           "rsk": hex::encode(k.rsk), "ivk_req": hex::encode(k.ivk_req), "dkm": hex::encode(k.dkm), "saltm": hex::encode(k.saltm),
           "falcon_pk": hex::encode(&full.wallet.pk), "seed_fp": yewd_yugen::store::seed_fingerprint(seed),
           "host_del_token": hex::encode(full.del_token)})
}

/// A stand-in for the façade's relay with the signer behind it: `rkh_d` of the account of
/// `seed`; every signing request is refused.
pub fn relay(seed: &[u8]) -> yewd_yugen::account::Relay {
    use std::io::{BufRead, Write};
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let full = Account::from_seed(seed, 2).unwrap();
    std::thread::spawn(move || {
        let mut w = b.try_clone().unwrap();
        for line in std::io::BufReader::new(b).lines() {
            let Ok(line) = line else { return };
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            let ans = match v["op"].as_str() {
                Some("address_keys") => {
                    let r: Vec<String> = v["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| AddrId { kind: d["kind"].as_u64().unwrap() as u8, a: d["a"].as_u64().unwrap() as u32, b: d["b"].as_u64().unwrap() as u16 })
                        .map(|d| hex::encode(full.wallet.address_keys(d).rkh_d))
                        .collect();
                    serde_json::json!({ "ok": r })
                }
                // the signer's counter record: nothing signed, nothing on chain yet
                Some("otag_report") => serde_json::json!({ "ok": 0 }),
                _ => serde_json::json!({"error": "refused by the stand-in"}),
            };
            let _ = writeln!(w, "{ans}");
        }
    });
    yewd_yugen::account::Relay::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(a))).unwrap()
}

/// The engine as yewd runs it: opened on the viewing keys of the account of `seed`, with a
/// relay that answers address keys.
pub fn engine_on(dir: &std::path::Path, node: yewd_yugen::node::Rpc, seed: &[u8]) -> Result<yewd_yugen::engine::Engine, String> {
    let keys = yewd_yugen::account::ViewKeys::from_json(&bundle(seed))?;
    yewd_yugen::engine::Engine::open_view(dir, node, 2, &keys, Some(relay(seed)))
}
