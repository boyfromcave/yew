// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! W-5 (fixture): scanning a block that holds a leaf transfer credits the payee's note, with a
//! membership path to the root after the block, and the payer's change.
mod common;
use serde_json::json;
use yewd_yugen::scan::{apply_block, BlockData};
use yewd_yugen::store::Store;

#[test]
fn block_fixture_credits_note() {
    let (payer, payee, tree, built) = common::leaf_transfer();
    // The chain before the block holds the tree's two leaves; the block (height 210, anchor 208
    // in slot 13) appends cm_1, cm_2.
    let note_cm = built.witness.spends[0].clone();
    let note_cm = yugen_ref::note::commitment(0, note_cm.v as u64, &payer.wallet.auth(yugen_ref::keys::AddrId::internal(0)), &payer.wallet.address_keys(yugen_ref::keys::AddrId::internal(0)).nkc_d, &note_cm.rho, &note_cm.rcm);
    let mut after = tree.clone();
    after.append(&built.transfer.cm[0]);
    after.append(&built.transfer.cm[1]);
    let block = json!({"height": 210, "tree_size_before": 2, "root_after": hex::encode(after.root()),
        "transfers": [{"txid": "aa", "transfer": hex::encode(built.transfer.encode())}]});
    let b = BlockData::from_json(&block).unwrap();
    let pre = |seed: u8| Store {
        seed_fp: yewd_yugen::store::seed_fingerprint(&[seed; 32]),
        network: 2,
        leaves: vec![hex::encode(common::PRE_CM), hex::encode(note_cm)],
        sizes: [(209u32, 2u64)].into(),
        requests: vec![(0, 0)],
        ..Default::default()
    };
    let mut st = pre(9);
    assert_eq!(apply_block(&mut st, &payee, &b, 200, yugen_ref::params::BRANCH_ID).unwrap(), 1);
    assert_eq!(st.notes[0].v, common::PAY_V);
    assert!(st.notes[0].applied);
    assert_eq!(st.notes[0].pos, 2);
    assert_eq!(st.balance(), common::PAY_V);
    // The payer finds its change by the outgoing tag (epoch counter 1 was used).
    let mut sp = pre(7);
    sp.requests.clear();
    sp.otag_counters.insert(0, 2);
    assert_eq!(apply_block(&mut sp, &payer, &b, 200, yugen_ref::params::BRANCH_ID).unwrap(), 1);
    assert!(sp.notes[0].applied && sp.notes[0].pos == 3);
    // A node root that disagrees is refused.
    let mut bad = block.clone();
    bad["root_after"] = json!(hex::encode([0u8; 48]));
    let mut st2 = pre(9);
    assert!(apply_block(&mut st2, &payee, &BlockData::from_json(&bad).unwrap(), 200, yugen_ref::params::BRANCH_ID).is_err());
}

/// Spec §13.2: the activation block puts the canary commitment at position 0.
#[test]
fn activation_block_appends_canary_leaf() {
    let (_, payee, _, _) = common::leaf_transfer();
    let mut st = Store { network: 2, ..Default::default() };
    let b = BlockData::from_json(&json!({"height": 112, "tree_size_before": 0, "transfers": []})).unwrap();
    apply_block(&mut st, &payee, &b, 112, yugen_ref::params::BRANCH_ID).unwrap();
    assert_eq!(st.leaves, vec![hex::encode(yugen_ref::tree::canary_nullifier().1)]);
    let mut t = yugen_ref::tree::Tree::new();
    t.append(&yugen_ref::tree::canary_nullifier().1);
    assert_eq!(st.tree_at(112).root(), t.root());
    let b2 = BlockData::from_json(&json!({"height": 113, "tree_size_before": 1, "transfers": []})).unwrap();
    apply_block(&mut st, &payee, &b2, 112, yugen_ref::params::BRANCH_ID).unwrap();
}

/// One block per transfer: a deposit-shaped transfer (two dummies) whose two outputs are this
/// wallet's change at outgoing-tag counters `c, c + 1` of epoch 0.
fn change_blocks(acct: &mut yewd_yugen::account::Account, counters: &[u32]) -> Vec<serde_json::Value> {
    use yewd_yugen::build::BuildExt;
    use yugen_ref::wallet::{BuildParams, Output, Spend};
    counters
        .iter()
        .enumerate()
        .map(|(k, &c)| {
            let k = k as u32;
            let bp = BuildParams {
                branch_id: yugen_ref::params::BRANCH_ID,
                fee_class: 0,
                anchor_height: 208,
                anchor_root: [0; 48],
                anchor_block_hash: [5; 32],
                value_balance: -1_000_000,
                vout: vec![],
                otag_counter: [c, c + 1],
                auth_mode: 0,
                registry: yugen_ref::registry::Registry::default(),
            };
            let spends = [Spend::Dummy { c: 2 * k }, Spend::Dummy { c: 2 * k + 1 }];
            let outputs = [Output::Change { n: 2 * k, v: 1000 + k as u64 }, Output::Change { n: 2 * k + 1, v: 7 }];
            let b = acct.wallet.build_flags(&mut acct.signer, &spends, &outputs, &bp, yugen_ref::transfer::FLAG_LEAFFEE);
            json!({"height": 210 + k, "transfers": [{"txid": format!("{k:02x}"), "transfer": hex::encode(b.transfer.encode())}]})
        })
        .collect()
}

fn restore(acct: &yewd_yugen::account::Account, blocks: &[serde_json::Value]) -> Store {
    // a restore: no counter record, nothing known
    let mut st = Store { network: 2, ..Default::default() };
    for b in blocks {
        apply_block(&mut st, acct, &BlockData::from_json(b).unwrap(), 200, yugen_ref::params::BRANCH_ID).unwrap();
    }
    st
}

/// Y-W13 §5.3 (review finding C): a restore from the seed alone finds change at every counter
/// an honest wallet used, well past OTAG_GAP, and continues after the last one.
#[test]
fn restore_finds_change_past_the_gap_and_moves_the_counter() {
    let mut acct = yewd_yugen::account::Account::from_seed(&[7u8; 32], 2).unwrap();
    let counters: Vec<u32> = (0..30).map(|k| 2 * k).collect(); // tags 0..59, in order
    let blocks = change_blocks(&mut acct, &counters);
    let st = restore(&acct, &blocks);
    assert_eq!(st.notes.len(), 60, "every change note is found, not only counters below OTAG_GAP");
    assert_eq!(st.otag_counters.get(&0), Some(&60), "the next counter follows the last one on chain");
}

/// Change at any counter the signer signs (below OTAG_SIGN_BOUND) is found whatever counters
/// went unused before it (transfers signed and never mined), and a hit widens the window by
/// OTAG_GAP past the bound.
#[test]
fn restore_finds_change_after_a_gap_and_widens_past_the_bound() {
    use yewd_yugen::scan::OTAG_SIGN_BOUND;
    let mut acct = yewd_yugen::account::Account::from_seed(&[7u8; 32], 2).unwrap();
    let last = OTAG_SIGN_BOUND - 2;
    // 0,1 then a gap of hundreds, then the last pair below the bound, then pairs past it
    // within OTAG_GAP of the previous hit, then one beyond every window
    let blocks = change_blocks(&mut acct, &[0, 700, last, last + 10, last + 26, last + 200]);
    let st = restore(&acct, &blocks);
    assert_eq!(st.notes.len(), 10, "all but the pair beyond the window");
    assert_eq!(st.otag_counters.get(&0), Some(&(last + 28)));
    // another account's seed finds none of them
    let other = yewd_yugen::account::Account::from_seed(&[8u8; 32], 2).unwrap();
    assert!(restore(&other, &blocks).notes.is_empty());
}

/// Seventh review round, B: a tag of the account can be on chain twice (a deposit someone who
/// holds the outgoing viewing key paid for, and the wallet's own output at the same counter,
/// which the signer signs in an epoch it holds completely). A restore tries every output that
/// carries a tag of the account: one that does not open (the planted one) neither hides, marks
/// as found nor stops the wallet's own, before it or after it.
#[test]
fn restore_opens_every_output_under_one_tag() {
    let mut acct = yewd_yugen::account::Account::from_seed(&[7u8; 32], 2).unwrap();
    let mut blocks = change_blocks(&mut acct, &[0, 2, 4]);
    // another account's deposit carrying this account's tags at counters 2 and 3, and one at
    // 4 and 5: not openable by this account
    let mut other = yewd_yugen::account::Account::from_seed(&[8u8; 32], 2).unwrap();
    let ovk = acct.wallet.keys.ovk_view;
    let planted = |b: &serde_json::Value, cs: [u32; 2], height: u32| {
        let hexs = b["transfers"][0]["transfer"].as_str().unwrap();
        let mut t = yugen_ref::transfer::Transfer::decode(&hex::decode(hexs).unwrap()).unwrap();
        for (i, c) in cs.into_iter().enumerate() {
            t.otag[i] = yugen_ref::transfer::otag(&ovk, 0, c);
        }
        json!({"height": height, "transfers": [{"txid": format!("p{height}"), "transfer": hex::encode(t.encode())}]})
    };
    let theirs = change_blocks(&mut other, &[40, 50]);
    // block order: own 0,1 | planted 2,3 | own 2,3 | own 4,5 | planted 4,5
    let p1 = planted(&theirs[0], [2, 3], 211);
    let p2 = planted(&theirs[1], [4, 5], 214);
    for (k, b) in blocks.iter_mut().enumerate() {
        b["height"] = json!(match k { 0 => 210, 1 => 212, _ => 213 });
    }
    let chain = vec![blocks[0].clone(), p1, blocks[1].clone(), blocks[2].clone(), p2];
    let st = restore(&acct, &chain);
    assert_eq!(st.notes.len(), 6, "every own output is found, the planted ones are not");
    assert!(st.notes.iter().all(|n| !n.txid.starts_with('p')));
    assert_eq!(st.otag_counters.get(&0), Some(&6));
    // only the outputs that opened are recorded as the account's tags on chain
    assert_eq!(st.otag_hits[&0].iter().filter(|h| h.txid.starts_with('p')).count(), 0);
    assert_eq!(st.otag_hits[&0].len(), 6);
}
