// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The host-pair client pieces that need no running host: the DPF copy, the pair rule, the
//! deletion token, the short address of a hosted static address.

use yewd_yugen::account::Account;
use yewd_yugen::dpf;
use yewd_yugen::hosts::Pair;
use yewd_yugen::yaddr::{Static, YugenAddress};

#[test]
fn dpf_shares_xor_to_the_point() {
    let (a, b) = dpf::gen_random(37, 24);
    let (x, y) = (a.eval_prefix(64), b.eval_prefix(64));
    for i in 0..64 {
        assert_eq!(x[i] ^ y[i], (i == 37) as u8);
    }
}

#[test]
fn pair_and_short_address() {
    assert!(Pair::new("127.0.0.1:1").is_err(), "one host is not a pair");
    let p = Pair::new("127.0.0.1:1,127.0.0.1:2").unwrap();
    assert_eq!(Pair::del_token(&[1u8; 32]), Pair::del_token(&[1u8; 32]));
    assert_ne!(Pair::del_token(&[1u8; 32]), Pair::del_token(&[2u8; 32]));
    let acct = Account::from_seed(&[9u8; 32], 2).unwrap();
    let a = acct.static_address_hosts(0, &p.names);
    assert_eq!(a.hosts.len(), 2);
    assert_ne!(a.short(), acct.static_address(0).short(), "the short address commits to the hosts");
    let s = YugenAddress { network: 2, stat: Static::Short(a.flags, a.short()), request: None }.encode();
    assert!(s.starts_with("yqrf1") && s.len() == 67, "{s}");
    let m = YugenAddress { network: 0, stat: Static::Short(a.flags, a.short()), request: None }.encode();
    assert_eq!(m.len(), 66, "mainnet short form: 66 characters");
}

/// A static payment anchored at the end of one mailbox epoch and mined after the receiver's last
/// session crossed into the next epoch is read by the session that covers its block; and a wallet
/// whose sessions ran under the older range reads again from activation once.
#[test]
fn package_anchored_before_an_epoch_boundary_is_found() {
    use yewd_yugen::hosts::{package_epoch, package_epochs, package_from, HOST_EPOCHS_VERSION};
    use yewd_yugen::schedule::due;
    use yugen_ref::params::{ANCHOR_GRID, ANCHOR_WINDOW, MAILBOX_EPOCH_BLOCKS};
    let activation = 160;
    let edge = 3 * MAILBOX_EPOCH_BLOCKS; // the first block of epoch 3
    for ha in (edge - 2 * ANCHOR_WINDOW..edge).step_by(ANCHOR_GRID as usize) {
        for mined in ha + 1..=ha + ANCHOR_WINDOW {
            // the receiver's sessions, one per sync period, from activation up to the block
            let mut last = None;
            let mut seen = false;
            while let Some(target) = due(last, mined + 16, activation) {
                let from = package_from(last, HOST_EPOCHS_VERSION, activation);
                if from < mined && mined <= target {
                    seen = package_epochs(from, target).contains(&package_epoch(ha));
                }
                last = Some(target);
            }
            assert!(seen, "anchor {ha} mined at {mined}");
        }
    }
    // the defect: the session after the boundary read only the epoch of its own blocks
    let (ha, from, to) = (edge - ANCHOR_GRID, edge, edge + 16);
    assert!(!(from / MAILBOX_EPOCH_BLOCKS..=to / MAILBOX_EPOCH_BLOCKS).contains(&package_epoch(ha)));
    assert!(package_epochs(from, to).contains(&package_epoch(ha)));
    // recovery: a wallet past the window under the older range reads from activation once
    let later = edge + 5 * MAILBOX_EPOCH_BLOCKS;
    assert_eq!(package_from(Some(later), 0, activation), activation);
    assert!(package_epochs(package_from(Some(later), 0, activation), later + 16).contains(&package_epoch(ha)));
    assert_eq!(package_from(Some(later), HOST_EPOCHS_VERSION, activation), later);
    assert_eq!(package_from(None, HOST_EPOCHS_VERSION, activation), activation);
}
