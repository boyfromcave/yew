// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Review M-2 (YW-1): a Yugen deposit's coin locks are written with the deposit's scope before
//! the engine proves, so a process that stops (or a call dropped) between the plan and the
//! signature releases them at the next open; a released or committed plan clears its scope.

mod common;

use common::*;

const COIN: i64 = 100_000_000;

async fn funded(name: &str) -> (MockNode, std::path::PathBuf, Wallet) {
    let node = MockNode::default();
    genesis(&node);
    let d = dir(name);
    let mut w = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    w.sync(&node).await.unwrap();
    let a = w
        .call(&node, "getnewaddress", &[])
        .await
        .unwrap()
        .text()
        .trim_matches('"')
        .to_string();
    let script = yewd_wallet::rpc::parse_taddr_script(Network::Regtest, &a).unwrap();
    let foreign = OutPoint {
        txid: [7; 32],
        n: 0,
    };
    node.mine(
        vec![
            coinbase(1, vec![0x51], 0),
            payment(foreign, script, 2 * COIN),
        ],
        0,
    );
    for h in 2..4u32 {
        node.mine(vec![coinbase(h, vec![0x51], 0)], 0);
    }
    w.sync(&node).await.unwrap();
    (node, d, w)
}

#[tokio::test]
async fn a_stopped_deposit_releases_its_coins_at_the_next_open() {
    let (node, d, mut w) = funded("ydscope").await;
    let plan = w
        .yugen_deposit_plan(&node, "ANY_TADDR", None, COIN, 1)
        .await
        .unwrap();
    let ops: Vec<String> = plan
        .inputs
        .iter()
        .map(|c| {
            format!(
                "{}:{}",
                yew_core::tx::txid_hex(&c.outpoint.txid),
                c.outpoint.n
            )
        })
        .collect();
    assert!(!ops.is_empty());
    for op in &ops {
        assert!(w.st.locks.contains(op), "locked while the engine proves");
        assert!(w.st.deposit_scope.contains(op), "written with the scope");
    }
    // the process stops here (no release, no commit): the next open frees the coins
    drop(w);
    let w = Wallet::open(&d, Network::Regtest, core_signer(&d.join("signer")), 0).unwrap();
    assert!(w.st.deposit_scope.is_empty());
    for op in &ops {
        assert!(!w.st.locks.contains(op), "released at the next open");
    }
    // a released plan clears its scope
    let mut w = w;
    w.sync(&node).await.unwrap();
    let plan = w
        .yugen_deposit_plan(&node, "ANY_TADDR", None, COIN, 1)
        .await
        .unwrap();
    w.yugen_deposit_release(&plan);
    assert!(w.st.deposit_scope.is_empty());
    assert!(w.st.locks.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// Beta7 CL-18 step 4: a bundled deposit from a multisig or a Bonsai address is refused with
/// its reason, before any coin is chosen or locked.
#[tokio::test]
async fn a_bonsai_or_multisig_coin_is_refused_for_a_bundled_deposit() {
    let (node, _d, mut w) = funded("ydbonsai").await;
    let ms = yew_core::keys::encode_pq_multisig(Network::Regtest, &[3u8; 32]);
    let e = w
        .yugen_deposit_plan(&node, &ms, None, COIN, 1)
        .await
        .unwrap_err();
    assert!(
        e.message.contains("does not spend a multisig coin"),
        "{}",
        e.message
    );
    let id = yew_core::pq::PqKeyId {
        scheme: yew_core::pq::SCHEME_BONSAI,
        hash: [4u8; 32],
    };
    let bonsai = yew_core::keys::encode_pq_yec(Network::Regtest, &id).unwrap();
    let e = w
        .yugen_deposit_plan(&node, &bonsai, None, COIN, 1)
        .await
        .unwrap_err();
    assert!(
        e.message.contains("does not spend a Bonsai coin"),
        "{}",
        e.message
    );
    // the coins stay free: a plan from the P2PKH coins still covers the amount
    w.yugen_deposit_plan(&node, "ANY_TADDR", None, COIN, 1)
        .await
        .unwrap();
}
