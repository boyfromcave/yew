// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The S0 exit-gate test of `table.rs` that calls every listed wallet method (S4: 82 of 82), in a
//! binary of its own. Some of those methods are the Yugen account's, which reach the backend
//! through process-wide statics set by the first façade of the process; alone in its process this
//! test's façade is that first one, so the backend it checks is the one its calls reach, and no
//! other test's fake node sees them. Keep it the only test in this file.

mod common;

use common::*;
use hyper::StatusCode;
use yewd_facade::methods;

#[tokio::test]
async fn every_wallet_method_answers_32601() {
    let dir = scratch("table");
    let node = fake_node(&dir).await;
    let f = facade(
        &dir,
        node.addr,
        &node.cookie,
        &["-rpcuser=u", "-rpcpassword=p"],
    )
    .await;
    let c = client(&f, "u", "p");
    let mut n = 0;
    for (m, _, _) in methods::wallet_methods() {
        n += 1;
        assert!(yewd_wallet::rpc::served(m), "{m} is not served");
        // answered by the façade (an error here: the fake node is no chain, or ycashd's arity
        // check), never forwarded and never "not yet implemented"
        let (_, v, _) = call(&c, m, "[]").await;
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(!msg.starts_with("yewd: not yet implemented"), "{m}: {msg}");
        if let Some(e) = yewd_facade::ycashd::arity_error(m, 0, false) {
            assert_eq!(v["error"]["code"], -32602, "{m}");
            assert_eq!(msg, e, "{m}");
        }
    }
    assert_eq!(
        n,
        22 + 25 + 1 + 30 + 4 + 5 + 2 + 7 + 10,
        "+ 2: K-25 amended for beta2, + 7 for beta3 (item 14, the watch-only imports among them), + 10 for beta7 CL-19 (pqmultisig_*)"
    );
    for m in methods::OUT_OF_SCOPE {
        let (status, v, _) = call(&c, m, "[]").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{m}");
        assert_eq!(v["error"]["code"], -32601, "{m}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("yewd: not served"),
            "{m}"
        );
    }
    let seen = node.seen.lock().unwrap().clone();
    for (m, _, _) in methods::wallet_methods() {
        assert!(!seen.iter().any(|s| s == m), "{m} reached the backend");
    }
    for m in methods::OUT_OF_SCOPE {
        assert!(!seen.iter().any(|s| s == m), "{m} reached the backend");
    }
}
