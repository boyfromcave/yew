// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The engine's node calls under yewd go over the relay (decision record Y-W13, second review
//! round, item 2): no connection to the node, no credential; the node's own error keeps its code.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use serde_json::{json, Value};
use yewd_yugen::account::Relay;
use yewd_yugen::node::Rpc;

#[test]
fn a_relayed_node_call_is_one_line_on_the_relay() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut w = theirs.try_clone().unwrap();
        for line in BufReader::new(theirs).lines() {
            let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
            let ans = match v["method"].as_str() {
                Some("getblockcount") => json!({"ok": {"result": 42}}),
                Some("submittransfer") => json!({"ok": {"error": {"code": -32601, "message": "Method not found"}}}),
                _ => json!({"error": "node: not a call the engine may make"}),
            };
            seen.push(v);
            writeln!(w, "{ans}").unwrap();
        }
        seen
    });
    let fd: std::os::fd::OwnedFd = ours.into();
    let signer_line = Relay::from_file(std::fs::File::from(fd)).unwrap();
    let node = Rpc::relayed(signer_line.another().unwrap(), true);
    assert!(node.is_loopback());
    assert!(!Rpc::relayed(signer_line.another().unwrap(), false).is_loopback());
    assert_eq!(node.call("getblockcount", json!([])).unwrap(), json!(42));
    let e = node.call("submittransfer", json!([{"tx": "00", "route": "leaf"}])).unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (-32601, "Method not found"));
    let e = node.call("dumpprivkey", json!(["x"])).unwrap_err();
    assert_eq!(e.code, -1);
    assert!(e.message.contains("not a call the engine may make"), "{}", e.message);
    drop(node);
    drop(signer_line);
    let seen = served.join().unwrap();
    assert_eq!(seen[0], json!({"op": "node", "method": "getblockcount", "params": []}));
    assert_eq!(seen.len(), 3);
}
