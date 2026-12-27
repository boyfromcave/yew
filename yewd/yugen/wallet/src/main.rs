// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `yewd-yugen`: the Yugen wallet engine yewd runs for its `yugen_*` RPCs.
//!
//!   yewd-yugen [-datadir=D] [-node=host:port] [-rpcuser=U -rpcpassword=P | -rpccookiefile=F]
//!              [-network=regtest|testnet|main] [-keysfd=N [-relayfd=M] | -seedfd=N (node-seed)] [-yugenhosts=h1,h2 (https://host[:port] or host:port)] [-yugenbundlerwait=N] [-mustspend=nf[,nf]] <method> [json params array]
//!   yewd-yugen prove a|b      statement JSON {public, witness} on stdin; proof hex on stdout
//!   yewd-yugen verify a|b     {public, proof} JSON on stdin; exit 0 iff the proof verifies
//!
//! Methods: getaddress [{onetime?}] (the Yugen address: short by default, ruling 15), newaddress (= getaddress onetime), debug: newrequest,
//! staticaddress; send [to, amount, memo?]
//! (to: a Yugen address; also a payment request string or a static full address in hex), withdraw [taddr, amount, memo?] (memo refused),
//! depositbuild [to?, amount, memo?, vin, vout] (YW-1: a deposit over the caller's coins, built and proved, inputs unsigned),
//! getbalance, getbalances, listreceived, listnotes, sync (scheduled, §17.8), syncstatus, status [nf1]. The result is one JSON value on stdout;
//! an error is `{"error": message}` on stdout with exit status 1.
//!
//! The engine holds no seed and no signing key (decision record Y-W13,
//! `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`). The caller writes the account's
//! **viewing keys** (yewd's signer's `yugen_view_keys` answer, JSON, one line) into a pipe whose
//! read end this process inherits as fd N (`-keysfd=N`): never the command line, the
//! environment or a file. Without it every wallet method is refused (the caller's wallet is
//! locked). `-relayfd=M` is an inherited socket to the caller, which relays two requests to the
//! signer: `rkh_d` of address identifiers, and the signature of a transfer this engine states
//! by its parts (the caller adds the user's intent). `-seed` is refused in every build.
//!
//! Built with the feature `node-seed` (ycashd's engine, CL-9) it also takes `-seedfd=N`: the
//! account seed (hex, one line) on an inherited descriptor, as ycashd passes it; the engine then
//! signs its own transfers, ignores `YEWD_YUGEN_BUNDLERS` (ycashd forwards its submissions to
//! the bundlers) and opens a state file of an earlier engine. A default build refuses `-seedfd`.
//!
//! The Yugen bundlers (decision record yugen-bundler-first) come from the environment variable
//! `YEWD_YUGEN_BUNDLERS` (`url[,url]`, credentials in a URL's user part), never the command
//! line, which any local user can read (`ps`): `-yugenbundler` is refused.

#[cfg(feature = "provers")]
use std::io::Read;

use serde_json::{json, Value};
use yewd_yugen::engine::Engine;
use yewd_yugen::node::Rpc;
use yewd_yugen::parse_amount;

#[cfg(feature = "provers")]
fn stdin_json() -> Value {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap();
    serde_json::from_str(&s).expect("JSON on stdin")
}

#[cfg(feature = "provers")]
fn prove(sys: &str) -> Result<String, String> {
    use yewd_yugen::prove::{a, b};
    let v = stdin_json();
    let proof = match sys {
        "a" => {
            let s = a::setup();
            let p = a::prove(&s, &v["public"], &v["witness"])?;
            a::verify(&s, &v["public"], &p)?;
            p
        }
        "b" => {
            let s = b::setup();
            let p = b::prove(&s, &v["public"], &v["witness"])?;
            b::verify(&s, &v["public"], &p)?;
            p
        }
        _ => return Err("prove a|b".into()),
    };
    Ok(hex::encode(proof))
}

#[cfg(feature = "provers")]
fn verify(sys: &str) -> Result<String, String> {
    use yewd_yugen::prove::{a, b};
    let v = stdin_json();
    let proof = hex::decode(v["proof"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
    match sys {
        "a" => a::verify(&a::setup(), &v["public"], &proof)?,
        "b" => b::verify(&b::setup(), &v["public"], &proof)?,
        _ => return Err("verify a|b".into()),
    }
    Ok("true".into())
}

fn main() {
    let mut opts = std::collections::HashMap::new();
    let mut pos = Vec::new();
    for a in std::env::args().skip(1) {
        if let Some(kv) = a.strip_prefix('-') {
            let (k, v) = kv.trim_start_matches('-').split_once('=').unwrap_or((kv, ""));
            opts.insert(k.to_string(), v.to_string());
        } else {
            pos.push(a);
        }
    }
    let method = pos.first().cloned().unwrap_or_default();
    let r: Result<String, String> = match method.as_str() {
        #[cfg(feature = "provers")]
        "prove" => prove(pos.get(1).map(String::as_str).unwrap_or("")),
        #[cfg(feature = "provers")]
        "verify" => verify(pos.get(1).map(String::as_str).unwrap_or("")),
        _ => run(&opts, &method, pos.get(1).map(|s| serde_json::from_str(s).unwrap_or(json!([]))).unwrap_or(json!([]))).map(|v| v.to_string()),
    };
    match r {
        Ok(s) => println!("{s}"),
        Err(e) => {
            println!("{}", json!({"error": e}));
            std::process::exit(1)
        }
    }
}

/// Overwrites every string of a parsed key bundle before it is dropped.
fn wipe_json(v: &mut Value) {
    match v {
        Value::String(s) => zeroize::Zeroize::zeroize(s),
        Value::Array(a) => a.iter_mut().for_each(wipe_json),
        Value::Object(o) => o.values_mut().for_each(wipe_json),
        _ => {}
    }
}

fn run(o: &std::collections::HashMap<String, String>, method: &str, p: Value) -> Result<Value, String> {
    // (the list and its credentials from the environment: argv is visible in ps)
    if o.contains_key("yugenbundler") {
        return Err(format!("-yugenbundler is refused on the engine's command line (visible to every local user in ps, credentials included): give the bundlers in the environment variable {}", yewd_bundler_client::BUNDLERS_ENV));
    }
    let relay = match o.get("relayfd") {
        Some(n) => Some(yewd_yugen::account::Relay::from_fd(n.parse().map_err(|_| "-relayfd: a descriptor number")?)?),
        None => None,
    };
    let node_addr = o.get("node").cloned().unwrap_or_else(|| "127.0.0.1:18232".into());
    // under yewd (no -node): the node's calls go through the relay; the engine has no credential
    let node = match (&relay, o.get("node"), o.get("rpccookiefile")) {
        (Some(r), None, _) => Rpc::relayed(r.another()?, o.get("nodelocal").map(String::as_str) == Some("1")),
        (_, _, Some(c)) => Rpc::from_cookie(&node_addr, c).map_err(|e| e.to_string())?,
        _ => Rpc::new(&node_addr, o.get("rpcuser").map(String::as_str).unwrap_or(""), o.get("rpcpassword").map(String::as_str).unwrap_or("")),
    };
    let network = match o.get("network").map(String::as_str) {
        Some("main") => 0,
        Some("testnet") => 1,
        _ => 2,
    };
    let dir = std::path::PathBuf::from(o.get("datadir").cloned().unwrap_or_else(|| ".".into()));
    if o.contains_key("seed") {
        return Err("-seed= is refused: pass the seed on an inherited descriptor (-seedfd=N)".into());
    }
    let mut e = if o.contains_key("seedfd") {
        open_seed(o, &dir, node, network, relay.is_some())?
    } else {
        // decision record Y-W13 §5.1: the viewing keys on -keysfd, the line to the signer (through
        // the façade) on -relayfd; the engine holds no seed
        let n = o.get("keysfd").ok_or("the account's viewing keys were not supplied (-keysfd=N): the wallet is locked")?;
        let line = yewd_yugen::store::read_line_fd(n.parse().map_err(|_| "-keysfd: a descriptor number")?, 1 << 14)?;
        let mut v: Value = serde_json::from_slice(&line).map_err(|_| "-keysfd: not a key bundle".to_string())?;
        let view = yewd_yugen::account::ViewKeys::from_json(&v);
        wipe_json(&mut v);
        let mut e = Engine::open_view(&dir, node, network, &view?, relay)?;
        // decision record yugen-bundler-first: YEWD_YUGEN_BUNDLERS=<url>[,<url>] and -yugenbundlerwait=<blocks>
        if let Ok(bs) = std::env::var(yewd_bundler_client::BUNDLERS_ENV) {
            e.bundlers = yewd_bundler_client::parse_list(&bs)?;
        }
        e
    };
    if let Some(hs) = o.get("yugenhosts").filter(|s| !s.is_empty()) {
        e.set_hosts(yewd_yugen::hosts::Pair::new(hs)?);
    }
    if let Some(w) = o.get("yugenbundlerwait").filter(|s| !s.is_empty()) {
        e.bundler_wait = w.parse().map_err(|_| "-yugenbundlerwait: a number of blocks")?;
    }
    // yewd's -mustspend: this run's payment replaces earlier ones (it spends these notes)
    if let Some(m) = o.get("mustspend").filter(|s| !s.is_empty()) {
        e.must_spend = m.split(',').map(|x| x.trim().to_lowercase()).collect();
        if e.must_spend.len() > 2 || e.must_spend.iter().any(|x| x.len() != 64 || !x.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("-mustspend: one or two nullifiers (64 hex characters each)".into());
        }
    }
    // yewd's -rescan: the scan starts again from activation before this call
    if o.get("rescan").map(String::as_str) == Some("1") {
        e.rescan();
        e.save()?;
    }
    let s = |i: usize| p.get(i).and_then(Value::as_str).map(String::from);
    let amt = |i: usize| p.get(i).ok_or_else(|| "amount".to_string()).and_then(parse_amount);
    match method {
        // UX-1: the one Yugen address; [{"reusable": true}] for the static part only
        // ruling 15: the short address by default; [{"onetime": true}] adds a fresh payment request
        // ({"reusable": true} is the default now and is accepted)
        "getaddress" => e.get_address(p.get(0).and_then(|o| o.get("onetime")).and_then(Value::as_bool).unwrap_or(false)),
        // a new one-time address: the short address with a fresh payment request
        "newaddress" => e.get_address(true),
        // internal/debug forms, never shown to users (addendum ruling 9(a))
        "newrequest" => e.new_request().map(Value::from),
        // the scheduled sync (§17.8): run by yewd's scheduler, a session at most once per boundary
        "sync" => e.sync(),
        // what a user's "sync" gets: the chain scan and the schedule, never a host session
        "syncstatus" => e.sync_status(),
        // the chain scan again from activation (after a reorganisation deeper than the kept
        // window, or on the user's request)
        "rescan" => {
            e.rescan();
            e.save()?;
            e.sync_status()
        }
        // the transfers this wallet submitted, followed until mined or past their expiry
        "listsubmitted" => {
            e.chain_scan()?;
            Ok(e.submitted_json())
        }
        "getbalance" => {
            e.chain_scan()?;
            Ok(json!(e.balance()))
        }
        "getbalances" => e.balances(),
        "listreceived" | "listnotes" => {
            e.chain_scan()?;
            Ok(e.list_received())
        }
        "send" => e.send(&s(0).ok_or("send [to, amount, memo?]")?, amt(1)?, s(2).as_deref()),
        "withdraw" => e.withdraw(&s(0).ok_or("withdraw [taddr, amount, memo?]")?, amt(1)?, s(2).as_deref()),
        // YW-1: [to | null, amount, memo | null, [{txid, n, valueZat, script}], [{valueZat, script}]]
        "depositbuild" => {
            let (vin, vout) = yewd_yugen::engine::deposit_coins(p.get(3).unwrap_or(&Value::Null), p.get(4).unwrap_or(&Value::Null))?;
            e.deposit_build(s(0).as_deref(), amt(1)?, s(2).as_deref(), vin, vout)
        }
        "staticaddress" => Ok(e.static_address()),
        "status" => e.node.call("gettransferstatus", json!([s(0).unwrap_or_default()])).map_err(|e| e.to_string()),
        _ => Err(format!("unknown method {method}")),
    }
}

/// ycashd's engine (CL-9): the account seed on the inherited descriptor `-seedfd=N`. The seed
/// buffer is wiped when this returns. ycashd exports `YEWD_YUGEN_BUNDLERS` and hands every
/// `submittransfer` of the engine to a bundler itself, so this engine ignores the variable and
/// gives each transfer to the node once. A build without the feature `node-seed` refuses it.
#[cfg(feature = "node-seed")]
fn open_seed(o: &std::collections::HashMap<String, String>, dir: &std::path::Path, node: Rpc, network: u8, relayed: bool) -> Result<Engine, String> {
    if relayed || o.contains_key("keysfd") {
        return Err("-seedfd is taken alone: not with -keysfd or -relayfd".into());
    }
    let n = o.get("seedfd").map(String::as_str).unwrap_or("");
    let seed = yewd_yugen::store::read_seed_fd(n.parse().map_err(|_| "-seedfd: a descriptor number")?)?;
    Engine::open_seed(dir, node, network, &seed)
}

#[cfg(not(feature = "node-seed"))]
fn open_seed(_: &std::collections::HashMap<String, String>, _: &std::path::Path, _: Rpc, _: u8, _: bool) -> Result<Engine, String> {
    Err("-seedfd is refused: this engine takes viewing keys only (-keysfd=N), never a seed (ycashd's engine is built with the feature node-seed)".into())
}
