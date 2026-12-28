// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! CL-9: the engine as ycashd runs it (build feature `node-seed`): `-seedfd=N` as ycashd passes
//! it (`ycash6/src/wallet/yugenaccount.cpp`, fd 3), against a mock node on loopback. The default
//! build refuses `-seedfd`; `-seed=` is refused in every build. A seed build answers
//! `getaddress`, `sync` and `send`; its addresses equal those the engine of yew `ab5007fa` gave
//! for the same seed, and a state file that engine wrote opens with the same balance (both
//! recorded in tests/data/node_seed by `record_ab5007fa`). With `YEWD_YUGEN_BUNDLERS` set, a
//! transfer goes to the node once and never to the bundler; a release ycashd writes into the
//! state file is followed; a wrong certificate of a mailbox host is refused; after a
//! reorganisation the balance is right.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/node_seed/");
const ACT: u32 = 112;
const PAY_HEIGHT: u32 = 113;
const TIP: u32 = 152;
/// The account seed (32 bytes, hex) of every test here and of the recording.
const SEED: &str = "4242424242424242424242424242424242424242424242424242424242424242";

/// A loopback node: Yugen blocks (empty unless listed), `getblockhash` and `getblockcount`, and
/// every `submittransfer` recorded. `generation` changes every block hash from `from` on (a
/// reorganisation).
struct Chain {
    tip: u32,
    blocks: BTreeMap<u32, Vec<Value>>,
    reorg_from: Option<u32>,
    submits: Vec<Value>,
}

impl Chain {
    fn hash(&self, h: u32) -> String {
        let g = u64::from(self.reorg_from.is_some_and(|f| h >= f));
        format!("{:064x}", u64::from(h) + (g << 40) + 0xabc0_0000)
    }
}

fn node(chain: Arc<Mutex<Chain>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut req = Vec::new();
            let mut buf = [0u8; 65536];
            while !yewd_yugen::node::complete(&req) {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
            let v: Value = serde_json::from_slice(&req[i + 4..]).unwrap_or(Value::Null);
            let mut c = chain.lock().unwrap();
            let p = &v["params"];
            let h = p[0].as_u64().unwrap_or(0) as u32;
            let result = match v["method"].as_str().unwrap_or("") {
                "yugen_getinfo" => json!({"activation_height": ACT, "tip_height": c.tip, "branch_id": yugen_ref::params::BRANCH_ID}),
                "yugen_getblockdata" => json!({"height": h, "hash": c.hash(h), "transfers": if c.reorg_from.is_some_and(|f| h >= f) { vec![] } else { c.blocks.get(&h).cloned().unwrap_or_default() }}),
                "getblockhash" => json!(c.hash(h)),
                "getblockcount" => json!(c.tip),
                "gettransferstatus" => json!({"state": if c.submits.is_empty() { "unknown" } else { "mempool" }}),
                "submittransfer" => {
                    c.submits.push(p[0].clone());
                    json!({"txid": "00".repeat(32), "nf1": "00".repeat(32)})
                }
                m => {
                    let body = json!({"result": null, "error": {"code": -32601, "message": format!("mock: {m}")}, "id": v["id"]}).to_string();
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                    continue;
                }
            };
            let body = json!({"result": result, "error": null, "id": v["id"]}).to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        }
    });
    addr
}

/// The recorded chain: block `PAY_HEIGHT` pays the account of `SEED` at its static address 0.
fn chain() -> Arc<Mutex<Chain>> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DATA}chain.json")).unwrap()).unwrap();
    let mut blocks = BTreeMap::new();
    blocks.insert(PAY_HEIGHT, v["transfers"].as_array().unwrap().clone());
    Arc::new(Mutex::new(Chain { tip: TIP, blocks, reorg_from: None, submits: Vec::new() }))
}

fn fresh(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-yugen-node-seed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `bin` as ycashd does: `-datadir -network -node -rpccookiefile [-yugenhosts] -seedfd=3
/// <method> <json>`, the seed written into a pipe read on fd 3. `env` is added to the
/// environment. Answers the exit status and the JSON on stdout.
fn run_bin(bin: &str, dir: &Path, node: &str, extra: &[String], method: &str, params: Value, seed: Option<&str>, env: &[(&str, String)]) -> (bool, Value) {
    use std::os::unix::process::CommandExt;
    let cookie = dir.join(".cookie");
    std::fs::write(&cookie, "__yugenengine:x").unwrap();
    let mut cmd = std::process::Command::new(bin);
    cmd.arg(format!("-datadir={}", dir.join("yugen").display())).arg("-network=regtest").arg(format!("-node={node}")).arg(format!("-rpccookiefile={}", cookie.display()));
    cmd.args(extra);
    cmd.env_remove(yewd_bundler_client::BUNDLERS_ENV);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut fds = [0i32; 2];
    if let Some(s) = seed {
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let line = format!("{s}\n");
        assert_eq!(unsafe { libc::write(fds[1], line.as_ptr().cast(), line.len()) }, line.len() as isize);
        unsafe { libc::close(fds[1]) };
        let r = fds[0];
        // SAFETY: dup2 and close are async-signal-safe; the read end becomes the child's fd 3.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(r, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.arg("-seedfd=3");
    }
    cmd.arg(method).arg(params.to_string());
    let out = cmd.output().unwrap();
    if seed.is_some() {
        unsafe { libc::close(fds[0]) };
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let v = serde_json::from_str(text.trim()).unwrap_or_else(|_| json!({"raw": text, "stderr": String::from_utf8_lossy(&out.stderr)}));
    (out.status.success(), v)
}

fn run(dir: &Path, node: &str, method: &str, params: Value) -> (bool, Value) {
    run_bin(env!("CARGO_BIN_EXE_yewd-yugen"), dir, node, &[], method, params, Some(SEED), &[])
}

/// ycashd's `ReleasePendingSpend`: `notes[].pending` of transfer `txid` set to null, nothing
/// else. Answers the notes released.
#[cfg(feature = "node-seed")]
fn release(dir: &Path, txid: &str) -> usize {
    let mut st = state(dir);
    let mut released = 0;
    for note in st["notes"].as_array_mut().unwrap() {
        if note["pending"].as_str() == Some(txid) {
            note["pending"] = Value::Null;
            released += 1;
        }
    }
    std::fs::write(dir.join("yugen/wallet.json"), serde_json::to_vec_pretty(&st).unwrap()).unwrap();
    released
}

fn state(dir: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(dir.join("yugen/wallet.json")).unwrap()).unwrap()
}

/// `-seed=` on the command line is refused in every build.
#[test]
fn seed_on_the_command_line_is_refused() {
    let dir = fresh("argv");
    let (ok, v) = run_bin(env!("CARGO_BIN_EXE_yewd-yugen"), &dir, "127.0.0.1:1", &[format!("-seed={SEED}")], "getbalance", json!([]), None, &[]);
    assert!(!ok);
    assert!(v["error"].as_str().unwrap().contains("-seed= is refused"), "{v}");
}

/// The default build (yewd's engine) refuses `-seedfd`.
#[cfg(not(feature = "node-seed"))]
#[test]
fn the_default_build_refuses_seedfd() {
    let dir = fresh("default");
    let (ok, v) = run(&dir, "127.0.0.1:1", "getaddress", json!([]));
    assert!(!ok);
    assert!(v["error"].as_str().unwrap().contains("-seedfd is refused"), "{v}");
    assert!(!dir.join("yugen/wallet.json").exists(), "nothing written");
}

/// `getaddress` (both forms) equals the recorded answers of the `ab5007fa` engine for the seed.
#[cfg(feature = "node-seed")]
#[test]
fn addresses_equal_those_of_ab5007fa() {
    let rec: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DATA}ab5007fa.json")).unwrap()).unwrap();
    let dir = fresh("addr");
    let n = node(chain());
    let (ok, a) = run(&dir, &n, "getaddress", json!([]));
    assert!(ok, "{a}");
    assert_eq!(a, rec["getaddress"]);
    let (ok, b) = run(&dir, &n, "getaddress", json!([{"onetime": true}]));
    assert!(ok, "{b}");
    assert_eq!(b, rec["getaddress_onetime"]);
}

/// A state file that cannot be read is refused and left as it is, and the engine holds the
/// directory's lock while it runs, as the engine opened on viewing keys does.
#[cfg(feature = "node-seed")]
#[test]
fn an_unreadable_state_is_refused_and_the_directory_is_locked() {
    let dir = fresh("unreadable");
    let n = node(chain());
    let (ok, a) = run(&dir, &n, "getaddress", json!([]));
    assert!(ok, "{a}");
    assert!(dir.join("yugen/engine.lock").exists());
    let file = dir.join("yugen/wallet.json");
    std::fs::write(&file, b"{ not a state").unwrap();
    let (ok, v) = run(&dir, &n, "getaddress", json!([]));
    assert!(!ok, "{v}");
    assert!(v["error"].as_str().unwrap().contains("cannot be read: nothing was changed"), "{v}");
    assert_eq!(std::fs::read(&file).unwrap(), b"{ not a state");
}

/// The state file the `ab5007fa` engine wrote (its seed moved out, as ycashd's migration leaves
/// it) opens with the same balance, and the file it rewrites still opens.
#[cfg(feature = "node-seed")]
#[test]
fn the_recorded_ab5007fa_state_opens_with_the_same_balance() {
    let rec: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DATA}ab5007fa.json")).unwrap()).unwrap();
    let dir = fresh("old");
    std::fs::create_dir_all(dir.join("yugen")).unwrap();
    std::fs::copy(format!("{DATA}ab5007fa-wallet.json"), dir.join("yugen/wallet.json")).unwrap();
    let n = node(chain());
    let (ok, b) = run(&dir, &n, "getbalance", json!([]));
    assert!(ok, "{b}");
    assert_eq!(b, rec["getbalance"]);
    assert!(b.as_f64().unwrap() > 0.0);
    let (ok, again) = run(&dir, &n, "getbalance", json!([]));
    assert!(ok && again == b, "{again}");
    // another seed is refused on that file
    let (ok, e) = run_bin(env!("CARGO_BIN_EXE_yewd-yugen"), &dir, &n, &[], "getbalance", json!([]), Some(&"43".repeat(32)), &[]);
    assert!(!ok && e["error"].as_str().unwrap().contains("not this Yugen account's seed"), "{e}");
}

/// `sync` without hosts, then `send` with a bundler configured in the environment: the transfer
/// goes to the node exactly once (ycashd hands it to its bundlers), the bundler is never asked,
/// and a later run does not submit it again. Then ycashd releases the transfer's notes in the
/// state file (`ReleasePendingSpend`): the next run follows the release.
#[cfg(feature = "node-seed")]
#[test]
fn sync_and_send_once_and_a_node_release_is_followed() {
    let dir = fresh("send");
    let c = chain();
    let n = node(c.clone());
    let bundler = TcpListener::bind("127.0.0.1:0").unwrap();
    bundler.set_nonblocking(true).unwrap();
    let env = [(yewd_bundler_client::BUNDLERS_ENV, format!("http://{}", bundler.local_addr().unwrap()))];
    let bin = env!("CARGO_BIN_EXE_yewd-yugen");
    let (ok, s) = run_bin(bin, &dir, &n, &[], "sync", json!([]), Some(SEED), &env);
    assert!(ok, "{s}");
    let (ok, bal) = run_bin(bin, &dir, &n, &[], "getbalance", json!([]), Some(SEED), &env);
    assert!(ok && bal == json!(3.0), "{bal}");
    let to = hex::encode(yewd_yugen::account::Account::from_seed(&[9u8; 32], 2).unwrap().static_address(0).to_bytes());
    let (ok, r) = run_bin(bin, &dir, &n, &[], "send", json!([to, 0.5]), Some(SEED), &env);
    assert!(ok, "{r}");
    assert_eq!(c.lock().unwrap().submits.len(), 1, "one submission to the node");
    assert_eq!(c.lock().unwrap().submits[0]["route"], "leaf");
    assert!(bundler.accept().is_err(), "the bundler was never asked");
    let (ok, l) = run_bin(bin, &dir, &n, &[], "listsubmitted", json!([]), Some(SEED), &env);
    assert!(ok, "{l}");
    assert_eq!(c.lock().unwrap().submits.len(), 1, "not submitted again");
    let txid = l[0]["txid"].as_str().unwrap().to_string();
    assert_eq!(l[0]["state"], "submitted");
    // ycashd's ReleasePendingSpend, here below the expiry height (a transfer no bundler took,
    // ended for capacity)
    assert!(state(&dir)["scanned"].as_u64().unwrap() < l[0]["expiry"].as_u64().unwrap());
    assert_eq!(release(&dir, &txid), 1);
    let (ok, b) = run_bin(bin, &dir, &n, &[], "getbalances", json!([]), Some(SEED), &env);
    assert!(ok, "{b}");
    let st = state(&dir);
    assert!(st["notes"].as_array().unwrap().iter().all(|n| n["pending"].is_null()), "the release stands");
    let s = st["submitted"].as_array().unwrap().iter().find(|s| s["txid"] == txid.as_str()).unwrap().clone();
    assert_eq!(s["state"], "unmined", "{s}");
    let (ok, bal) = run_bin(bin, &dir, &n, &[], "getbalance", json!([]), Some(SEED), &env);
    assert!(ok && bal == json!(3.0), "the released note is spendable again: {bal}");
    assert_eq!(c.lock().unwrap().submits.len(), 1);
}

/// ycashd gives a transfer up 10 blocks past its expiry height and releases its notes then: the
/// engine, whose scan is still below that height, follows the release when it opens.
#[cfg(feature = "node-seed")]
#[test]
fn a_node_release_past_the_expiry_is_followed_before_the_scan_reaches_it() {
    let dir = fresh("release-ahead");
    let c = chain();
    let n = node(c.clone());
    let (ok, s) = run(&dir, &n, "sync", json!([]));
    assert!(ok, "{s}");
    let to = hex::encode(yewd_yugen::account::Account::from_seed(&[9u8; 32], 2).unwrap().static_address(0).to_bytes());
    let (ok, r) = run(&dir, &n, "send", json!([to, 0.5]));
    assert!(ok, "{r}");
    let st = state(&dir);
    let txid = st["submitted"][0]["txid"].as_str().unwrap().to_string();
    let expiry = st["submitted"][0]["expiry"].as_u64().unwrap();
    assert!(st["scanned"].as_u64().unwrap() <= expiry + 10);
    c.lock().unwrap().tip = expiry as u32 + 11;
    assert_eq!(release(&dir, &txid), 1);
    let (ok, l) = run(&dir, &n, "listsubmitted", json!([]));
    assert!(ok && l[0]["state"] == "unmined" && l[0]["node_state"] == "released-by-node", "{l}");
    let (ok, s) = run(&dir, &n, "sync", json!([]));
    assert!(ok, "{s}");
    let st = state(&dir);
    assert!(st["notes"].as_array().unwrap().iter().all(|n| n["pending"].is_null()), "the release stands after the scan");
    assert_eq!(st["submitted"][0]["state"], "unmined");
}

/// A record an earlier engine ended as `failed` with its notes free is open again while it can
/// be mined, as on viewing keys, and holds its notes again: they are no release by the node. A
/// release by the node after that is followed.
#[cfg(feature = "node-seed")]
#[test]
fn an_earlier_engines_ended_transfer_is_open_again_and_no_node_release() {
    let dir = fresh("reopened");
    let c = chain();
    let n = node(c.clone());
    let (ok, s) = run(&dir, &n, "sync", json!([]));
    assert!(ok, "{s}");
    let to = hex::encode(yewd_yugen::account::Account::from_seed(&[9u8; 32], 2).unwrap().static_address(0).to_bytes());
    let (ok, r) = run(&dir, &n, "send", json!([to, 0.5]));
    assert!(ok, "{r}");
    let mut st = state(&dir);
    let txid = st["submitted"][0]["txid"].as_str().unwrap().to_string();
    assert!(st["scanned"].as_u64().unwrap() <= st["submitted"][0]["expiry"].as_u64().unwrap());
    st["submitted"][0]["state"] = json!("failed");
    st["submitted"][0]["route"] = json!("bundler");
    std::fs::write(dir.join("yugen/wallet.json"), serde_json::to_vec_pretty(&st).unwrap()).unwrap();
    assert_eq!(release(&dir, &txid), 1);
    for _ in 0..2 {
        let (ok, b) = run(&dir, &n, "getbalances", json!([]));
        assert!(ok, "{b}");
        let (ok, l) = run(&dir, &n, "listsubmitted", json!([]));
        assert!(ok && l[0]["state"] == "submitted", "open while it can be mined: {l}");
    }
    let (ok, s) = run(&dir, &n, "sync", json!([]));
    assert!(ok, "{s}");
    let st = state(&dir);
    assert_eq!(st["submitted"][0]["state"], "submitted");
    assert!(st["notes"].as_array().unwrap().iter().any(|n| n["pending"] == txid.as_str()), "held again");
    assert_eq!(release(&dir, &txid), 1);
    let (ok, l) = run(&dir, &n, "listsubmitted", json!([]));
    assert!(ok && l[0]["state"] == "unmined", "{l}");
}

/// A reorganisation that drops the paying block: the balance follows (3, then 0).
#[cfg(feature = "node-seed")]
#[test]
fn after_a_reorganisation_the_balance_is_right() {
    let dir = fresh("reorg");
    let c = chain();
    let n = node(c.clone());
    let (ok, b) = run(&dir, &n, "getbalance", json!([]));
    assert!(ok && b == json!(3.0), "{b}");
    {
        let mut g = c.lock().unwrap();
        g.reorg_from = Some(PAY_HEIGHT);
        g.tip = TIP + 1;
    }
    let (ok, b) = run(&dir, &n, "getbalance", json!([]));
    assert!(ok && b == json!(0.0), "{b}");
    let st = state(&dir);
    assert!(st["notes"].as_array().unwrap().is_empty(), "{}", st["notes"]);
    // the block comes back: the note is found again
    {
        let mut g = c.lock().unwrap();
        g.reorg_from = None;
        g.tip = TIP + 2;
    }
    let (ok, b) = run(&dir, &n, "getbalance", json!([]));
    assert!(ok && b == json!(3.0), "{b}");
}

/// A mailbox host with a certificate no root signs: `getaddress` publishes the address there
/// and is refused, nothing reaches the host.
#[cfg(feature = "node-seed")]
#[test]
fn a_wrong_certificate_is_refused() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let tls = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/tls/");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(format!("{tls}selfsigned.pem")).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(format!("{tls}selfsigned.key")).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let reached = Arc::new(Mutex::new(false));
    let r2 = reached.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg.clone()).unwrap(), s);
            let mut b = [0u8; 16];
            if matches!(t.read(&mut b), Ok(n) if n > 0) {
                *r2.lock().unwrap() = true;
            }
        }
    });
    let dir = fresh("tls");
    let n = node(chain());
    let hosts = format!("-yugenhosts=https://localhost:{port},https://localhost:{port}");
    let (ok, v) = run_bin(env!("CARGO_BIN_EXE_yewd-yugen"), &dir, &n, &[hosts], "getaddress", json!([]), Some(SEED), &[]);
    assert!(!ok, "{v}");
    assert!(v["error"].as_str().unwrap().to_lowercase().contains("certificate"), "{v}");
    assert!(!*reached.lock().unwrap(), "no request reached the host");
}

/// Records tests/data/node_seed: the paying block, and the answers and state file of the
/// `ab5007fa` engine (`AB5007FA_BIN`: its yewd-yugen, built with `--no-default-features`).
/// Run once by hand: `AB5007FA_BIN=… cargo test --features node-seed --test node_seed -- --ignored record`.
#[test]
#[ignore]
fn record_ab5007fa() {
    use yewd_yugen::build::BuildExt;
    let bin = std::env::var("AB5007FA_BIN").expect("AB5007FA_BIN");
    let seed = hex::decode(SEED).unwrap();
    let payee = yewd_yugen::account::Account::from_seed(&seed, 2).unwrap();
    let mut payer = yewd_yugen::account::Account::from_seed(&[7u8; 32], 2).unwrap();
    let d = yugen_ref::keys::AddrId::internal(0);
    let v_in = 500_000_000u64;
    let note = yugen_ref::note::Note { asset: 0, v: v_in, auth: payer.wallet.auth(d), nkc: payer.wallet.address_keys(d).nkc_d, rho: [3; 48], rcm: [4; 32] };
    let mut tree = yugen_ref::tree::Tree::new();
    let pos = tree.append(&note.cm());
    let fee = yugen_ref::params::BASE_FEE + yugen_ref::params::LEAF_PROOF_FEE;
    let spends = [yugen_ref::wallet::Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, yugen_ref::wallet::Spend::Dummy { c: 0 }];
    let outputs = [
        yugen_ref::wallet::Output::Static { addr: payee.static_address(0), v: 300_000_000, memo: vec![] },
        yugen_ref::wallet::Output::Change { n: 1, v: v_in - 300_000_000 - fee },
    ];
    let bp = yugen_ref::wallet::BuildParams {
        branch_id: yugen_ref::params::BRANCH_ID,
        fee_class: 0,
        anchor_height: ACT,
        anchor_root: tree.root(),
        anchor_block_hash: [5; 32],
        value_balance: 0,
        vout: vec![],
        otag_counter: [0, 1],
        auth_mode: 0,
        registry: yugen_ref::registry::Registry::default(),
    };
    let b = payer.wallet.build_flags(&mut payer.signer, &spends, &outputs, &bp, yugen_ref::transfer::FLAG_LEAFFEE);
    std::fs::create_dir_all(DATA).unwrap();
    let chain_v = json!({"note": "block 113 of the node_seed mock chain: a static payment of 3 YEC to the account of SEED", "transfers": [{"txid": "11".repeat(32), "index_in_block": 0, "transfer": hex::encode(b.transfer.encode())}]});
    std::fs::write(format!("{DATA}chain.json"), serde_json::to_vec_pretty(&chain_v).unwrap()).unwrap();
    let dir = fresh("record");
    let n = node(chain());
    let (ok, a) = run_bin(&bin, &dir, &n, &[], "getaddress", json!([]), Some(SEED), &[]);
    assert!(ok, "{a}");
    let (ok, a1) = run_bin(&bin, &dir, &n, &[], "getaddress", json!([{"onetime": true}]), Some(SEED), &[]);
    assert!(ok, "{a1}");
    let dir2 = fresh("record-state");
    let (ok, bal) = run_bin(&bin, &dir2, &n, &[], "getbalance", json!([]), Some(SEED), &[]);
    assert!(ok, "{bal}");
    std::fs::copy(dir2.join("yugen/wallet.json"), format!("{DATA}ab5007fa-wallet.json")).unwrap();
    let rec = json!({"engine": "yew ab5007fa yewd-yugen --no-default-features", "seed": SEED, "getaddress": a, "getaddress_onetime": a1, "getbalance": bal});
    std::fs::write(format!("{DATA}ab5007fa.json"), serde_json::to_vec_pretty(&rec).unwrap()).unwrap();
}
