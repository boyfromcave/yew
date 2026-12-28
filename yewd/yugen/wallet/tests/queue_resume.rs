// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! A payment and its transfer over restarts: the engine is stopped at each of its calls
//! and started again; the chain and the bundlers' answers are varied. Each payment's record
//! agrees with the chain.
//!
//! The sweeps are `#[ignore]`d for their length: `cargo test --test queue_resume -- --ignored`.
//!
//! The proofs are stand-ins (the engine does not check what its prover prints).

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use yewd_yugen::account::Account;
use yewd_yugen::hosts::Pair;
use yewd_yugen::node::Rpc;
use yewd_yugen::store::{PendingSend, Store};
use yewd_yugen::tx::YugenTx;
use yewd_yugen::yaddr::{Static, YugenAddress};
use yugen_ref::transfer::Transfer;

const PAYER: [u8; 32] = [7; 32];
const RECIPIENT: [u8; 32] = [8; 32];
const FEE: u64 = yugen_ref::params::BASE_FEE + yugen_ref::params::LEAF_PROOF_FEE;
/// No mailbox host answers: the queue is worked whatever the hosts do.
const HOSTS: &str = "127.0.0.1:1,127.0.0.1:2";
const NOTES: [u64; 8] = [5_000_000, 5_100_000, 5_200_000, 5_300_000, 5_400_000, 5_500_000, 5_600_000, 5_700_000];
const START: u32 = 40;

/// What a bundler does with a transfer it is given.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bundler {
    Takes,
    /// Takes it and closes the connection without an answer.
    TakesSilently,
    /// Takes it, and has lost it when the engine runs again.
    Forgets,
    Refuses(&'static str),
    /// Answers a refusal; the transfer stays in its pool.
    Refuses2(&'static str),
    /// Takes it, and answers this body.
    Raw(&'static str),
    /// Does not take it, and answers this body.
    RawNot(&'static str),
    /// Takes it, and answers after the engine gave up.
    Late,
    /// Takes it, and answers a refusal of 12 MiB.
    Oversized,
}

/// What happens at the run's call number `at` (counted from 0).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    KilledBefore,
    /// The call took effect, its answer is never read.
    KilledAfter,
    /// The state cannot be written from this call to the end of the run.
    DiskFull,
    /// The state cannot be written until the next call.
    DiskFullOnce,
    /// As the two above, for `summary.json`.
    SummaryFull,
    SummaryFullOnce,
    /// No transfer's bytes can be kept from this call on.
    BytesFull,
    /// Nothing can be written to the directory from this call on.
    ReadOnly,
}

/// The node, its chain and the bundlers.
struct World {
    dir: PathBuf,
    tip: u32,
    blocks: BTreeMap<u32, Vec<(String, Transfer)>>,
    /// The mempool of the node, then what each bundler holds: transaction hex.
    pools: Vec<Vec<String>>,
    bundlers: Vec<Bundler>,
    calls: usize,
    fault: Option<(usize, Fault)>,
    struck: bool,
    child: Option<u32>,
    /// The blocks above this one are another chain's.
    fork: Option<u32>,
    /// Later reorganisations: the heights above which each began.
    forks: Vec<u32>,
    /// The node refuses every transfer (-26).
    node_refuses: bool,
    /// The transfers the node refused.
    refused: Vec<String>,
    /// What the last run printed.
    answer: String,
    /// The node was given a transfer.
    leaf: bool,
    /// Submissions whose transfer the state on disk did not hold when they arrived.
    unrecorded: Vec<String>,
}

fn parts(hexs: &str) -> (String, Transfer) {
    let b = hex::decode(hexs).unwrap();
    // no input and no output: the transfer's length is at 29 (`YugenTx::serialize`)
    let (len, at) = if b[29] == 0xfd { (u16::from_le_bytes([b[30], b[31]]) as usize, 32) } else { (b[29] as usize, 30) };
    let t = YugenTx { vin: vec![], vout: vec![], expiry: u32::from_le_bytes(b[14..18].try_into().unwrap()), transfer: b[at..at + len].to_vec(), proof_a: vec![], proof_b: vec![] };
    (t.txid(), Transfer::decode(&t.transfer).unwrap())
}

impl World {
    fn spent(&self, t: &Transfer) -> bool {
        self.blocks.values().flatten().any(|(_, x)| x.nf.iter().any(|n| t.nf.contains(n)))
    }
    fn holds(&self, pool: usize, nf: &str) -> bool {
        self.pools[pool].iter().any(|h| parts(h).1.nf.iter().any(|n| hex::encode(n) == nf))
    }
    /// The state on disk as a restart would read it names the transfer that is handed over, its
    /// payment (if it came from the queue) is not waiting any more and its bytes are kept.
    fn check_recorded(&mut self, hexs: &str) {
        let (txid, _) = parts(hexs);
        let st = Store::load(&self.dir).unwrap();
        let kept = std::fs::read_to_string(self.dir.join("pending-tx").join(format!("{txid}.hex"))).unwrap_or_default();
        let open = st.submitted.iter().any(|s| s.txid == txid && s.state == "submitted");
        let queued = st.pending_sends.is_empty() || st.pending_sends.iter().any(|p| p.txid.as_deref() == Some(txid.as_str()) && p.state == "submitted");
        if !(open && kept == hexs && queued) {
            self.unrecorded.push(txid);
        }
    }
    fn node(&mut self, method: &str, p: &Value) -> Result<Value, (i64, String)> {
        let fork = self.fork;
        let gens = self.forks.clone();
        let hash = |h: u32| format!("{:064x}", h as u64 + if fork.is_some_and(|f| h > f) { 1 << 32 } else { 0 } + (gens.iter().rposition(|f| h > *f).map_or(0, |k| k as u64 + 2) << 33));
        let h = p[0].as_u64().unwrap_or(0) as u32;
        Ok(match method {
            "yugen_getinfo" => json!({"activation_height": 1, "tip_height": self.tip}),
            "getblockhash" => json!(hash(h)),
            "yugen_getblockdata" => {
                let ts: Vec<Value> = self.blocks.get(&h).into_iter().flatten().map(|(id, t)| json!({"txid": id, "transfer": hex::encode(t.encode())})).collect();
                json!({"height": h, "hash": hash(h), "transfers": ts})
            }
            "gettransferstatus" => {
                let nf = p[0].as_str().unwrap();
                let mined = self.blocks.values().flatten().any(|(_, x)| x.nf.iter().any(|n| hex::encode(n) == nf));
                json!({"state": if mined { "mined" } else if self.holds(0, nf) { "mempool" } else { "unknown" }})
            }
            "submittransfer" => {
                self.leaf = true;
                let hexs = p[0]["tx"].as_str().unwrap().to_string();
                self.check_recorded(&hexs);
                let (txid, t) = parts(&hexs);
                if self.node_refuses {
                    self.refused.push(hexs);
                    return Err((-26, "bad-yugen-proof".into()));
                }
                if !self.pools[0].contains(&hexs) {
                    if self.spent(&t) || t.nf.iter().any(|n| self.holds(0, &hex::encode(n))) {
                        return Err((-26, "bad-yugen-nullifier-spent".into()));
                    }
                    self.pools[0].push(hexs);
                }
                json!({ "txid": txid })
            }
            _ => panic!("not a node call of this test: {method}"),
        })
    }
    /// The answer of bundler `k`; `None`: the connection is closed without one.
    fn bundler(&mut self, k: usize, method: &str, p: &Value) -> Option<Value> {
        if method == "gettransferstatus" {
            return Some(json!({"status": if self.holds(k + 1, p[0].as_str().unwrap()) { "pending" } else { "unknown" }}));
        }
        let hexs = p[0]["tx"].as_str().unwrap().to_string();
        self.check_recorded(&hexs);
        if let Bundler::Refuses(why) = self.bundlers[k] {
            return Some(json!({"accepted": false, "reason": why}));
        }
        let (_, t) = parts(&hexs);
        if self.pools[k + 1].contains(&hexs) {
            return Some(json!({"accepted": false, "reason": "duplicate"}));
        }
        if matches!(self.bundlers[k], Bundler::RawNot(_)) {
            return Some(json!({"accepted": false, "reason": "raw"}));
        }
        if self.spent(&t) {
            return Some(json!({"accepted": false, "reason": "spent"}));
        }
        self.pools[k + 1].push(hexs);
        if let Bundler::Refuses2(why) = self.bundlers[k] {
            return Some(json!({"accepted": false, "reason": why}));
        }
        (self.bundlers[k] != Bundler::TakesSilently).then(|| json!({"accepted": true}))
    }
    /// Puts what the node and the bundlers hold into the next block, the bundlers' under the
    /// bundle's txid; of two transfers that spend one note the first.
    fn mine(&mut self) {
        self.tip += 1;
        for k in 0..self.pools.len() {
            for hexs in std::mem::take(&mut self.pools[k]) {
                let (txid, t) = parts(&hexs);
                let expiry = u32::from_le_bytes(hex::decode(&hexs[28..36]).unwrap().try_into().unwrap());
                if !self.spent(&t) && expiry >= self.tip {
                    let id = if k == 0 { txid } else { format!("{:064x}", 0xb000 + self.tip) };
                    self.blocks.entry(self.tip).or_default().push((id, t));
                }
            }
        }
    }
    fn block_other(&self, f: Option<Fault>) {
        use std::os::unix::fs::PermissionsExt;
        let ro = |p: &Path, m| { let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)); };
        let (kept, tmp) = (self.dir.join("pending-tx"), self.dir.join("summary.json.tmp"));
        ro(&self.dir, 0o700);
        ro(&kept, 0o700);
        if tmp.is_dir() { let _ = std::fs::remove_dir_all(&tmp); }
        match f {
            Some(Fault::SummaryFull | Fault::SummaryFullOnce) => { let _ = std::fs::remove_file(&tmp); std::fs::create_dir_all(tmp.join("full")).unwrap(); }
            Some(Fault::BytesFull) => { std::fs::create_dir_all(&kept).unwrap(); ro(&kept, 0o500); }
            Some(Fault::ReadOnly) => ro(&self.dir, 0o500),
            _ => {}
        }
    }
    fn block_saves(&self, on: bool) {
        // a directory in the place of the temporary file: nothing can be written over it
        let tmp = self.dir.join("wallet.json.tmp");
        if on {
            let _ = std::fs::remove_file(&tmp);
            std::fs::create_dir_all(tmp.join("full")).unwrap();
        } else if tmp.is_dir() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }
    }
}

/// Serves the node (`who` 0) or a bundler on a local port, one request at a time.
fn serve(world: &Arc<Mutex<World>>, who: usize) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    let world = world.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            if len == 0 || r.read_exact(&mut body).is_err() {
                continue;
            }
            let v: Value = serde_json::from_slice(&body).unwrap();
            let mut w = loop {
                let w = world.lock().unwrap();
                if w.child.is_some() {
                    break w;
                }
                drop(w);
                std::thread::sleep(std::time::Duration::from_millis(1));
            };
            let n = w.calls;
            w.calls += 1;
            let now = w.fault.filter(|(at, _)| *at == n).map(|(_, f)| f);
            // ends the engine and returns when it is dead: the connection is closed after that, so
            // that it never acts on the lost answer
            let kill = |w: &World| {
                let pid = w.child.unwrap();
                // SAFETY: the child is not reaped before it is killed, so its number is its own;
                // `info` is plain data that waitid fills.
                unsafe {
                    assert_eq!(libc::kill(pid as i32, libc::SIGKILL), 0);
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    let r = libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT);
                    // (no such child: `run` has reaped it already)
                    assert!(r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD));
                }
            };
            if w.fault == Some((n.wrapping_sub(1), Fault::DiskFullOnce)) {
                w.block_saves(false);
            }
            if w.fault == Some((n.wrapping_sub(1), Fault::SummaryFullOnce)) {
                w.block_other(None);
            }
            match now {
                Some(Fault::KilledBefore) => {
                    kill(&w);
                    w.struck = true;
                    continue;
                }
                Some(f @ (Fault::SummaryFull | Fault::SummaryFullOnce | Fault::BytesFull | Fault::ReadOnly)) => {
                    w.block_other(Some(f));
                    w.struck = true;
                }
                Some(Fault::DiskFull | Fault::DiskFullOnce) => {
                    w.block_saves(true);
                    w.struck = true;
                }
                _ => {}
            }
            let (method, p) = (v["method"].as_str().unwrap().to_string(), v["params"].clone());
            let out = if who == 0 {
                Some(match w.node(&method, &p) {
                    Ok(r) => json!({"result": r, "error": null}),
                    Err((code, m)) => json!({"result": null, "error": {"code": code, "message": m}}),
                })
            } else {
                w.bundler(who - 1, &method, &p).map(|r| json!({"jsonrpc": "2.0", "id": 1, "result": r}))
            };
            if who > 0 && method == "submittransfer" && w.bundlers[who - 1] == Bundler::Late {
                drop(w);
                std::thread::sleep(std::time::Duration::from_secs(123));
                continue;
            }
            if now == Some(Fault::KilledAfter) {
                kill(&w);
                w.struck = true;
                continue;
            }
            let raw = (who > 0 && method == "submittransfer").then(|| match w.bundlers[who - 1] {
                Bundler::Raw(t) | Bundler::RawNot(t) => Some(t.to_string()),
                Bundler::Oversized => Some(format!("{{\"result\":{{\"accepted\":false,\"reason\":\"{}\"}}}}", "x".repeat(12 << 20))),
                _ => None,
            }).flatten();
            if let Some(out) = raw.or(out.map(|o| o.to_string())) {
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
            }
        }
    });
    name
}

/// The engine's process: does nothing in an ordinary test run.
#[test]
fn engine_process() {
    let Ok(dir) = std::env::var("QUEUE_RESUME_DIR") else { return };
    let dir = PathBuf::from(dir);
    let mut e = common::engine_on(&dir, Rpc::new(&std::env::var("QUEUE_RESUME_NODE").unwrap(), "", ""), &PAYER).unwrap();
    // signs by itself: what is tested is the engine's own record
    e.acct = Account::from_seed(&PAYER, 2).unwrap();
    e.set_hosts(Pair::new(HOSTS).unwrap());
    e.prover = PathBuf::from(std::env::var("QUEUE_RESUME_PROVER").unwrap());
    e.bundlers = yewd_bundler_client::parse_list(&std::env::var("QUEUE_RESUME_BUNDLERS").unwrap()).unwrap();
    let r = match std::env::var("QUEUE_RESUME_TO") {
        Ok(to) => e.send(&to, TWO[0], None),
        // (the session fails, no host answers; the queue is worked)
        Err(_) => e.sync(),
    };
    println!("answer: {r:?}");
}

struct Case {
    root: PathBuf,
    world: Arc<Mutex<World>>,
    env: Vec<(&'static str, String)>,
}

impl Case {
    /// One run of the engine to its end, or to the fault; true if the fault struck.
    fn run(&self, fault: Option<(usize, Fault)>) -> bool {
        {
            let mut w = self.world.lock().unwrap();
            (w.calls, w.fault, w.struck, w.child) = (0, fault, false, None);
            for k in 0..w.bundlers.len() {
                if w.bundlers[k] == Bundler::Forgets {
                    w.pools[k + 1].clear();
                }
            }
        }
        // QUEUE_RESUME_OLDER: this test's binary built on another engine version, for the runs
        // after a fault
        let exe = std::env::var("QUEUE_RESUME_OLDER").ok().filter(|_| fault.is_none()).or(std::env::var("QUEUE_RESUME_FIRST").ok().filter(|_| fault.is_some())).map_or_else(|| std::env::current_exe().unwrap(), PathBuf::from);
        let mut c = Command::new(exe).args(["--exact", "engine_process", "--nocapture"]).envs(self.env.clone()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        self.world.lock().unwrap().child = Some(c.id());
        let (mut out, mut errs) = (String::new(), String::new());
        let mut e = c.stderr.take().unwrap();
        let t = std::thread::spawn(move || {
            let _ = e.read_to_string(&mut errs);
            errs
        });
        let _ = c.stdout.take().unwrap().read_to_string(&mut out);
        let ok = c.wait().unwrap().success();
        let errs = t.join().unwrap();
        let mut w = self.world.lock().unwrap();
        w.block_saves(false);
        w.block_other(None);
        assert!(ok || matches!(fault, Some((_, Fault::KilledBefore | Fault::KilledAfter))) && w.struck, "the engine failed: {out}{errs}");
        if std::env::var("QUEUE_RESUME_LOG").is_ok() {
            eprintln!("--- {fault:?}, {} calls\n{out}{errs}", w.calls);
        }
        w.answer = out;
        w.struck
    }
    /// The next sync boundary, then a run without a fault.
    fn next(&self) {
        self.world.lock().unwrap().tip += 16;
        self.run(None);
    }
    fn st(&self) -> Store {
        Store::load(&self.world.lock().unwrap().dir).unwrap()
    }
    /// The amounts the chain pays to the recipient, sorted.
    fn paid(&self) -> Vec<u64> {
        let r = Account::from_seed(&RECIPIENT, 2).unwrap();
        let w = self.world.lock().unwrap();
        let mut v: Vec<u64> = w.blocks.values().flatten().flat_map(|(_, t)| [1u8, 2].map(|j| r.recover_static(t, j, 0, yugen_ref::params::BRANCH_ID))).flatten().map(|(n, _)| n.v).collect();
        v.sort();
        v
    }
    /// Each payment of `amounts` is on the chain once and recorded as mined.
    fn check_all_paid(&self, amounts: &[u64], what: &str) {
        let st = self.st();
        let records: Vec<_> = st.pending_sends.iter().map(|p| (p.amount, &p.state, p.tries, &p.error)).collect();
        let held: Vec<usize> = self.world.lock().unwrap().pools.iter().map(Vec::len).collect();
        assert_eq!(self.paid(), amounts, "{what}: the payments on the chain; records {records:?}; still held by the node and the bundlers {held:?}");
        let states: Vec<_> = st.pending_sends.iter().map(|p| (p.amount, p.state.clone())).collect();
        assert_eq!(states, amounts.iter().map(|a| (*a, "mined".to_string())).collect::<Vec<_>>(), "{what}: the records");
        assert!(st.submitted.iter().all(|s| s.state != "submitted"), "{what}: {:?}", st.submitted);
        assert_eq!(st.balance(), NOTES.iter().sum::<u64>() - amounts.iter().map(|a| a + FEE).sum::<u64>(), "{what}: the balance");
        assert_eq!(self.world.lock().unwrap().unrecorded, Vec::<String>::new(), "{what}: handed over before it was recorded");
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in std::fs::read_dir(from).unwrap().map(|f| f.unwrap()) {
        if f.file_type().unwrap().is_dir() {
            copy_dir(&f.path(), &to.join(f.file_name()));
        } else {
            std::fs::copy(f.path(), to.join(f.file_name())).unwrap();
        }
    }
}

/// A wallet that has scanned to [`START`] and holds [`NOTES`], with a queue of `amounts` whose
/// address is resolved; the base every case is copied from.
struct Base {
    root: PathBuf,
    blocks: BTreeMap<u32, Vec<(String, Transfer)>>,
}

impl Base {
    fn new(tag: &str, amounts: &[u64]) -> Base {
        use yewd_yugen::build::BuildExt;
        use yugen_ref::keys::AddrId;
        use yugen_ref::wallet::{BuildParams, Output, Spend};
        let root = std::env::temp_dir().join(format!("yewd-yugen-resume-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let wallet = Account::from_seed(&PAYER, 2).unwrap();
        let mut funder = Account::from_seed(&[9; 32], 2).unwrap();
        let mut ts = Vec::new();
        for (k, two) in NOTES.chunks(2).enumerate() {
            let d = AddrId::internal(k as u32);
            let note = yugen_ref::note::Note { asset: 0, v: two[0] + two[1] + FEE, auth: funder.wallet.auth(d), nkc: funder.wallet.address_keys(d).nkc_d, rho: [k as u8 + 1; 48], rcm: [4; 32] };
            let mut tree = yugen_ref::tree::Tree::new();
            let pos = tree.append(&note.cm());
            let spends = [Spend::Note { d, note, pos, path: Box::new(tree.path(pos)) }, Spend::Dummy { c: k as u32 }];
            let outputs = [0, 1].map(|j| Output::Request { req: wallet.request(0, (2 * k + j) as u16), v: two[j] });
            let bp = BuildParams {
                branch_id: yugen_ref::params::BRANCH_ID, fee_class: 0, anchor_height: 16, anchor_root: tree.root(), anchor_block_hash: [5; 32],
                value_balance: 0, vout: vec![], otag_counter: [2 * k as u32, 2 * k as u32 + 1], auth_mode: 0, registry: Default::default(),
            };
            let b = funder.wallet.build_flags(&mut funder.signer, &spends, &outputs, &bp, yugen_ref::transfer::FLAG_LEAFFEE);
            ts.push((format!("{:064x}", 0xf000 + k), b.transfer));
        }
        let base = Base { root, blocks: [(20, ts)].into() };
        let dir = base.root.join("base");
        Store { network: 2, requests: (0..NOTES.len() as u16).map(|c| (0, c)).collect(), ..Default::default() }.save(&dir).unwrap();
        let prover = base.root.join("prover");
        std::fs::write(&prover, "#!/bin/sh\ncat >/dev/null\necho 00\n").unwrap();
        std::fs::set_permissions(&prover, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let c = base.case("scan", &[]);
        assert!(!c.run(Some((usize::MAX, Fault::KilledBefore))));
        let mut st = c.st();
        assert_eq!((st.scanned, st.balance()), (Some(START), NOTES.iter().sum()));
        let to = Account::from_seed(&RECIPIENT, 2).unwrap().static_address_hosts(0, &Pair::new(HOSTS).unwrap().names);
        st.resolved.insert(hex::encode([&[to.flags][..], &to.short()].concat()), hex::encode(to.to_bytes()));
        let to = YugenAddress { network: 2, stat: Static::Short(to.flags, to.short()), request: None }.encode();
        st.pending_sends = (0u32..).zip(amounts).map(|(id, a)| PendingSend { id, to: to.clone(), amount: *a, memo: None, queued: START, state: "waiting".into(), txid: None, error: None, expiry: None, tries: 0, tried_at: None }).collect();
        st.save(&dir).unwrap();
        base
    }
    fn case(&self, name: &str, bundlers: &[Bundler]) -> Case {
        let root = self.root.join(name);
        let dir = root.join("wallet");
        copy_dir(&self.root.join("base"), &dir);
        let world = Arc::new(Mutex::new(World { dir: dir.clone(), tip: START, blocks: self.blocks.clone(), pools: vec![vec![]; bundlers.len() + 1], bundlers: bundlers.to_vec(), calls: 0, fault: None, struck: false, child: None, fork: None, forks: vec![], node_refuses: false, refused: vec![], answer: String::new(), leaf: false, unrecorded: vec![] }));
        let node = serve(&world, 0);
        let urls: Vec<String> = (1..=bundlers.len()).map(|k| format!("http://{}/", serve(&world, k))).collect();
        let env = vec![("QUEUE_RESUME_DIR", dir.display().to_string()), ("QUEUE_RESUME_NODE", node), ("QUEUE_RESUME_BUNDLERS", urls.join(",")), ("QUEUE_RESUME_PROVER", self.root.join("prover").display().to_string())];
        Case { root, world, env }
    }
}

impl Drop for Base {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// When the engine runs again after a fault.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Restart {
    AtOnce,
    /// At the next sync boundary, 16 blocks on, with nothing mined.
    Later,
    /// The same, and what went out is mined.
    Mined,
}

/// `amounts` paid over `bundlers`, with one fault at each call of a run in turn. `resumed`: that
/// run is itself the restart after a kill just after the first payment's hand-over.
fn sweep(tag: &str, amounts: &[u64], bundlers: &[Bundler], resumed: bool, faults: &[Fault]) {
    let base = Base::new(tag, amounts);
    let mut failures = Vec::new();
    // within the bundler's time (`DEFAULT_WAIT_BLOCKS`) no leaf goes to the node
    let no_leaf = bundlers == [Bundler::Takes] && !resumed;
    let restarts = if no_leaf { &[Restart::AtOnce, Restart::Later, Restart::Mined][..] } else { &[Restart::Later, Restart::Mined] };
    for fault in faults {
        let mut at = 0;
        loop {
            let mut struck = false;
            for restart in restarts {
                let mined_first = *restart == Restart::Mined;
                let what = format!("{fault:?} at call {at}, restart {restart:?}");
                let c = base.case("case", bundlers);
                if resumed {
                    assert!(c.run(Some((7, Fault::KilledAfter))));
                    let mut w = c.world.lock().unwrap();
                    assert_eq!(w.pools.concat().len(), 1, "the kill is just after the first hand-over");
                    if mined_first {
                        w.mine();
                    }
                    w.tip += 16;
                }
                struck = c.run(Some((at, *fault)));
                if mined_first {
                    c.world.lock().unwrap().mine();
                }
                if *restart == Restart::AtOnce {
                    c.run(None);
                    if c.world.lock().unwrap().leaf {
                        failures.push(format!("{what}: a leaf although the bundler takes it"));
                    }
                }
                c.next();
                c.next();
                c.next();
                c.world.lock().unwrap().mine();
                c.next();
                if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.check_all_paid(amounts, &what))) {
                    failures.push(e.downcast_ref::<String>().cloned().unwrap_or_default());
                }
            }
            if !struck {
                break;
            }
            at += 1;
        }
        assert!(at > 5, "{fault:?}: only {at} calls");
        eprintln!("{tag}: {fault:?} at each of {at} calls");
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

const ALL: [Fault; 4] = [Fault::KilledBefore, Fault::KilledAfter, Fault::DiskFull, Fault::DiskFullOnce];
const TWO: [u64; 2] = [1_000_001, 1_000_002];
const THREE: [u64; 3] = [1_000_001, 1_000_002, 1_000_003];

#[test]
fn payments_through_the_node_are_made_once() {
    sweep("node", &TWO, &[], false, &ALL);
}

#[test]
#[ignore = "a long sweep"]
fn payments_through_the_node_are_made_once_over_two_faults() {
    sweep("node-again", &TWO, &[], true, &ALL);
}

#[test]
#[ignore = "a long sweep"]
fn payments_through_a_bundler_are_made_once() {
    sweep("bundler", &THREE, &[Bundler::Takes], false, &ALL);
}

#[test]
#[ignore = "a long sweep"]
fn payments_through_a_bundler_are_made_once_over_two_faults() {
    sweep("bundler-again", &TWO, &[Bundler::Takes], true, &ALL);
}

#[test]
#[ignore = "a long sweep"]
fn payments_through_a_bundler_that_forgets_are_made_once() {
    sweep("forgets", &TWO, &[Bundler::Forgets], false, &ALL);
}

#[test]
#[ignore = "a long sweep"]
fn payments_are_made_once_when_the_first_of_two_bundlers_never_answers() {
    sweep("silent", &TWO, &[Bundler::TakesSilently, Bundler::Takes], false, &ALL);
}

/// The second bundler refuses what the first one holds: no verdict on the payment.
#[test]
#[ignore = "a long sweep"]
fn payments_are_made_once_when_the_second_bundler_refuses_the_firsts() {
    sweep("conflict", &TWO, &[Bundler::TakesSilently, Bundler::Refuses("conflict")], false, &ALL);
}

fn states(c: &Case) -> Vec<(String, bool)> {
    c.st().pending_sends.iter().map(|p| (p.state.clone(), p.txid.is_some())).collect()
}

/// A payment the node refuses, with no bundler in between, stays with its transfer like one a
/// bundler refuses: one transfer, no failed try, not paid once it can no longer be mined.
#[test]
fn a_payment_the_node_refuses_stays_with_its_transfer() {
    let base = Base::new("refused", &TWO[..1]);
    let c = base.case("case", &[]);
    c.world.lock().unwrap().node_refuses = true;
    let mut first = None;
    for _ in 0..=yewd_yugen::engine::QUEUED_TRIES {
        c.next();
        let st = c.st();
        let p = &st.pending_sends[0];
        assert_eq!((p.state.as_str(), p.tries, st.submitted.len()), ("submitted", 0, 1), "{p:?}");
        assert_eq!(first.get_or_insert(p.txid.clone()), &p.txid);
        assert_eq!((st.submitted[0].state.as_str(), st.submitted[0].route.as_deref()), ("submitted", Some("leaf")));
        assert!(st.balance() < NOTES.iter().sum::<u64>(), "its notes stay pending");
    }
    assert!(c.st().pending_sends[0].error.as_ref().is_some_and(|m| m.contains("bad-yugen-proof") && m.contains("is followed")));
    c.world.lock().unwrap().tip += 96 + yewd_yugen::engine::REORG_WINDOW;
    c.run(None);
    let st = c.st();
    assert_eq!(states(&c), [("unmined".to_string(), true)]);
    assert_eq!((st.balance(), st.submitted.len(), c.paid().len()), (NOTES.iter().sum::<u64>(), 1, 0));
}

/// An earlier engine's mark without an expiry on the note of an open transfer the node does not
/// hold: the note stays pending on that transfer.
#[test]
fn an_earlier_engines_mark_without_an_expiry_stays_with_its_open_transfer() {
    let base = Base::new("mark-no-expiry", &TWO[..1]);
    let c = base.case("case", &[]);
    c.world.lock().unwrap().node_refuses = true;
    c.next();
    let dir = c.world.lock().unwrap().dir.clone();
    let mut st = c.st();
    assert_eq!((st.submitted.len(), st.submitted[0].state.as_str()), (1, "submitted"));
    let open = st.submitted[0].clone();
    let mut marked = 0;
    for n in st.notes.iter_mut().filter(|n| n.pending.as_deref() == Some(open.txid.as_str())) {
        n.pending_expiry = None;
        marked += 1;
    }
    assert!(marked > 0);
    st.save(&dir).unwrap();
    c.next();
    let st = c.st();
    assert_eq!(st.submitted[0].state, "submitted");
    let free: Vec<String> = st.spendable().iter().map(|n| n.nf.clone()).collect();
    assert!(open.nfs.iter().all(|n| !free.contains(n)), "a note of the open transfer {} is spendable", open.txid);
}

/// A transfer the node refused that a block mines (in a bundle): its payment is `mined`, and
/// nothing else was signed for it.
#[test]
fn a_transfer_the_node_refused_seen_mined_is_its_payment() {
    let base = Base::new("node-refused-mined", &TWO[..1]);
    let c = base.case("case", &[]);
    c.world.lock().unwrap().node_refuses = true;
    c.next();
    {
        let mut w = c.world.lock().unwrap();
        assert_eq!(w.refused.len(), 1);
        w.tip += 1;
        let tip = w.tip;
        let (_, t) = parts(&w.refused[0]);
        w.blocks.entry(tip).or_default().push((format!("{:064x}", 0xb000 + tip), t));
        w.node_refuses = false;
    }
    c.next();
    c.world.lock().unwrap().mine();
    c.next();
    let st = c.st();
    assert_eq!(c.paid(), [TWO[0]]);
    assert_eq!((states(&c), st.submitted.len()), (vec![("mined".to_string(), true)], 1), "{:?}", st.submitted);
    assert_eq!(st.pending_sends[0].error, None);
}

/// A record an earlier engine ended as `failed` after a refusal, its payment waiting and its
/// notes free, while the transfer can still be mined: the payment is that transfer again.
#[test]
fn an_earlier_engines_ended_transfer_is_its_payment_while_it_can_be_mined() {
    let base = Base::new("earlier-ended", &TWO[..1]);
    let c = base.case("case", &[Bundler::Refuses2("bad-proof")]);
    c.world.lock().unwrap().node_refuses = true;
    c.next();
    let dir = c.world.lock().unwrap().dir.clone();
    let mut st = c.st();
    assert_eq!(st.submitted.len(), 1);
    for s in st.submitted.iter_mut() {
        (s.state, s.outputs) = ("failed".into(), None);
    }
    for p in st.pending_sends.iter_mut() {
        (p.state, p.txid, p.expiry, p.tries) = ("waiting".into(), None, None, 1);
    }
    for n in st.notes.iter_mut() {
        (n.pending, n.pending_expiry) = (None, None);
    }
    st.save(&dir).unwrap();
    let _ = std::fs::remove_dir_all(dir.join("pending-tx"));
    {
        let mut w = c.world.lock().unwrap();
        w.mine();
        w.node_refuses = false;
    }
    c.next();
    c.world.lock().unwrap().mine();
    c.next();
    let st = c.st();
    assert_eq!(c.paid(), [TWO[0]]);
    assert_eq!((st.submitted.len(), st.submitted[0].state.as_str(), states(&c)), (1, "submitted", vec![("submitted".to_string(), true)]));
}

/// A record an earlier engine ended as `failed` whose transfer was mined in a block already
/// scanned, with its expiry height scanned and the 100 blocks after it not yet: the payment is
/// that transfer, `mined`, and nothing else is signed for it.
#[test]
fn an_earlier_engines_ended_transfer_mined_before_its_window_ends_is_its_payment() {
    let base = Base::new("earlier-ended-mined", &TWO[..1]);
    let c = base.case("case", &[Bundler::Refuses2("bad-proof")]);
    c.world.lock().unwrap().node_refuses = true;
    c.next();
    let dir = c.world.lock().unwrap().dir.clone();
    let expiry = c.st().submitted[0].expiry;
    {
        let mut w = c.world.lock().unwrap();
        w.mine();
        w.node_refuses = false;
        w.tip = expiry + 50;
    }
    c.run(None);
    let mut st = c.st();
    assert_eq!((st.submitted.len(), st.submitted[0].state.as_str()), (1, "mined"));
    let scanned = st.scanned.unwrap();
    assert!(scanned >= expiry && scanned < expiry + yewd_yugen::engine::REORG_WINDOW);
    for s in st.submitted.iter_mut() {
        (s.state, s.height) = ("failed".into(), None);
    }
    for p in st.pending_sends.iter_mut() {
        (p.state, p.txid, p.expiry, p.tries) = ("waiting".into(), None, None, 1);
    }
    st.save(&dir).unwrap();
    let _ = std::fs::remove_dir_all(dir.join("pending-tx"));
    c.next();
    c.world.lock().unwrap().mine();
    c.next();
    let st = c.st();
    assert_eq!(c.paid(), [TWO[0]]);
    assert_eq!((st.submitted.len(), st.submitted[0].state.as_str(), states(&c)), (1, "mined", vec![("mined".to_string(), true)]), "{:?}", st.submitted);
}

/// A payment whose transfer a bundler was given stays with that transfer, whatever the bundler
/// and the node answered: the same bytes at every later run, no second transfer, no failed try.
/// It is reported as not paid only once the transfer can no longer be mined.
#[test]
fn a_payment_a_bundler_refuses_stays_with_its_transfer() {
    let base = Base::new("bound", &TWO[..1]);
    let c = base.case("case", &[Bundler::Refuses("bad-proof")]);
    c.world.lock().unwrap().node_refuses = true;
    let mut first = None;
    for _ in 0..=yewd_yugen::engine::QUEUED_TRIES {
        c.next();
        let st = c.st();
        let p = &st.pending_sends[0];
        assert_eq!((p.state.as_str(), p.tries, st.submitted.len()), ("submitted", 0, 1), "{p:?}");
        assert!(p.error.as_ref().is_some_and(|m| m.contains("bad-proof") && m.contains("is followed")), "{p:?}");
        assert_eq!(first.get_or_insert(p.txid.clone()), &p.txid);
        assert_eq!(st.submitted[0].state, "submitted");
        assert!(st.balance() < NOTES.iter().sum::<u64>(), "its notes stay pending");
    }
    c.world.lock().unwrap().tip += 96 + yewd_yugen::engine::REORG_WINDOW;
    c.run(None);
    let st = c.st();
    assert_eq!(states(&c), [("unmined".to_string(), true)]);
    assert!(st.pending_sends[0].error.as_ref().unwrap().contains("it was not paid"), "{:?}", st.pending_sends);
    let w = c.world.lock().unwrap();
    assert_eq!((st.balance(), st.submitted.len(), w.unrecorded.len()), (NOTES.iter().sum::<u64>(), 1, 0));
    drop(w);
    assert!(c.paid().is_empty());
}

/// A transfer a bundler refused that a block mines: its payment is `mined`.
#[test]
fn a_refused_transfer_seen_mined_is_its_payment() {
    let base = Base::new("refused-mined", &TWO);
    let mut bad = Vec::new();
    for set in [vec![Bundler::Refuses2("bad-proof")], vec![Bundler::Refuses2("conflict"), Bundler::Refuses("spent")], vec![Bundler::TakesSilently, Bundler::Refuses2("busy")]] {
        for (node_refuses, at_once) in [(false, false), (true, false), (true, true)] {
            bad.extend(untrusted(&base, &set, node_refuses, at_once));
        }
    }
    assert!(bad.is_empty(), "{}:\n{}", bad.len(), bad.join("\n"));
}

/// Two payments over `set`, mined at once or after four more runs; what [`judge`] finds.
fn untrusted(base: &Base, set: &[Bundler], node_refuses: bool, at_once: bool) -> Vec<String> {
    let c = base.case("case", set);
    c.world.lock().unwrap().node_refuses = node_refuses;
    c.next();
    if at_once {
        c.world.lock().unwrap().mine();
    }
    for _ in 0..4 {
        c.next();
    }
    c.world.lock().unwrap().mine();
    c.next();
    c.world.lock().unwrap().tip += 200;
    c.run(None);
    judge(&c, &TWO, &format!("{set:?}, the node refuses {node_refuses}, mined at once {at_once}"), true).into_iter().map(|s| s.chars().take(900).collect()).collect()
}

/// Killed before the hand-over and not started again until the transfer can no longer be
/// mined: the payment is reported as not paid, and nothing was sent.
#[test]
fn a_payment_that_never_went_out_is_reported() {
    let base = Base::new("late", &TWO[..1]);
    // the first call before which the record is on disk: the hand-over
    let mut at = 0;
    let c = loop {
        let c = base.case("case", &[Bundler::Takes]);
        assert!(c.run(Some((at, Fault::KilledBefore))), "it was handed over");
        if c.st().submitted.iter().any(|s| s.state == "submitted") {
            break c;
        }
        at += 1;
    };
    assert!(c.world.lock().unwrap().pools.iter().all(|p| p.is_empty()));
    c.world.lock().unwrap().tip += 96 + yewd_yugen::engine::REORG_WINDOW;
    c.run(None);
    let st = c.st();
    assert_eq!(states(&c), [("unmined".to_string(), true)]);
    assert!(st.pending_sends[0].error.as_ref().unwrap().contains("it was not paid"), "{:?}", st.pending_sends);
    assert_eq!((st.balance(), c.world.lock().unwrap().pools.concat().len()), (NOTES.iter().sum::<u64>(), 0));
}

/// A transfer on record and its payment waiting: the payment takes the transfer's state.
#[test]
fn an_earlier_engines_open_transfer_is_its_payment() {
    for mined in [false, true] {
        let base = Base::new(if mined { "earlier-mined" } else { "earlier" }, &TWO);
        let c = base.case("case", &[]);
        c.next();
        let mut st = c.st();
        for p in st.pending_sends.iter_mut() {
            (p.state, p.txid, p.expiry, p.tried_at) = ("waiting".into(), None, None, None);
        }
        for s in st.submitted.iter_mut() {
            (s.route, s.since) = (None, None);
        }
        if mined {
            c.world.lock().unwrap().mine();
            // followed to its end by that engine, which left the payment alone
            for s in st.submitted.iter_mut() {
                (s.state, s.height) = ("mined".into(), Some(c.world.lock().unwrap().tip));
            }
        }
        st.save(&c.world.lock().unwrap().dir).unwrap();
        c.next();
        c.world.lock().unwrap().mine();
        c.next();
        c.check_all_paid(&TWO, if mined { "mined" } else { "open" });
    }
}

/// Mined in a bundle, then in another one after a reorganisation, and mined in none after it.
#[test]
fn a_payment_in_a_bundle_is_followed_over_a_reorganisation() {
    let base = Base::new("reorg", &TWO[..1]);
    let c = base.case("case", &[Bundler::Takes]);
    c.next();
    c.world.lock().unwrap().mine();
    c.next();
    c.check_all_paid(&TWO[..1], "first chain");
    let moved = {
        let mut w = c.world.lock().unwrap();
        let (at, ts) = w.blocks.pop_last().unwrap();
        (w.fork, w.tip) = (Some(at - 1), w.tip + 1);
        ts
    };
    c.run(None);
    assert_eq!(states(&c), [("submitted".to_string(), true)]);
    {
        let mut w = c.world.lock().unwrap();
        w.tip += 1;
        let t = moved.into_iter().next().unwrap().1;
        let at = w.tip;
        w.blocks.insert(at, vec![("c".repeat(64), t)]);
    }
    c.run(None);
    c.check_all_paid(&TWO[..1], "second chain");
}

/// Mined in a bundle with its bytes gone: known by the outputs on its record. A record without
/// them (an earlier engine's) cannot be matched: its payment is `unknown`, never not paid.
#[test]
fn a_payment_mined_in_a_bundle_is_known_without_its_bytes() {
    for earlier in [false, true] {
        let base = Base::new("gone", &TWO[..1]);
        let c = base.case("case", &[Bundler::Takes]);
        c.next();
        let dir = c.world.lock().unwrap().dir.clone();
        std::fs::remove_dir_all(dir.join("pending-tx")).unwrap();
        if earlier {
            let mut st = c.st();
            assert!(st.submitted[0].outputs.take().is_some());
            st.save(&dir).unwrap();
        }
        c.world.lock().unwrap().mine();
        c.next();
        if !earlier {
            c.check_all_paid(&TWO[..1], "no bytes");
            continue;
        }
        assert_eq!(states(&c), [("submitted".to_string(), true)]);
        c.world.lock().unwrap().tip += 96 + yewd_yugen::engine::REORG_WINDOW;
        c.run(None);
        let st = c.st();
        let p = &st.pending_sends[0];
        assert!(p.state == "unknown" && p.error.as_ref().unwrap().contains("cannot tell whether it was paid"), "{p:?}");
        assert_eq!((st.submitted[0].state.as_str(), c.paid()), ("unknown", TWO[..1].to_vec()));
    }
}

/// Mined as a leaf under its own txid, then, after a reorganisation, in a bundle under the
/// bundle's: `mined` both times. `earlier`: the record names no outputs until it is mined.
#[test]
fn a_payment_mined_as_a_leaf_is_followed_into_a_bundle() {
    for earlier in [false, true] {
        let base = Base::new("leaf-bundle", &TWO[..1]);
        let c = base.case("case", &[]);
        c.next();
        if earlier {
            let mut st = c.st();
            assert!(st.submitted[0].outputs.take().is_some());
            st.save(&c.world.lock().unwrap().dir.clone()).unwrap();
        }
        c.world.lock().unwrap().mine();
        c.next();
        c.check_all_paid(&TWO[..1], "first chain");
        let moved = {
            let mut w = c.world.lock().unwrap();
            let (at, ts) = w.blocks.pop_last().unwrap();
            (w.fork, w.tip) = (Some(at - 1), w.tip + 1);
            w.pools[0].clear();
            ts
        };
        c.run(None);
        assert_eq!(states(&c), [("submitted".to_string(), true)]);
        {
            let mut w = c.world.lock().unwrap();
            w.tip += 1;
            let at = w.tip;
            w.blocks.insert(at, vec![("c".repeat(64), moved.into_iter().next().unwrap().1)]);
        }
        c.run(None);
        c.check_all_paid(&TWO[..1], "second chain");
        c.world.lock().unwrap().tip += 96 + yewd_yugen::engine::REORG_WINDOW;
        c.run(None);
        c.check_all_paid(&TWO[..1], "later");
    }
}

/// A transfer whose bytes cannot be kept is not handed over, and its payment waits.
#[test]
fn a_transfer_that_cannot_be_kept_is_not_sent() {
    let base = Base::new("kept", &TWO[..1]);
    let c = base.case("case", &[Bundler::Takes]);
    let place = c.world.lock().unwrap().dir.join("pending-tx");
    std::fs::write(&place, "in the way").unwrap();
    c.next();
    assert_eq!(states(&c), [("waiting".to_string(), false)]);
    assert!(c.world.lock().unwrap().pools.iter().all(|p| p.is_empty()));
    std::fs::remove_file(&place).unwrap();
    c.next();
    c.world.lock().unwrap().mine();
    c.next();
    c.check_all_paid(&TWO[..1], "once there is room");
}

/// A payment made at once, with a full disk from each call on: the answer is an error only when
/// nothing was handed over.
#[test]
fn a_payment_is_answered_as_sent_when_it_was() {
    let base = Base::new("direct", &TWO[..1]);
    // (the last list: no bundler answers, the leaf goes to the node)
    for bundlers in [&[][..], &[Bundler::Takes], &[Bundler::TakesSilently]] {
        let mut sent = [0, 0];
        for at in 0.. {
            let mut c = base.case("case", bundlers);
            let dir = c.world.lock().unwrap().dir.clone();
            let mut st = c.st();
            let to = st.pending_sends.pop().unwrap().to;
            st.save(&dir).unwrap();
            c.env.push(("QUEUE_RESUME_TO", to));
            let struck = c.run(Some((at, Fault::DiskFull)));
            let w = c.world.lock().unwrap();
            let out = !w.pools.concat().is_empty();
            assert_eq!((w.answer.contains("answer: Ok"), w.unrecorded.len()), (out, 0), "call {at}: {}", w.answer);
            sent[out as usize] += 1;
            if !struck {
                break;
            }
        }
        assert!(sent[0] > 0 && sent[1] > 1, "{sent:?}");
    }
}

/// A payment made at once that the bundler refuses: its leaf goes to the node and it is answered
/// as sent. When the node refuses it too, the answer is an error and the transfer stays on record.
#[test]
fn a_refused_direct_payment_stays_on_record() {
    let base = Base::new("direct-refused", &TWO[..1]);
    for node_refuses in [false, true] {
        let mut c = base.case("case", &[Bundler::Refuses("bad-proof")]);
        c.world.lock().unwrap().node_refuses = node_refuses;
        let dir = c.world.lock().unwrap().dir.clone();
        let mut st = c.st();
        let to = st.pending_sends.pop().unwrap().to;
        st.save(&dir).unwrap();
        c.env.push(("QUEUE_RESUME_TO", to));
        c.run(None);
        c.env.pop();
        let st = c.st();
        {
            let w = c.world.lock().unwrap();
            match node_refuses {
                false => assert!(w.answer.contains("answer: Ok") && w.pools[0].len() == 1, "{}", w.answer),
                true => assert!(w.answer.contains("answer: Err") && w.answer.contains("bad-proof") && w.answer.contains("is followed"), "{}", w.answer),
            }
            assert!(w.leaf && w.unrecorded.is_empty());
        }
        assert_eq!(st.submitted.iter().map(|s| s.state.as_str()).collect::<Vec<_>>(), ["submitted"]);
        assert!(st.balance() < NOTES.iter().sum::<u64>(), "its notes stay pending");
        c.world.lock().unwrap().mine();
        c.next();
        assert_eq!(c.paid().len(), !node_refuses as usize);
    }
}

#[test]
fn two_runs_never_share_a_state() {
    let base = Base::new("lock", &[]);
    let dir = base.root.join("base");
    let open = || common::engine_on(&dir, Rpc::new("127.0.0.1:1", "", ""), &PAYER);
    let first = open().unwrap();
    assert!(open().err().unwrap().contains("another run"));
    drop(first);
    open().unwrap();
}

#[test]
fn a_state_that_cannot_be_read_is_left_alone() {
    let base = Base::new("torn", &[]);
    let dir = base.root.join("base");
    let whole = std::fs::read(Store::path(&dir)).unwrap();
    std::fs::write(Store::path(&dir), &whole[..whole.len() / 2]).unwrap();
    assert!(common::engine_on(&dir, Rpc::new("127.0.0.1:1", "", ""), &PAYER).err().unwrap().contains("cannot be read"));
    assert_eq!(std::fs::read(Store::path(&dir)).unwrap(), whole[..whole.len() / 2]);
}

/// A transfer found unmined, its note then spent by a second transfer that a block mines, and a
/// reorganisation below both: the note is the second transfer's while that one is open.
#[test]
fn a_reorganisation_leaves_a_note_with_its_open_transfer() {
    let base = Base::new("reorg-note", &THREE);
    let c = base.case("case", &[Bundler::Raw("{\"error\":{\"code\":-26,\"message\":\"no\"}}")]);
    let mut hexes = BTreeMap::new();
    // the first payment's transfer goes out; 230 blocks without it
    assert!(c.run(Some((12, Fault::KilledAfter))));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().tip += 230;
    c.world.lock().unwrap().node_refuses = true;
    c.run(Some((7, Fault::SummaryFull)));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().node_refuses = false;
    let first = c.st().submitted[0].clone();
    assert_eq!((first.state.as_str(), c.st().submitted.len()), ("unmined", 3));
    assert!(c.st().submitted[1..].iter().any(|s| s.nfs.iter().any(|n| first.nfs.contains(n))), "a later transfer spends its note");
    c.world.lock().unwrap().mine();
    c.run(None);
    assert_eq!(c.st().submitted.iter().map(|s| s.state.as_str()).collect::<Vec<_>>(), ["unmined", "mined", "mined"]);
    let f = c.world.lock().unwrap().tip - 4;
    assert!(first.decided.is_some_and(|d| d > f));
    reorg(&c, f, true, &hexes);
    c.run(None);
    let st = c.st();
    assert_eq!(st.submitted.iter().map(|s| s.state.as_str()).collect::<Vec<_>>(), ["unmined", "submitted", "submitted"]);
    let free: Vec<String> = st.spendable().iter().map(|n| n.nf.clone()).collect();
    for s in &st.submitted[1..] {
        assert!(s.nfs.iter().all(|n| !free.contains(n)), "a note of the open transfer {} is spendable", s.txid);
    }
}

/// A rewind whose first scan ends below an ended transfer's expiry + 100, the transfer reopened
/// and taking the note again that a later open transfer spends: once its window is scanned it
/// ends, and the note stays pending on the open transfer.
#[test]
fn a_rewind_below_an_ended_transfers_window_leaves_the_note_with_the_open_transfer() {
    rewind_below_the_window(false);
}

/// The same, with the ended transfer `unknown`: another of its notes was spent by another
/// transaction and nothing is kept to compare with.
#[test]
fn a_rewind_below_an_unknown_transfers_window_leaves_the_note_with_the_open_transfer() {
    rewind_below_the_window(true);
}

fn rewind_below_the_window(unknown: bool) {
    let base = Base::new(if unknown { "rewind-window-unknown" } else { "rewind-window" }, &THREE);
    let c = base.case("case", &[Bundler::Raw("{\"error\":{\"code\":-26,\"message\":\"no\"}}")]);
    let mut hexes = BTreeMap::new();
    assert!(c.run(Some((12, Fault::KilledAfter))));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().tip += 230;
    c.world.lock().unwrap().node_refuses = true;
    c.run(Some((7, Fault::SummaryFull)));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().node_refuses = false;
    let first = c.st().submitted[0].clone();
    assert_eq!((first.state.as_str(), c.st().submitted.len()), ("unmined", 3));
    c.world.lock().unwrap().mine();
    c.run(None);
    if unknown {
        let dir = c.world.lock().unwrap().dir.clone();
        let mut st = c.st();
        let x = st.spendable()[0].nf.clone();
        for n in st.notes.iter_mut().filter(|n| n.nf == x) {
            (n.spent_in, n.spent_height) = (Some("ee".repeat(32)), Some(50));
        }
        st.submitted[0].outputs = None;
        st.submitted[0].nfs[1] = x;
        st.save(&dir).unwrap();
    }
    let f = c.st().scanned.unwrap() - 90;
    let window = first.expiry + yewd_yugen::engine::REORG_WINDOW;
    assert!(first.decided.is_some_and(|d| d > f) && f < window - 5 && f >= first.expiry);
    reorg(&c, f, true, &hexes);
    c.world.lock().unwrap().tip = window - 5;
    c.run(None);
    c.world.lock().unwrap().tip = window + 3;
    c.run(None);
    let st = c.st();
    assert_eq!(st.submitted[0].state, if unknown { "unknown" } else { "unmined" });
    let free: Vec<String> = st.spendable().iter().map(|n| n.nf.clone()).collect();
    let open: Vec<_> = st.submitted.iter().filter(|s| s.state == "submitted").collect();
    assert!(!open.is_empty());
    for s in open {
        assert!(s.nfs.iter().all(|n| !free.contains(n)), "a note of the open transfer {} is spendable", s.txid);
    }
    for n in st.notes.iter().filter(|n| n.spent_in.is_none()) {
        if let Some(t) = &n.pending {
            assert!(st.submitted.iter().any(|s| &s.txid == t && s.state == "submitted" && s.nfs.contains(&n.nf)), "the note {} is pending on {t}, which does not spend it or is not open", n.nf);
        }
    }
}

/// As the rewind test above, the reopened transfer kept with no outputs and with a second note
/// that another transaction spent: it ends `unknown`, and the note an open transfer spends
/// stays pending on that transfer.
#[test]
fn a_rewind_leaves_the_note_with_the_open_transfer_when_the_ended_one_is_unknown() {
    let base = Base::new("rewind-unknown-held", &THREE);
    let c = base.case("case", &[Bundler::Raw("{\"error\":{\"code\":-26,\"message\":\"no\"}}")]);
    let mut hexes = BTreeMap::new();
    assert!(c.run(Some((12, Fault::KilledAfter))));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().tip += 230;
    c.world.lock().unwrap().node_refuses = true;
    c.run(Some((7, Fault::SummaryFull)));
    remember(&c, &mut hexes);
    c.world.lock().unwrap().node_refuses = false;
    let first = c.st().submitted[0].clone();
    assert_eq!((first.state.as_str(), c.st().submitted.len()), ("unmined", 3));
    c.world.lock().unwrap().mine();
    c.run(None);
    let f = c.st().scanned.unwrap() - 90;
    let window = first.expiry + yewd_yugen::engine::REORG_WINDOW;
    reorg(&c, f, true, &hexes);
    c.world.lock().unwrap().tip = window - 5;
    c.run(None);
    let dir = c.world.lock().unwrap().dir.clone();
    let mut st = c.st();
    assert_eq!(st.submitted[0].state, "submitted");
    let t0 = st.submitted[0].txid.clone();
    let held: Vec<String> = st.notes.iter().filter(|n| n.pending.as_deref() == Some(t0.as_str())).map(|n| n.nf.clone()).collect();
    assert!(!held.is_empty() && st.submitted[1..].iter().any(|s| s.state == "submitted" && s.nfs.iter().any(|n| held.contains(n))), "the reopened transfer holds an open transfer's note");
    st.submitted[0].outputs = None;
    let k = st.notes.iter().position(|n| n.spent_in.is_none() && n.pending.is_none() && !st.submitted.iter().any(|s| s.nfs.contains(&n.nf))).expect("a free note");
    st.notes[k].spent_in = Some("ee".repeat(32));
    st.notes[k].spent_height = Some(f - 1);
    let nf = st.notes[k].nf.clone();
    st.submitted[0].nfs.push(nf);
    st.save(&dir).unwrap();
    c.world.lock().unwrap().tip = window + 3;
    c.run(None);
    let st = c.st();
    assert_eq!(st.submitted[0].state, "unknown");
    let free: Vec<String> = st.spendable().iter().map(|n| n.nf.clone()).collect();
    let open: Vec<_> = st.submitted.iter().filter(|s| s.state == "submitted").collect();
    assert!(!open.is_empty());
    for s in open {
        assert!(s.nfs.iter().all(|n| !free.contains(n)), "a note of the open transfer {} is spendable; first is {}", s.txid, st.submitted[0].state);
    }
    for n in st.notes.iter().filter(|n| n.spent_in.is_none()) {
        if let Some(t) = &n.pending {
            assert!(st.submitted.iter().any(|s| &s.txid == t && s.state == "submitted" && s.nfs.contains(&n.nf)), "the note {} is pending on {t}, which does not spend it or is not open", n.nf);
        }
    }
}

// What must hold whatever happened, and the runs that try it.

struct Rng(u64);
impl Rng {
    fn n(&mut self, m: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % m
    }
}
/// The blocks above `f` go; what was in them goes back to a pool (`keep`) or is lost.
fn reorg(c: &Case, f: u32, keep: bool, hexes: &BTreeMap<String, String>) {
    let mut w = c.world.lock().unwrap();
    let gone = w.blocks.split_off(&(f + 1));
    w.forks.push(f);
    w.tip += 1;
    if keep {
        for (_, t) in gone.into_values().flatten() {
            let nf = hex::encode(t.nf[0]);
            if let Some(h) = hexes.get(&nf) {
                let k = w.pools.len() - 1;
                if !w.pools.iter().any(|p| p.contains(h)) {
                    w.pools[k].push(h.clone());
                }
            }
        }
    }
}
fn remember(c: &Case, hexes: &mut BTreeMap<String, String>) {
    for h in c.world.lock().unwrap().pools.concat() {
        hexes.insert(hex::encode(parts(&h).1.nf[0]), h);
    }
}
fn show(c: &Case) -> String {
    let st = c.st();
    let w = c.world.lock().unwrap();
    format!("payments {:?}; transfers {:?}; pools {:?}", st.pending_sends.iter().map(|p| (p.amount, &p.state, &p.error, p.tries)).collect::<Vec<_>>(),
        st.submitted.iter().map(|s| (&s.txid[..8], &s.state, s.queued, &s.node_state, s.height, s.expiry)).collect::<Vec<_>>(), w.pools.iter().map(Vec::len).collect::<Vec<_>>())
}
/// What must hold whatever happened: each payment's record agrees with the chain.
fn judge(c: &Case, amounts: &[u64], what: &str, settled: bool) -> Vec<String> {
    let (paid, st) = (c.paid(), c.st());
    let mut bad = Vec::new();
    let held = c.world.lock().unwrap().pools.concat();
    for (k, a) in amounts.iter().enumerate() {
        let n = paid.iter().filter(|x| *x == a).count();
        let p = &st.pending_sends[k];
        if n > 1 {
            bad.push(format!("DOUBLE {what}: {a} paid {n} times"));
        }
        if settled {
            if n == 1 && p.state != "mined" {
                bad.push(format!("PAID-BUT-{} {what}: {a}", p.state));
            }
            if n == 0 && p.state == "mined" {
                bad.push(format!("NOT-PAID-BUT-MINED {what}: {a}"));
            }
            if n == 0 && (p.state == "waiting" || p.state == "submitted") {
                bad.push(format!("NEVER-ENDS-{} {what}: {a}", p.state));
            }
            if n == 1 && p.error.is_some() {
                bad.push(format!("MINED-WITH-ERROR {what}: {a}: {:?}", p.error));
            }
        }
        if n == 0 && p.state == "failed" && held.iter().any(|h| st.submitted.iter().any(|s| s.queued == Some(p.id) && s.txid == parts(h).0)) {
            bad.push(format!("FAILED-BUT-HELD {what}: {a}"));
        }
    }
    if !bad.is_empty() {
        bad.push(show(c));
    }
    bad
}
fn env_n(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

#[test]
#[ignore = "a long sweep"]
fn faults_reorganisations_and_lost_pools_at_random() {
    let base = Base::new("fuzz", &THREE);
    let from = env_n("QUEUE_RESUME_SEED", 1);
    let n = env_n("QUEUE_RESUME_CASES", 400);
    let next = std::sync::atomic::AtomicU64::new(from);
    let bad = Mutex::new(Vec::new());
    let ends = Mutex::new(BTreeMap::<String, u32>::new());
    std::thread::scope(|s| {
        for t in 0..4 {
            let (base, next, bad, ends) = (&base, &next, &bad, &ends);
            s.spawn(move || loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if seed >= from + n {
                    return;
                }
                let mut r = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) | 1);
                for _ in 0..5 { r.n(2); }
                let sets: [&[Bundler]; 9] = [&[], &[Bundler::Takes], &[Bundler::TakesSilently, Bundler::Takes], &[Bundler::TakesSilently, Bundler::Refuses("conflict")],
                    &[Bundler::Forgets, Bundler::TakesSilently], &[Bundler::Takes, Bundler::Takes], &[Bundler::Refuses("busy"), Bundler::TakesSilently, Bundler::Refuses("spent")],
                    &[Bundler::Raw("{\"result\":null}"), Bundler::Refuses("bad-proof")], &[Bundler::Refuses("busy"), Bundler::Refuses("wrong-route")]];
                let set = sets[r.n(9) as usize];
                let c = base.case(&format!("c{t}"), set);
                let mut hexes = BTreeMap::new();
                let mut log = format!("seed {seed} {set:?}:");
                let faults = [Fault::KilledBefore, Fault::KilledAfter, Fault::DiskFull, Fault::DiskFullOnce, Fault::SummaryFull, Fault::SummaryFullOnce, Fault::BytesFull, Fault::ReadOnly, Fault::KilledAfter, Fault::KilledBefore];
                let steps = 3 + r.n(4);
                for _ in 0..steps {
                    let f = (r.n(14) as usize, faults[r.n(10) as usize]);
                    let struck = c.run(Some(f));
                    remember(&c, &mut hexes);
                    log += &format!(" {:?}@{}{}", f.1, f.0, if struck { "" } else { "(no)" });
                    match r.n(8) {
                        0 | 1 => { c.world.lock().unwrap().mine(); log += " mine"; }
                        2 | 3 => { c.world.lock().unwrap().tip += 16; log += " +16"; }
                        4 => { let mut w = c.world.lock().unwrap(); w.mine(); w.tip += 15; log += " mine+15"; }
                        5 => {
                            let tip = c.world.lock().unwrap().tip;
                            let f = tip.saturating_sub(1 + r.n(6) as u32).max(START);
                            let keep = r.n(2) == 0;
                            if f < tip { reorg(&c, f, keep, &hexes); log += &format!(" reorg>{f} keep={keep}"); }
                        }
                        6 => { let mut w = c.world.lock().unwrap(); let k = w.pools.len() as u64; let k = r.n(k) as usize; w.pools[k].clear(); log += &format!(" lose{k}"); }
                        _ => {}
                    }
                    let b = judge(&c, &THREE, &log, false);
                    if !b.is_empty() { bad.lock().unwrap().extend(b); break; }
                }
                for _ in 0..3 { c.next(); }
                c.world.lock().unwrap().mine();
                c.next();
                c.world.lock().unwrap().mine();
                c.world.lock().unwrap().tip += 200;
                c.run(None);
                c.next();
                c.world.lock().unwrap().mine();
                c.world.lock().unwrap().tip += 200;
                c.run(None);
                let b = judge(&c, &THREE, &log, true);
                *ends.lock().unwrap().entry(format!("{:?} {:?}", set, c.st().pending_sends.iter().map(|p| p.state.clone()).collect::<Vec<_>>())).or_default() += 1;
                bad.lock().unwrap().extend(b);
                let u = c.world.lock().unwrap().unrecorded.clone();
                if !u.is_empty() { bad.lock().unwrap().push(format!("UNRECORDED {log}")); }
            });
        }
    });
    for (k, v) in ends.lock().unwrap().iter() { eprintln!("{v:5} {k}"); }
    let bad = bad.lock().unwrap();
    assert!(bad.is_empty(), "{}:\n{}", bad.len(), bad.join("\n"));
}

/// Three kills in a row, every `QUEUE_RESUME_STEP`th triple of calls 0 to 10.
fn three_kills(tag: &str, set: &[Bundler]) {
    let base = Base::new(tag, &TWO);
    let mut jobs = Vec::new();
    let max = env_n("QUEUE_RESUME_KILLS", 11) as usize;
    for a in 0..max { for b in 0..max { for d in 0..max { jobs.push((a, b, d)); } } }
    let (next, bad) = (std::sync::atomic::AtomicUsize::new(0), Mutex::new(Vec::new()));
    let step = env_n("QUEUE_RESUME_STEP", 3) as usize;
    std::thread::scope(|s| for t in 0..4 {
        let (base, next, bad, jobs) = (&base, &next, &bad, &jobs);
        s.spawn(move || loop {
            let k = next.fetch_add(step, std::sync::atomic::Ordering::SeqCst);
            let Some(&(a, b, d)) = jobs.get(k) else { return };
            let c = base.case(&format!("c{t}"), set);
            let after = |x: usize| if (k / 3 + x).is_multiple_of(2) { Fault::KilledAfter } else { Fault::KilledBefore };
            for (i, x) in [a, b, d].into_iter().enumerate() {
                c.run(Some((x, after(x))));
                let mut w = c.world.lock().unwrap();
                match (k + i) % 3 { 0 => w.mine(), 1 => w.tip += 16, _ => {} }
            }
            c.next(); c.next();
            c.world.lock().unwrap().mine();
            c.next(); c.next();
            c.world.lock().unwrap().mine();
            c.next();
            bad.lock().unwrap().extend(judge(&c, &TWO, &format!("{a},{b},{d} (job {k})"), true));
        });
    });
    let bad = bad.lock().unwrap();
    assert!(bad.is_empty(), "{}:\n{}", bad.len(), bad.join("\n"));
}
#[test]
#[ignore = "a long sweep"]
fn three_kills_in_a_row_through_the_node() { three_kills("three-n", &[]); }
#[test]
#[ignore = "a long sweep"]
fn three_kills_in_a_row_through_a_bundler() { three_kills("three-b", &[Bundler::Takes]); }
#[test]
#[ignore = "a long sweep"]
fn three_kills_in_a_row_when_the_second_bundler_refuses() { three_kills("three-c", &[Bundler::TakesSilently, Bundler::Refuses("conflict")]); }



#[test]
#[ignore = "a long sweep"]
fn an_answer_after_the_engine_gave_up() {
    let base = Base::new("late-answer", &TWO[..1]);
    for set in [vec![Bundler::Late], vec![Bundler::Late, Bundler::Takes], vec![Bundler::Late, Bundler::Refuses("conflict")]] {
        let c = base.case("case", &set);
        c.next();
        eprintln!("{set:?}: {}", show(&c));
        c.world.lock().unwrap().bundlers = vec![Bundler::Takes; set.len()];
        c.next();
        c.world.lock().unwrap().mine();
        c.next();
        c.check_all_paid(&TWO[..1], &format!("{set:?}"));
    }
}

/// Mined on one branch from bundler 1's copy, on the other from bundler 2's.
#[test]
fn two_bundlers_mine_it_on_competing_branches() {
    for keep in [true, false] {
        let base = Base::new("branches", &TWO);
        let c = base.case("case", &[Bundler::TakesSilently, Bundler::Takes]);
        c.run(None);
        let mut hexes = BTreeMap::new();
        remember(&c, &mut hexes);
        assert_eq!(hexes.len(), 2);
        let f = c.world.lock().unwrap().tip;
        c.world.lock().unwrap().mine();
        c.run(None);
        assert!(c.st().pending_sends.iter().all(|p| p.state == "mined"), "{}", show(&c));
        for _ in 0..3 {
            reorg(&c, f, keep, &hexes);
            c.run(None);
            eprintln!("keep {keep}: {}", show(&c));
            c.world.lock().unwrap().mine();
            c.run(None);
        }
        for _ in 0..3 { c.next(); }
        let b = judge(&c, &TWO, "branches", keep);
        eprintln!("keep {keep}: end {}", show(&c));
        assert!(b.is_empty(), "{}", b.join("\n"));
        if !keep {
            c.world.lock().unwrap().tip += 200;
            c.run(None);
            eprintln!("lost: {}", show(&c));
        }
    }
}




/// Two processes at the same moment on one directory; then a lock left by a killed one.
#[test]
fn two_processes_at_the_same_moment() {
    let base = Base::new("two", &TWO);
    let mut both = 0;
    for round in 0..12 {
        let c = base.case("case", &[Bundler::Takes]);
        c.world.lock().unwrap().tip += 16;
        let go = || Command::new(std::env::current_exe().unwrap()).args(["--exact", "engine_process", "--nocapture"]).envs(c.env.clone()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (a, b) = (go(), go());
        c.world.lock().unwrap().child = Some(a.id());
        let outs = [a, b].map(|p| { let o = p.wait_with_output().unwrap(); String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr) });
        let refused = outs.iter().filter(|o| o.contains("another run of the Yugen engine")).count();
        assert!(refused <= 1, "{outs:?}");
        both += refused;
        c.run(Some((3 + round % 4, Fault::KilledAfter)));
        assert!(c.world.lock().unwrap().dir.join("engine.lock").exists());
        c.next();
        c.world.lock().unwrap().mine();
        c.next();
        c.check_all_paid(&TWO, &format!("round {round}"));
    }
    eprintln!("a second run refused in {both} of 12");
}

/// The clock set back or forward between two runs (the engine keeps times for the hosts only).
#[test]
fn the_clock_moves_between_two_runs() {
    for (what, d) in [("a year back", -31_536_000i64), ("a year on", 31_536_000), ("an hour on", 3600), ("1970", i64::MIN)] {
        let base = Base::new("clock", &TWO);
        let c = base.case("case", &[Bundler::Takes]);
        c.run(Some((7, Fault::KilledAfter)));
        let mut st = c.st();
        if let Some(x) = st.host_retry.as_mut() {
            // the state's times against a clock that moved by `d`
            for t in [&mut x.at, &mut x.since, &mut x.seen] {
                *t = if d == i64::MIN { u64::MAX - 5 } else { (*t as i64 - d) as u64 };
            }
        }
        st.save(&c.world.lock().unwrap().dir.clone()).unwrap();
        c.next(); c.next();
        c.world.lock().unwrap().mine();
        c.next();
        c.check_all_paid(&TWO, what);
    }
}

/// A payment made at once while a file cannot be written from call `at` on, then the next runs:
/// answered as sent exactly when it ends on the chain, and there at most once.
fn direct_answers(tag: &str, faults: &[Fault]) {
    let base = Base::new(tag, &TWO[..1]);
    let mut bad = Vec::new();
    for set in [&[][..], &[Bundler::Takes]] {
        for f in faults {
            for at in 0..20 {
                let mut c = base.case("case", set);
                let dir = c.world.lock().unwrap().dir.clone();
                let mut st = c.st();
                let to = st.pending_sends.pop().unwrap().to;
                st.save(&dir).unwrap();
                c.env.push(("QUEUE_RESUME_TO", to));
                let struck = c.run(Some((at, *f)));
                let answer = c.world.lock().unwrap().answer.clone();
                c.env.pop();
                c.next();
                c.world.lock().unwrap().mine();
                c.next();
                let paid = c.paid().len();
                if paid > 1 || answer.contains("answer: Ok") != (paid == 1) {
                    bad.push(format!("{set:?} {f:?}@{at}: paid {paid}, {}", answer.lines().find(|l| l.contains("answer")).unwrap_or("")));
                }
                if !struck {
                    break;
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}:\n{}", bad.len(), bad.join("\n"));
}

/// `summary.json` cannot be written: the state itself is, and the payment goes on.
#[test]
fn a_summary_that_cannot_be_written_stops_no_payment() {
    direct_answers("summary", &[Fault::SummaryFull, Fault::SummaryFullOnce]);
}

#[test]
#[ignore = "a long sweep"]
fn a_payment_is_answered_as_it_ends_whatever_file_cannot_be_written() {
    direct_answers("files", &[Fault::BytesFull, Fault::ReadOnly, Fault::DiskFull, Fault::DiskFullOnce]);
}

/// A refused transfer, with a fault at each call.
#[test]
#[ignore = "a long sweep"]
fn payments_follow_a_refused_transfer_over_faults() {
    sweep("refuses-keeps", &TWO, &[Bundler::Refuses2("bad-proof")], false, &ALL);
}

/// Every shape of answer, alone and beside a second bundler.
#[test]
#[ignore = "a long sweep"]
fn bundler_answers_of_every_shape() {
    let base = Base::new("untrusted", &TWO);
    let mut bad = Vec::new();
    let answers = [Bundler::Raw("not json"), Bundler::Raw("{\"result\":{\"accepted\":true,\"nf1\":\"ff\",\"txid\":\"ab\"}}"), Bundler::Raw("{\"result\":{\"accepted\":\"no\",\"reason\":\"spent\"}}"),
        Bundler::Raw("{\"result\":{\"reason\":\"conflict\"}}"), Bundler::Raw("{\"result\":[]}"), Bundler::Raw("{\"result\":null}"), Bundler::Raw("{\"error\":{\"code\":-26,\"message\":\"no\"}}"), Bundler::Raw("{\"error\":{\"code\":-32602,\"message\":\"no\"}}"),
        Bundler::Raw(""), Bundler::Oversized, Bundler::RawNot("{\"result\":{\"accepted\":true,\"nf1\":\"ff\"}}"), Bundler::RawNot("{\"result\":{\"accepted\":false,\"reason\":\"duplicate\"}}"),
        Bundler::Refuses2("bad-proof"), Bundler::Refuses2("busy"), Bundler::Refuses2("conflict"), Bundler::Refuses2("spent"), Bundler::Refuses2("capacity-of-another-kind")];
    for b in answers {
        for set in [vec![b], vec![b, Bundler::Takes], vec![b, Bundler::Refuses("spent")], vec![Bundler::TakesSilently, b]] {
            for (node_refuses, at_once) in [(false, false), (false, true), (true, false), (true, true)] {
                bad.extend(untrusted(&base, &set, node_refuses, at_once));
            }
        }
    }
    assert!(bad.is_empty(), "{}:\n{}", bad.len(), bad.join("\n"));
}

/// A reorganisation deeper than the kept window, after the transfer was found unmined or mined,
/// that mines it (as a leaf, or in a bundle): `mined`, and no earlier error text stays.
#[test]
fn a_reorganisation_below_the_window_mines_it() {
    for (set, unmined) in [(&[][..], true), (&[Bundler::Takes], true), (&[], false), (&[Bundler::Takes], false)] {
        let base = Base::new("deep", &TWO[..1]);
        let c = base.case("case", set);
        c.next();
        let h = c.world.lock().unwrap().pools.concat()[0].clone();
        let f = c.world.lock().unwrap().tip;
        if unmined {
            c.world.lock().unwrap().pools.iter_mut().for_each(Vec::clear);
        } else {
            c.world.lock().unwrap().mine();
        }
        c.world.lock().unwrap().tip += 210;
        c.run(None);
        assert_eq!(states(&c)[0].0, if unmined { "unmined" } else { "mined" });
        assert_eq!(c.st().pending_sends[0].error.is_some(), unmined);
        {
            let mut w = c.world.lock().unwrap();
            w.blocks.split_off(&(f + 1));
            w.forks.push(f);
            let (id, t) = parts(&h);
            w.blocks.insert(f + 2, vec![(if set.is_empty() { id } else { "c".repeat(64) }, t)]);
        }
        c.run(None);
        c.world.lock().unwrap().tip += 210;
        c.run(None);
        let bad = judge(&c, &TWO[..1], &format!("{set:?}, unmined first {unmined}"), true);
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }
}

/// The same wallet on another device spends the note of a transfer in flight: not `mined`. With
/// the transfer's outputs on record it was not paid; without them and without its bytes (an
/// earlier engine's record) the wallet cannot tell.
#[test]
fn a_note_spent_by_another_device_is_not_this_payment() {
    for earlier in [false, true] {
        for set in [&[][..], &[Bundler::Takes]] {
            let base = Base::new("device", &TWO[..1]);
            let other = base.case("other", set);
            let mut st = other.st();
            st.pending_sends[0].amount = 777_777;
            st.save(&other.world.lock().unwrap().dir.clone()).unwrap();
            other.next();
            let h = other.world.lock().unwrap().pools.concat()[0].clone();
            let c = base.case("case", set);
            c.next();
            {
                let mut w = c.world.lock().unwrap();
                assert_eq!(parts(&w.pools.concat()[0]).1.nf, parts(&h).1.nf);
                w.pools.iter_mut().for_each(Vec::clear);
                w.pools[0].push(h);
                w.mine();
            }
            if earlier {
                let dir = c.world.lock().unwrap().dir.clone();
                let _ = std::fs::remove_dir_all(dir.join("pending-tx"));
                let mut st = c.st();
                st.submitted[0].outputs = None;
                st.save(&dir).unwrap();
            }
            c.next();
            assert_eq!(states(&c)[0].0, "submitted");
            c.world.lock().unwrap().tip += 210;
            c.run(None);
            let st = c.st();
            let p = &st.pending_sends[0];
            let (state, text) = if earlier { ("unknown", "cannot tell whether it was paid") } else { ("unmined", "it was not paid") };
            assert!(p.state == state && p.error.as_ref().unwrap().contains(text), "{set:?}: {p:?}");
            assert_eq!((st.submitted[0].state.as_str(), c.paid()), (state, vec![777_777]));
        }
    }
}

/// The state files the engine may find: one that cannot be read is refused and left as it is.
#[test]
fn a_state_file_of_any_kind_is_refused_or_read() {
    let base = Base::new("any-file", &TWO);
    let good = std::fs::read(base.root.join("base/wallet.json")).unwrap();
    for (what, bytes) in [("empty", Some(vec![])), ("cut", Some(good[..good.len() - 2].to_vec())), ("null", Some(b"null".to_vec())), ("an empty object", Some(b"{}".to_vec())), ("zeros", Some(vec![0; good.len()])), ("whole", Some(good.clone())), ("missing", None)] {
        let d = base.root.join("f");
        let _ = std::fs::remove_dir_all(&d);
        copy_dir(&base.root.join("base"), &d);
        let p = d.join("wallet.json");
        match &bytes {
            Some(b) => std::fs::write(&p, b).unwrap(),
            None => std::fs::remove_file(&p).unwrap(),
        }
        let r = common::engine_on(&d, Rpc::new("127.0.0.1:1", "", ""), &PAYER).map(|e| e.st.pending_sends.len());
        match what {
            "whole" => assert_eq!(r, Ok(2)),
            // (no file: a new wallet)
            "missing" => assert_eq!(r, Ok(0)),
            _ => {
                assert!(r.as_ref().is_err_and(|m| m.contains("cannot be read")), "{what}: {r:?}");
                assert_eq!(std::fs::read(&p).ok(), bytes, "{what}");
            }
        }
    }
}

#[test]
fn g_held_mark_without_an_expiry_stays_with_its_open_transfer() {
    let base = Base::new("held-no-expiry", &TWO[..1]);
    let c = base.case("case", &[]);
    c.world.lock().unwrap().node_refuses = true;
    c.next();
    let dir = c.world.lock().unwrap().dir.clone();
    let mut st = c.st();
    let open = st.submitted[0].clone();
    for n in st.notes.iter_mut().filter(|n| n.pending.as_deref() == Some(open.txid.as_str())) {
        n.pending = None;
        n.pending_expiry = None;
        st.held_pending.push((n.nf.clone(), open.txid.clone(), None));
    }
    assert!(!st.held_pending.is_empty());
    st.save(&dir).unwrap();
    c.next();
    let st = c.st();
    assert_eq!(st.submitted[0].state, "submitted");
    let free: Vec<String> = st.spendable().iter().map(|n| n.nf.clone()).collect();
    assert!(open.nfs.iter().all(|n| !free.contains(n)), "a held note of the open transfer {} is spendable", open.txid);
}
