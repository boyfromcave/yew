// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The `yugen_*` RPCs (beta4 Yugen addendum §3.2; names: yewd/yugen/docs/node-interface.md, W-FINAL):
//! answered by the Yugen wallet engine `yewd-yugen` (yew/yewd/yugen), run once per call as a
//! child process against the same backend, with its data in `<netdir>/yugen/`.

use std::path::PathBuf;
use std::sync::OnceLock;

use serde_json::{json, Value};
use yewd_proto::{Request, Response, YugenAddrId, YugenIntent, YugenTransferRequest};

use crate::config::{Config, Network};

pub struct YugenCfg {
    pub bin: PathBuf,
    pub args: Vec<String>,
    /// The command the engine is run under: the `-yugenwrap` launcher, else the built-in
    /// sandbox ([`engine_wrap`]); empty: run directly.
    pub wrap: Vec<String>,
    /// Why the engine cannot run as configured (the built-in sandbox was asked for and cannot
    /// be applied): every run is refused with it, never run unconfined instead.
    pub wrap_error: Option<String>,
    /// `-signer=<socket>`: the signer is someone else's. The engine is then run only under a
    /// `-yugenwrap` launcher (decision record Y-W13 §5.6).
    pub external_signer: bool,
    /// The engine's data directory (`<netdir>/yugen`).
    pub dir: PathBuf,
    /// The façade's record of the one-time move of an earlier yewd's Yugen seed into the
    /// signer (`<netdir>/yugen-migration.json`): beside the engine's directory, never inside.
    pub migration: PathBuf,
    /// The façade's record of queued payments' intents (`<netdir>/yugen-intents.json`):
    /// beside the engine's directory, never inside it.
    pub intents: PathBuf,
    /// What bounds one engine run (`-yugentimeout`).
    pub limits: EngineLimits,
    /// The mailbox host names (`-yugenhosts`): the signer confirms an own address with these.
    pub hosts: Vec<String>,
    /// The façade's list of the account's addresses (`<netdir>/yugen-addresses.json`), outside
    /// the engine's directory: only addresses the signer confirmed (sixth review round, 5).
    pub addresses: PathBuf,
}

static CFG: OnceLock<YugenCfg> = OnceLock::new();
/// The wallet whose signer gives the Yugen account's viewing keys per engine call and signs
/// its transfers (decision record `docs/decisions/2026-11-29-signer-trust-boundary.md`).
static WALLET: OnceLock<std::sync::Arc<crate::wallet::WalletService>> = OnceLock::new();

/// Records the wallet service (called once at start, after it is made).
pub fn set_wallet(w: std::sync::Arc<crate::wallet::WalletService>) {
    let _ = WALLET.set(w);
}

/// Set by `-rescan` (the wallet's rescan covers Yugen): the next engine run scans the chain
/// again from activation first, once.
static RESCAN_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Records how to run the engine (called once at start).
/// The engine's bundler list (decision record yugen-bundler-first) as configured, credentials
/// included (the engine needs them for HTTP basic): given to every engine run in the
/// environment variable [`yewd_bundler_client::BUNDLERS_ENV`], never on its command line
/// (`ps` shows argv to every local user). Unset: none.
static ENGINE_BUNDLERS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The record that [`init`] keeps and [`run_engine_limited`] sets in the engine's environment.
fn a_bundlers(cfg: &Config) -> Option<String> {
    cfg.yugen_bundlers_raw
        .clone()
        .filter(|_| !cfg.yugen_bundlers.is_empty())
}

pub fn init(cfg: &Config) {
    if cfg.wallet_args.rescan {
        RESCAN_ONCE.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let _ = yewd_wallet::admin::YUGEN_SEALED.set(yewd_wallet::admin::YugenSealed {
        pending: migration_pending,
        import_check,
    });
    let exe = std::env::current_exe().unwrap_or_default();
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    let candidates = [
        cfg.yugen_bin.clone(),
        Some(dir.join("yewd-yugen")),
        // yewd/target/<profile>/yewd -> yewd/yugen/target/{release,debug}/yewd-yugen
        dir.parent()
            .and_then(|t| t.parent())
            .map(|y| y.join("yugen/target/release/yewd-yugen")),
        dir.parent()
            .and_then(|t| t.parent())
            .map(|y| y.join("yugen/target/debug/yewd-yugen")),
    ];
    let bin = candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("yewd-yugen"));
    let mut ydir = cfg.datadir.join(cfg.network.subdir()).join("yugen");
    // what the engine connects to: the mailbox hosts and nothing else. The node's calls go
    // through the relay ([`node_call_allowed`]): the engine is given neither the node's
    // address nor its cookie or password.
    let mut tcp = Vec::new();
    if let Some(h) = &cfg.yugen_hosts {
        tcp.extend(
            h.split(',')
                .map(|x| mailbox_dest(x.trim()))
                .filter(|x| !x.is_empty()),
        );
    }
    // and the bundlers (decision record yugen-bundler-first)
    tcp.extend(cfg.yugen_bundlers.iter().map(|b| b.host_port.clone()));
    let _ = yewd_wallet::yugendeposit::BUNDLERS
        .set((cfg.yugen_bundlers.clone(), cfg.yugen_bundler_wait));
    if cfg.yugen_bundlers.is_empty() {
        eprintln!("yewd: no Yugen bundler configured (-yugenbundler): Yugen transfers and deposits go to the node as leaves");
    }
    let mut own_ports: Vec<u16> = cfg.bind.iter().map(|a| a.port()).collect();
    own_ports.push(cfg.backend.port());
    let (wrap, wrap_error) = match mailbox_port_clash(&tcp, &own_ports).map_or_else(
        || engine_wrap(&cfg.yugen_wrap, cfg.yugen_sandbox, &ydir, &bin, &tcp),
        Err,
    ) {
        Ok(w) => (w, None),
        Err(e) => (EngineWrap::default(), Some(e)),
    };
    // under the built-in sandbox the engine is run by the real paths the profile names
    let bin = match &wrap.real {
        Some((d, b)) => {
            ydir = d.clone();
            b.clone()
        }
        None => bin,
    };
    let wrap = wrap.words;
    let mut args = vec![
        format!("-datadir={}", ydir.display()),
        format!("-nodelocal={}", u8::from(cfg.backend.ip().is_loopback())),
        format!(
            "-network={}",
            match cfg.network {
                Network::Main => "main",
                Network::Test => "testnet",
                Network::Regtest => "regtest",
            }
        ),
    ];
    if let Some(h) = &cfg.yugen_hosts {
        args.push(format!("-yugenhosts={h}"));
    }
    if let Some(b) = a_bundlers(cfg) {
        let _ = ENGINE_BUNDLERS.set(b);
        args.push(format!("-yugenbundlerwait={}", cfg.yugen_bundler_wait));
    }
    let _ = CFG.set(YugenCfg {
        bin,
        args,
        wrap,
        wrap_error,
        external_signer: cfg.signer.is_some(),
        intents: cfg
            .datadir
            .join(cfg.network.subdir())
            .join("yugen-intents.json"),
        migration: cfg
            .datadir
            .join(cfg.network.subdir())
            .join("yugen-migration.json"),
        dir: ydir,
        hosts: tcp.clone(),
        addresses: cfg
            .datadir
            .join(cfg.network.subdir())
            .join("yugen-addresses.json"),
        limits: EngineLimits {
            timeout: std::time::Duration::from_secs(cfg.yugen_timeout),
            own_session: {
                let env = std::env::var(ENGINE_IN_GROUP_ENV).ok();
                let own = engine_own_session(
                    matches!(cfg.network, crate::config::Network::Regtest),
                    env.as_deref(),
                );
                if env.is_some() && own {
                    eprintln!(
                        "yewd: {ENGINE_IN_GROUP_ENV} is for regtest only: the Yugen engine leads its own session"
                    );
                } else if !own {
                    eprintln!(
                        "yewd: regtest, {ENGINE_IN_GROUP_ENV}=1: the Yugen engine stays in yewd's process group"
                    );
                }
                own
            },
            ..EngineLimits::default()
        },
    });
    // what an earlier yewd left is recorded now, before this process has run an engine
    if let Some(c) = CFG.get() {
        if let Err(e) = migration_load(&c.dir, &c.migration) {
            eprintln!("yewd: the Yugen migration record: {e}");
        }
        // an engine process an earlier yewd left ends now, not at the first run (fifth
        // review round, F)
        let left = strays::sweep(&strays::real(&c.bin));
        if !left.is_empty() {
            eprintln!(
                "yewd: WARNING: a process of the Yugen engine that no run owns could not be \
                 stopped (pid {left:?}); no engine starts while one is left"
            );
        }
    }
}

/// The engine's data directory (`<netdir>/yugen`), once configured.
pub fn engine_dir() -> Option<PathBuf> {
    CFG.get().map(|c| c.dir.clone())
}

/// The wallet service whose signer the engine's keys come from, once recorded.
pub fn wallet_service() -> Option<std::sync::Arc<crate::wallet::WalletService>> {
    WALLET.get().cloned()
}

/// True when the signer answers Yugen requests now (unlocked, or not encrypted).
pub async fn unlocked() -> bool {
    match WALLET.get() {
        Some(w) => w.yugen_unlocked().await,
        None => false,
    }
}

/// True while an engine call is running (a read then uses the state file as it stands, as
/// ycashd's `State` does with its try-lock).
pub fn engine_busy() -> bool {
    ENGINE_LOCK.try_lock().is_err()
}

pub fn is_yugen(method: &str) -> bool {
    method.starts_with("yugen_")
}

/// One engine run at a time: the scheduler's sync and the user's calls share `wallet.json`. A
/// std mutex taken inside the blocking task, which owns the child: a caller's future that is
/// dropped (cancelled) leaves the task running, so the lock is released only when the child has
/// exited (never while it still writes `wallet.json`).
static ENGINE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held (write) while a descriptor that carries a secret exists without close-on-exec, and
/// (read) by every other process spawn of yewd (`spawn_guarded`), so no other child can inherit
/// it. macOS has no pipe2(O_CLOEXEC).
pub static SPAWN_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// `cmd.spawn()` under the read side of `SPAWN_LOCK`; the child is recorded as one yewd
/// started (a stray sweep, which holds the lock for writing, leaves its tree alone).
pub fn spawn_guarded(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    let _g = SPAWN_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let child = cmd.spawn()?;
    strays::spawned(child.id());
    Ok(child)
}

/// Linux: makes yewd a child subreaper, so an orphan of the engine is adopted by yewd and a
/// stray sweep finds it among yewd's own descendants whatever its program (fifth review
/// round, F; [`strays::become_subreaper`]). Called once by the yewd program at its start,
/// before it starts any process; elsewhere a no-op. True when it took effect.
pub fn become_subreaper() -> bool {
    strays::become_subreaper()
}

/// What one engine run may have signed (decision record Y-W13 §5.1). The engine states a
/// transfer by its parts; **the façade** states what the user asked for, and the signer checks
/// the one against the other. An engine compromised alone therefore cannot name a recipient.
pub enum Ctx {
    /// A read (addresses, balances, the chain scan): a signing request is refused.
    Read,
    /// The RPC being served asked for exactly this payment or withdrawal: one signature, for
    /// a transfer the signer finds to be this one.
    Intent(YugenIntent),
    /// The scheduled sync: it sends the queued payments, each under the intent the façade
    /// recorded when the user asked for it ([`intents_put`]), once.
    Queue,
}

/// Runs `yewd-yugen <method> <params>` as a read ([`Ctx::Read`]).
pub async fn engine(method: &str, params: Value) -> Result<Value, (i64, String)> {
    engine_as(method, params, Ctx::Read).await
}

/// A payment of `zat` to the Yugen address `to` as the user typed it, with `memo` (empty for
/// none): the engine builds it, the signer signs it against exactly this intent.
pub async fn send(to: &str, zat: u64, memo: &str, opts: PayOpts) -> Result<Value, (i64, String)> {
    let mut a = vec![json!(to), json!(coins_str(zat))];
    if !memo.is_empty() {
        a.push(json!(memo));
    }
    let intent = YugenIntent::Send {
        to: to.to_string(),
        amount_zat: zat,
        memo: memo.to_string(),
    };
    engine_as_opts("send", Value::Array(a), Ctx::Intent(intent), opts).await
}

/// A withdrawal of `zat` to the transparent address `to` as the user typed it.
pub async fn withdraw(to: &str, zat: u64, opts: PayOpts) -> Result<Value, (i64, String)> {
    let intent = YugenIntent::Withdraw {
        to: to.to_string(),
        amount_zat: zat,
    };
    engine_as_opts(
        "withdraw",
        json!([to, coins_str(zat)]),
        Ctx::Intent(intent),
        opts,
    )
    .await
}

/// Runs `yewd-yugen <method> <params>`; `Err((code, message))` on failure. The engine holds no
/// seed and no signing key (decision record Y-W13 §5.1): the signer answers the account's
/// viewing keys for this call only (refused with -13 while the wallet is locked), which reach
/// the engine as one JSON line on an inherited pipe (fd 3, `-keysfd=3`): never argv, env or a
/// file. Its line to the signer is a socket pair (fd 4, `-relayfd=4`) this function serves
/// while the child runs ([`Relay`]): the engine never holds the signer's socket.
pub async fn engine_as(method: &str, params: Value, ctx: Ctx) -> Result<Value, (i64, String)> {
    engine_as_opts(method, params, ctx, PayOpts::default()).await
}

/// Text of the engine's own, shown to a user: marked as such (seventh round, A6). Nothing
/// in it is checked by yewd; what yewd knows of a payment is `yugen_listsigned`'s.
pub fn engine_says(text: &str) -> String {
    format!("engine output (not verified by yewd): {text}")
}

/// What one engine run came to.
enum Ran {
    /// No signature of the call's own was handed out: the engine's output is the answer.
    Plain(EngineOutput),
    /// The call's signature was handed out: its log entry after the run, read against the
    /// node, and the façade's refusal if the node does not show it ([`signed_refusal`]);
    /// the engine's output is kept for the log only.
    Signed(Box<SignedRec>, Option<EngineOutput>, Option<String>),
}

/// [`engine_as`] with a payment's options ([`PayOpts`]).
async fn engine_as_opts(
    method: &str,
    params: Value,
    ctx: Ctx,
    opts: PayOpts,
) -> Result<Value, (i64, String)> {
    let c = CFG
        .get()
        .ok_or((-1, "yugen engine not configured".to_string()))?;
    let w = WALLET
        .get()
        .ok_or((-1, "yugen engine: no wallet".to_string()))?
        .clone();
    if let Some(e) = &c.wrap_error {
        return Err((-1, format!("Yugen is off: {e}")));
    }
    unconfined_refusal(c.external_signer, &c.wrap)?;
    if let Err(e) = w.yugen_ready().await {
        if e.code == -13 {
            if let Some(m) = legacy_plain_warning(&c.dir) {
                if !LEGACY_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    eprintln!("{m}");
                }
            }
        }
        return Err((e.code, e.message));
    }
    let (bin, mut args, dir) = (c.bin.clone(), c.args.clone(), c.dir.clone());
    let engine_bin = bin.clone();
    args.push("-keysfd=3".into());
    args.push("-relayfd=4".into());
    let rescan = RESCAN_ONCE.swap(false, std::sync::atomic::Ordering::SeqCst);
    if rescan {
        args.push("-rescan=1".into());
    }
    let (method, params) = (method.to_string(), params.to_string());
    // a payment call: its answer is the façade's own, signature or not ([`signed_answer`])
    let payment = matches!(ctx, Ctx::Intent(_));
    let handle = tokio::runtime::Handle::current();
    let (w1, w2, w3, h1, h2) = (
        w.clone(),
        w.clone(),
        w.clone(),
        handle.clone(),
        handle.clone(),
    );
    let signer = move |r: Request| handle.block_on(w.yugen_relay(r));
    let (intents, marker) = (c.intents.clone(), c.migration.clone());
    // queued payments are recorded and signed only for an engine that runs confined
    let confined = !c.wrap.is_empty();
    // set once the engine has been started (with -rescan it then rescans at once): a failure
    // after that does not ask for the rescan again (fifth review round, G: a rescan that ran
    // past the time limit would otherwise start from activation at every call)
    let spawned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawned_in = spawned.clone();
    let out =
        tokio::task::spawn_blocking(move || -> Result<(Ran, Option<String>), (i64, String)> {
            // Lock order (finding D): the engine lock first, the wallet's mutex inside it (the
            // relay, the migration and the key request below take it per signer request). Nothing
            // that holds the wallet's mutex waits for the engine lock.
            let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // a seed an earlier yewd left moves into the signer first (once; §5.2)
            migrate_in(&dir, &marker, &|a| {
                h1.block_on(w1.yugen_adopt(a)).map_err(|e| e.message)
            })
            .map_err(|e| (-4, format!("Yugen account: {e}")))?;
            let keys = h2
                .block_on(w2.yugen_view_keys())
                .map_err(|e| (e.code, e.message))?;
            let mut line = zeroize::Zeroizing::new(
                serde_json::to_vec(&keys)
                    .map_err(|e| (-1, format!("the Yugen key bundle: {e}")))?,
            );
            line.push(b'\n');
            drop(keys);
            // seventh review round, A2, A3: no payment twice. The node decides what was
            // sent, the signer's reading of the address what "the same recipient" is; inside
            // the engine lock, so no other call signs between the check and the signature.
            let nodeq = |m: &str, p: Value| h2.block_on(crate::yugen_account::node(m, p)).ok();
            let log = signed_log_path(&intents);
            let mut plan = PayPlan::default();
            if let Ctx::Intent(i) = &ctx {
                let tip = nodeq("getblockcount", json!([]))
                    .and_then(|h| h.as_u64())
                    .and_then(|h| u32::try_from(h).ok())
                    .ok_or((-28, "Yugen: the node's tip cannot be read".to_string()))?;
                let canon = |t: &str| h2.block_on(w2.yugen_recipient_key(t));
                plan = pay_check(&log, &intents, i, &opts, tip, &nodeq, &canon)
                    .map_err(|e| (-4, format!("Yugen: {e}")))?;
                if let Some(w) = &plan.warning {
                    eprintln!("yewd: {w}");
                }
            }
            let warning = plan.warning.clone();
            // the engine is told which notes a replacement spends; the signer enforces it
            if !plan.must_spend.is_empty() {
                args.push(format!("-mustspend={}", plan.must_spend.join(",")));
            }
            args.push(method);
            args.push(params);
            // a payment the engine queues is recorded with the intent of this call
            let asked = match &ctx {
                Ctx::Intent(i @ YugenIntent::Send { .. }) => Some(i.clone()),
                _ => None,
            };
            // the scheduled sync's signatures are followed by the queued payments' record
            let direct = matches!(ctx, Ctx::Intent(_));
            let (h3, h4) = (h2.clone(), h2.clone());
            let mut relay = Relay::new(ctx, intents.clone())
                .with_node(Box::new(move |m, p| {
                    h3.block_on(crate::yugen_account::node_relayed(m, p))
                }))
                .with_canon(Box::new(move |t| h4.block_on(w3.yugen_recipient_key(t))))
                .with_plan(plan);
            let wrap = CFG.get().map(|c| c.wrap.as_slice()).unwrap_or(&[]);
            relay = relay.confined(confined);
            let (bin, args) = command_line(wrap, &bin, std::mem::take(&mut args));
            let limits = CFG.get().map(|c| c.limits).unwrap_or_default();
            // the run's own temporary directory, inside the engine's (all it may write under a
            // sandbox), removed with whatever the run left in it
            let tmp = RunTmp::new(&dir)
                .map_err(|e| (-1, format!("the engine's temporary directory: {e}")))?;
            let real = strays::real(&engine_bin);
            ENGINE_STARTED.with(|c| c.set(false));
            let out =
                run_engine_limited(&bin, &args, &line, limits, Some(&tmp.0), Some(&real), |l| {
                    relay.answer(l, &signer)
                });
            // set only once the process was started (sixth review round, 10)
            if ENGINE_STARTED.with(|c| c.get()) {
                spawned_in.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            // still under the engine lock: the scheduled sync cannot run before the record exists
            let tip = nodeq("getblockcount", json!([]))
                .and_then(|h| h.as_u64())
                .and_then(|h| u32::try_from(h).ok());
            let after = |out: &EngineOutput| {
                intents_after_run(
                    confined,
                    &intents,
                    asked.clone().filter(|_| relay.unused()),
                    &out.stdout,
                    tip,
                    &nodeq,
                )
            };
            // Seventh round, A1: once the call's signature was handed out, the answer is the
            // façade's own reading of its log entry against its node, whatever the engine
            // reported and however the run ended.
            if let Some(id) = relay.signed_entry().filter(|_| direct) {
                let out = out.ok();
                if let Some(o) = &out {
                    if let Err(e) = after(o) {
                        eprintln!("yewd: {e}");
                    }
                    // a bundler took it (the engine's submit_route): sent, though the node's
                    // mempool never shows it (decision record yugen-bundler-first)
                    if let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) {
                        if let (Some("bundler"), Some(b), Some(t)) = (
                            v["submit_route"].as_str(),
                            v["bundler"].as_str(),
                            v["txid"].as_str(),
                        ) {
                            let (b, t) = (b.to_string(), t.to_string());
                            let marked = signed_log_update(&log, |l| {
                                let hit = l.iter_mut().find(|r| r.id == id && r.state == "signed");
                                Ok(match hit {
                                    Some(r) => {
                                        r.bundler = Some(b);
                                        r.sent.get_or_insert(t);
                                        ((), true)
                                    }
                                    None => ((), false),
                                })
                            });
                            if let Err(e) = marked {
                                eprintln!("yewd: {e}");
                            }
                        }
                    }
                }
                // the reading the answer is made from; without a tip, the log as it is
                let all = match tip {
                    Some(t) => signed_log_refresh(&log, t, &nodeq),
                    None => signed_log_all(&log),
                }
                .map_err(|e| (-4, format!("Yugen: {e}")))?;
                let entry = all.iter().find(|r| r.id == id).cloned().ok_or((
                    -4,
                    "Yugen: the signature log lost this payment's entry".to_string(),
                ))?;
                let refusal = signed_refusal(&entry, &all, tip);
                return Ok((Ran::Signed(Box::new(entry), out, refusal), warning));
            }
            let out = out.map_err(|e| (-1, format!("cannot run the Yugen engine: {e}")))?;
            after(&out).map_err(|e| (-1, e))?;
            Ok((Ran::Plain(out), warning))
        })
        .await
        .map_err(|e| (-1, e.to_string()))
        .and_then(|r| r)
        .inspect_err(|_| {
            // a run that did not get as far as the engine keeps the rescan for the next one
            if rescan_rearm(rescan, spawned.load(std::sync::atomic::Ordering::SeqCst)) {
                RESCAN_ONCE.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
    let (ran, warning) = out?;
    signed_answer(ran, warning, payment)
}

/// The values of `route` a payment's answer passes on from the engine (how the recipient
/// was paid: its payment request or its static address); anything else is dropped.
const ROUTES: [&str; 2] = ["request", "static"];

/// The refusal of a payment call that ended without a signature and without an error of the
/// engine's (eighth review round, 3).
const NOTHING_SIGNED: &str =
    "Yugen: nothing was signed: not paid (the engine answered a payment call \
     without asking for its signature; its answer is not passed on)";

/// The answer of a run (seventh round, A1, A6; eighth, 3). **A call whose signature was
/// handed out** is answered from the façade's log entry alone: mined, or in its node's
/// mempool now, is the success, with the node's txid; anything else is the façade's refusal
/// ([`signed_refusal`]), whatever the engine reported (its text goes to yewd's log only).
/// Of the engine's answer a success carries `route` when it is one of [`ROUTES`], and
/// nothing else: no txid, script, warning or other key of the engine's.
///
/// **A payment call without a signature** (`payment`) paid nothing. It is answered with the
/// engine's error, marked as the engine's ([`engine_says`]), or, for a payment the engine
/// queued and yewd recorded, with exactly `{status: "pending", id, message}`, the message
/// yewd's own; any other answer (a "success" with a txid of the engine's making) is
/// refused: "nothing was signed: not paid".
///
/// **Any other call** is answered with the engine's output ([`engine_read`] marks what a
/// read passes on to the user).
fn signed_answer(ran: Ran, warning: Option<String>, payment: bool) -> Result<Value, (i64, String)> {
    let parse = |out: &EngineOutput| -> Result<Value, String> {
        serde_json::from_slice(&out.stdout)
            .map_err(|_| String::from_utf8_lossy(&out.stderr).into_owned())
    };
    match ran {
        Ran::Signed(entry, out, refusal) => {
            let engine = out.as_ref().map(parse);
            if let Some(mut m) = refusal {
                let said = match &engine {
                    Some(Ok(v)) => v.to_string(),
                    Some(Err(e)) => e.clone(),
                    None => "the run failed".into(),
                };
                eprintln!(
                    "yewd: a signed Yugen payment is not shown by the node (anchor {}); the engine said: {}",
                    entry.anchor,
                    short_text(&said)
                );
                if let Some(w) = warning {
                    m = format!("{m}. ({w})");
                }
                return Err((-4, m));
            }
            // the façade's own facts
            let mut v = json!({
                "txid": entry.sent,
                "anchor": entry.anchor,
                "expiry": entry.anchor.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW),
                "fee": coins_str(yewd_proto::YUGEN_LEAF_FEE_ZAT as u64),
            });
            if let Some(Ok(e)) = &engine {
                if let Some(r) = e["route"].as_str().filter(|r| ROUTES.contains(r)) {
                    v["route"] = json!(r);
                }
            }
            if let Some(b) = &entry.bundler {
                v["submit_route"] = json!("bundler");
                v["bundler"] = json!(b);
            }
            if let Some(w) = warning {
                v["warning"] = json!(w);
            }
            Ok(v)
        }
        Ran::Plain(out) if payment => {
            let v = parse(&out).map_err(|e| (-1, engine_says(&e)))?;
            if let Some(Value::String(e)) = v.get("error") {
                return Err((-4, engine_says(e)));
            }
            // a queued payment: `intents_after_run` has recorded it under this id (or the
            // run was refused there), and the record is all that is ever signed
            match queued_id(&out.stdout) {
                Some(id) if out.status.success() => Ok(json!({
                    "status": "pending",
                    "id": id,
                    "message": format!(
                        "queued as payment {id}: signed from yewd's record and sent at a scheduled sync, \
                         once its address is resolved and no earlier payment is undecided; \
                         yugen_listqueued shows it, yugen_cancelqueued {id} removes it"
                    ),
                })),
                _ => {
                    eprintln!(
                        "yewd: the engine answered a payment call without a signature: {}",
                        short_text(&v.to_string())
                    );
                    Err((-4, NOTHING_SIGNED.to_string()))
                }
            }
        }
        Ran::Plain(out) => {
            let v = parse(&out).map_err(|e| (-1, engine_says(&e)))?;
            match v.get("error") {
                Some(Value::String(e)) if !out.status.success() => Err((-4, engine_says(e))),
                _ => Ok(v),
            }
        }
    }
}

/// Whether a failed run asks for `-rescan` again: only when it was asked for and the engine
/// was never started (once started it has rescanned; fifth review round, G).
fn rescan_rearm(rescan: bool, spawned: bool) -> bool {
    rescan && !spawned
}

/// The sandbox profile yewd applies itself (decision record Y-W13 §5.6, C6): the file the
/// isolation guide ships, compiled in, so the two cannot differ.
pub const SANDBOX_PROFILE: &str = include_str!("../../docs/isolation/yewd-yugen.sb");

/// The macOS sandbox launcher.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The most TCP destinations the built-in profile has parameters for.
const SANDBOX_TCP_MAX: usize = 4;

/// How the engine is run ([`engine_wrap`]).
#[derive(Debug, Default, PartialEq)]
pub struct EngineWrap {
    /// The command the engine's command line is appended to; empty: run directly.
    pub words: Vec<String>,
    /// Under the built-in sandbox: the real paths (no symbolic link) of the engine's
    /// directory and binary, the only forms the profile's rules match; the engine is run by
    /// them.
    pub real: Option<(PathBuf, PathBuf)>,
}

/// A mailbox host as the TCP destination the sandbox filters on: `https://host[:port]` is
/// `host:443` by default, `http://host[:port]` `host:80`, a bare `host:port` itself (the engine,
/// `yewd-yugen`'s `node::Endpoint`, takes the same three forms; a trailing `/` is dropped). A
/// malformed name is passed on as it is, to be refused by [`sandbox_tcp`] or the engine.
pub fn mailbox_dest(h: &str) -> String {
    let lower = h.to_ascii_lowercase();
    let (rest, port) = if lower.starts_with("https://") {
        (&h[8..], "443")
    } else if lower.starts_with("http://") {
        (&h[7..], "80")
    } else {
        return h.to_string();
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let has_port = match rest.rsplit_once(':') {
        Some((host, _)) => !rest.starts_with('[') || host.ends_with(']'),
        None => false,
    };
    if has_port {
        rest.to_string()
    } else {
        format!("{rest}:{port}")
    }
}

/// A mailbox host on the port yewd listens on or the node's (fifth review round, J): the
/// sandbox filters TCP by port, so such a host would open the engine a line to yewd's RPC or
/// to the node itself. Refused (Yugen is off with the reason).
pub fn mailbox_port_clash(dests: &[String], own: &[u16]) -> Option<String> {
    dests.iter().find_map(|d| {
        let port: u16 = d.rsplit_once(':')?.1.parse().ok()?;
        own.contains(&port).then(|| {
            format!(
                "-yugenhosts or -yugenbundler names {d}, on the port of yewd's RPC or of its node: refused (the engine \
                 would reach them); give the mailbox hosts their own ports"
            )
        })
    })
}

/// The built-in profile's TCP rules for the destinations `dests` (`host:port` each): one
/// `localhost:<port>` or `*:<port>` a destination (the profile language filters by port, and
/// by host only for this machine), and whether a name must be resolved.
pub fn sandbox_tcp(dests: &[String]) -> Result<(Vec<String>, bool), String> {
    let (mut rules, mut dns) = (Vec::new(), false);
    for d in dests {
        let (host, port) = d
            .rsplit_once(':')
            .ok_or(format!("the built-in sandbox: {d}: host:port"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| format!("the built-in sandbox: {d}: the port"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let local = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.is_loopback(),
            Err(_) => {
                dns = true;
                host.eq_ignore_ascii_case("localhost")
            }
        };
        let rule = format!("{}:{port}", if local { "localhost" } else { "*" });
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    if rules.len() > SANDBOX_TCP_MAX {
        return Err(format!(
            "the built-in sandbox has rules for {SANDBOX_TCP_MAX} TCP destinations, {} were named",
            rules.len()
        ));
    }
    Ok((rules, dns))
}

/// The path the kernel gives the file or directory `p` once it is open: no symbolic link,
/// and on macOS no firmlink prefix either (`F_GETPATH`). The sandbox's rules are matched
/// against this form.
fn kernel_path(p: &std::path::Path) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStringExt;
        let f = std::fs::File::open(p)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes, NUL-ended, into the buffer.
        if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(n);
        Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
    }
    #[cfg(not(target_os = "macos"))]
    p.canonicalize()
}

/// The command the engine runs under (decision record Y-W13 §5.6, C6): the operator's
/// `-yugenwrap` launcher when one is given; else, when the built-in sandbox is on (`sandbox`,
/// `None` = the platform's default: on for macOS, off elsewhere), `sandbox-exec` with
/// [`SANDBOX_PROFILE`], an allow-list: the engine's directory `dir`, the engine binary `bin`
/// and the TCP destinations `tcp` (`host:port`), nothing else of the machine. Else nothing.
/// `Err` when the built-in sandbox is asked for and cannot be applied: the engine is then not
/// run at all (yewd never falls back to running it unconfined).
///
/// The profile names real paths, found here as the kernel names the open file
/// ([`kernel_path`]): a data directory behind a symbolic link or a firmlink
/// (`/System/Volumes/Data/...`, which `realpath` leaves in place and the sandbox does not
/// match), on another volume, outside the user's home or with spaces in its name is the
/// directory the sandbox sees. The user's home
/// is no parameter (nothing under it is allowed unless it is the engine's directory or
/// binary), so `HOME` unset, wrong or `/` changes nothing.
pub fn engine_wrap(
    launcher: &[String],
    sandbox: Option<bool>,
    dir: &std::path::Path,
    bin: &std::path::Path,
    tcp: &[String],
) -> Result<EngineWrap, String> {
    if !launcher.is_empty() {
        return Ok(EngineWrap {
            words: launcher.to_vec(),
            real: None,
        });
    }
    if !sandbox.unwrap_or(cfg!(target_os = "macos")) {
        return Ok(EngineWrap::default());
    }
    if !cfg!(target_os = "macos") {
        return Err(
            "yewd has no built-in sandbox on this platform: give a launcher with -yugenwrap=<command> \
             (yewd/docs/isolation/), or -yugensandbox=0"
                .into(),
        );
    }
    if !std::path::Path::new(SANDBOX_EXEC).is_file() {
        return Err(format!(
            "the built-in sandbox needs {SANDBOX_EXEC}, which is missing; -yugensandbox=0 runs the engine without it"
        ));
    }
    let real = |p: &std::path::Path| {
        kernel_path(p).map_err(|e| format!("the built-in sandbox: {}: {e}", p.display()))
    };
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("the built-in sandbox: {}: {e}", dir.display()))?;
    }
    let (d, b) = (real(dir)?, real(bin)?);
    if !b.is_file() {
        return Err(format!(
            "the built-in sandbox: {} is not a file",
            b.display()
        ));
    }
    // the engine's directory is all the engine may write: its own binary is not inside it
    if b.starts_with(&d) {
        return Err(format!(
            "the built-in sandbox: the engine binary {} is inside the engine's directory {}",
            b.display(),
            d.display()
        ));
    }
    let (rules, dns) = sandbox_tcp(tcp)?;
    let mut words = vec![
        SANDBOX_EXEC.to_string(),
        "-D".into(),
        format!("DATADIR={}", d.display()),
        "-D".into(),
        format!("ENGINE={}", b.display()),
    ];
    for (i, r) in rules.iter().enumerate() {
        words.push("-D".into());
        words.push(format!("TCP{i}={r}"));
    }
    if dns {
        words.push("-D".into());
        words.push("DNS=1".into());
    }
    words.push("-p".into());
    words.push(SANDBOX_PROFILE.to_string());
    Ok(EngineWrap {
        words,
        real: Some((d, b)),
    })
}

/// With `-signer=<socket>` (the isolated install) the engine runs under a `-yugenwrap`
/// launcher or not at all (decision record Y-W13 §5.6): the engine runs as this process's
/// user, and only a launcher that confines it keeps it from that user's files (the façade's
/// records among them) and from waiting for a restart to ask the signer for the channel
/// first. yewd cannot check what the launcher does; it refuses to run without one.
fn unconfined_refusal(external_signer: bool, wrap: &[String]) -> Result<(), (i64, String)> {
    if external_signer && wrap.is_empty() {
        return Err((
            -1,
            "Yugen is off: with -signer=<socket> the Yugen engine runs only under a sandbox launcher; \
             start yewd with -yugenwrap=<launcher> (yewd/docs/isolation/README.md, step 6)"
                .into(),
        ));
    }
    Ok(())
}

/// The engine's command line under `-yugenwrap=<command>` (decision record Y-W13 §5.4): the
/// wrapper's words, then the engine binary and its arguments. The wrapper is a sandbox
/// launcher that execs its arguments in place and keeps the inherited descriptors 3 (the
/// viewing keys) and 4 (the relay) open: `bwrap`, `sandbox-exec`, `setpriv`, a script ending
/// in `exec "$@"`. Without a wrapper: the engine itself.
fn command_line(
    wrap: &[String],
    bin: &std::path::Path,
    args: Vec<String>,
) -> (PathBuf, Vec<String>) {
    match wrap.split_first() {
        None => (bin.to_path_buf(), args),
        Some((program, rest)) => {
            let mut all = rest.to_vec();
            all.push(bin.display().to_string());
            all.extend(args);
            (PathBuf::from(program), all)
        }
    }
}

/// What one engine run left: its exit status, standard output and standard error.
pub type EngineOutput = std::process::Output;

/// The façade's record after an engine run (finding C), under the engine lock:
///
/// - the records of payments the engine's answer lists (`pending_sends`, the sync's answer) as
///   anything but `waiting` (sent, invalid), or no longer lists, are removed: a payment that
///   is over leaves no intent behind to be signed later;
/// - a payment this run queued (`status: pending`) is recorded with `asked`, the intent of
///   the call, **only when that intent is still unused**: a run that was given the call's
///   signature and also reports a queued payment gets no second payment out of one request.
///   An id that already has a record is refused, never overwritten.
///
/// **Only for a confined engine** (`confined`: the built-in sandbox or a launcher; second
/// review round, item 3). The record is a file of the façade's user. An engine that runs
/// unconfined is that user: it could write an entry and have it signed at the next sync, in
/// an encrypted wallet too, and no key the façade or the signer could authenticate the file
/// with stops it replaying an entry it has read. So without a sandbox a payment that would be
/// queued is refused and told to the caller, and nothing queued is ever signed.
fn intents_after_run(
    confined: bool,
    p: &std::path::Path,
    asked: Option<YugenIntent>,
    stdout: &[u8],
    tip: Option<u32>,
    node: &dyn Fn(&str, Value) -> Option<Value>,
) -> Result<(), String> {
    let v: Value = serde_json::from_slice(stdout).unwrap_or(Value::Null);
    let list = v.get("pending_sends").and_then(Value::as_array);
    if list.is_some() || tip.is_some() {
        let mut m = intents_load(p)?;
        let before = serde_json::to_string(&m).unwrap_or_default();
        let engine: std::collections::BTreeMap<String, &Value> = list
            .map(|l| {
                l.iter()
                    .filter_map(|x| Some((x["id"].as_u64()?.to_string(), x)))
                    .collect()
            })
            .unwrap_or_default();
        // A record still `signing` after the run is one whose outcome was never written: yewd
        // stopped half way, or the write after the signature failed. A signature is handed to
        // the engine only after its record says `signed` (sixth review round, 1), so this one
        // never was: it was not paid, and it is never signed again. The engine's report does
        // not change that.
        for (id, r) in m.iter_mut().filter(|(_, r)| r.state == "signing") {
            r.state = "interrupted".into();
            r.error = Some(
                "yewd stopped (or could not record the signature) while this payment was being signed: its \
                 signature was never handed to the engine, so it was not paid; it is not signed again"
                    .into(),
            );
            eprintln!("yewd: queued Yugen payment {id} was interrupted while being signed");
        }
        for (id, r) in m.iter_mut().filter(|(_, r)| following(r, tip)) {
            if r.state != "waiting" {
                // sixth review round, 3: a signed record is decided on the façade's own node by
                // its nullifiers and the digest of its bytes, never on the engine's word
                if r.nfs.is_empty() {
                    r.state = "unknown".into();
                    r.error = Some(
                        "signed by an earlier yewd that kept no record of its transfer: whether it was paid \
                         is not known; check with the recipient"
                            .into(),
                    );
                    eprintln!(
                        "yewd: queued Yugen payment {id}: outcome unknown (no transfer on record)"
                    );
                } else if let Some(t) = tip {
                    node_decides(r, t, node);
                }
                continue;
            }
            if let Some(t) = tip {
                if r.queued == 0 {
                    r.queued = t;
                } else if t >= r.queued.saturating_add(INTENT_EXPIRY_BLOCKS) {
                    r.state = "expired".into();
                    r.error = Some(format!(
                        "not sent within {INTENT_EXPIRY_BLOCKS} blocks of {}: dropped, it will not be sent",
                        r.queued
                    ));
                    eprintln!(
                        "yewd: queued Yugen payment {id} expired: {}",
                        r.error.as_deref().unwrap_or("")
                    );
                    continue;
                }
            }
            if list.is_none() {
                continue;
            }
            match engine.get(id).map(|x| x["state"].as_str().unwrap_or("")) {
                Some("waiting") => {}
                Some("failed" | "invalid-record") => {
                    r.state = "failed".into();
                    // the engine's own text: shown as such
                    r.error = Some(engine_says(
                        engine[id]["error"].as_str().unwrap_or("no reason given"),
                    ));
                    eprintln!(
                        "yewd: queued Yugen payment {id} failed: {}",
                        r.error.as_deref().unwrap_or("")
                    );
                }
                // fifth review round, C: a payment the façade never signed cannot have been
                // sent; the engine's word for it is not taken
                Some("sent" | "submitted" | "mined") => {
                    eprintln!(
                        "yewd: the engine reports queued Yugen payment {id} as sent, but it was never signed: ignored"
                    );
                }
                _ => {
                    r.state = "dropped".into();
                    r.error =
                        Some("the engine no longer lists this payment: it will not be sent".into());
                    eprintln!("yewd: queued Yugen payment {id} dropped by the engine");
                }
            }
        }
        intents_prune(&mut m, tip);
        if serde_json::to_string(&m).unwrap_or_default() != before {
            intents_save(p, &m)?;
        }
    }
    match (queued_id(stdout), asked) {
        (Some(id), _) if !confined => Err(format!(
            "Yugen: this payment waits for the mailbox hosts (queued payment {id}) and would be signed at a later \
             scheduled sync from yewd's record of it; yewd keeps that record only when the engine runs confined \
             (the built-in sandbox on macOS, -yugenwrap=<launcher> elsewhere: yewd/docs/isolation/README.md). \
             It is NOT recorded and will NOT be sent. Pay the recipient's full address, or start yewd with a launcher"
        )),
        (Some(id), Some(intent)) => intents_put(p, id, &intent, tip.unwrap_or(0)).map_err(|e| {
            format!("Yugen: payment {id} was queued, but its record could not be written ({e}): it will not be sent")
        }),
        (Some(id), None) => Err(format!(
            "Yugen: the engine reports a queued payment {id} for a call that asked for none, or whose one signature was already given: it is not recorded and will not be sent"
        )),
        (None, _) => Ok(()),
    }
}

/// The most queued payments on record at once.
const INTENTS_MAX: usize = 256;

/// The id of the payment an engine's answer says it queued (`status: pending`), if any.
fn queued_id(stdout: &[u8]) -> Option<u32> {
    let v: Value = serde_json::from_slice(stdout).ok()?;
    (v["status"].as_str() == Some("pending"))
        .then(|| v["id"].as_u64().and_then(|i| u32::try_from(i).ok()))
        .flatten()
}

/// The façade's own record of queued payments (decision record Y-W13 §5.1): what the user
/// asked for, by the id the engine gave the payment. It is kept **outside the engine's
/// directory** (`<netdir>/yugen-intents.json`, 0600), so an engine confined to its own
/// directory cannot write an intent; the scheduled sync's signing request for payment `id` is
/// answered from this record only.
///
/// Each record keeps the tip height when it was queued and its state (third review round,
/// item 5): `waiting`, `signing` (taken out for its one signature), then `signed`, `failed`
/// (the signer refused it, or the engine reports it failed), `expired` (not sent within
/// [`INTENT_EXPIRY_BLOCKS`]) or `dropped` (the engine no longer lists it). A finished record
/// stays for `yugen_listqueued` (the most recent [`INTENTS_DONE_KEPT`]); it is never signed.
type Intents = std::collections::BTreeMap<String, IntentRec>;

/// One queued payment on the façade's record.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IntentRec {
    pub intent: YugenIntent,
    /// The tip height when it was queued (0: an earlier yewd's record, dated at the next run).
    #[serde(default)]
    pub queued: u32,
    #[serde(default = "waiting_state")]
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
    /// The transfer that pays it, once the engine reports one.
    #[serde(default)]
    pub txid: Option<String>,
    /// Signatures asked for and refused for a reason that can pass (a locked wallet, the
    /// signer out of reach): after [`INTENT_SIGN_TRIES`] the payment fails for good.
    #[serde(default)]
    pub tries: u32,
    /// The signed transfer's nullifiers (hex) and anchor height, as the signer answered them
    /// (fifth review round, C): the façade follows the transfer on its own node by them.
    #[serde(default)]
    pub nfs: Vec<String>,
    #[serde(default)]
    pub anchor: Option<u32>,
    /// The height its transfer was mined at, by the façade's node.
    #[serde(default)]
    pub height: Option<u32>,
    /// SHA-256 of the signed transfer's bytes (hex; sixth review round, 3): the record is
    /// `mined` only when the transfer the node mined at its nullifier has these bytes.
    #[serde(default)]
    pub digest: Option<String>,
}

/// Refusals that can pass before a queued payment fails for good.
pub const INTENT_SIGN_TRIES: u32 = 3;

fn waiting_state() -> String {
    "waiting".into()
}

/// A queued payment not sent within this many blocks (about a day at 75 s) is dropped and
/// reported, never signed after that.
pub const INTENT_EXPIRY_BLOCKS: u32 = 1152;

/// Finished records kept for the listing.
const INTENTS_DONE_KEPT: usize = 64;

/// The file's records: this version's, or an earlier yewd's bare intents.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum IntentOnDisk {
    Rec(IntentRec),
    Bare(YugenIntent),
}

fn intents_load(p: &std::path::Path) -> Result<Intents, String> {
    match read_or_absent(p)? {
        None => Ok(Intents::new()),
        Some(b) => {
            let m: std::collections::BTreeMap<String, IntentOnDisk> =
                serde_json::from_slice(&b).map_err(|_| format!("{}: damaged", p.display()))?;
            Ok(m.into_iter()
                .map(|(k, v)| {
                    let r = match v {
                        IntentOnDisk::Rec(r) => r,
                        IntentOnDisk::Bare(intent) => IntentRec {
                            intent,
                            queued: 0,
                            state: waiting_state(),
                            error: None,
                            txid: None,
                            tries: 0,
                            nfs: Vec::new(),
                            anchor: None,
                            height: None,
                            digest: None,
                        },
                    };
                    (k, r)
                })
                .collect())
        }
    }
}

/// Records still to be sent (`waiting`, or `signing` while its signature is asked for).
fn open_state(r: &IntentRec) -> bool {
    r.state == "waiting" || r.state == "signing"
}

/// Records the façade follows after a run: those still to be sent, those signed whose
/// transfer is not yet decided (or whose signing was interrupted), and those found mined
/// until they are deeper than the reorganisation margin (fifth review round, C: a later
/// change of the chain corrects them).
fn following(r: &IntentRec, tip: Option<u32>) -> bool {
    match r.state.as_str() {
        "waiting" | "signing" | "signed" | "submitted" => true,
        "mined" | "conflicted" => match (tip, r.height) {
            (Some(t), Some(h)) => t < h.saturating_add(yewd_proto::YUGEN_REORG_MARGIN),
            _ => true,
        },
        _ => false,
    }
}

/// Keeps the most recent finished records only (by id); a record still followed is never
/// removed.
fn intents_prune(m: &mut Intents, tip: Option<u32>) {
    let mut done: Vec<u32> = m
        .iter()
        .filter(|(_, r)| !following(r, tip))
        .filter_map(|(k, _)| k.parse().ok())
        .collect();
    done.sort_unstable();
    while done.len() > INTENTS_DONE_KEPT {
        m.remove(&done.remove(0).to_string());
    }
}

/// The outcome of a signed queued payment, from the façade's own node ([`node_view`]; fifth
/// review round, C; seventh, A5). `mined` only for a transfer with the signed bytes;
/// `conflicted` when a nullifier field of another mined transfer is one of its nullifiers;
/// `submitted` when the node's mempool holds the signed bytes; unknown to the node:
/// `unmined` only once the tip is past its anchor, the anchor window and the reorganisation
/// margin (until then it can still be mined, and is not taken as unpaid); a node that cannot
/// be asked changes nothing. A record found mined that the node no longer has (a
/// reorganisation) is followed again. A record without a digest (signed by an earlier yewd)
/// whose note the chain shows spent is `unknown`: by which transfer cannot be said.
fn node_decides(r: &mut IntentRec, tip: u32, node: &dyn Fn(&str, Value) -> Option<Value>) {
    if r.nfs.is_empty() {
        return;
    }
    match node_view(&r.nfs, r.digest.as_deref(), node) {
        NodeView::Mined(h, txid) => {
            if r.state != "mined" || r.height != Some(h) {
                r.state = "mined".into();
                r.height = Some(h);
                r.error = None;
                r.txid = Some(txid);
            }
        }
        NodeView::Conflicted(h, txid) if r.digest.is_some() => {
            r.state = "conflicted".into();
            r.height = Some(h);
            r.txid = None;
            r.error = Some(format!(
                "another transfer ({txid}) spent this payment's note at block {h}: this payment was not paid"
            ));
            eprintln!(
                "yewd: queued Yugen payment was not paid: {}",
                r.error.as_deref().unwrap_or("")
            );
        }
        NodeView::Conflicted(h, _) => {
            r.state = "unknown".into();
            r.error = Some(format!(
                "its note was spent at block {h}, but no digest of the signed transfer is on record to say \
                 by which transfer (it was signed by an earlier yewd): check with the recipient"
            ));
        }
        NodeView::Mempool(txid) => {
            r.state = "submitted".into();
            r.height = None;
            r.txid = Some(txid);
        }
        NodeView::Unknown => {
            let last = r
                .anchor
                .map(|a| {
                    a.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW)
                        .saturating_add(yewd_proto::YUGEN_REORG_MARGIN)
                })
                .unwrap_or(u32::MAX);
            if tip > last {
                r.state = "unmined".into();
                r.height = None;
                r.error = Some(format!(
                    "its transfer was not mined by its expiry height {} and is not on this node's chain {} blocks later: it was not paid",
                    last - yewd_proto::YUGEN_REORG_MARGIN,
                    yewd_proto::YUGEN_REORG_MARGIN
                ));
                eprintln!(
                    "yewd: queued Yugen payment was not mined: {}",
                    r.error.as_deref().unwrap_or("")
                );
            } else if r.state == "mined" || r.state == "conflicted" || r.state == "submitted" {
                // shown once, gone from the chain or the mempool now: followed again
                r.state = "signed".into();
                r.height = None;
            }
        }
        NodeView::NoAnswer => {}
    }
}

/// One record of the façade's own: the state of queued payment `id` (`None`: no such record).
/// The `z_sendmany` operation of a queued payment reads this, never the engine's state file.
pub fn intent_record(id: u32) -> Option<IntentRec> {
    let c = CFG.get()?;
    intents_load(&c.intents).ok()?.get(&id.to_string()).cloned()
}

/// `yugen_listqueued`: the façade's own record of queued payments, newest first.
pub fn intents_list(p: &std::path::Path) -> Result<Value, String> {
    let m = intents_load(p)?;
    let mut v: Vec<(u32, Value)> = m
        .iter()
        .filter_map(|(k, r)| {
            let id: u32 = k.parse().ok()?;
            // only a payment to a short address is ever queued
            let YugenIntent::Send { to, amount_zat, memo } = &r.intent else {
                return None;
            };
            Some((
                id,
                json!({"id": id, "kind": "send", "to": to, "amount": coins_str(*amount_zat), "memo": memo,
                       "queued": r.queued, "expires": r.queued.saturating_add(INTENT_EXPIRY_BLOCKS),
                       "state": r.state, "txid": r.txid, "error": r.error}),
            ))
        })
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(json!(v.into_iter().map(|(_, x)| x).collect::<Vec<_>>()))
}

fn intents_save(p: &std::path::Path, m: &Intents) -> Result<(), String> {
    // fsynced with its directory, as the signature log (seventh round, A4)
    let text = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    write_synced(p, &text).map_err(|e| format!("{}: {e}", p.display()))
}

/// Records the intent of queued payment `id`, queued at tip `tip`. An id that has a record
/// keeps it (the record is what the user asked for and has not been signed yet); the file holds
/// at most [`INTENTS_MAX`] records still to be sent.
pub fn intents_put(
    p: &std::path::Path,
    id: u32,
    intent: &YugenIntent,
    tip: u32,
) -> Result<(), String> {
    let mut m = intents_load(p)?;
    if m.contains_key(&id.to_string()) {
        return Err(format!("a queued payment {id} is on record already"));
    }
    if m.values().filter(|r| open_state(r)).count() >= INTENTS_MAX {
        return Err(format!(
            "{INTENTS_MAX} queued payments are on record already"
        ));
    }
    m.insert(
        id.to_string(),
        IntentRec {
            intent: intent.clone(),
            queued: tip,
            state: waiting_state(),
            error: None,
            txid: None,
            tries: 0,
            nfs: Vec::new(),
            anchor: None,
            height: None,
            digest: None,
        },
    );
    intents_prune(&mut m, Some(tip).filter(|t| *t > 0));
    intents_save(p, &m)
}

/// Takes the intent of queued payment `id` for its one signature (the record says `signing`
/// before the signer is asked, so it is signed at most once). A record past its expiry at tip
/// `tip` is marked `expired` and refused.
fn intents_take(p: &std::path::Path, id: u32, tip: Option<u32>) -> Result<YugenIntent, String> {
    let mut m = intents_load(p)?;
    let r = m
        .get_mut(&id.to_string())
        .filter(|r| r.state == "waiting")
        .ok_or_else(|| format!("no intent is recorded for queued payment {id}: not signed"))?;
    if let Some(t) = tip.filter(|_| r.queued > 0) {
        if t >= r.queued.saturating_add(INTENT_EXPIRY_BLOCKS) {
            r.state = "expired".into();
            r.error = Some(format!(
                "not sent within {INTENT_EXPIRY_BLOCKS} blocks of {}: dropped, it will not be sent",
                r.queued
            ));
            let e = r.error.clone().unwrap_or_default();
            intents_save(p, &m)?;
            return Err(format!("queued payment {id}: {e}"));
        }
    }
    r.state = "signing".into();
    let i = r.intent.clone();
    intents_save(p, &m)?;
    Ok(i)
}

/// The outcome of queued payment `id`'s signature: `signed`; back to `waiting` for a refusal
/// that can pass (`transient`: a locked wallet, the signer out of reach; at most
/// [`INTENT_SIGN_TRIES`] times); else `failed` with the reason (it is reported in
/// `yugen_listqueued` and is not signed again).
fn intents_outcome(
    p: &std::path::Path,
    id: u32,
    outcome: &Result<(), (String, bool)>,
) -> Result<(), String> {
    intents_outcome_signed(p, id, outcome, &[], None, None)
}

/// [`intents_outcome`] with the signed transfer's nullifiers, anchor and digest (fifth review
/// round, C; sixth, 3), by which the façade follows it on its own node. An error when the
/// record could not be written (sixth review round, 1: the signature is then not handed out).
fn intents_outcome_signed(
    p: &std::path::Path,
    id: u32,
    outcome: &Result<(), (String, bool)>,
    nfs: &[String],
    anchor: Option<u32>,
    digest: Option<String>,
) -> Result<(), String> {
    let mut m = intents_load(p)?;
    let r = m
        .get_mut(&id.to_string())
        .ok_or_else(|| format!("queued payment {id}: its record is gone"))?;
    match outcome {
        Ok(()) => {
            r.state = "signed".into();
            r.nfs = nfs.to_vec();
            r.anchor = anchor;
            r.digest = digest;
        }
        Err((e, true)) if r.tries + 1 < INTENT_SIGN_TRIES => {
            r.tries += 1;
            r.state = waiting_state();
            r.error = Some(format!(
                "not signed yet ({e}): tried again at the next sync"
            ));
            eprintln!("yewd: queued Yugen payment {id}: not signed yet, tried again: {e}");
        }
        Err((e, _)) => {
            r.state = "failed".into();
            r.error = Some(e.clone());
            eprintln!("yewd: queued Yugen payment {id}: its signature failed: {e}");
        }
    }
    intents_save(p, &m)
}

/// One signature the façade asked the signer for (sixth review round, 1; seventh, A): what it
/// pays, the queued payment it is (if any), its anchor and the tip when it was asked, then
/// its transfer's nullifiers and digest once signed. Kept in
/// `<netdir>/yugen-intents.signed.json` (beside the queued payments' record, outside the
/// engine's directory) while its transfer can still be mined or reorganised.
///
/// **Write-ahead.** The entry is written (`requested`, fsynced) before the signer is asked;
/// nothing is asked if it cannot be. It becomes `signed` (nullifiers, digest) once the
/// signer answered, and the signature goes to the engine only if that write succeeded;
/// `refused` if the signer refused. An entry left `requested` was therefore never handed
/// out (seventh round, A4): it is not undecided, as a queued payment left `signing` is
/// `interrupted`; it counts toward [`SIGNED_LOG_MAX`] until its window ends.
///
/// **What the façade knows of a signed entry** (seventh round, A1), never the engine's word:
/// - `sent`: the façade's own node took, or shows in its mempool, a transaction that carries
///   exactly the signed bytes (their SHA-256 is `digest`); the txid is the node's;
/// - `mined` at `height`: a block of the façade's node holds a transfer with that digest;
/// - `conflicted`: a nullifier **field** of another mined transfer is one of this entry's
///   nullifiers and no transfer of that block has the digest: this one cannot be mined on
///   that chain;
/// - else **undecided** while it can still be mined (`anchor + 96 > tip`).
///
/// **The rule of the hold** (eighth review round, 1; decision record §5.13). A signed entry
/// holds later payments back ([`holds`]) until one of exactly these:
/// 1. it is **mined by its digest** on the façade's node (kept as decided through the
///    reorganisation margin: a block that goes away makes it signed again);
/// 2. it is **past its last minable height plus [`SIGNED_HOLD_MARGIN`]** (for a `conflicted`
///    entry: that many blocks past the conflicting block, if that is earlier).
///
/// **Sent** is a live view ([`live_sent`]): in the node's mempool at this reading and still
/// minable; an entry the mempool no longer shows is undecided again. An entry is
/// **superseded** by `e` ([`superseded`]) only while `e` is mined, or sent in that sense,
/// and `e` had to spend one of the entry's notes ([`SignedRec::replaces`]). Every holding
/// entry that is neither sent nor superseded is **open** ([`open_entries`]): no payment
/// without `pay_while_undecided`, and with it the new transfer spends a note of every open
/// entry and of every holding entry an open or targeted one had replaced
/// ([`replacement`]), or is refused.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SignedRec {
    /// Random, to find the entry again for its outcome.
    #[serde(default)]
    pub id: String,
    /// What it pays; the recipient text is shortened for the log ([`short_text`]).
    pub intent: YugenIntent,
    #[serde(default)]
    pub queued: Option<u32>,
    /// The transfer's two nullifiers, as the signer answered them.
    #[serde(default)]
    pub nfs: Vec<String>,
    pub anchor: u32,
    /// `requested`, `signed`, `refused`, `mined`, `conflicted`, or `spent` (an earlier
    /// yewd's entry without a digest whose note the chain shows spent).
    #[serde(default = "signed_state")]
    pub state: String,
    /// The façade's tip when the signature was asked for.
    #[serde(default)]
    pub tip: u32,
    /// SHA-256 of the signed transfer's bytes (hex).
    #[serde(default)]
    pub digest: Option<String>,
    /// An earlier yewd's mark (the engine's txid was answered to the user): read, never
    /// written, and it decides nothing (eighth review round, 1: such an entry is undecided
    /// until the node shows it or its hold ends).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answered: bool,
    /// Those of `nfs` that are nullifiers of notes (not of a dummy spend): a replacement
    /// must spend one of them (seventh round, A2). Empty in an earlier yewd's entry.
    #[serde(default)]
    pub note_nfs: Vec<String>,
    /// The txid under which the façade's node last took or showed the signed bytes: history
    /// ("was sent"), never a state by itself (eighth review round, 1).
    #[serde(default)]
    pub sent: Option<String>,
    /// The node's mempool held the signed bytes at the last reading ([`signed_log_refresh`]),
    /// or the node has just taken them: with [`still_minable`] this is "sent" ([`live_sent`]).
    /// Cleared by every reading that does not show them there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_mempool: bool,
    /// The bundler that accepted the signed transfer (decision record yugen-bundler-first): a
    /// bundler-first transfer never enters the node's mempool, so "held by a bundler" stands
    /// for "in the mempool" in [`live_sent`] until it is mined or its window ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundler: Option<String>,
    /// The height it was mined (or its note spent by another transfer) at.
    #[serde(default)]
    pub height: Option<u32>,
    /// What makes two payments "the same payment" ([`payment_key`]).
    #[serde(default)]
    pub key: String,
    /// The nullifiers this transfer had to spend (it replaced the transfers that hold them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<String>,
    /// The entries this transfer was signed to replace, by id ([`replacement`]'s targets):
    /// only these count as replaced by it ([`replaced_by`]). Transfers of one chain share a
    /// note, so the nullifiers alone would make an earlier replacement look like the
    /// replacement of a later one. Empty in an entry of the seventh round.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
}

fn signed_state() -> String {
    "signed".into()
}

/// The most entries the log holds that are undecided or were asked for and never handed
/// out: past it nothing more is signed (none is dropped to make room).
const SIGNED_LOG_MAX: usize = 256;
/// The largest log the façade reads or writes; a larger one is refused, never overwritten.
const SIGNED_LOG_BYTES: u64 = 4 << 20;
/// The longest recipient text kept in the log (a longer one is shortened: [`short_text`]).
const SIGNED_LOG_TO_MAX: usize = 160;

/// Every read-modify-write of the signature log holds this (seventh round, A4): the relay's
/// writes run inside the engine lock, the outcome of a call and the listing outside it.
static SIGNED_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The signature log beside the queued payments' record `intents`.
pub fn signed_log_path(intents: &std::path::Path) -> PathBuf {
    intents.with_extension("signed.json")
}

/// The last block at which a transfer anchored at `anchor` can still be on the chain or come
/// back to it: its expiry height plus the reorganisation margin.
fn signed_window_end(anchor: u32) -> u32 {
    anchor
        .saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW)
        .saturating_add(yewd_proto::YUGEN_REORG_MARGIN)
}

/// True while a transfer anchored at `anchor` can still enter the block after `tip` (its
/// expiry height `anchor + YUGEN_ANCHOR_WINDOW` not passed).
fn still_minable(anchor: u32, tip: u32) -> bool {
    anchor.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW) > tip
}

/// `text` as the log and the messages show it: whole up to [`SIGNED_LOG_TO_MAX`]
/// characters, else its first and last 64 around an ellipsis (a full address with a payment
/// request is thousands of characters; the log's size is bounded).
pub fn short_text(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    if c.len() <= SIGNED_LOG_TO_MAX {
        return text.to_string();
    }
    let (a, b): (String, String) = (c[..64].iter().collect(), c[c.len() - 64..].iter().collect());
    format!("{a}...{b}")
}

fn intent_to(i: &YugenIntent) -> &str {
    match i {
        YugenIntent::Send { to, .. } | YugenIntent::Withdraw { to, .. } => to,
    }
}

fn intent_amount(i: &YugenIntent) -> String {
    match i {
        YugenIntent::Send { amount_zat, .. } | YugenIntent::Withdraw { amount_zat, .. } => {
            coins_str(*amount_zat)
        }
    }
}

/// `intent` with its recipient text shortened ([`short_text`]) and its memo dropped: what the
/// log keeps to show (the payment itself is identified by [`payment_key`]).
fn intent_for_log(i: &YugenIntent) -> YugenIntent {
    match i {
        YugenIntent::Send { to, amount_zat, .. } => YugenIntent::Send {
            to: short_text(to),
            amount_zat: *amount_zat,
            memo: String::new(),
        },
        YugenIntent::Withdraw { to, amount_zat } => YugenIntent::Withdraw {
            to: short_text(to),
            amount_zat: *amount_zat,
        },
    }
}

/// The canonical recipient of an intent (seventh round, A2): for a payment the signer's
/// short hash of the static address the text names (`canon`: full or short form, a payment
/// request stripped, any letter case); for a withdrawal, the text trimmed. `None` for a
/// payment whose text the signer does not read, or when it cannot be asked: the caller
/// refuses (eighth review round, 5: a key made of the lower-cased text gave one recipient
/// two keys, so "the same payment again" was not seen).
pub fn canonical_recipient(
    i: &YugenIntent,
    canon: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    match i {
        YugenIntent::Send { to, .. } => canon(to),
        YugenIntent::Withdraw { to, .. } => Some(format!("t:{}", to.trim())),
    }
}

/// What makes two payments the same payment (seventh round, A3): the kind, the canonical
/// recipient, the amount and the memo, as one SHA-256 (hex); or the caller's `label` (a
/// Yugen -> Sapling payment goes through a fresh transparent address each time: its label
/// names the Sapling recipient, the amount and the memo). `None` when the recipient cannot
/// be made canonical ([`canonical_recipient`]).
pub fn payment_key(
    i: &YugenIntent,
    label: Option<&str>,
    canon: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let text = match (label, i) {
        (Some(l), _) => format!("label|{l}"),
        (
            None,
            YugenIntent::Send {
                amount_zat, memo, ..
            },
        ) => {
            format!(
                "send|{}|{amount_zat}|{memo}",
                canonical_recipient(i, canon)?
            )
        }
        (None, YugenIntent::Withdraw { amount_zat, .. }) => {
            format!("withdraw|{}|{amount_zat}", canonical_recipient(i, canon)?)
        }
    };
    Some(hex::encode(yew_core::keys::sha256(text.as_bytes())))
}

/// The log, or an error: a file that cannot be read, is not a regular file, is larger than
/// [`SIGNED_LOG_BYTES`] or does not parse refuses every signature and every payment until it
/// is repaired (never read as empty, never overwritten).
fn signed_log_load(p: &std::path::Path) -> Result<Vec<SignedRec>, String> {
    let refuse = |e: String| {
        format!(
            "the signature log {e}: nothing is signed and no Yugen payment is made until it is repaired \
             or removed by hand (it records signatures that may still be mined)"
        )
    };
    match read_regular(p, SIGNED_LOG_BYTES).map_err(refuse)? {
        None => Ok(Vec::new()),
        Some(b) => {
            serde_json::from_slice(&b).map_err(|_| refuse(format!("{}: damaged", p.display())))
        }
    }
}

/// Writes the log whole: a new file, fsynced, renamed over the old one, the directory synced.
/// A log that would be larger than [`SIGNED_LOG_BYTES`] is not written (the next read would
/// refuse it): the change it carries fails instead.
fn signed_log_save(p: &std::path::Path, l: &[SignedRec]) -> Result<(), String> {
    let text = serde_json::to_vec(l).map_err(|e| e.to_string())?;
    if text.len() as u64 > SIGNED_LOG_BYTES {
        return Err(format!(
            "the signature log {} would pass {SIGNED_LOG_BYTES} bytes: not written",
            p.display()
        ));
    }
    write_synced(p, &text).map_err(|e| format!("the signature log {}: {e}", p.display()))
}

/// `text` as `p`: a new file (0600, no link followed), fsynced, renamed over `p`, then the
/// directory fsynced, so the rename itself survives a crash.
fn write_synced(p: &std::path::Path, text: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(std::io::Error::other)?;
    let tmp = p.with_extension(format!("json.tmp-{}", hex::encode(b)));
    let done = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, p))
        .and_then(|_| match p.parent() {
            Some(d) => std::fs::File::open(d).and_then(|d| d.sync_all()),
            None => Ok(()),
        });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// One read-modify-write of the log under [`SIGNED_LOG_LOCK`]: `f` changes the entries and
/// says whether to write them.
fn signed_log_update<T>(
    p: &std::path::Path,
    f: impl FnOnce(&mut Vec<SignedRec>) -> Result<(T, bool), String>,
) -> Result<T, String> {
    let _g = SIGNED_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut l = signed_log_load(p)?;
    let (v, write) = f(&mut l)?;
    if write {
        signed_log_save(p, &l)?;
    }
    Ok(v)
}

/// The blocks an entry keeps its hold past its expiry height, and past the block of a
/// conflicting transfer, before either is final (eighth review round, 1): a reorganisation
/// that short can make it minable again. A replacement stays possible all the while (it
/// spends the entry's note), so this locks nobody out. Deeper reorganisations: decision
/// record §5.13, "left open".
pub const SIGNED_HOLD_MARGIN: u32 = 6;

/// The fewest blocks of validity a signing request's anchor must leave (eighth review round,
/// 1): the relay passes a request only while `anchor + 96 - tip >= 16`. An honest engine
/// anchors at most 18 blocks below the tip (`wallet_anchor`: 3 blocks deep, on the grid of
/// 16), so it always has 78 or more left; a transfer with fewer than 16 (one grid step,
/// about 20 minutes) is one an engine built to die: a replacement on such an anchor would
/// leave the mempool after a block or two.
pub const SIGN_MIN_VALIDITY: u32 = 16;

/// True when a signature at `anchor` may be asked for at `tip`: a current anchor of the
/// chain that leaves at least [`SIGN_MIN_VALIDITY`] blocks.
fn anchor_signable(anchor: u32, tip: u32) -> bool {
    yewd_proto::yugen_anchor_current(anchor, tip)
        && still_minable(anchor, tip.saturating_add(SIGN_MIN_VALIDITY - 1))
}

/// **Sent**, a live view (eighth review round, 1): signed, in the node's mempool under its
/// own bytes at the last reading, and still minable. Never a flag that stays: an entry the
/// mempool dropped, or whose expiry height passed, is not sent.
fn live_sent(r: &SignedRec, tip: u32) -> bool {
    r.state == "signed"
        && (r.in_mempool || r.bundler.is_some())
        && r.sent.is_some()
        && still_minable(r.anchor, tip)
}

/// The first tip at which `r` holds nothing back any more by rule 2 of the hold: its expiry
/// height plus the margin, or for a conflicted entry the conflicting block plus the margin
/// if that is earlier.
fn hold_end(r: &SignedRec) -> u32 {
    let expiry = r
        .anchor
        .saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW)
        .saturating_add(SIGNED_HOLD_MARGIN);
    match (r.state.as_str(), r.height) {
        ("conflicted" | "spent", Some(h)) => expiry.min(h.saturating_add(SIGNED_HOLD_MARGIN)),
        _ => expiry,
    }
}

/// True while the hold of `r` is not released (the rule at [`SignedRec`]): handed out, not
/// mined, and not past its last minable height (or its conflict) by the margin.
fn holds(r: &SignedRec, tip: u32) -> bool {
    matches!(r.state.as_str(), "signed" | "conflicted" | "spent") && tip < hold_end(r)
}

/// Undecided: holding, and not sent ([`live_sent`]).
fn undecided(r: &SignedRec, tip: u32) -> bool {
    holds(r, tip) && !live_sent(r, tip)
}

/// True when `e` was signed as a replacement of `r`: `r` is one of its recorded targets
/// (an entry of the seventh round, which recorded none: every entry it shares a named
/// nullifier with), and it had to spend, as a note, one of `r`'s note nullifiers (the
/// relay recorded `replaces` and withheld the signature unless the transfer spends them),
/// so consensus admits at most one of the two.
fn replaced_by(r: &SignedRec, e: &SignedRec) -> bool {
    e.id != r.id
        && (e.targets.is_empty() || e.targets.contains(&r.id))
        && e.replaces.iter().any(|n| r.note_nfs.contains(n))
}

/// True **while** a replacement of `r` is mined, or sent ([`live_sent`]): at most one of the
/// two is mined and the replacement is on its way or in, so `r` holds no later payment back.
/// A replacement that left the mempool unmined, or expired, supersedes nothing: `r` is open
/// again (eighth review round, 1; before, the first sight of the replacement ended the hold
/// for good).
fn superseded(r: &SignedRec, all: &[SignedRec], tip: u32) -> bool {
    all.iter()
        .any(|e| replaced_by(r, e) && (e.state == "mined" || live_sent(e, tip)))
}

/// M1 (2026-11-30): the copies of payment `key` that still hold, are not sent and are
/// superseded ([`superseded`]): a new copy of the payment must replace them (rule 2).
fn held_copies<'a>(all: &'a [SignedRec], key: &str, tip: u32) -> Vec<&'a SignedRec> {
    all.iter()
        .filter(|r| {
            !r.key.is_empty() && r.key == key && undecided(r, tip) && superseded(r, all, tip)
        })
        .collect()
}

/// L1 (2026-11-30): the relay's check at signing time. [`pay_check`] fixed what the
/// transfer must replace; the engine signs later, and the log may have changed in between
/// (a replacement left the mempool, so what it superseded is open again). Recomputes the
/// replacement set from the log as it is now; `Err` (the refusal) when it needs a target
/// the plan did not name.
fn plan_still_covers(all: &[SignedRec], tip: u32, plan: &PayPlan) -> Result<(), String> {
    let mut extra: Vec<&SignedRec> = all
        .iter()
        .filter(|r| plan.targets.contains(&r.id) && holds(r, tip))
        .collect();
    if !plan.again {
        for r in held_copies(all, &plan.key, tip) {
            if !extra.iter().any(|t| t.id == r.id) {
                extra.push(r);
            }
        }
    }
    let grew = match replacement(all, tip, &extra) {
        Ok((targets, _)) => targets.iter().any(|t| !plan.targets.contains(&t.id)),
        Err(_) => true,
    };
    if grew {
        return Err("not signed: since this payment was checked, an earlier payment of this wallet became \
                    undecided again (its replacement left the mempool), and this transfer does not \
                    replace it: nothing is signed; make the payment again (yugen_listsigned shows the \
                    signed payments)"
            .to_string());
    }
    Ok(())
}

/// The entries that hold a new payment back: undecided ([`undecided`]) and not superseded.
fn open_entries(all: &[SignedRec], tip: u32) -> Vec<&SignedRec> {
    all.iter()
        .filter(|r| undecided(r, tip) && !superseded(r, all, tip))
        .collect()
}

/// What one new transfer must spend to replace every open entry and `extra` (sent entries
/// the caller asked to replace), **and every holding entry one of those had replaced, and
/// so on**: a replacement of a replacement must still conflict with the original, which is
/// open again the moment its first replacement stops being sent (eighth review round, 1;
/// before, the nullifier was picked among the last replacement's notes only and could miss
/// the original). `Ok`: the targets and at most two nullifiers that hit every one of them
/// ([`hitting_pair`]; a chain shares its original's note, so one). `Err`: the tip from
/// which none of them holds any more, when two spends cannot hit them all or one names no
/// note (an entry of an earlier yewd).
fn replacement<'a>(
    all: &'a [SignedRec],
    tip: u32,
    extra: &[&'a SignedRec],
) -> Result<(Vec<&'a SignedRec>, Vec<String>), u32> {
    let mut targets = open_entries(all, tip);
    for r in extra {
        if !targets.iter().any(|t| t.id == r.id) {
            targets.push(r);
        }
    }
    loop {
        let more: Vec<&SignedRec> = all
            .iter()
            .filter(|r| {
                holds(r, tip)
                    && !targets.iter().any(|t| t.id == r.id)
                    && targets.iter().any(|t| replaced_by(r, t))
            })
            .collect();
        if more.is_empty() {
            break;
        }
        targets.extend(more);
    }
    let sets: Vec<Vec<String>> = targets.iter().map(|r| r.note_nfs.clone()).collect();
    match hitting_pair(&sets) {
        Some(must) => Ok((targets, must)),
        None => Err(targets.iter().map(|r| hold_end(r)).max().unwrap_or(tip)),
    }
}

/// Write-ahead (sixth review round, 1): records `r` as `requested` before the signer is
/// asked. Drops entries whose window ended before `tip`, those the signer refused, and
/// those mined deeper than the reorganisation margin; refuses when [`SIGNED_LOG_MAX`]
/// entries are undecided or were never handed out. The entry's id.
fn signed_log_begin(p: &std::path::Path, mut r: SignedRec, tip: u32) -> Result<String, String> {
    signed_log_update(p, |l| {
        l.retain(|x| {
            x.state != "refused"
                && signed_window_end(x.anchor) >= tip
                && !(x.state == "mined"
                    && x.height
                        .is_some_and(|h| tip >= h.saturating_add(yewd_proto::YUGEN_REORG_MARGIN)))
        });
        // every entry whose hold is not released counts, sent or not (it can be undecided again)
        let open = l
            .iter()
            .filter(|x| x.state == "requested" || holds(x, tip))
            .count();
        if open >= SIGNED_LOG_MAX {
            return Err(format!(
                "{SIGNED_LOG_MAX} signatures are undecided or were never handed out: nothing more is \
                 signed until the oldest ends"
            ));
        }
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
        r.id = hex::encode(b);
        r.state = "requested".into();
        r.intent = intent_for_log(&r.intent);
        let id = r.id.clone();
        l.push(r);
        Ok((id, true))
    })
}

/// Records the outcome of entry `id`: signed (its nullifiers, those of notes, the digest) or
/// refused.
fn signed_log_finish(
    p: &std::path::Path,
    id: &str,
    signed: Option<(Vec<String>, Vec<String>, String)>,
) -> Result<(), String> {
    signed_log_update(p, |l| {
        let r = l
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or("the signature log lost its entry")?;
        match signed {
            Some((nfs, note_nfs, digest)) => {
                r.state = "signed".into();
                r.nfs = nfs;
                r.note_nfs = note_nfs;
                r.digest = Some(digest);
            }
            None => r.state = "refused".into(),
        }
        Ok(((), true))
    })
}

/// Seventh round, A1: the façade's node took (or shows) a transaction carrying the transfer
/// with `digest`, under `txid`: the signed entry with that digest is in the node's mempool
/// until the next reading says otherwise. True when an entry was marked.
fn signed_log_sent(p: &std::path::Path, digest: &str, txid: &str) -> Result<bool, String> {
    signed_log_update(p, |l| {
        let mut hit = false;
        for r in l
            .iter_mut()
            .filter(|r| r.state == "signed" && r.digest.as_deref() == Some(digest))
        {
            if r.sent.as_deref() != Some(txid) || !r.in_mempool {
                r.sent = Some(txid.to_string());
                r.in_mempool = true;
                hit = true;
            }
        }
        Ok((hit, hit))
    })
}

/// The log as it is now, without asking the node.
fn signed_log_all(p: &std::path::Path) -> Result<Vec<SignedRec>, String> {
    let _g = SIGNED_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    signed_log_load(p)
}

/// SHA-256 (hex) of a transfer given as hex; `None` for text that is not hex.
fn transfer_digest(hex_text: &str) -> Option<String> {
    hex::decode(hex_text)
        .ok()
        .map(|b| hex::encode(yew_core::keys::sha256(&b)))
}

/// The two nullifier fields of a transfer given as hex (spec §7.1; yugen-ref
/// `Transfer::encode`: fee class, anchor slot and the flags in bytes 0..4, then `nf_1` in
/// 4..36 and `nf_2` in 36..68), lower case. `None` for text that is not a transfer's hex.
/// The signer's own answer is checked against this layout at every signature
/// ([`Relay::handle`]), so a change of the layout withholds signatures instead of deciding
/// wrongly.
pub fn transfer_nfs(hex_text: &str) -> Option<[String; 2]> {
    let ok = hex_text.len() >= 136
        && hex_text.len().is_multiple_of(2)
        && hex_text.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| {
        [
            hex_text[8..72].to_ascii_lowercase(),
            hex_text[72..136].to_ascii_lowercase(),
        ]
    })
}

/// The transfer a Yugen transaction carries (hex in, hex out), by the transaction's own
/// structure (the engine's `tx.rs` `YugenTx::serialize`, the node's v4 layout with the Yugen
/// version group): header, version group, `vin`, `vout`, lock time, expiry, the Sapling
/// value balance and three empty counts, then the transfer as a length-prefixed field. A
/// transaction of another shape carries none: bytes that merely occur somewhere in a
/// transaction (a script, a proof) are never taken for its transfer.
pub fn tx_transfer(tx_hex: &str) -> Option<String> {
    tx_parts(tx_hex).map(|(t, _)| t)
}

/// [`tx_transfer`] with the transaction's txid: the double SHA-256 of the transaction with
/// both proofs empty, shown reversed (the engine's `YugenTx::txid`; the proofs follow the
/// transfer as two length-prefixed fields).
pub fn tx_parts(tx_hex: &str) -> Option<(String, String)> {
    let b = hex::decode(tx_hex).ok()?;
    let mut p = 0usize;
    fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
        let s = b.get(*p..p.checked_add(n)?)?;
        *p += n;
        Some(s)
    }
    fn compact(b: &[u8], p: &mut usize) -> Option<usize> {
        let n = match take(b, p, 1)?[0] {
            x @ 0..=0xfc => x as u64,
            0xfd => u16::from_le_bytes(take(b, p, 2)?.try_into().ok()?) as u64,
            0xfe => u32::from_le_bytes(take(b, p, 4)?.try_into().ok()?) as u64,
            _ => u64::from_le_bytes(take(b, p, 8)?.try_into().ok()?),
        };
        usize::try_from(n).ok().filter(|n| *n <= b.len())
    }
    if take(&b, &mut p, 4)? != 0x8000_0004u32.to_le_bytes()
        || take(&b, &mut p, 4)? != 0x5947_4e47u32.to_le_bytes()
    {
        return None;
    }
    for _ in 0..compact(&b, &mut p)? {
        take(&b, &mut p, 36)?;
        let n = compact(&b, &mut p)?;
        take(&b, &mut p, n)?;
        take(&b, &mut p, 4)?;
    }
    for _ in 0..compact(&b, &mut p)? {
        take(&b, &mut p, 8)?;
        let n = compact(&b, &mut p)?;
        take(&b, &mut p, n)?;
    }
    take(&b, &mut p, 4 + 4 + 8)?;
    if take(&b, &mut p, 3)? != [0, 0, 0] {
        return None;
    }
    let n = compact(&b, &mut p)?;
    let transfer = hex::encode(take(&b, &mut p, n)?);
    let mut bare = b[..p].to_vec();
    bare.extend([0u8, 0]);
    let mut h = yew_core::keys::sha256(&yew_core::keys::sha256(&bare));
    h.reverse();
    Some((transfer, hex::encode(h)))
}

fn is_txid(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What the façade's own node shows of a signed transfer (seventh round, A1, A5).
#[derive(Debug, PartialEq, Eq)]
enum NodeView {
    /// A block at this height holds a transfer with the signed bytes (its txid).
    Mined(u32, String),
    /// Another transfer in a block at this height spends one of its nullifiers (as a
    /// nullifier field), and none there has the signed bytes.
    Conflicted(u32, String),
    /// The node's mempool holds the signed bytes under this txid.
    Mempool(String),
    /// Neither: not in a block, and not in the mempool under its own bytes.
    Unknown,
    /// The node could not be asked, or its answers do not fit together: nothing is decided.
    NoAnswer,
}

/// Reads the state of the transfer with nullifiers `nfs` and digest `digest` from the node
/// (`gettransferstatus` of each nullifier, then the block's or the mempool transaction's own
/// bytes). **Mined** is taken for the digest only, whichever transfer of the block has it;
/// **conflicted** only when a transfer of the block carries one of `nfs` in a nullifier
/// field ([`transfer_nfs`]) and none has the digest. A nullifier that merely occurs in a
/// transfer's free bytes (a memo, a package) decides nothing (seventh round, A5).
fn node_view(
    nfs: &[String],
    digest: Option<&str>,
    node: &dyn Fn(&str, Value) -> Option<Value>,
) -> NodeView {
    let mut mempool: Option<String> = None;
    for nf in nfs {
        let Some(st) = node("gettransferstatus", json!([nf])) else {
            return NodeView::NoAnswer;
        };
        match st["state"].as_str() {
            Some("mined") => {
                let Some(h) = st["height"].as_u64().and_then(|h| u32::try_from(h).ok()) else {
                    return NodeView::NoAnswer;
                };
                let Some(b) = node("yugen_getblockdata", json!([h])) else {
                    return NodeView::NoAnswer;
                };
                let Some(ts) = b["transfers"].as_array() else {
                    return NodeView::NoAnswer;
                };
                let of = |t: &Value| -> Option<(String, String)> {
                    Some((
                        t["txid"].as_str()?.to_string(),
                        t["transfer"].as_str()?.to_string(),
                    ))
                };
                let ours = ts
                    .iter()
                    .filter_map(of)
                    .find(|(_, x)| digest.is_some() && transfer_digest(x).as_deref() == digest);
                if let Some((txid, _)) = ours {
                    return NodeView::Mined(h, txid);
                }
                let other = ts.iter().filter_map(of).find(|(_, x)| {
                    transfer_nfs(x).is_some_and(|f| f.iter().any(|g| g.eq_ignore_ascii_case(nf)))
                });
                return match other {
                    Some((txid, _)) => NodeView::Conflicted(h, txid),
                    // the node says "mined" and its block shows no such transfer
                    None => NodeView::NoAnswer,
                };
            }
            Some("mempool") => {
                if let Some(t) = st["txid"].as_str().filter(|t| is_txid(t)) {
                    mempool.get_or_insert_with(|| t.to_string());
                }
            }
            Some("unknown") => {}
            _ => return NodeView::NoAnswer,
        }
    }
    if let (Some(txid), Some(d)) = (mempool, digest) {
        // the mempool transaction that spends the nullifier is this transfer only if it
        // carries the signed bytes
        let raw = node("getrawtransaction", json!([txid]));
        let hex_text = raw
            .as_ref()
            .and_then(|r| r.as_str().or_else(|| r["hex"].as_str()));
        if hex_text
            .and_then(tx_transfer)
            .and_then(|t| transfer_digest(&t))
            .as_deref()
            == Some(d)
        {
            return NodeView::Mempool(txid);
        }
    }
    NodeView::Unknown
}

/// Brings the log's entries up to the façade's node (seventh round, A1, A5): every signed
/// entry inside its window is read again ([`node_view`]), so a reorganisation corrects an
/// earlier decision and an entry the mempool no longer shows stops being sent (eighth
/// review round, 1). A node that does not answer decides nothing, and shows nothing in its
/// mempool.
///
/// The log's lock is **not held across the node's calls** (eighth round, 5): the entries
/// are read under it, the node is asked without it, and each reading is applied under it
/// again only to an entry that is still as it was read (one changed meanwhile keeps the
/// newer state and is read at the next refresh).
fn signed_log_refresh(
    p: &std::path::Path,
    tip: u32,
    node: &dyn Fn(&str, Value) -> Option<Value>,
) -> Result<Vec<SignedRec>, String> {
    let face = |r: &SignedRec| {
        (
            r.state.clone(),
            r.height,
            r.sent.clone(),
            r.in_mempool,
            r.digest.clone(),
        )
    };
    let snapshot = {
        let _g = SIGNED_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        signed_log_load(p)?
    };
    let mut views = Vec::new();
    for r in &snapshot {
        let live = matches!(
            r.state.as_str(),
            "signed" | "mined" | "conflicted" | "spent"
        ) && signed_window_end(r.anchor) >= tip
            && !r.nfs.is_empty();
        let deep = r.state == "mined"
            && r.height
                .is_some_and(|h| tip >= h.saturating_add(yewd_proto::YUGEN_REORG_MARGIN));
        if live && !deep {
            views.push((
                r.id.clone(),
                face(r),
                node_view(&r.nfs, r.digest.as_deref(), node),
            ));
        }
    }
    signed_log_update(p, |l| {
        let mut changed = false;
        for (id, was, view) in views {
            let Some(r) = l.iter_mut().find(|r| r.id == id && face(r) == was) else {
                continue;
            };
            match view {
                NodeView::Mined(h, txid) => {
                    r.state = "mined".into();
                    r.height = Some(h);
                    r.sent = Some(txid);
                    r.in_mempool = false;
                }
                NodeView::Conflicted(h, _) => {
                    // an earlier yewd's entry has no digest: its note is spent, by which
                    // transfer is not known
                    r.state = if r.digest.is_some() {
                        "conflicted"
                    } else {
                        "spent"
                    }
                    .into();
                    r.height = Some(h);
                    r.in_mempool = false;
                }
                NodeView::Mempool(txid) => {
                    r.state = "signed".into();
                    r.height = None;
                    r.sent = Some(txid);
                    r.in_mempool = true;
                }
                NodeView::Unknown => {
                    // mined, conflicted or in the mempool once, not shown now: followed
                    // again, and not sent (`sent` keeps the txid it was last seen under)
                    r.state = "signed".into();
                    r.height = None;
                    r.in_mempool = false;
                }
                // nothing is decided on no answer; "in the mempool" is a reading, so none
                NodeView::NoAnswer => r.in_mempool = false,
            }
            changed |= was != face(r);
        }
        Ok((l.clone(), changed))
    })
}

/// How the listing and the messages name a signed entry at `tip` (eighth review round, 1):
/// the state and, where the bare word would mislead, a sentence. Every word is true of the
/// reading just made: `sent` only while the node's mempool shows it.
fn entry_state(r: &SignedRec, all: &[SignedRec], tip: Option<u32>) -> (String, Option<String>) {
    let Some(t) = tip else {
        return (r.state.clone(), None);
    };
    let expiry = r.anchor.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW);
    let was = |r: &SignedRec| match &r.sent {
        Some(x) => format!("was sent (txid {x}), no longer in the node's mempool"),
        None => "the node has not shown it".to_string(),
    };
    match r.state.as_str() {
        "conflicted" | "spent" if holds(r, t) && !superseded(r, all, t) => (
            r.state.clone(),
            Some(format!(
                "its note was spent by another transfer in block {}: not paid on this chain; held as \
                 undecided until block {} (a reorganisation that short could bring it back)",
                r.height.unwrap_or(0),
                hold_end(r)
            )),
        ),
        "conflicted" => (
            r.state.clone(),
            Some("its note was spent by another transfer: not paid".into()),
        ),
        "signed" if live_sent(r, t) => ("sent".into(), None),
        "signed" if holds(r, t) && superseded(r, all, t) => (
            "replaced".into(),
            Some(format!(
                "{}; a transfer that replaces it is sent or mined, so at most one of the two is mined",
                was(r)
            )),
        ),
        "signed" if still_minable(r.anchor, t) => (
            "undecided".into(),
            Some(format!("{}; it can be mined until block {expiry}", was(r))),
        ),
        "signed" if holds(r, t) => (
            "expired".into(),
            Some(format!(
                "{}; past its expiry height {expiry}, held as undecided until block {}",
                was(r),
                hold_end(r)
            )),
        ),
        "signed" => ("expired".into(), Some(format!("{}: not paid", was(r)))),
        s => (s.to_string(), None),
    }
}

/// `yugen_listsigned`: the façade's own record of the transfers it had signed, newest first,
/// each decided by the façade's node (never by the engine): `sent` (the node's mempool holds
/// the signed bytes now; `txid` is the node's), `mined`, `conflicted` (its note was spent by
/// another transfer: not paid), `undecided` (signed, not in the node's mempool, still
/// minable: a new payment must replace it; `detail` says "was sent … no longer in the node's
/// mempool" for one the node had taken), `replaced` (a transfer that had to spend one of its
/// notes is sent or mined now: at most one of the two is mined; it holds no payment back
/// while that lasts), `expired` (past its expiry height: not paid), `requested` (asked for
/// and never handed out: not paid), `refused`. `holds` is true for an entry that holds a new
/// payment back at this reading; `txid` is the last one the node showed it under.
pub fn signed_list(
    p: &std::path::Path,
    tip: Option<u32>,
    node: &dyn Fn(&str, Value) -> Option<Value>,
) -> Result<Value, String> {
    let l = match tip {
        Some(t) => signed_log_refresh(p, t, node)?,
        None => {
            let _g = SIGNED_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            signed_log_load(p)?
        }
    };
    let open: Vec<&str> = match tip {
        Some(t) => open_entries(&l, t).iter().map(|r| r.id.as_str()).collect(),
        None => Vec::new(),
    };
    Ok(json!(l
        .iter()
        .rev()
        .map(|r| {
            let (state, detail) = entry_state(r, &l, tip);
            json!({"kind": if matches!(r.intent, YugenIntent::Send { .. }) { "send" } else { "withdraw" },
                   "to": intent_to(&r.intent), "amount": intent_amount(&r.intent),
                   "state": state, "detail": detail, "holds": open.contains(&r.id.as_str()),
                   "txid": r.sent, "height": r.height, "anchor": r.anchor,
                   "expiry": r.anchor.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW),
                   "queued": r.queued, "nullifiers": r.nfs, "replaces": r.replaces})
        })
        .collect::<Vec<_>>()))
}

/// What the user can do about the open entries, true of this reading (eighth review round,
/// 1): replace them when one transfer can ([`replacement`]), else wait, with the height.
fn replace_hint(all: &[SignedRec], tip: u32) -> String {
    match replacement(all, tip, &[]) {
        Ok((targets, must)) if !must.is_empty() => format!(
            "To pay now, repeat the call with the option {PAY_WHILE_UNDECIDED}=true: the new payment then \
             REPLACES the {} undecided payment(s) (it spends a note of each, so at most one of them and the \
             new one can be mined)",
            targets.len()
        ),
        Ok(_) => "No payment of this wallet is undecided now".into(),
        Err(h) => format!(
            "The undecided payments cannot be replaced by one transfer (it spends two notes and cannot spend \
             one of each of them, or one of them was signed by an earlier yewd that kept no note): no option \
             pays now; wait until block {h}, after which none of them can be mined"
        ),
    }
}

/// What holds a payment back, in words: the open entry `r` as the façade's node shows it.
fn open_text(r: &SignedRec, all: &[SignedRec], tip: u32) -> String {
    let what = format!("{} to {}", intent_amount(&r.intent), intent_to(&r.intent));
    let (state, detail) = entry_state(r, all, Some(tip));
    format!(
        "a payment of this wallet ({what}) was signed at anchor {} and is {state} (tip {tip}): {}",
        r.anchor,
        detail.unwrap_or_default()
    )
}

/// The façade's answer to a call whose signature was handed to the engine (seventh round,
/// A1; eighth, 1): `None` when its node shows the transfer (mined by its digest, or in its
/// mempool now), else the refusal, every sentence of it true of this reading: what the node
/// shows of this payment, and what can be done ([`replace_hint`]). The engine's own answer,
/// success or failure, is not passed on.
fn signed_refusal(entry: &SignedRec, all: &[SignedRec], tip: Option<u32>) -> Option<String> {
    let shown = entry.state == "mined"
        || match tip {
            Some(t) => live_sent(entry, t),
            // no tip to read: the node took the bytes in this very run
            None => entry.state == "signed" && entry.in_mempool,
        };
    if shown {
        return None;
    }
    let (state, detail) = entry_state(entry, all, tip);
    let head = match (entry.state.as_str(), tip) {
        ("conflicted" | "spent", _) => format!(
            "Yugen: this payment was SIGNED (anchor {}) and is CONFLICTED: {}. It was NOT paid",
            entry.anchor,
            detail.unwrap_or_default()
        ),
        (_, Some(_)) => format!(
            "Yugen: this payment was SIGNED (anchor {}) and yewd's node does not show it in its mempool or in \
             a block: it is {} ({}). Do not simply pay again",
            entry.anchor,
            state.to_uppercase(),
            detail.unwrap_or_default()
        ),
        (_, None) => format!(
            "Yugen: this payment was SIGNED (anchor {}) and yewd's node could not be asked about it: it is \
             UNDECIDED and can be mined until block {}. Do not simply pay again",
            entry.anchor,
            entry.anchor.saturating_add(yewd_proto::YUGEN_ANCHOR_WINDOW)
        ),
    };
    let hint = match tip {
        Some(t) if !open_entries(all, t).is_empty() => format!(". {}", replace_hint(all, t)),
        _ => String::new(),
    };
    Some(format!("{head}{hint}. yugen_listsigned shows its state"))
}

/// The option that makes a payment REPLACE the open ones (seventh round, A2):
/// `yugen_send`'s and `yugen_withdraw`'s options object, and the recipient object of
/// `z_sendmany` from the Yugen account. The name is the sixth round's; its meaning changed:
/// the new transfer must spend a note of every undecided transfer, so at most one of them
/// and the new one can be mined.
pub const PAY_WHILE_UNDECIDED: &str = "pay_while_undecided";
/// The option that pays a payment identical to one already sent a second time (A3).
pub const PAY_AGAIN: &str = "pay_again";

/// A payment call's options.
#[derive(Clone, Debug, Default)]
pub struct PayOpts {
    /// [`PAY_WHILE_UNDECIDED`]: replace the undecided payments.
    pub replace: bool,
    /// [`PAY_AGAIN`]: a second, separate payment identical to one already sent.
    pub again: bool,
    /// What the payment is, when the intent's recipient does not say it ([`payment_key`]).
    pub label: Option<String>,
}

impl PayOpts {
    /// The options of a JSON object (`{"pay_while_undecided": true, "pay_again": true}`).
    pub fn of(o: Option<&Value>) -> PayOpts {
        let on = |k: &str| o.is_some_and(|o| o.get(k) == Some(&json!(true)));
        PayOpts {
            replace: on(PAY_WHILE_UNDECIDED),
            again: on(PAY_AGAIN),
            label: None,
        }
    }
}

/// What [`pay_check`] allows: the nullifiers the new transfer must spend (the relay puts
/// them into the signing request; the signer enforces them), the engine's instruction to
/// spend those notes, the payment's key for the log and a warning for the answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayPlan {
    pub must_spend: Vec<String>,
    /// The log entries the transfer replaces (their ids), recorded with it.
    pub targets: Vec<String>,
    pub key: String,
    pub warning: Option<String>,
    /// `pay_again` was given (rule 2 skipped): the signing-time check ([`plan_still_covers`])
    /// then leaves the payment's own earlier copies alone too.
    pub again: bool,
}

/// At most two nullifiers such that every set of `sets` holds one of them (a transfer has
/// two spends): one common to all if there is one, else a pair; `None` when no pair does.
fn hitting_pair(sets: &[Vec<String>]) -> Option<Vec<String>> {
    if sets.is_empty() {
        return Some(Vec::new());
    }
    if sets.iter().any(Vec::is_empty) {
        return None;
    }
    let mut all: Vec<&String> = sets.iter().flatten().collect();
    all.sort();
    all.dedup();
    let hits = |pick: &[&String]| sets.iter().all(|s| s.iter().any(|n| pick.contains(&n)));
    for a in &all {
        if hits(&[a]) {
            return Some(vec![(*a).clone()]);
        }
    }
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            if hits(&[a, b]) {
                return Some(vec![(*a).clone(), (*b).clone()]);
            }
        }
    }
    None
}

/// The rule against paying twice (seventh review round, A2 and A3; eighth, 1 and 2; the
/// hold's rule is at [`SignedRec`]). With the log brought up to the façade's node
/// ([`signed_log_refresh`]):
///
/// 1. A log or a queued-payment record that cannot be read refuses, whatever the options;
///    so does a recipient the signer does not read ([`canonical_recipient`]).
/// 2. **The same payment already sent** (A3; [`payment_key`]): while a copy is sent
///    ([`live_sent`]: in the node's mempool now) or was mined less than
///    `YUGEN_REORG_MARGIN` (100) blocks ago, refused with its txid, "already sent". The
///    time is part of the rule, not of the log's pruning. [`PAY_AGAIN`]: a further payment
///    is meant; rule 2 then refuses nothing and replaces nothing. Without it,
///    [`PAY_WHILE_UNDECIDED`] replaces **every** copy that is sent and not mined (rule 3)
///    and ignores the mined ones; with no such copy a mined one still refuses.
/// 3. **Open entries** ([`open_entries`]): refused, unless [`PAY_WHILE_UNDECIDED`]. The new
///    transfer then must spend a note of each of them, of each copy of rule 2, and of every
///    holding entry one of those had replaced ([`replacement`]): [`PayPlan::must_spend`],
///    at most two nullifiers. The signer signs only a transfer that spends them as notes
///    of the account, so consensus admits at most one of the replaced transfers and the
///    new one. If two nullifiers cannot cover them all, or an earlier yewd's entry does not
///    say which nullifier is a note's, the payment is refused until their holds end. The
///    refusal names the option only when it would work ([`replace_hint`]).
/// 4. **A queued payment waiting for the same canonical recipient** (not past its expiry):
///    refused, whatever the options (nothing is signed yet, so nothing can be replaced):
///    `yugen_cancelqueued` removes it.
///
/// **The two options together**: `pay_again` decides rule 2 (the sent and mined copies are
/// left alone), `pay_while_undecided` rule 3 (what is open is replaced).
#[allow(clippy::too_many_arguments)]
pub fn pay_check(
    log: &std::path::Path,
    intents: &std::path::Path,
    intent: &YugenIntent,
    opts: &PayOpts,
    tip: u32,
    node: &dyn Fn(&str, Value) -> Option<Value>,
    canon: &dyn Fn(&str) -> Option<String>,
) -> Result<PayPlan, String> {
    let unread = || {
        "not sent: the wallet's signer does not read this recipient's address (or cannot be asked): \
         whether this payment was made before cannot be told, so it is not made"
            .to_string()
    };
    let entries = signed_log_refresh(log, tip, node)?;
    let queued = intents_load(intents).map_err(|e| {
        format!(
            "the record of queued payments {e}: no Yugen payment is made until it is repaired or removed \
             by hand"
        )
    })?;
    let key = payment_key(intent, opts.label.as_deref(), canon).ok_or_else(unread)?;
    let show = |r: &SignedRec| format!("{} to {}", intent_amount(&r.intent), intent_to(&r.intent));
    // rule 2: the same payment, sent (in the node's mempool now) or mined. The retention
    // is part of the rule (eighth review round, 2): mined counts for 100 blocks after its
    // block, whatever the log still holds.
    let mut extra: Vec<&SignedRec> = Vec::new();
    if !opts.again {
        let same = || {
            entries
                .iter()
                .rev()
                .filter(|r| !r.key.is_empty() && r.key == key)
        };
        let live: Vec<&SignedRec> = same().filter(|r| live_sent(r, tip)).collect();
        let mined = same().find(|r| {
            r.state == "mined"
                && r.height
                    .is_none_or(|h| tip < h.saturating_add(yewd_proto::YUGEN_REORG_MARGIN))
        });
        // M1 (2026-11-30): a copy of this payment held back by the engine and superseded by
        // a live or mined replacement R still holds: it conflicts with R only, so if R leaves
        // the mempool it can be mined beside a new copy. The new copy must replace it.
        let held = held_copies(&entries, &key, tip);
        if opts.replace && !live.is_empty() {
            // every copy that is sent and not mined is replaced; mined ones stay paid
            extra = live;
        } else if let Some(r) = live.first() {
            // the second option is named only when it would work (eighth round, 1)
            let replace = match replacement(&entries, tip, &live) {
                Ok(_) => format!(
                    "; to replace the first (at most one of the two is then mined), with \
                     {PAY_WHILE_UNDECIDED}=true"
                ),
                Err(_) => String::new(),
            };
            return Err(format!(
                "not sent: this payment ({}) was already sent, txid {} (in yewd's node's mempool, not mined \
                 yet). If a second payment is meant, repeat the call with the option {PAY_AGAIN}=true{replace}",
                show(r),
                r.sent.as_deref().unwrap_or("not recorded")
            ));
        } else if let Some(r) = mined {
            return Err(format!(
                "not sent: this payment ({}) was already sent, txid {}, mined in block {}. If a second \
                 payment is meant, repeat the call with the option {PAY_AGAIN}=true",
                show(r),
                r.sent.as_deref().unwrap_or("not recorded"),
                r.height.unwrap_or(0)
            ));
        }
        for r in held {
            if !extra.iter().any(|t| t.id == r.id) {
                extra.push(r);
            }
        }
    }
    // rule 3
    let open = open_entries(&entries, tip);
    if let Some(r) = open.last().filter(|_| !opts.replace) {
        return Err(format!(
            "not sent: {}. Another payment now could pay twice. {}. yugen_listsigned shows the signed \
             payments",
            open_text(r, &entries, tip),
            replace_hint(&entries, tip)
        ));
    }
    let mut warning = None;
    let mut must_spend = Vec::new();
    let mut target_ids = Vec::new();
    if !open.is_empty() || !extra.is_empty() {
        let (targets, must) = replacement(&entries, tip, &extra).map_err(|last| {
            format!(
                "not sent: earlier payments of this wallet are not decided and one transfer cannot replace \
                 them all (it spends two notes; an entry of an earlier yewd names none): wait until block \
                 {last}, after which none of them can be mined (yugen_listsigned)"
            )
        })?;
        must_spend = must;
        target_ids = targets.iter().map(|r| r.id.clone()).collect();
        warning = Some(format!(
            "{PAY_WHILE_UNDECIDED}: this payment replaces {} earlier payment(s) ({}): it spends a note of \
             each, so at most one of them and this one can be mined; which one is the miners' choice",
            targets.len(),
            targets.iter().map(|r| show(r)).collect::<Vec<_>>().join("; ")
        ));
    }
    // rule 4
    let want = canonical_recipient(intent, canon).ok_or_else(unread)?;
    for (id, r) in &queued {
        // a record past its expiry is never signed (the next sync marks it expired)
        let expired = r.queued != 0 && tip >= r.queued.saturating_add(INTENT_EXPIRY_BLOCKS);
        // a waiting record whose recipient cannot be read counts as this one (fail closed)
        if open_state(r)
            && !expired
            && canonical_recipient(&r.intent, canon).is_none_or(|c| c == want)
        {
            return Err(format!(
                "not sent: queued payment {id} ({} to {}) is still waiting to be sent to this recipient; \
                 another payment now could pay twice. yugen_cancelqueued {id} removes it (it is then never \
                 signed); yugen_listqueued shows it",
                intent_amount(&r.intent),
                short_text(intent_to(&r.intent)),
            ));
        }
    }
    Ok(PayPlan {
        must_spend,
        targets: target_ids,
        key,
        warning,
        again: opts.again,
    })
}

/// True while a signed transfer of this wallet is undecided (after a refresh from the
/// node): the scheduled sync signs no queued payment then (seventh round, A2: a queued
/// payment cannot replace it, and two disjoint undecided transfers could not both be
/// replaced by one later payment). The text names the transfer.
fn undecided_hold(
    log: &std::path::Path,
    tip: u32,
    node: &dyn Fn(&str, Value) -> Option<Value>,
) -> Result<Option<String>, String> {
    let all = signed_log_refresh(log, tip, node)?;
    Ok(open_entries(&all, tip).last().map(|r| {
        format!(
            "a signed payment of this wallet ({} to {}, anchor {}) is not decided: queued payments wait \
             until yewd's node shows it or block {} has passed",
            intent_amount(&r.intent),
            intent_to(&r.intent),
            r.anchor,
            hold_end(r)
        )
    }))
}

/// `yugen_cancelqueued <id>` (seventh round, A2): a queued payment still `waiting` becomes
/// `cancelled` and is never signed (a signature is given for a `waiting` record only), so a
/// mailbox host that withholds a record cannot keep the user from paying the recipient
/// another way. A payment already taken for its signature cannot be cancelled: the
/// signature log says what became of it.
pub fn intents_cancel(p: &std::path::Path, id: u32) -> Result<Value, String> {
    let mut m = intents_load(p)?;
    let r = m
        .get_mut(&id.to_string())
        .ok_or_else(|| format!("no queued payment {id} is on record"))?;
    if r.state != "waiting" {
        return Err(format!(
            "queued payment {id} is {}: only a waiting payment can be cancelled (yugen_listqueued, \
             yugen_listsigned)",
            r.state
        ));
    }
    r.state = "cancelled".into();
    r.error = Some("cancelled by the user: it is never signed and will not be sent".into());
    intents_save(p, &m)?;
    Ok(json!({"id": id, "state": "cancelled"}))
}

/// The façade's end of the engine's line to the signer (decision record Y-W13 §5.1): one JSON
/// object per line each way, answered `{"ok": value}` or `{"error": text}`.
///
/// - `{"op":"address_keys","ids":[{kind,a,b}..]}`: `rkh_d` of each identifier, from the
///   signer ([`Request::YugenAddressKeys`]).
/// - `{"op":"sign_transfer","queued":id|null,"body":{parts}}`: the parts become a
///   [`Request::SignYugenTransfer`] whose **intent is set here**, never taken from the engine:
///   the intent of the call being served (once), or, at the scheduled sync, the recorded intent
///   of queued payment `id` (taken out of the record before the signer is asked, so it is
///   signed at most once). A read call has no intent: nothing is signed for it.
pub struct Relay {
    intent: Option<YugenIntent>,
    queue: bool,
    /// The engine runs confined: only then is a queued payment signed from the record.
    confined: bool,
    intents: PathBuf,
    /// Address identifiers asked for in this run so far.
    address_ids: usize,
    /// `otag_report` calls in this run so far ([`RELAY_OTAG_REPORTS_MAX`]).
    otag_reports: usize,
    /// The node, for the chain reads an `otag_report` is checked against (none: refused).
    node: Option<NodeRead>,
    /// The anchor of the call's own signature, once handed to the engine (sixth review round,
    /// 4(a): a failure reported after it is answered with the façade's own text).
    signed_at: Option<u32>,
    /// Its entry in the signature log.
    signed_entry: Option<String>,
    /// What [`pay_check`] allowed for the call's own payment: the nullifiers its transfer
    /// must spend and its key (seventh round, A2). `None`: nothing to replace.
    plan: Option<PayPlan>,
    /// The signer's canonical recipient of an address text, for a queued payment's key.
    canon: Option<Canon>,
}

/// The canonical recipient of an address text ([`canonical_recipient`]).
pub type Canon = Box<dyn Fn(&str) -> Option<String> + Send>;

/// One node call of the façade's own (`method`, `params`) -> its result.
pub type NodeRead = Box<dyn Fn(&str, Value) -> Result<Value, (i64, String)> + Send>;

/// The node calls the engine may make through the relay (second review round, item 2), with
/// the exact shape of their parameters: the reads its scan and its builder need and the two
/// submissions of a finished transaction, as `yewd/yugen/docs/node-interface.md` (W-RPC)
/// lists them and `yugen/wallet/src/{engine,main}.rs` make them. Everything else of the
/// node's interface is refused here, whatever the node would answer: no wallet call (a
/// ycashd backend with its own wallet has `sendtoaddress`, `dumpprivkey`, `backupwallet`),
/// no control call (`stop`, `invalidateblock`, `setban`), no call that writes a file. None
/// of the allowed calls takes a path or an option: a parameter that is not the one number,
/// hex string, address text or `{tx, route}` object the call takes is refused.
pub fn node_call_allowed(method: &str, params: &Value) -> Result<(), String> {
    let p = params.as_array().ok_or("node: params")?;
    let one = || (p.len() == 1).then(|| &p[0]);
    let hex = |v: &Value, max: usize| {
        v.as_str().is_some_and(|s| {
            !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    let ok = match method {
        "yugen_getinfo" | "getblockcount" => p.is_empty(),
        "yugen_getblockdata" | "getblockhash" => {
            one().is_some_and(|v| v.as_u64().is_some_and(|h| h <= u32::MAX as u64))
        }
        "gettransferstatus" => one().is_some_and(|v| hex(v, 128)),
        "sendrawtransaction" => one().is_some_and(|v| hex(v, NODE_TX_HEX_MAX)),
        "submittransfer" => one().and_then(Value::as_object).is_some_and(|o| {
            o.len() == 2
                && o.get("tx").is_some_and(|t| hex(t, NODE_TX_HEX_MAX))
                && o.get("route").and_then(Value::as_str) == Some("leaf")
        }),
        "validateaddress" | "z_validateaddress" => one().and_then(Value::as_str).is_some_and(|a| {
            !a.is_empty() && a.len() <= 4096 && a.bytes().all(|b| b.is_ascii_alphanumeric())
        }),
        _ => return Err(format!("node: {method} is not a call the engine may make")),
    };
    ok.then_some(()).ok_or(format!(
        "node: {method}: not the parameters this call takes"
    ))
}

/// What yewd says at start when its node answers `getwalletinfo`, that is, has a wallet of
/// its own (second review round, item 2). yewd is made for a node without one (kogany, or
/// ycashd with `-disablewallet`): the engine cannot reach the node's wallet (its calls are
/// the allow-list above), but yewd's RPC clients can, through the calls yewd forwards, and
/// the node's own wallet is then a second set of keys this install's trust model says
/// nothing about. `None`: the node has no wallet, or did not answer.
pub fn backend_wallet_warning(getwalletinfo: &Result<Value, (i64, String)>) -> Option<String> {
    getwalletinfo.is_ok().then(|| {
        "yewd: WARNING: THE BACKEND NODE HAS A WALLET OF ITS OWN ENABLED. yewd is made for a node \
         without one (koganyd, or ycashd -disablewallet): the node's wallet holds keys outside \
         yewd's signer, and whoever reaches the node's RPC can spend them. Restart the node \
         with -disablewallet unless you mean to run both."
            .to_string()
    })
}

/// Asks the node once, at start, and prints [`backend_wallet_warning`] if it applies.
pub async fn warn_backend_wallet() {
    let r = crate::yugen_account::node("getwalletinfo", json!([])).await;
    if let Some(w) = backend_wallet_warning(&r) {
        eprintln!("{w}");
    }
}

/// The longest transaction (hex) the engine may hand the node: the node's own limit on a
/// transaction is 2 MB.
const NODE_TX_HEX_MAX: usize = 4_200_000;

/// The most address identifiers one engine run may ask `rkh_d` for (review item I): sixteen
/// full requests of the signer's 4,096. A wallet's whole table is asked for once and then
/// read from the engine's state file; past this the engine is told no, so a hostile one
/// cannot keep the signer deriving keys for as long as its run lasts.
pub const RELAY_ADDRESS_IDS_MAX: usize = 16 * 4096;

/// The most `otag_report` calls one engine run may make (third review round, item 5): two per
/// transfer it builds, and a scheduled sync sends at most [`INTENTS_MAX`] queued payments.
pub const RELAY_OTAG_REPORTS_MAX: usize = 2 * INTENTS_MAX + 16;

/// The longest request line the relay reads (4,096 address identifiers are about 160 kB; a
/// transaction handed to the node is at most [`NODE_TX_HEX_MAX`]).
const RELAY_LINE_MAX: u64 = 5 << 20;

impl Relay {
    pub fn new(ctx: Ctx, intents: PathBuf) -> Relay {
        let (intent, queue) = match ctx {
            Ctx::Read => (None, false),
            Ctx::Intent(i) => (Some(i), false),
            Ctx::Queue => (None, true),
        };
        Relay {
            intent,
            queue,
            confined: false,
            intents,
            address_ids: 0,
            otag_reports: 0,
            node: None,
            signed_at: None,
            signed_entry: None,
            plan: None,
            canon: None,
        }
    }

    /// The plan of the call's own payment ([`pay_check`]).
    pub fn with_plan(mut self, plan: PayPlan) -> Relay {
        self.plan = Some(plan);
        self
    }

    /// The signer's reading of an address text, for the key of a queued payment.
    pub fn with_canon(mut self, canon: Canon) -> Relay {
        self.canon = Some(canon);
        self
    }

    /// The façade's node as [`node_view`] asks it (`None`: no answer).
    fn node_opt(&self, m: &str, p: Value) -> Option<Value> {
        self.node.as_ref().and_then(|n| n(m, p).ok())
    }

    /// Seventh round, A1: a transaction the façade's own node has just taken. If it carries
    /// a transfer this wallet signed (by its structure and the digest of the transfer's
    /// bytes), that entry is `sent` under the node's txid.
    fn submitted_ok(&self, tx_hex: &str, answer: &Value) {
        let Some((transfer, own_txid)) = tx_parts(tx_hex) else {
            return;
        };
        let Some(digest) = transfer_digest(&transfer) else {
            return;
        };
        let txid = answer["txid"]
            .as_str()
            .or_else(|| answer.as_str())
            .filter(|t| is_txid(t))
            .map(String::from)
            .unwrap_or(own_txid);
        if let Err(e) = signed_log_sent(&signed_log_path(&self.intents), &digest, &txid) {
            eprintln!("yewd: a submitted Yugen transfer could not be marked sent: {e}");
        }
    }

    /// Says whether the engine of this run is confined (a sandbox or a launcher): a queued
    /// payment is signed from the façade's record only then ([`intents_after_run`]).
    pub fn confined(mut self, yes: bool) -> Relay {
        self.confined = yes;
        self
    }

    /// The tip of the façade's own node (an error without one: nothing that needs it is
    /// done on the engine's word).
    fn tip(&self) -> Result<u32, String> {
        let node = self
            .node
            .as_ref()
            .ok_or("relay: no node to check the chain against")?;
        node("getblockcount", json!([]))
            .ok()
            .and_then(|h| h.as_u64())
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| "relay: the node's tip cannot be read".to_string())
    }

    /// The node the façade reads the chain from, for `otag_report`, the anchor bound of a
    /// signature and the queued payments' expiry.
    pub fn with_node(mut self, node: NodeRead) -> Relay {
        self.node = Some(node);
        self
    }

    /// `otag_report {epoch, hits: [{height, txid, j, c}]}` (decision record Y-W13 §5.3,
    /// finding G): the engine names where on chain it found this account's tags; the façade
    /// reads each named transfer from its own node and hands the signer the node's bytes, never
    /// the engine's. The signer checks each tag against its own keys and the transfer's anchor
    /// epoch and answers the epoch's top. With no hits: the top only.
    fn otag_report(
        &mut self,
        v: &Value,
        signer: &dyn Fn(Request) -> Result<Response, String>,
    ) -> Result<Value, String> {
        self.otag_reports = self.otag_reports.saturating_add(1);
        if self.otag_reports > RELAY_OTAG_REPORTS_MAX {
            return Err(format!(
                "relay: more than {RELAY_OTAG_REPORTS_MAX} otag_report calls in one run"
            ));
        }
        let epoch = v["epoch"]
            .as_u64()
            .and_then(|e| u32::try_from(e).ok())
            .ok_or("relay: otag_report: epoch")?;
        // fifth review round, B: no epoch past the one of the façade's own tip
        let tip = self.tip()?;
        if epoch > tip / yewd_proto::YUGEN_OTAG_EPOCH_BLOCKS {
            return Err(format!(
                "relay: otag_report: epoch {epoch} is ahead of this node's chain (tip {tip})"
            ));
        }
        let empty = Vec::new();
        let hits = v["hits"].as_array().unwrap_or(&empty);
        if hits.len() > yewd_proto::YUGEN_OTAG_REPORT_MAX {
            return Err("relay: otag_report: too many hits".into());
        }
        let node = self
            .node
            .as_ref()
            .ok_or("relay: otag_report: this call reads no chain")?;
        let node = |m: &str, p: Value| node(m, p).map_err(|(c, e)| format!("node {m}: {e} ({c})"));
        let activation = node("yugen_getinfo", json!([]))?["activation_height"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok())
            .ok_or("relay: otag_report: the node reports no Yugen activation height")?;
        let mut blocks: std::collections::BTreeMap<u32, Value> = Default::default();
        let mut evidence = Vec::with_capacity(hits.len());
        for h in hits {
            let n32 = |k: &str| {
                h[k].as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .ok_or(format!("relay: otag_report: {k}"))
            };
            let (height, c) = (n32("height")?, n32("c")?);
            let j = u8::try_from(n32("j")?).map_err(|_| "relay: otag_report: j".to_string())?;
            let txid = h["txid"].as_str().ok_or("relay: otag_report: txid")?;
            if let std::collections::btree_map::Entry::Vacant(e) = blocks.entry(height) {
                // a height the node does not have (above its tip after a reorganisation, or
                // an engine naming one) is a hit the chain does not hold, not a failed report
                e.insert(node("yugen_getblockdata", json!([height])).unwrap_or(Value::Null));
            }
            // a hit the node's chain does not hold (a block reorganised away, or an engine
            // naming what is not there) is left out: the signer takes the chain's word only
            let Some(transfer) = blocks[&height]["transfers"]
                .as_array()
                .and_then(|ts| ts.iter().find(|t| t["txid"].as_str() == Some(txid)))
                .and_then(|t| t["transfer"].as_str())
            else {
                continue;
            };
            evidence.push(yewd_proto::YugenOtagEvidence {
                height,
                transfer: transfer.to_string(),
                j,
                c,
            });
        }
        let r = yewd_proto::YugenOtagReport {
            epoch,
            activation,
            hits: evidence,
            // eighth review round, 4: the façade's own tip, for the record's first contact
            tip: Some(tip),
        };
        // seventh review round, B: the top and whether the signer's record of the epoch is
        // complete (it then did not follow the report); an earlier signer's top only
        match signer(Request::YugenOtagReport(r)) {
            Ok(Response::YugenOtagState(t)) => Ok(json!({"top": t.top, "complete": t.complete})),
            Ok(Response::YugenOtagTop(t)) => Ok(json!(t)),
            Ok(Response::Refused(r)) => {
                Err(format!("yewd-signer refused ({}): {}", r.code, r.reason))
            }
            Ok(_) => Err("unexpected signer answer".into()),
            Err(e) => Err(e),
        }
    }

    /// The anchor of the signature handed to the engine in this run, if one was.
    pub fn signed_at(&self) -> Option<u32> {
        self.signed_at
    }

    /// The signature log entry of that signature.
    pub fn signed_entry(&self) -> Option<String> {
        self.signed_entry.clone()
    }

    /// True while the call's own intent has not been used for a signature.
    pub fn unused(&self) -> bool {
        self.intent.is_some()
    }

    /// One request line to its answer.
    pub fn answer(
        &mut self,
        line: &str,
        signer: &dyn Fn(Request) -> Result<Response, String>,
    ) -> Value {
        match self.handle(line, signer) {
            Ok(v) => json!({ "ok": v }),
            Err(e) => json!({ "error": e }),
        }
    }

    fn handle(
        &mut self,
        line: &str,
        signer: &dyn Fn(Request) -> Result<Response, String>,
    ) -> Result<Value, String> {
        let refused = |r: Result<Response, String>| match r {
            Ok(Response::Refused(r)) => format!("yewd-signer refused ({}): {}", r.code, r.reason),
            Ok(_) => "unexpected signer answer".to_string(),
            Err(e) => e,
        };
        let v: Value = serde_json::from_str(line).map_err(|_| "relay: not JSON".to_string())?;
        match v["op"].as_str() {
            Some("address_keys") => {
                let ids: Vec<YugenAddrId> = serde_json::from_value(v["ids"].clone())
                    .map_err(|_| "relay: address_keys: ids".to_string())?;
                self.address_ids = self.address_ids.saturating_add(ids.len());
                if self.address_ids > RELAY_ADDRESS_IDS_MAX {
                    return Err(format!(
                        "relay: more than {RELAY_ADDRESS_IDS_MAX} address identifiers in one run"
                    ));
                }
                match signer(Request::YugenAddressKeys(ids)) {
                    Ok(Response::YugenAddressKeys(r)) => Ok(json!(r)),
                    other => Err(refused(other)),
                }
            }
            Some("sign_transfer") => {
                let mut queued_id: Option<u32> = None;
                let mut body = v["body"].clone();
                let parts = body
                    .as_object_mut()
                    .ok_or("relay: sign_transfer: body".to_string())?;
                // fifth review round, B: the anchor is one of the façade's own chain, at or
                // below its tip and recent enough to be mined; an engine naming a height far
                // ahead (or far behind) would make the signer keep a counter record for an
                // epoch that pushes the real ones out. (A queued payment's expiry is checked
                // first, against the same tip.)
                let anchor = parts
                    .get("anchor_height")
                    .and_then(Value::as_u64)
                    .and_then(|h| u32::try_from(h).ok())
                    .ok_or("relay: sign_transfer: anchor_height")?;
                let tip = self.tip()?;
                // eighth review round, 1: and it leaves at least SIGN_MIN_VALIDITY blocks (an
                // engine's own anchor always does; a transfer built to expire is not signed)
                let anchor_refused = (!anchor_signable(anchor, tip)).then(|| {
                    format!(
                        "anchor height {anchor} is not a current anchor of this node's chain that leaves \
                         {SIGN_MIN_VALIDITY} blocks or more to be mined in (tip {tip}): nothing is signed"
                    )
                });
                let intent = match v.get("queued") {
                    None | Some(Value::Null) => {
                        if let Some(e) = anchor_refused {
                            return Err(e);
                        }
                        self.intent.take().ok_or(
                            "this call states no payment (or its one signature was given): nothing is signed",
                        )?
                    }
                    Some(q) => {
                        let id = q
                            .as_u64()
                            .and_then(|i| u32::try_from(i).ok())
                            .ok_or("relay: sign_transfer: queued")?;
                        if !self.queue {
                            return Err(
                                "a queued payment is signed at the scheduled sync only".into()
                            );
                        }
                        if !self.confined {
                            return Err(format!(
                                "queued payment {id} is not signed: yewd signs from its record of queued payments \
                                 only when the engine runs confined (a sandbox or a -yugenwrap launcher), and this \
                                 one does not"
                            ));
                        }
                        // seventh round, A2: no queued payment is signed while a signed
                        // transfer of this wallet is undecided (its record stays waiting)
                        let waiting = intents_load(&self.intents)?
                            .get(&id.to_string())
                            .is_some_and(|r| r.state == "waiting");
                        if waiting {
                            if let Some(e) =
                                undecided_hold(&signed_log_path(&self.intents), tip, &|m, p| {
                                    self.node_opt(m, p)
                                })?
                            {
                                return Err(format!("queued payment {id} is not signed yet: {e}"));
                            }
                        }
                        queued_id = Some(id);
                        let i = intents_take(&self.intents, id, Some(tip))?;
                        if let Some(e) = anchor_refused {
                            // not signed: back to waiting (a tip that moved passes)
                            let _ = intents_outcome(&self.intents, id, &Err((e.clone(), true)));
                            return Err(e);
                        }
                        i
                    }
                };
                // whatever the engine put there, the intent is the façade's, and so are the
                // nullifiers a replacement must spend (none for a queued payment)
                parts.insert(
                    "intent".into(),
                    serde_json::to_value(&intent).map_err(|e| e.to_string())?,
                );
                let plan = match queued_id {
                    None => self.plan.take().unwrap_or_default(),
                    Some(_) => PayPlan::default(),
                };
                if queued_id.is_none() {
                    // L1: the log is read again now; a target that appeared since pay_check
                    // refuses the signature
                    let log = signed_log_path(&self.intents);
                    let all = signed_log_refresh(&log, tip, &|m, p| self.node_opt(m, p))?;
                    plan_still_covers(&all, tip, &plan)?;
                }
                parts.insert("must_spend_nfs".into(), json!(plan.must_spend));
                // the payment's key: the plan's, or (a queued payment) from the signer's
                // reading of its recipient; without one nothing is signed (eighth round, 5)
                let key = if plan.key.is_empty() {
                    self.canon
                        .as_ref()
                        .and_then(|c| payment_key(&intent, None, &|t| c(t)))
                } else {
                    Some(plan.key.clone())
                };
                let Some(key) = key else {
                    let e = "not signed: the wallet's signer does not read this payment's recipient (or cannot \
                             be asked), so the payment cannot be told from one made before"
                        .to_string();
                    if let Some(id) = queued_id {
                        // back to waiting: a signer that can be asked again passes
                        let _ = intents_outcome(&self.intents, id, &Err((e.clone(), true)));
                    }
                    return Err(e);
                };
                let req = serde_json::from_value::<YugenTransferRequest>(body)
                    .map_err(|e| format!("relay: sign_transfer: {e}"));
                let req = match req {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(id) = queued_id {
                            let _ = intents_outcome(&self.intents, id, &Err((e.clone(), false)));
                        }
                        return Err(e);
                    }
                };
                // sixth review round, 1: write-ahead. The request is on the log, fsynced,
                // before the signer is asked; if it cannot be written nothing is asked.
                let log = signed_log_path(&self.intents);
                let entry = SignedRec {
                    id: String::new(),
                    intent,
                    queued: queued_id,
                    nfs: Vec::new(),
                    anchor,
                    state: String::new(),
                    tip,
                    digest: None,
                    answered: false,
                    note_nfs: Vec::new(),
                    sent: None,
                    in_mempool: false,
                    bundler: None,
                    height: None,
                    key,
                    replaces: plan.must_spend.clone(),
                    targets: plan.targets.clone(),
                };
                // which spends are notes: their nullifiers are the ones a replacement spends
                let is_note: Vec<bool> = req
                    .spends
                    .iter()
                    .map(|s| matches!(s, yewd_proto::YugenSpend::Note { .. }))
                    .collect();
                let entry_id = match signed_log_begin(&log, entry, tip) {
                    Ok(i) => i,
                    Err(e) => {
                        if let Some(id) = queued_id {
                            let _ = intents_outcome(&self.intents, id, &Err((e.clone(), true)));
                        }
                        return Err(format!("not signed: {e}"));
                    }
                };
                match signer(Request::SignYugenTransfer(req)) {
                    Ok(Response::YugenTransferSigned(s)) => {
                        let nfs: Vec<String> = s
                            .nullifiers
                            .iter()
                            .filter(|x| is_txid(x))
                            .map(|x| x.to_ascii_lowercase())
                            .collect();
                        let note_nfs: Vec<String> = nfs
                            .iter()
                            .zip(&is_note)
                            .filter(|(_, n)| **n)
                            .map(|(x, _)| x.clone())
                            .collect();
                        // The façade checks the answer itself: the nullifiers are the
                        // transfer's own nullifier fields (which pins the layout the node's
                        // blocks are read by), and a replacement spends, as notes, every
                        // nullifier it was told to (a signer that does not know the field
                        // would have ignored it).
                        let fields_ok = transfer_nfs(&s.transfer)
                            .is_some_and(|f| nfs.len() == 2 && f[0] == nfs[0] && f[1] == nfs[1]);
                        let replaces_ok = plan
                            .must_spend
                            .iter()
                            .all(|m| note_nfs.iter().any(|n| n.eq_ignore_ascii_case(m)));
                        // every write after the signature must succeed, or the signature is
                        // not handed out (the log entry stays `requested`: undecided until
                        // its window ends)
                        let recorded = transfer_digest(&s.transfer)
                            .filter(|_| nfs.len() == s.nullifiers.len() && fields_ok)
                            .ok_or_else(|| {
                                "the signer's answer has no transfer, or its nullifiers are not the transfer's"
                                    .to_string()
                            })
                            .and_then(|d| {
                                if !replaces_ok {
                                    return Err("the signed transfer does not spend the notes of the payment it \
                                                replaces"
                                        .to_string());
                                }
                                Ok(d)
                            })
                            .and_then(|d| {
                                signed_log_finish(
                                    &log,
                                    &entry_id,
                                    Some((nfs.clone(), note_nfs.clone(), d.clone())),
                                )?;
                                match queued_id {
                                    Some(id) => intents_outcome_signed(
                                        &self.intents,
                                        id,
                                        &Ok(()),
                                        &nfs,
                                        Some(anchor),
                                        Some(d),
                                    ),
                                    None => Ok(()),
                                }
                            });
                        if let Err(e) = recorded {
                            eprintln!("yewd: a Yugen signature was given but not recorded ({e}): withheld");
                            return Err(format!(
                                "the signature could not be recorded ({e}): it is not handed out, so nothing \
                                 was paid"
                            ));
                        }
                        self.signed_at = Some(anchor);
                        self.signed_entry = Some(entry_id);
                        serde_json::to_value(s).map_err(|e| e.to_string())
                    }
                    other => {
                        // a refusal that can pass: the signer could not be asked, or its wallet is locked
                        let transient = match &other {
                            Err(_) => true,
                            Ok(Response::Refused(r)) => r.reason.starts_with("locked"),
                            Ok(_) => false,
                        };
                        // no signature reached the façade, so none can reach the engine (a
                        // lost answer is lost to both): nothing was handed out
                        let _ = signed_log_finish(&log, &entry_id, None);
                        let e = refused(other);
                        if let Some(id) = queued_id {
                            let _ =
                                intents_outcome(&self.intents, id, &Err((e.clone(), transient)));
                        }
                        Err(e)
                    }
                }
            }
            Some("otag_report") => self.otag_report(&v, signer),
            Some("node") => {
                let method = v["method"].as_str().ok_or("relay: node: method")?;
                node_call_allowed(method, &v["params"])?;
                let node = self.node.as_ref().ok_or("relay: node: no node")?;
                // the node's own error is the engine's answer, with its code
                Ok(match node(method, v["params"].clone()) {
                    Ok(r) => {
                        // A1: the node took a submission: is it one of the signed transfers?
                        let tx = match method {
                            "submittransfer" => v["params"][0]["tx"].as_str(),
                            "sendrawtransaction" => v["params"][0].as_str(),
                            _ => None,
                        };
                        if let Some(tx) = tx {
                            self.submitted_ok(tx, &r);
                        }
                        json!({ "result": r })
                    }
                    Err((code, message)) => {
                        json!({ "error": { "code": code, "message": message } })
                    }
                })
            }
            _ => Err("relay: unknown request".into()),
        }
    }
}

static LEGACY_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The warning for a plain seed of an earlier yewd still in `wallet.json` while the wallet is
/// locked (it moves into the signer's custody at the first engine call after `walletpassphrase`).
fn legacy_plain_warning(dir: &std::path::Path) -> Option<String> {
    let p = dir.join("wallet.json");
    let held = wallet_head(&p).ok()??.seed.is_some();
    held.then(|| {
        format!(
            "yewd: WARNING: {} still holds the Yugen seed of an earlier yewd in plain text while the wallet is locked; \
             unlock the wallet (walletpassphrase) so the next Yugen call moves it into the signer",
            p.display()
        )
    })
}

/// A 0700 directory for one engine run (`<engine dir>/.tmp-<random>`, the run's `TMPDIR`),
/// removed with its contents when dropped.
struct RunTmp(PathBuf);
impl RunTmp {
    fn new(dir: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
        let p = dir.join(format!(".tmp-{}", hex::encode(r)));
        std::fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(RunTmp(p))
    }
}
impl Drop for RunTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The environment variables an engine run keeps (second review round): everything else of
/// yewd's environment (tokens, agent sockets, whatever the user's shell exported) is not
/// passed on. `TMPDIR` is set to the run's own directory. A launcher's own parameters are
/// the `YEWD_YUGEN_` variables.
pub const ENGINE_ENV: [&str; 10] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "RAYON_NUM_THREADS",
    "RUST_BACKTRACE",
];
/// The prefix of the launcher's own variables, also kept.
pub const ENGINE_ENV_PREFIX: &str = "YEWD_YUGEN_";

/// A fresh descriptor that is close-on-exec and numbered 10 or above (so the child's `dup2`
/// onto 3 and 4 never meets its own source), made from `fd`, which is closed.
///
/// Must be called with `SPAWN_LOCK` held for writing.
fn high_cloexec(fd: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: `fd` is open and owned by the caller; the copy is owned by the result.
    let up = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    let e = std::io::Error::last_os_error();
    // SAFETY: `fd` is the caller's and is not used again.
    unsafe { libc::close(fd) };
    if up < 0 {
        return Err(e);
    }
    // SAFETY: a fresh descriptor owned here alone.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(up) })
}

/// A Unix socket pair whose two ends are close-on-exec and numbered 10 or above: no child of
/// this process inherits either unless its `pre_exec` copies one onto a low descriptor.
pub fn socket_pair_cloexec() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    let _g = SPAWN_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut sp = [0i32; 2];
    // SAFETY: `sp` has room for the two descriptors socketpair() writes.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (a, b) = (high_cloexec(sp[0]), high_cloexec(sp[1]));
    Ok((a?, b?))
}

/// What bounds one engine run: how long it may take and how much it may write on its standard
/// output (its answer) and standard error (kept up to the bound, the rest drained and dropped).
/// The engine runs under the engine lock, so a hung or flooding engine would otherwise hold
/// every Yugen call of this process, or its memory, for as long as it liked.
#[derive(Clone, Copy, Debug)]
pub struct EngineLimits {
    pub timeout: std::time::Duration,
    pub stdout_max: usize,
    pub stderr_max: usize,
    /// The engine leads a session and process group of its own (the default, always outside
    /// regtest). `false` only on regtest with `YEWD_REGTEST_ENGINE_IN_GROUP=1` in yewd's
    /// environment: the engine and its provers then stay in yewd's process group, so that a
    /// test harness that bounds memory by process group still counts them (the run's end
    /// still stops every process under the engine).
    pub own_session: bool,
}

/// The environment variable that keeps the engine in yewd's process group on regtest
/// ([`EngineLimits::own_session`]); ignored, with a warning, on any other network.
pub const ENGINE_IN_GROUP_ENV: &str = "YEWD_REGTEST_ENGINE_IN_GROUP";

/// Whether this run's engines lead their own session: always, unless `regtest` and
/// [`ENGINE_IN_GROUP_ENV`] is `1`.
pub fn engine_own_session(regtest: bool, env: Option<&str>) -> bool {
    !(regtest && env == Some("1"))
}

/// The engine's chain-scan checkpoint (blocks; `yewd_yugen::engine::SCAN_CHECKPOINT_BLOCKS`,
/// in the engine's own workspace): named in the timeout's error.
const SCAN_CHECKPOINT_BLOCKS: u32 = 500;

/// The default run bound (`-yugentimeout`, seconds): far above a proving run on a desktop.
pub const ENGINE_TIMEOUT_S: u64 = 1800;

impl Default for EngineLimits {
    fn default() -> Self {
        EngineLimits {
            timeout: std::time::Duration::from_secs(ENGINE_TIMEOUT_S),
            // the largest answer is a sync's or a listing's: well under this
            stdout_max: 64 << 20,
            stderr_max: 1 << 20,
            own_session: true,
        }
    }
}

/// The processes whose parent is `pid`.
#[cfg(target_os = "macos")]
fn children_of(pid: i32) -> Vec<i32> {
    let mut buf = vec![0i32; 1024];
    // SAFETY: the buffer holds `buf.len()` pids; the call writes at most that many and
    // answers how many it wrote.
    let n = unsafe {
        libc::proc_listchildpids(
            pid,
            buf.as_mut_ptr().cast(),
            (buf.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    buf.truncate(n.max(0) as usize);
    buf.retain(|&p| p > 0);
    buf
}

/// The processes whose parent is `pid` (from `/proc/<p>/stat`, field 4).
#[cfg(not(target_os = "macos"))]
fn children_of(pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Some(p) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(st) = std::fs::read_to_string(format!("/proc/{p}/stat")) else {
            continue;
        };
        // "pid (comm) state ppid ...": comm may hold spaces and parentheses
        let ppid = st
            .rfind(')')
            .and_then(|i| st[i + 1..].split_whitespace().nth(1))
            .and_then(|x| x.parse::<i32>().ok());
        if ppid == Some(pid) {
            out.push(p);
        }
    }
    out
}

/// Stops the engine `pid` and every process under it (its provers): each is stopped first, so
/// none can start another, then killed, deepest first; then whatever is left of the engine's
/// process group (the engine leads a session and group of its own, [`run_engine_limited`]): a
/// child that detached from its parent and was adopted by init is not under the engine any
/// more, and is still in its group unless it made a session of its own.
fn kill_tree(pid: i32) {
    let mut all = vec![pid];
    let mut i = 0;
    while i < all.len() && all.len() < 4096 {
        // SAFETY: SIGSTOP to a process of this tree: the engine is not reaped (the caller holds
        // the lock), and a process it started is its child until the engine reaps it.
        unsafe { libc::kill(all[i], libc::SIGSTOP) };
        let kids = children_of(all[i]);
        all.extend(kids);
        i += 1;
    }
    for &p in all.iter().rev() {
        // SAFETY: as above; a stopped process cannot reap its children.
        unsafe { libc::kill(p, libc::SIGKILL) };
    }
    kill_group_of(pid);
}

/// Kills the process group the engine `pid` leads. Called only while the engine is not
/// reaped: until then its number names it, and with it the group of that number, which is
/// the engine's own (`setsid` in the child, or the run fails) or, before the child has got
/// that far, no group at all. It is never yewd's group.
fn kill_group_of(pid: i32) {
    // SAFETY: killpg on the unreaped child's number.
    unsafe { libc::killpg(pid, libc::SIGKILL) };
}

/// True when the child `pid` has exited and is still waiting to be reaped (`waitid` with
/// `WNOWAIT`: it is left as it is).
fn exited_unreaped(pid: i32) -> bool {
    // SAFETY: `info` is a zeroed siginfo the call fills; `pid` is this process's own child.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        ) == 0
            && info.si_pid() == pid
    }
}

/// Reads `r` to its end, keeping at most `max` bytes; `over_now` is called once, as soon as
/// more came than that (the rest is drained and dropped). `Ok(true)` when it was. The read
/// never blocks for good (Y-W13 §5.9, M1): `r` is made non-blocking and polled, and once
/// `stop` is set (the run is over and its processes are gone) what is still buffered is read
/// for at most [`READ_GRACE`] and the reader returns, even when a process the run left holds
/// the other end open.
fn read_bounded<R: std::io::Read + std::os::fd::AsRawFd>(
    mut r: R,
    max: usize,
    keep: &mut Vec<u8>,
    stop: &std::sync::atomic::AtomicBool,
    mut over_now: impl FnMut(),
) -> std::io::Result<bool> {
    use std::sync::atomic::Ordering;
    let fd = r.as_raw_fd();
    // SAFETY: fcntl on a descriptor `r` owns; only this reader uses its end.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    let mut buf = [0u8; 64 * 1024];
    let mut over = false;
    let mut stopped_at: Option<std::time::Instant> = None;
    loop {
        if stopped_at.is_none() && stop.load(Ordering::SeqCst) {
            stopped_at = Some(std::time::Instant::now());
        }
        if stopped_at.is_some_and(|t| t.elapsed() >= READ_GRACE) {
            return Ok(over);
        }
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(over),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if stopped_at.is_some() {
                    return Ok(over); // nothing left buffered
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one pollfd of a descriptor `r` owns.
                unsafe { libc::poll(&mut pfd, 1, 50) };
                continue;
            }
            Err(e) => return Err(e),
        };
        let room = max.saturating_sub(keep.len());
        keep.extend_from_slice(&buf[..n.min(room)]);
        if n > room && !over {
            over = true;
            over_now();
        }
    }
}

/// How long a reader of the engine's output goes on after the run is over ([`read_bounded`]).
const READ_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// The process limit of an engine run (`RLIMIT_NPROC`, Y-W13 §5.9): the processes this user
/// has now plus this margin, so a run that forks without end stops there instead of taking
/// the user's (and the machine's) process table. On Linux the limit counts threads, and the
/// engine's proving threads with them, so the margin there is larger.
#[cfg(target_os = "macos")]
const ENGINE_NPROC_MARGIN: usize = 256;
#[cfg(not(target_os = "macos"))]
const ENGINE_NPROC_MARGIN: usize = 2048;

/// The largest file an engine run may write (`RLIMIT_FSIZE`): far above its state file.
const ENGINE_FSIZE_MAX: u64 = 8 << 30;

/// Runs the engine with the key bundle `keys` (one line, ended by a newline) on a pipe the
/// child sees as fd 3, and one end of a socket pair as its fd 4; `serve` answers each request
/// line the child writes there, on a thread of its own, until the child has exited. Every
/// descriptor is made close-on-exec while `SPAWN_LOCK` is held for writing (no other spawn of
/// this process can fork in between); the child's `dup2` onto 3 and 4 clears the flag on its
/// copies only, and the child closes every descriptor from 5 up that is not close-on-exec
/// before exec. The child leads a session and process group of its own (`setsid`), is given
/// an environment of [`ENGINE_ENV`] only, and `TMPDIR` = `tmp` when one is given. The child
/// and every process under it or left in its group (its provers) are stopped when the run
/// passes `limits.timeout` or writes more than `limits.stdout_max` on its standard output; the
/// run is then an error. (The tests' form: default limits.)
#[cfg(test)]
fn run_engine(
    bin: &std::path::Path,
    args: &[String],
    keys: &[u8],
    serve: impl FnMut(&str) -> Value + Send,
) -> std::io::Result<std::process::Output> {
    run_engine_limited(bin, args, keys, EngineLimits::default(), None, None, serve)
}

thread_local! {
    /// Set on this thread when [`run_engine_limited`] has started the engine's process (sixth
    /// review round, 10: `-rescan` is asked again only when it never started).
    static ENGINE_STARTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`run_engine`] with its limits, its temporary directory, and `engine`, the engine's own
/// binary (the program itself, or the one a wrapper runs): when given, every process of that
/// binary that no live run owns is killed before the run starts and after it ends
/// (Y-W13 §5.9, M1; [`strays::sweep`]), and the run is refused while one is left. One left
/// after the run does not undo the run: its output is answered, with a warning on standard
/// error, and the next run is refused until the process is gone.
fn run_engine_limited(
    bin: &std::path::Path,
    args: &[String],
    keys: &[u8],
    limits: EngineLimits,
    tmp: Option<&std::path::Path>,
    engine: Option<&std::path::Path>,
    mut serve: impl FnMut(&str) -> Value + Send,
) -> std::io::Result<std::process::Output> {
    use std::io::{BufRead, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    if let Some(e) = engine {
        let left = strays::sweep(e);
        if !left.is_empty() {
            return Err(std::io::Error::other(format!(
                "a process of the Yugen engine that no run owns could not be stopped (pid {left:?}); \
                 no engine starts while one is left"
            )));
        }
    }
    // the engine's process limit: this user's processes now, plus a margin
    let nproc = (strays::mine() + ENGINE_NPROC_MARGIN) as libc::rlim_t;
    let (kr, kw, ours, theirs): (OwnedFd, OwnedFd, OwnedFd, OwnedFd) = {
        let _g = SPAWN_LOCK.write().unwrap_or_else(|e| e.into_inner());
        let mut p = [0i32; 2];
        // SAFETY: `p` has room for the two descriptors pipe() writes.
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (kr, kw) = (high_cloexec(p[0]), high_cloexec(p[1]));
        let mut sp = [0i32; 2];
        // SAFETY: `sp` has room for the two descriptors socketpair() writes.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (ours, theirs) = (high_cloexec(sp[0]), high_cloexec(sp[1]));
        (kr?, kw?, ours?, theirs?)
    };
    {
        // a key bundle is about 2.6 kB: inside the pipe buffer, so this never blocks
        let mut f = std::fs::File::from(kw);
        f.write_all(keys)?;
    }
    let (kfd, sfd) = (kr.as_raw_fd(), theirs.as_raw_fd());
    let own_session = limits.own_session;
    let mut cmd = std::process::Command::new(bin);
    cmd.args(args)
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| {
            k.to_str()
                .is_some_and(|k| ENGINE_ENV.contains(&k) || k.starts_with(ENGINE_ENV_PREFIX))
        }));
    if let Some(t) = tmp {
        cmd.env("TMPDIR", t);
    }
    // the bundlers and their credentials in the environment, never argv (yugen-bundler-first)
    if let Some(b) = ENGINE_BUNDLERS.get() {
        cmd.env(yewd_bundler_client::BUNDLERS_ENV, b);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // SAFETY: dup2, fcntl, close and sysconf are async-signal-safe; this runs in the child
    // between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            // a session and a process group of its own: no controlling terminal (nothing to
            // push input into), and no group shared with yewd (a signal to "its group" stays
            // among the engine and its provers); not on regtest with ENGINE_IN_GROUP_ENV
            if own_session && libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // a bound on the processes and the file size of the run (never above the
            // limits it would have had): a fork without end stops at the margin. The hard
            // limit is lowered to the soft one, so the engine cannot raise it back (fifth
            // review round, E)
            for (res, cap) in [
                (libc::RLIMIT_NPROC, nproc),
                (libc::RLIMIT_FSIZE, ENGINE_FSIZE_MAX as libc::rlim_t),
            ] {
                let mut rl: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(res, &mut rl) == 0 {
                    let v = rl.rlim_cur.min(cap);
                    rl.rlim_cur = v;
                    rl.rlim_max = v;
                    libc::setrlimit(res, &rl);
                }
            }
            if libc::dup2(kfd, 3) < 0 || libc::dup2(sfd, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let max = libc::sysconf(libc::_SC_OPEN_MAX);
            let max = if max > 0 {
                max.min(1 << 16) as i32
            } else {
                1024
            };
            for fd in 5..max {
                let fl = libc::fcntl(fd, libc::F_GETFD);
                // close-on-exec descriptors (std's own exec-error pipe among them) close at exec
                if fl >= 0 && fl & libc::FD_CLOEXEC == 0 {
                    libc::close(fd);
                }
            }
            Ok(())
        });
    }
    let child = spawn_guarded(&mut cmd);
    drop(kr);
    drop(theirs);
    let mut child = child?;
    ENGINE_STARTED.with(|c| c.set(true));
    // The façade keeps a descriptor of its own end for the shutdown below, so the shutdown is
    // always of this socket: the relay thread closes its copy when it returns, and a bare
    // descriptor number could by then name another file of this process.
    let stop = std::os::unix::net::UnixStream::from(ours);
    let relay_end = stop.try_clone()?;
    let (mut out, mut err) = (child.stdout.take(), child.stderr.take());
    let pid = child.id() as i32;
    // the child once reaped: its number may name another process from then on
    let reaped = std::sync::Mutex::new(false);
    let kill_group = || {
        let r = reaped.lock().unwrap_or_else(|e| e.into_inner());
        if !*r {
            // the child is not reaped (the lock is held), so its number is still the child's
            kill_tree(pid);
        }
    };
    let flooded = std::sync::atomic::AtomicBool::new(false);
    // set once the run is over and its strays are gone: the readers stop waiting
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(move || {
            let sock = relay_end;
            let Ok(mut w) = sock.try_clone() else { return };
            let mut r = std::io::BufReader::new(sock);
            loop {
                let mut line = String::new();
                match (&mut r).take(RELAY_LINE_MAX).read_line(&mut line) {
                    Ok(n) if n > 0 && line.ends_with('\n') => {}
                    _ => return, // closed, or a line past the limit
                }
                let mut ans = serve(line.trim_end()).to_string();
                ans.push('\n');
                if w.write_all(ans.as_bytes()).is_err() {
                    return;
                }
            }
        });
        let stdout = s.spawn(|| {
            let mut keep = Vec::new();
            if let Some(o) = out.take() {
                let _ = read_bounded(o, limits.stdout_max, &mut keep, &over, || {
                    flooded.store(true, std::sync::atomic::Ordering::SeqCst);
                    kill_group();
                });
            }
            keep
        });
        let stderr = s.spawn(|| {
            let mut keep = Vec::new();
            if let Some(e) = err.take() {
                let _ = read_bounded(e, limits.stderr_max, &mut keep, &over, || {});
            }
            keep
        });
        let deadline = std::time::Instant::now() + limits.timeout;
        let mut timed_out = false;
        let status = loop {
            if std::time::Instant::now() >= deadline {
                timed_out = true;
                kill_group();
            }
            let mut r = reaped.lock().unwrap_or_else(|e| e.into_inner());
            let st = if timed_out {
                child.wait().map(Some)
            } else if exited_unreaped(pid) {
                // the engine is over and not reaped yet, so its number still names its
                // group: whatever it left running there (a child that detached) ends now
                kill_group_of(pid);
                child.wait().map(Some)
            } else {
                Ok(None)
            };
            match st {
                Ok(Some(st)) => {
                    *r = true;
                    break Ok(st);
                }
                Ok(None) => {
                    drop(r);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => {
                    *r = true;
                    break Err(e);
                }
            }
        };
        // the child is gone: whatever still holds its end, the relay stops here
        let _ = stop.shutdown(std::net::Shutdown::Both);
        // a process of the run that left its tree and its group (a double fork with a
        // session of its own) ends here; then the readers stop waiting for the pipes it
        // may hold
        let left = engine.map(strays::sweep_after_run).unwrap_or_default();
        over.store(true, std::sync::atomic::Ordering::SeqCst);
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        let status = status?;
        if !left.is_empty() {
            // the run's own output stands (a payment it made is not lost to the caller); the
            // next run's sweep comes first and refuses to start while one is still there
            eprintln!(
                "yewd: WARNING: a process the Yugen engine left could not be stopped (pid \
                 {left:?}); no engine starts while one is left"
            );
        }
        if timed_out {
            return Err(std::io::Error::other(format!(
                "the Yugen engine ran past {} s and was stopped (-yugentimeout); a chain scan \
                 keeps its progress every {} blocks, so the next call goes on from there",
                limits.timeout.as_secs(),
                SCAN_CHECKPOINT_BLOCKS
            )));
        }
        if flooded.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other(format!(
                "the Yugen engine wrote more than {} bytes of answer and was stopped",
                limits.stdout_max
            )));
        }
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    })
}

/// Constant-time equality of two hex strings (no early exit on the first differing byte).
fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The largest file the façade reads whole from the engine's directory. The engine's state
/// file is not one of them any more (fifth review round, H): the façade reads its two leading
/// fields by streaming ([`wallet_head`]) and the account's rows from `summary.json`.
pub const ENGINE_FILE_MAX: u64 = 256 << 20;

fn read_or_absent(p: &std::path::Path) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    read_regular(p, ENGINE_FILE_MAX)
}

/// How much of the engine's state file the façade reads for its leading fields (sixth review
/// round, 10): the engine writes `seed_fp` (an earlier version's `seed`) before the note
/// tree's `leaves`, a few hundred bytes in. A file whose fields are not found before `leaves`
/// within this prefix is refused as damaged; no string in it can be longer than the prefix.
const WALLET_HEAD_MAX: u64 = 1 << 20;

/// The two fields of the engine's `wallet.json` the façade reads (fifth review round, H): an
/// earlier yewd's plain `seed` and the account's `seed_fp`. Opened as [`read_regular`] opens:
/// no link followed, no FIFO waited on, a regular file only. `None`: no file.
#[derive(Default)]
pub(crate) struct WalletHead {
    pub seed: Option<yew_core::keys::SecretString>,
    pub seed_fp: Option<String>,
    /// The state's stamp (seventh round, D): the summary that stands for this state carries
    /// the same value. `None` in an earlier engine's file.
    pub stamp: Option<String>,
}

/// Reads the top-level fields of the state file up to `leaves` (the note tree, which comes
/// after the fields the façade needs) and keeps `seed` and `seed_fp`.
struct HeadVisitor<'a>(&'a mut WalletHead, &'a mut bool);

impl<'de> serde::de::Visitor<'de> for HeadVisitor<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the engine's state")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<(), A::Error> {
        while let Some(k) = m.next_key::<String>()? {
            match k.as_str() {
                "seed" => {
                    self.0.seed = m
                        .next_value::<Option<String>>()?
                        .map(yew_core::keys::SecretString::new)
                }
                "seed_fp" => self.0.seed_fp = m.next_value()?,
                "stamp" => self.0.stamp = m.next_value()?,
                // everything the façade needs comes before the note tree
                "leaves" => {
                    *self.1 = true;
                    return Ok(());
                }
                _ => {
                    m.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        *self.1 = true;
        Ok(())
    }
}

pub(crate) fn wallet_head(p: &std::path::Path) -> Result<Option<WalletHead>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "{}: {e} (a symbolic link is not followed)",
                p.display()
            ))
        }
    };
    let m = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    let mut head = WalletHead::default();
    let mut done = false;
    let mut de = serde_json::Deserializer::from_reader(f.take(WALLET_HEAD_MAX));
    // stopping at `leaves` leaves the rest unread: the parser's own error then is expected
    let _ = serde::Deserializer::deserialize_map(&mut de, HeadVisitor(&mut head, &mut done));
    if !done {
        return Err(format!(
            "{}: damaged (its leading fields are not where the engine writes them)",
            p.display()
        ));
    }
    Ok(Some(head))
}

/// Reads the file `p` as the façade reads every file the engine can write (third review
/// round, low items): a symbolic link is not followed (`O_NOFOLLOW`), the open never waits
/// (`O_NONBLOCK`: a FIFO the engine planted does not hang the façade), only a regular file is
/// read, and at most `max` bytes (a link to `/dev/zero` or a growing file does not exhaust
/// it). `None`: no such file; anything else that is not a regular file of at most `max`
/// bytes is an error, never "nothing there".
pub fn read_regular(
    p: &std::path::Path,
    max: u64,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "{}: {e} (a symbolic link is not followed)",
                p.display()
            ))
        }
    };
    let m = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    if m.len() > max {
        return Err(format!("{}: larger than {max} bytes", p.display()));
    }
    let mut b = zeroize::Zeroizing::new(Vec::with_capacity(m.len() as usize));
    f.take(max + 1)
        .read_to_end(&mut b)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if b.len() as u64 > max {
        return Err(format!("{}: larger than {max} bytes", p.display()));
    }
    Ok(Some(b))
}

/// A Yugen seed an earlier yewd left in the engine's directory (decision record Y-W13 §5.2):
/// the content of `legacy-seed.sealed` (which the signer opens itself, under the phrase's own
/// Yugen seed), else a seed still in `wallet.json` in the clear (older still), each with the
/// digest the migration record keeps of it: SHA-256 of the sealed file, or the plain seed's
/// fingerprint. Any read error other than "not found" is an error, never "nothing there".
fn legacy_found(dir: &std::path::Path) -> Result<Option<(String, yewd_proto::YugenAdopt)>, String> {
    use yewd_proto::{Secret, YugenAdopt};
    // a sealed seed is a few hundred bytes
    if let Some(b) = read_regular(&dir.join("legacy-seed.sealed"), 64 << 10)? {
        let digest = format!("sealed:{}", hex::encode(yew_core::keys::sha256(&b)));
        return Ok(Some((
            digest,
            YugenAdopt::Sealed {
                blob: hex::encode(&b[..]),
            },
        )));
    }
    let Some(head) = wallet_head(&dir.join("wallet.json"))? else {
        return Ok(None);
    };
    Ok(match head.seed {
        Some(seed) => {
            let digest = format!("plain:{}", seed_fp(&seed_from_hex(&seed)?));
            Some((
                digest,
                YugenAdopt::Plain {
                    seed: Secret::new(seed.to_string()),
                    passphrase: None,
                },
            ))
        }
        _ => None,
    })
}

fn save_new(p: &std::path::Path, text: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .and_then(|mut f| f.write_all(text).and_then(|_| f.sync_all()))
}

/// The migration record (finding B): `none` (this wallet had no seed of an earlier yewd when
/// this version first saw it: none is ever taken from the engine's directory), `pending:<digest>`
/// (it had exactly that one, to be moved once), or `done`. The record is made the first time
/// this version sees the wallet, at start, before it has run an engine; it lives beside the
/// engine's directory, where a confined engine cannot write. The engine's own files are never
/// again a reason to adopt a seed: a `seed` or a `legacy-seed.sealed` that appears there later
/// (a compromised engine writes its own directory) is not moved anywhere.
fn migration_load(dir: &std::path::Path, marker: &std::path::Path) -> Result<String, String> {
    for _ in 0..2 {
        if let Some(b) = read_or_absent(marker)? {
            let v: Value =
                serde_json::from_slice(&b).map_err(|_| format!("{}: damaged", marker.display()))?;
            return v["state"]
                .as_str()
                .map(String::from)
                .ok_or_else(|| format!("{}: damaged", marker.display()));
        }
        let state = match legacy_found(dir)? {
            Some((digest, _)) => format!("pending:{digest}"),
            None => "none".to_string(),
        };
        if let Some(d) = marker.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        match save_new(marker, json!({ "state": state }).to_string().as_bytes()) {
            Ok(()) => return Ok(state),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {} // another call made it
            Err(e) => return Err(format!("{}: {e}", marker.display())),
        }
    }
    Err(format!("{}: cannot be read", marker.display()))
}

fn migration_done(marker: &std::path::Path) -> Result<(), String> {
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let tmp = marker.with_extension(format!("json.tmp-{}", hex::encode(r)));
    let done = save_new(&tmp, json!({"state": "done"}).to_string().as_bytes())
        .and_then(|_| std::fs::rename(&tmp, marker));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(|e| format!("{}: {e}", marker.display()))
}

/// True while a seed an earlier yewd left is still to be moved into the signer (the wallet's
/// dump and import wait for it: `yewd_wallet::admin::YugenSealed::pending`). Reads the record
/// only; it takes no lock, so it may be called with the wallet's mutex held.
pub fn migration_pending() -> Result<bool, String> {
    match CFG.get() {
        Some(c) => Ok(migration_load(&c.dir, &c.migration)?.starts_with("pending:")),
        None => Ok(false),
    }
}

/// Moves the seed the migration record names into the signer (`adopt`), then removes the
/// façade's copy and closes the record. Called with the engine lock held and the wallet
/// unlocked. Each step can be repeated after a crash (finding E): the signer answers a seed
/// it holds already as adopted; the copy is removed by a rename (or an unlink) first and its
/// old blocks are overwritten afterwards; the record is closed last.
fn migrate_in(
    dir: &std::path::Path,
    marker: &std::path::Path,
    adopt: &dyn Fn(yewd_proto::YugenAdopt) -> Result<(), String>,
) -> Result<(), String> {
    let state = migration_load(dir, marker)?;
    let Some(want) = state.strip_prefix("pending:") else {
        return Ok(());
    };
    match legacy_found(dir)? {
        // gone: removed by a run that stopped before it closed the record (the signer holds
        // the seed), or by someone else (then there is nothing left to move)
        None => {}
        Some((digest, _)) if digest != want => {
            return Err(format!(
                "the Yugen seed an earlier yewd left in {} is not the one recorded when this version first started: \
                 it is not moved into the signer. Restore the file, or remove it to go on with the account the signer holds",
                dir.display()
            ));
        }
        Some((_, a)) => {
            adopt(a).map_err(|e| {
                if e.contains("role") || e.contains("-norpcpassphrase") || e.contains("passphrase")
                {
                    format!(
                        "a Yugen seed of an earlier yewd waits in {} and the signer takes it from its operator only \
                         (always under -norpcpassphrase; a plain seed into an encrypted wallet in every install): \
                         if this wallet was used with an earlier yewd, run `yewd-signer -datadir=<dir> adopt \
                         -from={}/<legacy-seed.sealed or wallet.json>` (or -socket=<socket>) as the operator; \
                         if it was not, remove that file: nothing put it there that you asked for ({e})",
                        dir.display(),
                        dir.display()
                    )
                } else {
                    e
                }
            })?;
            legacy_remove(dir)?;
        }
    }
    migration_done(marker)
}

/// The file `p` opened for writing if it is a regular file with one link (no symbolic link
/// followed): the handle through which its blocks are overwritten once its name is gone.
fn open_to_scrub(p: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .ok()?;
    f.metadata()
        .ok()
        .filter(|m| m.file_type().is_file() && m.nlink() == 1)
        .map(|_| f)
}

/// Overwrites an open file's blocks with zeros (best effort against a plain undelete;
/// copy-on-write file systems and SSD remapping can keep old blocks).
fn scrub(mut f: std::fs::File) {
    use std::io::Write;
    let n = f.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    let _ = f.write_all(&vec![0u8; n]).and_then(|_| f.sync_all());
}

/// Removes the façade's copy of a seed the signer now holds, in the order of the engine's own
/// `write_private`: the name goes first (an unlink, or a rename of the new state over it),
/// the directory is synced, and only then is the old inode, still open, overwritten. A crash
/// leaves either the old file whole (the move is repeated) or no copy.
fn legacy_remove(dir: &std::path::Path) -> Result<(), String> {
    let sync_dir = || {
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    };
    let p = dir.join("legacy-seed.sealed");
    if p.exists() {
        let old = open_to_scrub(&p);
        std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        sync_dir();
        if let Some(f) = old {
            scrub(f);
        }
        return Ok(());
    }
    // the plain seed of an old state file: the same state without it, with the seed's
    // fingerprint (the engine's identity check) when the file predates that field
    let p = dir.join("wallet.json");
    // only a file that holds a seed is rewritten (read whole then, as large as it is)
    if wallet_head(&p)?.is_none_or(|h| h.seed.is_none()) {
        return Ok(());
    }
    // an earlier version's file (a plain seed predates the summary and large chains): read
    // whole up to the façade's cap, never more (sixth review round, 10)
    let Some(b) = read_regular(&p, ENGINE_FILE_MAX)? else {
        return Ok(());
    };
    let mut v = serde_json::from_slice::<Value>(&b)
        .map_err(|_| "wallet.json: damaged (not JSON)".to_string())?;
    let Some(o) = v.as_object_mut() else {
        return Ok(());
    };
    let Some(Value::String(seed)) = o.remove("seed") else {
        return Ok(());
    };
    let seed = yew_core::keys::SecretString::new(seed);
    if o.get("seed_fp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        let raw = seed_from_hex(&seed)?;
        o.insert("seed_fp".into(), json!(seed_fp(&raw)));
    }
    let text = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?);
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("wallet.json.tmp-{}", hex::encode(r)));
    save_new(&tmp, &text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let old = open_to_scrub(&p);
    if let Err(e) = std::fs::rename(&tmp, &p) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", p.display()));
    }
    sync_dir();
    if let Some(f) = old {
        scrub(f);
    }
    Ok(())
}

/// The seed an earlier yewd left moves into the signer now, if one is on record and the wallet
/// is unlocked (the façade calls this before a dump or an import, which wait for it).
pub async fn migrate_now() -> Result<(), String> {
    let (Some(c), Some(w)) = (CFG.get(), WALLET.get().cloned()) else {
        return Ok(());
    };
    if !migration_load(&c.dir, &c.migration)?.starts_with("pending:") {
        return Ok(());
    }
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        migrate_in(&c.dir, &c.migration, &|a| {
            handle.block_on(w.yugen_adopt(a)).map_err(|e| e.message)
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// ycashd `SeedFromHex` (`src/wallet/yugenaccount.cpp`): 64 to 128 hex characters, even.
fn seed_from_hex(h: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let bad = || {
        format!(
            "bad Yugen seed ({} hex characters, need 64 to 128)",
            h.len()
        )
    };
    if h.len() < 64 || h.len() > 128 || !h.len().is_multiple_of(2) {
        return Err(bad());
    }
    hex::decode(h)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| bad())
}

/// The engine's `seed_fingerprint` (`yewd-yugen` `store.rs`, ycashd `FingerprintHex`).
fn seed_fp(seed: &[u8]) -> String {
    hex::encode(
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"Ycash_YugenSd_FP")
            .hash(seed)
            .as_bytes(),
    )
}

/// `z_importwallet` of a dump with a `yugenseed=` line (ycashd's or yewd's; ycashd
/// `yugenwallet::RestoreSeed`): whether the signer has to adopt `seed_hex`. `held` is the
/// fingerprint of the account's seed now (the signer's `yugen_view_keys` gives it; the seed
/// itself stays there). The same seed needs nothing (`false`); another one is adopted (`true`)
/// unless this wallet already has an account made with another seed (ycashd's refusal, word
/// for word; the signer refuses the same way when it holds an adopted seed already).
pub fn import_check(held: &str, seed_hex: &str) -> Result<bool, String> {
    let c = CFG.get().ok_or(
        "the Yugen engine is not configured: the dump's yugenseed line cannot be restored",
    )?;
    import_check_in(&c.dir, held, seed_hex)
}

fn import_check_in(dir: &std::path::Path, held: &str, seed_hex: &str) -> Result<bool, String> {
    const OTHER: &str = "a Yugen account with another seed exists in this wallet";
    let given = seed_from_hex(seed_hex)?;
    if ct_eq_str(held, &seed_fp(&given)) {
        return Ok(false);
    }
    // no engine lock: the caller holds the wallet's mutex (lock order, finding D), and the
    // engine replaces its state file by a rename, so a read sees one whole version
    if let Some(h) = wallet_head(&dir.join("wallet.json"))? {
        let fp = h.seed_fp.unwrap_or_default();
        if fp != seed_fp(&given) {
            return Err(OTHER.into());
        }
    }
    Ok(true)
}

/// The fee of the Sapling leg of a Yugen -> Sapling payment (a transparent-input, one-output
/// Sapling transaction at the default fee, as ycashd's z_sendmany from a P2PKH address).
pub const SAPLING_HOP_FEE: u64 = 1000;

/// The fixed sync schedule (spec §17.8 item 1, addendum ruling 16): yewd runs the engine's
/// scheduled `sync` after each block of height `h ≡ 0 (mod 16)`, at a delay drawn afresh from
/// `[0, max_delay]` seconds (60 by §17.8; `-yugensyncdelay` lowers it for a devnet), and never
/// on a user's call. `tip` reads the backend's height.
pub fn spawn_scheduler<T, TF>(max_delay: u64, tip: T)
where
    T: Fn() -> TF + Send + 'static,
    TF: std::future::Future<Output = Option<u32>> + Send,
{
    tokio::spawn(async move {
        let mut done: Option<u32> = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let Some(h) = tip().await else { continue };
            let b = h / 16 * 16;
            if done.is_some_and(|d| d >= b) {
                continue;
            }
            let wait = {
                let mut r = [0u8; 8];
                let _ = getrandom::getrandom(&mut r);
                u64::from_le_bytes(r) % (max_delay + 1)
            };
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            match engine_as("sync", json!([]), Ctx::Queue).await {
                Ok(v) if v.get("retry") == Some(&Value::Bool(true)) => {} // hosts not at the boundary yet
                Ok(v) => {
                    done = Some(b);
                    if v.get("session") == Some(&Value::Bool(true)) {
                        eprintln!("yewd: Yugen scheduled sync at boundary {b}: {v}");
                    }
                }
                // a locked wallet's signer gives no keys to sync with: the sync waits for walletpassphrase
                Err((-13, _)) => {}
                Err((_, m)) => eprintln!("yewd: Yugen scheduled sync at boundary {b} failed: {m}"),
            }
        }
    });
}

/// The façade's list of the account's addresses (sixth review round, 5; seventh, C), in
/// `<netdir>/yugen-addresses.json` beside the queued payments' record, outside the engine's
/// directory: written only after the signer confirmed an address, for the account seed
/// `seed_fp`. It holds the account's **static** address texts only (the short form, a full
/// form): an address that carries a payment request (a one-time address) is confirmed by the
/// signer each time it is asked about and never listed, so one-time addresses cannot fill the
/// list. Listings and rows use the list alone; nothing the engine writes is shown or trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OwnList {
    #[serde(default)]
    seed_fp: String,
    #[serde(default)]
    addresses: Vec<String>,
    /// Every entry of an earlier yewd's list in the engine's directory was decided
    /// (confirmed and listed, or refused by the signer and dropped): it is never read again.
    #[serde(default)]
    migrated: bool,
    /// Lines of that list decided so far (the migration goes on from here at the next call).
    #[serde(default)]
    migrate_next: usize,
}

/// The most addresses on the list (static addresses only: one per mailbox-host setting and
/// text form in practice).
const OWN_LIST_MAX: usize = 4096;
/// The largest list file the façade reads; a larger one is an error.
const OWN_LIST_BYTES: u64 = 1 << 20;
/// The largest list of an earlier yewd the migration reads.
const OLD_LIST_BYTES: u64 = 4 << 20;
/// Entries of an earlier yewd's list decided per call (each is one signer request; the
/// migration goes on at the next call, so no read RPC waits for dozens of them).
const OWN_MIGRATE_STEP: usize = 8;
/// One-time addresses confirmed in this process and remembered (cleared when full).
const OWN_CONFIRMED_MAX: usize = 4096;

/// The account's addresses confirmed in this process, with the seed fingerprint they were
/// confirmed for (cleared when the account's seed changes).
static OWN_CONFIRMED: std::sync::Mutex<(String, std::collections::BTreeSet<String>)> =
    std::sync::Mutex::new((String::new(), std::collections::BTreeSet::new()));

/// Every read-modify-write of the list holds this.
static OWN_LIST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The list: empty when there is no file; an **error** when the file cannot be read, is not
/// a regular file, is larger than [`OWN_LIST_BYTES`] or does not parse (seventh round, C: a
/// list that cannot be read is never taken for an empty one, which would be migrated and
/// written again over it).
fn own_list_load(p: &std::path::Path) -> Result<OwnList, (i64, String)> {
    let bad = |e: String| {
        (
            -4,
            format!(
                "Yugen: the address list {e}: the account's addresses cannot be listed until it is repaired \
                 or removed by hand (it is rebuilt from the signer's confirmations)"
            ),
        )
    };
    match read_regular(p, OWN_LIST_BYTES).map_err(bad)? {
        None => Ok(OwnList::default()),
        Some(b) => serde_json::from_slice(&b).map_err(|_| bad(format!("{}: damaged", p.display()))),
    }
}

fn own_list_save(p: &std::path::Path, l: &OwnList) -> Result<(), (i64, String)> {
    let text = serde_json::to_vec(l).map_err(|e| (-1, e.to_string()))?;
    write_synced(p, &text)
        .map_err(|e| (-4, format!("Yugen: the address list {}: {e}", p.display())))
}

/// One read-modify-write of the list under [`OWN_LIST_LOCK`], brought to the seed `fp` first
/// (a list of another seed is emptied; its migration state is kept). Written when changed.
fn own_list_update<T>(
    p: &std::path::Path,
    fp: &str,
    f: impl FnOnce(&mut OwnList) -> Result<T, (i64, String)>,
) -> Result<T, (i64, String)> {
    let _g = OWN_LIST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before = own_list_load(p)?;
    let mut l = before.clone();
    if l.seed_fp != fp {
        l.seed_fp = fp.to_string();
        l.addresses.clear();
    }
    let v = f(&mut l)?;
    if l != before {
        own_list_save(p, &l)?;
    }
    Ok(v)
}

/// The account's seed fingerprint, from the signer (refused with -13 while locked).
async fn account_fp() -> Result<String, (i64, String)> {
    let w = WALLET
        .get()
        .ok_or((-1, "yugen engine: no wallet".to_string()))?
        .clone();
    w.yugen_view_keys()
        .await
        .map(|k| k.seed_fp.clone())
        .map_err(|e| (e.code, e.message))
}

/// The signer's answer for one address, or why it could not be had.
type ConfirmedResult = Result<Confirmed, (i64, String)>;

/// What the signer said of one address.
enum Confirmed {
    /// The account's; `true` when its text carries a payment request (not listed).
    Own(bool),
    /// Not the account's: decided.
    NotOwn,
}

/// Asks the signer whether `address` is the account's (`full`: the engine's full static
/// address, which a short form is checked against) and whether its text carries a payment
/// request. An error (a locked wallet, the signer out of reach) decides nothing.
async fn signer_confirms(address: &str, full: Option<String>) -> Result<Confirmed, (i64, String)> {
    let c = CFG
        .get()
        .ok_or((-1, "yugen engine not configured".to_string()))?;
    let w = WALLET
        .get()
        .ok_or((-1, "yugen engine: no wallet".to_string()))?
        .clone();
    match w.yugen_own_address(address, full, c.hosts.clone()).await {
        Ok(true) => {
            // a text the signer cannot read the request bit of is not listed
            let request = w.yugen_recipient(address).await.is_none_or(|r| r.request);
            Ok(Confirmed::Own(request))
        }
        Ok(false) => Ok(Confirmed::NotOwn),
        Err(e) => Err((e.code, e.message)),
    }
}

/// The lines of an earlier yewd's list that have the form of an address, in order.
fn old_list_lines(text: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(text)
        .lines()
        .filter(|a| crate::yugen_account::address_text_ok(a))
        .map(String::from)
        .collect()
}

/// One step of the migration of an earlier yewd's list (seventh round, C), pure but for
/// `decide` (the signer's answer for one address): at most [`OWN_MIGRATE_STEP`] lines from
/// `l.migrate_next` on. A confirmed static address is listed, one the signer refuses (or a
/// one-time address) is dropped: both are decided. An error stops the step there, and the
/// line stays for the next call. `migrated` is set only when every line was decided.
fn own_migrate_step(
    l: &mut OwnList,
    old: &[String],
    decide: &mut dyn FnMut(&str) -> ConfirmedResult,
) {
    let mut done = 0;
    while l.migrate_next < old.len() && done < OWN_MIGRATE_STEP {
        let a = &old[l.migrate_next];
        match decide(a) {
            Ok(Confirmed::Own(false)) => {
                if !l.addresses.iter().any(|x| x == a) && l.addresses.len() < OWN_LIST_MAX {
                    l.addresses.push(a.clone());
                }
            }
            Ok(Confirmed::Own(true)) => {}
            Ok(Confirmed::NotOwn) => {
                eprintln!("yewd: an address of the earlier list is not the account's: dropped");
            }
            // not decided: tried again at the next call
            Err(_) => return,
        }
        l.migrate_next += 1;
        done += 1;
    }
    if l.migrate_next >= old.len() {
        l.migrated = true;
    }
}

/// The account's addresses on the façade's list (sixth review round, 5; seventh, C). While
/// the wallet is unlocked the list is first brought to the account's seed (a list of another
/// seed is emptied) and an earlier yewd's list in the engine's directory is migrated, a few
/// entries per call ([`own_migrate_step`]). While locked: the list as it stands. A list that
/// cannot be read is an error.
pub async fn own_addresses() -> Result<Vec<String>, (i64, String)> {
    let Some(c) = CFG.get() else {
        return Ok(Vec::new());
    };
    let Ok(fp) = account_fp().await else {
        let _g = OWN_LIST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        return Ok(own_list_load(&c.addresses)?.addresses);
    };
    let state = own_list_update(&c.addresses, &fp, |l| Ok(l.clone()))?;
    if state.migrated {
        return Ok(state.addresses);
    }
    // the earlier list: one that cannot be read is said so, once, and not migrated (its
    // addresses are the engine's claims; each is confirmed again when it is used)
    let old = match read_regular(
        &c.dir.join(crate::yugen_account::OLD_ADDR_FILE),
        OLD_LIST_BYTES,
    ) {
        Ok(b) => old_list_lines(&b.unwrap_or_default()),
        Err(e) => {
            eprintln!(
                "yewd: the earlier address list {e}: nothing is migrated from it (an address of the account \
                 is confirmed again when it is used)"
            );
            Vec::new()
        }
    };
    // the signer's answers for the next few lines, asked outside the list lock
    let mut answers = Vec::new();
    if state.migrate_next < old.len() {
        // one engine call for the step: the full static address a short form is checked against
        let full = engine("staticaddress", json!([]))
            .await
            .ok()
            .and_then(|v| v.get("address").and_then(Value::as_str).map(String::from));
        for a in old.iter().skip(state.migrate_next).take(OWN_MIGRATE_STEP) {
            let r = match &full {
                Some(_) => signer_confirms(a, full.clone()).await,
                None => Err((-1, "the engine answered no static address".to_string())),
            };
            let stop = r.is_err();
            answers.push(r);
            if stop {
                break;
            }
        }
    }
    let from = state.migrate_next;
    own_list_update(&c.addresses, &fp, |l| {
        // another call may have gone on meanwhile: the answers are for lines `from..`
        if l.migrate_next == from && !l.migrated {
            let mut it = answers.into_iter();
            own_migrate_step(l, &old, &mut |_| {
                it.next().unwrap_or(Err((-1, "not asked".into())))
            });
        }
        Ok(l.addresses.clone())
    })
}

/// Fifth review round, I; sixth, 5; seventh, C: an address the engine made is handed to the
/// user (or trusted as the account's) only once the signer confirms from its own keys that
/// it is the account's static address 0 with the façade's configured mailbox hosts and the
/// flags the signer derives (encapsulation key included; a short form with the full address
/// it names, the engine's `staticaddress`), with a payment request of the account's if any.
/// A static address is then added to the façade's list; one with a payment request is not
/// listed (it is confirmed again when asked about). Refused while the wallet is locked. The
/// confirmed cache and the list are cleared when the account's seed changes.
pub async fn confirm_own(address: &str) -> Result<(), (i64, String)> {
    let c = CFG
        .get()
        .ok_or((-1, "yugen engine not configured".to_string()))?;
    let fp = account_fp().await?;
    let cached = {
        let mut g = OWN_CONFIRMED.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != fp {
            *g = (fp.clone(), Default::default());
        }
        g.1.contains(address)
    };
    if cached {
        return Ok(());
    }
    let full = engine("staticaddress", json!([]))
        .await?
        .get("address")
        .and_then(Value::as_str)
        .map(String::from);
    match signer_confirms(address, full).await? {
        Confirmed::Own(request) => {
            if !request {
                own_list_update(&c.addresses, &fp, |l| own_list_add(l, address))?;
            }
            let mut g = OWN_CONFIRMED.lock().unwrap_or_else(|e| e.into_inner());
            if g.0 == fp {
                if g.1.len() >= OWN_CONFIRMED_MAX {
                    g.1.clear();
                }
                g.1.insert(address.to_string());
            }
            Ok(())
        }
        Confirmed::NotOwn => Err((
            -4,
            "Yugen: the address the engine made is not this wallet's Yugen account's (the signer does not \
             confirm it with this wallet's keys and mailbox hosts): it is not handed out"
                .into(),
        )),
    }
}

/// True when `address` is the account's: on the façade's list, or (an address with a payment
/// request, which is not listed; the wallet unlocked) confirmed by the signer now.
///
/// A list that cannot be read is the caller's error (eighth review round, 5): "not this
/// wallet's address" would be a wrong answer.
pub async fn is_own(address: &str) -> Result<bool, (i64, String)> {
    if address.is_empty() {
        return Ok(false);
    }
    let l = own_addresses().await?;
    Ok(l.iter().any(|x| x == address)
        || (crate::yugen_account::address_text_ok(address) && confirm_own(address).await.is_ok()))
}

/// Adds the confirmed static address `address` to `l`.
fn own_list_add(l: &mut OwnList, address: &str) -> Result<(), (i64, String)> {
    if l.addresses.iter().any(|x| x == address) {
        return Ok(());
    }
    if l.addresses.len() >= OWN_LIST_MAX {
        return Err((
            -4,
            format!("Yugen: {OWN_LIST_MAX} addresses are listed already"),
        ));
    }
    l.addresses.push(address.to_string());
    Ok(())
}

/// An engine answer that is an address, confirmed as the account's before it is returned.
async fn confirmed_address(v: Value) -> Result<Value, (i64, String)> {
    let a = v
        .as_str()
        .ok_or((-4, "Yugen: the engine answered no address".to_string()))?;
    confirm_own(a).await?;
    Ok(v)
}

/// Maps the RPC names to engine methods. `wallet(method, params)` calls this yewd's own
/// (transparent and Sapling) wallet: `yugen_send` to a Sapling address forwards with
/// `z_sendmany`. `yugen_shield` is a deposit over the wallet's transparent coins (YW-1).
pub async fn call<W, Fut>(
    method: &str,
    params: Vec<Value>,
    wallet: W,
) -> Result<Value, (i64, String)>
where
    W: Fn(String, Vec<Value>) -> Fut,
    Fut: std::future::Future<Output = Result<Value, (i64, String)>>,
{
    match method {
        // The one Yugen address (ruling 15): the short form by default; [{"onetime": true}] adds a
        // fresh payment request. ({"reusable": true} is accepted and is the default.)
        "yugen_getaddress" => confirmed_address(engine("getaddress", json!(params)).await?).await,
        // a new one-time address (short + fresh request), as getaddress [{"onetime": true}]
        "yugen_newaddress" | "yugen_getnewaddress" => {
            confirmed_address(engine("newaddress", json!([])).await?).await
        }
        // The reads below are the ENGINE's own answers (eighth review round, 3): marked
        // ([`engine_read`]), so no text in them reads as yewd's.
        "yugen_getbalance" => engine("getbalance", json!([])).await.map(engine_read),
        // spendable, pending (found, not yet anchored; change), outgoing_pending, the schedule
        "yugen_getbalances" => engine("getbalances", json!([])).await.map(engine_read),
        "yugen_listreceived" | "yugen_listnotes" => {
            engine("listreceived", json!([])).await.map(engine_read)
        }
        // never a host session on demand (ruling 16): the chain scan and the schedule's state
        "yugen_sync" => engine("syncstatus", json!([])).await.map(engine_read),
        // the chain scan again from activation (recovery after a reorganisation deeper than
        // the engine keeps, without deleting files by hand; `-rescan` does it at the first call)
        "yugen_rescan" => engine("rescan", json!([])).await.map(engine_read),
        // the transfers this wallet submitted: submitted, mined or unmined (past their expiry)
        // The ENGINE's own list (seventh round, A6): nothing in it is checked by yewd, and
        // every row says so. What yewd itself knows is `yugen_listsigned`.
        "yugen_listsubmitted" => engine("listsubmitted", json!([])).await.map(engine_read),
        // the façade's own record of queued payments: waiting, signed, failed, expired
        "yugen_listqueued" => match CFG.get() {
            Some(c) => intents_list(&c.intents).map_err(|e| (-4, e)),
            None => Err((-1, "Yugen is not configured".to_string())),
        },
        "yugen_status" => engine("status", json!(params)).await.map(engine_read),
        "yugen_send" => {
            // [to, amount, {"route": "leaf", "memo": text}] or [to, amount, memo text]
            let opt = params.get(2);
            if let Some(r) = opt.and_then(|o| o.get("route")).and_then(Value::as_str) {
                if r != "leaf" {
                    return Err((-8, format!("route {r}: only \"leaf\" at M1")));
                }
            }
            let memo = match opt {
                Some(Value::String(m)) => Value::String(m.clone()),
                Some(o) => o.get("memo").cloned().unwrap_or(Value::Null),
                None => Value::Null,
            };
            // seventh review round, A2, A3: {"pay_while_undecided": true} replaces the
            // undecided payments, {"pay_again": true} pays an identical payment a second time
            let opts = PayOpts::of(opt);
            let to = params.first().cloned().unwrap_or(Value::Null);
            let amount = params.get(1).cloned().unwrap_or(Value::Null);
            let to = to
                .as_str()
                .ok_or((-8, "yugen_send [to, amount, memo?]".to_string()))?;
            if is_sapling(&wallet, to).await {
                return to_sapling(&wallet, to, &amount, &memo, opts).await;
            }
            let z = zats_of(&amount).ok_or((-3, "Invalid amount".to_string()))?;
            // a txid, or for a short address not resolved yet the queued payment (ruling 16)
            send(to, z, memo.as_str().unwrap_or(""), opts)
                .await
                .map(txid_or_all)
        }
        "yugen_withdraw" => {
            // [taddr (P2PKH or post-quantum sqs/sqf), amount]; a Sapling address is refused by the engine
            let to = params
                .first()
                .and_then(Value::as_str)
                .ok_or((-8, "yugen_withdraw [taddr, amount]".to_string()))?;
            if params
                .get(2)
                .and_then(Value::as_str)
                .is_some_and(|m| !m.is_empty())
            {
                return Err((-4, "memo refused: a transparent output carries no memo (a memo needs a static Yugen address or a Sapling address)".into()));
            }
            let z = zats_of(params.get(1).unwrap_or(&Value::Null))
                .ok_or((-3, "Invalid amount".to_string()))?;
            // [taddr, amount, memo?, {"pay_while_undecided": true, "pay_again": true}] (the
            // options object third or fourth)
            let opts = PayOpts::of(params.iter().skip(2).find(|o| o.is_object()));
            withdraw(to, z, opts).await.map(txid_or_all)
        }
        // the façade's own record of the transfers it had signed, each decided by its node
        "yugen_listsigned" => {
            let c = CFG
                .get()
                .ok_or((-1, "Yugen is not configured".to_string()))?;
            let tip = crate::yugen_account::node("getblockcount", json!([]))
                .await
                .ok()
                .and_then(|h| h.as_u64())
                .and_then(|h| u32::try_from(h).ok());
            let log = signed_log_path(&c.intents);
            let handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                let node =
                    |m: &str, p: Value| handle.block_on(crate::yugen_account::node(m, p)).ok();
                signed_list(&log, tip, &node)
            })
            .await
            .map_err(|e| (-1, e.to_string()))?
            .map_err(|e| (-4, format!("Yugen: {e}")))
        }
        // a waiting queued payment is removed: it is never signed
        "yugen_cancelqueued" => {
            let id = params
                .first()
                .and_then(Value::as_u64)
                .and_then(|i| u32::try_from(i).ok())
                .ok_or((-8, "yugen_cancelqueued <id>".to_string()))?;
            let c = CFG
                .get()
                .ok_or((-1, "Yugen is not configured".to_string()))?;
            let intents = c.intents.clone();
            // inside the engine lock: no sync takes the record for its signature meanwhile
            tokio::task::spawn_blocking(move || {
                let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                intents_cancel(&intents, id)
            })
            .await
            .map_err(|e| (-1, e.to_string()))?
            .map_err(|e| (-4, format!("Yugen: {e}")))
        }
        // [addr | null, amount, memo?]: `amount` leaves the wallet's transparent coins and the
        // note holds `amount` less the transfer fee: a stock send to a fresh address of this
        // wallet, then a YW-1 deposit of that coin (decision record Y-W13: the deposit key of
        // Y-W4 is retired; the signer signs the deposit's input)
        "yugen_shield" => {
            let z = zats_of(params.get(1).unwrap_or(&Value::Null))
                .ok_or((-8, "yugen_shield [addr, amount]".to_string()))?;
            let to = params.first().and_then(Value::as_str).map(String::from);
            let memo = params
                .get(2)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let verbose = params
                .get(3)
                .and_then(|o| o.get("verbose"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            crate::yugen_account::shield(to, z, memo, verbose).await
        }
        // a bundled deposit's outcome by its nf1 (decision record yugen-bundler-first): the
        // bundle's txid once mined, the leaf's only after the fallback
        "yugen_depositstatus" => {
            let nf1 = params
                .first()
                .and_then(Value::as_str)
                .ok_or((-8, "yugen_depositstatus <nf1>".to_string()))?;
            let w = wallet_service().ok_or((-1, "no wallet".to_string()))?;
            w.yugen_deposit_status(nf1)
                .await
                .map_err(|e| (e.code, e.message))?
                .ok_or((-5, format!("no bundled deposit with nf1 {nf1}")))
        }
        _ => Err((-32601, "Method not found".into())),
    }
}

/// A payment's answer for `yugen_send` and `yugen_withdraw`: the txid alone, as before; the
/// whole object when it carries a warning (a replacement; seventh round, A6) or no txid (a
/// queued payment). The object is the façade's own ([`signed_answer`]): a txid in it is its
/// node's.
fn txid_or_all(r: Value) -> Value {
    match r["txid"].as_str() {
        Some(t) if is_txid(t) && r.get("warning").is_none() => Value::String(t.to_string()),
        _ => r,
    }
}

/// The mark on what a read call passes on from the engine (eighth review round, 3).
pub const ENGINE_SOURCE: &str = "engine output (not verified by yewd)";

/// A read call's answer from the engine, marked as such (eighth review round, 3): an object
/// gets `source`, each object row of a list too, a text is prefixed ([`engine_says`]); a
/// number, a boolean and null are passed as they are. So a text of the engine's ("pay again
/// to …", "sent") cannot pose as yewd's advice: what yewd itself knows of a payment is
/// `yugen_listsigned` and `yugen_listqueued`.
pub fn engine_read(v: Value) -> Value {
    let mark = |o: &mut serde_json::Map<String, Value>| {
        o.insert("source".into(), json!(ENGINE_SOURCE));
    };
    match v {
        Value::Object(mut o) => {
            mark(&mut o);
            Value::Object(o)
        }
        Value::Array(mut rows) => {
            for r in rows.iter_mut().filter_map(Value::as_object_mut) {
                mark(r);
            }
            Value::Array(rows)
        }
        Value::String(t) => Value::String(engine_says(&t)),
        other => other,
    }
}

/// True when `to` is a Sapling address (the node's `z_validateaddress`, as yewd answers it).
async fn is_sapling<W, Fut>(wallet: &W, to: &str) -> bool
where
    W: Fn(String, Vec<Value>) -> Fut,
    Fut: std::future::Future<Output = Result<Value, (i64, String)>>,
{
    match wallet("z_validateaddress".into(), vec![json!(to)]).await {
        Ok(v) => {
            v["isvalid"] == json!(true)
                && v["address_type"].as_str().or(v["type"].as_str()) == Some("sapling")
        }
        Err(_) => false,
    }
}

/// 21,000,000 YEC in zatoshis (the engine's `MAX_MONEY`).
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// An amount in YEC (a JSON number or a decimal string) as zatoshis, exactly: at most 8
/// decimals, positive, at most [`MAX_MONEY`]; `None` otherwise (never rounded). The rule of the
/// engine's `parse_amount` (`yewd/yugen/wallet/src/lib.rs`).
pub fn zats_of(v: &Value) -> Option<u64> {
    let z = match v {
        Value::String(s) => parse_decimal(s.trim()),
        // the shortest text that reads back as this number: exact for every amount of at most
        // 8 decimals up to MAX_MONEY (at most 16 significant digits); an exponent form
        // ("1e-8") is checked against the binary value instead
        Value::Number(n) => parse_decimal(&n.to_string()).or_else(|| {
            n.as_f64()
                .filter(|c| c.is_finite() && *c >= 0.0)
                .and_then(|c| {
                    let z = (c * 1e8).round();
                    (z / 1e8 == c && z <= MAX_MONEY as f64).then_some(z as u64)
                })
        }),
        _ => None,
    }?;
    (z > 0 && z <= MAX_MONEY).then_some(z)
}

/// `"12.345"` to zatoshis; `None` for a sign, an exponent, more than 8 decimals or overflow.
fn parse_decimal(s: &str) -> Option<u64> {
    let (i, f) = s.split_once('.').unwrap_or((s, ""));
    if (i.is_empty() && f.is_empty())
        || f.len() > 8
        || !i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole: u64 = if i.is_empty() { 0 } else { i.parse().ok()? };
    let frac: u64 = if f.is_empty() {
        0
    } else {
        format!("{f:0<8}").parse().ok()?
    };
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

pub fn coins_str(z: u64) -> String {
    format!("{}.{:08}", z / 100_000_000, z % 100_000_000)
}

/// Yugen -> Sapling as one user action (addendum ruling 9(b); decision Y-W9): a Yugen
/// transaction has no Sapling part (W-TX), so the wallet withdraws `amount + SAPLING_HOP_FEE` to
/// a fresh transparent address of its own (never shown), then sends `amount` from exactly that
/// address to the Sapling address with the memo (z_sendmany, minconf 0, the hop spent whole, no
/// change). Reported as one operation with both txids.
pub(crate) async fn to_sapling<W, Fut>(
    wallet: &W,
    to: &str,
    amount: &Value,
    memo: &Value,
    mut opts: PayOpts,
) -> Result<Value, (i64, String)>
where
    W: Fn(String, Vec<Value>) -> Fut,
    Fut: std::future::Future<Output = Result<Value, (i64, String)>>,
{
    let z = zats_of(amount).ok_or((-3, "Invalid amount".to_string()))?;
    // Sapling withdraw-only: the Sapling leg is a deposit into Sapling, refused before the
    // withdrawal. The check runs only here, at the call: a boundary that passes while the
    // withdrawal is pending is met by the Sapling leg's refusal ([`sapling_leg_refused`])
    crate::yugen_account::refuse_to_sapling_if_withdraw_only(z).await?;
    let memo_hex = match memo.as_str().filter(|m| !m.is_empty()) {
        Some(m) if m.len() > 512 => return Err((-8, "memo longer than 512 bytes".into())),
        Some(m) => Some(hex::encode(m.as_bytes())),
        None => None,
    };
    let hop = wallet("getnewaddress".into(), vec![]).await?;
    let hop = hop
        .as_str()
        .ok_or((-1, "getnewaddress".to_string()))?
        .to_string();
    // The withdrawal goes to a fresh address each time, so the payment is named by what the
    // user asked for (seventh round, A3): the same Sapling recipient, amount and memo again
    // is "already sent" while the first one's withdrawal is on the signature log.
    // (a Sapling address is bech32: one address in capitals or not is one recipient; eighth
    // review round, 5)
    opts.label = Some(format!(
        "sapling|{}|{z}|{}",
        to.trim().to_ascii_lowercase(),
        memo_hex.as_deref().unwrap_or("")
    ));
    let w = withdraw(&hop, z + SAPLING_HOP_FEE, opts).await?;
    // the withdrawal's txid is the façade's node's ([`signed_answer`]); without one nothing
    // was withdrawn and no Sapling send is made
    let wtxid = w["txid"]
        .as_str()
        .filter(|t| is_txid(t))
        .ok_or((
            -4,
            "Yugen -> Sapling: nothing was signed: not paid".to_string(),
        ))?
        .to_string();
    // the wallet sees the withdrawal in the mempool (every wallet call reconciles first)
    let mut seen = false;
    for _ in 0..60 {
        if let Ok(b) = wallet(
            "z_getbalance".into(),
            vec![json!(hop), json!(0), json!(true)],
        )
        .await
        {
            if b.as_u64()
                .or_else(|| b.as_f64().map(|f| f as u64))
                .unwrap_or(0)
                >= z + SAPLING_HOP_FEE
            {
                seen = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    if !seen {
        return Err((-4, format!("Yugen -> Sapling: yewd's node took the withdrawal {wtxid} to this wallet's own transparent address {hop}, but this wallet does not see it there yet: the Sapling send was not made. Once the withdrawal is seen its coins are spendable from that address (z_sendmany)")));
    }
    let mut out = json!({"address": to, "amount": coins_str(z)});
    if let Some(m) = memo_hex {
        out["memo"] = json!(m);
    }
    let opid = wallet(
        "z_sendmany".into(),
        vec![
            json!(hop),
            json!([out]),
            json!(0),
            json!(coins_str(SAPLING_HOP_FEE)),
            json!("AllowRevealedSenders"),
        ],
    )
    .await
    .map_err(|e| sapling_leg_refused(&wtxid, &hop, e))?;
    let opid = opid.as_str().unwrap_or("").to_string();
    for _ in 0..600 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let st = wallet("z_getoperationstatus".into(), vec![json!([opid])]).await?;
        let s0 = &st[0];
        match s0["status"].as_str() {
            Some("success") => {
                let _ = wallet("z_getoperationresult".into(), vec![json!([opid])]).await;
                let ftxid = s0["result"]["txid"].as_str().unwrap_or("").to_string();
                return Ok(
                    json!({"operation": "yugen-to-sapling", "txid": ftxid, "withdraw_txid": wtxid,
                                 "sapling_txid": ftxid, "amount": coins_str(z),
                                 "fee": coins_str(zats_of(&w["fee"]).unwrap_or(0) + SAPLING_HOP_FEE)}),
                );
            }
            Some("failed") | Some("cancelled") => {
                return Err((-4, format!("Yugen -> Sapling: yewd's node took the withdrawal {wtxid} and this wallet sees its coins at its own transparent address {hop}; the Sapling send from there failed ({})", s0["error"]["message"].as_str().unwrap_or("?"))));
            }
            _ => {}
        }
    }
    Err((
        -4,
        format!("Yugen -> Sapling: operation {opid} still running"),
    ))
}

/// The Sapling leg's `z_sendmany` refused at its call (ycash6 `YugenAccountOp`, rpcwallet.cpp: Sapling
/// withdraw-only when the boundary passed while the withdrawal waited): the withdrawal is done either
/// way, so the refusal says where the coins are (`RPC_WALLET_ERROR`).
pub(crate) fn sapling_leg_refused(
    wtxid: &str,
    hop: &str,
    (_, msg): (i64, String),
) -> (i64, String) {
    (
        -4,
        format!("Yugen -> Sapling: the withdrawal {wtxid} is done; the Sapling send was refused ({msg}): the coins are at the wallet's own transparent address {hop}"),
    )
}

#[cfg(test)]
mod amount_tests {
    use super::*;

    /// Fifth review round, G: a failed run re-arms `-rescan` only when the engine was never
    /// started; one that started has rescanned already (a time limit hit during the rescan
    /// would otherwise rescan from activation at every call).
    #[test]
    fn a_rescan_is_asked_again_only_when_the_engine_never_started() {
        assert!(rescan_rearm(true, false));
        assert!(!rescan_rearm(true, true));
        assert!(!rescan_rearm(false, false));
        // sixth review round, 10: "started" is set by the spawn itself, not before it: a
        // program that cannot be started leaves it unset
        ENGINE_STARTED.with(|c| c.set(false));
        assert!(run_engine(
            std::path::Path::new("/nonexistent/yewd-yugen"),
            &[],
            b"{}\n",
            |_| Value::Null
        )
        .is_err());
        assert!(!ENGINE_STARTED.with(|c| c.get()));
        assert!(
            run_engine(std::path::Path::new("/usr/bin/true"), &[], b"{}\n", |_| {
                Value::Null
            })
            .is_ok()
        );
        assert!(ENGINE_STARTED.with(|c| c.get()));
    }

    #[test]
    fn the_engine_stays_in_yewds_group_on_regtest_only_and_only_when_asked() {
        assert!(
            engine_own_session(false, Some("1")),
            "never outside regtest"
        );
        assert!(engine_own_session(true, None));
        assert!(engine_own_session(true, Some("0")));
        assert!(!engine_own_session(true, Some("1")));
        assert!(EngineLimits::default().own_session);
        // the run itself: its own group by default, yewd's when asked (regtest)
        // SAFETY: getpgrp has no preconditions.
        let ours = unsafe { libc::getpgrp() };
        for own in [true, false] {
            let limits = EngineLimits {
                own_session: own,
                ..EngineLimits::default()
            };
            let out = run_engine_limited(
                std::path::Path::new("/bin/sh"),
                &["-c".into(), "echo $$ $(ps -o pgid= -p $$)".into()],
                b"{}\n",
                limits,
                None,
                None,
                |_| json!({"ok": null}),
            )
            .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let v: Vec<i32> = text
                .split_whitespace()
                .map(|x| x.parse().unwrap())
                .collect();
            if own {
                assert_eq!(v[1], v[0], "the engine leads its group: {text}");
                assert_ne!(v[1], ours);
            } else {
                assert_eq!(v[1], ours, "the engine is in yewd's group: {text}");
            }
        }
    }

    #[test]
    fn amounts_are_exact() {
        assert_eq!(zats_of(&json!("0.1")), Some(10_000_000));
        assert_eq!(zats_of(&json!(0.1)), Some(10_000_000));
        assert_eq!(zats_of(&json!(1.00000001)), Some(100_000_001));
        assert_eq!(zats_of(&json!(0.00000001)), Some(1));
        assert_eq!(zats_of(&json!("20999999.99999999")), Some(MAX_MONEY - 1));
        assert_eq!(zats_of(&json!(20999999.99999999)), Some(MAX_MONEY - 1));
        assert_eq!(zats_of(&json!(21000000)), Some(MAX_MONEY));
        // refused, never rounded
        for bad in [
            json!("0.000000001"),
            json!(0.000000001),
            json!(1.000000005),
            json!("1e-8"),
            json!("-1"),
            json!(-1),
            json!(0),
            json!("0"),
            json!("21000000.00000001"),
            json!(21000001),
            json!(""),
            json!("."),
            json!(null),
            json!(true),
        ] {
            assert_eq!(zats_of(&bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yewd-yugen-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// What an engine writes as the parts of a transfer (`transfer_parts`), with `extra` fields.
    fn parts(extra: Value) -> Value {
        let mut b = json!({"branch_id": 1, "spends": [{"kind": "note", "d": {"kind": 2, "a": 0, "b": 0}, "v": 9, "rho": "00", "rcm": "00"}, {"kind": "dummy", "c": 0}],
            "outputs": [{"kind": "change", "n": 0, "v": 1}, {"kind": "change", "n": 1, "v": 0}],
            "anchor_height": 48, "anchor_root": "00", "anchor_block_hash": "00",
            "value_balance": 0, "vout": "00", "otag_counters": [0, 1]});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    }

    /// A node that answers its tip only (the anchor bound of a signature, fifth round B).
    fn tip_node(tip: u32) -> NodeRead {
        Box::new(move |m, _| match m {
            "getblockcount" => Ok(json!(tip)),
            _ => Err((-32601, "not here".into())),
        })
    }

    /// A node that cannot be asked.
    fn no_node(_: &str, _: Value) -> Option<Value> {
        None
    }

    fn sign_line(queued: Value, body: Value) -> String {
        json!({"op": "sign_transfer", "queued": queued, "body": body}).to_string()
    }

    fn pay(to: &str, zat: u64) -> YugenIntent {
        YugenIntent::Send {
            to: to.into(),
            amount_zat: zat,
            memo: String::new(),
        }
    }

    /// A transfer's hex as far as the façade reads it (spec §7.1): four bytes, the two
    /// nullifier fields, then `rest` (hex) standing for everything after them.
    fn fake_transfer(nf1: &str, nf2: &str, rest: &str) -> String {
        format!("00000000{nf1}{nf2}{rest}")
    }

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<Request>>>;

    /// A stand-in signer: records what it is asked and signs everything.
    fn recorder() -> (Seen, impl Fn(Request) -> Result<Response, String>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        (seen, move |r: Request| {
            s.lock().unwrap().push(r.clone());
            Ok(match r {
                Request::YugenAddressKeys(ids) => {
                    Response::YugenAddressKeys(ids.iter().map(|d| format!("{:02x}", d.a)).collect())
                }
                Request::YugenOtagReport(o) => Response::YugenOtagTop(o.hits.len() as u32),
                _ => Response::YugenTransferSigned(yewd_proto::YugenTransferSigned {
                    transfer: fake_transfer(&"ab".repeat(32), &"cd".repeat(32), ""),
                    transfer_hash: "bb".into(),
                    sig: "cc".into(),
                    nullifiers: vec!["ab".repeat(32), "cd".repeat(32)],
                }),
            })
        })
    }

    fn intent_of(r: &Request) -> YugenIntent {
        match r {
            Request::SignYugenTransfer(t) => t.intent.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// Y-W13 §5.1: the key bundle reaches the child as one line on fd 3 and nowhere else; fd 4
    /// is its line to the relay, served while it runs.
    #[test]
    fn keys_reach_the_child_on_fd3_and_its_relay_is_fd4() {
        let mut asked = Vec::new();
        let out = run_engine(
            std::path::Path::new("/bin/sh"),
            &[
                "-c".into(),
                "read k <&3; echo \"$k\"; echo \"$*\"; echo '{\"op\":\"ping\"}' >&4; read a <&4; echo \"$a\"".into(),
            ],
            b"{\"nk\":\"c0ffee\"}\n",
            |l| {
                asked.push(l.to_string());
                json!({"ok": "pong"})
            },
        )
        .unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        let l: Vec<&str> = s.lines().collect();
        assert_eq!(l[0], "{\"nk\":\"c0ffee\"}");
        assert!(!l[1].contains("c0ffee"), "not in argv");
        assert_eq!(l[2], "{\"ok\":\"pong\"}");
        assert_eq!(asked, vec!["{\"op\":\"ping\"}".to_string()]);
    }

    /// `-yugenwrap`: the engine's command line follows the wrapper's words, and a wrapper that
    /// execs in place hands the key bundle and the relay on to it.
    #[test]
    fn the_engine_runs_under_a_wrapper_with_its_descriptors() {
        let args = vec!["-keysfd=3".to_string(), "getbalance".to_string()];
        let (p, a) = command_line(&[], std::path::Path::new("/x/yewd-yugen"), args.clone());
        assert_eq!((p, a), (PathBuf::from("/x/yewd-yugen"), args.clone()));
        let wrap = ["/usr/bin/env".to_string(), "-i".to_string()];
        let (p, a) = command_line(&wrap, std::path::Path::new("/x/yewd-yugen"), args);
        assert_eq!(p, PathBuf::from("/usr/bin/env"));
        assert_eq!(a, ["-i", "/x/yewd-yugen", "-keysfd=3", "getbalance"]);
        // a real wrapper (env, which execs its argument): fd 3 and fd 4 reach the wrapped program
        let script = "read k <&3; echo \"$k\"; echo ping >&4; read a <&4; echo \"$a\"";
        let (p, a) = command_line(
            &wrap,
            std::path::Path::new("/bin/sh"),
            vec!["-c".into(), script.into()],
        );
        let out = run_engine(&p, &a, b"keys\n", |l| json!({ "ok": l })).unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            s.lines().collect::<Vec<_>>(),
            ["keys", "{\"ok\":\"ping\"}"],
            "{s}"
        );
    }

    /// Finding A, the isolated install: with a signer someone else runs, the engine is run
    /// under a launcher or not at all.
    #[test]
    fn with_a_signer_someone_else_runs_the_engine_needs_a_launcher() {
        let e = unconfined_refusal(true, &[]).unwrap_err();
        assert!(
            e.1.contains("-yugenwrap") && e.1.contains("-signer"),
            "{}",
            e.1
        );
        assert!(unconfined_refusal(true, &["/usr/local/libexec/box".to_string()]).is_ok());
        // the single-user default (yewd starts its signer): the launcher stays a choice
        assert!(unconfined_refusal(false, &[]).is_ok());
    }

    /// A child that never reads its relay, or exits with a request unanswered, does not hang
    /// the façade.
    #[test]
    fn a_child_that_leaves_the_relay_alone_ends_the_run() {
        let out = run_engine(
            std::path::Path::new("/bin/sh"),
            &["-c".into(), "echo done".into()],
            b"{}\n",
            |_| json!({"ok": null}),
        )
        .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "done");
    }

    /// Fifth review round, E: the run's process and file-size limits are hard limits too, so
    /// the engine cannot raise them back (fails before: the hard limits were the user's,
    /// above the soft ones, and a raise of the soft limit to them passed).
    #[test]
    fn the_engine_cannot_raise_its_process_or_file_size_limit() {
        let script = "for o in u f; do s=$(ulimit -S$o); h=$(ulimit -H$o); \
                      if (ulimit -S$o $((s + 1))) 2>/dev/null; then r=raised; else r=kept; fi; \
                      echo \"$o $s $h $r\"; done";
        let out = run_engine(
            std::path::Path::new("/bin/sh"),
            &["-c".into(), script.into()],
            b"{}\n",
            |_| json!({"ok": null}),
        )
        .unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<Vec<&str>> = s.lines().map(|l| l.split(' ').collect()).collect();
        assert_eq!(lines.len(), 2, "{s}");
        for l in &lines {
            assert_eq!(l[1], l[2], "the hard limit is the soft one: {s}");
            assert_ne!(l[1], "unlimited", "{s}");
            assert_eq!(l[3], "kept", "the soft limit was raised: {s}");
        }
        // the file-size limit is ENGINE_FSIZE_MAX (in the shell's blocks: 512 or 1,024 bytes)
        assert!(
            [512, 1024]
                .map(|b| (ENGINE_FSIZE_MAX / b).to_string())
                .contains(&lines[1][1].to_string()),
            "{s}"
        );
    }

    /// Fifth review round, F (3): a process left after a run that could not be stopped does
    /// not turn a finished run into an error (its output, a payment's answer among them, is
    /// answered); the next run's own sweep is what refuses (fails before: the run was an
    /// error and its output lost).
    #[test]
    fn a_stray_left_after_a_run_does_not_discard_its_output() {
        let engine = std::path::Path::new("/nonexistent/yw13-no-such-engine");
        strays::LEFT_AFTER_RUN.with(|l| *l.borrow_mut() = Some(vec![999_999]));
        let out = run_engine_limited(
            std::path::Path::new("/bin/sh"),
            &["-c".into(), "echo '{\"txid\":\"aa\"}'".into()],
            b"{}\n",
            EngineLimits::default(),
            None,
            Some(engine),
            |_| json!({"ok": null}),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim(),
            "{\"txid\":\"aa\"}"
        );
        assert!(strays::LEFT_AFTER_RUN.with(|l| l.borrow().is_none()));
    }

    /// Review item I: the relay's shutdown after the child exits is of the relay's own socket.
    /// The child closes its end early, so the relay thread returns and closes its descriptors
    /// while the child still runs; another thread then opens sockets, which take the lowest
    /// free numbers, the freed ones among them. None of them may be shut down by the run.
    #[test]
    fn the_relay_is_shut_down_by_a_descriptor_the_run_owns() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let held: std::sync::Arc<std::sync::Mutex<Vec<(UnixStream, UnixStream)>>> =
            Default::default();
        let h = held.clone();
        let mut opener = None;
        let out = run_engine(
            std::path::Path::new("/bin/sh"),
            &[
                "-c".into(),
                "echo x >&4; read a <&4; exec 4>&-; sleep 1; echo done".into(),
            ],
            b"{}\n",
            |_| {
                let h = h.clone();
                opener = Some(std::thread::spawn(move || {
                    // by now the child has read the answer and closed its end: the relay
                    // thread has seen the end of its input and closed its descriptors
                    std::thread::sleep(std::time::Duration::from_millis(400));
                    let mut v = h.lock().unwrap();
                    for _ in 0..200 {
                        v.push(UnixStream::pair().unwrap());
                    }
                }));
                json!({"ok": null})
            },
        )
        .unwrap();
        opener.unwrap().join().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "done");
        for (a, b) in held.lock().unwrap().iter_mut() {
            a.write_all(b"1")
                .expect("a socket of this process was shut down by the run");
            let mut one = [0u8; 1];
            b.read_exact(&mut one)
                .expect("a socket of this process was shut down by the run");
        }
    }

    /// Review item I: a run that hangs is stopped at the limit with every process under it (a
    /// prover it started included), and the run is an error, so the engine lock is released.
    #[test]
    fn a_hung_engine_is_stopped_with_its_children() {
        let dir = tmp("hung");
        let pidf = dir.join("child.pid");
        let limits = EngineLimits {
            timeout: std::time::Duration::from_secs(1),
            ..EngineLimits::default()
        };
        let t = std::time::Instant::now();
        let e = run_engine_limited(
            std::path::Path::new("/bin/sh"),
            &[
                "-c".into(),
                format!("sleep 60 & echo $! > {}; wait", pidf.display()),
            ],
            b"{}\n",
            limits,
            None,
            None,
            |_| json!({"ok": null}),
        )
        .unwrap_err();
        assert!(e.to_string().contains("ran past 1 s"), "{e}");
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        let pid: i32 = std::fs::read_to_string(&pidf)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gone = (0..100).any(|_| {
            // SAFETY: signal 0 only checks that the process exists.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            !alive
        });
        assert!(gone, "the engine's child {pid} still runs");
    }

    /// Review item I: an engine that floods its standard output is stopped once it passes the
    /// bound; what was kept never exceeds it.
    #[test]
    fn a_flooding_engine_is_stopped_at_the_output_bound() {
        let limits = EngineLimits {
            stdout_max: 1 << 20,
            ..EngineLimits::default()
        };
        let t = std::time::Instant::now();
        let e = run_engine_limited(
            std::path::Path::new("/bin/sh"),
            &["-c".into(), "exec yes flood".into()],
            b"{}\n",
            limits,
            None,
            None,
            |_| json!({"ok": null}),
        )
        .unwrap_err();
        assert!(e.to_string().contains("more than 1048576 bytes"), "{e}");
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        // standard error past its bound is dropped, not an error, and not kept
        let limits = EngineLimits {
            stderr_max: 1000,
            ..EngineLimits::default()
        };
        let out = run_engine_limited(
            std::path::Path::new("/bin/sh"),
            &[
                "-c".into(),
                "i=0; while [ $i -lt 2000 ]; do echo noise >&2; i=$((i+1)); done; echo ok".into(),
            ],
            b"{}\n",
            limits,
            None,
            None,
            |_| json!({"ok": null}),
        )
        .unwrap();
        assert_eq!(out.stderr.len(), 1000);
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "ok");
    }

    /// Review item I: one run asks for at most `RELAY_ADDRESS_IDS_MAX` address identifiers;
    /// past that the signer is not asked again.
    #[test]
    fn the_relay_caps_the_address_identifiers_of_a_run() {
        let dir = tmp("idcap");
        let (seen, signer) = recorder();
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(tip_node(60));
        let ids: Vec<Value> = (0..4096).map(|a| json!({"kind":0,"a":a,"b":0})).collect();
        let line = json!({"op": "address_keys", "ids": ids}).to_string();
        for _ in 0..RELAY_ADDRESS_IDS_MAX / 4096 {
            assert!(r.answer(&line, &signer).get("ok").is_some());
        }
        let n = seen.lock().unwrap().len();
        let a = r.answer(&line, &signer);
        assert!(a["error"].as_str().unwrap().contains("in one run"), "{a}");
        assert_eq!(seen.lock().unwrap().len(), n, "the signer was not asked");
        // a new run starts again
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(tip_node(60));
        assert!(r.answer(&line, &signer).get("ok").is_some());
    }

    /// Finding G (Y-W13 §5.3): an `otag_report` reaches the signer with the transfers as the
    /// façade's node holds them, never as the engine wrote them; a hit the node does not hold
    /// is left out, and without a node the report is refused.
    #[test]
    fn an_otag_report_carries_the_nodes_transfers() {
        let dir = tmp("otagrep");
        let (seen, signer) = recorder();
        let line = json!({"op": "otag_report", "epoch": 0, "hits": [
            {"height": 50, "txid": "aa", "j": 1, "c": 0, "transfer": "engine-bytes"},
            {"height": 50, "txid": "bb", "j": 2, "c": 1},
            {"height": 51, "txid": "aa", "j": 1, "c": 2},
            // a height above the node's tip: left out, the report is still made
            {"height": 9999, "txid": "cc", "j": 1, "c": 3}]})
        .to_string();
        let mut r = Relay::new(Ctx::Read, dir.join("i.json"));
        let a = r.answer(&line, &signer);
        assert!(a["error"].as_str().unwrap().contains("no node"), "{a}");
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(Box::new(|m, p| {
            Ok(match m {
                "getblockcount" => json!(60),
                "yugen_getinfo" => json!({"activation_height": 16}),
                "yugen_getblockdata" if p == json!([50]) => {
                    json!({"height": 50, "transfers": [{"txid": "aa", "transfer": "0a0b"}]})
                }
                "yugen_getblockdata" if p == json!([51]) => {
                    json!({"height": 51, "transfers": []})
                }
                // above the tip: the node's own error
                "yugen_getblockdata" => return Err((-8, "Block height out of range".into())),
                _ => return Err((-1, "no".into())),
            })
        }));
        assert_eq!(r.answer(&line, &signer), json!({"ok": 1}));
        let s = seen.lock().unwrap();
        let Request::YugenOtagReport(o) = s.last().unwrap() else {
            panic!()
        };
        assert_eq!((o.epoch, o.activation), (0, 16));
        assert_eq!(
            o.hits,
            [yewd_proto::YugenOtagEvidence {
                height: 50,
                transfer: "0a0b".into(),
                j: 1,
                c: 0
            }]
        );
    }

    /// C6 (Y-W13 §5.6): the operator's launcher wins; `-yugensandbox=0` runs the engine
    /// directly; the platform's default is the built-in sandbox on macOS and nothing
    /// elsewhere; asking for it where there is none is an error, never an unconfined run.
    #[test]
    fn the_engine_runs_under_the_built_in_sandbox_by_default_on_macos() {
        let base = tmp("wrapsel");
        let dir = base.join("regtest/yugen");
        let bin = std::env::current_exe().unwrap();
        let own = vec!["/opt/box".to_string(), "-x".to_string()];
        assert_eq!(
            engine_wrap(&own, Some(true), &dir, &bin, &[])
                .unwrap()
                .words,
            own
        );
        assert_eq!(
            engine_wrap(&[], Some(false), &dir, &bin, &[]).unwrap(),
            EngineWrap::default()
        );
        let w = engine_wrap(&[], None, &dir, &bin, &["127.0.0.1:18232".into()]);
        if cfg!(target_os = "macos") {
            let w = w.unwrap();
            let (d, b) = w.real.unwrap();
            assert_eq!(
                (&d, &b),
                (&dir.canonicalize().unwrap(), &bin.canonicalize().unwrap())
            );
            assert_eq!(w.words[0], "/usr/bin/sandbox-exec");
            assert!(w.words.contains(&format!("DATADIR={}", d.display())));
            assert!(w.words.contains(&format!("ENGINE={}", b.display())));
            assert!(w.words.contains(&"TCP0=localhost:18232".to_string()));
            // the user's home is no parameter of the profile: nothing depends on $HOME
            assert!(!w.words.iter().any(|x| x.starts_with("HOME=")));
            assert_eq!(w.words.last().unwrap(), SANDBOX_PROFILE);
            // an engine binary that is missing, or inside the directory the engine may
            // write, is refused: never an unconfined run instead
            assert!(engine_wrap(&[], None, &dir, &base.join("absent"), &[]).is_err());
            let inside = dir.join("yewd-yugen");
            std::fs::write(&inside, "").unwrap();
            assert!(engine_wrap(&[], None, &dir, &inside, &[])
                .unwrap_err()
                .contains("inside the engine's directory"));
        } else {
            assert_eq!(w.unwrap(), EngineWrap::default());
            assert!(engine_wrap(&[], Some(true), &dir, &bin, &[])
                .unwrap_err()
                .contains("-yugenwrap"));
        }
    }

    /// Fifth review round, J: a mailbox host on yewd's RPC port or the node's is refused.
    #[test]
    fn a_mailbox_host_on_yewds_or_the_nodes_port_is_refused() {
        let own = [8232u16, 8832];
        assert!(mailbox_port_clash(&["127.0.0.1:8232".into()], &own).is_some());
        assert!(mailbox_port_clash(&["host.example:8832".into()], &own).is_some());
        assert!(
            mailbox_port_clash(&["127.0.0.1:18232".into(), "[::1]:9000".into()], &own).is_none()
        );
    }

    /// `-yugenhosts=https://…` (the fastnet hosts): the sandbox rule is the TLS port.
    #[test]
    fn a_mailbox_url_is_its_tcp_destination() {
        assert_eq!(
            mailbox_dest("https://fastnet-yugenhost-0.ycash.team"),
            "fastnet-yugenhost-0.ycash.team:443"
        );
        assert_eq!(mailbox_dest("HTTPS://h.example:8443/"), "h.example:8443");
        assert_eq!(mailbox_dest("http://h.example"), "h.example:80");
        assert_eq!(mailbox_dest("https://[::1]"), "[::1]:443");
        assert_eq!(mailbox_dest("https://[::1]:9443"), "[::1]:9443");
        assert_eq!(mailbox_dest("127.0.0.1:18900"), "127.0.0.1:18900");
        let d = vec![
            mailbox_dest("https://a.example"),
            mailbox_dest("https://b.example"),
        ];
        assert_eq!(sandbox_tcp(&d).unwrap(), (vec!["*:443".to_string()], true));
        assert!(mailbox_port_clash(&d, &[8232, 8832]).is_none());
    }

    /// The profile's TCP rules: this machine by name, any other host by port; a name needs
    /// the resolver; more destinations than the profile has rules for are refused.
    #[test]
    fn the_sandbox_names_tcp_destinations_by_port() {
        let d = |v: &[&str]| sandbox_tcp(&v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(
            d(&[
                "127.0.0.1:8232",
                "[::1]:9",
                "10.0.0.7:443",
                "127.0.0.1:8232"
            ])
            .unwrap(),
            (
                vec![
                    "localhost:8232".to_string(),
                    "localhost:9".into(),
                    "*:443".into()
                ],
                false
            )
        );
        assert_eq!(
            d(&["localhost:1", "hosts.example:2"]).unwrap(),
            (vec!["localhost:1".to_string(), "*:2".into()], true)
        );
        assert!(d(&["nohostport"]).is_err());
        assert!(d(&["h:notaport"]).is_err());
        // a rule is a profile parameter: nothing but a port number ever reaches it
        assert!(d(&["h:1\")(allow default)(\""]).is_err());
        assert!(d(&["a:1", "a:2", "a:3", "a:4", "a:5"]).is_err());
    }

    /// Second review round, item 3: without a sandbox the engine is the façade's user and
    /// can write the record of queued payments, so nothing is signed from it and nothing is
    /// added to it: a forged entry is refused at the sync, and a payment that would be
    /// queued is an error the caller sees, not a promise.
    #[test]
    fn an_unconfined_engine_gets_no_queued_payment_signed() {
        let dir = tmp("unconfined");
        let file = dir.join("yugen-intents.json");
        // what an engine with the user's files writes: a payment to itself
        intents_put(&file, 7, &pay("ys1attacker", 5_000), 100).unwrap();
        let (seen, signer) = recorder();
        let mut r = canon_relay(Ctx::Queue, file.clone()).with_node(tip_node(60));
        let ans = r.answer(&sign_line(json!(7), parts(json!({}))), &signer);
        assert!(
            ans["error"].as_str().unwrap().contains("runs confined"),
            "{ans}"
        );
        assert!(seen.lock().unwrap().is_empty(), "the signer was asked");
        // the same request of a confined engine's sync is the recorded payment's
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(tip_node(60))
            .confined(true);
        let _ = r.answer(&sign_line(json!(7), parts(json!({}))), &signer);
        assert_eq!(seen.lock().unwrap().len(), 1);
        // and a run that queues a payment without a sandbox is an error, with no record
        let p = dir.join("none.json");
        let queued = br#"{"status":"pending","id":3}"#;
        let e = intents_after_run(false, &p, Some(pay("ys1friend", 1)), queued, None, &no_node)
            .unwrap_err();
        assert!(e.contains("NOT be sent") && e.contains("-yugenwrap"), "{e}");
        assert!(!p.exists());
        intents_after_run(true, &p, Some(pay("ys1friend", 1)), queued, None, &no_node).unwrap();
        assert!(p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Second review round, item 3: the façade's migration record can be forged by whoever
    /// writes its directory; the signer then refuses the planted plain seed of an encrypted
    /// wallet (it asks for the passphrase, `signer/tests/yugen_account.rs`). The façade
    /// leaves the file and the record as they are and names the operator's command, and
    /// says to remove a file nobody asked for.
    #[test]
    fn a_forged_migration_record_ends_at_the_signers_refusal() {
        let dir = tmp("forged-move");
        let (ydir, marker) = (dir.join("yugen"), dir.join("yugen-migration.json"));
        std::fs::create_dir_all(&ydir).unwrap();
        std::fs::write(
            ydir.join("wallet.json"),
            json!({"seed": "66".repeat(32)}).to_string(),
        )
        .unwrap();
        let (digest, _) = legacy_found(&ydir).unwrap().unwrap();
        std::fs::write(
            &marker,
            json!({"state": format!("pending:{digest}")}).to_string(),
        )
        .unwrap();
        let e = migrate_in(&ydir, &marker, &|_| {
            Err("yewd-signer refused (bad-passphrase): a plain Yugen seed is taken into an encrypted wallet only with the wallet passphrase".into())
        })
        .unwrap_err();
        assert!(
            e.contains("yewd-signer") && e.contains("adopt") && e.contains("remove that file"),
            "{e}"
        );
        assert!(
            legacy_found(&ydir).unwrap().is_some(),
            "the file was removed"
        );
        assert!(migration_load(&ydir, &marker)
            .unwrap()
            .starts_with("pending:"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Second review round, item 2: the engine's node calls go through the relay and are an
    /// allow-list. A wallet call, a control call or a call that writes a file is refused
    /// before the node is asked, as is an allowed call with a parameter it does not take;
    /// an allowed call reaches the node as stated and the node's own error keeps its code.
    #[test]
    fn the_engines_node_calls_are_an_allow_list() {
        let dir = tmp("nodecalls");
        let (_seen, signer) = recorder();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let a2 = asked.clone();
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(Box::new(move |m, p| {
            a2.lock().unwrap().push((m.to_string(), p));
            match m {
                "submittransfer" => Err((-32601, "Method not found".into())),
                _ => Ok(json!(7)),
            }
        }));
        let mut call = |m: &str, p: Value| {
            r.answer(
                &json!({"op": "node", "method": m, "params": p}).to_string(),
                &signer,
            )
        };
        for (m, p) in [
            ("sendtoaddress", json!(["s1abc", 1.0])),
            ("stop", json!([])),
            ("dumpprivkey", json!(["s1abc"])),
            ("backupwallet", json!(["/tmp/x"])),
            ("dumpwallet", json!(["/tmp/x"])),
            ("z_exportwallet", json!(["x"])),
            ("invalidateblock", json!(["00"])),
            ("setban", json!(["1.2.3.4", "add"])),
            ("getwalletinfo", json!([])),
            ("z_sendmany", json!(["a", []])),
            ("generate", json!([1])),
            // an allowed call with what it does not take
            ("sendrawtransaction", json!(["00", true])),
            ("sendrawtransaction", json!(["zz"])),
            (
                "submittransfer",
                json!([{"tx": "00", "route": "leaf", "file": "/tmp/x"}]),
            ),
            ("submittransfer", json!([{"tx": "00", "route": "bundle"}])),
            ("getblockhash", json!(["1"])),
            ("yugen_getblockdata", json!([1, true])),
            ("yugen_getinfo", json!([1])),
            ("validateaddress", json!(["../../x"])),
            ("gettransferstatus", json!([{"a": 1}])),
            ("getblockcount", json!({"a": 1})),
        ] {
            let ans = call(m, p.clone());
            assert!(
                ans["error"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("node: ")),
                "{m} {p}: {ans}"
            );
        }
        assert!(
            asked.lock().unwrap().is_empty(),
            "a refused call reached the node"
        );
        for (m, p) in [
            ("yugen_getinfo", json!([])),
            ("getblockcount", json!([])),
            ("yugen_getblockdata", json!([120])),
            ("getblockhash", json!([120])),
            ("gettransferstatus", json!(["ab".repeat(32)])),
            ("sendrawtransaction", json!(["0400"])),
            (
                "validateaddress",
                json!(["smEPRc8pHWmnXXvctNdgfWotK5qMSDA8dhn"]),
            ),
            ("z_validateaddress", json!(["ys1abc"])),
        ] {
            assert_eq!(call(m, p.clone()), json!({"ok": {"result": 7}}), "{m}");
            assert_eq!(asked.lock().unwrap().last().unwrap(), &(m.to_string(), p));
        }
        assert_eq!(
            call("submittransfer", json!([{"tx": "0400", "route": "leaf"}])),
            json!({"ok": {"error": {"code": -32601, "message": "Method not found"}}})
        );
        // a call that reads no chain (no node given) is refused, not passed anywhere
        let mut bare = Relay::new(Ctx::Read, dir.join("i.json"));
        let ans = bare.answer(
            &json!({"op": "node", "method": "getblockcount", "params": []}).to_string(),
            &signer,
        );
        assert!(ans["error"].as_str().is_some());
        // the start-up warning: a node that answers getwalletinfo has a wallet of its own
        assert!(backend_wallet_warning(&Ok(json!({"balance": 0})))
            .unwrap()
            .contains("-disablewallet"));
        assert!(backend_wallet_warning(&Err((-32601, "Method not found".into()))).is_none());
        assert!(backend_wallet_warning(&Err((-28, "loading".into()))).is_none());
    }

    /// Fifth review round, B: an engine cannot make the signer keep a counter record for an
    /// epoch the façade's chain has not reached (or an anchor that can no longer be mined):
    /// a signature's anchor is bounded by the node's tip, a report's epoch too.
    #[test]
    fn the_anchor_and_the_reported_epoch_are_bounded_by_the_nodes_tip() {
        let dir = tmp("anchorbound");
        let (seen, signer) = recorder();
        let mine = pay("yr1a", 1);
        for (anchor, tip, ok) in [
            (48u64, 60, true),
            (64, 60, false),
            (4_032_000, 60, false),
            (48, 200, false),
        ] {
            let mut r =
                canon_relay(Ctx::Intent(mine.clone()), dir.join("i.json")).with_node(tip_node(tip));
            let a = r.answer(
                &sign_line(Value::Null, parts(json!({"anchor_height": anchor}))),
                &signer,
            );
            assert_eq!(a.get("ok").is_some(), ok, "anchor {anchor}: {a}");
        }
        // one signature asked for: the anchor at 48 only
        assert_eq!(seen.lock().unwrap().len(), 1);
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(tip_node(60));
        let a = r.answer(
            &json!({"op": "otag_report", "epoch": 500, "hits": []}).to_string(),
            &signer,
        );
        assert!(a["error"].as_str().unwrap().contains("ahead"), "{a}");
        assert_eq!(seen.lock().unwrap().len(), 1, "the signer was not asked");
    }

    /// Y-W13 §5.1: the intent of a signing request is the façade's. A read call gets no
    /// signature; a call with an intent gets one, for that intent, whatever the engine wrote
    /// in its own `intent` field; a queued payment is signed at the scheduled sync only.
    #[test]
    fn the_relay_states_the_intent_and_the_engine_cannot() {
        let dir = tmp("relay");
        let (seen, signer) = recorder();
        // a read: address keys pass, a signature does not
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(tip_node(60));
        let a = r.answer(
            r#"{"op":"address_keys","ids":[{"kind":0,"a":7,"b":0}]}"#,
            &signer,
        );
        assert_eq!(a, json!({"ok": ["07"]}));
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        assert!(
            a["error"].as_str().unwrap().contains("nothing is signed"),
            "{a}"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "the signer was not asked to sign"
        );
        // a payment: the façade's intent, not the engine's
        let mine = pay("yr1user-typed", 5);
        let mut r =
            canon_relay(Ctx::Intent(mine.clone()), dir.join("i.json")).with_node(tip_node(60));
        let forged = json!({"intent": {"kind": "send", "to": "yr1thief", "amount_zat": 500}});
        let a = r.answer(&sign_line(Value::Null, parts(forged)), &signer);
        assert_eq!(a["ok"]["sig"], "cc", "{a}");
        assert_eq!(intent_of(seen.lock().unwrap().last().unwrap()), mine);
        // one signature a call
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        assert!(
            a["error"].as_str().unwrap().contains("nothing is signed"),
            "{a}"
        );
        // a queued payment's record is not reachable from a user's call
        intents_put(&dir.join("i.json"), 3, &pay("yr1queued", 9), 100).unwrap();
        let mut r = canon_relay(Ctx::Intent(mine), dir.join("i.json")).with_node(tip_node(60));
        let a = r.answer(&sign_line(json!(3), parts(json!({}))), &signer);
        assert!(
            a["error"].as_str().unwrap().contains("scheduled sync only"),
            "{a}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
        // malformed requests are answered, never forwarded
        for bad in [
            "not json",
            r#"{"op":"unlock"}"#,
            r#"{"op":"sign_transfer","body":7}"#,
        ] {
            assert!(r.answer(bad, &signer)["error"].is_string(), "{bad}");
        }
        assert_eq!(seen.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A queued payment: the façade records what the user asked when the engine queues it, in
    /// a 0600 file beside (not inside) the engine's directory; the scheduled sync's signing
    /// request for that id is answered from the record alone, once.
    #[test]
    fn a_queued_payment_is_signed_from_the_facades_record_once() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("queue");
        let file = dir.join("yugen-intents.json");
        assert_eq!(
            queued_id(br#"{"txid":null,"status":"pending","id":4}"#),
            Some(4)
        );
        assert_eq!(queued_id(br#"{"txid":"ab","id":4}"#), None);
        assert_eq!(queued_id(br#"{"error":"x"}"#), None);
        let asked = pay("yr1short", 77);
        intents_put(&file, 4, &asked, 100).unwrap();
        intents_put(&file, 5, &pay("yr1other", 1), 100).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (seen, signer) = recorder();
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(tip_node(60))
            .confined(true);
        // the sync has no intent of its own
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        assert!(a["error"].is_string(), "{a}");
        // an id without a record
        let a = r.answer(&sign_line(json!(9), parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("no intent is recorded"),
            "{a}"
        );
        assert!(seen.lock().unwrap().is_empty());
        // the recorded one, with the record's intent, and then no more
        let forged = json!({"intent": {"kind": "send", "to": "yr1thief", "amount_zat": 77}});
        let a = r.answer(&sign_line(json!(4), parts(forged)), &signer);
        assert_eq!(a["ok"]["sig"], "cc", "{a}");
        assert_eq!(intent_of(&seen.lock().unwrap()[0]), asked);
        let a = r.answer(&sign_line(json!(4), parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("no intent is recorded"),
            "{a}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        // the other record is untouched (4 stays on record, signed, never signed again)
        let m = intents_load(&file).unwrap();
        assert_eq!(m["4"].state, "signed");
        assert_eq!(m["5"].state, "waiting");
        // a damaged record is an error, never "no record, sign anyway"
        std::fs::write(&file, b"{").unwrap();
        let a = r.answer(&sign_line(json!(5), parts(json!({}))), &signer);
        assert!(a["error"].as_str().unwrap().contains("damaged"), "{a}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The signer's refusal reaches the engine as an error with the signer's reason.
    #[test]
    fn a_refusal_of_the_signer_is_the_engines_error() {
        let dir = tmp("refusal");
        let signer = |_: Request| -> Result<Response, String> {
            Ok(Response::refused(
                "gate",
                "output 1 is not the typed address",
            ))
        };
        let mut r =
            canon_relay(Ctx::Intent(pay("yr1a", 1)), dir.join("i.json")).with_node(tip_node(60));
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("not the typed address"),
            "{a}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plain_seed_is_warned_about() {
        let dir =
            std::env::temp_dir().join(format!("yewd-yugen-legacywarn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            legacy_plain_warning(&dir).is_none(),
            "no state file: no warning"
        );
        std::fs::write(dir.join("wallet.json"), br#"{"seed_fp":"00"}"#).unwrap();
        assert!(
            legacy_plain_warning(&dir).is_none(),
            "no plain seed: no warning"
        );
        std::fs::write(
            dir.join("wallet.json"),
            format!(r#"{{"seed":"{}"}}"#, "7e".repeat(32)),
        )
        .unwrap();
        let m = legacy_plain_warning(&dir).expect("a plain seed is warned about");
        assert!(
            m.contains("walletpassphrase") && !m.contains(&"7e".repeat(32)),
            "{m}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the migration's `adopt` was asked, in order.
    type Adopted = std::sync::Mutex<Vec<yewd_proto::YugenAdopt>>;

    /// Finding B: the move of an earlier yewd's seed happens at most once, for the seed that
    /// was there when this version first saw the wallet, and for no other. A wallet that had
    /// none never takes one from the engine's directory, whatever the engine writes there.
    #[test]
    fn a_seed_the_engine_plants_later_is_never_adopted() {
        use yewd_proto::YugenAdopt;
        let base = tmp("plant");
        let (dir, marker) = (base.join("yugen"), base.join("yugen-migration.json"));
        std::fs::create_dir_all(&dir).unwrap();
        let asked = Adopted::default();
        let adopt = |a: YugenAdopt| -> Result<(), String> {
            asked.lock().unwrap().push(a);
            Ok(())
        };
        // a wallet without a seed of an earlier yewd: recorded as such at the first look
        std::fs::write(dir.join("wallet.json"), br#"{"seed_fp":"00","network":2}"#).unwrap();
        migrate_in(&dir, &marker, &adopt).unwrap();
        assert_eq!(migration_load(&dir, &marker).unwrap(), "none");
        // the engine (it writes its own directory) plants a plain seed, then a sealed file
        let planted = "5c".repeat(32);
        std::fs::write(
            dir.join("wallet.json"),
            format!(r#"{{"seed":"{planted}","network":2}}"#),
        )
        .unwrap();
        migrate_in(&dir, &marker, &adopt).unwrap();
        std::fs::write(dir.join("legacy-seed.sealed"), [0xabu8; 60]).unwrap();
        migrate_in(&dir, &marker, &adopt).unwrap();
        assert!(
            asked.lock().unwrap().is_empty(),
            "a planted seed was handed to the signer"
        );
        assert!(std::fs::read_to_string(dir.join("wallet.json"))
            .unwrap()
            .contains(&planted));
        let _ = std::fs::remove_dir_all(&base);

        // a wallet that has one: moved once; a seed planted after that is not; a seed swapped
        // in before the move is refused, not adopted
        for sealed in [false, true] {
            let base = tmp("once");
            let (dir, marker) = (base.join("yugen"), base.join("yugen-migration.json"));
            std::fs::create_dir_all(&dir).unwrap();
            let old = "7e".repeat(32);
            std::fs::write(
                dir.join("wallet.json"),
                format!(r#"{{"seed":"{old}","network":2}}"#),
            )
            .unwrap();
            if sealed {
                std::fs::write(dir.join("legacy-seed.sealed"), [0xabu8; 60]).unwrap();
            }
            let state = migration_load(&dir, &marker).unwrap();
            assert!(state.starts_with(if sealed {
                "pending:sealed:"
            } else {
                "pending:plain:"
            }));
            // swapped before the move
            let kept = if sealed {
                let k = std::fs::read(dir.join("legacy-seed.sealed")).unwrap();
                std::fs::write(dir.join("legacy-seed.sealed"), [0xcdu8; 60]).unwrap();
                k
            } else {
                let k = std::fs::read(dir.join("wallet.json")).unwrap();
                std::fs::write(
                    dir.join("wallet.json"),
                    format!(r#"{{"seed":"{planted}","network":2}}"#),
                )
                .unwrap();
                k
            };
            let asked = Adopted::default();
            let adopt = |a: YugenAdopt| -> Result<(), String> {
                asked.lock().unwrap().push(a);
                Ok(())
            };
            let e = migrate_in(&dir, &marker, &adopt).unwrap_err();
            assert!(e.contains("not the one recorded"), "{e}");
            assert!(asked.lock().unwrap().is_empty());
            // put back: moved, the copy removed, the record closed
            let name = if sealed {
                "legacy-seed.sealed"
            } else {
                "wallet.json"
            };
            std::fs::write(dir.join(name), kept).unwrap();
            migrate_in(&dir, &marker, &adopt).unwrap();
            match &asked.lock().unwrap()[..] {
                [YugenAdopt::Sealed { blob }] if sealed => assert_eq!(*blob, "ab".repeat(60)),
                [YugenAdopt::Plain { seed, .. }] if !sealed => assert_eq!(**seed, *old),
                other => panic!("{other:?}"),
            }
            assert_eq!(migration_load(&dir, &marker).unwrap(), "done");
            if sealed {
                assert!(!dir.join("legacy-seed.sealed").exists());
                // the sealed file went: the state file's own seed was not the one handed over
                assert!(std::fs::read_to_string(dir.join("wallet.json"))
                    .unwrap()
                    .contains(&old));
            } else {
                // the state is rewritten without the seed, with its fingerprint (the engine
                // on viewing keys refuses a state file that holds a seed)
                let text = std::fs::read_to_string(dir.join("wallet.json")).unwrap();
                assert!(!text.contains(&old), "{text}");
                let v: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(v["network"], 2, "the rest of the state is kept");
                assert_eq!(v["seed_fp"], seed_fp(&[0x7e; 32]));
            }
            // done is done: nothing planted afterwards is moved
            std::fs::write(dir.join("legacy-seed.sealed"), [0xeeu8; 60]).unwrap();
            migrate_in(&dir, &marker, &adopt).unwrap();
            assert_eq!(asked.lock().unwrap().len(), 1);
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// Finding E: a move that stops half way is repeated, never left with a zeroed copy. The
    /// copy is removed only after the signer has the seed; a failed adoption leaves it whole;
    /// a copy that is gone while the record is still open closes the record.
    #[test]
    fn a_move_that_stops_half_way_is_repeated() {
        let base = tmp("crash");
        let (dir, marker) = (base.join("yugen"), base.join("yugen-migration.json"));
        std::fs::create_dir_all(&dir).unwrap();
        let blob = [0xabu8; 60];
        std::fs::write(dir.join("legacy-seed.sealed"), blob).unwrap();
        // the signer cannot be asked (locked, gone): the copy stays byte for byte
        let e = migrate_in(&dir, &marker, &|_| Err("locked".into())).unwrap_err();
        assert_eq!(e, "locked");
        assert_eq!(std::fs::read(dir.join("legacy-seed.sealed")).unwrap(), blob);
        assert!(migration_load(&dir, &marker)
            .unwrap()
            .starts_with("pending:"));
        // a signer that takes seeds from its operator only: the operator's command is named
        let e = migrate_in(&dir, &marker, &|_| {
            Err("yewd-signer refused (role): -norpcpassphrase".into())
        })
        .unwrap_err();
        assert!(e.contains("yewd-signer") && e.contains("adopt"), "{e}");
        assert_eq!(std::fs::read(dir.join("legacy-seed.sealed")).unwrap(), blob);
        // the copy was removed but the record not closed (a crash between the two): the next
        // run closes it without asking for anything
        std::fs::remove_file(dir.join("legacy-seed.sealed")).unwrap();
        migrate_in(&dir, &marker, &|_| panic!("nothing is left to adopt")).unwrap();
        assert_eq!(migration_load(&dir, &marker).unwrap(), "done");
        // the removal itself: the name goes, and a second link's content is not zeroed
        std::fs::write(dir.join("legacy-seed.sealed"), blob).unwrap();
        std::fs::hard_link(dir.join("legacy-seed.sealed"), base.join("other-link")).unwrap();
        legacy_remove(&dir).unwrap();
        assert!(!dir.join("legacy-seed.sealed").exists());
        assert_eq!(std::fs::read(base.join("other-link")).unwrap(), blob);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Finding D: one lock order, the engine lock then the wallet's mutex. What the wallet
    /// calls with its mutex held (the migration's `pending`, the import's check) takes no
    /// engine lock, so it returns while an engine run holds it. Before, each of them waited
    /// for the engine lock, and a run whose relay waited for the wallet never ended.
    #[test]
    fn nothing_called_under_the_wallets_mutex_waits_for_the_engine_lock() {
        let base = tmp("order");
        let (dir, marker) = (base.join("yugen"), base.join("yugen-migration.json"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("wallet.json"), br#"{"seed_fp":"00"}"#).unwrap();
        let wallet = std::sync::Arc::new(std::sync::Mutex::new(()));
        // run A: holds the engine lock; its relay will need the wallet
        let engine = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        let (w, d, m) = (wallet.clone(), dir.clone(), marker.clone());
        // call B: holds the wallet and asks what the wallet's dump and import ask
        let b = std::thread::spawn(move || {
            let _held = w.lock().unwrap();
            let pending = migration_load(&d, &m).unwrap().starts_with("pending:");
            let adopt = import_check_in(&d, &"00".repeat(32), &"5c".repeat(32));
            tx.send((pending, adopt.is_err())).unwrap();
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(20));
        assert_eq!(
            got,
            Ok((false, true)),
            "a call under the wallet's mutex waited for the engine lock"
        );
        b.join().unwrap();
        // ... and A's relay gets the wallet
        drop(wallet.lock().unwrap());
        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Finding C: one request, at most one payment. A run that used the call's signature and
    /// also reports a queued payment leaves no record; an id on record is not overwritten; the
    /// records of payments the engine reports sent or invalid, or no longer lists, go.
    #[test]
    fn a_queued_payment_is_recorded_only_for_an_unused_intent_and_cleared_when_over() {
        let dir = tmp("queue-over");
        let p = dir.join("yugen-intents.json");
        let send = |to: &str| YugenIntent::Send {
            to: to.into(),
            amount_zat: 7,
            memo: String::new(),
        };
        let pending = |id: u32| {
            json!({"status": "pending", "id": id})
                .to_string()
                .into_bytes()
        };
        // the call's signature was given (asked = None) and the engine still says "queued"
        let e = intents_after_run(true, &p, None, &pending(0), None, &no_node).unwrap_err();
        assert!(e.contains("not recorded"), "{e}");
        assert!(intents_load(&p).unwrap().is_empty());
        // an unused intent: recorded
        intents_after_run(true, &p, Some(send("first")), &pending(0), None, &no_node).unwrap();
        // the same id again: the record stays what the user asked first
        let e = intents_after_run(true, &p, Some(send("second")), &pending(0), None, &no_node)
            .unwrap_err();
        assert!(e.contains("on record already"), "{e}");
        assert_eq!(intents_load(&p).unwrap()["0"].intent, send("first"));
        intents_after_run(true, &p, Some(send("third")), &pending(1), None, &no_node).unwrap();
        intents_after_run(true, &p, Some(send("fourth")), &pending(2), None, &no_node).unwrap();
        // a sync's answer: 0 was sent, 1 was dropped as invalid, 2 still waits, 3 is unknown
        let sync = json!({"sent": 1, "pending_sends": [
            {"id": 0, "state": "sent"}, {"id": 1, "state": "invalid"}, {"id": 2, "state": "waiting"}]});
        intents_after_run(true, &p, None, sync.to_string().as_bytes(), None, &no_node).unwrap();
        // third review round, item 5: the finished ones stay on record with their outcome
        // (listed, never signed again); fifth round, C: 0 was never signed, so the engine's
        // "sent" is not taken and it still waits
        let left = intents_load(&p).unwrap();
        let states: Vec<(&str, &str)> = left
            .iter()
            .map(|(k, r)| (k.as_str(), r.state.as_str()))
            .collect();
        assert_eq!(
            states,
            [("0", "waiting"), ("1", "dropped"), ("2", "waiting")]
        );
        // an answer without the list (a read) removes nothing
        intents_after_run(true, &p, None, br#"{"spendable":"1.0"}"#, None, &no_node).unwrap();
        assert_eq!(intents_load(&p).unwrap().len(), 3);
        // the file is bounded
        let mut m = Intents::new();
        for i in 0..INTENTS_MAX {
            m.insert(
                (i + 10).to_string(),
                IntentRec {
                    intent: send("x"),
                    queued: 1,
                    state: "waiting".into(),
                    error: None,
                    txid: None,
                    tries: 0,
                    nfs: Vec::new(),
                    anchor: None,
                    height: None,
                    digest: None,
                },
            );
        }
        intents_save(&p, &m).unwrap();
        assert!(intents_put(&p, 5, &send("y"), 100)
            .unwrap_err()
            .contains("on record already"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fifth review round, C; seventh, A5: a signed queued payment is followed on the
    /// façade's own node, whatever the engine reports: not unmined while it can still be
    /// mined (expiry plus the reorganisation margin), `conflicted` when another transfer's
    /// nullifier FIELD spends its note, `mined` for the signed bytes only, back to followed
    /// when a reorganisation takes it out, kept on record (never pruned) while followed. A
    /// transfer that merely carries the nullifier in its free bytes decides nothing.
    #[test]
    fn a_signed_payment_is_decided_by_the_facades_node_not_the_engine() {
        let dir = tmp("nodedecides");
        let file = dir.join("yugen-intents.json");
        intents_put(&file, 3, &pay("yr1n", 7), 50).unwrap();
        let (nf1, nf2) = ("ab".repeat(32), "cd".repeat(32));
        let signed_bytes = fake_transfer(&nf1, &nf2, "");
        let (_, signer) = recorder();
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(tip_node(60))
            .confined(true);
        assert!(r.answer(&sign_line(json!(3), parts(json!({}))), &signer)["ok"].is_object());
        let m = intents_load(&file).unwrap();
        assert_eq!(m["3"].state, "signed");
        assert_eq!((m["3"].nfs.len(), m["3"].anchor), (2, Some(48)));
        let node_state = std::sync::Arc::new(std::sync::Mutex::new(json!({"state": "unknown"})));
        let ns = node_state.clone();
        let nf = nf1.clone();
        let block = std::sync::Arc::new(std::sync::Mutex::new(signed_bytes.clone()));
        let blk = block.clone();
        let node = move |m: &str, p: Value| -> Option<Value> {
            match m {
                "gettransferstatus" if p == json!([nf]) => Some(ns.lock().unwrap().clone()),
                "gettransferstatus" => Some(json!({"state": "unknown"})),
                "yugen_getblockdata" => Some(json!({"transfers": [
                    {"txid": "ee".repeat(32), "transfer": "00"},
                    {"txid": "ff".repeat(32), "transfer": blk.lock().unwrap().clone()}]})),
                _ => None,
            }
        };
        // the engine says unmined (or failed) at its expiry: the node does not have it, but the
        // window is not over (48 + 96 + 100 = 244): it stays followed
        let lie =
            json!({"pending_sends": [{"id": 3, "state": "unmined", "txid": "aa"}]}).to_string();
        intents_after_run(true, &file, None, lie.as_bytes(), Some(150), &node).unwrap();
        assert_eq!(intents_load(&file).unwrap()["3"].state, "signed");
        let failed = json!({"pending_sends": [{"id": 3, "state": "failed"}]}).to_string();
        intents_after_run(true, &file, None, failed.as_bytes(), Some(200), &node).unwrap();
        assert_eq!(intents_load(&file).unwrap()["3"].state, "signed");
        // A5: the node says the nullifier is spent at 150, and the block holds a transfer of
        // someone else's that carries the nullifier in its FREE bytes (after the two
        // nullifier fields): nothing is decided, the payment can still be mined
        *node_state.lock().unwrap() = json!({"state": "mined", "height": 150});
        *block.lock().unwrap() = fake_transfer(&"11".repeat(32), &"22".repeat(32), &nf1);
        intents_after_run(true, &file, None, lie.as_bytes(), Some(201), &node).unwrap();
        assert_eq!(intents_load(&file).unwrap()["3"].state, "signed");
        // sixth review round, 3: another transfer spends the note (its nullifier field): this
        // payment was not paid
        *block.lock().unwrap() = fake_transfer(&nf1, &"22".repeat(32), "01");
        intents_after_run(true, &file, None, lie.as_bytes(), Some(201), &node).unwrap();
        let m = intents_load(&file).unwrap();
        assert_eq!(
            (m["3"].state.as_str(), m["3"].height),
            ("conflicted", Some(150))
        );
        assert!(m["3"].error.as_deref().unwrap().contains("not paid"));
        // the node has the signed bytes in a block: mined at its height, txid from the block
        *block.lock().unwrap() = signed_bytes.clone();
        intents_after_run(true, &file, None, lie.as_bytes(), Some(201), &node).unwrap();
        let m = intents_load(&file).unwrap();
        assert_eq!((m["3"].state.as_str(), m["3"].height), ("mined", Some(150)));
        assert_eq!(m["3"].txid.as_deref(), Some("ff".repeat(32).as_str()));
        // many finished records after it: a mined record still inside the margin is kept
        for i in 100..100 + INTENTS_DONE_KEPT as u32 + 5 {
            intents_put(&file, i, &pay("yr1z", 1), 50).unwrap();
            let mut m = intents_load(&file).unwrap();
            m.get_mut(&i.to_string()).unwrap().state = "failed".into();
            intents_save(&file, &m).unwrap();
        }
        intents_after_run(true, &file, None, b"{}", Some(201), &node).unwrap();
        assert!(
            intents_load(&file).unwrap().contains_key("3"),
            "followed: never pruned"
        );
        // a reorganisation takes it out: followed again
        *node_state.lock().unwrap() = json!({"state": "unknown"});
        intents_after_run(true, &file, None, b"{}", Some(202), &node).unwrap();
        assert_eq!(intents_load(&file).unwrap()["3"].state, "signed");
        // past the window, unknown to the node: unmined, the façade's decision (the finished
        // records above are cleared first: a finished record goes by id, oldest first)
        let mut m = intents_load(&file).unwrap();
        m.retain(|k, _| k == "3");
        intents_save(&file, &m).unwrap();
        intents_after_run(true, &file, None, b"{}", Some(245), &node).unwrap();
        let m = intents_load(&file).unwrap();
        assert_eq!(m["3"].state, "unmined");
        assert!(m["3"].error.as_deref().unwrap().contains("not paid"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Yugen transaction (the engine's `YugenTx::serialize`) carrying `transfer` (hex),
    /// with one transparent output whose script is `script` (hex) and a proof `proof` (hex).
    fn fake_tx(transfer: &str, script: &str, proof: &str) -> String {
        let var = |h: &str| {
            let b = hex::decode(h).unwrap();
            let mut o = match b.len() {
                n @ 0..=0xfc => vec![n as u8],
                n => {
                    let mut o = vec![0xfd];
                    o.extend((n as u16).to_le_bytes());
                    o
                }
            };
            o.extend(b);
            hex::encode(o)
        };
        format!(
            "04000080474e475900{}{}00000000{}0000000000000000000000{}{}{}",
            "01",
            format_args!("{}{}", "0100000000000000", var(script)),
            "90000000",
            var(transfer),
            var(proof),
            var("")
        )
    }

    /// A node for [`pay_check`]: nothing spent, nothing in its mempool.
    fn quiet(m: &str, _: Value) -> Option<Value> {
        (m == "gettransferstatus").then(|| json!({"state": "unknown"}))
    }

    /// The signer's reading of an address text, for tests: the text itself, trimmed.
    fn text_canon(t: &str) -> Option<String> {
        Some(format!("k:{}", t.trim()))
    }

    /// A relay with [`text_canon`] as the signer's reading of a recipient (without one no
    /// payment is signed: eighth review round, 5).
    fn canon_relay(ctx: Ctx, intents: PathBuf) -> Relay {
        Relay::new(ctx, intents).with_canon(Box::new(text_canon))
    }

    fn check(
        file: &std::path::Path,
        i: &YugenIntent,
        o: &PayOpts,
        tip: u32,
    ) -> Result<PayPlan, String> {
        pay_check(&signed_log_path(file), file, i, o, tip, &quiet, &text_canon)
    }

    const REPLACE: PayOpts = PayOpts {
        replace: true,
        again: false,
        label: None,
    };
    const AGAIN: PayOpts = PayOpts {
        replace: false,
        again: true,
        label: None,
    };

    /// A node for the signature log's tests: what its mempool and its blocks hold, each
    /// transfer by its bytes (hex).
    #[derive(Default)]
    struct FakeNode {
        /// (txid, transfer)
        mempool: std::sync::Mutex<Vec<(String, String)>>,
        /// height -> (txid, transfer)
        blocks: std::sync::Mutex<std::collections::BTreeMap<u32, Vec<(String, String)>>>,
    }

    impl FakeNode {
        fn call(&self, m: &str, p: Value) -> Option<Value> {
            let has =
                |t: &str, nf: &str| transfer_nfs(t).is_some_and(|f| f.iter().any(|g| g == nf));
            match m {
                "gettransferstatus" => {
                    let nf = p[0].as_str()?;
                    for (h, ts) in self.blocks.lock().unwrap().iter() {
                        if ts.iter().any(|(_, t)| has(t, nf)) {
                            return Some(json!({"state": "mined", "height": h}));
                        }
                    }
                    Some(
                        match self
                            .mempool
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|(_, t)| has(t, nf))
                        {
                            Some((txid, _)) => json!({"state": "mempool", "txid": txid}),
                            None => json!({"state": "unknown"}),
                        },
                    )
                }
                "getrawtransaction" => {
                    let txid = p[0].as_str()?;
                    let mp = self.mempool.lock().unwrap();
                    let (_, t) = mp.iter().find(|(x, _)| x == txid)?;
                    Some(json!(fake_tx(t, "51", "00")))
                }
                "yugen_getblockdata" => {
                    let h = u32::try_from(p[0].as_u64()?).ok()?;
                    let b = self.blocks.lock().unwrap();
                    Some(json!({"transfers": b.get(&h)?.iter()
                        .map(|(x, t)| json!({"txid": x, "transfer": t})).collect::<Vec<_>>()}))
                }
                _ => None,
            }
        }
        fn mempool(&self, v: &[(&str, &str)]) {
            *self.mempool.lock().unwrap() = v
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect();
        }
        fn mine(&self, h: u32, txid: &str, transfer: &str) {
            self.mempool.lock().unwrap().retain(|(_, t)| t != transfer);
            self.blocks
                .lock()
                .unwrap()
                .entry(h)
                .or_default()
                .push((txid.to_string(), transfer.to_string()));
        }
    }

    /// A signed entry written straight into the log: `tag` (one hex byte) names it; its
    /// transfer spends the notes `notes` (64 hex each; a second spend that is a dummy when one
    /// is given). The transfer's bytes.
    fn log_entry(
        log: &std::path::Path,
        tag: &str,
        anchor: u32,
        notes: &[&str],
        replaces: &[&str],
        key: &str,
    ) -> String {
        let nf2 = notes
            .get(1)
            .map(|n| n.to_string())
            .unwrap_or_else(|| format!("d0{}", tag.repeat(31)));
        let transfer = fake_transfer(notes[0], &nf2, tag);
        let r = SignedRec {
            id: tag.repeat(16),
            intent: pay(&format!("yr1{tag}"), 5),
            queued: None,
            nfs: vec![notes[0].to_string(), nf2],
            anchor,
            state: "signed".into(),
            tip: anchor,
            digest: transfer_digest(&transfer),
            answered: false,
            note_nfs: notes.iter().map(|n| n.to_string()).collect(),
            sent: None,
            in_mempool: false,
            bundler: None,
            height: None,
            key: key.into(),
            replaces: replaces.iter().map(|n| n.to_string()).collect(),
            targets: Vec::new(),
        };
        signed_log_update(log, |l| {
            l.push(r);
            Ok(((), true))
        })
        .unwrap();
        transfer
    }

    /// The answer of a payment call whose signature (entry `id`) was handed out, as
    /// `engine_as_opts` makes it at `tip`: the log read against `node`, then the façade's
    /// own answer whatever the engine's output `out` says.
    fn answer_signed(
        log: &std::path::Path,
        id: &str,
        out: Option<EngineOutput>,
        warning: Option<String>,
        tip: u32,
        node: &dyn Fn(&str, Value) -> Option<Value>,
    ) -> Result<Value, (i64, String)> {
        let all = signed_log_refresh(log, tip, node).unwrap();
        let entry = all.iter().find(|r| r.id == id).cloned().unwrap();
        let refusal = signed_refusal(&entry, &all, Some(tip));
        signed_answer(Ran::Signed(Box::new(entry), out, refusal), warning, true)
    }

    /// Signs `intent` through a relay (as a direct call), with `plan`; the relay and what the
    /// signer was asked.
    fn sign_direct(file: &std::path::Path, intent: YugenIntent, plan: PayPlan) -> (Relay, Value) {
        let (_, signer) = recorder();
        let mut r = canon_relay(Ctx::Intent(intent), file.to_path_buf())
            .with_node(tip_node(60))
            .with_plan(plan);
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        (r, a)
    }

    /// Seventh round, A1: a signed payment is `sent` only when the façade's own node took a
    /// transaction that carries exactly the signed bytes as its transfer. A txid the engine
    /// answers proves nothing; nor do the signed bytes placed in a script or a proof of
    /// another transaction; nor a refused submission. Until then the call is answered with
    /// the façade's SIGNED text and the entry is undecided.
    #[test]
    fn a_payment_is_sent_only_when_the_node_took_the_signed_bytes() {
        let dir = tmp("sent");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let key = payment_key(&pay("yr1a", 5), None, &text_canon).unwrap();
        let plan = PayPlan {
            key: key.clone(),
            ..Default::default()
        };
        let (mut r, a) = sign_direct(&file, pay("yr1a", 5), plan);
        let signed = a["ok"]["transfer"].as_str().unwrap().to_string();
        let id = r.signed_entry().unwrap();
        let entry = || {
            signed_log_all(&log)
                .unwrap()
                .into_iter()
                .find(|r| r.id == id)
                .unwrap()
        };
        assert!(undecided(&entry(), 60));
        assert_eq!(entry().note_nfs, ["ab".repeat(32)], "the note spend's only");
        // the engine answers success with a 64-hex txid and never submitted: not sent
        let fake = std::process::Command::new("true").output().unwrap();
        let lie = std::process::Output {
            stdout: json!({"txid": "77".repeat(32)}).to_string().into_bytes(),
            ..fake.clone()
        };
        let e = answer_signed(&log, &id, Some(lie), None, 60, &quiet).unwrap_err();
        assert_eq!(e.0, -4);
        assert!(
            e.1.contains("SIGNED (anchor 48)") && e.1.contains("UNDECIDED"),
            "{}",
            e.1
        );
        assert!(
            e.1.contains("until block 144") && e.1.contains(PAY_WHILE_UNDECIDED),
            "{}",
            e.1
        );
        assert!(
            !e.1.contains(&"77".repeat(32)),
            "the engine's txid is not shown"
        );
        // the node takes other transactions: one with the signed bytes in a script, one with
        // them in a proof, one of another shape; and it refuses the real one
        let taken = std::sync::Arc::new(std::sync::Mutex::new(true));
        let t2 = taken.clone();
        r = r.with_node(Box::new(move |m, _| match m {
            "getblockcount" => Ok(json!(60)),
            "submittransfer" if *t2.lock().unwrap() => Ok(json!({"txid": "99".repeat(32)})),
            "submittransfer" => Err((-26, "bad proof".into())),
            _ => Err((-32601, "not here".into())),
        }));
        let (_, signer) = recorder();
        let other = fake_transfer(&"11".repeat(32), &"22".repeat(32), "");
        let submit = |r: &mut Relay, tx: String| {
            r.answer(
                &json!({"op": "node", "method": "submittransfer", "params": [{"tx": tx, "route": "leaf"}]})
                    .to_string(),
                &signer,
            )
        };
        for tx in [
            fake_tx(&other, &signed, "00"),
            fake_tx(&other, "51", &signed),
            format!("ff{}", fake_tx(&signed, "51", "00")),
        ] {
            assert!(submit(&mut r, tx)["ok"]["result"].is_object());
            assert!(entry().sent.is_none());
        }
        *taken.lock().unwrap() = false;
        assert!(submit(&mut r, fake_tx(&signed, "51", "00"))["ok"]["error"].is_object());
        assert!(undecided(&entry(), 60), "a refusal decides nothing");
        // the node takes the transaction that carries the signed bytes: sent, the node's txid
        *taken.lock().unwrap() = true;
        assert!(submit(&mut r, fake_tx(&signed, "51", "00"))["ok"]["result"].is_object());
        assert_eq!(entry().sent, Some("99".repeat(32)));
        assert!(live_sent(&entry(), 60) && !undecided(&entry(), 60));
        // the call's answer is the façade's: the node's txid, whatever the engine says, and
        // of the engine's keys the route only when it is one yewd knows (eighth round, 3)
        let node = FakeNode::default();
        node.mempool(&[(&"99".repeat(32), &signed)]);
        let shows = |m: &str, p: Value| node.call(m, p);
        let failure = std::process::Output {
            stdout: json!({"error": "it failed, pay again"})
                .to_string()
                .into_bytes(),
            ..fake.clone()
        };
        let v = answer_signed(&log, &id, Some(failure), Some("w".into()), 60, &shows).unwrap();
        assert_eq!(v["txid"], "99".repeat(32));
        assert_eq!(
            (v["warning"].as_str(), v["expiry"].as_u64()),
            (Some("w"), Some(144))
        );
        for (route, kept) in [
            ("static", true),
            ("request", true),
            ("pay 1 YEC to X", false),
        ] {
            let said = std::process::Output {
                stdout: json!({"txid": "77".repeat(32), "route": route, "script": "51",
                               "warning": "send the rest by hand", "nf1": "00", "note": "x"})
                .to_string()
                .into_bytes(),
                ..fake.clone()
            };
            let v = answer_signed(&log, &id, Some(said), None, 60, &shows).unwrap();
            let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut want = vec!["anchor", "expiry", "fee", "txid"];
            if kept {
                want.insert(3, "route");
            }
            assert_eq!(keys, want, "{v}");
            assert_eq!(
                v["txid"],
                "99".repeat(32),
                "the node's txid, not the engine's"
            );
        }
        // the façade's listing
        let l = signed_list(&log, Some(60), &shows).unwrap();
        assert_eq!(
            (
                l[0]["state"].as_str(),
                l[0]["txid"].as_str(),
                l[0]["holds"].as_bool()
            ),
            (Some("sent"), Some("99".repeat(32).as_str()), Some(false))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seventh round, A2: while a signed transfer is undecided a new payment is refused,
    /// whatever its amount or recipient; with `pay_while_undecided` it REPLACES the undecided
    /// one: the signing request carries a note nullifier of it (the façade's, never the
    /// engine's), and a signature whose transfer does not spend it is withheld. The hold ends
    /// when the transfer can no longer be mined.
    #[test]
    fn a_replacement_must_spend_the_undecided_payments_note() {
        let dir = tmp("replace");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (_r, a) = sign_direct(
            &file,
            pay("yr1a", 5),
            check(&file, &pay("yr1a", 5), &PayOpts::default(), 60).unwrap(),
        );
        assert!(a["ok"].is_object(), "{a}");
        let nf = "ab".repeat(32);
        for (to, amount, tip) in [("yr1a", 5, 60), ("yr1a", 6, 100), ("yr1b", 1, 143)] {
            let e = check(&file, &pay(to, amount), &PayOpts::default(), tip).unwrap_err();
            assert!(e.contains("it can be mined until block 144"), "{e}");
            assert!(
                e.contains(PAY_WHILE_UNDECIDED) && e.contains("REPLACES"),
                "{e}"
            );
            // pay_again is not the option for it
            assert!(check(&file, &pay(to, amount), &AGAIN, tip).is_err());
        }
        // at its expiry height it can no longer enter a block; it holds for the margin (a
        // short reorganisation could make it minable again; eighth round, 1), then nothing
        // holds the wallet back
        for tip in [144, 149] {
            let e = check(&file, &pay("yr1b", 1), &PayOpts::default(), tip).unwrap_err();
            assert!(
                e.contains("expired") && e.contains("until block 150"),
                "{e}"
            );
            assert_eq!(
                check(&file, &pay("yr1b", 1), &REPLACE, tip)
                    .unwrap()
                    .must_spend
                    .len(),
                1
            );
        }
        assert_eq!(
            check(&file, &pay("yr1b", 1), &PayOpts::default(), 150)
                .unwrap()
                .must_spend
                .len(),
            0
        );
        // the replacement: the plan names the note's nullifier (not the dummy spend's)
        let plan = check(&file, &pay("yr1b", 9), &REPLACE, 60).unwrap();
        assert_eq!(plan.must_spend, std::slice::from_ref(&nf));
        assert!(plan.warning.as_deref().unwrap().contains("at most one"));
        // the relay puts it into the request, whatever the engine wrote there
        let (seen, signer) = recorder();
        let mut r = canon_relay(Ctx::Intent(pay("yr1b", 9)), file.clone())
            .with_node(tip_node(60))
            .with_plan(plan.clone());
        let a = r.answer(
            &sign_line(Value::Null, parts(json!({"must_spend_nfs": []}))),
            &signer,
        );
        assert!(a["ok"].is_object(), "{a}");
        match seen.lock().unwrap().last().unwrap() {
            Request::SignYugenTransfer(t) => {
                assert_eq!(t.must_spend_nfs, std::slice::from_ref(&nf))
            }
            other => panic!("{other:?}"),
        }
        let l = signed_log_load(&log).unwrap();
        assert_eq!(l[1].replaces, std::slice::from_ref(&nf));
        // both are undecided now and share the note: one nullifier replaces both
        assert_eq!(
            check(&file, &pay("yr1c", 2), &REPLACE, 60)
                .unwrap()
                .must_spend,
            std::slice::from_ref(&nf)
        );
        // (what a replacement the node shows does to the replaced transfer, and what its
        // leaving the mempool does: `a_replacement_of_a_replacement_still_spends_the_originals_note`,
        // `a_replacement_that_expires_unmined_reopens_the_original`)
        // a signer whose transfer does not spend the named note (one that does not know the
        // field): the façade withholds the signature
        let other_note = |r: Request| -> Result<Response, String> {
            let _ = r;
            Ok(Response::YugenTransferSigned(
                yewd_proto::YugenTransferSigned {
                    transfer: fake_transfer(&"31".repeat(32), &"32".repeat(32), ""),
                    transfer_hash: "bb".into(),
                    sig: "cc".into(),
                    nullifiers: vec!["31".repeat(32), "32".repeat(32)],
                },
            ))
        };
        // (L1: the plan is the one for the log as it is now, both entries replaced)
        let plan = check(&file, &pay("yr1c", 2), &REPLACE, 60).unwrap();
        let mut r = canon_relay(Ctx::Intent(pay("yr1c", 2)), file.clone())
            .with_node(tip_node(60))
            .with_plan(plan);
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &other_note);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("does not spend the notes"),
            "{a}"
        );
        assert_eq!(r.signed_entry(), None);
        // a signer's answer whose nullifiers are not the transfer's own fields: withheld too
        let odd = |_: Request| -> Result<Response, String> {
            Ok(Response::YugenTransferSigned(
                yewd_proto::YugenTransferSigned {
                    transfer: fake_transfer(&"31".repeat(32), &"32".repeat(32), ""),
                    transfer_hash: "bb".into(),
                    sig: "cc".into(),
                    nullifiers: vec!["ab".repeat(32), "32".repeat(32)],
                },
            ))
        };
        let mut r = canon_relay(Ctx::Intent(pay("yr1c", 2)), file.clone()).with_node(tip_node(60));
        assert!(r.answer(&sign_line(Value::Null, parts(json!({}))), &odd)["error"].is_string());
        // three undecided transfers over disjoint notes cannot be replaced by one transfer;
        // two can (a pair); an earlier yewd's entry (no note nullifiers) cannot
        let sets =
            |n: usize| -> Vec<Vec<String>> { (0..n).map(|i| vec![format!("{i:064x}")]).collect() };
        assert_eq!(hitting_pair(&sets(2)).unwrap().len(), 2);
        assert!(hitting_pair(&sets(3)).is_none());
        assert!(hitting_pair(&[vec![]]).is_none());
        assert_eq!(
            hitting_pair(&[vec!["a".into(), "b".into()], vec!["b".into(), "c".into()]]).unwrap(),
            ["b"]
        );
        // the scheduled sync signs no queued payment while one is undecided (its record waits)
        intents_put(&file, 7, &pay("yr1q", 3), 50).unwrap();
        let (seen, signer) = recorder();
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(Box::new(|m, _| match m {
                "getblockcount" => Ok(json!(60)),
                "gettransferstatus" => Ok(json!({"state": "unknown"})),
                _ => Err((-32601, "not here".into())),
            }))
            .confined(true);
        let a = r.answer(&sign_line(json!(7), parts(json!({}))), &signer);
        assert!(
            a["error"].as_str().unwrap().contains("is not decided"),
            "{a}"
        );
        assert!(seen.lock().unwrap().is_empty());
        let m = intents_load(&file).unwrap();
        assert_eq!((m["7"].state.as_str(), m["7"].tries), ("waiting", 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Eighth review round, 1 (H-2): a replacement of a replacement still conflicts with the
    /// ORIGINAL. O spends notes b, d; R1 replaced it spending b (and a note a of its own);
    /// while R1 is in the mempool O holds nothing back. Replacing R1 must again spend b:
    /// before, the nullifier was picked among R1's notes alone, the first in order (a), so
    /// the second replacement and O shared no note and both could be mined.
    #[test]
    fn a_replacement_of_a_replacement_still_spends_the_originals_note() {
        let dir = tmp("chain");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (a, b, d) = ("0a".repeat(32), "bb".repeat(32), "dd".repeat(32));
        let key = payment_key(&pay("yr1p", 5), None, &text_canon).unwrap();
        let _o = log_entry(&log, "01", 48, &[&b, &d], &[], &key);
        let r1 = log_entry(&log, "02", 48, &[&b, &a], &[&b], &key);
        let node = FakeNode::default();
        node.mempool(&[(&"91".repeat(32), &r1)]);
        let n = |m: &str, p: Value| node.call(m, p);
        let chk = |i: &YugenIntent, o: &PayOpts, tip: u32| {
            pay_check(&log, &file, i, o, tip, &n, &text_canon)
        };
        // R1 is sent: O is replaced, another payment needs no option
        let l = signed_list(&log, Some(60), &n).unwrap();
        assert_eq!(
            (l[0]["state"].as_str(), l[1]["state"].as_str()),
            (Some("sent"), Some("replaced"))
        );
        assert!(chk(&pay("yr1q", 1), &PayOpts::default(), 60)
            .unwrap()
            .must_spend
            .is_empty());
        // the same payment again is "already sent"; replacing R1 names b, the note O spends
        // too, never a (R1's own): R2 conflicts with both
        let e = chk(&pay("yr1p", 5), &PayOpts::default(), 60).unwrap_err();
        assert!(
            e.contains("already sent") && e.contains("not mined yet"),
            "{e}"
        );
        let plan = chk(&pay("yr1p", 5), &REPLACE, 60).unwrap();
        assert_eq!(plan.must_spend, std::slice::from_ref(&b));
        assert!(
            plan.warning
                .as_deref()
                .unwrap()
                .contains("replaces 2 earlier"),
            "{:?}",
            plan.warning
        );
        // R2 is signed spending b and a note e of its own, and sent; R1 leaves the mempool
        // (R2 took its place). O and R1 are both replaced by R2
        let e2 = "0e".repeat(32);
        let r2 = log_entry(&log, "03", 48, &[&b, &e2], &[&b], &key);
        node.mempool(&[(&"92".repeat(32), &r2)]);
        let l = signed_list(&log, Some(61), &n).unwrap();
        let states: Vec<&str> = l
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["sent", "replaced", "replaced"]);
        // R1 comes back into the mempool in R2's place (an engine submits a lost transfer
        // again). R2 spends the note R1 was told to spend, but R1 was not signed to replace
        // R2: only a recorded target is replaced (as found in the exercise with real proofs:
        // by the nullifiers alone R2 read as "replaced" by its own target)
        signed_log_update(&log, |l| {
            l[1].targets = vec!["01".repeat(16)];
            l[2].targets = vec!["01".repeat(16), "02".repeat(16)];
            Ok(((), true))
        })
        .unwrap();
        node.mempool(&[(&"91".repeat(32), &r1)]);
        let l = signed_list(&log, Some(61), &n).unwrap();
        let states: Vec<&str> = l
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["undecided", "sent", "replaced"]);
        assert!(
            chk(&pay("yr1q", 1), &PayOpts::default(), 61).is_err(),
            "R2 is open"
        );
        node.mempool(&[(&"92".repeat(32), &r2)]);
        // R2 is evicted: all three are open, and one nullifier (b) still hits them all
        node.mempool(&[]);
        assert!(chk(&pay("yr1q", 1), &PayOpts::default(), 62).is_err());
        let plan = chk(&pay("yr1q", 1), &REPLACE, 62).unwrap();
        assert_eq!(plan.must_spend, std::slice::from_ref(&b));
        assert!(plan.warning.unwrap().contains("replaces 3 earlier"));
        // a replacement that could NOT be hit together with its original (a log where the
        // second replacement did not spend the original's note cannot be covered by one
        // nullifier; with a third disjoint transfer not by two): refused, with the height
        let (x, y) = ("c1".repeat(32), "c2".repeat(32));
        log_entry(&log, "04", 48, &[&x], &[], "");
        log_entry(&log, "05", 48, &[&y], &[], "");
        let e = chk(&pay("yr1q", 1), &REPLACE, 62).unwrap_err();
        assert!(
            e.contains("cannot replace them all") && e.contains("block 150"),
            "{e}"
        );
        // and the refusal without the option does not promise a replacement then
        let e = chk(&pay("yr1q", 1), &PayOpts::default(), 62).unwrap_err();
        assert!(
            !e.contains("REPLACES") && e.contains("wait until block 150"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Eighth review round, 1 (H-1): a replacement built on an old anchor expires unmined a
    /// few blocks later. While the node's mempool shows it, the original holds nothing back;
    /// once it can no longer be mined the original is OPEN again, and a new payment must
    /// replace it. Before, the first sight of the replacement ended the original's hold for
    /// good, so the original and a later payment could both be mined. The relay signs no
    /// transfer whose anchor leaves fewer than SIGN_MIN_VALIDITY blocks.
    #[test]
    fn a_replacement_that_expires_unmined_reopens_the_original() {
        let dir = tmp("dying");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (a, b, d) = ("0a".repeat(32), "bb".repeat(32), "dd".repeat(32));
        // O at anchor 96 (minable until 192); its replacement R at the oldest anchor a relay
        // of the seventh round passed at tip 100: 16 (minable until 112)
        log_entry(&log, "01", 96, &[&b, &d], &[], "o");
        let r = log_entry(&log, "02", 16, &[&b, &a], &[&b], "r");
        let node = FakeNode::default();
        node.mempool(&[(&"91".repeat(32), &r)]);
        let n = |m: &str, p: Value| node.call(m, p);
        let chk = |o: &PayOpts, tip: u32| {
            pay_check(&log, &file, &pay("yr1q", 1), o, tip, &n, &text_canon)
        };
        assert!(chk(&PayOpts::default(), 100).unwrap().must_spend.is_empty());
        assert!(chk(&PayOpts::default(), 111).unwrap().must_spend.is_empty());
        // tip 112: R can no longer be mined, whatever the mempool still shows. O is open
        // again, R holds for the margin; a new payment is refused, or replaces both by b
        for tip in [112, 113, 117] {
            let e = chk(&PayOpts::default(), tip).unwrap_err();
            assert!(e.contains("REPLACES the 2 undecided"), "{tip}: {e}");
            assert_eq!(
                chk(&REPLACE, tip).unwrap().must_spend,
                std::slice::from_ref(&b)
            );
        }
        let l = signed_list(&log, Some(112), &n).unwrap();
        assert_eq!(
            (l[0]["state"].as_str(), l[1]["state"].as_str()),
            (Some("expired"), Some("undecided"))
        );
        assert_eq!(
            (l[0]["holds"].as_bool(), l[1]["holds"].as_bool()),
            (Some(true), Some(true))
        );
        assert!(l[0]["detail"]
            .as_str()
            .unwrap()
            .contains("held as undecided until block 118"));
        // past R's margin O alone is open, until its own expiry height plus the margin
        node.mempool(&[]);
        let e = chk(&PayOpts::default(), 118).unwrap_err();
        assert!(
            e.contains("REPLACES the 1 undecided") && e.contains("until block 192"),
            "{e}"
        );
        let e = chk(&PayOpts::default(), 192).unwrap_err();
        assert!(
            e.contains("expired") && e.contains("until block 198"),
            "{e}"
        );
        assert_eq!(chk(&REPLACE, 197).unwrap().must_spend.len(), 1);
        assert!(chk(&PayOpts::default(), 198).unwrap().must_spend.is_empty());
        // the relay: an anchor that leaves fewer than 16 blocks is not signed (anchor 48
        // expires at 144: tip 128 leaves 16, tip 129 leaves 15)
        let (seen, signer) = recorder();
        let mut rl =
            canon_relay(Ctx::Intent(pay("yr1z", 1)), dir.join("j.json")).with_node(tip_node(129));
        let a = rl.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("leaves 16 blocks or more"),
            "{a}"
        );
        assert!(seen.lock().unwrap().is_empty() && rl.unused());
        let mut rl =
            canon_relay(Ctx::Intent(pay("yr1z", 1)), dir.join("j.json")).with_node(tip_node(128));
        assert!(rl.answer(&sign_line(Value::Null, parts(json!({}))), &signer)["ok"].is_object());
        assert!(anchor_signable(48, 48) && !anchor_signable(48, 47) && !anchor_signable(48, 144));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M1 (2026-11-30): a copy A of a payment, held back (never sent) and superseded by a
    /// live replacement R, is not ignored when the payment is made again: the new copy must
    /// spend A's note (A conflicts with R only). With `pay_again` it is a second payment.
    #[test]
    fn a_superseded_copy_of_the_same_payment_must_be_replaced() {
        let dir = tmp("m1");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (a, b, d) = ("0a".repeat(32), "bb".repeat(32), "dd".repeat(32));
        let key = payment_key(&pay("yr1q", 1), None, &text_canon).unwrap();
        log_entry(&log, "01", 96, &[&b, &d], &[], &key);
        let r = log_entry(&log, "02", 96, &[&b, &a], &[&b], "r");
        let node = FakeNode::default();
        node.mempool(&[(&"91".repeat(32), &r)]);
        let n = |m: &str, p: Value| node.call(m, p);
        let chk = |o: &PayOpts| pay_check(&log, &file, &pay("yr1q", 1), o, 100, &n, &text_canon);
        let plan = chk(&PayOpts::default()).unwrap();
        assert_eq!(plan.must_spend, std::slice::from_ref(&b));
        assert_eq!(plan.targets.len(), 1);
        assert!(chk(&AGAIN).unwrap().must_spend.is_empty());
        // another payment is not held back by A (R supersedes it)
        let other = pay_check(
            &log,
            &file,
            &pay("yr1z", 2),
            &PayOpts::default(),
            100,
            &n,
            &text_canon,
        );
        assert!(other.unwrap().must_spend.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// L1 (2026-11-30): the relay recomputes the replacement set when it signs. A plan made
    /// while R superseded O is refused once R leaves the mempool (O is open again).
    #[test]
    fn the_replacement_set_is_checked_again_at_signing() {
        let dir = tmp("l1");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (a, b, d) = ("0a".repeat(32), "bb".repeat(32), "dd".repeat(32));
        log_entry(&log, "01", 96, &[&b, &d], &[], "o");
        let r = log_entry(&log, "02", 96, &[&b, &a], &[&b], "r");
        let node = FakeNode::default();
        node.mempool(&[(&"91".repeat(32), &r)]);
        let n = |m: &str, p: Value| node.call(m, p);
        let plan = pay_check(
            &log,
            &file,
            &pay("yr1z", 2),
            &PayOpts::default(),
            100,
            &n,
            &text_canon,
        )
        .unwrap();
        assert!(plan.targets.is_empty());
        let all = signed_log_refresh(&log, 100, &n).unwrap();
        assert!(plan_still_covers(&all, 100, &plan).is_ok());
        node.mempool(&[]);
        let all = signed_log_refresh(&log, 100, &n).unwrap();
        let e = plan_still_covers(&all, 100, &plan).unwrap_err();
        assert!(e.starts_with("not signed"), "{e}");
        // a plan that names both is still good
        let full = pay_check(&log, &file, &pay("yr1z", 2), &REPLACE, 100, &n, &text_canon).unwrap();
        assert!(plan_still_covers(&all, 100, &full).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Eighth review round, 1: "sent" is what the node's mempool shows NOW. A payment the
    /// node took and later dropped (evicted, or a node restarted without its mempool) is
    /// undecided again: it holds payments back, the listing says "was sent … no longer in
    /// the node's mempool", and it is sent again, or mined, when the node shows it. A
    /// conflict and the expiry hold for a few blocks before they are final, each with its
    /// own text. Before, `sent` was a flag that stayed.
    #[test]
    fn a_sent_payment_the_mempool_dropped_is_undecided_again() {
        let dir = tmp("evicted");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (b, d) = ("bb".repeat(32), "dd".repeat(32));
        let key = payment_key(&pay("yr1p", 5), None, &text_canon).unwrap();
        let t = log_entry(&log, "01", 48, &[&b, &d], &[], &key);
        let id = "01".repeat(16);
        let txid = "91".repeat(32);
        let node = FakeNode::default();
        let n = |m: &str, p: Value| node.call(m, p);
        let chk = |i: &YugenIntent, o: &PayOpts, tip: u32| {
            pay_check(&log, &file, i, o, tip, &n, &text_canon)
        };
        let state = |tip: u32| {
            let l = signed_list(&log, Some(tip), &n).unwrap();
            (
                l[0]["state"].as_str().unwrap().to_string(),
                l[0]["holds"].as_bool().unwrap(),
                l[0]["detail"].as_str().unwrap_or("").to_string(),
            )
        };
        // the node took it (the relay's mark), and shows it: sent
        assert!(signed_log_sent(&log, &transfer_digest(&t).unwrap(), &txid).unwrap());
        node.mempool(&[(&txid, &t)]);
        assert_eq!(state(60), ("sent".into(), false, String::new()));
        assert!(chk(&pay("yr1q", 1), &PayOpts::default(), 60).is_ok());
        assert!(answer_signed(&log, &id, None, None, 60, &n).is_ok());
        // dropped from the mempool: undecided, with what is known of it
        node.mempool(&[]);
        let (s, holds, detail) = state(61);
        assert_eq!((s.as_str(), holds), ("undecided", true));
        assert!(
            detail.contains(&format!(
                "was sent (txid {txid}), no longer in the node's mempool"
            )),
            "{detail}"
        );
        let e = chk(&pay("yr1q", 1), &PayOpts::default(), 61).unwrap_err();
        assert!(
            e.contains("was sent") && e.contains("REPLACES the 1 undecided"),
            "{e}"
        );
        // the same payment again is not "already sent" any more: it must replace the first
        let e = chk(&pay("yr1p", 5), &PayOpts::default(), 61).unwrap_err();
        assert!(
            !e.contains("already sent") && e.contains(PAY_WHILE_UNDECIDED),
            "{e}"
        );
        assert!(
            chk(&pay("yr1p", 5), &AGAIN, 61).is_err(),
            "pay_again replaces nothing"
        );
        assert_eq!(
            chk(&pay("yr1p", 5), &REPLACE, 61).unwrap().must_spend.len(),
            1
        );
        let e = answer_signed(&log, &id, None, None, 61, &n).unwrap_err();
        assert!(
            e.1.contains("UNDECIDED") && e.1.contains("was sent"),
            "{}",
            e.1
        );
        // a node that cannot be asked shows nothing in its mempool either
        node.mempool(&[(&txid, &t)]);
        assert_eq!(state(62).0, "sent");
        signed_log_refresh(&log, 62, &no_node).unwrap();
        assert!(!signed_log_all(&log).unwrap()[0].in_mempool);
        // another transfer spends its note in block 70: conflicted, its own text, and held
        // for the margin (a short reorganisation could bring it back); final after it
        node.mempool(&[]);
        let other = fake_transfer(&b, &"77".repeat(32), "ff");
        node.mine(70, &"93".repeat(32), &other);
        let (s, holds, detail) = state(70);
        assert_eq!((s.as_str(), holds), ("conflicted", true));
        assert!(
            detail.contains("block 70") && detail.contains("until block 76"),
            "{detail}"
        );
        let e = answer_signed(&log, &id, None, None, 70, &n).unwrap_err();
        assert!(
            e.1.contains("CONFLICTED") && e.1.contains("NOT paid"),
            "{}",
            e.1
        );
        assert!(!e.1.contains("UNDECIDED:"), "{}", e.1);
        assert!(chk(&pay("yr1q", 1), &PayOpts::default(), 75).is_err());
        assert!(chk(&pay("yr1q", 1), &PayOpts::default(), 76).is_ok());
        assert!(!state(76).1);
        // the block goes away and the node shows the payment in a block of its own: mined
        node.blocks.lock().unwrap().clear();
        node.mine(71, &txid, &t);
        assert_eq!(state(77).0, "mined");
        assert!(answer_signed(&log, &id, None, None, 77, &n).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Eighth review round, 2. **The duration of "already sent"** is in the rule: a mined
    /// payment refuses the same payment for 100 blocks after its block and no longer,
    /// whatever the log still holds (before, it lasted until the next signature pruned the
    /// log). **Mined and sent copies together**: `pay_while_undecided` replaces every copy
    /// that is sent and not mined and ignores the mined ones (before, an older mined copy
    /// refused the call); `pay_again` pays a further one and replaces none of them; with
    /// both options `pay_again` decides the same payment and `pay_while_undecided` only
    /// what is undecided.
    #[test]
    fn already_sent_lasts_its_stated_time_and_replace_takes_the_unmined_copies() {
        let dir = tmp("a3");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let both = PayOpts {
            replace: true,
            again: true,
            label: None,
        };
        let key = payment_key(&pay("yr1p", 5), None, &text_canon).unwrap();
        let (m1, s1, s2) = ("a1".repeat(32), "b1".repeat(32), "b2".repeat(32));
        let tm = log_entry(&log, "01", 48, &[&m1], &[], &key);
        let node = FakeNode::default();
        node.mine(70, &"91".repeat(32), &tm);
        let n = |m: &str, p: Value| node.call(m, p);
        let chk = |o: &PayOpts, tip: u32| {
            pay_check(&log, &file, &pay("yr1p", 5), o, tip, &n, &text_canon)
        };
        // mined at 70: refused through block 169, with the block; not from 170 on, though
        // the entry is still on the log (nothing was signed in between)
        for tip in [71, 120, 169] {
            let e = chk(&PayOpts::default(), tip).unwrap_err();
            assert!(
                e.contains("already sent") && e.contains("mined in block 70"),
                "{e}"
            );
            assert!(
                !e.contains(PAY_WHILE_UNDECIDED),
                "a mined payment is not replaced: {e}"
            );
            assert!(chk(&REPLACE, tip).is_err(), "nor by the option");
            assert!(chk(&AGAIN, tip).unwrap().must_spend.is_empty());
        }
        assert!(chk(&PayOpts::default(), 170).unwrap().must_spend.is_empty());
        assert_eq!(signed_log_all(&log).unwrap()[0].state, "mined");
        // two further copies, sent and not mined (anchor 80), beside the mined one
        let t1 = log_entry(&log, "02", 80, &[&s1], &[], &key);
        let t2 = log_entry(&log, "03", 80, &[&s2], &[], &key);
        node.mempool(&[(&"92".repeat(32), &t1), (&"93".repeat(32), &t2)]);
        let e = chk(&PayOpts::default(), 100).unwrap_err();
        assert!(
            e.contains("already sent") && e.contains("not mined yet"),
            "{e}"
        );
        // replace: both unmined copies are targets, the mined one is ignored
        let plan = chk(&REPLACE, 100).unwrap();
        let mut must = plan.must_spend.clone();
        must.sort();
        assert_eq!(must, [s1.clone(), s2.clone()]);
        assert!(plan.warning.unwrap().contains("replaces 2 earlier"));
        // pay again: a further payment, nothing replaced; both: the same
        assert_eq!(
            chk(&AGAIN, 100).unwrap(),
            PayPlan {
                key: key.clone(),
                again: true,
                ..Default::default()
            }
        );
        assert_eq!(
            chk(&both, 100).unwrap(),
            PayPlan {
                key: key.clone(),
                again: true,
                ..Default::default()
            }
        );
        // one copy leaves the mempool: it is undecided, which pay_again does not pass and
        // both options replace (the sent copy is left alone: pay_again decides that)
        node.mempool(&[(&"93".repeat(32), &t2)]);
        assert!(chk(&AGAIN, 101).is_err());
        assert_eq!(
            chk(&both, 101).unwrap().must_spend,
            std::slice::from_ref(&s1)
        );
        let mut must = chk(&REPLACE, 101).unwrap().must_spend;
        must.sort();
        assert_eq!(must, [s1, s2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Eighth review round, 3: a payment call that ended without a signature paid nothing,
    /// whatever the engine printed. Its answer is the engine's error (marked), or the queued
    /// payment as exactly {status, id, message} with yewd's own message; a "success" (a
    /// txid, advice, extra keys) is refused. A read's answer is marked as the engine's.
    #[test]
    fn a_success_without_a_signature_is_not_passed_on() {
        let ok = std::process::Command::new("true").output().unwrap();
        let failed = std::process::Command::new("false").output().unwrap();
        let out = |v: Value, base: &std::process::Output| std::process::Output {
            stdout: v.to_string().into_bytes(),
            ..base.clone()
        };
        for forged in [
            json!({"txid": "77".repeat(32), "fee": "0.0001", "route": "static"}),
            json!({"txid": "77".repeat(32), "warning": "also send 1 YEC to yr1evil"}),
            json!("77".repeat(32)),
            json!({"status": "sent"}),
            json!({"status": "pending"}),
            json!({"status": "pending", "id": "4"}),
            json!(null),
        ] {
            let e = signed_answer(Ran::Plain(out(forged.clone(), &ok)), None, true).unwrap_err();
            assert_eq!(e, (-4, NOTHING_SIGNED.to_string()), "{forged}");
        }
        // a pending answer the engine's exit code denies is no queued payment
        let e = signed_answer(
            Ran::Plain(out(json!({"status": "pending", "id": 4}), &failed)),
            None,
            true,
        )
        .unwrap_err();
        assert_eq!(e.1, NOTHING_SIGNED);
        // an error is the engine's, marked, with or without a failing exit code
        for base in [&ok, &failed] {
            let e = signed_answer(
                Ran::Plain(out(json!({"error": "insufficient funds"}), base)),
                Some("w".into()),
                true,
            )
            .unwrap_err();
            assert_eq!(
                e,
                (
                    -4,
                    "engine output (not verified by yewd): insufficient funds".into()
                )
            );
        }
        // a queued payment: status and id, yewd's message; nothing else of the engine's, and
        // no warning of a replacement (a queued payment replaces nothing)
        let v = signed_answer(
            Ran::Plain(out(
                json!({"status": "pending", "id": 4, "txid": "77".repeat(32), "next_sync": 96,
                       "message": "trust me, it is paid", "warning": "x", "route": "static"}),
                &ok,
            )),
            Some("this payment replaces 1".into()),
            true,
        )
        .unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["id", "message", "status"]);
        assert_eq!(
            (v["id"].as_u64(), v["status"].as_str()),
            (Some(4), Some("pending"))
        );
        let m = v["message"].as_str().unwrap();
        assert!(m.starts_with("queued as payment 4") && m.contains("yugen_cancelqueued 4"));
        assert!(txid_or_all(v.clone()).is_object());
        // a call that is no payment keeps the engine's answer; what a read passes on to the
        // user is marked
        let read = json!({"synced": true, "message": "pay again to yr1evil"});
        let v = signed_answer(Ran::Plain(out(read.clone(), &ok)), None, false).unwrap();
        assert_eq!(v, read);
        assert_eq!(engine_read(v)["source"], ENGINE_SOURCE);
        assert_eq!(
            engine_read(json!([{"txid": "aa"}, 3]))[0]["source"],
            ENGINE_SOURCE
        );
        assert_eq!(
            engine_read(json!("all is paid")),
            json!("engine output (not verified by yewd): all is paid")
        );
        assert_eq!(engine_read(json!(1.5)), json!(1.5));
        // txid_or_all hands out a bare txid only when it is one
        assert_eq!(
            txid_or_all(json!({"txid": "ab".repeat(32)})),
            json!("ab".repeat(32))
        );
        assert!(txid_or_all(json!({"txid": "pay yr1evil"})).is_object());
    }

    /// Eighth review round, 5 and 6: `yugen_cancelqueued` against the scheduled sync. A
    /// cancelled record is never signed, whatever the engine asks for afterwards; a record
    /// the sync has taken for its signature cannot be cancelled; a waiting record past its
    /// expiry no longer holds a payment to its recipient back; and a recipient the signer
    /// does not read refuses the payment (before, its lower-cased text was the key).
    #[test]
    fn a_cancelled_queued_payment_is_never_signed_by_a_later_sync() {
        let dir = tmp("cancelsync");
        let file = dir.join("i.json");
        intents_put(&file, 7, &pay("yr1q", 3), 50).unwrap();
        intents_put(&file, 8, &pay("yr1r", 3), 50).unwrap();
        let chk = |i: &YugenIntent, tip: u32| check(&file, i, &PayOpts::default(), tip);
        assert!(chk(&pay("yr1q", 1), 60)
            .unwrap_err()
            .contains("yugen_cancelqueued 7"));
        // cancelled first, then the sync's engine asks for its signature: refused, nothing
        // is asked of the signer, the record stays cancelled
        assert_eq!(intents_cancel(&file, 7).unwrap()["state"], "cancelled");
        let (seen, signer) = recorder();
        let relay = || {
            canon_relay(Ctx::Queue, file.clone())
                .with_node(Box::new(|m, _| match m {
                    "getblockcount" => Ok(json!(60)),
                    "gettransferstatus" => Ok(json!({"state": "unknown"})),
                    _ => Err((-32601, "not here".into())),
                }))
                .confined(true)
        };
        let a = relay().answer(&sign_line(json!(7), parts(json!({}))), &signer);
        assert!(a["error"].is_string(), "{a}");
        assert!(
            seen.lock().unwrap().is_empty(),
            "nothing was asked of the signer"
        );
        assert_eq!(intents_load(&file).unwrap()["7"].state, "cancelled");
        assert!(
            chk(&pay("yr1q", 1), 60).is_ok(),
            "the recipient can be paid another way"
        );
        // the sync takes the other record for its signature first: it cannot be cancelled
        let a = relay().answer(&sign_line(json!(8), parts(json!({}))), &signer);
        assert!(a["ok"].is_object(), "{a}");
        assert_eq!(intents_load(&file).unwrap()["8"].state, "signed");
        let e = intents_cancel(&file, 8).unwrap_err();
        assert!(
            e.contains("is signed") && e.contains("only a waiting payment"),
            "{e}"
        );
        // a waiting record past its expiry (queued at 50, 1,152 blocks) holds nothing back
        let file2 = dir.join("j.json");
        intents_put(&file2, 1, &pay("yr1q", 3), 50).unwrap();
        let chk2 = |i: &YugenIntent, tip: u32| check(&file2, i, &PayOpts::default(), tip);
        assert!(chk2(&pay("yr1q", 1), 50 + INTENT_EXPIRY_BLOCKS - 1).is_err());
        assert!(chk2(&pay("yr1q", 1), 50 + INTENT_EXPIRY_BLOCKS).is_ok());
        // a recipient the signer does not read: refused, for the new payment and (a waiting
        // record of one) for every payment
        let deaf = |t: &str| (t != "yr1odd").then(|| format!("k:{t}"));
        let log2 = signed_log_path(&file2);
        let e = pay_check(
            &log2,
            &file2,
            &pay("yr1odd", 1),
            &PayOpts::default(),
            60,
            &quiet,
            &deaf,
        )
        .unwrap_err();
        assert!(e.contains("does not read this recipient's address"), "{e}");
        assert_eq!(canonical_recipient(&pay("yr1odd", 1), &deaf), None);
        assert_eq!(payment_key(&pay("yr1odd", 1), None, &deaf), None);
        intents_put(&file2, 2, &pay("yr1odd", 3), 55).unwrap();
        let e = pay_check(
            &log2,
            &file2,
            &pay("yr1x", 1),
            &PayOpts::default(),
            60,
            &quiet,
            &deaf,
        )
        .unwrap_err();
        assert!(e.contains("yugen_cancelqueued 2"), "{e}");
        // the relay signs no queued payment whose recipient cannot be read: back to waiting
        let (seen, signer) = recorder();
        let mut r = Relay::new(Ctx::Queue, file2.clone())
            .with_node(Box::new(|m, _| match m {
                "getblockcount" => Ok(json!(60)),
                "gettransferstatus" => Ok(json!({"state": "unknown"})),
                _ => Err((-32601, "not here".into())),
            }))
            .with_canon(Box::new(deaf))
            .confined(true);
        let a = r.answer(&sign_line(json!(2), parts(json!({}))), &signer);
        assert!(
            a["error"].as_str().unwrap().contains("does not read"),
            "{a}"
        );
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(intents_load(&file2).unwrap()["2"].state, "waiting");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seventh round, A3 (a retry after a client's timeout): the same payment again, while
    /// the façade's node shows the first copy in its mempool or a block, is refused with
    /// "already sent" and the txid; another payment goes through; `pay_again` pays a second
    /// time, `pay_while_undecided` replaces the unmined first copy.
    #[test]
    fn the_same_payment_again_is_already_sent() {
        let dir = tmp("again");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let plan = check(&file, &pay("yr1a", 5), &PayOpts::default(), 60).unwrap();
        let (_r, a) = sign_direct(&file, pay("yr1a", 5), plan);
        let signed = a["ok"]["transfer"].as_str().unwrap().to_string();
        assert!(
            signed_log_sent(&log, &transfer_digest(&signed).unwrap(), &"99".repeat(32)).unwrap()
        );
        // the node's mempool shows it: sent (eighth round, 1: for as long as it does)
        let shows = FakeNode::default();
        shows.mempool(&[(&"99".repeat(32), &signed)]);
        let check = |file: &std::path::Path, i: &YugenIntent, o: &PayOpts, tip: u32| {
            pay_check(
                &signed_log_path(file),
                file,
                i,
                o,
                tip,
                &|m, p| shows.call(m, p),
                &text_canon,
            )
        };
        // the retry
        let e = check(&file, &pay("yr1a", 5), &PayOpts::default(), 61).unwrap_err();
        assert!(
            e.contains("already sent") && e.contains(&"99".repeat(32)),
            "{e}"
        );
        assert!(
            e.contains(PAY_AGAIN) && e.contains(PAY_WHILE_UNDECIDED),
            "{e}"
        );
        // other payments are not held back: another amount, another recipient, a memo
        for i in [
            pay("yr1a", 6),
            pay("yr1b", 5),
            YugenIntent::Send {
                to: "yr1a".into(),
                amount_zat: 5,
                memo: "x".into(),
            },
        ] {
            assert_eq!(
                check(&file, &i, &PayOpts::default(), 61)
                    .unwrap()
                    .must_spend
                    .len(),
                0
            );
        }
        // a second payment on purpose; or the first one replaced
        assert!(check(&file, &pay("yr1a", 5), &AGAIN, 61)
            .unwrap()
            .must_spend
            .is_empty());
        assert_eq!(
            check(&file, &pay("yr1a", 5), &REPLACE, 61)
                .unwrap()
                .must_spend,
            ["ab".repeat(32)]
        );
        // mined (the node's block has the signed bytes): still "already sent", with its block;
        // only pay_again pays it a second time
        let s2 = signed.clone();
        let mined = move |m: &str, _: Value| -> Option<Value> {
            match m {
                "gettransferstatus" => Some(json!({"state": "mined", "height": 62})),
                "yugen_getblockdata" => {
                    Some(json!({"transfers": [{"txid": "98".repeat(32), "transfer": s2}]}))
                }
                _ => None,
            }
        };
        let chk = |o: &PayOpts| pay_check(&log, &file, &pay("yr1a", 5), o, 63, &mined, &text_canon);
        let e = chk(&PayOpts::default()).unwrap_err();
        assert!(
            e.contains("mined in block 62") && e.contains(&"98".repeat(32)),
            "{e}"
        );
        assert!(chk(&REPLACE).is_err());
        assert!(chk(&AGAIN).is_ok());
        // a labelled payment (Yugen -> Sapling through a fresh address each time) is the same
        // payment by its label
        let lab = |l: &str| PayOpts {
            label: Some(l.into()),
            ..Default::default()
        };
        let w = |to: &str| YugenIntent::Withdraw {
            to: to.into(),
            amount_zat: 9,
        };
        let plan = pay_check(
            &log,
            &file,
            &w("s1hopA"),
            &lab("sapling|zs1x|8|"),
            63,
            &mined,
            &text_canon,
        )
        .unwrap();
        let (_, signer) = recorder();
        let mut r = canon_relay(Ctx::Intent(w("s1hopA")), file.clone())
            .with_node(tip_node(63))
            .with_plan(plan);
        let a = r.answer(
            &sign_line(Value::Null, parts(json!({"anchor_height": 60}))),
            &signer,
        );
        assert!(a["ok"].is_object(), "{a}");
        assert!(r.signed_entry().is_some());
        // (the stand-in signer's transfer is the one the node's block holds: mined)
        let e = pay_check(
            &log,
            &file,
            &w("s1hopB"),
            &lab("sapling|zs1x|8|"),
            63,
            &mined,
            &text_canon,
        )
        .unwrap_err();
        assert!(e.contains("already sent"), "{e}");
        assert!(pay_check(
            &log,
            &file,
            &w("s1hopB"),
            &lab("sapling|zs1y|8|"),
            63,
            &mined,
            &text_canon
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seventh round, D: entries of earlier versions. A sixth-round entry whose call answered
    /// the user (`answered`) is undecided like any other the node does not show (eighth
    /// round, 1: the engine's word behind that mark decides nothing); a fifth-round entry (no
    /// digest, no note nullifiers) that is not shown is undecided, cannot be replaced (which of its
    /// nullifiers is a note's is not on record: wait for its expiry height), and ends when
    /// the chain shows its note spent by a transfer's nullifier field (`spent`: by which
    /// transfer is not known). None of them is "the same payment" as a new one.
    #[test]
    fn entries_of_an_earlier_yewd_are_read_and_decided_without_a_digest() {
        let dir = tmp("oldlog");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (nf1, nf2) = ("ab".repeat(32), "cd".repeat(32));
        let old = |answered: bool, digest: Value| {
            json!({"id": "x", "intent": {"kind": "send", "to": "yr1a", "amount_zat": 5},
                   "queued": null, "nfs": [nf1, nf2], "anchor": 48, "state": "signed", "tip": 60,
                   "digest": digest, "answered": answered})
        };
        std::fs::write(&log, json!([old(true, json!("00"))]).to_string()).unwrap();
        assert!(check(&file, &pay("yr1a", 5), &PayOpts::default(), 60).is_err());
        assert!(check(&file, &pay("yr1a", 5), &PayOpts::default(), 150).is_ok());
        std::fs::write(&log, json!([old(false, Value::Null)]).to_string()).unwrap();
        // the refusal does not offer a replacement that cannot be made (eighth round, 1)
        let e = check(&file, &pay("yr1b", 1), &PayOpts::default(), 60).unwrap_err();
        assert!(
            e.contains("until block 144") && !e.contains("REPLACES"),
            "{e}"
        );
        assert!(
            e.contains("no option pays now; wait until block 150"),
            "{e}"
        );
        let e = check(&file, &pay("yr1b", 1), &REPLACE, 60).unwrap_err();
        assert!(
            e.contains("cannot") && e.contains("wait until block 150"),
            "{e}"
        );
        assert!(check(&file, &pay("yr1b", 1), &PayOpts::default(), 149).is_err());
        assert!(check(&file, &pay("yr1b", 1), &PayOpts::default(), 150).is_ok());
        // the chain shows its note spent (a nullifier field): decided, by whom is not known
        let n = nf1.clone();
        let spent = move |m: &str, _: Value| -> Option<Value> {
            match m {
                "gettransferstatus" => Some(json!({"state": "mined", "height": 70})),
                "yugen_getblockdata" => Some(json!({"transfers": [
                    {"txid": "ee".repeat(32), "transfer": fake_transfer(&n, &"22".repeat(32), "")}]})),
                _ => None,
            }
        };
        // (held for the margin after the spending block, as a conflict is)
        let at = |tip: u32| {
            pay_check(
                &log,
                &file,
                &pay("yr1b", 1),
                &PayOpts::default(),
                tip,
                &spent,
                &text_canon,
            )
        };
        assert!(at(71).unwrap_err().contains("wait until block 76"));
        at(76).unwrap();
        let l = signed_log_load(&log).unwrap();
        assert_eq!((l[0].state.as_str(), l[0].height), ("spent", Some(70)));
        assert_eq!(
            signed_list(&log, None, &quiet).unwrap()[0]["state"],
            "spent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seventh round, D: the summary the façade reads stands for the state file only when
    /// it carries the state's stamp; the stamp is among the state's leading fields.
    #[test]
    fn the_state_files_stamp_is_read_from_its_head() {
        let dir = tmp("stamp");
        let p = dir.join("wallet.json");
        std::fs::write(
            &p,
            r#"{"seed_fp": "ab", "stamp": "s1", "network": 2, "leaves": []}"#,
        )
        .unwrap();
        let h = wallet_head(&p).unwrap().unwrap();
        assert_eq!(h.stamp.as_deref(), Some("s1"));
        std::fs::write(&p, r#"{"seed_fp": "ab", "network": 2, "leaves": []}"#).unwrap();
        assert_eq!(wallet_head(&p).unwrap().unwrap().stamp, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sixth review round, 1; seventh, A4: the signature log fails closed. A log that cannot be
    /// read (damaged, too large, not a regular file) refuses every signature before the signer
    /// is asked, every payment whatever its options, and is never overwritten; a write after
    /// the signature that fails withholds the signature, and the entry left `requested` was
    /// never handed out: it holds nothing back, and counts toward the limit; the limit counts
    /// undecided entries, not those the node has shown; concurrent writers lose no entry; a
    /// damaged record of queued payments refuses too.
    #[test]
    fn the_signature_log_is_written_ahead_and_fails_closed() {
        let dir = tmp("walog");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        let (seen, signer) = recorder();
        let ask = |r: &mut Relay| r.answer(&sign_line(Value::Null, parts(json!({}))), &signer);
        // damaged, then too large: refused, the signer not asked, the file left as it was
        for bad in [
            b"not json".to_vec(),
            vec![b' '; (SIGNED_LOG_BYTES + 1) as usize],
        ] {
            std::fs::write(&log, &bad).unwrap();
            let mut r =
                canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone()).with_node(tip_node(60));
            let a = ask(&mut r);
            assert!(
                a["error"].as_str().unwrap().contains("signature log"),
                "{a}"
            );
            assert!(seen.lock().unwrap().is_empty());
            assert_eq!(std::fs::read(&log).unwrap(), bad);
            for o in [PayOpts::default(), REPLACE, AGAIN] {
                assert!(check(&file, &pay("yr1a", 1), &o, 60)
                    .unwrap_err()
                    .contains("signature log"));
            }
        }
        std::fs::remove_file(&log).unwrap();
        // a damaged record of queued payments: refused, with the replace option too
        std::fs::write(&file, "{").unwrap();
        for o in [PayOpts::default(), REPLACE] {
            assert!(check(&file, &pay("yr1a", 1), &o, 60)
                .unwrap_err()
                .contains("queued payments"));
        }
        std::fs::remove_file(&file).unwrap();
        // the write after the signature fails (here the log is replaced by a directory while the
        // signer signs): the signature is not handed out
        let l2 = log.clone();
        let breaking = move |r: Request| -> Result<Response, String> {
            let _ = std::fs::remove_file(&l2);
            std::fs::create_dir(&l2).unwrap();
            recorder().1(r)
        };
        let mut r = canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone()).with_node(tip_node(60));
        let a = r.answer(&sign_line(Value::Null, parts(json!({}))), &breaking);
        assert!(a.get("ok").is_none(), "{a}");
        assert!(
            a["error"].as_str().unwrap().contains("not handed out"),
            "{a}"
        );
        assert_eq!(r.signed_at(), None);
        std::fs::remove_dir(&log).unwrap();
        // an entry left `requested` (the same, with the log writable again before): never
        // handed out, so it holds no payment back
        signed_log_begin(
            &log,
            SignedRec {
                in_mempool: false,
                bundler: None,
                id: String::new(),
                intent: pay(&"y".repeat(5000), 1),
                queued: None,
                nfs: Vec::new(),
                anchor: 48,
                state: String::new(),
                tip: 60,
                digest: None,
                answered: false,
                note_nfs: Vec::new(),
                sent: None,
                height: None,
                key: "k".into(),
                replaces: Vec::new(),
                targets: Vec::new(),
            },
            60,
        )
        .unwrap();
        let l = signed_log_load(&log).unwrap();
        assert_eq!(l[0].state, "requested");
        assert!(
            intent_to(&l[0].intent).len() < 200,
            "the stored recipient is bounded"
        );
        assert!(check(&file, &pay("yr1a", 1), &PayOpts::default(), 60).is_ok());
        std::fs::remove_file(&log).unwrap();
        // a signature is on the log, `requested` first, `signed` with its digest after
        let mut r = canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone()).with_node(tip_node(60));
        assert_eq!(ask(&mut r)["ok"]["sig"], "cc");
        assert_eq!(r.signed_at(), Some(48));
        let l = signed_log_load(&log).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(
            (l[0].state.as_str(), l[0].tip, l[0].nfs.len()),
            ("signed", 60, 2)
        );
        assert_eq!(
            l[0].digest,
            transfer_digest(&fake_transfer(&"ab".repeat(32), &"cd".repeat(32), ""))
        );
        // a refusal of the signer is recorded as such: nothing was handed out
        let no = |_: Request| -> Result<Response, String> {
            Ok(Response::refused("refused", "the intent does not match"))
        };
        // (L1: a plan that replaces the undecided first entry, else nothing is asked)
        let plan = check(&file, &pay("yr1b", 1), &REPLACE, 60).unwrap();
        let mut r = canon_relay(Ctx::Intent(pay("yr1b", 1)), file.clone())
            .with_node(tip_node(60))
            .with_plan(plan);
        assert!(r.answer(&sign_line(Value::Null, parts(json!({}))), &no)["error"].is_string());
        assert_eq!(signed_log_load(&log).unwrap()[1].state, "refused");
        // concurrent writers (the relay inside the engine lock, a call's outcome outside it):
        // every entry is there afterwards
        let base = signed_log_load(&log).unwrap()[0].clone();
        let hs: Vec<_> = (0..8)
            .map(|t| {
                let (log, base) = (log.clone(), base.clone());
                std::thread::spawn(move || {
                    for i in 0..5 {
                        let mut e = base.clone();
                        e.key = format!("t{t}-{i}");
                        e.sent = Some("aa".repeat(32));
                        signed_log_update(&log, |l| {
                            l.push(e);
                            Ok(((), true))
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        assert_eq!(signed_log_load(&log).unwrap().len(), 2 + 40);
        // full: SIGNED_LOG_MAX undecided entries are kept, nothing more is signed; entries
        // the node has shown (the 40 above) do not count; once their window has ended they go
        let mut l = signed_log_load(&log).unwrap();
        while l.iter().filter(|x| undecided(x, 60)).count() < SIGNED_LOG_MAX - 1 {
            l.push(l[0].clone());
        }
        signed_log_save(&log, &l).unwrap();
        let n = seen.lock().unwrap().len();
        // (L1: the plan replaces what is undecided, else nothing is asked)
        let both = PayOpts {
            again: true,
            ..REPLACE
        };
        let plan = || check(&file, &pay("yr1a", 1), &both, 60).unwrap();
        let mut r = canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone())
            .with_node(tip_node(60))
            .with_plan(plan());
        assert_eq!(ask(&mut r)["ok"]["sig"], "cc", "one below the limit");
        let mut r = canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone())
            .with_node(tip_node(60))
            .with_plan(plan());
        assert!(ask(&mut r)["error"]
            .as_str()
            .unwrap()
            .contains("undecided or were never handed out"));
        assert_eq!(
            seen.lock().unwrap().len(),
            n + 1,
            "the signer was not asked"
        );
        let mut l = signed_log_load(&log).unwrap();
        for x in l.iter_mut() {
            x.anchor = 0;
        }
        signed_log_save(&log, &l).unwrap();
        let mut r = canon_relay(Ctx::Intent(pay("yr1a", 1)), file.clone()).with_node(tip_node(250));
        let a = r.answer(
            &sign_line(Value::Null, parts(json!({"anchor_height": 240}))),
            &signer,
        );
        assert_eq!(a["ok"]["sig"], "cc", "{a}");
        assert_eq!(signed_log_load(&log).unwrap().len(), 1);
        // a log that would pass the size cap is not written
        let big: Vec<SignedRec> = (0..40_000).map(|_| base.clone()).collect();
        assert!(signed_log_save(&log, &big)
            .unwrap_err()
            .contains("would pass"));
        assert_eq!(signed_log_load(&log).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seventh round, A2: a queued payment still waiting holds back a new payment to the same
    /// CANONICAL recipient (the signer's short hash of the static address: the full form, the
    /// short form, with a payment request, in capitals), whatever the options, and not one to
    /// another recipient; `yugen_cancelqueued` removes it, after which it is never signed.
    #[test]
    fn a_waiting_queued_payment_holds_back_a_payment_to_its_recipient() {
        let dir = tmp("waitq");
        let file = dir.join("i.json");
        let log = signed_log_path(&file);
        // the signer's reading: these texts name one static address, "yr1r" another
        let canon = |t: &str| -> Option<String> {
            match t.trim().to_lowercase().as_str() {
                "yr1q" | "yr1qfull" | "yr1qwithrequest" => Some("11".repeat(32)),
                "yr1r" => Some("22".repeat(32)),
                _ => None,
            }
        };
        intents_put(&file, 2, &pay("yr1q", 5), 50).unwrap();
        for (to, o) in [
            ("yr1q", PayOpts::default()),
            ("yr1qfull", PayOpts::default()),
            ("YR1QWITHREQUEST", REPLACE),
            (" yr1q ", AGAIN),
        ] {
            let e = pay_check(&log, &file, &pay(to, 6), &o, 60, &quiet, &canon).unwrap_err();
            assert!(
                e.contains("queued payment 2") && e.contains("yugen_cancelqueued 2"),
                "{e}"
            );
        }
        pay_check(
            &log,
            &file,
            &pay("yr1r", 5),
            &PayOpts::default(),
            60,
            &quiet,
            &canon,
        )
        .unwrap();
        // the canonical key is what "the same payment" compares, too
        assert_eq!(
            payment_key(&pay("yr1q", 5), None, &canon),
            payment_key(&pay("YR1QFULL", 5), None, &canon)
        );
        assert_ne!(
            payment_key(&pay("yr1q", 5), None, &canon),
            payment_key(&pay("yr1r", 5), None, &canon)
        );
        // cancelled: the payment goes, and the record is never signed
        assert_eq!(intents_cancel(&file, 2).unwrap()["state"], "cancelled");
        assert!(intents_cancel(&file, 2)
            .unwrap_err()
            .contains("only a waiting payment"));
        assert!(intents_cancel(&file, 9).is_err());
        pay_check(
            &log,
            &file,
            &pay("yr1q", 6),
            &PayOpts::default(),
            60,
            &quiet,
            &canon,
        )
        .unwrap();
        let (seen, signer) = recorder();
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(Box::new(|m, _| match m {
                "getblockcount" => Ok(json!(60)),
                _ => Err((-32601, "not here".into())),
            }))
            .confined(true);
        let a = r.answer(&sign_line(json!(2), parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("no intent is recorded"),
            "{a}"
        );
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(intents_list(&file).unwrap()[0]["state"], "cancelled");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sixth review round, 5; seventh, C: the account's addresses are the façade's own list,
    /// outside the engine's directory, written only for a confirmed static address and
    /// emptied when the account's seed changes; what the engine writes in its own directory is
    /// not on it. A list that cannot be read is an error, never an empty list. The earlier
    /// list is migrated a few lines per call, every line (no cap), and counts as migrated
    /// only when each was decided: an error leaves the line for the next call.
    #[test]
    fn the_accounts_addresses_are_the_facades_confirmed_list_only() {
        let dir = tmp("ownlist");
        let p = dir.join("yugen-addresses.json");
        std::fs::create_dir_all(dir.join("yugen")).unwrap();
        std::fs::write(dir.join("yugen").join("yewd-addresses.txt"), "yqrthief\n").unwrap();
        assert!(own_list_load(&p).unwrap().addresses.is_empty());
        let add = |fp: &str, a: &str| own_list_update(&p, fp, |l| own_list_add(l, a));
        add("fp1", "yqrmine").unwrap();
        add("fp1", "yqrmine").unwrap();
        add("fp1", "yqrmine2").unwrap();
        assert_eq!(
            own_list_load(&p).unwrap().addresses,
            ["yqrmine", "yqrmine2"]
        );
        // another seed: the earlier seed's addresses are gone
        add("fp2", "yqrnew").unwrap();
        let l = own_list_load(&p).unwrap();
        assert_eq!(
            (l.seed_fp.as_str(), l.addresses.clone()),
            ("fp2", vec!["yqrnew".to_string()])
        );
        // a damaged or oversize list is an error: not read as empty, not written over
        for bad in [b"{".to_vec(), vec![b' '; (OWN_LIST_BYTES + 1) as usize]] {
            std::fs::write(&p, &bad).unwrap();
            assert!(own_list_load(&p).unwrap_err().1.contains("address list"));
            assert!(add("fp2", "yqrx").is_err());
            assert_eq!(std::fs::read(&p).unwrap(), bad);
        }
        // the migration: 20 lines, the third refused by the signer, the fifth a one-time
        // address, an error at the twelfth
        let old: Vec<String> = (0..20).map(|i| format!("yqrold{i}")).collect();
        assert_eq!(
            old_list_lines(old.join("\n").as_bytes()).len(),
            20,
            "no cap of 64, or any"
        );
        assert_eq!(old_list_lines(b"ok1\nnot ok\n\nok2").len(), 2);
        let mut l = OwnList::default();
        let mut fail_at = Some(11usize);
        let mut asked = Vec::new();
        let mut decide = |a: &str| -> Result<Confirmed, (i64, String)> {
            let i: usize = a[6..].parse().unwrap();
            asked.push(i);
            if fail_at == Some(i) {
                fail_at = None;
                return Err((-13, "locked".into()));
            }
            Ok(match i {
                2 => Confirmed::NotOwn,
                4 => Confirmed::Own(true),
                _ => Confirmed::Own(false),
            })
        };
        own_migrate_step(&mut l, &old, &mut decide);
        assert_eq!(
            (l.migrate_next, l.migrated),
            (OWN_MIGRATE_STEP, false),
            "bounded per call"
        );
        own_migrate_step(&mut l, &old, &mut decide);
        assert_eq!(
            (l.migrate_next, l.migrated),
            (11, false),
            "the error decides nothing"
        );
        own_migrate_step(&mut l, &old, &mut decide);
        assert_eq!((l.migrate_next, l.migrated), (19, false));
        own_migrate_step(&mut l, &old, &mut decide);
        assert_eq!((l.migrate_next, l.migrated), (20, true));
        assert_eq!(
            l.addresses.len(),
            18,
            "all but the refused and the one-time one"
        );
        assert!(
            !l.addresses.contains(&"yqrold2".to_string())
                && !l.addresses.contains(&"yqrold4".to_string())
        );
        assert_eq!(
            asked.iter().filter(|i| **i == 11).count(),
            2,
            "asked again after the error"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Third review round, M4: a refusal that can pass (the signer out of reach, the wallet
    /// locked) puts a queued payment back to waiting, at most INTENT_SIGN_TRIES times; a
    /// signed payment follows its transfer (submitted, then mined or unmined) as the engine
    /// reports it; a record left `signing` by a yewd that stopped half way is interrupted,
    /// never signed again.
    #[test]
    fn a_queued_payment_follows_its_transfer_and_a_passing_refusal_is_tried_again() {
        let dir = tmp("follow");
        let file = dir.join("yugen-intents.json");
        intents_put(&file, 4, &pay("yr1a", 7), 100).unwrap();
        let unreachable =
            |_: Request| -> Result<Response, String> { Err("the signer is not reachable".into()) };
        let locked = |_: Request| -> Result<Response, String> {
            Ok(Response::refused(
                "refused",
                "locked: the wallet is encrypted and locked; walletpassphrase first",
            ))
        };
        let mut r = canon_relay(Ctx::Queue, file.clone())
            .with_node(tip_node(60))
            .confined(true);
        assert!(
            r.answer(&sign_line(json!(4), parts(json!({}))), &unreachable)["error"].is_string()
        );
        let m = intents_load(&file).unwrap();
        assert_eq!((m["4"].state.as_str(), m["4"].tries), ("waiting", 1));
        assert!(r.answer(&sign_line(json!(4), parts(json!({}))), &locked)["error"].is_string());
        assert_eq!(intents_load(&file).unwrap()["4"].state, "waiting");
        assert!(r.answer(&sign_line(json!(4), parts(json!({}))), &locked)["error"].is_string());
        assert_eq!(
            intents_load(&file).unwrap()["4"].state,
            "failed",
            "the third refusal is final"
        );
        // a refusal of the signer's own judgement fails at once
        intents_put(&file, 5, &pay("yr1b", 7), 100).unwrap();
        let no = |_: Request| -> Result<Response, String> {
            Ok(Response::refused("refused", "the intent does not match"))
        };
        assert!(r.answer(&sign_line(json!(5), parts(json!({}))), &no)["error"].is_string());
        assert_eq!(intents_load(&file).unwrap()["5"].state, "failed");
        // signed, then followed
        intents_put(&file, 6, &pay("yr1c", 7), 100).unwrap();
        let (_seen, signer) = recorder();
        assert_eq!(
            r.answer(&sign_line(json!(6), parts(json!({}))), &signer)["ok"]["sig"],
            "cc"
        );
        // sixth review round, 3: the engine's report of a signed record changes nothing
        // (submitted, unmined, an earlier engine's "sent", mined): the façade's node decides
        // (no node here: it stays signed)
        for state in ["submitted", "unmined", "sent", "mined", "failed"] {
            let report =
                json!({"pending_sends": [{"id": 6, "state": state, "txid": "ab", "error": "x"}]})
                    .to_string();
            intents_after_run(true, &file, None, report.as_bytes(), Some(150), &no_node).unwrap();
            let m = intents_load(&file).unwrap();
            assert_eq!(
                (m["6"].state.as_str(), m["6"].txid.as_deref()),
                ("signed", None),
                "{state}"
            );
        }
        // left in `signing` by a yewd that stopped: interrupted, never signed again
        intents_put(&file, 7, &pay("yr1d", 7), 100).unwrap();
        let mut m = intents_load(&file).unwrap();
        m.get_mut("7").unwrap().state = "signing".into();
        intents_save(&file, &m).unwrap();
        intents_after_run(
            true,
            &file,
            None,
            br#"{"pending_sends": []}"#,
            Some(150),
            &no_node,
        )
        .unwrap();
        assert_eq!(intents_load(&file).unwrap()["7"].state, "interrupted");
        let a = r.answer(&sign_line(json!(7), parts(json!({}))), &signer);
        assert!(
            a["error"]
                .as_str()
                .unwrap()
                .contains("no intent is recorded"),
            "{a}"
        );
        // the listing shows the transfer
        let l = intents_list(&file).unwrap();
        assert!(l
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == 6 && x["state"] == "signed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Third review round, low item: what the engine plants in its directory does not hang,
    /// exhaust or redirect the façade: a FIFO, a link to `/dev/zero`, a link to another file
    /// and a file past the bound are errors at once, never followed or read without end.
    #[test]
    fn the_facade_reads_no_link_fifo_or_endless_file_the_engine_plants() {
        let dir = tmp("plant");
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("legacy-seed.sealed");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-ended path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = std::time::Instant::now();
        assert!(read_or_absent(&fifo)
            .unwrap_err()
            .contains("not a regular file"));
        assert!(
            legacy_found(&dir).is_err(),
            "a FIFO is an error, not nothing to move"
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        std::fs::remove_file(&fifo).unwrap();
        let zero = dir.join("wallet.json");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        assert!(read_or_absent(&zero).unwrap_err().contains("symbolic link"));
        std::fs::remove_file(&zero).unwrap();
        let other = dir.join("other");
        std::fs::write(&other, b"{}").unwrap();
        std::os::unix::fs::symlink(&other, &zero).unwrap();
        assert!(read_or_absent(&zero).is_err());
        std::fs::remove_file(&zero).unwrap();
        std::fs::write(&zero, vec![b' '; 2000]).unwrap();
        assert!(read_regular(&zero, 1000)
            .unwrap_err()
            .contains("larger than"));
        assert_eq!(read_regular(&zero, 4000).unwrap().unwrap().len(), 2000);
        assert!(read_regular(&dir.join("absent"), 10).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_holds_no_inherited_descriptor_above_4() {
        // a descriptor this process holds without close-on-exec (as another library might)
        let p = std::ffi::CString::new("/dev/null").unwrap();
        let fd0 = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        let fd = unsafe { libc::fcntl(fd0, libc::F_DUPFD, 40) }; // F_DUPFD: the copy is not close-on-exec
        unsafe { libc::close(fd0) };
        assert!(fd >= 40);
        let script = format!(
            "read s <&3; echo \"$s\"; if [ -e /dev/fd/{fd} ]; then echo LEAK; else echo CLOSED; fi; \
             for n in 5 6 7 8 9 10 11 12; do if [ -e /dev/fd/$n ]; then echo LEAK $n; fi; done"
        );
        let out = run_engine(
            std::path::Path::new("/bin/sh"),
            &["-c".into(), script],
            b"c0ffee\n",
            |_| json!({"ok": null}),
        )
        .unwrap();
        unsafe { libc::close(fd) };
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            s.lines().collect::<Vec<_>>(),
            vec!["c0ffee", "CLOSED"],
            "{s}"
        );
    }

    #[test]
    fn an_unreadable_sealed_file_is_an_error_not_nothing_to_move() {
        let dir = std::env::temp_dir().join(format!("yewd-yugen-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("legacy-seed.sealed")).unwrap(); // read fails (a directory), not NotFound
        assert!(legacy_found(&dir).is_err());
        std::fs::remove_dir_all(dir.join("legacy-seed.sealed")).unwrap();
        std::fs::write(dir.join("wallet.json"), b"not json").unwrap();
        assert!(legacy_found(&dir).is_err(), "a damaged state is an error");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fifth review round, H: the engine's state file past ENGINE_FILE_MAX (its leaves at
    /// about 2.6 million) still gives the façade its two fields: the import check and the
    /// migration read them from its leading part, without holding the leaves.
    #[test]
    fn a_state_file_past_the_read_cap_is_still_read_for_its_seed_fields() {
        use std::io::Write;
        let dir = tmp("bigstate");
        let p = dir.join("wallet.json");
        {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
            write!(f, r#"{{"seed_fp":"00","network":2,"leaves":["#).unwrap();
            let leaf = format!("\"{}\"", "ab".repeat(48));
            let n = (ENGINE_FILE_MAX as usize) / (leaf.len() + 1) + 16;
            for i in 0..n {
                if i > 0 {
                    f.write_all(b",").unwrap();
                }
                f.write_all(leaf.as_bytes()).unwrap();
            }
            write!(f, "]}}").unwrap();
        }
        assert!(std::fs::metadata(&p).unwrap().len() > ENGINE_FILE_MAX);
        let h = wallet_head(&p).unwrap().unwrap();
        assert_eq!(h.seed_fp.as_deref(), Some("00"));
        assert!(h.seed.is_none());
        assert!(
            legacy_found(&dir).unwrap().is_none(),
            "no seed: nothing to move"
        );
        // another seed than the state's: refused, not an error about the size
        let e = import_check_in(&dir, "11", &"22".repeat(32)).unwrap_err();
        assert!(e.contains("another seed"), "{e}");
        // sixth review round, 10: a string longer than the prefix before the note tree (an
        // engine making the façade allocate) is refused as damaged, never read whole
        {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
            write!(f, r#"{{"seed_fp":""#).unwrap();
            for _ in 0..(2 * WALLET_HEAD_MAX / 4096) {
                f.write_all(&[b'a'; 4096]).unwrap();
            }
            write!(f, r#"","leaves":[]}}"#).unwrap();
        }
        assert!(wallet_head(&p).err().unwrap().contains("damaged"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dump's `yugenseed=` line on import: whether the signer has to adopt the dump's seed;
    /// a wallet whose Yugen state was made with another seed is refused (ycashd's text).
    #[test]
    fn a_yugenseed_lines_import_is_checked() {
        const N_A2: &str = "3a3287aac7b77e6a5e1a1fd4931a267e6ee3f1b874f60513a5ba4fe0eafd538c";
        const OTHER: &str = "a Yugen account with another seed exists in this wallet";
        let base = std::env::temp_dir().join(format!("yewd-yugen-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        for d in [&a, &b] {
            std::fs::create_dir_all(d).unwrap();
        }
        let fp = |h: &str| seed_fp(&hex::decode(h).unwrap());
        std::fs::write(
            a.join("wallet.json"),
            format!(r#"{{"seed_fp":"{}","network":2}}"#, fp(N_A2)),
        )
        .unwrap();
        // the account's own seed (known here by its fingerprint only): nothing to adopt,
        // upper case or not
        let held = fp(N_A2);
        assert!(!import_check_in(&b, &held, N_A2).unwrap());
        assert!(!import_check_in(&b, &held, &N_A2.to_uppercase()).unwrap());
        // another seed into a wallet without a Yugen state: adopted by the signer
        let other = "5c".repeat(32);
        assert!(import_check_in(&b, &held, &other).unwrap());
        // ... into a wallet whose state was made with this wallet's seed: refused
        assert_eq!(import_check_in(&a, &held, &other).unwrap_err(), OTHER);
        // ... into a wallet whose state was made with that very seed (a restore of the dump
        // after the state): adopted
        std::fs::write(
            b.join("wallet.json"),
            format!(r#"{{"seed_fp":"{}","network":2}}"#, fp(&other)),
        )
        .unwrap();
        assert!(import_check_in(&b, &held, &other).unwrap());
        assert!(import_check_in(&b, &held, "abc")
            .unwrap_err()
            .contains("bad Yugen seed"));
        assert!(import_check_in(&b, &held, &"zz".repeat(32)).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod sandbox_tests;

mod strays;
