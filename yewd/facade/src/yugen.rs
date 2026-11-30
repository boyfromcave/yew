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

use crate::config::{BackendAuth, Config, Network};

pub struct YugenCfg {
    pub bin: PathBuf,
    pub args: Vec<String>,
    /// `-backendrpcuser/-backendrpcpassword`: written per call to a 0600 cookie-format file the
    /// engine reads (`-rpccookiefile`), never put on the command line (visible to every local user).
    pub userpass: Option<yew_core::keys::SecretString>,
    /// The command the engine is run under: the `-yugenwrap` launcher, else the built-in
    /// sandbox ([`engine_wrap`]); empty: run directly.
    pub wrap: Vec<String>,
    /// Why the engine cannot run as configured (the built-in sandbox was asked for and cannot
    /// be applied): every run is refused with it, never run unconfined instead.
    pub wrap_error: Option<String>,
    /// The node's cookie file, copied per run into a credential file in the engine's directory
    /// when the engine runs under a sandbox (which keeps it from the node's directory).
    pub cookie: Option<PathBuf>,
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
}

static CFG: OnceLock<YugenCfg> = OnceLock::new();
/// The wallet whose signer gives the Yugen account's viewing keys per engine call and signs
/// its transfers (decision record `docs/decisions/2026-11-29-signer-trust-boundary.md`).
static WALLET: OnceLock<std::sync::Arc<crate::wallet::WalletService>> = OnceLock::new();

/// Records the wallet service (called once at start, after it is made).
pub fn set_wallet(w: std::sync::Arc<crate::wallet::WalletService>) {
    let _ = WALLET.set(w);
}

/// Records how to run the engine (called once at start).
pub fn init(cfg: &Config) {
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
    let ydir = cfg.datadir.join(cfg.network.subdir()).join("yugen");
    let mut args = vec![
        format!("-datadir={}", ydir.display()),
        format!("-node={}", cfg.backend),
        format!(
            "-network={}",
            match cfg.network {
                Network::Main => "main",
                Network::Test => "testnet",
                Network::Regtest => "regtest",
            }
        ),
    ];
    let netdir = cfg.datadir.join(cfg.network.subdir());
    let (wrap, wrap_error) = match engine_wrap(&cfg.yugen_wrap, cfg.yugen_sandbox, &ydir, &netdir) {
        Ok(w) => (w, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let mut cookie = None;
    let userpass = match &cfg.backend_auth {
        // under a sandbox the engine cannot read the node's directory: the façade copies the
        // cookie into the engine's per run
        BackendAuth::Cookie(p) if !wrap.is_empty() => {
            cookie = Some(p.clone());
            None
        }
        BackendAuth::Cookie(p) => {
            args.push(format!("-rpccookiefile={}", p.display()));
            None
        }
        BackendAuth::UserPass(u, p) => Some(yew_core::keys::SecretString::new(format!("{u}:{p}"))),
    };
    if let Some(h) = &cfg.yugen_hosts {
        args.push(format!("-yugenhosts={h}"));
    }
    let _ = CFG.set(YugenCfg {
        bin,
        args,
        userpass,
        wrap,
        wrap_error,
        cookie,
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
        limits: EngineLimits {
            timeout: std::time::Duration::from_secs(cfg.yugen_timeout),
            ..EngineLimits::default()
        },
    });
    // what an earlier yewd left is recorded now, before this process has run an engine
    if let Some(c) = CFG.get() {
        if let Err(e) = migration_load(&c.dir, &c.migration) {
            eprintln!("yewd: the Yugen migration record: {e}");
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

/// `cmd.spawn()` under the read side of `SPAWN_LOCK`.
pub fn spawn_guarded(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    let _g = SPAWN_LOCK.read().unwrap_or_else(|e| e.into_inner());
    cmd.spawn()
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
pub async fn send(to: &str, zat: u64, memo: &str) -> Result<Value, (i64, String)> {
    let mut a = vec![json!(to), json!(coins_str(zat))];
    if !memo.is_empty() {
        a.push(json!(memo));
    }
    let intent = YugenIntent::Send {
        to: to.to_string(),
        amount_zat: zat,
        memo: memo.to_string(),
    };
    engine_as("send", Value::Array(a), Ctx::Intent(intent)).await
}

/// A withdrawal of `zat` to the transparent address `to` as the user typed it.
pub async fn withdraw(to: &str, zat: u64) -> Result<Value, (i64, String)> {
    let intent = YugenIntent::Withdraw {
        to: to.to_string(),
        amount_zat: zat,
    };
    engine_as("withdraw", json!([to, coins_str(zat)]), Ctx::Intent(intent)).await
}

/// Runs `yewd-yugen <method> <params>`; `Err((code, message))` on failure. The engine holds no
/// seed and no signing key (decision record Y-W13 §5.1): the signer answers the account's
/// viewing keys for this call only (refused with -13 while the wallet is locked), which reach
/// the engine as one JSON line on an inherited pipe (fd 3, `-keysfd=3`): never argv, env or a
/// file. Its line to the signer is a socket pair (fd 4, `-relayfd=4`) this function serves
/// while the child runs ([`Relay`]): the engine never holds the signer's socket.
pub async fn engine_as(method: &str, params: Value, ctx: Ctx) -> Result<Value, (i64, String)> {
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
    args.push("-keysfd=3".into());
    args.push("-relayfd=4".into());
    args.push(method.to_string());
    args.push(params.to_string());
    let handle = tokio::runtime::Handle::current();
    let (w1, w2, h1, h2) = (w.clone(), w.clone(), handle.clone(), handle.clone());
    let signer = move |r: Request| handle.block_on(w.yugen_relay(r));
    let (intents, marker) = (c.intents.clone(), c.migration.clone());
    let out = tokio::task::spawn_blocking(move || -> Result<EngineOutput, (i64, String)> {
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
            serde_json::to_vec(&keys).map_err(|e| (-1, format!("the Yugen key bundle: {e}")))?,
        );
        line.push(b'\n');
        drop(keys);
        let cred_err = |e: std::io::Error| {
            (
                -1,
                format!("cannot write the engine's credential file: {e}"),
            )
        };
        let cred = match (
            CFG.get().and_then(|c| c.userpass.as_ref()),
            CFG.get().and_then(|c| c.cookie.as_ref()),
        ) {
            (Some(up), _) => Some(CredFile::new(&dir, up).map_err(cred_err)?),
            (None, Some(p)) => {
                let text = zeroize::Zeroizing::new(
                    std::fs::read_to_string(p)
                        .map_err(|e| (-28, format!("the node's cookie {}: {e}", p.display())))?,
                );
                Some(CredFile::new(&dir, text.trim()).map_err(cred_err)?)
            }
            (None, None) => None,
        };
        if let Some(f) = &cred {
            args.insert(0, format!("-rpccookiefile={}", f.0.display()));
        }
        // a payment the engine queues is recorded with the intent of this call
        let asked = match &ctx {
            Ctx::Intent(i @ YugenIntent::Send { .. }) => Some(i.clone()),
            _ => None,
        };
        let h3 = h2.clone();
        let mut relay = Relay::new(ctx, intents.clone()).with_node(Box::new(move |m, p| {
            h3.block_on(crate::yugen_account::node(m, p))
                .map_err(|(c, e)| format!("node {m}: {e} ({c})"))
        }));
        let wrap = CFG.get().map(|c| c.wrap.as_slice()).unwrap_or(&[]);
        let (bin, args) = command_line(wrap, &bin, args);
        let limits = CFG.get().map(|c| c.limits).unwrap_or_default();
        let out = run_engine_limited(&bin, &args, &line, limits, |l| relay.answer(l, &signer))
            .map_err(|e| (-1, format!("cannot run the Yugen engine: {e}")))?;
        // still under the engine lock: the scheduled sync cannot run before the record exists
        intents_after_run(&intents, asked.filter(|_| relay.unused()), &out.stdout)
            .map_err(|e| (-1, e))?;
        Ok(out)
    })
    .await
    .map_err(|e| (-1, e.to_string()))??;
    let v: Value = serde_json::from_slice(&out.stdout)
        .map_err(|_| (-1, String::from_utf8_lossy(&out.stderr).into_owned()))?;
    match v.get("error") {
        Some(Value::String(e)) if !out.status.success() => Err((-4, e.clone())),
        _ => Ok(v),
    }
}

/// The sandbox profile yewd applies itself (decision record Y-W13 §5.6, C6): the file the
/// isolation guide ships, compiled in, so the two cannot differ.
pub const SANDBOX_PROFILE: &str = include_str!("../../docs/isolation/yewd-yugen.sb");

/// The macOS sandbox launcher.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The command the engine runs under (decision record Y-W13 §5.6, C6): the operator's
/// `-yugenwrap` launcher when one is given; else, when the built-in sandbox is on (`sandbox`,
/// `None` = the platform's default: on for macOS, off elsewhere), `sandbox-exec` with
/// [`SANDBOX_PROFILE`] over the engine's directory `dir`, the network directory `netdir` and
/// the user's home; else nothing. `Err` when the built-in sandbox is asked for and cannot be
/// applied: the engine is then not run at all (yewd never falls back to running it unconfined).
pub fn engine_wrap(
    launcher: &[String],
    sandbox: Option<bool>,
    dir: &std::path::Path,
    netdir: &std::path::Path,
) -> Result<Vec<String>, String> {
    if !launcher.is_empty() {
        return Ok(launcher.to_vec());
    }
    if !sandbox.unwrap_or(cfg!(target_os = "macos")) {
        return Ok(Vec::new());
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
        p.canonicalize()
            .map_err(|e| format!("the built-in sandbox: {}: {e}", p.display()))
    };
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("the built-in sandbox: {}: {e}", dir.display()))?;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or(
        "the built-in sandbox: HOME is not set; -yugensandbox=0 runs the engine without it",
    )?;
    // the profile matches real paths only (no symbolic link in them)
    let (d, n, h) = (real(dir)?, real(netdir)?, real(&home)?);
    if d.parent() != Some(n.as_path()) {
        return Err(format!(
            "the built-in sandbox: {} is not directly inside {}",
            d.display(),
            n.display()
        ));
    }
    Ok(vec![
        SANDBOX_EXEC.to_string(),
        "-D".into(),
        format!("DATADIR={}", d.display()),
        "-D".into(),
        format!("NETDIR={}", n.display()),
        "-D".into(),
        format!("HOME={}", h.display()),
        "-p".into(),
        SANDBOX_PROFILE.to_string(),
    ])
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
fn intents_after_run(
    p: &std::path::Path,
    asked: Option<YugenIntent>,
    stdout: &[u8],
) -> Result<(), String> {
    let v: Value = serde_json::from_slice(stdout).unwrap_or(Value::Null);
    if let Some(list) = v.get("pending_sends").and_then(Value::as_array) {
        let waiting: std::collections::BTreeSet<String> = list
            .iter()
            .filter(|x| x["state"].as_str() == Some("waiting"))
            .filter_map(|x| x["id"].as_u64().map(|i| i.to_string()))
            .collect();
        let mut m = intents_load(p)?;
        let before = m.len();
        m.retain(|id, _| waiting.contains(id));
        if m.len() != before {
            intents_save(p, &m)?;
        }
    }
    match (queued_id(stdout), asked) {
        (Some(id), Some(intent)) => intents_put(p, id, &intent).map_err(|e| {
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
type Intents = std::collections::BTreeMap<String, YugenIntent>;

fn intents_load(p: &std::path::Path) -> Result<Intents, String> {
    match read_or_absent(p)? {
        None => Ok(Intents::new()),
        Some(b) => serde_json::from_slice(&b).map_err(|_| format!("{}: damaged", p.display())),
    }
}

fn intents_save(p: &std::path::Path, m: &Intents) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let tmp = p.with_extension(format!("json.tmp-{}", hex::encode(r)));
    let text = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    let done = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&text).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, p));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(|e| format!("{}: {e}", p.display()))
}

/// Records the intent of queued payment `id`. An id that has a record keeps it (the record is
/// what the user asked for and has not been signed yet); the file holds at most
/// [`INTENTS_MAX`] records.
pub fn intents_put(p: &std::path::Path, id: u32, intent: &YugenIntent) -> Result<(), String> {
    let mut m = intents_load(p)?;
    if m.contains_key(&id.to_string()) {
        return Err(format!("a queued payment {id} is on record already"));
    }
    if m.len() >= INTENTS_MAX {
        return Err(format!(
            "{INTENTS_MAX} queued payments are on record already"
        ));
    }
    m.insert(id.to_string(), intent.clone());
    intents_save(p, &m)
}

/// Takes the intent of queued payment `id` out of the record: it is used once.
fn intents_take(p: &std::path::Path, id: u32) -> Result<YugenIntent, String> {
    let mut m = intents_load(p)?;
    let i = m
        .remove(&id.to_string())
        .ok_or_else(|| format!("no intent is recorded for queued payment {id}: not signed"))?;
    intents_save(p, &m)?;
    Ok(i)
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
    intents: PathBuf,
    /// Address identifiers asked for in this run so far.
    address_ids: usize,
    /// The node, for the chain reads an `otag_report` is checked against (none: refused).
    node: Option<NodeRead>,
}

/// One node call of the façade's own (`method`, `params`) -> its result.
pub type NodeRead = Box<dyn Fn(&str, Value) -> Result<Value, String> + Send>;

/// The most address identifiers one engine run may ask `rkh_d` for (review item I): sixteen
/// full requests of the signer's 4,096. A wallet's whole table is asked for once and then
/// read from the engine's state file; past this the engine is told no, so a hostile one
/// cannot keep the signer deriving keys for as long as its run lasts.
pub const RELAY_ADDRESS_IDS_MAX: usize = 16 * 4096;

/// The longest request line the relay reads (4,096 address identifiers are about 160 kB).
const RELAY_LINE_MAX: u64 = 1 << 20;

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
            intents,
            address_ids: 0,
            node: None,
        }
    }

    /// The node the façade reads the chain from, for `otag_report`.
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
    ) -> Result<u32, String> {
        let epoch = v["epoch"]
            .as_u64()
            .and_then(|e| u32::try_from(e).ok())
            .ok_or("relay: otag_report: epoch")?;
        let empty = Vec::new();
        let hits = v["hits"].as_array().unwrap_or(&empty);
        if hits.len() > yewd_proto::YUGEN_OTAG_REPORT_MAX {
            return Err("relay: otag_report: too many hits".into());
        }
        let node = self
            .node
            .as_ref()
            .ok_or("relay: otag_report: this call reads no chain")?;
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
                e.insert(node("yugen_getblockdata", json!([height]))?);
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
        };
        match signer(Request::YugenOtagReport(r)) {
            Ok(Response::YugenOtagTop(t)) => Ok(t),
            Ok(Response::Refused(r)) => {
                Err(format!("yewd-signer refused ({}): {}", r.code, r.reason))
            }
            Ok(_) => Err("unexpected signer answer".into()),
            Err(e) => Err(e),
        }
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
                let mut body = v["body"].clone();
                let parts = body
                    .as_object_mut()
                    .ok_or("relay: sign_transfer: body".to_string())?;
                let intent = match v.get("queued") {
                    None | Some(Value::Null) => self.intent.take().ok_or(
                        "this call states no payment (or its one signature was given): nothing is signed",
                    )?,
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
                        intents_take(&self.intents, id)?
                    }
                };
                // whatever the engine put there, the intent is the façade's
                parts.insert(
                    "intent".into(),
                    serde_json::to_value(&intent).map_err(|e| e.to_string())?,
                );
                let req: YugenTransferRequest = serde_json::from_value(body)
                    .map_err(|e| format!("relay: sign_transfer: {e}"))?;
                match signer(Request::SignYugenTransfer(req)) {
                    Ok(Response::YugenTransferSigned(s)) => {
                        serde_json::to_value(s).map_err(|e| e.to_string())
                    }
                    other => Err(refused(other)),
                }
            }
            Some("otag_report") => self.otag_report(&v, signer).map(|t| json!(t)),
            _ => Err("relay: unknown request".into()),
        }
    }
}

static LEGACY_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The warning for a plain seed of an earlier yewd still in `wallet.json` while the wallet is
/// locked (it moves into the signer's custody at the first engine call after `walletpassphrase`).
fn legacy_plain_warning(dir: &std::path::Path) -> Option<String> {
    let p = dir.join("wallet.json");
    let b = read_or_absent(&p).ok()??;
    let mut v = serde_json::from_slice::<Value>(&b).ok()?;
    let held = match v.get_mut("seed") {
        Some(Value::String(s)) => {
            drop(yew_core::keys::SecretString::new(std::mem::take(s)));
            true
        }
        _ => false,
    };
    held.then(|| {
        format!(
            "yewd: WARNING: {} still holds the Yugen seed of an earlier yewd in plain text while the wallet is locked; \
             unlock the wallet (walletpassphrase) so the next Yugen call moves it into the signer",
            p.display()
        )
    })
}

/// A 0600 `user:password` file for one engine call, removed when dropped.
struct CredFile(PathBuf);
impl CredFile {
    fn new(dir: &std::path::Path, up: &str) -> std::io::Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
        let p = dir.join(format!(".rpccred-{}", hex::encode(r)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)?;
        let c = CredFile(p);
        f.write_all(up.as_bytes())?;
        Ok(c)
    }
}
impl Drop for CredFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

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
}

/// The default run bound (`-yugentimeout`, seconds): far above a proving run on a desktop.
pub const ENGINE_TIMEOUT_S: u64 = 1800;

impl Default for EngineLimits {
    fn default() -> Self {
        EngineLimits {
            timeout: std::time::Duration::from_secs(ENGINE_TIMEOUT_S),
            // the largest answer is a sync's or a listing's: well under this
            stdout_max: 64 << 20,
            stderr_max: 1 << 20,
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
/// none can start another, then killed, deepest first. The engine keeps the process group of
/// yewd (a service manager and a job's memory accounting see its provers as yewd's).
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
}

/// Reads `r` to its end, keeping at most `max` bytes; `over_now` is called once, as soon as
/// more came than that (the rest is drained and dropped). `Ok(true)` when it was.
fn read_bounded(
    mut r: impl std::io::Read,
    max: usize,
    keep: &mut Vec<u8>,
    mut over_now: impl FnMut(),
) -> std::io::Result<bool> {
    let mut buf = [0u8; 64 * 1024];
    let mut over = false;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(over),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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

/// Runs the engine with the key bundle `keys` (one line, ended by a newline) on a pipe the
/// child sees as fd 3, and one end of a socket pair as its fd 4; `serve` answers each request
/// line the child writes there, on a thread of its own, until the child has exited. Every
/// descriptor is made close-on-exec while `SPAWN_LOCK` is held for writing (no other spawn of
/// this process can fork in between); the child's `dup2` onto 3 and 4 clears the flag on its
/// copies only, and the child closes every descriptor from 5 up that is not close-on-exec
/// before exec. The child and every process under it (its provers) are stopped when the run
/// passes `limits.timeout` or writes more than `limits.stdout_max` on its standard output; the
/// run is then an error. (The tests' form: default limits.)
#[cfg(test)]
fn run_engine(
    bin: &std::path::Path,
    args: &[String],
    keys: &[u8],
    serve: impl FnMut(&str) -> Value + Send,
) -> std::io::Result<std::process::Output> {
    run_engine_limited(bin, args, keys, EngineLimits::default(), serve)
}

fn run_engine_limited(
    bin: &std::path::Path,
    args: &[String],
    keys: &[u8],
    limits: EngineLimits,
    mut serve: impl FnMut(&str) -> Value + Send,
) -> std::io::Result<std::process::Output> {
    use std::io::{BufRead, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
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
    let mut cmd = std::process::Command::new(bin);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // SAFETY: dup2, fcntl, close and sysconf are async-signal-safe; this runs in the child
    // between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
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
                let _ = read_bounded(o, limits.stdout_max, &mut keep, || {
                    flooded.store(true, std::sync::atomic::Ordering::SeqCst);
                    kill_group();
                });
            }
            keep
        });
        let stderr = s.spawn(|| {
            let mut keep = Vec::new();
            if let Some(e) = err.take() {
                let _ = read_bounded(e, limits.stderr_max, &mut keep, || {});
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
            } else {
                child.try_wait()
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
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        let status = status?;
        if timed_out {
            return Err(std::io::Error::other(format!(
                "the Yugen engine ran past {} s and was stopped (-yugentimeout)",
                limits.timeout.as_secs()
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

fn read_or_absent(p: &std::path::Path) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(zeroize::Zeroizing::new(b))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// A Yugen seed an earlier yewd left in the engine's directory (decision record Y-W13 §5.2):
/// the content of `legacy-seed.sealed` (which the signer opens itself, under the phrase's own
/// Yugen seed), else a seed still in `wallet.json` in the clear (older still), each with the
/// digest the migration record keeps of it: SHA-256 of the sealed file, or the plain seed's
/// fingerprint. Any read error other than "not found" is an error, never "nothing there".
fn legacy_found(dir: &std::path::Path) -> Result<Option<(String, yewd_proto::YugenAdopt)>, String> {
    use yewd_proto::{Secret, YugenAdopt};
    if let Some(b) = read_or_absent(&dir.join("legacy-seed.sealed"))? {
        let digest = format!("sealed:{}", hex::encode(yew_core::keys::sha256(&b)));
        return Ok(Some((
            digest,
            YugenAdopt::Sealed {
                blob: hex::encode(&b[..]),
            },
        )));
    }
    let Some(b) = read_or_absent(&dir.join("wallet.json"))? else {
        return Ok(None);
    };
    let mut v = serde_json::from_slice::<Value>(&b)
        .map_err(|_| "wallet.json: damaged (not JSON)".to_string())?;
    Ok(match v.get_mut("seed") {
        Some(Value::String(h)) => {
            let seed = yew_core::keys::SecretString::new(std::mem::take(h));
            let digest = format!("plain:{}", seed_fp(&seed_from_hex(&seed)?));
            Some((
                digest,
                YugenAdopt::Plain {
                    seed: Secret::new(seed.to_string()),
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
                if e.contains("role") || e.contains("-norpcpassphrase") {
                    format!(
                        "a Yugen seed of an earlier yewd waits in {} and this signer takes seeds from its operator only: \
                         run `yewd-signer -socket=<socket> adopt -from={}/<legacy-seed.sealed or wallet.json>` as the operator ({e})",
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
        .custom_flags(libc::O_NOFOLLOW)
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
    let Some(b) = read_or_absent(&p)? else {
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
    if let Some(b) = read_or_absent(&dir.join("wallet.json"))? {
        let fp = serde_json::from_slice::<Value>(&b)
            .ok()
            .and_then(|v| v.get("seed_fp").and_then(Value::as_str).map(String::from))
            .unwrap_or_default();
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
        "yugen_getaddress" => engine("getaddress", json!(params)).await,
        // a new one-time address (short + fresh request), as getaddress [{"onetime": true}]
        "yugen_newaddress" | "yugen_getnewaddress" => engine("newaddress", json!([])).await,
        "yugen_getbalance" => engine("getbalance", json!([])).await,
        // spendable, pending (found, not yet anchored; change), outgoing_pending, the schedule
        "yugen_getbalances" => engine("getbalances", json!([])).await,
        "yugen_listreceived" | "yugen_listnotes" => engine("listreceived", json!([])).await,
        // never a host session on demand (ruling 16): the chain scan and the schedule's state
        "yugen_sync" => engine("syncstatus", json!([])).await,
        "yugen_status" => engine("status", json!(params)).await,
        // Internal/debug only: never in a user interface (ruling 9(a)).
        "yugen_debug_getstaticaddress" => engine("staticaddress", json!([])).await,
        "yugen_debug_getpaymentrequest" => engine("newrequest", json!([])).await,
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
            let to = params.first().cloned().unwrap_or(Value::Null);
            let amount = params.get(1).cloned().unwrap_or(Value::Null);
            let to = to
                .as_str()
                .ok_or((-8, "yugen_send [to, amount, memo?]".to_string()))?;
            if is_sapling(&wallet, to).await {
                return to_sapling(&wallet, to, &amount, &memo).await;
            }
            let z = zats_of(&amount).ok_or((-3, "Invalid amount".to_string()))?;
            // a txid, or for a short address not resolved yet the queued payment (ruling 16)
            send(to, z, memo.as_str().unwrap_or(""))
                .await
                .map(|r| match r["txid"].as_str() {
                    Some(t) => Value::String(t.to_string()),
                    None => r,
                })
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
            withdraw(to, z).await.map(|r| r["txid"].clone())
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
        _ => Err((-32601, "Method not found".into())),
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
) -> Result<Value, (i64, String)>
where
    W: Fn(String, Vec<Value>) -> Fut,
    Fut: std::future::Future<Output = Result<Value, (i64, String)>>,
{
    let z = zats_of(amount).ok_or((-3, "Invalid amount".to_string()))?;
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
    let w = withdraw(&hop, z + SAPLING_HOP_FEE).await?;
    let wtxid = w["txid"].as_str().unwrap_or("").to_string();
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
        return Err((-4, format!("Yugen -> Sapling: the withdrawal {wtxid} did not reach this wallet; its coins are at the wallet's own transparent address and stay spendable")));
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
    .await?;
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
                return Err((-4, format!("Yugen -> Sapling: the withdrawal {wtxid} is done; the Sapling send failed ({}): the coins are at the wallet's own transparent address", s0["error"]["message"].as_str().unwrap_or("?"))));
            }
            _ => {}
        }
    }
    Err((
        -4,
        format!("Yugen -> Sapling: operation {opid} still running"),
    ))
}

#[cfg(test)]
mod amount_tests {
    use super::*;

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
                    transfer: "aa".into(),
                    transfer_hash: "bb".into(),
                    sig: "cc".into(),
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
        let mut r = Relay::new(Ctx::Read, dir.join("i.json"));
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
        let mut r = Relay::new(Ctx::Read, dir.join("i.json"));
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
            {"height": 51, "txid": "aa", "j": 1, "c": 2}]})
        .to_string();
        let mut r = Relay::new(Ctx::Read, dir.join("i.json"));
        let a = r.answer(&line, &signer);
        assert!(
            a["error"].as_str().unwrap().contains("reads no chain"),
            "{a}"
        );
        let mut r = Relay::new(Ctx::Read, dir.join("i.json")).with_node(Box::new(|m, p| {
            Ok(match m {
                "yugen_getinfo" => json!({"activation_height": 16}),
                "yugen_getblockdata" if p == json!([50]) => {
                    json!({"height": 50, "transfers": [{"txid": "aa", "transfer": "0a0b"}]})
                }
                "yugen_getblockdata" => json!({"height": 51, "transfers": []}),
                _ => return Err("no".into()),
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
        let (net, dir) = (base.join("regtest"), base.join("regtest/yugen"));
        std::fs::create_dir_all(&net).unwrap();
        let own = vec!["/opt/box".to_string(), "-x".to_string()];
        assert_eq!(engine_wrap(&own, Some(true), &dir, &net).unwrap(), own);
        assert!(engine_wrap(&[], Some(false), &dir, &net)
            .unwrap()
            .is_empty());
        let w = engine_wrap(&[], None, &dir, &net);
        if cfg!(target_os = "macos") {
            let w = w.unwrap();
            assert_eq!(w[0], "/usr/bin/sandbox-exec");
            assert!(w.contains(&format!("NETDIR={}", net.canonicalize().unwrap().display())));
            assert_eq!(w.last().unwrap(), SANDBOX_PROFILE);
            assert!(
                dir.is_dir(),
                "the engine's directory is made for the profile"
            );
        } else {
            assert!(w.unwrap().is_empty());
            assert!(engine_wrap(&[], Some(true), &dir, &net)
                .unwrap_err()
                .contains("-yugenwrap"));
        }
    }

    /// C6 on macOS, with the real `sandbox-exec`: under the built-in profile a run writes its
    /// own directory and reads its descriptors, and cannot read the signer's files beside it,
    /// write the façade's record of queued payments, or read the user's other files. The data
    /// directory here is outside HOME, so the network directory's own rule is what holds.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_built_in_sandbox_keeps_a_run_in_its_own_directory() {
        let base = std::path::PathBuf::from(format!("/private/tmp/yw13c6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (net, dir) = (base.join("regtest"), base.join("regtest/yugen"));
        std::fs::create_dir_all(net.join("signer")).unwrap();
        std::fs::write(net.join("signer/seed.json"), "secret").unwrap();
        std::fs::write(net.join("yugen-intents.json"), "{}").unwrap();
        let wrap = engine_wrap(&[], None, &dir, &net).unwrap();
        let home_file = std::env::var("HOME").unwrap() + "/.yw13c6-probe-absent";
        let script = format!(
            "read k <&3; echo \"keys=$k\"; echo x > {d}/w && echo wrote; \
             cat {n}/signer/seed.json 2>/dev/null && echo LEAK-seed; \
             (echo '{{\"1\":1}}' > {n}/yugen-intents.json) 2>/dev/null && echo LEAK-intents; \
             (echo y > {h}) 2>/dev/null && echo LEAK-home; true",
            d = dir.canonicalize().unwrap().display(),
            n = net.canonicalize().unwrap().display(),
            h = home_file,
        );
        let (p, a) = command_line(
            &wrap,
            std::path::Path::new("/bin/sh"),
            vec!["-c".into(), script],
        );
        let out = run_engine(&p, &a, b"kb\n", |_| json!({"ok": null})).unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            ["keys=kb", "wrote"],
            "{text}"
        );
        assert_eq!(
            std::fs::read_to_string(net.join("yugen-intents.json")).unwrap(),
            "{}"
        );
        assert!(!std::path::Path::new(&home_file).exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Y-W13 §5.1: the intent of a signing request is the façade's. A read call gets no
    /// signature; a call with an intent gets one, for that intent, whatever the engine wrote
    /// in its own `intent` field; a queued payment is signed at the scheduled sync only.
    #[test]
    fn the_relay_states_the_intent_and_the_engine_cannot() {
        let dir = tmp("relay");
        let (seen, signer) = recorder();
        // a read: address keys pass, a signature does not
        let mut r = Relay::new(Ctx::Read, dir.join("i.json"));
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
        let mut r = Relay::new(Ctx::Intent(mine.clone()), dir.join("i.json"));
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
        intents_put(&dir.join("i.json"), 3, &pay("yr1queued", 9)).unwrap();
        let mut r = Relay::new(Ctx::Intent(mine), dir.join("i.json"));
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
        intents_put(&file, 4, &asked).unwrap();
        intents_put(&file, 5, &pay("yr1other", 1)).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (seen, signer) = recorder();
        let mut r = Relay::new(Ctx::Queue, file.clone());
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
        // the other record is untouched
        assert_eq!(intents_load(&file).unwrap().len(), 1);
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
        let mut r = Relay::new(Ctx::Intent(pay("yr1a", 1)), dir.join("i.json"));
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
                [YugenAdopt::Plain { seed }] if !sealed => assert_eq!(**seed, *old),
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
        let e = intents_after_run(&p, None, &pending(0)).unwrap_err();
        assert!(e.contains("not recorded"), "{e}");
        assert!(intents_load(&p).unwrap().is_empty());
        // an unused intent: recorded
        intents_after_run(&p, Some(send("first")), &pending(0)).unwrap();
        // the same id again: the record stays what the user asked first
        let e = intents_after_run(&p, Some(send("second")), &pending(0)).unwrap_err();
        assert!(e.contains("on record already"), "{e}");
        assert_eq!(intents_load(&p).unwrap()["0"], send("first"));
        intents_after_run(&p, Some(send("third")), &pending(1)).unwrap();
        intents_after_run(&p, Some(send("fourth")), &pending(2)).unwrap();
        // a sync's answer: 0 was sent, 1 was dropped as invalid, 2 still waits, 3 is unknown
        let sync = json!({"sent": 1, "pending_sends": [
            {"id": 0, "state": "sent"}, {"id": 1, "state": "invalid"}, {"id": 2, "state": "waiting"}]});
        intents_after_run(&p, None, sync.to_string().as_bytes()).unwrap();
        let left = intents_load(&p).unwrap();
        assert_eq!(left.keys().collect::<Vec<_>>(), ["2"]);
        // an answer without the list (a read) removes nothing
        intents_after_run(&p, None, br#"{"spendable":"1.0"}"#).unwrap();
        assert_eq!(intents_load(&p).unwrap().len(), 1);
        // the file is bounded
        let mut m = Intents::new();
        for i in 0..INTENTS_MAX {
            m.insert((i + 10).to_string(), send("x"));
        }
        intents_save(&p, &m).unwrap();
        assert!(intents_put(&p, 5, &send("y"))
            .unwrap_err()
            .contains("on record already"));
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

    #[test]
    fn credential_file_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yewd-yugen-cred-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = CredFile::new(&dir, "u:p").unwrap();
        let p = f.0.clone();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "u:p");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(f);
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
