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
    /// `-yugenwrap`: the command the engine is run under (empty: run directly).
    pub wrap: Vec<String>,
    /// `-signer=<socket>`: the signer is someone else's. The engine is then run only under a
    /// `-yugenwrap` launcher (decision record Y-W13 §5.6).
    pub external_signer: bool,
    /// The engine's data directory (`<netdir>/yugen`).
    pub dir: PathBuf,
    /// The façade's record of queued payments' intents (`<netdir>/yugen-intents.json`):
    /// beside the engine's directory, never inside it.
    pub intents: PathBuf,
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
        legacy,
        legacy_done,
        export_seed,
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
    let userpass = match &cfg.backend_auth {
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
        wrap: cfg.yugen_wrap.clone(),
        external_signer: cfg.signer.is_some(),
        intents: cfg
            .datadir
            .join(cfg.network.subdir())
            .join("yugen-intents.json"),
        dir: ydir,
    });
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
    unconfined_refusal(c.external_signer, &c.wrap)?;
    let keys = match w.yugen_view_keys().await {
        Ok(k) => k,
        Err(e) => {
            if e.code == -13 {
                if let Some(m) = legacy_plain_warning(&c.dir) {
                    if !LEGACY_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        eprintln!("{m}");
                    }
                }
            }
            return Err((e.code, e.message));
        }
    };
    let mut line = zeroize::Zeroizing::new(
        serde_json::to_vec(&keys).map_err(|e| (-1, format!("the Yugen key bundle: {e}")))?,
    );
    line.push(b'\n');
    drop(keys);
    let (bin, mut args, dir) = (c.bin.clone(), c.args.clone(), c.dir.clone());
    args.push("-keysfd=3".into());
    args.push("-relayfd=4".into());
    args.push(method.to_string());
    args.push(params.to_string());
    let handle = tokio::runtime::Handle::current();
    let signer = move |r: Request| handle.block_on(w.yugen_relay(r));
    let intents = c.intents.clone();
    let out =
        tokio::task::spawn_blocking(move || -> Result<std::process::Output, (i64, String)> {
            let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let cred = match CFG.get().and_then(|c| c.userpass.as_ref()) {
                Some(up) => Some(CredFile::new(&dir, up).map_err(|e| {
                    (
                        -1,
                        format!("cannot write the engine's credential file: {e}"),
                    )
                })?),
                None => None,
            };
            if let Some(f) = &cred {
                args.insert(0, format!("-rpccookiefile={}", f.0.display()));
            }
            // a payment the engine queues is recorded with the intent of this call
            let asked = match &ctx {
                Ctx::Intent(i @ YugenIntent::Send { .. }) => Some(i.clone()),
                _ => None,
            };
            let mut relay = Relay::new(ctx, intents.clone());
            let wrap = CFG.get().map(|c| c.wrap.as_slice()).unwrap_or(&[]);
            let (bin, args) = command_line(wrap, &bin, args);
            let out = run_engine(&bin, &args, &line, |l| relay.answer(l, &signer))
                .map_err(|e| (-1, format!("cannot run the Yugen engine: {e}")))?;
            // still under the engine lock: the scheduled sync cannot run before the record exists
            if let (Some(intent), Some(id)) = (asked, queued_id(&out.stdout)) {
                intents_put(&intents, id, &intent).map_err(|e| {
                    (
                        -1,
                        format!("Yugen: payment {id} was queued, but its record could not be written ({e}): it will not be sent"),
                    )
                })?;
            }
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

/// Records the intent of queued payment `id` (replacing a stale record of that id).
pub fn intents_put(p: &std::path::Path, id: u32, intent: &YugenIntent) -> Result<(), String> {
    let mut m = intents_load(p)?;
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
}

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
        }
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

/// Runs the engine with the key bundle `keys` (one line, ended by a newline) on a pipe the
/// child sees as fd 3, and one end of a socket pair as its fd 4; `serve` answers each request
/// line the child writes there, on a thread of its own, until the child has exited. Every
/// descriptor is made close-on-exec while `SPAWN_LOCK` is held for writing (no other spawn of
/// this process can fork in between); the child's `dup2` onto 3 and 4 clears the flag on its
/// copies only, and the child closes every descriptor from 5 up that is not close-on-exec
/// before exec.
fn run_engine(
    bin: &std::path::Path,
    args: &[String],
    keys: &[u8],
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
    // SAFETY: dup2, fcntl, close and sysconf are async-signal-safe; this runs in the child between
    // fork and exec.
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
    let child = child?;
    let raw = ours.as_raw_fd();
    std::thread::scope(|s| {
        s.spawn(move || {
            let sock = std::os::unix::net::UnixStream::from(ours);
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
        let out = child.wait_with_output();
        // the child is gone: whatever still holds its end, the relay stops here
        // SAFETY: `raw` is open until the relay thread, which owns it, returns; shutdown on a
        // descriptor that was closed meanwhile fails harmlessly (the scope has not ended, so
        // the number cannot have been reused by this function's own descriptors).
        unsafe { libc::shutdown(raw, libc::SHUT_RDWR) };
        out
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

/// A Yugen seed an earlier yewd left in this directory, to be moved into the signer's custody
/// (decision record Y-W13 §5.2; the wallet service asks before every engine call, dump and
/// import): the content of `legacy-seed.sealed` (which the signer opens itself, under the
/// phrase's own Yugen seed), else a seed still in `wallet.json` in the clear (older still). The
/// façade keeps neither: once the signer holds the seed, [`legacy_done`] removes the sealed
/// file, or rewrites `wallet.json` without its seed (the engine, which runs on viewing keys,
/// refuses a state file that still holds one). Any read error other than "not found" is an
/// error, never "nothing to move".
pub fn legacy() -> Result<Option<yewd_wallet::admin::YugenLegacy>, String> {
    match CFG.get() {
        Some(c) => legacy_in(&c.dir),
        None => Ok(None),
    }
}

fn legacy_in(dir: &std::path::Path) -> Result<Option<yewd_wallet::admin::YugenLegacy>, String> {
    use yewd_wallet::admin::YugenLegacy;
    let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(b) = read_or_absent(&dir.join("legacy-seed.sealed"))? {
        return Ok(Some(YugenLegacy::Sealed(hex::encode(&b[..]))));
    }
    let Some(b) = read_or_absent(&dir.join("wallet.json"))? else {
        return Ok(None);
    };
    let mut v = serde_json::from_slice::<Value>(&b)
        .map_err(|_| "wallet.json: damaged (not JSON)".to_string())?;
    Ok(match v.get_mut("seed") {
        Some(Value::String(s)) => Some(YugenLegacy::Plain(yew_core::keys::SecretString::new(
            std::mem::take(s),
        ))),
        _ => None,
    })
}

/// The signer holds the seed [`legacy`] returned: the façade's copy goes. `legacy-seed.sealed`
/// (what [`legacy`] returns first) is overwritten with zeros and removed; without one, the
/// seed was the plain `seed` field of an old `wallet.json`, which is rewritten without it.
pub fn legacy_done() -> Result<(), String> {
    match CFG.get() {
        Some(c) => legacy_done_in(&c.dir),
        None => Ok(()),
    }
}

/// Overwrites the file `p` with zeros (best effort against a plain undelete; copy-on-write
/// file systems and SSD remapping can keep old blocks). `false`: there is no such file.
fn zero_file(p: &std::path::Path) -> Result<bool, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
    {
        Ok(mut f) => {
            let n = f.metadata().map(|m| m.len()).unwrap_or(0) as usize;
            let _ = f.write_all(&vec![0u8; n]).and_then(|_| f.sync_all());
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn legacy_done_in(dir: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sync_dir = || {
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    };
    let p = dir.join("legacy-seed.sealed");
    if zero_file(&p)? {
        std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        sync_dir();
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
    let text = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("wallet.json.tmp-{}", hex::encode(r)));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&text).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    // the old file's blocks are overwritten before the new file takes its name
    zero_file(&p)?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))?;
    sync_dir();
    Ok(())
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

/// `z_exportwallet`/`dumpwallet`: ycashd's backup line (doc/yugen-node.md N-A4,
/// `WriteWalletDumpToFile`): the Yugen account's seed (hex) and its first address, when the
/// account exists (a state file). `seed` is the account seed as the signer exports it (the
/// phrase's, N-A2, or the one it adopted), so the line restores the account in yewd and in
/// ycashd alike.
pub fn export_seed(seed: &str) -> Result<Option<(yew_core::keys::SecretString, String)>, String> {
    let Some(c) = CFG.get() else { return Ok(None) };
    export_seed_in(&c.dir, seed)
}

fn export_seed_in(
    dir: &std::path::Path,
    seed: &str,
) -> Result<Option<(yew_core::keys::SecretString, String)>, String> {
    let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !dir.join("wallet.json").exists() {
        return Ok(None); // no Yugen account
    }
    let first = std::fs::read_to_string(dir.join("yewd-addresses.txt"))
        .unwrap_or_default()
        .lines()
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string();
    Ok(Some((
        yew_core::keys::SecretString::new(seed.to_string()),
        first,
    )))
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
    let _g = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
            crate::yugen_account::shield(to, z, memo).await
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

    /// Y-W13 §5.2: what an earlier yewd left here is handed to the signer (the sealed file as
    /// it is, else a plain seed of an older state file), and the sealed file is removed once
    /// the signer holds its seed. The façade opens nothing itself.
    #[test]
    fn a_seed_left_by_an_earlier_yewd_is_handed_over_and_removed() {
        use yewd_wallet::admin::YugenLegacy;
        let dir = std::env::temp_dir().join(format!("yewd-yugen-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(legacy_in(&dir).unwrap().is_none(), "no state: nothing");
        std::fs::write(dir.join("wallet.json"), br#"{"seed_fp":"00"}"#).unwrap();
        assert!(legacy_in(&dir).unwrap().is_none(), "a state without a seed");
        let old = "7e".repeat(32);
        std::fs::write(
            dir.join("wallet.json"),
            format!(r#"{{"seed":"{old}","network":2}}"#),
        )
        .unwrap();
        assert!(matches!(legacy_in(&dir).unwrap(), Some(YugenLegacy::Plain(s)) if *s == *old));
        // the sealed file comes first, byte for byte
        std::fs::write(dir.join("legacy-seed.sealed"), [0xabu8; 60]).unwrap();
        assert!(
            matches!(legacy_in(&dir).unwrap(), Some(YugenLegacy::Sealed(h)) if h == "ab".repeat(60))
        );
        legacy_done_in(&dir).unwrap();
        assert!(!dir.join("legacy-seed.sealed").exists());
        // the sealed file went first: the state file's seed was not the one handed over
        assert!(std::fs::read_to_string(dir.join("wallet.json"))
            .unwrap()
            .contains(&old));
        // now the plain seed is the one handed over: the state is rewritten without it, with
        // its fingerprint (the engine on viewing keys refuses a state file that holds a seed)
        assert!(matches!(
            legacy_in(&dir).unwrap(),
            Some(YugenLegacy::Plain(_))
        ));
        legacy_done_in(&dir).unwrap();
        let text = std::fs::read_to_string(dir.join("wallet.json")).unwrap();
        assert!(!text.contains(&old), "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["network"], 2, "the rest of the state is kept");
        assert_eq!(v["seed_fp"], seed_fp(&[0x7e; 32]));
        assert!(legacy_in(&dir).unwrap().is_none(), "nothing left to move");
        legacy_done_in(&dir).unwrap(); // nothing left: fine
        std::fs::write(dir.join("wallet.json"), b"not json").unwrap();
        assert!(legacy_in(&dir).is_err(), "a damaged state is an error");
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
        assert!(legacy_in(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ycashd's `yugenseed=` line: written for an account that exists, with the seed the signer
    /// exports; an import says whether the signer has to adopt the dump's seed, and refuses a
    /// wallet whose Yugen state was made with another seed (ycashd's text).
    #[test]
    fn yugenseed_line_is_ycashds_and_its_import_is_checked() {
        const N_A2: &str = "3a3287aac7b77e6a5e1a1fd4931a267e6ee3f1b874f60513a5ba4fe0eafd538c";
        const OTHER: &str = "a Yugen account with another seed exists in this wallet";
        let base = std::env::temp_dir().join(format!("yewd-yugen-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        for d in [&a, &b] {
            std::fs::create_dir_all(d).unwrap();
        }
        // no Yugen account: no line
        assert!(export_seed_in(&a, N_A2).unwrap().is_none());
        let fp = |h: &str| seed_fp(&hex::decode(h).unwrap());
        std::fs::write(
            a.join("wallet.json"),
            format!(r#"{{"seed_fp":"{}","network":2}}"#, fp(N_A2)),
        )
        .unwrap();
        std::fs::write(a.join("yewd-addresses.txt"), "yqrf1first\nyqrf1second\n").unwrap();
        let (seed, addr) = export_seed_in(&a, N_A2).unwrap().unwrap();
        assert_eq!((&*seed, addr.as_str()), (N_A2, "yqrf1first"));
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
