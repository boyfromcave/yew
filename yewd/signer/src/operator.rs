// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The operator's commands `yewd-signer unlock | lock | encrypt` (decision record Y-W13 §5.5):
//! a client of the signer's own socket, so that the wallet passphrase goes from the operator's
//! terminal to the signer and through no other process (over the RPC, `walletpassphrase` and
//! `encryptwallet` pass it through the façade).
//!
//! The passphrase is read from standard input: with the echo off when that is a terminal, as
//! one line when it is a pipe or a file. It is never taken from the command line or the
//! environment, where other users can read it.

use std::io::{BufRead, Write};

use yewd_proto::{EncryptRequest, Request, Response, Secret, UnlockRequest};
use zeroize::Zeroizing;

/// The unlock time when `-timeout` is not given, in seconds.
pub const DEFAULT_UNLOCK_SECS: i64 = 300;

fn stdin_is_terminal() -> bool {
    // SAFETY: isatty has no preconditions.
    unsafe { libc::isatty(0) == 1 }
}

/// One line from standard input, without its line ending.
fn read_line() -> Result<Zeroizing<String>, String> {
    let mut s = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut s)
        .map_err(|e| format!("cannot read the passphrase: {e}"))?;
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    Ok(s)
}

/// The terminal's settings while a prompt has the echo off, for [`restore_and_reraise`].
struct Saved(std::cell::UnsafeCell<std::mem::MaybeUninit<libc::termios>>);
// SAFETY: written only while `PROMPTING` is false (no handler reads it then), read only by
// the handler while it is true.
unsafe impl Sync for Saved {}
static SAVED: Saved = Saved(std::cell::UnsafeCell::new(std::mem::MaybeUninit::uninit()));
static PROMPTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The signals that end the prompt with the terminal's settings put back first.
const RESTORE_ON: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP];

/// A signal during the prompt (Ctrl-C among them): the echo comes back before the process ends
/// as the signal would have ended it. tcsetattr, signal and raise are async-signal-safe.
extern "C" fn restore_and_reraise(sig: libc::c_int) {
    if PROMPTING.swap(false, std::sync::atomic::Ordering::SeqCst) {
        // SAFETY: SAVED was written before PROMPTING was set.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, (*SAVED.0.get()).as_ptr()) };
    }
    // SAFETY: the default disposition, then the signal again: the process ends as it would have.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Reads a passphrase: prompted for on the terminal with the echo off, or one line of
/// standard input when that is not a terminal. A signal that ends the process at the prompt
/// (Ctrl-C, `kill`, a closed terminal) puts the terminal's echo back first.
pub fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !stdin_is_terminal() {
        return read_line();
    }
    // SAFETY: termios is plain data; tcgetattr fills it for the open descriptor 0.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::tcgetattr(0, &mut old) } != 0 {
        return Err("cannot read the terminal's settings".into());
    }
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;
    // SAFETY: PROMPTING is false, so no handler reads SAVED while it is written.
    unsafe { (*SAVED.0.get()).write(old) };
    PROMPTING.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut before = [libc::SIG_DFL; RESTORE_ON.len()];
    for (i, &sig) in RESTORE_ON.iter().enumerate() {
        // SAFETY: installs a handler that only uses async-signal-safe calls.
        before[i] = unsafe { libc::signal(sig, restore_and_reraise as libc::sighandler_t) };
        if before[i] == libc::SIG_IGN {
            // a signal the caller ignores (nohup) stays ignored
            // SAFETY: as found.
            unsafe { libc::signal(sig, libc::SIG_IGN) };
        }
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    // SAFETY: `quiet` is a valid termios for descriptor 0.
    unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &quiet) };
    let line = read_line();
    PROMPTING.store(false, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: restores the settings read above, then the dispositions found.
    unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &old) };
    for (i, &sig) in RESTORE_ON.iter().enumerate() {
        // SAFETY: as found before the prompt.
        unsafe { libc::signal(sig, before[i]) };
    }
    line
}

/// The passphrase of a new encryption: asked twice on a terminal.
fn new_passphrase() -> Result<Zeroizing<String>, String> {
    let first = read_passphrase("New wallet passphrase: ")?;
    if stdin_is_terminal() {
        let again = read_passphrase("Repeat the passphrase: ")?;
        if *first != *again {
            return Err("the two passphrases differ; nothing was done".into());
        }
    }
    Ok(first)
}

/// Runs `unlock`, `lock` or `encrypt` against the signer at `socket`; the line to print.
/// `pq` (`-pq=<scheme>:<from>:<count>`): the post-quantum keys whose public halves an
/// encrypted wallet keeps readable while locked, as `encryptwallet` over the RPC passes them.
pub fn run(
    command: &str,
    socket: std::path::PathBuf,
    timeout: Option<i64>,
    pq: Vec<(u8, u32, u32)>,
) -> Result<String, String> {
    let client = yewd_proto::client::SocketClient::new(socket);
    let request = match command {
        "lock" => Request::Lock,
        "unlock" => {
            let pass = read_passphrase("Wallet passphrase: ")?;
            if pass.is_empty() {
                return Err("an empty passphrase; nothing was done".into());
            }
            Request::Unlock(UnlockRequest {
                passphrase: Secret::new(pass.to_string()),
                timeout: timeout.unwrap_or(DEFAULT_UNLOCK_SECS),
            })
        }
        "encrypt" => {
            let pass = new_passphrase()?;
            if pass.is_empty() {
                return Err("an empty passphrase; nothing was done".into());
            }
            Request::Encrypt(EncryptRequest {
                passphrase: Secret::new(pass.to_string()),
                pq,
            })
        }
        _ => return Err(format!("yewd-signer: unknown command {command}")),
    };
    match client.call(request)? {
        Response::WalletState(s) => Ok(serde_json::json!({
            "encrypted": s.encrypted,
            "unlocked_until": s.unlocked_until,
        })
        .to_string()),
        Response::Refused(r) => Err(format!("refused ({}): {}", r.code, r.reason)),
        other => Err(format!("unexpected signer answer {other:?}")),
    }
}

/// What `yewd-signer adopt` sends for the content `b` of the file named with `-from`: an
/// earlier yewd's `legacy-seed.sealed` (any content that is not text: the signer opens it),
/// an old `wallet.json` with a plain `seed`, or a file that holds the seed as one hex line.
pub fn adopt_request(b: &[u8]) -> Result<yewd_proto::YugenAdopt, String> {
    use yewd_proto::YugenAdopt;
    let plain = |h: &str| YugenAdopt::Plain {
        seed: Secret::new(h.trim().to_string()),
        passphrase: None,
    };
    let Ok(text) = std::str::from_utf8(b) else {
        return Ok(YugenAdopt::Sealed {
            blob: hex::encode(b),
        });
    };
    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(text) {
        return match v.get_mut("seed") {
            Some(serde_json::Value::String(h)) => {
                let h = Zeroizing::new(std::mem::take(h));
                Ok(plain(&h))
            }
            _ => Err("the file is a state file without a `seed`: nothing to adopt".into()),
        };
    }
    let t = text.trim();
    if !t.is_empty() && t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(plain(t));
    }
    Err("the file is neither legacy-seed.sealed, a state file with a seed, nor a hex seed".into())
}

/// `yewd-signer adopt [-from=<file>]` (decision record Y-W13 §5.2, finding B): the operator
/// hands the signer a Yugen account seed that is not the phrase's, the explicit form of what
/// the façade's one-time move does where the façade may (a signer with `-norpcpassphrase`
/// takes no seed from the façade). Without `-from` the seed is read as one hex line, like a
/// passphrase. The wallet must be unlocked; a wallet that holds another adopted seed refuses.
pub fn adopt(
    socket: std::path::PathBuf,
    from: Option<std::path::PathBuf>,
) -> Result<String, String> {
    let request = match from {
        Some(p) => {
            let b = Zeroizing::new(std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?);
            adopt_request(&b)?
        }
        None => {
            let h = read_passphrase("Yugen account seed (hex): ")?;
            adopt_request(h.as_bytes())?
        }
    };
    // a plain seed: nothing vouches for it but the operator, who proves to be one with the
    // wallet passphrase (an empty line for a wallet that is not encrypted)
    let request = match request {
        yewd_proto::YugenAdopt::Plain { seed, .. } => {
            let pass = read_passphrase("Wallet passphrase: ")?;
            yewd_proto::YugenAdopt::Plain {
                seed,
                passphrase: (!pass.is_empty()).then(|| Secret::new(pass.to_string())),
            }
        }
        sealed => sealed,
    };
    let client = yewd_proto::client::SocketClient::new(socket);
    match client.call(Request::YugenAdoptSeed(request))? {
        Response::YugenAdopted(a) => Ok(serde_json::json!({
            "stored": a.stored,
            "seed_fp": a.seed_fp,
        })
        .to_string()),
        Response::Refused(r) if r.code == yewd_proto::REFUSE_ROLE => Err(format!(
            "refused (role): {} `adopt` is the operator's command of a signer with -adminuid; \
             a yewd that starts its own signer moves an earlier yewd's seed itself",
            r.reason
        )),
        Response::Refused(r) => Err(format!("refused ({}): {}", r.code, r.reason)),
        other => Err(format!("unexpected signer answer {other:?}")),
    }
}
