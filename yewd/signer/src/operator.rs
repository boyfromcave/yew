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

/// Reads a passphrase: prompted for on the terminal with the echo off, or one line of
/// standard input when that is not a terminal.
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
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    // SAFETY: `quiet` is a valid termios for descriptor 0.
    unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &quiet) };
    let line = read_line();
    // SAFETY: restores the settings read above.
    unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &old) };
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
