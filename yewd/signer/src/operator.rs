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
//!
//! **Whom it talks to** (decision record Y-W13, third review round, item 3): the signer's user
//! is `-signeruid` or else this user, never inferred from a path (sixth round, 6; see
//! [`expected_uid`]). Before it reads a passphrase or sends anything, the command checks the socket's directory and every directory
//! above it (the signer's user's or root's, writable by nobody else unless sticky), the socket
//! file (a socket of the signer's user), the connected process's user (the kernel's, after the
//! connection is made) and, where the system names it, its executable (the same program as this
//! one, or a copy with the same bytes), and then uses that one connection only. This stops
//! another user from serving the path. It does **not** stop a process of the signer's own user,
//! which can replace the socket, the files and the binaries themselves: there, what closes it
//! is the engine's sandbox (macOS default: it can make no socket) or the isolated install (the
//! socket's directory is the signer user's).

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
/// The prompt's own settings (the echo off), put back when a stopped prompt is continued.
static QUIET: Saved = Saved(std::cell::UnsafeCell::new(std::mem::MaybeUninit::uninit()));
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

/// Ctrl-Z (SIGTSTP) at the prompt: the echo comes back while the command is stopped, and goes
/// off again when it is continued (third review round, item 5). The signal is unblocked for
/// the stop to happen inside the handler; tcsetattr, signal, sigprocmask and raise are
/// async-signal-safe.
extern "C" fn restore_and_stop(sig: libc::c_int) {
    let was = PROMPTING.swap(false, std::sync::atomic::Ordering::SeqCst);
    if was {
        // SAFETY: SAVED was written before PROMPTING was set.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, (*SAVED.0.get()).as_ptr()) };
    }
    // SAFETY: the default disposition, the signal unblocked and raised: the process stops
    // here until it is continued; then the handler and the prompt's settings are put back.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
        libc::signal(sig, restore_and_stop as libc::sighandler_t);
        if was {
            libc::tcsetattr(0, libc::TCSANOW, (*QUIET.0.get()).as_ptr());
            PROMPTING.store(true, std::sync::atomic::Ordering::SeqCst);
        }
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
    // SAFETY: PROMPTING is false, so no handler reads SAVED or QUIET while they are written.
    unsafe {
        (*SAVED.0.get()).write(old);
        (*QUIET.0.get()).write(quiet);
    }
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
    // SAFETY: as above, for the stop signal.
    let before_tstp =
        unsafe { libc::signal(libc::SIGTSTP, restore_and_stop as libc::sighandler_t) };
    if before_tstp == libc::SIG_IGN {
        // SAFETY: as found.
        unsafe { libc::signal(libc::SIGTSTP, libc::SIG_IGN) };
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
    // SAFETY: as found before the prompt.
    unsafe { libc::signal(libc::SIGTSTP, before_tstp) };
    line
}

/// The user the signer must run as (sixth review round, 6): `-signeruid` when given, else this
/// user. Nothing on the path names another user: neither the owner of the socket's directory
/// nor the owner of `-datadir` is taken to be the signer's, since a symbolic link (say
/// `/tmp/yewd-<uid>` made by another user, pointing into that user's home) or a directory
/// another user made would then name that user, and the passphrase would go to it.
///
/// With `-signeruid` the socket's path, as typed, is walked component by component without
/// following links ([`no_foreign_link`]): a symbolic link on it is refused unless the
/// directory that holds it is root's and writable by no other user (`/var -> private/var`,
/// `/tmp -> private/tmp` in `/` on macOS). The directories, the socket file and the connected
/// process's user are then checked against that user ([`connect_authenticated`]).
pub fn expected_uid(signeruid: Option<u32>, socket: &std::path::Path) -> Result<u32, String> {
    match signeruid {
        None => Ok(crate::server::my_uid()),
        Some(u) => {
            no_foreign_link(socket)?;
            Ok(u)
        }
    }
}

/// The path `p` (relative to the working directory, whose real path the system gives) walked
/// one component at a time with `lstat`, each symbolic link resolved where it stands: refused
/// when a link sits in a directory that is not root's or that another user can write. A
/// component that does not exist ends the walk (the connection then fails and says so).
pub fn no_foreign_link(p: &std::path::Path) -> Result<(), String> {
    use std::collections::VecDeque;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, PathBuf};
    let start = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("the working directory: {e}"))?
            .join(p)
    };
    let mut todo: VecDeque<std::ffi::OsString> = VecDeque::new();
    let push_front = |todo: &mut VecDeque<std::ffi::OsString>, q: &std::path::Path| {
        let parts: Vec<_> = q
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect();
        for c in parts.into_iter().rev() {
            todo.push_front(c);
        }
    };
    push_front(&mut todo, &start);
    let mut real = PathBuf::from("/");
    let mut links = 0;
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            real.pop();
            continue;
        }
        let next = real.join(&c);
        let m = match std::fs::symlink_metadata(&next) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("{}: {e}", next.display())),
        };
        if !m.file_type().is_symlink() {
            real = next;
            continue;
        }
        let dm = std::fs::metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
        if dm.uid() != 0 || dm.mode() & 0o022 != 0 {
            return Err(format!(
                "{}: not sent: {} on the path is a symbolic link in {}, which {}; \
                 give the signer's socket by its real path",
                p.display(),
                next.display(),
                real.display(),
                if dm.uid() != 0 {
                    format!("belongs to user {}, not root", dm.uid())
                } else {
                    format!("other users can write (mode {:o})", dm.mode() & 0o7777)
                }
            ));
        }
        links += 1;
        if links > 40 {
            return Err(format!("{}: too many symbolic links", p.display()));
        }
        let target = std::fs::read_link(&next).map_err(|e| format!("{}: {e}", next.display()))?;
        if target.is_absolute() {
            real = PathBuf::from("/");
        }
        push_front(&mut todo, &target);
    }
    Ok(())
}

fn not_the_signer<T>(socket: &std::path::Path, why: String) -> Result<T, String> {
    Err(format!(
        "{}: not sent, this may not be the signer: {why}. Nothing was asked or sent; if you did not \
         start the signer yourself, find out who serves this path",
        socket.display()
    ))
}

/// The directory `d` and every directory above it: owned by `uid` or root, and writable by no
/// other user (a sticky directory such as /tmp excepted above the first).
fn check_dirs(socket: &std::path::Path, d: &std::path::Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for (i, a) in d.ancestors().enumerate() {
        let m = std::fs::metadata(a).map_err(|e| format!("{}: {e}", a.display()))?;
        let owner_ok = m.uid() == uid || (i > 0 && m.uid() == 0);
        if !owner_ok {
            return not_the_signer(
                socket,
                format!("{} belongs to user {}, not {uid}", a.display(), m.uid()),
            );
        }
        let others_write = m.mode() & 0o022 != 0;
        let sticky = m.mode() & 0o1000 != 0;
        if others_write && !(i > 0 && sticky) {
            return not_the_signer(
                socket,
                format!(
                    "{} can be written by other users (mode {:o})",
                    a.display(),
                    m.mode() & 0o7777
                ),
            );
        }
    }
    Ok(())
}

/// The same program: the same path, or a file with the same bytes.
fn same_program(a: &std::path::Path, b: &std::path::Path) -> bool {
    let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) else {
        return false;
    };
    if ca == cb {
        return true;
    }
    match (std::fs::read(&ca), std::fs::read(&cb)) {
        (Ok(x), Ok(y)) => yew_core::keys::sha256(&x) == yew_core::keys::sha256(&y),
        _ => false,
    }
}

/// Connects to the signer at `socket` and checks it before anything is read from the operator
/// or sent (see the module's text): the directories and the socket file, then the connected
/// process's user and, where the system names it, its executable. The connection to use.
pub fn connect_authenticated(
    socket: &std::path::Path,
    uid: u32,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let (Some(dir), Some(name)) = (socket.parent(), socket.file_name()) else {
        return Err(format!("{}: not a socket path", socket.display()));
    };
    let dir = std::fs::canonicalize(if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        dir
    })
    .map_err(|e| format!("{}: {e}", dir.display()))?;
    check_dirs(socket, &dir, uid)?;
    let path = dir.join(name);
    let m = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("the signer at {} is not reachable: {e}", socket.display()))?;
    if !m.file_type().is_socket() {
        return not_the_signer(socket, "it is not a socket".into());
    }
    if m.uid() != uid {
        return not_the_signer(
            socket,
            format!("the socket belongs to user {}, not {uid}", m.uid()),
        );
    }
    let s = std::os::unix::net::UnixStream::connect(&path)
        .map_err(|e| format!("the signer at {} is not reachable: {e}", socket.display()))?;
    let peer = crate::server::peer_uid(&s).map_err(|e| format!("{}: {e}", socket.display()))?;
    if peer != uid {
        return not_the_signer(
            socket,
            format!("the process serving it runs as user {peer}, not {uid}"),
        );
    }
    // macOS names the peer's program (`proc_pidpath`); Linux does not for this signer (it is
    // not dumpable, so `/proc/<pid>/exe` is unreadable), and the check is then not made
    if let Some(exe) = crate::server::peer_pid(&s).and_then(crate::server::pid_executable) {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = strip_deleted(&exe);
        if !exe.exists() {
            // the program file was removed or replaced since the signer started (a package
            // upgrade): there is nothing to compare, and a legitimate unlock is not refused
            eprintln!(
                "yewd-signer: the signer's program {} is gone since it started (an upgrade?): its program is not checked",
                exe.display()
            );
        } else if !same_program(&exe, &me) {
            return not_the_signer(
                socket,
                format!(
                    "the process serving it is {}, not this yewd-signer ({})",
                    exe.display(),
                    me.display()
                ),
            );
        }
    }
    Ok(s)
}

/// A Linux `/proc/<pid>/exe` of a file replaced since the process started ends in
/// " (deleted)": the path it was started from.
fn strip_deleted(p: &std::path::Path) -> std::path::PathBuf {
    let s = p.to_string_lossy();
    match s.strip_suffix(" (deleted)") {
        Some(t) => std::path::PathBuf::from(t),
        None => p.to_path_buf(),
    }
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
    uid: u32,
    timeout: Option<i64>,
    pq: Vec<(u8, u32, u32)>,
) -> Result<String, String> {
    if !matches!(command, "lock" | "unlock" | "encrypt") {
        return Err(format!("yewd-signer: unknown command {command}"));
    }
    let s = connect_authenticated(&socket, uid)?;
    let client = yewd_proto::client::SocketClient::connected(s, socket);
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
    uid: u32,
    from: Option<std::path::PathBuf>,
) -> Result<String, String> {
    let s = connect_authenticated(&socket, uid)?;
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
    let client = yewd_proto::client::SocketClient::connected(s, socket);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Sixth review round, 6: without `-signeruid` the signer's user is this user, whatever
    /// the path: never the owner of the socket's directory (root's `/usr/bin`, a directory
    /// another user made under `/tmp`), so no path names a foreign user. With `-signeruid` it is
    /// that user. Runs as root too.
    #[test]
    fn the_signers_user_is_this_user_unless_signeruid_names_it() {
        use std::os::unix::fs::MetadataExt;
        let me = crate::server::my_uid();
        for p in [
            "/usr/bin/signer.sock",
            "/tmp/s.sock",
            "/var/tmp/s.sock",
            "s.sock",
        ] {
            assert_eq!(
                expected_uid(None, std::path::Path::new(p)).unwrap(),
                me,
                "{p}"
            );
        }
        assert_eq!(
            expected_uid(Some(4242), std::path::Path::new("/usr/bin/s")).unwrap(),
            4242
        );
        // a directory another user made under /tmp (the documented fallback /tmp/yewd-<uid>/):
        // its owner is never taken to be the signer's user
        let found = std::fs::read_dir("/tmp").ok().and_then(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() != me))
        });
        if let Some(d) = found {
            assert_eq!(expected_uid(None, &d.join("signer.sock")).unwrap(), me);
        }
    }

    /// Sixth review round, 6: a symbolic link on the socket's path (`/tmp/yewd-<uid>` made by
    /// another user, pointing into that user's directory) never names the link target's owner;
    /// with `-signeruid` a link in a directory that is not root's, or that other users can
    /// write, is refused; links in root's closed directories (`/var -> private/var` on macOS)
    /// pass. Safe as root: the open directory is refused whoever owns it.
    #[test]
    fn a_symlink_on_the_socket_path_names_nobody_and_is_refused_unless_in_roots_closed_dir() {
        use std::os::unix::fs::PermissionsExt;
        let me = crate::server::my_uid();
        let tmp = std::env::temp_dir().join(format!("yw13-op6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let open = tmp.join("open");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).unwrap();
        // a link in a directory anyone can write, to a directory of another user (root's
        // /usr/bin when this is not root)
        let link = open.join("yewd-4242");
        std::os::unix::fs::symlink("/usr/bin", &link).unwrap();
        let sock = link.join("signer.sock");
        // without -signeruid: this user, never the target's owner
        assert_eq!(expected_uid(None, &sock).unwrap(), me);
        // with -signeruid: refused, nothing is connected to
        let e = expected_uid(Some(4242), &sock).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        // a relative link further down, in this user's own closed directory: refused unless
        // this is root (then the directory is root's and closed)
        let mine = tmp.join("mine");
        std::fs::create_dir_all(mine.join("real")).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("real", mine.join("rel")).unwrap();
        let r = expected_uid(Some(4242), &mine.join("rel").join("s.sock"));
        if me == 0 {
            assert_eq!(r.unwrap(), 4242);
        } else {
            assert!(r.unwrap_err().contains("not root"));
        }
        // no link: passes
        assert_eq!(
            expected_uid(Some(4242), &mine.join("real").join("s.sock")).unwrap(),
            4242
        );
        // the system's own links in root's closed directories (macOS /var, /tmp) pass
        assert_eq!(
            expected_uid(Some(4242), std::path::Path::new("/var/tmp/s.sock")).unwrap(),
            4242
        );
        let absent = format!("/tmp/yw13-op6-absent-{}/s.sock", std::process::id());
        assert_eq!(
            expected_uid(Some(4242), std::path::Path::new(&absent)).unwrap(),
            4242
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_replaced_program_still_names_its_path() {
        assert_eq!(
            strip_deleted(std::path::Path::new("/usr/bin/yewd-signer (deleted)")),
            std::path::PathBuf::from("/usr/bin/yewd-signer")
        );
    }
}
