// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The façade's end of the signer socket: one connection, reopened once when it broke (a signer
//! restart), one request at a time.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use crate::{Envelope, Request, Response};

/// The longest socket path `sockaddr_un` takes everywhere (macOS: 104 bytes with the NUL).
pub const MAX_SOCKET_PATH: usize = 100;

/// The temporary name the signer binds `path` under before it renames the socket into place
/// (`signer.sock` → `signer.tmp<pid>`): longer than `path` by up to 9 bytes (a 10-digit PID).
pub fn bind_temp_path(path: &std::path::Path, pid: u32) -> PathBuf {
    path.with_extension(format!("tmp{pid}"))
}

/// The signer socket for the signer directory `dir`: `<dir>/signer.sock`, or, when that path is
/// too long for a Unix socket address, `<fallback_dir(uid)>/<hash of dir>.sock` (a directory of
/// this user's alone, mode 0700; the signer's peer-UID check applies either way). Both ends
/// compute it the same way. "Too long" counts the temporary name the signer binds first
/// ([`bind_temp_path`] at the longest PID), so a path kept here is always bindable.
pub fn socket_path(dir: &std::path::Path, uid: u32) -> PathBuf {
    let p = dir.join("signer.sock");
    if fits(&p) {
        return p;
    }
    let h = yew_core::keys::sha256(dir.as_os_str().as_encoded_bytes());
    let name = format!("{}.sock", hex::encode(&h[..8]));
    let p = fallback_dir(uid).join(&name);
    if fits(&p) {
        return p;
    }
    PathBuf::from(format!("/tmp/yewd-{uid}")).join(name)
}

fn fits(p: &std::path::Path) -> bool {
    bind_temp_path(p, u32::MAX).as_os_str().len() <= MAX_SOCKET_PATH
}

/// The directory of a socket whose path in the signer's directory is too long (third review
/// round, item 3: out of the world-writable `/tmp` where the system gives the user a private
/// one): on macOS `<the user's DARWIN_USER_TEMP_DIR>/yewd-signer`, on Linux
/// `/run/user/<uid>/yewd-signer` when that runtime directory is the user's with mode 0700, else
/// `/tmp/yewd-<uid>`. The signer creates it 0700 and refuses it when it is another user's.
pub fn fallback_dir(uid: u32) -> PathBuf {
    if let Some(d) = private_runtime_dir(uid) {
        return d.join("yewd-signer");
    }
    PathBuf::from(format!("/tmp/yewd-{uid}"))
}

#[cfg(target_os = "macos")]
fn private_runtime_dir(uid: u32) -> Option<PathBuf> {
    // SAFETY: geteuid has no preconditions.
    if uid != unsafe { libc::geteuid() } {
        return None;
    }
    let mut b = vec![0u8; 1024];
    // SAFETY: confstr writes at most `b.len()` bytes, NUL-terminated, into `b`.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            b.as_mut_ptr().cast(),
            b.len(),
        )
    };
    if n == 0 || n > b.len() {
        return None;
    }
    b.truncate(n - 1);
    let d = PathBuf::from(String::from_utf8(b).ok()?);
    private_of(&d, uid).then_some(d)
}

#[cfg(target_os = "linux")]
fn private_runtime_dir(uid: u32) -> Option<PathBuf> {
    let d = PathBuf::from(format!("/run/user/{uid}"));
    private_of(&d, uid).then_some(d)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn private_runtime_dir(_uid: u32) -> Option<PathBuf> {
    None
}

/// `d` is an absolute directory of user `uid` that nobody else may enter.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn private_of(d: &std::path::Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    d.is_absolute()
        && std::fs::metadata(d)
            .map(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
            .unwrap_or(false)
}

/// How a [`SocketClient`] stands towards the signer (decision record Y-W13 §5.6).
enum Mode {
    /// A plain connection by path. It never asks for the channel.
    Plain,
    /// The operator's commands: one connection, checked before it is used, never reopened (a
    /// reconnection would reach whatever serves the path then).
    Once,
    /// The façade's connection by path to a signer someone else started: every (re)connection
    /// opens the channel first, with the resume secret of the earlier one.
    Channel,
    /// The façade's end of the socket pair its own signer inherited: the channel itself. It
    /// cannot be reopened.
    Inherited,
}

pub struct SocketClient {
    pub path: PathBuf,
    conn: Mutex<Option<BufReader<UnixStream>>>,
    mode: Mode,
    /// The channel's resume secret: in this process's memory only.
    resume: Mutex<Option<crate::Secret>>,
}

impl SocketClient {
    /// A plain client of the socket at `path` (the operator's commands).
    pub fn new(path: PathBuf) -> SocketClient {
        SocketClient {
            path,
            conn: Mutex::new(None),
            mode: Mode::Plain,
            resume: Mutex::new(None),
        }
    }

    /// A plain client over a connection already made (and checked: the operator's commands
    /// authenticate the process at `path` before they send anything, `yewd-signer`'s
    /// `operator::connect_authenticated`). It is not reopened: a lost connection is an error.
    pub fn connected(s: UnixStream, path: PathBuf) -> SocketClient {
        SocketClient {
            path,
            conn: Mutex::new(Some(BufReader::new(s))),
            mode: Mode::Once,
            resume: Mutex::new(None),
        }
    }

    /// The façade's client of a signer someone else started: it opens the channel.
    pub fn channel(path: PathBuf) -> SocketClient {
        SocketClient {
            mode: Mode::Channel,
            ..SocketClient::new(path)
        }
    }

    /// The façade's end `s` of the socket pair its own signer inherited; `path` is for messages.
    /// No read timeout (third review round, item 4): the signer is this process's child, so
    /// a request that takes long is waited for (it would otherwise lose a channel that cannot
    /// be reopened), and one whose signer ended ends at once with the end of the stream; the
    /// façade then starts the signer again ([`SocketClient::lost`]).
    pub fn inherited(s: UnixStream, path: PathBuf) -> SocketClient {
        s.set_read_timeout(None).ok();
        SocketClient {
            path,
            conn: Mutex::new(Some(BufReader::new(s))),
            mode: Mode::Inherited,
            resume: Mutex::new(None),
        }
    }

    /// The inherited channel is gone (its signer ended, or the stream broke): no request on
    /// this client can be answered any more.
    pub fn lost(&self) -> bool {
        matches!(self.mode, Mode::Inherited)
            && self
                .conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
    }

    fn connect(&self) -> Result<BufReader<UnixStream>, String> {
        if matches!(self.mode, Mode::Inherited) {
            return Err("the signer this yewd started closed its channel: restart yewd".into());
        }
        if matches!(self.mode, Mode::Once) {
            return Err(format!(
                "the connection to the signer at {} was lost",
                self.path.display()
            ));
        }
        let s = UnixStream::connect(&self.path).map_err(|e| {
            format!(
                "the signer at {} is not reachable: {e}",
                self.path.display()
            )
        })?;
        // an SLH-DSA owner spend takes a fraction of a second; a stuck signer is an error
        s.set_read_timeout(Some(Duration::from_secs(120))).ok();
        let mut c = BufReader::new(s);
        if matches!(self.mode, Mode::Channel) {
            let mut held = self.resume.lock().unwrap_or_else(|e| e.into_inner());
            let mut line = zeroize::Zeroizing::new(
                serde_json::to_string(&Envelope::new(Request::OpenChannel(crate::OpenChannel {
                    resume: held.clone(),
                })))
                .map_err(|e| e.to_string())?,
            );
            line.push('\n');
            let out = zeroize::Zeroizing::new(
                Self::once(&mut c, &line)
                    .map_err(|e| format!("the signer at {}: {e}", self.path.display()))?,
            );
            match serde_json::from_str(out.trim_end()) {
                Ok(Response::Channel(o)) => *held = Some(o.resume),
                Ok(Response::Refused(r)) => {
                    return Err(format!(
                        "the signer at {} did not give this yewd its channel ({}): {}",
                        self.path.display(),
                        r.code,
                        r.reason
                    ))
                }
                _ => {
                    return Err(format!(
                        "the signer at {}: unexpected answer to open_channel",
                        self.path.display()
                    ))
                }
            }
        }
        Ok(c)
    }

    fn once(c: &mut BufReader<UnixStream>, line: &str) -> std::io::Result<String> {
        c.get_mut().write_all(line.as_bytes())?;
        let mut out = String::new();
        if c.read_line(&mut out)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the signer closed the connection",
            ));
        }
        Ok(out)
    }

    /// Send one request and read its answer. The request line (it can hold a passphrase or a
    /// key) and the answer's text (a dumped key, the viewing keys) are wiped when done.
    pub fn call(&self, request: Request) -> Result<Response, String> {
        let mut line = zeroize::Zeroizing::new(
            serde_json::to_string(&Envelope::new(request)).map_err(|e| e.to_string())?,
        );
        line.push('\n');
        let mut slot = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..2 {
            if slot.is_none() {
                *slot = Some(self.connect()?);
            }
            let c = slot.as_mut().expect("connected");
            match Self::once(c, &line) {
                Ok(out) => {
                    let out = zeroize::Zeroizing::new(out);
                    return serde_json::from_str(out.trim_end())
                        .map_err(|e| format!("the signer's answer does not parse: {e}"));
                }
                Err(e) => {
                    *slot = None;
                    if attempt == 1 {
                        return Err(format!("the signer at {}: {e}", self.path.display()));
                    }
                }
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory whose `signer.sock` path is `n` bytes long.
    fn dir_for(n: usize) -> PathBuf {
        let tail = "/signer.sock".len();
        let base = "/d/";
        PathBuf::from(format!("{base}{}", "x".repeat(n - tail - base.len())))
    }

    #[test]
    fn kept_path_leaves_room_for_the_temporary_name() {
        // signer.sock -> signer.tmp4294967295: 9 bytes longer
        let worst = MAX_SOCKET_PATH - 9;
        let at = socket_path(&dir_for(worst), 501);
        assert_eq!(at, dir_for(worst).join("signer.sock"));
        assert_eq!(
            bind_temp_path(&at, u32::MAX).as_os_str().len(),
            MAX_SOCKET_PATH
        );
        // one byte more and the temporary name would not fit: the fallback directory
        let over = socket_path(&dir_for(worst + 1), 501);
        assert!(
            over.starts_with(fallback_dir(501)) || over.starts_with("/tmp/yewd-501"),
            "{}",
            over.display()
        );
        assert!(bind_temp_path(&over, u32::MAX).as_os_str().len() <= MAX_SOCKET_PATH);
        // the old boundary (signer.sock itself at 100 bytes) is no longer kept
        assert_ne!(
            socket_path(&dir_for(MAX_SOCKET_PATH), 501),
            dir_for(MAX_SOCKET_PATH).join("signer.sock")
        );
    }

    /// Third review round, item 4: the inherited channel has no read timeout, so a slow
    /// request does not lose it; a channel whose other end is gone is reported lost.
    #[test]
    fn the_inherited_channel_waits_and_reports_its_loss() {
        let (a, b) = UnixStream::pair().unwrap();
        let c = SocketClient::inherited(a, PathBuf::from("pair"));
        {
            let slot = c.conn.lock().unwrap();
            assert_eq!(
                slot.as_ref().unwrap().get_ref().read_timeout().unwrap(),
                None
            );
        }
        assert!(!c.lost());
        drop(b);
        assert!(c.call(crate::Request::Hello).is_err());
        assert!(c.lost());
    }

    /// Third review round, item 3: this user's fallback is a private directory of the system's
    /// where there is one, not the world-writable `/tmp`.
    #[test]
    fn the_fallback_directory_is_private_where_the_system_has_one() {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let d = fallback_dir(me);
        if cfg!(target_os = "macos") {
            assert!(!d.starts_with("/tmp"), "{}", d.display());
            assert!(d.ends_with("yewd-signer"));
        }
        // another user's private directory is never ours
        assert_eq!(
            fallback_dir(me + 1),
            PathBuf::from(format!("/tmp/yewd-{}", me + 1))
        );
    }
}
