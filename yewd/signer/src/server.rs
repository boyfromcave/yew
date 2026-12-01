// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's Unix-socket server (K-24 (a)): one JSON [`yewd_proto::Envelope`] per line in, one
//! [`yewd_proto::Response`] per line out. Requests are answered one at a time.
//!
//! **Who may connect, and what a connection may ask** (decision record Y-W13 §5.4, §5.6,
//! [`Access`]). The user of every connection's peer is read from the kernel (`SO_PEERCRED` on
//! Linux, `getpeereid` on macOS and the BSDs). The user alone does not make a connection the
//! façade's: the Yugen engine runs as the façade's user. The signer signs on **the façade's
//! channel** only:
//!
//! - a signer the façade started inherits one end of a socket pair (`-channelfd`): that
//!   connection is the channel, and no connection to the socket by its path ever is;
//! - a signer someone else started gives the channel to the connection that asks first after
//!   its start (`open_channel`), with a resume secret; a later connection is the channel only
//!   with that secret. The façade asks when it opens the wallet, before it has run an engine.
//!
//! A connection by path that is not the channel is, in the single-user default (the peer
//! must run as this process's own user; the socket is mode 0600 in the signer's mode-0700
//! directory), [`Role::Local`]: `hello`, `lock`, `unlock`, `encrypt`, the operator's commands
//! that prove themselves with the passphrase or change nothing a holder of this user's files
//! could not; nothing is signed and no key is answered. With `-allowuid`/`-adminuid` (an
//! isolated signer; the socket is then mode 0666, the allow-list is the gate, and the
//! socket's directory decides who can reach it) an `-adminuid` peer is the **operator** and
//! may ask anything; an `-allowuid` peer is [`Role::Waiting`] (`hello`, `lock`) until it holds
//! the channel, then the **façade**: every request that signs, reads public material or
//! locks, and, unless the signer runs with `-norpcpassphrase`, also the administrative ones
//! ([`administrative`]).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use yewd_proto::{refuse, Envelope, Request, Response};

use crate::sign::SignerCore;

/// The largest request line (a transaction with many PQ inputs is ~100 kB of hex; a block of
/// them is refused).
pub const MAX_LINE: usize = 8 << 20;

/// The UID of the process at the other end of `s`.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub fn peer_uid(s: &UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid writes two integers through valid pointers to locals.
    let r = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(uid)
}

/// The PID of the process at the other end of `s` (macOS `LOCAL_PEERPID`): the process that
/// bound the socket, for an accepted connection the one that connected.
#[cfg(target_os = "macos")]
pub fn peer_pid(s: &UnixStream) -> Option<i32> {
    use std::os::unix::io::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into the local `pid`.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    (r == 0 && pid > 0).then_some(pid)
}

/// The executable of process `pid`, when this user may read it.
#[cfg(target_os = "macos")]
pub fn pid_executable(pid: i32) -> Option<std::path::PathBuf> {
    let mut b = vec![0u8; 4 * libc::PATH_MAX as usize];
    // SAFETY: proc_pidpath writes at most `b.len()` bytes into `b`.
    let n = unsafe { libc::proc_pidpath(pid, b.as_mut_ptr().cast(), b.len() as u32) };
    if n <= 0 {
        return None;
    }
    b.truncate(n as usize);
    use std::os::unix::ffi::OsStringExt;
    Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(b)))
}

/// The PID of the process at the other end of `s` (`SO_PEERCRED`).
#[cfg(target_os = "linux")]
pub fn peer_pid(s: &UnixStream) -> Option<i32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into the local `cred`.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (r == 0 && cred.pid > 0).then_some(cred.pid)
}

/// The executable of process `pid` (`/proc/<pid>/exe`), when this user may read it.
#[cfg(target_os = "linux")]
pub fn pid_executable(pid: i32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// No peer PID is read on the other systems.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn peer_pid(_s: &UnixStream) -> Option<i32> {
    None
}

/// No executable is read on the other systems.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn pid_executable(_pid: i32) -> Option<std::path::PathBuf> {
    None
}

/// The UID of the process at the other end of `s`.
#[cfg(target_os = "linux")]
pub fn peer_uid(s: &UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into the local `cred`.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Closes this process to inspection by other processes of its own user, as far as the
/// platform lets a process do that for itself (decision record Y-W13 §5.6): on Linux it is
/// made non-dumpable (`PR_SET_DUMPABLE` 0: no `ptrace` attach by an unprivileged process, its
/// `/proc/<pid>` files owned by root, no core dump); on macOS `PT_DENY_ATTACH` refuses a
/// debugger's attach. Best effort: a failure is not an error, and neither stops root.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    // SAFETY: prctl with integer arguments only.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(target_os = "macos")]
    // SAFETY: ptrace(PT_DENY_ATTACH) takes no pointer it reads.
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

/// This process's effective UID.
pub fn my_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// The part a connection plays (decision record Y-W13 §5.4, §5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Every request.
    Operator,
    /// The wallet façade on its channel: no administrative request when the signer runs
    /// `-norpcpassphrase`.
    Facade,
    /// A connection by path of the signer's own user, single-user default, not the channel:
    /// `hello`, `lock`, `unlock`, `encrypt`.
    Local,
    /// A connection of an `-allowuid` user that does not hold the channel: `hello`, `lock`.
    Waiting,
}

/// The façade's channel of this signer run (decision record Y-W13 §5.6).
#[derive(Default)]
pub struct ChannelGate {
    /// The channel is an inherited descriptor (`-channelfd`): no socket connection gets it.
    inherited: std::sync::atomic::AtomicBool,
    /// The resume secret, once a connection opened the channel.
    resume: Mutex<Option<zeroize::Zeroizing<String>>>,
}

impl std::fmt::Debug for ChannelGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelGate(<redacted>)")
    }
}

/// Who may connect and what they may ask.
#[derive(Clone, Debug, Default)]
pub struct Access {
    /// `-allowuid`: users in the façade role.
    pub allow: Vec<u32>,
    /// `-adminuid`: users in the operator role.
    pub admin: Vec<u32>,
    /// `-norpcpassphrase`: the façade role makes no administrative request, so no passphrase
    /// and no key crosses the façade.
    pub no_rpc_passphrase: bool,
    /// The façade's channel (shared by every clone).
    pub gate: Arc<ChannelGate>,
}

/// A request that carries a passphrase, takes a key in or gives one out, or changes what the
/// signer will sign again: `encrypt`, `unlock`, the imports (`import_key`, `import_pq`,
/// `import_dump`, `yugen_adopt_seed`), the exports (`dump_key`, `dump`, `backup`,
/// `yugen_seed`), and the sign-once record's `acknowledge_restore` and `import_signed`.
pub fn administrative(r: &Request) -> bool {
    matches!(
        r,
        Request::Encrypt(_)
            | Request::Unlock(_)
            | Request::ImportKey(_)
            | Request::ImportPq(_)
            | Request::ImportDump(_)
            | Request::YugenAdoptSeed(_)
            | Request::DumpKey(_)
            | Request::Dump(_)
            | Request::Backup(_)
            | Request::YugenSeed(_)
            | Request::AcknowledgeRestore
            | Request::ImportSigned(_)
    )
}

const NOT_THE_CHANNEL: &str =
    "this connection is not the wallet's channel to its signer: the signer signs and answers keys on \
     the channel of the yewd it serves only (a connection by the socket's path takes `yewd-signer unlock|lock|encrypt`)";

impl Access {
    /// True when the signer admits listed users (not "its own user").
    pub fn isolated(&self) -> bool {
        !self.allow.is_empty() || !self.admin.is_empty()
    }

    /// The channel of this signer is the descriptor it inherited: `open_channel` is refused.
    pub fn set_inherited(&self) {
        self.gate
            .inherited
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The role of a connection by the socket's path from a peer running as user `peer`, when
    /// this process runs as `own`; `None`: the connection is refused.
    pub fn role_of(&self, peer: u32, own: u32) -> Option<Role> {
        if !self.isolated() {
            return (peer == own).then_some(Role::Local);
        }
        if self.admin.contains(&peer) {
            Some(Role::Operator)
        } else if self.allow.contains(&peer) {
            Some(Role::Waiting)
        } else {
            None
        }
    }

    /// The role of the connection that holds the channel.
    pub fn channel_role(&self) -> Role {
        if self.isolated() {
            Role::Facade
        } else {
            Role::Operator
        }
    }

    /// `open_channel` from a connection in `role`: its new role and the resume secret, or the
    /// refusal's reason. The first asker of this signer run gets the channel; afterwards only
    /// a connection that presents the secret does.
    pub fn open_channel(&self, role: Role, resume: Option<&str>) -> Result<(Role, String), String> {
        if role == Role::Operator && self.isolated() {
            return Err("the operator's connection asks everything already".into());
        }
        if self
            .gate
            .inherited
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(
                "this signer was started by its yewd and serves that yewd's inherited channel only"
                    .into(),
            );
        }
        let mut held = self.gate.resume.lock().unwrap_or_else(|e| e.into_inner());
        match (held.as_ref(), resume) {
            (None, _) => {
                let mut r = zeroize::Zeroizing::new([0u8; 32]);
                getrandom::getrandom(&mut r[..]).map_err(|e| e.to_string())?;
                let t = zeroize::Zeroizing::new(hex::encode(&r[..]));
                let out = t.to_string();
                *held = Some(t);
                Ok((self.channel_role(), out))
            }
            (Some(t), Some(given))
                if t.len() == given.len()
                    && t.bytes()
                        .zip(given.bytes())
                        .fold(0u8, |d, (x, y)| d | (x ^ y))
                        == 0 =>
            {
                Ok((self.channel_role(), t.to_string()))
            }
            _ => Err(
                "this signer's channel was opened by another connection since its start: \
                 restart the signer and the yewd it serves together"
                    .into(),
            ),
        }
    }

    /// Whether `role` may make request `r`; the refusal's reason otherwise.
    pub fn permits(&self, role: Role, r: &Request) -> Result<(), String> {
        match role {
            Role::Operator => Ok(()),
            Role::Facade if self.no_rpc_passphrase && administrative(r) => Err(
                "this signer takes passphrases, imports and exports from its operator only (-norpcpassphrase): \
                 unlock, lock or encrypt with `yewd-signer -socket=<socket> unlock|lock|encrypt`"
                    .into(),
            ),
            Role::Facade => Ok(()),
            Role::Local => match r {
                Request::Hello | Request::Lock | Request::Unlock(_) | Request::Encrypt(_) => Ok(()),
                // the operator's `yewd-signer adopt` of a single-user install: it proves
                // itself with the wallet passphrase, which the signer checks before it
                // stores anything (and a wallet without one takes no seed this way:
                // `serve_peer`)
                Request::YugenAdoptSeed(yewd_proto::YugenAdopt::Plain {
                    passphrase: Some(_),
                    ..
                }) => Ok(()),
                _ => Err(NOT_THE_CHANNEL.into()),
            },
            Role::Waiting => match r {
                Request::Hello | Request::Lock => Ok(()),
                _ => Err(NOT_THE_CHANNEL.into()),
            },
        }
    }
}

/// Bind the socket at `path` (a stale socket is replaced; any other file is an error) with
/// permission bits `mode` (0600: this user alone; 0666 for an isolated signer, whose
/// allow-list is the gate).
pub fn bind(path: &Path, mode: u32) -> Result<UnixListener, String> {
    use std::os::unix::fs::FileTypeExt;
    // bound first under a temporary name (below), which must fit `sun_path` too
    let tmp = yewd_proto::client::bind_temp_path(path, std::process::id());
    if tmp.as_os_str().len() > yewd_proto::client::MAX_SOCKET_PATH {
        return Err(format!(
            "{}: the socket path leaves no room for its temporary name (at most {} bytes)",
            tmp.display(),
            yewd_proto::client::MAX_SOCKET_PATH
        ));
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(format!("{} exists and is not a socket", path.display()));
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // a short socket directory outside the signer's own (yewd_proto::client::socket_path,
        // under /tmp or the system's private directory of this user) is this user's alone
        if dir.starts_with("/tmp") || dir == yewd_proto::client::fallback_dir(my_uid()) {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let m = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            if m.uid() != my_uid() {
                return Err(format!("{} belongs to another user", dir.display()));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
    }
    // bound under a temporary name, given its mode, then renamed into place: the socket never appears
    // at `path` with the default mode (a client, or a test, could otherwise meet it before the
    // chmod)
    let _ = std::fs::remove_file(&tmp);
    let l = UnixListener::bind(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(l)
}

/// Answer one connection by the socket's path until it closes: the peer's user is read from
/// the kernel and given its role, or refused.
pub fn serve_connection(core: &Mutex<SignerCore>, s: UnixStream, access: &Access) {
    match peer_uid(&s) {
        Ok(uid) => serve_peer(core, s, access, uid),
        Err(e) => eprintln!("yewd-signer: cannot check the peer: {e}"),
    }
}

/// [`serve_connection`] for a peer running as user `peer` (the tests state the user).
pub fn serve_peer(core: &Mutex<SignerCore>, s: UnixStream, access: &Access, peer: u32) {
    let Some(role) = access.role_of(peer, my_uid()) else {
        eprintln!("yewd-signer: refused a connection from user {peer}");
        return;
    };
    serve_as(core, s, access, role)
}

/// Answer the inherited channel (`-channelfd`): the connection of the yewd that started this
/// signer.
pub fn serve_channel(core: &Mutex<SignerCore>, s: UnixStream, access: &Access) {
    serve_as(core, s, access, access.channel_role())
}

fn serve_as(core: &Mutex<SignerCore>, s: UnixStream, access: &Access, mut role: Role) {
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut r = BufReader::new(s);
    let mut line = String::new();
    loop {
        line.clear();
        match std::io::Read::take(&mut r, MAX_LINE as u64 + 1).read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        // a request that carried a passphrase or a key (or one that did not parse, whatever it
        // held) has its line wiped once answered: the buffer is reused for the next request
        let mut secret = true;
        let resp = if line.len() > MAX_LINE {
            Response::refused(refuse::MALFORMED, "request too long")
        } else {
            match serde_json::from_str::<Envelope>(line.trim_end()) {
                Ok(env) => {
                    secret = carries_secret(&env.request);
                    if let Request::OpenChannel(o) = &env.request {
                        if env.version != yewd_proto::PROTO_VERSION {
                            core.lock().unwrap_or_else(|e| e.into_inner()).handle(&env)
                        } else {
                            match access.open_channel(role, o.resume.as_deref()) {
                                Ok((now, resume)) => {
                                    role = now;
                                    Response::Channel(yewd_proto::ChannelOpened {
                                        resume: yewd_proto::Secret::new(resume),
                                    })
                                }
                                Err(why) => Response::refused(yewd_proto::REFUSE_ROLE, why),
                            }
                        }
                    } else {
                        match access.permits(role, &env.request) {
                            Ok(()) => {
                                let c = core.lock().unwrap_or_else(|e| e.into_inner());
                                // a connection by the path proves itself with the
                                // passphrase or not at all
                                if role == Role::Local
                                    && matches!(env.request, Request::YugenAdoptSeed(_))
                                    && !c.keystore().encrypted()
                                {
                                    Response::refused(
                                        yewd_proto::REFUSE_ROLE,
                                        "a wallet that is not encrypted takes a Yugen seed over its own yewd only \
                                         (z_importwallet of a dump with its yugenseed line)",
                                    )
                                } else {
                                    c.handle(&env)
                                }
                            }
                            // the façade may confirm that a seed is the one already held
                            // (its migration's retry); it changes nothing
                            Err(why) => match &env.request {
                                Request::YugenAdoptSeed(a) if role == Role::Facade => {
                                    let c = core.lock().unwrap_or_else(|e| e.into_inner());
                                    match c.yugen_holds(a) {
                                        Some(held) => Response::YugenAdopted(held),
                                        None => Response::refused(yewd_proto::REFUSE_ROLE, why),
                                    }
                                }
                                _ => Response::refused(yewd_proto::REFUSE_ROLE, why),
                            },
                        }
                    }
                }
                Err(e) => {
                    // a request of another version may not parse as this one's: say so
                    let v: Option<u64> = serde_json::from_str::<serde_json::Value>(line.trim_end())
                        .ok()
                        .and_then(|v| v.get("version").and_then(|n| n.as_u64()));
                    match v {
                        Some(v) if v != yewd_proto::PROTO_VERSION as u64 => Response::refused(
                            refuse::BAD_VERSION,
                            format!(
                                "yewd-signer speaks protocol {}, the request is version {v}",
                                yewd_proto::PROTO_VERSION
                            ),
                        ),
                        _ => Response::refused(refuse::MALFORMED, format!("bad request: {e}")),
                    }
                }
            }
        };
        scrub(&mut line, secret);
        let mut out = serde_json::to_string(&resp).expect("serializable");
        out.push('\n');
        let sent = w.write_all(out.as_bytes());
        // an answer can hold a secret too (a dumped key, the viewing keys, the resume secret)
        scrub(
            &mut out,
            matches!(
                resp,
                Response::Dumped(_) | Response::YugenViewKeys(_) | Response::Channel(_)
            ),
        );
        if sent.is_err() {
            return;
        }
    }
}

/// A request that carries a passphrase or a private key.
pub fn carries_secret(r: &Request) -> bool {
    match r {
        Request::Encrypt(_)
        | Request::Unlock(_)
        | Request::ImportKey(_)
        | Request::ImportPq(_)
        | Request::YugenAdoptSeed(_)
        | Request::OpenChannel(_) => true,
        Request::DumpKey(x) => x.passphrase.is_some(),
        Request::Dump(x) => x.passphrase.is_some(),
        Request::Backup(x) => x.passphrase.is_some(),
        Request::YugenSeed(x) => x.passphrase.is_some(),
        _ => false,
    }
}

/// Wipes `s` (its whole allocation, spare capacity included) when `secret`, else only clears it.
pub fn scrub(s: &mut String, secret: bool) {
    if secret {
        zeroize::Zeroize::zeroize(s);
    } else {
        s.clear();
    }
}

/// Serve `core` on `path` until the process exits; `channel` is the inherited end of the
/// façade's socket pair (`-channelfd`), served as the channel. With `watch_stdin`, the server exits (and
/// removes the socket) when its standard input closes: the façade that started it is gone.
pub fn serve(
    core: SignerCore,
    path: PathBuf,
    watch_stdin: bool,
    access: Access,
    channel: Option<UnixStream>,
) -> Result<(), String> {
    let l = bind(&path, if access.isolated() { 0o666 } else { 0o600 })?;
    let access = Arc::new(access);
    let core = Arc::new(Mutex::new(core));
    if let Some(s) = channel {
        access.set_inherited();
        let (c, a) = (core.clone(), access.clone());
        std::thread::spawn(move || serve_channel(&c, s, &a));
    }
    if watch_stdin {
        let p = path.clone();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut sink);
            let _ = std::fs::remove_file(&p);
            std::process::exit(0);
        });
    }
    println!(
        "{}",
        serde_json::json!({"listening": path.display().to_string()})
    );
    let _ = std::io::stdout().flush();
    for s in l.incoming() {
        match s {
            Ok(s) => {
                let (c, a) = (core.clone(), access.clone());
                std::thread::spawn(move || serve_connection(&c, s, &a));
            }
            Err(e) => eprintln!("yewd-signer: accept: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The longest `<dir>/signer.sock` that `socket_path` keeps binds: its temporary name
    /// (`signer.tmp<pid>`) fits the platform's `sun_path` too (macOS: 104 bytes with the NUL).
    #[test]
    fn longest_kept_socket_path_binds() {
        let max = yewd_proto::client::MAX_SOCKET_PATH;
        let base = std::env::temp_dir().join(format!("yewd-sun-{}", std::process::id()));
        let fixed = base.join("signer.sock").as_os_str().len() + 1;
        assert!(fixed < max - 9, "temp dir too long for this test");
        let dir = base.join("p".repeat(max - 9 - fixed));
        std::fs::create_dir_all(&dir).unwrap();
        let path = yewd_proto::client::socket_path(&dir, my_uid());
        assert_eq!(path, dir.join("signer.sock"));
        assert_eq!(path.as_os_str().len(), max - 9);
        let l = bind(&path, 0o600).expect("the kept path binds under its temporary name");
        assert!(std::fs::symlink_metadata(&path).is_ok());
        drop(l);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The reused request line is wiped after a request that carried a passphrase.
    #[test]
    fn a_passphrase_line_is_wiped_from_the_reused_buffer() {
        let unlock =
            r#"{"version":0,"op":"unlock","body":{"passphrase":"correct horse","timeout":5}}"#;
        let env: Envelope = serde_json::from_str(&unlock.replace(
            "\"version\":0",
            &format!("\"version\":{}", yewd_proto::PROTO_VERSION),
        ))
        .unwrap();
        assert!(carries_secret(&env.request));
        assert!(!carries_secret(&Request::Hello));
        let mut line = String::with_capacity(256);
        line.push_str(unlock);
        let (p, n) = (line.as_ptr(), line.len());
        scrub(&mut line, true);
        assert!(line.is_empty() && line.as_ptr() == p);
        // SAFETY: the same allocation, its first `n` bytes written above and zeroed by scrub
        let raw = unsafe { std::slice::from_raw_parts(p, n) };
        assert!(
            raw.iter().all(|b| *b == 0),
            "the passphrase stayed in the buffer"
        );
    }

    #[test]
    fn a_path_without_room_for_the_temporary_name_is_refused_clearly() {
        let max = yewd_proto::client::MAX_SOCKET_PATH;
        let p = PathBuf::from(format!("/{}/signer.sock", "q".repeat(max - 12)));
        let e = bind(&p, 0o600).err().unwrap();
        assert!(e.contains("no room for its temporary name"), "{e}");
    }

    /// The role of a connection by the socket's path follows the peer's user, and is never
    /// the signing role by the user alone: without lists this process's own user is `Local`
    /// and nobody else connects; with lists only the listed users connect, an `-allowuid` user
    /// as `Waiting` (this process's own user is not special).
    #[test]
    fn a_peers_role_follows_its_user() {
        let (own, facade, operator, other) = (501, 601, 602, 603);
        let single = Access::default();
        assert!(!single.isolated());
        assert_eq!(single.role_of(own, own), Some(Role::Local));
        for uid in [facade, operator, other, 0] {
            assert_eq!(single.role_of(uid, own), None, "{uid}");
        }
        let isolated = Access {
            allow: vec![facade],
            admin: vec![operator],
            ..Access::default()
        };
        assert!(isolated.isolated());
        assert_eq!(isolated.role_of(facade, own), Some(Role::Waiting));
        assert_eq!(isolated.role_of(operator, own), Some(Role::Operator));
        for uid in [own, other, 0] {
            assert_eq!(isolated.role_of(uid, own), None, "{uid}");
        }
        // an allow-list alone: nobody is the operator over the socket
        let only = Access {
            allow: vec![facade],
            ..Access::default()
        };
        assert_eq!(only.role_of(facade, own), Some(Role::Waiting));
        assert_eq!(only.role_of(own, own), None);
    }

    /// Decision record Y-W13 §5.6: the channel goes to the first connection that asks in a
    /// signer run, later only to one that presents its resume secret; never when the signer
    /// inherited its channel; and a connection that is not the channel is refused everything
    /// that signs, answers a key or changes custody.
    #[test]
    fn the_channel_is_the_first_askers_and_resumes_by_its_secret_only() {
        use yewd_proto::{Secret, UnlockRequest, YugenAdopt, YugenSeedExport};
        let signing = [
            Request::YugenViewKeys,
            Request::YugenAddressKeys(vec![]),
            Request::ListSigned,
            Request::AcknowledgeRestore,
            Request::YugenSeed(YugenSeedExport { passphrase: None }),
            Request::YugenAdoptSeed(YugenAdopt::Plain {
                seed: Secret::new("00".repeat(32)),
                passphrase: None,
            }),
            Request::Public(Default::default()),
        ];
        let unlock = Request::Unlock(UnlockRequest {
            passphrase: Secret::new("p".into()),
            timeout: 1,
        });
        for (acc, start, held) in [
            (Access::default(), Role::Local, Role::Operator),
            (
                Access {
                    allow: vec![601],
                    admin: vec![602],
                    ..Access::default()
                },
                Role::Waiting,
                Role::Facade,
            ),
        ] {
            for r in &signing {
                let e = acc.permits(start, r).unwrap_err();
                assert!(e.contains("not the wallet's channel"), "{r:?}: {e}");
            }
            assert!(acc.permits(start, &Request::Hello).is_ok());
            assert!(acc.permits(start, &Request::Lock).is_ok());
            assert_eq!(acc.permits(start, &unlock).is_ok(), start == Role::Local);
            // the first asker holds the channel
            let (role, secret) = acc.open_channel(start, None).unwrap();
            assert_eq!(role, held);
            assert_eq!(secret.len(), 64);
            for r in &signing {
                assert!(acc.permits(role, r).is_ok(), "{r:?}");
            }
            // a second asker (the engine, as the same user) does not, with no or a wrong secret
            for wrong in [None, Some("00".repeat(32)), Some(String::new())] {
                let e = acc.open_channel(start, wrong.as_deref()).unwrap_err();
                assert!(e.contains("another connection"), "{e}");
            }
            // the holder's reconnection does, and the secret stays the same
            assert_eq!(
                acc.open_channel(start, Some(&secret)).unwrap(),
                (held, secret.clone())
            );
            // a clone shares the gate (one per signer run)
            assert!(acc.clone().open_channel(start, None).is_err());
        }
        // a signer its yewd started: the channel is the inherited descriptor, never a connection
        let child = Access::default();
        child.set_inherited();
        assert!(child
            .open_channel(Role::Local, None)
            .unwrap_err()
            .contains("inherited"));
        assert_eq!(child.channel_role(), Role::Operator);
    }

    /// `-norpcpassphrase`: the façade role makes no request that carries a passphrase, takes a
    /// key in or gives one out; everything else, and the operator, are unaffected.
    #[test]
    fn the_facade_role_makes_no_administrative_request_under_norpcpassphrase() {
        use yewd_proto::{Secret, UnlockRequest, YugenSeedExport};
        let unlock = Request::Unlock(UnlockRequest {
            passphrase: Secret::new("p".into()),
            timeout: 1,
        });
        let export = Request::YugenSeed(YugenSeedExport { passphrase: None });
        let free = [Request::Hello, Request::Lock, Request::YugenViewKeys];
        assert!(administrative(&unlock) && administrative(&export));
        assert!(free.iter().all(|r| !administrative(r)));
        let strict = Access {
            allow: vec![601],
            admin: vec![602],
            no_rpc_passphrase: true,
            ..Access::default()
        };
        // the sign-once record is the operator's too (it decides what is signed again)
        assert!(administrative(&Request::AcknowledgeRestore));
        assert!(administrative(&Request::ImportSigned(vec![])));
        for r in [&unlock, &export, &Request::AcknowledgeRestore] {
            assert!(strict
                .permits(Role::Facade, r)
                .unwrap_err()
                .contains("yewd-signer"));
            assert!(strict.permits(Role::Operator, r).is_ok());
        }
        for r in &free {
            assert!(strict.permits(Role::Facade, r).is_ok());
        }
        // without the flag the façade role keeps ycashd's RPC forms
        let compat = Access {
            no_rpc_passphrase: false,
            ..strict
        };
        assert!(compat.permits(Role::Facade, &unlock).is_ok());
    }
}
