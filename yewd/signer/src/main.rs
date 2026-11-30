// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `yewd-signer`: the separate process that holds the seed (workspace plan §3b, K-24).
//!
//! Commands:
//!
//! ```text
//! yewd-signer -datadir=<dir> [-regtest|-testnet] init [-mnemonic=- | -mnemonicfile=<file> | -mnemonic="<words>"] [-birthday=<h>]
//! yewd-signer -datadir=<dir> [-regtest|-testnet] public [-pq=<scheme>:<from>:<count>]...
//! yewd-signer -datadir=<dir> [-regtest|-testnet] serve [-socket=<path>] [-watchstdin] [-channelfd=<n>]
//!             [-allowuid=<uid>]... [-adminuid=<uid>]... [-norpcpassphrase] [-exchangedir=<dir>]
//! yewd-signer -datadir=<dir> [-regtest|-testnet] restore -from=<backup> [-salvage]
//! yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] unlock [-timeout=<seconds>]
//! yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] lock
//! yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] encrypt [-pq=<scheme>:<from>:<count>]...
//! yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] adopt [-from=<legacy-seed.sealed | wallet.json | hex file>]
//! yewd-signer -version
//! ```
//!
//! `serve` with `-allowuid`/`-adminuid` admits those users only, each in its role, instead of
//! "this process's own user" (decision record Y-W13 §5.4, `server.rs`); `-norpcpassphrase`
//! then keeps every passphrase, import and export to the operator role, and `-exchangedir`
//! names the one directory `dump`, `backup` and `import_dump` read and write in (without it
//! an isolated signer refuses the three). `unlock`, `lock` and `encrypt` are the operator's
//! commands: clients of a running signer's socket that read the passphrase from the terminal
//! (echo off) or from standard input, so it passes through no other process (`operator.rs`).
//! They expect the signer to run as this user unless `-signeruid=<uid>` names its user (an
//! isolated signer: `-signeruid=$(id -u yewd-signer)`); the user is never inferred from the
//! owner of `-datadir` or of the socket's directory, and with `-signeruid` a symbolic link on
//! the socket's path is refused unless it sits in a root-owned directory no other user can
//! write.
//!
//! `init` takes the recovery phrase from standard input (`-mnemonic=-`, one line), from a file
//! (`-mnemonicfile`), or from the command line (`-mnemonic="<words>"`: any process of the user
//! reads it there until the signer erases it from its arguments, a moment after its start,
//! and the signer says so; kept for tests and scripts).
//!
//! `init` prints `{"created": bool, "birthday": n}`; `public` prints the
//! [`yewd_proto::PublicBundle`] JSON; `serve` (S2) answers the protocol of `yewd-proto` on the Unix
//! socket (`<dir>/signer.sock` by default), prints `{"listening": "<path>"}` once it accepts, and with
//! `-watchstdin` exits when its standard input closes (the façade that started it is gone).
//! Errors go to stderr with exit status 1.

use std::path::PathBuf;

use yew_core::params::Network;
use yewd_proto::PublicRequest;
use yewd_signer::{init, Keystore};

fn usage() -> ! {
    eprintln!(
        "usage: yewd-signer -datadir=<dir> [-regtest|-testnet] init [-mnemonic=- | -mnemonicfile=<file> | -mnemonic=\"<words>\"] [-birthday=<h>]\n       \
         yewd-signer -datadir=<dir> [-regtest|-testnet] public [-pq=<scheme>:<from>:<count>]...\n       \
         yewd-signer -datadir=<dir> [-regtest|-testnet] serve [-socket=<path>] [-watchstdin]\n                   \
         [-allowuid=<uid>]... [-adminuid=<uid>]... [-norpcpassphrase] [-exchangedir=<dir>]\n       \
         yewd-signer -datadir=<dir> [-regtest|-testnet] restore -from=<backup> [-salvage]\n       \
         yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] unlock [-timeout=<seconds>] | lock | encrypt [-pq=...]\n       \
         yewd-signer (-datadir=<dir> | -socket=<path>) [-signeruid=<uid>] adopt [-from=<file>]\n       \
         yewd-signer -version\n\n\
         unlock, lock, encrypt and adopt expect the signer to run as this user; for a signer\n\
         installed as its own user give -signeruid=<uid> (e.g. -signeruid=$(id -u yewd-signer))"
    );
    std::process::exit(2)
}

fn fail(m: impl std::fmt::Display) -> ! {
    eprintln!("{m}");
    std::process::exit(1)
}

fn main() {
    // before anything else, and for every command: this process is about to hold a seed, a
    // passphrase or a key (serve, init, restore, the operator's prompts), and closes itself
    // to inspection by its own user first (second review round, lower item)
    yewd_signer::server::harden_process();
    let mut datadir: Option<PathBuf> = None;
    let mut network = Network::Mainnet;
    let mut command: Option<String> = None;
    let mut mnemonic: Option<String> = None;
    // `-mnemonic=-`: the phrase is one line of standard input
    let mut mnemonic_stdin = false;
    // `-mnemonic=<words>`: on the command line, erased from it below
    let mut mnemonic_argv = false;
    let mut birthday = 0u64;
    let mut req = PublicRequest::default();
    let mut socket: Option<PathBuf> = None;
    let mut watch_stdin = false;
    let mut from: Option<PathBuf> = None;
    let mut salvage = false;
    let mut access = yewd_signer::server::Access::default();
    let mut exchange: Option<PathBuf> = None;
    let mut timeout: Option<i64> = None;
    let mut channel_fd: Option<i32> = None;
    let mut signer_uid: Option<u32> = None;
    for arg in std::env::args().skip(1) {
        let body = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .map(str::to_string);
        let Some(body) = body else {
            if command.is_some() {
                usage();
            }
            command = Some(arg);
            continue;
        };
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => (body.clone(), String::new()),
        };
        match name.as_str() {
            "datadir" => datadir = Some(PathBuf::from(value)),
            "regtest" => network = Network::Regtest,
            "testnet" => network = Network::Testnet,
            "mnemonic" if value == "-" => mnemonic_stdin = true,
            "mnemonic" => {
                mnemonic = Some(value);
                mnemonic_argv = true;
            }
            // ycashd's -mnemonicfile: the phrase read here, never on the façade's command line
            "mnemonicfile" => {
                match yewd_signer::read_recovery_phrase_file(&PathBuf::from(&value)) {
                    Ok(p) => mnemonic = Some(p),
                    Err(e) => fail(format!("-mnemonicfile: {e}")),
                }
            }
            "socket" => socket = Some(PathBuf::from(value)),
            "watchstdin" => watch_stdin = true,
            "channelfd" => channel_fd = Some(value.parse().unwrap_or_else(|_| usage())),
            "from" => from = Some(PathBuf::from(value)),
            "salvage" => salvage = true,
            "allowuid" => access.allow.push(value.parse().unwrap_or_else(|_| usage())),
            "adminuid" => access.admin.push(value.parse().unwrap_or_else(|_| usage())),
            "norpcpassphrase" => access.no_rpc_passphrase = true,
            "exchangedir" => exchange = Some(PathBuf::from(value)),
            "timeout" => timeout = Some(value.parse().unwrap_or_else(|_| usage())),
            "signeruid" => signer_uid = Some(value.parse().unwrap_or_else(|_| usage())),
            "birthday" => birthday = value.parse().unwrap_or_else(|_| usage()),
            "pq" => {
                let parts: Vec<&str> = value.split(':').collect();
                let [s, f, c] = parts.as_slice() else { usage() };
                let (Ok(s), Ok(f), Ok(c)) = (s.parse(), f.parse(), c.parse()) else {
                    usage()
                };
                req.pq.push((s, f, c));
            }
            "version" => {
                println!(
                    "yewd-signer {} (protocol {}, yew-core {})",
                    env!("CARGO_PKG_VERSION"),
                    yewd_proto::PROTO_VERSION,
                    yew_core::VERSION
                );
                return;
            }
            "help" | "?" => usage(),
            _ => fail(format!("yewd-signer: unknown option -{name}")),
        }
    }
    // a phrase on the command line (decision record Y-W13 §5.9, M2): erased from the argument
    // area other processes read, now that it is parsed, and said loudly
    if mnemonic_argv {
        let scrubbed = yewd_proto::argv::scrub(&["mnemonic"]).is_some();
        eprintln!(
            "yewd-signer: WARNING: -mnemonic given on the command line: until yewd-signer {}, any \
             process of this user (the Yugen engine among them) could read the phrase. Give it \
             on standard input (-mnemonic=-) or in a file (-mnemonicfile=<file>)",
            if scrubbed {
                "erased it from its arguments a moment after it started"
            } else {
                "exits (this system does not let it erase its arguments)"
            }
        );
    }
    if mnemonic_stdin {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() || line.trim().is_empty() {
            fail("-mnemonic=-: no recovery phrase on standard input");
        }
        mnemonic = Some(line.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    // the operator's commands: clients of a running signer, by its socket or its directory
    if let Some(c @ ("unlock" | "lock" | "encrypt" | "adopt")) = command.as_deref() {
        // the signer's user: -signeruid, else this user; never inferred from the path (sixth
        // review round, 6: a symbolic link or another user's directory would name that user)
        let path = socket.or_else(|| {
            datadir.as_ref().map(|d| {
                let u = signer_uid.unwrap_or_else(yewd_signer::server::my_uid);
                yewd_proto::client::socket_path(d, u)
            })
        });
        let Some(path) = path else { usage() };
        let uid =
            yewd_signer::operator::expected_uid(signer_uid, &path).unwrap_or_else(|e| fail(e));
        let done = if c == "adopt" {
            yewd_signer::operator::adopt(path, uid, from)
        } else {
            yewd_signer::operator::run(c, path, uid, timeout, req.pq)
        };
        match done {
            Ok(line) => println!("{line}"),
            Err(e) if signer_uid.is_none() && e.contains("this may not be the signer") => fail(format!(
                "{e}\n(the signer is expected to run as this user; a signer installed as its own user is named with -signeruid=<uid>, e.g. -signeruid=$(id -u yewd-signer))"
            )),
            Err(e) => fail(e),
        }
        return;
    }
    let Some(dir) = datadir else { usage() };
    match command.as_deref() {
        Some("init") => match init(&dir, network, mnemonic.as_deref(), birthday) {
            Ok(created) => {
                let ks = Keystore::load(&dir, network).unwrap_or_else(|e| fail(e));
                println!(
                    "{}",
                    serde_json::json!({"created": created, "birthday": ks.birthday()})
                );
            }
            Err(e) => fail(e),
        },
        Some("public") => {
            let ks = Keystore::load(&dir, network).unwrap_or_else(|e| fail(e));
            match ks.public(&req) {
                Ok(b) => println!("{}", serde_json::to_string(&b).expect("serializable")),
                Err(e) => fail(e),
            }
        }
        Some("serve") => {
            let ks = Keystore::load(&dir, network).unwrap_or_else(|e| fail(e));
            let mut core =
                yewd_signer::sign::SignerCore::open(ks, &dir).unwrap_or_else(|e| fail(e));
            if let Some(u) = access.admin.iter().find(|u| access.allow.contains(u)) {
                fail(format!("yewd-signer: user {u} is named by both -allowuid and -adminuid: the façade's user (which the Yugen engine runs as) must not be the operator"));
            }
            if access.no_rpc_passphrase && access.allow.is_empty() {
                fail("yewd-signer: -norpcpassphrase needs -allowuid=<the façade's uid>: without roles every peer is the operator");
            }
            // an isolated signer reads and writes request-named files in one directory only
            core.exchange = match exchange {
                Some(d) => match d.canonicalize() {
                    Ok(d) if d.is_dir() => yewd_signer::sign::Exchange::Dir(d),
                    _ => fail(format!(
                        "yewd-signer: -exchangedir={}: not a directory",
                        d.display()
                    )),
                },
                None if access.isolated() => yewd_signer::sign::Exchange::Refused,
                None => yewd_signer::sign::Exchange::Anywhere,
            };
            let path = socket.unwrap_or_else(|| {
                yewd_proto::client::socket_path(&dir, yewd_signer::server::my_uid())
            });
            // the yewd that started this signer left its channel on an inherited descriptor
            let channel = channel_fd.map(|fd| {
                use std::os::fd::FromRawFd;
                if access.isolated() {
                    fail("yewd-signer: -channelfd is for a signer its yewd starts; with -allowuid/-adminuid the façade opens its channel on the socket");
                }
                // SAFETY: fcntl only reads the descriptor's flags.
                if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    fail(format!("yewd-signer: -channelfd={fd}: not an open descriptor"));
                }
                // SAFETY: the descriptor was inherited for this purpose and is used nowhere else.
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    std::os::unix::net::UnixStream::from_raw_fd(fd)
                }
            });
            yewd_signer::server::harden_process();
            if let Err(e) = yewd_signer::server::serve(core, path, watch_stdin, access, channel) {
                fail(e)
            }
        }
        Some("restore") => {
            // a backupwallet file: the signer's files written back, the façade's state printed
            let Some(from) = from else { usage() };
            match yewd_signer::walletio::restore(&dir, &from, salvage) {
                Ok(facade) => println!("{facade}"),
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}
