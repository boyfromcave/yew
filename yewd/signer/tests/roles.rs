// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.4 and §5.5: the signer's socket admits users by role, an isolated
//! signer exchanges files in one directory only, and the operator's commands reach the signer
//! without the façade. The peer's user is stated to `serve_peer` (the kernel's answer is
//! `serve_connection`'s); the last test runs the real binary, where every peer is this user.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use yew_core::params::Network;
use yewd_proto::{
    refuse, BackupRequest, DumpLine, DumpRequest, Envelope, ImportDumpRequest, Request, Response,
    Secret, UnlockRequest, REFUSE_ROLE,
};
use yewd_signer::server::{my_uid, serve_peer, Access};
use yewd_signer::sign::{Exchange, SignerCore};
use yewd_signer::Keystore;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const FACADE: u32 = 40_001;
const OPERATOR: u32 = 40_002;
const STRANGER: u32 = 40_003;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yw13r-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn core(d: &Path) -> SignerCore {
    SignerCore::open(Keystore::from_mnemonic(Network::Regtest, PHRASE), d).unwrap()
}

/// One connection of a peer running as user `peer`: the answers to `requests`, in order;
/// `None` when the signer closed the connection without answering.
fn talk(
    core: &Arc<Mutex<SignerCore>>,
    access: &Access,
    peer: u32,
    requests: &[Request],
) -> Vec<Option<Response>> {
    let (a, b) = UnixStream::pair().unwrap();
    let (c, acc) = (core.clone(), access.clone());
    let server = std::thread::spawn(move || serve_peer(&c, b, &acc, peer));
    let mut w = a.try_clone().unwrap();
    let mut r = BufReader::new(a);
    let mut out = Vec::new();
    for q in requests {
        let line = serde_json::to_string(&Envelope::new(q.clone())).unwrap() + "\n";
        let mut ans = String::new();
        let got = w.write_all(line.as_bytes()).is_ok() && r.read_line(&mut ans).unwrap_or(0) > 0;
        out.push(got.then(|| serde_json::from_str(ans.trim_end()).unwrap()));
    }
    drop((w, r));
    server.join().unwrap();
    out
}

fn code(r: &Option<Response>) -> String {
    match r {
        Some(Response::Refused(f)) => f.code.clone(),
        Some(_) => "answered".into(),
        None => "closed".into(),
    }
}

fn unlock() -> Request {
    Request::Unlock(UnlockRequest {
        passphrase: Secret::new("a passphrase".into()),
        timeout: 5,
    })
}

fn open() -> Request {
    Request::OpenChannel(yewd_proto::OpenChannel { resume: None })
}

#[test]
fn only_listed_users_connect_and_each_in_its_role() {
    let d = dir("roles");
    let core = Arc::new(Mutex::new(core(&d)));
    let ask = [Request::Hello, unlock(), Request::YugenViewKeys];
    let with_channel = [open(), Request::Hello, unlock(), Request::YugenViewKeys];
    // the single-user default: this process's own user and nobody else. Without the channel
    // it may unlock and lock (an unlock of a wallet that is not encrypted is answered by the
    // signer's own refusal) and is given no key
    let single = Access::default();
    let own = talk(&core, &single, my_uid(), &ask);
    assert_eq!(
        own.iter().map(code).collect::<Vec<_>>(),
        ["answered", refuse::WRONG_ENC_STATE, REFUSE_ROLE]
    );
    assert_eq!(code(&talk(&core, &single, STRANGER, &ask)[0]), "closed");
    // ... with the channel (the first asker of this signer run), every request
    let own = talk(&core, &single, my_uid(), &with_channel);
    assert_eq!(
        own.iter().map(code).collect::<Vec<_>>(),
        ["answered", "answered", refuse::WRONG_ENC_STATE, "answered"]
    );
    // ... and a second connection of the same user (the Yugen engine runs as that user) does
    // not get it: nothing is signed, no key is answered
    let second = talk(&core, &single, my_uid(), &with_channel);
    assert_eq!(
        second.iter().map(code).collect::<Vec<_>>(),
        [
            REFUSE_ROLE,
            "answered",
            refuse::WRONG_ENC_STATE,
            REFUSE_ROLE
        ]
    );
    // isolated, RPC passphrases allowed: the operator asks everything; the façade's user asks
    // nothing but hello until it holds the channel; a stranger, and this process's own user,
    // are not admitted
    let compat = Access {
        allow: vec![FACADE],
        admin: vec![OPERATOR],
        ..Access::default()
    };
    let got = talk(&core, &compat, OPERATOR, &ask);
    assert_eq!(code(&got[1]), refuse::WRONG_ENC_STATE);
    assert_eq!(code(&got[2]), "answered");
    let got = talk(&core, &compat, FACADE, &ask);
    assert_eq!(
        got.iter().map(code).collect::<Vec<_>>(),
        ["answered", REFUSE_ROLE, REFUSE_ROLE]
    );
    let got = talk(&core, &compat, FACADE, &with_channel);
    assert_eq!(code(&got[2]), refuse::WRONG_ENC_STATE);
    assert_eq!(code(&got[3]), "answered");
    assert_eq!(
        code(&talk(&core, &compat, FACADE, &with_channel)[0]),
        REFUSE_ROLE
    );
    for peer in [STRANGER, my_uid(), 0] {
        assert_eq!(
            code(&talk(&core, &compat, peer, &ask)[0]),
            "closed",
            "{peer}"
        );
    }
    // -norpcpassphrase: the façade's unlock is refused by role before the signer reads it;
    // its signing and reading requests are served; the operator is unaffected
    let strict = Access {
        allow: vec![FACADE],
        admin: vec![OPERATOR],
        no_rpc_passphrase: true,
        ..Access::default()
    };
    let got = talk(&core, &strict, FACADE, &with_channel);
    assert_eq!(
        got.iter().map(code).collect::<Vec<_>>(),
        ["answered", "answered", REFUSE_ROLE, "answered"]
    );
    let Some(Response::Refused(why)) = &got[2] else {
        panic!()
    };
    assert!(why.reason.contains("yewd-signer") && why.reason.contains("unlock"));
    let got = talk(&core, &strict, OPERATOR, &ask);
    assert_eq!(code(&got[1]), refuse::WRONG_ENC_STATE);
    let _ = std::fs::remove_dir_all(&d);
}

fn dump(c: &SignerCore, path: &Path) -> Response {
    c.handle(&Envelope::new(Request::Dump(DumpRequest {
        path: path.display().to_string(),
        lines: vec![DumpLine::Text {
            text: "# a dump".into(),
        }],
        passphrase: None,
    })))
}

fn backup(c: &SignerCore, path: &Path) -> Response {
    c.handle(&Envelope::new(Request::Backup(BackupRequest {
        path: path.display().to_string(),
        facade: "{}".into(),
        passphrase: None,
    })))
}

fn import(c: &SignerCore, path: &Path) -> Response {
    c.handle(&Envelope::new(Request::ImportDump(ImportDumpRequest {
        path: path.display().to_string(),
        zkeys: false,
        members: None,
    })))
}

fn refused(r: &Response) -> bool {
    matches!(r, Response::Refused(_))
}

/// `-exchangedir`: `dump`, `backup` and `import_dump` name regular files directly inside
/// that directory and nothing else, so the façade cannot make the signer's user write or read
/// elsewhere (its own files among them); without the option an isolated signer refuses them.
#[test]
fn an_isolated_signer_exchanges_files_in_one_directory_only() {
    let d = dir("exch");
    let (sd, ex, out) = (d.join("signer"), d.join("exchange"), d.join("elsewhere"));
    for x in [&sd, &ex, &out, &ex.join("sub")] {
        std::fs::create_dir_all(x).unwrap();
    }
    let mut c = core(&sd);
    // the single-user default: any path
    assert!(matches!(dump(&c, &out.join("d0")), Response::Written(_)));
    c.exchange = Exchange::Dir(ex.clone());
    // inside: written, readable by the directory's group; read back
    let Response::Written(p) = dump(&c, &ex.join("d1")) else {
        panic!("not written")
    };
    let mode = std::fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o607,
        0o600,
        "the owner's, at most the group's: {mode:o}"
    );
    assert!(matches!(backup(&c, &ex.join("b1")), Response::Written(_)));
    assert!(matches!(
        import(&c, &ex.join("d1")),
        Response::ImportedDump(_)
    ));
    // finding H: a name that exists in the exchange directory is never written through. A
    // hard link the façade's user planted to a file of the signer's is not truncated; a
    // FIFO is not opened (the signer would wait for a reader with its core locked): each
    // is refused, at once
    let victim = sd.join("victim");
    std::fs::write(&victim, "the signer's own").unwrap();
    std::fs::hard_link(&victim, ex.join("b2")).unwrap();
    let fifo = std::ffi::CString::new(ex.join("b3").display().to_string()).unwrap();
    // SAFETY: mkfifo with a valid C string.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o660) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|sc| {
        sc.spawn(|| {
            let r = [
                backup(&c, &ex.join("b1")), // written above
                backup(&c, &ex.join("b2")),
                backup(&c, &ex.join("b3")),
                dump(&c, &ex.join("b3")),
            ];
            tx.send(r.iter().all(refused)).unwrap();
        });
        let done = rx.recv_timeout(std::time::Duration::from_secs(20));
        if done.is_err() {
            // unblock the writer so the test fails instead of hanging
            let _ = std::fs::OpenOptions::new().read(true).open(ex.join("b3"));
        }
        assert_eq!(
            done,
            Ok(true),
            "an existing name was written through, or the signer blocked on a FIFO"
        );
    });
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "the signer's own"
    );
    let _ = std::fs::remove_file(ex.join("b2"));
    let _ = std::fs::remove_file(ex.join("b3"));
    // outside, below, above, relative, the signer's own files
    let bad = [
        out.join("d2"),
        ex.join("sub").join("d2"),
        ex.join("..").join("elsewhere").join("d2"),
        PathBuf::from("d2"),
        sd.join("seed.json"),
        ex.clone(),
    ];
    for b in &bad {
        assert!(refused(&dump(&c, b)), "dump {}", b.display());
        assert!(refused(&backup(&c, b)), "backup {}", b.display());
        assert!(refused(&import(&c, b)), "import {}", b.display());
    }
    assert!(!out.join("d2").exists() && !ex.join("sub").join("d2").exists());
    // a name inside that is a link out: not followed, for a write or a read
    std::fs::write(out.join("victim"), "untouched").unwrap();
    std::os::unix::fs::symlink(out.join("victim"), ex.join("link")).unwrap();
    assert!(refused(&backup(&c, &ex.join("link"))));
    assert!(refused(&dump(&c, &ex.join("link"))));
    assert!(refused(&import(&c, &ex.join("link"))));
    assert_eq!(
        std::fs::read_to_string(out.join("victim")).unwrap(),
        "untouched"
    );
    // a directory reached through a link is the directory it names, not the exchange one
    std::os::unix::fs::symlink(&out, ex.join("door")).unwrap();
    assert!(refused(&dump(&c, &ex.join("door").join("d3"))));
    assert!(!out.join("d3").exists());
    // isolated without an exchange directory: none of the three
    c.exchange = Exchange::Refused;
    for r in [
        dump(&c, &ex.join("d4")),
        backup(&c, &ex.join("b4")),
        import(&c, &ex.join("d1")),
    ] {
        let Response::Refused(f) = r else {
            panic!("served")
        };
        assert!(f.reason.contains("-exchangedir"), "{}", f.reason);
    }
    let _ = std::fs::remove_dir_all(&d);
}

fn signer(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_yewd-signer"));
    c.args(args);
    c
}

/// Starts `yewd-signer serve` with `extra` and waits for its "listening" line.
fn serve(d: &Path, sock: &Path, extra: &[&str]) -> std::process::Child {
    let mut c = signer(&[
        &format!("-datadir={}", d.display()),
        "-regtest",
        "serve",
        &format!("-socket={}", sock.display()),
    ]);
    let mut child = c
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("listening"), "{line}");
    child
}

/// One operator command with `input` on its standard input: (success, stdout + stderr).
fn operator(sock: &Path, args: &[&str], input: &str) -> (bool, String) {
    let mut child = signer(&[&format!("-socket={}", sock.display())])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
    )
}

/// §5.5: `yewd-signer encrypt | lock | unlock` are clients of the signer's socket that read
/// the passphrase from standard input, never from the command line. Under roles, a user in
/// the façade role cannot unlock when the signer runs `-norpcpassphrase`; the operator can.
#[test]
fn the_operators_commands_reach_the_signer_directly() {
    let d = dir("cli");
    let sock = d.join("s.sock");
    let dd = format!("-datadir={}", d.display());
    let init = signer(&[&dd, "-regtest", "init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(init.status.success());
    let me = my_uid().to_string();

    // single-user: encrypt, lock, a wrong and the right passphrase
    let mut s = serve(&d, &sock, &[]);
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (ok, out) = operator(&sock, &["encrypt"], "correct horse\n");
    assert!(ok && out.contains("\"encrypted\":true"), "{out}");
    let (ok, out) = operator(&sock, &["lock"], "");
    assert!(ok && out.contains("\"unlocked_until\":0"), "{out}");
    let (ok, out) = operator(&sock, &["unlock"], "wrong\n");
    assert!(!ok && out.contains("refused"), "{out}");
    assert!(!out.contains("wrong"), "the passphrase is echoed: {out}");
    let (ok, out) = operator(&sock, &["unlock", "-timeout=30"], "correct horse\n");
    assert!(ok && !out.contains("\"unlocked_until\":0"), "{out}");
    let (ok, _) = operator(&sock, &["unlock"], "\n");
    assert!(!ok, "an empty passphrase");
    s.kill().unwrap();
    s.wait().unwrap();

    // roles: this user in the façade role under -norpcpassphrase cannot unlock
    let allow = format!("-allowuid={me}");
    let mut s = serve(&d, &sock, &[&allow, "-norpcpassphrase"]);
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o666
    );
    let (ok, out) = operator(&sock, &["unlock"], "correct horse\n");
    assert!(!ok && out.contains("refused (role)"), "{out}");
    let (ok, _) = operator(&sock, &["lock"], "");
    assert!(ok, "locking is every role's");
    s.kill().unwrap();
    s.wait().unwrap();

    // ... and in the operator role it can
    let admin = format!("-adminuid={me}");
    let mut s = serve(&d, &sock, &["-allowuid=40001", &admin, "-norpcpassphrase"]);
    let (ok, out) = operator(&sock, &["unlock"], "correct horse\n");
    assert!(ok, "{out}");
    s.kill().unwrap();
    s.wait().unwrap();

    // -norpcpassphrase without a façade role is a mistake, said at start
    let out = signer(&[&dd, "-regtest", "serve", "-norpcpassphrase"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("-allowuid"));
    let _ = std::fs::remove_dir_all(&d);
}

/// Decision record Y-W13 §5.6, finding A: the Yugen engine runs as the façade's user and can
/// open the signer's socket by its path. A signer its yewd started (`-channelfd`) signs and
/// answers keys on the inherited descriptor only; a signer someone else started gives its
/// channel to the first asker and to nobody after. Run against the real binary, where every
/// peer is this user: exactly the engine's position.
#[test]
fn a_same_user_connection_by_path_gets_no_key_and_no_signature() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use yewd_proto::client::SocketClient;
    let d = dir("chan");
    let sock = d.join("s.sock");
    let dd = format!("-datadir={}", d.display());
    let init = signer(&[&dd, "-regtest", "init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(init.status.success());
    let asks = || {
        vec![
            Request::YugenViewKeys,
            Request::YugenAddressKeys(vec![]),
            Request::Public(Default::default()),
            Request::ListSigned,
            Request::YugenSeed(yewd_proto::YugenSeedExport { passphrase: None }),
            Request::YugenAdoptSeed(yewd_proto::YugenAdopt::Plain {
                seed: Secret::new("11".repeat(32)),
                passphrase: None,
            }),
            Request::Backup(yewd_proto::BackupRequest {
                path: d.join("b").display().to_string(),
                facade: String::new(),
                passphrase: None,
            }),
        ]
    };
    let role_refused = |c: &SocketClient| {
        for q in asks() {
            match c.call(q.clone()).unwrap() {
                Response::Refused(r) => assert_eq!(r.code, REFUSE_ROLE, "{q:?}"),
                other => panic!("{q:?} was answered on a plain connection: {other:?}"),
            }
        }
    };

    // (1) the signer of a yewd that started it: descriptor 3 is the channel
    let (ours, theirs) = UnixStream::pair().unwrap();
    let tfd = theirs.as_raw_fd();
    let mut c = signer(&[
        &dd,
        "-regtest",
        "serve",
        &format!("-socket={}", sock.display()),
        "-channelfd=3",
    ]);
    c.stdin(Stdio::null()).stdout(Stdio::piped());
    // SAFETY: dup2 is async-signal-safe; this runs in the child between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if libc::dup2(tfd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn().unwrap();
    drop(theirs);
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("listening"), "{line}");
    let by_path = SocketClient::new(sock.clone());
    assert!(matches!(
        by_path.call(Request::Hello).unwrap(),
        Response::Hello(_)
    ));
    role_refused(&by_path);
    // asking for the channel by path is refused too: it is the inherited descriptor
    let e = SocketClient::channel(sock.clone())
        .call(Request::Hello)
        .unwrap_err();
    assert!(e.contains("inherited"), "{e}");
    role_refused(&by_path);
    // the channel itself is served everything
    let channel = SocketClient::inherited(ours, sock.clone());
    assert!(matches!(
        channel.call(Request::YugenViewKeys).unwrap(),
        Response::YugenViewKeys(_)
    ));
    assert!(matches!(
        channel.call(Request::ListSigned).unwrap(),
        Response::Records(_)
    ));
    child.kill().unwrap();
    child.wait().unwrap();

    // (2) a signer someone else started: the first asker holds the channel (the façade, when it
    // opens the wallet); a later connection of the same user does not, with or without asking
    for extra in [vec![], vec![format!("-allowuid={}", my_uid())]] {
        let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
        let mut s = serve(&d, &sock, &extra);
        let facade = SocketClient::channel(sock.clone());
        assert!(matches!(
            facade.call(Request::YugenViewKeys).unwrap(),
            Response::YugenViewKeys(_)
        ));
        let engine = SocketClient::new(sock.clone());
        role_refused(&engine);
        let e = SocketClient::channel(sock.clone())
            .call(Request::YugenViewKeys)
            .unwrap_err();
        assert!(e.contains("another connection"), "{e}");
        // the façade's channel still works
        assert!(matches!(
            facade.call(Request::YugenAddressKeys(vec![])).unwrap(),
            Response::YugenAddressKeys(_)
        ));
        s.kill().unwrap();
        s.wait().unwrap();
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Finding B: under `-norpcpassphrase` the façade cannot hand the signer a seed (so nothing a
/// Yugen engine wrote into the façade's directory can become the account), the operator can
/// with `yewd-signer adopt`, and the façade may then only confirm that the seed it still has
/// a copy of is the one the signer holds (which lets it remove its copy).
#[test]
fn adoption_is_the_operators_under_norpcpassphrase() {
    use yewd_proto::client::SocketClient;
    use yewd_proto::YugenAdopt;
    let d = dir("adopt");
    let sock = d.join("s.sock");
    let dd = format!("-datadir={}", d.display());
    let init = signer(&[&dd, "-regtest", "init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(init.status.success());
    let (old, planted) = ("7e".repeat(32), "5c".repeat(32));
    let plain = |h: &str| {
        Request::YugenAdoptSeed(YugenAdopt::Plain {
            seed: Secret::new(h.to_string()),
            passphrase: None,
        })
    };
    // this user is the façade here: its adoption is refused by role, the account is unchanged
    let allow = format!("-allowuid={}", my_uid());
    let mut s = serve(&d, &sock, &[&allow, "-adminuid=40002", "-norpcpassphrase"]);
    let facade = SocketClient::channel(sock.clone());
    let Response::YugenViewKeys(before) = facade.call(Request::YugenViewKeys).unwrap() else {
        panic!()
    };
    for h in [&old, &planted] {
        match facade.call(plain(h)).unwrap() {
            Response::Refused(r) => assert_eq!(r.code, REFUSE_ROLE),
            other => panic!("{other:?}"),
        }
    }
    let Response::YugenViewKeys(after) = facade.call(Request::YugenViewKeys).unwrap() else {
        panic!()
    };
    assert_eq!(before.seed_fp, after.seed_fp);
    s.kill().unwrap();
    s.wait().unwrap();

    // this user is the operator: `adopt -from=<an old state file>` hands the seed over
    let state = d.join("old-wallet.json");
    std::fs::write(&state, format!(r#"{{"seed":"{old}","network":2}}"#)).unwrap();
    let admin = format!("-adminuid={}", my_uid());
    let mut s = serve(&d, &sock, &["-allowuid=40001", &admin, "-norpcpassphrase"]);
    let (ok, out) = operator(&sock, &["adopt", &format!("-from={}", state.display())], "");
    assert!(ok && out.contains("\"stored\":true"), "{out}");
    assert!(!out.contains(&old), "the seed is echoed: {out}");
    // again: held already, nothing stored; another seed: ycashd's refusal
    let (ok, out) = operator(&sock, &["adopt"], &format!("{old}\n"));
    assert!(ok && out.contains("\"stored\":false"), "{out}");
    let (ok, out) = operator(&sock, &["adopt"], &format!("{planted}\n"));
    assert!(!ok && out.contains("another seed"), "{out}");
    s.kill().unwrap();
    s.wait().unwrap();

    // the façade again: it may confirm the seed the signer holds, and nothing else
    let mut s = serve(&d, &sock, &[&allow, "-adminuid=40002", "-norpcpassphrase"]);
    let facade = SocketClient::channel(sock.clone());
    match facade.call(plain(&old)).unwrap() {
        Response::YugenAdopted(a) => assert!(!a.stored),
        other => panic!("{other:?}"),
    }
    match facade.call(plain(&planted)).unwrap() {
        Response::Refused(r) => assert_eq!(r.code, REFUSE_ROLE),
        other => panic!("{other:?}"),
    }
    s.kill().unwrap();
    s.wait().unwrap();

    // single-user: a connection by path adopts nothing (the façade's channel does the move)
    let mut s = serve(&d, &sock, &[]);
    let (ok, out) = operator(&sock, &["adopt"], &format!("{planted}\n"));
    assert!(!ok && out.contains("refused (role)"), "{out}");
    s.kill().unwrap();
    s.wait().unwrap();
    // what `-from` reads
    use yewd_signer::operator::adopt_request;
    assert!(
        matches!(adopt_request(&[0xab, 0xff, 0x00, 0x80]), Ok(YugenAdopt::Sealed { blob }) if blob == "abff0080")
    );
    assert!(matches!(
        adopt_request(format!("{old}\n").as_bytes()),
        Ok(YugenAdopt::Plain { .. })
    ));
    assert!(adopt_request(br#"{"seed_fp":"00"}"#).is_err());
    assert!(adopt_request(b"not a seed").is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item I: Ctrl-C (or another ending signal) at the terminal prompt of `yewd-signer
/// unlock` puts the terminal's echo back before the process ends; third review round, item
/// 5: Ctrl-Z (SIGTSTP) puts it back while the command is stopped and turns it off again when
/// it is continued. The prompt runs on a pseudo-terminal, against a signer that serves (the
/// command checks whom it talks to before it prompts); the signal arrives while it waits for
/// the passphrase.
#[test]
fn a_signal_at_the_passphrase_prompt_restores_the_echo() {
    use std::os::fd::{FromRawFd, OwnedFd};
    let d = dir("prompt");
    let sock = d.join("s.sock");
    let dd = format!("-datadir={}", d.display());
    let init = signer(&[&dd, "-regtest", "init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(init.status.success());
    let mut served = serve(&d, &sock, &[]);
    // SAFETY: plain libc calls on descriptors this test owns.
    let (master, slave) = unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0, "posix_openpt");
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let name = std::ffi::CStr::from_ptr(libc::ptsname(m)).to_owned();
        let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0, "open the slave");
        (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
    };
    let echo = |fd: &OwnedFd| {
        use std::os::fd::AsRawFd;
        // SAFETY: termios is plain data filled by tcgetattr for an open terminal descriptor.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut t) }, 0);
        t.c_lflag & libc::ECHO != 0
    };
    let until = |want: bool, what: &str| {
        let t = std::time::Instant::now();
        while echo(&slave) != want {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "{what}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };
    assert!(echo(&slave), "a new terminal echoes");
    let prompt = || {
        use std::os::unix::process::CommandExt;
        let stdin = std::fs::File::from(slave.try_clone().unwrap());
        // a process group of its own, whose parent (this test) is in another group of the
        // same session: not an orphaned group, so SIGTSTP stops it (an orphaned one ignores it)
        signer(&[&format!("-socket={}", sock.display()), "unlock"])
            .process_group(0)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    for sig in [libc::SIGINT, libc::SIGTERM] {
        let mut child = prompt();
        until(false, "no prompt");
        // SAFETY: a signal to the child this test started.
        unsafe { libc::kill(child.id() as i32, sig) };
        let st = child.wait().unwrap();
        assert!(!st.success(), "the signal ended the command");
        assert!(echo(&slave), "signal {sig}: the echo is back");
    }
    // Ctrl-Z: stopped with the echo back; continued with the echo off; then ended
    let mut child = prompt();
    until(false, "no prompt");
    let pid = child.id() as i32;
    // SAFETY: signals to, and a wait for, the child this test started.
    unsafe {
        libc::kill(pid, libc::SIGTSTP);
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, libc::WUNTRACED), pid);
        assert!(libc::WIFSTOPPED(status), "SIGTSTP stopped the command");
    }
    assert!(echo(&slave), "stopped: the echo is back");
    // SAFETY: as above.
    unsafe { libc::kill(pid, libc::SIGCONT) };
    until(false, "continued: the echo is off again");
    // SAFETY: as above.
    unsafe { libc::kill(pid, libc::SIGINT) };
    assert!(!child.wait().unwrap().success());
    assert!(echo(&slave), "the echo is back at the end");
    drop(master);
    served.kill().ok();
    served.wait().ok();
    let _ = std::fs::remove_dir_all(&d);
}

/// Third review round, item 3: `yewd-signer unlock` checks whom it talks to before it asks
/// for the passphrase or sends it. A socket in a directory other users can write, a socket
/// served by another user (stated with `-signeruid`: this test has no second user, so the
/// signer's expected user is made another one) and a socket served by a program that is not
/// `yewd-signer` (a listener of this test process) are refused and get nothing.
#[test]
fn the_operators_command_sends_no_passphrase_to_a_process_that_is_not_the_signer() {
    let d = dir("spoof");
    // a listener of this test process: what a same-user or other-user process that replaced
    // the socket would serve
    let fake = |at: &Path| {
        let l = std::os::unix::net::UnixListener::bind(at).unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(c) = c else { return };
                let mut line = String::new();
                // a connection that is closed without a line sent nothing
                if BufReader::new(c).read_line(&mut line).unwrap_or(0) > 0 {
                    seen.lock().unwrap().push(line);
                }
            }
        });
        got
    };
    let run = |sock: &Path, extra: &[&str]| {
        let mut child = signer(&[&format!("-socket={}", sock.display())])
            .args(extra)
            .arg("unlock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"correct horse\n");
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // 1. a directory other users may write
    let open = d.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let got = fake(&open.join("s.sock"));
    let (ok, err) = run(&open.join("s.sock"), &[]);
    assert!(
        !ok && err.contains("can be written by other users"),
        "{err}"
    );
    assert!(got.lock().unwrap().is_empty(), "nothing reached it");
    // 2. a socket another user serves (the expected user is not the one that serves it)
    let other = d.join("other");
    std::fs::create_dir(&other).unwrap();
    let got = fake(&other.join("s.sock"));
    let me = my_uid();
    let (ok, err) = run(&other.join("s.sock"), &[&format!("-signeruid={}", me + 1)]);
    assert!(!ok && err.contains("belongs to user"), "{err}");
    assert!(got.lock().unwrap().is_empty());
    // 3. this user's own directory and socket, served by a program that is not yewd-signer
    // (where the system names the peer's executable: macOS and Linux)
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        let (ok, err) = run(&other.join("s.sock"), &[]);
        assert!(!ok && err.contains("not this yewd-signer"), "{err}");
        assert!(got.lock().unwrap().is_empty());
    }
    let _ = std::fs::remove_dir_all(&d);
}
