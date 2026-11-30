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

#[test]
fn only_listed_users_connect_and_each_in_its_role() {
    let d = dir("roles");
    let core = Arc::new(Mutex::new(core(&d)));
    let ask = [Request::Hello, unlock(), Request::YugenViewKeys];
    // the single-user default: this process's own user, every request; nobody else
    let single = Access::default();
    let own = talk(&core, &single, my_uid(), &ask);
    // (an unlock of a wallet that is not encrypted is answered by the signer's own refusal)
    assert_eq!(
        own.iter().map(code).collect::<Vec<_>>(),
        ["answered", refuse::WRONG_ENC_STATE, "answered"]
    );
    assert_eq!(code(&talk(&core, &single, STRANGER, &ask)[0]), "closed");
    // isolated, RPC passphrases allowed: both roles ask everything; a stranger, and this
    // process's own user, are not admitted
    let compat = Access {
        allow: vec![FACADE],
        admin: vec![OPERATOR],
        no_rpc_passphrase: false,
    };
    for peer in [FACADE, OPERATOR] {
        let got = talk(&core, &compat, peer, &ask);
        assert_eq!(code(&got[1]), refuse::WRONG_ENC_STATE, "{peer}");
        assert_eq!(code(&got[2]), "answered", "{peer}");
    }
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
        no_rpc_passphrase: true,
        ..compat
    };
    let got = talk(&core, &strict, FACADE, &ask);
    assert_eq!(
        got.iter().map(code).collect::<Vec<_>>(),
        ["answered", REFUSE_ROLE, "answered"]
    );
    let Some(Response::Refused(why)) = &got[1] else {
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
