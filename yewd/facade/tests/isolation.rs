// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.4: with `-signer=<socket>` the signer's files belong to whoever
//! runs it. The façade never runs `yewd-signer init` or `restore` there; a backup named with
//! `-wallet` is refused with the command the signer's operator runs.

use std::sync::Arc;

use yew_core::params::Network as CoreNetwork;
use yewd_facade::backend::Backend;
use yewd_facade::config::{BackendAuth, Network};
use yewd_facade::wallet::{SignerSource, WalletService};
use yewd_proto::{BackupRequest, Envelope, Request, Response};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[tokio::test]
async fn a_backup_is_not_restored_into_a_signer_someone_else_runs() {
    let d = std::env::temp_dir().join(format!("yewd-isolation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("regtest")).unwrap();
    // a real backup file, written by a signer
    let sd = d.join("a-signer");
    std::fs::create_dir_all(&sd).unwrap();
    let core =
        SignerCore::open(Keystore::from_mnemonic(CoreNetwork::Regtest, PHRASE), &sd).unwrap();
    let backup = d.join("backup.dat");
    let r = core.handle(&Envelope::new(Request::Backup(BackupRequest {
        path: backup.display().to_string(),
        facade: "{}".into(),
        passphrase: None,
    })));
    assert!(matches!(r, Response::Written(_)), "{r:?}");
    // the façade, pointed at a signer's socket (nothing listens: it must not get that far)
    let backend = Arc::new(Backend::new(
        "127.0.0.1:1".parse().unwrap(),
        BackendAuth::UserPass("u".into(), "p".into()),
    ));
    let sock = d.join("not-ours.sock");
    let w = WalletService::new(
        Network::Regtest,
        &d,
        backend,
        SignerSource::Socket(sock.clone()),
        false,
    );
    w.opts.lock().unwrap().wallet_file = Some(backup.clone());
    let e = w.call("getbalance", &[]).await.unwrap_err();
    assert!(
        e.message.contains("yewd-signer") && e.message.contains("restore -from="),
        "{}",
        e.message
    );
    assert!(e.message.contains(&backup.display().to_string()));
    // nothing was created for a signer in the façade's tree, and nothing was restored
    assert!(!d.join("regtest").join("signer").exists());
    assert!(!d.join("regtest").join("yewd").join("wallet.json").exists());
    assert!(!sock.exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Finding A: the example macOS profile for the Yugen engine. Under it a process cannot
/// connect to a Unix socket (under HOME, inside its own data directory, or outside HOME: the
/// signer's socket is one of these in every install), cannot read or write the user's other
/// files, and still has its data directory and its inherited descriptors. Harmless probes
/// only: `nc`, `cat` and `sh` against files and sockets this test makes in a temporary
/// directory that stands in for HOME.
#[cfg(target_os = "macos")]
#[test]
fn the_macos_profile_denies_unix_socket_connects_and_the_users_files() {
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    let sb = std::path::Path::new("/usr/bin/sandbox-exec");
    let nc = std::path::Path::new("/usr/bin/nc");
    if !sb.exists() || !nc.exists() {
        eprintln!("skipped: no sandbox-exec or nc on this machine");
        return;
    }
    let profile = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/isolation/yewd-yugen.sb")
        .canonicalize()
        .unwrap();
    // a short real path: Unix socket names are at most 104 bytes, and the profile matches
    // real paths only (/tmp is a symbolic link to /private/tmp)
    let base = std::path::PathBuf::from(format!("/private/tmp/yw13sb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (home, out) = (base.join("home"), base.join("out"));
    let data = home.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(home.join("seed.json"), "secret").unwrap();
    let sandboxed = |program: &str, args: &[&str]| {
        let mut c = Command::new(sb);
        c.arg("-D")
            .arg(format!("DATADIR={}", data.display()))
            .arg("-D")
            .arg(format!("NETDIR={}", home.display()))
            .arg("-D")
            .arg(format!("HOME={}", home.display()))
            .arg("-f")
            .arg(&profile)
            .arg(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    };
    let socks = [home.join("h.sock"), data.join("d.sock"), out.join("o.sock")];
    let listeners: Vec<UnixListener> = socks
        .iter()
        .map(|p| UnixListener::bind(p).unwrap())
        .collect();
    for (p, l) in socks.iter().zip(&listeners) {
        let at = p.display().to_string();
        // the control: without the sandbox the same probe connects
        l.set_nonblocking(true).unwrap();
        let plain = Command::new(nc)
            .args(["-U", "-w", "1", &at])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(plain.status.success(), "the probe itself fails at {at}");
        assert!(l.accept().is_ok(), "the probe did not connect at {at}");
        let boxed = sandboxed("/usr/bin/nc", &["-U", "-w", "1", &at])
            .output()
            .unwrap();
        assert!(
            !boxed.status.success(),
            "a sandboxed process connected to the Unix socket {at}"
        );
        assert!(l.accept().is_err(), "a connection arrived at {at}");
    }
    // the user's other files: neither read nor written; the data directory: both
    let read = sandboxed("/bin/cat", &[&home.join("seed.json").display().to_string()])
        .output()
        .unwrap();
    assert!(!read.status.success() && read.stdout.is_empty());
    let script = format!(
        "echo x > {d}/w && cat {d}/w; (echo y > {h}/w2) 2>/dev/null; test -e {h}/w2 && echo LEAK; true",
        d = data.display(),
        h = home.display()
    );
    let wrote = sandboxed("/bin/sh", &["-c", &script]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&wrote.stdout).trim(), "x");
    assert!(!home.join("w2").exists());
    // an inherited descriptor (the engine's lines to yewd are descriptors 3 and 4) still reads
    let fed = sandboxed("/bin/sh", &["-c", "read k <&0; echo \"$k\""])
        .stdin(Stdio::from(std::fs::File::open(data.join("w")).unwrap()))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&fed.stdout).trim(), "x");
    let _ = std::fs::remove_dir_all(&base);
}

/// Finding A with the real binaries: the façade starts `yewd-signer`, which inherits the
/// channel as descriptor 3. The façade is served over it (the wallet opens, the viewing keys
/// come); another process of the same user that opens the signer's socket by its path, as a
/// Yugen engine could, is given no key.
#[tokio::test]
async fn the_signer_yewd_starts_serves_its_channel_and_not_the_path() {
    let bin = std::env::current_exe()
        .ok()
        .and_then(|p| Some(p.parent()?.parent()?.join("yewd-signer")));
    let Some(bin) = bin.filter(|b| b.is_file()) else {
        eprintln!("skipped: no yewd-signer binary beside the tests");
        return;
    };
    // a short path: the signer's socket lives in this directory
    let d = std::path::PathBuf::from(format!("/tmp/yw13ch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    WalletService::init_offline(Network::Regtest, &d, bin.clone(), None, false, None).unwrap();
    let backend = Arc::new(Backend::new(
        "127.0.0.1:1".parse().unwrap(),
        BackendAuth::UserPass("u".into(), "p".into()),
    ));
    let w = WalletService::new(
        Network::Regtest,
        &d,
        backend,
        SignerSource::Process(bin),
        false,
    );
    w.yugen_ready()
        .await
        .expect("the wallet opens over the channel");
    let keys = w.yugen_view_keys().await.expect("the channel answers keys");
    assert_eq!(keys.seed_fp.len(), 64);
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let sock = yewd_proto::client::socket_path(&d.join("regtest").join("signer"), uid);
    let by_path = yewd_proto::client::SocketClient::new(sock.clone());
    assert!(matches!(
        by_path.call(Request::Hello),
        Ok(Response::Hello(_))
    ));
    for q in [Request::YugenViewKeys, Request::ListSigned] {
        match by_path.call(q.clone()).unwrap() {
            Response::Refused(r) => assert_eq!(r.code, yewd_proto::REFUSE_ROLE, "{q:?}"),
            other => panic!("{q:?} was answered by path: {other:?}"),
        }
    }
    assert!(yewd_proto::client::SocketClient::channel(sock)
        .call(Request::Hello)
        .unwrap_err()
        .contains("inherited"));
    drop(w);
    let _ = std::fs::remove_dir_all(&d);
}
