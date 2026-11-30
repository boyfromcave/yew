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

/// Third review round, item 4: when the signer yewd started ends (its channel cannot be
/// reopened), yewd starts it again: the request that met the loss answers an error that says
/// so, and the next one is served by the new signer (its wallet locked until unlocked again).
#[test]
fn a_lost_signer_is_started_again() {
    use yewd_wallet::Signer;
    let bin = std::env::current_exe()
        .ok()
        .and_then(|p| Some(p.parent()?.parent()?.join("yewd-signer")));
    let Some(bin) = bin.filter(|b| b.is_file()) else {
        eprintln!("skipped: no yewd-signer binary beside the tests");
        return;
    };
    let d = std::path::PathBuf::from(format!("/tmp/yw13rs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    WalletService::init_offline(Network::Regtest, &d, bin.clone(), None, false, None).unwrap();
    let dir = d.join("regtest").join("signer");
    let s = yewd_facade::wallet::SocketSigner::spawn(&bin, &dir, Network::Regtest).unwrap();
    assert!(matches!(s.request(Request::Hello), Ok(Response::Hello(_))));
    let first = s.child_pid().unwrap();
    // SAFETY: a signal to the child this test's façade started.
    unsafe { libc::kill(first as i32, libc::SIGKILL) };
    let e = s.request(Request::Hello).unwrap_err();
    assert!(e.contains("started the signer again"), "{e}");
    assert_ne!(s.child_pid(), Some(first));
    assert!(matches!(s.request(Request::Hello), Ok(Response::Hello(_))));
    // two callers whose requests failed on the same lost signer: the second does not end the
    // signer the first one started (third review round, low item)
    let old = s.client_now();
    let second = s.child_pid().unwrap();
    // SAFETY: a signal to the child this test's façade started.
    unsafe { libc::kill(second as i32, libc::SIGKILL) };
    assert!(s.request(Request::Hello).is_err());
    let third = s.child_pid().unwrap();
    assert_ne!(third, second);
    let e = s.restart_after(&old, "lost");
    assert!(e.contains("for another request"), "{e}");
    assert_eq!(s.child_pid(), Some(third), "the new signer was ended");
    assert!(matches!(s.request(Request::Hello), Ok(Response::Hello(_))));
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
