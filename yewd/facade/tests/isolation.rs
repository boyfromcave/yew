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
