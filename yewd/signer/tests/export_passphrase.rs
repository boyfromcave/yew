// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The lead architect's ruling of 2026-11-29: a key export of an encrypted wallet (`DumpKey`,
//! the Yugen seed's export, `Dump`, `Backup`) needs the wallet passphrase with that one request,
//! verified by the signer and never kept; an unlock does not stand in for it. The Yugen engine's
//! per-run seed stays unlock-gated (it is not an export).

use yew_core::params::Network;
use yewd_proto::{
    refuse, BackupRequest, DumpKeyRequest, DumpLine, DumpRequest, EncryptRequest, Envelope, KeyRef,
    Request, Response, Secret, UnlockRequest, YugenSeedExport,
};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const PASS: &str = "correct horse";

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-signer-export-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ask(c: &SignerCore, r: Request) -> Response {
    c.handle(&Envelope::new(r))
}

fn open(d: &std::path::Path) -> SignerCore {
    yewd_signer::init(d, Network::Regtest, Some(PHRASE), 0).unwrap();
    SignerCore::open(Keystore::load(d, Network::Regtest).unwrap(), d).unwrap()
}

/// An encrypted, unlocked signer (restarted after `encryptwallet`, as yewd does).
fn encrypted(d: &std::path::Path) -> SignerCore {
    let c = open(d);
    let r = ask(
        &c,
        Request::Encrypt(EncryptRequest {
            passphrase: PASS.to_string().into(),
            pq: vec![],
        }),
    );
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    drop(c);
    let c = SignerCore::open(Keystore::load(d, Network::Regtest).unwrap(), d).unwrap();
    let r = ask(
        &c,
        Request::Unlock(UnlockRequest {
            passphrase: PASS.to_string().into(),
            timeout: 600,
        }),
    );
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    c
}

fn pass(p: Option<&str>) -> Option<Secret> {
    p.map(|s| Secret::new(s.to_string()))
}

fn code(r: Response) -> String {
    match r {
        Response::Refused(f) => f.code,
        other => format!(
            "answered: {}",
            matches!(other, Response::Dumped(_) | Response::Written(_))
        ),
    }
}

const KEY: KeyRef = KeyRef::Bip32 { chain: 0, index: 0 };

#[test]
fn exports_of_an_encrypted_wallet_need_the_passphrase_each_time() {
    let d = dir("enc");
    let c = encrypted(&d);
    let dump_key = |p: Option<&str>| {
        ask(
            &c,
            Request::DumpKey(DumpKeyRequest {
                key: KEY,
                passphrase: pass(p),
            }),
        )
    };
    // unlocked, but no passphrase with the request; a wrong one; an empty one
    assert_eq!(code(dump_key(None)), refuse::BAD_PASSPHRASE);
    assert_eq!(code(dump_key(Some("wrong"))), refuse::BAD_PASSPHRASE);
    assert_eq!(code(dump_key(Some(""))), refuse::BAD_PASSPHRASE);
    // the right one, for this request only
    let Response::Dumped(wif) = dump_key(Some(PASS)) else {
        panic!("not dumped")
    };
    assert!(!wif.is_empty());
    // never kept: the next request without it is refused again
    assert_eq!(code(dump_key(None)), refuse::BAD_PASSPHRASE);

    // the Yugen seed's export
    let seed = |p: Option<&str>| {
        ask(
            &c,
            Request::YugenSeed(YugenSeedExport {
                passphrase: pass(p),
            }),
        )
    };
    assert_eq!(code(seed(None)), refuse::BAD_PASSPHRASE);
    assert_eq!(code(seed(Some("wrong"))), refuse::BAD_PASSPHRASE);
    let Response::Dumped(exported) = seed(Some(PASS)) else {
        panic!("not exported")
    };
    // Y-W13: no request gives the seed without the passphrase. The engine's keys are
    // unlock-gated only, are of that same account, and carry neither the seed nor a
    // signing key
    let Response::YugenViewKeys(view) = ask(&c, Request::YugenViewKeys) else {
        panic!("no view keys")
    };
    assert_eq!(
        view.seed_fp,
        yewd_signer::yugen::yugen_seed_fp(&hex::decode(&*exported).unwrap())
    );
    let wire = serde_json::to_string(&view).unwrap();
    assert!(
        !wire.contains(&*exported),
        "the seed is in the engine's keys"
    );
    assert!(
        serde_json::from_str::<yewd_proto::Envelope>(&format!(
            r#"{{"version":{},"op":"yugen_engine_seed"}}"#,
            yewd_proto::PROTO_VERSION
        ))
        .is_err(),
        "the engine-seed request is gone from the protocol"
    );

    // the dump and the backup
    let dump = |p: Option<&str>, name: &str| {
        ask(
            &c,
            Request::Dump(DumpRequest {
                path: d.join(name).display().to_string(),
                lines: vec![DumpLine::Recovery],
                passphrase: pass(p),
            }),
        )
    };
    assert_eq!(code(dump(None, "dump1")), refuse::BAD_PASSPHRASE);
    assert_eq!(code(dump(Some("wrong"), "dump2")), refuse::BAD_PASSPHRASE);
    assert!(!d.join("dump1").exists() && !d.join("dump2").exists());
    assert!(matches!(dump(Some(PASS), "dump3"), Response::Written(_)));
    let backup = |p: Option<&str>, name: &str| {
        ask(
            &c,
            Request::Backup(BackupRequest {
                path: d.join(name).display().to_string(),
                facade: "{}".into(),
                passphrase: pass(p),
            }),
        )
    };
    assert_eq!(code(backup(None, "b1")), refuse::BAD_PASSPHRASE);
    assert_eq!(code(backup(Some("wrong"), "b2")), refuse::BAD_PASSPHRASE);
    assert!(matches!(backup(Some(PASS), "b3"), Response::Written(_)));

    // locked: the passphrase alone does not export a key
    assert!(matches!(ask(&c, Request::Lock), Response::WalletState(_)));
    assert_ne!(code(dump_key(Some(PASS))), "answered: true");
    assert_eq!(code(ask(&c, Request::YugenViewKeys)), refuse::LOCKED);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unencrypted_wallet_has_no_passphrase_to_ask_for() {
    let d = dir("plain");
    let c = open(&d);
    let r = ask(
        &c,
        Request::DumpKey(DumpKeyRequest {
            key: KEY,
            passphrase: None,
        }),
    );
    assert!(matches!(r, Response::Dumped(_)));
    let r = ask(&c, Request::YugenSeed(YugenSeedExport { passphrase: None }));
    assert!(matches!(r, Response::Dumped(_)));
    let _ = std::fs::remove_dir_all(&d);
}

/// `walletpassphrase`'s timeout is bounded ([`yewd_signer::sign::MAX_UNLOCK_SECS`], Bitcoin
/// Core's limit): a huge one is clamped, a negative one is 0. The passphrase of an unlock or an
/// encrypt request is a [`Secret`]: zeroed when the request is dropped, never printed.
#[test]
fn the_unlock_timeout_is_bounded_and_the_passphrase_is_a_secret() {
    let d = dir("timeout");
    let c = encrypted(&d);
    let unlock = |timeout: i64| match ask(
        &c,
        Request::Unlock(UnlockRequest {
            passphrase: PASS.to_string().into(),
            timeout,
        }),
    ) {
        Response::WalletState(s) => s.unlocked_until,
        other => panic!("not unlocked: {other:?}"),
    };
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let until = unlock(i64::MAX);
    assert!(
        until >= t0 + yewd_signer::sign::MAX_UNLOCK_SECS
            && until <= t0 + yewd_signer::sign::MAX_UNLOCK_SECS + 60,
        "{until}"
    );
    assert!(unlock(-5) <= t0 + 60);
    let r = UnlockRequest {
        passphrase: PASS.to_string().into(),
        timeout: 1,
    };
    assert!(!format!("{r:?}").contains(PASS));
    let e = EncryptRequest {
        passphrase: PASS.to_string().into(),
        pq: vec![],
    };
    assert!(!format!("{e:?}").contains(PASS));
    let _ = std::fs::remove_dir_all(&d);
}
