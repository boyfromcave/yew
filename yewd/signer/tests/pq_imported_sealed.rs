// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Imported post-quantum key seeds are sealed in an encrypted wallet (no plaintext on disk), and a
//! plain file left by an earlier signer in an encrypted wallet is sealed at the next unlock.

use yewd_signer::pqimported::PqImported;

const SEED: [u8; 48] = [0x3c; 48];

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-pqimp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn no_plain(dir: &std::path::Path) {
    let b = std::fs::read(dir.join("pqimported.json")).unwrap();
    let t = String::from_utf8_lossy(&b).to_lowercase();
    assert!(
        !t.contains(&hex::encode(SEED)),
        "pqimported.json holds the seed in hex"
    );
    assert!(
        !b.windows(48).any(|w| w == SEED),
        "pqimported.json holds the seed bytes"
    );
}

#[test]
fn encrypted_wallet_keeps_no_plain_pq_seed() {
    let dir = tmp("enc");
    let mut s = PqImported::load(&dir).unwrap();
    s.add(yew_core::pq::SCHEME_FN_DSA_512, &SEED).unwrap();
    let pk = s.pubs[0].clone();
    s.encrypt("pw").unwrap();
    no_plain(&dir);
    // an import while unlocked stays sealed
    s.add(yew_core::pq::SCHEME_SLH_DSA_SHA2_128S, &SEED)
        .unwrap();
    no_plain(&dir);
    s.lock();
    assert!(s.keys.is_empty());
    assert!(
        s.add(yew_core::pq::SCHEME_FN_DSA_512, &[0x11; 48]).is_err(),
        "locked: no import"
    );
    // a restart: public keys known while locked, seeds after the unlock
    let mut s = PqImported::load(&dir).unwrap();
    assert_eq!(s.pubs.len(), 2);
    assert_eq!(s.pubs[0], pk);
    assert!(s.keys.is_empty());
    assert!(!s.unlock("wrong", true).unwrap());
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys.len(), 2);
    assert_eq!(s.keys[0].seed, hex::encode(SEED));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plain_file_in_encrypted_wallet_is_sealed_at_unlock() {
    let dir = tmp("migrate");
    std::fs::write(
        dir.join("pqimported.json"),
        format!("{{\"format\":\"yewd-signer-pqimported-1\",\"keys\":[{{\"scheme\":2,\"seed\":\"{}\"}}]}}", hex::encode(SEED)),
    )
    .unwrap();
    let mut s = PqImported::load(&dir).unwrap();
    assert_eq!(s.pubs.len(), 1, "public keys rebuilt from the plain file");
    assert!(s.unlock("pw", true).unwrap());
    no_plain(&dir);
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys[0].seed, hex::encode(SEED));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The store is sealed on every unlock of an encrypted wallet: with no file yet, the first
/// import after the unlock is written sealed, and a lock forgets it.
#[test]
fn first_import_without_a_store_is_sealed() {
    let dir = tmp("nofile");
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    s.add(yew_core::pq::SCHEME_FN_DSA_512, &SEED).unwrap();
    no_plain(&dir);
    s.lock();
    assert!(s.keys.is_empty(), "a lock forgets the seeds");
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.locked());
    assert!(!s.unlock("wrong", true).unwrap());
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys[0].seed, hex::encode(SEED));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The signer seals both imported-key stores at `walletpassphrase`.
#[test]
fn signer_seals_the_imported_key_stores_on_unlock() {
    use yew_core::params::Network;
    use yewd_proto::{EncryptRequest, Envelope, PqImportRequest, Request, Response, UnlockRequest};
    use yewd_signer::{sign::SignerCore, Keystore};
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let dir = tmp("signer");
    yewd_signer::init(&dir, Network::Regtest, Some(PHRASE), 0).unwrap();
    let open = || SignerCore::open(Keystore::load(&dir, Network::Regtest).unwrap(), &dir).unwrap();
    let c = open();
    let r = c.handle(&Envelope::new(Request::Encrypt(EncryptRequest {
        passphrase: "pw".to_string().into(),
        pq: vec![],
    })));
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    drop(c);
    for f in ["pqimported.json", "imported.json"] {
        std::fs::remove_file(dir.join(f)).unwrap();
    }
    let c = open();
    let r = c.handle(&Envelope::new(Request::Unlock(UnlockRequest {
        passphrase: "pw".to_string().into(),
        timeout: 600,
    })));
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    for f in ["pqimported.json", "imported.json"] {
        let t = std::fs::read_to_string(dir.join(f)).unwrap();
        assert!(
            t.contains("\"sealed\""),
            "{f} is not sealed after the unlock"
        );
    }
    let r = c.handle(&Envelope::new(Request::ImportPq(PqImportRequest {
        scheme: yew_core::pq::SCHEME_FN_DSA_512,
        index: None,
        seed: hex::encode(SEED),
        mode: 0,
        sigcount: None,
    })));
    assert!(matches!(r, Response::ImportedPq(_)), "{r:?}");
    no_plain(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The directory made read-only, so that a store cannot be written. False where that does not
/// hold (a privileged user), and the caller's test has nothing to check.
#[cfg(unix)]
fn read_only(dir: &std::path::Path, on: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mode = if on { 0o500 } else { 0o700 };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    !on || std::fs::write(dir.join("probe"), b"x").is_err()
}

/// A store that cannot be written when it is sealed is left as it was: the next attempt seals
/// it with every key.
#[cfg(unix)]
#[test]
fn a_failed_seal_keeps_the_keys_for_the_next_attempt() {
    let dir = tmp("rollback");
    let mut s = PqImported::load(&dir).unwrap();
    s.add(yew_core::pq::SCHEME_FN_DSA_512, &SEED).unwrap();
    drop(s);
    let mut s = PqImported::load(&dir).unwrap();
    if !read_only(&dir, true) {
        read_only(&dir, false);
        return;
    }
    assert!(s.unlock("pw", true).is_err());
    assert!(s.encrypt("pw").is_err());
    read_only(&dir, false);
    assert!(!s.locked());
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys.len(), 1);
    no_plain(&dir);
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys[0].seed, hex::encode(SEED));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `walletpassphrase` that fails at a store leaves the wallet locked.
#[cfg(unix)]
#[test]
fn a_failed_unlock_leaves_the_wallet_locked() {
    use yew_core::params::Network;
    use yewd_proto::{
        refuse, EncryptRequest, Envelope, PqImportRequest, PublicRequest, Request, Response,
        UnlockRequest,
    };
    use yewd_signer::{sign::SignerCore, Keystore};
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let dir = tmp("unlockfail");
    yewd_signer::init(&dir, Network::Regtest, Some(PHRASE), 0).unwrap();
    let open = || SignerCore::open(Keystore::load(&dir, Network::Regtest).unwrap(), &dir).unwrap();
    let c = open();
    let r = c.handle(&Envelope::new(Request::Encrypt(EncryptRequest {
        passphrase: "pw".to_string().into(),
        pq: vec![],
    })));
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    drop(c);
    std::fs::remove_file(dir.join("pqimported.json")).unwrap();
    let c = open();
    let unlock = || {
        c.handle(&Envelope::new(Request::Unlock(UnlockRequest {
            passphrase: "pw".to_string().into(),
            timeout: 600,
        })))
    };
    // a post-quantum key the public cache does not hold: answered only while unlocked
    let public = || {
        c.handle(&Envelope::new(Request::Public(PublicRequest {
            pq: vec![(yew_core::pq::SCHEME_FN_DSA_512, 7, 1)],
        })))
    };
    let code = |r: Response| match r {
        Response::Refused(r) => r.code,
        other => panic!("not refused: {other:?}"),
    };
    if !read_only(&dir, true) {
        read_only(&dir, false);
        return;
    }
    assert_eq!(code(unlock()), refuse::FAILED);
    assert_eq!(code(public()), refuse::LOCKED);
    let r = c.handle(&Envelope::new(Request::ImportPq(PqImportRequest {
        scheme: yew_core::pq::SCHEME_FN_DSA_512,
        index: None,
        seed: hex::encode(SEED),
        mode: 0,
        sigcount: None,
    })));
    assert_eq!(code(r), refuse::LOCKED);
    match c.handle(&Envelope::new(Request::Hello)) {
        Response::Hello(h) => assert_eq!((h.encrypted, h.unlocked_until), (true, 0)),
        other => panic!("{other:?}"),
    }
    read_only(&dir, false);
    assert!(matches!(unlock(), Response::WalletState(_)));
    assert!(matches!(public(), Response::Public(_)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Round-2 review S2: an `encryptwallet` that failed after this store was sealed, then a restart
/// (sealed, locked) and a retry: the retry must never seal an empty key list over the keys.
#[test]
fn encrypt_over_a_sealed_locked_store_keeps_the_keys() {
    let dir = tmp("reseal");
    let mut s = PqImported::load(&dir).unwrap();
    s.add(yew_core::pq::SCHEME_FN_DSA_512, &SEED).unwrap();
    s.encrypt("pw").unwrap();
    drop(s);
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.locked());
    assert!(
        s.encrypt("other").is_err(),
        "a sealed store under another passphrase is refused"
    );
    s.encrypt("pw").unwrap(); // the retry with the same passphrase
    drop(s);
    let mut s = PqImported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.keys.len(), 1, "the imported keys survive the retry");
    assert_eq!(s.keys[0].seed, hex::encode(SEED));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Leak hardening: a damaged file's error quotes none of its content.
#[test]
fn load_errors_quote_no_input() {
    let dir = tmp("leak");
    let secret = hex::encode(SEED);
    std::fs::write(
        dir.join("pqimported.json"),
        format!("{{\"format\":\"yewd-signer-pqimported-1\",\"keys\":[{{\"scheme\":\"{secret}\",\"seed\":5}}]}}"),
    )
    .unwrap();
    let e = PqImported::load(&dir)
        .err()
        .expect("a damaged file is refused");
    assert!(!e.contains(&secret[..16]), "the error quotes the file: {e}");
    let _ = std::fs::remove_dir_all(&dir);
}
