// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Round-2 review S2: sealing the imported transparent keys over a store that is already sealed
//! and locked (a retried `encryptwallet`) never replaces the keys with an empty list.

use yewd_signer::imported::Imported;

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-imp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn encrypt_over_a_sealed_locked_store_keeps_the_keys() {
    let dir = tmp("reseal");
    let key = secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let mut s = Imported::load(&dir).unwrap();
    s.add(key).unwrap();
    s.encrypt("pw").unwrap();
    drop(s);
    let mut s = Imported::load(&dir).unwrap();
    assert!(s.get(0).is_none(), "locked after a restart");
    assert!(
        s.encrypt("other").is_err(),
        "a sealed store under another passphrase is refused"
    );
    s.encrypt("pw").unwrap();
    drop(s);
    let mut s = Imported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.get(0), Some(&key), "the imported key survives the retry");
    let _ = std::fs::remove_dir_all(&dir);
}

fn no_plain(dir: &std::path::Path, key: &secp256k1::SecretKey) {
    let t = std::fs::read_to_string(dir.join("imported.json")).unwrap();
    assert!(
        !t.to_lowercase()
            .contains(&hex::encode(key.to_secret_bytes())),
        "imported.json holds the key in hex"
    );
    assert!(t.contains("\"sealed\""), "imported.json is not sealed");
}

/// The store is sealed on every unlock of an encrypted wallet: with no file yet, the first
/// import after the unlock is written sealed.
#[test]
fn first_import_without_a_store_is_sealed() {
    let dir = tmp("nofile");
    let key = secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let mut s = Imported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    s.add(key).unwrap();
    no_plain(&dir, &key);
    s.lock();
    assert!(s.get(0).is_none(), "a lock forgets the keys");
    let mut s = Imported::load(&dir).unwrap();
    assert!(!s.unlock("wrong", true).unwrap());
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.get(0), Some(&key));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A plain file in an encrypted wallet is sealed at the next unlock, with every key kept.
#[test]
fn plain_file_in_encrypted_wallet_is_sealed_at_unlock() {
    let dir = tmp("migrate");
    let key = secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let other = secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap();
    let mut s = Imported::load(&dir).unwrap();
    s.add(key).unwrap();
    s.add(other).unwrap();
    drop(s);
    let mut s = Imported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    no_plain(&dir, &key);
    no_plain(&dir, &other);
    assert!(!dir.join("imported.json.tmp").exists());
    let mut s = Imported::load(&dir).unwrap();
    assert_eq!(s.pubkeys().len(), 2, "public keys known while locked");
    assert!(s.get(0).is_none());
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!((s.get(0), s.get(1)), (Some(&key), Some(&other)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store that cannot be written when it is sealed is left as it was: the next attempt seals
/// it with every key.
#[cfg(unix)]
#[test]
fn a_failed_seal_keeps_the_keys_for_the_next_attempt() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("rollback");
    let key = secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let mut s = Imported::load(&dir).unwrap();
    s.add(key).unwrap();
    drop(s);
    let mut s = Imported::load(&dir).unwrap();
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    if std::fs::write(dir.join("probe"), b"x").is_ok() {
        // a privileged user: the directory cannot be made unwritable, nothing to check
        mode(0o700);
        return;
    }
    assert!(s.unlock("pw", true).is_err());
    assert!(s.encrypt("pw").is_err());
    mode(0o700);
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.get(0), Some(&key));
    no_plain(&dir, &key);
    let mut s = Imported::load(&dir).unwrap();
    assert!(s.unlock("pw", true).unwrap());
    assert_eq!(s.get(0), Some(&key));
    let _ = std::fs::remove_dir_all(&dir);
}
