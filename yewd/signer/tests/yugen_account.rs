// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.2 (review finding D): a Yugen account seed that is not the
//! recovery phrase's (an earlier yewd's own seed, an imported `yugenseed=` line) is held by the
//! signer (`yugen-account.json`), sealed with the wallet when it is encrypted, and is the seed
//! every Yugen request of the signer uses from then on.

use yew_core::params::Network;
use yewd_proto::{
    refuse, EncryptRequest, Envelope, Request, Response, Secret, UnlockRequest, YugenAdopt,
    YugenSeedExport,
};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// Decision N-A2's vector for that phrase.
const N_A2: &str = "3a3287aac7b77e6a5e1a1fd4931a267e6ee3f1b874f60513a5ba4fe0eafd538c";
const PASS: &str = "correct horse";

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-signer-yacct-{name}-{}", std::process::id()));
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

fn plain(seed: &str) -> Request {
    Request::YugenAdoptSeed(YugenAdopt::Plain {
        seed: Secret::new(seed.to_string()),
        passphrase: None,
    })
}

fn stored(r: Response) -> bool {
    match r {
        Response::YugenAdopted(a) => a.stored,
        other => panic!("{other:?}"),
    }
}

fn refused(r: Response) -> (String, String) {
    match r {
        Response::Refused(r) => (r.code, r.reason),
        other => panic!("not refused: {other:?}"),
    }
}

/// The fingerprint of a seed, as the engine's keys name their account.
fn fp(seed_hex: &str) -> String {
    yewd_signer::yugen::yugen_seed_fp(&hex::decode(seed_hex).unwrap())
}

/// The account the signer answers for: the fingerprint of the seed the engine's viewing keys
/// are of (the engine gets no seed), and the seed as an export.
fn seeds(c: &SignerCore, pass: Option<&str>) -> (String, String) {
    let Response::YugenViewKeys(v) = ask(c, Request::YugenViewKeys) else {
        panic!("view keys")
    };
    let e = v.seed_fp.clone();
    let Response::Dumped(x) = ask(
        c,
        Request::YugenSeed(YugenSeedExport {
            passphrase: pass.map(|p| Secret::new(p.to_string())),
        }),
    ) else {
        panic!("export")
    };
    (e, x.to_string())
}

/// An earlier yewd's `legacy-seed.sealed` content for `seed`, sealed under `derived`.
fn legacy_blob(derived: &str, seed: &[u8]) -> String {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    let k = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"Ycash_YugenWrap_")
        .hash(&hex::decode(derived).unwrap());
    let nonce = [9u8; 12];
    let ct = ChaCha20Poly1305::new(Key::from_slice(k.as_bytes()))
        .encrypt(Nonce::from_slice(&nonce), seed)
        .unwrap();
    hex::encode([&nonce[..], &ct].concat())
}

#[test]
fn a_plain_seed_is_adopted_once_and_kept() {
    let d = dir("plain");
    let c = open(&d);
    assert_eq!(seeds(&c, None), (fp(N_A2), N_A2.to_string()));
    // the phrase's own seed: nothing stored
    assert!(!stored(ask(&c, plain(N_A2))));
    assert!(!stored(ask(&c, plain(&N_A2.to_uppercase()))));
    assert!(!d.join("yugen-account.json").exists());
    // a malformed seed
    for bad in ["abc", &"zz".repeat(32), &"11".repeat(31), &"11".repeat(65)] {
        let (code, why) = refused(ask(&c, plain(bad)));
        assert_eq!(code, refuse::MALFORMED);
        assert!(why.contains("bad Yugen seed"), "{why}");
    }
    // another seed: stored, and it is the account's from now on
    let other = "5c".repeat(32);
    let Response::YugenAdopted(a) = ask(&c, plain(&other)) else {
        panic!()
    };
    assert!(a.stored);
    assert_eq!(
        a.seed_fp,
        hex::encode(
            blake2b_simd::Params::new()
                .hash_length(32)
                .personal(b"Ycash_YugenSd_FP")
                .hash(&[0x5c; 32])
                .as_bytes()
        )
    );
    assert_eq!(seeds(&c, None), (fp(&other), other.clone()));
    assert!(!stored(ask(&c, plain(&other))), "the same seed again");
    // a third seed, and the phrase's own seed: ycashd's refusal
    for s in ["6d".repeat(32), N_A2.to_string()] {
        let (code, why) = refused(ask(&c, plain(&s)));
        assert_eq!(code, refuse::FAILED);
        assert_eq!(
            why,
            "a Yugen account with another seed exists in this wallet"
        );
    }
    // the file is private, and a restarted signer still holds the seed
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(d.join("yugen-account.json")).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    drop(c);
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    assert_eq!(seeds(&c, None).0, fp(&other));
    // a damaged file is an error at start, never the phrase's seed
    std::fs::write(d.join("yugen-account.json"), b"{").unwrap();
    assert!(SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_earlier_yewds_sealed_seed_is_opened_by_the_signer() {
    let d = dir("sealed");
    let c = open(&d);
    let old = [0x7e; 32];
    let sealed = |blob: String| Request::YugenAdoptSeed(YugenAdopt::Sealed { blob });
    // sealed under another wallet's phrase: refused, nothing stored
    let (code, why) = refused(ask(&c, sealed(legacy_blob(&"22".repeat(32), &old))));
    assert_eq!(code, refuse::FAILED);
    assert!(
        why.contains("not sealed under this wallet's phrase"),
        "{why}"
    );
    for bad in ["zz", "00"] {
        assert_eq!(refused(ask(&c, sealed(bad.into()))).0, refuse::MALFORMED);
    }
    assert!(!d.join("yugen-account.json").exists());
    assert!(stored(ask(&c, sealed(legacy_blob(N_A2, &old)))));
    assert_eq!(seeds(&c, None).0, fp(&hex::encode(old)));
    // again (a dump's yugensealed= line after the migration): held already
    assert!(!stored(ask(&c, sealed(legacy_blob(N_A2, &old)))));
    // another earlier seed: refused
    let (_, why) = refused(ask(&c, sealed(legacy_blob(N_A2, &[0x7f; 32]))));
    assert_eq!(
        why,
        "a Yugen account with another seed exists in this wallet"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_adopted_seed_is_sealed_with_the_wallet() {
    let other = "5c".repeat(32);
    let on_disk = |d: &std::path::Path| {
        String::from_utf8_lossy(&std::fs::read(d.join("yugen-account.json")).unwrap()).into_owned()
    };
    let encrypt = |c: &SignerCore| {
        let r = ask(
            c,
            Request::Encrypt(EncryptRequest {
                passphrase: PASS.to_string().into(),
                pq: vec![],
            }),
        );
        assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    };
    let unlock = |c: &SignerCore, pass: &str| {
        ask(
            c,
            Request::Unlock(UnlockRequest {
                passphrase: pass.to_string().into(),
                timeout: 600,
            }),
        )
    };
    // adopted first, encrypted after: the plain seed leaves the file
    let d = dir("enc-after");
    let c = open(&d);
    assert!(stored(ask(&c, plain(&other))));
    assert!(on_disk(&d).contains(&other));
    encrypt(&c);
    assert!(
        !on_disk(&d).contains(&other),
        "the seed stayed in the clear"
    );
    // locked: no keys for the engine, no adoption
    assert_eq!(refused(ask(&c, Request::YugenViewKeys)).0, refuse::LOCKED);
    assert_eq!(refused(ask(&c, plain(&other))).0, refuse::LOCKED);
    drop(c);
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    assert_eq!(refused(ask(&c, Request::YugenViewKeys)).0, refuse::LOCKED);
    assert_eq!(refused(unlock(&c, "wrong")).0, refuse::BAD_PASSPHRASE);
    assert!(matches!(unlock(&c, PASS), Response::WalletState(_)));
    assert_eq!(seeds(&c, Some(PASS)), (fp(&other), other.clone()));
    assert!(matches!(ask(&c, Request::Lock), Response::WalletState(_)));
    assert_eq!(refused(ask(&c, Request::YugenViewKeys)).0, refuse::LOCKED);
    let _ = std::fs::remove_dir_all(&d);

    // encrypted first, adopted after (unlocked): written sealed from the start
    let d = dir("enc-before");
    let c = open(&d);
    encrypt(&c);
    drop(c);
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    assert!(matches!(unlock(&c, PASS), Response::WalletState(_)));
    // (a plain seed into an encrypted wallet: with the passphrase, from the operator)
    assert!(stored(ask(
        &c,
        Request::YugenAdoptSeed(YugenAdopt::Plain {
            seed: Secret::new(other.clone()),
            passphrase: Some(Secret::new(PASS.to_string())),
        })
    )));
    assert!(
        !on_disk(&d).contains(&other),
        "the seed was written in the clear"
    );
    drop(c);
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    assert!(matches!(unlock(&c, PASS), Response::WalletState(_)));
    assert_eq!(seeds(&c, Some(PASS)).0, fp(&other));
    // a backup carries the file
    assert!(yewd_signer::walletio::BACKUP_FILES.contains(&"yugen-account.json"));
    let _ = std::fs::remove_dir_all(&d);
}

/// Second review round, item 3: which seed a wallet's account is, is the signer's decision.
/// A process that can write the façade's directory can forge the façade's migration record
/// and plant a seed of its own; the façade then asks for exactly this adoption. An encrypted
/// wallet on its phrase's seed refuses it, unlocked or not: a plain seed is stored only with
/// the wallet passphrase in the request (the operator's `yewd-signer adopt`), and a sealed
/// seed only when it opens under this wallet's own phrase, which no engine of this version
/// can arrange.
#[test]
fn a_planted_seed_is_not_adopted_into_an_encrypted_wallet() {
    let planted = "66".repeat(32);
    let d = dir("planted");
    let c = open(&d);
    let r = ask(
        &c,
        Request::Encrypt(EncryptRequest {
            passphrase: PASS.to_string().into(),
            pq: vec![],
        }),
    );
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    let r = ask(
        &c,
        Request::Unlock(UnlockRequest {
            passphrase: PASS.to_string().into(),
            timeout: 600,
        }),
    );
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    let (_, derived) = seeds(&c, Some(PASS));
    let with = |pass: Option<&str>| {
        Request::YugenAdoptSeed(YugenAdopt::Plain {
            seed: Secret::new(planted.clone()),
            passphrase: pass.map(|p| Secret::new(p.to_string())),
        })
    };
    // the façade's move (no passphrase), unlocked: refused, with the operator's command
    let (code, why) = refused(ask(&c, with(None)));
    assert_eq!(code, refuse::BAD_PASSPHRASE);
    assert!(
        why.contains("yewd-signer") && why.contains("adopt"),
        "{why}"
    );
    assert_eq!(
        refused(ask(&c, with(Some("not it")))).0,
        refuse::BAD_PASSPHRASE
    );
    // a sealed blob made without this wallet's phrase does not open
    let forged = legacy_blob(&"77".repeat(32), &hex::decode(&planted).unwrap());
    let r = ask(
        &c,
        Request::YugenAdoptSeed(YugenAdopt::Sealed { blob: forged }),
    );
    assert!(matches!(r, Response::Refused(_)), "{r:?}");
    assert_eq!(seeds(&c, Some(PASS)).1, derived, "the account changed");
    assert!(
        !String::from_utf8_lossy(&std::fs::read(d.join("yugen-account.json")).unwrap())
            .contains(&planted)
    );
    // the phrase's own seed is confirmed without a passphrase (nothing is stored)
    assert!(!stored(ask(
        &c,
        Request::YugenAdoptSeed(YugenAdopt::Plain {
            seed: Secret::new(derived.clone()),
            passphrase: None
        })
    )));
    // the operator, with the passphrase: stored
    assert!(stored(ask(&c, with(Some(PASS)))));
    assert_eq!(seeds(&c, Some(PASS)).1, planted);
    // an earlier yewd's sealed seed of this very wallet needs no passphrase: only a holder
    // of this wallet's seed can have made it
    let d2 = dir("planted-sealed");
    let c2 = open(&d2);
    for r in [
        Request::Encrypt(EncryptRequest {
            passphrase: PASS.to_string().into(),
            pq: vec![],
        }),
        Request::Unlock(UnlockRequest {
            passphrase: PASS.to_string().into(),
            timeout: 600,
        }),
    ] {
        assert!(matches!(ask(&c2, r), Response::WalletState(_)));
    }
    let own = legacy_blob(&derived, &hex::decode("5d".repeat(32)).unwrap());
    assert!(stored(ask(
        &c2,
        Request::YugenAdoptSeed(YugenAdopt::Sealed { blob: own })
    )));
    for x in [d, d2] {
        let _ = std::fs::remove_dir_all(x);
    }
}
