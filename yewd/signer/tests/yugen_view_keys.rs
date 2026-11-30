// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.1: the keys the Yugen engine is given carry no spend authority
//! (no Falcon signing seed, no recovery-key master, no account key), and together with the
//! `rkh_d` the signer answers per address they are enough to compute every address's `auth_d`
//! and nullifier key, which is what scanning and building need.

use yew_core::params::Network;
use yewd_proto::{Envelope, Request, Response, Secret, YugenAddrId, YugenAdopt, YugenViewKeys};
use yewd_signer::sign::SignerCore;
use yewd_signer::Keystore;
use yugen_ref::falcon::{FalconSigner, Signer};
use yugen_ref::keys::{self, derive_account, derive_address, AccountKeys, AddrId};
use yugen_ref::params::NET_REGTEST;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yewd-signer-yview-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ask(c: &SignerCore, r: Request) -> Response {
    c.handle(&Envelope::new(r))
}

fn view(c: &SignerCore) -> YugenViewKeys {
    match ask(c, Request::YugenViewKeys) {
        Response::YugenViewKeys(v) => v,
        other => panic!("{other:?}"),
    }
}

fn b32(s: &Secret) -> [u8; 32] {
    hex::decode(&**s).unwrap().try_into().unwrap()
}

/// The engine's side: account keys from the bundle alone, the secret-bearing fields zero.
fn engine_keys(v: &YugenViewKeys) -> AccountKeys {
    AccountKeys {
        network: v.network,
        account: v.account,
        sk_a: [0; 32],
        nk: b32(&v.nk),
        ovk_view: b32(&v.ovk_view),
        rsk: b32(&v.rsk),
        ivk_req: b32(&v.ivk_req),
        dkm: b32(&v.dkm),
        rkm: [0; 32],
        saltm: b32(&v.saltm),
        delm: [0; 32],
        falcon_seed: [0; 32],
    }
}

fn check(c: &SignerCore, seed: &[u8]) {
    let full = derive_account(seed, NET_REGTEST, 0).unwrap();
    let pk = Signer::from_seed(&full.falcon_seed).public_key();
    let v = view(c);
    // nothing with spend authority is in the answer, under any field name
    let json = serde_json::to_string(&Response::YugenViewKeys(v.clone())).unwrap();
    for (what, secret) in [
        ("the seed", seed.to_vec()),
        ("falcon_seed", full.falcon_seed.to_vec()),
        ("rkm", full.rkm.to_vec()),
        ("sk_a", full.sk_a.to_vec()),
        ("delm", full.delm.to_vec()),
    ] {
        assert!(
            !json.contains(&hex::encode(secret)),
            "{what} is in the bundle"
        );
    }
    assert_eq!((v.network, v.account), (NET_REGTEST, 0));
    assert_eq!(hex::decode(&v.falcon_pk).unwrap(), pk);
    let e = engine_keys(&v);
    assert_eq!(
        (e.nk, e.ovk_view, e.rsk, e.ivk_req, e.dkm, e.saltm),
        (
            full.nk,
            full.ovk_view,
            full.rsk,
            full.ivk_req,
            full.dkm,
            full.saltm
        )
    );
    // with rkh_d from the signer, the engine's keys give every address's auth_d and nk_d
    let ids = [AddrId::stat(0), AddrId::internal(5), AddrId::req(3, 1)];
    let asked: Vec<YugenAddrId> = ids
        .iter()
        .map(|d| YugenAddrId {
            kind: d.kind,
            a: d.a,
            b: d.b,
        })
        .collect();
    let Response::YugenAddressKeys(rkh) = ask(c, Request::YugenAddressKeys(asked)) else {
        panic!("address keys")
    };
    let wallet = yugen_ref::wallet::Wallet::new(full.clone(), pk.clone());
    // finding F: the dump's `# yugenaddr=` comment is the signer's own derivation, the
    // account's static address 0 (on-chain package flag, no hosts), in the text form the
    // engine and the signer read
    let first = wallet.full_address(0, yugen_ref::params::ADDR_FLAG_ONCHAIN, Vec::new());
    match yewd_signer::yugen::parse_typed(&v.first_address, NET_REGTEST) {
        Ok(yewd_signer::yugen::Typed::Full(a)) => assert_eq!(a.to_bytes(), first.to_bytes()),
        other => panic!(
            "first_address does not parse as a full address: {:?}",
            other.is_ok()
        ),
    }
    for (d, rkh) in ids.iter().zip(&rkh) {
        let rkh: [u8; 32] = hex::decode(rkh).unwrap().try_into().unwrap();
        let a = derive_address(&e, *d);
        assert_eq!(
            keys::auth(&rkh, &keys::sigd(&pk, &a.salt_d)),
            wallet.auth(*d)
        );
        assert_eq!(a.nk_d, derive_address(&full, *d).nk_d);
        assert_eq!(a.nkc_d, derive_address(&full, *d).nkc_d);
        // rk_d itself is not what was answered, and the engine's own derivation of it is not
        // the account's (it has no rkm)
        assert_ne!(rkh, derive_address(&full, *d).rk_d);
        assert_ne!(a.rk_d, derive_address(&full, *d).rk_d);
    }
}

#[test]
fn the_engines_keys_view_and_cannot_spend() {
    let d = dir("split");
    yewd_signer::init(&d, Network::Regtest, Some(PHRASE), 0).unwrap();
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    let seed = c.yugen_seed().unwrap();
    check(&c, &hex::decode(&*seed).unwrap());
    // an adopted account seed (Y-W13 §5.2): the keys are that account's
    let other = [0x5c; 32];
    let r = ask(
        &c,
        Request::YugenAdoptSeed(YugenAdopt::Plain {
            seed: Secret::new(hex::encode(other)),
            passphrase: None,
        }),
    );
    assert!(matches!(r, Response::YugenAdopted(_)), "{r:?}");
    check(&c, &other);
    // bounds
    let many = vec![
        YugenAddrId {
            kind: 2,
            a: 0,
            b: 0
        };
        yewd_proto::YUGEN_ADDRESS_KEYS_MAX + 1
    ];
    assert!(matches!(
        ask(&c, Request::YugenAddressKeys(many)),
        Response::Refused(_)
    ));
    let bad = vec![YugenAddrId {
        kind: 3,
        a: 0,
        b: 0,
    }];
    assert!(matches!(
        ask(&c, Request::YugenAddressKeys(bad)),
        Response::Refused(_)
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_locked_wallet_gives_no_keys() {
    let d = dir("locked");
    yewd_signer::init(&d, Network::Regtest, Some(PHRASE), 0).unwrap();
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    let r = ask(
        &c,
        Request::Encrypt(yewd_proto::EncryptRequest {
            passphrase: "correct horse".to_string().into(),
            pq: vec![],
        }),
    );
    assert!(matches!(r, Response::WalletState(_)), "{r:?}");
    for r in [
        Request::YugenViewKeys,
        Request::YugenAddressKeys(vec![YugenAddrId {
            kind: 0,
            a: 0,
            b: 0,
        }]),
    ] {
        match ask(&c, r) {
            Response::Refused(x) => assert_eq!(x.code, yewd_proto::refuse::LOCKED),
            other => panic!("{other:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}
