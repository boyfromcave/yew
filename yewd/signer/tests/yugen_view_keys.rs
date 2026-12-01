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

/// The Yugen address text form (the engine's `yaddr.rs`): form byte (0x01 full, 0x02
/// request), the full address with its length or the 34-byte short address, the request.
fn yaddr(full: Option<&[u8]>, short: Option<(u8, [u8; 32])>, req: Option<Vec<u8>>) -> String {
    let mut p = vec![u8::from(full.is_some()) | if req.is_some() { 0x02 } else { 0 }];
    if let Some(b) = full {
        p.extend((b.len() as u16).to_le_bytes());
        p.extend(b);
    }
    if let Some((flags, sa)) = short {
        p.push(yugen_ref::params::ADDR_VERSION);
        p.push(flags);
        p.extend(sa);
    }
    if let Some(r) = req {
        p.extend(r);
    }
    yewd_signer::yugen::bech32m_encode(&yewd_signer::yugen::yaddr_hrp(NET_REGTEST, false), &p)
}

/// Fifth review round, I: the signer says whether an address is the account's, from its own
/// keys: static address 0 full (encapsulation key and hosts included) or short (with the full
/// address it names), with or without one of the account's payment requests; an address of
/// another account, a full address with another encapsulation key, a short form whose full
/// address is not given or not the account's, and a request of another account are not.
#[test]
fn the_signer_confirms_the_accounts_own_addresses_only() {
    use yewd_proto::YugenOwnAddress;
    let d = dir("own");
    yewd_signer::init(&d, Network::Regtest, Some(PHRASE), 0).unwrap();
    let c = SignerCore::open(Keystore::load(&d, Network::Regtest).unwrap(), &d).unwrap();
    let seed = hex::decode(&*c.yugen_seed().unwrap()).unwrap();
    let full = derive_account(&seed, NET_REGTEST, 0).unwrap();
    let w = yugen_ref::wallet::Wallet::new(
        full.clone(),
        Signer::from_seed(&full.falcon_seed).public_key(),
    );
    let other_full = derive_account(&[9u8; 32], NET_REGTEST, 0).unwrap();
    let other = yugen_ref::wallet::Wallet::new(
        other_full.clone(),
        Signer::from_seed(&other_full.falcon_seed).public_key(),
    );
    let configured = Some(vec!["a.example".to_string(), "b.example".to_string()]);
    let is_with = |address: String, full: Option<Vec<u8>>, hosts: Option<Vec<String>>| match ask(
        &c,
        Request::YugenOwnAddress(YugenOwnAddress {
            address,
            full: full.map(hex::encode),
            hosts,
        }),
    ) {
        Response::YugenOwnAddress(b) => b,
        other => panic!("{other:?}"),
    };
    let is = |address: String, full: Option<Vec<u8>>| match ask(
        &c,
        Request::YugenOwnAddress(YugenOwnAddress {
            address,
            full: full.map(hex::encode),
            hosts: configured.clone(),
        }),
    ) {
        Response::YugenOwnAddress(b) => b,
        other => panic!("{other:?}"),
    };
    let flags = yugen_ref::params::ADDR_FLAG_ONCHAIN;
    let hosts = vec![b"a.example".to_vec(), b"b.example".to_vec()];
    let mine = w.full_address(0, flags, hosts.clone());
    let theirs = other.full_address(0, flags, hosts.clone());
    let mb = mine.to_bytes();
    assert!(is(yaddr(Some(&mb), None, None), None));
    assert!(is_with(view(&c).first_address, None, Some(Vec::new())));
    assert!(!is(yaddr(Some(&theirs.to_bytes()), None, None), None));
    // the account's auth and nkc with another encapsulation key: not the account's
    let mut forged = mine.clone();
    forged.ek = theirs.ek.clone();
    assert!(!is(yaddr(Some(&forged.to_bytes()), None, None), None));
    // short form: only with the account's full address behind it
    let short = Some((mine.flags, mine.short()));
    assert!(is(yaddr(None, short, None), Some(mb.clone())));
    assert!(!is(yaddr(None, short, None), None));
    assert!(!is(
        yaddr(None, Some((theirs.flags, theirs.short())), None),
        Some(theirs.to_bytes())
    ));
    // with a payment request: the account's (day 3, counter 2), or another account's
    let req = w.request(3, 2).to_bytes();
    assert!(is(yaddr(None, short, Some(req)), Some(mb.clone())));
    let their_req = other.request(3, 2).to_bytes();
    assert!(!is(yaddr(None, short, Some(their_req)), Some(mb.clone())));
    assert!(!is("yqrf1notanaddress".into(), None));
    // sixth review round, 5: the account's keys with hosts the façade is not configured with
    // (a sender's mailbox traffic would go to them) are not the account's address
    let elsewhere = w.full_address(0, flags, vec![b"evil.example".to_vec()]);
    assert!(!is(yaddr(Some(&elsewhere.to_bytes()), None, None), None));
    assert!(is_with(
        yaddr(Some(&elsewhere.to_bytes()), None, None),
        None,
        Some(vec!["evil.example".into()])
    ));
    assert!(!is_with(
        yaddr(Some(&mb), None, None),
        None,
        Some(Vec::new())
    ));
    // seventh review round, C: the flags are the account's static address's, not the
    // candidate's (before: the account's keys under any flags were confirmed), in full and
    // short form, with or without a request; and the text's prefix follows those flags
    let unflagged = w.full_address(0, 0, hosts.clone());
    let ub = unflagged.to_bytes();
    assert!(!is(yaddr(Some(&ub), None, None), None));
    let ushort = Some((0, unflagged.short()));
    assert!(!is(yaddr(None, ushort, None), Some(ub.clone())));
    assert!(!is(
        yaddr(None, ushort, Some(w.request(3, 2).to_bytes())),
        Some(ub.clone())
    ));
    // the account's short form naming its own full address but under other flags
    assert!(!is(
        yaddr(None, Some((0, mine.short())), None),
        Some(mb.clone())
    ));
    let mut p = vec![0x01u8];
    p.extend((mb.len() as u16).to_le_bytes());
    p.extend(&mb);
    let other_prefix =
        yewd_signer::yugen::bech32m_encode(&yewd_signer::yugen::yaddr_hrp(NET_REGTEST, true), &p);
    assert!(!is(other_prefix, None));
    // an earlier façade's request without its hosts: not the account's (before: the
    // candidate's own hosts were taken)
    assert!(!is_with(yaddr(Some(&mb), None, None), None, None));
    assert!(!is_with(view(&c).first_address, None, None));
    assert!(!is_with(yaddr(None, short, None), Some(mb.clone()), None));
    let _ = std::fs::remove_dir_all(&d);
}
