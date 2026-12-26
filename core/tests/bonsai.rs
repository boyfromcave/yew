// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai (post-quantum scheme 3): the node's shared vectors byte for byte, and the wallet's
//! signature counter through crash, restore, an older file and two openers of one file.
#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};

use serde_json::Value;
use yew_core::bonsai::{self, BonsaiKey, BonsaiMode};
use yew_core::keys::{self, unhex};
use yew_core::params::{Network, PQREADY_BRANCH_ID};
use yew_core::pq::{self, PqKeyId, PqSeedRoot, SCHEME_BONSAI};
use yew_core::store::{Store, StoreError};
use yew_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use yew_core::wallet::{Wallet, WalletError, BONSAI_RESTORE_MARGIN};

const LIMIT: u64 = 1 << 21;
/// The chain's tip in these tests; Bonsai's first block is the one after it.
const TIP: u64 = 100;

fn load(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    serde_json::from_str(&std::fs::read_to_string(p.join(name)).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

fn mode_of(k: &Value) -> BonsaiMode {
    match k["mode"].as_u64().unwrap() {
        0 => BonsaiMode::Regular,
        1 => BonsaiMode::Custody,
        other => panic!("mode {other}"),
    }
}

/// The wallet seed of the vectors' `hd-0`.
fn hd_seed() -> Vec<u8> {
    let v = load("pq_bonsai_vectors.json");
    assert_eq!(v["keys"][0]["name"], "hd-0");
    bytes(&v["keys"][0]["walletSeed"])
}

fn wallet_at(path: &Path) -> Wallet {
    let store = Store::open(path.to_str().unwrap()).unwrap();
    active(Wallet::from_parts(store, Network::Regtest, &hd_seed(), None).unwrap())
}

/// A regtest wallet whose node has Bonsai from the block after [`TIP`].
fn active(w: Wallet) -> Wallet {
    if w.network == Network::Regtest {
        w.set_regtest_bonsai_height(Some(TIP + 1)).unwrap();
    }
    w
}

fn wallet_at_seed(seed: &[u8]) -> Wallet {
    Wallet::from_parts(
        Store::open_in_memory().unwrap(),
        Network::Regtest,
        seed,
        None,
    )
    .unwrap()
}

fn wallet_on(network: Network) -> Wallet {
    active(Wallet::from_parts(Store::open_in_memory().unwrap(), network, &hd_seed(), None).unwrap())
}

/// A wallet file in a directory of its own, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("yew-bonsai-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }
    fn file(&self) -> PathBuf {
        self.0.join("w.sqlite")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write the counter of `id` into the wallet file by hand: no function of the crate sets one.
fn set_counter(file: &Path, id: &PqKeyId, used: u64) {
    let c = rusqlite::Connection::open(file).unwrap();
    c.execute(
        "INSERT OR REPLACE INTO pq_sig_counters (scheme, hash, used, exact) VALUES (?1, ?2, ?3, 0)",
        rusqlite::params![id.scheme, id.hash.as_slice(), used as i64],
    )
    .unwrap();
}

fn used(w: &Wallet, id: &PqKeyId) -> u64 {
    w.store.pq_sig_counter(id).unwrap().unwrap().used
}

fn refusal(e: WalletError) -> &'static str {
    match e {
        WalletError::Store(StoreError::SignatureLimit(why)) => why,
        other => panic!("another error: {other}"),
    }
}

/// `keys`: wallet seed and index to the 60-byte seed, public key, key hash, script and addresses.
#[test]
fn vectors_reproduce_every_key_and_address() {
    let v = load("pq_bonsai_vectors.json");
    assert_eq!(v["format"], "ycash-pq-bonsai-vectors-1");
    assert_eq!(bytes(&v["context"]), bonsai::CONTEXT);
    let mut wallet_keys = 0;
    for k in v["keys"].as_array().unwrap() {
        let name = &k["name"];
        let index = u32::try_from(k["index"].as_u64().unwrap()).unwrap();
        let root = PqSeedRoot::from_seed(&bytes(&k["walletSeed"]));
        let seed = bonsai::derive_seed(&root, index).unwrap();
        assert_eq!(seed, arr(&k["seed"]), "{name}: seed");
        let pk = bonsai::public_key(&seed, mode_of(k)).unwrap();
        assert_eq!(pk, arr(&k["pk"]), "{name}: public key");
        let id = PqKeyId::of(SCHEME_BONSAI, &pk);
        assert_eq!(id.hash, arr(&k["keyhash"]), "{name}: key hash");
        assert_eq!(pq::pqpkh_script(&id).unwrap(), bytes(&k["script"]));
        for (net, field) in [
            (Network::Mainnet, "main"),
            (Network::Testnet, "test"),
            (Network::Regtest, "regtest"),
        ] {
            let address = keys::pq_yec_form(net, &id);
            assert_eq!(address.as_deref(), k["addresses"][field].as_str(), "{name}");
            // the wallet makes the address on the test networks only
            let made = keys::encode_pq_yec(net, &id);
            assert_eq!(made, address.filter(|_| net != Network::Mainnet), "{name}");
        }
        if mode_of(k) == BonsaiMode::Regular {
            assert_eq!(BonsaiKey::derive(&root, index).id(), id, "{name}");
        }
        // the wallet's own keys are the regular ones, at the index of an external key
        if mode_of(k) == BonsaiMode::Regular && index < 20 {
            for (net, field) in [(Network::Testnet, "test"), (Network::Regtest, "regtest")] {
                let store = Store::open_in_memory().unwrap();
                let w = Wallet::from_parts(store, net, &bytes(&k["walletSeed"]), None).unwrap();
                assert_eq!(w.bonsai_key_id(index).unwrap(), id, "{name}");
                assert_eq!(w.bonsai_key_id(index).unwrap(), id, "{name}: cached");
                let address = w.bonsai_address(index).unwrap();
                assert_eq!(Some(&*address), k["addresses"][field].as_str(), "{name}");
            }
            wallet_keys += 1;
        }
    }
    assert_eq!(wallet_keys, 3);
}

/// `spends`: a signer's signature byte for byte, by `bonsai::sign` and, for the regular key and
/// `SIGHASH_ALL`, by the wallet as a whole scriptSig. Verification agrees with the node on every row.
#[test]
fn vectors_reproduce_every_signature() {
    let v = load("pq_bonsai_vectors.json");
    let w = wallet_on(Network::Regtest);
    let id = w.bonsai_key_id(0).unwrap();
    w.start_bonsai_counter(&id, &[]).unwrap();
    let (mut signed, mut by_wallet, mut not_canonical) = (0, 0, Vec::new());
    for s in v["spends"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let script_sig = bytes(&s["scriptSig"]);
        let msg: [u8; 32] = arr(&s["digest"]);
        let Some((sig, pk)) = pq::parse_pqpkh_script_sig(&script_sig) else {
            assert!(s["signer"].is_null(), "{name}");
            continue;
        };
        let (hash_type, sig) = sig.split_last().unwrap();
        // the rows that fail the signature itself, and all the good ones
        if s["result"] == "" {
            assert_eq!(bonsai::verify(&pk, sig, &msg), Ok(true), "{name}");
            if !bonsai::is_canonical(&pk, sig, &msg) {
                not_canonical.push(name);
            }
        } else if name.starts_with("root-") || name.starts_with("context-") {
            assert_eq!(bonsai::verify(&pk, sig, &msg), Ok(false), "{name}");
        }
        let Some(signer) = s["signer"].as_str() else {
            continue;
        };
        let keys = v["keys"].as_array().unwrap();
        let k = keys.iter().find(|k| k["name"] == signer).unwrap();
        let made = bonsai::uncounted::sign(&arr(&k["seed"]), mode_of(k), &msg).unwrap();
        assert!(made == sig, "{name}: signature bytes");
        signed += 1;
        if signer == "hd-0" && *hash_type == 1 {
            let (mut tx, _) = Transaction::parse(&bytes(&s["tx"])).unwrap();
            let n = s["nIn"].as_u64().unwrap() as usize;
            let coin = &s["spent"][n];
            let branch = u32::from_str_radix(s["branchId"].as_str().unwrap(), 16).unwrap();
            let amount = coin["value"].as_i64().unwrap();
            let before = used(&w, &id);
            w.sign_bonsai_input(&mut tx, n, &bytes(&coin["script"]), amount, TIP, branch)
                .unwrap();
            assert!(tx.vin[n].script_sig == script_sig, "{name}: scriptSig");
            assert_eq!(used(&w, &id), before + 1, "{name}");
            by_wallet += 1;
        }
    }
    assert_eq!((signed, by_wallet), (10, 4));
    let second = [
        "second-counter",
        "second-counter-layer-1",
        "second-counter-layer-2",
    ];
    assert_eq!(not_canonical, second);
}

/// The library's own cases, each under its own context (the core's is fixed): the crate in this
/// build is the node's.
#[test]
fn library_known_answers() {
    let v = load("pq_bonsai_kat.json");
    let (mut signed, mut refused) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let [pk, msg, context, sig] =
            ["public_key", "message", "context", "signature"].map(|f| bytes(&c[f]));
        let valid = zpq_blake2_160::verify(&pk, &msg, &context, &sig);
        assert_eq!(valid, c["valid"], "{name}");
        refused += usize::from(!valid);
        if name == "second-counter-in-layer-0" {
            assert!(!zpq_blake2_160::is_canonical(&pk, &msg, &context, &sig));
        }
        let Some(mode) = c["mode"].as_str().filter(|_| c.get("secret").is_some()) else {
            continue;
        };
        let mode = match mode {
            "regular" => zpq_blake2_160::KeyMode::Regular,
            _ => zpq_blake2_160::KeyMode::Custody,
        };
        let mut secret = arr(&c["secret"]);
        let key = zpq_blake2_160::SigningKey::from_seed(mode, &mut secret, arr(&c["pk_seed"]));
        assert_eq!(key.public_key()[..], pk, "{name}");
        assert!(key.sign(&msg, &context).unwrap()[..] == sig, "{name}");
        signed += 1;
    }
    assert_eq!(v["cases"].as_array().unwrap().len(), 36);
    assert!(signed >= 10 && refused >= 20, "{signed} {refused}");
}

/// A key or a signature of another length, or with one bit changed, is refused.
#[test]
fn a_malformed_key_or_signature_is_refused() {
    let key = BonsaiKey::from_seed(&[3; bonsai::SEED_SIZE], BonsaiMode::Regular);
    let (pk, msg) = (key.public_key(), [5; 32]);
    let seed = [3; bonsai::SEED_SIZE];
    let sig = bonsai::uncounted::sign(&seed, BonsaiMode::Regular, &msg).unwrap();
    let refused = |pk: &[u8], sig: &[u8], msg: &[u8; 32]| {
        assert_eq!(bonsai::verify(pk, sig, msg), Ok(false));
        assert!(!bonsai::is_canonical(pk, sig, msg));
    };
    assert_eq!(bonsai::verify(&pk, &sig, &msg), Ok(true));
    assert!(bonsai::is_canonical(&pk, &sig, &msg));
    refused(&pk[..39], &sig, &msg);
    refused(&[&pk[..], &[0]].concat(), &sig, &msg);
    refused(&pk, &sig[..sig.len() - 1], &msg);
    refused(&pk, &[&sig[..], &[0]].concat(), &msg);
    refused(&[], &[], &msg);
    refused(&pk, &sig, &[6; 32]);
    let flip = |b: &[u8], at: usize| {
        let mut b = b.to_vec();
        b[at] ^= 1;
        b
    };
    refused(&flip(&pk, 0), &sig, &msg);
    refused(&flip(&pk, 39), &sig, &msg);
    refused(&pk, &flip(&sig, 0), &msg);
    refused(&pk, &flip(&sig, sig.len() - 1), &msg);
}

/// Mainnet: no key, address, counter or signature, by any wallet function. The other two make them.
#[test]
fn mainnet_is_refused() {
    let id = wallet_on(Network::Testnet).bonsai_key_id(0).unwrap();
    // even with a counter in the file
    let dir = Scratch::new("mainnet");
    drop(Store::open(dir.file().to_str().unwrap()).unwrap());
    set_counter(&dir.file(), &id, 0);
    let store = Store::open(dir.file().to_str().unwrap()).unwrap();
    let w = Wallet::from_parts(store, Network::Mainnet, &hd_seed(), None).unwrap();
    let mut tx = Transaction::new_v4();
    let script = pq::pqpkh_script(&id).unwrap();
    for (what, e) in [
        ("key", w.bonsai_key_id(0).err()),
        ("address", w.bonsai_address(0).err()),
        ("keys", w.own_bonsai_keys().err()),
        ("counter", w.start_bonsai_counter(&id, &[]).err()),
        ("signature", w.sign_bonsai_digest(&id, &[1; 32], TIP).err()),
        (
            "input",
            w.sign_bonsai_input(&mut tx, 0, &script, 1, TIP, PQREADY_BRANCH_ID)
                .err(),
        ),
    ] {
        let e = e.unwrap_or_else(|| panic!("{what} was made on mainnet"));
        let mainnet = "pqbonsai-not-active: mainnet has no Bonsai";
        assert_eq!(e.to_string(), mainnet, "{what}");
    }
    assert_eq!(used(&w, &id), 0);
}

/// The last signature is made, the next is refused, and the count stays at the limit.
#[test]
fn signing_at_the_limit_is_refused() {
    let dir = Scratch::new("limit");
    let id = wallet_at(&dir.file()).bonsai_key_id(0).unwrap();
    set_counter(&dir.file(), &id, LIMIT - 1);
    let w = wallet_at(&dir.file());
    assert_eq!(
        w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap().number,
        LIMIT
    );
    for _ in 0..2 {
        let e = w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap_err();
        assert_eq!(refusal(e), "it has no signatures left");
        assert_eq!(used(&w, &id), LIMIT);
    }
    // a new read of the history does not bring any back
    assert_eq!(w.start_bonsai_counter(&id, &[]).unwrap().used, LIMIT);
}

/// What the wallet does not sign: another wallet's key, another scheme's coin, a block without
/// post-quantum signatures. None of them uses a signature.
#[test]
fn what_is_not_an_own_bonsai_coin_is_not_signed() {
    let w = wallet_on(Network::Regtest);
    let id = w.bonsai_key_id(0).unwrap();
    w.start_bonsai_counter(&id, &[]).unwrap();
    let before = used(&w, &id);
    let foreign = PqKeyId {
        scheme: SCHEME_BONSAI,
        hash: [7; 32],
    };
    assert!(w.start_bonsai_counter(&foreign, &[]).is_err());
    assert!(w.sign_bonsai_digest(&foreign, &[1; 32], TIP).is_err());
    let v = load("pq_bonsai_vectors.json");
    let (tx, _) = Transaction::parse(&bytes(&v["spends"][0]["tx"])).unwrap();
    let own = pq::pqpkh_script(&id).unwrap();
    let falcon = pq::pqpkh_script(&PqKeyId { scheme: 2, ..id }).unwrap();
    for (n, script, branch) in [
        (0, &falcon, PQREADY_BRANCH_ID),
        (0, &own, 0x76b8_09bb),
        (9, &own, PQREADY_BRANCH_ID),
    ] {
        let mut t = tx.clone();
        assert!(w
            .sign_bonsai_input(&mut t, n, script, 1, TIP, branch)
            .is_err());
        assert_eq!(t, tx);
    }
    assert_eq!(used(&w, &id), before);
}

/// The process dies between the signature and the send: the next one opens the file at the same
/// count or a later one, never an earlier one, and signs with a new number.
#[test]
fn the_counter_survives_a_crash_before_the_send() {
    const CHILD: &str = "YEW_BONSAI_CRASH_FILE";
    if let Ok(path) = std::env::var(CHILD) {
        let w = wallet_at(Path::new(&path));
        let id = w.bonsai_key_id(0).unwrap();
        let s = w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap();
        std::fs::write(format!("{path}.number"), s.number.to_string()).unwrap();
        std::process::abort();
    }
    let dir = Scratch::new("crash");
    let file = dir.file();
    let id = {
        let w = wallet_at(&file);
        let id = w.bonsai_key_id(0).unwrap();
        w.start_bonsai_counter(&id, &[]).unwrap();
        id
    };
    let mut last = BONSAI_RESTORE_MARGIN;
    for _ in 0..2 {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_counter_survives_a_crash_before_the_send"])
            .env(CHILD, &file)
            .output()
            .unwrap();
        assert!(!out.status.success(), "the child aborts");
        let number = std::fs::read_to_string(format!("{}.number", file.display())).unwrap();
        let crashed: u64 = number.parse().unwrap();
        assert_eq!(crashed, last + 1);
        let w = wallet_at(&file);
        assert_eq!(used(&w, &id), crashed, "the count of the lost signature");
        last = w.sign_bonsai_digest(&id, &[2; 32], TIP).unwrap().number;
        assert_eq!(last, crashed + 1);
    }
}

/// Two wallets on one file sign at the same time: no number is given twice.
#[test]
fn two_wallets_on_one_file_never_share_a_number() {
    let dir = Scratch::new("two");
    let file = dir.file();
    let id = {
        let w = wallet_at(&file);
        let id = w.bonsai_key_id(0).unwrap();
        w.start_bonsai_counter(&id, &[]).unwrap();
        id
    };
    let numbers: Vec<u64> = std::thread::scope(|s| {
        let signer = || {
            let w = wallet_at(&file);
            (0..8u8)
                .map(|i| w.sign_bonsai_digest(&id, &[i; 32], TIP).unwrap().number)
                .collect::<Vec<_>>()
        };
        let threads = [s.spawn(signer), s.spawn(signer)];
        threads.map(|t| t.join().unwrap()).concat()
    });
    let mut sorted = numbers.clone();
    sorted.sort_unstable();
    let all: Vec<u64> = (1..=16).map(|i| BONSAI_RESTORE_MARGIN + i).collect();
    assert_eq!(sorted, all);
}

/// Transactions that spend coins of the wallet's key 0, signed by it, one input each.
fn own_spends(w: &Wallet, id: &PqKeyId, n: u8) -> Vec<Transaction> {
    let v = load("pq_bonsai_vectors.json");
    let (tx, _) = Transaction::parse(&bytes(&v["spends"][0]["tx"])).unwrap();
    let script = pq::pqpkh_script(id).unwrap();
    (0..n)
        .map(|i| {
            let mut t = tx.clone();
            t.vin[0].prevout.txid = [i; 32];
            w.sign_bonsai_input(&mut t, 0, &script, 1_000, TIP, PQREADY_BRANCH_ID)
                .unwrap();
            t
        })
        .collect()
}

/// A restore from the phrase signs only after the chain was read, and starts at the key's
/// signatures on chain plus the margin; another key's spends do not count.
#[test]
fn a_restore_counts_the_chain_and_adds_the_margin() {
    let old = wallet_on(Network::Regtest);
    let (id, other) = (old.bonsai_key_id(0).unwrap(), old.bonsai_key_id(1).unwrap());
    old.start_bonsai_counter(&id, &[]).unwrap();
    old.start_bonsai_counter(&other, &[]).unwrap();
    let mut chain = own_spends(&old, &id, 3);
    chain.extend(own_spends(&old, &other, 2));

    let w = wallet_on(Network::Regtest);
    let e = w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap_err();
    assert_eq!(refusal(e), "it has no signature counter");
    let c = w.start_bonsai_counter(&id, &chain).unwrap();
    assert_eq!((c.used, c.exact), (BONSAI_RESTORE_MARGIN + 3, false));
    let number = w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap().number;
    assert_eq!(number, BONSAI_RESTORE_MARGIN + 4);
    // reading the same history again neither lowers nor raises it
    assert_eq!(w.start_bonsai_counter(&id, &chain).unwrap().used, number);
    // ycash6's margin: restores of the same phrase leave the key far from its limit
    const { assert!(2 * BONSAI_RESTORE_MARGIN < LIMIT / 100) };
}

/// The count does not take a server's word for a signature. An input that names the key counts
/// unless it is proven not to be its signature: by its length, or by the digest of its own
/// transaction over a coin whose transaction was read. What cannot be checked counts, and a real
/// signature counts once, however often and in whatever it is shown.
#[test]
fn only_what_may_be_a_signature_of_the_key_is_counted() {
    let signer = wallet_on(Network::Regtest);
    let id = signer.bonsai_key_id(0).unwrap();
    signer.start_bonsai_counter(&id, &[]).unwrap();
    let script = pq::pqpkh_script(&id).unwrap();
    let pk = BonsaiKey::derive(&PqSeedRoot::from_seed(&hd_seed()), 0).public_key();
    let mut funding = Transaction::new_v4();
    funding.vin.push(TxIn::new(OutPoint {
        txid: [9; 32],
        n: 0,
    }));
    funding.vout.push(TxOut {
        value: 1_000,
        script_pubkey: script.clone(),
    });
    let coin = OutPoint {
        txid: funding.txid().unwrap(),
        n: 0,
    };
    let unsigned = |value: i64| {
        let mut t = Transaction::new_v4();
        t.vin.push(TxIn::new(coin));
        t.vout.push(TxOut {
            value,
            script_pubkey: script.clone(),
        });
        t
    };
    let mut real = unsigned(900);
    signer
        .sign_bonsai_input(&mut real, 0, &script, 1_000, TIP, PQREADY_BRANCH_ID)
        .unwrap();
    let with = |value: i64, script_sig: Vec<u8>| {
        let mut t = unsigned(value);
        t.vin[0].script_sig = script_sig;
        t
    };
    let forged = |value: i64, len: usize, hash_type: u8| {
        let mut sig = vec![value as u8; len];
        sig.push(hash_type);
        with(value, pq::pqpkh_script_sig(&sig, &pk).unwrap())
    };

    let w = wallet_on(Network::Regtest);
    w.start_bonsai_counter(&id, &[]).unwrap();
    let counted = || used(&w, &id) - BONSAI_RESTORE_MARGIN;
    let known = |c: &OutPoint| (*c == coin).then_some(1_000);
    let unknown = |_: &OutPoint| None;
    let show = |t: &Transaction, amount_of: &dyn Fn(&OutPoint) -> Option<i64>| {
        w.note_bonsai_signatures(&[(t, t.txid().unwrap())], amount_of)
            .unwrap();
        counted()
    };
    // not the length of a signature: never, with the coin or without (2,000 inputs in one)
    let mut many = forged(1, 1, 1);
    many.vin = vec![many.vin[0].clone(); 2_000];
    assert_eq!((show(&many, &known), show(&many, &unknown)), (0, 0));
    assert_eq!(show(&forged(2, 7_811, 1), &unknown), 0);
    assert_eq!(show(&forged(3, 7_813, 1), &unknown), 0);
    // the right length, the coin known: checked, and refused
    assert_eq!(show(&forged(4, 7_812, 1), &known), 0);
    // a real signature under a transaction it was not made for
    assert_eq!(show(&with(5, real.vin[0].script_sig.clone()), &known), 0);
    // what cannot be checked counts: the coin is not known, or the digest is another kind
    assert_eq!(show(&forged(6, 7_812, 1), &unknown), 1);
    assert_eq!(show(&forged(7, 7_812, 0x11), &known), 2);
    assert_eq!(show(&forged(7, 7_812, 3), &known), 3);
    // the real one, once
    assert_eq!(show(&real, &known), 4);
    assert_eq!(show(&real, &unknown), 4);
    assert_eq!(show(&with(5, real.vin[0].script_sig.clone()), &unknown), 4);
    // and nothing of another wallet's key
    let other = wallet_at_seed(&[7; 64]);
    assert_eq!(other.own_bonsai_keys().unwrap().get(&id), None);
    other
        .note_bonsai_signatures(&[(&real, real.txid().unwrap())], &known)
        .unwrap();
    let theirs = other.bonsai_key_id(0).unwrap();
    assert_eq!(
        other.start_bonsai_counter(&theirs, &[]).unwrap().used,
        BONSAI_RESTORE_MARGIN
    );
}

/// An older copy of the file is put back: the next read of the chain lifts the counter past every
/// signature the chain shows. What was signed and never confirmed stays unknown (the margin's part).
#[test]
fn an_older_file_is_lifted_by_the_chain() {
    let dir = Scratch::new("old");
    let file = dir.file();
    let id = {
        let w = wallet_at(&file);
        let id = w.bonsai_key_id(0).unwrap();
        w.start_bonsai_counter(&id, &[]).unwrap();
        id
    };
    let copy = dir.0.join("copy");
    std::fs::copy(&file, &copy).unwrap();
    let (chain, last) = {
        let w = wallet_at(&file);
        (own_spends(&w, &id, 3), used(&w, &id))
    };
    for left in ["w.sqlite-wal", "w.sqlite-shm"] {
        let _ = std::fs::remove_file(dir.0.join(left));
    }
    std::fs::copy(&copy, &file).unwrap();
    let w = wallet_at(&file);
    assert_eq!(used(&w, &id), last - 3, "the older count");
    assert_eq!(w.start_bonsai_counter(&id, &chain).unwrap().used, last);
    let number = w.sign_bonsai_digest(&id, &[1; 32], TIP).unwrap().number;
    assert_eq!(number, last + 1);
}

/// SQLite syncs the log at every commit of a connection opened as the store's is (`synchronous`
/// FULL, which the store leaves at its default): the count is on disk, not in the system's cache.
#[test]
fn a_commit_is_synced() {
    let dir = Scratch::new("sync");
    drop(wallet_at(&dir.file()));
    let c = rusqlite::Connection::open(dir.file()).unwrap();
    let level: i64 = c.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
    let journal: String = c
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!((level, journal.as_str()), (2, "wal"));
}
