// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The Yugen account the engine works with (spec §4, §5.1, §9; decision record Y-W13 §5.1,
//! `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`).
//!
//! The engine holds the account's **viewing keys** only ([`ViewKeys`], from yewd's signer):
//! `nk`, `ovk_view`, `rsk`, `ivk_req`, `dkm`, `saltm` and the Falcon public key. It has no
//! Falcon signing seed, no `rkm` (so no `rk_d`: the hash-only exit and mode 1 are the signer's)
//! and no `sk_a`. The one part of `auth_d` that needs `rk_d` is `rkh_d = H_rkh(rk_d)`: the
//! signer answers it per address identifier through the façade ([`Relay`]) and the engine keeps
//! the table in its state file. Every method here that yugen-ref's `Wallet` computes from `rkm`
//! (`auth`, `request`, `full_address`, `recover_change`, `recover_static`) has its table-based
//! form on [`Account`]. **Adapted** from yugen-ref `wallet.rs` (spec §4.5's address table, one
//! hash earlier: the witness needs `rkh_d` itself).
//!
//! [`Account::from_seed`] builds the full account from a seed: the engine ycashd runs (build
//! feature `node-seed`, `-seedfd=N`), test fixtures and the specification's vectors. yewd's
//! engine (the default build) never has a seed.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};

use serde_json::{json, Value};
use yugen_ref::address::FullAddress;
use yugen_ref::falcon::{FalconSigner, Signer};
use yugen_ref::keys::{self, AccountKeys, AddrId};
use yugen_ref::note::{self, Note};
use yugen_ref::package;
use yugen_ref::params::{ADDR_FLAG_ONCHAIN, ASSET_YEC};
use yugen_ref::request::{request_key, PaymentRequest};
use yugen_ref::transfer::{self, Transfer, OREC_NOT_OWN};
use yugen_ref::wallet::Wallet;

use crate::B32;

/// The account's keys without spend authority, as yewd's signer answers them
/// (`yewd_proto::YugenViewKeys`; the same JSON, one line on the descriptor `-keysfd` names).
pub struct ViewKeys {
    pub network: u8,
    pub account: u32,
    pub nk: B32,
    pub ovk_view: B32,
    pub rsk: B32,
    pub ivk_req: B32,
    pub dkm: B32,
    pub saltm: B32,
    /// The account's Falcon-512 public key (897 bytes).
    pub falcon_pk: Vec<u8>,
    /// `BLAKE2b-256("Ycash_YugenSd_FP", account seed)`, hex: the state file's identity check.
    pub seed_fp: String,
    /// The mailbox-host deletion token of this wallet's address records.
    pub host_del_token: B32,
}

impl Drop for ViewKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for k in [&mut self.nk, &mut self.ovk_view, &mut self.rsk, &mut self.ivk_req, &mut self.dkm, &mut self.saltm, &mut self.host_del_token] {
            k.zeroize();
        }
    }
}

impl ViewKeys {
    /// Parses the signer's bundle. A field that would carry spend authority (`falcon_seed`,
    /// `rkm`, `sk_a`, `delm`, `seed`) refuses the whole bundle: the engine must not be handed one.
    pub fn from_json(v: &Value) -> Result<ViewKeys, String> {
        for bad in ["falcon_seed", "rkm", "sk_a", "delm", "seed"] {
            if v.get(bad).is_some() {
                return Err(format!("the key bundle carries {bad}: the engine takes viewing keys only"));
            }
        }
        let k = |name: &str| -> Result<B32, String> {
            let b = zeroize::Zeroizing::new(hex::decode(v[name].as_str().ok_or_else(|| format!("key bundle: {name}"))?).map_err(|_| format!("key bundle: {name}"))?);
            <B32>::try_from(b.as_slice()).map_err(|_| format!("key bundle: {name}: 32 bytes"))
        };
        let pk = hex::decode(v["falcon_pk"].as_str().ok_or("key bundle: falcon_pk")?).map_err(|_| "key bundle: falcon_pk")?;
        if pk.len() != yugen_ref::params::FALCON_PK_LEN || yugen_ref::falcon::pk_decode(&pk).is_none() {
            return Err("key bundle: falcon_pk is not a Falcon-512 public key".into());
        }
        Ok(ViewKeys {
            network: v["network"].as_u64().filter(|n| *n <= 2).ok_or("key bundle: network")? as u8,
            account: v["account"].as_u64().ok_or("key bundle: account")? as u32,
            nk: k("nk")?,
            ovk_view: k("ovk_view")?,
            rsk: k("rsk")?,
            ivk_req: k("ivk_req")?,
            dkm: k("dkm")?,
            saltm: k("saltm")?,
            falcon_pk: pk,
            seed_fp: v["seed_fp"].as_str().filter(|s| s.len() == 64).ok_or("key bundle: seed_fp")?.to_string(),
            host_del_token: k("host_del_token")?,
        })
    }
}

/// The engine's line to yewd's signer, **through the façade** (an inherited socket, `-relayfd`):
/// one JSON object per line each way. The engine asks for `rkh_d` of address identifiers and for
/// the signature of a transfer it states by its parts; the façade adds the user's intent to the
/// latter before the signer sees it. The engine never holds the signer's socket.
#[derive(Debug)]
pub struct Relay {
    r: BufReader<std::fs::File>,
    w: std::fs::File,
}

impl Relay {
    /// Takes ownership of the inherited descriptor `fd` (above 2).
    pub fn from_fd(fd: i32) -> Result<Relay, String> {
        use std::os::fd::FromRawFd;
        if fd < 3 {
            return Err("-relayfd: a descriptor above 2".into());
        }
        // the provers this process runs as children do not inherit the line to the signer
        // SAFETY: `fd` is the caller's inherited descriptor; setting a flag on it is harmless if it is not open.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        // SAFETY: the descriptor is inherited for this purpose and owned (and closed) here alone.
        let f = unsafe { std::fs::File::from_raw_fd(fd) };
        Relay::from_file(f)
    }
    /// A second handle on the same line (requests are made one at a time, each answered before
    /// the next).
    pub fn another(&self) -> Result<Relay, String> {
        Relay::from_file(self.w.try_clone().map_err(|e| format!("relay: {e}"))?)
    }
    pub fn from_file(f: std::fs::File) -> Result<Relay, String> {
        let w = f.try_clone().map_err(|e| format!("relay: {e}"))?;
        Ok(Relay { r: BufReader::new(f), w })
    }
    /// One request, one answer: `{"ok": value}` or `{"error": text}`.
    pub fn call(&mut self, req: &Value) -> Result<Value, String> {
        let mut line = req.to_string();
        line.push('\n');
        self.w.write_all(line.as_bytes()).map_err(|e| format!("relay: {e}"))?;
        let mut ans = String::new();
        let n = std::io::Read::take(&mut self.r, 1 << 26).read_line(&mut ans).map_err(|e| format!("relay: {e}"))?;
        if n == 0 {
            return Err("relay: closed (the wallet's signer is not reachable)".into());
        }
        let v: Value = serde_json::from_str(ans.trim_end()).map_err(|_| "relay: malformed answer".to_string())?;
        match v.get("error").and_then(Value::as_str) {
            Some(e) => Err(e.to_string()),
            None => v.get("ok").cloned().ok_or_else(|| "relay: malformed answer".to_string()),
        }
    }
}

pub struct Account {
    /// The account keys. In a view account `sk_a`, `rkm`, `delm` and `falcon_seed` are zero, so
    /// yugen-ref's own `Wallet::{auth, request, full_address, recover_*, build}` give wrong
    /// results on it: use this type's methods.
    pub wallet: Wallet,
    /// A full account ([`Account::from_seed`]): the account's Falcon key. A view account: a
    /// throw-away key made for this run, which signs two-dummy transfers only (deposits, which
    /// "any key" signs, spec §11.5) and never a spend.
    pub signer: Signer,
    /// Receive static-address payments only through the mailbox hosts (M3, W-7): the direct
    /// chain scan no longer tries packages.
    pub by_hosts: bool,
    /// True for [`Account::from_seed`].
    full: bool,
    /// `rkh_d` by address identifier (the state file's table, plus what this run fetched).
    rkh: RefCell<BTreeMap<[u8; 7], B32>>,
    relay: RefCell<Option<Relay>>,
    /// The mailbox-host deletion token.
    pub del_token: B32,
}

impl Account {
    /// Account 0 of `seed` on `network` (spec NET_*), with every key: ycashd's engine (feature
    /// `node-seed`), test fixtures and the specification's vectors. `None` for a seed the spec
    /// refuses.
    pub fn from_seed(seed: &[u8], network: u8) -> Option<Self> {
        let k = keys::derive_account(seed, network, 0)?;
        let signer = Signer::from_seed(&k.falcon_seed);
        let pk = signer.public_key();
        Some(Account { wallet: Wallet::new(k, pk), signer, by_hosts: false, full: true, rkh: RefCell::default(), relay: RefCell::new(None), del_token: crate::hosts::Pair::del_token(seed) })
    }
    /// The account of the signer's key bundle: it views and cannot sign a spend. `table` is the
    /// `rkh_d` table kept so far; `relay` reaches the signer for identifiers not in it.
    pub fn from_view(v: &ViewKeys, table: BTreeMap<[u8; 7], B32>, relay: Option<Relay>) -> Self {
        let k = AccountKeys {
            network: v.network,
            account: v.account,
            sk_a: [0; 32],
            nk: v.nk,
            ovk_view: v.ovk_view,
            rsk: v.rsk,
            ivk_req: v.ivk_req,
            dkm: v.dkm,
            rkm: [0; 32],
            saltm: v.saltm,
            delm: [0; 32],
            falcon_seed: [0; 32],
        };
        let mut r = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut r[..]).expect("the system random source");
        Account { wallet: Wallet::new(k, v.falcon_pk.clone()), signer: Signer::from_seed(&r), by_hosts: false, full: false, rkh: RefCell::new(table), relay: RefCell::new(relay), del_token: v.host_del_token }
    }
    /// True when this account holds only viewing keys (the engine's case).
    pub fn is_view(&self) -> bool {
        !self.full
    }
    pub fn network(&self) -> u8 {
        self.wallet.keys.network
    }
    /// The `rkh_d` table, for the state file.
    pub fn rkh_table(&self) -> BTreeMap<[u8; 7], B32> {
        self.rkh.borrow().clone()
    }
    /// One request to the signer through the façade.
    pub fn relay(&self, req: &Value) -> Result<Value, String> {
        match self.relay.borrow_mut().as_mut() {
            Some(r) => r.call(req),
            None => Err("this call has no line to the wallet's signer (-relayfd)".into()),
        }
    }
    /// Makes sure `rkh_d` of every identifier in `ids` is known, asking the signer for the
    /// missing ones (one request).
    pub fn ensure(&self, ids: &[AddrId]) -> Result<(), String> {
        if self.full {
            return Ok(());
        }
        let mut missing: Vec<AddrId> = ids.iter().filter(|d| !self.rkh.borrow().contains_key(&d.to_bytes())).copied().collect();
        missing.sort_by_key(|d| d.to_bytes());
        missing.dedup_by_key(|d| d.to_bytes());
        for chunk in missing.chunks(4096) {
            let asked: Vec<Value> = chunk.iter().map(|d| json!({"kind": d.kind, "a": d.a, "b": d.b})).collect();
            let got = self.relay(&json!({"op": "address_keys", "ids": asked}))?;
            let got = got.as_array().filter(|a| a.len() == chunk.len()).ok_or("relay: address keys: wrong count")?;
            for (d, h) in chunk.iter().zip(got) {
                let b = h.as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| <B32>::try_from(b).ok()).ok_or("relay: address keys: not 32 bytes of hex")?;
                self.rkh.borrow_mut().insert(d.to_bytes(), b);
            }
        }
        Ok(())
    }
    /// `rkh_d` of `d`. A view account must have it ([`Self::ensure`]) before this is called.
    pub fn rkh(&self, d: AddrId) -> B32 {
        if self.full {
            return self.wallet.address_keys(d).rkh_d;
        }
        *self.rkh.borrow().get(&d.to_bytes()).unwrap_or_else(|| panic!("rkh_d of {} was not fetched", hex::encode(d.to_bytes())))
    }
    /// `auth_d = H_auth(rkh_d || sig_d)` (spec §5.1).
    pub fn auth(&self, d: AddrId) -> B32 {
        keys::auth(&self.rkh(d), &keys::sigd(&self.wallet.pk, &self.wallet.address_keys(d).salt_d))
    }
    /// Payment request `(day, c)` (yugen-ref `Wallet::request`).
    pub fn request(&self, day: u32, c: u16) -> PaymentRequest {
        let d = AddrId::req(day, c);
        PaymentRequest { single_payer: true, network: self.network(), asset: ASSET_YEC, day, auth: self.auth(d), nkc: self.wallet.address_keys(d).nkc_d, k: request_key(&self.wallet.keys.ivk_req, day, c) }
    }
    /// The full address of static address `n` (yugen-ref `Wallet::full_address`).
    pub fn full_address(&self, n: u32, flags: u8, hosts: Vec<Vec<u8>>) -> FullAddress {
        let d = AddrId::stat(n);
        let a = self.wallet.address_keys(d);
        let (_, ek) = keys::kem_keypair(&a.kem_d, &a.kem_z);
        FullAddress { network: self.network(), flags, ek, auth: self.auth(d), nkc: a.nkc_d, hosts }
    }
    /// Static address `n` with the on-chain package flag and no mailbox hosts (M1).
    pub fn static_address(&self, n: u32) -> FullAddress {
        self.full_address(n, ADDR_FLAG_ONCHAIN, Vec::new())
    }
    /// Static address `n` naming its mailbox hosts (§12.1 hosts field; the short address commits to them).
    pub fn static_address_hosts(&self, n: u32, hosts: &[String]) -> FullAddress {
        self.full_address(n, ADDR_FLAG_ONCHAIN, hosts.iter().map(|h| h.as_bytes().to_vec()).collect())
    }
    /// The nullifier key of an address (for marking own notes spent).
    pub fn nk_d(&self, d: AddrId) -> yugen_ref::B32 {
        self.wallet.address_keys(d).nk_d
    }
    /// Restore of a change note (yugen-ref `Wallet::recover_change`, spec §7.4): the outgoing
    /// tag `(epoch, c)` on output `j`, the record, the commitment. The change index comes from
    /// the record, so its `rkh_d` is fetched here when the table lacks it.
    pub fn recover_change(&self, t: &Transfer, j: u8, epoch: u32, c: u32) -> Result<Option<(u32, Note)>, String> {
        let i = (j - 1) as usize;
        let k = &self.wallet.keys;
        if t.otag[i] != transfer::otag(&k.ovk_view, epoch, c) {
            return Ok(None);
        }
        let (v, n) = transfer::orec_parse(&transfer::orec_xor(&k.ovk_view, &t.cm[i], &t.orec[i]));
        if n == OREC_NOT_OWN {
            return Ok(None);
        }
        let d = AddrId::internal(n);
        self.ensure(&[d])?;
        let (auth, nkc) = (self.auth(d), self.wallet.address_keys(d).nkc_d);
        let rseed = note::rseed(&k.rsk, &t.nf[0], j, v, &note::rid(&auth, &nkc), &note::memo_hash(&[]));
        let nt = Note { asset: ASSET_YEC, v, auth, nkc, rho: note::rho_out(&t.nf[0], j), rcm: note::rcm_static(&rseed) };
        Ok((nt.cm() == t.cm[i]).then_some((n, nt)))
    }
    /// Receipt of an on-chain package for static address `n` (yugen-ref `Wallet::recover_static`, §10.3).
    pub fn recover_static(&self, t: &Transfer, j: u8, n: u32, branch_id: u32) -> Option<(Note, Vec<u8>)> {
        let i = (j - 1) as usize;
        let d = AddrId::stat(n);
        let a = self.wallet.address_keys(d);
        let (dk, _) = keys::kem_keypair(&a.kem_d, &a.kem_z);
        let plain = package::open(&dk, &t.cm[i], j, branch_id, self.network(), &t.pkg[i].as_ref()?[2..])?;
        let nt = Note { asset: ASSET_YEC, v: plain.v, auth: self.auth(d), nkc: a.nkc_d, rho: plain.rho, rcm: note::rcm_static(&plain.rseed) };
        (plain.rho == note::rho_out(&t.nf[0], j) && nt.cm() == t.cm[i]).then_some((nt, plain.memo))
    }
}
