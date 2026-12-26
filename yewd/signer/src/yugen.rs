// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Signing a transparent → Yugen payment as one transaction (kogany Yugen M5 YW-1; ycashd
//! `YugenSendMany`, ycash6 `doc/yugen-sendmany.md`): [`yewd_proto::YugenDepositRequest`].
//!
//! **Trust boundary.** The signer signs only what it can parse whole and check itself:
//! 1. the transaction is a version-group `0x59474e47` v4 transaction (yugen-spec 0.5.2 §15, ycash6
//!    N-TX): the Sapling v4 body with no Sapling or Sprout part and a zero Sapling value balance,
//!    then the Yugen field (transfer, proof A, proof B, each non-empty), nothing after it, every
//!    scriptSig empty ([`parse`]);
//! 2. the transfer is a leaf **deposit** ([`deposit_of`]: strict decoding as yugen-ref
//!    `Transfer::decode`; fee class 0, `FLAG_LEAFFEE`, no canary or reserved flag,
//!    `value_balance < 0`), so its fee is `BASE_FEE + LEAF_PROOF_FEE`;
//! 3. `vb_in = amount_zat + fee_zat` with `fee_zat` that fee and `amount_zat > 0`;
//! 4. every input is the wallet's own P2PKH or `TX_PQPKH` coin, bound to its prevout and signed
//!    here (no foreign input, no template); every output is the wallet's own change;
//! 5. spec §7.9 rule 1c (SPEC-220): `Σ vin = Σ vout + vb_in` exactly (ycash6 0bc06ea86
//!    `CheckLeafDepositBalance`), so the transaction's fee is the transfer's;
//! 6. the preview ([`yewd_proto::preview::yugen_deposit`]) and the outflow cap, as for
//!    [`yewd_proto::SignRequest`].
//!
//! Each input is then signed with the ZIP-243 digest extended by `hashYugen` (BLAKE2b-256,
//! personalization `ZcashYugenTxHash`, of the transfer's bytes; proofs excluded) after the
//! Sapling value balance, under the request's branch ID: ycash6 `src/script/interpreter.cpp`
//! `SignatureHash`, the digest the Yugen engine signs its own deposits with (`yewd/yugen/wallet
//! /src/tx.rs`). Published: ZIP-243 (Zcash); Original (the Ycash developers, 2026): `hashYugen`.
//!
//! 7. **the recipient** (review H-1): the request opens both output notes
//!    ([`yewd_proto::YugenOpening`]) and the signer recomputes each note commitment with
//!    yugen-ref (`note::commitment`, `rho_out(nf_1, j)`, `rcm_static(rseed)`, spec §5) against
//!    the transfer's `cm_j`. Output 1 holds `vb_in - fee` (the amount, derived here: the request's
//!    `amount_zat` must agree, it bounds nothing) and is either to the recipient's full address
//!    (its package re-sealed with `package::seal_with_coins` under the opened plaintext and
//!    compared byte for byte, spec §10) or to this wallet's own internal address, which the
//!    signer derives from its own seed (yugen-ref `keys`, account 0, Falcon key by yugen-falcon);
//!    output 2 is a zero note without a package (it moves nothing, so its change field is not
//!    read), or the wallet's own;
//! 8. the branch is the Yugen branch `0x59474e30` (yugen-ref `params::BRANCH_ID`) and no prevout
//!    is spent twice;
//! 9. the expiry is the anchor's (`expiry_height(ha) = ha + ANCHOR_WINDOW`, `ha` on the grid and
//!    in the transfer's anchor slot), which gives the signer the anchor height;
//! 10. an own note that holds value (output 1 as change, output 2 with value) is recoverable from
//!     the seed exactly as yugen-ref `Wallet::recover_change` finds it: no package, an empty memo,
//!     `rseed = PRF_rseed(rsk, nf_1, j, v, rid, memo_hash(empty))`, `orec` opening under
//!     `ovk_view` to `(v, n)`, and `otag = PRF_otag(ovk_view, epoch(ha), c)` for some
//!     `c < OTAG_SIGN_BOUND` (the engine's restore scan tries every counter below that bound in
//!     every epoch and widens past it on a hit: decision record Y-W13 §5.3);
//!     output 1 is own change only with no recipient named, or with this wallet's own static
//!     address 0 named (its full form, or a short form the given full address hashes to);
//! 11. the recipient's note: its `rseed` and the package's KEM coins are the spec's PRFs of `rsk`
//!     (§5.4 `rseed`, §10.2 `kem_coins`), so the engine chooses neither;
//! 12. the transparent change is a key of the wallet's seed (`m/44'/347'/0'/0 or 1/index`, or a
//!     post-quantum index), each index below [`OWN_INDEX_BOUND`], never an imported key.
//!
//! **What stays trusted** (yewd README, "The signer's trust model"). The address the user typed
//! reaches the signer through the façade ([`yewd_proto::YugenDepositRequest::recipient`]): a
//! compromised façade that substitutes it before the request is made is not detected (the signer
//! checks that the package and the note are the typed address's, a short address by its hash).
//! Façade-chosen and not checked: the package's bucket (spec §17.4: a wrong bucket hides the
//! payment from the recipient's normal mailbox sync until a full restore), the memo's contents,
//! the expiry and lock time beyond rule 9, the zero note's fields, the anchor height up to a
//! multiple of 4096 blocks (the anchor slot wraps: a façade that names such an anchor can still
//! pick an otag of another epoch), that the change index is the wallet's next one, and that the
//! proofs prove this transfer (the node verifies them). A wallet whose Yugen account is not its
//! phrase's (an earlier yewd's own seed, or an imported `yugenseed=` line) is checked like any
//! other: the signer holds that seed too ([`yewd_proto::Request::YugenAdoptSeed`],
//! `yugenacct.rs`, decision record Y-W13 §5.2), so rules 7, 10 and 11 read "the account seed in
//! the signer's custody" wherever they say "the seed".

use std::collections::BTreeSet;

use yew_core::build::hybrid as hybrid_sign;
use yew_core::params::{SIGHASH_ALL, YUGEN_VERSION_GROUP_ID};
use yew_core::tx::{blake2b_256, Transaction};
use yewd_proto::{
    refuse, KeyRef, Prevout, Signed, YugenDepositRequest, OTAG_SIGN_BOUND, YUGEN_LEAF_FEE_ZAT,
};

use yugen_ref::address::FullAddress;
use yugen_ref::bundle::{deposit_sighash, Outpoint};
use yugen_ref::hash::{B32, B48};
use yugen_ref::keys::AddrId;
use yugen_ref::note;
use yugen_ref::package::{associated_data, kem_coins, seal_with_coins, Plain};
use yugen_ref::params::{
    ANCHOR_GRID, ANCHOR_WINDOW, ASSET_YEC, BRANCH_ID as YUGEN_BRANCH_ID, MEMO_LEN,
};
use yugen_ref::request::{PaymentRequest, REQUEST_LEN};
use yugen_ref::transfer::{
    anchor_slot, orec_parse, orec_xor, otag, otag_epoch, transfer_hash, Transfer, TxContext,
};

use crate::sign::{bind_inputs, no, owns_input, Derived, Refused, SignerCore, MAX_MONEY};

/// The v4 overwintered header word.
const HEADER_V4: u32 = 0x8000_0004;

// The transfer encoding (yugen-ref `transfer.rs`, `params.rs`, spec 0.5.2 §7.1).
const FIXED_LEN: usize = 232;
const FLAG_PKG1: u16 = 0x0001;
const FLAG_PKG1_MEMO: u16 = 0x0004;
const FLAG_VB: u16 = 0x0010;
const FLAG_LEAFFEE: u16 = 0x0040;
/// `FLAG_CANARY | FLAG_CANARY_A | FLAG_CANARY_B`: never in a wallet's deposit.
const FLAG_CANARY_ANY: u16 = 0x0020 | 0x0080 | 0x0100;
/// `FLAG_MASK` while Falcon-1024 (`FLAG_SCHEME2`) is not enabled.
const FLAG_MASK: u16 = 0x01ff;
const PKG_FIELD_SHORT: usize = 1674;
const PKG_FIELD_LONG: usize = 2186;
const PKG_BUCKET_BITS: u32 = 8;

/// One input of a parsed Yugen transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YIn {
    pub prev: [u8; 32],
    pub n: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

/// A Yugen transaction, parsed whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YugenTx {
    pub vin: Vec<YIn>,
    pub vout: Vec<(i64, Vec<u8>)>,
    pub lock_time: u32,
    pub expiry: u32,
    pub transfer: Vec<u8>,
    pub proof_a: Vec<u8>,
    pub proof_b: Vec<u8>,
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.p.checked_add(n).filter(|e| *e <= self.b.len());
        let end = end.ok_or("truncated")?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    /// A canonical CompactSize.
    fn compact(&mut self) -> Result<u64, String> {
        let t = self.take(1)?[0];
        let (v, min) = match t {
            0..=0xfc => return Ok(t as u64),
            0xfd => (
                u16::from_le_bytes(self.take(2)?.try_into().expect("2")) as u64,
                0xfd,
            ),
            0xfe => (
                u32::from_le_bytes(self.take(4)?.try_into().expect("4")) as u64,
                0x1_0000,
            ),
            0xff => (
                u64::from_le_bytes(self.take(8)?.try_into().expect("8")),
                0x1_0000_0000,
            ),
        };
        if v < min {
            return Err("non-canonical CompactSize".into());
        }
        Ok(v)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let n = self.compact()?;
        let n = usize::try_from(n).map_err(|_| "length")?;
        Ok(self.take(n)?.to_vec())
    }
}

fn compact(o: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => o.push(n as u8),
        0xfd..=0xffff => {
            o.push(0xfd);
            o.extend((n as u16).to_le_bytes())
        }
        0x1_0000..=0xffff_ffff => {
            o.push(0xfe);
            o.extend((n as u32).to_le_bytes())
        }
        _ => {
            o.push(0xff);
            o.extend(n.to_le_bytes())
        }
    }
}

fn varbytes(o: &mut Vec<u8>, b: &[u8]) {
    compact(o, b.len() as u64);
    o.extend(b);
}

/// Parses a Yugen transaction strictly (rule 1 of the module's list).
pub fn parse(b: &[u8]) -> Result<YugenTx, String> {
    let mut r = Reader { b, p: 0 };
    if r.u32()? != HEADER_V4 {
        return Err("not a v4 overwintered transaction".into());
    }
    if r.u32()? != YUGEN_VERSION_GROUP_ID {
        return Err("not a Yugen transaction (version group 0x59474e47)".into());
    }
    let nin = r.compact()?;
    if nin == 0 || nin > b.len() as u64 {
        return Err("no inputs".into());
    }
    let mut vin = Vec::new();
    for _ in 0..nin {
        let prev: [u8; 32] = r.take(32)?.try_into().expect("32");
        let n = r.u32()?;
        let script_sig = r.bytes()?;
        let sequence = r.u32()?;
        vin.push(YIn {
            prev,
            n,
            script_sig,
            sequence,
        });
    }
    let nout = r.compact()?;
    if nout > b.len() as u64 {
        return Err("output count".into());
    }
    let mut vout = Vec::new();
    for _ in 0..nout {
        let v = r.i64()?;
        if !(0..=MAX_MONEY).contains(&v) {
            return Err(format!("output value {v} out of range"));
        }
        vout.push((v, r.bytes()?));
    }
    let lock_time = r.u32()?;
    let expiry = r.u32()?;
    if r.i64()? != 0 {
        return Err("a Sapling value balance in a Yugen transaction".into());
    }
    for part in ["Sapling spends", "Sapling outputs", "JoinSplits"] {
        if r.compact()? != 0 {
            return Err(format!("{part} in a Yugen transaction"));
        }
    }
    let transfer = r.bytes()?;
    let proof_a = r.bytes()?;
    let proof_b = r.bytes()?;
    if r.p != b.len() {
        return Err(format!("{} trailing bytes", b.len() - r.p));
    }
    if transfer.is_empty() || proof_a.is_empty() || proof_b.is_empty() {
        return Err("the Yugen field lacks its transfer or a proof".into());
    }
    if expiry == 0 {
        return Err("no expiry height".into());
    }
    Ok(YugenTx {
        vin,
        vout,
        lock_time,
        expiry,
        transfer,
        proof_a,
        proof_b,
    })
}

impl YugenTx {
    /// The consensus serialization (the inverse of [`parse`]).
    pub fn serialize(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend(HEADER_V4.to_le_bytes());
        o.extend(YUGEN_VERSION_GROUP_ID.to_le_bytes());
        compact(&mut o, self.vin.len() as u64);
        for i in &self.vin {
            o.extend(i.prev);
            o.extend(i.n.to_le_bytes());
            varbytes(&mut o, &i.script_sig);
            o.extend(i.sequence.to_le_bytes());
        }
        compact(&mut o, self.vout.len() as u64);
        for (v, s) in &self.vout {
            o.extend(v.to_le_bytes());
            varbytes(&mut o, s);
        }
        o.extend(self.lock_time.to_le_bytes());
        o.extend(self.expiry.to_le_bytes());
        o.extend(0i64.to_le_bytes());
        o.extend([0, 0, 0]);
        varbytes(&mut o, &self.transfer);
        varbytes(&mut o, &self.proof_a);
        varbytes(&mut o, &self.proof_b);
        o
    }

    /// The SIGHASH_ALL digest of input `n`: ZIP-243 under `branch_id` with `hashYugen` after the
    /// Sapling value balance (ycash6 `SignatureHash`).
    pub fn sighash(&self, n: usize, script_code: &[u8], amount: i64, branch_id: u32) -> [u8; 32] {
        zip243(
            YUGEN_VERSION_GROUP_ID,
            &self.vin,
            &self.vout,
            self.lock_time,
            self.expiry,
            Some(blake2b_256(b"ZcashYugenTxHash", &self.transfer)),
            n,
            script_code,
            amount,
            branch_id,
        )
    }
}

/// The ZIP-243 SIGHASH_ALL digest of a transparent-only v4 transaction, with `hash_yugen` (for
/// a Yugen transaction) after the value balance.
#[allow(clippy::too_many_arguments)]
fn zip243(
    group: u32,
    vin: &[YIn],
    vout: &[(i64, Vec<u8>)],
    lock_time: u32,
    expiry: u32,
    hash_yugen: Option<[u8; 32]>,
    n: usize,
    script_code: &[u8],
    amount: i64,
    branch_id: u32,
) -> [u8; 32] {
    let mut prevouts = Vec::new();
    let mut seq = Vec::new();
    for i in vin {
        prevouts.extend(i.prev);
        prevouts.extend(i.n.to_le_bytes());
        seq.extend(i.sequence.to_le_bytes());
    }
    let mut outs = Vec::new();
    for (v, s) in vout {
        outs.extend(v.to_le_bytes());
        varbytes(&mut outs, s);
    }
    let z = [0u8; 32];
    let mut m = Vec::new();
    m.extend(HEADER_V4.to_le_bytes());
    m.extend(group.to_le_bytes());
    m.extend(blake2b_256(b"ZcashPrevoutHash", &prevouts));
    m.extend(blake2b_256(b"ZcashSequencHash", &seq));
    // SIGHASH_ALL: the hash even of no outputs (ycashd GetOutputsHash)
    m.extend(blake2b_256(b"ZcashOutputsHash", &outs));
    m.extend(z); // JoinSplits
    m.extend(z); // Sapling spends
    m.extend(z); // Sapling outputs
    m.extend(lock_time.to_le_bytes());
    m.extend(expiry.to_le_bytes());
    m.extend(0i64.to_le_bytes());
    if let Some(h) = hash_yugen {
        m.extend(h);
    }
    m.extend(SIGHASH_ALL.to_le_bytes());
    let i = &vin[n];
    m.extend(i.prev);
    m.extend(i.n.to_le_bytes());
    varbytes(&mut m, script_code);
    m.extend(amount.to_le_bytes());
    m.extend(i.sequence.to_le_bytes());
    let mut personal = b"ZcashSigHash".to_vec();
    personal.extend(branch_id.to_le_bytes());
    blake2b_256(&personal, &m)
}

/// What the signer reads from a deposit's transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deposit {
    /// `-value_balance`: what enters the pool.
    pub vb_in: i64,
    /// The transfer's fee.
    pub fee: i64,
}

/// Decodes a transfer strictly (yugen-ref `Transfer::decode`) and requires a leaf deposit
/// (rule 2 of the module's list).
pub fn deposit_of(b: &[u8]) -> Result<Deposit, String> {
    if b.len() < FIXED_LEN {
        return Err("transfer truncated".into());
    }
    if b[0] != 0 {
        return Err(format!(
            "fee class {}: a wallet deposit pays the base fee class 0",
            b[0]
        ));
    }
    let flags = u16::from_le_bytes([b[2], b[3]]);
    if flags & !FLAG_MASK != 0 {
        return Err(format!("transfer flags {flags:#06x}: unknown or reserved"));
    }
    if flags & FLAG_CANARY_ANY != 0 {
        return Err("a canary transfer is not a wallet deposit".into());
    }
    if flags & FLAG_LEAFFEE == 0 {
        return Err("a leaf transfer carries FLAG_LEAFFEE (spec §7.1, SPEC-81)".into());
    }
    if flags & FLAG_VB == 0 {
        return Err("no value balance: not a deposit".into());
    }
    for j in 0..2 {
        if flags & (FLAG_PKG1_MEMO << j) != 0 && flags & (FLAG_PKG1 << j) == 0 {
            return Err("a memo flag without its package".into());
        }
    }
    if b[4..36] == b[36..68] {
        return Err("equal nullifiers".into());
    }
    let mut p = FIXED_LEN;
    let vb = i64::from_le_bytes(
        b.get(p..p + 8)
            .ok_or("transfer truncated")?
            .try_into()
            .expect("8"),
    );
    p += 8;
    if vb >= 0 {
        return Err(format!("value balance {vb}: not a deposit"));
    }
    if vb < -MAX_MONEY {
        return Err(format!("value balance {vb} out of range"));
    }
    for j in 0..2 {
        if flags & (FLAG_PKG1 << j) == 0 {
            continue;
        }
        let len = if flags & (FLAG_PKG1_MEMO << j) != 0 {
            PKG_FIELD_LONG
        } else {
            PKG_FIELD_SHORT
        };
        let pkg = b.get(p..p + len).ok_or("transfer truncated")?;
        if u16::from_le_bytes([pkg[0], pkg[1]]) >> PKG_BUCKET_BITS != 0 {
            return Err("package bucket out of range".into());
        }
        p += len;
    }
    if p != b.len() {
        return Err("trailing bytes after the transfer".into());
    }
    Ok(Deposit {
        vb_in: -vb,
        fee: YUGEN_LEAF_FEE_ZAT,
    })
}

/// The Yugen network byte of `n` (spec §2: `NET_MAIN`, `NET_TEST`, `NET_REGTEST`).
pub fn yugen_network(n: yew_core::params::Network) -> u8 {
    match n {
        yew_core::params::Network::Mainnet => yugen_ref::params::NET_MAIN,
        yew_core::params::Network::Testnet => yugen_ref::params::NET_TEST,
        yew_core::params::Network::Regtest => yugen_ref::params::NET_REGTEST,
    }
}

/// What a typed recipient names: a full address, or a short address `(flags, short)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Typed {
    Full(FullAddress),
    Short(u8, B32),
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(v: &[u8]) -> u32 {
    const G: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut c = 1u32;
    for &x in v {
        let b = c >> 25;
        c = ((c & 0x1ff_ffff) << 5) ^ x as u32;
        for (i, g) in G.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                c ^= g;
            }
        }
    }
    c
}

fn hrp_expand(h: &str) -> Vec<u8> {
    let mut v: Vec<u8> = h.bytes().map(|x| x >> 5).collect();
    v.push(0);
    v.extend(h.bytes().map(|x| x & 31));
    v
}

fn regroup(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let (mut acc, mut n, mut out) = (0u32, 0u32, Vec::new());
    for &x in data {
        acc = (acc << from) | x as u32;
        n += from;
        while n >= to {
            n -= to;
            out.push(((acc >> n) & ((1 << to) - 1)) as u8);
        }
        acc &= (1 << n) - 1;
    }
    if pad {
        if n > 0 {
            out.push(((acc << (to - n)) & ((1 << to) - 1)) as u8);
        }
    } else if n >= from || acc != 0 {
        return None;
    }
    Some(out)
}

/// Bech32m (BIP 350) without BIP 173's 90-character limit (a full Yugen address is longer), as
/// the Yugen engine's `yaddr.rs` reads it: `(hrp, payload bytes)`.
fn bech32m_decode(s: &str) -> Option<(String, Vec<u8>)> {
    if s.to_lowercase() != s && s.to_uppercase() != s {
        return None;
    }
    let s = s.to_lowercase();
    let i = s.rfind('1')?;
    if i < 1 || s.len() - i < 7 {
        return None;
    }
    let d: Vec<u8> = s[i + 1..]
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let mut e = hrp_expand(&s[..i]);
    e.extend(&d);
    if polymod(&e) != 0x2bc8_30a3 {
        return None;
    }
    Some((s[..i].to_string(), regroup(&d[..d.len() - 6], 5, 8, false)?))
}

/// Bech32m encoding (the inverse of [`bech32m_decode`]; tests and the canonical-form check).
pub fn bech32m_encode(hrp: &str, data: &[u8]) -> String {
    let d = regroup(data, 8, 5, true).expect("padded");
    let mut e = hrp_expand(hrp);
    e.extend(&d);
    e.extend([0u8; 6]);
    let p = polymod(&e) ^ 0x2bc8_30a3;
    let mut s = String::from(hrp);
    s.push('1');
    s.extend(d.iter().map(|&x| CHARSET[x as usize] as char));
    s.extend((0..6).map(|i| CHARSET[((p >> (5 * (5 - i))) & 31) as usize] as char));
    s
}

/// The Yugen address text form's prefix (the engine's `yaddr::hrp`, decision P-1).
pub fn yaddr_hrp(network: u8, scheme2: bool) -> String {
    let n = match network {
        yugen_ref::params::NET_MAIN => "",
        yugen_ref::params::NET_TEST => "t",
        _ => "r",
    };
    format!("yq{n}{}", if scheme2 { 'k' } else { 'f' })
}

/// Reads a typed recipient the way the Yugen engine's `static_output` does: the Yugen address
/// text form (form byte `0x01` full or `0x00` short, an optional payment request after it, which
/// a deposit does not use) or a full address as hex (spec §12.1), on `network`.
pub fn parse_typed(typed: &str, network: u8) -> Result<Typed, String> {
    parse_typed_parts(typed, network).map(|(t, _)| t)
}

/// [`parse_typed`] with the payment-request part of the text form (form bit `0x02`: the 122
/// bytes of spec §9.1 after the static part), as the engine's `yaddr.rs` reads it: the request
/// is of this network and of the address's scheme, and nothing follows it.
pub fn parse_typed_parts(
    typed: &str,
    network: u8,
) -> Result<(Typed, Option<PaymentRequest>), String> {
    let t = typed.trim();
    if let Some((h, p)) = bech32m_decode(t) {
        let scheme2 = h.ends_with('k');
        if h != yaddr_hrp(network, scheme2) {
            return Err("a Yugen address of another network or prefix".into());
        }
        let (&form, q) = p.split_first().ok_or("an empty Yugen address")?;
        if form & !0x03 != 0 {
            return Err("a Yugen address of an unknown form".into());
        }
        let (stat, rest) = if form & 0x01 != 0 {
            let n = q
                .get(..2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
                .ok_or("Yugen address: length")?;
            let b = q.get(2..2 + n).ok_or("Yugen address: length")?;
            let a = FullAddress::from_bytes(b).ok_or("Yugen address: full address refused")?;
            if a.network != network {
                return Err("a Yugen address of another network".into());
            }
            (Typed::Full(a), &q[2 + n..])
        } else {
            let b = q.get(..34).ok_or("Yugen address: length")?;
            if b[0] != yugen_ref::params::ADDR_VERSION
                || b[1] & !yugen_ref::address::addr_flags_accepted() != 0
            {
                return Err("Yugen address: short address refused".into());
            }
            (Typed::Short(b[1], b[2..].try_into().expect("32")), &q[34..])
        };
        let (req, rest) = if form & 0x02 != 0 {
            let b = rest.get(..REQUEST_LEN).ok_or("Yugen address: length")?;
            let r = PaymentRequest::from_bytes(b).ok_or("Yugen address: request refused")?;
            if r.network != network || (b[0] & yugen_ref::params::REQ_SCHEME2 != 0) != scheme2 {
                return Err("Yugen address: request disagrees with the address".into());
            }
            (Some(r), &rest[REQUEST_LEN..])
        } else {
            (None, rest)
        };
        if !rest.is_empty() {
            return Err("Yugen address: trailing bytes".into());
        }
        return Ok((stat, req));
    }
    let b = hex::decode(t).map_err(|_| "not a Yugen address".to_string())?;
    let a = FullAddress::from_bytes(&b).ok_or("full address refused (spec §12.1)")?;
    if a.network != network {
        return Err("a full address of another network".into());
    }
    Ok((Typed::Full(a), None))
}

pub(crate) fn hex_n<const N: usize>(what: &str, s: &str) -> Result<[u8; N], Refused> {
    hex::decode(s)
        .ok()
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or_else(|| (refuse::MALFORMED, format!("{what}: not {N} bytes of hex")))
}

/// One opened output, its commitment recomputed and compared with the transfer's.
struct Opened {
    v: u64,
    rseed: B32,
    auth: B32,
    nkc: B48,
    rho: B48,
    memo: Vec<u8>,
}

fn open_output(o: &yewd_proto::YugenOpening, t: &Transfer, j: u8) -> Result<Opened, Refused> {
    let rseed = hex_n::<32>("opening rseed", &o.rseed)?;
    let auth = hex_n::<32>("opening auth", &o.auth)?;
    let nkc = hex_n::<48>("opening nkc", &o.nkc)?;
    let memo = hex::decode(&o.memo)
        .map_err(|_| (refuse::MALFORMED, "opening memo: not hex".to_string()))?;
    if !memo.is_empty() && memo.len() != MEMO_LEN {
        return no(refuse::MALFORMED, "opening memo: empty or 512 bytes");
    }
    if o.v > MAX_MONEY as u64 {
        return no(refuse::GATE, format!("output {j}: value out of range"));
    }
    let rho = yugen_ref::note::rho_out(&t.nf[0], j);
    let rcm = yugen_ref::note::rcm_static(&rseed);
    let cm = yugen_ref::note::commitment(ASSET_YEC, o.v, &auth, &nkc, &rho, &rcm);
    if cm != t.cm[j as usize - 1] {
        return no(
            refuse::GATE,
            format!("output {j}: the opening is not the transfer's note commitment"),
        );
    }
    Ok(Opened {
        v: o.v,
        rseed,
        auth,
        nkc,
        rho,
        memo,
    })
}

/// The largest transparent change index (`m/44'/347'/0'/{0,1}/index`) and post-quantum key index
/// a deposit's change may use. The signer does not track the wallet's next index, so this is a
/// fixed bound: it keeps change away from indices no gap-limit restore (yew-core `GAP_LIMIT`)
/// would reach after any realistic history, and from every imported key (`IMPORTED_CHAIN`,
/// `IMPORTED_PQ_BASE`); within it, that the index is the wallet's next one is the façade's.
pub const OWN_INDEX_BOUND: u32 = 100_000;

/// The payment requests of one issue day the own-address check tries (fifth review round, I):
/// the engine counts requests per day from 0.
pub const OWN_REQUEST_C_MAX: u16 = 1024;

/// The flags of the account's static address 0 (the engine's `Account::full_address` for its
/// own address, and the first address [`SignerCore::yugen_view_keys`] answers): on-chain
/// packages, the default signature scheme (seventh review round, C).
pub const OWN_ADDRESS_FLAGS: u8 = yugen_ref::params::ADDR_FLAG_ONCHAIN;

/// The Yugen engine's seed fingerprint (`yewd-yugen` `store.rs` `seed_fingerprint`, ycashd
/// `FingerprintHex`): `BLAKE2b-256(personal "Ycash_YugenSd_FP", seed)`, hex.
pub fn yugen_seed_fp(seed: &[u8]) -> String {
    hex::encode(
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"Ycash_YugenSd_FP")
            .hash(seed)
            .as_bytes(),
    )
}

/// Opens an earlier yewd's `legacy-seed.sealed` content (hex of `nonce (12) || ciphertext`,
/// ChaCha20-Poly1305 under `BLAKE2b-256(personal "Ycash_YugenWrap_", the phrase's Yugen seed)`,
/// decision record Y-W12 item 5) with the phrase's Yugen seed `derived_hex`: the seed it holds.
pub fn open_legacy_sealed(
    derived_hex: &str,
    blob_hex: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Refused> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    let derived = zeroize::Zeroizing::new(
        hex::decode(derived_hex).map_err(|_| (refuse::FAILED, "Yugen seed".to_string()))?,
    );
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    k.copy_from_slice(
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"Ycash_YugenWrap_")
            .hash(&derived)
            .as_bytes(),
    );
    let b = hex::decode(blob_hex.trim())
        .map_err(|_| (refuse::MALFORMED, "yugensealed: not hex".to_string()))?;
    if b.len() < 12 {
        return no(refuse::MALFORMED, "yugensealed: truncated");
    }
    let plain = ChaCha20Poly1305::new(Key::from_slice(&k[..]))
        .decrypt(Nonce::from_slice(&b[..12]), &b[12..])
        .map(zeroize::Zeroizing::new)
        .map_err(|_| {
            (
                refuse::FAILED,
                "yugensealed: not sealed under this wallet's phrase".to_string(),
            )
        })?;
    if !(32..=64).contains(&plain.len()) {
        return no(refuse::MALFORMED, "yugensealed: not a Yugen seed");
    }
    Ok(plain)
}

/// The anchor height a transfer's slot names in a block at `h`, on a network whose Yugen
/// activation height is `activation` (spec §8.1; the engine's `scan::resolve_anchor`, which
/// its restore scan resolves the epoch with).
pub fn otag_anchor(slot: u8, h: u32, activation: u32) -> Option<u32> {
    let mut ha = h.checked_sub(1)? / ANCHOR_GRID * ANCHOR_GRID;
    while ha >= activation && h - ha <= ANCHOR_WINDOW {
        if anchor_slot(ha) == slot {
            return Some(ha);
        }
        ha = ha.checked_sub(ANCHOR_GRID)?;
    }
    None
}

impl SignerCore {
    /// The account the counter record is kept for: the fingerprint of the account seed in
    /// custody (refused while locked).
    pub(crate) fn otag_account(&self) -> Result<String, Refused> {
        let seed = self.yugen_seed()?;
        let bytes = zeroize::Zeroizing::new(
            hex::decode(&*seed).map_err(|_| (refuse::FAILED, "Yugen seed".to_string()))?,
        );
        Ok(yugen_seed_fp(&bytes))
    }

    /// [`yewd_proto::Request::YugenOtagReport`] (Y-W13 §5.3, finding G): the account's tags on
    /// chain in `r.epoch`, from the transfers the façade read from its node. Each must be this
    /// account's `otag` for its counter in the epoch of its transfer's anchor; the record then
    /// follows them from its top as far as a chain with no step above the gap reaches
    /// ([`crate::yugenotag::extend`]). Answers the epoch's top.
    ///
    /// Seventh review round, B: for an epoch the record holds completely (above its
    /// `born_epoch`, [`crate::yugenotag`]) the report is not followed and its hits are not
    /// read: tags of the account on chain above the top there are not this signer's (a
    /// deposit someone who holds the outgoing viewing key paid for), and following them would
    /// let such deposits use the epoch up. The answer says which case applied.
    pub fn yugen_otag_report(
        &self,
        r: &yewd_proto::YugenOtagReport,
    ) -> Result<yewd_proto::YugenOtagState, Refused> {
        if r.hits.len() > yewd_proto::YUGEN_OTAG_REPORT_MAX {
            return no(
                refuse::MALFORMED,
                format!(
                    "more than {} hits in one report",
                    yewd_proto::YUGEN_OTAG_REPORT_MAX
                ),
            );
        }
        let account = self.otag_account()?;
        let complete = |book: &mut crate::yugenotag::OtagBook| -> Result<_, Refused> {
            Ok(if book.complete(&account, r.epoch)? {
                Some(yewd_proto::YugenOtagState {
                    top: book.top(&account, r.epoch)?,
                    complete: true,
                })
            } else {
                None
            })
        };
        if let Some(s) = complete(&mut self.otag.lock().unwrap_or_else(|e| e.into_inner()))? {
            return Ok(s);
        }
        let ovk = self.own_yugen_wallet()?.keys.ovk_view;
        let mut seen = Vec::with_capacity(r.hits.len());
        for (k, h) in r.hits.iter().enumerate() {
            let bad = |m: &str| (refuse::GATE, format!("report hit {k}: {m}"));
            if !(1..=2).contains(&h.j) {
                return Err(bad("an output is 1 or 2"));
            }
            let b = hex::decode(&h.transfer).map_err(|_| bad("transfer: not hex"))?;
            let t = Transfer::decode(&b).map_err(|_| bad("transfer: does not decode"))?;
            let ha = otag_anchor(t.anchor_slot, h.height, r.activation)
                .ok_or_else(|| bad("the transfer's anchor slot names no anchor at its height"))?;
            if otag_epoch(ha) != r.epoch {
                return Err(bad("the transfer's anchor is in another epoch"));
            }
            if otag(&ovk, r.epoch, h.c) != t.otag[h.j as usize - 1] {
                return Err(bad("the tag is not this account's at the counter named"));
            }
            seen.push(h.c);
        }
        let mut book = self.otag.lock().unwrap_or_else(|e| e.into_inner());
        // a signature between the two locks may have made the epoch complete
        if let Some(s) = complete(&mut book)? {
            return Ok(s);
        }
        let top = book.top(&account, r.epoch)?;
        let new_top = crate::yugenotag::extend(top, &seen);
        // eighth review round, 4: the record's first contact sets `born_epoch` from the
        // façade's tip, so a record that never signs stops following reports after this epoch
        book.reported(&account, r.epoch, new_top, r.tip)?;
        Ok(yewd_proto::YugenOtagState {
            top: new_top,
            complete: false,
        })
    }

    /// Yugen account 0 of the account seed in the signer's custody (the adopted one, Y-W13
    /// §5.2, else the phrase's, decision N-A2), its Falcon key by yugen-falcon (spec §4, §5.1).
    pub(crate) fn own_yugen_wallet(&self) -> Result<yugen_ref::wallet::Wallet, Refused> {
        let seed = self.yugen_seed()?;
        let mut bytes = zeroize::Zeroizing::new(
            hex::decode(&*seed).map_err(|_| (refuse::FAILED, "Yugen seed".to_string()))?,
        );
        let k = yugen_ref::keys::derive_account(&bytes, yugen_network(self.network), 0)
            .ok_or_else(|| (refuse::FAILED, "Yugen seed refused (spec §4)".to_string()))?;
        zeroize::Zeroize::zeroize(&mut *bytes);
        let signer = yugen_ref::falcon::Signer::from_seed(&k.falcon_seed);
        let pk = yugen_ref::falcon::FalconSigner::public_key(&signer);
        Ok(yugen_ref::wallet::Wallet::new(k, pk))
    }

    /// Rule 7 (review H-1): the two output notes. Returns the amount output 1 pays (the note's
    /// value) and what output 2 returns to this wallet (`0` for the zero note); together with the
    /// fee they are `vb_in`. `ha` is the anchor height (rule 9).
    fn check_recipient(
        &self,
        r: &YugenDepositRequest,
        t: &Transfer,
        d: &Deposit,
        ha: u32,
    ) -> Result<(i64, i64), Refused> {
        let net = yugen_network(self.network);
        let [o1, o2] =
            <&[yewd_proto::YugenOpening; 2]>::try_from(r.outputs.as_slice()).map_err(|_| {
                (
                    refuse::MALFORMED,
                    "a deposit opens exactly its two outputs".to_string(),
                )
            })?;
        let a = open_output(o1, t, 1)?;
        let b = open_output(o2, t, 2)?;
        // pool conservation of a deposit (two dummy spends): v_1 + v_2 + fee = vb_in
        if (a.v as i128) + (b.v as i128) + d.fee as i128 != d.vb_in as i128 {
            return no(refuse::GATE, "the outputs and the fee are not the deposit");
        }
        if a.v == 0 {
            return no(refuse::GATE, "output 1 pays nothing");
        }
        // the Yugen account of the seed in the signer's custody (the phrase's, or the adopted
        // one: Y-W13 §5.2)
        let w = self.own_yugen_wallet()?;
        let nf1 = t.nf[0];
        // rule 10: an own note that holds value is recoverable from the seed (yugen-ref
        // `Wallet::recover_change`, which a restore runs for every c < OTAG_SIGN_BOUND of the
        // anchor's epoch: Y-W13 §5.3)
        let own = |o: &yewd_proto::YugenOpening, x: &Opened, j: u8| -> Result<(), Refused> {
            let i = j as usize - 1;
            let n = o.change.ok_or_else(|| {
                (
                    refuse::GATE,
                    format!("output {j} is neither the recipient's nor this wallet's"),
                )
            })?;
            // the outgoing record's "not own" marker: a restore reads no change index from it
            if n == yugen_ref::transfer::OREC_NOT_OWN {
                return no(
                    refuse::GATE,
                    format!("output {j}: change index {n} is not one a restore reads"),
                );
            }
            let dd = AddrId::internal(n);
            let (auth, nkc) = (w.auth(dd), w.address_keys(dd).nkc_d);
            if (auth, nkc) != (x.auth, x.nkc) {
                return no(
                    refuse::GATE,
                    format!("output {j} is not this wallet's change address {n}"),
                );
            }
            if t.pkg[i].is_some() {
                return no(
                    refuse::GATE,
                    format!("output {j}: a package on a change note"),
                );
            }
            if !x.memo.is_empty() {
                return no(refuse::GATE, format!("output {j}: a memo on a change note"));
            }
            let rid = note::rid(&auth, &nkc);
            if x.rseed != note::rseed(&w.keys.rsk, &nf1, j, x.v, &rid, &note::memo_hash(&[])) {
                return no(
                    refuse::GATE,
                    format!("output {j}: the change note's rseed is not the seed's (spec §5.4)"),
                );
            }
            let ovk = &w.keys.ovk_view;
            if orec_parse(&orec_xor(ovk, &t.cm[i], &t.orec[i])) != (x.v, n) {
                return no(
                    refuse::GATE,
                    format!("output {j}: the outgoing record does not open to the change note"),
                );
            }
            let epoch = otag_epoch(ha);
            if !(0..OTAG_SIGN_BOUND).any(|c| otag(ovk, epoch, c) == t.otag[i]) {
                return no(
                    refuse::GATE,
                    format!(
                        "output {j}: the outgoing tag is not one a restore finds (epoch {epoch}, \
                         counter below {OTAG_SIGN_BOUND})"
                    ),
                );
            }
            Ok(())
        };
        // output 1: the recipient's, or this wallet's own change
        if o1.change.is_some() {
            // rule 7c: a recipient named with own change is this wallet's own address only
            if let Some(typed) = r.recipient.as_deref() {
                let d0 = AddrId::stat(0);
                let mine = (w.auth(d0), w.address_keys(d0).nkc_d);
                let full = r
                    .recipient_full
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| FullAddress::from_bytes(&b));
                let is_mine = match parse_typed(typed, net)
                    .map_err(|e| (refuse::GATE, format!("recipient: {e}")))?
                {
                    Typed::Full(f) => (f.auth, f.nkc) == mine,
                    Typed::Short(flags, sa) => full.is_some_and(|f| {
                        f.network == net
                            && f.flags == flags
                            && f.short() == sa
                            && (f.auth, f.nkc) == mine
                    }),
                };
                if !is_mine {
                    return no(
                        refuse::GATE,
                        "output 1 is this wallet's change, but the recipient is not this wallet's own Yugen address",
                    );
                }
            }
            own(o1, &a, 1)?;
        } else {
            let typed = r.recipient.as_deref().ok_or_else(|| {
                (
                    refuse::GATE,
                    "output 1 pays an address and the request names no recipient".to_string(),
                )
            })?;
            let full_hex = r.recipient_full.as_deref().ok_or_else(|| {
                (
                    refuse::MALFORMED,
                    "the recipient's full address is missing".to_string(),
                )
            })?;
            let full = hex::decode(full_hex)
                .ok()
                .and_then(|b| FullAddress::from_bytes(&b))
                .filter(|f| f.network == net)
                .ok_or_else(|| {
                    (
                        refuse::MALFORMED,
                        "the recipient's full address is refused".to_string(),
                    )
                })?;
            match parse_typed(typed, net).map_err(|e| (refuse::GATE, format!("recipient: {e}")))? {
                Typed::Full(f) if f == full => {}
                Typed::Short(flags, sa) if full.flags == flags && full.short() == sa => {}
                _ => {
                    return no(
                        refuse::GATE,
                        "the deposit's full address is not the recipient's",
                    )
                }
            }
            if (a.auth, a.nkc) != (full.auth, full.nkc) {
                return no(refuse::GATE, "output 1 is not to the recipient's address");
            }
            let pkg = t.pkg[0].as_deref().ok_or_else(|| {
                (
                    refuse::GATE,
                    "output 1 has no package for the recipient".to_string(),
                )
            })?;
            let coins = hex_n::<32>("opening kem_coins", o1.kem_coins.as_deref().unwrap_or(""))?;
            let ad = associated_data(&t.cm[0], 1, r.branch_id, net);
            let plain = Plain {
                v: a.v,
                rho: a.rho,
                rseed: a.rseed,
                memo: a.memo.clone(),
            }
            .encode();
            // rule 11: rseed and the KEM coins are the spec's PRFs of rsk (§5.4, §10.2), so the
            // engine chooses neither (no covert channel in them)
            let rid = note::rid(&full.auth, &full.nkc);
            let want = note::rseed(&w.keys.rsk, &nf1, 1, a.v, &rid, &note::memo_hash(&a.memo));
            if a.rseed != want || coins != kem_coins(&w.keys.rsk, &ad, &plain) {
                return no(
                    refuse::GATE,
                    "output 1: rseed or the KEM coins are not the seed's (spec §5.4, §10.2)",
                );
            }
            let sealed = seal_with_coins(&full.ek, &coins, &ad, &plain);
            if sealed.as_deref() != Some(&pkg[2..]) {
                return no(
                    refuse::GATE,
                    "output 1's package is not the opened note sealed to the recipient",
                );
            }
        }
        // output 2: a zero note without a package moves nothing (whatever its change field
        // says); a note with value is this wallet's own change
        if b.v != 0 {
            own(o2, &b, 2)?;
        } else if t.pkg[1].is_some() {
            return no(refuse::GATE, "output 2: a package on the zero note");
        }
        Ok((a.v as i64, b.v as i64))
    }
}

impl SignerCore {
    /// [`yewd_proto::Request::YugenViewKeys`] (decision record Y-W13 §5.1): the account's keys
    /// without the Falcon signing seed, `rkm`, `sk_a` or `delm`.
    pub fn yugen_view_keys(&self) -> Result<yewd_proto::YugenViewKeys, Refused> {
        use yewd_proto::Secret;
        let seed = self.yugen_seed()?;
        let bytes = zeroize::Zeroizing::new(
            hex::decode(&*seed).map_err(|_| (refuse::FAILED, "Yugen seed".to_string()))?,
        );
        let w = self.own_yugen_wallet()?;
        let k = &w.keys;
        let key = |b: &B32| Secret::new(hex::encode(b));
        let del = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"YugenDelToken\0\0\0")
            .hash(&bytes);
        Ok(yewd_proto::YugenViewKeys {
            network: k.network,
            account: k.account,
            nk: key(&k.nk),
            ovk_view: key(&k.ovk_view),
            rsk: key(&k.rsk),
            ivk_req: key(&k.ivk_req),
            dkm: key(&k.dkm),
            saltm: key(&k.saltm),
            falcon_pk: hex::encode(&w.pk),
            seed_fp: yugen_seed_fp(&bytes),
            host_del_token: Secret::new(hex::encode(del.as_bytes())),
            first_address: {
                let flags = OWN_ADDRESS_FLAGS;
                let b = w.full_address(0, flags, Vec::new()).to_bytes();
                // the engine's text form (`yaddr.rs`): form byte 0x01 (full), length, bytes
                let mut p = vec![0x01u8];
                p.extend((b.len() as u16).to_le_bytes());
                p.extend(b);
                let scheme2 = flags & yugen_ref::params::ADDR_FLAG_SCHEME2 != 0;
                bech32m_encode(&yaddr_hrp(k.network, scheme2), &p)
            },
        })
    }

    /// [`yewd_proto::Request::YugenRecipientKey`] (seventh review round, A2): the short hash
    /// of the static address `typed` names, so that the façade compares recipients, not
    /// texts: a full address, its short form, either with a payment request, upper or lower
    /// case (bech32m reads both) and the hex form all give one key. No key of the account is
    /// used.
    pub fn yugen_recipient_key(&self, typed: &str) -> Result<yewd_proto::YugenRecipient, Refused> {
        let net = yugen_network(self.network);
        let (stat, req) = parse_typed_parts(typed, net)
            .map_err(|e| (refuse::MALFORMED, format!("recipient: {e}")))?;
        let key = match stat {
            Typed::Full(a) => hex::encode(a.short()),
            Typed::Short(_, sa) => hex::encode(sa),
        };
        Ok(yewd_proto::YugenRecipient {
            key,
            request: req.is_some(),
        })
    }

    /// [`yewd_proto::Request::YugenOwnAddress`] (fifth review round, I): true when `a.address`
    /// is static address 0 of the account in custody, in full form (the whole full address,
    /// its encapsulation key and hosts included, recomputed here with the hosts the façade is
    /// configured with, `a.hosts`) or in short form (with
    /// `a.full`, the full address it names, recomputed the same way), and its payment request,
    /// if any, is one of the account's (`day` from the request, counter below
    /// [`OWN_REQUEST_C_MAX`]). Anything that does not parse is not the account's.
    ///
    /// Seventh review round, C: the address flags (and the text's prefix, which follows them)
    /// are the ones the account's static address is derived with ([`OWN_ADDRESS_FLAGS`], as
    /// [`Self::yugen_view_keys`]' first address and the engine's), never the candidate's own: the
    /// account's keys under other flags (no on-chain package, say) are not its address. A
    /// request without the façade's hosts (`hosts: None`, an earlier façade) is answered "not
    /// the account's".
    pub fn yugen_own_address(&self, a: &yewd_proto::YugenOwnAddress) -> Result<bool, Refused> {
        let net = yugen_network(self.network);
        let w = self.own_yugen_wallet()?;
        // sixth review round, 5: the hosts are the façade's configured ones; an address naming
        // other hosts (where a sender's mailbox traffic would go) is not the account's
        let Some(given) = a.hosts.as_ref() else {
            return Ok(false);
        };
        let hrp = yaddr_hrp(
            net,
            OWN_ADDRESS_FLAGS & yugen_ref::params::ADDR_FLAG_SCHEME2 != 0,
        );
        if bech32m_decode(a.address.trim()).map(|(h, _)| h) != Some(hrp) {
            return Ok(false);
        }
        let Ok((stat, req)) = parse_typed_parts(&a.address, net) else {
            return Ok(false);
        };
        let own = w.full_address(
            0,
            OWN_ADDRESS_FLAGS,
            given.iter().map(|x| x.as_bytes().to_vec()).collect(),
        );
        let mine = |f: &FullAddress| f.network == net && *f == own;
        let stat_ok = match stat {
            Typed::Full(f) => mine(&f),
            Typed::Short(flags, sa) => {
                flags == OWN_ADDRESS_FLAGS
                    && a.full
                        .as_deref()
                        .and_then(|h| hex::decode(h).ok())
                        .and_then(|b| FullAddress::from_bytes(&b))
                        .is_some_and(|f| f.flags == flags && f.short() == sa && mine(&f))
            }
        };
        if !stat_ok {
            return Ok(false);
        }
        Ok(match req {
            None => true,
            Some(r) => (0..OWN_REQUEST_C_MAX).any(|c| w.request(r.day, c) == r),
        })
    }

    /// [`yewd_proto::Request::YugenAddressKeys`]: `rkh_d` of each identifier. `rk_d` itself
    /// never leaves the signer.
    pub fn yugen_address_keys(
        &self,
        ids: &[yewd_proto::YugenAddrId],
    ) -> Result<Vec<String>, Refused> {
        if ids.len() > yewd_proto::YUGEN_ADDRESS_KEYS_MAX {
            return no(
                refuse::MALFORMED,
                format!(
                    "at most {} address identifiers a request",
                    yewd_proto::YUGEN_ADDRESS_KEYS_MAX
                ),
            );
        }
        if let Some(d) = ids.iter().find(|d| d.kind > yugen_ref::keys::KIND_INTERNAL) {
            return no(
                refuse::MALFORMED,
                format!("address identifier kind {}: unknown (spec §4.3)", d.kind),
            );
        }
        let w = self.own_yugen_wallet()?;
        Ok(ids
            .iter()
            .map(|d| {
                let d = AddrId {
                    kind: d.kind,
                    a: d.a,
                    b: d.b,
                };
                hex::encode(w.address_keys(d).rkh_d)
            })
            .collect())
    }
}

impl SignerCore {
    /// The Yugen deposit request (the module's rules 1–8, then the signatures).
    pub fn sign_yugen_deposit(&self, r: &YugenDepositRequest) -> Result<Signed, Refused> {
        let raw = hex::decode(&r.tx).map_err(|e| (refuse::MALFORMED, format!("tx: {e}")))?;
        let mut y = parse(&raw).map_err(|e| (refuse::MALFORMED, format!("tx: {e}")))?;
        // the transparent view every other check reads (yew-core's parser): it must agree
        let (tx, _) =
            Transaction::parse(&raw).map_err(|e| (refuse::MALFORMED, format!("tx: {e}")))?;
        let agrees = tx.shielded.yugen
            && tx.vin.len() == y.vin.len()
            && tx.vout.len() == y.vout.len()
            && tx
                .vin
                .iter()
                .zip(&y.vin)
                .all(|(a, b)| a.prevout.txid == b.prev && a.prevout.n == b.n)
            && tx
                .vout
                .iter()
                .zip(&y.vout)
                .all(|(a, b)| a.value == b.0 && a.script_pubkey == b.1);
        if !agrees {
            return no(refuse::MALFORMED, "tx: the two parsers disagree");
        }
        if y.vin.iter().any(|i| !i.script_sig.is_empty()) {
            return no(refuse::MALFORMED, "tx: an input is already signed");
        }
        // rule 8: the Yugen branch only, every prevout once
        if r.branch_id != YUGEN_BRANCH_ID {
            return no(
                refuse::GATE,
                format!(
                    "branch {:#010x}: a Yugen deposit is signed for the Yugen branch {YUGEN_BRANCH_ID:#010x} only",
                    r.branch_id
                ),
            );
        }
        let mut seen = BTreeSet::new();
        if !y.vin.iter().all(|i| seen.insert((i.prev, i.n))) {
            return no(refuse::MALFORMED, "tx: a prevout is spent twice");
        }
        let d = deposit_of(&y.transfer).map_err(|e| (refuse::GATE, format!("transfer: {e}")))?;
        let t = Transfer::decode(&y.transfer)
            .map_err(|e| (refuse::GATE, format!("transfer: {e:?}")))?;
        if r.fee_zat != YUGEN_LEAF_FEE_ZAT || d.fee != r.fee_zat {
            return no(
                refuse::GATE,
                format!(
                    "the transfer fee is {} zat, the request says {}",
                    d.fee, r.fee_zat
                ),
            );
        }
        // rule 9: the anchor height is the one the expiry names (the engine's `expiry_height`:
        // anchor + ANCHOR_WINDOW), on the grid and in the transfer's anchor slot
        let ha = y
            .expiry
            .checked_sub(ANCHOR_WINDOW)
            .filter(|h| h % ANCHOR_GRID == 0 && anchor_slot(*h) == t.anchor_slot);
        let Some(ha) = ha else {
            return no(
                refuse::GATE,
                format!(
                    "expiry {}: not the anchor's expiry height (anchor slot {}, spec §8)",
                    y.expiry, t.anchor_slot
                ),
            );
        };
        // rule 7: the amount is the recipient's opened note, never the caller's number
        let (amount, back) = self.check_recipient(r, &t, &d, ha)?;
        if r.amount_zat != amount || amount + back + r.fee_zat != d.vb_in {
            return no(
                refuse::GATE,
                format!(
                    "the deposit is {} zat and pays {amount} zat, the request says {} + the fee {}",
                    d.vb_in, r.amount_zat, r.fee_zat
                ),
            );
        }
        // every input the wallet's own P2PKH or TX_PQPKH coin, signed here
        let prevouts = bind_inputs(&tx, r.inputs.iter().map(|i| &i.prevout))?;
        let mut derived = Vec::with_capacity(tx.vin.len());
        for (i, (inp, script)) in r.inputs.iter().zip(&prevouts).enumerate() {
            if !matches!(inp.key, KeyRef::Bip32 { .. } | KeyRef::Pq { .. }) {
                return no(
                    refuse::GATE,
                    format!("input {i}: a Yugen deposit spends the wallet's own P2PKH or post-quantum coins only"),
                );
            }
            let dk = self
                .derive(&inp.key)?
                .ok_or_else(|| (refuse::KEY_MISMATCH, format!("input {i}: no key derived")))?;
            owns_input(&inp.key, &dk, script, None)
                .map_err(|m| (refuse::KEY_MISMATCH, format!("input {i}: {m}")))?;
            derived.push(dk);
        }
        // every output the wallet's own change
        let mut own: BTreeSet<u32> = BTreeSet::new();
        for o in &r.own_outputs {
            let (_, spk) = y.vout.get(o.n as usize).ok_or_else(|| {
                (
                    refuse::KEY_MISMATCH,
                    format!("own output {} does not exist", o.n),
                )
            })?;
            // rule 12: change to a seed-derived key a restore discovers, never an imported one
            let derived_key = match o.key {
                KeyRef::Bip32 { chain, index } => chain <= 1 && index < OWN_INDEX_BOUND,
                KeyRef::Pq { index, .. } => index < OWN_INDEX_BOUND,
                _ => false,
            };
            if !derived_key {
                return no(
                    refuse::GATE,
                    format!(
                        "output {}: a deposit's change goes to a key of the wallet's seed \
                         (m/44'/347'/0'/0 or 1/index, or a post-quantum index, below {OWN_INDEX_BOUND}), \
                         never an imported key",
                        o.n
                    ),
                );
            }
            let ok = o.bond_locktime.is_none()
                && match self.derive(&o.key)? {
                    Some(Derived::T(_, pk)) if matches!(o.key, KeyRef::Bip32 { .. }) => {
                        yew_core::script::p2pkh_script(&yew_core::keys::hash160(&pk)) == *spk
                    }
                    Some(Derived::Pq(k)) if matches!(o.key, KeyRef::Pq { .. }) => {
                        yew_core::pq::pqpkh_script(&k.id()).as_deref() == Some(&spk[..])
                    }
                    _ => false,
                };
            if !ok {
                return no(
                    refuse::KEY_MISMATCH,
                    format!("output {} is not paid to the named key", o.n),
                );
            }
            own.insert(o.n);
        }
        if own.len() != y.vout.len() {
            return no(
                refuse::GATE,
                "a Yugen deposit's transparent outputs are the wallet's own change only",
            );
        }
        // SPEC-220: Σ vin = Σ vout + vb_in, exactly
        let sin: i128 = r.inputs.iter().map(|i| i.prevout.amount_zat as i128).sum();
        let sout: i128 = y.vout.iter().map(|o| o.0 as i128).sum();
        if sin != sout + d.vb_in as i128 {
            return no(
                refuse::GATE,
                format!("spec §7.9 rule 1c (SPEC-220): inputs {sin} zat, change {sout} plus the deposit {} (change below the dust threshold is an output too, never left to the fee)", d.vb_in),
            );
        }
        // the preview, recomputed from the bytes
        let full: Vec<Prevout> = r.inputs.iter().map(|i| i.prevout.clone()).collect();
        let signed: BTreeSet<u32> = (0..tx.vin.len() as u32).collect();
        let want = yewd_proto::preview::yugen_deposit(
            yewd_proto::preview::compute(self.network, &tx, &full, &signed, &own),
            amount,
        );
        if let Some(diff) = yewd_proto::preview::difference(&want, &r.preview) {
            return no(
                refuse::PREVIEW_MISMATCH,
                format!("the preview disagrees with the bytes: {diff}"),
            );
        }
        // the outflow is exactly the amount and the fee (derived above); the caller's cap is a
        // further bound, never a looser one
        if want.outflow_zat != amount + back + r.fee_zat || want.outflow_zat > r.outflow_cap_zat {
            return no(
                refuse::OUTFLOW,
                format!(
                    "the wallet would pay {} zat beyond its own outputs, above the cap {} zat",
                    want.outflow_zat, r.outflow_cap_zat
                ),
            );
        }
        // decision record yugen-bundler-first, rule 6: the transfer hash a bundle deposit's
        // dep_sighash covers, recomputed from the checked transfer (spec §7.3); a bundle
        // deposit input is final with lock time 0 (spec §15.5)
        let net = yugen_network(self.network);
        let bundle = match &r.bundle {
            None => None,
            Some(c) => {
                let arr = |h: &str, what: &str| -> Result<Vec<u8>, Refused> {
                    hex::decode(h).map_err(|_| (refuse::MALFORMED, format!("bundle: {what}")))
                };
                let anchor_root: B48 = arr(&c.anchor_root, "anchor_root")?
                    .try_into()
                    .map_err(|_| (refuse::MALFORMED, "bundle: anchor_root".to_string()))?;
                let anchor_block_hash: B32 = arr(&c.anchor_block_hash, "anchor_block_hash")?
                    .try_into()
                    .map_err(|_| (refuse::MALFORMED, "bundle: anchor_block_hash".to_string()))?;
                if y.lock_time != 0 || y.vin.iter().any(|i| i.sequence != 0xffff_ffff) {
                    return no(
                        refuse::GATE,
                        "bundle: a deposit in a bundle has lock time 0 and final inputs (spec §15.5)",
                    );
                }
                let mut vout = Vec::new();
                compact(&mut vout, y.vout.len() as u64);
                for (v, s) in &y.vout {
                    vout.extend(v.to_le_bytes());
                    varbytes(&mut vout, s);
                }
                let ctx = TxContext {
                    branch_id: r.branch_id,
                    network: net,
                    anchor_height: ha,
                    anchor_root,
                    anchor_block_hash,
                    vout,
                };
                Some(transfer_hash(&t, &ctx))
            }
        };
        // the counter record (Y-W13 §5.3, finding G): each output's tag is this account's
        // `otag` at exactly the epoch's next counter (none skipped, fifth review round, J;
        // none below the top or twice, sixth review round, 7, as for a transfer:
        // [`crate::yugenotag::admit`]); held until the new top is written, before the
        // signatures leave
        let epoch = otag_epoch(ha);
        let account = self.otag_account()?;
        let ovk = self.own_yugen_wallet()?.keys.ovk_view;
        let mut book = self.otag.lock().unwrap_or_else(|e| e.into_inner());
        let top = book.top(&account, epoch)?;
        let mut new_top = top;
        for (i, tag) in t.otag.iter().enumerate() {
            if new_top >= OTAG_SIGN_BOUND || otag(&ovk, epoch, new_top) != *tag {
                return no(
                    refuse::GATE,
                    format!(
                        "output {}: the outgoing tag is not this account's at counter {new_top} in \
                         epoch {epoch}, the next this signer signs (below {OTAG_SIGN_BOUND}; none \
                         skipped, none signed or seen on chain twice: decision record Y-W13 §5.3)",
                        i + 1
                    ),
                );
            }
            new_top += 1;
        }
        let sig_of = |dk: &Derived, digest: [u8; 32]| -> Result<Vec<u8>, Refused> {
            Ok(match dk {
                Derived::T(sk, pk) => {
                    yew_core::script::p2pkh_script_sig(&hybrid_sign::ecdsa(digest, sk), pk)
                }
                Derived::Pq(k) => {
                    let mut sig = k.sign(&digest);
                    sig.push(SIGHASH_ALL as u8);
                    yew_core::pq::pqpkh_script_sig(&sig, k.public_key())
                        .map_err(|e| (refuse::FAILED, e.to_string()))?
                }
                // a Yugen deposit never spends a Bonsai coin (CL-18 step 4)
                Derived::Bonsai(_) => {
                    return no(
                        refuse::KEY_MISMATCH,
                        "A Yugen deposit does not spend a Bonsai coin",
                    )
                }
            })
        };
        // decision record yugen-bundler-first, rule 6: for a bundle, the same transaction with
        // every input signed over dep_sighash (spec §15.5)
        let bundle_tx = match &bundle {
            None => None,
            Some(th) => {
                let outpoints: Vec<Outpoint> = y
                    .vin
                    .iter()
                    .map(|i| Outpoint {
                        txid: i.prev,
                        index: i.n,
                    })
                    .collect();
                let mut b = y.clone();
                for (i, dk) in derived.iter().enumerate() {
                    let digest = deposit_sighash(
                        r.branch_id,
                        net,
                        th,
                        &outpoints,
                        i as u32,
                        r.inputs[i].prevout.amount_zat as u64,
                        &prevouts[i],
                    );
                    b.vin[i].script_sig = sig_of(dk, digest)?;
                }
                Some(hex::encode(b.serialize()))
            }
        };
        // sign every input: ZIP-243 + hashYugen, the script code the prevout's script
        let mut sighashes = Vec::with_capacity(y.vin.len());
        for (i, dk) in derived.iter().enumerate() {
            let script = &prevouts[i];
            let digest = y.sighash(i, script, r.inputs[i].prevout.amount_zat, r.branch_id);
            y.vin[i].script_sig = sig_of(dk, digest)?;
            sighashes.push(Some(hex::encode(digest)));
        }
        book.signed(&account, epoch, ha, new_top)?;
        drop(book);
        Ok(Signed {
            tx: hex::encode(y.serialize()),
            sighashes,
            bundle_tx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deposit transfer: fee class 0, FLAG_VB | FLAG_LEAFFEE and package 1 (`memo`: long).
    pub fn transfer(vb: i64, memo: bool) -> Vec<u8> {
        let mut f = FLAG_VB | FLAG_LEAFFEE | FLAG_PKG1;
        if memo {
            f |= FLAG_PKG1_MEMO;
        }
        let mut t = vec![0u8, 7];
        t.extend(f.to_le_bytes());
        t.extend([1u8; 32]);
        t.extend([2u8; 32]);
        t.resize(FIXED_LEN, 3);
        t.extend(vb.to_le_bytes());
        let mut pkg = vec![0x05, 0x00];
        pkg.resize(
            if memo {
                PKG_FIELD_LONG
            } else {
                PKG_FIELD_SHORT
            },
            9,
        );
        t.extend(pkg);
        t
    }

    fn ytx(vin: usize, vout: Vec<(i64, Vec<u8>)>, t: Vec<u8>) -> YugenTx {
        YugenTx {
            vin: (0..vin)
                .map(|k| YIn {
                    prev: [k as u8 + 1; 32],
                    n: k as u32,
                    script_sig: vec![],
                    sequence: 0xffff_ffff,
                })
                .collect(),
            vout,
            lock_time: 0,
            expiry: 1234,
            transfer: t,
            proof_a: vec![0xaa; 5],
            proof_b: vec![0xbb; 3],
        }
    }

    #[test]
    fn parse_round_trips_and_refuses_other_shapes() {
        let y = ytx(2, vec![(5, vec![0x51])], transfer(-300_000, false));
        let b = y.serialize();
        assert_eq!(parse(&b).unwrap(), y);
        // yew-core reads the same transparent part
        let (t, _) = Transaction::parse(&b).unwrap();
        assert!(t.shielded.yugen && t.vin.len() == 2 && t.vout[0].value == 5);
        // trailing byte, Sapling group id, Sapling value balance, an empty proof
        let mut x = b.clone();
        x.push(0);
        assert!(parse(&x).unwrap_err().contains("trailing"));
        let mut x = b.clone();
        x[4..8].copy_from_slice(&0x892f_2085u32.to_le_bytes());
        assert!(parse(&x).is_err());
        let mut z = y.clone();
        z.proof_b.clear();
        assert!(parse(&z.serialize()).is_err());
        let mut z = y.clone();
        z.vin.clear();
        assert!(parse(&z.serialize()).is_err());
        let vb_at = b.len() - varlen(&y.proof_b) - varlen(&y.proof_a) - varlen(&y.transfer) - 3 - 8;
        let mut x = b.clone();
        x[vb_at] = 1;
        assert!(parse(&x).unwrap_err().contains("Sapling value balance"));
    }

    fn varlen(t: &[u8]) -> usize {
        let mut o = Vec::new();
        varbytes(&mut o, t);
        o.len()
    }

    #[test]
    fn deposit_of_is_strict() {
        assert_eq!(
            deposit_of(&transfer(-300_000, false)).unwrap(),
            Deposit {
                vb_in: 300_000,
                fee: YUGEN_LEAF_FEE_ZAT
            }
        );
        assert!(deposit_of(&transfer(-300_000, true)).is_ok());
        // a withdrawal, fee class 1, no LEAFFEE, a canary, a trailing byte, a short package
        assert!(deposit_of(&transfer(300_000, false)).is_err());
        let mut t = transfer(-300_000, false);
        t[0] = 1;
        assert!(deposit_of(&t).unwrap_err().contains("fee class"));
        let mut t = transfer(-300_000, false);
        t[2] &= !(FLAG_LEAFFEE as u8);
        assert!(deposit_of(&t).unwrap_err().contains("LEAFFEE"));
        let mut t = transfer(-300_000, false);
        t[2] |= 0x20;
        assert!(deposit_of(&t).unwrap_err().contains("canary"));
        let mut t = transfer(-300_000, false);
        t[3] |= 0x02;
        assert!(deposit_of(&t).unwrap_err().contains("reserved"));
        let mut t = transfer(-300_000, false);
        t.push(0);
        assert!(deposit_of(&t).is_err());
        let mut t = transfer(-300_000, false);
        t.pop();
        assert!(deposit_of(&t).is_err());
        let mut t = transfer(-300_000, false);
        t[36..68].copy_from_slice(&[1u8; 32]);
        assert!(deposit_of(&t).unwrap_err().contains("nullifiers"));
    }

    /// Without `hashYugen` and with the Sapling group id the digest is yew-core's ZIP-243 one
    /// (the shared part is checked against the implementation every other signature uses).
    #[test]
    fn digest_is_zip243_plus_hash_yugen() {
        let script = yew_core::script::p2pkh_script(&[7u8; 20]);
        let y = ytx(2, vec![(5, script.clone())], transfer(-300_000, false));
        let mut sap = Transaction::parse(&y.serialize()).unwrap().0;
        sap.version_group_id = yew_core::params::SAPLING_VERSION_GROUP_ID;
        sap.shielded = Default::default();
        let want = sap
            .sighash(1, &script, 9_000, SIGHASH_ALL, 0x6d5b_7a31)
            .unwrap();
        let got = zip243(
            yew_core::params::SAPLING_VERSION_GROUP_ID,
            &y.vin,
            &y.vout,
            0,
            1234,
            None,
            1,
            &script,
            9_000,
            0x6d5b_7a31,
        );
        assert_eq!(got, want);
        // the Yugen digest binds the transfer
        let a = y.sighash(0, &script, 9_000, 0x6d5b_7a31);
        let mut y2 = y.clone();
        y2.transfer = transfer(-300_001, false);
        assert_ne!(a, y2.sighash(0, &script, 9_000, 0x6d5b_7a31));
        // but not the proofs (the txid does not cover them either, N-D7)
        let mut y3 = y.clone();
        y3.proof_a = vec![1];
        assert_eq!(a, y3.sighash(0, &script, 9_000, 0x6d5b_7a31));
    }

    /// The Yugen engine's digest for the same transaction (`yewd/yugen/wallet/src/tx.rs`
    /// `sighash_vector`): the two implementations agree byte for byte.
    #[test]
    fn engine_digest_vector() {
        let y = YugenTx {
            vin: vec![
                YIn {
                    prev: [1; 32],
                    n: 0,
                    script_sig: vec![],
                    sequence: 0xffff_ffff,
                },
                YIn {
                    prev: [2; 32],
                    n: 7,
                    script_sig: vec![],
                    sequence: 0xffff_ffff,
                },
            ],
            vout: vec![(244_400, vec![0x53, 0x54])],
            lock_time: 0,
            expiry: 1234,
            transfer: (0u8..240).collect(),
            proof_a: vec![0xaa; 3],
            proof_b: vec![0xbb; 2],
        };
        assert_eq!(
            hex::encode(y.sighash(1, &[0x52], 100_000, 0x6d5b_7a31)),
            "d70781605bb810487cc808f60c8b764cf775395a088be9d2a367c417193c7520"
        );
    }
}
