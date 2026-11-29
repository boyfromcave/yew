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
//! Not checked here: which note the deposit creates (the recipient's address, sealed in the
//! transfer and bound by its proofs). The engine builds it; the node verifies the proofs. What
//! the signer guarantees is how much leaves the wallet and that nothing but change comes back.

use std::collections::BTreeSet;

use yew_core::build::hybrid as hybrid_sign;
use yew_core::params::{SIGHASH_ALL, YUGEN_VERSION_GROUP_ID};
use yew_core::tx::{blake2b_256, Transaction};
use yewd_proto::{refuse, KeyRef, Prevout, Signed, YugenDepositRequest, YUGEN_LEAF_FEE_ZAT};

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

impl SignerCore {
    /// The Yugen deposit request (the module's rules 1–6, then the signatures).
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
        let d = deposit_of(&y.transfer).map_err(|e| (refuse::GATE, format!("transfer: {e}")))?;
        if r.fee_zat != YUGEN_LEAF_FEE_ZAT || d.fee != r.fee_zat {
            return no(
                refuse::GATE,
                format!(
                    "the transfer fee is {} zat, the request says {}",
                    d.fee, r.fee_zat
                ),
            );
        }
        if r.amount_zat <= 0 || r.amount_zat.checked_add(r.fee_zat) != Some(d.vb_in) {
            return no(
                refuse::GATE,
                format!(
                    "the deposit is {} zat, the request says {} + the fee {}",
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
            r.amount_zat,
        );
        if let Some(diff) = yewd_proto::preview::difference(&want, &r.preview) {
            return no(
                refuse::PREVIEW_MISMATCH,
                format!("the preview disagrees with the bytes: {diff}"),
            );
        }
        if want.outflow_zat > r.outflow_cap_zat {
            return no(
                refuse::OUTFLOW,
                format!(
                    "the wallet would pay {} zat beyond its own outputs, above the cap {} zat",
                    want.outflow_zat, r.outflow_cap_zat
                ),
            );
        }
        // sign every input: ZIP-243 + hashYugen, the script code the prevout's script
        let mut sighashes = Vec::with_capacity(y.vin.len());
        for (i, dk) in derived.into_iter().enumerate() {
            let script = &prevouts[i];
            let digest = y.sighash(i, script, r.inputs[i].prevout.amount_zat, r.branch_id);
            y.vin[i].script_sig = match dk {
                Derived::T(sk, pk) => {
                    yew_core::script::p2pkh_script_sig(&hybrid_sign::ecdsa(digest, &sk), &pk)
                }
                Derived::Pq(k) => {
                    let mut sig = k.sign(&digest);
                    sig.push(SIGHASH_ALL as u8);
                    yew_core::pq::pqpkh_script_sig(&sig, k.public_key())
                        .map_err(|e| (refuse::FAILED, e.to_string()))?
                }
            };
            sighashes.push(Some(hex::encode(digest)));
        }
        Ok(Signed {
            tx: hex::encode(y.serialize()),
            sighashes,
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
