// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Signing a Yugen transfer that spends this account's notes: a payment inside the pool or a
//! withdrawal ([`yewd_proto::YugenTransferRequest`]; decision record Y-W13 §5.1,
//! `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`).
//!
//! **Published** (yugen-spec §7.7, the signer rule): "a signer MUST recompute the whole transfer
//! ... and refuse to sign if any byte differs". Here the signer never sees the caller's bytes:
//! it is given the parts (two spends, two outputs, the anchor, the value balance, the context's
//! `vout`, the outgoing-tag counters), rebuilds the transfer with the reference builder
//! (yugen-ref `Wallet::build`) over the account keys in its own custody, signs the digest of
//! its own bytes and answers them. What it checks first:
//!
//! 1. the Yugen branch `0x59474e30`; exactly two spends, at least one a note (two dummies make
//!    a deposit, which is [`yewd_proto::Request::SignYugenDeposit`]'s); fee class 0 and
//!    `FLAG_LEAFFEE` are set here, never taken from the caller, so the fee is the leaf fee;
//! 2. a spent note is stated by its address identifier, value, `rho` and `rcm`: the commitment
//!    and the nullifier are computed with this account's `auth_d`, `nkc_d` and `nk_d` for that
//!    identifier, so a spend is always of this account (a false value or opening gives a
//!    nullifier and a commitment the node's proof check refuses; nothing is lost);
//! 3. **the intent**, as the façade has it from the user ([`yewd_proto::YugenIntent`]):
//!    - `send`: no value balance and no transparent output; output 1 holds exactly the amount
//!      and is to the typed Yugen address: its full address, the record a short address hashes
//!      to (spec §12.2), or the payment request the typed string carries, never one it does
//!      not carry; a static output's memo is the typed memo padded to 512 bytes (spec §10.1), a
//!      request takes none (§9.2); output 2 is this account's change;
//!    - `withdraw`: both outputs are this account's change, the value balance is the amount,
//!      and the context's `vout` is exactly one output of the amount to the script of the typed
//!      transparent address, which the signer derives itself (yew-core
//!      `parse_yec_destination`);
//! 4. conservation on the stated values (spec §7.9): `Σ spends = Σ outputs + fee + vb_out`;
//! 5. own change that holds value uses an outgoing-tag counter below
//!    [`yewd_proto::OTAG_SIGN_BOUND`] (Y-W13 §5.3: every such counter is in the table a restore
//!    builds) and a change index a restore can read (not the record's "not own" marker); and
//!    **both** outputs' counters are the epoch's next ones, one past the highest this signer
//!    has signed or seen on chain, none skipped and none signed twice ([`crate::yugenotag`],
//!    finding G; sixth review round, 7), so a restore by the spec's own gap finds them and no
//!    two outputs share a tag. Its
//!    `rseed`, outgoing record and tag are the builder's, so they are the seed's by
//!    construction; so are a recipient's `rseed` and KEM coins.
//!
//! The signature is `yugen-falcon` scheme version 1 over `sig_digest(transfer_hash)` (spec §7.3,
//! §7.4; **Published**: round-3 Falcon-512, Fouque et al. 2020, as fixed by `yugen-falcon`). The
//! reference builder signs the digest of the transfer it made, which has no `FLAG_LEAFFEE`: the
//! account key never signs that one. The builder is given a signer without a key
//! ([`NoKey`]); the account key signs once, the digest of the leaf-fee transfer.
//!
//! **What stays trusted.** The intent itself: it reaches the signer through the façade, so a
//! compromised façade that substitutes the recipient or the amount before the request is made
//! is not detected (decision record §3 "Residual"). Not checked, because nothing of the
//! account's value depends on it: that the anchor is a real one (a false root, block hash or
//! height is in the transfer hash and the proof, and the node refuses it), the dummy counter,
//! the outgoing-tag counter of a note that is not own change with value, and that the request
//! or the address record is still the recipient's current one.

use yewd_proto::{
    refuse, YugenIntent, YugenOut, YugenSpend, YugenTransferRequest, YugenTransferSigned, OTAG_GAP,
    OTAG_SIGN_BOUND, YUGEN_LEAF_FEE_ZAT,
};
use yugen_ref::address::FullAddress;
use yugen_ref::falcon::{self, FalconSigner, Sig};
use yugen_ref::keys::{AddrId, KIND_INTERNAL};
use yugen_ref::note::Note;
use yugen_ref::params::{
    ANCHOR_GRID, ASSET_YEC, BRANCH_ID as YUGEN_BRANCH_ID, FALCON_N, FALCON_NONCE_LEN,
    FALCON_SIG_LEN, MEMO_LEN, TREE_DEPTH,
};
use yugen_ref::registry::Registry;
use yugen_ref::request::PaymentRequest;
use yugen_ref::transfer::{self, Transfer, FLAG_LEAFFEE, OREC_NOT_OWN};
use yugen_ref::wallet::{BuildParams, Output, Spend};

use crate::sign::{no, Refused, SignerCore, MAX_MONEY};
use crate::yugen::{hex_n, parse_typed_parts, yugen_network, Typed};

/// The reference builder's signer argument, without a key: it answers a well-formed signature
/// of zeros, which is discarded (see the module's text).
struct NoKey;

impl FalconSigner for NoKey {
    fn public_key(&self) -> Vec<u8> {
        Vec::new()
    }
    fn sign_digest(&mut self, _digest: &[u8; 64]) -> Vec<u8> {
        falcon::sig_encode(&Sig {
            nonce: [0u8; FALCON_NONCE_LEN],
            s2: vec![0i16; FALCON_N],
        })
        .expect("a zero signature encodes")
    }
}

fn gate<T>(m: impl Into<String>) -> Result<T, Refused> {
    no(refuse::GATE, m)
}

/// The typed memo as a static output carries it: empty for none, else padded with zeros to 512
/// bytes (spec §10.1; the engine's `memo_pad`).
fn memo_pad(memo: &str) -> Result<Vec<u8>, Refused> {
    if memo.is_empty() {
        return Ok(Vec::new());
    }
    if memo.len() > MEMO_LEN {
        return gate(format!("memo longer than {MEMO_LEN} bytes"));
    }
    let mut b = memo.as_bytes().to_vec();
    b.resize(MEMO_LEN, 0);
    Ok(b)
}

/// The consensus serialisation of one transparent output (`vout` with one entry).
fn one_vout(value: u64, script: &[u8]) -> Vec<u8> {
    let mut o = vec![1u8];
    o.extend(value.to_le_bytes());
    // a transparent output script is far below 253 bytes; the general form is kept exact
    match script.len() {
        n @ 0..=0xfc => o.push(n as u8),
        n => {
            o.push(0xfd);
            o.extend((n as u16).to_le_bytes());
        }
    }
    o.extend(script);
    o
}

impl SignerCore {
    /// [`yewd_proto::Request::SignYugenTransfer`] (the module's rules, then the signature).
    pub fn sign_yugen_transfer(
        &self,
        r: &YugenTransferRequest,
    ) -> Result<YugenTransferSigned, Refused> {
        let net = yugen_network(self.network);
        if r.branch_id != YUGEN_BRANCH_ID {
            return gate(format!(
                "branch {:#010x}: a Yugen transfer is signed for the Yugen branch {YUGEN_BRANCH_ID:#010x} only",
                r.branch_id
            ));
        }
        let [s1, s2] = <&[YugenSpend; 2]>::try_from(r.spends.as_slice())
            .map_err(|_| (refuse::MALFORMED, "a transfer has two spends".to_string()))?;
        let [o1, o2] = <&[YugenOut; 2]>::try_from(r.outputs.as_slice())
            .map_err(|_| (refuse::MALFORMED, "a transfer has two outputs".to_string()))?;
        if !r.anchor_height.is_multiple_of(ANCHOR_GRID) {
            return gate(format!(
                "anchor height {}: not on the anchor grid (spec §8)",
                r.anchor_height
            ));
        }
        let anchor_root = hex_n::<48>("anchor root", &r.anchor_root)?;
        let anchor_block_hash = hex_n::<32>("anchor block hash", &r.anchor_block_hash)?;
        let vout =
            hex::decode(&r.vout).map_err(|_| (refuse::MALFORMED, "vout: not hex".to_string()))?;
        if r.value_balance < 0 {
            return gate("a negative value balance is a deposit: sign_yugen_deposit signs those");
        }
        if r.value_balance > MAX_MONEY {
            return gate("value balance out of range");
        }
        if !matches!(s1, YugenSpend::Note { .. }) && !matches!(s2, YugenSpend::Note { .. }) {
            return gate(
                "two dummy spends make a deposit: sign_yugen_deposit signs those, with its own checks",
            );
        }
        // the account in the signer's custody (refused while locked)
        let w = self.own_yugen_wallet()?;
        // rule 2: the spends, each of this account's address `d`
        let mut spent: u128 = 0;
        let mut spends = Vec::with_capacity(2);
        for (i, s) in [s1, s2].into_iter().enumerate() {
            spends.push(match s {
                YugenSpend::Dummy { c } => Spend::Dummy { c: *c },
                YugenSpend::Note { d, v, rho, rcm } => {
                    if d.kind > KIND_INTERNAL {
                        return no(
                            refuse::MALFORMED,
                            format!("spend {}: address identifier kind {}", i + 1, d.kind),
                        );
                    }
                    if *v > MAX_MONEY as u64 {
                        return gate(format!("spend {}: value out of range", i + 1));
                    }
                    let d = AddrId {
                        kind: d.kind,
                        a: d.a,
                        b: d.b,
                    };
                    spent += *v as u128;
                    Spend::Note {
                        d,
                        note: Note {
                            asset: ASSET_YEC,
                            v: *v,
                            auth: w.auth(d),
                            nkc: w.address_keys(d).nkc_d,
                            rho: hex_n::<48>("spend rho", rho)?,
                            rcm: hex_n::<32>("spend rcm", rcm)?,
                        },
                        // the position and the path are witness material: no byte of the
                        // transfer or of its hash depends on them
                        pos: 0,
                        path: Box::new([[[0u8; 48]; 3]; TREE_DEPTH]),
                    }
                }
            });
        }
        // the outputs, each well formed before the builder (which asserts) sees it
        let mut paid: u128 = 0;
        let mut outputs = Vec::with_capacity(2);
        for (i, o) in [o1, o2].into_iter().enumerate() {
            let j = i + 1;
            let v = match o {
                YugenOut::Static { v, .. }
                | YugenOut::Request { v, .. }
                | YugenOut::Change { v, .. } => *v,
            };
            if v > MAX_MONEY as u64 {
                return gate(format!("output {j}: value out of range"));
            }
            paid += v as u128;
            outputs.push(match o {
                YugenOut::Static { addr, v, memo } => {
                    let a = hex::decode(addr)
                        .ok()
                        .and_then(|b| FullAddress::from_bytes(&b))
                        .filter(|a| a.valid() && a.network == net)
                        .ok_or_else(|| {
                            (
                                refuse::MALFORMED,
                                format!("output {j}: full address refused (spec §12.1)"),
                            )
                        })?;
                    let memo = hex::decode(memo)
                        .ok()
                        .filter(|m| m.is_empty() || m.len() == MEMO_LEN)
                        .ok_or_else(|| {
                            (
                                refuse::MALFORMED,
                                format!("output {j}: memo: empty or 512 bytes of hex"),
                            )
                        })?;
                    Output::Static {
                        addr: a,
                        v: *v,
                        memo,
                    }
                }
                YugenOut::Request { req, v } => {
                    let q = hex::decode(req)
                        .ok()
                        .and_then(|b| PaymentRequest::from_bytes(&b))
                        .filter(|q| q.network == net)
                        .ok_or_else(|| {
                            (
                                refuse::MALFORMED,
                                format!("output {j}: payment request refused (spec §9.1)"),
                            )
                        })?;
                    if !q.payable(r.anchor_height) {
                        return gate(format!(
                            "output {j}: the payment request is not payable at this anchor (spec §9.2)"
                        ));
                    }
                    Output::Request { req: q, v: *v }
                }
                YugenOut::Change { n, v } => {
                    // rule 5
                    if *n == OREC_NOT_OWN {
                        return gate(format!(
                            "output {j}: change index {n} is not one a restore reads"
                        ));
                    }
                    if *v > 0 && r.otag_counters[i] >= OTAG_SIGN_BOUND {
                        return gate(format!(
                            "output {j}: outgoing-tag counter {} for change that holds value; a restore finds counters below {OTAG_SIGN_BOUND}",
                            r.otag_counters[i]
                        ));
                    }
                    Output::Change { n: *n, v: *v }
                }
            });
        }
        // rule 3: the intent
        match &r.intent {
            YugenIntent::Send {
                to,
                amount_zat,
                memo,
            } => {
                if *amount_zat == 0 {
                    return gate("the intent pays nothing");
                }
                if r.value_balance != 0 || vout != [0u8] {
                    return gate(
                        "a payment inside the pool has no value balance and no transparent output",
                    );
                }
                let (stat, req) = parse_typed_parts(to, net)
                    .map_err(|e| (refuse::GATE, format!("recipient: {e}")))?;
                match &outputs[0] {
                    Output::Static { addr, v, memo: m } => {
                        let named = match &stat {
                            Typed::Full(f) => f == addr,
                            Typed::Short(flags, sa) => addr.flags == *flags && addr.short() == *sa,
                        };
                        if !named {
                            return gate("output 1 is not to the address the intent names");
                        }
                        if *v != *amount_zat {
                            return gate(format!(
                                "output 1 holds {v} zat, the intent pays {amount_zat}"
                            ));
                        }
                        if *m != memo_pad(memo)? {
                            return gate("output 1's memo is not the intent's");
                        }
                    }
                    Output::Request { req: q, v } => {
                        if req.as_ref().map(PaymentRequest::to_bytes) != Some(q.to_bytes()) {
                            return gate(
                                "output 1 pays a payment request the intent's address does not carry",
                            );
                        }
                        if *v != *amount_zat {
                            return gate(format!(
                                "output 1 holds {v} zat, the intent pays {amount_zat}"
                            ));
                        }
                        if !memo.is_empty() {
                            return gate(
                                "the intent has a memo and a payment request carries none (spec §9.2)",
                            );
                        }
                    }
                    Output::Change { .. } => {
                        return gate(
                            "output 1 is this wallet's change, the intent names a recipient",
                        )
                    }
                }
                if !matches!(outputs[1], Output::Change { .. }) {
                    return gate("output 2 of a payment is this wallet's change");
                }
            }
            YugenIntent::Withdraw { to, amount_zat } => {
                if *amount_zat == 0 || *amount_zat > MAX_MONEY as u64 {
                    return gate("the intent withdraws nothing, or more than there is");
                }
                if !outputs.iter().all(|o| matches!(o, Output::Change { .. })) {
                    return gate("both outputs of a withdrawal are this wallet's change");
                }
                if r.value_balance as u64 != *amount_zat {
                    return gate(format!(
                        "the value balance is {} zat, the intent withdraws {amount_zat}",
                        r.value_balance
                    ));
                }
                let dest = yew_core::keys::parse_yec_destination(self.network, to.trim())
                    .map_err(|e| (refuse::GATE, format!("withdrawal address: {e}")))?;
                if vout != one_vout(*amount_zat, &dest.script()) {
                    return gate(
                        "the transparent output is not exactly the amount to the address the intent names",
                    );
                }
            }
        }
        // rule 4: conservation on the stated values
        if spent != paid + YUGEN_LEAF_FEE_ZAT as u128 + r.value_balance as u128 {
            return gate(format!(
                "the spends hold {spent} zat; the outputs {paid}, the fee {YUGEN_LEAF_FEE_ZAT} and the withdrawal {} do not add up to it",
                r.value_balance
            ));
        }
        // the transfer, rebuilt whole with the account's keys
        let bp = BuildParams {
            branch_id: r.branch_id,
            fee_class: 0,
            anchor_height: r.anchor_height,
            anchor_root,
            anchor_block_hash,
            value_balance: r.value_balance,
            vout,
            otag_counter: r.otag_counters,
            auth_mode: 0,
            registry: Registry::default(),
        };
        let spends: [Spend; 2] = spends.try_into().expect("two");
        let outputs: [Output; 2] = outputs.try_into().expect("two");
        // the reference builder asserts on what it refuses: a panic is a refusal, never a crash
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            w.build(&mut NoKey, &spends, &outputs, &bp)
        }))
        .map_err(|_| {
            (
                refuse::GATE,
                "the reference builder refused the transfer".to_string(),
            )
        })?;
        let mut t: Transfer = built.transfer;
        t.aux_flags = FLAG_LEAFFEE;
        if t.fee() as i64 != YUGEN_LEAF_FEE_ZAT || t.fee_class != 0 || t.canary {
            return no(refuse::FAILED, "the built transfer is not a leaf transfer");
        }
        if t.nf[0] == t.nf[1] {
            return gate("the two spends are one note");
        }
        // seventh review round, A2: a replacement spends, as a note of this account, every
        // nullifier the façade names (those of the signed transfers it replaces). The
        // nullifier compared is the one computed above with this account's keys for a note
        // spend (`nf[i]` is spend `i`'s); a dummy spend's nullifier, or bytes stated by the
        // caller, never satisfy it.
        if r.must_spend_nfs.len() > 2 {
            return no(refuse::MALFORMED, "must_spend_nfs: at most two");
        }
        for m in &r.must_spend_nfs {
            let want = hex_n::<32>("must_spend_nfs", m)?;
            let spent_as_note = [s1, s2]
                .into_iter()
                .zip(t.nf.iter())
                .any(|(s, nf)| matches!(s, YugenSpend::Note { .. }) && *nf == want);
            if !spent_as_note {
                return gate(format!(
                    "the transfer does not spend the note with nullifier {m}, which the payment it \
                     replaces spends: not signed (both could be mined)"
                ));
            }
        }
        let bytes = t.encode();
        if Transfer::decode(&bytes).ok().as_ref() != Some(&t) {
            return no(
                refuse::FAILED,
                "the built transfer does not decode to itself",
            );
        }
        // rule 5, the counter record: each counter exactly the next (none skipped, none below
        // the top, none twice: sixth review round, 7); the record is held until the new top is
        // written, which is before the signature leaves
        let epoch = transfer::otag_epoch(r.anchor_height);
        let account = self.otag_account()?;
        let mut book = self.otag.lock().unwrap_or_else(|e| e.into_inner());
        let top = book.top(&account, epoch)?;
        let new_top = crate::yugenotag::admit(top, &r.otag_counters).map_err(|c| {
            (
                refuse::GATE,
                format!(
                    "outgoing-tag counter {c} in epoch {epoch}: this signer has reached {top}; it signs \
                     the next counters from {top} on (below {OTAG_SIGN_BOUND}) only, none skipped (so a \
                     restore by the spec's gap {OTAG_GAP} finds them) and none it has signed or seen \
                     on chain again (an outgoing tag twice links two transfers; decision record Y-W13 \
                     §5.3)"
                ),
            )
        })?;
        let th = transfer::transfer_hash(&t, &built.ctx);
        let digest = falcon::sig_digest(&th);
        let mut key = falcon::Signer::from_seed(&w.keys.falcon_seed);
        let sig = key.sign_digest(&digest);
        if sig.len() != FALCON_SIG_LEN {
            return no(refuse::FAILED, "the signature is not 666 bytes");
        }
        book.signed(&account, epoch, r.anchor_height, new_top)?;
        drop(book);
        Ok(YugenTransferSigned {
            transfer: hex::encode(bytes),
            transfer_hash: hex::encode(th),
            sig: hex::encode(sig),
            nullifiers: t.nf.iter().map(hex::encode).collect(),
        })
    }
}
