// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Shared post-quantum signatures: one signature, the leader's, for all inputs of a transaction
//! that spend the same `TX_PQPKH` script; the group's other inputs have an empty scriptSig.
//! Rules: ycash6 `src/script/pqshared.{h,cpp}`.
//!
//! Only `build::pq_send` signs so, from the network's first-use height on
//! ([`crate::params::Network::pq_first_use_height`]).

use std::collections::{HashMap, HashSet};

use crate::build::any_to_any::pq_input_size;
use crate::params::{SAPLING_VERSION_GROUP_ID, YUGEN_VERSION_GROUP_ID};
use crate::pq::{self, PqError, PqKey, PqKeyId};
use crate::script::op;
use crate::tx::{blake2b_256, write_compact_size, write_txout, Transaction, TxError, TxOut};

/// `SIGHASH_PQ_SHARED`: the byte after a leader's signature, in place of the hash type.
pub const SIGHASH_PQ_SHARED: u8 = 0x11;

/// A member's input: the outpoint, an empty scriptSig's length byte and the sequence.
pub const MEMBER_INPUT_SIZE: usize = 41;

/// `PQShareRole`: the part an input has in a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqShareRole {
    /// Signed alone.
    None,
    /// The group's first input, which has the signature.
    Leader,
    /// Another input of the group, with an empty scriptSig.
    Member,
}

/// `PQSharedData`: the groups of one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSharedData {
    /// The role of each input, in input order.
    pub roles: Vec<PqShareRole>,
    /// The hash of every spent coin.
    pub hash_spent_coins: [u8; 32],
}

impl PqSharedData {
    /// Input `index` is a member of a group.
    pub fn is_member(&self, index: usize) -> bool {
        self.roles.get(index) == Some(&PqShareRole::Member)
    }
}

/// `ComputePQShared`: `None` if `tx` has no group. `spent` is the coin of each input, in order.
/// A script's inputs are a group when all but the lowest have an empty scriptSig.
pub fn compute(tx: &Transaction, spent: &[TxOut]) -> Result<Option<PqSharedData>, PqError> {
    let v4 = tx.overwintered()
        && tx.version() == 4
        && matches!(
            tx.version_group_id,
            SAPLING_VERSION_GROUP_ID | YUGEN_VERSION_GROUP_ID
        );
    // The node writes an unknown coin as the null output, value -1.
    if !v4 || spent.len() != tx.vin.len() || spent.iter().any(|c| c.value == -1) {
        return Ok(None);
    }
    let empty = |i: usize| tx.vin[i].script_sig.is_empty();
    let mut by_script: HashMap<&[u8], Vec<usize>> = HashMap::new();
    for (i, c) in spent.iter().enumerate() {
        if pq::pq_coin_of(&c.script_pubkey).is_some() {
            by_script.entry(&c.script_pubkey).or_default().push(i);
        }
    }
    let mut roles = vec![PqShareRole::None; spent.len()];
    let mut any = false;
    for inputs in by_script.values() {
        let (first, rest) = inputs.split_first().expect("never empty");
        if rest.is_empty() || empty(*first) || !rest.iter().all(|i| empty(*i)) {
            continue;
        }
        any = true;
        roles[*first] = PqShareRole::Leader;
        for i in rest {
            roles[*i] = PqShareRole::Member;
        }
    }
    if !any {
        return Ok(None);
    }
    let mut coins = Vec::new();
    for c in spent {
        write_txout(&mut coins, c);
    }
    Ok(Some(PqSharedData {
        roles,
        hash_spent_coins: blake2b_256(b"YcashPQSpentCoin", &coins),
    }))
}

/// `PQSharedDigest`: the message the leader of the group of `group_script` signs. It covers the
/// whole transaction but the scriptSigs, the value and script of every spent coin, and the parts
/// besides the transparent one through `tx.shielded`.
pub fn digest(
    tx: &Transaction,
    shared: &PqSharedData,
    group_script: &[u8],
    branch_id: u32,
) -> Result<[u8; 32], PqError> {
    let mut person = [0u8; 16];
    person[..12].copy_from_slice(b"YcashPQShare");
    person[12..].copy_from_slice(&branch_id.to_le_bytes());
    let part = &tx.shielded;
    let mut m = Vec::with_capacity(352);
    m.extend_from_slice(&tx.header.to_le_bytes());
    m.extend_from_slice(&tx.version_group_id.to_le_bytes());
    m.extend_from_slice(&tx.hash_prevouts());
    m.extend_from_slice(&shared.hash_spent_coins);
    m.extend_from_slice(&tx.hash_sequence());
    m.extend_from_slice(&tx.hash_outputs());
    m.extend_from_slice(&part.hashes.joinsplits);
    m.extend_from_slice(&part.hashes.spends);
    m.extend_from_slice(&part.hashes.outputs);
    m.extend_from_slice(&tx.lock_time.to_le_bytes());
    m.extend_from_slice(&tx.expiry_height.to_le_bytes());
    m.extend_from_slice(&part.value_balance.to_le_bytes());
    if tx.version_group_id == YUGEN_VERSION_GROUP_ID {
        m.extend_from_slice(&part.hashes.yugen);
    }
    m.extend_from_slice(&u32::from(SIGHASH_PQ_SHARED).to_le_bytes());
    write_compact_size(&mut m, group_script.len() as u64);
    m.extend_from_slice(group_script);
    Ok(blake2b_256(&person, &m))
}

/// Sign every input of `tx` that spends `key`'s coin as one group (two or more inputs), and check
/// the signature. `tx` is unchanged on an error.
pub fn sign_group(
    tx: &mut Transaction,
    spent: &[TxOut],
    key: &PqKey,
    branch_id: u32,
) -> Result<(), TxError> {
    let script = pq::pqpkh_script(&key.id()).ok_or(PqError::Scheme(key.scheme()))?;
    sign_group_with(tx, spent, &script, branch_id, |d| {
        Ok::<_, TxError>((key.sign(d), key.public_key().to_vec()))
    })
}

/// [`sign_group`] for the coins at `script`, signed by `sign`: the group digest in, the signature
/// (no hashtype) and the public key out. A Bonsai key signs here through the wallet's counter, one
/// signature for the whole group. `sign` is called only once the group is known to exist.
pub fn sign_group_with<E: From<TxError>>(
    tx: &mut Transaction,
    spent: &[TxOut],
    script: &[u8],
    branch_id: u32,
    sign: impl FnOnce(&[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), E>,
) -> Result<(), E> {
    let mut signed = tx.clone();
    let mut leader = None;
    for (i, input) in signed.vin.iter_mut().enumerate() {
        if spent.get(i).is_some_and(|c| c.script_pubkey == script) {
            // The group exists only with a leader's scriptSig; no message covers it.
            input.script_sig = match leader {
                None => vec![op::OP_1],
                Some(_) => Vec::new(),
            };
            leader.get_or_insert(i);
        }
    }
    let i = leader.ok_or(TxError::SharedSignature(
        0,
        "no input spends the key's coin",
    ))?;
    let shared = compute(&signed, spent)
        .map_err(TxError::from)?
        .filter(|s| s.roles[i] == PqShareRole::Leader)
        .ok_or(TxError::SharedSignature(i, "the key has no two inputs"))?;
    let (mut sig, pk) = sign(&digest(&signed, &shared, script, branch_id).map_err(TxError::from)?)?;
    sig.push(SIGHASH_PQ_SHARED);
    signed.vin[i].script_sig = pq::pqpkh_script_sig(&sig, &pk).map_err(TxError::from)?;
    // A second line: every caller verifies the whole transaction again ([`verify`]).
    verify_leader(&signed, &shared, i, script, branch_id)?;
    *tx = signed;
    Ok(())
}

/// Check a transaction whose every input is in a group, as the wallet's shared sends are: an input
/// without a role is refused, and each leader's signature must hold. `tx` is best the parsed final
/// bytes, so the hashes of its Sapling part are theirs.
pub fn verify(tx: &Transaction, spent: &[TxOut], branch_id: u32) -> Result<(), TxError> {
    let shared = compute(tx, spent)?.ok_or(TxError::SharedSignature(0, "there is no group"))?;
    for (i, role) in shared.roles.iter().enumerate() {
        match role {
            PqShareRole::None => return Err(TxError::SharedSignature(i, "it is in no group")),
            PqShareRole::Leader => {
                verify_leader(tx, &shared, i, &spent[i].script_pubkey, branch_id)?
            }
            PqShareRole::Member => {}
        }
    }
    Ok(())
}

/// The leader's own check: its key is the coin's, the last byte is [`SIGHASH_PQ_SHARED`], and the
/// signature holds over [`digest`].
pub fn verify_leader(
    tx: &Transaction,
    shared: &PqSharedData,
    i: usize,
    script: &[u8],
    branch_id: u32,
) -> Result<(), TxError> {
    let no = |why| TxError::SharedSignature(i, why);
    let id = pq::pq_coin_of(script).ok_or(no("the coin is not post-quantum"))?;
    let (sig, pk) = pq::parse_pqpkh_script_sig(&tx.vin[i].script_sig)
        .ok_or(no("the scriptSig is not a signature and a key"))?;
    if PqKeyId::of(id.scheme, &pk) != id {
        return Err(no("the public key does not hash to the coin's key hash"));
    }
    let Some((&SIGHASH_PQ_SHARED, sig)) = sig.split_last() else {
        return Err(no("the signature is not marked as shared"));
    };
    let digest = digest(tx, shared, script, branch_id)?;
    let ok = if id.scheme == pq::SCHEME_BONSAI {
        crate::bonsai::verify(&pk, sig, &digest) == Ok(true)
    } else {
        pq::verify(id.scheme, &pk, sig, &digest)
    };
    if !ok {
        return Err(no("the signature does not verify"));
    }
    Ok(())
}

/// `PQGroupInputBytes`: the size of the inputs of these post-quantum coins, full for the first
/// coin of each address, [`MEMBER_INPUT_SIZE`] for each further one. Another script, or a scheme
/// the wallet cannot sign with, is refused.
pub fn group_input_bytes(spent_scripts: &[&[u8]]) -> Result<usize, PqError> {
    let mut seen = HashSet::new();
    let mut bytes = 0;
    for s in spent_scripts {
        let scheme = pq::pq_coin_of(s).map_or(0, |id| id.scheme);
        // schemes 1 to 3 (Bonsai's group is valid under PQ_BONSAI, its builder asks for its height)
        if !pq::is_plain_scheme(scheme) {
            return Err(PqError::Scheme(scheme));
        }
        bytes += if seen.insert(s) {
            pq_input_size(scheme)
        } else {
            MEMBER_INPUT_SIZE
        };
    }
    Ok(bytes)
}
