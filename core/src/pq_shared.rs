// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Shared post-quantum signatures: one signature, the leader's, for all inputs of a transaction
//! that spend the same `TX_PQPKH` script; the group's other inputs have an empty scriptSig.
//! Rules: ycash6 `src/script/pqshared.{h,cpp}`, signing `src/script/pqsharedsign.h`.
//!
//! Not in this build: every function answers [`PqError::NotInBuild`].

use crate::pq::{PqError, PqKey};
use crate::tx::{Transaction, TxOut};

/// `SIGHASH_PQ_SHARED`: the byte after a leader's signature, in place of the hash type.
pub const SIGHASH_PQ_SHARED: u8 = 0x11;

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

const NOT_IN_BUILD: PqError = PqError::NotInBuild("shared post-quantum signatures");

/// `ComputePQShared`: `None` if `tx` has no group. `spent` is the coin of each input, in order.
pub fn compute(_tx: &Transaction, _spent: &[TxOut]) -> Result<Option<PqSharedData>, PqError> {
    Err(NOT_IN_BUILD)
}

/// `PQSharedDigest`: the message the leader of the group of `group_script` signs.
pub fn digest(
    _tx: &Transaction,
    _shared: &PqSharedData,
    _group_script: &[u8],
    _branch_id: u32,
) -> Result<[u8; 32], PqError> {
    Err(NOT_IN_BUILD)
}

/// Sign every input of `tx` that spends `key`'s coin as one group (two or more inputs).
pub fn sign_group(
    _tx: &mut Transaction,
    _spent: &[TxOut],
    _key: &PqKey,
    _branch_id: u32,
) -> Result<(), PqError> {
    Err(NOT_IN_BUILD)
}

/// `PQGroupInputBytes`: the size of the inputs of these coins, full for the first coin of each
/// address, 41 bytes for each further one.
pub fn group_input_bytes(_spent_scripts: &[&[u8]]) -> Result<usize, PqError> {
    Err(NOT_IN_BUILD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_not_in_this_build() {
        let mut tx = Transaction::new_v4();
        let data = PqSharedData {
            roles: Vec::new(),
            hash_spent_coins: [0; 32],
        };
        let key = PqKey::from_seed(2, &[1; 48]).unwrap();
        assert_eq!(compute(&tx, &[]), Err(NOT_IN_BUILD));
        assert_eq!(digest(&tx, &data, &[], 0), Err(NOT_IN_BUILD));
        assert_eq!(sign_group(&mut tx, &[], &key, 0), Err(NOT_IN_BUILD));
        assert_eq!(group_input_bytes(&[]), Err(NOT_IN_BUILD));
        assert_eq!(
            NOT_IN_BUILD.to_string(),
            "shared post-quantum signatures is not in this build"
        );
    }
}
