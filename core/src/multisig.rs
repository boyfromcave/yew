// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon k-of-n multisig policies. The output is [`crate::script::pq_multisig_script`], the
//! address `keys::encode_pq_multisig`, both of the policy hash; the policy itself is public only
//! once a coin is spent. Rules: ycash6 `src/script/pqmultisig.{h,cpp}`; spends are built in
//! `crate::multisig_send`.
//!
//! Not in this build: every function answers [`PqError::NotInBuild`].

use crate::params::Network;
use crate::pq::PqError;

/// `MAX_PQ_MULTISIG_KEYS`: the most keys of a policy.
pub const MAX_KEYS: usize = 16;
/// The largest k a standard spend can carry (`pqfeatures.multisig.maxk`).
pub const MAX_STANDARD_K: usize = 5;

/// The most bytes of a draft's container (`maxcontainer` of the node's `pq_multisig_static.json`).
pub const MAX_CONTAINER: usize = 2_097_152;

/// `PQMultisigPolicy`, serialized `k ‖ n ‖ keyHash_1 .. keyHash_n`: 1 <= k <= n <= [`MAX_KEYS`],
/// hashes strictly ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigPolicy {
    k: u8,
    key_hashes: Vec<[u8; 32]>,
}

pub(crate) const NOT_IN_BUILD: PqError = PqError::NotInBuild("Falcon multisig");

impl MultisigPolicy {
    /// The policy of `k` signatures by the Falcon keys of these hashes, in any order.
    pub fn new(_k: usize, _key_hashes: &[[u8; 32]]) -> Result<MultisigPolicy, PqError> {
        Err(NOT_IN_BUILD)
    }

    #[cfg(test)]
    pub(crate) fn for_test(k: u8, key_hashes: &[[u8; 32]]) -> MultisigPolicy {
        MultisigPolicy {
            k,
            key_hashes: key_hashes.to_vec(),
        }
    }

    /// `ParsePQMultisigPolicy`: refuses a policy that is not well formed.
    pub fn parse(_policy: &[u8]) -> Result<MultisigPolicy, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// The signatures a spend needs.
    pub fn k(&self) -> usize {
        usize::from(self.k)
    }

    /// The co-signers' key hashes, ascending.
    pub fn key_hashes(&self) -> &[[u8; 32]] {
        &self.key_hashes
    }

    /// The serialized policy.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// `PQMultisigPolicyHash`: the hash in the output and the address.
    pub fn hash(&self) -> Result<[u8; 32], PqError> {
        Err(NOT_IN_BUILD)
    }

    /// The JSON record (`ycash-pqmultisig`) co-signers exchange to follow the same address.
    pub fn to_record(&self, _network: Network) -> Result<String, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// The policy of a record of `network`, whose address must be the policy's own.
    pub fn from_record(_network: Network, _record: &str) -> Result<MultisigPolicy, PqError> {
        Err(NOT_IN_BUILD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_not_in_this_build() {
        let p = MultisigPolicy::for_test(1, &[[1; 32]]);
        assert_eq!((p.k(), p.key_hashes()), (1, &[[1; 32]][..]));
        assert_eq!(MultisigPolicy::new(1, &[[1; 32]]), Err(NOT_IN_BUILD));
        assert_eq!(MultisigPolicy::parse(&[]), Err(NOT_IN_BUILD));
        assert_eq!(p.to_bytes(), Err(NOT_IN_BUILD));
        assert_eq!(p.hash(), Err(NOT_IN_BUILD));
        assert_eq!(p.to_record(Network::Regtest), Err(NOT_IN_BUILD));
        assert_eq!(
            MultisigPolicy::from_record(Network::Regtest, "{}"),
            Err(NOT_IN_BUILD)
        );
        assert_eq!(
            NOT_IN_BUILD.to_string(),
            "Falcon multisig is not in this build"
        );
    }
}
