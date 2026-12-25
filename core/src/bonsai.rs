// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai, post-quantum signature scheme 3 (test networks only): a plain coin's key, never a vault
//! owner or a YED holder. Signature 7,812 bytes, key 40 ([`crate::pq::sig_size`],
//! [`crate::pq::pub_key_size`]), context `"YcashT"`. Rules: ycash6 `src/crypto/pq/bonsai.h`.
//!
//! Not in this build: every function answers [`PqError::NotInBuild`].

use crate::pq::{PqError, PqSeedRoot};

/// `pq::BONSAI_SEED_SIZE`: 40 bytes secret, 20 bytes public seed.
pub const SEED_SIZE: usize = 60;
/// The public key's length.
pub const PUBLIC_KEY_SIZE: usize = 40;

/// `pq::BonsaiMode`. Part of the key: one seed gives another public key in each mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BonsaiMode {
    /// The default.
    Regular = 0,
    /// For a key that signs often.
    Custody = 1,
}

impl BonsaiMode {
    /// The most signatures a key of this mode may make.
    pub fn signature_limit(self) -> u64 {
        match self {
            BonsaiMode::Regular => 1 << 21,
            BonsaiMode::Custody => 1 << 28,
        }
    }
}

const NOT_IN_BUILD: PqError = PqError::NotInBuild("Bonsai (post-quantum scheme 3)");

/// The seed of the wallet's Bonsai key at `index` (`DerivePQSeed` with scheme 3 and 60 bytes).
pub fn derive_seed(_root: &PqSeedRoot, _index: u32) -> Result<[u8; SEED_SIZE], PqError> {
    Err(NOT_IN_BUILD)
}

/// `pq::BonsaiKeyGen`: the public key of `seed` in `mode`.
pub fn public_key(
    _seed: &[u8; SEED_SIZE],
    _mode: BonsaiMode,
) -> Result<[u8; PUBLIC_KEY_SIZE], PqError> {
    Err(NOT_IN_BUILD)
}

/// `pq::BonsaiSign`: the signature (no hashtype) over a 32-byte sighash. The caller counts the
/// signature first (`Store::reserve_pq_signature`).
pub fn sign(
    _seed: &[u8; SEED_SIZE],
    _mode: BonsaiMode,
    _msg: &[u8; 32],
) -> Result<Vec<u8>, PqError> {
    Err(NOT_IN_BUILD)
}

/// `pq::BonsaiVerify`: `Ok(false)` for a bad signature or a wrong length.
pub fn verify(_pk: &[u8], _sig: &[u8], _msg: &[u8; 32]) -> Result<bool, PqError> {
    Err(NOT_IN_BUILD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_not_in_this_build() {
        let (seed, msg, mode) = ([0; SEED_SIZE], [0; 32], BonsaiMode::Regular);
        assert_eq!(
            derive_seed(&PqSeedRoot::from_seed(&[1; 64]), 0),
            Err(NOT_IN_BUILD)
        );
        assert_eq!(public_key(&seed, mode), Err(NOT_IN_BUILD));
        assert_eq!(sign(&seed, mode, &msg), Err(NOT_IN_BUILD));
        assert_eq!(verify(&[0; 40], &[0; 7_812], &msg), Err(NOT_IN_BUILD));
        assert_eq!(
            NOT_IN_BUILD.to_string(),
            "Bonsai (post-quantum scheme 3) is not in this build"
        );
    }

    #[test]
    fn constants_match_the_node() {
        use crate::pq::{pub_key_size, SCHEME_BONSAI};
        assert_eq!(pub_key_size(SCHEME_BONSAI), PUBLIC_KEY_SIZE);
        assert_eq!(BonsaiMode::Regular.signature_limit(), 2_097_152);
        assert_eq!(BonsaiMode::Custody.signature_limit(), 268_435_456);
    }
}
