// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai (ZPQ-B2SB-160), post-quantum signature scheme 3 (test networks only): a plain coin's key,
//! never a vault owner or a YED holder. Signature 7,812 bytes, key 40 ([`crate::pq::sig_size`],
//! [`crate::pq::pub_key_size`]), context `"YcashT"`. Rules: ycash6 `src/crypto/pq/bonsai.h` and
//! `src/rust/src/bonsai.rs`, through the same crate at the same version.
//!
//! Signing is deterministic and keeps no state in the key, but a key may make only
//! [`BonsaiMode::signature_limit`] signatures in its life, over all copies of its seed. Nothing here
//! counts them or knows the network, so nothing here signs for another crate: a wallet signs with
//! `Wallet::sign_bonsai_input` only, and the node's vectors through [`uncounted`].

use zpq_blake2_160::{KeyMode, SigningKey, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

use crate::keys::wipe;
use crate::pq::{PqError, PqKeyId, PqSeedRoot, DERIVE_INFO, SCHEME_BONSAI};

/// `pq::BONSAI_SEED_SIZE`: 40 bytes secret, 20 bytes public seed.
pub const SEED_SIZE: usize = 60;
/// The public key's length.
pub const PUBLIC_KEY_SIZE: usize = PUBLIC_KEY_BYTES;
/// The signing context of every Ycash Bonsai signature (Zcash's is `ZcashT`).
pub const CONTEXT: &[u8; 6] = b"YcashT";

const SECRET_SIZE: usize = 40;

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

/// Two runs of the signer disagreed, or its signature is not canonical. Nothing is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("pqbonsai-signer-fault: the signature failed its check and was discarded")]
pub struct SignerFault;

/// A key ready to sign. The seed is not kept; the crate wipes what it derives from it on drop.
///
/// Another crate has its public key and id, and no signature of it:
///
/// ```
/// use yew_core::bonsai::{BonsaiKey, BonsaiMode};
/// let key = BonsaiKey::from_seed(&[7; 60], BonsaiMode::Regular);
/// let _ = key.public_key();
/// ```
///
/// ```compile_fail
/// use yew_core::bonsai::{BonsaiKey, BonsaiMode};
/// let key = BonsaiKey::from_seed(&[7; 60], BonsaiMode::Regular);
/// let _ = key.sign(&[9; 32]);
/// ```
///
/// ```compile_fail
/// let _ = yew_core::bonsai::sign(&[7; 60], yew_core::bonsai::BonsaiMode::Regular, &[9; 32]);
/// ```
pub struct BonsaiKey(SigningKey);

impl std::fmt::Debug for BonsaiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BonsaiKey({:?})", self.id())
    }
}

impl BonsaiKey {
    /// The key of `seed` in `mode`: 512 one-time keys to prepare (65,536 for custody).
    pub fn from_seed(seed: &[u8; SEED_SIZE], mode: BonsaiMode) -> BonsaiKey {
        let mode = match mode {
            BonsaiMode::Regular => KeyMode::Regular,
            BonsaiMode::Custody => KeyMode::Custody,
        };
        let mut secret = [0u8; SECRET_SIZE];
        secret.copy_from_slice(&seed[..SECRET_SIZE]);
        let mut pk_seed = [0u8; SEED_SIZE - SECRET_SIZE];
        pk_seed.copy_from_slice(&seed[SECRET_SIZE..]);
        // `from_seed` wipes `secret`, also when it unwinds
        BonsaiKey(SigningKey::from_seed(mode, &mut secret, pk_seed))
    }

    /// The wallet's regular key at `index`.
    pub fn derive(root: &PqSeedRoot, index: u32) -> BonsaiKey {
        let mut seed: [u8; SEED_SIZE] = root.expand(DERIVE_INFO, SCHEME_BONSAI, index);
        let key = BonsaiKey::from_seed(&seed, BonsaiMode::Regular);
        wipe(&mut seed);
        key
    }

    /// The mode the key was made in: its signature limit ([`BonsaiMode::signature_limit`]).
    pub fn mode(&self) -> BonsaiMode {
        match self.0.mode() {
            KeyMode::Regular => BonsaiMode::Regular,
            KeyMode::Custody => BonsaiMode::Custody,
        }
    }

    /// The public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0.public_key()
    }

    /// `CPQKeyID`.
    pub fn id(&self) -> PqKeyId {
        PqKeyId::of(SCHEME_BONSAI, &self.public_key())
    }

    /// The signature (no hashtype) over a 32-byte sighash. The caller has counted it: only the
    /// wallet, after `Store::reserve_pq_signature`.
    pub(crate) fn sign(&self, msg: &[u8; 32]) -> Result<Vec<u8>, SignerFault> {
        self.sign_with(msg, |_, _| Ok(()))
    }

    /// Signs twice and applies [`release`]. `after_run` sees the signature of run 1 and of run 2
    /// first: a test changes one there to stand in for a fault.
    fn sign_with(
        &self,
        msg: &[u8; 32],
        after_run: impl Fn(u8, &mut [u8; SIGNATURE_BYTES]) -> Result<(), SignerFault>,
    ) -> Result<Vec<u8>, SignerFault> {
        let run = |number| {
            let mut sig = Run(self.0.sign(msg, CONTEXT).map_err(|_| SignerFault)?);
            after_run(number, &mut sig.0)?;
            Ok(sig)
        };
        let first = run(1)?;
        let second = run(2)?;
        release(&self.public_key(), msg, &first.0, &second.0)
    }
}

/// What one run of the signer made. A faulty run may have put secrets in it, so it is wiped when it
/// goes, whatever ended the signing: the release rule, an error of the other run, an unwind (as the
/// node's `sign_with`, which holds both runs in `Zeroizing`).
struct Run([u8; SIGNATURE_BYTES]);

impl Drop for Run {
    fn drop(&mut self) {
        wipe(&mut self.0);
        #[cfg(test)]
        tests::RUNS_DROPPED.with(|d| d.borrow_mut().push(self.0.iter().all(|b| *b == 0)));
    }
}

/// The rule for letting a signature out: both runs gave the same bytes, and they are canonical.
fn release(pk: &[u8], msg: &[u8; 32], first: &[u8], second: &[u8]) -> Result<Vec<u8>, SignerFault> {
    if first != second || !is_canonical(pk, first, msg) {
        return Err(SignerFault);
    }
    Ok(first.to_vec())
}

/// The seed of the wallet's Bonsai key at `index` (`DerivePQSeed` with scheme 3 and 60 bytes). The
/// caller wipes it.
pub fn derive_seed(root: &PqSeedRoot, index: u32) -> Result<[u8; SEED_SIZE], PqError> {
    Ok(root.expand(DERIVE_INFO, SCHEME_BONSAI, index))
}

/// `pq::BonsaiKeyGen`: the public key of `seed` in `mode`.
pub fn public_key(
    seed: &[u8; SEED_SIZE],
    mode: BonsaiMode,
) -> Result<[u8; PUBLIC_KEY_SIZE], PqError> {
    Ok(BonsaiKey::from_seed(seed, mode).public_key())
}

/// Signing that no counter sees and no network refuses: for the node's vectors, which give a seed
/// and the bytes its signature must have. Never for a key that holds coins.
#[doc(hidden)]
pub mod uncounted {
    use super::{BonsaiKey, BonsaiMode, SignerFault, SEED_SIZE};

    /// `pq::BonsaiSign`: the signature (no hashtype) of `seed`'s key over a 32-byte sighash.
    pub fn sign(
        seed: &[u8; SEED_SIZE],
        mode: BonsaiMode,
        msg: &[u8; 32],
    ) -> Result<Vec<u8>, SignerFault> {
        BonsaiKey::from_seed(seed, mode).sign(msg)
    }
}

/// `pq::BonsaiVerify`: `Ok(false)` for a bad signature or a wrong length. Consensus's rule: a
/// signature that is not canonical passes.
pub fn verify(pk: &[u8], sig: &[u8], msg: &[u8; 32]) -> Result<bool, PqError> {
    Ok(zpq_blake2_160::verify(pk, msg, CONTEXT, sig))
}

/// [`verify`], and every one-time signature in it has the smallest counter that qualifies. Only such
/// a signature may leave a signer: a second counter under one one-time key brings a forgery within
/// reach. `false` for a key or signature of another length.
pub fn is_canonical(pk: &[u8], sig: &[u8], msg: &[u8; 32]) -> bool {
    zpq_blake2_160::is_canonical(pk, msg, CONTEXT, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::{pub_key_size, sig_size};

    #[test]
    fn constants_match_the_node() {
        assert_eq!(pub_key_size(SCHEME_BONSAI), PUBLIC_KEY_SIZE);
        assert_eq!(sig_size(SCHEME_BONSAI), SIGNATURE_BYTES);
        assert_eq!(BonsaiMode::Regular.signature_limit(), 2_097_152);
        assert_eq!(BonsaiMode::Custody.signature_limit(), 268_435_456);
    }

    /// A fault in either run releases nothing, even when the other run is right, and the same fault
    /// in both is caught by the check of the signature itself.
    #[test]
    fn a_signer_fault_releases_nothing() {
        let key = BonsaiKey::from_seed(&[7; SEED_SIZE], BonsaiMode::Regular);
        let msg = [9; 32];
        let good = key.sign(&msg).unwrap();
        assert!(is_canonical(&key.public_key(), &good, &msg));
        for spoiled in [1, 2] {
            let r = key.sign_with(&msg, |run, sig| {
                if run == spoiled {
                    sig[SIGNATURE_BYTES / 2] ^= 1;
                }
                Ok(())
            });
            assert_eq!(r, Err(SignerFault), "run {spoiled}");
        }
        let both = key.sign_with(&msg, |_, sig| {
            sig[SIGNATURE_BYTES / 2] ^= 1;
            Ok(())
        });
        assert_eq!(both, Err(SignerFault), "both runs");
    }

    thread_local! {
        /// For each run's signature that was dropped on this thread: whether it was all zero then.
        pub(super) static RUNS_DROPPED: std::cell::RefCell<Vec<bool>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Every run's signature is wiped when the signing ends: after a release, after runs that
    /// disagree, when the second run fails after the first one succeeded, and on an unwind.
    #[test]
    fn every_run_is_wiped_however_the_signing_ends() {
        let key = BonsaiKey::from_seed(&[7; SEED_SIZE], BonsaiMode::Regular);
        let msg = [9; 32];
        let dropped = || RUNS_DROPPED.with(|d| std::mem::take(&mut *d.borrow_mut()));
        dropped();
        key.sign(&msg).unwrap();
        assert_eq!(dropped(), [true, true], "released");
        let spoiled = key.sign_with(&msg, |run, sig| {
            sig[0] ^= run;
            Ok(())
        });
        assert_eq!((spoiled, dropped()), (Err(SignerFault), vec![true, true]));
        for failing in [1, 2] {
            let fails = |run, _: &mut [u8; SIGNATURE_BYTES]| {
                if run == failing {
                    return Err(SignerFault);
                }
                Ok(())
            };
            assert_eq!(key.sign_with(&msg, fails), Err(SignerFault));
            assert_eq!(
                dropped(),
                vec![true; failing as usize],
                "run {failing} fails"
            );
        }
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            key.sign_with(&msg, |run, _| {
                assert_eq!(run, 1, "the second run dies");
                Ok(())
            })
        }));
        assert!(unwound.is_err());
        assert_eq!(dropped(), [true, true], "unwound");
    }

    /// The release rule on what a skipping signer would make: valid for consensus, not canonical.
    /// Also a key that is not 40 bytes.
    #[test]
    fn release_refuses_what_is_not_canonical() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/pq_bonsai_vectors.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let bytes = |v: &serde_json::Value| crate::keys::unhex(v.as_str().unwrap()).unwrap();
        let mut seen = 0;
        for s in v["spends"].as_array().unwrap() {
            let name = s["name"].as_str().unwrap();
            if !name.starts_with("second-counter") && name != "all-regular" {
                continue;
            }
            let (sig, pk) = crate::pq::parse_pqpkh_script_sig(&bytes(&s["scriptSig"])).unwrap();
            let sig = &sig[..SIGNATURE_BYTES];
            let msg: [u8; 32] = bytes(&s["digest"]).try_into().unwrap();
            assert_eq!(verify(&pk, sig, &msg), Ok(true), "{name}");
            let released = release(&pk, &msg, sig, sig);
            assert_eq!(released.is_ok(), name == "all-regular", "{name}");
            for bad in [&pk[..39], &[&pk[..], &[0]].concat()] {
                assert_eq!(release(bad, &msg, sig, sig), Err(SignerFault), "{name}");
            }
            seen += 1;
        }
        assert_eq!(seen, 4);
    }

    #[test]
    fn debug_shows_no_secret() {
        let key = BonsaiKey::from_seed(&[7; SEED_SIZE], BonsaiMode::Regular);
        assert_eq!(format!("{key:?}"), format!("BonsaiKey({:?})", key.id()));
    }
}
