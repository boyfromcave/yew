// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Spends of a Falcon multisig address: a draft goes from co-signer to co-signer as a container
//! (the node's `pqmultisig_newtx`, `_decode`, `_sign`, `_combine`, `_finalize`), kept in the
//! store's `multisig_drafts`. The finished transaction still has to pass `crate::gate`.
//!
//! Not in this build: every function answers [`PqError::NotInBuild`].

use crate::coins::Utxo;
use crate::multisig::{MultisigPolicy, NOT_IN_BUILD};
use crate::pq::PqError;
use crate::tx::TxOut;
use crate::wallet::{CosignerKeyRef, Wallet};

/// A partly signed spend, as its container's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraft(Vec<u8>);

/// What a draft does, to show before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraftView {
    /// The policy it spends from.
    pub policy: MultisigPolicy,
    /// The outputs, change included.
    pub outputs: Vec<TxOut>,
    /// The fee, zat.
    pub fee: i64,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The branch id every signature commits to.
    pub branch_id: u32,
    /// The places in the policy of the keys that have signed, ascending.
    pub signers: Vec<usize>,
}

impl MultisigDraft {
    /// The unsigned spend of `inputs` (coins of `policy`), with change to the same address.
    pub fn new(
        _policy: &MultisigPolicy,
        _inputs: &[Utxo],
        _outputs: &[TxOut],
        _fee: i64,
        _expiry_height: u32,
        _branch_id: u32,
    ) -> Result<MultisigDraft, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// Read a container, checked whole.
    pub fn parse(_container: &[u8]) -> Result<MultisigDraft, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// The container's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// What it does and who has signed.
    pub fn view(&self) -> Result<MultisigDraftView, PqError> {
        Err(NOT_IN_BUILD)
    }

    /// Add this wallet's signature with one of its co-signer keys.
    pub fn sign(&mut self, _wallet: &Wallet, _key: CosignerKeyRef) -> Result<(), PqError> {
        Err(NOT_IN_BUILD)
    }

    /// Take over the signatures of another draft of the same spend.
    pub fn combine(&mut self, _other: &MultisigDraft) -> Result<(), PqError> {
        Err(NOT_IN_BUILD)
    }

    /// The raw transaction, once k keys have signed.
    pub fn finalize(&self) -> Result<Vec<u8>, PqError> {
        Err(NOT_IN_BUILD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coins::UtxoClass;
    use crate::params::Network;
    use crate::store::Store;
    use crate::tx::OutPoint;

    #[test]
    fn answers_not_in_this_build() {
        let mut d = MultisigDraft(vec![1]);
        let w = Wallet::from_parts(
            Store::open_in_memory().unwrap(),
            Network::Regtest,
            &[1; 64],
            None,
        )
        .unwrap();
        assert_eq!(d.as_bytes(), [1]);
        let policy = MultisigPolicy::for_test(1, &[[1; 32]]);
        let coin = Utxo {
            outpoint: OutPoint {
                txid: [2; 32],
                n: 0,
            },
            address: String::new(),
            script: crate::script::pq_multisig_script(&[3; 32]),
            value: 50_000,
            height: 1,
            class: UtxoClass::PqMultisig,
            cents: 0,
        };
        let out = TxOut {
            value: 40_000,
            script_pubkey: crate::script::p2pkh_script(&[4; 20]),
        };
        assert_eq!(
            MultisigDraft::new(&policy, &[coin], &[out], 10_000, 100, 0x5051_5231),
            Err(NOT_IN_BUILD)
        );
        assert_eq!(MultisigDraft::parse(&[]), Err(NOT_IN_BUILD));
        assert_eq!(d.view(), Err(NOT_IN_BUILD));
        assert_eq!(d.sign(&w, CosignerKeyRef::new(0)), Err(NOT_IN_BUILD));
        assert_eq!(d.combine(&MultisigDraft(Vec::new())), Err(NOT_IN_BUILD));
        assert_eq!(d.finalize(), Err(NOT_IN_BUILD));
    }
}
