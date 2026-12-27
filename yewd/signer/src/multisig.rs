// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's half of Falcon multisig (beta7 CL-19; workspace
//! `docs/plans/yellowback-pq-multisig-spec.md` 4.4): the co-signer keys
//! (`PqSeedRoot::cosigner_key`, ycashd's `GetNewPQCosignerKey`) and `pqmultisig_sign`. The signer
//! reads the container itself, compares its coins with the transactions that made them, and signs
//! only when the lines it computes from the bytes are the lines the façade showed.

use std::collections::HashMap;

use yew_core::multisig_send::{MultisigDraft, NextBlock};
use yew_core::tx::Transaction;
use yewd_proto::{
    refuse, CosignerKeysRequest, MultisigSignRequest, MultisigSigned, MAX_COSIGNER_KEYS,
};

use crate::sign::{no, Refused, SignerCore};

impl SignerCore {
    /// [`yewd_proto::Request::CosignerKeys`]: the public keys of the co-signer keys asked for.
    pub fn cosigner_keys(&self, r: &CosignerKeysRequest) -> Result<Vec<String>, Refused> {
        if r.count > MAX_COSIGNER_KEYS || r.from.checked_add(r.count).is_none() {
            return no(refuse::MALFORMED, "too many co-signer keys asked for");
        }
        let keys = self.keys()?;
        let root = &keys.as_ref().expect("checked").pq_root;
        Ok((r.from..r.from + r.count)
            .map(|i| hex::encode(root.cosigner_key(i).public_key()))
            .collect())
    }

    /// [`yewd_proto::Request::SignMultisig`].
    pub fn sign_multisig(&self, r: &MultisigSignRequest) -> Result<MultisigSigned, Refused> {
        let ms = |e: yew_core::multisig::MultisigError| (refuse::FAILED, e.to_string());
        let mut draft = MultisigDraft::from_text(self.network, &r.container).map_err(ms)?;
        let mut parents = HashMap::new();
        for h in &r.parents {
            let raw =
                hex::decode(h).map_err(|_| (refuse::MALFORMED, "a parent's hex".to_string()))?;
            if let Ok((_, id)) = Transaction::parse(&raw) {
                parents.insert(id, raw);
            }
        }
        let checked = draft.check_amounts_with(&parents).map_err(ms)?;
        let lines = draft.view().lines(self.network, true);
        if lines != r.preview {
            return no(
                refuse::PREVIEW_MISMATCH,
                "the payment shown is not the payment in the container",
            );
        }
        if r.keys.len() > yew_core::multisig::MAX_KEYS {
            return no(refuse::MALFORMED, "too many keys");
        }
        let keys = {
            let k = self.keys()?;
            let root = &k.as_ref().expect("checked").pq_root;
            r.keys
                .iter()
                .map(|&i| root.cosigner_key(i))
                .collect::<Vec<_>>()
        };
        let next = NextBlock {
            height: r.next_height,
            branch_id: r.branch_id,
            multisig: r.multisig,
        };
        let added = draft.sign_with(&keys, &checked, &next).map_err(ms)?;
        Ok(MultisigSigned {
            container: draft.to_text(),
            added: added as u32,
        })
    }
}
