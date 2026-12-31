// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The RELEASE of a claim intent paying this wallet (the vault upgrade: upgrade plan §15.3
//! intent I selector 1, U-15, U-23): after `CLAIM_DELAY` the claimant's intent (or the owner's
//! RED-5 residual intent) is spent to the recipient it commits to. No signature is needed on
//! the intent (`OP_1`; anyone may release once it matured); its input carries `nSequence =
//! delay` (BIP68, U-11), it is `vin[0]` and the only template input (S-1); `vout[0]` pays the
//! intent's whole value to the recipient (I-1); the network fee comes from the wallet's own
//! `YEC` / `FEE_RESERVE` inputs, with change to a fresh change key.
//!
//! Translation source: `ycash-dd/src/rpc/vault.cpp` `vault_release` (branch `upgrade/vault`)
//! and the Python reference `build_release_tx` (`qa/rpc-tests/test_framework/vault.py`).
//!
//! **Post-quantum recipients (quantum spec F-3; PQREADY).** The owner's RED-5 residual intent pays
//! `PQPKH(owner)`, and a claim this wallet makes commits its claimant intent to a fresh own
//! post-quantum key ([`super::claim::release_recipient`]). The release pays that key and the coin
//! stays there: the sync lists it as `PQ_OWNED`, and Send spends it (`build::pq_send`).

use crate::coins::{self, Utxo};
use crate::gate::{self, Validator};
use crate::net::{CompactClient, Validation};
use crate::params::{TOKEN_VALUE, TX_EXPIRY_DELTA};
use crate::pq::PqKeyId;
use crate::script;
use crate::store::{HistoryRow, IntentRow, IntentState, VaultRow};
use crate::tx::{txid_hex, OutPoint, Transaction, TxIn, TxOut};
use crate::vault;
use crate::wallet::{Wallet, WalletError};

use super::mint;
use super::yec_send::MIN_CHANGE;

/// What the release screen shows and what is broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseBuild {
    /// The intent released.
    pub intent: OutPoint,
    /// What the recipient receives: the intent's whole value.
    pub value: i64,
    /// The recipient: an own post-quantum address (`sqf…`/`sqs…`), or `s…` for a claim made
    /// before claims paid post-quantum keys.
    pub recipient_address: String,
    /// The network fee, zat, from the wallet's YEC.
    pub fee: i64,
    /// The fee inputs.
    pub inputs: Vec<Utxo>,
    /// The fee inputs' change, zat (0 = none).
    pub change: i64,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The signed transaction.
    pub raw: Vec<u8>,
    /// Its txid.
    pub txid: [u8; 32],
    /// The fee guard (review YEW-REVIEW-4 M2): [`broadcast`] refuses a flagged fee without its
    /// acknowledgement.
    pub fee_guard: super::terms::FeeGuard,
}

/// Why an intent cannot be released now.
pub fn not_releasable(row: &IntentRow, tip: u64) -> Option<String> {
    if !row.state.open() || row.state == IntentState::Releasing {
        return Some(format!(
            "intent-not-open: the intent is {}",
            row.state.as_str()
        ));
    }
    match row.release_height() {
        None => Some("intent-unconfirmed: the claim has not confirmed yet".into()),
        Some(h) if h > tip + 1 => Some(format!(
            "intent-not-mature: the intent can be released from height {h} (tip {tip})"
        )),
        Some(_) => None,
    }
}

/// The held residual (the per-vault cancel limit, CAN-3): when an attestor-set cancel re-created
/// the owner's vault, the residual intent of that cancelled claim is held by the position (the
/// vault's `heldResiduals`, as the last sync read it). The node releases it only once the position
/// is CLOSED or CLAIMED, or ACTIVE from `cancelQuietUntil` while no claim on it could pass. Returns
/// why `row` is held now (the text to show), or `None` when it is not held or the release may
/// pass. The wallet judges "could not be claimed" by the node's `claimable` at the last sync; the
/// node's own test reads every reference height a claim may cite, so its refusal
/// (`intent-residual-held`) still stands where the two differ.
pub fn residual_held(row: &IntentRow, vaults: &[VaultRow], tip: u64) -> Option<String> {
    if !row.state.open() {
        return None;
    }
    let v = vaults
        .iter()
        .find(|v| v.cancel.held_residuals.contains(&row.outpoint))?;
    held_reason(v, tip)
}

/// Why a residual held by vault `v` cannot be released in the next block (`None`: it may be).
pub fn held_reason(v: &VaultRow, tip: u64) -> Option<String> {
    let next = tip + 1;
    match v.status.as_str() {
        "CLOSED" | "CLAIMED" => None,
        "ACTIVE" if next < v.cancel.quiet_until => Some(format!(
            "intent-residual-held: held after a cancelled claim until height {} (the quiet period), \
             and after that only while the vault cannot be claimed; redeeming the vault releases it",
            v.cancel.quiet_until
        )),
        "ACTIVE" if v.claimable => Some(
            "intent-residual-held: held while the vault can be claimed; it is released once the \
             vault cannot be claimed, or once the vault is closed (redeem it)"
                .into(),
        ),
        "ACTIVE" => None,
        _ => Some(
            "intent-residual-held: held while a claim of the vault is in progress; it is released \
             once the vault is closed, or active again and past its quiet period while it cannot \
             be claimed"
                .into(),
        ),
    }
}

/// Build and sign the release of `row` for the next block (`branch_id` is the next block's, the
/// Vault id after activation). Nothing is broadcast; [`broadcast`] sends the same bytes.
pub fn build_release(
    wallet: &Wallet,
    row: &IntentRow,
    tip: u64,
    branch_id: u32,
) -> Result<ReleaseBuild, WalletError> {
    if let Some(why) = not_releasable(row, tip) {
        return Err(WalletError::Other(why));
    }
    if let Some(why) = residual_held(row, &wallet.store.vaults()?, tip) {
        return Err(WalletError::Other(why));
    }
    let ip = vault::parse_intent(&row.intent_script).ok_or_else(|| {
        WalletError::Other("intent-malformed: the stored intent does not parse".into())
    })?;
    if vault::script_hash256(&row.recipient_script) != ip.recipient_hash {
        return Err(WalletError::Other(
            "intent-recipient: the stored recipient is not the intent's".into(),
        ));
    }
    // The recipient: an own post-quantum key (the residual's owner, quantum spec F-3, or the
    // claimant's [`super::claim::release_recipient`]), or an own P2PKH key (an older claim).
    let recipient_address = if let Some(id) = crate::pq::pq_coin_of(&row.recipient_script)
        .filter(|id| own_coin_key(wallet, id).ok().flatten().is_some())
    {
        crate::keys::encode_pq_yec(wallet.network, &id).unwrap_or_default()
    } else if let Some(h) = script::p2pkh_hash(&row.recipient_script)
        .filter(|h| wallet.own_hashes().map(|o| o.contains(h)).unwrap_or(false))
    {
        crate::keys::encode_p2pkh(wallet.network, &h)
    } else {
        return Err(WalletError::Other(
            "intent-not-ours: the intent does not pay this wallet".into(),
        ));
    };
    // rpcversion 8: `vault_release` prices the release at the Yellowback rate by its size
    // (`YedSizeFee(VAULT_RPC_FEE, size)` capped by `YedMaxTxFee()`): the intent input (an empty-ish
    // scriptSig), the fee coins at their P2PKH bound, the recipient and a change output.
    let spendable = wallet.spendable_utxos()?;
    let sized = |n_inputs: usize| -> i64 {
        // version/header/expiry ~ 30, the intent input ~ 45, each P2PKH input ≤ 41 + 107 + 3,
        // two outputs ≤ 2 × 45 (Transaction::size_with_script_sigs is exact once built)
        wallet
            .pq_terms()
            .yed_fee(30 + 45 + n_inputs * 151 + 90 + row.recipient_script.len())
    };
    let mut fee = sized(1);
    let inputs = loop {
        let sel = coins::select_yec(&spendable, fee, true)?;
        let next = sized(sel.len());
        if next <= fee {
            break sel;
        }
        fee = next;
    };
    let selected: i64 = inputs.iter().map(|u| u.value).sum();
    let mut change = selected - fee;
    if change == TOKEN_VALUE {
        change -= 1;
    }
    if change > 0 && change < MIN_CHANGE {
        change = 0;
    }
    let mut tx = Transaction::new_v4();
    tx.expiry_height = (tip as u32).saturating_add(TX_EXPIRY_DELTA);
    tx.vin.push(TxIn {
        prevout: row.outpoint,
        script_sig: vault::intent_release_script_sig(),
        sequence: ip.delay as u32,
    });
    for u in &inputs {
        tx.vin.push(TxIn::new(u.outpoint));
    }
    tx.vout.push(TxOut {
        value: row.value,
        script_pubkey: row.recipient_script.clone(),
    });
    // Peeked, not taken: marked used only when broadcast.
    let change_row = wallet.change_address()?;
    if change > 0 {
        tx.vout.push(TxOut {
            value: change,
            script_pubkey: script::p2pkh_script(&change_row.hash160),
        });
    }
    // Every signature commits to vin[0]'s nSequence (ZIP-243 hashSequence): set before signing.
    mint::sign_p2pkh_inputs(wallet, &mut tx, &inputs, 1, branch_id)?;
    let raw = tx.serialize()?;
    let txid = tx.txid()?;
    gate::check(gate::Path::IntentRelease(row.outpoint), &raw, |op| {
        wallet.store.utxo_class(op).ok().flatten()
    })?;
    // review YEW-REVIEW-4 M2: priced at the Yellowback rate on the size `sized` assumed
    let priced_size = 30 + 45 + inputs.len() * 151 + 90 + row.recipient_script.len();
    let fee_guard = wallet.guard_fee(
        super::terms::FeeKind::Yed,
        fee,
        priced_size.max(raw.len()),
        0,
        &txid_hex(&txid),
    )?;
    Ok(ReleaseBuild {
        intent: row.outpoint,
        value: row.value,
        recipient_address,
        fee,
        inputs,
        change,
        expiry_height: tx.expiry_height,
        raw,
        txid,
        fee_guard,
    })
}

/// The key of an own post-quantum id: a vault owner (SLH-DSA, through its paired external key)
/// or a Falcon YED holder.
pub(crate) fn own_pq_key(
    wallet: &Wallet,
    id: &PqKeyId,
) -> Result<Option<crate::pq::PqKey>, WalletError> {
    if let Some(paired) = wallet.own_pq_owners()?.get(id).copied() {
        return wallet.pq_key_for_owner(id, &paired);
    }
    wallet.falcon_key_for_id(id)
}

/// The external key hash an own post-quantum id is paired with (a vault owner's, or a Falcon
/// holder's address row), as the sync records its outputs.
fn own_pq_paired(wallet: &Wallet, id: &PqKeyId) -> Result<Option<[u8; 20]>, WalletError> {
    if let Some(h) = wallet.own_pq_owners()?.get(id) {
        return Ok(Some(*h));
    }
    Ok(wallet.own_falcon_holders()?.get(id).map(|r| r.hash160))
}

/// What signs an own plain post-quantum coin. A Bonsai key signs only through the wallet, which
/// counts its signatures.
pub(crate) enum CoinKey {
    Pq(crate::pq::PqKey),
    Bonsai,
}

/// The signer of the own plain coins of `id`, `None` when they are not this wallet's.
pub(crate) fn own_coin_key(wallet: &Wallet, id: &PqKeyId) -> Result<Option<CoinKey>, WalletError> {
    if id.scheme == crate::pq::SCHEME_BONSAI {
        let own = wallet.own_bonsai_keys()?.contains_key(id);
        return Ok(own.then_some(CoinKey::Bonsai));
    }
    Ok(own_pq_key(wallet, id)?.map(CoinKey::Pq))
}

/// Sign input `index` of `tx`, a coin of `amount` zat at `id`'s `script_pubkey`, and check the
/// signature before it leaves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_own_coin(
    wallet: &Wallet,
    tx: &mut Transaction,
    index: usize,
    id: &PqKeyId,
    key: &CoinKey,
    script_pubkey: &[u8],
    amount: i64,
    tip: u64,
    branch_id: u32,
) -> Result<(), WalletError> {
    let unchanged = |_: &mut Transaction| {};
    sign_own_coin_with(
        wallet,
        tx,
        index,
        id,
        key,
        script_pubkey,
        amount,
        tip,
        branch_id,
        unchanged,
    )
}

/// [`sign_own_coin`]; `signed` sees the transaction between the signer and the check (a test
/// spoils the signature there, as a faulty signer would).
#[allow(clippy::too_many_arguments)]
fn sign_own_coin_with(
    wallet: &Wallet,
    tx: &mut Transaction,
    index: usize,
    id: &PqKeyId,
    key: &CoinKey,
    script_pubkey: &[u8],
    amount: i64,
    tip: u64,
    branch_id: u32,
    signed: impl FnOnce(&mut Transaction),
) -> Result<(), WalletError> {
    let digest = match key {
        CoinKey::Pq(key) => tx.sign_pqpkh_input(index, key, script_pubkey, amount, branch_id)?,
        CoinKey::Bonsai => {
            wallet.sign_bonsai_input(tx, index, script_pubkey, amount, tip, branch_id)?;
            let hash_type = crate::params::SIGHASH_ALL;
            tx.sighash(index, script_pubkey, amount, hash_type, branch_id)?
        }
    };
    signed(tx);
    let ok =
        crate::pq::parse_pqpkh_script_sig(&tx.vin[index].script_sig).is_some_and(|(sig, pk)| {
            let sig = &sig[..sig.len() - 1];
            match key {
                CoinKey::Pq(_) => crate::pq::verify(id.scheme, &pk, sig, &digest),
                CoinKey::Bonsai => crate::bonsai::verify(&pk, sig, &digest) == Ok(true),
            }
        });
    if !ok {
        return Err(WalletError::Other(
            "the post-quantum signature does not verify".into(),
        ));
    }
    Ok(())
}

/// Both gate layers, broadcast, locks, the history row; the intent row to `Releasing`.
pub async fn broadcast(
    wallet: &Wallet,
    client: &mut CompactClient,
    validator: &mut Validator,
    p: &ReleaseBuild,
    accept_unusual_fee: Option<&str>,
) -> Result<(String, Validation), WalletError> {
    // YEW-PORT-6 item 2: a flagged fee is never confirmed by the normal button
    super::terms::require_ack(&p.fee_guard, accept_unusual_fee)?;
    let row = wallet
        .store
        .intent(&p.intent)?
        .ok_or_else(|| WalletError::Other("intent-unknown: not an intent of this wallet".into()))?;
    // vout[0]'s own post-quantum key, by the external key it is paired with.
    let pq_paired = crate::pq::pq_coin_of(&row.recipient_script)
        .and_then(|id| own_pq_paired(wallet, &id).ok().flatten());
    let tx = gate::check_local(
        validator,
        gate::Path::IntentRelease(p.intent),
        &p.raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |_| None,
    )?;
    // layer 3 on the YEC fee inputs (not the named intent at vin[0]): no input spent as plain YEC carries YED by its creating transaction
    gate::confirm_provenance(
        client,
        gate::Path::IntentRelease(p.intent),
        &p.raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |op| wallet.store.utxo_txout(op).ok().flatten(),
    )
    .await?;
    let original = row.clone();
    let persist = || -> Result<(), WalletError> {
        // vout[0] pays the intent's own recipient; vout[1] (if any) is the change key peeked at build.
        for (n, o) in tx.vout.iter().enumerate() {
            let h = script::p2pkh_hash(&o.script_pubkey).or(if n == 0 { pq_paired } else { None });
            if let Some(h) = h {
                if n == 1 {
                    wallet.store.mark_used(&h)?;
                    wallet.ensure_gap()?;
                }
                wallet.store.insert_own_output(
                    &OutPoint {
                        txid: p.txid,
                        n: n as u32,
                    },
                    o.value,
                    &h,
                )?;
            }
        }
        let spent: i64 = p.inputs.iter().map(|u| u.value).sum();
        wallet.store.upsert_history(&HistoryRow {
            txid: p.txid,
            height: 0,
            yec_delta: p.value + p.change - spent,
            has_payload: false,
            pending: true,
            shielded: false,
            yed_delta: 0,
            kind: "claim_release".into(),
            verdict: String::new(),
            label: format!(
                "releasing {} from {} intent",
                crate::wallet::yec(p.value),
                if row.role == super::claim::ROLE_RESIDUAL {
                    "the residual"
                } else {
                    "the claim"
                }
            ),
            labelled: false,
        })?;
        wallet.store.upsert_intent(&IntentRow {
            state: IntentState::Releasing,
            spend_txid: p.txid,
            pq_spend_txid: [0; 32],
            note: format!("release {} broadcast", &txid_hex(&p.txid)[..8]),
            ..row
        })?;
        Ok(())
    };
    let validation = mint::send_recorded(
        wallet,
        &p.txid,
        &p.raw,
        p.expiry_height,
        &p.inputs,
        persist,
        || Ok(wallet.store.upsert_intent(&original)?),
        mint::try_and_send(client, validator, &p.raw, &p.txid, 0),
    )
    .await?
    .ok_or(gate::GateError::YellowbackAbsent)?;
    Ok((txid_hex(&p.txid), validation))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(height: u64, state: IntentState) -> IntentRow {
        IntentRow {
            outpoint: OutPoint {
                txid: [1; 32],
                n: 0,
            },
            vault_txid: [2; 32],
            role: "claimant".into(),
            value: 1_000_000,
            recipient_script: script::p2pkh_script(&[3; 20]),
            intent_script: Vec::new(),
            delay: 10,
            height,
            state,
            spend_txid: [0; 32],
            pq_spend_txid: [0; 32],
            note: String::new(),
            refund: Default::default(),
        }
    }

    fn holder(status: &str, quiet_until: u64, claimable: bool, held: Vec<OutPoint>) -> VaultRow {
        VaultRow {
            txid: [9; 32],
            vout: 0,
            status: status.into(),
            owner_hash160: [2; 20],
            owner: PqKeyId {
                scheme: 1,
                hash: [2; 32],
            },
            term_class: "A".into(),
            lock_height: 900,
            claim_height: 900,
            collateral_zat: 1_000_000_000,
            minted_cents: 10_000,
            mint_height: 90,
            claimable,
            underwater_at: 0,
            sweep_before: 0,
            close_height: 0,
            closing_txid: String::new(),
            void_reason: String::new(),
            updated_height: 0,
            owner_height: 91,
            app_height: 91,
            p_mint: 520_000,
            cancel: crate::store::VaultCancel {
                count: 1,
                required: 2,
                quiet_until,
                held_residuals: held,
            },
        }
    }

    /// CAN-3: a residual its position holds is not released before the quiet period ends, nor
    /// while the vault is claimable or a claim of it is in progress; it is once the vault is
    /// closed or claimed, or active, past the quiet period and not claimable.
    #[test]
    fn held_residual_waits_for_quiet_or_close() {
        let mut r = row(100, IntentState::Pending);
        r.role = crate::build::claim::ROLE_RESIDUAL.into();
        let held = vec![r.outpoint];
        // Not held by any vault: only the claim delay applies.
        assert!(residual_held(&r, &[holder("ACTIVE", 200, false, vec![])], 150).is_none());
        // Held, inside the quiet period (the release would be in block 199 < 200).
        let why = residual_held(&r, &[holder("ACTIVE", 200, false, held.clone())], 198).unwrap();
        assert!(
            why.starts_with("intent-residual-held") && why.contains("200"),
            "{why}"
        );
        // From the quiet period's end (block 200) while not claimable: may pass.
        assert!(residual_held(&r, &[holder("ACTIVE", 200, false, held.clone())], 199).is_none());
        // Past the quiet period but claimable: held.
        assert!(residual_held(&r, &[holder("ACTIVE", 200, true, held.clone())], 300).is_some());
        // A claim of the position in progress: held.
        assert!(residual_held(&r, &[holder("CLAIMING", 200, false, held.clone())], 300).is_some());
        // The position closed or claimed: released at once, inside the quiet period too.
        for status in ["CLOSED", "CLAIMED"] {
            assert!(residual_held(&r, &[holder(status, 200, true, held.clone())], 150).is_none());
        }
        // A released (or cancelled) row is not judged here.
        r.state = IntentState::Released;
        assert!(residual_held(&r, &[holder("ACTIVE", 200, true, held)], 150).is_none());
    }

    #[test]
    fn releasable_from_coin_height_plus_delay() {
        assert!(not_releasable(&row(0, IntentState::Pending), 500).is_some());
        // Mined at 100, delay 10: the release may be in block 110, i.e. built at tip 109.
        assert!(not_releasable(&row(100, IntentState::Pending), 108).is_some());
        assert!(not_releasable(&row(100, IntentState::Pending), 109).is_none());
        assert!(not_releasable(&row(100, IntentState::Releasing), 200).is_some());
        assert!(not_releasable(&row(100, IntentState::Cancelled), 200).is_some());
        assert!(vault::bip68_ok(100, 10, 110) && !vault::bip68_ok(100, 10, 109));
    }

    /// The owner's residual pays `PQPKH(owner)` (quantum spec F-3) and stays there: its release
    /// pays that own key, and a released row is not releasable again (Send spends the coin).
    #[test]
    fn residual_is_released_to_the_owner_key() {
        const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = crate::keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let w = Wallet::from_parts(
            crate::store::Store::open_in_memory().unwrap(),
            crate::params::Network::Regtest,
            &seed,
            None,
        )
        .unwrap();
        let owner = w.pq_owner_id(0);
        let mut r = IntentRow {
            role: super::super::claim::ROLE_RESIDUAL.into(),
            recipient_script: crate::pq::pqpkh_script(&owner).unwrap(),
            value: 5_000_000,
            ..row(100, IntentState::Released)
        };
        r.spend_txid = [0xab; 32];
        assert!(not_releasable(&r, 500).is_some());
        assert!(build_release(&w, &r, 500, 0x6d5b_7a31)
            .unwrap_err()
            .to_string()
            .starts_with("intent-not-open"));
        let mut foreign = IntentRow {
            state: IntentState::Pending,
            ..r.clone()
        };
        foreign.recipient_script = crate::pq::pqpkh_script(&crate::pq::PqKeyId {
            scheme: 1,
            hash: [9; 32],
        })
        .unwrap();
        assert!(build_release(&w, &foreign, 500, 0x6d5b_7a31).is_err());
    }

    /// A signature is checked before it leaves, whatever the scheme: one bit wrong in it, or the
    /// key of another, and the builder gives an error instead of a transaction.
    #[test]
    fn a_signature_that_does_not_verify_does_not_leave() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = crate::keys::seed_from_mnemonic(phrase, "").unwrap();
        let store = crate::store::Store::open_in_memory().unwrap();
        let w = Wallet::from_parts(store, crate::params::Network::Regtest, &seed, None).unwrap();
        w.set_regtest_bonsai_height(Some(1)).unwrap();
        let bonsai = w.bonsai_key_id(0).unwrap();
        w.start_bonsai_counter(&bonsai, &[]).unwrap();
        let slh = w.pq_owner_id(0);
        let slh_key = own_coin_key(&w, &slh).unwrap().unwrap();
        let cases = [(bonsai, CoinKey::Bonsai), (slh, slh_key)];
        for (id, key) in &cases {
            let script = crate::pq::pqpkh_script(id).unwrap();
            let mut tx = Transaction::new_v4();
            tx.vin.push(TxIn::new(OutPoint {
                txid: [3; 32],
                n: 0,
            }));
            let sign = |tx: &mut Transaction, spoil: Option<usize>| {
                let signed = |tx: &mut Transaction| {
                    if let Some(at) = spoil {
                        let (mut sig, pk) =
                            crate::pq::parse_pqpkh_script_sig(&tx.vin[0].script_sig).unwrap();
                        sig[at] ^= 1;
                        tx.vin[0].script_sig = crate::pq::pqpkh_script_sig(&sig, &pk).unwrap();
                    }
                };
                sign_own_coin_with(&w, tx, 0, id, key, &script, 5_000, 10, 0x6d5b_7a31, signed)
            };
            sign(&mut tx.clone(), None).unwrap();
            for at in [0, 100] {
                let e = sign(&mut tx.clone(), Some(at)).unwrap_err();
                let text = "the post-quantum signature does not verify";
                assert_eq!(e.to_string(), text, "scheme {}", id.scheme);
            }
        }
    }
}
