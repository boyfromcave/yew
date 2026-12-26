// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! UTXO classes (plan §3.7, D-W-12), the classifier, the fee reserve and `SelectYec`.
//!
//! Translation source (plan §3.6): `ycash-dd/src/yellowback/txbuilder.cpp:395-420` (`SelectYec`:
//! smallest-first, skip every P2SH, skip every token and vault); `wallet.cpp:410-427`
//! (`PreLock`: MINT ⇒ `vout[1]`, TRANSFER/REDEEM ⇒ the payload's assignments) and
//! `wallet.cpp:401-408` (`LockOwn`). The fee reserve is YEW's addition.
//!
//! **The TOKEN rule (W2, D-W-8).** `GetAddressTokens` is the *only* source of the TOKEN class.
//! An own P2PKH output of exactly `TOKEN_VALUE` that the server does not list as a token is
//! class **HELD** — never YEC — because the classifier cannot tell "10,000 zat of dust" from
//! "a token the server has not indexed yet" (a VOID mint's `vout[1]`, a transaction the index
//! is still digesting, a server without Yellowback). A HELD output is unspendable on every
//! path; losing a send to "sync first" is acceptable, burning is not (§3.7). W1 applied the
//! same rule to every `TOKEN_VALUE` output; W2 narrows it to the ones the server did not claim.
//!
//! **PENDING_TOKEN** (`PreLock`): an output of a transaction *this wallet* broadcast and has not
//! yet seen confirmed, at the vout the payload assigns cents to. Nothing may spend it; it counts
//! as "pending YED", in neither balance, until the server lists it as a token (then TOKEN) or
//! the transaction confirms without it (then HELD).

use std::collections::HashMap;

use thiserror::Error;

use crate::params::{reserve_zat, TOKEN_VALUE};
use crate::payload::{self, Payload};
use crate::script;
use crate::tx::{OutPoint, Transaction};

/// The class of a UTXO (plan §3.7). Every UTXO the wallet knows is in exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UtxoClass {
    /// A confirmed P2PKH output to an own key: YEC available.
    Yec,
    /// A YEC output set aside for YED fees.
    FeeReserve,
    /// A YED token listed by `GetAddressTokens`. YED input only.
    Token,
    /// A token output the app broadcast, not yet confirmed by the server. Nothing.
    PendingToken,
    /// `vout[0]` of an own open MINT, synthesised from the `vaults` table (W4; `GetVault` is its
    /// source, since `GetAddressUtxos` lists only own-address P2PKH outputs). REDEEM only.
    Vault,
    /// A confirmed P2SH carrier the app created, synthesised from the `mints` table (W4). Its
    /// paired MINT / CLAIM, or the sweep after the window lapsed.
    Carrier,
    /// Any P2SH the app did not create. Hidden, never spent.
    UnknownP2sh,
    /// An own P2PKH output of exactly `TOKEN_VALUE` the server does not list as a token:
    /// unclassifiable, unspendable on every path (module doc).
    Held,
    /// A `TX_PQPKH` output (`20 <keyHash> OP_1|OP_2 OP_CHECKPQSIG`, quantum spec §2.1) to one of
    /// the wallet's own post-quantum keys: the YEC residual of an in-term claim pays the vault
    /// owner's PQPKH (spec F-3, §3.3). YEC, but only an owner-signed (8 KB SLH-DSA) spend of it
    /// alone can move it; no P2PKH path selects it, and no gate path spends it yet (YEW-b adds
    /// the residual release).
    PqOwned,
    /// A coinbase output (a mining reward) to an own P2PKH key (beta4). Consensus spends it only
    /// after [`COINBASE_MATURITY`] blocks and only into a transaction with no transparent output,
    /// so it must be shielded at the exact amount ([`Path::Shield`](crate::gate::Path::Shield),
    /// no change); no ordinary path selects it.
    Coinbase,
    /// A coinbase output to one of the wallet's own post-quantum keys (beta4): the
    /// [`UtxoClass::Coinbase`] rule for a `TX_PQPKH` reward, moved only by
    /// [`Path::PqToSapling`](crate::gate::Path::PqToSapling) at the exact amount.
    PqCoinbase,
    /// A Falcon multisig output (`20 <policyHash> OP_2 OP_CHECKPQMULTISIG`) of a policy the wallet
    /// follows. k co-signers move it, so it is in no balance of this wallet, pays no fee, and no
    /// other path selects it; whatever its value, it holds no YED.
    PqMultisig,
    /// Not to an own key.
    Foreign,
}

/// `COINBASE_MATURITY` (ycash-dd / ycash6 `src/consensus/consensus.h`): blocks before a coinbase
/// output may be spent.
pub const COINBASE_MATURITY: u64 = 100;

/// The confirmations a coinbase output needs before the wallet offers it: the C++ wallet's
/// `CWalletTx::GetBlocksToMaturity` is `(COINBASE_MATURITY + 1) - depth`, so 101 (the node
/// would accept it into the mempool one block earlier; the wallets wait for 101, as yewd).
pub const COINBASE_MATURE_DEPTH: u64 = COINBASE_MATURITY + 1;

/// The blocks until a coinbase output mined at `height` is spendable by the wallet at chain tip
/// `tip` (0: mature; an unconfirmed `height` 0 is never mature).
pub fn coinbase_matures_in(height: u64, tip: u64) -> u64 {
    if height == 0 || tip < height {
        return COINBASE_MATURE_DEPTH;
    }
    let depth = tip - height + 1;
    COINBASE_MATURE_DEPTH.saturating_sub(depth)
}

/// The class of an own coin once it is known to be a coinbase output: `Yec` becomes
/// [`UtxoClass::Coinbase`], `PqOwned` [`UtxoClass::PqCoinbase`]; every other class is unchanged
/// (a held or foreign output stays what it was).
pub fn coinbase_class(class: UtxoClass) -> UtxoClass {
    match class {
        UtxoClass::Yec => UtxoClass::Coinbase,
        UtxoClass::PqOwned => UtxoClass::PqCoinbase,
        c => c,
    }
}

impl UtxoClass {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            UtxoClass::Yec => "YEC",
            UtxoClass::FeeReserve => "FEE_RESERVE",
            UtxoClass::Token => "TOKEN",
            UtxoClass::PendingToken => "PENDING_TOKEN",
            UtxoClass::Vault => "VAULT",
            UtxoClass::Carrier => "CARRIER",
            UtxoClass::UnknownP2sh => "UNKNOWN_P2SH",
            UtxoClass::Held => "HELD",
            UtxoClass::PqOwned => "PQ_OWNED",
            UtxoClass::Coinbase => "COINBASE",
            UtxoClass::PqCoinbase => "PQ_COINBASE",
            UtxoClass::PqMultisig => "PQ_MULTISIG",
            UtxoClass::Foreign => "FOREIGN",
        }
    }

    /// From the stored name.
    pub fn parse(s: &str) -> Option<UtxoClass> {
        Some(match s {
            "YEC" => UtxoClass::Yec,
            "FEE_RESERVE" => UtxoClass::FeeReserve,
            "TOKEN" => UtxoClass::Token,
            "PENDING_TOKEN" => UtxoClass::PendingToken,
            "VAULT" => UtxoClass::Vault,
            "CARRIER" => UtxoClass::Carrier,
            "UNKNOWN_P2SH" => UtxoClass::UnknownP2sh,
            "HELD" => UtxoClass::Held,
            "PQ_OWNED" => UtxoClass::PqOwned,
            "COINBASE" => UtxoClass::Coinbase,
            "PQ_COINBASE" => UtxoClass::PqCoinbase,
            "PQ_MULTISIG" => UtxoClass::PqMultisig,
            "FOREIGN" => UtxoClass::Foreign,
            _ => return None,
        })
    }

    /// True for a mining reward ([`UtxoClass::Coinbase`], [`UtxoClass::PqCoinbase`]).
    pub fn is_coinbase(self) -> bool {
        matches!(self, UtxoClass::Coinbase | UtxoClass::PqCoinbase)
    }

    /// True for the classes a **YEC-path** transaction may ever spend.
    pub fn yec_spendable(self) -> bool {
        matches!(self, UtxoClass::Yec | UtxoClass::FeeReserve)
    }

    /// True for the classes a **YED transfer** may spend: its YED inputs are `Token`, its fee
    /// inputs `Yec` / `FeeReserve`. Never a pending token, a vault, a carrier, a held output.
    pub fn transfer_spendable(self) -> bool {
        matches!(
            self,
            UtxoClass::Token | UtxoClass::Yec | UtxoClass::FeeReserve
        )
    }

    /// True for the classes whose `nValue` counts toward the YEC balance.
    pub fn counts_as_yec(self) -> bool {
        self.yec_spendable()
    }

    /// True for the classes a **MINT** may spend (W4): YEC for the collateral and fees, plus
    /// the one `Carrier` at `vin[last]`.
    pub fn mint_spendable(self) -> bool {
        self.yec_spendable() || self == UtxoClass::Carrier
    }

    /// True for the classes a **REDEEM** may spend (W4): the own `Vault` at `vin[0]` and
    /// `Token` inputs for the burn. Never YEC (the fee comes from the vault, spec §3.5).
    pub fn redeem_spendable(self) -> bool {
        matches!(self, UtxoClass::Vault | UtxoClass::Token)
    }

    /// True for the own classes a **CLAIM** may spend (W4): `Token` inputs for the burn and
    /// the `Carrier`; the vault at `vin[0]` is another wallet's and is named to the gate. Since
    /// the vault upgrade (U-23) the vault's whole value goes into intents, so the fees come from
    /// the claimant's `YEC` / `FeeReserve` too.
    pub fn claim_spendable(self) -> bool {
        matches!(self, UtxoClass::Token | UtxoClass::Carrier) || self.yec_spendable()
    }
}

/// A UTXO with its class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// The outpoint.
    pub outpoint: OutPoint,
    /// The address the server matched.
    pub address: String,
    /// The scriptPubKey.
    pub script: Vec<u8>,
    /// `nValue`.
    pub value: i64,
    /// The height it was mined at (0 while pending).
    pub height: u64,
    /// The class.
    pub class: UtxoClass,
    /// The YED cents (`Token` from `GetAddressTokens`, `PendingToken` from the payload); 0
    /// for every other class.
    pub cents: u64,
}

/// Selection errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoinError {
    /// `insufficient-yec` (`txbuilder.cpp:417`).
    #[error("insufficient-yec: need {need} zat, have {have} zat available")]
    Insufficient {
        /// The amount needed.
        need: i64,
        /// The amount selectable.
        have: i64,
    },
    /// No single transparent address of the wallet holds enough, but several together do:
    /// spending them in one transaction links those addresses publicly. ycashd refuses the same
    /// transaction under its default privacy policy (`wallet_tx_builder.cpp`
    /// `GetRequiredPrivacyPolicy`, beta2 D-5); the app asks the user and builds it only with the
    /// go-ahead ([`select_yec_linking`]'s `allow_linking`).
    #[error("{}", linking_text(*need, *best_one))]
    LinkingNeeded {
        /// The amount needed.
        need: i64,
        /// The most any one address can give.
        best_one: i64,
    },
}

fn linking_text(need: i64, best_one: i64) -> String {
    format!(
        "No single public address of this wallet holds {} (the most one holds is {}). \
         Paying it would combine coins from several of your public addresses in one \
         transaction, which shows everyone that they belong to the same wallet. Nothing was sent.",
        crate::wallet::yec(need),
        crate::wallet::yec(best_one)
    )
}

/// The classifier for an output the server listed for an own address (plan §3.7):
/// any P2SH → `UnknownP2sh` (W4 will recognise vaults and carriers); P2PKH to an own key
/// listed in `tokens` → `Token` (with its cents); P2PKH to an own key of exactly
/// `TOKEN_VALUE` otherwise → `Held` (module doc); any other P2PKH to an own key → `Yec`;
/// anything else → `Foreign`. Returns `(class, cents)`.
pub fn classify(
    outpoint: &OutPoint,
    script: &[u8],
    value: i64,
    is_own_key: impl Fn(&[u8; 20]) -> bool,
    tokens: &HashMap<OutPoint, u64>,
) -> (UtxoClass, u64) {
    if script::p2sh_hash(script).is_some() {
        return (UtxoClass::UnknownP2sh, 0);
    }
    match script::p2pkh_hash(script) {
        Some(h) if is_own_key(&h) => {
            if value == TOKEN_VALUE {
                match tokens.get(outpoint) {
                    Some(&cents) => (UtxoClass::Token, cents),
                    None => (UtxoClass::Held, 0),
                }
            } else if tokens.contains_key(outpoint) {
                (UtxoClass::Held, 0)
            } else {
                (UtxoClass::Yec, 0)
            }
        }
        _ => (UtxoClass::Foreign, 0),
    }
}

/// The class of a post-quantum coin, Bonsai included ([`crate::pq::pq_coin_of`]):
/// [`UtxoClass::PqOwned`] when `is_own_pq` claims its key id, else `Foreign`; `None` when `script`
/// is no post-quantum coin (use [`classify`]). The sync's rows
/// for the `sq…` addresses use [`classify_pq_listed`], which adds the token marker.
pub fn classify_pqpkh(
    script: &[u8],
    is_own_pq: impl Fn(&crate::pq::PqKeyId) -> bool,
) -> Option<UtxoClass> {
    let id = crate::pq::pq_coin_of(script)?;
    Some(if is_own_pq(&id) {
        UtxoClass::PqOwned
    } else {
        UtxoClass::Foreign
    })
}

/// The classifier for an output `GetAddressUtxos` listed for one of the wallet's own
/// post-quantum plain-YEC addresses (`sq…`/`tq…`/`rq…`: a Falcon holder or a vault owner;
/// lightwalletd-dd q/pqaddr indexes `TX_PQPKH` under it). The token rule of [`classify`] holds
/// here too, and more strictly, because a PQ token is spent only by the YED path through
/// `GetAddressTokens`' own rows: an output listed in `tokens` (the wallet's `GetAddressTokens`
/// answers) or of exactly `TOKEN_VALUE` → `Held` (never YEC, never spent here); any other
/// `TX_PQPKH` to an own key → [`UtxoClass::PqOwned`] (YEC that only a post-quantum signature
/// moves, outside every P2PKH path and both YEC balances); anything else → `Foreign`.
pub fn classify_pq_listed(
    outpoint: &OutPoint,
    script: &[u8],
    value: i64,
    is_own_pq: impl Fn(&crate::pq::PqKeyId) -> bool,
    tokens: &HashMap<OutPoint, u64>,
) -> (UtxoClass, u64) {
    match crate::pq::pq_coin_of(script) {
        Some(id) if is_own_pq(&id) => {
            if tokens.contains_key(outpoint) || value == TOKEN_VALUE {
                (UtxoClass::Held, 0)
            } else {
                (UtxoClass::PqOwned, 0)
            }
        }
        _ => (UtxoClass::Foreign, 0),
    }
}

/// The class of a Falcon multisig output: [`UtxoClass::PqMultisig`] when `is_own_policy` claims
/// its policy hash, else `Foreign`; `None` when `script` is not one.
pub fn classify_pq_multisig(
    script: &[u8],
    is_own_policy: impl Fn(&[u8; 32]) -> bool,
) -> Option<UtxoClass> {
    let hash = script::pq_multisig_hash(script)?;
    Some(if is_own_policy(&hash) {
        UtxoClass::PqMultisig
    } else {
        UtxoClass::Foreign
    })
}

/// The YEC held at the wallet's own post-quantum keys (class [`UtxoClass::PqOwned`]), zat: in
/// neither [`yec_balances`] number, since no P2PKH path spends it.
pub fn pq_yec_balance(utxos: &[Utxo]) -> i64 {
    utxos
        .iter()
        .filter(|u| u.class == UtxoClass::PqOwned)
        .map(|u| u.value)
        .sum()
}

/// `PreLock` (`wallet.cpp:410-427`): the outputs of `tx` — a transaction this wallet broadcast
/// — that its payload marks as YED for own keys: MINT ⇒ `vout[1]` (the minted cents),
/// TRANSFER / REDEEM ⇒ every assigned vout paid to an own key. Returns `(vout, cents)`.
/// Without a payload the transaction creates no YED and the list is empty.
pub fn pre_lock(tx: &Transaction, is_own_key: impl Fn(&[u8; 20]) -> bool) -> Vec<(u32, u64)> {
    pre_lock_scripts(tx, |s| {
        script::p2pkh_hash(s).is_some_and(|h| is_own_key(&h))
    })
}

/// [`pre_lock`] over any holder shape: `is_own_script` judges an output's scriptPubKey (a P2PKH
/// to an own key, or a `TX_PQPKH` to an own Falcon holder once TOK-PQ is in force;
/// `Wallet::is_own_holder_script`).
pub fn pre_lock_scripts(
    tx: &Transaction,
    is_own_script: impl Fn(&[u8]) -> bool,
) -> Vec<(u32, u64)> {
    let own = |n: usize| -> bool {
        tx.vout
            .get(n)
            .map(|o| is_own_script(&o.script_pubkey))
            .unwrap_or(false)
    };
    let fp = match payload::find_payload(tx) {
        Some(fp) => fp,
        None => return Vec::new(),
    };
    match &fp.payload {
        Payload::Mint { cents, .. } => {
            if tx.vout.len() > 1 && own(1) {
                vec![(1, *cents as u64)]
            } else {
                Vec::new()
            }
        }
        Payload::Transfer { assignments } | Payload::Redeem { assignments, .. } => assignments
            .iter()
            .filter(|a| own(a.vout as usize))
            .map(|a| (a.vout as u32, a.cents as u64))
            .collect(),
        _ => Vec::new(),
    }
}

/// Re-evaluate the fee reserve (plan §3.7 item 1): every `FeeReserve` goes back to `Yec`, then
/// YEC outputs are marked `FeeReserve` smallest-first until they cover [`reserve_zat`].
/// Smallest-first (the node's `SelectYec` order) so that dust ends up paying YED fees and the
/// larger outputs stay available for YEC sends.
///
/// Refinement fixed in W1 (devnet): an output larger than the whole reserve is never put into
/// it. Otherwise a wallet with one coin would show "available 0, reserved everything" and every
/// YEC send would need the override. When no small outputs exist the reserve is short and a
/// YED operation takes its fee from class `YEC` (the class table allows it: "fee if the reserve
/// is short").
pub fn apply_fee_reserve(utxos: &mut [Utxo]) {
    let target = reserve_zat();
    for u in utxos.iter_mut() {
        if u.class == UtxoClass::FeeReserve {
            u.class = UtxoClass::Yec;
        }
    }
    let mut order: Vec<usize> = (0..utxos.len())
        .filter(|&i| utxos[i].class == UtxoClass::Yec)
        .collect();
    order.sort_by_key(|&i| (utxos[i].value, utxos[i].outpoint.txid, utxos[i].outpoint.n));
    let mut covered = 0i64;
    for i in order {
        if covered >= target || utxos[i].value > target {
            break;
        }
        utxos[i].class = UtxoClass::FeeReserve;
        covered += utxos[i].value;
    }
}

/// `SelectYec` (`txbuilder.cpp:399-420`): smallest-first outputs covering `needed`, from class
/// `Yec` only, or from `FeeReserve` first then `Yec` when `use_reserve` (a YED operation, or
/// the user's explicit "send everything anyway"). Every other class is skipped: that is the
/// line that keeps a token, a vault, a carrier or a held output out of a YEC transaction.
/// Deterministic: ties break on the outpoint.
pub fn select_yec(utxos: &[Utxo], needed: i64, use_reserve: bool) -> Result<Vec<Utxo>, CoinError> {
    if needed <= 0 {
        return Ok(Vec::new());
    }
    let mut pool: Vec<&Utxo> = utxos
        .iter()
        .filter(|u| u.class == UtxoClass::Yec || (use_reserve && u.class == UtxoClass::FeeReserve))
        .collect();
    // Reserve first when allowed, then smallest-first within each class.
    pool.sort_by_key(|u| {
        (
            u.class != UtxoClass::FeeReserve,
            u.value,
            u.outpoint.txid,
            u.outpoint.n,
        )
    });
    let mut selected = Vec::new();
    let mut total = 0i64;
    for u in &pool {
        selected.push((*u).clone());
        total += u.value;
        if total >= needed {
            return Ok(selected);
        }
    }
    Err(CoinError::Insufficient {
        need: needed,
        have: total,
    })
}

/// [`select_yec`] that keeps the wallet's transparent addresses apart (beta2 D-5, the privacy
/// policy of ycashd's `z_sendmany`): unless `allow_linking`, the coins all come from one address
/// (one `scriptPubKey`). Every address that can cover `needed` alone is tried with the same
/// smallest-first rule; the one needing the fewest inputs wins, then the smallest total, then
/// the lowest script (deterministic). When no single address covers it but the addresses
/// together do, the answer is [`CoinError::LinkingNeeded`]: the caller asks the user and calls
/// again with `allow_linking` (then exactly [`select_yec`]).
pub fn select_yec_linking(
    utxos: &[Utxo],
    needed: i64,
    use_reserve: bool,
    allow_linking: bool,
) -> Result<Vec<Utxo>, CoinError> {
    if allow_linking || needed <= 0 {
        return select_yec(utxos, needed, use_reserve);
    }
    let mut by_script: std::collections::BTreeMap<&[u8], Vec<Utxo>> = Default::default();
    for u in utxos {
        by_script
            .entry(u.script.as_slice())
            .or_default()
            .push(u.clone());
    }
    let mut best: Option<Vec<Utxo>> = None;
    let mut best_one = 0i64;
    for group in by_script.values() {
        match select_yec(group, needed, use_reserve) {
            Ok(sel) => {
                let key = |v: &[Utxo]| (v.len(), v.iter().map(|u| u.value).sum::<i64>());
                if best.as_deref().is_none_or(|b| key(&sel) < key(b)) {
                    best = Some(sel);
                }
            }
            Err(CoinError::Insufficient { have, .. }) => best_one = best_one.max(have),
            Err(e) => return Err(e),
        }
    }
    if let Some(sel) = best {
        return Ok(sel);
    }
    // No one address covers it: the whole pool decides between "insufficient" and "linking".
    select_yec(utxos, needed, use_reserve)?;
    Err(CoinError::LinkingNeeded {
        need: needed,
        best_one,
    })
}

/// The number of distinct transparent addresses (scripts) the coins come from.
pub fn distinct_addresses(coins: &[Utxo]) -> usize {
    coins
        .iter()
        .map(|u| u.script.as_slice())
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

/// `RankedCoins` (`txbuilder.cpp:501-510`): the spendable YED coins in the selector's canonical
/// order `(cents, txid, vout)` — the txid compared as its internal bytes, as `uint256::operator<`
/// does — so two wallets with the same coins select the same inputs (H1).
pub fn ranked_tokens(utxos: &[Utxo]) -> Vec<Utxo> {
    let mut coins: Vec<Utxo> = utxos
        .iter()
        .filter(|u| u.class == UtxoClass::Token)
        .cloned()
        .collect();
    coins.sort_by(|a, b| {
        a.cents
            .cmp(&b.cents)
            .then(a.outpoint.txid.cmp(&b.outpoint.txid))
            .then(a.outpoint.n.cmp(&b.outpoint.n))
    });
    coins
}

/// The two YEC numbers the user sees: `(available, reserved)`.
pub fn yec_balances(utxos: &[Utxo]) -> (i64, i64) {
    let mut avail = 0;
    let mut reserved = 0;
    for u in utxos {
        match u.class {
            UtxoClass::Yec => avail += u.value,
            UtxoClass::FeeReserve => reserved += u.value,
            _ => {}
        }
    }
    (avail, reserved)
}

/// The two YED numbers: `(cents, pending cents)` — `Token` and `PendingToken` respectively.
pub fn yed_balances(utxos: &[Utxo]) -> (u64, u64) {
    let mut cents = 0;
    let mut pending = 0;
    for u in utxos {
        match u.class {
            UtxoClass::Token => cents = u64::saturating_add(cents, u.cents),
            UtxoClass::PendingToken => pending = u64::saturating_add(pending, u.cents),
            _ => {}
        }
    }
    (cents, pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(n: u32, value: i64, class: UtxoClass) -> Utxo {
        Utxo {
            outpoint: OutPoint {
                txid: [n as u8; 32],
                n,
            },
            address: String::new(),
            script: Vec::new(),
            value,
            height: 1,
            class,
            cents: 0,
        }
    }

    fn at(n: u32, value: i64, addr: u8) -> Utxo {
        Utxo {
            script: vec![addr],
            ..u(n, value, UtxoClass::Yec)
        }
    }

    /// beta2 D-5 (lane KG-YEWD-FIX): one address when one covers the amount, the refusal when
    /// only several together do, the plain selector with the go-ahead.
    #[test]
    fn select_yec_keeps_addresses_apart_unless_allowed() {
        // address 1: 30 + 40; address 2: 50; address 3: 10 + 10 + 10
        let coins = vec![
            at(1, 30, 1),
            at(2, 40, 1),
            at(3, 50, 2),
            at(4, 10, 3),
            at(5, 10, 3),
            at(6, 10, 3),
        ];
        // the plain selector links: smallest-first takes 10+10+10+30 from addresses 1 and 3
        let plain = select_yec(&coins, 60, false).unwrap();
        assert_eq!(distinct_addresses(&plain), 2);
        // one address: address 1 (30 + 40) is the only one holding 60
        let one = select_yec_linking(&coins, 60, false, false).unwrap();
        assert_eq!(distinct_addresses(&one), 1);
        assert_eq!(one.iter().map(|u| u.value).sum::<i64>(), 70);
        // fewest inputs wins: address 2's one coin (50) over address 1's two
        let one = select_yec_linking(&coins, 45, false, false).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].value, 50);
        // then the smallest total: 25 from address 3 (30) beats address 1 (30 + 40 = 70)
        let one = select_yec_linking(&coins, 25, false, false).unwrap();
        assert_eq!(one.iter().map(|u| u.value).sum::<i64>(), 30);
        assert_eq!(distinct_addresses(&one), 1);
        // only several together hold 100: refused, naming the best single address
        let e = select_yec_linking(&coins, 100, false, false).unwrap_err();
        assert_eq!(
            e,
            CoinError::LinkingNeeded {
                need: 100,
                best_one: 70
            }
        );
        assert!(e.to_string().contains("several of your public addresses"));
        // with the go-ahead: the plain selector, input for input
        assert_eq!(
            select_yec_linking(&coins, 100, false, true).unwrap(),
            select_yec(&coins, 100, false).unwrap()
        );
        // more than everything: still "insufficient", never the linking question
        assert!(matches!(
            select_yec_linking(&coins, 1_000, false, false),
            Err(CoinError::Insufficient {
                need: 1_000,
                have: 150
            })
        ));
        // the reserve override keeps the rule: a reserve coin at address 2 joins only address 2
        let mut with_reserve = coins.clone();
        with_reserve.push(Utxo {
            class: UtxoClass::FeeReserve,
            ..at(7, 25, 2)
        });
        assert!(select_yec_linking(&with_reserve, 75, false, false).is_err());
        let r = select_yec_linking(&with_reserve, 75, true, false).unwrap();
        assert_eq!(distinct_addresses(&r), 1);
        assert_eq!(r.iter().map(|u| u.value).sum::<i64>(), 75);
    }

    #[test]
    fn classifier_token_held_yec_p2sh_foreign() {
        let own = [1u8; 20];
        let is_own = |h: &[u8; 20]| *h == own;
        let op = OutPoint {
            txid: [9; 32],
            n: 1,
        };
        let listed: HashMap<OutPoint, u64> = [(op, 500u64)].into_iter().collect();
        let none = HashMap::new();
        let p2pkh = script::p2pkh_script(&own);
        assert_eq!(
            classify(&op, &p2pkh, 50_000, is_own, &none),
            (UtxoClass::Yec, 0)
        );
        assert_eq!(
            classify(&op, &p2pkh, TOKEN_VALUE, is_own, &none),
            (UtxoClass::Held, 0)
        );
        assert_eq!(
            classify(&op, &p2pkh, TOKEN_VALUE, is_own, &listed),
            (UtxoClass::Token, 500)
        );
        // A listed outpoint is a token only at exactly TOKEN_VALUE; otherwise it is held, never
        // spent as a token (whose value the builder assumes) nor as YEC.
        assert_eq!(
            classify(&op, &p2pkh, 12_345, is_own, &listed),
            (UtxoClass::Held, 0)
        );
        assert_eq!(
            classify(&op, &p2pkh, 5_000_000_000, is_own, &listed),
            (UtxoClass::Held, 0)
        );
        let other = OutPoint {
            txid: [9; 32],
            n: 2,
        };
        assert_eq!(
            classify(&other, &p2pkh, TOKEN_VALUE, is_own, &listed),
            (UtxoClass::Held, 0)
        );
        assert_eq!(
            classify(&op, &script::p2sh_script(&own), 50_000, is_own, &listed),
            (UtxoClass::UnknownP2sh, 0)
        );
        assert_eq!(
            classify(
                &op,
                &script::p2pkh_script(&[2; 20]),
                50_000,
                is_own,
                &listed
            ),
            (UtxoClass::Foreign, 0)
        );
        assert_eq!(
            classify(&op, &[0x6a, 0x01, 0x00], 0, is_own, &listed),
            (UtxoClass::Foreign, 0)
        );
        // TX_PQPKH (the claim residual, spec F-3): never YEC to the P2PKH classifier; its own
        // classifier knows the wallet's PQ keys.
        let mine_pq = crate::pq::PqKeyId {
            scheme: 1,
            hash: [4; 32],
        };
        let pqpkh = crate::pq::pqpkh_script(&mine_pq).unwrap();
        assert_eq!(
            classify(&op, &pqpkh, 50_000, |_| true, &listed),
            (UtxoClass::Foreign, 0)
        );
        assert_eq!(
            classify_pqpkh(&pqpkh, |id| *id == mine_pq),
            Some(UtxoClass::PqOwned)
        );
        assert_eq!(classify_pqpkh(&pqpkh, |_| false), Some(UtxoClass::Foreign));
        assert_eq!(classify_pqpkh(&p2pkh, |_| true), None);
        assert_eq!(UtxoClass::parse("PQ_OWNED"), Some(UtxoClass::PqOwned));
        assert!(!UtxoClass::PqOwned.yec_spendable());
        // beta4: a mining reward is its own class, spendable by no ordinary path
        for (c, name) in [
            (UtxoClass::Coinbase, "COINBASE"),
            (UtxoClass::PqCoinbase, "PQ_COINBASE"),
        ] {
            assert_eq!(UtxoClass::parse(name), Some(c));
            assert_eq!(c.as_str(), name);
            assert!(c.is_coinbase());
            assert!(!c.yec_spendable() && !c.transfer_spendable() && !c.mint_spendable());
            assert!(!c.redeem_spendable() && !c.claim_spendable() && !c.counts_as_yec());
        }
        assert_eq!(coinbase_class(UtxoClass::Yec), UtxoClass::Coinbase);
        assert_eq!(coinbase_class(UtxoClass::PqOwned), UtxoClass::PqCoinbase);
        assert_eq!(coinbase_class(UtxoClass::Held), UtxoClass::Held);
        assert_eq!(coinbase_class(UtxoClass::Foreign), UtxoClass::Foreign);
        for c in [
            UtxoClass::Yec,
            UtxoClass::Held,
            UtxoClass::Token,
            UtxoClass::PendingToken,
            UtxoClass::Vault,
        ] {
            assert_eq!(UtxoClass::parse(c.as_str()), Some(c));
        }
        assert!(UtxoClass::Token.transfer_spendable());
        assert!(!UtxoClass::PendingToken.transfer_spendable());
        assert!(!UtxoClass::Held.transfer_spendable());
        assert!(!UtxoClass::Token.yec_spendable());
    }

    /// The outputs `GetAddressUtxos` lists for an own `sq…`/`rq…` address: YED is never YEC.
    #[test]
    fn pq_listed_outputs() {
        let mine = crate::pq::PqKeyId {
            scheme: 2,
            hash: [5; 32],
        };
        let owner = crate::pq::PqKeyId {
            scheme: 1,
            hash: [6; 32],
        };
        let theirs = crate::pq::PqKeyId {
            scheme: 2,
            hash: [7; 32],
        };
        let is_own = |id: &crate::pq::PqKeyId| *id == mine || *id == owner;
        let op = |n| OutPoint { txid: [3; 32], n };
        let listed: HashMap<OutPoint, u64> = [(op(0), 2_500u64)].into_iter().collect();
        let s = |id| crate::pq::pqpkh_script(&id).unwrap();
        // a token GetAddressTokens listed, whatever its value: Held, never YEC
        assert_eq!(
            classify_pq_listed(&op(0), &s(mine), 77_777, is_own, &listed),
            (UtxoClass::Held, 0)
        );
        // exactly TOKEN_VALUE but not listed (no Yellowback service, or not yet): Held
        assert_eq!(
            classify_pq_listed(&op(1), &s(mine), TOKEN_VALUE, is_own, &listed),
            (UtxoClass::Held, 0)
        );
        // plain YEC to a Falcon holder or a vault owner: PqOwned, outside both YEC balances
        assert_eq!(
            classify_pq_listed(&op(2), &s(mine), 150_000_000, is_own, &listed),
            (UtxoClass::PqOwned, 0)
        );
        assert_eq!(
            classify_pq_listed(&op(3), &s(owner), 4_000_000, is_own, &listed),
            (UtxoClass::PqOwned, 0)
        );
        assert_eq!(
            classify_pq_listed(&op(4), &s(theirs), 4_000_000, is_own, &listed),
            (UtxoClass::Foreign, 0)
        );
        // a P2PKH script is not this classifier's (the server answered something else)
        assert_eq!(
            classify_pq_listed(
                &op(5),
                &script::p2pkh_script(&[1; 20]),
                9,
                |_| true,
                &listed
            ),
            (UtxoClass::Foreign, 0)
        );
        let rows: Vec<Utxo> = [
            (2, 150_000_000, UtxoClass::PqOwned),
            (3, 4_000_000, UtxoClass::PqOwned),
            (0, 77_777, UtxoClass::Held),
            (6, 1_000, UtxoClass::Yec),
        ]
        .into_iter()
        .map(|(n, value, class)| Utxo {
            outpoint: op(n),
            address: String::new(),
            script: Vec::new(),
            value,
            height: 1,
            class,
            cents: 0,
        })
        .collect();
        assert_eq!(pq_yec_balance(&rows), 154_000_000);
        assert_eq!(yec_balances(&rows), (1_000, 0));
        assert_eq!(yed_balances(&rows), (0, 0));
        assert!(!UtxoClass::PqOwned.counts_as_yec());
        assert!(!UtxoClass::PqOwned.transfer_spendable());
        assert!(!UtxoClass::PqOwned.mint_spendable());
    }

    /// A multisig coin is a class of its own: in no balance, spendable by no path, and never a fee
    /// source, even when it is the only coin or the smallest one.
    #[test]
    fn multisig_coin_is_never_spendable() {
        use UtxoClass::PqMultisig;
        let script = script::pq_multisig_script(&[8; 32]);
        assert_eq!(
            classify_pq_multisig(&script, |h| *h == [8; 32]),
            Some(PqMultisig)
        );
        assert_eq!(
            classify_pq_multisig(&script, |_| false),
            Some(UtxoClass::Foreign)
        );
        for other in [
            script::p2pkh_script(&[8; 20]),
            crate::pq::pqpkh_script(&crate::pq::PqKeyId {
                scheme: 2,
                hash: [8; 32],
            })
            .unwrap(),
        ] {
            assert_eq!(classify_pq_multisig(&other, |_| true), None);
        }
        // the other classifiers never take one for a coin of a single key
        let none = HashMap::new();
        let op = u(1, 0, PqMultisig).outpoint;
        assert_eq!(classify_pqpkh(&script, |_| true), None);
        for value in [TOKEN_VALUE, 1_000_000] {
            assert_eq!(
                classify(&op, &script, value, |_| true, &none).0,
                UtxoClass::Foreign
            );
            assert_eq!(
                classify_pq_listed(&op, &script, value, |_| true, &none).0,
                UtxoClass::Foreign
            );
        }

        assert_eq!(PqMultisig.as_str(), "PQ_MULTISIG");
        assert_eq!(UtxoClass::parse("PQ_MULTISIG"), Some(PqMultisig));
        assert_eq!(coinbase_class(PqMultisig), PqMultisig);
        assert!(!PqMultisig.yec_spendable() && !PqMultisig.counts_as_yec());
        assert!(!PqMultisig.transfer_spendable() && !PqMultisig.mint_spendable());
        assert!(!PqMultisig.redeem_spendable() && !PqMultisig.claim_spendable());
        assert!(!PqMultisig.is_coinbase());

        let mut coins = vec![u(1, 5_000, PqMultisig), u(2, 90_000_000, PqMultisig)];
        assert_eq!(yec_balances(&coins), (0, 0));
        assert_eq!(yed_balances(&coins), (0, 0));
        assert_eq!(pq_yec_balance(&coins), 0);
        for reserve in [false, true] {
            assert_eq!(
                select_yec(&coins, 1_000, reserve),
                Err(CoinError::Insufficient {
                    need: 1_000,
                    have: 0
                })
            );
            assert!(select_yec_linking(&coins, 1_000, reserve, true).is_err());
        }
        coins.push(u(3, 6_000, UtxoClass::Yec));
        apply_fee_reserve(&mut coins);
        assert_eq!(coins[0].class, PqMultisig);
        assert_eq!(coins[1].class, PqMultisig);
        assert_eq!(coins[2].class, UtxoClass::FeeReserve);
        let picked = select_yec(&coins, 1_000, true).unwrap();
        assert_eq!(picked, [coins[2].clone()]);
        assert!(select_yec(&coins, 7_000, true).is_err());
    }

    #[test]
    fn pre_lock_rule() {
        use crate::payload::{encode, Assignment};
        use crate::tx::TxOut;
        let own = [1u8; 20];
        let is_own = |h: &[u8; 20]| *h == own;
        let mine = script::p2pkh_script(&own);
        let theirs = script::p2pkh_script(&[2; 20]);
        // TRANSFER: vout 0 theirs (500), vout 1 mine (250), payload at 2.
        let mut tx = Transaction::new_v4();
        tx.vout.push(TxOut {
            value: TOKEN_VALUE,
            script_pubkey: theirs.clone(),
        });
        tx.vout.push(TxOut {
            value: TOKEN_VALUE,
            script_pubkey: mine.clone(),
        });
        let p = Payload::Transfer {
            assignments: vec![
                Assignment {
                    vout: 0,
                    cents: 500,
                },
                Assignment {
                    vout: 1,
                    cents: 250,
                },
            ],
        };
        tx.vout.push(TxOut {
            value: 0,
            script_pubkey: payload::payload_script(&encode(&p).unwrap()),
        });
        assert_eq!(pre_lock(&tx, is_own), vec![(1, 250)]);
        // MINT: vout[1] is the token when mine.
        let mut m = Transaction::new_v4();
        m.vout.push(TxOut {
            value: 1_000,
            script_pubkey: script::p2sh_script(&[3; 20]),
        });
        m.vout.push(TxOut {
            value: TOKEN_VALUE,
            script_pubkey: mine.clone(),
        });
        let mp = Payload::Mint {
            term_class: 0,
            cents: 10_000,
            lock_height: 1,
            ref_height: 1,
            owner: crate::pq::PqKeyId {
                scheme: 1,
                hash: [2; 32],
            },
            fee_vout: 0xFF,
            attest_fee_vout: 0xFF,
        };
        m.vout.push(TxOut {
            value: 0,
            script_pubkey: payload::payload_script(&encode(&mp).unwrap()),
        });
        assert_eq!(pre_lock(&m, is_own), vec![(1, 10_000)]);
        m.vout[1].script_pubkey = theirs;
        assert!(pre_lock(&m, is_own).is_empty());
        // No payload: nothing.
        let mut plain = Transaction::new_v4();
        plain.vout.push(TxOut {
            value: TOKEN_VALUE,
            script_pubkey: mine,
        });
        assert!(pre_lock(&plain, is_own).is_empty());
    }

    #[test]
    fn fee_reserve_takes_smallest_first_and_is_idempotent() {
        let mut v = vec![
            u(1, 100_000, UtxoClass::Yec),
            u(2, 4_000, UtxoClass::Yec),
            u(3, 2_000, UtxoClass::FeeReserve),
            u(4, TOKEN_VALUE, UtxoClass::Held),
            u(5, 500_000, UtxoClass::Yec),
        ];
        apply_fee_reserve(&mut v);
        // 2_000 + 4_000 + 100_000 = 106_000 >= 105_000; the 500_000 stays YEC.
        assert_eq!(v[2].class, UtxoClass::FeeReserve);
        assert_eq!(v[1].class, UtxoClass::FeeReserve);
        assert_eq!(v[0].class, UtxoClass::FeeReserve);
        assert_eq!(v[4].class, UtxoClass::Yec);
        assert_eq!(v[3].class, UtxoClass::Held);
        let snapshot = v.clone();
        apply_fee_reserve(&mut v);
        assert_eq!(v, snapshot);
        assert_eq!(yec_balances(&v), (500_000, 106_000));
        // One coin larger than the reserve is never reserved.
        let mut big = vec![
            u(1, 150_000_000, UtxoClass::Yec),
            u(2, 200_000, UtxoClass::Yec),
        ];
        apply_fee_reserve(&mut big);
        assert_eq!(yec_balances(&big), (150_200_000, 0));
    }

    #[test]
    fn select_yec_skips_every_non_yec_class() {
        let v = vec![
            u(1, 30_000, UtxoClass::Yec),
            u(2, 10_000, UtxoClass::Held),
            u(3, 10_000, UtxoClass::Token),
            u(4, 5_000, UtxoClass::FeeReserve),
            u(5, 20_000, UtxoClass::Yec),
            u(6, 1_000_000, UtxoClass::Vault),
            u(7, 1_000_000, UtxoClass::Carrier),
            u(8, 1_000_000, UtxoClass::UnknownP2sh),
            u(9, 10_000, UtxoClass::PendingToken),
        ];
        let s = select_yec(&v, 25_000, false).unwrap();
        assert_eq!(
            s.iter().map(|x| x.outpoint.n).collect::<Vec<_>>(),
            vec![5, 1]
        );
        assert_eq!(
            select_yec(&v, 60_000, false),
            Err(CoinError::Insufficient {
                need: 60_000,
                have: 50_000
            })
        );
        let r = select_yec(&v, 3_000, true).unwrap();
        assert_eq!(r[0].outpoint.n, 4, "reserve first when allowed");
        assert!(select_yec(&v, 0, false).unwrap().is_empty());
    }

    #[test]
    fn ranked_tokens_and_yed_balances() {
        let mut a = u(1, TOKEN_VALUE, UtxoClass::Token);
        a.cents = 500;
        a.outpoint.txid = [5; 32];
        let mut b = u(2, TOKEN_VALUE, UtxoClass::Token);
        b.cents = 500;
        b.outpoint.txid = [4; 32];
        let mut c = u(3, TOKEN_VALUE, UtxoClass::Token);
        c.cents = 100;
        let mut p = u(4, TOKEN_VALUE, UtxoClass::PendingToken);
        p.cents = 700;
        let v = vec![a.clone(), b.clone(), c.clone(), p, u(5, 9, UtxoClass::Yec)];
        let r = ranked_tokens(&v);
        assert_eq!(r, vec![c, b, a]);
        assert_eq!(yed_balances(&v), (1_100, 700));
    }

    /// beta4: a coinbase mined at `h` is offered at depth 101 (tip h + 100), as the C++ wallet's
    /// `GetBlocksToMaturity`; unconfirmed or above the tip it is never mature.
    #[test]
    fn coinbase_maturity_is_101_confirmations() {
        assert_eq!(COINBASE_MATURE_DEPTH, 101);
        assert_eq!(coinbase_matures_in(500, 500), 100); // 1 confirmation
        assert_eq!(coinbase_matures_in(500, 599), 1); // 100 confirmations
        assert_eq!(coinbase_matures_in(500, 600), 0); // 101 confirmations
        assert_eq!(coinbase_matures_in(500, 10_000), 0);
        assert_eq!(coinbase_matures_in(0, 600), 101);
        assert_eq!(coinbase_matures_in(700, 600), 101);
    }
}
