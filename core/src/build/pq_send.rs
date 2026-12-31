// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! A plain YEC send **from** one of the wallet's own post-quantum addresses (`sqf…`/`sqs…`, a
//! Falcon holder's or a vault owner's `TX_PQPKH` coins; beta2 D-2, D-4, D-8) to a transparent
//! recipient of either kind: an ECC `s1…`/`s3…` or another post-quantum address. The shape is
//! planned by [`super::any_to_any::plan_pq_source`], the planner yewd's `z_sendmany` uses (the
//! fee priced on the size, change back to the source address, ycash6's error texts), and signed
//! with the wallet's post-quantum key through the existing [`Transaction::sign_pqpkh_input`], one
//! input at a time. The transaction carries no Sapling part.
//!
//! From the network's first-use height on, two or more coins share one signature
//! ([`crate::pq_shared`]); no other builder does this. When the server refuses such a send
//! ([`shared_refused`]), [`rebuild_alone`] makes a new preview with one signature per input,
//! unless the refused send is on record: its coins are then held until it can no longer be
//! confirmed, and the next preview, which shares nothing, spends other coins.
//!
//! Burn safety (the gate's [`gate::Path::PqSpend`]): only `PQ_OWNED` rows are candidates, so never
//! a token (the sync's `GetAddressTokens` answers mark every listed PQ outpoint `HELD`, and so is
//! every output of exactly `TOKEN_VALUE`), never a P2PKH coin, never the fee reserve; the local
//! layer refuses any other input class, any payload and any output of exactly `TOKEN_VALUE`; the
//! remote layer (the node's `ValidateRawTransaction`, `ok, burned 0`) runs when the server offers
//! Yellowback. Without the service (W-P1: a network without the YED module) the send is plain YEC
//! on the local layer and layer 3, as an ECC send is, and a wallet that has held YED is refused
//! (`gate::refuse_held_absent`).
//!
//! A Sapling recipient (beta2 item 5, native only, [`build_pq_to_sapling`]): the same plan with
//! the recipient in the Sapling part, the hybrid builder (`build::hybrid`: the Sapling output
//! proven, each post-quantum input signed over the ZIP-243 digest that covers it, then the
//! binding signature) and the gate's [`gate::Path::PqToSapling`] (PQ_OWNED inputs only, the
//! change only to the source, D-4). The browser build refuses it (no prover there).
//!
//! A post-quantum recipient paid from Sapling notes is [`super::sapling_pq`]'s.

use crate::build::any_to_any::{self as plan, PlanRecipient, PqCoin};
use crate::coins::{self, Utxo, UtxoClass};
use crate::gate::{self, Validator};
use crate::keys::{self, YecDestination};
use crate::net::{CompactClient, Validation};
use crate::params::{self, PqFeature, TOKEN_VALUE, TX_EXPIRY_DELTA};
use crate::pq_shared;
use crate::store::HistoryRow;
use crate::tx::{txid_hex, Transaction, TxError, TxIn, TxOut};
use crate::wallet::{Wallet, WalletError};

use super::mint;
use super::release::{own_coin_key, sign_own_coin, CoinKey};
use super::terms;

/// The privacy policy the app sends under: the transparent sender is revealed by any spend from
/// a post-quantum address, and the recipient is transparent too (6.x `AllowFullyTransparent`,
/// `z_sendmany`'s default).
pub const APP_POLICY: &str = "AllowFullyTransparent";

/// A planned and signed post-quantum send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSendPreview {
    /// The source address as given.
    pub from: String,
    /// Its scheme (1 SLH-DSA-SHA2-128s, 2 FN-DSA-512).
    pub scheme: u8,
    /// The recipient as given.
    pub to: String,
    /// The amount paid to it (after the `TOKEN_VALUE` bump, if any).
    pub amount: i64,
    /// True when the amount was bumped from exactly `TOKEN_VALUE`.
    pub amount_bumped: bool,
    /// The fee, zat (folded dust change included).
    pub fee: i64,
    /// The change back to the source address, zat (0 = none).
    pub change: i64,
    /// The coins spent.
    pub inputs: Vec<Utxo>,
    /// `nExpiryHeight`.
    pub expiry_height: u32,
    /// The signed transaction.
    pub raw: Vec<u8>,
    /// Its txid (internal order).
    pub txid: [u8; 32],
    /// Milliseconds spent signing (an SLH-DSA signature takes noticeably longer than ECDSA);
    /// `None` where the platform has no clock to measure it (the browser).
    pub sign_millis: Option<u64>,
    /// Set when the fee is unusual ([`terms::guard_fee`]): why, for the preview to show next to
    /// the fee and the separate confirmation (review YEW-REVIEW-3 M1, YEW-REVIEW-4 M2).
    pub fee_note: Option<String>,
    /// The fee guard: [`broadcast`] refuses a flagged fee without its acknowledgement.
    pub fee_guard: terms::FeeGuard,
    /// The gate path both layers check: [`gate::Path::PqSpend`], or
    /// [`gate::Path::PqToSapling`] for a Sapling recipient.
    pub path: gate::Path,
    /// The inputs share one signature ([`crate::pq_shared`]).
    pub shared: bool,
}

/// The Sapling side of a post-quantum -> Sapling send (beta2 item 5): the account's spending key
/// (the output's viewing key) and where the proving parameters come from: a directory natively,
/// or (beta4) the prover the wallet already holds, loaded from the parameter bytes the browser
/// caches ([`SaplingSide::loaded`]).
pub struct SaplingSide {
    pub(crate) extsk: sapling_crypto::zip32::ExtendedSpendingKey,
    pub(crate) params_dir: std::path::PathBuf,
    /// Prove with the wallet's loaded prover (`Shielded::loaded_prover`), not `params_dir`.
    pub(crate) loaded: bool,
}

impl SaplingSide {
    /// The wallet's Sapling account and the parameters under `params_dir`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn of(wallet: &Wallet, params_dir: &std::path::Path) -> Result<SaplingSide, WalletError> {
        Ok(SaplingSide {
            extsk: wallet.shielded()?.extended_spending_key(),
            params_dir: params_dir.to_path_buf(),
            loaded: false,
        })
    }

    /// The wallet's Sapling account and the prover it has loaded (beta4: the browser's, from the
    /// verified parameter bytes in its cache); refused when none is loaded.
    pub fn loaded(wallet: &Wallet) -> Result<SaplingSide, WalletError> {
        let sh = wallet.shielded()?;
        if !sh.has_prover() {
            return Err(other(
                "params: the Sapling proving parameters are not loaded (fetch them first)",
            ));
        }
        Ok(SaplingSide {
            extsk: sh.extended_spending_key(),
            params_dir: std::path::PathBuf::new(),
            loaded: true,
        })
    }
}

/// The node's `TX_EXPIRY_HEIGHT_THRESHOLD` (ycash6 `src/consensus/consensus.h`): an expiry
/// height must be below it.
const TX_EXPIRY_HEIGHT_THRESHOLD: u32 = 500_000_000;

fn other(m: impl Into<String>) -> WalletError {
    WalletError::Other(m.into())
}

/// Plan and sign a send of `amount` zat from the own post-quantum address `from` to the
/// transparent address `to`, at `tip` under the next block's `branch_id`. Nothing is broadcast.
pub fn build_pq_send(
    wallet: &Wallet,
    from: &str,
    to: &str,
    amount: i64,
    tip: u64,
    branch_id: u32,
) -> Result<PqSendPreview, WalletError> {
    let share_from = share_from(wallet);
    build(
        wallet, None, from, to, amount, tip, branch_id, false, share_from, None,
    )
}

/// [`build_pq_send`] to a Sapling address `to` of this network (beta2 item 5): the plan's
/// recipient in the Sapling part, signed by the hybrid builder, gate path
/// [`gate::Path::PqToSapling`]. Native only.
pub fn build_pq_to_sapling(
    wallet: &Wallet,
    side: &SaplingSide,
    from: &str,
    to: &str,
    amount: i64,
    tip: u64,
    branch_id: u32,
) -> Result<PqSendPreview, WalletError> {
    let (side, share_from) = (Some(side), share_from(wallet));
    build(
        wallet, side, from, to, amount, tip, branch_id, false, share_from, None,
    )
}

/// One of the wallet's own post-quantum addresses holding plain YEC, any plain scheme (1
/// SLH-DSA, 2 Falcon, 3 Bonsai).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqBalance {
    pub address: String,
    pub scheme: u8,
    /// Its confirmed, spendable `PQ_OWNED` YEC, zat.
    pub balance: i64,
}

/// The wallet's own post-quantum addresses that hold spendable plain YEC, largest first. Bonsai
/// counts (`pq_coin_of`, not `pqpkh_of`); a mainnet Bonsai address has no form and is left out.
pub fn pq_balances(wallet: &Wallet) -> Result<Vec<PqBalance>, WalletError> {
    let mut by: std::collections::HashMap<Vec<u8>, i64> = std::collections::HashMap::new();
    for u in wallet.spendable_utxos()? {
        if u.class == UtxoClass::PqOwned && u.height > 0 {
            *by.entry(u.script.clone()).or_default() += u.value;
        }
    }
    let mut out: Vec<PqBalance> = by
        .into_iter()
        .filter_map(|(script, balance)| {
            let id = crate::pq::pq_coin_of(&script)?;
            Some(PqBalance {
                address: keys::encode_pq_yec(wallet.network, &id)?,
                scheme: id.scheme,
                balance,
            })
        })
        .collect();
    out.sort_by(|a, b| b.balance.cmp(&a.balance).then(a.address.cmp(&b.address)));
    Ok(out)
}

/// The Automatic order over post-quantum sources (UX plan D3a): Falcon, then SLH-DSA, then
/// Bonsai; within a scheme the largest address first.
fn automatic_rank(scheme: u8) -> u8 {
    match scheme {
        crate::pq::SCHEME_FN_DSA_512 => 0,
        crate::pq::SCHEME_SLH_DSA_SHA2_128S => 1,
        _ => 2,
    }
}

/// Automatic funding from post-quantum YEC (UX plan D3a), for when the private and legacy
/// balances cannot pay `amount` with its fee: the first own address, in [`automatic_rank`]
/// order, that holds more than `amount` and builds. One address per transaction; the fee comes
/// from its inputs at the post-quantum rule (ycash6 `wallet.cpp:8539`), change back to it (D6).
/// `Ok(None)` when no address holds more than `amount`; when some do and none builds, the first
/// one's refusal. `side` is the Sapling part for a `ys1…` recipient ([`build_pq_to_sapling`]).
pub fn build_pq_send_automatic(
    wallet: &Wallet,
    side: Option<&SaplingSide>,
    to: &str,
    amount: i64,
    tip: u64,
    branch_id: u32,
) -> Result<Option<PqSendPreview>, WalletError> {
    let mut candidates: Vec<PqBalance> = pq_balances(wallet)?
        .into_iter()
        .filter(|b| b.balance > amount)
        .collect();
    candidates.sort_by_key(|b| (automatic_rank(b.scheme), std::cmp::Reverse(b.balance)));
    let mut first_error = None;
    for c in candidates {
        let built = match side {
            Some(side) => build_pq_to_sapling(wallet, side, &c.address, to, amount, tip, branch_id),
            None => build_pq_send(wallet, &c.address, to, amount, tip, branch_id),
        };
        match built {
            Ok(p) => return Ok(Some(p)),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    first_error.map_or(Ok(None), Err)
}

/// beta4, "move mining reward to Sapling": every mature mining reward (class
/// [`UtxoClass::PqCoinbase`], at least [`coins::COINBASE_MATURE_DEPTH`] confirmations at `tip`;
/// the largest [`plan::MAX_PQ_INPUTS_PER_TX`] when there are more) of the own post-quantum
/// address `from`, into the wallet's own Sapling address `to` (the caller passes the account's
/// default address), at the **exact** amount: the
/// coins less the fee, no change, no transparent output (consensus spends a coinbase only so).
/// The rest is [`build_pq_to_sapling`]'s: the hybrid builder, gate path
/// [`gate::Path::PqToSapling`], the same preview and [`broadcast`]. The browser passes
/// [`SaplingSide::loaded`] (its in-memory prover; one output proof). Ordinary coins of the address are never selected here, and no ordinary send
/// ever selects a mining reward (their classes differ).
pub fn build_pq_reward_move(
    wallet: &Wallet,
    side: &SaplingSide,
    from: &str,
    to: &str,
    tip: u64,
    branch_id: u32,
) -> Result<PqSendPreview, WalletError> {
    if !crate::shielded_keys::is_sapling_address(wallet.network, to.trim()) {
        return Err(other(
            "a mining reward is moved only to a private (ys1…) address",
        ));
    }
    let (side, share_from) = (Some(side), share_from(wallet));
    build(
        wallet, side, from, to, 0, tip, branch_id, true, share_from, None,
    )
}

/// The first height whose block may hold a shared signature of this wallet; `None`: never share.
/// Never again once a server has refused one ([`Wallet::note_shared_refused`]): the next preview
/// then has one signature per input, so a refusal is no dead end.
fn share_from(wallet: &Wallet) -> Option<u64> {
    if wallet.shared_refused() {
        return None;
    }
    #[cfg(any(test, feature = "share-for-test"))]
    if let Some(h) = wallet.share_from_for_test() {
        return Some(h);
    }
    wallet
        .network
        .pq_first_use_height(PqFeature::SharedSignatures)
}

/// The one refusal that means "this server does not take shared signatures yet": the reject
/// reason of the node's relay policy, ycash6 `upgrade/pqready` at `0f32cd26`,
/// `src/policy/pqfeatures.cpp:49` (`PQFeatureRelayRefusal`), given by `AcceptToMemoryPool` as
/// `REJECT_NONSTANDARD` (`src/main.cpp:2300-2301`). `sendrawtransaction` answers
/// `-26` with `"64: pq-shared-signature-not-yet"` (`src/rpc/rawtransaction.cpp:1413`), which
/// lightwalletd hands on as `SendResponse.errorMessage`. The node's dry run does not apply this
/// rule, so no dry-run verdict means it.
pub const SHARED_NOT_YET: &str = "pq-shared-signature-not-yet";

/// Whether a `SendResponse.errorMessage` is [`SHARED_NOT_YET`]: the reason alone, or after the
/// node's reject code (`"64: "`). Nothing else: no other reason, no text around it.
fn is_shared_not_yet(message: &str) -> bool {
    let m = message.trim();
    let reason = match m.split_once(": ") {
        Some((code, rest)) if !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => m,
    };
    reason == SHARED_NOT_YET
}

/// Whether `e`, [`broadcast`]'s error for `p`, is the server refusing a transaction because it
/// shares a signature: the node's own reason for that ([`SHARED_NOT_YET`]) on the send, and no
/// other refusal (an expired, spent or underpaid send is not answered by signing it again), no
/// dry-run verdict, no timeout and no lost reply. Then [`rebuild_alone`].
pub fn shared_refused(p: &PqSendPreview, e: &WalletError) -> bool {
    use crate::net::NetError;
    p.shared
        && matches!(
            e,
            WalletError::Net(NetError::SendRejected { message, .. }) if is_shared_not_yet(message)
        )
}

/// Whether `p` has a record (pending or mined): its coins are then held. A store that cannot be
/// read counts as a record.
fn on_record(wallet: &Wallet, p: &PqSendPreview) -> bool {
    let pending = (wallet.store.pending_txs()).map(|r| r.iter().any(|(t, _, _)| *t == p.txid));
    let mined = (wallet.store.mined_txs()).map(|r| r.iter().any(|(t, _, _)| *t == p.txid));
    !matches!((pending, mined), (Ok(false), Ok(false)))
}

/// What the user reads about the coins of a refused send that is on record.
fn held_text(p: &PqSendPreview) -> String {
    format!(
        "The coins of this send are held until it expires, after block {}: check that it was not paid before paying again",
        p.expiry_height
    )
}

/// The refused send `p` ([`shared_refused`]) built again with one signature per input, at `tip`
/// (the present one: the new expiry counts from it) under `branch_id`: a new preview with its own
/// fee, to be confirmed by itself ([`require_rebuilt_fee`]). Once only: the new preview shares
/// nothing. `sapling` as for the refused one. It spends coins of the refused send only, so a
/// coin that came since is never added and both can never be mined; an ordinary send pays the
/// same amount (the higher fee comes out of the change), a reward move the same coins less the
/// higher fee. Coins that do not cover the higher fee: an error, and the next preview decides.
pub fn rebuild_alone(
    wallet: &Wallet,
    sapling: Option<&SaplingSide>,
    p: &PqSendPreview,
    tip: u64,
    branch_id: u32,
) -> Result<PqSendPreview, WalletError> {
    if !p.shared {
        return Err(other("this send already has one signature per input"));
    }
    // A refused send on record keeps its coins until it can no longer be confirmed
    // ([`mint::send_recorded`]): nothing else spends them before.
    if on_record(wallet, p) {
        return Err(other(held_text(p)));
    }
    let reward = p.inputs.iter().any(|u| u.class.is_coinbase());
    let only = Some(p.inputs.as_slice());
    let mut q = build(
        wallet, sapling, &p.from, &p.to, p.amount, tip, branch_id, reward, None, only,
    )?;
    q.amount_bumped = p.amount_bumped;
    // A server that kept the refused one must not be able to have both mined, and the user is
    // shown no coin the first preview did not show.
    let spent = |u: &Utxo| p.inputs.iter().any(|v| v.outpoint == u.outpoint);
    if q.inputs.is_empty() || !q.inputs.iter().all(spent) {
        return Err(other(
            "the wallet's coins changed since the refused send; start the send again",
        ));
    }
    // never more than the first preview showed (a reward move: less, by the higher fee)
    if q.amount > p.amount || (!reward && q.amount != p.amount) {
        return Err(other(
            "the amount changed since the refused send; start the send again",
        ));
    }
    Ok(q)
}

/// What the first preview showed, for the confirmation of its rebuild.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstPreview {
    /// Its fee, zat.
    pub fee: i64,
    /// The amount it paid, zat.
    pub amount: i64,
    /// Its change, zat.
    pub change: i64,
    /// The number of coins it spent.
    pub inputs: usize,
    /// Its `nExpiryHeight`.
    pub expiry_height: u32,
}

/// A refused shared send built again ([`answer_refusal`]): not sent, and sent only by a
/// confirmation that names its fee ([`require_rebuilt_fee`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rebuilt {
    /// The send with one signature per input.
    pub preview: PqSendPreview,
    /// The server's own words for the refusal.
    pub refusal: String,
    /// What the refused preview showed.
    pub first: FirstPreview,
}

impl Rebuilt {
    /// What the shell shows before the second confirmation: the server's words, the new fee
    /// against the first, and every other figure that changed (amount, change, coins, expiry).
    pub fn notice(&self) -> String {
        use crate::build::any_to_any::format_money;
        let (q, f) = (&self.preview, &self.first);
        let mut s = format!(
            "The server refused the send: {}. It does not accept one signature for several coins of an address yet. The send was signed again, each coin by itself, and is not sent yet. Fee: {} YEC instead of {} YEC.",
            self.refusal,
            format_money(q.fee),
            format_money(f.fee)
        );
        if q.amount != f.amount {
            s.push_str(&format!(
                " Amount: {} YEC instead of {} YEC.",
                format_money(q.amount),
                format_money(f.amount)
            ));
        }
        if q.change != f.change {
            s.push_str(&format!(
                " Change: {} YEC instead of {} YEC.",
                format_money(q.change),
                format_money(f.change)
            ));
        }
        if q.inputs.len() != f.inputs {
            s.push_str(&format!(
                " Coins spent: {} instead of {}.",
                q.inputs.len(),
                f.inputs
            ));
        }
        if q.expiry_height != f.expiry_height {
            s.push_str(&format!(
                " Expires at block {} instead of {}.",
                q.expiry_height, f.expiry_height
            ));
        }
        s.push_str(" Confirm the new fee to send it.");
        s
    }
}

/// The second confirmation of a rebuilt send: `named` is the fee, zat, the user confirmed. It
/// must be the rebuild's own; `None`, or the fee of the first preview, refuses with the notice
/// and the rebuild stays. No shell broadcasts a [`Rebuilt`] without this.
pub fn require_rebuilt_fee(r: &Rebuilt, named: Option<i64>) -> Result<(), WalletError> {
    if named == Some(r.preview.fee) {
        return Ok(());
    }
    Err(other(r.notice()))
}

/// What a shell does with `e`, [`broadcast`]'s error for `p`.
#[derive(Debug)]
pub enum RefusalAnswer {
    /// `e` as it is: any error but the refusal of a shared signature ([`shared_refused`]).
    Stands(WalletError),
    /// The refused shared send built again ([`rebuild_alone`]): to be kept, shown
    /// ([`Rebuilt::notice`]) and sent only after [`require_rebuilt_fee`].
    Rebuilt(Box<Rebuilt>),
    /// The server refused the shared signature and the send could not be built again (the coins
    /// do not cover the higher fee, …): the refusal with `message`, which says both. The next
    /// preview shares nothing.
    NotRebuilt {
        /// The server's refusal.
        refusal: WalletError,
        /// The text to show in its place.
        message: String,
    },
}

/// The answer to `e`, [`broadcast`]'s error for `p`, for every shell (the app, the browser, the
/// CLI): only a refused shared send ([`shared_refused`]) is built again, at `tip` and `branch_id`
/// as [`rebuild_alone`]; the wallet remembers the refusal, so no later preview shares. Any other
/// error is returned as it is and nothing is rebuilt.
pub fn answer_refusal(
    wallet: &Wallet,
    sapling: Option<&SaplingSide>,
    p: &PqSendPreview,
    e: WalletError,
    tip: u64,
    branch_id: u32,
) -> RefusalAnswer {
    if !shared_refused(p, &e) {
        return RefusalAnswer::Stands(e);
    }
    wallet.note_shared_refused();
    if on_record(wallet, p) {
        return RefusalAnswer::NotRebuilt {
            message: format!(
                "The server refused the send: {e}. It does not accept one signature for several coins of an address yet. {}. The next send is signed coin by coin, at a higher fee.",
                held_text(p)
            ),
            refusal: e,
        };
    }
    match rebuild_alone(wallet, sapling, p, tip, branch_id) {
        Ok(q) => RefusalAnswer::Rebuilt(Box::new(Rebuilt {
            preview: q,
            refusal: e.to_string(),
            first: FirstPreview {
                fee: p.fee,
                amount: p.amount,
                change: p.change,
                inputs: p.inputs.len(),
                expiry_height: p.expiry_height,
            },
        })),
        Err(why) => RefusalAnswer::NotRebuilt {
            message: format!(
                "The server refused the send: {e}. It does not accept one signature for several coins of an address yet, and the send could not be signed again, each coin by itself ({why}). Nothing was signed again. Start the send again: it will be signed coin by coin, at a higher fee."
            ),
            refusal: e,
        },
    }
}

/// The exact amount of a reward move: the plan over `coins` (all coinbase) whose one Sapling
/// recipient takes everything the selection holds less its fee. Starts from the coins less the
/// base fee and corrects by what the planner says (the change it would refuse, or the shortfall).
pub(crate) fn plan_reward_move(
    coins: &[PqCoin<Utxo>],
    source: &[u8],
    rate: i64,
    cap: i64,
    share: bool,
) -> Result<plan::PqSourcePlan<Utxo>, WalletError> {
    let total: i64 = coins.iter().map(|c| c.value).sum();
    let mut amount = total - plan::NODE_FEE_ZAT;
    for _ in 0..16 {
        if amount <= 0 {
            break;
        }
        let r = [PlanRecipient {
            script: None,
            amount,
        }];
        match plan::plan_pq_source_sharing(coins, source, &r, None, APP_POLICY, rate, cap, share) {
            Ok(p) if p.change == 0 && p.transparent_outputs.is_empty() => return Ok(p),
            Ok(_) => break,
            Err(plan::PlanError::CoinbaseChange { selected, fee, .. }) => amount = selected - fee,
            Err(plan::PlanError::Insufficient { have, need }) => amount -= need - have,
            Err(e) => return Err(other(e.to_string())),
        }
    }
    Err(other(format!(
        "The mining reward of {} YEC does not cover the fee of moving it to Sapling.",
        plan::format_money(total)
    )))
}

fn refused(r: crate::refuse::Refused) -> WalletError {
    other(format!("{}: {}", r.0, r.1))
}

#[allow(clippy::too_many_arguments)]
fn build(
    wallet: &Wallet,
    sapling: Option<&SaplingSide>,
    from: &str,
    to: &str,
    amount: i64,
    tip: u64,
    branch_id: u32,
    reward: bool,
    share_from: Option<u64>,
    only: Option<&[Utxo]>,
) -> Result<PqSendPreview, WalletError> {
    if amount <= 0 && !reward {
        return Err(other("amount must be positive"));
    }
    if sapling.is_some() {
        wallet.sapling_deposit_allowed_after(tip)?;
    }
    // the height is the server's word: one that leaves no room for the next block and the
    // expiry is refused, never wrapped
    if tip >= u64::from(TX_EXPIRY_HEIGHT_THRESHOLD - TX_EXPIRY_DELTA) {
        return Err(other(
            "the server's block height is out of range; nothing was built",
        ));
    }
    let from = from.trim();
    let to = to.trim();
    let id = keys::parse_pq_yec_address(wallet.network, from).map_err(|_| {
        other("Invalid from address: should be a post-quantum address of this wallet.")
    })?;
    // ycash6 EnsurePQSourceSpendable
    if !params::pq_active(branch_id) {
        return Err(other(
            "post-quantum addresses can be spent from only once the PQREADY upgrade is active at the next block",
        ));
    }
    // review YEW-REVIEW-3 M1: never price a send on older terms when the server's were refused
    if let Some(why) = wallet.terms_refused() {
        return Err(other(format!(
            "The server's fee terms were refused, so nothing is sent: {why}"
        )));
    }
    let terms = wallet.pq_terms();
    let falcon_next = terms.falcon_at(tip + 1);
    if id.scheme == crate::pq::SCHEME_FN_DSA_512 && !falcon_next {
        return Err(other(
            "an FN-DSA-512 (scheme 2) post-quantum address can be spent from only once Falcon is active at the next block",
        ));
    }
    if id.scheme == crate::pq::SCHEME_BONSAI {
        wallet.bonsai_usable_after(tip)?;
    }
    // a multisig co-signer key's own address holds plain coins too (multisig specification 4.1)
    let key = match own_coin_key(wallet, &id)? {
        Some(key) => Some(key),
        None => crate::multisig_send::cosigner_key_for(wallet, &id)?.map(CoinKey::Pq),
    };
    let key = key.ok_or_else(|| {
        other("From address does not belong to this node, post-quantum key not found.")
    })?;
    let to_sapling = crate::shielded_keys::is_sapling_address(wallet.network, to);
    let side = match (to_sapling, sapling) {
        // the browser proves only with the prover it has loaded (beta4, the reward move)
        (true, Some(side)) if side.loaded || cfg!(not(target_arch = "wasm32")) => Some(side),
        (true, _) => {
            return Err(other(
                "Sending from a post-quantum address to a private (ys1…) address is not available in this app yet.",
            ))
        }
        (false, _) => None,
    };
    let dest_script = if to_sapling {
        None
    } else {
        let dest = keys::parse_yec_destination(wallet.network, to)?;
        // ycash6 EnsurePQRecipientPayable
        if let YecDestination::Pq(r) = &dest {
            if r.scheme == crate::pq::SCHEME_FN_DSA_512 && !falcon_next {
                return Err(other(
                    "an FN-DSA-512 (scheme 2) post-quantum address can be paid only once Falcon is active at the next block",
                ));
            }
            if r.scheme == crate::pq::SCHEME_BONSAI {
                wallet.bonsai_usable_after(tip)?;
            }
        }
        Some(dest.script())
    };
    // never a YEC output that looks like a token (as `yec_send`)
    let (amount, amount_bumped) = if amount == TOKEN_VALUE {
        (amount + 1, true)
    } else {
        (amount, false)
    };
    let source = crate::pq::pqpkh_script(&id)
        .ok_or_else(|| other("the address's scheme is not registered"))?;
    // the candidates: this address's confirmed PQ_OWNED rows, unlocked (spendable_utxos leaves
    // out the inputs of the wallet's own unconfirmed transactions)
    let spendable = wallet.spendable_utxos()?;
    // beta4: an ordinary send takes the address's PQ_OWNED coins only; a reward move its mature
    // PQ_COINBASE coins only (each `PqCoin.coinbase` true, so the planner makes no change)
    let want_class = if reward {
        UtxoClass::PqCoinbase
    } else {
        UtxoClass::PqOwned
    };
    let mut coins: Vec<PqCoin<Utxo>> = spendable
        .iter()
        .filter(|u| u.class == want_class && u.script == source && u.height > 0)
        .filter(|u| !reward || coins::coinbase_matures_in(u.height, tip) == 0)
        // a rebuild: the coins of the refused send and no other
        .filter(|u| only.is_none_or(|o| o.iter().any(|v| v.outpoint == u.outpoint)))
        .map(|u| PqCoin {
            outpoint: u.outpoint,
            value: u.value,
            script: u.script.clone(),
            key: u.clone(),
            coinbase: u.class.is_coinbase(),
        })
        .collect();
    let (rate, cap) = (terms.fee_rate_zat_per_kb, terms.max_fee_zat);
    // PQREADY is checked above;
    // the node's IsPQFeatureUsable at the next block; a Bonsai group also needs PQ_BONSAI (shared
    // signatures spec §2: schemes 1 to 3), and its one signature is counted like any other
    let share = share_from.is_some_and(|h| tip + 1 >= h)
        && (matches!(key, CoinKey::Pq(_)) || wallet.bonsai_usable_after(tip).is_ok());
    let mut p = if reward {
        if coins.is_empty() {
            return Err(other(
                "This address holds no mature mining reward (a mining reward can be moved after 101 confirmations).",
            ));
        }
        coins.sort_by(|a, b| b.value.cmp(&a.value));
        coins.truncate(plan::MAX_PQ_INPUTS_PER_TX);
        plan_reward_move(&coins, &source, rate, cap, share)?
    } else {
        let recipients = [PlanRecipient {
            script: dest_script,
            amount,
        }];
        plan::plan_pq_source_sharing(
            &coins,
            &source,
            &recipients,
            None,
            APP_POLICY,
            rate,
            cap,
            share,
        )
        .map_err(|e| other(e.to_string()))?
    };
    let amount = if reward { p.send } else { amount };
    // a coin alone is signed as ever
    let shared = share && p.selected.len() > 1;
    // never a change output of exactly TOKEN_VALUE: one zat more to the fee
    if p.change == TOKEN_VALUE {
        p.change -= 1;
        p.fee += 1;
        if let Some(o) = p.transparent_outputs.last_mut() {
            o.1 -= 1;
        }
        if p.fee > cap {
            return Err(other(
                plan::PlanError::FeeAboveCap { fee: p.fee, cap }.to_string(),
            ));
        }
    }
    let mut tx = Transaction::new_v4();
    tx.expiry_height = (tip as u32).saturating_add(TX_EXPIRY_DELTA);
    for c in &p.selected {
        tx.vin.push(TxIn::new(c.outpoint));
    }
    for (script, value) in &p.transparent_outputs {
        tx.vout.push(TxOut {
            value: *value,
            script_pubkey: script.clone(),
        });
    }
    // no monotonic clock on wasm32-unknown-unknown (`Instant::now` panics there): 0 in the browser
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();
    #[cfg(target_arch = "wasm32")]
    let started = ();
    if let Some(side) = side {
        // the hybrid signer has no Bonsai key
        let CoinKey::Pq(key) = &key else {
            return Err(other(
                "Sending from a Bonsai address to a private (ys1…) address is not available yet.",
            ));
        };
        return finish_to_sapling(
            wallet,
            side,
            &id,
            key,
            p,
            tx,
            (from, to),
            (amount, amount_bumped),
            (tip, branch_id),
            shared,
            started,
        );
    }
    let spent = spent_outs(&p.selected);
    if shared {
        match &key {
            CoinKey::Pq(pq_key) => pq_shared::sign_group(&mut tx, &spent, pq_key, branch_id)?,
            CoinKey::Bonsai => {
                let script =
                    crate::pq::pqpkh_script(&id).ok_or_else(|| other("not a Bonsai coin"))?;
                pq_shared::sign_group_with(&mut tx, &spent, &script, branch_id, |d| {
                    let s = wallet.sign_bonsai_digest(&id, d, tip)?;
                    Ok::<_, WalletError>((s.signature, s.public_key.to_vec()))
                })?;
            }
        }
        // A second line: `sign_group` has verified its own signature, and nothing changes `tx`
        // between here and the bytes.
        pq_shared::verify(&tx, &spent, branch_id)?;
    } else if matches!(key, CoinKey::Bonsai) {
        // all the inputs or none: a refusal at a later input would have used the earlier ones'
        wallet.bonsai_signatures_left(&id, p.selected.len())?;
    }
    for (i, c) in p.selected.iter().enumerate().filter(|_| !shared) {
        sign_own_coin(
            wallet, &mut tx, i, &id, &key, &c.script, c.value, tip, branch_id,
        )?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let sign_millis = Some(started.elapsed().as_millis() as u64);
    #[cfg(target_arch = "wasm32")]
    let sign_millis = None;
    tx.check_shared_script_sig_sizes(if shared { &spent } else { &[] })?;
    let raw = tx.serialize()?;
    // the signed transaction re-priced: the estimate must cover it
    let sizes: Vec<usize> = tx.vin.iter().map(|i| i.script_sig.len()).collect();
    let conventional = tx.zip317_conventional_fee(&sizes)?;
    plan::check_signed_fee(p.fee, raw.len(), conventional, rate, cap)
        .map_err(|e| other(e.to_string()))?;
    // review YEW-REVIEW-3 M1: the fee is bounded by this build, whatever the server's terms say
    let limit = params::pq_send_fee_limit(raw.len(), conventional);
    if p.fee > limit {
        return Err(other(fee_limit_refusal(p.fee, limit, rate, raw.len())));
    }
    // review YEW-REVIEW-3 L6: the signed bytes are what the preview shows
    check_signed_locally(&tx, &p.selected, p.fee, 0)?;
    let txid = tx.txid()?;
    // review YEW-REVIEW-4 M2: unusual relative to the highest price this wallet has seen
    let fee_guard = wallet.guard_fee(
        terms::FeeKind::Plain,
        p.fee,
        raw.len(),
        conventional,
        &txid_hex(&txid),
    )?;
    let fee_note = fee_guard.note.clone();
    gate::check(gate::Path::PqSpend, &raw, |op| {
        wallet.store.utxo_class(op).ok().flatten()
    })?;
    gate::check_network(wallet.network, &raw)?;
    Ok(PqSendPreview {
        from: from.to_string(),
        scheme: id.scheme,
        to: to.to_string(),
        amount,
        amount_bumped,
        fee: p.fee,
        change: p.change,
        inputs: p.selected.into_iter().map(|c| c.key).collect(),
        expiry_height: tx.expiry_height,
        raw,
        txid,
        sign_millis,
        fee_note,
        fee_guard,
        path: gate::Path::PqSpend,
        shared,
    })
}

/// The Sapling half of [`build`] (beta2 item 5): `tx` holds the selected inputs and the
/// transparent outputs (the change to the source, if any); the recipient is the Sapling part's
/// one output. Proven and signed by `build::hybrid` (`sapling_prepare`, `sign_hybrid`), each
/// post-quantum signature checked against the digest it signed, the same fee and size checks as
/// the transparent send, the Sapling value checked against the parsed `valueBalance`, both gate
/// layers' local rule on the final bytes.
#[allow(clippy::too_many_arguments)]
fn finish_to_sapling(
    wallet: &Wallet,
    side: &SaplingSide,
    id: &crate::pq::PqKeyId,
    key: &crate::pq::PqKey,
    p: plan::PqSourcePlan<Utxo>,
    tx: Transaction,
    (from, to): (&str, &str),
    (amount, amount_bumped): (i64, bool),
    (tip, branch_id): (u64, u32),
    shared: bool,
    started: Started,
) -> Result<PqSendPreview, WalletError> {
    use crate::build::hybrid;
    use crate::sapling_part::{SaplingOut, SaplingPart};
    let terms = wallet.pq_terms();
    let (rate, cap) = (terms.fee_rate_zat_per_kb, terms.max_fee_zat);
    let part = SaplingPart {
        target_height: (tip as u32).saturating_add(1),
        vault_height: None,
        spends: Vec::new(),
        outputs: vec![SaplingOut::Shielded {
            address: to.to_string(),
            value: amount,
            memo: String::new(),
            own: false,
        }],
        anchor: String::new(),
        params_dir: side.params_dir.display().to_string(),
    };
    let h = if side.loaded {
        let sh = wallet.shielded()?;
        let prover = sh.loaded_prover().ok_or_else(|| {
            other("params: the Sapling proving parameters are not loaded (fetch them first)")
        })?;
        hybrid::sapling_prepare_with(
            side.extsk.clone(),
            wallet.network,
            &part,
            &tx,
            branch_id,
            prover,
            rand_core::OsRng,
        )
    } else {
        prepare_from_dir(side, wallet.network, &part, &tx, branch_id)
    }
    .map_err(refused)?;
    let spent = spent_outs(&p.selected);
    let (digests, raw) = if shared {
        hybrid::sign_hybrid_shared(h, tx, &spent, key, branch_id, rand_core::OsRng)
            .map(|raw| (Vec::new(), raw))
    } else {
        let inputs: Vec<hybrid::HybridInput<'_>> = p
            .selected
            .iter()
            .map(|c| hybrid::HybridInput {
                script: &c.script,
                amount: c.value,
                key: hybrid::HybridKey::Pq(key),
            })
            .collect();
        hybrid::sign_hybrid(h, tx, &inputs, branch_id, rand_core::OsRng)
    }
    .map_err(refused)?;
    #[cfg(test)]
    let raw = tests::tampered(raw);
    let sign_millis = millis_since(started);
    // the final bytes, parsed: every signature checked against the digest it signed (as the
    // transparent send and `release::sign_own_coin`)
    let (signed, txid) = Transaction::parse(&raw)?;
    if shared {
        // over the Sapling part of the bytes themselves, not of the prepared bundle: the one
        // check that the bytes to be sent carry the signature (`sign_hybrid_shared` verified it
        // over the bundle's hashes, before the bytes were made)
        pq_shared::verify(&signed, &spent, branch_id)?;
    }
    for (i, d) in digests.iter().enumerate() {
        let ok = crate::pq::parse_pqpkh_script_sig(&signed.vin[i].script_sig)
            .is_some_and(|(sig, pk)| crate::pq::verify(id.scheme, &pk, &sig[..sig.len() - 1], d));
        if !ok {
            return Err(other("the post-quantum signature does not verify"));
        }
    }
    signed.check_shared_script_sig_sizes(if shared { &spent } else { &[] })?;
    let sizes: Vec<usize> = signed.vin.iter().map(|i| i.script_sig.len()).collect();
    let conventional = signed.zip317_conventional_fee(&sizes)?;
    plan::check_signed_fee(p.fee, raw.len(), conventional, rate, cap)
        .map_err(|e| other(e.to_string()))?;
    let limit = params::pq_send_fee_limit(raw.len(), conventional);
    if p.fee > limit {
        return Err(other(fee_limit_refusal(p.fee, limit, rate, raw.len())));
    }
    // the Sapling part pays exactly the recipient's amount out of the transparent side
    if signed.shielded.spends != 0 || signed.shielded.value_balance != -amount {
        return Err(other(format!(
            "the signed transaction moves {} zat into Sapling, not the {amount} zat the preview shows",
            -signed.shielded.value_balance
        )));
    }
    check_signed_locally(&signed, &p.selected, p.fee, amount)?;
    let fee_guard = wallet.guard_fee(
        terms::FeeKind::Plain,
        p.fee,
        raw.len(),
        conventional,
        &txid_hex(&txid),
    )?;
    let fee_note = fee_guard.note.clone();
    let path = gate::Path::PqToSapling(*id);
    gate::check_with_scripts(
        path,
        &raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |op| script_of(wallet, op),
    )?;
    gate::check_network(wallet.network, &raw)?;
    Ok(PqSendPreview {
        from: from.to_string(),
        scheme: id.scheme,
        to: to.to_string(),
        amount,
        amount_bumped,
        fee: p.fee,
        change: p.change,
        inputs: p.selected.into_iter().map(|c| c.key).collect(),
        expiry_height: signed.expiry_height,
        raw,
        txid,
        sign_millis,
        fee_note,
        fee_guard,
        path,
        shared,
    })
}

/// The proving parameters from `side.params_dir` (native; the browser has no directory).
#[cfg(not(target_arch = "wasm32"))]
fn prepare_from_dir(
    side: &SaplingSide,
    network: crate::params::Network,
    part: &crate::sapling_part::SaplingPart,
    tx: &Transaction,
    branch_id: u32,
) -> Result<crate::build::hybrid::Hybrid, crate::refuse::Refused> {
    crate::build::hybrid::sapling_prepare(
        side.extsk.clone(),
        network,
        part,
        tx,
        branch_id,
        rand_core::OsRng,
    )
}

#[cfg(target_arch = "wasm32")]
fn prepare_from_dir(
    _: &SaplingSide,
    _: crate::params::Network,
    _: &crate::sapling_part::SaplingPart,
    _: &Transaction,
    _: u32,
) -> Result<crate::build::hybrid::Hybrid, crate::refuse::Refused> {
    Err((
        crate::refuse::FAILED,
        "the browser proves only with its loaded prover".to_string(),
    ))
}

// no monotonic clock on wasm32-unknown-unknown (`Instant::now` panics there): not measured in
// the browser
#[cfg(not(target_arch = "wasm32"))]
type Started = std::time::Instant;
#[cfg(target_arch = "wasm32")]
type Started = ();

#[cfg(not(target_arch = "wasm32"))]
fn millis_since(started: Started) -> Option<u64> {
    Some(started.elapsed().as_millis() as u64)
}

#[cfg(target_arch = "wasm32")]
fn millis_since(_: Started) -> Option<u64> {
    None
}

/// A coin's stored scriptPubKey (the gate's source rule, [`gate::check_with_scripts`]).
fn script_of(wallet: &Wallet, op: &crate::tx::OutPoint) -> Option<Vec<u8>> {
    wallet
        .store
        .utxo_txout(op)
        .ok()
        .flatten()
        .map(|o| o.script_pubkey)
}

/// The refusal of a fee above [`params::pq_send_fee_limit`], naming the quoted rate and the limit.
fn fee_limit_refusal(fee: i64, limit: i64, rate: i64, size: usize) -> String {
    format!(
        "Fee {} YEC is above this app's limit of {} YEC for a {size}-byte post-quantum send (at most {} zat/KB, $0.02/KB at $0.01 per YEC); the server quotes {rate} zat/KB from a YEC price it reports and this app cannot verify. Nothing was sent; try another server.",
        plan::format_money(fee),
        plan::format_money(limit),
        params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB
    )
}

/// The selected coins as the outputs they are, in input order.
fn spent_outs(selected: &[PqCoin<Utxo>]) -> Vec<TxOut> {
    selected
        .iter()
        .map(|c| TxOut {
            value: c.value,
            script_pubkey: c.script.clone(),
        })
        .collect()
}

/// Review YEW-REVIEW-3 L6, before a signed send leaves the builder: the inputs are exactly the
/// selected coins, in order, and their total less the outputs is the fee the preview shows; each
/// input's public key hashes to its coin's `TX_PQPKH` key hash (a member of a shared signature has
/// no key: its owner is the coin's script, the same as its leader's). The node's dry run checks both
/// again; this does not rest on it.
fn check_signed_locally(
    tx: &Transaction,
    selected: &[PqCoin<Utxo>],
    fee: i64,
    to_sapling: i64,
) -> Result<(), WalletError> {
    if tx.vin.len() != selected.len() {
        return Err(other(
            "the signed transaction's inputs are not the selected coins",
        ));
    }
    let shared = pq_shared::compute(tx, &spent_outs(selected)).map_err(TxError::from)?;
    let mut total_in: i64 = 0;
    for (i, c) in selected.iter().enumerate() {
        if tx.vin[i].prevout != c.outpoint {
            return Err(other(
                "the signed transaction's inputs are not the selected coins",
            ));
        }
        let id = crate::pq::pq_coin_of(&c.script)
            .ok_or_else(|| other("a selected coin is not a post-quantum (TX_PQPKH) output"))?;
        // A second line for a shared send: `pq_shared::verify` has checked the leader's key
        // against its coin; for a send with one signature per input this is the check.
        if !shared.as_ref().is_some_and(|s| s.is_member(i)) {
            let (_, pk) = crate::pq::parse_pqpkh_script_sig(&tx.vin[i].script_sig)
                .ok_or_else(|| other("a post-quantum input carries no signature"))?;
            if crate::pq::PqKeyId::of(id.scheme, &pk) != id {
                return Err(other(
                    "a post-quantum input's public key does not hash to its coin's key hash",
                ));
            }
        }
        total_in = total_in
            .checked_add(c.value)
            .ok_or_else(|| other("input total out of range"))?;
    }
    let total_out = tx
        .vout
        .iter()
        .try_fold(0i64, |a, o| a.checked_add(o.value))
        .ok_or_else(|| other("output total out of range"))?;
    // `to_sapling`: what the Sapling part takes out of the transparent side (0 without one)
    if total_in - total_out - to_sapling != fee {
        return Err(other(format!(
            "the signed transaction pays a fee of {} zat, not the {fee} zat the preview shows",
            total_in - total_out - to_sapling
        )));
    }
    Ok(())
}

/// The local gate layer on the preview ([`gate::Path::PqSpend`]) and layer 3, then the record
/// (inputs locked until it confirms or expires, the pending transaction, the history row), then the
/// node's dry run when the server offers Yellowback (it must say `ok, burned 0`; without it, W-P1,
/// the validation is `None`) and `SendTransaction` ([`mint::send_recorded`]: what a failure leaves).
pub async fn broadcast(
    wallet: &Wallet,
    client: &mut CompactClient,
    validator: &mut Validator,
    p: &PqSendPreview,
    accept_unusual_fee: Option<&str>,
) -> Result<(String, Option<Validation>), WalletError> {
    // YEW-PORT-6 item 2: a flagged fee is never confirmed by the normal button
    terms::require_ack(&p.fee_guard, accept_unusual_fee)?;
    // the has-held-YED guard (beta2 item 32): without the service a post-quantum coin carrying
    // YED at another value than TOKEN_VALUE could not be told apart from plain YEC
    gate::refuse_held_absent(validator, p.path, wallet.has_held_yed()?)?;
    gate::check_network(wallet.network, &p.raw)?;
    gate::check_local(
        validator,
        p.path,
        &p.raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |op| script_of(wallet, op),
    )?;
    // layer 3: no input carries YED by its creating transaction (review YEW-REVIEW-3)
    gate::confirm_provenance(
        client,
        p.path,
        &p.raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |op| wallet.store.utxo_txout(op).ok().flatten(),
    )
    .await?;
    let txid = txid_hex(&p.txid);
    let spent: i64 = p.inputs.iter().map(|u| u.value).sum();
    let persist = || -> Result<(), WalletError> {
        wallet.store.upsert_history(&HistoryRow {
            txid: p.txid,
            height: 0,
            yec_delta: p.change - spent,
            has_payload: false,
            pending: true,
            shielded: false,
            yed_delta: 0,
            kind: String::new(),
            verdict: String::new(),
            label: if p.inputs.iter().any(|u| u.class.is_coinbase()) {
                format!(
                    "moved a mining reward of {} to your private balance",
                    crate::wallet::yec(p.amount)
                )
            } else {
                format!(
                    "sent {} from your post-quantum address",
                    crate::wallet::yec(p.amount)
                )
            },
            labelled: false,
        })?;
        Ok(())
    };
    // The node's refusal of a shared signature is handed on as it is ([`shared_refused`], for
    // [`answer_refusal`]); the record and the locks stay as after any refusal.
    let mut not_yet = None;
    let send = async {
        let sent = mint::plain_send(client, validator, &p.raw, &p.txid).await;
        if let Err(WalletError::Net(crate::net::NetError::SendRejected { code, message })) = &sent {
            if p.shared && is_shared_not_yet(message) {
                not_yet = Some((*code, message.clone()));
            }
        }
        sent
    };
    let sent = mint::send_recorded(
        wallet,
        &p.txid,
        &p.raw,
        p.expiry_height,
        &p.inputs,
        persist,
        || Ok(()),
        send,
    )
    .await;
    match (sent, not_yet) {
        (Ok(validation), _) => Ok((txid, validation)),
        (Err(_), Some((code, message))) => {
            Err(WalletError::Net(crate::net::NetError::SendRejected {
                code,
                message,
            }))
        }
        (Err(e), None) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Network, VAULT_BRANCH_ID};
    use crate::store::Store;
    use crate::tx::OutPoint;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// A regtest wallet with Falcon active and its first Falcon holder's coins `values` (class
    /// PQ_OWNED unless given), plus other rows to show the selection skips them.
    fn wallet_with(rows: &[(i64, UtxoClass)]) -> (Wallet, String, Vec<u8>) {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let mut w = Wallet::from_parts(
            Store::open_in_memory().unwrap(),
            Network::Regtest,
            &seed,
            None,
        )
        .unwrap();
        let mut t = w.pq_terms();
        t.falcon_active = true;
        w.set_pq_terms_for_test(t);
        let holders = w.own_falcon_holders().unwrap();
        let (id, _) = holders.iter().next().expect("a Falcon holder");
        let script = crate::pq::pqpkh_script(id).unwrap();
        let from = keys::encode_pq_yec(Network::Regtest, id).unwrap();
        let utxos: Vec<Utxo> = rows
            .iter()
            .enumerate()
            .map(|(i, (v, c))| Utxo {
                outpoint: OutPoint {
                    txid: [i as u8 + 1; 32],
                    n: 0,
                },
                address: from.clone(),
                script: script.clone(),
                value: *v,
                height: 10,
                class: *c,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        (w, from, script)
    }

    fn ecc_to() -> String {
        keys::encode_p2pkh(Network::Regtest, &[0x42; 20])
    }

    /// PQ source → ECC: only PQ_OWNED coins of the address, the change back to the source (D-4),
    /// the fee on the size, signatures that verify, the gate's PQ path passes.
    #[test]
    fn pq_to_ecc_change_to_source() {
        let (w, from, script) = wallet_with(&[
            (3_000_000, UtxoClass::PqOwned),
            (90_000_000, UtxoClass::Held),
            (80_000_000, UtxoClass::Token),
        ]);
        let p = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        assert_eq!(p.inputs.len(), 1);
        assert_eq!(p.inputs[0].class, UtxoClass::PqOwned);
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        assert_eq!(tx.vout.len(), 2);
        assert_eq!(
            tx.vout[1].script_pubkey, script,
            "D-4: change to the source"
        );
        assert_eq!(p.amount + p.fee + p.change, 3_000_000);
        assert!(p.fee >= 1000);
        assert_eq!(p.scheme, crate::pq::SCHEME_FN_DSA_512);
    }

    /// A regtest wallet with `values` at its Bonsai key 0, whose counter is not started.
    fn bonsai_wallet(values: &[i64]) -> (Wallet, crate::pq::PqKeyId, String) {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let store = Store::open_in_memory().unwrap();
        let mut w = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        w.set_regtest_bonsai_height(Some(101)).unwrap();
        let (id, from) = (w.bonsai_key_id(0).unwrap(), w.bonsai_address(0).unwrap());
        let coin = |(i, v): (usize, &i64)| Utxo {
            outpoint: OutPoint {
                txid: [i as u8 + 1; 32],
                n: 0,
            },
            address: from.clone(),
            script: crate::pq::pqpkh_script(&id).unwrap(),
            value: *v,
            height: 10,
            class: UtxoClass::PqOwned,
            cents: 0,
        };
        let coins: Vec<Utxo> = values.iter().enumerate().map(coin).collect();
        w.store.replace_utxos(&coins).unwrap();
        (w, id, from)
    }

    fn signatures(w: &Wallet, id: &crate::pq::PqKeyId) -> Option<u64> {
        w.store.pq_sig_counter(id).unwrap().map(|c| c.used)
    }

    /// Every input's signature is the Bonsai key's over the input's digest.
    fn check_bonsai_inputs(raw: &[u8], id: &crate::pq::PqKeyId, values: &[i64], branch: u32) {
        let (tx, _) = Transaction::parse(raw).unwrap();
        let script = crate::pq::pqpkh_script(id).unwrap();
        assert_eq!(tx.vin.len(), values.len());
        for (i, value) in values.iter().enumerate() {
            let script_sig = &tx.vin[i].script_sig;
            assert_eq!(script_sig.len(), 7_902);
            let (sig, pk) = crate::pq::parse_pqpkh_script_sig(script_sig).unwrap();
            assert_eq!(crate::pq::PqKeyId::of(3, &pk), *id);
            let digest = tx.sighash(i, &script, *value, 1, branch).unwrap();
            let (hash_type, sig) = sig.split_last().unwrap();
            assert_eq!(*hash_type, 1);
            assert_eq!(crate::bonsai::verify(&pk, sig, &digest), Ok(true));
        }
    }

    /// A Bonsai source: no signature before its history was read, then one counted signature an
    /// input, the change to the source, and the fee of the size it has.
    #[test]
    fn bonsai_source_spends_and_counts() {
        let branch = params::PQREADY_BRANCH_ID;
        let (w, id, from) = bonsai_wallet(&[3_000_000, 2_000_000]);
        let send = |to: &str, branch| build_pq_send(&w, &from, to, 4_000_000, 100, branch);
        let e = send(&ecc_to(), branch).unwrap_err();
        assert!(e.to_string().contains("no signature counter"), "{e}");
        assert_eq!(signatures(&w, &id), None);
        w.start_bonsai_counter(&id, &[]).unwrap();
        let start = signatures(&w, &id).unwrap();
        let e = send(&ecc_to(), 0x19bd_2d2f).unwrap_err();
        assert!(e.to_string().contains("PQREADY upgrade"), "{e}");
        assert_eq!(signatures(&w, &id), Some(start));

        let p = send(&ecc_to(), branch).unwrap();
        assert_eq!(signatures(&w, &id), Some(start + 2), "one an input");
        assert_eq!((p.scheme, p.inputs.len()), (3, 2));
        check_bonsai_inputs(&p.raw, &id, &[3_000_000, 2_000_000], branch);
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        let script = crate::pq::pqpkh_script(&id).unwrap();
        assert_eq!(tx.vout[1].script_pubkey, script, "change to the source");
        assert_eq!(p.amount + p.fee + p.change, 5_000_000);
        // 2 × 7,945 bytes of inputs, 78 of outputs, 29 around them
        let (size, conventional) = (2 * 7_945 + 34 + 44 + 29, 500 * 106);
        assert_eq!(p.raw.len(), size);
        assert_eq!(p.fee, w.pq_terms().fee(size).max(conventional));

        // and to another Bonsai address
        let to = w.bonsai_address(1).unwrap();
        let p = send(&to, branch).unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        let paid = crate::pq::pq_coin_of(&tx.vout[0].script_pubkey);
        assert_eq!(paid, Some(w.bonsai_key_id(1).unwrap()));
    }

    /// Ten Bonsai coins share one signature where shared signatures and Bonsai are both usable
    /// (shared signatures spec §2: schemes 1 to 3): one leader signature, nine empty members, one
    /// signature counted, and the size and fee of the shared-fee rule.
    #[test]
    fn ten_bonsai_coins_share_one_signature() {
        let branch = params::PQREADY_BRANCH_ID;
        let values = [1_000_000i64; 10];
        let (w, id, from) = bonsai_wallet(&values);
        w.start_bonsai_counter(&id, &[]).unwrap();
        let start = signatures(&w, &id).unwrap();
        w.set_share_from_for_test(Some(0));
        let p = build_pq_send(&w, &from, &ecc_to(), 9_000_000, 100, branch).unwrap();
        assert!(p.shared && p.inputs.len() == 10);
        assert_eq!(
            signatures(&w, &id),
            Some(start + 1),
            "one signature for the group"
        );
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        let script = crate::pq::pqpkh_script(&id).unwrap();
        assert_eq!(tx.vin[0].script_sig.len(), 7_902);
        assert!(
            tx.vin[1..].iter().all(|i| i.script_sig.is_empty()),
            "nine empty members"
        );
        let spent: Vec<TxOut> = values
            .iter()
            .map(|v| TxOut {
                value: *v,
                script_pubkey: script.clone(),
            })
            .collect();
        pq_shared::verify(&tx, &spent, branch).unwrap();
        assert_eq!(tx.vout[1].script_pubkey, script, "change to the source");
        assert_eq!(p.amount + p.fee + p.change, 10_000_000);
        // the leader's 7,945 bytes, 41 a member, 78 of outputs, 29 around them
        let size = 7_945 + 9 * 41 + 34 + 44 + 29;
        assert_eq!(p.raw.len(), size);
        let sizes: Vec<usize> = tx.vin.iter().map(|i| i.script_sig.len()).collect();
        let conventional = tx.zip317_conventional_fee(&sizes).unwrap();
        assert_eq!(p.fee, w.pq_terms().fee(size).max(conventional));
    }

    /// Two 10 YEC Bonsai coins pay a Falcon address with YED not armed: no reserve, no YED
    /// requirement, the post-quantum fee (`max(min(max(flat, PQSizeFee), PQMaxTxFee),
    /// conventional)`, ycash6 `wallet.cpp`) on the signed size. 5 YEC takes one coin; 15 YEC takes
    /// both, under one shared signature.
    #[test]
    fn two_bonsai_coins_pay_falcon_without_yed() {
        let branch = params::PQREADY_BRANCH_ID;
        let values = [1_000_000_000i64; 2];
        let (w, id, from) = bonsai_wallet(&values);
        let mut t = w.pq_terms();
        t.falcon_active = true;
        w.set_pq_terms_for_test(t);
        w.start_bonsai_counter(&id, &[]).unwrap();
        w.set_share_from_for_test(Some(0));
        assert!(!w.has_held_yed().unwrap());
        assert_eq!(w.store.meta(crate::sync::YED_ARMED).unwrap(), None);
        let (_, to, _) = wallet_with(&[]);
        let check = |amount: i64, inputs: usize| {
            let p = build_pq_send(&w, &from, &to, amount, 100, branch).unwrap();
            assert_eq!((p.inputs.len(), p.shared), (inputs, inputs > 1));
            assert_eq!(p.amount + p.fee + p.change, inputs as i64 * 1_000_000_000);
            let (tx, _) = Transaction::parse(&p.raw).unwrap();
            assert_eq!(tx.vin[0].script_sig.len(), 7_902);
            let sizes: Vec<usize> = tx.vin.iter().map(|i| i.script_sig.len()).collect();
            let conventional = tx.zip317_conventional_fee(&sizes).unwrap();
            assert_eq!(p.fee, w.pq_terms().fee(p.raw.len()).max(conventional));
            (p.raw.len(), p.fee)
        };
        // one input of 7,945 bytes: ZIP-317 counts 53 inputs of 150 bytes, 26,500 zat
        assert_eq!(check(500_000_000, 1), (8_062, 26_500));
        // two inputs, one signature: the member's 41 bytes more, 54 inputs
        assert_eq!(check(1_500_000_000, 2), (8_103, 27_000));
    }

    /// A regtest wallet with Falcon and Bonsai usable and `rows` of (scheme, zat) coins on its
    /// first Falcon, SLH-DSA and Bonsai addresses; YED never held.
    fn automatic_wallet(rows: &[(u8, i64)]) -> Wallet {
        let (mut w, bonsai, _) = bonsai_wallet(&[]);
        let mut t = w.pq_terms();
        t.falcon_active = true;
        w.set_pq_terms_for_test(t);
        w.start_bonsai_counter(&bonsai, &[]).unwrap();
        w.set_share_from_for_test(Some(0));
        let falcon = *w.own_falcon_holders().unwrap().keys().next().unwrap();
        let slh = *w.own_pq_owners().unwrap().keys().next().unwrap();
        let coins: Vec<Utxo> = rows
            .iter()
            .enumerate()
            .map(|(i, (scheme, v))| {
                let id = match *scheme {
                    crate::pq::SCHEME_FN_DSA_512 => falcon,
                    crate::pq::SCHEME_SLH_DSA_SHA2_128S => slh,
                    _ => bonsai,
                };
                Utxo {
                    outpoint: OutPoint {
                        txid: [i as u8 + 1; 32],
                        n: 0,
                    },
                    address: keys::encode_pq_yec(Network::Regtest, &id).unwrap(),
                    script: crate::pq::pqpkh_script(&id).unwrap(),
                    value: *v,
                    height: 10,
                    class: UtxoClass::PqOwned,
                    cents: 0,
                }
            })
            .collect();
        w.store.replace_utxos(&coins).unwrap();
        w
    }

    /// D3a, the fast-testnet case: YED not armed, the only YEC two 10 YEC coins on a Bonsai
    /// address. The Bonsai address is a source (it was missing from the sources: `pqpkh_of`
    /// drops scheme 3), and Automatic pays 5 YEC to a Falcon address from it at 26,500 zat.
    #[test]
    fn automatic_bonsai_only_pays_falcon() {
        let w = automatic_wallet(&[(3, 1_000_000_000), (3, 1_000_000_000)]);
        let bonsai = w.bonsai_address(0).unwrap();
        assert_eq!(
            pq_balances(&w).unwrap(),
            vec![PqBalance {
                address: bonsai.clone(),
                scheme: 3,
                balance: 2_000_000_000
            }]
        );
        let (_, to, _) = wallet_with(&[]);
        let p = build_pq_send_automatic(&w, None, &to, 500_000_000, 100, params::PQREADY_BRANCH_ID)
            .unwrap()
            .expect("the Bonsai address pays");
        assert_eq!(
            (p.from.as_str(), p.scheme, p.inputs.len()),
            (bonsai.as_str(), 3, 1)
        );
        assert_eq!((p.amount, p.fee), (500_000_000, 26_500));
        assert_eq!(p.amount + p.fee + p.change, 1_000_000_000);
    }

    /// The coins a vault leaves at this wallet's post-quantum keys need no move: Send spends a
    /// claim's release (at [`super::super::claim::release_recipient`], Falcon or, before
    /// Falcon, SLH-DSA) and a residual at the vault owner's key, each listed by `pq_sources`.
    #[test]
    fn send_spends_released_vault_coins() {
        let to = ecc_to();
        let branch = params::PQREADY_BRANCH_ID;
        for falcon in [true, false] {
            let (mut w, _, _) = wallet_with(&[]);
            let dest = mint::fresh_external(&w).unwrap();
            let claim = super::super::claim::release_recipient(&w, &dest, falcon).unwrap();
            let owner = crate::pq::pqpkh_script(&w.pq_owner_id(dest.index + 1)).unwrap();
            assert!(
                crate::script::p2pkh_hash(&claim).is_none(),
                "never an ECC key"
            );
            let want = if falcon { 2 } else { 1 };
            assert_eq!(crate::pq::pq_coin_of(&claim).unwrap().scheme, want);
            let coins: Vec<Utxo> = [(&claim, 700_000_000), (&owner, 300_000_000)]
                .iter()
                .enumerate()
                .map(|(i, (spk, v))| Utxo {
                    outpoint: OutPoint {
                        txid: [i as u8 + 0x40; 32],
                        n: 0,
                    },
                    address: keys::encode_pq_yec(
                        Network::Regtest,
                        &crate::pq::pq_coin_of(spk).unwrap(),
                    )
                    .unwrap(),
                    script: spk.to_vec(),
                    value: *v,
                    height: 10,
                    class: UtxoClass::PqOwned,
                    cents: 0,
                })
                .collect();
            w.store.replace_utxos(&coins).unwrap();
            let sources = pq_balances(&w).unwrap();
            assert_eq!(sources.len(), 2, "falcon {falcon}");
            for c in &coins {
                let p = build_pq_send(&w, &c.address, &to, 100_000_000, 100, branch).unwrap();
                assert_eq!(p.inputs, vec![c.clone()], "falcon {falcon}");
                assert_eq!(p.amount + p.fee + p.change, c.value);
            }
        }
    }

    /// D3a: SLH-DSA only pays; Falcon is preferred over Bonsai; Bonsai pays when Falcon holds
    /// too little; no post-quantum YEC (a legacy-only wallet) is `None`.
    #[test]
    fn automatic_order_falcon_slh_bonsai() {
        let to = ecc_to();
        let branch = params::PQREADY_BRANCH_ID;
        let auto = |w: &Wallet, zat| build_pq_send_automatic(w, None, &to, zat, 100, branch);
        let w = automatic_wallet(&[(1, 900_000_000)]);
        let p = auto(&w, 500_000_000).unwrap().unwrap();
        assert_eq!(p.scheme, 1);
        // the post-quantum rule on the signed size (ycash6 `wallet.cpp:8539`)
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        let sizes: Vec<usize> = tx.vin.iter().map(|i| i.script_sig.len()).collect();
        let conventional = tx.zip317_conventional_fee(&sizes).unwrap();
        assert_eq!(p.fee, w.pq_terms().fee(p.raw.len()).max(conventional));
        assert_eq!(p.amount + p.fee + p.change, 900_000_000);
        let w = automatic_wallet(&[(3, 2_000_000_000), (2, 600_000_000), (1, 3_000_000_000)]);
        let p = auto(&w, 500_000_000).unwrap().unwrap();
        assert_eq!(p.scheme, 2);
        // above the Falcon balance: SLH-DSA before Bonsai
        assert_eq!(auto(&w, 700_000_000).unwrap().unwrap().scheme, 1);
        let w = automatic_wallet(&[(3, 2_000_000_000), (2, 600_000_000)]);
        assert_eq!(auto(&w, 500_000_000).unwrap().unwrap().scheme, 2);
        assert_eq!(auto(&w, 700_000_000).unwrap().unwrap().scheme, 3);
        // no one address holds more than the amount
        assert_eq!(auto(&w, 2_000_000_000).unwrap(), None);
        let (legacy, _, _) = wallet_with(&[(500_000_000, UtxoClass::Yec)]);
        assert!(pq_balances(&legacy).unwrap().is_empty());
        assert_eq!(
            build_pq_send_automatic(&legacy, None, &to, 1_000_000, 100, branch).unwrap(),
            None
        );
    }

    /// `verify_leader` checks a Bonsai (scheme 3) leader: the group's own signature holds, one
    /// changed byte of it does not.
    #[test]
    fn verify_leader_checks_a_bonsai_leader() {
        let branch = params::PQREADY_BRANCH_ID;
        let values = [1_000_000i64; 3];
        let (w, id, from) = bonsai_wallet(&values);
        w.start_bonsai_counter(&id, &[]).unwrap();
        w.set_share_from_for_test(Some(0));
        let p = build_pq_send(&w, &from, &ecc_to(), 2_500_000, 100, branch).unwrap();
        assert!(p.shared);
        let (mut tx, _) = Transaction::parse(&p.raw).unwrap();
        let script = crate::pq::pqpkh_script(&id).unwrap();
        let spent: Vec<TxOut> = values
            .iter()
            .map(|v| TxOut {
                value: *v,
                script_pubkey: script.clone(),
            })
            .collect();
        let shared = pq_shared::compute(&tx, &spent).unwrap().unwrap();
        pq_shared::verify_leader(&tx, &shared, 0, &script, branch).unwrap();
        tx.vin[0].script_sig[10] ^= 1;
        let e = pq_shared::verify_leader(&tx, &shared, 0, &script, branch).unwrap_err();
        assert!(e.to_string().contains("does not verify"), "{e}");
    }

    /// Below the Bonsai height no Bonsai group is built and no signature is counted, even where
    /// shared signatures are usable: PQ_BONSAI is not active there.
    #[test]
    fn no_bonsai_group_below_the_bonsai_height() {
        let branch = params::PQREADY_BRANCH_ID;
        let (w, id, from) = bonsai_wallet(&[1_000_000; 10]);
        w.start_bonsai_counter(&id, &[]).unwrap();
        let start = signatures(&w, &id).unwrap();
        w.set_regtest_bonsai_height(Some(200)).unwrap();
        w.set_share_from_for_test(Some(0));
        let e = build_pq_send(&w, &from, &ecc_to(), 9_000_000, 100, branch).unwrap_err();
        assert!(e.to_string().contains("pqbonsai-not-active"), "{e}");
        assert_eq!(signatures(&w, &id), Some(start), "none was used");
    }

    /// A send of two inputs from a key with one signature left is refused before the first input
    /// is signed: the last signature is not used up for a transaction that is never made.
    #[test]
    fn bonsai_inputs_are_signed_all_or_none() {
        let branch = params::PQREADY_BRANCH_ID;
        let limit = crate::bonsai::BonsaiMode::Regular.signature_limit();
        let (w, id, from) = bonsai_wallet(&[3_000_000, 2_000_000]);
        let start = crate::store::PqSigCounter {
            used: limit - 1,
            exact: false,
        };
        w.store.start_pq_sig_counter(&id, start).unwrap();
        let e = build_pq_send(&w, &from, &ecc_to(), 4_000_000, 100, branch).unwrap_err();
        assert!(e.to_string().contains("not enough signatures left"), "{e}");
        assert_eq!(signatures(&w, &id), Some(limit - 1), "none was used");
        // one input still goes
        build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, branch).unwrap();
        assert_eq!(signatures(&w, &id), Some(limit));
    }

    /// What a Bonsai source does not do, and none of it uses a signature: another wallet's address,
    /// a private recipient, mainnet.
    #[test]
    fn bonsai_source_refusals_use_no_signature() {
        let branch = params::PQREADY_BRANCH_ID;
        let (w, id, from) = bonsai_wallet(&[3_000_000]);
        w.start_bonsai_counter(&id, &[]).unwrap();
        let start = signatures(&w, &id);
        let foreign = crate::pq::PqKeyId {
            hash: [7; 32],
            ..id
        };
        let other = keys::encode_pq_yec(Network::Regtest, &foreign).unwrap();
        let e = build_pq_send(&w, &other, &ecc_to(), 1_000_000, 100, branch).unwrap_err();
        assert!(e.to_string().contains("does not belong"), "{e}");
        let account =
            crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", Network::Regtest)
                .unwrap();
        let side = SaplingSide {
            extsk: account.extended_spending_key(),
            params_dir: "/nonexistent".into(),
            loaded: false,
        };
        let (_, to) = account.default_address();
        let e = build_pq_to_sapling(&w, &side, &from, &to, 1_000_000, 100, branch).unwrap_err();
        assert!(e.to_string().contains("from a Bonsai address"), "{e}");
        assert_eq!(signatures(&w, &id), start);

        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let store = Store::open_in_memory().unwrap();
        let w = Wallet::from_parts(store, Network::Mainnet, &seed, None).unwrap();
        let from = keys::pq_yec_form(Network::Mainnet, &id).unwrap();
        let to = keys::encode_p2pkh(Network::Mainnet, &[0x42; 20]);
        let e = build_pq_send(&w, &from, &to, 1_000_000, 100, branch).unwrap_err();
        assert!(e.to_string().contains("Invalid from address"), "{e}");
    }

    /// Before Bonsai's first block a Bonsai address is neither a source nor a recipient, whoever
    /// its key is, and no signature is counted.
    #[test]
    fn bonsai_is_no_source_and_no_recipient_before_its_first_block() {
        let branch = params::PQREADY_BRANCH_ID;
        let (w, id, from) = bonsai_wallet(&[3_000_000]);
        w.start_bonsai_counter(&id, &[]).unwrap();
        let start = signatures(&w, &id);
        let foreign = crate::pq::PqKeyId {
            hash: [7; 32],
            ..id
        };
        let other = keys::encode_pq_yec(Network::Regtest, &foreign).unwrap();
        // a Falcon source of another wallet with coins, paying a Bonsai address
        let (falcon, falcon_from, _) = wallet_with(&[(3_000_000, UtxoClass::PqOwned)]);
        for height in [None, Some(102)] {
            w.set_regtest_bonsai_height(height).unwrap();
            falcon.set_regtest_bonsai_height(height).unwrap();
            for source in [&from, &other] {
                let e = build_pq_send(&w, source, &ecc_to(), 1_000_000, 100, branch).unwrap_err();
                assert!(e.to_string().starts_with("pqbonsai-not-active"), "{e}");
            }
            let e = build_pq_send(&falcon, &falcon_from, &other, 1_000_000, 100, branch);
            let e = e.unwrap_err();
            assert!(e.to_string().starts_with("pqbonsai-not-active"), "{e}");
            assert_eq!(signatures(&w, &id), start);
        }
        // the block before the first one: both
        build_pq_send(&falcon, &falcon_from, &other, 1_000_000, 101, branch).unwrap();
        build_pq_send(&w, &from, &ecc_to(), 1_000_000, 101, branch).unwrap();
        assert_eq!(signatures(&w, &id), start.map(|s| s + 1));
    }

    /// ycash6 `EnsurePQSourceSpendable`: a post-quantum source spends from PQREADY on (alone, a
    /// network signs for 0x50515231 before Vault), never before it.
    #[test]
    fn pq_source_spends_from_pqready() {
        let (w, from, _) = wallet_with(&[(3_000_000, UtxoClass::PqOwned)]);
        let p = build_pq_send(
            &w,
            &from,
            &ecc_to(),
            1_000_000,
            100,
            params::PQREADY_BRANCH_ID,
        )
        .unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        assert_eq!(tx.vin.len(), 1);
        let e = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, 0x19bd_2d2f).unwrap_err();
        assert!(e.to_string().contains("PQREADY upgrade"), "{e}");
    }

    /// The Sapling proving parameters (`YEW_SAPLING_PARAMS`, else yewd's default directory,
    /// as `core/tests/hybrid_cases`).
    fn test_params_dir() -> std::path::PathBuf {
        if let Ok(d) = std::env::var("YEW_SAPLING_PARAMS") {
            return d.into();
        }
        let home = std::env::var("HOME").unwrap_or_default();
        if cfg!(target_os = "macos") {
            format!("{home}/Library/Application Support/ZcashParams").into()
        } else {
            format!("{home}/.zcash-params").into()
        }
    }

    /// beta4: a post-quantum mining reward (PQ_COINBASE). An ordinary send never selects it
    /// (only PQ_OWNED coins, and too little of them is refused, not topped up with the reward);
    /// the reward move takes only the mature rewards (101 confirmations), pays exactly their
    /// total less the fee into Sapling, makes no change and no transparent output, and passes the
    /// gate's PqToSapling path; the same bytes with a transparent output added are refused.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pq_reward_move_exact_amount_no_change() {
        let (w, from, _) = wallet_with(&[
            (1_250_000_000, UtxoClass::PqCoinbase),
            (3_000_000, UtxoClass::PqOwned),
            (625_000_000, UtxoClass::PqCoinbase),
        ]);
        let id = keys::parse_pq_yec_address(Network::Regtest, &from).unwrap();
        // ordinary sends: PQ_OWNED only
        let p = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 200, VAULT_BRANCH_ID).unwrap();
        assert!(
            p.inputs.iter().all(|u| u.class == UtxoClass::PqOwned),
            "{:?}",
            p.inputs
        );
        let e = build_pq_send(&w, &from, &ecc_to(), 500_000_000, 200, VAULT_BRANCH_ID).unwrap_err();
        assert!(e.to_string().contains("Insufficient"), "{e}");
        let acct =
            crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", Network::Regtest)
                .unwrap();
        let (_, to) = acct.default_address();
        let side = SaplingSide {
            extsk: acct.extended_spending_key(),
            params_dir: test_params_dir(),
            loaded: false,
        };
        // an ordinary send to Sapling does not take the reward either
        let p =
            build_pq_to_sapling(&w, &side, &from, &to, 1_000_000, 200, VAULT_BRANCH_ID).unwrap();
        assert!(p.inputs.iter().all(|u| u.class == UtxoClass::PqOwned));
        // mined at 10: 100 confirmations at tip 109, 101 at tip 110
        let e = build_pq_reward_move(&w, &side, &from, &to, 109, VAULT_BRANCH_ID).unwrap_err();
        assert!(e.to_string().contains("no mature mining reward"), "{e}");
        assert!(build_pq_reward_move(&w, &side, &from, &ecc_to(), 110, VAULT_BRANCH_ID).is_err());
        let p = build_pq_reward_move(&w, &side, &from, &to, 110, VAULT_BRANCH_ID).unwrap();
        assert_eq!(p.path, gate::Path::PqToSapling(id));
        assert_eq!(p.inputs.len(), 2);
        assert!(p.inputs.iter().all(|u| u.class == UtxoClass::PqCoinbase));
        assert_eq!(p.change, 0);
        assert_eq!(
            p.amount + p.fee,
            1_875_000_000,
            "exact amount: the rewards less the fee"
        );
        assert!(p.fee > 0);
        // D5: from the no-deposit height neither post-quantum -> Sapling build is made; a
        // payment to a public address still is
        w.set_regtest_sapling_no_deposit_height(Some(201)).unwrap();
        for e in [
            build_pq_to_sapling(&w, &side, &from, &to, 1_000_000, 200, VAULT_BRANCH_ID)
                .unwrap_err(),
            build_pq_reward_move(&w, &side, &from, &to, 200, VAULT_BRANCH_ID).unwrap_err(),
        ] {
            assert!(e.to_string().contains("bad-txns-sapling-no-deposit"), "{e}");
        }
        assert!(build_pq_send(&w, &from, &ecc_to(), 1_000_000, 200, VAULT_BRANCH_ID).is_ok());
        w.set_regtest_sapling_no_deposit_height(None).unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        assert!(tx.vout.is_empty(), "no transparent output");
        assert_eq!(tx.shielded.value_balance, -p.amount);
        assert_eq!(tx.shielded.spends, 0);
        let class = |op: &crate::tx::OutPoint| w.store.utxo_class(op).ok().flatten();
        let scripts = |op: &crate::tx::OutPoint| script_of(&w, op);
        assert!(gate::check_with_scripts(p.path, &p.raw, class, scripts).is_ok());
        assert!(gate::check(gate::Path::PqSpend, &p.raw, class).is_err());
        // the same bytes with one transparent output spliced in (vout count 0 -> 1); the
        // serializer writes no Sapling part, so this is done on the bytes
        let compact = |b: &[u8], at: usize| -> (usize, usize) {
            match b[at] {
                0xfd => (u16::from_le_bytes([b[at + 1], b[at + 2]]) as usize, 3),
                0xfe => (
                    u32::from_le_bytes([b[at + 1], b[at + 2], b[at + 3], b[at + 4]]) as usize,
                    5,
                ),
                n => (n as usize, 1),
            }
        };
        let mut at = 8; // header, nVersionGroupId
        let (n_in, w) = compact(&p.raw, at);
        at += w;
        for _ in 0..n_in {
            at += 36;
            let (len, w) = compact(&p.raw, at);
            at += w + len + 4;
        }
        assert_eq!(p.raw[at], 0, "no transparent output");
        let out_script = crate::pq::pqpkh_script(&id).unwrap();
        let mut raw = p.raw[..at].to_vec();
        raw.push(1);
        raw.extend_from_slice(&1_000i64.to_le_bytes());
        raw.push(out_script.len() as u8);
        raw.extend_from_slice(&out_script);
        raw.extend_from_slice(&p.raw[at + 1..]);
        assert_eq!(Transaction::parse(&raw).unwrap().0.vout.len(), 1);
        let e = gate::check_with_scripts(p.path, &raw, class, scripts).unwrap_err();
        assert!(
            matches!(e, gate::GateError::CoinbaseTransparentOutput(_)),
            "{e}"
        );
    }

    /// beta4, the browser's reward move: [`SaplingSide::loaded`] is refused until the wallet holds
    /// a prover, then (the prover built from the parameter bytes, as the browser builds it from its
    /// cache: `Shielded::set_prover_bytes`) the move of an FN-DSA-512 reward and of an SLH-DSA one
    /// proves with it: the exact amount into the wallet's own Sapling address, no change, no
    /// transparent output, one Sapling output decrypts to that address and amount, the gate's
    /// PqToSapling path passes. The same move from the parameters' directory pays the same amount.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pq_reward_move_with_the_loaded_prover() {
        use sapling_crypto::note_encryption::{
            try_sapling_note_decryption, PreparedIncomingViewingKey,
        };
        let dir = std::env::temp_dir().join(format!("yew-pqreward-loaded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let mut w = Wallet::open(
            path.to_str().unwrap(),
            Network::Regtest,
            PHRASE,
            "",
            Some(1),
        )
        .unwrap();
        let mut t = w.pq_terms();
        t.falcon_active = true;
        w.set_pq_terms_for_test(t);
        let falcon = *w
            .own_falcon_holders()
            .unwrap()
            .keys()
            .next()
            .expect("a Falcon holder");
        let slh = *w
            .own_pq_owners()
            .unwrap()
            .keys()
            .next()
            .expect("an SLH-DSA owner");
        let mut utxos = Vec::new();
        for (i, (id, v)) in [
            (falcon, 625_000_000i64),
            (slh, 625_000_000),
            (slh, 1_250_000_000),
        ]
        .iter()
        .enumerate()
        {
            utxos.push(Utxo {
                outpoint: OutPoint {
                    txid: [i as u8 + 1; 32],
                    n: 0,
                },
                address: keys::encode_pq_yec(Network::Regtest, id).unwrap(),
                script: crate::pq::pqpkh_script(id).unwrap(),
                value: *v,
                height: 10,
                class: UtxoClass::PqCoinbase,
                cents: 0,
            });
        }
        w.store.replace_utxos(&utxos).unwrap();
        let to = w.shielded().unwrap().default_address().1;
        let e = SaplingSide::loaded(&w).err().expect("no prover loaded yet");
        assert!(e.to_string().contains("params"), "{e}");
        let pd = test_params_dir();
        let spend = std::fs::read(pd.join(crate::sapling_params::SPEND.name)).unwrap();
        let output = std::fs::read(pd.join(crate::sapling_params::OUTPUT.name)).unwrap();
        w.shielded_mut()
            .unwrap()
            .set_prover_bytes(&spend, &output)
            .unwrap();
        let side = SaplingSide::loaded(&w).unwrap();
        let ivk = PreparedIncomingViewingKey::new(
            &crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", Network::Regtest)
                .unwrap()
                .extended_spending_key()
                .to_diversifiable_full_viewing_key()
                .fvk()
                .vk
                .ivk(),
        );
        for (id, total, n) in [(falcon, 625_000_000i64, 1usize), (slh, 1_875_000_000, 2)] {
            let from = keys::encode_pq_yec(Network::Regtest, &id).unwrap();
            let p = build_pq_reward_move(&w, &side, &from, &to, 110, VAULT_BRANCH_ID).unwrap();
            assert_eq!(p.path, gate::Path::PqToSapling(id));
            assert_eq!((p.inputs.len(), p.change), (n, 0));
            assert_eq!(
                p.amount + p.fee,
                total,
                "exact amount: the rewards less the fee"
            );
            let (tx, _) = Transaction::parse(&p.raw).unwrap();
            assert!(tx.vout.is_empty(), "no transparent output");
            assert_eq!(tx.shielded.value_balance, -p.amount);
            // the one Sapling output decrypts to the wallet's own address and the amount
            let branch = zcash_protocol::consensus::BranchId::try_from(VAULT_BRANCH_ID).unwrap();
            let parsed =
                zcash_primitives::transaction::Transaction::read(&p.raw[..], branch).unwrap();
            let bundle = parsed.sapling_bundle().expect("a Sapling part");
            // the builder pads to two outputs (a dummy); exactly one decrypts to the wallet
            let mine: Vec<_> = bundle
                .shielded_outputs()
                .iter()
                .filter_map(|o| {
                    try_sapling_note_decryption(
                        &ivk,
                        o,
                        sapling_crypto::note_encryption::Zip212Enforcement::On,
                    )
                })
                .collect();
            assert_eq!(mine.len(), 1);
            let (note, addr, _) = &mine[0];
            assert_eq!(note.value().inner() as i64, p.amount);
            assert_eq!(
                zcash_keys::encoding::encode_payment_address(
                    Network::Regtest.sapling_address_hrp(),
                    addr
                ),
                to
            );
            let class = |op: &crate::tx::OutPoint| w.store.utxo_class(op).ok().flatten();
            let scripts = |op: &crate::tx::OutPoint| script_of(&w, op);
            assert!(gate::check_with_scripts(p.path, &p.raw, class, scripts).is_ok());
            // the native path (the directory) plans the same move
            let native = SaplingSide::of(&w, &pd).unwrap();
            let q = build_pq_reward_move(&w, &native, &from, &to, 110, VAULT_BRANCH_ID).unwrap();
            assert_eq!((q.amount, q.fee, q.change), (p.amount, p.fee, 0));
        }
        drop(w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Beta2 item 5: PQ source -> Sapling recipient. Only PQ_OWNED coins of the address; the
    /// recipient in the Sapling part (decrypts to the recipient's address and amount with its
    /// incoming viewing key), no Sapling spend, `valueBalance` = -amount; the change back to the
    /// source (D-4); the final bytes parse under the Vault branch, the post-quantum signature
    /// verifies over the sighash recomputed from them, the Sapling bundle verifies (proof,
    /// binding signature); the gate's PqToSapling path admits it and PqSpend refuses it; the
    /// transparent builder still refuses a Sapling recipient.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pq_to_sapling_change_to_source_and_verifies() {
        use zcash_primitives::transaction::sighash::SignableInput;
        use zcash_primitives::transaction::sighash_v4::v4_signature_hash;
        let (w, from, script) = wallet_with(&[
            (3_000_000, UtxoClass::PqOwned),
            (90_000_000, UtxoClass::Held),
            (80_000_000, UtxoClass::Token),
        ]);
        let id = keys::parse_pq_yec_address(Network::Regtest, &from).unwrap();
        let acct =
            crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", Network::Regtest)
                .unwrap();
        let (_, to) = acct.default_address();
        let e = build_pq_send(&w, &from, &to, 1_000_000, 100, VAULT_BRANCH_ID).unwrap_err();
        assert!(
            e.to_string().contains("not available in this app yet"),
            "{e}"
        );
        let side = SaplingSide {
            extsk: acct.extended_spending_key(),
            params_dir: test_params_dir(),
            loaded: false,
        };
        let p =
            build_pq_to_sapling(&w, &side, &from, &to, 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        assert_eq!(p.path, gate::Path::PqToSapling(id));
        assert_eq!(p.inputs.len(), 1);
        assert_eq!(p.inputs[0].class, UtxoClass::PqOwned);
        assert_eq!(p.amount + p.fee + p.change, 3_000_000);
        let (tx, txid) = Transaction::parse(&p.raw).unwrap();
        assert_eq!(txid, p.txid);
        assert_eq!(tx.shielded.spends, 0);
        assert!(tx.shielded.outputs >= 1);
        assert_eq!(tx.shielded.value_balance, -1_000_000);
        assert_eq!(tx.vout.len(), 1);
        assert_eq!(
            tx.vout[0].script_pubkey, script,
            "D-4: change to the source"
        );
        assert_eq!(tx.vout[0].value, p.change);
        // the verifying path
        let branch = zcash_protocol::consensus::BranchId::try_from(VAULT_BRANCH_ID).unwrap();
        let ztx = zcash_primitives::transaction::Transaction::read(&p.raw[..], branch).unwrap();
        let bundle = ztx.transparent_bundle().unwrap();
        let code = crate::build::hybrid::script_of(&script).unwrap();
        let input = zcash_transparent::sighash::SignableInput::from_parts(
            bundle,
            zcash_transparent::sighash::SighashType::ALL,
            0,
            &code,
            &code,
            zcash_protocol::value::Zatoshis::from_u64(3_000_000).unwrap(),
        )
        .unwrap();
        let h: [u8; 32] = v4_signature_hash(&ztx, &SignableInput::Transparent(input))
            .as_ref()
            .try_into()
            .unwrap();
        let (sig, pk) = crate::pq::parse_pqpkh_script_sig(&tx.vin[0].script_sig).unwrap();
        assert!(crate::pq::verify(id.scheme, &pk, &sig[..sig.len() - 1], &h));
        let shielded: [u8; 32] = v4_signature_hash(&ztx, &SignableInput::Shielded)
            .as_ref()
            .try_into()
            .unwrap();
        let sb = ztx.sapling_bundle().cloned().unwrap();
        let ivk = sapling_crypto::note_encryption::PreparedIncomingViewingKey::new(
            &acct
                .extended_spending_key()
                .to_diversifiable_full_viewing_key()
                .to_ivk(zip32::Scope::External),
        );
        let paid: Vec<_> = sb
            .shielded_outputs()
            .iter()
            .filter_map(|o| {
                sapling_crypto::note_encryption::try_sapling_note_decryption(
                    &ivk,
                    o,
                    sapling_crypto::note_encryption::Zip212Enforcement::On,
                )
            })
            .collect();
        assert_eq!(paid.len(), 1, "one output to the recipient");
        assert_eq!(paid[0].0.value().inner(), 1_000_000);
        let dir = test_params_dir();
        let params = zcash_proofs::load_parameters(
            &dir.join(crate::sapling_params::SPEND.name),
            &dir.join(crate::sapling_params::OUTPUT.name),
            None,
        );
        let mut bv = sapling_crypto::BatchValidator::new();
        assert!(bv.check_bundle(sb, shielded));
        assert!(bv.validate(
            &params.spend_params.verifying_key(),
            &params.output_params.verifying_key(),
            rand_core::OsRng
        ));
        // both gate layers' local rule
        let class = |op: &OutPoint| w.store.utxo_class(op).ok().flatten();
        let scripts = |op: &OutPoint| script_of(&w, op);
        assert!(
            gate::check_with_scripts(gate::Path::PqToSapling(id), &p.raw, class, scripts).is_ok()
        );
        // without the stored scripts the source rule cannot be checked: refused
        assert!(gate::check(gate::Path::PqToSapling(id), &p.raw, class).is_err());
        assert!(gate::check(gate::Path::PqSpend, &p.raw, class).is_err());
        let other = crate::pq::PqKeyId {
            scheme: id.scheme,
            hash: [0x77; 32],
        };
        assert!(
            gate::check_with_scripts(gate::Path::PqToSapling(other), &p.raw, class, scripts)
                .is_err()
        );
    }

    /// The HELD and TOKEN rows of the same address are never selected: with only those, the
    /// send has no coins.
    #[test]
    fn never_selects_held_or_token() {
        let (w, from, _) = wallet_with(&[
            (TOKEN_VALUE, UtxoClass::Held),
            (80_000_000, UtxoClass::Token),
            (5_000_000, UtxoClass::PendingToken),
        ]);
        let e = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap_err();
        assert_eq!(
            e.to_string(),
            "Insufficient transparent funds, no UTXOs found for taddr from address."
        );
    }

    /// PQ source → PQ recipient, and the vault-branch / Sapling refusals.
    #[test]
    fn pq_to_pq_and_refusals() {
        let (w, from, _) = wallet_with(&[(3_000_000, UtxoClass::PqOwned)]);
        let other = keys::encode_pq_yec(
            Network::Regtest,
            &crate::pq::PqKeyId {
                scheme: crate::pq::SCHEME_SLH_DSA_SHA2_128S,
                hash: [9; 32],
            },
        )
        .unwrap();
        assert!(other.starts_with("rqs"));
        let p = build_pq_send(&w, &from, &other, 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        assert!(crate::pq::pqpkh_of(&tx.vout[0].script_pubkey).is_some());
        let e = build_pq_send(&w, &from, &other, 1_000_000, 100, 0x2bb4_0e60).unwrap_err();
        assert!(
            e.to_string()
                .contains("only once the PQREADY upgrade is active"),
            "{e}"
        );
        let e = build_pq_send(&w, &from, &ecc_to(), 50_000_000, 100, VAULT_BRANCH_ID).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("Insufficient transparent funds, have 0.03, need"),
            "{e}"
        );
    }

    /// Review YEW-REVIEW-3 M1: terms that would make the fee exceed this build's limit (as a
    /// server reporting a tiny price would, had its terms got through) are refused, naming the
    /// quoted rate and the limit; at exactly the limit rate the send passes with the unusual-fee
    /// note; honest terms keep their fee and carry no note.
    #[test]
    fn fee_limit_and_unusual_note() {
        let (w, from, _) = wallet_with(&[(30 * params::COIN, UtxoClass::PqOwned)]);
        // honest default terms: the fee is unchanged by the limit, no note
        let honest = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(honest.fee_note.is_none());
        assert!(honest.fee < params::DEFAULT_TRANSACTION_MAXFEE_ZAT);
        let base = w.pq_terms();
        let mut t = w.pq_terms();
        // hostile: 10 YEC/KB with the 10 YEC cap
        t.fee_rate_zat_per_kb = 10 * params::COIN;
        t.max_fee_zat = params::MAX_YED_TX_FEE_ZAT;
        w.set_pq_terms_for_test(t);
        let e = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap_err();
        let e = e.to_string();
        assert!(
            e.starts_with("Fee 10.00 YEC is above this app's limit of")
                && e.contains("the server quotes 1000000000 zat/KB"),
            "{e}"
        );
        // the boundary: exactly the limit rate passes, marked unusual
        t.fee_rate_zat_per_kb = params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB;
        w.set_pq_terms_for_test(t);
        let p = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        let conventional = {
            let (tx, _) = Transaction::parse(&p.raw).unwrap();
            let sizes: Vec<usize> = tx.vin.iter().map(|i| i.script_sig.len()).collect();
            tx.zip317_conventional_fee(&sizes).unwrap()
        };
        assert_eq!(p.fee, params::pq_send_fee_limit(p.raw.len(), conventional));
        // review YEW-REVIEW-5 M1: on first use (no price seen) a fee above 0.1 YEC is flagged
        assert_eq!(p.fee_note.is_some(), p.fee > 10_000_000);
        // once a price was established ($0.05), the same terms are flagged, with an acknowledgement
        w.set_fee_reference_for_test(50_000);
        let p = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        let note = p.fee_note.clone().expect("an unusual fee is marked");
        assert!(
            note.starts_with("Unusual fee:")
                && note.contains("× the usual")
                && note.contains("try another server"),
            "{note}"
        );
        let ack = p
            .fee_guard
            .ack
            .clone()
            .expect("flagged: an acknowledgement");
        assert!(ack.ends_with(&txid_hex(&p.txid)), "{ack}");
        // YEW-PORT-6 item 2: the confirm refuses without it, with another, and passes with it
        assert!(terms::require_ack(&p.fee_guard, None)
            .unwrap_err()
            .to_string()
            .starts_with("unusual-fee:"));
        assert!(terms::require_ack(&p.fee_guard, Some("accept-unusual-fee:1:x")).is_err());
        assert!(terms::require_ack(&p.fee_guard, Some(&ack)).is_ok());
        // honest terms at that price: not flagged, and a stray acknowledgement is refused
        w.set_pq_terms_for_test(base);
        let honest = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(honest.fee_note.is_none());
        assert!(terms::require_ack(&honest.fee_guard, None).is_ok());
        assert!(terms::require_ack(&honest.fee_guard, Some(&ack)).is_err());
    }

    /// Review YEW-REVIEW-3 M1: when the server's terms were refused, the send refuses with the
    /// reason instead of pricing itself on older terms.
    #[test]
    fn refused_terms_refuse_the_send() {
        let (w, from, _) = wallet_with(&[(3_000_000, UtxoClass::PqOwned)]);
        assert!(w.note_server_params(None).is_err());
        let e = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("The server's fee terms were refused"),
            "{e}"
        );
    }

    /// Review YEW-REVIEW-3 L6: the local checks of the signed bytes refuse a fee other than the
    /// preview's, an input other than the selected coin, and a key that is not the coin's.
    #[test]
    fn signed_bytes_are_checked_locally() {
        let (w, from, _) = wallet_with(&[(3_000_000, UtxoClass::PqOwned)]);
        let p = build_pq_send(&w, &from, &ecc_to(), 1_000_000, 100, VAULT_BRANCH_ID).unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        let sel: Vec<PqCoin<Utxo>> = p
            .inputs
            .iter()
            .map(|u| PqCoin {
                outpoint: u.outpoint,
                value: u.value,
                script: u.script.clone(),
                key: u.clone(),
                coinbase: false,
            })
            .collect();
        check_signed_locally(&tx, &sel, p.fee, 0).unwrap();
        let e = check_signed_locally(&tx, &sel, p.fee + 1, 0).unwrap_err();
        assert!(e.to_string().contains("not the"), "{e}");
        let mut moved = sel.clone();
        moved[0].outpoint.n = 7;
        assert!(check_signed_locally(&tx, &moved, p.fee, 0).is_err());
        let mut foreign = sel.clone();
        foreign[0].script = crate::pq::pqpkh_script(&crate::pq::PqKeyId {
            scheme: crate::pq::SCHEME_FN_DSA_512,
            hash: [3; 32],
        })
        .unwrap();
        let e = check_signed_locally(&tx, &foreign, p.fee, 0).unwrap_err();
        assert!(e.to_string().contains("does not hash"), "{e}");
    }

    /// The first own address of `scheme` with a coin of each value, class `class`.
    fn coins_of(
        scheme: u8,
        values: &[i64],
        class: UtxoClass,
    ) -> (Wallet, String, crate::pq::PqKeyId) {
        let (mut w, _, _) = wallet_with(&[]);
        let id = if scheme == crate::pq::SCHEME_FN_DSA_512 {
            *w.own_falcon_holders().unwrap().keys().min().unwrap()
        } else {
            *w.own_pq_owners().unwrap().keys().min().unwrap()
        };
        let from = keys::encode_pq_yec(Network::Regtest, &id).unwrap();
        let utxos: Vec<Utxo> = (1u8..)
            .zip(values)
            .map(|(i, v)| Utxo {
                outpoint: OutPoint {
                    txid: [i; 32],
                    n: 0,
                },
                address: from.clone(),
                script: crate::pq::pqpkh_script(&id).unwrap(),
                value: *v,
                height: 10,
                class,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        (w, from, id)
    }

    const SCHEMES: [u8; 2] = [
        crate::pq::SCHEME_SLH_DSA_SHA2_128S,
        crate::pq::SCHEME_FN_DSA_512,
    ];

    /// A send at tip 100 with the given first-use height.
    fn send(w: &Wallet, from: &str, amount: i64, share_from: Option<u64>) -> PqSendPreview {
        let (to, branch) = (ecc_to(), VAULT_BRANCH_ID);
        build(
            w, None, from, &to, amount, 100, branch, false, share_from, None,
        )
        .unwrap()
    }

    fn sapling_side() -> (SaplingSide, String) {
        let acct =
            crate::shielded_keys::SaplingAccount::from_mnemonic(PHRASE, "", Network::Regtest)
                .unwrap();
        let side = SaplingSide {
            extsk: acct.extended_spending_key(),
            params_dir: test_params_dir(),
            loaded: false,
        };
        (side, acct.default_address().1)
    }

    fn parsed(p: &PqSendPreview) -> Transaction {
        Transaction::parse(&p.raw).unwrap().0
    }

    /// What the bytes themselves pay: the coins less the outputs and the Sapling part.
    fn paid_fee(p: &PqSendPreview) -> i64 {
        let tx = parsed(p);
        let coins: i64 = p.inputs.iter().map(|u| u.value).sum();
        coins - tx.output_total() + tx.shielded.value_balance
    }

    fn coin_outs(p: &PqSendPreview) -> Vec<TxOut> {
        p.inputs
            .iter()
            .map(|u| TxOut {
                value: u.value,
                script_pubkey: u.script.clone(),
            })
            .collect()
    }

    /// One coin: the bytes of the build before shared signatures (SLH-DSA signs the same bytes
    /// every time; the txid was taken at commit 2f287fe), whatever the first-use height.
    #[test]
    fn one_coin_is_signed_as_before() {
        let (w, from, _) = coins_of(SCHEMES[0], &[3_000_000, 2_000], UtxoClass::PqOwned);
        for share_from in [None, Some(0)] {
            let p = send(&w, &from, 1_000_000, share_from);
            assert_eq!((p.inputs.len(), p.shared), (1, false));
            assert_eq!(
                txid_hex(&p.txid),
                "f58db718d858219bd35ce6fdff7fd7b91ce7d21ad659e95ce83861e9a7a6afc2",
                "{share_from:?}"
            );
        }
    }

    /// Ten coins of one address: the first input whole, 41 bytes for each other one, and the
    /// outputs; the fee of the preview is the bytes' own, priced on that size.
    #[test]
    fn ten_coins_share_one_signature() {
        for scheme in SCHEMES {
            let (w, from, _) = coins_of(scheme, &[1_000_000; 10], UtxoClass::PqOwned);
            for rate in [100, 40_000] {
                let mut t = w.pq_terms();
                t.fee_rate_zat_per_kb = rate;
                w.set_pq_terms_for_test(t);
                let p = send(&w, &from, 9_100_000, Some(101));
                assert_eq!((p.inputs.len(), p.shared), (10, true));
                let first = plan::pq_input_size(scheme);
                let outputs = (8 + 1 + 25) + (8 + 1 + 35);
                assert_eq!(
                    p.raw.len(),
                    29 + first + 9 * 41 + outputs,
                    "scheme {scheme}"
                );
                let tx = parsed(&p);
                assert_eq!(tx.vout.len(), 2);
                assert!(!tx.vin[0].script_sig.is_empty());
                assert!(tx.vin[1..].iter().all(|i| i.script_sig.is_empty()));
                pq_shared::verify(&tx, &coin_outs(&p), VAULT_BRANCH_ID).unwrap();
                assert_eq!(paid_fee(&p), p.fee);
                let in_bytes = first + 9 * 41;
                let conventional = params::zip317_conventional_fee(in_bytes, outputs, 0);
                let size_fee = rate * p.raw.len() as i64 / 1000;
                assert_eq!(p.fee, size_fee.max(conventional), "rate {rate}");
            }
        }
    }

    /// Below the first-use height, and without one, every input has its own signature; the public
    /// builders ask the network's table, which has none yet.
    #[test]
    fn shares_only_from_the_first_use_height() {
        let (w, from, id) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        for (share_from, shared) in [(None, false), (Some(102), false), (Some(101), true)] {
            let p = send(&w, &from, 2_500_000, share_from);
            assert_eq!((p.inputs.len(), p.shared), (3, shared), "{share_from:?}");
            let alone = parsed(&p).vin.iter().all(|i| {
                crate::pq::parse_pqpkh_script_sig(&i.script_sig)
                    .is_some_and(|(sig, pk)| sig[666] == 1 && crate::pq::PqKeyId::of(2, &pk) == id)
            });
            assert_eq!(alone, !shared, "{share_from:?}");
            assert_eq!(paid_fee(&p), p.fee);
        }
        let p = build_pq_send(&w, &from, &ecc_to(), 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(!p.shared && parsed(&p).check_script_sig_sizes().is_ok());
    }

    /// The same with a Sapling part: the signature of a send to Sapling and of a reward move holds
    /// over the hashes of the final bytes, and the size is the estimate's.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sapling_sends_and_reward_moves_share() {
        let (side, to) = sapling_side();
        for (scheme, class, reward) in [
            (SCHEMES[1], UtxoClass::PqOwned, false),
            (SCHEMES[1], UtxoClass::PqCoinbase, true),
        ] {
            let (w, from, id) = coins_of(scheme, &[1_000_000; 4], class);
            let amount = if reward { 0 } else { 3_500_000 };
            let make = |share_from| {
                let (s, b) = (Some(&side), VAULT_BRANCH_ID);
                build(&w, s, &from, &to, amount, 110, b, reward, share_from, None).unwrap()
            };
            let p = make(Some(111));
            assert_eq!((p.inputs.len(), p.shared), (4, true));
            assert_eq!(p.path, gate::Path::PqToSapling(id));
            let tx = parsed(&p);
            assert_eq!(tx.shielded.value_balance, -p.amount);
            assert_eq!(paid_fee(&p), p.fee);
            let outs = if reward { 0 } else { 8 + 1 + 35 };
            let first = plan::pq_input_size(scheme);
            assert_eq!(p.raw.len(), 29 + first + 3 * 41 + outs + 2 * 948 + 64);
            let mut spent = coin_outs(&p);
            pq_shared::verify(&tx, &spent, VAULT_BRANCH_ID).unwrap();
            let mut moved = tx.clone();
            moved.shielded.value_balance += 1;
            assert!(pq_shared::verify(&moved, &spent, VAULT_BRANCH_ID).is_err());
            spent[3].value += 1;
            assert!(pq_shared::verify(&tx, &spent, VAULT_BRANCH_ID).is_err());
            let alone = make(Some(112));
            assert!(!alone.shared && parsed(&alone).check_script_sig_sizes().is_ok());
            assert!(alone.fee > p.fee);
        }
    }

    thread_local! {
        /// Set: [`tampered`] changes the signed bytes of a send to Sapling on this thread
        /// ([`another_lock_time`]).
        static TAMPER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The signed bytes of a send to Sapling as `finish_to_sapling` goes on with them: changed
    /// when a test asks for it, to show that the checks after signing read the bytes.
    pub(super) fn tampered(raw: Vec<u8>) -> Vec<u8> {
        if TAMPER.with(|t| t.get()) {
            another_lock_time(raw)
        } else {
            raw
        }
    }

    /// `raw` with its lock time changed: a field the shared signature's message covers and no
    /// other local check reads.
    fn another_lock_time(mut raw: Vec<u8>) -> Vec<u8> {
        let (tx, _) = Transaction::parse(&raw).unwrap();
        let var = |n: usize| if n < 0xfd { 1 } else { 3 };
        let ins: usize = tx
            .vin
            .iter()
            .map(|i| 36 + var(i.script_sig.len()) + i.script_sig.len() + 4)
            .sum();
        let outs: usize = tx
            .vout
            .iter()
            .map(|o| 8 + var(o.script_pubkey.len()) + o.script_pubkey.len())
            .sum();
        let at = 8 + var(tx.vin.len()) + ins + var(tx.vout.len()) + outs;
        assert_eq!(raw[at..at + 4], tx.lock_time.to_le_bytes());
        assert_eq!(raw[at + 4..at + 8], tx.expiry_height.to_le_bytes());
        raw[at] ^= 1;
        raw
    }

    /// The final bytes of a shared send to Sapling are verified themselves: bytes that differ
    /// from what was signed in a field only the signature covers are refused, for a send and for
    /// a reward move.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_final_bytes_of_a_sapling_send_are_verified() {
        let (side, to) = sapling_side();
        for (class, reward) in [(UtxoClass::PqOwned, false), (UtxoClass::PqCoinbase, true)] {
            let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], class);
            let make = |share_from| {
                let (s, b, amount) = (
                    Some(&side),
                    VAULT_BRANCH_ID,
                    if reward { 0 } else { 2_500_000 },
                );
                build(&w, s, &from, &to, amount, 110, b, reward, share_from, None)
            };
            assert!(make(Some(0)).unwrap().shared);
            TAMPER.with(|t| t.set(true));
            let shared = make(Some(0));
            TAMPER.with(|t| t.set(false));
            let e = shared.unwrap_err().to_string();
            assert!(e.contains("the signature does not verify"), "{e}");
        }
    }

    /// Review YEW-REVIEW-7 L3 for the shared signature: its message carries the branch, so
    /// `sign_hybrid_shared` refuses a branch other than the one the Sapling part was prepared
    /// under, before anything is signed.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_shared_signature_is_refused_under_another_branch_than_the_parts() {
        use crate::build::hybrid;
        use crate::sapling_part::{SaplingOut, SaplingPart};
        let (side, to) = sapling_side();
        let key = crate::pq::PqKey::from_seed(crate::pq::SCHEME_FN_DSA_512, &[3u8; 48]).unwrap();
        let mut tx = Transaction::new_v4();
        let mut spent = Vec::new();
        for n in 0..2 {
            tx.vin.push(TxIn::new(OutPoint { txid: [9; 32], n }));
            spent.push(TxOut {
                value: 1_000_000,
                script_pubkey: crate::pq::pqpkh_script(&key.id()).unwrap(),
            });
        }
        let part = SaplingPart {
            target_height: 100,
            vault_height: None,
            spends: Vec::new(),
            outputs: vec![SaplingOut::Shielded {
                address: to,
                value: 1_000,
                memo: String::new(),
                own: false,
            }],
            anchor: String::new(),
            params_dir: side.params_dir.display().to_string(),
        };
        let shared = |branch| {
            let h = prepare_from_dir(&side, Network::Regtest, &part, &tx, VAULT_BRANCH_ID).unwrap();
            hybrid::sign_hybrid_shared(h, tx.clone(), &spent, &key, branch, rand_core::OsRng)
        };
        let e = shared(0x4dec_4df0).err().unwrap();
        assert!(e.1.contains("prepared under another"), "{e:?}");
        assert!(shared(VAULT_BRANCH_ID).is_ok());
    }

    /// The node's refusal of a shared signature, as lightwalletd hands it on.
    fn not_yet() -> WalletError {
        WalletError::Net(crate::net::NetError::SendRejected {
            code: -26,
            message: format!("64: {SHARED_NOT_YET}"),
        })
    }

    fn rejected(message: &str) -> WalletError {
        WalletError::Net(crate::net::NetError::SendRejected {
            code: -26,
            message: message.into(),
        })
    }

    fn rebuilt(a: RefusalAnswer) -> Rebuilt {
        match a {
            RefusalAnswer::Rebuilt(r) => *r,
            other => panic!("not rebuilt: {other:?}"),
        }
    }

    /// A shared send the node refuses stays on record with its coins, and is not built again
    /// while it is. One that left no record is rebuilt once with one signature per input: another
    /// preview, with its own txid and higher fee, over the same coins.
    #[tokio::test]
    async fn a_refused_shared_send_is_rebuilt_alone() {
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        let p = send(&w, &from, 2_500_000, Some(101));
        let e = mint::send_recorded(
            &w,
            &p.txid,
            &p.raw,
            p.expiry_height,
            &p.inputs,
            || Ok(()),
            || Ok(()),
            async { Err::<(), _>(not_yet()) },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("Its coins are held"), "{e}");
        assert_eq!(w.store.pending_txs().unwrap().len(), 1);
        let held = rebuild_alone(&w, None, &p, 100, VAULT_BRANCH_ID).unwrap_err();
        assert!(held.to_string().contains("held until it expires"), "{held}");
        w.store.forget_tx(&p.txid).unwrap();
        for u in &p.inputs {
            w.store.unlock(&u.outpoint).unwrap();
        }
        let e = not_yet();
        assert!(shared_refused(&p, &e));
        let q = rebuild_alone(&w, None, &p, 100, VAULT_BRANCH_ID).unwrap();
        assert_eq!((q.amount, q.inputs.len(), q.shared), (p.amount, 3, false));
        assert!(q.txid != p.txid && q.fee > p.fee);
        assert_eq!(paid_fee(&q), q.fee);
        parsed(&q).check_script_sig_sizes().unwrap();
        // once
        assert!(!shared_refused(&q, &e));
        assert!(rebuild_alone(&w, None, &q, 100, VAULT_BRANCH_ID).is_err());
        // never over other coins: both could then be mined
        let mut elsewhere = p.clone();
        for u in &mut elsewhere.inputs {
            u.outpoint.n = 9;
        }
        assert!(rebuild_alone(&w, None, &elsewhere, 100, VAULT_BRANCH_ID).is_err());
    }

    /// Only the node's own reason for refusing a shared signature counts (ycash6
    /// `src/policy/pqfeatures.cpp:49`), alone or after its reject code. Every other refusal, a
    /// dry-run verdict, a timeout, a lost reply and an unknown outcome stand as they are: nothing
    /// is rebuilt, and the wallet goes on sharing.
    #[test]
    fn only_the_nodes_own_refusal_is_rebuilt() {
        use crate::net::NetError;
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        let p = send(&w, &from, 2_500_000, Some(101));
        for yes in [
            "pq-shared-signature-not-yet",
            "64: pq-shared-signature-not-yet",
            " 64: pq-shared-signature-not-yet\n",
        ] {
            assert!(shared_refused(&p, &rejected(yes)), "{yes:?}");
        }
        let dry_run = || {
            WalletError::Gate(gate::GateError::Refused {
                valid: false,
                verdict: SHARED_NOT_YET.into(),
                burned: 0,
                would_be_rejected: true,
                unconfirmed_inputs: 0,
            })
        };
        let status = |c: tonic::Code| {
            WalletError::Net(NetError::Status(tonic::Status::new(c, SHARED_NOT_YET)))
        };
        let others: Vec<WalletError> = [
            "tx-expiring-soon",
            "18: bad-txns-inputs-spent",
            "txn-already-in-mempool",
            "insufficient fee",
            "",
            "64: pq-multisig-not-yet",
            "64: pq-bonsai-not-yet",
            "64: pq-shared-signature-not-yet, and more",
            "x: pq-shared-signature-not-yet",
            "16: mandatory-script-verify-flag-failed (OP_CHECKPQSIG shared signature group not valid)",
        ]
        .into_iter()
        .map(rejected)
        .chain([
            dry_run(),
            status(tonic::Code::DeadlineExceeded),
            status(tonic::Code::Unavailable),
            status(tonic::Code::InvalidArgument),
            other(format!("{SHARED_NOT_YET}; status unknown, txid 00: check before sending again")),
            WalletError::Gate(gate::GateError::Validate(SHARED_NOT_YET.into())),
        ])
        .collect();
        for e in others {
            let text = e.to_string();
            assert!(!shared_refused(&p, &e), "{text}");
            match answer_refusal(&w, None, &p, e, 100, VAULT_BRANCH_ID) {
                RefusalAnswer::Stands(e) => assert_eq!(e.to_string(), text),
                other => panic!("{text}: {other:?}"),
            }
            assert!(!w.shared_refused(), "{text}");
        }
        // a send that shares nothing: its refusal stands, whatever the text
        let alone = send(&w, &from, 2_500_000, None);
        assert!(!shared_refused(&alone, &not_yet()));
        assert!(matches!(
            answer_refusal(&w, None, &alone, not_yet(), 100, VAULT_BRANCH_ID),
            RefusalAnswer::Stands(_)
        ));
        assert!(!w.shared_refused());
    }

    /// What the shells call after a failed broadcast. The rebuild comes with the server's words,
    /// both fees and every figure that changed; it is confirmed only by naming its own fee; and
    /// the wallet shares no more.
    #[test]
    fn a_refusal_is_answered_with_the_rebuild() {
        use crate::build::any_to_any::format_money;
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        w.set_share_from_for_test(Some(0));
        let to = ecc_to();
        let p = build_pq_send(&w, &from, &to, 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(p.shared);
        // the present tip, not the refused preview's
        let r = rebuilt(answer_refusal(
            &w,
            None,
            &p,
            not_yet(),
            150,
            VAULT_BRANCH_ID,
        ));
        let q = &r.preview;
        assert!(!q.shared && q.fee > p.fee && q.inputs == p.inputs);
        assert_eq!((q.amount, &q.to, &q.from), (p.amount, &p.to, &p.from));
        assert_eq!(q.change, p.change - (q.fee - p.fee));
        assert_eq!((p.expiry_height, q.expiry_height), (140, 190));
        assert_eq!(r.refusal, not_yet().to_string());
        assert_eq!(
            r.first,
            FirstPreview {
                fee: p.fee,
                amount: p.amount,
                change: p.change,
                inputs: 3,
                expiry_height: 140
            }
        );
        let notice = r.notice();
        for part in [
            "The server refused the send: send rejected (-26): 64: pq-shared-signature-not-yet."
                .to_string(),
            format!(
                "Fee: {} YEC instead of {} YEC.",
                format_money(q.fee),
                format_money(p.fee)
            ),
            format!(
                "Change: {} YEC instead of {} YEC.",
                format_money(q.change),
                format_money(p.change)
            ),
            "Expires at block 190 instead of 140.".to_string(),
            "is not sent yet".to_string(),
        ] {
            assert!(notice.contains(&part), "{part}: {notice}");
        }
        // what did not change is not named
        assert!(
            !notice.contains("Amount:") && !notice.contains("Coins spent:"),
            "{notice}"
        );
        // the second confirmation names the new fee, and no other
        for named in [None, Some(p.fee), Some(q.fee - 1), Some(q.fee + 1), Some(0)] {
            let e = require_rebuilt_fee(&r, named).unwrap_err();
            assert_eq!(e.to_string(), notice, "{named:?}");
        }
        require_rebuilt_fee(&r, Some(q.fee)).unwrap();
        // remembered: the next preview has one signature per input
        assert!(w.shared_refused());
        let next = build_pq_send(&w, &from, &to, 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(!next.shared && next.fee == q.fee);
        // once: the rebuild shares nothing, so its refusal stands
        assert!(matches!(
            answer_refusal(&w, None, q, not_yet(), 150, VAULT_BRANCH_ID),
            RefusalAnswer::Stands(_)
        ));
    }

    /// The rebuild spends the coins of the refused send only. Coins that do not cover the higher
    /// fee: no rebuild, the server's words with the reason, and the next preview shares nothing. A
    /// coin that came since the preview is not taken.
    #[test]
    fn a_rebuild_takes_no_other_coin() {
        let (mut w, from, id) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        w.set_share_from_for_test(Some(0));
        let to = ecc_to();
        let p = build_pq_send(&w, &from, &to, 2_990_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(p.shared && p.inputs.len() == 3);
        // a coin the preview did not show
        let mut utxos = p.inputs.clone();
        utxos.push(Utxo {
            outpoint: OutPoint {
                txid: [9; 32],
                n: 0,
            },
            address: from.clone(),
            script: crate::pq::pqpkh_script(&id).unwrap(),
            value: 900_000_000,
            height: 10,
            class: UtxoClass::PqOwned,
            cents: 0,
        });
        w.store.replace_utxos(&utxos).unwrap();
        match answer_refusal(&w, None, &p, not_yet(), 100, VAULT_BRANCH_ID) {
            RefusalAnswer::NotRebuilt { refusal, message } => {
                assert_eq!(refusal.to_string(), not_yet().to_string());
                assert!(
                    message.starts_with(&format!("The server refused the send: {refusal}."))
                        && message.contains("Insufficient")
                        && message.contains("Nothing was signed again"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(w.shared_refused());
        // the next preview decides over all coins, each signed by itself
        let next = build_pq_send(&w, &from, &to, 2_990_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(!next.shared && next.inputs.iter().any(|u| u.outpoint.txid == [9; 32]));
        // with the same list and an amount the three coins cover, the rebuild keeps to them
        let mut w2 = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned).0;
        w2.set_share_from_for_test(Some(0));
        let p = build_pq_send(&w2, &from, &to, 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        w2.store.replace_utxos(&utxos).unwrap();
        let r = rebuilt(answer_refusal(
            &w2,
            None,
            &p,
            not_yet(),
            100,
            VAULT_BRANCH_ID,
        ));
        assert_eq!(r.preview.inputs, p.inputs);
        assert_eq!(r.preview.amount, p.amount);
    }

    /// A refused reward move is rebuilt as a reward move (no transparent output, the same coins,
    /// the amount less by the higher fee, and the notice says so), a refused send to Sapling as a
    /// send to Sapling of the same amount. A reward that matured since is not swept in.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were() {
        use crate::build::any_to_any::format_money;
        let (side, to) = sapling_side();
        // a reward move
        let (mut w, from, id) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqCoinbase);
        w.set_share_from_for_test(Some(0));
        let p = build_pq_reward_move(&w, &side, &from, &to, 200, VAULT_BRANCH_ID).unwrap();
        assert!(p.shared && p.inputs.len() == 3 && p.amount == 3_000_000 - p.fee);
        let mut utxos = p.inputs.clone();
        utxos.push(Utxo {
            outpoint: OutPoint {
                txid: [9; 32],
                n: 0,
            },
            address: from.clone(),
            script: crate::pq::pqpkh_script(&id).unwrap(),
            value: 900_000_000,
            height: 10,
            class: UtxoClass::PqCoinbase,
            cents: 0,
        });
        w.store.replace_utxos(&utxos).unwrap();
        let r = rebuilt(answer_refusal(
            &w,
            Some(&side),
            &p,
            not_yet(),
            200,
            VAULT_BRANCH_ID,
        ));
        let q = &r.preview;
        assert!(!q.shared && q.fee > p.fee);
        assert_eq!(q.inputs.len(), 3);
        assert!(q.inputs.iter().all(|u| p.inputs.contains(u)));
        assert_eq!(q.amount, 3_000_000 - q.fee);
        assert_eq!((q.change, q.path), (0, gate::Path::PqToSapling(id)));
        let tx = parsed(q);
        assert!(tx.vout.is_empty());
        assert_eq!(tx.shielded.value_balance, -q.amount);
        assert_eq!(paid_fee(q), q.fee);
        let amounts = format!(
            "Amount: {} YEC instead of {} YEC.",
            format_money(q.amount),
            format_money(p.amount)
        );
        assert!(r.notice().contains(&amounts), "{}", r.notice());
        // without the Sapling side there is no rebuild of it
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqCoinbase);
        w.set_share_from_for_test(Some(0));
        let p = build_pq_reward_move(&w, &side, &from, &to, 200, VAULT_BRANCH_ID).unwrap();
        assert!(matches!(
            answer_refusal(&w, None, &p, not_yet(), 200, VAULT_BRANCH_ID),
            RefusalAnswer::NotRebuilt { .. }
        ));
        // a send to Sapling
        let (w, from, id) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        w.set_share_from_for_test(Some(0));
        let p =
            build_pq_to_sapling(&w, &side, &from, &to, 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(p.shared);
        let r = rebuilt(answer_refusal(
            &w,
            Some(&side),
            &p,
            not_yet(),
            100,
            VAULT_BRANCH_ID,
        ));
        let q = &r.preview;
        assert!(!q.shared && q.fee > p.fee && q.inputs == p.inputs);
        assert_eq!((q.amount, q.path), (p.amount, gate::Path::PqToSapling(id)));
        assert_eq!(parsed(q).shielded.value_balance, -p.amount);
        assert_eq!(paid_fee(q), q.fee);
    }

    /// The rebuild of a send whose amount was raised off `TOKEN_VALUE` says so too, and pays the
    /// raised amount once (not raised again).
    #[test]
    fn a_rebuild_keeps_the_bumped_mark() {
        // small coins, so that the amount of a token takes more than one
        let (w2, from2, _) = coins_of(SCHEMES[1], &[TOKEN_VALUE + 2_000; 3], UtxoClass::PqOwned);
        w2.set_share_from_for_test(Some(0));
        let p = build_pq_send(&w2, &from2, &ecc_to(), TOKEN_VALUE, 100, VAULT_BRANCH_ID).unwrap();
        assert!(p.shared && p.amount_bumped && p.amount == TOKEN_VALUE + 1);
        let r = rebuilt(answer_refusal(
            &w2,
            None,
            &p,
            not_yet(),
            100,
            VAULT_BRANCH_ID,
        ));
        assert!(r.preview.amount_bumped);
        assert_eq!(r.preview.amount, TOKEN_VALUE + 1);
    }

    /// A height the server only claims: one that leaves no room for the next block and the
    /// expiry is refused, never wrapped into a small expiry height.
    #[test]
    fn a_height_out_of_range_builds_nothing() {
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        for tip in [u64::MAX, 4_294_967_300, 499_999_960, 500_000_000] {
            let e =
                build_pq_send(&w, &from, &ecc_to(), 2_500_000, tip, VAULT_BRANCH_ID).unwrap_err();
            assert!(e.to_string().contains("out of range"), "{tip}: {e}");
        }
        let p = build_pq_send(
            &w,
            &from,
            &ecc_to(),
            2_500_000,
            499_999_959,
            VAULT_BRANCH_ID,
        )
        .unwrap();
        assert_eq!(p.expiry_height, 499_999_999);
        // the rebuild as well
        let shared = send(&w, &from, 2_500_000, Some(0));
        assert!(rebuild_alone(&w, None, &shared, u64::MAX, VAULT_BRANCH_ID).is_err());
    }

    /// No network shares, and the hook that lets a test share is not in a build without the
    /// `share-for-test` feature: the manifest's default features do not name it.
    #[test]
    fn nothing_shares_without_the_test_hook() {
        let (w, from, _) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        let p = build_pq_send(&w, &from, &ecc_to(), 2_500_000, 100, VAULT_BRANCH_ID).unwrap();
        assert!(!p.shared);
        let manifest = include_str!("../../Cargo.toml");
        let default = manifest
            .lines()
            .find(|l| l.starts_with("default = "))
            .expect("default features");
        assert_eq!(default, "default = [\"wallet\"]");
        let wallet = &manifest[manifest.find("wallet = [").unwrap()..];
        let wallet = &wallet[..wallet.find(']').unwrap()];
        assert!(!wallet.contains("share-for-test"));
        for shell in [
            include_str!("../../cli/Cargo.toml"),
            include_str!("../../../web/core-wasm/Cargo.toml"),
        ] {
            let deps = &shell[shell.find("[dependencies]").unwrap()..];
            let deps = &deps[..deps.find("[dev-dependencies]").unwrap()];
            assert!(!deps.contains("share-for-test"));
        }
    }

    /// Every shell that broadcasts a post-quantum send hands its error to [`answer_refusal`] in
    /// the one place that calls [`broadcast`], and sends a rebuild only through
    /// [`require_rebuilt_fee`].
    #[test]
    fn every_shell_rebuilds_a_refused_shared_send() {
        for (file, text, helper) in [
            ("api.rs", include_str!("../api.rs"), "pq_send_refused("),
            (
                "web/core-wasm/src/lib.rs",
                include_str!("../../../web/core-wasm/src/lib.rs"),
                "pq_send_refused(",
            ),
            (
                "core/cli/src/main.rs",
                include_str!("../../cli/src/main.rs"),
                "pq_refused(",
            ),
        ] {
            let calls: Vec<usize> = text
                .match_indices("pq_send::broadcast(")
                .map(|(at, _)| at)
                .collect();
            assert_eq!(calls.len(), 1, "{file}: one place broadcasts");
            // the error of that call, within the same function; the CLI hands the call to its
            // loop, which holds the helper
            let body = |from: usize| {
                let after = &text[from..];
                &after[..after.find("\n}\n").expect("the function's end")]
            };
            let mut within = body(calls[0]);
            if file == "core/cli/src/main.rs" {
                assert!(within.contains("send_loop("), "{file}: the loop");
                within = body(text.find("async fn send_loop(").expect("the loop"));
            }
            assert!(within.contains(helper), "{file}: {helper}");
            assert!(text.contains("answer_refusal("), "{file}");
            assert!(text.contains("require_rebuilt_fee("), "{file}");
        }
        // the app and the browser rebuild at the tip their connection knows, not at a constant
        let api = include_str!("../api.rs");
        assert!(api.contains("let at = (conn.tip, conn.branch_id);"));
        assert!(api.contains("answer_refusal(wallet, side.as_ref(), p, e, at.0, at.1)"));
        let web = include_str!("../../../web/core-wasm/src/lib.rs");
        assert!(web.contains("let (tip, branch_id) = (conn.tip, conn.branch_id);"));
        assert!(web.contains("answer_refusal(wallet, side.as_ref(), p, e, tip, branch_id)"));
    }

    /// Two YED tokens of one Falcon holder are signed one by one, and a mint funded from three
    /// coins of one address is priced for three signatures.
    #[test]
    fn yed_and_mint_sign_every_input() {
        let (mut w, from, id) = coins_of(SCHEMES[1], &[1_000_000; 3], UtxoClass::PqOwned);
        let script = crate::pq::pqpkh_script(&id).unwrap();
        let mut stage = crate::script::p2pkh_script(&[5; 20]);
        let f = mint::plan_pq_funding(&w, &id, &[0; 23], 2_000_000, &stage, 100).unwrap();
        assert_eq!(f.plan.selected.len(), 3);
        let outs: usize = f
            .plan
            .transparent_outputs
            .iter()
            .map(|o| 9 + o.0.len())
            .sum();
        assert_eq!(f.plan.estimated_bytes, 29 + 3 * 1_620 + outs);

        let own = w.addresses().unwrap()[0].clone();
        stage = crate::script::p2pkh_script(&own.hash160);
        let mut utxos: Vec<Utxo> = w.store.utxos().unwrap();
        for u in &mut utxos[..2] {
            (u.value, u.class, u.cents) = (TOKEN_VALUE, UtxoClass::Token, 10_000);
        }
        utxos[2].class = UtxoClass::Yec;
        utxos[2].address = own.address_s;
        utxos[2].script = stage;
        w.store.replace_utxos(&utxos).unwrap();
        let to = keys::encode_pq_yellowback(Network::Regtest, &id).unwrap();
        let p = crate::build::yed_transfer::build_yed_transfer(
            &w,
            &[(to, 15_000)],
            100,
            VAULT_BRANCH_ID,
        )
        .unwrap();
        let (tx, _) = Transaction::parse(&p.raw).unwrap();
        tx.check_script_sig_sizes().unwrap();
        for (i, vin) in tx.vin[..2].iter().enumerate() {
            let (sig, pk) = crate::pq::parse_pqpkh_script_sig(&vin.script_sig).unwrap();
            let all = params::SIGHASH_ALL;
            let digest = tx
                .sighash(i, &script, TOKEN_VALUE, all, VAULT_BRANCH_ID)
                .unwrap();
            assert!(crate::pq::verify(2, &pk, &sig[..666], &digest), "{from}");
        }
    }

    /// Only this builder shares: no other one names the signer, the shared plan or the size check
    /// that lets an empty scriptSig pass, so their inputs all carry a signature.
    #[test]
    fn no_other_path_shares() {
        let others = [
            ("attestor.rs", include_str!("attestor.rs")),
            ("claim.rs", include_str!("claim.rs")),
            ("mint.rs", include_str!("mint.rs")),
            ("mint_sapling.rs", include_str!("mint_sapling.rs")),
            ("multisig_send.rs", include_str!("multisig_send.rs")),
            ("redeem.rs", include_str!("redeem.rs")),
            ("refusal_tests.rs", include_str!("refusal_tests.rs")),
            ("release.rs", include_str!("release.rs")),
            ("sapling_pq.rs", include_str!("sapling_pq.rs")),
            ("terms.rs", include_str!("terms.rs")),
            ("yec_move.rs", include_str!("yec_move.rs")),
            ("yec_private.rs", include_str!("yec_private.rs")),
            ("yec_send.rs", include_str!("yec_send.rs")),
            ("yed_transfer.rs", include_str!("yed_transfer.rs")),
            ("../cosign.rs", include_str!("../cosign.rs")),
            ("../shielded.rs", include_str!("../shielded.rs")),
            ("../vault.rs", include_str!("../vault.rs")),
            ("../wallet.rs", include_str!("../wallet.rs")),
        ];
        // every builder is in the list, but the three that share
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/build");
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap().file_name().into_string().unwrap();
            assert!(
                ["mod.rs", "any_to_any.rs", "hybrid.rs", "pq_send.rs"].contains(&f.as_str())
                    || others.iter().any(|(n, _)| *n == f),
                "{f}"
            );
        }
        let names = [
            "pq_shared::",
            "sign_hybrid_shared",
            "plan_pq_source_sharing",
            "check_shared_script_sig_sizes",
        ];
        for (file, text) in others {
            for n in names {
                assert!(!text.contains(n), "{file} names `{n}`");
            }
        }
    }
}
