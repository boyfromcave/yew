// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! A transparent → Yugen payment as ONE transaction (kogany Yugen M5 YW-1; ycash6
//! `src/wallet/rpcwallet.cpp` `AsyncRPCOperation_yugensend`, `doc/yugen-sendmany.md`).
//!
//! The façade runs it in three steps, the wallet held only for the first and the last (the
//! proofs take seconds to minutes):
//! 1. [`Wallet::yugen_deposit_plan`]: the source's coins, largest first, covering
//!    `amount + YUGEN_LEAF_FEE_ZAT`, locked (ycashd `LockCoin`), and the change;
//! 2. the Yugen engine's `depositbuild` builds and proves the deposit over exactly those `vin`
//!    and `vout` (the façade);
//! 3. [`Wallet::yugen_deposit_commit`]: the signer's [`Request::SignYugenDeposit`] (it parses the
//!    transaction and the transfer itself and checks the balances, see `yewd/signer/src/
//!    yugen.rs`), then the one submission path ([`Wallet::submit`]); the coins are released.
//!
//! Spec §7.9 rule 1c (SPEC-220; ycash6 0bc06ea86): a deposit's inputs are exactly its outputs plus
//! the deposit, so the change is 0 or an output, never left to the fee. A selection whose change
//! would be dust takes the next coin, else the send is refused ([`select`]; ycashd's text).

use serde_json::Value;
use yew_core::tx::{OutPoint, Transaction};
use yewd_proto::{
    KeyRef, OwnOutput, Prevout, Request, Response, SignInput, YugenDepositRequest, YugenOpening,
    YUGEN_LEAF_FEE_ZAT,
};

use crate::build::{op_str, signer_error};
use crate::keys::Owner;
use crate::node::Node;
use crate::{code, RpcError, Wallet};

/// The Yugen bundlers (`-yugenbundler`) and the blocks one has to get a deposit mined
/// (`-yugenbundlerwait`), set once by the façade (decision record yugen-bundler-first).
pub static BUNDLERS: std::sync::OnceLock<(Vec<yewd_bundler_client::Bundler>, u32)> =
    std::sync::OnceLock::new();

fn bundlers() -> Option<&'static (Vec<yewd_bundler_client::Bundler>, u32)> {
    BUNDLERS.get().filter(|b| !b.0.is_empty())
}

/// True when deposits go to a bundler first (`-yugenbundler`): a hop-funded deposit then
/// waits for its hop coin to confirm (ruling 1).
pub fn bundlers_configured() -> bool {
    bundlers().is_some()
}

/// Blocks past a bundled deposit's expiry before its coins are released (above the deepest
/// reorganisation, as for a submission of unknown status).
const UNKNOWN_MARGIN: u32 = yewd_proto::YUGEN_REORG_MARGIN;

/// The bundler call off the async runtime (the client blocks: 10 s connect, 120 s reply).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// Finished bundled deposits kept as outcome records ([`Wallet::yugen_deposit_status`]).
const KEPT_OUTCOMES: usize = 64;

/// Resubmissions of a deposit its bundler no longer knows, before the leaf (review Y3).
const RESUBMITS: u32 = 3;

/// How a deposit left the wallet (decision record yugen-bundler-first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositSubmitted {
    /// The deposit's own txid: the leaf's when the leaf went to the node; `None` while a
    /// bundler holds it (the bundle's txid is known once mined: [`Wallet::yugen_deposit_status`]).
    pub txid: Option<String>,
    /// `leaf` (no bundler configured), `deposit` (a bundler took it) or `leaf-fallback`.
    pub route: &'static str,
    /// The bundler that took it.
    pub bundler: Option<String>,
    /// For a bundled deposit, the txid of the leaf broadcast only if the bundler fails.
    pub fallback_leaf_txid: Option<String>,
}

impl DepositSubmitted {
    pub fn to_json(&self) -> Value {
        serde_json::json!({"txid": self.txid, "submit_route": self.route, "bundler": self.bundler,
            "fallback_leaf_txid": self.fallback_leaf_txid})
    }
}

/// One coin of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanCoin {
    pub outpoint: OutPoint,
    pub value: i64,
    pub script: Vec<u8>,
    pub key: KeyRef,
}

/// The inputs and change of a Yugen deposit, its coins locked until [`Wallet::yugen_deposit_commit`]
/// or [`Wallet::yugen_deposit_release`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositPlan {
    pub amount: i64,
    /// The recipient as the user gave it (`None`: this wallet's own change), for the signer's
    /// recipient check (review H-1).
    pub recipient: Option<String>,
    pub inputs: Vec<PlanCoin>,
    /// `(value, script)`: the change output, when there is change.
    pub change: Option<(i64, Vec<u8>)>,
    /// A hop-funded deposit (Sapling or `yugen_shield`): through a bundler only, never a leaf
    /// (lead architect's ruling 1, 2026-12-02, ycash6 `doc/yugen-bundler-first.md`).
    pub no_leaf: bool,
}

impl DepositPlan {
    /// The engine's `depositbuild` `vin` and `vout` arguments.
    pub fn engine_args(&self) -> (Value, Value) {
        let vin = self
            .inputs
            .iter()
            .map(|c| {
                serde_json::json!({"txid": yew_core::tx::txid_hex(&c.outpoint.txid), "n": c.outpoint.n,
                                   "valueZat": c.value, "script": hex::encode(&c.script)})
            })
            .collect();
        let vout = self
            .change
            .iter()
            .map(|(v, s)| serde_json::json!({"valueZat": v, "script": hex::encode(s)}))
            .collect();
        (Value::Array(vin), Value::Array(vout))
    }
}

/// What the Yugen engine's `depositbuild` returns for step 3: the unsigned transaction, the
/// branch it was built for, the recipient's full address its package is sealed to (hex; `None`
/// for a deposit to the wallet's own change) and the openings of its two output notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineDeposit {
    pub tx: String,
    pub branch: u32,
    pub recipient_full: Option<String>,
    pub outputs: Vec<YugenOpening>,
    /// The anchor's root and block hash (hex) for a bundle deposit's `dep_sighash`; `None` from
    /// an engine that does not give them (the deposit then goes as a leaf).
    pub bundle: Option<yewd_proto::YugenBundleContext>,
    /// Its first nullifier (hex).
    pub nf1: Option<String>,
}

impl EngineDeposit {
    /// Reads the engine's `depositbuild` answer (`tx`, `branch_id`, `recipient_full`, `outputs`).
    pub fn from_engine(r: &Value) -> Result<EngineDeposit, String> {
        let tx = r["tx"].as_str().ok_or("no tx")?.to_string();
        let branch = r["branch_id"]
            .as_u64()
            .and_then(|b| u32::try_from(b).ok())
            .ok_or("no branch_id")?;
        let recipient_full = match &r["recipient_full"] {
            Value::Null => None,
            Value::String(h) => Some(h.clone()),
            _ => return Err("recipient_full".into()),
        };
        let outputs: Vec<YugenOpening> =
            serde_json::from_value(r["outputs"].clone()).map_err(|e| format!("outputs: {e}"))?;
        if outputs.len() != 2 {
            return Err("outputs: not two openings".into());
        }
        let bundle = match (r["anchor_root"].as_str(), r["anchor_block_hash"].as_str()) {
            (Some(a), Some(b)) => Some(yewd_proto::YugenBundleContext {
                anchor_root: a.to_string(),
                anchor_block_hash: b.to_string(),
            }),
            _ => None,
        };
        Ok(EngineDeposit {
            tx,
            branch,
            recipient_full,
            outputs,
            bundle,
            nf1: r["nf1"].as_str().map(String::from),
        })
    }
}

/// Why [`select`] found no inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectError {
    /// The coins sum to `have` < `need`.
    Insufficient { have: i64 },
    /// Every coin taken still leaves change `change`, which is dust.
    DustChange { change: i64 },
}

/// The SPEC-220 selection (ycash6 `SelectTransparent` after 0bc06ea86): `values` largest first;
/// take coins until they cover `need` with change 0 or at least `dust`; if covered only with
/// dust change, keep taking coins. Returns how many coins and their sum.
pub fn select(values: &[i64], need: i64, dust: i64) -> Result<(usize, i64), SelectError> {
    let dust_change = |sum: i64| sum > need && sum - need < dust;
    let mut sum = 0i64;
    let mut n = 0usize;
    for v in values {
        if sum >= need && !dust_change(sum) {
            break;
        }
        sum += v;
        n += 1;
    }
    if sum < need {
        return Err(SelectError::Insufficient { have: sum });
    }
    if dust_change(sum) {
        return Err(SelectError::DustChange { change: sum - need });
    }
    Ok((n, sum))
}

/// The source of a deposit.
enum From {
    Any,
    Script(Vec<u8>),
}

/// A deposit's refusal for want of coins, in yewd's own words (not ycashd's): coinbase coins are not
/// deposit inputs, so a source that holds them is told so, not a bare "have 0.00".
pub fn insufficient_message(have: i64, need: i64, coinbase: i64) -> String {
    let money = crate::build::money;
    if coinbase > 0 && have + coinbase >= need {
        return format!(
            "Coinbase outputs can't be deposited into Yugen; shield or spend them first (this source holds {} in coinbase outputs and {} otherwise, need {})",
            money(coinbase),
            money(have),
            money(need)
        );
    }
    let mut m = format!(
        "Insufficient funds: have {}, need {} (amount + the Yugen transfer fee {})",
        money(have),
        money(need),
        money(YUGEN_LEAF_FEE_ZAT)
    );
    if coinbase > 0 {
        m += &format!(
            "; coinbase outputs ({} here) can't be deposited into Yugen; shield or spend them first",
            money(coinbase)
        );
    }
    m
}

/// A Bonsai coin is not spent by a bundled Yugen deposit (beta7 CL-18 step 4).
fn bonsai_refused() -> RpcError {
    RpcError::new(
        code::INVALID_ADDRESS_OR_KEY,
        "A Yugen deposit does not spend a Bonsai coin: a Bonsai key signs a limited number of times; send the coins to a Falcon or Sapling address first",
    )
}

impl Wallet {
    /// Step 1: the coins of `from` (a P2PKH or post-quantum address of this wallet, or
    /// `ANY_TADDR` for any of its P2PKH coins) with at least `minconf` confirmations (0: the
    /// mempool's too), non-coinbase, unlocked and not YED-reserved, covering `amount + fee`;
    /// the change to `from` (a new change key for `ANY_TADDR`). The coins are locked and the
    /// state saved before this returns.
    pub async fn yugen_deposit_plan(
        &mut self,
        node: &dyn Node,
        from: &str,
        to: Option<&str>,
        amount: i64,
        minconf: i64,
    ) -> Result<DepositPlan, RpcError> {
        self.ensure_unlocked()?;
        if amount <= 0 || amount > crate::build::MAX_MONEY - YUGEN_LEAF_FEE_ZAT {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "Invalid parameter, amount must be positive",
            ));
        }
        let wrong = || {
            RpcError::new(
                code::INVALID_ADDRESS_OR_KEY,
                "A Yugen send spends from a P2PKH, post-quantum or Sapling address",
            )
        };
        // beta7 CL-18 step 4: a bundled deposit spends P2PKH and Falcon or SLH-DSA coins only
        if yew_core::keys::parse_pq_multisig_address(self.network, from).is_ok() {
            return Err(RpcError::new(
                code::INVALID_ADDRESS_OR_KEY,
                "A Yugen deposit does not spend a multisig coin: its co-signers sign a partial transaction (pqmultisig_*); send the coins to a single-key address first",
            ));
        }
        let bonsai = |id: &yew_core::pq::PqKeyId| id.scheme == yew_core::pq::SCHEME_BONSAI;
        if yew_core::keys::parse_pq_yec_address(self.network, from).is_ok_and(|id| bonsai(&id)) {
            return Err(bonsai_refused());
        }
        let src = if from == "ANY_TADDR" {
            From::Any
        } else {
            let script = crate::rpc::parse_taddr_script(self.network, from).ok_or_else(wrong)?;
            if yew_core::pq::pq_coin_of(&script).is_some_and(|id| bonsai(&id)) {
                return Err(bonsai_refused());
            }
            if let Some(id) = yew_core::pq::pqpkh_of(&script) {
                self.ensure_pq_spendable(&id)?;
            } else if yew_core::script::p2pkh_hash(&script).is_none() {
                return Err(wrong());
            }
            if self.key_of_script(&script).is_none() {
                return Err(RpcError::new(
                    code::INVALID_ADDRESS_OR_KEY,
                    "From address does not belong to this node, spending key not found.",
                ));
            }
            From::Script(script)
        };
        let need = amount + YUGEN_LEAF_FEE_ZAT;
        let spent = self.mempool_spent();
        let reserved = self.yed_reserved(node).await?;
        let mut coins: Vec<PlanCoin> = Vec::new();
        let mut coinbase: i64 = 0;
        for (c, d) in self.available_coins(None) {
            let k = (c.txid.clone(), c.vout);
            if spent.contains(&k) || reserved.contains(&k) {
                continue;
            }
            if d < minconf.max(1) && !(d == 0 && minconf == 0) {
                continue;
            }
            let ok = match &src {
                From::Any => matches!(c.owner, Owner::T(..)),
                From::Script(s) => &c.script == s,
            };
            if !ok {
                continue;
            }
            if c.coinbase {
                // not a deposit input; counted for the refusal's wording
                coinbase += c.value;
                continue;
            }
            let Some(key) = self.key_of_script(&c.script) else {
                continue;
            };
            coins.push(PlanCoin {
                outpoint: OutPoint {
                    txid: yew_core::tx::txid_from_hex(&c.txid)
                        .map_err(|e| RpcError::new(code::MISC_ERROR, e))?,
                    n: c.vout,
                },
                value: c.value,
                script: c.script.clone(),
                key,
            });
        }
        coins.sort_by(|a, b| b.value.cmp(&a.value));
        // the change script decides the dust threshold; for ANY_TADDR a P2PKH change key, made
        // only when there is change
        let template = match &src {
            From::Script(s) => s.clone(),
            From::Any => yew_core::script::p2pkh_script(&[0u8; 20]),
        };
        let dust = crate::send::dust_threshold(&template);
        let values: Vec<i64> = coins.iter().map(|c| c.value).collect();
        let money = crate::build::money;
        let (n, sum) = match select(&values, need, dust) {
            Ok(x) => x,
            Err(SelectError::Insufficient { have }) => {
                return Err(RpcError::new(
                    code::WALLET_INSUFFICIENT_FUNDS,
                    insufficient_message(have, need, coinbase),
                ))
            }
            Err(SelectError::DustChange { change }) => {
                return Err(RpcError::new(
                    code::WALLET_INSUFFICIENT_FUNDS,
                    format!(
                        "The change {} would be dust: a Yugen deposit's inputs are exactly its change and the deposit (amount + the Yugen transfer fee {}); send an amount that leaves no change or more",
                        money(change),
                        money(YUGEN_LEAF_FEE_ZAT)
                    ),
                ))
            }
        };
        coins.truncate(n);
        let change = match sum - need {
            0 => None,
            c => Some((
                c,
                match &src {
                    From::Script(s) => s.clone(),
                    From::Any => self.new_change()?,
                },
            )),
        };
        // review M-2: the locks are written with the deposit's scope, so a process stopped or a
        // call dropped while the engine proves releases them at the next open
        // ([`Wallet::end_stale_deposit_scope`])
        for c in &coins {
            self.lock_coin(&c.outpoint);
            self.st.deposit_scope.insert(op_str(&c.outpoint));
        }
        self.persist_state()?;
        Ok(DepositPlan {
            amount,
            recipient: to.map(str::to_string),
            inputs: coins,
            change,
            no_leaf: false,
        })
    }

    /// Releases a plan's coins (a failed build).
    pub fn yugen_deposit_release(&mut self, plan: &DepositPlan) {
        for c in &plan.inputs {
            self.unlock_coin(&c.outpoint);
            self.st.deposit_scope.remove(&op_str(&c.outpoint));
        }
        if let Err(e) = self.persist_state() {
            eprintln!("yewd: releasing a Yugen deposit's coins: {}", e.message);
        }
    }

    /// The deposit scope a process stopped in (or a call dropped during proving) left: its coins
    /// are released at the next open, as a vault call's fund scope (review M-2), unless a
    /// submission of unknown status holds them.
    pub(crate) fn end_stale_deposit_scope(&mut self) {
        let scope = std::mem::take(&mut self.st.deposit_scope);
        if scope.is_empty() {
            return;
        }
        let keep: std::collections::BTreeSet<String> = self
            .st
            .unknown
            .as_ref()
            .map(|u| u.inputs.iter().cloned().collect())
            .unwrap_or_default();
        for op in scope {
            if !keep.contains(&op) {
                self.st.locks.remove(&op);
            }
        }
        if let Err(e) = self.persist_state() {
            eprintln!(
                "yewd: releasing a stopped Yugen deposit's coins: {}",
                e.message
            );
        }
    }

    /// Step 3: the engine's deposit over `plan` (unsigned) checked against the plan, signed by
    /// the signer under its branch and submitted. The plan's coins are released whatever
    /// the outcome (a submission of unknown status keeps them locked itself). Returns the txid.
    pub async fn yugen_deposit_commit(
        &mut self,
        node: &dyn Node,
        plan: &DepositPlan,
        built: &EngineDeposit,
    ) -> Result<DepositSubmitted, RpcError> {
        let branch = built.branch;
        // ycashd: the next block's rules must be the ones the deposit was built and is signed for
        let r = match crate::build::next_block(node).await {
            Ok(next) if next.branch != branch => Err(RpcError::new(
                code::WALLET_ERROR,
                "The next block's rules changed while this transaction was built; send it again",
            )),
            Ok(next) => self.sign_deposit(plan, built, next.height.saturating_sub(1)),
            Err(e) => Err(e),
        };
        self.yugen_deposit_release(plan);
        let (signed, bundle_tx) = r?;
        // decision record yugen-bundler-first: a bundler first (route "deposit", the inputs
        // signed over dep_sighash); a verdict is final; none reachable: the leaf as before
        if let (Some((list, _)), Some(btx), Some(nf1)) = (bundlers(), bundle_tx, built.nf1.clone())
        {
            let (tx, txid) = hex::decode(&signed)
                .ok()
                .and_then(|b| Transaction::parse(&b).ok())
                .ok_or_else(|| {
                    RpcError::new(code::INTERNAL_ERROR, "submit: unparseable transaction")
                })?;
            let inputs: Vec<String> = tx.vin.iter().map(|i| op_str(&i.prevout)).collect();
            for i in &inputs {
                self.st.locks.insert(i.clone());
            }
            let leaf_txid = yew_core::tx::txid_hex(&txid);
            // review Y3: the record is written before the bundler sees the deposit, so a
            // restart in between follows it (resubmitted) instead of forgetting it
            self.st.bundled_deposits.push(crate::state::BundledDeposit {
                leaf_tx: signed.clone(),
                nf1: nf1.clone(),
                bundler: String::new(),
                since: self.st.tip.as_ref().map_or(0, |t| t.height),
                expiry_height: tx.expiry_height,
                inputs: inputs.clone(),
                leaf_txid: leaf_txid.clone(),
                state: "bundler".into(),
                bundle_txid: None,
                height: None,
                bundle_tx: Some(btx.clone()),
                no_leaf: plan.no_leaf,
                resubmitted: 0,
                fallback_error: None,
            });
            self.persist_state()?;
            let list = list.clone();
            let out = blocking(move || {
                yewd_bundler_client::submit_first_waiting(
                    &list,
                    "deposit",
                    &btx,
                    yewd_bundler_client::CAPACITY_ATTEMPTS,
                    yewd_bundler_client::CAPACITY_RETRY,
                )
            })
            .await
            .unwrap_or_else(|| {
                yewd_bundler_client::Outcome::Unavailable("the bundler call stopped".into())
            });
            let k = self
                .st
                .bundled_deposits
                .iter()
                .rposition(|d| d.nf1 == nf1 && d.state == "bundler")
                .ok_or_else(|| RpcError::new(code::INTERNAL_ERROR, "deposit record lost"))?;
            // a refusal stated by the bundler: not taken anywhere, the record ends
            let refused = |w: &mut Self, msg: String| -> Result<DepositSubmitted, RpcError> {
                let d = w.st.bundled_deposits.remove(k);
                for i in &d.inputs {
                    w.st.locks.remove(i);
                }
                w.persist_state()?;
                Err(RpcError::new(code::WALLET_ERROR, msg))
            };
            match out {
                yewd_bundler_client::Outcome::Accepted { url, .. } => {
                    self.st.bundled_deposits[k].bundler = url.clone();
                    self.persist_state()?;
                    eprintln!("yewd: Yugen deposit accepted by the bundler {url}; its coins stay locked until it is mined");
                    // the deposit's txid is the bundle's, known once mined; the leaf's is
                    // only the fallback's
                    return Ok(DepositSubmitted {
                        txid: None,
                        route: "deposit",
                        bundler: Some(url),
                        fallback_leaf_txid: Some(leaf_txid),
                    });
                }
                yewd_bundler_client::Outcome::Verdict { url, reason } => {
                    return refused(self, format!("SendTransaction: Transaction commit failed:: the bundler {url} refused the deposit: {reason}"));
                }
                yewd_bundler_client::Outcome::Capacity { url } => {
                    // ruling 2: temporary; no leaf (the node refuses it for the same reason)
                    return refused(self, format!("SendTransaction: Transaction commit failed:: the bundler {url} refused the deposit for capacity (the Yugen pool's value cap or note tree; temporary): not sent, try again later"));
                }
                yewd_bundler_client::Outcome::Unavailable(m) if plan.no_leaf => {
                    // review Y1: a lost reply may have reached a bundler; the record stays
                    // followed (resubmitted at each sync) until it is mined or certainly dead
                    let _ = self.persist_state();
                    return Err(RpcError::new(
                        code::WALLET_ERROR,
                        format!("SendTransaction: Transaction commit failed:: no bundler confirmed taking the deposit ({m}); a hop-funded deposit is not broadcast as a leaf: it is submitted to the bundlers again at each sync until it is mined or past its expiry, and its coin stays locked until then"),
                    ));
                }
                yewd_bundler_client::Outcome::Unavailable(m) => {
                    eprintln!("yewd: no bundler took the Yugen deposit ({m}); broadcasting its leaf (route leaf-fallback)");
                    // review Y2: recorded as leaf-fallback only once the node took the leaf
                    match self
                        .submit(node, &signed, serde_json::json!([signed.clone(), true]), |code, message| {
                            RpcError::new(code::WALLET_ERROR, format!("SendTransaction: Transaction commit failed:: {message} ({code})"))
                        })
                        .await
                    {
                        Ok(txid) => {
                            self.st.bundled_deposits[k].state = "leaf-fallback".into();
                            self.persist_state()?;
                            return Ok(DepositSubmitted {
                                txid: Some(txid),
                                route: "leaf-fallback",
                                bundler: None,
                                fallback_leaf_txid: None,
                            });
                        }
                        Err(e) => {
                            self.st.bundled_deposits[k].fallback_error = Some(e.message.clone());
                            let _ = self.persist_state();
                            return Err(RpcError::new(
                                e.code,
                                format!("{}; the deposit is followed: its leaf is broadcast again at the next sync while it can be mined, and its coins stay locked until it is mined or past its expiry", e.message),
                            ));
                        }
                    }
                }
            }
        }
        let txid = self
            .submit(
                node,
                &signed,
                // allowhighfees: the transfer fee is fixed by the spec, not the relay's fee rate
                serde_json::json!([signed.clone(), true]),
                |code, message| {
                    RpcError::new(
                        code::WALLET_ERROR,
                        format!("SendTransaction: Transaction commit failed:: {message} ({code})"),
                    )
                },
            )
            .await?;
        Ok(DepositSubmitted {
            txid: Some(txid),
            route: "leaf",
            bundler: None,
            fallback_leaf_txid: None,
        })
    }

    /// True when the deposit's first nullifier is on the node's chain (`gettransferstatus <nf1>`
    /// answers `mined`): the deposit, in a bundle or as its leaf, is mined (review Y1: a
    /// bundler's `mined` is advisory, the chain decides; the follow-up review: the nullifier
    /// names this deposit, where "all inputs spent" would also match another spend of them).
    /// A node without `gettransferstatus` (-32601) is asked the older way: every input spent on
    /// chain (`gettxout` without the mempool answers none).
    async fn deposit_on_chain(node: &dyn Node, d: &crate::state::BundledDeposit) -> bool {
        match crate::node::call(node, "gettransferstatus", serde_json::json!([d.nf1])).await {
            Ok(v) => return v["state"].as_str() == Some("mined"),
            Err(crate::node::NodeError::Rpc { code: -32601, .. }) => {}
            Err(_) => return false,
        }
        if d.inputs.is_empty() {
            return false;
        }
        for i in &d.inputs {
            let Some((txid, n)) = i.rsplit_once(':') else {
                return false;
            };
            let Ok(n) = n.parse::<u32>() else {
                return false;
            };
            match crate::node::call(node, "gettxout", serde_json::json!([txid, n, false])).await {
                Ok(Value::Null) => {}
                _ => return false,
            }
        }
        true
    }

    /// Follows the deposits a bundler accepted (decision record yugen-bundler-first, rule 5),
    /// at each sync. The chain decides (review Y1): once its inputs are spent on chain the
    /// record ends and the coins are released; a bundler's `mined` is only a hint. Dropped,
    /// unknown to the bundler (submitted to the bundlers again first, review Y3), or not mined
    /// within the wait, its leaf goes to the node while its expiry allows (again at the next
    /// sync when the node did not take it, review Y2); nothing is failed, nor its coins
    /// released, before its expiry and the reorganisation margin.
    pub(crate) async fn follow_bundled_deposits(&mut self, node: &dyn Node) {
        if self.st.bundled_deposits.is_empty() {
            return;
        }
        let tip = self.st.tip.as_ref().map_or(0, |t| t.height);
        let wait = BUNDLERS
            .get()
            .map_or(yewd_bundler_client::DEFAULT_WAIT_BLOCKS, |b| b.1);
        let mut keep = Vec::new();
        let mut done = Vec::new();
        let release = |w: &mut Self, d: &crate::state::BundledDeposit| {
            for i in &d.inputs {
                w.st.locks.remove(i);
            }
        };
        for mut d in std::mem::take(&mut self.st.bundled_deposits) {
            if d.state != "bundler" && d.state != "leaf-fallback" {
                done.push(d);
                continue;
            }
            if Self::deposit_on_chain(node, &d).await {
                release(self, &d);
                if d.state == "bundler" {
                    // the bundle's txid and height: the bundler's `mined` reply, now confirmed
                    let b = BUNDLERS
                        .get()
                        .and_then(|l| l.0.iter().find(|b| b.url == d.bundler).cloned());
                    let nf1 = d.nf1.clone();
                    if let Some(b) = b {
                        if let Some(Ok(yewd_bundler_client::Status::Mined { height, txid })) =
                            blocking(move || b.status(&nf1)).await
                        {
                            d.bundle_txid = txid.or(d.bundle_txid.take());
                            d.height = height.or(d.height);
                        }
                    }
                    d.state = "mined".into();
                }
                done.push(d);
                continue;
            }
            if tip >= d.expiry_height.saturating_add(UNKNOWN_MARGIN) {
                eprintln!("yewd: Yugen deposit {} at {}: not on chain past its expiry: failed, its coins are released", d.nf1, d.bundler);
                release(self, &d);
                d.state = "failed".into();
                done.push(d);
                continue;
            }
            if d.state == "leaf-fallback" {
                // the node took the leaf: followed on chain until mined or past its expiry
                keep.push(d);
                continue;
            }
            let b = BUNDLERS
                .get()
                .and_then(|l| l.0.iter().find(|b| b.url == d.bundler).cloned())
                .or_else(|| yewd_bundler_client::Bundler::parse(&d.bundler).ok());
            let nf1 = d.nf1.clone();
            let status = match b {
                Some(b) => blocking(move || b.status(&nf1))
                    .await
                    .unwrap_or(Err("stopped".into())),
                // the record was written before the bundler answered (a restart): unknown
                None => Ok(yewd_bundler_client::Status::Unknown),
            };
            use yewd_bundler_client::Status;
            let timed_out = tip >= d.since.saturating_add(wait);
            let mut why = match &status {
                Ok(Status::Mined { height, txid }) => {
                    // advisory (review Y1): kept as the bundle's txid once the chain confirms
                    d.bundle_txid = txid.clone();
                    d.height = *height;
                    timed_out.then(|| format!("the bundler says mined, but its inputs are not spent on chain {wait} blocks after the acceptance"))
                }
                Ok(Status::Dropped(r)) => Some(format!("the bundler dropped it ({r})")),
                Ok(Status::Unknown) => Some("the bundler no longer knows it".into()),
                _ if timed_out => Some(format!("not mined within {wait} blocks")),
                _ => None,
            };
            // review Y3: unknown (a bundler restarted, or the record predates its answer):
            // submitted to the bundlers again before any leaf
            if matches!(status, Ok(Status::Unknown))
                && d.resubmitted < RESUBMITS
                && tip.saturating_add(4) <= d.expiry_height
            {
                if let (Some((list, _)), Some(btx)) = (bundlers(), d.bundle_tx.clone()) {
                    let list = list.clone();
                    let out =
                        blocking(move || yewd_bundler_client::submit_first(&list, "deposit", &btx))
                            .await
                            .unwrap_or_else(|| {
                                yewd_bundler_client::Outcome::Unavailable("stopped".into())
                            });
                    d.resubmitted += 1;
                    match out {
                        yewd_bundler_client::Outcome::Accepted { url, .. } => {
                            eprintln!(
                                "yewd: Yugen deposit {} resubmitted to the bundler {url}",
                                d.nf1
                            );
                            d.bundler = url;
                            d.since = tip;
                            keep.push(d);
                            continue;
                        }
                        yewd_bundler_client::Outcome::Verdict { reason, .. } => {
                            why = Some(format!("the bundler refused it again ({reason})"));
                        }
                        _ => {}
                    }
                }
            }
            let Some(why) = why else {
                keep.push(d);
                continue;
            };
            if d.no_leaf || tip.saturating_add(4) > d.expiry_height {
                // no leaf (ruling 1, or too late for one, rule 8): followed on chain until its
                // expiry and the margin
                keep.push(d);
                continue;
            }
            eprintln!(
                "yewd: Yugen deposit {} at {}: {why}; broadcasting its leaf (route leaf-fallback)",
                d.nf1, d.bundler
            );
            match crate::node::call(
                node,
                "sendrawtransaction",
                serde_json::json!([d.leaf_tx, true]),
            )
            .await
            {
                Ok(_) => {
                    d.state = "leaf-fallback".into();
                    d.fallback_error = None;
                }
                Err(e) => {
                    // review Y2: not a fallback; tried again at the next sync
                    eprintln!("yewd: the Yugen deposit's leaf fallback was not taken: {e:?}; trying again at the next sync");
                    d.fallback_error = Some(format!("{e:?}"));
                }
            }
            keep.push(d);
        }
        let skip = done.len().saturating_sub(KEPT_OUTCOMES);
        keep.extend(done.into_iter().skip(skip));
        self.st.bundled_deposits = keep;
        let _ = self.persist_state();
    }

    /// A bundled deposit by its first nullifier (`yugen_depositstatus`): `txid` is the
    /// deposit's own, the bundle's once mined (the leaf's after the fallback, `null` while the
    /// bundler holds it); `fallback_leaf_txid` the leaf's. `None`: not a bundled deposit here.
    pub fn yugen_deposit_status(&self, nf1: &str) -> Option<Value> {
        let d = self
            .st
            .bundled_deposits
            .iter()
            .rev()
            .find(|d| d.nf1.eq_ignore_ascii_case(nf1))?;
        let txid = match d.state.as_str() {
            "mined" => d.bundle_txid.clone(),
            "leaf-fallback" => Some(d.leaf_txid.clone()),
            _ => None,
        };
        Some(
            serde_json::json!({"nf1": d.nf1, "state": d.state, "txid": txid,
            "height": d.height, "bundler": d.bundler, "submit_route": if d.state == "leaf-fallback" { "leaf-fallback" } else { "deposit" },
            "fallback_leaf_txid": d.leaf_txid}),
        )
    }

    /// `tip`: the node's tip, which bounds the deposit's anchor (fifth review round, B).
    fn sign_deposit(
        &self,
        plan: &DepositPlan,
        built: &EngineDeposit,
        tip: u32,
    ) -> Result<(String, Option<String>), RpcError> {
        let (tx_hex, branch) = (built.tx.as_str(), built.branch);
        let bad = |m: &str| RpcError::new(code::WALLET_ERROR, format!("Yugen: {m}"));
        let raw = hex::decode(tx_hex).map_err(|_| bad("the engine's deposit is not hex"))?;
        let (tx, _) =
            Transaction::parse(&raw).map_err(|e| bad(&format!("the engine's deposit: {e}")))?;
        let same_in = tx.vin.len() == plan.inputs.len()
            && tx
                .vin
                .iter()
                .zip(&plan.inputs)
                .all(|(i, c)| i.prevout == c.outpoint);
        let want_out: Vec<(i64, Vec<u8>)> = plan.change.iter().cloned().collect();
        let got_out: Vec<(i64, Vec<u8>)> = tx
            .vout
            .iter()
            .map(|o| (o.value, o.script_pubkey.clone()))
            .collect();
        // fifth review round, B: the anchor (the expiry height less the window) is a current
        // anchor of the node's chain, so the signer's counter record is never asked to keep an
        // epoch ahead of the chain (or one far behind it)
        let anchor = tx
            .expiry_height
            .checked_sub(yewd_proto::YUGEN_ANCHOR_WINDOW);
        if !anchor.is_some_and(|a| yewd_proto::yugen_anchor_current(a, tip)) {
            return Err(bad(&format!(
                "the engine's deposit expires at {}: not an anchor of this node's chain (tip {tip})",
                tx.expiry_height
            )));
        }
        if !tx.shielded.yugen || !same_in || got_out != want_out {
            return Err(bad(
                "the engine's deposit does not spend and pay what was planned",
            ));
        }
        let inputs: Vec<SignInput> = plan
            .inputs
            .iter()
            .map(|c| SignInput {
                prevout: Prevout {
                    outpoint: op_str(&c.outpoint),
                    script: hex::encode(&c.script),
                    amount_zat: c.value,
                },
                key: c.key,
                carrier_bundle: None,
            })
            .collect();
        let mut own_outputs = Vec::new();
        for (n, o) in tx.vout.iter().enumerate() {
            let key = self
                .key_of_script(&o.script_pubkey)
                .ok_or_else(|| bad("the change is not the wallet's"))?;
            own_outputs.push(OwnOutput {
                n: n as u32,
                key,
                bond_locktime: None,
            });
        }
        let prevouts: Vec<Prevout> = inputs.iter().map(|i| i.prevout.clone()).collect();
        let signed = (0..tx.vin.len() as u32).collect();
        let own = (0..tx.vout.len() as u32).collect();
        let preview = yewd_proto::preview::yugen_deposit(
            yewd_proto::preview::compute(self.network, &tx, &prevouts, &signed, &own),
            plan.amount,
        );
        let req = YugenDepositRequest {
            tx: tx_hex.to_string(),
            branch_id: branch,
            inputs,
            own_outputs,
            amount_zat: plan.amount,
            fee_zat: YUGEN_LEAF_FEE_ZAT,
            outflow_cap_zat: plan.amount + YUGEN_LEAF_FEE_ZAT,
            preview,
            recipient: plan.recipient.clone(),
            recipient_full: built.recipient_full.clone(),
            outputs: built.outputs.clone(),
            // signed for a bundle too when a bundler is configured
            bundle: bundlers().and(built.bundle.clone()),
        };
        match self.signer.request(Request::SignYugenDeposit(req)) {
            Ok(Response::Signed(s)) => Ok((s.tx, s.bundle_tx)),
            other => Err(signer_error(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coinbase_source_is_told_why() {
        let need = 100_000_000 + YUGEN_LEAF_FEE_ZAT;
        let m = insufficient_message(0, need, 625_000_000);
        assert!(
            m.starts_with(
                "Coinbase outputs can't be deposited into Yugen; shield or spend them first"
            ),
            "{m}"
        );
        let m = insufficient_message(0, need, 1_000);
        assert!(
            m.starts_with("Insufficient funds: have 0.00,") && m.contains("coinbase outputs"),
            "{m}"
        );
        let m = insufficient_message(5, need, 0);
        assert!(
            m.starts_with("Insufficient funds: have ") && !m.contains("coinbase"),
            "{m}"
        );
    }

    #[test]
    fn selection_follows_spec_220() {
        // exact: no change
        assert_eq!(select(&[300, 100], 300, 54), Ok((1, 300)));
        // change at or above the dust threshold: an output
        assert_eq!(select(&[400, 100], 300, 54), Ok((1, 400)));
        assert_eq!(select(&[354], 300, 54), Ok((1, 354)));
        // dust change takes the next coin (ycashd never leaves it to the fee any more)
        assert_eq!(select(&[310, 100], 300, 54), Ok((2, 410)));
        // and is refused when no coin is left
        assert_eq!(
            select(&[310], 300, 54),
            Err(SelectError::DustChange { change: 10 })
        );
        assert_eq!(
            select(&[310, 30], 300, 54),
            Err(SelectError::DustChange { change: 40 })
        );
        assert_eq!(
            select(&[100, 50], 300, 54),
            Err(SelectError::Insufficient { have: 150 })
        );
        assert_eq!(
            select(&[], 1, 54),
            Err(SelectError::Insufficient { have: 0 })
        );
    }

    #[test]
    fn engine_args_are_integers_and_display_txids() {
        let mut txid = [0u8; 32];
        txid[0] = 0xab;
        let p = DepositPlan {
            amount: 1000,
            recipient: None,
            inputs: vec![PlanCoin {
                outpoint: OutPoint { txid, n: 2 },
                value: 300_000,
                script: vec![0x51],
                key: KeyRef::Bip32 { chain: 0, index: 1 },
            }],
            change: Some((43_400, vec![0x52])),
            no_leaf: false,
        };
        let (vin, vout) = p.engine_args();
        assert_eq!(vin[0]["valueZat"], 300_000);
        assert!(vin[0]["txid"].as_str().unwrap().ends_with("ab"));
        assert_eq!(vin[0]["n"], 2);
        assert_eq!(vout[0]["valueZat"], 43_400);
        assert_eq!(vout[0]["script"], "52");
    }
}
