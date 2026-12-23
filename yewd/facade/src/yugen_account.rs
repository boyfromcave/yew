// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The ycashd wallet's Yugen account shapes (kogany Yugen M5 Y12, decision M5-Q9; ycash6
//! `doc/yugen-node.md` "The wallet's Yugen account", N-A1 – N-A4): the stock wallet RPCs answer
//! for the Yugen account exactly as ycashd's wallet does, from the same engine (`yewd-yugen`) and
//! its state file, so a client sees one wallet whichever node pair it talks to.
//!
//! - `z_getnewaddress "yugen" ({"onetime": true})`; `z_listaddresses` lists the account's
//!   addresses (`<netdir>/yugen/yewd-addresses.txt`, ycashd's `ycashd-addresses.txt`).
//! - `z_getbalance <yq address> (minconf inZat)`; `z_gettotalbalance` adds `yugen` (in `total`),
//!   `yugen_pending`, `yugen_outgoing_pending` and `yugen_error`.
//! - `z_listunspent` adds `"pool": "yugen"` rows (a filter of Yugen addresses lists only them, a
//!   mixed filter is refused); `z_listreceivedbyaddress <yq address>` lists every note.
//! - `listtransactions` merges the account's `receive`/`send` rows by confirmations before the
//!   paging; `gettransaction` adds a `yugen` object, and answers a Yugen-only txid.
//! - `z_sendmany <yq address> [{one recipient}]`: one operation id, to a Yugen, transparent or
//!   Sapling address (N-A3); `z_sendmany <taddr|zaddr|ANY_TADDR> [{yq recipient}]` (Y-9b, YW-1)
//!   as ONE deposit transaction over the source's coins, signed by the signer (a Sapling source
//!   first hops to a fresh transparent key of the wallet, as ycashd); the operations are listed
//!   with the wallet's by
//!   `z_getoperationstatus`, `z_getoperationresult` and `z_listoperationids`.
//!
//! The rows are computed from the engine's `wallet.json` after a `syncstatus` (chain scan) by
//! ycashd's rules (`src/wallet/yugenaccount.cpp` `NoteRows`, `GetBalances`, `TxRows`,
//! `TxDetail`): the pure functions below, tested on a fixture state.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::value::RawValue;
use serde_json::{json, Value};
use yewd_wallet::json::J;

use crate::backend::Backend;

/// BASE_FEE + LEAF_PROOF_FEE (spec 0.5.2 §2, §16.1): ycashd `YUGEN_LEAF_TRANSFER_FEE`.
pub const LEAF_FEE: i64 = 100_000 + 155_600;

/// An earlier yewd's list of the account's addresses, in the engine's directory (which the
/// engine can write): read once, at the first unlocked call, its entries confirmed by the
/// signer before they join the façade's list (sixth review round, 5), never read again.
pub(crate) const OLD_ADDR_FILE: &str = "yewd-addresses.txt";

type RpcResult<T> = Result<T, (i64, String)>;

static NODE: OnceLock<Arc<Backend>> = OnceLock::new();

/// Records the backend (called once at start).
pub fn set_node(b: Arc<Backend>) {
    let _ = NODE.set(b);
}

/// ycashd `LooksLikeYugenAddress`: the decision Y-14 prefix only.
pub fn looks_like_yugen(s: &str) -> bool {
    s.len() > 3 && s.starts_with("yq")
}

/// The methods this module answers or augments.
pub fn handles(method: &str) -> bool {
    matches!(
        method,
        "z_getnewaddress"
            | "z_listaddresses"
            | "z_getbalance"
            | "z_gettotalbalance"
            | "z_listunspent"
            | "z_listreceivedbyaddress"
            | "listtransactions"
            | "gettransaction"
            | "z_sendmany"
            | "z_getoperationstatus"
            | "z_getoperationresult"
            | "z_listoperationids"
    )
}

// ---------------------------------------------------------------------------------------------
// The rows (pure: the engine's state, the tip, the default address)

fn is_change_kind(n: &Value) -> bool {
    n["d"].as_str().is_some_and(|d| d.starts_with("02"))
}

/// The memo's text (trailing zero bytes dropped), "" when absent.
fn memo_text(memo: &Value) -> String {
    let Some(h) = memo.as_str() else {
        return String::new();
    };
    let mut b = hex::decode(h).unwrap_or_default();
    while b.last() == Some(&0) {
        b.pop();
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn notes(st: &Value) -> &[Value] {
    st["notes"].as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn conf(tip: i64, height: i64) -> i64 {
    if height > 0 {
        tip - height + 1
    } else {
        0
    }
}

/// ycashd `NoteRows`: `z_listunspent` / `z_listreceivedbyaddress` rows, `"pool": "yugen"`.
pub fn note_rows(
    st: &Value,
    tip: i64,
    addr: &str,
    unspent_only: bool,
    minconf: i64,
    include_change: bool,
) -> Vec<J> {
    // spec §8.3: the wallet's anchor (tip - 3, down to the grid); a note at or below it is spendable
    let ha = if tip < 3 { -1 } else { (tip - 3) / 16 * 16 };
    let spent_in: std::collections::BTreeSet<&str> = notes(st)
        .iter()
        .filter_map(|n| n["spent_in"].as_str())
        .collect();
    let mut out = Vec::new();
    for n in notes(st) {
        let spent = n["spent_in"].is_string();
        let txid = n["txid"].as_str().unwrap_or("");
        let change = is_change_kind(n) && spent_in.contains(txid);
        let v = n["v"].as_i64().unwrap_or(0);
        let height = n["height"].as_i64().unwrap_or(0);
        let c = conf(tip, height);
        let pending = !n["pending"].is_null();
        if unspent_only && (spent || v == 0) {
            continue;
        }
        if !include_change && change {
            continue;
        }
        if c < minconf {
            continue;
        }
        let mut r = J::obj()
            .with("txid", txid)
            .with("pool", "yugen")
            .with("outindex", n["pos"].as_i64().unwrap_or(0))
            .with("confirmations", c)
            .with("blockheight", height)
            .with(
                "spendable",
                !spent && n["applied"] == json!(true) && !pending && height <= ha,
            )
            .with("address", addr)
            .with("amount", J::Amount(v))
            .with("amountZat", v)
            .with("memo", n["memo"].as_str().unwrap_or("f6"));
        let mt = memo_text(&n["memo"]);
        if !mt.is_empty() {
            r.push("memoStr", J::Str(mt));
        }
        r.push("change", J::Bool(change));
        if !unspent_only {
            r.push("spent", J::Bool(spent));
        }
        r.push("pending", J::Bool(pending));
        out.push(r);
    }
    out
}

/// Spendable, pending and outgoing, zats. `spendable` and `pending` are ycashd's `Balances`;
/// `outgoing` is wider: ycashd counts the queued ("waiting") payments to short addresses only,
/// yewd also the notes held by sends not yet mined, whole, so with the change they will return.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub spendable: i64,
    pub pending: i64,
    pub outgoing: i64,
}

/// ycashd `GetBalances`, except `outgoing` ([`Balances`]).
pub fn balances(st: &Value, tip: i64) -> Balances {
    let mut b = Balances::default();
    let ha = if tip < 3 { -1 } else { (tip - 3) / 16 * 16 };
    for n in notes(st) {
        let v = n["v"].as_i64().unwrap_or(0);
        if n["spent_in"].is_string() || v == 0 {
            continue;
        }
        let pending = !n["pending"].is_null();
        let height = n["height"].as_i64().unwrap_or(0);
        if n["applied"] == json!(true) && !pending && height <= ha {
            b.spendable += v;
        } else if !pending {
            b.pending += v;
        } else {
            // yewd only (not ycashd): a note held by a send not yet mined (at a bundler, or its
            // leaf in the mempool) is outgoing-pending: such a send never shows as 0 with
            // nothing pending
            b.outgoing += v;
        }
    }
    for p in st["pending_sends"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        if p["state"].as_str() == Some("waiting") {
            b.outgoing += p["amount"].as_i64().unwrap_or(0);
        }
    }
    b
}

/// A row with its confirmations and txid, for merging and lookups.
pub struct TxRow {
    pub txid: String,
    pub confirmations: i64,
    pub amount: i64,
    pub row: J,
}

/// ycashd `TxRows`: a `receive` row per received note, a `send` row per own spend (amount =
/// notes in - change - fee), `"pool": "yugen"`.
pub fn tx_rows(st: &Value, tip: i64, addr: &str) -> Vec<TxRow> {
    let mut spent_sum: std::collections::BTreeMap<String, i64> = Default::default();
    let mut change_sum: std::collections::BTreeMap<String, i64> = Default::default();
    let mut tx_height: std::collections::BTreeMap<String, i64> = Default::default();
    let mut order: Vec<String> = Vec::new();
    for n in notes(st) {
        tx_height.insert(
            n["txid"].as_str().unwrap_or("").to_string(),
            n["height"].as_i64().unwrap_or(0),
        );
        if let Some(t) = n["spent_in"].as_str() {
            if !spent_sum.contains_key(t) {
                order.push(t.to_string());
            }
            *spent_sum.entry(t.to_string()).or_default() += n["v"].as_i64().unwrap_or(0);
        }
    }
    let mut out = Vec::new();
    for n in notes(st) {
        let t = n["txid"].as_str().unwrap_or("").to_string();
        let v = n["v"].as_i64().unwrap_or(0);
        let h = n["height"].as_i64().unwrap_or(0);
        if spent_sum.contains_key(&t) && is_change_kind(n) {
            *change_sum.entry(t).or_default() += v;
            continue;
        }
        if v == 0 {
            continue;
        }
        let c = conf(tip, h);
        let mut r = J::obj()
            .with("pool", "yugen")
            .with("address", addr)
            .with("category", "receive")
            .with("amount", J::Amount(v))
            .with("amountZat", v)
            .with("txid", t.clone())
            .with("confirmations", c)
            .with("blockheight", h);
        let mt = memo_text(&n["memo"]);
        if !mt.is_empty() {
            r.push("memoStr", J::Str(mt));
        }
        out.push(TxRow {
            txid: t,
            confirmations: c,
            amount: v,
            row: r,
        });
    }
    for t in order {
        let sent = spent_sum[&t] - change_sum.get(&t).copied().unwrap_or(0) - LEAF_FEE;
        let h = tx_height.get(&t).copied().unwrap_or(0);
        let c = conf(tip, h);
        let r = J::obj()
            .with("pool", "yugen")
            .with("address", addr)
            .with("category", "send")
            .with("amount", J::Amount(-sent))
            .with("amountZat", -sent)
            .with("fee", J::Amount(-LEAF_FEE))
            .with("txid", t.clone())
            .with("confirmations", c)
            .with("blockheight", h);
        out.push(TxRow {
            txid: t,
            confirmations: c,
            amount: -sent,
            row: r,
        });
    }
    out
}

/// ycashd `TxDetail`: the `yugen` object of one txid, or `None`.
pub fn tx_detail(rows: Vec<TxRow>, txid: &str) -> Option<J> {
    let mut amount = 0;
    let mut c = 0;
    let mut d = Vec::new();
    for r in rows {
        if r.txid != txid {
            continue;
        }
        amount += r.amount;
        c = r.confirmations;
        d.push(r.row);
    }
    if d.is_empty() {
        return None;
    }
    Some(
        J::obj()
            .with("txid", txid)
            .with("pool", "yugen")
            .with("amount", J::Amount(amount))
            .with("amountZat", amount)
            .with("confirmations", c)
            .with("status", if c > 0 { "mined" } else { "waiting" })
            .with("details", J::Arr(d)),
    )
}

/// One `listtransactions` row of the wallet, kept as its text.
pub struct WalletRow {
    pub confirmations: Option<i64>,
    pub text: String,
}

/// ycashd `listtransactions`: `wallet` newest first, the Yugen rows merged in by confirmations
/// (fewest first, wallet rows first on a tie), then `from`/`count` paging, oldest first.
pub fn merge_list(wallet: Vec<WalletRow>, mut yugen: Vec<TxRow>, count: i64, from: i64) -> J {
    yugen.sort_by_key(|r| r.confirmations); // stable
    let mut merged: Vec<J> = Vec::new();
    let (mut i, mut j) = (0, 0);
    let mut yugen: Vec<Option<TxRow>> = yugen.into_iter().map(Some).collect();
    while i < wallet.len() || j < yugen.len() {
        let take_wallet = j >= yugen.len()
            || (i < wallet.len()
                && wallet[i]
                    .confirmations
                    .is_none_or(|c| c <= yugen[j].as_ref().map(|r| r.confirmations).unwrap_or(0)));
        if take_wallet {
            merged.push(J::Raw(wallet[i].text.clone()));
            i += 1;
        } else {
            merged.push(yugen[j].take().map(|r| r.row).unwrap_or(J::Null));
            j += 1;
        }
    }
    let n = merged.len() as i64;
    let from = from.clamp(0, n);
    let count = count.clamp(0, n - from);
    let mut page: Vec<J> = merged
        .into_iter()
        .skip(from as usize)
        .take(count as usize)
        .collect();
    page.reverse();
    J::Arr(page)
}

// ---------------------------------------------------------------------------------------------
// The account (the engine's state, the address file)

fn dir() -> Option<PathBuf> {
    crate::yugen::engine_dir()
}

/// The engine's summary of its state for the façade (`yewd-yugen` `store::SUMMARY_FILE`):
/// notes, queued payments, submitted transfers, without the note tree's leaves.
const SUMMARY_FILE: &str = "summary.json";
/// The largest summary the façade reads (a few hundred bytes per note).
const SUMMARY_MAX: u64 = 64 << 20;

fn store_file() -> Option<PathBuf> {
    dir().map(|d| d.join("wallet.json"))
}

/// The account's addresses (default first): the façade's own list, outside the engine's
/// directory, of addresses the signer confirmed (sixth review round, 5; [`crate::yugen::own_addresses`]).
///
/// A list that cannot be read is an error to every caller (eighth review round, 5), never
/// an account without addresses.
pub async fn addresses() -> RpcResult<Vec<String>> {
    crate::yugen::own_addresses().await
}

/// An address of this wallet's Yugen account: on the façade's list, which holds only
/// addresses the signer confirmed for the account's seed (sixth review round, 5). Nothing
/// the engine writes decides it, locked or unlocked.
///
/// `Err` when the list cannot be read (eighth review round, 5): the caller answers that
/// error, never "not this wallet's".
async fn is_own(a: &str) -> RpcResult<bool> {
    crate::yugen::is_own(a).await
}

/// The text of an address on an earlier yewd's list: one address of the Yugen text form, no
/// line break or other character the engine could slip in (fifth review round, J).
pub(crate) fn address_text_ok(a: &str) -> bool {
    !a.is_empty() && a.len() <= 8192 && a.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(crate) async fn node(method: &str, params: Value) -> RpcResult<Value> {
    node_as(method, params, None).await
}

/// The code the relay gives the engine when the façade has no answer of the node's own (sixth
/// review round, 2): no backend, the backend not answering, an answer that is not JSON. The
/// node never uses it, so the engine cannot take it for the node's refusal.
pub const NODE_LOST: i64 = -32098;

/// [`node`] for the engine's relayed calls: a failure that is not the node's own answer has
/// the code [`NODE_LOST`].
pub(crate) async fn node_relayed(method: &str, params: Value) -> RpcResult<Value> {
    node_as(method, params, Some(NODE_LOST)).await
}

async fn node_as(method: &str, params: Value, lost: Option<i64>) -> RpcResult<Value> {
    let b = NODE
        .get()
        .ok_or((lost.unwrap_or(-1), "no backend".to_string()))?;
    let body = json!({"jsonrpc": "1.0", "id": "yugen-account", "method": method, "params": params});
    let (_, out) = b
        .call("/", bytes::Bytes::from(body.to_string()))
        .await
        .map_err(|_| {
            (
                lost.unwrap_or(-28),
                "the backend node is not answering".to_string(),
            )
        })?;
    let v: Value = serde_json::from_slice(&out)
        .map_err(|_| (lost.unwrap_or(-1), format!("{method}: no JSON")))?;
    match &v["error"] {
        Value::Null => Ok(v["result"].clone()),
        e => Err((
            e["code"].as_i64().unwrap_or(-1),
            e["message"].as_str().unwrap_or("").to_string(),
        )),
    }
}

async fn tip() -> i64 {
    node("getblockcount", json!([]))
        .await
        .ok()
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

static HAS_HEIGHT: OnceLock<bool> = OnceLock::new();

/// ycashd `Configured`: the engine is set up and Yugen has a height on the backend's network.
async fn configured() -> bool {
    if dir().is_none() {
        return false;
    }
    if let Some(h) = HAS_HEIGHT.get() {
        return *h;
    }
    match node("yugen_getinfo", json!([])).await {
        Ok(i) => {
            let h = i["activation_height"].as_i64().is_some_and(|h| h >= 0);
            let _ = HAS_HEIGHT.set(h);
            h
        }
        // a backend without the Yugen RPCs (not the Yugen line): never Yugen; a transient
        // failure is asked again on the next call
        Err((-32601, _)) => {
            let _ = HAS_HEIGHT.set(false);
            false
        }
        Err(_) => false,
    }
}

/// ycashd `Exists`: configured and the engine's state file exists.
async fn exists() -> bool {
    configured().await && store_file().is_some_and(|p| p.is_file())
}

/// ycashd `State(scan)`: a chain scan (`syncstatus`) when the wallet is unlocked and no engine
/// call is running, then the state file as it stands.
async fn state(scan: bool) -> RpcResult<Value> {
    if scan && !crate::yugen::engine_busy() {
        match crate::yugen::engine("syncstatus", json!([])).await {
            // locked: the state as of the last unlocked call (it holds no secret)
            Err((-13, _)) | Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    let p = store_file().ok_or((-4, "Yugen account: no engine directory".to_string()))?;
    // fifth review round, H: the engine's summary (no note tree), else (an engine of before
    // it) the state file itself. Seventh, D: the summary is taken only when it carries the
    // stamp of the state file as it stands now (the engine writes a fresh one into both at
    // every save); an earlier engine's files, without a stamp, go by their times as before
    let summary = p.with_file_name(SUMMARY_FILE);
    let parse = |p: &std::path::Path, max: u64| -> RpcResult<Value> {
        let b = crate::yugen::read_regular(p, max)
            .map_err(|e| (-4, format!("Yugen account: {e}")))?
            .unwrap_or_default();
        let text = if b.is_empty() {
            "{}".into()
        } else {
            String::from_utf8_lossy(&b).into_owned()
        };
        serde_json::from_str(&text)
            .map_err(|e| (-4, format!("Yugen account: {}: {e}", p.display())))
    };
    let stamp = crate::yugen::wallet_head(&p)
        .ok()
        .flatten()
        .and_then(|h| h.stamp)
        .filter(|s| !s.is_empty());
    match stamp {
        Some(st) => match parse(&summary, SUMMARY_MAX) {
            Ok(v) if summary_stands_for(&v, &st) => Ok(v),
            _ => parse(&p, crate::yugen::ENGINE_FILE_MAX),
        },
        None if summary_current(&summary, &p) => parse(&summary, SUMMARY_MAX),
        None => parse(&p, crate::yugen::ENGINE_FILE_MAX),
    }
}

/// True when the summary `v` carries the stamp `stamp` of the state file (seventh round, D).
fn summary_stands_for(v: &Value, stamp: &str) -> bool {
    v["stamp"].as_str() == Some(stamp)
}

/// True when the engine's summary exists and is not older than its state file (or there is
/// no state file): the summary is then the one the engine wrote with that state.
fn summary_current(summary: &std::path::Path, state: &std::path::Path) -> bool {
    let mtime = |p: &std::path::Path| std::fs::symlink_metadata(p).and_then(|m| m.modified());
    match (mtime(summary), mtime(state)) {
        (Ok(s), Ok(w)) => s >= w,
        (Ok(_), Err(_)) => true,
        _ => false,
    }
}

async fn default_addr() -> RpcResult<String> {
    Ok(addresses().await?.into_iter().next().unwrap_or_default())
}

async fn get_balances() -> RpcResult<Balances> {
    let st = state(true).await?;
    Ok(balances(&st, tip().await))
}

// ---------------------------------------------------------------------------------------------
// The operations of z_sendmany through the account

#[derive(Clone, Debug)]
struct YOp {
    id: String,
    status: &'static str,
    creation_time: i64,
    error: Option<(i64, String)>,
    result: Option<Value>,
    secs: f64,
    params: Value,
    pending: Option<String>,
}

impl YOp {
    fn status_json(&self) -> J {
        let mut o = J::obj()
            .with("id", self.id.clone())
            .with(
                "status",
                if self.pending.is_some() && self.status == "executing" {
                    "pending"
                } else {
                    self.status
                },
            )
            .with("creation_time", self.creation_time);
        if let Some((c, m)) = &self.error {
            o.push(
                "error",
                J::obj().with("code", *c).with("message", m.clone()),
            );
        }
        if let Some(r) = &self.result {
            o.push("result", J::Raw(r.to_string()));
            o.push("execution_secs", J::Raw(format!("{:.6}", self.secs)));
        }
        if let (Some(p), "executing") = (&self.pending, self.status) {
            o.push("pending", J::Str(p.clone()));
        }
        o.push("method", J::Str("z_sendmany".into()));
        o.push("params", J::Raw(self.params.to_string()));
        o
    }

    fn finished(&self) -> bool {
        matches!(self.status, "success" | "failed" | "cancelled")
    }
}

static OPS: Mutex<Vec<YOp>> = Mutex::new(Vec::new());

fn with_op(id: &str, f: impl FnOnce(&mut YOp)) {
    let mut ops = OPS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(o) = ops.iter_mut().find(|o| o.id == id) {
        f(o);
    }
}

fn opid() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "opid-{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Queues `run(id)` as one operation and returns its id.
fn start_op<R, F>(params: Value, run: R) -> String
where
    R: FnOnce(String) -> F,
    F: std::future::Future<Output = RpcResult<Value>> + Send + 'static,
{
    let id = opid();
    let run = run(id.clone());
    OPS.lock().unwrap_or_else(|e| e.into_inner()).push(YOp {
        id: id.clone(),
        status: "executing",
        creation_time: yewd_wallet::now(),
        error: None,
        result: None,
        secs: 0.0,
        params,
        pending: None,
    });
    let id2 = id.clone();
    tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        let r = run.await;
        let secs = t0.elapsed().as_secs_f64();
        with_op(&id2, |o| {
            o.secs = secs;
            o.pending = None;
            match r {
                Ok(v) => {
                    o.status = "success";
                    o.result = Some(v);
                }
                Err(e) => {
                    o.status = "failed";
                    o.error = Some(e);
                }
            }
        });
    });
    id
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Yugen,
    Transparent,
    Sapling,
}

/// ycashd `IsUtf8` + no NUL: the engine's memo form.
fn memo_from_hex(memo_hex: &str) -> RpcResult<String> {
    if memo_hex.len() > 1024
        || !memo_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !memo_hex.len().is_multiple_of(2)
    {
        return Err((
            -8,
            "Invalid parameter, memo must be hex, at most 512 bytes".into(),
        ));
    }
    let mut b = hex::decode(memo_hex).unwrap_or_default();
    while b.last() == Some(&0) {
        b.pop();
    }
    match String::from_utf8(b) {
        Ok(s) if !s.contains('\0') => Ok(s),
        _ => Err((
            -8,
            "Invalid parameter, a Yugen memo from the account is UTF-8 text (no NUL bytes)".into(),
        )),
    }
}

fn fee_refusal(p: &[Value], what: &str) -> RpcResult<()> {
    match p.get(3) {
        None | Some(Value::Null) => Ok(()),
        Some(f) => {
            let z = crate::yugen::zats_of(f).ok_or((-3, "Invalid amount".to_string()))?;
            if z as i64 != LEAF_FEE {
                return Err((
                    -8,
                    format!(
                        "A send {what} pays the fixed transfer fee {}",
                        yewd_wallet::rpc::format_money(LEAF_FEE)
                    ),
                ));
            }
            Ok(())
        }
    }
}

/// Sapling withdraw-only (ycashd `z_sendmany` from the Yugen account, `yewd_wallet::withdraw_only`):
/// a payment to a Sapling address is a withdrawal to a transparent hop and a deposit into Sapling,
/// refused by name (before anything is withdrawn) where the node's next block is at or above its
/// `getblockchaininfo.saplingWithdrawOnly.height`. Read from the node at each call.
pub(crate) async fn refuse_to_sapling_if_withdraw_only(amount_zat: u64) -> RpcResult<()> {
    let i = node("getblockchaininfo", json!([])).await?;
    let next = i["blocks"].as_u64().unwrap_or(0).saturating_add(1);
    let next = u32::try_from(next).unwrap_or(u32::MAX);
    let w = yewd_wallet::withdraw_only::height_of(&i);
    match w.filter(|_| yewd_wallet::withdraw_only::active(w, next)) {
        Some(w) => Err((
            -8,
            yewd_wallet::withdraw_only::message(w, i64::try_from(amount_zat).unwrap_or(i64::MAX)),
        )),
        None => Ok(()),
    }
}

async fn yugen_active_next() -> RpcResult<()> {
    let i = node("yugen_getinfo", json!([])).await?;
    if i["active"] != json!(true) {
        return Err((-8, "Yugen is not active for the next block".into()));
    }
    Ok(())
}

/// `z_validateaddress` as yewd answers it.
async fn validate(a: &str) -> Value {
    let Some(w) = crate::yugen::wallet_service() else {
        return Value::Null;
    };
    match w.local("z_validateaddress", &[json!(a)]).await {
        Ok(t) => serde_json::from_str(&t).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

/// The recipient object of a one-recipient `z_sendmany`: (address, zats, memo hex).
fn one_recipient(p: &[Value], what: &str) -> RpcResult<(String, u64, String)> {
    let outs = p
        .get(1)
        .and_then(Value::as_array)
        .ok_or((-1, "JSON value is not an array as expected".to_string()))?;
    if outs.len() != 1 {
        return Err((-8, format!("A send {what} has exactly one recipient")));
    }
    let o = &outs[0];
    let to = o["address"].as_str().ok_or((
        -8,
        "Invalid parameter, expected object with an address".to_string(),
    ))?;
    let amount = crate::yugen::zats_of(&o["amount"]).ok_or((-3, "Invalid amount".to_string()))?;
    let memo = o["memo"].as_str().unwrap_or("").to_string();
    Ok((to.to_string(), amount, memo))
}

/// How often a queued payment's operation reads its record (every 2 s: about 26 hours, past
/// the record's expiry of [`crate::yugen::INTENT_EXPIRY_BLOCKS`] at 75 s a block).
const QUEUED_OP_POLLS: u32 = 48_000;

/// ycashd `YugenAccountSendMany` (N-A3).
async fn account_sendmany(p: Vec<Value>) -> RpcResult<J> {
    let from = p[0].as_str().unwrap_or("");
    if !exists().await || !is_own(from).await? {
        return Err((
            -5,
            "Invalid from address: not a Yugen address of this wallet's Yugen account".into(),
        ));
    }
    if !crate::yugen::unlocked().await {
        return Err((
            -13,
            "Error: Please enter the wallet passphrase with walletpassphrase first.".into(),
        ));
    }
    let (to, amount, memo_hex) = one_recipient(&p, "from the Yugen account")?;
    let memo_text = if memo_hex.is_empty() {
        String::new()
    } else {
        memo_from_hex(&memo_hex)?
    };
    fee_refusal(&p, "from the Yugen account")?;
    let kind =
        if looks_like_yugen(&to) {
            Kind::Yugen
        } else {
            let v = validate(&to).await;
            let ty = v["address_type"].as_str().or(v["type"].as_str());
            match (v["isvalid"] == json!(true), ty) {
                (true, Some("sapling")) => Kind::Sapling,
                (true, Some("sprout")) => return Err((
                    -8,
                    "A send from the Yugen account goes to a Yugen, transparent or Sapling address"
                        .into(),
                )),
                (true, _) => {
                    if !memo_hex.is_empty() {
                        return Err((
                            -8,
                            "memo refused: a transparent output carries no memo".into(),
                        ));
                    }
                    Kind::Transparent
                }
                // not a Ycash address: the engine names the refusal
                (false, _) => Kind::Yugen,
            }
        };
    yugen_active_next().await?;
    if matches!(kind, Kind::Sapling) {
        refuse_to_sapling_if_withdraw_only(amount).await?;
    }
    let ctx = json!({"fromaddress": p[0], "amounts": p[1]});
    // sixth review round, 4(b): the recipient's {"pay_while_undecided": true}
    let opts = crate::yugen::PayOpts::of(p[1].get(0));
    let coins = crate::yugen::coins_str(amount);
    let run = move |id: String| {
        async move {
            match kind {
                Kind::Yugen => {
                    let r = crate::yugen::send(&to, amount, &memo_text, opts.clone()).await?;
                    if !r["txid"].is_null() {
                        return Ok(r);
                    }
                    // decision Y-16: queued for the next scheduled sync, which sends it
                    let qid = r["id"].as_i64().unwrap_or(-1);
                    let msg = r["message"].as_str().unwrap_or("").to_string();
                    with_op(&id, |o| o.pending = Some(msg));
                    // fifth review round, C: the outcome is the façade's own record of the
                    // payment (signed once from it, followed on its own node), never the
                    // engine's state file
                    let Ok(qid) = u32::try_from(qid) else {
                        return Err((-4, "Yugen: the engine named no queued payment".into()));
                    };
                    // the operation ends with the record's first outcome the façade's node
                    // gives (sixth review round, 3: a mined or submitted record without a
                    // txid ends it too), and after QUEUED_OP_POLLS at most
                    for _ in 0..QUEUED_OP_POLLS {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        let Some(q) = crate::yugen::intent_record(qid) else {
                            return Err((
                                -4,
                                format!("Yugen: queued payment {qid} is not on yewd's record"),
                            ));
                        };
                        match q.state.as_str() {
                            "submitted" | "mined" => {
                                return Ok(json!({
                                    "txid": q.txid,
                                    "state": q.state,
                                    "route": "static",
                                    "fee": Value::Number(serde_json::Number::from_f64(LEAF_FEE as f64 / 1e8).expect("finite")),
                                    "queued_at": q.queued,
                                }));
                            }
                            // still to be sent, or signed and not yet seen by the node
                            "waiting" | "signing" | "signed" => {}
                            s => {
                                return Err((
                                    -4,
                                    format!(
                                        "Yugen: queued payment {qid} {s}: {}",
                                        q.error.as_deref().unwrap_or("")
                                    ),
                                ))
                            }
                        }
                    }
                    Err((
                        -4,
                        format!(
                            "Yugen: queued payment {qid} is still followed (yugen_listqueued shows its state): \
                             this operation stops waiting for it"
                        ),
                    ))
                }
                Kind::Transparent => crate::yugen::withdraw(&to, amount, opts.clone()).await,
                Kind::Sapling => {
                    let wv = |m: String, p: Vec<Value>| async move { wallet_value(&m, &p).await };
                    crate::yugen::to_sapling(
                        &wv,
                        &to,
                        &json!(coins),
                        &json!(memo_text),
                        opts.clone(),
                    )
                    .await
                }
            }
        }
    };
    Ok(J::Str(start_op(ctx, run)))
}

/// ycashd `YugenSendMany` (decision Y-9b; YW-1): a payment to a Yugen address from a
/// transparent, post-quantum or Sapling source (or ANY_TADDR), one operation id.
///
/// - From a transparent source: ONE transaction, as ycashd. The wallet picks the source's coins
///   (change to the source; dust change takes another coin or refuses, SPEC-220), the engine
///   builds and proves the deposit over them (`depositbuild`), the signer signs the inputs
///   (`SignYugenDeposit`: ZIP-243 + hashYugen), the wallet submits it
///   ([`crate::wallet::WalletService::yugen_deposit`]).
/// - From a Sapling source: the stock `z_sendmany` pays `amount + fee` to a fresh transparent
///   address of this wallet (a new key each send, ycashd N-S3), then that one coin is deposited
///   whole, as above (no change). Two transactions: the spec has no Sapling-to-Yugen shape.
///
/// The result is ycashd's: `txid`, `nf1` and the transfer `fee` in zatoshi.
async fn to_yugen_sendmany(p: Vec<Value>) -> RpcResult<J> {
    let (to, amount, memo_hex) = one_recipient(&p, "to a Yugen address")?;
    fee_refusal(&p, "to a Yugen address")?;
    let memo_text = if memo_hex.is_empty() {
        String::new()
    } else {
        memo_from_hex(&memo_hex)?
    };
    if !crate::yugen::unlocked().await {
        return Err((
            -13,
            "Error: Please enter the wallet passphrase with walletpassphrase first.".into(),
        ));
    }
    yugen_active_next().await?;
    let minconf = minconf_of(&p, 2, 1)?;
    let ctx = json!({"fromaddress": p[0], "amounts": p[1], "minconf": minconf});
    let from = p[0].as_str().unwrap_or("").to_string();
    let sapling = from != "ANY_TADDR" && {
        let v = validate(&from).await;
        v["isvalid"] == json!(true)
            && v["address_type"].as_str().or(v["type"].as_str()) == Some("sapling")
    };
    let run = move |_id: String| async move {
        let (source, min) = if sapling {
            let hop = sapling_hop(&from, amount, minconf).await?;
            // ruling 1 (2026-12-02): with a bundler, the hop coin confirms first, then the
            // deposit goes through the bundler, never as a leaf
            if bundler_first() {
                wait_hop_confirmed(&hop).await?;
                return deposit(hop, Some(to), amount, memo_text, 1, true).await;
            }
            (hop, 0)
        } else {
            (from, minconf)
        };
        deposit(source, Some(to), amount, memo_text, min, false).await
    };
    Ok(J::Str(start_op(ctx, run)))
}

/// One transparent → Yugen deposit (YW-1): `amount` to `to` as the user typed it (`None`: this
/// wallet's own change) from the coins of `source`, with the transfer fee on top. The engine
/// builds and proves it over the wallet's coins (its two spends are dummies: no account
/// signature, decision record Y-W13 §3), the signer checks the recipient and signs the
/// transparent inputs, the wallet submits it. Answers `{txid, nf1, fee}`.
async fn deposit(
    source: String,
    to: Option<String>,
    amount: u64,
    memo_text: String,
    minconf: i64,
    no_leaf: bool,
) -> RpcResult<Value> {
    let w = crate::yugen::wallet_service().ok_or((-1, "no wallet".to_string()))?;
    let memo = if memo_text.is_empty() {
        Value::Null
    } else {
        json!(memo_text)
    };
    let nf1 = Arc::new(Mutex::new(Value::Null));
    let nf1_out = nf1.clone();
    // the address as the user typed it goes to the signer too (its recipient check, H-1)
    let typed = to.clone();
    let txid = w
        .yugen_deposit(
            &source,
            typed.as_deref(),
            amount as i64,
            minconf,
            no_leaf,
            move |vin, vout| async move {
                let r = crate::yugen::engine(
                    "depositbuild",
                    json!([to, crate::yugen::coins_str(amount), memo, vin, vout]),
                )
                .await
                .map_err(|(c, m)| yewd_wallet::RpcError::new(c, m))?;
                *nf1_out.lock().unwrap_or_else(|e| e.into_inner()) = r["nf1"].clone();
                let d = yewd_wallet::yugendeposit::EngineDeposit::from_engine(&r).map_err(|e| {
                    yewd_wallet::RpcError::new(-1, format!("Yugen: the engine's deposit: {e}"))
                })?;
                Ok(d)
            },
        )
        .await
        .map_err(|e| (e.code, e.message))?;
    let nf1 = nf1.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(deposit_answer(&txid, nf1))
}

/// A deposit's answer: `{txid, nf1, fee, submit_route, bundler, fallback_leaf_txid}`. For a
/// deposit a bundler took, `txid` is `null` until the bundle is mined (`yugen_depositstatus`
/// then gives the bundle's txid); the leaf's txid is only `fallback_leaf_txid`.
fn deposit_answer(s: &yewd_wallet::yugendeposit::DepositSubmitted, nf1: Value) -> Value {
    let mut v = s.to_json();
    v["nf1"] = nf1;
    v["fee"] = json!(LEAF_FEE);
    v
}

/// `yugen_shield [addr | null, amount, memo?]`: `amount` of this wallet's transparent coins
/// goes into the Yugen pool; the note holds `amount` less the transfer fee. Answers the
/// deposit's txid; with `verbose` (a fourth parameter `{"verbose": true}`) an object that also
/// names the funding transaction and both fees ([`shield_answer`]).
///
/// Two transactions, as before the deposit key was retired (decision record Y-W13): the stock
/// `sendtoaddress` pays `amount` to a fresh transparent address of this wallet (it may spend
/// any of the wallet's coins, coinbase among them, which a deposit's coin selection leaves
/// out, as ycashd's does), then that one coin is deposited whole, unconfirmed, with no change
/// ([`deposit`]: the signer checks the recipient and signs the input). If the deposit fails,
/// the coin stays at the wallet's own address.
pub async fn shield(
    to: Option<String>,
    amount: u64,
    memo: String,
    verbose: bool,
) -> RpcResult<Value> {
    let fee = LEAF_FEE as u64;
    if amount <= fee {
        return Err((-8, "deposit below the transfer fee".into()));
    }
    if !crate::yugen::unlocked().await {
        return Err((
            -13,
            "Error: Please enter the wallet passphrase with walletpassphrase first.".into(),
        ));
    }
    yugen_active_next().await?;
    let hop = wallet_value("getnewaddress", &[]).await?;
    let hop = hop
        .as_str()
        .ok_or((-1, "getnewaddress".to_string()))?
        .to_string();
    let funded = wallet_value(
        "sendtoaddress",
        &[json!(hop), json!(crate::yugen::coins_str(amount))],
    )
    .await?;
    // ruling 1 (2026-12-02), as for a Sapling hop: with a bundler the funding coin confirms
    // first and the deposit goes through the bundler only (a bundler's node refuses a
    // mempool-only deposit input, deposit-unconfirmed)
    let (min, no_leaf) = if bundler_first() {
        let txid = funded.as_str().unwrap_or("").to_string();
        wait_hop_confirmed(&hop).await.map_err(|(c, m)| {
            (
                c,
                format!("{m} (the coin of {txid} stays at this wallet's address {hop})"),
            )
        })?;
        (1, true)
    } else {
        (0, false)
    };
    let r = deposit(hop.clone(), to, amount - fee, memo, min, no_leaf)
        .await
        .map_err(|(c, m)| {
            (
                c,
                format!("{m} (the coin of {funded} stays at this wallet's address {hop})"),
            )
        })?;
    // a deposit a bundler holds has no txid yet: its whole answer (nf1, fallback_leaf_txid)
    if !verbose {
        return Ok(if r["txid"].is_string() {
            r["txid"].clone()
        } else {
            r
        });
    }
    let ftx = match funded.as_str() {
        Some(t) => wallet_value("gettransaction", &[json!(t)]).await.ok(),
        None => None,
    };
    let mut a = shield_answer(&r["txid"], &funded, ftx.as_ref());
    for k in ["nf1", "submit_route", "bundler", "fallback_leaf_txid"] {
        a[k] = r[k].clone();
    }
    Ok(a)
}

/// The verbose answer of `yugen_shield`: the deposit's txid and fee, the funding send's txid
/// and its fee as the wallet's `gettransaction` reports it (`null` when it cannot be read),
/// and the address that held the coin in between.
fn shield_answer(txid: &Value, funded: &Value, ftx: Option<&Value>) -> Value {
    // the wallet's fee is negative coins; the answer gives it positive, as `fee`
    let funding_fee = ftx
        .and_then(|t| t.get("fee"))
        .and_then(Value::as_f64)
        .map(|f| ((f.abs() * 1e8).round() / 1e8).into())
        .unwrap_or(Value::Null);
    json!({
        "txid": txid,
        "fee": LEAF_FEE as f64 / 1e8,
        "funding_txid": funded,
        "funding_fee": funding_fee,
    })
}

/// The Sapling leg of a Sapling → Yugen send (ycashd `SaplingHop`, decision N-S3): `amount + fee`
/// to a fresh transparent address of this wallet through the stock `z_sendmany` (its own fee,
/// policy AllowRevealedRecipients), waited for; returns that address, whose one coin the deposit
/// then spends whole.
async fn sapling_hop(from: &str, amount: u64, minconf: i64) -> RpcResult<String> {
    let hop = wallet_value("getnewaddress", &[]).await?;
    let hop = hop
        .as_str()
        .ok_or((-1, "getnewaddress".to_string()))?
        .to_string();
    let fund = crate::yugen::coins_str(amount + LEAF_FEE as u64);
    let opid = wallet_value(
        "z_sendmany",
        &[
            json!(from),
            json!([{"address": hop, "amount": fund}]),
            json!(minconf),
            Value::Null,
            json!("AllowRevealedRecipients"),
        ],
    )
    .await?;
    let opid = opid.as_str().unwrap_or("").to_string();
    wait_hop(&opid, SAPLING_HOP_TIMEOUT).await?;
    Ok(hop)
}

/// True when deposits go to a bundler first (`-yugenbundler`).
fn bundler_first() -> bool {
    yewd_wallet::yugendeposit::bundlers_configured()
}

/// Blocks a hop coin is waited for before the deposit is given up (ruling 1; the bundler
/// wait's default, `-yugenbundlerwait`).
pub const HOP_CONFIRM_BLOCKS: u64 = yewd_bundler_client::DEFAULT_WAIT_BLOCKS as u64;

/// Ruling 1 (2026-12-02): waits until the hop address holds a coin with one confirmation or
/// more, up to [`HOP_CONFIRM_BLOCKS`] blocks.
async fn wait_hop_confirmed(hop: &str) -> RpcResult<()> {
    let start = node("getblockcount", json!([]))
        .await?
        .as_u64()
        .unwrap_or(0);
    loop {
        let u = wallet_value("listunspent", &[json!(1), json!(9_999_999), json!([hop])]).await?;
        if u.as_array().is_some_and(|a| !a.is_empty()) {
            return Ok(());
        }
        let h = node("getblockcount", json!([]))
            .await?
            .as_u64()
            .unwrap_or(0);
        if h >= start + HOP_CONFIRM_BLOCKS {
            return Err((
                -4,
                format!("Yugen: the hop coin at this wallet's address {hop} did not confirm within {HOP_CONFIRM_BLOCKS} blocks: the deposit was not sent (a hop-funded deposit goes through a bundler only); its coin stays there"),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// How long the Sapling leg of a Sapling → Yugen send is waited for (review L-4): a stock
/// `z_sendmany` proves in seconds to minutes; past this the send fails, naming the operation,
/// whose coin (if it lands) stays the wallet's at the hop address.
pub const SAPLING_HOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Polls operation `opid` until it succeeds, fails, or `limit` passes.
async fn wait_hop(opid: &str, limit: std::time::Duration) -> RpcResult<()> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err((
                -4,
                format!(
                    "Yugen: the Sapling leg (operation {opid}) did not finish within {} s; its coin, if it lands, stays at this wallet's hop address",
                    limit.as_secs()
                ),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let st = wallet_value("z_getoperationstatus", &[json!([opid])]).await?;
        let s0 = &st[0];
        match s0["status"].as_str() {
            Some("success") => {
                let _ = wallet_value("z_getoperationresult", &[json!([opid])]).await;
                return Ok(());
            }
            Some("failed") | Some("cancelled") => {
                return Err((
                    s0["error"]["code"].as_i64().unwrap_or(-4),
                    format!(
                        "Yugen: the Sapling leg failed: {}",
                        s0["error"]["message"].as_str().unwrap_or("")
                    ),
                ))
            }
            _ => {}
        }
    }
}

async fn wallet_value(m: &str, p: &[Value]) -> RpcResult<Value> {
    let w = crate::yugen::wallet_service().ok_or((-1, "no wallet".to_string()))?;
    let t = w.call(m, p).await.map_err(|e| (e.code, e.message))?;
    serde_json::from_str(&t).map_err(|_| (-1, format!("{m}: {t}")))
}

async fn wallet_text(m: &str, p: &[Value]) -> RpcResult<String> {
    let w = crate::yugen::wallet_service().ok_or((-1, "no wallet".to_string()))?;
    w.call(m, p).await.map_err(|e| (e.code, e.message))
}

fn raw_list(text: &str) -> RpcResult<Vec<Box<RawValue>>> {
    serde_json::from_str(text).map_err(|_| (-1, "the wallet's answer is not an array".to_string()))
}

/// The entries of a JSON object, in order, as text.
fn raw_entries(text: &str) -> RpcResult<Vec<(String, Box<RawValue>)>> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<(String, Box<RawValue>)>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut m: A,
        ) -> Result<Self::Value, A::Error> {
            let mut v = Vec::new();
            while let Some(e) = m.next_entry::<String, Box<RawValue>>()? {
                v.push(e);
            }
            Ok(v)
        }
    }
    let mut de = serde_json::Deserializer::from_str(text);
    serde::Deserializer::deserialize_map(&mut de, V)
        .map_err(|_| (-1, "the wallet's answer is not an object".to_string()))
}

fn obj_of(entries: Vec<(String, Box<RawValue>)>) -> J {
    J::Obj(
        entries
            .into_iter()
            .map(|(k, v)| (k, J::Raw(v.get().to_string())))
            .collect(),
    )
}

fn minconf_of(p: &[Value], i: usize, default: i64) -> RpcResult<i64> {
    match p.get(i) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_i64() {
            Some(n) if n >= 0 => Ok(n),
            Some(_) => Err((
                -8,
                "Minimum number of confirmations cannot be less than 0".into(),
            )),
            None => Err((-1, "JSON value is not an integer as expected".into())),
        },
    }
}

/// The ycashd wallet's Yugen account shapes: `Some(result text)` when this module answers
/// `method` (alone or merged with the wallet's answer), `None` when the wallet answers alone.
pub async fn call(method: &str, p: Vec<Value>) -> Option<RpcResult<String>> {
    let s0 = p.first().and_then(Value::as_str).map(str::to_string);
    let yugen_arg = s0.as_deref().is_some_and(looks_like_yugen);
    let r = match method {
        "z_getnewaddress" if s0.as_deref() == Some("yugen") => {
            if !configured().await {
                return Some(Err((
                    -8,
                    "Invalid address type: Yugen has no activation height on this network".into(),
                )));
            }
            let onetime = p.get(1).is_some_and(|o| o["onetime"] == json!(true));
            let a = match crate::yugen::engine("getaddress", json!([{"onetime": onetime}])).await {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let Some(a) = a.as_str() else {
                return Some(Err((
                    -4,
                    "Yugen account: getaddress returned no address".into(),
                )));
            };
            // confirmed by the signer, then on the façade's list
            crate::yugen::confirm_own(a)
                .await
                .map(|_| J::Str(a.to_string()).text())
        }
        "z_getbalance" if yugen_arg => {
            let own = match is_own(s0.as_deref().unwrap_or("")).await {
                Ok(o) => o,
                Err(e) => return Some(Err(e)),
            };
            if !exists().await || !own {
                return Some(Err((
                    -5,
                    "From address does not belong to this node, Yugen address not found.".into(),
                )));
            }
            let run = async {
                let minconf = minconf_of(&p, 1, 1)?;
                let b = get_balances().await?;
                let v = b.spendable + if minconf == 0 { b.pending } else { 0 };
                Ok(if p.get(2) == Some(&json!(true)) {
                    v.to_string()
                } else {
                    J::Amount(v).text()
                })
            };
            run.await
        }
        "z_listreceivedbyaddress" if yugen_arg => {
            let own = match is_own(s0.as_deref().unwrap_or("")).await {
                Ok(o) => o,
                Err(e) => return Some(Err(e)),
            };
            if !exists().await || !own {
                return Some(Err((
                    -5,
                    "From address does not belong to this node, Yugen address not found.".into(),
                )));
            }
            let run = async {
                let minconf = minconf_of(&p, 1, 1)?;
                let st = state(true).await?;
                Ok(J::Arr(note_rows(
                    &st,
                    tip().await,
                    &default_addr().await?,
                    false,
                    minconf,
                    true,
                ))
                .text())
            };
            run.await
        }
        "z_sendmany" if yugen_arg => account_sendmany(p).await.map(|j| j.text()),
        "z_sendmany" => {
            let to_yugen = p.get(1).and_then(Value::as_array).is_some_and(|o| {
                o.iter()
                    .any(|r| r["address"].as_str().is_some_and(looks_like_yugen))
            });
            if !to_yugen {
                return None;
            }
            to_yugen_sendmany(p).await.map(|j| j.text())
        }
        "z_getoperationstatus" | "z_getoperationresult" => {
            let remove = method == "z_getoperationresult";
            let w = match wallet_text(method, &p).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            let filter: Option<Vec<String>> = p.first().and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            });
            let mut rows: Vec<(i64, J)> = match raw_list(&w) {
                Ok(l) => l
                    .into_iter()
                    .map(|r| {
                        let t = serde_json::from_str::<Value>(r.get())
                            .ok()
                            .and_then(|v| v["creation_time"].as_i64())
                            .unwrap_or(0);
                        (t, J::Raw(r.get().to_string()))
                    })
                    .collect(),
                Err(e) => return Some(Err(e)),
            };
            let mut ops = OPS.lock().unwrap_or_else(|e| e.into_inner());
            ops.retain(|o| {
                let wanted = filter
                    .as_ref()
                    .is_none_or(|f| f.is_empty() || f.contains(&o.id));
                if wanted && (!remove || o.finished()) {
                    rows.push((o.creation_time, o.status_json()));
                    return !remove;
                }
                true
            });
            rows.sort_by_key(|r| r.0);
            Ok(J::Arr(rows.into_iter().map(|r| r.1).collect()).text())
        }
        "z_listoperationids" => {
            let w = match wallet_text(method, &p).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            let state = s0.clone();
            let mut l: Vec<J> = match raw_list(&w) {
                Ok(l) => l.into_iter().map(|r| J::Raw(r.get().to_string())).collect(),
                Err(e) => return Some(Err(e)),
            };
            for o in OPS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                if state.as_deref().is_none_or(|s| s == o.status) {
                    l.push(J::Str(o.id.clone()));
                }
            }
            Ok(J::Arr(l).text())
        }
        "z_listaddresses" => {
            let w = match wallet_text(method, &p).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            // a list that cannot be read is an error, not an account without addresses
            let ys = match crate::yugen::own_addresses().await {
                Ok(l) => l,
                Err(e) => return Some(Err(e)),
            };
            if ys.is_empty() {
                return Some(Ok(w));
            }
            raw_list(&w).map(|l| {
                let mut v: Vec<J> = l.into_iter().map(|r| J::Raw(r.get().to_string())).collect();
                v.extend(ys.into_iter().map(J::Str));
                J::Arr(v).text()
            })
        }
        "z_gettotalbalance" => {
            if !configured().await {
                return None;
            }
            let (bal, err) = if exists().await {
                match get_balances().await {
                    Ok(b) => (Some(b), None),
                    Err((_, m)) => (None, Some(m)),
                }
            } else {
                (None, None)
            };
            let w = match wallet_text(method, &p).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            let minconf = minconf_of(&p, 0, 1).unwrap_or(1);
            let y = bal
                .map(|b| b.spendable + if minconf == 0 { b.pending } else { 0 })
                .unwrap_or(0);
            raw_entries(&w).map(|entries| {
                let fm = yewd_wallet::rpc::format_money;
                let mut out = Vec::new();
                for (k, v) in entries {
                    if k == "total" {
                        out.push(("yugen".to_string(), J::Str(fm(y))));
                        out.push((
                            "yugen_pending".to_string(),
                            J::Str(fm(bal.map(|b| b.pending).unwrap_or(0))),
                        ));
                        out.push((
                            "yugen_outgoing_pending".to_string(),
                            J::Str(fm(bal.map(|b| b.outgoing).unwrap_or(0))),
                        ));
                        if let Some(m) = &err {
                            out.push(("yugen_error".to_string(), J::Str(m.clone())));
                        }
                        let t = serde_json::from_str::<Value>(v.get())
                            .ok()
                            .and_then(|t| yewd_wallet::json::amount_from_json(&t))
                            .unwrap_or(0);
                        out.push((k, J::Str(fm(t + y))));
                    } else {
                        out.push((k, J::Raw(v.get().to_string())));
                    }
                }
                J::Obj(out).text()
            })
        }
        "z_listunspent" => {
            let filter = p.get(3).and_then(Value::as_array).filter(|a| !a.is_empty());
            let any_yugen = configured().await
                && filter
                    .is_some_and(|f| f.iter().any(|a| a.as_str().is_some_and(looks_like_yugen)));
            if any_yugen {
                for a in filter.into_iter().flatten() {
                    let y = a.as_str().is_some_and(looks_like_yugen);
                    let own = match is_own(a.as_str().unwrap_or("")).await {
                        Ok(o) => o,
                        Err(e) => return Some(Err(e)),
                    };
                    if y && !own {
                        return Some(Err((
                            -8,
                            format!(
                                "Invalid parameter, Yugen address not in this wallet: {}",
                                a.as_str().unwrap_or("")
                            ),
                        )));
                    }
                    if !y {
                        return Some(Err((
                            -8,
                            "Invalid parameter, list Yugen addresses apart from other addresses"
                                .into(),
                        )));
                    }
                }
            }
            let as_of = p
                .get(4)
                .is_some_and(|v| !v.is_null() && v.as_i64() != Some(-1));
            let rows = if exists().await && (p.len() <= 3 || any_yugen) && !as_of {
                let run = async {
                    let minconf = minconf_of(&p, 0, 1)?;
                    let maxconf = p.get(1).and_then(Value::as_i64).unwrap_or(9_999_999);
                    let st = state(true).await?;
                    let t = tip().await;
                    let addr = default_addr().await?;
                    Ok::<_, (i64, String)>(
                        note_rows(&st, t, &addr, true, minconf, true)
                            .into_iter()
                            .filter(|r| match r {
                                J::Obj(v) => v
                                    .iter()
                                    .find(|(k, _)| k == "confirmations")
                                    .is_some_and(|(_, c)| matches!(c, J::Int(c) if *c <= maxconf)),
                                _ => false,
                            })
                            .collect::<Vec<J>>(),
                    )
                };
                match run.await {
                    Ok(r) => r,
                    Err(e) => return Some(Err(e)),
                }
            } else {
                Vec::new()
            };
            if any_yugen {
                return Some(Ok(J::Arr(rows).text()));
            }
            if rows.is_empty() {
                return None;
            }
            let w = match wallet_text(method, &p).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            raw_list(&w).map(|l| {
                let mut v: Vec<J> = l.into_iter().map(|r| J::Raw(r.get().to_string())).collect();
                v.extend(rows);
                J::Arr(v).text()
            })
        }
        "listtransactions" => {
            let as_of = p
                .get(4)
                .is_some_and(|v| !v.is_null() && v.as_i64() != Some(-1));
            if as_of || !exists().await {
                return None;
            }
            let count = p.get(1).and_then(Value::as_i64).unwrap_or(10);
            let from = p.get(2).and_then(Value::as_i64).unwrap_or(0);
            if count < 0 || from < 0 {
                return None; // the wallet's refusal
            }
            let st = match state(true).await {
                Ok(s) => s,
                Err(e) => return Some(Err(e)),
            };
            let addr = match default_addr().await {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let rows = tx_rows(&st, tip().await, &addr);
            // every wallet row, newest first, then the merge and the paging
            let mut wp = p.clone();
            wp.resize(3, Value::Null);
            wp[0] = p.first().cloned().unwrap_or(json!("*"));
            wp[1] = json!(i32::MAX);
            wp[2] = json!(0);
            if let Some(w) = p.get(3) {
                wp.push(w.clone());
            }
            let w = match wallet_text(method, &wp).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            raw_list(&w).map(|l| {
                let mut wr: Vec<WalletRow> = l
                    .into_iter()
                    .map(|r| WalletRow {
                        confirmations: serde_json::from_str::<Value>(r.get())
                            .ok()
                            .and_then(|v| v["confirmations"].as_i64()),
                        text: r.get().to_string(),
                    })
                    .collect();
                wr.reverse();
                merge_list(wr, rows, count, from).text()
            })
        }
        "gettransaction" => {
            let txid = s0.clone()?;
            if !exists().await {
                return None;
            }
            let addr = match default_addr().await {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let detail = match state(true).await {
                Ok(st) => tx_detail(tx_rows(&st, tip().await, &addr), &txid),
                Err(e) => return Some(Err(e)),
            };
            let detail = detail?;
            match wallet_text(method, &p).await {
                Ok(w) => raw_entries(&w).map(|mut e| {
                    e.retain(|(k, _)| k != "yugen");
                    let mut o = obj_of(e);
                    o.push("yugen", detail);
                    o.text()
                }),
                // a Yugen transaction the transparent wallet does not hold: the Yugen object
                Err((-5, _)) => Ok(detail.text()),
                Err(e) => Err(e),
            }
        }
        _ => return None,
    };
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decision record yugen-bundler-first: a deposit a bundler took does not answer the leaf's
    /// txid as its own; the leaf's is only `fallback_leaf_txid`. A leaf deposit answers its txid.
    #[test]
    fn a_bundled_deposit_does_not_answer_the_leafs_txid() {
        use yewd_wallet::yugendeposit::DepositSubmitted;
        let a = deposit_answer(
            &DepositSubmitted {
                txid: None,
                route: "deposit",
                bundler: Some("https://b.example/".into()),
                fallback_leaf_txid: Some("ee".repeat(32)),
            },
            json!("11"),
        );
        assert!(a["txid"].is_null());
        assert_eq!(a["fallback_leaf_txid"], "ee".repeat(32));
        assert_eq!(a["submit_route"], "deposit");
        assert_eq!(a["nf1"], "11");
        let l = deposit_answer(
            &DepositSubmitted {
                txid: Some("aa".repeat(32)),
                route: "leaf",
                bundler: None,
                fallback_leaf_txid: None,
            },
            Value::Null,
        );
        assert_eq!(l["txid"], "aa".repeat(32));
        assert!(l["fallback_leaf_txid"].is_null());
    }

    /// Review item I: the verbose `yugen_shield` answer names both transactions and both fees.
    #[test]
    fn the_verbose_shield_answer_names_the_funding_send_and_its_fee() {
        let a = shield_answer(
            &json!("dd"),
            &json!("ff"),
            Some(&json!({"txid": "ff", "fee": -0.0001})),
        );
        assert_eq!(
            a,
            json!({"txid": "dd", "fee": 0.002556, "funding_txid": "ff", "funding_fee": 0.0001})
        );
        let a = shield_answer(&json!("dd"), &json!("ff"), None);
        assert_eq!(a["funding_fee"], Value::Null);
        assert_eq!(a["funding_txid"], "ff");
    }

    /// An engine state: a received note (mined at 40, under the anchor at tip 60), a pending one,
    /// a note spent by `s1` with its change, and a queued payment.
    fn fixture() -> Value {
        json!({
            "notes": [
                {"d": "01aa", "v": 500_000_000, "pos": 0, "height": 40, "txid": "r1", "applied": true,
                 "memo": hex::encode(b"hello\0\0")},
                {"d": "01bb", "v": 200_000_000, "pos": 1, "height": 40, "txid": "r1", "applied": true,
                 "spent_in": "s1"},
                {"d": "02cc", "v": 100_000_000 - LEAF_FEE, "pos": 4, "height": 58, "txid": "s1", "applied": true},
                {"d": "02dd", "v": 0, "pos": 5, "height": 58, "txid": "s1", "applied": true},
                {"d": "01ee", "v": 70_000_000, "pos": 6, "height": 0, "txid": "r2", "applied": false,
                 "pending": "mempool"},
            ],
            "pending_sends": [
                {"id": 1, "amount": 30_000_000, "state": "waiting"},
                {"id": 2, "amount": 9, "state": "sent"},
            ]
        })
    }

    /// The node's tip and withdraw-only height the mock backend answers `getblockchaininfo` with.
    static MOCK_TIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static MOCK_W: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A backend answering `getblockchaininfo` only ([`MOCK_TIP`], [`MOCK_W`]; 0: no height), set
    /// as the module's node.
    async fn mock_backend() {
        use http_body_util::{BodyExt, Full};
        use std::sync::atomic::Ordering;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = l.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let rq: Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(rq["method"], "getblockchaininfo");
                            let mut info = json!({"blocks": MOCK_TIP.load(Ordering::SeqCst)});
                            let w = MOCK_W.load(Ordering::SeqCst);
                            if w > 0 {
                                info["saplingWithdrawOnly"] = json!({"height": w,
                                "nextblock": MOCK_TIP.load(Ordering::SeqCst) + 1 >= w});
                            }
                            let out = json!({"result": info, "error": null, "id": rq["id"]});
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                bytes::Bytes::from(out.to_string()),
                            )))
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        set_node(Arc::new(Backend::new(
            addr,
            crate::config::BackendAuth::UserPass("u".into(), "p".into()),
        )));
    }

    /// Sapling withdraw-only on the Yugen -> Sapling paths (`z_sendmany` from the Yugen account,
    /// `yugen_send`): the height is read from the node at each call; from it the payment is
    /// refused by name before anything is withdrawn (the wallet is never asked), and a boundary
    /// met between the withdrawal and the Sapling leg names the withdrawal and the hop address.
    #[tokio::test]
    async fn yugen_to_sapling_meets_the_withdraw_only_height() {
        use std::sync::atomic::Ordering;
        mock_backend().await;
        // no height: nothing to refuse
        MOCK_TIP.store(500, Ordering::SeqCst);
        assert_eq!(refuse_to_sapling_if_withdraw_only(25_000_000).await, Ok(()));
        // below the height (the next block is 159)
        MOCK_W.store(160, Ordering::SeqCst);
        MOCK_TIP.store(158, Ordering::SeqCst);
        assert_eq!(refuse_to_sapling_if_withdraw_only(25_000_000).await, Ok(()));
        // the next block is the height: account_sendmany's check, and to_sapling's before the
        // withdrawal (its wallet is never called)
        MOCK_TIP.store(159, Ordering::SeqCst);
        let named = (-8, yewd_wallet::withdraw_only::message(160, 25_000_000));
        assert_eq!(
            refuse_to_sapling_if_withdraw_only(25_000_000).await,
            Err(named.clone())
        );
        let wallet = |m: String, _p: Vec<Value>| async move {
            panic!("the wallet was asked {m} after the refusal");
            #[allow(unreachable_code)]
            Ok::<Value, (i64, String)>(Value::Null)
        };
        let e = crate::yugen::to_sapling(
            &wallet,
            "zregtestsapling1x",
            &json!("0.25"),
            &Value::Null,
            crate::yugen::PayOpts::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(e, named);
        // the height met while the withdrawal waited: the Sapling leg's -8 is answered as -4
        let (code, msg) =
            crate::yugen::sapling_leg_refused("ab".repeat(32).as_str(), "tmHop", named.clone());
        assert_eq!(code, -4);
        assert_eq!(
            msg,
            format!(
                "Yugen -> Sapling: the withdrawal {} is done; the Sapling send was refused ({}): the coins are at the wallet's own transparent address tmHop",
                "ab".repeat(32),
                named.1
            )
        );
    }

    /// Review L-4: the Sapling leg's wait ends (here before any poll: a zero limit).
    #[tokio::test]
    async fn the_sapling_hop_wait_is_bounded() {
        let (code, msg) = wait_hop("opid-test", std::time::Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(code, -4);
        assert!(
            msg.contains("opid-test") && msg.contains("did not finish"),
            "{msg}"
        );
        assert!(SAPLING_HOP_TIMEOUT >= std::time::Duration::from_secs(60));
    }

    /// Fifth review round, J: what the engine answers as an address is written to the address
    /// file only as one line of the address alphabet.
    #[test]
    fn only_an_address_text_reaches_the_address_file() {
        assert!(address_text_ok("yqrf1qqsomething0"));
        assert!(!address_text_ok(""));
        assert!(!address_text_ok("yqrf1a\nyqrf1b"));
        assert!(!address_text_ok("yqrf1a b"));
        assert!(!address_text_ok(&"a".repeat(8193)));
    }

    /// Seventh round, D: a summary stands for the state file by its stamp, not by its time.
    #[test]
    fn a_summary_is_taken_by_the_states_stamp() {
        assert!(summary_stands_for(
            &json!({"stamp": "s1", "notes": []}),
            "s1"
        ));
        assert!(!summary_stands_for(
            &json!({"stamp": "s0", "notes": []}),
            "s1"
        ));
        assert!(!summary_stands_for(&json!({"notes": []}), "s1"));
    }

    #[test]
    fn addresses_look_like_yugen() {
        assert!(looks_like_yugen("yqrf1abc"));
        assert!(!looks_like_yugen("yq"));
        assert!(!looks_like_yugen("ys1abc"));
    }

    #[test]
    fn balances_follow_ycashd() {
        let b = balances(&fixture(), 60);
        // anchor (60 - 3) / 16 * 16 = 48: r1's unspent note is spendable; s1's change at 58 is
        // above the anchor (pending balance); r2 is held by a send not yet mined: outgoing-pending,
        // beside the queued 0.3 (yewd only: ycashd counts the queued 0.3 alone)
        assert_eq!(b.spendable, 500_000_000);
        assert_eq!(b.pending, 100_000_000 - LEAF_FEE);
        assert_eq!(b.outgoing, 30_000_000 + 70_000_000);
    }

    #[test]
    fn note_rows_shape() {
        let st = fixture();
        let rows = note_rows(&st, 60, "yqrf1x", true, 0, true);
        assert_eq!(
            rows.len(),
            3,
            "spent and zero-value notes are not unspent rows"
        );
        let first: Value = serde_json::from_str(&rows[0].text()).unwrap();
        assert_eq!(
            rows[0].text(),
            format!(
                r#"{{"txid":"r1","pool":"yugen","outindex":0,"confirmations":21,"blockheight":40,"spendable":true,"address":"yqrf1x","amount":5.00000000,"amountZat":500000000,"memo":"{}","memoStr":"hello","change":false,"pending":false}}"#,
                hex::encode(b"hello\0\0")
            )
        );
        assert_eq!(first["memoStr"], "hello");
        let change: Value = serde_json::from_str(&rows[1].text()).unwrap();
        assert_eq!(change["change"], true);
        assert_eq!(change["spendable"], false);
        let pend: Value = serde_json::from_str(&rows[2].text()).unwrap();
        assert_eq!(pend["pending"], true);
        assert_eq!(pend["confirmations"], 0);
        // minconf 1 drops the unmined note; listreceived keeps the spent one with "spent"
        assert_eq!(note_rows(&st, 60, "a", true, 1, true).len(), 2);
        let all = note_rows(&st, 60, "a", false, 0, true);
        assert_eq!(all.len(), 5);
        let spent: Value = serde_json::from_str(&all[1].text()).unwrap();
        assert_eq!(spent["spent"], true);
        assert_eq!(spent["memo"], "f6");
    }

    #[test]
    fn tx_rows_and_detail() {
        let rows = tx_rows(&fixture(), 60, "yqrf1x");
        let kinds: Vec<(String, i64)> = rows.iter().map(|r| (r.txid.clone(), r.amount)).collect();
        // receive r1 (5 and 2), receive r2; s1's change is netted into the send row:
        // sent = 2 - (1 - fee) - fee = 1 YEC
        assert_eq!(
            kinds,
            vec![
                ("r1".into(), 500_000_000),
                ("r1".into(), 200_000_000),
                ("r2".into(), 70_000_000),
                ("s1".into(), -100_000_000)
            ]
        );
        let send: Value = serde_json::from_str(&rows[3].row.text()).unwrap();
        assert_eq!(send["category"], "send");
        assert_eq!(send["fee"], json!(-0.002556));
        let d: Value = serde_json::from_str(
            &tx_detail(tx_rows(&fixture(), 60, "a"), "r1")
                .unwrap()
                .text(),
        )
        .unwrap();
        assert_eq!(d["amountZat"], 700_000_000);
        assert_eq!(d["status"], "mined");
        assert_eq!(d["details"].as_array().unwrap().len(), 2);
        assert!(tx_detail(tx_rows(&fixture(), 60, "a"), "nope").is_none());
    }

    #[test]
    fn listtransactions_merge_and_paging() {
        // wallet rows newest first: conf 0, 5, 30 (amount text kept)
        let wallet = vec![
            WalletRow {
                confirmations: Some(0),
                text: r#"{"w":0,"amount":1.00000000}"#.into(),
            },
            WalletRow {
                confirmations: Some(5),
                text: r#"{"w":5}"#.into(),
            },
            WalletRow {
                confirmations: Some(30),
                text: r#"{"w":30}"#.into(),
            },
        ];
        let y = |c: i64| TxRow {
            txid: format!("y{c}"),
            confirmations: c,
            amount: 0,
            row: J::obj().with("y", c),
        };
        let out = merge_list(wallet, vec![y(21), y(0), y(3)], 10, 0).text();
        // newest first: w0, y0 (wallet first on a tie), y3, w5, y21, w30; then oldest first
        assert_eq!(
            out,
            r#"[{"w":30},{"y":21},{"w":5},{"y":3},{"y":0},{"w":0,"amount":1.00000000}]"#
        );
        let wallet = vec![WalletRow {
            confirmations: Some(1),
            text: "1".into(),
        }];
        assert_eq!(
            merge_list(wallet, vec![y(0), y(9)], 2, 1).text(),
            r#"[{"y":9},1]"#
        );
        assert_eq!(merge_list(Vec::new(), vec![y(0)], 5, 7).text(), "[]");
    }

    #[test]
    fn memos_from_the_account_are_text() {
        assert_eq!(memo_from_hex(&hex::encode("héllo")).unwrap(), "héllo");
        assert_eq!(memo_from_hex("6869000000").unwrap(), "hi");
        assert!(memo_from_hex("ff").is_err(), "not UTF-8");
        assert!(memo_from_hex("610062").is_err(), "inner NUL");
        assert!(memo_from_hex("zz").is_err());
        assert!(memo_from_hex(&"61".repeat(513)).is_err(), "over 512 bytes");
    }

    #[test]
    fn fee_must_be_the_transfer_fee() {
        assert!(fee_refusal(&[json!(""), json!([]), json!(1)], "x").is_ok());
        assert!(fee_refusal(&[json!(""), json!([]), json!(1), Value::Null], "x").is_ok());
        assert!(fee_refusal(&[json!(""), json!([]), json!(1), json!(0.002556)], "x").is_ok());
        let e = fee_refusal(
            &[json!(""), json!([]), json!(1), json!(0.0001)],
            "from the Yugen account",
        )
        .unwrap_err();
        assert_eq!(e.0, -8);
        assert!(e.1.ends_with("fixed transfer fee 0.002556"), "{}", e.1);
    }

    #[test]
    fn object_entries_keep_their_text_and_order() {
        let e = raw_entries(r#"{"b":1.50000000,"a":{"x":[1]},"total":"2.00"}"#).unwrap();
        let keys: Vec<&str> = e.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["b", "a", "total"]);
        assert_eq!(e[0].1.get(), "1.50000000");
        assert_eq!(
            obj_of(e).text(),
            r#"{"b":1.50000000,"a":{"x":[1]},"total":"2.00"}"#
        );
    }

    #[test]
    fn operations_are_listed_in_ycashd_shape() {
        let o = YOp {
            id: "opid-1".into(),
            status: "executing",
            creation_time: 7,
            error: None,
            result: None,
            secs: 0.0,
            params: json!({"fromaddress": "yqrf1x"}),
            pending: Some("waiting for the next sync".into()),
        };
        let v: Value = serde_json::from_str(&o.status_json().text()).unwrap();
        assert_eq!(v["status"], "pending");
        assert_eq!(v["pending"], "waiting for the next sync");
        assert_eq!(v["method"], "z_sendmany");
        let done = YOp {
            status: "success",
            result: Some(json!({"txid": "t"})),
            pending: None,
            ..o
        };
        let v: Value = serde_json::from_str(&done.status_json().text()).unwrap();
        assert_eq!(v["result"]["txid"], "t");
        assert!(v.get("pending").is_none());
        assert!(done.finished());
    }
}
