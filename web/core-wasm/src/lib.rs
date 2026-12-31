//! yew-web-core: the browser binding of the YEW core (plan `docs/plans/yew-web-plan.md`).
//!
//! Every exported function is a thin `wasm_bindgen` wrapper over the same internals
//! `core/src/api.rs` exposes to Dart (that file is the map: one function here per function
//! there); no wallet logic lives here, the DTO mappings are in [`dto`]. W0.5 bound the private
//! sync; W1a binds the whole surface the shell codes against (the briefing's
//! API-yew-web-core.md): the transparent side (addresses, YED, history), the previews, the one
//! `confirm` that signs and broadcasts (through `gate.rs`, as `api.rs` does), the proving
//! parameters, the vault screens.
//!
//! One wallet per worker: [`open`] keeps the session in a thread-local; a call that needs it
//! takes it out for its duration (a second call meanwhile answers `busy: …`) and puts it back.
//! Every error is a JS `Error` whose message is `<kind>: <detail>` with the kinds of the
//! contract (`busy`, `unsupported`, `network`, `store`, `gate`, `build`, `params`, `invalid`).
//! Amounts cross as decimal strings (zatoshi, cents); heights and counts as numbers.
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use yew_core::build::mint::{ConfirmedTerms, IssuedEstimates, MintError, MintSource};
use yew_core::build::redeem::RedeemBuild;
use yew_core::build::release::ReleaseBuild;
use yew_core::build::terms::ClaimBounds;
use yew_core::build::yec_move;
use yew_core::build::yec_private::{self, YecSendPlan};
use yew_core::build::yed_transfer::{self, YedTransferPreview};
use yew_core::coins::UtxoClass;
use yew_core::gate::{GateError, Validator};
use yew_core::keys;
use yew_core::net::{Availability, CompactClient, NetError, Server, YellowbackClient};
use yew_core::params::{self, Network};
use yew_core::sapling_params::{self, ParamsError};
use yew_core::shielded::{self, ShieldedError, ShieldedProgress, ShieldedSyncReport};
use yew_core::sync::SyncReport;
use yew_core::tx::txid_hex;
use yew_core::wallet::{Wallet, WalletError};

mod dto;

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// A JS `Error` of `"<kind>: <detail>"`.
fn err(kind: &str, detail: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new(&format!("{kind}: {detail}")).into()
}

fn params_err(e: ParamsError) -> JsValue {
    err(e.web_kind(), e)
}

fn net_err(e: NetError) -> JsValue {
    err("network", e)
}

fn shielded_kind(e: &ShieldedError) -> &'static str {
    match e {
        ShieldedError::Params(_) => "params",
        ShieldedError::Address(_) | ShieldedError::Memo(_) => "invalid",
        ShieldedError::Net(_) | ShieldedError::Light(_) => "network",
        ShieldedError::Store(_) | ShieldedError::OtherSeed => "store",
        _ => "build",
    }
}

fn shielded_err(e: ShieldedError) -> JsValue {
    err(shielded_kind(&e), e)
}

/// The contract's kind of a core error (`api.rs`'s `From<WalletError> for YewError`).
fn wallet_err(e: WalletError) -> JsValue {
    err(wallet_kind(&e), e)
}

fn wallet_kind(e: &WalletError) -> &'static str {
    match e {
        WalletError::Gate(_) => "gate",
        WalletError::Net(_) => "network",
        WalletError::Store(_) => "store",
        WalletError::Key(_) => "invalid",
        WalletError::Mint(MintError::BadAmount { .. } | MintError::BadLock { .. }) => "invalid",
        WalletError::Shielded(s) => shielded_kind(s),
        WalletError::Coins(yew_core::coins::CoinError::LinkingNeeded { .. }) => "linking",
        WalletError::Coins(_)
        | WalletError::Tx(_)
        | WalletError::Transfer(_)
        | WalletError::Mint(_)
        | WalletError::Other(_) => "build",
    }
}

/// [`confirm_pq`] after `e`, the broadcast's error for the post-quantum preview `p` it took
/// (`api.rs`'s `pq_send_refused`, `build::pq_send::answer_refusal`). Only the node's own refusal
/// of a shared signature is answered: the send is built again with one signature per input, at
/// `tip` under `branch_id`, and kept under the same id as a rebuilt send, which only
/// [`confirm_rebuilt`] sends; the error is `rebuilt: <notice>`. Where it cannot be built again the
/// error says so beside the server's words. Any other error passes unchanged and nothing is kept.
fn pq_send_refused(
    wallet: &Wallet,
    previews: &mut HashMap<String, Preview>,
    preview_id: String,
    p: &yew_core::build::pq_send::PqSendPreview,
    e: WalletError,
    tip: u64,
    branch_id: u32,
) -> JsValue {
    use yew_core::build::pq_send::{self, RefusalAnswer};
    let side = match p.path {
        yew_core::gate::Path::PqToSapling(_) => pq_send::SaplingSide::loaded(wallet).ok(),
        _ => None,
    };
    match pq_send::answer_refusal(wallet, side.as_ref(), p, e, tip, branch_id) {
        RefusalAnswer::Stands(e) => wallet_err(e),
        RefusalAnswer::Rebuilt(r) => {
            let refusal = err("rebuilt", r.notice());
            previews.insert(preview_id, Preview::PqRebuilt(r));
            refusal
        }
        RefusalAnswer::NotRebuilt { refusal, message } => err(wallet_kind(&refusal), message),
    }
}

/// The post-quantum preview under `preview_id`, taken out for its broadcast. `fee_zat` `None` is
/// [`confirm`]: it never takes a rebuilt send (`rebuilt: <notice>`, the send stays).
/// `Some` is [`confirm_rebuilt`]: the fee the user confirmed must be the rebuilt send's own. An
/// unusual fee needs the acknowledgement of the send that is taken, never another's.
fn take_pq(
    previews: &mut HashMap<String, Preview>,
    preview_id: &str,
    fee_zat: Option<i64>,
    accept_unusual_fee: Option<&str>,
) -> Result<yew_core::build::pq_send::PqSendPreview, JsValue> {
    use yew_core::build::{pq_send, terms};
    let gone = || err("invalid", "This preview is no longer valid. Start again.");
    match (previews.get(preview_id), fee_zat) {
        (Some(Preview::Pq(p)), None) => {
            terms::require_ack(&p.fee_guard, accept_unusual_fee).map_err(wallet_err)?
        }
        (Some(Preview::PqRebuilt(r)), None) => return Err(err("rebuilt", r.notice())),
        (Some(Preview::PqRebuilt(r)), Some(_)) => {
            pq_send::require_rebuilt_fee(r, fee_zat).map_err(|e| err("rebuilt", e))?;
            terms::require_ack(&r.preview.fee_guard, accept_unusual_fee).map_err(wallet_err)?
        }
        _ => return Err(gone()),
    }
    match previews.remove(preview_id) {
        Some(Preview::Pq(p)) => Ok(*p),
        Some(Preview::PqRebuilt(r)) => Ok(r.preview),
        _ => Err(gone()),
    }
}

/// The rebuilt send kept under `preview_id`, as [`pq_send_rebuilt`] returns it.
fn rebuilt_info(previews: &HashMap<String, Preview>, preview_id: &str) -> Result<JsValue, JsValue> {
    match previews.get(preview_id) {
        Some(Preview::PqRebuilt(r)) => to_js(&dto::pq_send_rebuilt(preview_id.to_string(), r)),
        _ => Err(err(
            "invalid",
            "This preview is no longer valid. Start again.",
        )),
    }
}

/// The browser's handling of post-quantum previews around a broadcast ([`take_pq`],
/// [`pq_send_refused`], [`rebuilt_info`]) over a preview map of its own, for the tests that run
/// in the browser (`tests/shared.rs`). Not exported to the page.
#[doc(hidden)]
#[derive(Default)]
pub struct PqPreviewsForTest {
    previews: HashMap<String, Preview>,
}

#[doc(hidden)]
impl PqPreviewsForTest {
    /// Keep `p` under `id`, as a preview call does.
    pub fn hold(&mut self, id: &str, p: yew_core::build::pq_send::PqSendPreview) {
        self.previews
            .insert(id.to_string(), Preview::Pq(Box::new(p)));
    }

    /// [`take_pq`].
    pub fn take(
        &mut self,
        id: &str,
        fee_zat: Option<i64>,
        accept_unusual_fee: Option<&str>,
    ) -> Result<yew_core::build::pq_send::PqSendPreview, JsValue> {
        take_pq(&mut self.previews, id, fee_zat, accept_unusual_fee)
    }

    /// [`pq_send_refused`].
    pub fn refused(
        &mut self,
        wallet: &Wallet,
        id: &str,
        p: &yew_core::build::pq_send::PqSendPreview,
        e: WalletError,
        tip: u64,
        branch_id: u32,
    ) -> JsValue {
        pq_send_refused(
            wallet,
            &mut self.previews,
            id.to_string(),
            p,
            e,
            tip,
            branch_id,
        )
    }

    /// [`rebuilt_info`].
    pub fn rebuilt(&self, id: &str) -> Result<JsValue, JsValue> {
        rebuilt_info(&self.previews, id)
    }

    /// What is kept under `id`: `"pq"`, `"rebuilt"` or nothing.
    pub fn kept(&self, id: &str) -> Option<&'static str> {
        match self.previews.get(id) {
            Some(Preview::Pq(_)) => Some("pq"),
            Some(Preview::PqRebuilt(_)) => Some("rebuilt"),
            _ => None,
        }
    }
}

fn store_err(e: yew_core::store::StoreError) -> JsValue {
    err("store", e)
}

fn to_js(v: &impl Serialize) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(v).map_err(|e| err("invalid", e))
}

/// An amount argument: a decimal string (the contract), a JS integer or a BigInt.
fn amount_arg(v: &JsValue, what: &str) -> Result<i64, JsValue> {
    let bad = || err("invalid", format!("{what}: an integer amount, as a string"));
    if let Some(s) = v.as_string() {
        return s.trim().parse::<i64>().map_err(|_| bad());
    }
    if let Some(n) = v.as_f64() {
        if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
            return Ok(n as i64);
        }
        return Err(bad());
    }
    if let Some(b) = v.dyn_ref::<js_sys::BigInt>() {
        let s = b.to_string(10).map_err(|_| bad())?;
        return String::from(s).parse::<i64>().map_err(|_| bad());
    }
    Err(bad())
}

fn parse_txid(s: &str) -> Result<[u8; 32], JsValue> {
    yew_core::tx::txid_from_hex(s.trim()).map_err(|m| err("invalid", m))
}

fn parse_outpoint(s: &str) -> Result<yew_core::tx::OutPoint, JsValue> {
    let (t, n) = s
        .trim()
        .split_once(':')
        .ok_or_else(|| err("invalid", "an outpoint is txid:n"))?;
    let n: u32 = n
        .parse()
        .map_err(|_| err("invalid", "an outpoint is txid:n"))?;
    Ok(yew_core::tx::OutPoint {
        txid: parse_txid(t)?,
        n,
    })
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// The live connection (`api::Conn`), built lazily from the server.
struct Conn {
    compact: CompactClient,
    validator: Validator,
    availability: Availability,
    branch_id: u32,
    tip: u64,
}

/// A preview waiting for [`confirm`] — the only path that signs and broadcasts.
enum Preview {
    Yec(Box<YecSendPlan>),
    Yed(YedTransferPreview),
    Redeem(RedeemBuild),
    Release(ReleaseBuild),
    /// A send from one of the wallet's post-quantum addresses (`api::pq_send_preview`).
    Pq(Box<yew_core::build::pq_send::PqSendPreview>),
    /// A refused shared send signed again (`build::pq_send::answer_refusal`), under the id of
    /// the refused one: sent only by [`confirm_rebuilt`].
    PqRebuilt(Box<yew_core::build::pq_send::Rebuilt>),
    /// `mint_start`: the carrier is funded and broadcast at confirm (the core's `mint_start`).
    MintStart {
        cents: u64,
        lock_blocks: u32,
        terms: Option<ConfirmedTerms>,
        source: MintSource,
    },
    MintFinish(i64),
    MintSweep(i64),
    Claim {
        vault_txid: [u8; 32],
        bounds: ClaimBounds,
    },
}

struct Session {
    network: Network,
    wallet: Wallet,
    server: Server,
    conn: Option<Conn>,
    previews: HashMap<String, Preview>,
    preview_seq: u64,
    /// The mint estimates the core issued: `mint_start` takes its terms from here (review
    /// YEW-REVIEW-10 L2).
    mint_estimates: IssuedEstimates,
}

thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
    /// A call holds the session (taken out of `SESSION`).
    static BUSY: Cell<bool> = const { Cell::new(false) };
    static PROGRESS: RefCell<ShieldedProgress> = const { RefCell::new(ShieldedProgress {
        scanned_height: 0, tip_height: 0, percent: 0, enhancing: false }) };
    static PROGRESS_CB: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
}

fn take_session() -> Result<Session, JsValue> {
    if BUSY.with(|b| b.get()) {
        return Err(err("busy", "a call is in progress"));
    }
    let s = SESSION
        .with(|s| s.borrow_mut().take())
        .ok_or_else(|| err("invalid", "no wallet is open (open first)"))?;
    BUSY.with(|b| b.set(true));
    Ok(s)
}

fn put_session(s: Session) {
    SESSION.with(|c| *c.borrow_mut() = Some(s));
    BUSY.with(|b| b.set(false));
}

type SessFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, JsValue>> + 'a>>;

/// Run an async `f` with the session taken out (the session is put back whatever `f` returns).
async fn with_session<T>(
    f: impl for<'a> FnOnce(&'a mut Session) -> SessFut<'a, T>,
) -> Result<T, JsValue> {
    let mut s = take_session()?;
    let r = f(&mut s).await;
    put_session(s);
    r
}

/// Run a synchronous `f` with the session borrowed in place.
fn with_session_sync<T>(f: impl FnOnce(&mut Session) -> Result<T, JsValue>) -> Result<T, JsValue> {
    if BUSY.with(|b| b.get()) {
        return Err(err("busy", "a call is in progress"));
    }
    SESSION.with(|c| {
        let mut cell = c.borrow_mut();
        let s = cell
            .as_mut()
            .ok_or_else(|| err("invalid", "no wallet is open (open first)"))?;
        f(s)
    })
}

/// `host:port` and whether it is plain HTTP, from `http://host:port` / `https://host:port`
/// (or a bare `host:port`, TLS unless the network is regtest).
fn parse_server(network: Network, url: &str) -> Result<Server, JsValue> {
    let (plain, rest) = if let Some(r) = url.strip_prefix("http://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (false, r)
    } else {
        (network == Network::Regtest, url)
    };
    Server::parse_for(network, rest.trim_end_matches('/'), plain).map_err(|m| err("invalid", m))
}

fn parse_network(name: &str) -> Result<Network, JsValue> {
    Network::from_name(name).ok_or_else(|| err("invalid", format!("unknown network {name:?}")))
}

/// `api::connect`: the channel, `GetLightdInfo`, the tip, the Yellowback probe.
async fn connect(server: &Server, network: Network) -> Result<Conn, JsValue> {
    let channel = server.connect().await.map_err(net_err)?;
    let mut compact = CompactClient::from_channel(channel.clone());
    let info = compact.lightd_info_for(network).await.map_err(net_err)?;
    let tip = compact
        .latest_height()
        .await
        .map_err(net_err)?
        .max(info.block_height);
    let (validator, availability) = Validator::detect(YellowbackClient::from_channel(channel))
        .await
        .map_err(net_err)?;
    Ok(Conn {
        compact,
        validator,
        availability,
        branch_id: info.branch_id,
        tip,
    })
}

fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// The progress event of the contract: `{phase, pct, height, tip}` to the callback set by
/// [`set_progress_callback`] (and the last tick kept for [`progress`]).
fn emit(phase: &str, pct: u8, height: u64, tip: u64) {
    #[derive(Serialize)]
    struct Ev<'a> {
        phase: &'a str,
        pct: u8,
        height: u64,
        tip: u64,
    }
    PROGRESS_CB.with(|c| {
        if let Some(f) = c.borrow().as_ref() {
            if let Ok(v) = to_js(&Ev {
                phase,
                pct,
                height,
                tip,
            }) {
                let _ = f.call1(&JsValue::NULL, &v);
            }
        }
    });
}

impl Session {
    async fn ensure_conn(&mut self) -> Result<&mut Conn, JsValue> {
        if self.conn.is_none() {
            self.conn = Some(connect(&self.server, self.network).await?);
        }
        Ok(self.conn.as_mut().expect("set above"))
    }

    /// The transparent sync (`api::Open::sync`): connect if needed, the §3.2 loop; a network
    /// error drops the connection so the next call reconnects.
    async fn sync(&mut self) -> Result<SyncReport, JsValue> {
        self.ensure_conn().await?;
        let conn = self.conn.as_mut().expect("connected");
        let r = yew_core::sync::sync(
            &mut self.wallet,
            &mut conn.compact,
            conn.validator.client_mut(),
        )
        .await;
        match r {
            Ok(r) => {
                conn.tip = r.tip;
                conn.branch_id = r.branch_id;
                Ok(r)
            }
            Err(e) => {
                if matches!(e, WalletError::Net(_)) {
                    self.conn = None;
                }
                Err(wallet_err(e))
            }
        }
    }

    /// The private sync after [`Session::sync`] (`api::Open::sync_shielded`).
    async fn sync_shielded(
        &mut self,
        progress: shielded::ProgressFn,
    ) -> Result<ShieldedSyncReport, JsValue> {
        self.ensure_conn().await?;
        let Session {
            wallet,
            server,
            conn,
            ..
        } = self;
        let conn = conn.as_mut().expect("connected");
        yec_private::sync_shielded(wallet, server, &mut conn.compact, progress)
            .await
            .map_err(wallet_err)
    }

    fn synced_tip(&self) -> Result<u64, JsValue> {
        self.wallet
            .store
            .meta_u64("last_synced_height")
            .map_err(store_err)
    }

    fn next_preview_id(&mut self) -> String {
        self.preview_seq += 1;
        format!("z{}", self.preview_seq)
    }

    fn row_status(&self, id: i64) -> Result<dto::MintStatus, JsValue> {
        let m = self
            .wallet
            .store
            .mint(id)
            .map_err(store_err)?
            .ok_or_else(|| err("invalid", format!("no mint with id {id}")))?;
        Ok(dto::mint_status(&m, self.synced_tip()?))
    }

    fn has_prover(&self) -> bool {
        self.wallet
            .shielded
            .as_ref()
            .is_some_and(|s| s.has_prover())
    }

    /// The prover from the Cache API's verified copy when none is loaded (a page reload after
    /// `fetch_params`); `params: …` when the cache is empty.
    async fn ensure_prover(&mut self) -> Result<(), JsValue> {
        if self.has_prover() {
            return Ok(());
        }
        let cached = sapling_params::cached().await.map_err(params_err)?;
        match cached {
            Some((spend, output)) => self
                .wallet
                .shielded_mut()
                .map_err(wallet_err)?
                .set_prover_bytes(&spend, &output)
                .map_err(shielded_err),
            None => Err(err(
                "params",
                "Private sending needs a one-time download of 52 MB (the Sapling proving parameters).",
            )),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Without a wallet
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    version: &'static str,
    server: Option<String>,
    network: Option<&'static str>,
    /// The tip the connection last saw.
    tip: Option<u64>,
    /// The server offers a usable Yellowback service (contract rule 1): YED may be shown.
    yellowback_usable: Option<bool>,
    /// The vault upgrade's branch id in the next block, hex.
    branch_id: Option<String>,
}

/// The core's version and connection state (mirrors `api::status`; no network).
#[wasm_bindgen]
pub async fn status() -> Result<JsValue, JsValue> {
    let st = SESSION.with(|s| {
        let cell = s.borrow();
        let s = cell.as_ref()?;
        Some((
            format!("{}:{}", s.server.host, s.server.port),
            s.network.chain_name(),
            s.conn.as_ref().map(|c| c.tip),
            s.conn.as_ref().map(|c| c.availability.usable()),
            s.conn.as_ref().map(|c| format!("{:08x}", c.branch_id)),
        ))
    });
    to_js(&Status {
        version: concat!(env!("CARGO_PKG_VERSION"), "-wasm"),
        server: st.as_ref().map(|s| s.0.clone()),
        network: st.as_ref().map(|s| s.1),
        tip: st.as_ref().and_then(|s| s.2),
        yellowback_usable: st.as_ref().and_then(|s| s.3),
        branch_id: st.as_ref().and_then(|s| s.4.clone()),
    })
}

/// SQLite on OPFS (the sahpool VFS): once per worker, before `open`. Idempotent.
#[wasm_bindgen]
pub async fn install_storage() -> Result<(), JsValue> {
    shielded::install_storage().await.map_err(shielded_err)
}

/// A new 24-word seed phrase (BIP-39, English).
#[wasm_bindgen]
pub fn new_seed_words() -> Result<String, JsValue> {
    keys::generate_mnemonic(24).map_err(|e| err("invalid", e))
}

/// `GetLatestBlock` of `server_url` (the compact-block cache's tip), without opening a wallet.
#[wasm_bindgen]
pub async fn latest_height(server_url: &str, network: &str) -> Result<u64, JsValue> {
    let network = parse_network(network)?;
    let server = parse_server(network, server_url)?;
    let mut client = CompactClient::connect(&server).await.map_err(net_err)?;
    client.latest_height().await.map_err(net_err)
}

/// Parse an address (`api::validate_address`): for the open wallet's network, or `network`
/// when none is open.
#[wasm_bindgen]
pub fn validate_address(address: &str, network: Option<String>) -> Result<JsValue, JsValue> {
    let open = SESSION.with(|s| s.borrow().as_ref().map(|s| s.network));
    let network = match (open, network) {
        (_, Some(n)) => parse_network(&n)?,
        (Some(n), None) => n,
        (None, None) => return Err(err("invalid", "no wallet is open: name the network")),
    };
    to_js(&dto::validate_address(network, address))
}

// ---------------------------------------------------------------------------------------------
// Open / close / sync
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct Opened {
    network: &'static str,
    /// The default private address (as W0.5).
    address: String,
    #[serde(rename = "addressYe")]
    address_ye: String,
    #[serde(rename = "addressS")]
    address_s: String,
    birthday: Option<u64>,
    vault_activation: Option<u64>,
    registered: bool,
}

/// Open the wallet of `seed_words` on `network` under the OPFS store `yew/<network>/`
/// (the transparent file and, beside it, the private store), connected to `server_url`
/// (gRPC-web). `birthday` 0 = the current tip (a seed this wallet generated). Refuses a store
/// holding another seed. The vault upgrade's activation height is taken from the server
/// (`GetChainInfo`), as the app does.
#[wasm_bindgen]
pub async fn open(
    seed_words: &str,
    birthday: u64,
    server_url: &str,
    network: &str,
) -> Result<JsValue, JsValue> {
    let n = parse_network(network)?;
    let dir = format!("yew/{}", n.chain_name());
    open_at(seed_words, birthday, server_url, network, &dir).await
}

/// [`open`] with the OPFS store directory named (`yew/<network>` is the default; a second
/// wallet, or a restore beside an existing store, takes another).
#[wasm_bindgen]
pub async fn open_at(
    seed_words: &str,
    birthday: u64,
    server_url: &str,
    network: &str,
    store_dir: &str,
) -> Result<JsValue, JsValue> {
    if SESSION.with(|s| s.borrow().is_some()) || BUSY.with(|b| b.get()) {
        return Err(err("invalid", "a wallet is already open (close first)"));
    }
    let network = parse_network(network)?;
    let server = parse_server(network, server_url)?;
    let path = format!(
        "{}/yew-{}.sqlite",
        store_dir.trim_end_matches('/'),
        network.chain_name()
    );
    let words =
        keys::SecretString::new(seed_words.split_whitespace().collect::<Vec<_>>().join(" "));
    let mut wallet = Wallet::open(
        &path,
        network,
        &words,
        "",
        (birthday > 0).then_some(birthday),
    )
    .map_err(|e| match e {
        WalletError::Key(k) => err("invalid", k),
        WalletError::Shielded(ShieldedError::OtherSeed) => err(
            "store",
            "wallet file belongs to another seed (private store)",
        ),
        WalletError::Other(m) => err("store", m),
        other => wallet_err(other),
    })?;
    if birthday == 0 {
        // A seed generated here has no history: the private account starts at the tip
        // (`build::yec_private::sync_shielded`).
        wallet.store.set_meta("new_seed", "1").map_err(store_err)?;
    }
    let conn = connect(&server, network).await?;
    let mut yb = YellowbackClient::from_channel(conn.compact.channel());
    if let Some((_, _, vault)) = yb.chain_info_vault().await.map_err(net_err)? {
        wallet.set_vault_activation(vault).map_err(wallet_err)?;
    }
    let primary = wallet.receive_address(false).map_err(wallet_err)?;
    let sh = wallet.shielded().map_err(wallet_err)?;
    let opened = Opened {
        network: network.chain_name(),
        address: sh.default_address().1,
        // final-run D-1: the YED form as the app's `api::create_wallet` gives it (the Falcon holder
        // once TOK-PQ is in force), never a P2PKH form a sender's node refuses (`bad-yed-holder`)
        address_ye: wallet.yed_receive_address(&primary).0,
        address_s: primary.address_s,
        birthday: (birthday > 0).then_some(birthday),
        vault_activation: sh.vault_activation(),
        registered: sh.registered().map_err(shielded_err)?,
    };
    put_session(Session {
        network,
        wallet,
        server,
        conn: Some(conn),
        previews: HashMap::new(),
        preview_seq: 0,
        mint_estimates: IssuedEstimates::default(),
    });
    to_js(&opened)
}

/// Close the wallet (drops the store handles, the connection and every preview).
#[wasm_bindgen]
pub fn close() {
    SESSION.with(|c| *c.borrow_mut() = None);
    BUSY.with(|b| b.set(false));
}

/// The store directories on this origin, sorted: every directory holding a `yew-<network>.sqlite`
/// (`yew/<network>` is [`open`]'s; `yew/<network>/<n>` the shell's further wallets). Works
/// with or without an open wallet.
#[wasm_bindgen]
pub async fn stores() -> Result<JsValue, JsValue> {
    let files = shielded::storage_files().await.map_err(shielded_err)?;
    let mut dirs: Vec<String> = files
        .iter()
        .filter_map(|f| {
            let (dir, name) = f.rsplit_once('/')?;
            (name.starts_with("yew-") && name.ends_with(".sqlite")).then(|| dir.to_string())
        })
        .collect();
    dirs.sort();
    dirs.dedup();
    to_js(&dirs)
}

/// The files of the store at `store_dir`: the transparent file and its journals and the
/// private store beside it (`shielded/`), never a store nested under it (`<dir>/<n>/…`).
fn store_files(files: &[String], store_dir: &str) -> Vec<String> {
    let dir = store_dir.trim_end_matches('/');
    files
        .iter()
        .filter(|f| {
            let Some(rest) = f.strip_prefix(dir).and_then(|r| r.strip_prefix('/')) else {
                return false;
            };
            rest.starts_with("shielded/")
                || (rest.starts_with("yew-") && !rest.contains('/') && rest.contains(".sqlite"))
        })
        .cloned()
        .collect()
}

/// Forget the store at `store_dir`: closes the open wallet (if any) and deletes the store's
/// files from the browser's storage (the keys are the shell's keystore, not here). Returns the
/// number of files removed (0: no such store). Refused while a call is in progress.
#[wasm_bindgen]
pub async fn forget(store_dir: &str) -> Result<u32, JsValue> {
    if BUSY.with(|b| b.get()) {
        return Err(err("busy", "a call is in progress"));
    }
    close();
    let files = shielded::storage_files().await.map_err(shielded_err)?;
    shielded::delete_storage_files(&store_files(&files, store_dir))
        .await
        .map_err(shielded_err)
}

/// The network of the open wallet.
#[wasm_bindgen]
pub fn network() -> Result<String, JsValue> {
    with_session_sync(|s| Ok(s.network.chain_name().to_string()))
}

/// `f({phase, pct, height, tip})` is called from [`sync`] (phases `connecting`, `scanning`,
/// `shielded`, `memos`, `done`); `null` clears it. Replaces polling [`progress`].
#[wasm_bindgen]
pub fn set_progress_callback(f: Option<js_sys::Function>) {
    PROGRESS_CB.with(|c| *c.borrow_mut() = f);
}

#[derive(Serialize)]
struct SyncResult {
    tip: u64,
    scanned_height: u64,
    blocks: u64,
    outputs: u64,
    received_notes: u64,
    spent_notes: u64,
    reorgs: u64,
    enhanced: u64,
    registered_now: bool,
    sendable: bool,
    millis: u64,
    branch_id: String,
    transactions: u64,
    utxos: u64,
    tokens: u64,
    yellowback: bool,
    /// Why the private sync failed, empty when it succeeded (the transparent sync still
    /// counts: YED and public YEC are synced either way, as `api::sync_now`).
    shielded_message: String,
    /// The server refused the post-quantum addresses (it cannot index them): their balance is
    /// unknown, not 0 (`api::SyncEvent::pq_unindexed`, yew#38 review).
    pq_unindexed: bool,
    /// [`yew_core::sync::PQ_UNINDEXED_NOTE`] while `pq_unindexed`, else empty.
    pq_note: String,
    /// [`yew_core::sync::HISTORY_UNCHECKED_NOTE`] while the history is still to be read once
    /// more, else empty.
    history_note: String,
    /// [`yew_core::sync::SyncReport::behind_note`]: empty unless the server is behind.
    behind_note: String,
}

/// One sync to the server's tip (`api::sync_now`): the transparent side (addresses, YED,
/// vaults), then the private scan (registering the account at the birthday on the first run).
/// Progress goes to the callback meanwhile; the W0.5 fields of the result are kept.
#[wasm_bindgen]
pub async fn sync() -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            emit("connecting", 0, 0, 0);
            let tip = s.ensure_conn().await?.tip;
            emit("scanning", 5, 0, tip);
            let r = s.sync().await?;
            emit("shielded", 10, 0, r.tip);
            let progress: shielded::ProgressFn = Arc::new(|p: ShieldedProgress| {
                PROGRESS.with(|c| *c.borrow_mut() = p);
                // 10..94 while scanning, 97 while reading memos, 99 at the final tick, 100 done.
                if p.enhancing {
                    emit("memos", 97, p.scanned_height, p.tip_height);
                } else if p.percent >= 100 {
                    emit("shielded", 99, p.scanned_height, p.tip_height);
                } else {
                    emit(
                        "shielded",
                        (10 + (p.percent as u32 * 85) / 100) as u8,
                        p.scanned_height,
                        p.tip_height,
                    );
                }
            });
            let z = s.sync_shielded(progress).await;
            let (z, message) = match z {
                Ok(z) => (z, String::new()),
                Err(e) => (
                    ShieldedSyncReport::default(),
                    e.dyn_ref::<js_sys::Error>()
                        .map(|e| String::from(e.message()))
                        .unwrap_or_else(|| format!("{e:?}")),
                ),
            };
            emit("done", 100, r.tip, r.tip);
            to_js(&SyncResult {
                tip: r.tip,
                scanned_height: z.scanned_height,
                blocks: z.blocks,
                outputs: z.outputs,
                received_notes: z.received_notes,
                spent_notes: z.spent_notes,
                reorgs: z.reorgs,
                enhanced: z.enhanced,
                registered_now: z.registered_now,
                sendable: z.sendable,
                millis: z.millis,
                branch_id: format!("{:08x}", r.branch_id),
                transactions: r.transactions as u64,
                utxos: r.utxos as u64,
                tokens: r.tokens as u64,
                yellowback: r.yellowback,
                shielded_message: message,
                pq_unindexed: r.pq_unindexed,
                pq_note: if r.pq_unindexed {
                    yew_core::sync::PQ_UNINDEXED_NOTE.to_string()
                } else {
                    String::new()
                },
                behind_note: r.behind_note(),
                history_note: if r.history_unchecked {
                    yew_core::sync::HISTORY_UNCHECKED_NOTE.to_string()
                } else {
                    String::new()
                },
            })
        })
    })
    .await
}

#[derive(Serialize)]
struct Progress {
    scanned_height: u64,
    tip_height: u64,
    percent: u8,
    enhancing: bool,
}

/// The last private-scan tick of [`sync`] (W0.5 polling; the callback supersedes it).
#[wasm_bindgen]
pub fn progress() -> Result<JsValue, JsValue> {
    let p = PROGRESS.with(|c| *c.borrow());
    to_js(&Progress {
        scanned_height: p.scanned_height,
        tip_height: p.tip_height,
        percent: p.percent,
        enhancing: p.enhancing,
    })
}

// ---------------------------------------------------------------------------------------------
// Balances, addresses, history
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct Balance {
    total_zat: u64,
    spendable_zat: u64,
    pending_change_zat: u64,
    pending_incoming_zat: u64,
    scanned_height: u64,
    tip_height: u64,
    sendable: bool,
    registered: bool,
}

/// The private balance from the store (no network; W0.5).
#[wasm_bindgen]
pub fn shielded_balance() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let b = s
            .wallet
            .shielded()
            .map_err(wallet_err)?
            .balance()
            .map_err(shielded_err)?;
        to_js(&Balance {
            total_zat: b.total_zat,
            spendable_zat: b.spendable_zat,
            pending_change_zat: b.pending_change_zat,
            pending_incoming_zat: b.pending_incoming_zat,
            scanned_height: b.scanned_height,
            tip_height: b.tip_height,
            sendable: b.sendable,
            registered: b.registered,
        })
    })
}

/// Every balance from the store (no network; `api::balances`): public YEC, the fee reserve,
/// YED, the price at the last sync, the private balance.
#[wasm_bindgen]
pub fn balances() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let b = s.wallet.balances().map_err(wallet_err)?;
        let held = s
            .wallet
            .store
            .utxos()
            .map_err(store_err)?
            .iter()
            .filter(|u| u.class == UtxoClass::Held)
            .count() as u64;
        let z = match s.wallet.shielded.as_ref() {
            Some(sh) => sh.balance().map_err(shielded_err)?,
            None => Default::default(),
        };
        let staged = yew_core::build::mint::staged_for_mint_zat(&s.wallet).map_err(wallet_err)?;
        to_js(&dto::balances(
            &b,
            &z,
            held,
            s.synced_tip()?,
            staged,
            s.wallet.terms_refused(),
            multisig_total(&s.wallet)?,
        ))
    })
}

/// The address at the first valid diversifier index at or after `index` (`api::shielded_pair`).
fn shielded_pair(w: &Wallet, index: u64) -> Result<dto::AddressPair, JsValue> {
    let sh = w.shielded().map_err(wallet_err)?;
    let (j, address) = if index == 0 {
        sh.default_address()
    } else {
        sh.address_at(index).map_err(shielded_err)?
    };
    Ok(dto::AddressPair {
        ye: String::new(),
        s: String::new(),
        path: format!("m/32'/347'/0' diversifier {j}"),
        covered_by_seed: true,
        address,
        kind: "shielded".into(),
    })
}

/// The receive address of `kind` (`api::receive_address`, `fresh` false).
fn receive_pair(w: &Wallet, kind: &str) -> Result<dto::AddressPair, JsValue> {
    match kind {
        "shielded" => {
            let index = w.store.meta_u64("sapling_diversifier").map_err(store_err)?;
            shielded_pair(w, index)
        }
        "transparent" | "yed" => {
            let row = w.receive_address(false).map_err(wallet_err)?;
            // final-run D-1 (TOK-PQ): YED is received by the Falcon holder paired with this key
            // once Falcon is in force (mainnet and testnet from the first block), as the app's
            // `api::receive_address`; YEC goes to the `s…` form
            let (ye, falcon) = w.yed_receive_address(&row);
            Ok(dto::AddressPair {
                address: if kind == "yed" {
                    ye.clone()
                } else {
                    row.address_s.clone()
                },
                kind: kind.into(),
                ye,
                s: row.address_s,
                path: if falcon {
                    format!("m/44'/347'/0'/{}/{} (Falcon holder)", row.chain, row.index)
                } else {
                    format!("m/44'/347'/0'/{}/{}", row.chain, row.index)
                },
                covered_by_seed: true,
            })
        }
        // beta2 D-8, D-9: the post-quantum plain-YEC forms paired with the receive key
        // (`api::receive_address`, `ReceiveKind::PqFalcon` / `PqSlh`): the scheme is in the prefix
        "pq_falcon" | "pq_slh" => {
            let row = w.receive_address(false).map_err(wallet_err)?;
            let (id, name) = if kind == "pq_falcon" {
                (
                    w.falcon_holder_id(&row)
                        .ok_or_else(|| err("build", "this key has no post-quantum pair"))?,
                    "FN-DSA-512",
                )
            } else {
                (w.pq_owner_id(row.index), "SLH-DSA-SHA2-128s")
            };
            let address = keys::encode_pq_yec(w.network, &id)
                .ok_or_else(|| err("build", "the scheme has no address version"))?;
            Ok(dto::AddressPair {
                ye: String::new(),
                s: row.address_s.clone(),
                path: format!("m/44'/347'/0'/{}/{} ({name})", row.chain, row.index),
                covered_by_seed: true,
                address,
                kind: kind.into(),
            })
        }
        // beta7: the Bonsai address of the receive key, on the test networks from Bonsai's
        // first-use height only (`api::receive_address`, `ReceiveKind::PqBonsai`)
        "pq_bonsai" => {
            let tip = w.store.meta_u64("last_synced_height").map_err(store_err)?;
            w.bonsai_usable_after(tip).map_err(wallet_err)?;
            let row = w.receive_address(false).map_err(wallet_err)?;
            Ok(dto::AddressPair {
                ye: String::new(),
                s: row.address_s.clone(),
                path: format!("m/44'/347'/0'/{}/{} (Bonsai)", row.chain, row.index),
                covered_by_seed: true,
                address: w.bonsai_address(row.index).map_err(wallet_err)?,
                kind: kind.into(),
            })
        }
        // the shared address saved last; none before its account file was saved
        "multisig" => {
            let a = multisig_infos(w)?
                .into_iter()
                .rfind(|a| a.saved)
                .ok_or_else(|| err("invalid", MULTISIG_SAVE_FIRST))?;
            Ok(dto::AddressPair {
                ye: String::new(),
                s: String::new(),
                path: format!("shared address ({} of {})", a.k, a.n),
                covered_by_seed: false,
                address: a.address,
                kind: kind.into(),
            })
        }
        other => Err(err(
            "invalid",
            format!("receive kind {other:?}: shielded, transparent, yed, pq_falcon, pq_slh, pq_bonsai or multisig"),
        )),
    }
}

/// The receive address of `kind` (`shielded` — the default, as W0.5 —, `transparent` or
/// `yed`): the first unused external address for the transparent kinds, the private address
/// last handed out by [`new_shielded_address`] (or the default one) for `shielded`.
#[wasm_bindgen]
pub fn receive_address(kind: Option<String>) -> Result<String, JsValue> {
    with_session_sync(|s| {
        Ok(receive_pair(&s.wallet, kind.as_deref().unwrap_or("shielded"))?.address)
    })
}

/// [`receive_address`] with both forms, the path and the seed coverage (`api::AddressPair`).
#[wasm_bindgen]
pub fn receive_address_info(kind: Option<String>) -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        to_js(&receive_pair(
            &s.wallet,
            kind.as_deref().unwrap_or("shielded"),
        )?)
    })
}

/// A new diversified private address of the same account (`api::new_shielded_address`):
/// remembered, so `receive_address("shielded")` shows it until the next one.
#[wasm_bindgen]
pub fn new_shielded_address() -> Result<String, JsValue> {
    with_session_sync(|s| {
        let last = s
            .wallet
            .store
            .meta_u64("sapling_diversifier")
            .map_err(store_err)?;
        let start = if last == 0 {
            s.wallet.shielded().map_err(wallet_err)?.default_address().0 + 1
        } else {
            last + 1
        };
        let pair = shielded_pair(&s.wallet, start)?;
        let j: u64 = pair
            .path
            .rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(start);
        s.wallet
            .store
            .set_meta("sapling_diversifier", &j.to_string())
            .map_err(store_err)?;
        Ok(pair.address)
    })
}

/// Every transparent address of the wallet (`api::addresses`; Settings → export a key).
#[wasm_bindgen]
pub fn addresses() -> Result<JsValue, JsValue> {
    with_session_sync(|s| to_js(&address_pairs(&s.wallet)?))
}

/// Every transparent address with its YED form (`api::addresses`): the Falcon holder of an HD
/// key once TOK-PQ is in force (final-run D-1); the P2PKH `yb…` form is the WIF export's only.
fn address_pairs(w: &Wallet) -> Result<Vec<dto::AddressPair>, JsValue> {
    Ok(w.addresses()
        .map_err(wallet_err)?
        .into_iter()
        .map(|r| {
            let hd = r.hd_chain().is_some();
            let (ye, holder) = w.yed_receive_address(&r);
            dto::AddressPair {
                address: r.address_s.clone(),
                kind: "transparent".into(),
                ye,
                s: r.address_s,
                path: match (hd, holder) {
                    (true, true) => {
                        format!("m/44'/347'/0'/{}/{} (Falcon holder)", r.chain, r.index)
                    }
                    (true, false) => format!("m/44'/347'/0'/{}/{}", r.chain, r.index),
                    _ => "imported".into(),
                },
                covered_by_seed: hd,
            }
        })
        .collect())
}

/// The receive address of `kind` and every transparent address (as [`receive_address_info`] and
/// [`addresses`] answer them) for a wallet opened outside a session: tests/receive.rs holds the
/// shell's YED forms to the app's without a server. Not a page API.
#[doc(hidden)]
pub fn address_forms_of(w: &Wallet, kind: &str) -> Result<(JsValue, JsValue), JsValue> {
    Ok((to_js(&receive_pair(w, kind)?)?, to_js(&address_pairs(w)?)?))
}

/// One page of 50 history rows, pending first then newest first (`api::history`; the private
/// rows merged in). In the browser the private query closes and reopens the store handles.
#[wasm_bindgen]
pub fn history(page: u32) -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let all = s.wallet.store.history().map_err(store_err)?;
        let z = match s.wallet.shielded.as_mut() {
            Some(sh) => sh.history().map_err(shielded_err)?,
            None => Vec::new(),
        };
        to_js(&dto::history_page(&all, &z, page))
    })
}

// ---------------------------------------------------------------------------------------------
// The proving parameters
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct ParamsStatus {
    present: bool,
    bytes: u64,
    needed: u64,
    /// A prover is loaded in this session (a confirm needs no cache read).
    loaded: bool,
}

/// Where the proving parameters stand (`api::params_status`): the Cache API's verified copy,
/// or the prover loaded in this session.
#[wasm_bindgen]
pub async fn params_status() -> Result<JsValue, JsValue> {
    let loaded = with_session_sync(|s| Ok(s.has_prover()))?;
    let present = loaded
        || sapling_params::cached()
            .await
            .map_err(params_err)?
            .is_some();
    let bytes = if present {
        sapling_params::TOTAL_BYTES
    } else {
        0
    };
    to_js(&ParamsStatus {
        present,
        bytes,
        needed: sapling_params::TOTAL_BYTES - bytes,
        loaded,
    })
}

/// Fetch the Sapling proving parameters (52 MB) into the Cache API — from `sources` (base
/// URLs ending in `/`; when empty, this page's own server at `/sapling-params/`,
/// `sapling_params::WEB_DEFAULT_SOURCES`) — verify them against the
/// pinned SHA-256s and load the prover (`api::download_params`; `sapling_params::fetch_with`).
/// `f({bytesDone, bytesTotal, name})` before and after each file and with each MiB of it. A
/// rejected file is not cached. Must run before a private send or shield is confirmed.
/// [`cancel_params`] ends it, and a server that sends nothing for
/// `sapling_params::STALL_SECONDS`, or needs more than `LIMIT_SECONDS` in all.
#[wasm_bindgen]
pub async fn fetch_params(f: Option<js_sys::Function>, sources: JsValue) -> Result<(), JsValue> {
    let sources: Vec<String> = if sources.is_undefined() || sources.is_null() {
        Vec::new()
    } else {
        serde_wasm_bindgen::from_value(sources)
            .map_err(|e| err("invalid", format!("sources: an array of base URLs: {e}")))?
    };
    with_session(|s| {
        Box::pin(async move {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Ev<'a> {
                bytes_done: u64,
                bytes_total: u64,
                name: &'a str,
            }
            let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
            let (spend, output) = sapling_params::fetch_with(&refs, |name, done, total| {
                if let Some(f) = &f {
                    if let Ok(v) = to_js(&Ev {
                        bytes_done: done,
                        bytes_total: total,
                        name,
                    }) {
                        let _ = f.call1(&JsValue::NULL, &v);
                    }
                }
            })
            .await
            .map_err(params_err)?;
            s.wallet
                .shielded_mut()
                .map_err(wallet_err)?
                .set_prover_bytes(&spend, &output)
                .map_err(shielded_err)
        })
    })
    .await
}

/// End the [`fetch_params`] in progress, if any: it answers that the download was cancelled. It
/// takes no session, so it is not refused as `busy` while that call runs.
#[wasm_bindgen]
pub fn cancel_params() {
    sapling_params::cancel_fetch();
}

// ---------------------------------------------------------------------------------------------
// Previews
// ---------------------------------------------------------------------------------------------

/// Plan a YEC send (`api::send_yec_preview`): after a sync of both pools, funded privacy first
/// (a `ys1…` recipient from private notes, with an optional memo; a transparent one from
/// private notes when they cover it — `revealsShielded` —, else from public YEC). A public
/// preview is signed already; a private one is proved and signed at [`confirm`]. A post-quantum
/// recipient is paid from public YEC only (the browser has no private → post-quantum builder):
/// short of it while private YEC exists, the answer is `unsupported:` with the reason. Public
/// funding takes one public address's coins; when only several together cover the send the
/// answer is `linking:` with the reason, and `allow_linking` (the user's go-ahead, beta2 D-5)
/// combines them.
#[wasm_bindgen]
pub async fn send_yec_preview(
    to: String,
    zat: JsValue,
    memo: Option<String>,
    allow_linking: Option<bool>,
) -> Result<JsValue, JsValue> {
    let zat = amount_arg(&zat, "zat")?;
    with_session(|s| {
        Box::pin(async move {
            let r = s.sync().await?;
            let shielded = s.sync_shielded(yec_private::no_progress()).await;
            if yew_core::shielded_keys::is_sapling_address(s.network, to.trim()) {
                shielded?;
            }
            let plan = yec_private::plan_yec_send(
                &mut s.wallet,
                &to,
                zat,
                false,
                allow_linking.unwrap_or(false),
                memo.as_deref(),
                r.tip,
                r.branch_id,
            )
            .map_err(|e| {
                // review YEW-REVIEW-10 L4: the browser pays a post-quantum address from public
                // coins only; short of them with private YEC, say why instead of "insufficient"
                if yec_private::pq_recipient_needs_private(&s.wallet, &to, &e) {
                    err("unsupported", yec_private::PQ_FROM_PRIVATE_UNAVAILABLE)
                } else {
                    wallet_err(e)
                }
            })?;
            let id = match &plan.funding {
                yec_private::Funding::Transparent(p) => txid_hex(&p.txid),
                _ => s.next_preview_id(),
            };
            let out = dto::yec_preview(id.clone(), &plan, r.yec.1, s.has_prover());
            s.previews.insert(id, Preview::Yec(Box::new(plan)));
            to_js(&out)
        })
    })
    .await
}

/// The wallet's post-quantum addresses that hold spendable plain YEC, largest first
/// (`api::pq_sources`; the send screen's and the mint's source chooser). Empty on a server
/// that indexes no post-quantum address.
#[wasm_bindgen]
pub fn pq_sources() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let out: Vec<dto::PqSource> = yew_core::build::pq_send::pq_balances(&s.wallet)
            .map_err(wallet_err)?
            .into_iter()
            .map(|b| dto::PqSource {
                address: b.address,
                scheme: b.scheme,
                scheme_name: keys::pq_scheme_name(b.scheme)
                    .unwrap_or("unknown")
                    .to_string(),
                balance_zat: dto::amt(b.balance),
            })
            .collect();
        to_js(&out)
    })
}

/// The wallet's mining rewards (coinbase outputs; `api::mining_rewards`, beta4), oldest first,
/// as of the last sync: in no balance and no ordinary send.
#[wasm_bindgen]
pub fn mining_rewards() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let tip = s
            .wallet
            .store
            .meta_u64("last_synced_height")
            .map_err(|e| err("store", e))?;
        let out: Vec<dto::MiningReward> = s
            .wallet
            .spendable_utxos()
            .map_err(wallet_err)?
            .into_iter()
            .filter(|u| u.class.is_coinbase())
            .map(|u| dto::MiningReward {
                address: u.address.clone(),
                post_quantum: u.class == UtxoClass::PqCoinbase,
                outpoint: format!("{}:{}", txid_hex(&u.outpoint.txid), u.outpoint.n),
                value_zat: dto::amt(u.value),
                height: u.height,
                matures_in: yew_core::coins::coinbase_matures_in(u.height, tip),
            })
            .collect();
        to_js(&out)
    })
}

/// "Move to Sapling" for the mature mining rewards of the own address `from` (beta4), at the
/// exact amount, no change; confirm with [`confirm`]. A public (`s…`) address's are shielded
/// (`api::reward_shield_preview`, proved at confirm). A post-quantum address's (FN-DSA-512 or
/// SLH-DSA) are planned, signed and proved here with the prover loaded from the cached
/// parameters (one Sapling output proof; `params: …` when the cache is empty: [`fetch_params`]
/// first), the same transaction the app builds (`api::pq_reward_move_preview`), returned as a
/// post-quantum send preview.
#[wasm_bindgen]
pub async fn reward_move_preview(from: String) -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            if keys::parse_pq_yec_address(s.network, from.trim()).is_ok() {
                s.ensure_prover().await?;
                let r = s.sync().await?;
                s.sync_shielded(yec_private::no_progress()).await?;
                let to = s.wallet.shielded().map_err(wallet_err)?.default_address().1;
                let side =
                    yew_core::build::pq_send::SaplingSide::loaded(&s.wallet).map_err(wallet_err)?;
                let p = yew_core::build::pq_send::build_pq_reward_move(
                    &s.wallet,
                    &side,
                    &from,
                    &to,
                    r.tip,
                    r.branch_id,
                )
                .map_err(wallet_err)?;
                let id = format!("q{}", txid_hex(&p.txid));
                let out = dto::pq_send_preview(id.clone(), &p);
                s.previews.insert(id, Preview::Pq(Box::new(p)));
                return to_js(&out);
            }
            let r = s.sync().await?;
            s.sync_shielded(yec_private::no_progress()).await?;
            let plan = yec_move::plan_reward_shield(&s.wallet, &from, r.tip).map_err(wallet_err)?;
            let id = s.next_preview_id();
            let out = dto::yec_preview(id.clone(), &plan, r.yec.1, s.has_prover());
            s.previews.insert(id, Preview::Yec(Box::new(plan)));
            to_js(&out)
        })
    })
    .await
}

/// The shapes the app supports that the browser build cannot run, each with a one-line reason
/// (beta2 D-8). The screens hide them; the core refuses them anyway.
#[wasm_bindgen]
pub fn unavailable_shapes() -> Result<JsValue, JsValue> {
    const APP_ONLY: &str = "Not available in the browser: this send needs the wallet's combined private and post-quantum builder, which only the app has. Use the app.";
    to_js(&[
        dto::Unavailable {
            shape: "pq_to_private",
            reason: APP_ONLY,
        },
        dto::Unavailable {
            shape: "private_to_pq",
            reason: APP_ONLY,
        },
        dto::Unavailable {
            shape: "mint_from_private",
            reason: "Not available in the browser: funding a mint from the private balance needs the wallet's combined private and post-quantum builder, which only the app has. Use the app.",
        },
    ])
}

/// Plan and sign a send of `zat` from the own post-quantum address `from` to `to` (an `s…` or
/// a post-quantum address), after a sync (`api::pq_send_preview`, `build::pq_send`). A private
/// (`ys1…`) recipient is refused here: the browser build has no builder for it (native only). Nothing is
/// broadcast; [`confirm`] sends it through both gate layers.
#[wasm_bindgen]
pub async fn pq_send_preview(from: String, to: String, zat: JsValue) -> Result<JsValue, JsValue> {
    let zat = amount_arg(&zat, "zat")?;
    with_session(|s| {
        Box::pin(async move {
            if yew_core::shielded_keys::is_sapling_address(s.network, to.trim()) {
                return Err(err(
                    "unsupported",
                    "Sending from a post-quantum address to a private (ys1…) address is not available in the browser (the app has it).",
                ));
            }
            let r = s.sync().await?;
            let p = yew_core::build::pq_send::build_pq_send(
                &s.wallet,
                &from,
                &to,
                zat,
                r.tip,
                r.branch_id,
            )
            .map_err(wallet_err)?;
            let id = format!("q{}", txid_hex(&p.txid));
            let out = dto::pq_send_preview(id.clone(), &p);
            s.previews.insert(id, Preview::Pq(Box::new(p)));
            to_js(&out)
        })
    })
    .await
}

/// Automatic funding from post-quantum YEC (`api::pq_send_preview_auto`, UX plan D3a), after a
/// sync: the first own address, Falcon, then SLH-DSA, then Bonsai, largest first, that holds more
/// than `zat`, paying its own fee with change back to it. `null` when none does. A private
/// (`ys1…`) recipient is refused as in [`pq_send_preview`].
#[wasm_bindgen]
pub async fn pq_send_preview_auto(to: String, zat: JsValue) -> Result<JsValue, JsValue> {
    let zat = amount_arg(&zat, "zat")?;
    with_session(|s| {
        Box::pin(async move {
            if yew_core::shielded_keys::is_sapling_address(s.network, to.trim()) {
                return Err(err(
                    "unsupported",
                    "Sending from a post-quantum address to a private (ys1…) address is not available in the browser (the app has it).",
                ));
            }
            let r = s.sync().await?;
            let Some(p) = yew_core::build::pq_send::build_pq_send_automatic(
                &s.wallet, None, &to, zat, r.tip, r.branch_id,
            )
            .map_err(wallet_err)?
            else {
                return Ok(JsValue::NULL);
            };
            let id = format!("q{}", txid_hex(&p.txid));
            let out = dto::pq_send_preview(id.clone(), &p);
            s.previews.insert(id, Preview::Pq(Box::new(p)));
            to_js(&out)
        })
    })
    .await
}

/// Plan a move between the wallet's own public and private balances
/// (`api::move_preview`): `to_private` shields public YEC (never the reserve or anything YED),
/// `to_public` unshields to the wallet's own public address. `zat` `null` = everything that
/// direction can move. Both prove at [`confirm`]. `to_private` takes one public address's coins
/// unless `allow_linking` (the go-ahead after a `linking:` refusal, beta2 D-5).
#[wasm_bindgen]
pub async fn move_preview(
    direction: String,
    zat: JsValue,
    allow_linking: Option<bool>,
) -> Result<JsValue, JsValue> {
    let zat = if zat.is_undefined() || zat.is_null() {
        None
    } else {
        Some(amount_arg(&zat, "zat")?)
    };
    let direction = match direction.as_str() {
        "to_private" => yec_move::Direction::ToPrivate,
        "to_public" => yec_move::Direction::ToPublic,
        other => {
            return Err(err(
                "invalid",
                format!("direction {other:?}: to_private or to_public"),
            ))
        }
    };
    with_session(|s| {
        Box::pin(async move {
            let r = s.sync().await?;
            s.sync_shielded(yec_private::no_progress()).await?;
            let plan = yec_move::plan_move(
                &mut s.wallet,
                direction,
                zat,
                allow_linking.unwrap_or(false),
                r.tip,
            )
            .map_err(wallet_err)?;
            let id = s.next_preview_id();
            let out = dto::yec_preview(id.clone(), &plan, r.yec.1, s.has_prover());
            s.previews.insert(id, Preview::Yec(Box::new(plan)));
            to_js(&out)
        })
    })
    .await
}

/// Build and sign a YED send of `cents` to `to` (`api::send_yed_preview`), after a sync, and
/// dry-run it on the node. Nothing is broadcast.
#[wasm_bindgen]
pub async fn send_yed_preview(to: String, cents: JsValue) -> Result<JsValue, JsValue> {
    let cents = amount_arg(&cents, "cents")?;
    with_session(|s| {
        Box::pin(async move {
            let r = s.sync().await?;
            let min = params::FEE_ZAT + 2 * params::TOKEN_VALUE;
            if r.yec.0 + r.yec.1 < min {
                return Err(err(
                    "build",
                    format!(
                        "You need about {}.{:08} YEC to send YED. Receive YEC first.",
                        min / 100_000_000,
                        min % 100_000_000
                    ),
                ));
            }
            let recips = [(to, cents.max(0) as u64)];
            let p = yed_transfer::build_yed_transfer(&s.wallet, &recips, r.tip, r.branch_id)
                .map_err(wallet_err)?;
            let conn = s.ensure_conn().await?;
            let yb = conn
                .validator
                .client_mut()
                .ok_or_else(|| err("gate", GateError::YellowbackAbsent))?;
            let v = yed_transfer::preview_dry_run(yb, &p)
                .await
                .map_err(wallet_err)?;
            let id = txid_hex(&p.txid);
            let out = dto::yed_preview(id.clone(), &p, &v);
            // a refused preview cannot be confirmed, nor the same one from before (it has the same id):
            // its coins would be held for nothing
            if out.dry_run.accepted {
                s.previews.insert(id, Preview::Yed(p));
            } else {
                s.previews.remove(&id);
            }
            to_js(&out)
        })
    })
    .await
}

/// Whether a mint can be made now (`api::mint_availability`; connects, no sync).
#[wasm_bindgen]
pub async fn mint_availability() -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            s.ensure_conn().await?;
            let Session { wallet, conn, .. } = s;
            let conn = conn.as_mut().expect("connected");
            let g = wallet
                .mint_gate(&mut conn.validator)
                .await
                .map_err(wallet_err)?;
            to_js(&dto::mint_availability(&g, wallet.network))
        })
    })
    .await
}

fn cents_arg(cents: &JsValue) -> Result<u64, JsValue> {
    let c = amount_arg(cents, "cents")?;
    if c <= 0 || c > u32::MAX as i64 {
        return Err(err("invalid", "Enter an amount in dollars to mint."));
    }
    Ok(c as u64)
}

/// The mint estimate after a sync (`api::mint_estimate`): collateral, fees, payee, heights,
/// term class, attestor seqs, and the carrier funding's fee from the source `from` (empty or
/// absent = the public balance; a post-quantum address of the wallet). Nothing is signed. The
/// core keeps the estimate and answers its `estimateId`, the only thing `mint_start` takes.
#[wasm_bindgen]
pub async fn mint_estimate(
    cents: JsValue,
    lock_blocks: u32,
    from: Option<String>,
) -> Result<JsValue, JsValue> {
    let cents = cents_arg(&cents)?;
    let from = from.unwrap_or_default();
    with_session(|s| {
        Box::pin(async move {
            let source = mint_source_of(s.network, &from)?;
            let r = s.sync().await?;
            let Session {
                wallet,
                conn,
                mint_estimates,
                ..
            } = s;
            let conn = conn.as_mut().expect("connected");
            let e = wallet
                .mint_estimate(&mut conn.validator, cents, lock_blocks, r.tip, source)
                .await
                .map_err(wallet_err)?;
            let id = mint_estimates.issue(&e);
            to_js(&dto::mint_estimate(&e, &from, id))
        })
    })
    .await
}

/// The mint source `from` names (`api::mint_source_of`): empty = the public (ECC) balance, else
/// one of the wallet's post-quantum addresses. The private balance (`private`) is the app's: the
/// browser build has no builder for it (native only).
fn mint_source_of(network: Network, from: &str) -> Result<MintSource, JsValue> {
    let from = from.trim();
    if from.is_empty() {
        return Ok(MintSource::Ecc);
    }
    if from == "private" {
        return Err(err(
            "unsupported",
            "Funding a mint from the private balance is not available in the browser (the app has it).",
        ));
    }
    let id = keys::parse_pq_yec_address(network, from).map_err(|_| {
        err(
            "invalid",
            "Fund the mint from your public balance or one of your post-quantum (sqf…/sqs…) addresses.",
        )
    })?;
    yew_core::build::mint::no_bonsai_source(&id).map_err(|e| err("invalid", e.to_string()))?;
    Ok(MintSource::Pq(id))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MintStartPreview {
    preview_id: String,
    cents: String,
    lock_blocks: u32,
}

/// Stage a mint (`api::mint_start`): [`confirm`] verifies the bundle, funds the carrier through
/// the gate and records the row (`CARRIER_SENT`; `mintId` in the confirm's result). The page
/// passes only `estimateId`, the id [`mint_estimate`] answered, and `acks`
/// `{acceptUnusualFee?, acceptUnusualCarrierFee?}`, the acknowledgement tokens that estimate
/// issued (review YEW-REVIEW-10 L2). The amount, the lock, the terms the start re-checks (a server
/// answer that differs is refused at confirm: `terms-changed`, audit G-2), the carrier fee the
/// funding may not exceed and the source (beta2 D-3) are all the core's stored estimate's. An id
/// the core did not issue is refused.
#[wasm_bindgen]
pub fn mint_start(estimate_id: String, acks: JsValue) -> Result<JsValue, JsValue> {
    #[derive(Default, serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Acks {
        #[serde(default)]
        accept_unusual_fee: Option<String>,
        #[serde(default)]
        accept_unusual_carrier_fee: Option<String>,
    }
    let acks: Acks = if acks.is_undefined() || acks.is_null() {
        Acks::default()
    } else {
        serde_wasm_bindgen::from_value(acks).map_err(|e| err("invalid", format!("acks: {e}")))?
    };
    with_session_sync(|s| {
        let (preview, cents, lock_blocks) = mint_start_preview(
            &s.mint_estimates,
            &estimate_id,
            acks.accept_unusual_fee,
            acks.accept_unusual_carrier_fee,
        )?;
        let id = s.next_preview_id();
        s.previews.insert(id.clone(), preview);
        to_js(&MintStartPreview {
            preview_id: id,
            cents: dto::amt(cents as i64),
            lock_blocks,
        })
    })
}

/// The staged start for an issued estimate (review YEW-REVIEW-10 L2): everything from the
/// stored estimate, the acknowledgement tokens from the page. Refused for an id the core did
/// not issue (or no longer keeps).
fn mint_start_preview(
    issued: &IssuedEstimates,
    estimate_id: &str,
    accept_unusual_fee: Option<String>,
    accept_unusual_carrier_fee: Option<String>,
) -> Result<(Preview, u64, u32), JsValue> {
    let e = issued.get(estimate_id).ok_or_else(|| {
        err(
            "invalid",
            "This estimate is no longer valid. Estimate the mint again.",
        )
    })?;
    Ok((
        Preview::MintStart {
            cents: e.cents,
            lock_blocks: e.lock_blocks,
            terms: Some(e.confirmed_terms(accept_unusual_fee, accept_unusual_carrier_fee)),
            source: e.source,
        },
        e.cents,
        e.lock_blocks,
    ))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MintStepPreview {
    preview_id: String,
    mint_id: i64,
    row: dto::MintStatus,
}

/// Stage the MINT (or a claim row's CLAIM) over a confirmed carrier (`api::mint_finish`):
/// [`confirm`] syncs, sends it through both gate layers and answers the row (`MAIN_SENT`).
#[wasm_bindgen]
pub fn mint_finish(mint_id: i64) -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let row = s.row_status(mint_id)?;
        let id = s.next_preview_id();
        s.previews.insert(id.clone(), Preview::MintFinish(mint_id));
        to_js(&MintStepPreview {
            preview_id: id,
            mint_id,
            row,
        })
    })
}

/// Stage the sweep of a `LAPSED` row's carrier (`api::mint_sweep`); [`confirm`] broadcasts.
#[wasm_bindgen]
pub fn mint_sweep(mint_id: i64) -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let row = s.row_status(mint_id)?;
        let id = s.next_preview_id();
        s.previews.insert(id.clone(), Preview::MintSweep(mint_id));
        to_js(&MintStepPreview {
            preview_id: id,
            mint_id,
            row,
        })
    })
}

/// Every two-step row (mints and claims), oldest first (`api::mints`; no network).
#[wasm_bindgen]
pub fn mints() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let tip = s.synced_tip()?;
        let rows: Vec<dto::MintStatus> = s
            .wallet
            .mints()
            .map_err(wallet_err)?
            .iter()
            .map(|m| dto::mint_status(m, tip))
            .collect();
        to_js(&rows)
    })
}

/// The vaults this wallet owns as the last sync left them (`api::vaults`; no network).
#[wasm_bindgen]
pub fn vaults() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let tip = s.synced_tip()?;
        let price = s.wallet.balances().map_err(wallet_err)?.price_micro_usd;
        let claim_price = match s.wallet.store.meta_u64("claim_price_micro_usd") {
            Ok(p) if p > 0 => Some(p as i64),
            _ => None,
        };
        let price = claim_price.or(price);
        let mints = s.wallet.mints().map_err(wallet_err)?;
        let now = now_secs();
        let rows: Vec<dto::VaultSummary> = s
            .wallet
            .vaults()
            .map_err(wallet_err)?
            .iter()
            .map(|v| dto::vault_summary(v, tip, price, s.network, &mints, now))
            .collect();
        to_js(&rows)
    })
}

/// Build and sign the REDEEM of an own `ACTIVE` vault at or past `lockHeight`, or the release
/// of a `VOID` one, after a sync (`api::redeem_preview`). Nothing is broadcast.
#[wasm_bindgen]
pub async fn redeem_preview(vault_txid: String) -> Result<JsValue, JsValue> {
    let txid = parse_txid(&vault_txid)?;
    with_session(|s| {
        Box::pin(async move {
            let r = s.sync().await?;
            let p = {
                let Session { wallet, conn, .. } = &mut *s;
                let conn = conn.as_mut().expect("connected");
                wallet
                    .redeem_preview(&mut conn.validator, &txid, r.tip, r.branch_id)
                    .await
                    .map_err(wallet_err)?
            };
            let id = txid_hex(&p.txid);
            let out = dto::redeem_preview(id.clone(), &p);
            s.previews.insert(id, Preview::Redeem(p));
            to_js(&out)
        })
    })
    .await
}

/// The claim intents paying this wallet as the last sync left them (`api::claim_intents`).
#[wasm_bindgen]
pub fn claim_intents() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let tip = s.synced_tip()?;
        let now = now_secs();
        let rows: Vec<dto::ClaimIntent> = s
            .wallet
            .intents()
            .map_err(wallet_err)?
            .iter()
            .map(|i| dto::claim_intent(i, tip, s.network, now))
            .collect();
        to_js(&rows)
    })
}

/// Build and sign the RELEASE of a matured claim intent `txid:n` after a sync
/// (`api::release_preview`). Nothing is broadcast.
#[wasm_bindgen]
pub async fn release_preview(intent: String) -> Result<JsValue, JsValue> {
    let op = parse_outpoint(&intent)?;
    with_session(|s| {
        Box::pin(async move {
            let r = s.sync().await?;
            let p = s
                .wallet
                .release_preview(&op, r.tip, r.branch_id)
                .map_err(wallet_err)?;
            let id = txid_hex(&p.txid);
            let out = dto::release_preview(id.clone(), &p);
            s.previews.insert(id, Preview::Release(p));
            to_js(&out)
        })
    })
    .await
}

async fn claimable_rows(
    s: &mut Session,
) -> Result<Vec<yew_core::build::claim::Claimable>, JsValue> {
    s.ensure_conn().await?;
    let Session { wallet, conn, .. } = s;
    let conn = conn.as_mut().expect("connected");
    wallet
        .claimable(&mut conn.validator)
        .await
        .map_err(wallet_err)
}

/// `ListClaimable` at the node's tip (`api::claimable`; the liquidator persona).
#[wasm_bindgen]
pub async fn claimable() -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            let rows: Vec<dto::ClaimableItem> = claimable_rows(s)
                .await?
                .iter()
                .map(dto::claimable_item)
                .collect();
            to_js(&rows)
        })
    })
    .await
}

/// Stage a claim of another wallet's claimable vault (`api::claim`): the row as the node lists
/// it now is what the user confirms, and [`confirm`] holds the server to its debt and take
/// (`claim-burn-above-max` / `claim-out-below-min`, H-9.3) before the bundle and the carrier
/// go through the gate.
#[wasm_bindgen]
pub async fn claim_preview(vault_txid: String) -> Result<JsValue, JsValue> {
    let txid = parse_txid(&vault_txid)?;
    with_session(|s| {
        Box::pin(async move {
            let rows = claimable_rows(s).await?;
            let item = rows
                .iter()
                .find(|c| c.vault_txid.eq_ignore_ascii_case(vault_txid.trim()))
                .ok_or_else(|| err("invalid", "the node does not list that vault as claimable"))?;
            // final-run D-3: listed is not claimable; the node's own judgement at its tip decides
            if !item.claimable {
                return Err(err(
                    "invalid",
                    "The node does not judge this vault claimable now.",
                ));
            }
            if item.minted_cents == 0 || item.claimant_zat <= 0 {
                return Err(err(
                    "invalid",
                    "A claim needs the debt and the take you confirmed.",
                ));
            }
            let bounds = ClaimBounds {
                max_burn_cents: item.minted_cents,
                min_out_zat: item.claimant_zat,
                accept_unusual_fee: None,
            };
            let guard =
                yew_core::build::mint::main_fee_guard(&s.wallet, "claim").map_err(wallet_err)?;
            let id = s.next_preview_id();
            let out = dto::ClaimPreview {
                preview_id: id.clone(),
                item: dto::claimable_item(item),
                max_burn_cents: dto::amt(item.minted_cents as i64),
                min_out_zat: dto::amt(item.claimant_zat),
                fee_note: guard.note.clone(),
                unusual_fee_ack: guard.ack.clone(),
                fee_price_micro_usd: (guard.reported_price_micro_usd > 0)
                    .then(|| dto::amt(guard.reported_price_micro_usd)),
            };
            s.previews.insert(
                id,
                Preview::Claim {
                    vault_txid: txid,
                    bounds,
                },
            );
            to_js(&out)
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Confirm
// ---------------------------------------------------------------------------------------------

/// The rebuilt send kept under `preview_id` after [`confirm`] answered `rebuilt: …`
/// (`api::pq_send_rebuilt`): the send as it is now, the notice, the server's words and what the
/// first preview showed. Show it before [`confirm_rebuilt`].
#[wasm_bindgen]
pub async fn pq_send_rebuilt(preview_id: String) -> Result<JsValue, JsValue> {
    with_session(|s| Box::pin(async move { rebuilt_info(&s.previews, &preview_id) })).await
}

/// The second confirmation of a send that was signed again (`api::pq_send_confirm_rebuilt`),
/// under the same `preview_id`. `fee_zat` is the fee the user confirmed: it must be the rebuilt
/// send's own, else the call refuses with the notice and the send stays. An unusual fee needs
/// the rebuilt send's own acknowledgement. A refusal of this send is final.
#[wasm_bindgen]
pub async fn confirm_rebuilt(
    preview_id: String,
    fee_zat: JsValue,
    accept_unusual_fee: Option<String>,
) -> Result<JsValue, JsValue> {
    let fee_zat = amount_arg(&fee_zat, "fee_zat")?;
    with_session(|s| {
        Box::pin(async move { confirm_pq(s, preview_id, Some(fee_zat), accept_unusual_fee).await })
    })
    .await
}

/// [`confirm`] (`fee_zat` `None`) and [`confirm_rebuilt`] for a post-quantum send: the one place
/// that broadcasts one.
async fn confirm_pq(
    s: &mut Session,
    preview_id: String,
    fee_zat: Option<i64>,
    accept_unusual_fee: Option<String>,
) -> Result<JsValue, JsValue> {
    let p = take_pq(
        &mut s.previews,
        &preview_id,
        fee_zat,
        accept_unusual_fee.as_deref(),
    )?;
    s.ensure_conn().await?;
    let Session {
        wallet,
        conn,
        previews,
        ..
    } = &mut *s;
    let conn = conn.as_mut().expect("connected");
    let sent = yew_core::build::pq_send::broadcast(
        wallet,
        &mut conn.compact,
        &mut conn.validator,
        &p,
        accept_unusual_fee.as_deref(),
    )
    .await;
    let (txid, v) = match sent {
        Ok(sent) => sent,
        Err(e) => {
            // the tip as the connection last knew it: the rebuild's expiry counts from it
            let (tip, branch_id) = (conn.tip, conn.branch_id);
            return Err(pq_send_refused(
                wallet, previews, preview_id, &p, e, tip, branch_id,
            ));
        }
    };
    to_js(&dto::SendResult {
        txid,
        verdict: v.map(|v| v.verdict).unwrap_or_default(),
        mint_id: None,
    })
}

/// Broadcast a preview (`api::*_confirm`): the only path that signs (a private send or shield is
/// proved here, seconds) and broadcasts, through both gate layers (`gate.rs`, D-W-5). A preview
/// is consumed, except when the proving parameters are missing (`params: …`): run
/// [`fetch_params`], then confirm again. A preview whose fee is flagged (`unusualFeeAck`) is
/// confirmed only with that acknowledgement as `accept_unusual_fee` (review YEW-REVIEW-4 M2);
/// without it the call refuses and the preview stays. A post-quantum send the server refuses
/// because it shares one signature is signed again and kept, not sent (`rebuilt: <notice>`); this
/// call never sends such a rebuild: [`confirm_rebuilt`] does.
#[wasm_bindgen]
pub async fn confirm(
    preview_id: String,
    accept_unusual_fee: Option<String>,
) -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            if matches!(
                s.previews.get(&preview_id),
                Some(Preview::Pq(_) | Preview::PqRebuilt(_))
            ) {
                return confirm_pq(s, preview_id, None, accept_unusual_fee).await;
            }
            let guard = match s.previews.get(&preview_id) {
                Some(Preview::Yed(p)) => Some(&p.fee_guard),
                Some(Preview::Release(p)) => Some(&p.fee_guard),
                _ => None,
            };
            if let Some(g) = guard {
                yew_core::build::terms::require_ack(g, accept_unusual_fee.as_deref())
                    .map_err(wallet_err)?;
            }
            let p = s
                .previews
                .remove(&preview_id)
                .ok_or_else(|| err("invalid", "This preview is no longer valid. Start again."))?;
            let out = match p {
                Preview::Yec(plan) => {
                    if plan.funding.needs_params() {
                        if let Err(e) = s.ensure_prover().await {
                            s.previews.insert(preview_id, Preview::Yec(plan));
                            return Err(e);
                        }
                    }
                    s.ensure_conn().await?;
                    let Session { wallet, conn, .. } = &mut *s;
                    let conn = conn.as_mut().expect("connected");
                    let c = yec_private::confirm_yec_send(
                        wallet,
                        &mut conn.compact,
                        &mut conn.validator,
                        &plan,
                        Path::new("<bytes>"),
                    )
                    .await
                    .map_err(wallet_err)?;
                    dto::SendResult {
                        txid: c.txid,
                        verdict: match &conn.validator {
                            Validator::Remote(_) => "ok".into(),
                            Validator::Absent => String::new(),
                        },
                        mint_id: None,
                    }
                }
                Preview::Yed(p) => {
                    s.ensure_conn().await?;
                    let Session { wallet, conn, .. } = &mut *s;
                    let conn = conn.as_mut().expect("connected");
                    let (txid, v) = yed_transfer::broadcast(
                        wallet,
                        &mut conn.compact,
                        &mut conn.validator,
                        &p,
                        accept_unusual_fee.as_deref(),
                    )
                    .await
                    .map_err(wallet_err)?;
                    dto::SendResult {
                        txid,
                        verdict: v.verdict,
                        mint_id: None,
                    }
                }
                // taken above ([`confirm_pq`])
                Preview::Pq(_) | Preview::PqRebuilt(_) => {
                    return Err(err(
                        "invalid",
                        "This preview is no longer valid. Start again.",
                    ))
                }
                Preview::Redeem(p) => {
                    s.ensure_conn().await?;
                    let Session { wallet, conn, .. } = &mut *s;
                    let conn = conn.as_mut().expect("connected");
                    let (txid, v) = wallet
                        .redeem_confirm(&mut conn.compact, &mut conn.validator, &p)
                        .await
                        .map_err(wallet_err)?;
                    dto::SendResult {
                        txid,
                        verdict: v.verdict,
                        mint_id: None,
                    }
                }
                Preview::Release(p) => {
                    s.ensure_conn().await?;
                    let Session { wallet, conn, .. } = &mut *s;
                    let conn = conn.as_mut().expect("connected");
                    let (txid, v) = wallet
                        .release_confirm(
                            &mut conn.compact,
                            &mut conn.validator,
                            &p,
                            accept_unusual_fee.as_deref(),
                        )
                        .await
                        .map_err(wallet_err)?;
                    dto::SendResult {
                        txid,
                        verdict: v.verdict,
                        mint_id: None,
                    }
                }
                Preview::MintStart {
                    cents,
                    lock_blocks,
                    terms,
                    source,
                } => {
                    // the acknowledgement may come with the terms or with the confirm
                    let terms = terms.map(|mut t| {
                        if accept_unusual_fee.is_some() {
                            t.accept_unusual_fee = accept_unusual_fee.clone();
                        }
                        t
                    });
                    let r = s.sync().await?;
                    let id = {
                        let Session { wallet, conn, .. } = &mut *s;
                        let conn = conn.as_mut().expect("connected");
                        wallet
                            .mint_start(
                                &mut conn.compact,
                                &mut conn.validator,
                                cents,
                                lock_blocks,
                                terms.as_ref(),
                                r.tip,
                                r.branch_id,
                                source,
                            )
                            .await
                            .map_err(wallet_err)?
                    };
                    let row = s.row_status(id)?;
                    dto::SendResult {
                        txid: row.carrier_txid,
                        verdict: "ok".into(),
                        mint_id: Some(id),
                    }
                }
                Preview::MintFinish(id) => {
                    let r = s.sync().await?;
                    {
                        let Session { wallet, conn, .. } = &mut *s;
                        let conn = conn.as_mut().expect("connected");
                        wallet
                            .mint_finish(
                                &mut conn.compact,
                                &mut conn.validator,
                                id,
                                r.tip,
                                r.branch_id,
                                accept_unusual_fee.as_deref(),
                            )
                            .await
                            .map_err(wallet_err)?;
                    }
                    let row = s.row_status(id)?;
                    dto::SendResult {
                        txid: row.main_txid,
                        verdict: "ok".into(),
                        mint_id: Some(id),
                    }
                }
                Preview::MintSweep(id) => {
                    let r = s.sync().await?;
                    {
                        let Session { wallet, conn, .. } = &mut *s;
                        let conn = conn.as_mut().expect("connected");
                        wallet
                            .mint_sweep(
                                &mut conn.compact,
                                &mut conn.validator,
                                id,
                                r.tip,
                                r.branch_id,
                            )
                            .await
                            .map_err(wallet_err)?;
                    }
                    let row = s.row_status(id)?;
                    dto::SendResult {
                        txid: row.sweep_txid,
                        verdict: "ok".into(),
                        mint_id: Some(id),
                    }
                }
                Preview::Claim {
                    vault_txid,
                    mut bounds,
                } => {
                    bounds.accept_unusual_fee = accept_unusual_fee.clone();
                    let r = s.sync().await?;
                    let id = {
                        let Session { wallet, conn, .. } = &mut *s;
                        let conn = conn.as_mut().expect("connected");
                        wallet
                            .claim(
                                &mut conn.compact,
                                &mut conn.validator,
                                &vault_txid,
                                Some(&bounds),
                                r.tip,
                                r.branch_id,
                            )
                            .await
                            .map_err(wallet_err)?
                    };
                    let row = s.row_status(id)?;
                    dto::SendResult {
                        txid: row.carrier_txid,
                        verdict: "ok".into(),
                        mint_id: Some(id),
                    }
                }
            };
            to_js(&out)
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// The WIF of an own transparent address (`api::export_wif`, D-W-11): YEC **and** YED on the
/// address move with the key.
#[wasm_bindgen]
pub fn export_wif(address: String) -> Result<String, JsValue> {
    with_session_sync(|s| {
        s.wallet
            .row_for_address(&address)
            .map_err(wallet_err)?
            .ok_or_else(|| {
                err(
                    "invalid",
                    format!("{address} is not an address of this wallet"),
                )
            })?;
        s.wallet.export_wif(&address).map_err(wallet_err)
    })
}

/// Import a WIF as a key outside the HD tree (`api::import_wif`, D-W-11); `birthday` lowers
/// the scan floor so the next sync finds the key's history. Answers the address pair.
#[wasm_bindgen]
pub fn import_wif(wif: String, birthday: Option<u64>) -> Result<JsValue, JsValue> {
    let wif = keys::SecretString::new(wif);
    with_session_sync(|s| {
        let row = s.wallet.import_wif(wif.trim()).map_err(wallet_err)?;
        if let Some(b) = birthday {
            let store = &s.wallet.store;
            let scanned = store.meta_u64("scanned_height").map_err(store_err)?;
            if scanned > 0 && b.saturating_sub(1) < scanned {
                store
                    .set_meta("scanned_height", &b.saturating_sub(1).to_string())
                    .map_err(store_err)?;
            }
            let wallet_birthday = store.meta_u64("birthday").map_err(store_err)?;
            if b < wallet_birthday {
                store
                    .set_meta("birthday", &b.to_string())
                    .map_err(store_err)?;
            }
        }
        to_js(&dto::AddressPair {
            address: row.address_s.clone(),
            kind: "transparent".into(),
            ye: row.address_ye,
            s: row.address_s,
            path: "imported".into(),
            covered_by_seed: false,
        })
    })
}

// ---------------------------------------------------------------------------------------------
// beta7 (CL-14): feature states, Bonsai keys, Falcon multisig (`api.rs`'s functions of the same
// names). Account and payment files are read by the core only; a refusal is
// `build: <node's error name>: …`, which the page shows with its fixed text (`plain.ts`).
// ---------------------------------------------------------------------------------------------

/// Shown before a multisig address, and in place of it until its account file is saved.
const MULTISIG_SAVE_FIRST: &str =
    "Save the account file. Your recovery phrase alone cannot restore this address.";

fn multisig_total(w: &Wallet) -> Result<i64, JsValue> {
    Ok(yew_core::multisig_send::accounts(w)
        .map_err(wallet_err)?
        .iter()
        .map(|a| a.balance)
        .sum())
}

fn saved_key(id: &str) -> String {
    format!("multisig_saved:{id}")
}

fn multisig_infos(w: &Wallet) -> Result<Vec<dto::MultisigAccountInfo>, JsValue> {
    let mut out = Vec::new();
    for a in yew_core::multisig_send::accounts(w).map_err(wallet_err)? {
        let id = keys::hex(&a.policy.hash());
        let saved = w.store.meta(&saved_key(&id)).map_err(store_err)?.is_some();
        out.push(dto::MultisigAccountInfo {
            address: if saved {
                a.address.clone()
            } else {
                String::new()
            },
            saved,
            k: a.policy.k() as u32,
            n: a.policy.n() as u32,
            label: a.label.clone(),
            key_addresses: (0..a.policy.n())
                .map(|i| a.policy.key_address(w.network, i))
                .collect(),
            own_key: a.own_key.map(|k| k.index()),
            own_place: yew_core::multisig_send::own_place(w, &a)
                .map_err(wallet_err)?
                .map(|p| p as u32),
            check_code: a.policy.check_code(),
            balance_zat: dto::amt(a.balance),
            locked_zat: dto::amt(a.locked),
            coins: a.coins as u32,
            id,
        });
    }
    Ok(out)
}

fn account_by_id(
    w: &Wallet,
    id: &str,
) -> Result<yew_core::multisig_send::MultisigAccount, JsValue> {
    let hash: [u8; 32] = keys::unhex(id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err("invalid", "not a shared address id"))?;
    yew_core::multisig_send::account(w, &hash).map_err(wallet_err)
}

fn info_of(w: &Wallet, id: &str) -> Result<JsValue, JsValue> {
    let a = multisig_infos(w)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| err("store", "the account was not kept"))?;
    to_js(&a)
}

fn ms_err(e: yew_core::multisig::MultisigError) -> JsValue {
    wallet_err(e.into())
}

fn parse_draft(w: &Wallet, text: &str) -> Result<yew_core::multisig_send::MultisigDraft, JsValue> {
    if text.len() > yew_core::multisig_send::MAX_CONTAINER_TEXT + 2 {
        return Err(err("build", "pqmultisig-container-malformed: too large"));
    }
    yew_core::multisig_send::MultisigDraft::from_text(w.network, text.trim_end()).map_err(ms_err)
}

fn draft_js(
    w: &Wallet,
    d: &yew_core::multisig_send::MultisigDraft,
    checked: bool,
) -> Result<JsValue, JsValue> {
    let guard = yew_core::multisig_send::guard(w, d).ok();
    to_js(&dto::multisig_draft(w.network, d, checked, guard))
}

/// The three post-quantum features for the block after the last sync (`api::pq_features`).
#[wasm_bindgen]
pub fn pq_features() -> Result<JsValue, JsValue> {
    with_session_sync(|s| to_js(&pq_features_of(s)?))
}

fn pq_features_of(s: &Session) -> Result<dto::PqFeatures, JsValue> {
    use yew_core::params::PqFeature;
    {
        let w = &s.wallet;
        let tip = s.synced_tip()?;
        let next = tip.saturating_add(1);
        let info = |f: PqFeature, height: Option<u64>, active: bool| dto::FeatureInfo {
            name: f.rpc_name().into(),
            state: match height {
                None => "off",
                Some(_) if active => "active",
                Some(_) => "scheduled",
            }
            .into(),
            height,
        };
        let shared = w.network.pq_first_use_height(PqFeature::SharedSignatures);
        let multisig = w.multisig_first_use_height();
        let multisig_active = yew_core::multisig_send::NextBlock::of(w, None)
            .map(|n| n.multisig)
            .unwrap_or(false);
        let bonsai = if w.network == Network::Mainnet {
            dto::FeatureInfo {
                name: PqFeature::Bonsai.rpc_name().into(),
                state: "unavailable".into(),
                height: None,
            }
        } else {
            info(
                PqFeature::Bonsai,
                w.bonsai_first_use_height(),
                w.bonsai_usable_after(tip).is_ok(),
            )
        };
        Ok(dto::PqFeatures {
            next_height: next,
            shared_signatures: info(
                PqFeature::SharedSignatures,
                shared,
                shared.is_some_and(|h| next >= h),
            ),
            multisig: info(PqFeature::Multisig, multisig, multisig_active),
            bonsai,
        })
    }
}

/// What the network supports for the block after the last sync (`api::network_features`): every
/// screen decides what to offer from this. Mainnet and testnet: this build's table; regtest: the
/// last sync's server. `yedArmed`: the last sync's node report.
#[wasm_bindgen]
pub fn network_features() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let w = &s.wallet;
        let tip = s.synced_tip()?;
        let next = tip.saturating_add(1);
        let info = |name: &str, height: Option<u64>| dto::FeatureInfo {
            name: name.into(),
            state: match height {
                None => "off",
                Some(h) if next >= h => "active",
                Some(_) => "scheduled",
            }
            .into(),
            height,
        };
        let pq = w.pqready_height();
        let terms = w.pq_terms();
        let falcon_own = w.network.pq_falcon_height().or(if terms.falcon_active {
            Some(0)
        } else {
            terms.falcon_height
        });
        let falcon = pq.zip(falcon_own).map(|(p, f)| p.max(f));
        let vault = match w.network {
            Network::Regtest => w.vault_activation().map_err(wallet_err)?,
            Network::Mainnet | Network::Testnet => w.network.vault_activation_height(),
        };
        let (step1, step2) = w.pq_coinbase_heights();
        let f = pq_features_of(s)?;
        let yed_armed = w
            .store
            .meta(yew_core::sync::YED_ARMED)
            .map_err(store_err)?
            .is_some_and(|v| v == "1");
        to_js(&dto::NetworkFeatures {
            next_height: next,
            pq_addresses: info("pqaddresses", pq),
            falcon: info("falcon", falcon),
            slh_dsa: info("slhdsa", pq),
            bonsai: f.bonsai,
            multisig: f.multisig,
            shared_signatures: f.shared_signatures,
            sapling_no_deposit: info("saplingnodeposit", w.sapling_no_deposit_height()),
            coinbase_step1: info("coinbasestep1", step1),
            coinbase_step2: info("coinbasestep2", step2),
            vault: info("vault", vault),
            yed_armed,
        })
    })
}

/// The own Bonsai keys with a signature counter (`api::bonsai_keys`); empty on mainnet.
#[wasm_bindgen]
pub fn bonsai_keys() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let w = &s.wallet;
        if w.network == Network::Mainnet {
            return to_js(&Vec::<dto::BonsaiKeyInfo>::new());
        }
        let limit = yew_core::bonsai::BonsaiMode::Regular.signature_limit();
        let mut keys: Vec<(yew_core::pq::PqKeyId, u32)> = w
            .own_bonsai_keys()
            .map_err(wallet_err)?
            .into_iter()
            .collect();
        keys.sort_by_key(|(_, i)| *i);
        let mut out = Vec::new();
        for (id, index) in keys {
            if let Some(c) = w.store.pq_sig_counter(&id).map_err(store_err)? {
                out.push(dto::BonsaiKeyInfo {
                    index,
                    address: w.bonsai_address(index).map_err(wallet_err)?,
                    signatures_used: c.used.to_string(),
                    signatures_left: limit.saturating_sub(c.used).to_string(),
                    signature_limit: limit.to_string(),
                });
            }
        }
        to_js(&out)
    })
}

/// A new co-signer key (`api::multisig_new_key`).
#[wasm_bindgen]
pub fn multisig_new_key() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let (key, address) =
            yew_core::multisig_send::new_cosigner_key(&s.wallet).map_err(wallet_err)?;
        to_js(&dto::CosignerKeyInfo {
            index: key.index(),
            address,
        })
    })
}

/// The co-signer key to give out now: the same one until a shared address uses it
/// (`api::multisig_my_key`).
#[wasm_bindgen]
pub fn multisig_my_key() -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        let (key, address) =
            yew_core::multisig_send::current_cosigner_key(&s.wallet).map_err(wallet_err)?;
        to_js(&dto::CosignerKeyInfo {
            index: key.index(),
            address,
        })
    })
}

fn join(w: &Wallet, record: &str, label: String, watch_only: bool) -> Result<JsValue, JsValue> {
    if record.len() > yew_core::multisig::MAX_RECORD_SIZE {
        return Err(err("build", "pqmultisig-record-mismatch: too large"));
    }
    let options = yew_core::multisig_send::ImportOptions {
        label,
        watch_only,
        ..Default::default()
    };
    let a =
        yew_core::multisig_send::import_account(w, record.trim(), &options).map_err(wallet_err)?;
    info_of(w, &keys::hex(&a.policy.hash()))
}

/// Make a `k` of `keys.length` shared address and follow it (`api::multisig_create`).
#[wasm_bindgen]
pub fn multisig_create(k: u32, keys_arg: JsValue, label: String) -> Result<JsValue, JsValue> {
    let entries: Vec<String> = serde_wasm_bindgen::from_value(keys_arg)
        .map_err(|_| err("invalid", "keys: a list of sqf… addresses"))?;
    with_session_sync(|s| {
        let policy = yew_core::multisig::MultisigPolicy::create(s.network, i64::from(k), &entries)
            .map_err(ms_err)?;
        join(&s.wallet, &policy.to_record(s.network), label, false)
    })
}

/// Follow the shared address of an account file (`api::multisig_join`).
#[wasm_bindgen]
pub fn multisig_join(record: String, label: String, watch_only: bool) -> Result<JsValue, JsValue> {
    with_session_sync(|s| join(&s.wallet, &record, label, watch_only))
}

/// The shared addresses the wallet follows (`api::multisig_accounts`).
#[wasm_bindgen]
pub fn multisig_accounts() -> Result<JsValue, JsValue> {
    with_session_sync(|s| to_js(&multisig_infos(&s.wallet)?))
}

/// The account file of `id` (`api::multisig_export`), for the page to save as a file.
#[wasm_bindgen]
pub fn multisig_export(id: String) -> Result<String, JsValue> {
    with_session_sync(|s| Ok(account_by_id(&s.wallet, &id)?.policy.to_record(s.network)))
}

/// The account file of `id` was saved: its address may be shown (`api::multisig_file_saved`).
#[wasm_bindgen]
pub fn multisig_file_saved(id: String) -> Result<JsValue, JsValue> {
    with_session_sync(|s| {
        account_by_id(&s.wallet, &id)?;
        s.wallet
            .store
            .set_meta(&saved_key(&id), "1")
            .map_err(store_err)?;
        info_of(&s.wallet, &id)
    })
}

/// A new unsigned payment from the shared address `id` (`api::multisig_draft_new`).
#[wasm_bindgen]
pub fn multisig_draft_new(
    id: String,
    to: String,
    zat: JsValue,
    subtract_fee: bool,
    expiry_delta: Option<u32>,
) -> Result<JsValue, JsValue> {
    let zat = amount_arg(&zat, "zat")?;
    with_session_sync(|s| {
        let w = &s.wallet;
        let a = account_by_id(w, &id)?;
        let next = yew_core::multisig_send::NextBlock::of(w, None).map_err(wallet_err)?;
        let options = yew_core::multisig_send::SpendOptions {
            subtract_fee,
            expiry_delta,
            ..Default::default()
        };
        let p = yew_core::multisig_send::build_spend(
            w,
            &a.policy.hash(),
            &[(to, zat)],
            &options,
            &next,
        )
        .map_err(wallet_err)?;
        yew_core::multisig_send::keep_spend(w, &p).map_err(wallet_err)?;
        draft_js(w, &p.draft, false)
    })
}

/// A payment file with its coins compared with the chain (`api::multisig_describe`): a changed
/// coin is refused here.
#[wasm_bindgen]
pub async fn multisig_describe(text: String) -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            let d = parse_draft(&s.wallet, &text)?;
            s.ensure_conn().await?;
            let conn = s.conn.as_mut().expect("connected");
            d.check_amounts(&conn.compact).await.map_err(ms_err)?;
            draft_js(&s.wallet, &d, true)
        })
    })
    .await
}

/// Sign a payment file with this wallet's keys after comparing its coins (`api::multisig_sign`).
#[wasm_bindgen]
pub async fn multisig_sign(
    text: String,
    accept_unusual_fee: Option<String>,
) -> Result<JsValue, JsValue> {
    with_session(|s| {
        Box::pin(async move {
            let mut d = parse_draft(&s.wallet, &text)?;
            let next =
                yew_core::multisig_send::NextBlock::of(&s.wallet, None).map_err(wallet_err)?;
            s.ensure_conn().await?;
            let conn = s.conn.as_mut().expect("connected");
            let checked = d.check_amounts(&conn.compact).await.map_err(ms_err)?;
            yew_core::multisig_send::sign_checked(
                &s.wallet,
                &mut d,
                &checked,
                &next,
                accept_unusual_fee.as_deref(),
            )
            .map_err(wallet_err)?;
            let kept = yew_core::multisig_send::keep_draft(&s.wallet, &d).map_err(wallet_err)?;
            draft_js(&s.wallet, &kept, true)
        })
    })
    .await
}

/// Join signed copies of one payment (`api::multisig_combine`).
#[wasm_bindgen]
pub fn multisig_combine(texts: JsValue) -> Result<JsValue, JsValue> {
    let texts: Vec<String> = serde_wasm_bindgen::from_value(texts)
        .map_err(|_| err("invalid", "texts: a list of payment files"))?;
    with_session_sync(|s| {
        let drafts = texts
            .iter()
            .map(|t| parse_draft(&s.wallet, t))
            .collect::<Result<Vec<_>, _>>()?;
        let d = yew_core::multisig_send::MultisigDraft::combine_all(&drafts).map_err(ms_err)?;
        draft_js(&s.wallet, &d, false)
    })
}

/// Send a payment with enough signatures (`api::multisig_send`): coins compared again, both gate
/// layers. Returns `{txid, verdict}`.
#[wasm_bindgen]
pub async fn multisig_send(
    text: String,
    accept_unusual_fee: Option<String>,
) -> Result<JsValue, JsValue> {
    #[derive(Serialize)]
    struct Sent {
        txid: String,
        verdict: String,
    }
    with_session(|s| {
        Box::pin(async move {
            let d = parse_draft(&s.wallet, &text)?;
            let next =
                yew_core::multisig_send::NextBlock::of(&s.wallet, None).map_err(wallet_err)?;
            s.ensure_conn().await?;
            let Session { wallet, conn, .. } = s;
            let conn = conn.as_mut().expect("connected");
            let checked = d.check_amounts(&conn.compact).await.map_err(ms_err)?;
            let (txid, validation) = yew_core::multisig_send::send_checked(
                wallet,
                &mut conn.compact,
                &mut conn.validator,
                &d,
                &checked,
                &next,
                accept_unusual_fee.as_deref(),
            )
            .await
            .map_err(wallet_err)?;
            to_js(&Sent {
                txid,
                verdict: validation.map(|v| v.verdict).unwrap_or_default(),
            })
        })
    })
    .await
}
