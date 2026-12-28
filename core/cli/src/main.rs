// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `yew-cli`: the developer's and the devnet tests' driver over `yew-core` (plan §6.3).
//!
//! ```text
//! yew-cli [--server host:port] [--plain] [--wallet PATH] [--network regtest|testnet|mainnet]
//!         [--seed-file PATH | YEW_SEED=<mnemonic>] [--passphrase P | YEW_PASSPHRASE=P]
//!         [--birthday H] <command>
//! commands: status | yed-info | price | address [--new] [--shielded] [--falcon] | balance | sync | coins
//!           | send-yec <addr> <zat> [--all] [--link] [--memo TEXT] | send-yed <addr> <cents> [<addr> <cents> ...]
//!           | params-status | params-download <base-url>
//!           | export-wif <addr> | import-wif <wif> | history | version
//!           | mint-estimate <cents> <lockBlocks> | mint-start <cents> <lockBlocks>
//!           | mint-status [<id>] | mint-finish <id> | mint-sweep <id>
//!           | vaults | redeem <vaultTxid> | claimable | claim <vaultTxid>
//!           | intents | release <txid:n>
//!           | pq-address [--slh] | pq-send <from> <to> <zat> | rewards | reward-move <from>
//!           | multisig-key | multisig-create <k> <key> <key> ... | multisig-import <file> [--watch-only] [--label L]
//!           | multisig-list | multisig-new <address> <to> <zat> <file> [--subtract-fee] | multisig-show <file>
//!           | multisig-sign <file> [--accept ACK] [--yes] | multisig-combine <out> <file> ... | multisig-send <file> [--accept ACK]
//! ```
//!
//! Falcon multisig: each co-signer gives the address of `multisig-key`; `multisig-create` prints the
//! account file, which everyone imports. A payment is a text file: `multisig-new` writes it, each
//! co-signer looks at it (`multisig-show`) and signs it in place, `multisig-combine` joins the copies.
//! `multisig-sign` compares the coins with the chain, shows the payment and asks before it signs
//! (`--yes` answers for a script). Until that comparison the amounts and the fee are marked unchecked.
//! Multisig is used from the height this build knows; on regtest `--multisig-height H` gives it.
//!
//! W4: `mint-start` funds the carrier and prints the mint id; after one block, `sync` (or any
//! syncing command) advances the row to CARRIER_CONFIRMED and `mint-finish <id>` sends the
//! MINT; `claim <vaultTxid>` starts the same two-step for another wallet's claimable vault and
//! `mint-finish` sends the CLAIM. `sync` sweeps every LAPSED row it finds (`mint-sweep` does
//! one by hand). Every broadcast runs both gate layers (D-W-5).
//!
//! Shielded (yew-shielded plan S2): `sync` also scans the private (Sapling) pool; `balance`
//! shows the private balance; `address --shielded [--new]` the `ys1…` addresses; `send-yec`
//! takes `ys1…` recipients and `--memo`, funded privacy first (`build::yec_private`);
//! `history` lists private transactions with their memos; `--params DIR` (default
//! `<wallet dir>/sapling-params`) holds the proving parameters `params-download` fetches.
//!
//! No argument-parsing crate: the allow-list (plan §3.3) is the core's, and this binary keeps
//! to the core's dependencies plus `tokio`. Every send goes through `gate::confirm` inside the
//! core's `broadcast`; the CLI has no flag that skips it (D-W-5).

use std::process::exit;

use yew_core::build::pq_send::{FirstPreview, PqSendPreview, Rebuilt, SaplingSide};
use yew_core::build::yec_private::{self, Funding};
use yew_core::build::yed_transfer;
use yew_core::coins::{Utxo, UtxoClass};
use yew_core::gate::Validator;
use yew_core::multisig::MultisigPolicy;
use yew_core::multisig_send::{self as ms, MultisigDraft};
use yew_core::net::{Availability, CompactClient, Server, YellowbackClient};
use yew_core::params::Network;
use yew_core::store::{MintRow, MintState};
use yew_core::sync;
use yew_core::tx::{txid_from_hex, txid_hex};
use yew_core::wallet::{dollars, Wallet, WalletError};

struct Opts {
    server: String,
    plain: bool,
    ca_pem: Option<String>,
    wallet: String,
    network: Network,
    seed_file: Option<String>,
    passphrase: Option<String>,
    birthday: Option<u64>,
    params: Option<String>,
    multisig_height: Option<u64>,
    rest: Vec<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: yew-cli [--server host:port] [--plain] [--ca-pem PATH] [--wallet PATH] [--network N] \
         [--seed-file PATH] [--passphrase P] [--birthday H] [--params DIR] <command>\n\
         commands: status | yed-info | price | address [--new] [--shielded] [--falcon] | balance | sync | coins\n\
         \x20         | send-yec <addr> <zat> [--all] [--link] [--memo TEXT] | send-yed <addr> <cents> [<addr> <cents> ...]\n\
         \x20         | params-status | params-download <base-url>\n\
         \x20         | export-wif <addr> | import-wif <wif> | history | version | new-seed <file> | fee-reference [--reset]\n\
         \x20         | mint-estimate <cents> <lockBlocks> | mint-start <cents> <lockBlocks>\n\
         \x20         | mint-status [<id>] | mint-finish <id> | mint-sweep <id>\n\
         \x20         | vaults | redeem <vaultTxid> | claimable | claim <vaultTxid>\n\
         \x20         | intents | release <txid:n>\n\
         \x20         | pq-address [--slh] | pq-send <from> <to> <zat> [--rebuilt-fee ZAT] | rewards\n\
         \x20         | reward-move <from> [--rebuilt-fee ZAT]\n\
         \x20         | multisig-key | multisig-create <k> <key> <key> ... | multisig-import <file> [--watch-only] [--label L]\n\
         \x20         | multisig-list | multisig-new <address> <to> <zat> <file> [--subtract-fee] | multisig-show <file>\n\
         \x20         | multisig-sign <file> [--accept ACK] [--yes] | multisig-combine <out> <file> ... | multisig-send <file> [--accept ACK]\n\
         regtest only: --multisig-height H (the first block that may hold a multisig payment)\n\
         seed: --seed-file or the YEW_SEED environment variable (a BIP39 mnemonic);\n\
         passphrase: --passphrase or YEW_PASSPHRASE (default empty)."
    );
    exit(2)
}

fn parse_opts() -> Opts {
    let mut o = Opts {
        server: "127.0.0.1:9067".into(),
        plain: false,
        ca_pem: None,
        wallet: "yew-wallet.sqlite".into(),
        network: Network::Regtest,
        seed_file: None,
        passphrase: None,
        birthday: None,
        params: None,
        multisig_height: None,
        rest: Vec::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next().unwrap_or_else(|| {
                eprintln!("{name} needs a value");
                usage()
            })
        };
        match a.as_str() {
            "--server" => o.server = value("--server"),
            "--plain" => o.plain = true,
            "--ca-pem" => {
                let p = value("--ca-pem");
                o.ca_pem = Some(std::fs::read_to_string(&p).unwrap_or_else(|e| {
                    eprintln!("cannot read --ca-pem {p}: {e}");
                    exit(2)
                }));
            }
            "--wallet" => o.wallet = value("--wallet"),
            "--network" => {
                let n = value("--network");
                o.network = Network::from_name(&n).unwrap_or_else(|| {
                    eprintln!("unknown network {n}");
                    usage()
                });
            }
            "--seed-file" => o.seed_file = Some(value("--seed-file")),
            "--passphrase" => o.passphrase = Some(value("--passphrase")),
            "--params" => o.params = Some(value("--params")),
            "--birthday" => {
                o.birthday = Some(value("--birthday").parse().unwrap_or_else(|_| usage()))
            }
            "--multisig-height" => {
                o.multisig_height = Some(
                    value("--multisig-height")
                        .parse()
                        .unwrap_or_else(|_| usage()),
                )
            }
            "-h" | "--help" => usage(),
            _ => o.rest.push(a),
        }
    }
    if o.plain && o.network != Network::Regtest {
        eprintln!("--plain is refused outside regtest (plan §3.5: TLS required outside regtest)");
        exit(2);
    }
    if o.multisig_height.is_some() && o.network != Network::Regtest {
        eprintln!("--multisig-height is refused outside regtest");
        exit(2);
    }
    o
}

fn seed_phrase(o: &Opts) -> String {
    let phrase = match &o.seed_file {
        Some(p) => std::fs::read_to_string(p).unwrap_or_else(|e| {
            eprintln!("cannot read seed file {p}: {e}");
            exit(2)
        }),
        None => std::env::var("YEW_SEED").unwrap_or_else(|_| {
            eprintln!("no seed: pass --seed-file or set YEW_SEED");
            exit(2)
        }),
    };
    phrase.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn open_wallet(o: &Opts) -> Wallet {
    let phrase = seed_phrase(o);
    let pass = o
        .passphrase
        .clone()
        .or_else(|| std::env::var("YEW_PASSPHRASE").ok())
        .unwrap_or_default();
    let w = Wallet::open(&o.wallet, o.network, &phrase, &pass, o.birthday).unwrap_or_else(|e| {
        eprintln!("cannot open wallet: {e}");
        exit(1)
    });
    // regtest: the node's multisig first-use height, as the app's shell tells it
    if o.multisig_height.is_some() {
        fail(w.set_regtest_multisig_height(o.multisig_height));
    }
    w
}

fn server_of(o: &Opts) -> Server {
    Server::parse_for(o.network, &o.server, o.plain)
        .unwrap_or_else(|e| {
            eprintln!("{e}");
            exit(2)
        })
        .with_ca_pem(o.ca_pem.clone())
}

/// The proving parameters' directory: `--params`, else `<wallet dir>/sapling-params`.
fn params_dir(o: &Opts) -> std::path::PathBuf {
    match &o.params {
        Some(p) => p.into(),
        None => std::path::Path::new(&o.wallet)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("sapling-params"),
    }
}

/// Connect once: the T0 client and, over the same channel, the Yellowback validator
/// (contract rule 1 probed here; `Absent` hides YED).
async fn clients(o: &Opts) -> (CompactClient, Validator, Availability) {
    let server = server_of(o);
    let channel = server.connect().await.unwrap_or_else(|e| {
        eprintln!("cannot connect to {}: {e}", server.uri());
        exit(1)
    });
    let compact = CompactClient::from_channel(channel.clone());
    let (validator, availability) = Validator::detect(YellowbackClient::from_channel(channel))
        .await
        .unwrap_or_else(|e| {
            eprintln!("Yellowback probe failed: {e}");
            exit(1)
        });
    (compact, validator, availability)
}

fn fail<T>(r: Result<T, impl std::fmt::Display>) -> T {
    r.unwrap_or_else(|e| {
        eprintln!("error: {e}");
        exit(1)
    })
}

fn yec(zat: i64) -> String {
    format!(
        "{}.{:08} YEC ({zat} zat)",
        zat / 100_000_000,
        (zat % 100_000_000).abs()
    )
}

fn price_line(micro_usd: Option<i64>) -> String {
    match micro_usd {
        Some(p) => format!(
            "1 YED = $1.00 · mint price ${}.{:06} per YEC ({} YEC per YED)",
            p / 1_000_000,
            p % 1_000_000,
            if p > 0 {
                format!("{:.6}", 1_000_000.0 / p as f64)
            } else {
                "-".into()
            }
        ),
        None => "price: undefined (pMint null)".into(),
    }
}

async fn synced(o: &Opts) -> (Wallet, CompactClient, Validator, sync::SyncReport) {
    let mut w = open_wallet(o);
    let (mut c, mut v, _) = clients(o).await;
    let r = fail(sync::sync(&mut w, &mut c, v.client_mut()).await);
    for (id, state) in &r.mints_advanced {
        println!("mint {id}: now {}", state.as_str());
    }
    (w, c, v, r)
}

/// [`synced`], then the private (Sapling) sync; its failure is printed, not fatal.
async fn synced_both(o: &Opts) -> (Wallet, CompactClient, Validator, sync::SyncReport) {
    let (mut w, mut c, v, r) = synced(o).await;
    let server = server_of(o);
    match yec_private::sync_shielded(&mut w, &server, &mut c, yec_private::no_progress()).await {
        Ok(z) => println!(
            "private: scanned to {} (tip {}), {} blocks, {} outputs, {} notes received, {} spent, {} memos fetched, {} reorgs ({} to the birthday), {} ms{}",
            z.scanned_height, z.tip, z.blocks, z.outputs, z.received_notes, z.spent_notes,
            z.enhanced, z.reorgs, z.birthday_rewinds, z.millis,
            if z.sendable { "" } else { " (sending available at 100%)" }
        ),
        Err(e) => println!("private: not synced: {e}"),
    }
    (w, c, v, r)
}

/// A post-quantum send built once more from the command's own arguments ([`send_loop`]).
type Again<'a> = &'a dyn Fn() -> Result<PqSendPreview, WalletError>;

/// Broadcast the post-quantum send `p`, built at `r`, through [`send_loop`]: the terminal's
/// input and output, and the core's `broadcast` as the one way out.
#[allow(clippy::too_many_arguments)]
async fn send_pq(
    w: &Wallet,
    c: &mut CompactClient,
    v: &mut Validator,
    side: Option<&SaplingSide>,
    p: PqSendPreview,
    r: &sync::SyncReport,
    rebuilt_fee: Option<i64>,
    again: Again<'_>,
) -> String {
    let send = async |p: &PqSendPreview, ack: Option<&str>| {
        yew_core::build::pq_send::broadcast(w, c, v, p, ack)
            .await
            .map(|(txid, _)| txid)
    };
    let (input, out) = (&mut std::io::stdin().lock(), &mut std::io::stdout());
    let at = (r.tip, r.branch_id);
    fail(send_loop(w, side, p, at, rebuilt_fee, again, input, out, send).await)
}

/// Send `p` with `send`; `at` is the tip and branch it was built at. A shared send the server
/// refuses for its shared signature is signed again with one signature per input
/// ([`pq_refused`]) and printed with what changed; it is sent only after a new confirmation
/// ([`confirm_rebuilt`]): `yes` at the prompt, or `--rebuilt-fee` naming a fee that covers the
/// new one. Where its own coins cannot be signed again, the send is built once more from all
/// coins (`again`, [`built_anew`]) and confirmed the same way: this run is the only one that
/// knows of the refusal. The second send's refusal ends the run.
#[allow(clippy::too_many_arguments)]
async fn send_loop(
    w: &Wallet,
    side: Option<&SaplingSide>,
    mut p: PqSendPreview,
    at: (u64, u32),
    rebuilt_fee: Option<i64>,
    again: Again<'_>,
    input: &mut impl std::io::BufRead,
    out: &mut impl std::io::Write,
    mut send: impl AsyncFnMut(&PqSendPreview, Option<&str>) -> Result<String, WalletError>,
) -> Result<String, WalletError> {
    loop {
        // the acknowledgement of the send in hand: a rebuild's is its own, given by the
        // confirmation below, never the first send's
        let ack = p.fee_guard.ack.clone();
        let e = match send(&p, ack.as_deref()).await {
            Ok(txid) => return Ok(txid),
            Err(e) => e,
        };
        let rebuilt = pq_refused(w, side, &p, e, at, again, out)?;
        print_pq_preview(out, &rebuilt.preview);
        say(out, &rebuilt.notice());
        confirm_rebuilt(&rebuilt, rebuilt_fee, input, out)?;
        p = rebuilt.preview;
    }
}

/// One line to the terminal. A closed output does not stop a send.
fn say(out: &mut impl std::io::Write, line: &str) {
    let _ = writeln!(out, "{line}");
}

/// The answer to `e`, the broadcast's error for `p` (`build::pq_send::answer_refusal`): a send
/// the server refused for its shared signature, built again with one signature per input, not
/// sent. Any other error, and the refusal of a send that shares nothing, is returned as it is.
/// A refused send whose own coins cannot be signed again is built once more from all coins
/// ([`built_anew`]).
fn pq_refused(
    w: &Wallet,
    side: Option<&SaplingSide>,
    p: &PqSendPreview,
    e: WalletError,
    at: (u64, u32),
    again: Again<'_>,
    out: &mut impl std::io::Write,
) -> Result<Rebuilt, WalletError> {
    use yew_core::build::pq_send::RefusalAnswer;
    match yew_core::build::pq_send::answer_refusal(w, side, p, e, at.0, at.1) {
        RefusalAnswer::Rebuilt(r) => Ok(*r),
        RefusalAnswer::Stands(e) => Err(e),
        // on record: its coins are held, and nothing else is built over them
        RefusalAnswer::NotRebuilt { message, .. } if on_record(w, p) => {
            Err(WalletError::Other(message))
        }
        RefusalAnswer::NotRebuilt { refusal, .. } => built_anew(p, &refusal, again, out),
    }
}

/// Whether the refused send `p` has a record (pending or mined); a store that cannot be read
/// counts as one.
fn on_record(w: &Wallet, p: &PqSendPreview) -> bool {
    let pending = (w.store.pending_txs()).map(|r| r.iter().any(|(t, _, _)| *t == p.txid));
    let mined = (w.store.mined_txs()).map(|r| r.iter().any(|(t, _, _)| *t == p.txid));
    !matches!((pending, mined), (Ok(false), Ok(false)))
}

/// The send after a refusal of its shared signature (`refusal`) that the coins of the refused
/// send `p` cannot answer (they do not cover the higher fee, …): built once more by `again`,
/// from all coins. The wallet shares no more by now, so it has one signature per input. It is
/// a new send to be confirmed like a rebuilt one, and it must spend a coin of the refused send,
/// so a server that kept that one cannot have both mined. Printed first: what happened to the
/// refused send and how many coins are new. No such send: an error that says what the server
/// said, that nothing was sent and where the coins are.
fn built_anew(
    p: &PqSendPreview,
    refusal: &WalletError,
    again: Again<'_>,
    out: &mut impl std::io::Write,
) -> Result<Rebuilt, WalletError> {
    let stop = |why: String| {
        WalletError::Other(format!(
            "The server refused the send: {refusal}. It does not accept one signature for several coins of an address yet. The refused send left no record in this wallet: check that it was not paid before paying again. With one signature per coin the send cannot be made: {why}"
        ))
    };
    let q = again().map_err(|e| stop(e.to_string()))?;
    let known = |u: &Utxo| p.inputs.iter().any(|v| v.outpoint == u.outpoint);
    if q.shared || !q.inputs.iter().any(known) {
        return Err(stop(
            "built from all coins it would spend none of the refused send's coins, or share a signature again, so it is not offered.".into(),
        ));
    }
    say(
        out,
        &format!(
            "The refused send could not be signed again from its own {} coins, each coin by itself. It left no record in this wallet: check that it was not paid before paying again. The send below was built from all coins of the address: {} coins, {} of them not in the refused send.",
            p.inputs.len(),
            q.inputs.len(),
            q.inputs.iter().filter(|u| !known(u)).count()
        ),
    );
    Ok(Rebuilt {
        preview: q,
        refusal: refusal.to_string(),
        first: FirstPreview {
            fee: p.fee,
            amount: p.amount,
            change: p.change,
            inputs: p.inputs.len(),
            expiry_height: p.expiry_height,
        },
    })
}

/// The new confirmation a rebuilt send needs before it is sent (its preview and notice are
/// printed by then). `--rebuilt-fee <zat>` (`flag`) confirms it when it names at least the new
/// fee, and refuses it when it names less; without the flag one line is read from `input` and
/// only `yes` confirms. An unusual fee is shown with its note and confirmed the same way: no
/// earlier acknowledgement counts.
fn confirm_rebuilt(
    r: &Rebuilt,
    flag: Option<i64>,
    input: &mut impl std::io::BufRead,
    out: &mut impl std::io::Write,
) -> Result<(), WalletError> {
    let fee = r.preview.fee;
    if let Some(note) = &r.preview.fee_note {
        say(out, &format!("unusual fee: {note}"));
    }
    let named = match flag {
        Some(max) if fee <= max => Some(fee),
        Some(max) => {
            say(
                out,
                &format!("--rebuilt-fee {max} does not cover the new fee of {fee} zat"),
            );
            None
        }
        None => {
            say(
                out,
                &format!(
                    "Send it at the new fee of {}? Type yes to send, anything else to stop:",
                    yec(fee)
                ),
            );
            let mut line = String::new();
            let read = input.read_line(&mut line).is_ok();
            (read && line.trim() == "yes").then_some(fee)
        }
    };
    yew_core::build::pq_send::require_rebuilt_fee(r, named).map_err(|_| {
        WalletError::Other(format!(
            "not sent: the send was signed again at a fee of {fee} zat and that fee was not confirmed (run again, or pass --rebuilt-fee {fee})"
        ))
    })
}

/// `--rebuilt-fee <zat>` among `rest`: the highest fee at which a send that had to be signed
/// again (the server refused its shared signature) is sent without asking.
fn rebuilt_fee_flag(rest: &[String]) -> Option<i64> {
    let at = rest.iter().position(|a| a == "--rebuilt-fee")?;
    match rest.get(at + 1).and_then(|z| z.parse::<i64>().ok()) {
        Some(zat) if zat > 0 => Some(zat),
        _ => usage(),
    }
}

fn print_pq_preview(out: &mut impl std::io::Write, p: &PqSendPreview) {
    let tx = yew_core::tx::Transaction::parse(&p.raw).map(|(t, _)| t);
    let _ = writeln!(
        out,
        "pq preview: from {} to {} amount {} fee {} change {} inputs {} ({}) transparent outputs {} txid {}",
        p.from,
        if matches!(p.path, yew_core::gate::Path::PqToSapling(_)) {
            "a Sapling address"
        } else {
            "a transparent address"
        },
        p.amount,
        p.fee,
        p.change,
        p.inputs.len(),
        p.inputs.iter().map(|u| u.class.as_str()).collect::<Vec<_>>().join(","),
        tx.as_ref().map(|t| t.vout.len()).unwrap_or(usize::MAX),
        txid_hex(&p.txid)
    );
}

/// The text of a file of at most `limit` bytes. The limit holds while it is read, so also for a
/// pipe or a device, which state no size.
fn read_within(path: &str, limit: usize) -> String {
    let file = fail(std::fs::File::open(path));
    match fail(yew_core::multisig::read_text_within(file, limit)) {
        Some(text) => text,
        None => fail(Err(format!("{path} is too large, or is not text"))),
    }
}

/// A container file, read for this network. A file longer than any container is not read.
fn read_draft(network: Network, path: &str) -> MultisigDraft {
    let text = read_within(path, ms::MAX_CONTAINER_TEXT + 2);
    fail(MultisigDraft::from_text(network, text.trim_end()))
}

/// Show a payment with its coins compared with the chain. When they cannot be, or differ, it is
/// shown as the file says it, and the command ends with the reason.
/// Returns the proof of the comparison, so that the core does not fetch the coins a second time.
async fn show_checked(
    network: Network,
    client: &CompactClient,
    d: &MultisigDraft,
    next: &ms::NextBlock,
) -> ms::CheckedAmounts {
    let checked = d.check_amounts(client).await;
    print_draft(network, d, checked.is_ok());
    if let Some(why) = d.view().expiring_soon(next.height) {
        println!("note      {why}");
    }
    fail(checked)
}

/// Whether the line typed at a question confirms it: `yes` alone. No input, `y` and `no` do not.
fn confirms(answer: &str) -> bool {
    answer.trim() == "yes"
}

/// Ask on the terminal; anything but `yes` ends the command.
fn confirm(question: &str) {
    use std::io::Write;
    print!("{question} Type yes: ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    if !confirms(&answer) {
        fail::<()>(Err("not confirmed; nothing was signed"));
    }
}

fn write_draft(path: &str, d: &MultisigDraft) {
    fail(std::fs::write(path, format!("{}\n", d.to_text())));
}

/// Everything a co-signer must see before signing. `checked`: the coins were compared with the
/// chain; else the amounts and the fee are marked as the file's word.
fn print_draft(network: Network, d: &MultisigDraft, checked: bool) {
    let v = d.view();
    for line in v.lines(network, checked) {
        println!("{line}");
    }
    let names = |places: &[usize]| {
        let all: Vec<String> = places
            .iter()
            .map(|i| v.policy.key_address(network, *i))
            .collect();
        all.join(" ")
    };
    println!(
        "signed    {} of {} {}",
        v.signers.len(),
        v.policy.k(),
        names(&v.signers)
    );
    if !v.invalid_signers.is_empty() {
        println!("INVALID   {}", names(&v.invalid_signers));
    }
}

/// The value of `--name` behind the command.
fn option_after<'a>(o: &'a Opts, name: &str) -> Option<&'a str> {
    let at = o.rest.iter().position(|a| a == name)?;
    Some(o.rest.get(at + 1).unwrap_or_else(|| usage()))
}

fn mint_line(m: &MintRow) -> String {
    format!(
        "{:>3} {:<5} {:<17} {} lock {} claim {} R {} expiry {} collateral {} zat fee {} attest {} carrier {}:{} main {} sweep {}{}",
        m.id,
        m.kind.as_str(),
        m.state.as_str(),
        dollars(m.cents as i64),
        m.lock_height,
        m.claim_height,
        m.ref_height,
        m.expiry_height,
        m.collateral_zat,
        m.fee_zat,
        m.attest_fee_zat,
        txid_hex(&m.carrier_txid),
        m.carrier_vout,
        if m.main_txid == [0; 32] { "-".into() } else { txid_hex(&m.main_txid) },
        if m.sweep_txid == [0; 32] { "-".into() } else { txid_hex(&m.sweep_txid) },
        if m.note.is_empty() { String::new() } else { format!(" ({})", m.note) }
    )
}

fn parse_txid(s: &str) -> [u8; 32] {
    txid_from_hex(s).unwrap_or_else(|e| {
        eprintln!("bad txid {s}: {e}");
        exit(2)
    })
}

fn parse_id(s: Option<&String>) -> i64 {
    s.and_then(|x| x.parse().ok()).unwrap_or_else(|| usage())
}

#[tokio::main]
async fn main() {
    let o = parse_opts();
    let cmd = o.rest.first().map(String::as_str).unwrap_or("version");
    match cmd {
        "version" => println!(
            "yew-cli {} (yew-core {})",
            env!("CARGO_PKG_VERSION"),
            yew_core::VERSION
        ),
        // A fresh 24-word mnemonic written to a new file (mode 0600), never printed: a throwaway
        // wallet for a smoke run against a public server (the app generates its own).
        "new-seed" => {
            let path = o.rest.get(1).unwrap_or_else(|| usage());
            let words = fail(yew_core::api::generate_seed_words(24));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = fail(opts.open(path));
            fail(std::io::Write::write_all(
                &mut f,
                format!("{words}\n").as_bytes(),
            ));
            println!("wrote a new 24-word seed to {path}");
        }
        "status" => {
            let (mut c, _, a) = clients(&o).await;
            let info = fail(c.lightd_info().await);
            println!("server    {} ({})", o.server, info.version);
            println!(
                "chain     {} (wallet: {})",
                info.chain_name,
                o.network.chain_name()
            );
            println!("branch id {:08x}", info.branch_id);
            println!("tip       {}", info.block_height);
            println!("taddr     {}", info.taddr_support);
            println!("zcashd    {}", info.zcashd_build);
            match &a {
                Availability::Absent => println!("yellowback absent (T0 only)"),
                Availability::Present { info, enabled, active } => println!(
                    "yellowback rpcversion {} enabled {enabled} active {active} usable {} (server {})",
                    info.rpcversion,
                    a.usable(),
                    info.server_version
                ),
            }
            if std::env::var("YEW_SEED").is_ok() || o.seed_file.is_some() {
                let w = open_wallet(&o);
                println!(
                    "wallet    {} (birthday {}, synced to {})",
                    o.wallet,
                    fail(w.birthday()),
                    fail(w.store.meta_u64("last_synced_height"))
                );
                println!("addresses {}", fail(w.addresses()).len());
            }
        }
        "yed-info" => {
            let (_, mut v, a) = clients(&o).await;
            match a {
                Availability::Absent => println!("yellowback absent (UNIMPLEMENTED)"),
                Availability::Present {
                    info,
                    enabled,
                    active,
                } => {
                    println!("rpcversion   {}", info.rpcversion);
                    println!("enabled      {enabled}");
                    println!("active       {active}");
                    println!("network      {}", info.network);
                    println!("height       {} (chain {})", info.height, info.chain_height);
                    println!("healthy      {} {}", info.healthy, info.unhealthy_reason);
                    if let Some(u) = &info.upgrade {
                        println!(
                            "upgrade      {} {} at {} branch {} attestorSet {} claimDelay {}",
                            u.name,
                            u.status,
                            u.activation_height,
                            u.branch_id,
                            u.attestor_set_id,
                            u.claim_delay
                        );
                    }
                    if let Some(at) = &info.attest {
                        println!(
                            "attest       {} armed {} seated {}",
                            at.status, at.armed, at.seated_count
                        );
                    }
                    if let Some(p) = &info.params {
                        println!(
                            "params       feeZat {} tokenValueZat {} refWindow {}",
                            p.fee_zat, p.token_value_zat, p.ref_window
                        );
                    }
                    println!("server       {}", info.server_version);
                    let yb = v.client_mut().expect("present");
                    let s = fail(yb.stats().await);
                    println!(
                        "stats        supply {} in {} active vault(s), minting allowed {}, global ratio {} bps",
                        dollars(s.supply_cents),
                        s.active_vaults,
                        s.minting_allowed,
                        s.global_ratio_bps
                    );
                }
            }
        }
        "price" => {
            let (_, mut v, _) = clients(&o).await;
            let yb = v.client_mut().unwrap_or_else(|| {
                eprintln!("yellowback absent: no price");
                exit(1)
            });
            let p = fail(yb.price(0).await);
            println!(
                "{}",
                price_line(if p.p_mint > 0 { Some(p.p_mint) } else { None })
            );
            println!(
                "height {} armed {} attest {} pFast {} pMid {} pSlow {} pClaim {} xMint {}",
                p.height,
                p.armed,
                p.attest_status,
                p.p_fast,
                p.p_mid,
                p.p_slow,
                p.p_claim,
                p.x_mint
            );
        }
        "address" if o.rest.iter().any(|a| a == "--shielded") => {
            let w = open_wallet(&o);
            let new = o.rest.iter().any(|a| a == "--new");
            let sh = fail(w.shielded());
            let last = fail(w.store.meta_u64("sapling_diversifier"));
            let (j, addr) = if new {
                let start = if last == 0 {
                    sh.default_address().0 + 1
                } else {
                    last + 1
                };
                let (j, a) = fail(sh.address_at(start));
                fail(w.store.set_meta("sapling_diversifier", &j.to_string()));
                (j, a)
            } else if last == 0 {
                sh.default_address()
            } else {
                fail(sh.address_at(last))
            };
            println!("{addr}");
            println!("m/32'/347'/0' diversifier {j}");
        }
        "params-status" => {
            let dir = params_dir(&o);
            let st = yew_core::sapling_params::status(&dir);
            println!(
                "{}: spend {} output {} ({} bytes missing)",
                dir.display(),
                if st.spend_present {
                    "present"
                } else {
                    "missing"
                },
                if st.output_present {
                    "present"
                } else {
                    "missing"
                },
                st.missing_bytes
            );
            if st.present() {
                fail(yew_core::sapling_params::ensure_verified(&dir));
                println!("verified against the pinned SHA-256s");
            }
        }
        "params-download" => {
            let url = o.rest.get(1).unwrap_or_else(|| usage());
            let src = fail(yew_core::sapling_params::ParamsSource::parse(url));
            let dir = params_dir(&o);
            let st = fail(
                yew_core::sapling_params::download(&src, &dir, |p| {
                    eprint!("\r{} {}/{} bytes", p.file, p.done, p.total);
                })
                .await,
            );
            eprintln!();
            println!(
                "{}: verified ({} bytes missing)",
                dir.display(),
                st.missing_bytes
            );
        }
        // beta4: the receive key's post-quantum plain-YEC address (FN-DSA-512, or SLH-DSA with --slh)
        "pq-address" => {
            let w = open_wallet(&o);
            let row = fail(w.receive_address(false));
            let id = if o.rest.iter().any(|a| a == "--slh") {
                w.pq_owner_id(row.index)
            } else {
                w.falcon_holder_id(&row).unwrap_or_else(|| {
                    eprintln!("this key has no Falcon pair");
                    exit(1)
                })
            };
            println!(
                "{}",
                yew_core::keys::encode_pq_yec(w.network, &id).unwrap_or_default()
            );
        }
        // beta4: the mining rewards (coinbase outputs) and the blocks until each can be moved
        "rewards" => {
            let w = open_wallet(&o);
            let tip = fail(w.store.meta_u64("last_synced_height"));
            for u in fail(w.spendable_utxos()) {
                if u.class.is_coinbase() {
                    let n = yew_core::coins::coinbase_matures_in(u.height, tip);
                    println!(
                        "{:<12} {:>12} zat height {:>6} {} {} {}",
                        u.class.as_str(),
                        u.value,
                        u.height,
                        if n == 0 {
                            "mature".to_string()
                        } else {
                            format!("matures in {n} blocks")
                        },
                        u.outpoint.display(),
                        u.address
                    );
                }
            }
        }
        // a plain YEC send from an own post-quantum address (to s…, a post-quantum or a ys1… address)
        "pq-send" => {
            let (from, to, zat) = match (o.rest.get(1), o.rest.get(2), o.rest.get(3)) {
                (Some(f), Some(t), Some(z)) => (
                    f.clone(),
                    t.clone(),
                    z.parse::<i64>().unwrap_or_else(|_| usage()),
                ),
                _ => usage(),
            };
            let (w, mut c, mut v, r) = synced_both(&o).await;
            let side = yew_core::shielded_keys::is_sapling_address(w.network, &to).then(|| {
                fail(yew_core::build::pq_send::SaplingSide::of(
                    &w,
                    &params_dir(&o),
                ))
            });
            let build = || match &side {
                Some(side) => yew_core::build::pq_send::build_pq_to_sapling(
                    &w,
                    side,
                    &from,
                    &to,
                    zat,
                    r.tip,
                    r.branch_id,
                ),
                None => {
                    yew_core::build::pq_send::build_pq_send(&w, &from, &to, zat, r.tip, r.branch_id)
                }
            };
            let p = fail(build());
            print_pq_preview(&mut std::io::stdout(), &p);
            let rebuilt_fee = rebuilt_fee_flag(&o.rest);
            let side = side.as_ref();
            let txid = send_pq(&w, &mut c, &mut v, side, p, &r, rebuilt_fee, &build).await;
            println!("sent {txid}");
        }
        // beta4: move the mature mining rewards of an own address to the own Sapling address at
        // the exact amount (a post-quantum address: build_pq_reward_move; s…: plan_reward_shield)
        "reward-move" => {
            let from = o.rest.get(1).cloned().unwrap_or_else(|| usage());
            let (mut w, mut c, mut v, r) = synced_both(&o).await;
            if yew_core::keys::parse_pq_yec_address(w.network, &from).is_ok() {
                let side = fail(yew_core::build::pq_send::SaplingSide::of(
                    &w,
                    &params_dir(&o),
                ));
                let to = fail(w.shielded()).default_address().1;
                let build = || {
                    yew_core::build::pq_send::build_pq_reward_move(
                        &w,
                        &side,
                        &from,
                        &to,
                        r.tip,
                        r.branch_id,
                    )
                };
                let p = fail(build());
                print_pq_preview(&mut std::io::stdout(), &p);
                let rebuilt_fee = rebuilt_fee_flag(&o.rest);
                let side = Some(&side);
                let txid = send_pq(&w, &mut c, &mut v, side, p, &r, rebuilt_fee, &build).await;
                println!("sent {txid}");
            } else {
                let plan = fail(yew_core::build::yec_move::plan_reward_shield(
                    &w, &from, r.tip,
                ));
                if let Funding::Shield(p) = &plan.funding {
                    println!(
                        "reward shield: amount {} fee {} change {} inputs {} ({}) to the own Sapling address",
                        p.amount,
                        p.fee,
                        p.change,
                        p.inputs.len(),
                        p.inputs
                            .iter()
                            .map(|u| u.class.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                                            );
                }
                let sent = fail(
                    yec_private::confirm_yec_send(&mut w, &mut c, &mut v, &plan, &params_dir(&o))
                        .await,
                );
                println!("sent {}", sent.txid);
            }
        }
        "address" => {
            let w = open_wallet(&o);
            let new = o.rest.iter().any(|a| a == "--new");
            let row = fail(w.receive_address(new));
            // TOK-PQ: once Falcon is active (mainnet/testnet always; regtest from its height, or
            // `--falcon`), the YED receive address is the key's Falcon holder (53 characters).
            let falcon = o.rest.iter().any(|a| a == "--falcon") || w.falcon_now();
            match w.falcon_holder_address(&row).filter(|_| falcon) {
                Some(f) => println!("{f}"),
                None => println!("{}", row.address_ye),
            }
            println!("{}", row.address_s);
            println!("m/44'/347'/0'/{}/{}", row.chain, row.index);
        }
        "balance" => {
            let w = open_wallet(&o);
            let b = fail(w.balances());
            let utxos = fail(w.store.utxos());
            println!("YED            {}", dollars(b.yed_cents as i64));
            if b.yed_pending_cents > 0 {
                println!("YED pending    {}", dollars(b.yed_pending_cents as i64));
            }
            println!("{}", price_line(b.price_micro_usd));
            println!("YEC available  {}", yec(b.yec_zat));
            println!("reserved       {} (for YED fees)", yec(b.yec_reserved_zat));
            if b.yec_pending_zat > 0 {
                println!("YEC pending    {}", yec(b.yec_pending_zat));
            }
            if let Some(sh) = w.shielded.as_ref() {
                let z = fail(sh.balance());
                println!(
                    "private YEC    {} (spendable {}, pending {}){}",
                    yec(z.total_zat as i64),
                    yec(z.spendable_zat as i64),
                    yec((z.pending_change_zat + z.pending_incoming_zat) as i64),
                    if z.registered && !z.sendable {
                        format!(
                            " scanned to {} of {}: sending available at 100%",
                            z.scanned_height, z.tip_height
                        )
                    } else {
                        String::new()
                    }
                );
            }
            let held: Vec<&yew_core::coins::Utxo> = utxos
                .iter()
                .filter(|u| u.class == UtxoClass::Held)
                .collect();
            if !held.is_empty() {
                println!(
                    "held           {} output(s), {} (TOKEN_VALUE, not listed by GetAddressTokens; unspendable)",
                    held.len(),
                    yec(held.iter().map(|u| u.value).sum())
                );
            }
            let locked = fail(w.store.locks()).len();
            let pending = fail(w.store.history())
                .into_iter()
                .filter(|h| h.pending)
                .count();
            println!(
                "utxos {} (locked {}), pending tx {}, synced to {}",
                utxos.len(),
                locked,
                pending,
                fail(w.store.meta_u64("last_synced_height"))
            );
        }
        "coins" => {
            let w = open_wallet(&o);
            let locked: std::collections::HashSet<_> = fail(w.store.locks())
                .into_iter()
                .map(|l| l.outpoint)
                .collect();
            for u in fail(w.store.utxos()) {
                println!(
                    "{:<14} {:>12} zat {:>10} {:>6} {} {}{}",
                    u.class.as_str(),
                    u.value,
                    if u.cents > 0 {
                        dollars(u.cents as i64)
                    } else {
                        String::new()
                    },
                    if u.height > 0 {
                        u.height.to_string()
                    } else {
                        "pending".into()
                    },
                    u.outpoint.display(),
                    u.address,
                    if locked.contains(&u.outpoint) {
                        " [locked]"
                    } else {
                        ""
                    }
                );
            }
        }
        "sync" => {
            let (w, mut c, mut v, r) = synced_both(&o).await;
            for m in fail(w.mints()) {
                if m.state == MintState::Lapsed {
                    match w.mint_sweep(&mut c, &mut v, m.id, r.tip, r.branch_id).await {
                        Ok(f) => println!("mint {}: lapsed, sweep {} sent", m.id, f.txid),
                        Err(e) => println!("mint {}: lapsed, sweep not sent: {e}", m.id),
                    }
                }
            }
            println!(
                "synced to {} (branch {:08x}): {} addresses, {} tx, {} utxos, {} tokens, {} labelled, {} locks released{}",
                r.tip, r.branch_id, r.addresses, r.transactions, r.utxos, r.tokens, r.labelled, r.locks_released,
                if r.yellowback { "" } else { " (yellowback absent)" }
            );
            println!(
                "YED {} (pending {}); YEC available {}, reserved {}",
                dollars(r.yed.0 as i64),
                dollars(r.yed.1 as i64),
                yec(r.yec.0),
                yec(r.yec.1)
            );
            println!("{}", price_line(r.price_micro_usd));
        }
        "send-yec" => {
            let (to, zat) = match (o.rest.get(1), o.rest.get(2)) {
                (Some(a), Some(z)) => (a.clone(), z.parse::<i64>().unwrap_or_else(|_| usage())),
                _ => usage(),
            };
            let all = o.rest.iter().any(|a| a == "--all");
            // --link: combine coins of several public addresses (beta2 D-5, links them publicly)
            let link = o.rest.iter().any(|a| a == "--link");
            let memo = o
                .rest
                .iter()
                .position(|a| a == "--memo")
                .map(|i| o.rest.get(i + 1).cloned().unwrap_or_else(|| usage()));
            let (mut w, mut c, mut v, r) = synced_both(&o).await;
            let plan = fail(yec_private::plan_yec_send(
                &mut w,
                &to,
                zat,
                all,
                link,
                memo.as_deref(),
                r.tip,
                r.branch_id,
            ));
            match &plan.funding {
                Funding::Transparent(p) => println!(
                    "transparent funding: to {} amount {}{} fee {} change {} inputs {} expiry {}",
                    p.to,
                    yec(p.amount),
                    if p.amount_bumped {
                        " (bumped +1 zat off TOKEN_VALUE)"
                    } else {
                        ""
                    },
                    p.fee,
                    p.change,
                    p.inputs.len(),
                    p.expiry_height
                ),
                Funding::Shielded(p) => println!(
                    "private funding: to {} amount {} fee {} change {} notes {} expiry {}{}{}",
                    p.to,
                    yec(p.amount_zat as i64),
                    p.fee_zat,
                    p.change_zat,
                    p.notes,
                    p.expiry_height,
                    p.memo
                        .as_ref()
                        .map(|m| format!(" memo {m:?}"))
                        .unwrap_or_default(),
                    if plan.reveals_shielded {
                        " — this send leaves the private pool"
                    } else {
                        ""
                    }
                ),
                Funding::Shield(p) => println!(
                    "move to private: amount {} fee {} change {} inputs {} expiry {}",
                    yec(p.amount),
                    p.fee,
                    p.change,
                    p.inputs.len(),
                    p.expiry_height
                ),
            }
            let sent = fail(
                yec_private::confirm_yec_send(&mut w, &mut c, &mut v, &plan, &params_dir(&o)).await,
            );
            if plan.funding.needs_params() {
                println!(
                    "proved in {} ms (parameters {} ms)",
                    sent.prove_millis, sent.params_millis
                );
            }
            println!("sent {}", sent.txid);
        }
        "send-yed" => {
            let args = &o.rest[1..];
            if args.is_empty() || !args.len().is_multiple_of(2) {
                usage();
            }
            let recipients: Vec<(String, u64)> = args
                .chunks(2)
                .map(|p| {
                    (
                        p[0].clone(),
                        p[1].parse::<u64>().unwrap_or_else(|_| usage()),
                    )
                })
                .collect();
            let (w, mut c, mut v, r) = synced(&o).await;
            let p = fail(yed_transfer::build_yed_transfer(
                &w,
                &recipients,
                r.tip,
                r.branch_id,
            ));
            println!(
                "sending {} to {} recipient(s): stage {} yed inputs {} change {} | yec inputs {} fee {} zat change {} zat | expiry {} payload {}",
                dollars(recipients.iter().map(|r| r.1 as i64).sum()),
                recipients.len(),
                p.stage.name(),
                p.yed_inputs.len(),
                dollars(p.change_cents as i64),
                p.yec_inputs.len(),
                p.fee,
                p.yec_change,
                p.expiry_height,
                yew_core::keys::hex(&p.payload)
            );
            let (txid, val) = fail(yed_transfer::broadcast(&w, &mut c, &mut v, &p, None).await);
            println!(
                "sent {txid} (node dry run: verdict {} valid {} burned {} yedIn {} yedOut {})",
                val.verdict, val.valid, val.burned, val.yed_in, val.yed_out
            );
        }
        "fee-reference" => {
            // review YEW-REVIEW-5 M1: the reference price the unusual-fee check uses, and the way
            // out of one a server poisoned
            let w = open_wallet(&o);
            if o.rest.iter().any(|a| a == "--reset") {
                fail(w.reset_fee_reference());
                println!("fee reference reset: until 3 days have reported a YEC price again, every fee above 0.1 YEC needs its own confirmation");
            }
            let r = w.fee_reference();
            println!(
                "reference {} uUSD per YEC from {} day(s) of reports in the last 30{}",
                r.price,
                r.observations,
                if r.weak() {
                    " (weak: fees above 0.1 YEC are flagged)"
                } else {
                    ""
                }
            );
        }
        "export-wif" => {
            let addr = o.rest.get(1).cloned().unwrap_or_else(|| usage());
            let w = open_wallet(&o);
            println!("{}", fail(w.export_wif(&addr)));
        }
        "import-wif" => {
            let wif = o.rest.get(1).cloned().unwrap_or_else(|| usage());
            let w = open_wallet(&o);
            let row = fail(w.import_wif(&wif));
            println!(
                "imported {} / {} (not covered by the seed backup; run sync)",
                row.address_ye, row.address_s
            );
        }
        "history" => {
            let mut w = open_wallet(&o);
            if let Some(sh) = w.shielded.as_mut() {
                for z in fail(sh.history()) {
                    println!(
                        "{} {:>8} {:>+14} zat private{}{}",
                        txid_hex(&z.txid),
                        if z.height == 0 {
                            "pending".to_string()
                        } else {
                            z.height.to_string()
                        },
                        z.delta_zat,
                        if z.memo.is_empty() {
                            String::new()
                        } else {
                            format!(" memo {:?}", z.memo)
                        },
                        if z.expired { " (expired)" } else { "" }
                    );
                }
            }
            for h in fail(w.store.history()) {
                println!(
                    "{} {:>8} {:>+14} zat {:>+12} {:<32}{}{}{}",
                    txid_hex(&h.txid),
                    if h.pending {
                        "pending".to_string()
                    } else {
                        h.height.to_string()
                    },
                    h.yec_delta,
                    if h.yed_delta != 0 || !h.kind.is_empty() {
                        dollars(h.yed_delta)
                    } else {
                        String::new()
                    },
                    if h.label.is_empty() {
                        if h.has_payload {
                            if h.labelled {
                                "(payload, not yellowback)"
                            } else {
                                "(payload, unlabelled)"
                            }
                        } else {
                            ""
                        }
                        .to_string()
                    } else {
                        h.label.clone()
                    },
                    if h.verdict.is_empty() {
                        String::new()
                    } else {
                        format!(" verdict {}", h.verdict)
                    },
                    if h.shielded { " shielded" } else { "" },
                    if h.pending { " (unconfirmed)" } else { "" }
                );
            }
        }
        "mint-estimate" => {
            let (cents, lock) = match (o.rest.get(1), o.rest.get(2)) {
                (Some(c), Some(l)) => (
                    c.parse::<u64>().unwrap_or_else(|_| usage()),
                    l.parse::<u32>().unwrap_or_else(|_| usage()),
                ),
                _ => usage(),
            };
            let (w, _, mut v, r) = synced(&o).await;
            let e = fail(
                w.mint_estimate(
                    &mut v,
                    cents,
                    lock,
                    r.tip,
                    yew_core::build::mint::MintSource::Ecc,
                )
                .await,
            );
            println!(
                "mint {} class {} R {} lock {} claim {} | required {} zat -> collateral {} zat, fee {} zat to {:?}, attestor fee {} zat, carrier {} zat | total {} zat, available {} zat: {}",
                dollars(e.cents as i64),
                e.term_class,
                e.ref_height,
                e.lock_height,
                e.claim_height,
                e.required_zat,
                e.collateral_zat,
                e.fee_zat,
                e.payee,
                e.attest_fee_zat,
                yew_core::params::CARRIER_VALUE,
                e.total_zat,
                e.available_zat,
                if e.affordable() { "affordable" } else { "NOT affordable" }
            );
            println!(
                "{} armed {} bundle seqs {:?}",
                price_line(if e.p_mint > 0 { Some(e.p_mint) } else { None }),
                e.armed,
                e.bundle_seqs
            );
        }
        "mint-start" => {
            let (cents, lock) = match (o.rest.get(1), o.rest.get(2)) {
                (Some(c), Some(l)) => (
                    c.parse::<u64>().unwrap_or_else(|_| usage()),
                    l.parse::<u32>().unwrap_or_else(|_| usage()),
                ),
                _ => usage(),
            };
            let (w, mut c, mut v, r) = synced(&o).await;
            // The CLI confirms the estimate it just printed (audit G-2): the start's answer
            // must match it.
            let e = fail(
                w.mint_estimate(
                    &mut v,
                    cents,
                    lock,
                    r.tip,
                    yew_core::build::mint::MintSource::Ecc,
                )
                .await,
            );
            println!(
                "estimate: collateral {} zat, fee {} zat to {:?}, class {}",
                e.collateral_zat, e.fee_zat, e.payee, e.term_class
            );
            let confirmed = yew_core::build::mint::ConfirmedTerms {
                collateral_zat: e.collateral_zat,
                fee_zat: e.fee_zat,
                payee: e.payee.clone(),
                term_class: e.term_class.clone(),
                // an unusual fee is refused here: the CLI has no second confirmation
                accept_unusual_fee: None,
                // the CLI funds a mint from the wallet's ECC (public) coins only
                carrier_fee_zat: Some(e.carrier_fee_zat),
                accept_unusual_carrier_fee: None,
            };
            let id = fail(
                w.mint_start(
                    &mut c,
                    &mut v,
                    cents,
                    lock,
                    Some(&confirmed),
                    r.tip,
                    r.branch_id,
                    yew_core::build::mint::MintSource::Ecc,
                )
                .await,
            );
            let m = fail(w.store.mint(id)).expect("row");
            println!("mint {id} started: carrier {} sent (window closes at {}); after one block: sync, then mint-finish {id}", txid_hex(&m.carrier_txid), m.expiry_height);
            println!("{}", mint_line(&m));
        }
        "mint-status" => {
            let w = open_wallet(&o);
            let want = o.rest.get(1).and_then(|x| x.parse::<i64>().ok());
            for m in fail(w.mints()) {
                if want.is_none_or(|id| id == m.id) {
                    println!("{}", mint_line(&m));
                }
            }
        }
        "mint-finish" => {
            let id = parse_id(o.rest.get(1));
            let (w, mut c, mut v, r) = synced(&o).await;
            let f = fail(
                w.mint_finish(&mut c, &mut v, id, r.tip, r.branch_id, None)
                    .await,
            );
            println!(
                "mint {id}: sent {} (node dry run: verdict {} valid {} type {} path {:?} yedIn {} yedOut {} fee {})",
                f.txid, f.validation.verdict, f.validation.valid, f.validation.tx_type, f.validation.path,
                f.validation.yed_in, f.validation.yed_out, f.validation.fee_zat
            );
        }
        "mint-sweep" => {
            let id = parse_id(o.rest.get(1));
            let (w, mut c, mut v, r) = synced(&o).await;
            let f = fail(w.mint_sweep(&mut c, &mut v, id, r.tip, r.branch_id).await);
            println!(
                "mint {id}: sweep {} sent (verdict {})",
                f.txid, f.validation.verdict
            );
        }
        "vaults" => {
            let (w, _, _, r) = synced(&o).await;
            for v in fail(w.vaults()) {
                println!(
                    "{}:{} {:<7} class {} minted {} collateral {} zat lock {} claim {} owner {} claimable {} underwaterAt {}{}{}",
                    txid_hex(&v.txid),
                    v.vout,
                    v.status,
                    v.term_class,
                    dollars(v.minted_cents as i64),
                    v.collateral_zat,
                    v.lock_height,
                    v.claim_height,
                    yew_core::keys::encode_yellowback(w.network, &v.owner_hash160),
                    v.claimable,
                    v.underwater_at,
                    if v.close_height > 0 { format!(" closed at {} by {}", v.close_height, v.closing_txid) } else { String::new() },
                    if v.is_open() && r.tip < v.lock_height as u64 { format!(" (redeemable in {} blocks)", v.lock_height as u64 - r.tip) } else if v.is_open() { " (REDEEMABLE)".into() } else { String::new() }
                );
            }
        }
        "redeem" => {
            let txid = parse_txid(o.rest.get(1).unwrap_or_else(|| usage()));
            let (w, mut c, mut v, r) = synced(&o).await;
            // Preview first (audit G-2): the fee and payee are printed before the broadcast.
            let p = fail(w.redeem_preview(&mut v, &txid, r.tip, r.branch_id).await);
            println!(
                "preview {}: burning {}, fee {} zat to {:?}, collateral {} zat back to {}",
                p.kind,
                dollars(p.burn_cents as i64),
                p.fee_zat,
                p.payee,
                p.collateral_out,
                p.collateral_address
            );
            let (sent, val) = fail(w.redeem_confirm(&mut c, &mut v, &p).await);
            println!(
                "{} {}: burning {} ({} inputs, stage {}, extra {} cents, change {}), fee {} zat to {}, collateral {} zat to {}, lockTime {} expiry {}",
                p.kind, sent, dollars(p.burn_cents as i64), p.yed_inputs.len(), p.stage.name(), p.extra_burn_cents,
                dollars(p.change_cents as i64), p.fee_zat, p.payee, p.collateral_out, p.collateral_address, p.lock_time, p.expiry_height
            );
            println!(
                "node dry run: verdict {} valid {} path {:?} burned {}",
                val.verdict, val.valid, val.path, val.burned
            );
        }
        "claimable" => {
            let (w, _, mut v, _) = synced(&o).await;
            for c in fail(w.claimable(&mut v).await) {
                println!(
                    "{} owner {} debt {} collateral {} zat claim {} clause {} pClaim {} fee {} attest {} residual {} -> claimant {} zat",
                    c.vault_txid, c.owner_address, dollars(c.minted_cents as i64), c.collateral_zat, c.claim_height,
                    c.claim_path, c.p_claim, c.fee_zat, c.attest_fee_zat, c.residual_zat, c.claimant_zat
                );
            }
        }
        "claim" => {
            let txid = parse_txid(o.rest.get(1).unwrap_or_else(|| usage()));
            let (w, mut c, mut v, r) = synced(&o).await;
            // The bounds are the ListClaimable row as `claimable` prints it (H-9.3).
            let shown = txid_hex(&txid);
            let entry = fail(w.claimable(&mut v).await)
                .into_iter()
                .find(|x| x.vault_txid == shown)
                .unwrap_or_else(|| {
                    eprintln!("claim-not-underwater: vault {shown} is not in ListClaimable");
                    std::process::exit(1)
                });
            let bounds = yew_core::build::terms::ClaimBounds {
                max_burn_cents: entry.minted_cents,
                min_out_zat: entry.claimant_zat,
                accept_unusual_fee: None,
            };
            let id = fail(
                w.claim(&mut c, &mut v, &txid, Some(&bounds), r.tip, r.branch_id)
                    .await,
            );
            let m = fail(w.store.mint(id)).expect("row");
            println!(
                "claim {id} started: carrier {} sent; after one block: sync, then mint-finish {id}",
                txid_hex(&m.carrier_txid)
            );
            println!("{}", mint_line(&m));
        }
        "intents" => {
            let (w, _, _, r) = synced(&o).await;
            for i in fail(w.intents()) {
                let rh = i.release_height();
                println!(
                    "{}:{} {:<9} {:<9} {} zat vault {} height {} release {}{}",
                    txid_hex(&i.outpoint.txid),
                    i.outpoint.n,
                    i.role,
                    i.state.as_str(),
                    i.value,
                    txid_hex(&i.vault_txid),
                    i.height,
                    rh.map(|h| h.to_string()).unwrap_or_else(|| "-".into()),
                    match yew_core::build::release::not_releasable(&i, r.tip) {
                        None => " (RELEASABLE)".to_string(),
                        Some(_) if i.state.open() => String::new(),
                        Some(_) => format!(" {}", i.note),
                    }
                );
            }
        }
        "release" => {
            let arg = o.rest.get(1).unwrap_or_else(|| usage());
            let (t, n) = arg.split_once(':').unwrap_or_else(|| usage());
            let op = yew_core::tx::OutPoint {
                txid: parse_txid(t),
                n: n.parse().unwrap_or_else(|_| usage()),
            };
            let (w, mut c, mut v, r) = synced(&o).await;
            let p = fail(w.release_preview(&op, r.tip, r.branch_id));
            println!(
                "preview release {}: {} zat to {} (fee from YEC, change {} zat)",
                arg, p.value, p.recipient_address, p.change
            );
            let (sent, val) = fail(w.release_confirm(&mut c, &mut v, &p, None).await);
            println!(
                "release {sent} sent (node dry run: verdict {} valid {} type {:?})",
                val.verdict, val.valid, val.tx_type
            );
        }
        "multisig-key" => {
            let (key, address) = fail(ms::new_cosigner_key(&open_wallet(&o)));
            println!("{address}");
            println!("co-signer key {}", key.index());
        }
        // the account file, on standard output
        "multisig-create" => {
            let k = parse_id(o.rest.get(1));
            let keys = o.rest.get(2..).unwrap_or_default();
            let policy = fail(MultisigPolicy::create(o.network, k, keys));
            println!("{}", policy.to_record(o.network));
        }
        "multisig-import" => {
            let path = o.rest.get(1).unwrap_or_else(|| usage());
            // bounded while it is read; `from_record` bounds its nesting before it is parsed
            let record = read_within(path, yew_core::multisig::MAX_RECORD_SIZE);
            let options = ms::ImportOptions {
                label: option_after(&o, "--label").unwrap_or_default().to_string(),
                birthday: o.birthday,
                watch_only: o.rest.iter().any(|a| a == "--watch-only"),
                ..Default::default()
            };
            let a = fail(ms::import_account(&open_wallet(&o), &record, &options));
            println!(
                "{} {} of {} {}",
                a.address,
                a.policy.k(),
                a.policy.n(),
                a.own_key
                    .map_or("watch-only".into(), |k| format!("own key {}", k.index()))
            );
        }
        "multisig-list" => {
            let (w, _, _, r) = synced(&o).await;
            if r.pq_unindexed {
                println!("{}", sync::PQ_UNINDEXED_NOTE);
            }
            for a in fail(ms::accounts(&w)) {
                println!(
                    "{} {} of {} {} in {} coins, {} in payments under way {}",
                    a.address,
                    a.policy.k(),
                    a.policy.n(),
                    yec(a.balance),
                    a.coins,
                    yec(a.locked),
                    a.label
                );
                println!("{}", a.policy.to_record(w.network));
            }
            // coins paid to a co-signer key itself: a plain post-quantum balance (pq-send)
            for k in fail(ms::cosigner_key_balances(&w)) {
                println!(
                    "co-signer key {} {} {} in {} coins, a plain post-quantum balance",
                    k.key.index(),
                    k.address,
                    yec(k.balance),
                    k.coins
                );
            }
        }
        "multisig-new" => {
            let (from, to, zat, path) =
                match (o.rest.get(1), o.rest.get(2), o.rest.get(3), o.rest.get(4)) {
                    (Some(f), Some(t), Some(z), Some(p)) => {
                        (f, t, z.parse::<i64>().unwrap_or_else(|_| usage()), p)
                    }
                    _ => usage(),
                };
            let (w, _, _, _) = synced(&o).await;
            let next = fail(ms::NextBlock::of(&w, None));
            let policy = fail(yew_core::keys::parse_pq_multisig_address(w.network, from));
            let options = ms::SpendOptions {
                subtract_fee: o.rest.iter().any(|a| a == "--subtract-fee"),
                ..Default::default()
            };
            let p = fail(ms::build_spend(
                &w,
                &policy,
                &[(to.clone(), zat)],
                &options,
                &next,
            ));
            print_draft(w.network, &p.draft, false);
            fail(ms::keep_spend(&w, &p));
            write_draft(path, &p.draft);
            println!("wrote {path}");
        }
        "multisig-show" => {
            let path = o.rest.get(1).unwrap_or_else(|| usage());
            print_draft(o.network, &read_draft(o.network, path), false);
        }
        "multisig-sign" => {
            let path = o.rest.get(1).unwrap_or_else(|| usage());
            let mut d = read_draft(o.network, path);
            let (w, c, _, _) = synced(&o).await;
            let next = fail(ms::NextBlock::of(&w, None));
            let checked = show_checked(w.network, &c, &d, &next).await;
            let guard = fail(ms::guard(&w, &d));
            if let (Some(note), Some(ack)) = (guard.note, guard.ack) {
                println!("{note}\nto accept it: --accept {ack}");
            }
            // nothing is signed before the payment was shown and the answer is yes
            if !o.rest.iter().any(|a| a == "--yes") {
                confirm("sign this payment with the keys of this wallet?");
            }
            let accept = option_after(&o, "--accept");
            let added = fail(ms::sign_checked(&w, &mut d, &checked, &next, accept));
            write_draft(path, &d);
            let v = d.view();
            println!(
                "signed with {added} key(s): {} of {}",
                v.signers.len(),
                v.policy.k()
            );
        }
        "multisig-combine" => {
            let (out, files) = match o.rest.get(1..) {
                Some([out, files @ ..]) if !files.is_empty() => (out, files),
                _ => usage(),
            };
            let drafts: Vec<MultisigDraft> =
                files.iter().map(|f| read_draft(o.network, f)).collect();
            let d = fail(MultisigDraft::combine_all(&drafts));
            write_draft(out, &d);
            print_draft(o.network, &d, false);
        }
        "multisig-send" => {
            let path = o.rest.get(1).unwrap_or_else(|| usage());
            let d = read_draft(o.network, path);
            let (w, mut c, mut v, _) = synced(&o).await;
            let next = fail(ms::NextBlock::of(&w, None));
            let checked = show_checked(w.network, &c, &d, &next).await;
            let accept = option_after(&o, "--accept");
            let sent = ms::send_checked(&w, &mut c, &mut v, &d, &checked, &next, accept).await;
            let (txid, _) = fail(sent);
            println!("sent {txid}");
        }
        other => {
            eprintln!("unknown command `{other}`");
            usage()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yew_core::build::pq_send;
    use yew_core::net::NetError;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const VAULT: u32 = yew_core::params::VAULT_BRANCH_ID;

    fn wallet_with_two_coins() -> (Wallet, String, String) {
        let seed = yew_core::keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let store = yew_core::store::Store::open_in_memory().unwrap();
        let mut w = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        let id = *w.own_pq_owners().unwrap().keys().min().unwrap();
        let from = yew_core::keys::encode_pq_yec(Network::Regtest, &id).unwrap();
        let utxos: Vec<Utxo> = (1u8..3)
            .map(|i| Utxo {
                outpoint: yew_core::tx::OutPoint {
                    txid: [i; 32],
                    n: 0,
                },
                address: from.clone(),
                script: yew_core::pq::pqpkh_script(&id).unwrap(),
                value: 30_000_000,
                height: 10,
                class: UtxoClass::PqOwned,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x42; 20]);
        (w, from, to)
    }

    fn refused(message: &str) -> WalletError {
        WalletError::Net(NetError::SendRejected {
            code: -26,
            message: message.into(),
        })
    }

    const NOT_YET: &str = "64: pq-shared-signature-not-yet";
    const AT: (u64, u32) = (100, VAULT);

    /// `pq-send` and `reward-move` after a refusal: a send the node refused for its shared
    /// signature comes back signed again with one signature per input, over the same coins, and
    /// is not rebuilt a second time; any other refusal, an unknown outcome and the refusal of a
    /// send that shares nothing are returned as they are.
    #[test]
    fn a_refused_shared_send_is_rebuilt_once() {
        let (w, from, to) = wallet_with_two_coins();
        // no network shares: the send has one signature per input
        let alone = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        assert!(!alone.shared && alone.inputs.len() == 2);
        let never: Again = &|| panic!("nothing is built anew here");
        let out = &mut Vec::new();
        let e = pq_refused(&w, None, &alone, refused(NOT_YET), AT, never, out).unwrap_err();
        assert_eq!(e.to_string(), refused(NOT_YET).to_string());
        // a first-use height given by the test: the send shares
        w.set_share_from_for_test(Some(0));
        let shared = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        assert!(shared.shared && shared.fee < alone.fee);
        // another refusal, and an unknown outcome, are no reason to sign again
        for other in [
            refused("18: bad-txns-inputs-spent"),
            refused("tx-expiring-soon"),
            WalletError::Other("server replied x for txid y".into()),
        ] {
            let text = other.to_string();
            let e = pq_refused(&w, None, &shared, other, AT, never, out).unwrap_err();
            assert_eq!(e.to_string(), text);
        }
        let r = pq_refused(&w, None, &shared, refused(NOT_YET), AT, never, out).unwrap();
        let q = &r.preview;
        assert!(!q.shared && q.inputs == shared.inputs && q.amount == shared.amount);
        assert_eq!((q.fee, r.first.fee), (alone.fee, shared.fee));
        assert!(pq_refused(&w, None, q, refused(NOT_YET), AT, never, out).is_err());
        assert!(out.is_empty());
    }

    /// The rebuilt send is sent only after a new confirmation: `yes` at the prompt, or
    /// `--rebuilt-fee` naming a fee that covers the new one. Anything else, a closed input and a
    /// flag that names less (the first fee, say) stop the run.
    #[test]
    fn a_rebuilt_send_needs_a_new_confirmation() {
        let (w, from, to) = wallet_with_two_coins();
        w.set_share_from_for_test(Some(0));
        let shared = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        let never: Again = &|| panic!("nothing is built anew here");
        let r = pq_refused(
            &w,
            None,
            &shared,
            refused(NOT_YET),
            AT,
            never,
            &mut Vec::new(),
        )
        .unwrap();
        let fee = r.preview.fee;
        assert!(fee > shared.fee);
        let ask = |flag: Option<i64>, typed: &str| {
            confirm_rebuilt(&r, flag, &mut typed.as_bytes(), &mut Vec::new())
        };
        // the prompt
        assert!(ask(None, "yes\n").is_ok());
        assert!(ask(None, " yes \n").is_ok());
        for typed in ["", "\n", "y\n", "no\n", "YES\n", "yes please\n"] {
            let e = ask(None, typed).unwrap_err().to_string();
            assert!(
                e.starts_with("not sent:") && e.contains(&format!("--rebuilt-fee {fee}")),
                "{typed:?}: {e}"
            );
        }
        // the flag: the prompt is not read
        assert!(ask(Some(fee), "").is_ok());
        assert!(ask(Some(fee + 1), "no\n").is_ok());
        for less in [shared.fee, fee - 1, 1] {
            assert!(ask(Some(less), "yes\n").is_err(), "{less}");
        }
        assert_eq!(rebuilt_fee_flag(&["pq-send".into(), "a".into()]), None);
        let args: Vec<String> = ["pq-send", "a", "b", "5", "--rebuilt-fee", "250000"]
            .map(String::from)
            .to_vec();
        assert_eq!(rebuilt_fee_flag(&args), Some(250_000));
    }

    /// The note of an unusual fee is printed before the rebuilt send is asked for, at the prompt
    /// and under `--rebuilt-fee` alike.
    #[test]
    fn the_unusual_fee_note_is_printed_before_the_question() {
        let (w, from, to) = wallet_with_two_coins();
        w.set_share_from_for_test(Some(0));
        let shared = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        let never: Again = &|| panic!("nothing is built anew here");
        let mut r = pq_refused(
            &w,
            None,
            &shared,
            refused(NOT_YET),
            AT,
            never,
            &mut Vec::new(),
        )
        .unwrap();
        let printed = |r: &Rebuilt, flag: Option<i64>| {
            let mut out = Vec::new();
            confirm_rebuilt(r, flag, &mut "yes\n".as_bytes(), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert!(!printed(&r, None).contains("unusual fee"));
        r.preview.fee_note = Some("NOTE-OF-THE-FEE".into());
        let text = printed(&r, None);
        let (note, question) = (
            text.find("unusual fee: NOTE-OF-THE-FEE\n").expect(&text),
            text.find("Send it at the new fee of").expect(&text),
        );
        assert!(note < question, "{text}");
        assert!(printed(&r, Some(r.preview.fee)).contains("unusual fee: NOTE-OF-THE-FEE\n"));
    }

    /// One run of `pq-send <from> <to> <zat>` as `main` makes it, from the open wallet on: the
    /// wallet file opened anew (a run remembers nothing of the one before), the preview built,
    /// then [`send_loop`] over a server that refuses every shared signature with the node's
    /// words and takes any other send. Returns the run's end, what it printed and every send
    /// that reached the server.
    fn run_pq_send(
        wallet: &str,
        (from, to, zat): (&str, &str, i64),
        typed: &str,
        flag: Option<i64>,
    ) -> (Result<String, WalletError>, String, Vec<PqSendPreview>) {
        let w = Wallet::open(wallet, Network::Regtest, PHRASE, "", None).unwrap();
        assert!(!w.shared_refused(), "a new run knows of no refusal");
        w.set_share_from_for_test(Some(0));
        falcon_on(&w);
        let build = || pq_send::build_pq_send(&w, from, to, zat, AT.0, AT.1);
        let p = build().unwrap();
        let mut reached = Vec::new();
        let server = async |p: &PqSendPreview, _ack: Option<&str>| {
            reached.push(p.clone());
            if p.shared {
                Err(refused(NOT_YET))
            } else {
                Ok(txid_hex(&p.txid))
            }
        };
        let mut out = Vec::new();
        let input = &mut typed.as_bytes();
        let end = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(send_loop(
                &w, None, p, AT, flag, &build, input, &mut out, server,
            ));
        (end, String::from_utf8(out).unwrap(), reached)
    }

    /// Falcon is active, as a synced wallet learns it from the server's terms.
    fn falcon_on(w: &Wallet) {
        let mut t = w.pq_terms();
        t.falcon_active = true;
        w.set_pq_terms_for_test(t);
    }

    /// A wallet file with `coins` FN-DSA-512 coins of 0.01 YEC at one address (Falcon signs fast
    /// in a debug build): (path, from, to).
    fn wallet_file(name: &str, coins: u8) -> (String, String, String) {
        let dir = std::env::temp_dir().join(format!("yew-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet.sqlite").to_str().unwrap().to_string();
        let mut w = Wallet::open(&path, Network::Regtest, PHRASE, "", None).unwrap();
        falcon_on(&w);
        let id = *w.own_falcon_holders().unwrap().keys().min().unwrap();
        let from = yew_core::keys::encode_pq_yec(Network::Regtest, &id).unwrap();
        let utxos: Vec<Utxo> = (1..=coins)
            .map(|i| Utxo {
                outpoint: yew_core::tx::OutPoint {
                    txid: [i; 32],
                    n: 0,
                },
                address: from.clone(),
                script: yew_core::pq::pqpkh_script(&id).unwrap(),
                value: 1_000_000,
                height: 10,
                class: UtxoClass::PqOwned,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&utxos).unwrap();
        let to = yew_core::keys::encode_p2pkh(Network::Regtest, &[0x42; 20]);
        (path, from, to)
    }

    /// Re-read C, finding 1. A refused shared send whose own coins do not cover the fee of one
    /// signature per coin is no dead end in the CLI: the same run builds it again from all
    /// coins, says so, and sends it only after its own confirmation. Every run starts with a
    /// newly opened wallet, so every run is refused once and ends the same way: nothing a text
    /// names depends on a run remembering the one before.
    #[test]
    fn a_refused_send_that_cannot_be_signed_again_is_built_anew_in_the_same_run() {
        let (path, from, to) = wallet_file("anew", 10);
        let send = (from.as_str(), to.as_str(), 2_990_000);
        // run 1: the user reads the new send and says no
        let (end, out, reached) = run_pq_send(&path, send, "no\n", None);
        let [first] = &reached[..] else {
            panic!("only the refused send reached the server: {reached:?}")
        };
        assert!(first.shared && first.inputs.len() == 3);
        let (said, preview, notice, question) = (
            out.find(
                "The refused send could not be signed again from its own 3 coins, each coin by itself. It left no record in this wallet: check that it was not paid before paying again. The send below was built from all coins of the address: 4 coins, 1 of them not in the refused send.\n",
            )
            .expect(&out),
            out.find("pq preview: ").expect(&out),
            out.find(&format!("The server refused the send: {}.", refused(NOT_YET)))
                .expect(&out),
            out.find("Send it at the new fee of").expect(&out),
        );
        assert!(
            said < preview && preview < notice && notice < question,
            "{out}"
        );
        assert!(out.contains("Coins spent: 4 instead of 3."), "{out}");
        assert!(!out.contains("Start the send again"), "{out}");
        let e = end.unwrap_err().to_string();
        let fee: i64 = e
            .rsplit_once("--rebuilt-fee ")
            .and_then(|(_, z)| z.trim_end_matches(')').parse().ok())
            .expect(&e);
        assert!(e.starts_with("not sent:") && fee > first.fee, "{e}");
        // run 2, the wallet opened anew: refused again, built again, and yes sends it
        let (end, out2, reached) = run_pq_send(&path, send, "yes\n", None);
        // (a Falcon signature is randomized, so only the txid differs)
        let but_txid = |text: &str| {
            let at = text.find(" txid ").expect(text) + 6;
            [&text[..at], &text[at + 64..]].concat()
        };
        assert_eq!(but_txid(&out2), but_txid(&out), "every run says the same");
        let [again, sent] = &reached[..] else {
            panic!("the refused send, then the confirmed one: {reached:?}")
        };
        assert_eq!(again.inputs, first.inputs);
        assert!(!sent.shared && sent.inputs.len() == 4 && sent.fee == fee);
        assert_eq!(sent.amount, first.amount);
        assert!(first.inputs.iter().all(|u| sent.inputs.contains(u)));
        assert_eq!(end.unwrap(), txid_hex(&sent.txid));
        // run 3: what the "not sent" text names works: --rebuilt-fee with that fee
        let (end, _, reached) = run_pq_send(&path, send, "", Some(fee));
        assert!(end.is_ok() && reached.len() == 2 && reached[1].fee == fee);
        // and a flag that names less sends nothing more
        let (end, _, reached) = run_pq_send(&path, send, "yes\n", Some(fee - 1));
        assert!(end.is_err() && reached.len() == 1);
    }

    /// The same refusal in a wallet whose coins cannot pay for one signature per coin at all:
    /// the run ends with the server's words, the real shortfall and where the coins are, and
    /// names no step that cannot work.
    #[test]
    fn a_send_no_coins_can_carry_ends_with_true_text() {
        let (path, from, to) = wallet_file("short", 3);
        let send = (from.as_str(), to.as_str(), 2_990_000);
        for _ in 0..2 {
            let (end, out, reached) = run_pq_send(&path, send, "yes\n", None);
            assert!(reached.len() == 1 && reached[0].shared);
            assert_eq!(out, "", "nothing is offered");
            let e = end.unwrap_err().to_string();
            assert!(
                e.starts_with(&format!(
                    "The server refused the send: {}. It does not accept one signature for several coins of an address yet. The refused send left no record in this wallet: check that it was not paid before paying again. With one signature per coin the send cannot be made: Insufficient",
                    refused(NOT_YET)
                )),
                "{e}"
            );
            assert!(
                !e.contains("Start the send again") && !e.contains("run again"),
                "{e}"
            );
        }
    }

    /// A refused shared send that is on record, as after a real broadcast: the run ends with the
    /// held text, builds nothing over its coins and asks nothing.
    #[test]
    fn a_refused_send_on_record_ends_with_the_held_text() {
        let (path, from, to) = wallet_file("held", 10);
        let w = Wallet::open(&path, Network::Regtest, PHRASE, "", None).unwrap();
        w.set_share_from_for_test(Some(0));
        falcon_on(&w);
        let build = || pq_send::build_pq_send(&w, &from, &to, 2_990_000, AT.0, AT.1);
        let p = build().unwrap();
        let mut reached = Vec::new();
        let server = async |p: &PqSendPreview, _ack: Option<&str>| {
            reached.push(p.clone());
            let expiry = u64::from(p.expiry_height);
            w.store.insert_pending_tx(&p.txid, &p.raw, expiry).unwrap();
            Err(refused(NOT_YET))
        };
        let mut out = Vec::new();
        let input = &mut "yes\n".as_bytes();
        let expiry = p.expiry_height;
        let end = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(send_loop(
                &w, None, p, AT, None, &build, input, &mut out, server,
            ));
        assert!(reached.len() == 1 && reached[0].shared);
        assert_eq!(String::from_utf8(out).unwrap(), "", "nothing is offered");
        let e = end.unwrap_err().to_string();
        assert!(
            e.starts_with(&format!(
                "The server refused the send: {}. It does not accept one signature for several coins of an address yet. The coins of this send are held until it expires, after block {expiry}: check that it was not paid before paying again.",
                refused(NOT_YET)
            )),
            "{e}"
        );
        assert!(!e.contains("undone") && !e.contains("not locked"), "{e}");
        assert!(w.shared_refused());
    }

    /// What is built anew is offered only when it spends a coin of the refused send (a server
    /// that kept that one cannot have both mined) and shares no signature.
    #[test]
    fn a_send_built_anew_spends_a_coin_of_the_refused_send() {
        let (w, from, to) = wallet_with_two_coins();
        w.set_share_from_for_test(Some(0));
        let shared = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        w.set_share_from_for_test(None);
        let alone = pq_send::build_pq_send(&w, &from, &to, 40_000_000, 100, VAULT).unwrap();
        let anew = |q: &PqSendPreview| {
            let out = &mut Vec::new();
            built_anew(&shared, &refused(NOT_YET), &|| Ok(q.clone()), out).map(|r| r.preview)
        };
        assert_eq!(anew(&alone).unwrap(), alone);
        let mut one = alone.clone();
        one.inputs.truncate(1);
        assert!(anew(&one).is_ok());
        for bad in [
            shared.clone(),
            PqSendPreview {
                inputs: Vec::new(),
                ..alone.clone()
            },
            PqSendPreview {
                inputs: alone
                    .inputs
                    .iter()
                    .cloned()
                    .map(|mut u| {
                        u.outpoint.n = 7;
                        u
                    })
                    .collect(),
                ..alone.clone()
            },
        ] {
            let e = anew(&bad).unwrap_err().to_string();
            assert!(
                e.contains("left no record in this wallet") && e.contains("not offered"),
                "{e}"
            );
        }
    }

    /// `send_loop` prints the rebuilt preview and its notice and asks before it sends again:
    /// between the refusal and the next turn of the loop stand the print and the confirmation, in
    /// that order, and the first send's acknowledgement is not carried over. The one broadcast
    /// of this file is what `send_pq` hands to the loop.
    #[test]
    fn the_send_loop_asks_before_the_second_broadcast() {
        let text = include_str!("main.rs");
        let body_of = |name: &str| {
            let body = &text[text.find(name).unwrap()..];
            &body[..body.find("\n}\n").unwrap()]
        };
        // in two parts: the core's source test counts the places that name the call
        let broadcast = ["pq_send::", "broadcast("].concat();
        let outer = body_of("async fn send_pq(");
        assert!(outer.find(&broadcast).unwrap() < outer.find("send_loop(").unwrap());
        let body = body_of("async fn send_loop(");
        let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what}"));
        let order = [
            at("send(&p, ack.as_deref()).await"),
            at("pq_refused("),
            at("print_pq_preview(out, &rebuilt.preview)"),
            at("rebuilt.notice()"),
            at("confirm_rebuilt(&rebuilt, rebuilt_fee, input, out)?;"),
            at("p = rebuilt.preview"),
        ];
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
        assert_eq!(body.matches("p = ").count(), 1);
        assert_eq!(body.matches("send(").count(), 1);
        // the acknowledgement is read anew in every turn: the rebuilt send's own, never one kept
        // from the first send
        assert!(at("loop {") < at("let ack = p.fee_guard.ack.clone();"));
        assert!(at("let ack = p.fee_guard.ack.clone();") < at("send(&p, ack.as_deref()).await"));
        assert_eq!(body.matches("fee_guard.ack").count(), 1);
    }

    /// `multisig-sign` signs after `yes` only.
    #[test]
    fn only_yes_confirms() {
        for yes in ["yes", "yes\n", " yes \r\n"] {
            assert!(confirms(yes), "{yes:?}");
        }
        for no in ["", "\n", "y", "no", "Yes", "YES", "yes please", "yes\nyes"] {
            assert!(!confirms(no), "{no:?}");
        }
    }
}
