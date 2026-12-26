// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The rest of the K-25 stock set (workspace plan §3b S4): wallet encryption (`encryptwallet`,
//! `walletpassphrase`, `walletlock`), `settxfee`, the wallet files (`backupwallet`,
//! `z_exportwallet`, `importwallet`, `z_importwallet`, R7's `z_importpqkey`), `addmultisigaddress`,
//! and the Sapling address reads `z_getnewdiversifiedaddress`, `z_listreceivedbyaddress`.
//!
//! By ycashd's names, arguments, results and error codes (ycash6 `src/wallet/rpcwallet.cpp`,
//! `src/wallet/rpcdump.cpp`). Every secret stays in the signer (K-24, §4.3 rule 2): the
//! passphrase goes to it, the dump is written by it (the façade composes the public text), an
//! import is read by it, and a backup is written by it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;
use yewd_proto::{
    refuse, BackupRequest, DumpLine, DumpRequest, EncryptRequest, ImportDumpRequest, KeyRef,
    PqImportRequest, PqPublic, Request, Response, Secret, UnlockRequest, IMPORTED_PQ_BASE,
};

use crate::build::signer_error;
use crate::json::J;
use crate::keys::{pqkeyid_hex, EXTERNAL, IMPORTED, INTERNAL};
use crate::node::Node;
use crate::rpc::{invalid, p_int, param};
use crate::{code, RpcError, Wallet};

pub const SERVED: &[&str] = &[
    "encryptwallet",
    "walletpassphrase",
    "walletlock",
    "settxfee",
    "backupwallet",
    "z_exportwallet",
    "importwallet",
    "z_importwallet",
    "z_importpqkey",
    "addmultisigaddress",
    "z_getnewdiversifiedaddress",
    "z_listreceivedbyaddress",
];

/// The wallet RPCs a locked wallet refuses (`EnsureWalletIsUnlocked`, or a builder's
/// `wallet-locked`): everything that signs, draws a key or reads a secret.
pub const NEEDS_UNLOCK: &[&str] = &[
    // R5
    "set_create",
    "set_join",
    "set_heartbeat",
    "set_leave",
    "set_buildact",
    "set_signact",
    "set_sendact",
    "set_equivocation",
    "vault_lock",
    "vault_getnewowner",
    "vault_buildunlock",
    "set_signunlock",
    "vault_buildcancel",
    "set_signcancel",
    "vault_refee",
    "vault_send",
    "vault_release",
    "vault_ownerspend",
    "vault_app",
    // R6
    "yed_getnewaddress",
    "yed_mint",
    "yed_send",
    "yed_sendmany",
    "yed_redeem",
    "yed_claim",
    "yed_claimnotice",
    // yed_sweepcarriers: unlock checked only when something lapsed is swept (mint.rs; ycashd reads
    // the outstanding carriers without the passphrase, yellowback_wallet_restore.py)
    "yed_buildcancel",
    "yed_signcancelcosign",
    "yed_registerattestor",
    "yed_withdrawbond",
    "yed_revive",
    "yed_reportequivocation",
    "yed_signattestation",
    // R7 and the stock set
    "z_importpqkey",
    "dumpprivkey",
    "getnewaddress",
    "importprivkey",
    "importwallet",
    "sendmany",
    "sendtoaddress",
    "z_exportwallet",
    "z_getnewaddress",
    "z_importwallet",
    "z_sendmany",
    "signmessage",
    "z_getnewdiversifiedaddress",
];

/// The message of a locked wallet (`EnsureWalletIsUnlocked`, `RPC_WALLET_UNLOCK_NEEDED`).
pub const UNLOCK_NEEDED: &str =
    "Error: Please enter the wallet passphrase with walletpassphrase first.";

/// The wallet's options from the command line (the ycashd wallet arguments the harness hands
/// yewd, K-25 S4).
#[derive(Clone, Debug)]
pub struct Opts {
    /// `-exportdir` (`z_exportwallet`, `backupwallet`).
    pub export_dir: Option<PathBuf>,
    /// `-developerencryptwallet` (yewd allows `encryptwallet` unless it is set to 0; F-S4-3).
    pub encrypt_allowed: bool,
    /// `-paytxfee` / `settxfee`: zat per 1000 bytes (0: the default fee).
    pub paytxfee: i64,
    /// `-paramsdir`: the Sapling parameters (default ycashd's).
    pub params_dir: Option<PathBuf>,
    /// `-sendchangeback` (default off): transparent change returns to the largest input's
    /// address instead of a new change key.
    pub send_change_back: bool,
    /// `-yellowback=0`: a wallet that has held YED may spend as plain YEC while the node reports
    /// Yellowback not live (its YED outputs are then not locked; each such send logs a warning).
    pub yellowback_ack: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            export_dir: None,
            encrypt_allowed: true,
            paytxfee: 0,
            params_dir: None,
            send_change_back: false,
            yellowback_ack: false,
        }
    }
}

/// The passphrase a key export takes as its optional last argument (yewd's extension of
/// `dumpprivkey`, `z_exportwallet` and `backupwallet`; the lead architect's ruling of 2026-11-29):
/// handed to the signer with that one request, which verifies it and keeps nothing.
pub(crate) fn export_passphrase(p: &[Value], i: usize) -> Result<Option<Secret>, RpcError> {
    match p.get(i) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(Secret::new(s.clone()))),
        Some(_) => Err(RpcError::new(
            code::MISC_ERROR,
            "JSON value is not a string as expected",
        )),
    }
}

fn str_arg(p: &[Value], i: usize) -> Result<&str, RpcError> {
    p.get(i)
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::new(code::MISC_ERROR, "JSON value is not a string as expected"))
}

/// `SanitizeFilename`: alphanumerics only.
fn sanitize(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

/// `EncodeDumpTime`: `%Y-%m-%dT%H:%M:%SZ`.
/// The Yugen account's backup line, answered by the façade's `yugen` module (decision records
/// Y-W12 and ycash6 N-A4): a dump carries ycashd's `yugenseed=<hex> # yugenaddr=<address>` line,
/// which either wallet imports; an import also restores an earlier yewd's `yugensealed=<hex>`
/// line (its own random seed, sealed under the phrase's derived seed). The seed itself is the
/// signer's to hold (decision record Y-W13 §5.2); the façade's module answers only what its
/// own files say.
pub struct YugenSealed {
    /// True while a Yugen seed an earlier yewd left in the façade's Yugen directory is still
    /// to be moved into the signer (decision record Y-W13 §5.2; the façade moves it, once,
    /// before an engine run). It must take no lock the engine's run holds: it is called with
    /// the wallet's mutex held.
    pub pending: fn() -> Result<bool, String>,
    /// `(the account seed's fingerprint now, yugenseed hex)`: whether the signer has to adopt the dump's seed
    /// (`false`: it is the account's already); an error when the wallet's Yugen state was made
    /// with another seed.
    pub import_check: fn(&str, &str) -> Result<bool, String>,
}
pub static YUGEN_SEALED: std::sync::OnceLock<YugenSealed> = std::sync::OnceLock::new();

/// The seed of a dump's `yugenseed=<hex> # yugenaddr=<address>` line (ycashd `importwallet`:
/// the first word of the line).
pub fn yugenseed_line(dump: &str) -> Option<&str> {
    dump.lines().find_map(|l| {
        l.trim_end_matches('\r')
            .split(' ')
            .next()
            .and_then(|w| w.strip_prefix("yugenseed="))
    })
}

pub fn dump_time(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// `EncodeDumpString`: bytes `<= 32`, `>= 128` and `%` as `%xx`.
fn dump_string(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b <= 32 || b >= 128 || b == b'%' {
            out.push_str(&format!("%{b:02x}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn now() -> i64 {
    crate::now()
}

impl Wallet {
    pub async fn admin_call(
        &mut self,
        node: &dyn Node,
        method: &str,
        p: &[Value],
    ) -> Result<J, RpcError> {
        match method {
            "encryptwallet" => self.encryptwallet(p),
            "walletpassphrase" => self.walletpassphrase(p),
            "walletlock" => self.walletlock(),
            "settxfee" => self.settxfee(p),
            "backupwallet" => self.backupwallet(p),
            "z_exportwallet" => self.z_exportwallet(node, p).await,
            "importwallet" => self.importwallet(node, p, false).await,
            "z_importwallet" => self.importwallet(node, p, true).await,
            "z_importpqkey" => self.z_importpqkey(node, p).await,
            "addmultisigaddress" => self.addmultisigaddress(p),
            "z_getnewdiversifiedaddress" => self.z_getnewdiversifiedaddress(p),
            "z_listreceivedbyaddress" => self.z_listreceivedbyaddress(p),
            _ => Err(RpcError::new(code::METHOD_NOT_FOUND, "Method not found")),
        }
    }

    /// The signer's encryption state: `(encrypted, unlocked_until)` (`(false, 0)` when it cannot
    /// be asked).
    pub fn signer_state(&self) -> (bool, i64) {
        match self.signer.request(Request::Hello) {
            Ok(Response::Hello(h)) => (h.encrypted, h.unlocked_until),
            _ => (false, 0),
        }
    }

    /// The Yugen account's keys without spend authority, from the signer, for one Yugen engine
    /// run (decision record Y-W13 §5.1); `-13` while locked. A seed an earlier yewd left in the
    /// façade's directory is moved into the signer by the façade before it asks (once).
    pub fn yugen_view_keys(&self) -> Result<yewd_proto::YugenViewKeys, RpcError> {
        self.ensure_unlocked()?;
        match self.signer.request(Request::YugenViewKeys) {
            Ok(Response::YugenViewKeys(v)) => Ok(v),
            other => Err(signer_error(other)),
        }
    }

    /// Is `address` (with the full address `full` of a short form, hex) one of the Yugen
    /// account's? The signer answers from its own keys (fifth review round, I).
    pub fn yugen_own_address(
        &self,
        address: &str,
        full: Option<String>,
        hosts: Vec<String>,
    ) -> Result<bool, RpcError> {
        self.ensure_unlocked()?;
        match self
            .signer
            .request(Request::YugenOwnAddress(yewd_proto::YugenOwnAddress {
                address: address.to_string(),
                full,
                hosts: Some(hosts),
            })) {
            Ok(Response::YugenOwnAddress(b)) => Ok(b),
            other => Err(signer_error(other)),
        }
    }

    /// The canonical recipient key of a typed Yugen address, by the signer
    /// ([`Request::YugenRecipientKey`]); `None` when the signer does not read it as one.
    pub fn yugen_recipient(&self, typed: &str) -> Option<yewd_proto::YugenRecipient> {
        match self
            .signer
            .request(Request::YugenRecipientKey(typed.to_string()))
        {
            Ok(Response::YugenRecipientKey(k)) => Some(k),
            _ => None,
        }
    }

    /// The three requests the façade's relay makes for a running Yugen engine (Y-W13 §5.1,
    /// §5.3): `rkh_d` of address identifiers, the signature of a transfer with the intent the
    /// façade states, and the account's tags on chain as the façade read them (the counter
    /// record). Any other request is refused here: the relay is not a general line to
    /// the signer.
    pub fn yugen_relay(&self, r: Request) -> Result<Response, String> {
        match r {
            Request::YugenAddressKeys(_)
            | Request::SignYugenTransfer(_)
            | Request::YugenOtagReport(_) => self.signer.request(r),
            _ => Err("not a request of the Yugen engine's relay".into()),
        }
    }

    /// Asks the signer to take a Yugen account seed into its custody (Y-W13 §5.2).
    pub fn yugen_adopt(&self, a: yewd_proto::YugenAdopt) -> Result<(), RpcError> {
        match self.signer.request(Request::YugenAdoptSeed(a)) {
            Ok(Response::YugenAdopted(_)) => Ok(()),
            Ok(Response::Refused(r)) if r.code == refuse::FAILED || r.code == refuse::MALFORMED => {
                Err(RpcError::new(
                    code::WALLET_ERROR,
                    format!("Yugen account: {}", r.reason),
                ))
            }
            other => Err(signer_error(other)),
        }
    }

    /// A dump or an import while a seed an earlier yewd left is still outside the signer would
    /// write, or compare with, the wrong account: refused until the façade has moved it.
    pub fn yugen_migrate(&self) -> Result<(), RpcError> {
        let Some(h) = YUGEN_SEALED.get() else {
            return Ok(());
        };
        let werr = |e: String| RpcError::new(code::WALLET_ERROR, format!("Yugen account: {e}"));
        if (h.pending)().map_err(werr)? {
            return Err(werr(
                "a Yugen seed an earlier yewd left is still to be moved into the signer: unlock the wallet, \
                 make a Yugen call (yugen_getbalance), then repeat this"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The Yugen account seed as an export (a dump's `yugenseed=` line): an encrypted wallet's
    /// passphrase comes with the request; `-13` while locked, `-14` for a wrong passphrase.
    pub fn yugen_seed_export(
        &self,
        passphrase: Option<Secret>,
    ) -> Result<yew_core::keys::SecretString, RpcError> {
        self.ensure_unlocked()?;
        match self
            .signer
            .request(Request::YugenSeed(yewd_proto::YugenSeedExport {
                passphrase,
            })) {
            Ok(Response::Dumped(h)) => Ok(yew_core::keys::SecretString::new(h.to_string())),
            other => Err(signer_error(other)),
        }
    }

    /// `-13` while an encrypted wallet is locked.
    pub fn ensure_unlocked(&self) -> Result<(), RpcError> {
        let (enc, until) = self.signer_state();
        if enc && until == 0 {
            return Err(RpcError::new(code::WALLET_UNLOCK_NEEDED, UNLOCK_NEEDED));
        }
        Ok(())
    }

    fn state_call(&self, r: Request) -> Result<(), RpcError> {
        match self.signer.request(r) {
            Ok(Response::WalletState(_)) => Ok(()),
            other => Err(signer_error(other)),
        }
    }

    /// `encryptwallet "passphrase"`: the signer seals the seed and its imported keys; the façade
    /// then stops (ycashd's `StartShutdown`).
    fn encryptwallet(&mut self, p: &[Value]) -> Result<J, RpcError> {
        if self.signer_state().0 {
            return Err(RpcError::new(
                code::WALLET_WRONG_ENC_STATE,
                "Error: running with an encrypted wallet, but encryptwallet was called.",
            ));
        }
        if !self.opts.encrypt_allowed {
            return Err(RpcError::new(
                code::WALLET_ENCRYPTION_FAILED,
                "Error: wallet encryption is disabled.",
            ));
        }
        let pass = str_arg(p, 0)?;
        if pass.is_empty() {
            return Err(RpcError::new(
                code::MISC_ERROR,
                "encryptwallet <passphrase>\nEncrypts the wallet with <passphrase>.",
            ));
        }
        // the PQ public keys the façade holds go into the signer's public cache
        let mut ranges: Vec<(u8, u32, u32)> = Vec::new();
        for scheme in [1u8, 2] {
            let n = self
                .st
                .public
                .pq
                .iter()
                .filter(|k| k.scheme == scheme && k.index < IMPORTED_PQ_BASE)
                .count() as u32;
            if n > 0 {
                ranges.push((scheme, 0, n));
            }
        }
        self.state_call(Request::Encrypt(EncryptRequest {
            passphrase: Secret::new(pass.to_string()),
            pq: ranges,
        }))
        .map_err(|e| {
            if e.code == code::WALLET_ERROR {
                RpcError::new(
                    code::WALLET_ENCRYPTION_FAILED,
                    "Error: Failed to encrypt the wallet.",
                )
            } else {
                e
            }
        })?;
        Ok(J::Str("wallet encrypted; Ycash server stopping, restart to run with encrypted wallet. The keypool has been flushed, you need to make a new backup.".into()))
    }

    /// `walletpassphrase "passphrase" timeout`.
    fn walletpassphrase(&mut self, p: &[Value]) -> Result<J, RpcError> {
        if !self.signer_state().0 {
            return Err(RpcError::new(
                code::WALLET_WRONG_ENC_STATE,
                "Error: running with an unencrypted wallet, but walletpassphrase was called.",
            ));
        }
        let pass = str_arg(p, 0)?;
        if pass.is_empty() {
            return Err(RpcError::new(
                code::MISC_ERROR,
                "walletpassphrase <passphrase> <timeout>\nStores the wallet decryption key in memory for <timeout> seconds.",
            ));
        }
        let timeout = p.get(1).and_then(|v| v.as_i64()).ok_or_else(|| {
            RpcError::new(code::MISC_ERROR, "JSON value is not an integer as expected")
        })?;
        self.state_call(Request::Unlock(UnlockRequest {
            passphrase: Secret::new(pass.to_string()),
            timeout,
        }))?;
        // the keypool top-up a locked wallet could not do
        let _ = self.refresh_keys();
        let _ = self.save();
        Ok(J::Null)
    }

    /// `walletlock`.
    fn walletlock(&mut self) -> Result<J, RpcError> {
        if !self.signer_state().0 {
            return Err(RpcError::new(
                code::WALLET_WRONG_ENC_STATE,
                "Error: running with an unencrypted wallet, but walletlock was called.",
            ));
        }
        self.state_call(Request::Lock)?;
        Ok(J::Null)
    }

    /// `settxfee amount`: the fee rate legacy sends pay (per 1000 bytes), in memory as ycashd's
    /// `payTxFee`.
    fn settxfee(&mut self, p: &[Value]) -> Result<J, RpcError> {
        let v = p.first().cloned().unwrap_or(Value::Null);
        let amount = crate::build::amount_param(&v)?;
        self.opts.paytxfee = amount;
        Ok(J::Bool(true))
    }

    fn export_path(&self, name: &str, what: &str) -> Result<PathBuf, RpcError> {
        let dir = self.opts.export_dir.clone().ok_or_else(|| {
            RpcError::new(
                code::WALLET_ERROR,
                if what == "backup" {
                    "Cannot backup wallet until the -exportdir option has been set".to_string()
                } else {
                    "Cannot export wallet until the zcashd -exportdir option has been set"
                        .to_string()
                },
            )
        })?;
        let clean = sanitize(name);
        if clean != name {
            return Err(RpcError::new(
                code::WALLET_ERROR,
                format!("Filename is invalid as only alphanumeric characters are allowed.  Try '{clean}' instead."),
            ));
        }
        Ok(dir.join(clean))
    }

    /// `backupwallet "destination"`: one file in `-exportdir` with the signer's files and the
    /// façade's state, written by the signer; `-wallet=<it>` (or `<datadir>/<net>/wallet.dat`)
    /// restores it at the next start.
    fn backupwallet(&mut self, p: &[Value]) -> Result<J, RpcError> {
        let name = str_arg(p, 0)?;
        let path = self.export_path(name, "backup")?;
        self.save()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        let facade = serde_json::to_string(&self.st)
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e.to_string()))?;
        match self.signer.request(Request::Backup(BackupRequest {
            path: path.display().to_string(),
            facade,
            passphrase: export_passphrase(p, 1)?,
        })) {
            Ok(Response::Written(p)) => Ok(J::Str(p)),
            Ok(Response::Refused(r)) if r.code == refuse::FAILED => {
                Err(RpcError::new(code::WALLET_ERROR, r.reason))
            }
            other => Err(signer_error(other)),
        }
    }

    /// `z_exportwallet "filename"`: ycashd's dump format; the signer writes it.
    async fn z_exportwallet(&mut self, node: &dyn Node, p: &[Value]) -> Result<J, RpcError> {
        self.ensure_unlocked()?;
        let name = str_arg(p, 0)?;
        let path = self.export_path(name, "export")?;
        if path.exists() {
            return Err(invalid(format!(
                "Cannot overwrite existing file {}",
                path.display()
            )));
        }
        let height = crate::node::block_count(node).await.unwrap_or(0);
        let best = crate::node::call(node, "getbestblockhash", serde_json::json!([]))
            .await
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let created = dump_time(self.st.created);
        let text = |t: String| DumpLine::Text { text: t };
        let mut lines = vec![
            text(format!(
                "# Wallet dump created by yewd {}",
                env!("CARGO_PKG_VERSION")
            )),
            text(format!("# * Created on {}", dump_time(now()))),
            text(format!(
                "# * Best block at time of backup was {height} ({best}),"
            )),
            text("# Emergency Recovery Information:".into()),
            DumpLine::Recovery,
            text("# - language=English".into()),
            text(format!("# - fingerprint={}", self.st.public.seed_fp)),
        ];
        // before the file exists: a Yugen account whose seed is not available refuses the dump
        // (ycashd `WriteWalletDumpToFile`, never a dump without it)
        let yugen = match YUGEN_SEALED.get() {
            // the line is the signer's word alone (finding F): the account seed it holds (the
            // phrase's, or the one it adopted) and that account's first address as the signer
            // derives it. Nothing here is read from the Yugen engine's directory.
            Some(_) => {
                self.yugen_migrate()?;
                let seed = self.yugen_seed_export(export_passphrase(p, 1)?)?;
                Some((seed, self.yugen_view_keys()?.first_address))
            }
            None => None,
        };
        if !self.st.public.imported.is_empty() {
            for t in [
                "#",
                "# WARNING: This wallet contains imported keys that are NOT derived",
                "#   from the recovery phrase / HD seed above. Restoring from the",
                "#   recovery phrase ALONE will NOT recover funds held at those",
                "#   imported addresses. Keep this full dump file (or the imported",
                "#   private keys) backed up separately.",
            ] {
                lines.push(text(t.into()));
            }
        }
        lines.push(text(String::new()));
        // transparent keys: the issued ones on both chains, then the imported ones
        let mut tkeys: Vec<(u32, u32)> = (0..self.st.issued.external)
            .map(|i| (EXTERNAL, i))
            .chain((0..self.st.issued.internal).map(|i| (INTERNAL, i)))
            .collect();
        tkeys.extend((0..self.st.public.imported.len() as u32).map(|i| (IMPORTED, i)));
        for (chain, index) in tkeys {
            let Some(k) = self.book.key(chain, index) else {
                continue;
            };
            let addr = yew_core::keys::encode_p2pkh(self.network, &k.hash);
            let tag = match self.st.book.get(&addr) {
                Some(e) => format!("label={}", dump_string(&e.label)),
                None if chain == EXTERNAL => "reserve=1".into(),
                None => "change=1".into(),
            };
            let path = if chain == IMPORTED {
                String::new()
            } else {
                format!(
                    " hdkeypath=m/44'/347'/0'/{chain}/{index} seedfp={}",
                    self.st.public.seed_fp
                )
            };
            lines.push(DumpLine::Key {
                key: KeyRef::Bip32 { chain, index },
                rest: format!("{created} {tag} # addr={addr}{path}"),
            });
        }
        lines.push(text(String::new()));
        lines.push(text(
            "# Post-quantum keys (pqseed=<scheme>:<index>:<seed>)".into(),
        ));
        let mut pq: Vec<PqPublic> = self
            .st
            .public
            .pq
            .iter()
            .filter(|k| k.index >= IMPORTED_PQ_BASE || k.index < self.st.pq_issued(k.scheme))
            .cloned()
            .collect();
        pq.sort_by_key(|k| (k.index >= IMPORTED_PQ_BASE, k.scheme, k.index));
        let (bonsai, pq): (Vec<PqPublic>, Vec<PqPublic>) = pq
            .into_iter()
            .partition(|k| k.scheme == yew_core::pq::SCHEME_BONSAI);
        for k in pq {
            let Some(own) = self.book.pq_key(k.scheme, k.index) else {
                continue;
            };
            let id = own.id;
            lines.push(DumpLine::PqSeed {
                scheme: k.scheme,
                index: k.index,
                index_text: if k.index >= IMPORTED_PQ_BASE {
                    u32::MAX.to_string()
                } else {
                    k.index.to_string()
                },
                rest: format!(
                    "{created} # owner={} addr={} yecaddr={}",
                    pqkeyid_hex(&id),
                    yew_core::keys::encode_pq_yellowback(self.network, &id).unwrap_or_default(),
                    yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default()
                ),
            });
        }
        lines.push(text(String::new()));
        // ycash6 `ExportPQBonsai` (src/wallet/pqbonsai.cpp:515): one `pqbonsai=` line a key, its
        // count filled in by the signer
        lines.push(text("# Bonsai keys (pqbonsai=3:<mode>:<index>:<seed> <time> pqsigcount=<used>:<exact>); a restored count is".into()));
        lines.push(text(
            "#   raised by the restore margin and marked not exact. Two copies of one seed count separately: use one at a time.".into(),
        ));
        for k in bonsai {
            let Some(own) = self.book.pq_key(k.scheme, k.index) else {
                continue;
            };
            let id = own.id;
            let addr = yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default();
            lines.push(DumpLine::PqBonsai {
                index: k.index,
                time: created.clone(),
                comment: if addr.is_empty() {
                    format!("# owner={}", pqkeyid_hex(&id))
                } else {
                    format!("# owner={} addr={addr}", pqkeyid_hex(&id))
                },
            });
        }
        lines.push(text(String::new()));
        // the sign-once history and the remembered builds (07/F-5, 01/V-2)
        let records = match self.signer.request(Request::ListSigned) {
            Ok(Response::Records(r)) => r.records,
            other => return Err(signer_error(other)),
        };
        lines.push(text("# Vault set sign-once history (vaultsetsig=<setid>:<txid>:<n>:<role>:<sighash>); import it before a restored".into()));
        lines.push(text(
            "# member key signs (doc/vault-rpc.md, \"Sign once\")".into(),
        ));
        lines.push(text(format!("vaultsetsigs={} # records", records.len())));
        for r in &records {
            let (txid, n) = r
                .prevout
                .split_once(':')
                .unwrap_or((r.prevout.as_str(), "0"));
            lines.push(text(format!(
                "vaultsetsig={}:{txid}:{n}:{}:{} # {}",
                r.setid,
                r.role,
                r.sighash,
                if r.role == 1 { "unlock" } else { "cancel" }
            )));
        }
        for (op, hexs) in &self.st.builds {
            let (txid, n) = op.split_once(':').unwrap_or((op.as_str(), "0"));
            lines.push(text(format!(
                "vaultbuild={txid}:{n}:{hexs} # remembered vault build"
            )));
        }
        for (h, sc) in &self.st.recipients {
            lines.push(text(format!("vaultrecipient={h}:{sc} # intent recipient")));
        }
        lines.push(text(String::new()));
        lines.push(text(String::new()));
        lines.push(text("# Zkeys".into()));
        lines.push(text(String::new()));
        lines.push(text(String::new()));
        lines.push(text("# Sapling keys".into()));
        lines.push(text(String::new()));
        let mut idx = self.st.issued.sapling.clone();
        if idx.is_empty() {
            idx.push(self.view.address_at(0).map(|a| a.0).unwrap_or(0));
        }
        for j in idx {
            if let Some((_, addr)) = self.view.address_at(j) {
                lines.push(DumpLine::Sapling {
                    rest: format!(
                        "{created} m/32'/347'/0' {} # zaddr={addr}",
                        self.st.public.seed_fp
                    ),
                });
            }
        }
        lines.push(text(String::new()));
        // ycashd's Yugen section (doc/yugen-node.md N-A4): the account's seed, so that a restore
        // into a wallet with another phrase still finds the notes, and its first address
        if let Some((seed, addr)) = yugen {
            lines.push(text("# Yugen account".into()));
            lines.push(text(format!("yugenseed={} # yugenaddr={addr}", &*seed)));
            lines.push(text(String::new()));
        }
        lines.push(text("# End of dump".into()));
        match self.signer.request(Request::Dump(DumpRequest {
            path: path.display().to_string(),
            lines,
            passphrase: export_passphrase(p, 1)?,
        })) {
            Ok(Response::Written(p)) => Ok(J::Str(p)),
            Ok(Response::Refused(r)) if r.code == refuse::FAILED => {
                Err(RpcError::new(code::INVALID_PARAMETER, r.reason))
            }
            other => Err(signer_error(other)),
        }
    }

    /// `importwallet "filename"` / `z_importwallet "filename"`: the signer reads the dump and
    /// keeps its secrets; the façade watches the new keys and rescans.
    async fn importwallet(
        &mut self,
        node: &dyn Node,
        p: &[Value],
        zkeys: bool,
    ) -> Result<J, RpcError> {
        self.ensure_unlocked()?;
        let path = str_arg(p, 0)?;
        // the Yugen account (ycashd's and yewd's `yugenseed=`, an earlier yewd's `yugensealed=`):
        // restored before the signer's import (ycashd `importwallet` reads the line in order)
        if let Ok(t) = std::fs::read_to_string(path) {
            if let Some(x) = yugenseed_line(&t) {
                let h = YUGEN_SEALED.get().ok_or_else(|| RpcError::new(code::WALLET_ERROR, "Yugen account: this yewd has no Yugen engine; the dump's yugenseed line cannot be restored"))?;
                // the account's seed stays in the signer: its fingerprint says whether the
                // dump's line is this account's already
                self.ensure_unlocked()?;
                self.yugen_migrate()?;
                let held = self.yugen_view_keys()?.seed_fp;
                let adopt = (h.import_check)(&held, x).map_err(|e| {
                    RpcError::new(code::WALLET_ERROR, format!("Yugen account: {e}"))
                })?;
                if adopt {
                    self.yugen_adopt(yewd_proto::YugenAdopt::Plain {
                        seed: Secret::new(x.to_string()),
                        passphrase: None,
                    })?;
                }
            }
            if let Some(x) = t
                .lines()
                .find_map(|l| l.trim_end_matches('\r').strip_prefix("yugensealed="))
            {
                // an earlier yewd's line: the signer opens it and holds the seed (after a seed
                // this wallet's own directory still held, so that one is never passed over)
                self.ensure_unlocked()?;
                self.yugen_migrate()?;
                self.yugen_adopt(yewd_proto::YugenAdopt::Sealed {
                    blob: x.trim().to_string(),
                })?;
            }
        }
        let members = crate::vaultrpc::set_member_hashes(node).await;
        let r = match self.signer.request(Request::ImportDump(ImportDumpRequest {
            path: path.to_string(),
            zkeys,
            members,
        })) {
            Ok(Response::ImportedDump(r)) => r,
            Ok(Response::Refused(r)) if r.code == refuse::MALFORMED => {
                let c = if r.reason.starts_with("malformed vaultsetsig") {
                    code::DESERIALIZATION_ERROR
                } else {
                    code::INVALID_PARAMETER
                };
                return Err(RpcError::new(c, r.reason));
            }
            Ok(Response::Refused(r))
                if r.code == refuse::FAILED || r.code == refuse::SET_SIGN_ONCE =>
            {
                return Err(RpcError::new(code::WALLET_ERROR, r.reason))
            }
            other => return Err(signer_error(other)),
        };
        if r.skipped_zkeys > 0 {
            eprintln!(
                "yewd: {}: {} Sapling key(s) of another account not imported (the signer spends its own account only; F-S4-6)",
                path, r.skipped_zkeys
            );
        }
        self.absorb_imports(&r.keys, &r.pq)?;
        for (op, h) in r.builds {
            self.st.builds.entry(op).or_insert(h);
        }
        for (h, sc) in r.recipients {
            self.st.recipients.entry(h).or_insert(sc);
        }
        self.save()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        // ycashd rescans from the oldest key's time: the whole chain here
        self.st.birthday = 0;
        self.rewind(None);
        self.sync(node).await?;
        // audit C-1 / H8: the imported YED outputs are locked before the RPC returns, so no plain
        // YEC selection spends them (yellowback_wallet_restore.py); a node without a live Yellowback
        // has none to read
        if let Ok(tokens) = self.tokens(node).await {
            for t in tokens {
                if let (Some(txid), Some(vout)) = (t["txid"].as_str(), t["vout"].as_u64()) {
                    self.st.locks.insert(format!("{txid}:{vout}"));
                }
            }
            self.save()
                .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        }
        Ok(J::Null)
    }

    /// Watch the keys an import added: transparent keys by their store index, PQ keys by theirs.
    fn absorb_imports(
        &mut self,
        keys: &[(yewd_proto::ImportedKey, Option<String>)],
        pq: &[yewd_proto::PqImported],
    ) -> Result<(), RpcError> {
        for (k, label) in keys {
            let idx = k.index as usize;
            if self.st.public.imported.len() <= idx {
                self.st.public.imported.resize(idx + 1, String::new());
            }
            self.st.public.imported[idx] = k.pubkey.clone();
            if let (Some(l), Ok(pk)) = (label, hex::decode(&k.pubkey)) {
                let addr =
                    yew_core::keys::encode_p2pkh(self.network, &yew_core::keys::hash160(&pk));
                self.st.book.insert(
                    addr,
                    crate::state::BookEntry {
                        label: l.clone(),
                        purpose: "receive".into(),
                    },
                );
            }
        }
        for q in pq {
            if !q.own
                && !self
                    .st
                    .public
                    .pq
                    .iter()
                    .any(|k| k.scheme == q.scheme && k.index == q.index)
            {
                self.st.public.pq.push(PqPublic {
                    scheme: q.scheme,
                    index: q.index,
                    pk: q.pk.clone(),
                });
            }
        }
        self.refresh_keys()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))
    }

    /// `z_importpqkey "pqseed" ( rescan "label" )` (R7).
    async fn z_importpqkey(&mut self, node: &dyn Node, p: &[Value]) -> Result<J, RpcError> {
        self.ensure_unlocked()?;
        let line = str_arg(p, 0)?.trim().to_string();
        let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
        let mut arg = words.first().copied().unwrap_or("");
        if let Some(a) = arg.strip_prefix("pqseed=") {
            arg = a;
        }
        // beta7 (ycash6 src/wallet/rpcdump.cpp:471-486): a Bonsai key is "3:<mode>:<index>:<seed>",
        // read as Bonsai's import reads a dump line
        if arg
            .strip_prefix("pqbonsai=")
            .unwrap_or(arg)
            .starts_with("3:")
        {
            return self.z_importpqkey_bonsai(node, p, &line).await;
        }
        let mut expect: BTreeMap<&str, String> = BTreeMap::new();
        for w in words.iter().skip(1) {
            for k in ["owner=", "addr=", "yecaddr="] {
                if let Some(v) = w.strip_prefix(k) {
                    expect.insert(&k[..k.len() - 1], v.to_string());
                }
            }
        }
        let f: Vec<&str> = arg.split(':').collect();
        let bad_shape =
            || invalid("pqseed must be \"<scheme>:<seed hex>\" or \"<scheme>:<index>:<seed hex>\"");
        if f.len() != 2 && f.len() != 3 {
            return Err(bad_shape());
        }
        let scheme: i64 = f[0].parse().map_err(|_| bad_shape())?;
        let index: Option<u32> = if f.len() == 3 {
            let i: i64 = f[1].parse().map_err(|_| bad_shape())?;
            if !(0..=u32::MAX as i64).contains(&i) {
                return Err(invalid("invalid post-quantum key seed or index"));
            }
            Some(i as u32)
        } else {
            None
        };
        if !(0..=255).contains(&scheme) || !yew_core::pq::is_known_scheme(scheme as u8) {
            return Err(invalid(
                "unknown post-quantum scheme (1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512)",
            ));
        }
        let scheme = scheme as u8;
        let hexs = f[f.len() - 1];
        let size = yew_core::pq::SEED_SIZE;
        if hexs.len() != 2 * size || !hexs.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid(format!("the seed must be {size} bytes of hex")));
        }
        if !expect.is_empty() {
            // the line's fields must name the key its seed makes (the seed is in this process
            // already: it is the RPC argument; the key made from it is dropped here)
            let id = seed_key_id(scheme, hexs)
                .ok_or_else(|| invalid("invalid post-quantum key seed or index"))?;
            let have: BTreeMap<&str, String> = [
                ("owner", pqkeyid_hex(&id)),
                (
                    "addr",
                    yew_core::keys::encode_pq_yellowback(self.network, &id).unwrap_or_default(),
                ),
                (
                    "yecaddr",
                    yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default(),
                ),
            ]
            .into_iter()
            .collect();
            for (k, v) in &expect {
                // A dump written before D-9 names the key in the 2-byte-version form: it still
                // matches (the one place that form is read, as ycashd's z_importpqkey).
                if *k != "owner"
                    && yew_core::keys::parse_legacy_pq_address(self.network, v, *k == "addr")
                        == Some(id)
                {
                    continue;
                }
                if *v != have[k] {
                    return Err(RpcError::new(code::INVALID_ADDRESS_OR_KEY, format!(
                        "the line's {k}={v} does not match the key its seed makes under scheme {scheme} ({}); nothing imported",
                        have["yecaddr"]
                    )));
                }
            }
        }
        let rescan = match param(p, 1) {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(RpcError::new(
                    code::MISC_ERROR,
                    "JSON value is not a boolean as expected",
                ))
            }
        };
        let label = match param(p, 2) {
            None => String::new(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| {
                    RpcError::new(code::MISC_ERROR, "JSON value is not a string as expected")
                })?
                .to_string(),
        };
        // ImportPQKeySeed: a seed of a key this wallet already holds (its own chain, the
        // lookahead included) keeps that key's index and adds nothing
        let index = index.or_else(|| {
            self.book
                .pq_by_id(&seed_key_id(scheme, hexs)?)
                .map(|k| k.index)
                .filter(|i| *i < yewd_proto::IMPORTED_PQ_BASE)
        });
        let q = match self.signer.request(Request::ImportPq(PqImportRequest {
            scheme,
            index,
            seed: hexs.to_string(),
            mode: 0,
            sigcount: None,
        })) {
            Ok(Response::ImportedPq(q)) => q,
            Ok(Response::Refused(r)) if r.code == refuse::MALFORMED => {
                return Err(invalid(r.reason))
            }
            other => return Err(signer_error(other)),
        };
        self.finish_pq_import(node, q, scheme, label, rescan).await
    }

    /// The end of `z_importpqkey`: the key watched, its address in the book, a rescan if new.
    async fn finish_pq_import(
        &mut self,
        node: &dyn Node,
        q: yewd_proto::PqImported,
        scheme: u8,
        label: String,
        rescan: bool,
    ) -> Result<J, RpcError> {
        self.absorb_imports(&[], std::slice::from_ref(&q))?;
        let pk = hex::decode(&q.pk).unwrap_or_default();
        let id = yew_core::pq::PqKeyId::of(scheme, &pk);
        let address = yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default();
        self.st.book.insert(
            address.clone(),
            crate::state::BookEntry {
                label,
                purpose: "receive".into(),
            },
        );
        self.save()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        if q.added && rescan {
            self.st.birthday = 0;
            self.rewind(None);
            self.sync(node).await?;
        }
        Ok(J::obj()
            .with("scheme", scheme as i64)
            .with("keyhash", hex::encode(id.hash))
            .with("pqkeyid", pqkeyid_hex(&id))
            .with("address", address)
            .with(
                "index",
                if q.own {
                    J::Int(q.index as i64)
                } else {
                    J::Null
                },
            )
            .with("added", q.added))
    }

    /// `z_importpqkey "3:<mode>:<index>:<seed hex>" ( rescan "label" )`, ycash6's Bonsai import
    /// (src/wallet/rpcdump.cpp:471-486 with `ImportPQBonsai`, src/wallet/pqbonsai.cpp:545): an
    /// optional `pqbonsai=` prefix, time and `pqsigcount=<used>:<0|1>`; a comment's `owner=` and
    /// `addr=` must name the key. The signer starts its counter above the line's count.
    async fn z_importpqkey_bonsai(
        &mut self,
        node: &dyn Node,
        p: &[Value],
        line: &str,
    ) -> Result<J, RpcError> {
        let bad = || invalid("invalid Bonsai key: \"3:<mode>:<index>:<120 hex>\"");
        if self.network == yew_core::params::Network::Mainnet {
            return Err(bad());
        }
        let (body, comment) = line.split_once('#').unwrap_or((line, ""));
        let words: Vec<&str> = body.split_whitespace().collect();
        let first = words.first().copied().unwrap_or("");
        let text = first.strip_prefix("pqbonsai=").unwrap_or(first);
        let text = text.strip_prefix("pqseed=").unwrap_or(text);
        let mut sigcount = None;
        for (i, w) in words.iter().enumerate().skip(1) {
            if let Some(c) = w.strip_prefix("pqsigcount=") {
                match c.split_once(':') {
                    Some((u, e)) if (e == "0" || e == "1") && sigcount.is_none() => {
                        sigcount = Some(u.parse::<u64>().map_err(|_| bad())?)
                    }
                    _ => return Err(bad()),
                }
            } else if i != 1 || !w.ends_with('Z') {
                return Err(bad());
            }
        }
        let k = yewd_proto::decode_bonsai_key_text(text).map_err(|_| bad())?;
        let mode = match k.mode {
            1 => yew_core::bonsai::BonsaiMode::Custody,
            _ => yew_core::bonsai::BonsaiMode::Regular,
        };
        let mut s = [0u8; yew_core::bonsai::SEED_SIZE];
        s.copy_from_slice(&k.seed);
        let id = yew_core::bonsai::BonsaiKey::from_seed(&s, mode).id();
        yew_core::keys::wipe(&mut s);
        for w in comment.split_whitespace() {
            if let Some(v) = w.strip_prefix("owner=") {
                if v != pqkeyid_hex(&id) {
                    return Err(bad());
                }
            }
            if let Some(v) = w.strip_prefix("addr=") {
                let a = yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default();
                if !a.is_empty() && v != a {
                    return Err(bad());
                }
            }
        }
        let rescan = match param(p, 1) {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(RpcError::new(
                    code::MISC_ERROR,
                    "JSON value is not a boolean as expected",
                ))
            }
        };
        let label = match param(p, 2) {
            None | Some(Value::Null) => String::new(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| {
                    RpcError::new(code::MISC_ERROR, "JSON value is not a string as expected")
                })?
                .to_string(),
        };
        let q = match self.signer.request(Request::ImportPq(PqImportRequest {
            scheme: yew_core::pq::SCHEME_BONSAI,
            index: k.index,
            seed: hex::encode(&k.seed),
            mode: k.mode,
            sigcount,
        })) {
            Ok(Response::ImportedPq(q)) => q,
            Ok(Response::Refused(r)) if r.code == refuse::MALFORMED => return Err(bad()),
            other => return Err(signer_error(other)),
        };
        self.finish_pq_import(node, q, yew_core::pq::SCHEME_BONSAI, label, rescan)
            .await
    }

    /// `addmultisigaddress nrequired ["key",...] ( "" )` (`_createmultisig_redeemScript`): the
    /// P2SH address of an m-of-n multisig, its redeem script kept (validateaddress shows it).
    fn addmultisigaddress(&mut self, p: &[Value]) -> Result<J, RpcError> {
        if let Some(v) = param(p, 2) {
            if v.as_str() != Some("") {
                return Err(invalid("dummy argument must be excluded or set to \"\"."));
            }
        }
        let label = String::new();
        let required = p_int(p, 0, 0)?;
        let keys = p.get(1).and_then(|v| v.as_array()).ok_or_else(|| {
            RpcError::new(code::MISC_ERROR, "JSON value is not an array as expected")
        })?;
        if required < 1 {
            return Err(RpcError::new(
                code::MISC_ERROR,
                "a multisignature address must require at least one key to redeem",
            ));
        }
        if (keys.len() as i64) < required {
            return Err(RpcError::new(
                code::MISC_ERROR,
                format!(
                "not enough keys supplied (got {} keys, but need at least {required} to redeem)",
                keys.len()
            ),
            ));
        }
        if keys.len() > 16 {
            return Err(RpcError::new(
                code::MISC_ERROR,
                "Number of addresses involved in the multisignature address creation > 16\nReduce the number",
            ));
        }
        let mut pubkeys: Vec<Vec<u8>> = Vec::new();
        for k in keys {
            let ks = k.as_str().ok_or_else(|| {
                RpcError::new(code::MISC_ERROR, "JSON value is not a string as expected")
            })?;
            if let Some(script) = crate::rpc::parse_taddr_script(self.network, ks) {
                let h = yew_core::script::p2pkh_hash(&script).ok_or_else(|| {
                    RpcError::new(code::MISC_ERROR, format!("{ks} does not refer to a key"))
                })?;
                let tk = self.book.by_hash(&h).ok_or_else(|| {
                    RpcError::new(
                        code::MISC_ERROR,
                        format!("no full public key for address {ks}"),
                    )
                })?;
                pubkeys.push(tk.pubkey.to_vec());
            } else {
                let b = hex::decode(ks)
                    .ok()
                    .filter(|b| secp256k1::PublicKey::from_slice(b).is_ok());
                match b {
                    Some(b) => pubkeys.push(b),
                    None => {
                        return Err(RpcError::new(
                            code::MISC_ERROR,
                            format!(" Invalid public key: {ks}"),
                        ))
                    }
                }
            }
        }
        let mut script = vec![0x50 + required as u8];
        for pk in &pubkeys {
            script.push(pk.len() as u8);
            script.extend_from_slice(pk);
        }
        script.push(0x50 + pubkeys.len() as u8);
        script.push(0xae); // OP_CHECKMULTISIG
        if script.len() > 520 {
            return Err(RpcError::new(
                code::MISC_ERROR,
                format!("redeemScript exceeds size limit: {} > 520", script.len()),
            ));
        }
        let h = yew_core::keys::hash160(&script);
        let addr = yew_core::keys::encode_p2sh(self.network, &h);
        self.st.scripts.insert(addr.clone(), hex::encode(&script));
        self.st.book.insert(
            addr.clone(),
            crate::state::BookEntry {
                label,
                purpose: "send".into(),
            },
        );
        self.save()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        Ok(J::Str(addr))
    }

    /// `z_getnewdiversifiedaddress "zaddr"`: the next unused diversified address of the account.
    fn z_getnewdiversifiedaddress(&mut self, p: &[Value]) -> Result<J, RpcError> {
        let a = str_arg(p, 0)?;
        if !yew_core::shielded_keys::is_sapling_address(self.network, a) {
            return Err(RpcError::new(code::INVALID_ADDRESS_OR_KEY, "Invalid zaddr"));
        }
        let Some(j0) = self.view.owns_address(a) else {
            return Err(RpcError::new(
                code::WALLET_ERROR,
                "Wallet does not hold the spending key for this zaddr",
            ));
        };
        let mut j = j0 + 1;
        loop {
            let (jj, addr) = self.view.address_at(j).ok_or_else(|| {
                RpcError::new(
                    code::WALLET_ERROR,
                    "Diversifier space exhausted; no new address could be derived",
                )
            })?;
            if !self.st.issued.sapling.contains(&jj) {
                self.st.issued.sapling.push(jj);
                self.save()
                    .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
                return Ok(J::Str(addr));
            }
            j = jj + 1;
        }
    }

    /// `z_listreceivedbyaddress "address" ( minconf asOfHeight )`: the notes (or, for a
    /// transparent address, the outputs) the address received.
    fn z_listreceivedbyaddress(&self, p: &[Value]) -> Result<J, RpcError> {
        let a = str_arg(p, 0)?;
        let asof = match p_int(p, 2, -1)? {
            -1 => None,
            h if h < 0 => {
                return Err(invalid(
                    "Can not perform the query as of a negative block height",
                ))
            }
            h => Some(h as u32),
        };
        let min = p_int(p, 1, 1)?;
        if min < 0 {
            return Err(invalid("Invalid parameter, minconf must be non-negative"));
        }
        let mut rows = Vec::new();
        if let Some(script) = crate::rpc::parse_taddr_script(self.network, a) {
            if self.book.owns_script(&script).is_none() {
                return Err(RpcError::new(code::INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, zaddr spending key or viewing key not found."));
            }
            for c in self.coins.iter().filter(|c| c.script == script) {
                let d = self.depth_asof(c.height, asof);
                if d < min {
                    continue;
                }
                let b = self.block_of(&c.txid);
                rows.push(
                    J::obj()
                        .with("pool", "transparent")
                        .with("txid", c.txid.clone())
                        .with("amount", J::Amount(c.value))
                        .with("amountZat", c.value)
                        .with("outindex", c.vout)
                        .with("confirmations", d)
                        .with("change", self.book.is_change_script(&script))
                        .with("blockheight", b.0)
                        .with("blockindex", b.1)
                        .with("blocktime", b.2),
                );
            }
            return Ok(J::Arr(rows));
        }
        if !yew_core::shielded_keys::is_sapling_address(self.network, a) {
            return Err(RpcError::new(
                code::INVALID_ADDRESS_OR_KEY,
                "Invalid zaddr.",
            ));
        }
        if self.view.owns_address(a).is_none() {
            return Err(RpcError::new(code::INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, zaddr spending key or viewing key not found."));
        }
        let mut notes: Vec<_> = self.notes.iter().filter(|n| n.address == a).collect();
        notes.sort_by(|x, y| (&x.txid, x.outindex).cmp(&(&y.txid, y.outindex)));
        for n in notes {
            let d = self.depth_asof(n.height, asof);
            if d < min {
                continue;
            }
            let b = self.block_of(&n.txid);
            let mut o = J::obj()
                .with("pool", "sapling")
                .with("txid", n.txid.clone())
                .with("amount", J::Amount(n.value as i64))
                .with("amountZat", n.value as i64)
                .with("memo", hex::encode(n.memo));
            if let Some(s) = crate::rpc::memo_str(&n.memo) {
                o.push("memoStr", J::Str(s));
            }
            o.push("outindex", J::Int(n.outindex as i64));
            o.push("confirmations", J::Int(d));
            o.push("blockheight", J::Int(b.0));
            o.push("blockindex", J::Int(b.1));
            o.push("blocktime", J::Int(b.2));
            o.push("change", J::Bool(n.internal));
            rows.push(o);
        }
        Ok(J::Arr(rows))
    }

    fn depth_asof(&self, height: Option<u32>, asof: Option<u32>) -> i64 {
        let top = asof
            .map(|a| a.min(self.tip_height()))
            .unwrap_or(self.tip_height());
        match height {
            Some(h) if h <= top => (top - h + 1) as i64,
            Some(_) => -1,
            None if asof.is_some() => -1,
            None => 0,
        }
    }

    /// `txblock`: (height, index in the block, block time), `-1`s for the mempool.
    fn block_of(&self, txid: &str) -> (i64, i64, i64) {
        match self.st.wtx.get(txid).and_then(|w| w.block.as_ref()) {
            Some(b) => (b.height as i64, b.index as i64, b.time),
            None => (-1, -1, 0),
        }
    }
}

/// The key id a keygen seed (hex) of `scheme` (1 or 2) makes.
fn seed_key_id(scheme: u8, hexs: &str) -> Option<yew_core::pq::PqKeyId> {
    let mut seed = hex::decode(hexs).ok()?;
    let id = yew_core::pq::PqKey::from_seed(scheme, &seed)
        .ok()
        .map(|k| k.id());
    yew_core::keys::wipe(&mut seed);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_time_and_string() {
        assert_eq!(dump_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(dump_time(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(dump_string("a b%c"), "a%20b%25c");
        assert_eq!(sanitize("ab/c.d1"), "abcd1");
    }
}
