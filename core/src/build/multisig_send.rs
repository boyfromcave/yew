// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon multisig in the wallet: the accounts it follows, and the spends of their coins.
//!
//! A spend goes from co-signer to co-signer as a container (the node's `pqmultisig_newtx`,
//! `_decode`, `_sign`, `_combine`, `_finalize`), kept in the store's `multisig_drafts`. The format,
//! the order of the checks and the errors are those of the workspace's
//! `docs/plans/yellowback-pq-multisig-spec.md` 4.3 and 4.4. A container is hostile input: its size
//! is checked before anything is decoded, and what it says about the coins is never believed.
//! [`MultisigDraft::sign_with`] needs a [`CheckedAmounts`], which only the transactions that made the
//! coins can give. The finished transaction still has to pass `crate::gate`.

use std::collections::{HashMap, HashSet};

use sha2::Digest;

use crate::build::any_to_any::{self as plan, format_money, MAX_MONEY};
use crate::build::{mint, terms};
use crate::coins::{Utxo, UtxoClass};
use crate::gate::{self, Validator};
use crate::keys::{self, YecDestination};
use crate::multisig::{MultisigError, MultisigPolicy};
use crate::net::{CompactClient, Validation};
use crate::params::{
    self, Network, SAPLING_VERSION_GROUP_ID, SEQUENCE_FINAL, SIGHASH_ALL, TOKEN_VALUE, TX_HEADER_V4,
};
use crate::pq::{self, PqKey, PqKeyId, SCHEME_FN_DSA_512};
use crate::script;
use crate::store::{HistoryRow, MultisigAccountRow, MultisigDraftRow};
use crate::tx::{blake2b_256, txid_hex, write_compact_size, OutPoint, Transaction, TxIn, TxOut};
use crate::wallet::{CosignerKeyRef, Wallet, WalletError};

/// The first bytes of a container.
pub const MAGIC: &[u8; 4] = b"YPMT";
/// The container's version.
pub const VERSION: u8 = 1;
/// The size of a container with every variable part empty.
pub const MIN_CONTAINER: usize = 45;
/// The largest container, 2 MiB.
pub use crate::multisig::MAX_CONTAINER;
/// The longest text of a container.
pub const MAX_CONTAINER_TEXT: usize = 2_796_204;
/// `TX_EXPIRY_HEIGHT_THRESHOLD`: no block accepts an expiry height from here on.
const EXPIRY_HEIGHT_LIMIT: u32 = 500_000_000;
/// A Falcon-512 public key.
const KEY_SIZE: usize = 897;
/// A Falcon-512 signature and its hashtype byte.
const SIG_SIZE: usize = 667;

/// The expiry of a new spend, in blocks: a day.
pub const DEFAULT_EXPIRY_DELTA: u32 = 1_152;
/// The fewest and the most blocks a new spend may be given.
pub const EXPIRY_DELTA_RANGE: std::ops::RangeInclusive<u32> = 4..=34_560;
/// How far past the keys handed out an import looks for this wallet's own.
pub const DEFAULT_KEY_SEARCH: u32 = 100;
/// The most an import may be asked to look.
pub const MAX_KEY_SEARCH: u32 = 10_000;
/// How many co-signer keys past the ones handed out are watched for coins at their own addresses
/// (specification 4.1: keys `0 … next + 19`).
pub const COSIGNER_LOOKAHEAD: u32 = 20;

/// The start of the lock reason of a coin that a draft of this wallet spends; the draft's id
/// follows.
pub(crate) const LOCK_PREFIX: &str = "multisig:";
/// Meta: how many co-signer keys were handed out.
const NEXT_KEY: &str = "cosigner_next";

impl From<MultisigError> for WalletError {
    fn from(e: MultisigError) -> WalletError {
        WalletError::Other(e.to_string())
    }
}

fn other(m: impl Into<String>) -> WalletError {
    WalletError::Other(m.into())
}

fn malformed(why: &'static str) -> MultisigError {
    MultisigError::ContainerMalformed(why)
}

// ---------------------------------------------------------------------------------------------
// The next block

/// What a spend is judged against: the next block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextBlock {
    /// Its height.
    pub height: u64,
    /// The branch id a transaction in it signs for.
    pub branch_id: u32,
    /// A wallet may use multisig in it.
    pub multisig: bool,
}

impl NextBlock {
    /// The block after the last sync's tip. `first_use` is the first-use height a node states
    /// (`getblockchaininfo.pqfeatures.multisig.useheight`); `None` takes the wallet's
    /// ([`Wallet::multisig_first_use_height`]: this build's table, or regtest's told height).
    pub fn of(wallet: &Wallet, first_use: Option<u64>) -> Result<NextBlock, WalletError> {
        let tip = wallet.store.meta_u64("last_synced_height")?;
        let branch = wallet.store.meta("branch_id")?.unwrap_or_default();
        let branch_id = u32::from_str_radix(&branch, 16)
            .map_err(|_| other("this wallet has not synced yet"))?;
        let height = tip + 1;
        let first_use = first_use.or(wallet.multisig_first_use_height());
        Ok(NextBlock {
            height,
            branch_id,
            multisig: params::pq_active(branch_id)
                && wallet.pq_terms().falcon_at(height)
                && first_use.is_some_and(|h| height >= h),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The container

/// One signer's part: its place in the policy, its key, a signature of [`SIG_SIZE`] per input.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SignerRecord {
    index: u8,
    key: Vec<u8>,
    sigs: Vec<u8>,
}

impl SignerRecord {
    fn to_bytes(&self) -> Vec<u8> {
        [&[self.index][..], &self.key, &self.sigs].concat()
    }

    /// Every signature ends in the one hashtype and verifies.
    fn valid(&self, digests: &[[u8; 32]]) -> bool {
        self.sigs.len() == SIG_SIZE * digests.len()
            && self.sigs.chunks(SIG_SIZE).zip(digests).all(|(s, d)| {
                s[SIG_SIZE - 1] == SIGHASH_ALL as u8
                    && pq::verify(SCHEME_FN_DSA_512, &self.key, &s[..SIG_SIZE - 1], d)
            })
    }
}

/// A partly signed spend, read whole: a value of this type has passed every check of the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraft {
    network: Network,
    branch_id: u32,
    tx: Transaction,
    policy: MultisigPolicy,
    amounts: Vec<i64>,
    signers: Vec<SignerRecord>,
    /// The container.
    bytes: Vec<u8>,
    /// The length of its part before the signers, the same for every set of signatures.
    unsigned_len: usize,
}

/// What a draft does, to show before signing. All of it is computed from the transaction, but the
/// input amounts (and so the fee) are only the container's word until
/// [`MultisigDraft::check_amounts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigDraftView {
    /// The policy it spends from.
    pub policy: MultisigPolicy,
    /// The coins it spends, with their amounts.
    pub inputs: Vec<(OutPoint, i64)>,
    /// The outputs, change included.
    pub outputs: Vec<TxOut>,
    /// The fee, zat.
    pub fee: i64,
    /// `nExpiryHeight` (0: it never expires).
    pub expiry_height: u32,
    /// The branch id every signature commits to.
    pub branch_id: u32,
    /// The places in the policy of the keys with a valid record, ascending.
    pub signers: Vec<usize>,
    /// The places of the keys whose record does not verify.
    pub invalid_signers: Vec<usize>,
    /// Why a node would not relay it, by the container's own figures ([`MultisigDraft::view`]).
    pub relay_refusals: Vec<String>,
}

impl MultisigDraftView {
    /// `o` pays back to the address the draft spends from.
    pub fn is_change(&self, o: &TxOut) -> bool {
        o.script_pubkey == self.policy.script()
    }

    /// Enough keys have signed.
    pub fn complete(&self) -> bool {
        self.signers.len() >= self.policy.k()
    }

    /// Why this wallet will not send the payment whoever signs it, to say before signing: an
    /// output of exactly `TOKEN_VALUE` stops at the gate, since it would look like a YED token. A
    /// node can still send it.
    pub fn send_refusal(&self) -> Option<String> {
        let n = (self.outputs.iter()).position(|o| o.value == TOKEN_VALUE)?;
        Some(format!(
            "output {} is exactly {} YEC: this wallet does not send such a payment, it would look like a YED token",
            n + 1,
            format_money(TOKEN_VALUE)
        ))
    }

    /// Why a node would not take it yet into its pool for the block `next_height`: it expires
    /// within `TX_EXPIRING_SOON_THRESHOLD` blocks. A payment of this wallet has at least 4.
    pub fn expiring_soon(&self, next_height: u64) -> Option<String> {
        let expiry = u64::from(self.expiry_height);
        let soon = u64::from(params::TX_EXPIRING_SOON_THRESHOLD);
        (expiry != 0 && expiry < next_height.saturating_add(soon)).then(|| {
            format!(
                "it expires at block {expiry}, too soon for a node to relay it at block {next_height}"
            )
        })
    }

    /// The lines that show the payment to a co-signer. Until the coins were compared with the
    /// chain (`checked`: a [`CheckedAmounts`] of this draft exists), their amounts and the fee are
    /// only the file's word, and each such line says so (specification 4.5).
    pub fn lines(&self, network: Network, checked: bool) -> Vec<String> {
        let unchecked = if checked { "" } else { " (unchecked)" };
        let mut lines = vec![format!("from      {}", self.policy.address(network))];
        for (op, amount) in &self.inputs {
            let amount = format_money(*amount);
            lines.push(format!(
                "coin      {amount} YEC{unchecked} {}",
                op.display()
            ));
        }
        for out in &self.outputs {
            lines.push(format!(
                "{:<9} {} YEC to {}",
                if self.is_change(out) {
                    "change"
                } else {
                    "pays"
                },
                format_money(out.value),
                output_address(network, &out.script_pubkey)
            ));
        }
        lines.push(format!(
            "fee       {} YEC{unchecked}",
            format_money(self.fee)
        ));
        if !checked {
            lines.push(
                "unchecked the amounts of the coins and the fee are the file's word until the coins are compared with the chain"
                    .into(),
            );
        }
        lines.push(match self.expiry_height {
            0 => "expiry    never expires".into(),
            h => format!("expiry    block {h}"),
        });
        if let Some(why) = self.send_refusal() {
            lines.push(format!("note      {why}"));
        }
        for why in &self.relay_refusals {
            lines.push(format!("note      {why}"));
        }
        lines
    }
}

/// Proof that the amounts and scripts of one draft's coins are those of the transactions that made
/// them ([`MultisigDraft::check_amounts`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedAmounts([u8; 32]);

/// The one byte a container has for the network.
fn network_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

/// Adds zatoshi amounts, each of them and every sum within 0 to 21,000,000 YEC.
fn total(amounts: impl Iterator<Item = i64>) -> Option<i64> {
    plan::checked_total(amounts.map(|a| if a < 0 { i64::MAX } else { a })).ok()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MultisigError> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(malformed("it is cut off"))?;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, MultisigError> {
        Ok(self.take(1)?[0])
    }

    /// The bytes behind a compact size in its shortest form.
    fn var_bytes(&mut self) -> Result<&'a [u8], MultisigError> {
        let before = self.0;
        let extra = match self.byte()? {
            0xfd => 2,
            0xfe => 4,
            0xff => 8,
            n => return self.take(usize::from(n)),
        };
        let mut le = [0u8; 8];
        le[..extra].copy_from_slice(self.take(extra)?);
        let n = u64::from_le_bytes(le);
        let mut shortest = Vec::new();
        write_compact_size(&mut shortest, n);
        if before.get(..1 + extra) != Some(&shortest[..]) {
            return Err(malformed("a length is not in its shortest form"));
        }
        self.take(usize::try_from(n).map_err(|_| malformed("it is cut off"))?)
    }
}

/// Reads the `tx` bytes: any fault is a [`MultisigError::ContainerShape`]. Returns the transaction
/// and the sum of its outputs.
fn read_tx(bytes: &[u8]) -> Result<(Transaction, i64), MultisigError> {
    let shape = MultisigError::ContainerShape;
    let (tx, _) = Transaction::parse(bytes).map_err(|_| shape("not a transaction"))?;
    if tx.header != TX_HEADER_V4
        || tx.version_group_id != SAPLING_VERSION_GROUP_ID
        || tx.shielded.any()
        // `parse` also reads longer encodings; `serialize` writes the one form, value balance 0
        || tx.serialize().ok().as_deref() != Some(bytes)
    {
        return Err(shape("not a plain version 4 transaction"));
    }
    let mut spent = HashSet::new();
    if tx.vin.is_empty()
        || !(tx.vin.iter()).all(|i| {
            i.script_sig.is_empty() && i.sequence == SEQUENCE_FINAL && spent.insert(i.prevout)
        })
    {
        return Err(shape("its inputs"));
    }
    if tx.lock_time != 0 || tx.expiry_height >= EXPIRY_HEIGHT_LIMIT {
        return Err(shape("its lock time or expiry height"));
    }
    if tx.vout.is_empty() || !tx.vout.iter().all(|o| is_payable(&o.script_pubkey)) {
        return Err(shape("its outputs"));
    }
    let paid = total(tx.vout.iter().map(|o| o.value)).ok_or(shape("its output amounts"))?;
    Ok((tx, paid))
}

/// The four kinds of output a container may have.
pub(crate) fn is_payable(script: &[u8]) -> bool {
    script::p2pkh_hash(script).is_some()
        || script::p2sh_hash(script).is_some()
        || pq::pq_coin_of(script).is_some()
        || script::pq_multisig_hash(script).is_some()
}

/// The address an output of a container pays, to show it; hex for a script without one.
pub fn output_address(network: Network, script: &[u8]) -> String {
    if let Some(h) = script::p2pkh_hash(script) {
        return keys::encode_p2pkh(network, &h);
    }
    if let Some(h) = script::p2sh_hash(script) {
        return keys::encode_p2sh(network, &h);
    }
    if let Some(h) = script::pq_multisig_hash(script) {
        return keys::encode_pq_multisig(network, &h);
    }
    (pq::pq_coin_of(script).and_then(|id| keys::encode_pq_yec(network, &id)))
        .unwrap_or_else(|| keys::hex(script))
}

impl MultisigDraft {
    /// Read a container's bytes for a wallet of `network`, checked whole.
    pub fn parse(network: Network, container: &[u8]) -> Result<MultisigDraft, MultisigError> {
        if container.len() > MAX_CONTAINER {
            return Err(malformed("it is too large"));
        }
        if container.len() < 5 || container[..4] != MAGIC[..] {
            return Err(malformed("not a shared-address payment"));
        }
        if container[4] != VERSION {
            return Err(MultisigError::ContainerVersion);
        }
        if container.len() < MIN_CONTAINER {
            return Err(malformed("it is cut off"));
        }
        let (body, checksum) = container.split_at(container.len() - 32);
        if sha2::Sha256::digest(body)[..] != *checksum {
            return Err(malformed("wrong checksum"));
        }
        let mut r = Reader(&body[5..]);
        if r.byte()? != network_byte(network) {
            return Err(MultisigError::ContainerNetwork);
        }
        let mut id = [0u8; 4];
        id.copy_from_slice(r.take(4)?);
        let branch_id = u32::from_le_bytes(id);
        if !params::pq_active(branch_id) {
            return Err(malformed("unknown branch ID"));
        }
        let (tx, paid) = read_tx(r.var_bytes()?)?;
        let policy = MultisigPolicy::parse(r.var_bytes()?).map_err(|_| malformed("its policy"))?;
        let amounts: Vec<i64> = (r.take(8 * tx.vin.len())?.as_chunks::<8>().0.iter())
            .map(|a| i64::from_le_bytes(*a))
            .collect();
        if total(amounts.iter().copied()).is_none_or(|t| t < paid) {
            return Err(malformed("its amounts"));
        }
        let unsigned_len = body.len() - r.0.len();
        let m = usize::from(r.byte()?);
        // Both before a key is hashed or a record is copied.
        let record = 1 + KEY_SIZE + SIG_SIZE * tx.vin.len();
        if m > crate::multisig::MAX_KEYS || r.0.len() != m * record {
            return Err(malformed("its signers"));
        }
        let mut signers: Vec<SignerRecord> = Vec::with_capacity(m);
        for s in r.0.chunks(record) {
            let (index, key, sigs) = (s[0], &s[1..1 + KEY_SIZE], &s[1 + KEY_SIZE..]);
            let slot = policy.key_hashes().get(usize::from(index));
            if signers.last().is_some_and(|l| l.index >= index)
                || slot != Some(&signer_key_hash(key))
            {
                return Err(malformed("its signers"));
            }
            signers.push(SignerRecord {
                index,
                key: key.to_vec(),
                sigs: sigs.to_vec(),
            });
        }
        Ok(MultisigDraft {
            network,
            branch_id,
            tx,
            policy,
            amounts,
            signers,
            bytes: container.to_vec(),
            unsigned_len,
        })
    }

    /// Read a container's text.
    pub fn from_text(network: Network, text: &str) -> Result<MultisigDraft, MultisigError> {
        if text.len() > MAX_CONTAINER_TEXT {
            return Err(malformed("it is too large"));
        }
        let bytes = base64_decode(text).ok_or(malformed("not a shared-address payment"))?;
        MultisigDraft::parse(network, &bytes)
    }

    /// The unsigned spend of `inputs` (coins of `policy`) as given: the last of `outputs` is the
    /// change, if there is any.
    fn new(
        network: Network,
        policy: &MultisigPolicy,
        inputs: &[Utxo],
        outputs: Vec<TxOut>,
        expiry_height: u32,
        branch_id: u32,
    ) -> Result<MultisigDraft, MultisigError> {
        let mut tx = Transaction::new_v4();
        tx.vin = inputs.iter().map(|u| TxIn::new(u.outpoint)).collect();
        tx.vout = outputs;
        tx.expiry_height = expiry_height;
        let tx =
            (tx.serialize()).map_err(|_| MultisigError::ContainerShape("not a transaction"))?;
        let mut b = MAGIC.to_vec();
        b.extend([VERSION, network_byte(network)]);
        b.extend(branch_id.to_le_bytes());
        for part in [tx, policy.to_bytes()] {
            write_compact_size(&mut b, part.len() as u64);
            b.extend(part);
        }
        b.extend(inputs.iter().flat_map(|u| u.value.to_le_bytes()));
        MultisigDraft::parse(network, &seal(b, &[]))
    }

    /// The same spend with these signers.
    fn with_signers(&self, signers: &[SignerRecord]) -> Result<MultisigDraft, MultisigError> {
        let unsigned = self.bytes[..self.unsigned_len].to_vec();
        MultisigDraft::parse(self.network, &seal(unsigned, signers))
    }

    /// The container's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The container as text: standard base64.
    pub fn to_text(&self) -> String {
        base64_encode(&self.bytes)
    }

    /// Which spend it is: the same for every set of signatures on it.
    pub fn id(&self) -> [u8; 32] {
        sha2::Sha256::digest(&self.bytes[..self.unsigned_len]).into()
    }

    /// The policy it spends from.
    pub fn policy(&self) -> &MultisigPolicy {
        &self.policy
    }

    /// The ZIP-243 message of each input ([`Transaction::sighash`], `SIGHASH_ALL`). What the inputs
    /// share is hashed once: a container may have thousands of them.
    fn digests(&self) -> Vec<[u8; 32]> {
        let (mut prevouts, mut sequences, mut outputs) = (Vec::new(), Vec::new(), Vec::new());
        for i in &self.tx.vin {
            prevouts.extend(i.prevout.txid);
            prevouts.extend(i.prevout.n.to_le_bytes());
            sequences.extend(i.sequence.to_le_bytes());
        }
        for o in &self.tx.vout {
            outputs.extend(o.value.to_le_bytes());
            write_compact_size(&mut outputs, o.script_pubkey.len() as u64);
            outputs.extend(&o.script_pubkey);
        }
        let mut head = Vec::new();
        head.extend(self.tx.header.to_le_bytes());
        head.extend(self.tx.version_group_id.to_le_bytes());
        head.extend(blake2b_256(b"ZcashPrevoutHash", &prevouts));
        head.extend(blake2b_256(b"ZcashSequencHash", &sequences));
        head.extend(blake2b_256(b"ZcashOutputsHash", &outputs));
        head.extend([0u8; 96]); // no JoinSplit, Sapling spend or Sapling output
        head.extend(self.tx.lock_time.to_le_bytes());
        head.extend(self.tx.expiry_height.to_le_bytes());
        head.extend(0i64.to_le_bytes()); // valueBalance
        head.extend(SIGHASH_ALL.to_le_bytes());
        let mut person = *b"ZcashSigHash\0\0\0\0";
        person[12..].copy_from_slice(&self.branch_id.to_le_bytes());
        let script = self.policy.script();
        (self.tx.vin.iter().zip(&self.amounts))
            .map(|(i, amount)| {
                let mut m = head.clone();
                m.extend(i.prevout.txid);
                m.extend(i.prevout.n.to_le_bytes());
                write_compact_size(&mut m, script.len() as u64);
                m.extend(&script);
                m.extend(amount.to_le_bytes());
                m.extend(i.sequence.to_le_bytes());
                blake2b_256(&person, &m)
            })
            .collect()
    }

    /// The fee by the container's amounts.
    fn fee(&self) -> i64 {
        self.amounts.iter().sum::<i64>() - self.tx.output_total()
    }

    /// The size of the finished transaction and its ZIP-317 fee.
    fn finished_size(&self) -> Result<(usize, i64), WalletError> {
        let sizes = vec![self.policy.script_sig_size(); self.tx.vin.len()];
        Ok((
            self.tx.size_with_script_sigs(&sizes)?,
            self.tx.zip317_conventional_fee(&sizes)?,
        ))
    }

    /// Why a node would not relay the finished payment, as far as the container shows: a fee below
    /// the relay floor for its size, an output below the dust threshold, more signature operations
    /// than a standard transaction has. The builder makes none of these; a file of another program
    /// can. It is said to a co-signer, and signed as the node signs it.
    fn relay_refusals(&self) -> Vec<String> {
        let mut why = Vec::new();
        let fee = self.fee();
        if let Ok((size, _)) = self.finished_size() {
            let floor = params::RELAY_FLOOR_ZAT_PER_KB * size as i64 / 1000;
            if fee < floor {
                why.push(format!(
                    "the fee of {fee} zat is below the {floor} zat a node asks to relay {size} bytes"
                ));
            }
        }
        for (n, o) in self.tx.vout.iter().enumerate() {
            let dust = dust_threshold(&o.script_pubkey);
            if o.value < dust {
                why.push(format!(
                    "output {} of {} zat is below the {dust} zat a node relays",
                    n + 1,
                    o.value
                ));
            }
        }
        let script = self.policy.script();
        let per_input = input_sigops(&self.policy.script_sig(&[]), &script);
        let p2pkh = |o: &&TxOut| script::p2pkh_hash(&o.script_pubkey).is_some();
        let sigops = self.tx.vin.len() * per_input + self.tx.vout.iter().filter(p2pkh).count();
        if sigops > plan::MAX_STANDARD_TX_SIGOPS {
            why.push(format!(
                "it has {sigops} signature operations, a node relays at most {}",
                plan::MAX_STANDARD_TX_SIGOPS
            ));
        }
        why
    }

    /// What it does and who has signed.
    pub fn view(&self) -> MultisigDraftView {
        let digests = self.digests();
        let (valid, invalid): (Vec<_>, Vec<_>) =
            self.signers.iter().partition(|s| s.valid(&digests));
        let places = |v: Vec<&SignerRecord>| v.iter().map(|s| usize::from(s.index)).collect();
        MultisigDraftView {
            policy: self.policy.clone(),
            inputs: (self.tx.vin.iter().zip(&self.amounts))
                .map(|(i, a)| (i.prevout, *a))
                .collect(),
            outputs: self.tx.vout.clone(),
            fee: self.fee(),
            expiry_height: self.tx.expiry_height,
            branch_id: self.branch_id,
            signers: places(valid),
            invalid_signers: places(invalid),
            relay_refusals: self.relay_refusals(),
        }
    }

    /// Whether the next block could still hold it.
    fn check_next(&self, next: &NextBlock) -> Result<(), MultisigError> {
        if self.branch_id != next.branch_id {
            return Err(MultisigError::BranchChanged);
        }
        let expiry = u64::from(self.tx.expiry_height);
        if expiry != 0 && expiry < next.height {
            return Err(MultisigError::Expired);
        }
        Ok(())
    }

    /// Compare the coins made by the transaction `txid` with `raw`, what a server gave for it. The
    /// txid commits to every amount and script in it, so the server need not be believed. `false`:
    /// this is not that transaction. A coin that is a mining reward is refused, whatever a server
    /// says of it: the transaction itself shows it.
    fn check_parent(&self, txid: &[u8; 32], raw: &[u8]) -> Result<bool, MultisigError> {
        let Some((parent, _)) = Transaction::parse(raw).ok().filter(|(_, id)| id == txid) else {
            return Ok(false);
        };
        let script = self.policy.script();
        for (i, amount) in self.tx.vin.iter().zip(&self.amounts) {
            let same = |o: &TxOut| o.value == *amount && o.script_pubkey == script;
            if i.prevout.txid == *txid
                && !(usize::try_from(i.prevout.n).ok())
                    .and_then(|n| parent.vout.get(n))
                    .is_some_and(same)
            {
                return Err(MultisigError::AmountMismatch(i.prevout.display()));
            }
        }
        // A coinbase output goes only into a transaction with no transparent output, and this
        // spend always has one: the node would refuse it after everyone has signed.
        if crate::sync::is_coinbase_tx(&parent) {
            if let Some(i) = self.tx.vin.iter().find(|i| i.prevout.txid == *txid) {
                return Err(MultisigError::MiningReward(i.prevout.display()));
            }
        }
        Ok(true)
    }

    /// The transactions its coins come from, each once.
    fn parents(&self) -> Vec<[u8; 32]> {
        let mut seen = HashSet::new();
        (self.tx.vin.iter().map(|i| i.prevout.txid))
            .filter(|t| seen.insert(*t))
            .collect()
    }

    /// The refusal for a transaction that was not given.
    fn unknown(txid: &[u8; 32]) -> MultisigError {
        MultisigError::AmountsUnknown(format!(
            "the server did not give the transaction {}, so the amount and the fee cannot be checked; nothing was signed",
            txid_hex(txid)
        ))
    }

    /// A draft with more inputs than a wallet makes is refused before a coin is compared or a
    /// transaction fetched: each known parent is compared with every input.
    fn check_input_count(&self) -> Result<(), MultisigError> {
        let limit = input_limit(&self.policy, 0);
        if self.tx.vin.len() > limit {
            return Err(MultisigError::TooManyInputs(format!(
                "it spends {} coins, at most {limit} can be sent",
                self.tx.vin.len()
            )));
        }
        Ok(())
    }

    /// Check the coins against the transactions that made them, given by txid. Refused when one is
    /// missing or is another transaction, and when an amount or a script differs: a coin that
    /// differs is named before a transaction that is missing (specification 4.3).
    pub fn check_amounts_with(
        &self,
        parents: &HashMap<[u8; 32], Vec<u8>>,
    ) -> Result<CheckedAmounts, MultisigError> {
        self.check_input_count()?;
        let mut unknown = None;
        for txid in self.parents() {
            let known = match parents.get(&txid) {
                Some(raw) => self.check_parent(&txid, raw)?,
                None => false,
            };
            if !known {
                unknown = unknown.or(Some(txid));
            }
        }
        match unknown {
            Some(txid) => Err(Self::unknown(&txid)),
            None => Ok(CheckedAmounts(self.id())),
        }
    }

    /// [`MultisigDraft::check_amounts_with`] with the transactions fetched from the server, one at
    /// a time and every one: a coin that differs is named also when an earlier transaction was not
    /// given. A draft with more inputs than a wallet makes is refused before anything is fetched
    /// (`too-many-inputs`: the node has the coins at hand and no such refusal).
    pub async fn check_amounts(
        &self,
        client: &CompactClient,
    ) -> Result<CheckedAmounts, MultisigError> {
        self.check_input_count()?;
        let mut unknown = None;
        for txid in self.parents() {
            let raw = crate::sync::fetch_parent(client.clone(), txid).await;
            let known = match raw {
                Some(raw) => self.check_parent(&txid, &raw)?,
                None => false,
            };
            if !known {
                unknown = unknown.or(Some(txid));
            }
        }
        match unknown {
            Some(txid) => Err(Self::unknown(&txid)),
            None => Ok(CheckedAmounts(self.id())),
        }
    }

    /// `checked` is the proof that the coins of this very payment were compared.
    fn check_proof(&self, checked: &CheckedAmounts) -> Result<(), MultisigError> {
        if checked.0 != self.id() {
            return Err(MultisigError::AmountsUnknown(
                "the amounts of another payment were checked".into(),
            ));
        }
        Ok(())
    }

    /// Sign with each of `keys` that is in the policy and has no valid record yet: every input or
    /// none. Returns how many records were added or replaced. The records of others stay.
    pub fn sign_with(
        &mut self,
        keys: &[PqKey],
        checked: &CheckedAmounts,
        next: &NextBlock,
    ) -> Result<usize, MultisigError> {
        if !next.multisig {
            return Err(MultisigError::NotActive);
        }
        self.check_next(next)?;
        self.check_proof(checked)?;
        let own: Vec<(usize, &PqKey)> = keys
            .iter()
            .filter_map(|k| Some((self.policy.position(&k.id())?, k)))
            .collect();
        if own.is_empty() {
            return Err(MultisigError::NoKey);
        }
        let digests = self.digests();
        let mut signers = self.signers.clone();
        let mut added = 0;
        for (place, key) in own {
            let at = signers.binary_search_by_key(&place, |s| usize::from(s.index));
            if at.is_ok_and(|i| signers[i].valid(&digests)) {
                continue;
            }
            let mut sigs = Vec::with_capacity(SIG_SIZE * digests.len());
            for d in &digests {
                sigs.extend(key.sign(d));
                sigs.push(SIGHASH_ALL as u8);
            }
            let record = SignerRecord {
                index: place as u8,
                key: key.public_key().to_vec(),
                sigs,
            };
            if !record.valid(&digests) {
                let address = self.policy.key_address(self.network, place);
                return Err(MultisigError::SignatureInvalid(address));
            }
            match at {
                Ok(i) => signers[i] = record,
                Err(i) => signers.insert(i, record),
            }
            added += 1;
        }
        if added > 0 {
            *self = self.with_signers(&signers)?;
        }
        Ok(added)
    }

    /// The union of the signers of `drafts`, all of the same spend. A record that does not verify is
    /// refused; of two valid ones of a key the smaller is kept, so the order does not matter.
    pub fn combine_all(drafts: &[MultisigDraft]) -> Result<MultisigDraft, MultisigError> {
        let first = drafts.first().ok_or(malformed("there is none"))?;
        let unsigned = &first.bytes[..first.unsigned_len];
        if (drafts.iter()).any(|d| d.bytes[..d.unsigned_len] != *unsigned) {
            return Err(MultisigError::ContainerMismatch);
        }
        let digests = first.digests();
        let mut union: std::collections::BTreeMap<u8, SignerRecord> = Default::default();
        for s in drafts.iter().flat_map(|d| &d.signers) {
            if !s.valid(&digests) {
                let address = (first.policy).key_address(first.network, usize::from(s.index));
                return Err(MultisigError::SignatureInvalid(address));
            }
            union
                .entry(s.index)
                .and_modify(|kept| {
                    if s.to_bytes() < kept.to_bytes() {
                        *kept = s.clone();
                    }
                })
                .or_insert_with(|| s.clone());
        }
        first.with_signers(&union.into_values().collect::<Vec<_>>())
    }

    /// Take over the signatures of another draft of the same spend.
    pub fn combine(&mut self, with: &MultisigDraft) -> Result<(), MultisigError> {
        *self = MultisigDraft::combine_all(&[self.clone(), with.clone()])?;
        Ok(())
    }

    /// The raw transaction, once k keys have signed: the k valid records with the lowest places.
    /// Every input of the result is checked by the rules of the opcode.
    pub fn finalize(&self, next: &NextBlock) -> Result<Vec<u8>, MultisigError> {
        self.check_next(next)?;
        let digests = self.digests();
        let need = self.policy.k();
        let signers: Vec<&SignerRecord> =
            self.signers.iter().filter(|s| s.valid(&digests)).collect();
        if signers.len() < need {
            return Err(MultisigError::Incomplete {
                have: signers.len(),
                need,
            });
        }
        let mut tx = self.tx.clone();
        for (n, i) in tx.vin.iter_mut().enumerate() {
            let parts: Vec<(&[u8], &[u8])> = signers[..need]
                .iter()
                .map(|s| (&s.sigs[n * SIG_SIZE..][..SIG_SIZE], &s.key[..]))
                .collect();
            i.script_sig = self.policy.script_sig(&parts);
        }
        let bad = || MultisigError::SignatureInvalid("the finished transaction".into());
        let raw = tx.serialize().map_err(|_| bad())?;
        let (signed, _) = Transaction::parse(&raw).map_err(|_| bad())?;
        let script = self.policy.script();
        for (n, amount) in self.amounts.iter().enumerate() {
            verify_input(&signed, n, &script, *amount, self.branch_id).map_err(|_| bad())?;
        }
        Ok(raw)
    }
}

/// The hash of a signer's key, as the policy has it. The tests count the calls: the reader hashes
/// no key before the count and the size of the records hold.
fn signer_key_hash(key: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    tests::KEY_HASHES.with(|n| n.set(n.get() + 1));
    pq::key_hash(SCHEME_FN_DSA_512, key)
}

/// The container of the bytes before the signers.
fn seal(mut b: Vec<u8>, signers: &[SignerRecord]) -> Vec<u8> {
    b.push(signers.len() as u8);
    for s in signers {
        b.extend(s.to_bytes());
    }
    let checksum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&checksum);
    b
}

/// `OP_CHECKPQMULTISIG` (specification 3.3, steps 2 to 11) on input `n`, which spends the output
/// `script_pubkey`, with the relay rule of no other push. Not shared with the code that signs. The
/// error is the node's name.
fn verify_input(
    tx: &Transaction,
    n: usize,
    script_pubkey: &[u8],
    amount: i64,
    branch_id: u32,
) -> Result<(), &'static str> {
    let input = tx.vin.get(n).ok_or("INVALID_STACK_OPERATION")?;
    let want = script::pq_multisig_hash(script_pubkey).ok_or("PQ_SCHEME")?;
    let stack = script::pushes(&input.script_sig).ok_or("SIG_PUSHONLY")?;
    if stack
        .iter()
        .any(|p| p.len() > script::MAX_SCRIPT_ELEMENT_SIZE)
    {
        return Err("PUSH_SIZE");
    }
    let (last, chunks) = stack.split_last().ok_or("INVALID_STACK_OPERATION")?;
    let policy = MultisigPolicy::parse(last).map_err(|_| "PQ_MULTISIG_POLICY")?;
    if policy.hash() != want {
        return Err("PQ_MULTISIG_HASH");
    }
    let extra = (chunks.len().checked_sub(4 * policy.k())).ok_or("INVALID_STACK_OPERATION")?;
    let signers = chunks[extra..].as_chunks::<4>().0;
    let sizes = [520, 147, 520, 377];
    if (signers.iter()).any(|s| s.iter().zip(sizes).any(|(c, size)| c.len() != size)) {
        return Err("PQ_CHUNK");
    }
    if signers.iter().any(|s| s[1][146] != SIGHASH_ALL as u8) {
        return Err("SIG_HASHTYPE");
    }
    let digest = (tx.sighash(n, script_pubkey, amount, SIGHASH_ALL, branch_id))
        .map_err(|_| "UNKNOWN_ERROR")?;
    let mut from = 0;
    for [sig_a, sig_b, pk_a, pk_b] in signers {
        let (sig, pk) = (
            [&sig_a[..], &sig_b[..146]].concat(),
            [&pk_a[..], pk_b].concat(),
        );
        let place = policy
            .position(&PqKeyId::of(SCHEME_FN_DSA_512, &pk))
            .filter(|p| *p >= from)
            .ok_or("PQ_MULTISIG_KEY")?;
        from = place + 1;
        if !pq::verify(SCHEME_FN_DSA_512, &pk, &sig, &digest) {
            return Err("PQ_MULTISIG_SIG");
        }
    }
    if extra > 0 {
        return Err("CLEANSTACK");
    }
    Ok(())
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
        let v = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            s.push(if i <= c.len() {
                BASE64[(v >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    s
}

/// `None` for text that [`base64_encode`] does not write.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut value = [0xffu8; 256];
    for (v, c) in (0u8..).zip(BASE64) {
        value[usize::from(*c)] = v;
    }
    let groups = text.as_bytes().chunks_exact(4);
    if !groups.remainder().is_empty() {
        return None;
    }
    let last = groups.len().saturating_sub(1);
    let mut out = Vec::with_capacity(groups.len() * 3);
    for (n, g) in groups.enumerate() {
        let pad = match g {
            [_, _, b'=', b'='] if n == last => 2,
            [_, _, _, b'='] if n == last => 1,
            _ => 0,
        };
        let mut v = 0u32;
        for c in &g[..4 - pad] {
            let bits = value[usize::from(*c)];
            if bits == 0xff {
                return None;
            }
            v = v << 6 | u32::from(bits);
        }
        v <<= 6 * pad;
        let bytes = v.to_be_bytes();
        let (keep, unused) = bytes[1..].split_at(3 - pad);
        if unused.iter().any(|b| *b != 0) {
            return None;
        }
        out.extend_from_slice(keep);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Accounts

/// How to follow an account ([`import_account`]).
#[derive(Clone, Debug)]
pub struct ImportOptions {
    /// The user's name for it.
    pub label: String,
    /// The height to look for its coins from; `None`: the wallet's own.
    pub birthday: Option<u64>,
    /// How many keys past the ones handed out to look for this wallet's own, at most
    /// [`MAX_KEY_SEARCH`].
    pub key_search: u32,
    /// Follow it also when none of its keys is this wallet's.
    pub watch_only: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        ImportOptions {
            label: String::new(),
            birthday: None,
            key_search: DEFAULT_KEY_SEARCH,
            watch_only: false,
        }
    }
}

/// An account the wallet follows, with what the last sync found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigAccount {
    /// Its policy.
    pub policy: MultisigPolicy,
    /// Its `sqk…` address.
    pub address: String,
    /// The user's name for it.
    pub label: String,
    /// This wallet's own key in it (the first, if it has several); `None`: watch-only.
    pub own_key: Option<CosignerKeyRef>,
    /// All its confirmed coins, zat. In no balance of the wallet.
    pub balance: i64,
    /// The part of `balance` that a payment under way spends, zat.
    pub locked: i64,
    /// The number of its coins.
    pub coins: usize,
}

/// The key hash of the co-signer key at `index`. Kept in the store once derived: it is public.
fn cosigner_hash(wallet: &Wallet, index: u32) -> Result<[u8; 32], WalletError> {
    let name = format!("cosigner_key_{index}");
    let kept = wallet.store.meta(&name)?;
    if let Some(h) = kept.and_then(|v| keys::unhex(&v).ok()?.try_into().ok()) {
        return Ok(h);
    }
    let hash = wallet.cosigner_key(CosignerKeyRef::new(index)).id().hash;
    wallet.store.set_meta(&name, &keys::hex(&hash))?;
    Ok(hash)
}

fn next_cosigner(wallet: &Wallet) -> Result<u32, WalletError> {
    u32::try_from(wallet.store.meta_u64(NEXT_KEY)?)
        .map_err(|_| other("the count of co-signer keys is damaged"))
}

/// This wallet's own keys in `policy` among the first `search` ones.
fn own_keys(
    wallet: &Wallet,
    policy: &MultisigPolicy,
    search: u32,
) -> Result<Vec<CosignerKeyRef>, WalletError> {
    let mut own = Vec::new();
    for index in 0..search {
        let hash = cosigner_hash(wallet, index)?;
        if policy.key_hashes().contains(&hash) {
            own.push(CosignerKeyRef::new(index));
        }
    }
    Ok(own)
}

/// Whether this wallet watches the own addresses of its co-signer keys: once it knows a
/// first-use height of multisig ([`Wallet::multisig_first_use_height`]), or the wallet has handed out a key or follows an
/// account. Until then a wallet that never used multisig asks a server for nothing more than
/// before: the feature is not in use by default.
fn watches_cosigner_keys(wallet: &Wallet) -> Result<bool, WalletError> {
    Ok(wallet.multisig_first_use_height().is_some()
        || next_cosigner(wallet)? > 0
        || !wallet.store.multisig_accounts()?.is_empty())
}

/// The co-signer keys whose own `sqf…` addresses the wallet watches (specification 4.1): every key
/// handed out and the [`COSIGNER_LOOKAHEAD`] after them, so a wallet restored from its phrase
/// finds what was paid to them. Coins there are a plain post-quantum balance. None while multisig
/// is not in use here (`watches_cosigner_keys`).
pub fn watched_cosigner_keys(
    wallet: &Wallet,
) -> Result<Vec<(CosignerKeyRef, PqKeyId)>, WalletError> {
    if !watches_cosigner_keys(wallet)? {
        return Ok(Vec::new());
    }
    let watched = next_cosigner(wallet)?.saturating_add(COSIGNER_LOOKAHEAD);
    (0..watched)
        .map(|index| {
            let id = PqKeyId {
                scheme: SCHEME_FN_DSA_512,
                hash: cosigner_hash(wallet, index)?,
            };
            Ok((CosignerKeyRef::new(index), id))
        })
        .collect()
}

/// The watched co-signer key with this id, to spend a coin at its own address: derived again and
/// compared with the id. `None`: it is none of them.
pub fn cosigner_key_for(wallet: &Wallet, id: &PqKeyId) -> Result<Option<PqKey>, WalletError> {
    let watched = watched_cosigner_keys(wallet)?;
    let Some((key, _)) = watched.into_iter().find(|(_, watched)| watched == id) else {
        return Ok(None);
    };
    let derived = wallet.cosigner_key(key);
    if derived.id() != *id {
        return Err(other(format!(
            "the kept hash of co-signer key {} is not the one of its key; delete the wallet cache and resync",
            key.index()
        )));
    }
    Ok(Some(derived))
}

/// A watched co-signer key that was paid at its own address counts as handed out, so the keys
/// after it are watched too. `paid` says whether the wallet has seen a payment to a key id.
pub(crate) fn note_cosigner_use(
    wallet: &Wallet,
    paid: impl Fn(&PqKeyId) -> Result<bool, WalletError>,
) -> Result<(), WalletError> {
    let next = next_cosigner(wallet)?;
    let mut used = next;
    for (key, id) in watched_cosigner_keys(wallet)? {
        if key.index() >= used && paid(&id)? {
            used = key.index() + 1;
        }
    }
    if used > next {
        wallet.store.set_meta(NEXT_KEY, &used.to_string())?;
    }
    Ok(())
}

/// What a co-signer key holds at its own address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignerKeyBalance {
    /// The key.
    pub key: CosignerKeyRef,
    /// Its `sqf…` address, the `from` of a plain post-quantum send.
    pub address: String,
    /// Its confirmed coins, zat: part of the wallet's plain post-quantum balance.
    pub balance: i64,
    /// The number of its coins.
    pub coins: usize,
}

/// The watched co-signer keys that hold coins at their own addresses, to show that part of the
/// plain post-quantum balance marked as a co-signer key's.
pub fn cosigner_key_balances(wallet: &Wallet) -> Result<Vec<CosignerKeyBalance>, WalletError> {
    let utxos = wallet.store.utxos()?;
    let mut held = Vec::new();
    for (key, id) in watched_cosigner_keys(wallet)? {
        let script = pq::pqpkh_script(&id);
        let coins: Vec<&Utxo> = (utxos.iter())
            .filter(|u| matches!(u.class, UtxoClass::PqOwned | UtxoClass::PqCoinbase))
            .filter(|u| Some(&u.script) == script.as_ref())
            .collect();
        if coins.is_empty() {
            continue;
        }
        held.push(CosignerKeyBalance {
            key,
            address: keys::encode_pq_yec(wallet.network, &id).unwrap_or_default(),
            balance: coins.iter().fold(0i64, |a, u| a.saturating_add(u.value)),
            coins: coins.len(),
        });
    }
    Ok(held)
}

/// Hand out a co-signer key never handed out before: its reference and its `sqf…` address, which
/// is all the others need. After a restore from the phrase import the accounts first, or this
/// starts with the old keys again.
pub fn new_cosigner_key(wallet: &Wallet) -> Result<(CosignerKeyRef, String), WalletError> {
    wallet.store.atomically(|| {
        let index = next_cosigner(wallet)?;
        let id = PqKeyId {
            scheme: SCHEME_FN_DSA_512,
            hash: cosigner_hash(wallet, index)?,
        };
        let next = (index.checked_add(1)).ok_or_else(|| other("no co-signer key is left"))?;
        wallet.store.set_meta(NEXT_KEY, &next.to_string())?;
        let address = keys::encode_pq_yec(wallet.network, &id)
            .ok_or_else(|| other("a co-signer key has no address"))?;
        Ok((CosignerKeyRef::new(index), address))
    })
}

/// The co-signer key to give out now: the one handed out last while no followed account uses it
/// (asking twice gives the same key, so every member can build one address from the same keys),
/// else a new one ([`new_cosigner_key`]). One key serves one account.
pub fn current_cosigner_key(wallet: &Wallet) -> Result<(CosignerKeyRef, String), WalletError> {
    let next = next_cosigner(wallet)?;
    if let Some(last) = next.checked_sub(1) {
        let hash = cosigner_hash(wallet, last)?;
        let used = (wallet.store.multisig_accounts()?.iter())
            .map(|row| MultisigPolicy::parse(&row.policy))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|p| p.key_hashes().contains(&hash));
        if !used {
            let id = PqKeyId {
                scheme: SCHEME_FN_DSA_512,
                hash,
            };
            let address = keys::encode_pq_yec(wallet.network, &id)
                .ok_or_else(|| other("a co-signer key has no address"))?;
            return Ok((CosignerKeyRef::new(last), address));
        }
    }
    new_cosigner_key(wallet)
}

/// The place of this wallet's key in the policy of `account`; `None`: watch-only.
pub fn own_place(wallet: &Wallet, account: &MultisigAccount) -> Result<Option<usize>, WalletError> {
    let Some(key) = account.own_key else {
        return Ok(None);
    };
    let hash = cosigner_hash(wallet, key.index())?;
    Ok(account.policy.key_hashes().iter().position(|h| *h == hash))
}

/// Follow the account of an account file ([`MultisigPolicy::from_record`]). Refused with
/// [`MultisigError::NoKey`] when none of its keys is this wallet's, unless
/// [`ImportOptions::watch_only`]. A key found counts as handed out.
pub fn import_account(
    wallet: &Wallet,
    record: &str,
    options: &ImportOptions,
) -> Result<MultisigAccount, WalletError> {
    let policy = MultisigPolicy::from_record(wallet.network, record)?;
    if options.key_search > MAX_KEY_SEARCH {
        return Err(other(format!("at most {MAX_KEY_SEARCH} keys are searched")));
    }
    let policy_hash = policy.hash();
    wallet.store.atomically(|| {
        let next = next_cosigner(wallet)?;
        let own = own_keys(wallet, &policy, next.saturating_add(options.key_search))?;
        if own.is_empty() && !options.watch_only {
            return Err(MultisigError::NoKey.into());
        }
        let used = own.last().map_or(0, |k| k.index() + 1);
        if used > next {
            wallet.store.set_meta(NEXT_KEY, &used.to_string())?;
        }
        let birthday = options.birthday.map_or_else(|| wallet.birthday(), Ok)?;
        // Its coins and history are read from the birthday by the next sync.
        (wallet.store).set_meta(&crate::sync::multisig_read_key(&policy_hash), "")?;
        wallet.store.upsert_multisig_account(&MultisigAccountRow {
            policy_hash,
            policy: policy.to_bytes(),
            cosigner_index: own.first().map(|k| k.index()),
            label: options.label.clone(),
            birthday,
        })?;
        account(wallet, &policy_hash)
    })
}

/// Every account the wallet follows.
pub fn accounts(wallet: &Wallet) -> Result<Vec<MultisigAccount>, WalletError> {
    let utxos = wallet.store.utxos()?;
    let locked: HashSet<OutPoint> = (wallet.store.locks()?.iter()).map(|l| l.outpoint).collect();
    (wallet.store.multisig_accounts()?.into_iter())
        .map(|row| {
            let policy = MultisigPolicy::parse(&row.policy)?;
            let script = policy.script();
            let coins: Vec<&Utxo> = (utxos.iter())
                .filter(|u| u.class == UtxoClass::PqMultisig && u.script == script)
                .collect();
            let sum = |only_locked: bool| {
                (coins.iter())
                    .filter(|u| !only_locked || locked.contains(&u.outpoint))
                    .fold(0i64, |a, u| a.saturating_add(u.value))
            };
            Ok(MultisigAccount {
                address: policy.address(wallet.network),
                label: row.label,
                own_key: row.cosigner_index.map(CosignerKeyRef::new),
                balance: sum(false),
                locked: sum(true),
                coins: coins.len(),
                policy,
            })
        })
        .collect()
}

/// The account of a policy hash, or [`MultisigError::UnknownPolicy`].
pub fn account(wallet: &Wallet, policy_hash: &[u8; 32]) -> Result<MultisigAccount, WalletError> {
    (accounts(wallet)?.into_iter())
        .find(|a| a.policy.hash() == *policy_hash)
        .ok_or_else(|| MultisigError::UnknownPolicy.into())
}

// ---------------------------------------------------------------------------------------------
// Build

/// How to build a spend ([`build_spend`]).
#[derive(Clone, Debug, Default)]
pub struct SpendOptions {
    /// The fee, zat; `None`: by the size.
    pub fee: Option<i64>,
    /// Take the fee out of the amount. Only with one recipient.
    pub subtract_fee: bool,
    /// Spend only coins with this many confirmations (0 counts as 1).
    pub min_conf: u64,
    /// Blocks until it expires, within [`EXPIRY_DELTA_RANGE`]; `None`: [`DEFAULT_EXPIRY_DELTA`].
    pub expiry_delta: Option<u32>,
    /// Spend exactly these coins; `None`: the largest first.
    pub inputs: Option<Vec<OutPoint>>,
}

/// A new spend, unsigned, to show before it is kept ([`keep_spend`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendPreview {
    /// The draft.
    pub draft: MultisigDraft,
    /// The coins it spends.
    pub inputs: Vec<Utxo>,
    /// The change back to the same address, zat (0: none).
    pub change: i64,
    /// The fee, zat.
    pub fee: i64,
    /// Whether the fee is unusual ([`terms::guard_fee`]).
    pub fee_guard: terms::FeeGuard,
}

/// The most inputs one spend of `policy` may have (specification 3.4), with `p2pkh_outputs`
/// outputs that cost a signature operation each.
fn input_limit(policy: &MultisigPolicy, p2pkh_outputs: usize) -> usize {
    let sigops = plan::MAX_STANDARD_TX_SIGOPS.saturating_sub(p2pkh_outputs);
    (sigops / (plan::PQ_SIGOP_COST * policy.k())).min(plan::MAX_PQ_INPUTS_PER_TX)
}

/// The smallest multisig output relayed at `rate` zat per 1000 bytes (the node's `dust` vectors): it
/// is priced as a 5-of-16 spend, since it does not show its k and n.
pub fn multisig_dust(rate: i64) -> i64 {
    const LARGEST_INPUT: i64 = 8_435;
    3 * (rate * (44 + LARGEST_INPUT) / 1000)
}

/// The smallest output relayed.
fn dust_threshold(script: &[u8]) -> i64 {
    if script::pq_multisig_hash(script).is_none() {
        return plan::dust_threshold(script);
    }
    multisig_dust(params::RELAY_FLOOR_ZAT_PER_KB)
}

/// The post-quantum signature operations the node counts for an input with `script_sig` that
/// spends `script_pubkey` (the `sigops` vectors): [`plan::PQ_SIGOP_COST`] for each single-key
/// opcode; for each multisig opcode that of the most keys, unless the script is the plain output
/// and the scriptSig is pushes that end in a policy, then of its k. In a P2SH coin the redeem
/// script is counted. [`input_limit`] counts a spend of this wallet the same way. A script that
/// cannot be read counts nothing here; the vectors have none. The wallet counts a payment it is
/// shown with it ([`MultisigDraftView::relay_refusals`]).
pub fn input_sigops(script_sig: &[u8], script_pubkey: &[u8]) -> usize {
    let most = plan::PQ_SIGOP_COST * crate::multisig::MAX_KEYS;
    let pushes = script::pushes(script_sig);
    let last = pushes.as_ref().and_then(|p| p.last());
    let count = |s: &[u8], multisig: usize| -> usize {
        (script::ops(s).unwrap_or_default().iter())
            .map(|o| match o.opcode {
                pq::OP_CHECKPQSIG => plan::PQ_SIGOP_COST,
                script::op::OP_CHECKPQMULTISIG => multisig,
                _ => 0,
            })
            .sum()
    };
    let spent = if script::p2sh_hash(script_pubkey).is_some() {
        last.map_or(0, |redeem| count(redeem, most))
    } else {
        let of_policy = || Some(plan::PQ_SIGOP_COST * MultisigPolicy::parse(last?).ok()?.k());
        let known = script::pq_multisig_hash(script_pubkey).and_then(|_| of_policy());
        count(script_pubkey, known.unwrap_or(most))
    };
    count(script_sig, most) + spent
}

/// The output of a recipient, checked: an address the next block may pay, an amount that is not
/// dust and not exactly `TOKEN_VALUE`.
fn recipient(
    wallet: &Wallet,
    next: &NextBlock,
    address: &str,
    value: i64,
) -> Result<TxOut, WalletError> {
    let to = keys::decode_yec_destination(wallet.network, address.trim())?;
    if let YecDestination::Pq(id) = &to {
        let first = wallet.bonsai_first_use_height();
        if id.scheme == pq::SCHEME_BONSAI && first.is_none_or(|h| next.height < h) {
            return Err(keys::KeyError::BonsaiAddress(address.to_string()).into());
        }
    }
    let script_pubkey = to.script();
    check_amount(&script_pubkey, value)?;
    Ok(TxOut {
        value,
        script_pubkey,
    })
}

fn check_amount(script: &[u8], value: i64) -> Result<(), WalletError> {
    if value == TOKEN_VALUE {
        return Err(other(format!(
            "exactly {} YEC cannot be sent: it would look like a YED token",
            format_money(value)
        )));
    }
    let dust = dust_threshold(script);
    if value < dust || value > MAX_MONEY {
        return Err(other(format!(
            "the amount must be at least {} YEC",
            format_money(dust)
        )));
    }
    Ok(())
}

/// The expiry height of a new spend: below the next scheduled upgrade, whose branch id would make
/// the signatures worthless.
fn expiry_height(
    wallet: &Wallet,
    next: &NextBlock,
    delta: Option<u32>,
) -> Result<u32, WalletError> {
    let delta = delta.unwrap_or(DEFAULT_EXPIRY_DELTA);
    if !EXPIRY_DELTA_RANGE.contains(&delta) {
        return Err(MultisigError::ExpiryDelta.into());
    }
    let mut upgrades: Vec<u64> = match wallet.network.upgrades() {
        Some(table) => table.iter().filter_map(|u| u.height).collect(),
        // regtest: what the server said at the last sync
        None => (wallet.chain_upgrades()?.unwrap_or_default().split(','))
            .filter_map(|u| u.split_once('=')?.1.parse().ok())
            .chain(wallet.vault_activation()?)
            .collect(),
    };
    upgrades.retain(|h| *h > next.height);
    let last = upgrades.iter().min().map_or(u64::MAX, |h| h - 1);
    let expiry = (next.height + u64::from(delta)).min(last);
    if expiry < next.height + u64::from(*EXPIRY_DELTA_RANGE.start()) {
        return Err(MultisigError::BranchChanged.into());
    }
    (u32::try_from(expiry).ok())
        .filter(|e| *e < EXPIRY_HEIGHT_LIMIT)
        .ok_or_else(|| other("the chain is too high for this transaction form"))
}

/// Build the spend of `recipients` (address, zat) from the account `policy_hash`. The change goes
/// back to the same address as the last output. Nothing is stored, signed or sent.
pub fn build_spend(
    wallet: &Wallet,
    policy_hash: &[u8; 32],
    recipients: &[(String, i64)],
    options: &SpendOptions,
    next: &NextBlock,
) -> Result<SpendPreview, WalletError> {
    if !next.multisig {
        return Err(MultisigError::NotActive.into());
    }
    let policy = account(wallet, policy_hash)?.policy;
    let expiry = expiry_height(wallet, next, options.expiry_delta)?;
    if let Some(why) = wallet.terms_refused() {
        return Err(other(format!(
            "The server's fee terms were refused, so nothing is sent: {why}"
        )));
    }
    if policy.k() > crate::multisig::MAX_STANDARD_K {
        return Err(MultisigError::KNotRelayable.into());
    }
    if recipients.is_empty() || options.subtract_fee && recipients.len() != 1 {
        return Err(other(if recipients.is_empty() {
            "there is no recipient"
        } else {
            "the fee can be taken out of the amount only with one recipient"
        }));
    }
    let outputs = (recipients.iter())
        .map(|(a, v)| recipient(wallet, next, a, *v))
        .collect::<Result<Vec<TxOut>, _>>()?;
    let send =
        total(outputs.iter().map(|o| o.value)).ok_or_else(|| other("amount out of range"))?;

    let own_script = policy.script();
    let mut coins: Vec<Utxo> = wallet.spendable_utxos()?;
    coins.retain(|u| {
        u.class == UtxoClass::PqMultisig
            && u.script == own_script
            && u.height > 0
            && u.height.saturating_add(options.min_conf.max(1)) <= next.height
    });
    if let Some(named) = &options.inputs {
        let named: HashSet<&OutPoint> = named.iter().collect();
        coins.retain(|u| named.contains(&u.outpoint));
        if coins.len() != named.len() {
            return Err(other("a named coin is not a free coin of this address"));
        }
    }
    coins.sort_by(|a, b| {
        (b.value.cmp(&a.value))
            .then((a.outpoint.txid, a.outpoint.n).cmp(&(b.outpoint.txid, b.outpoint.n)))
    });

    let terms = wallet.pq_terms();
    let (rate, cap) = (terms.fee_rate_zat_per_kb, terms.max_fee_zat);
    let p2pkh = |s: &[u8]| usize::from(script::p2pkh_hash(s).is_some());
    let limit = input_limit(
        &policy,
        outputs.iter().map(|o| p2pkh(&o.script_pubkey)).sum(),
    );
    // The spend of the first `n` coins at `fee`.
    let spend = |n: usize, outputs: Vec<TxOut>| {
        MultisigDraft::new(
            wallet.network,
            &policy,
            &coins[..n],
            outputs,
            expiry,
            next.branch_id,
        )
    };
    let needed = |d: &MultisigDraft| -> Result<i64, WalletError> {
        let (size, conventional) = d.finished_size()?;
        let base = plan::NODE_FEE_ZAT;
        Ok(plan::pq_builder_fee(base, size, conventional, rate, cap))
    };
    let mut fee = options.fee.unwrap_or(plan::NODE_FEE_ZAT);
    if fee < 0 || fee > cap {
        return Err(other(plan::PlanError::FeeAboveCap { fee, cap }.to_string()));
    }
    let available = total(coins.iter().map(|u| u.value)).ok_or_else(|| other("a coin's amount"))?;
    // Each round raises the fee to what the last shape needs; a shape only grows.
    for _ in 0..16 {
        let target = if options.subtract_fee {
            send
        } else {
            send + fee
        };
        let (mut n, mut sum) = (0, 0i64);
        while n < coins.len() && (options.inputs.is_some() || sum < target) {
            sum += coins[n].value;
            n += 1;
        }
        if sum < target {
            return Err(other(
                plan::PlanError::Insufficient {
                    have: available,
                    need: target,
                }
                .to_string(),
            ));
        }
        if n > limit {
            let most: i64 = coins[..limit].iter().map(|u| u.value).sum();
            return Err(MultisigError::TooManyInputs(format!(
                "one payment can spend {limit} coins, here at most {} YEC less the fee; first pay a part of the coins to the same address",
                format_money(most)
            ))
            .into());
        }
        let mut outs = outputs.clone();
        if options.subtract_fee {
            outs[0].value -= fee;
            check_amount(&outs[0].script_pubkey, outs[0].value)?;
        }
        let (mut change, mut paid) = (sum - target, fee);
        // no dust, and nothing that looks like a token
        if change < dust_threshold(&own_script) {
            paid += change;
            change = 0;
        } else if change == TOKEN_VALUE {
            paid += 1;
            change -= 1;
        }
        if change > 0 {
            outs.push(TxOut {
                value: change,
                script_pubkey: own_script.clone(),
            });
        }
        let draft = spend(n, outs)?;
        let need = needed(&draft)?;
        if need > paid {
            if options.fee.is_some() {
                let e = plan::PlanError::FeeBelowNeeded { fee, needed: need };
                return Err(other(e.to_string()));
            }
            fee = need;
            continue;
        }
        if paid > cap {
            return Err(other(
                plan::PlanError::FeeAboveCap { fee: paid, cap }.to_string(),
            ));
        }
        if draft.fee() != paid {
            return Err(other("the built transaction pays another fee"));
        }
        return Ok(SpendPreview {
            fee_guard: guard(wallet, &draft)?,
            draft,
            inputs: coins[..n].to_vec(),
            change,
            fee: paid,
        });
    }
    Err(other(plan::PlanError::Unsettled.to_string()))
}

/// The fee guard of a draft, for its creator and for each co-signer: refused above this app's
/// limit, an acknowledgement asked for when it is unusual.
pub fn guard(wallet: &Wallet, draft: &MultisigDraft) -> Result<terms::FeeGuard, WalletError> {
    let (size, conventional) = draft.finished_size()?;
    wallet.guard_fee(
        terms::FeeKind::Plain,
        draft.fee(),
        size,
        conventional,
        &keys::hex(&draft.id()),
    )
}

// ---------------------------------------------------------------------------------------------
// Drafts

fn put_draft(wallet: &Wallet, draft: &MultisigDraft) -> Result<(), WalletError> {
    wallet.store.upsert_multisig_draft(&MultisigDraftRow {
        id: draft.id(),
        policy_hash: draft.policy.hash(),
        container: draft.bytes.clone(),
        expiry_height: u64::from(draft.tx.expiry_height),
    })?;
    Ok(())
}

/// Keep a new spend, and lock its coins in this wallet until it is spent, dropped or expired.
pub fn keep_spend(wallet: &Wallet, p: &SpendPreview) -> Result<(), WalletError> {
    let reason = format!("{LOCK_PREFIX}{}", keys::hex(&p.draft.id()));
    let expiry = u64::from(p.draft.tx.expiry_height);
    wallet.store.atomically(|| {
        let locks = wallet.store.locks()?;
        for u in &p.inputs {
            if (locks.iter()).any(|l| l.outpoint == u.outpoint && l.reason != reason) {
                return Err(other("a coin of this payment is used by another one"));
            }
            wallet.store.lock(&u.outpoint, &reason, expiry)?;
        }
        put_draft(wallet, &p.draft)
    })
}

/// Keep a draft from a co-signer, with the signatures this wallet already has for it.
pub fn keep_draft(wallet: &Wallet, draft: &MultisigDraft) -> Result<MultisigDraft, WalletError> {
    account(wallet, &draft.policy.hash())?;
    wallet.store.atomically(|| {
        let mut all = vec![draft.clone()];
        all.extend(drafts(wallet)?.into_iter().filter(|d| d.id() == draft.id()));
        let merged = MultisigDraft::combine_all(&all)?;
        put_draft(wallet, &merged)?;
        Ok(merged)
    })
}

/// The drafts of this wallet.
pub fn drafts(wallet: &Wallet) -> Result<Vec<MultisigDraft>, WalletError> {
    (wallet.store.multisig_drafts()?.iter())
        .map(|d| Ok(MultisigDraft::parse(wallet.network, &d.container)?))
        .collect()
}

/// Forget a draft and free the coins it locked. Whoever has enough signatures can still send it.
pub fn drop_draft(wallet: &Wallet, id: &[u8; 32]) -> Result<(), WalletError> {
    let reason = format!("{LOCK_PREFIX}{}", keys::hex(id));
    wallet.store.atomically(|| {
        for l in wallet.store.locks()? {
            if l.reason == reason {
                wallet.store.unlock(&l.outpoint)?;
            }
        }
        wallet.store.delete_multisig_draft(id)?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------------------------
// Sign and send

/// Sign `draft` with this wallet's own keys. The caller has shown it ([`MultisigDraft::view`]).
/// Every transaction that made a coin is fetched and compared first; there is no way around it. An
/// unusual fee needs its acknowledgement ([`guard`]). The keys are looked for among the watched
/// ones ([`watched_cosigner_keys`]). Returns how many keys signed.
pub async fn sign(
    wallet: &Wallet,
    client: &CompactClient,
    draft: &mut MultisigDraft,
    next: &NextBlock,
    accept_unusual_fee: Option<&str>,
) -> Result<usize, WalletError> {
    if draft.network != wallet.network {
        return Err(MultisigError::ContainerNetwork.into());
    }
    if !next.multisig {
        return Err(MultisigError::NotActive.into());
    }
    draft.check_next(next)?;
    let checked = draft.check_amounts(client).await?;
    sign_checked(wallet, draft, &checked, next, accept_unusual_fee)
}

/// [`sign`] for a caller that has compared the coins itself, to show the payment with checked
/// amounts first: `checked` is the proof of that comparison for this very payment
/// ([`MultisigDraft::check_amounts`]); the proof of another one is refused.
pub fn sign_checked(
    wallet: &Wallet,
    draft: &mut MultisigDraft,
    checked: &CheckedAmounts,
    next: &NextBlock,
    accept_unusual_fee: Option<&str>,
) -> Result<usize, WalletError> {
    if draft.network != wallet.network {
        return Err(MultisigError::ContainerNetwork.into());
    }
    if !next.multisig {
        return Err(MultisigError::NotActive.into());
    }
    draft.check_next(next)?;
    draft.check_proof(checked)?;
    // also the keys watched past the ones handed out: a wallet restored from its phrase signs
    // before the account file is imported
    let search = next_cosigner(wallet)?.saturating_add(COSIGNER_LOOKAHEAD);
    let own = own_keys(wallet, &draft.policy, search)?;
    if own.is_empty() {
        return Err(other(format!(
            "{} among its first {search} co-signer keys; after a restore from the phrase, import the account file first",
            MultisigError::NoKey
        )));
    }
    terms::require_ack(&guard(wallet, draft)?, accept_unusual_fee)?;
    let keys: Vec<PqKey> = own.into_iter().map(|k| wallet.cosigner_key(k)).collect();
    Ok(draft.sign_with(&keys, checked, next)?)
}

/// Finish `draft` and send it: the amounts are checked again, then it is finished, then both gate layers
/// ([`gate::Path::PqMultisigSpend`]), then the record and `SendTransaction` as in
/// `pq_send::broadcast`. Returns the txid.
pub async fn send(
    wallet: &Wallet,
    client: &mut CompactClient,
    validator: &mut Validator,
    draft: &MultisigDraft,
    next: &NextBlock,
    ack: Option<&str>,
) -> Result<(String, Option<Validation>), WalletError> {
    if draft.network != wallet.network {
        return Err(MultisigError::ContainerNetwork.into());
    }
    if !next.multisig {
        return Err(MultisigError::NotActive.into());
    }
    // the order of specification 4.3: a coin that differs is named before missing signatures
    draft.check_next(next)?;
    let checked = draft.check_amounts(client).await?;
    send_checked(wallet, client, validator, draft, &checked, next, ack).await
}

/// [`send`] for a caller that has compared the coins itself, to show the payment first: `checked`
/// is the proof of that comparison for this very payment; the proof of another one is refused.
pub async fn send_checked(
    wallet: &Wallet,
    client: &mut CompactClient,
    validator: &mut Validator,
    draft: &MultisigDraft,
    checked: &CheckedAmounts,
    next: &NextBlock,
    accept_unusual_fee: Option<&str>,
) -> Result<(String, Option<Validation>), WalletError> {
    if draft.network != wallet.network {
        return Err(MultisigError::ContainerNetwork.into());
    }
    if !next.multisig {
        return Err(MultisigError::NotActive.into());
    }
    draft.check_next(next)?;
    draft.check_proof(checked)?;
    let raw = draft.finalize(next)?;
    terms::require_ack(&guard(wallet, draft)?, accept_unusual_fee)?;
    let path = gate::Path::PqMultisigSpend(draft.policy.hash());
    let tx = gate::check_local(
        validator,
        path,
        &raw,
        |op| wallet.store.utxo_class(op).ok().flatten(),
        |op| {
            let coin = wallet.store.utxo_txout(op).ok().flatten();
            coin.map(|o| o.script_pubkey)
        },
    )?;
    let txid = tx.txid()?;
    let spent: HashSet<OutPoint> = tx.vin.iter().map(|i| i.prevout).collect();
    let mut inputs = wallet.store.utxos()?;
    inputs.retain(|u| spent.contains(&u.outpoint));
    let own = wallet.own_hashes()?;
    let received = (tx.vout.iter())
        .filter(|o| script::p2pkh_hash(&o.script_pubkey).is_some_and(|h| own.contains(&h)))
        .fold(0i64, |a, o| a.saturating_add(o.value));
    let persist = || -> Result<(), WalletError> {
        wallet.store.upsert_history(&HistoryRow {
            txid,
            height: 0,
            yec_delta: received,
            has_payload: false,
            pending: true,
            shielded: false,
            yed_delta: 0,
            kind: String::new(),
            verdict: String::new(),
            label: "sent from a shared address".into(),
            labelled: false,
        })?;
        Ok(())
    };
    let name = txid_hex(&txid);
    let sent = mint::send_recorded(
        wallet,
        &txid,
        &raw,
        draft.tx.expiry_height,
        &inputs,
        persist,
        || Ok(()),
        mint::plain_send(client, validator, &raw, &txid),
    )
    .await;
    // a failure leaves what [`mint::send_recorded`] says, and the draft
    let validation = sent?;
    wallet.store.delete_multisig_draft(&draft.id())?;
    Ok((name, validation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use serde_json::Value;

    thread_local! {
        /// How often this thread hashed a signer's key ([`signer_key_hash`]).
        pub(super) static KEY_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/pq_multisig_static.json")).unwrap()
    }

    fn b(v: &Value) -> Vec<u8> {
        keys::unhex(v.as_str().unwrap()).unwrap()
    }

    fn rows<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
        v[key].as_array().unwrap()
    }

    fn network(v: &Value) -> Network {
        Network::from_name(v["network"].as_str().unwrap()).unwrap()
    }

    fn code<T>(r: &Result<T, MultisigError>) -> String {
        r.as_ref().err().map(|e| e.code()).unwrap_or_default()
    }

    /// The block a container could be in.
    fn next_of(d: &MultisigDraft) -> NextBlock {
        NextBlock {
            height: 1,
            branch_id: d.branch_id,
            multisig: true,
        }
    }

    /// The container called `name`, read.
    fn container(v: &Value, name: &str) -> MultisigDraft {
        let r = rows(v, "containers").iter().find(|r| r["name"] == name);
        let r = r.unwrap_or_else(|| panic!("{name}"));
        MultisigDraft::from_text(network(r), r["container"].as_str().unwrap()).unwrap()
    }

    /// The 16 test keys by address.
    fn test_keys(v: &Value, network: &str) -> HashMap<String, Vec<u8>> {
        (rows(v, "keys").iter())
            .map(|k| {
                let address = k["addresses"][network].as_str().unwrap();
                (address.to_string(), b(&k["seed"]))
            })
            .collect()
    }

    fn signers(d: &MultisigDraft) -> Vec<(String, bool)> {
        let view = d.view();
        let mut all: Vec<(usize, bool)> = view.signers.iter().map(|s| (*s, true)).collect();
        all.extend(view.invalid_signers.iter().map(|s| (*s, false)));
        all.sort_unstable();
        (all.into_iter())
            .map(|(i, ok)| (d.policy.key_address(d.network, i), ok))
            .collect()
    }

    fn signers_of(v: &Value) -> Vec<(String, bool)> {
        (rows(v, "signers").iter())
            .map(|s| {
                let address = s["address"].as_str().unwrap().to_string();
                (address, s["valid"].as_bool().unwrap())
            })
            .collect()
    }

    /// Every container of the static file: the error, and all that is read from it.
    #[test]
    fn containers() {
        let v = vectors();
        let c = &v["constants"];
        assert_eq!(c["mincontainer"], MIN_CONTAINER);
        assert_eq!(c["maxcontainer"], MAX_CONTAINER);
        assert_eq!(c["maxcontainertext"], MAX_CONTAINER_TEXT);
        let (mut read, mut replayed) = (0, 0);
        for r in rows(&v, "containers") {
            let name = &r["name"];
            let text = r["container"].as_str().unwrap();
            let d = MultisigDraft::from_text(network(r), text);
            assert_eq!(code(&d), r["error"], "{name}");
            replayed += 1;
            let Ok(d) = d else { continue };
            read += 1;
            assert_eq!(d.to_text(), text, "{name}");
            let (view, want) = (d.view(), &r["decode"]);
            assert_eq!(format!("{:08x}", view.branch_id), want["branchid"]);
            assert_eq!(view.policy.address(d.network), want["address"], "{name}");
            assert_eq!(view.policy.k(), want["k"], "{name}");
            assert_eq!(view.policy.n(), want["n"], "{name}");
            assert_eq!(view.fee, want["fee"], "{name}");
            assert_eq!(view.expiry_height, want["expiryheight"], "{name}");
            assert_eq!(view.inputs.len(), rows(want, "inputs").len(), "{name}");
            for ((op, amount), w) in view.inputs.iter().zip(rows(want, "inputs")) {
                assert_eq!(txid_hex(&op.txid), w["txid"], "{name}");
                assert_eq!((op.n, *amount), (json(&w["vout"]), json(&w["amount"])));
            }
            assert_eq!(view.outputs.len(), rows(want, "outputs").len(), "{name}");
            for (o, w) in view.outputs.iter().zip(rows(want, "outputs")) {
                assert_eq!(o.script_pubkey, b(&w["script"]), "{name}");
                assert_eq!(o.value, w["amount"], "{name}");
            }
            assert_eq!(signers(&d), signers_of(want), "{name}");
            assert_eq!(view.signers.len(), want["have"], "{name}");
            assert_eq!(view.complete(), want["complete"], "{name}");
            let one = MultisigDraft::combine_all(std::slice::from_ref(&d));
            assert_eq!(code(&one), r["combine_error"], "{name}");
            let raw = d.finalize(&next_of(&d));
            assert_eq!(code(&raw), r["finalize_error"], "{name}");
            if let Ok(raw) = raw {
                assert_eq!(keys::hex(&raw), r["hex"], "{name}");
                let (tx, txid) = Transaction::parse(&raw).unwrap();
                assert_eq!(txid_hex(&txid), r["txid"], "{name}");
                assert_eq!(d.finished_size().unwrap().0, raw.len(), "{name}");
                assert!(tx.vin.iter().all(|i| !i.script_sig.is_empty()));
            }
        }
        assert_eq!((read, replayed), (29, 103));
    }

    fn json<T: serde::de::DeserializeOwned>(v: &Value) -> T {
        serde_json::from_value(v.clone()).unwrap()
    }

    /// The recipes of the containers that are too long for the file: sums that wrap in 64 bits, and
    /// the size bound.
    #[test]
    fn large_containers() {
        let v = vectors();
        let mut replayed = 0;
        for r in rows(&v, "large_containers") {
            let name = &r["name"];
            let (inputs, outputs) = (&r["inputs"], &r["outputs"]);
            let mut tx = Transaction::new_v4();
            tx.expiry_height = json(&r["expiryheight"]);
            let txid: [u8; 32] = b(&inputs["hash"]).try_into().unwrap();
            tx.vin = (0..json(&inputs["count"]))
                .map(|n| TxIn::new(OutPoint { txid, n }))
                .collect();
            let out = TxOut {
                value: json(&outputs["amount"]),
                script_pubkey: b(&outputs["script"]),
            };
            tx.vout = vec![out; json(&outputs["count"])];
            let branch = u32::from_str_radix(r["branchid"].as_str().unwrap(), 16).unwrap();
            let mut c = [&MAGIC[..], &[VERSION, network_byte(network(r))]].concat();
            c.extend(branch.to_le_bytes());
            for part in [tx.serialize().unwrap(), b(&r["policy"])] {
                write_compact_size(&mut c, part.len() as u64);
                c.extend(part);
            }
            let amount: i64 = json(&inputs["amount"]);
            c.extend(vec![amount.to_le_bytes(); tx.vin.len()].concat());
            let c = seal(c, &[]);
            assert_eq!(c.len(), r["size"], "{name}");
            assert_eq!(keys::hex(&sha2::Sha256::digest(&c)), r["sha256"], "{name}");
            let d = MultisigDraft::parse(network(r), &c);
            assert_eq!(code(&d), r["error"], "{name}");
            let text = base64_encode(&c);
            assert_eq!(MultisigDraft::from_text(network(r), &text), d, "{name}");
            replayed += 1;
        }
        assert_eq!(replayed, 4);
        // too long as text: refused before it is decoded, whatever it holds
        let long = "!".repeat(MAX_CONTAINER_TEXT + 1);
        assert_eq!(
            MultisigDraft::from_text(Network::Regtest, &long),
            Err(malformed("it is too large"))
        );
    }

    #[test]
    fn combines() {
        let v = vectors();
        let mut replayed = 0;
        for r in rows(&v, "combines") {
            let name = &r["name"];
            let mut drafts: Vec<MultisigDraft> = (rows(r, "containers").iter())
                .map(|c| MultisigDraft::from_text(network(r), c.as_str().unwrap()).unwrap())
                .collect();
            let got = MultisigDraft::combine_all(&drafts);
            assert_eq!(code(&got), r["error"], "{name}");
            if let Some(signer) = r.get("signer") {
                let want = MultisigError::SignatureInvalid(signer.as_str().unwrap().into());
                assert_eq!(got, Err(want), "{name}");
            }
            if let Ok(d) = &got {
                assert_eq!(d.to_text(), r["result"], "{name}");
            }
            drafts.reverse();
            let back = MultisigDraft::combine_all(&drafts);
            assert_eq!(code(&back), r["error"], "{name}");
            if got.is_ok() {
                assert_eq!(back, got, "{name}");
            }
            replayed += 1;
        }
        assert_eq!(replayed, 24);
    }

    /// `pqmultisig_sign`: who signs, whose record is replaced, and that the others stay.
    #[test]
    fn signs() {
        let v = vectors();
        let mut replayed = 0;
        for r in rows(&v, "signs") {
            let name = &r["name"];
            let known = test_keys(&v, r["network"].as_str().unwrap());
            let wallet: Vec<PqKey> = (rows(r, "wallet").iter())
                .map(|a| PqKey::from_seed(2, &known[a.as_str().unwrap()]).unwrap())
                .collect();
            let before = MultisigDraft::from_text(network(r), r["container"].as_str().unwrap());
            let before = before.unwrap();
            let mut d = before.clone();
            let checked = CheckedAmounts(d.id());
            let added = d.sign_with(&wallet, &checked, &next_of(&d));
            assert_eq!(code(&added), r["error"], "{name}");
            replayed += 1;
            let Ok(added) = added else {
                assert_eq!(d, before, "{name}");
                continue;
            };
            assert_eq!(added, r["added"], "{name}");
            assert_eq!(d.view().signers.len(), r["have"], "{name}");
            assert_eq!(signers(&d), signers_of(r), "{name}");
            assert_eq!(d == before, added == 0, "{name}");
            assert_eq!(d.id(), before.id(), "{name}");
            let valid = before.view().signers;
            for s in &before.signers {
                let own = wallet.iter().any(|k| k.public_key() == s.key);
                if !own || valid.contains(&usize::from(s.index)) {
                    assert!(d.signers.contains(s), "{name}: a record changed");
                }
            }
        }
        assert_eq!(replayed, 9);
    }

    /// The order of the refusals of `sign` and `finalize`, and that a proof for one payment is worth
    /// nothing for another.
    #[test]
    fn sign_refuses() {
        let v = vectors();
        let mut d = container(&v, "2-of-3, no signer");
        let key = || {
            let address = d.policy.key_address(d.network, 0);
            PqKey::from_seed(2, &test_keys(&v, "regtest")[&address]).unwrap()
        };
        let keys = [key()];
        let good = next_of(&d);
        let checked = CheckedAmounts(d.id());
        let expired = NextBlock {
            height: 501,
            ..good
        };
        let other_branch = NextBlock {
            branch_id: params::VAULT_BRANCH_ID,
            ..expired
        };
        let not_yet = NextBlock {
            multisig: false,
            ..other_branch
        };
        let mut sign = |c: &CheckedAmounts, n: &NextBlock| code(&d.sign_with(&keys, c, n));
        let elsewhere = CheckedAmounts([0; 32]);
        assert_eq!(sign(&elsewhere, &not_yet), "pqmultisig-not-active");
        assert_eq!(sign(&elsewhere, &other_branch), "pqmultisig-branch-changed");
        assert_eq!(sign(&elsewhere, &expired), "pqmultisig-expired");
        assert_eq!(sign(&elsewhere, &good), "pqmultisig-amounts-unknown");
        // the last block that can hold it
        let last = NextBlock {
            height: 500,
            ..good
        };
        assert_eq!(sign(&checked, &last), "");
        let done = container(&v, "2-of-3, signers 1 and 2");
        for (next, want) in [
            (other_branch, "pqmultisig-branch-changed"),
            (expired, "pqmultisig-expired"),
            (last, ""),
        ] {
            assert_eq!(code(&done.finalize(&next)), want);
        }
        let never = container(&v, "never expires");
        let late = NextBlock {
            height: 499_999_999,
            ..next_of(&never)
        };
        assert_eq!(code(&never.finalize(&late)), "pqmultisig-incomplete");
    }

    /// The coins are compared with the transactions that made them: every way they can differ.
    #[test]
    fn amounts_are_checked() {
        let policy = MultisigPolicy::new(2, &[[1; 32], [2; 32], [3; 32]]).unwrap();
        let parent = |outputs: &[(i64, Vec<u8>)]| {
            let mut t = Transaction::new_v4();
            t.vin.push(TxIn::new(OutPoint {
                txid: [9; 32],
                n: 0,
            }));
            t.vout = (outputs.iter())
                .map(|(value, s)| TxOut {
                    value: *value,
                    script_pubkey: s.clone(),
                })
                .collect();
            (t.txid().unwrap(), t.serialize().unwrap())
        };
        let own = policy.script();
        let foreign = script::pq_multisig_script(&[7; 32]);
        let (txid, raw) = parent(&[(5_000_000, own.clone()), (6_000_000, own.clone())]);
        let (bad_id, bad_raw) = parent(&[(5_000_000, foreign)]);
        let draft = |coins: &[([u8; 32], u32, i64)]| {
            let inputs: Vec<Utxo> = (coins.iter())
                .map(|(txid, n, value)| Utxo {
                    outpoint: OutPoint { txid: *txid, n: *n },
                    address: String::new(),
                    script: own.clone(),
                    value: *value,
                    height: 1,
                    class: UtxoClass::PqMultisig,
                    cents: 0,
                })
                .collect();
            let out = TxOut {
                value: 1_000_000,
                script_pubkey: script::p2pkh_script(&[5; 20]),
            };
            let branch = params::PQREADY_BRANCH_ID;
            MultisigDraft::new(Network::Regtest, &policy, &inputs, vec![out], 9, branch).unwrap()
        };
        let known = HashMap::from([(txid, raw.clone()), (bad_id, bad_raw.clone())]);
        let good = draft(&[(txid, 0, 5_000_000), (txid, 1, 6_000_000)]);
        assert_eq!(
            good.check_amounts_with(&known),
            Ok(CheckedAmounts(good.id()))
        );
        let refused = |d: &MultisigDraft, known: &HashMap<_, _>| code(&d.check_amounts_with(known));
        let (mismatch, unknown) = ("pqmultisig-amount-mismatch", "pqmultisig-amounts-unknown");
        for bad in [
            draft(&[(txid, 0, 5_000_001)]),
            draft(&[(txid, 0, 5_000_000), (txid, 1, 6_000_001)]),
            draft(&[(txid, 0, 6_000_000), (txid, 1, 5_000_000)]),
            draft(&[(txid, 2, 5_000_000)]),
            draft(&[(txid, u32::MAX, 5_000_000)]),
            draft(&[(bad_id, 0, 5_000_000)]),
            draft(&[([8; 32], 0, 5_000_000), (txid, 0, 4_999_999)]),
        ] {
            assert_eq!(refused(&bad, &known), mismatch);
        }
        assert_eq!(refused(&good, &HashMap::new()), unknown);
        for wrong in [bad_raw, Vec::new(), raw[1..].to_vec()] {
            assert_eq!(refused(&good, &HashMap::from([(txid, wrong)])), unknown);
        }
        let one_missing = draft(&[(txid, 0, 5_000_000), ([8; 32], 0, 5_000_000)]);
        assert_eq!(refused(&one_missing, &known), unknown);
        // more inputs than a wallet makes: refused before a coin is compared, whatever is known
        let coins = |n: u32| -> Vec<([u8; 32], u32, i64)> {
            (0..n).map(|i| (txid, i, 5_000_000)).collect()
        };
        let limit = input_limit(&policy, 0) as u32;
        assert_eq!(limit, 100);
        let too_many = "pqmultisig-too-many-inputs";
        assert_eq!(refused(&draft(&coins(limit + 1)), &known), too_many);
        assert_eq!(
            refused(&draft(&coins(limit + 1)), &HashMap::new()),
            too_many
        );
        assert_eq!(refused(&draft(&coins(limit)), &known), mismatch);
    }

    /// A coin made by a coinbase transaction is refused from that transaction alone, after a coin
    /// that differs. A reward beside the spent coins, and a null txid that is no coinbase, are not.
    #[test]
    fn a_mining_reward_is_refused() {
        let policy = MultisigPolicy::new(2, &[[1; 32], [2; 32], [3; 32]]).unwrap();
        let own = policy.script();
        let parent = |txid: [u8; 32], n: u32| {
            let mut t = Transaction::new_v4();
            t.vin.push(TxIn::new(OutPoint { txid, n }));
            for value in [5_000_000, 6_000_000] {
                t.vout.push(TxOut {
                    value,
                    script_pubkey: own.clone(),
                });
            }
            (t.txid().unwrap(), t.serialize().unwrap())
        };
        let (reward, reward_raw) = parent([0; 32], u32::MAX);
        let (plain, plain_raw) = parent([0; 32], 0);
        let known = HashMap::from([(reward, reward_raw), (plain, plain_raw)]);
        let draft = |coins: &[([u8; 32], u32, i64)]| {
            let inputs: Vec<Utxo> = (coins.iter())
                .map(|(txid, n, value)| Utxo {
                    outpoint: OutPoint { txid: *txid, n: *n },
                    address: String::new(),
                    script: own.clone(),
                    value: *value,
                    height: 1,
                    class: UtxoClass::PqMultisig,
                    cents: 0,
                })
                .collect();
            let out = TxOut {
                value: 1_000_000,
                script_pubkey: script::p2pkh_script(&[5; 20]),
            };
            let branch = params::PQREADY_BRANCH_ID;
            MultisigDraft::new(Network::Regtest, &policy, &inputs, vec![out], 9, branch).unwrap()
        };
        let good = draft(&[(plain, 0, 5_000_000), (plain, 1, 6_000_000)]);
        assert_eq!(
            good.check_amounts_with(&known),
            Ok(CheckedAmounts(good.id()))
        );
        let second = OutPoint { txid: reward, n: 1 };
        for coins in [
            vec![(reward, 1, 6_000_000)],
            vec![(plain, 0, 5_000_000), (reward, 1, 6_000_000)],
        ] {
            let e = draft(&coins).check_amounts_with(&known).unwrap_err();
            assert_eq!(e, MultisigError::MiningReward(second.display()));
            assert_eq!(e.code(), "pqmultisig-mining-reward");
        }
        let differs = draft(&[(reward, 1, 6_000_001)]);
        assert_eq!(
            code(&differs.check_amounts_with(&known)),
            "pqmultisig-amount-mismatch"
        );
    }

    /// Specification 3.9: the limit of 16 records, and their size, hold before any key is hashed.
    #[test]
    fn the_record_limit_comes_before_any_hash() {
        let d = container(&vectors(), "2-of-3, signers 1 and 2");
        let hashes = |c: &[u8]| {
            KEY_HASHES.with(|n| n.set(0));
            let r = MultisigDraft::parse(d.network, c);
            (KEY_HASHES.with(|n| n.get()), r.err())
        };
        // the counter counts: a key is hashed for each record that is read
        assert_eq!(hashes(&d.bytes), (2, None));
        let unsigned = d.bytes[..d.unsigned_len].to_vec();
        let sealed = |m: u8, records: &[&SignerRecord]| {
            let mut b = unsigned.clone();
            b.push(m);
            for r in records {
                b.extend(r.to_bytes());
            }
            let sum = sha2::Sha256::digest(&b);
            b.extend_from_slice(&sum);
            b
        };
        let refused = (0, Some(malformed("its signers")));
        // 17 records, each one a record that would be read
        assert_eq!(hashes(&sealed(17, &[&d.signers[0]; 17])), refused);
        assert_eq!(hashes(&sealed(255, &[&d.signers[0]; 255])), refused);
        // a count that is not the number of records
        assert_eq!(hashes(&sealed(3, &[&d.signers[0], &d.signers[1]])), refused);
        assert_eq!(hashes(&sealed(1, &[&d.signers[0], &d.signers[1]])), refused);
        // 16 records are read up to the first that is out of place: one hash
        let (n, e) = hashes(&sealed(16, &[&d.signers[0]; 16]));
        assert_eq!((n, e), (1, Some(malformed("its signers"))));
    }

    /// What a co-signer is shown: unchecked amounts are called so, and a payment this wallet will
    /// not send is called so before it is signed.
    #[test]
    fn a_draft_is_shown() {
        let v = vectors();
        let view = container(&v, "2-of-3, every kind of output").view();
        let lines = view.lines(Network::Regtest, false);
        let marked = |lines: &[String], start: &str| {
            let of: Vec<&String> = lines.iter().filter(|l| l.starts_with(start)).collect();
            assert!(!of.is_empty(), "{start}");
            of.iter().filter(|l| l.contains("unchecked")).count() == of.len()
        };
        assert!(marked(&lines, "coin") && marked(&lines, "fee"));
        assert!(lines.iter().any(|l| l.starts_with("unchecked")));
        assert!(!marked(&lines, "pays") && !marked(&lines, "from"));
        let checked = view.lines(Network::Regtest, true);
        assert!(
            checked.iter().all(|l| !l.contains("unchecked")),
            "{checked:?}"
        );
        assert_eq!(checked.len() + 1, lines.len());
        // every input and every output has its line, with its amount
        let count = |start: &str| checked.iter().filter(|l| l.starts_with(start)).count();
        assert_eq!(count("coin"), view.inputs.len());
        assert_eq!(count("pays") + count("change"), view.outputs.len());
        for o in &view.outputs {
            let amount = format!(" {} YEC to ", format_money(o.value));
            assert!(checked.iter().any(|l| l.contains(&amount)), "{amount}");
        }
        // each output's line names its own address, and no two are the same
        let paying: Vec<&String> = (checked.iter())
            .filter(|l| l.starts_with("pays") || l.starts_with("change"))
            .collect();
        let mut addresses = HashSet::new();
        for (line, o) in paying.iter().zip(&view.outputs) {
            let a = output_address(Network::Regtest, &o.script_pubkey);
            assert!(line.ends_with(&format!(" YEC to {a}")), "{line}");
            assert_eq!(line.starts_with("change"), view.is_change(o), "{line}");
            addresses.insert(a);
        }
        assert_eq!(addresses.len(), view.outputs.len());
        assert!(addresses.len() > 1);
        assert_eq!(view.send_refusal(), None);
        let notes: Vec<&String> = checked.iter().filter(|l| l.starts_with("note")).collect();
        assert_eq!(notes.len(), view.relay_refusals.len());

        // an output of exactly TOKEN_VALUE: read and signed as the node does, but said
        let policy = MultisigPolicy::new(2, &[[1; 32], [2; 32], [3; 32]]).unwrap();
        let coin = Utxo {
            outpoint: OutPoint {
                txid: [7; 32],
                n: 0,
            },
            address: String::new(),
            script: policy.script(),
            value: 5_000_000,
            height: 1,
            class: UtxoClass::PqMultisig,
            cents: 0,
        };
        let out = |value| TxOut {
            value,
            script_pubkey: script::p2pkh_script(&[5; 20]),
        };
        let branch = params::PQREADY_BRANCH_ID;
        let draft = |outs: Vec<TxOut>| {
            let coins = std::slice::from_ref(&coin);
            MultisigDraft::new(Network::Regtest, &policy, coins, outs, 9, branch).unwrap()
        };
        let token = draft(vec![out(1_000_000), out(TOKEN_VALUE)]).view();
        let why = token.send_refusal().unwrap();
        assert!(why.starts_with("output 2 is exactly 0.0001"), "{why}");
        let lines = token.lines(Network::Regtest, true);
        assert_eq!(lines.last(), Some(&format!("note      {why}")));
        for near in [TOKEN_VALUE - 1, TOKEN_VALUE + 1] {
            assert_eq!(draft(vec![out(near)]).view().send_refusal(), None);
        }
    }

    /// What a node would not relay is said to a co-signer: a fee below the floor, dust, too many
    /// signature operations, an expiry in the next blocks. What the builder makes has no note.
    #[test]
    fn what_a_node_would_not_relay_is_said() {
        let policy = MultisigPolicy::new(2, &[[1; 32], [2; 32], [3; 32]]).unwrap();
        let coin = |n: u32| Utxo {
            outpoint: OutPoint { txid: [7; 32], n },
            address: String::new(),
            script: policy.script(),
            value: 5_000_000,
            height: 1,
            class: UtxoClass::PqMultisig,
            cents: 0,
        };
        let out = |value| TxOut {
            value,
            script_pubkey: script::p2pkh_script(&[5; 20]),
        };
        let draft = |coins: u32, outs: Vec<TxOut>| {
            let coins: Vec<Utxo> = (0..coins).map(coin).collect();
            let branch = params::PQREADY_BRANCH_ID;
            MultisigDraft::new(Network::Regtest, &policy, &coins, outs, 9, branch).unwrap()
        };
        let said = |d: &MultisigDraft| {
            let v = d.view();
            let lines = v.lines(Network::Regtest, true);
            let notes = lines.iter().filter(|l| l.starts_with("note      "));
            assert_eq!(notes.count(), v.relay_refusals.len());
            v.relay_refusals
        };
        let (size, _) = draft(1, vec![out(1)]).finished_size().unwrap();
        let floor = params::RELAY_FLOOR_ZAT_PER_KB * size as i64 / 1000;
        assert!(floor > 100, "{floor}");
        assert_eq!(said(&draft(1, vec![out(5_000_000 - floor)])), [""; 0]);
        // the fee: none, and one zat below the floor
        for fee in [0, floor - 1] {
            let why = said(&draft(1, vec![out(5_000_000 - fee)]));
            assert_eq!(why.len(), 1, "{why:?}");
            assert!(why[0].starts_with(&format!("the fee of {fee} zat is below")));
        }
        // dust: 54 zat is the least a P2PKH output may have; the shared address's own is higher
        let dust = plan::dust_threshold(&out(0).script_pubkey);
        assert_eq!(dust, 54);
        assert_eq!(said(&draft(1, vec![out(1_000_000), out(dust)])), [""; 0]);
        for small in [1, dust - 1] {
            let why = said(&draft(1, vec![out(1_000_000), out(small)]));
            assert_eq!(why.len(), 1, "{why:?}");
            assert!(why[0].starts_with(&format!("output 2 of {small} zat is below")));
        }
        let change = |value| TxOut {
            value,
            script_pubkey: policy.script(),
        };
        let own_dust = dust_threshold(&policy.script());
        assert_eq!(said(&draft(1, vec![change(own_dust)])), [""; 0]);
        let why = said(&draft(1, vec![change(own_dust - 1)]));
        assert!(why[0].starts_with("output 1 of "), "{why:?}");
        // signature operations: 100 coins of a 2-of-3 are 4,000, a P2PKH output is one more
        assert_eq!(said(&draft(100, vec![change(1_000_000)])), [""; 0]);
        assert_eq!(said(&draft(99, vec![out(1_000_000)])), [""; 0]);
        let why = said(&draft(100, vec![out(1_000_000)]));
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].starts_with("it has 4001 signature operations"));
        // the expiry, here block 9: a node wants 3 blocks
        let view = draft(1, vec![out(1_000_000)]).view();
        assert_eq!(view.expiring_soon(6), None);
        for next in [7, 9, 10] {
            let why = view.expiring_soon(next).unwrap();
            assert!(why.starts_with("it expires at block 9"), "{why}");
        }
        let mut never = view.clone();
        never.expiry_height = 0;
        assert_eq!(never.expiring_soon(7), None);
    }

    /// The digests are those of `Transaction::sighash`.
    #[test]
    fn digests_match_the_transaction() {
        let v = vectors();
        for r in rows(&v, "containers").iter().filter(|r| r["error"] == "") {
            let text = r["container"].as_str().unwrap();
            let d = MultisigDraft::from_text(network(r), text).unwrap();
            let script = d.policy.script();
            for (n, digest) in d.digests().iter().enumerate() {
                let want = d.tx.sighash(n, &script, d.amounts[n], 1, d.branch_id);
                assert_eq!(want.as_ref(), Ok(digest), "{} input {n}", r["name"]);
            }
        }
    }

    /// `pq_multisig_spends.json` is the node's `src/test/data/` file; `scripts/check-node-vectors.sh`
    /// does not compare it. Every row is replayed. A spend of the plain multisig output under the
    /// post-quantum rules gets the node's verdict, or a stricter one where relay refuses an extra
    /// push. A script that is not that output is no coin of a shared address here, and the checker
    /// refuses it. With a rule off the node refuses, and the wallet does not sign.
    #[test]
    fn node_spends() {
        let text = include_str!("../../tests/vectors/pq_multisig_spends.json");
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["format"], "ycash-pq-multisig-spends-1");
        let unsigned = container(&vectors(), "2-of-3, no signer");
        let (mut good, mut bad, mut replayed) = (0, 0, 0);
        let (mut other_script, mut rules_off) = (Vec::new(), Vec::new());
        for r in rows(&v, "spends") {
            replayed += 1;
            let name = r["name"].as_str().unwrap();
            let result = r["result"].as_str().unwrap();
            let spk = b(&r["scriptPubKey"]);
            let flag = |f: &str| rows(r, "flags").iter().any(|x| x == f);
            let (mut tx, _) = Transaction::parse(&b(&r["tx"])).unwrap();
            let n: usize = json(&r["nIn"]);
            tx.vin[n].script_sig = b(&r["scriptSig"]);
            let branch = u32::from_str_radix(r["branchId"].as_str().unwrap(), 16).unwrap();
            let got = verify_input(&tx, n, &spk, json(&r["amount"]), branch);
            if script::pq_multisig_hash(&spk).is_none() {
                let class = crate::coins::classify_pq_multisig(&spk, |_| true);
                assert_eq!(class, None, "{name}");
                assert_eq!(got, Err("PQ_SCHEME"), "{name}");
                other_script.push((name, result));
                continue;
            }
            let next = NextBlock {
                multisig: flag("PQ") && flag("PQ_FALCON"),
                ..next_of(&unsigned)
            };
            if !next.multisig {
                assert_ne!(result, "OK", "{name}");
                let mut d = unsigned.clone();
                let signed = d.sign_with(&[], &CheckedAmounts(d.id()), &next);
                assert_eq!(code(&signed), "pqmultisig-not-active", "{name}");
                rules_off.push((name, result));
                continue;
            }
            let want = match name {
                "extra push below, block" => Err("CLEANSTACK"),
                "0xc2 in scriptSig, then 0xc3" => Err("SIG_PUSHONLY"),
                _ if result == "OK" => Ok(()),
                _ => Err(result),
            };
            assert_eq!(got, want, "{name}");
            if got.is_ok() {
                good += 1;
            } else {
                bad += 1;
            }
        }
        // no row is left out: the count is the file's, and each row without a verdict is named
        assert_eq!((replayed, good, bad), (104, 11, 65));
        assert_eq!(
            other_script,
            [
                ("the single-key spend itself", "OK"),
                ("a multisig signature on the single-key coin", "EVAL_FALSE"),
                ("scheme 1", "PQ_SCHEME"),
                ("scheme 3", "PQ_SCHEME"),
                ("scheme as two bytes", "PQ_SCHEME"),
                ("scheme as an empty item", "PQ_SCHEME"),
                ("policy hash of 31 bytes", "PQ_SIZE"),
                ("policy hash of 33 bytes", "PQ_SIZE"),
                ("0xc3 twice", "PQ_COUNT"),
                ("0xc3 and then 0xc2", "PQ_COUNT"),
                ("0xc2 and then 0xc3", "PQ_COUNT"),
                ("0xc3 not executed", "OK"),
                ("0xc3 not executed, post-quantum rules off", "OK"),
                ("a longer script", "OK"),
                (
                    "a longer script, signatures of the plain output",
                    "PQ_MULTISIG_SIG"
                ),
                ("inside a P2SH coin", "OK"),
                ("0xc3 twice, post-quantum rules off", "BAD_OPCODE"),
                ("0xc3 again, on an empty stack", "PQ_COUNT"),
                ("empty stack and scheme 1", "INVALID_STACK_OPERATION"),
                ("policy only and scheme 1", "PQ_SCHEME"),
                ("scheme 1 and a policy hash of 31 bytes", "PQ_SCHEME"),
                ("policy hash of 31 bytes and bad policy", "PQ_SIZE"),
                ("the pushed value is 01", "OK"),
                ("the pushed value is not 02", "EVAL_FALSE"),
            ]
        );
        assert_eq!(
            rules_off,
            [
                ("Falcon off", "PQ_SCHEME"),
                ("post-quantum rules off", "BAD_OPCODE"),
                ("post-quantum rules off, Falcon on", "BAD_OPCODE"),
                ("empty stack and Falcon off", "INVALID_STACK_OPERATION"),
            ]
        );
    }

    /// The sections of the static file and their rows. Each is replayed whole by the test named; a
    /// new section or row fails here until its test replays it.
    #[test]
    fn the_static_file_is_replayed_whole() {
        let v = vectors();
        let mut sections: Vec<(&str, usize)> = (v.as_object().unwrap().iter())
            .filter_map(|(name, rows)| Some((name.as_str(), rows.as_array()?.len())))
            .collect();
        sections.sort_unstable();
        assert_eq!(
            sections,
            [
                ("combines", 24),          // `combines`
                ("containers", 103),       // `containers`
                ("creates", 26),           // `multisig::tests::creates`
                ("derivations", 6),        // tests/vectors.rs
                ("dust", 3),               // `dust_and_sigops`
                ("invalid_addresses", 18), // tests/vectors.rs
                ("invalid_policies", 16),  // `multisig::tests::policies`
                ("keys", 16),              // `static_keys`
                ("large_containers", 4),   // `large_containers`
                ("policies", 13),          // `multisig::tests::policies`, tests/vectors.rs
                ("records", 18),           // `multisig::tests::records`
                ("signs", 9),              // `signs`
                ("sigops", 14),            // `dust_and_sigops`
            ]
        );
        let others: Vec<&str> = (v.as_object().unwrap().iter())
            .filter(|(_, rows)| !rows.is_array())
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(others, ["comment", "constants", "format"]);
    }

    /// Both vector files are the bytes that were compared with the node's `src/test/data/`. A
    /// change of a file fails here; a new copy is compared with the node again, then pinned.
    #[test]
    fn the_vector_files_are_pinned() {
        let sum = |bytes: &[u8]| keys::hex(&sha2::Sha256::digest(bytes));
        assert_eq!(
            sum(include_bytes!(
                "../../tests/vectors/pq_multisig_spends.json"
            )),
            "e6e8ed1b8019c0cc0e19c0cfbe73e9d4fb85d69c8828d441df28f1cb0c1d2594"
        );
        assert_eq!(
            sum(include_bytes!(
                "../../tests/vectors/pq_multisig_static.json"
            )),
            "d027bf3c0f30b51b6911ba32a015c3419e153c2e0157e626e580c9cb59b211d7"
        );
    }

    /// The `keys` rows: the key of each seed, its hash and its addresses.
    #[test]
    fn static_keys() {
        let v = vectors();
        let mut replayed = 0;
        for k in rows(&v, "keys") {
            let key = PqKey::from_seed(SCHEME_FN_DSA_512, &b(&k["seed"])).unwrap();
            assert_eq!(key.public_key(), b(&k["pk"]));
            assert_eq!(key.id().hash[..], b(&k["hash"]));
            for (name, network) in [
                ("main", Network::Mainnet),
                ("test", Network::Testnet),
                ("regtest", Network::Regtest),
            ] {
                let address = keys::encode_pq_yec(network, &key.id());
                assert_eq!(address.as_deref(), k["addresses"][name].as_str());
            }
            replayed += 1;
        }
        assert_eq!(replayed, 16);
    }

    /// The `dust` and `sigops` rows, and what the builder takes from them: the dust limit at the
    /// relay floor, and the cost of an input that [`input_limit`] counts with.
    #[test]
    fn dust_and_sigops() {
        let v = vectors();
        let mut replayed = 0;
        for r in rows(&v, "dust") {
            assert_eq!(multisig_dust(json(&r["rate"])), r["zatoshi"]);
            replayed += 1;
        }
        assert_eq!(replayed, 3);
        let own = script::pq_multisig_script(&[1; 32]);
        assert_eq!(dust_threshold(&own), v["dust"][0]["zatoshi"]);
        assert_eq!(v["dust"][0]["rate"], params::RELAY_FLOOR_ZAT_PER_KB);
        replayed = 0;
        for r in rows(&v, "sigops") {
            let got = input_sigops(&b(&r["scriptSig"]), &b(&r["scriptPubKey"]));
            assert_eq!(got, r["sigops"], "{}", r["name"]);
            replayed += 1;
        }
        assert_eq!(replayed, 14);
        let mut policies = 0;
        for p in rows(&v, "policies") {
            let policy = MultisigPolicy::parse(&b(&p["policy"])).unwrap();
            let signer = (&[1u8; SIG_SIZE][..], &[2u8; KEY_SIZE][..]);
            let script_sig = policy.script_sig(&vec![signer; policy.k()]);
            let cost = input_sigops(&script_sig, &policy.script());
            assert_eq!(cost, p["sigops"], "{}", p["name"]);
            assert_eq!(cost, plan::PQ_SIGOP_COST * policy.k(), "{}", p["name"]);
            let standard =
                script_sig.len() <= json::<usize>(&v["constants"]["maxstandardscriptsig"]);
            assert_eq!(standard, p["standard"], "{}", p["name"]);
            assert_eq!(standard, policy.k() <= crate::multisig::MAX_STANDARD_K);
            if standard {
                let limit = input_limit(&policy, 0);
                assert!(
                    limit * cost <= plan::MAX_STANDARD_TX_SIGOPS,
                    "{}",
                    p["name"]
                );
                let full = limit == plan::MAX_PQ_INPUTS_PER_TX;
                assert!(full || (limit + 1) * cost > plan::MAX_STANDARD_TX_SIGOPS);
            }
            policies += 1;
        }
        assert_eq!(policies, 13);
    }

    /// `finalize` checks what it made by the opcode's rules, not by how it made it: signers in the
    /// wrong order, which no reader lets through, do not leave it.
    #[test]
    fn a_finished_spend_is_verified() {
        let mut d = container(&vectors(), "2-of-3, signers 1 and 2");
        assert!(d.finalize(&next_of(&d)).is_ok());
        d.signers.reverse();
        assert_eq!(d.view().signers, [1, 0]);
        let e = d.finalize(&next_of(&d));
        assert_eq!(code(&e), "pqmultisig-signature-invalid");
    }

    /// Each kind of output has an address that pays it.
    #[test]
    fn output_addresses() {
        let v = vectors();
        for name in [
            "2-of-3, every kind of output",
            "a Bonsai output, whether Bonsai is active or not",
        ] {
            let d = container(&v, name);
            for o in d.view().outputs {
                let a = output_address(d.network, &o.script_pubkey);
                let to = keys::decode_yec_destination(d.network, &a).unwrap();
                assert_eq!(to.script(), o.script_pubkey, "{a}");
            }
        }
        assert_eq!(output_address(Network::Regtest, &[0x6a, 1]), "6a01");
    }

    #[test]
    fn base64_is_canonical() {
        for (plain, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), text);
            assert_eq!(base64_decode(text).as_deref(), Some(plain.as_bytes()));
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&all)), Some(all));
        for bad in [
            "Z", "Zg", "Zg=", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==", "Zm9v\n", " Zm9v",
            "Zm-v", "Zmé", "Z=9v",
        ] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Building

    /// The next block of the tests: height 101.
    const NEXT: NextBlock = NextBlock {
        height: 101,
        branch_id: params::PQREADY_BRANCH_ID,
        multisig: true,
    };

    fn wallet() -> Wallet {
        let w = Wallet::from_parts(
            Store::open_in_memory().unwrap(),
            Network::Regtest,
            &[1; 64],
            None,
        )
        .unwrap();
        w.store.set_meta("last_synced_height", "100").unwrap();
        w
    }

    /// `k` of `n`, the first key the wallet's, with a coin of each of `values` at height 10.
    fn funded(k: usize, n: usize, values: &[i64]) -> (Wallet, MultisigPolicy) {
        let mut w = wallet();
        let mut hashes = vec![w.cosigner_key(CosignerKeyRef::new(0)).id().hash];
        hashes.extend((1..n).map(|i| [i as u8; 32]));
        let policy = MultisigPolicy::new(k, &hashes).unwrap();
        let record = policy.to_record(Network::Regtest);
        import_account(&w, &record, &ImportOptions::default()).unwrap();
        let coins: Vec<Utxo> = (0u32..)
            .zip(values)
            .map(|(n, value)| Utxo {
                outpoint: OutPoint { txid: [7; 32], n },
                address: policy.address(Network::Regtest),
                script: policy.script(),
                value: *value,
                height: 10,
                class: UtxoClass::PqMultisig,
                cents: 0,
            })
            .collect();
        w.store.replace_utxos(&coins).unwrap();
        (w, policy)
    }

    fn to_ecc(value: i64) -> Vec<(String, i64)> {
        vec![(keys::encode_p2pkh(Network::Regtest, &[5; 20]), value)]
    }

    /// The size, the fee and the change are those of the finished transaction.
    #[test]
    fn a_spend_is_priced_by_its_policy() {
        for (k, n) in [(1, 2), (2, 3), (3, 5), (5, 16)] {
            let (w, policy) = funded(k, n, &[9_000_000, 50_000_000, 8_000_000]);
            let options = SpendOptions::default();
            let send = |v| build_spend(&w, &policy.hash(), &to_ecc(v), &options, &NEXT).unwrap();
            for (value, coins) in [(40_000_000, 1), (52_000_000, 2)] {
                let p = send(value);
                assert_eq!(p.inputs.len(), coins);
                assert_eq!(p.inputs[0].value, 50_000_000, "the largest first");
                let view = p.draft.view();
                assert_eq!(view.fee, p.fee);
                assert_eq!(view.outputs.len(), 2);
                assert!(!view.is_change(&view.outputs[0]) && view.is_change(&view.outputs[1]));
                assert_eq!(view.outputs[1].value, p.change);
                let spent: i64 = p.inputs.iter().map(|u| u.value).sum();
                assert_eq!(value + p.change + p.fee, spent);
                assert_eq!(view.expiry_height, 101 + DEFAULT_EXPIRY_DELTA);
                // 4 + 4 + 1 inputs + 1 + outputs + 4 + 4 + 8 + 3, an input as the specification has it
                let size = 29 + coins * (policy.script_sig_size() + 43) + 34 + 44;
                let (got, conventional) = p.draft.finished_size().unwrap();
                assert_eq!(got, size, "{k}-of-{n}");
                let rate = w.pq_terms().fee_rate_zat_per_kb;
                let want = (rate * size as i64 / 1000).max(conventional).max(1000);
                assert_eq!(p.fee, want, "{k}-of-{n}");
            }
        }
    }

    #[test]
    fn a_spend_is_refused() {
        let (w, policy) = funded(2, 3, &[9_000_000, 8_000_000]);
        let hash = policy.hash();
        let build = |to: &[(String, i64)], o: &SpendOptions, next: &NextBlock| {
            let r = build_spend(&w, &hash, to, o, next);
            r.map(|_| ()).err().map_or(String::new(), |e| e.to_string())
        };
        let o = SpendOptions::default();
        let not_yet = NextBlock {
            multisig: false,
            ..NEXT
        };
        assert!(build(&to_ecc(1_000_000), &o, &not_yet).starts_with("pqmultisig-not-active"));
        let r = build_spend(&w, &[0; 32], &to_ecc(1_000_000), &o, &NEXT);
        assert!((r.unwrap_err().to_string()).starts_with("pqmultisig-unknown-policy"));
        for (delta, ok) in [
            (3, false),
            (4, true),
            (34_560, true),
            (34_561, false),
            (0, false),
        ] {
            let o = SpendOptions {
                expiry_delta: Some(delta),
                ..Default::default()
            };
            let e = build(&to_ecc(1_000_000), &o, &NEXT);
            assert_eq!(e.is_empty(), ok, "{delta}: {e}");
            assert!(ok || e.starts_with("pqmultisig-expirydelta-out-of-range"));
        }
        // 0.0001 YEC looks like a token; dust; more than there is; nobody
        assert!(build(&to_ecc(TOKEN_VALUE), &o, &NEXT).contains("YED token"));
        assert!(build(&to_ecc(TOKEN_VALUE + 1), &o, &NEXT).is_empty());
        for bad in [i64::MIN, -1, 0, 53, MAX_MONEY + 1, i64::MAX] {
            assert!(build(&to_ecc(bad), &o, &NEXT).contains("at least"), "{bad}");
        }
        let own = vec![(policy.address(Network::Regtest), 2_540)];
        assert!(build(&own, &o, &NEXT).contains("0.00002541"));
        assert!(build(&to_ecc(17_000_000), &o, &NEXT).contains("Insufficient"));
        assert!(build(&[], &o, &NEXT).contains("no recipient"));
        let twice = [to_ecc(MAX_MONEY), to_ecc(MAX_MONEY)].concat();
        assert!(build(&twice, &o, &NEXT).contains("out of range"));
        // addresses that cannot be paid
        let bonsai = PqKeyId {
            scheme: pq::SCHEME_BONSAI,
            hash: [1; 32],
        };
        for bad in [
            keys::encode_pq_yec(Network::Regtest, &bonsai).unwrap(),
            policy.address(Network::Mainnet),
            "x".into(),
        ] {
            assert!(!build(&[(bad, 1_000_000)], &o, &NEXT).is_empty());
        }
        // a Bonsai address from the wallet's Bonsai height on (regtest: the one it was told)
        let to_bonsai = [(
            keys::encode_pq_yec(Network::Regtest, &bonsai).unwrap(),
            1_000_000,
        )];
        w.set_regtest_bonsai_height(Some(102)).unwrap();
        assert!(build(&to_bonsai, &o, &NEXT).contains("Bonsai"));
        w.set_regtest_bonsai_height(Some(101)).unwrap();
        assert_eq!(build(&to_bonsai, &o, &NEXT), "");
        w.set_regtest_bonsai_height(None).unwrap();
        for (fee, want) in [(-1, "Fee"), (1, "Fee"), (i64::MAX, "Fee"), (100_000, "")] {
            let o = SpendOptions {
                fee: Some(fee),
                ..Default::default()
            };
            let e = build(&to_ecc(1_000_000), &o, &NEXT);
            assert_eq!(e.is_empty(), want.is_empty(), "{fee}: {e}");
        }
        // a coin with too few confirmations, a coin that is not there
        for (min_conf, ok) in [(91, true), (92, false), (u64::MAX, false)] {
            let o = SpendOptions {
                min_conf,
                ..Default::default()
            };
            assert_eq!(build(&to_ecc(1_000_000), &o, &NEXT).is_empty(), ok);
        }
        let o = SpendOptions {
            inputs: Some(vec![OutPoint {
                txid: [7; 32],
                n: 2,
            }]),
            ..Default::default()
        };
        assert!(build(&to_ecc(1_000_000), &o, &NEXT).contains("not a free coin"));
    }

    /// Everything to one recipient, the coins named; small change goes to the fee; a change of
    /// exactly 0.0001 YEC is avoided.
    #[test]
    fn a_spend_without_change() {
        let (w, policy) = funded(2, 3, &[9_000_000, 8_000_000]);
        let hash = policy.hash();
        let all = SpendOptions {
            subtract_fee: true,
            ..Default::default()
        };
        let p = build_spend(&w, &hash, &to_ecc(17_000_000), &all, &NEXT).unwrap();
        assert_eq!((p.inputs.len(), p.change), (2, 0));
        assert_eq!(p.draft.tx.vout.len(), 1);
        assert_eq!(p.draft.tx.vout[0].value, 17_000_000 - p.fee);
        let two = [to_ecc(1_000_000), to_ecc(2_000_000)].concat();
        assert!(build_spend(&w, &hash, &two, &all, &NEXT).is_err());
        let named = SpendOptions {
            inputs: Some(vec![OutPoint {
                txid: [7; 32],
                n: 1,
            }]),
            ..Default::default()
        };
        let p = build_spend(&w, &hash, &to_ecc(1_000_000), &named, &NEXT).unwrap();
        assert_eq!(p.inputs[0].value, 8_000_000);
        let fee = p.fee;
        let change_of = |left: i64| {
            let to = to_ecc(8_000_000 - fee - left);
            let p = build_spend(&w, &hash, &to, &named, &NEXT).unwrap();
            assert_eq!(p.draft.fee(), p.fee);
            (p.change, p.fee - fee)
        };
        assert_eq!(change_of(2_541), (2_541, 0));
        assert_eq!(change_of(2_540).0, 0);
        assert_eq!(change_of(TOKEN_VALUE), (TOKEN_VALUE - 1, 1));
        assert_eq!(change_of(TOKEN_VALUE + 1), (TOKEN_VALUE + 1, 0));
    }

    /// The limit of inputs by k (specification 3.4), and the way out when it is reached.
    #[test]
    fn too_many_coins() {
        for (k, want) in [(1, 100), (2, 100), (3, 66), (4, 50), (5, 40)] {
            let (_, policy) = funded(k, 5, &[]);
            assert_eq!(input_limit(&policy, 0), want, "k = {k}");
        }
        let (w, policy) = funded(5, 5, &[1_000_000; 45]);
        let hash = policy.hash();
        let o = SpendOptions::default();
        let build = |v| build_spend(&w, &hash, &to_ecc(v), &o, &NEXT);
        assert_eq!(build(30_000_000).unwrap().inputs.len(), 31);
        let e = build(40_500_000).unwrap_err().to_string();
        assert!(e.starts_with("pqmultisig-too-many-inputs: "), "{e}");
        assert!(e.contains(" 39 coins"), "a P2PKH output counts too: {e}");
    }

    /// The expiry stays below the next upgrade; regtest's heights are the server's.
    #[test]
    fn expiry_before_an_upgrade() {
        let (mut w, policy) = funded(2, 3, &[9_000_000]);
        let mut expiry = |vault: u64, upgrades: &str| {
            w.set_vault_activation(Some(vault)).unwrap();
            w.set_chain_upgrades(Some(upgrades.into())).unwrap();
            let o = SpendOptions::default();
            build_spend(&w, &policy.hash(), &to_ecc(1_000_000), &o, &NEXT)
                .map(|p| p.draft.view().expiry_height)
                .map_err(|e| e.to_string())
        };
        assert_eq!(expiry(101, "canopy=1,yugen=none"), Ok(1_253));
        assert_eq!(expiry(300, "canopy=1,yugen=200"), Ok(199));
        assert_eq!(expiry(150, "yugen=200"), Ok(149));
        assert_eq!(expiry(106, "yugen=200"), Ok(105));
        assert!((expiry(105, "").unwrap_err()).starts_with("pqmultisig-branch-changed"));
        assert!((expiry(102, "").unwrap_err()).starts_with("pqmultisig-branch-changed"));
    }

    /// The next block of a wallet: multisig only from a first-use height, with Falcon and PQREADY.
    #[test]
    fn the_next_block() {
        let w = wallet();
        assert!(NextBlock::of(&w, Some(1)).is_err(), "never synced");
        let mut terms = w.pq_terms();
        for (branch, falcon, first_use, want) in [
            ("50515231", true, Some(101), true),
            ("50515231", true, Some(102), false),
            ("50515231", true, None, false),
            ("50515231", false, Some(1), false),
            ("19bd2d2f", true, Some(1), false),
        ] {
            w.store.set_meta("branch_id", branch).unwrap();
            (terms.falcon_active, terms.falcon_height) = (falcon, None);
            w.set_pq_terms_for_test(terms);
            let next = NextBlock::of(&w, first_use).unwrap();
            assert_eq!(next.height, 101);
            assert_eq!(next.multisig, want, "{branch} {falcon} {first_use:?}");
        }
    }

    /// The wallet's first-use height, as the nodes': regtest takes the height it is told (and
    /// only regtest), testnet-yb-fast has 510,400 compiled in, mainnet none. Multisig is active
    /// from that height on and refused before it.
    #[test]
    fn multisig_first_use_heights() {
        let at = |w: &Wallet, tip: u64, branch: &str| {
            w.store
                .set_meta("last_synced_height", &tip.to_string())
                .unwrap();
            w.store.set_meta("branch_id", branch).unwrap();
            NextBlock::of(w, None).unwrap().multisig
        };
        let w = wallet();
        let mut terms = w.pq_terms();
        (terms.falcon_active, terms.falcon_height) = (true, None);
        w.set_pq_terms_for_test(terms);
        assert_eq!(w.multisig_first_use_height(), None);
        assert!(!at(&w, 100, "50515231"), "regtest, not told");
        w.set_regtest_multisig_height(Some(150)).unwrap();
        assert_eq!(w.multisig_first_use_height(), Some(150));
        assert!(!at(&w, 148, "50515231"), "next block 149");
        assert!(at(&w, 149, "50515231"), "next block 150");
        assert!(at(&w, 500, "50515231"));
        assert!(watches_cosigner_keys(&w).unwrap());
        // a node-stated height wins over the told one
        assert!(NextBlock::of(&w, Some(600)).is_ok_and(|n| !n.multisig));
        w.set_regtest_multisig_height(None).unwrap();
        assert!(!at(&w, 500, "50515231"));

        for (network, first) in [(Network::Testnet, Some(543_210)), (Network::Mainnet, None)] {
            let w = Wallet::from_parts(Store::open_in_memory().unwrap(), network, &[1; 64], None)
                .unwrap();
            let e = w.set_regtest_multisig_height(Some(1)).unwrap_err();
            assert!(e.to_string().contains("not set by hand"), "{e}");
            assert_eq!(w.multisig_first_use_height(), first, "{network:?}");
            assert!(w.pq_terms().falcon_at(510_400), "{network:?}");
            let vault = format!("{:08x}", params::VAULT_BRANCH_ID);
            assert!(!at(&w, 543_208, &vault), "{network:?}: next block 543,209");
            assert_eq!(at(&w, 543_209, &vault), first.is_some(), "{network:?}");
            assert_eq!(at(&w, 600_000, &vault), first.is_some(), "{network:?}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Accounts and drafts

    /// The key to give out stays the same until an account uses it; then it is a new one.
    #[test]
    fn current_key_is_stable_until_used() {
        let w = wallet();
        let (first, address) = current_cosigner_key(&w).unwrap();
        assert_eq!(first.index(), 0);
        assert_eq!(current_cosigner_key(&w).unwrap(), (first, address.clone()));
        let foreign = PqKeyId {
            scheme: 2,
            hash: [3; 32],
        };
        let foreign = keys::encode_pq_yec(Network::Regtest, &foreign).unwrap();
        let policy = MultisigPolicy::create(Network::Regtest, 2, &[&address, &foreign]).unwrap();
        let record = policy.to_record(Network::Regtest);
        let a = import_account(&w, &record, &ImportOptions::default()).unwrap();
        assert_eq!(a.own_key, Some(first));
        let place = own_place(&w, &a).unwrap().unwrap();
        assert_eq!(policy.key_address(Network::Regtest, place), address);
        let (second, other_address) = current_cosigner_key(&w).unwrap();
        assert_eq!(second.index(), 1);
        assert_ne!(other_address, address);
        assert_eq!(current_cosigner_key(&w).unwrap().0, second);
        // watch-only: no place
        let gone = PqKeyId {
            scheme: 2,
            hash: [4; 32],
        };
        let gone = keys::encode_pq_yec(Network::Regtest, &gone).unwrap();
        let theirs = MultisigPolicy::create(Network::Regtest, 2, &[&gone, &foreign]).unwrap();
        let options = ImportOptions {
            watch_only: true,
            ..Default::default()
        };
        let b = import_account(&w, &theirs.to_record(Network::Regtest), &options).unwrap();
        assert_eq!(own_place(&w, &b).unwrap(), None);
    }

    #[test]
    fn keys_and_accounts() {
        let w = wallet();
        let (first, address) = new_cosigner_key(&w).unwrap();
        let (second, other_address) = new_cosigner_key(&w).unwrap();
        assert_eq!((first.index(), second.index()), (0, 1));
        assert_ne!(address, other_address);
        let id = keys::parse_pq_yec_address(Network::Regtest, &address).unwrap();
        assert_eq!(id, w.cosigner_key(first).id());
        let foreign = PqKeyId {
            scheme: 2,
            hash: [3; 32],
        };
        let foreign = keys::encode_pq_yec(Network::Regtest, &foreign).unwrap();
        let record = |a: &str, b: &str| {
            let p = MultisigPolicy::create(Network::Regtest, 2, &[a, b]).unwrap();
            p.to_record(Network::Regtest)
        };
        // the wallet restored from its phrase: nothing is known, the import finds the key
        let restored = wallet();
        let text = record(&other_address, &foreign);
        let near = ImportOptions {
            key_search: 1,
            ..Default::default()
        };
        let e = import_account(&restored, &text, &near).unwrap_err();
        assert!(e.to_string().starts_with("pqmultisig-no-key"), "{e}");
        assert!(accounts(&restored).unwrap().is_empty());
        let a = import_account(&restored, &text, &ImportOptions::default()).unwrap();
        assert_eq!(a.own_key.map(|k| k.index()), Some(1));
        assert_eq!(new_cosigner_key(&restored).unwrap().0.index(), 2);
        // none of the keys: only when asked for
        let gone = PqKeyId {
            scheme: 2,
            hash: [4; 32],
        };
        let gone = keys::encode_pq_yec(Network::Regtest, &gone).unwrap();
        let text = record(&gone, &foreign);
        assert!(import_account(&w, &text, &ImportOptions::default()).is_err());
        let watch = ImportOptions {
            watch_only: true,
            label: "theirs".into(),
            birthday: Some(9),
            ..Default::default()
        };
        let a = import_account(&w, &text, &watch).unwrap();
        assert_eq!((a.own_key, a.label.as_str()), (None, "theirs"));
        assert_eq!(w.store.multisig_accounts().unwrap()[0].birthday, 9);
        assert_eq!(new_cosigner_key(&w).unwrap().0.index(), 2);
        let far = ImportOptions {
            key_search: MAX_KEY_SEARCH + 1,
            ..Default::default()
        };
        assert!(import_account(&w, &text, &far).is_err());
    }

    /// A kept spend holds its coins until it is dropped, and is in no balance of the wallet.
    #[test]
    fn drafts_lock_their_coins() {
        let (w, policy) = funded(2, 3, &[9_000_000, 8_000_000]);
        let hash = policy.hash();
        let o = SpendOptions::default();
        let build = |v| build_spend(&w, &hash, &to_ecc(v), &o, &NEXT);
        let (p, rival) = (build(8_500_000).unwrap(), build(8_400_000).unwrap());
        assert_eq!(
            account(&w, &hash).unwrap().locked,
            0,
            "a preview locks nothing"
        );
        keep_spend(&w, &p).unwrap();
        keep_spend(&w, &p).unwrap();
        assert!(keep_spend(&w, &rival).is_err(), "the same coin");
        let a = account(&w, &hash).unwrap();
        assert_eq!((a.balance, a.locked, a.coins), (17_000_000, 9_000_000, 2));
        assert_eq!(w.spendable_balances().unwrap().0, (0, 0));
        assert_eq!(w.balances().unwrap().yec_pq_zat, 0);
        assert!(build(8_500_000).is_err(), "the large coin is taken");
        assert_eq!(build(1_000_000).unwrap().inputs[0].value, 8_000_000);
        assert_eq!(drafts(&w).unwrap(), std::slice::from_ref(&p.draft));
        drop_draft(&w, &rival.draft.id()).unwrap();
        assert_eq!(drafts(&w).unwrap().len(), 1);
        drop_draft(&w, &p.draft.id()).unwrap();
        assert!(drafts(&w).unwrap().is_empty());
        assert_eq!(build(8_500_000).unwrap().inputs[0].value, 9_000_000);
    }

    /// A co-signer's file adds to the signatures already kept; one of an address the wallet does not
    /// follow, or with a bad signature, is not kept.
    #[test]
    fn drafts_are_merged() {
        let v = vectors();
        let named = |n: &str| container(&v, n);
        let (one, three) = (named("2-of-3, signer 1"), named("2-of-3, signer 3"));
        let w = wallet();
        let e = keep_draft(&w, &one).unwrap_err().to_string();
        assert!(e.starts_with("pqmultisig-unknown-policy"), "{e}");
        let watch = ImportOptions {
            watch_only: true,
            key_search: 0,
            ..Default::default()
        };
        import_account(&w, &one.policy.to_record(Network::Regtest), &watch).unwrap();
        assert_eq!(keep_draft(&w, &one).unwrap(), one);
        let both = keep_draft(&w, &three).unwrap();
        assert_eq!(both.view().signers, [0, 2]);
        assert_eq!(keep_draft(&w, &one).unwrap(), both, "nothing is lost");
        let bad = named("2-of-3, signature of signer 2 changed");
        assert!(keep_draft(&w, &bad).is_err());
        assert_eq!(drafts(&w).unwrap(), [both]);
    }

    // -----------------------------------------------------------------------------------------
    // Hostile containers

    /// A small deterministic generator (SplitMix64).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// Mutated containers: 6,000 with a repaired checksum, so that the change reaches the reader
    /// behind it, 3,000 with the old one, and 3,000 texts. None makes the reader panic. One that is
    /// read says what its bytes say (they are written back the same), and never has a valid signature
    /// for anything but the payment that was signed.
    #[test]
    fn mutated_containers() {
        let v = vectors();
        let seeds: Vec<MultisigDraft> = (rows(&v, "containers").iter())
            .filter(|r| r["error"] == "")
            .map(|r| MultisigDraft::from_text(network(r), r["container"].as_str().unwrap()))
            .collect::<Result<_, _>>()
            .unwrap();
        // what was signed: the spend, the signer and its signatures
        let mut signed = HashSet::new();
        for d in &seeds {
            for i in d.view().signers {
                signed.insert((d.id(), i));
            }
        }
        let mut rng = Rng(0x5943_4153_4800);
        let edges = [0x00, 0x01, 0x7f, 0x80, 0xfc, 0xfd, 0xfe, 0xff];
        let (mut refused, mut accepted, mut texts) = (HashMap::new(), 0, 0);
        for round in 0..12_000 {
            let d = &seeds[rng.below(seeds.len())];
            if round >= 9_000 {
                let mut t = d.to_text().into_bytes();
                match rng.below(4) {
                    0 => t.truncate(rng.below(t.len())),
                    1 => t.insert(rng.below(t.len()), rng.next() as u8 & 0x7f),
                    2 => drop(t.remove(rng.below(t.len()))),
                    _ => {
                        let at = rng.below(t.len());
                        t[at] = BASE64[rng.below(64)];
                    }
                }
                let t = String::from_utf8(t).unwrap();
                texts += 1;
                match MultisigDraft::from_text(d.network, &t) {
                    Ok(read) => assert_eq!(read, *d, "a changed text was read"),
                    Err(e) => *refused.entry(e.code()).or_insert(0) += 1,
                }
                continue;
            }
            let body = d.bytes.len() - 32;
            let mut c = d.bytes[..body].to_vec();
            for _ in 0..=rng.below(3) {
                // half of the changes in front of the signers, where the structure is
                let len = if rng.below(2) == 0 {
                    d.unsigned_len + 1
                } else {
                    c.len()
                };
                let at = rng.below(len.min(c.len()));
                match rng.below(8) {
                    0 => c[at] ^= 1 << rng.below(8),
                    1 => c[at] = rng.next() as u8,
                    2 => c[at] = edges[rng.below(edges.len())],
                    3 => c.truncate(at.max(1)),
                    4 => c.insert(at, rng.next() as u8),
                    5 if c.len() > 1 => drop(c.remove(at)),
                    6 => {
                        // a part of another container
                        let o = &seeds[rng.below(seeds.len())].bytes;
                        let from = rng.below(o.len());
                        let n = rng.below(80).min(o.len() - from).min(c.len() - at);
                        c[at..at + n].copy_from_slice(&o[from..from + n]);
                    }
                    _ => {
                        let n = rng.below(64).min(c.len() - at);
                        let part = c[at..at + n].to_vec();
                        c.splice(at..at, part);
                    }
                }
            }
            let checksum = if round < 6_000 {
                sha2::Sha256::digest(&c).to_vec()
            } else {
                d.bytes[body..].to_vec()
            };
            let changed = c != d.bytes[..body];
            c.extend(checksum);
            match MultisigDraft::parse(d.network, &c) {
                Err(e) => *refused.entry(e.code()).or_insert(0) += 1,
                Ok(read) => {
                    accepted += 1;
                    assert!(round < 6_000 || !changed, "a wrong checksum was read");
                    // nothing in it was skipped or read in two ways
                    let unsigned = read.bytes[..read.unsigned_len].to_vec();
                    assert_eq!(seal(unsigned, &read.signers), c);
                    let view = read.view();
                    assert!(view.fee >= 0 && view.fee <= MAX_MONEY);
                    for i in view.signers {
                        assert!(
                            signed.contains(&(read.id(), i)),
                            "a signature verifies for a payment nobody signed"
                        );
                    }
                }
            }
        }
        assert_eq!(texts, 3_000);
        // every kind of refusal was reached, and some changes do pass the reader
        for want in ["malformed", "shape", "version", "network"] {
            let n = refused.get(&format!("pqmultisig-container-{want}"));
            assert!(n.is_some_and(|n| *n > 10), "{want}: {refused:?}");
        }
        assert!(accepted > 300, "{accepted}");
    }
}
