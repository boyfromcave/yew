// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet: the key ring, the store and the network bound together. This is what `sync`,
//! the builders and (in W3) `api.rs` operate on. Keys are derived on demand and never stored;
//! imported keys (D-W-11) are stored wrapped under a key derived from the seed (`store.rs`).
//!
//! **Shielded (yew-shielded plan S2).** A wallet opened from a file also holds the Ycash Sapling
//! side ([`crate::shielded::Shielded`]): its own `zcash_client_sqlite` store in
//! `shielded/<file stem>/` beside the transparent file, the Sapling account of the same seed
//! (`m/32'/347'/0'`, [`crate::shielded_keys`]) injected at open and never written, synced by the
//! light client. The two sides never share an input: every transparent builder and the gate's
//! transparent paths see only the UTXO table, the shielded path only notes.

use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::build::claim::{self, Claimable};
use crate::build::mint::{self, ConfirmedTerms, Finished, MintError, MintEstimate};
use crate::build::redeem::{self, RedeemBuild};
use crate::build::terms::{ClaimBounds, MintGate};
use crate::build::yed_transfer::TransferError;
use crate::coins::{self, CoinError, Utxo};
use crate::gate::{GateError, Validator};
use crate::keys::{self, AddressKey, Chain, KeyError, KeyRing};
use crate::net::{CompactClient, NetError, Validation};
use crate::params::{Network, GAP_LIMIT};
use crate::shielded::{Shielded, ShieldedError};
use crate::shielded_keys::{SaplingAccount, ShieldedKeyError};
use crate::store::{
    AddressRow, MintRow, PqSigCounter, Store, StoreError, VaultRow, CHAIN_COSIGNER, CHAIN_IMPORTED,
};
use crate::tx::TxError;

/// Any wallet-level error.
#[derive(Debug, Error)]
pub enum WalletError {
    /// Keys.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Storage.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Network.
    #[error(transparent)]
    Net(#[from] NetError),
    /// Transactions.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// Coin selection.
    #[error(transparent)]
    Coins(#[from] CoinError),
    /// The gate.
    #[error(transparent)]
    Gate(#[from] GateError),
    /// A YED transfer could not be built (the node's identifiers).
    #[error(transparent)]
    Transfer(#[from] TransferError),
    /// A mint / claim step could not proceed (W4).
    #[error(transparent)]
    Mint(#[from] MintError),
    /// The shielded side (yew-shielded plan S2).
    #[error(transparent)]
    Shielded(#[from] ShieldedError),
    /// Anything else, with a message.
    #[error("{0}")]
    Other(String),
}

/// `$N.NN` for a number of cents (negative allowed).
pub fn dollars(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let c = cents.unsigned_abs();
    format!("{sign}${}.{:02}", c / 100, c % 100)
}

/// `N.NNNNNNNN YEC` for a number of zat (negative allowed).
pub fn yec(zat: i64) -> String {
    let sign = if zat < 0 { "-" } else { "" };
    let z = zat.unsigned_abs();
    format!("{sign}{}.{:08} YEC", z / 100_000_000, z % 100_000_000)
}

/// The balances the home screen shows (plan §3.4): computed from classes, never from
/// `sum(nValue)` (§3.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    /// YEC available (class `YEC`), zat.
    pub yec_zat: i64,
    /// YEC reserved for YED fees (class `FEE_RESERVE`), zat.
    pub yec_reserved_zat: i64,
    /// YEC change of the wallet's own unconfirmed transactions, zat (in neither balance).
    pub yec_pending_zat: i64,
    /// YED (class `TOKEN`), cents.
    pub yed_cents: u64,
    /// Pending YED (class `PENDING_TOKEN`), cents.
    pub yed_pending_cents: u64,
    /// `GetPrice.pMint` at the last sync, micro-USD per YEC, when defined.
    pub price_micro_usd: Option<i64>,
    /// YEC at the wallet's own post-quantum keys (class `PQ_OWNED`), zat: in neither balance
    /// above, moved one coin at a time (`build::release::build_pq_coin_move`).
    pub yec_pq_zat: i64,
    /// Those coins (unlocked), oldest first.
    pub pq_coins: Vec<crate::tx::OutPoint>,
    /// [`Balances::yec_pq_zat`] split by scheme (beta2 D-8; `TypeSplit`, the split yewd answers
    /// `z_gettotalbalance` with).
    pub yec_pq_by_scheme: crate::build::any_to_any::TypeSplit,
}

/// An open wallet.
pub struct Wallet {
    /// The network this wallet is for.
    pub network: Network,
    /// The database.
    pub store: Store,
    keyring: KeyRing,
    /// Wrapping key for imported secrets: `HMAC-SHA256("yew-wrap", seed)`.
    wrap_secret: WrapSecret,
    /// The post-quantum seed root (`HKDF-Extract("", BIP39 seed)`, quantum spec A-12): every
    /// vault owner key is expanded from it ([`Wallet::pq_owner_key`]).
    pq_root: crate::pq::PqSeedRoot,
    /// Owner ids already derived, by external index (SLH-DSA key generation is not free).
    pq_ids: std::sync::Mutex<HashMap<u32, crate::pq::PqKeyId>>,
    /// Falcon holder ids already derived, by holder index ([`falcon_holder_index`]).
    falcon_ids: std::sync::Mutex<HashMap<u32, crate::pq::PqKeyId>>,
    /// The server's post-quantum terms as last read (`params.pq`, rpcversion 7): the size fee
    /// rate and the Falcon activation ([`Wallet::pq_terms`]).
    pq_terms: std::sync::Mutex<crate::build::terms::PqTerms>,
    /// Regtest only: the node's `-pqbonsaiheight`, when the shell was told it
    /// ([`Wallet::set_regtest_bonsai_height`]). Not kept in the file.
    regtest_bonsai_height: std::sync::Mutex<Option<u64>>,
    /// Regtest only: the node's multisig first-use height, when the shell was told it
    /// ([`Wallet::set_regtest_multisig_height`]). Not kept in the file.
    regtest_multisig_height: std::sync::Mutex<Option<u64>>,
    /// Regtest only: the node's `-saplingnodepositheight`, when the shell was told it
    /// ([`Wallet::set_regtest_sapling_no_deposit_height`]). Not kept in the file.
    regtest_no_deposit_height: std::sync::Mutex<Option<u64>>,
    /// Regtest only: the node's `-pqcoinbaseheight` and `-pqcoinbaseonlyheight`, when the shell
    /// was told them ([`Wallet::set_regtest_pq_coinbase_heights`]). Not kept in the file.
    regtest_coinbase_heights: std::sync::Mutex<(Option<u64>, Option<u64>)>,
    /// The indices whose cached Bonsai id was compared with the key since this wallet was opened.
    bonsai_checked: std::sync::Mutex<std::collections::HashSet<u32>>,
    /// Why the last server's terms were refused ([`Wallet::note_server_params`]), `None` once a
    /// server's terms were accepted: a post-quantum send refuses with it rather than price itself
    /// on older terms (review YEW-REVIEW-3 M1).
    terms_refused: std::sync::Mutex<Option<String>>,
    /// A server refused a shared post-quantum signature while this wallet was open
    /// ([`Wallet::note_shared_refused`]).
    shared_refused: std::sync::atomic::AtomicBool,
    /// A first-use height of shared signatures for tests ([`Wallet::set_share_from_for_test`]).
    #[cfg(any(test, feature = "share-for-test"))]
    share_from_for_test: std::sync::Mutex<Option<u64>>,
    /// The Sapling side (`None` for a wallet over an in-memory store, as the unit tests use).
    pub shielded: Option<Shielded>,
}

/// The Falcon holder index of an HD key (YEW's own index space; the derivation is the node's
/// `DerivePQSeed(seed, 2, index)`): external key `i` → `i`, change key `i` → `2³¹ + i`. One Falcon
/// holder per HD address, so the gap scan of the address chains is also the gap scan of the
/// holders and a restore that finds the address finds its Falcon YED. `None` past `2³¹`.
pub fn falcon_holder_index(chain: Chain, index: u32) -> Option<u32> {
    const CHANGE: u32 = 0x8000_0000;
    if index >= CHANGE {
        return None;
    }
    Some(match chain {
        Chain::External => index,
        Chain::Change => CHANGE | index,
    })
}

/// The reference of one of the wallet's multisig co-signer keys. A type of its own, on a chain
/// number no `addresses` row has ([`CHAIN_COSIGNER`]): it is never the reference of a holder,
/// change or imported key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CosignerKeyRef(u32);

impl CosignerKeyRef {
    /// The co-signer key at `index`, a count of its own.
    pub fn new(index: u32) -> CosignerKeyRef {
        CosignerKeyRef(index)
    }

    /// The index.
    pub fn index(self) -> u32 {
        self.0
    }

    /// `(chain, index)`, as [`AddressRow`] names a key.
    pub fn chain_index(self) -> (u32, u32) {
        (CHAIN_COSIGNER, self.0)
    }
}

/// The refusal of a send that would move value into Sapling from the transparent pools under
/// Sapling no-deposit ([`Wallet::sapling_deposit_allowed_after`]); the app shows it as is.
pub const SAPLING_NO_DEPOSIT_TEXT: &str = "Only private (Sapling) coins can pay a private address on this network: the network refuses value moving into Sapling from public or post-quantum coins";

/// Restore margin of a Bonsai key's counter: ycash6's `PQ_BONSAI_RESTORE_MARGIN` (src/wallet/pqbonsai.h).
pub const BONSAI_RESTORE_MARGIN: u64 = 1024;

/// A counted Bonsai signature ([`Wallet::sign_bonsai_digest`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BonsaiSignature {
    /// 7,812 bytes, no hashtype.
    pub signature: Vec<u8>,
    /// The public key.
    pub public_key: [u8; crate::bonsai::PUBLIC_KEY_SIZE],
    /// Its number in the key's life. No other signature of this store has it.
    pub number: u64,
}

/// Refuses unless the Bonsai key `id`, made in `mode`, has `wanted` signatures left in the counter
/// of `store` under its mode's limit ([`Wallet::bonsai_signatures_left`]; a key holder without a
/// [`Wallet`], as yewd's signer, uses the same counter through this).
pub fn bonsai_signatures_left_in(
    store: &Store,
    id: &crate::pq::PqKeyId,
    mode: crate::bonsai::BonsaiMode,
    wanted: usize,
) -> Result<(), WalletError> {
    let limit = mode.signature_limit();
    let counter = store
        .pq_sig_counter(id)?
        .ok_or(StoreError::SignatureLimit("it has no signature counter"))?;
    if limit.saturating_sub(counter.used) < wanted as u64 {
        return Err(StoreError::SignatureLimit(
            "it has not enough signatures left for every input",
        )
        .into());
    }
    Ok(())
}

/// Start the counter of the Bonsai key `id` in `store` for a key holder that reads no history (yewd's
/// signer): at [`BONSAI_RESTORE_MARGIN`] above the signatures `store` was shown, as
/// [`Wallet::start_bonsai_counter`] starts a key, at most the limit of the key's `mode`. A counter
/// that exists is kept, never lowered.
pub fn start_bonsai_counter_in(
    store: &Store,
    id: &crate::pq::PqKeyId,
    mode: crate::bonsai::BonsaiMode,
) -> Result<PqSigCounter, WalletError> {
    if id.scheme != crate::pq::SCHEME_BONSAI {
        return Err(WalletError::Other("not a Bonsai key".into()));
    }
    let floor = |seen| bonsai_floor(seen, mode);
    let seen = store.note_pq_signatures(id, &[], floor)?;
    let start = PqSigCounter {
        used: floor(seen),
        exact: false,
    };
    store.start_pq_sig_counter(id, start)?;
    Ok(store.pq_sig_counter(id)?.unwrap_or(start))
}

/// The counter a key of `mode` with `seen` signatures outside this store is never below:
/// [`BONSAI_RESTORE_MARGIN`] above them, at most the mode's limit (ycash6 `PQ_BONSAI_RESTORE_MARGIN`).
pub fn bonsai_floor(seen: u64, mode: crate::bonsai::BonsaiMode) -> u64 {
    seen.saturating_add(BONSAI_RESTORE_MARGIN)
        .min(mode.signature_limit())
}

/// Sign the 32-byte sighash `digest` with `key`, counted first in the counter of `store` (the
/// number is on disk before the signature is made; refused without a counter or at the limit of
/// the key's own mode, ycash6's `Limit(key.Mode())`).
/// The one counted path: [`Wallet::sign_bonsai_digest`] signs through it too.
pub fn sign_bonsai_counted(
    store: &Store,
    key: &crate::bonsai::BonsaiKey,
    digest: &[u8; 32],
) -> Result<BonsaiSignature, WalletError> {
    counted_bonsai_signature(store, key, |k| k.sign(digest))
}

fn counted_bonsai_signature(
    store: &Store,
    key: &crate::bonsai::BonsaiKey,
    signer: impl FnOnce(&crate::bonsai::BonsaiKey) -> Result<Vec<u8>, crate::bonsai::SignerFault>,
) -> Result<BonsaiSignature, WalletError> {
    let limit = key.mode().signature_limit();
    // Nothing between here and the signature may give the number back, an error included.
    let number = store.reserve_pq_signature(&key.id(), limit)?;
    let signature = signer(key).map_err(|e| WalletError::Other(e.to_string()))?;
    Ok(BonsaiSignature {
        signature,
        public_key: key.public_key(),
        number,
    })
}

/// The wrapping key, wiped on drop (`Wallet` itself stays `Drop`-free so a test can move its
/// store out).
struct WrapSecret([u8; 32]);

impl Drop for WrapSecret {
    fn drop(&mut self) {
        keys::wipe(&mut self.0);
    }
}

/// YEC `(available, reserved)` zat and YED `(cents, pending cents)`: [`Wallet::spendable_balances`].
pub type SpendableBalances = ((i64, i64), (u64, u64));

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wallet({:?})", self.network)
    }
}

impl Wallet {
    /// Open the wallet at `path` for `network` with the seed of `mnemonic`/`passphrase`.
    /// `birthday` is the height to scan from for a new database (ignored once set).
    pub fn open(
        path: &str,
        network: Network,
        mnemonic: &str,
        passphrase: &str,
        birthday: Option<u64>,
    ) -> Result<Wallet, WalletError> {
        let mut seed = keys::seed_from_mnemonic(mnemonic, passphrase)?;
        let store = Store::open(path);
        let w = store
            .map_err(WalletError::from)
            .and_then(|store| Wallet::from_parts(store, network, &seed, birthday))
            .and_then(|mut w| {
                // The Sapling side, beside the file (`shielded/<stem>/`), from the same seed.
                let account = SaplingAccount::from_seed(&seed, network).map_err(|e| match e {
                    ShieldedKeyError::Key(k) => WalletError::Key(k),
                    other => WalletError::Other(other.to_string()),
                })?;
                let dir = crate::shielded::shielded_dir(std::path::Path::new(path));
                w.shielded = Some(Shielded::open(&dir, network, account)?);
                // The vault activation height the last sync recorded (regtest: the server's).
                let vault = w.vault_activation()?;
                w.set_vault_activation(vault)?;
                Ok(w)
            });
        keys::wipe(&mut seed);
        w
    }

    /// The has-held-YED marker (beta2 item 32; yewd's `yed_held`, the C++ lines' `yedheld`):
    /// written once, never cleared. True once the wallet saw a token of its own at a sync, held a
    /// pending token, or started a mint ([`Wallet::mark_held_yed`]), and for a wallet whose token
    /// history shows one (a wallet synced before the marker existed). A marked wallet refuses a
    /// plain YEC spend of transparent coins on a server without Yellowback
    /// ([`crate::gate::refuse_held_absent`]).
    ///
    /// **What it does not cover** (review YEW-REVIEW-3 L4; the C++ lines' `doc/yellowback.md`,
    /// "What the has-held-YED marker does not cover"): the marker is not derived from the seed. A
    /// wallet restored from its seed and synced only against a server without Yellowback stays
    /// unmarked, so nothing refuses; only the class rule (an own output of exactly `TOKEN_VALUE`
    /// is `HELD`) protects its YED there, and YED on an output of any other value is not
    /// protected. Restore only against a server with Yellowback (README, "What the has-held-YED
    /// marker does not cover").
    pub fn has_held_yed(&self) -> Result<bool, WalletError> {
        Ok(self.store.meta("yed_held")?.as_deref() == Some("1")
            || self.store.ever_held_token()?
            || !self.store.mints()?.is_empty())
    }

    /// Set the has-held-YED marker ([`Wallet::has_held_yed`]); idempotent.
    pub fn mark_held_yed(&self) -> Result<(), WalletError> {
        if self.store.meta("yed_held")?.as_deref() != Some("1") {
            self.store.set_meta("yed_held", "1")?;
        }
        Ok(())
    }

    /// The vault upgrade's activation height recorded by the last sync (`GetChainInfo`; regtest
    /// only takes it, see [`crate::params::signing_branch_id`]), `None` when the server reported
    /// none.
    pub fn vault_activation(&self) -> Result<Option<u64>, WalletError> {
        Ok(Some(self.store.meta_u64("vault_activation_height")?).filter(|h| *h > 0))
    }

    /// Record the vault upgrade's activation height and hand it to the shielded side, whose
    /// Ycash parameters (scan branch check, proposals, builder) then carry the Vault branch from
    /// that height on (finding 58).
    pub fn set_vault_activation(&mut self, vault: Option<u64>) -> Result<(), WalletError> {
        self.store
            .set_meta("vault_activation_height", &vault.unwrap_or(0).to_string())?;
        let upgrades = self.chain_upgrades()?;
        if let Some(sh) = self.shielded.as_mut() {
            sh.set_chain_upgrades(vault, upgrades)?;
        }
        Ok(())
    }

    /// The server's upgrade heights before the vault upgrade that the last sync recorded
    /// (`GetChainInfo`, a `name=height` list; regtest only takes them, see
    /// [`crate::shielded::ycash_network_with_upgrades`]), `None` when the server listed none.
    pub fn chain_upgrades(&self) -> Result<Option<String>, WalletError> {
        Ok(self.store.meta("chain_upgrades")?.filter(|s| !s.is_empty()))
    }

    /// Record the server's upgrade heights ([`Wallet::chain_upgrades`]); the shielded side takes
    /// them with the next [`Wallet::set_vault_activation`].
    pub fn set_chain_upgrades(&mut self, upgrades: Option<String>) -> Result<(), WalletError> {
        self.store
            .set_meta("chain_upgrades", upgrades.as_deref().unwrap_or(""))?;
        Ok(())
    }

    /// The shielded side, or an error for a wallet without one (in-memory test wallets).
    pub fn shielded_mut(&mut self) -> Result<&mut Shielded, WalletError> {
        self.shielded
            .as_mut()
            .ok_or_else(|| WalletError::Other("this wallet has no shielded store".into()))
    }

    /// The shielded side, read-only.
    pub fn shielded(&self) -> Result<&Shielded, WalletError> {
        self.shielded
            .as_ref()
            .ok_or_else(|| WalletError::Other("this wallet has no shielded store".into()))
    }

    /// Open over an existing store (tests use an in-memory one).
    pub fn from_parts(
        store: Store,
        network: Network,
        seed: &[u8],
        birthday: Option<u64>,
    ) -> Result<Wallet, WalletError> {
        let keyring = KeyRing::from_seed(seed)?;
        match store.meta("network")? {
            None => store.set_meta("network", network.chain_name())?,
            Some(n) if n == network.chain_name() => {}
            Some(n) => {
                return Err(WalletError::Other(format!(
                    "wallet file is for network {n}, asked for {}",
                    network.chain_name()
                )))
            }
        }
        if store.meta("birthday")?.is_none() {
            store.set_meta("birthday", &birthday.unwrap_or(0).to_string())?;
        }
        // The primary address must exist so the seed is bound to the file (D-W-7).
        let primary = keyring.key(Chain::External, 0)?;
        match store.meta("primary_hash160")? {
            None => store.set_meta("primary_hash160", &keys::hex(&primary.hash160))?,
            Some(h) if h == keys::hex(&primary.hash160) => {}
            Some(_) => {
                return Err(WalletError::Other(
                    "wallet file belongs to another seed".into(),
                ))
            }
        }
        let wrap_secret = {
            use hmac::{Hmac, KeyInit, Mac};
            let mut m = Hmac::<sha2::Sha256>::new_from_slice(b"yew-wrap").expect("any key length");
            m.update(seed);
            WrapSecret(m.finalize().into_bytes().into())
        };
        let stored_terms = Wallet::stored_pq_terms(&store, network);
        let w = Wallet {
            network,
            store,
            keyring,
            wrap_secret,
            pq_root: crate::pq::PqSeedRoot::from_seed(seed),
            pq_ids: std::sync::Mutex::new(HashMap::new()),
            falcon_ids: std::sync::Mutex::new(HashMap::new()),
            pq_terms: std::sync::Mutex::new(stored_terms),
            terms_refused: std::sync::Mutex::new(None),
            regtest_bonsai_height: std::sync::Mutex::new(None),
            regtest_multisig_height: std::sync::Mutex::new(None),
            regtest_no_deposit_height: std::sync::Mutex::new(None),
            regtest_coinbase_heights: std::sync::Mutex::new((None, None)),
            bonsai_checked: std::sync::Mutex::new(std::collections::HashSet::new()),
            shared_refused: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "share-for-test"))]
            share_from_for_test: std::sync::Mutex::new(None),
            shielded: None,
        };
        w.ensure_gap()?;
        Ok(w)
    }

    /// The birthday height.
    pub fn birthday(&self) -> Result<u64, WalletError> {
        Ok(self.store.meta_u64("birthday")?)
    }

    /// Derive addresses so that both chains have `GAP_LIMIT` unused addresses past the last
    /// used one (plan §3.2 step 1). Returns the rows that were newly created.
    pub fn ensure_gap(&self) -> Result<Vec<AddressRow>, WalletError> {
        let mut created = Vec::new();
        for chain in [Chain::External, Chain::Change] {
            let n = chain.number();
            let last_used = self.store.max_used_index(n)?;
            let want_max = last_used.map(|u| u + GAP_LIMIT).unwrap_or(GAP_LIMIT - 1);
            let have_max = self.store.max_index(n)?;
            let start = have_max.map(|m| m + 1).unwrap_or(0);
            for index in start..=want_max {
                let k = self.keyring.key(chain, index)?;
                let row = AddressRow {
                    chain: n,
                    index,
                    address_s: k.address_s(self.network),
                    address_ye: k.address_ye(self.network),
                    hash160: k.hash160,
                    used: false,
                };
                self.store.insert_address(&row)?;
                created.push(row);
            }
        }
        Ok(created)
    }

    /// Every address row.
    pub fn addresses(&self) -> Result<Vec<AddressRow>, WalletError> {
        Ok(self.store.addresses()?)
    }

    /// The set of own key hashes.
    pub fn own_hashes(&self) -> Result<HashSet<[u8; 20]>, WalletError> {
        Ok(self
            .store
            .addresses()?
            .into_iter()
            .map(|a| a.hash160)
            .collect())
    }

    /// The receive address: the first unused external address. With `reserve`, the one
    /// currently shown is marked used first so the next call shows a fresh one.
    pub fn receive_address(&self, reserve: bool) -> Result<AddressRow, WalletError> {
        if reserve {
            if let Some(cur) = self.store.first_unused(Chain::External.number())? {
                self.store.mark_used(&cur.hash160)?;
                self.ensure_gap()?;
            }
        }
        self.store
            .first_unused(Chain::External.number())?
            .ok_or_else(|| WalletError::Other("no unused external address".into()))
    }

    /// The next change address (first unused on the change chain).
    pub fn change_address(&self) -> Result<AddressRow, WalletError> {
        self.ensure_gap()?;
        self.store
            .first_unused(Chain::Change.number())?
            .ok_or_else(|| WalletError::Other("no unused change address".into()))
    }

    /// The row for an address string in either form, if it is ours.
    pub fn row_for_address(&self, address: &str) -> Result<Option<AddressRow>, WalletError> {
        let a = keys::parse_address(self.network, address)?;
        let h = a.hash();
        Ok(self.store.addresses()?.into_iter().find(|r| r.hash160 == h))
    }

    /// The private key behind an own key hash: HD (re-derived) or imported (unwrapped).
    pub fn key_for_hash(&self, hash160: &[u8; 20]) -> Result<Option<AddressKey>, WalletError> {
        let row = match self
            .store
            .addresses()?
            .into_iter()
            .find(|r| r.hash160 == *hash160)
        {
            Some(r) => r,
            None => return Ok(None),
        };
        if let Some(chain) = row.hd_chain() {
            let k = self.keyring.key(chain, row.index)?;
            if k.hash160 != *hash160 {
                return Err(WalletError::Other(
                    "stored address does not match its derivation".into(),
                ));
            }
            return Ok(Some(k));
        }
        let wrapped = self
            .store
            .imported_key(hash160)?
            .ok_or_else(|| WalletError::Other("imported key missing from store".into()))?;
        let mut secret = crate::store::wrap_key(&self.wrap_secret.0, hash160, &wrapped);
        let sk = secret
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Other("wrapped key length".into()))
            .and_then(|b: [u8; 32]| {
                secp256k1::SecretKey::from_secret_bytes(b)
                    .map_err(|_| WalletError::Other("wrapped key out of range".into()))
            });
        keys::wipe(&mut secret);
        let k = AddressKey::from_secret(sk?);
        if k.hash160 != *hash160 {
            return Err(WalletError::Other(
                "imported key does not match its hash".into(),
            ));
        }
        Ok(Some(k))
    }

    /// The SLH-DSA vault-owner key paired with the external (receive) key at `index`
    /// (quantum plan Q7; spec A-12 derivation): `DerivePQSeed(BIP39 seed, scheme 1, index)`.
    ///
    /// **Pairing rule (YEW).** A mint's token goes to a fresh external P2PKH key (spec §3.6: the
    /// holder is no longer the owner), and its vault owner is the PQ key of the *same index*. So
    /// the owner chain needs no index of its own, no store record, and no separate gap scan: a
    /// restore that finds the external keys finds the owners. The key is re-derived on every use
    /// (it is never stored); [`Wallet::pq_owner_id`] caches the public id.
    pub fn pq_owner_key(&self, index: u32) -> crate::pq::PqKey {
        self.pq_root.slh_key(index)
    }

    /// The owner id of [`Wallet::pq_owner_key`]`(index)`, cached in memory and in the store's
    /// `pq_owners` table (schema v5): an SLH-DSA key generation costs ~68 ms in a dev build, so a
    /// gap-limit set is ~1.4 s the first time and free on every later open. The id is public; a
    /// signing path re-derives the key and checks its id ([`Wallet::pq_key_for_owner`]), so a
    /// stale cache entry can never sign for the wrong owner.
    pub fn pq_owner_id(&self, index: u32) -> crate::pq::PqKeyId {
        let mut cache = self.pq_ids.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = cache.get(&index) {
            return *id;
        }
        let id = match self.store.pq_owner(index) {
            Ok(Some(id)) => id,
            _ => {
                let id = self.pq_root.slh_key(index).id();
                // A failed cache write only costs the derivation again next time.
                let _ = self.store.set_pq_owner(index, &id);
                id
            }
        };
        cache.insert(index, id);
        id
    }

    /// The PQ owner paired with an own external HD key hash (`None` for a change or imported
    /// key, or a hash that is not ours).
    pub fn pq_owner_for_hash(
        &self,
        hash160: &[u8; 20],
    ) -> Result<Option<(u32, crate::pq::PqKeyId)>, WalletError> {
        Ok(self
            .store
            .addresses()?
            .into_iter()
            .find(|r| r.hash160 == *hash160 && r.hd_chain() == Some(Chain::External))
            .map(|r| (r.index, self.pq_owner_id(r.index))))
    }

    /// Every PQ owner this wallet can sign for, with the external key hash it is paired with:
    /// the owner of each derived external address (the gap-scanned set, so a restore sees the
    /// vaults of every used receive key).
    pub fn own_pq_owners(&self) -> Result<HashMap<crate::pq::PqKeyId, [u8; 20]>, WalletError> {
        Ok(self
            .store
            .addresses()?
            .into_iter()
            .filter(|r| r.hd_chain() == Some(Chain::External))
            .map(|r| (self.pq_owner_id(r.index), r.hash160))
            .collect())
    }

    /// The signing key of an own PQ owner, found through its paired external key (and checked
    /// against the id).
    pub fn pq_key_for_owner(
        &self,
        owner: &crate::pq::PqKeyId,
        paired_hash160: &[u8; 20],
    ) -> Result<Option<crate::pq::PqKey>, WalletError> {
        let Some((index, id)) = self.pq_owner_for_hash(paired_hash160)? else {
            return Ok(None);
        };
        if id != *owner {
            return Ok(None);
        }
        let key = self.pq_owner_key(index);
        if key.id() != *owner {
            return Err(WalletError::Other(format!(
                "the cached post-quantum owner of key {index} does not match its key; delete the wallet cache and resync"
            )));
        }
        Ok(Some(key))
    }

    /// The Falcon multisig co-signer key `key` names, from a seed label of its own
    /// ([`crate::pq::PqSeedRoot::cosigner_key`]): no owner or holder key is ever a co-signer key.
    /// Re-derived on every use, never stored.
    pub fn cosigner_key(&self, key: CosignerKeyRef) -> crate::pq::PqKey {
        self.pq_root.cosigner_key(key.index())
    }

    // ---- Bonsai keys (post-quantum scheme 3)

    /// Bonsai keys are made and used on the test networks only.
    fn bonsai_allowed(&self) -> Result<(), WalletError> {
        match self.network {
            Network::Mainnet => Err(WalletError::Other(
                "pqbonsai-not-active: mainnet has no Bonsai".into(),
            )),
            Network::Testnet | Network::Regtest => Ok(()),
        }
    }

    /// The first block that may pay to or spend from a Bonsai address: the network's
    /// ([`Network::pq_first_use_height`]); `None` while it has none, and then nothing does. Regtest
    /// has no height of its own and takes the one it was told.
    pub fn bonsai_first_use_height(&self) -> Option<u64> {
        let compiled = self
            .network
            .pq_first_use_height(crate::params::PqFeature::Bonsai);
        match self.network {
            Network::Regtest => {
                let told = self.regtest_bonsai_height.lock();
                compiled.or(*told.unwrap_or_else(|e| e.into_inner()))
            }
            Network::Mainnet | Network::Testnet => compiled,
        }
    }

    /// Regtest: the node's `-pqbonsaiheight` (`None`: it has none). Refused on the other networks,
    /// whose height is compiled in.
    pub fn set_regtest_bonsai_height(&self, height: Option<u64>) -> Result<(), WalletError> {
        if self.network != Network::Regtest {
            return Err(WalletError::Other(
                "the Bonsai height of this network is not set by hand".into(),
            ));
        }
        *self
            .regtest_bonsai_height
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = height;
        Ok(())
    }

    /// The first block in which this wallet may use Falcon multisig: the network's
    /// ([`Network::pq_first_use_height`]); `None` while it has none, and then multisig is not used.
    /// Regtest has no height of its own and takes the one it was told.
    pub fn multisig_first_use_height(&self) -> Option<u64> {
        let compiled = self
            .network
            .pq_first_use_height(crate::params::PqFeature::Multisig);
        match self.network {
            Network::Regtest => {
                let told = self.regtest_multisig_height.lock();
                compiled.or(*told.unwrap_or_else(|e| e.into_inner()))
            }
            Network::Mainnet | Network::Testnet => compiled,
        }
    }

    /// Regtest: the node's multisig first-use height (`getblockchaininfo.pqfeatures.multisig.useheight`;
    /// `None`: it has none). Refused on the other networks, whose height is compiled in.
    pub fn set_regtest_multisig_height(&self, height: Option<u64>) -> Result<(), WalletError> {
        if self.network != Network::Regtest {
            return Err(WalletError::Other(
                "the multisig height of this network is not set by hand".into(),
            ));
        }
        *self
            .regtest_multisig_height
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = height;
        Ok(())
    }

    /// The PQREADY activation height: this build's table; on regtest the one the last sync's
    /// server listed ([`Wallet::chain_upgrades`]). `None` while the network has none.
    pub fn pqready_height(&self) -> Option<u64> {
        match self.network {
            Network::Mainnet | Network::Testnet => self.network.activation_height("pqready"),
            Network::Regtest => self.chain_upgrades().ok().flatten().and_then(|spec| {
                spec.split(',')
                    .find_map(|u| u.strip_prefix("pqready=")?.parse::<u64>().ok())
            }),
        }
    }

    /// The Sapling no-deposit height: the network's ([`Network::sapling_no_deposit_height`]);
    /// regtest has none of its own and takes the one it was told. `None`: Sapling stays open.
    pub fn sapling_no_deposit_height(&self) -> Option<u64> {
        match self.network {
            Network::Regtest => *self
                .regtest_no_deposit_height
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            Network::Mainnet | Network::Testnet => self.network.sapling_no_deposit_height(),
        }
    }

    /// Refuses unless the block after `tip` accepts value moving into Sapling from the transparent
    /// pools (legacy and post-quantum). Every builder of such a send asks this first: from the
    /// no-deposit height the node refuses it (`bad-txns-sapling-no-deposit`); Sapling to Sapling
    /// stays valid.
    pub fn sapling_deposit_allowed_after(&self, tip: u64) -> Result<(), WalletError> {
        match self.sapling_no_deposit_height() {
            Some(h) if tip.saturating_add(1) >= h => Err(WalletError::Other(format!(
                "{SAPLING_NO_DEPOSIT_TEXT} (from block {h}; bad-txns-sapling-no-deposit)"
            ))),
            _ => Ok(()),
        }
    }

    /// Regtest: the node's `-saplingnodepositheight` (`None`: it has none). Refused on the other
    /// networks, whose height is compiled in.
    pub fn set_regtest_sapling_no_deposit_height(
        &self,
        height: Option<u64>,
    ) -> Result<(), WalletError> {
        if self.network != Network::Regtest {
            return Err(WalletError::Other(
                "the Sapling no-deposit height of this network is not set by hand".into(),
            ));
        }
        *self
            .regtest_no_deposit_height
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = height;
        Ok(())
    }

    /// Steps 1 and 2 of the post-quantum coinbase rule: the network's
    /// ([`Network::pq_coinbase_heights`]). Regtest: the heights it was told; step 1 is PQREADY's
    /// height when not told (the node's default), step 2 none.
    pub fn pq_coinbase_heights(&self) -> (Option<u64>, Option<u64>) {
        match self.network {
            Network::Regtest => {
                let (step1, step2) = *self
                    .regtest_coinbase_heights
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                (step1.or(self.pqready_height()), step2)
            }
            Network::Mainnet | Network::Testnet => self.network.pq_coinbase_heights(),
        }
    }

    /// Regtest: the node's `-pqcoinbaseheight` and `-pqcoinbaseonlyheight` (`None`: not set).
    /// Refused on the other networks, whose heights are compiled in.
    pub fn set_regtest_pq_coinbase_heights(
        &self,
        step1: Option<u64>,
        step2: Option<u64>,
    ) -> Result<(), WalletError> {
        if self.network != Network::Regtest {
            return Err(WalletError::Other(
                "the coinbase heights of this network are not set by hand".into(),
            ));
        }
        *self
            .regtest_coinbase_heights
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (step1, step2);
        Ok(())
    }

    /// Refuses unless the block after `tip` may hold a payment to a Bonsai address or a spend from
    /// one. Every builder asks this before it selects a coin or counts a signature: a coin paid
    /// there earlier cannot be spent, and a spend made earlier uses up signatures for nothing.
    pub fn bonsai_usable_after(&self, tip: u64) -> Result<(), WalletError> {
        self.bonsai_allowed()?;
        let next = tip.saturating_add(1);
        match self.bonsai_first_use_height() {
            Some(first) if next >= first => Ok(()),
            Some(first) => Err(WalletError::Other(format!(
                "pqbonsai-not-active: Bonsai addresses can be used from block {first} on, the next block is {next}"
            ))),
            None => Err(WalletError::Other(
                "pqbonsai-not-active: Bonsai addresses cannot be used on this network yet".into(),
            )),
        }
    }

    /// The id of the Bonsai key paired with the external key at `index`, the pairing rule of
    /// [`Wallet::pq_owner_key`]. Cached in the store, as the key is not free to make; signing makes
    /// the key again and checks it.
    pub fn bonsai_key_id(&self, index: u32) -> Result<crate::pq::PqKeyId, WalletError> {
        self.bonsai_allowed()?;
        let cache = format!("bonsai_id:{index}");
        let stored = self.store.meta(&cache)?.and_then(|h| keys::unhex(&h).ok());
        if let Some(id) = stored.and_then(|b| crate::pq::PqKeyId::from_bytes(&b)) {
            if id.scheme == crate::pq::SCHEME_BONSAI {
                return Ok(id);
            }
        }
        let id = crate::bonsai::BonsaiKey::derive(&self.pq_root, index).id();
        self.store.set_meta(&cache, &keys::hex(&id.to_bytes()))?;
        Ok(id)
    }

    /// What a cached Bonsai id that is not its key's is answered with. Not "delete the cache": a
    /// new file also forgets what the key signed and never confirmed.
    fn wrong_cached_bonsai_id(index: u32) -> WalletError {
        WalletError::Other(format!(
            "the cached Bonsai id of key {index} does not match its key: the wallet file is damaged. Restore it from a backup, or from the phrase after its Bonsai coins were moved"
        ))
    }

    /// The Bonsai address (`tqb…`/`rqb…`) of [`Wallet::bonsai_key_id`]. Not to be shown before the
    /// block [`Wallet::bonsai_first_use_height`]: a coin sent there earlier cannot be spent. The
    /// cached id is checked against the key here, once for each open wallet: an address of a
    /// changed cache would be one the wallet cannot spend from.
    pub fn bonsai_address(&self, index: u32) -> Result<String, WalletError> {
        let id = self.bonsai_key_id(index)?;
        let mut checked = self
            .bonsai_checked
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !checked.contains(&index) {
            if crate::bonsai::BonsaiKey::derive(&self.pq_root, index).id() != id {
                return Err(Wallet::wrong_cached_bonsai_id(index));
            }
            checked.insert(index);
        }
        drop(checked);
        keys::encode_pq_yec(self.network, &id)
            .ok_or_else(|| WalletError::Other("no Bonsai address on this network".into()))
    }

    /// Every own Bonsai key id with the index of the external key it is paired with (the
    /// gap-scanned set, so a restore finds the coins of every used receive key).
    pub fn own_bonsai_keys(&self) -> Result<HashMap<crate::pq::PqKeyId, u32>, WalletError> {
        self.store
            .addresses()?
            .into_iter()
            .filter(|r| r.hd_chain() == Some(Chain::External))
            .map(|r| Ok((self.bonsai_key_id(r.index)?, r.index)))
            .collect()
    }

    /// [`bonsai_floor`] of the wallet's own keys, which are all regular ([`BonsaiKey::derive`]).
    ///
    /// [`BonsaiKey::derive`]: crate::bonsai::BonsaiKey::derive
    fn bonsai_floor(seen: u64) -> u64 {
        bonsai_floor(seen, crate::bonsai::BonsaiMode::Regular)
    }

    /// Whether input `index` of `tx` counts as a signature of the own Bonsai key `id`, whose public
    /// key and signature (with its hash type) the input carries. `amount` is the spent coin's, from
    /// a transaction whose id was computed here, or `None`.
    ///
    /// It counts unless it is proven not to be one: its length is not a signature's, or it does not
    /// verify over the input's own digest. What cannot be checked counts (an unknown coin, a
    /// shielded part, another hash type): a count too many wastes one signature of the key, a count
    /// too few can lose money.
    fn bonsai_signature_counts(
        id: &crate::pq::PqKeyId,
        tx: &crate::tx::Transaction,
        index: usize,
        (sig, pk): (&[u8], &[u8]),
        amount: Option<i64>,
    ) -> bool {
        let Some((hash_type, sig)) = sig.split_last() else {
            return false;
        };
        if sig.len() != crate::pq::sig_size(crate::pq::SCHEME_BONSAI) {
            return false;
        }
        let plain = crate::tx::Transaction::new_v4();
        let checkable = u32::from(*hash_type) == crate::params::SIGHASH_ALL
            && (tx.header, tx.version_group_id) == (plain.header, plain.version_group_id);
        let (Some(amount), true, Some(script)) = (amount, checkable, crate::pq::pqpkh_script(id))
        else {
            return true;
        };
        for branch in crate::params::UPGRADES_AFTER_CANOPY {
            let hash_type = crate::params::SIGHASH_ALL;
            let Ok(digest) = tx.sighash(index, &script, amount, hash_type, branch) else {
                return true;
            };
            if crate::bonsai::verify(pk, sig, &digest) == Ok(true) {
                return true;
            }
        }
        false
    }

    /// Remember every signature of an own Bonsai key that `txs` carry (each with its id), and lift
    /// the counters that exist. To be called with every transaction the wallet is shown, confirmed
    /// or not, in any order and any number of times: a signature seen once is counted for good,
    /// and once. `amount_of` is the value of a coin, known from a transaction whose id was computed
    /// from its bytes (never a server's word), or `None`. Outside `Store::atomically`.
    pub fn note_bonsai_signatures(
        &self,
        txs: &[(&crate::tx::Transaction, [u8; 32])],
        amount_of: &dyn Fn(&crate::tx::OutPoint) -> Option<i64>,
    ) -> Result<(), WalletError> {
        if self.network == Network::Mainnet {
            return Ok(());
        }
        let mut own: Option<HashMap<crate::pq::PqKeyId, u32>> = None;
        let mut marks: HashMap<crate::pq::PqKeyId, Vec<[u8; 32]>> = HashMap::new();
        for (tx, _) in txs {
            for (index, input) in tx.vin.iter().enumerate() {
                let Some((sig, pk)) = crate::pq::parse_pqpkh_script_sig(&input.script_sig) else {
                    continue;
                };
                if pk.len() != crate::bonsai::PUBLIC_KEY_SIZE {
                    continue;
                }
                let id = crate::pq::PqKeyId::of(crate::pq::SCHEME_BONSAI, &pk);
                let own = match &own {
                    Some(own) => own,
                    None => own.insert(self.own_bonsai_keys()?),
                };
                if !own.contains_key(&id) {
                    continue;
                }
                let amount = amount_of(&input.prevout);
                if Wallet::bonsai_signature_counts(&id, tx, index, (&sig, &pk), amount) {
                    let mark = crate::tx::blake2b_256(b"YEW_BonsaiSigSee", &sig);
                    marks.entry(id).or_default().push(mark);
                }
            }
        }
        for (id, marks) in marks {
            self.store
                .note_pq_signatures(&id, &marks, Wallet::bonsai_floor)?;
        }
        Ok(())
    }

    /// Start the signature counter of the own key `id`, or raise it: call this after each complete
    /// read of the key's history, outside `Store::atomically`. Until the first call the key does
    /// not sign. `txs` are transactions to note first, as [`Wallet::note_bonsai_signatures`] does
    /// with no coin known.
    ///
    /// The count is never below [`BONSAI_RESTORE_MARGIN`] above the key's signatures the wallet was
    /// ever shown. A phrase that is new looks like one restored, so every key starts this way and
    /// none is `exact`.
    pub fn start_bonsai_counter(
        &self,
        id: &crate::pq::PqKeyId,
        txs: &[crate::tx::Transaction],
    ) -> Result<PqSigCounter, WalletError> {
        self.bonsai_allowed()?;
        if !self.own_bonsai_keys()?.contains_key(id) {
            return Err(WalletError::Other("not a Bonsai key of this wallet".into()));
        }
        // a transaction without an id of its own (a shielded part was cut off) still has its signatures
        let with_ids: Vec<(&crate::tx::Transaction, [u8; 32])> = txs
            .iter()
            .map(|tx| (tx, tx.txid().unwrap_or_default()))
            .collect();
        self.note_bonsai_signatures(&with_ids, &|_| None)?;
        let seen = self
            .store
            .note_pq_signatures(id, &[], Wallet::bonsai_floor)?;
        let start = PqSigCounter {
            used: Wallet::bonsai_floor(seen),
            exact: false,
        };
        self.store.start_pq_sig_counter(id, start)?;
        // Another copy of the wallet signed, or this file is an older one: one statement lifts it.
        self.store
            .note_pq_signatures(id, &[], Wallet::bonsai_floor)?;
        Ok(self.store.pq_sig_counter(id)?.unwrap_or(start))
    }

    /// Refuses unless the own Bonsai key `id` has `wanted` signatures left: asked before the first
    /// input of a transaction is signed, so that a refusal at a later one has not used up the
    /// signatures of those before it.
    pub fn bonsai_signatures_left(
        &self,
        id: &crate::pq::PqKeyId,
        wanted: usize,
    ) -> Result<(), WalletError> {
        // the wallet's own keys are all regular (`BonsaiKey::derive`)
        bonsai_signatures_left_in(&self.store, id, crate::bonsai::BonsaiMode::Regular, wanted)
    }

    /// Sign the 32-byte sighash `digest` with the own Bonsai key `id`, for the block after `tip`:
    /// the signature (no hashtype), the public key, and the signature's number, which is on disk
    /// before the signature is made. Refused, and nothing counted, before Bonsai's first block.
    pub fn sign_bonsai_digest(
        &self,
        id: &crate::pq::PqKeyId,
        digest: &[u8; 32],
        tip: u64,
    ) -> Result<BonsaiSignature, WalletError> {
        self.sign_bonsai_with(id, tip, |key| key.sign(digest))
    }

    /// [`Wallet::sign_bonsai_digest`] with the signer given (a test looks at the store from there).
    fn sign_bonsai_with(
        &self,
        id: &crate::pq::PqKeyId,
        tip: u64,
        signer: impl FnOnce(&crate::bonsai::BonsaiKey) -> Result<Vec<u8>, crate::bonsai::SignerFault>,
    ) -> Result<BonsaiSignature, WalletError> {
        self.bonsai_usable_after(tip)?;
        let index = *self
            .own_bonsai_keys()?
            .get(id)
            .ok_or_else(|| WalletError::Other("not a Bonsai key of this wallet".into()))?;
        let key = crate::bonsai::BonsaiKey::derive(&self.pq_root, index);
        if key.id() != *id {
            return Err(Wallet::wrong_cached_bonsai_id(index));
        }
        counted_bonsai_signature(&self.store, &key, signer)
    }

    /// Sign input `index` of `tx` (no shielded part), which spends a coin of `amount` zat at the own
    /// Bonsai `script_pubkey`, `SIGHASH_ALL` under `branch_id`, the branch of the block after `tip`,
    /// and set its scriptSig. Refused before Bonsai's first block
    /// ([`Wallet::bonsai_usable_after`]).
    pub fn sign_bonsai_input(
        &self,
        tx: &mut crate::tx::Transaction,
        index: usize,
        script_pubkey: &[u8],
        amount: i64,
        tip: u64,
        branch_id: u32,
    ) -> Result<(), WalletError> {
        self.bonsai_usable_after(tip)?;
        if !crate::params::pq_active(branch_id) {
            return Err(WalletError::Other(
                "pqbonsai-not-active: the next block has no post-quantum signatures".into(),
            ));
        }
        let id = crate::pq::pq_coin_of(script_pubkey)
            .filter(|id| id.scheme == crate::pq::SCHEME_BONSAI)
            .ok_or_else(|| WalletError::Other("the coin is not a Bonsai coin".into()))?;
        let hash_type = crate::params::SIGHASH_ALL;
        let digest = tx.sighash(index, script_pubkey, amount, hash_type, branch_id)?;
        let mut s = self.sign_bonsai_digest(&id, &digest, tip)?;
        s.signature.push(hash_type as u8);
        tx.vin[index].script_sig =
            crate::pq::pqpkh_script_sig(&s.signature, &s.public_key).map_err(TxError::from)?;
        Ok(())
    }

    // ---- Falcon YED holders (TOK-PQ)

    /// The Falcon (scheme 2) YED holder id paired with the HD address `row` (`None` for an
    /// imported key, which has no seed-derived pair), cached in memory and in the store's
    /// `pq_holders` table (a Falcon key generation is ~10 ms; the gap-limit set is derived once
    /// per wallet). The id is public; [`Wallet::falcon_key_for_id`] re-derives and checks it.
    pub fn falcon_holder_id(&self, row: &AddressRow) -> Option<crate::pq::PqKeyId> {
        let idx = falcon_holder_index(row.hd_chain()?, row.index)?;
        let mut cache = self.falcon_ids.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = cache.get(&idx) {
            return Some(*id);
        }
        let id = match self.store.pq_holder(idx) {
            Ok(Some(id)) if id.scheme == crate::pq::SCHEME_FN_DSA_512 => id,
            _ => {
                let id = self.pq_root.falcon_key(idx).id();
                // A failed cache write only costs the derivation again next time.
                let _ = self.store.set_pq_holder(idx, &id);
                id
            }
        };
        cache.insert(idx, id);
        Some(id)
    }

    /// The Falcon holder address (53 characters, `yb…`/`yt…`/`yr…`) paired with `row`.
    pub fn falcon_holder_address(&self, row: &AddressRow) -> Option<String> {
        keys::encode_pq_yellowback(self.network, &self.falcon_holder_id(row)?)
    }

    /// The address `row` receives YED at, and whether it is the Falcon holder (TOK-PQ): once
    /// Falcon is in force for the next block ([`Wallet::falcon_now`]; mainnet and testnet from the
    /// first block) the 53-character Falcon holder paired with an HD key, the only YED holder a
    /// sender's node accepts (`bad-yed-holder`); before it, or for an imported key (no Falcon
    /// pair), the key's 35-character P2PKH `yb…`/`yt…`/`yr…` form. The one rule every shell
    /// (the app's `api`, the browser's `yew-web-core`) shows and hands out.
    pub fn yed_receive_address(&self, row: &AddressRow) -> (String, bool) {
        let falcon = if self.falcon_now() {
            self.falcon_holder_address(row)
        } else {
            None
        };
        match falcon {
            Some(a) => (a, true),
            None => (row.address_ye.clone(), false),
        }
    }

    /// Every own Falcon holder id with the HD address row it is paired with (the gap-scanned
    /// set of both chains, so a restore finds the YED of every derived key).
    pub fn own_falcon_holders(
        &self,
    ) -> Result<HashMap<crate::pq::PqKeyId, AddressRow>, WalletError> {
        Ok(self
            .store
            .addresses()?
            .into_iter()
            .filter_map(|r| Some((self.falcon_holder_id(&r)?, r)))
            .collect())
    }

    /// [`Wallet::own_falcon_holders`] when `tx` pays any `TX_PQPKH` (else empty: no Falcon key
    /// is derived for a transaction that cannot pay one).
    pub fn own_falcon_holders_for(
        &self,
        tx: &crate::tx::Transaction,
    ) -> Result<HashMap<crate::pq::PqKeyId, AddressRow>, WalletError> {
        if tx
            .vout
            .iter()
            .any(|o| crate::pq::pqpkh_of(&o.script_pubkey).is_some())
        {
            self.own_falcon_holders()
        } else {
            Ok(HashMap::new())
        }
    }

    /// The signing key of an own Falcon holder id: found through its paired address row,
    /// re-derived, and checked against the id (`None` when the id is not this wallet's).
    pub fn falcon_key_for_id(
        &self,
        id: &crate::pq::PqKeyId,
    ) -> Result<Option<crate::pq::PqKey>, WalletError> {
        if id.scheme != crate::pq::SCHEME_FN_DSA_512 {
            return Ok(None);
        }
        let Some(row) = self.own_falcon_holders()?.remove(id) else {
            return Ok(None);
        };
        let idx = falcon_holder_index(row.hd_chain().expect("HD row"), row.index)
            .expect("an HD row with a holder id has a holder index");
        let key = self.pq_root.falcon_key(idx);
        if key.id() != *id {
            return Err(WalletError::Other(format!(
                "the cached Falcon holder of key {idx} does not match its key; delete the wallet cache and resync"
            )));
        }
        Ok(Some(key))
    }

    /// The YED holder output for an own fresh key `row` under the holder rule of the block the
    /// transaction will be mined in (`falcon`: TOK-PQ in force): the Falcon `TX_PQPKH` paired
    /// with `row` once Falcon is active (the default holder from day one on mainnet), a P2PKH
    /// to `row` before it (regtest/devnet pre-Falcon only).
    pub fn yed_holder_script(
        &self,
        row: &AddressRow,
        falcon: bool,
    ) -> Result<Vec<u8>, WalletError> {
        if !falcon {
            return Ok(crate::script::p2pkh_script(&row.hash160));
        }
        let id = self.falcon_holder_id(row).ok_or_else(|| {
            WalletError::Other("an imported key has no Falcon holder pair".into())
        })?;
        Ok(crate::pq::pqpkh_script(&id).expect("scheme 2 is registered"))
    }

    /// True when `script` pays this wallet as a YED holder: a P2PKH to an own key, or a
    /// `TX_PQPKH` to an own Falcon holder id (in `falcon`, from [`Wallet::own_falcon_holders`]).
    pub fn is_own_holder_script(
        script: &[u8],
        own: &HashSet<[u8; 20]>,
        falcon: &HashMap<crate::pq::PqKeyId, AddressRow>,
    ) -> bool {
        if let Some(h) = crate::script::p2pkh_hash(script) {
            return own.contains(&h);
        }
        crate::pq::pqpkh_of(script).is_some_and(|id| falcon.contains_key(&id))
    }

    /// The server's post-quantum terms as last read and accepted ([`Wallet::note_server_params`]);
    /// before any server has answered, [`PqTerms::default_for`] the network.
    ///
    /// **Mainnet and testnet: Falcon from day one** (owner decision 2026-10-10: `pqFalconHeight
    /// = 0`, [`crate::params::PQ_FALCON_HEIGHT_MAINNET`]). The expectation is compiled in and
    /// *checked*, not asserted over the server's answer: the offline default already says Falcon
    /// is active (so a YED holder is a Falcon key from the first block: receive address, change,
    /// mint tokens), and a server reporting another activation is refused
    /// ([`crate::build::terms::check_falcon_activation`]), leaving these terms unchanged. Regtest
    /// follows the server (`-pqfalconheight`), so the P2PKH holder paths stay testable before
    /// Falcon.
    ///
    /// [`PqTerms::default_for`]: crate::build::terms::PqTerms::default_for
    pub fn pq_terms(&self) -> crate::build::terms::PqTerms {
        *self.pq_terms.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Why the last server's post-quantum terms were refused, if they were.
    pub fn terms_refused(&self) -> Option<String> {
        self.terms_refused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// A server refused a send because it shares one post-quantum signature
    /// (`build::pq_send::answer_refusal`). Kept in memory while the wallet is open: no later
    /// send shares, whatever the first-use height, so the next preview shows the fee the server
    /// will take.
    pub fn note_shared_refused(&self) {
        self.shared_refused
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`Wallet::note_shared_refused`] was called on this open wallet.
    pub fn shared_refused(&self) -> bool {
        self.shared_refused
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Tests only (the crate's own, and the shells' through the `share-for-test` feature, which no
    /// release build enables; so are the two setters below): take `height` as the first-use height
    /// of shared signatures. No network has one.
    #[cfg(any(test, feature = "share-for-test"))]
    pub fn set_share_from_for_test(&self, height: Option<u64>) {
        *self
            .share_from_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = height;
    }

    #[cfg(any(test, feature = "share-for-test"))]
    pub(crate) fn share_from_for_test(&self) -> Option<u64> {
        *self
            .share_from_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Set the post-quantum terms directly (unit tests of the builders, and of the shells through
    /// the `share-for-test` feature).
    #[cfg(any(test, feature = "share-for-test"))]
    pub fn set_pq_terms_for_test(&self, t: crate::build::terms::PqTerms) {
        *self.pq_terms.lock().unwrap_or_else(|e| e.into_inner()) = t;
    }

    /// Set the fee guard's reference price directly, as an established one (unit tests of the
    /// builders, and of the shells through the `share-for-test` feature): `PRICE_MIN_OBSERVATIONS`
    /// days ending today at that price.
    #[cfg(any(test, feature = "share-for-test"))]
    pub fn set_fee_reference_for_test(&self, price_micro_usd: i64) {
        let today = unix_day();
        let mut o = crate::build::terms::PriceObservations::default();
        for d in 0..crate::build::terms::PRICE_MIN_OBSERVATIONS as i64 {
            o.obs.push((today - d, price_micro_usd));
        }
        o.reference = price_micro_usd;
        self.store.set_meta(FEE_PRICES_KEY, &o.encode()).unwrap();
    }

    /// TOK-PQ is in force for the next block as far as this wallet knows (the last synced tip
    /// and the server's terms): its YED receive address is then its Falcon holder address.
    pub fn falcon_now(&self) -> bool {
        let tip = self.store.meta_u64("last_synced_height").unwrap_or(0);
        self.pq_terms().falcon_at(tip + 1)
    }

    /// Remember the post-quantum terms of a `GetYellowbackInfo.params` (rpcversion 7); refused
    /// (and nothing remembered) when they are missing or out of bounds, or (mainnet, testnet) when
    /// the Falcon activation is not this build's.
    pub fn note_server_params(
        &self,
        p: Option<&crate::net::rpc::YellowbackParams>,
    ) -> Result<crate::build::terms::PqTerms, crate::build::mint::MintError> {
        let read = p
            .ok_or_else(|| crate::build::mint::MintError::Inconsistent {
                what: "GetYellowbackInfo carries no params".into(),
            })
            .and_then(|p| crate::build::terms::pq_terms(p, self.network));
        *self.terms_refused.lock().unwrap_or_else(|e| e.into_inner()) =
            read.as_ref().err().map(|e| e.to_string());
        let t = read?;
        *self.pq_terms.lock().unwrap_or_else(|e| e.into_inner()) = t;
        // review YEW-REVIEW-5 M1: one report a day into the rolling window the fee guard's
        // reference price is the median of (a failed write only skips this report)
        self.observe_fee_price(unix_day(), t.price_micro_usd);
        // Remembered for an offline open (the receive address, the CLI): a failed write only
        // costs the default until the next server answer.
        let _ = self.store.set_meta(
            "pq_terms",
            &format!(
                "{} {} {} {} {} {} {} {}",
                t.fee_rate_zat_per_kb,
                t.falcon_height.map(|h| h as i64).unwrap_or(-1),
                u8::from(t.falcon_active),
                t.yed_rate_zat_per_kb,
                t.floor_rate_zat_per_kb,
                t.flat_zat,
                t.max_fee_zat,
                t.price_micro_usd
            ),
        );
        Ok(t)
    }

    /// The YEC price reports the fee guard's reference rests on (review YEW-REVIEW-5 M1).
    pub fn fee_prices(&self) -> crate::build::terms::PriceObservations {
        self.store
            .meta(FEE_PRICES_KEY)
            .ok()
            .flatten()
            .map(|v| crate::build::terms::PriceObservations::parse(&v))
            .unwrap_or_default()
    }

    /// Record a server's reported YEC price for `today` ([`crate::build::terms::PriceObservations::observe`]).
    pub(crate) fn observe_fee_price(&self, today: i64, price_micro_usd: i64) {
        let mut o = self.fee_prices();
        if o.observe(today, price_micro_usd) {
            let _ = self.store.set_meta(FEE_PRICES_KEY, &o.encode());
        }
    }

    /// Step 2c's retry state (review YEW-REVIEW-5 L1): per creating transaction that could not be
    /// fetched, the failures so far and the Unix time it is asked for again.
    pub(crate) fn provenance_backoff(&self) -> std::collections::HashMap<[u8; 32], (u32, i64)> {
        let mut m = std::collections::HashMap::new();
        if let Ok(Some(v)) = self.store.meta(PROVENANCE_BACKOFF_KEY) {
            for e in v.split(',').filter(|e| !e.is_empty()) {
                let mut f = e.split(':');
                if let (Some(t), Some(n), Some(at)) = (f.next(), f.next(), f.next()) {
                    if let (Ok(t), Ok(n), Ok(at)) =
                        (crate::tx::txid_from_hex(t), n.parse(), at.parse())
                    {
                        m.insert(t, (n, at));
                    }
                }
            }
        }
        m
    }

    /// Store step 2c's retry state.
    pub(crate) fn set_provenance_backoff(
        &self,
        m: &std::collections::HashMap<[u8; 32], (u32, i64)>,
    ) -> Result<(), WalletError> {
        let mut v: Vec<String> = m
            .iter()
            .map(|(t, (n, at))| format!("{}:{n}:{at}", crate::tx::txid_hex(t)))
            .collect();
        v.sort();
        self.store.set_meta(PROVENANCE_BACKOFF_KEY, &v.join(","))?;
        Ok(())
    }

    /// Forget step 2c's retry state, so the next sync asks for every held coin's creating
    /// transaction at once (on a server change: another server may answer).
    pub fn reset_provenance_backoff(&self) -> Result<(), WalletError> {
        self.store.set_meta(PROVENANCE_BACKOFF_KEY, "")?;
        Ok(())
    }

    /// The fee guard's reference today: the median of the window's reports and how many days
    /// reported (0 = none yet).
    pub fn fee_reference(&self) -> crate::build::terms::FeeReference {
        self.fee_prices().reference_on(unix_day())
    }

    /// Forget every YEC price report (review YEW-REVIEW-5 M1: the way out of a reference a
    /// server poisoned): the guard is then as on first use, flagging every fee above 0.1 YEC
    /// until three days have reported again.
    pub fn reset_fee_reference(&self) -> Result<(), WalletError> {
        self.store.set_meta(
            FEE_PRICES_KEY,
            &crate::build::terms::PriceObservations::default().encode(),
        )?;
        Ok(())
    }

    /// [`crate::build::terms::guard_fee`] on this wallet's terms and reference price.
    pub fn guard_fee(
        &self,
        kind: crate::build::terms::FeeKind,
        fee: i64,
        size: usize,
        conventional: i64,
        id: &str,
    ) -> Result<crate::build::terms::FeeGuard, WalletError> {
        crate::build::terms::guard_fee(
            &self.pq_terms(),
            self.fee_reference(),
            kind,
            fee,
            size,
            conventional,
            id,
        )
    }

    /// The terms [`Wallet::note_server_params`] last remembered in the store, else
    /// [`crate::build::terms::PqTerms::default_for`] the network. On mainnet and testnet the
    /// Falcon activation is always the compiled one (a value an older build stored from a server
    /// it did not check is not believed).
    fn stored_pq_terms(store: &Store, network: Network) -> crate::build::terms::PqTerms {
        let dflt = crate::build::terms::PqTerms::default_for(network);
        let Some(mut t) = Wallet::stored_pq_terms_raw(store) else {
            return dflt;
        };
        if network.pq_falcon_height().is_some()
            && (t.falcon_height, t.falcon_active) != (dflt.falcon_height, dflt.falcon_active)
        {
            t.falcon_height = dflt.falcon_height;
            t.falcon_active = dflt.falcon_active;
        }
        t
    }

    /// The stored terms as written. A value written before rpcversion 8 (three fields) reads
    /// with the default rates for the rest.
    fn stored_pq_terms_raw(store: &Store) -> Option<crate::build::terms::PqTerms> {
        let v = store.meta("pq_terms").ok()??;
        let mut it = v.split(' ');
        let rate: i64 = it.next()?.parse().ok()?;
        let height: i64 = it.next()?.parse().ok()?;
        let active: u8 = it.next()?.parse().ok()?;
        let d = crate::build::terms::PqTerms::default();
        let mut next =
            |dflt: i64| -> i64 { it.next().and_then(|x| x.parse().ok()).unwrap_or(dflt) };
        let floor = crate::params::RELAY_FLOOR_ZAT_PER_KB;
        let yed = next(d.yed_rate_zat_per_kb).max(floor);
        let floor_rate = next(d.floor_rate_zat_per_kb).max(floor);
        let flat = next(d.flat_zat).clamp(crate::params::FEE_ZAT, crate::params::MAX_FLAT_ZAT);
        let cap = next(d.max_fee_zat).clamp(flat, crate::params::MAX_YED_TX_FEE_ZAT);
        let price = next(0).clamp(0, crate::params::PRICE_MAX_MICRO_USD);
        Some(crate::build::terms::PqTerms {
            // review YEW-REVIEW-3 M1: a stored rate is held to the same limits as a server's
            fee_rate_zat_per_kb: rate
                .max(floor)
                .min(crate::params::MAX_PLAIN_FEE_RATE_ZAT_PER_KB),
            yed_rate_zat_per_kb: yed.min(crate::params::MAX_YED_FEE_RATE_ZAT_PER_KB),
            floor_rate_zat_per_kb: floor_rate,
            flat_zat: flat,
            max_fee_zat: cap,
            falcon_height: u64::try_from(height).ok(),
            falcon_active: active != 0,
            price_micro_usd: price,
        })
    }

    /// Export the WIF of an own address (D-W-11).
    pub fn export_wif(&self, address: &str) -> Result<String, WalletError> {
        let row = self.row_for_address(address)?.ok_or_else(|| {
            WalletError::Other(format!("{address} is not an address of this wallet"))
        })?;
        let k = self
            .key_for_hash(&row.hash160)?
            .ok_or_else(|| WalletError::Other("no key".into()))?;
        Ok(k.wif(self.network))
    }

    /// Import a WIF as a watch-and-spend key outside the HD tree (D-W-11). Returns its row.
    /// The key is *not* covered by the seed backup; the caller says so to the user.
    pub fn import_wif(&self, wif: &str) -> Result<AddressRow, WalletError> {
        let k = keys::decode_wif(self.network, wif)?;
        let mut secret = k.secret.to_secret_bytes();
        let wrapped = crate::store::wrap_key(&self.wrap_secret.0, &k.hash160, &secret);
        keys::wipe(&mut secret);
        self.store.insert_imported_key(&k.hash160, &wrapped)?;
        let row = AddressRow {
            chain: CHAIN_IMPORTED,
            index: 0,
            address_s: k.address_s(self.network),
            address_ye: k.address_ye(self.network),
            hash160: k.hash160,
            used: true,
        };
        self.store.insert_address(&row)?;
        Ok(row)
    }

    /// The balances (plan §3.4) from the stored classes and the last sync's price. Locked
    /// outputs (inputs of the wallet's own unconfirmed transactions) are in neither balance:
    /// what they become is shown as pending until the spend confirms.
    pub fn balances(&self) -> Result<Balances, WalletError> {
        let utxos = self.store.utxos()?;
        let spendable = self.spendable_utxos()?;
        let ((yec_zat, yec_reserved_zat), (yed_cents, yed_pending_cents)) =
            Self::spendable_balances_of(&spendable);
        let mut yec_pending_zat = 0;
        for (txid, _, _) in self.store.pending_txs()? {
            let pending_tokens: HashSet<u32> = utxos
                .iter()
                .filter(|u| u.outpoint.txid == txid)
                .map(|u| u.outpoint.n)
                .collect();
            for (n, value, _) in self.store.own_outputs_of(&txid)? {
                if !pending_tokens.contains(&n) {
                    yec_pending_zat += value;
                }
            }
        }
        let price = self.store.meta_u64("price_micro_usd")?;
        let mut pq: Vec<&Utxo> = spendable
            .iter()
            .filter(|u| u.class == coins::UtxoClass::PqOwned)
            .collect();
        pq.sort_by_key(|u| (u.height, u.outpoint.txid, u.outpoint.n));
        let mut yec_pq_by_scheme = crate::build::any_to_any::TypeSplit::default();
        for u in &pq {
            yec_pq_by_scheme.add(&u.script, u.value);
        }
        Ok(Balances {
            yec_pq_by_scheme,
            yec_pq_zat: coins::pq_yec_balance(&spendable),
            pq_coins: pq.iter().map(|u| u.outpoint).collect(),
            yec_zat,
            yec_reserved_zat,
            yec_pending_zat,
            yed_cents,
            yed_pending_cents,
            price_micro_usd: if price > 0 { Some(price as i64) } else { None },
        })
    }

    // ---- Yellowback operations (plan §3.4, W4). Each takes the connected clients and the
    // last sync's `tip` / `branch_id`; every broadcast runs both gate layers (D-W-5).

    /// `mint_estimate(cents, lockBlocks)`: what the Mint screen shows, checked against the
    /// network's rules at `tip` (audit G-1); nothing is signed.
    pub async fn mint_estimate(
        &self,
        validator: &mut Validator,
        cents: u64,
        lock_blocks: u32,
        tip: u64,
        source: mint::MintSource,
    ) -> Result<MintEstimate, WalletError> {
        let yb = validator.client_mut().ok_or(GateError::YellowbackAbsent)?;
        mint::estimate(self, yb, cents, lock_blocks, tip, source).await
    }

    /// `mint_start(...)`: bundle, carrier funding transaction, the `mints` row. With
    /// `confirmed`, the terms must equal the estimate the user confirmed (audit G-2). Returns
    /// the `mint_id` to pass to [`Wallet::mint_finish`] once a sync has seen the carrier confirm.
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_start(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        cents: u64,
        lock_blocks: u32,
        confirmed: Option<&ConfirmedTerms>,
        tip: u64,
        branch_id: u32,
        source: mint::MintSource,
    ) -> Result<i64, WalletError> {
        mint::start(
            self,
            client,
            validator,
            cents,
            lock_blocks,
            confirmed,
            tip,
            branch_id,
            source,
        )
        .await
    }

    /// `mint_finish(mintId)`: the MINT (or, for a claim row, the CLAIM) over the confirmed
    /// carrier. The row must be `CarrierConfirmed` (the sync loop advances it). A main fee above
    /// what the start accepted is refused with a new acknowledgement, which `accept_unusual_fee`
    /// passes back (review YEW-REVIEW-5 M2).
    pub async fn mint_finish(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        mint_id: i64,
        tip: u64,
        branch_id: u32,
        accept_unusual_fee: Option<&str>,
    ) -> Result<Finished, WalletError> {
        mint::finish(
            self,
            client,
            validator,
            mint_id,
            tip,
            branch_id,
            accept_unusual_fee,
        )
        .await
    }

    /// `mint_sweep(mintId)`: reclaim the carrier of a lapsed row (`CARRIER_VALUE − fee`).
    pub async fn mint_sweep(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        mint_id: i64,
        tip: u64,
        branch_id: u32,
    ) -> Result<Finished, WalletError> {
        mint::sweep(self, client, validator, mint_id, tip, branch_id).await
    }

    /// Every two-step row (mints and claims), oldest first: the progress the Mint screen shows.
    pub fn mints(&self) -> Result<Vec<MintRow>, WalletError> {
        Ok(self.store.mints()?)
    }

    /// `vaults()`: the own vaults as `GetVault` last reported them (the Yellowback screen).
    pub fn vaults(&self) -> Result<Vec<VaultRow>, WalletError> {
        Ok(self.store.vaults()?)
    }

    /// `redeem_preview(vaultTxid)`: build and sign the owner-path spend of an own open vault at
    /// or past `lockHeight` (a VOID vault is released). Nothing is broadcast: the preview
    /// carries the collateral returned, the enforcement fee and its payee, and the burn, for
    /// the screen to show before the slider (audit G-2).
    pub async fn redeem_preview(
        &self,
        validator: &mut Validator,
        vault_txid: &[u8; 32],
        tip: u64,
        branch_id: u32,
    ) -> Result<RedeemBuild, WalletError> {
        let yb = validator.client_mut().ok_or(GateError::YellowbackAbsent)?;
        redeem::build_redeem(self, yb, vault_txid, tip, branch_id).await
    }

    /// `redeem_confirm(preview)`: both gate layers, then broadcast the bytes of
    /// [`Wallet::redeem_preview`]. Returns the txid and the node's validation.
    pub async fn redeem_confirm(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        preview: &RedeemBuild,
    ) -> Result<(String, Validation), WalletError> {
        redeem::broadcast(self, client, validator, preview).await
    }

    /// `claimable()`: `ListClaimable` for the liquidator persona.
    pub async fn claimable(
        &self,
        validator: &mut Validator,
    ) -> Result<Vec<Claimable>, WalletError> {
        let yb = validator.client_mut().ok_or(GateError::YellowbackAbsent)?;
        claim::claimable(self.network, yb).await
    }

    /// `claim(vaultTxid)`: start the two-step claim (bundle, carrier funding transaction, the
    /// `mints` row of kind `Claim`). Returns the row id; [`Wallet::mint_finish`] sends the
    /// CLAIM once the carrier is confirmed. `bounds` are the debt and the take the Claimable
    /// screen showed (H-9.3): the claim is refused before signing when the server's numbers
    /// exceed them.
    #[allow(clippy::too_many_arguments)]
    pub async fn claim(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        vault_txid: &[u8; 32],
        bounds: Option<&ClaimBounds>,
        tip: u64,
        branch_id: u32,
    ) -> Result<i64, WalletError> {
        claim::start(self, client, validator, vault_txid, bounds, tip, branch_id).await
    }

    /// `intents()`: the claim intents paying this wallet (the vault upgrade, U-23) — the
    /// claimant's intent of each claim it made and the residual intent of each own claimed vault
    /// — newest first, with their release heights and states (pending, releasing, released,
    /// cancelled by the attestor set).
    pub fn intents(&self) -> Result<Vec<crate::store::IntentRow>, WalletError> {
        Ok(self.store.intents()?)
    }

    /// `release_preview(intent)`: build and sign the RELEASE of a matured intent (U-15) for the
    /// next block. Nothing is broadcast.
    pub fn release_preview(
        &self,
        intent: &crate::tx::OutPoint,
        tip: u64,
        branch_id: u32,
    ) -> Result<crate::build::release::ReleaseBuild, WalletError> {
        let Some(row) = self.store.intent(intent)? else {
            // Not an intent: an own post-quantum coin the sync found (`PQ_OWNED`) is moved the
            // same way as a released residual's.
            if self
                .store
                .utxo_class(intent)?
                .is_some_and(|c| c == crate::coins::UtxoClass::PqOwned)
            {
                return crate::build::release::build_pq_coin_move(self, intent, tip, branch_id);
            }
            return Err(WalletError::Other(
                "intent-unknown: not an intent of this wallet".into(),
            ));
        };
        crate::build::release::build_release(self, &row, tip, branch_id)
    }

    /// `release_confirm(preview)`: both gate layers, then broadcast the release.
    pub async fn release_confirm(
        &self,
        client: &mut CompactClient,
        validator: &mut Validator,
        preview: &crate::build::release::ReleaseBuild,
        accept_unusual_fee: Option<&str>,
    ) -> Result<(String, Validation), WalletError> {
        crate::build::release::broadcast(self, client, validator, preview, accept_unusual_fee).await
    }

    /// The mint gate (hardening H-1, H-5): whether a mint can be made now and why not, from
    /// `GetYellowbackInfo` (its parameter set checked), `GetPrice` and `GetStats`.
    pub async fn mint_gate(&self, validator: &mut Validator) -> Result<MintGate, WalletError> {
        let yb = validator.client_mut().ok_or(GateError::YellowbackAbsent)?;
        mint::gate_now(self.network, yb).await
    }

    /// The YEC `(available, reserved)` zat and YED `(cents, pending cents)` the wallet can spend
    /// now: locked outputs left out, so a token a pending transaction of this wallet spends
    /// (locked `spent-by`) is not counted (cf. DigiByte v9.26.7's spendable figure; the node's
    /// `confirmedCents` counts it). The pending change of such a transaction is the pending
    /// figure (`PendingToken`), not the spendable one.
    pub fn spendable_balances(&self) -> Result<SpendableBalances, WalletError> {
        Ok(Self::spendable_balances_of(&self.spendable_utxos()?))
    }

    fn spendable_balances_of(spendable: &[Utxo]) -> SpendableBalances {
        (
            coins::yec_balances(spendable),
            coins::yed_balances(spendable),
        )
    }

    /// The UTXOs that are not locked (the input set every builder selects from).
    pub fn spendable_utxos(&self) -> Result<Vec<Utxo>, WalletError> {
        let locked: HashSet<_> = self
            .store
            .locks()?
            .into_iter()
            .map(|l| l.outpoint)
            .collect();
        Ok(self
            .store
            .utxos()?
            .into_iter()
            .filter(|u| !locked.contains(&u.outpoint))
            .collect())
    }
}

/// The meta key of [`crate::build::terms::PriceObservations`] (the old
/// `fee_price_high_water` is no longer read: a reference it poisoned is dropped on upgrade).
const FEE_PRICES_KEY: &str = "fee_prices";

/// The meta key of step 2c's retry state ([`Wallet::provenance_backoff`]).
const PROVENANCE_BACKOFF_KEY: &str = "provenance_backoff";

/// Seconds since the Unix epoch on this device's clock (the browser's on wasm32).
pub(crate) fn unix_secs() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0).floor() as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Days since the Unix epoch on this device's clock (the browser's on wasm32, where
/// `SystemTime::now` is not available).
pub(crate) fn unix_day() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 86_400_000.0).floor() as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 86_400) as i64)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mainnet makes no Bonsai key and uses no Bonsai address, on its own guard
    /// (`bonsai_allowed`), whatever height the network may carry.
    #[test]
    fn mainnet_refuses_bonsai_by_its_own_guard() {
        let seed = crate::keys::seed_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let store = crate::store::Store::open_in_memory().unwrap();
        let w = Wallet::from_parts(store, Network::Mainnet, &seed, None).unwrap();
        for e in [
            w.bonsai_allowed().unwrap_err(),
            w.bonsai_key_id(0).unwrap_err(),
            w.bonsai_usable_after(u64::MAX - 1).unwrap_err(),
        ] {
            assert!(e.to_string().contains("mainnet has no Bonsai"), "{e}");
        }
    }

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn wallet() -> Wallet {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        Wallet::from_parts(
            Store::open_in_memory().unwrap(),
            Network::Regtest,
            &seed,
            Some(5),
        )
        .unwrap()
    }

    /// Falcon YED holders (TOK-PQ): one per HD key (external i → i, change i → 2³¹ + i), from
    /// `DerivePQSeed(seed, 2, index)`, cached in the store, found back from their id, and the
    /// holder output follows the Falcon rule; an imported key has none.
    #[test]
    fn falcon_holders_pair_with_hd_keys() {
        assert_eq!(falcon_holder_index(Chain::External, 7), Some(7));
        assert_eq!(falcon_holder_index(Chain::Change, 7), Some(0x8000_0007));
        assert_eq!(falcon_holder_index(Chain::Change, 0x8000_0000), None);
        let w = wallet();
        let rows = w.addresses().unwrap();
        let ext0 = rows.iter().find(|r| r.chain == 0 && r.index == 0).unwrap();
        let chg0 = rows.iter().find(|r| r.chain == 1 && r.index == 0).unwrap();
        let a = w.falcon_holder_id(ext0).unwrap();
        let b = w.falcon_holder_id(chg0).unwrap();
        assert_eq!((a.scheme, b.scheme), (2, 2));
        assert_ne!(a, b);
        assert_eq!(a, w.pq_root.falcon_key(0).id());
        assert_eq!(b, w.pq_root.falcon_key(0x8000_0000).id());
        assert_eq!(w.store.pq_holder(0).unwrap(), Some(a));
        let addr = w.falcon_holder_address(ext0).unwrap();
        assert_eq!(addr.len(), 53);
        assert!(addr.starts_with("yr"));
        let key = w.falcon_key_for_id(&a).unwrap().unwrap();
        assert_eq!(key.id(), a);
        assert!(w
            .falcon_key_for_id(&crate::pq::PqKeyId {
                scheme: 2,
                hash: [1; 32]
            })
            .unwrap()
            .is_none());
        assert_eq!(
            w.yed_holder_script(ext0, true).unwrap(),
            crate::pq::pqpkh_script(&a).unwrap()
        );
        assert_eq!(
            w.yed_holder_script(ext0, false).unwrap(),
            crate::script::p2pkh_script(&ext0.hash160)
        );
        let own: HashSet<[u8; 20]> = rows.iter().map(|r| r.hash160).collect();
        let falcon = w.own_falcon_holders().unwrap();
        assert_eq!(falcon.len(), rows.len());
        assert!(Wallet::is_own_holder_script(
            &crate::pq::pqpkh_script(&b).unwrap(),
            &own,
            &falcon
        ));
        assert!(!Wallet::is_own_holder_script(
            &crate::pq::pqpkh_script(&crate::pq::PqKeyId {
                scheme: 2,
                hash: [1; 32]
            })
            .unwrap(),
            &own,
            &falcon
        ));
        // An imported key has no Falcon pair.
        let wif = keys::encode_wif(
            Network::Regtest,
            &secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap(),
        );
        let imp = w.import_wif(&wif).unwrap();
        assert!(w.falcon_holder_id(&imp).is_none());
        assert!(w.yed_holder_script(&imp, true).is_err());
    }

    /// A co-signer key is never a holder, owner, change or imported key: not its reference, its
    /// key, nor through the accessors that look a key up. Its derivation is the node's.
    #[test]
    fn cosigner_keys_are_apart() {
        let w = wallet();
        let wif = keys::encode_wif(
            Network::Regtest,
            &secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap(),
        );
        w.import_wif(&wif).unwrap();
        let rows = w.addresses().unwrap();
        let chains: HashSet<u32> = rows.iter().map(|r| r.chain).collect();
        assert_eq!(chains, HashSet::from([0, 1, CHAIN_IMPORTED]));
        // the numbers the holder keys use, both chains
        for index in [0, 1, 0x8000_0000, 0x8000_0001] {
            let r = CosignerKeyRef::new(index);
            assert_eq!(r.chain_index(), (CHAIN_COSIGNER, index));
            assert!(rows.iter().all(|a| (a.chain, a.index) != r.chain_index()));
            let id = w.cosigner_key(r).id();
            assert_eq!(id, w.cosigner_key(r).id());
            assert_eq!(id.scheme, crate::pq::SCHEME_FN_DSA_512);
            assert_ne!(id, w.pq_root.falcon_key(index).id());
            assert!(!w.own_falcon_holders().unwrap().contains_key(&id));
            assert!(!w.own_pq_owners().unwrap().contains_key(&id));
            assert!(w.falcon_key_for_id(&id).unwrap().is_none());
        }
        assert_eq!(Chain::from_number(CHAIN_COSIGNER), None);
        let as_address = AddressRow {
            chain: CHAIN_COSIGNER,
            hash160: [9; 20],
            address_s: "s".into(),
            address_ye: "y".into(),
            ..rows[0].clone()
        };
        assert!(w.store.insert_address(&as_address).is_err());
        assert_eq!(w.addresses().unwrap().len(), rows.len());
    }

    /// The signature's number is on disk, for another opener of the file, when the signer starts, and
    /// stays used when the signer fails or the process dies in it.
    #[test]
    fn a_bonsai_signature_is_counted_on_disk_before_it_is_made() {
        let dir = std::env::temp_dir().join(format!("yew-bonsai-count-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let p = path.to_str().unwrap();
        let open = || {
            let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
            let w =
                Wallet::from_parts(Store::open(p).unwrap(), Network::Regtest, &seed, None).unwrap();
            w.set_regtest_bonsai_height(Some(101)).unwrap();
            w
        };
        let w = open();
        let id = w.bonsai_key_id(0).unwrap();
        let used = |s: &Store| s.pq_sig_counter(&id).unwrap().unwrap().used;
        w.start_bonsai_counter(&id, &[]).unwrap();
        let first = BONSAI_RESTORE_MARGIN + 1;
        let on_disk = std::cell::Cell::new(0);
        let failed = w.sign_bonsai_with(&id, 100, |_| {
            on_disk.set(used(&Store::open(p).unwrap()));
            Err(crate::bonsai::SignerFault)
        });
        assert_eq!(on_disk.get(), first, "counted before the signer ran");
        let e = failed.unwrap_err().to_string();
        assert!(e.starts_with("pqbonsai-signer-fault"), "{e}");
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            w.sign_bonsai_with(&id, 100, |_| panic!("the process dies here"))
        }));
        assert!(died.is_err());
        drop(w);
        let w = open();
        assert_eq!(used(&w.store), first + 1);
        assert_eq!(
            w.sign_bonsai_digest(&id, &[1; 32], 100).unwrap().number,
            first + 2
        );
        // not inside a transaction, which could take the count back
        let nested = w
            .store
            .atomically(|| w.sign_bonsai_digest(&id, &[2; 32], 100));
        assert!(matches!(
            nested,
            Err(WalletError::Store(StoreError::SignatureLimit(_)))
        ));
        assert_eq!(used(&w.store), first + 2);
        drop(w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bonsai is used from its first block on, the network's own (`Network::pq_first_use_height`):
    /// before it, and on a network without one, nothing is signed and nothing counted. Only regtest
    /// takes a height it is told.
    #[test]
    fn bonsai_signs_only_from_its_first_block() {
        use crate::params::PqFeature;
        let w = wallet();
        let id = w.bonsai_key_id(0).unwrap();
        w.start_bonsai_counter(&id, &[]).unwrap();
        let used = || w.store.pq_sig_counter(&id).unwrap().unwrap().used;
        let script = crate::pq::pqpkh_script(&id).unwrap();
        let mut tx = crate::tx::Transaction::new_v4();
        tx.vin.push(crate::tx::TxIn::new(crate::tx::OutPoint {
            txid: [1; 32],
            n: 0,
        }));
        let branch = crate::params::PQREADY_BRANCH_ID;
        let refused = |tip: u64, tx: &mut crate::tx::Transaction| {
            let before = (used(), tx.clone());
            let texts = [
                w.bonsai_usable_after(tip).unwrap_err().to_string(),
                w.sign_bonsai_digest(&id, &[1; 32], tip)
                    .unwrap_err()
                    .to_string(),
                w.sign_bonsai_input(tx, 0, &script, 5, tip, branch)
                    .unwrap_err()
                    .to_string(),
            ];
            assert_eq!((used(), tx.clone()), before, "nothing counted or signed");
            assert!(texts.iter().all(|t| *t == texts[0]), "{texts:?}");
            texts[0].clone()
        };
        // no height: never
        assert_eq!(w.bonsai_first_use_height(), None);
        let none = "pqbonsai-not-active: Bonsai addresses cannot be used on this network yet";
        assert_eq!(refused(0, &mut tx), none);
        assert_eq!(refused(u64::MAX, &mut tx), none);
        // a height: from the block before it on
        w.set_regtest_bonsai_height(Some(200)).unwrap();
        assert_eq!(w.bonsai_first_use_height(), Some(200));
        let early = "pqbonsai-not-active: Bonsai addresses can be used from block 200 on, the next block is 199";
        assert_eq!(refused(198, &mut tx), early);
        let start = used();
        w.bonsai_usable_after(199).unwrap();
        w.sign_bonsai_digest(&id, &[1; 32], 199).unwrap();
        w.sign_bonsai_input(&mut tx, 0, &script, 5, 200, branch)
            .unwrap();
        assert_eq!(used(), start + 2);
        w.set_regtest_bonsai_height(None).unwrap();
        assert_eq!(refused(500, &mut tx), none);

        // the other networks have the compiled height (the fast testnet 543,210, mainnet none)
        // and take no other
        for (network, first) in [(Network::Testnet, Some(543_210)), (Network::Mainnet, None)] {
            let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
            let w = Wallet::from_parts(Store::open_in_memory().unwrap(), network, &seed, None);
            let w = w.unwrap();
            let e = w.set_regtest_bonsai_height(Some(1)).unwrap_err();
            assert!(e.to_string().contains("not set by hand"), "{e}");
            let compiled = network.pq_first_use_height(PqFeature::Bonsai);
            assert_eq!((w.bonsai_first_use_height(), compiled), (first, first));
            assert!(w.bonsai_usable_after(543_208).is_err(), "{network:?}");
            assert_eq!(
                w.bonsai_usable_after(543_209).is_ok(),
                first.is_some(),
                "{network:?}"
            );
        }
    }

    /// Restoring the same phrase twice starts each copy at the margin, never lowers a counter that
    /// signed, and leaves the key far from its limit.
    #[test]
    fn restoring_twice_keeps_the_bonsai_key_usable() {
        let limit = crate::bonsai::BonsaiMode::Regular.signature_limit();
        let dir = std::env::temp_dir().join(format!("yew-bonsai-restore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = |name: &str| {
            let p = dir.join(name);
            let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
            let w = Wallet::from_parts(
                Store::open(p.to_str().unwrap()).unwrap(),
                Network::Regtest,
                &seed,
                None,
            )
            .unwrap();
            w.set_regtest_bonsai_height(Some(101)).unwrap();
            w
        };
        let first = open("a.sqlite");
        let id = first.bonsai_key_id(0).unwrap();
        assert_eq!(
            first.start_bonsai_counter(&id, &[]).unwrap().used,
            BONSAI_RESTORE_MARGIN
        );
        let signed = first.sign_bonsai_digest(&id, &[1; 32], 100).unwrap().number;
        assert_eq!(signed, BONSAI_RESTORE_MARGIN + 1);
        for name in ["b.sqlite", "c.sqlite"] {
            let w = open(name);
            assert_eq!(
                w.start_bonsai_counter(&id, &[]).unwrap().used,
                BONSAI_RESTORE_MARGIN
            );
        }
        // a restart never lowers the counter that signed
        assert_eq!(first.start_bonsai_counter(&id, &[]).unwrap().used, signed);
        assert!(
            3 * BONSAI_RESTORE_MARGIN < limit / 100,
            "restores use up the key"
        );
        assert!(first.bonsai_signatures_left(&id, 1000).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A counter starts and is lifted to the margin above what was seen, and never above the key's
    /// limit, where it signs no more.
    #[test]
    fn the_counter_floor_is_capped_at_the_limit() {
        let limit = crate::bonsai::BonsaiMode::Regular.signature_limit();
        assert_eq!(Wallet::bonsai_floor(0), BONSAI_RESTORE_MARGIN);
        assert_eq!(Wallet::bonsai_floor(3), BONSAI_RESTORE_MARGIN + 3);
        assert_eq!(
            Wallet::bonsai_floor(limit - BONSAI_RESTORE_MARGIN - 1),
            limit - 1
        );
        for seen in [limit - BONSAI_RESTORE_MARGIN, limit, u64::MAX] {
            assert_eq!(Wallet::bonsai_floor(seen), limit, "{seen}");
        }
    }

    /// Each key signs up to its own mode's limit and no further (ycash6 `Limit(key.Mode())`): a
    /// custody key past the regular limit, up to 2^28; a regular key up to 2^21. The counter is set
    /// directly; the signer is a stand-in, so only the bookkeeping runs.
    #[test]
    fn each_bonsai_key_signs_up_to_its_own_modes_limit() {
        use crate::bonsai::{BonsaiKey, BonsaiMode};
        let regular_limit = BonsaiMode::Regular.signature_limit();
        let custody_limit = BonsaiMode::Custody.signature_limit();
        let store = Store::open(":memory:").unwrap();
        let set = |id: &crate::pq::PqKeyId, used: u64| {
            store
                .start_pq_sig_counter(
                    id,
                    PqSigCounter {
                        used: 0,
                        exact: true,
                    },
                )
                .unwrap();
            store.note_pq_signatures(id, &[], |_| used).unwrap();
            assert_eq!(store.pq_sig_counter(id).unwrap().unwrap().used, used);
        };
        let sign = |key: &BonsaiKey| counted_bonsai_signature(&store, key, |_| Ok(vec![1]));

        let custody = BonsaiKey::from_seed(&[5; crate::bonsai::SEED_SIZE], BonsaiMode::Custody);
        assert_eq!(custody.mode(), BonsaiMode::Custody);
        let cid = custody.id();
        set(&cid, regular_limit);
        assert!(bonsai_signatures_left_in(&store, &cid, BonsaiMode::Custody, 1000).is_ok());
        assert_eq!(sign(&custody).unwrap().number, regular_limit + 1);
        set(&cid, custody_limit - 1);
        assert!(bonsai_signatures_left_in(&store, &cid, BonsaiMode::Custody, 1).is_ok());
        assert!(bonsai_signatures_left_in(&store, &cid, BonsaiMode::Custody, 2).is_err());
        assert_eq!(sign(&custody).unwrap().number, custody_limit);
        assert!(sign(&custody).is_err());
        assert!(bonsai_signatures_left_in(&store, &cid, BonsaiMode::Custody, 1).is_err());
        assert_eq!(
            store.pq_sig_counter(&cid).unwrap().unwrap().used,
            custody_limit
        );

        let regular = BonsaiKey::from_seed(&[5; crate::bonsai::SEED_SIZE], BonsaiMode::Regular);
        assert_eq!(regular.mode(), BonsaiMode::Regular);
        let rid = regular.id();
        assert_ne!(rid, cid);
        set(&rid, regular_limit - 1);
        assert_eq!(sign(&regular).unwrap().number, regular_limit);
        assert!(sign(&regular).is_err());
        assert!(bonsai_signatures_left_in(&store, &rid, BonsaiMode::Regular, 1).is_err());
        assert_eq!(
            store.pq_sig_counter(&rid).unwrap().unwrap().used,
            regular_limit
        );

        // a custody key's floor passes the regular limit and stops at its own
        assert_eq!(
            bonsai_floor(regular_limit, BonsaiMode::Custody),
            regular_limit + BONSAI_RESTORE_MARGIN
        );
        assert_eq!(bonsai_floor(u64::MAX, BonsaiMode::Custody), custody_limit);
        let fresh = crate::pq::PqKeyId {
            scheme: crate::pq::SCHEME_BONSAI,
            hash: [9; 32],
        };
        store.note_pq_signatures(&fresh, &[], |_| 0).unwrap();
        let started = start_bonsai_counter_in(&store, &fresh, BonsaiMode::Custody).unwrap();
        assert_eq!(started.used, BONSAI_RESTORE_MARGIN);
    }

    /// A cached id that is not its key's signs nothing and uses no signature.
    #[test]
    fn a_wrong_cached_bonsai_id_does_not_sign() {
        let w = wallet();
        w.set_regtest_bonsai_height(Some(101)).unwrap();
        let wrong = w.bonsai_key_id(1).unwrap();
        let hex = keys::hex(&wrong.to_bytes());
        w.store.set_meta("bonsai_id:0", &hex).unwrap();
        w.store.set_meta("bonsai_id:1", "").unwrap();
        w.store
            .set_meta(
                "bonsai_id:1",
                &keys::hex(&w.bonsai_key_id(2).unwrap().to_bytes()),
            )
            .unwrap();
        w.start_bonsai_counter(&wrong, &[]).unwrap();
        let before = w.store.pq_sig_counter(&wrong).unwrap();
        let e = w.sign_bonsai_digest(&wrong, &[1; 32], 100).unwrap_err();
        assert!(e.to_string().contains("does not match its key"), "{e}");
        assert!(!e.to_string().contains("delete"), "{e}");
        assert_eq!(w.store.pq_sig_counter(&wrong).unwrap(), before);
        // nor is an address shown that the wallet could not spend from
        for index in [0, 1] {
            let shown = w.bonsai_address(index).unwrap_err();
            assert_eq!(
                shown.to_string(),
                e.to_string().replace("key 0", &format!("key {index}"))
            );
        }
        // a right one is checked once and shown
        let third = w.bonsai_address(2).unwrap();
        assert_eq!(w.bonsai_address(2).unwrap(), third);
        assert!(w.bonsai_checked.lock().unwrap().contains(&2));
    }

    /// The server's terms survive an offline reopen; mainnet and testnet are Falcon from day one
    /// (owner decision 2026-10-10) by the compiled default, and a server that disagrees is refused
    /// (LOW-06-Y-4), not overridden; regtest follows the server.
    /// Review YEW-REVIEW-5 M1: the reports persist across a restart, feed the guard's
    /// reference, and the reset forgets them (first-use behaviour again).
    #[test]
    fn fee_reference_persists_and_resets() {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let w = wallet();
        assert_eq!(w.fee_reference().observations, 0);
        let today = unix_day();
        for d in (0..3).rev() {
            w.observe_fee_price(today - d, 300_000);
        }
        w.observe_fee_price(today, 4_000_000_000); // a second report today: not counted
        let r = w.fee_reference();
        assert_eq!((r.price, r.observations, r.weak()), (300_000, 3, false));
        let w = Wallet::from_parts(w.store, Network::Regtest, &seed, None).unwrap();
        assert_eq!(w.fee_reference(), r);
        // an old poisoned high-water mark is not read
        w.store
            .set_meta("fee_price_high_water", "4000000000")
            .unwrap();
        assert_eq!(w.fee_reference(), r);
        w.reset_fee_reference().unwrap();
        let r = w.fee_reference();
        assert_eq!((r.price, r.observations), (0, 0));
        assert!(r.weak());
    }

    #[test]
    fn pq_terms_persist_and_mainnet_is_falcon_from_day_one() {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let w = wallet();
        assert!(!w.falcon_now());
        let p = crate::net::rpc::YellowbackParams {
            pq: Some(crate::net::rpc::YellowbackPqParams {
                schemes: vec![1],
                falcon_active: false,
                falcon_height: 0,
                fee_rate_zat_per_kb: 300,
            }),
            fees: Some(crate::build::terms::fallback_fee_params(300)),
            ..Default::default()
        };
        w.note_server_params(Some(&p)).unwrap();
        assert!(w.falcon_now());
        let store = w.store;
        let w2 = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        assert_eq!(w2.pq_terms().fee_rate_zat_per_kb, 300);
        assert!(w2.falcon_now());
        for net in [Network::Mainnet, Network::Testnet] {
            let m = Wallet::from_parts(Store::open_in_memory().unwrap(), net, &seed, None).unwrap();
            // offline: the compiled default, Falcon from height 0; the YED holder is a Falcon key
            assert!(m.falcon_now() && m.pq_terms().falcon_at(0) && m.pq_terms().falcon_at(1));
            assert_eq!(m.pq_terms(), crate::build::terms::PqTerms::default_for(net));
            let primary = m.receive_address(false).unwrap();
            let falcon = m.falcon_holder_id(&primary).unwrap();
            assert_eq!(
                m.yed_holder_script(&primary, m.falcon_now()).unwrap(),
                crate::pq::pqpkh_script(&falcon).unwrap()
            );
            // a server reporting Falcon inactive with scheme 2 absent (what the old override
            // masked): refused, and the wallet's terms do not change
            let err = m.note_server_params(Some(&p)).unwrap_err();
            assert!(
                matches!(err, crate::build::mint::MintError::Inconsistent { .. }),
                "{err}"
            );
            assert_eq!(m.pq_terms(), crate::build::terms::PqTerms::default_for(net));
            assert!(m.falcon_now());
            // a server reporting the compiled activation: accepted, its rates taken
            let mut good = p.clone();
            let q = good.pq.as_mut().unwrap();
            q.schemes = vec![1, 2];
            q.falcon_active = true;
            m.note_server_params(Some(&good)).unwrap();
            assert_eq!(m.pq_terms().fee_rate_zat_per_kb, 300);
            assert!(m.falcon_now());
            // a value an older build stored unchecked is not believed on reopen
            m.store
                .set_meta("pq_terms", "300 -1 0 300 300 1000 10000000")
                .unwrap();
            let store = m.store;
            let r = Wallet::from_parts(store, net, &seed, None).unwrap();
            assert!(r.falcon_now() && r.pq_terms().falcon_at(0));
            assert_eq!(r.pq_terms().fee_rate_zat_per_kb, 300);
        }
    }

    /// Final-run D-1: the YED receive address is the Falcon holder from the Falcon height (the
    /// form a sender's node accepts), the P2PKH form before it; mainnet and testnet from day one.
    #[test]
    fn yed_receive_address_is_the_falcon_holder_once_falcon_is_in_force() {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let w = wallet();
        let row = w.receive_address(false).unwrap();
        assert_eq!(w.yed_receive_address(&row), (row.address_ye.clone(), false));
        assert_eq!((row.address_ye.len(), &row.address_ye[..2]), (35, "yr"));
        let p = crate::net::rpc::YellowbackParams {
            pq: Some(crate::net::rpc::YellowbackPqParams {
                schemes: vec![1, 2],
                falcon_active: true,
                falcon_height: 0,
                fee_rate_zat_per_kb: 300,
            }),
            fees: Some(crate::build::terms::fallback_fee_params(300)),
            ..Default::default()
        };
        w.note_server_params(Some(&p)).unwrap();
        let (ye, falcon) = w.yed_receive_address(&row);
        assert!(falcon);
        assert_eq!((ye.len(), &ye[..3]), (53, "yrf"), "{ye}");
        assert_eq!(Some(ye.clone()), w.falcon_holder_address(&row));
        let id = keys::parse_pq_address(Network::Regtest, &ye).unwrap();
        assert_eq!(Some(id), w.falcon_holder_id(&row));
        for (net, prefix) in [(Network::Mainnet, "ybf"), (Network::Testnet, "ytf")] {
            let m = Wallet::from_parts(Store::open_in_memory().unwrap(), net, &seed, None).unwrap();
            let r = m.receive_address(false).unwrap();
            let (ye, falcon) = m.yed_receive_address(&r);
            assert!(falcon, "{net:?}");
            assert_eq!((ye.len(), &ye[..3]), (53, prefix), "{ye}");
        }
    }

    #[test]
    fn gap_and_addresses() {
        let w = wallet();
        let rows = w.addresses().unwrap();
        assert_eq!(rows.len(), 2 * GAP_LIMIT as usize);
        assert_eq!(w.birthday().unwrap(), 5);
        let first = w.receive_address(false).unwrap();
        assert_eq!((first.chain, first.index), (0, 0));
        assert!(first.address_s.starts_with("sm") && first.address_ye.starts_with("yr"));
        let next = w.receive_address(true).unwrap();
        assert_eq!((next.chain, next.index), (0, 1));
        assert_eq!(w.addresses().unwrap().len(), 2 * GAP_LIMIT as usize + 1);
        let change = w.change_address().unwrap();
        assert_eq!((change.chain, change.index), (1, 0));
        let k = w.key_for_hash(&first.hash160).unwrap().unwrap();
        assert_eq!(k.hash160, first.hash160);
        assert_eq!(
            w.export_wif(&first.address_ye).unwrap(),
            k.wif(Network::Regtest)
        );
        assert!(w
            .row_for_address(&keys::encode_p2pkh(Network::Regtest, &[9; 20]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn import_wif_round_trips_and_is_spendable() {
        let w = wallet();
        let foreign =
            AddressKey::from_secret(secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap());
        let row = w.import_wif(&foreign.wif(Network::Regtest)).unwrap();
        assert_eq!(row.chain, CHAIN_IMPORTED);
        assert_eq!(row.hash160, foreign.hash160);
        let back = w.key_for_hash(&foreign.hash160).unwrap().unwrap();
        assert_eq!(
            back.secret.to_secret_bytes(),
            foreign.secret.to_secret_bytes()
        );
        assert_eq!(
            w.export_wif(&row.address_s).unwrap(),
            foreign.wif(Network::Regtest)
        );
        assert!(w.import_wif(&foreign.wif(Network::Mainnet)).is_err());
    }

    #[test]
    fn dollars_format() {
        assert_eq!(dollars(0), "$0.00");
        assert_eq!(dollars(5), "$0.05");
        assert_eq!(dollars(12_345), "$123.45");
        assert_eq!(dollars(-250), "-$2.50");
    }

    /// The PQ owner chain (A-12 over the BIP39 seed, paired with the external index): the same
    /// mnemonic gives the same owners (restore), the key matches its cached id, and a change or
    /// foreign key has no owner.
    #[test]
    fn pq_owners_are_deterministic_and_paired_with_external_keys() {
        let w = wallet();
        let first = w.receive_address(false).unwrap();
        let (i, id) = w.pq_owner_for_hash(&first.hash160).unwrap().unwrap();
        assert_eq!(i, 0);
        // the seed is the 64-byte BIP39 seed: HKDF over it directly
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let direct = crate::pq::PqSeedRoot::from_seed(&seed).slh_key(0);
        assert_eq!(direct.id(), id);
        let k = w.pq_key_for_owner(&id, &first.hash160).unwrap().unwrap();
        assert_eq!(k.id(), id);
        assert_eq!(w.pq_owner_id(1), w.pq_owner_key(1).id());
        assert_ne!(w.pq_owner_id(1), id);
        assert_eq!(
            wallet().pq_owner_id(0),
            id,
            "restore derives the same owner"
        );
        let change = w.change_address().unwrap();
        assert_eq!(w.pq_owner_for_hash(&change.hash160).unwrap(), None);
        assert!(w
            .pq_key_for_owner(&w.pq_owner_id(1), &first.hash160)
            .unwrap()
            .is_none());
        let owners = w.own_pq_owners().unwrap();
        assert_eq!(owners.get(&id), Some(&first.hash160));
        assert_eq!(owners.len(), GAP_LIMIT as usize);
    }

    #[test]
    fn wrong_seed_or_network_is_refused() {
        let seed = keys::seed_from_mnemonic(PHRASE, "").unwrap();
        let store = Store::open_in_memory().unwrap();
        let w = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        let store = w.store;
        assert!(Wallet::from_parts(store, Network::Mainnet, &seed, None).is_err());
        let store = Store::open_in_memory().unwrap();
        let w = Wallet::from_parts(store, Network::Regtest, &seed, None).unwrap();
        let other = keys::seed_from_mnemonic(PHRASE, "x").unwrap();
        assert!(Wallet::from_parts(w.store, Network::Regtest, &other, None).is_err());
    }

    /// Y4: a token a pending transaction of this wallet spends (locked `spent-by`) is not
    /// spendable YED, in `balances` and in the sync's figure (`spendable_balances`); its change
    /// is the pending figure.
    #[test]
    fn tokens_spent_by_a_pending_transaction_are_not_spendable() {
        use crate::coins::{Utxo, UtxoClass};
        let mut w = wallet();
        let token = |n: u32, cents: u64, class| Utxo {
            outpoint: crate::tx::OutPoint {
                txid: [0x10; 32],
                n,
            },
            address: String::new(),
            script: Vec::new(),
            value: crate::params::TOKEN_VALUE,
            height: if class == UtxoClass::Token { 100 } else { 0 },
            class,
            cents,
        };
        w.store
            .replace_utxos(&[
                token(0, 10_000, UtxoClass::Token),
                token(1, 2_500, UtxoClass::Token),
                token(2, 6_000, UtxoClass::PendingToken),
            ])
            .unwrap();
        let b = w.balances().unwrap();
        assert_eq!((b.yed_cents, b.yed_pending_cents), (12_500, 6_000));
        // Send $40 from the $100 token: it is locked spent-by the pending transfer.
        w.store
            .lock(&token(0, 0, UtxoClass::Token).outpoint, "spent-by:aa", 530)
            .unwrap();
        let b = w.balances().unwrap();
        assert_eq!((b.yed_cents, b.yed_pending_cents), (2_500, 6_000));
        assert_eq!(w.spendable_balances().unwrap().1, (2_500, 6_000));
    }

    /// The has-held-YED marker (beta2 item 32): unset on a fresh wallet; set by a token in the
    /// wallet's token history or by `mark_held_yed`, and never cleared.
    #[test]
    fn held_yed_marker() {
        let w = wallet();
        assert!(!w.has_held_yed().unwrap());
        w.store
            .insert_own_token(
                &crate::tx::OutPoint {
                    txid: [5; 32],
                    n: 1,
                },
                100,
            )
            .unwrap();
        assert!(w.has_held_yed().unwrap());
        let w2 = wallet();
        w2.mark_held_yed().unwrap();
        w2.mark_held_yed().unwrap();
        assert!(w2.has_held_yed().unwrap());
        assert_eq!(w2.store.meta("yed_held").unwrap().as_deref(), Some("1"));
    }
}
