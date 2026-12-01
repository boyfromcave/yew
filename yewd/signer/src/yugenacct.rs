// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The Yugen account seed when it is not the recovery phrase's (decision record Y-W13 §5.2,
//! `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`): an earlier yewd's own random
//! seed, or the seed of an imported `yugenseed=` line. `<signer dir>/yugen-account.json`, mode
//! 0600; in an encrypted wallet the seed is sealed under the wallet passphrase exactly as the
//! imported post-quantum seeds are (`pqimported.rs`, `seal.rs`). The signer holds it so that
//! every check and every signature of a Yugen account is made from the seed in its custody,
//! whatever the seed's origin; the façade's `legacy-seed.sealed` is gone.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yew_core::keys::SecretString;

pub const FILE: &str = "yugen-account.json";
pub const FORMAT: &str = "yewd-signer-yugen-account-1";

#[derive(Serialize, Deserialize)]
struct OnDisk {
    format: String,
    /// The seed (hex) of a plain wallet; empty when sealed or when there is none.
    #[serde(default)]
    seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<crate::seal::Sealed>,
}

impl Drop for OnDisk {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

/// The adopted account seed, if any.
pub struct YugenAccount {
    path: PathBuf,
    /// The seed, hex; `None` when there is none or while it is sealed and locked.
    seed: Option<SecretString>,
    sealed: Option<crate::seal::Sealed>,
    pass: Option<SecretString>,
}

/// ycashd `SeedFromHex` (`src/wallet/yugenaccount.cpp`): 64 to 128 hex characters, even; the
/// canonical lower-case hex.
pub fn seed_from_hex(h: &str) -> Result<SecretString, String> {
    let bad = || {
        format!(
            "bad Yugen seed ({} hex characters, need 64 to 128)",
            h.len()
        )
    };
    if h.len() < 64 || h.len() > 128 || !h.len().is_multiple_of(2) {
        return Err(bad());
    }
    let b = zeroize::Zeroizing::new(hex::decode(h).map_err(|_| bad())?);
    Ok(SecretString::new(hex::encode(&b[..])))
}

impl YugenAccount {
    pub fn load(dir: &Path) -> Result<YugenAccount, String> {
        let path = dir.join(FILE);
        let (seed, sealed) = match std::fs::read(&path) {
            Ok(t) => {
                let t = zeroize::Zeroizing::new(t);
                let mut d: OnDisk = serde_json::from_slice(&t)
                    .map_err(|_| format!("{}: damaged (not the expected JSON)", path.display()))?;
                if d.format != FORMAT {
                    return Err(format!("{}: unknown format", path.display()));
                }
                let seed = std::mem::take(&mut d.seed);
                let sealed = d.sealed.take();
                let seed = if sealed.is_some() || seed.is_empty() {
                    None
                } else {
                    Some(
                        seed_from_hex(&SecretString::new(seed))
                            .map_err(|e| format!("{}: {e}", path.display()))?,
                    )
                };
                (seed, sealed)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            // any other read error is an error: never a silent fall-back to the phrase's seed
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(YugenAccount {
            path,
            seed,
            sealed,
            pass: None,
        })
    }

    /// `encryptwallet`: the seed is sealed from now on (an empty store too, so that a later
    /// adoption is written sealed).
    pub fn encrypt(&mut self, pass: &str) -> Result<(), String> {
        if let Some(s) = &self.sealed {
            if self.pass.is_none() {
                self.seed = Self::open(pass, s, &self.path)?
                    .ok_or("the Yugen account seed is already sealed under another passphrase")?;
                self.pass = Some(SecretString::new(pass.to_string()));
            }
            return Ok(());
        }
        self.pass = Some(SecretString::new(pass.to_string()));
        self.save(true)
    }

    /// The sealed content under `pass`: `Ok(None)` for a wrong passphrase, `Ok(Some(None))` for
    /// a sealed empty store.
    fn open(
        pass: &str,
        s: &crate::seal::Sealed,
        path: &Path,
    ) -> Result<Option<Option<SecretString>>, String> {
        let Some(plain) = crate::seal::open(pass, s) else {
            return Ok(None);
        };
        let plain = zeroize::Zeroizing::new(plain);
        if plain.is_empty() {
            return Ok(Some(None));
        }
        let h = SecretString::new(
            String::from_utf8(plain.to_vec())
                .map_err(|_| format!("{}: the sealed content is damaged", path.display()))?,
        );
        seed_from_hex(&h)
            .map(|s| Some(Some(s)))
            .map_err(|_| format!("{}: the sealed content is damaged", path.display()))
    }

    /// `walletpassphrase`. A plain seed in an encrypted wallet (adopted by an earlier version,
    /// or a file written back by hand) is sealed now. False for a wrong passphrase.
    pub fn unlock(&mut self, pass: &str, wallet_encrypted: bool) -> Result<bool, String> {
        let Some(s) = &self.sealed else {
            if wallet_encrypted {
                self.encrypt(pass)?;
            }
            return Ok(true);
        };
        match Self::open(pass, s, &self.path)? {
            Some(seed) => {
                self.seed = seed;
                self.pass = Some(SecretString::new(pass.to_string()));
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn lock(&mut self) {
        if self.sealed.is_some() {
            self.seed = None;
            self.pass = None;
        }
    }

    pub fn locked(&self) -> bool {
        self.sealed.is_some() && self.pass.is_none()
    }

    /// The adopted seed (hex), if there is one and the store is open.
    pub fn seed(&self) -> Option<&SecretString> {
        self.seed.as_ref()
    }

    /// Adopts `seed_hex` (canonical hex) as the account's seed. The caller has checked that
    /// none is held.
    pub fn adopt(&mut self, seed_hex: SecretString) -> Result<(), String> {
        if self.locked() {
            return Err("the wallet is locked".into());
        }
        if self.seed.is_some() {
            return Err("a Yugen account seed is already held".into());
        }
        self.seed = Some(seed_hex);
        let sealed = self.sealed.is_some();
        if let Err(e) = self.save(sealed) {
            self.seed = None;
            return Err(e);
        }
        Ok(())
    }

    fn save(&mut self, seal: bool) -> Result<(), String> {
        use std::io::Write;
        let plain: &str = self.seed.as_deref().unwrap_or("");
        let sealed = match (&self.pass, seal) {
            (Some(pass), true) => Some(crate::seal::seal(pass, plain.as_bytes())?),
            (None, true) => return Err("the wallet is locked".into()),
            _ => None,
        };
        let d = OnDisk {
            format: FORMAT.into(),
            seed: if sealed.is_some() {
                String::new()
            } else {
                plain.to_string()
            },
            sealed: sealed.clone(),
        };
        let text = zeroize::Zeroizing::new(serde_json::to_vec(&d).map_err(|e| e.to_string())?);
        let tmp = self.path.with_extension("json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = o
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&text)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        // a plain file replaced by a sealed one is overwritten once the new one is in place
        let old = if sealed.is_some() {
            crate::pqimported::open_old(&self.path)
        } else {
            None
        };
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        if let Some(mut f) = old {
            use std::io::{Seek, SeekFrom};
            let n = f.metadata().map(|m| m.len()).unwrap_or(0) as usize;
            let _ = f
                .seek(SeekFrom::Start(0))
                .and_then(|_| f.write_all(&vec![0u8; n]))
                .and_then(|_| f.sync_all());
        }
        self.sealed = sealed;
        Ok(())
    }
}
