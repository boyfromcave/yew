// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's imported transparent keys (`importprivkey`, S3): keys that are not derived from
//! the seed, as an attestor or a Hawkeye member brings them. `<signer dir>/imported.json`, mode
//! 0600, written atomically. A key is named by its index in the store
//! (`KeyRef::Bip32 { chain: IMPORTED_CHAIN, index }`); the façade learns only the public keys
//! (`PublicBundle::imported`). The S4 encrypted store replaces the plain file with the seed's.

use std::path::{Path, PathBuf};

use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const FILE: &str = "imported.json";
pub const FORMAT: &str = "yewd-signer-imported-1";

#[derive(Serialize, Deserialize)]
struct OnDisk {
    format: String,
    /// Secret keys, hex (empty once sealed).
    #[serde(default)]
    keys: Vec<String>,
    /// The public keys, hex, in store order (kept beside a sealed store, so a locked signer can
    /// still name them in its public bundle).
    #[serde(default)]
    pubkeys: Vec<String>,
    /// The keys sealed under the wallet passphrase (S4): the JSON array of `keys`, sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<crate::seal::Sealed>,
}

pub struct Imported {
    path: PathBuf,
    keys: Vec<SecretKey>,
    /// Public keys in store order (always known).
    pubs: Vec<[u8; 33]>,
    /// The passphrase-derived seal is in force: new imports are sealed, keys load on unlock.
    sealed: Option<crate::seal::Sealed>,
    /// While sealed and unlocked: the passphrase, to reseal after an import.
    pass: Option<yew_core::keys::SecretString>,
}

impl Drop for Imported {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for Imported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Imported({} keys)", self.keys.len())
    }
}

impl Imported {
    fn parse_keys(path: &Path, hexes: &[String]) -> Result<Vec<SecretKey>, String> {
        hexes
            .iter()
            .map(|h| {
                let b: Zeroizing<[u8; 32]> = hex::decode(h)
                    .map(Zeroizing::new)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(&b[..]).ok())
                    .map(Zeroizing::new)
                    .ok_or_else(|| format!("{}: a key is not 32 bytes", path.display()))?;
                SecretKey::from_secret_bytes(*b)
                    .map_err(|_| format!("{}: a key is out of range", path.display()))
            })
            .collect()
    }

    pub fn load(dir: &Path) -> Result<Imported, String> {
        let path = dir.join(FILE);
        let (keys, pubs, sealed) = match std::fs::read(&path) {
            Ok(t) => {
                let t = Zeroizing::new(t);
                // fixed messages: a parse error would quote the file, which may hold a key
                let mut d: OnDisk = serde_json::from_slice(&t)
                    .map_err(|_| format!("{}: damaged (not the expected JSON)", path.display()))?;
                if d.format != FORMAT {
                    d.keys.zeroize();
                    return Err(format!("{}: unknown format", path.display()));
                }
                let keys = Self::parse_keys(&path, &d.keys);
                d.keys.zeroize();
                let keys = keys?;
                let pubs = if d.sealed.is_some() {
                    d.pubkeys
                        .iter()
                        .map(|h| {
                            hex::decode(h)
                                .ok()
                                .and_then(|b| <[u8; 33]>::try_from(b).ok())
                                .ok_or_else(|| format!("{}: a public key", path.display()))
                        })
                        .collect::<Result<Vec<_>, String>>()?
                } else {
                    keys.iter()
                        .map(|k| secp256k1::PublicKey::from_secret_key(k).serialize())
                        .collect()
                };
                (keys, pubs, d.sealed)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), Vec::new(), None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Imported {
            path,
            keys,
            pubs,
            sealed,
            pass: None,
        })
    }

    pub fn get(&self, index: u32) -> Option<&SecretKey> {
        self.keys.get(index as usize)
    }

    /// The compressed public keys, in store order.
    pub fn pubkeys(&self) -> Vec<[u8; 33]> {
        self.pubs.clone()
    }

    /// Seal the store under `pass` (`encryptwallet`); the keys stay loaded until [`Self::lock`].
    /// A store already sealed (a retried `encryptwallet`) is not sealed again: `pass` must open
    /// it and its keys are loaded; another passphrase is an error (never an empty list sealed
    /// over the keys of a locked store).
    pub fn encrypt(&mut self, pass: &str) -> Result<(), String> {
        if let Some(s) = &self.sealed {
            if self.pass.is_some() {
                // unlocked: the keys in memory are current; only the passphrase is checked
                return match crate::seal::open(pass, s) {
                    Some(mut p) => {
                        zeroize::Zeroize::zeroize(&mut p);
                        Ok(())
                    }
                    None => {
                        Err("the imported keys are already sealed under another passphrase".into())
                    }
                };
            }
            if !self.unlock(pass, true)? {
                return Err("the imported keys are already sealed under another passphrase".into());
            }
            return Ok(());
        }
        let first = crate::seal::seal(pass, b"[]")?;
        self.pass = Some(yew_core::keys::SecretString::new(pass.to_string()));
        self.sealed = Some(first);
        // not written: the store stays as the file is, so a retry starts from the file's keys
        if let Err(e) = self.save() {
            self.sealed = None;
            self.pass = None;
            return Err(e);
        }
        Ok(())
    }

    /// Open the sealed store (`walletpassphrase`); false for a wrong passphrase. In an encrypted
    /// wallet (`wallet_encrypted`) a store that is not sealed, empty or not, is sealed here.
    pub fn unlock(&mut self, pass: &str, wallet_encrypted: bool) -> Result<bool, String> {
        let Some(s) = &self.sealed else {
            if wallet_encrypted {
                self.encrypt(pass)?;
            }
            return Ok(true);
        };
        let Some(plain) = crate::seal::open(pass, s) else {
            return Ok(false);
        };
        let plain = Zeroizing::new(plain);
        let hexes: Zeroizing<Vec<String>> = Zeroizing::new(
            serde_json::from_slice(&plain)
                .map_err(|_| format!("{}: the sealed content is damaged", self.path.display()))?,
        );
        self.keys = Self::parse_keys(&self.path, &hexes)?;
        self.pass = Some(yew_core::keys::SecretString::new(pass.to_string()));
        Ok(true)
    }

    /// Forget the keys of a sealed store (`walletlock`).
    pub fn lock(&mut self) {
        if self.sealed.is_some() {
            self.wipe();
            self.pass = None;
        }
    }

    fn wipe(&mut self) {
        for k in &mut self.keys {
            k.non_secure_erase();
        }
        self.keys.clear();
    }

    /// Add `key` unless it is held; its index and whether it was new. Written before returning.
    pub fn add(&mut self, key: SecretKey) -> Result<(u32, bool), String> {
        if let Some(i) = self.keys.iter().position(|k| k == &key) {
            return Ok((i as u32, false));
        }
        if self.sealed.is_some() && self.pass.is_none() {
            return Err("the wallet is locked".into());
        }
        self.keys.push(key);
        self.pubs
            .push(secp256k1::PublicKey::from_secret_key(&key).serialize());
        if let Err(e) = self.save() {
            if let Some(mut k) = self.keys.pop() {
                k.non_secure_erase();
            }
            self.pubs.pop();
            return Err(e);
        }
        Ok((self.keys.len() as u32 - 1, true))
    }

    fn save(&self) -> Result<(), String> {
        use std::io::Write;
        let hexes: Zeroizing<Vec<String>> = Zeroizing::new(
            self.keys
                .iter()
                .map(|k| hex::encode(Zeroizing::new(k.to_secret_bytes())))
                .collect(),
        );
        let mut d = match &self.pass {
            Some(pass) if self.sealed.is_some() => {
                let plain = Zeroizing::new(serde_json::to_vec(&*hexes).map_err(|e| e.to_string())?);
                OnDisk {
                    format: FORMAT.into(),
                    keys: Vec::new(),
                    pubkeys: self.pubs.iter().map(hex::encode).collect(),
                    sealed: Some(crate::seal::seal(pass, &plain)?),
                }
            }
            _ => OnDisk {
                format: FORMAT.into(),
                keys: hexes.to_vec(),
                pubkeys: self.pubs.iter().map(hex::encode).collect(),
                sealed: None,
            },
        };
        let text = serde_json::to_vec(&d).map(Zeroizing::new);
        d.keys.zeroize();
        let text = text.map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        crate::pqimported::remove_stale(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&text)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        // the file being replaced by a sealed one is overwritten once the new one is in place
        let old = if self.sealed.is_some() {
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
        Ok(())
    }
}
