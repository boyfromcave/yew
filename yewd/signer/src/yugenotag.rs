// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The signer's record of outgoing-tag counters (decision record Y-W13 §5.3, finding G;
//! `yewd/docs/decisions/2026-11-29-signer-trust-boundary.md`).
//!
//! yugen-spec §7.5 restores a wallet's own outputs by computing `otag(ovk_view, epoch, c)` for
//! `c = 0, 1, …` until `OTAG_GAP` consecutive counters have no tag on chain. A signer that
//! signed any counter below a fixed bound (4,096) let a hostile engine put change at a counter
//! such a restore never reaches. This record closes that: per epoch it keeps `top`, one past
//! the highest counter the signer has signed (or has been shown on chain, below), and the
//! signer signs a counter `c` only when `c < top + OTAG_GAP` and `c < OTAG_SIGN_BOUND`
//! (**Original**, the Ycash developers 2026, on SPEC-53's signer rule, which asks for exactly
//! the next counter; the gap keeps a run that fails after signing from blocking the next one).
//! Every counter of every output the signer signs is checked and recorded, own change or not,
//! so the counters it has signed form a chain from below `OTAG_GAP` with no step above the
//! gap: a spec restore walks it as long as the transfers were mined.
//!
//! **After a restore** the record is empty while the chain is not. The engine then reports the
//! account's tags it found on chain ([`yewd_proto::Request::YugenOtagReport`]); the façade
//! fetches each named transfer from its node (the engine names a height and a txid; the bytes
//! are the node's), and the signer accepts a reported counter only when the transfer's tag at
//! that output is its own `otag` for that counter in the epoch of the transfer's anchor, and
//! only along a chain from its current top with no step above the gap. A tag the engine could
//! compute (it holds `ovk_view`) but that is not on chain is therefore not accepted, and one on
//! chain far above the rest (a deposit an attacker paid for) is not reached; a chain of such
//! deposits is one a spec restore walks too.
//!
//! The file is `<signer dir>/yugen-otag.json` (0600), the account's fingerprint with the tops
//! of the most recent epochs. It holds no secret. Losing it loses nothing but the record,
//! which the next report rebuilds.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yewd_proto::{refuse, OTAG_GAP, OTAG_SIGN_BOUND};

use crate::sign::Refused;

pub const FILE: &str = "yugen-otag.json";
const FORMAT: &str = "yewd-signer-yugen-otag-1";
/// Epochs kept (an anchor is at most a few hundred blocks old; an epoch is 8,064).
const EPOCHS_KEPT: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct OnDisk {
    format: String,
    /// The account's seed fingerprint: a record of another account is not this one's.
    account: String,
    /// Epoch -> one past the highest counter signed or accepted from the chain.
    tops: BTreeMap<u32, u32>,
}

/// The record, read from its file at first use.
pub struct OtagBook {
    path: PathBuf,
    rec: Option<OnDisk>,
}

/// Admits `counters`, in order, against `top`: each must be below `top + OTAG_GAP` (with `top`
/// moved past each one admitted) and below `OTAG_SIGN_BOUND`. The new top, or the first
/// counter refused.
pub fn admit(top: u32, counters: &[u32]) -> Result<u32, u32> {
    let mut t = top;
    for &c in counters {
        if c >= OTAG_SIGN_BOUND || c >= t.saturating_add(OTAG_GAP) {
            return Err(c);
        }
        t = t.max(c + 1);
    }
    Ok(t)
}

/// Moves `top` along `seen` (counters shown on chain, any order) as far as a chain with no
/// step above the gap reaches; the counters past a break are not reached.
pub fn extend(top: u32, seen: &[u32]) -> u32 {
    let mut s: Vec<u32> = seen.to_vec();
    s.sort_unstable();
    s.dedup();
    let mut t = top;
    for c in s {
        if c < t {
            continue;
        }
        if c >= OTAG_SIGN_BOUND || c >= t.saturating_add(OTAG_GAP) {
            break;
        }
        t = c + 1;
    }
    t
}

fn failed<T>(m: String) -> Result<T, Refused> {
    Err((refuse::FAILED, m))
}

impl OtagBook {
    pub fn new(dir: &Path) -> OtagBook {
        OtagBook {
            path: dir.join(FILE),
            rec: None,
        }
    }

    fn rec(&mut self, account: &str) -> Result<&mut OnDisk, Refused> {
        if self.rec.is_none() {
            let d = match std::fs::read(&self.path) {
                Ok(b) => {
                    let d: OnDisk = serde_json::from_slice(&b).map_err(|_| {
                        (
                            refuse::FAILED,
                            format!("{}: damaged (not the expected JSON)", self.path.display()),
                        )
                    })?;
                    if d.format != FORMAT {
                        return failed(format!("{}: unknown format", self.path.display()));
                    }
                    d
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::default(),
                Err(e) => return failed(format!("{}: {e}", self.path.display())),
            };
            self.rec = Some(d);
        }
        let r = self.rec.as_mut().expect("loaded");
        if r.account != account {
            // another account's record (or none): this account starts from nothing
            *r = OnDisk {
                format: FORMAT.into(),
                account: account.into(),
                tops: BTreeMap::new(),
            };
        }
        Ok(r)
    }

    /// One past the highest counter of `epoch` on record for `account` (0: none).
    pub fn top(&mut self, account: &str, epoch: u32) -> Result<u32, Refused> {
        Ok(self.rec(account)?.tops.get(&epoch).copied().unwrap_or(0))
    }

    /// Records `top` for `epoch` (never lowers it) and writes the file before answering.
    pub fn set(&mut self, account: &str, epoch: u32, top: u32) -> Result<(), Refused> {
        let r = self.rec(account)?;
        let before = r.clone();
        let t = r.tops.entry(epoch).or_insert(0);
        if top <= *t {
            return Ok(());
        }
        *t = top;
        while r.tops.len() > EPOCHS_KEPT {
            let oldest = *r.tops.keys().next().expect("non-empty");
            r.tops.remove(&oldest);
        }
        let text = serde_json::to_vec_pretty(&*r).map_err(|e| (refuse::FAILED, e.to_string()))?;
        if let Err(e) = write_file(&self.path, &text) {
            // what is on record stays what is on disk
            self.rec = Some(before);
            return failed(format!("{}: {e}", self.path.display()));
        }
        Ok(())
    }
}

fn write_file(path: &Path, text: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(text).and_then(|_| f.sync_all())?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_is_admitted_within_the_gap_of_the_top_only() {
        assert_eq!(admit(0, &[0, 1]), Ok(2));
        assert_eq!(admit(0, &[19]), Ok(20));
        assert_eq!(admit(0, &[20]), Err(20));
        // the second output's window counts the first's counter
        assert_eq!(admit(0, &[19, 38]), Ok(39));
        assert_eq!(admit(0, &[18, 39]), Err(39));
        // a counter below the top (reuse) is admitted and moves nothing
        assert_eq!(admit(30, &[3]), Ok(30));
        // the hard ceiling stays
        assert_eq!(admit(4090, &[4095]), Ok(4096));
        assert_eq!(admit(4095, &[4096]), Err(4096));
    }

    #[test]
    fn the_chain_is_followed_to_its_first_break() {
        assert_eq!(extend(0, &[]), 0);
        assert_eq!(extend(0, &[3, 1, 0, 5]), 6);
        assert_eq!(extend(0, &[19, 38, 57]), 58);
        // a tag far above the rest is not reached, and nothing past it
        assert_eq!(extend(0, &[1, 2, 4000, 4001]), 3);
        assert_eq!(extend(10, &[2, 29]), 30);
        assert_eq!(extend(10, &[30]), 10);
    }

    #[test]
    fn the_record_is_per_account_never_lowered_and_written() {
        let d = std::env::temp_dir().join(format!("yewd-otag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut b = OtagBook::new(&d);
        assert_eq!(b.top("a", 7).unwrap(), 0);
        b.set("a", 7, 5).unwrap();
        b.set("a", 7, 3).unwrap();
        assert_eq!(b.top("a", 7).unwrap(), 5);
        let mut b = OtagBook::new(&d);
        assert_eq!(b.top("a", 7).unwrap(), 5, "read back from the file");
        assert_eq!(
            b.top("b", 7).unwrap(),
            0,
            "another account starts from nothing"
        );
        for e in 0..20 {
            b.set("b", e, 1).unwrap();
        }
        let mut b = OtagBook::new(&d);
        assert_eq!(b.top("b", 0).unwrap(), 0, "old epochs are dropped");
        assert_eq!(b.top("b", 19).unwrap(), 1);
        std::fs::write(d.join(FILE), b"{").unwrap();
        assert!(
            OtagBook::new(&d).top("b", 19).is_err(),
            "a damaged record refuses"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
