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
//! signer signs a counter `c` only when `c == top` (the next one; each output of a transfer
//! the next after the one before it) and `c < OTAG_SIGN_BOUND` (**Original**, the Ycash
//! developers 2026, on SPEC-53's signer rule, which asks for exactly the next counter). Every
//! counter of every output the signer signs is checked and recorded, own change or not, so the
//! counters it has signed are `0, 1, …, top - 1` of the epoch with no gap and no repeat: a spec
//! restore walks them as long as no 20 in a row went unmined.
//!
//! **No counter is signed twice** (sixth review round, 7): a counter below the top was signed
//! by this signer or may be on chain (a report moved the top past it, or the record is an older
//! one that kept the top only), so its tag may already be public, and a second output with the
//! same tag would link the two transfers. Every counter below the top therefore counts as
//! used, and the rule above is "at most the top, none skipped" (third round) with "none
//! below the top" added. A transfer or deposit that failed after its signature has burnt its
//! counters: the engine asks for the top again and the retry takes the next ones. The record
//! is written before the signature leaves.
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
//! of the most recent epochs (every counter below a top counts as used, so the tops are the
//! whole record). It holds no secret. Losing it loses the record, which the next report
//! rebuilds from the chain; a counter signed before the loss whose tag the report does not
//! name (an engine that withholds it) is not known to be used then.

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

/// Admits `counters`, in order, against `top`: each must be exactly the next counter (`top`
/// for the first, one more for each after it: none skipped, none below the top, none twice)
/// and below `OTAG_SIGN_BOUND`. The new top, or the first counter refused.
///
/// (Third review round, item 5 of the README's residuals: the rule was `c < top + OTAG_GAP`,
/// which let one transfer signed at `top + 18, top + 19` that is never mined, then a retry at
/// `top + 38, top + 39`, leave a step of 39 on chain that a restore by the spec's gap of 20
/// does not cross. Sixth review round, 7: a counter below the top was admitted too, so a
/// hostile engine could put counter 0 on every output and make the account's transfers
/// linkable by their identical tags; every counter below the top counts as used now. The
/// chain's own tags still move the top by the gap: [`extend`].)
pub fn admit(top: u32, counters: &[u32]) -> Result<u32, u32> {
    let mut t = top;
    for &c in counters {
        if c >= OTAG_SIGN_BOUND || c != t {
            return Err(c);
        }
        t = c + 1;
    }
    Ok(t)
}

/// Moves `top` along `seen` (counters shown on chain, any order) as far as a chain with no
/// step above the gap reaches; the counters past a break are not reached. Every counter below
/// the new top counts as used from then on (shown on chain, or between two that are: a counter
/// this signer may have signed before its record was lost), and none of them is signed again.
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
    ///
    /// Fifth review round, B: a top that changes nothing inserts nothing (an empty report for
    /// an epoch far ahead once left a zero entry that pushed the real epochs out); when more
    /// than [`EPOCHS_KEPT`] epochs are held, the one being set is never dropped, an epoch
    /// whose top is zero goes first, then the lowest. The epochs a caller can name are bounded
    /// before this: a report's by the chain the façade reads (only an epoch with an
    /// own tag on the façade's chain moves), a signature's by the façade's node tip
    /// (the anchor height is at most the tip).
    pub fn set(&mut self, account: &str, epoch: u32, top: u32) -> Result<(), Refused> {
        let r = self.rec(account)?;
        if top <= r.tops.get(&epoch).copied().unwrap_or(0) {
            return Ok(());
        }
        let before = r.clone();
        r.tops.insert(epoch, top);
        while r.tops.len() > EPOCHS_KEPT {
            let victim = r
                .tops
                .iter()
                .find(|(e, t)| **e != epoch && **t == 0)
                .or_else(|| r.tops.iter().find(|(e, _)| **e != epoch))
                .map(|(e, _)| *e);
            match victim {
                Some(v) => {
                    r.tops.remove(&v);
                }
                None => break,
            }
        }
        let text = serde_json::to_vec_pretty(&*r).map_err(|e| (refuse::FAILED, e.to_string()))?;
        if let Err(e) = write_file(&self.path, &text) {
            // what is on record stays what is on disk
            self.rec = Some(before);
            return failed(format!("{}: {e}", self.path.display()));
        }
        Ok(())
    }

    /// The epochs on record (for tests and the report's bound).
    pub fn epochs(&mut self, account: &str) -> Result<Vec<(u32, u32)>, Refused> {
        Ok(self
            .rec(account)?
            .tops
            .iter()
            .map(|(e, t)| (*e, *t))
            .collect())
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
    fn a_counter_is_admitted_at_the_top_or_below_only() {
        assert_eq!(admit(0, &[0, 1]), Ok(2));
        assert_eq!(admit(0, &[1]), Err(1));
        assert_eq!(admit(0, &[19]), Err(19));
        // the second output's counts the first's
        assert_eq!(admit(5, &[5, 6]), Ok(7));
        assert_eq!(admit(5, &[5, 7]), Err(7));
        // third review round: an unmined transfer at the old gap's edge, then a retry at the
        // next edge, is no longer signed
        assert_eq!(admit(0, &[18, 19]), Err(18));
        assert_eq!(admit(20, &[38, 39]), Err(38));
        // sixth round, 7: a counter below the top, or one counter twice, is refused
        assert_eq!(admit(30, &[3]), Err(3));
        assert_eq!(admit(2, &[0, 1]), Err(0));
        assert_eq!(admit(0, &[0, 0]), Err(0));
        assert_eq!(admit(5, &[5, 5]), Err(5));
        assert_eq!(admit(5, &[6, 5]), Err(6));
        // the hard ceiling stays
        assert_eq!(admit(4095, &[4095]), Ok(4096));
        assert_eq!(admit(4096, &[4096]), Err(4096));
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
        // fifth round, B: reports that change nothing for epochs far ahead insert nothing, so
        // the real epochs stay; and a zero entry left in a file goes before a real one
        let mut b = OtagBook::new(&d);
        b.set("c", 3, 7).unwrap();
        for e in 1000..1100 {
            b.set("c", e, 0).unwrap();
        }
        assert_eq!(b.epochs("c").unwrap(), vec![(3, 7)]);
        // a real write after them (before: the zero entries held the newest places and the
        // real epochs were dropped, top back to 0: a counter signed again)
        b.set("c", 4, 1).unwrap();
        assert_eq!(b.top("c", 3).unwrap(), 7);
        let mut b = OtagBook::new(&d);
        assert_eq!(
            b.top("c", 3).unwrap(),
            7,
            "the real epoch is still on record"
        );
        // the epoch being set is never the one dropped, even when it is the lowest
        for e in 10..10 + EPOCHS_KEPT as u32 {
            b.set("c", e, 1).unwrap();
        }
        b.set("c", 2, 5).unwrap();
        assert_eq!(b.top("c", 2).unwrap(), 5);
        assert_eq!(b.epochs("c").unwrap().len(), EPOCHS_KEPT);
        // sixth round, 7: a record written before the rule (the top only) means every counter
        // below its top is used: none of them is admitted again, the top is
        std::fs::write(
            d.join(FILE),
            br#"{"format": "yewd-signer-yugen-otag-1", "account": "old", "tops": {"7": 5}}"#,
        )
        .unwrap();
        let mut b = OtagBook::new(&d);
        let top = b.top("old", 7).unwrap();
        for c in 0..5 {
            assert_eq!(admit(top, &[c]), Err(c), "counter {c} below the old top");
        }
        assert_eq!(admit(top, &[5, 6]), Ok(7));
        std::fs::write(d.join(FILE), b"{").unwrap();
        assert!(
            OtagBook::new(&d).top("b", 19).is_err(),
            "a damaged record refuses"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
