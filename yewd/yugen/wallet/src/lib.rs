// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! yewd's Yugen wallet (beta4 Yugen addendum §3.2, M1). Keys, addresses, notes and the transfer
//! come from the specification's reference implementation (`yugen-spec/yugen-ref`, spec 0.5.1,
//! `d25a89c`); the two mode-0 wallet provers from `yugen-proof-a` (`f79c8b5`) and
//! `yugen-proof-b2` (`2b0cb46`). Decisions: `../docs/decisions.md`.

pub mod account;
pub mod build;
pub mod dpf;
pub mod hosts;
pub mod engine;
pub mod node;
#[cfg(feature = "provers")]
pub mod prove;
pub mod scan;
pub mod schedule;
pub mod store;
pub mod tx;
pub mod yaddr;

pub use yugen_ref::hash::{B32, B48};

/// Value in zatoshi to a decimal YEC amount.
pub fn coins(z: u64) -> f64 {
    z as f64 / 1e8
}
/// A user-given YEC amount (a JSON number or a decimal string) to zatoshi, exactly: refused when
/// it is not positive, has more than 8 decimals, is not a plain decimal, or exceeds `MAX_MONEY`.
/// Never rounds and never defaults.
pub fn parse_amount(v: &serde_json::Value) -> Result<u64, String> {
    let max = yugen_ref::params::MAX_MONEY;
    let z = match v {
        serde_json::Value::String(s) => parse_decimal(s.trim()),
        // a JSON number: it must name an exact zatoshi count (no rounding)
        serde_json::Value::Number(n) => n.as_f64().filter(|c| c.is_finite() && *c >= 0.0).and_then(|c| {
            let z = (c * 1e8).round();
            (z / 1e8 == c && z <= max as f64).then_some(z as u64)
        }),
        _ => None,
    };
    match z {
        Some(z) if z > 0 && z <= max => Ok(z),
        _ => Err(format!("invalid amount {v}: a positive YEC amount with at most 8 decimals, at most 21,000,000")),
    }
}

/// `"12.345"` to zatoshi; `None` for a sign, an exponent, more than 8 decimals or overflow.
fn parse_decimal(s: &str) -> Option<u64> {
    let (i, f) = s.split_once('.').unwrap_or((s, ""));
    if (i.is_empty() && f.is_empty()) || f.len() > 8 || !i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = if i.is_empty() { 0 } else { i.parse().ok()? };
    let frac: u64 = if f.is_empty() { 0 } else { format!("{f:0<8}").parse().ok()? };
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

/// Decision N-A2: the Yugen account seed of a wallet whose seed is a BIP 39 phrase is
/// `BLAKE2b-256(personal "Ycash_YugenSeed_", bip39_seed)` over the 64-byte BIP 39 seed (empty
/// BIP 39 passphrase), exactly as ycashd derives it (`yugenwallet::DerivedSeed`), so one phrase
/// gives the same Yugen addresses in ycashd and in yewd.
pub fn yugen_seed_from_bip39(bip39_seed: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let h = blake2b_simd::Params::new().hash_length(32).personal(b"Ycash_YugenSeed_").hash(bip39_seed);
    zeroize::Zeroizing::new(h.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::parse_amount;
    use serde_json::json;

    #[test]
    fn amounts_are_exact_or_refused() {
        assert_eq!(parse_amount(&json!(1)), Ok(100_000_000));
        assert_eq!(parse_amount(&json!(0.1)), Ok(10_000_000));
        assert_eq!(parse_amount(&json!(0.00000001)), Ok(1));
        assert_eq!(parse_amount(&json!("12.34567891")), Ok(1_234_567_891));
        assert_eq!(parse_amount(&json!(".5")), Ok(50_000_000));
        assert_eq!(parse_amount(&json!("21000000")), Ok(21_000_000 * 100_000_000));
        for bad in [json!(0), json!(-1), json!("-1"), json!(0.000000001), json!("1.000000001"), json!("1e3"), json!("abc"), json!(""), json!("."), json!("21000000.00000001"), json!(null), json!(true)] {
            assert!(parse_amount(&bad).is_err(), "{bad} accepted");
        }
    }
}
