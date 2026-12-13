// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Sapling withdraw-only (ycash6 `doc/yugen-node.md` "Sapling withdraw-only", PQREADY plan
//! PQ-D8, PQ-D13, N-6): from the height `W` a transaction whose signed `valueBalanceSapling` is
//! negative (value entering Sapling) is invalid (`bad-txns-sapling-withdraw-only`, ycash6 #227,
//! kogany #79). The node reports `W` in `getblockchaininfo.saplingWithdrawOnly {height,
//! nextblock}`, present only where it is set; yewd reads it with the next block
//! ([`crate::build::next_block`]) before every build, never from a constant.
//!
//! ycashd's wallet refuses such a send by name before any proof is made; these are its texts
//! (`src/wallet/wallet_tx_builder.cpp` `SaplingWithdrawOnlyMessage`, `src/wallet/rpcwallet.cpp`
//! `z_shieldcoinbase`, `src/rpc/yellowbackwallet.cpp` `RefuseSaplingToIfWithdrawOnly`). A send
//! from a Sapling address keeps its Sapling change (its notes cover the payments and the change),
//! and a transparent or post-quantum source's change is transparent, so no change is ever routed
//! into Sapling where it would make the value balance negative.

use serde_json::Value;

/// The withdraw-only height of a `getblockchaininfo` answer (`saplingWithdrawOnly.height`);
/// `None` where the node has none (the object is absent).
pub fn height_of(info: &Value) -> Option<u32> {
    info["saplingWithdrawOnly"]["height"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
}

/// ycashd `IsSaplingWithdrawOnlyActive(consensus, next)`: the height is set and the next block
/// is at or above it.
pub fn active(w: Option<u32>, next: u32) -> bool {
    w.is_some_and(|w| next >= w)
}

/// ycashd `SaplingWithdrawOnlyMessage(consensus, added)`.
pub fn message(w: u32, added: i64) -> String {
    format!(
        "Sapling withdraw-only: from height {w} no transaction may add value to the Sapling pool, and this one \
         would add {} (bad-txns-sapling-withdraw-only). Send to a transparent, post-quantum or Yugen address; \
         Sapling notes can still be spent, with Sapling change.",
        crate::rpc::format_money(added)
    )
}

/// ycashd `TransactionEffects::SaplingWithdrawOnlyRefusal`: the refusal of a transaction whose
/// Sapling outputs (`sapling_out`, change included) exceed the Sapling notes it spends
/// (`sapling_spent`) where the rule applies at `next`.
pub fn refusal(w: Option<u32>, next: u32, sapling_out: i64, sapling_spent: i64) -> Option<String> {
    let w = w.filter(|w| next >= *w)?;
    let added = sapling_out - sapling_spent;
    (added > 0).then(|| message(w, added))
}

/// ycashd `RefuseSaplingToIfWithdrawOnly`: a vault spend or a bond withdrawal paying a Sapling
/// `to` (its inputs are transparent).
pub fn bad_address_to(w: u32, to: &str) -> String {
    format!(
        "bad-address: to: Sapling withdraw-only: from height {w} no transaction may add value to the Sapling pool, so \
         this cannot pay the Sapling address {to} (bad-txns-sapling-withdraw-only); give a transparent address as `to`"
    )
}

impl crate::Wallet {
    /// ycashd `RefuseSaplingToIfWithdrawOnly`: at the call of `yed_redeem` (and its VOID
    /// release), `yed_claim` and `yed_withdrawbond`, before any carrier or coin selection, a
    /// Sapling `to` is refused where the next block is at or above the withdraw-only height.
    pub(crate) async fn refuse_sapling_to_if_withdraw_only(
        &self,
        node: &dyn crate::node::Node,
        to: &str,
    ) -> Result<(), crate::RpcError> {
        if to.is_empty() || !self.is_sapling(to) {
            return Ok(());
        }
        let next = crate::build::next_block(node).await?;
        match next
            .sapling_withdraw_only
            .filter(|_| next.sapling_withdraw_only_active())
        {
            Some(w) => Err(crate::RpcError::new(
                crate::code::INVALID_PARAMETER,
                bad_address_to(w, to),
            )),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_height_is_read_from_the_node() {
        assert_eq!(height_of(&json!({"blocks": 5})), None);
        assert_eq!(
            height_of(&json!({"saplingWithdrawOnly": {"height": 20, "nextblock": false}})),
            Some(20)
        );
        assert_eq!(height_of(&json!({"saplingWithdrawOnly": null})), None);
    }

    #[test]
    fn active_from_the_height_at_the_next_block() {
        assert!(!active(None, 1_000_000));
        assert!(!active(Some(20), 19));
        assert!(active(Some(20), 20));
        assert!(active(Some(20), 21));
    }

    #[test]
    fn refusal_only_where_value_enters_sapling() {
        // below the height, or with no height: nothing
        assert_eq!(refusal(None, 30, 100, 0), None);
        assert_eq!(refusal(Some(20), 19, 100, 0), None);
        // a deposit: refused with what it would add
        assert_eq!(
            refusal(Some(20), 20, 150_000_000, 0),
            Some(message(20, 150_000_000))
        );
        // vb = 0 and a withdrawal with Sapling change: allowed
        assert_eq!(refusal(Some(20), 20, 100, 100), None);
        assert_eq!(refusal(Some(20), 21, 90, 100), None);
        // one zatoshi over the notes spent
        assert_eq!(refusal(Some(20), 20, 101, 100), Some(message(20, 1)));
    }

    #[test]
    fn the_texts_are_ycashds() {
        assert_eq!(
            message(20, 150_000_000),
            "Sapling withdraw-only: from height 20 no transaction may add value to the Sapling pool, and this one would add 1.50 (bad-txns-sapling-withdraw-only). Send to a transparent, post-quantum or Yugen address; Sapling notes can still be spent, with Sapling change."
        );
        assert_eq!(
            bad_address_to(7, "ys1x"),
            "bad-address: to: Sapling withdraw-only: from height 7 no transaction may add value to the Sapling pool, so this cannot pay the Sapling address ys1x (bad-txns-sapling-withdraw-only); give a transparent address as `to`"
        );
    }
}
