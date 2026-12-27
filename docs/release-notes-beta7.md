# YEW beta7 release notes (draft)

- **yewd: `yugen_outgoing_pending` (`z_gettotalbalance`) and `outgoing_pending`
  (`yugen_getbalances`) count more.** Until now they were the payments waiting for the next sync.
  They now also hold the notes of a Yugen send that is not mined yet, whole, so the change of an
  unmined send is included; it moves back to the balance when the send is mined. ycashd's field of
  the same name counts the waiting payments only.
- **yewd: Sapling withdraw-only is now called Sapling no-deposit**, as in ycashd: the refusal texts
  begin "Sapling no longer accepts new funds:", give the amount in YEC and keep
  `bad-txns-sapling-no-deposit`. No rule changes. The height is read
  from `getblockchaininfo.saplingNoDeposit`, or from the old `saplingWithdrawOnly` where a node
  (up to 6.25.0-beta6) reports only that.
