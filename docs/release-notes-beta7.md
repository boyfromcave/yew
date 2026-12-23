# YEW beta7 release notes (draft)

- **yewd: `yugen_outgoing_pending` (`z_gettotalbalance`) and `outgoing_pending`
  (`yugen_getbalances`) count more.** Until now they were the payments waiting for the next sync.
  They now also hold the notes of a Yugen send that is not mined yet, whole, so the change of an
  unmined send is included; it moves back to the balance when the send is mined. ycashd's field of
  the same name counts the waiting payments only.
