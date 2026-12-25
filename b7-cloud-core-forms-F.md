APPROVE 9e813cf308b096107c2ef6f7f4fea9a988cb7930

Re-reader F, adversarial, on the store and the gate. Diff `99862339ea4ff5dd66f97f6d9b9bf1889f6bb7ce..9e813cf308b096107c2ef6f7f4fea9a988cb7930`.

No blocker. No wrong behaviour that a user or the network can reach. Every finding of review D is closed. No new defect in the fix commits. Four follow-ups, none blocks.

## Findings of review D

| # | State | Evidence |
|---|---|---|
| D1 one outpoint in both coin tables | closed | `store.rs`, `put_utxo` refuses it in either order. `COINS` skips the `utxos` row. `Store::open` deletes it. Faults 1 to 6 caught. My probe of 20,000 random steps finds no way round it (below). |
| D2 the gate pays forms it must not | closed | `YecToPq`, `SaplingToPq`, `PqToSapling`, `CarrierFromPq` compare with `pqpkh_of`. `PqSpend` and five more paths refuse scheme 3 and multisig. Faults 7 to 11, 35, 36 caught. My matrix agrees. The YED paths, which D did not name, are follow-up 1. |
| D3 first byte of the key script | closed | `pqpkh_shape_is_exact` tries all 255 other bytes. Fault 30 caught. |
| D4 sizes and dust | closed | `money_and_fees`. Faults 31 to 33 caught. |
| D5 label limit in bytes | closed | `multisig_rows_are_bounded`. Fault 34 caught. |
| D6 duplicate key in the fixture | closed | `json_without_duplicate_keys` and its test. By reading; the tests pass. |
| D7 no length limit before base58 | closed | `keys.rs`, `base58check_decode`: 95 bytes. Fault 13 caught. 5,000,000 characters are refused at once by every parser. |

## The three questions

**1. The store.** No. After any order an outpoint reads as one coin.
- Probe: 20,000 random steps of `upsert_utxo`, `replace_utxos`, `put_utxo`, `remove_utxo`, `forget_tx`, a new open, and an older build that rewrites `utxos` alone. 8 outpoints, 6 classes. After each step `utxos()` and `utxo_class` were equal to a model. 2,887 rewrites by the older build, 956 lists with a repeated outpoint, all refused and rolled back.
- Which class wins: the multisig row, when another build left the outpoint in both. Within this build the second `put_utxo` is refused, and `upsert_utxo` replaces the first.
- A rescan and a reorg go through `put_utxos`, which empties both tables in one transaction. So a stale multisig row lives until the next sync only, and it is in no balance.
- A file without the `multisig_utxos` table opens and keeps its coins.
- A multisig or scheme 3 coin reaches no spendable balance. `classify` and `classify_pq_listed` give `FOREIGN` for both. `yec_balances` and `pq_yec_balance` count `YEC`, `FEE_RESERVE`, `PQ_OWNED` only.
- Time, 100,000 coins in each table, test build: write 0.7 s, read 0.26 s, open 18 ms.

**2. The gate.** Probe: 38 paths (each path that names a key with schemes 0, 1, 2, 3, 4, 255), 13 classes for the first input times 13 or none for the second, 4 output forms in 5 places.
- `Yec`, `Carrier`, `Shielded`, `CarrierFromSapling` pay no post-quantum form.
- `YecToPq`, `SaplingToPq`, `PqToSapling`, `CarrierFromPq` pay the named key of scheme 1 or 2. With scheme 0, 3, 4 or 255 they pay nothing.
- `PqSpend`, `PqSweep`, `Shield`, `Sweep`, `Release`, `IntentRelease` pay schemes 1 and 2 only.
- `YedTransfer`, `Mint`, `Redeem`, `Claim` accept scheme 3 and multisig outputs: follow-up 1.
- No path spends a `PQ_MULTISIG` coin that it classifies. The named first input is follow-up 2.

**3. The length limit.** It counts bytes and comes before the decoder. Tried on ten parsers and three networks: empty, a space, a NUL, one `1`, 95 and 96 times `1` and `z`, 5,000,000 times `1`, two-byte and four-byte characters just below and above 95 bytes, 1,000,000 emoji, full-width digits, a good address with a zero-width space or 60 spaces behind it. All refused, no panic, under 1 ms together. Good addresses of schemes 1 and 2 still parse. The Sprout address, the longest form a caller takes, is 95.

## Follow-ups

1. `core/src/gate.rs:598`, `:607`, `:614`. The YED paths do not look at scheme 3 or multisig outputs.
   - Input: `check(Path::YedTransfer, ..)` with a transfer payload, a `TOKEN` input and an output `20 <hash> 53 c2`. Accepted. `Mint`, `Redeem` and `Claim` do the same.
   - Not reachable. The builders take these scripts from `yed_holder_script` (scheme 2 only), `payee_script_of_address` (`parse_pq_yec_address`, schemes 1 and 2) and own keys. The node's dry run is mandatory on these paths.
   - The author's report names this limit. `no_unpaid_form` on the four paths would close it.
2. `core/src/gate.rs:460`. The named first input of `PqSweep`, `IntentRelease` and `Claim` is never classified, so a stored `PQ_MULTISIG` coin named there passes the gate.
   - Not reachable. `build_pq_coin_move` wants class `PQ_OWNED` and a `TX_PQPKH` script, and `pq_move` compares the script with the key. No key of this wallet signs for a multisig script.
   - This is older than the round and is documented. `PqSweep` could refuse a class that is known and is not `PQ_OWNED`.
3. `core/src/store.rs:1174`, `:647`, `:653`. No test has one transaction with a multisig coin and another coin at different output numbers. Faults 20, 21 and 22 drop `n` from the three comparisons and survive.
   - Input: a multisig payment with its change to a P2PKH key, `txid:0` and `txid:1`. With fault 20 the sync fails, with 21 the change is hidden, with 22 it is deleted.
   - The head is right: my probe uses two output numbers and catches all three.
4. Two more survivors on rules that are right.
   - `core/src/keys.rs:383`, fault 12: characters counted in place of bytes. Harmless, since the decoder stops at the first non-ASCII character.
   - `core/src/gate.rs:556`, fault 14: `YecToPq` that pays the recipient twice. Older than the branch. The random test does not happen to make that shape with allowed inputs.

## Planted faults

One active at a time, behind a switch, in a scratch clone. The reviewed tree was not changed. With none active the same tests pass.

| # | Fault | Caught by |
|---|---|---|
| 1 | `put_utxo`: no check for another coin over a multisig one | `an_outpoint_is_in_one_coin_table` |
| 2 | `put_utxo`: no check for a multisig coin over another | the same |
| 3 | the other class wins in `COINS` | the same |
| 4 | no clean-up at open | the same |
| 5 | `put_utxos` leaves `multisig_utxos` | the same, `a_multisig_coin_stays_out_of_the_utxos_table` |
| 6 | `replace_utxos` not in one transaction | `an_outpoint_is_in_one_coin_table` |
| 7 | `YecToPq` compares with `pq_coin_of` | `no_path_pays_a_form_this_build_must_not_pay` |
| 8 | `SaplingToPq` compares with `pq_coin_of` | the same |
| 9 | `PqSpend` without the form check | the same |
| 10 | the form check lets multisig through | the same |
| 11 | `PqSweep` without the form check | the same |
| 12 | length limit counts characters | **none** (follow-up 4) |
| 13 | length limit one too low | `base58check_has_a_length_limit` |
| 14 | `YecToPq` may pay the recipient twice | **none** (follow-up 4) |
| 15 | a replaced draft keeps its old expiry | `multisig_rows_round_trip` |
| 16 | `PqSpend` spends `PQ_MULTISIG` | `no_path_spends_a_multisig_coin` and 2 more |
| 18 | `collect` cuts a multisig script | `a_found_transaction_keeps_a_multisig_script` |
| 19 | `PqToSapling` spends `PQ_MULTISIG` | `no_path_spends_a_multisig_coin`, `sapling_pq_paths_property_over_every_class_and_shape` |
| 20 | `put_utxo` compares the txid only | **none** (follow-up 3) |
| 21 | `COINS` compares the txid only | **none** (follow-up 3) |
| 22 | the clean-up at open compares the txid only | **none** (follow-up 3) |
| 30 | `pq_coin_of` ignores the first byte | `pqpkh_shape_is_exact` |
| 31 | multisig dust 0 | `money_and_fees` |
| 32 | `script_sig_size` 0 for scheme 3 | the same |
| 33 | `script_sig_size_bound` 0 for scheme 3 | the same |
| 34 | label counted in characters | `multisig_rows_are_bounded` |
| 35 | `PqToSapling` change compares with `pq_coin_of` | `no_path_pays_a_form_this_build_must_not_pay` |
| 36 | `CarrierFromPq` change compares with `pq_coin_of` | the same |

28 faults, 23 caught, 5 not caught.
The five survivors were also run against the vector tests and 254 of the 316 core unit tests: none fails. Left out there: the Sapling and prover tests, `pq_send` and one slow sync test. The other faults were run against the unit tests of the store, the gate, the keys, the coins, the scripts and `any_to_any`, and two of the sync.

## What ran

| Command | Result |
|---|---|
| `cargo test --workspace --no-fail-fast` | 400 passed, 0 failed, 20 ignored. yew-core alone 396 passed. With the Sapling parameters. |
| `cd yewd && cargo test --workspace --no-fail-fast` | 376 passed, 1 failed: `a_pre_d9_book_opens_rewritten_also_read_only`. It needs a user that is not root. The same binary as an unprivileged user: passed. |
| `cargo fmt --all -- --check`, core and yewd | clean |
| 3 probes (store, gate, base58), not committed | as told above |

## Not verified

- The 20 ignored tests: they need live nodes, a live server or are measurements.
- A real reorg, restore or older build. The store calls and a simulated older build were tested.
- Clippy, the app shells and the web shell.
- The node's source. The rule for a scheme 3 coinbase in yewd (`coinbase_waived`) was read and its tests ran, but it was not compared with ycash6.
- The faults of the author's report for D6 and C4.
