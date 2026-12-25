APPROVE 99862339ea4ff5dd66f97f6d9b9bf1889f6bb7ce

Reviewer C. Focus: correctness against the node and the earlier findings.
Node read: ycash6 upgrade/pqready at 0f32cd2 (tip). The vectors are pinned at 0a72f53.
The eight vector files are the same at the tip and at the pin.

## Findings

No blocker. No should. Six nits. None can be reached in this build.

1. **nit** `core/src/gate.rs:629` (`Path::PqSpend`), also `Shield`, `PqSweep`, `IntentRelease`.
   Input: a transaction that spends a `PQ_OWNED` coin and pays `20 <hash> 53 c2` or `20 <hash> 52 c3`.
   `gate::check` accepts it on `PqSpend`. The other three paths accept both outputs too (run with a probe).
   Why: finding 3 closed only `Yec` and `Shielded`. On these four paths the address parser is the only guard.
   No builder can make the output: `parse_yec_destination` refuses both address forms.
   The Bonsai and multisig branches should decide this per path.
2. **nit** `core/src/gate.rs:525`, `:734`. The wide form lets a named scheme 3 key through.
   Input: `check(Path::YecToPq(PqKeyId { scheme: 3, .. }), tx)` with a scheme 3 output. Result: accepted.
   `Path::SaplingToPq` does the same. With `pqpkh_of` both would refuse.
   Why: the gate gives no second guard for Bonsai here. Only a caller that skips the parser can name such a key; there is none.
   A check `id.is_known()` until a first-use height exists would close it.
3. **nit** `core/src/gate.rs:525`, `:734`. No test pins the wide form on `YecToPq` and `SaplingToPq`.
   See the two surviving faults F3c and F3d below.
4. **nit** `yewd/wallet/src/send.rs:241` (`coinbase_waived`). The node's `IsCoinbaseShieldingWaived` uses `IsPQCoinbaseScript`.
   That function takes scheme 3 once Bonsai is active. yewd uses `pqpkh_of`, so it does not.
   Input: a watched scheme 3 coinbase output, between step 1 and step 2, with Bonsai active.
   yewd says "must be shielded", the node says waived. yewd holds no scheme 3 key, so no coin is lost.
   The Bonsai branch must change this caller.
5. **nit** `core/src/store.rs:1947` (`upsert_multisig_draft`). `INSERT OR REPLACE` by `id` alone.
   Input: draft id 5 of account 1 with 3 bytes, then draft id 5 of account 2 with 1 byte.
   The row now belongs to account 2 with the 1 byte container (run with a probe).
   Why: an imported draft could drop signatures already gathered. Nothing writes drafts yet.
6. **nit** `core/src/sync.rs:1093`. A script that is not P2PKH or `pqpkh_of` is cut to nothing in `found_txs`.
   Input: a found transaction with a multisig output. Its script is not kept.
   Why: correct today. The multisig branch must keep multisig scripts here, or an account added during a sync misses its coins.

## Earlier findings

| # | State | Evidence |
|---|---|---|
| 1 | closed | `pqpkh_of` equals `MatchPayToPQKeyHash` (standard.cpp:68). `pq_coin_of` equals `IsPQCoin` (pqshared.cpp:26). Dust 57 equals `GetPQDustThreshold`, which falls back to `CTxOut::GetDustThreshold`. The split equals `PQSchemeOfScript` (rpcwallet.cpp:689). |
| 2 | closed | 13 classes in `ALL`. 18 paths, exhaustive match. Fault F2 caught. |
| 3 | closed | `Yec` and `Shielded` refuse schemes 1, 2, 3 and multisig. Other paths: nit 1. |
| 4 | closed | One changed byte in each of the five files fails the script. A missing file fails it. |
| 5 | closed | Own table. The older build (origin/upgrade/pqready) opened a file with a multisig coin, listed only the YEC coin, and synced. |
| 6 | closed | 2,097,152, 514 and 256 bytes hold. An orphan draft is refused. `MAX_CONTAINER` is pinned to `maxcontainer`. Limits: see below. |
| 7 | closed | Fault F7 caught. |
| 8 | closed | Both comments are there. They name the sizes to change (7,902 and 7,945). |
| 9 | closed | `SEED_SIZE` and `SIGHASH_PQ_SHARED` are pinned to vectors. `MultisigDraft::new` is pinned to `NOT_IN_BUILD`. |
| 10 | closed | Field names are compared per feature. An unknown key of `pqfeatures` is refused. Fault F10 caught. |
| 11 | closed | No `bonsai` in testnet answers. Regtest answers have `bonsaibuilt`. The test checks both. Fault F11 caught. |
| 12 | closed | `parse_yec_destination`, `parse_address`, `parse_pq_yec_address` and the YED parser refuse both forms. |
| 13 | closed | The comment now says the file is an extract and is not compared. |

## Callers of the two forms

`pq_coin_of` (OP_1..OP_3) is called only in `gate.rs`: `is_pq_output`, `YecToPq`, `PqToSapling`, `CarrierFromPq`, `SaplingToPq`.
It mirrors `IsPQCoin`. For a refusal the wide form is right. For a named key see nit 2.

`pqpkh_of` (OP_1, OP_2):

| Caller | Node function | Right |
|---|---|---|
| any_to_any `dust_threshold` | `GetPQDustThreshold` | yes |
| any_to_any `TypeSplit::add` | `PQSchemeOfScript` | yes |
| any_to_any `script_sig_size`, `tx::script_sig_size_bound`, yewd `send.rs:1017`, `yed.rs:77` | `PQSpendInputSize` (0 for scheme 3) | yes, nothing spends scheme 3 |
| any_to_any output order (569) | recipient order, ECC then PQ | yes, scheme 3 cannot be a recipient |
| coins `classify_pqpkh`, `classify_pq_listed`; wallet `own_falcon_holders_for`, `is_own_holder_script` | `Solver`, `IsMine` | yes, a scheme 3 coin is never own |
| sync (664, 1036, 1090, 2115, 2148, 2172, 2361) | `Solver`, own keys only | yes, 1090 see nit 6 |
| builders redeem, pq_send, yed_transfer, release, claim, mint, terms | `Solver`; owner and holder are schemes 1 and 2 | yes |
| api `PqSource`, core-wasm `PqSource` | `PQSchemeOfScript` | yes |
| yewd `raw.rs:345` solve, `keys.rs` script_address, `proto/preview.rs` | `Solver`, `ExtractDestination` | yes |
| yewd `keys.rs` owns_script, yed_address; `signer/sign.rs:1586` | `IsMine`, `ScriptToYedAddress` | yes |
| yewd `send.rs:170` ensure_pq_payable | `EnsurePQRecipientPayable` | yes |
| yewd `send.rs:241` coinbase_waived | `IsCoinbaseShieldingWaived`, `IsPQCoinbaseScript` | not once Bonsai is active, nit 4 |
| yewd bytype, legacy, lockfrom, merge, zsend, yugendeposit, `yed.rs:435` | `ExtractDestination` to `CPQKeyID` | yes |

## Questions of the task

- **Build or sign for a scheme 3 or multisig coin: no.** No builder names the forms. Both address forms are refused where one is paid.
  No path allows class `PQ_MULTISIG`. A scheme 3 coin is class `Foreign`. The multisig calls answer `NOT_IN_BUILD`.
- **Balance: no** in the core. No non-test code calls `classify_pq_multisig`, so no such row is written.
  In yewd a watched scheme 3 script counts as ECC, as in the node.
- **Migration: safe.** The tables are additive and the version stays 5. The old file of the test keeps every row.
  Back to an older build and forward again: the multisig row stays and may be stale until the next sync. It is in no balance.
- **Limits of finding 6: acceptable here.** No code outside tests writes an account or a draft. The multisig branch must add:
  - a bound on the number of accounts and drafts, and on the total bytes (each draft may be 2 MiB);
  - removal of drafts past `expiry_height`, and of drafts whose inputs are spent;
  - a check that `policy` parses and hashes to `policy_hash` before it is stored;
  - a merge by `id` that never loses signatures or changes the account (nit 5);
  - multisig scripts kept in `found_txs` (nit 6), and the choice per gate path (nit 1).

## Planted faults

One at a time, each reverted. F1a ran the yewd `scheme_3` tests too.

| Fault | Finding | Change | Caught by |
|---|---|---|---|
| F1a | 1 | `pqpkh_of` takes scheme 3 | pq::pqpkh_shape_is_exact, bonsai_address_vectors, any_to_any::money_and_fees; yewd: raw::a_scheme_3_output_is_nonstandard, keys:: and preview::a_scheme_3_script_has_no_address |
| F1b | 1 | `pq_coin_of` refuses scheme 3 | pq::pqpkh_shape_is_exact, bonsai_address_vectors, shared_and_combined_vectors_are_read, gate::plain_paths_refuse_every_post_quantum_output |
| F1c | 1 | `dust_threshold` uses `pq_coin_of` | any_to_any::money_and_fees |
| F1d | 1 | `TypeSplit::add` drops a scheme 3 coin | any_to_any::split_by_type |
| F2 | 2 | `PqSpend` allows `PqMultisig` | gate::no_path_spends_a_multisig_coin, gate::pq_spend_path_and_held_yed_guard, gate::property_no_path_spends_a_forbidden_class |
| F3a | 3 | `is_pq_output` without multisig | gate::plain_paths_refuse_every_post_quantum_output |
| F3b | 3 | `is_pq_output` with the narrow form | gate::plain_paths_refuse_every_post_quantum_output |
| F3e | 3 | the `Shielded` output check is skipped | gate::plain_paths_refuse_every_post_quantum_output |
| F3c | 3 | `YecToPq` with the narrow form | **none** (nit 3). The fault only refuses more. |
| F3d | 3 | `SaplingToPq` with the narrow form | **none** (nit 3). The fault only refuses more. |
| F4a | 4 | one byte added to each of the five ycash6 files (five runs) | check-node-vectors.sh, exit 1 each time |
| F4b | 4 | pq_shared_vectors.json removed | check-node-vectors.sh, FAILED |
| F5a | 5 | a multisig coin is written to `utxos` | store::a_multisig_coin_stays_out_of_the_utxos_table |
| F5b | 5 | `replace_utxos` leaves `multisig_utxos` | the same |
| F5c | 5 | `remove_utxo` leaves `multisig_utxos` | the same |
| F5d | 5 | forgetting a pending transaction leaves `multisig_utxos` | the same |
| F6a | 6 | no bound on the container | store::multisig_rows_are_bounded |
| F6b | 6 | no bound on the label | the same |
| F6c | 6 | an orphan draft is not refused | the same |
| F7 | 7 | `unread_coins` lists multisig coins | sync::unread_coins_leaves_a_multisig_coin_out |
| F9 | 9 | `SIGHASH_PQ_SHARED` is 0x42 | shared_and_combined_vectors_are_read |
| F10 | 10 | an unknown key in `pqfeatures` | beta7_blockchaininfo_fixture |
| F11 | 11 | one `bonsaibuilt` mark dropped | beta7_blockchaininfo_fixture |
| F12a | 12 | a Bonsai address is paid | keys::bonsai_and_multisig_addresses_are_refused_where_one_is_paid, bonsai_address_vectors |
| F12b | 12 | a multisig address is paid | keys::bonsai_and_multisig_addresses_are_refused_where_one_is_paid, multisig_address_and_cosigner_vectors |
| F12c | 12 | `parse_pq_yec_address` takes Bonsai | keys::bonsai_and_multisig_addresses_are_refused_where_one_is_paid, bonsai_address_vectors |

The core faults ran the lib tests of the touched modules and tests/vectors.rs, without the proving tests.
F3c and F3d ran the whole lib suite as well: 312 passed each. The other integration tests did not run on them.

## What ran

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy -p yew-core --all-targets -- -D warnings` | clean |
| `cargo test -p yew-core --locked` | 391 passed, 0 failed, 20 ignored |
| `cd yewd && cargo test --locked` | 375 passed, 0 failed |
| `YCASH6=<checkout> scripts/check-node-vectors.sh` | ok: 3 files on both lines, 5 of ycash6 alone |

- The core total is from two runs. The first had no Sapling parameters: 22 proving tests failed for that reason only.
  After `scripts/fetch-zcash-params.sh` those three test binaries passed: lib 312, hybrid_vectors 1, hybrid_vectors_core_signer 2.
- In yewd `sync::a_pre_d9_book_opens_rewritten_also_read_only` fails as root, because root writes to a read-only directory.
  The same binary as an unprivileged user: 9 passed. The branch does not touch that test.
- The ycash-dd side of the vector check used files fetched from GitHub at the pin.
- Probes, not committed: gate paths against both output forms, a draft replaced by id, a file written by this build and opened by the older one.

## Not verified

- The devnet, real-run and other ignored tests: they need live nodes.
- The web, cli and app shells were not built. Their callers were read.
- No ycash6 node was run. The comparison is by source and vector files.
- The pqfeatures fixture is written by hand. Its `pqfeatures` entries were compared with `PQFeaturesToJSON`, the rest of each answer was not.
- The vector contents beyond what the tests read.
