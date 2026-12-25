deccb0e22047522f852468fdae28caf2aaff4125

# Fix round: b7/core-bonsai

Base of the round: 0e9835fd0416280b0cb7478aa25616204762f354. Reviews: core-bonsai-A.md (A), core-bonsai-B.md (B).
Nine commits on top, fast-forward, pushed to `b7/core-bonsai`. No rebase. No pull request.

## Findings

One list, A and B merged. Line numbers are those of the final code head.

| # | Finding | Fix (file:line) | Test | Fault caught |
|---|---|---|---|---|
| 1 | **B1 blocker.** A spend seen while the index is behind is never counted. | Every signature of an own Bonsai key is noted as its transaction is read, in a block or not, level index or not, in a table of its own; a counter that exists is lifted in the same commit. `core/src/sync.rs:1131`, `:1178`; `core/src/wallet.rs:767`, `:815`; `core/src/store.rs:638`, `:2020`. A key still starts to sign only after a level index gave its whole history (`sync.rs:461`). | `index_height`: `a_bonsai_spend_read_from_an_index_that_is_behind_is_counted` (B's case, with and without a restart); `bonsai_signatures_are_counted_in_every_order_of_arrival` (6 orders of: index behind, in no block, gone from the chain; restart before each sync or none; counter started before or not); `a_bonsai_spend_counts_once_and_before_it_is_in_a_block`. `store::tests::seen_signatures_are_kept_and_lift_the_counter` (reopen). | The old `sync.rs` put back: 3 tests fail, `Some(0)` not `Some(1)`. Noting removed from `collect`: caught. Lift removed from the store: caught (`Some(5)` not `Some(12)`). |
| 2 | **A1, B5.** The on-chain count trusts the server; one commit per unit. | An input counts unless proven not to be the key's signature: wrong length, or it fails over its own transaction's digest and a coin whose transaction was read. `core/src/wallet.rs:730`. Coins come from the same answer or the same run (`sync.rs:1178`, `store.rs:1076`). A signature counts once, by its bytes. The lift is one `UPDATE … MAX` (`store.rs:2020`). | `bonsai`: `only_what_may_be_a_signature_of_the_key_is_counted` (2,000 one-byte signatures: 0; right length, known coin, bad: 0; unknown coin: counted; real: once). `index_height`: `a_bonsai_signature_is_checked_against_a_coin_of_an_earlier_part`, and the forged row of `a_bonsai_spend_counts_once…`. | No verify: caught. No length check: caught. Unknown coin not counted (the undercount): caught. Sync gives no coin: caught (`Some(3)` not `Some(2)`). Coins of this answer unused: caught. Coins of an earlier part unused: caught. |
| 3 | **A3, B2.** Nothing refuses a Bonsai address before its first-use height. | `Wallet::bonsai_usable_after(tip)`, height from `Network::pq_first_use_height(PqFeature::Bonsai)`: `core/src/wallet.rs:613`, `:644`. Asked in `yec_send.rs:113`, `pq_send.rs:260` (source) and `:288` (recipient), `release.rs:484`, `sapling_pq.rs:149`, and in the signer before it counts (`wallet.rs:885`, `:918`). The signer takes the tip. | `wallet::tests::bonsai_signs_only_from_its_first_block`; `pq_send::…::bonsai_is_no_source_and_no_recipient_before_its_first_block`; `yec_send::…::pays_a_bonsai_address_on_the_test_networks`; `release::…::a_bonsai_coin_is_moved`; `sapling_pq::…::no_bonsai_recipient_before_its_first_block`. | No height taken as allowed: 5 tests fail. Any height taken as reached: 5 fail. Each builder's check removed, one at a time (5): each caught. Height settable off regtest: caught. Digest signer unchecked: caught. Input signer unchecked: equivalent, the digest signer refuses next with the same text. |
| 4 | **B3.** A mint from a Bonsai address is offered and then fails. | Refused with one text, `NO_MINT_FROM_BONSAI`: where the source is named (`core/src/api.rs:1245`, `web/core-wasm/src/lib.rs:1520`), in the funding plan (`core/src/build/mint.rs:769`), where the carrier's key is looked up (`mint.rs:1514`, `:1520`). | `api::tests::a_mint_names_no_bonsai_source`; `mint::tests::pq_funding_plan_and_gate`. | Each of the three core checks removed: caught. The web line has no test (see Not verified). |
| 5 | **A2.** Public uncounted signing; mainnet address encoded. | `BonsaiKey::sign` is `pub(crate)` (`core/src/bonsai.rs:115`); the free `sign` is in the hidden `bonsai::uncounted` (`:175`). `keys::encode_pq_yec` gives `None` for Bonsai on mainnet (`core/src/keys.rs:457`); vectors read `keys::pq_yec_form` (`:466`, hidden). | Doc tests on `BonsaiKey` (2 `compile_fail`, 1 that compiles); `bonsai::vectors_reproduce_every_key_and_address`; `vectors::bonsai_address_vectors`. | `sign` public again: doc test fails. A public free `sign`: doc test fails. Mainnet encoded: caught. |
| 6 | **A4.** `pq_spend_input_size` gives 0 for scheme 3. | `core/src/params.rs:1280`, now `plain_sig_pushes_size`: 7,945. | `any_to_any::tests::money_and_fees`. | Caught, `0` not `7945`. |
| 7 | **A5.** Anyone can start a counter at any number. | `Store::start_pq_sig_counter` is `pub(crate)` (`core/src/store.rs:1980`). | Doc tests on `PqSigCounter` (1 `compile_fail`, 1 that compiles). | Public again: doc test fails. |
| 8 | **B4: C10.** Start capped at the limit. | `Wallet::bonsai_floor`, `core/src/wallet.rs:717`. | `wallet::tests::the_counter_floor_is_capped_at_the_limit`. | Cap removed: caught. |
| 9 | **B4: S4, S5** (A's F27). Check after signing. | Hook for a test: `sign_own_coin_with`, `core/src/build/release.rs:382`. No change of the rule. | `release::tests::a_signature_that_does_not_verify_does_not_leave` (Bonsai and SLH-DSA). | Check dropped: caught. Bonsai arm only: caught. Other arm only: caught. |
| 10 | **B4: S10, S11.** `pq_move`: owner's script, owner's key. | None, test only. | `release::tests::a_coin_move_needs_the_owners_key_and_script`. | Script check removed: caught. Key check removed: caught. |
| 11 | **B4: Y10.** Coin lists cover the lower of two heights. | None, test only (`core/src/sync.rs:612`). Mock: `"bonsai coins"`. | `index_height`: `the_lists_of_pq_coins_cover_what_the_lower_of_them_read`. | Caught, 2 YEC not 5. |
| 12 | **B4: Y11.** A Bonsai refusal in the coin list alone. | None, test only (`sync.rs:615`). Mock: `no_bonsai_coins`. | `index_height`: `a_bonsai_refusal_in_the_list_of_coins_is_said_and_not_an_error`. | Caught, the sync fails. |
| 13 | **B4: Y14.** After a refusal of all, Bonsai is read from the birthday. | None, test only (`sync.rs:945`). | `index_height`: `bonsai_is_read_from_the_birthday_after_a_refusal_of_all` (a spend made during the refusal is counted). | B's removal of the one term is equivalent: see Deviations. The rule itself: never marked unread, caught; marked but not read whole, caught. |
| 14 | **A6 nit** (A's F06). Run 1 not wiped when run 2 fails or unwinds. | `Run` wipes on drop: `core/src/bonsai.rs:140`. | `bonsai::tests::every_run_is_wiped_however_the_signing_ends`. | Wipe removed: caught. |
| 15 | **A7 nit.** `synchronous=FULL` only by default. | Set in `Store::init`: `core/src/store.rs:747`. | `store::tests::commits_are_synced_to_the_drive`. | Caught, `0` not `2`. |
| 16 | **A8 nit.** "Delete the wallet cache" for a Bonsai key. | New text: `core/src/wallet.rs:677`. | `wallet::tests::a_wrong_cached_bonsai_id_does_not_sign`. | Old text: caught. |
| 17 | **A9 nit.** Address shown from an unchecked cache. | Checked once per open in `bonsai_address`: `core/src/wallet.rs:687`. | Same test. | Check removed: caught. |
| 18 | **A10 nit.** A refusal at input n has used n − 1 counts. | All inputs or none: `core/src/wallet.rs:847`, `core/src/build/pq_send.rs:393`. | `pq_send::tests::bonsai_inputs_are_signed_all_or_none`. | Check removed: caught. Off by one: caught. |
| 19 | **A11 nit.** "Any two stores" comment. | Rewritten: `core/src/wallet.rs:183-190`. | Comment. | None. |
| 20 | **A12 nit.** `exact` is never true, never read. | Said at the field: `core/src/store.rs:549`. For CL-14. | Comment. | None. |
| 21 | **B6 nit.** A long history ends the sync at 64 MiB. | Comment: `core/src/sync.rs:443-447`. | Comment. | None. |
| 22 | **B7 nit.** The split has no Bonsai part. | Not changed. See Deviations. | None. | None. |
| 23 | **A4 second half, B8 nit.** yewd sizes a Bonsai input as 108 bytes. | Not changed. See Deviations. | None. | None. |

Also changed: `core/src/sync.rs:1178` parses for the count only transactions large enough for a Bonsai signature. The first version held each answer twice and failed `a_long_history_is_not_held_in_memory`. Now 7,555 KiB of 10 MiB, 13,123 KiB of 20 MiB.

A's faults not caught at the base: F06 is finding 14, F27 is finding 9, F28 and F14 are under Not verified.

## What ran

On the final code head, Linux x86_64, rustc 1.92.0, a tree touched before the run.

| Command | Result |
|---|---|
| `cargo test -p yew-core --locked --no-fail-fast` | 432 passed, 0 failed, 20 ignored |
| unit tests (`lib`) | 325 passed (base of the round: 315) |
| `--test bonsai` | 13 passed (12) |
| `--test index_height` | 60 passed, 1 ignored (54), 687 s |
| `--test vectors` | 12 passed, 1 ignored |
| `--test testnet_profiles` | 11 passed |
| `hybrid_vectors`, `hybrid_vectors_core_signer`, `node_sighash_vectors`, `sqlite_upgrade` | 1, 2, 2, 1 passed (2 ignored) |
| doc tests | 5 passed, 3 of them `compile_fail` (new) |
| `devnet`, `no_yellowback`, `real_run` | 16 ignored, need a node |
| `cargo clippy -p yew-core --all-targets --locked -- -D warnings` | ok |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | ok |
| `cargo fmt --all -- --check` | ok |
| `cargo check -p yew-core --locked --no-default-features` | ok |
| `cargo check -p yew-core --locked --target wasm32-unknown-unknown` | ok, the 2 old dead-code warnings in `build/claim.rs` |
| `cargo check --locked --manifest-path web/core-wasm/Cargo.toml --target wasm32-unknown-unknown` | ok |
| `cargo build --locked --manifest-path yewd/Cargo.toml` | ok |
| `scripts/check-deps.sh` | ok, 42 direct deps |
| `scripts/check-keys-only.sh` | ok, 111 crates |
| `scripts/check-licenses.sh` | ok, 386 crates |

Planted faults: 45, one at a time, each reverted. 43 caught, 2 equivalent (the input signer's height check, finding 3; B's Y14 term, finding 13). Three were planted again after `sync.rs` changed in the last commit, and caught again.
The Sapling parameters were fetched with `scripts/fetch-zcash-params.sh`, sums ok. `protoc` 3.21.12 was installed from the distribution.
No lock file changed. No dependency added. Bonsai stays off: no network has a height, mainnet refuses as before.

## Rebase notes

Not rebased. `origin/b7/core-forms` is at 9e813cf308b096107c2ef6f7f4fea9a988cb7930 today, past the 99862339 the task names (9986233 is an ancestor of it). There `pq::pqpkh_of` is the narrow form (OP_1, OP_2) and `pq::pq_coin_of` the wide one (OP_1 to OP_3).

Every place of this branch that needs scheme 3 to match, and what it must call after the rebase:

| Place (this branch's lines) | What it does with a Bonsai script | After the rebase |
|---|---|---|
| `core/src/wallet.rs:924` `sign_bonsai_input` | reads the id of the coin to sign | `pq_coin_of`, else every Bonsai input is "not a Bonsai coin" |
| `core/src/tx.rs:63` `script_sig_size_bound` | 7,902 bytes for the fee | `pq_coin_of` (the base's comment at `tx.rs:61` says so) |
| `core/src/build/any_to_any.rs:193` `dust_threshold` | dust of a Bonsai output | decide: the node gives scheme 3 no post-quantum dust threshold (base `pq.rs:283`). The test `money_and_fees` expects the wide value today |
| `core/src/build/any_to_any.rs:203` `script_sig_size` | 7,902 bytes | `pq_coin_of` |
| `core/src/build/any_to_any.rs:287` `TypeSplit::add` | the `bonsai` part of a balance | `pq_coin_of` |
| `core/src/build/any_to_any.rs:573` `plan_pq_source` | orders post-quantum outputs | `pq_coin_of` if a Bonsai recipient is to sort with the others |
| `core/src/build/release.rs:445` `build_pq_coin_move` | the id of the coin | `pq_coin_of`, else "pq-coin-script" |
| `core/src/build/release.rs:477` `pq_move` | script is the owner's | `pq_coin_of` |
| `core/src/build/pq_send.rs:669` `check_signed_locally` | each input's key against its coin | `pq_coin_of` |
| `core/src/coins.rs:288` `classify_pqpkh`, `:311` | class `PqOwned` of an own Bonsai coin | `pq_coin_of`, else an own Bonsai coin is not `PqOwned` and no builder finds it |
| `core/src/sync.rs:718` | pairs a listed coin with its key | `pq_coin_of` |
| `core/src/sync.rs:1097` `unread_coins` | keeps stored coins the list did not cover | `pq_coin_of` |
| `core/src/sync.rs:1156` `collect` | keeps the script of an address output | `pq_coin_of` (the base changed this line for multisig, 62c5984: merge by hand) |
| `core/src/sync.rs:2288`, `:2312` | own outputs, use of an address | `pq_coin_of` |
| `core/src/sync.rs:2501` | post-quantum coins for the provenance step | `pq_coin_of` |
| `core/src/api.rs:2407` | the list of post-quantum sources | `pq_coin_of` if a Bonsai source is to be listed (CL-14) |
| `core/src/gate.rs:520`, `:529`, `:663`, `:687`, `:733`, `:811` | the gate's post-quantum paths | see below |
| Tests: `core/src/build/pq_send.rs:941`, `core/tests/vectors.rs` (`bonsai_address_vectors`), `core/src/keys.rs:1159` | assert `pqpkh_of(bonsai script) == Some(id)` | `pq_coin_of` |
| `yewd/wallet/src/send.rs:1017-1018` | sizes a preset input | `pq_coin_of` and `plain_sig_pushes_size` (CL-18) |

Not dependent, leave as they are: `release.rs:87`, `:195`, `:744` (vault recipients, schemes 1 and 2), `mint.rs:398`, `:2037` (a mint has no Bonsai source now), `wallet.rs:1006`, `:1065` (Falcon holders), `sync.rs:2255`, `redeem.rs`, `claim.rs`, `yed_transfer.rs`, `terms.rs` (YED holders and owners).

`pq::parse_pqpkh_script_sig` and `pq::pqpkh_script` are used for scheme 3 in `wallet.rs:730`, `:767` and `sync.rs` (`BonsaiSpends`). They did not change on the base.

More than the two functions changed on the base:

- c1dee7b: the gate refuses a scheme 3 output on every plain YEC path, "a build that pays one of them opens it path by path". This branch pays one in `yec_send` (`Path::YecToPq`), `pq_send` (recipient, and the change back to a Bonsai source) and `sapling_pq`. After the rebase each of these paths must be opened in the gate, or the sends this branch builds are refused before broadcast. The gate lines above take `pq_coin_of` only where the path is opened.
- 8fa4a03 and 69d3e2f changed the coin tables and `store.rs` by 400 lines. This branch adds the table `pq_sig_seen`, `Store::note_pq_signatures` and `Store::found_tx`, and the test list in `a_file_from_before_beta7_keeps_its_rows`. Expect conflicts there.
- 7dbeb36 added unit tests of the Bonsai address refusals in `keys.rs`. This branch changed `KeyError::BonsaiAddress`'s text, `payable` and now `encode_pq_yec` on mainnet.
- 9e813cf (yewd) waives a scheme 3 coinbase from Bonsai's activation. A spend of a coinbase coin before the height is then valid for the node. `bonsai_usable_after` refuses it. Decide at the rebase.

## Deviations

1. **Unconfirmed spends count.** The base counted only confirmed ones and had a test for it. The task counts what is in the mempool. Test reversed: `only_confirmed_bonsai_spends_count_and_each_once` became `a_bonsai_spend_counts_once_and_before_it_is_in_a_block`, `Some(1)` became `Some(2)`.
2. **What cannot be checked counts.** Task point 2 says the count must not trust what it cannot verify. Task point 1 says the wallet counts when it cannot be sure. They meet at an input of the right length whose coin the wallet has not read. I let point 1 win: it counts. A server can still raise a counter with invented inputs over coins it does not show. It cannot with a wrong length, nor over a coin the wallet read. A's other proposal, two numbers with a replaceable chain part, is not built: a part that can go down can undercount.
3. **A signature that fails over its own transaction is not counted.** The bytes could still be a real signature of another digest that a server moved. A server that does this could as well hide the spend. The margin is the answer to both.
4. **Regtest height.** `Network::pq_first_use_height` is `None` for all three networks. So Bonsai is refused everywhere by default, regtest included. The tests need a height: `Wallet::set_regtest_bonsai_height`, in memory, refused on mainnet and testnet. No constant changed. CL-14 must set it from the server's `pqfeatures` on regtest.
5. **Signer interface changed.** `sign_bonsai_digest` and `sign_bonsai_input` take the tip. `start_bonsai_counter(id, txs)` now notes `txs` and starts from all that was ever noted. Existing tests were changed for the new arguments and to set the regtest height. `mainnet_is_refused` and `signing_at_the_limit_is_refused` write the counter with SQL, as `start_pq_sig_counter` is no longer public.
6. **A5 by visibility, not by a floor.** The store entry is `pub(crate)`. `Wallet::store` stays a public field; a caller with SQL can still write the table.
7. **A2 by a hidden door.** `bonsai::uncounted::sign` and `keys::pq_yec_form` are public and `#[doc(hidden)]`, for the vectors. `BonsaiKey::from_seed`, `derive`, `derive_seed` and `public_key` stay public: they do not sign.
8. **Y14 as B removed it is equivalent.** A server that refuses every post-quantum address refuses a Bonsai one first (`rqb` sorts before `rqf`, `rqs`), so `bonsai_unindexed` is set too. The term stays. The rule has a test and two faults that break it.
9. **B7 not changed.** The split of the app and the web is in `api.rs:1971`, `frb_generated.rs` and `web/core-wasm/src/dto.rs:103`. The bridge file is generated and the Dart side reads it. The Bonsai part is `yec_pq_by_scheme.scheme(3)` in the core. For CL-14, as B says.
10. **yewd sizing not changed.** `yewd/wallet/src/send.rs:1018`. Both reviews give it to CL-18. The line and its call are in the Rebase notes.
11. **The re-read from the birthday after a spend stays** (`sync.rs:443`). The count no longer needs it. Removing it is more than a finding asks. B6's comment is there.
12. **Tests changed beside these:** `a_file_from_before_beta7_keeps_its_rows` lists the new table. `a_signer_fault_releases_nothing` returns `Ok(())` from its hook. `vectors.rs` and `bonsai.rs` read the mainnet form through `pq_yec_form`.
13. **Stale builds during the round.** My fault runner first restored a file with its old time, so cargo kept a faulted build after the last fault of a series. One full run showed it (a test failed with a planted text). The runner now writes the file. Every verdict in the table is from a build made after its fault was written. The final suite ran on a touched tree.

## Limits

- The count is a lower bound. A server that hides spends is not detected; the margin of 2^20 is the cover, for two stores.
- A signature is checked only when its coin's transaction is in the same answer or the same run. In a window read the coin is usually older: then it counts unchecked.
- Only `SIGHASH_ALL` on a plain v4 transaction is checked, under the three branch ids after Canopy. Other hash types, shared signatures and transactions with a shielded part count unchecked.
- Before the first-use height the sync still looks up Bonsai addresses, shows coins and starts counters. Only paying and spending are refused.
- `Wallet::bonsai_address` still answers before the height. Its doc says not to show it.
- On regtest each history answer is parsed once more for transactions over 7,902 bytes.

## Not verified

- A node, lightwalletd or devnet: the 12 `devnet` tests and `real_run` are ignored without one.
- macOS, iOS, Android. `fullfsync` (A's F14, B's F1) cannot show on Linux.
- A's F28, the wipe of a derived key's seed: no test.
- `web/core-wasm`: checked for wasm32 only. Its mint refusal line has no test. `yewd`, `web`, `app` test suites were not run.
- The gate's second layer and a broadcast of a Bonsai spend.
- The rebase itself: the notes are from reading 9e813cf, nothing was merged or built on it.
- Crate `zpq-blake2-160` inside.
