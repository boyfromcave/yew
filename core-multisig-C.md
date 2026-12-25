APPROVE 133025ee03f286a048e938d617df37d534dc98ca

# Re-read C: `b7/core-multisig`, fix round

Diff read: `f3320b15ec97ba8a480b8f0d15f886cd9f3cf716..133025ee03f286a048e938d617df37d534dc98ca` (5 commits, 7 files, +1201 -75).
Context: `core-multisig-A.md`, `core-multisig-B.md`, `core-multisig-fix-report.md` on `b7ctx/batch21`. The report was treated as claims.
Node: ycash6 `upgrade/pqready` at `55f5f42b834bb0fd8862d6817789bc7a74e3f646`, read over https.

## Summary

- No blocker. No wrong behaviour that the network can reach was found. No defect introduced by the fix commits was found.
- Every finding of A and B is closed. One is closed with a limit that the owner should decide on: follow-up 1.
- The clean head passes format, clippy and the whole workspace suite.
- 15 faults planted. 11 caught. 4 survived. All 4 are test gaps on code that is right. They are follow-ups 2 to 5.
- Both vector files are byte-identical to the node's at `55f5f42`.

## The five points of the task

1. **Every static row is replayed, a removed row fails.** Yes. All 13 sections of `pq_multisig_static.json` have a loop with a row count. `the_static_file_is_replayed_whole` (`core/src/build/multisig_send.rs:2330`) lists every section and its length. A row removed from `dust`, `sigops` or `derivations` fails 3 tests each (faults 1 to 3). All 104 spend rows are counted in `node_spends` (`:2232`); a removed row fails it (fault 4).
2. **Coins at a co-signer key's own address.** Found, shown per key (`cosigner_key_balances`, `:1103`), class `PqOwned`, spent by `pq-send` with that key only. Limit: follow-up 1.
3. **They cannot be spent as multisig.** Yes. `build_spend` takes coins of the policy script only. `check_parent` (`:586`) refuses a container whose parent output is not the policy script. The gate allows class `PqMultisig` only (`core/src/gate.rs:403`); fault 12 is caught. The key's signature does not verify for the shared script (`core/tests/multisig.rs:1028`).
4. **Limits before any key is hashed.** Yes. Account file: the length check is the first statement of `from_record` (`core/src/multisig.rs:363`), then the nesting check, then the parser. The CLI reads at most limit + 1 bytes (`:64`). Container: the 16-record check is at `multisig_send.rs:403`, before the loop that hashes. Faults 5, 6 and 7 are caught.
5. **Nothing signs anything other than what was shown.** Nothing found. `sign` (`:1613`) checks the next block, fetches and compares every parent, then signs the same `draft` object. The CLI shows that object after the comparison, asks, then calls `sign` on it (`core/cli/src/main.rs:1439-1449`). A missing parent treated as known is caught by 3 tests (fault 8). Gap: the address column of the shown lines has no test, follow-up 2.

## Earlier findings

Lines are at the reviewed head.

| # | Finding | State | Evidence |
|---|---|---|---|
| A1 | blocker: not every vector row is replayed | closed | 104 of 104 spend rows counted (`node_spends`, `:2232`). 24 rows with another script are named and asserted to be no shared-address coin. 4 rows with a rule off are named; the wallet answers `not-active`. `dust` 3 rows and `sigops` 14 rows in `dust_and_sigops` (`:2405`). Faults 1 to 4 caught. |
| A2, B1 | should: coins at a co-signer key's own address | closed, with a limit | Found, shown, spent: `coins_at_a_cosigner_key` passes; faults 12, 14 caught. The limit is follow-up 1. |
| A3, B5 | nit: order of the refusals | closed | `check_amounts` asks for every parent and names a differing coin first (`:661`). `send` checks the coins before `finalize` (`:1660`). `a_coin_that_differs_is_named_first` passes. `too-many-inputs` from `sign` is kept and documented. |
| A4 | nit: `sign` after a restore | closed | `sign` searches `next + 20` keys (`:1630`). `a_restored_wallet_signs` passes; fault 15 caught. |
| A5 | nit: script check of a listed coin has no test | closed | `a_listed_coin_with_another_script` (`core/tests/multisig.rs:1293`) exists and passes. Not planted again by me. |
| A6, B3 | the test of the 16-record limit | closed | `the_record_limit_comes_before_any_hash` (`:2114`). Limit 17 in place of 16 fails it (fault 7). |
| A7 | nit: `multisig-sign` signs without a question; import reads the whole file | closed | `confirm` at `core/cli/src/main.rs:1446`; `read_within` at `:313`, used for import at `:1357`. Read only: the CLI has no test (follow-up 6). |
| A8 | nit: `check_amounts_with` has no input bound | closed | `check_input_count` (`:622`) is called first in both forms. `amounts_are_checked` covers 100 and 101 inputs. |
| B2 | should: the CLI reads an account file without limits | closed | `read_text_within` (`core/src/multisig.rs:64`) takes limit + 1 bytes. Fault 6 caught by `a_record_is_bounded_before_it_is_parsed`. |
| B4 | nit: the 9,000-byte scriptSig limit has no test | closed | `the_gate_checks_a_finished_spend` now has 6-of-16 at 9,967 bytes (`core/tests/multisig.rs:792`). Not planted again by me. |
| B6 | nit: `k` = 2^63 | closed | `records` asserts `k-out-of-range` for 2^63 - 1, 2^63 and 2^64 - 1 (`core/src/multisig.rs:561`). Above 2^64 stays `record-mismatch`; the node's answer there is not known to me. |
| B7 | nit: an output of exactly 0.0001 YEC is signed, never sent | closed | Said, not refused: `send_refusal` (`:197`), last line of `lines`. `a_draft_is_shown` passes. |
| B8 | nit: amounts and fee shown without "unchecked" | closed | `lines(network, checked)` (`:209`). The CLI passes `false` in `multisig-show`, `multisig-new`, `multisig-combine`. |
| B9 | nit: comment ties the spends file to `vectors/PIN` | closed | Comment corrected (`:2226`). Both hashes pinned in `the_vector_files_are_pinned` (`:2364`). I compared both with the node: equal. |

## Follow-ups

They do not block.

1. **A restored wallet that has not used multisig does not watch co-signer keys.** `core/src/build/multisig_send.rs:1021` (`watches_cosigner_keys`). Specification 4.1, as A and B quote it, says keys `0 … next + 19` are watched after a restore. The head watches them only when the build knows a first-use height of multisig, or a key was handed out, or an account is followed. `pq_first_use_height` is `None` on every network today. Input: hand out key 0, pay 1 YEC to its `sqf…` address, restore from the phrase, sync. Result: the coin is not shown until `multisig-key` or `multisig-import` is run. The coin is not lost. The committed test asserts this behaviour (`core/tests/multisig.rs:1162-1166`). With a known height the watch is unconditional. The author states a reason (the feature stays off by default). I did not count it as wrong behaviour, because it is deliberate, tested and ends when the height is set. The owner should confirm or ask for the unconditional watch.
2. **The address shown for an output has no test.** `core/src/build/multisig_send.rs:228`. Fault 9 (every line shows the first output's address) passes every test. `a_draft_is_shown` checks counts and amounts, not addresses. The code is right. This is what a co-signer reads before signing, so it deserves a test.
3. **A newly watched key is read from the birthday: no test.** `core/src/sync.rs:474`. Fault 10 (always from the window) passes every test.
4. **The count of read co-signer keys after a refused server: no test.** `core/src/sync.rs:1035`. Fault 11 (count kept also when the server refused) passes every test. The full re-read from the birthday (`recheck_history`, `:1132`) includes these addresses, so no lasting effect was found. The coins come from the listing in every sync.
5. **A wallet that only follows an account watches the keys: no test.** `core/src/build/multisig_send.rs:1027`. Fault 13 (that term removed) passes every test. Input: a watch-only import with no key handed out.
6. **nit.** `core/cli/src/main.rs:1439-1449`. The CLI has no test (`yew-cli`: 0 tests). The question before signing, `--yes` and `read_within` were read, not run.
7. **nit.** `core/src/build/multisig_send.rs:1277`. `input_sigops` is public and no wallet path calls it. Its rule comes from the 14 rows, not from the node's source.
8. **nit.** `core/src/build/multisig_send.rs:1633`. `sign` now returns the no-key refusal as free text that starts with the code, not as `MultisigError::NoKey`. A shell that matches on the type sees another error.
9. **nit.** `core/cli/src/main.rs:1474`. `multisig-send` compares the coins twice and `multisig-sign` too: once to show, once inside the core.

## Planted faults

One at a time in a scratch copy of the head, each reverted, none committed. Run for each: `cargo test -p yew-core --locked --lib -- multisig sync:: gate::`, then `--test multisig --test vectors`. Baseline without a fault: 72, 15 and 12 pass.

| # | Fault | Result |
|---|---|---|
| 1 | a `dust` row removed from the static file | caught: `dust_and_sigops`, `the_static_file_is_replayed_whole`, `the_vector_files_are_pinned` |
| 2 | a `derivations` row removed | caught: `multisig_address_and_cosigner_vectors` (tests/vectors.rs), `the_static_file_is_replayed_whole`, `the_vector_files_are_pinned` |
| 3 | a `sigops` row removed | caught: `dust_and_sigops`, `the_static_file_is_replayed_whole`, `the_vector_files_are_pinned` |
| 4 | the last row removed from the spends file | caught: `node_spends`, `the_vector_files_are_pinned` |
| 5 | record size limit 64 times larger (`multisig.rs:363`) | caught: `multisig::tests::records` |
| 6 | `read_text_within` lets one byte more through (`multisig.rs:71`) | caught: `a_record_is_bounded_before_it_is_parsed` |
| 7 | 17 signer records allowed (`multisig_send.rs:403`) | caught: `the_record_limit_comes_before_any_hash` |
| 8 | a parent the server does not give counts as known (`:671`) | caught: `a_cosigner_checks_the_coins`, `a_coin_that_differs_is_named_first`, `a_restored_wallet_signs` |
| 9 | every shown output line has the first output's address (`:228`) | **not caught** (follow-up 2) |
| 10 | a co-signer address is never read from the birthday (`sync.rs:474`) | **not caught** (follow-up 3) |
| 11 | the count of read co-signer keys is kept after a refusal (`sync.rs:1035`) | **not caught** (follow-up 4) |
| 12 | the gate lets a multisig spend take a `PqOwned` coin (`gate.rs:403`) | caught: `the_gate_checks_a_finished_spend` |
| 13 | following an account does not start the watch (`multisig_send.rs:1027`) | **not caught** (follow-up 5) |
| 14 | a paid key counts as handed out one too low (`:1079`) | caught: `coins_at_a_cosigner_key` |
| 15 | `sign` searches at most 2 keys (`:1630`) | caught: `a_restored_wallet_signs` |

## What ran

On the clean head `133025e`, Sapling parameters fetched with `scripts/fetch-zcash-params.sh`, `protoc` installed with apt (nothing of it in the tree).

| Command | Result |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| `cargo test --workspace --locked --no-fail-fast` | pass: 437 passed, 0 failed, 20 ignored |

Counts: `yew-attestor` 4; `yew-cli` 0; library 337; `hybrid_vectors` 1; `hybrid_vectors_core_signer` 2; `index_height` 50 (1 ignored); `multisig` 15; `node_sighash_vectors` 2; `sqlite_upgrade` 1 (2 ignored); `testnet_profiles` 11; `vectors` 12 (1 ignored); `devnet` 12, `no_yellowback` 2, `real_run` 2 ignored.

Node comparison: `git show 55f5f42:src/test/data/pq_multisig_spends.json` sha256 `e6e8ed1b…2594`, `pq_multisig_static.json` sha256 `d027bf3c…11d7`. Both equal the files in `core/tests/vectors/` and the pinned hashes.

A first run stopped in the build for a missing `protoc`. It was repeated whole after the install.

## Not verified

- The specification. `docs/plans/yellowback-pq-multisig-spec.md` is in neither repository I could read. Sections 3.9, 4.1, 4.3 and 4.5 were taken from the quotations of A and B.
- The node beyond the two vector files. Its wallet files for multisig are stubs at `55f5f42` (`src/wallet/pqmultisig.h` is empty). Its sigop counting and its refusal for `k` above 2^64 were not read.
- The 24 spend rows with another script and the 4 with a rule off: the node's verdict is listed in the test, not reproduced. The wallet has no interpreter.
- Nothing against a running node or lightwalletd. The stand-in server of `core/tests/multisig.rs` was taken as given.
- The CLI commands: read, not run.
- wasm32, `scripts/check-*.sh`, the app, the browser shell and `yewd`: not run.
- The rebase notes of the fix report: not checked.
- Findings A5 and B4: the new tests exist and pass; I did not plant their faults again.
- The 20 ignored tests.
