133025ee03f286a048e938d617df37d534dc98ca

# Fix round: b7/core-multisig

Base of the round: `f3320b15ec97ba8a480b8f0d15f886cd9f3cf716`. Final code head: line 1.
Commits, fast-forward, all by boyfromcave: `48790b8`, `3a27106`, `08a9fef`, `a80a636`, `133025e`.
Findings: `core-multisig-A.md` (A1 to A8) and `core-multisig-B.md` (B1 to B9), merged below. All are closed.
No switch was flipped: `Network::pq_first_use_height` is unchanged, `None` for every feature on every network.

## Findings

Paths are under `core/`. Lines are at the final head. Faults are listed in the next table.

| # | Finding | Fix (file:line) | Test | Fault caught |
|---|---|---|---|---|
| 1 | A1, blocker: not every vector row is replayed | `src/build/multisig_send.rs:2232` `node_spends` replays all 104 spend rows and asserts the count. `:1258` `multisig_dust(rate)`, `:1277` `input_sigops`. Every loop over a static section counts its rows. | `node_spends`, `the_static_file_is_replayed_whole` (`:2330`), `static_keys` (`:2382`), `dust_and_sigops` (`:2405`), `the_vector_files_are_pinned` (`:2364`); counts in `containers`, `large_containers`, `combines`, `signs`, `multisig::tests::{policies, creates, records}` | 1a, 1b, 1c, 1d, 1e, 1f |
| 2 | A2, B1, should: coins at a co-signer key's own address | `src/sync.rs:1772` the keys are own post-quantum keys, `:466` their history, `:1039` a paid key counts as handed out. `src/build/multisig_send.rs:1034` `watched_cosigner_keys`, `:1054` `cosigner_key_for`, `:1103` `cosigner_key_balances`. `src/build/pq_send.rs:262` the send finds the key. `src/store.rs:1416`. `cli/src/main.rs:1393` prints the balance per key. | `tests/multisig.rs:1028` `coins_at_a_cosigner_key` | 2a to 2g |
| 3 | B2, A7 second part, should: the CLI reads an account file without limits | `src/multisig.rs:64` `read_text_within` reads the limit and one byte. `:35` `nesting`, `:370` refused above depth 2 before the parser. `cli/src/main.rs:313` `read_within`, used at `:322` (payment) and `:1354` (account file). | `multisig::tests::a_record_is_bounded_before_it_is_parsed` (`src/multisig.rs:591`). Run by hand: `multisig-show`, `multisig-import`, `multisig-combine` on `/dev/zero` end at once with an error; a file nested 3,000 deep gives `record-mismatch: it is nested too deep`. | 3a, 3b, 3c |
| 4 | A6, B3, should: the test of the 16-record limit | `src/build/multisig_send.rs:809` `signer_key_hash` counts its calls in tests. The check at `:403` is unchanged. | `the_record_limit_comes_before_any_hash` (`:2114`): 17 and 255 records, and a wrong count, give 0 hashes | 4 |
| 5 | A3, B5: order of the refusals | `:661` `check_amounts` asks for every parent and names a differing coin first. `:1626` `send` checks the next block, then the coins, then finishes. | `tests/multisig.rs:1196` `a_coin_that_differs_is_named_first` | 5a, 5b, 5c |
| 6 | A4: `sign` after a restore | `:1630` the key is looked for among `next + 20` keys. The refusal says to import the account file. | `tests/multisig.rs:1246` `a_restored_wallet_signs` | A4 |
| 7 | A5: script check of a listed coin has no test | none needed (`src/sync.rs:705`) | `tests/multisig.rs:1293` `a_listed_coin_with_another_script` | A5 |
| 8 | A7 first part: `multisig-sign` signs without a question | `cli/src/main.rs:1434`: coins compared (`:329` `show_checked`), payment shown, then `confirm` (`:336`). `--yes` answers for a script. | none: the CLI has no tests. Not run, see Not verified. | none |
| 9 | A8: `check_amounts_with` has no input bound | `src/build/multisig_send.rs:622` `check_input_count`, called at `:636` and `:661` | `amounts_are_checked` (`:2033`): 101 inputs refused, 100 compared | A8 |
| 10 | B4: the 9,000-byte scriptSig limit of the gate has no test | none needed (`src/gate.rs:724`) | `tests/multisig.rs:773` in `the_gate_checks_a_finished_spend`: 5-of-16 (8,392 bytes) passes, 6-of-16 (9,967) is refused | B4 |
| 11 | B6: `k` = 2^63 gives `record-mismatch` | `src/multisig.rs:376`: a whole number up to 2^64 - 1 is `k-out-of-range` | `multisig::tests::records` (`src/multisig.rs:539`) | B6 |
| 12 | B7: a payment with an output of exactly 0.0001 YEC is signed, never sent | `src/build/multisig_send.rs:197` `send_refusal`; `lines` (`:209`) ends with it. The CLI prints it before the question. | `a_draft_is_shown` (`:2149`) | B7 |
| 13 | B8: amounts and fee are shown without "unchecked" | `:209` `MultisigDraftView::lines(network, checked)`. The CLI prints these lines. | `a_draft_is_shown` | B8 |
| 14 | B9: the comment ties the spends file to `vectors/PIN` | comment at `:2226` corrected. Both files' sha256 are pinned in `the_vector_files_are_pinned`. | the same test | 1f |
| 15 | B5 third part: `sign` can answer `too-many-inputs` | kept, see Deviations. Documented at `:660`. | `a_cosigner_checks_the_coins` (existing), `amounts_are_checked` | A8 |

The signing rule. Paths near signing that this round touched, each with a test that nothing else is signed:

- `sign` with a key past the ones handed out: `a_restored_wallet_signs`. A wrong amount and a missing parent are refused first. The record is the one the owner wallet makes.
- `check_amounts`, new order: `a_coin_that_differs_is_named_first`. The draft is unchanged after each refusal.
- `send`, new order: the same test. Nothing is sent. An expired payment fetches nothing.
- A co-signer key in the plain send: `coins_at_a_cosigner_key`. It signs its own coin only. The signature does not verify for the shared address's script. Another co-signer's address and the shared address are refused as a source.
- What is shown: `a_draft_is_shown`. Every input and output has its line. Unchecked amounts say so.

## Planted faults

One at a time, in the working tree, each reverted. 27 planted, 27 caught.

| Fault | What was planted | Failing test: assertion |
|---|---|---|
| 1a | a spend row skipped | `node_spends`: (103, 11, 65) vs (104, 11, 65) |
| 1b | dust input size 8,434 | `dust_and_sigops`: 25,434 vs 25,437 (rate 1,000; rate 100 alone does not see it) |
| 1c | sigops ignore k of the policy | `dust_and_sigops`: "2-of-3" 320 vs 40 |
| 1d | a `signs` row skipped | `signs`: 8 vs 9 |
| 1e | a `records` row skipped | `multisig::tests::records`: 17 vs 18 |
| 1f | one byte added to the static file | `the_vector_files_are_pinned` |
| 2a | co-signer keys not own in the sync | `coins_at_a_cosigner_key`: no balance |
| 2b | the plain send does not find the key | same: `build_pq_send` fails |
| 2c | their history not asked for | same: no history row after a restore |
| 2d | a paid key not counted as handed out | same: next key 1 vs 4 |
| 2e | no keys watched past the ones handed out | same: key 3 not watched |
| 2f | watched by every wallet | same: a wallet without multisig watches 20 keys |
| 2g | never watched | same |
| 3a | no nesting limit | `a_record_is_bounded_before_it_is_parsed`: "not an account file" vs "it is nested too deep" |
| 3b | no size limit while reading | same: the endless reader is read past the limit |
| 3c | brackets in strings counted | same: a network name with brackets |
| 4 | the 16-record limit removed | `the_record_limit_comes_before_any_hash`: 1 hash vs 0 |
| 5a | `check_amounts` stops at the first missing parent | `a_coin_that_differs_is_named_first` |
| 5b | `send` finishes before it checks the coins | same: `incomplete` vs `amount-mismatch` |
| 5c | `send` fetches before it checks the expiry | same: wants `expired` |
| A4 | `sign` searches the handed-out keys only | `a_restored_wallet_signs` |
| A5 | sync takes a listed coin whatever its script | `a_listed_coin_with_another_script` |
| A8 | no bound in `check_amounts_with` | `amounts_are_checked`: `amount-mismatch` vs `too-many-inputs` |
| B4 | gate without the scriptSig limit | `the_gate_checks_a_finished_spend`: 6-of-16 passes |
| B6 | large `k` is a mismatch again | `multisig::tests::records` |
| B7 | the token-valued output is not said | `a_draft_is_shown` |
| B8 | "unchecked" is not said | `a_draft_is_shown` |

Faults 2a to 2e were planted twice: before and after commit `133025e`. Fault B8 was planted twice.

## What ran

On the final head `133025e`, with the Sapling parameters fetched by `scripts/fetch-zcash-params.sh`:

| Command | Result |
|---|---|
| `cargo test -p yew-core --locked --no-fail-fast` | pass, exit 0: 431 passed, 0 failed, 20 ignored |
| `cargo clippy -p yew-core -p yew-cli --all-targets --locked -- -D warnings` | pass |
| `cargo clippy -p yew-attestor --all-targets --locked -- -D warnings` | pass |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy -p yew-core --no-default-features --locked -- -D warnings` | pass |
| `cargo check -p yew-core --lib --locked --target wasm32-unknown-unknown` | pass, 2 dead-code warnings in `claim.rs`, outside the delta |
| `scripts/check-deps.sh`, `check-keys-only.sh`, `check-licenses.sh` | pass (41 deps, 109 crates, 384 crates) |

Counts of the suite: library 337; `hybrid_vectors` 1; `hybrid_vectors_core_signer` 2; `index_height` 50 (1 ignored); `multisig` 15; `node_sighash_vectors` 2; `sqlite_upgrade` 1 (2 ignored); `testnet_profiles` 11; `vectors` 12 (1 ignored); `devnet`, `no_yellowback`, `real_run` 16 ignored.
New tests: 8 in the library, 4 in `tests/multisig.rs`.

The whole suite also passed at `a80a636`, one commit below the head, with the same counts.

One run is void and was repeated. The first full run at `a80a636` failed `a_draft_is_shown`. Cause: my fault helper restored a file with its old timestamp, so cargo reused the build that held fault B8. The source was clean. The helper now touches the file. The run was repeated on a fresh build and passed.

## Rebase notes

Not rebased. `b7/core-forms` is at `99862339`, five commits above this branch's base `2f287fe`. A trial merge in a scratch tree gives two textual conflicts. More places compile only after a change. All of them:

1. `core/src/build/multisig_send.rs:340` `is_payable` calls `pq::pqpkh_of`. It must call `pq::pq_coin_of`. A container may pay a scheme 3 output. With the narrow form the vector row "a Bonsai output, whether Bonsai is active or not" is refused and `containers` fails. The gate rule of `Path::PqMultisigSpend` (`gate.rs:732`) calls `is_payable` and needs nothing more.
2. `core/src/build/multisig_send.rs:348` `output_address` calls `pq::pqpkh_of`. It must call `pq::pq_coin_of`, or a scheme 3 output is shown as hex and `output_addresses` fails.
3. `core/src/build/multisig_send.rs`, textual conflict in `send` and in the test module. The base changed the stub's test (`MultisigDraft::new` with `MultisigPolicy::for_test`, `NOT_IN_BUILD`). Take this branch's side whole. The stub test goes.
4. `core/src/multisig.rs`, textual conflict. The base adds `pub const MAX_CONTAINER` and `MultisigPolicy::for_test` to the stub. Keep `multisig::MAX_CONTAINER`: `store.rs` and `tests/vectors.rs` of the base name it. `multisig_send::MAX_CONTAINER` (`:43`) must become that constant, not a second number. Drop `for_test` and the stub test `answers_not_in_this_build`; a test that needs a policy calls `MultisigPolicy::parse`.
5. `core/src/sync.rs` `unread_coins` (`:1250`). No textual conflict, but it does not compile. The base keeps the parameter `pq: bool`, adds `UtxoClass::PqMultisig` to the classes that no list decides, and adds the test `unread_coins_leaves_a_multisig_coin_out` that calls it with a bool. This branch has `question: Listed` and re-lists multisig coins on purpose (`Listed::Multisig`). After the rebase: keep `Listed`, remove the base's `| UtxoClass::PqMultisig` line, and rewrite the base's test to call `unread_coins(.., Listed::Ecc | Listed::Pq | Listed::Multisig)`; its multisig coin is kept for `Listed::Multisig` only.
6. `core/src/sync.rs:1238` `Listed::of`, `:797`, `:2408`, `:2432`, `:2621` call `pq::pqpkh_of` on own coins and outputs. The narrow form is right there: own keys are schemes 1 and 2. They stay. The same for `cosigner_key_balances` and `cosigner_key_for`, which build the script with `pq::pqpkh_script`.
7. `core/src/gate.rs`. The base's test helper `every_path` matches every `Path` and does not compile with `Path::PqMultisigSpend` (`:278`). Add it to `listed` and to the list (19 paths). `no_path_spends_a_multisig_coin` must become "no other path": `PqMultisigSpend` allows `PQ_MULTISIG` (`:403`). The class list `ALL` is 13 with `PqMultisig` in the base (`:1184` here still says 12); take the base's. The base's `is_pq_output` and `pq_coin_of` calls in the other paths merge as they are.
8. `core/src/store.rs`. The base moves `PQ_MULTISIG` coins to the table `multisig_utxos`; `utxos()`, `utxo_class` and `utxo_txout` read both. `accounts`, `build_spend`, `send` and the sync need no change. Two new refusals reach this branch's callers. `upsert_multisig_draft` refuses a draft of no followed account and a container above `MAX_CONTAINER`: `put_draft` (called by `keep_spend`, `keep_draft`) meets both conditions today; `drafts_are_merged` and `drafts_lock_their_coins` must still pass. `upsert_multisig_account` refuses a label above 256 bytes: `import_account` passes the user's label, so it must refuse a long label with its own words, and the CLI `--label` with it. `has_own_output_at` (`:1416`, new here) merges as it is.
9. `core/tests/vectors.rs`. The base changes `pqpkh_of` to `pq_coin_of` at three places and asserts `c["maxcontainer"] == yew_core::multisig::MAX_CONTAINER` (see 4). No change of this branch there.
10. `scripts/check-node-vectors.sh`. The base compares `pq_multisig_static.json` with ycash6 (`FILES_6`). Add `src/test/data/pq_multisig_spends.json` to `FILES_6` after the rebase. Then the comment of `node_spends` (`multisig_send.rs:2226`), which says the script does not compare the file, must say that it does.
11. `core/src/build/any_to_any.rs`, `core/src/tx.rs`, `core/src/keys.rs`, `yewd/`: changed by the base, not by this branch. `multisig_send.rs` calls `plan::dust_threshold` for outputs that are not multisig: unchanged meaning for schemes 1 and 2.

After the rebase run the multisig tests first: `containers`, `output_addresses`, `node_spends`, `the_gate_checks_a_finished_spend`, `coins_at_a_cosigner_key`.

## Deviations

- **Spend rows the wallet cannot replay (finding 1).** The wallet has no script interpreter. `verify_input` knows one script: the plain 35-byte multisig output. For the 24 rows below the wallet asserts that the script is not a shared-address coin (`classify_pq_multisig` gives none) and that its checker refuses it (`PQ_SCHEME`). The node's answer is listed in the test, not reproduced. Per row, with the node's answer:
  - "the single-key spend itself" (OK), "a multisig signature on the single-key coin" (EVAL_FALSE): the output is the single-key form, opcode 0xc2.
  - "scheme 1", "scheme 3", "scheme as two bytes", "scheme as an empty item", "policy only and scheme 1" (all PQ_SCHEME), "empty stack and scheme 1" (INVALID_STACK_OPERATION): the scheme in the output is not 2.
  - "policy hash of 31 bytes", "policy hash of 33 bytes", "policy hash of 31 bytes and bad policy" (PQ_SIZE), "scheme 1 and a policy hash of 31 bytes" (PQ_SCHEME): the hash is not 32 bytes.
  - "0xc3 twice", "0xc3 and then 0xc2", "0xc2 and then 0xc3", "0xc3 again, on an empty stack" (PQ_COUNT), "0xc3 twice, post-quantum rules off" (BAD_OPCODE): a longer script with a second opcode.
  - "0xc3 not executed", "0xc3 not executed, post-quantum rules off" (OK): the opcode is in a branch that does not run.
  - "a longer script" (OK), "a longer script, signatures of the plain output" (PQ_MULTISIG_SIG), "the pushed value is 01" (OK), "the pushed value is not 02" (EVAL_FALSE): other opcodes around the output.
  - "inside a P2SH coin" (OK): the script is a redeem script.
- **Spend rows with a rule off (finding 1).** 4 rows: "Falcon off" (PQ_SCHEME), "post-quantum rules off" (BAD_OPCODE), "post-quantum rules off, Falcon on" (BAD_OPCODE), "empty stack and Falcon off" (INVALID_STACK_OPERATION). `verify_input` has no flags. The wallet's form of a rule that is off is `NextBlock.multisig == false`. The test asserts that the node refuses and that `sign_with` answers `not-active`. The node's error name is not reproduced.
- **Two rows get a stricter answer**, as before this round: "extra push below, block" (`CLEANSTACK`) and "0xc2 in scriptSig, then 0xc3" (`SIG_PUSHONLY`). The wallet applies the relay rule.
- **`input_sigops` is new code** (finding 1). The `sigops` rows needed a counter and the wallet had none. It is public and no path of the wallet calls it; the test ties it to `input_limit`. Its rule was read off the 14 rows, not off the node's source.
- **Co-signer coins are watched only where multisig is in use (finding 2).** Specification 4.1 says keys `0 … next + 19` are watched. The wallet does so once this build knows a first-use height of multisig for the network, or the wallet has handed out a key or follows an account. Reason: the task says the feature stays off by default. Without the condition every wallet on every network would ask for 20 more addresses in every sync. Effect: a wallet restored from its phrase on a network without a compiled first-use height finds these coins after `multisig-key` or `multisig-import`, not before. To make it unconditional remove the check in `watched_cosigner_keys` (`multisig_send.rs:1037`).
- **Co-signer coins are spent by the plain send only (finding 2).** `pq-send` finds the key. The coin move (`release::build_pq_coin_move`) and a mint funded from a post-quantum address still answer that the key is not this wallet's. Reason: the smallest set of paths in which a co-signer key signs.
- **A paid key extends the watch in the next sync, not the same one.** Gaps of 20 or more unpaid keys are not crossed.
- **`too-many-inputs` from `sign` stays (B5).** The specification's list for `sign` has no such answer. A wallet fetches every parent from a server; the bound is what keeps a 2 MiB container from causing thousands of requests. The node has the coins at hand.
- **B7: said, not refused.** `sign` still signs a payment with an output of exactly 0.0001 YEC, as the node does: a node can send it. The view says that this wallet will not.
- **B6 covers 2^63 to 2^64 - 1.** A larger whole number is read by the JSON parser as a float and still gives `record-mismatch`.
- **B9: `scripts/check-node-vectors.sh` is unchanged.** The base branch already rewrote it (Rebase notes 10), and this session cannot read ycash6. The files are pinned by hash instead. The hashes equal the ones review A compared with ycash6 at `0f32cd2`.
- **Order of `send`.** The next block (branch, expiry) is checked before the coins, then the coins, then the signatures. Review B asked for the coins before `incomplete`. The place of `branch-changed` and `expired` is the one `sign` has.
- **The CLI prints amounts in another form.** `0.30 YEC` instead of `0.30000000 YEC (30000000 zat)`: the lines come from the core now, so that a test can read them.
- **Existing tests changed:** none reversed. Row counters were added to `containers`, `large_containers`, `combines`, `signs`, `policies`, `creates`, `records`; cases were added to `amounts_are_checked`, `records` and `the_gate_checks_a_finished_spend`. The stand-in server of `tests/multisig.rs` got the field `listed_script`.
- **`protoc`** was installed with apt in this session to build. Nothing of it is in the tree.

## Limits

- Each sync of a wallet that uses multisig asks for 20 more addresses than before, and derives 20 Falcon keys once.
- `input_sigops` counts nothing for a script that cannot be parsed. No vector row has one.
- `read_text_within` refuses text that is not UTF-8 with the same words as text that is too long.
- `multisig-sign` compares the coins twice: once to show them, once inside `sign`.

## Not verified

- The specification. `docs/plans/yellowback-pq-multisig-spec.md` is not in this repository. Sections 3.4, 3.9, 4.1, 4.3 and 4.5 were taken from the two reviews.
- Nothing against a running node or lightwalletd. The network tests use the stand-in server of `core/tests/multisig.rs`.
- The CLI commands that need a server: `multisig-sign` with its new question, `multisig-send`, `multisig-list` with the co-signer line, `multisig-new`. They compile and pass clippy. Run by hand: `multisig-show` and the refusals of `multisig-import`, `multisig-show`, `multisig-combine` on bad files.
- The vector files against ycash6. Their hashes equal review A's; no node repository was read here.
- The node's answer for `k` above 2^64, and for a negative `k` below -2^63.
- Whether the node counts signature operations for scripts outside the 14 `sigops` rows as `input_sigops` does.
- The app, the browser shell and `yewd`. Clippy ran for `yew-core`, `yew-cli` and `yew-attestor`. wasm32 was type-checked only.
- The rebase itself. The notes come from a trial merge and from reading the base's diff; nothing was compiled on the new base.
- The 20 ignored tests (devnet, real node).
