4bba8d8cb9ea9f04ee4bc7078c47ae5fed71dc02

# Fix round 2: b7/core-multisig

Base of the round: `133025ee03f286a048e938d617df37d534dc98ca`. Final code head: line 1.
Commits, fast-forward, all by boyfromcave: `1014543`, `c8741f4`, `4bba8d8`.
Findings: re-read D (`core-multisig-D.md`: finding 1, follow-ups 1 to 6) and re-read C (`core-multisig-C.md`: follow-ups 1 to 9).
No switch was flipped. `Network::pq_first_use_height` is unchanged. Not rebased.

## Findings

Paths are under `core/`. Lines are at the final head. Faults are in the next table.

| # | Finding | Fix (file:line) | Test | Fault caught |
|---|---|---|---|---|
| D1, cause 1 | blocker: a mining reward at a shared address that the server does not flag is offered | `src/sync.rs:768`: the shared address's coins pass through `mark_coinbase` (`:1522`), as every other coin. `:1591`: a reward is `HELD`; so is a coin whose transaction cannot be fetched. The answer is stored per txid. | `tests/multisig.rs:980` `a_mining_reward_without_the_flag`; `sync::tests::mark_coinbase_flag_store_and_fallback` (3 rows added) | D1a, D1b, D1d |
| D1, cause 2 | blocker: `sign` and `send` take a co-signer's payment that spends a reward | `src/build/multisig_send.rs:660` `check_parent` refuses a coin of a coinbase transaction: `pqmultisig-mining-reward` (`src/multisig.rs:124`). It reads the transaction, not a flag. A coin that differs is named first. | `multisig_send::tests::a_mining_reward_is_refused` (`:2229`); `a_mining_reward_without_the_flag`: two wallets refuse to sign, `send` refuses, nothing is sent | D1c, D1e |
| D-f1 | `sign` takes, without a note, a payment no node relays | `src/build/multisig_send.rs:572` `relay_refusals`: fee below the relay floor for the finished size, an output below dust, more than 4,000 signature operations. `MultisigDraftView::relay_refusals`; `lines` shows each as a `note` line. `:210` `expiring_soon(next_height)`; the CLI prints it before the question (`cli/src/main.rs:338`). Said, not refused: see Deviations. | `multisig_send::tests::what_a_node_would_not_relay_is_said` (`:2402`); `a_draft_is_shown` | F1a to F1f |
| D-f2 | fault 7 survived: a damaged kept hash of a co-signer key | none needed (`src/build/multisig_send.rs:1124`) | `tests/multisig.rs:1547` `a_damaged_kept_hash_is_refused` | F2 |
| D-f3, C-f3 | fault 9 (C: 10) survived: a new co-signer key is read from the birthday | none needed (`src/sync.rs:474`) | `tests/multisig.rs:1414` `a_new_cosigner_key_is_read_from_the_birthday`: the first key, and key 21 when it comes into the watch | F3 |
| D-f4, C-f4 | faults 10 and 20 (C: 11) survived: a server that refuses the co-signer addresses | none needed (`src/sync.rs:491`, `:1037`) | `tests/multisig.rs:1471` `a_server_refuses_the_cosigner_addresses`. The stand-in server got the field `refuses`. | F4b; F4a only together with a second fault, see Deviations |
| D-f5 | fault 16 survived: a mining reward at a co-signer key | none needed (`src/build/multisig_send.rs:1173`) | `tests/multisig.rs:1508` `a_mining_reward_at_a_cosigner_key`, flagged and not flagged | F5 |
| D-f6 | fault 23 survived: `sign` looks at 20 keys | none needed (`src/build/multisig_send.rs:1722`) | `tests/multisig.rs:1598` `sign_looks_twenty_keys_ahead`: key 19 signs, key 20 is `pqmultisig-no-key` | F6, F6b |
| C-f1 | a restored wallet that has not used multisig does not watch co-signer keys | not changed, see Deviations | `coins_at_a_cosigner_key` (existing) | none |
| C-f2 | the address shown for an output has no test | none needed (`src/build/multisig_send.rs:242`) | `a_draft_is_shown` (`:2323`): each output line ends with its own address; the 5 addresses differ | C2 |
| C-f5 | a wallet that only follows an account watches the keys: no test | none needed (`src/build/multisig_send.rs:1091`) | `tests/multisig.rs:1574` `a_watch_only_wallet_watches_its_keys` | C5 |
| C-f6 | the CLI has no test | `cli/src/main.rs:345` `confirms`: the answer is a function. | `cli/src/main.rs` `tests::only_yes_confirms`; `cli/tests/multisig.rs:65` `an_unchecked_payment_is_marked`, `:93` `files_are_bounded_while_they_are_read`: the program is run. The commands that need a server are not run, see Not verified. | CLI1 to CLI4 |
| C-f7 | `input_sigops` is public and no wallet path calls it | `relay_refusals` counts a shown payment with it (`src/build/multisig_send.rs:594`). Its rule still comes from the 14 rows. | `what_a_node_would_not_relay_is_said`: 4,000 pass, 4,001 are named | F1c, F1f |
| C-f8 | `sign` returns the no-key refusal as text | not changed, see Deviations | `a_restored_wallet_signs`, `sign_looks_twenty_keys_ahead` assert the code | none |
| C-f9 | `multisig-sign` and `multisig-send` compare the coins twice | `src/build/multisig_send.rs:1705` `sign_checked`, `:1760` `send_checked` take the proof (`CheckedAmounts`) of the comparison that was shown. `:748` `check_proof`: the proof of another payment is refused. `sign` and `send` fetch, then call them. CLI: `cli/src/main.rs:330`, `:1463`, `:1490`. | `tests/multisig.rs:1658` `a_proof_is_of_one_payment`: no transaction is asked for; the other payment's proof neither signs nor sends | C9a, C9b |

The signing rule. What this round touched near signing:

- `check_parent` refuses more than before, nothing less. `a_mining_reward_without_the_flag`: the draft is unchanged after each refusal; the payment of the other coin is signed as before.
- `sign_checked`: the proof is compared with the draft's id before a key is looked for, and again in `sign_with`. The record equals the one `sign` makes (`a_proof_is_of_one_payment`).
- What is shown: the new `note` lines add to the view. No amount or address line changed.

## Planted faults

One at a time, in a scratch copy of the head, each reverted and the file touched. 27 planted, 26 caught, 1 survived alone (F4a).

| Fault | What was planted | Failing test: assertion |
|---|---|---|
| D1a | the sync does not read the creating transaction of a shared coin | `a_mining_reward_without_the_flag`: balance 6 YEC vs 1 YEC |
| D1b | a shared coin known as a reward keeps its class | `mark_coinbase_flag_store_and_fallback`: `PqMultisig` vs `Held`; `a_mining_reward_without_the_flag` |
| D1c | `check_parent` does not look for a coinbase | `a_mining_reward_is_refused`; `a_mining_reward_without_the_flag` |
| D1d | a shared coin whose transaction cannot be fetched is offered | `mark_coinbase_flag_store_and_fallback`: `PqMultisig` vs `Held` |
| D1e | the reward is named before a coin that differs | `a_mining_reward_is_refused`: `mining-reward` vs `amount-mismatch` |
| F1a | a fee below the floor is not said | `what_a_node_would_not_relay_is_said`: 0 notes vs 1 |
| F1b | dust is not said | same |
| F1c | 4,001 signature operations pass | same |
| F1d | an expiry is too near only when it is past | same |
| F1e | `lines` leaves the notes out | same; `a_draft_is_shown` |
| F1f | a P2PKH output costs no signature operation | same |
| F2 | a derived co-signer key is not compared with the id (D fault 7) | `a_damaged_kept_hash_is_refused` |
| F3 | a new co-signer key is read from the window (D fault 9, C fault 10) | `a_new_cosigner_key_is_read_from_the_birthday`: no history row |
| F4a | the keys count as read after a refusal (D fault 10, C fault 11) | **survived alone**; caught together with the history re-read removed |
| F4b | a server that refuses the co-signer addresses stops the sync (D fault 20) | `a_server_refuses_the_cosigner_addresses` |
| F5 | a reward at a co-signer key is left out of its balance (D fault 16) | `a_mining_reward_at_a_cosigner_key`: 1 YEC in 1 coin vs 6 YEC in 2 |
| F6 | `sign` looks 19 keys ahead (D fault 23) | `sign_looks_twenty_keys_ahead` |
| F6b | `sign` looks 21 keys ahead | same |
| C2 | every output line shows the first address (C fault 9) | `a_draft_is_shown` |
| C5 | following an account does not start the watch (C fault 13) | `a_watch_only_wallet_watches_its_keys`: 0 keys vs 20 |
| C9a | `send_checked` takes the proof of another payment | `a_proof_is_of_one_payment` |
| C9b | `check_proof` passes any proof | `sign_refuses` |
| CLI1 | anything that starts with `y` confirms | `only_yes_confirms` |
| CLI2 | `multisig-show` shows the amounts as checked | `an_unchecked_payment_is_marked` |
| CLI3 | an account file is read far past its limit | `files_are_bounded_while_they_are_read` |
| CLI4 | a payment file is read far past its limit | same. It survived the first form of the test; a case was added (`4bba8d8`), then it was caught. |
| F4a + re-read | F4a, and `sync.rs:1085` never re-reads the history | `a_server_refuses_the_cosigner_addresses`: no history row |

## What ran

On the final head `4bba8d8`, Sapling parameters fetched with `scripts/fetch-zcash-params.sh`:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| `YEW_SAPLING_PARAMS=~/.zcash-params cargo test --workspace --locked --no-fail-fast` | pass, exit 0: 448 passed, 0 failed, 20 ignored |
| `scripts/check-deps.sh` | pass (41 direct deps) |
| `scripts/check-licenses.sh` | pass (384 crates) |
| `scripts/check-keys-only.sh` | pass (clippy; 48 tests; 109 crates). Run in a scratch copy with the same `core/` tree. |
| `cargo check -p yew-core --lib --locked --target wasm32-unknown-unknown` | pass, 2 dead-code warnings in `claim.rs`, outside the delta. Same scratch copy. |
| `scripts/check-proto-pin.sh`, `check-node-vectors.sh`, `check-testnet-profiles.sh` | not run, see Not verified |

Counts of the suite: `yew-attestor` 4; `yew-cli` 1 and `tests/multisig.rs` 2; library 339; `hybrid_vectors` 1; `hybrid_vectors_core_signer` 2; `index_height` 50 (1 ignored); `multisig` 23; `node_sighash_vectors` 2; `sqlite_upgrade` 1 (2 ignored); `testnet_profiles` 11; `vectors` 12 (1 ignored); `devnet` 12, `no_yellowback` 2, `real_run` 2 ignored.
New tests: 2 in the library, 8 in `core/tests/multisig.rs`, 3 in `yew-cli`. The head of round 1 had 435 by the same sum (D's count; C wrote 437); now 448.

Fault runs: each fault ran the named tests only (`cargo test -p yew-core --lib -- <name>`, `--test multisig -- <name>`, or `cargo test -p yew-cli`), in a scratch copy of `c8741f4`; `core/` there equals the final head's.

One run was stopped and repeated: the first whole-suite run was at `c8741f4`; it was stopped in `index_height`, with nothing failed, when `4bba8d8` added a test, and run again whole on the final head.
Two of the new tests failed at first and were corrected before the first commit: `a_server_refuses_the_cosigner_addresses` (one transaction paid an own P2PKH address too, so its history row existed anyway) and `a_proof_is_of_one_payment` (it took wallet numbers for places in the policy).

## Deviations

- **D1: a new refusal name.** `pqmultisig-mining-reward` is not in the node's list. The node's wallet has the coin view and refuses at build time; a co-signer's wallet has only the parent transaction. The name follows the form of the others.
- **D1: a reward at a shared address stays `HELD`.** No path of the wallet spends it: a multisig spend always has a transparent output. It is in no balance. To move it, a path to a Sapling address would be needed; none was added.
- **D1: one more request per new transaction.** For a shared address's coin whose server does not set the flag, the sync asks for the creating transaction once, as for own coins. A coin whose transaction the server does not give is `HELD` for that sync.
- **D-f1: said, not refused.** `sign` still signs a payment with fee 0, dust, 4,001 signature operations or an expiry too near, as the node signs it. The view names each. Reason: the same as B7 in round 1; a block can still hold such a payment. The fee floor is `RELAY_FLOOR_ZAT_PER_KB` (100) times the finished size. The ZIP-317 fee is not compared.
- **D-f1: `expiring_soon` is not part of `lines`.** `lines(network, checked)` does not know the next block. The CLI prints the note in `multisig-sign` and `multisig-send`. A shell must call it.
- **D-f4, fault F4a: no test can catch it alone.** After a refusal the sync keeps the state `p2pkh` (`sync.rs:981`). The next sync with an answering server reads the whole history again from the birthday, co-signer addresses included (`:1085`, `recheck_history`). So the count of read keys (`:1037`) changes nothing a caller sees. C found the same. The code is kept: smallest change. The test asserts the result: the payment 199 blocks back is found. With both paths removed it fails.
- **C-f1: not changed.** A restored wallet watches the co-signer keys once a first-use height is compiled in, or a key was handed out, or an account is followed. Unconditional watching makes every wallet on every network ask for 20 more addresses in each sync while the feature is off. The owner decides. To change it: remove the check in `watched_cosigner_keys` (`multisig_send.rs:1107`) and reverse two assertions of `coins_at_a_cosigner_key`.
- **C-f6: the CLI tests need no server.** `multisig-sign`, `multisig-send`, `multisig-list`, `multisig-new` are not run: the stand-in server lives in `core/tests/multisig.rs` and has no Yellowback service, which the CLI asks for the terms. The question itself is tested as a function, not through a terminal.
- **C-f8: not changed.** Every `MultisigError` leaves `sign` as `WalletError::Other(text)` (`multisig_send.rs:71`); there is no type to match on, before or after. The text starts with the code `pqmultisig-no-key: `, which the tests assert. It adds how many keys were looked at.
- **C-f9: `sign` and `send` are kept.** They fetch and compare, then call the `_checked` form. A `CheckedAmounts` can only come from `check_amounts` or `check_amounts_with` of the same payment. `sign_checked` checks the proof twice (itself, then `sign_with`); the first is there so that the refusal comes before the key search.
- **Existing tests changed.** `a_draft_is_shown`: the assertion that the vector payment has no `note` line became "as many `note` lines as relay refusals"; the vector has 1,000 zat outputs, which are dust for some forms. `mark_coinbase_flag_store_and_fallback`: 3 rows added. `MultisigDraftView` has a new public field, `relay_refusals`.
- **Commits.** The core changes are one commit, not one per finding: they share two files.
- **`protoc`** was installed with apt to build. The wasm32 target was added with rustup. Nothing of either is in the tree.

## Rebase notes

Not rebased. `b7/core-forms` is at `9e813cf308b096107c2ef6f7f4fea9a988cb7930`, 11 commits above this branch's base `2f287fe`. There `pq::pqpkh_of` is the narrow form (`OP_1`, `OP_2`: the node's `Solver`), `pq::pq_coin_of` the wide one (`OP_1` to `OP_3`: `IsPQCoin`). On this branch `pqpkh_of` is still the wide form and `pq_coin_of` does not exist. A trial merge gives textual conflicts in `core/src/build/multisig_send.rs` and `core/src/multisig.rs`, as in round 1; notes 3 to 11 of the round 1 report still hold.

Every place of this branch that depends on either form (lines at this head):

Must become `pq_coin_of` (wide):

1. `core/src/build/multisig_send.rs:357` `is_payable` (`pq::pqpkh_of` at `:360`). A container may pay a scheme 3 output. Callers: `MultisigDraft::parse` (`:349`) and the gate rule of `Path::PqMultisigSpend` (`core/src/gate.rs:732`). With the narrow form the vector row "a Bonsai output, whether Bonsai is active or not" is refused; `containers` and `node_spends` fail.
2. `core/src/build/multisig_send.rs:365` `output_address` (`pq::pqpkh_of` at `:375`). With the narrow form a scheme 3 output is shown as hex; `output_addresses` fails, and `a_draft_is_shown` and the CLI test `an_unchecked_payment_is_marked` read that line.

Stay `pqpkh_of` (narrow is right):

3. `core/src/sync.rs:1239` `Listed::of` (`:1240`): own coins, schemes 1 and 2.
4. `core/src/build/multisig_send.rs:1334` `dust_threshold` calls `plan::dust_threshold` for every script that is not multisig; that calls `pqpkh_of` (`any_to_any.rs:190`). After the rebase a scheme 3 output has the node's 57 zat, not a post-quantum threshold. Used by `check_amount` (`:1394`), by the change rule of `build_spend`, and new in this round by `relay_refusals` (`:572`). `what_a_node_would_not_relay_is_said` uses P2PKH and multisig outputs only and does not change.
5. `core/src/build/multisig_send.rs:1173` `cosigner_key_balances` and `:1124` `cosigner_key_for`; `core/src/build/pq_send.rs:262` (the co-signer key in the plain send); `core/src/sync.rs:1797` `cosigner_addresses`. They build the script or the address of a scheme 2 key (`pq::pqpkh_script`, `keys::encode_pq_yec`); both forms agree there.
6. `core/src/build/multisig_send.rs:1373` `recipient` decodes with `keys::decode_yec_destination` and refuses a scheme 3 address before Bonsai's first use. It names `pq::SCHEME_BONSAI`; it calls neither form. The base changed `keys.rs` (length limit of `base58check_decode`); no conflict.
7. Base lines this branch did not write and that stay narrow: `core/src/sync.rs:799`, `:1328`, `:2386`, `:2419`, `:2443`, `:2632`; `core/src/gate.rs` outside `:732`.

Tests of this branch that hold either way: `core/tests/multisig.rs` `script_of` (`:61`) and every `keys::encode_pq_yec` there use scheme 2 keys.

New since round 1 (base commits `8fa4a03` to `9e813cf`):

8. `core/src/gate.rs`: the base refuses a scheme 3 or multisig output on every plain YEC path (`no_unpaid_form`). It must not be applied to `Path::PqMultisigSpend`: its change is a multisig output and it may pay scheme 3 (`is_payable`). A plain send from a co-signer key (`Path::PqSpend`) can no longer pay a shared address; `coins_at_a_cosigner_key` pays P2PKH.
9. `core/src/store.rs`: an outpoint is in one coin table (`utxos` or `multisig_utxos`); a coin given as both is refused. This round makes a shared address's coin `HELD` while it is a reward or its transaction cannot be fetched, and `PQ_MULTISIG` otherwise. `HELD` goes to `utxos`. A coin that changes from `HELD` to `PQ_MULTISIG` between two syncs changes tables: check that `put_utxos` replaces both tables in one step, and run `a_mining_reward_without_the_flag` and `a_mining_reward_is_not_offered` first.
10. `core/src/store.rs` `upsert_multisig_draft`: a draft stays with its account (`ON CONFLICT … WHERE policy_hash = excluded.policy_hash`). `put_draft` keeps the policy of a draft id; no change expected.
11. `core/src/sync.rs`: "a found transaction keeps a multisig script" touches `collect`; `mark_coinbase` (this round) is not touched by the base.

After the rebase run first: `containers`, `output_addresses`, `node_spends`, `a_draft_is_shown`, `what_a_node_would_not_relay_is_said`, `the_gate_checks_a_finished_spend`, `a_mining_reward_without_the_flag`, `coins_at_a_cosigner_key`, and `yew-cli`'s `an_unchecked_payment_is_marked`.

## Limits

- The relay notes use the container's amounts. Until the coins are compared, the fee is the file's word, and so is the fee note.
- A reward at a shared address cannot be spent by this wallet at all.
- `input_sigops` counts nothing for a script that cannot be parsed. `relay_refusals` gives it the policy's own script.

## Not verified

- No real node, lightwalletd or devnet. That the node refuses a coinbase input beside a transparent output is taken from this repository's text (`core/src/coins.rs`, `UtxoClass::Coinbase`) and from D.
- The node's relay rules behind the notes: the fee floor, the dust thresholds and the 4,000 limit are this repository's constants and vectors. The node was not read.
- `scripts/check-proto-pin.sh`, `scripts/check-node-vectors.sh`, `scripts/check-testnet-profiles.sh`: not run. They read other repositories (lightwalletd, ycash-dd, ycash6); this session may read only `boyfromcave/yew`. No file they compare was changed in this round.
- The CLI commands that need a server, and the `expiring_soon` line they print.
- The specification: it is not in this repository.
- The rebase: a trial merge listed the conflicts; nothing was compiled on the new base.
- The app, the browser shell, `yewd`, macOS.
- The ignored tests (devnet, real node).
