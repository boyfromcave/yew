APPROVE 4bba8d8cb9ea9f04ee4bc7078c47ae5fed71dc02

# Re-read E: `b7/core-multisig`, fix round 2

Diff read in full: `133025ee..4bba8d8c` (commits `1014543`, `c8741f4`, `4bba8d8`; 6 files, +866 -26).
Context: `core-multisig-C.md`, `core-multisig-D.md`, `core-multisig-fix2-report.md` on `b7ctx/batch23`. The report was treated as claims.
Paths are under `core/`. Lines are at the head.

## Summary

- Finding 1 of D is closed, both causes.
- Every follow-up the report says it closed is closed. The three it left open (C-f1, C-f8, fault F4a) have sound reasons.
- No new defect found in the three commits. No blocker. No wrong behaviour that a user or the network can reach.
- What is signed is what is shown. The proof handed to `sign_checked` and `send_checked` is bound to the whole unsigned container.
- No switch flipped. `Network::pq_first_use_height` is unchanged: `[None, None, None]` on every network (`src/params.rs:689`). The diff touches no `params.rs`, no `Cargo.*`.
- Tests and clippy pass. 12 faults planted: 8 caught, 4 survived. The survivors are test gaps on code that is right.

## Earlier findings

"Test" means that the test passes on this head.

| Finding | State | Evidence |
|---|---|---|
| D1 cause 1, blocker: a reward at a shared address the server does not flag is offered | closed | `src/sync.rs:768`: the shared rows go through `mark_coinbase`. `:1532`, `:1583`: `PqMultisig` rows are read. `:1591`: a reward is `Held`; `:1594`: so is a row whose transaction is not given. `accounts` (`src/build/multisig_send.rs:1259`) counts and offers `PqMultisig` only. Test `tests/multisig.rs:980` `a_mining_reward_without_the_flag`: balance 1 YEC, the builder takes the smaller coin, the answer is kept. `sync::tests::mark_coinbase_flag_store_and_fallback`. My faults 3 and 11. |
| D1 cause 2, blocker: `sign` and `send` take a payment that spends a reward | closed | `src/build/multisig_send.rs:660` `check_parent`: a parent that is a coinbase is refused, `pqmultisig-mining-reward` (`src/multisig.rs:123`). It reads the transaction whose txid matches, not a flag. `check_amounts` and `check_amounts_with` both pass through it; no other way gives a `CheckedAmounts`. Tests `multisig_send::tests::a_mining_reward_is_refused` (`:2229`) and `a_mining_reward_without_the_flag`: two wallets refuse, the draft is unchanged, `send` refuses, nothing is sent. My faults 1 and 2. |
| D-f1: `sign` takes without a note a payment no node relays | closed | `:572` `relay_refusals`: fee below floor for the finished size, dust, more than 4,000 signature operations. `:262`: each is a `note` line, checked or not. `:210` `expiring_soon`, same rule as the node (`expiry < next + 3`, 0 never). Test `what_a_node_would_not_relay_is_said` (`:2402`). My faults 7 and 10. Said, not refused: sound, the same reason as B7, and D asked for a note. |
| D-f2: a damaged kept hash | closed | Test `tests/multisig.rs:1547` `a_damaged_kept_hash_is_refused`. |
| D-f3, C-f3: a new co-signer key is read from the birthday | closed | Test `:1414` `a_new_cosigner_key_is_read_from_the_birthday`: a payment 199 blocks back, and key 21. |
| D-f4, C-f4: a server that refuses the co-signer addresses | closed | Test `:1471` `a_server_refuses_the_cosigner_addresses`: the sync ends, the rest is synced, the payment is found when the server answers. F4a alone still survives: sound, see below. |
| D-f5: a reward at a co-signer key | closed | Test `:1508` `a_mining_reward_at_a_cosigner_key`, flagged and not. |
| D-f6: `sign` looks at 20 keys | closed | Test `:1598` `sign_looks_twenty_keys_ahead`: key 19 signs, key 20 is `pqmultisig-no-key`, the draft is unchanged. |
| C-f1: a restored wallet that has not used multisig does not watch the keys | open, reason sound | Not changed (`src/build/multisig_send.rs:1091`). Deliberate, tested, ends when a first-use height is set. C did not count it as wrong. The owner decides. |
| C-f2: the address shown per output | closed | `a_draft_is_shown` (`:2349-2361`): each line ends with its own address, 5 differ, `change` matches `is_change`. |
| C-f5: a watch-only wallet watches the keys | closed | Test `tests/multisig.rs:1574` `a_watch_only_wallet_watches_its_keys`. |
| C-f6: the CLI has no test | closed as far as no server is needed | `cli/src/main.rs:345` `confirms`, test `only_yes_confirms`. `cli/tests/multisig.rs:65`, `:93` run the program. My faults 9 and 12. The commands that need a server are not run: follow-up 4. |
| C-f7: `input_sigops` has no caller | closed | `:594` `relay_refusals` calls it. 4,000 pass, 4,001 are named. |
| C-f8: `sign` returns the no-key refusal as text | open, reason sound | `:71`: every `MultisigError` leaves the wallet paths as `WalletError::Other(text)`. No type was lost. The text starts with the code; two tests assert it. |
| C-f9: the coins are compared twice | closed | `:1705` `sign_checked`, `:1760` `send_checked`, `:748` `check_proof`. CLI `cli/src/main.rs:1453`, `:1463`, `:1488`, `:1490`. Test `tests/multisig.rs:1658` `a_proof_is_of_one_payment`. |

F4a (the count of read keys kept after a refusal) survives alone. The reason is sound: after a refusal the next answering sync reads the whole history again from the birthday, so the count changes nothing a caller sees. C found the same.

## The points that matter most

- **Signed equals shown.** `MultisigDraft` has no public field. `CheckedAmounts` has a private field and comes only from `check_amounts` or `check_amounts_with`. It holds `id()`: the hash of the container before the signers, which is network, branch ID, transaction, policy and amounts (`:503`, `:416`). `sign_checked` compares it (`:1719`), and `sign_with` again (`:769`), before a key signs. In the CLI the draft that is printed, the draft that is checked and the draft that is signed are one value (`cli/src/main.rs:1450-1463`); a failed check ends the command before the question.
- **Another party's file.** The round changed neither the account-file reader nor the container reader nor `digests`. `check_parent` refuses more than before, nothing less. A partial payment still cannot change recipient, amount, fee or expiry without changing the id and every digest.
- **Switches.** None flipped. `pq_first_use_height` unchanged.

## New findings

None that block. Two nits are under Follow-ups (5 and 6).

## Planted faults

All in the fix-round code, in a scratch copy of the head, behind one switch, one on at a time. Run for each: `cargo test -p yew-core --lib -- multisig sync:: gate::`, `--test multisig`, `cargo test -p yew-cli`. With none on: 74 (and one probe of mine), 23, 1 and 2 pass.

| # | Fault | Result |
|---|---|---|
| 1 | `check_parent` refuses a reward only when it is the first coin of the draft (`multisig_send.rs:661`) | caught: `a_mining_reward_is_refused` |
| 2 | a coinbase is known by the null txid alone, not the index (`sync.rs:1508`) | caught: `a_mining_reward_is_refused`, `mark_coinbase_flag_store_and_fallback` |
| 3 | a flagged reward at a shared address is not held at the listing (`sync.rs:715`) | caught: `a_mining_reward_is_not_offered` |
| 4 | `sign_checked` does not compare the network (`multisig_send.rs:1712`) | **survived** |
| 5 | `send_checked` sends while multisig is not active (`:1772`) | **survived** |
| 6 | every output that is not change counts a signature operation (`:595`) | **survived** |
| 7 | the relay notes are shown only for checked amounts (`:262`) | caught: `a_draft_is_shown` |
| 8 | the CLI does not print the expiry note (`cli/src/main.rs:338`) | **survived** |
| 9 | `Yes` and `YES` confirm (`cli/src/main.rs:346`) | caught: `only_yes_confirms` |
| 10 | the fee floor is taken from the unsigned size (`multisig_send.rs:576`) | caught: `what_a_node_would_not_relay_is_said` |
| 11 | the kept answer is not used for a shared coin: its transaction is fetched in every sync (`sync.rs:1550`) | caught: `a_mining_reward_without_the_flag` |
| 12 | a payment file is read 4 KB past its limit (`cli/src/main.rs:323`) | caught: `files_are_bounded_while_they_are_read` |

12 planted, 8 caught, 4 survived.

## Runs

On the head `4bba8d8`, clean tree, `protoc` 3.21.12 from apt, Rust 1.92.0, Sapling parameters from `scripts/fetch-zcash-params.sh` (3 sums OK).

| Command | Result |
|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (as `ci.yml:121`) | pass, 0 warnings |
| `cargo fmt --all -- --check` | pass |
| `YEW_SAPLING_PARAMS=~/.zcash-params cargo test --workspace --locked --no-fail-fast` (as `ci.yml:122`) | pass: 448 passed, 0 failed, 20 ignored |
| Fault runs, 13 times three suites | see above |
| `git merge-tree --write-tree origin/upgrade/pqready 4bba8d8c` | clean |

Counts: `yew-attestor` 4; `yew-cli` 1 and its `multisig` 2; library 339; `hybrid_vectors` 1; `hybrid_vectors_core_signer` 2; `index_height` 50 (1 ignored); `multisig` 23; `node_sighash_vectors` 2; `sqlite_upgrade` 1 (2 ignored); `testnet_profiles` 11; `vectors` 12 (1 ignored); `devnet` 12, `no_yellowback` 2, `real_run` 2 ignored. The author's counts are the same.

Merge: `origin/upgrade/pqready` is `b484876`, an ancestor of the head. The branch merges cleanly, as a fast-forward. No file conflicts.

## Follow-ups

They do not block.

1. Fault 4 survived. `src/build/multisig_send.rs:1712`: no test gives `sign_checked` a draft of another network. `sign` has its own check, tested before this round.
2. Fault 5 survived. `src/build/multisig_send.rs:1772`: no test calls `send_checked` with `multisig: false`.
3. Fault 6 survived. `src/build/multisig_send.rs:595`: `what_a_node_would_not_relay_is_said` has P2PKH and multisig outputs only. Needs 100 coins and a P2SH or post-quantum output: 4,000, no note.
4. Fault 8 survived. `cli/src/main.rs:338`: the expiry note of `multisig-sign` and `multisig-send` has no test, since no CLI test has a server. `expiring_soon` is not part of `lines`; a shell must call it itself.
5. nit. `src/build/multisig_send.rs:660`. The comment and the test say a coin that differs is named before a reward. That holds within one transaction only. Probe: coins `(reward, 1, right amount)` then `(plain, 0, 1 zat too much)` give `pqmultisig-mining-reward`, since the parents are checked one after the other. Both are refusals; nothing is signed. Not planted: it is the head's behaviour.
6. nit. `src/sync.rs:1286`. The comment "the only multisig coin that is held is a mining reward" is no longer true: since this round a shared coin is also `Held` when its transaction could not be fetched (`:1594`). Such a row, while its block is above what the server has read, is carried as a reward and skips `mark_coinbase`. It ends when the server has read the block: the coin is listed again and read anew. Read, not run. No coin is offered that should not be.
7. nit. `tests/multisig.rs:1668`. `a_proof_is_of_one_payment` clears `asked` and asserts nothing before `t.sign` fetches. `sign_checked` takes no client, so it cannot fetch; the assertion at `:1697` covers `send_checked`.

## Not verified

- No real node, lightwalletd or devnet. The 20 ignored tests were not run.
- That the node refuses a coinbase input beside a transparent output, and the node's relay rules (fee floor, dust, 4,000): taken from this repository's text and constants. The node was not read.
- The specification: not in this repository.
- The CLI commands that need a server (`multisig-sign`, `multisig-send`, `multisig-new`, `multisig-list`): read, not run.
- `scripts/check-proto-pin.sh`, `check-node-vectors.sh`, `check-testnet-profiles.sh`, `check-deps.sh`, `check-keys-only.sh`, `check-licenses.sh`, wasm32, macOS: not run. No file they compare changed in this round.
- Follow-up 6 was reasoned from the code, not reproduced.
- The rebase onto `b7/core-forms` in the author's rebase notes.
