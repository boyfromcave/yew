CHANGES NEEDED

# Re-read D: `b7/core-multisig`

Head `133025ee03f286a048e938d617df37d534dc98ca`. Diff from `f3320b15ec97ba8a480b8f0d15f886cd9f3cf716`.

## Summary

- Every finding of A and B is closed.
- The five fix commits introduced no wrong behaviour that I found.
- Nothing was signed that differs from what was shown. No hostile account file was read as another account. No foreign, replayed or moved signature was counted.
- One finding blocks (rule b: wrong behaviour that a user can reach). A spend that the node refuses can be built and signed: it spends a mining reward. It is older than the fix round. A and B did not report it.

## Earlier findings

Lines are under `core/`. "Test" means that the test passes on this head.

| Finding | State | Evidence |
|---|---|---|
| A1 blocker: not every vector row replayed | closed | `node_spends` replays 104 rows and names the 28 without a verdict. `the_static_file_is_replayed_whole` pins every section and count. `dust_and_sigops`, `static_keys`. The sha256 of both files equal the ones A compared with ycash6. |
| A2, B1 should: coins at a co-signer key's own address | closed | `src/sync.rs:466`, `src/build/pq_send.rs:262`. Test `coins_at_a_cosigner_key`. By hand: `multisig-list` prints the coin and marks it. The coin move and the post-quantum mint still refuse the key: a stated deviation, `pq-send` moves the coin. |
| A3, B5: order of the refusals | closed | `src/build/multisig_send.rs:661`, `:1646`. Test `a_coin_that_differs_is_named_first`. `too-many-inputs` from `sign` is kept on purpose, with a sound reason. |
| A4: `sign` after a restore | closed | `:1630`. Test `a_restored_wallet_signs`. |
| A5: script check of a listed coin untested | closed | Test `a_listed_coin_with_another_script`. |
| A6, B3 should: test of the 16-record limit | closed | Test `the_record_limit_comes_before_any_hash`. |
| A7: `multisig-sign` signs without a question; import reads the whole file | closed | Run by hand, see "CLI". Empty input, `no` and `y` sign nothing and leave the file as it was. |
| A8: `check_amounts_with` unbounded | closed | `:636`. Test `amounts_are_checked`; fault 21. |
| B2 should: CLI reads without a limit | closed | Run by hand: `/dev/zero`, a pipe of 5 MB and a file of 9,000 bytes are refused in about 10 ms. |
| B4: scriptSig limit of the gate untested | closed | Test `the_gate_checks_a_finished_spend` has 5-of-16 and 6-of-16. |
| B6: `k` = 2^63 | closed | Probe: 2^63 and 2^64 - 1 give `k-out-of-range`. 2^64 and more give `record-mismatch`. All are refused. |
| B7: output of exactly 0.0001 YEC signed, never sent | closed | `send_refusal` says it before the question. Test `a_draft_is_shown`. |
| B8: unchecked amounts not marked | closed | Same test. Seen in the CLI for `multisig-new`, `multisig-combine` and a false amount. |
| B9: comment on the spends file | closed | Comment corrected. `the_vector_files_are_pinned`. |

## Findings

1. **should, blocks under rule (b)**: `core/src/sync.rs:713` and `core/src/build/multisig_send.rs:586` (`check_parent`). A mining reward paid to a shared address is offered, signed and sent. The node refuses it after k people have signed.
   - Rule, in this repository's own words: a coinbase output goes only into a transaction with no transparent output (`core/src/coins.rs`, `UtxoClass::Coinbase`). A multisig spend always has one. `sync.rs` says of such a coin "so it is not offered".
   - Cause 1: for shared addresses the sync believes only the server's `coinbase` flag. For all other coins `mark_coinbase` also reads the creating transaction, because some servers do not fill the flag ("an older lightwalletd, or an index such as ycash-infra's yindex"). `multisig_rows` never pass through `mark_coinbase`.
   - Cause 2: `sign` and `send` fetch the creating transaction and check its txid. They do not look whether it is a coinbase. So a co-signer's payment that spends a reward is signed too, whatever the server flags.
   - Input: a coinbase with 5 YEC to the 2-of-3 address and 1 YEC to an own P2PKH address, flag not set. Then a normal 1 YEC coin to the shared address. Sync, then pay 0.5 YEC.
   - Result (probe E1): the P2PKH output gets class `Coinbase`. The shared output of the same transaction gets `PqMultisig`. The balance is 6 YEC. The builder takes the reward, since it takes the largest coin first. Two wallets sign. `send` passes the gate and hands the node a transaction with that input and two transparent outputs.
   - Harm: no coin is lost. The signatures are worthless. The refused draft locks the coin only in the wallet that made it, until it is dropped or expires. Every other co-signer's wallet, and this one afterwards, picks the reward again while it is the largest coin. The CLI cannot name other coins.
   - Fix: read the creating transaction for multisig rows as `mark_coinbase` does, with class `Held`. In `check_parent` refuse a parent for which `sync::is_coinbase_tx` is true. A test with the flag unset, for both.
   - Limit: the refusal by the node follows from the repository's text. No node was run. I do not know which deployed server answers for shared addresses without the flag. Cause 2 needs no such server.

## Attacks

Probes ran in a scratch copy, against the stand-in server of `core/tests/multisig.rs`.

### Account files

| Input | Result |
|---|---|
| 8,192 bytes / 8,193 bytes / 50 MB | read / `record-mismatch` / `record-mismatch` |
| 17 keys; the same key three times | `n-out-of-range`; `duplicate-key` |
| k = 0, -1, 4 of 3, 257, 258, 2^32 + 2, 2^63 - 1, 2^63, 2^64 - 1, -2^63 | `k-out-of-range` |
| k = 1 or 3 in a file made for 2 | `record-mismatch` (the address) |
| k = 2^64, 2^64 + 2, -2^63 - 1, 2.0, 2e0, 1e400, -0, null, text, list, object | `record-mismatch` |
| n = 2^64 + 3, n below the 64-bit range, version 2^32 + 1, scheme 258 | `record-mismatch` |
| 8,000 nested lists; 2,000 inside `k`; 3,000 closing brackets behind the record | `record-mismatch`, no crash |
| `k` twice, once written with an escape; two records; NUL; BOM | `record-mismatch` |
| Another network, both ways | `record-mismatch` |
| 60,000 random changes | no crash; each of the 55 still read is the same account |

### Payments and signatures

| Input | Result |
|---|---|
| Records in another order; one record twice; one key at the place of another; 4 records; 17 records | `container-malformed` |
| Signatures of the two inputs swapped; the signature of input 0 used twice | record invalid, not counted, `combine` refuses |
| Valid records put on another recipient, change 1 zat less, another expiry, coins in another order, an amount 5 zat more, the policy with k = 1 | all records invalid; `combine` says `container-mismatch`; `finalize` says `incomplete` |
| Sign the same coins under the policy with k = 1 | `amount-mismatch`, nothing signed |
| A coin at a co-signer's own address, alone or beside a real coin, all three keys, all three wallets | `amount-mismatch`, nothing signed |
| The same coin named to the builder | "a named coin is not a free coin of this address" |
| Output index 2^32 - 1 of a real transaction | `amount-mismatch` |
| Keep a draft with no account | `unknown-policy` |
| Send a complete draft with no account | the gate refuses, nothing sent or recorded |
| 100 coins, k = 2, one P2PKH output (4,001 signature operations) | the builder stops at 99 coins; `sign` accepts it from a co-signer (follow-up 1) |

### CLI

Three wallets from `multisig-key` to `multisig-send`, as separate processes. The branch ID of the next block was forced in the scratch copy, since the stand-in server has no Yellowback service.

- `multisig-sign` shows the payment before it asks. The payment shown is the one signed.
- A false amount is shown as unchecked, then refused, also with `--yes`. The file is unchanged.
- The finished payment was sent once.

## Planted faults

One at a time. The faults were compiled in and switched on one by one. With none on, all 36 library tests with `multisig` in the name and all 15 of `tests/multisig.rs` pass. Those are the tests run for each fault.

| # | Fault | Caught by |
|---|---|---|
| 1 | account file version not compared | `multisig::tests::records` |
| 2 | escaped quotes ignored when nesting is counted | `a_record_is_bounded_before_it_is_parsed` |
| 3 | the bounded read stops at the limit and does not notice more | `a_record_is_bounded_before_it_is_parsed` |
| 4 | script of a coin not compared (a co-signer's own coin passes) | `amounts_are_checked`, `a_cosigner_checks_the_coins` |
| 5 | `sign_with` takes the proof of another payment | `sign_refuses` |
| 6 | `sign` asks for no confirmation of an unusual fee | `an_unusual_fee_is_confirmed` |
| 7 | a derived co-signer key is not compared with the id | **survived** |
| 8 | a paid key itself is not counted as handed out | `coins_at_a_cosigner_key` |
| 9 | a new co-signer key is read from the window, not from the birthday | **survived** |
| 10 | the keys count as read after a server refused the addresses | **survived** |
| 11 | only the first output is looked at for 0.0001 YEC | `a_draft_is_shown` |
| 12 | every output is shown as change | `a_draft_is_shown` |
| 13 | `send` does not check the coins | `a_coin_that_differs_is_named_first`, `a_cosigner_checks_the_coins` |
| 14 | `check_amounts` passes when a transaction is missing | `a_coin_that_differs_is_named_first`, `a_cosigner_checks_the_coins`, `a_restored_wallet_signs` |
| 15 | `finalize` does not verify its result | `a_finished_spend_is_verified` |
| 16 | a mining reward at a co-signer key left out of its balance | **survived** |
| 17 | a flagged reward at a shared address is offered | `a_mining_reward_is_not_offered` |
| 18 | the fee is not marked unchecked | `a_draft_is_shown` |
| 19 | a draft without an account is kept | `drafts_are_merged` |
| 20 | a server that refuses the co-signer addresses stops the sync | **survived** |
| 21 | one input more than the limit | `amounts_are_checked`, `a_cosigner_checks_the_coins` |
| 22 | a signer twice, or in another order | `containers`, `the_record_limit_comes_before_any_hash`, `a_changed_container_is_worthless` |
| 23 | `sign` looks at 19 keys ahead, not 20 | **survived** |

23 planted, 17 caught, 6 survived. Finding 1 is a 24th case: no test has a reward without the flag.

## Follow-ups

These do not block.

1. `core/src/build/multisig_send.rs:197` `send_refusal`. `sign` accepts, without a note, a co-signer's payment that a node will not relay. Tried: fee 0; an output of 1 zat; 4,001 signature operations; an expiry in the next block (`TX_EXPIRING_SOON_THRESHOLD` is 3). The builder makes none of the first three, and gives at least 4 blocks. Such a payment comes only from another program or a hostile co-signer, and costs signatures, no coins. The view could name these as it names 0.0001 YEC.
2. Fault 7 survived. `core/src/build/multisig_send.rs:1060`: no test has a damaged kept hash of a co-signer key.
3. Fault 9 survived. `core/src/sync.rs:474`: in `coins_at_a_cosigner_key` the chain is so short that the window reaches back to the payment. Needs a coin older than `REORG_WINDOW` when the first key is handed out.
4. Faults 10 and 20 survived. `core/src/sync.rs:493` and `:1035`: no test has a server that refuses the co-signer addresses.
5. Fault 16 survived. `core/src/build/multisig_send.rs:1109`: no test has a mining reward at a co-signer key.
6. Fault 23 survived. `core/src/build/multisig_send.rs:1630`: no test signs with key 19 and is refused with key 20.

## What ran

| Command | Result |
|---|---|
| `cargo test --workspace --no-fail-fast`, clean head, Sapling parameters fetched | pass: 435 passed, 0 failed, 20 ignored. Library 337, `index_height` 50, `multisig` 15, `vectors` 12, `testnet_profiles` 11, `yew-attestor` 4, the rest 6 |
| `cargo fmt --all -- --check` | pass |
| Fault runs, two suites each | see above |
| Probes for account files, signatures, co-signer coins, drafts, relay, mining reward; the CLI run | see above |

## Not verified

- No real node, lightwalletd or devnet. The ignored tests were not run.
- The specification is not in this repository. Its sections were taken from A, B and the author's report.
- The vector files against ycash6. Only their hashes were compared with the ones in A.
- The CLI with a server that has the Yellowback service.
- clippy and wasm32 were not run. The author reports both as passing.
- The rebase onto the current `b7/core-forms`.
