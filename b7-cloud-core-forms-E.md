APPROVE 9e813cf308b096107c2ef6f7f4fea9a988cb7930

Re-reader E. Diff `99862339..9e813cf3`. Focus: correctness against the node.
Node read: ycash6 `upgrade/pqready` at `55f5f42b` (tip today). The eight vector files are the same there and here.

No blocker. No wrong behaviour that a user or the network can reach. Every earlier finding is closed. No new defect found in the fix commits.

## Earlier findings

| # | State | Evidence |
|---|---|---|
| D1 one outpoint in both tables | closed | `put_utxo` refuses it in either order, and the whole write is undone. `COINS` skips the other row. `init` deletes it. Faults 20 to 23, 25, 26 caught. The sync cannot trip on it today: no sync path makes class `PQ_MULTISIG`, and the kept coins leave that class out. |
| D2 gate pays forms it must not | closed | The four sites compare with `pqpkh_of`. Six more paths call `no_unpaid_form`. `Yec` and `Shielded` refused before. Faults 1 to 13 caught. |
| D3 first byte of the key script | closed | All 255 other first bytes, both matchers. Fault 60 caught. |
| D4 sizes and dust | closed | Assertions for dust 57 and both size functions. Fault 61 (dust) caught. The size assertions were read, not faulted. |
| D5 label limit in bytes | closed | 128 times `é` stored, 129 and 256 refused with sizes 258 and 512. Read, and the test passes. Fault not planted again. |
| D6 duplicate key in the fixture | closed | A second `nextblock` put in the fixture fails `beta7_blockchaininfo_fixture`. |
| D7 no length limit before base58 | closed | 95 read, 96 refused before decoding. Faults 40 to 42 caught. |
| C1 `PqSpend`, `Shield`, `PqSweep`, `IntentRelease` | closed | As D2. Faults 6 to 9 caught. |
| C2 a named scheme 3 key | closed | `YecToPq` and `SaplingToPq` refuse it. Faults 10 and 13 caught. |
| C3 no test for the form at the two sites | closed | `no_path_pays_a_form_this_build_must_not_pay`. |
| C4 `coinbase_waived` and scheme 3 | closed | Equal to the node, see below. Faults 70 to 75 caught. |
| C5 a draft replaced by id alone | closed | The upsert keeps the account and refuses another one's id. Faults 29 and 30 caught. |
| C6 multisig script cut in `found_txs` | closed | The script is kept. Fault 50 caught. |

## Each production change

| Change | Right | Minimal |
|---|---|---|
| gate | Yes. The refused set is exactly scheme 3 and multisig. Schemes 1 and 2 still pass on all ten paths. No builder makes a refused output. | Yes. `Release` and `Sweep` are extra, with the same gap. |
| store, coin tables | Yes. The script of an outpoint never changes, so the multisig row is the right one to keep. The delete at open runs only when a row is found. | Yes |
| store, drafts | Yes. The orphan refusal stays. | Yes |
| `base58check_decode` | Yes. Callers read addresses (53 characters or fewer), WIF (52) and Sprout payment addresses (95). None reads an `xprv`, or a Sprout viewing key. The Sprout prefixes equal `chainparams.cpp`. | Yes |
| sync `collect` | Yes. The two readers of the kept scripts match P2PKH, `pqpkh_of` and `OP_RETURN` only. A kept multisig script changes no row. | Yes |
| yewd `coinbase_waived` | Yes. `IsCoinbaseShieldingWaived` (main.cpp:948): step 2, or step 1 and `IsPQCoinbaseScript`. That takes schemes 1 and 2 always, scheme 3 where Bonsai is built and active. `pqfeatures.bonsai.height` is `PQFeatureHeight`, the later of the PQREADY and Bonsai heights, and is listed only when built. That is the activation height, not `useheight`. | Yes |

Dust of a multisig output is 57 at the node tip too: `PQMultisigFormsBuilt()` is false there, so `GetPQDustThreshold` falls back.
When the node switches it on, the value comes from `PQMultisigDustInputSize`, today 0. The multisig branch must follow it.

## Planted faults

One active at a time, in a scratch copy, behind a switch (62 is an edit of the fixture). With none active the same tests pass. The code branch was not touched.

| # | Fault | Caught by |
|---|---|---|
| 1 | gate lets scheme 3 through | `no_path_pays_a_form_this_build_must_not_pay` |
| 2 | gate lets multisig through | the same |
| 3 | gate looks at the first output's script only | the same |
| 4 to 9 | check left out on `Release`, `Sweep`, `Shield`, `IntentRelease`, `PqSpend`, `PqSweep` | the same, each |
| 10 to 13 | `pq_coin_of` again in `YecToPq`, `PqToSapling`, `CarrierFromPq`, `SaplingToPq` | the same, each |
| 20 | `put_utxo` looks in the wrong table | `an_outpoint_is_in_one_coin_table` |
| 21, 22, 23 | no check; none for a multisig coin; none for another coin | the same |
| 24 | the check compares the txid and not the index | **none** |
| 25 | no clean-up at open | `an_outpoint_is_in_one_coin_table` |
| 26 | the clean-up deletes the multisig row | the same |
| 27 | the clean-up compares the txid and not the index | **none** |
| 29 | a draft of another account is overwritten | `multisig_rows_round_trip` |
| 30 | the expiry of a replaced draft is not updated | the same |
| 40, 41 | limit 96; limit 94 | `base58check_has_a_length_limit` |
| 42 | strings of 96 to 199 characters decoded | the same |
| 50 | the multisig script is cut | `a_found_transaction_keeps_a_multisig_script` |
| 51 | a scheme 3 script is kept | **none** |
| 52 | a P2SH script is kept | `a_found_transaction_keeps_a_multisig_script` |
| 60 | first byte `0x21` accepted | `pqpkh_shape_is_exact` |
| 61 | multisig dust without the input | `money_and_fees` |
| 62 | a duplicate `nextblock` in the fixture | `beta7_blockchaininfo_fixture` |
| 70 | yewd: schemes 1 and 2 wait for Bonsai | `a_scheme_3_coinbase_is_waived_from_bonsais_activation`, `a_post_quantum_coinbase_is_free_from_step_1`, `pqready_alone_below_vault` |
| 71 | yewd: scheme 3 waived without a Bonsai height | the first |
| 72 | yewd: waived one block late | the first two |
| 73 | yewd: the `multisig` height is read | `the_bonsai_activation_height_is_read` |
| 74 | yewd: `useheight` is read | the same |
| 75 | yewd: Bonsai alone waives, without step 1 | `a_scheme_3_coinbase_is_waived_from_bonsais_activation` |

38 faults, 35 caught. The core faults ran the ten tests nearest to the changed lines. The yewd faults ran the wallet unit tests, or the coinbase and Bonsai tests of `send_matrix`.
The three survivors also ran the whole core lib suite, 316 passed each, and `tests/vectors.rs`.

## Follow-ups

None blocks.

1. `core/src/store.rs:1175`. Fault 24 survives. Input: a multisig coin at output 0 and a YEC coin at output 1 of one transaction. The head stores both, which is right. With the fault the write fails. Every coin of the test has index 1. One pair with the same txid and two indexes is enough.
2. `core/src/store.rs:652` (`IN_BOTH`). Fault 27 survives, for the same reason. With the fault, opening a file would drop the YEC coin until the next sync. The same pair, read again after an open, defends it. By reading, the filter in `COINS` has the same gap.
3. `core/src/sync.rs:1089`. Fault 51 survives. No test says that a scheme 3 script is cut. It is right today: no own key has scheme 3. The Bonsai branch must keep it there, as nit C6 said for multisig.
4. `core/src/gate.rs` (`PqOutputOnYecPath`). The text says "a YEC send to a post-quantum address goes through its own path". It is now also the answer of `PqSpend`, `Shield`, `Release` and others, where it misleads. No builder reaches it.

## What ran

| Command | Result |
|---|---|
| `cargo fmt --check`, and `--all` in yewd | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, core and yewd | clean |
| tests of the core workspace (yew-core, cli, attestor) | 400 passed, 0 failed, 20 ignored; yew-core alone 396; no doc tests |
| tests of the yewd workspace | 376 passed, 1 failed, see below |
| `scripts/check-node-vectors.sh` | ok |

- The tests were built with `cargo test --workspace --locked --no-run`. The test binaries were then run one by one, several at a time.
- The Sapling and Sprout parameters came from `scripts/fetch-zcash-params.sh`.
- The core lib and `vectors` binaries were built again from the untouched head before the counted run, because the fault build shared the target directory.
- `a_pre_d9_book_opens_rewritten_also_read_only` fails as root, as C, D and the author say. As an unprivileged user it passes.

## Not verified

- The ignored tests: they need live nodes or a live server.
- The web and app shells were not built. The wasm build was not repeated.
- No ycash6 node was run. The comparison is by source and vector files.
- The follow-up branches (`b7/core-bonsai`, `b7/core-multisig`, `b7/core-shared`) on this head.
