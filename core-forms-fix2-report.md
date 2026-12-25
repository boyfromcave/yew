9e813cf308b096107c2ef6f7f4fea9a988cb7930

# core-forms, fix round 2

Base of the round: `99862339ea4ff5dd66f97f6d9b9bf1889f6bb7ce`. `pq::pqpkh_of` and `pq::pq_coin_of` are not changed.

## Findings

Review D is D1 to D7. Review C's nits are C1 to C6.

| Finding | Fix | Test | Fault caught |
|---|---|---|---|
| D1 one outpoint in both coin tables | `store.rs`: `put_utxo` refuses an outpoint that is in the other table, in either order. `COINS` skips a `utxos` row whose outpoint is in `multisig_utxos`. Opening a file deletes such rows. The multisig row stays. | `an_outpoint_is_in_one_coin_table`: six pairs of classes, all or nothing, `upsert_utxo`, and a file with the outpoint in both tables (class `YEC` and `FOREIGN`), before and after a new open | 1a no check; 1b no check for a multisig coin; 1c no check for another coin; 1d `COINS` without the filter; 1e no clean-up at open |
| D2, C1, C2, C3 the gate pays forms it must not | `gate.rs`: `YecToPq`, `SaplingToPq`, the change of `PqToSapling` and of `CarrierFromPq` compare with `pqpkh_of`. `PqSpend`, `Shield`, `PqSweep`, `IntentRelease`, `Release` and `Sweep` refuse a scheme 3 or multisig output (`is_unpaid_pq_output`). The texts are the existing ones of each path, or `PqOutputOnYecPath`. | `no_path_pays_a_form_this_build_must_not_pay`: ten paths, both forms refused with the exact error, schemes 1 and 2 accepted | 2a to 2d `pq_coin_of` at each of the four sites; 2e to 2j the check left out on each of the six paths; 2k scheme 3 let through; 2l multisig let through; 2m schemes 1 and 2 refused |
| D3 first byte of the key script | none needed | `pqpkh_shape_is_exact`: all 255 other first bytes, schemes 1 to 3, both matchers | 3 first byte ignored |
| D4 sizes and dust | none needed | `money_and_fees`: multisig dust 57; `script_sig_size` and `script_sig_size_bound` for P2PKH, schemes 1 to 3 and multisig | 4a multisig dust 0; 4b, 4c scheme 3 size 0 in each function; 4d multisig size 0 |
| D5 label limit in bytes | none needed | `multisig_rows_are_bounded`: 128 times `é` is stored, 129 and 256 times are refused | 5 characters counted |
| D6 duplicate key in the fixture | the fixture is read by `json_without_duplicate_keys` (`tests/vectors.rs`) | `a_duplicate_key_is_refused`, `beta7_blockchaininfo_fixture` | 6a no comparison; 6b a duplicate `nextblock` in the fixture |
| D7 no length limit before base58 | `keys.rs`: `base58check_decode` refuses a string over `MAX_BASE58CHECK` = 95 before it decodes | `base58check_has_a_length_limit`: 95 read, 96 refused, 10,000,000 characters refused at once, also through `parse_address`, `decode_yec_destination` and `decode_wif` | 7a no limit; 7b limit 96; 7c limit 94 |
| C4 `coinbase_waived` and scheme 3 | yewd: a scheme 3 coinbase is waived from step 1 once Bonsai is active, as `IsPQCoinbaseScript`. The height is `getblockchaininfo.pqfeatures.bonsai.height`. A node without it: not waived. | `a_scheme_3_coinbase_is_waived_from_bonsais_activation`, `the_bonsai_activation_height_is_read` | C4a never waived; C4b waived without the height; C4c `useheight` read in place of `height` |
| C5 a draft replaced by id alone | `upsert_multisig_draft` refuses an id that is another account's draft | `multisig_rows_round_trip` | C5 the account is overwritten |
| C6 multisig scripts cut in `found_txs` | `sync.rs`, `collect` keeps them | `a_found_transaction_keeps_a_multisig_script` | C6 the script is cut |

35 faults, 35 caught. They were put in a scratch copy behind a switch, one active at a time. With none active the same tests pass. The copy is deleted.

**The 95 of D7.** The longest Base58Check form a caller takes is a Sprout payment address (`yewd/wallet/src/lockfrom.rs`): 2 bytes of version, 64 of address, 4 of checksum. 70 bytes that begin with `0x1636` or `0x1652` are always 95 characters. The test encodes the lowest and the highest one of each. A post-quantum address has 53 characters, a WIF 52.

## What ran

At the final head.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check`, core and yewd | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, core and yewd | clean |
| `cargo test --workspace --locked --no-fail-fast` (yew-core, cli, attestor) | 400 passed, 0 failed, 20 ignored; yew-core alone 396 passed |
| `cd yewd && cargo test --workspace --locked --no-fail-fast` | 377 passed in all, see below |
| `cargo build --release --target wasm32-unknown-unknown` in `web/core-wasm` (clang 18) | built; two dead code warnings in `core/src/build/claim.rs`, which the branch does not change |
| `scripts/check-node-vectors.sh` | ok |

The yewd run itself gave 369 passed and 1 failed, and one test binary was stopped. Both are of this machine:

- `a_pre_d9_book_opens_rewritten_also_read_only` fails as root, as reviews C and D say. The same binary as an unprivileged user: 9 passed.
- `yewd-signer --test roles` hung in `a_signal_at_the_passphrase_prompt_restores_the_echo`: the background shell had SIGINT ignored. It was stopped and run again with the default signals: 7 passed.

## Deviations

- D1: a file with an outpoint in both tables keeps the multisig row. The script of an outpoint never changes, so the other row is the wrong one.
- D2: the check is also on `Shield`, `PqSweep`, `IntentRelease` (C1), and on `Release` and `Sweep`, which had the same gap. No finding names the last two.
- D2: faults C-F3c and C-F3d are now the code, as the task asks. The Bonsai and multisig branches must open the gate for each path that pays their form.
- D7: the BIP32 test helper `xprv` read 111 characters with `base58check_decode`. It now uses `bs58` and compares the checksum itself. No wallet call reads an `xprv`.
- D6: only the test reads the fixture. The core still has no parser of `pqfeatures`; the comment says that it must decide on duplicates.
- C4: `coinbase_waived` moved to `ChainFacts`, so that a unit test can reach it. The mock node got the field `bonsai_height`.
- C5: a draft of the same account is still replaced. A merge that never loses signatures needs the container parser, which this build does not have.

## Limits

- The YED paths (`YedTransfer`, `Mint`, `Redeem`, `Claim`) do not look at scheme 3 or multisig outputs. No review names them. They need the node's dry run.
- An older build that writes to the file while this build has it open can put an outpoint in both tables again. Reading takes the multisig row, and the next open or `replace_utxos` removes the other.
- A server list that names one outpoint as a multisig coin and as another fails the sync, as a repeated outpoint of one table always did.
- Conflicts were looked up with `git merge-tree`: each of `b7/core-bonsai`, `b7/core-multisig` and `b7/core-shared` conflicts in two files, as many as with the old head. Their tests were not run on this head.

## Not verified

- The ignored tests: they need live nodes, a live server or are measurements.
- The app shells, and the web shell apart from its wasm module.
- No ycash6 node was run. `IsPQCoinbaseScript`, `IsCoinbaseShieldingWaived` and `PQFeaturesToJSON` were read in the source of `upgrade/pqready`.
