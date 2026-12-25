CHANGES NEEDED

Reviewer D, adversarial inputs and planted faults. Branch `b7/core-forms`, head `99862339ea4ff5dd66f97f6d9b9bf1889f6bb7ce`, base `b484876`.

No blocker. Five should findings: one store defect, one gate gap, three rules that no test defends. No input tried makes this head spend, sign for or show an address for a scheme 3 or multisig coin. Finding 1 can put a multisig coin in the YEC balance, but nothing in this branch writes such a coin from a sync.

## Findings

1. **should**, `core/src/store.rs:1140` (`put_utxos`), `:1156` (`put_utxo`), `:645` (`COINS`). One outpoint can be in both coin tables, and the spendable class wins.
   - Input: `replace_utxos(&[multisig(op), yec(op)])`, the same outpoint twice. It returns `Ok`. `utxos()` has 2 rows, `utxo_class(op)` is `Yec`, `yec_balances` counts it (1000 zat in the probe).
   - The gate takes its input class from `utxo_class`, so it sees `YEC`.
   - Before this branch the primary key refused a repeated outpoint. Two rows of class `YEC` are still refused at this head. The table split lost the rule across the tables.
   - Second way in, run with a build of the base: the new build stores the coin as multisig. The old build opens the file and does not see it. Its `replace_utxos` writes the outpoint as `FOREIGN` and leaves `multisig_utxos` alone. The new build then lists the coin twice, class `FOREIGN`, until its next `replace_utxos`.
   - Not reachable from a sync today: nothing calls `classify_pq_multisig` outside tests. Fix it before something does.
   - Fix: refuse an outpoint that is in the other table, and make `COINS` skip a `utxos` row whose outpoint is in `multisig_utxos`. Test both.

2. **should**, `core/src/gate.rs:521` (`YecToPq`), `:629` (`PqSpend`), `:714` (`check_sapling_to_pq`). The gate lets three paths pay forms this build must not pay.
   - Input: `check(YecToPq(scheme 3 id), ..)` with one output `20 <hash> 53 c2`: accepted. The base refused it, because it compared with `pqpkh_of`.
   - Input: `check(PqSpend, ..)` with an output `20 <hash> 53 c2` or `20 <hash> 52 c3`: accepted. `Path::Yec` refuses both.
   - `SaplingToPq(scheme 3 id)` has the same comparison. By reading, not run.
   - The address parsers are the only barrier. They hold (faults 28 to 30). The gate is meant to be the second one, and a coin paid before the first-use height cannot be spent (`keys.rs`, `parse_yec_destination`).
   - No test says which way is wanted. Faults 12, 14, 15 and 16 put `pqpkh_of` back at the four sites and every test passes.
   - Fix: refuse scheme 3 and multisig outputs on these paths until the build pays them, with a test. If accepting is wanted, say so and test it.

3. **should**, `core/src/pq.rs:294`. No test defends the first byte of the post-quantum key script.
   - Fault 4 removes `spk[0] == 0x20`. All core tests and the yewd-proto and yewd-wallet unit tests pass.
   - Input: `21 <32 bytes> 51 c2`, 35 bytes. It pushes 33 bytes, so it is not `TX_PQPKH`. With the fault it is read as a key of scheme 1.
   - `pq_multisig_hash` has this test (`script.rs`, byte 0 = `0x21`). `pqpkh_shape_is_exact` needs the same for both matchers. The gap is older than the branch, but the branch rewrote the matcher and now two functions depend on it.

4. **should**, `core/src/build/any_to_any.rs:193`, `:204`, `core/src/tx.rs:63`. Sizes and dust of the new classes are only partly tested.
   - Fault 36, dust of a multisig output 0 in place of 57: no test fails. The scheme 3 value (57) is tested.
   - Faults 48 and 49, scriptSig size of a scheme 3 coin 0 in place of 108: no test fails. The comment at `tx.rs:61` states the rule.
   - The present values are right. Three assertions are enough.

5. **should**, `core/src/store.rs:1890`. No test says that the label limit is in bytes.
   - Fault 25 counts characters: all tests pass, because the test label is ASCII.
   - Input: 256 times `é`, 512 bytes. The head refuses it, which is right. 128 times `é` is accepted.
   - Fix: one multi-byte label in `multisig_rows_are_bounded`.

6. **nit**, `core/tests/vectors.rs`, `beta7_blockchaininfo_fixture`. The core has no parser of `pqfeatures`, only this test reads the fixture. An unknown key, a missing field and a wrong type fail the test, by reading. A duplicate key does not: `serde_json` keeps the last one. The fixture has no duplicate key (checked apart). The real parser must decide on duplicates.

7. **nit**, `core/src/keys.rs:376`, older than the branch. `base58check_decode` has no length limit, and its time grows with the square of the length. 100,000 characters take 2.1 s in a test build, 10,000 take 25 ms. `validate_address` decodes one string several times. A limit of about 100 characters is enough.

## Planted faults

The faults were put in a scratch clone behind a switch, one active at a time. The reviewed tree was not changed. "None" means: also none in the full core suite, run with all the uncaught faults active together (unit and integration tests, 391 passed).

| # | Fault | Caught by |
|---|---|---|
| 1 | `is_plain_scheme` takes scheme 4 | `pqpkh_shape_is_exact`, `registry_matches_the_node` |
| 2 | `pqpkh_of` takes scheme 3 | `pqpkh_shape_is_exact`, `money_and_fees`, `bonsai_address_vectors`; yewd: `a_scheme_3_script_has_no_address` (proto, wallet), `a_scheme_3_output_is_nonstandard` |
| 3 | `pq_coin_of` drops scheme 3 | `pqpkh_shape_is_exact`, `plain_paths_refuse_every_post_quantum_output`, 2 vector tests |
| 4 | `pq_coin_of` ignores byte 0 | **none** (finding 3) |
| 5 | `pq_coin_of` takes `c3` for `c2` | `pq_multisig_shape_is_exact`, `multisig_coin_is_never_spendable`, `multisig_address_and_cosigner_vectors` |
| 6 | `pq_coin_of` takes trailing bytes | `pqpkh_shape_is_exact` |
| 7 | `pq_multisig_hash` takes trailing bytes | `pq_multisig_shape_is_exact` |
| 8 | `pq_multisig_hash` takes `c2` for `c3` | `pq_multisig_shape_is_exact`, `multisig_coin_is_never_spendable`, `shared_and_combined_vectors_are_read` |
| 50 | `pq_multisig_hash` takes any `OP_n` | `pq_multisig_shape_is_exact` |
| 9 | gate `is_pq_output` without multisig | `plain_paths_refuse_every_post_quantum_output` |
| 10 | gate `is_pq_output` without scheme 3 | `plain_paths_refuse_every_post_quantum_output` |
| 51 | `Path::Yec` without the output check | `plain_paths_refuse_every_post_quantum_output` and 3 more |
| 52 | `Path::Shielded` without the output check | `plain_paths_refuse_every_post_quantum_output` |
| 11 | `PqSpend` may spend `PQ_MULTISIG` | `no_path_spends_a_multisig_coin`, `property_no_path_spends_a_forbidden_class`, `pq_spend_path_and_held_yed_guard` |
| 13 | `Claim` may spend `PQ_MULTISIG` | `no_path_spends_a_multisig_coin` |
| 12 | `YecToPq` compares with `pqpkh_of` | **none** (finding 2) |
| 14 | `SaplingToPq` compares with `pqpkh_of` | **none** (finding 2) |
| 15 | `PqToSapling` change compares with `pqpkh_of` | **none** (finding 2) |
| 16 | `CarrierFromPq` change compares with `pqpkh_of` | **none** (finding 2) |
| 17 | multisig coin written to `utxos` | `a_multisig_coin_stays_out_of_the_utxos_table` |
| 18 | `utxo_class` reads `utxos` only | the same |
| 19 | `remove_utxo` leaves `multisig_utxos` | the same |
| 20 | `put_utxos` leaves `multisig_utxos` | the same |
| 21 | `forget_tx` leaves `multisig_utxos` | the same |
| 22 | `upsert_utxo` without the removal | the same |
| 23 | store limits one too high | `multisig_rows_are_bounded` |
| 24 | store limits one too low | `multisig_rows_are_bounded` |
| 25 | label counted in characters | **none** (finding 5) |
| 26 | draft without account not refused | `multisig_rows_are_bounded` |
| 27 | account deleted, drafts kept | `multisig_rows_round_trip` |
| 40 | co-signer key accepted as an address | `cosigner_keys_are_apart` |
| 41 | signature limit one too high | `signature_counter_fails_closed` |
| 42 | signature counted inside a transaction | `signature_counter_fails_closed` |
| 28 | `parse_pq_yec_address` takes Bonsai | `bonsai_and_multisig_addresses_are_refused_where_one_is_paid`, `bonsai_address_vectors` |
| 29 | `parse_yec_destination` takes Bonsai | the same two |
| 30 | `parse_yec_destination` takes multisig | the first, `multisig_address_and_cosigner_vectors` |
| 31 | third version byte not compared | the first, `pq_address_shared_vectors`, 2 vector tests |
| 32 | multisig version not compared | the first, `yec_destinations`, `pays_a_post_quantum_yec_address`, 2 vector tests |
| 33 | `parse_address` without the multisig error | the first, `multisig_address_and_cosigner_vectors` |
| 45 | payload longer than 35 bytes accepted | `pq_address_shared_vectors`, `bonsai_address_vectors` |
| 34 | YED encoder uses the YEC versions | `pq_yellowback_addresses` and 5 more |
| 43 | wrong testnet multisig version | `multisig_address_and_cosigner_vectors` |
| 35 | scheme 3 dust as a post-quantum input | `money_and_fees` |
| 36 | multisig dust 0 | **none** (finding 4) |
| 47 | `pq_sig_pushes_size` takes scheme 3 | `registry_matches_the_node` |
| 48 | `script_sig_size` 0 for scheme 3 | **none** (finding 4) |
| 49 | `script_sig_size_bound` 0 for scheme 3 | **none** (finding 4) |
| 37 | `unread_coins` keeps a multisig coin | `unread_coins_leaves_a_multisig_coin_out` |
| 38 | multisig counts as YEC | `multisig_coin_is_never_spendable` |
| 39 | every policy is the wallet's own | `multisig_coin_is_never_spendable` |
| 44 | multisig reward becomes `PQ_COINBASE` | `multisig_coin_is_never_spendable` |

51 faults, 42 caught, 9 not caught.

## What ran

- `cargo fmt --all -- --check`: clean, also in `yewd`.
- `cargo clippy -p yew-core --all-targets --locked -- -D warnings`: clean.
- `cargo test -p yew-core --locked`: 391 passed, 0 failed, 20 ignored (312 unit tests, 79 integration tests). A first run without the Sapling parameters failed 19 prover tests. `scripts/fetch-zcash-params.sh` fetched them and the whole suite was run again.
- `cd yewd && cargo test --locked --no-fail-fast`: 374 passed, 1 failed. The failure is `a_pre_d9_book_opens_rewritten_also_read_only` (`yewd/wallet/tests/sync.rs:522`). It needs a directory of mode 0555 to refuse writes, and this machine runs as root. The same binary as an unprivileged user: passed. Not a fault of the branch.
- `scripts/check-node-vectors.sh`: ok. The 5 new files are also equal to ycash6 `upgrade/pqready` at `0f32cd26`.
- The matchers were compared with ycash6 source: `MatchPayToPQKeyHash`, `PQSchemeOfScript` and `IsPQCoin` agree with `pqpkh_of` and `pq_coin_of`.

Probes, not committed:

- 68,764 scripts: every pair of bytes 33 and 34, every shorter prefix, every extra byte in front and behind, every byte 0, `PUSHDATA1` and `PUSHDATA2`, 31 and 33 byte hashes, scheme as data. The three matchers are exact.
- 6,765 address checks: every character replaced, lower and upper case, cut, extended, non-ASCII, on three networks. All refused. Correct addresses decode on their own network only, and no paying parser takes them.
- Both classifiers with a hostile "is mine" that always says yes: `FOREIGN` for scheme 3 and multisig at 0, 1, 10,000 and `i64::MAX` zat.
- Store: 514 and 256 bytes accepted, container 2,097,152 accepted and 2,097,153 refused, a policy that is not hex kept as bytes, a draft without account refused, 100,000 drafts, 100,000 coins in both tables (0.23 s to write and read).
- Dust for 10 script forms. `checked_total` refuses a sum over the money limit, negative values and overflow.
- Old and new build on one file: the old build opens it, does not see the multisig coin and cannot select it. Then finding 1.
- Outside data in the changed files: every index and slice comes after a length check or uses `get`. The one `expect` (`YecDestination::script`) is reached only with a scheme from the version table.

## Not verified

- The 20 ignored core tests (devnet, live server, real run).
- Fault 40 was run against its own test only. yewd ran faults 2, 4 and 48 against its proto and wallet unit tests only.
- The largest amounts through the whole send builders.
- A real chain reorganisation. The store calls were tested, not a sync against a node.
- The web and app shells were not built.
- Bonsai, multisig and shared signatures themselves: every function answers "not in this build".
