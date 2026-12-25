CHANGES NEEDED

Review of `b7/core-multisig` at `f3320b15ec97ba8a480b8f0d15f886cd9f3cf716` against `b7/core-forms` at `2f287fe` (package CL-13).

## Summary

No way was found to get a signature for anything but the payment shown, and no input made the readers panic. The one blocker is bar 3: the vector files are identical to ycash6's, but not every row is replayed (finding 1). Everything else is "should" or "nit".

- **Bar 1 (only the shown payment is signed): met.** A `MultisigDraft` exists only through `MultisigDraft::parse`; the view and the signed digests are computed from the same parsed fields, and `digests()` equals `Transaction::sighash` for every readable vector container. `sign_with` needs a `CheckedAmounts` bound to the hash of all bytes before the signers, and only the parent transactions (checked by txid) can give one. `finalize` verifies its result with separate code.
- **Bar 2 (order and limits of table 4.4): met.** Text length, canonical base64, size, magic, version, 45 bytes, checksum, network, branch id, transaction, policy, amounts, signers, in that order. Sizes are checked before decoding, hashing or copying. All 103 container rows, 4 large recipes and 12,000 mutations pass.
- **Bar 3 (vectors): files identical, replay incomplete.** See finding 1.
- **Bar 4 (key material): met.** The delta logs nothing. Errors carry addresses and outpoints only. `PqKey` prints its id in `Debug` and wipes on drop; co-signer keys are derived per use and only their hashes are stored.
- **Bar 5 (refusals, each with a test): met.** Each was confirmed by a planted fault: signer outside the set (07), signer twice (06), file for another payment (12, 15), changed amount (10, 11, 13), changed recipient (`a_changed_container_is_worthless`), wrong network (02, 40), wrong branch (03, 16).

Results on the clean head:

| Check | Result |
|---|---|
| `cargo test -p yew-core --locked --no-fail-fast` | pass, exit 0 (lib 330, `multisig` 11, `vectors` 12, the rest green) |
| `cargo clippy -p yew-core --all-targets --locked -- -D warnings` | pass |
| `cargo fmt --all -- --check` | pass |
| `cargo check -p yew-core --lib --locked --target wasm32-unknown-unknown` | pass, 2 dead-code warnings in `core/src/build/claim.rs`, outside the delta |
| `scripts/check-deps.sh`, `check-keys-only.sh`, `check-licenses.sh` | all pass |

A first test run without the Sapling parameters failed 22 tests outside the delta; with `scripts/fetch-zcash-params.sh` run first, all pass.

## Findings

1. **blocker (bar 3)** `core/src/build/multisig_send.rs:1875-1877`, `core/tests/vectors/pq_multisig_static.json`. Not every row is replayed. No wrong behaviour was found behind these rows; this blocks only because the bar asks for every row.
   - `pq_multisig_spends.json`: 76 of 104 rows are replayed. The other 28 are skipped by a silent `continue`.
     - 24 have a `scriptPubKey` that is not the plain 35-byte output. A wallet has no interpreter for them, but it can at least assert that it does not take them for a shared-address output, and name them.
     - 4 have the plain output with a flag off: "Falcon off", "post-quantum rules off", "post-quantum rules off, Falcon on", "empty stack and Falcon off".
   - `pq_multisig_static.json`: the `sigops` rows (14) and `dust` rows (3) are read by no test in `core/` or `yewd/`. The dust limit is pinned only by the literal 2,541 at `multisig_send.rs:2070` and `:2145` (rate 100); the rows for rates 1,000 and 5,000 are unused.
   - The file bytes match: sha256 `e6e8ed1b…2594` (spends) and `d027bf3c…11d7` (static) are equal to ycash6 `src/test/data/` at `0f32cd2` and to the workspace master.

2. **should** `core/src/sync.rs:462-495`, `core/src/wallet.rs:566`. Coins paid to the `sqf…` address of a co-signer key are neither found nor spendable. Specification 4.1 says the wallet shows them as a plain post-quantum balance marked "co-signer key", spends them, and after a restore watches keys `0 … next + 19`. Sync asks only for the account addresses, and `cosigner_keys_are_apart` asserts these keys are in no owner or holder set. Failing input: pay 1 YEC to the address printed by `multisig-key`; the wallet never shows it. Found by reading, not run. If another package owns this, CL-13 should say so; `clients.md` names none.

3. **nit** `core/src/build/multisig_send.rs:596-602`. `check_amounts` stops at the first parent the server does not give. Input: a draft spending `A:0` (server has no `A`) and `B:0` with a wrong amount gives `pqmultisig-amounts-unknown`; the order of 4.3 gives `pqmultisig-amount-mismatch`. Both refuse. `check_amounts_with` has the right order.

4. **nit** `core/src/build/multisig_send.rs:1400`. `sign` searches only the keys already handed out. A wallet restored from its phrase that signs before importing the account file gets `pqmultisig-no-key`, although its seed holds the key. Import first is the documented order, but the error does not say so.

5. **nit** `core/src/sync.rs:666-669`. No test fails when the script check on a listed coin is removed (fault 36). `accounts`, `build_spend` and the gate filter by script again, so no effect was found.

6. **nit** `core/src/build/multisig_send.rs:343`. Specification 3.9 asks each wallet for its own test that the limit of 16 records comes before any key is hashed. There is none (fault 19). The verdict is the same without the check; only the work differs, by at most 17 hashes.

7. **nit** `core/cli/src/main.rs:1408-1425`. `multisig-sign` prints the payment and signs in the same step, with no question in between. `core/cli/src/main.rs:1341`: `multisig-import` reads the whole file before `from_record` applies its 8,192-byte bound.

8. **nit** `core/src/build/multisig_send.rs:562-580`. `check_amounts_with` is public and has no input bound (the async form has): each known parent scans every input. A caller that feeds it many parents of a 2 MiB container does quadratic work.

## Fault table

Forty faults, planted one at a time in a scratch copy, none committed. Each run: `cargo test -p yew-core --lib -- multisig gate:: sync:: keys:: wallet::`, then `--test multisig --test vectors`. 38 caught, 1 equivalent, 1 not caught. Unless a file is named, the test is in `core/src/build/multisig_send.rs`.

| # | Fault | Result: test and assertion |
|---|---|---|
| 01 | checksum not checked | `containers`: "wrong checksum" read; `mutated_containers`: "a wrong checksum was read" |
| 02 | network byte not checked | `containers`: "network 3" read; `a_changed_container_is_worthless` |
| 03 | any non-zero branch id read | `containers`: "branch ID of Sapling" read |
| 04 | sequence not checked | `containers`: "sequence 4294967294" read; `a_changed_container_is_worthless` |
| 05 | lock time not checked | `containers`: "lock time 1" read; `a_changed_container_is_worthless` |
| 06 | same signer index twice allowed | `containers`: "signer twice" read; `a_changed_container_is_worthless` |
| 07 | signer key not compared with its slot | `containers`: "signer key of another place" read; `a_changed_container_is_worthless` |
| 08 | amounts may be below outputs | `containers`: "outputs above the amounts" read; `mutated_containers`: fee range |
| 09 | digest of every input uses the first amount | `digests_match_the_transaction`: "two inputs" input 1; `containers`: signers invalid |
| 10 | parent output script not compared | `amounts_are_checked`: want `amount-mismatch`; `a_cosigner_checks_the_coins` (tests/multisig.rs:556) |
| 11 | parent txid not compared | `amounts_are_checked`: want `amounts-unknown`; `a_cosigner_checks_the_coins` (:571) |
| 12 | proof of another payment accepted | `sign_refuses`: want `amounts-unknown`, signed |
| 13 | unfetched parent skipped | `a_cosigner_checks_the_coins` (:556): signed |
| 14 | combine keeps invalid records | `combines`: "one key, a valid and a changed signature"; `containers`; `drafts_are_merged` |
| 15 | combine compares the transaction only | `combines`: "an amount differs" gave `signature-invalid`, want `container-mismatch` |
| 16 | finalize ignores branch and expiry | `sign_refuses`: want `branch-changed` |
| 17 | base64 with unused bits read | `base64_is_canonical`: "Zh=="; `containers`: "base64 with unused bits set" |
| 18 | text bound doubled | `large_containers`: want "it is too large"; `a_changed_container_is_worthless` (:648) |
| 19 | no check of 16 records | **equivalent** in verdict (indexes must ascend below n); work differs, no test counts it (finding 6) |
| 20 | gate does not compare the policy hash | `the_gate_checks_a_finished_spend`: "not refused" |
| 21 | gate lets any output through | `the_gate_checks_a_finished_spend`: "not refused" |
| 22 | policy allows equal neighbouring hashes | `multisig::tests::policies`: "one hash twice"; `node_spends`: "duplicate hashes" |
| 23 | dust priced as a 2-of-3 input | `a_spend_without_change`: 2540 vs 0; `a_spend_is_refused`: "0.00002541" |
| 24 | input limit 200 | `too_many_coins`: k = 1, 200 vs 100 |
| 25 | view counts invalid records as valid | `containers`: "signature of signer 2 changed"; `mutated_containers`; `signs` |
| 26 | a valid own record is signed again | `signs`: "signed already" 1 vs 0; `two_of_three_between_three_wallets` (:511) |
| 27 | expiry not kept below an upgrade | `expiry_before_an_upgrade`: 1253 vs 199 |
| 28 | non-minimal length read | `containers`: "transaction length not minimal" read |
| 29 | no input limit before fetching | `a_cosigner_checks_the_coins` (:598): fetched, want `too-many-inputs` |
| 30 | record address not compared | `multisig::tests::records`: "the address of another k" read |
| 31 | finalize takes invalid records | `containers`: `signature-invalid`, want `incomplete`; `a_changed_container_is_worthless` (:677) |
| 32 | finalize does not verify its result | `a_finished_spend_is_verified`: want `signature-invalid` |
| 33 | import without an own key allowed | `keys_and_accounts`: imported, want `no-key` |
| 34 | expiry off by one | `sign_refuses`: want `expired` |
| 35 | minimum container 43 | `containers`: constant 45 vs 43 |
| 36 | sync does not check a listed coin's script | **not caught** (finding 5) |
| 37 | combine keeps the larger record | `combines`: "one key, two valid signatures: the smaller is kept" |
| 38 | any non-zero hash type valid | `containers`: "signer 1 with hash type 2" valid |
| 39 | no-input check removed | `containers`: "no input" gave `malformed`, want `shape` |
| 40 | wallet `sign` does not compare networks | `a_changed_container_is_worthless` (:639): signed |

## Not verified

- Nothing against a running node or lightwalletd: no devnet, no 2-of-3 with a ycashd wallet (CL-24), and no node-side broadcast of a finished spend.
- The stand-in server of `core/tests/multisig.rs` was taken as given.
- Sync was read less closely than the container and signing code: one fault planted, and no review of the history re-read, the lock release or the refused-server paths beyond what the tests show.
- The app and browser shells, `yewd`, and the screens of 4.5. Only the core view and the CLI printout were checked.
- `docs/plans/beta7/sections/falcon-multisig.md` sections 3 and 4 were not compared line by line with the specification; the specification was used.
- The vector files were compared with ycash6 by hash at `0f32cd2`. `core/tests/vectors/PIN` names `0a72f53`; that commit was not checked out separately.
- Constant-time behaviour and the Falcon C code, which are outside the delta.
- The 22 Sapling tests were run only after fetching the proving parameters with the repository's script.
