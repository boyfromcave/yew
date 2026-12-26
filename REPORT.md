RESULT: 4f7501639f758fb8e80dd7973236554d10ac30b6

# Rebase of b7/core-multisig onto upgrade/pqready

- Old head 4bba8d8cb9ea9f04ee4bc7078c47ae5fed71dc02, old base b484876786952de81018b1a4ef9c7b13e0a1f06b.
- New base origin/upgrade/pqready fff1a5803baff5e8c4d2080217864870bf694a17 (PR 91, core forms).
- Command: git rebase --onto origin/upgrade/pqready b484876786952de81018b1a4ef9c7b13e0a1f06b b7/core-multisig.
- 19 commits went in and 17 came out. Two became empty against PR 91 and were dropped (see below).
- Pushed once with --force-with-lease=b7/core-multisig:4bba8d8cb9ea9f04ee4bc7078c47ae5fed71dc02.

## Conflicts, commit by commit and file by file

### c3d89b4 core: node vectors and getblockchaininfo fixture (dropped, empty)
- core/tests/fixtures/beta7_blockchaininfo.json (add/add): kept the upgrade/pqready copy. It differs from the branch's copy only in what PR 91 changed: the _comment, no pqfeatures.bonsai entry for mainnet/testnet, and the "bonsaibuilt" marks on the regtest answers.
- core/tests/vectors/*.json, store_before_beta7.sql and PIN merged without conflict. They are byte-equal to upgrade/pqready.
- With that, the commit had no changes left, so it was dropped.

### 2f287fe core: Bonsai and multisig address forms, coin class, tables and stubs (dropped, empty)
- core/src/build/multisig_send.rs, core/src/multisig.rs (add/add), core/src/keys.rs, core/src/pq.rs, core/src/store.rs, core/tests/vectors.rs: each resolved to upgrade/pqready. PR 91 holds the same forms, stubs, tables and vector tests, extended by its review: MAX_BASE58CHECK, pq_coin_of split from pqpkh_of, MAX_CONTAINER, for_test, store changes, more vector checks.
- bonsai.rs, coins.rs, lib.rs, params.rs, pq_shared.rs, script.rs and wallet.rs were already identical.
- With that, the commit had no changes left, so it was dropped.

### c764ab9 -> 9c71078 core: Falcon multisig accounts, containers, signing and sending
- core/src/multisig.rs: took the branch's implementation. It replaces PR 91's stubs, its stub test and the test-only MultisigPolicy::for_test, which only that stub test used. Kept PR 91's pub const MAX_CONTAINER (2_097_152) where upgrade/pqready has it, because vectors.rs checks it against maxcontainer.
- core/src/build/multisig_send.rs: took the branch's implementation and tests in place of PR 91's stub test. The branch defined the same MAX_CONTAINER = 2_097_152 a second time. That copy is now `pub use crate::multisig::MAX_CONTAINER;`, which leaves one definition, equal to upgrade/pqready, and keeps the multisig_send::MAX_CONTAINER path.
- core/src/build/multisig_send.rs (no textual conflict, found by the tests): PR 91 gave the name pqpkh_of a new meaning, the node's Solver, which has no scheme 3. The old meaning, IsPQCoin with scheme 3, moved to pq_coin_of. The branch's is_payable and output_address were written against the old meaning. Both now call pq::pq_coin_of, so a container with a Bonsai output reads and shows as it did on the branch. Without this, the tests containers, digests_match_the_transaction, mutated_containers and output_addresses failed. Listed::of in sync.rs keeps pqpkh_of, as upgrade/pqready's unread_coins does.
- core/src/gate.rs (auto-merged; failed to compile): PR 91's test helper every_path has an exhaustive match. It now lists the branch's Path::PqMultisigSpend (19 paths, was 18). PR 91's no_path_spends_a_multisig_coin now skips that one path and asserts that it allows a PqMultisig coin. Its doc reads "No path but the shared address send ...".
- core/src/sync.rs (auto-merged; failed to compile): PR 91's test unread_coins_leaves_a_multisig_coin_out passed a bool. The branch's unread_coins takes a Listed, so the test now passes Listed::Ecc / Listed::Pq.
- core/src/sync.rs (auto-merged; found by the tests): PR 91 added UtxoClass::PqMultisig to the classes that unread_coins leaves out, since its build has no list of multisig coins. The branch adds that list (Listed::Multisig), so the exclusion is removed. The branch's core/tests/multisig.rs coins_and_locks_over_time failed with it: an index behind the tip hid a multisig coin. PR 91's test keeps its Ecc/Pq assertions and also asserts that Listed::Multisig keeps the multisig coin. Its doc comment now says so.

### Remaining 16 commits
- 542aa6b through 4bba8d8 applied without conflict and are unchanged in content: 7c18ea3, 361bc7f, e78a0bd, 12fae53, 3fc0c9d, 0ea9582, ef9faa0, b935fb9, f578c75, 2d52568, c0c3318, 420a474, aea0a73, 43295e7, 169d7db, 4f75016.

The two fixes found by the tests (pq_coin_of; the PqMultisig exclusion) were folded into 9c71078, the commit that brought in the lines.

## Checks on 4f7501639f758fb8e80dd7973236554d10ac30b6
- cargo fmt --all --check: pass.
- cargo clippy --workspace --all-targets -- -D warnings: pass.
- cargo test --workspace (run with --no-fail-fast, YEW_SAPLING_PARAMS=$HOME/.zcash-params): pass. 459 passed, 0 failed, 20 ignored, over 16 test binaries and doc-tests:
  - yew_attestor 4
  - yew_cli 1
  - cli tests/multisig 2
  - yew_core lib 349
  - devnet 0 (12 ignored)
  - hybrid_vectors 1
  - hybrid_vectors_core_signer 2
  - index_height 50 (1 ignored)
  - core tests/multisig 23
  - no_yellowback 0 (2 ignored)
  - node_sighash_vectors 2
  - real_run 0 (2 ignored)
  - sqlite_upgrade 1 (2 ignored)
  - testnet_profiles 11
  - vectors 13 (1 ignored)
  - doc-tests 0
- Environment setup: protoc was installed (protobuf-compiler) and the Sapling parameters were fetched with scripts/fetch-zcash-params.sh (sums checked), as CI does. An earlier run without the parameters failed 19 Sapling-proving tests on the missing parameters only.

## Not run
- The 20 ignored tests: devnet, real-node, no_yellowback, the slow sqlite/vector/index cases.
- Tests behind non-default features, CI jobs other than these three commands (web, mobile, iOS/macOS builds, gitleaks, Semgrep, dependency checks), scripts/check-node-vectors.sh, and cargo test with --locked.
- The intermediate commits were not built or tested one by one. Only the final head was checked; cargo check ran on 9c71078 during the rebase.
