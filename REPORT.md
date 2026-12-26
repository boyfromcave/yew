APPROVE 4f7501639f758fb8e80dd7973236554d10ac30b6

# Rebase review F: `b7/core-multisig` onto `upgrade/pqready` (PR 91)

Old range: `b484876..4bba8d8` (19 commits, approved in review E, `b7r/core-multisig-E`).
New range: `fff1a58..4f75016` (17 commits). `fff1a58` is PR 91, the tip of `upgrade/pqready`.
Paths are under `core/`. Lines are at the new head.

## Summary

- No blocker. No reachable wrong behaviour. No new defect from the resolution.
- The approved behaviour is kept, and so is every rule PR 91 added.
- No switch flipped. `Network::pq_first_use_height` is still `[None, None, None]` on every network (`src/params.rs:689`). Between `fff1a58` and the head no `params.rs`, `Cargo.*` or `.github` file changes.
- fmt, clippy and the whole test suite pass.

## How the rebase was read

- `git range-diff b484876..4bba8d8 fff1a58..4f75016`: old 1 and 2 (node vectors; Bonsai and multisig forms, stubs) are dropped, since PR 91 carries them. Old 3 became `9334501` and is the only commit that changed (`!`). Old 4 to 19 are new 2 to 17, all `=`.
- For each file I compared what PR 91 changed beyond old commit 2 (`git diff 2f287fe fff1a58`) with what the rebase changed in the final tree (`git diff 4bba8d8 4f75016`). The two agree, line for line, on 16 of 21 files. That includes `src/store.rs`: the same lines with other context. The 5 files that differ are where conflicts were resolved. I read each of them in full.

## The resolved hunks

| File | Resolution | Verdict |
|---|---|---|
| `src/sync.rs:1252` `unread_coins` | PR 91 drops every `PqMultisig` coin from the kept list, with `pq: bool`. The head keeps `Listed` (`:1232`). A multisig script is only ever `Listed::Multisig`, so it is left out of the ECC and post-quantum lists, as PR 91 requires. For the shared addresses' own question it is kept, as approved. | right |
| `src/sync.rs:1329` `collect` | PR 91's rule is taken: a found transaction keeps a multisig output script. `own_payee`, `yec_delta` and `mark_own_use` read P2PKH and `TX_PQPKH` only, so no history amount changes. | right |
| `src/sync.rs:2978`, `:3043` | PR 91's two tests are kept. The second is adapted to `Listed`, and it now also asserts that the multisig question keeps the multisig coin. | right |
| `src/gate.rs:1407` `no_path_spends_a_multisig_coin` | Now 19 paths with `PqMultisigSpend`. That path alone allows the class, and the test asserts it. Every other path still refuses it. | right |
| `src/gate.rs:762`, `:769`, and the `no_unpaid_form` paths | PR 91's rules are taken whole. `Yec` and `Shielded` refuse any post-quantum output, multisig included. `Release`, `Sweep`, `Shield`, `IntentRelease`, `PqSpend` and `PqSweep` refuse scheme 3 and multisig. The approved head refused a multisig address at the parser (`src/keys.rs:577`), so no plain send of the approved head paid one. Nothing is lost. | right |
| `src/gate.rs:730` `PqMultisigSpend` | Unchanged from the approved head. | right |
| `src/build/multisig_send.rs:357`, `:375` | `pqpkh_of` becomes `pq_coin_of`. PR 91 split the old `pqpkh_of`, which took schemes 1 to 3, into `pq_coin_of` (1 to 3) and `pqpkh_of` (1 and 2). The rename keeps the approved set. | right, see follow-up 1 |
| `src/build/multisig_send.rs:43`, `src/multisig.rs:24` | `MAX_CONTAINER` now lives in `multisig.rs`, as PR 91 has it, and is re-exported. The value is the same, 2,097,152. | right |
| `src/build/multisig_send.rs` tests, `src/multisig.rs` | PR 91's stub test (`MultisigDraft::new` gives `NOT_IN_BUILD`) and its `MultisigPolicy::for_test` are dropped. The stub is what this PR replaces. The test in `multisig.rs` keeps the literal policy. | right |

## Findings

None that block.

## Follow-ups (do not block)

1. `src/build/multisig_send.rs:357`, `src/gate.rs:730`. Reasoned from the code, not run. The shared address send still takes a scheme 3 (Bonsai) output in a container read from another party. `recipient` (`:1382`) refuses Bonsai only for a draft this wallet builds. The gate's `PqMultisigSpend` arm does not apply PR 91's `no_unpaid_form`, and it cannot do so whole, because that rule would also refuse the multisig change. This was already true at the approved head, where the old `pqpkh_of` took scheme 3, so the rebase adds nothing new. It cannot be reached while `pq_first_use_height(Multisig)` is `None`. Before multisig is switched on with Bonsai still off, refuse scheme 3 in `is_payable`, or in the gate arm, by height.
2. Review E's follow-ups 1 to 7 still apply. The code they point at is unchanged by the rebase (old commits 4 to 19 are `=`).

## Runs

On `4f75016`, clean tree. Rust 1.92.0, `protoc` 3.21.12 from apt, Sapling parameters from `scripts/fetch-zcash-params.sh` (3 sums OK).

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass, 0 warnings |
| `YEW_SAPLING_PARAMS=~/.zcash-params cargo test --workspace --locked --no-fail-fast` | pass: 459 passed, 0 failed, 20 ignored |

Counts: `yew-attestor` 4; `yew-cli` 1 and its `multisig` 2; library 349 (E: 339, plus PR 91's tests); `hybrid_vectors` 1; `hybrid_vectors_core_signer` 2; `index_height` 50 (1 ignored); `multisig` 23; `node_sighash_vectors` 2; `sqlite_upgrade` 1 (2 ignored); `testnet_profiles` 11; `vectors` 13 (1 ignored); `devnet` 12 ignored, `no_yellowback` 2 ignored, `real_run` 2 ignored.
These PR 91 tests pass on the head: `gate::tests::no_path_pays_a_form_this_build_must_not_pay`, `plain_paths_refuse_every_post_quantum_output`, `no_path_spends_a_multisig_coin`, `sync::tests::a_found_transaction_keeps_a_multisig_script`, `unread_coins_leaves_a_multisig_coin_out`, `keys::tests::bonsai_and_multisig_addresses_are_refused_where_one_is_paid`.

## Not run or not verified

- The 20 ignored tests: no real node, lightwalletd or devnet.
- The intermediate commits of the new range were not built one by one. Only the head was built and tested.
- No faults were planted this round. E's 12 faults were not run again.
- `scripts/check-*.sh`, wasm32, macOS and the `yewd` crates outside the workspace: not run.
- Follow-up 1 was reasoned from the code, not reproduced.
