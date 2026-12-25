# CL-12: one post-quantum signature for the coins of one address (yew core)

- Code commit: `e3000202156ec37dc0f47660c7d9789c29943267`, cut from `origin/b7/core-forms` at `2f287fe`, one commit, meant for `b7/core-shared`.
- Report branch: `b7r/core-shared-report`, this file on top of that commit.
- Rule authority: ycash6 `upgrade/pqready` at `0a72f53`, only read.

## 1. State: needs one decision

**`b7/core-shared` is not pushed.** The brief says to push it when everything passes, and one test fails:
`shared_and_combined_vectors_are_read` in `core/tests/vectors.rs`. Lines 1324-1328 assert that `pq_shared::compute`
answers `NotInBuild`, with the text "check the roles here once shared signatures are in the build". It must fail as soon as
step 1 is done. The file is not in this package's list, so it is unchanged.

The change it needs is to delete these five lines, and the sentence about the wait at 1297-1298:

```rust
            assert_eq!(
                pq_shared::compute(&tx, &spent),
                Err(pq::PqError::NotInBuild("shared post-quantum signatures")),
                "{name}: check the roles here once shared signatures are in the build"
            );
```

and the then unused `pq_shared` in the `use` at 1301. `core/tests/shared.rs` checks the roles of the same 331 cases.
With the change applied in a scratch copy, `core/tests/vectors.rs` gives 12 passed, 0 failed, 1 ignored.
The code commit can be read on the report branch, whose parent it is. With the change accepted, push it as `b7/core-shared`.

## 2. The rule, as read from the node

From `src/script/pqshared.{h,cpp}` and `src/script/interpreter.cpp:1700-1741, 1801-1815`:

- **Which scripts:** only a coin whose own script is exactly `0x20 <32 bytes> OP_1|OP_2|OP_3 OP_CHECKPQSIG` (35 bytes), whether
  or not its scheme is active. Never P2SH, multisig, a vault or P2PKH.
- **Which transactions:** v4, overwintered, version group Sapling or Yugen, not a coinbase, with every spent coin known.
- **Grouping key:** the whole scriptPubKey (scheme and key hash). The same key hash under two schemes is two groups.
- **Leader:** the lowest input of the script. The script's inputs are a group only if there are two or more, the lowest has a
  scriptSig and every other one has an empty scriptSig. In any other pattern none of them has a role.
- **Member:** an input with that role and an empty scriptSig is accepted without running a script. An empty scriptSig on such a
  coin without the role is refused (`SCRIPT_ERR_PQ_SHARED`). So every input of the transaction must be checked.
- **Signature:** an ordinary chunked scriptSig, but the byte after the signature is `0x11` and no other. The leader's scriptSig must be push only.
- **Message:** BLAKE2b-256, personalization `"YcashPQShare" || branch ID (LE)`, over: header, version group,
  hashPrevouts, **hashSpentCoins**, hashSequence, hashOutputs, hashJoinSplits, hashShieldedSpends, hashShieldedOutputs (zero for
  a part that is absent), lock time, expiry height, valueBalance, the hash of the Yugen transfer (Yugen version group only),
  `0x11` as u32, and the group's script with its compact size. hashSpentCoins is BLAKE2b-256, personalization
  `"YcashPQSpentCoin"`, over value and script of every spent coin in input order, those outside the group too.
- **First use:** relay and wallet policy, next height >= `nPQFeaturesUseHeight` (`IsPQFeatureUsable`, `src/main.cpp:897`).

## 3. What was done

| File | + | - |
|---|---|---|
| `core/src/build/any_to_any.rs` | 120 | 11 |
| `core/src/build/hybrid.rs` | 79 | 7 |
| `core/src/build/pq_send.rs` | 468 | 31 |
| `core/src/pq_shared.rs` | 181 | 42 |
| `core/src/tx.rs` | 96 | 22 |
| `core/tests/shared.rs` | 400 | 0 |

- `pq_shared.rs`: roles, message, signer (checks its own signature), verifier, group size.
- `tx.rs`: the parser keeps the hashes of the Sapling, JoinSplit and Yugen parts, so the message can be recomputed from final
  bytes. `check_script_sig_sizes` now refuses every empty scriptSig; `check_shared_script_sig_sizes` accepts a group member's.
- `any_to_any.rs`: a plan that shares: 41 bytes for each later input, 20 policy sigops per group. `TypeSplit` counts Bonsai and multisig.
- `hybrid.rs`: signs over the hashes of the prepared bundle. `pq_send.rs` then verifies over the hashes of the final bytes.
- `pq_send.rs`: shares in the plain send, the send to Sapling and the reward move, when the first-use height is reached and two
  or more coins are selected. `PqSendPreview.shared` says so. `shared_refused` recognises a refusal by the node (send or
  dry run); `rebuild_alone` gives a new preview with one signature per input, once, and only if it spends a coin of the refused send.
- `mint.rs`: no change was needed.

No network has a first-use height in the table of `b7/core-forms`, so **no released path shares yet**. The tests give the height directly.

## 4. Callers of `parse_pqpkh_script_sig`

| Caller | What was done |
|---|---|
| `pq_send.rs` `build`, signing loop | runs only for a send that does not share; a shared one goes through `pq_shared::verify` |
| `pq_send.rs` `finish_to_sapling` | the same |
| `pq_send.rs` `check_signed_locally` | the owner is taken from the spent coin; a member needs no key, every other input does |
| `pq_shared.rs` `verify_leader` | new; reads the leader only |
| `mint.rs:1565` | unchanged: one signature per input |
| `release.rs:421` (not owned) | unchanged: a single input |
| tests: `pq_send.rs`, `yed_transfer.rs:739`, `pq.rs`, `core/tests/{vectors.rs:1173, testnet_profiles.rs:318, node_sighash_vectors.rs:163, hybrid_cases/mod.rs:456}`, `yewd/wallet/tests/send_matrix.rs:184, 229, 2492` | unchanged: they read transactions with one signature per input |

`gate.rs` reads no scriptSig: it goes by the class and script of the spent coin. In the history code, `sync.rs:2158`
(`is_pq_script_sig`) asks for any post-quantum input, and a group's leader is one; `sync.rs:2150, 2231` read P2PKH only.

## 5. Lines in files this package does not own

Before a network gets a first-use height:

1. The rebuild has no caller yet. Where `pq_send::broadcast` fails and `shared_refused(&p, &e)` is true, call `rebuild_alone` and show
   the new preview: `core/src/api.rs:2764`, `web/core-wasm/src/lib.rs:1910`, `core/cli/src/main.rs:587` and `:619`.
   Until then a refused shared send only shows its error, and the next attempt shares again.
2. `yewd/wallet/src/send.rs:856` and `:958` take an empty scriptSig for an unsigned input. `signrawtransaction` on a
   transaction that already has a group would sign its members and break the group.

Balances: `yewd/wallet/src/rpc.rs:327-344, 803-842` and `yewd/wallet/src/bytype.rs:119-142` read `TypeSplit.pq` only, so they
still count Bonsai and multisig coins as ECC. They need `pq_total()`, `bonsai` and `multisig`.

## 6. Checks

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | clean |
| `cargo test --workspace --locked --no-fail-fast`, with the Sapling parameters | **402 passed, 1 failed (section 1), 20 ignored**; the core library alone 313 passed |
| `scripts/check-keys-only.sh` (key-only build) | ok, 45 passed, 109 crates |
| `cargo build --release --target wasm32-unknown-unknown --locked` in `web/core-wasm`, clang 18 | builds; two dead code warnings in `claim.rs`, a file this package does not touch |
| `scripts/check-node-vectors.sh`, `check-deps.sh`, `check-licenses.sh`, `check-testnet-profiles.sh` | ok |
| `cargo check --manifest-path yewd/Cargo.toml --all-targets --locked` | ok |
| `cargo test --manifest-path yewd/Cargo.toml --locked -p yewd-wallet` | 139 passed, 1 failed here for the root user only: `a_pre_d9_book_opens_rewritten_also_read_only` needs a read-only directory, which root can write to. The same binary passes it without that privilege |

The ignored tests are those marked so in the source; most of them need a live node or server.
CI's web job also runs wasm-pack twice, the bundle build and vitest. Those were not run, only the compile of the module.
`scripts/check-proto-pin.sh` skipped itself: there is no lightwalletd-dd checkout here. `scripts/audit.sh` was not run; no dependency changed.

Acceptance:

| Point | Test |
|---|---|
| Vectors byte for byte | `shared.rs`: `digest_vectors` (15 of 15), `case_vectors` (207 + 124), `verify_agrees_with_the_node` |
| One coin: bytes unchanged | `one_coin_is_signed_as_before`: an SLH-DSA send has the txid measured at `2f287fe`. Falcon signatures are random, so their bytes cannot be compared |
| Ten coins: first input + 9 x 41 + outputs | `ten_coins_share_one_signature`, both schemes |
| Local check refuses changes | `local_check_refuses_changes`: amount, output, sequence, outpoint, added input, empty input with no signature before it, and more |
| Preview fee = final fee | `ten_coins_share_one_signature`, `sapling_sends_and_reward_moves_share` |
| Nothing shares below the height | `shares_only_from_the_first_use_height` |
| YED, vault and mint never share | `yed_and_mint_sign_every_input` (a YED transfer, the price of a mint's funding); `no_other_path_shares` reads the source of every other builder, vault paths included |
| Refused send rebuilt once | `a_refused_shared_send_is_rebuilt_alone` |

## 7. Fault proof

Each rule was removed alone in a copy of the code commit, the named test run, and the file restored. All 33 fail at the intended
assertion; the last column is its message, shortened.

| # | Rule removed | Test | At | Failure |
|---|---|---|---|---|
| 1 | spent coins in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: the leader's amount left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 2 | outputs in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: an output's value left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 3 | sequences in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: the leader's sequence left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 4 | outpoints in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: the leader's outpoint left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 5 | lock time in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: the lock time left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 6 | expiry height in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: the expiry height left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 7 | Sapling outputs in the message | `local_check_refuses_changes` | shared.rs:278 | not equal: scheme 1: a Sapling output left: Ok(()) right: Err(SharedSignature(0, "the signature does not verify")) |
| 8 | branch ID in the personalization | `digest_vectors` | shared.rs:86 | not equal: no shielded part, branch ID of PQREADY left: [134, 116, 198, 160, 31, 254, 4, 42, 222, 0, 80, 209, 63, 116, 1 |
| 9 | group script in the message | `digest_vectors` | shared.rs:86 | not equal: no shielded part, branch ID of PQREADY left: [227, 44, 221, 150, 160, 198, 143, 185, 195, 100, 109, 204, 210, |
| 10 | the lowest input must have the signature | `case_vectors` | shared.rs:122 | not equal: slh-dsa: all inputs empty: input 0 left: Leader right: None |
| 11 | every later input must be empty | `case_vectors` | shared.rs:122 | not equal: slh-dsa: leader, member, then a signed input of the same address: input 0 left: Leader right: None |
| 12 | only TX_PQPKH scripts group | `case_vectors` | shared.rs:122 | not equal: slh-dsa: 2 coins, the same script but OP_NOP in place of OP_CHECKPQSIG: input 1 left: Leader right: None |
| 13 | an input without a role is refused | `local_check_refuses_changes` | shared.rs:297 | not equal left: Ok(()) right: Err(SharedSignature(3, "it is in no group")) |
| 14 | the byte 0x11 after the signature | `local_check_refuses_changes` | shared.rs:330 | not equal left: Ok(()) right: Err(SharedSignature(0, "the signature is not marked as shared")) |
| 15 | the leader key hashes to the coin | `local_check_refuses_changes` | shared.rs:340 | not equal left: Err(SharedSignature(0, "the signature does not verify")) right: Err(SharedSignature(0, "the public key d |
| 16 | an empty scriptSig only in a group | `an_empty_script_sig_needs_a_group` | shared.rs:356 | not equal left: Ok(()) right: Err(EmptyScriptSig(0)) |
| 17 | 41 bytes for a later input | `ten_coins` | pq_send.rs:1632 | not equal: rate 40000 left: 338640 right: 338280 |
| 18 | the shared price in the plan | `ten_coins` | pq_send.rs:1632 | not equal: rate 100 left: 266500 right: 28000 |
| 19 | one check per group | `a_shared_plan` | any_to_any.rs:934 | assertion failed: !matches!(plan(3_801, true), Err(PlanError::TooManySigops(_))) |
| 20 | Bonsai coins in the split | `split_by_type` | any_to_any.rs:900 | not equal left: (21579, 1500, 20079) right: (21579, 500, 21079) |
| 21 | multisig coins in the split | `split_by_type` | any_to_any.rs:900 | not equal left: (21579, 20500, 1079) right: (21579, 500, 21079) |
| 22 | not below the first-use height | `shares_only` | pq_send.rs:1644 | not equal: Some(102) left: (3, true) right: (3, false) |
| 23 | no height, no sharing | `shares_only` | pq_send.rs:1644 | not equal: None left: (3, true) right: (3, false) |
| 24 | one coin is signed as before | `one_coin` | pq_send.rs:1552 | called `Result::unwrap()` on an `Err` value: Tx(SharedSignature(0, "the key has no two inputs")) |
| 25 | a member has no key of its own | `ten_coins` | pq_send.rs:1552 | called `Result::unwrap()` on an `Err` value: Other("a post-quantum input carries no signature") |
| 26 | the refusal is recognised | `a_refused` | pq_send.rs:1717 | assertion failed: shared_refused(&p, &e) |
| 27 | the rebuild shares nothing | `a_refused` | pq_send.rs:1730 | not equal left: (2500000, 3, true) right: (2500000, 3, false) |
| 28 | the rebuild happens once | `a_refused` | pq_send.rs:1736 | assertion failed: rebuild_alone(&w, None, &q, 100, VAULT_BRANCH_ID).is_err() |
| 29 | the rebuild spends a coin of the refused send | `a_refused` | pq_send.rs:1742 | called `Result::unwrap_err()` on an `Ok` value: PqSendPreview {..} |
| 30 | the bundle hash of the Sapling outputs | `sapling_sends` | pq_send.rs:1670 | called `Result::unwrap()` on an `Err` value: Tx(SharedSignature(0, "the signature does not verify")) |
| 31 | the bundle value balance | `sapling_sends` | pq_send.rs:1670 | called `Result::unwrap()` on an `Err` value: Tx(SharedSignature(0, "the signature does not verify")) |
| 32 | a mint is priced for every signature | `yed_and_mint` | pq_send.rs:1761 | not equal left: 1841 right: 4999 |
| 33 | no other builder shares | `no_other_path` | pq_send.rs:1834 | mint.rs names `plan_pq_source_sharing` |

## 8. Where the brief, the node and this code differ

1. **Policy signature count.** The vectors charge 20 per group (`pqSigOps`; all 189 cases with only plain post-quantum coins
   agree), as the brief does. The node's code at `0a72f53` still charges every input (`GetPQSigOpCount`, `src/policy/policy.cpp:451-476`).
   With at most 100 inputs that is 2,000 of 4,000, so a wallet send with its one recipient is under the limit either way.
2. **The node's own signer and the "Shared signatures" part of `doc/pqready.md` are not written yet** (`pqsharedsign.cpp` is a stub), so
   the signer here could be compared with the vectors and the consensus code, not with a node signer.
3. **`shape_size` is unchanged**, and a second function prices sharing. yewd calls `shape_size` and `plan_pq_source` and signs
   every input, so a lower price there would be a fee below what it needs.
4. **`TypeSplit.pq` keeps three slots**; Bonsai and multisig are two new fields. A longer array does not compile in yewd.
5. **The group signer is `pq_shared::sign_group`**, the name of the stub, not a method in `tx.rs`. Its error is now `TxError`.
6. **`verify` is stricter than the node in one vector:** it refuses a leader with an extra push before its signature. The wallet writes none.
7. **One digest vector (Yugen with Sapling parts)** is a transaction the parser refuses. The test assembles it by hand; its message matches.

## 9. Not done

- `b7/core-shared` is not pushed (section 1).
- The rebuild is not wired into the app, web and CLI (section 5).
- No run against a live node (the devnet suites need a built ycashd).
- Bonsai leaders are not verified: scheme 3 is not in this build.
