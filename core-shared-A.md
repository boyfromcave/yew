CHANGES NEEDED

Reviewer A (correctness against the node). Branch `b7/core-shared`, reviewed head `123784236a660e5c639feb6bbefcc105cff8847c`, diff `2f287fe..HEAD`.
Node read: ycash6 `upgrade/pqready` at `0f32cd2641011a920376472f6535000c8a22278c` (the author read `0a72f53`).

The rules themselves are right. Roles, group order and message bytes equal the node's on every vector case and on every case I invented. All tests pass. The three "should" findings are all in the rebuild after a refusal, not in the signature.

## Findings

1. **should** `core/cli/src/main.rs:274-279` (`send_pq`). The CLI sends the rebuild with no second confirm. It prints the new preview and broadcasts in the same loop turn. It also hands over the rebuild's own unusual-fee acknowledgement (`p.fee_guard.ack.clone()` is taken again for the rebuild). Input: `pq-send` from an FN-DSA address with 17 coins of 0.01 YEC, rate 100. Shared preview: 2,383 bytes, fee 8,000 zat. The server refuses. The CLI then sends 27,647 bytes at fee 92,000 zat. With 100 coins: 19,000 zat becomes 540,000 zat. The user agreed to the first fee only. Either stop after printing the rebuild and ask for a second run or flag, or refuse a rebuild whose fee is flagged, as the mint command does (`main.rs:1089`).

2. **should** `core/src/api.rs:2818` with `app/lib/screens/send.dart:239-244` and `app/lib/widgets/mining_rewards.dart:67`. In the app the second confirm cannot happen. The notice ends "Confirm again to send it." The send screen clears `_pq` on every error, and the reward dialog is already closed. So the rebuild stays under an id nobody holds. The user starts again, the new preview shares again, and the server refuses again. Input: any shared send in the app against a server that refuses it. The browser keeps its preview id (`web/src/vm/send.ts:54`), so there the second confirm does send the rebuild. Read, not run: no Flutter here. The wire report says "a second confirm sends it" for the app; that does not hold with the app's pages as they are.

3. **should** `core/src/build/pq_send.rs:232-241` (`shared_refused`), `core/src/api.rs:2818`, `web/core-wasm/src/lib.rs:117`. Every refusal of a shared send counts as "the server does not accept one signature for several coins yet". Any `SendRejected` and any `GateError::Refused` qualifies. The app and the browser then replace the server's words with the notice, so the real reason is lost. Input: a shared send answered with `SendRejected { code: -26, message: "tx-expiring-soon" }`, or with a coin already spent from another device. The user reads a false cause, is offered a fee several times higher, confirms, and is refused again, now with the real reason. Keep the server's text in the notice at least. The CLI does print it.

4. **nit** `core/src/build/pq_send.rs:245-268` (`rebuild_alone`). No test covers the rebuild of a reward move or of a send to Sapling. Fault 18 below is not caught. I ran both by hand and they work: reward move 3,993,000 zat at fee 7,000 becomes 3,977,000 zat at fee 23,000. Note the amount moved changes and the notice names only the fees.

5. **nit** `web/core-wasm/src/lib.rs:113-114`. The browser's copy of `pq_send_refused` has no test of its own, only a source-text test that the call exists. Fault 21 (the flagged-fee filter removed) is not caught.

6. **nit** `core/src/pq_shared.rs:63`. No project test has an unknown spent coin (value -1). Fault 3 is caught only by my own check. The code is right.

7. **nit** `core/src/build/any_to_any.rs:675-679`. The plan charges 20 policy sigops per group, as the vectors' `pqSigOps` do. The node's code at `0f32cd2` still charges every input (`src/policy/policy.cpp:451-476`, used at `src/main.cpp:2324`). The node's own code and vectors disagree. No wallet send is affected: at most 100 inputs and one recipient give at most 2,002 by the node's count, under 4,000. The test `a_shared_plan_counts_one_signature` asserts a plan (10 coins, 3,801 P2PKH outputs) that this node would refuse with 4,001. The count for several addresses in one plan is also untested (fault 14) and unreachable: every caller passes coins of one address.

8. **nit** `core/src/pq_shared.rs:172-185` (`verify`). Stricter than the node in two vector cases: "slh-dsa: leader with an extra push" and "fn-dsa: leader with an extra push" are valid for the node and refused here. The wallet writes no such scriptSig. The author says so too.

9. **nit** `yewd/wallet/src/send.rs:964-990, 995`. yewd takes the byte 0x11 on a lower input as proof of a group and does not verify the leader's signature. Where the node cannot judge (the `local_completeness` path) a transaction with a made-up leader signature and empty members is reported `complete: true`. The node still refuses it on send.

10. **nit** `core/src/build/pq_send.rs:270-286`. When the coins do not cover the higher fee there is no rebuild, only the refusal, and the next attempt shares again. Input: 17 FN-DSA coins of 0.01 YEC, amount 0.161 YEC, rate 40,000: shared fee 95,320 zat, no rebuild. The user must lower the amount by guesswork.

## What I proved

- **Roles and group order.** I wrote `ComputePQShared` again from `src/script/pqshared.cpp`. It, the vectors and `pq_shared::compute` agree on all 331 cases (207 shared, 124 combined), and on 200,000 invented transactions: schemes 1, 2, 3 and unknown ones, the same key hash under two schemes, one-coin groups, a multisig-like script, P2PKH, P2SH, an empty script, a 36-byte script, v3, not overwintered, a foreign version group, the Yugen group, a missing coin, an unknown coin, a coinbase. 8,475 of them had a group.
- **Bonsai.** The task text says Bonsai coins have no role. The node says otherwise: `IsPQCoin` uses `IsPlainScheme`, schemes 1 to 3, and the vectors have Bonsai leaders and members. The code follows the node. Multisig coins have no role in both. The wallet itself never shares Bonsai coins (`group_input_bytes` refuses scheme 3).
- **Message bytes.** I wrote `PQSharedDigest` again. Preimage and digest equal the vectors for 14 of 15 digest cases, and `pq_shared::digest` equals them too. The 15th (Yugen with Sapling) the parser refuses; the project's own test builds it by hand and passes. On the invented transactions 8,612 leader messages equal my model's.
- **Verification.** Of the vector cases in the wallet's shape (every input in a group, schemes 1 and 2 active), `pq_shared::verify` agrees with the node's `valid` in 98 of 100. The two others are finding 8.
- **Size and fee.** 30 invented shared sends (both schemes; 2, 3, 17, 64, 100 coins; rates 100, 1,000, 40,000): the bytes are exactly 29 + first input + 41 per further input + outputs, the preview fee is what the bytes pay, and it is max(rate x size, conventional fee). The node has no signer or size function to compare with (`pqsharedsign.cpp` is a stub that returns 0).
- **First use.** Sharing starts at tip + 1 >= the height, as `IsPQFeatureUsable`. No network has a height, so no released path shares.
- **Rebuild.** The rebuild shares nothing, signs every input, has its own txid, pays what its bytes pay, is made once, and must spend a coin of the refused send. So the two cannot both be mined. In the app api and the browser it is kept under the same preview id only if its fee needs no acknowledgement, and it is sent only by a second confirm call. Nothing in the core sends without that call. The CLI is the exception (finding 1).
- **Signing twice.** The shared send is signed once. The rebuild is a second signature over other content by design, after a refusal, and conflicts with the first.
- **yewd signrawtransaction.** A member (empty input, plain post-quantum script of a lower input signed with 0x11) gets no key and stays empty. Every other empty input is signed as before.

## Planted faults

One at a time, the test run, the source restored. "mine" is my own check, not in the branch.

| # | Fault | Caught by |
|---|---|---|
| 1 | `pq_shared.rs`: the highest input leads | `shared::case_vectors` (shared.rs:122), `vectors::shared_and_combined_vectors_are_read` |
| 2 | `pq_shared.rs`: one signed coin alone is a group | `shared::case_vectors`, `shared::sign_group_refusals` (shared.rs:380), `vectors` (vectors.rs:1342) |
| 3 | `pq_shared.rs`: an unknown coin (value -1) does not stop the roles | **not caught**; mine only |
| 4 | `pq_shared.rs`: a transaction that is not v4 has groups | `shared::case_vectors` ("v3 transaction, shared signature and an empty input") |
| 5 | `pq.rs`: a Bonsai coin has no role | `shared::case_vectors`, `shared::group_bytes` (shared.rs:398), `vectors` |
| 6 | `pq_shared.rs`: hashSpentCoins over the group's coins only | `shared::digest_vectors` (shared.rs:80, "P2SH and P2PKH coins among the spent coins") |
| 7 | `pq_shared.rs`: 0x11 as one byte in the message | `shared::digest_vectors` (shared.rs:86) |
| 8 | `pq_shared.rs`: branch ID big endian | `shared::digest_vectors` (shared.rs:86) |
| 9 | `pq_shared.rs`: no Yugen transfer hash | `shared::digest_vectors` ("Yugen version group") |
| 10 | `pq_shared.rs`: valueBalance zero | `shared::digest_vectors` ("Sapling spend and outputs, negative value balance") |
| 11 | `tx.rs`: hashShieldedSpends with the spend signatures | `shared::digest_vectors` (same case) |
| 12 | `tx.rs`: any empty scriptSig passes once a group exists | `shared::case_vectors` (shared.rs:147), `shared::local_check_refuses_changes` (shared.rs:301) |
| 13 | `pq_shared.rs`: a member priced at 40 bytes | `any_to_any::a_shared_plan_counts_one_signature` (any_to_any.rs:927), `pq_send::ten_coins_share_one_signature` |
| 14 | `any_to_any.rs`: one check whatever the number of addresses | **not caught** |
| 15 | `pq_send.rs`: sharing one block early | `pq_send::shares_only_from_the_first_use_height` (pq_send.rs:1698) |
| 16 | `pq_send.rs`: a refusal of a send that shares nothing is rebuilt | `pq_send::a_refused_shared_send_is_rebuilt_alone` (pq_send.rs:1789) |
| 17 | `pq_send.rs`: the notice's two fees exchanged | `pq_send::a_refusal_is_answered_with_the_rebuild` (pq_send.rs:1826) |
| 18 | `pq_send.rs`: a refused reward move rebuilt as an ordinary send | **not caught** |
| 19 | `api.rs`: the rebuild kept under another id | `api::a_refused_shared_send_is_kept_rebuilt_under_its_id` (api.rs:4946) |
| 20 | `pq_send.rs`: the rebuild need not spend a coin of the refused send | `pq_send::a_refused_shared_send_is_rebuilt_alone`, `a_refusal_is_answered_with_the_rebuild` (pq_send.rs:1839) |
| 21 | `web/core-wasm/src/lib.rs`: a rebuild with a flagged fee is kept | **not caught** |
| 22 | `cli/main.rs`: the loop drops the rebuild | `pq_send::every_shell_rebuilds_a_refused_shared_send` (pq_send.rs:1867, a source-text test); the CLI's own test does not |
| 23 | `yewd send.rs`: a member is looked for above its leader | `send::tests::shared_members_are_signed_inputs` (send.rs:1635), `send_matrix::signrawtransaction_leaves_a_shared_member_empty` |
| 24 | `yewd send.rs`: any last byte marks a leader | the same two (send.rs:1639) |
| 25 | `pq_shared.rs`: the leader's signature ends in 0x01 | `pq_send::ten_coins_share_one_signature`, `shares_only_from_the_first_use_height`, four more |
| 26 | `tx.rs`: hashJoinSplits without joinSplitPubKey | `shared::digest_vectors` ("JoinSplit") |

26 planted, 22 caught by the branch's tests, 4 not (findings 4 to 7).

## What ran

- `cargo test --workspace --locked --no-fail-fast` at the head, Sapling parameters present: 407 passed, 0 failed, 20 ignored (core library 316; `shared` 7; `vectors` 12 and 1 ignored; CLI 1).
- `cargo test --manifest-path yewd/Cargo.toml --locked --no-fail-fast -p yewd-wallet`: 141 passed, 1 failed as root, `a_pre_d9_book_opens_rewritten_also_read_only` (a read-only directory does not stop root; the file is not in the diff). The `sync` binary without `dac_override`: 9 passed, 0 failed. So 142 of 142.
- `cargo fmt --all -- --check`: clean.
- `cargo check --release --target wasm32-unknown-unknown --locked` in `web/core-wasm`, clang 18: builds.
- `core/tests/vectors/pq_shared_vectors.json` and `pq_combined_vectors.json` are byte for byte the node's at `0f32cd2`.
- My own checks (three integration tests and two unit tests, not committed): the numbers under "What I proved".

## Not verified

- No live node, no devnet. No send was made; nothing shares on any network.
- The browser was compiled, not run. No vitest, no wasm-pack.
- The Flutter app was read, not built or run (finding 2 rests on reading).
- clippy was not run.
- Bonsai leaders' signatures: scheme 3 cannot be verified in this build. Roles for Bonsai are verified.
- The node's own signer and size function do not exist yet, so the signer was compared with the node's verifier rules and vectors only.
- What text a real server gives when it refuses a shared signature. The tests use an invented one.
- Files outside `2f287fe..HEAD`, and the commits below `2f287fe`.
