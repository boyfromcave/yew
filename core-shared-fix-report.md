43d93085dae059f32c1b27654a16c8297c8c3112

# Fix round: `b7/core-shared` (yew core, shared post-quantum signatures)

- Code head: `43d93085dae059f32c1b27654a16c8297c8c3112` on `b7/core-shared`. Four commits on `1237842`, fast-forward only, pushed.
  - `ea0fdee` core, app, web, cli: a rebuilt send needs its own confirmation; only the node's refusal of a shared signature is rebuilt
  - `d4f1324` yewd: signrawtransaction verifies a shared leader where no node does; an unknown coin is the null output
  - `c0b8666` app tests: any other refusal of a reward move is shown as it is
  - `43d9308` cli tests: the acknowledgement is read anew for the rebuilt send
- This file: the only change of one commit on that head, on `b7r/core-shared-fix-report`.
- Reviews closed: `core-shared-A.md` (10 findings), `core-shared-B.md` (11 findings). Merged as F1 to F20.
- No pull request. No comment. No rebase. The first-use height of shared signatures is unset on every network (`core/src/params.rs` is not in the diff; `no_first_use_height_is_known` passes).

## The node's refusal (lead decision c)

Read over https: ycash6 `upgrade/pqready` at `0f32cd2641011a920376472f6535000c8a22278c`.

- The text: `pq-shared-signature-not-yet`, `src/policy/pqfeatures.cpp:49` (`PQFeatureRelayRefusal`).
- Given by `AcceptToMemoryPool` as `REJECT_NONSTANDARD` (0x40 = 64): `src/main.cpp:2300-2301`; the code is `src/consensus/validation.h:38`.
- `sendrawtransaction` answers RPC `-26` with `"64: pq-shared-signature-not-yet"`: `src/rpc/rawtransaction.cpp:1413`.
- The dry run (`src/rpc/yellowback.cpp`) does not call `PQFeatureRelayRefusal`. So no dry-run verdict means it.
- In the wallet: `SHARED_NOT_YET` and `is_shared_not_yet`, `core/src/build/pq_send.rs`. The message must be that reason alone, or after a decimal reject code and `": "`. Nothing else counts.

## Findings

A = `core-shared-A.md`, B = `core-shared-B.md`, with the review's own number. Fault ids are in the fault tables below.

| # | Review | Finding | Fix or answer | Test | Fault caught |
|---|---|---|---|---|---|
| F1 | A1, B4 | The CLI sends the rebuild without asking and hands over an unusual-fee acknowledgement. | `send_pq` prints the rebuilt preview and its notice, then `confirm_rebuilt`: `yes` at the prompt, or `--rebuilt-fee <zat>` that covers the new fee. A flag that names less stops the run. The acknowledgement is read anew for the rebuilt send, after that confirmation. | `yew-cli`: `a_rebuilt_send_needs_a_new_confirmation`, `the_send_loop_asks_before_the_second_broadcast`, `a_refused_shared_send_is_rebuilt_once` | K31, K32, C3, C4, C5, C6 |
| F2 | A2, B1 | App: the second confirm cannot happen; the id is lost; every new try shares again. Browser reward card the same. | The rebuild is kept as its own kind under the same id. `pq_send_confirm` answers `ErrorKind::SendRebuilt` and never sends it. `pq_send_rebuilt(id)` gives it. `pq_send_confirm_rebuilt(id, fee_zat, ack)` sends it. Send screen and reward dialog (app), send screen and reward card (browser) show it and ask again. The wallet remembers the refusal: the next preview does not share. | `api::tests::the_second_confirm_sends_the_rebuild_under_the_same_id` (first confirm, refusal, second broadcast, against a stand-in server); app `send_test.dart`, `mining_rewards_test.dart`; web `rebuilt.test.ts` | K12, K16, K17, D1 to D6, D10, D13, W-a, W-d, W-f, W-j |
| F3 | A3, B3 | Any refusal counts as "this server does not take shared signatures". The server's words are lost. | Only the node's reason counts (section above). Any other refusal, a dry-run verdict, a gRPC status and an unknown outcome stand as they are. The notice carries the server's words. | `only_the_nodes_own_refusal_is_rebuilt`; `api::tests::another_refusal_is_shown_as_it_is_and_nothing_is_rebuilt`; wasm `another_refusal_reaches_the_page_as_it_is` | K1, K2, K3, K4, K11, K27, D5, W-h, W-l |
| F4 | B2 | The rebuild can differ from the preview; the notice names only the fee. | The rebuild selects among the coins of the refused send only. An ordinary send keeps its amount; a reward move pays the same coins less the higher fee. `Rebuilt::notice` names the server's words, both fees, and amount, change, coin count and expiry where they changed. The shells show the rebuilt preview, not the first. | `a_rebuild_takes_no_other_coin`, `a_refusal_is_answered_with_the_rebuild`, `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` | K5, K9, K10, D4, D7, D8, D9, D12, W-e, W-i, W-k, X6, X7 |
| F5 | A4, B5 (P7, I4) | No test rebuilds a reward move or a send to Sapling; the app's Sapling side can be dropped. | Tests added. | `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were`; `api::tests::a_refused_send_to_sapling_is_rebuilt_as_one` | K6, K19 |
| F6 | A5, B6 | The browser half has no test of its behaviour. | The decision is the core's (`answer_refusal`, `require_rebuilt_fee`); every shell calls it. The browser's own part (`take_pq`, `pq_send_refused`, `rebuilt_info`) runs in headless Chrome over a wallet on OPFS. The page's view models and cards have vitest tests. | `web/core-wasm/tests/shared.rs` (4 tests); `web/tests/rebuilt.test.ts` (9 tests) | X1 to X7, W-a to W-l, C8, C9 |
| F7 | A6, B5 (S1, S2) | No test for an unknown coin (value -1) or a foreign version group. | Tests added. Code unchanged. | `core/tests/shared.rs`: `an_unknown_coin_or_another_version_group_has_no_group` | K23, K24 |
| F8 | A7 | The plan counts 20 sigops per group; the node's code counts every input. | The plan counts every input, as `GetPQSigOpCount` (`src/policy/policy.cpp:451-476`). The stricter of the two readings. No wallet send changes. | `a_shared_plan_counts_one_signature` (3,801 outputs refused shared or not; 3,800 pass) | K22 |
| F9 | A8 | `verify` is stricter than the node for a leader with an extra push. | Answer, no change. The wallet writes no such scriptSig. `verify` checks the wallet's own sends before they leave. The two cases are pinned as refused. | `verify_agrees_with_the_node` (`EXTRA_PUSH`) | K26 |
| F10 | A9, B10 | yewd takes the byte 0x11 as proof and reports `complete: true` where no node verifies. | Where yewd's word is final (`local_completeness`) the leader's signature must hold under the next block's branch (`pq_shared::verify_leader`). The doc comments say what is checked where. Leaving a member unsigned still goes by the byte: the node verifies there. | `completeness_verifies_the_leader_of_a_shared_signature`; `signrawtransaction_leaves_a_shared_member_empty` | Y1, Y3, Y4, Y5 |
| F11 | A10, B1 | When the coins do not cover the higher fee there is no rebuild, and the next try shares again. | The error says so beside the server's words (`RefusalAnswer::NotRebuilt`). The wallet remembers the refusal, so the next preview is signed coin by coin and shows the real fee or the real shortfall. | `a_rebuild_takes_no_other_coin`; wasm `a_send_that_cannot_be_signed_again_says_so_beside_the_servers_words` | K13, K14, X5 |
| F12 | B5 (P3, P4) | A timeout or any gate error could be taken as a refusal. | See F3. `NetError::Status` with `DeadlineExceeded`, `Unavailable`, `InvalidArgument`, `GateError::Refused` and `GateError::Validate` are in the test. | `only_the_nodes_own_refusal_is_rebuilt` | K2, K3 |
| F13 | B5 (P6) | The amount-bumped mark has no test. | Test added. | `a_rebuild_keeps_the_bumped_mark` | K7 |
| F14 | B5 (P8, I3), B6 (W3) | The rebuild's tip has no test. | Tests added at three levels. | `a_refusal_is_answered_with_the_rebuild` (expiry 190, not 140); `the_second_confirm_sends_the_rebuild_under_the_same_id` (160, the connection's tip); wasm test 1 (190); `every_shell_rebuilds_a_refused_shared_send` (the two call sites) | K8, K18, C7, C8 |
| F15 | B5 (H2) | `sign_hybrid_shared`'s branch check has no test. | Test added. | `a_shared_signature_is_refused_under_another_branch_than_the_parts` | K21 |
| F16 | B5 (C1) | The CLI prints the rebuild before it sends it: no test. | See F1. | `the_send_loop_asks_before_the_second_broadcast` | C3, C4 |
| F17 | B7 | `tip + 1` on a height only claimed: overflow, wrap, and the notice does not name the expiry. | `build` refuses a tip at or above 499,999,960 (`TX_EXPIRY_HEIGHT_THRESHOLD` less the expiry delta). The notice names the expiry when it changed. The comments say the tip is the connection's. | `a_height_out_of_range_builds_nothing` | K15 |
| F18 | B8 | "Nothing was sent" is the server's word. | The notice now starts "The server refused the send: <its words>." and says the new send "is not sent yet". | `a_refusal_is_answered_with_the_rebuild` | K11 |
| F19 | B9 | yewd writes an unknown coin as value 0. | It writes value -1, as the node. Then no input has a role. | `signrawtransaction_gives_no_role_beside_an_unknown_coin`; `shared_members_are_left_unsigned` | Y2 |
| F20 | B11 | Second checks no test can see (S9, P9, P11); P10 is the only check of the final bytes of a send to Sapling. | S9, P9, P11: a comment at each says it is a second line and what the first is. P10: a test changes the bytes. | `the_final_bytes_of_a_sapling_send_are_verified` | K25 |

## Lead decisions

- (a) No shell broadcasts a rebuild without `require_rebuilt_fee`. App: `pq_send_confirm_rebuilt`. Browser: `confirm_rebuilt`. CLI: `confirm_rebuilt` (prompt or `--rebuilt-fee`). Each shows `Rebuilt::notice` first. The unusual-fee acknowledgement is tied to the txid, so the first one cannot pass for the rebuild; tests prove it in the app api, the browser module, the page and the Dart screens.
- (b) `the_second_confirm_sends_the_rebuild_under_the_same_id`: `pq_confirm` on an open wallet, a real connection to a stand-in lightwalletd (HTTP/2, gRPC), the refusal, then the second broadcast. The server receives two transactions; the second has one signature per input over the same coins.
- (c) Above.
- (d) `web/core-wasm/tests/shared.rs` in headless Chrome; `web/tests/rebuilt.test.ts`.
- (e) F5, F7, F12 to F16, F20.

## What ran

The final runs at this head are in progress. This file is replaced when they end.
