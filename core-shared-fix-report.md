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

## Planted faults

73 planted, one at a time, 73 caught at the final tests. Each row: planted, tests run, test failed, source restored (`git status` clean after each set).

How: K1 to K32 were compiled into the head once, each behind a switch (`FAULT=<n>` in the environment), one switched on per run; with none on, the same tests passed (control: 12 passed). The other sets were planted in the source one by one and the file restored with `git checkout`.

Three did not fail at first. D13: the reward dialog had no test for another refusal; test added (`c0b8666`), then caught. C5: the test only asked that the line exists; tightened (`43d9308`), then caught. D1: the first plant did not compile; planted again so that it compiles, then caught.

### Core, app api, CLI (switches)

| Id | Fault | Caught by |
|---|---|---|
| K1 | any `SendRejected` of a shared send is rebuilt | `only_the_nodes_own_refusal_is_rebuilt`, `another_refusal_is_shown_as_it_is_and_nothing_is_rebuilt` |
| K2 | a dry-run refusal is rebuilt | `only_the_nodes_own_refusal_is_rebuilt` |
| K3 | any gRPC status (timeout, unavailable) is rebuilt | `only_the_nodes_own_refusal_is_rebuilt` |
| K4 | the reason is looked for anywhere in the text | `only_the_nodes_own_refusal_is_rebuilt` |
| K5 | the rebuild may take any coin of the wallet | `a_rebuild_takes_no_other_coin`, `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` |
| K6 | a refused reward move is rebuilt as an ordinary send | `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` |
| K7 | the rebuild loses the amount-bumped mark | `a_rebuild_keeps_the_bumped_mark` |
| K8 | the rebuild is made at the refused preview's tip | `a_refusal_is_answered_with_the_rebuild` |
| K9 | the notice names the old fee twice | `a_refusal_is_answered_with_the_rebuild` |
| K10 | the notice does not name a changed amount | `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` |
| K11 | the notice leaves out the server's words | `a_refusal_is_answered_with_the_rebuild` |
| K12 | any fee, or none, confirms a rebuild | `a_refusal_is_answered_with_the_rebuild`, `the_second_confirm_sends_the_rebuild_under_the_same_id` |
| K13 | the refusal is not remembered | `a_refusal_is_answered_with_the_rebuild`, `a_rebuild_takes_no_other_coin` |
| K14 | the next preview shares although a refusal is remembered | `a_refusal_is_answered_with_the_rebuild`, `another_refusal_is_shown_as_it_is_and_nothing_is_rebuilt` |
| K15 | no bound on the tip | `a_height_out_of_range_builds_nothing` |
| K16 | app: the first confirmation's call sends a rebuilt send | `the_second_confirm_sends_the_rebuild_under_the_same_id` |
| K17 | app: the rebuild is kept under another id | `the_second_confirm_sends_the_rebuild_under_the_same_id` |
| K18 | app: the rebuild is made at tip 0 | `the_second_confirm_sends_the_rebuild_under_the_same_id` |
| K19 | app: no Sapling side for the rebuild | `a_refused_send_to_sapling_is_rebuilt_as_one` |
| K21 | `sign_hybrid_shared` does not check the branch | `a_shared_signature_is_refused_under_another_branch_than_the_parts` |
| K22 | sigops: one check per group in a shared plan | `a_shared_plan_counts_one_signature` |
| K23 | a coin of value -1 still groups | `an_unknown_coin_or_another_version_group_has_no_group` |
| K24 | any version group of a v4 transaction may share | `an_unknown_coin_or_another_version_group_has_no_group` |
| K25 | the final bytes of a shared send to Sapling are not verified | `the_final_bytes_of_a_sapling_send_are_verified` |
| K26 | `verify_leader` accepts a scriptSig it cannot read | `verify_agrees_with_the_node` |
| K27 | a send that shares nothing is rebuilt too | `a_refused_shared_send_is_rebuilt_alone`, `only_the_nodes_own_refusal_is_rebuilt` |
| K28 | app: a rebuilt send needs no acknowledgement of its own | `a_flagged_rebuild_needs_its_own_acknowledgement` |
| K31 | CLI: any typed line confirms | `a_rebuilt_send_needs_a_new_confirmation` |
| K32 | CLI: a flag below the new fee confirms | `a_rebuilt_send_needs_a_new_confirmation` |

There is no K20, K29 or K30.

### Call sites (source)

| Id | Fault | Caught by |
|---|---|---|
| C3 | CLI loop: the rebuilt send is sent without asking | `the_send_loop_asks_before_the_second_broadcast` |
| C4 | CLI loop: the rebuilt preview is printed after the question | `the_send_loop_asks_before_the_second_broadcast` |
| C5 | CLI loop: the first acknowledgement is kept for the rebuilt send | `the_send_loop_asks_before_the_second_broadcast` |
| C6 | CLI loop: the refusal is not handed to the core | `every_shell_rebuilds_a_refused_shared_send` |
| C7 | app: the rebuild is made at tip 0 (call site) | `every_shell_rebuilds_a_refused_shared_send` |
| C8 | browser: the rebuild is made at tip 0 (call site) | `every_shell_rebuilds_a_refused_shared_send` |
| C9 | browser: `confirm` returns the bare error | `every_shell_rebuilds_a_refused_shared_send` |

### Browser module, in Chrome (`web/core-wasm/tests/shared.rs`)

| Id | Fault | Caught by |
|---|---|---|
| X1 | `confirm` takes a rebuilt send (no fee named) | `a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee`, `a_flagged_rebuild_is_kept_and_needs_its_own_acknowledgement` |
| X2 | the rebuild is not kept, the error still says rebuilt | the same two |
| X3 | a rebuilt send is taken without its own acknowledgement | `a_flagged_rebuild_is_kept_and_needs_its_own_acknowledgement` |
| X4 | a rebuilt send is taken whatever fee is named | `a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee` |
| X5 | a send that cannot be signed again shows the bare refusal | `a_send_that_cannot_be_signed_again_says_so_beside_the_servers_words` |
| X6 | the rebuilt send is reported under another id | `a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee` |
| X7 | the first fee reported is the rebuilt one | `a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee` |

### Browser page (`web/tests/rebuilt.test.ts`)

| Id | Fault | Caught by (test) |
|---|---|---|
| W-a | send: the rebuilt send is sent at once | "is shown signed again…" and two more |
| W-b | send: the second confirmation names the first fee | "is shown signed again…", "with an unusual fee…" |
| W-c | send: the first acceptance of an unusual fee is kept | "with an unusual fee needs that fee's own step…" |
| W-f | send: the second slide calls the first confirmation again | "is shown signed again…" |
| W-h | send: any error kind is taken for a rebuild | "any other refusal is shown as it is…" |
| W-e | send card: only the new fee is shown | "is shown signed again…" |
| W-i | send card: a changed change is not listed | "is shown signed again…" |
| W-d | reward card: the rebuilt move is sent at once | "asks again with the new amount and fee…" and two more |
| W-g | reward card: the second confirmation names the first fee | "asks again…", "its unusual fee…" |
| W-j | reward card: Cancel keeps the rebuilt move | "cancelled, moves nothing" |
| W-k | reward card: the first amount and fee are not shown | "asks again with the new amount and fee…" |
| W-l | reward card: another refusal is taken for a rebuild | "any other refusal is shown as it is" |

### App (`app/test/send_test.dart`, `app/test/mining_rewards_test.dart`)

| Id | Fault | Caught by (test) |
|---|---|---|
| D1 | send: the rebuilt send is sent at once | "a send the server refused for its shared signature is shown signed again…", "a rebuilt send that is cancelled is not sent" |
| D2 | send: the second slide calls the first confirmation | "…shown signed again…", "a rebuilt send with an unusual fee…" |
| D3 | send: the second confirmation names the first fee | the same two |
| D4 | send: the card stays the first preview | "…shown signed again…" |
| D5 | send: any error is taken for a rebuild | "any other refusal of a post-quantum send…", "…status-unknown answer verbatim" |
| D6 | send: Cancel keeps the rebuilt notice | "a rebuilt send that is cancelled is not sent" |
| D7 | notice card: the first fee is not shown | "…shown signed again…" |
| D8 | notice card: a changed change is not listed | "…shown signed again…" |
| D9 | notice card: the core's notice is not shown | "…shown signed again…" |
| D10 | reward dialog: the rebuilt move is sent though cancelled | "home: a rebuilt reward move that is cancelled moves nothing" |
| D11 | reward dialog: the second confirmation names the first fee | "home: a reward move the server refused…" |
| D12 | reward dialog: the first amount and fee are not shown | "home: a reward move the server refused…" |
| D13 | reward dialog: another refusal is taken for a rebuild | "home: any other refusal of a reward move is shown as it is…" |

### yewd (`yewd/wallet`)

| Id | Fault | Caught by |
|---|---|---|
| Y1 | completeness goes by the last signature byte alone | `completeness_verifies_the_leader_of_a_shared_signature`, `signrawtransaction_leaves_a_shared_member_empty`, `signrawtransaction_gives_no_role_beside_an_unknown_coin` |
| Y2 | an unknown coin is written with value 0 | `signrawtransaction_gives_no_role_beside_an_unknown_coin` |
| Y3 | the leader is verified under another branch than the next block's | `signrawtransaction_gives_no_role_beside_an_unknown_coin` |
| Y4 | `signrawtransaction` signs a member | `signrawtransaction_leaves_a_shared_member_empty` |
| Y5 | a leader of another script makes a member | `shared_members_are_left_unsigned` |

## What ran

All at `43d93085dae059f32c1b27654a16c8297c8c3112`, working tree clean, in this container (Linux x86_64, root, 4 cores). Rust 1.92.0, Flutter 3.47.5, Node 22, Chrome and ChromeDriver 159.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` in the root workspace, in `yewd`, in `web/core-wasm` | clean, three times |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (root) | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (yewd) | clean |
| `YEW_SAPLING_PARAMS=~/.zcash-params cargo test --workspace --locked --no-fail-fast` (the whole core suite, with the CLI and the attestor) | **421 passed, 0 failed, 20 ignored** (yew-core library 327; `yew-cli` 3; attestor 4; integration and doc-tests 87). 407 before this round. The ignored ones are marked so in the source (live node or server) |
| `cargo test --manifest-path yewd/Cargo.toml --locked -p yewd-wallet --no-fail-fast` | 143 passed, 1 failed as root: `a_pre_d9_book_opens_rewritten_also_read_only` (a read-only directory does not stop root; not in the diff) |
| the same `sync` binary under `setpriv --bounding-set=-dac_override,-dac_read_search --inh-caps=-all` | 9 passed, 0 failed. So 144 of 144 |
| web unit: `npx vitest run` in `web` | 108 passed in 10 files (`rebuilt.test.ts`: 9) |
| web in Chrome: `cargo test --target wasm32-unknown-unknown --locked --test shared --test pq --test receive` in `web/core-wasm`, headless Chrome through `wasm-bindgen-test-runner` 0.2.128, clang 18 | `shared` 4 passed, `pq` 1, `receive` 1; 0 failed |
| `cargo check --target wasm32-unknown-unknown --locked --all-targets` in `web/core-wasm` | builds (two dead-code warnings in `core/src/build/claim.rs`, older than this branch) |
| `web/scripts/check-web-imports.sh` | ok |
| app: `flutter analyze` | no issues |
| app: `flutter test` | 117 passed, 0 failed |
| app: `scripts/gen-bridge.sh`, then `git diff --exit-code -- core/src/frb_generated.rs app/lib/src/rust` | ok, no difference |
| app: `scripts/check-app-imports.sh`, `scripts/check-trust-text.sh` | ok, ok |
| `scripts/check-deps.sh` | ok (41 direct dependencies, all allowed) |
| `scripts/check-keys-only.sh` | ok (109 crates, none on the deny list) |
| `scripts/check-licenses.sh` | ok (384 crates) |
| `scripts/check-node-vectors.sh` | ok (3 files x 2 node lines) |
| `scripts/check-testnet-profiles.sh` | ok |
| the fault runs | 73 of 73 caught (above) |

What CI runs and could not run here is under "Not verified".

## Deviations

Decisions taken alone.

1. **Public API of `api.rs` changed.** New: `ErrorKind::SendRebuilt` (appended last), `PqSendRebuiltInfo`, `pq_send_rebuilt`, `pq_send_confirm_rebuilt`. The earlier round avoided this for want of the bridge generator. Here Flutter 3.47.5 and `flutter_rust_bridge_codegen` 2.13.0 were installed and `scripts/gen-bridge.sh` run: `core/src/frb_generated.rs` and `app/lib/src/rust/*` are regenerated, and a second run changes nothing.
2. **The rebuild keeps to the coins of the refused send.** Review B asked for this or for a fuller notice. Both were done. Cost: where those coins do not cover the higher fee there is no rebuild, only the error, and the next preview decides over all coins.
3. **The wallet remembers a refusal while it is open** (`Wallet::note_shared_refused`), in memory only. It is not reset when the server is changed and not stored. After a restart the first shared send is refused once more.
4. **A flagged rebuild is now kept**, in the app and the browser. Before, it was dropped because the caller could not learn its acknowledgement. Now the rebuilt preview carries its own note and acknowledgement, and the second confirmation needs both the fee and that acknowledgement.
5. **A dry-run refusal is no longer rebuilt.** The node's dry run does not apply the first-use rule, so its verdict cannot mean it.
6. **Sigops are counted per input** (F8). The node's code and its vectors' `pqSigOps` disagree; the stricter one was taken.
7. **`--rebuilt-fee <zat>` is a ceiling**: it confirms a rebuilt send whose fee is at most that. The exact fee is not known before the refusal.
8. **The CLI's first send still acknowledges its own unusual fee**, as it did before this branch (base `2f287fe`). Only the rebuild changed: its acknowledgement is given after its own confirmation.
9. **The browser's reward card** confirms an unusual fee of a rebuilt move by its button, with the note on the card, as that card does for a first move. The send screen asks in a separate step.
10. **Test-only cargo feature `share-for-test`** in `yew-core`: opens `Wallet::set_share_from_for_test`, `set_pq_terms_for_test`, `set_fee_reference_for_test` to the tests of `yew-cli` and `yew-web-core` (dev-dependencies). `cargo tree -e normal,features` shows it in neither crate's normal build. `nothing_shares_without_the_test_hook` reads the three manifests. A `cargo test --workspace` builds the core with it; the hook does nothing unless a test sets it.
11. **Test-only hook in `finish_to_sapling`** (`#[cfg(test)] tests::tampered`), for F20.
12. **`pq_shared::verify_leader` is now `pub`** (one word), for yewd. A comment was added in `sign_group`. No other line of `pq_shared.rs` changed.
13. **Existing tests changed because a finding reverses them:**
    - `api::tests::a_refused_shared_send_is_kept_rebuilt_under_its_id`: replaced by three end-to-end tests and one of the helper (the dry-run case and "a flagged rebuild is not kept" are reversed).
    - `pq_send::tests::a_refused_shared_send_is_rebuilt_alone`, `a_refusal_is_answered_with_the_rebuild`, `every_shell_rebuilds_a_refused_shared_send`: new refusal text, no dry-run case, new helper names.
    - `any_to_any::tests::a_shared_plan_counts_one_signature`: 3,801 outputs are now refused for a shared plan too.
    - `yew-cli` `a_refused_shared_send_is_rebuilt_once`: shares through the test hook, no longer by a hand-set flag.
    - yewd `shared_members_are_signed_inputs`: split into `shared_members_are_left_unsigned` and `completeness_verifies_the_leader_of_a_shared_signature`. `signrawtransaction_leaves_a_shared_member_empty` now expects `complete: false` for its made-up leader.
    - `pq_send::build_sharing_for_test` and `rebuild_refused`, `rebuilt_notice`: removed (`answer_refusal`, `Rebuilt::notice`).
14. **F9 is answered, not changed.**
15. **A local `web/core-wasm/webdriver.json`** (Chrome binary and flags for this container) was used for the Chrome runs. It is not committed.

## Rebase notes

Not rebased. `b7/core-forms` (head `99862339`) narrowed `pq::pqpkh_of` to OP_1 or OP_2 and added `pq::pq_coin_of` for OP_1..OP_3. This branch was cut when `pqpkh_of` was the wide form. Places of this branch (lines at the code head):

Depend on the wide form; must call `pq_coin_of` after the rebase:

- `core/src/pq_shared.rs:69`, `compute`: which coins can have a role. The node groups scheme 3 too (`IsPQCoin`). With the narrow form Bonsai leaders and members get no role, and `shared::case_vectors` and `vectors::shared_and_combined_vectors_are_read` fail.
- `core/src/pq_shared.rs:198`, `verify_leader`: a Bonsai leader is refused either way. Wide: "the signature does not verify". Narrow: "the coin is not post-quantum". Keep it in step with `compute`.
- `core/src/pq_shared.rs:220`, `group_input_bytes`: a Bonsai script gives `PqError::Scheme(3)` with the wide form, `Scheme(0)` with the narrow one. `core/tests/shared.rs:450` (`group_bytes`) asserts `Scheme(3)`.
- `core/tests/shared.rs:123`, `case_vectors`: `coin.unwrap()` on a leader; Bonsai leaders are in the vectors.
- `core/tests/vectors.rs:1346`, `shared_and_combined_vectors_are_read`: counts Bonsai coins and asserts `coin.is_some()` for every leader and member.

Depend on it through `compute` or `verify_leader` (no call of their own to change):

- `core/src/tx.rs:674`, `check_shared_script_sig_sizes`.
- `core/src/build/pq_send.rs:960`, `check_signed_locally`; `:656`, `:802`, `pq_shared::verify`.
- `core/src/build/hybrid.rs:605`, `sign_hybrid_shared`.
- `core/src/build/any_to_any.rs:237`, `shared_shape_size`, through `group_input_bytes`.
- `yewd/wallet/src/send.rs:981` and `:993`, `shared_members`.

Use `pqpkh_of` but do not depend on the wide form (own coins of scheme 1 or 2, or a filter that only gets narrower):

- `core/src/build/pq_send.rs:968`, `check_signed_locally`.
- `core/tests/shared.rs:167`, `leader_holds`; `:187`, `verify_agrees_with_the_node` (its Bonsai clause becomes dead).

The other calls of `pqpkh_of` in files this branch touches are older than the branch (`any_to_any.rs:192, 202, 311, 621`, `tx.rs:68`, `wallet.rs:649, 708`, `api.rs:2414`, `web/core-wasm/src/lib.rs:1350`, yewd `send.rs:170, 241, 1072`, `lockfrom.rs:157`): they are `b7/core-forms`' to decide.

## Limits

- Nothing shares on any network. Every test that shares gives the height itself.
- The end-to-end test of the app (lead decision b) is of the Rust api (`pq_confirm`, the body of both exported calls) against a stand-in server. The Dart screens are tested over a fake of that api, which holds the core's rules by hand.
- The browser's exported `confirm` and `confirm_rebuilt` need an open session and a server. Their parts (`take_pq`, `pq_send_refused`, `rebuilt_info`) run in Chrome through `PqPreviewsForTest`; that the exports call them, and with the connection's tip, is a source test (`every_shell_rebuilds_a_refused_shared_send`). The page tests run over `MockCore`, which holds the core's rules by hand.
- The CLI's loop is tested by its parts and by a source-order test. No test drives `send_pq` against a server.
- yewd verifies a leader only where no node does. `signrawtransaction` still leaves a member unsigned on the leader's last byte alone.
- A wallet that was refused once shares no more until it is opened again, also on another server.
- The notice is English text built in the core. The Dart dialog and the page card add their own lines from the numbers.

## Not verified

- No node, no lightwalletd, no devnet. The refusal text is from the node's source. How lightwalletd-dd hands it on (`errorCode`, the `"64: "` prefix in `errorMessage`) was not read in its source: `boyfromcave/lightwalletd` was not named in the task. The match takes the reason with or without a numeric prefix.
- The node was not built. An older node that does not know shared signatures at all would refuse with a script error, which is now shown as it is and not rebuilt.
- Browser: `web/scripts/build-release.sh`, `verify-bundle.sh` and `tsc` over the built module (no wasm-pack here; `tsc --noEmit` reports only the missing generated module `src/wasm/yew_web_core.js`). `tests/web.rs` and `tests/harden.rs` need a gateway and a funded node.
- App: macOS, iOS and Android builds. `flutter analyze` and `flutter test` ran on Linux.
- `scripts/check-proto-pin.sh` (no lightwalletd-dd checkout), `scripts/audit.sh`, the devnet suites, GitHub CI.
- yewd: only `yewd-wallet`'s tests. The other yewd crates were linted, not tested.
- Bonsai signatures (scheme 3 cannot be verified in this build).
