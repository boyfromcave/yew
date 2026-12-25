1790207f0711ec46694246eb680f6d2f13d373db

# Fix round 2: `b7/core-shared` (yew core, shared post-quantum signatures)

- Code head: `1790207f0711ec46694246eb680f6d2f13d373db` on `b7/core-shared`. One commit on `43d93085`, pushed once, fast-forward. No rebase.
- This file: the only change of one commit on that head, on `b7r/core-shared-fix2-report`.
- Answers `core-shared-C.md` (re-read C): New findings 1, and the follow-ups that are tests or text.
- No pull request. No comment. No switch flipped. `Network::pq_first_use_height` and `core/src/params.rs` are not in the diff.
- Standing decisions kept: nothing built again is broadcast without a new confirmation; only the node's own refusal (`pq-shared-signature-not-yet`) leads there.

## Findings

| Finding | Fix (file:line at the code head) | Test | Fault caught |
|---|---|---|---|
| C, New findings 1 (blocking). CLI: a refused shared send whose coins cannot be signed again is a dead end; the text names a step that cannot work in a new run. | `core/cli/src/main.rs:348`: `NotRebuilt` no longer ends the run with the core's text. `built_anew` (`:359`) builds the send once more from all coins in the same run (the wallet shares no more by then), through the command's own builder (`:759` `pq-send`, `:791` `reward-move`). It is offered only if it shares no signature and spends a coin of the refused send. It prints what happened to the refused send and how many coins are new, then the loop (`send_loop`, `:298`) prints the preview and the notice and asks as for a rebuilt send (`confirm_rebuilt`, `:404`: `yes`, or `--rebuilt-fee` covering the fee). Where no coins can carry the send, the error gives the server's words, says nothing was sent and the coins are not spent and not locked, and gives the builder's real reason. It names no step. | `yew-cli`: `a_refused_send_that_cannot_be_signed_again_is_built_anew_in_the_same_run` (drives `send_loop` over a wallet file opened anew for each of four runs: `no` sends nothing; `yes` sends the 4-coin send; `--rebuilt-fee <fee>` as the "not sent" text names sends it; a lower flag sends nothing). `a_send_no_coins_can_carry_ends_with_true_text` (two runs, 3 coins). `a_send_built_anew_spends_a_coin_of_the_refused_send`. | F1, F2, F4 |
| C, Follow-up 6 (fault L3). No test that the unusual-fee note is printed before the CLI asks. | Test only. `confirm_rebuilt` and `print_pq_preview` now write to a given output, so a test can read it. | `yew-cli`: `the_unusual_fee_note_is_printed_before_the_question` | F3 |
| C, Follow-up 2 (faults W1, W4, W7). No test draws the browser send screen with a rebuilt send. | Test only. | `web/tests/rebuilt.test.ts:95`, "the send screen draws the notice above the rebuilt send, …" | W1, W4, W7 |
| C, Follow-up 8. Doc comments on the wrong item. | Text only: moved to `PqSendPreviewCard` (`app/lib/widgets/preview_card.dart`), `rewardsCard` (`web/src/screens/home.ts`), `pqPreviewCard` (`web/src/screens/send.ts`). | none (comments) | none |

## Faults planted

One at a time in the source, test run, file restored (`cmp` with the saved copy; committed after).

| Id | Fault | Caught by |
|---|---|---|
| F1 | `NotRebuilt` answered with the core's text again (the state before this round) | `a_refused_send_that_cannot_be_signed_again_is_built_anew_in_the_same_run`, `a_send_no_coins_can_carry_ends_with_true_text` (2 failed, 1 passed of the 3 run) |
| F2 | a send built anew needs no coin of the refused send | `a_send_built_anew_spends_a_coin_of_the_refused_send` |
| F3 | the unusual-fee note is not printed (C's L3) | `the_unusual_fee_note_is_printed_before_the_question` |
| F4 | the loop does not ask before it sends again | `a_refused_send_that_cannot_be_signed_again_is_built_anew_in_the_same_run`, `the_send_loop_asks_before_the_second_broadcast` |
| W1 | browser send screen: the notice card is not drawn | the new `rebuilt.test.ts` test |
| W4 | browser: the new slider keeps the first label | the same |
| W7 | browser: the slider is on before the rebuilt send's unusual fee is accepted | the same |

## What ran

At the code head, Linux x86_64, Rust 1.92.0, protoc 3.21.12, the Sapling parameters from `scripts/fetch-zcash-params.sh`. Commands as `.github/workflows/ci.yml`, job `core-linux`.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | clean |
| `YEW_SAPLING_PARAMS=~/.zcash-params cargo test --workspace --locked --no-fail-fast` (opt level 0, as CI) | **425 passed, 0 failed, 20 ignored**. `yew-core` library 327; `yew-cli` 7 (3 before); attestor 4. 421 before this round |
| `cargo test -p yew-cli --locked` | 7 passed, 64 to 76 s |
| web: `npm ci`, `npx vitest run` | 109 passed in 10 files (`rebuilt.test.ts` 10; 108 before) |
| web: `scripts/check-web-imports.sh` | ok |
| fault runs | 7 of 7 caught |

## Pull request text

**Title:** core: shared post-quantum signatures, fix round 2 (the CLI's way out of a refused send)

### Summary

A shared send the server refuses is signed again, coin by coin, from its own coins and confirmed anew. When those coins do not cover the higher fee there is no such rebuild. The app and the browser then show the next preview, which no longer shares. The CLI could not: a run is one process, the next run shares again and is refused again, and its text said "Start the send again". Now the same run builds the send again from all coins, shows it and asks before it sends.

### What changed

- `core/cli/src/main.rs`
  - `send_pq` hands the core's `broadcast` to `send_loop`, which holds the loop and takes its input, output and sender as arguments. Behaviour of the first send and of a rebuilt send is as before.
  - `pq_refused`: on `NotRebuilt` it calls `built_anew` in place of returning the core's text.
  - `built_anew`: calls the command's builder again (`pq-send`: `build_pq_send` or `build_pq_to_sapling`; `reward-move`: `build_pq_reward_move`). The result must share no signature and spend at least one coin of the refused send, so a server that kept the refused one cannot have both mined. It prints: "The refused send could not be signed again from its own N coins, each coin by itself. It was undone: its coins are not spent and not locked. The send below was built from all coins of the address: M coins, K of them not in the refused send." The loop then prints the preview and the core's notice (the server's words, fee, change and coin count against the first) and asks: `yes`, or `--rebuilt-fee <zat>` that covers the fee.
  - No such send: "The server refused the send: <its words>. It does not accept one signature for several coins of an address yet. Nothing was sent: the refused send was undone, its coins are not spent and not locked. With one signature per coin the send cannot be made: <the builder's reason>".
  - `confirm_rebuilt`, `print_pq_preview`: write to a given output.
- `core/src/build/pq_send.rs`: test only. `every_shell_rebuilds_a_refused_shared_send` follows the CLI's call into `send_loop`.
- `web/tests/rebuilt.test.ts`: one test over `renderSend`.
- Three doc comments moved (app, web).
- No change to the core's rules, to `api.rs`, to the browser module or to yewd.

### Tests

- `a_refused_send_that_cannot_be_signed_again_is_built_anew_in_the_same_run`: ten FN-DSA-512 coins of 0.01 YEC in a wallet file, 2,990,000 zat, a stand-in sender that refuses every shared send with `64: pq-shared-signature-not-yet`. Each run opens the file anew and knows of no refusal. Run 1, `no`: one send reached the server, the text is printed in order, the run ends "not sent: … --rebuilt-fee <fee>". Run 2, `yes`: same text, the 4-coin send goes out, same amount, it holds all 3 refused coins. Run 3, `--rebuilt-fee <fee>`: sent. Run 4, the flag less 1: nothing more sent.
- `a_send_no_coins_can_carry_ends_with_true_text`: 3 coins; two runs end with the same true text, nothing offered, no step named.
- `a_send_built_anew_spends_a_coin_of_the_refused_send`: a send with no common coin, with no coin, or that shares is refused.
- `the_unusual_fee_note_is_printed_before_the_question`.
- `rebuilt.test.ts`: the send screen with a rebuilt send.
- 425 passed, 0 failed, 20 ignored in the workspace; clippy clean with warnings denied; vitest 109 passed.

### Faults

F1 to F4 and W1, W4, W7 above: 7 planted, 7 caught.

### Deviations

1. The CLI's loop moved from `send_pq` into `send_loop` so that a test can run it. The sender is an async closure; `send_pq` is the only place that makes one.
2. Existing tests changed to follow that move: `the_send_loop_asks_before_the_second_broadcast` (reads `send_loop`), `every_shell_rebuilds_a_refused_shared_send` (the CLI's helper is looked for in `send_loop`; the count of one broadcast per file is unchanged), and the calls of `pq_refused` and `confirm_rebuilt` in two tests (new arguments).
3. C's reproduction used SLH-DSA coins. The new file tests use FN-DSA-512 coins: with SLH-DSA the test took 162 s in a debug build. The rule under test does not depend on the scheme. Amount 2,990,000 in place of 2,960,000 for the same reason (Falcon's fees are lower).
4. A send built anew is confirmed through the core's `Rebuilt` and `require_rebuilt_fee`, so one rule covers both. Its notice says "signed again, each coin by itself"; the line printed before it says the coins are not the same.
5. When no coins can carry the send, the text names no next step. The builder's reason (for example the shortfall over all coins) is the guide.
6. The core's `NotRebuilt` text ("Start the send again…") is unchanged. It is true for the app and the browser, which keep the wallet open. The CLI no longer prints it.
7. protoc and the Sapling parameters were installed here as CI installs them.

### Follow-ups

From C, not done, with the reason:

1. `app/lib/screens/send.dart:232-235` (read `_rebuilt` and the fee before the dialog): a behaviour change in the app.
3. `web/core-wasm/tests/shared.rs` in CI: a change to `ci.yml` and `test-core-wasm.sh`, and to the web job's time. Not run here (no wasm-pack; the debug build took C more than 20 minutes).
4. `app/lib/widgets/mining_rewards.dart:186-190` (test for D5) and 5. `app/lib/screens/send.dart:462` (test for D2): tests only, but Flutter is not on this machine, so they could not be run.
7. `web/src/vm/home.ts:157-163` (button stays on): a behaviour change.
9. `yewd/wallet/src/send.rs:936`: nothing to do, the safe side.

New:

- The test's sender is a stand-in. That a real refusal leaves the coins unlocked is `mint::send_recorded`'s undo in the core, not shown again by the CLI tests.
- The CLI still forgets a refusal between runs: every run with a shared send is refused once and asks once. Storing the refusal would be a behaviour change of the wallet.

### Not verified

See below.

## Not verified

- No node, no lightwalletd, no devnet. `yew-cli` was not run against a server; `send_loop` ran with a stand-in sender, `send_pq` (terminal and the core's `broadcast`) only compiled.
- `reward-move` and a send to Sapling through `built_anew`: the same code path, no test of their own.
- App: `flutter analyze`, `flutter test` (no Flutter here). The app change is one moved comment.
- Web: `tsc`, the wasm build, the Chrome tests of `web/core-wasm`, the bundle. The web source change is two moved comments.
- yewd: not in the diff, not run.
- The other CI gates (`check-proto-pin`, `check-node-vectors`, `check-testnet-profiles`, `check-deps`, `check-keys-only`, `check-licenses`, `cargo audit`), macOS, GitHub CI. No dependency and no manifest changed.
