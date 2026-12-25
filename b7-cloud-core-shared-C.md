CHANGES NEEDED 43d93085dae059f32c1b27654a16c8297c8c3112

Re-read C of `b7/core-shared`, diff `123784236..43d93085`, read in full.
Lead decisions a to d are implemented. I could not get a rebuilt send out without its second confirmation in the app, the browser or the CLI.
One finding blocks (New findings, 1): in the CLI, a refused send that cannot be signed again is a dead end, and the text tells the user to do something that cannot work. It is the CLI part of B1 and A10, not closed, and the new coin rule of this fix round makes it easier to reach.
No network has a first-use height for shared signatures, so no user can reach it today. The earlier reviews held their findings to the same condition.

## Decisions a to d

**(a) No rebuilt send without a new confirmation: implemented.**
- Core: a rebuild is its own kind, `Preview::PqRebuilt`. `require_rebuilt_fee` (`core/src/build/pq_send.rs:367`) needs the rebuild's own fee.
- App: `pq_confirm` (`core/src/api.rs:2824`) answers the first confirm's call with `SendRebuilt` and sends nothing.
- Browser: `take_pq` (`web/core-wasm/src/lib.rs:130`) does the same.
- CLI: `send_pq` (`core/cli/src/main.rs:268`) prints the new preview and the notice, then `confirm_rebuilt` (`:325`) wants `yes`, or a `--rebuilt-fee` that covers the new fee.
- The notice (`pq_send.rs:323`) names both fees, and amount, change, coins and expiry where they changed.
- The unusual-fee acknowledgement holds the txid, so the first one never passes for the rebuild. The CLI reads it anew in each turn (`main.rs:280`), after printing the note.
- There are three callers of `pq_send::broadcast`, one per shell. Each is behind this check.
- My attempts:
  - App screen: the first slider fired three times at once. Three `pqSendConfirm` calls, no `pqSendConfirmRebuilt`.
  - App screen: a second unusual-fee dialog, opened before the refusal and accepted after it. The screen does call `pqSendConfirmRebuilt` with the new fee and the first acknowledgement. The core's rule refuses it. Nothing is sent. See Follow-ups, 1.
  - Browser send screen: the first slider fired again and `confirm()` called twice more while the first call ran, then the old slider again. 0 broadcasts, the notice is shown. One slide on the new slider: 1 broadcast.
  - CLI: every way to `broadcast` goes through the loop in `send_pq`. End of input, an empty line, `y`, `YES`, and a flag with the first fee or the new fee less 1 all stop the run (the branch's test, run here; faults L1 and L2 show that it bites). `--rebuilt-fee` is parsed before the first broadcast, so a bad value sends nothing.

**(b) The app's second confirmation, end to end: implemented and tested.** `the_second_confirm_sends_the_rebuild_under_the_same_id` (`core/src/api.rs:5201`) runs `pq_confirm` over a real HTTP/2 connection to a stand-in server: refusal, the first call again (nothing sent), three wrong fees (nothing sent), then the right fee (second transaction, one signature per input, same coins). The screens are in `app/test/send_test.dart` and `mining_rewards_test.dart`, over a fake api. The send screen keeps the id and shows a new slider (`app/lib/screens/send.dart:232-250`). My attempt: fault A1 below lets the first call through. The end-to-end test fails on it.

**(c) Only the node's own refusal counts: implemented.** `is_shared_not_yet` (`pq_send.rs:231`) takes the reason alone, or after a decimal code and `": "`, and only from `SendRejected`. I checked the path in the sources: ycash6 `55f5f42b` `src/policy/pqfeatures.cpp:50`, `src/main.cpp:2300-2301`, `src/rpc/rawtransaction.cpp:1414` give `-26` and `64: pq-shared-signature-not-yet`. lightwalletd at `proto/PIN` (`frontend/service.go:410-414`) splits at the first colon only, so the message arrives in that form. The relay rule is called nowhere under `src/rpc`, so a dry run cannot give it. My attempt: a match by `contains` (fault C1) is caught.

**(d) The browser half has behaviour tests: implemented.** `web/core-wasm/tests/shared.rs`: 4 tests, run here in headless Chrome, 4 passed. `web/tests/rebuilt.test.ts`: 9 tests, passed. My attempt: `confirm` made to take a rebuilt send (fault WA) fails two of the four. Limits: CI does not run the first file, and no test draws the send screen with a rebuilt send. See Follow-ups, 2 and 3.

## Findings table

| Finding | State | Evidence |
|---|---|---|
| A1 CLI sends the rebuild unasked | closed | `main.rs:268-300`, `:325`; faults L1, L2 caught |
| A2 app: second confirm cannot happen | closed | `api.rs:2824`, `send.dart:232-250`, `mining_rewards.dart:137-196`; end-to-end test |
| A3 any refusal counts | closed | `pq_send.rs:231-252`; fault C1 caught; the server's words are in the notice |
| A4 no test of a rebuilt reward move or Sapling send | closed | `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were`, `a_refused_send_to_sapling_is_rebuilt_as_one` |
| A5 browser copy has no test | closed | `core-wasm/tests/shared.rs`, run |
| A6 unknown coin untested | closed | `an_unknown_coin_or_another_version_group_has_no_group` |
| A7 sigops per group | closed | counts every input, `any_to_any.rs:674-677`; same as the node's count |
| A8 `verify` stricter than the node | closed differently, sound | not changed; the wallet writes no such scriptSig; both cases pinned in a test |
| A9 yewd trusts the byte 0x11 | closed | the leader is verified where yewd's word is final, `yewd/wallet/src/send.rs:936` |
| A10 no rebuild when the coins do not cover the fee | **not closed in the CLI**; closed in app and browser | New findings, 1 |
| B1 app and reward cards lose the id; dead end when the rebuild fails | id: closed. Dead end: closed in app and browser, **not closed in the CLI** | New findings, 1 |
| B2 rebuild differs, notice names only the fee | closed | only the refused send's coins, `pq_send.rs:271`; notice `:323`; faults C3, C4 caught |
| B3 any refusal counts | closed | as A3 |
| B4 CLI pays a flagged fee unasked | closed | the note is printed, then `yes` or the flag |
| B5 rules without a test | closed | P3, P4, P6, P7, P8, I3, I4, H2, C1, S1, S2 each have a test now; I read them and planted C1 to C5 again in my own form |
| B6 browser half untested | closed | as A5; the decision is in the core (`answer_refusal`) |
| B7 height overflow | closed | `pq_send.rs:486`; `a_height_out_of_range_builds_nothing` |
| B8 "Nothing was sent" | closed | the notice says the server refused it and the new send is not sent yet |
| B9 yewd: unknown coin as value 0 | closed | value -1; `signrawtransaction_gives_no_role_beside_an_unknown_coin` |
| B10 yewd: leader not verified | closed | as A9 |
| B11 second checks no test sees | closed differently, sound | S9, P9, P11 carry a comment; P10 has a test that changes the bytes |

## New findings

1. **should, blocks.** `core/cli/src/main.rs:302-319` with `core/src/build/pq_send.rs:271`, `:421-424` and `core/src/wallet.rs:740`. **CLI: a refused send whose coins do not cover the higher fee can never be sent, and the text says the opposite.**
   - The error ends "Start the send again: it will be signed coin by coin, at a higher fee." The memory of the refusal is a flag in the open wallet. A CLI run is one process, so the next run has forgotten it. It shares again, picks the same coins (largest first, a fixed order) and is refused again.
   - It is not only the case of too little money. Since this round the rebuild may use the refused send's coins only. A wallet with plenty of other coins stops here too. Before this round the rebuild could add a coin.
   - Reproduce: a CLI unit test with ten SLH-DSA coins of 0.01 YEC at one address, rate 100, amount 2,960,000 zat, `set_share_from_for_test(Some(0))`, the wallet opened anew for each run as `main` does, refusal `64: pq-shared-signature-not-yet`. Run 1: shared, 3 coins, fee 27,000, change 13,000, then "Insufficient transparent funds, have 0.03, need 0.0304 ... Start the send again". The wallet holds 0.10 YEC. Run 2: the same, word for word. In the same open wallet, as in the app, the next preview is right: not shared, 4 coins, fee 106,500.
   - `--rebuilt-fee` does not help, since there is no rebuild. The only way out is to guess another amount.
   - Wanted: in the same run, after `NotRebuilt`, build the send again from all coins (the wallet no longer shares), print it and ask with the same confirmation, which must name its fee. Since that send may then spend other coins, keep the rule that it shares at least one coin with the refused send. Or add a flag that does not share, and name it in the text. In both cases a test that opens the wallet twice.

## Faults planted

Mine, one at a time, in a scratch copy. The Rust faults C, A and L sat behind a switch in one build, one switched on per run; with none on, all selected tests passed. The branch was never changed.

| # | Fault | Caught by |
|---|---|---|
| C1 | the node's reason matched by `contains` | `only_the_nodes_own_refusal_is_rebuilt` |
| C2 | the refusal is not remembered | `a_rebuild_takes_no_other_coin`, `a_refusal_is_answered_with_the_rebuild`, `another_refusal_is_shown_as_it_is_and_nothing_is_rebuilt` |
| C3 | the rebuild may select any coin | `a_rebuild_takes_no_other_coin`, `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` |
| C4 | the notice leaves out a changed amount | `reward_moves_and_sapling_sends_are_rebuilt_as_what_they_were` |
| C5 | any named fee confirms the rebuild | `the_second_confirm_sends_the_rebuild_under_the_same_id`, `a_refusal_is_answered_with_the_rebuild` |
| A1 | app: the first confirm's call sends a rebuild | `the_second_confirm_sends_the_rebuild_under_the_same_id` |
| A2 | app: the rebuild's unusual fee needs no acknowledgement | `a_flagged_rebuild_needs_its_own_acknowledgement` |
| L1 | CLI: `--rebuilt-fee` with any value confirms | `a_rebuilt_send_needs_a_new_confirmation` |
| L2 | CLI: any typed line confirms | `a_rebuilt_send_needs_a_new_confirmation` |
| L3 | CLI: the unusual-fee note is not printed | **none** |
| WA | browser module: `confirm` takes a rebuilt send | `a_refused_shared_send_is_kept_rebuilt_and_taken_only_by_its_fee`, `a_flagged_rebuild_is_kept_and_needs_its_own_acknowledgement` |
| W1 | browser send screen: the notice card is not drawn | **none** |
| W2 | browser: the first fee's acceptance is carried over | `rebuilt.test.ts`, 1 test |
| W3 | browser: the rebuild is sent at once | `rebuilt.test.ts`, 3 tests |
| W4 | browser: the new slider keeps the first label | **none** |
| W5 | browser reward card: the rebuild is sent at once | `rebuilt.test.ts`, 3 tests |
| W6 | browser: every refusal is read as `rebuilt` | `rebuilt.test.ts`, 1 test |
| W7 | browser: slider on before the rebuilt send's unusual fee is accepted | **none** (the view model still refuses) |
| D1 | app: the rebuild is sent at once | `send_test.dart`, 3 tests |
| D2 | app: the slider has no key of its own | **none** |
| D3 | app: the notice is not drawn | `send_test.dart`, 3 tests |
| D4 | app reward dialog: Cancel is ignored | `mining_rewards_test.dart`, 1 test |
| D5 | app reward dialog: the unusual fee is acknowledged without its dialog | **none** |

## Follow-ups

These do not block. The code is right in each unless said otherwise.

1. nit `app/lib/screens/send.dart:232-235`. `_rebuilt` and the fee are read after the fee dialog closes. A dialog opened for the first send can so end in a `pqSendConfirmRebuilt` call that names a fee the user did not see. Only the core's acknowledgement check stops it, and the rebuilt send is then dropped from the screen. Read both before the dialog.
2. `web/src/screens/send.ts:46-48`. No test draws the send screen with a rebuilt send: W1, W4 and W7 survive. The test calls `pqRebuiltCard` directly. My own probe over `renderSend` shows that the screen is right.
3. `web/core-wasm/tests/shared.rs` runs neither in `ci.yml` nor by default in `web/scripts/test-core-wasm.sh:78` (`TESTS` is `web harden`). It needs no server, so CI can run it.
4. `app/lib/widgets/mining_rewards.dart:186-190`: no test for the unusual fee of a rebuilt reward move (D5).
5. `app/lib/screens/send.dart:462`: no test needs the slider's own key (D2).
6. `core/cli/src/main.rs:331-333`: no test that the note of an unusual fee is printed before the CLI asks (L3).
7. nit `web/src/vm/home.ts:157-163`: the button "Move at the new fee" stays on while the call runs. A second click asks for an id that is gone, and "This preview is no longer valid" can replace the note that the move was sent. The first confirm has had the same flaw since before this round.
8. nit: doc comments now sit on the wrong item: `app/lib/widgets/preview_card.dart:145-151` (the text of `PqSendPreviewCard` is on `PqRebuiltNotice`), `web/src/screens/home.ts:15-19`, `web/src/screens/send.ts:57-60`.
9. nit `yewd/wallet/src/send.rs:936`: a Bonsai leader cannot be verified in this build, so where no node verifies such a transaction is now reported not complete. That is the safe side.

## What ran

At the head, on Linux:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` (root, `yewd`, `web/core-wasm`) | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (root) | clean |
| `cargo test --workspace --locked --no-fail-fast` (root), with the Sapling parameters | 421 passed, 0 failed, 20 ignored (core library 327) |
| the same clippy in `yewd` | clean |
| `cargo test --workspace --locked --no-fail-fast` in `yewd` | 375 passed, 1 failed: `a_pre_d9_book_opens_rewritten_also_read_only`, only because the tests ran as root (next row) |
| that test file again without root's right to write to a read-only directory | 9 passed, 0 failed |
| `scripts/check-keys-only.sh` | ok, 45 tests passed |
| `check-proto-pin`, `check-node-vectors`, `check-testnet-profiles`, `check-deps`, `check-licenses`, `check-app-imports`, `check-trust-text` | ok (`check-trust-text` skips one part without `ycash-dd` beside the repository) |
| web: `npm ci`, `check-web-imports.sh`, `npx vitest run` | 108 passed |
| web: `wasm-pack build --release` (0.15.0, clang 18), `tsc --noEmit`, `vite build` | all pass, built once |
| `web/core-wasm/tests/shared.rs`, release, headless Chrome | 4 passed |
| app: `flutter analyze`, `flutter test` (Flutter 3.47.5) | no issues; 117 passed |
| `scripts/gen-bridge.sh` (codegen 2.13.0) | the generated files do not change |

- The root tests ran with `CARGO_PROFILE_DEV_OPT_LEVEL=2` to save time. Debug assertions and overflow checks stay on. CI uses level 0.
- The browser tests ran in release only. The debug build was stopped after more than 20 minutes in one dependency (`pasta_curves`).
- `share-for-test` is in no build without dev-dependencies (`cargo tree -e features,no-dev`, root workspace and `web/core-wasm`).
- `cargo-audit` was not run. `Cargo.lock` is not in the diff.

## Not verified

- No live node, lightwalletd or devnet. The node's and lightwalletd's sources were read, not run.
- The CLI program was not run against a server. Finding 1 was run through the CLI's own functions (`build_pq_send`, `pq_refused`) with a new wallet per run.
- macOS, iOS and Android builds. The app's tests ran on Linux.
- The reproducibility of the web bundle (two builds compared). The yewd gates that need a node.
- The fix report's own fault tables were not repeated.
