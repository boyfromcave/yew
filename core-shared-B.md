CHANGES NEEDED

Reviewed head: 123784236a660e5c639feb6bbefcc105cff8847c (branch b7/core-shared, diff 2f287fe..HEAD only).
Reviewer B: adversarial inputs and planted faults.

No blocker. 6 should findings, 5 nits. Every network's first-use height for shared signatures is still `None`
(`core/src/params.rs:689`), so none of this is reachable by a user today. Findings 1 to 4 must be closed before a height is set.

No path was found that pays twice: a rebuild must spend a coin of the refused send, so both cannot be mined.
No path was found that sends an empty scriptSig without a leader. The roles match the node's `ComputePQShared`.

## Findings

### Should

1. **App: the rebuilt send cannot be confirmed, and every new try shares again.**
   `app/lib/screens/send.dart:236-242`, `app/lib/widgets/mining_rewards.dart:117-127`, `web/src/vm/home.ts:145-146`; the notice is `core/src/build/pq_send.rs:290`.
   The core keeps the rebuild under the old preview id and says "Confirm again to send it".
   The app's send screen sets `_pq = null` on any error. The app's reward dialog is closed. The browser's reward card sets `rewardPreview: null`. The id is lost.
   The user can only start a new preview. It shares again and is refused again.
   Input: a first-use height that is reached, two coins at one address, a server that answers -26 `pq-shared-signature-not-yet`.
   Result: that address cannot send from these three screens, for as long as the server refuses.
   Only the browser's send screen keeps its preview.
   The same dead end holds in every shell when the rebuild fails or its fee is flagged: the refusal is returned and the next preview shares again.
   Input: 60 SLH-DSA coins of 0.01 YEC, send 0.594. The shared send is 10,507 bytes. The rebuild fails: "Insufficient transparent funds, have 0.60, need 0.609965". The user sees only the server's text.
   Wanted: remember the refusal, so that the next preview does not share; or let the shells show the rebuild.

2. **The rebuild can differ from the preview, and the notice names only the fee.**
   `core/src/build/pq_send.rs:245-268` and `:290-298`.
   `rebuild_alone` selects coins again. It asks for one coin in common, nothing more. A reward move also computes its amount again.
   Input, run as a probe: three rewards of 0.01 YEC, preview shared, then one more reward of 9 YEC is in the coin list, then a refusal.
   Result: the amount goes from 0.02993 to 9.02977 YEC and the inputs from 3 to 4. The notice says only "the fee is 0.00023 YEC instead of 0.00007 YEC".
   A server controls both the coin list and the refusal. The money still goes to the address of the preview.
   In the browser's send screen the card still shows the old fee, inputs and txid above the button that sends the rebuild.
   Wanted: refuse the rebuild if the amount grows or if it spends a coin the preview did not show; or name amount, inputs and fee.

3. **Any refusal counts as "this server does not take shared signatures".**
   `core/src/build/pq_send.rs:232-240`.
   Neither the code nor the text is looked at. Texts run as probes, all rebuilt with the same notice:
   `tx-expiring-soon`, `18: bad-txns-inputs-spent`, `txn-already-in-mempool`, `insufficient fee`, and the empty text.
   The app and the browser then replace the true reason by "the server does not accept one signature for several coins of an address yet". That is false for each of these.
   An expired or reorganised preview is revived this way, with a new expiry height, where before it was dead.
   For `txn-already-in-mempool`, "Nothing was sent" is false too: the first send is on its way.
   The node has one text for this case: `pq-shared-signature-not-yet` (ycash6 `src/policy/pqfeatures.cpp:49`).
   Wanted: show the server's own text beside the notice, and use the "not yet" wording only for that text.
   The match need not be trusted for safety: the coin in common gives that.

4. **CLI: a refusal makes it pay a higher fee, a flagged one included, without asking.**
   `core/cli/src/main.rs:265-283`.
   `send_pq` prints the new preview and sends it at once. It passes the rebuild's own `fee_guard.ack` back by itself.
   The app and the browser do not keep a rebuild with a flagged fee (`core/src/api.rs:2815`). The CLI has no such rule.
   Input: a server that refuses any shared send. Ten SLH-DSA coins: the fee goes from 28,000 to 239,500 zat at rate 100, to 719,360 at rate 10,000 and 2,877,440 at rate 40,000. The rate is the server's too.
   These three fees were not flagged in the probe, whose wallet had no price reference. That a flagged one goes out as well is by reading.
   The build's fee cap bounds the loss.
   Wanted: stop when the rebuild's fee is flagged and the first one was not.

5. **Rules that no test defends.** Each fault below was planted and all tests run against it passed (see the fault table).
   - `pq_send.rs:234-239`: a timeout or a lost reply taken as a refusal (P3), and any gate error taken as one (P4). P3 is the rule that keeps "Nothing was sent" true after an unknown outcome. The tests use only `WalletError::Other` for that case, which is not what a timeout gives. Add `NetError::Status` with `DeadlineExceeded` and `Unavailable`.
   - `pq_send.rs:255`: a refused reward move rebuilt as a reward move (P7). No test rebuilds a reward move or a send to Sapling at all; `api.rs`'s Sapling side can be dropped as well (I4).
   - `pq_send.rs:259`: the amount-bumped mark (P6).
   - `pq_send.rs:256-258` and `api.rs:2781`: the rebuild uses the present tip, not that of the refused preview (P8, I3).
   - `hybrid.rs:600`, the call in `sign_hybrid_shared`: the Sapling part was prepared under the same branch (H2).
   - `core/cli/src/main.rs:279`: the CLI prints the rebuild before it sends it (C1).
   - `pq_shared.rs:57-65`: a missing coin (value -1) and a foreign version group give no group (S1, S2). Both are node rules.

6. **The browser's half has no test of its behaviour.**
   `web/core-wasm/src/lib.rs:95-124`, `:1955-1962`.
   The one test (`every_shell_rebuilds_a_refused_shared_send`) looks for two strings in the source.
   It passes when a flagged rebuild is kept (W1), when the rebuild is not kept but the notice still says "Confirm again" (W2), and when the rebuild is made at tip 0 (W3).
   The logic is a copy of `api.rs`'s. Wanted: move the decision (keep or not, and which text) into the core, so that one native test covers both.

### Nit

7. `core/src/build/pq_send.rs:370`, `:436`: `tip + 1` on the server's height. `pq_send_confirm` reconnects without a sync (`api.rs:1491`), so the tip of the rebuild can be a height only claimed.
   Input: height `u64::MAX`: overflow panic in a debug build, wrap to 0 in release. Height 400,000,000: the rebuild expires at 400,000,040 and the notice does not say so. Height 4,294,967,300: expiry 44.
   A preview takes its tip from the same server, so this is not a new trust. The doc comment "the last sync" is not true after a reconnect.
8. `core/src/build/pq_send.rs:293`: "Nothing was sent" is the server's word. A server can relay the first send and answer with a refusal. The rebuild then conflicts with it, so nothing is paid twice, but the text should say "the server refused it".
9. `yewd/wallet/src/send.rs:861-873`: an unknown coin is written as value 0 with an empty script. The node writes the null output (value -1), and then no input has a role.
   Input: a group beside a signed input whose coin nobody knows, on a node without a verifier: `shared_members` marks the members and the answer is `complete: true`. By reading only. Use -1.
10. `yewd/wallet/src/send.rs:960-990`: the leader's signature is not verified, only its 0x11 byte. Any 666 bytes and 0x11 give `complete: true` when the node has no verifier. The author's report says so; the doc comment "Such an input is signed" does not.
11. Second checks that can be removed with every test green: `pq_shared.rs` `sign_group`'s own verify (S9), `pq_send.rs:513` (P11), `:655` (P10), `:823` (P9). For S9, P11 and P9 another check covers the same thing. P10 is the only check of the final bytes of a send to Sapling; it needs a test that changes the bytes, or a comment that it is a second line.

## What was hunted and holds

- Two sends mined from one confirm: no. The rebuild without a coin in common is refused (P5 caught). With all coins replaced by others in the list, the probe gave no rebuild.
- A loop: no. The rebuild shares nothing, so its refusal is final (P13 caught).
- Coin locks: the undo is `send_recorded`'s, unchanged. An unknown outcome keeps the locks and is not rebuilt, by reading (`NetError::Status` is not matched), but see 5.
- Same key hash under two schemes: two groups (S10 caught). A group of 1: signed as before (P1 caught).
- An empty first input, or a signed later input: no group (S11, S12 caught).
- 100 inputs: 100 Falcon coins, shared 5,786 bytes, the rebuild 162,107 bytes and a fee of 540,000 zat, under the limits.
- Signature checks: the wallet counts 20 per group, the node still 20 per input (`src/policy/policy.cpp:451`). With 100 inputs that is 2,000 of 4,000, so the difference cannot refuse a wallet send.
- Preview ids: each shell holds its own map in memory; an id of one means nothing to another. A confirm takes the preview out first.
- yewd with inputs it does not own: they stay empty and are reported unsigned. The new refusal of an empty scriptSig (`check_script_sig_sizes`) is not on yewd's signing path.
- Indexing on outside data in the changed files: `pq_shared.rs` and `shared_members` index only after the length check in `compute`. The `expect` in `compute` cannot fail. The new slices in `Transaction::parse` are on lengths already taken. No panic found but nit 7.

## Planted faults

48 faults, one at a time (W1 to W3 together): 30 caught, 18 not. S9, P9 and P11 are covered by a second check, so no test can see them.

| # | Fault | Caught by |
|---|---|---|
| S1 | a missing coin (value -1) still groups | **none** |
| S2 | any version group may share | **none** |
| S3 | value balance not in the message | `sapling_sends_and_reward_moves_share`, `case_vectors`, `digest_vectors`, `verify_agrees_with_the_node` |
| S4 | JoinSplits hash not in the message | `digest_vectors` |
| S5 | Yugen hash not in the message | `case_vectors`, `digest_vectors`, `verify_agrees_with_the_node` |
| S6 | verify_leader: key hash not checked | `local_check_refuses_changes`, `verify_agrees_with_the_node` |
| S7 | verify_leader: 0x11 not checked | `local_check_refuses_changes`, `verify_agrees_with_the_node` |
| S8 | verify: input without a role accepted | `case_vectors`, `local_check_refuses_changes` |
| S9 | sign_group does not check its own signature | **none** |
| S10 | group size: same key hash under two schemes is one group | `group_bytes` |
| S11 | an empty first input may lead | `case_vectors`, `local_check_refuses_changes`, `shared_and_combined_vectors_are_read` |
| S12 | a signed later input stays in the group | `case_vectors`, `shared_and_combined_vectors_are_read` |
| T1 | any empty scriptSig passes the size check | `an_empty_script_sig_needs_a_group`, `case_vectors`, `local_check_refuses_changes` |
| T2 | spends hash covers the authorization signature | `case_vectors`, `digest_vectors`, `verify_agrees_with_the_node` |
| P1 | a single coin counts as shared | `one_coin_is_signed_as_before` |
| P2 | shares one block early | `sapling_sends_and_reward_moves_share`, `shares_only_from_the_first_use_height` |
| P3 | any network error (timeout, lost reply) is a refusal | **none** |
| P4 | any gate error is a refusal | **none** |
| P5 | rebuild over other coins allowed | `a_refusal_is_answered_with_the_rebuild`, `a_refused_shared_send_is_rebuilt_alone` |
| P6 | rebuild loses the amount-bumped mark | **none** |
| P7 | rebuild of a reward move as an ordinary send | **none** |
| P8 | rebuild ignores the new tip (old expiry kept) | **none** |
| P9 | local check skips the key check of every input | **none** |
| P10 | final bytes of a Sapling send not verified | **none** |
| P11 | the transparent shared send not verified after signing | **none** |
| P12 | the notice names the old fee twice | `a_refusal_is_answered_with_the_rebuild` |
| P13 | the rebuild shares again | `a_refused_shared_send_is_kept_rebuilt_under_its_id`, `a_refusal_is_answered_with_the_rebuild`, `a_refused_shared_send_is_rebuilt_alone` |
| P14 | the rebuild takes another amount | `a_refusal_is_answered_with_the_rebuild`, `a_refused_shared_send_is_rebuilt_alone` |
| P15 | a dry-run refusal is not taken as a refusal | `a_refused_shared_send_is_kept_rebuilt_under_its_id`, `a_refused_shared_send_is_rebuilt_alone` |
| A1 | sigops: one check per input in a shared plan | `a_shared_plan_counts_one_signature` |
| A2 | shared plan priced for every signature | `a_refused_shared_send_is_kept_rebuilt_under_its_id`, `a_shared_plan_counts_one_signature`, `a_refusal_is_answered_with_the_rebuild`, `a_refused_shared_send_is_rebuilt_alone`, `sapling_sends_and_reward_moves_share`, `ten_coins_share_one_signature` |
| H1 | hybrid: value balance left out of the summary | `sapling_sends_and_reward_moves_share` |
| H2 | hybrid: branch not checked for a shared send | **none** |
| H3 | hybrid: outputs hash left out | `sapling_sends_and_reward_moves_share` |
| I1 | app: flagged rebuild kept | `a_refused_shared_send_is_kept_rebuilt_under_its_id` |
| I2 | app: rebuild kept under another id | `a_refused_shared_send_is_kept_rebuilt_under_its_id` |
| I3 | app: rebuild at tip 0 at the call site | **none** |
| I4 | app: no Sapling side for the rebuild | **none** |
| C1 | CLI: the rebuilt preview is not printed before it is sent | **none** |
| C2 | CLI: every error rebuilds | `a_refused_shared_send_is_rebuilt_once` |
| W1 | web: flagged rebuild kept | **none** |
| W2 | web: rebuild not kept, notice still says confirm again | **none** |
| W3 | web: rebuild at tip 0 | **none** |
| Y1 | yewd: a member is signed | `signrawtransaction_leaves_a_shared_member_empty` |
| Y2 | yewd: 0x11 not asked of the leader | `shared_members_are_signed_inputs`, `signrawtransaction_leaves_a_shared_member_empty` |
| Y3 | yewd: leader of any script | `shared_members_are_signed_inputs` |
| Y4 | yewd: every empty input counts as signed | `shared_members_are_signed_inputs` |
| Y5 | yewd: empty members reported unsigned | `shared_members_are_signed_inputs`, `signrawtransaction_leaves_a_shared_member_empty` |

How: the S, T, P, A, H, I and C faults were compiled into one scratch build of the head, each behind a switch, one switched on per run.
With no switch on, all selected tests passed.
Against each S, T, P, A, H and I fault: the core library tests matching `pq_send`, `any_to_any` and `a_refused_shared` (plus `hybrid` or `tx::` for faults there), all of `core/tests/shared.rs` and of `core/tests/vectors.rs`.
Against C1 and C2: the CLI's test. It was also run against P3, P4, P6, P7 and P8, and passed.
Not the whole suite: a fault marked "none" could in theory be caught by a test outside this set.
W1 to W3 were planted together, once: the only native test that reads that file passed with all three in.
The Y faults were planted in the source one by one and run against the yewd-wallet tests matching `shared` and `signraw`.

## What ran, on the clean head

| Command | Result |
|---|---|
| `cargo test --workspace --locked --no-fail-fast`, with the Sapling parameters | 407 passed, 0 failed, 20 ignored |
| `cargo test --manifest-path yewd/Cargo.toml --locked -p yewd-wallet --no-fail-fast` | 141 passed, 1 failed: `a_pre_d9_book_opens_rewritten_also_read_only`, as root only (next row) |
| the `sync` test binary again, without root's right to write to a read-only directory | 9 passed, 0 failed |
| `cargo check --target wasm32-unknown-unknown --locked` in `web/core-wasm`, clang 18 | builds, warnings only |
| `cargo fmt --all -- --check` (root workspace) | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` (root workspace) | clean |
| 5 probe tests written for this review, in a scratch copy, not in this commit | their output is quoted in findings 1 to 4, nit 7 and "holds" |

Node read for the rules: ycash6 `upgrade/pqready` at 0f32cd2641011a920376472f6535000c8a22278c. The author read 0a72f53.

## Not verified

- Nothing ran against a node, a lightwalletd or a devnet. No node has checked a transaction signed here.
- The app and the browser pages were read, not run. No Flutter, vitest or browser test was run. Finding 1 is by reading the screens.
- The CLI's loop (finding 4) was read; only its helper has a test. Its fees come from the core probe.
- The author's reports were read. Their fault tables were not repeated as such; some faults here are the same.
- The node was not built. Its rules were compared by reading and through the vectors in the repository.
- yewd: only the `yewd-wallet` package was tested. No clippy or format check was run there.
- Scripts under `scripts/`, the key-only build, and the macOS, iOS and Android builds were not run.
