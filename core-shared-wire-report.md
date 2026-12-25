# CL-12b: yew core shared signatures, green and wired

State: THREE COMMITS PUSHED; all asked checks pass at the head (core workspace 407 passed, 0 failed, 20 ignored; yewd-wallet 142 of 142 with the root-only test under setpriv; 18 of 18 planted faults caught).

## Heads
- `b7/core-shared`: `123784236a660e5c639feb6bbefcc105cff8847c`, three commits on `e300020`, fast-forward only
  - `1c29ef7` core tests: the roles of every vector case are checked against the node's
  - `f6a8e03` core, web, cli: a refused shared send is rebuilt with one signature per input
  - `1237842` yewd: signrawtransaction leaves a member of a shared signature empty
- `b7r/core-shared-wire-report`: that head plus this file

## Files
- Commit 1: `core/tests/vectors.rs`
- Commit 2: `core/src/build/pq_send.rs`, `core/src/api.rs`, `web/core-wasm/src/lib.rs`, `core/cli/src/main.rs`
- Commit 3: `yewd/wallet/src/send.rs`, `yewd/wallet/tests/send_matrix.rs`, `yewd/wallet/src/lockfrom.rs`

## What each commit does
1. `shared_and_combined_vectors_are_read` no longer expects `NotInBuild`. It computes the roles of
   every case of `pq_shared_vectors.json` (207) and `pq_combined_vectors.json` (124) and compares
   each input with the node's: 160/182/168 and 140/205/187 leaders/members/inputs without a role.
   A member must be empty and have the script of a lower leader; a multisig coin has no role.
2. `build::pq_send::rebuild_refused` answers a broadcast error: for a refused shared send it gives
   the rebuild (`rebuild_alone`), else nothing. `rebuilt_notice` is the text with both fees.
   Called from the one place of each shell that broadcasts a post-quantum send:
   - app, `pq_send_confirm` (`api.rs`, `pq_send_refused`) and browser, `confirm` (`lib.rs`,
     `pq_send_refused`): the rebuild is kept under the same preview id, the error keeps its kind
     and its text becomes the notice; a second confirm sends it.
   - CLI, `pq-send` and `reward-move` (`send_pq`, `pq_rebuilt`): prints the refusal and the new
     preview, then sends it.
   Once only: the rebuild shares nothing, so its refusal is final. Any other error is unchanged.
3. `signrawtransaction`: `shared_members` marks an empty input whose coin has the plain
   post-quantum script of a lower input signed with byte 0x11. Such an input gets no key, and
   `local_completeness` counts it as signed. Any other empty input is signed as before.
   `Funded::Coins` is boxed: commit `e300020` grew `Transaction` by the four hashes of the Sapling
   part and yewd's clippy (`-D warnings`, `large_enum_variant`) failed on it.

## Decisions (nobody to ask)
- No public type or function of `api.rs` changed, and no doc comment of one: the app bridge
  (`frb_generated.rs`, `app/lib/src/rust`) is generated from them and CI compares it; the generator
  is not in this environment. So the rebuild is not returned as a value: it replaces the refused
  preview under its id and the error text names the new fee.
- A rebuild whose fee needs its own acknowledgement is not kept in the app and the browser (the
  caller could not learn the acknowledgement); the refusal is then returned unchanged. The CLI
  acknowledges its own fees, as it did.
- If the rebuild fails, the original refusal is returned.
- The rebuild uses the tip and branch of the connection's last sync.
- yewd does not verify the leader's signature; the node does. It only requires the 0x11 byte.
- Nothing shares on any network: `pq_first_use_height` is still `None` everywhere; no height added.

## Tests
- Commit 1 alone (`1c29ef7`), `cargo test -p yew-core --locked --no-fail-fast`: 313 unit and 86
  integration tests passed, 0 failed, 20 ignored (doc-tests not repeated at that commit).
- Head (`1237842`), `cargo test --workspace --locked --no-fail-fast`, run alone: 407 passed,
  0 failed, 20 ignored (yew-core 316 unit, 86 integration and doc-tests; yew-cli 1; attestor 4).
- `scripts/check-deps.sh`: ok (41 direct dependencies, all allowed).
- `scripts/check-keys-only.sh`: ok (45 tests passed, 109 crates, none on the deny list).
- wasm32 (`CC_wasm32_unknown_unknown=clang-18`): `cargo check -p yew-core --target wasm32-unknown-unknown --locked` ok;
  `cargo check --target wasm32-unknown-unknown --locked --all-targets` in `web/core-wasm` ok. Two
  dead-code warnings in `core/src/build/claim.rs`, older than this branch.
- `cargo fmt --all -- --check` (root, yewd, web/core-wasm): clean.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: clean (root); the same in yewd: clean.
- `cargo test --manifest-path yewd/Cargo.toml --locked -p yewd-wallet --no-fail-fast`: 141 passed,
  1 failed as root: `a_pre_d9_book_opens_rewritten_also_read_only` (a read-only directory does not
  stop root). The `sync` binary run with
  `setpriv --bounding-set=-dac_override,-dac_read_search --inh-caps=-all`: 9 passed, 0 failed.
  So 142 of 142, at the head.

## Fault table (every row: fault planted, test run, test failed, source restored)
| Rule | Test | Planted fault | Failing assertion |
|---|---|---|---|
| The lowest input leads | `vectors::shared_and_combined_vectors_are_read` | the highest input leads | `vectors.rs:1342` role, "slh-dsa: 2 coins: input 0" |
| A group has empty members | same | no empty member needed | `vectors.rs:1342`, "2 coins signed one by one: input 0" |
| Multisig coins never share | same | multisig scripts grouped too | `vectors.rs:1342`, "signed multisig coin, empty multisig coin of the same policy, a group: input 0" |
| An input beside a group has no role | same | default role member | `vectors.rs:1342`, "group with P2PKH before: input 0" |
| Only a refused shared send is rebuilt | `pq_send::a_refusal_is_answered_with_the_rebuild` | any error rebuilt | `pq_send.rs:1829` (unknown outcome gives `None`) |
| The notice names the new fee | same | old fee twice | `pq_send.rs:1826` |
| Rebuilt once only | `pq_send::a_refused_shared_send_is_rebuilt_alone` | `!p.shared` refusal removed | `pq_send.rs:1787` |
| App keeps the rebuild under its id | `api::a_refused_shared_send_is_kept_rebuilt_under_its_id` | not inserted | `api.rs:4946` "the rebuild is not kept" |
| App answers with the notice | same | server text kept | `api.rs:4950` |
| A flagged rebuild is not kept | same | filter removed | `api.rs:4981` |
| App confirm calls the rebuild | `pq_send::every_shell_rebuilds_a_refused_shared_send` | call replaced by the plain error | `pq_send.rs:1867` "api.rs: pq_send_refused(" |
| Browser confirm calls the rebuild | same | same, in `lib.rs` | `pq_send.rs:1867` "web/core-wasm/src/lib.rs: pq_send_refused(" |
| CLI calls the rebuild | same | same, in `send_pq` | `pq_send.rs:1867` "core/cli/src/main.rs: pq_rebuilt(" |
| CLI rebuilds a refused shared send | `yew-cli tests::a_refused_shared_send_is_rebuilt_once` | rebuild dropped | `main.rs:1328` unwrap of the refusal |
| A member is left alone | `send_matrix::signrawtransaction_leaves_a_shared_member_empty` | members keep their key | `send_matrix.rs:2752` "the member was signed" |
| A member counts as signed | `send::tests::shared_members_are_signed_inputs` | member reported unsigned | `send.rs:1636` |
| A member needs 0x11 on its leader | same | byte not checked | `send.rs:1639` |
| A member has its leader's script | same | script not compared | `send.rs:1661` |

18 of 18 caught. A nineteenth change (count every empty input with a marked leader of its script,
ignoring the computed role) cannot be told apart from the code: every such input is a member.
The unsigned direction (an empty input beside an ordinary signature is signed) is in the same
yewd tests; faults 15 and 17 break it.

## Limits
- The browser call site has no test that runs in a browser: its logic is the core's (tested
  natively) and a source test checks that `confirm` calls it. The crate was only checked for wasm32.
- The app and the web pages are not changed: they show the error text; a second confirm sends.
- The CLI and yewd tests mark a send as shared by hand or build a leader's scriptSig with a made-up
  marker: no public path shares (no height).
- The app-site tests call the helper, not `pq_send_confirm` itself (no server in unit tests).
- The session was restarted twice by the environment; runs were repeated one at a time.

## Not run
- The browser tests (`web/scripts/test-core-wasm.sh`: no wasm-pack, no gateway here).
- The app bridge generator (`scripts/gen-bridge.sh`): not installed. No public item of `api.rs`
  changed, so its output should not change; that was not checked by running it.
- macOS, iOS and Android builds, devnet and node runs, GitHub CI (no pull request was opened).
- The other yewd crates' tests (only `yewd-wallet` was asked for; clippy covered the workspace).
