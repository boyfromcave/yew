6f307791985501b0d46a56ea8975fdf2364c4c6c

# Fix round 2, b7/web-followups

Base: 6daca67710a77882b9c03346378512b82790035d. Four commits, fast-forward. All findings of D and C are closed.
Tests: "params" is web/tests/params.test.ts, "review" is web/tests/send-review.test.ts, "page" is web/tests/slide.browser.test.ts, "native" is core/src/sapling_params.rs, "wasm" is web/core-wasm/tests/params.rs.

## Findings

| Finding | Fix (file:line) | Test | Fault caught |
|---|---|---|---|
| D1, C1: a path can be another host | web/src/plain.ts:56-70. An address is taken only if the parsed host and path equal the written ones. Encoded slashes are refused. | params "one the browser would resolve…", "whatever is taken is asked at the host written…" (every sequence of four out of 19 parts), "only an https address…" (also `mirrorBase` twice) | path not compared; host not compared; encoded slashes taken: each caught |
| D1: the card shows the real origin | web/src/plain.ts:72-80. The address is resolved as the browser does. Own site reads `this site (https://…)`. | params "whatever is taken…", "the address a download uses is on every card" | card trusts the text of a path: caught |
| D2: texts about the policy | web/README.md:50-56, web/src/plain.ts:83, core/src/sapling_params.rs:912. Also web/src/screens/settings.ts:36, web/hosted-csp.ts:10, web/src/main.ts. Policy not changed. | params "the Source field says…"; native `no_answer_reads_as_a_sentence`; page "the page's <meta> policy governs the page, not its worker…" (real Chrome) | old text in README, field, core (web test and native test), hosted card: each caught. Policy widened: caught |
| D3 W4: password without a user name | rule is plain.ts:64-65 | params "only an https address…" | user part cut before the compare: caught |
| D3 W19: `evil.localhost` | rule is plain.ts:66 | the same | subdomain taken: caught |
| D3 W11: typed text returned | plain.ts:67 | the same (upper-case scheme and host) | typed scheme and host returned: caught |
| D3 W15, C4: Forget does not cancel | code was right, web/src/vm/settings.ts:74 | params "Forget does not wait for a download" | cancel removed: caught |
| D3 W18: `updateMeta` after Forget | code was right, web/src/keystore.ts:153 | page "a wallet forgotten while its record is written stays forgotten" | two transactions; write without a record: both caught |
| D3 W20: text as HTML | code was right, web/src/dom.ts:23 | params "markup in an error or in a mirror is text…" | drawn as HTML: caught |
| D3 X4: refused body not ended | code was right, sapling_params.rs:1126 | wasm, every error (`nothing_runs_on`), and a 404 whose body goes on | abort removed: 3 tests fail |
| D3 X5: cancel between two requests | code was right, sapling_params.rs:1204 | wasm `a_cancel_between_two_requests_starts_no_further_one` | cancel ignored: caught |
| D3 X7: timer not cleared | sapling_params.rs:1152-1158, cleared on drop | wasm, every error: no timer runs on | clear removed: 5 tests fail |
| D3 R10: 8 characters compared | code was right, sapling_params.rs:272 | native `the_whole_fingerprint_is_compared` | 8 characters: caught |
| D R8: bad kept copy not dropped | code was right, sapling_params.rs:1029 | native `a_kept_copy_that_no_longer_verifies_is_dropped_at_once` | drop removed: caught |
| D4: a stall limit only | sapling_params.rs:832, 864. One hour for both files. | wasm `a_server_that_drips_is_stopped_by_the_limit_on_the_whole`; native `a_download_that_stops_says_how` | no limit; next source asked after it; told as no answer: each caught |
| D5: a damaged record | web/src/vm/settings.ts:48. Only a string is taken. | params "a kept one that is no text…" | not checked; `null` kept: both caught |
| D6: redirects | sapling_params.rs:1200, `redirect: "error"`. README and texts say so. | wasm, every error | redirects followed: 4 tests fail |
| D7, C6: a link replaces the kept mirror | web/src/vm/settings.ts:21, 48, 54. A link's mirror is for its visit. It is kept only once the user edits the field. | params "is kept with the wallet for the next visit…" | kept on opening; kept by a download: both caught |
| D8: no bound on length | web/src/plain.ts:50. 2000 characters. | params "an address longer than the bound is refused" | bound removed: caught |
| C2: "ready" after a failed confirm | web/src/vm/send.ts:186 | review "downloaded on the card, then lost before confirm…" | `downloaded` not cleared: caught |
| C3: the run script looks for labels | scripts/real-run/web/web_real_walk.py:91, 111. It reads the error card. | params "the real-run walk finds a failed download by its card…" (reads the source) | label searched again: caught |
| C5: the phone test loses the amount | web/tests/slide.browser.test.ts. The form is filled again as a whole. | the test itself | the mock's answer to the first two address checks held until the amount is typed: the old test fails with "enter an amount in YEC", the new one passes |

W8 has no rule of its own any more: the path compare refuses a leading `//`.

## What ran

On the final code head, on this machine (4 cores, Chrome 159, Node 22.24.0).

| Run | Result |
|---|---|
| `npx vitest run`, Chrome page tests included | 158 passed, 0 failed, 0 skipped. params 28, review 17, page 14 |
| `cargo test -p yew-core --locked --lib sapling_params` | 18 passed |
| `wasm-pack test --headless --chrome --release core-wasm --test params`, as CI, wasm-pack 0.15.0 | 5 passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | clean |
| `cargo fmt --all -- --check`, and in web/core-wasm | clean |
| `scripts/check-web-imports.sh`, `tsc --noEmit` | pass |
| `WASM=0 scripts/build-release.sh` | pass, the bundle names the commit |

34 faults planted, one at a time, in copies of the tree: 23 web, 4 native, 6 wasm, 1 for C5, all caught, all taken back.

## Deviations

- Addresses taken before are now refused: another number form of an IP (`127.1`), non-ASCII hosts and paths, dot segments, `https:///host`, a bare `?` or `#`. D had called some of them right. The task asks for exactly the host the user sees.
- A punycode host is taken as written.
- `real_parameters_verify…` counts as passed but skips itself: the real files are not here.
- Changed tests: "is kept with the wallet…" (a link's mirror was kept, now it is not); "the Source field says…" (old policy text); "the address a download uses…" (the own site now shows its origin); native `no_answer_reads_as_a_sentence`; wasm `a_broken_or_silent_transfer…` (a second kind of limit).
- D2: only live texts were changed. docs/plans and docs/security-review.md still describe the policy as planned.
- D6: an own server that redirects `/sapling-params/` is refused too. The browser gives no reason for a redirect, so the text is the one for no answer.
- D7: a link's mirror is still used on its visit without a question. The cards name it.
- The hour of D4 needs about 115 kbit/s. A slower line fails; a file already verified is kept.
- web-sys gets one more listed interface, `RequestRedirect`. No new package, no lock change.

## Limits

- The full `cargo test -p yew-core --lib` was tried and stopped at 110 seconds: 113 passed, 17 failed. The 17 need the Sapling files, which are not here. The same 17 fail on the base. The other tests of that run did not finish.

## Not verified

- The two real files through the browser, and a private payment after a download.
- A real redirect with the wallet's own module: the test checks the request's setting.
- web_real_walk.py was not run, only compiled. It needs the real stack.
- The header the real deployments send with the worker script.
- The reproducible build of the wasm module, built twice as CI does. Only the bundle was built twice.
- Firefox, Safari, a screen reader. GitHub's workflows. Node 22.23.4, the pinned one.
