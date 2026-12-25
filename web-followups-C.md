APPROVE 6daca67710a77882b9c03346378512b82790035d

Review C: were the earlier findings closed correctly. Scope: `git diff 23f19e5b..6daca677`, seven commits, read in full.
No blocker. No should finding. All tests pass. Six nits, none of them breaks a safety rule.

## The safety rules

- **Hash before use: holds, natively and in the browser.** Every path, cached or fetched, ends in `verify_bytes` (`core/src/sapling_params.rs`, `cached_file`, `from_source`). Checked with faults N1, N2, N10, N11. Checked in Chrome with the real 51.6 MB files: one changed byte, five bytes too many and a planted wrong cache copy were all refused, and nothing wrong was kept.
- **A mirror gets the file request only: holds.** Headers recorded in Chrome: `GET <base>/<file>`, the usual browser headers, and the page's origin in `Origin` and `Referer`. No cookie, also after the mirror had set one. No body, no wallet data. A mirror is asked alone (fault N3).
- **No credentials in a shown address: holds.** An address with a user, password, query or fragment is refused, and the refusal does not repeat it. Core texts show the host only (N5, W5).
- **The security policy is not widened.** `web/index.html` and `web/hosted-csp.ts` have no change. The hosted build's `connect-src` is `'self'` and the one server, read from a build.

## Findings

1. **nit** `web/src/plain.ts:58-62`. A path can still become another host. Input `/.//evil.example/p` (or `/a/..//evil.example`), typed or as `?params=`: `mirrorBase` returns `//evil.example/p/`. The check looks at the text typed, not at the path after it is normalised. The core then asks `evil.example`, over http on a page served by http. The card reads `Source: this site (//evil.example/p/)`, which is wrong. A nit because: an https mirror can be set in the same way openly, the shipped policy refuses the host, the hash still guards the bytes, and the value is refused on the next visit. Fix: refuse when `u.pathname` starts with `//`, and add both inputs to the test's list.
2. **nit, a step back from 23f19e5b** `web/src/screens/send.ts`, `paramsCard`, and `web/src/vm/send.ts`, `confirm`. `downloaded` is looked at before `paramsMissing` and is not cleared when a confirm fails with a `params` error. Input, on the mock core: download on the review card, then let confirm fail with `params: …`. The slider is held, the error says "with the button below", the card says "Private sending files ready.", and there is no button. At 23f19e5b the button came back. I found no way there with the real core: after a download the prover is loaded for the session, so confirm does not read the cache. The existing test covers only files that were there before the preview. Fix: clear `downloaded` where `paramsReady` is cleared.
3. **nit** `scripts/real-run/web/web_real_walk.py:106,111`. This run script finds a failed download by the text `network:` or `params:`. The error cards no longer show these labels. Its 404, unreachable and corrupt steps now wait their full time (60, 60 and 120 s) and print no message. Read, not run.
4. **nit** `web/src/vm/settings.ts`, `forget`. No test catches a Forget that does not cancel the download (fault W12). The code is right; Lock has such a test.
5. **nit** `web/tests/slide.browser.test.ts`, "on a phone the review card breaks no word…". It failed once here, while two Rust builds used all four cores: the typed amount was lost and the wallet asked for one. It passed in both later full runs on a quiet machine. The test is older than this round.
6. **nit** `?params=` in a link is now stored for later visits. The author says so. The cards show the address. A bad link means failed downloads until Source is cleared, not a wrong file.

## Earlier findings

| Finding | State | Evidence |
|---|---|---|
| A1 offline is not plain | closed | `unreachable_text`: own site, "Could not reach this wallet's site. Check your connection and try again." Settings is named only for a mirror. Browser text cannot pass: `Failure` has no text field. Chrome wasm test passes with a browser error planted in it. |
| A2 mirror forgotten | closed | Kept in the wallet's record and shown on the cards. Faults W7 and W26 caught. Chrome test reloads the page and finds it again. A hosted build keeps and uses none (W8). |
| A3 Home lacks the hosted wording | closed | One function for all screens, `web/src/vm/params.ts`. W9 caught. |
| A4 mirror not checked | closed | `mirror.example/p`, plain http, credentials, query and fragment are refused; the default is not asked instead (W4, W5, W6). One contrived form is left: finding 1. |
| A5 policy not named | closed | Said in the Source field, in the mirror's error and in the README. Policy unchanged (W16). |
| A6 mirror's way to the core untested | closed | Worker, client and Home each planted: W1, W2, W3 caught. Default after a mirror: N3 caught. |
| A7 browser half untestable | closed | The rules are native now, with 16 tests, and three tests run the browser half in Chrome. N4 and B3 caught. |
| A8 commit not read back | closed | Script run: exit 0, commit in `dist/assets/index-*.js`, plain and hosted build. With `export` removed: exit 1, "the bundle does not name the commit". Both workflows look for it (read). |
| A9 README names npm run build | closed | It names `build-release.sh` for the image, and says that `npm run build` names no commit. |
| A10 "from this site" with a mirror | closed | The text shows the address in use and follows the field. Test "the address a download uses is on every card". |
| A11 labels and whole sums | closed | Labels cut on every error card (W18). Sums cut to 8 characters. Storage error has its own kind (N8). Console rule tested (W20). The native app still prints whole sums; outside this change. |
| B2 held slider looks live | closed | Dashed border, checked in Chrome. `aria-describedby` names the reason, for files and for a fee (W17, W22). |
| B3 focus, live region, name | closed | W23 caught. Focus never goes to the slider. Start and end are announced; the bar has a name. No real screen reader was used. |
| B4 a silent server holds the wallet | closed | 30 seconds without a byte ends it, before and during the body. Cancel passes the queue. Lock cancels. W10, W11, W13, B2, B4 caught; B1 (no limit) caught as well. |
| B5 faults that passed | closed | Planted again: unverified bytes (N1), default after the mirror (N3), a mirror not reaching the core (W1 to W3): all caught. Tests for the failed status check, `role="alert"` and Move's second look read, and passing. |
| B8 long text scrolls sideways | closed | Chrome at 360 px. Rule removed: the test fails (W28). |
| B10 "nothing was kept" | closed | Now "That file was not kept.", compared as a whole sentence by a native test. |

The report says all are closed, and that A5 and A11 carry a remark. I agree. Its test counts match mine: 148 web, 16 core, 3 Chrome wasm.

## Planted faults

One at a time, each taken back. "params" is `web/tests/params.test.ts`.

| # | Fault | Caught by |
|---|---|---|
| N1 | downloaded bytes not verified | `bytes_that_are_not_the_pinned_file_are_refused_and_not_kept` |
| N2 | cached copy not verified | `the_browser_download_keeps_verified_files_and_reports_progress` |
| N3 | default host after the mirror | `a_mirror_is_asked_alone_and_the_default_only_without_one` and 3 more |
| N4 | HTTP status not checked | `an_http_error_is_told_by_its_status_even_with_the_right_bytes` |
| N5 | password shown in the host | `no_text_shows_a_password_or_a_whole_fingerprint`, `no_answer_reads_as_a_sentence` |
| N6 | length not bounded while reading | `bytes_that_are_not_the_pinned_file_…` |
| N7 | cancel goes on to the next source | `a_cancel_asks_no_further_source` |
| N8 | storage error given another kind | `the_contract_kinds_of_the_errors` |
| N9 | a stall told as unreachable | `a_download_that_stops_says_how` |
| N10 | file kept before it is verified | `bytes_that_are_not_the_pinned_file_…` and 1 more |
| N11 | only the size checked | `bytes_that_are_not_the_pinned_file_…` |
| N12 | the core's cancel text changed (the web shell compares it) | `a_stopped_browser_download_reads_as_a_sentence`; no web test |
| B1 | no time limit | Chrome wasm `a_broken_or_silent_transfer_is_interrupted`: it never ends, the run fails with "might have timed out" |
| B2 | cancel does nothing in the browser | Chrome wasm `a_cancel_ends_the_download` |
| B3 | status not passed on by the browser half | Chrome wasm `no_answer_an_http_error_and_a_wrong_file_are_told_apart` and 1 more |
| B4 | a cancel sticks to the next download | Chrome wasm `a_cancel_ends_the_download` and 1 more |
| W1 | worker drops the mirror | params "goes through the worker's client and the worker to the core" |
| W2 | client drops the mirror | the same |
| W3 | Home ignores the mirror | the same, and "one that cannot be used is refused…" |
| W4 | unusable mirror falls back to the default | params "one that cannot be used is refused…" |
| W5 | user and password accepted | params "only an https address…" and 1 more |
| W6 | plain http accepted | params "only an https address…" |
| W7 | mirror not saved | params "is kept with the wallet for the next visit…" |
| W8 | hosted build uses a mirror | the same |
| W9 | hosted wording dropped | params "say it in the same words…" and 2 more |
| W10 | cancel waits in the queue | params "Cancel ends it at once…", "Lock does not wait…" |
| W11 | Lock does not cancel | params "Lock does not wait for a download" |
| W12 | Forget does not cancel | **NOT CAUGHT** (finding 4) |
| W13 | a waiting download starts after a cancel | params "Cancel ends it at once…" |
| W14 | Send's slider not held | params and `send-review.test.ts`, 6 tests |
| W15 | guard in `confirm()` removed | `send-review.test.ts` "missing: the slider is held…" |
| W16 | policy widened with `https:` | params "the Source field says what a mirror needs…" |
| W17 | held slider without its reason | params "a held slider names the sentence…" |
| W18 | label shown on an error card | params "an error card drops the label…" |
| W19 | script does not export the commit | params "build-release.sh sets the commit…", and the script itself |
| W20 | seed written to the console | params "write nothing to the console…" |
| W21 | a cancel shown as an error | params "Cancel ends it at once…" and 1 more |
| W22 | held style removed | params "a held slider looks held" |
| W23 | focus not kept | params, both focus tests |
| W24 | cancel text changed in the web shell | params "Cancel ends it at once…" and 1 more |
| W26 | keystore writes nothing | Chrome page "a mirror set in Settings is kept over a reload…"; not without Chrome |
| W27 | lost cache does not offer the download | `send-review.test.ts` "the cache lost before confirm…" |
| W28 | long text not wrapped | Chrome page, the same test as W26 |

## What ran

| Run | Result |
|---|---|
| `npm ci`; import check; `tsc --noEmit` (needs the wasm build first, as before) | pass |
| `vitest run`, Chrome 159 tests included, clean head | 148 passed (first run: 147, finding 5) |
| `cargo test -p yew-core --locked sapling_params` | 16 passed |
| `cargo clippy -p yew-core --all-targets -- -D warnings`; `cargo fmt --check -p yew-core` | clean |
| `wasm-pack build` of `web/core-wasm`, release | pass |
| `wasm-pack test --headless --chrome --release core-wasm --test params` | 3 passed |
| own Chrome wasm test with the real files, a local mirror and a redirect | pass: verified, kept, progress reported; a cancel before a download does not end it |
| `WASM=0 scripts/build-release.sh`, plain and hosted | pass, the two bundles identical, commit found |

## Not verified

- The whole wallet against a server and node; a real private payment after a download.
- The workflows on GitHub: read only. Two builds of the wasm module: one was made here.
- The full core test suite: only the `sapling_params` tests, as asked.
- Firefox, Safari, a real screen reader. The live site's response headers.
- The phone apps. Node here was 22.24.0, not the pinned 22.23.4.
