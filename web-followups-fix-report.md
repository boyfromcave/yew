6daca67710a77882b9c03346378512b82790035d

# Fix round for b7/web-followups

The line above is the final head. Seven commits on top of 23f19e5, pushed as fast-forwards. All findings are closed, two of them with a remark (A5, A11).

Test names below: "params.test" is `web/tests/params.test.ts`, "native" is `core/src/sapling_params.rs` (cargo test), "Chrome wasm" is `web/core-wasm/tests/params.rs`, "Chrome page" is `web/tests/slide.browser.test.ts`. CI runs all four.

## Findings

Each fault was planted, seen to fail, and taken back.

| Finding | Fix (file:line) | Test | Fault caught: failing assertion |
|---|---|---|---|
| A1 offline is not plain | `core/src/sapling_params.rs:900`. "Could not reach <site>. Check your connection and try again." No browser text. Settings and the mirror's needs are named only for a mirror. | native `no_answer_reads_as_a_sentence` | Own site's text sends to a mirror: `left == right` on the whole sentence |
| A2 mirror forgotten | `web/src/vm/settings.ts:32-46`, `web/src/main.ts:84`, `web/src/keystore.ts:153`. Kept in the wallet's record in IndexedDB, beside the server address. The address is on the cards of Send, Move, Home and Settings. A hosted build ignores it. | params.test "is kept with the wallet for the next visit", "the address a download uses is on every card"; Chrome page "is kept over a reload" | Not saved: expected `[]` to equal the mirror. Not restored in main.ts: expected source to contain `restoreMirror`. Hosted takes one: expected the mirror to equal `[]`. Not on the card: expected "Downloaded." to be the address. Keystore writes nothing: Chrome page times out waiting for the address |
| A3 Home lacks the rewrite | `web/src/vm/params.ts:16`, used by Home, Send, Move and Settings | params.test "say it in the same words" | Home without it: expected the three texts to be equal |
| A4 mirror not checked | `web/src/plain.ts:52` (https, http on localhost or 127.0.0.1, or a path with one slash; no user, password, query or fragment). `core/src/sapling_params.rs:868` shows a mirror's host only. | params.test "only an https address"; native `no_text_shows_a_password_or_a_whole_fingerprint` | Any address, or a password, accepted: expected `''` to be the refusal. User part shown: `starts_with("Could not reach m.example:8443…` |
| A5 the policy is not named | Field: `web/src/screens/settings.ts:37`. Error: `core/src/sapling_params.rs:900`. `web/README.md:47`. The policy is unchanged. | params.test "the Source field says what a mirror needs" (field, README and policy together) | Field without it: expected `''` to be the sentence |
| A6 mirror's way to the core untested | No code fault; the tests are new | params.test "goes through the worker's client and the worker", "main.ts hands Settings' source"; native `a_mirror_is_asked_alone…` | Faults 3, 4, 5: expected `[[]]` to equal `[[mirror]]`. Fault 6: expected `'core'` to equal `'core, sources'`. Fault 14: `left == right` on the addresses asked and the texts |
| A7 browser half untestable | Rules split from the browser: `core/src/sapling_params.rs:983-1100`. The browser's failure type has no room for a text. | native, 16 tests; Chrome wasm, 3 tests | Fault 12, status not checked: `an_http_error_is_told_by_its_status…` fails. Status not passed on by the browser half: `contains("(HTTP 404)")`. Faults 11 and 13, browser text by another route: Chrome wasm `!contains("JS TEXT")`. Length not bounded: `bytes_that_are_not_the_pinned_file…` fails |
| A8 commit not read back | `.github/workflows/web-wallet-deploy.yml:133`, `.github/workflows/ci.yml:624`, `web/scripts/build-release.sh:72`. ci.yml no longer sets the commit, so the script's own setting is what CI tests. | params.test "build-release.sh sets the commit"; the script; the workflow steps | Fault 17, `export` removed: params.test fails, and the script ends with "the bundle does not name the commit". With the script's check removed as well, the deploy step ends with exit 1 |
| A9 README names npm run build | `web/README.md:11` names build-release.sh for the image | the same params.test | Old wording: expected README not to match |
| A10 "from this site" with a mirror | `web/src/screens/settings.ts:27,33` | params.test "the address a download uses is on every card" | "this site" fixed in the text: expected it to contain the mirror |
| A11 labels, sums, faults 19 and 24 | Labels: `web/src/widgets.ts:13` (every error card) and Home's note. Sums: the first 8 characters, `core/src/sapling_params.rs:936`. Kind of an error: `core/src/sapling_params.rs:181`. | params.test "an error card drops the label", "labels an error with the core's own kind", "write nothing to the console"; native `the_contract_kinds_of_the_errors` | Label shown: expected "network: …" to be without it. Whole sums: `no_text_shows…` fails. Fault 19: `web_kind` `left == right`, and in the binding: expected source to contain `web_kind()`. Fault 24: `main.ts` expected `['console']` to be null |
| B2 held slider looks live | `web/src/style.css:33-35`, `web/src/widgets.ts:56`; Send, Move and Yellowback name the sentence, for the files and for a fee | params.test "a held slider names the sentence", "looks held"; Chrome page | No style: Chrome page expected `none` to be `dashed`. No description (fee): expected null to be the note |
| B3 focus, live region, name | `web/src/dom.ts:32,43`, `web/src/widgets.ts:72,83`. The focus never moves to the slider, where the Enter key confirms. | params.test "the focus stays on the download's control" | Focus lost: expected the page to be "Downloading…". Not announced: expected the start text to be "Download cancelled.". No name: expected null to be the name |
| B4 a silent server holds the wallet | Time limit of 30 seconds: `core/src/sapling_params.rs:858,1143`. Cancel: `web/core-wasm/src/lib.rs:1134`, `web/src/core.ts:305`. Lock and Forget cancel too. Progress per MiB, shown in place. | Chrome wasm; native; params.test "Cancel ends it at once", "Lock does not wait" | No limit: the Chrome wasm run times out. Cancel does nothing: `matches!(…, Cancelled)`. No progress in a file: `left == right`. Lock waits: test times out |
| B5 faults that pass | Tests only; the two safety rules are native | params.test and native | Failed status check counted as ready: expected false to be true. No role=alert: expected null to be 'alert'. No progressbar role: test fails. Move does not ask again: expected true to be false. Not trimmed: expected 'failed' to be 'ready'. Unverified bytes accepted: `bytes_that_are_not_the_pinned_file…` fails. Default after the mirror: as fault 14 |
| B8 long text scrolls sideways | `web/src/style.css:13` | Chrome page, 360 px, a 200-character mirror and 128 characters in an error | Rule removed: expected true (overflow) to be false |
| B10 "nothing was kept" | `core/src/sapling_params.rs:928`: "That file was not kept." | native `a_missing_or_wrong_file_reads_as_a_sentence` | Old words: `left == right` |

## The two earlier findings

- Download error in developer wording: closed at this head (A1, A7, A11).
- Download button ignored a mirror set in Settings: closed at this head, on every screen and through to the core (A2, A6).

## Remarks

- A5: `index.html` itself carries the policy, not only a server's header. So as shipped every mirror except download.z.cash is refused, and that one sends no CORS header. Whoever serves the wallet must add the mirror's origin. The field, the error and the README now say so. The policy was not to be widened.
- A2: `?params=` in a link is now kept too. A link can so set the mirror of a self-run wallet for later visits. The files are still checked against the pins, so the risk is a failed download, not a wrong file. The cards show the address.
- A11: the native app still prints whole sums for a wrong file (`ParamsError::Mismatch`). That text is not the web wallet's and was left.
- The label is dropped on every error card, so on Send, Receive, History, Yellowback and onboarding as well.
- `updateMeta` in the keystore now reads and writes in one transaction. Without that, keeping a mirror while the wallet is being forgotten could have written the wallet back.

## Runs

| Run | Result |
|---|---|
| Web tests, with the Chrome slider tests, at the final head | 148 passed, 0 failed, 0 skipped |
| Type check, import rule | pass |
| cargo test, sapling_params, final head | 16 passed |
| Chrome wasm test, final head | 3 passed |
| cargo test -p yew-core --locked | 376 passed, 0 failed, 20 ignored (they need a node or are run by hand) |
| cargo fmt, cargo clippy -p yew-core --all-targets -D warnings | clean |
| cargo check --locked, wasm32, web/core-wasm | pass, last run one formatting commit before the final head; the release build at the final head compiles it too |
| build-release.sh, final head (CLEAN=0) | two builds identical; `6daca677…` is in `dist/assets/index-*.js` |
| Deploy step "check the hosted build", run by hand on a hosted build of 20a4050 | pass |

The full cargo test ran on the first commit's core. After it only one test in `sapling_params.rs` changed, and that module was run again.

Once by hand, not in the tests: the two real files (51.6 MB) from a local server through the browser code in Chrome. Both verified and were cached.

## Not verified

- CI did not run: it does not start for this branch. The new Chrome step in ci.yml and both read-back steps have not run on GitHub. The first Chrome step there may take some minutes to compile.
- The whole wallet against a node, and a real private payment after a download.
- Firefox, Safari and a real screen reader.
- build-release.sh with its default CLEAN=1.
- The Android and iOS apps were not built; the shared core changed only in the browser's part and in its error type.
