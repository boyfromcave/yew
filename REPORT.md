APPROVE 3562cc1309fd212f648057b0f86d5e917364072b

# Review of yew PR 90 (b7/web-followups -> upgrade/pqready)

Head reviewed: 3562cc1309fd212f648057b0f86d5e917364072b, 16 commits.
Diff read in full against the merge base b484876 (origin/upgrade/pqready at the
time the branch was cut). 39 files, +2253/-305. upgrade/pqready has since moved to
fff1a58 (#91). `git merge-tree` of the head and fff1a58 shows no conflict. Nothing
was run on the merged tree.

## Blockers checked

- Files fetched or run without a hash check: none found. Every downloaded file goes
  through `verify_bytes`, a size and SHA-256 check against the pin, before it is
  returned or kept (core/src/sapling_params.rs:1088). A body longer than the pin is
  refused while it is read (core/src/sapling_params.rs:1077). A kept Cache API copy
  is checked again before use and dropped when it does not match
  (core/src/sapling_params.rs:1019). Redirects are refused
  (core/src/sapling_params.rs:1200). A mirror is asked alone, with no silent fallback
  to the default. An unusable mirror address throws (web/src/vm/settings.ts:35), and
  that error is caught inside `downloadParamsFiles` (web/src/vm/params.ts).
- Key leak: none found. Error texts show only a mirror's host: no user, password,
  query or whole fingerprint (a test covers this). The browser's own error value is
  dropped. `MIRROR_FORM` repeats none of the typed text. `paramsMirror` in WalletMeta
  holds the checked base URL only, and `mirrorBase` refuses user info.
- Payment behaviour: amounts, fees, recipients and the `confirm` call are unchanged.
  The only new step is a guard before confirm: it refuses while the files are
  missing for a preview that proves at confirm (web/src/vm/send.ts:183). Before, the
  core refused at that point instead. This is a stricter UI hold, not a payment change.
- Test helpers: `Browser.until` (web/tests/webdriver.ts:59) retries until a timeout,
  then throws with the last error, the URL and the page text. `ready()` now also
  fails a click when the element is disabled, not shown, or covered. The retrying
  `preview()` helper in slide.browser.test.ts presses Preview only, never confirm,
  and the send-count assertions are unchanged. None of these hides a failure.
- yewd: the test now copies its fake engine with a `cp` child process
  (yewd/facade/src/yugen/strays.rs:658) and asserts that `cp` succeeded. This is a
  test-only change.

## Runs (this box: Linux, Node 22.24.0, cargo 1.92.0, chromedriver present)

- web `npx vitest run`: 12 files, 159 passed, 0 failed. The 15 chromedriver browser
  tests in slide.browser.test.ts ran and were not skipped.
- `cargo test -p yew-core --locked --lib sapling_params`: 18 passed, 0 failed (protoc
  had to be installed first).
- yewd `cargo test --locked -p yewd-facade`: 119 passed, 0 failed, 0 ignored. This
  includes `orphaned_processes_of_the_engine_are_swept`.

## Planted faults (one at a time, each reverted; the tree was clean afterwards)

1. sapling_params.rs:1088, the hash and size check of a downloaded file skipped:
   caught by `bytes_that_are_not_the_pinned_file_are_refused_and_not_kept` (17/18).
2. send.ts:183, the guard before confirm while the files are missing removed: caught
   by send-review.test.ts "missing: the slider is held and the button downloads
   them" (158/159).
3. plain.ts:66, the check that http is only for localhost removed from `mirrorBase`:
   caught by params.test.ts "only an https address, http on this computer, or a
   path of this site" (158/159).

Caught 3 of 3.

## Commit messages and PR text

All 16 commits have boyfromcave as author and committer. No trailers, no AI
attribution, no tool markers. The PR title and body have none either.

## Findings and follow-ups (none blocking)

- The PR body reports its results on 6f30779 and does not mention the last three
  commits (89262d4 helper waits, 63b3fdb nav fit, 3562cc1 yewd cp). These results
  were not claimed for the head, so this is not a false claim. The body could be
  updated to cover the head and these three changes.
- The PR's own follow-ups list stands: the stall timer is not tested on its own, and
  a cancel sent while no download runs is not tested to leave the next download
  alone. Here, `reset()` at the start of `fetch_with` clears STOPPED. I did not
  check how that interacts with a cancel that is still queued.
- yewd: plain `cp` keeps the source's execute bits only as the umask allows. It
  works on this box and on the CI runners; with a very restrictive umask the copy
  would not be executable.

## Not verified

- wasm-pack Chrome test (core-wasm/tests/params.rs), the full yew-core suite, clippy
  and fmt, build-release.sh and the commit check in the bundle.
- A real download of the 51.6 MB files, and a private payment against a node.
- The 30 s and 1 h limits at full length; the CI workflow changes on GitHub.
- Firefox, Safari, mobile builds; the tree merged with the newer base fff1a58.
