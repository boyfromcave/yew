CHANGES NEEDED

Reviewed: `git diff upgrade/pqready...23f19e5b264c38a40ac8bad05b527b47bfddc252` (b7/web-findings and the follow-ups).
No blocker: no way to lose money or leak a key was found. Findings 1 and 2 miss the two rules this change is about: failures in plain words, and the mirror is honoured. The code behind findings 2 to 5 is older than the branch, but the new download button depends on it.

## Findings

1. **should** `core/src/sapling_params.rs:842-848` (shown by `web/src/vm/send.ts:151`): offline, the most likely failure, is not told in plain words. With the real wasm core in a browser and no answer from the site, the text is: `network: downloading sapling-spend.params: /sapling-params/sapling-spend.params: this browser could not download it (Failed to fetch). The host is unreachable or does not let web pages download from it (no CORS header). Enter a mirror that does under Source, in Settings.` It carries the browser's own error text and the words "CORS header", and it sends a user who is only offline to look for a mirror. On a hosted build only the last sentence changes. The branch fixed the break in the middle of a download, not the one at its start. Say "Could not reach <site>. Check your connection and try again.", drop the browser's text, and name a mirror's settings only when a mirror was used.

2. **should** `web/src/main.ts:49`, `web/src/vm/settings.ts:21,30`: the mirror is stored nowhere. It lives in memory, filled from `?params=` or by typing in Settings. After a reload it is gone and the next download, now one press away on the review card, goes to the page's own site without a word. Keep it (it is not secret), or show on the card which address will be used. Within one page visit the mirror is honoured: review card, Move, Home's reward card and Settings all read the same value, and the core does not fall back to the default when the mirror fails (checked in the browser: only the mirror was asked).

3. **should** `web/src/vm/home.ts:136`: Home's reward download shows the core's text without the hosted rewrite that Send and Settings use. On the hosted wallet it tells the user to enter a mirror under Source, a field that build does not have.

4. **should** `web/src/vm/settings.ts:30`: the mirror text is not checked. `mirror.example/p` without `https://` is taken as a path on the page's own site. In the browser the wallet asked its own site for `/mirror.example/p/sapling-spend.params` and then said "that mirror does not provide this file". The default host is asked and the message blames the mirror. Require `https://` (or `http://` on this machine).

5. **should** `web/index.html:6`: the page policy allows downloads from this site, `download.z.cash` and the testnet server only. When a server sends that same policy as a header, every other mirror is refused before any request, and the user reads the text of finding 1, which blames the host. `web/README.md` says a mirror must be allowed; the Source field and the error do not.

6. **should** the mirror's path to the core has no test in four places: `web/src/worker.ts:30`, `web/src/core.ts:265`, `web/src/vm/home.ts:135`, `web/src/main.ts:71` (Home). Dropping it in any of them passes every test (faults 3 to 6). So does making the core fall back to the default host (fault 14).

7. **should** `core/src/sapling_params.rs:1036-1040`, `web/tests/send-review.test.ts:90-92`: the rule "no browser error reaches the user" is tested by looking for `:?}` in the source text. A browser error put in by another route passes (faults 11 and 13). No test runs the browser download code, so the 404 and 500 handling is unguarded too (fault 12).

8. **should** `.github/workflows/web-wallet-deploy.yml:122`, step "check the hosted build": it reads back the network and the server from the built files, but not the commit. A script that stops setting it passes everything (fault 17) and the site would say "unknown".

9. **nit** `web/package.json` (`build`) and `web/README.md:10`: the README names `npm run build` as the way to make `dist/` for the web image. That path does not set the commit; I ran it and the commit is not in the bundle, so About says "unknown". The README says so further down. Use `build-release.sh` for the image.

10. **nit** `web/src/screens/settings.ts:30`: "fetched once from this site" is shown even when a mirror is set.

11. **nit** the texts start with the core's own labels (`network:`, `params:`, `store:`), and a wrong checksum prints two 64-character sums. The sentence around them is clear.

## The five points asked for

1. Failure texts, seen in Chromium with the real wasm core:

| Failure | Result |
|---|---|
| offline / no answer | not plain: finding 1 |
| server error (500), not found (404) | plain: "answered with an error" / "does not provide this file", ask the operator |
| fallback page or wrong checksum | plain, with sizes or sums; "nothing was kept" |
| browser refuses its cache | plain: "Allow site data for this page, then try again." |
| blocked by the page policy, or by the mirror's missing header | not plain: findings 1 and 5 |
| interrupted half way | plain: "The download was interrupted. Check your connection and try again." |

No raw `JsValue` or stack appeared in any download failure.

2. Mirror: findings 2, 4, 5 and 6.
3. Secrets: no added line logs, stores or shows a seed, password, viewing key or private key, or puts one in an address. The wallet's TypeScript and Rust have no console call. The new card shows only the recipient, amounts and the message the user typed.
4. Build commit: set by `web/scripts/build-release.sh:16-17` (git's HEAD by default), `.github/workflows/ci.yml:620` and `.github/workflows/web-wallet-deploy.yml:111`. I ran the script: the full hash is in the main file of a default build and of a hosted build. The deploy step's check of network and server still matches.
5. Regressions: none found. The slider stays held until the files are there, on Send and on Move, and `confirm()` refuses as well.

## What was run

- Web: 126 of 126 tests pass, the real-pointer browser tests included; the type check passes.
- Core: the 8 `sapling_params` tests pass.
- `build-release.sh` with `CLEAN=0`: the module and the bundle are identical across two builds.

## Planted faults

"Not caught" means the whole web suite passed, browser tests included, except where noted. All tests named are in `web/tests/send-review.test.ts` unless another file is given.

| # | Fault | Result |
|---|---|---|
| 1 | Send's download ignores the mirror | caught: "the download takes the source Settings has"; expected `[[]]` to equal `[["https://mirror.example/p/"]]` |
| 2 | Move is built without the mirror | caught: same test, the list of `new SendVm(...)` calls |
| 3 | Home's reward download ignores the mirror | NOT CAUGHT |
| 4 | Home is built without the mirror | NOT CAUGHT |
| 5 | the worker drops the mirror | NOT CAUGHT |
| 6 | the page-to-worker bridge drops the mirror | NOT CAUGHT |
| 7 | Settings' own Fetch ignores the mirror | caught: `plain.test.ts` "the settings view-model fetches from..."; expected `[]` to equal `["https://mirror.example/p/"]` |
| 8 | no `/` added to a mirror without one | caught: "the download takes the source Settings has" |
| 9 | the hosted rewrite of the error dropped on Send | caught: "a failed download says why..."; expected true to be false (the text names a mirror) |
| 10 | Send shows the error with its stack | caught by the same assertion, only because the hosted rewrite goes with it |
| 11 | the browser's error put in the interrupted text, as JSON | NOT CAUGHT (web and core) |
| 12 | HTTP status not checked, a 404 page is hashed | NOT CAUGHT (web and core) |
| 13 | the browser error's own string form put in the "could not download" text | NOT CAUGHT (core tests and `send-review.test.ts` only) |
| 14 | a failing mirror falls back to the default host | NOT CAUGHT (core tests and `send-review.test.ts` only) |
| 15 | debug form of the browser error back | caught: core `a_broken_browser_transfer_reads_as_a_sentence`, "a JS value's debug form in the browser code"; and "an interrupted download says what to do" |
| 16 | an interrupted download reported as a storage failure | caught: "an interrupted download says what to do", source text lacks `ParamsError::Interrupted`; core tests pass |
| 17 | the build script unsets the commit | NOT CAUGHT (without the browser tests; no test reads the script) |
| 18 | Settings reads another variable for the commit | caught: "shows VITE_BUILD_COMMIT..."; got "yew commit unknown" |
| 19 | a storage failure labelled `network` again | NOT CAUGHT |
| 20 | slider not held while the files are missing | caught: "missing: the slider is held..."; expected false to be true |
| 21 | the refusal inside `confirm()` removed | caught: same test; expected '' to contain "download the private sending files fi..." |
| 22 | the download error swallowed | caught: "a failed download says why..." and "an interrupted download..." |
| 23 | an address group loses a character | caught: "groups an address without changing it" and three more tests, one in `receive.test.ts` |
| 24 | the seed written to the console at unlock | NOT CAUGHT (no test guards point 3; the branch has no such line) |

Faults 11 to 14 also compile for wasm32, so they are real faults and not build errors.

## Not verified

- A full download of the true files, a proof and a real send: no node or light-client server here. The failure tests used a small stand-in server, and the texts were read from the core, not from the finished screen.
- The core-wasm browser tests (`web/core-wasm/tests`): they need a running server and node.
- Firefox and Safari; Chromium only. Their "no answer" texts differ, and finding 1 would show them too.
- The headers the live site and the web image send, and how the image is built: they are in another repository.
- The deploy workflow itself was read, not run. Node here was 22.24.0, not the pinned 22.23.4, so the bundle hash is not comparable.
- The mobile app: the branch does not touch it. Of the core tests, only the changed module's were run.
