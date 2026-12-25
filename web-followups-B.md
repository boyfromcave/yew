APPROVE 23f19e5b264c38a40ac8bad05b527b47bfddc252

Scope: the whole branch against `upgrade/pqready` (merge base b484876). No blocker. No wrong file was ever accepted, no mirror value ran as markup or script, and no secret was found leaking. The points below are worth fixing, none must hold the merge. "Older" marks behaviour that was there before the branch and that the new Download button now also reaches.

## Findings

1. **should (older)** `web/src/vm/settings.ts:30`, `core/src/sapling_params.rs:852`. A mirror typed without a scheme is asked of the page's own host, and the message blames the mirror. Input `mirror.example/p`: the only request went to `<own origin>/src/mirror.example/p/sapling-spend.params`; the user read "that mirror does not provide this file". The mirror was never contacted. The hash check still guards the bytes. Refuse a value that is neither `http(s)://` nor a path starting with `/`, and say so.
2. **should** `web/src/screens/send.ts:46` and `:99`, `web/src/style.css:30`. The slider held for missing files looks exactly like a live one (screenshots of the two are byte-identical) and carries no accessible description, so nothing on or attached to it says it is off or why. The card above says files are needed, but not that the slider waits for them. Add a `.slide:disabled` style and `aria-describedby` to the card's sentence. (The hold for an unusual fee has the same gap, older.)
3. **should** `web/src/screens/send.ts:56-63`. Pressing Download from the keyboard loses the focus: the redraw replaces the button and the focus falls to `<body>`, on start, success and failure. A failure is announced (`role="alert"`); start and success are not (no live region), and the progress bar has no name. The other screens redraw the same way, so this matches the app, but this is a new control with a long wait.
4. **should (older)** `core/src/sapling_params.rs:910`, `web/src/vm/send.ts:149`. A server that stops sending, without closing, holds the wallet for good: no time limit, no cancel. The button stayed on "Downloading…" at "0.0 / 51.6 MB", and `balances` and Settings' Lock were still unanswered after 8 s, because the core answers one call at a time. "Change" clears the preview, but not the wait. Only a reload helps. Progress moves only between files, so a slow transfer looks the same as a stalled one.
5. **should** tests. These faults pass every test that CI runs: a failed status check counted as ready (`vm/send.ts:134`), the error card without `role="alert"`, Move not asking again on a visit, and, in the browser-only half of the core, unverified bytes accepted (`sapling_params.rs:974`) and the default host tried after the mirror (`:810`). The last two are the safety rules of this feature; only the wasm tests that need a live node come near them, and CI does not run those.
6. **nit (older)** `core/src/sapling_params.rs:842`. Offline, and a host that is down, still read as jargon: "(Failed to fetch) … (no CORS header)". A connection lost between the two files gives this text too, not the new plain sentence. On a hosted build the advice becomes "Check your connection", but the CORS words stay.
7. **nit (older)** same place. A mirror with a user and password (`http://alice:s3cretpw@host/`) is refused by the browser, and the error card prints the password twice. Drop the user part from the URL shown.
8. **nit** `web/src/style.css:12`. Long text in an error card is not wrapped. At 360 px the page scrolls sideways by 273 px for a right-size file with a wrong checksum (the SHA-256), and by about 180,000 px for a 20,000-character mirror. Settings has the same overflow. `overflow-wrap: anywhere` on `.card.error` fixes both.
9. **nit (older)** `web/src/vm/home.ts:136`. The reward card does not use the hosted wording: on a hosted build its download error still says "enter a mirror under Source, in Settings", a field that build does not show.
10. **nit (older)** `core/src/sapling_params.rs:887`. "nothing was kept" is not true when only the second file is wrong: the first, verified, stays in the cache. Harmless.

## Adversarial cases

Run in headless Chrome at 360 x 740: the real Send screen and view-models, the real wasm core in its worker, a hostile local server, the real 52 MB files. Previews came from the mock core. For the scratch build only, `fetch_params` and `params_status` were changed to run without an open wallet (opening one needs a light-client server); the download code itself was untouched. In every refused case the slider stayed held, the button came back, and no bad bytes were cached.

| Input | Observed |
|---|---|
| empty; spaces only | page's own `/sapling-params/`, as the field's placeholder says; 404 read "this wallet's server does not provide this file" |
| no scheme | own host asked, mirror blamed (finding 1) |
| `javascript:`, `file:`, `ftp:`, `http://` alone | refused, "could not download it"; nothing ran |
| `data:text/html,<script>…` | refused, "52 bytes instead of 47958396"; nothing ran |
| `//host/good` | treated as a mirror; files verified |
| with slash, without, spaces around | same mirror, files verified, slider free |
| path with `?x=1` or `#x` | file name lands after the query or fragment; 404 or refusal, the full URL is shown |
| user and password | refused; password shown (finding 7) |
| 20,000 characters | refused; very wide page (finding 8) |
| `<img onerror>` as value and inside a path; newline and `<b>` | shown as text; no element made, nothing ran |
| redirect, same host and other host with CORS | followed, files verified |
| redirect to a host without CORS; redirect loop | "could not download it" |
| redirect to an error page; 200 with an error page; 200 empty; 204; 206 | refused, size given |
| 404; 500 | plain sentence naming the mirror |
| no CORS header; nothing listens; offline | "could not download it" (finding 6) |
| truncated file; one byte too long; right size with one bit changed | refused, "sent the wrong file" |
| second file wrong | refused, slider held (finding 10) |
| cut mid-transfer | "The download was interrupted. Check your connection and try again."; then a good mirror worked |
| offline mid-transfer | first file had finished; second gave the text of finding 6 |
| slow transfer (about 2 s a file) | finished, slider free |
| stalled transfer | finding 4 |
| wrong files planted in the browser cache | not used; the slider stayed held |
| browser refuses site storage | "This browser did not let the wallet keep the files. Allow site data for this page, then try again." |
| hosted build with `?params=http://evil…` | value ignored, own site only; the text names no mirror |
| two clicks at once | one request |
| "Change" during a download that then fails | error dropped, next preview held, download offered |
| status check throws | slider held |
| markup in the recipient, message or error | shown as text |

For the mirrors with a scheme the requests were watched (not for the 20,000-character one): the page's own host was never asked instead.

Secrets: the changed code logs nothing and puts neither seed, password, recipient nor message in the download call, its URL or its error. After a failed download local and session storage were empty, and the address bar and page held no seed words. The only secret-like text that can show is the mirror's own password (finding 7).

## Planted faults

| Fault | Result (test: assertion) |
|---|---|
| Send slider not held | caught: "missing: the slider is held…": expected false to be true (and 3 more) |
| Move slider not held | caught: "Move holds its slider the same way": expected false to be true |
| guard in `confirm()` removed | caught: "missing: the slider is held…": expected '' to contain 'download the private sending fi…' |
| failed status check counts as ready | NOT CAUGHT |
| mirror ignored, own host used | caught: "the download takes the source Settings has": [[]] is not [[mirror]] |
| own host added after the mirror (view-model) | caught: same test, and the hosted-build test in `plain.test.ts` |
| no slash added to the mirror | caught: same test |
| mirror not trimmed | NOT CAUGHT |
| download error swallowed | caught: "a failed download says why" and "an interrupted download…": no error card |
| lost cache not offered again | caught: "the cache lost before confirm": expected undefined to be defined |
| second-download guard removed | NOT CAUGHT; equivalent on screen, the button is disabled |
| last address group dropped | caught: "groups an address without changing it", the Yellowback cards, and the Send card test |
| fee payee not grouped on redeem | caught: "mint, its carrier step, redeem and claim": length 4, got 0 |
| slider fires at 90 | caught in Chrome, mouse and touch: "a partial drag does not confirm": page contains 'Copy txid' |
| error card without `role="alert"` | NOT CAUGHT |
| progress bar without its role | NOT CAUGHT |
| Move does not ask again on a visit | NOT CAUGHT |
| "ready" set after a download without asking the core | NOT CAUGHT; equivalent with the real core, which reports a loaded prover as present |
| core: interrupted text changed | caught: `a_broken_browser_transfer_reads_as_a_sentence`, line 1027 |
| core: raw browser value in a message | caught: same test, line 1037 |
| core: browser stack kept | caught: `a_refused_browser_fetch_reads_as_a_sentence`, line 1019 |
| core: own server called a mirror | caught: `a_missing_or_wrong_file_reads_as_a_sentence`, line 1067 |
| core: hash ignored, size only | caught: same test, line 1088 |
| core, browser half: unverified bytes accepted | NOT CAUGHT (not compiled in the native tests) |
| core, browser half: default host after the mirror | NOT CAUGHT (same reason) |

Web faults ran against all web tests; those not caught there without a browser were run again with the Chrome slider tests. Core faults ran against the `sapling_params` tests.

## Existing checks

- Web: 126 of 126 pass, the Chrome slider tests included; import check and type check pass.
- `cargo check --locked --target wasm32-unknown-unknown` on `web/core-wasm`: passes. The release wasm build and `npm run build` pass, and the bundle carries the commit it was given.
- Core: `cargo test --workspace --locked` passes with the real proving files: 372 passed, 0 failed, 20 ignored (most need a live node).

## Not verified

- The wasm tests in `web/core-wasm/tests` and a real private send proved in the browser: they need a light-client server and a regtest node.
- The two-build comparison of `build-release.sh` (one build was made), and the changed workflows, which were only read.
- The hosted site's response-header policy, which lives in another repository. The page's own `<meta>` policy did not stop the worker from reaching a mirror here; a header policy may.
- Browsers other than Chrome, and real screen readers; the accessibility points come from the page's markup and Chrome's accessibility tree.
- Full browser storage: `cache.put` failures are ignored in the code, so the files would be fetched again on the next visit; read, not proved with an open wallet.
