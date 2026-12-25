CHANGES NEEDED

Reviewer D (adversarial inputs, planted faults). Branch b7/web-followups, reviewed head 6daca67710a77882b9c03346378512b82790035d, diff 23f19e5b..HEAD.

No blocker. Three should findings, five nits. No wrong file was ever used or kept: the hash rule held against every hostile answer tried.

## Findings

1. **should. A "path on this site" can be another host.** web/src/plain.ts:52-63 (`mirrorBase`), shown by `downloadSource`, plain.ts:66-72.
   - Input: `/.//evil.example/p` in Source, or `?params=/.//evil.example/p` in a link. Also `/a/..//evil.example/p`, `/%2e//evil.example/p`, `/./\evil.example/p`.
   - The checks look at the typed text and at the origin. The parser then removes the dot segment, and `u.pathname` is `//evil.example/p`. `mirrorBase` returns `//evil.example/p/`.
   - `fetch` reads that as an address on evil.example. In Chrome, a worker asked for `//127.0.0.1:9102/p/f` did reach the other server.
   - The cards say `this site (//evil.example/p/)`. That is false: the request leaves the site.
   - On an http page the request is plain http, which the rule forbids for a mirror.
   - The bad base is also kept. On the next visit `mirrorBase` refuses its own output, so downloads fail until Source is changed.
   - The files are still checked against the pins. The harm is a request to a host the user is told is not used, and a broken rule.
   - Fix: refuse when the resulting base starts with `//`. Test the four inputs above, and that `mirrorBase(mirrorBase(x))` equals `mirrorBase(x)`.

2. **should. The policy in index.html does not govern this download, but the texts say it does.** web/README.md:45-49, web/src/plain.ts:74 (`MIRROR_NEEDS`), core/src/sapling_params.rs:905. The fix report, remark A5, says "as shipped every mirror except download.z.cash is refused".
   - The download runs in a dedicated worker loaded from a URL (web/src/core.ts:223). Such a worker takes its policy from its own response header, not from the page's `<meta>`.
   - Run in Chrome 159 with the policy text of index.html. `<meta>` only: the page's fetch to another origin was refused, the worker's fetch succeeded. Policy also sent as a header on the worker script: both refused.
   - So on a server that sends no policy header (`vite preview`, `python3 -m http.server`, any plain static host), every mirror with CORS works, and `?params=` in a link can set and keep one.
   - The README tells the operator to add the origin in `index.html`. For this download only the header on the worker script counts.
   - Whether the real deployments send that header on the worker script was not checked. vite.config.ts says the ycash-infra image does.
   - Fix: correct the README and the remark. Say that the header is required, on the worker script too. No change to the policy is asked for.

3. **should. Rules that no test defends.** Each fault below was planted alone and every test that covers the file passed.
   - W4, plain.ts:60: password check removed. `https://:pw@m.example/` has a password and no user name; no test has it.
   - W19, plain.ts:59: `http://evil.localhost/` accepted. No test has a subdomain of localhost.
   - W11, plain.ts:62: the typed text returned instead of the parsed address. No test has `https://\host`, an upper-case scheme or a homoglyph host, so the punycode form on the cards is untested.
   - W15, web/src/vm/settings.ts:72: Forget does not cancel the download. Forget then waits behind the whole download. Only Lock is tested.
   - W18, web/src/keystore.ts:153: `updateMeta` writes a record back after Forget. The fix report names this race as fixed; nothing tests it.
   - W20, web/src/dom.ts:23: text inserted as HTML. The rule holds today, but no test puts markup in an error or in a mirror.
   - X4, core/src/sapling_params.rs:1117: a refused body is not ended. Its connection can then stay open after the refusal.
   - X5, sapling_params.rs:1179: a cancel between the two files is ignored.
   - X7, `clear_timeout_with_handle` in `unless_stalled`: the timer is not cleared. Every download longer than 30 seconds would then be stopped.
   - R10, sapling_params.rs:274: only the first 8 characters of the SHA-256 compared.

4. **nit. The limit is a stall limit, not a limit on the download.** sapling_params.rs:858. A server that sends one byte every 29 seconds is never stopped. The core answers one call at a time, so sync waits meanwhile. Cancel, Lock and Forget do end it. A least rate or a total limit would close it.

5. **nit. A tampered record breaks the second unlock.** web/src/vm/settings.ts:44. With `paramsMirror` = `5` or `null` in the record: the error card says `text.trim is not a function`, and `restoreMirror` throws at the next unlock in the same page. A reload recovers. Accept only a string.

6. **nit. A redirect is followed and not told.** sapling_params.rs:1172. A mirror may answer 302 to another host. The texts and cards name only the first. The hash check still applies. `redirect: "error"`, or a sentence in the README, would settle it.

7. **nit. A link replaces the kept mirror without asking.** web/src/vm/settings.ts:44. The author names this. With finding 2 it reaches further than the report says.

8. **nit. No bound on the length of the mirror.** A 200,000 character https address is accepted and kept.

R8 (sapling_params.rs:1020, a bad kept copy is not dropped) also passes all tests. Its effect is small, because a copy is checked at each use and replaced by the next good download.

## Mirror strings tried on `mirrorBase`

| Input | Result |
|---|---|
| `/.//evil.example/p` and its three variants | accepted, another host (finding 1) |
| `//evil.example/`, `/\evil.example/`, `/<tab>/evil.example/`, `/<newline>/evil`, `\\evil` | refused |
| `javascript:`, `data:`, `blob:`, `file:`, `ftp:`, `https:/evil`, `https:evil`, `ht<tab>tps://` | refused |
| `http://127.0.0.1.evil.example`, `http://localhost.evil.example`, `http://evil.localhost`, `http://localhost.`, `http://localhost@evil.example`, `http://127.0.0.2`, `http://[::1]/` | refused |
| `http://0x7f.1/`, `http://127.1`, `http://127。0。0。1/` (unicode dots), a circled-letter `localhost` | accepted as 127.0.0.1 or localhost, shown so: right |
| `https://` with a Cyrillic letter in the host | accepted, shown in punycode: right |
| `https:///evil.example`, `https://\evil.example`, `https://a%2eexample/`, `https://a/%2e%2e/b/../c` | accepted, shown in the parsed form: right |
| `https://[::1]:8/`; port 99999; a right-to-left mark in the host | accepted; refused; refused |
| `https://a/<img src=x>` | accepted, percent-encoded, drawn as text |
| Stored `javascript:alert(1)`, `http://evil.example/`, `//evil.example/` | refused at use, nothing asked |

## A hostile mirror over real HTTP

The real browser half in a Chrome worker, against a local server. After each case the cache held 0 entries, `cached()` was none, and the server saw the connection closed.

| Answer | End |
|---|---|
| 200 with HTML, 43 bytes | wrong file, 43 bytes |
| 500 with HTML | HTTP 500, body not used |
| Right Content-Length, cut after 1000 bytes | interrupted |
| One byte short | wrong file |
| Right length, wrong bytes | wrong file, fingerprint |
| Endless body | refused after the pin's length; the server had sent 58.7 MB |
| 302 to another path of the same server | followed, then refused by size |
| Empty | wrong file, 0 bytes |
| Never answers, cancelled at 1.5 s | cancelled at 1.5 s |
| 10 bytes a second, cancelled at 1.5 s | cancelled at 1.5 s |

What the mirror saw: the path, `Origin`, and a `Referer` with the origin only. No cookie, no wallet data, no page query. No text from the mirror reached an error.

## Planted faults

W: vitest without the slider file. W18 and W20 were also run with the Chrome slider file. R: cargo test. X: the Chrome wasm test. In params.test, "only an https address" is short for that test's full name.

| Fault | Caught by |
|---|---|
| W1 http on any host | params.test "only an https address" |
| W2 localhost by prefix (`127.0.0.1.evil.example`) | params.test "only an https address" |
| W3 user name not checked | params.test "only an https address" |
| W4 password not checked | **none** |
| W5 query not checked | params.test "only an https address" |
| W6 fragment not checked | params.test "only an https address" |
| W7 origin of a path not compared | params.test "only an https address" |
| W8 leading `//` not refused by itself | none; no harm found, the origin check covers it |
| W9 any scheme | params.test "only an https address" |
| W10 the refusal repeats the text | params.test "only an https address", "one that cannot be used is refused" |
| W11 typed text returned, not the parsed address | **none** |
| W12 mirror not validated at download | params.test "one that cannot be used is refused", "goes through the worker's client"; send-review.test |
| W13 hosted build uses the mirror | params.test "is kept with the wallet" |
| W14 Lock does not cancel | params.test "Lock does not wait for a download" |
| W15 Forget does not cancel | **none** |
| W16 Cancel waits in the queue | params.test "Cancel ends it at once", "Lock does not wait" |
| W17 a waiting download starts after Cancel | params.test "Cancel ends it at once" |
| W18 `updateMeta` restores a forgotten record | **none** |
| W19 subdomain of localhost accepted | **none** |
| W20 text drawn as HTML | **none** |
| R1 hash ignored at the right length | native `bytes_that_are_not_the_pinned_file…` |
| R2 kept copy not checked | native `the_browser_download_keeps_verified_files…` |
| R3 length not bounded | native `bytes_that_are_not_the_pinned_file…` |
| R4 HTTP status not checked | native `an_http_error_is_told_by_its_status…` |
| R5 kept before it is checked | native `bytes_that_are_not_the_pinned_file…`, `the_browser_download_keeps…` |
| R6 Cancel goes on to the next source | native `a_cancel_asks_no_further_source` |
| R7 own site asked although a mirror is set | native `a_mirror_is_asked_alone…` and five more |
| R8 bad kept copy not dropped | none; small effect, see above |
| R9 user part shown in a text | native `no_text_shows_a_password…`, `no_answer_reads_as_a_sentence` |
| R10 hash compared by 8 characters | **none** |
| R11 a stall told as a cancel | native `a_download_that_stops_says_how` |
| X1 the limit stops nothing | Chrome wasm, the run ends without a result |
| X2 `cancel_fetch` does nothing | Chrome wasm `a_cancel_ends_the_download` |
| X3 limit ten times longer | Chrome wasm `a_broken_or_silent_transfer…` |
| X4 refused body not ended | **none** |
| X5 cancel between two files ignored | **none** |
| X6 request without an abort signal | Chrome wasm, two tests |
| X7 timer not cleared | **none** |
| X8 reason of a stop lost | Chrome wasm, two tests |

## What ran

- npm ci. vitest: 148 passed, 0 failed, 0 skipped, the Chrome slider tests included (Chrome 159, headless).
- The import rule: pass. `tsc --noEmit`: pass, once the generated wasm bindings were present; without them it stops on the missing module.
- cargo test -p yew-core --locked sapling_params: 16 passed.
- web/core-wasm `--test params` in headless Chrome: 3 passed. Built with lower optimisation and no LTO, to save time, and run with wasm-bindgen-test-runner, not wasm-pack.
- 39 planted faults, one at a time per checkout, each taken back.

## Not verified

- The whole wallet against a node, and a payment after a download.
- Two tabs, and Forget during a real download: read in the code only. The second tab is stopped by the storage lock before Settings can be opened.
- The full 30 second wait on a real server: the repository's own test shortens the timer.
- The two real files through the browser: not downloaded here. `real_parameters_verify…` skips itself without them.
- A redirect to a different host with the wallet's own code: only a plain worker was tried across hosts.
- Firefox and Safari. build-release.sh and the workflow steps. The header the real deployments send.
