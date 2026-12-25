# yew/web — YEW in the browser

The third shell on the YEW core (after iOS and Android): the same Rust core compiled to
WebAssembly, a small TypeScript PWA around it. Plan: `docs/plans/yew-web-plan.md`.

```bash
scripts/build-core-wasm.sh     # wasm-pack build core-wasm → src/wasm/ (needs rustup target wasm32-unknown-unknown, wasm-pack)
npm install && npm run dev     # Vite on http://localhost:5173 with COOP/COEP headers
npm run check                  # the import rule + tsc + vitest (the view-models against MockCore)
npm run build                  # dist/ for a local look (needs src/wasm/ built); About then names no commit
scripts/build-release.sh       # dist/ for the ycash-infra web image: the wasm module and the bundle, the commit in About
scripts/test-web-smoke.sh      # headless Chrome walks the built bundle with ?mock=1
scripts/test-web-smoke.sh --kind                     # … on the real core against the kind cluster (vite preview + http://localhost:9067)
scripts/test-web-smoke.sh --kind https://localhost/  # … the bundle the gateway serves (ycash-infra K4), API on the same origin
```

`http://localhost:5173/?mock=1` on the dev server, or a build made with `VITE_MOCK=1`, runs the
screens on `src/mock.ts`, a canned core, without the wasm module or a server, and keeps its (public)
seed in an IndexedDB database of its own, never the wallet's. Every other build ignores `?mock` and
does not contain the mock: a link cannot swap the core of a real wallet. Without it the real core runs in a worker: served
over https the server defaults to the page's origin; in the dev loop type the plain gRPC-web
listener (`http://localhost:9067` on kind). `?params=<base URL>` prefills a mirror for the
proving files (Settings); `VITE_NETWORK` picks the network of a build (default `regtest`);
`VITE_DEFAULT_SERVER` (an https origin) names the light-client server of a build that is served
apart from it, as the default of the server field and as the one entry besides `'self'` in the
page's `connect-src` (`hosted-csp.ts`); `VITE_BUILD_COMMIT` is the yew commit Settings, About shows
(`scripts/build-release.sh` sets it to git's HEAD and checks that it is in the bundle; a build without
it, as `npm run build` makes, shows "unknown").

**The Sapling proving files.** A private send or a shield proves with `sapling-spend.params`
(47,958,396 bytes) and `sapling-output.params` (3,592,860 bytes), 51.6 MB together. With
Source empty in Settings the browser fetches them from the page's own server, at
`/sapling-params/<file>` (ycash-infra's web image serves them there, fetched at build time
against the pinned SHA-256s): `download.z.cash`, the app's default, sends no CORS header, so no
web page can read it. Whatever the source, both files are kept only if their length and SHA-256
equal the pins in `core/src/sapling_params.rs`; a wrong file (for example a server's HTML page)
is refused with its size, and a missing one names the HTTP status. A server that sends nothing for
30 seconds ends the download, and so do an hour in all and Cancel (or Lock, or Forget). Where they are kept: the
browser's Cache API, cache `yew-sapling-params-v1`, per origin (the browser's HTTP cache may hold
a second copy; the image sends them `immutable` for a year). What a reload costs: no download;
the worker reads both files from the cache and hashes them again (about a second on a laptop).
They are fetched again only after the site's data is cleared, or if a cached copy stops matching
its pin (it is then deleted). A mirror typed in Source is asked
instead of the default, never before it, and is kept with the wallet for the next visit. One from a link
(`?params=<base URL>`) is used on that visit only and does not replace the kept one. The review card
names the address in use. It is an `https://` URL (`http://` only on localhost or 127.0.0.1; a path that
starts with one slash is on the page's own server) of at most 2000 characters, written as the browser
resolves it: a user name or password, a query, dot segments, backslashes, encoded slashes and a host in
another form (`127.1`, letters that become punycode) are refused. A mirror must send CORS headers and the
files themselves: a redirect is refused, so the address shown is the one that serves them. The policy in
`index.html` (`<meta>`) does not govern this download: it runs in a worker, and a worker obeys only the
`Content-Security-Policy` response header of its own script. A server that sends that header on the
worker script (`assets/worker-*.js`) must name the mirror's origin in its `connect-src`. A server that sends none (`vite preview`, `python3 -m http.server`, a plain static
host) lets the wallet use any mirror with CORS; the pins still decide what is kept.

**The hosted fast-testnet wallet.** `https://fastnet-wallet.ycash.team` serves this bundle built
with `VITE_NETWORK=testnet` and `VITE_DEFAULT_SERVER=https://fastnet-lightwallet.ycash.team`, by
`.github/workflows/web-wallet-deploy.yml`, run by hand (Actions, "Run workflow" on `upgrade/vault`, or on `upgrade/pqready` once the fast
testnet's nodes run 6.25.x and say `rpcversion` 14;
the repository variable `WEB_WALLET_DEPLOY` must be `true`). A deploy is a deliberate act by a
maintainer who has read the merged commit: a merge alone never changes what the name serves. A testnet build shows "Fast
testnet: coins here have no value" above every screen. The proving files are on the same origin,
under `/sapling-params/`: the workflow takes them from the project's own copy (ycash-infra release
`zcash-params-v1`) and uploads them only if they match the pins in `core/src/sapling_params.rs`
(`scripts/sapling-params-pins.sh` reads them). Such a build cannot change its server or set a
mirror (its screens and its core calls take neither): onboarding shows the one server read-only and Settings has no
Source field, each with a sentence saying so (`src/plain.ts`). A second tab on the same wallet says
"This wallet is open in another tab or window" (the first holds the browser storage), and a
passkey request can be cancelled and times out after two minutes. The bucket, the CloudFront distribution and the
response headers (the content security policy among them) are the operations repository's.

It is hosted for the testnet only, and that is a decision about trust, not about readiness. A web
page is whatever its server sends on that visit: whoever can change the files behind that name (a
push to `upgrade/vault`, the deploy workflow, the hosting account, the DNS zone) can serve code
that reads the seed when it is unlocked, and a browser has nothing that pins a page to a reviewed
build. The content security policy (for the core's worker, the response header's) stops code and connections from anywhere else (an injected
script, a request to another host); it does not stop a changed bundle served from the wallet's own
origin. What can be done is to notice: the bundle is reproducible, `/BUNDLE-SHA256SUMS` is served
beside it, and `RELEASE_BUNDLE_HASH=<the hash in the deploy run's summary> scripts/verify-bundle.sh
https://fastnet-wallet.ycash.team` compares what the name serves with a build of the commit (set
the three `VITE_` values when rebuilding: `VITE_NETWORK`, `VITE_DEFAULT_SERVER`, and
`VITE_BUILD_COMMIT`, the commit's full hash). Money belongs in the apps, whose builds are signed and do
not change between two visits.

Rules (as `app/lib`): the TypeScript never constructs transaction bytes, keys or scripts, and
never imports a crypto, SQLite or socket package (`scripts/check-web-imports.sh`). Its only
network destinations are its own origin (the gateway), a mirror set in Settings and, in a build made
with `VITE_DEFAULT_SERVER`, that light-client server. `src/core.ts` is the whole surface the
screens see (the W1a contract); `src/keystore.ts` keeps the seed encrypted at rest (WebAuthn
PRF or PBKDF2 → AES-GCM, in IndexedDB).
