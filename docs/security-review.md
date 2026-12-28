# YEW — security review of the core and the app (Phase W5)

_Plan: `docs/plans/yellowback-wallet-plan.md` §7 W5, D-W-5, D-W-6, D-W-11, §3.5. Reviewed at
`yew` `29e1ae4` (W4 delivered); the fixes below are the W5 commits that follow it. Severity:
**High** = funds or the seed at risk from a remote party; **Medium** = at risk from a
local attacker (device access, backup, memory) or a wrong assumption in the plan; **Low** =
hardening; **Info** = a property worth recording. Every finding says what was done._

## Summary table

| Id | Area | Finding | Severity | Status |
|---|---|---|---|---|
| S-1 | seed and keys | Nothing was wiped: the 64-byte seed, HMAC outputs, WIF payloads, the bridge's mnemonic / passphrase / WIF strings and the wrap key all stayed in freed memory | Medium | **fixed** (`keys::wipe`, `SecretString`, `Drop` on `ExtendedPrivKey` / `AddressKey` / `WrapSecret`, `bip39/zeroize`) — residual copies recorded |
| S-2 | gate | Every `SendTransaction` is behind both gate layers; no `cfg(test)` / feature bypass | Info | verified (call-site table below) |
| S-3 | TLS | `plain` was refused on mainnet only; the plan says "TLS required outside regtest" — testnet accepted plain | Medium | **fixed** (`Server::parse_for`: regtest only, core and CLI; the app's switch shows on regtest only) |
| S-3b | TLS | No certificate pinning setting | Low | **fixed in the core** (`Server::ca_pem`, `yew-cli --ca-pem`): a PEM trust anchor that replaces the system roots; a SHA-256 fingerprint pin is not possible without `rustls` as a direct dependency (allow-list) — recorded. App setting deferred (needs a bridge parameter and a Settings field) |
| S-3c | TLS | The host part of `host:port` was not validated; `/`, `?`, `@`, `#` or spaces could reshape the URI | Low | **fixed** (DNS name, IPv4 or `[IPv6]` only) |
| S-4 | server trust | Which answers are acted on without a local check | Info | recorded (table below); matches the trust statement |
| S-5 | storage | The SQLite cache was created `0644 & ~umask`; it holds the address list, history and the wrapped imported keys | Low | **fixed** (`0600` on Unix at every open) |
| S-5b | storage | "Rebuild from chain" (delete the file, restore from seed) loses the imported keys **and any mint / claim between its carrier step and its main step**: the carrier is P2SH, `GetAddressUtxos` never lists it, and without the `mints` row the wallet cannot finish or sweep it (`CARRIER_VALUE` stranded) | Medium | **deferred**: the app never deletes the file by itself, "Forget this wallet" is the only path and it warns; a recovery (scan own history for carrier fundings and rebuild the row) is a W6 item. Recorded in the README |
| S-6 | app / Android | `allowBackup` was the default (`true`): the keystore ciphertext and the SQLite cache went into device / cloud backups | Low | **fixed** (`allowBackup=false`, `fullBackupContent=false`, `dataExtractionRules` excluding everything) |
| S-7 | bridge boundary | What Dart passes and what the core checks | Info | verified (table below); no gap found beyond S-3c |
| A-1 | app / keystore | Seed and passphrase in `flutter_secure_storage`: iOS `first_unlock_this_device` (non-migrating); Android AES-GCM under an Android Keystore key. The "device unlock" toggle was an app-level `local_auth` prompt only | Medium | **fixed** (audit G-10): with the toggle on, the seed and passphrase move to a presence-bound entry (`AndroidOptions.biometric(enforceBiometrics)` in its own namespace; iOS `userPresence` access control under its own service name) and the platform prompts on read; `userPresence` / biometric-or-credential so re-enrolment does not strand the item. Unverified on hardware |
| A-2 | app / logging | The seed is never logged or `Debug`-printed: no `print` / `debugPrint` / `log` under `lib/` names it; the core's error strings never include a mnemonic (`bip39` errors carry an index, not a word); the core itself has no `log` dependency. But `init_app` called the bridge's `setup_default_user_utils`, which (the crate's `log` feature is on by default) installs a **Trace-level console logger** — every dependency's records (h2 frames, rustls handshakes, server hosts) would reach logcat / os_log in release builds | Low | **fixed**: `init_app` calls `setup_backtrace()` only |
| A-3 | app / screenshots | No `FLAG_SECURE`: the recovery phrase and the WIF could be screenshotted, screen-recorded or shown in the app switcher | Low | **fixed on Android** (`MethodChannel cash.ycash.yew/screen`, `MainActivity.kt`, on the seed, export and import screens). iOS has no flag; an app-switcher blur is deferred (unverifiable without Xcode) |
| A-4 | app / clipboard | The WIF screen has a Copy button (the user's action); the seed screen has none; nothing copies by itself. On Android < 13 the clipboard is readable by other apps | Low | accepted; the WIF warning text stays |
| A-5 | app / semantics | The seed words are `Chip` labels: an accessibility service (screen reader) can read them. No `ExcludeSemantics` | Low | accepted: a blind user needs them read; the screen is behind the device prompt |
| A-6 | app / telemetry | No crash reporter, analytics or network plugin: the only network user is the core's gRPC (`INTERNET` permission) | Info | verified; documented in `docs/release.md` §6 |
| Z-1 | shielded / keys | Where the Ycash Sapling spending key lives (S2) | Info | verified: derived at unlock, held as wiped bytes, never written; tests scan every file of the private store |
| Z-2 | shielded / params | Integrity of the 52 MB proving parameters fetched on first private send (S0-2) | Info | **by design**: length + SHA-256 pins, `.part` then rename, re-verified once per session before the prover loads; no URL compiled in |
| Z-3 | shielded / TLS | The light library opens its own connection for the scan with the platform roots: a pinned certificate (S-3b) cannot be honoured there and iOS has no native-roots backend | Medium | **Closed 2026-10-04**: the scan and registration run over YEW's own channel (`Options::channel`, x402-ycash `lightchan`), so iOS gets the webpki roots and a pinned certificate applies to the private scan; the S2 refusal of private sync while a pin is set was removed on the owner's decision (`yec_private::tests::pinned_server_syncs_privately_over_the_pinned_channel`) |
| Z-4 | shielded / gate | A shielded spend must not reach any transparent output class | Info | **fixed by construction**: gate path `Shielded` refuses any transparent input, JoinSplit, `OP_RETURN` or `TOKEN_VALUE` output; the node's `ValidateRawTransaction` answered `ok` on both lines |
| Z-5 | shielded / notes | A built spend is recorded (its notes count as spent) before the gate and `SendTransaction`; a refused broadcast leaves them unavailable until the payment expires (target + 40 blocks, and 2.5 hours) | Low | accepted (the library's semantics; `zcash_client_sqlite` has no "forget this unmined transaction") |
| Z-6 | shielded / server | What the server can do to the private side | Info | recorded (below) |
| Z-7 | dependencies | `cargo audit`: RUSTSEC-2026-0009 (`time` 0.3.37, RFC 2822 parsing DoS); the fix is unreachable while librustzcash6's `zcash_client_backend` pins `time-core =0.1.2` | Low | **resolved**: the locks now carry `time` 0.3.55 (fixed in 0.3.47), so the exception was removed from `scripts/audit-exceptions.txt` and `osv-scanner.toml` (2026-12-13) |
| Z-8 | shielded / signing | Shield (S4 move to private) signs transparent inputs with the librustzcash6 builder (`transparent-inputs`, secp256k1 0.29), not YEW's ZIP-243 signer: YEW's serializer makes no Sapling outputs | Info | **by design**: YEW selects the coins (`select_yec`, class `YEC` only, no reserve override) and hands the builder only those keys for one call (wiped after); gate path `Shield` admits class `YEC` inputs only, a Sapling output, no spend, no payload, no token-valued output; the node's `ValidateRawTransaction` checks the exact bytes; the built fee must equal the previewed one |
| Z-9 | shielded / reorg | A reorg within ten blocks of the account birthday stopped private sync for good: the light library rewinds `at − 10`, which the store refuses below its oldest checkpoint (`RequestedRewindInvalid`), so a new or freshly restored wallet meeting a reorg in its first blocks could never sync again (found by S5 `s5_reorg_private_and_public` R1 on both lines) | Medium | **fixed in the light library** (x402-ycash `36ffe38`, merged in `0c1d301`, which YEW now pins): when the store refuses the ten-block rewind, `sync` rewinds to the block before the birthday with the chain state the server reports for it now (`GetTreeState`, so a branch that replaced the birthday block is handled) and rescans from the birthday, at most three times per sync (`MAX_BIRTHDAY_REWINDS`; a fourth refusal is returned). The library also covers what YEW's workaround did not: the same refusal on a quiet chain (any reorg with no Sapling output between the birthday and the rewind height, not only the first ten blocks), and a branch that replaced Sapling outputs *below* the birthday (the frontier saved at import then conflicts with the server's; the store's tree is truncated, in one transaction, to the frontier 100 blocks further down, which both chains share); the rewind is counted in `reorgs` and in `birthdayRewinds`. YEW's workaround (`MAX_CLAMPED_REWINDS`, `rewind_to_birthday`, the retry loop in `Shielded::sync`) is removed: `Shielded::sync` calls the library once and reports `reorgs` and `birthday_rewinds` from it. `s5_reorg_private_and_public` green on both lines after the removal |
| Z-10 | transparent / reorg | The public history scan never re-read blocks it had scanned: a public receipt dropped by a reorg stayed "confirmed at height h" (the balance was right, `GetAddressUtxos` is re-read in full) | Low | **fixed** (`sync::REORG_WINDOW`): the last ten scanned blocks are read again every sync; a row there no address lists again becomes pending (height 0) until it is seen mined. Residual: a two-step mint row already advanced from a confirmation that a reorg later drops does not move back (recorded; ten-block reorgs on mainnet are not expected, and the node refuses anything built on the dropped state) |
| Z-11 | shielded / reorg | What a reorg does to the private balance (S5 devnet, both lines) | Info | recorded: a receipt re-mined in a competing block is counted once at its new height; a receipt whose block is dropped and which is back in the mempool leaves the spendable balance and shows as pending incoming (total unchanged) until mined again; a private send dropped by a branch past its `nExpiryHeight` is expired in history and its notes are spendable again (spent again on the devnet). Reorgs deeper than the store's 100 checkpoints are out of scope (chain-viz C-F33) |
| Z-12 | shielded / sync | An abandoned private sync (its future dropped mid-await) left its progress ticker reading the store every 400 ms forever | Low | **fixed** (`StopOnDrop`); a sync killed with SIGKILL or dropped at any await point resumes to the same balances, notes and memos (`s5_interrupted_sync_resumes`, both lines) |
| Z-13 | shielded / signing | The vault network upgrade (`6d5b7a31`) changes the branch id every Sapling spend, shield and unshield commits to; the private side's Ycash parameters had no Vault activation, so past it the light library's branch check refused every private sync and send (upgrade plan finding 58) | Medium | **fixed** (`up/yew-shielded`): librustzcash6 4867cf85 (`BranchId::Vault`) and x402-ycash light `upgrade/vault` by git rev; regtest takes the server's activation height (`GetChainInfo.upgrades`), mainnet and testnet the compiled-in ones (none until a release sets one, so a server announcing Vault there is refused); a plan made before the activation and confirmed after it is refused (`check_branch_at`: the plan's target branch must equal the next block's) and planned again. Unit tests at the boundary; devnet `s2_` and `s4_` green past the activation (ycash-dd `upgrade/vault`) |
| A-7 | app / passphrase | The BIP39 passphrase is stored in the keystore beside the seed so unlock needs no typing; the passphrase therefore adds nothing against a keystore compromise, only against a seed-only backup thief | Info | recorded (by design; the backup screen says the phrase alone restores only without a passphrase) |
| Z-14 | dependencies | `cargo audit` / OSV: RUSTSEC-2026-0459 (`libsqlite3-sys` 0.37.0 bundles SQLite < 3.54.0, CVE-2026-119375, CVSS 6.8): a local attacker who can plant a crafted `-wal` file (of a different page size) beside a database the wallet opens can make SQLite return uninitialised page-cache memory, i.e. stale process memory, possibly key material. The fix (`libsqlite3-sys` 0.39) needs `rusqlite` 0.41. YEW pins `rusqlite` =0.39.0 (`core/Cargo.toml`) and is held there by `zcash_client_sqlite` 0.20.2 and `schemerz-rusqlite` from librustzcash6; librustzcash6 is additionally capped by arti (`tor-dirmgr` requires `rusqlite` >= 0.36, < 0.40; its newest release < 0.41), which does not reach YEW (no `tor-*` or `arti` crate in `Cargo.lock`, `yewd/Cargo.lock` or `web/core-wasm/Cargo.lock`). So it is a coordinated upgrade, not a lockfile edit. **The browser build** links a different SQLite: on wasm32 `rusqlite` uses `sqlite-wasm-rs` 0.5.5, which compiles its own SQLite 3.53.0 (same bug, not fixed by `rusqlite` 0.41, flagged by no scanner; `libsqlite3-sys` is in `web/core-wasm/Cargo.lock` but `cargo tree --target wasm32-unknown-unknown -i libsqlite3-sys` prints nothing) | Low | **fixed** (2026-11-11, `up/b2-sqlite-041`; was excepted until 2026-12-11). Native: `rusqlite` =0.41.1 (`core/Cargo.toml`) with `libsqlite3-sys` 0.39.1, bundled SQLite 3.54.1, in `Cargo.lock` and `yewd/Cargo.lock`, possible since librustzcash6 6ff87bc9 (#24) lets `zcash_client_sqlite` and `schemerz-rusqlite` take `rusqlite` >=0.39, <0.42 (its own lock stays on 0.39 only for the optional `tor` feature, which YEW does not enable). Browser: `sqlite-wasm-rs` =0.6.3 (SQLite 3.54.1) with `sqlite-wasm-vfs` =0.3.0 (`web/core-wasm/Cargo.toml`, and the x402-ycash light library YEW pins). Every librustzcash6 rev moved from cc6068ea to 6ff87bc9 and the light library to the commit that makes the same move. The exception lines are gone from `scripts/audit-exceptions.txt` and `osv-scanner.toml`; a wallet database written by the 0.39 build opens and reads back under the 0.41 build (`core/tests/sqlite_upgrade.rs`). |

## S-1 — where the seed and the keys live

**Before.** `Wallet::open` derived the 64-byte seed on the stack, the account `xprv` from it,
and dropped everything without overwriting. `bip39::Mnemonic` was built without its `zeroize`
feature. The bridge hands `create_wallet` / `unlock` / `import_wif` plain `String`s, freed
untouched. `secp256k1::SecretKey` is `Copy` and has no drop-time erasure of its own (it offers
`non_secure_erase`). `store::wrap_key`'s unwrapped secret `Vec` and the WIF payload `Vec` were
dropped as they were.

**Now** (`core/src/keys.rs`, `wallet.rs`, `api.rs`):

- `keys::wipe(&mut [u8])`: volatile zero writes plus a compiler fence. No `zeroize` crate is
  added (plan §3.3 allow-list); `zeroize` is already in the tree through `rustls`, which is why
  enabling `bip39`'s `zeroize` feature costs nothing — the `Mnemonic` now wipes its word
  indices on drop.
- `keys::SecretString`: an owned `String` wiped on drop, never `Debug`-printed. The bridge's
  mnemonic, passphrase and WIF strings are wrapped in it on entry (`create_wallet`, `unlock`,
  `check_seed_words`, `import_wif`).
- `Wallet::open` wipes the seed array after `from_parts` (success or failure).
- `ExtendedPrivKey::master` / `child` copy the HMAC output into an array and wipe it, and wipe
  the hardened-path copy of the parent key. `impl Drop for ExtendedPrivKey` wipes the chain
  code and `non_secure_erase`s the key; `impl Drop for AddressKey` erases its key.
- `WrapSecret` (the imported-key wrapping key, `HMAC-SHA256("yew-wrap", seed)`) is wiped on
  drop; `key_for_hash` and `import_wif` wipe the unwrapped / to-be-wrapped 32 bytes.
- `encode_wif` / `decode_wif` wipe the payload.

**Seed scope: one seed, two pools** (yew-shielded plan S0-1, 2026-10-04). The seed now
derives the transparent keys at `m/44'/347'/0'` (BIP44, `keys.rs`) and the Ycash Sapling keys
at `m/32'/347'/0'` (ZIP-32 account 0, `shielded_keys.rs`), both exactly as Ywallet derives a
Ycash account (`zcash-sync/src/key2.rs` `derive_secret_key`, coin type 347 on every network),
so a seed backup restores both pools in either wallet. Consequence for the threat model: the
seed backup, and anything that reads the seed at unlock, now also controls shielded funds and
can view every shielded payment. The Sapling extended spending key is held as 169 serialized
bytes, wiped on drop (`SaplingAccount`); `sapling-crypto`'s typed key has no erasure of its
own, so its transient copies are best effort like `secp256k1::SecretKey`. The Sapling keys are
used by the private sync and send since S2–S4 (2026-10-04); the user-facing statement in
`docs/trust.md` and `app/lib/trust_text.dart` was rewritten in S3 to describe the two kinds of
YEC.

**What stays in memory, and for how long.** While a wallet is unlocked: the account key
`m/44'/347'/0'` (`KeyRing`) and the wrap key, for the whole session — D-W-6 says "derived keys
in memory only", and this is the minimum for signing without the seed. Address keys are
derived per use (`key_for_hash`) and dropped with the transaction. The seed itself exists
only inside `Wallet::open`. `lock()` drops the handle (all of the above).

**Residual, accepted.** (a) Rust may copy a `[u8; N]` or a `SecretKey` (it is `Copy`) into a
register or another stack slot the wipe does not see; the wipe guarantees the *allocation we
own* is cleared, nothing more. (b) The Dart side: the seed is a Dart `String` (immutable,
garbage-collected, not wipeable) from the keystore read until the bridge call returns; the
generated mnemonic comes back from `create_wallet` once, by value, and is stored by the app
(D-W-6). (c) `flutter_rust_bridge`'s own decode buffer for a `String` argument is the bridge's
allocation, freed unwiped. A memory dump of the running app therefore reveals the account
`xprv` and the wrap key (always), the seed words (around unlock), and any address key in use.

## S-2 — the gate: every broadcast, proven

`send_transaction` (`net/compact.rs:237`) has exactly these callers in `core/src`
(`grep -rn send_transaction core/src`), and nothing under `core/cli`, `core/tests` or `app/`
calls it or `SendTransaction` directly:

| Call site | Guarded by, in the same function, before the send |
|---|---|
| `build/mint.rs` `try_and_send`, called from `carrier_step`, `finish` (MINT) and `sweep` | `gate::check_local(Path::Carrier / CarrierFromPq / Mint / Sweep)`, then `gate::dry_run` |
| … from `build/mint_sapling.rs` `carrier_step_sapling` | `gate::check_local(Path::CarrierFromSapling)`, `gate::dry_run` |
| … from `build/yec_send.rs`, `build/yed_transfer.rs` `broadcast`, `build/yec_move.rs` `confirm_shield`, `build/yec_private.rs` `confirm_yec_send` | `gate::check_local(Path::Yec / YecToPq / YedTransfer / Shield / Shielded)`, `gate::dry_run` |
| … from `build/release.rs` `broadcast` | `gate::check_local(Path::IntentRelease / PqSweep)`, `gate::dry_run` |
| … from `build/redeem.rs` `broadcast` and `build/claim.rs` `finish` | `gate::check_local(Path::Redeem / Release / Claim(vault))`, `gate::dry_run` with the planned burn |
| `build/mint.rs` `plain_send`, called from `build/pq_send.rs` and `build/sapling_pq.rs` `broadcast` | `gate::check_local(Path::PqSpend / PqToSapling / SaplingToPq)`, `gate::dry_run` |

**Recorded before it leaves.** Between the two layers the transaction and the locks of its coins are
written (`mint::send_recorded`, the private store). From then on its coins are held until
it is mined or has expired, whatever a server answers; a mined payment keeps its record and its locks
until its block is 100 deep. The
preview of a YED transfer is dry-run as a copy without signatures and judged by `accept_preview`
(`accept` without `valid`, and no unconfirmed input); a refused preview cannot be confirmed.

`check_local` is the local layer (`check`); `dry_run` is, unless the `Validator` is
`Absent`, the node's `ValidateRawTransaction` with `accept` (`valid && verdict == "ok" &&
burned == planned && !wouldBeRejected`). `Absent` refuses every path that `needs_yellowback()`
and lets only the YEC path through on the local layer. There is no `cfg(test)`, `cfg(feature)`
or environment read anywhere in `gate.rs`, and the crate has no feature flags of its own
(`core/Cargo.toml`). `Validator` is built only by `Validator::detect` (a probe); the one other
mention of `Validator::Absent` (`api.rs:1302`) is a `match` arm, not a construction. A library
user of `yew-core` could call `CompactClient::send_transaction` on bytes of their own: that is
outside the wallet's surface (`api.rs` exposes no raw send) and is accepted.

## S-3 — TLS

- Scheme: `https://` unless `plain`; `h2` over `rustls` (`tonic` `tls-ring`,
  `tls-native-roots`, `tls-webpki-roots`): the platform's root store (`rustls-native-certs`)
  **plus** the Mozilla bundle (`webpki-roots`, pinned; audit G-4) — `rustls-native-certs` has
  no iOS backend, so on iOS the bundle is the root store. The device's own additions apply
  where native roots load; a device's removal of a Mozilla root does not.
- `plain` is a `Server` field; **`Server::parse_for(network, …)` refuses it outside regtest**
  and is the only constructor the bridge (`api.rs::parse_server`) and the CLI use. Before W5
  testnet accepted plain (`api.rs`, `main.rs` tested `== Mainnet`); the plan's §3.5 says
  regtest only. The app's "plain" switch now appears on regtest only.
- Pinning: `Server::ca_pem` — a PEM certificate (the server's self-signed certificate or its
  private CA) used as the **only** trust anchor (`ClientTlsConfig::ca_certificate` without
  `with_native_roots`). Host-name verification still applies (`rustls` checks the SAN against
  the host). A SHA-256 *fingerprint* pin would need a custom `ServerCertVerifier`, i.e.
  `rustls` as a direct dependency (`tonic` 0.14 offers no verifier hook on `ClientTlsConfig`);
  that is an allow-list decision (plan §3.3) left to the owner. The CLI takes `--ca-pem PATH`;
  the app's Server screen and Onboarding take the PEM (`ca_pem` on `set_server` /
  `probe_server` / `create_wallet` / `unlock`; audit G-4), kept in the settings JSON.
- `Server::parse` accepts a DNS name (`[A-Za-z0-9.-]`), an IPv4 address or a bracketed IPv6
  address and a port; anything else is refused before an `Endpoint` is built.

## S-4 — what the server says that the wallet acts on

The trust statement (`docs/trust.md`) promises: the server cannot spend, it can lie about the
chain. Concretely, acted on **without a local check**:

| Answer | Used for | Worst case of a lie |
|---|---|---|
| `GetLightdInfo.chainName`, `taddrSupport` | refuse a server for another chain | none (refusal only) |
| `GetLightdInfo.consensusBranchId` | the ZIP-243 signature, **only if it is a Ycash epoch** (`params.rs` `branch_ids`, audit G-5) | a wrong Ycash id makes every signature invalid: refusal by the node, no loss; a Zcash id is refused before signing |
| `GetLatestBlock`, `blockHeight` | `nExpiryHeight = tip + 40`, mint windows, lock heights | a stale tip expires transactions early or judges a window wrongly. The coins of a payment stay held until it is mined or has expired; a refused payment shows as pending for at least 2.5 hours; the YED preview is checked without signatures |
| `GetAddressUtxos`, `GetTaddressTxids` | the UTXO set and the history | hidden coins (shown balance too low), phantom coins (a spend of them is refused by the node) |
| `GetAddressTokens` | **the only source of the TOKEN class** (D-W-8) | hidden YED; a listed non-token is refused by the node's dry run and, if it were relayed, would be a burn — this is exactly why the dry run is mandatory and why HELD is never spent. A token the server hides is still caught by layer 3, which needs no Yellowback service: every own plain coin's (`YEC`, `PQ_OWNED`) creating transaction is fetched (txid recomputed) and its payload read, at sync (a coin that payload assigns YED, or whose parent cannot be fetched and verified, is HELD, and a YED-carrying one sets the has-held-YED marker) and again at broadcast (`InputCarriesYed`), so a server without the service, or one hiding it, cannot get YED spent as plain YEC |
| `GetTxInfo` | history labels | wrong labels only |
| `GetPrice.pMint` | display, the underwater flag | wrong display |
| `GetYellowbackInfo.mintRequiresArmed`, `GetPrice.armed`, `GetStats.mintableClasses` | the mint gate (H-1, H-5, H5-b): the Mint screen is blocked with the reason while the price is unarmed under `mintRequiresArmed` (fixed true on mainnet and testnet, whatever the server says) or no class is mintable | a false "armed" or a false class list lets a mint be estimated that the node then makes VOID (`check_estimate` still refuses an unarmed `R` under the rule); a listed class the network disables is refused as `inconsistent-server`; a false "blocked" only withholds minting |
| `ValidateRawTransaction` | the remote gate layer | a false `ok` on a transaction the local layer already accepted: the local layer bounds it (only known classes, right payload shape), so the damage is a rejected transaction, not a burn of a wrongly-classed coin |
| `EstimateCollateral`, `GetFeePayee`, `ListClaimable`, `GetVault` | the mint / claim / redeem terms, **each checked against the spec's rules for the network first** (`build/terms.rs`, audit G-1, G-2): class ranges, `lockHeight = R + lockBlocks`, `claimHeight = lockHeight + GRACE`, `R` inside `REF_WINDOW`, `requiredZat` from `pMint` with the class ratio, `pMint` bounded by the verified bundle's prices, the fee exactly FEE-1 and the attestor fee AFEE-1 (the network's `FEE_BPS` / `ATTEST_FEE_BPS`: 15 / 5,000 on mainnet and testnet after hardening H-4, 25 / 2,500 on regtest), the start's terms equal to the confirmed estimate; a claim row's RED-5 residual recomputed from its `pClaim` (clause (a) also underwater there), and the claim refused before the carrier and again before signing when the debt or the take moves past what the Claimable screen showed (the light-client `maxBurnCents` / `minOutZat`, H-9.3); `GetYellowbackInfo.params` must equal the network's compiled set (`FEE_MIN`, `FEE_BPS`, `GRACE`, `REF_WINDOW`, `TOKEN_VALUE`, `ATTEST_FEE_BPS`, `RESIDUAL_MIN_ZAT`, the class ranges, B and C disabled on mainnet by H-5) and is never used in its place (H5-b) | the **payee** (an address of the server's choice among what the node accepts as eligible, or a false "no payee due") — the fee amount is fixed by the rule and shown with the payee before the slider; an inconsistent answer is refused with `inconsistent-server` |
| `BuildBundle` + `ListAttestors` + `GetBlock` | the price bundle | the signatures are verified locally, but the attestor set and the block hash come from the same server: a server that forges all three could feed a bundle the node then refuses (the node knows the real set). No loss |
| `GetVault` (status, debt) | the vault's status and `mintedCents` (the script terms are checked, above) | a wrong status or debt produces a redeem the node refuses |

Not trusted at all: transaction bytes, amounts, scripts, signatures, addresses (parsed locally
with the network prefix), the coin classes (local rules over the server's *lists*), payloads.

## S-5 — storage

`yew-<chain>.sqlite` in the app's support directory (`path_provider`), WAL mode. Tables:
`meta` (network, birthday, scanned height, primary key hash), `addresses` (chain, index, the
two address forms, hash160), `utxos` (+ class, cents), `locks`, `history` (+ labels),
`own_outputs`, `own_tokens`, `spent_tokens`, `pending_txs`, `imported_keys` (**wrapped**),
`mints` (the two-step rows: bundle bytes, carrier key hash, fees, txids — no secrets),
`vaults`. No seed, no HD key, no address key. The wrapped imported key is `secret XOR
HMAC-SHA256(wrap_key, "yew-imported-key-v1" ‖ hash160 ‖ counter)` with the wrap key derived
from the seed; there is no MAC, but a tampered ciphertext unwraps to a key whose `hash160`
differs from the row's and `key_for_hash` refuses it. A copy of the file reveals the whole
address list and history (privacy, not funds) and ciphertext that is useless without the seed.
Permissions: `0600` on Unix from W5. On iOS / Android the sandbox is the boundary; the file is
excluded from backups on Android (S-6); on iOS the support directory is backed up by iCloud
unless excluded (`[owner]`: set `NSURLIsExcludedFromBackupKey` or accept — the file holds no
secret, only privacy-relevant data).

## Z — the shielded side (yew-shielded plan S2)

**Z-1, keys.** `shielded_keys::SaplingAccount` derives the ZIP-32 account 0 key
(`m/32'/347'/0'`) from the seed inside `Wallet::open` and keeps it as 169 serialized bytes,
wiped on drop; the seed is wiped as before. The key is never written by YEW. Typed copies are
transient: one is handed to the light library's `register_key` the first time the account is
created (the library keeps it in memory, so YEW drops that library handle and reopens it
without a key), and one is wrapped into a unified spending key for each spend
(`create_proposed_transactions`) and dropped; `sapling-crypto` has no drop-time erasure, so
those copies are best-effort like every other secret in Rust (S-1). What the private store
(`<data dir>/shielded/<stem>/`, directory `0700`) does hold: the account's viewing key (the
UFVK `import_account_ufvk` records: Sapling full viewing key only), received notes, nullifiers,
the commitment tree, memos and the wallet's own transactions — a copy reveals the private
history and balance, not the funds. `x402-ycash/light` itself writes no key file (its binary's
`spending.key` is not used). `shielded::tests::another_seed_is_refused_once_registered` and the
devnet test `s2_` (after real sends, on both node lines) scan every file under the store for
the serialized key, its `ask` and `nsk` halves and the Bech32 `secret-extended-key-…` form. A
store whose account is another seed's viewing key is refused at open.

**Z-2, parameters.** `sapling_params.rs`: each file is streamed to `<name>.part`, its length
capped at the pinned length (a longer body is cut off and refused), hashed, and renamed into
place only on an exact length + SHA-256 match (`8e48ffd2…` spend, `2f0ebbcb…` output, the
Sapling MPC files every Ycash node proves with). Before the prover loads, both files are hashed
again once per session, so a file changed on disk after download is refused; `LocalTxProver`
then checks its own BLAKE2b digests. Sources: `https://` (rustls via `tokio-rustls`, the Mozilla
roots, redirects followed only to another `https` URL, five at most), `http://` only to a
loopback host and `file://` (tests, a local copy). The base URL is the caller's: hosting is the
owner's decision (S0-2) and none is compiled in.

**Z-3, the light library's own connection.** Until S4 `x402_ycash_light::Wallet::open`
connected by itself (`lwd::connect`, native roots only), so the scan ignored YEW's certificate
pin (S-3b) and would have failed every TLS handshake on iOS. Since x402-ycash `lightchan` the
library takes a host channel (`Options::channel`) and never dials when one is given
(`light/src/wallet.rs` `open`); `Shielded::sync` passes `CompactClient::channel()`, YEW's own
(webpki + native roots, or the pinned certificate alone). `yec_private::tests::
shielded_sync_uses_the_wallets_channel` checks that only YEW's endpoint is dialed and that it
receives YEW's TLS ClientHello. The S2 rule that refused private sync while a pin is set was
removed on 2026-10-04 (owner decision): `pinned_server_syncs_privately_over_the_pinned_channel`
checks that a pinned server is synced over the pinned channel and is no longer refused. The light wallet also locks its store
directory (`wallet.lock`); a second open in one process is `ShieldedError::Busy` (YEW keeps one
per open wallet and drops it before reopening; `shielded::tests::one_light_wallet_per_store`).

**Z-6, server trust on the private side.** Compact blocks, the birthday tree state, mempool
and full transactions come from the chosen server. A lying server can hide incoming notes or
make a balance look spent (privacy-preserving trial decryption cannot be forged into funds), or
serve a wrong tree state, whose anchor the node then rejects at broadcast; it cannot spend.
Fetched transactions are checked against the requested txid before they are decrypted. Before
a spend is built, the server's next-block branch id (`GetChainInfo`, lightwalletd-dd 0b3448e+;
the chaintip id from an older server) must equal what the wallet's Ycash parameters give, or
the build is refused.

## S-7 — the bridge boundary

| Dart passes | The core checks |
|---|---|
| `seed_words`, `passphrase` | `bip39` parse (wordlist, checksum, count); wiped after use |
| `server`, `plain` | `Server::parse_for`: host charset, port, `plain` regtest-only |
| `network` | an enum; the wallet file records it and refuses another |
| `data_dir` | the app's own directory (trusted; `format!("{dir}/yew-{chain}.sqlite")`) |
| `birthday` (i64) | clamped to `>= 0` |
| `to` / recipient addresses | `keys::parse_address` for the wallet's network (prefix, checksum, 22 bytes) |
| `zat` (i64) | `<= 0` refused in the builder; the `TOKEN_VALUE ± 1` rules; funds checked by selection |
| `cents` per recipient | `MIN_OUTPUT_CENTS ..= MAX_OUTPUT_CENTS`, at most 14 recipients |
| `mint cents`, `lock_blocks` | `cents <= 0` refused; the node's `EstimateCollateral` refuses a bad lock class; the local `MintEstimate` compares affordability |
| `mint_id` | a row lookup; a missing row is `NotFound`, a row in the wrong state `WrongState` |
| `vault_txid` | hex, exactly 32 bytes, before the wallet is looked at |
| `wif` | Base58Check, 34 bytes, compressed flag, the network's prefix, curve order |
| `preview_id` | a key into the in-memory preview map; a stale id is `NotFound` |
| `page`, `page_size` | `page_size == 0` becomes the default; SQL `LIMIT/OFFSET` |
| `kind` (receive) | an enum (`Transparent`, `Shielded`, `Yed`) |
| `to` (YEC send) | a Sapling address of the wallet's network (`ys1…`, HRP checked) or `keys::parse_address`; anything else refused |
| `memo` | Sapling recipients only; at most 512 bytes of UTF-8 (ZIP-302 text memo); whitespace-only is no memo |
| `base_url` (parameters) | `https://`, loopback `http://` or `file://`; no userinfo; the bytes are pinned anyway (Z-2) |

## The app

- **Keystore** (`lib/state/secrets.dart`): `flutter_secure_storage` 11.2.0 with
  `IOSOptions(accessibility: first_unlock_this_device)` — the item does not migrate to a new
  device and needs the device to have been unlocked once since boot. Android: the plugin's
  default (`KeyCipherAlgorithm` AES in the Android Keystore, `StorageCipherAlgorithm`
  AES-GCM) for `settings` (JSON, no secret) and, with "device unlock" off, `seed` and
  `passphrase`; with it on, the two move to the presence-bound entry (A-1, audit G-10). On iOS
  the support directory is marked excluded from backup (`AppDelegate.swift`, audit G-10).
- **Seed flow**: `createWallet` receives the generated words once from the core and writes
  them to the keystore; `unlock` reads them and hands them to the core; `seedWordsForBackup`
  reads them again for the backup screen behind the `local_auth` prompt when biometrics are
  on. The words are never in `AppState` fields, never in a log, never in a `SnackBar`.
- **Screens**: `SeedBackupScreen`, `ExportKeyScreen`, `ImportKeyScreen` set `FLAG_SECURE`
  while mounted (Android). The import field is `obscureText`. The seed screen has no copy
  action; the export screen's copy is explicit and labelled.
- **Plugins and the network**: `flutter_secure_storage`, `local_auth`, `path_provider`,
  `qr_flutter`, `mobile_scanner` (camera), `flutter_rust_bridge`. None opens a socket; the
  `INTERNET` permission serves the core's gRPC only. No crash reporting, no analytics
  (`docs/release.md` §6).

## The web shell (yew/web, W3)

The browser shell (`web/`, plan `docs/plans/yew-web-plan.md` §3) runs the same core as
WebAssembly in a dedicated worker; the threat model differs from the apps' in one way that
no code can change: **the code arrives from the web server on every load.**

**Threat model.**

| Threat | What stands against it | What does not |
|---|---|---|
| A server (or a CDN, or a MITM on a plain origin) serving altered code | TLS to the origin; the **reproducible build** (`web/scripts/build-release.sh`: wasm module and bundle each built twice, every file compared; `dist/BUNDLE-SHA256SUMS` and its hash published with the release) so anyone can rebuild and compare; `web/scripts/verify-bundle.sh` checks a served origin against the sums and recomputes the SRI attributes; SRI on index.html's own script and stylesheet tags (`web/scripts/sri.mjs`) | The user's browser cannot verify the bundle hash by itself: SRI pins what index.html names, not index.html. A hostile origin serves a different index.html with matching attributes. Verification is external (a second party running verify-bundle, a browser extension, a pinned PWA) — the trust text says so |
| XSS in the page | The CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`): no inline script or style, no `eval`, no remote script, no framing; `check-web-imports.sh` keeps crypto and sockets out of `web/src`; every DOM write goes through `dom.ts` `h()` with text nodes (the one `innerHTML` is the QR SVG from `qrcode-generator`, built from the wallet's own address) | A CSP cannot stop a bug in the shipped code itself; `'wasm-unsafe-eval'` is needed for `WebAssembly.instantiate` and allows any wasm from `'self'` |
| A hostile extension or a compromised browser profile | nothing — an extension with page access reads the DOM, the worker's messages and IndexedDB; this is the stated limit (`docs/trust.md`, the web paragraph) | — |
| Another origin reading the wallet's storage | the same-origin policy (OPFS, IndexedDB, the Cache API are per origin); COOP `same-origin` + COEP `require-corp` (cross-origin isolation: no cross-origin window handles, `SharedArrayBuffer` available for a future threaded prover) | a subdomain is a different origin, but a cookie-less app has nothing a subdomain could reach anyway |
| The seed at rest | AES-256-GCM in IndexedDB under a WebAuthn PRF passkey (HKDF) or PBKDF2-SHA-256 600 000 (`keystore.ts`, W1b); never localStorage, never a cookie, never sent; unlocked into the worker's wasm memory only | the PBKDF2 path is as strong as the passphrase; Argon2id waits for the core to export it (W1b); clearing site data deletes the ciphertext — only the written phrase restores |
| A hostile light-client server | exactly the apps' S-4 table: the gate, the terms checks, the dry run; `connect-src 'self'` makes the page's own origin (the gateway) the only destination, so the server choice is the deployment's, not a setting | the same lies as on mobile: hidden payments, a stale tip, the fee payee |

**Supply chain.** `tonic-web-wasm-client` is pinned to a git rev of an open upstream PR
(`web/core-wasm/Cargo.toml`, `cf9abc39…`, PR #113: a Trailers-Only gRPC-web reply was
"malformed response", W1a) — a fork rev in the dependency graph until the fix is released;
it is the one git dependency outside `boyfromcave/*`, and the rev is in `Cargo.lock`. The
wasm module is a function of `rust-toolchain.toml`, `core-wasm/Cargo.lock` and the sources only:
`wasm-opt` is NOT run (`--no-opt`; wasm-pack downloads binaryen unverified, and the 9 % it
saves on the wire is not worth an input outside the lock file — `build-core-wasm.sh`). The
bundle is a function of `package-lock.json` (`npm ci`) and the sources; `vite.config.ts` says
what must stay out (dates, environment values). The proving parameters are fetched once into
the Cache API (`sapling_params::fetch_with`, W1a) from the standard source or an address set in
Settings, and kept only if they match the pins compiled into the core (`sapling-spend.params`
`8e48ffd23abb3a5fd9c5589204f32d9c31285a04b78096ba40a79b75677efc13`, 47 958 396 bytes;
`sapling-output.params` `2f0ebbcbb9bb0bcffe95a397e7eba89c29eb4dde6191c339db88570e3f3fb0e4`,
3 592 860 bytes); `confirm` re-verifies the cached copy before the prover loads (Z-2 holds).

**Storage: the sahpool rule.** SQLite on OPFS goes through `sqlite-wasm-vfs`'s sahpool, which
admits **one connection per file name at a time** and holds a fixed pool of **6 files** by
default (`OpfsSAHPoolCfg::default()`); one wallet uses three (`yew-<net>.sqlite`,
`shielded/yew-<net>/wallet.sqlite`, `shielded/yew-<net>/cache.sqlite`; journals come and go).
The core's session (`yew-web-core`, `take_session` / `BUSY`) is the lock that keeps the rule:
a call in flight makes every other call answer `busy: a call is in progress`
(`tests/harden.rs` `busy_under_concurrency`: `sync`, `balances`, `history`,
`shielded_balance` and `open_at` racing a sync, three rounds, then close and reopen the same
store, the balance intact), and `core.ts` `serialized()` queues the UI's calls so the shell
never sees it. A second store directory in the same origin (a restore beside an old wallet)
exceeds the pool: "store: sqlite: unable to open database file" — the restore and forget
flows must delete the old files or reserve capacity (plan W3 finding).

**Memory.** The prover's peak is **115 MiB of wasm linear memory** (W0.3: after parsing the
52 MB parameters and after one spend + two outputs; linear memory never shrinks) on top of
the module (11.5 MB) and the page; a device that cannot give the worker ~150 MiB cannot send
privately. Chrome, Firefox and Safari all allow it on a laptop; a low-memory phone browser may
kill the worker (a `params:` error, not a loss).
