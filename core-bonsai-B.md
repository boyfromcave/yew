CHANGES NEEDED

# Review of b7/core-bonsai at 0e9835fd against 2f287fe (CL-11, CL-11b)

## Summary

The signing part is sound. Every key, address and signature of the node's vectors is reproduced byte for byte, a
signature is counted on disk before it is made in both builders, and mainnet refuses. Falcon and SLH-DSA behave as on the base.
Lock files and the dependency list are right.

One thing must change: the sync can see a spend of a Bonsai key and never count it (finding 1, reproduced). Two more points
should be settled (findings 2 and 3). The rest is small.

The rules were removed one at a time: 64 removals, 51 caught, 13 not caught. Of the 13, 5 are equivalent or cannot show on Linux,
and 8 are rules, or parts of rules, that no test guards (finding 4).

## Findings

1. **Blocker. A spend seen while the index is behind is never counted.** `core/src/sync.rs:445-457`.
   A spend in the window makes the sync read the whole history, but the counter is raised only if the index is level
   (at most 3 blocks behind). If it is not, the spends found are dropped and nothing remembers that. The scanned height still advances to what
   the index had read. The next sync starts 10 blocks below that height, no longer sees the spend, and calls `start_bonsai_counter` with an empty list.
   Reproduced with the mock server of `index_height.rs`: wallet synced at 100, another copy of the phrase spends at 105, sync at tip 200 with the
   index at 150, then level syncs at 200, 220 and 300. The spend is in the history, the counter shows 0 signatures from the chain; 1 is right. It stays so
   until the key's next spend falls into the window.
   This breaks the promise at `core/src/wallet.rs` (`start_bonsai_counter`: never below the signatures on chain plus the margin).
   The exposure is limited: this store's own signatures are always counted, and the half-limit margin still covers two stores. It is not covered for three.
   Fix: remember per key that a count is due (a `meta` flag, as `bonsai_unread`), or do not depend on `level` when spends were found. Add the case above as a test.

2. **Should. Nothing refuses a payment to, or a spend from, a Bonsai address before its first-use height.**
   `core/src/keys.rs:574`, `core/src/build/pq_send.rs` and `yec_send.rs` (they check PQREADY only), `core/src/wallet.rs:713`.
   clients.md rule C-4 item 4 says to refuse paying a Bonsai address before its height. The base refused because the height is unknown
   (`Network::pq_first_use_height` is `None`); this change drops that refusal and leaves it to the caller. No caller in the tree reads `pqfeatures`, so the app, the web wallet and yewd
   now accept such an address on a test network as soon as PQREADY is active. The coin cannot be spent until the height, and never on a chain without one. A spend
   too early also uses up counted signatures. Either pass the feature state into the builders, or record that CL-14 and CL-18 must add the check before anything ships.

3. **Should. A mint from a Bonsai address is offered and then fails.** `core/src/build/mint.rs:594` and `:1525`, `core/src/api.rs:1238`.
   `parse_pq_yec_address` now takes Bonsai, so `mint_source_of` accepts it. Run: the funding plan the estimate uses succeeds (fee 26,500 zat), but `own_pq_key`
   has no key for it, so the carrier step ends with "From address does not belong to this node", which is untrue. No coin or signature is lost. The base refused at the
   start with the right text. Refuse scheme 3 in `mint_source_of` (and `web/core-wasm/src/lib.rs:1514`) and in `plan_pq_funding`.

4. **Should. Rules without a test.** From the removals marked "not caught" below:
   - the check of the finished signature in `sign_own_coin` (`core/src/build/release.rs:371`), for Bonsai (S4) and for all schemes (S5). Using `pq::verify` there is caught, dropping the check is not.
   - after a server refused all post-quantum addresses, Bonsai is read from the birthday again (`core/src/sync.rs:940`, Y14). `a_server_without_bonsai_serves_the_rest` covers the Bonsai-only refusal, not this one.
   - the coin list covers only the lower of the two answers' heights (`core/src/sync.rs:607`, Y10).
   - a refusal of Bonsai in the coin list alone is tolerated (`core/src/sync.rs:610`, Y11).
   - the counter's start is capped at the limit (`core/src/wallet.rs:657`, C10). Without the cap the raising loop ends in an error and the sync fails.
   - `pq_move` checks that the key is the owner's and the script is the owner's (`core/src/build/release.rs`, S10, S11). This guard is older than the change but was rewritten here. Every caller today passes a matching pair.

5. **Nit. Any input that names the key counts as a signature.** `core/src/sync.rs:1586`, `core/src/wallet.rs` (`start_bonsai_counter`).
   Neither the signature nor its length is checked. Run: one listed transaction with 50 inputs of a one-byte signature raised the counter by 50. Once a key has spent, its server can
   lower what is left of it for good in that file. The 64 MiB answer limit keeps this below about 780,000, so it cannot reach the limit alone (computed). Requiring a 7,813-byte signature part would cut it a hundredfold.

6. **Nit. A key with a very long history would stop the sync.** Every new spend reads the whole history, and an answer above 64 MiB is an error (`core/src/net/mod.rs:49`)
   that ends the sync. That is about 8,000 Bonsai inputs at one address (computed). Far off on a test network; worth a comment.

7. **Nit. Totals.** `yec_pq_zat` now includes Bonsai, but the split the app and the web get has only SLH-DSA and Falcon (`core/src/api.rs:1971`, `web/core-wasm/src/dto.rs:103`), so the parts
   do not add up. For CL-14.

8. **Nit. yewd sizing, not part of this change.** `yewd/wallet/src/send.rs:1018` still uses `pq_sig_pushes_size`, which has no answer for scheme 3, so `fundrawtransaction` sizes a Bonsai input as 108 bytes instead
   of 7,902. For CL-18.

## Removals

Each on its own in a scratch copy, run against the tests named for that area (the Bonsai tests, `any_to_any`, `keys`, `vectors`, or the Bonsai tests of `index_height`). The unchanged control passed. The removals not caught were then run
together against the full suite (N7 alone against the sync unit tests). Line numbers are those the changed copy printed; they can be a few lines off the head.

| Id | Rule removed | Result | Assertion |
|---|---|---|---|
| C1 | counted before the signature, not after | caught | `wallet.rs:1592` "counted before the signer ran" |
| C2 | counted at all in the wallet's signer | caught | `bonsai.rs`, `release.rs:1110`, `pq_send.rs:902`, 9 tests |
| C3 | the send builder (`pq_send`) signs through the counter | caught | `pq_send.rs:902` |
| C4 | the coin move builder (`pq_move`) signs through the counter | caught | `release.rs:1101` |
| C5 | no signature before the history was read | caught | `pq_send.rs:902`, `release.rs:1110`, `bonsai.rs` restore test |
| C6 | margin of 2^20 | caught | `wallet.rs:1592`, `bonsai.rs:368` |
| C7 | signatures on chain are added | caught | `bonsai.rs:434`, `:467` |
| C8 | only this key's inputs count | caught | `bonsai.rs:434` |
| C9 | a lower counter is raised | caught | `bonsai.rs:467` |
| C10 | start capped at the limit | **not caught** | |
| C11 | counter is never `exact` | caught | `bonsai.rs:434` |
| C12 | limit 2^21 at signing | caught | `bonsai.rs:300` |
| C13 | cached id checked against the key | caught | `wallet.rs:1633` |
| C14 | counter only for an own key | caught | `bonsai.rs:320` |
| N1 | mainnet refusal, whole | caught | `bonsai.rs:281` |
| N2 | mainnet check in `bonsai_key_id` | caught | `bonsai.rs:281` |
| N3 | mainnet check in `start_bonsai_counter` | equivalent | `own_bonsai_keys` refuses next, same text |
| N4 | mainnet check in `sign_bonsai_with` | equivalent | the same |
| N5 | mainnet check in `sign_bonsai_input` | caught | `bonsai.rs:283` |
| N6 | mainnet Bonsai address is no recipient and no source | caught | `pq_send.rs:966`, `yec_send.rs:423`, `vectors.rs` |
| N7 | sync asks for no Bonsai key on mainnet | caught | `sync.rs:3377`, unit test |
| S1 | post-quantum active before signing | caught | `bonsai.rs:332` |
| S2 | only a scheme 3 coin is signed | equivalent | the key lookup refuses next, other text |
| S3 | `bonsai::verify` after signing, not `pq::verify` | caught | `pq_send.rs:911` |
| S4 | check after signing, Bonsai | **not caught** | |
| S5 | check after signing, every scheme | **not caught** | |
| S6 | two runs compared | caught | `bonsai.rs:194` (unit) |
| S7 | `is_canonical` before release | caught | `bonsai.rs:197`, `:224` (unit) |
| S8 | context `YcashT` | caught | `bonsai.rs:96`, `:220` (unit) |
| S9 | only own Bonsai ids have a signer | caught | `pq_send.rs:946` |
| S10 | `pq_move`: script is the owner's | **not caught** | |
| S11 | `pq_move`: key is the owner's | **not caught** | |
| Z1 | 7,902 in `any_to_any::pq_input_size` | caught | `any_to_any.rs:822` |
| Z2 | 7,902 in `any_to_any::script_sig_size` | caught | `any_to_any.rs:823` |
| Z3 | 7,902 in `tx::script_sig_size_bound` | caught | `any_to_any.rs:824` |
| Z4 | 7,902 in `release::pq_move` | caught | `release.rs:1111` |
| L1 | split: scheme 3 has its slot | caught | `any_to_any.rs:844`, `release.rs:1109` |
| L2 | split: Bonsai in the post-quantum total | caught | `any_to_any.rs:846`, `release.rs:1109` |
| L3 | split: `scheme(3)` answers it | caught | `any_to_any.rs:844`, `release.rs:1109` |
| F1 | `fullfsync` set when the file is opened | not visible on Linux | `store.rs:2401` compares it on iOS and macOS |
| F2 | the `fullfsync` statement | caught | `store.rs:2403` |
| F3 | `synchronous` stays FULL | caught | `store.rs:2399` |
| K1 | a test-network address can be paid | caught | `yec_send.rs:414`, `pq_send.rs:926` |
| K2 | a test-network address is a source | caught | `pq_send.rs:903`, `:946` |
| K3 | `parse_address` names Bonsai as the reason | caught | `vectors.rs:1096` |
| Y1 | sync looks for Bonsai keys | caught | `index_height.rs:2387`, `:2434`, 4 tests |
| Y2 | sync starts and raises the counter | caught | `index_height.rs:2387`, `:2434`, 4 tests |
| Y3 | only from a level index | caught | `index_height.rs:2383` |
| Y4 | a new spend reads from the birthday | caught | `index_height.rs:2403` |
| Y5 | no counter yet: read from the birthday | caught | `index_height.rs:2520` |
| Y6 | after a refusal: read from the birthday | caught | `index_height.rs:1820` |
| Y7 | a Bonsai refusal is not a refusal of all | caught | `index_height.rs:2455` |
| Y8 | rows stay while Bonsai is unread | caught | `index_height.rs:2471` |
| Y9 | Bonsai coins are asked for | caught | `index_height.rs:2388`, `:2463` |
| Y10 | coverage is the lower of two answers | **not caught** | |
| Y11 | refusal in the coin list alone | **not caught** | |
| Y12 | no expiry while Bonsai is unread | caught | `index_height.rs:2479` |
| Y13 | a Bonsai refusal is remembered | caught | `index_height.rs:1820` |
| Y14 | a refusal of all is remembered | **not caught** | |
| Y15 | re-read leaves refused Bonsai out | caught | `index_height.rs:2470` |
| Y16 | re-read sets back no row without Bonsai | caught | `index_height.rs:2471` |
| Y17 | only confirmed spends count | caught | `index_height.rs:2434` |
| Y18 | a transaction listed twice counts once | caught | `index_height.rs:2434` |
| Y19 | only this key's inputs are kept | equivalent for the count | `start_bonsai_counter` filters again; costs a longer read |

The 13 not caught, removed all at once, pass every test of `yew-core` that runs without a node (unit tests 315, `index_height` 54, the others as on the head).

## Commands on the clean head

| Command | Result |
|---|---|
| `cargo test -p yew-core --locked --no-fail-fast` | 410 passed, 0 failed, 20 ignored |
| the same on 2f287fe | 385 passed, 0 failed, 20 ignored |
| `cargo fmt --all -- --check` | ok |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | ok |
| `scripts/check-deps.sh` | ok, 42 direct dependencies |
| `scripts/check-keys-only.sh` | ok, 111 crates |
| `scripts/check-licenses.sh` | ok, 386 crates |
| `cargo check -p yew-core --locked --target wasm32-unknown-unknown` | ok (clang 18.1.3, as in CI) |
| `cargo build --locked --manifest-path yewd/Cargo.toml` | ok |
| `cargo build --locked --manifest-path web/core-wasm/Cargo.toml --target wasm32-unknown-unknown` | ok |

Counts by binary, base to head: unit tests 306 to 315, `index_height` 50 to 54, `bonsai` new with 12, all others equal. No test of the base was dropped except the stub's
"not in this build". The Falcon and SLH-DSA tests pass unchanged, and `index_height` takes the same time (968 s and 979 s, on a busy machine).

The vector files `pq_bonsai_vectors.json` and `pq_bonsai_kat.json` are byte-identical to ycash6 `upgrade/pqready`.

**Lock files.** `Cargo.lock` and `web/core-wasm/Cargo.lock` gain exactly `zpq-blake2-160` 0.4.0 and `blake2` 0.10.6; `yewd/Cargo.lock` gains `zpq-blake2-160` only, as it had `blake2` 0.10.6 already.
Both checksums equal those in ycash6's `Cargo.lock` (`07ca987b…0308`, `46502ad4…8efe`). `scripts/allowed-deps.txt` gains `zpq-blake2-160` only.

## Not verified

- Any run against a real node or lightwalletd; the `devnet` and `real_run` tests are ignored without one.
- iOS, macOS and Android builds, and `fullfsync` on Apple hardware.
- Key setup and signing time in a browser or on a phone. On this machine, natively: about 37 ms a key and 27 ms a signature.
- The tests of yewd and web (only built), and the inside of the crate `zpq-blake2-160`.
- A broadcast of a Bonsai spend. The builder runs the local gate layer; the second layer and the send itself have no Bonsai test.
