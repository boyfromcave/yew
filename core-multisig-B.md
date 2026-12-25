APPROVE f3320b15ec97ba8a480b8f0d15f886cd9f3cf716

# Review B: Falcon multisig in the wallet core (CL-13)

Base `2f287fe`. Emphasis: adversarial input. Authority: `docs/plans/yellowback-pq-multisig-spec.md`.

## Summary

- The container and account file readers refuse every hostile input I tried, with the error the spec names, except one text for an oversized number (finding 6). Nothing panicked. No size field from the input leads to an allocation before it is checked.
- No signature stays valid when an amount, the recipient, the change, the expiry, an outpoint or the branch ID changes. A replayed or repeated signer never counts twice. The two-session fee attack of 4.3 is stopped.
- No blocker. Three "should" findings: coins paid to a co-signer key's own address are never shown (spec 4.1), the CLI reads an account file without a size limit, and the test the spec asks for on the 16-record limit is missing.
- 44 faults planted: 41 caught, 2 equivalent, 1 not caught.

## Clean head

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | passes |
| `cargo clippy -p yew-core -p yew-cli --all-targets --locked -- -D warnings` | passes |
| `cargo check -p yew-core --lib --locked --target wasm32-unknown-unknown` | passes |
| `cargo test -p yew-core --locked --no-fail-fast` | **exit 101**: 22 tests fail, 398 pass, 20 ignored |

All 22 failures are tests that need the Sapling proving parameters (19 in the library, 3 in `hybrid_vectors*`). They stop with "parameters are not downloaded yet" or "No such file". The download host is blocked here. None is a multisig test. All multisig tests pass, `core/tests/multisig.rs` 11 of 11.

## Findings

1. **should**, `core/src/sync.rs:464` (also `plain_pq_keys`, `:1706`). Spec 4.1: the wallet holds the co-signer keys `0 … next + 19`, watches their `sqf…` addresses, and shows and spends coins sent there. Nothing does. Input: hand out key 0, mine 7 YEC to its `rqf…` address, sync. Result: balance 0, no coin, no history row, and no note. The coins are not lost, but the user sees nothing. The steps of CL-13 do not list it either: do it here, or name the package that does.
2. **should**, `core/cli/src/main.rs:1341`. `multisig-import` reads the whole file into memory; the 8,192-byte limit is checked only afterwards in `from_record`. Input: a file of several GB. `read_draft` (`:311`) does check the length first, but by `metadata`, which is 0 for a pipe or a device, so `/dev/zero` is read without end. Read at most limit + 1 bytes in both. (From the code; not run.)
3. **should**, `core/src/build/multisig_send.rs:343`. Spec 3.9: the limit of 16 records before any key is hashed "needs its own test" in a wallet. The code is right, but fault 15 passes every test: with the limit gone, 17 records still give the same error, only after 16 hashes.
4. **nit**, `core/src/gate.rs:724`. The 9,000-byte limit of a scriptSig has no test (fault 38). Input: a signed 6-of-16 spend, scriptSig 9,967 bytes.
5. **nit**, order of errors, `core/src/build/multisig_send.rs:597` and `:1426`. Spec 4.3 puts `amount-mismatch` before `amounts-unknown` for `sign`, and before `incomplete` for `finalize`.
   - First coin unknown to the server, second amount off by 1: `check_amounts` stops at the first and says `amounts-unknown`. `check_amounts_with` gives `amount-mismatch`, as the spec has it.
   - No signature and an amount off by 1: `send` says `incomplete`.
   - `sign` can also answer `too-many-inputs` (`:589`), which is not in the spec's list for it.

   Every case is still refused.
6. **nit**, `core/src/multisig.rs:309`. A record with `"k":9223372036854775808` gives `record-mismatch`. The reference model gives `k-out-of-range`, which yew gives for `9223372036854775807`.
7. **nit**, `core/src/build/multisig_send.rs:1385`. `sign` accepts a payment with an output of exactly 0.0001 YEC, but `send` refuses it at the gate ("must not look like a YED token"). Two yew signers can sign a payment that no yew wallet can send. Say it before signing.
8. **nit**, `core/cli/src/main.rs:324`. `multisig-show` prints the coin amounts and the fee without saying that they are unchecked (spec 4.5). `multisig-sign` prints the same before its check.
9. **nit**, `core/src/build/multisig_send.rs:1864`. The comment ties `pq_multisig_spends.json` to `vectors/PIN`, but `scripts/check-node-vectors.sh` compares neither multisig file. Both are byte-identical to ycash6 today.

## Adversarial cases

Container cases ran as bytes and as text with a correct checksum, unless the case is the checksum. "Test" is a committed test: V = a row of the static vectors (`containers`, `large_containers`, `combines`, `records`, `creates`), M = `mutated_containers` (random), or a name.

### Container

| Input | Expected | Actual | Test |
|---|---|---|---|
| Every truncation: of the bytes, of the text, and of the bytes with a new checksum | refused | refused | V (some), M |
| Every single bit in front of the signers flipped, new checksum | refused, or no valid signature | the same | M (random) |
| Text of 2,796,205 and of 100,000,000 characters | malformed | malformed, 0 bytes allocated | `large_containers` |
| Text of 2,796,204 characters (2,097,153 bytes) | malformed | malformed | V |
| 2,097,152 / 2,097,153 bytes | read / malformed | same | V |
| Line break inside, padding removed, unused bits set (1 and 2 padding) | malformed | malformed | V, `base64_is_canonical` |
| Newline at the end, space in front, padding in the middle, wide characters | malformed | malformed | `base64_is_canonical` |
| URL alphabet, too much padding | malformed | malformed | `base64_is_canonical` |
| BOM in front, NUL bytes at the end | malformed | malformed | no |
| Wrong magic; magic only | malformed | malformed | V; no |
| Version 0, 2, 255; version 2 with only 5 bytes | version | version | V |
| 44 bytes; 45 bytes | malformed; shape | same | V |
| Wrong checksum, also with a wrong network | malformed | malformed | V |
| Network 0, 1, 3, 255 on regtest | network | network | V |
| Branch 0, Canopy-era, both testnet shadow IDs, swapped bytes, `ffffffff` | malformed | malformed | V (some) |
| Length of `tx` not minimal (`fd`, `fe`, `ff`), 4 GB, 2^63, 2^64-1 | malformed | malformed, no large allocation | V (some) |
| Input, output or script length 2^32-1 or 2^64-1 inside `tx` | shape | shape, no large allocation | no (M by chance) |
| `tx` that does not serialize back: a count or length written longer than needed | shape | shape | M only |
| Byte after `tx`, `tx` one byte short | shape | shape | V |
| Sapling spend, Sapling output, JoinSplit (whole) | shape | shape | V |
| The same with count 1 and no data, or count 2^64-1 | shape | shape | no |
| Value balance 1 and -1 | shape | shape | V |
| Overwinter v3, Yugen, another version group, version 5, no overwinter bit | shape | shape | V (first two) |
| No input, no output, a scriptSig, an outpoint twice, a sequence, a lock time | shape | shape | V |
| Expiry 0 and 499,999,999 / 500,000,000 and 2^32-1 | read / shape | same | V |
| Output scripts: empty, P2PK, `OP_RETURN`, schemes 0 and 4, multisig schemes 1 and 3, trailing opcode, longer push | shape | shape | V (some) |
| Output values: negative, above 21M, sum above 21M, 8,785 × 21M | shape | shape | V |
| Policy: k = 0, k > n, n = 0, n = 17 (with 16 and 17 hashes), k = 17 of 16, one hash too few or many, one byte too long or short, unsorted, a hash twice | malformed | malformed | V, `policies` |
| Policy 1-of-1, 6-of-16, 16-of-16 | read | read | V (first two) |
| Amounts: negative, above 21M, sum above 21M, sum 1 below the outputs, one too few or many | malformed | malformed | V, except the count |
| Same signer twice, descending, index 3, 16, 255 of n = 3 | malformed | malformed | V |
| Key at another place, key outside the set | malformed | malformed | V, `a_changed_container_is_worthless` |
| 16 records of 16 / 17 records | read / malformed | same | no / V |
| m = 0, 2, 16, 17, 255 with one record; a byte after; a record one byte short | malformed | malformed | V (some) |
| 42,000 inputs (2,058,212 bytes): read, view, combine | read, no crash | read; the reader's peak was 12.6 MB, under 0.4 s in a debug build | no |

The memory peak was at most 6.1 times the size of the input, plus a small constant.

### Signatures and changes after signing

| Input | Expected | Actual | Test |
|---|---|---|---|
| Changed after signer 1 signed: amount of either input, recipient, recipient amount, change address, change amount, change removed, outputs swapped, expiry + 1, expiry 0, outpoint, inputs swapped, branch ID | record invalid; combine alone `signature-invalid`; with the original `container-mismatch`; not counted | same, all 13 | in part: an added output (`a_changed_container_is_worthless`), coin, amount and branch in `combines`; no graft for expiry or recipient |
| Signatures of two inputs swapped (in a changed payment) | invalid | invalid | no |
| Hash type `00`, `11`, `81` | invalid | invalid | V has `02` |
| One bit of the last input's signature | whole record invalid | invalid | V |
| Same signer from two files, two valid signatures | one record, the same in both orders | same | V |
| Bad record beside k good ones | `finalize` works | works | V |
| k - 1 valid records | `incomplete` | `incomplete` | V, `two_of_three_…` |
| Bad record of another signer / of the wallet's own key, then `sign` | kept / replaced | same | V (`signs`) |
| Bad record given to `keep_draft` | refused | `signature-invalid` | `drafts_are_merged` |
| `sign` by a key outside the set | `no-key` | `no-key` | `signs`, network test |
| Proof of the coins of another payment (amount, expiry, output) | refused | `amounts-unknown` | `sign_refuses` |
| Fee attack: one false amount in each of two sessions | `amount-mismatch` in both | same | `a_cosigner_checks_the_coins` |
| Expiry 500, next block 500 / 501 | allowed / `expired` | same | `sign_refuses` |

### Account file

| Input | Expected | Actual | Test |
|---|---|---|---|
| Every truncation | `record-mismatch` | same | no |
| 8,192 bytes (spaces) / 8,193 bytes / 50 MB | read / mismatch / mismatch | same, nothing allocated above the limit | only well above the limit |
| Nested lists and objects, up to 8,000 deep, in a known field, an unknown field, or `keys` | mismatch | mismatch | `records` (only a bare list) |
| Unknown field, field twice, field missing, BOM, NUL, two records, a list, a string | mismatch | mismatch | `records` (most) |
| Type, version (2, `"1"`, `1e0`), scheme, network, letter case of the network | mismatch | mismatch | V (most) |
| k = 0, -1, n + 1, 2^63-1 | `k-out-of-range` | same | V, `creates` |
| k = 2^63 | `k-out-of-range` (model) | **`record-mismatch`** (finding 6) | no |
| k = 2.0, null; n = 2, 4, -3, 2^64+3 with 3 keys | mismatch | mismatch | `records` (some) |
| n = 0, 1, 17, 1,000 keys; also n = 17 with k = 0 | `n-out-of-range` | same | `creates` |
| k = 6 / 17 of 16 | `k-not-relayable` / `k-out-of-range` | same | `creates` |
| 5-of-16, 1-of-2, 5-of-5 | read | read | V |
| Key twice; SLH-DSA key | `duplicate-key`; `key-scheme` | same | V |
| Key of main, P2PKH, `rqk…`, wide characters, 7,000 characters, a changed character | `key-invalid` | same | `creates` |
| Keys in another order, in hex, address of another k | mismatch | mismatch | V, except hex |

## Planted faults

One fault at a time in a scratch copy. Run: the `multisig`, `multisig_send` and `gate` tests of the library and all of `core/tests/multisig.rs`. Faults 0, 1, 3, 5 and 32 were changed in the source. The others were compiled in and switched on one by one (0, 1, 3 and 5 also that way, with the same result). With none switched on, everything passes. Unit tests are in `multisig_send.rs` (S) or `multisig.rs` (P), the rest in `core/tests/multisig.rs` (N).

| # | Fault | First failing test | Assertion |
|---|---|---|---|
| 0 | No limit on the text | S `large_containers`, N `a_changed_container_is_worthless` | "it is too large" expected |
| 1 | Size limit one byte lower | S `large_containers` | "exactly the size bound" |
| 2 | Checksum not compared | S `containers`, `mutated_containers` | "wrong checksum" |
| 3 | 45-byte check removed | S `containers` | "two faults: 44 bytes, and network" |
| 4 | Network ignored | S `containers`, N `a_changed_container…` | "network 3" |
| 5 | Branch ID not checked | S `containers` | "branch ID 0" |
| 6 | Longer length form accepted | S `containers` | "transaction length not minimal" |
| 7 | `tx` need not serialize back | S `containers`, `mutated_containers` | "Sapling value balance" |
| 8 | `shielded.any()` removed | none | **equivalent**: `serialize` fails for a shielded part, so the next condition refuses it |
| 9 | Outpoint twice accepted | S `containers` | "the same outpoint twice" |
| 10 | Sequence not checked | S `containers` | "sequence 4294967294" |
| 11 | Expiry limit off by one | S `containers` | "expiry height 500000000" |
| 12 | Outputs may exceed the amounts | S `containers`, `mutated_containers` | "outputs above the amounts" |
| 13 | Same signer twice accepted | S `containers` | "signer twice" |
| 14 | Key not compared with its place | S `containers` | "signer key of another place" |
| 15 | 16-record limit removed | none | **equivalent** in the answer, not in the work done (finding 3) |
| 16 | Hash type not checked | S `containers` | "2-of-3, signer 1 with hash type 2" |
| 17 | Combine accepts another payment | S `combines` | "a coin differs" |
| 18 | Combine skips a bad record | S `combines` | "one key, a valid and a changed signature" |
| 19 | Combine keeps the larger record | S `combines` | "one key, two valid signatures: the smaller is kept" |
| 20 | Proof of another payment accepted | S `sign_refuses` | `amounts-unknown` expected |
| 21 | Coin amount not compared | S `amounts_are_checked`, N `a_cosigner_checks_the_coins` | `amount-mismatch` expected |
| 22 | Coin script not compared | the same two | `amount-mismatch` expected |
| 23 | Txid of the fetched transaction not compared | the same two | `amounts-unknown` expected |
| 24 | `finalize` takes invalid records | S `containers` | "2-of-3, signature of signer 2 changed" |
| 25 | Expired one block early | S `sign_refuses` | next block 500 must be allowed |
| 26 | Unused base64 bits accepted | S `base64_is_canonical` | `Zh==` |
| 27 | `sign` needs no fee confirmation | N `an_unusual_fee_is_confirmed` | `sign` must fail |
| 28 | `send` does not check the coins | N `a_cosigner_checks_the_coins` | `send` must fail |
| 29 | No input limit before fetching | N `a_cosigner_checks_the_coins` | `too-many-inputs` expected |
| 30 | Policy with a hash twice accepted | P `policies`, S `node_spends` | "one hash twice" |
| 31 | No limit on the record | P `records` | `record-mismatch` expected for the long record |
| 32 | Unknown record fields accepted | P `records` | "a field too many" |
| 33 | Record address not compared | P `records` | "the address of another k" |
| 34 | Order of the record's keys not compared | P `records` | "keys in another order" |
| 35 | Record given as a JSON list | P `records` | the list record |
| 36 | Gate: coin of another address | N `the_gate_checks_a_finished_spend` | must be refused |
| 37 | Gate: any output script | N `the_gate_checks_a_finished_spend` | must be refused |
| 38 | Gate: no scriptSig limit | none | **not caught** (finding 4) |
| 39 | Coins stay locked after the expiry | N `coins_and_locks_over_time` | "at 1255" |
| 40 | Coins of a fetched transaction not compared at all | S `amounts_are_checked`, N `a_cosigner_checks_the_coins` | `amount-mismatch` expected |
| 41 | Lock time accepted | S `containers` | "lock time 1" |
| 42 | Order of signers in the finished spend not checked | S `a_finished_spend_is_verified`, `node_spends` | `signature-invalid` expected |
| 43 | k = 6 may be created | P `creates`, `policies` | "k is 6" |

## Not verified

- The 22 tests that need the Sapling parameters, and the 20 ignored ones (devnet, real node).
- A payment with a real ycashd or lightwalletd. The network tests use the stand-in server of `core/tests/multisig.rs`.
- The CLI commands: read, not run. Clippy covered `yew-core` and `yew-cli`, not the rest of the workspace.
- The Falcon C code, side channels, and the browser build at run time. wasm32 was only type-checked.
- The sync changes beyond the committed tests and one probe (finding 1). My emphasis was hostile input.
- Whether ycash6 gives the same error for the oversized k of finding 6. I compared with the reference model only.
