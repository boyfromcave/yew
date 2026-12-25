APPROVE 0e9835fd0416280b0cb7478aa25616204762f354

# Review of b7/core-bonsai (CL-11, CL-11b)

Subject: `git diff 2f287fe...0e9835fd` (three commits, 18 files, +1,694 −134). Read against ycash6
`upgrade/pqready` (`src/rust/src/bonsai.rs`, vectors, `Cargo.lock`) and yellowback `upgrade/pqready`
(`docs/plans/beta7/sections/bonsai.md`, `clients.md` CL-11, `bonsai-pq-scheme-plan.md`), and the
crate's own `docs/security.md` (zpq-blake2-160 0.4.0).

## Summary

The change does what CL-11 asks, on the test networks, and fails closed everywhere I could push it.
No blocker. Five items should be fixed before a network that matters gets a Bonsai height; none needs
to hold this merge.

Clean head, all run by me on Linux x86_64 (rustc 1.92.0):

| Check | Result |
|---|---|
| `cargo test -p yew-core --locked --no-fail-fast` | pass: lib 315, `bonsai` 12, `index_height` 54 (1 ignored), `vectors` 12 (1 ignored), hybrid 3, profiles 11, others 3; 0 failed |
| `cargo clippy -p yew-core --all-targets --locked -- -D warnings` | pass |
| `cargo fmt --all -- --check` | pass |
| `cargo check -p yew-core --target wasm32-unknown-unknown --locked` | pass; also `web/core-wasm`. 2 dead-code warnings in `build/claim.rs:60,66`, not from this change |
| `scripts/check-deps.sh` | ok, 42 direct deps |
| `scripts/check-keys-only.sh` | ok, 111 crates |
| `scripts/check-licenses.sh` | ok, 386 crates |

Crate checksum `07ca987b…0308` is the same in the three lock files here and in ycash6's `Cargo.lock`.
`pq_bonsai_vectors.json` and `pq_bonsai_kat.json` are byte-identical to ycash6's.

Judgment on the bar:

1. **Counter before signature: yes.** `Wallet::sign_bonsai_with` (`wallet.rs:702`) reserves, then
   signs; the reserve is its own `BEGIN IMMEDIATE` transaction on a WAL connection with
   `synchronous=FULL`. Signer error, panic and process abort keep the count (tests, F02). A count inside
   `Store::atomically` is refused (`store.rs:1988`, F01). Builders: `release.rs` (`pq_move`) and
   `pq_send.rs` sign Bonsai inputs, both only through `sign_own_coin` → `Wallet::sign_bonsai_input`.
   `any_to_any.rs` and `yec_send.rs` sign no Bonsai input in this change: the first only sizes and
   reports them, the second only pays to them. `pq_send` to Sapling refuses a Bonsai source before
   any count. One uncounted path exists in the public API, finding 2.
2. **Margin: sound for this scope, not a blocker.** Own section below.
3. **Twice, compared, canonical: yes** (`bonsai.rs:101-128`; F04, F05). **Wipe on fault: partly.**
   Both copies are wiped when the release rule fails. Not wiped when the second run returns an error
   after the first succeeded, nor on unwind (finding 6). No test sees the wipe (F06).
4. **Mainnet: refused through `Wallet`** for key, id cache, address, counter, digest and input, and
   as source and recipient in the builders (F08, F22, F26). The `bonsai` module itself has no network
   (finding 2). **No signature before the history was read: yes on the sync path**; the counter row is
   the only gate, and `Store::start_pq_sig_counter` is public and takes any start (finding 5).
5. **Fee sizing: yes in the core.** 7,902 bytes of pushes, 7,945 the input, in `tx.rs:64`,
   `any_to_any.rs:184,204`, `release.rs:459` (F11, F12, F13). Two places outside the signed paths still
   give 0 or 108 for scheme 3 (finding 4).
6. **fullfsync: set**, in `Store::init` (`store.rs:722`), which every `Store` connection passes, after
   WAL is chosen and before any write. SQLite is the bundled build, which honours it on Apple. I could
   not run it on macOS or iOS; on Linux, removing the call is not caught (F14), a misspelled pragma
   is (F15).
7. **Secrets: yes.** The 60-byte seed and the 40-byte secret are wiped (`bonsai.rs:80`, the crate for
   the rest); `PqSeedRoot` wipes on drop; `Debug` of `BonsaiKey` prints the key id only; error texts
   carry an index or a fixed string. Nothing is logged. No test sees the seed wipe (F28).

## Point 2: can a count repeat or the total be too low, and is 2^20 a sound answer

**What the count is.** The signer is stateless and deterministic: the same digest gives the same
7,812 bytes (own test R4). A number that repeats is therefore harmless in itself. Only the total of
distinct messages signed by all copies of the key matters.

**What the limit protects.** Each signature opens one of 1,024 secrets in each of 18 FORS trees.
More signatures give an attacker more opened secrets to cover a fresh digest. The loss is gradual
(crate `docs/security.md`, regular mode): 2^21 → 162.8 bits, 2^21.48 → 160.0, 2^22 → 156.8,
2^24 → 141.6, 2^28 → 94.3. There is no cliff at 2^21. A forgery becomes a practical worry near
2^28, 128 times the limit; around 2^24 the key is still stronger than SLH-DSA-128s. The dangerous
event for this scheme is not the total but a one-time key that signs two digit sets (a faulted or
non-canonical signature: about 2^62 work to forge), and that is what bar 3 guards.

**The rule as built.** A store never holds a counter below `on chain + 2^20` and stops at 2^21, so one
store makes at most `2^20 − (on chain when it started)` signatures, and every later complete read of
the history lifts it by what other copies confirmed (`wallet.rs:641-671`).

| Path | What happens | Total stays ≤ 2^21 |
|---|---|---|
| Crash or kill after the count | count kept, one unit lost | yes |
| Signer fault, panic | count kept | yes |
| Two processes or threads on one file | `BEGIN IMMEDIATE` serialises; rusqlite's 5 s busy wait, then an error and no signature | yes |
| Browser tabs | the web store is OPFS `sahpool`; no shell exposes Bonsai yet | not verified |
| Older copy of the file put back | signs at once from the older count; confirmed signatures come back at the next sync; signed-and-never-confirmed ones since the copy are lost | yes unless those exceed 2^20 |
| Restore from the phrase, cache deleted | starts at chain + 2^20; unconfirmed signatures of the old store are lost | yes unless those exceed 2^20 |
| One phrase on k devices, honest server | each device stops when chain + its own unconfirmed reaches 2^20 | yes: total ≤ 2^20 + all unconfirmed |
| Server hides spends | each store instance (install, restore, deleted cache) gets a fresh 2^20 | only for two instances; k instances reach k·2^20 |
| Server invents spends | counter goes up, never down | yes, but see finding 1 |
| Server that does not say how far it read | taken as complete (`sync.rs:1573`) | covered by the margin |
| The same phrase in ycashd | the node plan starts at chain + 1,024 (`bonsai.md` BZ-4 step 4) and does not follow the chain later | node 2^21 − 1,024 plus YEW 2^20 is over the limit |

So the comment at `wallet.rs:177-180` ("any two stores together stay within the 2^21") is right for
two YEW stores and wrong for three that are lied to, and for YEW beside a node wallet.

**Is that a problem.** No. The worst realistic total is a few times 2^21: three lied-to stores reach
2^21.58, about 159 bits. To get there one key must sign a million inputs per store; at 7,945 bytes
an input that is over 8 GB of chain for one address. Honest use cannot do it, and an attacker cannot
make the wallet sign. The margin costs half the key's life, which no wallet key needs.

**Release.** Do not block on it. On test networks the rule is safe, and it errs to the safe side
everywhere except against a server that hides spends over three or more reinstalls.

**A better rule, when there is time.** Keep the margin; change the bookkeeping:

- Store two numbers: `signed` (this store's own signatures, only ever increased, counted before
  signing as now) and `chain` (the count from the last complete read, replaced on each read). Refuse
  when `max(chain, signed) + margin ≥ limit`, or simply `chain + signed + margin ≥ limit`, which needs
  no reasoning about which signatures confirmed. A wrong `chain` from one server is then repaired by the
  next honest read, and raising the floor is one write (finding 1).
- A per-store budget far below 2^20, say 2^16, makes k lied-to stores safe up to k = 32 and still
  lets a key spend 65,536 inputs per install.
- Say in the comment and to the user what is true: the count is a lower bound; three or more
  copies, or a node wallet with the same phrase, are outside the guarantee.

## Findings

1. **should** `core/src/wallet.rs:650-670`, `core/src/sync.rs:1586-1606`. The on-chain count trusts
   the server: any input whose scriptSig carries the key's public key counts, the signature is not
   checked (own test R1: 2,000 inputs with a zero signature raised the counter by 2,000). The public
   key is known to everyone after the first spend. The difference is burned one committed, synced
   transaction per unit (`wallet.rs:669`): 0.2 s for 2,000 here on ext4, so about 100 s for 2^20 on
   this machine and far longer with `F_FULLFSYNC`, inside the sync. The result is permanent in this
   store: the counter never goes down, so one bad answer ends the key here and its coins need a new
   cache and an honest server. It fails closed, hence not a blocker. Fix: raise the counter in one
   `UPDATE … SET used = MAX(used, ?)`, and either verify each counted signature (the spent coin is
   the wallet's own, so amount and script are known) or keep the chain part replaceable as in the
   section above.
2. **should** `core/src/bonsai.rs:63,77,95,132,137,146`. `BonsaiKey::from_seed`, `derive`, `sign`,
   and the free `derive_seed`, `public_key`, `sign` are public, in the key layer, with no counter and
   no network. Own test R2 derives a mainnet wallet's key 0 from its seed root, signs with it twice
   uncounted, and `keys::encode_pq_yec(Network::Mainnet, …)` (`keys.rs:455`) prints its `sqb…` address.
   Nothing in this change calls them outside the wallet and the tests, but CL-18 (yewd) builds on this
   interface next. Fix: `pub(crate)` for the signing entries, with the vector test going through a
   `#[doc(hidden)]` or feature-gated door; refuse scheme 3 in `encode_pq_yec` on mainnet (BZ-D9a: not
   encoded where there is no Bonsai height).
3. **should** `core/src/build/pq_send.rs:254-283`, `core/src/wallet.rs:714-727`. The builders know
   PQREADY (`pq_active`) but not Bonsai's own first-use height. Falcon has `falcon_next` in the same
   function; Bonsai has a doc sentence ("the caller has checked"). Before that height a send from a
   Bonsai address uses up counts for a transaction no node takes, and a send to one makes an output
   that cannot be spent yet (on a regtest without `-pqbonsaiheight`, never; the node's relay rule is
   the only thing in the way). Fix: a `bonsai_next` argument beside `falcon_next`, refused before any
   count.
4. **should** `core/src/params.rs:1278` gives 0 for scheme 3 (`pq_spend_input_size`, public; its
   callers price YED inputs, which Bonsai never is). `yewd/wallet/src/send.rs:1018` prices a preset
   Bonsai input as 108 bytes (`pq_sig_pushes_size` → `None` → P2PKH). Neither is reached by a Bonsai
   coin in this change, and yewd is CL-18's. Both become wrong fees the day they are. Fix now in
   `params.rs` (use `plain_sig_pushes_size`); record the yewd line for CL-18.
5. **should** `core/src/store.rs:1943`, `core/src/wallet.rs:117`. "No signature before the history
   was read" rests on the counter row alone. `Wallet::store` is a public field and
   `Store::start_pq_sig_counter` takes any start: own test R3 starts a key at 0 by hand and signs
   number 1. The suite's own `mainnet_is_refused` and `signing_at_the_limit_is_refused` do the same.
   Fix: make the store entry `pub(crate)` or have it refuse a start below the margin.
6. **nit** `core/src/bonsai.rs:106-119`. `(run(1)?, run(2)?)`: when run 2 returns an error, run 1's
   bytes are dropped unwiped; the same on unwind. ycash6 holds both runs in `Zeroizing`
   (`src/rust/src/bonsai.rs`, `sign_with`). Do the same.
7. **nit** `core/src/store.rs:721-724`. `synchronous=FULL` is the bundled build's default and is
   only asserted by tests. Set it in `init` beside `fullfsync`: a SQLite built with another default (NORMAL
   in WAL) does not sync a commit, whatever `fullfsync` says.
8. **nit** `core/src/wallet.rs:697`. The advice "delete the wallet cache and resync" also deletes
   the counter; the new one forgets every unconfirmed signature. True of any restore and inside the
   margin, but the text should not suggest it as routine for a Bonsai key.
9. **nit** `core/src/wallet.rs:604-613`. The receive address comes from `meta` key `bonsai_id:<n>`
   without a check; only signing compares it with the key. A changed cache shows an address the
   wallet cannot spend. Check it once per open, or when the address is shown.
10. **nit** `core/src/build/pq_send.rs:385-387`. With several Bonsai inputs, a refusal at input n
    (limit reached) has already used n − 1 counts. Compare the inputs with what is left first.
11. **nit** `core/src/wallet.rs:177-180`. The comment's "any two stores" claim: see the section above.
12. **nit** `core/src/store.rs:526-531`, `wallet.rs:660`. `exact` is always false and nothing reads it;
    the half-budget warning of the plan (§6.3) cannot be told from the start value. Fine for the core;
    CL-14 needs to know.

## Faults

One at a time in a scratch copy of 0e9835fd. Run for each: the lib tests of the touched modules
(`bonsai store:: wallet:: keys:: tx:: pq:: any_to_any release:: yec_send sync::tests params::`),
`--test bonsai --test vectors`, and the Bonsai tests of `--test index_height`.

| # | Fault | Result |
|---|---|---|
| F01 | `store.rs:1988` refusal inside a transaction removed | caught: `store::tests::signature_counter_fails_closed` "not refused: Ok(4)"; `wallet::tests::a_bonsai_signature_is_counted_on_disk_before_it_is_made` |
| F02 | `wallet.rs:702` sign first, count after | caught: same wallet test, "counted before the signer ran" 1048576 ≠ 1048577 |
| F03 | `store.rs` `used >= limit` → `>` | caught: `signature_counter_fails_closed`; `signing_at_the_limit_is_refused` (`tests/bonsai.rs:300`) |
| F04 | `bonsai.rs:124` the two runs not compared | caught: `bonsai::tests::a_signer_fault_releases_nothing` "run 2" |
| F05 | `bonsai.rs:124` `is_canonical` → `verify` | caught: `bonsai::tests::release_refuses_what_is_not_canonical` "second-counter" |
| F06 | `bonsai.rs:115-116` no wipe on fault | **not caught** |
| F07 | `wallet.rs` `bonsai_allowed` removed from `sign_bonsai_with` | equivalent: `own_bonsai_keys` → `bonsai_key_id` still refuses mainnet |
| F08 | `wallet.rs:603` `bonsai_allowed` removed from `bonsai_key_id` | caught: `mainnet_is_refused` "key was made on mainnet" |
| F09 | margin 2^10 | caught: `a_restore_counts_the_chain_and_adds_the_margin` (`tests/bonsai.rs:440`) |
| F10 | an existing counter is never raised | caught: `an_older_file_is_lifted_by_the_chain` 1048576 ≠ 1048579; `a_sync_finds_bonsai_coins_and_counts_their_spends` |
| F11 | `tx.rs:64` back to `pq_sig_pushes_size` (108) | caught: `build::any_to_any::tests::money_and_fees` 108 ≠ 7902, that one assertion only |
| F12 | `any_to_any.rs:184` back to `pq_sig_pushes_size` (0) | caught: `money_and_fees` 41 ≠ 7945 |
| F13 | `any_to_any.rs:204` back to `pq_sig_pushes_size` (108) | caught: `money_and_fees`; `build::pq_send::tests::bonsai_source_spends_and_counts` |
| F14 | `store.rs:722-724` `fullfsync` never set | **not caught on Linux** (the test expects 0 there; it expects 1 on macOS, not run by me) |
| F15 | pragma misspelled `fullsync` | caught: `store::tests::commits_are_synced_to_the_drive` |
| F16 | `sync.rs` unconfirmed spends counted | caught: `only_confirmed_bonsai_spends_count_and_each_once` Some(2) ≠ Some(1) |
| F17 | `sync.rs` a transaction listed twice counts twice | caught: same test |
| F18 | `sync.rs:455` counter started although the index is behind | caught: `a_sync_finds_bonsai_coins_and_counts_their_spends` Some(0) ≠ None |
| F19 | `sync.rs` no read from the birthday after a spend in the window | caught: same test, Some(2) ≠ Some(3) |
| F20 | `wallet.rs:695` derived key not compared with the cached id | caught: `wallet::tests::a_wrong_cached_bonsai_id_does_not_sign` |
| F21 | `wallet.rs:723` branch without post-quantum signatures accepted | caught: `what_is_not_an_own_bonsai_coin_is_not_signed` |
| F22 | `keys.rs:474` mainnet Bonsai payable | caught: `pays_a_bonsai_address_on_the_test_networks`, `bonsai_source_refusals_use_no_signature`, `bonsai_address_vectors` |
| F23 | context `ZcashT` | caught: four tests, among them `vectors_reproduce_every_signature`, `bonsai_spend_vectors` |
| F24 | `wallet.rs:654` every Bonsai input counts, whatever its key | caught: `a_restore_counts_the_chain_and_adds_the_margin` 1048581 ≠ 1048579 |
| F25 | `wallet.rs:657` chain count left out of the start | caught: five tests |
| F26 | `sync.rs` Bonsai keys looked up on mainnet | caught: `sync::tests::plain_pq_lookups_do_not_need_the_yellowback_service` |
| F27 | `release.rs:376` builder does not verify the Bonsai signature it set | **not caught**; redundant with the signer's own check |
| F28 | `bonsai.rs:80` seed of a derived key not wiped | **not caught** |
| F29 | `sync.rs` "Bonsai unread" never recorded | caught: `a_server_without_bonsai_serves_the_rest` |
| F31 | regular limit 2^22 | caught: `bonsai::tests::constants_match_the_node`, `signing_at_the_limit_is_refused` |

29 faults: 24 caught, 4 not caught, 1 equivalent.

Own tests, clean head (scratch file `core/tests/review.rs`, not delivered): R1 invented spends are
counted, one commit each; R2 the public API signs uncounted and for a mainnet seed; R3 a counter set by
hand at 0 signs; R4 the same digest twice gives the same bytes and two counts.

## Not verified

- macOS and iOS: nothing was built or run there. `fullfsync` reaching the drive, and the macOS arm of
  `commits_are_synced_to_the_drive`, rest on reading the code and on SQLite's documentation.
- Android and iOS builds of the crate (CL-11 acceptance): not built. wasm32 was checked, not run.
- The browser store: whether a commit on OPFS `sahpool` is durable before the signature, and what a
  second tab does. No shell exposes Bonsai in this change.
- Real power loss. The crash test aborts the process; the file system's cache survives that.
- The security figures are the crate's own, not re-derived. Its README says the construction still
  needs review.
- Key setup and signing time on a phone or in a browser; the first sync derives one Bonsai key per
  external address.
- `yewd`, `web`, `app`: read only where they size an input. Their test suites were not run.
- The node wallet's counter (`ycash6 src/wallet/pqbonsai.cpp`) is a stub on `upgrade/pqready`; its
  1,024 margin is from the plan.
- The devnet tests (12 ignored) and a spend accepted by a real node.
