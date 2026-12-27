# Decision record: the signer's trust boundary for Yugen (Y-W13)

Date: 2026-11-29. Status: **chosen and implemented**, then **corrected after two independent
reviews** the same day (§5.6, the review rows of the log; what is still open is said there),
and **again after a second review round** (§5.7: the sandbox as an allow-list, the node behind
the façade, seed adoption decided by the signer; its open items are listed there), and
after the third, fourth and fifth rounds (§5.8, §5.9, §5.10).
The log at the end says what is built, what was tested and what was not. Ruling behind it: the lead architect ruled that the gap
between the signer and the
façade/engine is fixed in beta5, not documented as a residual. Supersedes the "Planned before
mainnet" item of yewd/README.md "The signer's trust model", Y-W4 (the deposit key) and the
`legacy-seed.sealed` part of Y-W12 (`yewd/yugen/docs/yugen-seed-at-rest.md`).

## 1. Problem

Two independent reviews found that the split into `yewd` (façade), `yewd-yugen` (engine) and
`yewd-signer` protects against bugs and RPC callers only:

- **A.** `YugenEngineSeed` hands the engine the account's Yugen seed at every run while the wallet
  is unlocked: permanent spend and view authority outside the signer. The passphrase asked for a
  `YugenSeed` export is bypassed by it.
- **B.** The three processes run as one OS user. The signer admits any peer of its own UID, keeps
  its files under the façade's data directory (`<datadir>/<net>/signer`), and every passphrase
  passes through the façade. The façade can read or replace `seed.json` and run `yewd-signer
  restore`.
- **C.** The restore scan tries outgoing-tag counters `c < OTAG_GAP` (20) per epoch from an empty
  state and never widens on a hit, so change made with a higher counter is not found; the signer
  therefore refuses own change past 20 outputs (10 transfers) per epoch.
- **D.** A wallet whose Yugen account is a legacy or imported seed keeps that seed sealed in the
  façade's directory (`legacy-seed.sealed`); the signer does not hold it and cannot check that
  account's notes.

## 2. Threat model

Assets: the Falcon signing key and the recovery keys of the Yugen account (spend authority),
the transparent and Sapling keys (already in the signer), the wallet passphrase, the recovery
phrase and any imported seed.

| Adversary | Before | Goal after |
|---|---|---|
| RPC client with the RPC password | bounded by the signer's policy; exports need the passphrase | unchanged |
| Compromised **engine** (it parses chain data and mailbox-host answers, and talks to hosts) | holds the seed: spends and views everything | views the account; cannot spend, burn or misdirect; cannot learn the passphrase |
| Compromised **façade** (it parses RPC input and node answers) | reaches the seed through `YugenEngineSeed`, the signer's files and every passphrase | isolated install: cannot read signer files, sees no passphrase and makes no administrative request when the direct path is used. **It can still spend while the wallet is unlocked or not encrypted** (it supplies the intent, preview and cap the signer checks against; §3, §6): not closed here. Single-user install: also same-UID (see §6) |
| Other local users | kept out by modes 0700/0600 and the peer-UID check | unchanged |
| Root, the kernel, physical access | out of scope | out of scope |

Not a goal: bounding covert channels from the engine. The engine holds the viewing keys and has a
network connection (node, mailbox hosts), so it can send what it sees anywhere; the counter rules
below exist for recoverability, not to cap a channel (spec §7.7 writes them for a host without a
network path of its own).

## 3. What the engine needs, and what each key can do

Source: yugen-spec §4.2, §4.4, §4.5, §5.1, §11.1.2, §11.5, §13.1 and `yugen-ref`
(`keys.rs`, `wallet.rs` `Wallet::build`, `statement.rs`) at the pinned commit.

| Key (spec §4.2) | Engine needs it for | Authority it carries | Given to the engine |
|---|---|---|---|
| `falcon_seed` (from `sk_m`, its own path) | nothing but the signature | **spend** (mode 0) | **no** |
| `rkm` → `rk_d` | only `rkh_d = H(rk_d)` in `auth_d` and the witness | **spend** by the hash-only exit (§13.1) and in mode 1 (§11.5) | **no**; the signer gives `rkh_d` per address |
| `sk_a` | nothing once the expansions are given | derives `rkm` | **no** |
| `nk` | nullifiers of own notes, dummy pre-images | view (which notes are spent) | yes |
| `ovk_view` | outgoing tags and records, change restore | view (outgoing) | yes |
| `rsk` | `rseed`, KEM coins, fillers, dummy pre-images | view of own outputs' randomness | yes |
| `ivk_req`, `dkm` | request secrets, package decryption | view (incoming) | yes |
| `saltm` | `salt_d` in `sig_d` and the witness | none alone | yes |
| `delm` | not used by yewd (its host token is below) | deletes host records | **no** |
| Falcon public key `pk` | `sig_d`, witness `pk_h` | none (§4.4: never shown or put on chain) | yes |
| host deletion token (engine's own, `BLAKE2b("YugenDelToken", seed)`) | publishing and replacing the address record | deletes/replaces this wallet's address records at the hosts | yes |
| deposit key (Y-W4, `SHA256("Yugen/yewd/deposit-key/v1" ‖ seed)`) | the debug `shield` path | spends coins parked at the deposit address | **no**: Y-W4 is retired in yewd; deposits are `SignYugenDeposit` (YW-1) |

**Does the proof need anything else from the signing seed?** No. The witness holds `pk_h` (the
decoded public key) and the signature `(r, s2)`; constraint C9 checks the signature against `h`
and public input P7, and P7 is computed by the verifier from the transfer bytes (§11.1.2). The
signing key never enters the witness. In mode 0 the witness `rk` is zero; `rkh_d` enters
through `auth_d` only. A transfer with two dummy spends (a deposit) "is signed by any key"
(§11.5): the engine signs those with a throw-away Falcon key of its own, so the deposit path
needs no account signature at all (its value is authorized by the transparent inputs, which the
signer signs under `SignYugenDeposit`).

**What the engine can still do with what it holds** (and the façade, which can ask for the same):

1. Read everything the account does: balances, notes, counterparties' addresses, memos.
2. Refuse or delay service; build transfers the node rejects.
3. Show the user a wrong *receiving* address (no trusted display exists in a daemon).
4. Delete or replace this wallet's address record at the mailbox hosts (payers of the short
   address then fail to resolve it or resolve another full address **only if** the replacement
   hashes to the same short address, which it cannot: §12.2; so this is denial, not misdirection).
5. Publish the wallet's future dummy nullifiers in deposits it funds itself: the wallet's own
   transfers at those counters are refused by the node until it moves to other counters (denial).
6. Use a signature it was given only for the transfer it was given for (P7 binds the bytes and
   the context), within that anchor's window; or never submit it.
7. Ask the signer for signatures on transfers that are then never mined, leaving gaps in the
   outgoing-tag counters (see §5.3: a restore by the spec's gap still finds every counter the
   signer signs while fewer than `OTAG_GAP` consecutive signed counters of an epoch go
   unmined; yewd's own restore finds every one).

It cannot: sign a spend, run the hash-only exit, spend in mode 1, change a recipient, amount,
memo, fee or withdrawal script the signer was given by the façade, keep value in a note this
wallet's seed does not restore, or learn the seed, phrase or passphrase.

**Residual, stated plainly** (corrected after review: the first text named intent
substitution only). What the user asked for reaches the signer through the façade, for every
kind of funds. The façade role keeps `sign`, `sapling_build`, `sign_act`/`sign_set`,
`sign_yugen_deposit`, `sign_attestation` and `sign_yugen_transfer`; the preview and outflow cap
of the first four, and the intent of the last, are **supplied by the façade itself**. The
signer's checks make a request self-consistent (it signs what it is shown, never a blind
digest); they do not know what the user asked. So a compromised *façade* can spend
transparent, Sapling, post-quantum, vault and Yugen funds to recipients of its choice
**whenever the wallet is unlocked or is not encrypted, with no user request at all**, in
every install. Closing it needs the user's confirmation on a display the façade does not
control (a hardware signer, a prompt in the signer's own terminal: O6); it is **not built**.
A compromised *engine* alone cannot do it through the signer's interfaces: the façade, not
the engine, states the intent, and the engine cannot ask the signer itself (§5.6). What the
engine can do through the *user's files* in an install without a sandbox is in §5.6.

## 4. Options considered

| | Option | Spend authority outside the signer | Engine change | Signer change | Verdict |
|---|---|---|---|---|---|
| O1 | Keep `YugenEngineSeed`, document the residual | whole seed | none | none | rejected by the ruling |
| O2 | Run the engine inside the signer process | none | engine (network, parsers, provers, a second toolchain) joins the trusted base | large | rejected: grows the trusted base by the most exposed code; two toolchains cannot link (Y-W1) |
| O3 | Engine keeps viewing keys **and `rkm`**; signer signs a digest it is handed | exit and mode-1 authority; blind signing | small | small | rejected: `rk_d` spends through §13.1; a blind digest signature authorizes anything |
| O4 | Engine keeps viewing keys without `rkm`; signer signs after checking **openings** of the two outputs (as `SignYugenDeposit` does) | none | medium | medium; a second copy of every output rule | rejected in favour of O5: more code in the signer, weaker result (bucket, fillers, tags unchecked) |
| **O5** | Engine keeps viewing keys without `rkm`; the signer **recomputes the whole transfer** from the stated spends, outputs and anchor with its own keys (the reference builder), signs only its own bytes, and returns them | none | medium (auth table, remote signature) | medium; no rule duplicated: the builder is `yugen-ref`'s | **chosen** |
| O6 | O5 plus a hardware/terminal confirmation of recipient and amount | none; façade substitution closed | as O5 | adds a UI | deferred: no display in a daemon; reverses the façade residual when built |

Process isolation:

| | Option | Façade reads signer files | Operator work | Verdict |
|---|---|---|---|---|
| P1 | Same user, peer UID = own UID (today) | yes | none | kept as the **single-user default** (desktop), documented as bug/RPC defence only |
| **P2** | Signer under its own OS user, directory outside the façade's tree, socket allow-list of peer UIDs with roles, façade started with `-signer=<socket>` | no | create a user, a directory, a unit | **chosen** for servers; mechanism shipped, operator-activated |
| P3 | Signer in a VM / on another host over TLS | no | much | out of scope (K-24 chose a Unix socket) |
| P4 | macOS Keychain / Secure Enclave, Linux kernel keyring | no | prompts, platform code | rejected: no Falcon or SLH-DSA in any enclave; prompts |

Passphrase path:

| | Option | Façade sees the passphrase | ycashd-compatible | Verdict |
|---|---|---|---|---|
| Q1 | RPC only (`walletpassphrase`) | yes | yes | kept, with the weaker guarantee stated |
| **Q2** | `yewd-signer unlock|lock|encrypt` : a direct socket client that reads the passphrase from the terminal (no echo) or standard input | no | n/a (operator tool) | **chosen**, beside Q1 |
| Q3 | Q2 only (`-norpcpassphrase` refuses passphrase-bearing requests from façade-role peers) | no | `walletpassphrase` answers an error naming the tool | **offered as an option** for isolated installs |

## 5. Chosen design

Provenance labels: **Published** = taken as specified; **Adapted** = a published construction
changed as stated; **Original** = the Ycash developers, 2026.

### 5.1 Key split (A)

- `YugenEngineSeed` is removed. New request **`yugen_view_keys`**: the signer derives the account
  (spec §4, **Published**, yugen-spec) from the account seed it holds and answers `nk`, `ovk_view`,
  `rsk`, `ivk_req`, `dkm`, `saltm`, the Falcon public key, the account seed's fingerprint
  (`BLAKE2b-256("Ycash_YugenSd_FP", seed)`, the engine's existing identity check) and the host
  deletion token. Unlock-gated like every key use; not an export. This is the spec's full viewing
  key (§4.5) plus `rsk` and `saltm`, which §4.5 keeps out of a viewing key meant for third
  parties; here the holder is the wallet's own builder, which needs them to compute the bytes
  the signer will recompute.
- New request **`yugen_address_keys`**: `rkh_d` for a list of address identifiers (at most 4,096
  a request). The engine caches the table in its state file. This is §4.5's "address table"
  (`d -> auth_d`), one hash earlier (**Adapted**: `rkh_d` instead of `auth_d`, because the witness
  needs `rkh_d` itself).
- New request **`sign_yugen_transfer`** (spec §7.7's signer rule, **Published**: "a signer MUST
  recompute the whole transfer ... and refuse to sign if any byte differs"; here the signer signs
  its own recomputation and returns it, so nothing can differ). Body: the consensus branch, the
  two spends (a note: its address identifier, value, `rho`, `rcm`; or a dummy: its counter), the
  two outputs (static address + value + memo; payment request + value; change index + value), the
  anchor (height, root, block hash), the value balance, the context's `vout` bytes, the two
  outgoing-tag counters, and the **intent** as the façade has it from the user: `send {to,
  amount, memo}` or `withdraw {to, amount}`. The signer:
  1. requires the Yugen branch, fee class 0, the leaf fee flag, at least one real spend (a
     two-dummy transfer is a deposit and belongs to `sign_yugen_deposit`);
  2. rebuilds the transfer with `yugen-ref` `Wallet::build` over **its own** account keys (the
     note commitments and nullifiers of the spends use its own `auth_d`, `nkc_d`, `nk_d` for the
     stated identifier, so a spend is always of this account), sets `FLAG_LEAFFEE` (the engine's
     Y-W2 adaptation) and computes the transfer hash (§7.3) and digest (§7.4) itself;
  3. checks the intent: `send`: output 1 is the typed Yugen address (its full address, the
     record a short address hashes to, or the payment request the typed string carries; never
     one the string does not carry), holds exactly `amount`, with the typed memo padded to 512
     bytes; output 2 is this wallet's change. `withdraw`: both outputs are this wallet's change,
     the value balance is `amount`, and the context's `vout` is exactly one output of `amount`
     to the script of the typed transparent address, which the signer derives itself;
  4. checks conservation on the stated values: `Σ spends + vb_in = Σ outputs + fee + vb_out`,
     the fee being the leaf fee. (A false spend value changes the nullifier and commitment the
     signer computes, so the proof fails at the node; nothing is lost.)
  5. checks own change that holds value: counters below `OTAG_SIGN_BOUND` (§5.3). Its `rseed`,
     outgoing record and tag are the builder's, so they are the seed's by construction;
  6. signs the digest with `yugen-falcon` scheme version 1 (§4.4 rule 1, **Published**: round-3
     Falcon-512, Fouque et al. 2020, as fixed by `yugen-falcon`) and answers the transfer bytes,
     the transfer hash and the 666-byte signature. The engine places the signature in the
     witness and proves.
- The engine reaches the signer **only through the façade**: the façade gives the engine a
  second inherited descriptor (fd 4, a socket pair); the engine writes its request there, the
  façade adds the intent from the RPC call it is serving (or from its own record of a queued
  payment) and forwards it. So an engine compromised alone cannot name a recipient. (As first
  written this bullet said "the engine never holds the signer's socket"; it could open it by
  path, as the façade's user. §5.6 is the correction: the signer signs on the façade's channel
  only.)
- The record of queued payments (review finding C): an entry is written only when the call's
  own intent is **still unused** after the engine's run (a run that was given the call's
  signature and also reports a queued payment gets no second payment out of one request); an
  id on record is never overwritten; entries of payments the engine's sync reports as sent or
  invalid, or no longer lists, are removed; at most 256 entries.
- `sign_yugen_deposit` keeps its rules; its own-change tag check moves to the same bound.

### 5.2 Legacy and imported Yugen seeds (D)

The signer holds the account seed whatever its origin. New file `<signer dir>/yugen-account.json`
(0600; sealed under the wallet passphrase with the existing `seal.rs` scheme, PBKDF2-HMAC-SHA256
(RFC 8018) and ChaCha20-Poly1305 (RFC 8439), **Published**, exactly as `pqimported.json`): the
account seed when it is not the phrase's. New request **`yugen_adopt_seed`**: `plain` (a
`yugenseed=` line's seed) or `sealed` (an earlier yewd's `legacy-seed.sealed` blob or
`yugensealed=` line, which the signer opens itself under `BLAKE2b-256("Ycash_YugenWrap_", derived
seed)`: the façade no longer needs the derived seed for it). Equal to the phrase's seed: nothing
stored. Another seed already adopted: refused (ycashd's text). The façade moves
`legacy-seed.sealed` (or a plain seed in an old `wallet.json`) at the first engine call after
unlock, then removes its copy. **Once, by record** (review finding B; as first built the
façade looked in the engine's directory before every call and adopted whatever seed was
there, so an engine confined to its own directory could switch the account to a seed it
chose). Options: (M1) keep looking every call: rejected, the finding; (M2) never migrate
automatically, operator command only: rejected, an upgrade would stop every Yugen call of a
desktop wallet until a command is typed; **(M3, chosen)** a record beside the engine's
directory (`<netdir>/yugen-migration.json`), written the first time this version sees the
wallet, at start and before it has run an engine: `none`, `pending:<digest of that seed>` or
`done`. Only the recorded seed is moved, once; a seed that appears in the engine's directory
later is never handed to the signer, and one swapped in before the move is refused. Trade-off:
the record is the façade's file, so it protects against an engine confined to its directory
(sandbox, or the isolated install's launcher) and not against one with the user's files
(§5.6). Otherwise adoption is an explicit act: `z_importwallet` of a `yugenseed=` line (its
fingerprint check), or the operator's **`yewd-signer adopt [-from=<file>]`**, which is also
how an isolated install with `-norpcpassphrase` moves a real legacy seed (the façade is
refused adoption there, may only confirm a seed the signer already holds, and then removes
its copy). The copy is removed name first, its old blocks overwritten afterwards, the record
closed last, so a move that stops half way is repeated (finding E). The move runs under the
engine lock, from the façade; the wallet's mutex is taken inside it and never the other way
round (finding D: one lock order). A dump's `yugenseed=` line and address comment are written
from the signer's answers alone (finding F). `yugen_seed` (the export) and everything in §5.1 use the account
seed, so `account_not_phrase` disappears: rules 10 and 11 of the deposit check hold for every
account.

**Corrected after the second review round (§5.7, item 3):** M3's record is the façade's file,
and the signer adopted any plain seed when it held none, so whoever wrote the record chose
the account. The decision is the signer's now: a sealed seed vouches for itself (it opens
under a key made from the wallet's phrase), a plain seed needs the wallet passphrase in an
encrypted wallet. M3 stays as the façade's bookkeeping of the one-time move.

### 5.3 Restore scan and counters (C)

- **Scan** (**Adapted** from spec §7.5 "Restore"): per epoch the engine builds a table
  `otag(ovk_view, epoch, c) -> c` for `c < max(OTAG_SIGN_BOUND, top + OTAG_GAP)`, where `top` is
  one past the highest counter matched so far in that epoch, and widens it on every hit. The
  spec's rule (stop after `OTAG_GAP` consecutive misses) finds a subset of what this finds, so a
  wallet restored here sees at least what a spec-following wallet sees. A hit also advances the
  wallet's next counter for the epoch, so a restored wallet continues after the last tag on
  chain instead of reusing counters.
- **Closed after review (finding G): the signer's counter record** (**Original**, the Ycash
  developers 2026, on SPEC-53's stateful signer rule, relaxed by the spec's own gap). The
  stateless bound below let a hostile engine put every change note at a counter such as 4095,
  which yewd's restore finds and a restore by the spec's gap of 20 does not. Now the signer
  keeps, per epoch, `top` = one past the highest counter it has signed
  (`<signer dir>/yugen-otag.json`, 0600, the account seed's fingerprint and the tops of the
  eight most recent epochs; `signer/src/yugenotag.rs`), and signs a transfer (not a deposit: its change counter is checked against the ceiling only,
  §5.9) only
  when **each output's** counter `c` (the recipient's too: a spec restore matches every tag on
  chain, so a counter far up on any output would let the record jump) satisfies
  `c < top + OTAG_GAP` (since §5.9: `c <= top`, no counter skipped) and `c < OTAG_SIGN_BOUND`, with `top` moved past output 1's before
  output 2's is checked. The new top is written before the signature leaves. So the counters
  the signer has signed form a chain from below `OTAG_GAP` with no step above the gap, which
  a spec restore walks as long as the transfers were mined.
- **The record after a restore.** A restored signer's record is empty while the chain is not,
  and the engine (which continues after the last tag its scan found) would be refused. The
  record as first written said the engine reports the restored top and "the signer can check
  each reported tag itself"; that is **not sufficient**: the engine holds `ovk_view`, so it
  can compute the tag of any counter. Built instead (relay op `otag_report`, signer request
  `yugen_otag_report`): the engine names where its scan found the account's own change
  (height, txid, output, counter; kept in `wallet.json` `otag_hits`, eight epochs); the
  **façade reads each named transfer from its own node** (`yugen_getblockdata`) and hands the
  signer the node's bytes and the activation height (`yugen_getinfo`), never the engine's; a
  hit the node does not hold is left out. The signer accepts a counter only when the
  transfer's tag at that output is its own `otag` for that counter in the epoch of the
  transfer's anchor (resolved from the anchor slot and the block height as the engine's scan
  does), and moves its top along those counters only as far as a chain from its current top
  with no step above the gap reaches (`yugenotag::extend`). A single tag far above the rest
  (one deposit an attacker paid for, built with the leaked `ovk_view`) is not reached. A
  *chain* of such deposits is reached, and **it does cost the wallet** (second review round,
  item 4; the first text said "nothing"): about 110 deposits at counters spaced 19 apart
  bring the top to the ceiling `OTAG_SIGN_BOUND`; the engine, which continued after the
  top, then reached 4,096 within five transfers and every later transfer of the account was
  refused until the epoch ended, repeatable every epoch for the price of the deposits' fees.
  **Closed (third round, below).** Before every transfer the engine asks for the epoch's top
  (`otag_report` with no hits), reports its hits at or above it, and picks its pair with
  `otag_choice` (`yugen/wallet/src/engine.rs`).
- **The counter stall, closed** (**Original**, the Ycash developers 2026). What blocked the
  wallet was never the signer's window but the engine's choice: the signer admits every
  counter below `min(top + OTAG_GAP, OTAG_SIGN_BOUND)` (`admit` takes one below the top and
  moves nothing), and a top raised by reports only widens that window. The engine walked up
  to the ceiling because it always continued above the top. Options:

  | | Option | Verdict |
  |---|---|---|
  | a | two records per epoch: counters the signer **signed** (its own monotone record) and a "restore floor" from observed hits, the refusal bound measured on the first only | not taken as a separate record: the floor only ever widens the window, never narrows it, so the refusal bound is already untouched by reports; what (a) adds is that observed counters are not *reused*, which is the engine's job (it knows the hits; the signer does not see the chain) and is done by (c) |
  | b | the spec gap measured against the signer's own signed sequence only | rejected: after a record loss (d) the signed sequence is empty, so a restored wallet could only reuse counters already on chain for the rest of the epoch (public linking of every own output); and it buys nothing against the façade, which can spend anyway (§3 residual) |
  | **c** | **near the ceiling the engine takes unused counters below the top** | **chosen**: the lowest counters below the limit that neither the chain (its scan's hits) nor an earlier build of its own (`otag_assigned` in `wallet.json`, eight epochs) holds; when fewer than two are left (more than 4,000 counters of the epoch used), counters already used, first ones only the chain holds: two outputs then share a tag, linked publicly, and the wallet still sends |
  | **d** | **a lost record** | **kept as built**: the report rebuilds it from the chain, read by the façade from its node; with (c) a rebuilt record that a chain of deposits took to the ceiling still sends |

  Also: a report the signer refuses (a hit the façade could not confirm, a reorg) leaves the
  top as first answered and the transfer goes on (it was an error that failed the transfer).
  **Why the restore property stays.** Every counter the engine takes is below the limit the
  signer admits; the signer's top was reached along a chain with no step above the gap,
  every element of which is on chain (a verified report) or signed by this signer; a spec
  restore walking that chain tests every counter below the top. So a counter below the top
  is found by a spec restore exactly when the top is (the residual (a) below, unmined signed
  transfers, is unchanged). The hostile engine's 4095 is refused on a record that is not at
  the chain's top, as before: the engine still cannot raise the top without a chain on the
  node. **What the attacker keeps:** with viewing keys it can make the honest wallet's
  counters be taken from between its deposits (privacy only: it already reads every tag), and
  with more than about 2,000 deposits in an epoch force tag reuse; a hostile façade can still
  refuse to relay, as it always can, but no report can make the signer refuse. Tests:
  `yugen/wallet/tests/otag_counters.rs`
  `a_chain_of_paid_deposits_at_the_accounts_tags_never_stalls_the_wallet` (fails before: the
  pair reaches 4,096), `an_epoch_with_every_counter_used_still_gives_an_admitted_pair`;
  `signer/tests/yugen_transfer.rs`
  `a_chain_of_paid_deposits_never_stalls_the_signer_and_a_lost_record_is_rebuilt` (the
  stuffed record signs pairs below its top, 4096 stays refused, a fresh record refuses 4095,
  a removed record file is rebuilt by the next report).
- Options considered for finding G: (G1) keep the stateless bound: rejected, the finding;
  (G2) the stateless spec bound `c < OTAG_GAP`: rejected, review finding C (more than ten
  transfers an epoch); (G3) SPEC-53's "exactly the next counter": rejected, one failed run
  after the signature (the transfer never submitted) and the next transfer is refused until
  the engine catches up exactly; the gap tolerates that and is what a restore needs; (G4)
  the record plus engine-reported tops checked against the signer's keys only: rejected, the
  engine can compute any tag; **(G5, chosen)** the record plus hits read from the façade's
  node and followed as a chain. Trade-offs: one more relay round trip per transfer; after a
  restore, one node read per reported block; the façade is trusted for the chain reads, as it
  is for the intent (§3). What stays: (a) more than `OTAG_GAP` consecutive signed counters
  that are never mined break a spec restore's walk (the signer cannot see mining); after a
  signer restore the record then follows the chain only up to the break, and the engine
  starts at the signer's top, which can reuse a counter already on chain (two own outputs
  linked publicly; spec §7.5: "loses nothing"); (b) a top raised by a transfer that a reorg
  removes stays (as an unmined one); (c) a damaged record file refuses every Yugen signature
  until the operator removes it (the next report rebuilds it); (d) a deposit's counters are
  found by searching the window, so a deposit built by another wallet of the same seed (SPEC-180
  forbids it) is refused when its counters are past the window.
- **Signer bound** (**Original**; since finding G the ceiling of the rule above): the signer signs own change that holds value only with
  counters below `OTAG_SIGN_BOUND = 4096` per epoch (8,064 blocks), stateless. Every counter the
  signer ever signs is inside the table a yewd restore always builds, whatever gaps unmined
  transfers left (item 7 of §3), so own change is recoverable by construction, not by the
  engine's good behaviour. This departs from SPEC-53's stateless bound (`OTAG_GAP`, written to
  cap a covert channel at 4.3 bits a field; here 12 bits, and the channel is not a goal, §2).
  A stateful "exactly the next counter" signer was considered and rejected: the signer cannot
  see the chain, so a restored signer would restart at 0 and force counter reuse (public
  linking of the wallet's own outputs), and any failed run would desynchronise it from the
  engine. (Since finding G both objections are answered for the gap rule above: the chain
  report rebuilds a restored record, and the gap absorbs failed runs.)
- A wallet of another implementation restoring the same seed with the spec's rule finds every
  counter as long as fewer than `OTAG_GAP` consecutive signed transfers went unmined in an
  epoch; past that it needs a deeper window, which this record recommends upstream.

### 5.4 Process isolation (B)

Privilege separation (**Adapted** from Provos, Friedl, Honeyman, "Preventing Privilege
Escalation", USENIX Security 2003: a small privileged monitor behind a narrow request
interface; here the monitor holds keys instead of root).

- `yewd-signer serve` gains `-allowuid=<uid>` (repeatable; the **façade role**: every request
  that is not administrative) and `-adminuid=<uid>` (repeatable; the **operator role**: also
  `unlock`, `encrypt`, exports, imports, `yugen_adopt_seed`). Without either, the rule stays
  "the peer is this process's own user, every role" (single-user default). The peer UID comes
  from `SO_PEERCRED` (Linux) / `getpeereid` (macOS, BSD), as today. The socket directory is
  0750 with the façade's group, or 0711, in an isolated install; the socket 0660/0666 is safe
  only because the allow-list is the gate, and the guide says which.
- `-norpcpassphrase`: passphrase-bearing and key-importing requests from a façade-role peer are
  refused (`role`), so no passphrase can cross the façade.
- `-exchangedir=<dir>`: `dump`, `backup` and `import_dump` paths must be regular files directly
  inside this directory (no symlink followed); without it an isolated signer refuses the three.
- The signer directory is no longer assumed under the façade's: `yewd -signerdir=<dir>` (the
  child form) or `-signer=<socket>` (the isolated form, already present). With `-signer=`, the
  façade never runs `yewd-signer init` or `restore`; `-wallet=<backup>` is then refused with the
  operator command to run. `yewd-signer restore|init` are ordinary file operations: under
  separate users the façade's user cannot perform them (the directory is 0700 and the signer
  user's).
- Engine sandbox: the engine gets no signer socket (fd 4 relay only), its data directory only,
  and `-yugenwrap=<command>` lets the operator prefix its command line with a sandbox
  (`bwrap`, `systemd-run --user -p ...`, `sandbox-exec -f ...`); example profiles ship in
  `yewd/docs/isolation/`. No profile is applied by default: a wrong one breaks proving.
- What ships is the mechanism and its tests (role logic with injected peer UIDs, path
  confinement, refusals). Creating users, units and profiles is the operator's step
  (`yewd/docs/isolation/README.md`, with a systemd unit pair).

### 5.5 Passphrase (B)

`yewd-signer -datadir=<dir> unlock [-timeout=<s>] | lock | encrypt` connects to the signer's
socket as the operator, reads the passphrase from the controlling terminal with echo off (or
from standard input when it is not a terminal) and sends the existing `unlock` / `lock` /
`encrypt` request. `walletpassphrase`, `encryptwallet` (yewd has no `walletpassphrasechange`: `-32601`) and the export
passphrase stay on the RPC for ycashd-compatible clients; there the passphrase crosses the
façade, which is the documented weaker guarantee, and `-norpcpassphrase` turns that form off.

### 5.6 The façade's channel: the engine cannot ask the signer (review finding A)

**Finding** (two independent reviews of §5.1 to §5.5, 2026-11-29): the engine runs as the
façade's user, so "the engine never holds the signer's socket" did not hold. It could open the
socket by its path and be given the operator role (single-user default) or the façade role
(isolated install), and ask for `sign_yugen_transfer` with an intent of its own. A peer's user
cannot tell the façade from the engine.

**Requirement** (lead architect): a compromised engine obtains no signature in any install
without relying on an optional sandbox.

| | Option | Engine as the façade's user | Cost | Verdict |
|---|---|---|---|---|
| C1 | Peer user alone (before) | is the façade to the signer | none | rejected: the finding |
| C2 | A token file the façade reads | reads the file too | small | rejected: same user, same files |
| C3 | The engine under a third OS user | cannot connect (allow-list) | the façade needs a privilege to change user (`CAP_SETUID`, a setuid helper): a compromised façade could then become the signer's user | rejected as the mechanism; an operator may still do it with a launcher of their own |
| C4 | Peer process identity (`SO_PEERCRED` pid, `/proc/<pid>/exe`) | a race on pid reuse, Linux only, defeated by `exec` of the same binary | medium | rejected |
| **C5** | **A channel bound at start**: the signer signs on one connection only. A signer the façade starts inherits one end of a socket pair; a signer someone else starts gives the channel to the first connection that asks after its start and returns a resume secret kept in the façade's memory | has no descriptor of the pair (both ends close-on-exec in the façade; the engine is given descriptors 3 and 4 only) and no secret (never in argv, the environment, a file or a descriptor the engine inherits) | small: one request, one flag | **chosen** |
| C6 | C5 plus a sandbox applied by yewd itself by default | also loses the user's files | a profile per platform that must not break proving; no unprivileged built-in one on Linux without a helper | **chosen for macOS** (after the follow-up run of §10 proved real proving inside the profile): yewd runs the engine under `sandbox-exec` with `docs/isolation/yewd-yugen.sb` (compiled in; **an allow-list since the second review round, §5.7**) unless `-yugensandbox=0` or a `-yugenwrap` launcher is given. **Linux: opt-in, not proven** (lead architect's ruling: the sandbox is on by default on every platform where the end-to-end run with real proofs passes inside it). No Linux machine was available here, so proving inside the bubblewrap launcher has not been run; also bubblewrap may be absent and unprivileged user namespaces are disabled on some distributions, and yewd will not ship a setuid helper (C3's objection). A Linux operator gives `-yugenwrap=` (the bubblewrap launcher); `-yugensandbox=1` there is refused with that advice rather than run unconfined. **What a Linux check needs** to turn it on there: a Linux x86_64 host (or VM) with bubblewrap and unprivileged user namespaces; ycashd of the Yugen line with `yugen-leafverify` built for it; yewd, yewd-signer and yewd-yugen (provers) built there; the regtest devnet flow of §10 (deposit, payment, withdrawal, encrypted wallet with lock/unlock, façade restart, a queued payment through two mailbox hosts) with `-yugenwrap=docs/isolation/yewd-yugen-sandbox.bwrap.sh` passing; and the probes of `the_built_in_sandbox_keeps_a_run_in_its_own_directory` (no read of `<netdir>/signer`, no write of `yugen-intents.json`, no Unix-socket connect) under that launcher. Then `engine_wrap` builds the bubblewrap command line on Linux when `bwrap` is found and user namespaces work, and refuses (not falls back) otherwise |

**Chosen (C5; Original, the Ycash developers 2026, on the descriptor-passing practice of
privilege-separated daemons, Provos et al. 2003).**

- `yewd` starts its signer with `-channelfd=3`: descriptor 3 is one end of a socket pair made
  before the spawn, both ends close-on-exec in the façade. That connection has every role
  the single-user façade had. **No connection by the socket's path is ever the channel** of
  such a signer: a path connection of the same user is `Local` (`hello`, `lock`, `unlock`,
  `encrypt`: the operator's commands, which prove themselves with the passphrase or change
  nothing a holder of that user's files could not); it is given no key, no public material,
  no signature, no export, no import, no adoption.
- A signer someone else starts (`-signer=<socket>`; with or without `-allowuid`): new request
  `open_channel {resume?}`. The first connection that asks in a signer run becomes the channel
  and is answered a 256-bit resume secret; afterwards only a connection that presents the
  secret is the channel (the façade's reconnection). An `-allowuid` user's connection without
  the channel is `Waiting` (`hello`, `lock`). An `-adminuid` user is the operator as before;
  a user named by both lists is refused at start (the façade's user must not be the operator).
  The façade opens the channel when it opens the wallet, which is before its first engine run.
- The secret and the pair exist in the memory of the façade and the signer only. Both
  processes close themselves to inspection by their own user as far as a process can: Linux
  `PR_SET_DUMPABLE` 0 (no `ptrace` attach by an unprivileged process, `/proc/<pid>/mem` and
  `/proc/<pid>/environ` owned by root, no core file), macOS `PT_DENY_ATTACH`.
- With `-signer=<socket>` the façade **refuses to run the engine without a launcher**
  (`Yugen is off: ...`): see the second residual below. On macOS the built-in sandbox (C6)
  is one; elsewhere `-yugenwrap` is required.
- **C6 on macOS** (`facade/src/yugen.rs` `engine_wrap`; as rewritten in §5.7): `sandbox-exec
  -D DATADIR=<engine dir> -D ENGINE=<engine binary> [-D TCPn=<port rule>] [-D DNS=1] -p
  <profile>`, the paths as the kernel names them. (As first built: a deny-list with `NETDIR`
  and `HOME` parameters, and the node's cookie copied into the engine's directory per run;
  both are gone.) A built-in sandbox that cannot be applied (no `sandbox-exec`, no engine
  binary, the binary inside the engine's directory) refuses every run: yewd
  never falls back to an unconfined engine. Opt-out: `-yugensandbox=0`. yewd cannot check what a launcher
  does; the guide's launchers are the reference.
- `PROTO_VERSION` 3: a façade that does not open the channel would be refused request by
  request, so the versions are told apart at once.

**What each install guarantees against a compromised engine, and what it does not.**

| Install | The engine cannot | The engine still can |
|---|---|---|
| Single-user default without a sandbox (yewd starts the signer; Linux, or macOS with `-yugensandbox=0`) | get a signature, a key or an export from the signer: neither over the relay (the façade states the intent, §5.1) nor by connecting to the socket (not the channel); get a queued payment signed (off without a sandbox, §5.7); have a planted seed adopted by an **encrypted** wallet (§5.7) | everything the user's files allow, because it is the user: read `seed.json` (the seed itself when the wallet is **not encrypted**; sealed when it is); **read yewd's RPC cookie or configured password and act as an RPC client, which spends while the wallet is unlocked or not encrypted**; read the node's cookie if the node runs as the same user (the node's whole RPC, its wallet included); have a planted seed adopted by a wallet that is not encrypted; replace a binary the user can write; serve a socket of its own where the operator's `yewd-signer unlock` connects and take the passphrase (§5.7, open); read the clipboard, other programs' files and sockets. `lock`, and `encrypt` of a wallet that is not encrypted, by path: denial. **So the requirement is met for the signer's interfaces and not for the user's files**; only the next row closes those |
| Single-user with the engine in a sandbox (macOS: the default, C6; Linux: `-yugenwrap`, the bubblewrap launcher an example, not run here) | the above, and on macOS (the allow-list of §5.7, tested): read or write any file outside its own directory, run any program but itself, reach any Mach service (LaunchServices, the pasteboard), connect to any Unix socket (so no `lock`), connect to any TCP port but the mailbox hosts', signal yewd, reach the node except through the nine relayed calls | view the account (it holds the viewing keys), deny service (README items 1 to 11: the counter stall and the scan stall among them), reach the mailbox hosts' ports on any address, learn whether a path exists. Under the Linux launcher also: every local TCP port and abstract Unix socket (shared network namespace) |
| Isolated (`-signer=<socket>`, signer under its own user, launcher required) | the above; the signer's files are another user's whatever the launcher does | as the row above. If the operator's launcher confines nothing: the façade user's files (the records again), and the restart race below |

**Residuals, stated plainly.**

1. *Same-user files without a sandbox* (the table's first row: Linux by default, macOS with
   `-yugensandbox=0`). Not closable by a protocol: the engine is the user, and with the
   RPC cookie it is an RPC client. Closed by the sandbox: on macOS by default (C6); on
   Linux by the operator's launcher. (Since §5.7 the built-in profile allows nothing but
   the engine's directory, so a `-signerdir` anywhere is covered.)
2. *The restart race of a signer someone else starts.* The channel goes to the first asker of a
   signer run. An engine process that outlives its façade (it must have escaped its launcher
   and its service's control group) could ask before a restarted façade does. Under systemd the
   unit's control group ends every process of the façade's unit with it, and `BindsTo=` in the
   example units stops the façade when the signer stops; the launcher (bubblewrap
   `--die-with-parent`, a private mount namespace without the socket's directory) closes it
   independently. Run by hand without either, the race exists. The façade that loses it fails
   loudly (`did not give this yewd its channel`), and the operator restarts both.
3. *Process inspection by the same user.* Linux: with `kernel.yama.ptrace_scope` 0 a process
   may attach to any process of its user that is dumpable; the two processes are not
   (`PR_SET_DUMPABLE` 0), and with scope 1 (the default of the common distributions) only an
   ancestor may attach, which the engine is not. macOS: reading another process's memory
   needs its task port, which the system gives to root or to a debugger the user authorised;
   `PT_DENY_ATTACH` refuses the debugger's attach. Neither call was exercised by a test here
   (attaching a debugger is not something the project's tests do); root is out of scope (§2).
4. *The launcher is the operator's.* `-yugenwrap=/usr/bin/env` satisfies the check and
   confines nothing.

### 5.7 Second review round: the sandbox, the node, seed adoption, queued payments

Two reviewers re-read §5.1 to §5.6 as built: the protocol fixes hold and every first-round
attack is closed; verdict "fix first" for the findings below. Items 1 to 3 are fixed here;
4 to 7 are open and listed at the end.

**1. The macOS sandbox was escapable (High, demonstrated).** The profile was a deny-list
over `(allow default)`. A sandboxed process ran `/usr/bin/open -g -n Probe.app` (a bundle it
had written to a writable directory) and the application ran outside the sandbox as the
user. Also allowed: every Mach service, exec of anything, the pasteboard, writes to `/tmp`,
`$TMPDIR`, `/Users/Shared`, `/Volumes`, `/opt/homebrew`, `/usr/local`, reads outside HOME,
signals to yewd and the signer.

| | Option | Verdict |
|---|---|---|
| S1 | keep the deny-list, add the escapes found | rejected: a deny-list is complete only until the next service is found |
| S2 | the App Sandbox (entitlements, a signed bundle) | rejected: needs code signing identities the project does not use, and a container layout |
| **S3** | **`(deny default)` and an allow-list in the same mechanism** | **chosen** |
| S4 | import the system's `bsd.sb` and add to it | rejected: it allows metadata of every file and a set of Mach services that changes with the system; the engine needs none of them |

The allow-list (`docs/isolation/yewd-yugen.sb`, **Original**, the Ycash developers 2026; the
profile language is Apple's, undocumented, as used by the system's own profiles):
`process-fork`; `process-exec` of the engine binary only (its provers are the same binary);
`file-read*` and `file-map-executable` of that binary and of `/usr/lib`, `/System/Library`,
`/System/Cryptexes`, `/System/Volumes/Preboot/Cryptexes`, `/private/var/db/dyld`;
`file-read*` of `/` itself (the loader lists it), `/dev/urandom`, `/dev/random`,
`/dev/null`; `file-read-metadata` of the directories above the binary and the data
directory; `file-read*`/`file-write*` under the engine's directory (yewd makes a per-run
`TMPDIR` inside it and removes it); `sysctl-read` of the `hw.` names only and
`process-info*` of itself only (both since the fifth review round; before, `sysctl-read`
was whole); `signal` to itself; `network-outbound`
to at most four TCP rules, one per mailbox host (`localhost:<port>` or `*:<port>`: the
language filters by port, by host only for this machine), none when no host is configured;
when a host is given by name, the resolver's socket `/private/var/run/mDNSResponder` and
the metadata of `/var`. Nothing else: no other file, no other program (no shell, no
`open`, no `pbpaste`), **no Mach service at all** (name resolution needs none; the hosts
are plain TCP, so no trust evaluation), no Unix socket, no listening socket, no terminal.
yewd also runs every engine (sandboxed or not) in a session of its own (`setsid`: no
controlling terminal, not in yewd's process group), with an environment of an allow-list
(`ENGINE_ENV`, plus `YEWD_YUGEN_*` for a launcher), and ends whatever is left of the
engine's process group when the run ends. Paths are the kernel's (`F_GETPATH`): `realpath`
leaves the `/System/Volumes/Data` firmlink prefix in place and the sandbox does not match
it. HOME is no parameter, so `HOME=/` or a wrong `$HOME` changes nothing.

Residuals of the profile, each allowed because it could not be narrowed: (a) TCP rules
are by port, so the engine reaches the mailbox hosts' port numbers on **any** address, this
machine's included when a host is local; (b) with a host given by name it can talk to the
system resolver (a channel to any DNS server; it has TCP anyway); (c) **corrected in the
fifth review round**: this item said `sysctl-read` had to be whole, and with it the engine
read `KERN_PROCARGS2` (the arguments and environment of every process of the user: a
password or a recovery phrase on a command line) and `KERN_PROC_ALL` (the process table),
as a reviewer showed. Now `sysctl-read` is the `hw.` names only (the processor count and
features; Rust's thread count, thread start, allocator and process start need nothing
else) and `process-info*` is denied but for the process itself: under the profile the
engine reads no other process's arguments, environment, program path, BSD or task
information, nor the process list, and its provers (children of the same binary, sandboxed
too) read their own. Test: `sandbox_tests.rs`
`the_built_in_sandbox_hides_other_processes_and_keeps_the_processor_count` (fails before:
`KERN_PROCARGS2` of yewd answered). What stays: the `hw.` facts (model, memory size, CPU
features), which are not secrets; (d) it can tell whether a path exists (`access`
answers "not permitted" or "no such file"), never read or list it; (e) `process-fork` is
unlimited by the profile (since §5.9 M1 the run has `RLIMIT_NPROC`, the user's processes
plus 256; the rule itself stays because the engine starts its provers with `posix_spawn`,
which the profile checks as a fork: without it the provers do not start); (f) a child that makes a session of its own escapes the group kill (it stays
sandboxed and has nothing but the engine's directory; since §5.9 M1 it is killed by its
program's path after the run, and the façade no longer waits for a pipe it holds);
(g) the profile language is not a published interface: a system update can change it, and
then the tests of `facade/src/yugen/sandbox_tests.rs` fail or the engine does not start,
never the reverse silently, since everything is denied by default; (h) not run on another
macOS version than the one of the log, nor with the data directory on another volume (the
path rule is by kernel path and has no volume in it; the firmlink and symbolic-link
spellings are tested).

**2. The engine had the node's whole RPC (High with a wallet backend).** It was given the
cookie (or a copy of it). Options: (N1) keep, document: rejected; (N2) a second RPC user at
the node with a whitelist: rejected, ycashd's `rpcauth` has no per-method rules and kogany
has no users; **(N3, chosen)** the façade is the engine's node: relay op
`{"op":"node","method","params"}`, answered from the façade's own connection for nine
calls with checked parameter shapes (`node_call_allowed`), everything else refused before
the node is asked. The engine holds no credential and, under the sandbox, has no route to
the node. Trade-off: one more hop per node call (a scan reads a block per call); the
relay's line limit is 5 MiB a request and 64 MiB an answer. What stays: the two submission
calls broadcast whatever valid transaction the engine hands over (it can relay anyone's
transaction; it holds no key to make one of the wallet's). yewd warns at start when its
node has a wallet.

**3. Seed adoption and queued payments were decided by the façade's files (High where the
engine can write them).** Seed: options (A1) keep the façade's record: the finding; (A2)
the signer records at first start what adoption it expects, in its own state: rejected,
because a first-start record is trust on first use of what the façade says, and a file in
the signer's directory can be deleted by the same user to bring "first start" back, with
no counter to stop a replaced file; (A3) no automatic move at all: rejected for sealed
seeds, which need none of it; **(A4, chosen)** the seed vouches for itself or the
operator vouches for it: a **sealed** legacy seed is authenticated by its own sealing key
(`BLAKE2b-256("Ycash_YugenWrap_", the phrase's Yugen seed)`, ChaCha20-Poly1305, RFC 8439,
**Published** primitives in an earlier yewd's construction), which no engine of this
version holds, so the façade's one-time move of it stays; a **plain** seed is stored in
an encrypted wallet only with the wallet passphrase in the request
(`YugenAdopt::Plain.passphrase`, checked as an export's), which only the operator's
`yewd-signer adopt` supplies, and that command is accepted on the socket's path of a
single-user install for exactly this. **Upgrade path, precisely**: (i) sealed legacy seed:
moved automatically, as before; (ii) plain legacy seed, wallet not encrypted: moved
automatically, as before; (iii) plain legacy seed, wallet encrypted: every Yugen call
answers the `adopt` command until the operator has run it once with the passphrase (the
message also says to remove the file if no earlier yewd used this wallet); (iv)
`z_importwallet` of a dump with another account's `yugenseed=` line into an encrypted
wallet: refused with the same command; into a wallet that is not encrypted: as before.
What stays: in a wallet that is **not encrypted** a forged record is still followed;
there the forger reads the recovery phrase itself, so nothing is lost that was not
already. A sealed blob made by an engine of an **earlier** version (which held the seed,
finding A of §1) would be accepted: a compromise before this version is outside what it
can undo. The operator can be talked into running `adopt` on a planted file; the message
says when not to.

Queued payments: options (Q1) keep the façade's file: the finding (a forged entry is
signed at the next sync while unlocked); (Q2) a key in the façade's memory per run:
rejected by the reviewers, entries do not survive a restart; (Q3) the signer keeps the
intents, or authenticates them with a key of its own: considered and **not chosen**: in a
wallet that is not encrypted the same user reads the key's source, and in any wallet an
entry the engine has read can be written back after it was used (a second payment to a
genuine recipient), which no file of the same user can prevent (no counter survives a
replaced file); **(Q4, chosen)** queued payments need a confined engine: without a
sandbox or a launcher a payment that would wait for the mailbox hosts is refused with an
error that says it will not be sent, and nothing is signed from the record
(`Relay::confined`, `intents_after_run`). Cost: on Linux without `-yugenwrap`, payments to
a short address that must be resolved at the hosts do not work; a full address does.
Reverses when Linux has a built-in sandbox (§8).

**Open after this round** (each was in the README's lists as open; 4 to 6 and most of 7 are
closed in §5.8):
4. the counter stall by paid deposits with a leaked `ovk_view` (§5.3, corrected text);
5. the chain scan saves state only at the end of its range, so a catch-up longer than
   `-yugentimeout` never completes;
6. `yewd-signer unlock|encrypt` does not check whom it talks to: a same-user process that
   replaces the socket file takes the passphrase (not under the macOS sandbox, which
   allows no socket; not in the isolated install, where the directory is the signer
   user's);
7. smaller: `harden_process` is not the first thing in the signer's `main`; a signer
   request slower than 120 s loses the inherited channel for the run; `otag_report` calls are not counted per run;
   queued payments do not expire and have no façade-side listing, and one that fails to
   sign is dropped by the façade while the engine still shows it waiting; a path
   connection can `encrypt` a wallet that is not encrypted (denial; documented, not
   closed). Done from this list: the engine's environment is an allow-list, the engine
   leads its own session and group and a detached child ends with the run, the bubblewrap
   launcher binds five files of `/etc` instead of all of it and says what
   `--share-net` leaves open.

### 5.8 Third review round: the counter stall, scan checkpoints, whom the operator's tool talks to

The open items of §5.7, each with a test that fails before the change and passes after.

**1. The counter stall (§5.7 item 4, Medium).** Closed in the engine's choice of counters,
not in the signer's window: §5.3 "The counter stall, closed" has the options (a) to (d), the
one taken and why the restore property stays.

**2. Scan checkpoints (§5.7 item 5, Medium).** Options: (K1) a no-progress timeout in the
façade (the run's clock restarts at every relay call): rejected for now, a hostile engine
could then run for ever by calling the relay, and proving makes no relay calls, so the
clock would need two rules; (K2, chosen) the scan writes its state every
`SCAN_CHECKPOINT_BLOCKS` (500) blocks, atomically (`write_private`: a new file renamed over
the old, synced), and a run that is stopped or fails keeps every block up to the last
checkpoint; the next call or scheduled sync goes on from there, and the façade's timeout
error says so. A block that failed half way is never written. Cost: one state write per 500
blocks (the file holds the note tree's leaves). Test:
`yugen/wallet/tests/scan_checkpoint.rs` (checkpoint every 5 blocks, the node fails once at
block 117: the state is at 114, and the next engine on the same directory asks from 115).

**3. Whom the operator's tool talks to (§5.7 item 6, Medium).** `yewd-signer unlock |
lock | encrypt | adopt` now connect and check **before** they read a passphrase, and send it
on that one connection only (`SocketClient::connected`, never reopened): every directory
from the socket's up to `/` is the signer's user's or root's and writable by no other user
(a sticky directory above the first excepted); the socket file is a socket of that user; the
kernel's peer user of the connection is that user (`getpeereid` / `SO_PEERCRED`); and where
the system names the peer's executable (macOS `LOCAL_PEERPID` and `proc_pidpath`; **not
Linux in practice**, corrected in §5.9: the signer is not dumpable, so `/proc/<pid>/exe` is
unreadable and the check is skipped) it is the same program as the tool or a file with the
same bytes. The signer's user is `-signeruid=<uid>`, else the owner of `-datadir`, else the
tool's own user (since §5.9 M3: else the owner of a socket directory no other user writes; since §5.11, 6: `-signeruid` else the tool's own user, never a user taken from a path). The fallback socket of a signer directory whose path
is too long is no longer under the world-writable `/tmp` where the system gives the user a
private directory: macOS `DARWIN_USER_TEMP_DIR/yewd-signer`, Linux `/run/user/<uid>/
yewd-signer` (mode 0700, the user's), else `/tmp/yewd-<uid>` as before.

| | Option | Verdict |
|---|---|---|
| P1 | peer user, path ownership and modes, the peer's executable | **chosen** |
| P2 | P1 and a challenge the signer answers with an identity key whose public half the tool reads from the signer's directory | **not built**: in a single-user install the attacker is the same user and reads the private half (the key must work while the wallet is locked, so it is not sealed by the passphrase); against another user P1 already refuses (the socket's directory and its peer are the signer user's). It adds something only where a confinement lets a process bind in the socket's directory without reading the signer's files, which none of the guide's launchers does. Reverses if such a launcher is added |
| P3 | the passphrase typed into the signer's own terminal (no socket at all) | not built: the signer runs without a terminal when yewd starts it; it is the confirmation display of §3's residual (O6) |

**What it does not stop, plainly.** A process of the signer's **own user** that is not
confined can replace the socket with its own server, and the peer and path checks pass for
it except the executable check; it can pass that too by running a copy of `yewd-signer`
that it changed, or by replacing the `yewd-signer` the operator runs. So in the
single-user install without a sandbox the tool's checks stop another user and an accident,
not the same user. What closes it is the engine's **sandbox** (macOS default: the engine can
make no socket and write no file outside its directory) or the **isolated install** (the
socket's directory is the signer user's). Tests: `signer/tests/roles.rs`
`the_operators_command_sends_no_passphrase_to_a_process_that_is_not_the_signer` (a
directory others can write; a socket and peer of another user, stated with `-signeruid`
since the machine has no second user; this user's socket served by a program that is not
`yewd-signer`: each refused, and nothing reaches the listener), `proto/src/client.rs`
`the_fallback_directory_is_private_where_the_system_has_one`; every earlier operator test
now runs through the checks.

**5 (part). Ctrl-Z at the prompt.** SIGTSTP at the passphrase prompt puts the terminal's echo
back while the command is stopped and turns it off again when it is continued (a handler that
unblocks the signal and raises it with the default disposition). Test: `signer/tests/
roles.rs` `a_signal_at_the_passphrase_prompt_restores_the_echo` (the prompt in a process group
of its own on a pseudo-terminal: an orphaned group ignores SIGTSTP).

**4. The client's read timeout (§5.7 item 7, Low).** The inherited channel has **no read
timeout**: its signer is the façade's child, so a slow request is waited for (a fixed 120 s
had dropped a channel that cannot be reopened, and every wallet call then failed until a
restart), and a signer that ended ends the request at once (end of stream). A channel that
is lost is reported by `SocketClient::lost`; the façade then ends and reaps the old process
and **starts the signer again** (`SocketSigner::restart`): the request that met the loss
answers an error that says so and is not sent again (it may have been acted on), and the
new signer's wallet is locked until it is unlocked again. Connections by path (a signer
someone else runs) keep their 120 s and reopen as before. Tests: `proto/src/client.rs`
`the_inherited_channel_waits_and_reports_its_loss`, `facade/tests/isolation.rs`
`a_lost_signer_is_started_again` (the real binaries: the signer is killed, the next request
says yewd started it again, the one after is served).

**5. The smaller items (§5.7 item 7).** Done: `otag_report` calls are capped per run
(`RELAY_OTAG_REPORTS_MAX`, two per transfer and the most queued payments a sync sends:
`facade/tests/yugen_relay.rs` `otag_reports_are_capped_per_run`); queued payments carry the
tip height they were queued at and **expire** after `INTENT_EXPIRY_BLOCKS` (1,152, about a
day): the façade refuses to sign one past it (checked against its own node's tip at the
signing request) and marks it `expired`; a signature that fails marks the record `failed`
with the reason, and a payment the engine reports failed or no longer lists is marked so
(each logged), instead of being deleted while the engine may still show it waiting;
`yugen_listqueued` lists the façade's record (`facade/tests/yugen_relay.rs`
`a_queued_payment_that_fails_or_expires_is_reported_and_listed`); Ctrl-Z at the prompt (item
3 above). **Not done**: `encrypt` by a same-user path connection on a wallet that is not
encrypted (a denial: the wallet is encrypted under a passphrase the user does not know; the
plan was to accept it only from the operator's tool reading a terminal, checked by the
signer through the peer's executable, which same-user code can still drive through a pty);
a size cap on import files read from the exchange directory.

**6. Proving under the machine's memory bound.** The engine leads its own session (§5.7), so
a harness that bounds memory by process group no longer counts the engine and its provers.
On **regtest only**, `YEWD_REGTEST_ENGINE_IN_GROUP=1` in yewd's environment keeps the engine
in yewd's process group (no `setsid`); the run's end still stops every process under the
engine. On any other network the variable is ignored with a warning; the production default
is unchanged. Test: `facade/src/yugen.rs`
`the_engine_stays_in_yewds_group_on_regtest_only_and_only_when_asked` (the group the engine
runs in, both ways).

### 5.9 Fourth review round: the third round's adversarial findings

Each with a test that fails before the change and passes after (a test that does not
compile against the earlier code counts: its subject did not exist).

**M1. An engine process left after its run (Medium, demonstrated).** A sandboxed engine
could fork, `setsid()`, fork again: the grandchild was in neither the engine's tree nor its
process group, so `kill_tree`/`kill_group_of` missed it; it kept the engine's directory, its
TCP and the run's standard output, and the façade's reader waited for that pipe for ever
under the engine lock. Options: (a) a cgroup or PID namespace per run: the strongest, but
no unprivileged one exists on macOS, and on Linux only through a launcher (the bubblewrap
example has its PID namespace, which now ends such a process with the run); (b) **chosen,
on every platform**: before each run and after it yewd lists the machine's processes
(`proc_listallpids` + `proc_pidpath`, `/proc/*/exe` with " (deleted)" removed) and kills
every process of its user whose program is the engine's real path and that was orphaned
(past the engine's own processes above it, the system's first process or a reaper of
orphans, a Linux user manager; a process whose starter is alive, this yewd, another yewd, a
node that runs the same binary as its prover, a shell, is left alone), stopped first, then
killed; a run is refused while one is left; and the output readers are non-blocking and
stop at most 2 s after the run is over, whatever still holds the pipe. Plus a bound for the
run itself: `RLIMIT_NPROC` = the user's processes when the run starts + 256 (Linux: threads
+ 2,048, the limit counts threads), `RLIMIT_FSIZE` = 8 GiB; no memory limit (`RLIMIT_AS`
is not enforced on macOS and would break proving elsewhere). Code: `facade/src/yugen/
strays.rs`, `run_engine_limited`. Tests: `facade/src/yugen/sandbox_tests.rs`
`a_detached_child_of_the_engine_ends_with_the_run` (now also a double fork with `setsid`
holding standard output, at a normal end and at the time limit: the run returns at once and
the process is gone; fails before: it outlives the run), `strays.rs`
`a_stray_is_an_engine_no_yewd_owns`. **Residual**: during a run the engine can still take
those 256 process slots of its user (`RLIMIT_NPROC` is per user: machine-wide exhaustion is
bounded, not removed); a process the engine started from another program is not found by
path (the macOS profile allows no other program; on Linux the launcher's PID namespace is
what ends it); a stray whose orphan was adopted by a reaper yewd does not know (only init,
`systemd` and `launchd` are) lives until that reaper's session ends.

*Fifth review round (E, F).* The run's `RLIMIT_NPROC` and `RLIMIT_FSIZE` are set as hard
limits too (the engine could raise the soft ones back to the user's hard ones). The sweep
also runs once when yewd starts; it stops every match of a round and then kills them,
round after round until two listings in a row find none (the earlier sweep returned at the
first empty listing), lists the user's processes only, and checks each process's start
time before a signal (Linux: through a pidfd), so a recycled number is never signalled. On
Linux the yewd program makes itself a child subreaper (`PR_SET_CHILD_SUBREAPER`; the
program, not the library, so an embedding program's own children are never taken for
strays): an orphan of the engine is adopted by yewd, and a stray is every descendant of
yewd outside the trees of the processes yewd started through `spawn_guarded` (the signer,
a live run; recorded by number and start time), whatever its program and whether
`/proc/<pid>/exe` is readable; the path rule stays beside it for what an earlier yewd left.
A process left after a run no longer turns the run into an error (its answer, a payment's
among them, was lost and a retry paid again): a warning, and the next run is refused.
Tests: `strays.rs` `a_stray_is_any_descendant_of_yewd_outside_the_trees_it_started`
(synthetic lists, yewd as the first process included),
`a_sweep_ends_after_two_empty_listings_in_a_row`, `orphaned_processes_of_the_engine_are_swept`;
`yugen.rs` `the_engine_cannot_raise_its_process_or_file_size_limit`,
`a_stray_left_after_a_run_does_not_discard_its_output`. Not run: the Linux code (compiled
and lint-checked for `x86_64-unknown-linux-gnu` only). Residual: a process that forks
without pause can slip between a listing and its signals for as long as it keeps that up
(bounded by the run's process limit, and the next sweep goes on).

**M2. RPC passwords in yewd's arguments (Medium, demonstrated).** Under the profile
`KERN_PROCARGS2` (allowed by §5.7 (c), `sysctl-read`) returns the arguments and the
environment of every process of the user, so `-rpcpassword=` / `-backendrpcpassword=` on
yewd's command line reached the engine, which could send them out through a mailbox port.
Options: (a) refuse them on the command line: breaks every harness that starts yewd so (the
developers' devnet does), for a hole (b) closes; (b) **chosen**: yewd overwrites the value
in its own argument area as soon as it has parsed it (macOS `_NSGetArgv`, glibc Linux the
`argv` that `.init_array` receives, which `/proc/<pid>/cmdline` reads; musl passes those
functions nothing, so there yewd cannot erase and says so) and warns loudly
that the password was exposed until then and belongs in `yewd.conf` (0600) or a cookie;
(c) re-exec with the secret on a descriptor: same effect as (b) with a second process start,
not needed. Since the fifth round the erasure covers every form yewd's parser accepts
(white space around the name, `-rpcpassword =x`; a value left to the next word, whose word
is erased whole), lives in `yewd-proto` (`proto/src/argv.rs`) and is used by `yewd-signer`
too for `-mnemonic=<words>` (erased, with a warning; `-mnemonic=-` reads the phrase from
standard input, `-mnemonicfile=` from a file). Code: `proto/src/argv.rs`,
`facade/src/argv.rs`, `main.rs`, `signer/src/main.rs`. Tests: `argv.rs`
`a_password_on_the_command_line_is_erased_from_what_other_processes_read` (a child with the
options after `--`, in four forms, erases them; `KERN_PROCARGS2` / `/proc/<pid>/cmdline`
then show the option names and not the value; fails before: the value is there), the form
tests of `proto/src/argv.rs`, `signer/tests/mnemonic_argv.rs`. **Residual** (§5.7 (c),
corrected in the fifth round): under the macOS profile the engine reads no other process's
arguments or environment at all any more (`process-info*` of itself only, `sysctl-read`
of `hw.` only), and under the bubblewrap launcher it has a PID namespace and a `/proc` of
its own; an engine run **without** a sandbox (`-yugensandbox=0`, or Linux without a
launcher) still reads them, so a node started with `-rpcpassword=` exposes it there (give
it in the node's configuration file, or use the cookie); the window between yewd's start
and the erasure is open to the user's other processes (the engine does not run yet).

**M3. The operator's commands in the isolated guide (Medium).** `yewd-signer
-socket=/run/yewd-signer/signer.sock unlock` (no `-signeruid`, no `-datadir`) expected the
tool's own user and `check_dirs` refused the signer user's directory. Fixed in the tool, not
only in the guide: with `-socket` alone the expected user is the owner of the socket's
directory when that is a directory no other user can write (the isolated install's
`/run/yewd-signer`, mode 0750), said on standard error; `-signeruid` stays the explicit form,
and the guide says both. Test: `signer/src/operator.rs`
`the_signers_user_is_the_owner_of_a_closed_socket_directory` (a root-owned 0755 directory
names root; a sticky world-writable `/tmp` and this user's own directory name this user;
`-signeruid` and `-datadir` come first). **Superseded by §5.11, 6**: no user is taken from a
path any more; the guide's commands carry `-signeruid`.

**M4. Spends of a transfer that is never mined (Medium).** `pending` notes were never
released, a queued payment was `sent` once `submittransfer` accepted it, a transient signer
refusal marked it `failed` for good, and a record left in `signing` by a crash stayed for
ever. Now: the engine keeps each submitted transfer (`wallet.json` `submitted`: txid, both
nullifiers, expiry, queued id; its bytes in `pending-tx/<txid>.hex` until it is over) and
after every scan marks it `mined` when a scanned block spends one of its notes, `unmined`
once its expiry height is scanned without that (its notes' `pending` cleared), and while it
is open asks the node `gettransferstatus` and submits the same bytes again when the node no
longer knows it and it can still be mined (expiry more than 3 blocks away). A spend of an
earlier engine's file (no expiry kept) is released once the node no longer knows its
nullifier. A queued payment is `submitted`, then `mined` or `unmined` (with the reason),
mirrored in the façade's record with its txid; a signer refusal that can pass (the signer
out of reach, the wallet locked) puts the façade's record back to `waiting`, three times at
most, and the engine tries again at the next session (three times at most, at once failed
when yewd has no record to sign from); a record still `signing` after a run is
`interrupted`: whether the signature was given is unknown, so it is never signed again (an
automatic retry could pay twice: the first transfer may be mined). The scheduler's queued
message names the overdue boundary when one is due. Options for the unmined payment
itself: (i) re-queue it automatically after `unmined`: rejected for now, a second signature
of the same intent, and with the cause below it would have paid twice where the first was
only late; (ii) **chosen**: report it, the user sends again. Tests: engine
`tests/submitted.rs` `a_transfer_never_mined_releases_its_notes_at_expiry_and_its_payment_says_so`;
façade `yugen.rs` `a_queued_payment_follows_its_transfer_and_a_passing_refusal_is_tried_again`.
Not covered by a test of its own: the engine's three tries of a queued payment (the sync
path needs mailbox hosts; the façade side, which decides whether a signature is asked
again, is tested).

**The payment reported sent and never mined (open bug of §10).** Read from the two failing
reruns' node logs (no new run was needed): the transfer **was** accepted into node A's
mempool and **was** in the template of the next block; the walk mined one block (161) from
a mining job built before the transfer arrived, then stopped and shut the nodes down.
Causes, all outside yewd and the node's validity rules: ycash6 `getblocktemplate` reuses
its cached template until the tip changes or the mempool changed **and** more than 5 s have
passed (`src/rpc/mining.cpp:697`; block 161 came 4.8 s and 5.7 s after the template of
160); the pool hands out new work only when its change key (height, target, root, flags)
moves, which a new transaction does not; and the scheduler had fired the overdue boundary
144's session at tip 150 (`schedule::due(128, 150) = 144`), so proving overlapped the
walk's mining of 150 to 160 and the submission landed just after 160, where the walk no
longer waited for it. In the passing run the transfer reached the mempool inside the walk's
wait. Nothing in yewd was wrong; M4 makes it robust anyway (submitted until mined, a lost
transfer submitted again, unmined reported after expiry). What the walk needs: wait for
the transfer in node A's mempool and then mine until `gettransferstatus` says `mined`
(three blocks or so), never move on after one block.

**Reorganisations (Medium, pre-existing, the other reviewer).** The scan compared only
`tree_size_before`, so a reorganisation of the same tree size was never seen, and one that
changed it stopped every scan with an error that only deleting files cured. Now
`wallet.json` keeps the hashes of the last 100 scanned blocks (`REORG_WINDOW`, above
ycash6's `MAX_REORG_LENGTH` of 99; the node's `hash` of `yugen_getblockdata`, else
`getblockhash`); each scan checks the last one, and on a mismatch walks down the window to
the highest block whose hash still matches and rewinds to it: the note tree to that
block's size, the notes found above it removed, notes spent above it unspent (each spend
now records its height; a spend of an earlier file without one is kept), the tag hits above
it, mined transfers above it back to `submitted`, a host session past it moved back to the
boundary at or below it. No match in the window: the scan starts again from activation.
`yugen_rescan` and yewd's `-rescan` (passed to the engine at the first Yugen call) do that
on request. Options: per-block undo records (rejected: the tree's sizes per block and the
notes' heights already are the undo); rescan from a checkpoint below the window (rejected:
the state keeps no checkpoint copy, and a rescan from activation is the same code path).
Tests: engine `tests/reorg.rs` `a_reorg_of_the_same_tree_size_is_found_by_hash_and_rewound`
(and one deeper than the window: from activation),
`a_reorg_that_changes_the_tree_size_is_rewound_and_rescan_starts_again`.

**Low items.** (1) The façade reads every file the engine can write with `O_NOFOLLOW |
O_NONBLOCK`, a regular file only, at most a bound (`read_regular`; 256 MiB for the state
file, 16 MiB for the address list), and appends to the address list the same way: a planted
link to `/dev/zero`, to another file, or a FIFO is an error at once (`yugen.rs`
`the_facade_reads_no_link_fifo_or_endless_file_the_engine_plants`; before, a FIFO hung the
façade); `open_to_scrub` also opens without waiting. Residual: the content is still the
engine's (parsed as JSON, bounded). (2) `RLIMIT_NPROC` and `RLIMIT_FSIZE`: M1. (3) The
operator tool's executable check: Linux skips it (corrected above in §5.8, README and the
guide say macOS only), and a program file that is gone since the signer started (" (deleted)"
removed, the path no longer there: an upgrade) is not compared instead of refused
(`operator.rs` `a_replaced_program_still_names_its_path`). (4) `restart` of the signer
starts a new one only when the client that failed is still the current one: two callers
that met the same loss no longer end the signer the first one started
(`facade/tests/isolation.rs` `a_lost_signer_is_started_again`, extended). (5) The
`Withdraw` branch of `intents_list` is gone: only a payment to a short address is queued.

**Item 5 of the README's residuals, and a tighter counter rule.** The README said a spec
gap-20 restore finds every signed counter "as long as fewer than 20 consecutive signed
counters went unmined"; that was wrong under the old `admit` (`c < top + 20`): one unmined
transfer signed at `top + 18, top + 19` and a retry at `top + 38, top + 39` leave a step of
39 on chain. Options: (a) correct the wording only; (b) **chosen**: the signer skips no
counter (`admit`: each counter at most the top, the top moved past the first), and the
engine takes its pair at the signer's top (`otag_choice`; below it only near the ceiling,
as before). Sound because an honest engine never needs a skip: it asks the signer's top
before each transfer, a build that failed before its signature used no counter the signer
counted, and the chain's own tags still move the top by the gap (`extend`, the restore
report). With it a spec restore misses a signed counter only after 20 consecutive signed
counters (ten transfers in a row) went unmined. Cost: none for an honest engine; a retry
after an unmined transfer reuses a counter below the top only near the ceiling. Tests:
`signer/src/yugenotag.rs` `a_counter_is_admitted_at_the_top_or_below_only`,
`signer/tests/yugen_transfer.rs` `counters_follow_the_spec_gap_and_the_record_is_rebuilt_from_the_chain`
(the edge-and-retry pairs refused), engine `tests/otag_counters.rs`. Not changed: a
deposit's change counter is checked against the ceiling only (4,096), not the record
(README item 12).

**Documents.** README, this record and `docs/isolation/README.md` carry the residuals as
they stand after these changes (M1, M2, the file reads, fork exhaustion by the per-user
limit, item 5); the bubblewrap example's `--share-net` consequence (abstract sockets: an X
server's synthetic input, a session D-Bus to `systemd-run --user`) and the hardening that
is possible (run the engine headless under the service user; a network namespace with a
route to the hosts only is the operator's to build); the two stale "open" items of the
guide (the counter stall, the catch-up) removed.

### 5.10 Fifth review round: two independent reviews of the fourth round

Both reviews of `60f63ed..bfddb56` asked for fixes before a cut. Each fix is a commit of its
own with a test that fails before it where one could be written (said otherwise below).

**A. Whom the operator's tool takes to be the signer's user** (superseded by §5.11, 6). With `-socket` alone the tool
took the owner of a socket directory closed to other users. Another local user could make
`/tmp/yewd-<uid>/` (the documented fallback) first and receive the passphrase. Now the owner
is taken only for an absolute path whose every ancestor, real paths followed, is root's and
writable by nobody else (no sticky exception); this user's own directory is this user;
anything else is refused until `-signeruid` names the user. `signer/src/operator.rs`
`expected_uid`; tests `a_sticky_or_open_ancestor_names_nobody`,
`the_signers_user_is_the_owner_of_a_closed_socket_directory` (safe as root).

**B. The counter record could be emptied.** `OtagBook::set` inserted a zero entry before its
no-op return, so empty reports for epochs far ahead pushed the real epochs out of the eight
kept; the top fell to 0 and a counter could be signed twice (tag reuse, linkability). Now a
no-op inserts nothing; past the bound the epoch being set is never dropped, a zero-top epoch
goes first, then the lowest. The epochs a caller can name are bounded too: the relay signs
only an anchor at or below its own node's tip and still minable there
(`yewd_proto::yugen_anchor_current`), refuses an `otag_report` for an epoch past the tip's,
and the wallet refuses a deposit whose expiry names such an anchor. Options weighed: a bound
by the highest recorded epoch + 1 in the signer (refuses a legitimate signature after a wallet
was idle for more than an epoch) against the façade's node tip (chosen: the façade is the
party that reads the chain). Tests: `yugenotag` `the_record_is_per_account_never_lowered_and_written`,
façade `the_anchor_and_the_reported_epoch_are_bounded_by_the_nodes_tip`, `yewd-proto`
`an_anchor_is_current_at_or_below_the_tip_within_the_window`.

**C. Double payment around expiry and reorganisation, lost submissions.** (1) The engine
declared a transfer unmined at its expiry height, where a one-block reorganisation can still
mine it after its notes were spent again; now only at expiry + `REORG_WINDOW` (100), and a
rewind reopens transfers decided above the fork (`Submitted.decided`). (2) The engine recorded
a transfer only after the node acknowledged it; now before (`submit_tracked`): an accepted
submission whose answer was lost is followed, resubmitted, expired; a refusal the node states
releases it. (3) The façade took `unmined`/`failed` on the engine's word. Now the signer
answers the transfer's nullifiers (`YugenTransferSigned.nullifiers`, additive), the queued
payment's record keeps them and the anchor, and the façade decides from its own node
(`node_decides`: mempool, mined at the node's height with the txid from its block, unmined only
past anchor + 96 + 100; a mined record followed for 100 blocks more). The engine's
`sent`/`submitted`/`mined` for a record never signed is ignored; its `failed` decides only for
a record without nullifiers. Followed records are never pruned. The `z_sendmany` operation
of a queued payment reads the façade's record. (4) Every signature goes to a log beside the
record (`yugen-intents.signed.json`); a payment identical to one whose transfer can still be
mined is refused before the engine runs, one found mined passes with a warning (refuse
rather than warn while undecided: the user can wait the window out, a double payment cannot
be undone). (5) A stray left after a run no longer discards the run's output (F3 below). Not
unit-tested: the record-before-submit order, which needs a proved transfer (the end-to-end
run covers the path). Tests: engine `tests/submitted.rs` (three), façade
`a_signed_payment_is_decided_by_the_facades_node_not_the_engine`.

**D. The sandbox showed other processes.** Under the profile `KERN_PROCARGS2` of other
processes was readable (a mnemonic on a command line). The profile denies `process-info*`
but for the engine itself and allows `sysctl-read` of `hw.` names only; `process-fork` stays
(the provers are started with `posix_spawn`, which the sandbox checks as a fork); the
signer's `-mnemonic=` is erased from its arguments with a warning, and `-mnemonic=-` reads
it from standard input. §5.7(c) and §5.9 M2 are corrected. Test:
`the_built_in_sandbox_hides_other_processes_and_keeps_the_processor_count`.

**E. Process limits.** `RLIMIT_NPROC` and `RLIMIT_FSIZE` are set as hard limits too; test
`the_engine_cannot_raise_its_process_or_file_size_limit`.

**F. Strays.** (1) A sweep at yewd's start, then stop-all, kill-all, until two listings in a
row are empty (at most 100 rounds), each signal after a start-time check. (2) Linux: yewd is
a child subreaper, a stray is any descendant outside the trees of the processes it started
(whatever its program or dumpability), signalled through a pidfd; the path rule stays on
macOS and for an earlier yewd's leftovers. (3) A stray left after a run gives the output and
a warning; the next run is refused. **Not closed**: a process that forks without pause can
slip between a listing and its signals while it keeps that up, bounded by the run's process
limit; Linux code compiles and is lint-clean but was not run on Linux.

**G. Scan robustness.** A node whose tip is below the last scanned block answers "node
behind" and nothing changes; the reorganisation check uses the highest kept hash at or below
the last scanned block, so a missing hash no longer rewinds one block per scan; `-rescan` is
asked for again only when the run failed before the engine started; rescan and rewind keep
pending spends until their notes are found again (`held_pending`; L8); a transfer's mined
height is its spending block's. Tests: `tests/reorg.rs`
`a_node_behind_the_wallet_changes_nothing_and_a_missing_last_hash_rewinds_nothing`,
`tests/submitted.rs` `a_rescan_keeps_pending_spends_until_their_notes_are_found_again`,
façade `a_rescan_is_asked_again_only_when_the_engine_never_started`.

**H. The façade's read limit.** At about 2.6 million leaves the state file passes 256 MiB and
the façade's whole-file read failed. The engine writes `summary.json` (no note tree) at every
save, which the account's rows come from; the seed fields are read by a streaming parse
(`wallet_head`). Test: `a_state_file_past_the_read_cap_is_still_read_for_its_seed_fields`.

**I. Own addresses.** A new signer request, `YugenOwnAddress`, says from the signer's keys
whether an address is static address 0 (the whole full address recomputed: encapsulation
key, hosts) with an optional payment request of the account's. The façade asks before it
hands an engine's address to the user or records it, and before `is_own` trusts the
engine-writable list for a send (a read while locked takes the list's word: it only decides
which address the account's own balance is shown for). Test:
`the_signer_confirms_the_accounts_own_addresses_only`.

**J. Smaller items.** The argv scrub's `.init_array` capture on glibc only, every form of the
password option erased; a mailbox host on yewd's or the node's RPC port refused
(`mailbox_port_clash`); the address text checked before it is written; a deposit's counters
skip none (as a transfer's); tests for a reorganisation with spent notes and for a node tip
below the window (G). **Left documented**: a deposit's own change at an internal address
index the signer does not track (it checks a fixed bound; tracking the index would be a
second record).

### 5.11 Sixth review round: two independent reviews of the fifth round

Both reviews of `bfddb56..4a5ea61` asked for fixes first. This round takes the simplest
design that fails closed for each item, so the next review has less to read. Each group is
a commit of its own with a test that fails before it where one could be written.

**1. The signature log failed open.** An engine that filled the disk got its signature, the
log write failed (silently), and the user's retry was a second payment. Now the log
(`<netdir>/yugen-intents.signed.json`) is written ahead: the request (intent, anchor, the
façade's tip) is written and fsynced, with its directory, before the signer is asked;
nothing is asked if it cannot be. The signer's answer reaches the engine only after the
entry says `signed` (nullifiers, SHA-256 of the transfer's bytes) and, for a queued
payment, its record says `signed`; a failed write withholds the signature. A refusal of
the signer, or an answer that never came, marks the entry `refused` (no signature exists
outside the signer then). A log that cannot be read, is not a regular file, is over 4 MiB
or does not parse refuses every signature and every payment and is never overwritten.
Entries are dropped only when their window (anchor + 96 + 100) has ended or the signer
refused them; with 256 entries inside their window nothing more is signed (none is dropped
to make room). Since a signature leaves the façade only after its record says so, a queued
payment's record left `signing` after a run was never handed out: it becomes
`interrupted`, "not paid", and no report of the engine changes it. **Residual**: the log is
on the volume the engine writes to; an engine that fills that volume stops every Yugen
payment (denial, never a double payment). Keeping the log on another volume needs an
operator path option; not added. `facade/src/yugen.rs` `signed_log_begin`,
`signed_log_finish`, `signed_log_load`; test `the_signature_log_is_written_ahead_and_fails_closed`.

**2. A lost answer was taken as a refusal.** The engine released a submitted transfer's
notes and marked it failed on any error code but -1, so the façade's own transport failure
(-28 "backend not answering") freed notes of a transfer that may sit in the mempool. Now
only the node's `RPC_VERIFY_ERROR` (-25), `RPC_VERIFY_REJECTED` (-26) and
`RPC_DESERIALIZATION_ERROR` (-22) release (`NODE_NOT_TAKEN`); everything else is followed
until mined or expired. The relay answers a failure that is not the node's own answer with
`NODE_LOST` (-32098), a code the node does not use (`yugen_account::node_relayed`). Test:
engine `submitted.rs` `only_the_nodes_refusal_codes_release_a_submission`.

**3. "Mined" must be the signed transfer.** A queued payment's record keeps the digest of
the signed bytes; `node_decides` takes `mined` only when the transfer the node mined at the
nullifier has those bytes. Another transfer spending the note means this one was not paid:
`conflicted`, followed through the reorganisation margin as `mined` is (a reorganisation
that takes the other one out puts the record back to `signed`). A block that cannot be read
changes nothing. The engine's report no longer moves any signed record. The queued
`z_sendmany` operation ends at `submitted` or `mined` with or without a txid, and after at
most 48,000 reads of the record (about 26 hours). Tests:
`a_signed_payment_is_decided_by_the_facades_node_not_the_engine` (conflicted, then mined),
`a_queued_payment_follows_its_transfer_and_a_passing_refusal_is_tried_again`.

**4. Double payment after a reported failure.** (a) Once a call's signature was handed to
the engine, a failure the engine then reports is answered with the façade's own text, never
the engine's string (logged only): "Yugen: this payment was SIGNED (anchor A) and the engine
then reported a failure. It may still be mined until block A+96: do NOT pay it again. yewd
refuses further Yugen payments until then, or until its node shows the payment's note spent
(yugen_listsubmitted, the node's mempool); if you are sure it was not paid, repeat with the
option pay_while_undecided=true" (`signed_but_failed`, code -4). (b) The fifth round's
check for an identical payment (bypassed by one zatoshi more) is replaced by
`undecided_check`: **no Yugen payment** (`yugen_send`, `yugen_withdraw`, the Yugen account's
`z_sendmany`, Yugen -> Sapling) while a transfer this wallet signed for a call that did not
answer the user with its txid (the engine reported a failure, gave no txid, or the run broke
off) can still be mined and the façade's node does not show its note spent, nor while a
queued payment to the same recipient waits. A call answered with the transfer's txid marks
its entry `answered` (the user knows it went: back-to-back payments are not held back, which
the walks' four sends in a row need), and a queued payment's signature is followed by the
façade's own record, which the engine cannot hide; neither holds the next payment back. A
signed call whose answer has no 64-hex txid is answered with the façade's text of (a); refused with -4 "not sent: a payment of this wallet
(X to Y) was signed at anchor A and can still be mined until block A+96 (tip T); another
payment now could pay twice. Wait until then and check the payment (yugen_listsubmitted,
yugen_listqueued, the node's mempool), or, if you are sure it was not paid, repeat the call
with the option pay_while_undecided=true". The option: `{"pay_while_undecided": true}` in
`yugen_send`'s options object, `yugen_withdraw`'s third or fourth parameter, or the
recipient object of `z_sendmany` from the Yugen account; the answer then carries a
`warning` naming the earlier payment, and yewd logs it. A log that cannot be read refuses
whatever the option says. The scheduled sync's queued payments are not held back (the user
asked for them earlier). (c) The refusal ends at the transfer's expiry height: undecided
while `anchor + 96 > tip`; `yugen_anchor_current` is strict the same way, so a transfer that
could not enter the next block is never signed (and never holds the wallet back). **Not
done as asked**: ending the refusal when the façade's node refuses the submitted bytes. The
relay sees `submittransfer` and the node's answer, but the transaction it carries holds the
engine's proofs: a hostile engine submits the signed transfer with a broken proof, the node
refuses it (-26), the refusal ends, the user pays again, and the engine then submits the
first with its real proof; both are mined. The refusal therefore lasts at most 96 blocks
(about two hours at 75 s) after the anchor, and the user who knows better has the option.
**Residual**: a reorganisation that takes the chain back below the expiry height after the
user paid again lets the first transfer be mined too (it needs blocks mined with it in
them); the queued payments' record keeps the deeper margin (100 blocks) for its decisions.
Tests: `a_signed_payment_is_decided_by_the_facades_node_not_the_engine` (any amount refused,
strict end), `a_waiting_queued_payment_holds_back_a_payment_to_its_recipient`,
`a_signed_payment_reported_failed_is_answered_with_the_facades_text`, `yewd-proto`
`an_anchor_is_current_at_or_below_the_tip_within_the_window`.

**5. Own addresses.** The engine-writable `yewd-addresses.txt` fed `z_listaddresses`, the
rows' address and `is_own` while locked. Now `<netdir>/yugen-addresses.json` (beside the
queued payments' record, outside the engine's directory) is written only by `confirm_own`,
after the signer confirmed the address, with the account's seed fingerprint; listings, rows,
balance lookups and sends use it alone, locked or unlocked; nothing the engine writes is
shown or trusted. When the account's seed changes the list is emptied and the confirmed
cache cleared. An earlier yewd's list is migrated once, at the first call while unlocked,
each entry confirmed (one the signer refuses is dropped and logged), then never read again.
`yugen_debug_getstaticaddress` and `yugen_debug_getpaymentrequest` are removed (nothing
uses them). `YugenOwnAddress` carries the façade's `-yugenhosts` (an additive field): the
signer recomputes static address 0 with those hosts, not with the candidate's, so an
address that names other mailbox hosts (where its payers' requests would go) is not the
account's. Tests: `the_accounts_addresses_are_the_facades_confirmed_list_only`, signer
`the_signer_confirms_the_accounts_own_addresses_only` (an address with other hosts).

**6. Whom the operator's tool takes to be the signer's user.** A symbolic link
(`/tmp/yewd-<uid>` to another user's directory) still named a foreign user. Now the tool
never takes a user from a path, neither `-socket`'s directory nor `-datadir`'s owner: the
signer's user is the tool's own unless `-signeruid` names it. With `-signeruid` the typed
socket path is walked component by component (`lstat`), and a symbolic link is refused
unless the directory holding it is root's and writable by nobody else (`/var`, `/tmp` in
`/` on macOS pass); the later checks (the directories, the socket's owner, the peer's uid)
are unchanged. The isolated install's commands now carry `-signeruid=$(id -u
yewd-signer)` (the guide). `signer/src/operator.rs` `expected_uid`, `no_foreign_link`;
tests `the_signers_user_is_this_user_unless_signeruid_names_it`,
`a_symlink_on_the_socket_path_names_nobody_and_is_refused_unless_in_roots_closed_dir`. This
replaces §5.10 A.

**7. Outgoing-tag counters could repeat.** `admit` took any counter at or below the top, so
an engine could sign counter 0 for every output: identical tags on chain, linkable. Now the
signer signs each output's counter only when it is exactly the epoch's next (the first at
the top, the second one above), for a transfer and a deposit; the record is the top, as
before, since under this rule the counters signed are always exactly those below it (a
bitmap, as suggested, would always be full below the top; the file format is unchanged, and
an earlier record means every counter below its top is used). A counter accepted from the
chain by a report moves the top as before; everything below the new top counts as used.
**Rule for a retry after a failed submission**: a counter once signed is never signed
again; the retry takes the next ones. The engine's `otag_choice` is now the signer's top and
the one after; `otag_pair` refuses a pair past the ceiling or one the chain already holds (a
report the signer did not accept) instead of reusing a counter. **Consequence**: the second
round's counter stall comes back as a refusal: whoever holds `ovk_view` can pay for about
215 deposits at the account's tags (18, 37, … up to 4,095) and use the epoch up; the wallet
then cannot send until the next epoch (8,064 blocks, about a week). Denial, never a link.
**Residual**: after the signer's record is lost, counters signed before the loss whose tags
the engine leaves out of its report can be signed again (the record is the only memory; it
is in the signer's directory). Tests: signer `a_counter_is_admitted_at_the_top_or_below_only`,
`the_record_is_per_account_never_lowered_and_written`, `tests/yugen_transfer.rs`,
`tests/yugen_deposit.rs` `own_change_is_recoverable_from_the_seed`; engine
`a_chain_of_paid_deposits_at_the_accounts_tags_is_refused_not_linked`,
`the_pair_is_the_signers_next_two_or_none`.

**8. Linux strays.** The owner of `/proc/<pid>` is root for a process that is not dumpable,
so such an engine process was neither listed nor counted; the uid is now the real uid of
`/proc/<pid>/status`. `sweep_rounds` answered a stale pick when its bound ended on an empty
listing. Tests `the_uid_is_the_status_lines_real_uid`, `a_sweep_ends_after_two_empty_listings_in_a_row`.
Linux code is lint-clean for x86_64-unknown-linux-gnu and **was never run on Linux**.

**9. System V IPC.** The profile denies `ipc-sysv*` and `ipc-posix*` by name. The test
shows what that buys on macOS: attaching a shared memory segment was already refused
(`deny default`); **creating a segment and System V semaphores are not mediated by macOS's
sandbox at all**: no rule, explicit or per operation, refuses them. They remain a narrow
channel between the engine and another process of the same user, beside the **existence
oracle** (a denied call's error says whether a path outside the rules exists). Test
`the_built_in_sandbox_refuses_system_v_shared_memory_and_states_what_it_cannot_refuse` (it
asserts that `semget` still answers, so a change of macOS shows).

**10. Smaller items.** The rescan re-arm flag is set by the engine's spawn itself, not
before it (`ENGINE_STARTED`; test `a_rescan_is_asked_again_only_when_the_engine_never_started`).
The state file's two fields are read from its first MiB only (`wallet_head`: a visitor stops
at the note tree; a string longer than that is refused, never allocated); the plain-seed
rewrite reads at most the façade's 256 MiB cap, a sealed seed at most 64 KiB. The account's
rows come from `summary.json` only when it is not older than `wallet.json` (chosen before
the read). A node whose tip is below the last scanned block is "behind" only when its chain
matches the kept hash at the highest kept height at or below its tip; a mismatch there is a
reorganisation to a shorter, heavier chain and is rewound (test
`a_reorg_to_a_shorter_chain_is_rewound_not_taken_for_a_node_behind`, which also walks the
fork search down the kept hashes deterministically). A held pending spend always has an
expiry (an earlier engine's: the last scanned block + 96; test
`a_held_pending_spend_always_expires`). The two broken string continuations are gone (the
identical-payment message with its check; the operator's `refuse` with item 6), and three
test descriptions are back on their tests (the relay's intent, the TCP rules, the import's
`yugenseed=` line), `init`'s on `init`.

### 5.12 Seventh review round: the guarantee against a double payment made structural

Two independent reviews of `4a5ea61..72a3bff` asked for fixes first. Six rounds of timed
holds kept leaking, so this round changes the design in two places (A, B) and fixes the
rest (C, D). Each group is a commit; tests fail before the change where one could be
written.

**Decision A. No payment twice, by consensus instead of by waiting.**

*Options considered.* (1) Keep the hold (no payment until `anchor + 96`) and close its
leaks one by one: every leak so far was a way to end the hold early on somebody's word
(the engine's txid, a refused submission, a byte match in a block), and an honest user is
locked out for up to two hours. (2) Let the user override freely: a hostile engine that
withholds the first transfer gets both mined. (3) **Chosen**: a payment made while an
earlier one is undecided must *conflict* with it: it spends one of its notes, which the
signer enforces on the transfer it rebuilds; consensus then admits at most one. No
window, and nothing rests on the engine's word.

*What is undecided.* The façade's signature log (`<netdir>/yugen-intents.signed.json`)
holds every signature handed out, with the transfer's two nullifiers, those of them that
are notes' (`note_nfs`: the request's note spends), and the SHA-256 of the signed bytes.
A1: an entry is **sent** only when the façade's own node took a `submittransfer` (or
`sendrawtransaction`) through the relay whose transaction carries exactly the signed bytes
*as its transfer* (`tx_parts` reads the transaction by its structure; the bytes inside a
script or a proof do not count), or shows such a transaction in its mempool
(`gettransferstatus` then `getrawtransaction`); the txid is the node's. **Mined**: a
block of the node holds a transfer with the digest, whichever nullifier led there.
**Conflicted** (A5): a transfer of that block carries one of the entry's nullifiers in a
nullifier **field** (bytes 4..36 and 36..68 of the transfer, spec §7.1, yugen-ref
`Transfer::encode`; the signer's own answer is compared with that layout at every
signature and withheld if it differs) and none there has the digest. A nullifier in a
transfer's free bytes decides nothing. Otherwise, while `anchor + 96 > tip`:
**undecided**. A call whose signature was handed out is answered from this entry alone
(`signed_answer`): the success with the node's txid, or -4 `signed_undecided` ("this
payment was SIGNED (anchor A) and yewd's node does not show it … UNDECIDED … until block
A+96 … repeat the call with the option pay_while_undecided=true: the new payment then
replaces this one"), whatever the engine reported or however the run ended. The sixth
round's `answered` flag is gone (an earlier entry that has it reads as sent).

*The rule* (`pay_check`, inside the engine lock, after the log was read against the node):

1. a log or queued-payment record that cannot be read refuses every payment, whatever the
   options (A4);
2. **A3**, the same payment again (`payment_key`: kind, canonical recipient, amount, memo;
   a Yugen -> Sapling payment by its Sapling address, amount and memo, since its withdrawal
   goes to a fresh address each time) while an entry with that key is sent or mined: -4
   "not sent: this payment (X to Y) was already sent, txid T, mined in block H \| (taken by
   yewd's node, not mined yet). If a second payment is meant, repeat the call with the
   option pay_again=true; to replace the first …, with pay_while_undecided=true".
   `pay_again: true` pays a second time; `pay_while_undecided: true` replaces a first copy
   that is not mined. It holds while the entry is on the log (dropped 100 blocks after it
   was mined, else at `anchor + 196`);
3. **A2**, any undecided entry: -4 "not sent: a payment of this wallet (X to Y) was signed
   at anchor A and yewd's node does not show it …; it can still be mined until block A+96
   (tip T) … To pay now, repeat the call with the option pay_while_undecided=true: the new
   payment then REPLACES it (it spends the same note, so at most one of the two can be
   mined)". With the option the plan names, for every undecided entry (and every unmined
   identical one of rule 2), one of its note nullifiers: **at most two nullifiers that
   together hit every such transfer** (`hitting_pair`: one common to all if there is one,
   which is the case for a chain of replacements; else a pair). The relay puts them into
   the signing request as `must_spend_nfs` (overwriting whatever the engine wrote), the
   engine is started with `-mustspend=<nf>[,<nf>]` and picks those notes first, pending or
   not (`Engine::select`), and the signer signs only if each named nullifier is the one it
   computes itself for a note spend of the request (`sign_yugen_transfer`; a dummy spend's
   nullifier or stated bytes do not pass). The façade checks the answer again (a signer
   that did not know the field would have ignored it) and withholds a signature whose
   transfer does not spend them. The answer carries `warning` ("this payment replaces N
   earlier payment(s) …: at most one of them and this one can be mined; which one is the
   miners' choice"), in `yugen_send` and `yugen_withdraw` too (A6: they answer the object
   then). If two nullifiers cannot hit them all, or an entry of an earlier yewd names no
   note nullifier, the payment is refused until the latest expiry height;
4. a queued payment still `waiting` for the same **canonical recipient** (the signer's
   `yugen_recipient_key`: the short hash of the static address, whether typed in full, in
   short form, with a payment request, in capitals or as hex): refused whatever the
   options, with `yugen_cancelqueued <id>` named. Cancelling marks the record `cancelled`
   inside the engine lock; only a `waiting` record is ever signed.

Once the node has shown a replacement (sent or mined), the transfers it replaced hold
nothing back any more (`superseded`; `yugen_listsigned` says `replaced`): at most one of
them and the replacement is mined, and the replacement is on its way, so the next
payment needs no option. Without this the wallet would wait for the replacement's block.

Queued payments: a signed one is on the same log and undecided like a direct one until
the node shows it; the scheduled sync signs no queued payment while any entry is
undecided (the record stays `waiting`, no try is counted, in the façade or the engine), so
undecided transfers over different notes do not pile up beyond what one replacement can
cover.

*A4, the log.* Every read-modify-write is `signed_log_update` under one mutex (the relay's
inside the engine lock, a call's outcome and the listing outside it); an entry left
`requested` was never handed out, so it holds nothing back, and it counts toward the
limit; the limit of 256 counts entries that are undecided or `requested`; a log that would
pass 4 MiB is not written; the stored recipient text is bounded (`short_text`) and the
memo is not stored; the queued payments' record is fsynced with its directory
(`write_synced`); both files refuse when damaged, with either option.

*A6, the engine's texts.* An error of a call that signed nothing, a queued record's
failure and a pending answer's message are prefixed "engine output (not verified by
yewd):"; `yugen_listsubmitted` rows carry `source`; `yugen_listsigned` is the façade's
own listing. Yugen -> Sapling names the withdrawal by the node's txid and says what yewd's
wallet saw.

*What it guarantees, and what it does not (A7).* Whatever the engine and the node do: of
a replacement and the transfers it replaces at most one is mined, and no signature exists
without its log entry. An honest user is never locked out for a window by an engine that
withholds a transfer. **Not**: which of the two is mined (a withheld first transfer can
win the race); a payment made with `pay_again`; a lying **node**: it can hide or delay
what it took, and by inventing a block that spends the note, a height past the expiry or
a mempool entry it can make the façade take a transfer for decided or sent, after which a
new payment is not a replacement (the façade has one node and believes it; the README's
protection table says so); a reorganisation deeper than 100 blocks; entries of an earlier
yewd, which keep the hold until their expiry height. *Cost accepted*: an identical
payment within a few hours of the first needs `pay_again` (scripts that repeat a payment
must say so; the shared devnet tool's walks with repeated identical sends were not updated
and need the option).

*What would reverse it*: a consensus rule that let two transfers share a nullifier under
some condition, or a signer that cannot see the nullifiers it signs.

Tests: façade `a_payment_is_sent_only_when_the_node_took_the_signed_bytes` (a fake txid,
the bytes in a script or a proof, a refused submission, the façade's answers),
`a_replacement_must_spend_the_undecided_payments_note`,
`the_same_payment_again_is_already_sent` (the timeout retry, the label),
`a_signed_payment_is_decided_by_the_facades_node_not_the_engine` (the nullifier in free
bytes), `the_signature_log_is_written_ahead_and_fails_closed` (concurrent writers, the
limit, the size cap, `requested`, the damaged record),
`a_waiting_queued_payment_holds_back_a_payment_to_its_recipient` (canonical recipient,
cancel), `entries_of_an_earlier_yewd_are_read_and_decided_without_a_digest`; signer
`a_replacement_is_signed_only_when_it_spends_the_named_note`; engine
`a_replacement_spends_the_named_notes_and_ends_the_following_of_the_replaced`; and the
end-to-end exercise of the log below.

**Decision B. Outgoing-tag counters: the record is the truth once it is complete.**

*Problem.* §5.11, 7 made the signer sign exactly the epoch's next counter and follow the
chain's tags by reports. Whoever holds `ovk_view` could then pay for deposits at the
account's tags and use an epoch up: `extend` takes a step of at most 20 counters, a
deposit carries two tags, so 40 counters per deposit and **103 deposits** for the 4,096
counters (102 reach 4,080, one more takes 4,094 and 4,095; the "215" of §5.11 counted one
tag per deposit and was wrong), every epoch.

*Options.* (1) Keep following the chain: the stall. (2) Never follow the chain: a restored
signer signs counters again that it signed before the loss (linked outputs). (3)
**Chosen**: follow the chain only where the record can be incomplete. `yugen-otag.json`
gets `born_epoch`, set once by the record's first signature (transfer or deposit) to the
epoch of `anchor + 95`, never changed after, never set by a report, reset with the
account. An epoch after it is **complete**: every counter the signer signed there is on
the record, so a report's hits are not read and the answer is the top as the signer's own
signatures moved it (`YugenOtagState {top, complete: true}`); the engine then takes
`[top, top + 1]` whatever tags the chain holds. An epoch at or before `born_epoch` (a
restore, a record begun mid-epoch) keeps the verified `extend`, and the engine's refusal
of a pair the chain holds.

*Why `anchor + 95` and not the anchor's own epoch.* The façade lets through anchors with
`anchor <= tip < anchor + 96`, so the chain's tip epoch at the first signature is at most
that of `anchor + 95`. With the anchor's own epoch, a hostile engine in the first 96
blocks of an epoch, after the record was lost, would name a still-current anchor of the
previous epoch and make the current one, which holds counters signed before the loss,
count as complete. A record of an earlier version (tops, no `born_epoch`) gets it at its
next signature, not from its highest epoch: a record that only reports had filled would
otherwise make the current epoch complete.

*What is left.* The stall, once, in the epoch the record was begun in. A tag on chain
twice (the planted output, then the wallet's own at that counter): it links the two
transactions publicly, which the key's holder knows and could publish anyway; **a leaked
viewing key cannot be revoked, the funds move to a wallet of a new seed**. A restore opens
every output under a tag (it already did; test `restore_opens_every_output_under_one_tag`).
**Capacity**: two counters per signature, 2,048 signatures per 8,064-block epoch; at the
ceiling every payment is refused until the next epoch (the message names its first anchor
height). **A lost record**: counters signed before the loss whose tags the engine leaves
out of its report can be signed again; a signer directory restored from an older backup
carries an older record that looks complete, so `yugen-otag.json` is deleted on such a
restore. A façade node an epoch or more behind at the first signature makes `born_epoch`
too low (linkability only). A dropped epoch (`EPOCHS_KEPT`) is refused, not read as empty
(`pruned`). Not fixed: a planted output whose outgoing record decodes to a new change
index makes a view account ask the signer for that index's keys; about 32,000 paid
deposits pass the relay's cap of 65,536 identifiers per run and stop the scan.

Tests: signer `the_record_is_complete_above_its_first_signatures_epoch`,
`a_complete_epoch_ignores_reports_and_an_incomplete_one_follows_them`,
`the_record_is_per_account_never_lowered_and_written`; engine
`in_a_complete_epoch_paid_deposits_at_the_accounts_tags_do_not_stall_the_wallet`.

**C. The address list.** `<netdir>/yugen-addresses.json` holds the confirmed **static**
addresses only; an address with a payment request is confirmed by the signer each time
(`is_own`, a bounded cache) and never listed, so one-time addresses cannot reach the 4,096
limit or the 1 MiB read cap. A list that cannot be read or parsed is an error
(`own_list_load`), never "empty, migrate again". Every write is one read-modify-write
under the list's lock (`own_list_update`). The earlier list is migrated every line, eight
lines per call with one engine call for the step (`own_migrate_step`), and `migrated` is
set only when each line was confirmed or refused by the signer; an error leaves the line
for the next call. An earlier list that cannot be read is said so and not migrated (its
addresses are confirmed again when used). Signer: the flags of an own address are the
ones the signer derives (`OWN_ADDRESS_FLAGS`), in full and short form, and a request
without the façade's hosts (`hosts: None`) is answered "not own". Tests
`the_accounts_addresses_are_the_facades_confirmed_list_only`, signer
`the_signer_confirms_the_accounts_own_addresses_only`.

**D. Smaller items.** *Refusal codes on both nodes*: ycashd and kogany answer a refused
`submittransfer` with -26, -25 or -22 (kogany maps its mempool's rejections to ycashd's
codes), which are `NODE_NOT_TAKEN`; -27 "already in block chain", kogany's -1 service
errors and the relay's -32098 are followed; test
`a_refused_submission_is_released_and_a_lost_answer_is_followed` (the record made before
the submission, each code, the relay's own failure). *Earlier entries*: above (A) and the
queued records without a digest (`unknown` when the note is spent). *The summary*: the
engine writes a fresh `stamp` into `wallet.json` (before the note tree) and `summary.json`
at every save; the façade takes the summary only with the state's stamp (times decide for
an earlier engine's files only). *POSIX IPC*: `shm_open` and `sem_open` are refused under
the profile (test `the_built_in_sandbox_refuses_posix_shared_memory_and_semaphores`);
System V semaphores and segment creation stay as §5.11, 9. *The operator's tool*: the
peer-uid check is the protection, the path walk is advisory (the guide says so).

### 5.13 Eighth review round: the hold's rule, stated once and followed everywhere

Two reviews of `72a3bff..1d7a61b` found the signer's side of §5.12 sound (a transfer that
replaces others is signed only when it spends the named notes) and the façade's bookkeeping
around it leaking. A narrow round: no new design, the rule written down and the code made
to follow it, the missing tests added.

**What leaked** (both reviews, H-1 and H-2). `sent` was a flag that stayed: an entry the
node's mempool had held once never held a payment back again, also after the mempool
dropped it. `superseded` never lapsed: the first sight of a replacement ended the
original's hold for good, so a replacement built on the oldest anchor the relay passed
(one block of validity left) took the hold away and died, and the original and a later
payment could both be mined. A replacement of a replacement took its nullifier from the
last replacement's notes alone, the first in order (`hitting_pair`), which need not be the
note the original spends: the original and the second replacement could both be mined.

**The rule** (`SignedRec`'s documentation carries it; `holds`, `live_sent`, `superseded`,
`open_entries`, `replacement` in `facade/src/yugen.rs` are it, one function per clause):

1. **A hold on a signed entry is released only** (i) by the entry being **mined by its
   digest** on the façade's node (it stays decided through the reorganisation margin: a
   block that goes away makes it signed again), or (ii) by the entry being **past its last
   minable height plus `SIGNED_HOLD_MARGIN`** (6 blocks; for a `conflicted` entry, 6 blocks
   past the conflicting block if that is earlier). Nothing else ends it: not a txid, not a
   submission the node took, not a replacement.
2. **Sent is a live view**: in the node's mempool at this reading (`in_mempool`, written
   by every `signed_log_refresh` and by the relay when the node takes the bytes) **and**
   still minable. An entry the mempool no longer shows is undecided again
   (`yugen_listsigned`: `undecided`, "was sent (txid …), no longer in the node's
   mempool"). A node that does not answer shows nothing in its mempool.
3. **An entry is superseded by `e` only while** `e` is mined, or sent in that sense,
   **and** the entry was a recorded target of `e` (`e.targets`, the ids of the entries
   `replacement` named for it, and `e.replaces` holds one of its note nullifiers: the
   relay recorded both and withheld the signature unless the transfer spends them). A
   replacement that left the mempool unmined, or expired, supersedes nothing. The ids
   matter: the transfers of one chain share a note, so by the nullifiers alone an earlier
   replacement that comes back into the mempool (the engine submits a lost transfer
   again) read as the replacement of a later one. The exercise with real proofs found
   this; an entry of the seventh round, which recorded no ids, keeps the nullifier rule.
4. **Every holding entry that is neither sent nor superseded is open.** While one is open
   no payment is made without `pay_while_undecided`.
5. **With `pay_while_undecided` the new transfer spends a note of every open entry and of
   every holding entry an open or targeted one had replaced, and so on** (`replacement`:
   the closure is taken first, then at most two nullifiers that hit every set; a chain of
   replacements shares its original's note, so one). If two spends cannot cover them, or
   one names no note, the payment is **refused** until the last hold ends.

*Options considered for 5.* (a) Restrict a replacement's candidate nullifiers to
`replaces ∩ note_nfs`, so that hitting the replacement hits its original; (b) **chosen**:
put the replaced entries themselves into the set to hit. (b) also covers a replacement
that had two targets and an original whose replacement is no longer on the log; (a) alone
would leave an original uncovered when its replacement is hit through the other target's
nullifier. *What would reverse it*: a log that no longer keeps `note_nfs` of expired
entries inside their margin.

*Why a margin, and why 6.* At `anchor + 96` a transfer can no longer enter the next block;
a reorganisation of a few blocks makes it minable again, and one that removes a
conflicting block brings the conflicted transfer back. Six blocks (about 7.5 minutes)
cover the reorganisations a node sees in practice; the reorganisation margin of 100
blocks would bring the sixth round's lockout back. A replacement stays possible during an
expired entry's margin (its note is unspent), so nobody waits there. *Not so for a
conflict by a transfer yewd did not record as a replacement* (a second wallet on the
seed, a payment made while the entry was sent): if the entry's only note is the one the
chain shows spent, the replacement cannot be mined either and the user waits up to six
blocks. A conflict by the recorded replacement, the usual case, holds nothing (clause 3).

**The anchor a signature may have** (`SIGN_MIN_VALIDITY = 16`, `anchor_signable`). The
relay passes a signing request only while its anchor leaves 16 blocks or more
(`anchor + 96 - tip >= 16`). The engine anchors three blocks deep on the grid of 16
(`wallet_anchor`), so its anchor is at most 18 blocks old and always has 78 or more left:
an honest engine is never refused and always picks a fresh anchor. Sixteen is one grid
step, about 20 minutes: room for a transfer to reach a block, and well above the margin.
A queued payment refused for its anchor goes back to `waiting` as before. With clause 3
a dying replacement no longer does harm; the bound keeps the log free of them.

**The texts are true of the reading they are made from** (`entry_state`, `open_text`,
`replace_hint`, `signed_refusal`). The refusal names `pay_while_undecided` and "REPLACES"
only when `replacement` succeeds on the same entries; otherwise it says that no option
pays now and until which block. A `conflicted` entry has its own text (the block, "NOT
paid", the height its hold ends); an expired one says until when it is held; one that was
sent says so with its txid. `yugen_listsigned` adds `detail` and `holds`.

**A3** (line review M1, M2). *Duration*: a mined copy refuses the same payment while
`tip < height + 100`, inside `pay_check`, whatever the log holds (before: until the next
signature pruned the log). A sent copy refuses it while it is sent. *The options*:
`pay_again` decides rule 2 (the sent and mined copies are left alone, nothing of them is
replaced); without it `pay_while_undecided` replaces **every** copy that is sent and not
mined and ignores the mined ones (before, an older mined copy refused the call), and with
no such copy a mined one still refuses; with both, `pay_again` decides the same payment
and `pay_while_undecided` what is open. *Limit, not changed here*: the façade's node
keeps the first transfer in its mempool and refuses a conflicting one, so a replacement
of a payment that is still **sent** is signed and then not taken by that node; it is
undecided until the first is mined (it is then conflicted, final six blocks later). The
option is safe and of use only once the first copy has left the mempool.

**A success without a signature** (adversarial review M-1; `signed_answer`). A payment
call that ended without its signature paid nothing. It is answered with the engine's
error, marked as the engine's, or, for a payment the engine queued and yewd recorded,
with exactly `{status: "pending", id, message}`, the message yewd's own; anything else is
-4 "nothing was signed: not paid". A success carries yewd's own fields and, of the
engine's, `route` when it is `request` or `static`; no txid, `script`, `warning` or other
key of the engine's (the withdrawal's script is not answered any more: the signer does
not return it, and the caller named the address). `yugen_send`'s bare txid is given only
for a txid; Yugen -> Sapling goes on only with one. **Reads** (`yugen_status`,
`yugen_sync`, `yugen_getbalance(s)`, `yugen_listreceived`, `yugen_listsubmitted`,
`yugen_rescan`) are the engine's answers and marked: `source: "engine output (not
verified by yewd)"` on an object and on each row, the prefix on a text (`engine_read`).

**Counters** (adversarial review M-2). A record without `born_epoch` (a wallet that only
receives, a restored signer, a lost file, an earlier format) followed chain reports in
every epoch, so about 103 planted deposits per epoch stalled it for as long as someone
paid for them. `born_epoch` is now set at the record's **first contact**: the first
report the façade passes on (the engine asks for the top before every transfer and
deposit) carries the façade's own node's tip (`YugenOtagReport.tip`), and the record takes
the epoch of `tip + 95`. Epochs up to it still follow verified reports (the restore
path); later ones are complete. *Left open*: (1) the epoch equal to `born_epoch` can
still be used up, once; (2) a restore made just after a reorganisation that took the tip
back by more than 95 blocks across an epoch boundary sets `born_epoch` one too low, and
counters of the later epoch signed before the loss can be signed again (linked outputs,
no loss of funds); (3) two signers on one seed keep two records, each complete for
itself, and sign the same counters (linked outputs): never run two.

**Smaller items.** A recipient the signer does not read (or a signer that cannot be
asked) refuses the payment, and a waiting queued record of such a recipient holds every
payment back until it is cancelled (before: the lower-cased text was the key, so one
recipient had two). The Yugen -> Sapling key lower-cases the bech32 address. A waiting
queued record past its expiry holds nothing back. The address list's error is every
caller's (`is_own`, `addresses`: before, "not this wallet's address" or an empty list).
The log's lock is not held across the node's calls: the entries are read under it, the
node is asked without it, and each reading is applied under it only to an entry that is
still as it was read. A scan stopped by the relay's cap on address identifiers (outputs
planted with the account's tags make a view account ask for one each) writes the keys it
fetched into the last checkpoint's state, so the next run gets further instead of
stopping at the same block (`keep_address_keys`). `qa/yugen_hold_proxy.py` says it is a
test tool and bounds what it remembers.

**What is guaranteed now, and what is not.** Whatever the engine does, and whatever the
node's mempool drops: a payment made while any earlier signed payment could still be
mined, and is neither in the node's mempool nor replaced by one that is, shares a note
with it; of the transfers that share a note consensus admits one. **Not**: a lying node
(§5.12, A7; a mempool entry it invents makes an entry sent for as long as it says so); a
reorganisation deeper than 6 blocks that brings back an expired or conflicted entry, or
deeper than 100 that removes a mined one; `pay_again`. *Costs accepted*: a node that
loses its mempool (a restart) makes the payments it held undecided until they are mined
or replaced; the scheduled sync signs queued payments while an earlier one is merely
sent, so if several over different notes leave the mempool together one transfer may not
cover them and payments wait for their holds to end (fail closed; §5.12's "an honest
user is never locked out" does not hold in that corner); the six blocks after a foreign
conflict.

Tests: façade `a_replacement_of_a_replacement_still_spends_the_originals_note`,
`a_replacement_that_expires_unmined_reopens_the_original` (and the relay's anchor bound),
`a_sent_payment_the_mempool_dropped_is_undecided_again` (the conflict's and the expiry's
margins, the texts), `already_sent_lasts_its_stated_time_and_replace_takes_the_unmined_copies`,
`a_success_without_a_signature_is_not_passed_on`,
`a_cancelled_queued_payment_is_never_signed_by_a_later_sync` (the expired record, the
unread recipient); signer `the_record_is_born_at_its_first_contact` and the first-contact
part of `a_complete_epoch_ignores_reports_and_an_incomplete_one_follows_them`; engine
`a_scan_stopped_by_the_address_key_cap_keeps_the_keys_it_fetched`.

**Fix pass, 2026-11-30.**

- **M1, a superseded copy of the same payment.** Rule 2 of `pay_check` looked only at sent
  and mined copies. A copy A that was signed, held back by the engine and then superseded by
  a live replacement R is neither, so repeating the payment signed A' without `must_spend`;
  A conflicts only with R, so if R leaves the mempool A and A' can both be mined. Now every
  undecided, superseded copy of the same key (`held_copies`) is a target of rule 2: A' spends
  A's note. With `pay_again` it stays a second payment on purpose.
- **L1, the replacement set at signing time.** `pay_check` fixes `must_spend` before the
  engine runs; the relay signs later. The relay now refreshes the log and recomputes the
  replacement set (`plan_still_covers`, with `PayPlan.again`); a target the plan did not
  name refuses the signature ("not signed: … became undecided again").
- **Skipped bundled deposits (lead architect's ruling, 2026-11-30).** A deposit a mined
  bundle skipped (S2/S3) can be re-bundled by anyone holding its signed record until its
  expiry (anchor + 96). The wallet shows every unmined deposit before its expiry as
  `yugen_deposit.state = "pending"` with `pending_until` (wallet `yugen_deposit_pending`, in
  `gettransaction`/`listtransactions`), never retries it, and tells the user that spending
  one of its input coins cancels it. yewd does not tell a skipped deposit from one not yet
  bundled: `yugen_getblockdata` names applied records only, and the answer is the same for
  both.

Tests: façade `a_superseded_copy_of_the_same_payment_must_be_replaced`,
`the_replacement_set_is_checked_again_at_signing` (earlier tests now carry the plan the
log needs); wallet `a_skipped_deposit_is_pending_until_its_expiry`.

## 6. What each install protects

After the review fixes. "Sandbox" is the engine under a `-yugenwrap` launcher that confines
it to its own directory. The residuals that hold in every install (a reorganisation deeper
than 100 blocks, a malicious node colluding with the engine, a second payment while one is
undecided, the shared disk, the existence oracle and System V IPC under the macOS sandbox,
network reach on the mailbox ports, fork churn of strays, Linux never run) are rows of the
README's protection table (§5.11, §5.12: since the seventh round a payment while one is
undecided must replace it, and the counter stall is closed for a signer whose record is
complete).

| | Single-user, no sandbox (Linux default; macOS `-yugensandbox=0`) | Single-user + sandbox (macOS default, C6) | Isolated (operator-activated; launcher required) |
|---|---|---|---|
| Engine compromised: through the signer | no signature, key, export, import or adoption on any path (relay: the façade's intent; socket: not the channel, §5.6) | same | same |
| Engine compromised: through files | **same user: it reads the signer's files (the phrase in the clear when the wallet is not encrypted), reads yewd's RPC cookie and spends as an RPC client while the wallet is unlocked or not encrypted, gets a planted seed adopted in a wallet that is not encrypted, replaces user-writable binaries, can take a passphrase typed into `yewd-signer unlock` by serving the socket itself, reads the clipboard and files outside HOME**. Not any more: a forged queued payment (off without a sandbox), a planted seed in an encrypted wallet | none outside its directory (macOS: the allow-list of §5.7; no program, Mach service or socket either) | none: the signer's files are another user's; the façade's are outside the launcher |
| Engine compromised: at the node | nine relayed calls; more if it can read the node's own cookie (same user) | nine relayed calls | nine relayed calls |
| Engine compromised: otherwise | views the account, denies service (the scan stall is closed, §5.8; the counter stall only in the epoch the signer's record was begun in, §5.12, B), hides or withholds a payment (the façade says SIGNED and UNDECIDED and a new payment must replace it, so at most one is mined, §5.12, A), locks the wallet; each counter exactly the signer's next, never twice (§5.11, 7) | same, **without the lock** (no Unix socket) | same; the lock only if the launcher leaves the socket reachable |
| Façade compromised: spending | **spends transparent, Sapling, post-quantum, vault and Yugen funds whenever the wallet is unlocked or not encrypted, with no user request** (§3) | same | same |
| Façade compromised: keys and files | reads `seed.json` (sealed if encrypted), replaces signer files, sees RPC passphrases, exports with a passphrase it saw | same | cannot read or replace signer files; with `-norpcpassphrase`: sees no passphrase, cannot unlock, export, import, adopt a seed or clear the sign-once record |
| RPC client | signer policy, export passphrase | same | same |
| Other local users | file modes, peer user | same | file modes, allow-list |
| Same-user process attaching to the signer or façade | refused by the process itself (§5.6, residual 3; not exercised) | same | same |

Operator steps for the isolated install are in `yewd/docs/isolation/README.md` (written with
commit 4): create the signer user, create its directory outside the façade's tree, run
`yewd-signer init` and `serve -allowuid=<façade uid> -adminuid=<operator uid> -norpcpassphrase
-exchangedir=<dir>` as that user, start `yewd -signer=<socket>`, unlock with `yewd-signer unlock`.

## 7. Trade-offs accepted

- The engine needs a signer round trip per transfer and per new address (`rkh_d`); a locked
  wallet cannot build even a viewing table for new addresses (it reads the last state, as today).
- The viewing keys still leave the signer (to a process that must scan). A compromise of the
  engine or façade is a full privacy loss for the account. Not fixable without scanning inside
  the signer (O2).
- `OTAG_SIGN_BOUND` caps an account at 2,048 transfers with own change per epoch (about a week).
- The counter record (§5.3): one relay round trip more per transfer; a signer restore needs the
  chain read once through the façade before it signs past the gap.
- The built-in macOS sandbox (C6, §5.7): the engine reads nothing but the system's libraries,
  its binary and its own directory, and connects to the mailbox hosts' ports only; the
  engine binary must not be inside the engine's directory.
- Queued payments need a confined engine (§5.7): off on Linux without `-yugenwrap`.
- An encrypted wallet with a plain legacy seed needs one operator command after the upgrade
  (§5.7).
- The engine leads its own session: a job monitor that accounts by process group sees yewd
  without its provers.
- Y-W4's `shield` from the deposit key is gone in yewd; `yugen_shield` funds a fresh address of
  the wallet and deposits that coin as a YW-1 deposit (two transactions, as before; the second
  is now signed by the signer instead of the engine's deposit key).
- The isolated install is not the default and costs the operator real steps; the single-user
  default keeps same-UID exposure of the signer's files (not of its socket any more, §5.6).
- §5.6: a signer someone else starts serves one façade per run, so the two restart together
  and the wallet is locked again after a restart; with `-signer=<socket>` Yugen is off
  without a launcher.
- Wire change: `YugenEngineSeed` and `account_not_phrase` are removed, so `PROTO_VERSION`
  becomes 2 with the commit that removes them; 3 with the channel (§5.6).

## 8. What would reverse it

- A display the façade does not control (O6): the intent then comes from the user, and the
  façade's spending residual closes.
- A built-in unprivileged sandbox on Linux that works where bubblewrap is absent (Landlock
  with seccomp, say): Linux gets C6's default too and the first row of §5.6's table goes.
- `sandbox-exec` removed from macOS: C6 there moves to the App Sandbox or the operator's
  launcher.
- yugen-spec gives a viewing key that scans without `rsk`/`saltm`, or a statement that takes
  `auth_d` without `rkh_d`: the bundle shrinks accordingly.
- yugen-spec changes the restore rule or `OTAG_GAP`: §5.3's bound follows it.
- A platform enclave gains Falcon-512: P4 is reconsidered.
- The engine's provers move into the signer (Y-W2 "reverses if"): O2 is reconsidered whole.

## 9. Sources

- yugen-spec (the Ycash developers), protocol specification 0.5.x: §4 keys, §5.1, §7.3 to §7.7
  (SPEC-53), §10.2, §11.1.2 (SPEC-70), §11.5, §12, §13.1, §18; `yugen-ref` at the commit in
  `yewd/yugen/PINS`.
- P.-A. Fouque, J. Hoffstein, P. Kirchner, V. Lyubashevsky, T. Pornin, T. Prest, T. Ricosset,
  G. Seiler, W. Whyte, Z. Zhang, "Falcon: Fast-Fourier Lattice-based Compact Signatures over
  NTRU", NIST PQC round 3 submission, 2020 (the signature scheme, through `yugen-falcon`).
- N. Provos, M. Friedl, P. Honeyman, "Preventing Privilege Escalation", 12th USENIX Security
  Symposium, 2003 (privilege separation).
- RFC 8439 (ChaCha20-Poly1305), RFC 8018 (PBKDF2), RFC 7693 (BLAKE2): the sealing already in
  `signer/src/seal.rs` and the fingerprints.
- `unix(7)` `SO_PEERCRED` (Linux), `getpeereid(3)` (macOS, BSD): peer credentials.

## 10. Implementation log

Order: (1) scan widening, (2) seed custody, (3) key split and `sign_yugen_transfer`, (4)
isolation and documents. Each line is updated by the commit that does the work.

| Step | State | Notes |
|---|---|---|
| Decision record | done | this file |
| 1. Scan widening, signer bound (C) | done | engine `scan.rs` `OtagTables` (table per epoch, widened on a hit, next counter moved); `yewd_proto::OTAG_SIGN_BOUND`; deposit rule 10 uses it. Tests: engine `tests/scan.rs` (two new, both fail on the old scan), signer `tests/yugen_deposit.rs` `own_change_is_recoverable_from_the_seed` |
| 2. Legacy/imported seed in the signer (D) | done | signer `yugenacct.rs` (`yugen-account.json`, sealed with the wallet, in backups), request `yugen_adopt_seed` (plain or an earlier yewd's sealed blob, opened by the signer), `yugen_seed`/the deposit check use the account seed in custody; `account_not_phrase` removed from the deposit request (an old façade's field is ignored; no version change); façade `legacy()`/`legacy_done()` hand over `legacy-seed.sealed` or a plain state-file seed and remove the copy; dump and import go through the signer. Tests: signer `tests/yugen_account.rs` (three), `tests/yugen_deposit.rs` `a_wallet_on_another_yugen_seed_is_checked_once_the_signer_holds_it`; façade `yugen.rs` `a_seed_left_by_an_earlier_yewd_is_handed_over_and_removed`, `yugenseed_line_is_ycashds_and_its_import_is_checked`. Not covered by one end-to-end test: the wallet service's `yugen_migrate` between the two (each end is tested). `YugenEngineSeed` still exists until 3b and now answers the account seed in custody |
| 3a-i. Signer: `yugen_view_keys`, `yugen_address_keys` | done | additive requests, unlock-gated, answers scrubbed; `signer/src/yugen.rs`. Test `signer/tests/yugen_view_keys.rs`: no spend-capable key is in the answer, and the bundle plus `rkh_d` reproduces every `auth_d`, `nk_d`, `nkc_d` of the account (the phrase's and an adopted one). Nothing calls them yet |
| 3a-ii. Signer: `sign_yugen_transfer` | done | `signer/src/yugentransfer.rs` (request `sign_yugen_transfer`, types `YugenTransferRequest`, `YugenSpend`, `YugenOut`, `YugenIntent`, `YugenTransferSigned` in `yewd-proto`; additive, no version change). The request has no field for a digest, a commitment, a fee class or flags: the signer builds with yugen-ref `Wallet::build` over its own account (a keyless stand-in for the builder's internal signature, so the account key never signs the builder's transfer without `FLAG_LEAFFEE`), sets `FLAG_LEAFFEE`, recomputes `transfer_hash` and `sig_digest`, signs once. Checks: branch, at least one real spend, the intent (`send`: typed full address, the record a typed short address hashes to, or the request the typed string carries; amount; memo; output 2 change; no value balance or `vout`. `withdraw`: two change outputs, value balance = amount, `vout` exactly one output to the script of the typed address by yew-core `parse_yec_destination`), conservation, `OTAG_SIGN_BOUND` for change with value, and a change index a restore reads (not `0xffffffff`, the outgoing record's "not own" marker: also added to the deposit check). `parse_typed_parts` reads the payment-request part of a typed address. Tests `signer/tests/yugen_transfer.rs` (six): the answer equals the reference builder's transfer with `FLAG_LEAFFEE`, the signature verifies under the account key over that digest and not over the digest without the flag, the recipient opens the package and the change is restored at its counter; a hostile engine cannot change recipient (address, or keys with another encapsulation key), amount, memo, request, short-address record, withdrawal script/amount/output count, cannot leave value to the fee, cannot use a counter at the bound for change with value, gets nothing for two dummies, a negative balance, another branch or one note twice; a locked wallet signs nothing. Not checked by the signer and why: module text "What stays trusted". Nothing calls the request yet (3b) |
| 3b-i. Engine: viewing keys, `rkh_d` table, remote signature (additive) | done | `yugen/wallet`: `account.rs` rewritten: `ViewKeys` (the signer's bundle; a bundle with `falcon_seed`, `rkm`, `sk_a`, `delm` or `seed` is refused), `Relay` (JSON lines on an inherited socket: `{"op":"address_keys","ids":[..]}` and `{"op":"sign_transfer","queued":id|null,"body":{parts}}`, answered `{"ok":..}` or `{"error":..}`), `Account::from_view` (zero `sk_a`/`rkm`/`delm`/`falcon_seed`, a throw-away Falcon key per run), table-based `auth`, `request`, `full_address`, `recover_change`, `recover_static`, `ensure` (one request for the missing `rkh_d`); `build.rs` `Keyed` (the one builder over a source of `rkh_d`; `BuildExt for Wallet` goes through it, reference equality unchanged); `scan.rs`, `hosts.rs`, `engine.rs` use the account's methods; `Engine::open_view` (`-keysfd=N`, `-relayfd=M` in `main.rs`), the table in the state file (`rkh`), `transfer_parts`; `make`: a spend is built locally, signed through the relay, the signer's bytes must equal the local ones and its signature must verify under the account key before proving; a two-dummy transfer is signed by the throw-away key with that key in the witness; `get_address` publishes with the bundle's deletion token; `shield`/`depositaddress` (Y-W4) answer "retired" without a seed. `-seedfd` and `Engine::open` still exist (the façade still uses them until 3b-ii; `Account::from_seed` stays for fixtures and vectors). Tests `yugen/wallet/tests/view_account.rs` (five, all new behaviour): the view account's addresses, requests, restores and built transfer equal the full account's; yugen-ref's own `Wallet::auth` on the view keys is wrong (so no call site may use it); a spend signed by the throw-away key fails `check_statement` (also with that key named in the witness) and passes with the account key's signature; a two-dummy deposit passes `check_statement` with the throw-away key; `open_view` keeps the table and none of the bundle's keys in `wallet.json`, needs no signer on the next run, refuses another account's bundle; a restore scan on viewing keys finds change with two relay requests. Run without the prover feature (`--no-default-features`; `tests/proofs.rs` needs the provers and was not run). The engine workspace is not rustfmt-formatted at its baseline (255 diffs before this change), so it was left in its own style; clippy `-D warnings` is clean for the lib, the binary and the new test |
| 3b-ii. Façade relay, `YugenEngineSeed` removed, protocol 2 | done | **Façade** (`facade/src/yugen.rs`): `engine_as(method, params, Ctx)` asks the signer for `yugen_view_keys` (`Wallet::yugen_view_keys` in `wallet/src/admin.rs`, `WalletService::yugen_view_keys`), writes the bundle as one JSON line on a pipe the child sees as fd 3 (`-keysfd=3`), and serves one end of a socket pair (the child's fd 4, `-relayfd=4`) on a thread while the child runs (`run_engine`; both made close-on-exec and moved to descriptors of 10 or above under `SPAWN_LOCK`, the child closes everything from 5 up; the façade's end is shut down when the child exits). `Relay`: `address_keys` -> `yugen_address_keys`; `sign_transfer` -> `sign_yugen_transfer` with the **intent set by the façade** (an `intent` field the engine writes is overwritten): `Ctx::Intent` (the RPC being served: `send {to, amount, memo}` from `yugen_send` and the account's `z_sendmany`, `withdraw {to, amount}` from `yugen_withdraw`, the transparent `z_sendmany` and the Yugen -> Sapling hop) gives one signature a call; `Ctx::Read` gives none; `Ctx::Queue` (the scheduled sync) signs queued payment `id` from the façade's own record only. That record is `<netdir>/yugen-intents.json` (0600, beside the engine's directory), written while the engine lock is still held when the engine answers `status: pending`, and the entry is taken out **before** the signer is asked (at most one signature; a refused or failed payment is not retried). `WalletService::yugen_relay` forwards those two requests and no other. `yugen_shield` is a stock send of `amount` to a fresh transparent address of the wallet followed by a YW-1 deposit of that coin, whole and unconfirmed (`yugen_account::shield` -> `WalletService::yugen_deposit`, `SignYugenDeposit`; the note holds `amount` less the fee, as before; the first leg keeps the old behaviour of spending any wallet coin, coinbase included, which a deposit's own coin selection leaves out: found by the end-to-end run of step 5); `yugen_debug_getdepositaddress` is gone. `legacy_done` rewrites an old `wallet.json` without its plain `seed` (adding `seed_fp`) once the signer holds it. An import's `yugenseed=` line is compared by fingerprint (`yugen_view_keys.seed_fp`): the façade reads the account seed nowhere. **Engine** (`yugen/wallet`): `-seedfd`/`-seed` refused by the binary, `Engine::open`, the engine's `seed`, `shield`, `shield_to`, `deposit_address`, `deposit_inputs`, `tx::deposit_key`, `YugenTx::sign_all` and `store::read_seed_fd` removed (the engine holds no secp256k1 or Falcon signing key of the wallet); the relay descriptor is close-on-exec, so the prover children do not inherit it; `Account::from_seed` stays for fixtures and the specification's vectors. **Protocol**: `Request::YugenEngineSeed` removed, `PROTO_VERSION` 2 (an older façade is refused with `bad-version`). **Tests**: façade `yugen.rs` unit tests (the bundle on fd 3 only and the relay on fd 4; nothing above 4 leaks; a child that ignores the relay ends the run; the relay states the intent and the engine cannot; one signature a call; a queued payment from the record, once, at the sync only; a damaged record is an error; a refusal reaches the engine; the plain seed is scrubbed); engine `tests/seed_at_rest.rs` and `static_memo.rs` rewritten on viewing keys (no key of the bundle on disk; a state file with a seed is refused and left untouched until rewritten); signer `tests/{yugen_account,yugen_view_keys,export_passphrase}.rs` rewritten (no request gives the seed without the passphrase; `yugen_engine_seed` does not parse). **The two workspaces are connected by a checked-in fixture**, `qa/fixtures/yugen-transfer-parts.json`: the engine's `tests/signer_fixture.rs` builds four transfers on viewing keys (full address with memo, short address, short address with a payment request, withdrawal), states them with the real `transfer_parts` and requires the file to equal them (`YEWD_WRITE_FIXTURES=1` regenerates); `signer/tests/yugen_transfer.rs` `the_engines_own_parts_are_rebuilt_to_the_engines_own_bytes` and `facade/tests/yugen_relay.rs` (the engine's lines through the real `Relay` into the real `SignerCore`) require the signer's rebuild to give the file's transfer bytes and hash, and refuse the parts under another intent. Either side fails on a drift of the request format, the address text form, the transparent script or a builder. Not run here without a node and the prover build: the regtest end-to-end suites (step 5) |
| 4. Roles, allow-list, exchange directory, passphrase tool, isolation guide | done (mechanism and tests; operator-activated) | **Signer**: `server.rs` `Access {allow, admin, no_rpc_passphrase}`, `Role`, `role_of(peer, own)` (no lists: own user = operator, nobody else; lists: only listed users, `-adminuid` operator, `-allowuid` façade; the signer's own user is not special), `administrative()` (encrypt, unlock, import_key, import_pq, import_dump, yugen_adopt_seed, dump_key, dump, backup, yugen_seed), `permits()` (façade role + `-norpcpassphrase` + administrative = refused with code `role`, `yewd_proto::REFUSE_ROLE`, before the signer reads the request), `serve_connection` (the kernel's peer user) over `serve_peer` (the user stated: the tests' entry); the socket is 0666 when roles are on (the allow-list is the gate), 0600 otherwise. Reading of §5.4/§5.5 taken: without `-norpcpassphrase` the façade role keeps the administrative requests (ycashd's RPC forms, Q1), with it they are the operator's alone (Q3). `sign.rs` `Exchange {Anywhere, Dir, Refused}` and `walletio.rs`: `dump`, `backup`, `import_dump` resolve the request's path through it (an absolute path whose parent is the exchange directory itself, opened `O_NOFOLLOW`, a regular file for reads; files written 0660 less the umask); `-exchangedir` sets `Dir`, an isolated signer without it `Refused`. `main.rs`: `-allowuid`, `-adminuid`, `-norpcpassphrase` (needs `-allowuid`), `-exchangedir`, and `unlock [-timeout]`, `lock`, `encrypt [-pq]` (`operator.rs`: a client of the socket by `-socket` or `-datadir`; the passphrase from the terminal with `ECHO` off via termios, or one line of standard input; never argv or the environment). **Façade**: `-signerdir=<dir>` (the child signer's directory; the `wallet.dat` stand-in is then off), `-yugenwrap=<command>` (`yugen.rs` `command_line`: the wrapper's words, then the engine's command line), and with `-signer=<socket>` a backup named by `-wallet` is refused with the operator's `yewd-signer restore` command (the façade ran neither `init` nor `restore` for a socket signer before; a pending restore was skipped silently). **Documents**: `docs/isolation/README.md` (the operator's steps, checks after setup, what it does not do, what was exercised), example units `yewd-signer.service` and `yewd.service`, launchers `yewd-yugen-sandbox.bwrap.sh` and `yewd-yugen-sandbox.macos.sh` with `yewd-yugen.sb`; `README.md` "The signer's trust model" rewritten (what holds in every install, what a compromised engine and a compromised façade can still do, what the single-user default does not protect, the isolated install, the options). **Tests**: `signer/src/server.rs` (`a_peers_role_follows_its_user` with stated UIDs; the administrative set under `-norpcpassphrase`), `signer/tests/roles.rs` (connections over a socket pair with the peer's user stated: served by role, strangers and the signer's own user closed out of an isolated signer, the façade's unlock refused by role; the exchange directory for write and read, outside, below, above, relative, the signer's own files, links not followed; the real binary: `encrypt`, `lock`, `unlock` from standard input, wrong and empty passphrases, façade role refused and operator role served under `-norpcpassphrase`, the socket's mode, `-norpcpassphrase` alone refused at start), `facade/src/yugen.rs` `the_engine_runs_under_a_wrapper_with_its_descriptors`, `facade/tests/isolation.rs` (the backup refusal). **Not done, and why**: no second OS user exists on the build machine, so two real users, the systemd units and the bubblewrap launcher were not run; the macOS profile was run with a shell only (write inside the data directory allowed, read and write elsewhere under the home directory denied, descriptor 3 still readable; with a symbolic link in a parameter the profile denies nothing, which the profile and its launcher now say), never with the provers; the terminal branch of the passphrase prompt (termios) has no automated test (the tests use standard input). The engine is not sandboxed by default (a wrong profile breaks proving), and the single-user default stays same-UID, as §6 says |
| 5. End to end with the real provers | done (2026-11-29) | Built: the engine with the `provers` feature (release) and yewd, yewd-signer (release). Ran, each as one job of the machine's heavy-job slot: `cargo test --test proofs` (3 passed: both wallet proofs verify), the engine's whole test suite with provers (all passed), and a regtest devnet flow against a ycashd with Yugen (the developers' local devnet launcher: two ycashd, two yewd pairs, a pool; Vault at 105, Yugen at 112): **deposit** `yugen_shield 10.0` (balance 9.997444 after one block), **send** `yugen_send 1.0` to the second wallet's address (credited 1.0 when mined), **withdrawal** `yugen_withdraw 2.0` to a transparent address of the second wallet (received 2.0; the first wallet's Yugen balance 8.994888 -> 6.992332), all with real proofs accepted by the node, the signer at protocol 2, and each engine's `wallet.json` holding the seed's fingerprint and the `rkh` table and no seed. `facade/tests/regtest.rs` passed against the same ycashd (`YEWD_TEST_YCASHD`). The run found one defect, fixed before this row: `yugen_shield` as a single deposit over `ANY_TADDR` found no coin in a wallet that holds only coinbase coins (a deposit's coin selection leaves coinbase out, as ycashd's does); it now funds a fresh address first, as it did before Y-W13. **Not run**: `yugen/wallet/tests/e2e_regtest.rs` as such (it reads a running devnet from `YUGEN_E2E_*`; the flow above makes the same calls and adds the withdrawal); the mailbox-host flow (a queued payment signed at the scheduled sync from the façade's record: unit and relay tests only, no host pair was started); Yugen -> Sapling; an encrypted wallet end to end; kogany as the backend. A release build in a target directory shared with other checkouts failed in `signer/src/sapling.rs` with "two different versions of crate `sapling_crypto`" while `cargo tree` shows one: an artefact of that shared directory (the same commit builds clean in a target directory of its own, which is what the run used) |
| Pin check: `yugen/deps/yugen-spec` | noted | the checkout is at `77af005`; `yugen/PINS` and `signer/Cargo.toml` name `e93f977`, whose object is not in that local clone (`git diff e93f977 HEAD` there: "bad object"), so the checkout could not be moved to the pin offline and was left as it is. The signer builds yugen-ref from the git rev `e93f977` (Cargo's own fetch) and the engine from the path checkout. Since 3b-ii the fixture test shows directly that the two build byte-identical transfers for the four shapes yewd makes (the engine's bytes from the path checkout are in the fixture; the signer's rebuild from the git rev must equal them). To align the checkout itself: fetch `e93f977` into the clone and check `git diff --stat e93f977 77af005 -- yugen-ref` is empty before moving it |
| Review A. The façade's channel | done (2026-11-29, after two independent reviews) | §5.6. `yewd-proto`: `open_channel` / `Channel`, `PROTO_VERSION` 3, `client.rs` `SocketClient::{new, channel, inherited}` (the request line and the answer text are wiped). Signer `server.rs`: `Role::{Operator, Facade, Local, Waiting}`, `ChannelGate`, `Access::open_channel` (first asker, resume by a 256-bit secret, never with `-channelfd`), `serve_channel`, `harden_process`; `main.rs` `-channelfd`, a user in both lists refused. Façade `wallet.rs` `SocketSigner::spawn` (socket pair, close-on-exec, the child's descriptor 3), `connect` (opens the channel); `yugen.rs` `unconfined_refusal` (with `-signer=` the engine needs `-yugenwrap`), `main.rs` `harden_process`. `docs/isolation/yewd-yugen.sb` denies every Unix-socket connect (a probe showed all three of home, data directory and elsewhere connecting under the old profile, none under the new), the bubblewrap launcher names the mainnet directory, the units bind the two services. Tests: `signer/src/server.rs` `the_channel_is_the_first_askers_and_resumes_by_its_secret_only`, `signer/tests/roles.rs` `a_same_user_connection_by_path_gets_no_key_and_no_signature` (real binary) and the rewritten role test, `facade/tests/isolation.rs` `the_macos_profile_denies_unix_socket_connects_and_the_users_files` (macOS, `sandbox-exec`, with an unsandboxed control), `facade/src/yugen.rs` `with_a_signer_someone_else_runs_the_engine_needs_a_launcher`. With the real binaries, `facade/tests/isolation.rs` `the_signer_yewd_starts_serves_its_channel_and_not_the_path`: the façade starts `yewd-signer`, opens the wallet and gets the viewing keys over descriptor 3, and a same-user connection by the socket's path is refused them. **Not met in full**: the requirement "no signature in any install without a sandbox" holds for the signer's interfaces; in the single-user default without a sandbox the engine still has the user's files (§5.6 table, residual 1). Not exercised: the anti-attach calls, the launcher on Linux, proving inside the macOS profile |
| Review B, D, E, F. Seed migration, lock order, dump | done | `facade/src/yugen.rs`: `migration_load` / `migrate_in` / `legacy_remove` / `migrate_now` / `migration_pending` replace `legacy*`; `engine_as` takes the engine lock, then moves the seed, then asks for the keys; `wallet/src/admin.rs` `YugenSealed {pending, import_check}`, `yugen_migrate` only refuses while a move is pending, the dump line comes from `yugen_seed` and `yugen_view_keys.first_address` (signer `yugen.rs`); `signer/src/operator.rs` `adopt`, `server.rs` the façade's confirm-only adoption under `-norpcpassphrase` (`SignerCore::yugen_holds`). Tests: `facade/src/yugen.rs` `a_seed_the_engine_plants_later_is_never_adopted`, `a_move_that_stops_half_way_is_repeated`, `nothing_called_under_the_wallets_mutex_waits_for_the_engine_lock`; `signer/tests/roles.rs` `adoption_is_the_operators_under_norpcpassphrase`; `signer/tests/yugen_view_keys.rs` (the first address parses back to the reference wallet's). Not covered by one test end to end: the wallet service between the façade's move and a real signer (each side is) |
| Review C. Queued payments | done | `facade/src/yugen.rs` `intents_after_run`, `intents_put` (no overwrite, 256 entries), `Relay::unused`. Test `a_queued_payment_is_recorded_only_for_an_unused_intent_and_cleared_when_over`. The engine's word removes entries (denial only); entries are still the façade's file (§5.6 residual 1) |
| Review H. Roles, exchange files | done | `server.rs` `administrative` adds `acknowledge_restore`, `import_signed`; `walletio.rs` `write_new`: in an exchange directory always a new file, `O_NOFOLLOW`, `O_NONBLOCK`, regular single-link check. Test `signer/tests/roles.rs` (a planted hard link and a FIFO refused at once) |
| Review J. Documents | done for A to F and H | `README.md` "The signer's trust model" (the three installs as a table; the façade's spending residual in full), this record §2, §3, §5.1, §5.2, §5.3 (G marked open), §5.6, §6, `docs/isolation/README.md`, `yugen/docs/node-interface.md`, `yugen/wallet/src/store.rs` |
| Review G. Change-counter bound | done (follow-up) | §5.3 "Closed after review": `yewd-proto` `OTAG_GAP`, `YugenOtagReport`/`YugenOtagEvidence`, `Response::YugenOtagTop`; signer `yugenotag.rs` (`OtagBook`, `admit`, `extend`; the record `yugen-otag.json`), `sign_yugen_transfer` and `sign_yugen_deposit` check every output's counter against it and write the new top before answering, `yugen_otag_report` (tag recomputed from the signer's keys in the transfer's anchor epoch, `otag_anchor`); façade relay op `otag_report` (the named transfers from the façade's node, missing ones left out; `WalletService::yugen_relay` forwards it); engine `store.rs` `otag_hits`, `scan.rs` records each own-change hit, `engine.rs` `otag_pair` (asks the top, reports hits at or above it, starts within the gap). The two workspaces' constants are tied by `qa/fixtures/yugen-constants.json` (`OTAG_SIGN_BOUND`, `OTAG_GAP`): engine `tests/otag_counters.rs` `the_counter_constants_are_yewd_protos`, signer `tests/yugen_transfer.rs` `the_counter_constants_are_the_engines` (also against yugen-ref's `OTAG_GAP`). Tests (each fails on the stateless bound): signer `yugenotag` unit tests (window, chain, record per account, never lowered, read back, damaged refused); `tests/yugen_transfer.rs` `counters_follow_the_spec_gap_and_the_record_is_rebuilt_from_the_chain` (4095, 20 refused on a fresh record; 0,1 then 21,22 signed; the record survives a new process; a restored signer refuses 23, takes no chain that starts above the gap, refuses a tag named with another counter, another output or another epoch, follows the chain from 0 to 23 and signs 23); `tests/yugen_deposit.rs` (a deposit just below the bound refused, 19/38/57 signed in turn, 500 refused); the recipient's counter of a transfer is checked now (`a_hostile_engine_cannot_redirect_or_resize_a_payment`); façade `an_otag_report_carries_the_nodes_transfers`; engine `tests/otag_counters.rs` (counters from the record: fresh, within the gap, far above, below; a restored signer brought up by the hits at or above its top) |
| Review I. Smaller items | done (follow-up) | the client's request line and answer text wiped (`proto/src/client.rs`). `run_engine`: the shutdown after the child exits is of a descriptor the run owns (a clone of its end, not a bare number the relay thread may have closed; test `the_relay_is_shut_down_by_a_descriptor_the_run_owns` fails 3 in 3 on the old form: 200 sockets opened while the child still runs, one of them shut down); `-yugentimeout` (default 1,800 s) and 64 MiB of standard output: past either the engine and every process under it (its provers; found by `proc_listchildpids` on macOS, `/proc/<p>/stat` elsewhere, stopped then killed) are stopped and the run is an error, standard error kept to 1 MiB (tests `a_hung_engine_is_stopped_with_its_children`, `a_flooding_engine_is_stopped_at_the_output_bound`; the engine keeps yewd's process group, so a service manager and a job's memory accounting see its provers); relay `address_keys`: at most 65,536 identifiers a run (`RELAY_ADDRESS_IDS_MAX`, test `the_relay_caps_the_address_identifiers_of_a_run`); `yewd-signer unlock|encrypt`: SIGINT, SIGTERM, SIGQUIT, SIGHUP at the prompt put the terminal's settings back, then end the process as the signal would (an ignored signal stays ignored; test `signer/tests/roles.rs` `a_signal_at_the_passphrase_prompt_restores_the_echo`, the real binary on a pseudo-terminal, fails on the old prompt); `yugen_shield [addr, amount, memo, {"verbose": true}]` answers `{txid, fee, funding_txid, funding_fee}` (the plain form still answers the txid; test `the_verbose_shield_answer_names_the_funding_send_and_its_fee`) |
| Follow-up: `facade/tests/table.rs` flake | done | Cause: the Yugen account's methods reach the node through process-wide statics (`yugen_account` `NODE`, `yugen` `CFG`/`WALLET`), set once by the first façade a process starts (yewd itself runs one). In the shared test binary the wallet-method test's Yugen calls (`getblockcount`, `yugen_getinfo`) went to whichever test's fake node set them first, and that test's count of what its backend saw failed (about 2 runs in 8: 9 failures in 42 runs measured, always `stop_stops…` or `forwarded_methods…`). Fix: that test moves to its own binary, `facade/tests/table_wallet.rs`, where its façade is the process's first; no assertion changed. 0 failures in 60 runs of `table` and 20 of `table_wallet` after. Not changed: the statics themselves (one façade a process in production) |
| Follow-up: `scripts/check-yewd.sh` | done | the naming and attribution grep skips `yugen/deps` (vendored, untracked; `--exclude-dir=deps`, the only directory of that name), so the script runs to its cargo legs |
| Follow-up: end to end with real proofs, binaries of e90e9a9 | done | Release build of `yewd`, `yewd-signer` and the engine with the provers in a target directory of their own (from a copy of the tree at e90e9a9); then, each as one job of the machine's heavy-job slot (the build too), a regtest devnet (the developers' local launcher: two ycashd of the Yugen line, two yewd pairs, a pool; Vault 105, Yugen 112; leaf proofs checked by the node's verifier) driven by a script making the calls of `yugen/wallet/tests/e2e_regtest.rs` and more. **Unencrypted wallet**: `yugen_shield 10.0` (balance 9.997444), `yugen_send 1.0` to wallet 2 (credited 1.0), `yugen_withdraw 2.0` to a transparent address of wallet 2 (received 2.0; wallet 1 6.992332). **Façade restart**: the spawned signer ends with its façade; after the restart a new signer, the keys over the new channel (balance 6.992332), `yugen_send 0.5` signed (wallet 2 1.5). **Encrypted wallet** (`encryptwallet` on wallet 2; yewd stops as ycashd does and is restarted): `yugen_getbalance` and `yugen_send` refused `-13` while locked; after `walletpassphrase`, `yugen_send 0.25` to wallet 1 and `yugen_withdraw 0.2` (received 0.2); after `walletlock` refused `-13`; after a restart of the unlocked wallet, locked again (`-13`), then unlocked. Every leg passed; `wallet.json` of both engines holds the fingerprint and the `rkh` table, no seed. Each proof took 2 to 3 s; the slot's peak footprint 1.6 GB. **Under the macOS profile**: the same run with both wallets' engines under `-yugenwrap=docs/isolation/yewd-yugen-sandbox.macos.sh` (which now takes the engine's directory from its command line): every leg passed, so **real proving completes inside the profile**. Found: a withdrawal right after a payment is refused until the change is under an anchor (`insufficient applied funds at anchor`: the wallet rule, not a defect). Not exercised by this run: a queued payment (it needs the mailbox hosts; run with the next binaries, below), Yugen -> Sapling, kogany as the backend |
| Follow-up: C6, the engine sandboxed by default on macOS | done | §5.6: `facade/src/yugen.rs` `engine_wrap`, `SANDBOX_PROFILE` (`include_str!` of `docs/isolation/yewd-yugen.sb`), `-yugensandbox` (`config.rs`), the refusal when it cannot be applied (`wrap_error`), the node's cookie copied per run under a sandbox (`YugenCfg::cookie`); the profile's new `NETDIR` rule (and parameter in the launcher and `facade/tests/isolation.rs`). Linux: opt-in, not proven (§5.6 C6 row: what a Linux check needs). Tests: `the_engine_runs_under_the_built_in_sandbox_by_default_on_macos` (the launcher wins, `-yugensandbox=0`, the platform default, the refusal elsewhere), `the_built_in_sandbox_keeps_a_run_in_its_own_directory` (real `sandbox-exec`, a data directory outside HOME: writes its own directory and reads descriptor 3; the signer's `seed.json` beside it unread, `yugen-intents.json` unwritten, a file under HOME unwritten) |
| Follow-up: end to end with real proofs, binaries of 6afea14 (G, I, C6 in) | done | Release build as above from a copy of the tree at 6afea14. **The run of the e90e9a9 row again**, with the engines under the **built-in sandbox** (no `-yugenwrap`: the macOS default), plus `yugen_shield 1.0` with `{"verbose": true}` (answered `{txid, fee 0.002556, funding_txid, funding_fee 0.0001}`; both deposits credited, 10.994888): every leg passed, real proofs accepted by the node. The signer's counter record after it: wallet 1 epoch 0 top 10 (two deposits and three transfers, two counters each), wallet 2 top 4. A watcher using the system's `sandbox_check` on every `yewd-yugen` process of the run: in a repeat of the run, 31 of 31 engine and prover processes were sandboxed (that repeat lost one check, the encrypted withdrawal's receipt, because the script mined before the transaction had reached the mining node; the script now waits for the mempool). **Queued payment and Yugen -> Sapling** (the developers' launcher's mailbox-host walk, two hosts on the two nodes, same binaries, built-in sandbox on): the payment to a short address was queued (`status: pending`, next sync 160), resolved through both hosts and **signed and sent at the scheduled sync from the façade's record** (mined at 161), credited by wallet 2 at its sync covering 176 with the memo; a ycashd wallet's `z_sendmany` to wallet 2's short address credited 0.7; `yugen_send` to a Sapling address (one call, two transactions) paid 0.5. Walk result: PASS. Not exercised: kogany as the backend, the isolated install (two OS users), Linux |
| Follow-up: Linux compile check | done | `cargo check` and `cargo clippy -D warnings --all-targets` of the yewd workspace for `x86_64-unknown-linux-gnu`, and `cargo check --all-targets` of the engine workspace (provers included), on this macOS machine with `rustup target add` only: the C sources of dependencies were not compiled (a stand-in compiler that writes empty objects, since no Linux C toolchain is installed), so the Rust code, the Linux-only code among it (`SO_PEERCRED`, `PR_SET_DUMPABLE`, the `/proc` child walk of `kill_tree`), type-checks and is lint-clean; nothing was linked or run on Linux |
| Review: re-run | done (follow-up) | yewd workspace at 6afea14: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings`, `cargo test --workspace` all pass (twice in a row; `table.rs` fixed above). Engine workspace without provers: every test file but `tests/proofs.rs` (53 tests) passes, clippy `-D warnings` clean for the lib, the binary and the new test (the engine workspace stays in its own unformatted style). The binaries have now sent payments with real proofs, encrypted wallet and restarts included: the two end-to-end rows above. `tests/proofs.rs` itself was not re-run (the end-to-end runs prove and verify through the node instead) |
| Second review, 1. The sandbox is an allow-list | done (8997d00) | §5.7. `docs/isolation/yewd-yugen.sb` rewritten (`(deny default)`; parameters `ENGINE`, `DATADIR`, `TCP0..3`, `DNS`); `facade/src/yugen.rs` `engine_wrap` (now `EngineWrap {words, real}`; `kernel_path`: `F_GETPATH`; the binary must exist and not be inside the engine's directory), `sandbox_tcp`, `RunTmp` (the run's `TMPDIR`), `ENGINE_ENV`, `setsid` in the child, `kill_group_of` / `exited_unreaped` (the engine's group ends with the run). Before, with a probe under the old profile: `/usr/bin/open -g -n` of a bundle started it outside the sandbox (its marker file appeared), `/tmp` was written, the pasteboard service was found, the parent could be signalled; under the new profile all four are refused. Tests `facade/src/yugen/sandbox_tests.rs` (real `sandbox-exec`, the test binary as the engine through `run_engine_limited`): `the_built_in_sandbox_is_an_allow_list` (with an unsandboxed control for the same probes), `..._resolves_names_only_for_named_hosts`, `..._takes_any_spelling_of_the_data_directory`, `an_engine_run_has_its_own_session_and_a_scrubbed_environment`, `a_detached_child_of_the_engine_ends_with_the_run`; `the_sandbox_names_tcp_destinations_by_port`. The old `facade/tests/isolation.rs` profile test (it ran `nc`, `cat` and `sh` under the profile, which the profile now refuses to start) is replaced by these. One LaunchServices registration of the "before" probe bundle (a path in a temporary directory that no longer exists) may remain on the machine that ran the check; the tests register nothing (the bundle is never started). Not run: another macOS version, a data directory on another volume |
| Second review, 2. The node behind the façade | done (8997d00) | §5.7. Engine `node.rs` `Rpc::relayed` / `via` (relay op `node`), `account.rs` `Relay::another`, `main.rs` (no `-node`: relayed; `-nodelocal`); façade `node_call_allowed` (nine calls, parameter shapes), relay op `node`, `NodeRead` keeps the node's error code; `-node`, `-rpccookiefile`, the per-run credential file and the cookie copy are gone from the engine's command line and directory; `backend_wallet_warning` / `warn_backend_wallet` (printed by the binary at start). `yugen/docs/node-interface.md` lists `yugen_getanchor`, which the engine does not call (it reads `getblockhash`): not in the allow-list. Tests: façade `the_engines_node_calls_are_an_allow_list` (`sendtoaddress`, `stop`, `dumpprivkey`, `backupwallet`, `dumpwallet`, `z_exportwallet`, `invalidateblock`, `setban`, `getwalletinfo`, `z_sendmany`, `generate` and ten wrong parameter shapes refused before the node is asked; the nine pass; the node's error code kept; the warning), engine `tests/relayed_node.rs` |
| Second review, 3. Seed adoption, queued payments | done (9640fc9) | §5.7. `yewd-proto` `YugenAdopt::Plain.passphrase` (additive); signer `sign.rs` `yugen_adopt` (a plain seed is stored in an encrypted wallet only past `export_gate`), `server.rs` (a path connection may send a plain adoption that carries a passphrase; refused for a wallet that is not encrypted), `operator.rs` `adopt` asks for the wallet passphrase; façade `migrate_in`'s message, `Relay::confined`, `intents_after_run(confined, ..)`. Tests: signer `tests/yugen_account.rs` `a_planted_seed_is_not_adopted_into_an_encrypted_wallet` (no passphrase, a wrong one, a sealed blob under another key: refused, account unchanged; the passphrase: stored; this wallet's own sealed blob: stored without); façade `a_forged_migration_record_ends_at_the_signers_refusal`, `an_unconfined_engine_gets_no_queued_payment_signed`. Not covered by one test end to end: `yewd-signer adopt` by the socket's path against an encrypted single-user wallet with the real binaries (the role rule and the core's check are each tested) |
| Second review, 7 (part). | done | the engine's environment allow-list, its own session, the detached child (row 1); the bubblewrap launcher binds five files of `/etc` and states what `--share-net` leaves open; `harden_process` is the first statement of the signer's `main`, for every command (no test: attaching a debugger is not something the project's tests do); an `otag_report` hit at a height the node does not have is left out instead of failing the report (`an_otag_report_carries_the_nodes_transfers`, a hit at 9999) |
| Second review, 8. Documents | done for 1 to 3 | `README.md` "The signer's trust model" (the node allow-list, the adoption rule and upgrade path, queued payments, engine items 8 to 11, the installs table with the node, the clipboard and outside-HOME reads, socket spoofing, the lock row split; every dump's `yugenseed=` line), this record §5.2, §5.3 (the "costs the wallet nothing" sentence corrected), §5.6, §5.7 (new), §6, §7, `docs/isolation/README.md`, the two launchers |
| Second review, 4, 5, 6 and the rest of 7 | closed in the third round except as its rows say | see the third-round rows below |
| Second review: end to end with real proofs, binaries of f1cec56 | done | Release build (provers) in a target directory of its own, from a copy of the tree at f1cec56, as one job of the machine's heavy-job slot; then the regtest devnet run of the 6afea14 row again (two ycashd of the Yugen line, two yewd pairs; leaf proofs checked by the node's verifier), **with both engines under the built-in allow-list sandbox** (the macOS default; no `-yugenwrap`) **and every node call of the engine through the façade's relay** (the engine's command line names no node and no credential): deposit `yugen_shield 10.0` (9.997444), the verbose deposit (10.994888), `yugen_send 1.0` (credited 1.0), `yugen_withdraw 2.0` (received 2.0), a façade restart (the spawned signer ends and a new one serves; 0.5 sent, wallet 2 at 1.5), the encrypted wallet (`-13` while locked; after `walletpassphrase` a payment of 0.25 and a withdrawal of 0.2, the driver waiting for the mempool before it mines: received 0.2; `-13` after `walletlock` and after a restart; unlocked again). **Every check passed** (20 of 20); each proving call took 2 to 3 s; no credential file and no temporary directory was left in an engine's directory. The start-up warning of item 2 was not printed in this run and none was due (the devnet's nodes behind yewd run without a wallet); it has its unit test only and was not seen against a node with a wallet. The slot's memory figure for this run (333 MB) does not include the provers: the engine now leads its own session, and the slot accounts by process group (§7). Not exercised with these binaries: the mailbox-host walk (a queued payment; its rule changed only for an unconfined engine), Yugen -> Sapling, kogany as the backend, Linux |
| Third review, 1. The counter stall | done (f3fe836, 578e035) | §5.3 "The counter stall, closed", §5.8. Engine `yugen/wallet/src/engine.rs` `otag_choice` (normal pair, else the lowest counters below the limit neither on chain nor built before, else reuse), `Engine::otag_pair` (a refused report keeps the first top), `store.rs` `otag_assigned`/`otag_assign`. Tests: `yugen/wallet/tests/otag_counters.rs` `a_chain_of_paid_deposits_at_the_accounts_tags_never_stalls_the_wallet` (failed before the change: the pair reached 4,096), `an_epoch_with_every_counter_used_still_gives_an_admitted_pair`; `signer/tests/yugen_transfer.rs` `a_chain_of_paid_deposits_never_stalls_the_signer_and_a_lost_record_is_rebuilt` (the signer's side, which needed no change: it passed before too) |
| Third review, 2. Scan checkpoints | done (57a1a98) | §5.8. `engine.rs` `chain_scan` (`checkpoint_every`, `SCAN_CHECKPOINT_BLOCKS` 500), the façade's timeout error says the next call goes on. Test `yugen/wallet/tests/scan_checkpoint.rs` |
| Third review, 3. Whom the operator's tool talks to | done (7514078) | §5.8. `signer/src/operator.rs` `connect_authenticated`, `expected_uid`, `-signeruid`; `server.rs` `peer_pid`, `pid_executable`; `yewd-proto` `SocketClient::connected` (`Mode::Once`), `fallback_dir`. Tests in `signer/tests/roles.rs` and `proto/src/client.rs`. Not done: P2 (a challenge key), for the reason in §5.8 |
| Third review, 4. The client's read timeout | done (96cbe31) | §5.8 item 4. `proto/src/client.rs` (`inherited` without a read timeout, `lost`), `facade/src/wallet.rs` `SocketSigner::{start, restart, child_pid}`. Tests as listed there |
| Third review, 5. Smaller items | done in part (76eeddf; Ctrl-Z in 7514078) | §5.8 item 5: the `otag_report` cap, queued-payment expiry, failure reports and `yugen_listqueued`, Ctrl-Z. **Not done**: `encrypt` by a same-user path connection, the import file size cap |
| Third review, 6. The engine in the harness's process group | done (0bf99fe) | §5.8 item 6, `YEWD_REGTEST_ENGINE_IN_GROUP` (regtest only) |
| Third review: tests and end to end, binaries of 76eeddf | done in part | yewd workspace: fmt, clippy `-D warnings`, `cargo test --workspace` all pass. Engine workspace without provers (`--no-default-features`; every test target but `proofs`, which needs the provers): 57 pass. Release build (provers) from a copy of the tree at 76eeddf in a target directory of its own, one heavy-slot job (peak 5.6 GB). **The e2e legs** (two ycashd of the Yugen line, two yewd pairs, real proofs checked by the node's verifier, engines under the built-in sandbox, `YEWD_REGTEST_ENGINE_IN_GROUP=1`): deposit 10.0 (9.997444), the verbose deposit (10.994888), `yugen_send 1.0` (credited), `yugen_withdraw 2.0` (received), a façade restart (the signer ends with it; 0.5 sent after, wallet 2 at 1.5), the encrypted wallet (`-13` while locked; 0.25 sent and 0.2 withdrawn unlocked; `-13` after `walletlock` and after a restart; unlocked again), `yugen_listqueued` answers: **20 of 20 passed**. Every engine and prover process sampled during the run was in the slot's process group, and the slot's peak was 1,368 MB (333 MB before, when the provers were not counted). **The mailbox-host walk** (same binaries): first run: the payment to a short address was queued, resolved through both hosts and sent from the façade's record at the scheduled sync (mined at 161), credited by wallet 2 at its sync covering 176; `z_sendmany` from a ycashd wallet to wallet 2's short address went through both hosts; the walk then stopped at its "wallet C" step, which runs `yewd-yugen` with `-seed` (refused since §5.1: the developers' walk predates it), so Yugen -> Sapling was not reached. Two reruns with that step left out (a copy of the walk, the shared one unchanged): in both the scheduler's session fired one boundary earlier (at tip 150) and the queued payment, reported sent, was **never mined** (no transaction in node A's blocks 150 to 161); not diagnosed; the first run, where the session fired at 160, mined it. **Not exercised**: Yugen -> Sapling with these binaries, kogany as the backend, Linux |
| Fourth round: M1, stray engine processes | done | `facade/src/yugen/strays.rs` (an orphaned process of the engine's program is killed before and after each run; a run is refused while one is left), `run_engine_limited` (non-blocking output readers that stop 2 s after the run; `RLIMIT_NPROC` the user's processes + 256, Linux threads + 2,048; `RLIMIT_FSIZE` 8 GiB). Tests: `sandbox_tests.rs` `a_detached_child_of_the_engine_ends_with_the_run` (double fork with `setsid`, normal end and time limit), `strays.rs` (two). §5.9 M1 |
| Fourth round: M4, unmined transfers | done | engine `submitted` records, `pending_expiry`, `follow_submitted` (mined / unmined / resubmitted), queued-payment states `submitted`, `mined`, `unmined`, three tries; façade: passing refusals back to `waiting`, `interrupted` for a stale `signing`, txid in `yugen_listqueued`, `yugen_listsubmitted`. Tests: engine `tests/submitted.rs`, façade `a_queued_payment_follows_its_transfer_and_a_passing_refusal_is_tried_again`; the earlier test `a_queued_payment_is_signed_from_the_facades_record_once` (failing at 60f63ed: it counted the signed record as gone) corrected. §5.9 M4 |
| Fourth round: the unmined payment | diagnosed | not a defect of yewd or the node: a race of the walk with ycash6's 5-second template cache (`src/rpc/mining.cpp:697`) and the pool's work-change rule, the session having fired at the overdue boundary 144 at tip 150 (§5.9). The scratch walk below waits in node A's mempool and mines up to three blocks: mined at 161, `yugen_listsubmitted` `mempool` then `mined` |
| Fourth round: reorganisations | done | `wallet.json` `hashes` (100 blocks), `check_reorg`, `rewind`, `rescan`, `spent_height`; `yugen_rescan`, `-rescan` (once, at the first Yugen call). Tests: engine `tests/reorg.rs` (two). §5.9 |
| Fourth round: M3, M2, low items, counter rule | done | M3 `operator.rs` `expected_uid` (socket directory owner); M2 `facade/src/argv.rs` (argv erased, warning); `read_regular`, `restart_after`, the `Withdraw` branch removed; the executable check is macOS only and never refuses after an upgrade; `admit` skips no counter, `otag_choice` starts at the signer's top. Tests named in §5.9 |
| Fourth round: tests and end to end, binaries of ee8a2c0 | done | yewd workspace: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings`, `cargo test --workspace` all pass. Engine workspace without provers (`--no-default-features`, every test target but `proofs`): 60 pass; clippy `-D warnings` clean for the lib, the binary and the test targets (one earlier `is_multiple_of` lint fixed; the workspace not reformatted). Release build (provers) from a copy of the tree at ee8a2c0 in a target directory of its own, one heavy-slot job; the e2e and the walk as one more (peak 1.6 GB, `YEWD_REGTEST_ENGINE_IN_GROUP=1`, engines under the built-in sandbox, ycash6 at the Yugen line's revision with the node's leaf verifier). **e2e legs: 23 of 23 passed**: deposit (9.997444), send 1.0, withdrawal 2.0, `yugen_listsubmitted` shows both `mined`, yewd's arguments as `ps` shows them hold `-rpcpassword=` without the value and yewd warned, no engine process between runs, façade restart, encrypted wallet (locked refusals, unlocked send 0.25 and withdrawal 0.2, locked again after a restart), `yugen_listqueued`. **The mailbox-host walk (a scratch copy; the shared devnet tool unchanged): PASS**, all of it: the queued payment to a short address resolved through both hosts and submitted at the session at 160, mined at 161, credited by wallet 2 at 176; `z_sendmany` from ycashd's wallet to a served short address and to wallet C's fresh one (pending, then paid after the boundary); **Yugen -> Sapling in one call** (0.5 received). What the shared tool needs: wallet C as a third yewd (`yugen_getaddress` over RPC) instead of `yewd-yugen -seed`; the queued payment's state `submitted` or `mined` instead of `sent`; wait for the transfer in node A's mempool and mine until it is mined (its `mined_height`), not one block after a 30 s wait on node B; passwords in a configuration file rather than `-rpcpassword=` on yewd's command line. Not exercised: kogany as the backend, Linux, an injected reorganisation on a live node (the engine tests inject them) |
| Fifth round: A, whom the operator's tool talks to | done (bfb10b5) | §5.10 A. `operator.rs` `expected_uid`. Tests `a_sticky_or_open_ancestor_names_nobody` (failed before), `the_signers_user_is_the_owner_of_a_closed_socket_directory` |
| Fifth round: B, the counter record | done (9056d44) | §5.10 B. `yugenotag.rs` `set`; relay anchor and epoch bound (`yugen_anchor_current`), the deposit's in `yugendeposit.rs`. Tests: `the_record_is_per_account_never_lowered_and_written` (extended, failed before), `the_anchor_and_the_reported_epoch_are_bounded_by_the_nodes_tip` (failed before), `an_anchor_is_current_at_or_below_the_tip_within_the_window` |
| Fifth round: C, double payment and lost submissions | done (3185b50) | §5.10 C. Engine `submit_tracked`, `follow_submitted`, `unmine`, `Submitted.decided`; façade `node_decides`, `following`, `intents_prune`, `SignedRec` log, `identical_signature_check`, `intent_record` (z_sendmany); `YugenTransferSigned.nullifiers`. Tests: engine `tests/submitted.rs` (two), façade `a_signed_payment_is_decided_by_the_facades_node_not_the_engine`. The record-before-submit order is covered by the end-to-end run only |
| Fifth round: D, E, F | done (e705f1c..59057ea) | §5.10 D to F, §5.9 corrected. Tests named there. Not closed: fork churn faster than a listing; Linux code compiled and lint-clean for x86_64-unknown-linux-gnu, not run |
| Fifth round: G, H, I, J | done (41b89ad, 1c762a6, 2548941, 7992292, 3128bfe, 4d0c2ba) | §5.10 G to J. Left documented: a deposit's own change at an untracked internal index |
| Fifth round: tests and end to end, binaries of 4d0c2ba | done | yewd workspace: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings`, `cargo test --workspace` pass. Engine workspace without provers (every test target but `proofs`): all pass; clippy `-D warnings` clean for the lib, the binary and those tests. Release build (provers) from a copy of the tree at 4d0c2ba in a target directory of its own, one heavy-slot job; then, as further jobs, the e2e legs and the mailbox walk (`YEWD_REGTEST_ENGINE_IN_GROUP=1`, engines under the built-in sandbox with the fifth round's profile, ycash6 at the Yugen line's revision with the node's leaf verifier): **e2e: every leg passed** (deposit 9.997444, send 1.0, withdrawal 2.0, both followed to mined, passwords erased from yewd's arguments, no engine process between runs, façade restart, encrypted wallet with locked refusals, unlocked send and withdrawal, locked again after a restart, `yugen_listqueued`): real proofs made under the narrowed profile and accepted by the node. **Walk: PASS** on the second run (the first stopped at the ycashd-wallet leg, whose node C was still in its initial sync, "disabled while reindexing", after its queued-payment legs had passed); the queued payment's façade record ended `mined` at the node's height with its two nullifiers. Not exercised: kogany as the backend, Linux, an injected reorganisation on a live node |
| Sixth round: 6, 7, whom the operator's tool talks to, counters signed once | done (578e3d3, 1328f80, 4aa284b) | §5.11, 6 and 7. `operator.rs` `expected_uid`, `no_foreign_link`; `yugenotag.rs` `admit` (exactly the next); the engine's `otag_choice`/`otag_pair`. Tests named there |
| Sixth round: 2, a lost answer is followed | done (36c5064) | §5.11, 2. Engine `NODE_NOT_TAKEN`, `node_refused`; façade `node_relayed`, `NODE_LOST`. Test `only_the_nodes_refusal_codes_release_a_submission` |
| Sixth round: 1, 3, 4, the signature log, mined is the signed transfer, no second payment while undecided | done (3a6b41b, 44bb368) | §5.11, 1, 3, 4. `signed_log_begin`/`finish`/`answered`, `undecided_check`, `signed_but_failed`, `PAY_WHILE_UNDECIDED`, `node_decides`/`mined_transfer`, `yugen_anchor_current` strict. Not done as asked: the end of the refusal on the node's refusal of the submitted bytes (the proof is the engine's; §5.11, 4) |
| Sixth round: 5, 8, 9, 10 | done (d3227da, 9492517, ca4c8d1, a0cbfd3) | §5.11, 5, 8, 9, 10. Not closable by the profile: System V semaphores and segment creation on macOS (tested and documented) |
| Sixth round: tests and end to end, binaries of 44bb368 | done | yewd workspace: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings` (and `-p yewd-facade -p yewd-signer` for x86_64-unknown-linux-gnu with a stand-in C compiler), `cargo test --workspace` all pass. Engine workspace without provers (every test target but `proofs`): all pass; clippy `-D warnings` clean for the lib, the binary and those tests. Release build (provers) from a copy of the tree at 44bb368 in a target directory of its own, one heavy-slot job; then, as further jobs, the e2e legs and the mailbox walk (`YEWD_REGTEST_ENGINE_IN_GROUP=1`, engines under the built-in sandbox with this round's profile, ycash6 at the Yugen line's revision with the node's leaf verifier): **e2e: 18 of 18 legs passed** (deposit 9.997444, send 1.0, withdrawal 2.0, both followed to mined, passwords erased, no engine process between runs, façade restart, encrypted wallet with locked refusals, unlocked send and withdrawal, locked again after a restart, `yugen_listqueued`). **Walk: PASS** on the third run. The first two stopped at the walk's own check, not at yewd: the queued payment was signed from the façade's record at the session of the overdue boundary 144 and mined at 151, before the walk's `mined_height` (which only looks at the blocks it mines itself) started looking; the scratch copy now looks at the last 30 blocks first (the shared tool unchanged). A rerun in a used run directory resolved the short address at once (its records were cached) and is not counted. The third run, in a fresh directory: the payment queued, resolved through both hosts and sent at the session at 160, mined at 161, credited by wallet 2; `z_sendmany` from ycashd's wallet to a served short address and to a pending one; Yugen -> Sapling in one call (0.5). Not exercised: kogany as the backend, Linux, an injected reorganisation on a live node, the refusal of a second payment end to end (unit tests only) |
| Seventh round: B, counters complete above `born_epoch` | done (43c98f7, f990fde) | §5.12 B. Signer `yugenotag.rs` (`born_epoch`, `complete`, `pruned`, `signed`), `yugen.rs` report handler, `YugenOtagState`; engine `otag_pair`, `otag_state`; relay `otag_report`. Tests named there. Not fixed: the scan's address-key cap under about 32,000 planted outputs |
| Seventh round: C, own addresses | done (4a03e70, 79df740) | §5.12 C. Signer `yugen_own_address` (`OWN_ADDRESS_FLAGS`, `hosts: None` not own); façade `own_list_load`/`own_list_update`/`own_migrate_step`/`is_own`, `yugen_recipient` |
| Seventh round: A, no payment twice by consensus | done (bbe8895, 6bb8306, 79df740, 627b600, 34e19a8) | §5.12 A. `yewd-proto` `must_spend_nfs`, `YugenRecipientKey`; signer `sign_yugen_transfer`, `yugen_recipient_key`; engine `-mustspend`, `select`, `mark_pending` (`replaced`), `submit_recorded`; façade `SignedRec` (`note_nfs`, `sent`, `key`, `replaces`), `signed_log_update`, `node_view`, `tx_parts`, `transfer_nfs`, `signed_log_refresh`, `pay_check`, `hitting_pair`, `superseded`, `undecided_hold`, `signed_answer`, `intents_cancel`; RPCs `yugen_listsigned`, `yugen_cancelqueued`, options `pay_while_undecided` (replace) and `pay_again`. Tests named there |
| Seventh round: D, smaller items | done (6bb8306, 79df740, 627b600) | §5.12 D. `NODE_NOT_TAKEN` checked against kogany's `ycash_reject`; `submit_recorded` test; `Store::stamp` and `summary_stands_for`; the POSIX IPC sandbox test; the operator guide |
| Seventh round: tests and end to end, binaries of 627b600 | done | yewd workspace: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings`, `cargo test --workspace` pass. Engine workspace without provers (every test target but `proofs`): all pass; clippy `-D warnings` clean for the lib, the binary and the touched tests. Release build (provers) from a copy of the tree at 627b600 in a target directory of its own, one heavy-slot job (peak 5.6 GB); then, as further jobs, with `YEWD_REGTEST_ENGINE_IN_GROUP=1`, engines under the built-in sandbox, ycash6 at the Yugen line's revision with the node's leaf verifier (the timings of these runs are void: the machine was loaded). **The replacement exercise (A2), 28 of 28 checks**: wallet 0 behind `qa/yugen_hold_proxy.py`, which keeps `submittransfer` from node A while a flag file exists and saves the transaction. *Variant 1*: `yugen_send 0.7` kept from the node is answered -4 SIGNED and UNDECIDED, `yugen_listsigned` says `undecided`, another payment, the same payment again and a withdrawal are refused; `yugen_send 0.9 {pay_while_undecided: true}` is sent (its `replaces` is a nullifier of the first, the answer carries the warning); the first transfer released to node A is refused, -26 `bad-yugen-nullifier-in-mempool`, and after the block -26 `bad-yugen-nullifier-spent`; wallet 1 holds exactly 0.9; the log says `mined` and `conflicted`; the same payment again is "already sent" with its txid, and `pay_again` pays a second time (1.8). *Variant 2*: 0.4 and its replacement 0.6 are both kept; the first released to node A is taken, the replacement refused (the same two codes, before and after the block); wallet 1 holds exactly 2.2; the log says `conflicted` for the replacement and `mined` for the first; the next payment goes without an option. **e2e: 18 of 18 legs** (deposit 9.997444, send 1.0, withdrawal 2.0, both followed to mined, passwords erased, no engine process between runs, façade restart, encrypted wallet with locked refusals, unlocked send and withdrawal, locked again after a restart, `yugen_listqueued`): the honest path is answered from the façade's log (`sent` by the relay's own observation of the node's answer). **Walk m3: PASS** on the first run (the scratch copy of the sixth round, unchanged; the queued payment to a short address signed from the façade's record at the scheduled sync, `z_sendmany` to short addresses, Yugen -> Sapling). Not run: the devnet tool's other walks, whose repeated identical sends (`yugen_send <address> 0.5` four times) now need `pay_again: true` (A3); kogany as the backend; Linux; an injected reorganisation on a live node; a real second wallet process racing two calls (the log's mutex and the engine lock are unit tested) |
| Eighth round: 4, counters born at the first contact | done (261fe58) | §5.13. `yewd-proto` `YugenOtagReport.tip`; signer `OtagBook::reported`, `yugen_otag_report`; relay `otag_report` passes its node's tip. Tests named there |
| Eighth round: 5, the scan and the address-key cap | done (cb7865b) | §5.13. Engine `keep_address_keys` in `chain_scan`; test `a_scan_stopped_by_the_address_key_cap_keeps_the_keys_it_fetched` |
| Eighth round: 1, 2, 3, 5, 6, the hold's rule, A3, answers without a signature, smaller items | done (0d17981, 6bc785b) | §5.13. Façade `SignedRec` (`in_mempool`, `targets`), `SIGNED_HOLD_MARGIN`, `SIGN_MIN_VALIDITY`, `anchor_signable`, `live_sent`, `hold_end`, `holds`, `replaced_by`, `superseded`, `open_entries`, `replacement`, `signed_log_refresh` (lock not held across node calls), `entry_state`, `replace_hint`, `open_text`, `signed_refusal`, `signed_answer`, `engine_read`, `pay_check`, `canonical_recipient` / `payment_key` (`Option`), `is_own` / `addresses` (`Result`); `qa/yugen_hold_proxy.py`. `signed_undecided` and `shown_sent` are gone. Tests named there |
| Eighth round: tests and end to end, yewd of 6bc785b, engine of cb7865b | done | yewd workspace: `cargo fmt --check`, `clippy --workspace --all-targets -D warnings`, `cargo test --workspace` pass (41 test targets). Engine workspace without provers (every test target but `proofs`): all pass; clippy `-D warnings` clean for the lib and the binary. Release build with the provers in the tree's own target directories, heavy-slot jobs (peak 5.5 GB); the runs below as further jobs, `YEWD_REGTEST_ENGINE_IN_GROUP=1`, engines under the built-in sandbox, ycash6 at the Yugen line's revision with the node's leaf verifier; a scratch copy of the devnet tool with the phases added (timings void: the machine was loaded). **47 of 47 checks in one run.** *End to end (15)*: three deposits, `yugen_send 1.0` answered the node's txid and `sent`; another payment while it is in the mempool needs no option; the same payment again is "already sent" (not mined yet, then "mined in block"); `pay_again`; a withdrawal; the log says `mined`; `yugen_getbalances`, `yugen_sync` and `yugen_listsubmitted` carry `source`; `yugen_listqueued`; a façade restart keeps the log and leaves no engine process. *(a) a replacement of a replacement (14)*: wallet 0 behind `qa/yugen_hold_proxy.py`; 0.7 kept from the node is SIGNED and UNDECIDED, another payment and a withdrawal are refused; a replacement 0.8 and its replacement 0.9, both kept, each had to spend a nullifier of the **original** (`replaces 1`, `replaces 2`); the original released is taken, both replacements are refused (-26 `bad-yugen-nullifier-in-mempool`, after the block `bad-yugen-nullifier-spent`); the log says `mined`, `conflicted`, `conflicted`; wallet 1 gained exactly 0.7; the conflict holds for its six blocks. *(b1) a replacement the mempool loses (10)*: 0.4 kept, its replacement 0.6 sent (`sent`, `replaced`, nothing held); node A restarted, its mempool empty: both `undecided` and held, "was sent …, no longer in the node's mempool"; a payment without the option is refused ("REPLACES the 2 undecided"), with it 0.5 had to spend a nullifier of the original; the original released is refused (in mempool, then spent) and so is the lost replacement; wallet 1 gained exactly 0.5. *(b2) a replacement that expires unmined (8)*: 0.21 kept, its replacement 0.22 sent, node A restarted, the chain mined to their expiry height: both `expired` and still held; a payment without the option is refused until the margin's end, with it 0.23 had to spend a nullifier of the original; the original released is refused (expired); wallet 1 gained exactly 0.23; after the margin a payment goes without an option. *Found by the run*: the engine submits a transfer the node lost again, so the lost replacement came back into the mempool during the new payment's run, and by the nullifiers alone the new payment read as "replaced" by its own target: fixed by recording targets (6bc785b; in (b1) and (b2) the proxy keeps that resubmission from the node). With an honest engine a replacement never has an older anchor than its original, so (b2) meets the two inside the margin; the case of an original still minable after its replacement expired is unit tested. **Walk m3: PASS** (the scratch copy: the engine's `submitted` for a queued payment sent at the scheduled sync, the stand-alone wallet's seed on a descriptor; the queued payment's `{status, id, message}`, `z_sendmany` to short addresses, Yugen -> Sapling). Not run: the devnet tool's other walks; kogany as the backend; Linux; an injected reorganisation on a live node; the encrypted-wallet legs of the seventh round's end-to-end run (unit and signer tests cover the lock; nothing in this round touches it) |

## Addendum (2026-12-26, beta7 CL-9): the seed build for ycashd

ycashd calls the engine with `-seedfd=3` and has no signer to relay to. Options: (a) ycashd moves
to viewing keys and a relay (a ycashd change across its Yugen account code); (b) a second binary;
(c) one source, a cargo feature. Chosen: (c), feature `node-seed`. The default build, the one yewd
runs, is unchanged: it refuses `-seedfd`, so this record's boundary holds for yewd. The seed build
opens the account with `Engine::open_seed`, ignores `YEWD_YUGEN_BUNDLERS` (ycashd forwards the
engine's submissions to the bundlers itself) and follows ycashd's edit of `notes[].pending` in the
state file (`Engine::follow_node_release`). Given up: in ycashd the engine process holds the
derived keys for the call, as before this record.

